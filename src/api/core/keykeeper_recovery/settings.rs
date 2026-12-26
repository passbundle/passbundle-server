// Keykeeper: Settings, "Getting back in" (DESIGN.md, "In Settings", "Waits",
// and "Strict: no way back", in the meta repo): the recovery code, the waits,
// Strict and its passkey tick with the organization policy that sets them,
// and the second step's check-up a week after it's set up.
//
// Changing anything takes the master password typed then, from a session that
// signed in with the master password or single sign-on; Strict takes one that
// signed in with the master password.

use chrono::{NaiveDateTime, Utc};
use num_traits::FromPrimitive;
use rocket::{Route, serde::json::Json};
use serde_json::Value;

use super::{NO_CODE_UNDER_STRICT, NOT_A_CODE, grants::second_step_asked, notices, second_steps, start_turning_off};
use crate::{
    CONFIG,
    api::{
        ApiResult, EmptyResult, JsonResult,
        core::{
            keykeeper_device_approval::SignInMethod,
            keykeeper_new_device::describe_device,
            keykeeper_two_step::{self, Skipping},
            organizations::PolicyData,
            two_factor::{
                authenticator,
                webauthn::{self, ChallengeFor},
                yubikey,
            },
        },
    },
    auth::Headers,
    db::{
        DbConn,
        models::{
            Membership, OrgPolicy, OrgPolicyType, Organization, OrganizationId, SignedIn, StrictPolicyData, StrictRule,
            TwoFactorType, UnacceptedMembership, User, UserId, exempt_from_member_policies,
            keykeeper_recovery::{
                AccountRecovery, CANCELED_BY_POLICY, FLOOR_HOURS, RecoveryCode, RecoveryRequest, RequestKind,
                RequestState, StateChange, StateChanged, Strict, Wait, WaitChange, WaitHours, Waits,
                canceled_by_device,
            },
            keykeeper_recovery_sign_ins::DeviceProof,
            keykeeper_recovery_steps::{ADD_A_KEY_FIRST, NotMade, Started},
            sso_hash, sso_random,
        },
    },
    mail::{CanceledBy, RecoveryNotice, WaitName},
    ratelimit::{self, RecoveryCall},
    util::format_date,
};

pub fn routes() -> Vec<Route> {
    routes![get_settings, put_waits, post_code, delete_code, put_strict, strict_off, check_up_due, check_up]
}

pub(in crate::api::core) const PROVE_IT: &str =
    "Sign in with your master password or single sign-on to change how you get back in.";
const MASTER_PASSWORD_SESSION: &str = "Sign in with your master password to change this.";

/// A wait as Settings shows it: in effect, and a lower one on its way.
pub fn wait_json(wait: &Wait, now: NaiveDateTime) -> Value {
    json!({
        "hours": wait.in_effect(now),
        "lowered": wait.lowered.filter(|(_, from)| *from > now).map(|(hours, from)| json!({
            "hours": hours,
            "takesEffect": format_date(&from),
        })),
    })
}

// ---------------------------------------------------------------------------
// An organization's Strict policy.

/// What the organizations someone belongs to say of their Strict setting.
#[derive(Debug, PartialEq, Eq)]
pub enum StrictPolicy {
    MembersChoose,
    /// On, by this organization.
    On(String),
    /// Off, by this organization.
    Off(String),
}

/// The Strict policy that covers someone: of an organization that confirmed
/// them, and not its owners, admins, or an MSP's people, as its other member
/// policies. On wins over off, since it only takes ways back away. Whether it
/// covers them that can't be read is an error: never that it does, which with
/// Strict on takes their recovery code for good, nor that it doesn't, which
/// cancels what the policy started.
pub async fn policy_of(user: &UserId, conn: &DbConn) -> ApiResult<StrictPolicy> {
    let mut covered_by = StrictPolicy::MembersChoose;
    for policy in OrgPolicy::find_confirmed_by_user_and_active_policy(user, OrgPolicyType::Strict, conn).await? {
        let Some(member) = Membership::try_find_confirmed_by_user_and_org(user, &policy.org_uuid, conn).await? else {
            continue;
        };
        if !covers(&member, conn).await? {
            continue;
        }
        let Ok(data) = serde_json::from_str::<StrictPolicyData>(&policy.data) else {
            error!("The Strict policy of organization {} isn't readable", policy.org_uuid);
            continue;
        };
        let name = Organization::find_by_uuid(&policy.org_uuid, conn).await.map(|o| o.name).unwrap_or_default();
        match data.strict {
            StrictRule::On => return Ok(StrictPolicy::On(name)),
            StrictRule::Off => covered_by = StrictPolicy::Off(name),
        }
    }
    Ok(covered_by)
}

/// Whether its organization's Strict policy covers a confirmed member.
async fn covers(member: &Membership, conn: &DbConn) -> ApiResult<bool> {
    Ok(!exempt_from_member_policies(member, conn).await? && !UnacceptedMembership::is(&member.uuid, conn).await?)
}

/// Whether it can be told who an organization's Strict policy covers, asked
/// before one is saved: if not, the change is refused, with nothing saved and
/// nobody's account changed.
pub(in crate::api::core) async fn check_strict_reach(org: &OrganizationId, conn: &DbConn) -> EmptyResult {
    for member in Membership::find_confirmed_by_org(org, conn).await? {
        covers(&member, conn).await?;
    }
    Ok(())
}

/// The organization whose policy turns someone's Strict off, for a request it
/// started.
pub async fn policy_org(user: &UserId, conn: &DbConn) -> ApiResult<Option<String>> {
    Ok(match policy_of(user, conn).await? {
        StrictPolicy::Off(org) => Some(org),
        _ => None,
    })
}

/// Whether a Strict policy's data can be kept: on or off. Off itself (members
/// choose), it may have none.
pub(in crate::api::core) fn check_strict_policy(policy: &PolicyData) -> EmptyResult {
    let readable = policy.data.as_ref().is_some_and(|d| serde_json::from_value::<StrictPolicyData>(d.clone()).is_ok());
    if policy.enabled && !readable {
        err!("Choose whether Strict is on or off for your members")
    }
    Ok(())
}

/// Applies every organization's Strict policy to its members: when one is
/// saved, and from the scheduled job for whoever joined, left, or changed role
/// since, and for whoever this couldn't be done for the last time. Each
/// person's change is saved whole and then told to them, so one that fails
/// leaves them as they were until the job's next run.
pub async fn apply_strict_policies(conn: &DbConn) {
    if let Err(e) = apply_policies(Utc::now().naive_utc(), conn).await {
        error!("Error applying organizations' Strict policies: {e:#?}");
    }
}

/// One person's, or one request's, that goes wrong is logged, and everyone
/// else's goes on.
async fn apply_policies(now: NaiveDateTime, conn: &DbConn) -> EmptyResult {
    let mut members: Vec<UserId> = Vec::new();
    for policy in OrgPolicy::find_active_by_type(OrgPolicyType::Strict, conn).await? {
        for member in Membership::find_confirmed_by_org(&policy.org_uuid, conn).await? {
            if !members.contains(&member.user_uuid) {
                members.push(member.user_uuid);
            }
        }
    }
    for member in members {
        if let Err(e) = apply_to(&member, now, conn).await {
            error!("Error applying an organization's Strict policy to {member}: {e:#?}");
        }
    }

    // A request a policy started stops when the policy no longer covers its
    // person: it was turned off or changed, or they left.
    for request in RecoveryRequest::open_where(|r| r.started_by_policy, conn).await? {
        let covered = policy_org(&request.user_uuid, conn).await.map(|org| org.is_some());
        if let Err(e) = match covered {
            Ok(true) => Ok(()),
            Ok(false) => cancel_for_policy(&request, now, conn).await,
            Err(e) => Err(e),
        } {
            error!("Error canceling a Strict policy's request of {}: {e:#?}", request.user_uuid);
        }
    }
    Ok(())
}

async fn apply_to(member: &UserId, now: NaiveDateTime, conn: &DbConn) -> EmptyResult {
    let policy = policy_of(member, conn).await?;
    if policy == StrictPolicy::MembersChoose {
        return Ok(());
    }
    let Some(user) = User::find_by_uuid(member, conn).await else {
        return Ok(());
    };
    match policy {
        StrictPolicy::On(org) => force_on(&user, &org, now, conn).await,
        StrictPolicy::Off(org) => force_off(&user, &org, now, conn).await,
        StrictPolicy::MembersChoose => Ok(()),
    }
}

/// Cancels a policy's own request, and tells its person.
pub async fn cancel_for_policy(request: &RecoveryRequest, now: NaiveDateTime, conn: &DbConn) -> EmptyResult {
    let cancel = StateChange::Cancel {
        by: CANCELED_BY_POLICY.to_owned(),
    };
    if let StateChanged::Changed(canceled) = RecoveryRequest::change_state(&request.uuid, cancel, now, conn).await?
        && let Some(user) = User::find_by_uuid(&canceled.user_uuid, conn).await
    {
        notices::canceled(&user.email, std::slice::from_ref(&canceled), CanceledBy::Policy, None, conn).await;
        notices::tell_devices(&user, conn).await;
    }
    Ok(())
}

/// Whether the account has a request to turn Strict off that hasn't ended.
async fn turning_off(user: &UserId, conn: &DbConn) -> ApiResult<Option<RecoveryRequest>> {
    Ok(RecoveryRequest::find_by_user(user, conn)
        .await?
        .into_iter()
        .find(|r| r.kind() == Some(RequestKind::StrictOff) && r.state().is_some_and(RequestState::is_open)))
}

/// A policy forces Strict on: at once, as turning it on does. An account
/// without a master password can't be set to Strict, since nothing would be
/// left.
async fn force_on(user: &User, org: &str, now: NaiveDateTime, conn: &DbConn) -> EmptyResult {
    let on = Strict::of(&user.uuid, conn).await?.on;
    if user.password_hash.is_empty() || (on && turning_off(&user.uuid, conn).await?.is_none()) {
        return Ok(());
    }
    let turned = AccountRecovery::turn_strict_on(&user.uuid, false, CANCELED_BY_POLICY, now, conn).await?;
    if turned.newly {
        let notice = RecoveryNotice::StrictOn {
            device: &format!("{org}'s policy"),
        };
        notices::tell(user, &notice, conn).await;
        notices::canceled(&user.email, &turned.after_release(), CanceledBy::Policy, None, conn).await;
    } else {
        notices::canceled(&user.email, &turned.canceled, CanceledBy::Policy, None, conn).await;
        notices::tell_devices(user, conn).await;
    }
    Ok(())
}

/// A policy forces Strict off: after the same 7 days, with a request the
/// member can't cancel. One of their own already on its way becomes the
/// policy's, with the end it has: left theirs, they could cancel it just
/// before its end and start another, and stay set to Strict for good.
async fn force_off(user: &User, org: &str, now: NaiveDateTime, conn: &DbConn) -> EmptyResult {
    if !Strict::of(&user.uuid, conn).await?.on {
        return Ok(());
    }
    let started = match turning_off(&user.uuid, conn).await? {
        Some(own) if own.started_by_policy => None,
        Some(own) => RecoveryRequest::take_for_policy(&own.uuid, conn).await?,
        None => {
            let mut request =
                RecoveryRequest::new(&user.uuid, RequestKind::StrictOff, RequestState::Email, None, "", now);
            request.started_by_policy = true;
            match request.start_now(sso_hash(&sso_random()), now, conn).await? {
                Started::Waiting(request) => Some(request),
                Started::Strict | Started::TooMany | Started::Gone => None,
            }
        }
    };
    if let Some(ends) = started.and_then(|request| request.ends_at) {
        let notice = RecoveryNotice::ByPolicy {
            kind: RequestKind::StrictOff,
            org,
            ends: &ends,
        };
        notices::tell(user, &notice, conn).await;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Settings.

/// What Settings, "Getting back in" shows.
async fn settings_json(user: &User, conn: &DbConn) -> ApiResult<Value> {
    let now = Utc::now().naive_utc();
    let code = RecoveryCode::find(&user.uuid, conn).await?;
    let waits = Waits::of(&user.uuid, conn).await?;
    let strict = Strict::of(&user.uuid, conn).await?;
    let account = AccountRecovery::find(&user.uuid, conn).await?.unwrap_or_else(|| AccountRecovery::new(&user.uuid));
    let requests = RecoveryRequest::find_by_user(&user.uuid, conn).await?;
    let off = |kind: RequestKind| {
        requests
            .iter()
            .find(|r| r.kind() == Some(kind) && r.state() == Some(RequestState::Waiting))
            .map(|r| json!({ "id": r.uuid, "endsAt": r.ends_at.as_ref().map(format_date), "mayCancel": !r.started_by_policy }))
    };
    let (policy, organization) = match policy_of(&user.uuid, conn).await? {
        StrictPolicy::MembersChoose => ("members", None),
        StrictPolicy::On(org) => ("on", Some(org)),
        StrictPolicy::Off(org) => ("off", Some(org)),
    };
    // An organization's own owner waits at least 7 days for a lost second step
    // while its rule covers them, whatever they set.
    let mut second_step = wait_json(&waits.second_step, now);
    second_step["atLeast"] = match keykeeper_two_step::skipping(&user.uuid, conn).await? {
        own @ Skipping::OwnRules(_) => json!({ "hours": FLOOR_HOURS, "requiredBy": own.names() }),
        _ => Value::Null,
    };
    Ok(json!({
        "code": code.map(|code| json!({ "createdAt": format_date(&code.created_at) })),
        "waits": {
            "code": wait_json(&waits.code, now),
            "secondStep": second_step,
            "helper": wait_json(&waits.helper, now),
        },
        "strict": {
            "on": strict.on,
            "passkeyOnly": strict.passkey_only,
            "turningOff": off(RequestKind::StrictOff),
            "passkeyOnlyTurningOff": off(RequestKind::PasskeyOnlyOff),
            "policy": policy,
            "organization": organization,
        },
        "helperList": account.helper_list,
        "helperListCounter": account.helper_list_counter,
        "sendsEmail": CONFIG.mail_enabled(),
        "object": "keykeeperRecovery",
    }))
}

/// A change takes the master password typed for it, from a session whose
/// person proved who they are to start it.
pub(in crate::api::core) fn confirm(user: &User, signed_in: &SignInMethod, master_password_hash: &str) -> EmptyResult {
    if !signed_in.proved_who_they_are() {
        err!(PROVE_IT)
    }
    if !user.check_valid_password(master_password_hash) {
        err!("Invalid password")
    }
    Ok(())
}

/// Keeps that this session's device showed `kind` (`DeviceProof`): the
/// cancel email's "sign that device out" takes it as it takes a sign-in's
/// (M2).
pub(in crate::api::core) async fn shown(headers: &Headers, kind: &'static str, conn: &DbConn) {
    DeviceProof::record(&headers.user.uuid, &headers.device.uuid, kind, Utc::now().naive_utc(), conn).await;
}

#[get("/keykeeper/recovery")]
async fn get_settings(headers: Headers, signed_in: SignInMethod, conn: DbConn) -> JsonResult {
    if !signed_in.proved_who_they_are() {
        err!(PROVE_IT)
    }
    Ok(Json(settings_json(&headers.user, &conn).await?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct WaitsData {
    master_password_hash: String,
    /// Whole hours, from none (0) to 90 days; left out, it stays as it is.
    code: Option<WaitHours>,
    second_step: Option<WaitHours>,
    helper: Option<WaitHours>,
}

/// Sets the waits. Raising one takes effect at once; lowering one, only once
/// the old one has passed (`Wait::set`). Each change is told.
#[put("/keykeeper/recovery/waits", data = "<data>")]
pub(super) async fn put_waits(
    data: Json<WaitsData>,
    headers: Headers,
    signed_in: SignInMethod,
    conn: DbConn,
) -> JsonResult {
    let user = &headers.user;
    confirm(user, &signed_in, &data.master_password_hash)?;
    shown(&headers, DeviceProof::PASSWORD, &conn).await;
    let now = Utc::now().naive_utc();
    let (code, second_step, helper) =
        Waits::change(&SignedIn::of(user), data.code, data.second_step, data.helper, now, &conn).await?;
    let mut changed = false;
    for (wait, change) in [(WaitName::Code, code), (WaitName::SecondStep, second_step), (WaitName::Helper, helper)] {
        if change != WaitChange::Unchanged {
            changed = true;
            let notice = RecoveryNotice::WaitChanged {
                wait,
                change,
            };
            notices::send(&user.email, &notice).await;
        }
    }
    if changed {
        notices::tell_devices(user, &conn).await;
    }
    Ok(Json(settings_json(user, &conn).await?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CodeData {
    master_password_hash: String,
    recovery_code_proof_hash: String,
    recovery_code_wrap: String,
}

/// "Make a new recovery code": the old one stops working once this is saved.
#[post("/keykeeper/recovery/code", data = "<data>")]
async fn post_code(data: Json<CodeData>, headers: Headers, signed_in: SignInMethod, conn: DbConn) -> JsonResult {
    let user = &headers.user;
    confirm(user, &signed_in, &data.master_password_hash)?;
    shown(&headers, DeviceProof::PASSWORD, &conn).await;
    let now = Utc::now().naive_utc();
    let Some(code) = RecoveryCode::new(&user.uuid, &data.recovery_code_proof_hash, &data.recovery_code_wrap, now)
    else {
        err!(NOT_A_CODE)
    };
    let by = canceled_by_device(&headers.device.uuid);
    let changed = RecoveryCode::change(&SignedIn::of(user), Some(code), &by, now, &conn).await?;
    let canceled = match changed {
        Ok(changed) => changed.canceled,
        Err(NotMade::Strict | NotMade::Challenge) => err!(NO_CODE_UNDER_STRICT),
    };
    let device = describe_device(headers.device.atype, &headers.device.name);
    let notice = RecoveryNotice::CodeMade {
        device: &device,
    };
    notices::canceled(&user.email, &canceled, CanceledBy::NewCode, None, &conn).await;
    notices::tell(user, &notice, &conn).await;
    Ok(Json(settings_json(user, &conn).await?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConfirmData {
    master_password_hash: String,
}

/// "Turn off the recovery code": its wrap and its proof's hash go.
#[delete("/keykeeper/recovery/code", data = "<data>")]
async fn delete_code(data: Json<ConfirmData>, headers: Headers, signed_in: SignInMethod, conn: DbConn) -> JsonResult {
    let user = &headers.user;
    confirm(user, &signed_in, &data.master_password_hash)?;
    shown(&headers, DeviceProof::PASSWORD, &conn).await;
    let (by, now) = (canceled_by_device(&headers.device.uuid), Utc::now().naive_utc());
    if let Ok(done) = RecoveryCode::change(&SignedIn::of(user), None, &by, now, &conn).await? {
        let device = describe_device(headers.device.atype, &headers.device.name);
        notices::canceled(&user.email, &done.canceled, CanceledBy::NewCode, None, &conn).await;
        if done.changed {
            let notice = RecoveryNotice::CodeTurnedOff {
                device: &device,
            };
            notices::tell(user, &notice, &conn).await;
        } else if !done.canceled.is_empty() {
            notices::tell_devices(user, &conn).await;
        }
    }
    Ok(Json(settings_json(user, &conn).await?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct StrictData {
    master_password_hash: String,
    /// "Only a passkey or security key".
    #[serde(default)]
    passkey_only: bool,
    /// That key's answer, for ticking it. Without one, the answer asks for it
    /// as a sign-in does.
    two_factor_token: Option<String>,
}

pub(super) fn confirm_strict(user: &User, signed_in: &SignInMethod, master_password_hash: &str) -> EmptyResult {
    if !signed_in.used_master_password() {
        err!(MASTER_PASSWORD_SESSION)
    }
    confirm(user, signed_in, master_password_hash)
}

/// Turns Strict on, at once (D54), and with `passkeyOnly` its tick for only a
/// passkey or security key, which takes one that's registered, used now.
#[put("/keykeeper/recovery/strict", data = "<data>")]
pub(super) async fn put_strict(
    data: Json<StrictData>,
    headers: Headers,
    signed_in: SignInMethod,
    conn: DbConn,
) -> JsonResult {
    let user = &headers.user;
    confirm_strict(user, &signed_in, &data.master_password_hash)?;
    shown(&headers, DeviceProof::PASSWORD, &conn).await;
    if let StrictPolicy::Off(org) = policy_of(&user.uuid, &conn).await? {
        err!(format!("{org}'s policy keeps Strict off."))
    }
    let before = Strict::of(&user.uuid, &conn).await?;
    if data.passkey_only && !before.passkey_only {
        let webauthn = TwoFactorType::Webauthn as i32;
        // Checked again under the account's lock as the tick is saved, which
        // a removal of the last key holds too (keykeeper_recovery_steps).
        if !second_steps(&user.uuid, &conn).await.counting.iter().any(|(provider, _)| *provider == webauthn) {
            err!(ADD_A_KEY_FIRST)
        }
        let Some(token) = data.two_factor_token.as_deref().filter(|t| !t.trim().is_empty()) else {
            let asked = second_step_asked(user, &[webauthn], ChallengeFor::SignIn, &conn).await?;
            err_json!(asked, "Strict's passkey tick: no key used")
        };
        webauthn::validate_webauthn_login(&user.uuid, token, &conn).await?;
        shown(&headers, DeviceProof::SECOND_STEP, &conn).await;
    }
    let device = describe_device(headers.device.atype, &headers.device.name);
    let now = Utc::now().naive_utc();
    let by = canceled_by_device(&headers.device.uuid);
    let signed_in = SignedIn::of(user);
    let turned =
        AccountRecovery::turn_strict_on_as(&user.uuid, Some(&signed_in), data.passkey_only, &by, now, &conn).await?;
    if turned.newly || turned.ticked {
        let notice = RecoveryNotice::StrictOn {
            device: &device,
        };
        notices::tell(user, &notice, &conn).await;
        // Its notice says nothing of a vault key already handed over: what
        // was canceled after its release says so.
        notices::canceled(&user.email, &turned.after_release(), CanceledBy::Device(&device), None, &conn).await;
    } else if !turned.canceled.is_empty() {
        notices::canceled(&user.email, &turned.canceled, CanceledBy::Device(&device), None, &conn).await;
        notices::tell_devices(user, &conn).await;
    }
    Ok(Json(settings_json(user, &conn).await?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct StrictOffData {
    master_password_hash: String,
    /// Only the tick for only a passkey or security key, not Strict itself.
    #[serde(default)]
    passkey_only: bool,
}

/// Starts turning Strict, or only its passkey tick, off: a request that waits
/// 7 days, with the notices and Cancel every wait has.
#[post("/keykeeper/recovery/strict/off", data = "<data>")]
pub(super) async fn strict_off(
    data: Json<StrictOffData>,
    headers: Headers,
    signed_in: SignInMethod,
    conn: DbConn,
) -> JsonResult {
    let user = &headers.user;
    confirm_strict(user, &signed_in, &data.master_password_hash)?;
    let kind = if data.passkey_only {
        RequestKind::PasskeyOnlyOff
    } else {
        RequestKind::StrictOff
    };
    if kind == RequestKind::StrictOff
        && let StrictPolicy::On(org) = policy_of(&user.uuid, &conn).await?
    {
        err!(format!("{org}'s policy keeps Strict on."))
    }
    start_turning_off(user, kind, &headers, &conn).await?;
    Ok(Json(settings_json(user, &conn).await?))
}

// ---------------------------------------------------------------------------
// The second step's check-up.

/// Whether "Check your second step still works" is due: a week after it was
/// set up, if nothing has used it since, for someone with a method that can be
/// checked here.
#[get("/keykeeper/two-step-checkup")]
async fn check_up_due(headers: Headers, conn: DbConn) -> JsonResult {
    let user = &headers.user.uuid;
    let providers = second_steps(user, &conn).await.checkable();
    let due = !providers.is_empty()
        && AccountRecovery::find(user, &conn).await?.is_some_and(|a| a.second_step_due(Utc::now().naive_utc()));
    Ok(Json(json!({
        "due": due,
        "providers": providers,
        "object": "keykeeperTwoStepCheckup",
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CheckUpData {
    pub(super) two_factor_provider: Option<i32>,
    pub(super) two_factor_token: Option<String>,
}

/// "Check it": a code from the authenticator app, or a touch of the key,
/// checked as a sign-in would. Without one, the answer asks for it as a
/// sign-in does, with a security key's challenge. Any session may ask, so the
/// challenge is kept apart from the one a sign-in or a recovery waits on.
#[post("/keykeeper/two-step-checkup", data = "<data>")]
pub(super) async fn check_up(data: Json<CheckUpData>, headers: Headers, conn: DbConn) -> JsonResult {
    let user = &headers.user;
    ratelimit::check_limit_recovery_call(RecoveryCall::CheckUp, &user.uuid.to_string())?;
    let steps = second_steps(&user.uuid, &conn).await;
    let providers = steps.checkable();
    let token = data.two_factor_token.as_deref().filter(|t| !t.trim().is_empty());
    let (Some(provider), Some(token)) = (data.two_factor_provider.filter(|p| providers.contains(p)), token) else {
        err_json!(
            second_step_asked(user, &providers, ChallengeFor::CheckUp, &conn).await?,
            "Two-step check-up: nothing to check"
        )
    };
    let secret = steps.data_of(provider).unwrap_or_default();
    let checked = match TwoFactorType::from_i32(provider) {
        Some(TwoFactorType::Authenticator) => {
            authenticator::validate_totp_code_str(&user.uuid, token, secret, &headers.ip, &conn).await
        }
        Some(TwoFactorType::Webauthn) => {
            webauthn::check_webauthn_answer(&user.uuid, token, ChallengeFor::CheckUp, &conn).await
        }
        Some(TwoFactorType::YubiKey) => yubikey::validate_yubikey_login(token, secret).await,
        _ => err!("Invalid two factor provider"),
    };
    let works = checked.is_ok();
    if works {
        super::second_step_worked(&user.uuid, provider, &conn).await;
        // An authenticator app's code or a security key: one that counts.
        if [TwoFactorType::Authenticator as i32, TwoFactorType::Webauthn as i32].contains(&provider) {
            shown(&headers, DeviceProof::SECOND_STEP, &conn).await;
        }
    }
    Ok(Json(json!({ "works": works, "object": "keykeeperTwoStepCheckup" })))
}
