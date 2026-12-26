// Keykeeper: getting back into a personal account, its first part (DESIGN.md,
// "Getting back into a personal account", in the meta repo): the recovery
// code's grant and finishing it, a lost second step, the code, the waits, and
// Strict in Settings, the notices and Cancel, the emailed delete's wait, the
// user key's signing key, and the second step's check-up. What the server
// keeps is src/db/models/keykeeper_recovery.rs, and the steps that change
// several things at once are keykeeper_recovery_steps.rs beside it.
//
// This file has what they share, and the hooks the rest of the server calls:
// identity.rs, accounts.rs, two_factor, emergency_access.rs, and
// organizations.rs. Sign-in history and resets from a device that still
// unlocks are keykeeper_sign_in_history.rs and keykeeper_unlocked_reset.rs.
//
// With Strict on (D54), each way back is refused where it starts, where its
// wait starts and ends, and where it finishes: the last three read it in the
// transaction that changes the request, under its row's lock.

pub(super) mod clock;
mod deleting;
// The sign-in history and resets from a device that still unlocks use these
// three too.
pub(super) mod finishing;
mod grants;
mod owners;
#[cfg(test)]
pub(super) use grants::helper_email_code;
pub(super) mod notices;
#[cfg(test)]
mod owner_tests;
pub(super) mod settings;
pub(super) mod signing;
#[cfg(test)]
pub(super) mod tests;

use chrono::{TimeDelta, Utc};
use num_traits::FromPrimitive;
use rocket::Route;
use serde_json::Value;

pub(in crate::api::core) use self::settings::{check_strict_policy, check_strict_reach};
pub use self::{
    clock::recovery_job,
    deleting::{LINK_ENDED, delete_link_followed, deleting, send_delete_link},
    grants::{GrantFields, code_grant, helper_grant, lost_second_step},
    settings::apply_strict_policies,
};
pub use crate::db::models::keykeeper_recovery::{CANCELED_BY_EMAIL_CHANGE, CANCELED_BY_PASSWORD_CHANGE};
use crate::{
    CONFIG,
    api::{
        ApiResult, EmptyResult, WS_USERS,
        core::{
            keykeeper_new_device::describe_device,
            keykeeper_two_step::{self, Skipping},
            two_factor::is_twofactor_provider_usable,
        },
    },
    auth::Headers,
    db::{
        DbConn, DbConnInner,
        models::{
            Credentials, Device, DeviceId, MembershipId, SignUpInvitation, SignedIn, TwoFactor, TwoFactorType, User,
            UserId,
            keykeeper_recovery::{
                AccountRecovery, CANCELED_BY_KEY_CHANGE, FLOOR_HOURS, RecoveryCode, RecoveryRequest, RequestKind,
                RequestSecondStep, RequestState, Strict,
            },
            keykeeper_recovery_steps::{DeviceOut, ENDED_DAYS, Ended, KeyChangeRecovery, RequestsAfter, Started},
            sso_hash, sso_random,
        },
    },
    mail::{CanceledBy, RecoveryNotice},
    util::format_date,
};

pub fn routes() -> Vec<Route> {
    let mut routes = grants::routes();
    routes.append(&mut finishing::routes());
    routes.append(&mut notices::routes());
    routes.append(&mut settings::routes());
    routes.append(&mut signing::routes());
    routes
}

/// The one answer to a recovery code that isn't right, an account without
/// one, an account set to Strict, and an email with no account.
const NOT_RIGHT: &str = "That recovery code isn't right.";
pub(crate) const NO_SIGNING_KEY: &str = "This account can't be recovered with its code yet. It needs one unlock with its master password in an up-to-date PassBundle app first.";
pub(super) use crate::db::models::keykeeper_recovery::STRICT_REFUSED;
const NO_CODE_UNDER_STRICT: &str = "This account is set to Strict, so it has no recovery code.";
const NOT_A_CODE: &str = "That isn't a recovery code this server can keep. Update the app, then try again.";
const CANCELED: &str = "This was canceled from one of your devices or your email.";
const TWO_STEP_RESET: &str =
    "An admin reset your two-step login, so this isn't needed any more. Sign in with your master password.";
const ENDED: &str = "This request has ended. Start again.";
const SECOND_STEP_TOO_OFTEN: &str = "Too many wrong second steps. Try again tomorrow.";
pub(super) const NO_EMAIL: &str = "This server can't send email, so these ways back aren't available here. Use your recovery code, or ask whoever runs this server to set up email.";
/// What an account whose request needed email is told once it stops.
const EMAIL_STOPPED: &str = "This server stopped sending email, so helpers and recovering a lost second step are off until it does. Your recovery code still works.";
/// What the admin page says at the top of every page, and the log at start,
/// while email isn't set up (R5, M11).
pub const EMAIL_NOT_SET_UP: &str = "Email isn't set up, so account recovery is limited. Nobody can name or ask a helper or recover a lost second step, and the recovery code works without its emailed code. Set up email (the SMTP settings) to turn these on.";
/// What deleting the last passkey says while Strict's tick is on.
pub const LAST_KEY_STAYS: &str = "Only a passkey or security key is on, so your last one can't be removed. Turn that off first in Settings, Getting back in, which takes 7 days.";
/// What signing in with a personal API key says then.
const NO_API_KEY: &str = "This account takes only a passkey or security key, so its API key can't sign in.";
/// What "Make a new recovery code" under two-step login says then.
pub const NO_TWO_STEP_CODE: &str = "Only a passkey or security key is on, so there's no two-step recovery code.";

/// Whether this server sends email, which some ways back rest on (R5). A unit
/// test's sends none, unless the test says it does.
pub(super) fn sends_email() -> bool {
    #[cfg(test)]
    if let Ok(sends) = tests::SENDS_EMAIL.try_with(|sends| *sends) {
        return sends;
    }
    CONFIG.mail_enabled()
}

/// A request that rests on email doesn't go on while the server sends none,
/// even before the job cancels it: the same check the job makes
/// (`RecoveryRequest::needs_email`), so the two never disagree.
pub(super) fn email_still_sent(request: &RecoveryRequest) -> EmptyResult {
    if !sends_email() && request.needs_email() {
        err!(EMAIL_STOPPED)
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Second steps.

/// An account's two-step methods, as the ways back count them (H-D).
pub struct SecondSteps {
    /// Each method that's on and this server can use: its provider and what
    /// it keeps.
    usable: Vec<(i32, String)>,
    /// Those that count here: an authenticator app, and a security key or
    /// passkey with a key left. Not email codes, YubiKey OTP, or anyone's
    /// Duo, which a taken mailbox or a SIM swap may pass.
    pub counting: Vec<(i32, String)>,
    on: bool,
}

impl SecondSteps {
    /// Whether the account has no two-step login at all.
    pub fn none(&self) -> bool {
        !self.on
    }

    /// The methods the check-up can check by themselves.
    pub fn checkable(&self) -> Vec<i32> {
        let kinds =
            [TwoFactorType::Authenticator as i32, TwoFactorType::Webauthn as i32, TwoFactorType::YubiKey as i32];
        self.usable.iter().map(|(provider, _)| *provider).filter(|provider| kinds.contains(provider)).collect()
    }

    pub fn data_of(&self, provider: i32) -> Option<&str> {
        self.usable.iter().find(|(p, _)| *p == provider).map(|(_, data)| data.as_str())
    }
}

pub async fn second_steps(user: &UserId, conn: &DbConn) -> SecondSteps {
    SecondSteps::of(TwoFactor::find_by_user(user, conn).await)
}

/// `second_steps`, read in the caller's transaction (a finish's check of
/// two-step login's rule under its locks, `rule_refuses_in`).
fn second_steps_in(user: &UserId, conn: &mut DbConnInner) -> diesel::QueryResult<SecondSteps> {
    use crate::db::schema::twofactor;
    use diesel::prelude::*;
    let methods = twofactor::table
        .filter(twofactor::user_uuid.eq(user))
        .filter(twofactor::atype.lt(1000))
        .load::<TwoFactor>(conn)?;
    Ok(SecondSteps::of(methods))
}

impl SecondSteps {
    /// From the account's methods, as they're kept.
    fn of(methods: Vec<TwoFactor>) -> Self {
        let methods: Vec<TwoFactor> = methods.into_iter().filter(|method| method.enabled).collect();
        let on = !methods.is_empty();
        let has_keys = |data: &str| serde_json::from_str::<Vec<Value>>(data).is_ok_and(|keys| !keys.is_empty());
        let usable: Vec<(i32, String)> = methods
            .into_iter()
            .filter(|method| match TwoFactorType::from_i32(method.atype) {
                Some(TwoFactorType::Webauthn) => {
                    is_twofactor_provider_usable(&TwoFactorType::Webauthn, None) && has_keys(&method.data)
                }
                Some(provider) => is_twofactor_provider_usable(&provider, Some(&method.data)),
                None => false,
            })
            .map(|method| (method.atype, method.data))
            .collect();
        let counts = [TwoFactorType::Authenticator as i32, TwoFactorType::Webauthn as i32];
        Self {
            counting: usable.iter().filter(|(provider, _)| counts.contains(provider)).cloned().collect(),
            usable,
            on,
        }
    }
}

/// Whether a request's path skips a second step that a two-step rule may
/// require (R2): a lost second step; a helper's request that didn't pass a
/// security key or passkey or an authenticator app; and a recovery code's
/// that ends with two-step login off while the account has a method that
/// counts here. Someone with none that counts, such as an admin whose only
/// method is Duo, skips nothing: they set one up at their next sign-in.
fn skips_a_second_step(request: &RecoveryRequest, steps: &SecondSteps) -> bool {
    match request.kind() {
        Some(RequestKind::SecondStep) => true,
        Some(RequestKind::Helper) => {
            !matches!(request.second_step(), Some(RequestSecondStep::SecurityKey | RequestSecondStep::Authenticator))
        }
        Some(RequestKind::Code) => request.ends_two_step() && !steps.counting.is_empty(),
        _ => false,
    }
}

/// Two-step login's rule (R2), checked again as a recovery that skips a
/// second step is saved: in the caller's transaction, which holds the
/// request's lock (and, finishing, the account's), with the person's
/// organizations, MSPs, and memberships locked `FOR SHARE` first
/// (keykeeper_two_step, `lock_rules_in`), so a change of the rule, which
/// holds its organization or MSP `FOR NO KEY UPDATE`, or of their role at
/// that moment is waited for and seen, or waits for this. What a refusal
/// says, or None. The checks before it, which go before any notice, stay:
/// this is the one that decides.
pub(crate) fn rule_refuses_in(
    request: &RecoveryRequest,
    conn: &mut DbConnInner,
) -> diesel::QueryResult<Option<String>> {
    let steps = second_steps_in(&request.user_uuid, conn)?;
    if !skips_a_second_step(request, &steps) {
        return Ok(None);
    }
    keykeeper_two_step::lock_rules_in(&request.user_uuid, conn)?;
    let skipping = keykeeper_two_step::skipping_in(&request.user_uuid, conn)?;
    Ok((!lets_skip(&skipping, request.open_to_owners()))
        .then(|| keykeeper_two_step::cannot_be_skipped(&skipping.names())))
}

/// Whether two-step login's rule lets a way back that skips a second step go
/// on: where no rule covers its person, or only those of organizations they
/// own themselves do and it's a way that's open to owners (`open_to_owners`;
/// DESIGN.md, "People a two-step rule covers").
fn lets_skip(skipping: &Skipping, open_to_owners: bool) -> bool {
    match skipping {
        Skipping::NoRule => true,
        Skipping::OwnRules(_) => open_to_owners,
        Skipping::Refused(_) => false,
    }
}

/// Two-step login's rule (R2), read again as the wait of a lost second step
/// starts, in the caller's transaction, which holds the request's lock and
/// the account's, with what decides it locked as `rule_refuses_in` does. The
/// least hours it waits (7 days for an organization's own owner, none
/// otherwise), or what a refusal says. Any other request: none.
pub(crate) fn rule_at_start_in(
    request: &RecoveryRequest,
    conn: &mut DbConnInner,
) -> diesel::QueryResult<Result<i32, String>> {
    if !request.lost_second_step() {
        return Ok(Ok(0));
    }
    keykeeper_two_step::lock_rules_in(&request.user_uuid, conn)?;
    Ok(match keykeeper_two_step::skipping_in(&request.user_uuid, conn)? {
        Skipping::NoRule => Ok(0),
        Skipping::OwnRules(_) => Ok(FLOOR_HOURS),
        Skipping::Refused(names) => Err(keykeeper_two_step::cannot_be_skipped(&names)),
    })
}

/// Whether two-step login takes only a passkey or security key (D54's tick),
/// for an account that has one. Without any (an organization's admin reset
/// the account's two-step login), there's nothing it could take, and the
/// person sets a method up again as anyone does.
pub async fn passkey_only(user: &UserId, conn: &DbConn) -> ApiResult<bool> {
    let webauthn = TwoFactorType::Webauthn as i32;
    Ok(Strict::of(user, conn).await?.passkey_only
        && TwoFactor::find_by_user(user, conn).await.iter().any(|method| {
            method.enabled
                && method.atype == webauthn
                && serde_json::from_str::<Vec<Value>>(&method.data).is_ok_and(|keys| !keys.is_empty())
        }))
}

/// A personal API key signs in without the second step, so with Strict's tick
/// for only a passkey or security key it doesn't sign in at all.
pub async fn check_api_key(user: &User, conn: &DbConn) -> EmptyResult {
    if Strict::of(&user.uuid, conn).await?.passkey_only {
        err!(NO_API_KEY)
    }
    Ok(())
}

/// A second step was set up: its check-up comes a week later, if nothing has
/// used it since.
pub async fn second_step_set_up(user: &UserId, conn: &DbConn) {
    if let Err(e) = AccountRecovery::second_step_set_up(user, Utc::now().naive_utc(), conn).await {
        error!("{e:#?}");
    }
}

/// A second step worked at a sign-in, with `provider`: the check-up keeps
/// when it last did (DESIGN.md, "Two-step login at sign-up"). A remembered
/// device or the two-step recovery code isn't the second step working.
pub async fn second_step_worked(user: &UserId, provider: i32, conn: &DbConn) {
    if [TwoFactorType::Remember as i32, TwoFactorType::RecoveryCode as i32].contains(&provider) {
        return;
    }
    if let Err(e) = AccountRecovery::second_step_worked(user, Utc::now().naive_utc(), conn).await {
        error!("{e:#?}");
    }
}

// ---------------------------------------------------------------------------
// Hooks.

/// What a sign-in's answer carries for getting back in: the account's latest
/// finished recovery (`KeykeeperRecovered`), so a device whose session it
/// ended can say "Your account was recovered on <device> at <time>.", and
/// answer it with "This wasn't me" (keykeeper_sign_in_history.rs).
pub async fn put_in_sign_in(answer: &mut Value, user: &User, conn: &DbConn) {
    let since = Utc::now().naive_utc() - TimeDelta::days(ENDED_DAYS);
    let requests = match RecoveryRequest::find_by_user(&user.uuid, conn).await {
        Ok(requests) => requests,
        Err(e) => {
            error!("Error reading the latest recovery of {}: {e:#?}", user.uuid);
            return;
        }
    };
    let latest = requests
        .iter()
        .filter(|r| r.state() == Some(RequestState::Done) && r.kind().is_some_and(RequestKind::is_recovery))
        .filter_map(|r| r.finished_at.filter(|at| *at > since).map(|at| (at, r)))
        .max_by_key(|(at, _)| *at);
    if let Some((at, request)) = latest {
        answer["KeykeeperRecovered"] = json!({
            "Id": request.uuid,
            "Kind": request.kind,
            "Device": notices::device_of(request),
            "DeviceIdentifier": request.device_uuid,
            "At": format_date(&at),
            // Whether this device may answer it with "This wasn't me": not
            // once the account's sessions ended after it.
            "MayAnswer": request.not_me_open,
        });
    }
}

/// What a personal sign-up carries (DESIGN.md, "What the server stores and
/// answers", Sign-up): its recovery code's proof hash and wrap, or Strict
/// chosen instead (D54). Neither, until the clients that make them have
/// shipped (W4-1).
pub enum SignUp {
    Code {
        proof_hash: String,
        wrap: String,
    },
    Strict,
    Neither,
}

impl SignUp {
    /// Checked before the sign-up spends anything, its invitation included.
    pub fn check(proof_hash: Option<&str>, wrap: Option<&str>, strict: bool) -> ApiResult<Self> {
        match (proof_hash, wrap, strict) {
            (None, None, true) => Ok(Self::Strict),
            (_, _, true) => err!(NO_CODE_UNDER_STRICT),
            (None, None, false) => Ok(Self::Neither),
            (Some(proof_hash), Some(wrap), false) => {
                let nobody = UserId::from(String::new());
                if RecoveryCode::new(&nobody, proof_hash, wrap, Utc::now().naive_utc()).is_none() {
                    err!(NOT_A_CODE)
                }
                Ok(Self::Code {
                    proof_hash: proof_hash.to_owned(),
                    wrap: wrap.to_owned(),
                })
            }
            _ => err!(NOT_A_CODE),
        }
    }
}

/// Makes a personal account, with what its sign-up carried, in one
/// transaction: someone whose sign-up went through has the recovery code they
/// wrote down, or is set to Strict, and one that didn't left no account
/// behind. A new account is added (`User::create_with`); one an invitation
/// made, as `read` was, is set up (`User::save_with`), never brought back if
/// it was deleted meanwhile.
/// With an organization's invitation, which one it was is saved with it too
/// (`SignUpInvitation`).
pub async fn sign_up(
    user: &mut User,
    read: Option<&Credentials>,
    recovery: SignUp,
    invitation: Option<MembershipId>,
    conn: &DbConn,
) -> EmptyResult {
    let writes = SignUpWrites::of(user, recovery)?;
    let also = move |user: &User, conn: &mut DbConnInner| {
        writes.write(user, conn)?;
        invitation.map_or(Ok(()), |id| SignUpInvitation::record(&id, conn))
    };
    match read {
        Some(read) => user.save_with(read, true, conn, also).await,
        None => user.create_with(conn, also).await,
    }
}

/// What a sign-up writes besides the account, in the account's transaction:
/// its recovery code, or Strict. `sign_up`'s, and a family's sign-up with its
/// invite link, which saves the account with its place in the family
/// (keykeeper_family_link).
pub struct SignUpWrites {
    recovery: SignUp,
    code: Option<RecoveryCode>,
    now: chrono::NaiveDateTime,
}

impl SignUpWrites {
    /// Checked before anything is written.
    pub fn of(user: &User, recovery: SignUp) -> ApiResult<Self> {
        let now = Utc::now().naive_utc();
        let code = match &recovery {
            SignUp::Neither | SignUp::Strict => None,
            SignUp::Code {
                proof_hash,
                wrap,
            } => {
                let code = RecoveryCode::new(&user.uuid, proof_hash, wrap, now);
                if code.is_none() {
                    err!(NOT_A_CODE)
                }
                code
            }
        };
        Ok(Self {
            recovery,
            code,
            now,
        })
    }

    /// The writes, once the account is.
    pub fn write(self, user: &User, conn: &mut DbConnInner) -> diesel::QueryResult<()> {
        match (self.recovery, self.code) {
            (SignUp::Strict, _) => {
                AccountRecovery::turn_strict_on_locked(&user.uuid, false, "sign-up", self.now, conn).map(drop)
            }
            (_, Some(code)) => code.write(conn),
            _ => Ok(()),
        }
    }
}

/// The account's master password was changed, and the requests it canceled
/// in the same transaction (L3, `User::save_canceling`) are told.
pub async fn password_changed(user: &User, canceled: &[RecoveryRequest], conn: &DbConn) {
    notices::canceled(&user.email, canceled, CanceledBy::PasswordChange, None, conn).await;
}

/// An organization's `admin` reset the account's two-step login alone: the
/// person hears of the requests that canceled, and the organizations that log
/// it, of those and of the ones that no longer skip the second step.
pub async fn two_step_reset(user: &User, admin: &User, requests: &RequestsAfter, conn: &DbConn) {
    notices::tell_canceled(&user.email, &requests.canceled, CanceledBy::TwoStepReset(admin.display_name()), None).await;
    for request in requests.canceled.iter().chain(&requests.kept) {
        owners::canceled(request, &admin.uuid, conn).await;
    }
}

/// The account's KDF settings were changed from `device`, with the master
/// password typed for it, which cancels every request as a new one does
/// (`User::save_canceling`): whoever did it doesn't need a way back in.
pub async fn kdf_changed(user: &User, device: &Device, canceled: &[RecoveryRequest], conn: &DbConn) {
    let device = describe_device(device.atype, &device.name);
    notices::canceled(&user.email, canceled, CanceledBy::Device(&device), None, conn).await;
}

/// The account's email was changed from `old_email`, and both addresses are
/// told of the requests it canceled in the same transaction.
pub async fn email_changed(user: &User, old_email: &str, canceled: &[RecoveryRequest], conn: &DbConn) {
    notices::tell_canceled(old_email, canceled, CanceledBy::EmailChange, None).await;
    notices::canceled(&user.email, canceled, CanceledBy::EmailChange, None, conn).await;
}

/// What a key change carries for getting back in (DESIGN.md, "A key change
/// makes a new code" and "The user key's signing key"), under
/// `keykeeperRecovery`: the new code's proof hash and wrap under the new user
/// key, and the new signing public key with its `register` signature over a
/// challenge this device asked for.
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct KeyChangeData {
    recovery_code_proof_hash: Option<String>,
    recovery_code_wrap: Option<String>,
    signing_key: Option<String>,
    challenge: Option<String>,
    signature: Option<String>,
    helper_list: Option<String>,
    helper_list_counter: Option<i64>,
}

/// Checks what a key change carries for getting back in, before anything of
/// it is saved. Without a new code or a new signing key, the account's old
/// ones go in the same transaction, until W4-1 refuses such a change.
pub async fn key_change(data: &KeyChangeData, headers: &Headers, conn: &DbConn) -> ApiResult<KeyChangeRecovery> {
    let user = &headers.user.uuid;
    let code = match (&data.recovery_code_proof_hash, &data.recovery_code_wrap) {
        (None, None) => None,
        _ if Strict::of(user, conn).await?.on => err!(NO_CODE_UNDER_STRICT),
        (Some(proof_hash), Some(wrap)) => {
            let code = RecoveryCode::new(user, proof_hash, wrap, Utc::now().naive_utc());
            if code.is_none() {
                err!(NOT_A_CODE)
            }
            code
        }
        _ => err!(NOT_A_CODE),
    };
    let signing_key = match (&data.signing_key, &data.challenge, &data.signature) {
        (None, None, None) => None,
        (Some(key), Some(challenge), Some(signature)) => {
            let key = signing::registered_key(user, key, challenge, signature)?;
            Some((key, headers.device.uuid.clone(), challenge.clone()))
        }
        _ => err!("The new key that confirms recoveries has to come with its challenge and signature."),
    };
    let helper_list = match (&data.helper_list, data.helper_list_counter) {
        (None, None) => None,
        (Some(sealed), Some(counter)) => Some(crate::db::models::keykeeper_recovery_helpers::List {
            sealed: crate::api::core::keykeeper_recovery_helpers::type_two(sealed.clone())?,
            counter,
        }),
        _ => err!("Your helper list and its counter have to come together."),
    };
    Ok(KeyChangeRecovery {
        code,
        signing_key,
        helper_list,
    })
}

/// What's told once a key change is saved, read before it.
pub struct KeyChangeNotices {
    open: Vec<String>,
    code_stops: bool,
}

impl KeyChangeNotices {
    pub async fn before(user: &User, recovery: &KeyChangeRecovery, conn: &DbConn) -> ApiResult<Self> {
        let open = RecoveryRequest::find_by_user(&user.uuid, conn).await?;
        Ok(Self {
            open: open.into_iter().filter(|r| r.state().is_some_and(RequestState::is_open)).map(|r| r.uuid).collect(),
            code_stops: recovery.code.is_none() && RecoveryCode::find(&user.uuid, conn).await?.is_some(),
        })
    }

    pub async fn send(self, user: &User, conn: &DbConn) {
        for id in &self.open {
            if let Ok(Some(request)) = RecoveryRequest::find(id, conn).await
                && request.canceled_by.as_deref() == Some(CANCELED_BY_KEY_CHANGE)
            {
                notices::canceled(&user.email, &[request], CanceledBy::KeyChange, None, conn).await;
            }
        }
        if self.code_stops {
            notices::send(&user.email, &RecoveryNotice::CodeStopped).await;
        }
    }
}

/// Starts turning Strict, or its passkey tick, off from this session. One
/// already on its way stays as it is.
async fn start_turning_off(user: &User, kind: RequestKind, headers: &Headers, conn: &DbConn) -> EmptyResult {
    let now = Utc::now().naive_utc();
    let token = sso_random();
    let ip = headers.ip.ip.to_string();
    let request = RecoveryRequest::new(&user.uuid, kind, RequestState::Email, Some(&headers.device), &ip, now);
    match request.start_now_as(&SignedIn::of(&headers.user), sso_hash(&token), now, conn).await? {
        Started::Waiting(request) => notices::started(user, &request, &token, conn).await,
        Started::TooMany => {}
        Started::Strict | Started::Gone => err!("That isn't on."),
    }
    Ok(())
}

/// A device of the account was signed out: from the sign-in history's "Sign
/// out this device" (which a device uses to sign itself out too). It goes,
/// with its session, and every request it started that hasn't ended is
/// canceled and told (M1); a reset from a device that still unlocks is saved
/// at its end only while its device's session is alive.
pub async fn sign_device_out(user: &User, device: &DeviceId, conn: &DbConn) -> EmptyResult {
    let now = Utc::now().naive_utc();
    let ended = match RecoveryRequest::sign_device_out(&user.uuid, device, None, now, conn).await? {
        DeviceOut::SignedOut(ended) => ended,
        DeviceOut::ProvedItself | DeviceOut::Strict | DeviceOut::LinkUsed => Ended::default(),
    };
    crate::api::core::forget_reload_keys(&user.uuid);
    notices::canceled(&user.email, &ended.canceled, CanceledBy::SignOut, None, conn).await;
    // Every open app of the account syncs, the one signed out among them, which
    // is refused and signs itself out, so a lost phone that's still unlocked
    // stops showing the vault.
    notices::tell_devices(user, conn).await;
    // Then the open connections of the devices signed out close, once they've
    // heard it: nothing more reaches them.
    WS_USERS.close_devices(&user.uuid, &ended.devices);
    Ok(())
}
