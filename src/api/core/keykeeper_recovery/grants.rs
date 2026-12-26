// Keykeeper: getting back in on the token endpoint (DESIGN.md, "Using it" and
// "A lost second step", in the meta repo): the recovery code's grant, and the
// password grant with a lost second step. Each step is answered there, so the
// second step works as it does at sign-in: a 400 that says what's next, until
// a right code's wait has ended, which answers 200 with a recovery session.
//
// Until the recovery code's proof checks out, every answer is the same, after
// the same work: an email with no account, an account without a code or set to
// Strict, and a wrong code. Nothing is sent by email before then.

use chrono::{NaiveDateTime, Utc};
use rocket::{Route, serde::json::Json};
use serde_json::Value;

use super::{
    CANCELED, EMAIL_STOPPED, ENDED, NO_EMAIL, NO_SIGNING_KEY, NOT_RIGHT, SECOND_STEP_TOO_OFTEN, STRICT_REFUSED,
    TWO_STEP_RESET, lets_skip, notices, second_steps, sends_email,
};
use crate::{
    api::{
        ApiResult, EmptyResult, JsonResult, WS_USERS,
        core::{
            keykeeper_two_step, log_user_event,
            two_factor::{
                authenticator,
                email::obscure_email,
                enforce_2fa_policy,
                webauthn::{self, ChallengeFor},
            },
        },
        identity_master_password_policy,
    },
    auth::ClientIp,
    crypto,
    db::{
        DbConn,
        models::{
            Device, DeviceId, EventType, KnownDeviceToken, TwoFactorType, User, UserId,
            keykeeper_recovery::{
                AccountRecovery, CANCELED_BY_NO_EMAIL, CANCELED_BY_TWO_STEP_RESET, MAX_SECOND_STEP_MISSES_PER_DAY,
                RecoveryAttempts, RecoveryCode, RecoveryRequest, RequestKind, RequestSecondStep, RequestState, Strict,
            },
            keykeeper_recovery_steps::{CodeEntered, CodeReleased, EmailAsked, Finished, Started},
            sso_hash, sso_random,
        },
    },
    mail::{self, RecoveryNotice},
    ratelimit::{self, RecoveryCall},
    util::{format_date, get_uuid},
};

pub fn routes() -> Vec<Route> {
    routes![status]
}

/// What the token endpoint takes for getting back in (DESIGN.md, "Using it",
/// "A lost second step"), as identity.rs reads its form.
pub struct GrantFields<'a> {
    pub username: Option<&'a str>,
    pub device_identifier: Option<&'a DeviceId>,
    pub device_type: Option<&'a str>,
    pub device_name: Option<&'a str>,
    pub two_factor_provider: Option<i32>,
    pub two_factor_token: Option<&'a str>,
    /// `keykeeperRecoveryProof`: the recovery code's proof, in standard
    /// base64.
    pub proof: Option<&'a str>,
    /// `keykeeperRecoveryId`, `keykeeperRecoveryToken`: the request, and the
    /// asking device's token for it.
    pub request_key: Option<&'a str>,
    pub commitment: Option<&'a str>,
    pub request_id: Option<&'a str>,
    pub request_token: Option<&'a str>,
    /// `keykeeperRecoveryEmailCode`: its code by email.
    pub email_code: Option<&'a str>,
    /// `keykeeperLostSecondStep`: "start" begins a lost second step's request
    /// on the password grant, and on the recovery code's grant says "I lost my
    /// second step too" (L-k).
    pub lost_second_step: Option<&'a str>,
}

impl GrantFields<'_> {
    fn lost_second_step(&self) -> bool {
        self.lost_second_step == Some("start")
    }
}

const EMAIL_CODE_DIGITS: u8 = 8;

/// The device that asks, as its sign-in would name it.
struct AskingDevice {
    id: DeviceId,
    atype: i32,
    name: String,
}

impl AskingDevice {
    fn of(fields: &GrantFields<'_>) -> ApiResult<Self> {
        let (Some(id), Some(name)) = (fields.device_identifier, fields.device_name) else {
            err!("device_identifier and device_name cannot be blank")
        };
        if !id.is_well_formed() {
            err!("device_identifier isn't one")
        }
        Ok(Self {
            id: id.clone(),
            // As at sign-in, 14 ("Unknown Browser") for one that isn't a number.
            atype: fields.device_type.and_then(|t| t.trim().parse().ok()).unwrap_or(14),
            name: name.to_owned(),
        })
    }

    fn started(&self, request: &RecoveryRequest) -> bool {
        request.device_uuid.as_ref() == Some(&self.id) && request.device_type == Some(self.atype)
    }
}

/// A step's answer: a 400 as a sign-in's two-step login gives, with where the
/// request is.
fn stage(message: &str, recovery: &Value, log: &str) -> JsonResult {
    err_json!(
        json!({
            "error": "invalid_grant",
            "error_description": message,
            "ErrorModel": { "Message": message, "Object": "error" },
            "KeykeeperRecovery": recovery,
        }),
        log.to_owned()
    )
}

/// The wait has started, and ends at `endsAt`. `token` goes with it where no
/// code by email came first.
fn waiting_stage(request: &RecoveryRequest, token: Option<&str>) -> JsonResult {
    let mut recovery = json!({
        "id": request.uuid,
        "kind": request.kind,
        "stage": "waiting",
        "startedAt": request.started_at.as_ref().map(format_date),
        "endsAt": request.ends_at.as_ref().map(format_date),
        "endsTwoStep": request.ends_two_step(),
    });
    if let Some(token) = token {
        recovery["token"] = json!(token);
    }
    let message = if request.kind() == Some(RequestKind::Helper) && request.approved_at.is_none() {
        "Call one of your helpers and ask them to open PassBundle."
    } else {
        "Your request is waiting. Come back to this device when its wait ends."
    };
    stage(message, &recovery, "Recovery: waiting")
}

/// What a device is told of a request it can't go on with.
fn why_ended(request: &RecoveryRequest) -> &'static str {
    match (request.state(), request.canceled_by.as_deref()) {
        (Some(RequestState::Canceled), Some(crate::db::models::keykeeper_recovery_helpers::requests::DENIED)) => ENDED,
        (Some(RequestState::Canceled), Some(CANCELED_BY_NO_EMAIL)) => EMAIL_STOPPED,
        (Some(RequestState::Canceled), Some(CANCELED_BY_TWO_STEP_RESET)) => TWO_STEP_RESET,
        (Some(RequestState::Canceled), _) => CANCELED,
        _ => ENDED,
    }
}

/// What asks for a second step: the same 400 as a password sign-in gets, with
/// only these methods, and a security key's challenge.
pub async fn second_step_asked(
    user: &User,
    providers: &[i32],
    asked_for: ChallengeFor,
    conn: &DbConn,
) -> ApiResult<Value> {
    let mut asked = json!({});
    for provider in providers {
        asked[provider.to_string()] = if *provider == TwoFactorType::Webauthn as i32 {
            webauthn::webauthn_challenge(&user.uuid, asked_for, conn).await?.0
        } else {
            Value::Null
        };
    }
    Ok(json!({
        "message": "Two factor required.",
        "error": "invalid_grant",
        "error_description": "Two factor required.",
        "TwoFactorProviders": providers.iter().map(ToString::to_string).collect::<Vec<String>>(),
        "TwoFactorProviders2": asked,
        "MasterPasswordPolicy": identity_master_password_policy(user, conn).await,
    }))
}

/// Sends a request's code by email. One that can't be sent isn't counted.
async fn send_code(
    user: &User,
    request: &RecoveryRequest,
    code: &str,
    now: NaiveDateTime,
    conn: &DbConn,
) -> EmptyResult {
    let Some(kind) = request.kind() else {
        err!(ENDED)
    };
    let device = notices::device_of(request);
    let notice = RecoveryNotice::EmailCode {
        kind,
        code,
        device: device.as_deref().unwrap_or("a device"),
        ip: &request.ip,
        at: &now,
    };
    if let Err(e) = notices::deliver(&user.email, &notice).await {
        error!("Error sending a recovery request's code by email: {e:#?}");
        // Only this code: one sent since stays good.
        RecoveryRequest::email_code_not_sent(&request.uuid, sso_hash(code), conn).await?;
        err!("The email with your code couldn't be sent. Try again in a few minutes.")
    }
    Ok(())
}

fn email_stage(request: &RecoveryRequest, token: &str, user: &User) -> JsonResult {
    let recovery = json!({
        "id": request.uuid,
        "token": token,
        "kind": request.kind,
        "stage": "email",
        "emailTo": obscure_email(&user.email),
        "expiresAt": request.email_code_expires_at.as_ref().map(format_date),
    });
    stage("Enter the code we sent to your email.", &recovery, "Recovery: a code by email was sent")
}

/// The request's second step is settled: on to its code by email, or, where
/// the server sends none (R5), straight to its wait. `strict` is what's said
/// if the account was set to Strict meanwhile.
async fn after_second_step(
    user: &User,
    request: RecoveryRequest,
    second_step: RequestSecondStep,
    ip: &ClientIp,
    strict: &'static str,
    conn: &DbConn,
) -> JsonResult {
    let now = Utc::now().naive_utc();
    let token = sso_random();
    if !sends_email() {
        let cancel_token = sso_random();
        let started = RecoveryRequest::start_without_email(
            &request.uuid,
            second_step,
            sso_hash(&token),
            sso_hash(&cancel_token),
            now,
            conn,
        );
        let request = wait_started(user, started.await?, &cancel_token, strict, conn).await?;
        return waiting_stage(&request, Some(&token));
    }
    ratelimit::check_limit_recovery_email(&user.uuid, &ip.ip)?;
    let code = crypto::generate_email_token(EMAIL_CODE_DIGITS);
    match request.ask_email_code(second_step, sso_hash(&token), sso_hash(&code), now, conn).await? {
        EmailAsked::Asked(request) => {
            send_code(user, &request, &code, now, conn).await?;
            email_stage(&request, &token, user)
        }
        EmailAsked::Strict => err!(strict),
        EmailAsked::Gone => err!(ENDED),
    }
}

/// A request whose wait started, with its notices sent; or why it didn't.
async fn wait_started(
    user: &User,
    started: Started,
    cancel_token: &str,
    strict: &'static str,
    conn: &DbConn,
) -> ApiResult<RecoveryRequest> {
    match started {
        Started::Waiting(request) => {
            notices::started(user, &request, cancel_token, conn).await;
            Ok(request)
        }
        Started::Strict => err!(strict),
        Started::TooMany => err_code!(
            "Too many requests to get back into this account are waiting. Cancel one from your email or a signed-in device.",
            429
        ),
        Started::Gone => err!(ENDED),
    }
}

/// A request waiting for its code by email goes on: with the code, its wait
/// starts; without one, another code is sent, counted as every one is.
async fn go_on_with_email(
    user: &User,
    request: &RecoveryRequest,
    fields: &GrantFields<'_>,
    token: &str,
    ip: &ClientIp,
    strict: &'static str,
    conn: &DbConn,
) -> JsonResult {
    // The job cancels it at its next run.
    super::email_still_sent(request)?;
    let now = Utc::now().naive_utc();
    let Some(code) = fields.email_code.map(str::trim).filter(|code| !code.is_empty()) else {
        ratelimit::check_limit_recovery_email(&user.uuid, &ip.ip)?;
        let code = crypto::generate_email_token(EMAIL_CODE_DIGITS);
        let Some(request) = RecoveryRequest::another_email_code(&request.uuid, sso_hash(&code), now, conn).await?
        else {
            err_code!("A code was sent three times already. Check your email, or start again later.", 429)
        };
        send_code(user, &request, &code, now, conn).await?;
        return email_stage(&request, token, user);
    };
    let cancel_token = sso_random();
    let entered =
        RecoveryRequest::enter_email_code(&request.uuid, sso_hash(code), sso_hash(&cancel_token), now, conn).await?;
    match entered {
        CodeEntered::Right(started) => {
            let request = wait_started(user, started, &cancel_token, strict, conn).await?;
            waiting_stage(&request, None)
        }
        CodeEntered::Wrong => err!("That code didn't work. Check the email and try again."),
        CodeEntered::Spent => err!("That code can't be used anymore. Ask for another one."),
    }
}

// ---------------------------------------------------------------------------
// The recovery code.

/// `grant_type=keykeeper_recovery_code` (DESIGN.md, "Using it").
pub async fn code_grant(fields: &GrantFields<'_>, ip: &ClientIp, conn: &DbConn) -> JsonResult {
    ratelimit::check_limit_recovery(&ip.ip)?;
    let asking = AskingDevice::of(fields)?;
    match (fields.request_id, fields.request_token) {
        (Some(id), Some(token)) => go_on_with_code(fields, &asking, id, token, ip, conn).await,
        _ => begin_with_code(fields, &asking, ip, conn).await,
    }
}

/// The account whose recovery code this proof is, or the one answer for
/// everything else, after the same reads and the same comparison. An account
/// that can't be looked up is an error, whoever's it is, not a wrong code.
async fn account_of_code(username: &str, proof: &str, conn: &DbConn) -> ApiResult<User> {
    let user = User::try_find_by_mail(username, conn).await?;
    let nobody = UserId::from(get_uuid());
    let id = user.as_ref().map_or(&nobody, |user| &user.uuid);
    let strict = Strict::of(id, conn).await?;
    let kept = RecoveryCode::find(id, conn).await?;
    let has_code = kept.is_some() && !strict.on;
    let right = kept.unwrap_or_else(|| RecoveryCode::nobodys(Utc::now().naive_utc())).proof_matches(proof);
    match user {
        Some(user) if right && has_code => Ok(user),
        _ => err!(NOT_RIGHT),
    }
}

async fn begin_with_code(fields: &GrantFields<'_>, asking: &AskingDevice, ip: &ClientIp, conn: &DbConn) -> JsonResult {
    let (Some(username), Some(proof)) = (fields.username.map(str::trim), fields.proof) else {
        err!("username and keykeeperRecoveryProof cannot be blank")
    };
    ratelimit::check_limit_recovery_account(username, &ip.ip)?;
    let user = account_of_code(username, proof, conn).await?;

    // From here on, whoever asks has the code.
    if !user.enabled {
        err!("This user has been disabled", format!("IP: {}. Username: {}.", ip.ip, user.email))
    }
    if AccountRecovery::find(&user.uuid, conn).await?.and_then(|a| a.signing_key).is_none() {
        err!(NO_SIGNING_KEY)
    }
    let now = Utc::now().naive_utc();
    if RecoveryAttempts::misses_on(&user.uuid, now, conn).await? >= MAX_SECOND_STEP_MISSES_PER_DAY {
        err_code!(SECOND_STEP_TOO_OFTEN, 429)
    }

    let steps = second_steps(&user.uuid, conn).await;
    let without = if steps.none() {
        Some(RequestSecondStep::NoTwoStep)
    } else if steps.counting.is_empty() {
        Some(RequestSecondStep::NotCounted)
    } else if fields.lost_second_step() {
        // "I lost my second step too" rests on the email code, and never
        // skips a second step an organization requires (L-k, R2). The
        // request keeps that it was chosen (`LostToo`).
        may_lose_second_step(&user, RequestKind::Code, false, conn).await?;
        Some(RequestSecondStep::LostToo)
    } else {
        None
    };
    // The device by name only: it isn't one of the account's until it has
    // finished.
    let device = Device::new(asking.id.clone(), user.uuid.clone(), asking.name.clone(), asking.atype);
    let ip_text = ip.ip.to_string();
    let request = RecoveryRequest::asking(&user.uuid, RequestKind::Code, &device, &ip_text, now, conn).await?;
    let second_step = match without {
        Some(second_step) => second_step,
        None => pass_second_step(&user, &request, fields, ip, conn).await?,
    };
    after_second_step(&user, request, second_step, ip, NOT_RIGHT, conn).await
}

/// The ways past a lost second step, on a request of `kind`: not on a server
/// that sends no email (R5), or for someone a two-step rule covers, but for an
/// organization's own owner, who has them all except a helper's (R2).
/// `password_proven`: the person signed in with their master password to ask
/// ("I lost my second step"), not a way back for a forgotten one.
async fn may_lose_second_step(user: &User, kind: RequestKind, password_proven: bool, conn: &DbConn) -> EmptyResult {
    if !sends_email() {
        err!(NO_EMAIL)
    }
    may_skip(&user.uuid, kind != RequestKind::Helper, password_proven, conn).await
}

/// Refuses what skips the second step for someone a two-step rule covers,
/// saying what's left for them (keykeeper_two_step, `cannot_be_skipped_for`),
/// but for an organization's own owner on a way that's `open_to_owners`
/// (`lets_skip`).
async fn may_skip(user: &UserId, open_to_owners: bool, password_proven: bool, conn: &DbConn) -> EmptyResult {
    let skipping = keykeeper_two_step::skipping(user, conn).await?;
    if !lets_skip(&skipping, open_to_owners) {
        err!(keykeeper_two_step::cannot_be_skipped_for(user, &skipping.names(), password_proven, conn).await?)
    }
    Ok(())
}

/// A recovery code's request that got past the second step without one that
/// counts, and so ends with two-step login off, goes on only while no two-step
/// rule covers its person, one that came since it started included (R2,
/// "People a two-step rule covers"), unless it's an organization's own
/// owner's (`open_to_owners`). Someone who has no method that counts here to
/// use instead, such as an admin whose only one is Duo, goes on: they set one
/// up at their next sign-in.
pub(super) async fn may_still_skip(request: &RecoveryRequest, conn: &DbConn) -> EmptyResult {
    if request.kind() == Some(RequestKind::Helper) {
        if !matches!(request.second_step(), Some(RequestSecondStep::SecurityKey | RequestSecondStep::Authenticator)) {
            may_skip(&request.user_uuid, false, false, conn).await?;
        }
        return Ok(());
    }
    if !request.ends_two_step() || second_steps(&request.user_uuid, conn).await.counting.is_empty() {
        return Ok(());
    }
    may_skip(&request.user_uuid, request.open_to_owners(), false, conn).await
}

/// The second step that counts here: an authenticator app's code (provider 0)
/// or a security key or passkey (provider 7), and nothing else, a remembered
/// device's token included (M2). Each try is counted before it's checked, and
/// given back if it was right (M3).
async fn pass_second_step(
    user: &User,
    request: &RecoveryRequest,
    fields: &GrantFields<'_>,
    ip: &ClientIp,
    conn: &DbConn,
) -> ApiResult<RequestSecondStep> {
    let steps = second_steps(&user.uuid, conn).await;
    let token = fields.two_factor_token.filter(|token| !token.trim().is_empty());
    let chosen = fields.two_factor_provider.and_then(|p| steps.counting.iter().find(|(provider, _)| *provider == p));
    let (Some(token), Some((provider, secret))) = (token, chosen) else {
        let providers: Vec<i32> = steps.counting.iter().map(|(provider, _)| *provider).collect();
        let mut asked = second_step_asked(user, &providers, ChallengeFor::SignIn, conn).await?;
        asked["KeykeeperRecovery"] = json!({
            "stage": "second-step",
            "lostSecondStep": match request.kind() {
                Some(kind) => may_lose_second_step(user, kind, false, conn).await.is_ok(),
                None => false,
            },
        });
        err_json!(asked, "Recovery: second step asked for")
    };

    let now = Utc::now().naive_utc();
    let Some(nth) = RecoveryRequest::try_second_step(&request.uuid, now, conn).await? else {
        err_code!(SECOND_STEP_TOO_OFTEN, 429)
    };
    let authenticator_app = *provider == TwoFactorType::Authenticator as i32;
    let checked = if authenticator_app {
        authenticator::validate_totp_code_str(&user.uuid, token, secret, ip, conn).await
    } else {
        webauthn::validate_webauthn_login(&user.uuid, token, conn).await
    };
    if let Err(wrong) = checked {
        let ended = RecoveryRequest::second_step_wrong(&request.uuid, now, conn).await?;
        if nth == 1 && request.kind() == Some(RequestKind::Code) {
            let device = notices::device_of(request);
            let notice = RecoveryNotice::WrongSecondStep {
                device: device.as_deref().unwrap_or("a device"),
                ip: &request.ip,
                at: &now,
            };
            notices::tell(user, &notice, conn).await;
        }
        if ended {
            err_code!(SECOND_STEP_TOO_OFTEN, 429)
        }
        return Err(wrong);
    }
    RecoveryRequest::second_step_right(&request.uuid, now, conn).await?;
    super::second_step_worked(&user.uuid, *provider, conn).await;
    Ok(if authenticator_app {
        RequestSecondStep::Authenticator
    } else {
        RequestSecondStep::SecurityKey
    })
}

/// A request by its id, for the device that asked, with its token: one answer
/// for any that isn't.
async fn own_request(
    id: &str,
    token: &str,
    kind: RequestKind,
    asking: &AskingDevice,
    conn: &DbConn,
) -> ApiResult<RecoveryRequest> {
    let found = RecoveryRequest::find(id, conn).await?;
    let Some(request) = found.filter(|r| r.kind() == Some(kind) && r.token_matches(token) && asking.started(r)) else {
        err!(ENDED)
    };
    ratelimit::check_limit_recovery_call(RecoveryCall::Step, &request.uuid)?;
    Ok(request)
}

async fn go_on_with_code(
    fields: &GrantFields<'_>,
    asking: &AskingDevice,
    id: &str,
    token: &str,
    ip: &ClientIp,
    conn: &DbConn,
) -> JsonResult {
    let request = own_request(id, token, RequestKind::Code, asking, conn).await?;
    let Some(user) = User::try_find_by_uuid(&request.user_uuid, conn).await?.filter(|user| user.enabled) else {
        err!(ENDED)
    };
    match request.state() {
        Some(RequestState::Email) => go_on_with_email(&user, &request, fields, token, ip, NOT_RIGHT, conn).await,
        Some(RequestState::Waiting | RequestState::Released) => {
            let Some(proof) = fields.proof else {
                err!("keykeeperRecoveryProof cannot be blank")
            };
            release(&user, &request, proof, ip, conn).await
        }
        _ => err!(why_ended(&request)),
    }
}

/// The device came back with the code: once the wait has ended, the request
/// is released with the code's wrap and a recovery session; released before,
/// a fresh session and nothing else (M1). Never the user key under the master
/// key. Both carry what the new master password has to meet, the master
/// password policy of the person's organizations, as a password sign-in's
/// answer carries it: the device isn't signed in, so it can't read it
/// anywhere else, and the person may come back to finish later.
async fn release(user: &User, request: &RecoveryRequest, proof: &str, ip: &ClientIp, conn: &DbConn) -> JsonResult {
    let now = Utc::now().naive_utc();
    // Time the server wasn't checking doesn't count.
    super::clock::catch_up(now, conn).await?;
    let Some(request) = RecoveryRequest::find(&request.uuid, conn).await? else {
        err!(ENDED)
    };
    let request = &request;
    // "I lost my second step too" rests on email (R5), as the job that
    // cancels it at its next run decides.
    super::email_still_sent(request)?;
    if request.ends_at.is_some_and(|end| end <= now) {
        may_still_skip(request, conn).await?;
    }
    #[cfg(test)]
    super::tests::while_releasing().await;
    let cancel_token = sso_random();
    let released = RecoveryRequest::release_code(&request.uuid, proof, sso_hash(&cancel_token), now, conn).await?;
    match released {
        Some(CodeReleased::Opened {
            request,
            wrap,
            session,
            token,
        }) => {
            let device = notices::device_of(&request);
            let notice = RecoveryNotice::Released {
                kind: RequestKind::Code,
                device: device.as_deref().unwrap_or("a device"),
                ip: &ip.ip.to_string(),
                at: &now,
                cancel_token: &cancel_token,
            };
            notices::tell(user, &notice, conn).await;
            let policy = identity_master_password_policy(user, conn).await;
            Ok(Json(json!({
                "KeykeeperRecoverySession": token,
                "expires_in": (session.expires_at - now).num_seconds(),
                // What the device checks the key it recovers with, and the
                // account's id, which the user key's signing key is made from.
                "UserId": user.uuid,
                "PrivateKey": user.private_key,
                "KeykeeperKemPrivateKey": user.keykeeper_kem_private_key,
                "Kdf": user.client_kdf_type,
                "KdfIterations": user.client_kdf_iter,
                "KdfMemory": user.client_kdf_memory,
                "KdfParallelism": user.client_kdf_parallelism,
                "MasterPasswordPolicy": policy,
                "KeykeeperRecovery": {
                    "kind": "code",
                    "wrap": wrap,
                    "challenge": session.challenge,
                },
            })))
        }
        Some(CodeReleased::Fresh {
            session,
            token,
        }) => {
            let policy = identity_master_password_policy(user, conn).await;
            Ok(Json(json!({
                "KeykeeperRecoverySession": token,
                "expires_in": (session.expires_at - now).num_seconds(),
                "MasterPasswordPolicy": policy,
                "KeykeeperRecovery": { "kind": "session", "challenge": session.challenge },
            })))
        }
        Some(CodeReleased::Waiting(request)) => waiting_stage(&request, None),
        Some(CodeReleased::NotRight | CodeReleased::Strict) => err!(NOT_RIGHT),
        Some(CodeReleased::Ended(request)) => err!(why_ended(&request)),
        None => err!(ENDED),
    }
}

// ---------------------------------------------------------------------------
// A lost second step.

/// The password grant with a lost second step (DESIGN.md, "A lost second
/// step"), once the master password has checked out and before two-step login
/// is asked. None when there's nothing of the kind in it. Some once its wait
/// has ended: two-step login is off, every other session has ended, and the
/// sign-in goes on with the token this device is known by from now on; `user`
/// and `device` are as they're saved now.
pub async fn lost_second_step(
    fields: &GrantFields<'_>,
    user: &mut User,
    device: &mut Device,
    ip: &ClientIp,
    conn: &DbConn,
) -> ApiResult<Option<String>> {
    let Some((id, token)) = fields.request_id.zip(fields.request_token) else {
        if !fields.lost_second_step() || second_steps(&user.uuid, conn).await.none() {
            return Ok(None);
        }
        if Strict::of(&user.uuid, conn).await?.on {
            err!(STRICT_REFUSED)
        }
        may_lose_second_step(user, RequestKind::SecondStep, true, conn).await?;
        let now = Utc::now().naive_utc();
        let from = ip.ip.to_string();
        let request = RecoveryRequest::asking(&user.uuid, RequestKind::SecondStep, device, &from, now, conn).await?;
        let answer = after_second_step(user, request, RequestSecondStep::NotCounted, ip, STRICT_REFUSED, conn);
        return answer.await.map(|_| None);
    };

    let asking = AskingDevice {
        id: device.uuid.clone(),
        atype: device.atype,
        name: device.name.clone(),
    };
    let request = own_request(id, token, RequestKind::SecondStep, &asking, conn).await?;
    if request.user_uuid != user.uuid {
        err!(ENDED)
    }
    if request.state() == Some(RequestState::Email) {
        return go_on_with_email(user, &request, fields, token, ip, STRICT_REFUSED, conn).await.map(|_| None);
    }
    finish_second_step(&request, user, device, ip, conn).await.map(Some)
}

/// The wait has ended: the "finished" notices go out while the person's
/// sessions still exist, and then, in one locked state change, the request is
/// released and done, every two-step method is off, and every session ends.
async fn finish_second_step(
    request: &RecoveryRequest,
    user: &mut User,
    device: &mut Device,
    ip: &ClientIp,
    conn: &DbConn,
) -> ApiResult<String> {
    let now = Utc::now().naive_utc();
    super::clock::catch_up(now, conn).await?;
    refuse_unless_done(RecoveryRequest::may_finish(&request.uuid, now, conn).await?)?;
    // It rests on email (R5), and on no rule covering them, one that came
    // since the request started included, or on its being an organization's
    // own owner's (R2).
    super::email_still_sent(request)?;
    may_skip(&user.uuid, request.open_to_owners(), true, conn).await?;
    let from = ip.ip.to_string();
    notices::finishing(user, request, &from, now, conn).await;
    refuse_unless_done(RecoveryRequest::finish_second_step(&user.uuid, &request.uuid, now, conn).await?)?;
    notices::finished(user, request, &from, now, None, conn).await;
    super::owners::finished(request, &from, conn).await;

    crate::api::core::forget_reload_keys(&user.uuid);
    log_user_event(EventType::UserRecovered2fa, &user.uuid, device.atype, &ip.ip, conn).await;
    let Some(saved) = User::try_find_by_uuid(&user.uuid, conn).await? else {
        err!(ENDED)
    };
    *user = saved;
    // Its sessions ended, and the refresh token of a device the account knew
    // was replaced with the others'. A device it didn't know gets its row as
    // its sign-in is saved.
    if let Some(known) = Device::find_by_uuid_and_user(&device.uuid, &user.uuid, conn).await {
        *device = known;
    }
    WS_USERS.send_logout(user, Some(device), conn).await;
    // Upstream's "Require two-step login", as when the two-step recovery code
    // turns it off.
    enforce_2fa_policy(user, &user.uuid, device.atype, &ip.ip, conn).await?;
    Ok(KnownDeviceToken::issue(&user.uuid, &device.uuid, now, conn).await)
}

/// Goes on only with a finished request: a wait still going answers with its
/// stage, and anything else with why.
fn refuse_unless_done(finished: Finished) -> EmptyResult {
    match finished {
        Finished::Done {
            ..
        } => Ok(()),
        Finished::Strict => err!(STRICT_REFUSED),
        Finished::Refused(request) if request.state() == Some(RequestState::Waiting) => {
            waiting_stage(&request, None).map(drop)
        }
        Finished::Refused(request) => err!(why_ended(&request)),
        Finished::SessionEnded | Finished::Gone => err!(ENDED),
    }
}

// ---------------------------------------------------------------------------
// The waiting page.

#[derive(Deserialize)]
pub(super) struct StatusData {
    pub(super) token: String,
}

/// Where a request is, for the device that asked, which shows its end and
/// whether it was canceled. The same 404 for one that never was and one that
/// isn't this token's.
#[post("/keykeeper/recovery/requests/<id>/status", data = "<data>")]
pub(super) async fn status(id: &str, data: Json<StatusData>, ip: ClientIp, conn: DbConn) -> JsonResult {
    ratelimit::check_limit_new_device_status(&ip.ip)?;
    if Pending::find(id, &data.token, &conn).await?.is_some() {
        return Ok(Json(json!({"id":id,"kind":"helper","stage":"email","startedAt":null,"endsAt":null,"message":null,
            "serverDate": format_date(&Utc::now().naive_utc()),"object":"keykeeperRecoveryStatus"})));
    }
    let Some(request) = RecoveryRequest::find(id, &conn).await?.filter(|r| r.token_matches(&data.token)) else {
        err_code!(ENDED, 404)
    };
    ratelimit::check_limit_recovery_call(RecoveryCall::Status, &request.uuid)?;
    let open = request.state().is_some_and(RequestState::is_open);
    let mut body = json!({
        "id": request.uuid,
        "kind": request.kind,
        "stage": request.state,
        "startedAt": request.started_at.as_ref().map(format_date),
        "endsAt": request.ends_at.as_ref().map(format_date),
        "message": (!open).then(|| why_ended(&request)),
        // It may have changed since the wait started (an admin's reset).
        "endsTwoStep": request.ends_two_step(),
        "serverDate": format_date(&Utc::now().naive_utc()),
        "object": "keykeeperRecoveryStatus",
    });
    if let Some((round, who)) = HelperRequest::status(id, &conn).await? {
        body["round"] = json!(round.round);
        body["roundEnded"] = json!(round.is_over(Utc::now().naive_utc()));
        body["approved"] = json!(request.approved_at.is_some());
        if let Some((helper, hash)) = who {
            body["entryId"] = json!(round.entry_uuid);
            body["helperNonce"] = json!(round.helper_nonce);
            body["personId"] = json!(request.user_uuid);
            body["personKeySha256"] = json!(hash);
            body["helperId"] = json!(helper);
            body["handle"] = json!(round.handle);
        }
    }
    Ok(Json(body))
}

// A helper's grant always starts with email, even on an account without
// two-step login. Until that works, only the email itself may differ.
use crate::{
    api::core::keykeeper_recovery_helpers::{self as helpers, seal},
    db::models::keykeeper_recovery_helpers::{
        Email, EmailStep, Entry, HelperRequest, INVALID_ID, Pending, requests::NO_HALVES,
    },
    keykeeper_hybrid,
};

fn helper_email_stage(id: &str, token: &str, until: NaiveDateTime) -> JsonResult {
    stage(
        "Enter the code we sent to your email.",
        &json!({"id":id,"token":token,"kind":"helper","stage":"email",
        "expiresAt":format_date(&until)}),
        "Recovery: a code by email was sent",
    )
}

fn stamp(user: &User) -> String {
    sso_hash(&format!("{}\0{}", user.email, user.security_stamp))
}

async fn send_first(user: Option<User>, step: Pending, code: String, conn: &DbConn) -> EmptyResult {
    let no_helpers = !Entry::for_person(&step.user, conn).await?.iter().any(|e| e.status == "confirmed");
    // Keep SMTP latency and delivery errors out of the answer.
    let send = async move {
        if let Some(user) = user.filter(|u| u.enabled && stamp(u) == step.stamp) {
            let device = crate::api::core::keykeeper_new_device::describe_device(step.atype, &step.name);
            notices::send(
                &user.email,
                &RecoveryNotice::HelperCode {
                    code: &code,
                    device: &device,
                    ip: &step.ip,
                    at: &Utc::now().naive_utc(),
                    no_helpers,
                },
            )
            .await;
        }
    };
    #[cfg(test)]
    send.await;
    #[cfg(not(test))]
    tokio::spawn(send);
    Ok(())
}

pub(in crate::api::core) fn helper_email_code(user: Option<&User>) -> String {
    if user.is_some() {
        crypto::generate_email_token(EMAIL_CODE_DIGITS)
    } else {
        sso_random()
    }
}

pub async fn helper_grant(fields: &GrantFields<'_>, ip: &ClientIp, conn: &DbConn) -> JsonResult {
    if !sends_email() {
        err!(NO_EMAIL)
    }
    let key = seal::key()?;
    ratelimit::check_limit_recovery(&ip.ip)?;
    let asking = AskingDevice::of(fields)?;
    if fields.device_type.is_none() || asking.name.trim().is_empty() {
        err!("device_type and device_name cannot be blank")
    }
    let Some(id) = fields.request_id.filter(|id| keykeeper_hybrid::organization_id(id).is_ok()) else {
        err!(INVALID_ID)
    };
    let now = Utc::now().naive_utc();
    let Some(token) = fields.request_token else {
        let (Some(username), Some(public), Some(commitment)) =
            (fields.username.map(str::trim).filter(|s| !s.is_empty()), fields.request_key, fields.commitment)
        else {
            err!("username, keykeeperRecoveryRequestKey and keykeeperRecoveryCommitment cannot be blank")
        };
        keykeeper_hybrid::public_key(public).map_err(crate::Error::new_msg)?;
        helpers::check_32(commitment.into())?;
        ratelimit::check_limit_recovery_account(username, &ip.ip)?;
        let user = User::try_find_by_mail(username, conn).await?;
        let nobody = UserId::from(sso_hash(&username.to_lowercase()));
        let user_id = user.as_ref().map_or(nobody, |u| u.uuid.clone());
        ratelimit::check_limit_recovery_email(&user_id, &ip.ip)?;
        let token = sso_random();
        let code = helper_email_code(user.as_ref());
        let email = Email::new(&code, now);
        let until = email.until;
        let step = Pending {
            user: user_id,
            stamp: user.as_ref().map_or_else(|| sso_hash(username), stamp),
            device: asking.id,
            name: asking.name,
            atype: asking.atype,
            ip: ip.ip.to_string(),
            token_hash: sso_hash(&token),
            email,
        };
        step.reserve(id, public.into(), commitment.into(), conn).await?;
        send_first(user, step, code, conn).await?;
        return helper_email_stage(id, &token, until);
    };
    let entered = fields.email_code.map(str::trim).filter(|code| !code.is_empty());
    let request = if let Some(step) = Pending::find(id, token, conn).await? {
        if step.device != asking.id || step.atype != asking.atype {
            err!(ENDED)
        }
        ratelimit::check_limit_recovery_call(RecoveryCall::Step, id)?;
        let Some(code) = entered else {
            ratelimit::check_limit_recovery_email(&step.user, &ip.ip)?;
            let user = User::try_find_by_uuid(&step.user, conn).await?;
            let code = helper_email_code(user.as_ref());
            let email = Email::new(&code, now);
            let until = email.until;
            Pending::enter(id, token, EmailStep::Send(email), conn).await?;
            send_first(user, step, code, conn).await?;
            return helper_email_stage(id, token, until);
        };
        Pending::enter(id, token, EmailStep::Enter(code), conn).await?.ok_or_else(|| crate::Error::new_msg(ENDED))?
    } else {
        own_request(id, token, RequestKind::Helper, &asking, conn).await?
    };
    let Some(user) = User::try_find_by_uuid(&request.user_uuid, conn).await?.filter(|u| u.enabled) else {
        err!(ENDED)
    };
    if Strict::of(&user.uuid, conn).await?.on {
        err!(STRICT_REFUSED)
    }
    if AccountRecovery::find(&user.uuid, conn).await?.and_then(|a| a.signing_key).is_none() {
        err!(NO_SIGNING_KEY)
    }
    match request.state() {
        Some(RequestState::SecondStep) => {
            if !Entry::for_person(&user.uuid, conn).await?.iter().any(Entry::ready) {
                err!(NO_HALVES)
            }
            if RecoveryAttempts::misses_on(&user.uuid, now, conn).await? >= MAX_SECOND_STEP_MISSES_PER_DAY {
                err_code!(SECOND_STEP_TOO_OFTEN, 429)
            }
            let steps = second_steps(&user.uuid, conn).await;
            let step = if steps.counting.is_empty() || fields.lost_second_step() {
                may_skip(&user.uuid, false, false, conn).await?;
                if steps.none() {
                    RequestSecondStep::NoTwoStep
                } else if steps.counting.is_empty() {
                    RequestSecondStep::NotCounted
                } else {
                    RequestSecondStep::LostToo
                }
            } else {
                pass_second_step(&user, &request, fields, ip, conn).await?
            };
            let cancel = sso_random();
            let (started, canceled) = HelperRequest::start(&request, step, sso_hash(&cancel), conn).await?;
            let row = wait_started(&user, started, &cancel, STRICT_REFUSED, conn).await?;
            let device = notices::device_of(&row).unwrap_or_else(|| "another device".to_owned());
            notices::canceled(&user.email, &canceled, mail::CanceledBy::Superseded(&device), None, conn).await;
            helpers::requests::prompt(&user, &row, conn).await?;
            waiting_stage(&row, None)
        }
        Some(RequestState::Waiting | RequestState::Released) => {
            super::clock::catch_up(now, conn).await?;
            let Some(request) = RecoveryRequest::find(id, conn).await? else {
                err!(ENDED)
            };
            if !matches!(request.state(), Some(RequestState::Waiting | RequestState::Released)) {
                err!(why_ended(&request))
            }
            if request.state() == Some(RequestState::Waiting)
                && (request.approved_at.is_none() || request.ends_at.is_none_or(|end| end > now))
            {
                return waiting_stage(&request, None);
            }
            may_still_skip(&request, conn).await?;
            let cancel = sso_random();
            let Some(code) = entered else {
                ratelimit::check_limit_recovery_email(&user.uuid, &ip.ip)?;
                let code = crypto::generate_email_token(EMAIL_CODE_DIGITS);
                let email = Email::new(&code, now);
                let until = email.until;
                HelperRequest::release(&request, EmailStep::Send(email), sso_hash(&cancel), key, conn).await?;
                send_code(&user, &request, &code, now, conn).await?;
                return helper_email_stage(id, token, until);
            };
            let Some(released) =
                HelperRequest::release(&request, EmailStep::Enter(code), sso_hash(&cancel), key, conn).await?
            else {
                err!(ENDED)
            };
            let mut body = json!({"KeykeeperRecoverySession":released.token,"expires_in":(released.session.expires_at-now).num_seconds(),
                "KeykeeperRecovery":{"kind":"session","challenge":released.session.challenge}});
            // What the new master password has to meet, as a password
            // sign-in's answer carries it: the asking device isn't signed in,
            // and may come back for a fresh session to finish later.
            body["MasterPasswordPolicy"] = identity_master_password_policy(&user, conn).await;
            if let Some(mut values) = released.values {
                let device = notices::device_of(&released.row);
                notices::tell(
                    &user,
                    &RecoveryNotice::Released {
                        kind: RequestKind::Helper,
                        device: device.as_deref().unwrap_or("a device"),
                        ip: &ip.ip.to_string(),
                        at: &now,
                        cancel_token: &cancel,
                    },
                    conn,
                )
                .await;
                values["challenge"] = json!(released.session.challenge);
                body["KeykeeperRecovery"] = values;
                body["UserId"] = json!(user.uuid);
                body["PrivateKey"] = json!(user.private_key);
                body["KeykeeperKemPrivateKey"] = json!(user.keykeeper_kem_private_key);
                body["Kdf"] = json!(user.client_kdf_type);
                body["KdfIterations"] = json!(user.client_kdf_iter);
                body["KdfMemory"] = json!(user.client_kdf_memory);
                body["KdfParallelism"] = json!(user.client_kdf_parallelism);
            }
            Ok(Json(body))
        }
        _ => err!(why_ended(&request)),
    }
}
