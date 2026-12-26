// Keykeeper: a new master password from a device that still unlocks
// (DESIGN.md, "A device that still unlocks", D47.5, in the meta repo), for
// someone who forgot theirs but still unlocks an app with a fingerprint, a
// face, Windows Hello, or a PIN. The app holds the user key already, so no
// key moves: it sends the user key under the new master key, with a signature
// by the user key's signing key over those values, which a session alone
// can't make.
//
// Every reset takes the recovery code's wait, with the notices and Cancel
// every wait has; two-step login stays on, and is asked for as a sign-in asks
// it. The immediate reset with a biometric key is the second part. The request
// and its steps are src/db/models/keykeeper_recovery_resets.rs.
//
// Strict (D54) refuses it at the challenge, when its wait starts, at its
// wait's end, and when it's saved; turning Strict on cancels one that waits.

use std::net::{IpAddr, Ipv4Addr};

use chrono::{NaiveDateTime, Utc};
use data_encoding::BASE64;
use rocket::{Route, serde::json::Json};
use serde_json::Value;

use super::{
    accounts::check_kdf,
    keykeeper_device_approval::SignInMethod,
    keykeeper_recovery::{
        STRICT_REFUSED, SecondSteps,
        finishing::NewKdf,
        notices, second_step_worked, second_steps,
        signing::{self, NewValues, Purpose},
    },
    keykeeper_two_step, log_user_event,
    two_factor::{
        authenticator, duo_oidc,
        email::{self, EmailTokenData, obscure_email},
        webauthn::{self, ChallengeFor},
        yubikey,
    },
};
use crate::{
    CONFIG,
    api::{ApiResult, EmptyResult, JsonResult, WS_USERS},
    auth::Headers,
    crypto,
    db::{
        DbConn,
        models::{
            EventType, SignedIn, TwoFactor, TwoFactorType, User,
            keykeeper_recovery::{
                AccountRecovery, ChallengePurpose, MAX_SECOND_STEP_MISSES_PER_DAY, NewPassword, RecoveryAttempts,
                RecoveryChallenge, RecoveryRequest, RequestKind, RequestSecondStep, RequestState, Strict, Waits,
                wrap_form,
            },
            keykeeper_recovery_resets::{ResetAsk, ResetCode, ResetRefused, ResetSaved},
            sso_hash, sso_random,
        },
    },
    mail::{self, CanceledBy, RecoveryNotice},
    ratelimit::{self, RecoveryCall},
    util::format_date,
};

pub fn routes() -> Vec<Route> {
    routes![challenge, without_current]
}

const EMAIL_CODE_DIGITS: u8 = 8;

const WRONG_SESSION: &str = "This session started with another device's approval or an API key, so it can't set a new master password. Use a device you signed in to with your master password or single sign-on.";
const NO_SIGNING_KEY: &str = "Your master password can't be set this way yet. Your account needs one unlock with its master password in an up-to-date PassBundle app first.";
const ALREADY_WAITING: &str =
    "A new master password is already waiting to take effect. Cancel it first if you want to set another.";
const NOT_A_PASSWORD: &str = "That isn't a new master password this server can keep. Update the app, then try again.";
const NOT_SIGNED: &str = "This device couldn't show that it holds your account's key, so nothing was saved. Lock PassBundle, unlock it, and try again.";
const TOOK_TOO_LONG: &str = "That took too long, so nothing was saved. Start again.";
const ENTER_CODE: &str = "Enter the code we sent to your email.";
const CODES_SENT: &str = "A code was sent three times already. Check your email, or start again in an hour.";
const CODE_TRIES_USED: &str = "Too many wrong codes. Start again in an hour.";
const SECOND_STEP_TOO_OFTEN: &str = "Too many wrong second steps. Try again tomorrow.";

// ---------------------------------------------------------------------------
// The second step, as a sign-in asks it.

/// What a reset asks for besides its code by email.
enum SecondStep {
    /// Nothing: the account has no two-step login.
    None,
    /// Nothing more: email codes are the account's only method, and the
    /// reset's own code by email stands for it, or on a server that sends
    /// none, the wait alone does (L-d).
    ItsOwnCode,
    /// One of these methods, each with what it keeps: never email codes to
    /// the account's own address, the mailbox the reset's own code goes to.
    Asked(Vec<(i32, String)>),
}

const EMAIL: i32 = TwoFactorType::Email as i32;

/// Whether this email method's codes go to the account's own address, where
/// the reset's own code goes: a second one to the same mailbox adds nothing.
fn same_mailbox(user: &User, data: &str) -> bool {
    EmailTokenData::from_json(data).is_ok_and(|method| method.email.trim().eq_ignore_ascii_case(user.email.trim()))
}

/// The methods a reset offers for its second step, of those the account has
/// and this server can use (`data_of` gives what each keeps), in the order a
/// sign-in offers them, with email codes left out where a sign-in leaves them
/// out (`email_refused`). Never email codes to the account's own address:
/// the reset's own code by email goes to that mailbox, so one of theirs adds
/// nothing to it. That code stands for the second step only where they're the
/// account's only method (L-d, `SecondStep::ItsOwnCode`); beside an
/// authenticator app, a security key or passkey, YubiKey, Duo, or email codes
/// to another address, one of those is the second step.
fn offered_methods<'a>(
    user: &User,
    data_of: impl Fn(i32) -> Option<&'a str>,
    email_refused: bool,
) -> Vec<(i32, String)> {
    [
        TwoFactorType::Authenticator,
        TwoFactorType::Webauthn,
        TwoFactorType::YubiKey,
        TwoFactorType::Duo,
        TwoFactorType::Email,
    ]
    .into_iter()
    .map(|provider| provider as i32)
    .filter(|provider| !(email_refused && *provider == EMAIL))
    .filter_map(|provider| data_of(provider).map(|data| (provider, data.to_owned())))
    .filter(|(provider, data)| !(*provider == EMAIL && same_mailbox(user, data)))
    .collect()
}

impl SecondStep {
    /// Any method the account has and this server can use, as at a sign-in
    /// (`offered_methods`), but never email codes to the account's own
    /// address beside another method. Never a remembered device (M2), or the
    /// two-step recovery code, which would turn two-step login off.
    async fn of(user: &User, conn: &DbConn) -> ApiResult<Self> {
        let steps: SecondSteps = second_steps(&user.uuid, conn).await;
        if steps.none() {
            return Ok(Self::None);
        }
        let on: Vec<TwoFactor> =
            TwoFactor::find_by_user(&user.uuid, conn).await.into_iter().filter(|method| method.enabled).collect();
        if on.iter().all(|m| m.atype == EMAIL && (same_mailbox(user, &m.data) || !CONFIG.mail_enabled())) {
            return Ok(Self::ItsOwnCode);
        }
        let email_refused = keykeeper_two_step::email_codes_refused(&user.uuid, conn).await;
        let offered = offered_methods(user, |provider| steps.data_of(provider), email_refused);
        if offered.is_empty() {
            err!("No enabled and usable two factor providers are available for this account")
        }
        Ok(Self::Asked(offered))
    }

    /// The methods and what each needs shown, in the fields a sign-in's
    /// "Two factor required" has, so the same screens drive it: a security
    /// key's challenge, Duo's page, and where an email code goes.
    async fn shown(&self, user: &User, headers: &Headers, client_id: &str, conn: &DbConn) -> ApiResult<Value> {
        let offered: &[(i32, String)] = match self {
            Self::Asked(offered) => offered,
            Self::None | Self::ItsOwnCode => &[],
        };
        let mut methods = json!({});
        for (provider, data) in offered {
            methods[provider.to_string()] = if *provider == TwoFactorType::Webauthn as i32 {
                // Its own challenge, so asking for one never replaces a
                // sign-in's that's under way.
                webauthn::webauthn_challenge(&user.uuid, ChallengeFor::WithoutCurrent, conn).await?.0
            } else if *provider == TwoFactorType::Duo as i32 {
                let page = duo_oidc::get_duo_auth_url(&user.email, client_id, &headers.device.uuid, conn).await?;
                json!({ "AuthUrl": page })
            } else if *provider == TwoFactorType::YubiKey as i32 {
                let keys: yubikey::YubikeyMetadata = serde_json::from_str(data)?;
                json!({ "Nfc": keys.nfc })
            } else if *provider == EMAIL {
                let method = EmailTokenData::from_json(data)?;
                json!({ "Email": obscure_email(&method.email) })
            } else {
                Value::Null
            };
        }
        Ok(json!({
            "TwoFactorProviders": offered.iter().map(|(provider, _)| provider.to_string()).collect::<Vec<String>>(),
            "TwoFactorProviders2": methods,
        }))
    }

    /// Checks the one that came with the reset, as a sign-in does. Each try
    /// is counted before it's checked, and given back if it was right, with
    /// the recovery code's own counts (M3), so a device someone else has
    /// unlocked isn't a place to guess codes.
    async fn pass(
        &self,
        user: &User,
        request: &RecoveryRequest,
        data: &ResetData,
        headers: &Headers,
        conn: &DbConn,
    ) -> ApiResult<RequestSecondStep> {
        let offered = match self {
            Self::None => return Ok(RequestSecondStep::NoTwoStep),
            Self::ItsOwnCode => return Ok(RequestSecondStep::NotCounted),
            Self::Asked(offered) => offered,
        };
        let client_id = data.client_id.as_deref().unwrap_or(DEFAULT_CLIENT);
        let chosen = data.two_factor_provider.and_then(|p| offered.iter().find(|(provider, _)| *provider == p));
        let token = data.two_factor_token.as_deref().filter(|token| !token.trim().is_empty());
        let (Some((provider, kept)), Some(token)) = (chosen, token) else {
            let mut asked = self.shown(user, headers, client_id, conn).await?;
            asked["message"] = json!("Two factor required.");
            asked["error"] = json!("invalid_grant");
            asked["error_description"] = json!("Two factor required.");
            err_json!(asked, "Reset: second step asked for")
        };

        let now = Utc::now().naive_utc();
        if RecoveryRequest::try_second_step(&request.uuid, now, conn).await?.is_none() {
            err_code!(SECOND_STEP_TOO_OFTEN, 429)
        }
        let checked = match *provider {
            p if p == TwoFactorType::Authenticator as i32 => {
                authenticator::validate_totp_code_str(&user.uuid, token, kept, &headers.ip, conn).await
            }
            p if p == TwoFactorType::Webauthn as i32 => {
                webauthn::check_webauthn_answer(&user.uuid, token, ChallengeFor::WithoutCurrent, conn).await
            }
            p if p == TwoFactorType::YubiKey as i32 => yubikey::validate_yubikey_login(token, kept).await,
            p if p == TwoFactorType::Duo as i32 => {
                duo_oidc::validate_duo_login(&user.email, token, client_id, &headers.device.uuid, conn).await
            }
            _ => email::validate_email_code_str(&user.uuid, token, kept, &headers.ip.ip, conn).await,
        };
        if let Err(wrong) = checked {
            if RecoveryRequest::second_step_wrong(&request.uuid, now, conn).await? {
                err_code!(SECOND_STEP_TOO_OFTEN, 429)
            }
            return Err(wrong);
        }
        RecoveryRequest::second_step_right(&request.uuid, now, conn).await?;
        second_step_worked(&user.uuid, *provider, conn).await;
        Ok(match *provider {
            p if p == TwoFactorType::Authenticator as i32 => RequestSecondStep::Authenticator,
            p if p == TwoFactorType::Webauthn as i32 => RequestSecondStep::SecurityKey,
            _ => RequestSecondStep::NotCounted,
        })
    }
}

// ---------------------------------------------------------------------------
// The challenge.

/// As a sign-in names the app: "desktop", "mobile". For Duo's page, which
/// goes back to the app that opened it.
const DEFAULT_CLIENT: &str = "desktop";

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ChallengeData {
    client_id: Option<String>,
    /// "Send another code": a new code by email though the last one still
    /// works.
    send_code: bool,
    /// The method picked, for one whose code is sent first: an email method
    /// at another address than the account's.
    two_factor_provider: Option<i32>,
}

/// Who may start one, and only where it could go on: from a session the
/// person proved who they are to start, as the recovery settings take (not
/// one from another device's approval, or an API key's); never under Strict;
/// with a signing key to check the device against (L-b); and one at a time.
async fn may_start(headers: &Headers, signed_in: &SignInMethod, conn: &DbConn) -> ApiResult<String> {
    if !signed_in.proved_who_they_are() {
        err!(WRONG_SESSION)
    }
    let user = &headers.user.uuid;
    // A key of its own, which only the account's own sessions spend.
    ratelimit::check_limit_recovery_call(RecoveryCall::Reset, &user.to_string())?;
    if Strict::of(user, conn).await?.on {
        err!(STRICT_REFUSED)
    }
    let Some(key) = AccountRecovery::find(user, conn).await?.and_then(|account| account.signing_key) else {
        err!(NO_SIGNING_KEY)
    };
    if RecoveryRequest::has_reset_waiting(user, conn).await? {
        err!(ALREADY_WAITING)
    }
    Ok(key)
}

/// A challenge for this device to sign with the new values, used once, good
/// for 5 minutes, with what the second step needs; and the reset's code by
/// email, sent where one is needed: the first time, once the last one can't be
/// used any more, or when the person asks for another. The device asks again
/// for a fresh challenge as it needs one.
#[post("/keykeeper/password/without-current/challenge", data = "<data>")]
pub async fn challenge(
    data: Json<ChallengeData>,
    headers: Headers,
    signed_in: SignInMethod,
    conn: DbConn,
) -> JsonResult {
    may_start(&headers, &signed_in, &conn).await?;
    let user = &headers.user;
    let device = &headers.device;
    let now = Utc::now().naive_utc();
    if RecoveryAttempts::misses_on(&user.uuid, now, &conn).await? >= MAX_SECOND_STEP_MISSES_PER_DAY {
        err_code!(SECOND_STEP_TOO_OFTEN, 429)
    }
    let second_step = SecondStep::of(user, &conn).await?;
    let client_id = data.client_id.as_deref().unwrap_or(DEFAULT_CLIENT);

    let ip = headers.ip.ip.to_string();
    let mut request = RecoveryRequest::asking(&user.uuid, RequestKind::PinReset, device, &ip, now, &conn).await?;
    let mut sent = false;
    if CONFIG.mail_enabled() {
        (request, sent) = email_code(user, request, &headers, data.send_code, now, &conn).await?;
    }
    if let SecondStep::Asked(offered) = &second_step
        && data.two_factor_provider == Some(EMAIL)
        && offered.iter().any(|(provider, kept)| *provider == EMAIL && !same_mailbox(user, kept))
    {
        ratelimit::check_limit_recovery_email(&user.uuid, &headers.ip.ip)?;
        email::send_token(&user.uuid, &conn).await?;
    }

    let challenge = RecoveryChallenge::new(&user.uuid, &device.uuid, ChallengePurpose::WithoutCurrent, now);
    challenge.replace(&conn).await?;
    let mut answer = second_step.shown(user, &headers, client_id, &conn).await?;
    let mail = CONFIG.mail_enabled();
    for (name, value) in [
        ("challenge", json!(challenge.challenge)),
        ("expiresAt", json!(format_date(&challenge.expires_at))),
        ("emailTo", json!(mail.then(|| obscure_email(&user.email)))),
        ("emailSent", json!(sent)),
        ("emailExpiresAt", json!(request.email_code_expires_at.as_ref().map(format_date))),
        // What its wait would be, for the screen to say when.
        ("waitHours", json!(Waits::of(&user.uuid, &conn).await?.code.in_effect(now))),
        ("object", json!("keykeeperResetChallenge")),
    ] {
        answer[name] = value;
    }
    Ok(Json(answer))
}

/// Sends the reset's code by email where one is needed. Each one sent counts
/// against the account's codes by email from its network, the first or not;
/// one that can't be sent isn't counted by the request.
async fn email_code(
    user: &User,
    request: RecoveryRequest,
    headers: &Headers,
    another: bool,
    now: NaiveDateTime,
    conn: &DbConn,
) -> ApiResult<(RecoveryRequest, bool)> {
    if request.reset_code_sends(another, now) {
        ratelimit::check_limit_recovery_email(&user.uuid, &headers.ip.ip)?;
    }
    let code = crypto::generate_email_token(EMAIL_CODE_DIGITS);
    let request = match RecoveryRequest::reset_code(&request.uuid, sso_hash(&code), another, now, conn).await? {
        ResetCode::New(request) => request,
        ResetCode::StillGood(request) => return Ok((request, false)),
        ResetCode::TooMany => err_code!(CODES_SENT, 429),
        ResetCode::TriesUsed => err_code!(CODE_TRIES_USED, 429),
        ResetCode::Gone => err!(TOOK_TOO_LONG),
    };
    let device = notices::device_of(&request);
    let notice = RecoveryNotice::EmailCode {
        kind: RequestKind::PinReset,
        code: &code,
        device: device.as_deref().unwrap_or("a device"),
        ip: &request.ip,
        at: &now,
    };
    if let Err(e) = mail::send_recovery_notice(&user.email, &notice).await {
        error!("Error sending a reset's code by email: {e:#?}");
        RecoveryRequest::email_code_not_sent(&request.uuid, sso_hash(&code), conn).await?;
        err!("The email with your code couldn't be sent. Try again in a few minutes.")
    }
    Ok((request, true))
}

// ---------------------------------------------------------------------------
// The reset.

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResetData {
    /// The new master password's hash, as a sign-in would send it.
    pub master_password_hash: String,
    /// The user key under the new master key.
    pub key: String,
    pub kdf: NewKdf,
    pub challenge: String,
    /// By the user key's signing key, over the challenge and these values.
    pub signature: String,
    /// The code by email. None on a server that sends none.
    pub email_code: Option<String>,
    pub two_factor_provider: Option<i32>,
    pub two_factor_token: Option<String>,
    pub client_id: Option<String>,
}

impl ResetData {
    /// What's kept until the wait ends, as a password change saves it: the
    /// server's own hash of the hash the device sent.
    fn values(&self, user: &User) -> NewPassword {
        let hash = crypto::hash_password(
            self.master_password_hash.as_bytes(),
            &user.salt,
            user.password_iterations.cast_unsigned(),
        );
        let (kdf_memory, kdf_parallelism) = self.kdf.argon2id_only();
        NewPassword {
            password_hash: BASE64.encode(&hash),
            salt: BASE64.encode(&user.salt),
            password_iterations: user.password_iterations,
            key: self.key.clone(),
            kdf_type: self.kdf.kdf_type,
            kdf_iterations: self.kdf.iterations,
            kdf_memory,
            kdf_parallelism,
        }
    }
}

/// Why a reset wasn't taken, as it's answered.
fn refuse(refused: ResetRefused) -> crate::Error {
    let (said, status) = match refused {
        ResetRefused::Strict => (STRICT_REFUSED, 400),
        ResetRefused::SessionEnded => ("Your session has ended, so nothing was saved. Sign in again.", 401),
        ResetRefused::NotAsked | ResetRefused::Challenge => (TOOK_TOO_LONG, 400),
        ResetRefused::WrongCode => ("That code didn't work. Check the email and try again.", 400),
        ResetRefused::CodeSpent => ("That code can't be used anymore. Ask for another one.", 400),
        ResetRefused::AlreadyWaiting => (ALREADY_WAITING, 400),
        ResetRefused::TooMany => (
            "Too many requests to get back into this account are waiting. Cancel one from your email or a signed-in device.",
            429,
        ),
    };
    error!("Reset from an unlocked device refused: {refused:?}");
    crate::Error::new_msg(said).with_code(status)
}

/// Sets a new master password without the old one: from this device's own
/// session, with a signature only the user key makes, over these values and
/// the challenge, the code by email, and the second step. It takes effect
/// after the recovery code's wait, and until then the old one works, the
/// person's other sessions stay, and any of them, or the email's link,
/// cancels it. With a wait of none it's saved at once. The answer's stage is
/// where it is now: "waiting"; "done" once saved, here or by the scheduled
/// job; or, for a wait of none that ended another way meanwhile, "canceled",
/// with why (`canceledBy`, as in the devices' list of what ended), or
/// "expired" (Strict was turned on).
#[post("/keykeeper/password/without-current", data = "<data>")]
pub async fn without_current(
    data: Json<ResetData>,
    headers: Headers,
    signed_in: SignInMethod,
    conn: DbConn,
) -> JsonResult {
    let key = may_start(&headers, &signed_in, &conn).await?;
    let user = &headers.user;
    let kdf = &data.kdf;
    check_kdf(kdf.kdf_type, kdf.iterations, kdf.memory, kdf.parallelism)?;
    if data.master_password_hash.is_empty() || !wrap_form(&data.key) {
        err!(NOT_A_PASSWORD)
    }
    let Some(key) = signing::public_key_form(&key) else {
        err!(NO_SIGNING_KEY)
    };
    let hash = NewValues {
        request_id: "",
        master_password_hash: &data.master_password_hash,
        key: &data.key,
        kdf: &kdf.signed(),
        code_proof_hash: "",
        code_wrap: "",
    }
    .hash();
    if !signing::verify(&key, Purpose::WithoutCurrent, &user.uuid, &data.challenge, &hash, &data.signature) {
        err!(NOT_SIGNED)
    }

    let now = Utc::now().naive_utc();
    let Some(request) = RecoveryRequest::reset_asked(&user.uuid, &headers.device.uuid, now, &conn).await? else {
        err!(TOOK_TOO_LONG)
    };
    let code_hash = if CONFIG.mail_enabled() {
        let Some(code) = data.email_code.as_deref().map(str::trim).filter(|code| !code.is_empty()) else {
            err!(ENTER_CODE)
        };
        Some(sso_hash(code))
    } else {
        None
    };
    // The session this comes from, of the device's several (a second tab of
    // the web vault is one more): the reset goes on only while it does.
    let Some(session) = signed_in.session() else {
        return Err(refuse(ResetRefused::SessionEnded));
    };
    let ask = ResetAsk {
        signed_in: SignedIn::of(user),
        device: headers.device.uuid.clone(),
        session_hash: session.to_owned(),
        request: request.uuid.clone(),
        challenge: data.challenge.clone(),
        code_hash,
    };
    // Everything else first, so a refused reset uses up no second step.
    if let Err(refused) = RecoveryRequest::check_reset(&ask, now, &conn).await? {
        return Err(refuse(refused));
    }
    let second_step = SecondStep::of(user, &conn).await?.pass(user, &request, &data, &headers, &conn).await?;

    let (values, cancel_token) = (data.values(user), sso_random());
    let now = Utc::now().naive_utc();
    let started = RecoveryRequest::start_reset(&ask, second_step, &values, sso_hash(&cancel_token), now, &conn);
    let request = match started.await? {
        Ok(request) => request,
        Err(refused) => return Err(refuse(refused)),
    };
    notices::started(user, &request, &cancel_token, &conn).await;
    let ended = request.ends_at.is_some_and(|end| end <= now);
    let saved = ended && save(&request, now, &conn).await?;
    let mut answer = json!({
        "id": request.uuid,
        "kind": request.kind,
        "stage": if saved { "done" } else { "waiting" },
        "startedAt": request.started_at.as_ref().map(format_date),
        "endsAt": request.ends_at.as_ref().map(format_date),
        "object": "keykeeperReset",
    });
    // Ended but not saved here: what's kept says how it ended. The server's
    // own job may have saved it first (it leaves a wait of none to this route
    // for a minute, `ended_resets`, but a route can be slower), its session
    // may have ended meanwhile, which cancels it, or Strict may have been
    // turned on. A cancel comes with why, as the devices' list of what ended
    // says it, so the app shows the right sentence.
    if ended
        && !saved
        && let Some(kept) = RecoveryRequest::find(&request.uuid, &conn).await?
    {
        answer["stage"] = json!(kept.state);
        if kept.state() == Some(RequestState::Canceled) {
            answer["canceledBy"] = notices::canceled_by_json(&kept, &conn).await;
        }
    }
    Ok(Json(answer))
}

// ---------------------------------------------------------------------------
// Its wait's end.

/// Saves every reset whose wait has ended: part of the scheduled job
/// (keykeeper_recovery/clock.rs). One that fails is logged, and tried again at
/// the next run.
pub async fn save_ended(now: NaiveDateTime, conn: &DbConn) -> EmptyResult {
    for request in RecoveryRequest::ended_resets(now, conn).await? {
        if let Err(e) = save(&request, now, conn).await {
            error!("Error saving the new master password of request {}: {e:#?}", request.uuid);
        }
    }
    Ok(())
}

/// A reset's wait has ended: that it's being saved goes out while the person's
/// sessions still exist, then it's saved, with every check made again under
/// the account's locks, and only then its receipt, with the "This wasn't me"
/// link. If the device that started it has no session any more, it's
/// canceled instead, and told. True if it was saved.
async fn save(request: &RecoveryRequest, now: NaiveDateTime, conn: &DbConn) -> ApiResult<bool> {
    let Some(user) = User::find_by_uuid(&request.user_uuid, conn).await else {
        return Ok(false);
    };
    let not_me_token = sso_random();
    if request.may_save_reset(now, conn).await? {
        notices::finishing(&user, request, &request.ip, now, conn).await;
    }
    match request.save_reset(sso_hash(&not_me_token), now, conn).await? {
        ResetSaved::Saved {
            canceled,
        } => {
            notices::finished(&user, request, &request.ip, now, Some(&not_me_token), conn).await;
            crate::api::core::forget_reload_keys(&user.uuid);
            let ip = request.ip.parse::<IpAddr>().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            let device_type = request.device_type.unwrap_or_default();
            log_user_event(EventType::UserChangedPassword, &user.uuid, device_type, &ip, conn).await;
            notices::canceled(&user.email, &canceled, CanceledBy::PasswordChange, None, conn).await;
            WS_USERS.send_logout(&user, None, conn).await;
            Ok(true)
        }
        ResetSaved::Canceled(request) => {
            notices::canceled(&user.email, std::slice::from_ref(&request), CanceledBy::SignOut, None, conn).await;
            notices::tell_devices(&user, conn).await;
            Ok(false)
        }
        ResetSaved::Strict | ResetSaved::Refused => Ok(false),
    }
}

#[cfg(test)]
mod tests;
