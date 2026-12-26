// Keykeeper: finishing a recovery (DESIGN.md, "The recovery session" and
// "Finishing", in the meta repo): a new master password and a new recovery
// code, from the device whose request was released, with a signature by the
// user key it opened. The recovery session is an opaque token, kept only as
// its SHA-256, that nothing but this route takes: it isn't a JWT, so the
// guard every other route uses refuses it.

use chrono::Utc;
use rocket::{
    Request, Route,
    http::Status,
    request::{FromRequest, Outcome},
    serde::json::Json,
};

use super::{
    CANCELED, ENDED, NO_SIGNING_KEY, NOT_A_CODE, STRICT_REFUSED,
    grants::may_still_skip,
    notices,
    signing::{self, NewValues, Purpose},
};
use crate::{
    api::{
        JsonResult, WS_USERS,
        core::{accounts::check_kdf, log_user_event, two_factor::enforce_2fa_policy},
        identity::recovered_sign_in,
    },
    auth::ClientIp,
    db::{
        DbConn,
        models::{
            Credentials, Device, EventType, User, UserKdfType,
            keykeeper_recovery::{
                AccountRecovery, RecoveryCode, RecoveryRequest, RecoverySession, RequestKind, RequestSecondStep,
                RequestState, wrap_form,
            },
            keykeeper_recovery_sign_ins::{NotMeToken, SignInHow, SignInRecord},
            keykeeper_recovery_steps::{Finish, Finished, Replacement},
        },
    },
    mail::CanceledBy,
    ratelimit::{self, RecoveryCall},
};

pub fn routes() -> Vec<Route> {
    routes![finish]
}

/// The bearer token of a request that finishes a recovery, as sent.
pub struct SessionToken(pub String);

#[rocket::async_trait]
impl<'r> FromRequest<'r> for SessionToken {
    type Error = &'static str;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        match request.headers().get_one("Authorization").and_then(|a| a.strip_prefix("Bearer ")) {
            Some(token) => Outcome::Success(Self(token.to_owned())),
            None => Outcome::Error((Status::Unauthorized, "No access token provided")),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewKdf {
    pub kdf_type: i32,
    pub iterations: i32,
    pub memory: Option<i32>,
    pub parallelism: Option<i32>,
}

impl NewKdf {
    /// `type:iterations:memory:parallelism`, as the signature covers them:
    /// the last two empty for PBKDF2, which has none.
    pub fn signed(&self) -> String {
        let part = |value: Option<i32>| value.map(|v| v.to_string()).unwrap_or_default();
        let (memory, parallelism) = self.argon2id_only();
        format!("{}:{}:{}:{}", self.kdf_type, self.iterations, part(memory), part(parallelism))
    }

    pub fn argon2id_only(&self) -> (Option<i32>, Option<i32>) {
        if self.kdf_type == UserKdfType::Argon2id as i32 {
            (self.memory, self.parallelism)
        } else {
            (None, None)
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FinishData {
    pub master_password_hash: String,
    /// The user key under the new master key.
    pub key: String,
    pub kdf: NewKdf,
    #[serde(default)]
    pub recovery_code_proof_hash: String,
    #[serde(default)]
    pub recovery_code_wrap: String,
    #[serde(flatten)]
    pub(in crate::api::core) pair: Option<crate::api::core::keykeeper_recovery_helpers::Pair>,
    /// By the user key's signing key, over this session's challenge and these
    /// values.
    pub signature: String,
    /// As a sign-in sends it: "web", "desktop", "mobile".
    pub client_id: Option<String>,
}

const SESSION_ENDED: &str = "Your 15 minutes to finish ran out. Type your recovery code again to go on.";

#[post("/keykeeper/recovery/finish", data = "<data>")]
async fn finish(data: Json<FinishData>, session: SessionToken, ip: ClientIp, conn: DbConn) -> JsonResult {
    ratelimit::check_limit_recovery(&ip.ip)?;
    finish_with(&session.0, &data, &ip, &conn).await
}

pub async fn finish_with(token: &str, data: &FinishData, ip: &ClientIp, conn: &DbConn) -> JsonResult {
    let now = Utc::now().naive_utc();
    // Only the session's hash is looked up. A canceled request's sessions
    // ended with it.
    let Some(session) = RecoverySession::find(token, now, conn).await? else {
        err_code!(SESSION_ENDED, 401)
    };
    let Some(request) = RecoveryRequest::find(&session.request_uuid, conn).await? else {
        err_code!(SESSION_ENDED, 401)
    };
    ratelimit::check_limit_recovery_call(RecoveryCall::Finish, &request.uuid)?;
    let Some(user) = User::find_by_uuid(&request.user_uuid, conn).await.filter(|user| user.enabled) else {
        err!(ENDED)
    };

    // Everything that can refuse it, before anything is told or saved.
    let Some(key) = AccountRecovery::find(&user.uuid, conn)
        .await?
        .and_then(|account| account.signing_key)
        .and_then(|key| signing::public_key_form(&key))
    else {
        err!(NO_SIGNING_KEY)
    };
    let kdf = &data.kdf;
    check_kdf(kdf.kdf_type, kdf.iterations, kdf.memory, kdf.parallelism)?;
    if data.master_password_hash.is_empty() || !wrap_form(&data.key) {
        err!("That isn't a new master password this server can keep. Update the app, then try again.")
    }
    // What rests on email (R5) doesn't finish while the server sends none, as
    // the job that cancels it at its next run decides.
    super::email_still_sent(&request)?;
    let replacement = if request.kind() == Some(RequestKind::Helper) {
        if !data.recovery_code_proof_hash.is_empty() || !data.recovery_code_wrap.is_empty() {
            err!("A helper request keeps your recovery code.")
        }
        let (Some(entry), Some(pair)) = (&request.approved_by, &data.pair) else {
            err!("Make new halves for the helper who helped.")
        };
        let halves = pair.clone().seal(entry, &user.uuid)?;
        let seal = crate::api::core::keykeeper_recovery_helpers::seal::key()?;
        Replacement::Helper {
            halves,
            seal,
            signing_key: data_encoding::BASE64.encode(&key),
        }
    } else {
        if data.pair.is_some() {
            err!(NOT_A_CODE)
        }
        let Some(code) = RecoveryCode::new(&user.uuid, &data.recovery_code_proof_hash, &data.recovery_code_wrap, now)
        else {
            err!(NOT_A_CODE)
        };
        if RecoveryCode::find(&user.uuid, conn).await?.is_some_and(|used| used.same_proof_hash(&code)) {
            err!("That's the recovery code you just used. Make a new one.")
        }
        Replacement::Code(code)
    };
    let hash = NewValues {
        request_id: &request.uuid,
        master_password_hash: &data.master_password_hash,
        key: &data.key,
        kdf: &kdf.signed(),
        code_proof_hash: &data.recovery_code_proof_hash,
        code_wrap: &data.recovery_code_wrap,
    }
    .with_halves(data.pair.as_ref().map_or([""; 4], crate::api::core::keykeeper_recovery_helpers::Pair::values));
    if !signing::verify(&key, Purpose::Finish, &user.uuid, &session.challenge, &hash, &data.signature) {
        err!("This device couldn't show that it opened your account's key, so nothing was saved. Start again.")
    }
    match RecoveryRequest::may_finish(&request.uuid, now, conn).await? {
        Finished::Done {
            ..
        } => {}
        refused => return refuse(refused),
    }
    may_still_skip(&request, conn).await?;

    // The account as a password change saves it.
    let read = Credentials::of(&user);
    let mut user = user;
    (user.client_kdf_type, user.client_kdf_iter) = (kdf.kdf_type, kdf.iterations);
    (user.client_kdf_memory, user.client_kdf_parallelism) = kdf.argon2id_only();
    user.password_hint = None;
    user.stamp_exception = None;
    user.set_password(&data.master_password_hash, Some(data.key.clone()), true, None, conn).await?;
    let (Some(device_id), Some(device_type)) = (request.device_uuid.clone(), request.device_type) else {
        err!(ENDED)
    };
    let name = request.device_name.clone().unwrap_or_default();
    let mut device = match Device::find_by_uuid_and_user(&device_id, &user.uuid, conn).await {
        Some(device) => device,
        None => Device::new(device_id, user.uuid.clone(), name, device_type),
    };
    let sign_in = SignInRecord::new(&user.uuid, &device, SignInHow::Recovery, &ip.ip.to_string(), now);
    let (not_me, not_me_token) = NotMeToken::new(&sign_in, now);

    // That it's finishing first, while the person's sessions still exist;
    // then all of it is saved, or nothing, checked again under the locks; and
    // only what was saved gets its receipt.
    let from = ip.ip.to_string();
    notices::finishing(&user, &request, &from, now, conn).await;
    let uuid = user.uuid.clone();
    let finish = Finish {
        request: request.uuid.clone(),
        session,
        user,
        read,
        replacement,
        sign_in,
        not_me,
    };
    let canceled = match RecoveryRequest::finish_recovery(finish, now, conn).await? {
        Finished::Done {
            canceled,
        } => canceled,
        refused => return refuse(refused),
    };

    crate::api::core::forget_reload_keys(&uuid);
    let Some(user) = User::find_by_uuid(&uuid, conn).await else {
        err!(ENDED)
    };
    // As it was finished: an admin may have reset two-step login since it was
    // read here.
    let Some(request) = RecoveryRequest::find(&request.uuid, conn).await? else {
        err!(ENDED)
    };
    let ends_two_step = request.ends_two_step();
    notices::finished(&user, &request, &from, now, Some(&not_me_token), conn).await;
    super::owners::finished(&request, &from, conn).await;
    notices::canceled(&user.email, &canceled, CanceledBy::PasswordChange, None, conn).await;
    log_user_event(EventType::UserChangedPassword, &user.uuid, device.atype, &ip.ip, conn).await;
    WS_USERS.send_logout(&user, None, conn).await;
    // Its sessions ended, and the refresh token of a device the account knew
    // was replaced with the others'. A device it didn't know gets its row as
    // its sign-in is saved.
    if let Some(saved) = Device::find_by_uuid_and_user(&device.uuid, &user.uuid, conn).await {
        device = saved;
    }
    if ends_two_step {
        log_user_event(EventType::UserRecovered2fa, &user.uuid, device.atype, &ip.ip, conn).await;
        let enforced = enforce_2fa_policy(&user, &user.uuid, device.atype, &ip.ip, conn).await;
        #[cfg(test)]
        let enforced = super::tests::after_the_save(enforced);
        // Saved by now: what follows a saved recovery runs as far as it can,
        // and a failure (the mail service refusing an organization's notice)
        // is logged, never answered, so the device isn't told the new master
        // password and recovery code weren't saved when they were (review
        // RW2-2), as the admin's account recovery runs what follows its save.
        if let Err(e) = enforced {
            error!("A finished recovery's two-step rule didn't all go through: {e:#?}");
        }
    }
    // It asked for no second step, since the account had none when it started
    // or it was reset while it waited, and two-step login stays as it is: if
    // it's on by now, the new master password is saved, and signing in with it
    // asks for the second step.
    let asked_for_none = matches!(request.second_step(), Some(RequestSecondStep::NoTwoStep | RequestSecondStep::Reset));
    let ask_second_step = asked_for_none && super::second_steps(&user.uuid, conn).await.on;
    recovered_sign_in(&user, &mut device, data.client_id.clone(), ask_second_step, ip, conn).await
}

/// Why a finish was refused, with nothing saved.
fn refuse(finished: Finished) -> JsonResult {
    match finished {
        Finished::Strict => err!(STRICT_REFUSED),
        Finished::SessionEnded => err_code!(SESSION_ENDED, 401),
        Finished::Refused(request) if request.state() == Some(RequestState::Canceled) => err!(CANCELED),
        Finished::Refused(_)
        | Finished::Gone
        | Finished::Done {
            ..
        } => err!(ENDED),
    }
}
