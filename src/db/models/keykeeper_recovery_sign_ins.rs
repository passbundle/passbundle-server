// Keykeeper: the sign-in history and "This wasn't me" (DESIGN.md, "Sign-in
// history and 'This wasn't me'", in the meta repo). Each sign-in that gets
// a session adds a row: when, the device, how, the address, and whether it
// passed a second step that counts, kept 90 days. No place is kept: it's
// worked out from the address when it's shown. It's the person's alone: every
// read here is by the account it belongs to, and nothing an organization or
// an MSP reads goes through this file. A sign-in that fails keeps nothing.
//
// A "This wasn't me" link names one sign-in, with a token kept only as its
// SHA-256, good for 7 days and once; a reset from a device that still unlocks
// gets one too when it's saved, kept with its request
// (keykeeper_recovery_resets.rs).
//
// A sign-in's row is saved in one transaction with its session
// (`Device::save_signed_in`), so neither is ever there without the other, and
// under the account's lock, so what signs a device out, which holds it too
// (in the order keykeeper_recovery_steps.rs takes them), sees either the
// whole sign-in or none of it. The device's row itself is made only then:
// a sign-in that two-step login or the new-device check holds leaves none.
//
// Each device's sessions are kept beside it (`DeviceSession`): for each
// sign-in, the SHA-256 of the refresh token that sign-in gave it, up to
// `SIGN_IN_SESSIONS_PER_DEVICE`, so a second tab of the web vault, which is
// the same device, signs in without signing the first one out. A refresh
// finds its session by that hash. A device whose sessions all ended (its
// account's sessions ended, or it was signed out) has none, and its next
// sign-in is a new one, with its email and "This wasn't me" link.

use chrono::{NaiveDateTime, TimeDelta};
use diesel::{
    prelude::*,
    result::Error::{NotFound, QueryBuilderError},
};

use crate::{
    api::{ApiResult, EmptyResult},
    auth::AuthMethod,
    db::{
        DbConn, DbConnInner,
        keykeeper_schema::{
            keykeeper_device_proofs, keykeeper_device_sessions, keykeeper_not_me_tokens, keykeeper_recovery_requests,
            keykeeper_sign_in_history, keykeeper_sso_link_sessions, keykeeper_sso_link_tickets, known_device_tokens,
            new_device_checks, push_endpoints, two_step_setup_sessions,
        },
        schema::{auth_requests, devices, twofactor, users},
        write_locked,
    },
    error::MapResult,
    util::get_uuid,
};

use super::{
    Device, DeviceId, SessionsEnded, SetupCause, SetupMark, SignedIn, TwoFactor, TwoFactorType, User, UserId,
    check_signed_in,
    keykeeper_recovery::{
        AccountRecovery, CANCELED_BY_NOT_ME, RecoveryRequest, RequestKind, RequestSecondStep, RequestState,
    },
    keykeeper_recovery_steps::{ENDED_DAYS, Ended, cancel_open},
    sso_hash, sso_random,
};
use crate::auth::{DEFAULT_REFRESH_VALIDITY, MOBILE_REFRESH_VALIDITY};

/// How long a sign-in is kept in the history.
pub const SIGN_IN_HISTORY_DAYS: i64 = 90;
/// The most sign-ins shown at once, the newest: a script that signs in with
/// an API key all day adds many.
const MOST_SHOWN: i64 = 500;
/// How long a "This wasn't me" link works.
pub const NOT_ME_DAYS: i64 = 7;

/// How a sign-in got its session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignInHow {
    Password,
    SingleSignOn,
    /// Another device's approval.
    DeviceApproval,
    ApiKey,
    /// A recovery's end.
    Recovery,
}

impl SignInHow {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::SingleSignOn => "sso",
            Self::DeviceApproval => "device",
            Self::ApiKey => "api-key",
            Self::Recovery => "recovery",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        [Self::Password, Self::SingleSignOn, Self::DeviceApproval, Self::ApiKey, Self::Recovery]
            .into_iter()
            .find(|how| how.as_str() == text)
    }

    /// How a session from the token endpoint signed in. An organization's API
    /// key signs nobody in.
    pub fn of(method: &AuthMethod) -> Option<Self> {
        match method {
            AuthMethod::Password => Some(Self::Password),
            AuthMethod::Sso => Some(Self::SingleSignOn),
            AuthMethod::AuthRequest => Some(Self::DeviceApproval),
            AuthMethod::UserApiKey => Some(Self::ApiKey),
            AuthMethod::OrgApiKey => None,
        }
    }
}

/// One sign-in in the account's history.
#[derive(Clone, Debug, Queryable, Insertable)]
#[diesel(table_name = keykeeper_sign_in_history)]
pub struct SignInRecord {
    pub uuid: String,
    pub user_uuid: UserId,
    pub created_at: NaiveDateTime,
    pub device_uuid: DeviceId,
    pub device_type: i32,
    pub device_name: String,
    /// `SignInHow`.
    pub how: String,
    /// The address it came from, as the server saw it.
    pub ip: String,
    /// The second step it passed, where it's one that counts on the ways back
    /// (H-D: "authenticator" or "security-key"), and nothing otherwise, a
    /// remembered device included.
    pub second_step: Option<String>,
}

impl SignInRecord {
    pub fn new(user: &UserId, device: &Device, how: SignInHow, ip: &str, now: NaiveDateTime) -> Self {
        Self {
            uuid: get_uuid(),
            user_uuid: user.clone(),
            created_at: now,
            device_uuid: device.uuid.clone(),
            device_type: device.atype,
            device_name: device.name.clone(),
            how: how.as_str().to_owned(),
            ip: ip.to_owned(),
            second_step: None,
        }
    }

    /// With the second step it passed.
    #[must_use]
    pub fn with_second_step(mut self, second_step: Option<RequestSecondStep>) -> Self {
        self.second_step = second_step.map(|step| step.as_str().to_owned());
        self
    }

    /// One by itself, for tests: a sign-in's is saved with its session.
    #[cfg(test)]
    pub async fn insert(&self, conn: &DbConn) -> EmptyResult {
        let row = self.clone();
        conn.run(move |conn| diesel::insert_into(keykeeper_sign_in_history::table).values(&row).execute(conn))
            .await
            .map_res("Error saving a sign-in")
    }

    /// Takes it back, with its link: the sign-in didn't get a session after
    /// all.
    pub async fn remove(&self, conn: &DbConn) -> EmptyResult {
        let id = self.uuid.clone();
        conn.run(move |conn| {
            diesel::delete(keykeeper_sign_in_history::table.filter(keykeeper_sign_in_history::uuid.eq(id)))
                .execute(conn)
        })
        .await
        .map_res("Error removing a sign-in")
    }

    /// The account's sign-ins, newest first, at most 500.
    pub async fn find_by_user(user: &UserId, conn: &DbConn) -> ApiResult<Vec<Self>> {
        let user = user.clone();
        conn.run(move |conn| {
            keykeeper_sign_in_history::table
                .filter(keykeeper_sign_in_history::user_uuid.eq(user))
                .order(keykeeper_sign_in_history::created_at.desc())
                .limit(MOST_SHOWN)
                .load::<Self>(conn)
        })
        .await
        .map_res("Error reading the sign-in history")
    }

    /// Whether `device` has proved itself at or after `since` (M2): it
    /// finished getting back in, or passed a second step that counts, at a
    /// sign-in or in Settings; or, on an account with no second step that
    /// counts, showed the master password, at a sign-in or in Settings. On an
    /// account with one, a sign-in that showed the password alone, with a
    /// remembered device in place of the second step, proves nothing. In the
    /// caller's transaction.
    pub(super) fn proved_since(
        user: &UserId,
        device: &DeviceId,
        since: NaiveDateTime,
        conn: &mut DbConnInner,
    ) -> QueryResult<bool> {
        let counting = twofactor::table
            .filter(twofactor::user_uuid.eq(user))
            .filter(twofactor::enabled.eq(true))
            .filter(
                twofactor::atype
                    .eq(TwoFactorType::Authenticator as i32)
                    .or(twofactor::atype.eq(TwoFactorType::Webauthn as i32).and(twofactor::data.ne("[]"))),
            )
            .count()
            .get_result::<i64>(conn)?
            > 0;
        let mut proofs = vec![SignInHow::Recovery.as_str()];
        if !counting {
            proofs.push(SignInHow::Password.as_str());
        }
        let signed_in = keykeeper_sign_in_history::table
            .filter(keykeeper_sign_in_history::user_uuid.eq(user))
            .filter(keykeeper_sign_in_history::device_uuid.eq(device))
            .filter(keykeeper_sign_in_history::created_at.ge(since))
            .filter(
                keykeeper_sign_in_history::how.eq_any(proofs).or(keykeeper_sign_in_history::second_step.is_not_null()),
            )
            .count()
            .get_result::<i64>(conn)?;
        let mut shown = vec![DeviceProof::SECOND_STEP];
        if !counting {
            shown.push(DeviceProof::PASSWORD);
        }
        let in_settings = keykeeper_device_proofs::table
            .filter(keykeeper_device_proofs::user_uuid.eq(user))
            .filter(keykeeper_device_proofs::device_uuid.eq(device))
            .filter(keykeeper_device_proofs::proved_at.ge(since))
            .filter(keykeeper_device_proofs::kind.eq_any(shown))
            .count()
            .get_result::<i64>(conn)?;
        Ok(signed_in + in_settings > 0)
    }

    /// Deletes everyone's sign-ins from before `before`, and what devices
    /// showed in Settings before then, for the daily job. A device's session
    /// stays as long as the device does.
    pub async fn delete_older_than(before: NaiveDateTime, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::delete(keykeeper_device_proofs::table.filter(keykeeper_device_proofs::proved_at.lt(before)))
                .execute(conn)?;
            diesel::delete(keykeeper_sign_in_history::table.filter(keykeeper_sign_in_history::created_at.lt(before)))
                .execute(conn)
        })
        .await
        .map_res("Error cleaning up the sign-in history")
    }
}

/// A "This wasn't me" link's token, for one sign-in.
#[derive(Clone, Debug, Queryable, Insertable)]
#[diesel(table_name = keykeeper_not_me_tokens)]
pub struct NotMeToken {
    pub token_hash: String,
    pub user_uuid: UserId,
    pub sign_in_uuid: String,
    pub expires_at: NaiveDateTime,
}

impl NotMeToken {
    /// A new token for `sign_in`, good for 7 days, and its value.
    pub fn new(sign_in: &SignInRecord, now: NaiveDateTime) -> (Self, String) {
        let token = sso_random();
        let row = Self {
            token_hash: sso_hash(&token),
            user_uuid: sign_in.user_uuid.clone(),
            sign_in_uuid: sign_in.uuid.clone(),
            expires_at: now + TimeDelta::days(NOT_ME_DAYS),
        };
        (row, token)
    }

    #[cfg(test)]
    pub async fn insert(&self, conn: &DbConn) -> EmptyResult {
        let row = self.clone();
        conn.run(move |conn| diesel::insert_into(keykeeper_not_me_tokens::table).values(&row).execute(conn))
            .await
            .map_res("Error saving a link")
    }

    /// The row a token names, if it still works.
    #[cfg(test)]
    pub async fn find(token: &str, now: NaiveDateTime, conn: &DbConn) -> ApiResult<Option<Self>> {
        let hash = sso_hash(token);
        conn.run(move |conn| Self::read(&hash, now, conn)).await.map_res("Error reading a link")
    }

    /// The same by the token's hash, in the caller's transaction.
    fn read(hash: &str, now: NaiveDateTime, conn: &mut DbConnInner) -> QueryResult<Option<Self>> {
        keykeeper_not_me_tokens::table
            .filter(keykeeper_not_me_tokens::token_hash.eq(hash))
            .filter(keykeeper_not_me_tokens::expires_at.gt(now))
            .first::<Self>(conn)
            .optional()
    }

    /// Deletes everyone's links that ran out before `now`.
    pub async fn delete_expired(now: NaiveDateTime, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::delete(keykeeper_not_me_tokens::table.filter(keykeeper_not_me_tokens::expires_at.le(now)))
                .execute(conn)
        })
        .await
        .map_res("Error cleaning up links")
    }
}

/// What a "This wasn't me" link is about: the device of the one sign-in it
/// names, or the device whose reset, without the old master password, was
/// saved.
#[derive(Clone, Debug)]
pub struct NotMeLink {
    token_hash: String,
    pub user: UserId,
    pub device: DeviceId,
    pub device_type: i32,
    pub device_name: String,
    pub ip: String,
    pub at: NaiveDateTime,
    /// How it signed in. None for a reset, which isn't a sign-in.
    pub how: Option<SignInHow>,
}

impl NotMeLink {
    /// Whether someone has set a new master password with it, which the
    /// person it was sent to doesn't know.
    pub fn new_password_set(&self) -> bool {
        self.how.is_none_or(|how| how == SignInHow::Recovery)
    }

    /// The link a token names, if it still works: looked up by the token's
    /// hash. Nothing else's token is one: a link that cancels a request, or
    /// signs the device that canceled it out, is kept elsewhere or with a
    /// request in another state.
    pub async fn find(token: &str, now: NaiveDateTime, conn: &DbConn) -> ApiResult<Option<Self>> {
        let hash = sso_hash(token);
        conn.run(move |conn| Self::read(&hash, now, conn)).await.map_res("Error reading a link")
    }

    fn read(hash: &str, now: NaiveDateTime, conn: &mut DbConnInner) -> QueryResult<Option<Self>> {
        if let Some(token) = NotMeToken::read(hash, now, conn)? {
            let sign_in = keykeeper_sign_in_history::table
                .filter(keykeeper_sign_in_history::uuid.eq(&token.sign_in_uuid))
                .filter(keykeeper_sign_in_history::user_uuid.eq(&token.user_uuid))
                .first::<SignInRecord>(conn)
                .optional()?;
            return Ok(sign_in.map(|sign_in| Self {
                token_hash: hash.to_owned(),
                how: SignInHow::parse(&sign_in.how),
                user: sign_in.user_uuid,
                device: sign_in.device_uuid,
                device_type: sign_in.device_type,
                device_name: sign_in.device_name,
                ip: sign_in.ip,
                at: sign_in.created_at,
            }));
        }
        let reset = keykeeper_recovery_requests::table
            .filter(keykeeper_recovery_requests::cancel_token_hash.eq(hash))
            .filter(keykeeper_recovery_requests::state.eq(RequestState::Done.as_str()))
            .filter(keykeeper_recovery_requests::kind.eq(RequestKind::PinReset.as_str()))
            .filter(keykeeper_recovery_requests::finished_at.gt(now - TimeDelta::days(NOT_ME_DAYS)))
            .first::<RecoveryRequest>(conn)
            .optional()?;
        Ok(reset.and_then(|reset| {
            Some(Self {
                token_hash: hash.to_owned(),
                how: None,
                user: reset.user_uuid,
                device: reset.device_uuid?,
                device_type: reset.device_type?,
                device_name: reset.device_name.unwrap_or_default(),
                ip: reset.ip,
                at: reset.finished_at?,
            })
        }))
    }

    /// "This wasn't me", under the account's locks, in one transaction: the
    /// link is used up, the device is signed out, every request to get back
    /// in is canceled, and the account's next unlock asks for a new master
    /// password, where it has one. Every device that got in on its approval
    /// goes too, and no sign-in another device asked for goes on. None if the
    /// link was used, or ran out, meanwhile, and then nothing happens. Gives
    /// back the requests it canceled and the devices it signed out.
    pub async fn sign_out(&self, now: NaiveDateTime, conn: &DbConn) -> ApiResult<Option<Ended>> {
        let hash = self.token_hash.clone();
        RecoveryRequest::account_locked(&self.user, conn, move |conn| {
            let Some(link) = Self::read(&hash, now, conn)? else {
                return Ok(None);
            };
            diesel::delete(keykeeper_not_me_tokens::table.filter(keykeeper_not_me_tokens::token_hash.eq(&hash)))
                .execute(conn)?;
            diesel::update(
                keykeeper_recovery_requests::table.filter(keykeeper_recovery_requests::cancel_token_hash.eq(&hash)),
            )
            .set(keykeeper_recovery_requests::cancel_token_hash.eq(None::<String>))
            .execute(conn)?;
            wasnt_me(&link.user, &link.device, link.new_password_set(), now, conn).map(Some)
        })
        .await
    }
}

/// What "This wasn't me" does about `device`, in the caller's transaction,
/// which holds the account's locks: the device is signed out, with every one
/// that got in on its approval, no sign-in another device asked for goes on,
/// every request to get back in is canceled, and the account's next unlock
/// asks for a new master password, where it has one that the person knows.
/// Not where that device set it (`new_password_set`: it finished getting back
/// in, or its reset was saved): the change page asks for the current one,
/// which the person never knew, so every unlock would lock them out (review
/// RW2-1). They set their own from a device that still unlocks instead.
/// Gives back the requests it canceled and the devices it signed out.
fn wasnt_me(
    user: &UserId,
    device: &DeviceId,
    new_password_set: bool,
    now: NaiveDateTime,
    conn: &mut DbConnInner,
) -> QueryResult<Ended> {
    let devices = end_device(user, device, conn)?;
    // Someone else is in: nothing they started that lets a device in goes on.
    end_ways_in(user, conn)?;
    let password = users::table.filter(users::uuid.eq(user)).select(users::password_hash).first::<Vec<u8>>(conn)?;
    if !password.is_empty() && !new_password_set {
        AccountRecovery::must_change_password(user, conn)?;
    }
    let canceled = cancel_open(user, CANCELED_BY_NOT_ME, |_| true, now, conn)?;
    Ok(Ended {
        canceled,
        devices,
    })
}

/// What "This wasn't me" from a signed-in device found for a recovery.
pub enum RecoveredNotMe {
    /// Not one of the account's recoveries a signed-in device may answer:
    /// nothing happened.
    NotAnswerable,
    /// One the account's sessions ended after (a new master password, a key
    /// change, another recovery, "Deauthorize sessions"): its device was
    /// signed out then, with every other, and nothing happened now.
    SessionsEndedSince,
    /// Answered: the recovery, and what it ended.
    Answered(Box<RecoveryRequest>, Ended),
    /// Answered before: nothing happened now.
    AnsweredBefore(Box<RecoveryRequest>),
}

/// "This wasn't me" from a session of the account on `caller`, for the
/// recovery `id` its sign-in told of (`KeykeeperRecovered`): one of the
/// account's own recoveries, finished in the last 90 days on another device,
/// with no end of the account's sessions since (`not_me_open`), as its
/// email's link has none. It does what the email's link does about that
/// recovery's device (`wasnt_me`), under the same locks, in one transaction,
/// once: asked again, it does nothing more (`not_me_answered`, review
/// RW2-3), whatever happened since. For any other request nothing happens.
pub async fn not_me_for_recovery(
    user: &UserId,
    id: &str,
    caller: &DeviceId,
    now: NaiveDateTime,
    conn: &DbConn,
) -> ApiResult<RecoveredNotMe> {
    let (owner, id, caller) = (user.clone(), id.to_owned(), caller.clone());
    RecoveryRequest::account_locked(user, conn, move |conn| {
        let since = now - TimeDelta::days(ENDED_DAYS);
        let answerable = |r: &RecoveryRequest| {
            r.user_uuid == owner
                && r.state() == Some(RequestState::Done)
                && r.kind().is_some_and(RequestKind::is_recovery)
                && r.finished_at.is_some_and(|at| at > since)
                && r.device_uuid.as_ref().is_some_and(|device| *device != caller)
        };
        let Some(request) = RecoveryRequest::read(&id, conn)?.filter(answerable) else {
            return Ok(RecoveredNotMe::NotAnswerable);
        };
        let Some(device) = request.device_uuid.clone() else {
            return Ok(RecoveredNotMe::NotAnswerable);
        };
        if request.not_me_answered {
            return Ok(RecoveredNotMe::AnsweredBefore(Box::new(request)));
        }
        if !request.not_me_open {
            return Ok(RecoveredNotMe::SessionsEndedSince);
        }
        let new_password_set = request.kind() != Some(RequestKind::SecondStep);
        let ended = wasnt_me(&owner, &device, new_password_set, now, conn)?;
        diesel::update(keykeeper_recovery_requests::table.filter(keykeeper_recovery_requests::uuid.eq(&request.uuid)))
            .set(keykeeper_recovery_requests::not_me_answered.eq(true))
            .execute(conn)?;
        Ok(RecoveredNotMe::Answered(Box::new(request), ended))
    })
    .await
}

/// What the history keeps of a sign-in about to get its session: its row, and
/// for a device the account hasn't used, its email's "This wasn't me" link;
/// and for a sign-in with another device's approval, that device.
pub struct KeptSignIn {
    pub sign_in: SignInRecord,
    pub not_me: Option<NotMeToken>,
    pub approved_by: Option<DeviceId>,
}

const CHANGED_MEANWHILE: &str = "Your account changed while you were signing in. Try again.";

/// The kind a sign-in's session is kept as (`SessionKind::SignIn`).
pub(super) const SIGN_IN_SESSION: &str = "refresh";

impl Device {
    /// The device whose sign-in session `token` is, a refresh token's
    /// `device_token`, found by its SHA-256 (one indexed read): with that
    /// token as its own, so the tokens a refresh answers with go on with
    /// that session, never another sign-in's on the device. None once that
    /// session ended; a database error is an error, never that.
    pub async fn find_by_session_token(token: &str, conn: &DbConn) -> ApiResult<Option<Self>> {
        let hash = sso_hash(token);
        let found = conn
            .run(move |conn| {
                let Some((user, device)) = keykeeper_device_sessions::table
                    .filter(keykeeper_device_sessions::session_hash.eq(&hash))
                    .filter(keykeeper_device_sessions::kind.eq(SessionKind::SignIn.as_str()))
                    .select((keykeeper_device_sessions::user_uuid, keykeeper_device_sessions::device_uuid))
                    .first::<(UserId, DeviceId)>(conn)
                    .optional()?
                else {
                    return Ok::<_, diesel::result::Error>(None);
                };
                devices::table
                    .filter(devices::user_uuid.eq(user))
                    .filter(devices::uuid.eq(device))
                    .first::<Self>(conn)
                    .optional()
            })
            .await
            .map_res("Error loading a session")?;
        Ok(found.map(|mut device| {
            token.clone_into(&mut device.refresh_token);
            device
        }))
    }

    /// The session a sign-in gets, saved in one transaction with what the
    /// history keeps of it: if either can't be, there's no session. The
    /// account's lock comes first, and its security stamp must still be the
    /// one the sign-in was checked against, so a sign-in checked with a master
    /// password that was changed meanwhile gets none; nor does one on a device
    /// that was signed out meanwhile, whose old refresh token stays dead, or
    /// one with another device's approval when that device was signed out
    /// meanwhile. A device that never finished a sign-in has no row until
    /// now. None is kept in the history for the sign-in a finished recovery
    /// ends in, which the finish kept itself; its session is kept here as any
    /// other. `proof` is what the person showed to start it, as the server
    /// just took it.
    pub async fn save_signed_in_with(
        &mut self,
        user: &User,
        proof: Option<SessionProof>,
        kept: Option<KeptSignIn>,
        conn: &DbConn,
    ) -> EmptyResult {
        self.save_session(user, kept, SessionKind::SignIn, proof, conn).await.map(drop)
    }

    /// The same, for a test that doesn't look at what the person showed.
    #[cfg(test)]
    pub async fn save_signed_in(&mut self, user: &User, kept: Option<KeptSignIn>, conn: &DbConn) -> EmptyResult {
        self.save_signed_in_with(user, None, kept, conn).await
    }

    /// The same for an API key's sign-in, whose session is the device's API
    /// key session, apart from a sign-in's: it never replaces one. Gives back
    /// the session's hash, which its access token names.
    pub async fn save_api_key_signed_in(
        &mut self,
        user: &User,
        kept: Option<KeptSignIn>,
        conn: &DbConn,
    ) -> ApiResult<String> {
        self.save_session(user, kept, SessionKind::ApiKey, None, conn).await
    }

    async fn save_session(
        &mut self,
        user: &User,
        kept: Option<KeptSignIn>,
        kind: SessionKind,
        proof: Option<SessionProof>,
        conn: &DbConn,
    ) -> ApiResult<String> {
        let first = self.is_new();
        let now = chrono::Utc::now().naive_utc();
        self.updated_at = finished_at(self.created_at, now);
        let (device, signed_in) = (&*self, SignedIn::of(user));
        let saved = conn
            .run(move |conn| {
                write_locked(
                    conn,
                    // Another stamp than the sign-in was checked against.
                    |conn| {
                        check_signed_in(&signed_in, conn).map_err(|e| match e {
                            QueryBuilderError(_) => NotFound,
                            e => e,
                        })
                    },
                    |conn| {
                        // The device that approved it must still be signed in:
                        // one signed out meanwhile approves nothing.
                        let approved_by = kept.as_ref().and_then(|kept| kept.approved_by.as_ref());
                        if let Some(approver) = approved_by
                            && !DeviceSession::signed_in_now(&device.user_uuid, approver, now, conn)?
                        {
                            return Ok(None);
                        }
                        let row = devices::table
                            .filter(devices::uuid.eq(&device.uuid))
                            .filter(devices::user_uuid.eq(&device.user_uuid));
                        let updated = diesel::update(row).set(device).execute(conn)?;
                        if updated == 0 && first {
                            diesel::insert_into(devices::table).values(device).execute(conn)?;
                        } else if updated != 1 {
                            return Err(NotFound);
                        }
                        let hash = match kind {
                            SessionKind::SignIn => DeviceSession::start(device, approved_by, proof, conn)?,
                            SessionKind::ApiKey => DeviceSession::start_api_key(device, conn)?,
                        };
                        if let Some(kept) = kept {
                            diesel::insert_into(keykeeper_sign_in_history::table)
                                .values(&kept.sign_in)
                                .execute(conn)?;
                            if let Some(not_me) = kept.not_me {
                                diesel::insert_into(keykeeper_not_me_tokens::table).values(&not_me).execute(conn)?;
                            }
                        }
                        Ok(Some(hash))
                    },
                )
            })
            .await;
        match saved {
            Ok(Some(hash)) => Ok(hash),
            Ok(None) | Err(NotFound) => err!(CHANGED_MEANWHILE),
            Err(e) => Err::<String, _>(e).map_res("Error saving the sign-in"),
        }
    }
}

/// When a device finished its sign-in, as it's kept: at least a microsecond
/// after it was made, so one that finished never reads as one that hasn't
/// (`Device::is_new`), however quick, or behind, the clock.
fn finished_at(created: NaiveDateTime, now: NaiveDateTime) -> NaiveDateTime {
    now.max(created + TimeDelta::microseconds(1))
}

/// How many sign-in sessions a device keeps: a sign-in past them ends the one
/// that started first, so a script that signs in again and again can't pile
/// them up. An API key's session isn't one of them.
pub const SIGN_IN_SESSIONS_PER_DEVICE: usize = 10;

/// What kind of session a device has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SessionKind {
    /// A sign-in's, with a refresh token.
    SignIn,
    /// An API key's, whose tokens last two hours and aren't refreshed.
    ApiKey,
}

impl SessionKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::SignIn => SIGN_IN_SESSION,
            Self::ApiKey => "api-key",
        }
    }
}

/// What the person showed to start a sign-in's session, kept with it from the
/// moment the server took it, never read from what a sign-in sends or worked
/// out later. None for a session with a device's approval alone, and for one
/// from before it was kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionProof {
    /// The master password, typed there, or just chosen there at the end of a
    /// recovery.
    Password,
    /// The organization's single sign-on, or the server's.
    SingleSignOn,
}

impl SessionProof {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::SingleSignOn => "single-sign-on",
        }
    }

    /// Whether a web vault session stays, held back, when a two-step rule
    /// comes to cover its person: one they proved who they are in themselves.
    /// A master password typed there does, also where another device then
    /// approved it as new. Anything else that a device approved doesn't, nor
    /// does one that doesn't say what was shown.
    fn stays(kept: Option<&str>, approved_by: Option<&DeviceId>) -> bool {
        match kept {
            Some(proof) if proof == Self::Password.as_str() => true,
            Some(proof) if proof == Self::SingleSignOn.as_str() => approved_by.is_none(),
            _ => false,
        }
    }
}

/// A device's sessions, from the sign-in that started each: a sign-in's, whose
/// hash is the SHA-256 of the refresh token it was given, one for each sign-in
/// up to `SIGN_IN_SESSIONS_PER_DEVICE`, and an API key's, whose hash is a
/// random id. Each access token names its session's
/// (`LoginJwtClaims::keykeeper_session`), and is taken only while that session
/// is live (`DeviceSession::admits`); a refresh token is taken only while its
/// own is (`Device::find_by_session_token`).
pub struct DeviceSession;

/// A session row: the device, its hash, its kind, and when it started.
type SessionRow = (DeviceId, String, String, NaiveDateTime);

impl DeviceSession {
    /// The session `device`'s sign-in starts, in the caller's transaction,
    /// beside the sign-in sessions it has: past `SIGN_IN_SESSIONS_PER_DEVICE`,
    /// the one that started first ends. Gives back its hash.
    fn start(
        device: &Device,
        approved_by: Option<&DeviceId>,
        proof: Option<SessionProof>,
        conn: &mut DbConnInner,
    ) -> QueryResult<String> {
        let hash = sso_hash(&device.refresh_token);
        Self::keep_in(device, &hash, SessionKind::SignIn, approved_by, proof, conn)?;
        Self::keep_newest(&device.user_uuid, &device.uuid, &hash, conn)?;
        Ok(hash)
    }

    /// The device's sign-in sessions past `SIGN_IN_SESSIONS_PER_DEVICE` end,
    /// those that started first, never `kept`, the one just started.
    fn keep_newest(user: &UserId, device: &DeviceId, kept: &str, conn: &mut DbConnInner) -> QueryResult<()> {
        let older: Vec<String> = keykeeper_device_sessions::table
            .filter(keykeeper_device_sessions::user_uuid.eq(user))
            .filter(keykeeper_device_sessions::device_uuid.eq(device))
            .filter(keykeeper_device_sessions::kind.eq(SessionKind::SignIn.as_str()))
            .filter(keykeeper_device_sessions::session_hash.ne(kept))
            .order((keykeeper_device_sessions::started_at.desc(), keykeeper_device_sessions::session_hash.desc()))
            .select(keykeeper_device_sessions::session_hash)
            .load(conn)?;
        for ended in older.into_iter().skip(SIGN_IN_SESSIONS_PER_DEVICE - 1) {
            diesel::delete(
                keykeeper_device_sessions::table
                    .filter(keykeeper_device_sessions::user_uuid.eq(user))
                    .filter(keykeeper_device_sessions::device_uuid.eq(device))
                    .filter(keykeeper_device_sessions::session_hash.eq(ended)),
            )
            .execute(conn)?;
        }
        Ok(())
    }

    /// `device`'s API key session, in the caller's transaction: the one it
    /// has, so two scripts that sign in with the key on one device don't end
    /// each other's, or a new one once it was signed out or the account's
    /// sessions ended. Gives back its hash.
    fn start_api_key(device: &Device, conn: &mut DbConnInner) -> QueryResult<String> {
        let kind = SessionKind::ApiKey.as_str();
        let kept = Self::rows(&device.user_uuid, Some(&device.uuid), conn)?;
        if let Some((_, hash, _, _)) = kept.iter().find(|row| row.2 == kind) {
            return Ok(hash.clone());
        }
        let hash = sso_hash(&sso_random());
        Self::keep_in(device, &hash, SessionKind::ApiKey, None, None, conn)?;
        Ok(hash)
    }

    fn keep_in(
        device: &Device,
        hash: &str,
        kind: SessionKind,
        approved_by: Option<&DeviceId>,
        proof: Option<SessionProof>,
        conn: &mut DbConnInner,
    ) -> QueryResult<()> {
        let (user, id) = (&device.user_uuid, &device.uuid);
        // A device has one API key session, and a sign-in's goes beside the
        // others (`start`): kept again with the same refresh token, it's the
        // same session, kept anew.
        let own = keykeeper_device_sessions::table
            .filter(keykeeper_device_sessions::user_uuid.eq(user))
            .filter(keykeeper_device_sessions::device_uuid.eq(id));
        match kind {
            SessionKind::ApiKey => {
                diesel::delete(own.filter(keykeeper_device_sessions::kind.eq(kind.as_str()))).execute(conn)?;
            }
            SessionKind::SignIn => {
                diesel::delete(own.filter(keykeeper_device_sessions::session_hash.eq(hash))).execute(conn)?;
            }
        }
        diesel::insert_into(keykeeper_device_sessions::table)
            .values((
                keykeeper_device_sessions::user_uuid.eq(user),
                keykeeper_device_sessions::device_uuid.eq(id),
                keykeeper_device_sessions::session_hash.eq(hash),
                keykeeper_device_sessions::kind.eq(kind.as_str()),
                keykeeper_device_sessions::approved_by.eq(approved_by),
                keykeeper_device_sessions::started_at.eq(device.updated_at),
                keykeeper_device_sessions::proof.eq(proof.map(SessionProof::as_str)),
            ))
            .execute(conn)
            .map(drop)
    }

    /// The sign-in session of a device a test signed in without a sign-in.
    #[cfg(test)]
    pub async fn keep(device: &Device, conn: &DbConn) {
        let (user, id, at) = (device.user_uuid.clone(), device.uuid.clone(), device.updated_at);
        let mut kept = Device::new(id, user, device.name.clone(), device.atype);
        (kept.refresh_token, kept.updated_at) = (device.refresh_token.clone(), at);
        conn.run(move |conn| Self::start(&kept, None, None, conn).map(drop)).await.unwrap();
    }

    /// The account's session rows, or one device's.
    fn rows(user: &UserId, device: Option<&DeviceId>, conn: &mut DbConnInner) -> QueryResult<Vec<SessionRow>> {
        let mut query = keykeeper_device_sessions::table
            .filter(keykeeper_device_sessions::user_uuid.eq(user))
            .select((
                keykeeper_device_sessions::device_uuid,
                keykeeper_device_sessions::session_hash,
                keykeeper_device_sessions::kind,
                keykeeper_device_sessions::started_at,
            ))
            .into_boxed();
        if let Some(device) = device {
            query = query.filter(keykeeper_device_sessions::device_uuid.eq(device));
        }
        query.load::<SessionRow>(conn)
    }

    /// Whether a session of `device`, as it's kept, is live: it's one of the
    /// two kinds, and the device has finished a sign-in and been used recently
    /// enough that it hasn't run out. A session that ended has no row: its
    /// account's sessions ended, its device was signed out, or it was the
    /// oldest of the device's sign-in sessions when one more started.
    fn is_live(device: &Device, row: &SessionRow, now: NaiveDateTime) -> bool {
        let lasts = if device.is_mobile() {
            *MOBILE_REFRESH_VALIDITY
        } else {
            *DEFAULT_REFRESH_VALIDITY
        };
        let used = !device.is_new() && device.updated_at + lasts > now;
        let kind = &row.2;
        used && (kind == SessionKind::SignIn.as_str() || kind == SessionKind::ApiKey.as_str())
    }

    /// Whether the sign-in session `hash` of `device` is live, in the caller's
    /// transaction: what a reset started in that session needs to go on
    /// (keykeeper_recovery_resets).
    pub(super) fn live_in(
        user: &UserId,
        device: &DeviceId,
        hash: &str,
        now: NaiveDateTime,
        conn: &mut DbConnInner,
    ) -> QueryResult<bool> {
        let Some(kept) = devices::table
            .filter(devices::user_uuid.eq(user))
            .filter(devices::uuid.eq(device))
            .first::<Device>(conn)
            .optional()?
        else {
            return Ok(false);
        };
        let rows = Self::rows(user, Some(device), conn)?;
        Ok(rows.iter().any(|row| {
            row.2 == SessionKind::SignIn.as_str()
                && crate::crypto::ct_eq(&row.1, hash)
                && Self::is_live(&kept, row, now)
        }))
    }

    /// The account's devices that still have a session, however long ago they
    /// signed in, with when that session started (a sign-in's, where it has
    /// one), and whether it's a sign-in's: an API key's can't answer anything.
    pub async fn live(user: &UserId, now: NaiveDateTime, conn: &DbConn) -> ApiResult<Vec<(Device, NaiveDateTime)>> {
        Ok(Self::live_kinds(user, now, conn).await?.into_iter().map(|(device, started, _)| (device, started)).collect())
    }

    /// The account's devices with a sign-in's session live: those that can
    /// answer a new device's sign-in.
    pub async fn signed_in(user: &UserId, now: NaiveDateTime, conn: &DbConn) -> ApiResult<Vec<Device>> {
        Ok(Self::live_kinds(user, now, conn)
            .await?
            .into_iter()
            .filter(|(_, _, sign_in)| *sign_in)
            .map(|(d, _, _)| d)
            .collect())
    }

    async fn live_kinds(
        user: &UserId,
        now: NaiveDateTime,
        conn: &DbConn,
    ) -> ApiResult<Vec<(Device, NaiveDateTime, bool)>> {
        let user = user.clone();
        let (devices, rows) = conn
            .run(move |conn| {
                let devices = devices::table.filter(devices::user_uuid.eq(&user)).load::<Device>(conn)?;
                Ok::<_, diesel::result::Error>((devices, Self::rows(&user, None, conn)?))
            })
            .await
            .map_res("Error reading the account's devices")?;
        Ok(devices
            .into_iter()
            .filter_map(|device| {
                let live: Vec<&SessionRow> =
                    rows.iter().filter(|row| row.0 == device.uuid && Self::is_live(&device, row, now)).collect();
                // With several sign-in sessions, when the latest started.
                let sign_in = live.iter().filter(|row| row.2 == SessionKind::SignIn.as_str()).max_by_key(|row| row.3);
                let started = sign_in.or(live.first()).map(|row| row.3)?;
                Some((device, started, sign_in.is_some()))
            })
            .collect())
    }

    /// Whether `device` has a sign-in's session live, in the caller's
    /// transaction: what approved a sign-in still can.
    fn signed_in_now(
        user: &UserId,
        device: &DeviceId,
        now: NaiveDateTime,
        conn: &mut DbConnInner,
    ) -> QueryResult<bool> {
        let Some(kept) = devices::table
            .filter(devices::user_uuid.eq(user))
            .filter(devices::uuid.eq(device))
            .first::<Device>(conn)
            .optional()?
        else {
            return Ok(false);
        };
        let rows = Self::rows(user, Some(device), conn)?;
        Ok(rows.iter().any(|row| row.2 == SessionKind::SignIn.as_str() && Self::is_live(&kept, row, now)))
    }

    /// Whether `device` still has a session, as it's kept, so a sign-in about
    /// to start another one is on a device in use, not a new one.
    pub async fn established(device: &Device, now: NaiveDateTime, conn: &DbConn) -> bool {
        if device.is_new() {
            return false;
        }
        let (user, id) = (device.user_uuid.clone(), device.uuid.clone());
        let kept = conn
            .run(move |conn| {
                let Some(kept) = devices::table
                    .filter(devices::user_uuid.eq(&user))
                    .filter(devices::uuid.eq(&id))
                    .first::<Device>(conn)
                    .optional()?
                else {
                    return Ok::<_, diesel::result::Error>(None);
                };
                Ok(Some((Self::rows(&user, Some(&id), conn)?, kept)))
            })
            .await
            .unwrap_or(None);
        kept.is_some_and(|(rows, kept)| rows.iter().any(|row| Self::is_live(&kept, row, now)))
    }

    /// Whether an access token of `device`'s, naming the session `named`, is
    /// still taken: that session is the device's, and live. One indexed read.
    /// A database error is an error, not a no.
    pub async fn admits(device: &Device, named: Option<&str>, now: NaiveDateTime, conn: &DbConn) -> ApiResult<bool> {
        let Some(named) = named else {
            return Ok(false);
        };
        let (user, id, hash) = (device.user_uuid.clone(), device.uuid.clone(), named.to_owned());
        let row: Option<SessionRow> = conn
            .run(move |conn| {
                keykeeper_device_sessions::table
                    .filter(keykeeper_device_sessions::user_uuid.eq(user))
                    .filter(keykeeper_device_sessions::device_uuid.eq(id))
                    .filter(keykeeper_device_sessions::session_hash.eq(hash))
                    .select((
                        keykeeper_device_sessions::device_uuid,
                        keykeeper_device_sessions::session_hash,
                        keykeeper_device_sessions::kind,
                        keykeeper_device_sessions::started_at,
                    ))
                    .first::<SessionRow>(conn)
                    .optional()
            })
            .await
            .map_res("Error loading a session")?;
        Ok(row.is_some_and(|row| Self::is_live(device, &row, now)))
    }
}

/// What a signed-in device showed in Settings, to change how its account gets
/// back in: the master password, or a second step that counts.
pub struct DeviceProof;

impl DeviceProof {
    pub const PASSWORD: &'static str = "password";
    pub const SECOND_STEP: &'static str = "second-step";

    /// `device` showed `kind` at `now`. One that can't be kept is logged: it
    /// only makes the cancel email's link refuse that device.
    pub async fn record(user: &UserId, device: &DeviceId, kind: &'static str, now: NaiveDateTime, conn: &DbConn) {
        let (user, device) = (user.clone(), device.clone());
        let kept = conn
            .run(move |conn| {
                diesel::insert_into(keykeeper_device_proofs::table)
                    .values((
                        keykeeper_device_proofs::user_uuid.eq(user),
                        keykeeper_device_proofs::device_uuid.eq(device),
                        keykeeper_device_proofs::proved_at.eq(now),
                        keykeeper_device_proofs::kind.eq(kind),
                    ))
                    .execute(conn)
            })
            .await;
        if let Err(e) = kept {
            error!("Error keeping what a device showed in Settings: {e:#?}");
        }
    }
}

/// The device that approved `device`'s new-device check, when a sign-in has
/// just used that approval (keykeeper_new_device): the sign-in keeps it as one
/// with a device's approval does, so signing that device out signs this one
/// out too.
pub async fn new_device_approver(
    user: &UserId,
    device: &DeviceId,
    now: NaiveDateTime,
    conn: &DbConn,
) -> Option<DeviceId> {
    let (user, device) = (user.clone(), device.clone());
    let approver: Option<Option<String>> = conn
        .run(move |conn| {
            new_device_checks::table
                .filter(new_device_checks::user_uuid.eq(user))
                .filter(new_device_checks::device_uuid.eq(device))
                .filter(new_device_checks::approved_how.eq("device"))
                .filter(new_device_checks::used_at.ge(now - TimeDelta::minutes(1)))
                .order(new_device_checks::used_at.desc())
                .select(new_device_checks::approved_by)
                .first::<Option<String>>(conn)
                .optional()
        })
        .await
        .unwrap_or(None);
    approver.flatten().map(DeviceId::from)
}

/// Every sign-in session of the account's devices ends (single sign-on
/// unlinked or turned off, as upstream's rotation of refresh tokens): their
/// access and refresh tokens stop. An API key's session goes on.
pub async fn end_sign_in_sessions(user: &UserId, conn: &DbConn) -> EmptyResult {
    let user = user.clone();
    conn.run(move |conn| {
        diesel::delete(
            keykeeper_device_sessions::table
                .filter(keykeeper_device_sessions::user_uuid.eq(user))
                .filter(keykeeper_device_sessions::kind.eq(SessionKind::SignIn.as_str())),
        )
        .execute(conn)
    })
    .await
    .map(drop)
    .map_res("Error ending the account's sessions")
}

/// The web vault's device types, the browsers: where two-step login can be set
/// up without signing in again (DESIGN.md, "Straight to set-up").
const fn web_vault(atype: i32) -> bool {
    matches!(atype, 9..=14 | 17 | 18 | 26)
}

/// What holding an account back to set up two-step login kept and ended
/// (`hold_for_two_step`), and what finishing that did (`finish_two_step_hold`).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct HeldSessions {
    /// Web vault devices whose own sign-in session stays, held back.
    pub kept: Vec<DeviceId>,
    /// Devices that went, every session with them.
    pub ended: Vec<DeviceId>,
    /// Whether one that went hears of a sign-out by push. Read before they
    /// went, and sent only once it's saved.
    pub phones: bool,
}

/// A two-step rule came to cover the account while it has no method that
/// counts, in one transaction under the account's lock: it's marked to set one
/// up (`SetupMark`) and held back to doing so
/// (`AccountRecovery::two_step_held_in`). A web vault device keeps the sign-in
/// sessions the person proved who they are in, with the master password or
/// single sign-on (`SessionProof::stays`), held back by keykeeper_hold until a
/// method that counts is set up. Every other session ends at once, the device
/// with it (`end_device_but`): the extension's, the apps', the command line's,
/// an API key's, and any with another device's approval alone. There's no
/// new security stamp: what ends is the device sessions their tokens name, so
/// a token taken before is refused for requests, refreshes, and the live
/// connection alike. Gives back the devices kept and those that went.
pub async fn hold_for_two_step(user: &UserId, now: NaiveDateTime, conn: &DbConn) -> ApiResult<HeldSessions> {
    let user = user.clone();
    conn.run(move |conn| {
        write_locked(
            conn,
            |conn| super::keykeeper_stale_saves::lock_account(&user, conn),
            |conn| {
                SetupMark::set_in(&user, SetupCause::Rule, now, conn)?;
                AccountRecovery::two_step_held_in(&user, conn)?;
                // The account changed, so a kept web vault's next sync is a
                // whole one, which says it's held back.
                diesel::update(users::table.filter(users::uuid.eq(&user)))
                    .set(users::updated_at.eq(now))
                    .execute(conn)?;
                let devices: Vec<(DeviceId, i32)> = devices::table
                    .filter(devices::user_uuid.eq(&user))
                    .select((devices::uuid, devices::atype))
                    .order(devices::uuid)
                    .load(conn)?;
                let sessions: Vec<(DeviceId, String, Option<DeviceId>, Option<String>)> =
                    keykeeper_device_sessions::table
                        .filter(keykeeper_device_sessions::user_uuid.eq(&user))
                        .filter(keykeeper_device_sessions::kind.eq(SessionKind::SignIn.as_str()))
                        .select((
                            keykeeper_device_sessions::device_uuid,
                            keykeeper_device_sessions::session_hash,
                            keykeeper_device_sessions::approved_by,
                            keykeeper_device_sessions::proof,
                        ))
                        .load(conn)?;
                let mut kept: Vec<DeviceId> = Vec::new();
                let mut staying: Vec<String> = Vec::new();
                for (device, _) in devices.iter().filter(|(_, atype)| web_vault(*atype)) {
                    let own = sessions
                        .iter()
                        .filter(|(id, _, by, proof)| id == device && SessionProof::stays(proof.as_deref(), by.as_ref()))
                        .map(|(_, hash, ..)| hash.clone());
                    let before = staying.len();
                    staying.extend(own);
                    if staying.len() > before {
                        kept.push(device.clone());
                    }
                }
                end_sessions_but(&user, kept, &staying, Unanswered::Go, conn)
            },
        )
    })
    .await
    .map_res("Error holding the account back to set up two-step login")
}

/// Every session of the account ends but `staying`, by their hashes, in the
/// caller's transaction, which holds the account's lock. The devices `kept`
/// stay, with only those sessions; every other one goes (`end_device_but`),
/// and its sign-in requests that are `unanswered` can stay.
fn end_sessions_but(
    user: &UserId,
    kept: Vec<DeviceId>,
    staying: &[String],
    unanswered: Unanswered,
    conn: &mut DbConnInner,
) -> QueryResult<HeldSessions> {
    // First, so a kept device never goes with one that approved the sessions
    // it loses here.
    diesel::delete(
        keykeeper_device_sessions::table
            .filter(keykeeper_device_sessions::user_uuid.eq(user))
            .filter(keykeeper_device_sessions::device_uuid.eq_any(&kept))
            .filter(keykeeper_device_sessions::session_hash.ne_all(staying)),
    )
    .execute(conn)?;
    let devices: Vec<(DeviceId, Option<String>)> = devices::table
        .filter(devices::user_uuid.eq(user))
        .select((devices::uuid, devices::push_token))
        .order(devices::uuid)
        .load(conn)?;
    let mut held = HeldSessions {
        kept,
        ..HeldSessions::default()
    };
    for (device, _) in &devices {
        if held.kept.contains(device) || held.ended.contains(device) {
            continue;
        }
        for gone in end_device_but(user, device, staying, unanswered, conn)? {
            if !held.ended.contains(&gone) {
                held.ended.push(gone);
            }
        }
    }
    held.phones = devices.iter().any(|(device, push)| push.is_some() && held.ended.contains(device));
    Ok(held)
}

/// What goes on when someone held back to setting up two-step login has a
/// method that counts (`finish_two_step_hold`).
#[derive(Clone, Debug)]
pub enum GoesOn {
    /// The signed-in session it was set up in: its device, and its hash.
    Session(DeviceId, String),
    /// A sign-in on this device that showed it, whose session is saved next.
    SignIn(DeviceId),
    /// None: it was set up before a sign-in finished, in a setup session.
    Nothing,
}

/// Ends the hold (`hold_for_two_step`) of someone who has a method that counts
/// now, and every session of the account but the one that goes on, in one
/// transaction under the account's lock: the web vaults held back, single
/// sign-on's, and any saved while the hold came on. Nobody showed the method
/// there, so each signs in with it. A sign-in another device asked for that
/// nobody has answered yet still waits (`Unanswered::Stay`): it's approved
/// from the session that goes on, and shows the method before it signs in.
/// None for an account that isn't held back, or has no such method, and
/// nothing changes. Where no rule covers it any more, the hold ends and every
/// session goes on, as in `end_two_step_hold`.
pub async fn finish_two_step_hold(user: &UserId, goes_on: GoesOn, conn: &DbConn) -> ApiResult<Option<HeldSessions>> {
    use crate::api::core::keykeeper_two_step::{counts, requirements_in};
    let user = user.clone();
    conn.run(move |conn| {
        write_locked(
            conn,
            |conn| super::keykeeper_stale_saves::lock_account(&user, conn),
            |conn| {
                let held = AccountRecovery::read(&user, conn)?.is_some_and(|row| row.two_step_held);
                let methods = twofactor::table.filter(twofactor::user_uuid.eq(&user)).load::<TwoFactor>(conn)?;
                if !held || !methods.iter().any(counts) {
                    return Ok(None);
                }
                AccountRecovery::two_step_hold_ends_in(&user, conn)?;
                if requirements_in(&user, conn)?.is_empty() {
                    return Ok(None);
                }
                let (kept, staying) = match goes_on {
                    GoesOn::Session(device, hash) => (vec![device], vec![hash]),
                    GoesOn::SignIn(device) => (vec![device], Vec::new()),
                    GoesOn::Nothing => (Vec::new(), Vec::new()),
                };
                end_sessions_but(&user, kept, &staying, Unanswered::Stay, conn).map(Some)
            },
        )
    })
    .await
    .map_res("Error ending the two-step hold")
}

/// Ends the hold (`hold_for_two_step`) once no rule covers the account any
/// more: its sessions go on, since nothing asks for a second step then. That's
/// read here, under the account's lock, so a rule that comes to cover it at
/// that moment isn't undone: it's seen here, or holds the account back after
/// this. A method that counts ends it in `finish_two_step_hold` only.
pub async fn end_two_step_hold(user: &UserId, conn: &DbConn) -> EmptyResult {
    use crate::api::core::keykeeper_two_step::requirements_in;
    let user = user.clone();
    conn.run(move |conn| {
        write_locked(
            conn,
            |conn| super::keykeeper_stale_saves::lock_account(&user, conn),
            |conn| {
                if requirements_in(&user, conn)?.is_empty() {
                    AccountRecovery::two_step_hold_ends_in(&user, conn)?;
                }
                Ok(())
            },
        )
    })
    .await
    .map_res("Error ending the two-step hold")
}

/// Every session of the account's devices ends, in the caller's transaction:
/// no access token is taken until a device signs in again.
pub fn end_device_sessions(user: &UserId, conn: &mut DbConnInner) -> QueryResult<()> {
    diesel::delete(keykeeper_device_sessions::table.filter(keykeeper_device_sessions::user_uuid.eq(user)))
        .execute(conn)
        .map(drop)
}

/// What lets a device into the account without signing in again ends, every
/// one, in the caller's transaction: the sign-ins other devices asked for,
/// approved or not; the new-device checks waiting or approved and not used;
/// the setup sessions of two-step login for admins; and single sign-on's link
/// sessions and tickets. Where the account's sessions end, and with "This
/// wasn't me".
pub fn end_ways_in(user: &UserId, conn: &mut DbConnInner) -> QueryResult<()> {
    diesel::delete(auth_requests::table.filter(auth_requests::user_uuid.eq(user))).execute(conn)?;
    diesel::delete(new_device_checks::table.filter(new_device_checks::user_uuid.eq(user))).execute(conn)?;
    diesel::delete(two_step_setup_sessions::table.filter(two_step_setup_sessions::user_uuid.eq(user))).execute(conn)?;
    diesel::delete(keykeeper_sso_link_sessions::table.filter(keykeeper_sso_link_sessions::user_uuid.eq(user)))
        .execute(conn)?;
    diesel::delete(keykeeper_sso_link_tickets::table.filter(keykeeper_sso_link_tickets::user_uuid.eq(user)))
        .execute(conn)
        .map(drop)
}

/// The account's "This wasn't me" links end, in the caller's transaction: its
/// sessions ended (a new master password, a key change, a recovery, a reset),
/// or Strict was turned on, so what a link from before would sign out is a
/// session it didn't see. A link that names a sign-in or a reset
/// saved after this, in the same transaction, works.
pub fn end_not_me_links(user: &UserId, conn: &mut DbConnInner) -> QueryResult<()> {
    diesel::delete(keykeeper_not_me_tokens::table.filter(keykeeper_not_me_tokens::user_uuid.eq(user))).execute(conn)?;
    diesel::update(
        keykeeper_recovery_requests::table
            .filter(keykeeper_recovery_requests::user_uuid.eq(user))
            .filter(keykeeper_recovery_requests::kind.eq(RequestKind::PinReset.as_str()))
            .filter(keykeeper_recovery_requests::state.eq(RequestState::Done.as_str())),
    )
    .set(keykeeper_recovery_requests::cancel_token_hash.eq(None::<String>))
    .execute(conn)
    .map(drop)
}

/// The account's sessions ended, in the caller's transaction: no recovery
/// that finished before can be answered with "This wasn't me" from a
/// signed-in device any more (`not_me_for_recovery`), since every device was
/// signed out then, the recovery's own too. A recovery that finishes in the
/// same transaction opens its own answer after this (`open_not_me_answer`).
pub fn close_not_me_answers(user: &UserId, conn: &mut DbConnInner) -> QueryResult<()> {
    diesel::update(
        keykeeper_recovery_requests::table
            .filter(keykeeper_recovery_requests::user_uuid.eq(user))
            .filter(keykeeper_recovery_requests::not_me_open.eq(true)),
    )
    .set(keykeeper_recovery_requests::not_me_open.eq(false))
    .execute(conn)
    .map(drop)
}

/// The recovery `request` just finished, after its own end of the account's
/// sessions in the caller's transaction: a signed-in device may answer it
/// with "This wasn't me" until they end again (`close_not_me_answers`).
pub(super) fn open_not_me_answer(request: &str, conn: &mut DbConnInner) -> QueryResult<()> {
    diesel::update(keykeeper_recovery_requests::table.filter(keykeeper_recovery_requests::uuid.eq(request)))
        .set(keykeeper_recovery_requests::not_me_open.eq(true))
        .execute(conn)
        .map(drop)
}

/// Signs `device` out of the account, in the caller's transaction, which holds
/// the account's locks: the device itself goes, so its sessions end at once,
/// with its remembered two-step login, the token it's known by, its push
/// address, what it showed in Settings, and anything that would still let it
/// finish a sign-in without starting over (another device's approval it asked
/// for or gave and that hasn't been used). It's a new device the next time,
/// so two-step login or the new-device check holds it. Every device whose
/// session came from an approval it gave goes with it, as does every one
/// that one approved: whoever holds a device could have let another in. A
/// device that also has a sign-in session of its own, from a sign-in no device
/// that goes approved, keeps that one: only the sessions from the approval
/// end there. Gives back the devices that went.
pub(super) fn end_device(user: &UserId, device: &DeviceId, conn: &mut DbConnInner) -> QueryResult<Vec<DeviceId>> {
    end_device_but(user, device, &[], Unanswered::Go, conn)
}

/// A device's own sign-in requests that nobody has answered yet, when it goes.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Unanswered {
    /// They go with it.
    Go,
    /// They stay as they are, for the rest of their 15 minutes: whoever was
    /// told to set up two-step login and then approve the sign-in again still
    /// can, and it's asked for the new method like any other
    /// (`finish_two_step_hold`).
    Stay,
}

/// The same, but for the sessions `staying`, by their hashes: they stay when a
/// device that approved them goes, and still say which one it was. And its
/// requests that are `unanswered` can stay.
fn end_device_but(
    user: &UserId,
    device: &DeviceId,
    staying: &[String],
    unanswered: Unanswered,
    conn: &mut DbConnInner,
) -> QueryResult<Vec<DeviceId>> {
    // The account's sign-in sessions, with the device each came from the
    // approval of.
    let sessions = keykeeper_device_sessions::table
        .filter(keykeeper_device_sessions::user_uuid.eq(user))
        .filter(keykeeper_device_sessions::kind.eq(SessionKind::SignIn.as_str()))
        .select((
            keykeeper_device_sessions::device_uuid,
            keykeeper_device_sessions::session_hash,
            keykeeper_device_sessions::approved_by,
        ))
        .load::<(DeviceId, String, Option<DeviceId>)>(conn)?;
    let sessions: Vec<_> =
        sessions.into_iter().map(|(id, hash, by)| (id, by.filter(|_| !staying.contains(&hash)), hash)).collect();
    // The account has signed in before, whatever goes: signing out its last
    // device mustn't make its next sign-in look like its first, which skips
    // the new-device check (keykeeper_new_device, `has_signed_in`).
    SessionsEnded::record(user, chrono::Utc::now().naive_utc(), conn)?;
    let mut ending = vec![device.clone()];
    let from_ending = |by: &Option<DeviceId>, ending: &[DeviceId]| by.as_ref().is_some_and(|by| ending.contains(by));
    loop {
        // A device goes once every sign-in session it has came from the
        // approval of one that goes.
        let mut more: Vec<DeviceId> = Vec::new();
        for (id, by, _) in &sessions {
            if from_ending(by, &ending)
                && !ending.contains(id)
                && !more.contains(id)
                && sessions.iter().all(|(other, by, _)| other != id || from_ending(by, &ending))
            {
                more.push(id.clone());
            }
        }
        if more.is_empty() {
            break;
        }
        ending.extend(more);
    }
    // On a device that stays, the sessions that came from an approval of one
    // that goes end.
    for (id, by, hash) in &sessions {
        if !ending.contains(id) && from_ending(by, &ending) {
            diesel::delete(
                keykeeper_device_sessions::table
                    .filter(keykeeper_device_sessions::user_uuid.eq(user))
                    .filter(keykeeper_device_sessions::device_uuid.eq(id))
                    .filter(keykeeper_device_sessions::session_hash.eq(hash)),
            )
            .execute(conn)?;
        }
    }
    for device in &ending {
        diesel::delete(
            push_endpoints::table
                .filter(push_endpoints::user_uuid.eq(user))
                .filter(push_endpoints::device_uuid.eq(device)),
        )
        .execute(conn)?;
        diesel::delete(
            known_device_tokens::table
                .filter(known_device_tokens::user_uuid.eq(user))
                .filter(known_device_tokens::device_uuid.eq(device)),
        )
        .execute(conn)?;
        diesel::delete(new_device_checks::table.filter(new_device_checks::user_uuid.eq(user)).filter(
            new_device_checks::device_uuid.eq(device).or(new_device_checks::approved_by.eq(device.to_string())),
        ))
        .execute(conn)?;
        let its_requests = auth_requests::table.filter(auth_requests::user_uuid.eq(user)).filter(
            auth_requests::request_device_identifier.eq(device).or(auth_requests::response_device_id.eq(Some(device))),
        );
        if unanswered == Unanswered::Stay {
            diesel::delete(its_requests.filter(auth_requests::approved.is_not_null())).execute(conn)?;
        } else {
            diesel::delete(its_requests).execute(conn)?;
        }
        diesel::delete(
            keykeeper_device_proofs::table
                .filter(keykeeper_device_proofs::user_uuid.eq(user))
                .filter(keykeeper_device_proofs::device_uuid.eq(device)),
        )
        .execute(conn)?;
        diesel::delete(
            keykeeper_device_sessions::table
                .filter(keykeeper_device_sessions::user_uuid.eq(user))
                .filter(keykeeper_device_sessions::device_uuid.eq(device)),
        )
        .execute(conn)?;
        diesel::delete(devices::table.filter(devices::user_uuid.eq(user)).filter(devices::uuid.eq(device)))
            .execute(conn)?;
    }
    Ok(ending)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_finished_sign_in_is_never_new() {
        let at = chrono::Utc::now().naive_utc();
        assert!(finished_at(at, at) > at);
        assert!(finished_at(at, at - TimeDelta::seconds(1)) > at);
        assert_eq!(finished_at(at, at + TimeDelta::seconds(1)), at + TimeDelta::seconds(1));
    }

    #[test]
    fn how_a_sign_in_went() {
        for how in ["password", "sso", "device", "api-key", "recovery"] {
            assert_eq!(SignInHow::parse(how).map(SignInHow::as_str), Some(how));
        }
        assert_eq!(SignInHow::of(&AuthMethod::Password), Some(SignInHow::Password));
        assert_eq!(SignInHow::of(&AuthMethod::Sso), Some(SignInHow::SingleSignOn));
        assert_eq!(SignInHow::of(&AuthMethod::AuthRequest), Some(SignInHow::DeviceApproval));
        assert_eq!(SignInHow::of(&AuthMethod::UserApiKey), Some(SignInHow::ApiKey));
        assert_eq!(SignInHow::of(&AuthMethod::OrgApiKey), None);
    }
}
