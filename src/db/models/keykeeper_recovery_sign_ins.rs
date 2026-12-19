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
// whole sign-in or none of it.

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
            keykeeper_not_me_tokens, keykeeper_recovery_requests, keykeeper_sign_in_history, known_device_tokens,
            new_device_checks, push_endpoints,
        },
        schema::{auth_requests, devices, users},
        write_locked,
    },
    error::MapResult,
    util::get_uuid,
};

use super::{
    Device, DeviceId, SignedIn, User, UserId, check_signed_in,
    keykeeper_recovery::{
        AccountRecovery, CANCELED_BY_NOT_ME, RecoveryRequest, RequestKind, RequestSecondStep, RequestState,
    },
    keykeeper_recovery_steps::cancel_open,
    sso_hash, sso_random,
};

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

    /// Whether `device` has proved itself at or after `since` (M2), by the
    /// account's history: it signed in with the master password, finished
    /// getting back in, or signed in another way and passed a second step
    /// that counts. In the caller's transaction.
    pub(super) fn proved_since(
        user: &UserId,
        device: &DeviceId,
        since: NaiveDateTime,
        conn: &mut DbConnInner,
    ) -> QueryResult<bool> {
        let shows_the_password = [SignInHow::Password, SignInHow::Recovery].map(SignInHow::as_str);
        keykeeper_sign_in_history::table
            .filter(keykeeper_sign_in_history::user_uuid.eq(user))
            .filter(keykeeper_sign_in_history::device_uuid.eq(device))
            .filter(keykeeper_sign_in_history::created_at.ge(since))
            .filter(
                keykeeper_sign_in_history::how
                    .eq_any(shows_the_password)
                    .or(keykeeper_sign_in_history::second_step.is_not_null()),
            )
            .count()
            .get_result::<i64>(conn)
            .map(|proved| proved > 0)
    }

    /// Deletes everyone's sign-ins from before `before`, for the daily job.
    pub async fn delete_older_than(before: NaiveDateTime, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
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
    /// password, where it has one. None if the link was used, or ran out,
    /// meanwhile, and then nothing happens. Gives back the requests it
    /// canceled.
    pub async fn sign_out(&self, now: NaiveDateTime, conn: &DbConn) -> ApiResult<Option<Vec<RecoveryRequest>>> {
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
            end_device(&link.user, &link.device, conn)?;
            let password =
                users::table.filter(users::uuid.eq(&link.user)).select(users::password_hash).first::<Vec<u8>>(conn)?;
            if !password.is_empty() {
                AccountRecovery::must_change_password(&link.user, conn)?;
            }
            cancel_open(&link.user, CANCELED_BY_NOT_ME, |_| true, now, conn).map(Some)
        })
        .await
    }
}

/// What the history keeps of a sign-in about to get its session: its row, and
/// for a device the account hasn't used, its email's "This wasn't me" link.
pub struct KeptSignIn {
    pub sign_in: SignInRecord,
    pub not_me: Option<NotMeToken>,
}

const CHANGED_MEANWHILE: &str = "Your account changed while you were signing in. Try again.";

impl Device {
    /// The session a sign-in gets, saved in one transaction with what the
    /// history keeps of it: if either can't be, there's no session. The
    /// account's lock comes first, and its security stamp must still be the
    /// one the sign-in was checked against, so a sign-in checked with a master
    /// password that was changed meanwhile gets none; nor does one on a device
    /// that was signed out meanwhile, whose old refresh token stays dead. None
    /// is kept for the sign-in a finished recovery ends in, which the finish
    /// kept itself.
    pub async fn save_signed_in(&mut self, user: &User, kept: Option<KeptSignIn>, conn: &DbConn) -> EmptyResult {
        self.updated_at = chrono::Utc::now().naive_utc();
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
                        let row = devices::table
                            .filter(devices::uuid.eq(&device.uuid))
                            .filter(devices::user_uuid.eq(&device.user_uuid));
                        if diesel::update(row).set(device).execute(conn)? != 1 {
                            return Ok(false);
                        }
                        if let Some(kept) = kept {
                            diesel::insert_into(keykeeper_sign_in_history::table)
                                .values(&kept.sign_in)
                                .execute(conn)?;
                            if let Some(not_me) = kept.not_me {
                                diesel::insert_into(keykeeper_not_me_tokens::table).values(&not_me).execute(conn)?;
                            }
                        }
                        Ok(true)
                    },
                )
            })
            .await;
        match saved {
            Ok(true) => Ok(()),
            Ok(false) | Err(NotFound) => err!(CHANGED_MEANWHILE),
            Err(e) => Err::<(), _>(e).map_res("Error saving the sign-in"),
        }
    }
}

/// Signs `device` out of the account, in the caller's transaction, which holds
/// the account's locks: the device itself goes, so its sessions end at once,
/// with its remembered two-step login, the token it's known by, its push
/// address, and anything that would still let it finish a sign-in without
/// starting over (another device's approval it hasn't used). It's a new device
/// the next time, so two-step login or the new-device check holds it.
pub(super) fn end_device(user: &UserId, device: &DeviceId, conn: &mut DbConnInner) -> QueryResult<()> {
    diesel::delete(
        push_endpoints::table.filter(push_endpoints::user_uuid.eq(user)).filter(push_endpoints::device_uuid.eq(device)),
    )
    .execute(conn)?;
    diesel::delete(
        known_device_tokens::table
            .filter(known_device_tokens::user_uuid.eq(user))
            .filter(known_device_tokens::device_uuid.eq(device)),
    )
    .execute(conn)?;
    diesel::delete(
        new_device_checks::table
            .filter(new_device_checks::user_uuid.eq(user))
            .filter(new_device_checks::device_uuid.eq(device)),
    )
    .execute(conn)?;
    diesel::delete(
        auth_requests::table
            .filter(auth_requests::user_uuid.eq(user))
            .filter(auth_requests::request_device_identifier.eq(device)),
    )
    .execute(conn)?;
    diesel::delete(devices::table.filter(devices::user_uuid.eq(user)).filter(devices::uuid.eq(device)))
        .execute(conn)
        .map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;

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
