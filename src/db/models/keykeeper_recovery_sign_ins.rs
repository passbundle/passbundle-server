// Keykeeper: the sign-in history and "This wasn't me" (DESIGN.md, "Sign-in
// history and 'This wasn't me'", in the meta repo). Each sign-in that gets
// a session adds a row: when, the device, how, and the address, kept 90 days.
// No place is kept: it's worked out from the address when it's shown. A
// "This wasn't me" link names one sign-in, with a token kept only as its
// SHA-256, good for 7 days.
#![allow(dead_code, reason = "The routes that use this come in the next wave (DESIGN.md, \"Build order\", W2-2)")]

use chrono::{NaiveDateTime, TimeDelta};
use diesel::prelude::*;

use crate::{
    api::{ApiResult, EmptyResult},
    auth::AuthMethod,
    db::{
        DbConn, DbConnInner,
        keykeeper_schema::{keykeeper_not_me_tokens, keykeeper_sign_in_history},
    },
    error::MapResult,
    util::get_uuid,
};

use super::{Device, DeviceId, UserId, sso_hash, sso_random};

/// How long a sign-in is kept in the history.
pub const SIGN_IN_HISTORY_DAYS: i64 = 90;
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
        }
    }

    pub async fn insert(&self, conn: &DbConn) -> EmptyResult {
        let row = self.clone();
        conn.run(move |conn| diesel::insert_into(keykeeper_sign_in_history::table).values(&row).execute(conn))
            .await
            .map_res("Error saving a sign-in")
    }

    /// The account's sign-ins, newest first.
    pub async fn find_by_user(user: &UserId, conn: &DbConn) -> ApiResult<Vec<Self>> {
        let user = user.clone();
        conn.run(move |conn| {
            keykeeper_sign_in_history::table
                .filter(keykeeper_sign_in_history::user_uuid.eq(user))
                .order(keykeeper_sign_in_history::created_at.desc())
                .load::<Self>(conn)
        })
        .await
        .map_res("Error reading the sign-in history")
    }

    /// Whether `device` has proved itself at or after `since` (M2), by the
    /// account's history: it signed in with the master password, or finished
    /// getting back in. In the caller's transaction.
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
            .filter(keykeeper_sign_in_history::how.eq_any(shows_the_password))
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

    pub async fn insert(&self, conn: &DbConn) -> EmptyResult {
        let row = self.clone();
        conn.run(move |conn| diesel::insert_into(keykeeper_not_me_tokens::table).values(&row).execute(conn))
            .await
            .map_res("Error saving a link")
    }

    /// The link a token names, if it still works: looked up by the token's
    /// hash.
    pub async fn find(token: &str, now: NaiveDateTime, conn: &DbConn) -> ApiResult<Option<Self>> {
        let hash = sso_hash(token);
        conn.run(move |conn| {
            keykeeper_not_me_tokens::table
                .filter(keykeeper_not_me_tokens::token_hash.eq(hash))
                .filter(keykeeper_not_me_tokens::expires_at.gt(now))
                .first::<Self>(conn)
                .optional()
        })
        .await
        .map_res("Error reading a link")
    }

    /// Used: it works once.
    pub async fn delete(&self, conn: &DbConn) -> EmptyResult {
        let hash = self.token_hash.clone();
        conn.run(move |conn| {
            diesel::delete(keykeeper_not_me_tokens::table.filter(keykeeper_not_me_tokens::token_hash.eq(hash)))
                .execute(conn)
        })
        .await
        .map_res("Error removing a link")
    }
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
