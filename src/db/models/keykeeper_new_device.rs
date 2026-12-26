// Keykeeper: the new-device check's rows. A sign-in held because the account
// has no two-step login and the device has never been used waits here until
// the person approves it from another device (typing the number the new
// device shows), with a code by email, or it ends. And the token a device
// gets once it's in, so a device identifier alone, which isn't a secret,
// never counts as a device the account knows. See DESIGN.md, "New-device
// check", in the meta repo.

use chrono::NaiveDateTime;
use diesel::prelude::*;

use crate::{
    api::{ApiResult, EmptyResult},
    db::{
        DbConn, DbConnInner,
        keykeeper_schema::{known_device_tokens, new_device_checks, sessions_ended},
        schema::devices,
    },
    error::MapResult,
};

use super::{Device, DeviceId, UserId, sso_hash, sso_random};

/// One sign-in waiting for the new-device check.
#[derive(Clone, Debug, Identifiable, Queryable, Insertable, AsChangeset)]
#[diesel(table_name = new_device_checks)]
#[diesel(treat_none_as_null = true)]
#[diesel(primary_key(uuid))]
pub struct NewDeviceCheck {
    pub uuid: String,
    pub user_uuid: UserId,
    pub device_uuid: DeviceId,
    pub device_type: i32,
    pub device_name: String,
    /// The address the sign-in came from, as the server saw it.
    pub ip: String,
    /// The SHA-256 of the token the new device asks with; replaced each time
    /// the device signs in again while the check waits.
    pub token_hash: String,
    /// The number the new device shows and the approving one must type.
    pub number: i32,
    pub created_at: NaiveDateTime,
    pub expires_at: NaiveDateTime,
    pub approved_at: Option<NaiveDateTime>,
    /// "device", "email", or "waiting".
    pub approved_how: Option<String>,
    /// The approving device's identifier.
    pub approved_by: Option<String>,
    pub denied_at: Option<NaiveDateTime>,
    /// "number" (a wrong one) or "denied".
    pub denied_why: Option<String>,
    /// When a code by email may be sent, once the person asked for one
    /// because they can't reach their other devices.
    pub email_after: Option<NaiveDateTime>,
    /// The emailed code's SHA-256.
    pub code_hash: Option<String>,
    pub code_sends: i32,
    pub code_tries: i32,
    /// When the new device signed in with it: an approval signs in once.
    pub used_at: Option<NaiveDateTime>,
}

impl NewDeviceCheck {
    /// A new token for the new device: its value, kept only as a hash.
    pub fn new_token(&mut self) -> String {
        let token = sso_random();
        self.token_hash = sso_hash(&token);
        token
    }

    pub fn token_matches(&self, token: &str) -> bool {
        crate::crypto::ct_eq(&self.token_hash, sso_hash(token))
    }

    pub fn is_open(&self, now: NaiveDateTime) -> bool {
        self.expires_at > now && self.denied_at.is_none() && self.used_at.is_none()
    }

    pub fn is_waiting(&self, now: NaiveDateTime) -> bool {
        self.is_open(now) && self.approved_at.is_none()
    }

    pub async fn insert(&self, conn: &DbConn) -> EmptyResult {
        let row = self.clone();
        conn.run(move |conn| {
            diesel::insert_into(new_device_checks::table)
                .values(&row)
                .execute(conn)
                .map_res("Error holding the sign-in for approval")
        })
        .await
    }

    pub async fn save(&self, conn: &DbConn) -> EmptyResult {
        let row = self.clone();
        conn.run(move |conn| {
            diesel::update(new_device_checks::table.filter(new_device_checks::uuid.eq(&row.uuid)))
                .set(&row)
                .execute(conn)
                .map_res("Error saving the sign-in's approval")
        })
        .await
    }

    /// The check by its id, if it hasn't been cleaned up yet (it may have
    /// ended: see `is_open`).
    pub async fn find(uuid: &str, conn: &DbConn) -> Option<Self> {
        let uuid = uuid.to_owned();
        conn.run(move |conn| new_device_checks::table.filter(new_device_checks::uuid.eq(uuid)).first::<Self>(conn).ok())
            .await
    }

    /// Every check of the account's not cleaned up yet, newest first.
    pub async fn find_by_user(user_uuid: &UserId, conn: &DbConn) -> Vec<Self> {
        let user_uuid = user_uuid.clone();
        conn.run(move |conn| {
            new_device_checks::table
                .filter(new_device_checks::user_uuid.eq(user_uuid))
                .order(new_device_checks::created_at.desc())
                .load::<Self>(conn)
                .unwrap_or_default()
        })
        .await
    }

    /// Ends every check that's over, everyone's: past its time, plus an hour
    /// so the new device can still hear it was denied or used.
    pub async fn delete_ended(before: NaiveDateTime, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::delete(new_device_checks::table.filter(new_device_checks::expires_at.lt(before)))
                .execute(conn)
                .map(|_| ())
                .map_res("Error cleaning up sign-in approvals")
        })
        .await
    }

    pub async fn delete(&self, conn: &DbConn) -> EmptyResult {
        let uuid = self.uuid.clone();
        conn.run(move |conn| {
            diesel::delete(new_device_checks::table.filter(new_device_checks::uuid.eq(uuid)))
                .execute(conn)
                .map(|_| ())
                .map_res("Error removing a sign-in approval")
        })
        .await
    }
}

/// The token a device shows to count as one the account knows.
pub struct KnownDeviceToken;

impl KnownDeviceToken {
    /// A new token for this account's device, replacing any it had, in one
    /// statement (ON CONFLICT DO UPDATE), so two at once never meet: the
    /// second is the one kept.
    pub async fn issue(user_uuid: &UserId, device_uuid: &DeviceId, now: NaiveDateTime, conn: &DbConn) -> String {
        let token = sso_random();
        let (user_uuid, device_uuid, hash) = (user_uuid.clone(), device_uuid.clone(), sso_hash(&token));
        if let Err(e) = conn.run(move |conn| Self::keep_in(&user_uuid, &device_uuid, &hash, now, conn)).await {
            error!("Error keeping a device's token: {e:#?}");
        }
        token
    }

    /// The token's hash, kept for the account's device, in the caller's
    /// transaction (`issue`).
    fn keep_in(
        user_uuid: &UserId,
        device_uuid: &DeviceId,
        hash: &str,
        now: NaiveDateTime,
        conn: &mut DbConnInner,
    ) -> QueryResult<()> {
        crate::on_its_database!(
            conn,
            diesel::insert_into(known_device_tokens::table)
                .values((
                    known_device_tokens::user_uuid.eq(user_uuid),
                    known_device_tokens::device_uuid.eq(device_uuid),
                    known_device_tokens::token_hash.eq(hash),
                    known_device_tokens::created_at.eq(now),
                ))
                .on_conflict((known_device_tokens::user_uuid, known_device_tokens::device_uuid))
                .do_update()
                .set((known_device_tokens::token_hash.eq(hash), known_device_tokens::created_at.eq(now)))
                .execute(conn)
        )
        .map(drop)
    }

    /// A legacy contact's takeover of `user_uuid`, in the transaction that
    /// saves its new master password: a token for the contact's own device,
    /// the one their session is on as this server knows it (never one the
    /// request names), so signing in to the account from it isn't a new
    /// device. The device is the account's from then on: listed with its
    /// devices (one that hasn't finished a sign-in, unless the account has it
    /// already), and its token goes as any other's does, with "Sign out this
    /// device", "Deauthorize sessions", or a recovery. See DESIGN.md, "Legacy
    /// contacts".
    pub fn issue_for_takeover_in(
        user_uuid: &UserId,
        contact_device: &Device,
        now: NaiveDateTime,
        conn: &mut DbConnInner,
    ) -> QueryResult<String> {
        let mut device = Device::new(
            contact_device.uuid.clone(),
            user_uuid.clone(),
            contact_device.name.clone(),
            contact_device.atype,
        );
        device.created_at = now;
        device.updated_at = now;
        crate::on_its_database!(
            conn,
            diesel::insert_into(devices::table)
                .values(&device)
                .on_conflict((devices::uuid, devices::user_uuid))
                .do_nothing()
                .execute(conn)
        )?;
        let token = sso_random();
        Self::keep_in(user_uuid, &contact_device.uuid, &sso_hash(&token), now, conn)?;
        Ok(token)
    }

    /// Whether this is the account's device's current token.
    pub async fn matches(user_uuid: &UserId, device_uuid: &DeviceId, token: &str, conn: &DbConn) -> bool {
        let (user_uuid, device_uuid) = (user_uuid.clone(), device_uuid.clone());
        let kept: Option<String> = conn
            .run(move |conn| {
                known_device_tokens::table
                    .filter(known_device_tokens::user_uuid.eq(user_uuid))
                    .filter(known_device_tokens::device_uuid.eq(device_uuid))
                    .select(known_device_tokens::token_hash)
                    .first::<String>(conn)
                    .ok()
            })
            .await;
        kept.is_some_and(|hash| crate::crypto::ct_eq(hash, sso_hash(token)))
    }

    /// Whether a device of the account other than `device` has a token that
    /// still works: one that would pass the new-device check now. A device
    /// "Deauthorize sessions" removed has none (`Device::delete_all_by_user`).
    pub async fn any_other_working(user_uuid: &UserId, device_uuid: &DeviceId, conn: &DbConn) -> ApiResult<bool> {
        let (user_uuid, device_uuid) = (user_uuid.clone(), device_uuid.clone());
        conn.run(move |conn| {
            known_device_tokens::table
                .filter(known_device_tokens::user_uuid.eq(user_uuid))
                .filter(known_device_tokens::device_uuid.ne(device_uuid))
                .filter(known_device_tokens::token_hash.ne(""))
                .count()
                .get_result::<i64>(conn)
                .map(|n| n > 0)
                .map_res("Error reading the account's known devices")
        })
        .await
    }

    /// Whether any device of the account was ever given a token: it got in
    /// (through the check, or as the account's first sign-in). Tokens outlast
    /// the devices "Deauthorize sessions" deletes.
    pub async fn any(user_uuid: &UserId, conn: &DbConn) -> bool {
        let user_uuid = user_uuid.clone();
        conn.run(move |conn| {
            known_device_tokens::table
                .filter(known_device_tokens::user_uuid.eq(user_uuid))
                .count()
                .get_result::<i64>(conn)
                .map_or(true, |n| n > 0)
        })
        .await
    }
}

/// When the account's sessions last ended, every one at once: a new security
/// stamp (a new master password, a legacy contact's takeover, "Deauthorize
/// sessions", and the rest that change it). A device not used since has no
/// session, so it can't approve a new device.
pub struct SessionsEnded;

impl SessionsEnded {
    /// Keeps `now` as when the account's sessions ended, in the transaction
    /// that ends them, if any of its devices had finished a sign-in. So an
    /// account that never signed in (a new stamp as its invitation is
    /// accepted) keeps none, and its first sign-in is still its first.
    pub fn record(user_uuid: &UserId, now: NaiveDateTime, conn: &mut DbConnInner) -> QueryResult<()> {
        let signed_in = devices::table
            .filter(devices::user_uuid.eq(user_uuid))
            .filter(devices::created_at.ne(devices::updated_at))
            .count()
            .get_result::<i64>(conn)?
            > 0;
        if !signed_in {
            return Ok(());
        }
        diesel::delete(sessions_ended::table.filter(sessions_ended::user_uuid.eq(user_uuid))).execute(conn)?;
        diesel::insert_into(sessions_ended::table)
            .values((sessions_ended::user_uuid.eq(user_uuid), sessions_ended::ended_at.eq(now)))
            .execute(conn)
            .map(drop)
    }

    /// When the account's sessions last ended, if they ever did.
    pub async fn last(user_uuid: &UserId, conn: &DbConn) -> Option<NaiveDateTime> {
        let user_uuid = user_uuid.clone();
        conn.run(move |conn| {
            sessions_ended::table
                .filter(sessions_ended::user_uuid.eq(user_uuid))
                .select(sessions_ended::ended_at)
                .first::<NaiveDateTime>(conn)
                .optional()
                .unwrap_or(None)
        })
        .await
    }
}

/// Giving a device a token while another request gives it one.
#[cfg(test)]
mod race_tests {
    use super::*;
    use crate::db::{DbPool, models::User};

    /// How long the other request takes to commit: far longer than a write
    /// takes, and far less than SQLite's busy timeout (5 seconds).
    const ANOTHER_SAVE: std::time::Duration = std::time::Duration::from_millis(300);

    /// Two of a device's sign-ins finish at once and each gives it a token:
    /// the second waits for the first and is kept in its place, so the token
    /// the device was handed last works. Before, on PostgreSQL, the second
    /// failed on the first's key and was never kept.
    async fn two_tokens_at_once(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let mut ana = User::new("ana@example.test", None);
        ana.create(&conn).await.unwrap();
        let laptop = DeviceId::from("laptop".to_owned());
        let now = chrono::Utc::now().naive_utc();

        let other = pool.another_request().await;
        let first = KnownDeviceToken::issue(&ana.uuid, &laptop, now, &other).await;
        let committed = other.commit_after(ANOTHER_SAVE);
        let second = KnownDeviceToken::issue(&ana.uuid, &laptop, now, &conn).await;
        committed.await.unwrap();
        assert!(KnownDeviceToken::matches(&ana.uuid, &laptop, &second, &conn).await, "the last one handed out works");
        assert!(!KnownDeviceToken::matches(&ana.uuid, &laptop, &first, &conn).await);
    }

    crate::on_each_database!(a_device_given_two_tokens_at_once, 2, two_tokens_at_once);
}
