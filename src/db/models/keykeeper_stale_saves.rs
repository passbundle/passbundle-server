// Keykeeper: no save puts back what an older copy of a row had. Upstream
// saves an account, a membership, a legacy contact, a Send, and a folder as
// whole rows, as the request read them. One that read a row before the
// account's key or password changed and saved it after put the old key,
// password, or security stamp back, while everything else was under the new
// key, so nothing opened. And a request that passed the sign-in check before
// a key change, and wrote after it, saved something under the old key.
//
// - An account (`users`): what only its own saves change (`Credentials`) is
//   compared under a lock with what the request read, and a save from an
//   older copy saves nothing and asks to sync and try again (`save_from`).
//   What sign-in writes, it writes by itself, so nothing refuses a sign-in.
// - A membership's recovery key, a legacy contact's key, a Send's key, and a
//   folder's name: an ordinary save keeps the stored one. Only the saves that
//   mean to change it write it (`*_signed_in`).
// - Anything written under an account's key is written in a transaction that
//   first checks, under the account's lock, that its security stamp is still
//   the one the request signed in with (`check_signed_in`). Otherwise nothing
//   is saved, and the answer is an ended session's.
//
// See DESIGN.md, "Key changes and imports: everything or nothing".

use chrono::{NaiveDateTime, Utc};
use diesel::{prelude::*, result::Error::NotFound};

use crate::{
    api::{ApiResult, EmptyResult},
    db::{
        DbConn, DbConnInner,
        schema::{
            attachments, auth_requests, ciphers, devices, emergency_access, folders, org_policies, sends, twofactor,
            users, users_organizations,
        },
        write_locked,
    },
    error::{Error, MapResult},
    util::get_uuid,
};

use super::{
    Attachment, AuthRequest, CipherId, EmergencyAccess, EmergencyAccessStatus, Folder, KeyId, Membership, MembershipId,
    MembershipStatus, MembershipType, OrgPolicyType, OrganizationId, Send, TwoFactor, User, UserId,
    keykeeper_recovery::{AccountRecovery, CANCELED_BY_PASSWORD_CHANGE, RecoveryRequest},
    keykeeper_recovery_steps::{RequestsAfter, cancel_open, lock_open_requests, two_step_was_reset},
    keykeeper_roles::{self, Permission},
};

/// An account changed between a request's read and its save.
pub const ACCOUNT_CHANGED: &str =
    "Your account changed while this was being saved, so nothing was saved. Sync and try again.";

/// An account that was deleted between a request's read and its save: the
/// save puts nothing back.
pub const ACCOUNT_GONE: &str = "This account was deleted, so nothing was saved.";
/// What account recovery answers when what allowed it changed while it was
/// being done (`RecoveryAllowed`): nothing is changed.
pub const RECOVERY_CHANGED: &str =
    "That member's account recovery changed while this was being done, so nothing was changed. Reload, then try again.";

/// What a write under an account's key answers when the session it comes
/// from has ended since it signed in (another device changed the account's
/// key or password, or ended its sessions).
pub const SESSION_ENDED: &str = "Your session has ended, so nothing was saved. Sign in again.";

// ---------------------------------------------------------------------------
// Accounts.

/// What only an account's own saves change: its keys, its password and the
/// KDF settings and email address that make the master key, its sessions,
/// and its other ways to sign in or get past two-step login. An ordinary save
/// never changes any of it, and one from a copy older than it saves nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credentials {
    email: String,
    password_hash: Vec<u8>,
    salt: Vec<u8>,
    password_iterations: i32,
    akey: String,
    private_key: Option<String>,
    public_key: Option<String>,
    key_id: Option<KeyId>,
    security_stamp: String,
    stamp_exception: Option<String>,
    kdf: (i32, i32, Option<i32>, Option<i32>),
    api_key: Option<String>,
    totp_recover: Option<String>,
    /// The account's hybrid key pair (keykeeper_hybrid).
    kem: (Option<String>, Option<String>),
}

impl Credentials {
    pub fn of(user: &User) -> Self {
        Self {
            email: user.email.clone(),
            password_hash: user.password_hash.clone(),
            salt: user.salt.clone(),
            password_iterations: user.password_iterations,
            akey: user.akey.clone(),
            private_key: user.private_key.clone(),
            public_key: user.public_key.clone(),
            key_id: user.key_id.clone(),
            security_stamp: user.security_stamp.clone(),
            stamp_exception: user.stamp_exception.clone(),
            kdf: (user.client_kdf_type, user.client_kdf_iter, user.client_kdf_memory, user.client_kdf_parallelism),
            api_key: user.api_key.clone(),
            totp_recover: user.totp_recover.clone(),
            kem: (user.keykeeper_kem_public_key.clone(), user.keykeeper_kem_private_key.clone()),
        }
    }
}

/// The lock an account's save takes on PostgreSQL: its row, `FOR NO KEY
/// UPDATE`, as a key change takes it (keykeeper_whole_saves, `lock_account`),
/// so saves of one account go one at a time and a save of an item, which
/// holds its saver's row `FOR KEY SHARE`, never waits for it. On SQLite the
/// transaction holds the write lock already.
pub(super) fn lock_account(user: &UserId, conn: &mut DbConnInner) -> QueryResult<()> {
    match conn {
        #[cfg(postgresql)]
        DbConnInner::Postgresql(pg) => users::table
            .filter(users::uuid.eq(user))
            .select(users::uuid)
            .for_no_key_update()
            .first::<UserId>(pg)
            .optional()
            .map(drop),
        #[cfg(sqlite)]
        DbConnInner::Sqlite(_) => {
            let _ = user;
            Ok(())
        }
    }
}

/// What an account's save found under its lock.
enum Saved {
    Done,
    /// What only its own saves change isn't as the request read it.
    Changed,
    /// It isn't there any more.
    Gone,
}

/// `User::save_from`'s writes, in the caller's transaction, which holds the
/// account's lock: the account whole, if what only its own saves change is
/// still `read`, with the end of its sessions for a new security stamp.
/// Otherwise nothing is written. It never adds an account: one deleted since
/// the request read it stays deleted, and a new one is added by
/// `User::create`.
fn write_found(user: &User, read: &Credentials, conn: &mut DbConnInner) -> QueryResult<Saved> {
    match users::table.filter(users::uuid.eq(&user.uuid)).first::<User>(conn).optional()? {
        // Deleted since the request read it: nothing comes back.
        None => Ok(Saved::Gone),
        Some(stored) if Credentials::of(&stored) == *read => {
            // Sessions first: an email change then takes the stronger lock on
            // the account last.
            if user.security_stamp != read.security_stamp {
                crate::api::core::end_sessions(&user.uuid, conn)?;
            }
            if user.email != read.email {
                use crate::db::keykeeper_schema::keykeeper_recovery_helpers as helpers;
                diesel::delete(
                    helpers::table
                        .filter(helpers::person_uuid.eq(&user.uuid))
                        .filter(helpers::invited_email.eq(&user.email)),
                )
                .execute(conn)?;
            }
            diesel::update(users::table.filter(users::uuid.eq(&user.uuid))).set(user).execute(conn)?;
            Ok(Saved::Done)
        }
        // Not as the request read it: nothing is saved.
        Some(_) => Ok(Saved::Changed),
    }
}

/// `write_found`, for a transaction that writes more with it (a recovery's
/// finish, a reset): an account changed or deleted since it was read is
/// `NotFound`, which undoes the transaction.
pub(super) fn write_account(user: &User, read: &Credentials, conn: &mut DbConnInner) -> QueryResult<()> {
    match write_found(user, read, conn)? {
        Saved::Done => Ok(()),
        Saved::Changed | Saved::Gone => Err(NotFound),
    }
}

/// What a new master password or email cancels, in the save's transaction
/// (`User::save_canceling`).
fn cancel_requests(user: &User, cancel: Option<&str>, conn: &mut DbConnInner) -> QueryResult<Vec<RecoveryRequest>> {
    let Some(by) = cancel else {
        return Ok(Vec::new());
    };
    if by == CANCELED_BY_PASSWORD_CHANGE {
        AccountRecovery::password_was_changed(&user.uuid, conn)?;
    }
    cancel_open(&user.uuid, by, |_| true, user.updated_at, conn)
}

/// What allowed an admin's account recovery of a member, as the request read
/// it before its email was sent: the member's membership, confirmed in this
/// role (for a custom role's recovery, with no custom role of their own), with
/// this recovery key; the organization's account recovery policy,
/// on; and the admin's own membership, confirmed in this role, and for a
/// custom role, one that may still recover. The email takes time, so it's
/// read again before anything is written (`check`), and once more as the new
/// password is saved and two-step login reset, under the account's lock and
/// both memberships' rows (`User::save_recovered`): a member who withdrew,
/// left, was removed, or changed role meanwhile, a policy turned off, or an
/// admin whose role or custom role changed, stops it.
pub struct RecoveryAllowed {
    pub member: MembershipId,
    pub member_type: i32,
    pub org: OrganizationId,
    pub key: String,
    /// The admin's own membership, and its stored type (a custom role's is
    /// `User`, with its permissions beside it).
    pub admin: MembershipId,
    pub admin_type: i32,
}

/// Account recovery's reset of two-step login, written in the same
/// transaction as the new password (`User::save_recovered`): every method
/// and every remembered device go, and `email`, where the server falls back
/// to two-step login by email, takes their place.
pub struct TwoStepReset {
    pub email: Option<TwoFactor>,
}

#[derive(Debug)]
struct RecoveryChanged;

impl std::fmt::Display for RecoveryChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("what allowed the account recovery changed")
    }
}

impl std::error::Error for RecoveryChanged {}

impl User {
    /// Saves the account whole, if what only its own saves change
    /// (`Credentials`) is still `read`, what the request read: a password
    /// change, a KDF or email change, a first password or key pair, a key's
    /// ID, a legacy contact's takeover, or account recovery. Read again under
    /// the lock, so two of them can't both be saved. Otherwise nothing is
    /// saved, and the person is asked to sync and try again. It never adds an
    /// account: one deleted meanwhile stays deleted, and a new one is added
    /// by `create`. A new security stamp ends every session in the same
    /// transaction, and the web vault tabs' reload keys once it's saved, so a
    /// refused save signs nobody out.
    pub async fn save_from(&mut self, read: &Credentials, conn: &DbConn) -> EmptyResult {
        self.save_canceling(read, None, conn).await.map(drop)
    }

    /// `save_from`, for a new master password or email: every request to get
    /// back in that hasn't ended is canceled by `cancel` in the same
    /// transaction, waiting or released, with its recovery sessions (DESIGN.md,
    /// "At a key change, an email change, ..."), so none can finish once the
    /// change is saved, and none is canceled if it's refused. Gives back the
    /// ones it canceled, for their notices.
    pub async fn save_canceling(
        &mut self,
        read: &Credentials,
        cancel: Option<&str>,
        conn: &DbConn,
    ) -> ApiResult<Vec<RecoveryRequest>> {
        self.save_canceling_then(read, cancel, false, conn, |_, _| Ok(())).await.map(|(canceled, ())| canceled)
    }

    /// `save_canceling` for a new master key: a new master password, KDF
    /// settings, or email, a first master password, or a legacy contact's
    /// takeover (an admin's account recovery does the same in
    /// `save_recovered`). In the same transaction, every legacy contact who
    /// asked for access, or was approved, goes back to confirmed
    /// (`EmergencyAccess::back_to_confirmed`), so a refused change leaves them
    /// as they were, and a saved one never leaves an approval behind
    /// (DESIGN.md, "Legacy contacts").
    pub async fn save_new_master_key(
        &mut self,
        read: &Credentials,
        cancel: Option<&str>,
        conn: &DbConn,
    ) -> ApiResult<Vec<RecoveryRequest>> {
        self.save_new_master_key_with(read, cancel, conn, |_, _| Ok(())).await.map(|(canceled, ())| canceled)
    }

    /// `save_new_master_key`, with what `also` writes in the same
    /// transaction, after the rest, so all of it is saved or none: a legacy
    /// contact's takeover turns the account's two-step login off there.
    pub async fn save_new_master_key_with<T: std::marker::Send + 'static>(
        &mut self,
        read: &Credentials,
        cancel: Option<&str>,
        conn: &DbConn,
        also: impl FnOnce(&Self, &mut DbConnInner) -> QueryResult<T> + std::marker::Send,
    ) -> ApiResult<(Vec<RecoveryRequest>, T)> {
        self.save_canceling_then(read, cancel, true, conn, also).await
    }

    async fn save_canceling_then<T: std::marker::Send + 'static>(
        &mut self,
        read: &Credentials,
        cancel: Option<&str>,
        contacts_back: bool,
        conn: &DbConn,
        also: impl FnOnce(&Self, &mut DbConnInner) -> QueryResult<T> + std::marker::Send,
    ) -> ApiResult<(Vec<RecoveryRequest>, T)> {
        self.save_with(read, cancel.is_some(), conn, |user, conn| {
            if contacts_back {
                EmergencyAccess::back_to_confirmed(&user.uuid, user.updated_at, conn)?;
            }
            let canceled = cancel_requests(user, cancel, conn)?;
            Ok((canceled, also(user, conn)?))
        })
        .await
    }

    /// `save_canceling`, for an admin's account recovery: saved only if what
    /// allowed it still holds (`RecoveryAllowed`), read under the account's
    /// lock and the membership's. Otherwise nothing is saved, and the answer
    /// is `RECOVERY_CHANGED`. With a new master password (`cancel`), it's a
    /// new master key, so every legacy contact who asked for access, or was
    /// approved, goes back to confirmed in the same transaction, as
    /// `save_new_master_key` does, and the account is marked as having a
    /// master password it was given (`AccountRecovery::password_was_given`).
    /// Two-step login reset alone does to the requests what
    /// `two_step_was_reset` says.
    pub async fn save_recovered(
        &mut self,
        read: &Credentials,
        cancel: Option<&str>,
        allowed: RecoveryAllowed,
        two_step: Option<TwoStepReset>,
        conn: &DbConn,
    ) -> ApiResult<RequestsAfter> {
        self.save_with(read, cancel.is_some() || two_step.is_some(), conn, move |user, conn| {
            if !allowed.still(conn)? {
                return Err(diesel::result::Error::QueryBuilderError(Box::new(RecoveryChanged)));
            }
            if let Some(reset) = &two_step {
                diesel::delete(twofactor::table.filter(twofactor::user_uuid.eq(&user.uuid))).execute(conn)?;
                diesel::update(devices::table.filter(devices::user_uuid.eq(&user.uuid)))
                    .set(devices::twofactor_remember.eq::<Option<String>>(None))
                    .execute(conn)?;
                if let Some(email) = &reset.email {
                    diesel::insert_into(twofactor::table).values(email).execute(conn)?;
                }
                // Keykeeper: they have to set up two-step login again; where a
                // rule covers them, the new-device check takes an emailed code
                // from them for a while (SetupMark).
                super::SetupMark::set_in(&user.uuid, super::SetupCause::Reset, Utc::now().naive_utc(), conn)?;
            }
            if cancel.is_some() {
                EmergencyAccess::back_to_confirmed(&user.uuid, user.updated_at, conn)?;
            }
            let requests = if cancel.is_none() && two_step.is_some() {
                two_step_was_reset(&user.uuid, user.updated_at, conn)?
            } else {
                RequestsAfter {
                    canceled: cancel_requests(user, cancel, conn)?,
                    kept: Vec::new(),
                }
            };
            // Somebody else set this one and knows it, so the person chooses
            // their own before their vault opens (keykeeper_given_password).
            // After what a new master password clears, and again at each
            // recovery.
            if cancel.is_some() {
                AccountRecovery::password_was_given(&user.uuid, conn)?;
            }
            Ok(requests)
        })
        .await
    }

    /// `save_from`, with what `also` writes in the same transaction, so both
    /// are saved or neither: a sign-up's recovery code. With `requests`, it
    /// holds the locks of the account's open requests to get back in too.
    pub async fn save_with<T: std::marker::Send + 'static>(
        &mut self,
        read: &Credentials,
        requests: bool,
        conn: &DbConn,
        also: impl FnOnce(&Self, &mut DbConnInner) -> QueryResult<T> + std::marker::Send,
    ) -> ApiResult<T> {
        // As `User::save` checks.
        if !crate::util::is_valid_email(&self.email) {
            err!(format!("User email {} is not a valid email address", self.email.escape_debug()))
        }
        self.updated_at = Utc::now().naive_utc();
        let new_stamp = self.security_stamp != read.security_stamp;
        let (user, read) = (&*self, read.clone());
        let saved = conn
            .run(move |conn| {
                write_locked(
                    conn,
                    |conn| {
                        // The requests first, as every transaction that takes
                        // both locks them.
                        if requests {
                            lock_open_requests(&user.uuid, conn)?;
                        }
                        lock_account(&user.uuid, conn)
                    },
                    |conn| match write_found(user, &read, conn)? {
                        Saved::Done => also(user, conn).map(Ok),
                        // Nothing was written, and nothing more is.
                        refused => Ok(Err(refused)),
                    },
                )
            })
            .await;
        match saved {
            Ok(Ok(done)) => {
                if new_stamp {
                    crate::api::core::forget_reload_keys(&self.uuid);
                }
                Ok(done)
            }
            Ok(Err(Saved::Gone)) => err!(ACCOUNT_GONE),
            Ok(Err(_)) | Err(NotFound) => err!(ACCOUNT_CHANGED),
            Err(diesel::result::Error::QueryBuilderError(e)) if e.is::<RecoveryChanged>() => err!(RECOVERY_CHANGED),
            Err(e) => Err::<T, _>(e).map_res("Error saving user"),
        }
    }

    /// Adds a new account: sign-up, and every invitation that makes one (the
    /// admin page, an organization's, a legacy contact's, an MSP's, SCIM,
    /// directory import, single sign-on's first sign-in). Only ever a new
    /// row: an address or id that's already there is refused, and it never
    /// writes over an account. Saves after it are `save` and `save_from`.
    pub async fn create(&mut self, conn: &DbConn) -> EmptyResult {
        self.create_with(conn, |_, _| Ok(())).await
    }

    /// `create`, with what `also` writes in the same transaction, so both are
    /// saved or neither: a sign-up's recovery code, or Strict.
    pub async fn create_with<T: std::marker::Send + 'static>(
        &mut self,
        conn: &DbConn,
        also: impl FnOnce(&Self, &mut DbConnInner) -> QueryResult<T> + std::marker::Send,
    ) -> ApiResult<T> {
        if !crate::util::is_valid_email(&self.email) {
            err!(format!("User email {} is not a valid email address", self.email.escape_debug()))
        }
        self.updated_at = Utc::now().naive_utc();
        let user = &*self;
        conn.run(move |conn| {
            // A new row, which no other request can be saving: no lock to take.
            write_locked(
                conn,
                |_| Ok(()),
                |conn| {
                    diesel::insert_into(users::table).values(user).execute(conn)?;
                    also(user, conn)
                },
            )
        })
        .await
        .map_res("Error adding user")
    }

    /// Ends every session of the account now: a new security stamp, saved by
    /// itself with the end of its sessions in one transaction ("Deauthorize
    /// sessions", an admin's, and two-step login for admins). It writes nothing
    /// from the copy, so nothing older comes back, and nothing refuses it.
    pub async fn end_sessions_now(&mut self, conn: &DbConn) -> EmptyResult {
        self.end_sessions_marked(None, conn).await
    }

    /// `end_sessions_now`, for someone a two-step rule now covers without a
    /// method that counts, with the mark that they have to set it up in the
    /// same transaction (SetupMark).
    pub async fn end_sessions_marked(&mut self, cause: Option<super::SetupCause>, conn: &DbConn) -> EmptyResult {
        self.security_stamp = get_uuid();
        self.updated_at = Utc::now().naive_utc();
        let (id, stamp, at) = (self.uuid.clone(), self.security_stamp.clone(), self.updated_at);
        conn.run(move |conn| {
            write_locked(
                conn,
                |conn| lock_account(&id, conn),
                |conn| {
                    crate::api::core::end_sessions(&id, conn)?;
                    if let Some(cause) = cause {
                        super::SetupMark::set_in(&id, cause, at, conn)?;
                    }
                    diesel::update(users::table.filter(users::uuid.eq(&id)))
                        .set((users::security_stamp.eq(stamp), users::updated_at.eq(at)))
                        .execute(conn)
                        .map(drop)
                },
            )
        })
        .await
        .map_res("Error ending the account's sessions")?;
        crate::api::core::forget_reload_keys(&self.uuid);
        Ok(())
    }

    /// What a sign-in records when it emails a reminder to verify the address.
    /// Only those columns and the revision date, as every save here, so it
    /// can't put back anything older, and nothing refuses it.
    pub async fn save_verification_reminder(&mut self, conn: &DbConn) -> EmptyResult {
        self.updated_at = Utc::now().naive_utc();
        let (id, at, count, now) =
            (self.uuid.clone(), self.last_verifying_at, self.login_verify_count, self.updated_at);
        conn.run(move |conn| {
            diesel::update(users::table.filter(users::uuid.eq(id)))
                .set((users::last_verifying_at.eq(at), users::login_verify_count.eq(count), users::updated_at.eq(now)))
                .execute(conn)
        })
        .await
        .map(drop)
        .map_res("Error updating user")
    }

    /// What a single sign-on records for someone invited who has no account
    /// yet: their address is verified, and the name the provider gave. Only
    /// those columns.
    pub async fn save_verified_by_sso(&mut self, conn: &DbConn) -> EmptyResult {
        self.updated_at = Utc::now().naive_utc();
        let (id, at, name, now) = (self.uuid.clone(), self.verified_at, self.name.clone(), self.updated_at);
        conn.run(move |conn| {
            diesel::update(users::table.filter(users::uuid.eq(id)))
                .set((users::verified_at.eq(at), users::name.eq(name), users::updated_at.eq(now)))
                .execute(conn)
        })
        .await
        .map(drop)
        .map_res("Error saving user")
    }

    /// The server's own hash of the master password hash, with more rounds:
    /// saved only if the password is still the one that was checked, so it
    /// never puts back a password changed since. Says whether it was saved.
    /// The account in memory changes only if it was.
    pub async fn save_rehashed_password(&mut self, password: &str, rounds: i32, conn: &DbConn) -> ApiResult<bool> {
        let read = (self.password_hash.clone(), self.salt.clone(), self.password_iterations);
        let rehashed = crate::crypto::hash_password(password.as_bytes(), &self.salt, rounds.cast_unsigned());
        let now = Utc::now().naive_utc();
        let (id, hash) = (self.uuid.clone(), rehashed.clone());
        let saved: usize = conn
            .run(move |conn| {
                diesel::update(
                    users::table
                        .filter(users::uuid.eq(id))
                        .filter(users::password_hash.eq(read.0))
                        .filter(users::salt.eq(read.1))
                        .filter(users::password_iterations.eq(read.2)),
                )
                .set((users::password_hash.eq(hash), users::password_iterations.eq(rounds), users::updated_at.eq(now)))
                .execute(conn)
            })
            .await
            .map_res("Error updating user")?;
        if saved == 1 {
            self.password_hash = rehashed;
            self.password_iterations = rounds;
            self.updated_at = now;
        }
        Ok(saved == 1)
    }

    /// A new two-step login recovery code, as the hash that's all the server
    /// keeps of it (`User::two_step_recovery_hash`), or none: only that
    /// column, so nothing older comes back. With `only_if_none`, only for an
    /// account that has none, as upstream makes one when the first method is
    /// turned on; the account in memory then has the one that's stored.
    pub async fn save_recovery_code(&mut self, code: Option<String>, only_if_none: bool, conn: &DbConn) -> EmptyResult {
        self.updated_at = Utc::now().naive_utc();
        let (id, value, now) = (self.uuid.clone(), code, self.updated_at);
        let stored = conn
            .run(move |conn| {
                let row = users::table.filter(users::uuid.eq(&id));
                let set = (users::totp_recover.eq(value), users::updated_at.eq(now));
                if only_if_none {
                    diesel::update(row.filter(users::totp_recover.is_null())).set(set).execute(conn)?;
                } else {
                    diesel::update(row).set(set).execute(conn)?;
                }
                users::table.filter(users::uuid.eq(&id)).select(users::totp_recover).first::<Option<String>>(conn)
            })
            .await
            .map_res("Error saving the recovery code")?;
        self.totp_recover = stored;
        Ok(())
    }

    /// A new API key, or one only for an account that has none: only that
    /// column. The account in memory then has the one that's stored.
    pub async fn save_new_api_key(&mut self, only_if_none: bool, conn: &DbConn) -> EmptyResult {
        self.updated_at = Utc::now().naive_utc();
        let (id, key, now) = (self.uuid.clone(), crate::crypto::generate_api_key(), self.updated_at);
        let stored = conn
            .run(move |conn| {
                let row = users::table.filter(users::uuid.eq(&id));
                let set = (users::api_key.eq(Some(key)), users::updated_at.eq(now));
                if only_if_none {
                    diesel::update(row.filter(users::api_key.is_null())).set(set).execute(conn)?;
                } else {
                    diesel::update(row).set(set).execute(conn)?;
                }
                users::table.filter(users::uuid.eq(&id)).select(users::api_key).first::<Option<String>>(conn)
            })
            .await
            .map_res("Error saving API key")?;
        self.api_key = stored;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Writes under an account's key from a signed-in session.

/// The session a write under an account's key comes from: its account, and
/// the security stamp it signed in with, as the sign-in check read it.
#[derive(Clone, Debug)]
pub struct SignedIn {
    pub user: UserId,
    pub stamp: String,
}

impl SignedIn {
    /// Of the account the sign-in check read (`Headers::user`).
    pub fn of(user: &User) -> Self {
        Self {
            user: user.uuid.clone(),
            stamp: user.security_stamp.clone(),
        }
    }
}

/// The session's account has another security stamp than it signed in with.
#[derive(Debug)]
struct SessionEnded;

impl std::fmt::Display for SessionEnded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the session's security stamp changed")
    }
}

impl std::error::Error for SessionEnded {}

/// The first lock of a transaction that writes something under the
/// session's account's key: on PostgreSQL the account's row `FOR SHARE`,
/// before anything else, as a key change locks the account before its items.
/// A key change, a password change, and an end of sessions hold it `FOR NO
/// KEY UPDATE` while they change the security stamp, so this waits for them,
/// and they wait for this. Then the stamp must still be the session's. On
/// SQLite the transaction holds the write lock already.
pub fn check_signed_in(signed_in: &SignedIn, conn: &mut DbConnInner) -> QueryResult<()> {
    let stamp = users::table.filter(users::uuid.eq(&signed_in.user)).select(users::security_stamp);
    let stamp: Option<String> = match conn {
        #[cfg(postgresql)]
        DbConnInner::Postgresql(pg) => stamp.for_share().first(pg).optional()?,
        #[cfg(sqlite)]
        DbConnInner::Sqlite(sqlite) => stamp.first(sqlite).optional()?,
    };
    if stamp.as_deref() == Some(signed_in.stamp.as_str()) {
        Ok(())
    } else {
        Err(diesel::result::Error::QueryBuilderError(Box::new(SessionEnded)))
    }
}

/// `check_signed_in`'s comparison alone, in a transaction that holds the
/// account's lock already (`lock_account`): the stamp must still be the
/// session's.
pub fn still_signed_in(signed_in: &SignedIn, conn: &mut DbConnInner) -> QueryResult<()> {
    let stamp: Option<String> =
        users::table.filter(users::uuid.eq(&signed_in.user)).select(users::security_stamp).first(conn).optional()?;
    if stamp.as_deref() == Some(signed_in.stamp.as_str()) {
        Ok(())
    } else {
        Err(diesel::result::Error::QueryBuilderError(Box::new(SessionEnded)))
    }
}

impl User {
    /// Whether the session, as it signed in (`SignedIn`), is still the
    /// account's, decided under the account's lock, so a new master password
    /// or a recovery saved meanwhile is waited for and seen: deleting the
    /// account at once goes ahead only then.
    pub async fn check_session(signed_in: &SignedIn, conn: &DbConn) -> EmptyResult {
        let (signed_in, id) = (signed_in.clone(), signed_in.user.clone());
        let checked = conn
            .run(move |conn| {
                write_locked(conn, |conn| lock_account(&id, conn), |conn| still_signed_in(&signed_in, conn))
            })
            .await;
        answer(checked, "Error checking the session")
    }
}

/// A write's answer: an ended session's (401) when `check_signed_in`
/// refused it, or `failed` for any other error.
pub fn answer<T>(written: QueryResult<T>, failed: &str) -> ApiResult<T> {
    match written {
        Err(diesel::result::Error::QueryBuilderError(e)) if e.is::<SessionEnded>() => {
            error!("{SESSION_ENDED}");
            Err(Error::new_msg(SESSION_ENDED).with_code(401))
        }
        written => written.map_res(failed),
    }
}

/// Writes in one transaction whose first lock is the session's account
/// (`check_signed_in`), when there's a session, and then `lock`'s.
pub async fn write_signed_in<T: std::marker::Send + 'static>(
    signed_in: Option<&SignedIn>,
    conn: &DbConn,
    failed: &str,
    lock: impl FnOnce(&mut DbConnInner) -> QueryResult<()> + std::marker::Send,
    write: impl FnOnce(&mut DbConnInner) -> QueryResult<T> + std::marker::Send,
) -> ApiResult<T> {
    let written = conn
        .run(move |conn| {
            write_locked(
                conn,
                |conn| {
                    if let Some(signed_in) = signed_in {
                        check_signed_in(signed_in, conn)?;
                    }
                    lock(conn)
                },
                write,
            )
        })
        .await;
    answer(written, failed)
}

/// Locks one row `FOR UPDATE` on PostgreSQL, the lock its upstream upsert
/// takes, and reads `T` from it. None for a new row.
macro_rules! lock_row {
    ($conn:ident, $table:ident, $id_column:expr, $id:expr, $column:expr, $t:ty) => {{
        let row = $table::table.filter($id_column.eq($id)).select($column);
        match $conn {
            #[cfg(postgresql)]
            DbConnInner::Postgresql(pg) => row.for_update().first::<$t>(pg).optional(),
            #[cfg(sqlite)]
            DbConnInner::Sqlite(sqlite) => row.first::<$t>(sqlite).optional(),
        }
    }};
}

// Keykeeper: and for the saves of memberships and legacy contacts
// (keykeeper_stale_memberships).
pub(super) use lock_row;

impl RecoveryAllowed {
    /// Whether it's all still so. The membership's row is locked on
    /// PostgreSQL (`lock_row!`, after the account's, in the order a
    /// membership's own saves lock them), so whatever writes the row waits for
    /// this, or this for it: a removal, an edit, and a withdrawal, which is a
    /// plain update of the row (`forget_recovery_key`). On SQLite the
    /// transaction holds the database's write lock.
    fn still(&self, conn: &mut DbConnInner) -> QueryResult<bool> {
        let member = lock_row!(
            conn,
            users_organizations,
            users_organizations::uuid,
            &self.member,
            (
                users_organizations::org_uuid,
                users_organizations::status,
                users_organizations::atype,
                users_organizations::reset_password_key
            ),
            (String, i32, i32, Option<String>)
        )?;
        let confirmed = MembershipStatus::Confirmed as i32;
        if member != Some((self.org.to_string(), confirmed, self.member_type, Some(self.key.clone()))) {
            return Ok(false);
        }
        let policy_on = org_policies::table
            .filter(org_policies::org_uuid.eq(&self.org))
            .filter(org_policies::atype.eq(OrgPolicyType::ResetPassword as i32))
            .select(org_policies::enabled)
            .first::<bool>(conn)
            .optional()?;
        if policy_on != Some(true) {
            return Ok(false);
        }
        // The admin's membership, held as an edit of it holds it, so a change
        // of their role or custom role waits for this, or this for it.
        let admin = lock_row!(
            conn,
            users_organizations,
            users_organizations::uuid,
            &self.admin,
            (users_organizations::org_uuid, users_organizations::status, users_organizations::atype),
            (String, i32, i32)
        )?;
        if admin != Some((self.org.to_string(), confirmed, self.admin_type)) {
            return Ok(false);
        }
        // A custom role (stored as a regular member's type) recovers only
        // regular members without a custom role of their own, as
        // `keykeeper_roles::ensure_regular_target` asks (the member's row,
        // held above, is the one an edit of their role holds), and only while
        // its own permissions still say it may.
        if self.admin_type == MembershipType::User as i32 {
            if keykeeper_roles::read(&self.member, conn)?.is_some() {
                return Ok(false);
            }
            let role = keykeeper_roles::read(&self.admin, conn)?;
            return Ok(role.is_some_and(|role| role.has(Permission::ManageResetPassword)));
        }
        Ok(true)
    }

    /// Reads it all again, before anything is written. `RECOVERY_CHANGED`
    /// if any of it changed.
    pub async fn check(&self, conn: &DbConn) -> EmptyResult {
        let still = conn
            .run(move |conn| write_locked(conn, |_| Ok(()), |conn| self.still(conn)))
            .await
            .map_res("Error reading the account recovery")?;
        if !still {
            err!(RECOVERY_CHANGED)
        }
        Ok(())
    }
}

/// Writes a whole row as its upstream upsert does: replaced if it's there,
/// added if it isn't. The caller holds its lock.
macro_rules! upsert {
    ($conn:ident, $table:ident, $id_column:expr, $row:expr, $exists:expr) => {{
        if $exists {
            diesel::update($table::table.filter($id_column.eq(&$row.uuid))).set($row).execute($conn).map(drop)
        } else {
            diesel::insert_into($table::table).values($row).execute($conn).map(drop)
        }
    }};
}

impl Folder {
    /// Upstream's save, except that a folder already saved keeps its stored
    /// name: the copy's may be from before a key change. Only a save from
    /// the account's session (`save_signed_in`) changes it.
    pub(super) async fn save_keeping_name(&mut self, conn: &DbConn) -> EmptyResult {
        let folder = &mut *self;
        write_signed_in(
            None,
            conn,
            "Error saving folder",
            |_| Ok(()),
            |conn| {
                if let Some(name) = lock_row!(conn, folders, folders::uuid, &folder.uuid, folders::name, String)? {
                    folder.name = name;
                    upsert!(conn, folders, folders::uuid, &*folder, true)
                } else {
                    upsert!(conn, folders, folders::uuid, &*folder, false)
                }
            },
        )
        .await
    }

    /// A new folder, or a new name, from its owner's session: saved only if
    /// the session hasn't ended since it signed in (`check_signed_in`). The
    /// account's revision date moves once it's saved, as with every save here
    /// from a session, so a refused one writes nothing.
    pub async fn save_signed_in(&mut self, signed_in: &SignedIn, conn: &DbConn) -> EmptyResult {
        self.updated_at = Utc::now().naive_utc();
        let folder = &*self;
        write_signed_in(
            Some(signed_in),
            conn,
            "Error saving folder",
            |_| Ok(()),
            |conn| {
                let exists = lock_row!(conn, folders, folders::uuid, &folder.uuid, folders::uuid, String)?.is_some();
                upsert!(conn, folders, folders::uuid, folder, exists)
            },
        )
        .await?;
        User::update_uuid_revision(&self.user_uuid, conn).await;
        Ok(())
    }
}

impl Send {
    /// Upstream's save, except that a Send already saved keeps its stored
    /// key. Only a save from its owner's session (`save_signed_in`) changes
    /// it.
    pub(super) async fn save_keeping_key(&mut self, conn: &DbConn) -> EmptyResult {
        let send = &mut *self;
        write_signed_in(
            None,
            conn,
            "Error saving send",
            |_| Ok(()),
            |conn| {
                if let Some(key) = lock_row!(conn, sends, sends::uuid, &send.uuid, sends::akey, String)? {
                    send.akey = key;
                    upsert!(conn, sends, sends::uuid, &*send, true)
                } else {
                    upsert!(conn, sends, sends::uuid, &*send, false)
                }
            },
        )
        .await
    }

    /// A new Send, or an edit of one, from its owner's session: saved only if
    /// the session hasn't ended since it signed in.
    pub async fn save_signed_in(&mut self, signed_in: &SignedIn, conn: &DbConn) -> EmptyResult {
        self.revision_date = Utc::now().naive_utc();
        let send = &*self;
        write_signed_in(
            Some(signed_in),
            conn,
            "Error saving send",
            |_| Ok(()),
            |conn| {
                let exists = lock_row!(conn, sends, sends::uuid, &send.uuid, sends::uuid, String)?.is_some();
                upsert!(conn, sends, sends::uuid, send, exists)
            },
        )
        .await?;
        self.update_users_revision(conn).await;
        Ok(())
    }
}

impl EmergencyAccess {
    /// Puts every one of the grantor's legacy contacts who asked for access,
    /// or was approved, back to confirmed, in the caller's transaction: a new
    /// master key's (`User::save_new_master_key`). Another takeover needs
    /// another request and its wait. A key change does it in its own writes
    /// (keykeeper_whole_saves).
    pub(super) fn back_to_confirmed(grantor: &UserId, now: NaiveDateTime, conn: &mut DbConnInner) -> QueryResult<()> {
        diesel::update(
            emergency_access::table
                .filter(emergency_access::grantor_uuid.eq(grantor))
                .filter(emergency_access::status.gt(EmergencyAccessStatus::Confirmed as i32)),
        )
        .set((
            emergency_access::status.eq(EmergencyAccessStatus::Confirmed as i32),
            emergency_access::recovery_initiated_at.eq(None::<NaiveDateTime>),
            emergency_access::last_notification_at.eq(None::<NaiveDateTime>),
            emergency_access::updated_at.eq(now),
        ))
        .execute(conn)
        .map(drop)
    }

    /// Upstream's save, except that a legacy contact already saved keeps its
    /// stored key (the grantor's user key, encrypted to the contact). Only
    /// the grantor's session (`save_from` with `SignedIn`) and a key change
    /// change it. The server's own saves of a legacy contact that's there use
    /// `save_from` (keykeeper_stale_memberships), which writes only what they
    /// change.
    pub(super) async fn save_keeping_key(&mut self, conn: &DbConn) -> EmptyResult {
        let contact = &mut *self;
        write_signed_in(
            None,
            conn,
            "Error saving emergency access",
            |_| Ok(()),
            |conn| {
                let stored = lock_row!(
                    conn,
                    emergency_access,
                    emergency_access::uuid,
                    &contact.uuid,
                    emergency_access::key_encrypted,
                    Option<String>
                )?;
                if let Some(key) = stored {
                    contact.key_encrypted = key;
                    upsert!(conn, emergency_access, emergency_access::uuid, &*contact, true)
                } else {
                    upsert!(conn, emergency_access, emergency_access::uuid, &*contact, false)
                }
            },
        )
        .await
    }
}

impl Membership {
    /// Upstream's save, except that a membership already saved keeps its
    /// stored recovery key (the member's user key, encrypted to the
    /// organization). Only the member's session (`save_signed_in`, and
    /// `save_from_with` with `SignedIn`), a withdrawal (`forget_recovery_key`),
    /// and a key change change it. The server's own saves of a membership
    /// that's there use `save_from` (keykeeper_stale_memberships), which writes
    /// only what they change.
    pub(super) async fn save_keeping_recovery_key(&self, conn: &DbConn) -> EmptyResult {
        let member = self;
        write_signed_in(
            None,
            conn,
            "Error adding user to organization",
            |_| Ok(()),
            |conn| {
                let stored = lock_row!(
                    conn,
                    users_organizations,
                    users_organizations::uuid,
                    &member.uuid,
                    users_organizations::reset_password_key,
                    Option<String>
                )?;
                let Some(key) = stored else {
                    return upsert!(conn, users_organizations, users_organizations::uuid, member, false);
                };
                // The copy's key is written with the rest, and the stored one put
                // back, in the same transaction: nobody sees the copy's.
                upsert!(conn, users_organizations, users_organizations::uuid, member, true)?;
                diesel::update(users_organizations::table.filter(users_organizations::uuid.eq(&member.uuid)))
                    .set(users_organizations::reset_password_key.eq(key))
                    .execute(conn)
                    .map(drop)
            },
        )
        .await
    }

    /// Ends this member's enrollment in account recovery: only that column.
    pub async fn forget_recovery_key(&mut self, conn: &DbConn) -> EmptyResult {
        User::update_uuid_revision(&self.user_uuid, conn).await;
        let id = self.uuid.clone();
        conn.run(move |conn| {
            diesel::update(users_organizations::table.filter(users_organizations::uuid.eq(id)))
                .set(users_organizations::reset_password_key.eq(None::<String>))
                .execute(conn)
                .map(drop)
        })
        .await
        .map_res("Error adding user to organization")?;
        self.reset_password_key = None;
        Ok(())
    }
}

impl Attachment {
    /// A new attachment of an item, or new names and keys for one: from the
    /// owner's session for a personal item, saved only if it hasn't ended
    /// since it signed in.
    pub async fn save_signed_in(&self, signed_in: Option<&SignedIn>, conn: &DbConn) -> EmptyResult {
        let file = self;
        write_signed_in(
            signed_in,
            conn,
            "Error saving attachment",
            |_| Ok(()),
            |conn| {
                let exists = match conn {
                    #[cfg(postgresql)]
                    DbConnInner::Postgresql(pg) => attachments::table
                        .filter(attachments::id.eq(&file.id))
                        .select(attachments::id)
                        .for_update()
                        .first::<super::AttachmentId>(pg)
                        .optional()?,
                    #[cfg(sqlite)]
                    DbConnInner::Sqlite(sqlite) => attachments::table
                        .filter(attachments::id.eq(&file.id))
                        .select(attachments::id)
                        .first::<super::AttachmentId>(sqlite)
                        .optional()?,
                }
                .is_some();
                if exists {
                    diesel::update(attachments::table.filter(attachments::id.eq(&file.id))).set(file).execute(conn)?;
                } else {
                    diesel::insert_into(attachments::table).values(file).execute(conn)?;
                }
                Ok(())
            },
        )
        .await
    }

    /// The size of a file as it was uploaded: only that column, so the
    /// attachment's name and key stay as they're stored.
    pub async fn save_size(&self, conn: &DbConn) -> EmptyResult {
        let (id, size) = (self.id.clone(), self.file_size);
        conn.run(move |conn| {
            diesel::update(attachments::table.filter(attachments::id.eq(id)))
                .set(attachments::file_size.eq(size))
                .execute(conn)
        })
        .await
        .map(drop)
        .map_res("Error updating attachment")
    }
}

impl AuthRequest {
    /// An approval of a sign-in from another device, which carries the
    /// user key: saved only if the approving session hasn't ended since it
    /// signed in, so a device is never handed a key the account no longer
    /// has. Keykeeper: and only while the request is still unanswered and
    /// unused, in one conditional update of the approval's own columns, so
    /// two approvals that race (the app's prompt and the web vault's dialog)
    /// can't both count, and the second can't make the first usable again or
    /// replace the key the device already read; nor can an approval that
    /// races a denial or a "Resend", which deleted the request, be saved.
    /// False when this one wasn't (DESIGN.md, "Once").
    pub async fn save_signed_in(&self, signed_in: &SignedIn, conn: &DbConn) -> ApiResult<bool> {
        let uuid = self.uuid.clone();
        let approved = self.approved;
        let enc_key = self.enc_key.clone();
        let master_password_hash = self.master_password_hash.clone();
        let response_device_id = self.response_device_id.clone();
        let response_date = self.response_date;
        write_signed_in(
            Some(signed_in),
            conn,
            "Error saving auth_request",
            |_| Ok(()),
            move |conn| {
                diesel::update(
                    auth_requests::table
                        .filter(auth_requests::uuid.eq(uuid))
                        .filter(auth_requests::approved.is_null())
                        .filter(auth_requests::authentication_date.is_null()),
                )
                .set((
                    auth_requests::approved.eq(approved),
                    auth_requests::enc_key.eq(enc_key),
                    auth_requests::master_password_hash.eq(master_password_hash),
                    auth_requests::response_device_id.eq(response_device_id),
                    auth_requests::response_date.eq(response_date),
                ))
                .execute(conn)
                .map(|updated| updated == 1)
            },
        )
        .await
    }
}

/// When an item was put in the trash, or taken out: only that column and its
/// revision date, so the rest of the item stays as it's stored, whatever key
/// it's under now.
pub async fn save_deleted_at(item: &mut super::Cipher, conn: &DbConn) -> EmptyResult {
    item.update_users_revision(conn).await;
    item.updated_at = Utc::now().naive_utc();
    let (id, deleted_at, updated_at): (CipherId, _, _) = (item.uuid.clone(), item.deleted_at, item.updated_at);
    conn.run(move |conn| {
        diesel::update(ciphers::table.filter(ciphers::uuid.eq(id)))
            .set((ciphers::deleted_at.eq(deleted_at), ciphers::updated_at.eq(updated_at)))
            .execute(conn)
    })
    .await
    .map(drop)
    .map_res("Error saving cipher")
}
