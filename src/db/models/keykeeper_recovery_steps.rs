// Keykeeper: the steps of getting back into a personal account that change
// several things at once, each in one transaction, so a step is taken whole
// or not at all and a refused one spends nothing (DESIGN.md, "Getting back
// into a personal account", in the meta repo). What's kept is
// keykeeper_recovery.rs; who may ask, and what's answered and told, is
// src/api/core/keykeeper_recovery.rs.
//
// The locks on PostgreSQL, always in this order, so two steps never wait for
// each other: the account's requests that haven't ended, in the order of
// their ids (`lock_open_requests`, or the one request, `lock_request`), and
// then the account's row (`lock_account`). On SQLite a transaction holds the
// write lock from its start.

use chrono::{NaiveDateTime, TimeDelta};
use diesel::{prelude::*, result::Error::NotFound};

use crate::{
    api::{ApiResult, EmptyResult},
    crypto::ct_eq,
    db::{
        DbConn, DbConnInner,
        keykeeper_schema::{
            keykeeper_not_me_tokens, keykeeper_recovery_job, keykeeper_recovery_requests, keykeeper_sign_in_history,
            known_device_tokens,
        },
        schema::{auth_requests, devices, twofactor, users},
        write_locked,
    },
    error::MapResult,
    util::get_uuid,
};

use super::{
    Credentials, Device, DeviceId, SignedIn, User, UserId, answer, check_signed_in,
    keykeeper_recovery::{
        AccountRecovery, CANCELED_BY_KEY_CHANGE, CANCELED_BY_PASSWORD_CHANGE, CANCELED_BY_SIGN_OUT,
        CANCELED_BY_TWO_STEP_RESET, ChallengePurpose, MAX_SECOND_STEP_MISSES_PER_DAY,
        MAX_SECOND_STEP_MISSES_PER_REQUEST, OPEN_STATES, RecoveryAttempts, RecoveryChallenge, RecoveryCode,
        RecoveryRequest, RecoverySession, RequestKind, RequestSecondStep, RequestState, StateChange, StateChanged,
        Strict, WaitChange, WaitHours, Waits, canceled_by_device, lock_request,
    },
    keykeeper_recovery_helpers::{Entry, FamilyPlans, Halves, HelperRequest, List, Removed, refuse},
    keykeeper_recovery_sign_ins::{NotMeToken, SignInRecord, end_device, end_not_me_links, open_not_me_answer},
    keykeeper_stale_saves::{ACCOUNT_CHANGED, lock_account, still_signed_in, write_account},
    sso_hash,
};

/// A code by email: good for 10 minutes, at most 3 sends and 5 tries, as the
/// new-device check's.
pub const EMAIL_CODE_MINUTES: i64 = 10;
pub const MAX_EMAIL_CODE_SENDS: i32 = 3;
pub const MAX_EMAIL_CODE_TRIES: i32 = 5;
/// How long a request may stay before its wait starts (its second step, its
/// code by email). Nothing is told or counted until then.
pub const UNSTARTED_HOURS: i64 = 1;
/// The most requests to get back in waiting for one account at once. They
/// count from their code by email (L1).
pub const MAX_WAITING: i64 = 3;
/// How long a released request's device may finish it ("Finishing in time").
pub const RELEASED_DAYS: i64 = 7;
/// How long after its wait ended a request's device may still come back.
pub const UNCLAIMED_DAYS: i64 = 30;
/// How long the cancel email's "sign that device out" link works.
pub const SIGN_OUT_LINK_DAYS: i64 = 7;
/// How long a request that ended is kept.
pub const ENDED_DAYS: i64 = 90;
/// How long before a wait's end its reminder goes.
pub const REMINDER_HOURS: i64 = 24;
/// How long a reminder that may not have gone out waits to be tried again.
pub const REMINDER_RETRY_MINUTES: i64 = 60;
/// How late the job that ends waits has to be for the server to count as
/// having been down: every wait stood still meanwhile.
pub const OUTAGE_HOURS: i64 = 2;

/// On PostgreSQL, locks for update every request of the account's that hasn't
/// ended, in the order of their ids: the first lock of every transaction that
/// changes more than one, or a request and the account. On SQLite the
/// transaction holds the write lock already.
pub fn lock_open_requests(user: &UserId, conn: &mut DbConnInner) -> QueryResult<()> {
    #[cfg(not(postgresql))]
    let _ = user;
    match conn {
        #[cfg(postgresql)]
        DbConnInner::Postgresql(pg) => keykeeper_recovery_requests::table
            .filter(keykeeper_recovery_requests::user_uuid.eq(user))
            .filter(keykeeper_recovery_requests::state.eq_any(OPEN_STATES))
            .select(keykeeper_recovery_requests::uuid)
            .order(keykeeper_recovery_requests::uuid)
            .for_update()
            .load::<String>(pg)
            .map(drop),
        #[cfg(sqlite)]
        DbConnInner::Sqlite(_) => Ok(()),
    }
}

/// The account's requests that haven't ended, in the caller's transaction.
pub(super) fn open_requests(user: &UserId, conn: &mut DbConnInner) -> QueryResult<Vec<RecoveryRequest>> {
    keykeeper_recovery_requests::table
        .filter(keykeeper_recovery_requests::user_uuid.eq(user))
        .filter(keykeeper_recovery_requests::state.eq_any(OPEN_STATES))
        .order(keykeeper_recovery_requests::uuid)
        .load::<RecoveryRequest>(conn)
}

/// Cancels every request of the account's that hasn't ended and that `which`
/// picks, waiting or released, with its recovery sessions, in the caller's
/// transaction, which holds their locks (`lock_open_requests`). One an
/// organization's policy started stays, unless the policy cancels it. Gives
/// back the ones it canceled.
pub(super) fn cancel_open(
    user: &UserId,
    by: &str,
    which: impl Fn(&RecoveryRequest) -> bool,
    now: NaiveDateTime,
    conn: &mut DbConnInner,
) -> QueryResult<Vec<RecoveryRequest>> {
    let mut canceled = Vec::new();
    for request in open_requests(user, conn)?.into_iter().filter(which) {
        let cancel = StateChange::Cancel {
            by: by.to_owned(),
        };
        if let StateChanged::Changed(request) = request.change_locked(cancel, now, conn)? {
            canceled.push(request);
        }
    }
    Ok(canceled)
}

/// What a new master password, or a reset of two-step login, did to the
/// account's open requests (`User::save_recovered`).
#[derive(Debug, Default)]
pub struct RequestsAfter {
    pub canceled: Vec<RecoveryRequest>,
    /// Those that went on, as they were before: they no longer end with
    /// two-step login off.
    pub kept: Vec<RecoveryRequest>,
}

/// An organization's admin or owner reset the account's two-step login, in
/// the caller's transaction, which holds the locks of the account's requests.
/// A lost second step's request is canceled: it isn't needed, and finished
/// later it would turn off what they've set up since. One with the recovery
/// code or a helper goes on to its new master password on the date it had,
/// and only leaves two-step login alone (`RequestSecondStep::Reset`). One
/// still asking for its second step settles that itself, by what the account
/// has then.
pub(super) fn two_step_was_reset(
    user: &UserId,
    now: NaiveDateTime,
    conn: &mut DbConnInner,
) -> QueryResult<RequestsAfter> {
    let lost = |request: &RecoveryRequest| request.kind() == Some(RequestKind::SecondStep);
    let canceled = cancel_open(user, CANCELED_BY_TWO_STEP_RESET, lost, now, conn)?;
    let mut kept = Vec::new();
    for request in open_requests(user, conn)? {
        if request.ends_two_step() && request.state() != Some(RequestState::SecondStep) {
            let mut after = request.clone();
            after.set_second_step(RequestSecondStep::Reset);
            after.write(conn)?;
            kept.push(request);
        }
    }
    Ok(RequestsAfter {
        canceled,
        kept,
    })
}

/// On PostgreSQL, locks the row that says when the job last ran, so two
/// servers on one database count an outage once.
fn lock_last_run(conn: &mut DbConnInner) -> QueryResult<()> {
    match conn {
        #[cfg(postgresql)]
        DbConnInner::Postgresql(pg) => {
            keykeeper_recovery_job::table.select(keykeeper_recovery_job::id).for_update().load::<i32>(pg).map(drop)
        }
        #[cfg(sqlite)]
        DbConnInner::Sqlite(_) => Ok(()),
    }
}

/// Everyone's requests whose wait was going at `at`, and every waiting delete,
/// in the caller's transaction, which on PostgreSQL locks them, in the order
/// of their ids.
fn waits_going_at(at: NaiveDateTime, conn: &mut DbConnInner) -> QueryResult<Vec<RecoveryRequest>> {
    let going = keykeeper_recovery_requests::table
        .filter(
            keykeeper_recovery_requests::state
                .eq(RequestState::Waiting.as_str())
                .and(
                    keykeeper_recovery_requests::ends_at
                        .gt(at)
                        .or(keykeeper_recovery_requests::kind.eq(RequestKind::Delete.as_str())),
                )
                .or(keykeeper_recovery_requests::kind.eq(RequestKind::Helper.as_str()).and(
                    keykeeper_recovery_requests::state
                        .eq_any([RequestState::Waiting.as_str(), RequestState::Released.as_str()]),
                )),
        )
        .order(keykeeper_recovery_requests::uuid);
    match conn {
        #[cfg(postgresql)]
        DbConnInner::Postgresql(pg) => going.for_update().load(pg),
        #[cfg(sqlite)]
        DbConnInner::Sqlite(sqlite) => going.load(sqlite),
    }
}

/// What came of starting a request's wait.
#[allow(clippy::large_enum_variant, reason = "One at a time, and read at once")]
#[derive(Debug)]
pub enum Started {
    /// Its wait started: the request as it's saved now.
    Waiting(RecoveryRequest),
    /// The account is set to Strict (D54).
    Strict,
    /// As many as may wait at once already do.
    TooMany,
    /// It ended, or its wait started already.
    Gone,
}

/// What came of a request's code by email.
#[allow(clippy::large_enum_variant, reason = "One at a time, and read at once")]
#[derive(Debug)]
pub enum CodeEntered {
    Right(Started),
    /// It isn't the code: one try is spent.
    Wrong,
    /// It ran out, or out of tries.
    Spent,
}

/// What came of asking for a code by email.
#[allow(clippy::large_enum_variant, reason = "One at a time, and read at once")]
#[derive(Debug)]
pub enum EmailAsked {
    Asked(RecoveryRequest),
    Strict,
    Gone,
}

/// What a right recovery code gets once its request's wait ended.
#[allow(clippy::large_enum_variant, reason = "One at a time, and read at once")]
#[derive(Debug)]
pub enum CodeReleased {
    /// Released now, with the code's wrap and the request's first recovery
    /// session.
    Opened {
        request: RecoveryRequest,
        wrap: String,
        session: RecoverySession,
        token: String,
    },
    /// Released before: a fresh session, and nothing else (M1).
    Fresh {
        session: RecoverySession,
        token: String,
    },
    /// The wait hasn't ended.
    Waiting(RecoveryRequest),
    /// The proof isn't the account's code's, as it is now.
    NotRight,
    Strict,
    /// It ended some other way: the request as it is.
    Ended(RecoveryRequest),
}

/// What came of finishing a request.
#[allow(clippy::large_enum_variant, reason = "One at a time, and read at once")]
#[derive(Debug)]
pub enum Finished {
    /// Finished, with the account's other requests it canceled.
    Done {
        canceled: Vec<RecoveryRequest>,
    },
    Strict,
    /// Its recovery session ended meanwhile.
    SessionEnded,
    /// Its wait hasn't ended, or it was canceled or finished: as it is.
    Refused(RecoveryRequest),
    Gone,
}

/// What came of signing a device out.
#[derive(Debug)]
pub enum DeviceOut {
    /// It's out, with what went with it.
    SignedOut(Ended),
    /// From the cancel email's link only: the device has proved itself since
    /// the request that was canceled started (M2,
    /// `SignInRecord::proved_since`).
    ProvedItself,
    /// From the cancel email's link only: the account is set to Strict, which
    /// a mailbox alone doesn't get past.
    Strict,
    /// The link was used meanwhile.
    LinkUsed,
}

/// What signing a device out ended.
#[derive(Debug, Default)]
pub struct Ended {
    /// The requests the devices started, canceled.
    pub canceled: Vec<RecoveryRequest>,
    /// The devices signed out: that one, and each that got in with its
    /// approval (`end_device`).
    pub devices: Vec<DeviceId>,
}

/// The emailed link that starts deleting an account, as it was made
/// (auth.rs, `DeleteJwtClaims`).
#[derive(Clone, Debug)]
pub struct DeleteLink {
    pub made_at: NaiveDateTime,
    /// `DeleteLink::account`'s, when it was made.
    pub account: String,
}

impl DeleteLink {
    /// What of the account a link holds for: its email and its security
    /// stamp, which a new master password or email, a key change, and
    /// "Deauthorize sessions" change. Hashed, as whoever has the mailbox can
    /// read it.
    pub fn account(email: &str, security_stamp: &str) -> String {
        sso_hash(&format!("passbundle delete link v1\0{email}\0{security_stamp}"))
    }

    /// Whether the link still works at `now`, in the caller's transaction,
    /// which holds the account's lock: the account is as it was, and no
    /// request to delete it was canceled since, so a link someone else has
    /// ends with the Cancel.
    fn works(&self, user: &UserId, now: NaiveDateTime, conn: &mut DbConnInner) -> QueryResult<bool> {
        // As long as a request that ended is kept, which says so.
        if self.made_at + TimeDelta::days(ENDED_DAYS) <= now {
            return Ok(false);
        }
        let account = users::table
            .filter(users::uuid.eq(user))
            .select((users::email, users::security_stamp))
            .first::<(String, String)>(conn)
            .optional()?;
        if account.is_none_or(|(email, stamp)| !ct_eq(Self::account(&email, &stamp), &self.account)) {
            return Ok(false);
        }
        let canceled = keykeeper_recovery_requests::table
            .filter(keykeeper_recovery_requests::user_uuid.eq(user))
            .filter(keykeeper_recovery_requests::kind.eq(RequestKind::Delete.as_str()))
            .filter(keykeeper_recovery_requests::state.eq(RequestState::Canceled.as_str()))
            .filter(keykeeper_recovery_requests::canceled_at.ge(self.made_at))
            .count()
            .get_result::<i64>(conn)?;
        Ok(canceled == 0)
    }
}

/// What finishing a recovery saves, all of it in one transaction.
pub struct Finish {
    pub request: String,
    /// The recovery session it came with.
    pub session: RecoverySession,
    /// The account with its new master password and security stamp, and as it
    /// was read.
    pub user: User,
    pub read: Credentials,
    pub replacement: Replacement,
    /// The sign-in it ends in, and its "This wasn't me" link.
    pub sign_in: SignInRecord,
    pub not_me: NotMeToken,
}

/// Two-step login off, as the two-step recovery code turns it off: every
/// method, the code itself, and (with the account's sessions, which the
/// caller ends) the remembered devices.
fn turn_two_step_off(user: &UserId, conn: &mut DbConnInner) -> QueryResult<()> {
    // Where a rule covers them, they have to set it up again (SetupMark).
    super::SetupMark::set_in(user, super::SetupCause::Recovery, chrono::Utc::now().naive_utc(), conn)?;
    diesel::delete(twofactor::table.filter(twofactor::user_uuid.eq(user))).execute(conn)?;
    diesel::update(users::table.filter(users::uuid.eq(user)))
        .set(users::totp_recover.eq(None::<String>))
        .execute(conn)
        .map(drop)
}

/// The time a step that holds its locks goes by: read once they're held, so
/// one that waited for them, or for a notice before them, is judged by when
/// it's saved (a recovery session's 15 minutes, a released request's 7
/// days), never earlier than the caller's time.
fn under_the_lock(at: NaiveDateTime) -> NaiveDateTime {
    at.max(chrono::Utc::now().naive_utc())
}

/// What two-step login's rule asks of a wait that starts now, for someone who
/// lost their second step: refused, or at least 7 days for an organization's
/// own owner (keykeeper_recovery, `rule_at_start_in`), read under the step's
/// locks. The least hours it waits: none where no rule covers them.
fn floor_by_the_rule(request: &RecoveryRequest, conn: &mut DbConnInner) -> QueryResult<i32> {
    crate::api::core::keykeeper_recovery::rule_at_start_in(request, conn)?.map_err(refuse)
}

/// Refuses, rolling back the step, a request that skips a second step a
/// two-step rule now requires of its person (R2), read under the step's
/// locks with what decides it (keykeeper_recovery, `rule_refuses_in`).
fn refuse_for_the_rule(request: &RecoveryRequest, conn: &mut DbConnInner) -> QueryResult<()> {
    match crate::api::core::keykeeper_recovery::rule_refuses_in(request, conn)? {
        Some(why) => Err(refuse(why)),
        None => Ok(()),
    }
}

/// What ticking "Only a passkey or security key" says without one.
pub const ADD_A_KEY_FIRST: &str = "Add a passkey or security key first, in Settings, Two-step login.";

/// Whether the account has a passkey or security key registered, read in the
/// caller's transaction: its method on, with at least one key.
fn has_webauthn_key(user: &UserId, conn: &mut DbConnInner) -> QueryResult<bool> {
    let kept: Vec<String> = twofactor::table
        .filter(twofactor::user_uuid.eq(user))
        .filter(twofactor::atype.eq(crate::db::models::TwoFactorType::Webauthn as i32))
        .filter(twofactor::enabled.eq(true))
        .select(twofactor::data)
        .load(conn)?;
    Ok(kept.iter().any(|data| serde_json::from_str::<Vec<serde_json::Value>>(data).is_ok_and(|keys| !keys.is_empty())))
}

/// What removing passkeys or security keys came to (`remove_webauthn_keys`).
#[derive(Debug, PartialEq, Eq)]
pub enum KeysRemoved {
    /// Saved: the keys left, or with none the method's row gone.
    Done,
    /// The last one stays: Strict's tick for only a passkey or security key
    /// is on, and turning it off takes its 7 days.
    LastKeyStays,
    /// They changed since the request read them (another key added or
    /// removed): nothing was saved.
    Changed,
    /// A two-step rule covers the person, and this was their last method
    /// that counts: it stays until they add another (`last_counted_in`).
    LastMethodStays,
}

/// Whether what `gone` names going would leave someone a two-step rule covers
/// without a method that counts, in the caller's transaction, which holds the
/// account's lock: the rules are read under their own locks after it, as
/// every transaction that locks a person and then their organizations takes
/// them (keykeeper_two_step, `lock_rules_in`), so a rule turned on or a role
/// given at that moment is waited for and seen, and a second removal at the
/// same moment sees what the first left.
fn last_counted_in(
    owner: &UserId,
    gone: impl Fn(&super::TwoFactor) -> bool,
    conn: &mut DbConnInner,
) -> QueryResult<bool> {
    crate::api::core::keykeeper_two_step::lock_rules_in(owner, conn)?;
    if crate::api::core::keykeeper_two_step::requirements_in(owner, conn)?.is_empty() {
        return Ok(false);
    }
    let methods: Vec<super::TwoFactor> = twofactor::table.filter(twofactor::user_uuid.eq(owner)).load(conn)?;
    Ok(!methods.iter().filter(|m| !gone(m)).any(crate::api::core::keykeeper_two_step::counts))
}

/// Ends every other way into the account that was there before it was
/// recovered, in the caller's transaction, which ends its sessions too: the
/// sign-ins other devices asked for, approved ones among them; the personal
/// API key; every device it's known by, so each passes the new-device check
/// or the second step again; and what a stamp exception still let through.
pub(super) fn end_other_ways_in(user: &UserId, conn: &mut DbConnInner) -> QueryResult<()> {
    diesel::delete(auth_requests::table.filter(auth_requests::user_uuid.eq(user))).execute(conn)?;
    diesel::delete(known_device_tokens::table.filter(known_device_tokens::user_uuid.eq(user))).execute(conn)?;
    diesel::update(users::table.filter(users::uuid.eq(user)))
        .set((users::api_key.eq(None::<String>), users::stamp_exception.eq(None::<String>)))
        .execute(conn)
        .map(drop)
}

/// The steps before a request's wait, and its release.
impl RecoveryRequest {
    /// Runs `step` on the request under its row's lock, in one transaction.
    /// `step` writes what it changes. None if there's no such request.
    pub(super) async fn locked<T: Send + 'static>(
        id: &str,
        conn: &DbConn,
        step: impl FnOnce(Self, &mut DbConnInner) -> QueryResult<T> + Send,
    ) -> ApiResult<Option<T>> {
        let id = id.to_owned();
        let result = conn
            .run(move |conn| {
                write_locked(
                    conn,
                    |conn| lock_request(&id, conn),
                    |conn| Self::read(&id, conn)?.map(|row| step(row, conn)).transpose(),
                )
            })
            .await;
        match result {
            Err(diesel::result::Error::QueryBuilderError(e))
                if e.is::<super::keykeeper_recovery_helpers::Refused>() =>
            {
                err!(e.to_string())
            }
            other => other.map_res("Error changing a recovery request"),
        }
    }

    /// Runs `step` in one transaction that holds the locks of the account's
    /// open requests and of the account.
    pub(super) async fn account_locked<T: Send + 'static>(
        user: &UserId,
        conn: &DbConn,
        step: impl FnOnce(&mut DbConnInner) -> QueryResult<T> + Send,
    ) -> ApiResult<T> {
        Self::account_locked_as(user, None, false, conn, step).await
    }

    /// `account_locked`, for a session's change: only while its stamp is still
    /// the account's, checked under those locks, so one confirmed before a new
    /// master password or a recovery is refused as an ended session (401).
    async fn account_locked_as<T: Send + 'static>(
        user: &UserId,
        signed_in: Option<&SignedIn>,
        ends_help: bool,
        conn: &DbConn,
        step: impl FnOnce(&mut DbConnInner) -> QueryResult<T> + Send,
    ) -> ApiResult<T> {
        let (user, signed_in) = (user.clone(), signed_in.cloned());
        let done: QueryResult<T> = conn
            .run(move |conn| {
                let people = ends_help
                    .then(|| super::keykeeper_recovery_helpers::Affected::Helper(&user).before(conn))
                    .transpose()?;
                write_locked(
                    conn,
                    |conn| {
                        if let Some(people) = people {
                            return super::keykeeper_recovery_helpers::lock_helper(&user, &people, conn);
                        }
                        lock_open_requests(&user, conn)?;
                        lock_account(&user, conn)
                    },
                    |conn| {
                        if let Some(signed_in) = &signed_in {
                            still_signed_in(signed_in, conn)?;
                        }
                        step(conn)
                    },
                )
            })
            .await;
        match done {
            Ok(done) => Ok(done),
            Err(NotFound) => err!(ACCOUNT_CHANGED),
            Err(diesel::result::Error::QueryBuilderError(e))
                if e.is::<super::keykeeper_recovery_helpers::Refused>() =>
            {
                err!(e.to_string())
            }
            Err(e) => answer(Err(e), "Error saving what changed for getting back in"),
        }
    }

    /// Whether it got no further than its second step or its code by email,
    /// and has run out at `now`.
    pub(super) fn unstarted_too_long(&self, now: NaiveDateTime) -> bool {
        matches!(self.state(), Some(RequestState::Email | RequestState::SecondStep))
            && self.created_at + TimeDelta::hours(UNSTARTED_HOURS) <= now
    }

    /// Whether it was released, or its wait ended, so long ago that its
    /// device can't go on with it.
    pub(super) fn unclaimed_too_long(&self, now: NaiveDateTime) -> bool {
        match self.state() {
            Some(RequestState::Released) => {
                self.released_at.is_none_or(|at| at + TimeDelta::days(RELEASED_DAYS) <= now)
            }
            Some(RequestState::Waiting) => self.ends_at.is_none_or(|at| at + TimeDelta::days(UNCLAIMED_DAYS) <= now),
            _ => false,
        }
    }

    fn finish_expired(&self, now: NaiveDateTime, conn: &mut DbConnInner) -> QueryResult<bool> {
        if self.kind() == Some(RequestKind::Helper) {
            return HelperRequest::expired(self, now, conn);
        }
        Ok(self.unclaimed_too_long(now))
    }

    /// Ends it without finishing, with its recovery sessions, in the caller's
    /// transaction, which holds its lock.
    pub(super) fn expire_locked(
        &mut self,
        why: Option<&str>,
        now: NaiveDateTime,
        conn: &mut DbConnInner,
    ) -> QueryResult<()> {
        RequestState::Expired.as_str().clone_into(&mut self.state);
        self.canceled_at = Some(now);
        self.canceled_by = why.map(str::to_owned);
        self.new_password = None;
        RecoverySession::remove_all(&self.uuid, conn)?;
        self.write(conn)
    }

    /// The request `device` has open for `kind` whose second step is asked
    /// for, or a new one: so wrong second steps count against one request,
    /// however often the device starts again (M3).
    pub async fn asking(
        user: &UserId,
        kind: RequestKind,
        device: &Device,
        ip: &str,
        now: NaiveDateTime,
        conn: &DbConn,
    ) -> ApiResult<Self> {
        let fresh = Self::new(user, kind, RequestState::SecondStep, Some(device), ip, now);
        Self::account_locked(user, conn, move |conn| {
            let open = open_requests(&fresh.user_uuid, conn)?.into_iter().find(|r| {
                r.state() == Some(RequestState::SecondStep)
                    && r.kind == fresh.kind
                    && r.device_uuid == fresh.device_uuid
                    && r.device_type == fresh.device_type
                    && !r.unstarted_too_long(now)
            });
            if let Some(open) = open {
                return Ok(open);
            }
            diesel::insert_into(keykeeper_recovery_requests::table).values(&fresh).execute(conn)?;
            Ok(fresh)
        })
        .await
    }

    /// Counts a second step against the request and the account's day before
    /// it's checked, so tries made at once can't get past the limits. Gives
    /// back which of the request's it is (1 for its first), to be taken back
    /// if it's right (`second_step_right`), or None once no more are taken:
    /// the request ends, and the account's next waits for the next day (M3).
    pub async fn try_second_step(id: &str, now: NaiveDateTime, conn: &DbConn) -> ApiResult<Option<i32>> {
        let tried = Self::locked(id, conn, move |mut row, conn| {
            if row.state() != Some(RequestState::SecondStep) {
                return Ok(None);
            }
            let today = RecoveryAttempts::add(&row.user_uuid, now, conn)?;
            row.second_step_misses += 1;
            if row.second_step_misses > MAX_SECOND_STEP_MISSES_PER_REQUEST || today > MAX_SECOND_STEP_MISSES_PER_DAY {
                RecoveryAttempts::use_up(&row.user_uuid, now, conn)?;
                row.expire_locked(None, now, conn)?;
                return Ok(None);
            }
            row.write(conn)?;
            Ok(Some(row.second_step_misses))
        });
        Ok(tried.await?.flatten())
    }

    /// The second step counted at `now` was right: it isn't a wrong one.
    pub async fn second_step_right(id: &str, now: NaiveDateTime, conn: &DbConn) -> EmptyResult {
        Self::locked(id, conn, move |mut row, conn| {
            RecoveryAttempts::take_back(&row.user_uuid, now, conn)?;
            row.second_step_misses = (row.second_step_misses - 1).max(0);
            row.write(conn)
        })
        .await
        .map(drop)
    }

    /// The second step counted at `now` was wrong. True if it was the last
    /// the request or the account's day takes, and the request ended.
    pub async fn second_step_wrong(id: &str, now: NaiveDateTime, conn: &DbConn) -> ApiResult<bool> {
        let ended = Self::locked(id, conn, move |mut row, conn| {
            let today = RecoveryAttempts::read(&row.user_uuid, now, conn)?;
            let last =
                row.second_step_misses >= MAX_SECOND_STEP_MISSES_PER_REQUEST || today >= MAX_SECOND_STEP_MISSES_PER_DAY;
            if last && row.state() == Some(RequestState::SecondStep) {
                RecoveryAttempts::use_up(&row.user_uuid, now, conn)?;
                row.expire_locked(None, now, conn)?;
            }
            Ok(last)
        });
        Ok(ended.await?.unwrap_or(true))
    }

    /// Its second step is settled, and its code by email is asked for, kept
    /// as `code_hash`: the device goes on with the token whose hash is
    /// `token_hash`. The same device's other requests of the kind still
    /// waiting for a code end, so one code is good at a time.
    pub async fn ask_email_code(
        self,
        second_step: RequestSecondStep,
        token_hash: String,
        code_hash: String,
        now: NaiveDateTime,
        conn: &DbConn,
    ) -> ApiResult<EmailAsked> {
        let user = self.user_uuid.clone();
        Self::account_locked(&user, conn, move |conn| {
            if Strict::read(&self.user_uuid, conn)?.on {
                return Ok(EmailAsked::Strict);
            }
            let (mut ours, others): (Vec<Self>, Vec<Self>) =
                open_requests(&self.user_uuid, conn)?.into_iter().partition(|r| r.uuid == self.uuid);
            let Some(mut row) = ours.pop().filter(|r| r.state() == Some(RequestState::SecondStep)) else {
                return Ok(EmailAsked::Gone);
            };
            for mut other in others {
                if other.state() == Some(RequestState::Email)
                    && other.kind == row.kind
                    && other.device_uuid == row.device_uuid
                {
                    other.expire_locked(None, now, conn)?;
                }
            }
            row.set_second_step(second_step);
            row.token_hash = Some(token_hash);
            row.email_code_hash = Some(code_hash);
            row.email_code_expires_at = Some(now + TimeDelta::minutes(EMAIL_CODE_MINUTES));
            row.email_code_sends = 1;
            row.email_code_tries = 0;
            RequestState::Email.as_str().clone_into(&mut row.state);
            row.write(conn)?;
            Ok(EmailAsked::Asked(row))
        })
        .await
    }

    /// Another code by email in place of the last, kept as `code_hash`. None
    /// once three were sent, or it isn't waiting for one.
    pub async fn another_email_code(
        id: &str,
        code_hash: String,
        now: NaiveDateTime,
        conn: &DbConn,
    ) -> ApiResult<Option<Self>> {
        let sent = Self::locked(id, conn, move |mut row, conn| {
            if row.state() != Some(RequestState::Email)
                || row.email_code_sends >= MAX_EMAIL_CODE_SENDS
                || row.unstarted_too_long(now)
            {
                return Ok(None);
            }
            // Its tries go on counting: another code isn't another five tries.
            row.email_code_hash = Some(code_hash);
            row.email_code_expires_at = Some(now + TimeDelta::minutes(EMAIL_CODE_MINUTES));
            row.email_code_sends += 1;
            row.write(conn)?;
            Ok(Some(row))
        });
        Ok(sent.await?.flatten())
    }

    /// The email with the code whose hash is `code_hash` couldn't be sent: it
    /// isn't counted, and no code is good until another is sent. A code sent
    /// since stays good.
    pub async fn email_code_not_sent(id: &str, code_hash: String, conn: &DbConn) -> EmptyResult {
        Self::locked(id, conn, move |mut row, conn| {
            if row.email_code_hash.as_ref() != Some(&code_hash) {
                return Ok(());
            }
            row.email_code_sends = (row.email_code_sends - 1).max(0);
            row.email_code_hash = None;
            row.write(conn)
        })
        .await
        .map(drop)
    }

    /// Its code by email was entered: compared in constant time, and the
    /// right one starts its wait in the same transaction. A wrong one spends
    /// a try; a right one that can't start the wait spends nothing.
    pub async fn enter_email_code(
        id: &str,
        code_hash: String,
        cancel_token_hash: String,
        now: NaiveDateTime,
        conn: &DbConn,
    ) -> ApiResult<CodeEntered> {
        let entered = Self::locked(id, conn, move |mut row, conn| {
            if row.state() != Some(RequestState::Email) {
                return Ok(CodeEntered::Right(Started::Gone));
            }
            let (Some(kept), Some(good_until)) = (&row.email_code_hash, row.email_code_expires_at) else {
                return Ok(CodeEntered::Spent);
            };
            if good_until <= now || row.email_code_tries >= MAX_EMAIL_CODE_TRIES {
                return Ok(CodeEntered::Spent);
            }
            if !ct_eq(kept, &code_hash) {
                row.email_code_tries += 1;
                row.write(conn)?;
                return Ok(CodeEntered::Wrong);
            }
            row.start_locked(cancel_token_hash, now, conn).map(CodeEntered::Right)
        });
        Ok(entered.await?.unwrap_or(CodeEntered::Right(Started::Gone)))
    }

    /// On a server that sends no email (R5): its second step is settled, and
    /// its wait starts without a code.
    pub async fn start_without_email(
        id: &str,
        second_step: RequestSecondStep,
        token_hash: String,
        cancel_token_hash: String,
        now: NaiveDateTime,
        conn: &DbConn,
    ) -> ApiResult<Started> {
        let started = Self::locked(id, conn, move |mut row, conn| {
            if row.state() != Some(RequestState::SecondStep) {
                return Ok(Started::Gone);
            }
            row.set_second_step(second_step);
            row.token_hash = Some(token_hash);
            row.start_locked(cancel_token_hash, now, conn)
        });
        Ok(started.await?.unwrap_or(Started::Gone))
    }

    /// Starts its wait, in the caller's transaction, which holds its lock:
    /// with the account's waits in effect at `now`, read in the same
    /// transaction, and refused while the account is set to Strict. Under the
    /// account's lock too, taken after the request's, so of two that start at
    /// once the second counts the first.
    pub(super) fn start_locked(
        mut self,
        cancel_token_hash: String,
        now: NaiveDateTime,
        conn: &mut DbConnInner,
    ) -> QueryResult<Started> {
        lock_account(&self.user_uuid, conn)?;
        let ways_in = [RequestKind::Code, RequestKind::SecondStep, RequestKind::Helper, RequestKind::PinReset];
        if self.kind().is_some_and(|kind| ways_in.contains(&kind)) {
            let waiting = keykeeper_recovery_requests::table
                .filter(keykeeper_recovery_requests::user_uuid.eq(&self.user_uuid))
                .filter(keykeeper_recovery_requests::state.eq(RequestState::Waiting.as_str()))
                .filter(keykeeper_recovery_requests::kind.eq_any(ways_in.map(RequestKind::as_str)))
                .count()
                .get_result::<i64>(conn)?;
            if waiting >= MAX_WAITING {
                return Ok(Started::TooMany);
            }
        }
        // Two-step login's rule, read again under these locks for a lost second
        // step (R2): refused, or at least 7 days, which the request keeps as
        // its wait, so nothing set later changes it.
        let mut taken = Waits::read(&self.user_uuid, conn)?.taken(now);
        taken.second_step = taken.second_step.max(floor_by_the_rule(&self, conn)?);
        self.cancel_token_hash = Some(cancel_token_hash);
        self.email_code_hash = None;
        self.email_code_expires_at = None;
        let start = StateChange::Start {
            taken,
        };
        Ok(match self.change_locked(start, now, conn)? {
            StateChanged::Changed(request) => Started::Waiting(request),
            StateChanged::Strict(_) => Started::Strict,
            _ => Started::Gone,
        })
    }

    /// Starts a request that asks for nothing first: a delete by the emailed
    /// link, or turning Strict or its passkey tick off. One of the kind
    /// already waiting stays the one there is, and `Started::TooMany` says
    /// so. Turning off what isn't on is `Started::Gone`.
    pub async fn start_now(self, cancel_token_hash: String, now: NaiveDateTime, conn: &DbConn) -> ApiResult<Started> {
        let user = self.user_uuid.clone();
        Self::account_locked(&user, conn, move |conn| self.start_now_locked(cancel_token_hash, now, conn)).await
    }

    /// `start_now`, from a session: only while it's still the account's.
    pub async fn start_now_as(
        self,
        signed_in: &SignedIn,
        cancel_token_hash: String,
        now: NaiveDateTime,
        conn: &DbConn,
    ) -> ApiResult<Started> {
        let user = self.user_uuid.clone();
        Self::account_locked_as(&user, Some(signed_in), false, conn, move |conn| {
            self.start_now_locked(cancel_token_hash, now, conn)
        })
        .await
    }

    /// `start_now`, for a delete by its emailed link: nothing starts, and
    /// it's `Started::Gone`, if the link doesn't work any more.
    pub async fn start_delete(
        self,
        link: DeleteLink,
        cancel_token_hash: String,
        now: NaiveDateTime,
        conn: &DbConn,
    ) -> ApiResult<Started> {
        let user = self.user_uuid.clone();
        Self::account_locked(&user, conn, move |conn| {
            if !link.works(&self.user_uuid, now, conn)? {
                return Ok(Started::Gone);
            }
            self.start_now_locked(cancel_token_hash, now, conn)
        })
        .await
    }

    fn start_now_locked(
        self,
        cancel_token_hash: String,
        now: NaiveDateTime,
        conn: &mut DbConnInner,
    ) -> QueryResult<Started> {
        let strict = Strict::read(&self.user_uuid, conn)?;
        match self.kind() {
            Some(RequestKind::Delete) if strict.on => return Ok(Started::Strict),
            Some(RequestKind::Delete) => {}
            Some(RequestKind::StrictOff) if strict.on => {}
            Some(RequestKind::PasskeyOnlyOff) if strict.passkey_only => {}
            _ => return Ok(Started::Gone),
        }
        if open_requests(&self.user_uuid, conn)?.iter().any(|r| r.kind == self.kind) {
            return Ok(Started::TooMany);
        }
        diesel::insert_into(keykeeper_recovery_requests::table).values(&self).execute(conn)?;
        self.start_locked(cancel_token_hash, now, conn)
    }

    /// A recovery code's request, whose device came back with the code's
    /// proof: under the row's lock, released once its wait has ended, with
    /// the code's wrap and a recovery session; or, released already, a fresh
    /// session in place of the last. The proof is checked in the same
    /// transaction against the code the account has now, and nothing is
    /// released on a wrong one.
    pub async fn release_code(
        id: &str,
        proof: &str,
        released_token_hash: String,
        now: NaiveDateTime,
        conn: &DbConn,
    ) -> ApiResult<Option<CodeReleased>> {
        let proof = proof.to_owned();
        Self::locked(id, conn, move |mut row, conn| {
            let now = under_the_lock(now);
            if Strict::read(&row.user_uuid, conn)?.on {
                return Ok(CodeReleased::Strict);
            }
            let Some(code) = RecoveryCode::read(&row.user_uuid, conn)?.filter(|code| code.proof_matches(&proof)) else {
                return Ok(CodeReleased::NotRight);
            };
            if row.kind() != Some(RequestKind::Code) || row.unclaimed_too_long(now) {
                return Ok(CodeReleased::Ended(row));
            }
            let (session, token) = RecoverySession::new(&row.uuid, now);
            match row.state() {
                Some(RequestState::Released) => {
                    refuse_for_the_rule(&row, conn)?;
                    RecoverySession::remove_all(&row.uuid, conn)?;
                    session.write(conn)?;
                    Ok(CodeReleased::Fresh {
                        session,
                        token,
                    })
                }
                Some(RequestState::Waiting) => {
                    row.released_token_hash = Some(released_token_hash);
                    Ok(match row.change_locked(StateChange::Release, now, conn)? {
                        StateChanged::Changed(request) => {
                            refuse_for_the_rule(&request, conn)?;
                            session.write(conn)?;
                            CodeReleased::Opened {
                                request,
                                wrap: code.wrap,
                                session,
                                token,
                            }
                        }
                        StateChanged::Strict(_) => CodeReleased::Strict,
                        StateChanged::Refused(row) => CodeReleased::Waiting(row),
                        StateChanged::ByPolicy(row) => CodeReleased::Ended(row),
                        StateChanged::Gone => CodeReleased::NotRight,
                    })
                }
                _ => Ok(CodeReleased::Ended(row)),
            }
        })
        .await
    }
}

/// Finishing.
impl RecoveryRequest {
    /// Whether the request ends with two-step login off: its path got past
    /// the second step without one that counts (DESIGN.md, "Which paths wait
    /// at least 7 days and end with two-step login off").
    pub fn ends_two_step(&self) -> bool {
        match self.kind() {
            Some(RequestKind::SecondStep) => true,
            Some(RequestKind::Code | RequestKind::Helper) => {
                self.second_step().is_some_and(RequestSecondStep::none_counted)
            }
            _ => false,
        }
    }

    /// Whether the request rests on email (R5), so it doesn't go on while the
    /// server sends none: a lost second step, a helper's request, a delete by
    /// the emailed link (its reminder can't go), a recovery code's request
    /// waiting for its code by email, and one whose person chose "I lost my
    /// second step too". A recovery code's request whose account had no
    /// method that counts goes on without email, as one started then would.
    /// One check, for the routes and for the job that cancels them
    /// (keykeeper_recovery's `clock`), from what the request keeps, not the
    /// methods the account has now.
    pub fn needs_email(&self) -> bool {
        match self.kind() {
            Some(RequestKind::SecondStep | RequestKind::Delete | RequestKind::Helper) => true,
            Some(RequestKind::Code) => match self.state() {
                Some(RequestState::Email) => true,
                // Its second step isn't settled while it's still asked for.
                Some(RequestState::SecondStep) => false,
                _ => self.second_step() == Some(RequestSecondStep::LostToo),
            },
            _ => false,
        }
    }

    /// Finishes a recovery: only a released request, with its recovery
    /// session still good, and the account still as it was read. The new
    /// master password and user key wrap, the new security stamp with the end
    /// of every session and every other way in (`end_other_ways_in`), the new
    /// recovery code, two-step login off where the path ends so, the sign-in it
    /// ends in, and the request done: all of it, or nothing. Every other
    /// request of the account is canceled, as at any new master password.
    pub async fn finish_recovery(finish: Finish, now: NaiveDateTime, conn: &DbConn) -> ApiResult<Finished> {
        let plans = match &finish.replacement {
            Replacement::Helper {
                halves,
                ..
            } => FamilyPlans::for_entries(&[&halves.entry_id], conn).await?,
            Replacement::Code(_) => FamilyPlans::default(),
        };
        let user = finish.user.uuid.clone();
        Self::account_locked(&user, conn, move |conn| {
            let Finish {
                request,
                session,
                user,
                read,
                replacement,
                sign_in,
                not_me,
            } = finish;
            let now = under_the_lock(now);
            let Some(row) = Self::read(&request, conn)?.filter(|row| row.user_uuid == user.uuid) else {
                return Ok(Finished::Gone);
            };
            if row.state() != Some(RequestState::Released) || row.finish_expired(now, conn)? {
                return Ok(Finished::Refused(row));
            }
            if !session.is_live(now, conn)? || session.request_uuid != row.uuid {
                return Ok(Finished::SessionEnded);
            }
            // Two-step login's rule, as it is now, before anything changes.
            refuse_for_the_rule(&row, conn)?;
            let ends_two_step = row.ends_two_step();
            let approved = row.approved_by.clone();
            let kind = row.kind();
            match row.change_locked(StateChange::Finish, now, conn)? {
                StateChanged::Changed(_) => {}
                StateChanged::Strict(_) => return Ok(Finished::Strict),
                StateChanged::Refused(row) | StateChanged::ByPolicy(row) => return Ok(Finished::Refused(row)),
                StateChanged::Gone => return Ok(Finished::Gone),
            }
            write_account(&user, &read, conn)?;
            end_other_ways_in(&user.uuid, conn)?;
            // Keykeeper: a new master key, as every one does, puts every
            // legacy contact who asked or was approved back to confirmed
            // (DESIGN.md, "Legacy contacts").
            super::EmergencyAccess::back_to_confirmed(&user.uuid, now, conn)?;
            if ends_two_step {
                turn_two_step_off(&user.uuid, conn)?;
            }
            match (kind, replacement) {
                (Some(RequestKind::Code), Replacement::Code(code)) => code.write(conn)?,
                (
                    Some(RequestKind::Helper),
                    Replacement::Helper {
                        halves,
                        seal,
                        signing_key,
                    },
                ) => {
                    if approved.as_ref() != Some(&halves.entry_id)
                        || AccountRecovery::read(&user.uuid, conn)?.and_then(|a| a.signing_key) != Some(signing_key)
                    {
                        return Err(refuse("This account changed. Start again."));
                    }
                    let mut entry = Entry::read(&halves.entry_id, conn)?;
                    entry.check_family(&plans, conn)?;
                    if entry.person_uuid != user.uuid || !entry.ready() {
                        return Err(refuse("This helper changed. Check again."));
                    }
                    for (kind, old, new) in [
                        (ValueKind::Half, entry.server_half_sealed.as_deref(), &halves.server_half_sealed),
                        (ValueKind::Approval, entry.approval_key_sealed.as_deref(), &halves.approval_key_sealed),
                    ] {
                        let open = |s: &str| {
                            seal.open(kind, &entry.uuid, &user.uuid, s)
                                .ok_or_else(|| refuse("This helper changed. Check again."))
                        };
                        if ct_eq(&*open(old.unwrap_or_default())?, &*open(new)?) {
                            return Err(refuse("Make new halves for the helper who helped."));
                        }
                    }
                    halves.install(&mut entry, conn)?;
                }
                _ => return Err(refuse("This request has ended. Start again.")),
            }
            AccountRecovery::password_was_changed(&user.uuid, conn)?;
            diesel::insert_into(keykeeper_sign_in_history::table).values(&sign_in).execute(conn)?;
            diesel::insert_into(keykeeper_not_me_tokens::table).values(&not_me).execute(conn)?;
            open_not_me_answer(&request, conn)?;
            let canceled = cancel_open(&user.uuid, CANCELED_BY_PASSWORD_CHANGE, |_| true, now, conn)?;
            Ok(Finished::Done {
                canceled,
            })
        })
        .await
    }

    /// Whether a request of its own path may finish at `now`, without
    /// changing anything: what the "finished" notices go out on, while the
    /// person's sessions still exist. The finish checks all of it again.
    pub async fn may_finish(id: &str, now: NaiveDateTime, conn: &DbConn) -> ApiResult<Finished> {
        let checked = Self::locked(id, conn, move |row, conn| {
            if Strict::read(&row.user_uuid, conn)?.on {
                return Ok(Finished::Strict);
            }
            let ready = match (row.kind(), row.state()) {
                (Some(RequestKind::SecondStep), Some(RequestState::Waiting)) => {
                    row.ends_at.is_some_and(|end| end <= now)
                }
                (Some(RequestKind::Code | RequestKind::Helper), Some(RequestState::Released)) => true,
                _ => false,
            };
            if !ready || row.finish_expired(now, conn)? {
                return Ok(Finished::Refused(row));
            }
            Ok(Finished::Done {
                canceled: Vec::new(),
            })
        });
        Ok(checked.await?.unwrap_or(Finished::Gone))
    }

    /// Finishes a lost second step (D47.4) once its wait has ended: released
    /// and done in one transaction with two-step login turned off and a new
    /// security stamp, which ends every session, and every other way in
    /// (`end_other_ways_in`).
    pub async fn finish_second_step(user: &UserId, id: &str, now: NaiveDateTime, conn: &DbConn) -> ApiResult<Finished> {
        let (id, owner) = (id.to_owned(), user.clone());
        Self::account_locked(user, conn, move |conn| {
            let now = under_the_lock(now);
            let Some(row) = Self::read(&id, conn)?
                .filter(|row| row.user_uuid == owner && row.kind() == Some(RequestKind::SecondStep))
            else {
                return Ok(Finished::Gone);
            };
            if row.unclaimed_too_long(now) {
                return Ok(Finished::Refused(row));
            }
            // Two-step login's rule, as it is now, before anything changes.
            refuse_for_the_rule(&row, conn)?;
            for change in [StateChange::Release, StateChange::Finish] {
                let Some(row) = Self::read(&id, conn)? else {
                    return Ok(Finished::Gone);
                };
                match row.change_locked(change, now, conn)? {
                    StateChanged::Changed(_) => {}
                    StateChanged::Strict(_) => return Ok(Finished::Strict),
                    StateChanged::Refused(row) | StateChanged::ByPolicy(row) => return Ok(Finished::Refused(row)),
                    StateChanged::Gone => return Ok(Finished::Gone),
                }
            }
            turn_two_step_off(&owner, conn)?;
            crate::api::core::end_sessions(&owner, conn)?;
            end_other_ways_in(&owner, conn)?;
            diesel::update(users::table.filter(users::uuid.eq(&owner)))
                .set((users::security_stamp.eq(get_uuid()), users::updated_at.eq(now)))
                .execute(conn)?;
            open_not_me_answer(&id, conn)?;
            Ok(Finished::Done {
                canceled: Vec::new(),
            })
        })
        .await
    }

    /// Turns Strict, or its passkey tick, off once its request's 7 days have
    /// passed, in one transaction with the request released and done.
    pub async fn finish_strict_off(user: &UserId, id: &str, now: NaiveDateTime, conn: &DbConn) -> ApiResult<Finished> {
        let (id, owner) = (id.to_owned(), user.clone());
        Self::account_locked(user, conn, move |conn| {
            let mut strict = Strict::read(&owner, conn)?;
            for change in [StateChange::Release, StateChange::Finish] {
                let Some(row) = Self::read(&id, conn)?.filter(|row| row.user_uuid == owner) else {
                    return Ok(Finished::Gone);
                };
                match row.kind() {
                    Some(RequestKind::StrictOff) => strict = Strict::default(),
                    Some(RequestKind::PasskeyOnlyOff) => strict.passkey_only = false,
                    _ => return Ok(Finished::Refused(row)),
                }
                match row.change_locked(change, now, conn)? {
                    StateChanged::Changed(_) => {}
                    StateChanged::Strict(row) | StateChanged::Refused(row) | StateChanged::ByPolicy(row) => {
                        return Ok(Finished::Refused(row));
                    }
                    StateChanged::Gone => return Ok(Finished::Gone),
                }
            }
            AccountRecovery::write_strict(&owner, strict, conn)?;
            Ok(Finished::Done {
                canceled: Vec::new(),
            })
        })
        .await
    }

    /// Takes a delete by the emailed link whose wait has ended, under its
    /// row's lock, so a Cancel comes either before it, and the account stays,
    /// or after it, and finds it done. The caller deletes the account, which
    /// deletes the request with it; one still there had its deletion fail, and
    /// is taken again (`unfinished_deletes`). One whose reminder the mail
    /// service hasn't taken a full day before (the server was down, a backup
    /// brought the request back, or sending failed) isn't taken: it ends a
    /// day after its reminder goes instead.
    pub async fn take_delete(id: &str, now: NaiveDateTime, conn: &DbConn) -> ApiResult<bool> {
        let taken = Self::locked(id, conn, move |mut row, conn| {
            if row.kind() != Some(RequestKind::Delete) {
                return Ok(false);
            }
            if row.state() == Some(RequestState::Waiting) {
                let after = row.reminder_sent_at.map(|sent| sent + TimeDelta::hours(REMINDER_HOURS));
                if after.is_none_or(|after| after > now) {
                    row.ends_at = row.ends_at.max(Some(after.unwrap_or(now + TimeDelta::hours(REMINDER_HOURS))));
                    row.write(conn)?;
                    return Ok(false);
                }
            }
            let StateChanged::Changed(row) = row.change_locked(StateChange::Release, now, conn)? else {
                return Ok(false);
            };
            Ok(matches!(row.change_locked(StateChange::Finish, now, conn)?, StateChanged::Changed(_)))
        });
        Ok(taken.await?.unwrap_or(false))
    }

    /// Ends a delete whose account can't be deleted, its only owner's of an
    /// organization, one taken already included. True if it hadn't ended.
    pub async fn end_delete(id: &str, why: &'static str, now: NaiveDateTime, conn: &DbConn) -> ApiResult<bool> {
        let ended = Self::locked(id, conn, move |mut row, conn| {
            if row.kind() != Some(RequestKind::Delete)
                || !matches!(row.state(), Some(RequestState::Waiting | RequestState::Done))
            {
                return Ok(false);
            }
            row.expire_locked(Some(why), now, conn)?;
            Ok(true)
        });
        Ok(ended.await?.unwrap_or(false))
    }
}

/// Canceling.
impl RecoveryRequest {
    /// Canceled from a session of the account on `device`, with the token
    /// hash of the cancel email's link that signs that device out, in place
    /// of the link that canceled it. Not for a delete by the emailed link,
    /// which the mailbox alone starts: with a link of its own there, the
    /// mailbox alone could sign the person's devices out.
    pub async fn cancel_from(
        user: &UserId,
        id: &str,
        device: &DeviceId,
        sign_out_token_hash: String,
        now: NaiveDateTime,
        conn: &DbConn,
    ) -> ApiResult<StateChanged> {
        let (user, by) = (user.clone(), canceled_by_device(device));
        let canceled = Self::locked(id, conn, move |row, conn| {
            if row.user_uuid != user {
                return Ok(StateChanged::Gone);
            }
            let cancel = StateChange::Cancel {
                by,
            };
            match row.change_locked(cancel, now, conn)? {
                StateChanged::Changed(mut row) if row.kind() != Some(RequestKind::Delete) => {
                    row.cancel_token_hash = Some(sign_out_token_hash);
                    row.write(conn)?;
                    Ok(StateChanged::Changed(row))
                }
                other => Ok(other),
            }
        });
        Ok(canceled.await?.unwrap_or(StateChanged::Gone))
    }

    /// The request an email's link cancels, if it hasn't ended: its first
    /// email's link, its reminder's, or the one in the notice that it was
    /// released.
    pub async fn find_by_cancel_link(token_hash: &str, conn: &DbConn) -> ApiResult<Option<Self>> {
        let hash = token_hash.to_owned();
        conn.run(move |conn| {
            keykeeper_recovery_requests::table
                .filter(keykeeper_recovery_requests::state.eq_any(OPEN_STATES))
                .filter(
                    keykeeper_recovery_requests::cancel_token_hash
                        .eq(&hash)
                        .or(keykeeper_recovery_requests::reminder_token_hash.eq(&hash))
                        .or(keykeeper_recovery_requests::released_token_hash.eq(&hash)),
                )
                .first::<Self>(conn)
                .optional()
        })
        .await
        .map_res("Error reading a recovery request")
    }

    /// The request whose cancel email's "sign that device out" link this is,
    /// while the link works: one canceled from a device.
    pub async fn find_by_sign_out_link(token_hash: &str, now: NaiveDateTime, conn: &DbConn) -> ApiResult<Option<Self>> {
        let hash = token_hash.to_owned();
        conn.run(move |conn| {
            keykeeper_recovery_requests::table
                .filter(keykeeper_recovery_requests::state.eq(RequestState::Canceled.as_str()))
                .filter(keykeeper_recovery_requests::cancel_token_hash.eq(hash))
                .filter(keykeeper_recovery_requests::canceled_at.gt(now - TimeDelta::days(SIGN_OUT_LINK_DAYS)))
                .first::<Self>(conn)
                .optional()
        })
        .await
        .map_res("Error reading a recovery request")
    }

    /// Signs `device` out of the account, in one transaction (`end_device`),
    /// with every device that got in on its approval, and cancels every
    /// request they started (M1). With the request whose cancel email's link
    /// asked for it, the link has to work still, the account must not be set
    /// to Strict, the device must not have proved itself since that request
    /// started (M2), and the link is used up: all read under the same locks
    /// that sign it out.
    pub async fn sign_device_out(
        user: &UserId,
        device: &DeviceId,
        link_of: Option<&str>,
        now: NaiveDateTime,
        conn: &DbConn,
    ) -> ApiResult<DeviceOut> {
        let (owner, device, link_of) = (user.clone(), device.clone(), link_of.map(str::to_owned));
        Self::account_locked(user, conn, move |conn| {
            if let Some(id) = link_of {
                let works = |r: &Self| {
                    r.user_uuid == owner
                        && r.state() == Some(RequestState::Canceled)
                        && r.canceling_device().as_ref() == Some(&device)
                        && r.cancel_token_hash.is_some()
                };
                let Some(mut request) = Self::read(&id, conn)?.filter(works) else {
                    return Ok(DeviceOut::LinkUsed);
                };
                if Strict::read(&owner, conn)?.on {
                    return Ok(DeviceOut::Strict);
                }
                if SignInRecord::proved_since(&owner, &device, request.created_at, conn)? {
                    return Ok(DeviceOut::ProvedItself);
                }
                request.cancel_token_hash = None;
                request.write(conn)?;
            }
            let devices = end_device(&owner, &device, conn)?;
            let started = |r: &Self| r.device_uuid.as_ref().is_some_and(|d| devices.contains(d));
            let canceled = cancel_open(&owner, CANCELED_BY_SIGN_OUT, started, now, conn)?;
            Ok(DeviceOut::SignedOut(Ended {
                canceled,
                devices,
            }))
        })
        .await
    }
}

/// What the scheduled job looks for.
impl RecoveryRequest {
    /// The server checks its clock at `now`, from the scheduled job and before
    /// anything that ends a wait, and keeps when. If it's hours late, by when
    /// `next_run` says the job was due after the last check (the server was
    /// down, or a backup from then was restored), nobody could see or cancel a
    /// request meanwhile, so every wait that was going then ends as much later
    /// as it stood still. Every waiting delete, one that was due then too,
    /// also gets a reminder of its own again and a day after it, since a
    /// restored one may be one the person canceled. All in one transaction,
    /// so an outage counts once. Gives back how many requests it moved.
    pub async fn catch_up(
        now: NaiveDateTime,
        next_run: impl Fn(NaiveDateTime) -> Option<NaiveDateTime> + Send + 'static,
        conn: &DbConn,
    ) -> ApiResult<usize> {
        conn.run(move |conn| {
            write_locked(conn, lock_last_run, |conn| {
                let last = keykeeper_recovery_job::table
                    .select(keykeeper_recovery_job::ran_at)
                    .first::<NaiveDateTime>(conn)
                    .optional()?;
                let ran = (keykeeper_recovery_job::id.eq(1), keykeeper_recovery_job::ran_at.eq(now));
                crate::on_its_database!(
                    conn,
                    diesel::insert_into(keykeeper_recovery_job::table)
                        .values(ran)
                        .on_conflict(keykeeper_recovery_job::id)
                        .do_update()
                        .set(keykeeper_recovery_job::ran_at.eq(now))
                        .execute(conn)
                )?;
                let due = last.and_then(next_run).filter(|due| *due + TimeDelta::hours(OUTAGE_HOURS) <= now);
                let Some(stopped) = due else {
                    return Ok(0);
                };
                let going = waits_going_at(stopped, conn)?;
                for mut row in going.clone() {
                    if row.kind() == Some(RequestKind::Helper) {
                        HelperRequest::pause(&row, stopped, now, conn)?;
                        if row.state() == Some(RequestState::Released) {
                            continue;
                        }
                    }
                    let delete = row.kind() == Some(RequestKind::Delete);
                    if row.ends_at.is_some_and(|end| end > stopped) {
                        let from = row.started_at.map_or(stopped, |started| started.max(stopped));
                        row.ends_at = row.ends_at.map(|end| end + (now - from).max(TimeDelta::zero()));
                    } else if !delete {
                        continue;
                    }
                    if delete {
                        if let Some(earlier) = row.reminder_token_hash.take() {
                            row.keep_spare_link(earlier);
                        }
                        (row.reminder_reserved_at, row.reminder_sent_at) = (None, None);
                        row.ends_at = row.ends_at.max(Some(now + TimeDelta::hours(REMINDER_HOURS)));
                    }
                    row.write(conn)?;
                }
                Ok(going.len())
            })
        })
        .await
        .map_res("Error keeping when the job for recovery requests ran")
    }

    /// An organization's policy turns Strict off, and its person had started
    /// that themselves: the request goes on as the policy's, with the end it
    /// has, so they can't cancel it. None if it ended meanwhile.
    pub async fn take_for_policy(id: &str, conn: &DbConn) -> ApiResult<Option<Self>> {
        let taken = Self::locked(id, conn, |mut row, conn| {
            if row.kind() != Some(RequestKind::StrictOff) || row.state() != Some(RequestState::Waiting) {
                return Ok(None);
            }
            row.started_by_policy = true;
            row.write(conn)?;
            Ok(Some(row))
        });
        Ok(taken.await?.flatten())
    }

    /// Waiting requests whose wait has ended at `now` and that finish by
    /// themselves: a delete by the emailed link, and turning Strict or its
    /// passkey tick off.
    pub async fn ended_by_themselves(now: NaiveDateTime, conn: &DbConn) -> ApiResult<Vec<Self>> {
        let kinds = [RequestKind::Delete, RequestKind::StrictOff, RequestKind::PasskeyOnlyOff].map(RequestKind::as_str);
        conn.run(move |conn| {
            keykeeper_recovery_requests::table
                .filter(keykeeper_recovery_requests::state.eq(RequestState::Waiting.as_str()))
                .filter(keykeeper_recovery_requests::ends_at.le(now))
                .filter(keykeeper_recovery_requests::kind.eq_any(kinds))
                .load::<Self>(conn)
        })
        .await
        .map_res("Error reading recovery requests")
    }

    /// Waiting requests that end within 24 hours of `now`, waited 2 days or
    /// more, and whose reminder the mail service hasn't taken: none was sent,
    /// or the last try was an hour ago and nothing says it went.
    pub async fn to_remind(now: NaiveDateTime, conn: &DbConn) -> ApiResult<Vec<Self>> {
        let soon = conn
            .run(move |conn| {
                keykeeper_recovery_requests::table
                    .filter(keykeeper_recovery_requests::state.eq(RequestState::Waiting.as_str()))
                    .filter(keykeeper_recovery_requests::ends_at.gt(now))
                    .filter(keykeeper_recovery_requests::ends_at.le(now + TimeDelta::hours(REMINDER_HOURS)))
                    .filter(keykeeper_recovery_requests::reminder_sent_at.is_null())
                    .filter(
                        keykeeper_recovery_requests::reminder_reserved_at
                            .is_null()
                            .or(keykeeper_recovery_requests::reminder_reserved_at
                                .le(now - TimeDelta::minutes(REMINDER_RETRY_MINUTES))),
                    )
                    .load::<Self>(conn)
            })
            .await
            .map_res("Error reading recovery requests")?;
        let two_days = TimeDelta::hours(48);
        Ok(soon.into_iter().filter(|r| r.started_at.zip(r.ends_at).is_some_and(|(s, e)| e - s >= two_days)).collect())
    }

    /// Keeps that its reminder is about to go at `now`, with its link's hash,
    /// under its row's lock, so two servers don't both send it. None if the
    /// mail service took one already, one is on its way, or the request ended.
    /// A link from a try that may have gone out keeps working.
    pub async fn reserve_reminder(
        id: &str,
        token_hash: String,
        now: NaiveDateTime,
        conn: &DbConn,
    ) -> ApiResult<Option<Self>> {
        let reserved = Self::locked(id, conn, move |mut row, conn| {
            let recent =
                row.reminder_reserved_at.is_some_and(|at| at > now - TimeDelta::minutes(REMINDER_RETRY_MINUTES));
            if row.state() != Some(RequestState::Waiting) || row.reminder_sent_at.is_some() || recent {
                return Ok(None);
            }
            if let Some(earlier) = row.reminder_token_hash.take() {
                row.keep_spare_link(earlier);
            }
            row.reminder_token_hash = Some(token_hash);
            row.reminder_reserved_at = Some(now);
            row.write(conn)?;
            Ok(Some(row))
        });
        Ok(reserved.await?.flatten())
    }

    /// The link of a reminder that may have gone out, in the place of the
    /// released notice's, which a waiting request doesn't have yet: it cancels
    /// the request too. Only one is kept.
    fn keep_spare_link(&mut self, hash: String) {
        if self.released_at.is_none() {
            self.released_token_hash = Some(hash);
        }
    }

    /// The mail service took the reminder with the link whose hash is
    /// `token_hash` at `at`. A delete ends no sooner than a day after.
    pub async fn reminder_accepted(id: &str, token_hash: String, at: NaiveDateTime, conn: &DbConn) -> EmptyResult {
        Self::locked(id, conn, move |mut row, conn| {
            if row.state() != Some(RequestState::Waiting)
                || row.reminder_sent_at.is_some()
                || row.reminder_token_hash.as_ref() != Some(&token_hash)
            {
                return Ok(());
            }
            row.reminder_sent_at = Some(at);
            if row.kind() == Some(RequestKind::Delete) {
                row.ends_at = row.ends_at.max(Some(at + TimeDelta::hours(REMINDER_HOURS)));
            }
            row.write(conn)
        })
        .await
        .map(drop)
    }

    /// The reminder with the link whose hash is `token_hash` couldn't be
    /// sent: it's tried again an hour later. A delete stays at least a day
    /// after the try that goes out.
    pub async fn reminder_not_sent(id: &str, token_hash: String, now: NaiveDateTime, conn: &DbConn) -> EmptyResult {
        Self::locked(id, conn, move |mut row, conn| {
            if row.state() != Some(RequestState::Waiting) || row.reminder_token_hash.as_ref() != Some(&token_hash) {
                return Ok(());
            }
            row.reminder_token_hash = None;
            if row.kind() == Some(RequestKind::Delete) {
                let retry = now + TimeDelta::minutes(REMINDER_RETRY_MINUTES);
                row.ends_at = row.ends_at.max(Some(retry + TimeDelta::hours(REMINDER_HOURS)));
            }
            row.write(conn)
        })
        .await
        .map(drop)
    }

    /// Everyone's requests that haven't ended and `which` picks.
    pub async fn open_where(which: impl Fn(&Self) -> bool, conn: &DbConn) -> ApiResult<Vec<Self>> {
        let open = conn
            .run(move |conn| {
                keykeeper_recovery_requests::table
                    .filter(keykeeper_recovery_requests::state.eq_any(OPEN_STATES))
                    .load::<Self>(conn)
            })
            .await
            .map_res("Error reading recovery requests")?;
        Ok(open.into_iter().filter(which).collect())
    }

    /// Deletes taken more than 10 minutes before `now` whose account is still
    /// there.
    pub async fn unfinished_deletes(now: NaiveDateTime, conn: &DbConn) -> ApiResult<Vec<Self>> {
        conn.run(move |conn| {
            keykeeper_recovery_requests::table
                .filter(keykeeper_recovery_requests::state.eq(RequestState::Done.as_str()))
                .filter(keykeeper_recovery_requests::kind.eq(RequestKind::Delete.as_str()))
                .filter(keykeeper_recovery_requests::finished_at.le(now - TimeDelta::minutes(10)))
                .load::<Self>(conn)
        })
        .await
        .map_res("Error reading recovery requests")
    }

    /// Ends the requests nobody went on with in time, each under its row's
    /// lock, and deletes what ended more than 90 days before `now`.
    pub async fn end_stale(now: NaiveDateTime, conn: &DbConn) -> EmptyResult {
        let way_in = |r: &Self| matches!(r.kind(), Some(RequestKind::Code | RequestKind::SecondStep));
        let stale = move |r: &Self| r.unstarted_too_long(now) || (way_in(r) && r.unclaimed_too_long(now));
        for request in Self::open_where(stale, conn).await? {
            Self::locked(&request.uuid, conn, move |mut row, conn| {
                if stale(&row) {
                    row.expire_locked(None, now, conn)?;
                }
                Ok(())
            })
            .await?;
        }
        conn.run(move |conn| {
            let ended = [RequestState::Done, RequestState::Canceled, RequestState::Expired].map(RequestState::as_str);
            diesel::delete(
                keykeeper_recovery_requests::table
                    .filter(keykeeper_recovery_requests::state.eq_any(ended))
                    // A delete that was taken is deleted with its account.
                    .filter(
                        keykeeper_recovery_requests::kind
                            .ne(RequestKind::Delete.as_str())
                            .or(keykeeper_recovery_requests::state.ne(RequestState::Done.as_str())),
                    )
                    .filter(
                        keykeeper_recovery_requests::finished_at
                            .lt(now - TimeDelta::days(ENDED_DAYS))
                            .or(keykeeper_recovery_requests::canceled_at.lt(now - TimeDelta::days(ENDED_DAYS))),
                    ),
            )
            .execute(conn)
        })
        .await
        .map_res("Error cleaning up recovery requests")
    }
}

/// What turning Strict on did.
pub struct StrictTurnedOn {
    /// It was off before.
    pub newly: bool,
    /// The passkey tick was off before, and is on now.
    pub ticked: bool,
    /// The requests it canceled.
    pub canceled: Vec<RecoveryRequest>,
    /// The helper entries it removed, and other people's requests they had approved.
    pub helpers: Removed,
}

impl StrictTurnedOn {
    /// What it canceled after its device was given the vault's key.
    pub fn after_release(&self) -> Vec<RecoveryRequest> {
        self.canceled.iter().filter(|request| request.released_at.is_some()).cloned().collect()
    }
}

/// Why a change to what an account keeps wasn't made.
#[derive(Debug, PartialEq, Eq)]
pub enum NotMade {
    Strict,
    /// The challenge wasn't given to this device, ran out, or was used.
    Challenge,
}

/// What a key change carries for getting back in, checked (DESIGN.md, "At a
/// key change").
#[derive(Default)]
pub struct KeyChangeRecovery {
    /// The new recovery code, under the new user key.
    pub code: Option<RecoveryCode>,
    /// The new signing public key, with the device and the challenge its
    /// `register` signature was over.
    pub signing_key: Option<(String, DeviceId, String)>,
    /// The helper list re-sealed under the new user key at its stored counter.
    pub helper_list: Option<List>,
}

/// What the account itself keeps.
impl AccountRecovery {
    /// Turns Strict on (D54), and with `passkey_only` its tick for only a
    /// passkey or security key: at once, and in one transaction with what it
    /// deletes (the recovery code, and with the tick the two-step recovery
    /// code and every remembered device) and every request it cancels, by
    /// `by`, a request to turn it off again among them.
    pub async fn turn_strict_on(
        user: &UserId,
        passkey_only: bool,
        by: &str,
        now: NaiveDateTime,
        conn: &DbConn,
    ) -> ApiResult<StrictTurnedOn> {
        Self::turn_strict_on_as(user, None, passkey_only, by, now, conn).await
    }

    /// `turn_strict_on`, from a session (`signed_in`), which has to still be
    /// the account's; or with none, an organization's policy or a sign-up.
    /// From a session, the tick takes a passkey or security key that's still
    /// registered, checked under the account's lock, which a removal of the
    /// last one holds too (`remove_webauthn_keys`): of the two at once, one
    /// wins whole, and the tick is never on with no key.
    pub async fn turn_strict_on_as(
        user: &UserId,
        signed_in: Option<&SignedIn>,
        passkey_only: bool,
        by: &str,
        now: NaiveDateTime,
        conn: &DbConn,
    ) -> ApiResult<StrictTurnedOn> {
        let (owner, by) = (user.clone(), by.to_owned());
        let key_needed = signed_in.is_some() && passkey_only;
        let turned = RecoveryRequest::account_locked_as(user, signed_in, true, conn, move |conn| {
            if key_needed && !Strict::read(&owner, conn)?.passkey_only && !has_webauthn_key(&owner, conn)? {
                return Err(refuse(ADD_A_KEY_FIRST));
            }
            Self::turn_strict_on_locked(&owner, passkey_only, &by, now, conn)
        })
        .await?;
        if !turned.helpers.is_empty() {
            crate::api::core::keykeeper_recovery_helpers::notify_strict_turned_on(user, &turned.helpers, conn).await;
        }
        Ok(turned)
    }

    /// Removes passkeys or security keys: the account's WebAuthn method as
    /// the request read it (`read`) becomes `kept` (None when none is left,
    /// which removes the method), under the account's lock, as Strict's tick
    /// takes it (`turn_strict_on_as`). The last one stays while the tick is
    /// on, read under that lock, so a tick saved at the same moment is
    /// waited for and seen, and a tick that comes after sees no key. Nothing
    /// is saved if the keys aren't as read.
    pub async fn remove_webauthn_keys(
        user: &UserId,
        read: String,
        kept: Option<String>,
        conn: &DbConn,
    ) -> ApiResult<KeysRemoved> {
        let owner = user.clone();
        RecoveryRequest::account_locked(user, conn, move |conn| {
            let webauthn = crate::db::models::TwoFactorType::Webauthn as i32;
            let row = || twofactor::table.filter(twofactor::user_uuid.eq(&owner)).filter(twofactor::atype.eq(webauthn));
            let stored: Option<String> = row().select(twofactor::data).first(conn).optional()?;
            if stored.as_deref() != Some(read.as_str()) {
                return Ok(KeysRemoved::Changed);
            }
            match kept {
                None if Strict::read(&owner, conn)?.passkey_only => Ok(KeysRemoved::LastKeyStays),
                None if last_counted_in(&owner, |m| m.atype == webauthn, conn)? => Ok(KeysRemoved::LastMethodStays),
                None => {
                    diesel::delete(row()).execute(conn)?;
                    Ok(KeysRemoved::Done)
                }
                Some(kept) => {
                    diesel::update(row()).set(twofactor::data.eq(kept)).execute(conn)?;
                    Ok(KeysRemoved::Done)
                }
            }
        })
        .await
    }

    /// Removes the account's method of `atype` (an authenticator app, or Duo),
    /// as the request read it (`read`, its data; None to take it as it is),
    /// under the account's lock, unless a two-step rule covers the person and
    /// it's their last method that counts (`last_counted_in`). With `new`,
    /// the method is replaced by it instead (Duo with someone's own Duo
    /// application, which doesn't count), under the same rule.
    pub async fn remove_counted_method(
        user: &UserId,
        atype: crate::db::models::TwoFactorType,
        read: Option<String>,
        new: Option<super::TwoFactor>,
        conn: &DbConn,
    ) -> ApiResult<KeysRemoved> {
        let owner = user.clone();
        let atype = atype as i32;
        RecoveryRequest::account_locked(user, conn, move |conn| {
            let row = || twofactor::table.filter(twofactor::user_uuid.eq(&owner)).filter(twofactor::atype.eq(atype));
            let stored: Option<super::TwoFactor> = row().first(conn).optional()?;
            if read.is_some() && stored.as_ref().map(|s| &s.data) != read.as_ref() {
                return Ok(KeysRemoved::Changed);
            }
            // Only a method that counts going, with nothing that counts in its
            // place, can be someone's last.
            let goes = stored.as_ref().is_some_and(crate::api::core::keykeeper_two_step::counts)
                && !new.as_ref().is_some_and(crate::api::core::keykeeper_two_step::counts);
            if goes && last_counted_in(&owner, |m| m.atype == atype, conn)? {
                return Ok(KeysRemoved::LastMethodStays);
            }
            diesel::delete(row()).execute(conn)?;
            if let Some(new) = &new {
                diesel::insert_into(twofactor::table).values(new).execute(conn)?;
            }
            Ok(KeysRemoved::Done)
        })
        .await
    }

    /// The two-step recovery code taken at sign-in (`canonical`, its typed
    /// form made canonical): checked again under the account's lock against
    /// the code stored then, and refused while Strict's tick for only a
    /// passkey or security key is on (ticking it deletes the code). Taken, it
    /// turns two-step login off in the same transaction: every method, the
    /// code, and the remembered devices. So a tick saved at the same moment and
    /// this never both go through, and the tick is never on with no key.
    pub async fn take_two_step_recovery_code(user: &UserId, canonical: String, conn: &DbConn) -> ApiResult<bool> {
        let owner = user.clone();
        RecoveryRequest::account_locked(user, conn, move |conn| {
            let kept: Option<String> =
                users::table.filter(users::uuid.eq(&owner)).select(users::totp_recover).first(conn)?;
            let right = kept.is_some_and(|kept| ct_eq(User::two_step_recovery_hash(&canonical), kept));
            if !right || Strict::read(&owner, conn)?.passkey_only {
                return Ok(false);
            }
            turn_two_step_off(&owner, conn)?;
            diesel::update(devices::table.filter(devices::user_uuid.eq(&owner)))
                .set(devices::twofactor_remember.eq(None::<String>))
                .execute(conn)?;
            Ok(true)
        })
        .await
    }

    /// `turn_strict_on`'s writes, in the caller's transaction, which holds the
    /// locks of the account's open requests and of the account.
    pub fn turn_strict_on_locked(
        owner: &UserId,
        passkey_only: bool,
        by: &str,
        now: NaiveDateTime,
        conn: &mut DbConnInner,
    ) -> QueryResult<StrictTurnedOn> {
        let before = Strict::read(owner, conn)?;
        let after = Strict {
            on: true,
            passkey_only: before.passkey_only || passkey_only,
        };
        Self::write_strict(owner, after, conn)?;
        RecoveryCode::remove(owner, conn)?;
        let helpers = super::keykeeper_recovery_helpers::clear_all_for_user_in(owner, false, false, conn)?;
        let ticked = after.passkey_only && !before.passkey_only;
        if ticked {
            diesel::update(users::table.filter(users::uuid.eq(owner)))
                .set(users::totp_recover.eq(None::<String>))
                .execute(conn)?;
            diesel::update(devices::table.filter(devices::user_uuid.eq(owner)))
                .set(devices::twofactor_remember.eq(None::<String>))
                .execute(conn)?;
        }
        let canceled = cancel_open(owner, by, |_| true, now, conn)?;
        // A link from before would sign out a session Strict now keeps.
        end_not_me_links(owner, conn)?;
        Ok(StrictTurnedOn {
            newly: !before.on,
            ticked,
            canceled,
            helpers,
        })
    }

    /// Keeps the user key's signing public key, from a session that hasn't
    /// ended, with the challenge its signature was over taken in the same
    /// transaction. Whether it replaced another key.
    pub async fn register_signing_key(
        signed_in: &SignedIn,
        device: &DeviceId,
        key: String,
        challenge: String,
        now: NaiveDateTime,
        conn: &DbConn,
    ) -> ApiResult<Result<bool, NotMade>> {
        let (signed_in, device) = (signed_in.clone(), device.clone());
        let saved = conn
            .run(move |conn| {
                write_locked(
                    conn,
                    |conn| check_signed_in(&signed_in, conn),
                    |conn| {
                        let user = &signed_in.user;
                        if !RecoveryChallenge::take_in(
                            user,
                            &device,
                            ChallengePurpose::Register,
                            &challenge,
                            now,
                            conn,
                        )? {
                            return Ok(Err(NotMade::Challenge));
                        }
                        let before = Self::read(user, conn)?.and_then(|row| row.signing_key);
                        Self::write_signing_key(user, &key, conn)?;
                        Ok(Ok(before.is_some_and(|before| before != key)))
                    },
                )
            })
            .await;
        answer(saved, "Error saving the key that confirms recoveries")
    }
}

/// What making a new recovery code, or turning it off, did.
#[derive(Debug)]
pub struct CodeChanged {
    /// It was saved, or there was one to turn off.
    pub changed: bool,
    /// The requests with the code it had, which it canceled.
    pub canceled: Vec<RecoveryRequest>,
}

impl RecoveryCode {
    /// Saves a code made in Settings, or turned off with None, from a session
    /// that hasn't ended: the wrap holds the user key that session has, so
    /// one from before a key change is never kept. None is kept for an
    /// account set to Strict. Every request made with the code it had is
    /// canceled by `by` in the same transaction, one that was released
    /// included: a sheet someone else has stops working wherever it got to.
    pub async fn change(
        signed_in: &SignedIn,
        code: Option<Self>,
        by: &str,
        now: NaiveDateTime,
        conn: &DbConn,
    ) -> ApiResult<Result<CodeChanged, NotMade>> {
        let (signed_in, by) = (signed_in.clone(), by.to_owned());
        let saved = conn
            .run(move |conn| {
                write_locked(
                    conn,
                    |conn| {
                        // The requests first, as every transaction that takes
                        // both locks them.
                        lock_open_requests(&signed_in.user, conn)?;
                        check_signed_in(&signed_in, conn)
                    },
                    |conn| {
                        let user = &signed_in.user;
                        let changed = if let Some(code) = code {
                            if Strict::read(user, conn)?.on {
                                return Ok(Err(NotMade::Strict));
                            }
                            code.write(conn)?;
                            true
                        } else {
                            Self::remove(user, conn)?
                        };
                        let with_it = |r: &RecoveryRequest| r.kind() == Some(RequestKind::Code);
                        let canceled = cancel_open(user, &by, with_it, now, conn)?;
                        Ok(Ok(CodeChanged {
                            changed,
                            canceled,
                        }))
                    },
                )
            })
            .await;
        answer(saved, "Error saving the recovery code")
    }

    /// Whether a proof's hash is this code's: a new code that isn't new.
    pub fn same_proof_hash(&self, other: &Self) -> bool {
        ct_eq(&self.proof_hash, &other.proof_hash)
    }
}

impl Waits {
    /// Sets the account's waits at `now`, each that's given, from a session
    /// that's still the account's, under the account's lock, so two changes
    /// at once can't undo each other. Returns the changes in the same order.
    pub async fn change(
        signed_in: &SignedIn,
        code: Option<WaitHours>,
        second_step: Option<WaitHours>,
        helper: Option<WaitHours>,
        now: NaiveDateTime,
        conn: &DbConn,
    ) -> ApiResult<(WaitChange, WaitChange, WaitChange)> {
        let signed_in = signed_in.clone();
        let user = signed_in.user.clone();
        let changed = conn
            .run(move |conn| {
                write_locked(
                    conn,
                    |conn| lock_account(&user, conn),
                    |conn| {
                        still_signed_in(&signed_in, conn)?;
                        let mut waits = Self::read(&user, conn)?;
                        let code = code.map_or(WaitChange::Unchanged, |to| waits.code.set(to, now));
                        let second_step =
                            second_step.map_or(WaitChange::Unchanged, |to| waits.second_step.set(to, now));
                        let helper = helper.map_or(WaitChange::Unchanged, |to| waits.helper.set(to, now));
                        waits.write(&user, conn)?;
                        Ok((code, second_step, helper))
                    },
                )
            })
            .await;
        answer(changed, "Error saving the account's waits")
    }
}

/// A key change's part, in the key change's own transaction under the
/// account's lock (`KeyChange::write`, keykeeper_whole_saves.rs), which
/// locked the account's requests first: every request canceled, the new code
/// saved in place of the old one, and the new signing key in place of the old
/// (DESIGN.md, "At a key change"). Without a new one, the old one goes, since
/// it's the old user key's. A code for an account that's set to Strict by now,
/// or a challenge that isn't good any more, refuses the whole key change.
pub fn at_key_change(
    user: &UserId,
    recovery: KeyChangeRecovery,
    now: NaiveDateTime,
    conn: &mut DbConnInner,
) -> QueryResult<()> {
    cancel_open(user, CANCELED_BY_KEY_CHANGE, |_| true, now, conn)?;
    let strict = Strict::read(user, conn)?.on;
    match recovery.code {
        Some(_) if strict => return Err(NotFound),
        Some(code) => code.write(conn)?,
        None => {
            RecoveryCode::remove(user, conn)?;
        }
    }
    if let Some(list) = recovery.helper_list {
        list.write_at_key_change(user, conn)?;
    } else {
        use crate::db::keykeeper_schema::keykeeper_account_recovery as account;
        diesel::update(account::table.find(user)).set(account::helper_list.eq(None::<String>)).execute(conn)?;
    }
    super::keykeeper_recovery_helpers::clear_person_halves_at_key_change(user, conn)?;
    match recovery.signing_key {
        Some((key, device, challenge)) => {
            if !RecoveryChallenge::take_in(user, &device, ChallengePurpose::Register, &challenge, now, conn)? {
                return Err(NotFound);
            }
            AccountRecovery::write_signing_key(user, &key, conn)
        }
        None => AccountRecovery::forget_signing_key(user, conn),
    }
}

use crate::api::core::keykeeper_recovery_helpers::seal::{Key, ValueKind};

pub enum Replacement {
    Code(RecoveryCode),
    Helper {
        halves: Halves,
        seal: &'static Key,
        signing_key: String,
    },
}
