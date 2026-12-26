// Keykeeper: getting back into a personal account, its first part. What the
// server keeps of each account's recovery code, its three waits, each request
// to get back in (or to delete the account by its emailed link) with the
// state changes Release and Cancel make under the request's row lock,
// recovery sessions, and the account's own row beside upstream's (the user
// key's signing public key, "must change master password", when the second
// step last worked, and whether the server sent email). The sign-in history
// and "This wasn't me" are keykeeper_recovery_sign_ins.rs.
//
// Nothing here opens a vault: the code's wrap is under a key made from words
// the server never sees, and every token is kept only as its SHA-256. See
// DESIGN.md, "Getting back into a personal account", in the meta repo, whose
// vectors are copied in src/keykeeper_recovery/vectors/. The steps that change
// several of these in one transaction are keykeeper_recovery_steps.rs.
#![allow(dead_code, reason = "Helpers, the second part, use the rest (DESIGN.md, \"Two parts\")")]

use std::cmp::Ordering;

use chrono::{NaiveDateTime, TimeDelta};
use data_encoding::BASE64;
use diesel::prelude::*;
use serde_json::Value;

use crate::{
    api::{ApiResult, EmptyResult},
    crypto::ct_eq,
    db::{
        DbConn, DbConnInner,
        keykeeper_schema::{
            keykeeper_account_recovery, keykeeper_recovery_attempts, keykeeper_recovery_challenges,
            keykeeper_recovery_codes, keykeeper_recovery_requests, keykeeper_recovery_sessions,
            keykeeper_recovery_settings,
        },
        write_locked,
    },
    error::MapResult,
    util::get_uuid,
};

use super::{Device, DeviceId, UserId, sso_hash, sso_random};

pub(crate) const STRICT_REFUSED: &str = "This account is set to Strict, so this way back is off.";

/// The waits are whole hours, from none to 90 days ("Waits").
pub const MAX_WAIT_HOURS: i32 = 90 * 24;
/// The recovery code's wait every account starts with: 3 days.
pub const DEFAULT_CODE_WAIT_HOURS: i32 = 3 * 24;
/// A lost second step's wait every account starts with: 7 days.
pub const DEFAULT_SECOND_STEP_WAIT_HOURS: i32 = 7 * 24;
/// A helper's wait every account starts with: 24 hours.
pub const DEFAULT_HELPER_WAIT_HOURS: i32 = 24;
/// The least a path waits that ends without a second step that counts on an
/// account with two-step login (M6): 7 days.
pub const FLOOR_HOURS: i32 = 7 * 24;
/// How long a delete by the emailed link waits (R6): 7 days.
pub const DELETE_WAIT_HOURS: i32 = 7 * 24;
/// How long turning Strict off, or its passkey tick, waits (D54): a fixed 7
/// days, not a setting.
pub const STRICT_OFF_WAIT_HOURS: i32 = 7 * 24;
/// How long a recovery session lasts (M3), and its challenge with it.
pub const RECOVERY_SESSION_MINUTES: i64 = 15;
/// How long any other challenge for the user key's signing key lasts.
pub const CHALLENGE_MINUTES: i64 = 5;
/// Wrong second steps the recovery grants take for one request, and for one
/// account in a day, before they refuse more (M3).
pub const MAX_SECOND_STEP_MISSES_PER_REQUEST: i32 = 5;
pub const MAX_SECOND_STEP_MISSES_PER_DAY: i32 = 10;

/// How long after it's set up the second step's check-up comes, if nothing
/// has used it since.
pub const CHECK_UP_DAYS: i64 = 7;

/// What a request canceled from a session keeps before the device's
/// identifier (`canceled_by_device`), so no device identifier is ever taken
/// for one of the causes below, the policy's included.
const CANCELED_BY_DEVICE: &str = "device:";

/// What a request canceled from `device`'s session keeps as who canceled it.
pub fn canceled_by_device(device: &DeviceId) -> String {
    format!("{CANCELED_BY_DEVICE}{device}")
}

/// Who or what canceled a request, besides a session's device
/// (`RecoveryRequest::canceled_by`, `canceled_by_device`).
pub const CANCELED_BY_EMAIL_LINK: &str = "email";
pub const CANCELED_BY_SIGN_OUT: &str = "sign-out";
pub const CANCELED_BY_KEY_CHANGE: &str = "key-change";
pub const CANCELED_BY_PASSWORD_CHANGE: &str = "password-change";
pub const CANCELED_BY_EMAIL_CHANGE: &str = "email-change";
pub const CANCELED_BY_NOT_ME: &str = "not-me";
pub const CANCELED_BY_NO_EMAIL: &str = "no-email";
/// An organization's admin or owner reset the account's two-step login
/// ("Recover account"), so a lost second step's request isn't needed, and
/// would later turn off the one set up since.
pub const CANCELED_BY_TWO_STEP_RESET: &str = "two-step-reset";
/// An organization's policy, the only thing that cancels a request it
/// started (`RecoveryRequest::started_by_policy`).
pub const CANCELED_BY_POLICY: &str = "policy";
/// Ended because the account's only owner of an organization can't be deleted
/// (`RequestState::Expired`).
pub const ENDED_ONLY_OWNER: &str = "only-owner";
/// What a member is told when they try to cancel a request their
/// organization's policy started.
pub const POLICY_CANCEL_REFUSED: &str =
    "Your organization's policy started this, so it can't be canceled. You can leave the organization before it ends.";

/// A wait as someone sets it: whole hours, from none (0) to 90 days. A number
/// that isn't whole, or is out of that range, isn't one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "i64")]
pub struct WaitHours(i32);

impl TryFrom<i64> for WaitHours {
    type Error = &'static str;

    fn try_from(hours: i64) -> Result<Self, Self::Error> {
        match i32::try_from(hours) {
            Ok(hours) if (0..=MAX_WAIT_HOURS).contains(&hours) => Ok(Self(hours)),
            _ => Err("A wait is whole hours, from none to 90 days."),
        }
    }
}

impl WaitHours {
    pub const fn hours(self) -> i32 {
        self.0
    }
}

/// One of an account's waits: the hours in effect, and a lower value on its
/// way with when it takes effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wait {
    pub hours: i32,
    pub lowered: Option<(i32, NaiveDateTime)>,
}

/// What setting a wait did, for its notices.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitChange {
    /// Nothing: it was that already.
    Unchanged,
    /// Higher, in effect at once.
    Raised {
        from: i32,
        to: i32,
    },
    /// Lower, in effect only from `takes_effect`, once the wait in effect
    /// when it was lowered has passed. Until then that one stays.
    Lowered {
        from: i32,
        to: i32,
        takes_effect: NaiveDateTime,
    },
    /// Set to the wait in effect while a lowering was on its way: the
    /// lowering is called off.
    LoweringCalledOff {
        lowered_to: i32,
        stays: i32,
    },
}

impl Wait {
    pub const fn new(hours: i32) -> Self {
        Self {
            hours,
            lowered: None,
        }
    }

    /// The wait in effect at `now`.
    pub fn in_effect(&self, now: NaiveDateTime) -> i32 {
        self.settled(now).hours
    }

    /// As it stands at `now`: a lowering whose time has come is the wait.
    fn settled(self, now: NaiveDateTime) -> Self {
        match self.lowered {
            Some((hours, from)) if from <= now => Self::new(hours),
            _ => self,
        }
    }

    /// Sets the wait to `to` at `now` ("Waits"). Raising it takes effect at
    /// once, and calls off a lowering on its way. Lowering it takes effect
    /// only once the wait in effect now has passed from now, so someone who
    /// gets into a session can't lower a wait and use it at once: the person
    /// has the old wait to see the notice and put it back.
    pub fn set(&mut self, to: WaitHours, now: NaiveDateTime) -> WaitChange {
        let settled = self.settled(now);
        let (from, to) = (settled.hours, to.hours());
        let (wait, change) = match to.cmp(&from) {
            Ordering::Greater => (
                Self::new(to),
                WaitChange::Raised {
                    from,
                    to,
                },
            ),
            Ordering::Less => match settled.lowered {
                // The same lowering is on its way already, and keeps its time.
                Some((lowered, _)) if lowered == to => (settled, WaitChange::Unchanged),
                _ => {
                    let takes_effect = now + TimeDelta::hours(i64::from(from));
                    (
                        Self {
                            hours: from,
                            lowered: Some((to, takes_effect)),
                        },
                        WaitChange::Lowered {
                            from,
                            to,
                            takes_effect,
                        },
                    )
                }
            },
            Ordering::Equal => match settled.lowered {
                Some((lowered_to, _)) => (
                    Self::new(from),
                    WaitChange::LoweringCalledOff {
                        lowered_to,
                        stays: from,
                    },
                ),
                None => (settled, WaitChange::Unchanged),
            },
        };
        *self = wait;
        change
    }
}

/// An account's three waits: the recovery code's, a lost second step's, and
/// a helper's. An account that never changed them has the defaults.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Waits {
    pub code: Wait,
    pub second_step: Wait,
    pub helper: Wait,
}

impl Default for Waits {
    fn default() -> Self {
        Self {
            code: Wait::new(DEFAULT_CODE_WAIT_HOURS),
            second_step: Wait::new(DEFAULT_SECOND_STEP_WAIT_HOURS),
            helper: Wait::new(DEFAULT_HELPER_WAIT_HOURS),
        }
    }
}

/// The waits in effect when a request's wait starts, which it keeps (L4): a
/// setting changed meanwhile doesn't move it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TakenWaits {
    pub code: i32,
    pub second_step: i32,
    pub helper: i32,
}

impl Waits {
    /// The waits in effect at `now`, for a request that starts then.
    pub fn taken(&self, now: NaiveDateTime) -> TakenWaits {
        TakenWaits {
            code: self.code.in_effect(now),
            second_step: self.second_step.in_effect(now),
            helper: self.helper.in_effect(now),
        }
    }

    /// The account's waits, or the defaults if it never changed them, in the
    /// caller's transaction.
    pub fn read(user: &UserId, conn: &mut DbConnInner) -> QueryResult<Self> {
        let row = keykeeper_recovery_settings::table
            .filter(keykeeper_recovery_settings::user_uuid.eq(user))
            .first::<SettingsRow>(conn)
            .optional()?;
        Ok(row.as_ref().map_or_else(Self::default, SettingsRow::waits))
    }

    /// The account's waits, or the defaults if it never changed them.
    pub async fn of(user: &UserId, conn: &DbConn) -> ApiResult<Self> {
        let user = user.clone();
        conn.run(move |conn| Self::read(&user, conn)).await.map_res("Error reading the account's waits")
    }

    /// Writes them as the account's waits, in the caller's transaction.
    pub fn write(&self, user: &UserId, conn: &mut DbConnInner) -> QueryResult<()> {
        let row = SettingsRow::of(user, self);
        crate::on_its_database!(
            conn,
            diesel::insert_into(keykeeper_recovery_settings::table)
                .values(&row)
                .on_conflict(keykeeper_recovery_settings::user_uuid)
                .do_update()
                .set(&row)
                .execute(conn)
        )
        .map(drop)
    }

    /// Saves them as the account's waits, in one statement.
    pub async fn save(&self, user: &UserId, conn: &DbConn) -> EmptyResult {
        let (waits, user) = (*self, user.clone());
        conn.run(move |conn| waits.write(&user, conn)).await.map_res("Error saving the account's waits")
    }
}

#[derive(Clone, Debug, Identifiable, Queryable, Insertable, AsChangeset)]
#[diesel(table_name = keykeeper_recovery_settings)]
#[diesel(treat_none_as_null = true)]
#[diesel(primary_key(user_uuid))]
struct SettingsRow {
    user_uuid: UserId,
    code_hours: i32,
    code_lowered_hours: Option<i32>,
    code_lowered_from: Option<NaiveDateTime>,
    second_step_hours: i32,
    second_step_lowered_hours: Option<i32>,
    second_step_lowered_from: Option<NaiveDateTime>,
    helper_hours: i32,
    helper_lowered_hours: Option<i32>,
    helper_lowered_from: Option<NaiveDateTime>,
}

impl SettingsRow {
    fn of(user: &UserId, waits: &Waits) -> Self {
        Self {
            user_uuid: user.clone(),
            code_hours: waits.code.hours,
            code_lowered_hours: waits.code.lowered.map(|(hours, _)| hours),
            code_lowered_from: waits.code.lowered.map(|(_, from)| from),
            second_step_hours: waits.second_step.hours,
            second_step_lowered_hours: waits.second_step.lowered.map(|(hours, _)| hours),
            second_step_lowered_from: waits.second_step.lowered.map(|(_, from)| from),
            helper_hours: waits.helper.hours,
            helper_lowered_hours: waits.helper.lowered.map(|(hours, _)| hours),
            helper_lowered_from: waits.helper.lowered.map(|(_, from)| from),
        }
    }

    fn waits(&self) -> Waits {
        let wait = |hours: i32, lowered: Option<i32>, from: Option<NaiveDateTime>| Wait {
            hours,
            lowered: lowered.zip(from),
        };
        Waits {
            code: wait(self.code_hours, self.code_lowered_hours, self.code_lowered_from),
            second_step: wait(self.second_step_hours, self.second_step_lowered_hours, self.second_step_lowered_from),
            helper: wait(self.helper_hours, self.helper_lowered_hours, self.helper_lowered_from),
        }
    }
}

/// 32 bytes in standard base64, as the server takes a recovery code's proof
/// and the proof's hash (`recovery-code-v1.json`, `forms.proofs`). Anything
/// else isn't one.
pub fn thirty_two_bytes(text: &str) -> Option<[u8; 32]> {
    BASE64.decode(text.as_bytes()).ok()?.try_into().ok()
}

/// A recovery code's wrap as the server takes it (`forms.wraps`): a type 2
/// string of a 64-byte key, so a 16-byte IV, an 80-byte ciphertext, and a
/// 32-byte MAC, each in standard base64. The server can't open it.
pub fn wrap_form(text: &str) -> bool {
    let Some(parts) = text.strip_prefix("2.") else {
        return false;
    };
    let parts: Vec<&str> = parts.split('|').collect();
    let [iv, ciphertext, mac] = parts.as_slice() else {
        return false;
    };
    let lengths = [iv, ciphertext, mac].map(|part| BASE64.decode(part.as_bytes()).map(|bytes| bytes.len()));
    matches!(lengths, [Ok(16), Ok(80), Ok(32)])
}

/// An account's recovery code: the SHA-256 of its proof, and the user key
/// wrapped under the code's wrap key, which the server can't open.
#[derive(Clone, Debug, Identifiable, Queryable, Insertable, AsChangeset)]
#[diesel(table_name = keykeeper_recovery_codes)]
#[diesel(primary_key(user_uuid))]
pub struct RecoveryCode {
    pub user_uuid: UserId,
    /// The SHA-256 of the code's proof, in standard base64.
    pub proof_hash: String,
    /// The user key under the code's wrap key, as the device sent it.
    pub wrap: String,
    pub created_at: NaiveDateTime,
}

impl RecoveryCode {
    /// A code for `user` from what its device sends: the proof's hash and the
    /// wrap. None if either isn't in its form.
    pub fn new(user: &UserId, proof_hash: &str, wrap: &str, now: NaiveDateTime) -> Option<Self> {
        let proof_hash = thirty_two_bytes(proof_hash)?;
        wrap_form(wrap).then(|| Self {
            user_uuid: user.clone(),
            proof_hash: BASE64.encode(&proof_hash),
            wrap: wrap.to_owned(),
            created_at: now,
        })
    }

    /// Whether `proof`, as a device sends it, is this code's: its SHA-256
    /// against the one kept, compared in constant time, so a copy of the
    /// database can't be replayed. A proof not in its form matches nothing.
    pub fn proof_matches(&self, proof: &str) -> bool {
        thirty_two_bytes(proof).is_some_and(|proof| {
            ct_eq(BASE64.encode(ring::digest::digest(&ring::digest::SHA256, &proof).as_ref()), &self.proof_hash)
        })
    }

    /// A code nothing matches, for an account that has none or an email with
    /// no account, so the answer takes the same work (DESIGN.md, "Using it").
    pub fn nobodys(now: NaiveDateTime) -> Self {
        Self {
            user_uuid: UserId::from(String::new()),
            proof_hash: new_challenge(),
            wrap: String::new(),
            created_at: now,
        }
    }

    /// The account's code, if it has one, in the caller's transaction.
    pub fn read(user: &UserId, conn: &mut DbConnInner) -> QueryResult<Option<Self>> {
        keykeeper_recovery_codes::table
            .filter(keykeeper_recovery_codes::user_uuid.eq(user))
            .first::<Self>(conn)
            .optional()
    }

    /// The account's code, if it has one.
    pub async fn find(user: &UserId, conn: &DbConn) -> ApiResult<Option<Self>> {
        let user = user.clone();
        conn.run(move |conn| Self::read(&user, conn)).await.map_res("Error reading the recovery code")
    }

    /// Writes it as the account's code, in place of the one it had, in the
    /// caller's transaction.
    pub fn write(&self, conn: &mut DbConnInner) -> QueryResult<()> {
        crate::on_its_database!(
            conn,
            diesel::insert_into(keykeeper_recovery_codes::table)
                .values(self)
                .on_conflict(keykeeper_recovery_codes::user_uuid)
                .do_update()
                .set(self)
                .execute(conn)
        )
        .map(drop)
    }

    /// Saves it as the account's code, in place of the one it had: the old
    /// one stops working.
    pub async fn save(&self, conn: &DbConn) -> EmptyResult {
        let row = self.clone();
        conn.run(move |conn| row.write(conn)).await.map_res("Error saving the recovery code")
    }

    /// Turns the account's code off, in the caller's transaction: its wrap
    /// and its proof's hash go. Whether there was one.
    pub fn remove(user: &UserId, conn: &mut DbConnInner) -> QueryResult<bool> {
        diesel::delete(keykeeper_recovery_codes::table.filter(keykeeper_recovery_codes::user_uuid.eq(user)))
            .execute(conn)
            .map(|removed| removed > 0)
    }
}

/// What a request is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestKind {
    /// The recovery code (D47.1).
    Code,
    /// A lost second step (D47.4).
    SecondStep,
    /// A helper (D47.6, D49; the second part).
    Helper,
    /// A new master password from a device that still unlocks (D47.5).
    PinReset,
    /// Deleting the account by its emailed link (R6).
    Delete,
    /// Turning Strict off (D54).
    StrictOff,
    /// Turning off Strict's tick for only a passkey or security key (D54).
    PasskeyOnlyOff,
}

impl RequestKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Code => "code",
            Self::SecondStep => "second-step",
            Self::Helper => "helper",
            Self::PinReset => "pin-reset",
            Self::Delete => "delete",
            Self::StrictOff => "strict-off",
            Self::PasskeyOnlyOff => "passkey-only-off",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        [
            Self::Code,
            Self::SecondStep,
            Self::Helper,
            Self::PinReset,
            Self::Delete,
            Self::StrictOff,
            Self::PasskeyOnlyOff,
        ]
        .into_iter()
        .find(|kind| kind.as_str() == text)
    }

    /// A way back, which Strict turns off (D54): every kind but turning
    /// Strict, or its passkey tick, off.
    pub const fn is_way_back(self) -> bool {
        !matches!(self, Self::StrictOff | Self::PasskeyOnlyOff)
    }

    /// A recovery: a way back that, once finished, has the account's
    /// sign-ins tell of it for 90 days (`KeykeeperRecovered`), and that a
    /// signed-in device may answer with "This wasn't me".
    pub const fn is_recovery(self) -> bool {
        matches!(self, Self::Code | Self::SecondStep | Self::Helper | Self::PinReset)
    }
}

/// Where a request is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestState {
    /// Its code by email was sent, and hasn't been entered.
    Email,
    /// Its second step is asked for.
    SecondStep,
    /// Its wait has started.
    Waiting,
    /// Its wait ended and its device came back: what it recovers was given.
    Released,
    /// Finished.
    Done,
    Canceled,
    /// Ended without finishing.
    Expired,
}

impl RequestState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::SecondStep => "second-step",
            Self::Waiting => "waiting",
            Self::Released => "released",
            Self::Done => "done",
            Self::Canceled => "canceled",
            Self::Expired => "expired",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        [Self::Email, Self::SecondStep, Self::Waiting, Self::Released, Self::Done, Self::Canceled, Self::Expired]
            .into_iter()
            .find(|state| state.as_str() == text)
    }

    /// Not ended: Cancel still stops it.
    pub const fn is_open(self) -> bool {
        matches!(self, Self::Email | Self::SecondStep | Self::Waiting | Self::Released)
    }
}

/// The states `RequestState::is_open` counts, as they're kept.
pub(super) const OPEN_STATES: [&str; 4] = [
    RequestState::Email.as_str(),
    RequestState::SecondStep.as_str(),
    RequestState::Waiting.as_str(),
    RequestState::Released.as_str(),
];

/// A request's second step (H-D, M4): which one that counts on recovery
/// paths was passed, or why there's none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestSecondStep {
    /// The account has no two-step login.
    NoTwoStep,
    /// None that counts was passed, because the account has none that counts
    /// here, or, while the request asks for its second step, none yet.
    NotCounted,
    /// None was passed because the person chose "I lost my second step too"
    /// with one that counts on the account (L-k). It waits and ends as
    /// `NotCounted` does, but rests on email (R5), which an account with no
    /// method that counts doesn't, so the reason is kept apart: a method
    /// added or removed later doesn't change what turning email off does to
    /// it (`RecoveryRequest::needs_email`).
    LostToo,
    /// It was one of those two until an organization's admin or owner reset
    /// the account's two-step login. The request goes on, on the date it had,
    /// and no longer ends with two-step login off: if the account has a second
    /// step again by its finish, the sign-in asks for it.
    Reset,
    /// An authenticator app's code (provider 0).
    Authenticator,
    /// A security key or passkey (provider 7).
    SecurityKey,
}

impl RequestSecondStep {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoTwoStep => "none",
            Self::NotCounted => "not-counted",
            Self::LostToo => "lost-too",
            Self::Reset => "reset",
            Self::Authenticator => "authenticator",
            Self::SecurityKey => "security-key",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        [Self::NoTwoStep, Self::NotCounted, Self::LostToo, Self::Reset, Self::Authenticator, Self::SecurityKey]
            .into_iter()
            .find(|step| step.as_str() == text)
    }

    /// Whether no second step that counts was passed, on an account with
    /// two-step login: the request waits at least 7 days, and ends with
    /// two-step login off.
    pub const fn none_counted(self) -> bool {
        matches!(self, Self::NotCounted | Self::LostToo)
    }
}

/// A request's own wait, in hours, from the waits it took when its wait
/// started (DESIGN.md, "Which paths wait at least 7 days and end with
/// two-step login off"): a path that ends without a second step that counts,
/// on an account with two-step login, never waits under 7 days.
///
/// - The recovery code: the code wait, or where no second step that counts
///   was passed on an account with two-step login ("I lost my second step
///   too", L-k, or none that counts here), at least 7 days, or the code wait
///   or the lost second step's wait if longer.
/// - A helper (the second part): the helper wait with a security key or
///   passkey passed, or on an account without two-step login; at least 7
///   days with an authenticator app's code (M4); otherwise 7 days or the lost
///   second step's wait, whichever is longer.
/// - A lost second step: its own wait, which may be under 7 days (with a
///   warning when it's set), but not for an organization's own owner while
///   its rule covers them: the wait taken is then at least 7 days
///   (keykeeper_recovery_steps, `start_locked`).
/// - A reset from a device that still unlocks: the code wait, with no floor.
/// - A delete by the emailed link: 7 days.
/// - Turning Strict, or its passkey tick, off: 7 days.
///
/// A reset of two-step login leaves a request the wait it had.
pub fn path_hours(kind: RequestKind, second_step: RequestSecondStep, taken: TakenWaits) -> i32 {
    match (kind, second_step) {
        (RequestKind::Code, RequestSecondStep::NotCounted | RequestSecondStep::LostToo | RequestSecondStep::Reset) => {
            taken.code.max(taken.second_step).max(FLOOR_HOURS)
        }
        (RequestKind::Code | RequestKind::PinReset, _) => taken.code,
        (RequestKind::Helper, RequestSecondStep::NoTwoStep | RequestSecondStep::SecurityKey) => taken.helper,
        (RequestKind::Helper, RequestSecondStep::Authenticator) => taken.helper.max(FLOOR_HOURS),
        (
            RequestKind::Helper,
            RequestSecondStep::NotCounted | RequestSecondStep::LostToo | RequestSecondStep::Reset,
        ) => taken.second_step.max(FLOOR_HOURS),
        (RequestKind::SecondStep, _) => taken.second_step,
        (RequestKind::Delete, _) => DELETE_WAIT_HOURS,
        (RequestKind::StrictOff | RequestKind::PasskeyOnlyOff, _) => STRICT_OFF_WAIT_HOURS,
    }
}

/// A request to get back in, or to delete the account by its emailed link.
#[derive(Clone, Debug, Identifiable, Queryable, Insertable, AsChangeset)]
#[diesel(table_name = keykeeper_recovery_requests)]
#[diesel(treat_none_as_null = true)]
#[diesel(primary_key(uuid))]
pub struct RecoveryRequest {
    pub uuid: String,
    pub user_uuid: UserId,
    /// `RequestKind`.
    pub kind: String,
    /// `RequestState`, changed only by `change_state`.
    pub state: String,
    /// Started by an organization's policy (D54: one that turns its members'
    /// Strict off): only the policy cancels it (`CANCELED_BY_POLICY`), and
    /// every other Cancel is refused, while its notices still go out.
    pub started_by_policy: bool,
    /// The device that started it: none for a delete by the emailed link.
    /// Signing that device out cancels it (`cancel_started_by`), and a reset
    /// from a device that still unlocks is saved at its end only if that
    /// device's session is still alive.
    pub device_uuid: Option<DeviceId>,
    pub device_type: Option<i32>,
    pub device_name: Option<String>,
    /// The session it started in, of that device's several: the SHA-256 of
    /// that sign-in's refresh token, which its access token names. A reset
    /// from a device that still unlocks is saved at its end only while that
    /// session is alive (keykeeper_recovery_resets, `session_alive`).
    pub device_session_hash: Option<String>,
    /// Where the request came from, as the server saw it.
    pub ip: String,
    /// The SHA-256 of the asking device's token.
    pub token_hash: Option<String>,
    /// The SHA-256 of its code by email, when it's good until, and how many
    /// were sent and tried.
    pub email_code_hash: Option<String>,
    pub email_code_expires_at: Option<NaiveDateTime>,
    pub email_code_sends: i32,
    pub email_code_tries: i32,
    /// `RequestSecondStep`: which second step that counts was passed, or why
    /// there's none.
    pub second_step: String,
    /// Wrong second steps on its grant (at most
    /// `MAX_SECOND_STEP_MISSES_PER_REQUEST`).
    pub second_step_misses: i32,
    pub created_at: NaiveDateTime,
    /// When its wait started, and its own end then (`path_hours`).
    pub started_at: Option<NaiveDateTime>,
    pub ends_at: Option<NaiveDateTime>,
    /// The waits in effect when its wait started, which it keeps (L4).
    pub code_wait_hours: Option<i32>,
    pub second_step_wait_hours: Option<i32>,
    pub helper_wait_hours: Option<i32>,
    /// A helper's approval, and whose (the second part).
    pub approved_at: Option<NaiveDateTime>,
    pub approved_by: Option<String>,
    pub released_at: Option<NaiveDateTime>,
    pub canceled_at: Option<NaiveDateTime>,
    /// The device identifier of the session that canceled it, or the cause
    /// (`CANCELED_BY_EMAIL_LINK` and the others).
    pub canceled_by: Option<String>,
    pub finished_at: Option<NaiveDateTime>,
    /// The SHA-256 of its email's "This wasn't me: cancel it" token.
    pub cancel_token_hash: Option<String>,
    /// For a reset from a device that still unlocks, the new master
    /// password's values until its wait ends (`NewPassword`, as JSON).
    pub new_password: Option<String>,
    /// The SHA-256 of its reminder's own link to cancel it, kept when the
    /// reminder is about to be sent (`reminder_reserved_at`), and the time the
    /// mail service took it (`reminder_sent_at`). A delete is taken only a day
    /// after that.
    pub reminder_token_hash: Option<String>,
    /// The SHA-256 of the link to cancel it in the notice that it was
    /// released; for a delete, which never has that notice, the link of an
    /// earlier reminder that may have gone out.
    pub released_token_hash: Option<String>,
    pub reminder_reserved_at: Option<NaiveDateTime>,
    pub reminder_sent_at: Option<NaiveDateTime>,
    /// A finished recovery a signed-in device may still answer with "This
    /// wasn't me" (keykeeper_recovery_sign_ins, `not_me_for_recovery`): set
    /// as it finishes, after its own end of the account's sessions, and
    /// cleared when they end again (`close_not_me_answers`), since every
    /// device, its own too, was signed out then.
    pub not_me_open: bool,
    /// A signed-in device answered it with "This wasn't me": it acts once
    /// (`not_me_for_recovery`).
    pub not_me_answered: bool,
}

/// A new master password waiting with its request (D47.5), as a password
/// change saves it: the server's own hash of the hash the device sent (never
/// that hash itself, which signs in), with its salt and iterations, the user
/// key under the new master key, and the KDF settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewPassword {
    /// Standard base64, as `users.password_hash` and `users.salt` hold bytes.
    pub password_hash: String,
    pub salt: String,
    pub password_iterations: i32,
    pub key: String,
    pub kdf_type: i32,
    pub kdf_iterations: i32,
    pub kdf_memory: Option<i32>,
    pub kdf_parallelism: Option<i32>,
}

/// A change of a request's state, made under its row's lock
/// (`RecoveryRequest::change_state`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StateChange {
    /// Its wait starts, when its code by email is entered (or once its
    /// second step is passed, on a server that sends no email): it keeps the
    /// waits in effect then, and ends as `path_hours` says.
    Start {
        taken: TakenWaits,
    },
    /// Its device came back once its end had passed: `waiting` to
    /// `released`.
    Release,
    /// Canceled by `by`: any request not ended, a released one included, so
    /// it can't finish.
    Cancel {
        by: String,
    },
    /// Finished: `released` to `done`.
    Finish,
}

/// What a state change found once it held the row's lock.
#[derive(Clone, Debug)]
pub enum StateChanged {
    /// Made: the request as it's saved now.
    Changed(RecoveryRequest),
    /// Its state doesn't allow it (another change came first, or its end
    /// hasn't passed): the request as it is.
    Refused(RecoveryRequest),
    /// The account is set to Strict, so this way back is off (D54): the
    /// request as it is.
    Strict(RecoveryRequest),
    /// An organization's policy started it, so this Cancel is refused
    /// (`POLICY_CANCEL_REFUSED`): the request as it is.
    ByPolicy(RecoveryRequest),
    /// There's no such request.
    Gone,
}

/// On PostgreSQL, locks a request's row for update, the first lock of every
/// change of its state, so Release and Cancel go one at a time and whichever
/// comes second sees the other's result (M3). On SQLite the transaction holds
/// the write lock already.
pub(super) fn lock_request(id: &str, conn: &mut DbConnInner) -> QueryResult<()> {
    #[cfg(not(postgresql))]
    let _ = id;
    match conn {
        #[cfg(postgresql)]
        DbConnInner::Postgresql(pg) => keykeeper_recovery_requests::table
            .filter(keykeeper_recovery_requests::uuid.eq(id))
            .select(keykeeper_recovery_requests::uuid)
            .for_update()
            .first::<String>(pg)
            .optional()
            .map(drop),
        #[cfg(sqlite)]
        DbConnInner::Sqlite(_) => Ok(()),
    }
}

impl RecoveryRequest {
    /// A new request of `kind` for `user`, from `device` (none for a delete
    /// by the emailed link) at `ip`, in `state`. Until its second step is
    /// set (`set_second_step`), it has none that counts: on every path that
    /// can wait longer for it, it does.
    pub fn new(
        user: &UserId,
        kind: RequestKind,
        state: RequestState,
        device: Option<&Device>,
        ip: &str,
        now: NaiveDateTime,
    ) -> Self {
        Self {
            uuid: get_uuid(),
            user_uuid: user.clone(),
            kind: kind.as_str().to_owned(),
            state: state.as_str().to_owned(),
            started_by_policy: false,
            device_uuid: device.map(|d| d.uuid.clone()),
            device_type: device.map(|d| d.atype),
            device_name: device.map(|d| d.name.clone()),
            device_session_hash: device.map(|d| sso_hash(&d.refresh_token)),
            ip: ip.to_owned(),
            token_hash: None,
            email_code_hash: None,
            email_code_expires_at: None,
            email_code_sends: 0,
            email_code_tries: 0,
            second_step: RequestSecondStep::NotCounted.as_str().to_owned(),
            second_step_misses: 0,
            created_at: now,
            started_at: None,
            ends_at: None,
            code_wait_hours: None,
            second_step_wait_hours: None,
            helper_wait_hours: None,
            approved_at: None,
            approved_by: None,
            released_at: None,
            canceled_at: None,
            canceled_by: None,
            finished_at: None,
            cancel_token_hash: None,
            new_password: None,
            reminder_token_hash: None,
            released_token_hash: None,
            reminder_reserved_at: None,
            reminder_sent_at: None,
            not_me_open: false,
            not_me_answered: false,
        }
    }

    pub fn kind(&self) -> Option<RequestKind> {
        RequestKind::parse(&self.kind)
    }

    pub fn state(&self) -> Option<RequestState> {
        RequestState::parse(&self.state)
    }

    pub fn second_step(&self) -> Option<RequestSecondStep> {
        RequestSecondStep::parse(&self.second_step)
    }

    pub fn set_second_step(&mut self, second_step: RequestSecondStep) {
        second_step.as_str().clone_into(&mut self.second_step);
    }

    /// Whether its person said they lost their second step, knowing their
    /// master password or with the recovery code: the two ways past it that
    /// an organization's own owner has too while its rule covers them (R2;
    /// DESIGN.md, "People a two-step rule covers"). Never a helper's.
    pub fn lost_second_step(&self) -> bool {
        match self.kind() {
            Some(RequestKind::SecondStep) => true,
            Some(RequestKind::Code) => self.second_step() == Some(RequestSecondStep::LostToo),
            _ => false,
        }
    }

    /// Whether an organization's own owner may go on with it while its rule
    /// covers them: a lost second step whose own wait, as it was when it
    /// started, is at least 7 days. By the waits it keeps, not its end, which
    /// an outage moves.
    pub fn open_to_owners(&self) -> bool {
        let wait = || {
            let taken = TakenWaits {
                code: self.code_wait_hours?,
                second_step: self.second_step_wait_hours?,
                helper: self.helper_wait_hours?,
            };
            Some(path_hours(self.kind()?, self.second_step()?, taken))
        };
        self.lost_second_step() && wait().is_some_and(|hours| hours >= FLOOR_HOURS)
    }

    /// Whether `device`, as a copy holding one sign-in session's refresh
    /// token, is the one that started the request, in that session: the same
    /// device of the same account, and the session it started in.
    pub fn started_by_session_of(&self, device: &Device) -> bool {
        device.user_uuid == self.user_uuid
            && self.device_uuid.as_ref() == Some(&device.uuid)
            && self.device_session_hash.as_ref().is_some_and(|hash| ct_eq(hash, sso_hash(&device.refresh_token)))
    }

    /// A new token for the asking device (32 random bytes, base64url), kept
    /// only as its SHA-256.
    pub fn new_token(&mut self) -> String {
        let token = sso_random();
        self.token_hash = Some(sso_hash(&token));
        token
    }

    pub fn token_matches(&self, token: &str) -> bool {
        self.token_hash.as_ref().is_some_and(|hash| ct_eq(hash, sso_hash(token)))
    }

    /// A new token for its email's "This wasn't me: cancel it" link, kept
    /// only as its SHA-256.
    pub fn new_cancel_token(&mut self) -> String {
        let token = sso_random();
        self.cancel_token_hash = Some(sso_hash(&token));
        token
    }

    /// Whether a Cancel by `by` is refused because an organization's policy
    /// started the request: only the policy cancels it.
    pub fn cancel_refused(&self, by: &str) -> bool {
        self.started_by_policy && by != CANCELED_BY_POLICY
    }

    /// The device whose session canceled it, if one did.
    pub fn canceling_device(&self) -> Option<DeviceId> {
        self.canceled_by.as_deref()?.strip_prefix(CANCELED_BY_DEVICE).map(|device| DeviceId::from(device.to_owned()))
    }

    /// The change on this copy, if its state allows it.
    pub(super) fn apply(&mut self, change: StateChange, now: NaiveDateTime) -> bool {
        let (Some(kind), Some(state)) = (self.kind(), self.state()) else {
            return false;
        };
        let next = match change {
            StateChange::Start {
                taken,
            } => {
                let Some(second_step) = self.second_step() else {
                    return false;
                };
                if !matches!(state, RequestState::Email | RequestState::SecondStep) {
                    return false;
                }
                let hours = path_hours(kind, second_step, taken);
                self.started_at = Some(now);
                self.ends_at = Some(now + TimeDelta::hours(i64::from(hours)));
                self.code_wait_hours = Some(taken.code);
                self.second_step_wait_hours = Some(taken.second_step);
                self.helper_wait_hours = Some(taken.helper);
                RequestState::Waiting
            }
            StateChange::Release => {
                if state != RequestState::Waiting || self.ends_at.is_none_or(|end| end > now) {
                    return false;
                }
                self.released_at = Some(now);
                RequestState::Released
            }
            StateChange::Cancel {
                by,
            } => {
                if !state.is_open() {
                    return false;
                }
                self.canceled_at = Some(now);
                self.canceled_by = Some(by);
                // Its first email's link is over. A Cancel from a device puts
                // that device's sign-out link in its place (`cancel_from`),
                // and nothing else may (M2).
                self.cancel_token_hash = None;
                RequestState::Canceled
            }
            StateChange::Finish => {
                if state != RequestState::Released {
                    return false;
                }
                self.finished_at = Some(now);
                RequestState::Done
            }
        };
        next.as_str().clone_into(&mut self.state);
        true
    }

    /// Changes the request's state, under its row's lock (`FOR UPDATE` on
    /// PostgreSQL, the write lock on SQLite), as one change: `waiting` becomes
    /// `released` or `canceled`, never both, and whichever comes second sees
    /// the other's result (DESIGN.md, "Release and Cancel"). A way back's
    /// start, release, and finish read Strict in the same transaction and are
    /// refused while it's on (D54), so a request can't slip past Strict
    /// turning on in between; Cancel never is. A Cancel of a request an
    /// organization's policy started is refused unless the policy cancels it.
    pub async fn change_state(
        id: &str,
        change: StateChange,
        now: NaiveDateTime,
        conn: &DbConn,
    ) -> ApiResult<StateChanged> {
        let id = id.to_owned();
        conn.run(move |conn| {
            write_locked(
                conn,
                |conn| lock_request(&id, conn),
                |conn| match Self::read(&id, conn)? {
                    Some(row) => row.change_locked(change, now, conn),
                    None => Ok(StateChanged::Gone),
                },
            )
        })
        .await
        .map_res("Error changing a recovery request")
    }

    /// `change_state`'s work, in the caller's transaction, which holds the
    /// row's lock and read this copy under it. A Cancel, and a finish, end
    /// the request's recovery sessions with it, and a Cancel throws away what
    /// the request kept for its end.
    pub(super) fn change_locked(
        mut self,
        change: StateChange,
        now: NaiveDateTime,
        conn: &mut DbConnInner,
    ) -> QueryResult<StateChanged> {
        let way_back = self.kind().is_none_or(RequestKind::is_way_back);
        if way_back && !matches!(change, StateChange::Cancel { .. }) && Strict::read(&self.user_uuid, conn)?.on {
            return Ok(StateChanged::Strict(self));
        }
        if let StateChange::Cancel {
            by,
        } = &change
            && self.cancel_refused(by)
        {
            return Ok(StateChanged::ByPolicy(self));
        }
        let ends = matches!(change, StateChange::Cancel { .. } | StateChange::Finish);
        if !self.apply(change, now) {
            return Ok(StateChanged::Refused(self));
        }
        if ends {
            self.new_password = None;
            RecoverySession::remove_all(&self.uuid, conn)?;
        }
        self.write(conn)?;
        Ok(StateChanged::Changed(self))
    }

    /// The request, in the caller's transaction.
    pub(super) fn read(id: &str, conn: &mut DbConnInner) -> QueryResult<Option<Self>> {
        keykeeper_recovery_requests::table
            .filter(keykeeper_recovery_requests::uuid.eq(id))
            .first::<Self>(conn)
            .optional()
    }

    /// Writes this copy over its row, whose lock the caller's transaction
    /// holds.
    pub(super) fn write(&self, conn: &mut DbConnInner) -> QueryResult<()> {
        diesel::update(keykeeper_recovery_requests::table.filter(keykeeper_recovery_requests::uuid.eq(&self.uuid)))
            .set(self)
            .execute(conn)
            .map(drop)
    }

    pub async fn insert(&self, conn: &DbConn) -> EmptyResult {
        let row = self.clone();
        conn.run(move |conn| diesel::insert_into(keykeeper_recovery_requests::table).values(&row).execute(conn))
            .await
            .map_res("Error saving a recovery request")
    }

    /// A request by its id.
    pub async fn find(id: &str, conn: &DbConn) -> ApiResult<Option<Self>> {
        let id = id.to_owned();
        conn.run(move |conn| Self::read(&id, conn)).await.map_res("Error reading a recovery request")
    }

    /// Every request of the account's, newest first.
    pub async fn find_by_user(user: &UserId, conn: &DbConn) -> ApiResult<Vec<Self>> {
        let user = user.clone();
        conn.run(move |conn| {
            keykeeper_recovery_requests::table
                .filter(keykeeper_recovery_requests::user_uuid.eq(user))
                .order(keykeeper_recovery_requests::created_at.desc())
                .load::<Self>(conn)
        })
        .await
        .map_res("Error reading recovery requests")
    }

    /// Cancels every request `device` started on the account that hasn't
    /// ended, each under its row's lock, when the device is signed out (from
    /// the sign-in history, the cancel email's link, or by itself). Gives
    /// back the ones it canceled, for their notices.
    pub async fn cancel_started_by(
        user: &UserId,
        device: &DeviceId,
        by: &str,
        now: NaiveDateTime,
        conn: &DbConn,
    ) -> ApiResult<Vec<Self>> {
        let (user, device) = (user.clone(), device.clone());
        let ids: Vec<String> = conn
            .run(move |conn| {
                keykeeper_recovery_requests::table
                    .filter(keykeeper_recovery_requests::user_uuid.eq(user))
                    .filter(keykeeper_recovery_requests::device_uuid.eq(&device))
                    .filter(keykeeper_recovery_requests::state.eq_any(OPEN_STATES))
                    .select(keykeeper_recovery_requests::uuid)
                    .load::<String>(conn)
            })
            .await
            .map_res("Error reading recovery requests")?;
        let mut canceled = Vec::new();
        for id in ids {
            let cancel = StateChange::Cancel {
                by: by.to_owned(),
            };
            if let StateChanged::Changed(request) = Self::change_state(&id, cancel, now, conn).await? {
                canceled.push(request);
            }
        }
        Ok(canceled)
    }
}

/// A new challenge: 32 random bytes, in standard base64.
fn new_challenge() -> String {
    BASE64.encode(&crate::crypto::get_random_bytes::<32>())
}

/// A recovery session (M3): an opaque token, kept only as its SHA-256, good
/// for 15 minutes, which only finishing its request takes, and its challenge,
/// which the device signs when it finishes.
#[derive(Clone, Debug, Queryable, Insertable)]
#[diesel(table_name = keykeeper_recovery_sessions)]
pub struct RecoverySession {
    pub token_hash: String,
    pub request_uuid: String,
    /// 32 random bytes, standard base64, good as long as the session.
    pub challenge: String,
    pub expires_at: NaiveDateTime,
}

impl RecoverySession {
    /// A new session for a request, with a challenge of its own, and its
    /// token.
    pub fn new(request: &str, now: NaiveDateTime) -> (Self, String) {
        let token = sso_random();
        let session = Self {
            token_hash: sso_hash(&token),
            request_uuid: request.to_owned(),
            challenge: new_challenge(),
            expires_at: now + TimeDelta::minutes(RECOVERY_SESSION_MINUTES),
        };
        (session, token)
    }

    pub async fn insert(&self, conn: &DbConn) -> EmptyResult {
        let row = self.clone();
        conn.run(move |conn| diesel::insert_into(keykeeper_recovery_sessions::table).values(&row).execute(conn))
            .await
            .map_res("Error saving a recovery session")
    }

    /// The session a token names, if it hasn't ended: looked up by the
    /// token's hash.
    pub async fn find(token: &str, now: NaiveDateTime, conn: &DbConn) -> ApiResult<Option<Self>> {
        let hash = sso_hash(token);
        conn.run(move |conn| {
            keykeeper_recovery_sessions::table
                .filter(keykeeper_recovery_sessions::token_hash.eq(hash))
                .filter(keykeeper_recovery_sessions::expires_at.gt(now))
                .first::<Self>(conn)
                .optional()
        })
        .await
        .map_res("Error reading a recovery session")
    }

    /// Writes it, in the caller's transaction.
    pub(super) fn write(&self, conn: &mut DbConnInner) -> QueryResult<()> {
        diesel::insert_into(keykeeper_recovery_sessions::table).values(self).execute(conn).map(drop)
    }

    /// Whether the session is still there, good at `now`, and this request's,
    /// in the caller's transaction.
    pub(super) fn is_live(&self, now: NaiveDateTime, conn: &mut DbConnInner) -> QueryResult<bool> {
        keykeeper_recovery_sessions::table
            .filter(keykeeper_recovery_sessions::token_hash.eq(&self.token_hash))
            .filter(keykeeper_recovery_sessions::request_uuid.eq(&self.request_uuid))
            .filter(keykeeper_recovery_sessions::expires_at.gt(now))
            .count()
            .get_result::<i64>(conn)
            .map(|live| live == 1)
    }

    /// Ends every session of a request, in the caller's transaction.
    pub(super) fn remove_all(request: &str, conn: &mut DbConnInner) -> QueryResult<()> {
        diesel::delete(keykeeper_recovery_sessions::table.filter(keykeeper_recovery_sessions::request_uuid.eq(request)))
            .execute(conn)
            .map(drop)
    }

    /// Deletes everyone's sessions that ran out before `now`.
    pub async fn delete_expired(now: NaiveDateTime, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::delete(keykeeper_recovery_sessions::table.filter(keykeeper_recovery_sessions::expires_at.le(now)))
                .execute(conn)
        })
        .await
        .map_res("Error cleaning up recovery sessions")
    }
}

/// What a challenge outside a recovery session is for (DESIGN.md, "The user
/// key's signing key").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChallengePurpose {
    /// Registering the user key's signing key.
    Register,
    /// A new master password from a device that still unlocks.
    WithoutCurrent,
}

impl ChallengePurpose {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Register => "register",
            Self::WithoutCurrent => "without-current",
        }
    }
}

/// A challenge for the user key's signing key outside a recovery session:
/// for one account, the device that asked, and one purpose, used once, good
/// for 5 minutes.
#[derive(Clone, Debug, Queryable, Insertable)]
#[diesel(table_name = keykeeper_recovery_challenges)]
pub struct RecoveryChallenge {
    /// 32 random bytes, standard base64.
    pub challenge: String,
    pub user_uuid: UserId,
    pub device_uuid: DeviceId,
    /// `ChallengePurpose`.
    pub purpose: String,
    pub expires_at: NaiveDateTime,
}

impl RecoveryChallenge {
    pub fn new(user: &UserId, device: &DeviceId, purpose: ChallengePurpose, now: NaiveDateTime) -> Self {
        Self {
            challenge: new_challenge(),
            user_uuid: user.clone(),
            device_uuid: device.clone(),
            purpose: purpose.as_str().to_owned(),
            expires_at: now + TimeDelta::minutes(CHALLENGE_MINUTES),
        }
    }

    pub async fn insert(&self, conn: &DbConn) -> EmptyResult {
        let row = self.clone();
        conn.run(move |conn| diesel::insert_into(keykeeper_recovery_challenges::table).values(&row).execute(conn))
            .await
            .map_res("Error saving a challenge")
    }

    /// Takes `challenge`: true if it was given to this account's `device`
    /// for `purpose` and hasn't run out, and it's gone, so it's taken once.
    pub async fn take(
        user: &UserId,
        device: &DeviceId,
        purpose: ChallengePurpose,
        challenge: &str,
        now: NaiveDateTime,
        conn: &DbConn,
    ) -> ApiResult<bool> {
        let (user, device, challenge) = (user.clone(), device.clone(), challenge.to_owned());
        conn.run(move |conn| Self::take_in(&user, &device, purpose, &challenge, now, conn))
            .await
            .map_res("Error taking a challenge")
    }

    /// `take`, in the caller's transaction: rolled back with it, so a refused
    /// request spends no challenge.
    pub(super) fn take_in(
        user: &UserId,
        device: &DeviceId,
        purpose: ChallengePurpose,
        challenge: &str,
        now: NaiveDateTime,
        conn: &mut DbConnInner,
    ) -> QueryResult<bool> {
        diesel::delete(
            keykeeper_recovery_challenges::table
                .filter(keykeeper_recovery_challenges::challenge.eq(challenge))
                .filter(keykeeper_recovery_challenges::user_uuid.eq(user))
                .filter(keykeeper_recovery_challenges::device_uuid.eq(device))
                .filter(keykeeper_recovery_challenges::purpose.eq(purpose.as_str()))
                .filter(keykeeper_recovery_challenges::expires_at.gt(now)),
        )
        .execute(conn)
        .map(|taken| taken == 1)
    }

    /// Saves it in place of any other this device has for the same purpose,
    /// so a device that asks again and again keeps one.
    pub async fn replace(&self, conn: &DbConn) -> EmptyResult {
        let row = self.clone();
        conn.run(move |conn| {
            conn.transaction(|conn| {
                diesel::delete(
                    keykeeper_recovery_challenges::table
                        .filter(keykeeper_recovery_challenges::user_uuid.eq(&row.user_uuid))
                        .filter(keykeeper_recovery_challenges::device_uuid.eq(&row.device_uuid))
                        .filter(keykeeper_recovery_challenges::purpose.eq(&row.purpose)),
                )
                .execute(conn)?;
                diesel::insert_into(keykeeper_recovery_challenges::table).values(&row).execute(conn)
            })
        })
        .await
        .map_res("Error saving a challenge")
    }

    /// Deletes everyone's challenges that ran out before `now`.
    pub async fn delete_expired(now: NaiveDateTime, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::delete(
                keykeeper_recovery_challenges::table.filter(keykeeper_recovery_challenges::expires_at.le(now)),
            )
            .execute(conn)
        })
        .await
        .map_res("Error cleaning up challenges")
    }
}

/// Wrong second steps on the recovery grants, for an account on a day (UTC)
/// (M3: at most `MAX_SECOND_STEP_MISSES_PER_DAY`).
pub struct RecoveryAttempts;

impl RecoveryAttempts {
    fn day(now: NaiveDateTime) -> String {
        now.format("%Y-%m-%d").to_string()
    }

    /// The account's wrong second steps on `now`'s day.
    pub async fn misses_on(user: &UserId, now: NaiveDateTime, conn: &DbConn) -> ApiResult<i32> {
        let user = user.clone();
        conn.run(move |conn| Self::read(&user, now, conn)).await.map_res("Error reading wrong second steps")
    }

    /// The same, in the caller's transaction.
    pub(super) fn read(user: &UserId, now: NaiveDateTime, conn: &mut DbConnInner) -> QueryResult<i32> {
        let misses = keykeeper_recovery_attempts::table
            .filter(keykeeper_recovery_attempts::user_uuid.eq(user))
            .filter(keykeeper_recovery_attempts::day.eq(Self::day(now)))
            .select(keykeeper_recovery_attempts::second_step_misses)
            .first::<i32>(conn)
            .optional()?;
        Ok(misses.unwrap_or(0))
    }

    /// Counts one more wrong second step on `now`'s day, in one statement,
    /// and gives back the day's count, in the caller's transaction.
    pub(super) fn add(user: &UserId, now: NaiveDateTime, conn: &mut DbConnInner) -> QueryResult<i32> {
        let day = Self::day(now);
        crate::on_its_database!(conn, {
            diesel::insert_into(keykeeper_recovery_attempts::table)
                .values((
                    keykeeper_recovery_attempts::user_uuid.eq(user),
                    keykeeper_recovery_attempts::day.eq(&day),
                    keykeeper_recovery_attempts::second_step_misses.eq(1),
                ))
                .on_conflict((keykeeper_recovery_attempts::user_uuid, keykeeper_recovery_attempts::day))
                .do_update()
                .set(
                    keykeeper_recovery_attempts::second_step_misses
                        .eq(keykeeper_recovery_attempts::second_step_misses + 1),
                )
                .execute(conn)?;
            keykeeper_recovery_attempts::table
                .filter(keykeeper_recovery_attempts::user_uuid.eq(user))
                .filter(keykeeper_recovery_attempts::day.eq(&day))
                .select(keykeeper_recovery_attempts::second_step_misses)
                .first::<i32>(conn)
        })
    }

    /// Takes one off `now`'s day again: the second step that was counted
    /// before it was checked was right.
    pub(super) fn take_back(user: &UserId, now: NaiveDateTime, conn: &mut DbConnInner) -> QueryResult<()> {
        diesel::update(
            keykeeper_recovery_attempts::table
                .filter(keykeeper_recovery_attempts::user_uuid.eq(user))
                .filter(keykeeper_recovery_attempts::day.eq(Self::day(now)))
                .filter(keykeeper_recovery_attempts::second_step_misses.gt(0)),
        )
        .set(keykeeper_recovery_attempts::second_step_misses.eq(keykeeper_recovery_attempts::second_step_misses - 1))
        .execute(conn)
        .map(drop)
    }

    /// Uses up `now`'s day: the account's next request waits for the next one
    /// (M3). The caller counted one on it (`add`), so its row is there.
    pub(super) fn use_up(user: &UserId, now: NaiveDateTime, conn: &mut DbConnInner) -> QueryResult<()> {
        diesel::update(
            keykeeper_recovery_attempts::table
                .filter(keykeeper_recovery_attempts::user_uuid.eq(user))
                .filter(keykeeper_recovery_attempts::day.eq(Self::day(now)))
                .filter(keykeeper_recovery_attempts::second_step_misses.lt(MAX_SECOND_STEP_MISSES_PER_DAY)),
        )
        .set(keykeeper_recovery_attempts::second_step_misses.eq(MAX_SECOND_STEP_MISSES_PER_DAY))
        .execute(conn)
        .map(drop)
    }

    /// Deletes everyone's counts from days before `now`'s.
    pub async fn delete_older(now: NaiveDateTime, conn: &DbConn) -> EmptyResult {
        let day = Self::day(now);
        conn.run(move |conn| {
            diesel::delete(keykeeper_recovery_attempts::table.filter(keykeeper_recovery_attempts::day.lt(day)))
                .execute(conn)
        })
        .await
        .map_res("Error cleaning up wrong second steps")
    }
}

/// An account's Strict state (D54): with it on, there's no way back beyond
/// the master password and the second step, and with `passkey_only`, the
/// second step takes only a passkey or security key. An account that never
/// set it has neither.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Strict {
    pub on: bool,
    pub passkey_only: bool,
}

impl Strict {
    /// The account's Strict state, in the caller's transaction: under a
    /// request's row lock, it's as of that change (`change_state`).
    pub fn read(user: &UserId, conn: &mut DbConnInner) -> QueryResult<Self> {
        let read = keykeeper_account_recovery::table
            .filter(keykeeper_account_recovery::user_uuid.eq(user))
            .select((keykeeper_account_recovery::strict, keykeeper_account_recovery::strict_passkey_only))
            .first::<(bool, bool)>(conn)
            .optional()?;
        Ok(read.map_or_else(Self::default, |(on, passkey_only)| Self {
            on,
            passkey_only,
        }))
    }

    /// The account's Strict state, for every path to check where it starts,
    /// and for anything else that asks.
    pub async fn of(user: &UserId, conn: &DbConn) -> ApiResult<Self> {
        let user = user.clone();
        conn.run(move |conn| Self::read(&user, conn)).await.map_res("Error reading the account's Strict setting")
    }
}

/// The account's own row beside upstream's `users` row, so upstream's saves
/// of that row don't change: Strict and its passkey tick (`Strict`), the
/// user key's signing public key (P-384, uncompressed, standard base64),
/// whether the next unlock must set a new master password, when the second
/// step last worked, and whether the server sent email when the account last
/// used it.
#[derive(Clone, Debug, PartialEq, Eq, Identifiable, Queryable, Insertable, AsChangeset)]
#[diesel(table_name = keykeeper_account_recovery)]
#[diesel(treat_none_as_null = true)]
#[diesel(primary_key(user_uuid))]
#[expect(clippy::struct_excessive_bools, reason = "One column each, facts that don't depend on each other")]
pub struct AccountRecovery {
    pub user_uuid: UserId,
    pub strict: bool,
    pub strict_passkey_only: bool,
    pub signing_key: Option<String>,
    pub must_change_password: bool,
    pub second_step_worked_at: Option<NaiveDateTime>,
    pub server_sent_email: Option<bool>,
    /// When the second step was last set up, for its check-up.
    pub second_step_set_up_at: Option<NaiveDateTime>,
    pub helper_list: Option<String>,
    pub helper_list_counter: i64,
    /// The master password is one an organization's account recovery set, so
    /// somebody else knows it: the server holds the vault back until the
    /// person has chosen their own (keykeeper_given_password).
    pub password_given: bool,
    /// A two-step rule came to cover the account while it had no method that
    /// counts: its sessions that stayed are held back to setting one up
    /// (keykeeper_hold, `Hold::SetUpTwoStep`).
    pub two_step_held: bool,
}

/// Writes only these columns of the account's own row, made if it has none,
/// so two requests that each change something else never undo each other.
macro_rules! write_account_columns {
    ($conn:expr, $user:expr, $($column:ident = $value:expr),+) => {{
        let conn = $conn;
        crate::on_its_database!(
            conn,
            diesel::insert_into(keykeeper_account_recovery::table)
                .values((
                    keykeeper_account_recovery::user_uuid.eq($user),
                    $(keykeeper_account_recovery::$column.eq($value)),+
                ))
                .on_conflict(keykeeper_account_recovery::user_uuid)
                .do_update()
                .set(($(keykeeper_account_recovery::$column.eq($value),)+))
                .execute(conn)
        )
        .map(drop)
    }};
}

impl AccountRecovery {
    pub fn new(user: &UserId) -> Self {
        Self {
            user_uuid: user.clone(),
            strict: false,
            strict_passkey_only: false,
            signing_key: None,
            must_change_password: false,
            second_step_worked_at: None,
            server_sent_email: None,
            second_step_set_up_at: None,
            helper_list: None,
            helper_list_counter: 0,
            password_given: false,
            two_step_held: false,
        }
    }

    /// The account's row, if it has one, in the caller's transaction.
    pub(super) fn read(user: &UserId, conn: &mut DbConnInner) -> QueryResult<Option<Self>> {
        keykeeper_account_recovery::table
            .filter(keykeeper_account_recovery::user_uuid.eq(user))
            .first::<Self>(conn)
            .optional()
    }

    /// The account's row, if it has one.
    pub async fn find(user: &UserId, conn: &DbConn) -> ApiResult<Option<Self>> {
        let user = user.clone();
        conn.run(move |conn| Self::read(&user, conn)).await.map_res("Error reading the account's recovery settings")
    }

    /// Sets Strict and its passkey tick (D54), in the caller's transaction.
    pub(super) fn write_strict(user: &UserId, strict: Strict, conn: &mut DbConnInner) -> QueryResult<()> {
        write_account_columns!(conn, user, strict = strict.on, strict_passkey_only = strict.passkey_only)
    }

    /// Keeps the user key's signing public key, in the caller's transaction.
    pub(super) fn write_signing_key(user: &UserId, key: &str, conn: &mut DbConnInner) -> QueryResult<()> {
        write_account_columns!(conn, user, signing_key = Some(key))
    }

    /// Forgets the user key's signing public key, in the caller's
    /// transaction. An account with no row has none to forget.
    pub(super) fn forget_signing_key(user: &UserId, conn: &mut DbConnInner) -> QueryResult<()> {
        diesel::update(keykeeper_account_recovery::table.filter(keykeeper_account_recovery::user_uuid.eq(user)))
            .set(keykeeper_account_recovery::signing_key.eq(None::<String>))
            .execute(conn)
            .map(drop)
    }

    /// A new master password was set, so the next unlock needn't ask for one,
    /// in the caller's transaction, nor is it one they were given. An account
    /// with no row has nothing to clear.
    pub(super) fn password_was_changed(user: &UserId, conn: &mut DbConnInner) -> QueryResult<()> {
        diesel::update(keykeeper_account_recovery::table.filter(keykeeper_account_recovery::user_uuid.eq(user)))
            .set((
                keykeeper_account_recovery::must_change_password.eq(false),
                keykeeper_account_recovery::password_given.eq(false),
            ))
            .execute(conn)
            .map(drop)
    }

    /// "This wasn't me": the next unlock on any device asks for a new master
    /// password (`keykeeperMustChangePassword`), until one is set
    /// (`password_was_changed`), in the caller's transaction.
    pub(super) fn must_change_password(user: &UserId, conn: &mut DbConnInner) -> QueryResult<()> {
        write_account_columns!(conn, user, must_change_password = true)
    }

    /// An organization's account recovery set the master password: the person
    /// chooses their own before their vault opens, in the caller's
    /// transaction, until they have (`password_was_changed`).
    pub(super) fn password_was_given(user: &UserId, conn: &mut DbConnInner) -> QueryResult<()> {
        write_account_columns!(conn, user, must_change_password = true, password_given = true)
    }

    /// Whether the account's master password is one an organization's account
    /// recovery set (`password_was_given`), and whether its sessions are held
    /// back to setting up two-step login (`two_step_held_in`): one read, for
    /// every signed-in request. A database that can't say is an error, never a
    /// no.
    pub async fn holds(user: &UserId, conn: &DbConn) -> ApiResult<(bool, bool)> {
        let user = user.clone();
        conn.run(move |conn| {
            keykeeper_account_recovery::table
                .filter(keykeeper_account_recovery::user_uuid.eq(user))
                .select((keykeeper_account_recovery::password_given, keykeeper_account_recovery::two_step_held))
                .first::<(bool, bool)>(conn)
                .optional()
        })
        .await
        .map_res("Error reading whether the account is held back")
        .map(|held| held.unwrap_or((false, false)))
    }

    /// A two-step rule came to cover the account while it has no method that
    /// counts, in the caller's transaction: its sessions that stay are held
    /// back to setting one up, until it has (`finish_two_step_hold`) or no rule
    /// covers it (`end_two_step_hold`).
    pub(crate) fn two_step_held_in(user: &UserId, conn: &mut DbConnInner) -> QueryResult<()> {
        write_account_columns!(conn, user, two_step_held = true)
    }

    /// Nothing is held back for two-step login any more, in the caller's
    /// transaction (`finish_two_step_hold`, `end_two_step_hold`, and wherever
    /// every session ends). An account with no row has nothing to clear.
    pub(crate) fn two_step_hold_ends_in(user: &UserId, conn: &mut DbConnInner) -> QueryResult<()> {
        diesel::update(keykeeper_account_recovery::table.filter(keykeeper_account_recovery::user_uuid.eq(user)))
            .set(keykeeper_account_recovery::two_step_held.eq(false))
            .execute(conn)
            .map(drop)
    }

    /// Whether the account's master password is one an organization's account
    /// recovery set (`password_was_given`). A database that can't say is an
    /// error, never a no.
    pub async fn password_is_given(user: &UserId, conn: &DbConn) -> ApiResult<bool> {
        let user = user.clone();
        conn.run(move |conn| {
            keykeeper_account_recovery::table
                .filter(keykeeper_account_recovery::user_uuid.eq(user))
                .select(keykeeper_account_recovery::password_given)
                .first::<bool>(conn)
                .optional()
        })
        .await
        .map_res("Error reading whether the master password was given")
        .map(|given| given.unwrap_or(false))
    }

    /// A second step was set up at `now`: the check-up a week later counts
    /// from then, and from no use yet (`second_step_due`).
    pub async fn second_step_set_up(user: &UserId, now: NaiveDateTime, conn: &DbConn) -> EmptyResult {
        let user = user.clone();
        conn.run(move |conn| {
            write_account_columns!(
                conn,
                &user,
                second_step_set_up_at = Some(now),
                second_step_worked_at = None::<NaiveDateTime>
            )
        })
        .await
        .map_res("Error keeping when the second step was set up")
    }

    /// The account's second step worked at `now`, at a sign-in or a check-up.
    pub async fn second_step_worked(user: &UserId, now: NaiveDateTime, conn: &DbConn) -> EmptyResult {
        let user = user.clone();
        conn.run(move |conn| write_account_columns!(conn, &user, second_step_worked_at = Some(now)))
            .await
            .map_res("Error keeping when the second step worked")
    }

    /// Whether the server sent email when the account last used it.
    pub async fn server_sent_email(user: &UserId, sent: bool, conn: &DbConn) -> EmptyResult {
        let user = user.clone();
        conn.run(move |conn| write_account_columns!(conn, &user, server_sent_email = Some(sent)))
            .await
            .map_res("Error keeping whether the server sends email")
    }

    /// Whether the second step's check-up is due at `now`: a week after it
    /// was set up, if nothing has used it since.
    pub fn second_step_due(&self, now: NaiveDateTime) -> bool {
        self.second_step_worked_at.is_none()
            && self.second_step_set_up_at.is_some_and(|at| at + TimeDelta::days(CHECK_UP_DAYS) <= now)
    }

    /// Saves it as the account's row, in one statement.
    pub async fn save(&self, conn: &DbConn) -> EmptyResult {
        let row = self.clone();
        conn.run(move |conn| {
            crate::on_its_database!(
                conn,
                diesel::insert_into(keykeeper_account_recovery::table)
                    .values(&row)
                    .on_conflict(keykeeper_account_recovery::user_uuid)
                    .do_update()
                    .set(&row)
                    .execute(conn)
            )
        })
        .await
        .map_res("Error saving the account's recovery settings")
    }
}

/// What the sync and the profile carry for getting back in, for each unlock:
/// the stored signing public key (`keykeeperSigningKey`), which an unlock
/// with the master password compares with the one it derives; "must change
/// master password" (`keykeeperMustChangePassword`), and upstream's
/// `forcePasswordReset` for one an organization's account recovery set
/// (keykeeper_given_password); whether the account has
/// a recovery code and is set to Strict, so an unlock can offer a code; and
/// whether the server stopped sending email with a request of the account's
/// waiting (`keykeeperEmailStopped`), which each device shows once.
/// A database that can't say is an error, never a profile without them, which
/// would read as "no new master password needed".
pub async fn put_in_profile(profile: &mut Value, user: &UserId, conn: &DbConn) -> EmptyResult {
    let account = AccountRecovery::find(user, conn).await?.unwrap_or_else(|| AccountRecovery::new(user));
    let has_code = RecoveryCode::find(user, conn).await?.is_some();
    let sends = crate::CONFIG.mail_enabled();
    if sends && account.server_sent_email != Some(true) {
        // Kept while the server sends email and left as it is once it stops,
        // so every device of the account hears of it, not only the first.
        if let Err(e) = AccountRecovery::server_sent_email(user, true, conn).await {
            error!("{e:#?}");
        }
    }
    let stopped = !sends
        && account.server_sent_email == Some(true)
        && (RecoveryRequest::find_by_user(user, conn).await.is_ok_and(|requests| email_stopped_for(&requests))
            || super::keykeeper_recovery_helpers::Entry::has_any(user, conn).await);
    profile["keykeeperSigningKey"] = json!(account.signing_key);
    profile["keykeeperMustChangePassword"] = json!(account.must_change_password);
    profile["forcePasswordReset"] = json!(account.password_given);
    profile["keykeeperRecoveryCode"] = json!(has_code);
    profile["keykeeperStrict"] = json!(account.strict);
    profile["keykeeperEmailStopped"] = json!(stopped);
    Ok(())
}

/// Whether a server that stopped sending email tells the account so (DESIGN.md,
/// "A server that sends no email"): it had a request that needed email
/// canceled, or has one going.
pub fn email_stopped_for(requests: &[RecoveryRequest]) -> bool {
    requests.iter().any(|r| {
        r.canceled_by.as_deref() == Some(CANCELED_BY_NO_EMAIL)
            || matches!(r.state(), Some(RequestState::Email | RequestState::Waiting | RequestState::Released))
    })
}

#[cfg(test)]
mod tests {
    use chrono::NaiveDate;

    use super::*;

    const VECTORS: &str = include_str!("../../keykeeper_recovery/vectors/recovery-code-v1.json");

    fn vectors() -> Value {
        serde_json::from_str(VECTORS).expect("recovery-code-v1.json")
    }

    fn at(day: u32, hour: u32) -> NaiveDateTime {
        NaiveDate::from_ymd_opt(2026, 12, day).unwrap().and_hms_opt(hour, 0, 0).unwrap()
    }

    fn hours(hours: i64) -> WaitHours {
        WaitHours::try_from(hours).unwrap()
    }

    /// The proofs and proofs' hashes the server takes, and the ones it
    /// refuses (`forms.proofs`): 32 bytes of standard base64 and nothing
    /// else. Each code's proof's hash is its SHA-256, and only its own proof
    /// matches it.
    #[test]
    fn proofs_against_the_vectors() {
        let v = vectors();
        let mut wrong = Vec::new();
        for form in v["forms"]["proofs"].as_array().unwrap() {
            let name = form["name"].as_str().unwrap();
            if thirty_two_bytes(form["value"].as_str().unwrap()).is_some() != form["valid"].as_bool().unwrap() {
                wrong.push(name.to_owned());
            }
        }
        assert!(wrong.is_empty(), "proofs taken or refused against the vectors: {wrong:?}");

        let codes = v["codes"].as_array().unwrap();
        let user = UserId::from(get_uuid());
        let now = at(15, 10);
        for (i, code) in codes.iter().enumerate() {
            let name = code["name"].as_str().unwrap();
            let kept =
                RecoveryCode::new(&user, code["proofHash"].as_str().unwrap(), code["wrap"].as_str().unwrap(), now)
                    .unwrap_or_else(|| panic!("{name}: its proof's hash and wrap are in their forms"));
            assert_eq!(kept.proof_hash, code["proofHash"].as_str().unwrap(), "{name}");
            for (j, other) in codes.iter().enumerate() {
                assert_eq!(kept.proof_matches(other["proof"].as_str().unwrap()), i == j, "{name} against {j}");
            }
            // Its proof's hash, or the words, aren't the proof.
            assert!(!kept.proof_matches(code["proofHash"].as_str().unwrap()), "{name}");
            assert!(!kept.proof_matches(code["code"].as_str().unwrap()), "{name}");
        }
    }

    /// The wraps the server takes, and the ones it refuses (`forms.wraps`).
    #[test]
    fn wraps_against_the_vectors() {
        let v = vectors();
        let mut wrong = Vec::new();
        for form in v["forms"]["wraps"].as_array().unwrap() {
            if wrap_form(form["value"].as_str().unwrap()) != form["valid"].as_bool().unwrap() {
                wrong.push(form["name"].as_str().unwrap().to_owned());
            }
        }
        for code in v["codes"].as_array().unwrap() {
            if !wrap_form(code["wrap"].as_str().unwrap()) {
                wrong.push(code["name"].as_str().unwrap().to_owned());
            }
        }
        assert!(wrong.is_empty(), "wraps taken or refused against the vectors: {wrong:?}");
        // A code isn't kept with a wrap or a proof's hash out of form.
        let user = UserId::from(get_uuid());
        let code = &v["codes"][0];
        let (hash, wrap) = (code["proofHash"].as_str().unwrap(), code["wrap"].as_str().unwrap());
        assert!(RecoveryCode::new(&user, hash, "4.AAAA", at(15, 10)).is_none());
        assert!(RecoveryCode::new(&user, code["code"].as_str().unwrap(), wrap, at(15, 10)).is_none());
    }

    /// Whole hours, from none to 90 days, and nothing else.
    #[test]
    fn a_wait_is_whole_hours_from_none_to_90_days() {
        for taken in [0_i64, 1, 24, 72, 168, 336, 720, 2160] {
            assert_eq!(WaitHours::try_from(taken).map(WaitHours::hours), Ok(i32::try_from(taken).unwrap()));
            let parsed: WaitHours = serde_json::from_value(serde_json::json!(taken)).unwrap();
            assert_eq!(i64::from(parsed.hours()), taken);
        }
        for refused in [-1, 2161, i64::from(i32::MAX) + 1, i64::MIN] {
            assert!(WaitHours::try_from(refused).is_err(), "{refused}");
            assert!(serde_json::from_value::<WaitHours>(serde_json::json!(refused)).is_err(), "{refused}");
        }
        for refused in [serde_json::json!(1.5), serde_json::json!(72.0), serde_json::json!("72"), Value::Null] {
            assert!(serde_json::from_value::<WaitHours>(refused.clone()).is_err(), "{refused}");
        }
    }

    /// Raising a wait takes effect at once.
    #[test]
    fn raising_a_wait_takes_effect_now() {
        let mut wait = Wait::new(72);
        let change = wait.set(hours(168), at(15, 10));
        assert_eq!(
            change,
            WaitChange::Raised {
                from: 72,
                to: 168
            }
        );
        assert_eq!(wait, Wait::new(168));
        assert_eq!(wait.in_effect(at(15, 10)), 168);
    }

    /// Lowering a wait takes effect only once the old wait has passed: from 3
    /// days to none on December 15 at 10:00 stays 3 days until December 18
    /// at 10:00. Raising it again in between calls the lowering off.
    #[test]
    fn lowering_a_wait_takes_effect_after_the_old_wait() {
        let mut wait = Wait::new(72);
        let change = wait.set(hours(0), at(15, 10));
        assert_eq!(
            change,
            WaitChange::Lowered {
                from: 72,
                to: 0,
                takes_effect: at(18, 10),
            }
        );
        assert_eq!(wait.in_effect(at(15, 10)), 72);
        assert_eq!(wait.in_effect(at(18, 9)), 72);
        assert_eq!(wait.in_effect(at(18, 10)), 0);
        assert_eq!(wait.in_effect(at(25, 10)), 0);

        // The same lowering again keeps its time.
        let mut again = wait;
        assert_eq!(again.set(hours(0), at(16, 10)), WaitChange::Unchanged);
        assert_eq!(again.in_effect(at(18, 10)), 0);

        // Another lowering starts from the wait in effect when it's made.
        let mut lower = wait;
        assert_eq!(
            lower.set(hours(24), at(16, 10)),
            WaitChange::Lowered {
                from: 72,
                to: 24,
                takes_effect: at(19, 10),
            }
        );
        assert_eq!(lower.in_effect(at(18, 10)), 72);
        assert_eq!(lower.in_effect(at(19, 10)), 24);

        // Raising it, or setting it back, in between calls the lowering off.
        let mut raised = wait;
        assert_eq!(
            raised.set(hours(168), at(16, 10)),
            WaitChange::Raised {
                from: 72,
                to: 168
            }
        );
        assert_eq!(raised, Wait::new(168));
        let mut back = wait;
        assert_eq!(
            back.set(hours(72), at(16, 10)),
            WaitChange::LoweringCalledOff {
                lowered_to: 0,
                stays: 72
            }
        );
        assert_eq!(back, Wait::new(72));
        assert_eq!(back.in_effect(at(25, 10)), 72);

        // Once the lowering has taken effect, the wait is the lowered one, and
        // raising it is from there.
        let mut after = wait;
        assert_eq!(
            after.set(hours(24), at(19, 10)),
            WaitChange::Raised {
                from: 0,
                to: 24
            }
        );
        assert_eq!(after, Wait::new(24));
    }

    /// A request keeps the waits in effect when its wait starts, the helper
    /// wait included, and its end: a setting changed meanwhile, raised or
    /// lowered, moves neither (L4).
    #[test]
    fn a_request_keeps_its_wait() {
        let user = UserId::from(get_uuid());
        let mut waits = Waits::default();
        let mut request =
            RecoveryRequest::new(&user, RequestKind::Code, RequestState::Email, None, "203.0.113.7", at(15, 9));
        request.set_second_step(RequestSecondStep::NoTwoStep);
        assert!(request.apply(
            StateChange::Start {
                taken: waits.taken(at(15, 10)),
            },
            at(15, 10)
        ));
        assert_eq!(request.state(), Some(RequestState::Waiting));
        assert_eq!((request.started_at, request.ends_at), (Some(at(15, 10)), Some(at(18, 10))));
        assert_eq!(
            (request.code_wait_hours, request.second_step_wait_hours, request.helper_wait_hours),
            (Some(72), Some(168), Some(24))
        );

        waits.code.set(hours(720), at(16, 10));
        waits.helper.set(hours(0), at(16, 10));
        assert_eq!((request.ends_at, request.helper_wait_hours), (Some(at(18, 10)), Some(24)));
        // Its wait doesn't start again.
        let kept = request.clone();
        assert!(!request.apply(
            StateChange::Start {
                taken: waits.taken(at(16, 10)),
            },
            at(16, 10)
        ));
        assert_eq!(request.ends_at, kept.ends_at);

        // A lowering on its way when a request starts doesn't count yet.
        let mut lowered = Waits::default();
        lowered.code.set(hours(0), at(15, 10));
        assert_eq!(lowered.taken(at(16, 10)).code, 72);
        assert_eq!(lowered.taken(at(18, 10)).code, 0);
    }

    /// Each path's own wait, and the 7-day floor (M6), by the second step it
    /// passed (DESIGN.md, "Which paths wait at least 7 days and end with
    /// two-step login off").
    #[test]
    fn each_path_waits_as_its_row_says() {
        use RequestSecondStep::{Authenticator, NoTwoStep, NotCounted, SecurityKey};

        let taken = TakenWaits {
            code: 24,
            second_step: 48,
            helper: 1,
        };
        // The recovery code: with a second step that counts passed, or on an
        // account without two-step login, the code wait; with "I lost my
        // second step too" (L-k), or on an account with two-step login but
        // none that counts here, at least 7 days, or the code wait or the lost
        // second step's wait if longer.
        for step in [Authenticator, SecurityKey, NoTwoStep] {
            assert_eq!(path_hours(RequestKind::Code, step, taken), 24, "{step:?}");
        }
        assert_eq!(path_hours(RequestKind::Code, NotCounted, taken), FLOOR_HOURS);
        let long = TakenWaits {
            code: 720,
            ..taken
        };
        assert_eq!(path_hours(RequestKind::Code, NotCounted, long), 720);
        let lost_longer = TakenWaits {
            second_step: 336,
            ..taken
        };
        assert_eq!(path_hours(RequestKind::Code, NotCounted, lost_longer), 336);
        assert_eq!(path_hours(RequestKind::Code, SecurityKey, lost_longer), 24);
        // A helper (the second part): the helper wait with a security key or
        // passkey, or on an account without two-step login; at least 7 days
        // with an authenticator app's code (M4); otherwise 7 days or the lost
        // second step's wait, if longer.
        assert_eq!(path_hours(RequestKind::Helper, SecurityKey, taken), 1);
        assert_eq!(path_hours(RequestKind::Helper, NoTwoStep, taken), 1);
        assert_eq!(path_hours(RequestKind::Helper, Authenticator, taken), FLOOR_HOURS);
        assert_eq!(path_hours(RequestKind::Helper, NotCounted, taken), FLOOR_HOURS);
        let longer = TakenWaits {
            second_step: 336,
            helper: 720,
            ..taken
        };
        assert_eq!(path_hours(RequestKind::Helper, NotCounted, longer), 336);
        assert_eq!(path_hours(RequestKind::Helper, Authenticator, longer), 720);
        // A lost second step: its own wait, even under 7 days.
        assert_eq!(path_hours(RequestKind::SecondStep, NotCounted, taken), 48);
        // A reset from a device that still unlocks: the code wait, no floor.
        for step in [Authenticator, SecurityKey, NoTwoStep, NotCounted] {
            assert_eq!(path_hours(RequestKind::PinReset, step, taken), 24, "{step:?}");
        }
        // Deleting by the emailed link, and turning Strict off: 7 days,
        // whatever the settings.
        assert_eq!(path_hours(RequestKind::Delete, NoTwoStep, taken), DELETE_WAIT_HOURS);
        for step in [Authenticator, SecurityKey, NoTwoStep, NotCounted] {
            for kind in [RequestKind::StrictOff, RequestKind::PasskeyOnlyOff] {
                assert_eq!(path_hours(kind, step, taken), STRICT_OFF_WAIT_HOURS, "{kind:?} {step:?}");
                assert_eq!(path_hours(kind, step, long), 7 * 24, "{kind:?} {step:?}");
            }
        }
        // A wait of none is none.
        let none = TakenWaits {
            code: 0,
            second_step: 0,
            helper: 0,
        };
        assert_eq!(path_hours(RequestKind::Code, SecurityKey, none), 0);
        assert_eq!(path_hours(RequestKind::SecondStep, NotCounted, none), 0);

        // A request starts with none that counts until it's set, so a request
        // whose step is never set waits the longer wait.
        let user = UserId::from(get_uuid());
        let mut request =
            RecoveryRequest::new(&user, RequestKind::Code, RequestState::Email, None, "203.0.113.7", at(15, 10));
        assert_eq!(request.second_step(), Some(NotCounted));
        let mut set = request.clone();
        set.set_second_step(NoTwoStep);
        assert_eq!(set.second_step(), Some(NoTwoStep));
        let waits = TakenWaits {
            code: 72,
            second_step: 168,
            helper: 24,
        };
        assert!(request.apply(
            StateChange::Start {
                taken: waits
            },
            at(15, 10)
        ));
        assert!(set.apply(
            StateChange::Start {
                taken: waits
            },
            at(15, 10)
        ));
        assert_eq!(request.ends_at, Some(at(22, 10)));
        assert_eq!(set.ends_at, Some(at(18, 10)));
        for step in ["none", "not-counted", "authenticator", "security-key"] {
            assert_eq!(RequestSecondStep::parse(step).map(RequestSecondStep::as_str), Some(step));
        }
    }

    /// A reset from a device that still unlocks is saved only while the
    /// session that started it is alive: the same device of the same
    /// account, with the refresh token it had then.
    #[test]
    fn the_session_that_started_a_request() {
        let user = UserId::from(get_uuid());
        let device = Device::new(DeviceId::from(get_uuid()), user.clone(), "Pixel 9".to_owned(), 0);
        let request = RecoveryRequest::new(
            &user,
            RequestKind::PinReset,
            RequestState::Email,
            Some(&device),
            "203.0.113.7",
            at(15, 10),
        );
        assert!(request.started_by_session_of(&device));

        // The same device, signed out and in again: another refresh token.
        let signed_in_again = Device::new(device.uuid.clone(), user.clone(), "Pixel 9".to_owned(), 0);
        assert!(!request.started_by_session_of(&signed_in_again), "its session ended");
        let mut other = Device::new(DeviceId::from(get_uuid()), user.clone(), "Laptop".to_owned(), 7);
        other.refresh_token.clone_from(&device.refresh_token);
        assert!(!request.started_by_session_of(&other), "another device");
        let mut elsewhere = Device::new(device.uuid.clone(), UserId::from(get_uuid()), "Pixel 9".to_owned(), 0);
        elsewhere.refresh_token.clone_from(&device.refresh_token);
        assert!(!request.started_by_session_of(&elsewhere), "another account");
        let by_link =
            RecoveryRequest::new(&user, RequestKind::Delete, RequestState::Email, None, "203.0.113.7", at(15, 10));
        assert!(!by_link.started_by_session_of(&device), "no device started it");
    }

    fn waiting(ends_at: NaiveDateTime) -> RecoveryRequest {
        let user = UserId::from(get_uuid());
        let mut request =
            RecoveryRequest::new(&user, RequestKind::Code, RequestState::Email, None, "203.0.113.7", at(15, 9));
        request.set_second_step(RequestSecondStep::NoTwoStep);
        assert!(request.apply(
            StateChange::Start {
                taken: TakenWaits {
                    code: 0,
                    second_step: 0,
                    helper: 0,
                },
            },
            at(15, 10)
        ));
        request.ends_at = Some(ends_at);
        request
    }

    /// Release only after the end, Cancel of anything not ended, a released
    /// request included, and finishing only what's released.
    #[test]
    fn what_each_state_change_takes() {
        let mut request = waiting(at(18, 10));
        assert!(!request.apply(StateChange::Release, at(18, 9)), "not before its end");
        assert!(!request.apply(StateChange::Finish, at(18, 9)), "not before it's released");
        assert!(request.apply(StateChange::Release, at(18, 10)));
        assert_eq!((request.state(), request.released_at), (Some(RequestState::Released), Some(at(18, 10))));
        assert!(!request.apply(StateChange::Release, at(18, 11)), "released once");

        // A Cancel after the release still moves it to canceled, so it can't
        // finish.
        let mut canceled = request.clone();
        assert!(canceled.apply(
            StateChange::Cancel {
                by: "email".to_owned()
            },
            at(18, 11)
        ));
        assert_eq!(canceled.state(), Some(RequestState::Canceled));
        assert_eq!(canceled.canceled_by.as_deref(), Some("email"));
        assert!(!canceled.apply(StateChange::Finish, at(18, 12)));
        assert!(
            !canceled.apply(
                StateChange::Cancel {
                    by: "email".to_owned()
                },
                at(18, 12)
            ),
            "canceled once"
        );

        assert!(request.apply(StateChange::Finish, at(18, 12)));
        assert_eq!((request.state(), request.finished_at), (Some(RequestState::Done), Some(at(18, 12))));
        assert!(!request.apply(
            StateChange::Cancel {
                by: "email".to_owned()
            },
            at(18, 13)
        ));

        // Cancel before the wait starts too.
        let user = UserId::from(get_uuid());
        let mut early =
            RecoveryRequest::new(&user, RequestKind::Code, RequestState::Email, None, "203.0.113.7", at(15, 9));
        assert!(early.apply(
            StateChange::Cancel {
                by: "new-email".to_owned()
            },
            at(15, 10)
        ));
        assert!(!early.apply(
            StateChange::Start {
                taken: Waits::default().taken(at(15, 11)),
            },
            at(15, 11)
        ));

        for state in ["email", "second-step", "waiting", "released", "done", "canceled", "expired"] {
            assert_eq!(RequestState::parse(state).map(RequestState::as_str), Some(state));
        }
        for kind in ["code", "second-step", "helper", "pin-reset", "delete", "strict-off", "passkey-only-off"] {
            assert_eq!(RequestKind::parse(kind).map(RequestKind::as_str), Some(kind));
        }
        assert!(!RequestKind::StrictOff.is_way_back());
        assert!(!RequestKind::PasskeyOnlyOff.is_way_back());
        assert!(RequestKind::Delete.is_way_back());

        // A request an organization's policy started is canceled only by the
        // policy; a member's own, by anything.
        let user = UserId::from(get_uuid());
        let mut by_policy =
            RecoveryRequest::new(&user, RequestKind::StrictOff, RequestState::Waiting, None, "203.0.113.7", at(15, 9));
        assert!(!by_policy.cancel_refused("a-device"), "a member's own request");
        by_policy.started_by_policy = true;
        for by in [
            "a-device",
            CANCELED_BY_EMAIL_LINK,
            CANCELED_BY_PASSWORD_CHANGE,
            CANCELED_BY_KEY_CHANGE,
            CANCELED_BY_SIGN_OUT,
        ] {
            assert!(by_policy.cancel_refused(by), "{by}");
        }
        assert!(!by_policy.cancel_refused(CANCELED_BY_POLICY));
        assert_eq!(RequestState::parse("Waiting"), None);
    }
}

/// The tables on each database: every row kept and read back, gone with its
/// account; and Release and Cancel on a request's row lock, in either order.
#[cfg(test)]
mod database_tests {
    use std::time::Duration;

    use chrono::{Timelike, Utc};

    use super::*;
    use crate::db::{
        DbPool,
        models::{
            User,
            keykeeper_recovery_sign_ins::{NotMeToken, SignInHow, SignInRecord},
        },
        schema::users,
    };

    /// How long the other request takes to commit its change: far longer than
    /// a change takes, and far less than SQLite's busy timeout (5 seconds).
    const ANOTHER_CHANGE: Duration = Duration::from_millis(300);

    async fn person(email: &str, conn: &DbConn) -> User {
        let mut user = User::new(email, None);
        user.create(conn).await.unwrap();
        user
    }

    /// A request whose wait (of none) started and ended a minute ago, so a
    /// Release at any time the test reads after it takes it.
    fn ended_request(user: &User) -> RecoveryRequest {
        let now = Utc::now().naive_utc() - TimeDelta::minutes(1);
        let mut request =
            RecoveryRequest::new(&user.uuid, RequestKind::Code, RequestState::Email, None, "203.0.113.7", now);
        request.set_second_step(RequestSecondStep::NoTwoStep);
        assert!(request.apply(
            StateChange::Start {
                taken: TakenWaits {
                    code: 0,
                    second_step: 0,
                    helper: 0,
                },
            },
            now
        ));
        request
    }

    async fn state_of(id: &str, conn: &DbConn) -> Option<RequestState> {
        RecoveryRequest::find(id, conn).await.unwrap().and_then(|r| r.state())
    }

    async fn every_table_keeps_its_rows(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let ana = person("ana@example.test", &conn).await;
        let now = Utc::now().naive_utc().with_nanosecond(0).unwrap();

        let vectors: Value =
            serde_json::from_str(include_str!("../../keykeeper_recovery/vectors/recovery-code-v1.json")).unwrap();
        let code = &vectors["codes"][0];
        let kept =
            RecoveryCode::new(&ana.uuid, code["proofHash"].as_str().unwrap(), code["wrap"].as_str().unwrap(), now)
                .unwrap();
        kept.save(&conn).await.unwrap();
        let read = RecoveryCode::find(&ana.uuid, &conn).await.unwrap().expect("her code");
        assert_eq!(
            (read.proof_hash.as_str(), read.wrap.as_str(), read.created_at),
            (code["proofHash"].as_str().unwrap(), code["wrap"].as_str().unwrap(), now)
        );
        assert!(read.proof_matches(code["proof"].as_str().unwrap()));
        // A new code replaces it.
        let second = &vectors["codes"][1];
        RecoveryCode::new(&ana.uuid, second["proofHash"].as_str().unwrap(), second["wrap"].as_str().unwrap(), now)
            .unwrap()
            .save(&conn)
            .await
            .unwrap();
        let replaced = RecoveryCode::find(&ana.uuid, &conn).await.unwrap().expect("her new code");
        assert!(!replaced.proof_matches(code["proof"].as_str().unwrap()));
        assert!(replaced.proof_matches(second["proof"].as_str().unwrap()));

        assert_eq!(Waits::of(&ana.uuid, &conn).await.unwrap(), Waits::default());
        let mut waits = Waits::default();
        waits.code.set(WaitHours::try_from(0_i64).unwrap(), now);
        waits.helper.set(WaitHours::try_from(1_i64).unwrap(), now);
        waits.save(&ana.uuid, &conn).await.unwrap();
        assert_eq!(Waits::of(&ana.uuid, &conn).await.unwrap(), waits);
        waits.code.set(WaitHours::try_from(72_i64).unwrap(), now);
        waits.save(&ana.uuid, &conn).await.unwrap();
        assert_eq!(Waits::of(&ana.uuid, &conn).await.unwrap(), waits);

        let device = Device::new(DeviceId::from(get_uuid()), ana.uuid.clone(), "Firefox".to_owned(), 10);
        let mut request = RecoveryRequest::new(
            &ana.uuid,
            RequestKind::PinReset,
            RequestState::Email,
            Some(&device),
            "203.0.113.7",
            now,
        );
        let token = request.new_token();
        let cancel = request.new_cancel_token();
        request.new_password = Some(
            serde_json::to_string(&NewPassword {
                password_hash: "aGFzaA==".to_owned(),
                salt: "c2FsdA==".to_owned(),
                password_iterations: 600_000,
                key: "2.a2V5|a2V5|a2V5".to_owned(),
                kdf_type: 1,
                kdf_iterations: 6,
                kdf_memory: Some(64),
                kdf_parallelism: Some(4),
            })
            .unwrap(),
        );
        request.insert(&conn).await.unwrap();
        let read = RecoveryRequest::find(&request.uuid, &conn).await.unwrap().expect("her request");
        assert!(read.token_matches(&token));
        assert!(!read.token_matches(&cancel));
        assert_eq!(read.device_uuid.as_ref(), Some(&device.uuid));
        assert_eq!((read.device_type, read.device_name.as_deref()), (Some(10), Some("Firefox")));
        assert_eq!(read.new_password, request.new_password);
        assert_eq!(RecoveryRequest::find_by_user(&ana.uuid, &conn).await.unwrap().len(), 1);

        let (session, session_token) = RecoverySession::new(&request.uuid, now);
        session.insert(&conn).await.unwrap();
        let found = RecoverySession::find(&session_token, now, &conn).await.unwrap().expect("the session");
        assert_eq!(found.challenge, session.challenge);
        assert!(thirty_two_bytes(&found.challenge).is_some(), "32 random bytes");
        let (other_session, _) = RecoverySession::new(&request.uuid, now);
        assert_ne!(other_session.challenge, session.challenge, "each session has its own challenge");
        assert!(RecoverySession::find(&token, now, &conn).await.unwrap().is_none());
        assert!(
            RecoverySession::find(&session_token, session.expires_at, &conn).await.unwrap().is_none(),
            "it ends after 15 minutes"
        );

        let record = SignInRecord::new(&ana.uuid, &device, SignInHow::Password, "203.0.113.7", now);
        record.insert(&conn).await.unwrap();
        let (not_me, not_me_token) = NotMeToken::new(&record, now);
        not_me.insert(&conn).await.unwrap();
        assert_eq!(SignInRecord::find_by_user(&ana.uuid, &conn).await.unwrap().len(), 1);
        assert!(NotMeToken::find(&not_me_token, now, &conn).await.unwrap().is_some());

        let mut account = AccountRecovery::new(&ana.uuid);
        account.must_change_password = true;
        account.server_sent_email = Some(false);
        account.save(&conn).await.unwrap();
        assert_eq!(AccountRecovery::find(&ana.uuid, &conn).await.unwrap(), Some(account));

        // Deleting the account deletes all of it.
        let id = ana.uuid.clone();
        conn.run(move |conn| diesel::delete(users::table.filter(users::uuid.eq(id))).execute(conn)).await.unwrap();
        assert!(RecoveryCode::find(&ana.uuid, &conn).await.unwrap().is_none());
        assert_eq!(Waits::of(&ana.uuid, &conn).await.unwrap(), Waits::default());
        assert!(RecoveryRequest::find(&request.uuid, &conn).await.unwrap().is_none());
        assert!(RecoverySession::find(&session_token, now, &conn).await.unwrap().is_none());
        assert!(SignInRecord::find_by_user(&ana.uuid, &conn).await.unwrap().is_empty());
        assert!(NotMeToken::find(&not_me_token, now, &conn).await.unwrap().is_none());
        assert!(AccountRecovery::find(&ana.uuid, &conn).await.unwrap().is_none());
    }

    crate::on_each_database!(every_table, 1, every_table_keeps_its_rows);

    /// One after the other: a Cancel and then a Release finds it canceled;
    /// a Release and then a Cancel still cancels it, and it can't finish.
    async fn release_and_cancel_one_after_the_other(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let ana = person("ana@example.test", &conn).await;
        let now = Utc::now().naive_utc();

        let first = ended_request(&ana);
        first.insert(&conn).await.unwrap();
        let cancel = StateChange::Cancel {
            by: "email".to_owned(),
        };
        assert!(matches!(
            RecoveryRequest::change_state(&first.uuid, cancel.clone(), now, &conn).await.unwrap(),
            StateChanged::Changed(_)
        ));
        match RecoveryRequest::change_state(&first.uuid, StateChange::Release, now, &conn).await.unwrap() {
            StateChanged::Refused(found) => assert_eq!(found.state(), Some(RequestState::Canceled)),
            other => panic!("a canceled request was released: {other:?}"),
        }
        assert_eq!(state_of(&first.uuid, &conn).await, Some(RequestState::Canceled));

        let second = ended_request(&ana);
        second.insert(&conn).await.unwrap();
        assert!(matches!(
            RecoveryRequest::change_state(&second.uuid, StateChange::Release, now, &conn).await.unwrap(),
            StateChanged::Changed(_)
        ));
        assert!(matches!(
            RecoveryRequest::change_state(&second.uuid, cancel, now, &conn).await.unwrap(),
            StateChanged::Changed(_)
        ));
        match RecoveryRequest::change_state(&second.uuid, StateChange::Finish, now, &conn).await.unwrap() {
            StateChanged::Refused(found) => {
                assert_eq!(found.state(), Some(RequestState::Canceled));
                assert!(found.released_at.is_some(), "it was released before it was canceled");
            }
            other => panic!("a canceled request finished: {other:?}"),
        }

        assert!(matches!(
            RecoveryRequest::change_state(&get_uuid(), StateChange::Release, now, &conn).await.unwrap(),
            StateChanged::Gone
        ));
    }

    crate::on_each_database!(one_after_the_other, 1, release_and_cancel_one_after_the_other);

    /// At once: one change holds the row's lock and hasn't committed when the
    /// other comes. The second waits for the first and sees its result,
    /// whichever comes first.
    async fn release_and_cancel_at_once(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let ana = person("ana@example.test", &conn).await;
        let now = Utc::now().naive_utc();
        let cancel = StateChange::Cancel {
            by: "a-device".to_owned(),
        };

        // A Cancel first: the Release waits for it, and finds it canceled.
        let request = ended_request(&ana);
        request.insert(&conn).await.unwrap();
        let other = pool.another_request().await;
        assert!(matches!(
            RecoveryRequest::change_state(&request.uuid, cancel.clone(), now, &other).await.unwrap(),
            StateChanged::Changed(_)
        ));
        let committed = other.commit_after(ANOTHER_CHANGE);
        let released = RecoveryRequest::change_state(&request.uuid, StateChange::Release, now, &conn).await.unwrap();
        committed.await.unwrap();
        match released {
            StateChanged::Refused(found) => assert_eq!(found.state(), Some(RequestState::Canceled)),
            other => panic!("released while a Cancel held the row: {other:?}"),
        }
        assert_eq!(state_of(&request.uuid, &conn).await, Some(RequestState::Canceled));

        // A Release first: the Cancel waits for it, and cancels the released
        // request, which then can't finish.
        let request = ended_request(&ana);
        request.insert(&conn).await.unwrap();
        let other = pool.another_request().await;
        assert!(matches!(
            RecoveryRequest::change_state(&request.uuid, StateChange::Release, now, &other).await.unwrap(),
            StateChanged::Changed(_)
        ));
        let committed = other.commit_after(ANOTHER_CHANGE);
        let canceled = RecoveryRequest::change_state(&request.uuid, cancel, now, &conn).await.unwrap();
        committed.await.unwrap();
        match canceled {
            StateChanged::Changed(saved) => {
                assert_eq!(saved.state(), Some(RequestState::Canceled));
                assert!(saved.released_at.is_some(), "the Cancel saw the release");
            }
            other => panic!("a Cancel after a release didn't cancel it: {other:?}"),
        }
        assert!(matches!(
            RecoveryRequest::change_state(&request.uuid, StateChange::Finish, now, &conn).await.unwrap(),
            StateChanged::Refused(_)
        ));
    }

    crate::on_each_database!(at_once, 2, release_and_cancel_at_once);

    /// Signing a device out cancels every request it started that hasn't
    /// ended, and no other.
    async fn signing_a_device_out_cancels_what_it_started(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let ana = person("ana@example.test", &conn).await;
        let now = Utc::now().naive_utc();
        let laptop = Device::new(DeviceId::from(get_uuid()), ana.uuid.clone(), "Laptop".to_owned(), 7);
        let phone = Device::new(DeviceId::from(get_uuid()), ana.uuid.clone(), "Phone".to_owned(), 0);
        let mut started = Vec::new();
        for (device, state) in [
            (&laptop, RequestState::Waiting),
            (&laptop, RequestState::Released),
            (&laptop, RequestState::Done),
            (&phone, RequestState::Waiting),
        ] {
            let request =
                RecoveryRequest::new(&ana.uuid, RequestKind::PinReset, state, Some(device), "203.0.113.7", now);
            request.insert(&conn).await.unwrap();
            started.push(request.uuid);
        }

        let canceled = RecoveryRequest::cancel_started_by(&ana.uuid, &laptop.uuid, CANCELED_BY_SIGN_OUT, now, &conn)
            .await
            .unwrap();
        let mut canceled: Vec<String> = canceled.into_iter().map(|request| request.uuid).collect();
        canceled.sort();
        let mut expected = vec![started[0].clone(), started[1].clone()];
        expected.sort();
        assert_eq!(canceled, expected);
        assert_eq!(state_of(&started[0], &conn).await, Some(RequestState::Canceled));
        assert_eq!(state_of(&started[1], &conn).await, Some(RequestState::Canceled));
        assert_eq!(state_of(&started[2], &conn).await, Some(RequestState::Done));
        assert_eq!(state_of(&started[3], &conn).await, Some(RequestState::Waiting));
        let found = RecoveryRequest::find(&started[0], &conn).await.unwrap().expect("the laptop's request");
        assert_eq!(found.canceled_by.as_deref(), Some(CANCELED_BY_SIGN_OUT));

        // Again: nothing left to cancel.
        assert!(
            RecoveryRequest::cancel_started_by(&ana.uuid, &laptop.uuid, CANCELED_BY_SIGN_OUT, now, &conn)
                .await
                .unwrap()
                .is_empty()
        );
    }

    crate::on_each_database!(signing_out, 1, signing_a_device_out_cancels_what_it_started);

    async fn take(
        conn: &DbConn,
        user: &User,
        device: &DeviceId,
        purpose: ChallengePurpose,
        value: &str,
        at: NaiveDateTime,
    ) -> bool {
        RecoveryChallenge::take(&user.uuid, device, purpose, value, at, conn).await.unwrap()
    }

    /// A challenge is taken once, only by the account's device that asked
    /// for it, for its purpose, and only for 5 minutes.
    async fn a_challenge_is_taken_once(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let ana = person("ana@example.test", &conn).await;
        let ben = person("ben@example.test", &conn).await;
        let now = Utc::now().naive_utc();
        let (laptop, phone) = (DeviceId::from(get_uuid()), DeviceId::from(get_uuid()));
        let register = ChallengePurpose::Register;

        let challenge = RecoveryChallenge::new(&ana.uuid, &laptop, register, now);
        assert!(thirty_two_bytes(&challenge.challenge).is_some(), "32 random bytes");
        challenge.insert(&conn).await.unwrap();
        let value = challenge.challenge.clone();
        assert!(!take(&conn, &ben, &laptop, register, &value, now).await, "another account");
        assert!(!take(&conn, &ana, &phone, register, &value, now).await, "another device");
        assert!(!take(&conn, &ana, &laptop, ChallengePurpose::WithoutCurrent, &value, now).await, "another purpose");
        assert!(!take(&conn, &ana, &laptop, register, "AAAA", now).await, "another challenge");
        assert!(take(&conn, &ana, &laptop, register, &value, now).await);
        assert!(!take(&conn, &ana, &laptop, register, &value, now).await, "used once");

        let late = RecoveryChallenge::new(&ana.uuid, &laptop, register, now);
        late.insert(&conn).await.unwrap();
        assert!(!take(&conn, &ana, &laptop, register, &late.challenge, late.expires_at).await, "good for 5 minutes");
        assert_eq!(late.expires_at, now + TimeDelta::minutes(CHALLENGE_MINUTES));
        RecoveryChallenge::delete_expired(late.expires_at, &conn).await.unwrap();
        assert!(!take(&conn, &ana, &laptop, register, &late.challenge, now).await, "deleted once it ran out");
    }

    crate::on_each_database!(challenges, 1, a_challenge_is_taken_once);

    /// Strict (D54): read as it's kept, off for an account that never set
    /// it; and while it's on, every way back is refused at its start, its
    /// release, and its finish, Cancel still works, and turning Strict off is
    /// a request of its own that isn't refused.
    async fn strict_holds_every_way_back(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let ana = person("ana@example.test", &conn).await;
        let now = Utc::now().naive_utc();

        assert_eq!(Strict::of(&ana.uuid, &conn).await.unwrap(), Strict::default());
        let mut account = AccountRecovery::new(&ana.uuid);
        account.signing_key = Some("key".to_owned());
        account.save(&conn).await.unwrap();
        assert!(!Strict::of(&ana.uuid, &conn).await.unwrap().on);

        // Requests at each step, made before Strict was turned on.
        let starting = {
            let mut request =
                RecoveryRequest::new(&ana.uuid, RequestKind::Code, RequestState::Email, None, "203.0.113.7", now);
            request.set_second_step(RequestSecondStep::NoTwoStep);
            request
        };
        let ended = ended_request(&ana);
        let released = {
            let mut request = ended_request(&ana);
            assert!(request.apply(StateChange::Release, now));
            request
        };
        let canceled_later = ended_request(&ana);
        for request in [&starting, &ended, &released, &canceled_later] {
            request.insert(&conn).await.unwrap();
        }

        account.strict = true;
        account.strict_passkey_only = true;
        account.save(&conn).await.unwrap();
        assert_eq!(
            Strict::of(&ana.uuid, &conn).await.unwrap(),
            Strict {
                on: true,
                passkey_only: true
            }
        );
        let read = AccountRecovery::find(&ana.uuid, &conn).await.unwrap().expect("her row");
        assert_eq!((read.strict, read.strict_passkey_only, read.signing_key.as_deref()), (true, true, Some("key")));

        let taken = Waits::default().taken(now);
        for (request, change) in [
            (
                &starting,
                StateChange::Start {
                    taken,
                },
            ),
            (&ended, StateChange::Release),
            (&released, StateChange::Finish),
        ] {
            let was = request.state();
            match RecoveryRequest::change_state(&request.uuid, change.clone(), now, &conn).await.unwrap() {
                StateChanged::Strict(found) => assert_eq!(found.state(), was),
                other => panic!("{change:?} went on under Strict: {other:?}"),
            }
            assert_eq!(state_of(&request.uuid, &conn).await, was, "{change:?}");
        }
        assert!(matches!(
            RecoveryRequest::change_state(
                &canceled_later.uuid,
                StateChange::Cancel {
                    by: "a-device".to_owned()
                },
                now,
                &conn
            )
            .await
            .unwrap(),
            StateChanged::Changed(_)
        ));

        // Turning Strict off is a request of its own, which waits 7 days.
        let off =
            RecoveryRequest::new(&ana.uuid, RequestKind::StrictOff, RequestState::Email, None, "203.0.113.7", now);
        off.insert(&conn).await.unwrap();
        match RecoveryRequest::change_state(
            &off.uuid,
            StateChange::Start {
                taken,
            },
            now,
            &conn,
        )
        .await
        .unwrap()
        {
            StateChanged::Changed(started) => {
                assert_eq!(started.ends_at, Some(now + TimeDelta::hours(i64::from(STRICT_OFF_WAIT_HOURS))));
            }
            other => panic!("turning Strict off was refused: {other:?}"),
        }

        // With Strict off again, a way back goes on.
        account.strict = false;
        account.strict_passkey_only = false;
        account.save(&conn).await.unwrap();
        assert!(matches!(
            RecoveryRequest::change_state(&ended.uuid, StateChange::Release, now, &conn).await.unwrap(),
            StateChanged::Changed(_)
        ));
    }

    crate::on_each_database!(strict, 1, strict_holds_every_way_back);

    /// Turning off Strict's passkey tick is a request of its own, which
    /// Strict doesn't refuse and which waits 7 days, and the member cancels
    /// it as any other. One an organization's policy started is kept as
    /// started by it, and only the policy cancels it: a member's Cancel, from
    /// a device or the email's link, and the changes that cancel every
    /// request (a new master password, say) are refused.
    async fn policy_requests_and_the_passkey_tick(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let ana = person("ana@example.test", &conn).await;
        let now = Utc::now().naive_utc();
        let mut account = AccountRecovery::new(&ana.uuid);
        account.strict = true;
        account.strict_passkey_only = true;
        account.save(&conn).await.unwrap();
        let taken = Waits::default().taken(now);
        let cancel = |by: &str| StateChange::Cancel {
            by: by.to_owned(),
        };

        let tick =
            RecoveryRequest::new(&ana.uuid, RequestKind::PasskeyOnlyOff, RequestState::Email, None, "203.0.113.7", now);
        tick.insert(&conn).await.unwrap();
        match RecoveryRequest::change_state(
            &tick.uuid,
            StateChange::Start {
                taken,
            },
            now,
            &conn,
        )
        .await
        .unwrap()
        {
            StateChanged::Changed(started) => {
                assert_eq!(started.ends_at, Some(now + TimeDelta::hours(i64::from(STRICT_OFF_WAIT_HOURS))));
                assert!(!started.started_by_policy);
            }
            other => panic!("turning off the passkey tick was refused: {other:?}"),
        }
        assert!(matches!(
            RecoveryRequest::change_state(&tick.uuid, cancel("a-device"), now, &conn).await.unwrap(),
            StateChanged::Changed(_)
        ));

        let mut forced =
            RecoveryRequest::new(&ana.uuid, RequestKind::StrictOff, RequestState::Email, None, "203.0.113.7", now);
        forced.started_by_policy = true;
        forced.insert(&conn).await.unwrap();
        let kept = RecoveryRequest::find(&forced.uuid, &conn).await.unwrap().expect("the policy's request");
        assert!(kept.started_by_policy);
        assert!(matches!(
            RecoveryRequest::change_state(
                &forced.uuid,
                StateChange::Start {
                    taken
                },
                now,
                &conn
            )
            .await
            .unwrap(),
            StateChanged::Changed(_)
        ));
        for by in ["a-device", CANCELED_BY_EMAIL_LINK, CANCELED_BY_PASSWORD_CHANGE, CANCELED_BY_SIGN_OUT] {
            match RecoveryRequest::change_state(&forced.uuid, cancel(by), now, &conn).await.unwrap() {
                StateChanged::ByPolicy(found) => assert_eq!(found.state(), Some(RequestState::Waiting), "{by}"),
                other => panic!("{by} canceled a policy's request: {other:?}"),
            }
            assert_eq!(state_of(&forced.uuid, &conn).await, Some(RequestState::Waiting), "{by}");
        }
        assert!(matches!(
            RecoveryRequest::change_state(&forced.uuid, cancel(CANCELED_BY_POLICY), now, &conn).await.unwrap(),
            StateChanged::Changed(_)
        ));
        assert_eq!(state_of(&forced.uuid, &conn).await, Some(RequestState::Canceled));
    }

    crate::on_each_database!(policy_and_passkey_tick, 1, policy_requests_and_the_passkey_tick);
}
