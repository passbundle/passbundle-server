// Keykeeper: a new master password from a device that still unlocks
// (DESIGN.md, "A device that still unlocks", D47.5, in the meta repo), as the
// server keeps it: a request of kind `pin-reset` (keykeeper_recovery.rs) that
// waits the recovery code's wait with the new values, and the steps that
// check it, start it, and save it at its end. Who may ask, and what's
// answered and told, is src/api/core/keykeeper_unlocked_reset.rs.
//
// The new values are what a password change would save: the server's own hash
// of the hash the device sent, and the user key under the new master key,
// which the server can't open. They're thrown away with the request when it's
// canceled, and cleared when it's saved.
//
// Every step here holds the account's locks in the order
// keykeeper_recovery_steps.rs takes them (its requests, then its row), and a
// refused step changes nothing, but for a wrong code by email, which spends a
// try.

use chrono::{NaiveDateTime, TimeDelta};
use data_encoding::BASE64;
use diesel::prelude::*;

use crate::{
    api::ApiResult,
    crypto::ct_eq,
    db::{
        DbConn, DbConnInner,
        keykeeper_schema::{keykeeper_recovery_challenges, keykeeper_recovery_requests},
        schema::users,
    },
    error::MapResult,
    util::get_uuid,
};

use super::{
    Credentials, DeviceId, SignedIn, User, UserId,
    keykeeper_recovery::{
        AccountRecovery, CANCELED_BY_PASSWORD_CHANGE, CANCELED_BY_SIGN_OUT, ChallengePurpose, NewPassword,
        RecoveryChallenge, RecoveryRequest, RequestKind, RequestSecondStep, RequestState, StateChange, StateChanged,
        Strict,
    },
    keykeeper_recovery_sign_ins::DeviceSession,
    keykeeper_recovery_steps::{
        EMAIL_CODE_MINUTES, MAX_EMAIL_CODE_SENDS, MAX_EMAIL_CODE_TRIES, Started, cancel_open, end_other_ways_in,
        open_requests,
    },
    keykeeper_stale_saves::write_account,
};

/// How long, in seconds, the scheduled job leaves a reset with a wait of none
/// to the route that started it (`ended_resets`): long past any route's own
/// save, which comes right after the start.
const NO_WAIT_LEFT_TO_ITS_ROUTE: i64 = 60;

/// The session a reset comes from, and what it shows: each read again under
/// the account's locks by every step.
#[derive(Clone)]
pub struct ResetAsk {
    pub signed_in: SignedIn,
    pub device: DeviceId,
    /// The session it comes from: the hash its access token names, which is
    /// the SHA-256 of its sign-in's refresh token (keykeeper_device_sessions).
    pub session_hash: String,
    /// The request the device's challenge made.
    pub request: String,
    /// The challenge its signature was over.
    pub challenge: String,
    /// The SHA-256 of the code by email it sent. None on a server that sends
    /// none.
    pub code_hash: Option<String>,
}

/// Why a reset wasn't taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResetRefused {
    /// The account is set to Strict (D54).
    Strict,
    /// The session ended: the account's key or password changed, or the
    /// device was signed out.
    SessionEnded,
    /// There's no request waiting for these steps: none was asked for, or it
    /// ended.
    NotAsked,
    /// The challenge wasn't given to this device, ran out, or was used.
    Challenge,
    /// It isn't the code by email: one try is spent.
    WrongCode,
    /// The code ran out, or out of tries.
    CodeSpent,
    /// Another reset of the account's is waiting.
    AlreadyWaiting,
    /// As many requests as may wait at once already do.
    TooMany,
}

/// What came of asking for a reset's code by email.
#[allow(clippy::large_enum_variant, reason = "One at a time, and read at once")]
#[derive(Debug)]
pub enum ResetCode {
    /// A new code is kept, to be sent.
    New(RecoveryRequest),
    /// The last one sent still works.
    StillGood(RecoveryRequest),
    /// Three were sent.
    TooMany,
    /// Codes were typed wrong five times: another code doesn't bring more
    /// tries.
    TriesUsed,
    /// The request ended.
    Gone,
}

/// What came of saving a reset whose wait ended.
#[allow(clippy::large_enum_variant, reason = "One at a time, and read at once")]
#[derive(Debug)]
pub enum ResetSaved {
    /// Saved, with the account's other requests it canceled.
    Saved {
        canceled: Vec<RecoveryRequest>,
    },
    /// The device that started it has no session any more, so it's canceled
    /// (M1).
    Canceled(RecoveryRequest),
    /// The account is set to Strict, so it ended and its values are gone.
    Strict,
    /// Its wait hasn't ended, or it was canceled or saved meanwhile.
    Refused,
}

impl NewPassword {
    /// `user` with the new master password, its user key wrap, and its KDF
    /// settings, and a new security stamp, which ends every session as it's
    /// saved. None if what was kept can't be read.
    fn onto(self, mut user: User) -> Option<User> {
        user.password_hash = BASE64.decode(self.password_hash.as_bytes()).ok()?;
        user.salt = BASE64.decode(self.salt.as_bytes()).ok()?;
        user.password_iterations = self.password_iterations;
        user.akey = self.key;
        (user.client_kdf_type, user.client_kdf_iter) = (self.kdf_type, self.kdf_iterations);
        (user.client_kdf_memory, user.client_kdf_parallelism) = (self.kdf_memory, self.kdf_parallelism);
        user.password_hint = None;
        user.stamp_exception = None;
        user.security_stamp = get_uuid();
        Some(user)
    }
}

/// Whether the account has a reset waiting, from any of its devices, in the
/// caller's transaction. One at a time, so which new master password takes
/// effect is never a question of which started first.
fn reset_waiting(user: &UserId, conn: &mut DbConnInner) -> QueryResult<bool> {
    let resets = |r: &RecoveryRequest| {
        r.kind() == Some(RequestKind::PinReset)
            && matches!(r.state(), Some(RequestState::Waiting | RequestState::Released))
    };
    Ok(open_requests(user, conn)?.iter().any(resets))
}

impl ResetAsk {
    /// Its request, if everything it shows holds at `now`, in the caller's
    /// transaction, which holds the account's locks. Strict and the session
    /// first, then the code by email (H-D's second step is checked between
    /// this and the same check again when the wait starts).
    fn check(&self, now: NaiveDateTime, conn: &mut DbConnInner) -> QueryResult<Result<RecoveryRequest, ResetRefused>> {
        let user = &self.signed_in.user;
        if Strict::read(user, conn)?.on {
            return Ok(Err(ResetRefused::Strict));
        }
        let stamp =
            users::table.filter(users::uuid.eq(user)).select(users::security_stamp).first::<String>(conn).optional()?;
        if stamp.as_deref() != Some(self.signed_in.stamp.as_str())
            || !DeviceSession::live_in(user, &self.device, &self.session_hash, now, conn)?
        {
            return Ok(Err(ResetRefused::SessionEnded));
        }
        if reset_waiting(user, conn)? {
            return Ok(Err(ResetRefused::AlreadyWaiting));
        }
        let asked = |r: &RecoveryRequest| {
            r.user_uuid == *user
                && r.kind() == Some(RequestKind::PinReset)
                && r.state() == Some(RequestState::SecondStep)
                && r.device_uuid.as_ref() == Some(&self.device)
                && !r.unstarted_too_long(now)
        };
        let Some(mut row) = RecoveryRequest::read(&self.request, conn)?.filter(asked) else {
            return Ok(Err(ResetRefused::NotAsked));
        };
        let challenge = keykeeper_recovery_challenges::table
            .filter(keykeeper_recovery_challenges::challenge.eq(&self.challenge))
            .filter(keykeeper_recovery_challenges::user_uuid.eq(user))
            .filter(keykeeper_recovery_challenges::device_uuid.eq(&self.device))
            .filter(keykeeper_recovery_challenges::purpose.eq(ChallengePurpose::WithoutCurrent.as_str()))
            .filter(keykeeper_recovery_challenges::expires_at.gt(now))
            .count()
            .get_result::<i64>(conn)?;
        if challenge != 1 {
            return Ok(Err(ResetRefused::Challenge));
        }
        if let Some(sent) = &self.code_hash {
            let (Some(kept), Some(good_until)) = (&row.email_code_hash, row.email_code_expires_at) else {
                return Ok(Err(ResetRefused::CodeSpent));
            };
            if good_until <= now || row.email_code_tries >= MAX_EMAIL_CODE_TRIES {
                return Ok(Err(ResetRefused::CodeSpent));
            }
            if !ct_eq(kept, sent) {
                row.email_code_tries += 1;
                row.write(conn)?;
                return Ok(Err(ResetRefused::WrongCode));
            }
        }
        Ok(Ok(row))
    }
}

/// The steps of a reset.
impl RecoveryRequest {
    /// Whether the account has a reset waiting already.
    pub async fn has_reset_waiting(user: &UserId, conn: &DbConn) -> ApiResult<bool> {
        let user = user.clone();
        conn.run(move |conn| reset_waiting(&user, conn)).await.map_res("Error reading recovery requests")
    }

    /// The request `device` is being asked the steps of, if it has one.
    pub async fn reset_asked(
        user: &UserId,
        device: &DeviceId,
        now: NaiveDateTime,
        conn: &DbConn,
    ) -> ApiResult<Option<Self>> {
        let (user, device) = (user.clone(), device.clone());
        let open = conn.run(move |conn| open_requests(&user, conn)).await.map_res("Error reading recovery requests")?;
        Ok(open.into_iter().find(|r| {
            r.kind() == Some(RequestKind::PinReset)
                && r.state() == Some(RequestState::SecondStep)
                && r.device_uuid.as_ref() == Some(&device)
                && !r.unstarted_too_long(now)
        }))
    }

    /// Whether asking for a reset's code by email, or `another`, would send
    /// one: none was sent, the last one ran out, or another was asked for;
    /// and three weren't sent already, nor five wrong codes typed. What the
    /// limit on codes by email counts (`reset_code` decides again, under the
    /// lock).
    pub fn reset_code_sends(&self, another: bool, now: NaiveDateTime) -> bool {
        let good = self.email_code_hash.is_some() && self.email_code_expires_at.is_some_and(|until| until > now);
        (another || !good)
            && self.email_code_sends < MAX_EMAIL_CODE_SENDS
            && self.email_code_tries < MAX_EMAIL_CODE_TRIES
    }

    /// A code by email for a reset, kept as `code_hash`, where one is needed:
    /// none was sent, the last one can't be used any more, or the person asked
    /// for `another`. At most three for one request, and five wrong codes in
    /// all: another code goes on counting the tries the last one had, as for
    /// recovery.
    pub async fn reset_code(
        id: &str,
        code_hash: String,
        another: bool,
        now: NaiveDateTime,
        conn: &DbConn,
    ) -> ApiResult<ResetCode> {
        let asked = Self::locked(id, conn, move |mut row, conn| {
            if row.kind() != Some(RequestKind::PinReset)
                || row.state() != Some(RequestState::SecondStep)
                || row.unstarted_too_long(now)
            {
                return Ok(ResetCode::Gone);
            }
            if row.email_code_tries >= MAX_EMAIL_CODE_TRIES {
                return Ok(ResetCode::TriesUsed);
            }
            let good = row.email_code_hash.is_some() && row.email_code_expires_at.is_some_and(|until| until > now);
            if good && !another {
                return Ok(ResetCode::StillGood(row));
            }
            if row.email_code_sends >= MAX_EMAIL_CODE_SENDS {
                return Ok(ResetCode::TooMany);
            }
            row.email_code_hash = Some(code_hash);
            row.email_code_expires_at = Some(now + TimeDelta::minutes(EMAIL_CODE_MINUTES));
            row.email_code_sends += 1;
            row.write(conn)?;
            Ok(ResetCode::New(row))
        });
        Ok(asked.await?.unwrap_or(ResetCode::Gone))
    }

    /// Whether a reset could start now, spending nothing but a try for a wrong
    /// code by email: asked before its second step, so a code from an
    /// authenticator app isn't used up by a request that's refused anyway.
    pub async fn check_reset(
        ask: &ResetAsk,
        now: NaiveDateTime,
        conn: &DbConn,
    ) -> ApiResult<Result<Self, ResetRefused>> {
        let ask = ask.clone();
        let user = ask.signed_in.user.clone();
        Self::account_locked(&user, conn, move |conn| ask.check(now, conn)).await
    }

    /// Starts a reset's wait, with its new values: everything it shows checked
    /// again, its challenge taken, and the account's recovery code wait as it
    /// is now, in one transaction. Only this session can have it saved at its
    /// end.
    pub async fn start_reset(
        ask: &ResetAsk,
        second_step: RequestSecondStep,
        values: &NewPassword,
        cancel_token_hash: String,
        now: NaiveDateTime,
        conn: &DbConn,
    ) -> ApiResult<Result<Self, ResetRefused>> {
        let ask = ask.clone();
        let user = ask.signed_in.user.clone();
        let Ok(values) = serde_json::to_string(values) else {
            err!("The new master password couldn't be kept. Try again.")
        };
        Self::account_locked(&user, conn, move |conn| {
            let mut row = match ask.check(now, conn)? {
                Ok(row) => row,
                Err(refused) => return Ok(Err(refused)),
            };
            row.set_second_step(second_step);
            row.device_session_hash = Some(ask.session_hash.clone());
            row.new_password = Some(values);
            let started = match row.start_locked(cancel_token_hash, now, conn)? {
                Started::Waiting(request) => request,
                Started::Strict => return Ok(Err(ResetRefused::Strict)),
                Started::TooMany => return Ok(Err(ResetRefused::TooMany)),
                Started::Gone => return Ok(Err(ResetRefused::NotAsked)),
            };
            let purpose = ChallengePurpose::WithoutCurrent;
            if RecoveryChallenge::take_in(&ask.signed_in.user, &ask.device, purpose, &ask.challenge, now, conn)? {
                Ok(Ok(started))
            } else {
                // Checked under these locks just now, so it can't be gone;
                // if it were, all of this is undone.
                Err(diesel::result::Error::NotFound)
            }
        })
        .await
    }

    /// Whether the session that started it is still alive at `now`: the
    /// device is still the account's, that sign-in session is still kept,
    /// which signing the device out or ending the account's sessions takes
    /// away (another sign-in on the device leaves it), and the device was used
    /// recently enough that it hasn't run out.
    fn session_alive(&self, now: NaiveDateTime, conn: &mut DbConnInner) -> QueryResult<bool> {
        let (Some(device), Some(session)) = (&self.device_uuid, &self.device_session_hash) else {
            return Ok(false);
        };
        DeviceSession::live_in(&self.user_uuid, device, session, now, conn)
    }

    /// Whether a reset is saved if it's saved at `now`, without changing
    /// anything: what the "changed" notices go out on, while the person's
    /// sessions still exist. `save_reset` checks all of it again.
    pub async fn may_save_reset(&self, now: NaiveDateTime, conn: &DbConn) -> ApiResult<bool> {
        let id = self.uuid.clone();
        Self::account_locked(&self.user_uuid, conn, move |conn| {
            let Some(row) = Self::read(&id, conn)? else {
                return Ok(false);
            };
            Ok(row.kind() == Some(RequestKind::PinReset)
                && row.state() == Some(RequestState::Waiting)
                && row.ends_at.is_some_and(|end| end <= now)
                && !Strict::read(&row.user_uuid, conn)?.on
                && row.session_alive(now, conn)?)
        })
        .await
    }

    /// Saves a reset once its wait has ended, as a password change saves a new
    /// master password: the request released and done, through the same state
    /// changes Release and Cancel use, the account's new values with a new
    /// security stamp and the end of every session, and every other request of
    /// the account canceled, in one transaction. Two-step login and the
    /// recovery code stay as they are. Its email's "This wasn't me" link, kept
    /// as `not_me_hash`, takes the place of the link that canceled it. Not for
    /// an account set to Strict, and not once the device that started it has
    /// no session (M1): then it ends, and its values are gone.
    pub async fn save_reset(&self, not_me_hash: String, now: NaiveDateTime, conn: &DbConn) -> ApiResult<ResetSaved> {
        let id = self.uuid.clone();
        Self::account_locked(&self.user_uuid, conn, move |conn| {
            let due = |r: &Self| {
                r.kind() == Some(RequestKind::PinReset)
                    && r.state() == Some(RequestState::Waiting)
                    && r.ends_at.is_some_and(|end| end <= now)
            };
            let Some(mut row) = Self::read(&id, conn)?.filter(due) else {
                return Ok(ResetSaved::Refused);
            };
            let owner = row.user_uuid.clone();
            if Strict::read(&owner, conn)?.on {
                row.expire_locked(None, now, conn)?;
                return Ok(ResetSaved::Strict);
            }
            if !row.session_alive(now, conn)? {
                let cancel = StateChange::Cancel {
                    by: CANCELED_BY_SIGN_OUT.to_owned(),
                };
                return Ok(match row.change_locked(cancel, now, conn)? {
                    StateChanged::Changed(row) => ResetSaved::Canceled(row),
                    _ => ResetSaved::Refused,
                });
            }
            let values = row.new_password.as_deref().and_then(|kept| serde_json::from_str::<NewPassword>(kept).ok());
            let stored = users::table.filter(users::uuid.eq(&owner)).first::<User>(conn)?;
            let read = Credentials::of(&stored);
            let Some(mut user) = values.and_then(|values| values.onto(stored)) else {
                error!("The new master password of request {id} can't be read");
                row.expire_locked(None, now, conn)?;
                return Ok(ResetSaved::Refused);
            };
            user.updated_at = now;
            for change in [StateChange::Release, StateChange::Finish] {
                row = match row.change_locked(change, now, conn)? {
                    StateChanged::Changed(row) => row,
                    // Neither can be under these locks; if it were, nothing
                    // is saved.
                    _ => return Err(diesel::result::Error::NotFound),
                };
            }
            // Every session ends with the new security stamp, and every other
            // way in from before with it, as for a recovery: the
            // sign-ins other devices asked for, the personal API key, and the
            // tokens of the devices the account knew. The links of sign-ins
            // and resets from before end too, then this one's is kept.
            write_account(&user, &read, conn)?;
            end_other_ways_in(&owner, conn)?;
            // Keykeeper: a new master key, as every one does, puts every
            // legacy contact who asked or was approved back to confirmed
            // (DESIGN.md, "Legacy contacts").
            super::EmergencyAccess::back_to_confirmed(&owner, now, conn)?;
            AccountRecovery::password_was_changed(&owner, conn)?;
            row.cancel_token_hash = Some(not_me_hash);
            // A signed-in device may answer it with "This wasn't me" until
            // the account's sessions end again (`close_not_me_answers`).
            row.not_me_open = true;
            row.write(conn)?;
            let canceled = cancel_open(&owner, CANCELED_BY_PASSWORD_CHANGE, |_| true, now, conn)?;
            Ok(ResetSaved::Saved {
                canceled,
            })
        })
        .await
    }

    /// Everyone's resets whose wait has ended at `now`, for the scheduled job.
    /// One with a wait of none is the route's that started it, which saves it
    /// at once (keykeeper_unlocked_reset, `without_current`): the job takes it
    /// only once `NO_WAIT_LEFT_TO_ITS_ROUTE` has passed without that, so the
    /// two don't save it at the same moment, each telling the person it's
    /// being saved, and the route can say it was.
    pub async fn ended_resets(now: NaiveDateTime, conn: &DbConn) -> ApiResult<Vec<Self>> {
        let ended = conn
            .run(move |conn| {
                keykeeper_recovery_requests::table
                    .filter(keykeeper_recovery_requests::state.eq(RequestState::Waiting.as_str()))
                    .filter(keykeeper_recovery_requests::ends_at.le(now))
                    .filter(keykeeper_recovery_requests::kind.eq(RequestKind::PinReset.as_str()))
                    .load::<Self>(conn)
            })
            .await
            .map_res("Error reading recovery requests")?;
        let left_to_its_route = |r: &Self| {
            r.ends_at == r.started_at
                && r.started_at.is_some_and(|at| at > now - TimeDelta::seconds(NO_WAIT_LEFT_TO_ITS_ROUTE))
        };
        Ok(ended.into_iter().filter(|r| !left_to_its_route(r)).collect())
    }
}
