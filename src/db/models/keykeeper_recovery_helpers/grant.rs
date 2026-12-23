// The device supplies the id. Reserve it even for an unknown email, including
// the code's counters, so a retry can't tell which addresses have accounts.
use super::{
    AccountRecovery, Entry, HelperRequest, HelperRound, RecoveryRequest, Refused, STRICT_REFUSED, Strict, UserId,
    answer, cancel_open, lock_account, refuse,
    requests::{ENDED, NO_HALVES, person_hash},
};
use crate::{
    api::{
        ApiResult,
        core::keykeeper_recovery_helpers::seal::{Key, ValueKind},
    },
    crypto::ct_eq,
    db::{
        DbConn, DbConnInner,
        keykeeper_schema::{
            keykeeper_helper_challenges, keykeeper_helper_requests as relays, keykeeper_recovery_requests as requests,
        },
        models::{
            Device, DeviceId,
            keykeeper_recovery::{
                RecoverySession, RequestKind, RequestSecondStep, RequestState, StateChange, StateChanged,
            },
            keykeeper_recovery_steps::{
                EMAIL_CODE_MINUTES, MAX_EMAIL_CODE_SENDS, MAX_EMAIL_CODE_TRIES, RELEASED_DAYS, Started,
                UNSTARTED_HOURS, open_requests,
            },
            sso_hash,
        },
        schema::users,
        write_locked,
    },
    error::MapResult,
};
use chrono::{NaiveDateTime, TimeDelta, Utc};
use data_encoding::{BASE64, HEXLOWER};
use diesel::prelude::*;

pub const INVALID_ID: &str = "That request id can't be used. Start again.";
/// Why a released request that never finished ended: a new helper request
/// started (M6).
pub const SUPERSEDED: &str = "superseded";
const WRONG: &str = "That code didn't work. Check the email and try again.";
const SPENT: &str = "That code can't be used anymore. Ask for another one.";
const SENT: &str = "A code was sent three times already. Check your email, or start again later.";

#[derive(Serialize, Deserialize)]
pub struct Pending {
    pub user: UserId,
    pub stamp: String,
    pub device: DeviceId,
    pub name: String,
    pub atype: i32,
    pub ip: String,
    pub token_hash: String,
    pub email: Email,
}
pub enum EmailStep<'a> {
    Send(Email),
    Enter(&'a str),
}

#[derive(Serialize, Deserialize)]
pub struct Email {
    pub hash: String,
    pub until: NaiveDateTime,
    pub sends: i32,
    pub tries: i32,
}
impl Email {
    pub fn new(code: &str, now: NaiveDateTime) -> Self {
        Self {
            hash: sso_hash(code),
            until: now + TimeDelta::minutes(EMAIL_CODE_MINUTES),
            sends: 1,
            tries: 0,
        }
    }
    fn check(&mut self, hash: &str, now: NaiveDateTime) -> Result<(), &'static str> {
        if self.tries >= MAX_EMAIL_CODE_TRIES || self.until <= now {
            return Err(SPENT);
        }
        if !ct_eq(&self.hash, hash) {
            self.tries += 1;
            return Err(WRONG);
        }
        Ok(())
    }
}

fn answer_step<T>(result: QueryResult<T>) -> ApiResult<T> {
    match result {
        Err(diesel::result::Error::QueryBuilderError(e)) if e.is::<Refused>() => err!(e.to_string()),
        Err(diesel::result::Error::DatabaseError(diesel::result::DatabaseErrorKind::UniqueViolation, _)) => {
            err!(INVALID_ID)
        }
        other => answer(other, "Couldn't save your request for help."),
    }
}
impl Pending {
    fn encode(&self) -> QueryResult<String> {
        serde_json::to_string(self).map_err(|_| refuse(ENDED))
    }
    fn read(id: &str, token: &str, now: NaiveDateTime, conn: &mut DbConnInner) -> QueryResult<Option<Self>> {
        let pending = relays::table
            .find(id)
            .filter(relays::expires_at.gt(now))
            .select(relays::pending)
            .first::<Option<String>>(conn)
            .optional()?
            .flatten();
        let Some(pending) = pending else {
            return Ok(None);
        };
        let step: Self = serde_json::from_str(&pending).map_err(|_| refuse(ENDED))?;
        Ok(ct_eq(&step.token_hash, sso_hash(token)).then_some(step))
    }
    pub async fn find(id: &str, token: &str, db: &DbConn) -> ApiResult<Option<Self>> {
        answer_step(db.run(move |conn| Self::read(id, token, Utc::now().naive_utc(), conn)).await)
    }
    pub async fn reserve(&self, id: &str, public_key: String, commitment: String, db: &DbConn) -> ApiResult<()> {
        answer_step(
            db.run(move |conn| {
                write_locked(
                    conn,
                    |_| Ok(()),
                    |conn| {
                        if RecoveryRequest::read(id, conn)?.is_some() {
                            return Err(refuse(INVALID_ID));
                        }
                        let relay = HelperRequest {
                            request_uuid: id.into(),
                            parent_uuid: None,
                            pending: Some(self.encode()?),
                            expires_at: Some(Utc::now().naive_utc() + TimeDelta::hours(UNSTARTED_HOURS)),
                            public_key,
                            round: 1,
                            hand_off: None,
                        };
                        diesel::insert_into(relays::table).values(&relay).execute(conn)?;
                        HelperRound::insert(&relay, commitment, conn)
                    },
                )
            })
            .await,
        )
    }

    // Only a right code gets an account request. Its creation time is the
    // time the code worked, including when the second step is abandoned.
    pub async fn enter(id: &str, token: &str, code: EmailStep<'_>, db: &DbConn) -> ApiResult<Option<RecoveryRequest>> {
        let outcome = db
            .run(move |conn| {
                write_locked(
                    conn,
                    |conn| {
                        #[cfg(postgresql)]
                        if let DbConnInner::Postgresql(pg) = conn {
                            relays::table
                                .find(id)
                                .select(relays::request_uuid)
                                .for_update()
                                .first::<String>(pg)
                                .optional()?;
                        }
                        let _ = conn;
                        Ok(())
                    },
                    |conn| {
                        let now = Utc::now().naive_utc();
                        let mut step = Self::read(id, token, now, conn)?.ok_or_else(|| refuse(ENDED))?;
                        let target = relays::table.find(id);
                        let result = match code {
                            EmailStep::Send(mut email) => {
                                if step.email.sends >= MAX_EMAIL_CODE_SENDS {
                                    return Err(refuse(SENT));
                                }
                                email.sends += step.email.sends;
                                email.tries = step.email.tries;
                                step.email = email;
                                Ok(None)
                            }
                            EmailStep::Enter(code) => {
                                if let Err(why) = step.email.check(&sso_hash(code), now) {
                                    Err(why)
                                } else {
                                    let user = &step.user;
                                    lock_account(user, conn)?;
                                    let (email, stamp) = users::table
                                        .find(user)
                                        .select((users::email, users::security_stamp))
                                        .first::<(String, String)>(conn)
                                        .optional()?
                                        .ok_or_else(|| refuse(ENDED))?;
                                    if step.stamp != sso_hash(&format!("{email}\0{stamp}")) {
                                        return Err(refuse(ENDED));
                                    }
                                    let count = requests::table
                                        .filter(requests::user_uuid.eq(user))
                                        .filter(requests::kind.eq(RequestKind::Helper.as_str()))
                                        .filter(requests::created_at.ge(now - TimeDelta::days(1)))
                                        .count()
                                        .get_result::<i64>(conn)?;
                                    if count >= 3 {
                                        return Err(refuse(
                                            "You asked for help three times already. Try again tomorrow.",
                                        ));
                                    }
                                    let device = Device::new(step.device, user.clone(), step.name, step.atype);
                                    let mut row = RecoveryRequest::new(
                                        user,
                                        RequestKind::Helper,
                                        RequestState::SecondStep,
                                        Some(&device),
                                        &step.ip,
                                        now,
                                    );
                                    row.uuid = id.into();
                                    row.token_hash = Some(step.token_hash);
                                    diesel::insert_into(requests::table).values(&row).execute(conn)?;
                                    diesel::update(target)
                                        .set((
                                            relays::pending.eq(None::<String>),
                                            relays::parent_uuid.eq(id),
                                            relays::expires_at.eq(None::<NaiveDateTime>),
                                        ))
                                        .execute(conn)?;
                                    return Ok(Ok(Some(row)));
                                }
                            }
                        };
                        diesel::update(target).set(relays::pending.eq(step.encode()?)).execute(conn)?;
                        Ok(result)
                    },
                )
            })
            .await;
        answer_step(outcome)?.map_err(crate::Error::new_msg)
    }
}

pub struct Released {
    pub row: RecoveryRequest,
    pub session: RecoverySession,
    pub token: String,
    pub values: Option<serde_json::Value>,
}

impl HelperRequest {
    pub async fn start(
        row: &RecoveryRequest,
        step: RequestSecondStep,
        cancel: String,
        db: &DbConn,
    ) -> ApiResult<(Started, Vec<RecoveryRequest>)> {
        RecoveryRequest::account_locked(&row.user_uuid, db, move |conn| {
            let now = Utc::now().naive_utc();
            let mut open = open_requests(&row.user_uuid, conn)?;
            for other in &mut open {
                if other.kind() == Some(RequestKind::Helper) && other.state() == Some(RequestState::Waiting) {
                    if !Self::expired(other, now, conn)? {
                        return Ok((Started::TooMany, vec![]));
                    }
                    other.expire_locked(None, now, conn)?;
                }
            }
            let Some(mut request) = open.into_iter().find(|r| {
                r.uuid == row.uuid && r.state() == Some(RequestState::SecondStep) && !r.unstarted_too_long(now)
            }) else {
                return Ok((Started::Gone, vec![]));
            };
            if Strict::read(&row.user_uuid, conn)?.on {
                return Ok((Started::Strict, vec![]));
            }
            signing_key(&row.user_uuid, conn)?;
            Entry::usable(&row.user_uuid, conn)?;
            request.set_second_step(step);
            let started = request.start_locked(cancel, now, conn)?;
            let canceled = if matches!(started, Started::Waiting(_)) {
                diesel::update(relays::table.find(&row.uuid))
                    .set(relays::expires_at.eq(now + TimeDelta::hours(super::requests::UNOPENED_HOURS)))
                    .execute(conn)?;
                cancel_open(&row.user_uuid, SUPERSEDED, |r| r.state() == Some(RequestState::Released), now, conn)?
            } else {
                vec![]
            };
            Ok((started, canceled))
        })
        .await
    }

    pub async fn release(
        row: &RecoveryRequest,
        code: EmailStep<'_>,
        cancel: String,
        key: &Key,
        db: &DbConn,
    ) -> ApiResult<Option<Released>> {
        let plans = super::FamilyPlans::for_entries(row.approved_by.as_deref().as_slice(), db).await?;
        let outcome = Self::locked(&row.uuid, db, move |mut current, relay, conn| {
            let now = Utc::now().naive_utc();
            let mut relay = relay.ok_or_else(|| refuse(ENDED))?;
            if current.kind() != Some(RequestKind::Helper)
                || current.state() != row.state()
                || !matches!(current.state(), Some(RequestState::Waiting | RequestState::Released))
                || current.approved_by.is_none()
                || current.ends_at.is_none_or(|end| end > now)
                || relay.expires_at.is_some_and(|end| end <= now)
            {
                return Err(refuse(ENDED));
            }
            lock_account(&current.user_uuid, conn)?;
            if Strict::read(&current.user_uuid, conn)?.on {
                return Err(refuse(STRICT_REFUSED));
            }
            signing_key(&current.user_uuid, conn)?;
            let code = match code {
                EmailStep::Send(email) => {
                    if current.email_code_expires_at.is_some_and(|until| until <= now)
                        && current.email_code_tries < MAX_EMAIL_CODE_TRIES
                    {
                        current.email_code_sends = 0;
                    }
                    if current.email_code_sends >= MAX_EMAIL_CODE_SENDS {
                        return Err(refuse(SENT));
                    }
                    current.email_code_sends += 1;
                    current.email_code_hash = Some(email.hash);
                    current.email_code_expires_at = Some(email.until);
                    current.write(conn)?;
                    return Ok(Ok(None));
                }
                EmailStep::Enter(code) => code,
            };
            let mut email = Email {
                hash: current.email_code_hash.take().ok_or_else(|| refuse(SPENT))?,
                until: current.email_code_expires_at.take().ok_or_else(|| refuse(SPENT))?,
                tries: current.email_code_tries,
                sends: current.email_code_sends,
            };
            // A wrong code commits the try. Only success resets the tries.
            if let Err(why) = email.check(&sso_hash(code), now) {
                diesel::update(requests::table.find(&current.uuid))
                    .set(requests::email_code_tries.eq(email.tries))
                    .execute(conn)?;
                return Ok(Err(why));
            }
            current.email_code_sends = 0;
            current.email_code_tries = 0;
            let values = if current.state() == Some(RequestState::Waiting) {
                if current.unclaimed_too_long(now) {
                    return Err(refuse(ENDED));
                }
                current.released_token_hash = Some(cancel);
                let StateChanged::Changed(changed) = current.change_locked(StateChange::Release, now, conn)? else {
                    return Err(refuse(ENDED));
                };
                current = changed;
                relay.expires_at = Some(now + TimeDelta::days(RELEASED_DAYS));
                relay.write(conn)?;
                Some(relay.open_half(&current, key, &plans, conn)?)
            } else {
                current.write(conn)?;
                RecoverySession::remove_all(&current.uuid, conn)?;
                None
            };
            let (session, token) = RecoverySession::new(&current.uuid, now);
            session.write(conn)?;
            Ok(Ok(Some(Released {
                row: current,
                session,
                token,
                values,
            })))
        })
        .await?;
        outcome.ok_or_else(|| crate::Error::new_msg(ENDED))?.map_err(crate::Error::new_msg)
    }

    fn open_half(
        &self,
        row: &RecoveryRequest,
        key: &Key,
        plans: &super::FamilyPlans,
        conn: &mut DbConnInner,
    ) -> QueryResult<serde_json::Value> {
        let entry = Entry::read(row.approved_by.as_deref().ok_or_else(|| refuse(ENDED))?, conn)?;
        entry.check_family(plans, conn)?;
        if entry.person_uuid != row.user_uuid || !entry.ready() {
            return Err(refuse(NO_HALVES));
        }
        let sealed = entry.server_half_sealed.as_deref().ok_or_else(|| refuse(NO_HALVES))?;
        let half =
            key.open(ValueKind::Half, &entry.uuid, &entry.person_uuid, sealed).ok_or_else(|| refuse(NO_HALVES))?;
        // The asking device needs this public key to wrap the replacement half.
        let helper_key = entry.key(conn)?;
        Ok(json!({
            "kind": "helper",
            "handOff": self.hand_off.as_ref().ok_or_else(|| refuse(ENDED))?,
            "serverHalf": BASE64.encode(&half),
            "entryId": entry.uuid,
            "helperId": entry.helper_uuid,
            "keyWrap": entry.key_wrap,
            "helperKey": helper_key,
            "personKeySha256": HEXLOWER.encode(person_hash(&row.user_uuid,conn)?.as_ref()),
        }))
    }

    pub(in crate::db::models) fn pause(
        row: &RecoveryRequest,
        stopped: NaiveDateTime,
        now: NaiveDateTime,
        conn: &mut DbConnInner,
    ) -> QueryResult<()> {
        let target = relays::table.find(&row.uuid);
        let end = target.select(relays::expires_at).first::<Option<NaiveDateTime>>(conn).optional()?.flatten();
        if let Some(until) = end.filter(|t| *t > stopped) {
            let from = stopped.max(row.released_at.or(row.started_at).unwrap_or(stopped));
            diesel::update(target)
                .set(relays::expires_at.eq(until + (now - from).max(TimeDelta::zero())))
                .execute(conn)?;
        }
        Ok(())
    }

    pub(in crate::db::models) fn expired(
        row: &RecoveryRequest,
        now: NaiveDateTime,
        conn: &mut DbConnInner,
    ) -> QueryResult<bool> {
        let end = relays::table
            .find(&row.uuid)
            .select(relays::expires_at)
            .first::<Option<NaiveDateTime>>(conn)
            .optional()?
            .flatten();
        Ok(end.map_or_else(|| row.unclaimed_too_long(now), |end| end <= now))
    }

    pub async fn end_stale(now: NaiveDateTime, db: &DbConn) -> ApiResult<()> {
        db.run(move |conn| {
            diesel::delete(relays::table.filter(relays::pending.is_not_null()).filter(relays::expires_at.le(now)))
                .execute(conn)?;
            diesel::delete(keykeeper_helper_challenges::table.filter(keykeeper_helper_challenges::expires_at.le(now)))
                .execute(conn)
        })
        .await
        .map(drop)
        .map_res("Couldn't clean up helper challenges.")?;
        for row in RecoveryRequest::open_where(
            |r| {
                r.kind() == Some(RequestKind::Helper)
                    && matches!(r.state(), Some(RequestState::Waiting | RequestState::Released))
            },
            db,
        )
        .await?
        {
            RecoveryRequest::locked(&row.uuid, db, move |mut current, conn| {
                if matches!(current.state(), Some(RequestState::Waiting | RequestState::Released))
                    && Self::expired(&current, now, conn)?
                {
                    current.expire_locked(None, now, conn)?;
                }
                Ok(())
            })
            .await?;
        }
        Ok(())
    }
}

fn signing_key(user: &UserId, conn: &mut DbConnInner) -> QueryResult<()> {
    if AccountRecovery::read(user, conn)?.and_then(|a| a.signing_key).is_none() {
        return Err(refuse(crate::api::core::keykeeper_recovery::NO_SIGNING_KEY));
    }
    Ok(())
}
