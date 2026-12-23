// The parent request serializes the relay, approval, release and Cancel.
use super::{
    CHANGED, CheckInChallenge, Entry, Handle, HelperRequest, HelperRound, ROUND, RecoveryRequest, STRICT_REFUSED,
    Scope, SignedIn, Strict, UserId, change, device_entries, key_hash, lock_account, refuse,
};
use crate::{
    api::{
        ApiResult,
        core::keykeeper_recovery_helpers::seal::{Key, ValueKind},
    },
    crypto,
    db::{
        DbConn, DbConnInner,
        keykeeper_schema::{
            keykeeper_helper_challenges as challenges, keykeeper_helper_handles as handles,
            keykeeper_helper_requests as relays, keykeeper_helper_rounds as rounds,
            keykeeper_recovery_helpers as entries, keykeeper_recovery_requests as requests,
        },
        models::keykeeper_recovery::{
            FLOOR_HOURS, RequestKind, RequestSecondStep, RequestState, StateChange, StateChanged, TakenWaits,
            path_hours, thirty_two_bytes,
        },
        schema::users,
    },
    error::MapResult,
    keykeeper_hybrid::{self, Purpose},
};
use chrono::{NaiveDateTime, TimeDelta, Utc};
use data_encoding::{BASE64, HEXLOWER};
use diesel::prelude::*;
use ring::{
    digest::{SHA256, digest},
    hmac,
};

pub const NO_HALVES: &str = "Your helpers can't help until PassBundle sets them up again. Open PassBundle on one of your devices, then ask again.";
pub const ENDED: &str = "This request has ended. Start again.";
pub const DENIED: &str = "helper-denied";
pub const DROPPED: &str = "This device can't help with this request anymore.";
pub const BAD_MAC: &str = "This device couldn't show that it holds the helper key.";
pub const USED: &str = "That check-in has ended. Ask for another one.";
/// A round runs out this long after its helper opens it.
pub const ROUND_MINUTES: i64 = 15;
/// A request no helper opens in this long ends ("Limits"). Opening a round
/// puts it off until this long after that round runs out, so a helper who
/// opens and walks away can't keep the person from asking again.
pub const UNOPENED_HOURS: i64 = 24;

pub fn bytes(value: &str) -> QueryResult<[u8; 32]> {
    thirty_two_bytes(value).ok_or_else(|| refuse(ROUND))
}

pub fn reveal(id: &str, round: u8, key: &[u8], nonce: &str, commitment: &str) -> QueryResult<()> {
    let mut input = format!("passbundle helper number v1\0commit\0{id}\0").into_bytes();
    input.push(round);
    input.extend(key);
    input.extend(bytes(nonce)?);
    if digest(&SHA256, &input).as_ref() != bytes(commitment)? {
        return Err(refuse("That number doesn't match the commitment."));
    }
    Ok(())
}

pub struct Number<'a> {
    pub request: &'a str,
    pub entry: &'a str,
    pub person: &'a str,
    pub helper: &'a str,
    pub round: u8,
    pub request_hash: &'a [u8],
    pub person_hash: &'a [u8],
    pub asker_nonce: &'a str,
    pub helper_nonce: &'a str,
}
impl Number<'_> {
    pub fn hash(&self) -> QueryResult<ring::digest::Digest> {
        let mut input = format!(
            "passbundle helper number v1\0number\0{}\0{}\0{}\0{}\0",
            self.request, self.entry, self.person, self.helper
        )
        .into_bytes();
        input.push(self.round);
        input.extend(self.request_hash);
        input.extend(self.person_hash);
        input.extend(bytes(self.asker_nonce)?);
        input.extend(bytes(self.helper_nonce)?);
        Ok(digest(&SHA256, &input))
    }
}

pub fn verify(key: &[u8], prefix: &str, tail: &[u8], mac: &str) -> QueryResult<()> {
    let bad = || refuse(BAD_MAC);
    let mac = thirty_two_bytes(mac).ok_or_else(bad)?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::verify(&key, &[prefix.as_bytes(), tail].concat(), &mac).map_err(|_| bad())
}

pub fn check_mac(key: &[u8], kind: &str, id: &str, entry: &str, round: u8, tail: &[u8], mac: &str) -> QueryResult<()> {
    let prefix = format!("passbundle helper {kind} v1\0{id}\0{entry}\0");
    verify(key, &prefix, &[&[round][..], tail].concat(), mac)
}

impl Entry {
    pub fn ready(&self) -> bool {
        self.status == "confirmed"
            && !self.needs_new_halves
            && self.helper_half_wrap.is_some()
            && self.approval_key_sealed.is_some()
            && self.server_half_sealed.is_some()
            && self.key_wrap.is_some()
            && self.pin.is_some()
    }
    pub(super) fn usable(person: &UserId, conn: &mut DbConnInner) -> QueryResult<()> {
        if !entries::table.filter(entries::person_uuid.eq(person)).load::<Self>(conn)?.iter().any(Self::ready) {
            return Err(refuse(NO_HALVES));
        }
        Ok(())
    }
    fn approval(&self, key: &Key) -> QueryResult<zeroize::Zeroizing<Vec<u8>>> {
        self.approval_key_sealed
            .as_ref()
            .and_then(|s| key.open(ValueKind::Approval, &self.uuid, &self.person_uuid, s))
            .ok_or_else(|| refuse(NO_HALVES))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckIn {
    pub entry_id: String,
    pub mac: String,
}

impl CheckInChallenge {
    pub async fn issue(actor: SignedIn, device: &str, db: &DbConn) -> ApiResult<Vec<Self>> {
        change(actor, Scope::Device(device), true, db, move |user, conn| {
            let mut issued = Vec::new();
            for row in device_entries(user, device, conn)?.into_iter().filter(Entry::ready) {
                let challenge = Self {
                    entry_uuid: row.uuid,
                    challenge: crypto::encode_random_bytes::<32>(&BASE64),
                    expires_at: Utc::now().naive_utc() + TimeDelta::minutes(5),
                };
                diesel::delete(challenges::table.find(&challenge.entry_uuid)).execute(conn)?;
                diesel::insert_into(challenges::table).values(&challenge).execute(conn)?;
                issued.push(challenge);
            }
            Ok(issued)
        })
        .await
    }
    pub async fn take(actor: SignedIn, device: &str, claims: Vec<CheckIn>, key: &Key, db: &DbConn) -> ApiResult<()> {
        change(actor, Scope::Device(device), true, db, move |user, conn| {
            let now = Utc::now().naive_utc();
            for claim in claims {
                let row = Entry::read(&claim.entry_id, conn)?;
                if !row.ready() || row.device_uuid.as_deref() != Some(device) || row.helper_uuid.as_ref() != Some(user)
                {
                    return Err(refuse(CHANGED));
                }
                let target = challenges::table.find(&row.uuid);
                let issued = target
                    .first::<Self>(conn)
                    .optional()?
                    .filter(|c| c.expires_at > now)
                    .ok_or_else(|| refuse(USED))?;
                verify(
                    &row.approval(key)?,
                    &format!("passbundle helper alive v1\0{}\0", row.uuid),
                    &bytes(&issued.challenge)?,
                    &claim.mac,
                )?;
                diesel::delete(target).execute(conn)?;
                diesel::update(entries::table.find(row.uuid)).set(entries::last_check_in.eq(now)).execute(conn)?;
            }
            Ok(())
        })
        .await
    }
}

pub enum Ask {
    Attach {
        public_key: String,
        commitment: String,
    },
    Commit {
        round: i32,
        commitment: String,
    },
    Reveal {
        round: i32,
        nonce: String,
    },
    Drop(String),
}

pub enum Help {
    Open(String),
    Approve(Option<String>),
    Wrong,
    Deny,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Proof {
    pub entry_id: String,
    pub round: i32,
    pub mac: String,
}

pub struct View {
    pub request: RecoveryRequest,
    pub entry: String,
    pub relay: HelperRequest,
    pub round: HelperRound,
}

impl HelperRound {
    pub(super) fn insert(relay: &HelperRequest, commitment: String, conn: &mut DbConnInner) -> QueryResult<()> {
        bytes(&commitment)?;
        let row = Self {
            request_uuid: relay.request_uuid.clone(),
            round: relay.round,
            commitment,
            asker_nonce: None,
            helper_nonce: None,
            entry_uuid: None,
            handle: None,
            opened_at: None,
            ended: false,
        };
        diesel::insert_into(rounds::table).values(row).execute(conn).map(drop)
    }
    pub fn is_over(&self, now: NaiveDateTime) -> bool {
        self.ended || self.opened_at.is_some_and(|at| at + TimeDelta::minutes(ROUND_MINUTES) <= now)
    }
    fn write(&self, conn: &mut DbConnInner) -> QueryResult<()> {
        diesel::update(rounds::table.find((&self.request_uuid, self.round))).set(self).execute(conn).map(drop)
    }
}

pub(super) fn person_hash(user: &UserId, conn: &mut DbConnInner) -> QueryResult<ring::digest::Digest> {
    let key = users::table.find(user).select(users::keykeeper_kem_public_key).first::<Option<String>>(conn)?;
    key_hash(&key.ok_or_else(|| refuse(CHANGED))?)
}

fn handle_for(id: &str, user: &UserId, device: &str, conn: &mut DbConnInner) -> QueryResult<Option<Handle>> {
    handles::table
        .filter(handles::request_uuid.eq(id))
        .filter(handles::helper_uuid.eq(user))
        .filter(handles::device_uuid.eq(device))
        .first(conn)
        .optional()
}

// The original deadline includes any time the job added during an outage.
pub fn approved_end(row: &RecoveryRequest, now: NaiveDateTime) -> QueryResult<NaiveDateTime> {
    let missing = || refuse(ENDED);
    let (kind, step) = (row.kind().ok_or_else(missing)?, row.second_step().ok_or_else(missing)?);
    let taken = TakenWaits {
        code: row.code_wait_hours.ok_or_else(missing)?,
        helper: row.helper_wait_hours.ok_or_else(missing)?,
        second_step: row.second_step_wait_hours.ok_or_else(missing)?,
    };
    let cut = match (kind, step) {
        (
            RequestKind::Code,
            RequestSecondStep::Authenticator | RequestSecondStep::SecurityKey | RequestSecondStep::NoTwoStep,
        )
        | (RequestKind::Helper, RequestSecondStep::SecurityKey | RequestSecondStep::NoTwoStep) => taken.helper,
        _ => FLOOR_HOURS,
    };
    let end = row.ends_at.ok_or_else(missing)?;
    let start =
        row.started_at.ok_or_else(missing)?.max(end - TimeDelta::hours(i64::from(path_hours(kind, step, taken))));
    Ok(end.min(now.max(start + TimeDelta::hours(i64::from(cut)))))
}

impl HelperRequest {
    pub(super) fn current(&self, conn: &mut DbConnInner) -> QueryResult<HelperRound> {
        rounds::table.find((&self.request_uuid, self.round)).first(conn)
    }
    pub(super) fn write(&self, conn: &mut DbConnInner) -> QueryResult<()> {
        diesel::update(relays::table.find(&self.request_uuid)).set(self).execute(conn).map(drop)
    }
    fn waiting(row: &RecoveryRequest) -> QueryResult<()> {
        if row.state() != Some(RequestState::Waiting) || row.approved_at.is_some() {
            return Err(refuse(ENDED));
        }
        Ok(())
    }

    pub async fn ask(id: &str, token: &str, action: Ask, db: &DbConn) -> ApiResult<RecoveryRequest> {
        Self::locked(id, db, move |row, relay, conn| {
            Self::waiting(&row)?;
            if !row.token_matches(token) {
                return Err(refuse(ENDED));
            }
            let now = Utc::now().naive_utc();
            if let Ask::Attach {
                public_key,
                commitment,
            } = action
            {
                if row.ends_at.is_none_or(|end| end <= now)
                    || relay.is_some()
                    || !matches!(row.kind(), Some(RequestKind::Code | RequestKind::SecondStep))
                {
                    return Err(refuse(ENDED));
                }
                lock_account(&row.user_uuid, conn)?;
                if Strict::read(&row.user_uuid, conn)?.on {
                    return Err(refuse(STRICT_REFUSED));
                }
                Entry::usable(&row.user_uuid, conn)?;
                key_hash(&public_key)?;
                let relay = Self {
                    request_uuid: id.into(),
                    parent_uuid: Some(id.into()),
                    pending: None,
                    expires_at: None,
                    public_key,
                    round: 1,
                    hand_off: None,
                };
                diesel::insert_into(relays::table).values(&relay).execute(conn)?;
                HelperRound::insert(&relay, commitment, conn)?;
                return Ok(row);
            }
            let mut relay = relay.filter(|r| r.expires_at.is_none_or(|end| end > now)).ok_or_else(|| refuse(ENDED))?;
            let mut current = relay.current(conn)?;
            match action {
                Ask::Commit {
                    round,
                    commitment,
                } if current.is_over(now) && round == current.round + 1 && round <= 3 => {
                    current.ended = true;
                    current.write(conn)?;
                    relay.round = round;
                    relay.expires_at = Some(now + TimeDelta::hours(UNOPENED_HOURS));
                    relay.write(conn)?;
                    HelperRound::insert(&relay, commitment, conn)?;
                }
                Ask::Reveal {
                    round,
                    nonce,
                } if round == current.round
                    && !current.is_over(now)
                    && current.helper_nonce.is_some()
                    && current.asker_nonce.is_none() =>
                {
                    reveal(
                        id,
                        u8::try_from(round).map_err(|_| refuse(ROUND))?,
                        key_hash(&relay.public_key)?.as_ref(),
                        &nonce,
                        &current.commitment,
                    )?;
                    current.asker_nonce = Some(nonce);
                    current.write(conn)?;
                }
                Ask::Drop(handle) => {
                    let target = handles::table.find((id, &handle)).filter(handles::dropped.eq(false));
                    if diesel::update(target).set(handles::dropped.eq(true)).execute(conn)? != 1 {
                        return Err(refuse(DROPPED));
                    }
                    if current.handle.as_ref() == Some(&handle) {
                        current.ended = true;
                        current.write(conn)?;
                    }
                }
                _ => return Err(refuse(ROUND)),
            }
            Ok(row)
        })
        .await?
        .ok_or_else(|| crate::Error::new_msg(ENDED))
    }

    pub async fn help(
        id: &str,
        actor: SignedIn,
        device: &str,
        proof: Proof,
        action: Help,
        key: &Key,
        db: &DbConn,
    ) -> ApiResult<RecoveryRequest> {
        let plans = if matches!(action, Help::Open(_) | Help::Approve(_)) {
            Some(super::FamilyPlans::for_entries(&[&proof.entry_id], db).await?)
        } else {
            None
        };
        change(actor, Scope::Entry(&proof.entry_id), true, db, |user, conn| {
            let entry = Entry::read(&proof.entry_id, conn)?;
            if let Some(plans) = &plans {
                entry.check_family(plans, conn)?;
            }
            if !entry.ready()
                || entry.helper_uuid.as_ref() != Some(user)
                || entry.device_uuid.as_deref() != Some(device)
            {
                return Err(refuse(CHANGED));
            }
            let mut row = RecoveryRequest::read(id, conn)?
                .filter(|r| r.user_uuid == entry.person_uuid)
                .ok_or_else(|| refuse(ENDED))?;
            Self::waiting(&row)?;
            let mut relay = relays::table.find(id).first::<Self>(conn).optional()?.ok_or_else(|| refuse(ENDED))?;
            let handle = handle_for(id, user, device, conn)?;
            if handle.as_ref().is_some_and(|h| h.dropped) {
                return Err(refuse(DROPPED));
            }
            let now = Utc::now().naive_utc();
            let mut current = relay.current(conn)?;
            if current.round != proof.round || current.is_over(now) || relay.expires_at.is_some_and(|end| end <= now) {
                return Err(refuse(ROUND));
            }
            let round = u8::try_from(current.round).map_err(|_| refuse(ROUND))?;
            let approval = entry.approval(key)?;
            let check = |kind: &str, tail: &[u8]| check_mac(&approval, kind, id, &entry.uuid, round, tail, &proof.mac);
            if let Help::Open(nonce) = action {
                bytes(&nonce)?;
                check("open", &bytes(&current.commitment)?)?;
                if current.opened_at.is_some() {
                    let name = users::table.find(&row.user_uuid).select(users::name).first::<String>(conn)?;
                    return Err(refuse(format!("Another of {name}'s helpers is helping already.")));
                }
                let handle = if let Some(h) = handle {
                    h.handle
                } else {
                    let h = Handle {
                        request_uuid: id.into(),
                        handle: crypto::encode_random_bytes::<16>(&BASE64),
                        helper_uuid: user.clone(),
                        device_uuid: device.into(),
                        dropped: false,
                    };
                    diesel::insert_into(handles::table).values(&h).execute(conn)?;
                    h.handle
                };
                relay.expires_at = Some(now + TimeDelta::minutes(ROUND_MINUTES) + TimeDelta::hours(UNOPENED_HOURS));
                relay.write(conn)?;
                current.opened_at = Some(now);
                current.handle = Some(handle);
                current.entry_uuid = Some(entry.uuid);
                current.helper_nonce = Some(nonce);
                current.write(conn)?;
                return Ok(row);
            }
            if current.entry_uuid.as_ref().is_some_and(|e| e != &entry.uuid) {
                return Err(refuse(ROUND));
            }
            if matches!(action, Help::Deny) {
                check("deny", &[])?;
            } else {
                let hash = Number {
                    request: id,
                    entry: &entry.uuid,
                    person: &row.user_uuid,
                    helper: user,
                    round,
                    request_hash: key_hash(&relay.public_key)?.as_ref(),
                    person_hash: person_hash(&row.user_uuid, conn)?.as_ref(),
                    asker_nonce: current.asker_nonce.as_deref().ok_or_else(|| refuse(ROUND))?,
                    helper_nonce: current.helper_nonce.as_deref().ok_or_else(|| refuse(ROUND))?,
                }
                .hash()?;
                check(
                    if matches!(action, Help::Wrong) {
                        "wrong number"
                    } else {
                        "approval"
                    },
                    hash.as_ref(),
                )?;
            }
            current.ended = true;
            current.write(conn)?;
            if let Help::Approve(hand_off) = action {
                match (row.kind(), &hand_off) {
                    (Some(RequestKind::Helper), Some(wrap)) => {
                        keykeeper_hybrid::wrap(wrap, Purpose::RecoveryHandOff, &relay.public_key).map_err(refuse)?;
                    }
                    (Some(RequestKind::Code | RequestKind::SecondStep), None) => (),
                    _ => return Err(refuse(keykeeper_hybrid::NOT_A_WRAP)),
                }
                relay.hand_off = hand_off;
                // Approved, it waits for its device as any request does.
                relay.expires_at = None;
                relay.write(conn)?;
                row.ends_at = Some(approved_end(&row, now)?);
                row.approved_at = Some(now);
                row.approved_by = Some(entry.uuid);
                row.write(conn)?;
            } else {
                let cancel = StateChange::Cancel {
                    by: DENIED.into(),
                };
                let StateChanged::Changed(canceled) = row.change_locked(cancel, now, conn)? else {
                    return Err(refuse(ENDED));
                };
                row = canceled;
            }
            Ok(row)
        })
        .await
    }

    // One view per confirmed device. The reveal goes only to the opener.
    pub async fn views(user: &UserId, device: &str, id: Option<&str>, db: &DbConn) -> ApiResult<Vec<View>> {
        db.run(move |conn| {
            let mut views = Vec::new();
            let now = Utc::now().naive_utc();
            let rows = entries::table
                .filter(entries::helper_uuid.eq(user))
                .filter(entries::status.eq("confirmed"))
                .load::<Entry>(conn)?;
            for entry in rows.into_iter().filter(Entry::ready) {
                if id.is_some() && entry.device_uuid.as_deref() != Some(device) {
                    continue;
                }
                let mut query = requests::table
                    .filter(requests::user_uuid.eq(&entry.person_uuid))
                    .filter(requests::state.eq(RequestState::Waiting.as_str()))
                    .filter(requests::approved_at.is_null())
                    .into_boxed();
                if let Some(id) = id {
                    query = query.filter(requests::uuid.eq(id));
                }
                for request in query.load::<RecoveryRequest>(conn)? {
                    let Some(relay) = relays::table.find(&request.uuid).first::<Self>(conn).optional()? else {
                        continue;
                    };
                    if relay.expires_at.is_some_and(|end| end <= now)
                        || handle_for(&request.uuid, user, entry.device_uuid.as_deref().unwrap_or_default(), conn)?
                            .is_some_and(|h| h.dropped)
                    {
                        continue;
                    }
                    let round = relay.current(conn)?;
                    views.push(View {
                        request,
                        entry: entry.uuid.clone(),
                        relay,
                        round,
                    });
                }
            }
            Ok::<_, diesel::result::Error>(views)
        })
        .await
        .map_res("Couldn't read requests for help.")
    }

    // Only the person's signed-in devices get the name for their notice.
    pub async fn opener(id: &str, db: &DbConn) -> ApiResult<Option<UserId>> {
        db.run(move |conn| {
            let Some(relay) = relays::table.find(id).first::<Self>(conn).optional()? else {
                return Ok(None);
            };
            let round = relay.current(conn)?;
            let Some(handle) = round.handle else {
                return Ok(None);
            };
            handles::table
                .find((id, handle))
                .filter(handles::dropped.eq(false))
                .select(handles::helper_uuid)
                .first(conn)
                .optional()
        })
        .await
        .map_res("Couldn't read who opened the request.")
    }

    pub async fn status(id: &str, db: &DbConn) -> ApiResult<Option<(HelperRound, Option<(UserId, String)>)>> {
        Self::locked(id, db, move |row, relay, conn| {
            let Some(relay) =
                relay.filter(|_| matches!(row.state(), Some(RequestState::Waiting | RequestState::Released)))
            else {
                return Ok(None);
            };
            let round = relay.current(conn)?;
            let who = if let Some(handle) = &round.handle {
                let user = handles::table.find((id, handle)).select(handles::helper_uuid).first(conn)?;
                Some((user, HEXLOWER.encode(person_hash(&row.user_uuid, conn)?.as_ref())))
            } else {
                None
            };
            Ok(Some((round, who)))
        })
        .await
        .map(Option::flatten)
    }
}
