// Recovery helpers. The account owns its list counter and its device limit.
// An invitation becomes a device entry only when its recipient accepts.
use super::{
    MspStaff, SignedIn, UserId, answer,
    keykeeper_recovery::{AccountRecovery, RecoveryRequest, STRICT_REFUSED, Strict},
    keykeeper_recovery_steps::{cancel_open, lock_open_requests},
    keykeeper_stale_saves::{lock_account, still_signed_in},
};
use crate::{
    api::ApiResult,
    db::{
        DbConn, DbConnInner,
        keykeeper_schema::{
            keykeeper_account_recovery as account, keykeeper_family_helper_choices, keykeeper_helper_challenges,
            keykeeper_helper_handles, keykeeper_helper_keys, keykeeper_helper_requests, keykeeper_helper_rounds,
            keykeeper_recovery_helpers,
        },
        schema::users,
        write_locked,
    },
    error::MapResult,
    keykeeper_hybrid::{self, Purpose},
    util::get_uuid,
};
use chrono::{NaiveDateTime, TimeDelta, Utc};
use data_encoding::{BASE64, HEXLOWER};
use diesel::prelude::*;
use keykeeper_helper_keys as keys;
use keykeeper_recovery_helpers as entries;
use ring::digest::{SHA256, digest};

#[derive(Clone, Queryable, Insertable, Identifiable, AsChangeset)]
#[diesel(table_name = keykeeper_helper_keys, primary_key(helper_uuid, device_uuid), treat_none_as_null = true)]
pub struct HelperKey {
    pub helper_uuid: UserId,
    pub device_uuid: String,
    pub public_key: String,
    pub created_at: NaiveDateTime,
}

#[derive(Clone, Queryable, Insertable, Identifiable, AsChangeset)]
#[diesel(table_name = keykeeper_recovery_helpers, primary_key(uuid), treat_none_as_null = true)]
pub struct Entry {
    pub uuid: String,
    pub person_uuid: UserId,
    pub invited_email: Option<String>,
    pub helper_uuid: Option<UserId>,
    pub device_uuid: Option<String>,
    pub kind: String,
    pub org_uuid: Option<String>,
    pub status: String,
    pub helper_half_wrap: Option<String>,
    pub server_half_sealed: Option<String>,
    pub approval_key_sealed: Option<String>,
    pub key_wrap: Option<String>,
    pub pin: Option<String>,
    pub confirmed_key_sha256: Option<String>,
    pub last_check_in: Option<NaiveDateTime>,
    pub needs_new_halves: bool,
    pub round: i32,
    pub commitment: Option<String>,
    pub comparison_key: Option<String>,
    pub helper_nonce: Option<String>,
    pub person_nonce: Option<String>,
    pub started_at: Option<NaiveDateTime>,
    pub ended: bool,
}

#[allow(dead_code, reason = "Storage for helper requests, check-ins and family owners")]
#[derive(Clone, Queryable, Insertable, Identifiable, AsChangeset)]
#[diesel(table_name = keykeeper_helper_challenges, primary_key(entry_uuid), treat_none_as_null = true)]
pub struct CheckInChallenge {
    pub entry_uuid: String,
    pub challenge: String,
    pub expires_at: NaiveDateTime,
}

#[allow(dead_code, reason = "Storage for helper requests, check-ins and family owners")]
#[derive(Clone, Queryable, Insertable, Identifiable, AsChangeset)]
#[diesel(table_name = keykeeper_family_helper_choices, primary_key(user_uuid, org_uuid), treat_none_as_null = true)]
pub struct FamilyChoice {
    pub user_uuid: UserId,
    pub org_uuid: String,
    pub opted_out: bool,
}

#[allow(dead_code, reason = "Storage for helper requests, check-ins and family owners")]
#[derive(Clone, Queryable, Insertable, Identifiable, AsChangeset)]
#[diesel(table_name = keykeeper_helper_requests, primary_key(request_uuid), treat_none_as_null = true)]
pub struct HelperRequest {
    pub request_uuid: String,
    pub public_key: String,
    pub round: i32,
    pub hand_off: Option<String>,
}

#[allow(dead_code, reason = "Storage for helper requests, check-ins and family owners")]
#[derive(Clone, Queryable, Insertable, Identifiable, AsChangeset)]
#[diesel(table_name = keykeeper_helper_handles, primary_key(request_uuid, handle), treat_none_as_null = true)]
pub struct Handle {
    pub request_uuid: String,
    pub handle: String,
    pub helper_uuid: UserId,
    pub device_uuid: String,
    pub dropped: bool,
}

#[allow(dead_code, reason = "Storage for helper requests, check-ins and family owners")]
#[derive(Clone, Queryable, Insertable, Identifiable, AsChangeset)]
#[diesel(table_name = keykeeper_helper_rounds, primary_key(request_uuid, round), treat_none_as_null = true)]
pub struct HelperRound {
    pub request_uuid: String,
    pub round: i32,
    pub commitment: String,
    pub asker_nonce: Option<String>,
    pub helper_nonce: Option<String>,
    pub entry_uuid: Option<String>,
    pub handle: Option<String>,
    pub opened_at: Option<NaiveDateTime>,
    pub ended: bool,
}

impl HelperRequest {
    // The parent is the lock even before the first commitment exists. A
    // round, its handle and any change to the wait commit together.
    #[allow(dead_code, reason = "Helper request relay and approval")]
    pub(super) async fn locked<T: Send + 'static>(
        id: &str,
        db: &DbConn,
        step: impl FnOnce(RecoveryRequest, Option<Self>, &mut DbConnInner) -> QueryResult<T> + Send,
    ) -> ApiResult<Option<T>> {
        RecoveryRequest::locked(id, db, move |request, conn| {
            let relay = keykeeper_helper_requests::table.find(&request.uuid).first(conn).optional()?;
            step(request, relay, conn)
        })
        .await
    }
}

pub const CANCELED_BY_HELPER_CHANGE: &str = "helper-change";
const STAFF: &str = "MSP staff can't name helpers or be helpers.";
const CHANGED: &str = "This helper changed. Check again.";
const ROUND: &str = "This comparison has ended. Check again.";
const COUNTER: &str = "Your helper list changed. Reload, then try again.";

// A refusal rolls back the same way as a failed write, even halfway through a list.
#[derive(Debug)]
struct Refused(String);
impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Refused {}
fn refuse(message: impl Into<String>) -> diesel::result::Error {
    diesel::result::Error::QueryBuilderError(Box::new(Refused(message.into())))
}

enum Scope<'a> {
    Account,
    Entry(&'a str),
    Device(&'a str),
}

// Request locks precede account locks as at release. Both sides of a comparison
// lock the person's account. A key change locks every person using that device.
async fn change<T: Send + 'static>(
    session: SignedIn,
    scope: Scope<'_>,
    setup: bool,
    db: &DbConn,
    step: impl FnOnce(&UserId, &mut DbConnInner) -> QueryResult<T> + Send,
) -> ApiResult<T> {
    let done = db
        .run(move |conn| {
            let user = &session.user;
            let mut people = match scope {
                Scope::Account => vec![],
                Scope::Entry(id) => entries::table.find(id).select(entries::person_uuid).load::<UserId>(conn)?,
                Scope::Device(device) => entries::table
                    .filter(entries::helper_uuid.eq(user))
                    .filter(entries::device_uuid.eq(device))
                    .select(entries::person_uuid)
                    .load::<UserId>(conn)?,
            };
            people.push(user.clone());
            people.sort_by_key(ToString::to_string);
            people.dedup();
            write_locked(
                conn,
                |conn| {
                    for id in &people {
                        lock_open_requests(id, conn)?;
                    }
                    for id in &people {
                        lock_account(id, conn)?;
                    }
                    Ok(())
                },
                |conn| {
                    still_signed_in(&session, conn)?;
                    if let Scope::Device(device) = scope {
                        // Someone accepted between the initial read and the lock.
                        if device_entries(user, device, conn)?.iter().any(|e| !people.contains(&e.person_uuid)) {
                            return Err(refuse(CHANGED));
                        }
                    }
                    if setup {
                        for id in &people {
                            if Strict::read(id, conn)?.on {
                                return Err(refuse(STRICT_REFUSED));
                            }
                            if MspStaff::staff_in(id, conn) {
                                return Err(refuse(STAFF));
                            }
                        }
                    }
                    step(user, conn)
                },
            )
        })
        .await;
    match done {
        Err(diesel::result::Error::QueryBuilderError(e)) if e.is::<Refused>() => err!(e.to_string()),
        other => answer(other, "Couldn't save the change to your helpers."),
    }
}

fn device_entries(user: &UserId, device: &str, conn: &mut DbConnInner) -> QueryResult<Vec<Entry>> {
    entries::table.filter(entries::helper_uuid.eq(user)).filter(entries::device_uuid.eq(device)).load(conn)
}

pub struct Removed {
    pub entries: Vec<Entry>,
    pub canceled: Vec<RecoveryRequest>,
}

// approved_by names the entry, including when a helper shortened another wait.
fn invalidate(rows: Vec<Entry>, conn: &mut DbConnInner) -> QueryResult<Removed> {
    let mut canceled = Vec::new();
    for row in &rows {
        canceled.extend(cancel_open(
            &row.person_uuid,
            CANCELED_BY_HELPER_CHANGE,
            |r| r.approved_by.as_deref() == Some(&row.uuid),
            Utc::now().naive_utc(),
            conn,
        )?);
    }
    Ok(Removed {
        entries: rows,
        canceled,
    })
}

impl HelperKey {
    pub async fn all(helper: &UserId, db: &DbConn) -> ApiResult<Vec<Self>> {
        db.run(move |conn| keys::table.filter(keys::helper_uuid.eq(helper)).load(conn))
            .await
            .map_res("Couldn't read helper keys.")
    }

    pub async fn replace(session: SignedIn, device: &str, public: Option<String>, db: &DbConn) -> ApiResult<Removed> {
        change(session, Scope::Device(device), public.is_some(), db, move |user, conn| {
            let target = keys::table.find((user, device));
            let rows = device_entries(user, device, conn)?;
            if let Some(public) = public {
                if let Some(old) = target.first::<Self>(conn).optional()? {
                    if old.public_key == public {
                        return Err(refuse("This device already has that helper key."));
                    }
                    diesel::update(target)
                        .set((keys::public_key.eq(public), keys::created_at.eq(Utc::now().naive_utc())))
                        .execute(conn)?;
                    for row in &rows {
                        let mut fresh = Entry::invitation(&row.person_uuid, String::new());
                        fresh.uuid.clone_from(&row.uuid);
                        fresh.kind.clone_from(&row.kind);
                        fresh.org_uuid.clone_from(&row.org_uuid);
                        fresh.accept(user, device);
                        fresh.status = "checkAgain".into();
                        fresh.needs_new_halves = true;
                        fresh.write(conn)?;
                        diesel::delete(keykeeper_helper_challenges::table.find(&row.uuid)).execute(conn)?;
                    }
                } else {
                    if keys::table.filter(keys::helper_uuid.eq(user)).count().get_result::<i64>(conn)? >= 3 {
                        return Err(refuse("You can help from up to three devices."));
                    }
                    diesel::insert_into(keys::table)
                        .values(&Self {
                            helper_uuid: user.clone(),
                            device_uuid: device.to_owned(),
                            public_key: public,
                            created_at: Utc::now().naive_utc(),
                        })
                        .execute(conn)?;
                }
            } else if diesel::delete(target).execute(conn)? == 0 {
                return Err(refuse(CHANGED));
            }
            invalidate(rows, conn)
        })
        .await
    }
}

impl Entry {
    fn invitation(person: &UserId, email: String) -> Self {
        Self {
            uuid: get_uuid(),
            person_uuid: person.clone(),
            invited_email: Some(email),
            helper_uuid: None,
            device_uuid: None,
            kind: "named".into(),
            org_uuid: None,
            status: "invited".into(),
            helper_half_wrap: None,
            server_half_sealed: None,
            approval_key_sealed: None,
            key_wrap: None,
            pin: None,
            confirmed_key_sha256: None,
            last_check_in: None,
            needs_new_halves: false,
            round: 0,
            commitment: None,
            comparison_key: None,
            helper_nonce: None,
            person_nonce: None,
            started_at: None,
            ended: false,
        }
    }
    fn accept(&mut self, helper: &UserId, device: &str) {
        self.helper_uuid = Some(helper.clone());
        self.device_uuid = Some(device.to_owned());
        self.invited_email = None;
        self.status = "accepted".into();
    }
    pub(super) fn write(&self, conn: &mut DbConnInner) -> QueryResult<()> {
        diesel::update(entries::table.find(&self.uuid)).set(self).execute(conn).map(drop)
    }
    pub(super) fn read(id: &str, conn: &mut DbConnInner) -> QueryResult<Self> {
        entries::table.find(id).first(conn).optional()?.ok_or_else(|| refuse(CHANGED))
    }
    pub(super) fn key(&self, conn: &mut DbConnInner) -> QueryResult<String> {
        let helper = self.helper_uuid.as_ref().ok_or_else(|| refuse(CHANGED))?;
        let device = self.device_uuid.as_ref().ok_or_else(|| refuse(CHANGED))?;
        keys::table
            .find((helper, device))
            .select(keys::public_key)
            .first(conn)
            .optional()?
            .ok_or_else(|| refuse(CHANGED))
    }
    pub async fn for_person(user: &UserId, db: &DbConn) -> ApiResult<Vec<Self>> {
        db.run(move |conn| entries::table.filter(entries::person_uuid.eq(user)).order(entries::uuid).load(conn))
            .await
            .map_res("Couldn't read your helpers.")
    }
    pub async fn helping(user: &UserId, email: &str, db: &DbConn) -> ApiResult<Vec<Self>> {
        db.run(move |conn| {
            entries::table
                .filter(entries::helper_uuid.eq(user).or(entries::invited_email.eq(email)))
                .order(entries::uuid)
                .load(conn)
        })
        .await
        .map_res("Couldn't read who you help.")
    }
    // The answer is the same whether or not the email has an account, so an
    // MSP staff member's address is refused only when they try to accept.
    pub async fn invite(session: SignedIn, email: String, db: &DbConn) -> ApiResult<String> {
        change(session, Scope::Account, true, db, move |person, conn| {
            if let Some(invited) =
                users::table.filter(users::email.eq(&email)).select(users::uuid).first::<UserId>(conn).optional()?
                && &invited == person
            {
                return Err(refuse("Enter someone else's email."));
            }
            let rows = entries::table
                .filter(entries::person_uuid.eq(person))
                .filter(entries::kind.eq("named"))
                .load::<Self>(conn)?;
            let mut helpers = std::collections::HashSet::new();
            for row in rows {
                if let Some(id) = row.helper_uuid {
                    let address = users::table.find(&id).select(users::email).first::<String>(conn)?;
                    helpers.insert(address);
                } else if let Some(address) = row.invited_email {
                    if address == email {
                        return Ok(row.uuid);
                    }
                    helpers.insert(address);
                }
            }
            if helpers.contains(&email) {
                return Err(refuse("This person is already your helper."));
            }
            if helpers.len() >= 5 {
                return Err(refuse("You can name up to five helpers."));
            }
            let entry = Self::invitation(person, email);
            diesel::insert_into(entries::table).values(&entry).execute(conn)?;
            Ok(entry.uuid)
        })
        .await
    }

    // Accept again on another device to allocate a separate entry and halves.
    pub async fn join(session: SignedIn, email: &str, id: &str, device: &str, db: &DbConn) -> ApiResult<Self> {
        change(session, Scope::Entry(id), true, db, move |helper, conn| {
            let mut row = Self::read(id, conn)?;
            if row.person_uuid == *helper || row.kind != "named" {
                return Err(refuse(CHANGED));
            }
            let extra = row.helper_uuid.as_ref() == Some(helper) && row.device_uuid.is_some();
            if extra {
                row = Self::invitation(&row.person_uuid, email.to_owned());
            } else if row.invited_email.as_deref() != Some(email) && row.helper_uuid.as_ref() != Some(helper) {
                return Err(refuse(CHANGED));
            }
            row.accept(helper, device);
            if keys::table.find((helper, device)).count().get_result::<i64>(conn)? == 0 {
                // The first acceptance may precede this device's registration.
                if extra {
                    return Err(refuse(CHANGED));
                }
                row.device_uuid = None;
            } else if entries::table
                .filter(entries::person_uuid.eq(&row.person_uuid))
                .filter(entries::helper_uuid.eq(helper))
                .filter(entries::device_uuid.eq(device))
                .filter(entries::kind.eq("named"))
                .count()
                .get_result::<i64>(conn)?
                > 0
            {
                return Err(refuse("You already help this person from this device."));
            }
            if extra {
                diesel::insert_into(entries::table).values(&row).execute(conn)?;
            } else {
                row.write(conn)?;
            }
            Ok(row)
        })
        .await
    }

    pub async fn remove(
        session: SignedIn,
        id: &str,
        as_helper: bool,
        list: Option<List>,
        db: &DbConn,
    ) -> ApiResult<Removed> {
        change(session, Scope::Entry(id), false, db, move |user, conn| {
            let row = Self::read(id, conn)?;
            if row.kind != "named"
                || if as_helper {
                    row.helper_uuid.as_ref() != Some(user)
                } else {
                    row.person_uuid != *user
                }
            {
                return Err(refuse(CHANGED));
            }
            let rows = if let Some(helper) = &row.helper_uuid {
                entries::table
                    .filter(entries::person_uuid.eq(&row.person_uuid))
                    .filter(entries::helper_uuid.eq(helper))
                    .filter(entries::kind.eq("named"))
                    .load::<Self>(conn)?
            } else {
                vec![row]
            };
            if !as_helper {
                if let Some(list) = list {
                    list.write(user, conn)?;
                } else if rows.iter().any(|row| row.confirmed_key_sha256.is_some() || row.needs_new_halves) {
                    return Err(refuse(COUNTER));
                }
            }
            for entry in &rows {
                diesel::delete(entries::table.find(&entry.uuid)).execute(conn)?;
            }
            invalidate(rows, conn)
        })
        .await
    }
}

pub struct List {
    pub sealed: String,
    pub counter: i64,
}
impl List {
    pub(super) fn write(self, user: &UserId, conn: &mut DbConnInner) -> QueryResult<()> {
        let old = AccountRecovery::read(user, conn)?.map_or(0, |r| r.helper_list_counter);
        if old.checked_add(1) != Some(self.counter) {
            return Err(refuse(COUNTER));
        }
        crate::on_its_database!(
            conn,
            diesel::insert_into(account::table)
                .values((
                    account::user_uuid.eq(user),
                    account::helper_list.eq(&self.sealed),
                    account::helper_list_counter.eq(self.counter)
                ))
                .on_conflict(account::user_uuid)
                .do_update()
                .set((account::helper_list.eq(&self.sealed), account::helper_list_counter.eq(self.counter)))
                .execute(conn)
        )?;
        Ok(())
    }
}

pub enum Message {
    Commit {
        commitment: String,
        public_key: String,
    },
    Person(String),
    Reveal(String),
    BackOut,
    Pin(String),
}

pub fn commitment(id: &str, round: u8, key_hash: &[u8], nonce: &[u8]) -> String {
    let mut input = format!("passbundle helper confirm v1\0commit\0{id}\0").into_bytes();
    input.push(round);
    input.extend_from_slice(key_hash);
    input.extend_from_slice(nonce);
    BASE64.encode(digest(&SHA256, &input).as_ref())
}

fn key_hash(key: &str) -> QueryResult<ring::digest::Digest> {
    Ok(digest(&SHA256, &keykeeper_hybrid::public_key(key).map_err(refuse)?))
}

impl Entry {
    fn live(&self, round: i32, now: NaiveDateTime) -> bool {
        self.round == round && !self.ended && self.started_at.is_some_and(|start| now < start + TimeDelta::minutes(15))
    }

    pub(crate) fn relay(&mut self, round: i32, message: Message, key: &str, now: NaiveDateTime) -> QueryResult<()> {
        if let Message::Commit {
            commitment,
            public_key,
        } = message
        {
            if self.live(self.round, now) || round != self.round + 1 || round > 3 || key != public_key {
                return Err(refuse(ROUND));
            }
            self.round = round;
            self.comparison_key = Some(public_key);
            self.commitment = Some(commitment);
            self.helper_nonce = None;
            self.person_nonce = None;
            self.started_at = Some(now);
            self.ended = false;
            self.pin = None;
            return Ok(());
        }
        if !self.live(round, now) || self.comparison_key.as_deref() != Some(key) {
            return Err(refuse(ROUND));
        }
        match message {
            Message::Person(nonce) if self.person_nonce.is_none() => self.person_nonce = Some(nonce),
            Message::Reveal(nonce) if self.person_nonce.is_some() && self.helper_nonce.is_none() => {
                let bytes = super::keykeeper_recovery::thirty_two_bytes(&nonce).ok_or_else(|| refuse(ROUND))?;
                let expected = commitment(
                    &self.uuid,
                    u8::try_from(round).map_err(|_| refuse(ROUND))?,
                    key_hash(key)?.as_ref(),
                    &bytes,
                );
                if self.commitment.as_ref() != Some(&expected) {
                    return Err(refuse("That number doesn't match the commitment."));
                }
                self.helper_nonce = Some(nonce);
            }
            Message::BackOut => self.ended = true,
            Message::Pin(pin) if self.helper_nonce.is_some() && self.pin.is_none() => self.pin = Some(pin),
            _ => return Err(refuse(ROUND)),
        }
        Ok(())
    }

    pub async fn compare(
        session: SignedIn,
        device: &str,
        id: &str,
        round: i32,
        message: Message,
        db: &DbConn,
    ) -> ApiResult<()> {
        change(session, Scope::Entry(id), true, db, move |user, conn| {
            let mut row = Self::read(id, conn)?;
            if matches!(message, Message::Commit { .. })
                && row.device_uuid.is_none()
                && row.helper_uuid.as_ref() == Some(user)
            {
                row.device_uuid = Some(device.to_owned());
            }
            let allowed = match message {
                Message::Person(_) | Message::BackOut => row.person_uuid == *user,
                _ => row.helper_uuid.as_ref() == Some(user) && row.device_uuid.as_deref() == Some(device),
            };
            if !allowed || (row.status == "confirmed" && !row.needs_new_halves) {
                return Err(refuse(CHANGED));
            }
            row.relay(round, message, &row.key(conn)?, Utc::now().naive_utc())?;
            row.write(conn)
        })
        .await
    }
}

pub struct Halves {
    pub entry_id: String,
    pub helper_half_wrap: String,
    pub server_half_sealed: String,
    pub approval_key_sealed: String,
    pub key_wrap: String,
}

impl Halves {
    // The caller holds the person's lock. Never trust a key fetched before it.
    pub(super) fn install(self, row: &mut Entry, conn: &mut DbConnInner) -> QueryResult<()> {
        if row.uuid != self.entry_id {
            return Err(refuse(CHANGED));
        }
        let key = row.key(conn)?;
        keykeeper_hybrid::wrap(&self.helper_half_wrap, Purpose::RecoveryHelper, &key).map_err(refuse)?;
        row.confirmed_key_sha256 = Some(HEXLOWER.encode(key_hash(&key)?.as_ref()));
        row.helper_half_wrap = Some(self.helper_half_wrap);
        row.server_half_sealed = Some(self.server_half_sealed);
        row.approval_key_sealed = Some(self.approval_key_sealed);
        row.key_wrap = Some(self.key_wrap);
        row.needs_new_halves = false;
        row.ended = true;
        row.status = "confirmed".into();
        row.write(conn)
    }
}

impl List {
    pub async fn save(
        self,
        session: SignedIn,
        halves: Vec<Halves>,
        confirm: Option<i32>,
        db: &DbConn,
    ) -> ApiResult<Vec<Entry>> {
        change(session, Scope::Account, true, db, move |user, conn| {
            self.write(user, conn)?;
            let mut saved = Vec::new();
            for pair in halves {
                let mut row = Entry::read(&pair.entry_id, conn)?;
                if row.person_uuid != *user {
                    return Err(refuse(CHANGED));
                }
                let key = row.key(conn)?;
                let helper = row.helper_uuid.as_ref().ok_or_else(|| refuse(CHANGED))?;
                if Strict::read(helper, conn)?.on || MspStaff::staff_in(helper, conn) {
                    return Err(refuse(CHANGED));
                }
                if let Some(round) = confirm {
                    if !row.live(round, Utc::now().naive_utc())
                        || row.comparison_key.as_deref() != Some(&key)
                        || row.helper_nonce.is_none()
                    {
                        return Err(refuse(ROUND));
                    }
                    if row.pin.is_none() {
                        let name = users::table.find(helper).select(users::name).first::<String>(conn)?;
                        return Err(refuse(format!(
                            "{name}'s app couldn't save its record of you, so {name} can't help yet. Check again."
                        )));
                    }
                } else if !row.needs_new_halves
                    || row.pin.is_none()
                    || row.confirmed_key_sha256 != Some(HEXLOWER.encode(key_hash(&key)?.as_ref()))
                {
                    return Err(refuse(CHANGED));
                }
                pair.install(&mut row, conn)?;
                saved.push(row);
            }
            Ok(saved)
        })
        .await
    }
}
