// Recovery helpers. The account owns its list counter and its device limit.
// An invitation becomes a device entry only when its recipient accepts.
mod grant;
pub mod requests;
use super::{
    FAMILY_PRESET, MembershipStatus, MembershipType, MspClient, MspStaff, OrgSetup, OrganizationId, PlanOwner,
    SignedIn, UserId, answer,
    keykeeper_recovery::{AccountRecovery, RecoveryRequest, STRICT_REFUSED, Strict},
    keykeeper_recovery_steps::{cancel_open, lock_open_requests, open_requests},
    keykeeper_stale_saves::{lock_account, still_signed_in},
    plan_at,
};
use crate::{
    api::{
        ApiResult, EmptyResult,
        core::keykeeper_recovery_helpers::{self as helpers, INVALID, seal},
    },
    db::{
        DbConn, DbConnInner,
        keykeeper_schema::{
            keykeeper_account_recovery as account, keykeeper_family_helper_choices, keykeeper_helper_challenges,
            keykeeper_helper_handles, keykeeper_helper_keys, keykeeper_helper_requests, keykeeper_helper_rounds,
            keykeeper_recovery_helpers, msp_clients, org_setups,
        },
        schema::{users, users_organizations},
        write_locked,
    },
    error::MapResult,
    keykeeper_hybrid::{self, Purpose},
    util::get_uuid,
};
use chrono::{NaiveDateTime, TimeDelta, Utc};
use data_encoding::{BASE64, HEXLOWER};
use diesel::prelude::*;
pub use grant::{Email, EmailStep, INVALID_ID, Pending, SUPERSEDED};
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

#[derive(Clone, Queryable, Insertable, Identifiable, AsChangeset)]
#[diesel(table_name = keykeeper_helper_challenges, primary_key(entry_uuid), treat_none_as_null = true)]
pub struct CheckInChallenge {
    pub entry_uuid: String,
    pub challenge: String,
    pub expires_at: NaiveDateTime,
}

#[derive(Clone, Queryable, Insertable, Identifiable, AsChangeset)]
#[diesel(table_name = keykeeper_family_helper_choices, primary_key(user_uuid, org_uuid), treat_none_as_null = true)]
pub struct FamilyChoice {
    pub user_uuid: UserId,
    pub org_uuid: String,
    pub opted_out: bool,
}

#[derive(Clone, Queryable, Insertable, Identifiable, AsChangeset)]
#[diesel(table_name = keykeeper_helper_requests, primary_key(request_uuid), treat_none_as_null = true)]
pub struct HelperRequest {
    pub request_uuid: String,
    pub parent_uuid: Option<String>,
    pub pending: Option<String>,
    pub expires_at: Option<NaiveDateTime>,
    pub public_key: String,
    pub round: i32,
    pub hand_off: Option<String>,
}

#[derive(Clone, Queryable, Insertable, Identifiable, AsChangeset)]
#[diesel(table_name = keykeeper_helper_handles, primary_key(request_uuid, handle), treat_none_as_null = true)]
pub struct Handle {
    pub request_uuid: String,
    pub handle: String,
    pub helper_uuid: UserId,
    pub device_uuid: String,
    pub dropped: bool,
}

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

pub const HELPERS_OFF: &str = "helpers-off";
pub const CANCELED_BY_HELPER_CHANGE: &str = "helper-change";
const STAFF: &str = "MSP staff can't name helpers or be helpers.";
const CHANGED: &str = "This helper changed. Check again.";
const ROUND: &str = "This comparison has ended. Check again.";
const COUNTER: &str = "Your helper list changed. Reload, then try again.";
const NOT_FAMILY_MEMBER: &str = "You aren't a confirmed member of that family.";
/// Stopping cancels what the helper approved, so while that's going on it
/// takes the master password: a stolen helper session can't end a request
/// (DESIGN.md, "A stolen session token").
pub const APPROVED_GOING_ON: &str =
    "You approved a request that's still going on. Type your master password to stop helping.";

// A refusal rolls back the same way as a failed write, even halfway through a list.
#[derive(Debug)]
pub(crate) struct Refused(String);
impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Refused {}
pub(super) fn refuse(message: impl Into<String>) -> diesel::result::Error {
    diesel::result::Error::QueryBuilderError(Box::new(Refused(message.into())))
}

enum Scope<'a> {
    Account,
    Person(&'a UserId),
    People(&'a [UserId]),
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
                Scope::People(ids) => ids.to_vec(),
                Scope::Person(other) => vec![other.clone()],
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
                    lock_requests(&people, conn)?;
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
                            // List::save checks each helper with its entry under these locks.
                            if matches!(scope, Scope::People(_)) && id != user {
                                continue;
                            }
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
    helper_result(done, "Couldn't save the change to your helpers.")
}

fn device_entries(user: &UserId, device: &str, conn: &mut DbConnInner) -> QueryResult<Vec<Entry>> {
    entries::table.filter(entries::helper_uuid.eq(user)).filter(entries::device_uuid.eq(device)).load(conn)
}

#[derive(Default)]
pub struct Removed {
    pub entries: Vec<Entry>,
    pub canceled: Vec<RecoveryRequest>,
}

impl Removed {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.canceled.is_empty()
    }
}

/// Whether any of these entries approved a request that hasn't ended. The
/// caller holds each person's open requests.
fn approved_going_on(rows: &[Entry], conn: &mut DbConnInner) -> QueryResult<bool> {
    for row in rows {
        if open_requests(&row.person_uuid, conn)?.iter().any(|r| r.approved_by.as_deref() == Some(&row.uuid)) {
            return Ok(true);
        }
    }
    Ok(false)
}

// The caller already holds each person's open requests. approved_by names
// the entry, including when a helper shortened another wait.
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

    /// A new key for the device (which takes the master password), or none,
    /// which stops helping from it: `proved` says the master password was
    /// typed, which that needs while one of its entries' approvals is going on.
    pub async fn replace(
        session: SignedIn,
        device: &str,
        public: Option<String>,
        proved: bool,
        db: &DbConn,
    ) -> ApiResult<Removed> {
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
            } else {
                if !proved && approved_going_on(&rows, conn)? {
                    return Err(refuse(APPROVED_GOING_ON));
                }
                if diesel::delete(target).execute(conn)? == 0 {
                    return Err(refuse(CHANGED));
                }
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
    pub(crate) fn write(&self, conn: &mut DbConnInner) -> QueryResult<()> {
        if diesel::update(entries::table.find(&self.uuid)).set(self).execute(conn)? != 1 {
            return Err(refuse(CHANGED));
        }
        Ok(())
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
            let invited =
                users::table.filter(users::email.eq(&email)).select(users::uuid).first::<UserId>(conn).optional()?;
            if invited.as_ref() == Some(person) {
                return Err(refuse("Enter someone else's email."));
            }
            let rows = entries::table
                .filter(entries::person_uuid.eq(person))
                .filter(entries::kind.eq("named"))
                .load::<Self>(conn)?;
            let mut helpers = std::collections::HashSet::new();
            let mut invitations = std::collections::HashSet::new();
            let mut existing = None;
            for row in rows {
                if let Some(id) = row.helper_uuid {
                    helpers.insert(id);
                } else if let Some(address) = row.invited_email {
                    if address == email {
                        existing = Some(row.uuid);
                    }
                    invitations.insert(address);
                }
            }
            if invited.is_some_and(|id| helpers.contains(&id)) {
                return Err(refuse("This person is already your helper."));
            }
            if let Some(id) = existing {
                return Ok(id);
            }
            if helpers.len() + invitations.len() >= 5 {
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

    /// The person removing a helper, or (`as_helper`) a helper stopping, which
    /// takes the master password (`proved`) while a request one of the
    /// helper's entries approved is going on.
    pub async fn remove(
        session: SignedIn,
        id: &str,
        as_helper: bool,
        proved: bool,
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
                List::at_removal(list, user, &rows, conn)?;
            } else if !proved && approved_going_on(&rows, conn)? {
                return Err(refuse(APPROVED_GOING_ON));
            }
            for entry in &rows {
                diesel::delete(entries::table.find(&entry.uuid)).execute(conn)?;
            }
            invalidate(rows, conn)
        })
        .await
    }

    /// Whether the account has any helper entry of its own or helps anyone.
    pub async fn has_any(user: &UserId, db: &DbConn) -> bool {
        let user = user.clone();
        db.run(move |conn| {
            entries::table
                .filter(entries::person_uuid.eq(&user).or(entries::helper_uuid.eq(&user)))
                .count()
                .get_result::<i64>(conn)
                .map(|n| n > 0)
        })
        .await
        .unwrap_or(false)
    }

    /// Whether an organization is a family, by the same rule as a family's
    /// invite link (`keykeeper_family_link.rs`): never an MSP's client, and
    /// either made with the family preset or on the Families plan where plans
    /// are enforced.
    pub async fn is_family(org: &OrganizationId, db: &DbConn) -> ApiResult<bool> {
        if MspClient::find_by_org(org, db).await.is_some() {
            return Ok(false);
        }
        if OrgSetup::made_as_family(org, db).await {
            return Ok(true);
        }
        if !crate::CONFIG.plans_enforced() {
            return Ok(false);
        }
        Ok(plan_at(&PlanOwner::Organization(org.clone()), None, Utc::now().naive_utc(), db).await?.is_family())
    }

    /// The family's confirmed owners who aren't this confirmed member's family
    /// helpers there yet and have at least one helper key (D49, M5).
    pub async fn owner_helpers(
        user: &UserId,
        org: &OrganizationId,
        db: &DbConn,
    ) -> ApiResult<(bool, Vec<OwnerHelper>)> {
        if !Self::is_family(org, db).await? {
            err!(NOT_FAMILY_MEMBER)
        }
        let (user, org) = (user.clone(), org.clone());
        let found = db
            .run(move |conn| {
                if !not_msp_client_in(&org, conn)? || !confirmed_member_in(&user, &org, conn)? {
                    return Err(refuse(NOT_FAMILY_MEMBER));
                }
                if opted_out_in(&user, &org, conn)? {
                    return Ok((true, Vec::new()));
                }
                // Each owner device that has no entry yet, so an owner's
                // "Help from this device too" reaches the member as well.
                let already: std::collections::HashSet<(UserId, String)> = entries::table
                    .filter(entries::person_uuid.eq(&user))
                    .filter(entries::kind.eq("family"))
                    .filter(entries::org_uuid.eq(org.to_string()))
                    .select((entries::helper_uuid, entries::device_uuid))
                    .load::<(Option<UserId>, Option<String>)>(conn)?
                    .into_iter()
                    .filter_map(|(helper, device)| Some((helper?, device?)))
                    .collect();
                let owners = users_organizations::table
                    .inner_join(users::table.on(users::uuid.eq(users_organizations::user_uuid)))
                    .filter(users_organizations::org_uuid.eq(&org))
                    .filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
                    .filter(users_organizations::atype.eq(MembershipType::Owner as i32))
                    .select((users::uuid, users::email, users::name))
                    .order((users::email, users::uuid))
                    .load::<(UserId, String, String)>(conn)?;
                let mut offered = Vec::new();
                for (id, email, name) in owners {
                    if id == user || Strict::read(&id, conn)?.on || MspStaff::staff_in(&id, conn) {
                        continue;
                    }
                    let helper_keys: Vec<HelperKey> = keys::table
                        .filter(keys::helper_uuid.eq(&id))
                        .order((keys::created_at, keys::device_uuid))
                        .load::<HelperKey>(conn)?
                        .into_iter()
                        .filter(|key| !already.contains(&(id.clone(), key.device_uuid.clone())))
                        .collect();
                    if !helper_keys.is_empty() {
                        offered.push(OwnerHelper {
                            id,
                            email,
                            name,
                            keys: helper_keys,
                        });
                    }
                }
                Ok((false, offered))
            })
            .await;
        match found {
            Err(diesel::result::Error::QueryBuilderError(e)) if e.is::<Refused>() => err!(e.to_string()),
            other => other.map_res("Couldn't read this family's helpers."),
        }
    }

    /// Starts a family entry for one owner's helping device, already accepted
    /// so it goes straight to 2a's bound comparison, pin, and confirm (D49, H3).
    pub async fn add_family(
        session: SignedIn,
        org: &OrganizationId,
        helper: &UserId,
        device: &str,
        db: &DbConn,
    ) -> ApiResult<Self> {
        let on_families_plan = if crate::CONFIG.plans_enforced() {
            plan_at(&PlanOwner::Organization(org.clone()), None, Utc::now().naive_utc(), db).await?.is_family()
        } else {
            false
        };
        let (org, helper_id, device) = (org.clone(), helper.clone(), device.to_owned());
        change(session, Scope::Person(helper), false, db, move |person, conn| {
            // Serialize new entries with membership changes and MSP links.
            super::keykeeper_family_people::lock_organization(&org, conn)?;
            if !family_still_in(&org, on_families_plan, conn)? || !confirmed_member_in(person, &org, conn)? {
                return Err(refuse(NOT_FAMILY_MEMBER));
            }
            if Strict::read(person, conn)?.on {
                return Err(refuse(STRICT_REFUSED));
            }
            if MspStaff::staff_in(person, conn) {
                return Err(refuse(STAFF));
            }
            if *person == helper_id {
                return Err(refuse("You can't be your own helper."));
            }
            if opted_out_in(person, &org, conn)? {
                return Err(refuse("You turned off helpers for this family."));
            }
            if !confirmed_owner_in(&helper_id, &org, conn)? {
                return Err(refuse("That person isn't an owner of this family."));
            }
            if Strict::read(&helper_id, conn)?.on {
                return Err(refuse(STRICT_REFUSED));
            }
            if MspStaff::staff_in(&helper_id, conn) {
                return Err(refuse(STAFF));
            }
            if keys::table.find((&helper_id, &device)).count().get_result::<i64>(conn)? == 0 {
                return Err(refuse("That device has no helper key."));
            }
            if entries::table
                .filter(entries::person_uuid.eq(person))
                .filter(entries::kind.eq("family"))
                .filter(entries::org_uuid.eq(org.to_string()))
                .filter(entries::helper_uuid.eq(&helper_id))
                .filter(entries::device_uuid.eq(&device))
                .count()
                .get_result::<i64>(conn)?
                > 0
            {
                return Err(refuse("That device is already your helper in this family."));
            }
            let mut entry = Self::invitation(person, String::new());
            entry.kind = "family".into();
            entry.org_uuid = Some(org.to_string());
            entry.accept(&helper_id, &device);
            diesel::insert_into(entries::table).values(&entry).execute(conn)?;
            Ok(entry)
        })
        .await
    }

    /// Checks at start that the seal key in use opens every stored sealed
    /// value. One that doesn't is a wrong file (a typo, the wrong volume) as
    /// often as a lost key, so nothing is changed and the caller turns helpers
    /// off, unless the operator said the key was replaced on purpose
    /// (`RECOVERY_SEAL_KEY_REPLACED`). Then the entries it can't open are marked
    /// as needing new halves, with their sealed values cleared and what they
    /// approved canceled, so the person's app makes new halves at unlock and
    /// requests get M8's refusal meanwhile.
    pub async fn check_seal_key(key: &seal::Key, replaced: bool, db: &DbConn) -> ApiResult<SealCheck> {
        let rows: Vec<Self> = db
            .run(|conn| {
                entries::table
                    .filter(entries::server_half_sealed.is_not_null().or(entries::approval_key_sealed.is_not_null()))
                    .load(conn)
            })
            .await
            .map_res("Couldn't check helper seals.")?;
        let broken = |row: &Self| {
            let half_ok = row
                .server_half_sealed
                .as_deref()
                .is_some_and(|s| key.open(seal::ValueKind::Half, &row.uuid, &row.person_uuid, s).is_some());
            let approval_ok = row
                .approval_key_sealed
                .as_deref()
                .is_some_and(|s| key.open(seal::ValueKind::Approval, &row.uuid, &row.person_uuid, s).is_some());
            !(half_ok && approval_ok)
        };
        let unreadable = rows.iter().filter(|r| broken(r)).count();
        if unreadable == 0 {
            return Ok(SealCheck::Opens);
        }
        if !replaced {
            return Ok(SealCheck::WrongKey {
                unreadable,
                of: rows.len(),
            });
        }
        let mut people: Vec<UserId> = rows.iter().filter(|r| broken(r)).map(|r| r.person_uuid.clone()).collect();
        people.sort_by_key(ToString::to_string);
        people.dedup();
        for person in people {
            let changed = db
                .run(move |conn| {
                    write_locked(
                        conn,
                        |conn| {
                            lock_open_requests(&person, conn)?;
                            lock_account(&person, conn)
                        },
                        |conn| {
                            let current: Vec<Self> = entries::table
                                .filter(entries::person_uuid.eq(&person))
                                .filter(
                                    entries::server_half_sealed
                                        .is_not_null()
                                        .or(entries::approval_key_sealed.is_not_null()),
                                )
                                .load(conn)?;
                            let lost: Vec<_> = current.into_iter().filter(broken).collect();
                            for row in &lost {
                                diesel::delete(keykeeper_helper_challenges::table.find(&row.uuid)).execute(conn)?;
                                diesel::update(entries::table.find(&row.uuid))
                                    .set((
                                        entries::helper_half_wrap.eq(None::<String>),
                                        entries::key_wrap.eq(None::<String>),
                                        entries::server_half_sealed.eq(None::<String>),
                                        entries::approval_key_sealed.eq(None::<String>),
                                        entries::needs_new_halves.eq(true),
                                    ))
                                    .execute(conn)?;
                            }
                            invalidate(lost, conn)
                        },
                    )
                })
                .await
                .map_res("Couldn't clear unreadable helper seals.")?;
            helpers::canceled(&changed, db).await;
        }
        Ok(SealCheck::Cleared {
            entries: unreadable,
        })
    }
}

/// What the check at start found (`Entry::check_seal_key`).
#[derive(Debug, PartialEq, Eq)]
pub enum SealCheck {
    /// The key opens every stored sealed value.
    Opens,
    /// It doesn't open `unreadable` of the `of` entries with sealed values,
    /// and nothing was changed.
    WrongKey {
        unreadable: usize,
        of: usize,
    },
    /// The key was replaced on purpose: the halves of these entries were cleared.
    Cleared {
        entries: usize,
    },
}

pub struct OwnerHelper {
    pub id: UserId,
    pub email: String,
    pub name: String,
    pub keys: Vec<HelperKey>,
}

fn not_msp_client_in(org: &OrganizationId, conn: &mut DbConnInner) -> QueryResult<bool> {
    Ok(msp_clients::table.filter(msp_clients::org_uuid.eq(org)).count().get_result::<i64>(conn)? == 0)
}

// Plan lookup uses the async connection. Only the organizations checked
// before the transaction can qualify by plan inside it.
#[derive(Clone, Default)]
pub(super) struct FamilyPlans(Vec<String>);

impl FamilyPlans {
    pub(super) async fn for_entries(ids: &[&str], db: &DbConn) -> ApiResult<Self> {
        let mut plans = Self::default();
        if crate::CONFIG.plans_enforced() && !ids.is_empty() {
            let orgs = db
                .run(|conn| {
                    entries::table
                        .filter(entries::uuid.eq_any(ids))
                        .select(entries::org_uuid)
                        .distinct()
                        .load::<Option<String>>(conn)
                })
                .await
                .map_res("Couldn't read your helpers.")?;
            for id in orgs.into_iter().flatten() {
                let owner = PlanOwner::Organization(OrganizationId::from(id.clone()));
                if plan_at(&owner, None, Utc::now().naive_utc(), db).await?.is_family() {
                    plans.0.push(id);
                }
            }
        }
        Ok(plans)
    }
}

impl Entry {
    pub(super) fn check_family(&self, plans: &FamilyPlans, conn: &mut DbConnInner) -> QueryResult<()> {
        if self.kind == "family" {
            let id = self.org_uuid.as_ref().ok_or_else(|| refuse(CHANGED))?;
            let org = OrganizationId::from(id.clone());
            let helper = self.helper_uuid.as_ref().ok_or_else(|| refuse(CHANGED))?;
            if !family_still_in(&org, plans.0.contains(id), conn)?
                || !confirmed_member_in(&self.person_uuid, &org, conn)?
                || !confirmed_owner_in(helper, &org, conn)?
            {
                return Err(refuse(CHANGED));
            }
        }
        Ok(())
    }
}

fn family_still_in(org: &OrganizationId, on_families_plan: bool, conn: &mut DbConnInner) -> QueryResult<bool> {
    if !not_msp_client_in(org, conn)? {
        return Ok(false);
    }
    if on_families_plan {
        return Ok(true);
    }
    let preset = org_setups::table
        .filter(org_setups::org_uuid.eq(org))
        .select(org_setups::preset)
        .first::<Option<String>>(conn)
        .optional()?
        .flatten();
    Ok(preset.as_deref() == Some(FAMILY_PRESET))
}

fn confirmed_member_in(user: &UserId, org: &OrganizationId, conn: &mut DbConnInner) -> QueryResult<bool> {
    Ok(users_organizations::table
        .filter(users_organizations::org_uuid.eq(org))
        .filter(users_organizations::user_uuid.eq(user))
        .filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
        .count()
        .get_result::<i64>(conn)?
        > 0)
}

fn confirmed_owner_in(user: &UserId, org: &OrganizationId, conn: &mut DbConnInner) -> QueryResult<bool> {
    Ok(users_organizations::table
        .filter(users_organizations::org_uuid.eq(org))
        .filter(users_organizations::user_uuid.eq(user))
        .filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
        .filter(users_organizations::atype.eq(MembershipType::Owner as i32))
        .count()
        .get_result::<i64>(conn)?
        > 0)
}

fn opted_out_in(user: &UserId, org: &OrganizationId, conn: &mut DbConnInner) -> QueryResult<bool> {
    Ok(keykeeper_family_helper_choices::table
        .find((user, org.to_string()))
        .select(keykeeper_family_helper_choices::opted_out)
        .first::<bool>(conn)
        .optional()?
        .unwrap_or(false))
}

impl FamilyChoice {
    /// Turns family owner helpers on or off for a confirmed member of a family.
    /// Turning them off deletes the family's entries for this member and
    /// returns whether it newly opted out along with the removed entries.
    pub async fn set(
        session: SignedIn,
        org: &OrganizationId,
        on: bool,
        list: Option<List>,
        db: &DbConn,
    ) -> ApiResult<(bool, Removed)> {
        let on_families_plan = if crate::CONFIG.plans_enforced() {
            plan_at(&PlanOwner::Organization(org.clone()), None, Utc::now().naive_utc(), db).await?.is_family()
        } else {
            false
        };
        let org = org.clone();
        change(session, Scope::Account, false, db, move |person, conn| {
            if !family_still_in(&org, on_families_plan, conn)? || !confirmed_member_in(person, &org, conn)? {
                return Err(refuse(NOT_FAMILY_MEMBER));
            }
            let was_opted_out = opted_out_in(person, &org, conn)?;
            if on {
                if list.is_some() {
                    return Err(refuse(INVALID));
                }
                diesel::delete(keykeeper_family_helper_choices::table.find((person, org.to_string()))).execute(conn)?;
                return Ok((false, Removed::default()));
            }
            let choice = Self {
                user_uuid: person.clone(),
                org_uuid: org.to_string(),
                opted_out: true,
            };
            crate::on_its_database!(
                conn,
                diesel::insert_into(keykeeper_family_helper_choices::table)
                    .values(&choice)
                    .on_conflict((
                        keykeeper_family_helper_choices::user_uuid,
                        keykeeper_family_helper_choices::org_uuid,
                    ))
                    .do_update()
                    .set(keykeeper_family_helper_choices::opted_out.eq(true))
                    .execute(conn)
            )?;
            let rows: Vec<Entry> = entries::table
                .filter(entries::person_uuid.eq(person))
                .filter(entries::kind.eq("family"))
                .filter(entries::org_uuid.eq(org.to_string()))
                .load(conn)?;
            List::at_removal(list, person, &rows, conn)?;
            for entry in &rows {
                diesel::delete(entries::table.find(&entry.uuid)).execute(conn)?;
            }
            Ok((!was_opted_out, invalidate(rows, conn)?))
        })
        .await
    }
}

/// Demotion ends the entries where the owner helped other members.
pub(super) fn end_family_owner_in(
    org: &OrganizationId,
    owner: &UserId,
    conn: &mut DbConnInner,
) -> QueryResult<Removed> {
    let rows: Vec<Entry> = entries::table
        .filter(entries::kind.eq("family"))
        .filter(entries::org_uuid.eq(org.to_string()))
        .filter(entries::helper_uuid.eq(owner))
        .load(conn)?;
    if rows.is_empty() {
        return Ok(Removed::default());
    }
    for entry in &rows {
        diesel::delete(entries::table.find(&entry.uuid)).execute(conn)?;
    }
    invalidate(rows, conn)
}

/// A member or owner leaving or removed from a family loses their opt-out and
/// any family entries there (as the member, and as an owner helping others),
/// in the removal's transaction.
pub(super) fn end_family_membership_in(
    org: &OrganizationId,
    user: &UserId,
    conn: &mut DbConnInner,
) -> QueryResult<Removed> {
    diesel::delete(keykeeper_family_helper_choices::table.find((user, org.to_string()))).execute(conn)?;
    let rows: Vec<Entry> = entries::table
        .filter(entries::kind.eq("family"))
        .filter(entries::org_uuid.eq(org.to_string()))
        .filter(entries::person_uuid.eq(user).or(entries::helper_uuid.eq(user)))
        .load(conn)?;
    if rows.is_empty() {
        return Ok(Removed::default());
    }
    for entry in &rows {
        diesel::delete(entries::table.find(&entry.uuid)).execute(conn)?;
    }
    invalidate(rows, conn)
}

// Read everyone whose requests may end before locking anything. Once the
// account or organization is locked, an acceptance can't add another person.
#[derive(Clone, Copy)]
pub(super) enum Affected<'a> {
    Helper(&'a UserId),
    Membership(&'a OrganizationId, &'a UserId),
    Family(&'a OrganizationId),
}

impl Affected<'_> {
    fn people(self, conn: &mut DbConnInner) -> QueryResult<Vec<UserId>> {
        let mut query = entries::table.select(entries::person_uuid).into_boxed();
        if let Self::Membership(org, _) | Self::Family(org) = self {
            query = query.filter(entries::kind.eq("family")).filter(entries::org_uuid.eq(org.to_string()));
        }
        let mut people = if let Self::Helper(user) | Self::Membership(_, user) = self {
            let mut ids = query.filter(entries::helper_uuid.eq(user)).load::<UserId>(conn)?;
            ids.push(user.clone());
            ids
        } else {
            query.load(conn)?
        };
        people.sort_by_key(ToString::to_string);
        people.dedup();
        Ok(people)
    }

    pub(super) fn before(self, conn: &mut DbConnInner) -> QueryResult<Vec<UserId>> {
        let people = self.people(conn)?;
        Ok(before_locks(people))
    }

    pub(super) fn covered(self, locked: &[UserId], conn: &mut DbConnInner) -> QueryResult<bool> {
        Ok(self.people(conn)?.iter().all(|id| locked.contains(id)))
    }
}

#[cfg(test)]
tokio::task_local! {
    // A new person who joined between the first read and the locks.
    pub static JOINED: UserId;
}

fn before_locks(people: Vec<UserId>) -> Vec<UserId> {
    #[cfg(test)]
    let people = people.into_iter().filter(|id| !JOINED.try_with(|late| late == id).unwrap_or(false)).collect();
    people
}

pub(super) fn lock_requests(people: &[UserId], conn: &mut DbConnInner) -> QueryResult<()> {
    for id in people {
        lock_open_requests(id, conn)?;
    }
    Ok(())
}

pub(super) fn lock_family(
    org: &OrganizationId,
    mut people: Vec<UserId>,
    moving: &[UserId],
    conn: &mut DbConnInner,
) -> QueryResult<()> {
    let affected = Affected::Family(org);
    people.extend_from_slice(moving);
    people.sort_by_key(ToString::to_string);
    people.dedup();
    lock_requests(&people, conn)?;
    for user in moving {
        super::keykeeper_stale_memberships::lock_person(user, conn)?;
    }
    super::keykeeper_family_people::lock_organization(org, conn)?;
    if !affected.covered(&people, conn)? {
        return Err(refuse(CHANGED));
    }
    Ok(())
}

pub(super) fn end_family_in(org: &OrganizationId, conn: &mut DbConnInner) -> QueryResult<Removed> {
    let id = org.to_string();
    let family = entries::table.filter(entries::kind.eq("family")).filter(entries::org_uuid.eq(&id));
    let rows = family.load::<Entry>(conn)?;
    diesel::delete(family).execute(conn)?;
    invalidate(rows, conn)
}

pub(super) async fn end_family(org: &OrganizationId, db: &DbConn) -> EmptyResult {
    let result = db
        .run(|conn| {
            let people = Affected::Family(org).before(conn)?;
            write_locked(conn, |conn| lock_family(org, people, &[], conn), |conn| end_family_in(org, conn))
        })
        .await;
    let ended = helper_result(result, "Couldn't remove family helpers.")?;
    helpers::notify_family_ended(org, &ended, db).await;
    Ok(())
}

/// A family whose plan changed or lapsed isn't a family anymore, and nothing
/// tells its helpers so: from then on `check_family` refuses its entries, and
/// the clock cancels each request one of them approved that hasn't ended, as
/// when the family is deleted or the owner stops being one. The entries stay
/// for when the plan comes back.
pub async fn end_lapsed_family_approvals(db: &DbConn) -> ApiResult<Removed> {
    use crate::db::keykeeper_schema::keykeeper_recovery_requests as requests;
    let read = db
        .run(|conn| {
            let approvers: Vec<String> = requests::table
                .filter(requests::state.eq_any(super::keykeeper_recovery::OPEN_STATES))
                .filter(requests::approved_by.is_not_null())
                .select(requests::approved_by.assume_not_null())
                .distinct()
                .load(conn)?;
            entries::table
                .filter(entries::uuid.eq_any(approvers))
                .filter(entries::kind.eq("family"))
                .load::<Entry>(conn)
        })
        .await
        .map_res("Couldn't read families' approvals.")?;
    let mut ended = Removed::default();
    if read.is_empty() {
        return Ok(ended);
    }
    let plans = FamilyPlans::for_entries(&read.iter().map(|e| e.uuid.as_str()).collect::<Vec<_>>(), db).await?;
    for entry in read {
        let (plans, person) = (plans.clone(), entry.person_uuid.clone());
        let result = db
            .run(move |conn| {
                write_locked(
                    conn,
                    |conn| {
                        lock_open_requests(&person, conn)?;
                        lock_account(&person, conn)
                    },
                    |conn| {
                        let Some(current) = entries::table.find(&entry.uuid).first::<Entry>(conn).optional()? else {
                            return Ok(Vec::new());
                        };
                        match current.check_family(&plans, conn) {
                            Err(diesel::result::Error::QueryBuilderError(e)) if e.is::<Refused>() => cancel_open(
                                &person,
                                CANCELED_BY_HELPER_CHANGE,
                                |r| r.approved_by.as_deref() == Some(&current.uuid),
                                Utc::now().naive_utc(),
                                conn,
                            ),
                            other => other.map(|()| Vec::new()),
                        }
                    },
                )
            })
            .await;
        ended.canceled.extend(helper_result(result, "Couldn't end a family's approvals.")?);
    }
    Ok(ended)
}

/// Whether an organization has any family helper entry.
pub(super) fn has_family_entries(org: &OrganizationId, conn: &mut DbConnInner) -> QueryResult<bool> {
    diesel::select(diesel::dsl::exists(
        entries::table.filter(entries::kind.eq("family")).filter(entries::org_uuid.eq(org.to_string())),
    ))
    .get_result(conn)
}

pub(super) fn lock_helper(user: &UserId, people: &[UserId], conn: &mut DbConnInner) -> QueryResult<()> {
    let affected = Affected::Helper(user);
    lock_requests(people, conn)?;
    lock_account(user, conn)?;
    if !affected.covered(people, conn)? {
        return Err(refuse(CHANGED));
    }
    Ok(())
}

pub(super) fn helper_result<T>(result: QueryResult<T>, failed: &str) -> ApiResult<T> {
    match result {
        Err(diesel::result::Error::QueryBuilderError(e)) if e.is::<Refused>() => err!(e.to_string()),
        other => answer(other, failed),
    }
}

/// Removes every helper entry both ways for `user` (and `keykeeper_helper_keys`
/// when `delete_keys` is set), canceling open requests approved by removed
/// entries. When `invalidate_own` is false, the caller cancels `user`'s own
/// requests separately (as Strict turning on does).
pub(super) fn clear_all_for_user_in(
    user: &UserId,
    delete_keys: bool,
    invalidate_own: bool,
    conn: &mut DbConnInner,
) -> QueryResult<Removed> {
    let email = users::table.find(user).select(users::email).first::<String>(conn).optional()?;
    if let Some(email) = email {
        diesel::delete(entries::table.filter(entries::invited_email.eq(email))).execute(conn)?;
    }
    let rows: Vec<Entry> =
        entries::table.filter(entries::person_uuid.eq(user).or(entries::helper_uuid.eq(user))).load(conn)?;
    for entry in &rows {
        diesel::delete(entries::table.find(&entry.uuid)).execute(conn)?;
    }
    if delete_keys {
        diesel::delete(keys::table.filter(keys::helper_uuid.eq(user))).execute(conn)?;
    }
    let to_invalidate = if invalidate_own {
        rows.clone()
    } else {
        rows.iter().filter(|r| r.person_uuid != *user).cloned().collect()
    };
    let mut removed = invalidate(to_invalidate, conn)?;
    removed.entries = rows;
    Ok(removed)
}

/// Removes every helper entry both ways for `user` in a locked transaction,
/// before an account is deleted or when joining an MSP's staff.
pub async fn remove_all_for_user(user: &UserId, delete_keys: bool, db: &DbConn) -> ApiResult<Removed> {
    let user = user.clone();
    let result = db
        .run(move |conn| {
            let people = Affected::Helper(&user).before(conn)?;
            write_locked(
                conn,
                |conn| lock_helper(&user, &people, conn),
                |conn| clear_all_for_user_in(&user, delete_keys, true, conn),
            )
        })
        .await;
    helper_result(result, "Couldn't remove helper entries.")
}

/// Clears every entry's halves, wraps, sealed values, and key wrap for the
/// person whose user key is changing, and marks each `needs_new_halves` in the
/// key change's transaction. Entries where the person is someone else's helper
/// stay untouched.
pub(super) fn clear_person_halves_at_key_change(user: &UserId, conn: &mut DbConnInner) -> QueryResult<()> {
    let ids: Vec<String> = entries::table.filter(entries::person_uuid.eq(user)).select(entries::uuid).load(conn)?;
    if ids.is_empty() {
        return Ok(());
    }
    diesel::delete(keykeeper_helper_challenges::table.filter(keykeeper_helper_challenges::entry_uuid.eq_any(&ids)))
        .execute(conn)?;
    diesel::update(entries::table.filter(entries::person_uuid.eq(user)))
        .set((
            entries::helper_half_wrap.eq(None::<String>),
            entries::server_half_sealed.eq(None::<String>),
            entries::approval_key_sealed.eq(None::<String>),
            entries::key_wrap.eq(None::<String>),
            entries::needs_new_halves.eq(true),
        ))
        .execute(conn)
        .map(drop)
}

pub struct List {
    pub sealed: String,
    pub counter: i64,
}
impl List {
    fn at_removal(list: Option<Self>, user: &UserId, rows: &[Entry], conn: &mut DbConnInner) -> QueryResult<()> {
        let listed = rows.iter().any(|row| row.confirmed_key_sha256.is_some() || row.needs_new_halves);
        match (listed, list) {
            (true, Some(list)) => list.write(user, conn),
            (true, None) => Err(refuse(COUNTER)),
            (false, Some(_)) => Err(refuse(INVALID)),
            (false, None) => Ok(()),
        }
    }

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

    /// Re-seals the existing helper list under the new user key at the same
    /// counter during a key change (the one exception to counter + 1, M8).
    pub(super) fn write_at_key_change(self, user: &UserId, conn: &mut DbConnInner) -> QueryResult<()> {
        let stored = AccountRecovery::read(user, conn)?;
        let Some(stored) = stored.filter(|r| r.helper_list.is_some() && r.helper_list_counter > 0) else {
            return Err(refuse(COUNTER));
        };
        if self.counter != stored.helper_list_counter {
            return Err(refuse(COUNTER));
        }
        diesel::update(account::table.filter(account::user_uuid.eq(user)))
            .set(account::helper_list.eq(&self.sealed))
            .execute(conn)
            .map(drop)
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
        let plans = FamilyPlans::for_entries(&[id], db).await?;
        change(session, Scope::Entry(id), true, db, move |user, conn| {
            let mut row = Self::read(id, conn)?;
            row.check_family(&plans, conn)?;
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
        // A list that only drops entries (a helper stopped, an owner left, or
        // Strict emptied it) is written again even under Strict; new halves
        // are a helper being set up, which Strict and MSP staff refuse.
        let setup = confirm.is_some() || !halves.is_empty();
        let ids: Vec<_> = halves.iter().map(|pair| pair.entry_id.as_str()).collect();
        let plans = FamilyPlans::for_entries(&ids, db).await?;
        let helpers = db
            .run(|conn| {
                entries::table
                    .filter(entries::person_uuid.eq(&session.user))
                    .filter(entries::uuid.eq_any(&ids))
                    .select(entries::helper_uuid)
                    .load::<Option<UserId>>(conn)
            })
            .await
            .map_res("Couldn't read your helpers.")?;
        let helpers = before_locks(helpers.into_iter().flatten().collect());
        change(session, Scope::People(&helpers), setup, db, |user, conn| {
            self.write(user, conn)?;
            let mut saved = Vec::new();
            for pair in halves {
                let mut row = Entry::read(&pair.entry_id, conn)?;
                if row.person_uuid != *user {
                    return Err(refuse(CHANGED));
                }
                let key = row.key(conn)?;
                let helper = row.helper_uuid.as_ref().ok_or_else(|| refuse(CHANGED))?;
                row.check_family(&plans, conn)?;
                if !helpers.contains(helper) || Strict::read(helper, conn)?.on || MspStaff::staff_in(helper, conn) {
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
