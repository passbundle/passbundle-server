// Keykeeper: what the Rollout page reads (DESIGN.md, "Rollout", in the meta
// repo): an organization's own people, their addresses, and, for those an
// owner or admin has let in, their names, devices, two-step login and ways
// back; the newest of each kind of thing each did in the organization's
// event log, when each was let in, and its logins in shared folders. Read
// only, each column it needs and no more, and all of a page at one instant
// (`page_facts`). The page records nothing of its own.

use std::collections::{HashMap, HashSet};

use chrono::NaiveDateTime;
use diesel::{
    dsl::{count, exists, max, not},
    prelude::*,
};

use crate::{
    api::ApiResult,
    db::{
        DbConn, DbConnInner,
        keykeeper_schema::{
            keykeeper_account_recovery, keykeeper_member_health, keykeeper_recovery_codes, msp_clients, msp_memberships,
        },
        schema::{ciphers, ciphers_collections, devices, event, organizations, twofactor, users, users_organizations},
    },
    error::MapResult,
};

use super::{MembershipId, MembershipStatus, MspId, OrganizationId, UserId};

/// How many ids go in one `IN (...)`, well under SQLite's limit on a
/// statement's variables.
pub const CHUNK: usize = 500;

/// Upstream's login item type.
const LOGIN: i32 = 1;

/// Upstream's "confirmed" event: an owner or admin let the member in.
const CONFIRMED_EVENT: i32 = 1501;

/// Two-step login types at or above this are upstream's own bookkeeping
/// (challenges, remembered devices), not a method someone turned on.
const TWO_STEP_METHODS_BELOW: i32 = 1000;

/// One of an organization's own people: invited, waiting, or let in. Never a
/// revoked member, and never one of its MSP's people.
#[derive(Clone, Debug)]
pub struct RosterEntry {
    pub member: MembershipId,
    pub user: UserId,
    pub status: i32,
    /// Enrolled in the organization's account recovery.
    pub org_can_recover: bool,
}

impl RosterEntry {
    /// Let in by an owner or admin: only then does the page describe the
    /// account.
    pub fn confirmed(&self) -> bool {
        self.status == MembershipStatus::Confirmed as i32
    }
}

/// One of someone's devices that finished signing in: its type (upstream's
/// device types) and when it last checked in (a sign-in, a session renewal,
/// or another update of the device, such as registering for notifications).
pub struct DeviceSeen {
    pub user: UserId,
    pub atype: i32,
    pub last: NaiveDateTime,
}

/// The newest event of one type by one person in the organization's log.
pub struct Newest {
    pub user: UserId,
    pub event_type: i32,
    pub at: NaiveDateTime,
}

/// "Members' own passwords" added up over the people who reported.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OwnNumbers {
    pub reported: usize,
    pub weak: i64,
    pub reused: i64,
}

/// Everything a page is worked out from, read at one instant.
pub struct Facts {
    pub roster: Vec<RosterEntry>,
    /// Each person's address: all the page says of someone not let in yet.
    pub emails: HashMap<UserId, String>,
    /// The names of those let in.
    pub names: HashMap<UserId, String>,
    /// The devices of those let in.
    pub devices: Vec<DeviceSeen>,
    pub two_step: HashSet<UserId>,
    pub codes: HashSet<UserId>,
    pub strict: HashSet<UserId>,
    pub newest: Vec<Newest>,
    pub joined: HashMap<MembershipId, NaiveDateTime>,
    pub shared_logins: i64,
    /// Members' own passwords, when the caller asked for them.
    pub own: Option<OwnNumbers>,
}

/// The organization's own people, in one query: its MSP's people are left
/// out in the same statement that lists the rest (`NOT EXISTS`), so someone
/// the MSP removes while a page is read is never counted as the client's.
pub fn read_roster(org: &OrganizationId, conn: &mut DbConnInner) -> QueryResult<Vec<RosterEntry>> {
    let rows = users_organizations::table
        .filter(users_organizations::org_uuid.eq(org))
        .filter(users_organizations::status.ge(MembershipStatus::Invited as i32))
        .filter(not(exists(
            msp_memberships::table.filter(msp_memberships::membership_uuid.eq(users_organizations::uuid)),
        )))
        .select((
            users_organizations::uuid,
            users_organizations::user_uuid,
            users_organizations::status,
            users_organizations::reset_password_key.is_not_null(),
        ))
        .load::<(MembershipId, UserId, i32, bool)>(conn)?;
    Ok(rows
        .into_iter()
        .map(|(member, user, status, org_can_recover)| RosterEntry {
            member,
            user,
            status,
            org_can_recover,
        })
        .collect())
}

fn read_emails(people: &[UserId], conn: &mut DbConnInner) -> QueryResult<HashMap<UserId, String>> {
    let mut found = HashMap::new();
    for chunk in people.chunks(CHUNK) {
        found.extend(users::table.filter(users::uuid.eq_any(chunk)).select((users::uuid, users::email)).load::<(
            UserId,
            String,
        )>(
            conn
        )?);
    }
    Ok(found)
}

fn read_names(people: &[UserId], conn: &mut DbConnInner) -> QueryResult<HashMap<UserId, String>> {
    let mut found = HashMap::new();
    for chunk in people.chunks(CHUNK) {
        found.extend(users::table.filter(users::uuid.eq_any(chunk)).select((users::uuid, users::name)).load::<(
            UserId,
            String,
        )>(
            conn
        )?);
    }
    Ok(found)
}

/// Devices that finished signing in. A device that only started (its first
/// password, waiting for the second step) is kept with the same time for
/// when it was made and last updated (upstream's `Device::is_new`), and isn't
/// one.
fn read_devices(people: &[UserId], conn: &mut DbConnInner) -> QueryResult<Vec<DeviceSeen>> {
    let mut found = Vec::new();
    for chunk in people.chunks(CHUNK) {
        let rows = devices::table
            .filter(devices::user_uuid.eq_any(chunk))
            .filter(devices::created_at.ne(devices::updated_at))
            .select((devices::user_uuid, devices::atype, devices::updated_at))
            .load::<(UserId, i32, NaiveDateTime)>(conn)?;
        found.extend(rows.into_iter().map(|(user, atype, last)| DeviceSeen {
            user,
            atype,
            last,
        }));
    }
    Ok(found)
}

fn read_two_step(people: &[UserId], conn: &mut DbConnInner) -> QueryResult<HashSet<UserId>> {
    let mut found = HashSet::new();
    for chunk in people.chunks(CHUNK) {
        found.extend(
            twofactor::table
                .filter(twofactor::user_uuid.eq_any(chunk))
                .filter(twofactor::atype.lt(TWO_STEP_METHODS_BELOW))
                .filter(twofactor::enabled.eq(true))
                .select(twofactor::user_uuid)
                .load::<UserId>(conn)?,
        );
    }
    Ok(found)
}

/// Whether each has a recovery code saved (D47.1), never anything of it.
fn read_codes(people: &[UserId], conn: &mut DbConnInner) -> QueryResult<HashSet<UserId>> {
    let mut found = HashSet::new();
    for chunk in people.chunks(CHUNK) {
        found.extend(
            keykeeper_recovery_codes::table
                .filter(keykeeper_recovery_codes::user_uuid.eq_any(chunk))
                .select(keykeeper_recovery_codes::user_uuid)
                .load::<UserId>(conn)?,
        );
    }
    Ok(found)
}

/// Those who chose Strict (D54): no way back, on purpose.
fn read_strict(people: &[UserId], conn: &mut DbConnInner) -> QueryResult<HashSet<UserId>> {
    let mut found = HashSet::new();
    for chunk in people.chunks(CHUNK) {
        found.extend(
            keykeeper_account_recovery::table
                .filter(keykeeper_account_recovery::user_uuid.eq_any(chunk))
                .filter(keykeeper_account_recovery::strict.eq(true))
                .select(keykeeper_account_recovery::user_uuid)
                .load::<UserId>(conn)?,
        );
    }
    Ok(found)
}

/// The newest event of each of these types by each person in the
/// organization's log: one row per person and type, however long the log.
fn read_newest(org: &OrganizationId, types: &[i32], conn: &mut DbConnInner) -> QueryResult<Vec<Newest>> {
    let rows = event::table
        .filter(event::org_uuid.eq(org))
        .filter(event::event_type.eq_any(types.to_vec()))
        .filter(event::act_user_uuid.is_not_null())
        .group_by((event::act_user_uuid, event::event_type))
        .select((event::act_user_uuid, event::event_type, max(event::event_date)))
        .load::<(Option<UserId>, i32, Option<NaiveDateTime>)>(conn)?;
    Ok(rows
        .into_iter()
        .filter_map(|(user, event_type, at)| {
            Some(Newest {
                user: user?,
                event_type,
                at: at?,
            })
        })
        .collect())
}

/// When each membership was let in (upstream's "confirmed" event), where the
/// log has it: not for the organization's first owner, or while the log was
/// off, or after the log let it go.
fn read_joined(org: &OrganizationId, conn: &mut DbConnInner) -> QueryResult<HashMap<MembershipId, NaiveDateTime>> {
    let rows = event::table
        .filter(event::org_uuid.eq(org))
        .filter(event::event_type.eq(CONFIRMED_EVENT))
        .filter(event::org_user_uuid.is_not_null())
        .group_by(event::org_user_uuid)
        .select((event::org_user_uuid, max(event::event_date)))
        .load::<(Option<MembershipId>, Option<NaiveDateTime>)>(conn)?;
    Ok(rows.into_iter().filter_map(|(member, at)| Some((member?, at?))).collect())
}

/// How many of the organization's logins, outside the trash, are in at least
/// one of its shared folders, counted by the database: nothing about which.
fn read_shared_logins(org: &OrganizationId, conn: &mut DbConnInner) -> QueryResult<i64> {
    ciphers::table
        .inner_join(ciphers_collections::table.on(ciphers_collections::cipher_uuid.eq(ciphers::uuid)))
        .filter(ciphers::organization_uuid.eq(org))
        .filter(ciphers::atype.eq(LOGIN))
        .filter(ciphers::deleted_at.is_null())
        .select(count(ciphers::uuid).aggregate_distinct())
        .get_result::<i64>(conn)
}

/// Members' own passwords, weak and reused, added up over these people.
fn read_own(people: &[UserId], conn: &mut DbConnInner) -> QueryResult<OwnNumbers> {
    let mut own = OwnNumbers::default();
    for chunk in people.chunks(CHUNK) {
        let rows = keykeeper_member_health::table
            .filter(keykeeper_member_health::user_uuid.eq_any(chunk))
            .select((keykeeper_member_health::weak, keykeeper_member_health::reused))
            .load::<(i32, i32)>(conn)?;
        own.reported += rows.len();
        for (weak, reused) in rows {
            own.weak += i64::from(weak);
            own.reused += i64::from(reused);
        }
    }
    Ok(own)
}

/// What a page needs for this roster: everyone's address, and only for those
/// let in, anything about their account. `types` are the event types that
/// count as activity.
pub fn read_facts(
    org: &OrganizationId,
    roster: Vec<RosterEntry>,
    types: &[i32],
    own_numbers: bool,
    conn: &mut DbConnInner,
) -> QueryResult<Facts> {
    let everyone: Vec<UserId> = roster.iter().map(|r| r.user.clone()).collect();
    let confirmed: Vec<UserId> = roster.iter().filter(|r| r.confirmed()).map(|r| r.user.clone()).collect();
    Ok(Facts {
        emails: read_emails(&everyone, conn)?,
        names: read_names(&confirmed, conn)?,
        devices: read_devices(&confirmed, conn)?,
        two_step: read_two_step(&confirmed, conn)?,
        codes: read_codes(&confirmed, conn)?,
        strict: read_strict(&confirmed, conn)?,
        newest: read_newest(org, types, conn)?,
        joined: read_joined(org, conn)?,
        shared_logins: read_shared_logins(org, conn)?,
        own: if own_numbers {
            Some(read_own(&confirmed, conn)?)
        } else {
            None
        },
        roster,
    })
}

/// Reads in one transaction that sees the database at one instant: on
/// PostgreSQL a repeatable-read, read-only transaction (each statement would
/// otherwise see its own moment), on SQLite a deferred one, whose first read
/// fixes what the rest see.
fn snapshot<T>(conn: &mut DbConnInner, read: impl FnOnce(&mut DbConnInner) -> QueryResult<T>) -> QueryResult<T> {
    conn.transaction(|conn| {
        match conn {
            #[cfg(postgresql)]
            DbConnInner::Postgresql(pg) => {
                diesel::sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY").execute(pg)?;
            }
            #[cfg(sqlite)]
            DbConnInner::Sqlite(_) => {}
        }
        read(conn)
    })
}

/// An organization's page facts, the roster and all, at one instant.
pub async fn page_facts(org: &OrganizationId, types: &[i32], own_numbers: bool, conn: &DbConn) -> ApiResult<Facts> {
    let (org, types) = (org.clone(), types.to_vec());
    conn.run(move |conn| {
        snapshot(conn, |conn| {
            let roster = read_roster(&org, conn)?;
            read_facts(&org, roster, &types, own_numbers, conn)
        })
    })
    .await
    .map_res("Error reading the organization's rollout")
}

/// Someone's membership in an organization, as much as deciding what they
/// see needs: its id, status, and role.
pub async fn membership_of(
    org: &OrganizationId,
    user: &UserId,
    conn: &DbConn,
) -> ApiResult<Option<(MembershipId, i32, i32)>> {
    let (org, user) = (org.clone(), user.clone());
    conn.run(move |conn| {
        users_organizations::table
            .filter(users_organizations::org_uuid.eq(org))
            .filter(users_organizations::user_uuid.eq(user))
            .select((users_organizations::uuid, users_organizations::status, users_organizations::atype))
            .first::<(MembershipId, i32, i32)>(conn)
            .optional()
    })
    .await
    .map_res("Error reading a membership")
}

/// An organization's name, if it exists.
pub async fn organization_name(org: &OrganizationId, conn: &DbConn) -> ApiResult<Option<String>> {
    let org = org.clone();
    conn.run(move |conn| {
        organizations::table
            .filter(organizations::uuid.eq(org))
            .select(organizations::name)
            .first::<String>(conn)
            .optional()
    })
    .await
    .map_res("Error reading an organization")
}

/// An MSP's clients, by organization.
pub async fn msp_client_orgs(msp: &MspId, conn: &DbConn) -> ApiResult<Vec<OrganizationId>> {
    let msp = msp.clone();
    conn.run(move |conn| {
        msp_clients::table
            .filter(msp_clients::msp_uuid.eq(msp))
            .select(msp_clients::org_uuid)
            .order(msp_clients::org_uuid)
            .load::<OrganizationId>(conn)
    })
    .await
    .map_res("Error reading an MSP's clients")
}
