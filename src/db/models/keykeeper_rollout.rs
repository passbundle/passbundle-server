// Keykeeper: what the Rollout page reads (DESIGN.md, "Rollout", in the meta
// repo): an organization's people's names and emails, their devices, their
// two-step login and ways back, the newest of each kind of thing each of them
// did in the organization's event log, when each was let in, and its logins
// in shared folders. Read only: the page records nothing of its own.

use std::collections::{HashMap, HashSet};

use chrono::NaiveDateTime;
use diesel::{dsl::max, prelude::*};

use crate::{
    api::ApiResult,
    db::{
        DbConn, DbConnInner,
        keykeeper_schema::{keykeeper_account_recovery, keykeeper_recovery_codes},
        schema::{ciphers, ciphers_collections, devices, event, twofactor, users},
    },
    error::MapResult,
};

use super::{CipherId, MembershipId, OrganizationId, UserId};

/// How many ids go in one `IN (...)`, well under SQLite's limit on a
/// statement's variables.
const CHUNK: usize = 500;

/// Upstream's login item type.
const LOGIN: i32 = 1;

/// Upstream's "confirmed" event: an owner or admin let the member in.
const CONFIRMED: i32 = 1501;

/// Two-step login types at or above this are upstream's own bookkeeping
/// (challenges, remembered devices), not a method someone turned on.
const TWO_STEP_METHODS_BELOW: i32 = 1000;

/// Someone's name and email, as their account has them.
pub struct Person {
    pub email: String,
    pub name: String,
}

/// One of someone's devices: its type (upstream's device types) and when it
/// last signed in or renewed its session.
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

fn read_people(users: &[UserId], conn: &mut DbConnInner) -> QueryResult<HashMap<UserId, Person>> {
    let mut found = HashMap::new();
    for chunk in users.chunks(CHUNK) {
        let rows = users::table
            .filter(users::uuid.eq_any(chunk))
            .select((users::uuid, users::email, users::name))
            .load::<(UserId, String, String)>(conn)?;
        for (id, email, name) in rows {
            found.insert(
                id,
                Person {
                    email,
                    name,
                },
            );
        }
    }
    Ok(found)
}

/// Each person's name and email, by account.
pub async fn people(users: Vec<UserId>, conn: &DbConn) -> ApiResult<HashMap<UserId, Person>> {
    conn.run(move |conn| read_people(&users, conn)).await.map_res("Error reading an organization's people")
}

fn read_devices(users: &[UserId], conn: &mut DbConnInner) -> QueryResult<Vec<DeviceSeen>> {
    let mut found = Vec::new();
    for chunk in users.chunks(CHUNK) {
        let rows = devices::table
            .filter(devices::user_uuid.eq_any(chunk))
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

/// Every device these people signed in on, from the server's own record of
/// each sign-in and session renewal.
pub async fn devices_of(users: Vec<UserId>, conn: &DbConn) -> ApiResult<Vec<DeviceSeen>> {
    conn.run(move |conn| read_devices(&users, conn)).await.map_res("Error reading an organization's devices")
}

fn read_two_step(users: &[UserId], conn: &mut DbConnInner) -> QueryResult<HashSet<UserId>> {
    let mut found = HashSet::new();
    for chunk in users.chunks(CHUNK) {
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

/// Those of these people with a two-step login method on.
pub async fn with_two_step(users: Vec<UserId>, conn: &DbConn) -> ApiResult<HashSet<UserId>> {
    conn.run(move |conn| read_two_step(&users, conn)).await.map_res("Error reading two-step login")
}

fn read_codes(users: &[UserId], conn: &mut DbConnInner) -> QueryResult<HashSet<UserId>> {
    let mut found = HashSet::new();
    for chunk in users.chunks(CHUNK) {
        found.extend(
            keykeeper_recovery_codes::table
                .filter(keykeeper_recovery_codes::user_uuid.eq_any(chunk))
                .select(keykeeper_recovery_codes::user_uuid)
                .load::<UserId>(conn)?,
        );
    }
    Ok(found)
}

/// Those of these people with a recovery code saved (DESIGN.md, "The
/// recovery code (D47.1)"). Whether they have one, never anything of it.
pub async fn with_recovery_code(users: Vec<UserId>, conn: &DbConn) -> ApiResult<HashSet<UserId>> {
    conn.run(move |conn| read_codes(&users, conn)).await.map_res("Error reading recovery codes")
}

fn read_strict(users: &[UserId], conn: &mut DbConnInner) -> QueryResult<HashSet<UserId>> {
    let mut found = HashSet::new();
    for chunk in users.chunks(CHUNK) {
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

/// Those of these people who chose Strict (D54): no way back, on purpose.
pub async fn with_strict(users: Vec<UserId>, conn: &DbConn) -> ApiResult<HashSet<UserId>> {
    conn.run(move |conn| read_strict(&users, conn)).await.map_res("Error reading Strict")
}

fn read_newest(org: &OrganizationId, types: Vec<i32>, conn: &mut DbConnInner) -> QueryResult<Vec<Newest>> {
    let rows = event::table
        .filter(event::org_uuid.eq(org))
        .filter(event::event_type.eq_any(types))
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

/// The newest event of each of these types by each person in the
/// organization's log: one row per person and type, however long the log.
pub async fn newest_activity(org: &OrganizationId, types: &[i32], conn: &DbConn) -> ApiResult<Vec<Newest>> {
    let (org, types) = (org.clone(), types.to_vec());
    conn.run(move |conn| read_newest(&org, types, conn)).await.map_res("Error reading the event log")
}

fn read_joined(org: &OrganizationId, conn: &mut DbConnInner) -> QueryResult<HashMap<MembershipId, NaiveDateTime>> {
    let rows = event::table
        .filter(event::org_uuid.eq(org))
        .filter(event::event_type.eq(CONFIRMED))
        .filter(event::org_user_uuid.is_not_null())
        .group_by(event::org_user_uuid)
        .select((event::org_user_uuid, max(event::event_date)))
        .load::<(Option<MembershipId>, Option<NaiveDateTime>)>(conn)?;
    Ok(rows.into_iter().filter_map(|(member, at)| Some((member?, at?))).collect())
}

/// When each membership was let in (upstream's "confirmed" event), where the
/// log has it: not for the organization's first owner, or while the log was
/// off.
pub async fn joined_at(org: &OrganizationId, conn: &DbConn) -> ApiResult<HashMap<MembershipId, NaiveDateTime>> {
    let org = org.clone();
    conn.run(move |conn| read_joined(&org, conn)).await.map_res("Error reading the event log")
}

fn read_shared_logins(org: &OrganizationId, conn: &mut DbConnInner) -> QueryResult<Vec<CipherId>> {
    ciphers::table
        .inner_join(ciphers_collections::table.on(ciphers_collections::cipher_uuid.eq(ciphers::uuid)))
        .filter(ciphers::organization_uuid.eq(org))
        .filter(ciphers::atype.eq(LOGIN))
        .filter(ciphers::deleted_at.is_null())
        .select(ciphers::uuid)
        .distinct()
        .load::<CipherId>(conn)
}

/// How many of the organization's logins, outside the trash, are in at least
/// one of its shared folders. A count only: nothing about which.
pub async fn logins_in_shared_folders(org: &OrganizationId, conn: &DbConn) -> ApiResult<usize> {
    let org = org.clone();
    let ids: Vec<CipherId> = conn
        .run(move |conn| read_shared_logins(&org, conn))
        .await
        .map_res("Error counting the organization's logins")?;
    Ok(ids.len())
}
