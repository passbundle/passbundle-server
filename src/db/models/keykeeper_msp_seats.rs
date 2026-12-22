// Keykeeper: seats by client. The server bills nothing itself; it records,
// once a day, how many seats each of an MSP's clients has, so the MSP can
// bill each client for its own. A seat is a member of the client who has
// joined (accepted or confirmed), isn't revoked, and isn't one of the MSP's
// staff. Each row copies the client's name, and nothing refers to the
// organization, so a month stays readable after a client leaves, is renamed,
// or is deleted. See DESIGN.md, "Seats by client", in the meta repo.

use std::collections::{BTreeMap, HashMap, HashSet};

use diesel::prelude::*;

use crate::{
    api::{ApiResult, EmptyResult},
    db::{
        DbConn, DbConnInner,
        keykeeper_schema::{msp_client_seats, msp_clients, msp_staff, msps, org_seats},
        schema::{organizations, users_organizations},
    },
    error::MapResult,
};

use super::{MembershipId, MembershipStatus, MspId, MspRole, OrganizationId, UserId};

/// One client's seats on one day (UTC, `YYYY-MM-DD`), with its name then.
#[derive(Clone, Debug, PartialEq, Eq, Identifiable, Queryable, Insertable)]
#[diesel(table_name = msp_client_seats)]
#[diesel(primary_key(msp_uuid, org_uuid, day))]
pub struct ClientSeats {
    pub msp_uuid: MspId,
    pub org_uuid: OrganizationId,
    pub day: String,
    pub seats: i32,
    pub org_name: String,
    /// Whether it was marked as the MSP's own company at this reading
    /// (keykeeper_msp_own_company.rs).
    pub own_company: bool,
    /// Whether the MSP's pool was in effect at this reading: in a trial,
    /// paid, or in grace. A day it wasn't isn't billed (DESIGN.md, "Plans
    /// and billing", "Learning who has paid").
    pub in_effect: bool,
}

impl ClientSeats {
    /// Records readings of one side only, each replacing that client's
    /// earlier reading of the same day under the same MSP. Only tests write
    /// one side alone: the daily job writes both at once (`record_day`).
    #[cfg(test)]
    pub async fn record(rows: Vec<Self>, conn: &DbConn) -> EmptyResult {
        if rows.is_empty() {
            return Ok(());
        }
        conn.run(move |conn| {
            conn.transaction(|conn| {
                for row in &rows {
                    diesel::delete(
                        msp_client_seats::table
                            .filter(msp_client_seats::msp_uuid.eq(&row.msp_uuid))
                            .filter(msp_client_seats::org_uuid.eq(&row.org_uuid))
                            .filter(msp_client_seats::day.eq(&row.day)),
                    )
                    .execute(conn)?;
                    diesel::insert_into(msp_client_seats::table).values(row).execute(conn)?;
                }
                Ok::<(), diesel::result::Error>(())
            })
            .map_res("Error recording clients' seats")
        })
        .await
    }

    /// An MSP's readings from `from` up to, not including, `until` (both days).
    pub async fn find_between(msp_uuid: &MspId, from: &str, until: &str, conn: &DbConn) -> ApiResult<Vec<Self>> {
        let (from, until) = (from.to_owned(), until.to_owned());
        conn.run(move |conn| {
            msp_client_seats::table
                .filter(msp_client_seats::msp_uuid.eq(msp_uuid))
                .filter(msp_client_seats::day.ge(from))
                .filter(msp_client_seats::day.lt(until))
                .order((msp_client_seats::day.asc(), msp_client_seats::org_uuid.asc()))
                .load::<Self>(conn)
                .map_res("Error loading clients' seats")
        })
        .await
    }

    /// The days the server recorded an MSP's clients.
    pub async fn days(msp_uuid: &MspId, conn: &DbConn) -> ApiResult<Vec<String>> {
        conn.run(move |conn| {
            msp_client_seats::table
                .filter(msp_client_seats::msp_uuid.eq(msp_uuid))
                .select(msp_client_seats::day)
                .distinct()
                .load::<String>(conn)
                .map_res("Error loading the days clients' seats were recorded")
        })
        .await
    }
}

/// How many ids go in one `IN (...)`, well under what either database takes.
const IDS_AT_ONCE: usize = 500;

/// Keykeeper: records a day's readings, both sides together (DESIGN.md, "Who
/// pays for a client", "The day it changes"): the MSPs' clients' (`pool`)
/// and those of organizations billed on their own (`own`). For each
/// organization in them, all its readings of that day are replaced at once,
/// under any MSP and its own, in one transaction. So a day keeps its last
/// reading of each organization and counts its seats once: a client moved to
/// another MSP, or now paying directly, since an earlier reading that day
/// keeps only the new one, and a run that stopped partway leaves the day as
/// it was, for its retry to replace. An organization in neither (a client
/// that left its MSP since an earlier reading that day and isn't read now)
/// keeps that reading. A row whose MSP or organization was deleted while the
/// job read is left out, rather than failing the day.
///
/// An organization read under another payer than an MSP whose pool counted
/// its seats earlier that month also gets a reading of 0 under that MSP
/// (`moved_away`), so a day it was another's is never taken from the days
/// either side in that MSP's month. A day recorded after a later one does the
/// same the other way: an MSP whose pool counts a client on it gets a
/// reading of 0 on the next day the client was read under another payer
/// (`moved_after`), as it would have with the days recorded in order. And two
/// runs that record days of the same month go one at a time (`lock_months`):
/// each replaces what the other wrote, rather than both finding nothing to
/// replace and both adding theirs.
pub async fn record_day(pool: Vec<ClientSeats>, own: Vec<super::OrgSeats>, conn: &DbConn) -> EmptyResult {
    if pool.is_empty() && own.is_empty() {
        return Ok(());
    }
    conn.run(move |conn| {
        let mut read: BTreeMap<String, HashSet<OrganizationId>> = BTreeMap::new();
        for (day, org) in pool.iter().map(|r| (&r.day, &r.org_uuid)).chain(own.iter().map(|r| (&r.day, &r.org_uuid))) {
            read.entry(day.clone()).or_default().insert(org.clone());
        }
        let days: Vec<&str> = read.keys().map(String::as_str).collect();
        let pooled: HashSet<(&str, &MspId, &OrganizationId)> =
            pool.iter().map(|r| (r.day.as_str(), &r.msp_uuid, &r.org_uuid)).collect();
        crate::db::write_locked(
            conn,
            |conn| lock_months(conn, &days),
            |conn| {
                let mut zeros = Vec::new();
                for (day, orgs) in &read {
                    let orgs: Vec<OrganizationId> = orgs.iter().cloned().collect();
                    for some in orgs.chunks(IDS_AT_ONCE) {
                        zeros.extend(moved_away(conn, day, some, &pooled)?);
                        diesel::delete(
                            msp_client_seats::table
                                .filter(msp_client_seats::day.eq(day))
                                .filter(msp_client_seats::org_uuid.eq_any(some.to_vec())),
                        )
                        .execute(conn)?;
                        diesel::delete(
                            org_seats::table
                                .filter(org_seats::day.eq(day))
                                .filter(org_seats::org_uuid.eq_any(some.to_vec())),
                        )
                        .execute(conn)?;
                    }
                }
                let msps = existing_msps(conn, pool.iter().chain(&zeros).map(|r| r.msp_uuid.clone()).collect())?;
                for row in pool.iter().chain(&zeros).filter(|r| msps.contains(&r.msp_uuid)) {
                    diesel::insert_into(msp_client_seats::table).values(row).execute(conn)?;
                }
                let orgs = existing_orgs(conn, own.iter().map(|r| r.org_uuid.clone()).collect())?;
                for row in own.iter().filter(|r| orgs.contains(&r.org_uuid)) {
                    diesel::insert_into(org_seats::table).values(row).execute(conn)?;
                }
                // Last, with all of the run's readings in place, so a later
                // day it read too is one of those `moved_after` looks at.
                let mut counted: BTreeMap<&str, Vec<&ClientSeats>> = BTreeMap::new();
                for row in pool.iter().filter(|r| r.seats > 0 && msps.contains(&r.msp_uuid)) {
                    counted.entry(row.day.as_str()).or_default().push(row);
                }
                for (day, rows) in counted {
                    for some in rows.chunks(IDS_AT_ONCE) {
                        for row in moved_after(conn, day, some)? {
                            diesel::insert_into(msp_client_seats::table).values(&row).execute(conn)?;
                        }
                    }
                }
                Ok(())
            },
        )
        .map_res("Error recording the day's seats")
    })
    .await
}

/// `YYYY-MM` of a day the table keeps.
fn month_of(day: &str) -> &str {
    day.get(..7).unwrap_or(day)
}

/// On PostgreSQL, a lock for each month of `days`, which are in order, held
/// to the transaction's end (an advisory lock, keyed on the month), so two runs that
/// record days of the same month go one at a time: the second replaces what
/// the first wrote, and reads the month's other days as the first left them
/// (`moved_away`, `moved_after`). Without it, two runs at once for a day not
/// read yet could both find nothing to replace and both add their own reading
/// of a client, under different MSPs. It locks no row. On SQLite the transaction
/// holds the write lock already.
fn lock_months(conn: &mut DbConnInner, days: &[&str]) -> QueryResult<()> {
    match conn {
        #[cfg(postgresql)]
        DbConnInner::Postgresql(pg) => {
            // `days` are in order, so their months are.
            let mut months: Vec<&str> = days.iter().copied().map(month_of).collect();
            months.dedup();
            for month in months {
                diesel::sql_query("SELECT pg_advisory_xact_lock(hashtext($1))")
                    .bind::<diesel::sql_types::Text, _>(format!("keykeeper seats of {month}"))
                    .execute(pg)?;
            }
        }
        #[cfg(sqlite)]
        DbConnInner::Sqlite(_) => {
            let _ = days;
        }
    }
    Ok(())
}

/// Readings of 0 for `orgs`, read on `day` (`YYYY-MM-DD`): one under each
/// MSP whose last reading of it earlier that month counted seats, and whose
/// pool doesn't count it that day (`pooled`, that day's run's). A client
/// moved to another MSP, or billed on its own, and back the next day, while
/// it was the first MSP's only client, would otherwise leave that MSP with no
/// reading on the day between, which its month takes from the days either
/// side, and its seats would be billed by both. Each keeps the name that
/// reading had, and says the pool was in effect: it bills nothing, and a day
/// the MSP has other clients takes that from theirs.
fn moved_away(
    conn: &mut DbConnInner,
    day: &str,
    orgs: &[OrganizationId],
    pooled: &HashSet<(&str, &MspId, &OrganizationId)>,
) -> QueryResult<Vec<ClientSeats>> {
    let earlier = msp_client_seats::table
        .filter(msp_client_seats::org_uuid.eq_any(orgs.to_vec()))
        .filter(msp_client_seats::day.ge(format!("{}-01", month_of(day))))
        .filter(msp_client_seats::day.lt(day))
        .order(msp_client_seats::day.asc())
        .load::<ClientSeats>(conn)?;
    let mut last: HashMap<(MspId, OrganizationId), ClientSeats> = HashMap::new();
    for row in earlier {
        last.insert((row.msp_uuid.clone(), row.org_uuid.clone()), row);
    }
    Ok(last
        .into_values()
        .filter(|row| row.seats > 0 && !pooled.contains(&(day, &row.msp_uuid, &row.org_uuid)))
        .map(|row| ClientSeats {
            day: day.to_owned(),
            seats: 0,
            own_company: false,
            in_effect: true,
            ..row
        })
        .collect())
}

/// Readings of 0 for clients whose seats an MSP's pool counted on `day`
/// (`counted`, that day's run's): one under that MSP on the next day of that
/// month the client has a reading on, where that day's readings have it
/// under another payer and none under that MSP. `moved_away` looks only at
/// the days before: a day recorded after a later one (its run read late, or
/// waited for another's lock), when the client had moved by the later day,
/// would otherwise leave that MSP with no reading on the day it moved, as
/// the later day's run found no reading before it to give it one from. That
/// MSP's month would take the days after from either side, and the client's
/// seats would be billed by both. A day with no reading at all is left as
/// it was: a client read under the same MSP on the next day it has a
/// reading on gets nothing here. Each keeps the name this day's reading has,
/// as `moved_away`'s do.
fn moved_after(conn: &mut DbConnInner, day: &str, counted: &[&ClientSeats]) -> QueryResult<Vec<ClientSeats>> {
    let orgs: Vec<OrganizationId> = counted.iter().map(|row| row.org_uuid.clone()).collect();
    // No month has a day after its 31st.
    let last = format!("{}-31", month_of(day));
    let pooled = msp_client_seats::table
        .filter(msp_client_seats::org_uuid.eq_any(orgs.clone()))
        .filter(msp_client_seats::day.gt(day))
        .filter(msp_client_seats::day.le(&last))
        .select((msp_client_seats::msp_uuid, msp_client_seats::org_uuid, msp_client_seats::day))
        .load::<(MspId, OrganizationId, String)>(conn)?;
    let own = org_seats::table
        .filter(org_seats::org_uuid.eq_any(orgs))
        .filter(org_seats::day.gt(day))
        .filter(org_seats::day.le(&last))
        .select((org_seats::org_uuid, org_seats::day))
        .load::<(OrganizationId, String)>(conn)?;
    // Each client's next day with a reading, on either side.
    let mut next: HashMap<&OrganizationId, &str> = HashMap::new();
    let read_later = pooled
        .iter()
        .map(|(_, org, later)| (org, later.as_str()))
        .chain(own.iter().map(|(org, later)| (org, later.as_str())));
    for (org, later) in read_later {
        next.entry(org).and_modify(|first| *first = (*first).min(later)).or_insert(later);
    }
    // The MSPs it has a reading under then.
    let mut under: HashSet<(&MspId, &OrganizationId)> = HashSet::new();
    for (msp, org, later) in &pooled {
        if next.get(org) == Some(&later.as_str()) {
            under.insert((msp, org));
        }
    }
    Ok(counted
        .iter()
        .filter(|row| !under.contains(&(&row.msp_uuid, &row.org_uuid)))
        .filter_map(|row| next.get(&row.org_uuid).map(|later| (*row, *later)))
        .map(|(row, later)| ClientSeats {
            day: later.to_owned(),
            seats: 0,
            own_company: false,
            in_effect: true,
            ..row.clone()
        })
        .collect())
}

/// Which of `ids` are MSPs that still exist.
fn existing_msps(conn: &mut DbConnInner, ids: HashSet<MspId>) -> QueryResult<HashSet<MspId>> {
    let ids: Vec<MspId> = ids.into_iter().collect();
    let mut there = HashSet::new();
    for some in ids.chunks(IDS_AT_ONCE) {
        there.extend(msps::table.filter(msps::uuid.eq_any(some.to_vec())).select(msps::uuid).load::<MspId>(conn)?);
    }
    Ok(there)
}

/// Which of `ids` are organizations that still exist.
fn existing_orgs(conn: &mut DbConnInner, ids: HashSet<OrganizationId>) -> QueryResult<HashSet<OrganizationId>> {
    let ids: Vec<OrganizationId> = ids.into_iter().collect();
    let mut there = HashSet::new();
    for some in ids.chunks(IDS_AT_ONCE) {
        there.extend(
            organizations::table
                .filter(organizations::uuid.eq_any(some.to_vec()))
                .select(organizations::uuid)
                .load::<OrganizationId>(conn)?,
        );
    }
    Ok(there)
}

/// Every MSP, for the daily reading.
pub async fn all_msps(conn: &DbConn) -> ApiResult<Vec<MspId>> {
    conn.run(move |conn| msps::table.select(msps::uuid).load::<MspId>(conn).map_res("Error loading MSPs")).await
}

/// Keykeeper: who pays for each MSP's client, read once (`msp_clients`): its
/// MSP, and whether the client pays directly (DESIGN.md, "Who pays for a
/// client"). The daily seats job takes one at its start and reads both sides
/// from it, the pools' clients and the organizations billed on their own, so
/// a client whose payer changes while it runs (paying directly, back to the
/// pool, or another MSP) is counted by exactly one of them that day; the next
/// day's reading follows the change.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Payers(HashMap<OrganizationId, (MspId, bool)>);

impl Payers {
    /// Who pays for each client, now.
    pub async fn now(conn: &DbConn) -> ApiResult<Self> {
        conn.run(move |conn| {
            msp_clients::table
                .select((msp_clients::org_uuid, msp_clients::msp_uuid, msp_clients::client_pays))
                .load::<(OrganizationId, MspId, bool)>(conn)
                .map(|rows| Self(rows.into_iter().map(|(org, msp, pays)| (org, (msp, pays))).collect()))
                .map_res("Error loading who pays for MSPs' clients")
        })
        .await
    }

    /// Whether an MSP's pool covers `org`: a client that doesn't pay directly.
    pub fn pooled(&self, org: &OrganizationId) -> bool {
        self.0.get(org).is_some_and(|(_, pays)| !pays)
    }
}

/// An MSP's clients, as `payers` has them, with their names, by name, and
/// whether each pays directly (DESIGN.md, "Who pays for a client"): the
/// pool's reading counts such a client at 0, so a day it paid for itself is
/// never the pool's, and still reads it, so a day the MSP has only such
/// clients is a day with a reading rather than one taken from the days
/// either side.
pub async fn clients_now(
    msp_uuid: &MspId,
    payers: &Payers,
    conn: &DbConn,
) -> ApiResult<Vec<(OrganizationId, String, bool)>> {
    let paying: HashMap<OrganizationId, bool> =
        payers.0.iter().filter(|(_, (msp, _))| msp == msp_uuid).map(|(org, (_, pays))| (org.clone(), *pays)).collect();
    conn.run(move |conn| {
        let ids: Vec<OrganizationId> = paying.keys().cloned().collect();
        let named = organizations::table
            .filter(organizations::uuid.eq_any(ids))
            .select((organizations::uuid, organizations::name))
            .order(organizations::name.asc())
            .load::<(OrganizationId, String)>(conn)
            .map_res("Error loading an MSP's clients")?;
        Ok(named
            .into_iter()
            .map(|(id, name)| {
                let pays = paying.get(&id).copied().unwrap_or(false);
                (id, name, pays)
            })
            .collect())
    })
    .await
}

/// The people on an MSP's staff now: its admins and technicians.
pub async fn staff_users(msp_uuid: &MspId, conn: &DbConn) -> ApiResult<HashSet<UserId>> {
    let roles = [MspRole::Admin as i32, MspRole::Technician as i32];
    conn.run(move |conn| {
        msp_staff::table
            .filter(msp_staff::msp_uuid.eq(msp_uuid))
            .filter(msp_staff::role.eq_any(roles))
            .select(msp_staff::user_uuid)
            .load::<UserId>(conn)
            .map(|ids| ids.into_iter().collect())
            .map_res("Error loading an MSP's staff")
    })
    .await
}

/// A client's members who have joined: accepted or confirmed. Invited
/// memberships haven't, and revoked ones keep a negative status
/// (`Membership::revoke`), so neither is here.
pub async fn joined_members(org_uuid: &OrganizationId, conn: &DbConn) -> ApiResult<Vec<(MembershipId, UserId)>> {
    let joined = [MembershipStatus::Accepted as i32, MembershipStatus::Confirmed as i32];
    conn.run(move |conn| {
        users_organizations::table
            .filter(users_organizations::org_uuid.eq(org_uuid))
            .filter(users_organizations::status.eq_any(joined))
            .select((users_organizations::uuid, users_organizations::user_uuid))
            .load::<(MembershipId, UserId)>(conn)
            .map_res("Error loading a client's members")
    })
    .await
}
