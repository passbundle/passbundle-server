// Keykeeper: seats by client. The server bills nothing itself; it records,
// once a day, how many seats each of an MSP's clients has, so the MSP can
// bill each client for its own. A seat is a member of the client who has
// joined (accepted or confirmed), isn't revoked, and isn't one of the MSP's
// staff. Each row copies the client's name, and nothing refers to the
// organization, so a month stays readable after a client leaves, is renamed,
// or is deleted. See DESIGN.md, "Seats by client", in the meta repo.

use std::collections::{HashMap, HashSet};

use diesel::prelude::*;

use crate::{
    api::{ApiResult, EmptyResult},
    db::{
        DbConn,
        keykeeper_schema::{msp_client_seats, msp_clients, msp_staff, msps},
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
    /// Records a day's readings, each replacing that client's earlier reading
    /// of the same day, so a day keeps its last reading. A client that left
    /// since an earlier reading that day keeps that one.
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
