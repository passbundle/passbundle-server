// Keykeeper: people nobody invited who tried to join an organization with its
// install command (its join, or its emailed code). Only people on the
// organization's list (its invitations, and everyone its Entra provisioning
// syncs) join; anyone else is told to ask IT, and the try is kept here, once
// per address, for the organization's owners and admins to invite in one
// click or dismiss. See DESIGN.md, "Only people on the list join (D61)", in
// the meta repo.

use chrono::{NaiveDateTime, Utc};
use diesel::prelude::*;

use crate::{
    api::{ApiResult, EmptyResult},
    db::{DbConn, keykeeper_schema::keykeeper_join_asks},
    error::MapResult,
};

use super::OrganizationId;

#[derive(Identifiable, Queryable, Insertable)]
#[diesel(table_name = keykeeper_join_asks)]
#[diesel(primary_key(org_uuid, email))]
pub struct JoinAsk {
    pub org_uuid: OrganizationId,
    pub email: String,
    pub asked_at: NaiveDateTime,
}

impl JoinAsk {
    /// At most this many addresses per organization: past it, a new address's
    /// try is refused as any is, but not kept.
    pub const MAX_PER_ORG: i64 = 200;

    /// Keeps a try: a new address's, or a new time for one already there.
    pub async fn record(org_uuid: &OrganizationId, email: &str, conn: &DbConn) -> EmptyResult {
        let row = Self {
            org_uuid: org_uuid.clone(),
            email: email.trim().to_lowercase(),
            asked_at: Utc::now().naive_utc(),
        };
        conn.run(move |conn| {
            let updated: usize = diesel::update(
                keykeeper_join_asks::table
                    .filter(keykeeper_join_asks::org_uuid.eq(&row.org_uuid))
                    .filter(keykeeper_join_asks::email.eq(&row.email)),
            )
            .set(keykeeper_join_asks::asked_at.eq(row.asked_at))
            .execute(conn)
            .map_res("Error keeping an ask to join")?;
            if updated > 0 {
                return Ok(());
            }
            let kept: i64 = keykeeper_join_asks::table
                .filter(keykeeper_join_asks::org_uuid.eq(&row.org_uuid))
                .count()
                .get_result(conn)
                .map_res("Error counting asks to join")?;
            if kept >= Self::MAX_PER_ORG {
                return Ok(());
            }
            // Two tries at once from one address: the second finds the row
            // the first made, which is the same ask.
            if let Err(e) = diesel::insert_into(keykeeper_join_asks::table).values(&row).execute(conn) {
                warn!("An ask to join wasn't kept: {e}");
            }
            Ok(())
        })
        .await
    }

    /// An organization's asks, newest first.
    pub async fn list(org_uuid: &OrganizationId, conn: &DbConn) -> ApiResult<Vec<Self>> {
        let org_uuid = org_uuid.clone();
        conn.run(move |conn| {
            keykeeper_join_asks::table
                .filter(keykeeper_join_asks::org_uuid.eq(org_uuid))
                .order(keykeeper_join_asks::asked_at.desc())
                .load::<Self>(conn)
                .map_res("Error reading asks to join")
        })
        .await
    }

    /// Forgets an address's ask: dismissed, or invited.
    pub async fn delete(org_uuid: &OrganizationId, email: &str, conn: &DbConn) -> EmptyResult {
        let org_uuid = org_uuid.clone();
        let email = email.trim().to_lowercase();
        conn.run(move |conn| {
            diesel::delete(
                keykeeper_join_asks::table
                    .filter(keykeeper_join_asks::org_uuid.eq(org_uuid))
                    .filter(keykeeper_join_asks::email.eq(email)),
            )
            .execute(conn)
            .map_res("Error forgetting an ask to join")
            .map(|_: usize| ())
        })
        .await
    }
}
