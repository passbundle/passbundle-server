// Keykeeper: the client an MSP marked as its own company (DESIGN.md, "Plans
// and billing", "An MSP's own company", in the meta repo). An MSP has at most
// one: its id is the table's primary key. The row refers to the client's
// msp_clients row and goes with it, so a client that leaves its MSP, moves to
// another, or is deleted loses the mark with it.
//
// This is only who is marked now. What a past month counts is what each day's
// reading recorded (`msp_client_seats.own_company`), which nothing here
// changes.

use chrono::NaiveDateTime;
use diesel::prelude::*;

use crate::{
    api::ApiResult,
    db::{
        DbConn, DbConnInner,
        keykeeper_schema::{msp_clients, msp_own_company, msps},
    },
    error::MapResult,
};

use super::{MspId, OrganizationId};

#[derive(Clone, Debug, PartialEq, Eq, Identifiable, Queryable, Insertable)]
#[diesel(table_name = msp_own_company)]
#[diesel(primary_key(msp_uuid))]
pub struct MspOwnCompany {
    pub msp_uuid: MspId,
    pub org_uuid: OrganizationId,
}

type Query<T> = Result<T, diesel::result::Error>;

/// The client marked now, while it's a client the MSP's pool covers. Every
/// caller goes through this, so a mark never counts for a client of another
/// MSP or for one that pays directly.
fn marked(conn: &mut DbConnInner, msp: &MspId) -> Query<Option<OrganizationId>> {
    msp_own_company::table
        .inner_join(
            msp_clients::table.on(msp_clients::org_uuid
                .eq(msp_own_company::org_uuid)
                .and(msp_clients::msp_uuid.eq(msp_own_company::msp_uuid))),
        )
        .filter(msp_own_company::msp_uuid.eq(msp))
        .filter(msp_clients::client_pays.eq(false))
        .select(msp_own_company::org_uuid)
        .first::<OrganizationId>(conn)
        .optional()
}

/// On PostgreSQL, the MSP's own row, so two of its admins change the mark one
/// at a time. SQLite's transaction holds the write lock already.
fn lock_msp(conn: &mut DbConnInner, msp: &MspId) -> Query<()> {
    #[cfg(not(postgresql))]
    let _ = msp;
    match conn {
        #[cfg(postgresql)]
        DbConnInner::Postgresql(conn) => {
            msps::table.filter(msps::uuid.eq(msp)).select(msps::uuid).for_update().first::<MspId>(conn).map(drop)
        }
        #[cfg(sqlite)]
        DbConnInner::Sqlite(_) => Ok(()),
    }
}

impl MspOwnCompany {
    /// The client the MSP has marked as its own company now. A database error
    /// is an error, never "none": a bill is worked out from this.
    pub async fn find(msp: &MspId, conn: &DbConn) -> ApiResult<Option<OrganizationId>> {
        conn.run(move |conn| marked(conn, msp).map_res("Error loading an MSP's own company")).await
    }

    /// Marks `org` in place of any other client, or, with none, clears the
    /// mark, and answers the client that was marked before. Whether `org` may
    /// be marked is the caller's to check, in the same transaction
    /// (`src/api/core/keykeeper_msp_own_company.rs`).
    pub async fn set(msp: &MspId, org: Option<&OrganizationId>, conn: &DbConn) -> ApiResult<Option<OrganizationId>> {
        conn.run(move |conn| {
            crate::db::write_locked(
                conn,
                |conn| lock_msp(conn, msp),
                |conn| {
                    let before = marked(conn, msp)?;
                    if before.as_ref() == org {
                        return Ok(before);
                    }
                    diesel::delete(msp_own_company::table.filter(msp_own_company::msp_uuid.eq(msp))).execute(conn)?;
                    if let Some(org) = org {
                        let row = Self {
                            msp_uuid: msp.clone(),
                            org_uuid: org.clone(),
                        };
                        diesel::insert_into(msp_own_company::table).values(&row).execute(conn)?;
                    }
                    Ok(before)
                },
            )
            .map_res("Error saving an MSP's own company")
        })
        .await
    }

    /// When the MSP was made: the month it's in is the MSP's first, in which
    /// a client counts from the day it was added. A database error is an
    /// error, as for `find`.
    pub async fn msp_made_at(msp: &MspId, conn: &DbConn) -> ApiResult<NaiveDateTime> {
        conn.run(move |conn| {
            msps::table
                .filter(msps::uuid.eq(msp))
                .select(msps::created_at)
                .first::<NaiveDateTime>(conn)
                .map_res("Error loading when an MSP was made")
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{
        DbPool,
        models::{Msp, MspClient, Organization},
    };

    async fn client(msp: &Msp, name: &str, conn: &DbConn) -> Organization {
        let org = Organization::new(name.to_owned(), "billing@example.test", None, None);
        org.save(conn).await.unwrap();
        MspClient {
            org_uuid: org.uuid.clone(),
            msp_uuid: msp.uuid.clone(),
            created_at: chrono::Utc::now().naive_utc(),
            preset: None,
            enrollment_token: None,
            enrollment_token_created_at: None,
            everyone_collection: None,
            templates_collection: None,
            enrollment_secret: None,
            enrollment_token_hash: None,
            client_seal: None,
            joined_with_code: false,
            client_pays: false,
        }
        .insert(conn)
        .await
        .unwrap();
        org
    }

    /// Two of an MSP's admins mark different clients at once: both are saved,
    /// one after the other, and only the last is marked. The mark goes with
    /// its client.
    async fn one_mark_at_a_time(pool: DbPool) {
        let (one, two) = (pool.get().await.unwrap(), pool.get().await.unwrap());
        let msp = Msp::new("Northwind IT".to_owned());
        msp.insert(&one).await.unwrap();
        let acme = client(&msp, "Acme", &one).await;
        let baker = client(&msp, "Baker", &one).await;
        let (first, second) = tokio::join!(
            MspOwnCompany::set(&msp.uuid, Some(&acme.uuid), &one),
            MspOwnCompany::set(&msp.uuid, Some(&baker.uuid), &two),
        );
        let left = match (first.unwrap(), second.unwrap()) {
            (None, Some(replaced)) if replaced == acme.uuid => &baker,
            (Some(replaced), None) if replaced == baker.uuid => &acme,
            answers => panic!("each should say what it replaced: {answers:?}"),
        };
        assert_eq!(MspOwnCompany::find(&msp.uuid, &two).await.unwrap().as_ref(), Some(&left.uuid));

        // Marking it again, and clearing it twice.
        let set = async |org| MspOwnCompany::set(&msp.uuid, org, &one).await.unwrap();
        assert_eq!(set(Some(&left.uuid)).await.as_ref(), Some(&left.uuid));
        assert_eq!(set(None).await.as_ref(), Some(&left.uuid));
        assert_eq!(set(None).await, None);

        // The client leaves its MSP, and one is deleted.
        assert_eq!(set(Some(&acme.uuid)).await, None);
        MspClient::find_by_org(&acme.uuid, &one).await.unwrap().delete(&one).await.unwrap();
        assert_eq!(MspOwnCompany::find(&msp.uuid, &one).await.unwrap(), None);
        assert_eq!(set(Some(&baker.uuid)).await, None);
        let gone = baker.uuid.clone();
        one.run(move |conn| {
            use crate::db::schema::organizations;
            diesel::delete(organizations::table.filter(organizations::uuid.eq(gone))).execute(conn)
        })
        .await
        .unwrap();
        let rows = one.run(|conn| msp_own_company::table.count().get_result::<i64>(conn)).await.unwrap();
        assert_eq!(rows, 0);

        // One that isn't a client can't be saved at all.
        let stranger = Organization::new("Stranger".to_owned(), "billing@example.test", None, None);
        stranger.save(&one).await.unwrap();
        assert!(MspOwnCompany::set(&msp.uuid, Some(&stranger.uuid), &one).await.is_err());
        assert_eq!(MspOwnCompany::find(&msp.uuid, &one).await.unwrap(), None);
        let made = MspOwnCompany::msp_made_at(&msp.uuid, &one).await.unwrap();
        assert_eq!(made.and_utc().timestamp(), msp.created_at.and_utc().timestamp());
    }

    crate::on_each_database!(one_own_company_for_each_msp, 2, one_mark_at_a_time);
}
