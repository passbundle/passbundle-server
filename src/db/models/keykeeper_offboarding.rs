// Keykeeper: offboarding that holds. An organization remembers whom it
// removed, so an install command they kept only lets them ask to join again
// (an admin approves them), and whom of its MSP's people it removed or
// revoked itself, so the MSP's staff changes never bring them back. A new
// invitation from the organization's own people clears it. See DESIGN.md,
// "Offboarding", in the meta repo.
//
// A record outlives the account, and keeps a hash of its address: someone
// who deletes their account and signs up again with the same address is
// still someone the organization removed.

use chrono::{NaiveDateTime, Utc};
use diesel::prelude::*;

use crate::{
    api::EmptyResult,
    db::{DbConn, DbConnInner, keykeeper_schema::removed_members, schema::users},
    error::MapResult,
};

use super::{MspId, OrganizationId, User, UserId};

#[derive(Identifiable, Queryable, Insertable, Clone, Debug)]
#[diesel(table_name = removed_members)]
#[diesel(primary_key(org_uuid, user_uuid))]
pub struct RemovedMember {
    pub org_uuid: OrganizationId,
    pub user_uuid: UserId,
    pub removed_at: NaiveDateTime,
    /// The MSP whose membership the client removed or revoked, if it was one.
    pub msp_uuid: Option<MspId>,
    /// Revoked rather than removed: restoring them clears it.
    pub revoked: bool,
    /// Taken out by removing their MSP as a whole, not removed or revoked by
    /// the organization itself: joining an MSP with a code doesn't keep them
    /// out (DESIGN.md, "Offboarding", "Taken out with the MSP").
    pub with_msp: bool,
    /// The hash of their address at the removal (`email_hash`), so a new
    /// account with the same address is still someone it removed.
    pub email_hash: Option<String>,
}

/// What a record keeps of an address: the hex SHA-256 of it, lowercased.
fn email_hash(email: &str) -> String {
    crate::crypto::sha256_hex(email.trim().to_lowercase().as_bytes())
}

/// The hash of the account's address now, if it has one.
fn address_of(user_uuid: &UserId, conn: &mut DbConnInner) -> QueryResult<Option<String>> {
    users::table
        .filter(users::uuid.eq(user_uuid))
        .select(users::email)
        .first::<String>(conn)
        .optional()
        .map(|email| email.map(|email| email_hash(&email)))
}

/// A record of `user_uuid` in `org_uuid`, or of whoever had their address.
macro_rules! records_of {
    ($org:expr, $user:expr, $hash:expr) => {
        removed_members::table
            .filter(removed_members::org_uuid.eq($org))
            .filter(removed_members::user_uuid.eq($user).or(removed_members::email_hash.eq($hash)))
    };
}

impl RemovedMember {
    /// Records that the organization removed someone, or for an MSP's person
    /// (`msp`), removed or revoked them, replacing an earlier record. The
    /// transaction holds the person's and the organization's locks from its
    /// start (`crate::db::write_locked`, `lock_person_then_organization`), as
    /// `record_with_msp`'s does, so two records of them at once go one after
    /// the other.
    pub async fn record(
        org_uuid: &OrganizationId,
        user_uuid: &UserId,
        msp: Option<&MspId>,
        revoked: bool,
        conn: &DbConn,
    ) -> EmptyResult {
        let row = Self::removed(org_uuid, user_uuid, msp, revoked);
        conn.run(move |conn| {
            crate::db::write_locked(conn, lock_person_then_organization(&row.user_uuid, &row.org_uuid), |conn| {
                row.write(conn)
            })
            .map_res("Error recording a removal")
        })
        .await
    }

    /// The record `record` writes.
    pub(super) fn removed(org_uuid: &OrganizationId, user_uuid: &UserId, msp: Option<&MspId>, revoked: bool) -> Self {
        Self {
            org_uuid: org_uuid.clone(),
            user_uuid: user_uuid.clone(),
            removed_at: Utc::now().naive_utc(),
            msp_uuid: msp.cloned(),
            revoked,
            with_msp: false,
            email_hash: None,
        }
    }

    /// `record`'s writes, inside a transaction the caller holds (a removal,
    /// keykeeper_stale_memberships): an earlier record replaced, with the
    /// hash of the account's address.
    pub(super) fn write(&self, conn: &mut DbConnInner) -> QueryResult<()> {
        diesel::delete(
            removed_members::table
                .filter(removed_members::org_uuid.eq(&self.org_uuid))
                .filter(removed_members::user_uuid.eq(&self.user_uuid)),
        )
        .execute(conn)?;
        let row = Self {
            email_hash: address_of(&self.user_uuid, conn)?,
            ..self.clone()
        };
        diesel::insert_into(removed_members::table).values(&row).execute(conn).map(drop)
    }

    /// Records that removing their MSP took this person out of the
    /// organization, unless it already has a record of them: a removal or
    /// revocation the organization made itself is never replaced by one that
    /// came with the MSP. It looks before it writes, so the transaction holds
    /// the person's and the organization's locks from its start
    /// (`crate::db::write_locked`, `lock_person_then_organization`): a write
    /// elsewhere at the same moment makes it wait its turn instead of
    /// failing. A removal with its MSP writes it in the removal's own
    /// transaction (`Membership::remove`); this is for someone kept out the
    /// way whoever invited them to an MSP's staff is.
    pub async fn record_with_msp(
        org_uuid: &OrganizationId,
        user_uuid: &UserId,
        msp: &MspId,
        conn: &DbConn,
    ) -> EmptyResult {
        let row = Self::with_msp(org_uuid, user_uuid, msp);
        conn.run(move |conn| {
            crate::db::write_locked(conn, lock_person_then_organization(&row.user_uuid, &row.org_uuid), |conn| {
                row.write_unless_known(conn)
            })
            .map_res("Error recording a removal")
        })
        .await
    }

    /// The record `record_with_msp` writes.
    pub(super) fn with_msp(org_uuid: &OrganizationId, user_uuid: &UserId, msp: &MspId) -> Self {
        Self {
            org_uuid: org_uuid.clone(),
            user_uuid: user_uuid.clone(),
            removed_at: Utc::now().naive_utc(),
            msp_uuid: Some(msp.clone()),
            revoked: false,
            with_msp: true,
            email_hash: None,
        }
    }

    /// `record_with_msp`'s writes, inside a transaction the caller holds:
    /// only where there's no record of them yet.
    pub(super) fn write_unless_known(&self, conn: &mut DbConnInner) -> QueryResult<()> {
        let known = removed_members::table
            .filter(removed_members::org_uuid.eq(&self.org_uuid))
            .filter(removed_members::user_uuid.eq(&self.user_uuid))
            .count()
            .get_result::<i64>(conn)?;
        if known == 0 {
            let row = Self {
                email_hash: address_of(&self.user_uuid, conn)?,
                ..self.clone()
            };
            diesel::insert_into(removed_members::table).values(&row).execute(conn)?;
        }
        Ok(())
    }

    /// The record for someone in an organization: of their account, or of
    /// an account that had their address. An error is an error, so callers
    /// can fail closed.
    pub async fn try_find(
        org_uuid: &OrganizationId,
        user_uuid: &UserId,
        conn: &DbConn,
    ) -> Result<Option<Self>, crate::error::Error> {
        conn.run(move |conn| {
            let hash = address_of(user_uuid, conn)?;
            records_of!(org_uuid, user_uuid, hash)
                .order(removed_members::removed_at.desc())
                .first::<Self>(conn)
                .optional()
        })
        .await
        .map_res("Error reading removals")
    }

    /// Whether the organization removed this person (or, for its MSP's
    /// people, removed or revoked them) since anyone invited them again. A
    /// database error counts as removed, so the check fails closed.
    pub async fn exists(org_uuid: &OrganizationId, user_uuid: &UserId, conn: &DbConn) -> bool {
        Self::try_find(org_uuid, user_uuid, conn).await.map_or(true, |r| r.is_some())
    }

    /// `exists`, for an account that may not be saved yet (a sign-up): by its
    /// id, or by its address. A database error counts as removed.
    pub async fn exists_for(org_uuid: &OrganizationId, user: &User, conn: &DbConn) -> bool {
        let hash = Some(email_hash(&user.email));
        conn.run(move |conn| records_of!(org_uuid, &user.uuid, hash).count().get_result::<i64>(conn))
            .await
            .map_or(true, |n| n > 0)
    }

    /// Forgets the record: the organization's own people invited them again,
    /// approved them, or restored them. A record of an earlier account with
    /// their address goes too.
    pub async fn clear(org_uuid: &OrganizationId, user_uuid: &UserId, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            let hash = address_of(user_uuid, conn)?;
            diesel::delete(records_of!(org_uuid, user_uuid, hash)).execute(conn).map(drop)
        })
        .await
        .map_res("Error clearing a removal")
    }

    /// An MSP's people its clients removed or revoked, for its console.
    pub async fn find_by_msp(msp_uuid: &MspId, conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| {
            removed_members::table
                .filter(removed_members::msp_uuid.eq(msp_uuid))
                .order(removed_members::removed_at.desc())
                .load::<Self>(conn)
                .unwrap_or_default()
        })
        .await
    }

    /// How many people the organization removed or revoked since a time, such
    /// as when its install command's token was made: each may still have the
    /// command.
    pub async fn count_since(org_uuid: &OrganizationId, since: Option<NaiveDateTime>, conn: &DbConn) -> i64 {
        conn.run(move |conn| {
            let mut query = removed_members::table.filter(removed_members::org_uuid.eq(org_uuid)).into_boxed();
            if let Some(since) = since {
                query = query.filter(removed_members::removed_at.ge(since));
            }
            query.count().get_result::<i64>(conn).unwrap_or(0)
        })
        .await
    }
}

/// `record_with_msp`'s locks on PostgreSQL, in the order every transaction
/// that locks a person and an organization takes them: the person's row,
/// with the lock the record's foreign key takes anyway (`FOR KEY SHARE`),
/// then the organization's, locked for update, as a move to another MSP
/// locks it (`begin_write`), so two writers of its records go one at a time.
/// Adding an event destination (`EventDestination::insert_capped`) locks the
/// person and then the organization, and a save of an item and an import do
/// too: until December 2026 this took the organization first and the person
/// when it wrote the record, the other order, which could deadlock with an
/// event destination added at that moment by someone removed with their MSP.
/// On SQLite the transaction holds the write lock already.
fn lock_person_then_organization<'a>(
    person: &'a UserId,
    org: &'a OrganizationId,
) -> impl FnOnce(&mut DbConnInner) -> Result<(), diesel::result::Error> + 'a {
    move |conn| {
        #[cfg(not(postgresql))]
        let _ = (person, org);
        match conn {
            #[cfg(postgresql)]
            DbConnInner::Postgresql(conn) => {
                use crate::db::schema::{organizations, users};
                users::table
                    .filter(users::uuid.eq(person))
                    .select(users::uuid)
                    .for_key_share()
                    .first::<UserId>(conn)
                    .optional()?;
                organizations::table
                    .filter(organizations::uuid.eq(org))
                    .select(organizations::uuid)
                    .for_update()
                    .first::<OrganizationId>(conn)
                    .optional()
                    .map(drop)
            }
            #[cfg(sqlite)]
            DbConnInner::Sqlite(_) => Ok(()),
        }
    }
}

#[cfg(all(test, sqlite))]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::db::{
        DbPool,
        models::{Msp, Organization, User, begin_write, commit_write, rollback_write},
    };

    /// An organization, someone in its MSP's staff, and the MSP.
    async fn client_and_staff(conn: &DbConn) -> (OrganizationId, UserId, MspId) {
        let org = Organization::new("Acme Dental".to_owned(), "billing@example.test", None, None);
        org.save(conn).await.unwrap();
        let mut tech = User::new("tech@example.test", None);
        tech.create(conn).await.unwrap();
        let msp = Msp::new("Acme Dental IT".to_owned());
        msp.insert(conn).await.unwrap();
        (org.uuid, tech.uuid, msp.uuid)
    }

    /// A client removing its MSP records each of the MSP's people as taken
    /// out with it while another write holds the database's write lock (the
    /// seats job runs every second where a tier 1 test removes an MSP, and the
    /// event streaming worker writes while it sends the client's events): it
    /// waits for that write instead of failing with "Error recording a
    /// removal". Inside a transaction the caller holds (a move to another MSP
    /// is one), it's part of that transaction: undone with it, and kept with
    /// it.
    #[rocket::async_test]
    async fn taken_out_with_the_msp_waits_for_a_write_in_progress_and_is_part_of_a_move() {
        let pool = DbPool::for_test_pool_of(2);
        let conn = pool.get().await.unwrap();
        let (org, tech, msp) = client_and_staff(&conn).await;

        let released = pool.hold_write_lock(Duration::from_millis(300)).await;
        let recorded = RemovedMember::record_with_msp(&org, &tech, &msp, &conn).await;
        released.await.unwrap();
        recorded.map_err(|e| e.message().to_owned()).expect("the record waits for the other write, and is written");
        let row = RemovedMember::try_find(&org, &tech, &conn).await.unwrap().expect("the record");
        assert!(row.with_msp);
        assert_eq!(row.msp_uuid, Some(msp.clone()));

        RemovedMember::clear(&org, &tech, &conn).await.unwrap();
        begin_write(&org, &conn).await.unwrap();
        RemovedMember::record_with_msp(&org, &tech, &msp, &conn).await.unwrap();
        rollback_write(&conn).await;
        assert!(RemovedMember::try_find(&org, &tech, &conn).await.unwrap().is_none());
        begin_write(&org, &conn).await.unwrap();
        RemovedMember::record_with_msp(&org, &tech, &msp, &conn).await.unwrap();
        commit_write(&conn).await.unwrap();
        assert!(RemovedMember::try_find(&org, &tech, &conn).await.unwrap().is_some_and(|r| r.with_msp));
    }
}

/// The locks of a removal with an MSP (`record_with_msp`) and of adding an
/// event destination (`EventDestination::insert_capped`) on PostgreSQL, for
/// someone being removed with their MSP who adds one at that moment: both
/// take the person's row before the organization's, so neither holds one
/// while it waits for the other. Each test has a third transaction hold the
/// row the one started first takes first, starts the other, and lets go:
/// both are saved. Before December 2026 the removal took the organization
/// first, and PostgreSQL ended one of the two as a deadlock in either order.
#[cfg(all(test, postgresql))]
mod lock_order {
    use std::time::Duration;

    use super::*;
    use crate::db::{
        DbConnInner, DbPool,
        models::{DestinationAdded, EventDestination, EventKind, MAX_DESTINATIONS, Msp, Organization, User},
        schema::{organizations, users},
    };

    /// Far longer than either takes to reach the lock it waits for.
    const TO_REACH_ITS_LOCK: Duration = Duration::from_millis(300);

    #[derive(Clone, Copy)]
    enum First {
        Removal,
        Destination,
    }

    async fn removal_and_destination(first: First) {
        let pool = DbPool::for_test_postgresql_pool_of(4);
        let conn = pool.get().await.unwrap();
        let org = Organization::new("Acme Dental".to_owned(), "billing@example.test", None, None);
        org.save(&conn).await.unwrap();
        let mut tech = User::new("tech@example.test", None);
        tech.create(&conn).await.unwrap();
        let msp = Msp::new("Acme Dental IT".to_owned());
        msp.insert(&conn).await.unwrap();

        // The row the one started first takes first, held by a third.
        let held = pool.another_request().await;
        let (org_id, person) = (org.uuid.clone(), tech.uuid.clone());
        held.run(move |conn| match conn {
            DbConnInner::Postgresql(pg) => match first {
                First::Removal => organizations::table
                    .filter(organizations::uuid.eq(org_id))
                    .select(organizations::uuid)
                    .for_update()
                    .first::<OrganizationId>(pg)
                    .map(drop),
                First::Destination => users::table
                    .filter(users::uuid.eq(person))
                    .select(users::uuid)
                    .for_update()
                    .first::<UserId>(pg)
                    .map(drop),
            },
            #[cfg(sqlite)]
            DbConnInner::Sqlite(_) => unreachable!(),
        })
        .await
        .unwrap();

        let removal = {
            let (conn, org, tech, msp) =
                (pool.get().await.unwrap(), org.uuid.clone(), tech.uuid.clone(), msp.uuid.clone());
            async move { RemovedMember::record_with_msp(&org, &tech, &msp, &conn).await.map_err(|e| e.to_string()) }
        };
        let destination = {
            let conn = pool.get().await.unwrap();
            let d = EventDestination::new(
                Some(org.uuid.clone()),
                None,
                "SIEM".into(),
                EventKind::Webhook,
                tech.uuid.clone(),
            );
            async move {
                d.insert_capped(MAX_DESTINATIONS, &conn)
                    .await
                    .map(|added| added == DestinationAdded::Yes)
                    .map_err(|e| e.to_string())
            }
        };
        let (removal, destination) = match first {
            First::Removal => {
                let removal = tokio::spawn(removal);
                tokio::time::sleep(TO_REACH_ITS_LOCK).await;
                let destination = tokio::spawn(destination);
                (removal, destination)
            }
            First::Destination => {
                let destination = tokio::spawn(destination);
                tokio::time::sleep(TO_REACH_ITS_LOCK).await;
                let removal = tokio::spawn(removal);
                (removal, destination)
            }
        };
        tokio::time::sleep(TO_REACH_ITS_LOCK).await;
        assert!(!removal.is_finished() && !destination.is_finished(), "both wait for the third");
        held.commit_after(Duration::ZERO).await.unwrap();
        assert_eq!(removal.await.unwrap(), Ok(()), "the removal is recorded");
        assert_eq!(destination.await.unwrap(), Ok(true), "the destination is added");
        let recorded = RemovedMember::try_find(&org.uuid, &tech.uuid, &conn).await.unwrap().expect("the record");
        assert!(recorded.with_msp);
        assert_eq!(EventDestination::find_by_org(&org.uuid, &conn).await.len(), 1);
    }

    mod a_removal_with_the_msp_then_an_event_destination {
        #[rocket::async_test]
        #[ignore = "needs a PostgreSQL server, named by KK_TEST_POSTGRESQL_URL"]
        async fn on_postgresql() {
            super::removal_and_destination(super::First::Removal).await;
        }
    }

    mod an_event_destination_then_a_removal_with_the_msp {
        #[rocket::async_test]
        #[ignore = "needs a PostgreSQL server, named by KK_TEST_POSTGRESQL_URL"]
        async fn on_postgresql() {
            super::removal_and_destination(super::First::Destination).await;
        }
    }
}

/// A removal outlives the account, on each database: its record isn't
/// deleted with it, and a new account with the same address is still someone
/// the organization removed, until its own people invite them again.
#[cfg(test)]
mod kept_records {
    use super::*;
    use crate::db::{
        DbPool,
        models::{Membership, MembershipStatus, Organization, RemovalRecord, User},
    };

    async fn a_removal_outlives_the_account_and_its_address(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let org = Organization::new("Rivera family".to_owned(), "billing@example.test", None, None);
        org.save(&conn).await.unwrap();
        let mut evan = User::new("evan@example.test", None);
        evan.create(&conn).await.unwrap();
        let mut member = Membership::new(evan.uuid.clone(), org.uuid.clone(), None);
        member.status = MembershipStatus::Confirmed as i32;
        member.save(&conn).await.unwrap();
        assert!(member.remove(Some(RemovalRecord::Removed(None)), &conn).await.unwrap());
        let gone = evan.uuid.clone();
        evan.delete(&conn).await.unwrap();

        let mut again = User::new("Evan@Example.test", None);
        again.create(&conn).await.unwrap();
        assert!(RemovedMember::exists(&org.uuid, &again.uuid, &conn).await, "the same address");
        assert_eq!(RemovedMember::try_find(&org.uuid, &again.uuid, &conn).await.unwrap().unwrap().user_uuid, gone);
        let mut someone = User::new("someone-else@example.test", None);
        someone.create(&conn).await.unwrap();
        assert!(!RemovedMember::exists(&org.uuid, &someone.uuid, &conn).await);

        RemovedMember::clear(&org.uuid, &again.uuid, &conn).await.unwrap();
        assert!(!RemovedMember::exists(&org.uuid, &again.uuid, &conn).await);
    }

    crate::on_each_database!(a_removal_outlives_the_account, 1, a_removal_outlives_the_account_and_its_address);
}

/// Recording a removal while another request records one of the same person.
#[cfg(test)]
mod race_tests {
    use super::*;
    use crate::db::{
        DbPool,
        models::{Organization, User},
    };

    /// How long the other request takes to commit: far longer than a write
    /// takes, and far less than SQLite's busy timeout (5 seconds).
    const ANOTHER_SAVE: std::time::Duration = std::time::Duration::from_millis(300);

    /// Someone removed, then revoked, at the same moment (two admins): the
    /// second record waits for the first and replaces it, instead of failing
    /// on PostgreSQL on the first's key.
    async fn two_records_at_once(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let org = Organization::new("Acme Dental".to_owned(), "billing@example.test", None, None);
        org.save(&conn).await.unwrap();
        let mut dana = User::new("dana@example.test", None);
        dana.create(&conn).await.unwrap();

        let other = pool.another_request().await;
        RemovedMember::record(&org.uuid, &dana.uuid, None, false, &other).await.unwrap();
        let committed = other.commit_after(ANOTHER_SAVE);
        let recorded = RemovedMember::record(&org.uuid, &dana.uuid, None, true, &conn).await;
        committed.await.unwrap();
        recorded.map_err(|e| e.message().to_owned()).expect("the second waits for the first, and replaces it");
        let kept = RemovedMember::try_find(&org.uuid, &dana.uuid, &conn).await.unwrap().expect("her record");
        assert!(kept.revoked, "the second record");
    }

    crate::on_each_database!(a_removal_recorded_twice_at_once, 2, two_records_at_once);
}
