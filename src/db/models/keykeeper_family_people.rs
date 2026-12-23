// Keykeeper: a family's people limit (DESIGN.md, "Plans and billing", "What
// the server refuses", in the meta repo). A Families plan covers so many
// people (PLAN_FAMILIES_PEOPLE), and the server counts them instead of
// trusting the clients' seat count: everyone invited or joined who isn't
// revoked, the owner included. Revoked people don't count, except someone an
// owner or admin restored whose restore waits for them to accept their role
// (RevokedUntilAccepted, two-step login for admins): their place was given
// back when the restore was asked for, and accepting it later adds nobody.
//
// The count and the write that adds or restores someone are one transaction
// that holds a write lock (SQLite's immediate transaction, or PostgreSQL's
// lock on the organization's row), so invitations sent at once can't both
// take the last place. Whether an organization has a limit, and what it is,
// is the one function's answer (`PlanNow::people_limit`), read in that same
// transaction (`Limit::plan`), so a plan paid for as Families, or ended,
// while a request waited is the one it's held to; this counts and writes.
// So is a hold on a place (a restore that waits for its person to accept
// their role, `hold_within`), which counts as soon as it's written, and is
// written only while the membership is as the restore read it, so an owner's
// revoke meanwhile stands. The directory's ways in, holds included, are a
// company feature, so that same read refuses them too once the plan doesn't
// give those (`Limit::company_feature`).

use diesel::prelude::*;

use crate::{
    api::ApiResult,
    db::{
        DbConn, DbConnInner,
        keykeeper_schema::{families_reservations, revoked_until_accepted},
        schema::{invitations, users_organizations},
        write_locked,
    },
    error::MapResult,
};

use super::{
    Credentials, FamilyLinkJoin, MemberColumn, MemberRead, Membership, MembershipId, MembershipStatus, OrganizationId,
    RevokedUntilAccepted, User, keykeeper_plans::adding_to, keykeeper_stale_memberships,
};

/// The statuses that hold a place: invited, accepted, and confirmed.
const COUNTED: [i32; 3] =
    [MembershipStatus::Invited as i32, MembershipStatus::Accepted as i32, MembershipStatus::Confirmed as i32];

/// What became of a way in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Within {
    /// Saved: there was room.
    Saved,
    /// Nothing written: the family is full. `has` is how many people it has
    /// now, for the sentence; `pending`, that its limit is a family's only
    /// because a payment for Families is under way.
    Full {
        has: i64,
        pending: bool,
    },
    /// Nothing written: the organization's plan has ended (`Limit::plan`).
    Ended,
    /// Nothing written: the way in is itself a company feature (the
    /// directory's, `Limit::company_feature`), and the organization's plan
    /// doesn't give them: a family's.
    NoCompanyFeatures,
}

/// The limit a way in is counted against: so many people (`Limit::of`), or
/// whatever the organization's plan says when the count is taken, in the
/// same transaction (`Limit::plan`): no limit for most, a family's for
/// Families, and nobody new once the plan has ended. Where plans aren't
/// enforced (`enforced`, PLANS_ENFORCED), the plan's is no limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limit {
    people: Option<i64>,
    enforced: bool,
    /// The way in is a company feature, refused by a plan that doesn't give
    /// them (`Limit::company_feature`).
    company_feature: bool,
}

impl Limit {
    pub const fn of(people: i64) -> Self {
        Self {
            people: Some(people),
            enforced: true,
            company_feature: false,
        }
    }

    pub const fn plan(enforced: bool) -> Self {
        Self {
            people: None,
            enforced,
            company_feature: false,
        }
    }

    /// `Limit::plan`, for a way in that is itself a company feature (the
    /// directory's): refused too when the plan, read with the count, doesn't
    /// give them, so a payment for Families that commits while the request
    /// waits adds or restores nobody through it.
    pub const fn company_feature(enforced: bool) -> Self {
        Self {
            people: None,
            enforced,
            company_feature: true,
        }
    }
}

impl From<i64> for Limit {
    fn from(people: i64) -> Self {
        Self::of(people)
    }
}

/// What the count is held to, read under the lock.
/// The limit, and whether it's a family's only because a payment for
/// Families is under way. Refused when the plan has ended, then, for a
/// company feature's way in, when it doesn't give them, in the order the
/// directory's own check asks before it writes.
fn read_limit(
    limit: Limit,
    org: &OrganizationId,
    conn: &mut DbConnInner,
) -> QueryResult<Result<(Option<i64>, bool), Within>> {
    if let Some(people) = limit.people {
        return Ok(Ok((Some(people), false)));
    }
    let adding = adding_to(conn, org, limit.enforced)?;
    Ok(if adding.ended {
        Err(Within::Ended)
    } else if limit.company_feature && !adding.company_features {
        Err(Within::NoCompanyFeatures)
    } else {
        Ok((adding.limit, adding.pending))
    })
}

/// Whether a row of `users_organizations` holds a place: counted, or held
/// until its person accepts their role (`$held`, the memberships held).
macro_rules! holds_a_place {
    ($held:expr) => {
        users_organizations::status.eq_any(COUNTED).or(users_organizations::uuid.eq_any($held))
    };
}

/// The memberships held until their people accept their roles, anywhere: a
/// few rows at most.
macro_rules! held {
    ($conn:ident) => {
        revoked_until_accepted::table.select(revoked_until_accepted::membership_uuid).load::<String>($conn)
    };
}

/// Everyone the limit counts in `$org`, on a connection of either database.
macro_rules! everyone {
    ($conn:ident, $org:expr, $held:expr) => {
        users_organizations::table
            .filter(users_organizations::org_uuid.eq($org))
            .filter(holds_a_place!($held))
            .count()
            .get_result::<i64>($conn)
    };
}

impl Membership {
    /// How many people a family's limit counts in `org` now. A look without
    /// a lock, for a refusal before anything is written; `save_within` is
    /// what holds.
    pub async fn people_counted(org: &OrganizationId, conn: &DbConn) -> ApiResult<i64> {
        let counted: Result<i64, diesel::result::Error> = db_run! { conn:
            sqlite, postgresql {
                held!(conn).and_then(|held| everyone!(conn, org, &held))
            }
        };
        counted.map_res("Error counting a family's people")
    }

    /// `save`, on a way into an organization whose plan covers `limit`
    /// people: the membership is written only if, with it, the people the
    /// limit counts are no more than `limit`. The count and the write are one
    /// transaction that holds a write lock, so two requests at once can't
    /// both get under it. With `Limit::plan`, the plan is read in it too.
    pub async fn save_within(&self, limit: impl Into<Limit>, conn: &DbConn) -> ApiResult<Within> {
        self.save_within_with(limit, conn, |_| Ok(())).await
    }

    /// `save_within`, with `also` written in the same transaction when the
    /// membership is (a join's record, for the family link).
    pub async fn save_within_with(
        &self,
        limit: impl Into<Limit>,
        conn: &DbConn,
        also: impl FnOnce(&mut DbConnInner) -> QueryResult<()> + Send,
    ) -> ApiResult<Within> {
        let limit = limit.into();
        let counts_after = COUNTED.contains(&self.status);
        let member = self;
        let within = conn
            .run(move |conn| {
                write_locked(
                    conn,
                    |conn| lock_organization(&member.org_uuid, conn),
                    |conn| {
                        let (limit, pending) = match read_limit(limit, &member.org_uuid, conn)? {
                            Ok(read) => read,
                            Err(refused) if counts_after => return Ok(refused),
                            Err(_) => (None, false),
                        };
                        if counts_after && let Some(limit) = limit {
                            let held = held!(conn)?;
                            let everyone = everyone!(conn, &member.org_uuid, &held)?;
                            let this_one = users_organizations::table
                                .filter(users_organizations::uuid.eq(&member.uuid))
                                .filter(users_organizations::org_uuid.eq(&member.org_uuid))
                                .filter(holds_a_place!(&held))
                                .count()
                                .get_result::<i64>(conn)?;
                            if (everyone - this_one).saturating_add(1) > limit {
                                return Ok(Within::Full {
                                    has: everyone,
                                    pending,
                                });
                            }
                        }
                        upsert_membership(member, conn)?;
                        also(conn)?;
                        Ok(Within::Saved)
                    },
                )
            })
            .await;
        let within = within.map_res("Error adding a person to a family")?;
        if within == Within::Saved {
            User::update_uuid_revision(&self.user_uuid, conn).await;
        }
        Ok(within)
    }

    /// Keykeeper: `add_signed_in` (keykeeper_stale_memberships), counted: a
    /// new membership for someone signed in (their session checked as
    /// `add_signed_in` checks it, and written only while it's new), on a way
    /// into an organization held to `limit`. The person's lock, then the
    /// organization's, as every way in takes them; the plan, the count and
    /// the write in that one transaction. Nothing is written when refused.
    pub async fn add_signed_in_within(
        &self,
        signed_in: Option<&super::SignedIn>,
        limit: impl Into<Limit>,
        conn: &DbConn,
    ) -> ApiResult<Within> {
        let limit = limit.into();
        let member = self;
        let within = conn
            .run(move |conn| {
                write_locked(
                    conn,
                    |conn| {
                        match signed_in {
                            Some(signed_in) => super::check_signed_in(signed_in, conn)?,
                            None => keykeeper_stale_memberships::lock_person(&member.user_uuid, conn)?,
                        }
                        lock_organization(&member.org_uuid, conn)
                    },
                    |conn| {
                        let (limit, pending) = match read_limit(limit, &member.org_uuid, conn)? {
                            Ok(read) => read,
                            Err(refused) => return Ok(refused),
                        };
                        let there = users_organizations::table
                            .filter(users_organizations::uuid.eq(&member.uuid))
                            .count()
                            .get_result::<i64>(conn)?;
                        if there > 0 {
                            return Err(keykeeper_stale_memberships::changed());
                        }
                        if let Some(limit) = limit {
                            let held = held!(conn)?;
                            let everyone = everyone!(conn, &member.org_uuid, &held)?;
                            if everyone.saturating_add(1) > limit {
                                return Ok(Within::Full {
                                    has: everyone,
                                    pending,
                                });
                            }
                        }
                        diesel::insert_into(users_organizations::table).values(member).execute(conn)?;
                        Ok(Within::Saved)
                    },
                )
            })
            .await;
        let within = keykeeper_stale_memberships::answer(
            within,
            keykeeper_stale_memberships::MEMBERSHIP_CHANGED,
            "Error adding user to organization",
        )?;
        if within == Within::Saved {
            self.after_saved(conn).await?;
        }
        Ok(within)
    }

    /// Holds a revoked member's place until they accept their role
    /// (RevokedUntilAccepted), for a restore that waits for them and read
    /// their membership as `read`: the hold counts as soon as it's written,
    /// so it's counted and written under the same lock as every other way
    /// in, and refused when the family has no room or the plan has ended.
    /// Only while what decides the member's access is still `read`, compared
    /// under the membership's lock (after the organization's, as the count
    /// always takes it), so an owner's revoke meanwhile, which ends the hold,
    /// isn't undone: the restore is asked to reload and try again. One held
    /// already keeps its place.
    pub async fn hold_within(&self, limit: impl Into<Limit>, read: &MemberRead, conn: &DbConn) -> ApiResult<Within> {
        let limit = limit.into();
        let member = self;
        let within = conn
            .run(move |conn| {
                write_locked(
                    conn,
                    |conn| lock_organization(&member.org_uuid, conn),
                    |conn| {
                        member.still_as_read(read, conn)?;
                        let (limit, pending) = match read_limit(limit, &member.org_uuid, conn)? {
                            Ok(read) => read,
                            Err(refused) => return Ok(refused),
                        };
                        if let Some(limit) = limit {
                            let held = held!(conn)?;
                            let everyone = everyone!(conn, &member.org_uuid, &held)?;
                            let this_one = users_organizations::table
                                .filter(users_organizations::uuid.eq(&member.uuid))
                                .filter(users_organizations::org_uuid.eq(&member.org_uuid))
                                .filter(holds_a_place!(&held))
                                .count()
                                .get_result::<i64>(conn)?;
                            if (everyone - this_one).saturating_add(1) > limit {
                                return Ok(Within::Full {
                                    has: everyone,
                                    pending,
                                });
                            }
                        }
                        RevokedUntilAccepted::hold_in(&member.uuid, conn)?;
                        Ok(Within::Saved)
                    },
                )
            })
            .await;
        keykeeper_stale_memberships::answer_saved(within, "Error holding a place in a family")
    }

    /// `save_within`, for a restore of a membership its request read as
    /// `read`: in the same transaction as the count, its status alone, only
    /// if what decides the member's access is still `read`, and `also` with
    /// it (keykeeper_stale_memberships). The organization's row first, as
    /// the count always takes it, then the membership's.
    pub async fn save_within_from(
        &self,
        limit: impl Into<Limit>,
        read: &MemberRead,
        conn: &DbConn,
        also: impl FnOnce(&mut DbConnInner) -> QueryResult<()> + Send,
    ) -> ApiResult<Within> {
        let limit = limit.into();
        let counts_after = COUNTED.contains(&self.status);
        let member = self;
        let within = conn
            .run(move |conn| {
                write_locked(
                    conn,
                    |conn| lock_organization(&member.org_uuid, conn),
                    |conn| {
                        let (limit, pending) = match read_limit(limit, &member.org_uuid, conn)? {
                            Ok(read) => read,
                            Err(refused) if counts_after => return Ok(refused),
                            Err(_) => (None, false),
                        };
                        if counts_after && let Some(limit) = limit {
                            let held = held!(conn)?;
                            let everyone = everyone!(conn, &member.org_uuid, &held)?;
                            let this_one = users_organizations::table
                                .filter(users_organizations::uuid.eq(&member.uuid))
                                .filter(users_organizations::org_uuid.eq(&member.org_uuid))
                                .filter(holds_a_place!(&held))
                                .count()
                                .get_result::<i64>(conn)?;
                            if (everyone - this_one).saturating_add(1) > limit {
                                return Ok(Within::Full {
                                    has: everyone,
                                    pending,
                                });
                            }
                        }
                        member.write_from(read, &[MemberColumn::Status], false, conn)?;
                        also(conn)?;
                        Ok(Within::Saved)
                    },
                )
            })
            .await;
        let within = keykeeper_stale_memberships::answer_saved(within, "Error adding a person to a family")?;
        if within == Within::Saved {
            self.after_saved(conn).await?;
        }
        Ok(within)
    }

    /// A new account made with a family's invite link (DESIGN.md, "A
    /// family's invite link", "Signing up with the link"): the account
    /// (`user`), this membership, and the join's record with Can edit in its
    /// folder (`FamilyLinkJoin::insert_in`), in one transaction that counts
    /// the family's people under the same lock as every other way in, against
    /// `limit` (with `Limit::plan`, the plan read in it too). Nothing is
    /// written when the family is full or its plan has ended, or when the
    /// account changed since the request read it
    /// (`read`, as `User::save_from`), so the link never makes an account
    /// that isn't in the family, nor more people than its plan covers. An
    /// invitation waiting for the address (on a server that sends no email)
    /// is taken here too, and the account's other invitations accepted, as
    /// upstream's sign-up does: never when nothing is saved. Answers the
    /// memberships accepted that way.
    pub async fn sign_up_within(
        &self,
        user: &User,
        read: &Credentials,
        join: &FamilyLinkJoin,
        limit: impl Into<Limit>,
        also: impl FnOnce(&User, &mut DbConnInner) -> QueryResult<()> + Send,
        conn: &DbConn,
    ) -> ApiResult<(Within, Vec<MembershipId>)> {
        if !crate::util::is_valid_email(&user.email) {
            err!(format!("User email {} is not a valid email address", user.email.escape_debug()))
        }
        let (member, read, limit) = (self, read.clone(), limit.into());
        let within = conn
            .run(move |conn| {
                write_locked(
                    conn,
                    |conn| lock_organization(&member.org_uuid, conn),
                    |conn| {
                        let (limit, pending) = match read_limit(limit, &member.org_uuid, conn)? {
                            Ok(read) => read,
                            Err(refused) => return Ok((refused, Vec::new())),
                        };
                        if let Some(limit) = limit {
                            let held = held!(conn)?;
                            let everyone = everyone!(conn, &member.org_uuid, &held)?;
                            if everyone.saturating_add(1) > limit {
                                return Ok((
                                    Within::Full {
                                        has: everyone,
                                        pending,
                                    },
                                    Vec::new(),
                                ));
                            }
                        }
                        // A new account, or an address someone invited, with
                        // no account yet: as `User::save_from` writes it, with
                        // what the sign-up carries besides (`also`: its
                        // recovery code, or Strict).
                        super::keykeeper_stale_saves::write_account(user, &read, conn)?;
                        also(user, conn)?;
                        let taken = diesel::delete(invitations::table.filter(invitations::email.eq(&user.email)))
                            .execute(conn)?;
                        let accepted = if taken > 0 {
                            let invited = users_organizations::table
                                .filter(users_organizations::user_uuid.eq(&user.uuid))
                                .filter(users_organizations::status.eq(MembershipStatus::Invited as i32));
                            let ids = invited.select(users_organizations::uuid).load::<MembershipId>(conn)?;
                            diesel::update(invited)
                                .set(users_organizations::status.eq(MembershipStatus::Accepted as i32))
                                .execute(conn)?;
                            ids
                        } else {
                            Vec::new()
                        };
                        diesel::insert_into(users_organizations::table).values(member).execute(conn)?;
                        join.insert_in(&user.uuid, conn)?;
                        Ok((Within::Saved, accepted))
                    },
                )
            })
            .await;
        match within {
            Ok(within) => Ok(within),
            Err(diesel::result::Error::NotFound) => err!(super::keykeeper_stale_saves::ACCOUNT_CHANGED),
            Err(e) => Err(e).map_res("Error making an account in a family"),
        }
    }
}

impl Membership {
    /// Keykeeper: before a page to pay for Families opens for `org`, holds it
    /// to a family's `limit` (`families_reservations`, read by `adding_to`),
    /// counted under the same lock as every way in: refused, with nothing
    /// written, while it has more people than that, holds included. Nobody is
    /// removed for it (decided by the owner, December 21, 2026).
    pub async fn reserve_families(org: &OrganizationId, limit: i64, attempt: &str, conn: &DbConn) -> ApiResult<Within> {
        let now = chrono::Utc::now().naive_utc();
        let within = conn
            .run(move |conn| {
                write_locked(
                    conn,
                    |conn| lock_organization(org, conn),
                    |conn| {
                        let held = held!(conn)?;
                        let everyone = everyone!(conn, org, &held)?;
                        if everyone > limit {
                            return Ok(Within::Full {
                                has: everyone,
                                pending: false,
                            });
                        }
                        reserve(org, attempt, now, conn)?;
                        Ok(Within::Saved)
                    },
                )
            })
            .await;
        within.map_res("Error holding a family's places for its payment")
    }
}

/// Writes the hold on `org`'s places for the page to pay for Families asked
/// for with `attempt`, from `at`.
fn reserve(org: &OrganizationId, attempt: &str, at: chrono::NaiveDateTime, conn: &mut DbConnInner) -> QueryResult<()> {
    diesel::delete(families_reservations::table.filter(families_reservations::org_uuid.eq(org))).execute(conn)?;
    diesel::insert_into(families_reservations::table)
        .values((
            families_reservations::org_uuid.eq(org),
            families_reservations::attempt.eq(attempt),
            families_reservations::reserved_at.eq(at),
        ))
        .execute(conn)
        .map(drop)
}

impl Membership {
    /// Keykeeper: ends the holds on families' places made before `before`
    /// whose page to pay was never written down (no page, and no first page's
    /// key, has their key): their page can't be paid any more.
    pub async fn release_orphan_families(before: chrono::NaiveDateTime, conn: &DbConn) -> ApiResult<()> {
        use crate::db::keykeeper_schema::{billing_checkouts, billing_first_pages};
        conn.run(move |conn| {
            diesel::delete(
                families_reservations::table
                    .filter(families_reservations::reserved_at.lt(before))
                    .filter(
                        families_reservations::attempt
                            .ne_all(billing_checkouts::table.select(billing_checkouts::attempt)),
                    )
                    .filter(
                        families_reservations::attempt
                            .ne_all(billing_first_pages::table.select(billing_first_pages::attempt)),
                    ),
            )
            .execute(conn)
            .map(drop)
            .map_res("Error ending old holds on families' places")
        })
        .await
    }

    /// Keykeeper: the payment for Families asked for with `attempt` (or any,
    /// with None) is resolved without one: the provider said its page expired
    /// or was closed unpaid, or it was never made. `org` is held to its own
    /// plan's limit again at once. (The server ends a hold with the page or
    /// the key it's for, `keykeeper_billing`; this is for tests.)
    #[cfg(test)]
    pub async fn release_families(org: &OrganizationId, attempt: Option<&str>, conn: &DbConn) -> ApiResult<()> {
        let (org, attempt) = (org.clone(), attempt.map(str::to_owned));
        conn.run(move |conn| {
            let theirs = families_reservations::table.filter(families_reservations::org_uuid.eq(&org));
            match &attempt {
                Some(attempt) => {
                    diesel::delete(theirs.filter(families_reservations::attempt.eq(attempt))).execute(conn)
                }
                None => diesel::delete(theirs).execute(conn),
            }
            .map(drop)
            .map_res("Error ending a family's hold for its payment")
        })
        .await
    }
}

/// Writes the membership, new or over the row it has, on either database.
fn upsert_membership(member: &Membership, conn: &mut DbConnInner) -> QueryResult<()> {
    match conn {
        #[cfg(postgresql)]
        DbConnInner::Postgresql(pg) => diesel::insert_into(users_organizations::table)
            .values(member)
            .on_conflict(users_organizations::uuid)
            .do_update()
            .set(member)
            .execute(pg)
            .map(drop),
        #[cfg(sqlite)]
        DbConnInner::Sqlite(sqlite) => diesel::insert_into(users_organizations::table)
            .values(member)
            .on_conflict(users_organizations::uuid)
            .do_update()
            .set(member)
            .execute(sqlite)
            .map(drop),
    }
}

/// A family's count's lock on PostgreSQL: the organization's row, `FOR
/// UPDATE`, as `save_within` takes it. On SQLite the transaction holds the
/// write lock already.
fn lock_organization(org: &OrganizationId, conn: &mut DbConnInner) -> QueryResult<()> {
    match conn {
        #[cfg(postgresql)]
        DbConnInner::Postgresql(pg) => {
            use crate::db::schema::organizations;
            organizations::table
                .filter(organizations::uuid.eq(org))
                .select(organizations::uuid)
                .for_update()
                .first::<OrganizationId>(pg)
                .map(drop)
        }
        #[cfg(sqlite)]
        DbConnInner::Sqlite(_) => {
            let _ = org;
            Ok(())
        }
    }
}

#[cfg(all(test, sqlite))]
mod tests {
    use super::*;
    use crate::db::{
        DbPool,
        models::{MembershipType, Organization, RevokedUntilAccepted},
    };

    async fn person(name: &str, conn: &DbConn) -> User {
        let mut user = User::new(&format!("{name}@example.test"), None);
        user.save(conn).await.unwrap();
        user
    }

    async fn family(conn: &DbConn) -> Organization {
        let org = Organization::new("Rivera family".to_owned(), "owner@example.test", None, None);
        org.save(conn).await.unwrap();
        org
    }

    fn membership(user: &User, org: &Organization, status: MembershipStatus) -> Membership {
        let mut member = Membership::new(user.uuid.clone(), org.uuid.clone(), None);
        member.status = status as i32;
        member
    }

    /// Someone in the family in `status`, written as `save` writes, past any limit.
    async fn already(name: &str, org: &Organization, status: MembershipStatus, conn: &DbConn) -> Membership {
        let member = membership(&person(name, conn).await, org, status);
        member.save(conn).await.unwrap();
        member
    }

    async fn count(org: &Organization, conn: &DbConn) -> i64 {
        Membership::people_counted(&org.uuid, conn).await.unwrap()
    }

    #[rocket::async_test]
    async fn the_owner_and_pending_invitations_count_and_revoked_people_dont() {
        let conn = DbPool::for_test().await;
        let org = family(&conn).await;
        assert_eq!(count(&org, &conn).await, 0);

        let mut owner = already("owner", &org, MembershipStatus::Confirmed, &conn).await;
        owner.atype = MembershipType::Owner as i32;
        owner.save(&conn).await.unwrap();
        assert_eq!(count(&org, &conn).await, 1);

        already("invited", &org, MembershipStatus::Invited, &conn).await;
        already("accepted", &org, MembershipStatus::Accepted, &conn).await;
        already("confirmed", &org, MembershipStatus::Confirmed, &conn).await;
        assert_eq!(count(&org, &conn).await, 4);

        // Revoked from each status: none of them counts.
        for (name, status) in [
            ("was-invited", MembershipStatus::Invited),
            ("was-accepted", MembershipStatus::Accepted),
            ("was-confirmed", MembershipStatus::Confirmed),
        ] {
            let mut member = already(name, &org, status, &conn).await;
            assert!(member.revoke());
            member.save(&conn).await.unwrap();
        }
        assert_eq!(count(&org, &conn).await, 4);

        // Except one whose restore waits for them to accept their role.
        let mut held = already("held", &org, MembershipStatus::Confirmed, &conn).await;
        assert!(held.revoke());
        held.save(&conn).await.unwrap();
        assert_eq!(count(&org, &conn).await, 4);
        RevokedUntilAccepted::hold(&held.uuid, &conn).await.unwrap();
        assert_eq!(count(&org, &conn).await, 5);

        // Another organization's people are its own.
        let other = family(&conn).await;
        already("elsewhere", &other, MembershipStatus::Confirmed, &conn).await;
        assert_eq!(count(&org, &conn).await, 5);
        assert_eq!(count(&other, &conn).await, 1);
    }

    #[rocket::async_test]
    async fn an_invitation_takes_the_last_place_and_the_next_one_is_refused() {
        let conn = DbPool::for_test().await;
        let org = family(&conn).await;
        for n in 1..=5 {
            already(&format!("member{n}"), &org, MembershipStatus::Confirmed, &conn).await;
        }

        let sixth = membership(&person("sixth", &conn).await, &org, MembershipStatus::Invited);
        assert_eq!(sixth.save_within(6, &conn).await.unwrap(), Within::Saved);
        assert_eq!(count(&org, &conn).await, 6);

        let seventh = membership(&person("seventh", &conn).await, &org, MembershipStatus::Invited);
        assert_eq!(
            seventh.save_within(6, &conn).await.unwrap(),
            Within::Full {
                has: 6,
                pending: false,
            }
        );
        assert!(Membership::find_by_uuid(&seventh.uuid, &conn).await.is_none(), "nothing was written");
        assert_eq!(count(&org, &conn).await, 6);

        // Someone already counted changes status without taking a second place.
        let mut accepted = sixth;
        accepted.status = MembershipStatus::Accepted as i32;
        assert_eq!(accepted.save_within(6, &conn).await.unwrap(), Within::Saved);
        assert_eq!(count(&org, &conn).await, 6);

        // A lower limit than the family has: nobody new, and nobody counted
        // gets further either.
        accepted.status = MembershipStatus::Confirmed as i32;
        assert_eq!(
            accepted.save_within(5, &conn).await.unwrap(),
            Within::Full {
                has: 6,
                pending: false,
            }
        );
        let stored = Membership::find_by_uuid(&accepted.uuid, &conn).await.unwrap();
        assert_eq!(stored.status, MembershipStatus::Accepted as i32, "left as it was");
    }

    #[rocket::async_test]
    async fn restoring_someone_needs_a_place_and_revoking_frees_one() {
        let conn = DbPool::for_test().await;
        let org = family(&conn).await;
        let mut gone = already("gone", &org, MembershipStatus::Confirmed, &conn).await;
        assert!(gone.revoke());
        gone.save(&conn).await.unwrap();
        for n in 1..=6 {
            already(&format!("member{n}"), &org, MembershipStatus::Confirmed, &conn).await;
        }
        assert_eq!(count(&org, &conn).await, 6);

        // At the limit, restoring is refused and the row stays revoked.
        let mut back = Membership::find_by_uuid(&gone.uuid, &conn).await.unwrap();
        assert!(back.restore());
        assert_eq!(
            back.save_within(6, &conn).await.unwrap(),
            Within::Full {
                has: 6,
                pending: false,
            }
        );
        assert!(Membership::find_by_uuid(&gone.uuid, &conn).await.unwrap().status < MembershipStatus::Invited as i32);

        // Revoking someone frees their place, and the restore then fits.
        let mut someone = Membership::find_by_org(&org.uuid, &conn)
            .await
            .into_iter()
            .find(|m| m.status == MembershipStatus::Confirmed as i32)
            .unwrap();
        assert!(someone.revoke());
        assert_eq!(someone.save_within(6, &conn).await.unwrap(), Within::Saved, "revoking never needs a place");
        assert_eq!(count(&org, &conn).await, 5);
        assert_eq!(back.save_within(6, &conn).await.unwrap(), Within::Saved);
        assert_eq!(count(&org, &conn).await, 6);
        assert_eq!(
            Membership::find_by_uuid(&gone.uuid, &conn).await.unwrap().status,
            MembershipStatus::Confirmed as i32
        );
    }

    /// Eight invitations at once for the one place left, each on its own
    /// connection to the same database: exactly one is written, the rest are
    /// refused (not failed), and the family ends with six.
    #[rocket::async_test]
    async fn invitations_at_once_for_the_last_place_let_one_in() {
        const AT_ONCE: u32 = 8;
        let pool = std::sync::Arc::new(DbPool::for_test_pool_of(AT_ONCE));
        let conn = pool.get().await.unwrap();
        let org = family(&conn).await;
        for n in 1..=5 {
            already(&format!("member{n}"), &org, MembershipStatus::Confirmed, &conn).await;
        }
        let mut invitations = Vec::new();
        for n in 0..AT_ONCE {
            invitations.push(membership(&person(&format!("invitee{n}"), &conn).await, &org, MembershipStatus::Invited));
        }
        drop(conn);

        let start = std::sync::Arc::new(tokio::sync::Barrier::new(invitations.len()));
        let mut tasks = Vec::new();
        for invitation in invitations {
            let (pool, start) = (std::sync::Arc::clone(&pool), std::sync::Arc::clone(&start));
            tasks.push(tokio::spawn(async move {
                let conn = pool.get().await.unwrap();
                start.wait().await;
                invitation.save_within(6, &conn).await.map_err(|e| e.message().to_owned())
            }));
        }
        let mut saved = 0;
        for task in tasks {
            match task.await.unwrap() {
                Ok(Within::Saved) => saved += 1,
                Ok(Within::Full {
                    has,
                    ..
                }) => assert_eq!(has, 6),
                Ok(Within::Ended) => panic!("no plan ended"),
                Ok(Within::NoCompanyFeatures) => panic!("no company feature was asked for"),
                Err(e) => panic!("an invitation failed instead of being refused: {e}"),
            }
        }
        assert_eq!(saved, 1);
        let conn = pool.get().await.unwrap();
        assert_eq!(count(&org, &conn).await, 6);
        let invited = Membership::find_by_org(&org.uuid, &conn)
            .await
            .into_iter()
            .filter(|m| m.status == MembershipStatus::Invited as i32)
            .count();
        assert_eq!(invited, 1);
    }

    /// Holds for a family's last place at once (two restores that each wait
    /// for their person to accept a role): the hold is counted and written
    /// under the same lock as every other way in, so one holds the place and
    /// the other is refused, and the family ends with six.
    async fn holds_at_once_for_the_last_place_hold_one(pool: DbPool) {
        let pool = std::sync::Arc::new(pool);
        let conn = pool.get().await.unwrap();
        let org = family(&conn).await;
        for n in 1..=5 {
            already(&format!("member{n}"), &org, MembershipStatus::Confirmed, &conn).await;
        }
        let mut revoked = Vec::new();
        for n in 0..2 {
            let mut member = already(&format!("revoked{n}"), &org, MembershipStatus::Confirmed, &conn).await;
            assert!(member.revoke());
            member.save(&conn).await.unwrap();
            revoked.push(member);
        }
        assert_eq!(count(&org, &conn).await, 5);
        drop(conn);

        let start = std::sync::Arc::new(tokio::sync::Barrier::new(revoked.len()));
        let mut tasks = Vec::new();
        for member in revoked {
            let (pool, start) = (std::sync::Arc::clone(&pool), std::sync::Arc::clone(&start));
            tasks.push(tokio::spawn(async move {
                let conn = pool.get().await.unwrap();
                let read = MemberRead::of(&member, &conn).await.unwrap();
                start.wait().await;
                member.hold_within(6, &read, &conn).await.map_err(|e| e.message().to_owned())
            }));
        }
        let mut answers = Vec::new();
        for task in tasks {
            answers.push(task.await.unwrap().expect("a hold is written or refused"));
        }
        answers.sort_by_key(|within| within == &Within::Saved);
        assert_eq!(
            answers,
            vec![
                Within::Full {
                    has: 6,
                    pending: false,
                },
                Within::Saved
            ]
        );
        let conn = pool.get().await.unwrap();
        assert_eq!(count(&org, &conn).await, 6);
    }

    crate::on_each_database!(holds_at_once, 2, holds_at_once_for_the_last_place_hold_one);

    /// A repeat restore of someone held until they accept their role reads
    /// them, held; an owner revokes them, which ends the hold, and hasn't
    /// committed when the restore comes to write its hold. The restore waits,
    /// finds them changed, and holds nothing: they stay revoked, so accepting
    /// their role can't bring them back, and their place stays free. Before,
    /// the restore's hold was written over the revoke.
    async fn a_revoke_during_a_restore_stands(pool: DbPool) {
        const REVOKE_COMMITS: std::time::Duration = std::time::Duration::from_millis(300);
        let conn = pool.get().await.unwrap();
        let org = family(&conn).await;
        for n in 1..=4 {
            already(&format!("member{n}"), &org, MembershipStatus::Confirmed, &conn).await;
        }
        let mut held = already("held", &org, MembershipStatus::Confirmed, &conn).await;
        assert!(held.revoke());
        held.save(&conn).await.unwrap();
        RevokedUntilAccepted::hold(&held.uuid, &conn).await.unwrap();
        assert_eq!(count(&org, &conn).await, 5);

        let restore_read = MemberRead::of(&held, &conn).await.unwrap();
        // The owner's revoke: the hold ends, compared with what it read.
        let revoke = pool.another_request().await;
        let id = held.uuid.clone();
        held.save_from_with(&restore_read, &[], None, &revoke, move |c| RevokedUntilAccepted::end_in(&id, c))
            .await
            .unwrap();
        let committed = revoke.commit_after(REVOKE_COMMITS);
        let restored = held.hold_within(6, &restore_read, &conn).await;
        committed.await.unwrap();

        assert_eq!(
            restored.map_err(|e| e.message().to_owned()),
            Err(keykeeper_stale_memberships::MEMBERSHIP_CHANGED.to_owned())
        );
        assert!(!RevokedUntilAccepted::is(&held.uuid, &conn).await, "still revoked, not held");
        assert_eq!(count(&org, &conn).await, 4, "the place is free");
        // A restore that reads them now holds it.
        let read = MemberRead::of(&held, &conn).await.unwrap();
        assert_eq!(held.hold_within(6, &read, &conn).await.unwrap(), Within::Saved);
        assert_eq!(count(&org, &conn).await, 5);
    }

    crate::on_each_database!(revoke_during_restore, 2, a_revoke_during_a_restore_stands);

    /// The limit a way in is held to is the plan's when the count is taken:
    /// a family that had six on a Business trial, paid for as Families while
    /// an invitation waited, refuses it; one whose plan ended refuses anyone;
    /// and a hold is the same.
    #[rocket::async_test]
    async fn the_plan_read_with_the_count_is_the_one_held_to() {
        use crate::db::models::{Billed, Plan, PlanName, PlanOwner, PlanWrite, SetBy, Standing};
        let conn = DbPool::for_test().await;
        let org = family(&conn).await;
        let whose = PlanOwner::Organization(org.uuid.clone());
        let now = chrono::Utc::now().naive_utc();
        let plan = |plan: PlanName, until: chrono::NaiveDateTime| PlanWrite {
            plan,
            free_until: None,
            free_why: None,
            standing: Standing::Until,
            until: Some(until),
            renews: false,
            billed: Billed::ByHand,
        };
        let year = now + chrono::TimeDelta::days(365);
        Plan::set(&whose, plan(PlanName::Business, year), SetBy::Operator, &conn).await.unwrap();
        for n in 1..=6 {
            already(&format!("member{n}"), &org, MembershipStatus::Confirmed, &conn).await;
        }
        let from_plan = Limit::plan(true);
        // On Business, no limit.
        let seventh = membership(&person("seventh", &conn).await, &org, MembershipStatus::Invited);
        let eighth = membership(&person("eighth", &conn).await, &org, MembershipStatus::Invited);
        assert_eq!(seventh.save_within(from_plan, &conn).await.unwrap(), Within::Saved);
        // Paid for as Families meanwhile: six, and it has seven.
        Plan::set(&whose, plan(PlanName::Families, year), SetBy::Operator, &conn).await.unwrap();
        assert_eq!(
            eighth.save_within(from_plan, &conn).await.unwrap(),
            Within::Full {
                has: 7,
                pending: false,
            }
        );
        let mut waiting = already("waiting", &org, MembershipStatus::Confirmed, &conn).await;
        assert!(waiting.revoke());
        waiting.save(&conn).await.unwrap();
        let read = MemberRead::of(&waiting, &conn).await.unwrap();
        assert_eq!(
            waiting.hold_within(from_plan, &read, &conn).await.unwrap(),
            Within::Full {
                has: 7,
                pending: false,
            }
        );
        assert!(!RevokedUntilAccepted::is(&waiting.uuid, &conn).await);
        // Where plans aren't enforced, no limit.
        assert_eq!(eighth.save_within(Limit::plan(false), &conn).await.unwrap(), Within::Saved);
        // Ended: nobody new.
        Plan::set(&whose, plan(PlanName::Families, now - chrono::TimeDelta::days(1)), SetBy::Operator, &conn)
            .await
            .unwrap();
        let ninth = membership(&person("ninth", &conn).await, &org, MembershipStatus::Invited);
        assert_eq!(ninth.save_within(from_plan, &conn).await.unwrap(), Within::Ended);
        assert_eq!(waiting.hold_within(from_plan, &read, &conn).await.unwrap(), Within::Ended);
        assert_eq!(count(&org, &conn).await, 8);
    }

    /// A page to pay for Families holds an organization on Business's trial
    /// to six from the moment it opens, counted under the lock every way in
    /// takes: it's refused while seven are in (holds included), and once it
    /// holds, a seventh is refused until the hold is over. Nobody is removed.
    #[rocket::async_test]
    async fn a_page_to_pay_for_families_holds_six_places_from_the_start() {
        use crate::db::models::{Billed, Plan, PlanName, PlanOwner, PlanWrite, SetBy, Standing};
        let conn = DbPool::for_test().await;
        let org = family(&conn).await;
        let business = PlanWrite {
            plan: PlanName::Business,
            free_until: Some(chrono::Utc::now().naive_utc() + chrono::TimeDelta::days(20)),
            free_why: Some(crate::db::models::FreeWhy::Trial),
            standing: Standing::None,
            until: None,
            renews: false,
            billed: Billed::ByTheDay,
        };
        Plan::set(&PlanOwner::Organization(org.uuid.clone()), business, SetBy::Server, &conn).await.unwrap();
        for n in 1..=5 {
            already(&format!("member{n}"), &org, MembershipStatus::Confirmed, &conn).await;
        }
        let mut held = already("held", &org, MembershipStatus::Confirmed, &conn).await;
        assert!(held.revoke());
        held.save(&conn).await.unwrap();
        RevokedUntilAccepted::hold(&held.uuid, &conn).await.unwrap();
        assert_eq!(count(&org, &conn).await, 6);
        let from_plan = Limit::plan(true);

        // On Business's trial: no limit, until the page opens.
        assert_eq!(Membership::reserve_families(&org.uuid, 6, "cs_1", &conn).await.unwrap(), Within::Saved);
        let seventh = membership(&person("seventh", &conn).await, &org, MembershipStatus::Invited);
        assert_eq!(
            seventh.save_within(from_plan, &conn).await.unwrap(),
            Within::Full {
                has: 6,
                pending: true,
            }
        );
        assert_eq!(count(&org, &conn).await, 6);
        // Another page's word that it's over leaves this one's hold; the
        // provider's word that this page expired unpaid ends it at once.
        Membership::release_families(&org.uuid, Some("cs_other"), &conn).await.unwrap();
        assert!(matches!(seventh.save_within(from_plan, &conn).await.unwrap(), Within::Full { .. }));
        Membership::release_families(&org.uuid, Some("cs_1"), &conn).await.unwrap();
        assert_eq!(seventh.save_within(from_plan, &conn).await.unwrap(), Within::Saved);
        assert_eq!(count(&org, &conn).await, 7);

        // Seven in before the page: refused, and nobody removed.
        let crowded = family(&conn).await;
        for n in 1..=7 {
            already(&format!("crowded{n}"), &crowded, MembershipStatus::Confirmed, &conn).await;
        }
        assert_eq!(
            Membership::reserve_families(&crowded.uuid, 6, "cs_2", &conn).await.unwrap(),
            Within::Full {
                has: 7,
                pending: false,
            }
        );
        assert_eq!(count(&crowded, &conn).await, 7);
    }

    /// Someone in the family who was turned off.
    async fn revoked(name: &str, org: &Organization, conn: &DbConn) -> Membership {
        let mut member = already(name, org, MembershipStatus::Confirmed, conn).await;
        assert!(member.revoke());
        member.save(conn).await.unwrap();
        member
    }

    /// The directory's ways in are a company feature, which a family's plan
    /// doesn't give. An organization on Business's trial with five people
    /// pays for Families after the directory checked its plan and before it
    /// writes: six fits a family, but the plan read with the count refuses
    /// the directory, so it adds nobody, turns nobody back on, and holds no
    /// place, and every row is as it was. Anyone else's way in (an
    /// invitation, an owner's or admin's restore) is held to the family's
    /// people, as before.
    async fn the_directory_adds_nobody_once_paid_for_as_families(pool: DbPool) {
        use crate::db::models::{Billed, FreeWhy, Plan, PlanName, PlanOwner, PlanWrite, SetBy, Standing};
        let conn = pool.get().await.unwrap();
        let org = family(&conn).await;
        let whose = PlanOwner::Organization(org.uuid.clone());
        let now = chrono::Utc::now().naive_utc();
        let trial = PlanWrite {
            plan: PlanName::Business,
            free_until: Some(now + chrono::TimeDelta::days(20)),
            free_why: Some(FreeWhy::Trial),
            standing: Standing::None,
            until: None,
            renews: false,
            billed: Billed::ByTheDay,
        };
        Plan::set(&whose, trial, SetBy::Server, &conn).await.unwrap();
        for n in 1..=4 {
            already(&format!("member{n}"), &org, MembershipStatus::Confirmed, &conn).await;
        }
        let gone = revoked("gone", &org, &conn).await;
        let waiting = revoked("waiting", &org, &conn).await;
        let directory = Limit::company_feature(true);
        // On Business's trial, the directory adds the fifth.
        let fifth = membership(&person("fifth", &conn).await, &org, MembershipStatus::Invited);
        assert_eq!(fifth.save_within(directory, &conn).await.unwrap(), Within::Saved);
        assert_eq!(count(&org, &conn).await, 5);

        // The page to pay for Families opens, and the payment commits.
        assert_eq!(Membership::reserve_families(&org.uuid, 6, "cs_families", &conn).await.unwrap(), Within::Saved);
        let families = PlanWrite {
            plan: PlanName::Families,
            free_until: None,
            free_why: None,
            standing: Standing::Until,
            until: Some(now + chrono::TimeDelta::days(365)),
            renews: true,
            billed: Billed::Prepaid,
        };
        Plan::set(&whose, families, SetBy::Provider, &conn).await.unwrap();
        Membership::release_families(&org.uuid, Some("cs_families"), &conn).await.unwrap();

        // The directory's sixth: refused, and nothing written.
        let sixth = membership(&person("sixth", &conn).await, &org, MembershipStatus::Invited);
        assert_eq!(sixth.save_within(directory, &conn).await.unwrap(), Within::NoCompanyFeatures);
        assert!(Membership::find_by_uuid(&sixth.uuid, &conn).await.is_none(), "nobody added");
        // Turned back on by the directory: refused, and still revoked.
        let mut back = Membership::find_by_uuid(&gone.uuid, &conn).await.unwrap();
        let read = MemberRead::of(&back, &conn).await.unwrap();
        assert!(back.restore());
        let id = back.uuid.clone();
        assert_eq!(
            back.save_within_from(directory, &read, &conn, |c| RevokedUntilAccepted::end_in(&id, c)).await.unwrap(),
            Within::NoCompanyFeatures
        );
        assert_eq!(Membership::find_by_uuid(&gone.uuid, &conn).await.unwrap().status, gone.status, "still revoked");
        // A restore by the directory that waits for its person: no place held.
        let waiting_read = MemberRead::of(&waiting, &conn).await.unwrap();
        assert_eq!(waiting.hold_within(directory, &waiting_read, &conn).await.unwrap(), Within::NoCompanyFeatures);
        assert!(!RevokedUntilAccepted::is(&waiting.uuid, &conn).await, "no place held");
        assert_eq!(Membership::find_by_uuid(&waiting.uuid, &conn).await.unwrap().status, waiting.status);
        assert_eq!(count(&org, &conn).await, 5);

        // An owner's or admin's restore takes the sixth place, as before, and
        // an invitation after it is refused for want of room.
        let from_plan = Limit::plan(true);
        assert_eq!(
            back.save_within_from(from_plan, &read, &conn, |c| RevokedUntilAccepted::end_in(&id, c)).await.unwrap(),
            Within::Saved
        );
        assert_eq!(count(&org, &conn).await, 6);
        assert_eq!(
            sixth.save_within(from_plan, &conn).await.unwrap(),
            Within::Full {
                has: 6,
                pending: false,
            }
        );

        // Once the plan has ended, the directory hears that first, as its own
        // check says it.
        let ended = PlanWrite {
            plan: PlanName::Families,
            free_until: None,
            free_why: None,
            standing: Standing::Until,
            until: Some(now - chrono::TimeDelta::days(1)),
            renews: false,
            billed: Billed::Prepaid,
        };
        Plan::set(&whose, ended, SetBy::Provider, &conn).await.unwrap();
        assert_eq!(sixth.save_within(directory, &conn).await.unwrap(), Within::Ended);
        assert_eq!(count(&org, &conn).await, 6);
    }

    crate::on_each_database!(directory_after_families, 1, the_directory_adds_nobody_once_paid_for_as_families);

    /// A first page's answer was lost, and the page is asked for again with
    /// its key a minute before the key is a day old (23 hours, as the
    /// provider honors it): the request holds six, and waits on the provider
    /// with the billing lock held. The billing job, past the cutoff on another
    /// connection, waits for it before forgetting old keys, so the page is
    /// written with its key and its hold: one page, six held, a seventh
    /// refused, and six still once the payment commits. A key forgotten
    /// first (with its hold) is never written with a page after.
    async fn a_live_retry_keeps_its_key_and_hold_past_the_cutoff(pool: DbPool) {
        use crate::db::models::{
            Billed, BillingCheckout, BillingCustomer, FirstPage, FreeWhy, Plan, PlanName, PlanOwner, PlanWrite,
            ProviderAnswer, SetBy, Standing, write_provider_answer,
        };
        use chrono::TimeDelta;
        let conn = pool.get().await.unwrap();
        let job = pool.another_request().await;
        let now = chrono::Utc::now().naive_utc();
        let key_for = TimeDelta::hours(23);
        let business = |org: &Organization| {
            let whose = PlanOwner::Organization(org.uuid.clone());
            let trial = PlanWrite {
                plan: PlanName::Business,
                free_until: Some(now + TimeDelta::days(20)),
                free_why: Some(FreeWhy::Trial),
                standing: Standing::None,
                until: None,
                renews: false,
                billed: Billed::ByTheDay,
            };
            (whose, trial)
        };
        let page = |customer: &str, attempt: &str| BillingCheckout {
            provider: "standin".to_owned(),
            customer: customer.to_owned(),
            plan: "families".to_owned(),
            attempt: attempt.to_owned(),
            session: Some(format!("cs_{customer}")),
            url: Some(format!("https://pay.example.test/{customer}")),
            created_at: now,
            expires_at: now + TimeDelta::days(1),
            payer_gone_at: None,
            looked_at: None,
        };

        let org = family(&conn).await;
        let (whose, trial) = business(&org);
        Plan::set(&whose, trial, SetBy::Server, &conn).await.unwrap();
        for n in 1..=6 {
            already(&format!("retry{n}"), &org, MembershipStatus::Confirmed, &conn).await;
        }
        let asked = now - key_for + TimeDelta::minutes(1);
        let (attempt, _) = FirstPage::attempt("standin", &whose, "families", asked, key_for, &conn).await.unwrap();
        let again = FirstPage::attempt("standin", &whose, "families", now, key_for, &conn).await.unwrap();
        assert_eq!(again, (attempt.clone(), true));
        assert_eq!(Membership::reserve_families(&org.uuid, 6, &attempt, &conn).await.unwrap(), Within::Saved);
        // Waiting on the provider, the lock held; the job runs past the cutoff.
        let waiting = crate::keykeeper_billing::hold_one_at_a_time().await;
        let past = now + TimeDelta::minutes(2);
        let cleanup = tokio::spawn(async move { crate::keykeeper_billing::forget_first_pages(past, &job).await });
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(!cleanup.is_finished(), "the job waits for the request");
        assert!(
            BillingCustomer::record_with_page(&whose, now, page("cus_retry", &attempt), Some(org.uuid.clone()), &conn)
                .await
                .unwrap()
        );
        drop(waiting);
        cleanup.await.unwrap();
        assert!(BillingCheckout::of("standin", "cus_retry", &conn).await.unwrap().is_some());
        let seventh = membership(&person("retry-seventh", &conn).await, &org, MembershipStatus::Invited);
        assert_eq!(
            seventh.save_within(Limit::plan(true), &conn).await.unwrap(),
            Within::Full {
                has: 6,
                pending: true
            }
        );
        // The payment commits: Families, six.
        let year = ProviderAnswer::new(
            PlanName::Families,
            Standing::Until,
            Some(now + TimeDelta::days(365)),
            true,
            Billed::Prepaid,
            Some("sub_retry".to_owned()),
        )
        .unwrap();
        assert!(write_provider_answer(&whose, "standin", "cus_retry", Some(&year), now, &conn).await.unwrap());
        let eighth = membership(&person("retry-eighth", &conn).await, &org, MembershipStatus::Invited);
        assert!(matches!(
            eighth.save_within(Limit::plan(true), &conn).await.unwrap(),
            Within::Full {
                has: 6,
                ..
            }
        ));
        assert_eq!(count(&org, &conn).await, 6);

        // Forgotten first, with its hold: the page that comes back isn't written.
        let late = family(&conn).await;
        let (late_whose, trial) = business(&late);
        Plan::set(&late_whose, trial, SetBy::Server, &conn).await.unwrap();
        let (old, _) = FirstPage::attempt("standin", &late_whose, "families", asked, key_for, &conn).await.unwrap();
        assert_eq!(Membership::reserve_families(&late.uuid, 6, &old, &conn).await.unwrap(), Within::Saved);
        crate::keykeeper_billing::forget_first_pages(past, &conn).await;
        assert!(
            !BillingCustomer::record_with_page(
                &late_whose,
                now,
                page("cus_late", &old),
                Some(late.uuid.clone()),
                &conn
            )
            .await
            .unwrap()
        );
        assert!(BillingCheckout::of("standin", "cus_late", &conn).await.unwrap().is_none());
    }

    crate::on_each_database!(retry_past_the_cutoff, 2, a_live_retry_keeps_its_key_and_hold_past_the_cutoff);
}
