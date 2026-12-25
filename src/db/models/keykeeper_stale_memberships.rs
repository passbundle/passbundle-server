// Keykeeper: no save of a membership or a legacy contact puts back what an
// older copy of it had. Upstream saves both as whole rows, as the request read
// them, so a request that read one before another admin's change and saved it
// after put the old one back: a revoked member confirmed again (with the
// organization's key), a removed invitation or legacy contact added back, a
// role another admin gave taken away.
//
// - A save writes only the columns it changes (`MemberColumn`,
//   `ContactColumn`), under the row's lock, after comparing what decides
//   someone's access with what its request read (`MemberRead`,
//   `ContactRead`). On any difference, or when the row is gone, nothing is
//   saved, and the person is asked to reload and try again.
// - An edit's shared folders, groups, and custom role are written in the
//   same transaction as the membership (`MemberEdit`), so a refused edit
//   changes nothing.
// - A removal is one transaction too (`Membership::remove`): the member's
//   shared folders, groups, single sign-on link, membership, and the
//   organization's record of it, holding the membership's row from its
//   start, so an edit at the same moment comes wholly before or after it.
// - A change that ends someone's place as a confirmed owner, where the
//   organization must keep one (`KeepOwner`), holds the organization's row
//   `FOR NO KEY UPDATE` (where a removal holds it `FOR KEY SHARE`), so two
//   such changes in one organization go one at a time while other removals
//   don't wait for them, and counts the owners left in the same transaction.
//   Of two owners leaving at once, the second is refused with nothing saved
//   (`NoOwnerLeft`), where both used to count two and both go.
//
// See DESIGN.md, "Key changes and imports: everything or nothing",
// "Memberships and legacy contacts from an old copy" and "Removing someone
// from an organization: all or nothing".

use std::collections::HashSet;

use chrono::Utc;
use diesel::prelude::*;

use crate::{
    api::{ApiResult, EmptyResult},
    db::{
        DbConn, DbConnInner,
        keykeeper_schema::{keykeeper_sso_links, membership_permissions, msp_memberships, revoked_until_accepted},
        schema::{collections, emergency_access, groups_users, users_collections, users_organizations},
        write_locked,
    },
    error::MapResult,
};

use super::{
    CollectionId, EmergencyAccess, GroupId, MemberHealth, Membership, MembershipId, MembershipStatus, MembershipType,
    MspId, OrganizationId, RemovedMember, SignedIn, User, UserId, keykeeper_folder_permissions::Grid,
    keykeeper_recovery_helpers::Affected, keykeeper_roles::CustomPermissions, keykeeper_stale_saves::lock_row,
};

/// A membership changed between its request's read and its save.
pub const MEMBERSHIP_CHANGED: &str =
    "This membership changed while this was being saved, so nothing was saved. Reload and try again.";

/// A legacy contact changed between its request's read and its save.
pub const CONTACT_CHANGED: &str =
    "This legacy contact changed while this was being saved, so nothing was saved. Reload and try again.";

/// The row isn't as its request read it, or it's gone.
#[derive(Debug)]
struct Changed;

impl std::fmt::Display for Changed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the row changed since its request read it")
    }
}

impl std::error::Error for Changed {}

fn changed() -> diesel::result::Error {
    diesel::result::Error::QueryBuilderError(Box::new(Changed))
}

/// Which owner an organization keeps through a change that ends someone's
/// place as its confirmed owner: a removal, a revoke, or another role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeepOwner {
    /// Another confirmed owner, as upstream always keeps one.
    Another,
    /// Another confirmed owner of its own, one its MSP didn't add
    /// (keykeeper_offboarding, `is_own_owner`).
    AnotherOwn,
}

/// A change refused, with nothing saved, because the organization would be
/// left without the owner it keeps (`KeepOwner`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoOwnerLeft;

impl std::fmt::Display for NoOwnerLeft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the organization would be left without its owner")
    }
}

impl std::error::Error for NoOwnerLeft {}

fn no_owner_left() -> diesel::result::Error {
    diesel::result::Error::QueryBuilderError(Box::new(NoOwnerLeft))
}

/// A save's answer: `changed_meanwhile` when the row wasn't as read, an ended
/// session's when `check_signed_in` refused it, or `failed` for any other
/// error.
fn answer<T>(written: QueryResult<T>, changed_meanwhile: &str, failed: &str) -> ApiResult<T> {
    match written {
        Err(diesel::result::Error::QueryBuilderError(e)) if e.is::<Changed>() => err!(changed_meanwhile),
        written => super::answer(written, failed),
    }
}

/// `answer`, for a change that keeps an owner: `NoOwnerLeft` when it would
/// have left none.
fn answer_keeping<T>(written: QueryResult<T>, failed: &str) -> ApiResult<Result<T, NoOwnerLeft>> {
    match written {
        Err(diesel::result::Error::QueryBuilderError(e)) if e.is::<NoOwnerLeft>() => Ok(Err(NoOwnerLeft)),
        written => answer(written, MEMBERSHIP_CHANGED, failed).map(Ok),
    }
}

/// Whether the organization still has the owner `keep` names, counted in the
/// caller's transaction, after its change: on PostgreSQL that transaction
/// holds the organization's row `FOR NO KEY UPDATE`, as every change that
/// ends an owner's place and keeps one holds it, so none of them is saved
/// in between. On SQLite the transaction holds the write lock.
fn keeps_owner(org: &OrganizationId, keep: KeepOwner, conn: &mut DbConnInner) -> QueryResult<bool> {
    let owners: Vec<MembershipId> = users_organizations::table
        .filter(users_organizations::org_uuid.eq(org))
        .filter(users_organizations::atype.eq(MembershipType::Owner as i32))
        .filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
        .select(users_organizations::uuid)
        .load(conn)?;
    if keep == KeepOwner::Another || owners.is_empty() {
        return Ok(!owners.is_empty());
    }
    let added_by_msp = msp_memberships::table
        .filter(msp_memberships::membership_uuid.eq_any(owners.iter().map(ToString::to_string)))
        .count()
        .get_result::<i64>(conn)?;
    Ok(usize::try_from(added_by_msp).is_ok_and(|n| n < owners.len()))
}

/// Whether a membership, as it's stored or read, is a confirmed owner's place.
fn confirmed_owner(status: i32, atype: i32) -> bool {
    status == MembershipStatus::Confirmed as i32 && atype == MembershipType::Owner as i32
}

/// A membership's save's answer, for the saves that write it elsewhere (a
/// family's count, keykeeper_family_people).
pub(super) fn answer_saved<T>(written: QueryResult<T>, failed: &str) -> ApiResult<T> {
    answer(written, MEMBERSHIP_CHANGED, failed)
}

// ---------------------------------------------------------------------------
// Memberships.

/// What decides a member's access, as their membership's request read it:
/// its status, type, and access to all items (or only some shared folders),
/// its custom role, and whether it's revoked until its person accepts their
/// role. A save compares it, under the row's lock, with what's stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberRead {
    status: i32,
    atype: i32,
    access_all: bool,
    role: Option<String>,
    held: bool,
}

impl MemberRead {
    /// Of a membership as its request read it, before it changes the copy.
    /// Its custom role and hold are read now.
    pub async fn of(member: &Membership, conn: &DbConn) -> ApiResult<Self> {
        let id = member.uuid.clone();
        let (role, held) =
            conn.run(move |conn| Self::role_and_hold(&id, conn)).await.map_res("Error reading a membership")?;
        Ok(Self {
            status: member.status,
            atype: member.atype,
            access_all: member.access_all,
            role,
            held,
        })
    }

    fn role_and_hold(id: &MembershipId, conn: &mut DbConnInner) -> QueryResult<(Option<String>, bool)> {
        let role = membership_permissions::table
            .filter(membership_permissions::membership_uuid.eq(id))
            .select(membership_permissions::permissions)
            .first::<String>(conn)
            .optional()?;
        let held = revoked_until_accepted::table
            .filter(revoked_until_accepted::membership_uuid.eq(id))
            .count()
            .get_result::<i64>(conn)?
            > 0;
        Ok((role, held))
    }

    /// As it's stored now, with the membership's row locked (`FOR UPDATE` on
    /// PostgreSQL), or None when it's gone.
    fn stored(id: &MembershipId, conn: &mut DbConnInner) -> QueryResult<Option<Self>> {
        let row = lock_row!(
            conn,
            users_organizations,
            users_organizations::uuid,
            id,
            (users_organizations::status, users_organizations::atype, users_organizations::access_all),
            (i32, i32, bool)
        )?;
        let Some((status, atype, access_all)) = row else {
            return Ok(None);
        };
        let (role, held) = Self::role_and_hold(id, conn)?;
        Ok(Some(Self {
            status,
            atype,
            access_all,
            role,
            held,
        }))
    }
}

/// A column of a membership that a save changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemberColumn {
    /// Who invited them.
    InvitedBy,
    /// Access to all items, or only to some shared folders.
    AllItems,
    /// The organization's key, encrypted to them.
    OrgKey,
    Status,
    Type,
    /// Their user key for account recovery: written only from their own
    /// session (a save with `SignedIn`).
    RecoveryKey,
    /// The directory's ID for them.
    ExternalId,
}

/// A membership save locks its person after any affected requests. It takes
/// `FOR KEY SHARE`, the lock its rows' foreign keys take anyway, before the
/// membership's row, as every transaction that locks an account takes it
/// first. On SQLite the transaction holds the write lock already.
pub(super) fn lock_person(user: &UserId, conn: &mut DbConnInner) -> QueryResult<()> {
    match conn {
        #[cfg(postgresql)]
        DbConnInner::Postgresql(pg) => crate::db::schema::users::table
            .filter(crate::db::schema::users::uuid.eq(user))
            .select(crate::db::schema::users::uuid)
            .for_key_share()
            .first::<UserId>(pg)
            .optional()
            .map(drop),
        #[cfg(sqlite)]
        DbConnInner::Sqlite(_) => {
            let _ = user;
            Ok(())
        }
    }
}

/// What a removal records for the organization, in its transaction
/// (keykeeper_offboarding).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RemovalRecord {
    /// It removed them (for one of its MSP's people, with that MSP),
    /// replacing an earlier record, as `RemovedMember::record` does.
    Removed(Option<MspId>),
    /// They were taken out with its MSP, unless it has a record of them
    /// already, as `RemovedMember::record_with_msp` does.
    WithMsp(MspId),
}

/// A removal's locks after open requests and before the membership row: the
/// member's account, `FOR KEY SHARE`, as a save of the membership takes it,
/// and then the organization's row, `FOR KEY SHARE`, the lock its record's
/// foreign key takes anyway. Taken before the membership, so nothing that
/// holds the organization for update (a move to another MSP, a record of
/// someone taken out with one, an event destination) waits for a removal
/// that holds the membership. On SQLite the transaction holds the write
/// lock already.
///
/// A change that ends an owner's place and keeps one (`owner_change`) holds
/// the organization's row `FOR NO KEY UPDATE` instead, at the same point:
/// that conflicts with itself, so two such changes in one organization go one
/// at a time and the second counts the owners the first left, and not with
/// `FOR KEY SHARE`, so other removals and saves don't wait for them.
fn lock_for_removal(
    user: &UserId,
    org: &OrganizationId,
    owner_change: bool,
    conn: &mut DbConnInner,
) -> QueryResult<()> {
    lock_person(user, conn)?;
    lock_organization(org, owner_change, conn)
}

/// The organization's row on PostgreSQL, after the people's: `FOR NO KEY
/// UPDATE` for an owner's change that keeps one, `FOR KEY SHARE` otherwise
/// (`lock_for_removal`). On SQLite the transaction holds the write lock
/// already.
fn lock_organization(org: &OrganizationId, owner_change: bool, conn: &mut DbConnInner) -> QueryResult<()> {
    match conn {
        #[cfg(postgresql)]
        DbConnInner::Postgresql(pg) => {
            let row = crate::db::schema::organizations::table
                .filter(crate::db::schema::organizations::uuid.eq(org))
                .select(crate::db::schema::organizations::uuid);
            if owner_change {
                row.for_no_key_update().first::<OrganizationId>(pg).optional().map(drop)
            } else {
                row.for_key_share().first::<OrganizationId>(pg).optional().map(drop)
            }
        }
        #[cfg(sqlite)]
        DbConnInner::Sqlite(_) => {
            let _ = (org, owner_change);
            Ok(())
        }
    }
}

impl Membership {
    /// Writes `columns` from this copy, inside a transaction the caller holds,
    /// if what decides the member's access is still `read` under the row's
    /// lock. Otherwise nothing is written (`Changed`). The recovery key only
    /// with `signed_in`, the member's own session.
    pub(super) fn write_from(
        &self,
        read: &MemberRead,
        columns: &[MemberColumn],
        signed_in: bool,
        conn: &mut DbConnInner,
    ) -> QueryResult<()> {
        if MemberRead::stored(&self.uuid, conn)?.as_ref() != Some(read) {
            return Err(changed());
        }
        // One statement for each column, from the copy; the others are left
        // as they're stored.
        let row = || users_organizations::table.filter(users_organizations::uuid.eq(&self.uuid));
        for column in columns {
            match column {
                MemberColumn::InvitedBy => diesel::update(row())
                    .set(users_organizations::invited_by_email.eq(&self.invited_by_email))
                    .execute(conn)?,
                MemberColumn::AllItems => {
                    diesel::update(row()).set(users_organizations::access_all.eq(self.access_all)).execute(conn)?
                }
                MemberColumn::OrgKey => {
                    diesel::update(row()).set(users_organizations::akey.eq(&self.akey)).execute(conn)?
                }
                MemberColumn::Status => {
                    diesel::update(row()).set(users_organizations::status.eq(self.status)).execute(conn)?
                }
                MemberColumn::Type => {
                    diesel::update(row()).set(users_organizations::atype.eq(self.atype)).execute(conn)?
                }
                MemberColumn::RecoveryKey if signed_in => diesel::update(row())
                    .set(users_organizations::reset_password_key.eq(&self.reset_password_key))
                    .execute(conn)?,
                // Never without the member's session: the stored one stays.
                MemberColumn::RecoveryKey => 0,
                MemberColumn::ExternalId => {
                    diesel::update(row()).set(users_organizations::external_id.eq(&self.external_id)).execute(conn)?
                }
            };
        }
        Ok(())
    }

    /// Saves `columns` of a membership its request read as `read`, if what
    /// decides the member's access is still that, compared under the row's
    /// lock. Otherwise nothing is saved, and the answer asks to reload and try
    /// again: a removed membership never comes back.
    pub async fn save_from(&self, read: &MemberRead, columns: &[MemberColumn], conn: &DbConn) -> EmptyResult {
        self.save_from_with(read, columns, None, conn, |_| Ok(())).await
    }

    /// `save_from`, with `also` written in the same transaction after it
    /// (the end of a hold, an edit's shared folders and groups), and from the
    /// member's own session when `signed_in` is given, which then comes first
    /// (`check_signed_in`) and lets it write their recovery key. The member's
    /// revision date moves once it's saved, as upstream's save moved it.
    pub async fn save_from_with(
        &self,
        read: &MemberRead,
        columns: &[MemberColumn],
        signed_in: Option<&SignedIn>,
        conn: &DbConn,
        also: impl FnOnce(&mut DbConnInner) -> QueryResult<()> + Send,
    ) -> EmptyResult {
        // Nothing is kept, so nothing is refused for it.
        self.save_keeping(read, columns, signed_in, None, conn, also).await.map(drop)
    }

    /// `save_from_with`, for a change that may end the member's place as a
    /// confirmed owner (a revoke, another role): the organization must still
    /// have the owner `keep` names once it's saved, counted in the same
    /// transaction, which holds the organization's row as every such change
    /// holds it (`lock_for_removal`). Otherwise nothing is saved, and the
    /// answer is `NoOwnerLeft`.
    pub async fn save_from_with_keeping(
        &self,
        read: &MemberRead,
        columns: &[MemberColumn],
        keep: KeepOwner,
        conn: &DbConn,
        also: impl FnOnce(&mut DbConnInner) -> QueryResult<()> + Send,
    ) -> ApiResult<Result<(), NoOwnerLeft>> {
        self.save_keeping(read, columns, None, Some(keep), conn, also).await
    }

    async fn save_keeping(
        &self,
        read: &MemberRead,
        columns: &[MemberColumn],
        signed_in: Option<&SignedIn>,
        keep: Option<KeepOwner>,
        conn: &DbConn,
        also: impl FnOnce(&mut DbConnInner) -> QueryResult<()> + Send,
    ) -> ApiResult<Result<(), NoOwnerLeft>> {
        let member = self;
        let member_ending = columns.contains(&MemberColumn::Status)
            && read.status == MembershipStatus::Confirmed as i32
            && member.status != MembershipStatus::Confirmed as i32;
        let owner_ending = columns.contains(&MemberColumn::Type)
            && read.atype == MembershipType::Owner as i32
            && member.atype != MembershipType::Owner as i32;
        // A confirmed owner's place ends (`read` is what's stored, or nothing
        // is saved), in an organization that keeps one.
        let keeping = keep.filter(|_| confirmed_owner(read.status, read.atype) && (member_ending || owner_ending));
        let written = conn
            .run(move |conn| {
                let people = (member_ending || owner_ending)
                    .then(|| Affected::Membership(&member.org_uuid, &member.user_uuid).before(conn))
                    .transpose()?;
                write_locked(
                    conn,
                    |conn| {
                        if let Some(people) = people {
                            member.lock_family_change(signed_in, &people, keeping.is_some(), conn)
                        } else if let Some(session) = signed_in {
                            super::check_signed_in(session, conn)
                        } else {
                            lock_person(&member.user_uuid, conn)
                        }
                    },
                    |conn| {
                        member.write_from(read, columns, signed_in.is_some(), conn)?;
                        also(conn)?;
                        if let Some(keep) = keeping
                            && !keeps_owner(&member.org_uuid, keep, conn)?
                        {
                            return Err(no_owner_left());
                        }
                        if member_ending {
                            super::keykeeper_recovery_helpers::end_family_membership_in(
                                &member.org_uuid,
                                &member.user_uuid,
                                conn,
                            )
                        } else if owner_ending {
                            super::keykeeper_recovery_helpers::end_family_owner_in(
                                &member.org_uuid,
                                &member.user_uuid,
                                conn,
                            )
                        } else {
                            Ok(super::keykeeper_recovery_helpers::Removed::default())
                        }
                    },
                )
            })
            .await;
        let Ok(ended) = answer_keeping(written, "Error saving a membership")? else {
            return Ok(Err(NoOwnerLeft));
        };
        if member_ending {
            crate::api::core::keykeeper_recovery_helpers::notify_family_membership_ended(
                &self.user_uuid,
                &self.org_uuid,
                &ended,
                conn,
            )
            .await;
        } else if !ended.is_empty() {
            crate::api::core::keykeeper_recovery_helpers::notify_family_owner_ended(
                &self.user_uuid,
                &self.org_uuid,
                &ended,
                conn,
            )
            .await;
        }
        // A save that wrote none of the membership's columns (a revoke of
        // someone already revoked, which only ends their hold) moves nothing,
        // as before.
        if columns.is_empty() {
            return Ok(Ok(()));
        }
        self.after_saved(conn).await.map(Ok)
    }

    /// What upstream's `save` does besides the row, once it's saved: the
    /// member's revision date, and a revoked member's own passwords' numbers
    /// once no organization sees them (keykeeper_member_health).
    pub(super) async fn after_saved(&self, conn: &DbConn) -> EmptyResult {
        User::update_uuid_revision(&self.user_uuid, conn).await;
        if self.status <= MembershipStatus::Revoked as i32 {
            MemberHealth::forget_unless_seen(&self.user_uuid, conn).await?;
        }
        Ok(())
    }

    /// The member's own enrollment in account recovery, from their session:
    /// their recovery key, nothing else from the copy, saved only if the
    /// session hasn't ended since it signed in and the membership is still
    /// there. It gives nobody access, so nothing else is compared.
    pub async fn save_signed_in(&self, signed_in: &SignedIn, conn: &DbConn) -> EmptyResult {
        let member = self;
        let written = conn
            .run(move |conn| {
                write_locked(
                    conn,
                    |conn| super::check_signed_in(signed_in, conn),
                    |conn| {
                        let id = lock_row!(
                            conn,
                            users_organizations,
                            users_organizations::uuid,
                            &member.uuid,
                            users_organizations::uuid,
                            MembershipId
                        )?;
                        if id.is_none() {
                            return Err(changed());
                        }
                        diesel::update(users_organizations::table.filter(users_organizations::uuid.eq(&member.uuid)))
                            .set(users_organizations::reset_password_key.eq(&member.reset_password_key))
                            .execute(conn)
                            .map(drop)
                    },
                )
            })
            .await;
        answer(written, MEMBERSHIP_CHANGED, "Error adding user to organization")?;
        User::update_uuid_revision(&self.user_uuid, conn).await;
        Ok(())
    }

    /// A membership the server made and hasn't saved (a join with the install
    /// command of someone nobody invited), added whole, from the member's
    /// session when it holds their recovery key, as upstream's save added it.
    /// One already there is never replaced.
    pub async fn add_signed_in(&self, signed_in: Option<&SignedIn>, conn: &DbConn) -> EmptyResult {
        let member = self;
        let written = conn
            .run(move |conn| {
                write_locked(
                    conn,
                    |conn| match signed_in {
                        Some(signed_in) => super::check_signed_in(signed_in, conn),
                        None => lock_person(&member.user_uuid, conn),
                    },
                    |conn| {
                        let id = lock_row!(
                            conn,
                            users_organizations,
                            users_organizations::uuid,
                            &member.uuid,
                            users_organizations::uuid,
                            MembershipId
                        )?;
                        if id.is_some() {
                            return Err(changed());
                        }
                        diesel::insert_into(users_organizations::table).values(member).execute(conn).map(drop)
                    },
                )
            })
            .await;
        answer(written, MEMBERSHIP_CHANGED, "Error adding user to organization")?;
        self.after_saved(conn).await
    }

    /// A new membership the server made for one of an MSP's people, added
    /// whole as upstream's save adds it, without moving their revision date:
    /// the caller moves it once its transaction is saved. Inside a move to
    /// another MSP, writing the account's row could wait for something the
    /// person's own request holds while it waits for the move.
    pub async fn add_for_msp(&self, conn: &DbConn) -> EmptyResult {
        self.save_keeping_recovery_key(conn).await
    }

    fn lock_family_change(
        &self,
        signed_in: Option<&SignedIn>,
        people: &[UserId],
        owner_change: bool,
        conn: &mut DbConnInner,
    ) -> QueryResult<()> {
        let affected = Affected::Membership(&self.org_uuid, &self.user_uuid);
        super::keykeeper_recovery_helpers::lock_requests(people, conn)?;
        if let Some(session) = signed_in {
            super::check_signed_in(session, conn)?;
        }
        lock_for_removal(&self.user_uuid, &self.org_uuid, owner_change, conn)?;
        if !affected.covered(people, conn)? {
            return Err(changed());
        }
        Ok(())
    }

    /// Removes the member from the organization in one transaction: their
    /// grants to its shared folders (with our grids), their groups, their
    /// link to its single sign-on, the membership with what goes with it,
    /// and `record`, the organization's record of the removal. Nothing is
    /// written if any of it fails, and none of it if the membership is gone
    /// by the time its row is locked: the answer says whether it was
    /// removed. It writes no account's row: the member's revision date moves
    /// once it's saved (`after_removed`). Inside a transaction the caller
    /// holds (a move to another MSP), it's a savepoint in it.
    pub async fn remove(&self, record: Option<RemovalRecord>, conn: &DbConn) -> ApiResult<bool> {
        // Nothing is kept, so nothing is refused for it.
        Ok(self.remove_keeping(record, None, conn).await?.unwrap_or(false))
    }

    /// `remove`, keeping the owner `keep` names, when it's given and the
    /// member is one of the organization's confirmed owners: the owners left
    /// are counted in the same transaction, which holds the organization's
    /// row `FOR NO KEY UPDATE` as every such change holds it
    /// (`lock_for_removal`), and with none left nothing is removed and the
    /// answer is `NoOwnerLeft`. A copy that isn't a confirmed owner's place
    /// while the stored row is (made one meanwhile) removes nothing, and the
    /// answer asks to reload and try again.
    pub async fn remove_keeping(
        &self,
        record: Option<RemovalRecord>,
        keep: Option<KeepOwner>,
        conn: &DbConn,
    ) -> ApiResult<Result<bool, NoOwnerLeft>> {
        let member = self;
        let owner_change = keep.is_some() && confirmed_owner(member.status, member.atype);
        let result = conn
            .run(move |conn| {
                let people = Affected::Membership(&member.org_uuid, &member.user_uuid).before(conn)?;
                write_locked(
                    conn,
                    |conn| member.lock_family_change(None, &people, owner_change, conn),
                    |conn| member.delete_whole(record.as_ref(), keep.map(|keep| (keep, owner_change)), conn),
                )
            })
            .await;
        let Ok((removed, ended)) = answer_keeping(result, "Error removing user from organization")? else {
            return Ok(Err(NoOwnerLeft));
        };
        if !ended.is_empty() {
            crate::api::core::keykeeper_recovery_helpers::notify_family_membership_ended(
                &self.user_uuid,
                &self.org_uuid,
                &ended,
                conn,
            )
            .await;
        }
        Ok(Ok(removed))
    }

    /// Removes every place of the person's as a confirmed owner, in one
    /// transaction, before their account is deleted (`User::delete`): it
    /// holds each of those organizations' rows `FOR NO KEY UPDATE`, in the
    /// order of their ids, as every change that ends an owner's place and
    /// keeps one holds it, and counts the owners each has left. If any would
    /// have none, nothing is removed and the answer is `NoOwnerLeft`. Read
    /// errors are errors, never "no places". Their other memberships go with
    /// the rest of the account.
    pub async fn remove_owner_places(user: &UserId, conn: &DbConn) -> ApiResult<Result<(), NoOwnerLeft>> {
        let id = user.clone();
        let result = conn
            .run(move |conn| {
                let mut places: Vec<Membership> = users_organizations::table
                    .filter(users_organizations::user_uuid.eq(&id))
                    .filter(users_organizations::atype.eq(MembershipType::Owner as i32))
                    .filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
                    .load(conn)?;
                // Their organizations are locked in the order of their ids.
                places.sort_by_key(|place| place.org_uuid.to_string());
                if places.is_empty() {
                    return Ok((places, Vec::new()));
                }
                let mut people = Vec::new();
                for place in &places {
                    people.extend(Affected::Membership(&place.org_uuid, &id).before(conn)?);
                }
                people.sort_by_key(ToString::to_string);
                people.dedup();
                let removed = write_locked(
                    conn,
                    |conn| {
                        super::keykeeper_recovery_helpers::lock_requests(&people, conn)?;
                        lock_person(&id, conn)?;
                        for place in &places {
                            lock_organization(&place.org_uuid, true, conn)?;
                        }
                        for place in &places {
                            if !Affected::Membership(&place.org_uuid, &id).covered(&people, conn)? {
                                return Err(changed());
                            }
                        }
                        Ok(())
                    },
                    |conn| {
                        let mut removed = Vec::new();
                        for (n, place) in places.iter().enumerate() {
                            let (gone, ended) = place.delete_whole(None, Some((KeepOwner::Another, true)), conn)?;
                            if gone {
                                removed.push((n, ended));
                            }
                        }
                        Ok(removed)
                    },
                )?;
                Ok((places, removed))
            })
            .await;
        let Ok((places, removed)) = answer_keeping(result, "Error removing user from organization")? else {
            return Ok(Err(NoOwnerLeft));
        };
        for (n, ended) in removed {
            let place = &places[n];
            if !ended.is_empty() {
                crate::api::core::keykeeper_recovery_helpers::notify_family_membership_ended(
                    &place.user_uuid,
                    &place.org_uuid,
                    &ended,
                    conn,
                )
                .await;
            }
            place.after_removed(conn).await?;
        }
        Ok(Ok(()))
    }

    /// `remove` inside a transaction that already holds the organization's
    /// row (a move to another MSP, for someone a staff change added back
    /// meanwhile). An MSP client has no family helper entries, so nothing
    /// needs the member's open requests, which would be locked after the
    /// organization, against the order everything else keeps; if it had
    /// any, this refuses instead.
    pub async fn remove_in_held_org(&self, conn: &DbConn) -> ApiResult<bool> {
        let member = self;
        let result = conn
            .run(move |conn| {
                write_locked(
                    conn,
                    |conn| lock_for_removal(&member.user_uuid, &member.org_uuid, false, conn),
                    |conn| {
                        if super::keykeeper_recovery_helpers::has_family_entries(&member.org_uuid, conn)? {
                            return Err(changed());
                        }
                        member.delete_whole(None, None, conn)
                    },
                )
            })
            .await;
        let (removed, _) = answer_saved(result, "Error removing user from organization")?;
        Ok(removed)
    }

    /// `remove`'s writes, past its first locks: the membership's row
    /// (`FOR UPDATE` on PostgreSQL, as a save takes it), and then everything
    /// that goes with it. With `keeping`, the owner to keep and whether the
    /// organization's row is held for an owner's change (`lock_for_removal`):
    /// a stored confirmed owner's place goes only with that hold, and only if
    /// the owner is still there after it.
    fn delete_whole(
        &self,
        record: Option<&RemovalRecord>,
        keeping: Option<(KeepOwner, bool)>,
        conn: &mut DbConnInner,
    ) -> QueryResult<(bool, super::keykeeper_recovery_helpers::Removed)> {
        let row = lock_row!(
            conn,
            users_organizations,
            users_organizations::uuid,
            &self.uuid,
            (users_organizations::status, users_organizations::atype),
            (i32, i32)
        )?;
        let Some((status, atype)) = row else {
            return Ok((false, super::keykeeper_recovery_helpers::Removed::default()));
        };
        let keep = match keeping {
            Some((keep, true)) if confirmed_owner(status, atype) => Some(keep),
            // An owner's place now, which this didn't hold the organization for.
            Some((_, false)) if confirmed_owner(status, atype) => return Err(changed()),
            _ => None,
        };
        // Their grants to the organization's shared folders, as they are now
        // (`CollectionUser::delete_all_by_user_and_org`). Our grid's row goes
        // with each (ON DELETE CASCADE).
        let theirs: Vec<CollectionId> = users_collections::table
            .filter(users_collections::user_uuid.eq(&self.user_uuid))
            .inner_join(collections::table.on(collections::uuid.eq(users_collections::collection_uuid)))
            .filter(collections::org_uuid.eq(&self.org_uuid))
            .select(users_collections::collection_uuid)
            .order(users_collections::collection_uuid)
            .load(conn)?;
        for collection in theirs {
            diesel::delete(
                users_collections::table
                    .filter(users_collections::user_uuid.eq(&self.user_uuid))
                    .filter(users_collections::collection_uuid.eq(&collection)),
            )
            .execute(conn)?;
        }
        diesel::delete(groups_users::table.filter(groups_users::users_organizations_uuid.eq(&self.uuid)))
            .execute(conn)?;
        // Their link to the organization's single sign-on, so sessions it
        // started stop refreshing (keykeeper_sso::sso_session_live) and someone
        // who comes back links again.
        diesel::delete(
            keykeeper_sso_links::table
                .filter(keykeeper_sso_links::org_uuid.eq(&self.org_uuid))
                .filter(keykeeper_sso_links::user_uuid.eq(&self.user_uuid)),
        )
        .execute(conn)?;
        let ended = super::keykeeper_recovery_helpers::end_family_membership_in(&self.org_uuid, &self.user_uuid, conn)?;
        // Its custom role, hold, and the MSP's mark go with it (ON DELETE
        // CASCADE).
        diesel::delete(users_organizations::table.filter(users_organizations::uuid.eq(&self.uuid))).execute(conn)?;
        match record {
            Some(RemovalRecord::Removed(msp)) => {
                RemovedMember::removed(&self.org_uuid, &self.user_uuid, msp.as_ref(), false).write(conn)?;
            }
            Some(RemovalRecord::WithMsp(msp)) => {
                RemovedMember::with_msp(&self.org_uuid, &self.user_uuid, msp).write_unless_known(conn)?;
            }
            None => {}
        }
        // Keykeeper: a family's invite link stops letting anyone in on its
        // own once someone is removed or leaves (keykeeper_family_link).
        if record.is_some() {
            super::FamilyLink::one_tap_in(&self.org_uuid, conn)?;
        }
        if let Some(keep) = keep
            && !keeps_owner(&self.org_uuid, keep, conn)?
        {
            return Err(no_owner_left());
        }
        Ok((true, ended))
    }

    /// What upstream's delete did besides the rows, once a removal is
    /// saved: the member's revision date, and their own passwords' numbers
    /// once no organization sees them (keykeeper_member_health).
    pub async fn after_removed(&self, conn: &DbConn) -> EmptyResult {
        User::update_uuid_revision(&self.user_uuid, conn).await;
        MemberHealth::forget_unless_seen(&self.user_uuid, conn).await.map(drop)
    }

    /// An edit of the member: `columns` (their type, and access to all
    /// items) and what `edit` changes besides, in one transaction, compared as
    /// `save_from` compares.
    pub async fn save_edit(
        &self,
        read: &MemberRead,
        columns: &[MemberColumn],
        edit: &MemberEdit,
        conn: &DbConn,
    ) -> EmptyResult {
        let member = self;
        self.save_from_with(read, columns, None, conn, move |conn| edit.write(member, conn)).await
    }

    /// `save_edit`, keeping an owner as `save_from_with_keeping` does, for an
    /// edit that may take away a confirmed owner's role.
    pub async fn save_edit_keeping(
        &self,
        read: &MemberRead,
        columns: &[MemberColumn],
        edit: &MemberEdit,
        keep: KeepOwner,
        conn: &DbConn,
    ) -> ApiResult<Result<(), NoOwnerLeft>> {
        let member = self;
        self.save_from_with_keeping(read, columns, keep, conn, move |conn| edit.write(member, conn)).await
    }
}

/// Which of the member's shared folders an edit takes them out of before it
/// writes the ones it gives: all of the organization's, or, for a custom
/// role, only those it reaches.
pub enum GrantsRemoved {
    All,
    Within(HashSet<CollectionId>),
}

/// What an edit of a member changes besides their membership's row, each
/// part only when it's given: their shared folders (`grants`, each with its
/// grid, checked before), their groups (each the organization's, checked
/// before), and their custom role.
#[derive(Default)]
pub struct MemberEdit {
    pub grants: Option<(GrantsRemoved, Vec<(CollectionId, Grid)>)>,
    pub groups: Option<Vec<GroupId>>,
    pub role: RoleChange,
}

/// Whether an edit changes the member's custom role.
#[derive(Default)]
pub enum RoleChange {
    /// Left as it is.
    #[default]
    Keep,
    /// This one, or none.
    Set(Option<CustomPermissions>),
}

impl MemberEdit {
    /// Inside the membership's save, holding its row.
    fn write(&self, member: &Membership, conn: &mut DbConnInner) -> QueryResult<()> {
        if let Some((removed, grants)) = &self.grants {
            // Their grants to the organization's shared folders, as they are
            // now (`CollectionUser::find_by_organization_and_user_uuid`).
            let theirs: Vec<CollectionId> = users_collections::table
                .filter(users_collections::user_uuid.eq(&member.user_uuid))
                .inner_join(collections::table.on(collections::uuid.eq(users_collections::collection_uuid)))
                .filter(collections::org_uuid.eq(&member.org_uuid))
                .select(users_collections::collection_uuid)
                .order(users_collections::collection_uuid)
                .load(conn)?;
            for collection in theirs {
                if let GrantsRemoved::Within(reach) = removed
                    && !reach.contains(&collection)
                {
                    continue;
                }
                // Our grid's row goes with it (ON DELETE CASCADE).
                diesel::delete(
                    users_collections::table
                        .filter(users_collections::user_uuid.eq(&member.user_uuid))
                        .filter(users_collections::collection_uuid.eq(&collection)),
                )
                .execute(conn)?;
            }
            for (collection, grid) in grants {
                super::keykeeper_folder_permissions::write_user_grant(conn, &member.user_uuid, collection, grid)?;
            }
        }
        if let Some(groups) = &self.groups {
            diesel::delete(groups_users::table.filter(groups_users::users_organizations_uuid.eq(&member.uuid)))
                .execute(conn)?;
            for group in groups {
                // As upstream's GroupUser::save: one already there stays.
                let values =
                    (groups_users::users_organizations_uuid.eq(&member.uuid), groups_users::groups_uuid.eq(group));
                crate::on_its_database!(
                    conn,
                    diesel::insert_into(groups_users::table)
                        .values(values)
                        .on_conflict((groups_users::users_organizations_uuid, groups_users::groups_uuid))
                        .do_nothing()
                        .execute(conn)
                )?;
            }
        }
        if let RoleChange::Set(role) = &self.role {
            super::keykeeper_roles::write(&member.uuid, role.as_ref(), conn)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Legacy contacts.

impl EmergencyAccess {
    /// Writes `columns` from this copy, and when it was saved, holding the
    /// row's lock: one statement for each, the others left as they're stored.
    /// The key only with `signed_in`, the grantor's own session.
    fn write(&self, columns: &[ContactColumn], signed_in: bool, conn: &mut DbConnInner) -> QueryResult<()> {
        let row = || emergency_access::table.filter(emergency_access::uuid.eq(&self.uuid));
        for column in columns {
            match column {
                ContactColumn::Grantee => {
                    diesel::update(row()).set(emergency_access::grantee_uuid.eq(&self.grantee_uuid)).execute(conn)?
                }
                ContactColumn::Email => {
                    diesel::update(row()).set(emergency_access::email.eq(&self.email)).execute(conn)?
                }
                ContactColumn::Key if signed_in => {
                    diesel::update(row()).set(emergency_access::key_encrypted.eq(&self.key_encrypted)).execute(conn)?
                }
                // Never without the grantor's session: the stored one stays.
                ContactColumn::Key => 0,
                ContactColumn::Type => {
                    diesel::update(row()).set(emergency_access::atype.eq(self.atype)).execute(conn)?
                }
                ContactColumn::Status => {
                    diesel::update(row()).set(emergency_access::status.eq(self.status)).execute(conn)?
                }
                ContactColumn::WaitTime => {
                    diesel::update(row()).set(emergency_access::wait_time_days.eq(self.wait_time_days)).execute(conn)?
                }
                ContactColumn::AskedAt => diesel::update(row())
                    .set(emergency_access::recovery_initiated_at.eq(self.recovery_initiated_at))
                    .execute(conn)?,
                ContactColumn::RemindedAt => diesel::update(row())
                    .set(emergency_access::last_notification_at.eq(self.last_notification_at))
                    .execute(conn)?,
            };
        }
        diesel::update(row()).set(emergency_access::updated_at.eq(self.updated_at)).execute(conn).map(drop)
    }
}

/// What decides a legacy contact's access, as its request read it: its
/// status and type (view or takeover).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactRead {
    status: i32,
    atype: i32,
}

impl ContactRead {
    /// Of a legacy contact as its request read it, before it changes the copy.
    pub fn of(contact: &EmergencyAccess) -> Self {
        Self {
            status: contact.status,
            atype: contact.atype,
        }
    }
}

/// A column of a legacy contact that a save changes. When it was last saved
/// is always written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContactColumn {
    /// The contact's account.
    Grantee,
    /// The address an invitation went to.
    Email,
    /// The grantor's user key, encrypted to the contact: written only from
    /// the grantor's session (a save with `SignedIn`).
    Key,
    Type,
    Status,
    WaitTime,
    /// When the contact asked for access.
    AskedAt,
    /// When the grantor was last reminded.
    RemindedAt,
}

impl EmergencyAccess {
    /// Saves `columns` of a legacy contact its request read as `read`, if its
    /// status and type are still that, compared under the row's lock.
    /// Otherwise nothing is saved, and the answer asks to reload and try
    /// again: a removed contact never comes back. From the grantor's session
    /// when `signed_in` is given, which then comes first (`check_signed_in`)
    /// and lets it write the key. The grantor's revision date moves once it's
    /// saved, as upstream's save moves it.
    pub async fn save_from(
        &mut self,
        read: &ContactRead,
        columns: &[ContactColumn],
        signed_in: Option<&SignedIn>,
        conn: &DbConn,
    ) -> EmptyResult {
        self.updated_at = Utc::now().naive_utc();
        let contact = &*self;
        let written = conn
            .run(move |conn| {
                write_locked(
                    conn,
                    |conn| signed_in.map_or(Ok(()), |signed_in| super::check_signed_in(signed_in, conn)),
                    |conn| {
                        let stored = lock_row!(
                            conn,
                            emergency_access,
                            emergency_access::uuid,
                            &contact.uuid,
                            (emergency_access::status, emergency_access::atype),
                            (i32, i32)
                        )?;
                        if stored != Some((read.status, read.atype)) {
                            return Err(changed());
                        }
                        contact.write(columns, signed_in.is_some(), conn)
                    },
                )
            })
            .await;
        answer(written, CONTACT_CHANGED, "Error saving emergency access")?;
        User::update_uuid_revision(&self.grantor_uuid, conn).await;
        Ok(())
    }
}
