// Keykeeper: an item's files are never lost or left half made. A file's row
// is saved with its file: a v2 file's row with a note that its upload hasn't
// finished (`attachment_uploads`), which one upload takes to write the file,
// its row counting the file's size before any of it is written, and a
// refused upload turns into a cancellation; the old way to move a file into
// an organization replaces its row in one transaction, once the new file is
// written; and the daily job's reads and deletes. Storage itself is the
// caller's (`storage` in src/api/core/keykeeper_attachment_uploads.rs). See
// DESIGN.md, "An item's files: never lost or left half made", in the meta
// repo.

use chrono::{NaiveDateTime, TimeDelta, Utc};
use diesel::prelude::*;

use crate::{
    api::{ApiResult, EmptyResult},
    db::{
        DbConn, DbConnInner,
        keykeeper_schema::attachment_uploads,
        schema::{attachments, ciphers},
        write_locked,
    },
    error::MapResult,
};

use super::{Attachment, AttachmentId, CipherId, OrganizationId, SignedIn, UserId, write_signed_in};

/// Keykeeper: whose storage a file counts toward: a personal item's owner, or
/// the organization that owns a shared item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StorageOwner {
    User(UserId),
    Organization(OrganizationId),
}

/// The room an owner's plan gives for files, where plans are enforced
/// (keykeeper_plan_limits, `attachment_room`), checked by each write that
/// adds to what the owner keeps (a file's new row, a v2 file bigger than its
/// row was asked for, before it's written, a file in place of a smaller
/// one), in its transaction,
/// under the owner's lock, with what the owner keeps then and the plan as it
/// is then (`fits_in`): two uploads that each fit alone can't both take the
/// last of it, and a plan that gives less since the request looked is the
/// one the write is held to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageRoom {
    pub owner: StorageOwner,
    /// The operator's cap on what the owner keeps, in KB
    /// (USER_ATTACHMENT_LIMIT or ORG_ATTACHMENT_LIMIT): None for none.
    pub cap_kb: Option<i64>,
    /// The organization's name, for its sentences: None for a person's own
    /// item.
    pub name: Option<String>,
}

impl StorageRoom {
    /// Takes the owner's storage lock (`lock_owner`), and answers whether
    /// `size` bytes fit with what the owner keeps now, `credit` of which is
    /// this same file's already (the size its row has, or the file it
    /// replaces), by the plan as it is now (`attachment_fits_now` in
    /// keykeeper_plan_limits): the plan's sentence if they don't.
    fn fits_in(&self, size: i64, credit: i64, conn: &mut DbConnInner) -> QueryResult<Result<(), String>> {
        let used: Option<i64> = match &self.owner {
            StorageOwner::User(user) => {
                lock_owner(conn, Some(user), None)?;
                attachments::table
                    .inner_join(ciphers::table.on(ciphers::uuid.eq(attachments::cipher_uuid)))
                    .filter(ciphers::user_uuid.eq(user))
                    .select(attachments::file_size)
                    .load::<i64>(conn)?
                    .into_iter()
                    .try_fold(0_i64, i64::checked_add)
            }
            StorageOwner::Organization(org) => {
                lock_owner(conn, None, Some(org))?;
                attachments::table
                    .inner_join(ciphers::table.on(ciphers::uuid.eq(attachments::cipher_uuid)))
                    .filter(ciphers::organization_uuid.eq(org))
                    .select(attachments::file_size)
                    .load::<i64>(conn)?
                    .into_iter()
                    .try_fold(0_i64, i64::checked_add)
            }
        };
        // More than can be counted is more than any plan gives.
        crate::api::core::attachment_fits_now(self, used.unwrap_or(i64::MAX), credit, size, conn)
    }
}

/// A write's answer: the plan's sentence, the server's ordinary 400, when it
/// had no room.
fn with_room<T>(written: Result<T, String>) -> ApiResult<T> {
    match written {
        Ok(written) => Ok(written),
        Err(full) => err!(full),
    }
}

/// On PostgreSQL, takes a lock of the transaction's own on whose storage a
/// file counts toward (an advisory lock, keyed on the person or the
/// organization), so writes that add files for the same owner go one at a
/// time. It locks no row, so it changes no lock order ("Lock order" in
/// DESIGN.md's "An item's files"): a personal file's save has its person's
/// row `FOR SHARE` already, which two uploads at once both hold. On SQLite
/// the transaction holds the write lock already.
fn lock_owner(conn: &mut DbConnInner, user: Option<&UserId>, org: Option<&OrganizationId>) -> QueryResult<()> {
    match conn {
        #[cfg(postgresql)]
        DbConnInner::Postgresql(pg) => {
            let key = match (user, org) {
                (Some(user), _) => format!("keykeeper storage of person {user}"),
                (None, Some(org)) => format!("keykeeper storage of organization {org}"),
                (None, None) => return Ok(()),
            };
            diesel::sql_query("SELECT pg_advisory_xact_lock(hashtext($1))")
                .bind::<diesel::sql_types::Text, _>(key)
                .execute(pg)
                .map(drop)
        }
        #[cfg(sqlite)]
        DbConnInner::Sqlite(_) => {
            let _ = (user, org);
            Ok(())
        }
    }
}

/// How long an upload may take: the daily job deletes the row of a file
/// whose upload began longer ago than this (asked for, and taken to write if
/// it was) and never finished, and forgets a cancellation this old.
pub const UPLOAD_TIME: TimeDelta = TimeDelta::days(1);

/// A file whose row an app asked for and whose upload hasn't finished, or
/// whose refused upload deleted its row (`cancelled_at`).
#[derive(Queryable, Insertable, Clone, Debug, PartialEq, Eq)]
#[diesel(table_name = attachment_uploads)]
pub struct UnfinishedUpload {
    pub attachment_id: AttachmentId,
    pub cipher_uuid: CipherId,
    /// Who asked for the row: only they upload its file.
    pub user_uuid: UserId,
    pub created_at: NaiveDateTime,
    pub cancelled_at: Option<NaiveDateTime>,
    /// When an upload took the file to write (`claim_upload`), its row
    /// counting the file's size from then: no other upload writes it.
    pub claimed_at: Option<NaiveDateTime>,
}

/// What an upload found when it went to take its file to write
/// (`claim_upload`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Claim {
    /// The file is this upload's to write, and its row has the file's size.
    Taken,
    /// Another upload of the same file took it first.
    TakenAlready,
    /// Its upload finished, or was cancelled, meanwhile.
    Ended,
    /// Its row was deleted meanwhile.
    RowGone,
}

/// What the daily job did with a file whose upload stopped once some of the
/// file was in storage (`UnfinishedUpload::settle`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settled {
    /// The file is whole, the size its row counts: the row stays, and stops
    /// waiting.
    Kept,
    /// The file isn't the size its row counts, so it was left half made: its
    /// row and note are deleted, and the caller deletes the file.
    Deleted,
    /// Its upload finished, was cancelled, or was taken to write in the last
    /// day, meanwhile, or its row is gone: nothing changed.
    Untouched,
}

/// On PostgreSQL, locks a file's note for update, the first lock of every
/// transaction that takes an upload's file to write or ends an upload
/// (finished, cancelled, or settled by the daily job), so they go one at a
/// time. On SQLite the transaction holds the write lock already.
fn lock_upload(id: &AttachmentId, conn: &mut DbConnInner) -> QueryResult<()> {
    #[cfg(not(postgresql))]
    let _ = id;
    match conn {
        #[cfg(postgresql)]
        DbConnInner::Postgresql(pg) => attachment_uploads::table
            .filter(attachment_uploads::attachment_id.eq(id))
            .select(attachment_uploads::attachment_id)
            .for_update()
            .first::<AttachmentId>(pg)
            .optional()
            .map(drop),
        #[cfg(sqlite)]
        DbConnInner::Sqlite(_) => Ok(()),
    }
}

fn row_is_there(id: &AttachmentId, item: &CipherId, conn: &mut DbConnInner) -> QueryResult<bool> {
    Ok(attachments::table
        .filter(attachments::id.eq(id))
        .filter(attachments::cipher_uuid.eq(item))
        .count()
        .get_result::<i64>(conn)?
        > 0)
}

impl Attachment {
    /// A v2 file's row, with the note that its upload hasn't finished, in
    /// one transaction. From the owner's session for a personal item, saved
    /// only if it hasn't ended since it signed in, and, where plans are
    /// enforced, only if `room` has room for it when it's written: refused
    /// with the plan's sentence, with nothing written, if not.
    pub async fn save_unfinished_within(
        &self,
        by: &UserId,
        signed_in: Option<&SignedIn>,
        room: Option<&StorageRoom>,
        conn: &DbConn,
    ) -> EmptyResult {
        let upload = UnfinishedUpload {
            attachment_id: self.id.clone(),
            cipher_uuid: self.cipher_uuid.clone(),
            user_uuid: by.clone(),
            created_at: Utc::now().naive_utc(),
            cancelled_at: None,
            claimed_at: None,
        };
        with_room(
            write_signed_in(
                signed_in,
                conn,
                "Error saving attachment",
                |_| Ok(()),
                |conn| {
                    if let Some(room) = room
                        && let Err(full) = room.fits_in(self.file_size, 0, conn)?
                    {
                        return Ok(Err(full));
                    }
                    diesel::insert_into(attachments::table).values(self).execute(conn)?;
                    diesel::insert_into(attachment_uploads::table).values(&upload).execute(conn)?;
                    Ok(Ok(()))
                },
            )
            .await?,
        )
    }

    /// A new file's row, in one request (the legacy upload, whose file is
    /// written first), only if `room` (where plans are enforced) has room for
    /// it when the row is written: refused with the plan's sentence, with
    /// nothing written, if not. From the owner's session for a personal item,
    /// saved only if it hasn't ended since it signed in.
    pub async fn save_new_within(
        &self,
        signed_in: Option<&SignedIn>,
        room: Option<&StorageRoom>,
        conn: &DbConn,
    ) -> EmptyResult {
        with_room(
            write_signed_in(
                signed_in,
                conn,
                "Error saving attachment",
                |_| Ok(()),
                |conn| {
                    if let Some(room) = room
                        && let Err(full) = room.fits_in(self.file_size, 0, conn)?
                    {
                        return Ok(Err(full));
                    }
                    diesel::insert_into(attachments::table).values(self).execute(conn)?;
                    Ok(Ok(()))
                },
            )
            .await?,
        )
    }

    /// The note of a file whose upload hasn't finished, or was cancelled.
    pub async fn upload_of(id: &AttachmentId, conn: &DbConn) -> ApiResult<Option<UnfinishedUpload>> {
        let id = id.clone();
        conn.run(move |conn| {
            attachment_uploads::table
                .filter(attachment_uploads::attachment_id.eq(id))
                .first::<UnfinishedUpload>(conn)
                .optional()
        })
        .await
        .map_res("Error reading an upload")
    }

    /// A v2 file's upload takes its file to write, before any of it is
    /// written: only while its row waits, and only one upload of a file ever
    /// does (`Claim::TakenAlready` for any other), so two tries of one upload
    /// can't both write it. The row takes the file's size then (only that
    /// column, so the file's name and key stay as they're stored,
    /// keykeeper_stale_saves), so what its owner keeps counts the file before
    /// storage has any of it, and a server that stops once it's written
    /// leaves it counted as it is. Where plans are enforced, a file bigger
    /// than its row was asked for is taken only if `room` has room for what
    /// it grew by then, with the size its row has then counted already:
    /// refused with the plan's sentence, with nothing written, if not, and
    /// the caller cancels the upload.
    pub async fn claim_upload(&self, room: Option<&StorageRoom>, conn: &DbConn) -> ApiResult<Claim> {
        let (id, item, size) = (self.id.clone(), self.cipher_uuid.clone(), self.file_size);
        with_room(
            conn.run(move |conn| {
                write_locked(
                    conn,
                    |conn| lock_upload(&id, conn),
                    |conn| {
                        let waiting = attachment_uploads::table
                            .filter(attachment_uploads::attachment_id.eq(&id))
                            .filter(attachment_uploads::cancelled_at.is_null())
                            .select(attachment_uploads::claimed_at)
                            .first::<Option<NaiveDateTime>>(conn)
                            .optional()?;
                        match waiting {
                            None => return Ok(Ok(Claim::Ended)),
                            Some(Some(_)) => return Ok(Ok(Claim::TakenAlready)),
                            Some(None) => {}
                        }
                        let stored = attachments::table
                            .filter(attachments::id.eq(&id))
                            .filter(attachments::cipher_uuid.eq(&item))
                            .select(attachments::file_size)
                            .first::<i64>(conn)
                            .optional()?;
                        let Some(stored) = stored else {
                            return Ok(Ok(Claim::RowGone));
                        };
                        if size != stored {
                            if let Some(room) = room
                                && size > stored
                                && let Err(full) = room.fits_in(size, stored, conn)?
                            {
                                return Ok(Err(full));
                            }
                            diesel::update(attachments::table.filter(attachments::id.eq(&id)))
                                .set(attachments::file_size.eq(size))
                                .execute(conn)?;
                        }
                        diesel::update(attachment_uploads::table.filter(attachment_uploads::attachment_id.eq(&id)))
                            .set(attachment_uploads::claimed_at.eq(Utc::now().naive_utc()))
                            .execute(conn)?;
                        Ok(Ok(Claim::Taken))
                    },
                )
            })
            .await
            .map_res("Error saving attachment")?,
        )
    }

    /// The file the upload took (`claim_upload`) is written: its row doesn't
    /// wait for it anymore. False if the row is gone (deleted meanwhile, or
    /// by the daily job), so the caller deletes the file it wrote.
    pub async fn finish_upload(&self, conn: &DbConn) -> ApiResult<bool> {
        let (id, item) = (self.id.clone(), self.cipher_uuid.clone());
        conn.run(move |conn| {
            write_locked(
                conn,
                |conn| lock_upload(&id, conn),
                |conn| {
                    diesel::delete(
                        attachment_uploads::table
                            .filter(attachment_uploads::attachment_id.eq(&id))
                            .filter(attachment_uploads::cancelled_at.is_null()),
                    )
                    .execute(conn)?;
                    row_is_there(&id, &item, conn)
                },
            )
        })
        .await
        .map_res("Error saving attachment")
    }

    /// An upload refused or failed: deletes the file's row if its upload
    /// still hasn't finished, and notes that it was cancelled, so the app's
    /// clean-up, a delete of the row, is answered as done
    /// (`upload_cancelled`). Only by the upload that took the file to write
    /// (`claimed`), once one did: another try, refused, leaves that one's
    /// upload as it is. True if it deleted the row; the caller deletes
    /// whatever of the file was written. Only the upload of whoever asked for
    /// the row gets this far (`upload` in keykeeper_attachment_uploads.rs).
    pub async fn cancel_upload(&self, claimed: bool, conn: &DbConn) -> ApiResult<bool> {
        let id = self.id.clone();
        conn.run(move |conn| {
            write_locked(
                conn,
                |conn| lock_upload(&id, conn),
                |conn| {
                    let waiting = attachment_uploads::table
                        .filter(attachment_uploads::attachment_id.eq(&id))
                        .filter(attachment_uploads::cancelled_at.is_null())
                        .select(attachment_uploads::claimed_at)
                        .first::<Option<NaiveDateTime>>(conn)
                        .optional()?;
                    if waiting.is_none_or(|taken| taken.is_some() != claimed) {
                        return Ok(false);
                    }
                    diesel::delete(attachments::table.filter(attachments::id.eq(&id))).execute(conn)?;
                    diesel::update(attachment_uploads::table.filter(attachment_uploads::attachment_id.eq(&id)))
                        .set(attachment_uploads::cancelled_at.eq(Utc::now().naive_utc()))
                        .execute(conn)?;
                    Ok(true)
                },
            )
        })
        .await
        .map_res("Error deleting attachment")
    }

    /// Whether the item's file was one whose upload was cancelled, and its
    /// row deleted then, in the last day.
    pub async fn upload_cancelled(id: &AttachmentId, item: &CipherId, conn: &DbConn) -> bool {
        let (id, item) = (id.clone(), item.clone());
        conn.run(move |conn| {
            attachment_uploads::table
                .filter(attachment_uploads::attachment_id.eq(id))
                .filter(attachment_uploads::cipher_uuid.eq(item))
                .filter(attachment_uploads::cancelled_at.is_not_null())
                .count()
                .get_result::<i64>(conn)
                .is_ok_and(|n| n > 0)
        })
        .await
    }

    /// The old way to move a file into an organization: this new row, whose
    /// file is written already, in place of `old`'s, in one transaction, or
    /// nothing. From the owner's session for a personal item, as any new
    /// file of it. False, with nothing saved, if `old` isn't the item's
    /// anymore. Where plans are enforced, a new file bigger than the old one
    /// is saved only if `room` has room for it then, with the old one's size
    /// as it's stored then counted already: refused with the plan's
    /// sentence, with nothing saved, if not. Its locks: the session's account
    /// (`write_signed_in`), then the old file's note, if it has one, as an
    /// upload's end takes it, then the owner's storage, then the rows.
    pub async fn replace(
        &self,
        old: &AttachmentId,
        signed_in: Option<&SignedIn>,
        room: Option<&StorageRoom>,
        conn: &DbConn,
    ) -> ApiResult<bool> {
        let new = self;
        with_room(
            write_signed_in(
                signed_in,
                conn,
                "Error saving attachment",
                |conn| lock_upload(old, conn),
                |conn| {
                    let stored = attachments::table
                        .filter(attachments::id.eq(old))
                        .filter(attachments::cipher_uuid.eq(&new.cipher_uuid))
                        .select(attachments::file_size)
                        .first::<i64>(conn)
                        .optional()?;
                    if let Some(room) = room
                        && let Some(stored) = stored
                        && new.file_size > stored
                        && let Err(full) = room.fits_in(new.file_size, stored, conn)?
                    {
                        return Ok(Err(full));
                    }
                    let gone = diesel::delete(
                        attachments::table
                            .filter(attachments::id.eq(old))
                            .filter(attachments::cipher_uuid.eq(&new.cipher_uuid)),
                    )
                    .execute(conn)?;
                    if gone == 0 {
                        return Ok(Ok(false));
                    }
                    diesel::delete(attachment_uploads::table.filter(attachment_uploads::attachment_id.eq(old)))
                        .execute(conn)?;
                    diesel::insert_into(attachments::table).values(new).execute(conn)?;
                    Ok(Ok(true))
                },
            )
            .await?,
        )
    }
}

/// What the daily job reads and writes.
impl UnfinishedUpload {
    /// Every note from before `before`, each with whether its file's row is
    /// still there.
    pub async fn older_than(before: NaiveDateTime, conn: &DbConn) -> ApiResult<Vec<(Self, bool)>> {
        conn.run(move |conn| {
            let notes = attachment_uploads::table
                .filter(attachment_uploads::created_at.lt(before))
                .order(attachment_uploads::created_at)
                .load::<Self>(conn)?;
            let mut each = Vec::with_capacity(notes.len());
            for note in notes {
                let there = row_is_there(&note.attachment_id, &note.cipher_uuid, conn)?;
                each.push((note, there));
            }
            Ok::<_, diesel::result::Error>(each)
        })
        .await
        .map_res("Error reading uploads")
    }

    /// Forgets the note: a cancellation a day old, an upload whose row was
    /// deleted, or one whose file is there after all.
    pub async fn forget(&self, conn: &DbConn) -> EmptyResult {
        let id = self.attachment_id.clone();
        conn.run(move |conn| {
            diesel::delete(attachment_uploads::table.filter(attachment_uploads::attachment_id.eq(id))).execute(conn)
        })
        .await
        .map(drop)
        .map_res("Error forgetting an upload")
    }

    /// Deletes the file's row and the note, if the upload still hasn't
    /// finished and began before `before` (asked for, and taken to write if
    /// it was). True if it did.
    pub async fn delete_row(&self, before: NaiveDateTime, conn: &DbConn) -> ApiResult<bool> {
        let id = self.attachment_id.clone();
        conn.run(move |conn| {
            write_locked(
                conn,
                |conn| lock_upload(&id, conn),
                |conn| {
                    let gone = diesel::delete(
                        attachment_uploads::table
                            .filter(attachment_uploads::attachment_id.eq(&id))
                            .filter(attachment_uploads::cancelled_at.is_null())
                            .filter(attachment_uploads::created_at.lt(before))
                            .filter(
                                attachment_uploads::claimed_at.is_null().or(attachment_uploads::claimed_at.lt(before)),
                            ),
                    )
                    .execute(conn)?;
                    if gone == 0 {
                        return Ok(false);
                    }
                    diesel::delete(attachments::table.filter(attachments::id.eq(&id))).execute(conn)?;
                    Ok(true)
                },
            )
        })
        .await
        .map_res("Error deleting attachment")
    }

    /// A file in storage, `size` bytes, whose upload still hasn't finished
    /// and began before `before` (asked for, and taken to write if it was):
    /// it stopped after some of the file was written (the server stopped, or
    /// the database failed as the upload finished). The file is whole only
    /// if it's the size its row counts, which an upload sets before it
    /// writes any of it (`claim_upload`): then the row stays, and stops
    /// waiting. Any other size is a file left half made: its row and the
    /// note go, in one transaction, and the caller deletes the file.
    pub async fn settle(&self, size: u64, before: NaiveDateTime, conn: &DbConn) -> ApiResult<Settled> {
        let (id, item) = (self.attachment_id.clone(), self.cipher_uuid.clone());
        conn.run(move |conn| {
            write_locked(
                conn,
                |conn| lock_upload(&id, conn),
                |conn| {
                    let waiting = attachment_uploads::table
                        .filter(attachment_uploads::attachment_id.eq(&id))
                        .filter(attachment_uploads::cancelled_at.is_null())
                        .filter(attachment_uploads::created_at.lt(before))
                        .filter(attachment_uploads::claimed_at.is_null().or(attachment_uploads::claimed_at.lt(before)))
                        .count()
                        .get_result::<i64>(conn)?;
                    if waiting == 0 {
                        return Ok(Settled::Untouched);
                    }
                    let Some(counted) = attachments::table
                        .filter(attachments::id.eq(&id))
                        .filter(attachments::cipher_uuid.eq(&item))
                        .select(attachments::file_size)
                        .first::<i64>(conn)
                        .optional()?
                    else {
                        return Ok(Settled::Untouched);
                    };
                    let note = attachment_uploads::table.filter(attachment_uploads::attachment_id.eq(&id));
                    diesel::delete(note).execute(conn)?;
                    if u64::try_from(counted).is_ok_and(|counted| counted == size) {
                        return Ok(Settled::Kept);
                    }
                    diesel::delete(attachments::table.filter(attachments::id.eq(&id))).execute(conn)?;
                    Ok(Settled::Deleted)
                },
            )
        })
        .await
        .map_res("Error settling an upload")
    }
}

// With a database: the room a plan gives, taken once by files asked for at
// once, by files that grow at once, and by a file in place of another; and
// one file taken to write by only one of two tries of its upload.
#[cfg(all(test, sqlite))]
mod room_tests {
    use std::sync::Arc;

    use super::*;
    use crate::db::{
        DbPool,
        models::{Billed, Cipher, Organization, Plan, PlanName, PlanOwner, PlanWrite, SetBy, Standing, User},
    };

    const MIB: i64 = 1024 * 1024;

    /// The Rivera family, with a plan in effect for the next month, and
    /// three of its items.
    async fn family(conn: &DbConn) -> (Organization, Vec<Cipher>) {
        let org = Organization::new("Rivera family".to_owned(), "owner@example.test", None, None);
        org.save(conn).await.unwrap();
        let plan = PlanWrite {
            plan: PlanName::Families,
            free_until: None,
            free_why: None,
            standing: Standing::Until,
            until: Some(Utc::now().naive_utc() + TimeDelta::days(30)),
            renews: false,
            billed: Billed::ByHand,
        };
        Plan::set(&PlanOwner::Organization(org.uuid.clone()), plan, SetBy::Operator, conn)
            .await
            .unwrap()
            .expect("the family is there");
        let mut items = Vec::new();
        for _ in 0..3 {
            let mut item = Cipher::new(1, "2.bmFtZQ==|bmFtZQ==|bWFj".to_owned());
            item.organization_uuid = Some(org.uuid.clone());
            item.save(conn).await.unwrap();
            items.push(item);
        }
        (org, items)
    }

    /// The family's room: what its plan gives, under a cap of 12 MiB that
    /// the operator set, so a few small files fill it.
    fn room_of(org: &Organization) -> StorageRoom {
        StorageRoom {
            owner: StorageOwner::Organization(org.uuid.clone()),
            cap_kb: Some(12 * 1024),
            name: Some(org.name.clone()),
        }
    }

    const FULL: &str = "Rivera family's 12 MB for attachments is full. Delete some to make room.";

    fn file(item: &Cipher, size: i64) -> Attachment {
        Attachment::new(
            crate::crypto::generate_attachment_id(),
            item.uuid.clone(),
            "2.bmFtZQ==|bmFtZQ==|bWFj".to_owned(),
            size,
            None,
        )
    }

    /// The same file, come `by` bytes bigger than its row was asked for.
    fn grown(asked: &Attachment, by: i64) -> Attachment {
        Attachment::new(
            asked.id.clone(),
            asked.cipher_uuid.clone(),
            asked.file_name.clone(),
            asked.file_size + by,
            None,
        )
    }

    fn says<T>(result: ApiResult<T>) -> Result<T, String> {
        result.map_err(|e| e.message().to_owned())
    }

    /// Two files asked for at once (a v2 file's row and a legacy upload's),
    /// each of which fits alone in what's left of a family's storage: the room
    /// is checked with each row's write, under the owner's lock, so one is
    /// saved and the other refused, and the family keeps no more than its
    /// plan gives. Room that's left lets the next one in.
    async fn files_at_once_take_the_room_once(pool: DbPool) {
        let pool = Arc::new(pool);
        let conn = pool.get().await.unwrap();
        let (org, items) = family(&conn).await;
        let mut person = User::new("uploader@example.test", None);
        person.save(&conn).await.unwrap();
        let room = room_of(&org);
        // 2 MiB kept, so 10 MiB left.
        file(&items[0], 2 * MIB).save_new_within(None, Some(&room), &conn).await.unwrap();
        drop(conn);

        let start = Arc::new(tokio::sync::Barrier::new(2));
        let (v2, legacy) = (file(&items[0], 8 * MIB), file(&items[1], 8 * MIB));
        let asked = {
            let (pool, start, room, by) = (Arc::clone(&pool), Arc::clone(&start), room.clone(), person.uuid.clone());
            tokio::spawn(async move {
                let conn = pool.get().await.unwrap();
                start.wait().await;
                says(v2.save_unfinished_within(&by, None, Some(&room), &conn).await)
            })
        };
        let uploaded = {
            let (pool, start, room) = (Arc::clone(&pool), Arc::clone(&start), room.clone());
            tokio::spawn(async move {
                let conn = pool.get().await.unwrap();
                start.wait().await;
                says(legacy.save_new_within(None, Some(&room), &conn).await)
            })
        };
        let saved = [asked.await.unwrap(), uploaded.await.unwrap()];
        assert_eq!(saved.iter().filter(|saved| saved.is_ok()).count(), 1, "{saved:?}");
        assert!(saved.contains(&Err(FULL.to_owned())), "{saved:?}");
        let conn = pool.get().await.unwrap();
        assert_eq!(Attachment::size_by_org(&org.uuid, &conn).await, 10 * MIB);
        // 2 MiB left: a file that size fits, and then nothing more does.
        file(&items[1], 2 * MIB).save_new_within(None, Some(&room), &conn).await.unwrap();
        assert_eq!(says(file(&items[1], 1).save_new_within(None, Some(&room), &conn).await), Err(FULL.to_owned()));
        assert_eq!(Attachment::size_by_org(&org.uuid, &conn).await, 12 * MIB);
    }

    crate::on_each_database!(files_at_once, 2, files_at_once_take_the_room_once);

    /// Two v2 files asked for with 1 MiB of a family's storage left, which
    /// both come 1 MiB bigger (an upload may differ from the size it asked
    /// for by that much) and passed the request's checks before either was
    /// saved: each grown size is saved as its upload takes the file to
    /// write, under the owner's lock, with what its row counts then counted
    /// already, so one takes the last MiB and the other is refused with the
    /// plan's sentence, its row still waiting, untaken, at the size it was
    /// asked for (the upload then cancels it). Where plans aren't enforced
    /// (no room), a file that grew is taken as it came.
    async fn files_that_grow_at_once_take_the_room_once(pool: DbPool) {
        let pool = Arc::new(pool);
        let conn = pool.get().await.unwrap();
        let (org, items) = family(&conn).await;
        let mut person = User::new("uploader@example.test", None);
        person.save(&conn).await.unwrap();
        let room = room_of(&org);
        file(&items[0], 9 * MIB).save_new_within(None, Some(&room), &conn).await.unwrap();
        let (first, second) = (file(&items[1], MIB), file(&items[2], MIB));
        for asked in [&first, &second] {
            asked.save_unfinished_within(&person.uuid, None, Some(&room), &conn).await.unwrap();
        }
        assert_eq!(Attachment::size_by_org(&org.uuid, &conn).await, 11 * MIB);
        drop(conn);

        let start = Arc::new(tokio::sync::Barrier::new(2));
        let [one, other] = [grown(&first, MIB), grown(&second, MIB)].map(|upload| {
            let (pool, start, room) = (Arc::clone(&pool), Arc::clone(&start), room.clone());
            tokio::spawn(async move {
                let conn = pool.get().await.unwrap();
                start.wait().await;
                says(upload.claim_upload(Some(&room), &conn).await)
            })
        });
        let taken = [one.await.unwrap(), other.await.unwrap()];
        assert!(taken.contains(&Ok(Claim::Taken)), "{taken:?}");
        assert!(taken.contains(&Err(FULL.to_owned())), "{taken:?}");
        let conn = pool.get().await.unwrap();
        assert_eq!(Attachment::size_by_org(&org.uuid, &conn).await, 12 * MIB);
        let refused = if taken[0].is_err() {
            &first
        } else {
            &second
        };
        let waiting = Attachment::upload_of(&refused.id, &conn).await.unwrap().expect("still waiting");
        assert_eq!((waiting.cancelled_at, waiting.claimed_at), (None, None));
        assert_eq!(Attachment::find_by_id(&refused.id, &conn).await.map(|row| row.file_size), Some(MIB));

        // Where plans aren't enforced, it's taken as it came.
        assert_eq!(says(grown(refused, MIB).claim_upload(None, &conn).await), Ok(Claim::Taken));
        assert_eq!(Attachment::size_by_org(&org.uuid, &conn).await, 13 * MIB);
    }

    crate::on_each_database!(files_that_grow_at_once, 2, files_that_grow_at_once_take_the_room_once);

    /// Two tries of one v2 file's upload at once, one 1 MiB bigger than its
    /// row was asked for and one as asked: only one takes the file to write,
    /// whichever comes first, and the row has that one's size; the other
    /// finds it taken. A try that comes later, or the other's clean-up,
    /// changes nothing: only the upload that took the file cancels it, and
    /// only it finishes it.
    async fn one_upload_takes_a_file(pool: DbPool) {
        let pool = Arc::new(pool);
        let conn = pool.get().await.unwrap();
        let (org, items) = family(&conn).await;
        let mut person = User::new("uploader@example.test", None);
        person.save(&conn).await.unwrap();
        let room = room_of(&org);
        let asked = file(&items[0], MIB);
        asked.save_unfinished_within(&person.uuid, None, Some(&room), &conn).await.unwrap();
        drop(conn);

        let start = Arc::new(tokio::sync::Barrier::new(2));
        let [one, other] = [grown(&asked, MIB), grown(&asked, 0)].map(|upload| {
            let (pool, start, room) = (Arc::clone(&pool), Arc::clone(&start), room.clone());
            tokio::spawn(async move {
                let conn = pool.get().await.unwrap();
                start.wait().await;
                says(upload.claim_upload(Some(&room), &conn).await)
            })
        });
        let taken = [one.await.unwrap(), other.await.unwrap()];
        assert_eq!(taken.iter().filter(|taken| **taken == Ok(Claim::Taken)).count(), 1, "{taken:?}");
        assert!(taken.contains(&Ok(Claim::TakenAlready)), "{taken:?}");
        let conn = pool.get().await.unwrap();
        let size = if taken[0] == Ok(Claim::Taken) {
            2 * MIB
        } else {
            MIB
        };
        assert_eq!(Attachment::find_by_id(&asked.id, &conn).await.map(|row| row.file_size), Some(size));
        assert_eq!(Attachment::size_by_org(&org.uuid, &conn).await, size);
        let waiting = Attachment::upload_of(&asked.id, &conn).await.unwrap().expect("still waiting");
        assert!(waiting.claimed_at.is_some() && waiting.cancelled_at.is_none(), "{waiting:?}");

        // Later tries find it taken, and a refused one's clean-up leaves it.
        assert_eq!(says(grown(&asked, 0).claim_upload(None, &conn).await), Ok(Claim::TakenAlready));
        assert_eq!(says(asked.cancel_upload(false, &conn).await), Ok(false));
        assert_eq!(Attachment::find_by_id(&asked.id, &conn).await.map(|row| row.file_size), Some(size));
        // The one that took it finishes it, and then nothing takes it.
        assert_eq!(says(asked.finish_upload(&conn).await), Ok(true));
        assert_eq!(Attachment::upload_of(&asked.id, &conn).await.unwrap(), None);
        assert_eq!(says(grown(&asked, 0).claim_upload(None, &conn).await), Ok(Claim::Ended));
        assert_eq!(says(asked.cancel_upload(true, &conn).await), Ok(false));
        assert_eq!(Attachment::size_by_org(&org.uuid, &conn).await, size);
    }

    crate::on_each_database!(one_upload_takes, 2, one_upload_takes_a_file);

    /// The old way to move a file into an organization, with a family's
    /// storage full: a new file bigger than the old one is refused with the
    /// plan's sentence, and the old row stays as it was; one no bigger fits,
    /// since the old one's size, as it's stored then, is room it has. Where
    /// plans aren't enforced (no room), the bigger one is saved.
    async fn a_file_in_place_of_another_fits_in_its_room(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let (org, items) = family(&conn).await;
        let room = room_of(&org);
        let old = file(&items[0], MIB);
        old.save_new_within(None, Some(&room), &conn).await.unwrap();
        file(&items[1], 11 * MIB).save_new_within(None, Some(&room), &conn).await.unwrap();

        let bigger = file(&items[0], MIB + 1);
        assert_eq!(says(bigger.replace(&old.id, None, Some(&room), &conn).await), Err(FULL.to_owned()));
        let rows: Vec<_> = Attachment::find_by_cipher(&items[0].uuid, &conn).await.into_iter().map(|a| a.id).collect();
        assert_eq!(rows, vec![old.id.clone()], "the old row stays, and the new one isn't saved");
        assert_eq!(Attachment::size_by_org(&org.uuid, &conn).await, 12 * MIB);

        let same = file(&items[0], MIB);
        assert_eq!(says(same.replace(&old.id, None, Some(&room), &conn).await), Ok(true));
        assert_eq!(says(bigger.replace(&same.id, None, None, &conn).await), Ok(true));
        let rows: Vec<_> = Attachment::find_by_cipher(&items[0].uuid, &conn).await.into_iter().map(|a| a.id).collect();
        assert_eq!(rows, vec![bigger.id.clone()]);
        assert_eq!(Attachment::size_by_org(&org.uuid, &conn).await, 12 * MIB + 1);
    }

    crate::on_each_database!(a_file_in_place_of_another, 1, a_file_in_place_of_another_fits_in_its_room);
}
