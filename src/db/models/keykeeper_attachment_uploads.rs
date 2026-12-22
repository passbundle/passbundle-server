// Keykeeper: an item's files are never lost or left half made. A file's row
// is saved with its file: a v2 file's row with a note that its upload hasn't
// finished (`attachment_uploads`), which a refused upload turns into a
// cancellation; the old way to move a file into an organization replaces its
// row in one transaction, once the new file is written; and the daily job's
// reads and deletes. Storage itself is the caller's (`storage` in
// src/api/core/keykeeper_attachment_uploads.rs). See DESIGN.md, "An item's
// files: never lost or left half made", in the meta repo.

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

/// The room an owner's plan gives for files, checked again by the write that
/// adds a file's row, under the owner's lock, with what the owner keeps then
/// (`fits_in`): two uploads that each fit alone can't both take the last of
/// it. Where plans are enforced (keykeeper_plan_limits, `attachment_room`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageRoom {
    pub owner: StorageOwner,
    /// The most the owner may keep, in bytes.
    pub most: i64,
    /// What's counted already for this same file: a file it replaces.
    pub credit: i64,
}

impl StorageRoom {
    /// Takes the owner's storage lock (`lock_owner`), and answers whether
    /// `size` more bytes fit with what the owner keeps now.
    fn fits_in(&self, size: i64, conn: &mut DbConnInner) -> QueryResult<bool> {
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
        let Some(used) = used else {
            return Ok(false);
        };
        Ok(used.saturating_sub(self.credit).saturating_add(size) <= self.most)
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
/// whose upload began longer ago than this and never finished, and forgets
/// a cancellation this old.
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
}

/// On PostgreSQL, locks a file's note for update, the first lock of every
/// transaction that ends an upload (finished, cancelled, or deleted by the
/// daily job), so they go one at a time. On SQLite the transaction holds the
/// write lock already.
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
    /// enforced, only if `room` has room for it when it's written: false,
    /// with nothing written, if not.
    pub async fn save_unfinished_within(
        &self,
        by: &UserId,
        signed_in: Option<&SignedIn>,
        room: Option<&StorageRoom>,
        conn: &DbConn,
    ) -> ApiResult<bool> {
        let upload = UnfinishedUpload {
            attachment_id: self.id.clone(),
            cipher_uuid: self.cipher_uuid.clone(),
            user_uuid: by.clone(),
            created_at: Utc::now().naive_utc(),
            cancelled_at: None,
        };
        write_signed_in(
            signed_in,
            conn,
            "Error saving attachment",
            |_| Ok(()),
            |conn| {
                if let Some(room) = room
                    && !room.fits_in(self.file_size, conn)?
                {
                    return Ok(false);
                }
                diesel::insert_into(attachments::table).values(self).execute(conn)?;
                diesel::insert_into(attachment_uploads::table).values(&upload).execute(conn)?;
                Ok(true)
            },
        )
        .await
    }

    /// A new file's row, in one request (the legacy upload, whose file is
    /// written first), only if `room` (where plans are enforced) has room for
    /// it when the row is written: false, with nothing written, if not. From
    /// the owner's session for a personal item, saved only if it hasn't ended
    /// since it signed in.
    pub async fn save_new_within(
        &self,
        signed_in: Option<&SignedIn>,
        room: Option<&StorageRoom>,
        conn: &DbConn,
    ) -> ApiResult<bool> {
        write_signed_in(
            signed_in,
            conn,
            "Error saving attachment",
            |_| Ok(()),
            |conn| {
                if let Some(room) = room
                    && !room.fits_in(self.file_size, conn)?
                {
                    return Ok(false);
                }
                diesel::insert_into(attachments::table).values(self).execute(conn)?;
                Ok(true)
            },
        )
        .await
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

    /// The file is written: its row doesn't wait for it anymore. False if
    /// the row is gone (deleted meanwhile, or by the daily job), so the
    /// caller deletes the file it wrote.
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
    /// (`upload_cancelled`). True if it deleted the row; the caller deletes
    /// whatever of the file was written. Only the upload of whoever asked for
    /// the row gets this far (`upload` in keykeeper_attachment_uploads.rs).
    pub async fn cancel_upload(&self, conn: &DbConn) -> ApiResult<bool> {
        let id = self.id.clone();
        conn.run(move |conn| {
            write_locked(
                conn,
                |conn| lock_upload(&id, conn),
                |conn| {
                    let unfinished = attachment_uploads::table
                        .filter(attachment_uploads::attachment_id.eq(&id))
                        .filter(attachment_uploads::cancelled_at.is_null())
                        .count()
                        .get_result::<i64>(conn)?;
                    if unfinished == 0 {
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
    /// anymore. Its locks: the session's account (`write_signed_in`), then
    /// the old file's note, if it has one, as an upload's end takes it, then
    /// the rows.
    pub async fn replace(&self, old: &AttachmentId, signed_in: Option<&SignedIn>, conn: &DbConn) -> ApiResult<bool> {
        let new = self;
        write_signed_in(
            signed_in,
            conn,
            "Error saving attachment",
            |conn| lock_upload(old, conn),
            |conn| {
                let gone = diesel::delete(
                    attachments::table
                        .filter(attachments::id.eq(old))
                        .filter(attachments::cipher_uuid.eq(&new.cipher_uuid)),
                )
                .execute(conn)?;
                if gone == 0 {
                    return Ok(false);
                }
                diesel::delete(attachment_uploads::table.filter(attachment_uploads::attachment_id.eq(old)))
                    .execute(conn)?;
                diesel::insert_into(attachments::table).values(new).execute(conn)?;
                Ok(true)
            },
        )
        .await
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
    /// finished and began before `before`. True if it did.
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
                            .filter(attachment_uploads::created_at.lt(before)),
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
}

// With a database: the room a plan gives, taken once by files asked for at once.
#[cfg(all(test, sqlite))]
mod room_tests {
    use std::sync::Arc;

    use super::*;
    use crate::db::{
        DbPool,
        models::{Cipher, Organization, User},
    };

    const MIB: i64 = 1024 * 1024;

    /// Two files asked for at once (a v2 file's row and a legacy upload's),
    /// each of which fits alone in what's left of a family's storage: the room
    /// is checked with each row's write, under the owner's lock, so one is
    /// saved and the other refused, and the family keeps no more than its
    /// plan gives. Room that's left lets the next one in.
    async fn files_at_once_take_the_room_once(pool: DbPool) {
        let pool = Arc::new(pool);
        let conn = pool.get().await.unwrap();
        let org = Organization::new("Rivera family".to_owned(), "owner@example.test", None, None);
        org.save(&conn).await.unwrap();
        let mut person = User::new("uploader@example.test", None);
        person.save(&conn).await.unwrap();
        let mut items = Vec::new();
        for _ in 0..2 {
            let mut item = Cipher::new(1, "2.bmFtZQ==|bmFtZQ==|bWFj".to_owned());
            item.organization_uuid = Some(org.uuid.clone());
            item.save(&conn).await.unwrap();
            items.push(item);
        }
        let file = |item: &Cipher, size: i64| {
            Attachment::new(
                crate::crypto::generate_attachment_id(),
                item.uuid.clone(),
                "2.bmFtZQ==|bmFtZQ==|bWFj".to_owned(),
                size,
                None,
            )
        };
        let room = StorageRoom {
            owner: StorageOwner::Organization(org.uuid.clone()),
            most: 12 * MIB,
            credit: 0,
        };
        // 2 MiB kept, so 10 MiB left.
        assert!(file(&items[0], 2 * MIB).save_new_within(None, Some(&room), &conn).await.unwrap());
        drop(conn);

        let start = Arc::new(tokio::sync::Barrier::new(2));
        let (v2, legacy) = (file(&items[0], 8 * MIB), file(&items[1], 8 * MIB));
        let asked = {
            let (pool, start, room, by) = (Arc::clone(&pool), Arc::clone(&start), room.clone(), person.uuid.clone());
            tokio::spawn(async move {
                let conn = pool.get().await.unwrap();
                start.wait().await;
                v2.save_unfinished_within(&by, None, Some(&room), &conn).await.map_err(|e| e.message().to_owned())
            })
        };
        let uploaded = {
            let (pool, start, room) = (Arc::clone(&pool), Arc::clone(&start), room.clone());
            tokio::spawn(async move {
                let conn = pool.get().await.unwrap();
                start.wait().await;
                legacy.save_new_within(None, Some(&room), &conn).await.map_err(|e| e.message().to_owned())
            })
        };
        let saved = [asked.await.unwrap().unwrap(), uploaded.await.unwrap().unwrap()];
        assert_eq!(saved.iter().filter(|saved| **saved).count(), 1, "{saved:?}");
        let conn = pool.get().await.unwrap();
        assert_eq!(Attachment::size_by_org(&org.uuid, &conn).await, 10 * MIB);
        // 2 MiB left: a file that size fits, and then nothing more does.
        assert!(file(&items[1], 2 * MIB).save_new_within(None, Some(&room), &conn).await.unwrap());
        assert!(!file(&items[1], 1).save_new_within(None, Some(&room), &conn).await.unwrap());
        // A file it replaces is room it has.
        let replacing = StorageRoom {
            credit: 2 * MIB,
            ..room
        };
        assert!(file(&items[1], 2 * MIB).save_new_within(None, Some(&replacing), &conn).await.unwrap());
    }

    crate::on_each_database!(files_at_once, 2, files_at_once_take_the_room_once);
}
