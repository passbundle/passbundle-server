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
    db::{DbConn, DbConnInner, keykeeper_schema::attachment_uploads, schema::attachments, write_locked},
    error::MapResult,
};

use super::{Attachment, AttachmentId, CipherId, SignedIn, UserId, write_signed_in};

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
    /// only if it hasn't ended since it signed in.
    pub async fn save_unfinished(&self, by: &UserId, signed_in: Option<&SignedIn>, conn: &DbConn) -> EmptyResult {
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
                diesel::insert_into(attachments::table).values(self).execute(conn)?;
                diesel::insert_into(attachment_uploads::table).values(&upload).execute(conn)?;
                // A file added to someone else's item: its change, in the same
                // transaction (CipherCreator).
                super::CipherCreator::note_change(&self.cipher_uuid, by, conn)?;
                Ok(())
            },
        )
        .await
    }

    /// Deletes a file someone chose to delete: its row, and the note that
    /// it's a change of someone else's item (CipherCreator), in one
    /// transaction, then its file, as upstream's delete does.
    pub async fn delete_noting(&self, by: &UserId, conn: &DbConn) -> EmptyResult {
        let file = self;
        conn.run(move |conn| {
            conn.transaction::<_, diesel::result::Error, _>(|conn| {
                diesel::delete(attachments::table.filter(attachments::id.eq(&file.id))).execute(conn)?;
                super::CipherCreator::note_change(&file.cipher_uuid, by, conn)
            })
            .map_res("Error deleting attachment")
        })
        .await?;
        let operator = crate::CONFIG.opendal_operator_for_path_type(&crate::config::PathType::Attachments)?;
        let path = self.get_file_path();
        match operator.delete(&path).await {
            Err(e) if e.kind() != opendal::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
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
