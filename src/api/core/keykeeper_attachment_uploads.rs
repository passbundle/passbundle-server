// Keykeeper: an item's files are never lost or left half made. Every request
// that adds a file writes it first and saves its row after, or, for a v2
// upload, whose row the first of its two requests saved, takes the file to
// write, the row counting its size, before any of it is written, and deletes
// the row with any refusal or failure of the second; and the old way to move
// a file into an organization writes the new file before it replaces the old
// one's row. Whatever stops partway leaves, at worst, a file no row names,
// which nothing lists, counts, or opens, or a v2 file whose row counts it as
// it's meant to be. A daily job deletes the row of a v2 file that never
// came, or came only in part. See DESIGN.md, "An item's files: never lost or
// left half made", in the meta repo.

use chrono::{NaiveDateTime, Utc};
use rocket::{fs::TempFile, serde::json::Json};
use serde_json::Value;

use crate::{
    api::{ApiResult, EmptyResult, JsonResult, Notify, UpdateType, core::log_event},
    auth::Headers,
    crypto,
    db::{
        DbConn, DbPool,
        models::{
            Attachment, AttachmentId, Cipher, CipherId, Claim, EventType, Settled, SignedIn, StorageRoom, UPLOAD_TIME,
            UnfinishedUpload,
        },
    },
};

use super::{
    ciphers::{CipherSyncType, UploadData, check_upload},
    keykeeper_whole_saves::ITEM_CHANGED_MEANWHILE,
};

/// An upload to a file that's there already, or whose upload was cancelled.
pub const UPLOADED_ALREADY: &str = "This file was uploaded already.";

/// Another try of an upload, while the first one writes the file, or after a
/// server that stopped then.
pub const BEING_UPLOADED: &str = "This file is being uploaded already.";

/// An upload by someone who didn't ask for the file's row.
pub const NOT_YOUR_UPLOAD: &str = "Only the person who added this file can upload it.";

/// The file's row was deleted while its upload was under way.
pub const DELETED_MEANWHILE: &str = "This file was deleted while it was being uploaded, so it wasn't saved.";

/// Deletes a file, or whatever of it was written, that no row names or will
/// name. One that can't be deleted stays as an extra file no row names,
/// which nothing lists, counts, or opens, and is logged.
async fn forget_file(path: &str) {
    if let Err(e) = storage::delete(path).await {
        warn!("A file no row names couldn't be deleted, and stays in storage: {path}: {e:?}");
    }
}

/// A v2 file's upload, the second of its two requests: the row the first
/// saved (`post_attachment_v2`, with `save_unfinished_within`) waits for this file.
/// Only for a file whose upload hasn't finished, from whoever asked for its
/// row, so a file that's there is never written over and no one else's
/// request can cancel it. Before any of the file is written, the upload
/// takes it to write (`claim_upload`), and its row takes the file's size:
/// where plans are enforced, a file bigger than its row was asked for only
/// if the plan has room for it then. Only one upload of a file takes it, so
/// another try of the same upload is refused, and its refusal leaves the
/// first one's as it is. Then every refusal or failure deletes the row and
/// whatever of the file was written (`cancel`), and the row stops waiting
/// once the file is written (`finish_upload`). A server that stops after
/// the file is written leaves the row counting it as it is, for the daily
/// job (`sweep`).
pub(super) async fn upload(
    mut attachment: Attachment,
    cipher_id: &CipherId,
    data: UploadData<'_>,
    headers: &Headers,
    conn: &DbConn,
    nt: &Notify<'_>,
) -> ApiResult<Cipher> {
    match Attachment::upload_of(&attachment.id, conn).await? {
        Some(waiting) if waiting.cancelled_at.is_none() => {
            if waiting.user_uuid != headers.user.uuid {
                err!(NOT_YOUR_UPLOAD)
            }
        }
        _ => err!(UPLOADED_ALREADY),
    }
    let credit = attachment.file_size;
    let mut claimed = false;
    let saved = async {
        // Its row counts toward storage already, as the size it was asked for.
        let (cipher, _) = check_upload(Some(&mut attachment), credit, cipher_id, &data, headers, conn).await?;
        let room = super::keykeeper_plan_limits::attachment_room(&cipher, conn).await?;
        match attachment.claim_upload(room.as_ref(), conn).await? {
            Claim::Taken => claimed = true,
            Claim::TakenAlready => err!(BEING_UPLOADED),
            Claim::Ended => err!(UPLOADED_ALREADY),
            Claim::RowGone => err!(DELETED_MEANWHILE),
        }
        let path = attachment.get_file_path();
        if let Err(e) = storage::write(&path, data.data).await {
            forget_file(&path).await;
            return Err(e);
        }
        if !attachment.finish_upload(conn).await? {
            forget_file(&path).await;
            err!(DELETED_MEANWHILE)
        }
        Ok(cipher)
    }
    .await;
    if saved.is_err() {
        cancel(&attachment, claimed, headers, conn, nt).await;
    }
    saved
}

/// After a refused or failed v2 upload: its row goes, with whatever of the
/// file was written, and the item's people's apps are told. Only by the
/// upload that took the file to write (`claimed`), or, before any did, by
/// any refused one. If the database can't delete it now, it stays for the
/// daily job, which keeps it only if its file is there whole.
async fn cancel(attachment: &Attachment, claimed: bool, headers: &Headers, conn: &DbConn, nt: &Notify<'_>) {
    match attachment.cancel_upload(claimed, conn).await {
        Ok(true) => {
            forget_file(&attachment.get_file_path()).await;
            if let Some(cipher) = Cipher::find_by_uuid(&attachment.cipher_uuid, conn).await {
                let told = cipher.update_users_revision(conn).await;
                nt.send_cipher_update(UpdateType::SyncCipherUpdate, &cipher, &told, &headers.device, None, conn).await;
                if let Some(org_id) = &cipher.organization_uuid {
                    log_event(
                        EventType::CipherAttachmentDeleted,
                        &cipher.uuid,
                        org_id,
                        &headers.user.uuid,
                        headers.device.atype,
                        &headers.ip.ip,
                        conn,
                    )
                    .await;
                }
            }
        }
        Ok(false) => {}
        Err(e) => error!("A refused upload's row couldn't be deleted, and stays for the daily job: {e:?}"),
    }
}

/// A file in one request (legacy): the file first, then its row. A row that
/// can't be saved (a session that has ended, a database error, or, where
/// plans are enforced, no room left in `room` once other files were saved
/// meanwhile) takes the file with it.
pub(super) async fn write_then_save(
    attachment: &Attachment,
    file: TempFile<'_>,
    signed_in: Option<&SignedIn>,
    room: Option<StorageRoom>,
    conn: &DbConn,
) -> EmptyResult {
    let path = attachment.get_file_path();
    if let Err(e) = storage::write(&path, file).await {
        forget_file(&path).await;
        return Err(e);
    }
    if let Err(e) = attachment.save_new_within(signed_in, room.as_ref(), conn).await {
        forget_file(&path).await;
        return Err(e);
    }
    Ok(())
}

/// The old way to move a file into an organization
/// (`/ciphers/<id>/attachment/<attachment_id>/share`): the apps send the
/// file again, encrypted with the organization's key, in place of the old
/// one. Every check of the delete and the upload this used to be, in their
/// order, then the new file, written under its own name, then its row in
/// place of the old one in one transaction (where plans are enforced, a new
/// file bigger than the old one only if the plan has room for it then), and
/// only then the old file. A refusal or a failure at any step before the
/// rows are saved leaves the old file and its row as they were, and deletes
/// whatever of the new file was written. If the old file can't be deleted
/// after, the share is saved, and the old file stays as an extra file no row
/// names.
pub(super) async fn share(
    cipher_id: CipherId,
    attachment_id: AttachmentId,
    data: UploadData<'_>,
    headers: &Headers,
    conn: &DbConn,
    nt: &Notify<'_>,
) -> JsonResult {
    let Some(old) = Attachment::find_by_id(&attachment_id, conn).await else {
        err!("Attachment doesn't exist")
    };
    if old.cipher_uuid != cipher_id {
        err!("Attachment from other cipher")
    }
    let Some(cipher) = Cipher::find_by_uuid(&cipher_id, conn).await else {
        err!("Cipher doesn't exist")
    };
    if !cipher.is_write_accessible_to_user(&headers.user.uuid, conn).await {
        err!("Cipher cannot be deleted by user")
    }
    // The new file takes the old one's place, so the old one's size is room
    // it has, where plans are enforced and by the server's own limits, here
    // and, by the plan, again when the rows are saved (`room`).
    let (cipher, size) = check_upload(None, old.file_size, &cipher_id, &data, headers, conn).await?;
    let room = super::keykeeper_plan_limits::attachment_room(&cipher, conn).await?;
    // SAFETY: This value is only stored in the database and is not used to access the file system.
    // As a result, the conditions specified by Rocket [0] are met and this is safe to use.
    // [0]: https://docs.rs/rocket/latest/rocket/fs/struct.FileName.html#-danger-
    let Some(file_name) = data.data.raw_name().map(|s| s.dangerous_unsafe_unsanitized_raw().to_string()) else {
        err!("No filename provided")
    };
    let Some(key) = data.key.clone() else {
        err!("No attachment key provided")
    };
    let new = Attachment::new(crypto::generate_attachment_id(), cipher_id.clone(), file_name, size, Some(key));
    let path = new.get_file_path();
    if let Err(e) = storage::write(&path, data.data).await {
        forget_file(&path).await;
        return Err(e);
    }
    // A personal item's new file is from its owner's session, as any new file
    // of it (keykeeper_stale_saves).
    let signed_in = cipher.organization_uuid.is_none().then(|| SignedIn::of(&headers.user));
    match new.replace(&old.id, signed_in.as_ref(), room.as_ref(), conn).await {
        Ok(true) => {}
        Ok(false) => {
            forget_file(&path).await;
            err!(ITEM_CHANGED_MEANWHILE)
        }
        Err(e) => {
            forget_file(&path).await;
            return Err(e);
        }
    }
    forget_file(&old.get_file_path()).await;

    let told = cipher.update_users_revision(conn).await;
    nt.send_cipher_update(UpdateType::SyncCipherUpdate, &cipher, &told, &headers.device, None, conn).await;
    if let Some(org_id) = &cipher.organization_uuid {
        for event in [EventType::CipherAttachmentDeleted, EventType::CipherAttachmentCreated] {
            log_event(event, &cipher.uuid, org_id, &headers.user.uuid, headers.device.atype, &headers.ip.ip, conn)
                .await;
        }
    }
    Ok(Json(cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, conn).await?))
}

/// A delete of a file whose upload was refused or failed, and whose row went
/// then: answered as a delete is, since the apps delete the row themselves
/// after a failed upload, and would otherwise show "Attachment doesn't
/// exist" in place of the reason the upload was refused. Only for someone who
/// can change the item, as any delete. None for any other file.
pub(super) async fn deleted_already(
    cipher_id: &CipherId,
    attachment_id: &AttachmentId,
    headers: &Headers,
    conn: &DbConn,
) -> ApiResult<Option<Json<Value>>> {
    if !Attachment::upload_cancelled(attachment_id, cipher_id, conn).await {
        return Ok(None);
    }
    let Some(cipher) = Cipher::find_by_uuid(cipher_id, conn).await else {
        err!("Cipher doesn't exist")
    };
    if !cipher.is_write_accessible_to_user(&headers.user.uuid, conn).await {
        err!("Cipher cannot be deleted by user")
    }
    let cipher_json = cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, conn).await?;
    Ok(Some(Json(json!({ "cipher": cipher_json }))))
}

/// What the daily job did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Swept {
    /// Rows of files that never came, or came only in part, deleted.
    pub deleted: usize,
    /// Rows whose file is there whole after all, kept.
    pub kept: usize,
    /// Cancellations a day old, and notes of rows deleted otherwise, forgotten.
    pub forgotten: usize,
}

/// The daily job (UNFINISHED_UPLOADS_SCHEDULE): deletes the row of each v2
/// file whose upload began more than a day ago (`UPLOAD_TIME`) and whose
/// file isn't in storage whole. See `sweep`.
pub async fn unfinished_uploads_job(pool: DbPool) {
    debug!("Looking for files whose upload never finished");
    let Ok(conn) = pool.get().await else {
        error!("Failed to get DB connection while looking for files whose upload never finished");
        return;
    };
    match sweep(Utc::now().naive_utc(), &conn).await {
        Ok(swept) if swept != Swept::default() => info!(
            "Files whose upload never finished: {} rows deleted, {} kept with their file, {} notes forgotten",
            swept.deleted, swept.kept, swept.forgotten
        ),
        Ok(_) => {}
        Err(e) => warn!("Nothing more was deleted of files whose upload never finished: {e:?}"),
    }
}

/// The daily job's work at `now`. It looks at each file a v2 upload began
/// (asked for, and took to write if it did) before `now - UPLOAD_TIME`, in
/// storage as downloads read it (`storage::size_of`):
///
/// - There, the size its row counts, which its upload set before it wrote
///   any of it: the file is whole, and its upload stopped after it was
///   written (the server stopped, or the database failed as it finished).
///   The row stays, and stops waiting.
/// - There, any other size: the file was left half made (the server stopped
///   while it was being written). Its row goes, and then the file.
/// - Not there: its row is deleted, if its upload still hasn't finished.
/// - Storage answers anything else (it can't be reached, or refuses): the job
///   stops, and deletes nothing more.
///
/// It never looks at a file whose upload finished, nor at a file no row
/// names. Notes of cancellations a day old, and of rows deleted otherwise,
/// are forgotten.
pub(super) async fn sweep(now: NaiveDateTime, conn: &DbConn) -> ApiResult<Swept> {
    let before = now - UPLOAD_TIME;
    let mut swept = Swept::default();
    let mut waiting = Vec::new();
    for (note, row_is_there) in UnfinishedUpload::older_than(before, conn).await? {
        if note.cancelled_at.is_some() || !row_is_there {
            note.forget(conn).await?;
            swept.forgotten += 1;
        } else if note.claimed_at.is_none_or(|taken| taken < before) {
            // Not a file an upload began to write in the last day.
            waiting.push(note);
        }
    }
    if waiting.is_empty() {
        return Ok(swept);
    }

    for note in waiting {
        let path = format!("{}/{}", note.cipher_uuid, note.attachment_id);
        let deleted = match storage::size_of(&path).await? {
            Some(size) => match note.settle(size, before, conn).await? {
                Settled::Kept => {
                    swept.kept += 1;
                    false
                }
                Settled::Deleted => {
                    forget_file(&path).await;
                    true
                }
                Settled::Untouched => false,
            },
            None => note.delete_row(before, conn).await?,
        };
        if deleted {
            swept.deleted += 1;
            if let Some(cipher) = Cipher::find_by_uuid(&note.cipher_uuid, conn).await {
                cipher.update_users_revision(conn).await;
            }
        }
    }
    Ok(swept)
}

/// Where attachments' files are kept: the folder or bucket ATTACHMENTS_FOLDER
/// names (`PathType::Attachments`), each file at `<item>/<file>`, the path a
/// download reads (a local folder's file through `/attachments/<item>/<file>`,
/// or the object a bucket's signed link names). Everything here that writes,
/// deletes, or looks for an attachment's file goes through these, so a test
/// can make storage fail at any step for one item's files (`stand_in`).
pub mod storage {
    use crate::{CONFIG, config::PathType, error::Error};

    /// Writes a file, replacing one already there.
    pub async fn write(path: &str, data: rocket::fs::TempFile<'_>) -> Result<(), Error> {
        #[cfg(test)]
        stand_in::check(stand_in::Step::Write, path).await?;
        crate::util::save_temp_file(&PathType::Attachments, path, data, true).await?;
        #[cfg(test)]
        stand_in::check(stand_in::Step::Written, path).await?;
        Ok(())
    }

    /// Deletes a file. One that isn't there is deleted already.
    pub async fn delete(path: &str) -> Result<(), Error> {
        #[cfg(test)]
        stand_in::check(stand_in::Step::Delete, path).await?;
        let operator = CONFIG.opendal_operator_for_path_type(&PathType::Attachments)?;
        match operator.delete(path).await {
            Err(e) if e.kind() != opendal::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }

    /// The file's size in bytes, if it's there. `Ok(None)` only when storage
    /// answers that it isn't; anything else it answers (a folder it can't
    /// read, a bucket that doesn't answer or refuses) is an error.
    pub async fn size_of(path: &str) -> Result<Option<u64>, Error> {
        #[cfg(test)]
        stand_in::looks(path)?;
        let operator = CONFIG.opendal_operator_for_path_type(&PathType::Attachments)?;
        match operator.stat(path).await {
            Ok(file) => Ok(Some(file.content_length())),
            Err(e) if e.kind() == opendal::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// A stand-in for storage that fails, for tests: any step can be made to
    /// fail for one item's files (the first part of their path), as a full
    /// disk, a folder the server can't write, or a bucket that doesn't answer
    /// would. Every other item's files go to real storage, so tests running
    /// at once don't get in each other's way.
    #[cfg(test)]
    pub mod stand_in {
        use std::{
            collections::HashMap,
            future::Future,
            pin::Pin,
            sync::{Arc, LazyLock, Mutex},
        };

        use crate::{config::PathType, db::models::CipherId, error::Error};

        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum Step {
            Write,
            /// Just after a file is written whole, before the write answers.
            Written,
            Delete,
            Look,
        }

        /// Something else that happens just before a step, such as another
        /// request.
        pub type Meanwhile = Arc<dyn Fn() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

        #[derive(Clone)]
        pub enum Answer {
            /// The step fails before anything is written or deleted.
            Fails,
            /// A write fails partway: the first half of the file is there.
            FailsPartway,
            /// The step goes on as usual, once this has happened.
            After(Meanwhile),
        }

        impl std::fmt::Debug for Answer {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(match self {
                    Self::Fails => "Fails",
                    Self::FailsPartway => "FailsPartway",
                    Self::After(_) => "After",
                })
            }
        }

        static PLANS: LazyLock<Mutex<HashMap<(String, Step), Answer>>> = LazyLock::new(Default::default);

        fn item_of(path: &str) -> String {
            path.split('/').next().unwrap_or_default().to_owned()
        }

        /// From now on, `step` answers `answer` for the item's files.
        pub fn set(item: &CipherId, step: Step, answer: Answer) {
            PLANS.lock().unwrap().insert((item.to_string(), step), answer);
        }

        /// Storage works again for the item's files.
        pub fn clear(item: &CipherId) {
            PLANS.lock().unwrap().retain(|(of, _), _| of != item.as_ref());
        }

        fn planned(step: Step, path: &str) -> Option<Answer> {
            PLANS.lock().unwrap().get(&(item_of(path), step)).cloned()
        }

        fn failed(step: Step, path: &str) -> Error {
            Error::new("Storage failed", format!("the stand-in for storage refused to {step:?} {path}"))
        }

        /// The error a step fails with, once it has done its part (half a
        /// file), if it's to fail, or what happens before it.
        pub async fn check(step: Step, path: &str) -> Result<(), Error> {
            match planned(step, path) {
                None => Ok(()),
                Some(Answer::Fails) => Err(failed(step, path)),
                Some(Answer::FailsPartway) => {
                    let operator = crate::CONFIG.opendal_operator_for_path_type(&PathType::Attachments)?;
                    operator.write(path, b"the first half".to_vec()).await?;
                    Err(failed(step, path))
                }
                Some(Answer::After(meanwhile)) => {
                    meanwhile().await;
                    Ok(())
                }
            }
        }

        /// A look that fails, if it's to fail.
        pub fn looks(path: &str) -> Result<(), Error> {
            match planned(Step::Look, path) {
                None | Some(Answer::After(_)) => Ok(()),
                Some(_) => Err(failed(Step::Look, path)),
            }
        }
    }
}
