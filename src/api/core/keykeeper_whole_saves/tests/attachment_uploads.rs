// Keykeeper: an item's files are never lost or left half made. A file moved
// into an organization the old way (`/attachment/<id>/share`), a file
// uploaded in one request (legacy) or two (v2), the daily job that deletes a
// v2 file's row whose file never came, and links from an item to another
// organization's shared folder, which the migration of 2026-12-02 deletes.
// Storage is real (the attachments folder), and a stand-in makes any step
// fail for one item's files (`storage::stand_in`). What each should leave
// alone is compared as every row of the database, whole. See DESIGN.md,
// "An item's files: never lost or left half made".

use std::{
    future::Future,
    path::{Path, PathBuf},
};

use rocket::{Either, fs::FileName};

use super::{
    super::super::{
        ciphers::{
            UploadData, delete_attachment, post_attachment, post_attachment_share, post_attachment_v2,
            post_attachment_v2_data,
        },
        keykeeper_attachment_uploads::{
            DELETED_MEANWHILE, NOT_YOUR_UPLOAD, Swept, UPLOADED_ALREADY,
            storage::stand_in::{self, Answer, Step},
            sweep,
        },
    },
    *,
};
use crate::{
    CONFIG,
    api::JsonResult,
    db::{
        keykeeper_schema::attachment_uploads,
        models::{Collection, CollectionCipher, SESSION_ENDED, keykeeper_folder_permissions::Grid},
    },
};

/// A file as an upload brings it: `bytes`, sent under the encrypted name
/// `name`, with the file's key `key` for a one-request upload.
fn form(bytes: &[u8], name: &str, key: Option<&str>) -> (Form<UploadData<'static>>, PathBuf) {
    let path = std::env::temp_dir().join(format!("keykeeper-upload-{}", crate::util::get_uuid()));
    std::fs::write(&path, bytes).unwrap();
    let name: &'static str = Box::leak(name.to_owned().into_boxed_str());
    let data = rocket::fs::TempFile::File {
        file_name: Some(FileName::new(name)),
        content_type: None,
        path: Either::Right(path.clone()),
        len: bytes.len() as u64,
    };
    (
        Form::from(UploadData {
            key: key.map(str::to_owned),
            data,
        }),
        path,
    )
}

/// The files storage has for an item, each with what's in it, in name order.
fn files_of(item: &CipherId) -> Vec<(String, Vec<u8>)> {
    let folder = Path::new(&CONFIG.attachments_folder()).join(item.as_ref());
    let mut files: Vec<(String, Vec<u8>)> = match std::fs::read_dir(&folder) {
        Ok(entries) => entries
            .map(|e| e.unwrap())
            .map(|e| (e.file_name().to_string_lossy().into_owned(), std::fs::read(e.path()).unwrap()))
            .collect(),
        Err(_) => Vec::new(),
    };
    files.sort();
    files
}

fn file(id: &str, bytes: &[u8]) -> (String, Vec<u8>) {
    (id.to_owned(), bytes.to_vec())
}

/// Forgets the item's files, once a test is done with them.
fn forget_files(item: &CipherId) {
    stand_in::clear(item);
    drop(std::fs::remove_dir_all(Path::new(&CONFIG.attachments_folder()).join(item.as_ref())));
}

fn refusal(result: JsonResult) -> Result<Value, String> {
    result.map(Json::into_inner).map_err(|e| e.message().to_owned())
}

/// A file uploaded in one request (the legacy way): its row's id.
async fn upload_legacy(who: &User, item: &CipherId, bytes: &[u8], pool: &DbPool) -> Result<String, String> {
    let conn = pool.get().await.unwrap();
    let headers = headers(who, &conn).await;
    let before: HashSet<String> = Attachment::find_by_cipher(item, &conn).await.into_iter().map(|a| a.id.0).collect();
    let (data, sent) = form(bytes, "old:file-name", Some("old:file-key"));
    let answered = refusal(post_attachment(item.clone(), data, headers, conn, nt()).await);
    drop(std::fs::remove_file(sent));
    answered?;
    let conn = pool.get().await.unwrap();
    let rows = Attachment::find_by_cipher(item, &conn).await;
    Ok(rows.into_iter().map(|a| a.id.0).find(|id| !before.contains(id)).expect("the new file's row"))
}

/// The row a v2 upload asks for first: its id.
async fn ask_for_row(who: &User, item: &CipherId, size: usize, pool: &DbPool) -> Result<AttachmentId, String> {
    let conn = pool.get().await.unwrap();
    let headers = headers(who, &conn).await;
    let data = serde_json::from_value(json!({
        "key": "new:file-key", "fileName": "new:file-name", "fileSize": size,
    }))
    .unwrap();
    let answer = refusal(post_attachment_v2(item.clone(), Json(data), headers, conn, nt()).await)?;
    Ok(AttachmentId(answer["attachmentId"].as_str().unwrap().to_owned()))
}

/// The second request of a v2 upload: the file.
async fn upload_v2(who: &User, item: &CipherId, id: &AttachmentId, bytes: &[u8], pool: &DbPool) -> Result<(), String> {
    let conn = pool.get().await.unwrap();
    let headers = headers(who, &conn).await;
    let (data, sent) = form(bytes, "new:file-name", None);
    let answered = answer(post_attachment_v2_data(item.clone(), id.clone(), data, headers, conn, nt()).await);
    drop(std::fs::remove_file(sent));
    answered
}

/// The old way to move a file into an organization: a new file, encrypted
/// with the organization's key, in place of the old one.
async fn share(who: &User, item: &CipherId, old: &str, bytes: &[u8], pool: &DbPool) -> Result<Value, String> {
    let conn = pool.get().await.unwrap();
    let headers = headers(who, &conn).await;
    let (data, sent) = form(bytes, "shared:file-name", Some("shared:file-key"));
    let id = AttachmentId(old.to_owned());
    let answered = refusal(post_attachment_share(item.clone(), id, data, headers, conn, nt()).await);
    drop(std::fs::remove_file(sent));
    answered
}

/// The file's rows: its id, name, size, and key.
async fn rows_of(item: &CipherId, conn: &DbConn) -> Vec<(String, String, i64, Option<String>)> {
    let mut rows: Vec<_> = Attachment::find_by_cipher(item, conn)
        .await
        .into_iter()
        .map(|a| (a.id.0, a.file_name, a.file_size, a.akey))
        .collect();
    rows.sort();
    rows
}

/// Acme's item in Team, a shared folder where Mia can do anything.
async fn shared_item(mia: &Mia, conn: &DbConn) -> (Cipher, Collection) {
    let team = Collection::new(mia.acme.uuid.clone(), "old:team".to_owned(), None);
    team.save(conn).await.unwrap();
    keykeeper_folder_permissions::save_user(&mia.user.uuid, &team.uuid, &Grid::ALL, conn).await.unwrap();
    CollectionCipher::save(&mia.shared.uuid, &team.uuid, conn).await.unwrap();
    (mia.shared.clone(), team)
}

// ---- Moving a file into an organization the old way (`/share`)

/// Problem 1, as it was found: the share deleted the old file, its row and
/// what's in it, before it wrote the new one, so a new file that couldn't be
/// written, or a database that couldn't save the new row, lost the file for
/// good. Now the new file is written first, under its own name, and the rows
/// change in one transaction: storage that fails at any step leaves the old
/// file and its row as they were. The old file is deleted last; if that
/// fails, the share is saved, and what's left is an extra file no row names.
async fn a_share_refused_at_any_step_keeps_the_file(pool: DbPool) {
    const OLD: &[u8] = b"old: the statement, under her key";
    const NEW: &[u8] = b"shared: the statement, under the organization's key";
    crate::auth::signing_key_for_tests();
    let conn = pool.get().await.unwrap();
    let mia = mia("share-step", &conn).await;
    let card = mia.card.uuid.clone();
    let old = upload_legacy(&mia.user, &card, OLD, &pool).await.unwrap();
    assert_eq!(files_of(&card), vec![file(&old, OLD)]);

    // The new file can't be written, at all or past its first half.
    for answer in [Answer::Fails, Answer::FailsPartway] {
        let before = conn.every_row().await;
        stand_in::set(&card, Step::Write, answer.clone());
        let refused = share(&mia.user, &card, &old, NEW, &pool).await;
        stand_in::clear(&card);
        assert!(refused.is_err(), "{answer:?}: {refused:?}");
        same(&before, &conn.every_row().await, &format!("a share whose new file fails: {answer:?}"));
        assert_eq!(files_of(&card), vec![file(&old, OLD)], "{answer:?}");
    }

    // The database can't save the new row.
    let before = conn.every_row().await;
    let undo = fail("INSERT ON attachments", "NEW.file_name = 'shared:file-name'", &conn).await;
    let refused = share(&mia.user, &card, &old, NEW, &pool).await;
    conn.run(move |conn| conn.batch_execute(&undo)).await.unwrap();
    assert!(refused.is_err(), "{refused:?}");
    same(&before, &conn.every_row().await, "a share whose new row can't be saved");
    assert_eq!(files_of(&card), vec![file(&old, OLD)]);

    // Saved, and then the old file can't be deleted: an extra file no row
    // names, and the new one, which its row names.
    stand_in::set(&card, Step::Delete, Answer::Fails);
    share(&mia.user, &card, &old, NEW, &pool).await.unwrap();
    stand_in::clear(&card);
    let rows = rows_of(&card, &conn).await;
    assert_eq!(rows.len(), 1);
    let (new, name, size, key) = rows[0].clone();
    assert_eq!(
        (name.as_str(), size, key.as_deref()),
        ("shared:file-name", i64::try_from(NEW.len()).unwrap(), Some("shared:file-key"))
    );
    let mut both = vec![file(&old, OLD), file(&new, NEW)];
    both.sort();
    assert_eq!(files_of(&card), both);

    // A good share: the new file, its row, and nothing of the old one.
    let again = share(&mia.user, &card, &new, NEW, &pool).await.unwrap();
    let rows = rows_of(&card, &conn).await;
    assert_eq!(rows.len(), 1);
    let newest = rows[0].0.clone();
    assert_eq!(again["attachments"][0]["id"], json!(newest));
    assert_eq!(files_of(&card).into_iter().filter(|(id, _)| id != &old).collect::<Vec<_>>(), vec![file(&newest, NEW)]);
    forget_files(&card);
}

crate::on_each_database!(a_share_refused_at_any_step, 2, a_share_refused_at_any_step_keeps_the_file);

// ---- Uploads

/// Problem 2, as it was found, for a file in two requests (v2): the row the
/// first saved stayed when the second was refused or failed, listed on the
/// item, opening nothing, and counting toward storage. Here the file can't
/// be written (at all, or past its first half), and Mia lost write access to
/// the item between the two requests. Now each deletes the row, and any part
/// of the file written.
async fn a_refused_v2_upload_leaves_no_row_without_its_file(pool: DbPool) {
    const BYTES: &[u8] = b"new: the contract";
    crate::auth::signing_key_for_tests();
    let conn = pool.get().await.unwrap();
    let mia = mia("v2-step", &conn).await;
    let (item, team) = shared_item(&mia, &conn).await;
    let before = rows_of(&item.uuid, &conn).await;

    for answer in [Answer::Fails, Answer::FailsPartway] {
        let id = ask_for_row(&mia.user, &item.uuid, BYTES.len(), &pool).await.unwrap();
        stand_in::set(&item.uuid, Step::Write, answer.clone());
        let refused = upload_v2(&mia.user, &item.uuid, &id, BYTES, &pool).await;
        stand_in::clear(&item.uuid);
        assert!(refused.is_err(), "{answer:?}");
        assert_eq!(rows_of(&item.uuid, &conn).await, before, "{answer:?}: no row is left");
        assert_eq!(files_of(&item.uuid), Vec::new(), "{answer:?}: nothing of the file is left");
    }

    // Her write access goes between the two requests.
    let id = ask_for_row(&mia.user, &item.uuid, BYTES.len(), &pool).await.unwrap();
    keykeeper_folder_permissions::save_user(&mia.user.uuid, &team.uuid, &Grid::NONE, &conn).await.unwrap();
    let refused = upload_v2(&mia.user, &item.uuid, &id, BYTES, &pool).await;
    assert_eq!(refused, Err("Cipher is not write accessible".to_owned()));
    assert_eq!(rows_of(&item.uuid, &conn).await, before, "no row is left");
    assert_eq!(files_of(&item.uuid), Vec::new());
    forget_files(&item.uuid);
}

crate::on_each_database!(a_refused_v2_upload, 2, a_refused_v2_upload_leaves_no_row_without_its_file);

/// Problem 2 for a file in one request (legacy): the row was saved before
/// the file was written, so a file that couldn't be written left its row.
/// Now the file is written first, and a row that can't be saved takes the
/// file with it.
async fn a_refused_legacy_upload_leaves_nothing(pool: DbPool) {
    const BYTES: &[u8] = b"old: the receipt";
    crate::auth::signing_key_for_tests();
    let conn = pool.get().await.unwrap();
    let mia = mia("legacy-step", &conn).await;
    let card = mia.card.uuid.clone();

    for answer in [Answer::Fails, Answer::FailsPartway] {
        let before = conn.every_row().await;
        stand_in::set(&card, Step::Write, answer.clone());
        let refused = upload_legacy(&mia.user, &card, BYTES, &pool).await;
        stand_in::clear(&card);
        assert!(refused.is_err(), "{answer:?}");
        same(&before, &conn.every_row().await, &format!("an upload whose file fails: {answer:?}"));
        assert_eq!(files_of(&card), Vec::new(), "{answer:?}");
    }

    let before = conn.every_row().await;
    let undo = fail("INSERT ON attachments", "NEW.file_name = 'old:file-name'", &conn).await;
    let refused = upload_legacy(&mia.user, &card, BYTES, &pool).await;
    conn.run(move |conn| conn.batch_execute(&undo)).await.unwrap();
    assert!(refused.is_err());
    same(&before, &conn.every_row().await, "an upload whose row can't be saved");
    assert_eq!(files_of(&card), Vec::new(), "its file is deleted");

    let id = upload_legacy(&mia.user, &card, BYTES, &pool).await.unwrap();
    assert_eq!(files_of(&card), vec![file(&id, BYTES)]);
    forget_files(&card);
}

crate::on_each_database!(a_refused_legacy_upload, 2, a_refused_legacy_upload_leaves_nothing);

/// Something else that happens while a file is being written: `what`, on a
/// connection of its own.
fn meanwhile<F, Fut>(pool: &DbPool, what: F) -> Answer
where
    F: Fn(DbConn) -> Fut + std::marker::Send + Sync + 'static,
    Fut: Future<Output = ()> + std::marker::Send + 'static,
{
    let (pool, what) = (pool.clone(), Arc::new(what));
    Answer::After(Arc::new(move || {
        let (pool, what) = (pool.clone(), Arc::clone(&what));
        Box::pin(async move { what(pool.get().await.unwrap()).await })
    }))
}

/// A delete of a file through its route, as the apps send it.
async fn delete(who: &UserId, item: &CipherId, id: &AttachmentId, conn: DbConn) -> Result<Value, String> {
    let user = User::find_by_uuid(who, &conn).await.unwrap();
    let headers = headers(&user, &conn).await;
    refusal(delete_attachment(item.clone(), id.clone(), headers, conn, nt()).await)
}

/// The rows of a share change only if the old file is still the item's, and
/// only from a session that hasn't ended: her password changed on another
/// device, or her other request deleting the old file, while the new file is
/// being written, refuses the share, and the new file goes.
async fn a_share_whose_old_file_changes_meanwhile_saves_nothing(pool: DbPool) {
    const OLD: &[u8] = b"old: the statement, under her key";
    const NEW: &[u8] = b"shared: the statement, under the organization's key";
    crate::auth::signing_key_for_tests();
    let conn = pool.get().await.unwrap();
    let mia = mia("share-meanwhile", &conn).await;
    let card = mia.card.uuid.clone();
    let old = upload_legacy(&mia.user, &card, OLD, &pool).await.unwrap();

    let before = conn.every_row().await;
    let user = mia.user.uuid.clone();
    stand_in::set(
        &card,
        Step::Write,
        meanwhile(&pool, move |conn| {
            let user = user.clone();
            async move {
                conn.run(move |conn| {
                    diesel::update(users::table.filter(users::uuid.eq(user)))
                        .set(users::security_stamp.eq("changed elsewhere"))
                        .execute(conn)
                })
                .await
                .unwrap();
            }
        }),
    );
    let refused = share(&mia.user, &card, &old, NEW, &pool).await;
    stand_in::clear(&card);
    assert_eq!(refused, Err(SESSION_ENDED.to_owned()));
    assert_eq!(changed(&before, &conn.every_row().await), vec!["users".to_owned()], "only her stamp changed");
    assert_eq!(files_of(&card), vec![file(&old, OLD)]);

    let (user, gone) = (mia.user.uuid.clone(), AttachmentId(old.clone()));
    let item = card.clone();
    stand_in::set(
        &card,
        Step::Write,
        meanwhile(&pool, move |conn| {
            let (user, item, gone) = (user.clone(), item.clone(), gone.clone());
            async move {
                delete(&user, &item, &gone, conn).await.unwrap();
            }
        }),
    );
    let refused = share(&mia.user, &card, &old, NEW, &pool).await;
    stand_in::clear(&card);
    assert_eq!(refused, Err(ITEM_CHANGED_MEANWHILE.to_owned()));
    assert_eq!(rows_of(&card, &conn).await, Vec::new(), "her delete went through, and the share didn't");
    assert_eq!(files_of(&card), Vec::new());
    forget_files(&card);
}

crate::on_each_database!(
    a_share_whose_old_file_changes_meanwhile,
    3,
    a_share_whose_old_file_changes_meanwhile_saves_nothing
);

/// A v2 file's upload is only for a file whose upload hasn't finished, from
/// whoever asked for its row: another person's is refused and leaves it
/// waiting, a second upload of a file that's there is refused and leaves the
/// file, and the row stops waiting once its file is written. After a refused
/// one, the apps' own clean-up, a delete of the row, is answered as done, as
/// a delete of any other file there isn't.
async fn a_v2_upload_is_its_askers_and_happens_once(pool: DbPool) {
    const BYTES: &[u8] = b"new: the contract";
    crate::auth::signing_key_for_tests();
    let conn = pool.get().await.unwrap();
    let mia = mia("v2-once", &conn).await;
    let (item, team) = shared_item(&mia, &conn).await;
    let zoe = User::find_by_mail(&format!("zoe-{}@example.test", mia.who), &conn).await.unwrap();
    join(&zoe, &mia.acme, MembershipType::User, &conn).await;
    keykeeper_folder_permissions::save_user(&zoe.uuid, &team.uuid, &Grid::ALL, &conn).await.unwrap();

    let id = ask_for_row(&mia.user, &item.uuid, BYTES.len(), &pool).await.unwrap();
    let waiting = Attachment::upload_of(&id, &conn).await.unwrap().expect("the row waits for its file");
    assert_eq!((waiting.user_uuid.clone(), waiting.cancelled_at), (mia.user.uuid.clone(), None));
    assert_eq!(upload_v2(&zoe, &item.uuid, &id, BYTES, &pool).await, Err(NOT_YOUR_UPLOAD.to_owned()));
    assert_eq!(Attachment::upload_of(&id, &conn).await.unwrap(), Some(waiting), "still waiting");
    assert_eq!(files_of(&item.uuid), Vec::new());

    upload_v2(&mia.user, &item.uuid, &id, BYTES, &pool).await.unwrap();
    assert_eq!(files_of(&item.uuid), vec![file(&id, BYTES)]);
    assert_eq!(Attachment::upload_of(&id, &conn).await.unwrap(), None, "done waiting");
    assert!(Attachment::find_by_id(&id, &conn).await.is_some());
    let other = b"new: something else";
    assert_eq!(upload_v2(&mia.user, &item.uuid, &id, other, &pool).await, Err(UPLOADED_ALREADY.to_owned()));
    assert_eq!(files_of(&item.uuid), vec![file(&id, BYTES)], "the file isn't written over");

    let refused = ask_for_row(&mia.user, &item.uuid, BYTES.len(), &pool).await.unwrap();
    stand_in::set(&item.uuid, Step::Write, Answer::Fails);
    assert!(upload_v2(&mia.user, &item.uuid, &refused, BYTES, &pool).await.is_err());
    stand_in::clear(&item.uuid);
    assert!(Attachment::find_by_id(&refused, &conn).await.is_none());
    assert!(Attachment::upload_of(&refused, &conn).await.unwrap().unwrap().cancelled_at.is_some());
    let cleaned = delete(&mia.user.uuid, &item.uuid, &refused, pool.get().await.unwrap()).await.unwrap();
    assert_eq!(cleaned["cipher"]["id"], json!(item.uuid), "answered as a delete is");
    let never = AttachmentId("never-there".to_owned());
    let unknown = delete(&mia.user.uuid, &item.uuid, &never, pool.get().await.unwrap()).await;
    assert_eq!(unknown, Err("Attachment doesn't exist".to_owned()));
    let again = upload_v2(&mia.user, &item.uuid, &refused, BYTES, &pool).await;
    assert_eq!(again, Err("Attachment doesn't exist".to_owned()));
    assert_eq!(files_of(&item.uuid), vec![file(&id, BYTES)]);
    forget_files(&item.uuid);
}

crate::on_each_database!(a_v2_upload_is_its_askers, 2, a_v2_upload_is_its_askers_and_happens_once);

/// The row stops waiting for its file only if it's still there once the
/// file is written: deleted meanwhile, by its asker's other request or by
/// the daily job, the upload is refused and the file it wrote goes. A
/// database that can't save the upload's end refuses it too, and the row
/// and the file go.
async fn a_v2_upload_whose_row_goes_meanwhile_keeps_nothing(pool: DbPool) {
    const BYTES: &[u8] = b"new: the contract";
    crate::auth::signing_key_for_tests();
    let conn = pool.get().await.unwrap();
    let mia = mia("v2-meanwhile", &conn).await;
    let (item, _) = shared_item(&mia, &conn).await;
    let before = rows_of(&item.uuid, &conn).await;

    // Her other request deletes it.
    let id = ask_for_row(&mia.user, &item.uuid, BYTES.len(), &pool).await.unwrap();
    let (user, of, gone) = (mia.user.uuid.clone(), item.uuid.clone(), id.clone());
    stand_in::set(
        &item.uuid,
        Step::Write,
        meanwhile(&pool, move |conn| {
            let (user, of, gone) = (user.clone(), of.clone(), gone.clone());
            async move {
                delete(&user, &of, &gone, conn).await.unwrap();
            }
        }),
    );
    let refused = upload_v2(&mia.user, &item.uuid, &id, BYTES, &pool).await;
    stand_in::clear(&item.uuid);
    assert_eq!(refused, Err(DELETED_MEANWHILE.to_owned()));
    assert_eq!(rows_of(&item.uuid, &conn).await, before);
    assert_eq!(files_of(&item.uuid), Vec::new());

    // The daily job, a day later, while the file is being written.
    let id = ask_for_row(&mia.user, &item.uuid, BYTES.len(), &pool).await.unwrap();
    stand_in::set(
        &item.uuid,
        Step::Write,
        meanwhile(&pool, |conn| {
            let a_day_later = Utc::now().naive_utc() + TimeDelta::days(2);
            async move {
                assert_eq!(sweep(a_day_later, &conn).await.unwrap().deleted, 1);
            }
        }),
    );
    let refused = upload_v2(&mia.user, &item.uuid, &id, BYTES, &pool).await;
    stand_in::clear(&item.uuid);
    assert_eq!(refused, Err(DELETED_MEANWHILE.to_owned()));
    assert_eq!(rows_of(&item.uuid, &conn).await, before);
    assert_eq!(files_of(&item.uuid), Vec::new());

    // The file fails partway, and the database can't delete the row then:
    // the row waits, with nothing of the file, and the daily job deletes it.
    let id = ask_for_row(&mia.user, &item.uuid, BYTES.len(), &pool).await.unwrap();
    let undo = fail("UPDATE ON attachment_uploads", "NEW.cancelled_at IS NOT NULL", &conn).await;
    stand_in::set(&item.uuid, Step::Write, Answer::FailsPartway);
    let refused = upload_v2(&mia.user, &item.uuid, &id, BYTES, &pool).await;
    stand_in::clear(&item.uuid);
    conn.run(move |conn| conn.batch_execute(&undo)).await.unwrap();
    assert!(refused.is_err());
    assert_eq!(files_of(&item.uuid), Vec::new(), "nothing of the file is left");
    assert!(Attachment::upload_of(&id, &conn).await.unwrap().is_some_and(|u| u.cancelled_at.is_none()));
    let a_day_later = Utc::now().naive_utc() + TimeDelta::days(2);
    assert_eq!(sweep(a_day_later, &conn).await.unwrap().deleted, 1);
    assert_eq!(rows_of(&item.uuid, &conn).await, before);

    // The database can't save that the upload is done.
    let id = ask_for_row(&mia.user, &item.uuid, BYTES.len(), &pool).await.unwrap();
    let undo = fail("DELETE ON attachment_uploads", "OLD.cancelled_at IS NULL", &conn).await;
    let refused = upload_v2(&mia.user, &item.uuid, &id, BYTES, &pool).await;
    conn.run(move |conn| conn.batch_execute(&undo)).await.unwrap();
    assert!(refused.is_err());
    assert_eq!(rows_of(&item.uuid, &conn).await, before);
    assert_eq!(files_of(&item.uuid), Vec::new());
    assert!(Attachment::upload_of(&id, &conn).await.unwrap().unwrap().cancelled_at.is_some());
    forget_files(&item.uuid);
}

crate::on_each_database!(a_v2_upload_whose_row_goes_meanwhile, 3, a_v2_upload_whose_row_goes_meanwhile_keeps_nothing);

// ---- The daily job

/// Makes these files' uploads begin `ago` before now.
async fn began(ids: &[&AttachmentId], ago: TimeDelta, conn: &DbConn) {
    let ids: Vec<AttachmentId> = ids.iter().map(|id| (*id).clone()).collect();
    let at = Utc::now().naive_utc() - ago;
    conn.run(move |conn| {
        diesel::update(attachment_uploads::table.filter(attachment_uploads::attachment_id.eq_any(ids)))
            .set(attachment_uploads::created_at.eq(at))
            .execute(conn)
    })
    .await
    .unwrap();
}

/// The notes of files waiting for their upload: each id, and whether it was
/// cancelled.
async fn notes(conn: &DbConn) -> Vec<(String, bool)> {
    let mut notes: Vec<(String, bool)> = conn
        .run(|conn| {
            attachment_uploads::table
                .select((attachment_uploads::attachment_id, attachment_uploads::cancelled_at))
                .load::<(String, Option<NaiveDateTime>)>(conn)
        })
        .await
        .unwrap()
        .into_iter()
        .map(|(id, cancelled)| (id, cancelled.is_some()))
        .collect();
    notes.sort();
    notes
}

/// The daily job deletes the row of a file whose upload began more than a
/// day ago and whose file isn't there. It keeps one whose file is there (its
/// upload finished, and only the note of it stayed), and a younger one. With
/// storage that can't be reached, it deletes nothing. It forgets
/// cancellations a day old and notes of rows deleted otherwise, and never
/// looks at a file whose upload finished.
async fn the_daily_job_deletes_only_rows_whose_file_never_came(pool: DbPool) {
    const BYTES: &[u8] = b"new: the contract";
    crate::auth::signing_key_for_tests();
    let conn = pool.get().await.unwrap();
    let mia = mia("job", &conn).await;
    let (item, _) = shared_item(&mia, &conn).await;
    let ask = async || ask_for_row(&mia.user, &item.uuid, BYTES.len(), &pool).await.unwrap();

    let finished = ask().await;
    upload_v2(&mia.user, &item.uuid, &finished, BYTES, &pool).await.unwrap();
    let there = ask().await;
    let operator = CONFIG.opendal_operator_for_path_type(&crate::config::PathType::Attachments).unwrap();
    operator.write(&format!("{}/{there}", item.uuid), BYTES.to_vec()).await.unwrap();
    let never = ask().await;
    let young = ask().await;
    let cancelled = ask().await;
    stand_in::set(&item.uuid, Step::Write, Answer::Fails);
    assert!(upload_v2(&mia.user, &item.uuid, &cancelled, BYTES, &pool).await.is_err());
    stand_in::clear(&item.uuid);
    let deleted = ask().await;
    delete(&mia.user.uuid, &item.uuid, &deleted, pool.get().await.unwrap()).await.unwrap();
    began(&[&there, &never, &cancelled, &deleted], TimeDelta::hours(25), &conn).await;
    began(&[&young], TimeDelta::hours(23), &conn).await;
    let now = Utc::now().naive_utc();

    // Storage that can't be reached: no row is deleted.
    let before = conn.every_row().await;
    stand_in::set(&item.uuid, Step::Look, Answer::Fails);
    assert!(sweep(now, &conn).await.is_err());
    stand_in::clear(&item.uuid);
    assert_eq!(conn.every_row().await["attachments"], before["attachments"], "no row is deleted");

    // A good run.
    let swept = sweep(now, &conn).await.unwrap();
    assert_eq!((swept.deleted, swept.kept), (1, 1));
    let mut rows: Vec<String> = rows_of(&item.uuid, &conn).await.into_iter().map(|r| r.0).collect();
    rows.retain(|id| id != &format!("{}-shared", mia.who));
    let mut kept = vec![finished.to_string(), there.to_string(), young.to_string()];
    kept.sort();
    assert_eq!(rows, kept, "{never} goes, and only it");
    assert_eq!(notes(&conn).await, vec![(young.to_string(), false)]);
    let mut files = vec![file(&finished, BYTES), file(&there, BYTES)];
    files.sort();
    assert_eq!(files_of(&item.uuid), files);

    // Nothing more to do now; a day later, the younger one goes too.
    assert_eq!(sweep(now, &conn).await.unwrap(), Swept::default());
    let later = sweep(now + TimeDelta::days(1), &conn).await.unwrap();
    assert_eq!((later.deleted, later.kept), (1, 0));
    assert_eq!(notes(&conn).await, Vec::new());
    forget_files(&item.uuid);
}

crate::on_each_database!(the_daily_job, 2, the_daily_job_deletes_only_rows_whose_file_never_came);

// ---- Links from an item to another organization's shared folder

/// Problem 4: a refused move into an organization used to leave a personal
/// item linked to the shared folder it was moving into. Moved into another
/// organization later, the link showed it to anyone in both organizations
/// who reaches that folder. The migration of 2026-12-02 deletes every link
/// from an item to a shared folder of anything but the item's own
/// organization, and nothing else: here, a personal item's link and an
/// organization item's link to another's folder go, and every other row of
/// the database stays as it was.
async fn the_migration_deletes_links_to_another_organizations_folder(pool: DbPool) {
    crate::auth::signing_key_for_tests();
    let conn = pool.get().await.unwrap();
    let mia = mia("links", &conn).await;
    // Keykeeper: Kin's quantum-safe key (for her legacy contact) is in a
    // column a later migration adds, which running them again drops: this
    // is of the links alone.
    let mut kin = User::find_by_mail(&format!("kin-{}@example.test", mia.who), &conn).await.unwrap();
    let read = Credentials::of(&kin);
    kin.keykeeper_kem_public_key = None;
    kin.save_from(&read, &conn).await.unwrap();
    let (_, team) = shared_item(&mia, &conn).await;
    // Beta, where Mia moved her bank login after a refused move into Acme's
    // Team, and Zoe, in both, who reaches Team but nothing of Beta's.
    let beta = Organization::find_by_uuid(&mia.in_beta.org_uuid, &conn).await.unwrap();
    let zoe = User::find_by_mail(&format!("zoe-{}@example.test", mia.who), &conn).await.unwrap();
    join(&zoe, &mia.acme, MembershipType::User, &conn).await;
    keykeeper_folder_permissions::save_user(&zoe.uuid, &team.uuid, &Grid::ALL, &conn).await.unwrap();
    let beta_team = Collection::new(beta.uuid.clone(), "old:beta-team".to_owned(), None);
    beta_team.save(&conn).await.unwrap();
    let mut moved = Cipher::find_by_uuid(&mia.bank.uuid, &conn).await.unwrap();
    moved.user_uuid = None;
    moved.organization_uuid = Some(beta.uuid.clone());
    moved.save(&conn).await.unwrap();
    CollectionCipher::save(&moved.uuid, &beta_team.uuid, &conn).await.unwrap();
    // The links a refused move left: the bank login's, from before it moved,
    // and the card's, still personal.
    for item in [&moved.uuid, &mia.card.uuid] {
        let (item, team) = (item.clone(), team.uuid.clone());
        conn.run(move |conn| {
            diesel::insert_into(ciphers_collections::table)
                .values((ciphers_collections::cipher_uuid.eq(item), ciphers_collections::collection_uuid.eq(team)))
                .execute(conn)
        })
        .await
        .unwrap();
    }
    let seen_by_zoe = async |conn: &DbConn| -> Vec<CipherId> {
        let mut seen: Vec<CipherId> =
            Cipher::find_by_user_visible(&zoe.uuid, conn).await.into_iter().map(|c| c.uuid).collect();
        seen.sort_by_key(ToString::to_string);
        seen
    };
    assert!(seen_by_zoe(&conn).await.contains(&moved.uuid), "the stale link shows Zoe Beta's item");
    // The hybrid keys' migration (2026-12-15) comes after this one, so
    // running them again drops and adds those columns: the organizations
    // here have none, as before it, so only what this migration does shows.
    for org in [&mia.acme.uuid, &beta.uuid] {
        let mut org = Organization::find_by_uuid(org, &conn).await.unwrap();
        org.keykeeper_kem_public_key = None;
        org.save(&conn).await.unwrap();
    }

    let before = conn.every_row().await;
    conn.migrate_again_from("2026-12-02-000000").await;
    let after = conn.every_row().await;
    // Besides when the migration ran, and who made each item: undoing and
    // running again the later migrations, as this does, empties that record
    // (keykeeper_cipher_creators, made with work and personal accounts),
    // which a real server never undoes.
    let mut what_changed = changed(&before, &after);
    what_changed.retain(|table| table != "__diesel_schema_migrations" && table != "keykeeper_cipher_creators");
    assert_eq!(what_changed, vec!["ciphers_collections".to_owned()], "only links change");
    let gone: Vec<&String> =
        before["ciphers_collections"].iter().filter(|r| !after["ciphers_collections"].contains(r)).collect();
    assert_eq!(gone.len(), 2, "the two stale links: {gone:?}");
    for row in &gone {
        assert!(row.contains(team.uuid.as_ref()), "{row}");
        assert!(row.contains(moved.uuid.as_ref()) || row.contains(mia.card.uuid.as_ref()), "{row}");
    }
    assert!(!seen_by_zoe(&conn).await.contains(&moved.uuid), "Zoe doesn't see Beta's item");
    // Acme's item stays in Team, and Beta's in Beta's.
    let links: Vec<(CipherId, CollectionId)> = {
        let mut links = conn
            .run(|conn| {
                ciphers_collections::table
                    .select((ciphers_collections::cipher_uuid, ciphers_collections::collection_uuid))
                    .load::<(CipherId, CollectionId)>(conn)
            })
            .await
            .unwrap();
        links.sort_by_key(|(c, f)| (c.to_string(), f.to_string()));
        links
    };
    let mut kept = vec![(mia.shared.uuid.clone(), team.uuid.clone()), (moved.uuid.clone(), beta_team.uuid.clone())];
    kept.sort_by_key(|(c, f)| (c.to_string(), f.to_string()));
    assert_eq!(links, kept);
}

crate::on_each_database!(stale_links, 1, the_migration_deletes_links_to_another_organizations_folder);
