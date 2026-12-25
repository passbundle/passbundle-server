// Keykeeper: every other save of an item, saved whole or not at all
// (`save_items`): an edit, a new item, a new item through /ciphers/create,
// a move into an organization, and several moved at once. What each should
// leave alone is compared as every row of the database, whole. See
// DESIGN.md, "Saving an item: everything or nothing".

use super::{
    super::super::ciphers::{
        CipherData, ShareCipherData, ShareSelectedCipherData, post_ciphers_create, share_cipher_by_uuid, share_selected,
    },
    *,
};
use crate::{api::ApiResult, db::models::keykeeper_folder_permissions::collections_of};

const SAVE_FAILED: &str = "Error saving cipher";
const TOO_LARGE: &str = "This item is too large to save. Items can be up to 512 KB, not counting attachments.";

/// Changes what's at a path in a request, as `put` does, or replaces an entry
/// of a list in place.
fn change(data: &mut Value, at: &str, value: Value) {
    match data.pointer_mut(at) {
        Some(old) if !value.is_null() => *old = value,
        _ => put(data, at, value),
    }
}

fn answered<T>(result: ApiResult<T>) -> Result<(), String> {
    result.map(drop).map_err(|e| e.message().to_owned())
}

/// Someone who can't see a login's password can't change its websites, by
/// an edit or by a bulk move into the shared folders it's in already
/// (`PUT /ciphers/share`), since autofill sends the password where they
/// point: the login stays as it was. Someone who can see it changes them
/// either way.
#[rocket::async_test]
async fn a_bulk_move_never_changes_the_websites_of_a_login_whose_password_they_cant_see() {
    const NO_WEBSITES: &str = "You can't see this item's passwords, so you can't change its websites.";
    let conn = DbPool::for_test().await;
    let family = organization("Rivera family", &conn).await;
    let parent = person("parent-websites", &conn).await;
    join(&parent, &family, MembershipType::User, &conn).await;
    let kid = person("kid-websites", &conn).await;
    join(&kid, &family, MembershipType::User, &conn).await;
    let shared = Collection::new(family.uuid.clone(), "2.shared-folder".to_owned(), None);
    shared.save(&conn).await.unwrap();
    // Can edit, and Can edit except passwords.
    keykeeper_folder_permissions::save_user(&parent.uuid, &shared.uuid, &Grid::preset(false, false, false), &conn)
        .await
        .unwrap();
    keykeeper_folder_permissions::save_user(&kid.uuid, &shared.uuid, &Grid::preset(false, true, false), &conn)
        .await
        .unwrap();

    let mut bank = Cipher::new(1, "2.family-bank".to_owned());
    bank.organization_uuid = Some(family.uuid.clone());
    bank.data = json!({"uris": [{"uri": "2.https://bank.example"}], "password": "2.hidden-password"}).to_string();
    CipherVersion::save_item(&mut bank, History::Saved, &parent.uuid, &conn).await.unwrap();
    CollectionCipher::save(&bank.uuid, &shared.uuid, &conn).await.unwrap();
    let stored = Cipher::find_by_uuid(&bank.uuid, &conn).await.unwrap().data;

    let pointed_at = |uri: &str, by: &User| {
        json!({
            "id": bank.uuid,
            "type": 1,
            "encryptedFor": by.uuid,
            "organizationId": family.uuid,
            "name": "2.family-bank",
            "login": {"uris": [{"uri": uri}], "password": "2.hidden-password"},
        })
    };
    let mut copy = Cipher::find_by_uuid(&bank.uuid, &conn).await.unwrap();
    let edited = update_cipher_from_data(
        &mut copy,
        serde_json::from_value(pointed_at("2.https://elsewhere.example", &kid)).unwrap(),
        &headers(&kid, &conn).await,
        None,
        &conn,
        &nt(),
        UpdateType::SyncCipherUpdate,
        ItemSave::Edit,
    )
    .await;
    assert_eq!(answered(edited), Err(NO_WEBSITES.to_owned()));

    let bulk = |uri: &str, by: &User| -> ShareSelectedCipherData {
        serde_json::from_value(json!({"ciphers": [pointed_at(uri, by)], "collectionIds": [shared.uuid]})).unwrap()
    };
    let moved =
        share_selected(bulk("2.https://elsewhere.example", &kid), &headers(&kid, &conn).await, &conn, &nt()).await;
    assert_eq!(answered(moved), Err(NO_WEBSITES.to_owned()));
    assert_eq!(Cipher::find_by_uuid(&bank.uuid, &conn).await.unwrap().data, stored, "the login is as it was");

    let moved =
        share_selected(bulk("2.https://bank.example/new", &parent), &headers(&parent, &conn).await, &conn, &nt()).await;
    assert_eq!(answered(moved), Ok(()));
    assert_ne!(Cipher::find_by_uuid(&bank.uuid, &conn).await.unwrap().data, stored);
}

/// The websites lock goes by the stored item's type: a login sent as a
/// secure note, carrying other websites, is refused as the login is, by an
/// edit and by a bulk move, and the login stays as it was.
#[rocket::async_test]
async fn a_login_sent_as_another_type_still_keeps_its_websites() {
    const NO_WEBSITES: &str = "You can't see this item's passwords, so you can't change its websites.";
    let conn = DbPool::for_test().await;
    let family = organization("Rivera family", &conn).await;
    let parent = person("parent-type", &conn).await;
    join(&parent, &family, MembershipType::User, &conn).await;
    let kid = person("kid-type", &conn).await;
    join(&kid, &family, MembershipType::User, &conn).await;
    let shared = Collection::new(family.uuid.clone(), "2.shared-folder".to_owned(), None);
    shared.save(&conn).await.unwrap();
    keykeeper_folder_permissions::save_user(&kid.uuid, &shared.uuid, &Grid::preset(false, true, false), &conn)
        .await
        .unwrap();
    let mut bank = Cipher::new(1, "2.family-bank".to_owned());
    bank.organization_uuid = Some(family.uuid.clone());
    bank.data = json!({"uris": [{"uri": "2.https://bank.example"}], "password": "2.hidden-password"}).to_string();
    CipherVersion::save_item(&mut bank, History::Saved, &parent.uuid, &conn).await.unwrap();
    CollectionCipher::save(&bank.uuid, &shared.uuid, &conn).await.unwrap();
    let stored = Cipher::find_by_uuid(&bank.uuid, &conn).await.unwrap().data;

    let disguised = json!({
        "id": bank.uuid,
        "type": 2,
        "encryptedFor": kid.uuid,
        "organizationId": family.uuid,
        "name": "2.family-bank",
        "secureNote": {"uris": [{"uri": "2.https://attacker.example"}], "password": "2.hidden-password"},
    });
    let mut copy = Cipher::find_by_uuid(&bank.uuid, &conn).await.unwrap();
    let edited = update_cipher_from_data(
        &mut copy,
        serde_json::from_value(disguised.clone()).unwrap(),
        &headers(&kid, &conn).await,
        None,
        &conn,
        &nt(),
        UpdateType::SyncCipherUpdate,
        ItemSave::Edit,
    )
    .await;
    assert_eq!(answered(edited), Err(NO_WEBSITES.to_owned()));
    let bulk: ShareSelectedCipherData =
        serde_json::from_value(json!({"ciphers": [disguised], "collectionIds": [shared.uuid]})).unwrap();
    let moved = share_selected(bulk, &headers(&kid, &conn).await, &conn, &nt()).await;
    assert_eq!(answered(moved), Err(NO_WEBSITES.to_owned()));
    let after = Cipher::find_by_uuid(&bank.uuid, &conn).await.unwrap();
    assert_eq!((after.atype, after.data), (1, stored), "the login is as it was");
}

/// A key change puts every legacy contact who asked for access, or was
/// approved, back to confirmed first: the new key is wrapped for a confirmed
/// contact, never for one who could take over without a wait.
#[rocket::async_test]
async fn a_key_change_puts_an_approved_legacy_contact_back_to_confirmed() {
    let pool = DbPool::for_test_pool_of(2);
    let conn = pool.get().await.unwrap();
    let mia = mia("approved-contact", &conn).await;
    let mut approved =
        EmergencyAccess::find_by_uuid_and_grantor_uuid(&mia.legacy.uuid, &mia.user.uuid, &conn).await.unwrap();
    approved.status = EmergencyAccessStatus::RecoveryApproved as i32;
    approved.recovery_initiated_at = Some(Utc::now().naive_utc());
    approved.save(&conn).await.unwrap();

    assert_eq!(change_key(&mia, mia.key_change("new"), &pool).await, Ok(()));

    let after = EmergencyAccess::find_by_uuid_and_grantor_uuid(&mia.legacy.uuid, &mia.user.uuid, &conn).await.unwrap();
    assert_eq!(after.status, EmergencyAccessStatus::Confirmed as i32);
    assert_eq!(after.recovery_initiated_at, None);
    assert_eq!(after.key_encrypted, Some(mia.legacy_key("new")));
}

/// Keykeeper: a key change refused for its legacy contact's key (RSA,
/// here) is refused before anything changes: an approved contact stays
/// approved, with the key it had (DESIGN.md, "Legacy contacts", "On the
/// hybrid wrap").
#[rocket::async_test]
async fn a_key_change_refused_for_its_legacy_contacts_key_leaves_the_contact_as_it_was() {
    let pool = DbPool::for_test_pool_of(2);
    let conn = pool.get().await.unwrap();
    let mia = mia("refused-contact", &conn).await;
    let mut approved =
        EmergencyAccess::find_by_uuid_and_grantor_uuid(&mia.legacy.uuid, &mia.user.uuid, &conn).await.unwrap();
    approved.status = EmergencyAccessStatus::RecoveryApproved as i32;
    approved.recovery_initiated_at = Some(Utc::now().naive_utc());
    approved.save(&conn).await.unwrap();

    let mut data = mia.key_change("new");
    data["accountUnlockData"]["emergencyAccessUnlockData"][0]["keyEncrypted"] = json!("4.c29tZSBSU0Egd3JhcA==");
    assert_eq!(change_key(&mia, data, &pool).await, Err(crate::keykeeper_hybrid::RSA_WRAP.to_owned()));

    let after = EmergencyAccess::find_by_uuid_and_grantor_uuid(&mia.legacy.uuid, &mia.user.uuid, &conn).await.unwrap();
    assert_eq!(after.status, EmergencyAccessStatus::RecoveryApproved as i32);
    assert!(after.recovery_initiated_at.is_some());
    assert_eq!(after.key_encrypted.as_deref(), Some("old:legacy"));
}

/// A key change that's refused leaves a legacy contact's approval as it
/// was: its status, when they asked, and the key it holds. Refused by her
/// KDF settings, by an item that changed since her app read it, and by a
/// folder left out, each after every check before it passed.
#[rocket::async_test]
async fn a_refused_key_change_leaves_a_legacy_contacts_approval_as_it_was() {
    let pool = DbPool::for_test_pool_of(2);
    let conn = pool.get().await.unwrap();
    let mia = mia("refused-contact", &conn).await;
    let asked = Utc::now().naive_utc() - TimeDelta::days(3);
    let mut approved =
        EmergencyAccess::find_by_uuid_and_grantor_uuid(&mia.legacy.uuid, &mia.user.uuid, &conn).await.unwrap();
    approved.status = EmergencyAccessStatus::RecoveryApproved as i32;
    approved.recovery_initiated_at = Some(asked);
    approved.save(&conn).await.unwrap();
    let before = EmergencyAccess::find_by_uuid_and_grantor_uuid(&mia.legacy.uuid, &mia.user.uuid, &conn).await.unwrap();

    let stale = json!(format_date(&(mia.card.updated_at - TimeDelta::seconds(3))));
    for (at, value, refusal) in [
        (
            "/accountUnlockData/masterPasswordUnlockData/kdfIterations",
            json!(7),
            "Changing the kdf variant or email is not supported during key rotation",
        ),
        ("/accountData/ciphers/2/lastKnownRevisionDate", stale, STALE),
        ("/accountData/folders/2", Value::Null, "All existing folders must be included in the rotation"),
    ] {
        let mut data = mia.key_change("new");
        put(&mut data, at, value);
        assert_eq!(change_key(&mia, data, &pool).await, Err(refusal.to_owned()), "{at}");
        let after =
            EmergencyAccess::find_by_uuid_and_grantor_uuid(&mia.legacy.uuid, &mia.user.uuid, &conn).await.unwrap();
        assert_eq!(
            (after.status, after.recovery_initiated_at, after.key_encrypted),
            (before.status, before.recovery_initiated_at, before.key_encrypted.clone()),
            "{at}"
        );
    }
}

/// Mia, and two of Acme's shared folders: Team, where she can do anything,
/// and Viewing, where she can only look.
struct Movable {
    mia: Mia,
    team: Collection,
    viewing: Collection,
    /// Another organization's.
    elsewhere: Collection,
}

async fn movable(who: &str, conn: &DbConn) -> Movable {
    let mia = mia(who, conn).await;
    let team = Collection::new(mia.acme.uuid.clone(), "old:team".to_owned(), None);
    team.save(conn).await.unwrap();
    let viewing = Collection::new(mia.acme.uuid.clone(), "old:viewing".to_owned(), None);
    viewing.save(conn).await.unwrap();
    keykeeper_folder_permissions::save_user(&mia.user.uuid, &team.uuid, &Grid::ALL, conn).await.unwrap();
    let look = Grid {
        create: false,
        edit: false,
        delete: false,
        share: false,
        manage: false,
        ..Grid::ALL
    };
    keykeeper_folder_permissions::save_user(&mia.user.uuid, &viewing.uuid, &look, conn).await.unwrap();
    let other = organization("Other", conn).await;
    let elsewhere = Collection::new(other.uuid.clone(), "old:elsewhere".to_owned(), None);
    elsewhere.save(conn).await.unwrap();
    Movable {
        mia,
        team,
        viewing,
        elsewhere,
    }
}

impl Movable {
    /// One of her items as her web vault sends it moving into Acme, with
    /// what it saves marked `mark`: the bank login with new names and keys
    /// for its two files, in Travel, no longer a favorite, and archived; the
    /// note a favorite and out of the archive; the card archived.
    fn moving(&self, item: &Cipher, mark: &str) -> Value {
        let mia = &self.mia;
        let new = |what: &str| format!("{mark}:{what}");
        let part = match item.atype {
            1 => "login",
            2 => "secureNote",
            _ => "card",
        };
        let mut data = json!({
            "id": item.uuid,
            "type": item.atype,
            "encryptedFor": mia.user.uuid,
            "organizationId": mia.acme.uuid,
            "key": new("item-key"),
            "name": new("name"),
            "notes": new("notes"),
            "lastKnownRevisionDate": format_date(&item.updated_at),
        });
        data[part] = json!({"field": new("field")});
        if item.uuid == mia.bank.uuid {
            let (statement, photo) = (format!("{}-statement", mia.who), format!("{}-photo", mia.who));
            data["attachments2"] = json!({
                statement: {"fileName": new("statement"), "key": new("statement-key")},
                photo: {"fileName": new("photo"), "key": new("photo-key")},
            });
            data["folderId"] = json!(mia.travel.uuid);
            data["favorite"] = json!(false);
            data["archivedDate"] = json!("2026-12-01T10:00:00.000Z");
        } else if item.uuid == mia.note.uuid {
            data["favorite"] = json!(true);
        } else {
            data["archivedDate"] = json!("2026-12-01T10:00:00.000Z");
        }
        data
    }

    /// A move of one item into Team.
    fn share(&self, item: &Cipher, mark: &str) -> Value {
        json!({"cipher": self.moving(item, mark), "collectionIds": [self.team.uuid]})
    }

    /// A move of all three of her items into Team.
    fn share_all(&self, mark: &str) -> Value {
        let mia = &self.mia;
        let items: Vec<Value> = [&mia.bank, &mia.note, &mia.card].iter().map(|i| self.moving(i, mark)).collect();
        json!({"ciphers": items, "collectionIds": [self.team.uuid]})
    }

    /// A new item of Acme's in Team, in her Travel folder, a favorite, and
    /// archived, made as a copy of her bank login is: naming its files,
    /// which stay its own.
    fn create(&self, mark: &str) -> Value {
        let mia = &self.mia;
        let statement = format!("{}-statement", mia.who);
        json!({
            "cipher": {
                "type": 1, "encryptedFor": mia.user.uuid, "organizationId": mia.acme.uuid,
                "key": format!("{mark}:item-key"), "name": format!("{mark}:name"), "notes": format!("{mark}:notes"),
                "login": {"field": format!("{mark}:field")},
                "folderId": mia.travel.uuid, "favorite": true, "archivedDate": "2026-12-01T10:00:00.000Z",
                "attachments2": {statement: {"fileName": format!("{mark}:copy"), "key": format!("{mark}:copy-key")}},
            },
            "collectionIds": [self.team.uuid],
        })
    }

    /// A move, through the share's own function rather than its route, which
    /// answers with the item's files' links: those are signed with the
    /// server's key, which these tests don't make. A bulk move the same.
    async fn moved(&self, item: &Cipher, data: Value, pool: &DbPool) -> Result<(), String> {
        let conn = pool.get().await.unwrap();
        let headers = headers(&self.mia.user, &conn).await;
        let data: ShareCipherData = serde_json::from_value(data).unwrap();
        answered(share_cipher_by_uuid(&item.uuid, data, &headers, &conn, &nt()).await)
    }

    async fn moved_all(&self, data: Value, pool: &DbPool) -> Result<(), String> {
        let conn = pool.get().await.unwrap();
        let headers = headers(&self.mia.user, &conn).await;
        let data: ShareSelectedCipherData = serde_json::from_value(data).unwrap();
        answered(share_selected(data, &headers, &conn, &nt()).await)
    }

    async fn created(&self, data: Value, pool: &DbPool) -> Result<(), String> {
        let conn = pool.get().await.unwrap();
        let headers = headers(&self.mia.user, &conn).await;
        let data: ShareCipherData = serde_json::from_value(data).unwrap();
        answered(post_ciphers_create(Json(data), headers, conn, nt()).await)
    }

    /// An edit of her bank login as her web vault sends it: new names and
    /// keys for its files, and a key of its own, in Travel, no longer a
    /// favorite, and archived.
    fn edit(&self, mark: &str) -> Value {
        let mut data = self.moving(&self.mia.bank, mark);
        data["organizationId"] = Value::Null;
        data
    }

    async fn edited(&self, data: Value, pool: &DbPool) -> Result<(), String> {
        let conn = pool.get().await.unwrap();
        let headers = headers(&self.mia.user, &conn).await;
        let data: CipherData = serde_json::from_value(data).unwrap();
        let mut bank = Cipher::find_by_uuid(&self.mia.bank.uuid, &conn).await.unwrap();
        let (ut, save) = (UpdateType::SyncCipherUpdate, ItemSave::Edit);
        answer(update_cipher_from_data(&mut bank, data, &headers, None, &conn, &nt(), ut, save).await)
    }

    /// Each refusal a save can meet after its files would have been saved
    /// (and, for a move, its shared folders linked), as a change to the
    /// request at `at`, which is the item's place in it.
    fn item_refusals(&self, at: &str) -> Vec<(String, Value, String)> {
        let note_limit = crate::CONFIG._max_note_size();
        let older = format_date(&(self.mia.bank.updated_at - TimeDelta::seconds(3)));
        vec![
            (format!("{at}/login"), Value::Null, "Data missing".into()),
            (format!("{at}/type"), json!(99), "Invalid type".into()),
            (format!("{at}/login/field"), json!("x".repeat(MAX_ITEM_BYTES)), TOO_LARGE.into()),
            (
                format!("{at}/notes"),
                json!("n".repeat(note_limit + 1)),
                format!("The field Notes exceeds the maximum encrypted value length of {note_limit} characters."),
            ),
            (format!("{at}/folderId"), json!(self.mia.others_folder.uuid), "Invalid folder".into()),
            (format!("{at}/lastKnownRevisionDate"), json!(older), STALE.into()),
        ]
    }
}

/// The writes every save of her bank login makes (`moving`), failing in turn.
const BANK_WRITES: [(&str, &str); 7] = [
    ("UPDATE ON attachments", "1 = 1"),
    ("UPDATE ON ciphers", "1 = 1"),
    ("UPDATE ON keykeeper_cipher_saves", "1 = 1"),
    ("DELETE ON folders_ciphers", "1 = 1"),
    ("INSERT ON folders_ciphers", "1 = 1"),
    ("DELETE ON favorites", "1 = 1"),
    ("INSERT ON archives", "1 = 1"),
];

/// Case 1, as it was reported: a personal item with files moved into an
/// organization (`PUT /ciphers/<id>/share`). Before this was fixed, a move
/// refused at the item's own checks had already linked it to the shared
/// folder, and, for a refusal after its files' check, saved its files' new
/// names and keys, under the organization's key, while the item stayed
/// personal: its files couldn't be opened. Now each refusal, and a database
/// error at each step, leaves every row as it was.
async fn a_refused_move_changes_nothing(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let m = movable("move", &conn).await;
    let bank = &m.mia.bank;
    let before = conn.every_row().await;

    let mut refusals = m.item_refusals("/cipher");
    refusals.extend([
        (
            "/collectionIds/0".to_owned(),
            json!(m.viewing.uuid),
            "You don't have permission to add items to this shared folder".to_owned(),
        ),
        ("/collectionIds/0".to_owned(), json!(m.elsewhere.uuid), "Invalid collection ID provided".to_owned()),
        ("/cipher/organizationId".to_owned(), json!(m.mia.in_beta.org_uuid), "Invalid collection ID provided".into()),
    ]);
    for (at, value, refusal) in refusals {
        let mut data = m.share(bank, "new");
        change(&mut data, &at, value);
        assert_eq!(m.moved(bank, data, &pool).await, Err(refusal), "{at}");
        same(&before, &conn.every_row().await, &at);
    }

    // A database error at each step: nothing is written before the last
    // one's undone. Its link to the shared folder is the last write.
    let mut writes: Vec<(&str, &str)> = BANK_WRITES.to_vec();
    writes.extend([("DELETE ON keykeeper_cipher_versions", "1 = 1"), ("INSERT ON ciphers_collections", "1 = 1")]);
    for (event, when) in writes {
        let undo = fail(event, when, &conn).await;
        assert_eq!(m.moved(bank, m.share(bank, "new"), &pool).await, Err(SAVE_FAILED.to_owned()), "{event}");
        conn.run(move |conn| conn.batch_execute(&undo)).await.unwrap();
        same(&before, &conn.every_row().await, event);
    }

    // Without any of those, it's moved, all of it, and Acme's event log says so.
    assert_eq!(m.moved(bank, m.share(bank, "new"), &pool).await, Ok(()));
    let after = conn.every_row().await;
    assert_eq!(
        changed(&before, &after),
        [
            "archives",
            "attachments",
            "ciphers",
            "ciphers_collections",
            "event",
            "favorites",
            "folders_ciphers",
            "keykeeper_cipher_saves",
            "keykeeper_cipher_versions",
            "users",
        ]
    );
    let item = Cipher::find_by_uuid(&bank.uuid, &conn).await.unwrap();
    assert_eq!((item.user_uuid.as_ref(), item.organization_uuid.as_ref()), (None, Some(&m.mia.acme.uuid)));
    assert_eq!((item.name.as_str(), item.key.as_deref()), ("new:name", Some("new:item-key")));
    assert_eq!(collections_of(&bank.uuid, &conn).await.unwrap(), std::slice::from_ref(&m.team.uuid));
    let mut files: Vec<(String, Option<String>)> =
        Attachment::find_by_cipher(&bank.uuid, &conn).await.into_iter().map(|f| (f.file_name, f.akey)).collect();
    files.sort();
    let file = |name: &str| (format!("new:{name}"), Some(format!("new:{name}-key")));
    assert_eq!(files, [file("photo"), file("statement")]);
    assert!(CipherVersion::find_by_cipher(&bank.uuid, &conn).await.unwrap().is_empty(), "its history is gone");
    let user = &m.mia.user.uuid;
    assert_eq!(item.get_folder_uuid(user, &conn).await, Some(m.mia.travel.uuid.clone()));
    assert!(!item.is_favorite(user, &conn).await);
    assert!(item.get_archived_at(user, &conn).await.is_some());
}

crate::on_each_database!(a_refused_move, 2, a_refused_move_changes_nothing);

/// Case 2: several items moved at once (`PUT /ciphers/share`), refused at the
/// last one, or at one in the middle. Before this was fixed, the ones before
/// it were moved, and the refused one was left as in case 1. Now nothing
/// moves unless all of them can, and a database error at each step,
/// including the last item's link to its shared folder, leaves every row as
/// it was.
async fn a_refused_bulk_move_changes_nothing(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let m = movable("bulk", &conn).await;
    let before = conn.every_row().await;

    // Each item of a bulk move sends no update of its own, so, as upstream,
    // the date its app last saw isn't compared.
    let mut refusals = m.item_refusals("/ciphers/2");
    refusals.retain(|(at, _, _)| !at.ends_with("lastKnownRevisionDate"));
    for refusal in &mut refusals {
        refusal.0 = refusal.0.replace("/login", "/card");
    }
    // The bank login, in the middle of them.
    refusals.extend(m.item_refusals("/ciphers/0").into_iter().take(3));
    refusals.extend([
        (
            "/collectionIds/0".to_owned(),
            json!(m.viewing.uuid),
            "You don't have permission to add items to this shared folder".to_owned(),
        ),
        ("/ciphers/2/id".to_owned(), json!(m.mia.others_item.uuid), "Cipher is not write accessible".into()),
        ("/ciphers/2/id".to_owned(), json!(m.mia.shared.uuid), "Cipher is not write accessible".into()),
        ("/ciphers/2/id".to_owned(), json!("no-such-item"), "Cipher doesn't exist".into()),
    ]);
    for (at, value, refusal) in refusals {
        let mut data = m.share_all("new");
        change(&mut data, &at, value);
        assert_eq!(m.moved_all(data, &pool).await, Err(refusal), "{at}");
        same(&before, &conn.every_row().await, &at);
    }

    let last = format!("NEW.uuid = '{}'", m.mia.card.uuid);
    let last_link = format!("NEW.cipher_uuid = '{}'", m.mia.card.uuid);
    let mut writes: Vec<(&str, &str)> = BANK_WRITES.to_vec();
    writes.extend([
        ("DELETE ON keykeeper_cipher_versions", "1 = 1"),
        ("UPDATE ON ciphers", last.as_str()),
        ("INSERT ON ciphers_collections", last_link.as_str()),
    ]);
    for (event, when) in writes {
        let undo = fail(event, when, &conn).await;
        assert_eq!(m.moved_all(m.share_all("new"), &pool).await, Err(SAVE_FAILED.to_owned()), "{event} when {when}");
        conn.run(move |conn| conn.batch_execute(&undo)).await.unwrap();
        same(&before, &conn.every_row().await, event);
    }

    assert_eq!(m.moved_all(m.share_all("new"), &pool).await, Ok(()));
    let after = conn.every_row().await;
    assert_eq!(
        changed(&before, &after),
        [
            "archives",
            "attachments",
            "ciphers",
            "ciphers_collections",
            "favorites",
            "folders_ciphers",
            "keykeeper_cipher_saves",
            "keykeeper_cipher_versions",
            "users",
        ]
    );
    let user = &m.mia.user.uuid;
    for item in [&m.mia.bank, &m.mia.note, &m.mia.card] {
        let saved = Cipher::find_by_uuid(&item.uuid, &conn).await.unwrap();
        assert_eq!((saved.user_uuid.as_ref(), saved.organization_uuid.as_ref()), (None, Some(&m.mia.acme.uuid)));
        assert_eq!(saved.name, "new:name");
        assert_eq!(collections_of(&item.uuid, &conn).await.unwrap(), std::slice::from_ref(&m.team.uuid));
    }
    let note = Cipher::find_by_uuid(&m.mia.note.uuid, &conn).await.unwrap();
    assert!(note.is_favorite(user, &conn).await && note.get_archived_at(user, &conn).await.is_none());
    let card = Cipher::find_by_uuid(&m.mia.card.uuid, &conn).await.unwrap();
    assert!(card.get_archived_at(user, &conn).await.is_some());
}

crate::on_each_database!(a_refused_bulk_move, 2, a_refused_bulk_move_changes_nothing);

/// Case 3: a new item through `/ciphers/create`, as the web vault makes an
/// organization's item or a copy. Before this was fixed, it saved an empty
/// item of hers first and deleted it after a refusal. Now a refusal, and a
/// database error at each step, leaves every row as it was, and no empty
/// item is ever saved.
async fn a_refused_new_item_leaves_nothing(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let m = movable("create", &conn).await;
    let before = conn.every_row().await;

    let mut refusals = m.item_refusals("/cipher");
    refusals.retain(|(at, _, _)| !at.ends_with("lastKnownRevisionDate"));
    refusals.extend([
        (
            "/collectionIds/0".to_owned(),
            json!(m.viewing.uuid),
            "You don't have permission to add items to this shared folder".to_owned(),
        ),
        ("/collectionIds/0".to_owned(), json!(m.elsewhere.uuid), "Invalid collection ID provided".to_owned()),
        (
            "/collectionIds".to_owned(),
            json!([]),
            "You don't have permission to add cipher directly to organization".into(),
        ),
        ("/cipher/encryptedFor".to_owned(), json!(m.mia.others_item.uuid), "Invalid user cipher".into()),
    ]);
    for (at, value, refusal) in refusals {
        let mut data = m.create("new");
        change(&mut data, &at, value);
        assert_eq!(m.created(data, &pool).await, Err(refusal), "{at}");
        same(&before, &conn.every_row().await, &at);
    }

    for (event, when) in [
        ("INSERT ON ciphers", "1 = 1"),
        ("INSERT ON keykeeper_cipher_saves", "1 = 1"),
        ("INSERT ON folders_ciphers", "1 = 1"),
        ("INSERT ON favorites", "1 = 1"),
        ("INSERT ON archives", "1 = 1"),
        ("INSERT ON ciphers_collections", "1 = 1"),
    ] {
        let undo = fail(event, when, &conn).await;
        assert_eq!(m.created(m.create("new"), &pool).await, Err(SAVE_FAILED.to_owned()), "{event}");
        conn.run(move |conn| conn.batch_execute(&undo)).await.unwrap();
        same(&before, &conn.every_row().await, event);
    }

    // The database refuses to change or delete an item, as one that's gone
    // away does. Upstream saved an empty item first, couldn't fill it in,
    // and couldn't delete it: it was left, under Acme's key though it was
    // hers, which no app could open. Now it's saved whole, or not at all.
    let (make, undo) = if conn.is_sqlite().await {
        (
            "CREATE TRIGGER forced_update BEFORE UPDATE ON ciphers BEGIN SELECT RAISE(ABORT, 'forced'); END; \
             CREATE TRIGGER forced_delete BEFORE DELETE ON ciphers BEGIN SELECT RAISE(ABORT, 'forced'); END",
            "DROP TRIGGER forced_update; DROP TRIGGER forced_delete",
        )
    } else {
        (
            "CREATE OR REPLACE FUNCTION forced() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN RAISE EXCEPTION 'forced'; END $$; \
             CREATE TRIGGER forced_update BEFORE UPDATE ON ciphers FOR EACH ROW EXECUTE FUNCTION forced(); \
             CREATE TRIGGER forced_delete BEFORE DELETE ON ciphers FOR EACH ROW EXECUTE FUNCTION forced()",
            "DROP TRIGGER forced_update ON ciphers; DROP TRIGGER forced_delete ON ciphers",
        )
    };
    conn.run(move |conn| conn.batch_execute(make)).await.unwrap();
    let created = m.created(m.create("new"), &pool).await;
    conn.run(move |conn| conn.batch_execute(undo)).await.unwrap();
    let items = |rows: &Rows| rows["ciphers"].len();
    let after = conn.every_row().await;
    match created {
        Ok(()) => assert_eq!(items(&after), items(&before) + 1),
        Err(_) => same(&before, &after, "an item it couldn't change or delete"),
    }
    let new_items: Vec<Cipher> = Cipher::find_by_org(&m.mia.acme.uuid, &conn)
        .await
        .into_iter()
        .chain(Cipher::find_owned_by_user(&m.mia.user.uuid, &conn).await)
        .filter(|item| item.name == "new:name")
        .collect();
    for item in &new_items {
        assert_eq!(item.organization_uuid.as_ref(), Some(&m.mia.acme.uuid), "never hers");
        assert_eq!(item.data, r#"{"field":"new:field"}"#, "never empty");
        assert_eq!(collections_of(&item.uuid, &conn).await.unwrap(), std::slice::from_ref(&m.team.uuid));
    }
    // So nothing of hers that her web vault can't open keeps her from
    // changing her key: it sends every item it can open.
    assert_eq!(change_key(&m.mia, m.mia.key_change("rotated"), &pool).await, Ok(()));

    // And a new item, saved whole: Acme's, in Team, in her Travel folder, a
    // favorite, archived, saved by her, and in Acme's event log.
    let before = conn.every_row().await;
    assert_eq!(m.created(m.create("good"), &pool).await, Ok(()));
    let after = conn.every_row().await;
    assert_eq!(
        changed(&before, &after),
        [
            "archives",
            "ciphers",
            "ciphers_collections",
            "event",
            "favorites",
            "folders_ciphers",
            "keykeeper_cipher_creators",
            "keykeeper_cipher_saves",
            "users"
        ]
    );
    let item = Cipher::find_by_org(&m.mia.acme.uuid, &conn).await.into_iter().find(|i| i.name == "good:name").unwrap();
    let user = &m.mia.user.uuid;
    assert_eq!(item.user_uuid, None);
    assert_eq!(collections_of(&item.uuid, &conn).await.unwrap(), std::slice::from_ref(&m.team.uuid));
    assert_eq!(item.get_folder_uuid(user, &conn).await, Some(m.mia.travel.uuid.clone()));
    assert!(item.is_favorite(user, &conn).await && item.get_archived_at(user, &conn).await.is_some());
    assert_eq!(CipherVersion::saved_by(&item.uuid, &conn).await.as_ref(), Some(user));

    // A personal copy, which isn't allowed under "Remove individual vault".
    m.mia.without_a_personal_vault(&conn).await;
    let before = conn.every_row().await;
    let mut copy = m.create("copy");
    put(&mut copy, "/cipher/organizationId", Value::Null);
    put(&mut copy, "/collectionIds", json!([]));
    assert_eq!(m.created(copy, &pool).await, Err(POLICY.to_owned()));
    same(&before, &conn.every_row().await, "a personal copy under the policy");
}

crate::on_each_database!(a_refused_new_item, 2, a_refused_new_item_leaves_nothing);

/// Case 4: an edit that gives the item's files new names and keys
/// (`attachments2`), as the web vault sends when it gives an item a key of
/// its own. Before this was fixed, a refused edit had saved the files' new
/// keys already, under an item key that was never saved. Now each refusal,
/// and a database error at each step, leaves every row as it was.
async fn a_refused_edit_changes_nothing(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let m = movable("edit", &conn).await;
    let before = conn.every_row().await;
    for (at, value, refusal) in m.item_refusals("") {
        let mut data = m.edit("new");
        change(&mut data, &at, value);
        assert_eq!(m.edited(data, &pool).await, Err(refusal), "{at}");
        same(&before, &conn.every_row().await, &at);
    }

    let mut writes: Vec<(&str, &str)> = BANK_WRITES.to_vec();
    writes.push(("INSERT ON keykeeper_cipher_versions", "1 = 1"));
    for (event, when) in writes {
        let undo = fail(event, when, &conn).await;
        assert_eq!(m.edited(m.edit("new"), &pool).await, Err(SAVE_FAILED.to_owned()), "{event}");
        conn.run(move |conn| conn.batch_execute(&undo)).await.unwrap();
        same(&before, &conn.every_row().await, event);
    }

    assert_eq!(m.edited(m.edit("new"), &pool).await, Ok(()));
    let after = conn.every_row().await;
    assert_eq!(
        changed(&before, &after),
        [
            "archives",
            "attachments",
            "ciphers",
            "favorites",
            "folders_ciphers",
            "keykeeper_cipher_saves",
            "keykeeper_cipher_versions",
            "users",
        ]
    );
    let bank = Cipher::find_by_uuid(&m.mia.bank.uuid, &conn).await.unwrap();
    assert_eq!((bank.key.as_deref(), bank.organization_uuid.as_ref()), (Some("new:item-key"), None));
    let keys: Vec<Option<String>> =
        Attachment::find_by_cipher(&bank.uuid, &conn).await.into_iter().map(|f| f.akey).collect();
    assert!(keys.iter().all(|k| k.as_deref().is_some_and(|k| k.starts_with("new:"))), "{keys:?}");
    // The version it replaced is kept.
    assert_eq!(CipherVersion::find_by_cipher(&bank.uuid, &conn).await.unwrap().len(), 2);
}

crate::on_each_database!(a_refused_edit, 2, a_refused_edit_changes_nothing);

/// A new personal item (`POST /ciphers`) and an edit of an organization's
/// item, in Team, each failing at every step in turn, change nothing.
async fn a_database_error_undoes_a_new_item_and_an_edit_of_a_shared_one(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let m = movable("others", &conn).await;
    let shared = Cipher::find_by_uuid(&m.mia.shared.uuid, &conn).await.unwrap();
    CollectionCipher::save(&shared.uuid, &m.team.uuid, &conn).await.unwrap();
    let before = conn.every_row().await;
    let new_item = || {
        json!({"type": 2, "encryptedFor": m.mia.user.uuid, "name": "new:name", "secureNote": {},
            "folderId": m.mia.bills.uuid, "favorite": true, "archivedDate": "2026-12-01T10:00:00.000Z"})
    };
    let edit_of_shared = || {
        json!({"type": 1, "encryptedFor": m.mia.user.uuid, "organizationId": m.mia.acme.uuid, "name": "new:name",
            "login": {}, "folderId": m.mia.bills.uuid, "favorite": true,
            "attachments2": {format!("{}-shared", m.mia.who): {"fileName": "new:file", "key": "new:key"}}})
    };
    let save = async |which: &str| {
        let conn = pool.get().await.unwrap();
        let headers = headers(&m.mia.user, &conn).await;
        let (data, mut item, ut, save) = if which == "new" {
            (new_item(), Cipher::new(2, "new:name".to_owned()), UpdateType::SyncCipherCreate, ItemSave::New)
        } else {
            let item = Cipher::find_by_uuid(&shared.uuid, &conn).await.unwrap();
            (edit_of_shared(), item, UpdateType::SyncCipherUpdate, ItemSave::Edit)
        };
        let data: CipherData = serde_json::from_value(data).unwrap();
        answer(update_cipher_from_data(&mut item, data, &headers, None, &conn, &nt(), ut, save).await)
    };
    for (which, writes) in [
        (
            "new",
            &[
                ("INSERT ON ciphers", "1 = 1"),
                ("INSERT ON keykeeper_cipher_saves", "1 = 1"),
                ("INSERT ON folders_ciphers", "1 = 1"),
                ("INSERT ON favorites", "1 = 1"),
                ("INSERT ON archives", "1 = 1"),
            ][..],
        ),
        (
            "edit of an organization's item",
            &[
                ("UPDATE ON attachments", "1 = 1"),
                ("INSERT ON keykeeper_cipher_versions", "1 = 1"),
                ("UPDATE ON ciphers", "1 = 1"),
                ("UPDATE ON keykeeper_cipher_saves", "1 = 1"),
                ("INSERT ON folders_ciphers", "1 = 1"),
                ("INSERT ON favorites", "1 = 1"),
            ][..],
        ),
    ] {
        for (event, when) in writes {
            let undo = fail(event, when, &conn).await;
            assert_eq!(save(which).await, Err(SAVE_FAILED.to_owned()), "{which}: {event}");
            conn.run(move |conn| conn.batch_execute(&undo)).await.unwrap();
            same(&before, &conn.every_row().await, event);
        }
    }
    assert_eq!(save("new").await, Ok(()));
    assert_eq!(save("edit of an organization's item").await, Ok(()));
}

crate::on_each_database!(
    a_database_error_in_other_saves,
    2,
    a_database_error_undoes_a_new_item_and_an_edit_of_a_shared_one
);

/// A file the save names is deleted by another request after the save's
/// checks read it and before the save holds its lock. Upstream wrote the
/// file's row back, with no file. Now nothing is saved, and the person is
/// asked to sync and try again.
async fn a_file_deleted_meanwhile_refuses_the_save(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let m = movable("meanwhile", &conn).await;
    let other = pool.another_request().await;
    let file = Attachment::find_by_cipher(&m.mia.bank.uuid, &other).await.pop().unwrap();
    let id = file.id.clone();
    other
        .run(move |conn| diesel::delete(attachments::table.filter(attachments::id.eq(id))).execute(conn))
        .await
        .unwrap();
    let left = other.every_row().await;
    let committed = other.commit_after(ANOTHER_SAVE);
    let saved = m.moved(&m.mia.bank, m.share(&m.mia.bank, "new"), &pool).await;
    committed.await.unwrap();
    assert_eq!(saved, Err(ITEM_CHANGED_MEANWHILE.to_owned()));
    same(&left, &conn.every_row().await, "a file deleted meanwhile");
}

crate::on_each_database!(a_file_deleted_meanwhile, 3, a_file_deleted_meanwhile_refuses_the_save);

/// Two moves of the same item at once, each checked before the other is
/// saved: one is saved after the other, each whole, so the item, its files,
/// and its shared folder are all of one of them, never some of each. Two
/// edits at once the same.
async fn two_saves_of_one_item_at_once(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let m = Arc::new(movable("twice", &conn).await);
    for kind in ["edit", "move"] {
        let start = Arc::new(tokio::sync::Barrier::new(2));
        let mut saves = Vec::new();
        for mark in ["first", "second"] {
            let (m, pool, start) = (Arc::clone(&m), pool.clone(), Arc::clone(&start));
            saves.push(tokio::spawn(async move {
                // Without the date each app last saw: each was checked against
                // the item as it was before both.
                start.wait().await;
                if kind == "move" {
                    let mut data = m.share(&m.mia.bank, mark);
                    data["cipher"]["lastKnownRevisionDate"] = Value::Null;
                    m.moved(&m.mia.bank, data, &pool).await
                } else {
                    let mut data = m.edit(mark);
                    data["lastKnownRevisionDate"] = Value::Null;
                    m.edited(data, &pool).await
                }
            }));
        }
        for save in saves {
            assert_eq!(save.await.unwrap(), Ok(()), "{kind}");
        }
        let bank = Cipher::find_by_uuid(&m.mia.bank.uuid, &conn).await.unwrap();
        let mark = bank.name.split(':').next().unwrap().to_owned();
        for file in Attachment::find_by_cipher(&bank.uuid, &conn).await {
            assert!(file.file_name.starts_with(&format!("{mark}:")), "{kind}: {} with {mark}", file.file_name);
            assert!(file.akey.unwrap().starts_with(&format!("{mark}:")), "{kind}");
        }
        if kind == "move" {
            assert_eq!(bank.organization_uuid.as_ref(), Some(&m.mia.acme.uuid));
            assert_eq!(collections_of(&bank.uuid, &conn).await.unwrap(), std::slice::from_ref(&m.team.uuid));
        }
    }
}

crate::on_each_database!(two_saves_at_once, 3, two_saves_of_one_item_at_once);

/// The locks on PostgreSQL. A save of an item takes its saver's row (key
/// share), the organization it goes into (key share), and then its items
/// (for update), the order a key change and an import take theirs, so it
/// waits for one of them or the other way round, and never deadlocks.
// Each is a module of its own with `on_postgresql` in it, which is how tier 1's
// PostgreSQL job finds the tests to run (`-- --ignored on_postgresql`).
#[cfg(postgresql)]
mod locks {
    use super::*;
    use crate::db::schema::organizations;

    async fn import_into_acme(m: &Movable, data: Value, pool: &DbPool) -> Result<(), String> {
        let conn = pool.get().await.unwrap();
        let membership = Membership::find_by_user_and_org(&m.mia.user.uuid, &m.mia.acme.uuid, &conn).await.unwrap();
        let headers = OrgMemberHeaders {
            host: "https://127.0.0.1".to_owned(),
            device: device(&m.mia.user),
            user: User::find_by_uuid(&m.mia.user.uuid, &conn).await.unwrap(),
            membership,
            ip: ip(),
        };
        let query = Form::<OrgIdData>::parse(&format!("organizationId={}", m.mia.acme.uuid)).unwrap();
        let data: OrgImport = serde_json::from_value(data).unwrap();
        answer(post_org_import(query, Json(data), headers, conn).await)
    }

    async fn conn_rows(pool: &DbPool) -> Rows {
        pool.get().await.unwrap().every_row().await
    }

    async fn pg() -> (DbPool, Movable) {
        let pool = DbPool::for_test_postgresql_pool_of(4);
        let conn = pool.get().await.unwrap();
        let m = movable("locks", &conn).await;
        (pool, m)
    }

    /// Runs `lock` in another request's transaction, which holds it until
    /// it commits.
    async fn holding(
        pool: &DbPool,
        lock: impl FnOnce(&mut DbConnInner) -> QueryResult<()> + std::marker::Send + 'static,
    ) -> DbConn {
        let other = pool.another_request().await;
        other.run(lock).await.unwrap();
        other
    }

    /// What adding an event destination locks (`EventDestination::insert_capped`):
    /// the person's row and then the organization's, for update.
    fn as_an_event_destination(
        user: UserId,
        org: OrganizationId,
    ) -> impl FnOnce(&mut DbConnInner) -> QueryResult<()> + std::marker::Send + 'static {
        move |conn| match conn {
            DbConnInner::Postgresql(pg) => {
                users::table.filter(users::uuid.eq(&user)).select(users::uuid).for_update().first::<UserId>(pg)?;
                organizations::table
                    .filter(organizations::uuid.eq(&org))
                    .select(organizations::uuid)
                    .for_update()
                    .first::<OrganizationId>(pg)
                    .map(drop)
            }
            #[cfg(sqlite)]
            DbConnInner::Sqlite(_) => unreachable!(),
        }
    }

    /// A key change holds her account and her items: a move of one of them
    /// waits for it, and is saved after.
    mod a_move_waits_for_a_key_change {
        use super::*;

        #[rocket::async_test]
        #[ignore = "needs a PostgreSQL server, named by KK_TEST_POSTGRESQL_URL"]
        async fn on_postgresql() {
            let (pool, m) = pg().await;
            let user = m.mia.user.uuid.clone();
            let other = holding(&pool, move |conn| lock_account(&user, conn)).await;
            let m = Arc::new(m);
            let (mm, pool2) = (Arc::clone(&m), pool.clone());
            let moving =
                tokio::spawn(async move { mm.moved(&mm.mia.bank, mm.share(&mm.mia.bank, "new"), &pool2).await });
            tokio::time::sleep(ANOTHER_SAVE).await;
            assert!(!moving.is_finished(), "the move waits for the key change's items");
            other.commit_after(Duration::ZERO).await.unwrap();
            assert_eq!(moving.await.unwrap(), Ok(()));
        }
    }

    /// A move holds her row, Acme's, and the item: a key change waits for
    /// the item, and then finds it moved, and is refused.
    mod a_key_change_waits_for_a_move {
        use super::*;

        #[rocket::async_test]
        #[ignore = "needs a PostgreSQL server, named by KK_TEST_POSTGRESQL_URL"]
        async fn on_postgresql() {
            let (pool, m) = pg().await;
            let (user, org, bank) = (m.mia.user.uuid.clone(), m.mia.acme.uuid.clone(), m.mia.bank.uuid.clone());
            let ids = vec![bank.clone()];
            let other = holding(&pool, move |conn| lock_saves(&user, None, vec![org], ids, conn)).await;
            let m = Arc::new(m);
            let (mm, pool2) = (Arc::clone(&m), pool.clone());
            let changing = tokio::spawn(async move { change_key(&mm.mia, mm.mia.key_change("rotated"), &pool2).await });
            tokio::time::sleep(ANOTHER_SAVE).await;
            assert!(!changing.is_finished(), "the key change waits for the item");
            let org = m.mia.acme.uuid.clone();
            other
                .run(move |conn| {
                    diesel::update(ciphers::table.filter(ciphers::uuid.eq(bank)))
                        .set((ciphers::user_uuid.eq(None::<UserId>), ciphers::organization_uuid.eq(Some(org))))
                        .execute(conn)
                })
                .await
                .unwrap();
            other.commit_after(Duration::ZERO).await.unwrap();
            // Refused under the lock, or for the item, if its checks came after
            // the move was saved.
            let refused = changing.await.unwrap();
            assert!(
                [Err(CHANGED_MEANWHILE.to_owned()), Err("Cipher doesn't exist".to_owned())].contains(&refused),
                "{refused:?}"
            );
            assert!(!conn_rows(&pool).await.values().flatten().any(|row| row.contains("rotated:")), "nothing of it");
        }
    }

    /// Adding an event destination holds her row and Acme's: a new item of
    /// Acme's waits at her row, before it takes Acme's, and is saved after.
    /// It used to take Acme's first, when its row was written, and then hers,
    /// for who saved it: the other order, which could deadlock.
    mod a_new_shared_item_waits_for_an_event_destination {
        use super::*;

        #[rocket::async_test]
        #[ignore = "needs a PostgreSQL server, named by KK_TEST_POSTGRESQL_URL"]
        async fn on_postgresql() {
            let (pool, m) = pg().await;
            let other = holding(&pool, as_an_event_destination(m.mia.user.uuid.clone(), m.mia.acme.uuid.clone())).await;
            let m = Arc::new(m);
            let (mm, pool2) = (Arc::clone(&m), pool.clone());
            let creating = tokio::spawn(async move { mm.created(mm.create("new"), &pool2).await });
            tokio::time::sleep(ANOTHER_SAVE).await;
            assert!(!creating.is_finished(), "the new item waits");
            other.commit_after(Duration::ZERO).await.unwrap();
            assert_eq!(creating.await.unwrap(), Ok(()));
        }
    }

    /// The other way round: a new item of Acme's holds her row and Acme's,
    /// and an event destination waits for her row until it's saved.
    mod an_event_destination_waits_for_a_new_shared_item {
        use super::*;

        #[rocket::async_test]
        #[ignore = "needs a PostgreSQL server, named by KK_TEST_POSTGRESQL_URL"]
        async fn on_postgresql() {
            let (pool, m) = pg().await;
            let (user, org) = (m.mia.user.uuid.clone(), m.mia.acme.uuid.clone());
            let (by, into) = (user.clone(), org.clone());
            let mut new = Cipher::new(1, "new:name".to_owned());
            new.organization_uuid = Some(org.clone());
            new.data = "{}".to_owned();
            let ids = vec![new.uuid.clone()];
            let saving = holding(&pool, move |conn| lock_saves(&by, None, vec![into], ids, conn)).await;
            let destination = pool.another_request().await;
            let adding = tokio::spawn(async move {
                let locked = destination.run(as_an_event_destination(user, org)).await;
                (locked, destination)
            });
            tokio::time::sleep(ANOTHER_SAVE).await;
            assert!(!adding.is_finished(), "the event destination waits for her row");
            let (by, team) = (m.mia.user.uuid.clone(), m.team.uuid.clone());
            saving
                .run(move |conn| {
                    let item = PreparedItem {
                        cipher: new,
                        history: History::Saved,
                        attachments: Vec::new(),
                        folder: None,
                        favorite: None,
                        archived: ArchiveChange::Keep,
                        collections: vec![team],
                    };
                    item.write(&by, Utc::now().naive_utc(), conn)
                })
                .await
                .unwrap();
            saving.commit_after(Duration::ZERO).await.unwrap();
            let (locked, destination) = adding.await.unwrap();
            assert_eq!(locked, Ok(()), "no deadlock");
            destination.commit_after(Duration::ZERO).await.unwrap();
        }
    }

    /// An import and a move into the same organization take the same locks,
    /// which don't conflict: neither waits for the other, in either order.
    mod an_import_and_a_move_into_one_organization {
        use super::*;

        #[rocket::async_test]
        #[ignore = "needs a PostgreSQL server, named by KK_TEST_POSTGRESQL_URL"]
        async fn on_postgresql() {
            let (pool, m) = pg().await;
            let m = Arc::new(m);
            for first in ["import", "move"] {
                let mia = &m.mia;
                let (user, org) = (mia.user.uuid.clone(), mia.acme.uuid.clone());
                let other = if first == "import" {
                    // An import's locks, and a new item and shared folder of Acme's.
                    let (team, by) = (m.team.uuid.clone(), user.clone());
                    holding(&pool, move |conn| {
                        lock_importer(&by, None, conn)?;
                        let mut new = Cipher::new(1, "imported".to_owned());
                        new.organization_uuid = Some(org);
                        new.data = "{}".to_owned();
                        let item = PreparedItem {
                            cipher: new,
                            history: History::Saved,
                            attachments: Vec::new(),
                            folder: None,
                            favorite: None,
                            archived: ArchiveChange::Keep,
                            collections: vec![team],
                        };
                        item.write(&by, Utc::now().naive_utc(), conn)
                    })
                    .await
                } else {
                    let ids = vec![mia.card.uuid.clone()];
                    holding(&pool, move |conn| lock_saves(&user, None, vec![org], ids, conn)).await
                };
                let (mm, pool2) = (Arc::clone(&m), pool.clone());
                let second = tokio::spawn(async move {
                    if first == "import" {
                        mm.moved(&mm.mia.note, mm.share(&mm.mia.note, "new"), &pool2).await
                    } else {
                        let mut data = mm.share(&mm.mia.note, "imported");
                        let item = data["cipher"].take();
                        let data = json!({"ciphers": [item], "collections": [{"id": mm.team.uuid, "name": "x"}],
                            "collectionRelationships": [{"key": 0, "value": 0}]});
                        import_into_acme(&mm, data, &pool2).await
                    }
                });
                // It's saved while the other still holds its locks.
                let saved = tokio::time::timeout(Duration::from_secs(10), second).await;
                assert_eq!(saved.ok().map(Result::unwrap), Some(Ok(())), "after the {first}, nothing waits");
                other.commit_after(Duration::ZERO).await.unwrap();
            }
        }
    }
}
