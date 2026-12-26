// Keykeeper: tests that no save puts back what an older copy of a row had,
// and that nothing a session writes under its account's key is saved once the
// session has ended (src/db/models/keykeeper_stale_saves.rs). See DESIGN.md,
// "Key changes and imports: everything or nothing".
//
// `reproductions` uses only what the code before this had too, so it runs on
// both: each test there failed before. `checks` tests the rest.

#[cfg(test)]
mod reproductions {
    use std::time::Duration;

    use chrono::{TimeDelta, Utc};
    use rocket::serde::json::Json;
    use serde_json::{Value, json};

    use super::super::{
        accounts::{
            KeyData, post_email, post_email_token, post_kdf, post_keys, post_password, post_profile, post_rotatekey,
            post_set_password, post_sstamp, post_user_key, put_auth_request, put_avatar, update_api_key,
        },
        ciphers::{post_attachment_v2, post_ciphers, post_ciphers_import, restore_cipher_put, update_cipher_from_data},
        emergency_access::{confirm_emergency_access, post_emergency_access},
        folders::{post_folders, put_folder},
        keykeeper_device_approval::SignInMethod,
        keykeeper_user_settings::put_settings,
        post_settings_domains,
        sends::{post_send, put_send},
    };
    use crate::{
        api::{EmptyResult, JsonResult, Notify, UpdateType},
        auth::{ClientIp, Headers},
        db::{
            DbConn, DbPool,
            models::{
                Attachment, AttachmentId, AuthRequest, Cipher, CipherVersion, Device, DeviceId, EmergencyAccess,
                EmergencyAccessStatus, EmergencyAccessType, Folder, History, ItemSave, Membership, MembershipStatus,
                MembershipType, Organization, Send, SendType, User,
            },
        },
    };

    /// The answers, in the words of the code that refuses them.
    pub(super) const ACCOUNT_CHANGED: &str =
        "Your account changed while this was being saved, so nothing was saved. Sync and try again.";
    pub(super) const SESSION_ENDED: &str = "Your session has ended, so nothing was saved. Sign in again.";
    /// How long another request takes to commit: far longer than anything
    /// here takes to reach its lock, and far less than SQLite's busy timeout.
    pub(super) const ANOTHER_SAVE: Duration = Duration::from_millis(300);

    pub(super) type Rows = std::collections::BTreeMap<String, Vec<String>>;

    /// The tables whose rows aren't the same in both.
    pub(super) fn changed(before: &Rows, after: &Rows) -> Vec<String> {
        before.keys().filter(|table| before[*table] != after[*table]).cloned().collect()
    }

    pub(super) fn nt() -> Notify<'static> {
        (&*crate::api::WS_USERS).into()
    }

    pub(super) fn device(user: &User) -> Device {
        Device::new(DeviceId::from("laptop".to_owned()), user.uuid.clone(), "test".to_owned(), 9)
    }

    /// A session of theirs, as the sign-in check reads their account now.
    pub(super) async fn signed_in(user: &User, conn: &DbConn) -> Headers {
        Headers {
            host: "https://127.0.0.1".to_owned(),
            device: device(user),
            user: User::find_by_uuid(&user.uuid, conn).await.unwrap(),
            ip: ClientIp {
                ip: "127.0.0.1".parse().unwrap(),
            },
        }
    }

    /// What a request answered: its message, and its status when refused.
    pub(super) fn answer(result: EmptyResult) -> Result<(), (u16, String)> {
        result.map_err(|e| (e.status_code(), e.message().to_owned()))
    }

    pub(super) fn answered(result: JsonResult) -> Result<(), (u16, String)> {
        answer(result.map(drop))
    }

    /// A request's body, as the app sends it.
    pub(super) fn json<T: serde::de::DeserializeOwned>(value: Value) -> Json<T> {
        Json(serde_json::from_value(value).unwrap())
    }

    pub(super) fn ended() -> Result<(), (u16, String)> {
        Err((401, SESSION_ENDED.to_owned()))
    }

    pub(super) fn refused() -> Result<(), (u16, String)> {
        Err((400, ACCOUNT_CHANGED.to_owned()))
    }

    pub(super) async fn person(name: &str, conn: &DbConn) -> User {
        let mut user = User::new(&format!("{name}@example.test"), None);
        // Fewer of the server's own rounds than its default, to keep these quick.
        user.password_iterations = 1_000;
        user.set_password("old-hash", Some("old:user-key".to_owned()), false, None, conn).await.unwrap();
        user.private_key = Some("old:private-key".to_owned());
        user.public_key = Some("public-key".to_owned());
        user.create(conn).await.unwrap();
        let mut laptop = device(&user);
        laptop.refresh_token = "old:refresh-token".to_owned();
        laptop.save(false, conn).await.unwrap();
        user
    }

    pub(super) async fn item(by: &User, org: Option<&Organization>, name: &str, conn: &DbConn) -> Cipher {
        let mut item = Cipher::new(2, name.to_owned());
        item.user_uuid = org.is_none().then(|| by.uuid.clone());
        item.organization_uuid = org.map(|o| o.uuid.clone());
        item.data = json!({"field": name}).to_string();
        CipherVersion::save_item(&mut item, History::Saved, &by.uuid, conn).await.unwrap();
        item
    }

    /// Keykeeper: a legacy contact's quantum-safe public key, for the person
    /// named `name`, which keys of hers are wrapped to (DESIGN.md, "Legacy
    /// contacts", "On the hybrid wrap").
    pub(super) fn contact_public_key(name: &str) -> String {
        crate::keykeeper_hybrid::stand_in::public_key(name)
    }

    /// Her user key wrapped to the legacy contact `name`, marked as the other
    /// values here are ("new:", "stale:"), in the form the server takes.
    pub(super) fn contact_key(name: &str, mark: &str) -> String {
        use crate::keykeeper_hybrid::{Purpose, stand_in};
        stand_in::wrap_marked(&contact_public_key(name), Purpose::LegacyContact, mark)
    }

    async fn contact(grantor: &User, grantee: &User, status: EmergencyAccessStatus, conn: &DbConn) -> EmergencyAccess {
        let takeover = EmergencyAccessType::Takeover as i32;
        let status = status as i32;
        let mut contact = EmergencyAccess::new(grantor.uuid.clone(), grantee.email.clone(), status, takeover, 7);
        contact.grantee_uuid = Some(grantee.uuid.clone());
        if status >= EmergencyAccessStatus::Confirmed as i32 {
            contact.key_encrypted = Some("old:legacy".to_owned());
        }
        contact.save(conn).await.unwrap();
        contact
    }

    /// Mia, with everything her account's key protects.
    pub(super) struct Kit {
        pub(super) who: String,
        pub(super) mia: User,
        pub(super) kin: User,
        pub(super) acme: Organization,
        /// Enrolled in Acme's account recovery.
        pub(super) in_acme: Membership,
        pub(super) folder: Folder,
        /// Confirmed, so it has a key of hers.
        pub(super) legacy: EmergencyAccess,
        /// Accepted, waiting for her to confirm it.
        pub(super) waiting: EmergencyAccess,
        pub(super) send: Send,
        pub(super) item: Cipher,
        pub(super) file: Attachment,
        /// Acme's, under Acme's key.
        pub(super) shared: Cipher,
    }

    pub(super) async fn kit(who: &str, conn: &DbConn) -> Kit {
        // Answers with an item's files sign their links.
        crate::auth::signing_key_for_tests();
        let mia = person(&format!("mia-{who}"), conn).await;
        let mut kin = person(&format!("kin-{who}"), conn).await;
        let mut newcomer = person(&format!("newcomer-{who}"), conn).await;
        // Keykeeper: her legacy contacts have quantum-safe keys, which hers
        // are wrapped to.
        for contact in [&mut kin, &mut newcomer] {
            let read = crate::db::models::Credentials::of(contact);
            contact.keykeeper_kem_public_key = Some(contact_public_key(contact.email.split('@').next().unwrap()));
            contact.save_from(&read, conn).await.unwrap();
        }
        let mut acme = Organization::new("Acme".to_owned(), "billing@example.test", None, None);
        // Its quantum-safe key, which recovery keys are wrapped to (keykeeper_hybrid).
        acme.keykeeper_kem_public_key = Some(crate::keykeeper_hybrid::stand_in::public_key("acme"));
        acme.save(conn).await.unwrap();
        let mut in_acme = Membership::new(mia.uuid.clone(), acme.uuid.clone(), None);
        in_acme.status = MembershipStatus::Confirmed as i32;
        in_acme.atype = MembershipType::User as i32;
        // She can edit Acme's items.
        in_acme.access_all = true;
        in_acme.reset_password_key = Some("old:recovery".to_owned());
        in_acme.save(conn).await.unwrap();
        let mut folder = Folder::new(mia.uuid.clone(), "old:folder".to_owned());
        folder.save(conn).await.unwrap();
        let legacy = contact(&mia, &kin, EmergencyAccessStatus::Confirmed, conn).await;
        let waiting = contact(&mia, &newcomer, EmergencyAccessStatus::Accepted, conn).await;
        let in_a_week = Utc::now().naive_utc() + TimeDelta::days(7);
        let mut send =
            Send::new(SendType::Text as i32, "send".to_owned(), "{}".to_owned(), "old:send".to_owned(), in_a_week);
        send.user_uuid = Some(mia.uuid.clone());
        send.save(conn).await.unwrap();
        let mine = item(&mia, None, "old:item", conn).await;
        let file = Attachment::new(
            AttachmentId(format!("{who}-file")),
            mine.uuid.clone(),
            "old:file".to_owned(),
            10,
            Some("old:file-key".to_owned()),
        );
        file.save(conn).await.unwrap();
        let shared = item(&mia, Some(&acme), "old:shared", conn).await;
        Kit {
            who: who.to_owned(),
            mia,
            kin,
            acme,
            in_acme,
            folder,
            legacy,
            waiting,
            send,
            item: mine,
            file,
            shared,
        }
    }

    /// Her recovery key in Acme as her key change sends it: a purpose 2 stand-in
    /// to Acme's quantum-safe key (keykeeper_hybrid).
    pub(super) fn new_recovery_key(kit: &Kit) -> String {
        crate::keykeeper_hybrid::stand_in::recovery_wrap_marked(
            kit.acme.keykeeper_kem_public_key.as_deref().expect("Acme's quantum-safe key"),
            "new:recovery",
        )
    }

    /// The key change her web vault sends: everything her key protects, under
    /// the new one, marked "new:".
    pub(super) fn key_change(kit: &Kit) -> Value {
        let file = kit.file.id.0.clone();
        json!({
            "oldMasterKeyAuthenticationHash": "old-hash",
            "accountUnlockData": {
                "masterPasswordUnlockData": {
                    // The account's own settings, which a key change keeps.
                    "kdfType": kit.mia.client_kdf_type,
                    "kdfIterations": kit.mia.client_kdf_iter,
                    "kdfParallelism": kit.mia.client_kdf_parallelism,
                    "kdfMemory": kit.mia.client_kdf_memory,
                    "email": kit.mia.email,
                    "masterKeyAuthenticationHash": "new-hash",
                    "masterKeyEncryptedUserKey": "new:user-key",
                },
                "emergencyAccessUnlockData": [
                    {"id": kit.legacy.uuid, "keyEncrypted": contact_key(&format!("kin-{}", kit.who), "new:legacy")},
                ],
                "organizationAccountRecoveryUnlockData": [
                    {"organizationId": kit.acme.uuid, "resetPasswordKey": new_recovery_key(kit)},
                ],
            },
            "accountKeys": {"userKeyEncryptedAccountPrivateKey": "new:private-key", "accountPublicKey": "public-key"},
            "accountData": {
                "ciphers": [{
                    "id": kit.item.uuid,
                    "type": 2,
                    "encryptedFor": kit.mia.uuid,
                    "organizationId": null,
                    "name": "new:item",
                    "secureNote": {"field": "new:item"},
                    "attachments2": {file: {"fileName": "new:file", "key": "new:file-key"}},
                }],
                "folders": [{"id": kit.folder.uuid, "name": "new:folder"}],
                "sends": [{
                    "id": kit.send.uuid,
                    "type": 0,
                    "key": "new:send",
                    "name": "send",
                    "text": {"text": "send"},
                    "deletionDate": "2030-01-01T00:00:00.000Z",
                    "disabled": false,
                }],
            },
        })
    }

    /// Her key changes, from a session that signs in now.
    pub(super) async fn change_key(kit: &Kit, pool: &DbPool) {
        assert_eq!(try_change_key(kit, pool).await, Ok(()), "the key change");
    }

    /// Her key change, as it's answered.
    pub(super) async fn try_change_key(kit: &Kit, pool: &DbPool) -> Result<(), (u16, String)> {
        let conn = pool.get().await.unwrap();
        let headers = signed_in(&kit.mia, &conn).await;
        let data: KeyData = serde_json::from_value(key_change(kit)).unwrap();
        answer(post_rotatekey(Json(data), headers, conn, nt()).await)
    }

    /// Her master password changes, from a session that signs in now.
    pub(super) async fn change_password(kit: &Kit, pool: &DbPool) {
        let conn = pool.get().await.unwrap();
        let headers = signed_in(&kit.mia, &conn).await;
        let data = json!({
            "masterPasswordHash": "old-hash",
            "newMasterPasswordHash": "other-hash",
            "key": "old:user-key-under-the-other-password",
        });
        let changed = post_password(Json(serde_json::from_value(data).unwrap()), headers, conn, nt()).await;
        assert_eq!(answer(changed), Ok(()), "the password change");
    }

    /// The names of the columns where two copies of an account differ.
    pub(super) fn differing(a: &User, b: &User) -> Vec<&'static str> {
        let mut names = Vec::new();
        macro_rules! each {
            ($($field:ident),+) => {
                $(if format!("{:?}", a.$field) != format!("{:?}", b.$field) {
                    names.push(stringify!($field));
                })+
            };
        }
        each!(
            uuid,
            enabled,
            created_at,
            updated_at,
            verified_at,
            last_verifying_at,
            login_verify_count,
            email,
            email_new,
            email_new_token,
            name,
            password_hash,
            salt,
            password_iterations,
            password_hint,
            akey,
            private_key,
            public_key,
            totp_recover,
            security_stamp,
            stamp_exception,
            equivalent_domains,
            excluded_globals,
            client_kdf_type,
            client_kdf_iter,
            client_kdf_memory,
            client_kdf_parallelism,
            api_key,
            avatar_color,
            external_id,
            key_id,
            keykeeper_kem_public_key,
            keykeeper_kem_private_key
        );
        names
    }

    /// A save of her own account from her session, as her apps send it.
    async fn save_account(what: &str, session: Headers, pool: &DbPool) -> Result<(), (u16, String)> {
        let conn = pool.get().await.unwrap();
        let email = session.user.email.clone();
        let proof = || serde_json::from_value(json!({"masterPasswordHash": "old-hash"})).unwrap();
        match what {
            "a new name" => answered(
                post_profile(Json(serde_json::from_value(json!({"name": "Mia"})).unwrap()), session, conn).await,
            ),
            "a new avatar color" => {
                let data = json!({"avatarColor": "#123456"});
                answered(put_avatar(Json(serde_json::from_value(data).unwrap()), session, conn).await)
            }
            "equivalent domains" => {
                let data = json!({"equivalentDomains": [["a.test", "b.test"]], "excludedGlobalEquivalentDomains": []});
                let data = Json(serde_json::from_value(data).unwrap());
                answered(post_settings_domains(data, session, conn, nt()).await)
            }
            "a new master password" => {
                let data =
                    json!({"masterPasswordHash": "old-hash", "newMasterPasswordHash": "stale-hash", "key": "stale"});
                answer(post_password(Json(serde_json::from_value(data).unwrap()), session, conn, nt()).await)
            }
            "new KDF settings" => {
                let kdf = json!({"kdfType": 0, "iterations": 700_000, "memory": null, "parallelism": null});
                let data = json!({
                    "authenticationData": {"salt": email, "kdf": kdf, "masterPasswordAuthenticationHash": "stale-hash"},
                    "unlockData": {"salt": email, "kdf": kdf, "masterKeyWrappedUserKey": "stale"},
                    "masterPasswordHash": "old-hash",
                });
                answer(post_kdf(Json(serde_json::from_value(data).unwrap()), session, conn, nt()).await)
            }
            "the key's ID" => {
                let data = json!({"userKeyId": "stale-key-id"});
                answer(post_user_key(Json(serde_json::from_value(data).unwrap()), session, conn).await)
            }
            "a new API key" => answered(update_api_key(Json(proof()), true, session, conn).await),
            "Deauthorize sessions" => answer(post_sstamp(Json(proof()), session, conn, nt()).await),
            "an email change request" => {
                let data = json!({"masterPasswordHash": "old-hash", "newEmail": format!("other-{email}")});
                answer(post_email_token(Json(serde_json::from_value(data).unwrap()), session, conn).await)
            }
            "a new email address" => {
                let new_email = session.user.email_new.clone();
                let data = json!({
                    "masterPasswordHash": "old-hash", "newEmail": new_email, "token": "123456",
                    "newMasterPasswordHash": "stale-hash", "key": "stale",
                });
                answer(post_email(Json(serde_json::from_value(data).unwrap()), session, conn, nt()).await)
            }
            _ => unreachable!("{what}"),
        }
    }

    /// Each save of her own account from a session that read it before her key
    /// or master password changed: one that means to change only other columns
    /// is refused, and changes nothing. A new API key and the end of her
    /// sessions save only those, and put back nothing older. Before, each put
    /// back the key, private key, password, and stamp it read.
    async fn an_old_copy_of_an_account_puts_nothing_back(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        // Every save that isn't as it should be, so a run says all of them.
        let mut wrong = Vec::new();
        let cases: [(&str, Option<&[&str]>); 10] = [
            ("a new name", None),
            ("an email change request", None),
            ("a new email address", None),
            ("a new avatar color", None),
            ("equivalent domains", None),
            ("a new master password", None),
            ("new KDF settings", None),
            ("the key's ID", None),
            ("a new API key", Some(&["updated_at", "api_key"])),
            ("Deauthorize sessions", Some(&["updated_at", "security_stamp"])),
        ];
        for (n, (save, columns)) in cases.into_iter().enumerate() {
            for between in ["key change", "password change"] {
                let kit = kit(&format!("account{n}{}", &between[..3]), &conn).await;
                if save == "a new email address" {
                    // Asked for before: the address to change to waits.
                    let mut mia = User::find_by_uuid(&kit.mia.uuid, &conn).await.unwrap();
                    mia.email_new = Some(format!("new-{}", mia.email));
                    mia.email_new_token = Some("123456".to_owned());
                    mia.save(&conn).await.unwrap();
                }
                let session = signed_in(&kit.mia, &conn).await;
                if between == "key change" {
                    change_key(&kit, &pool).await;
                } else {
                    change_password(&kit, &pool).await;
                }
                let account = User::find_by_uuid(&kit.mia.uuid, &conn).await.unwrap();
                let rows = conn.every_row().await;
                let saved = save_account(save, session, &pool).await;
                let now = User::find_by_uuid(&kit.mia.uuid, &conn).await.unwrap();
                let what = format!("{save} after a {between}");
                let (answer, columns, tables) = match columns {
                    None => (refused(), Vec::new(), Vec::<String>::new()),
                    Some(columns) => (Ok(()), columns.to_vec(), Vec::new()),
                };
                let rows_changed = if columns.is_empty() {
                    changed(&rows, &conn.every_row().await)
                } else {
                    Vec::new()
                };
                let columns_changed = differing(&account, &now);
                // Her password is the one she changed to, and no other.
                let password = if between == "key change" {
                    "new-hash"
                } else {
                    "other-hash"
                };
                let her_password = now.check_valid_password(password) && !now.check_valid_password("old-hash");
                if saved != answer || rows_changed != tables || columns_changed != columns || !her_password {
                    wrong.push(format!(
                        "{what}: answered {saved:?}, changed {columns_changed:?} of the account and the tables \
                         {rows_changed:?}, her password {}",
                        if her_password {
                            "kept"
                        } else {
                            "lost"
                        }
                    ));
                }
            }
        }
        assert_eq!(wrong, Vec::<String>::new());
    }

    crate::on_each_database!(an_old_copy_of_an_account, 3, an_old_copy_of_an_account_puts_nothing_back);

    /// Before her key change, a session read her account, which had no key
    /// pair yet; another made one, and the first's request then came: it's
    /// refused, and the key pair stays. Before, it replaced it.
    async fn a_first_key_pair_is_never_replaced(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let mut mia = User::new("mia-keys@example.test", None);
        mia.password_iterations = 1_000;
        mia.set_password("old-hash", Some("old:user-key".to_owned()), false, None, &conn).await.unwrap();
        mia.create(&conn).await.unwrap();
        let keys = |mark: &str| {
            json!({
                "encryptedPrivateKey": format!("{mark}:private-key"),
                "publicKey": format!("{mark}:public"),
                // With the hybrid key pair every account gets (keykeeper_hybrid).
                "keykeeperKemPublicKey": crate::keykeeper_hybrid::stand_in::public_key(mark),
                "keykeeperKemPrivateKey": crate::keykeeper_hybrid::stand_in::private_form(mark),
            })
        };
        let stale = signed_in(&mia, &conn).await;
        let first = signed_in(&mia, &conn).await;
        let made = post_keys(Json(serde_json::from_value(keys("first")).unwrap()), first, pool.get().await.unwrap());
        assert_eq!(answered(made.await), Ok(()));
        let rows = conn.every_row().await;
        let again = post_keys(Json(serde_json::from_value(keys("stale")).unwrap()), stale, pool.get().await.unwrap());
        assert_eq!(answered(again.await), refused());
        assert_eq!(changed(&rows, &conn.every_row().await), Vec::<String>::new());
        let mia = User::find_by_uuid(&mia.uuid, &conn).await.unwrap();
        assert_eq!(mia.private_key.as_deref(), Some("first:private-key"));
    }

    crate::on_each_database!(a_first_key_pair, 2, a_first_key_pair_is_never_replaced);

    /// Two sessions of someone invited, after their first single sign-on,
    /// read their account with no master password yet; one sets it, then the
    /// other's request comes: it's refused, and the first password and keys
    /// stay. Before, it replaced them.
    async fn a_first_password_is_never_replaced(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let mut invited = User::new("invited-first@example.test", None);
        invited.create(&conn).await.unwrap();
        let first_password = |mark: &str| {
            json!({
                "kdf": 0, "kdfIterations": 600_000, "key": format!("{mark}:user-key"),
                "masterPasswordHash": format!("{mark}-hash"),
                "keys": {"encryptedPrivateKey": format!("{mark}:private-key"), "publicKey": format!("{mark}:public")},
                // With the hybrid key pair every account gets (keykeeper_hybrid).
                "keykeeperKemPublicKey": crate::keykeeper_hybrid::stand_in::public_key(mark),
                "keykeeperKemPrivateKey": crate::keykeeper_hybrid::stand_in::private_form(mark),
            })
        };
        let (first, stale) = (signed_in(&invited, &conn).await, signed_in(&invited, &conn).await);
        let set = post_set_password(json(first_password("first")), first, pool.get().await.unwrap());
        assert_eq!(answered(set.await), Ok(()));
        let rows = conn.every_row().await;
        let again = post_set_password(json(first_password("stale")), stale, pool.get().await.unwrap());
        assert_eq!(answered(again.await), refused());
        assert_eq!(changed(&rows, &conn.every_row().await), Vec::<String>::new());
        let saved = User::find_by_uuid(&invited.uuid, &conn).await.unwrap();
        assert!(saved.check_valid_password("first-hash"));
        assert_eq!(saved.private_key.as_deref(), Some("first:private-key"));
    }

    crate::on_each_database!(a_first_password, 2, a_first_password_is_never_replaced);

    /// Copies of her membership, her legacy contact, her Send, and her folder,
    /// read before her key change and saved after it, as an admin's change of
    /// her role, her contact's request for access, removing the Send's
    /// password, and a save that changes nothing do: each saves its change,
    /// and keeps the new key. Before, each put back the old one.
    async fn an_old_copy_keeps_the_new_key(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let kit = kit("copies", &conn).await;
        let member = Membership::find_by_uuid_and_org(&kit.in_acme.uuid, &kit.acme.uuid, &conn).await.unwrap();
        let mut legacy =
            EmergencyAccess::find_by_uuid_and_grantor_uuid(&kit.legacy.uuid, &kit.mia.uuid, &conn).await.unwrap();
        let mut send = Send::find_by_uuid(&kit.send.uuid, &conn).await.unwrap();
        let mut folder = Folder::find_by_uuid_and_user(&kit.folder.uuid, &kit.mia.uuid, &conn).await.unwrap();
        change_key(&kit, &pool).await;

        let member = Membership {
            atype: MembershipType::Admin as i32,
            ..member
        };
        member.save(&conn).await.unwrap();
        legacy.status = EmergencyAccessStatus::RecoveryInitiated as i32;
        legacy.save(&conn).await.unwrap();
        send.set_password(None);
        send.disabled = true;
        send.save(&conn).await.unwrap();
        folder.save(&conn).await.unwrap();

        // What each saved, and the key or name it kept, stored and in the
        // copy (which the request answers with).
        let member = Membership::find_by_uuid_and_org(&kit.in_acme.uuid, &kit.acme.uuid, &conn).await.unwrap();
        let legacy =
            EmergencyAccess::find_by_uuid_and_grantor_uuid(&kit.legacy.uuid, &kit.mia.uuid, &conn).await.unwrap();
        let initiated = EmergencyAccessStatus::RecoveryInitiated as i32 == legacy.status;
        // Keykeeper: her contact's key is a wrap, which can't carry "new:";
        // the one the key change sent stands for it.
        let legacy_key = match legacy.key_encrypted {
            Some(key) if key == contact_key(&format!("kin-{}", kit.who), "new:legacy") => "new:legacy".to_owned(),
            other => other.unwrap_or_default(),
        };
        let stored_send = Send::find_by_uuid(&kit.send.uuid, &conn).await.unwrap();
        let stored_folder = Folder::find_by_uuid_and_user(&kit.folder.uuid, &kit.mia.uuid, &conn).await.unwrap();
        let saved = [
            (
                "an admin's change of her role",
                member.atype == 1,
                // Her new recovery key is a wrap, which says so here.
                member
                    .reset_password_key
                    .map(|key| {
                        if key == new_recovery_key(&kit) {
                            "new:recovery".to_owned()
                        } else {
                            key
                        }
                    })
                    .unwrap_or_default(),
            ),
            ("her contact's request", initiated, legacy_key),
            ("the Send's password removed", stored_send.disabled, stored_send.akey),
            ("the Send's copy", true, send.akey),
            ("the folder", true, stored_folder.name),
            ("the folder's copy", true, folder.name),
        ];
        let wrong: Vec<String> = saved
            .into_iter()
            .filter(|(_, done, key)| !done || !key.starts_with("new:"))
            .map(|(what, done, key)| {
                format!(
                    "{what}: {}, with {key}",
                    if done {
                        "saved"
                    } else {
                        "not saved"
                    }
                )
            })
            .collect();
        assert_eq!(wrong, Vec::<String>::new());
    }

    crate::on_each_database!(an_old_copy, 2, an_old_copy_keeps_the_new_key);

    /// What a session writes under her key, in a request that passed the
    /// sign-in check before her key changed.
    pub(super) async fn write(what: &str, kit: &Kit, session: Headers, pool: &DbPool) -> Result<(), (u16, String)> {
        let conn = pool.get().await.unwrap();
        let send = |name: &str| {
            json!({
                "type": 0, "key": "stale:send", "name": name, "text": {"text": "stale"}, "disabled": false,
                "deletionDate": (Utc::now() + TimeDelta::days(7)).to_rfc3339(),
            })
        };
        let note = json!({"type": 2, "encryptedFor": kit.mia.uuid, "name": "stale:item", "secureNote": {}});
        match what {
            "a new item" => answered(post_ciphers(json(note), session, conn, nt()).await),
            "an item edited" => {
                let mut item = Cipher::find_by_uuid(&kit.item.uuid, &conn).await.unwrap();
                let data = serde_json::from_value(note).unwrap();
                let notify = nt();
                let saved = update_cipher_from_data(
                    &mut item,
                    data,
                    &session,
                    None,
                    &conn,
                    &notify,
                    UpdateType::SyncCipherUpdate,
                    ItemSave::Edit,
                );
                answer(saved.await)
            }
            "a new folder" => answered(post_folders(json(json!({"name": "stale:folder"})), session, conn, nt()).await),
            "a folder renamed" => {
                let data = json(json!({"name": "stale:folder"}));
                answered(put_folder(kit.folder.uuid.clone(), data, session, conn, nt()).await)
            }
            "a new Send" => answered(post_send(json(send("new")), session, conn, nt()).await),
            "a Send edited" => {
                answered(put_send(kit.send.uuid.clone(), json(send("edited")), session, conn, nt()).await)
            }
            "a new file" => {
                let data = json(json!({"key": "stale:file-key", "fileName": "stale:file", "fileSize": 10}));
                answered(post_attachment_v2(kit.item.uuid.clone(), data, session, conn, nt()).await)
            }
            "a legacy contact confirmed" => {
                let key = contact_key(&format!("newcomer-{}", kit.who), "stale:legacy");
                let data = json(json!({"key": key}));
                let signed_in = SignInMethod::master_password();
                answered(confirm_emergency_access(kit.waiting.uuid.clone(), data, session, signed_in, conn).await)
            }
            "a legacy contact's new key" => {
                let key = contact_key(&format!("kin-{}", kit.who), "stale:legacy");
                let data = json(json!({"type": 1, "waitTimeDays": 7, "keyEncrypted": key}));
                let signed_in = SignInMethod::master_password();
                answered(post_emergency_access(kit.legacy.uuid.clone(), data, session, signed_in, conn).await)
            }
            "an import" => {
                let data = json!({"ciphers": [note], "folders": [], "folderRelationships": []});
                answer(post_ciphers_import(json(data), session, conn, nt()).await)
            }
            "synced settings" => {
                let data = json(json!({"data": "2.c3RhbGU=|c3RhbGU=|bWFj"}));
                answered(put_settings(data, session, conn, nt()).await)
            }
            "a sign-in approved" => {
                // A quantum-safe request key, and an approval naming it
                // (DESIGN.md, "Quantum-safe requests").
                let public_key = crate::keykeeper_hybrid::stand_in::public_key("stale-request");
                let request = AuthRequest::new(
                    kit.mia.uuid.clone(),
                    DeviceId::from(format!("phone-{}", kit.who)),
                    1,
                    "127.0.0.1".to_owned(),
                    "access-code".to_owned(),
                    public_key.clone(),
                );
                request.save(&conn).await.unwrap();
                let key = super::super::keykeeper_device_approval::stand_in::approval(&public_key);
                let data = json!({"deviceIdentifier": session.device.uuid, "key": key, "requestApproved": true});
                let (ant, signed_in) =
                    ((&*crate::api::WS_ANONYMOUS_SUBSCRIPTIONS).into(), SignInMethod::master_password());
                let approved = put_auth_request(request.uuid.clone(), json(data), session, signed_in, conn, ant, nt());
                let approved = answered(approved.await);
                // Nothing else changed: the request is the test's own.
                request.delete(&pool.get().await.unwrap()).await.unwrap();
                approved
            }
            _ => unreachable!("{what}"),
        }
    }

    pub(super) const WRITES: [&str; 13] = [
        "a new item",
        "an item edited",
        "a new folder",
        "a folder renamed",
        "a new Send",
        "a Send edited",
        "a new file",
        "a legacy contact confirmed",
        "a legacy contact's new key",
        "an import",
        "synced settings",
        "a sign-in approved",
        "an enrollment in account recovery",
    ];

    /// Each write under her key from a session that passed the sign-in check
    /// before her key changed and writes after: nothing is saved, and the
    /// answer is an ended session's. The same from a session that signs in
    /// after it is saved. Before, each was saved under the old key.
    async fn a_session_that_ended_saves_nothing(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let mut wrong = Vec::new();
        for (n, what) in WRITES.into_iter().enumerate() {
            let kit = kit(&format!("ended{n}"), &conn).await;
            let stale = signed_in(&kit.mia, &conn).await;
            change_key(&kit, &pool).await;
            let rows = conn.every_row().await;
            // An enrollment as the endpoint saves it (organizations.rs,
            // put_reset_password_enrollment), which needs a server that sends
            // email.
            let written = write_or_enroll(what, &kit, stale, &pool).await;
            let tables = changed(&rows, &conn.every_row().await);
            if written != ended() || !tables.is_empty() {
                wrong.push(format!("{what}: answered {written:?}, and changed {tables:?}"));
            }

            let fresh = signed_in(&kit.mia, &conn).await;
            let written = write_or_enroll(what, &kit, fresh, &pool).await;
            if written.is_err() {
                wrong.push(format!("{what} from a session that signed in after it: {written:?}"));
            }
        }
        assert_eq!(wrong, Vec::<String>::new());
    }

    crate::on_each_database!(a_session_that_ended, 2, a_session_that_ended_saves_nothing);

    /// `write`, or `enroll` for an enrollment in account recovery.
    pub(super) async fn write_or_enroll(
        what: &str,
        kit: &Kit,
        session: Headers,
        pool: &DbPool,
    ) -> Result<(), (u16, String)> {
        if what == "an enrollment in account recovery" {
            enroll(kit, &session, pool).await
        } else {
            write(what, kit, session, pool).await
        }
    }

    /// What `put_reset_password_enrollment` saves for an enrollment from this
    /// session.
    async fn enroll(kit: &Kit, session: &Headers, pool: &DbPool) -> Result<(), (u16, String)> {
        let conn = pool.get().await.unwrap();
        let mut member = Membership::find_by_uuid_and_org(&kit.in_acme.uuid, &kit.acme.uuid, &conn).await.unwrap();
        member.reset_password_key = Some("stale:recovery".to_owned());
        super::enroll_as(&member, session, &conn).await
    }

    /// An item put in the trash, and taken out, by requests that read it before
    /// her key changed and saved it after: each keeps the item as the key
    /// change saved it. Before, each put back the old one. The key change is
    /// another request that has written and not committed yet when these
    /// read the item.
    async fn the_trash_keeps_the_new_key(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let mut wrong = Vec::new();
        for restore in [false, true] {
            let kit = kit(&format!("trash{restore}"), &conn).await;
            if restore {
                let mut item = Cipher::find_by_uuid(&kit.item.uuid, &conn).await.unwrap();
                item.deleted_at = Some(Utc::now().naive_utc());
                item.save(&conn).await.unwrap();
            }
            let other = pool.another_request().await;
            let mut item = Cipher::find_by_uuid(&kit.item.uuid, &other).await.unwrap();
            item.name = "new:item".to_owned();
            item.save(&other).await.unwrap();
            let committed = other.commit_after(ANOTHER_SAVE);
            let session = signed_in(&kit.mia, &conn).await;
            let id = kit.item.uuid.clone();
            let done = if restore {
                answered(restore_cipher_put(id, session, pool.get().await.unwrap(), nt()).await)
            } else {
                answer(super::super::ciphers::delete_cipher_put(id, session, pool.get().await.unwrap(), nt()).await)
            };
            committed.await.unwrap();
            let item = Cipher::find_by_uuid(&kit.item.uuid, &conn).await.unwrap();
            if done.is_err() || item.name != "new:item" || item.deleted_at.is_some() == restore {
                wrong.push(format!("restored {restore}: {done:?}, the item is {}", item.name));
            }
        }
        assert_eq!(wrong, Vec::<String>::new());
    }

    crate::on_each_database!(the_trash, 3, the_trash_keeps_the_new_key);

    /// An account whose key has an ID changes its key: the ID was the old
    /// key's, so it's forgotten, an item with the new key's ID is saved, and
    /// her app records the new ID. Before, the old ID stayed, every new item
    /// with the new one was refused, and the new one couldn't be recorded.
    async fn a_key_id_goes_with_its_key(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let kit = kit("key-id", &conn).await;
        let record = async |id: &str| {
            let session = signed_in(&kit.mia, &conn).await;
            let data = json!({"userKeyId": id});
            answer(post_user_key(Json(serde_json::from_value(data).unwrap()), session, pool.get().await.unwrap()).await)
        };
        let new_item = async |id: &str| {
            let session = signed_in(&kit.mia, &conn).await;
            let data = json!({
                "type": 2, "encryptedFor": kit.mia.uuid, "encryptedByKeyId": id, "name": "2.x", "secureNote": {}
            });
            answered(
                post_ciphers(Json(serde_json::from_value(data).unwrap()), session, pool.get().await.unwrap(), nt())
                    .await,
            )
        };
        assert_eq!(record("old-key-id").await, Ok(()));
        assert!(new_item("new-key-id").await.is_err(), "another key's item, before the change");
        change_key(&kit, &pool).await;
        assert_eq!(User::find_by_uuid(&kit.mia.uuid, &conn).await.unwrap().key_id, None);
        assert_eq!(new_item("new-key-id").await, Ok(()));
        assert_eq!(record("new-key-id").await, Ok(()));
        assert_eq!(new_item("new-key-id").await, Ok(()));
        assert!(new_item("old-key-id").await.is_err(), "the old key's item, after it");
    }

    crate::on_each_database!(a_key_id, 2, a_key_id_goes_with_its_key);
}

#[cfg(test)]
mod checks {
    use std::sync::Arc;

    use chrono::Utc;
    use diesel::prelude::*;
    use rocket::serde::json::Json;
    use serde_json::json;

    use super::{
        super::{
            accounts::{KeyData, kdf_upgrade, post_rotatekey, post_set_password},
            ciphers::update_cipher_from_data,
            emergency_access::password_emergency_access,
            keykeeper_device_approval::SignInMethod,
            keykeeper_whole_saves::CHANGED_MEANWHILE,
        },
        reproductions::{
            ACCOUNT_CHANGED, SESSION_ENDED, WRITES, answer, changed, differing, ended, json, key_change, kit, nt,
            refused, signed_in, write,
        },
    };
    use crate::{
        api::UpdateType,
        db::{
            DbPool,
            models::{
                Attachment, Cipher, Credentials, EmergencyAccess, EmergencyAccessStatus, Folder, ItemSave, Membership,
                Send, SignedIn, User, UserSettings,
            },
            schema::users,
        },
    };

    /// The reproductions say the answers in their own words, which are the
    /// code's.
    #[test]
    fn the_answers_are_the_codes() {
        assert_eq!(ACCOUNT_CHANGED, crate::db::models::ACCOUNT_CHANGED);
        assert_eq!(SESSION_ENDED, crate::db::models::SESSION_ENDED);
    }

    /// Another request changes her account as a key change does (a new key,
    /// private key, password, and security stamp), and gives back the account
    /// as it left it.
    async fn account_changes(user: &User, pool: &DbPool) -> User {
        let conn = pool.get().await.unwrap();
        let id = user.uuid.clone();
        conn.run(move |conn| {
            diesel::update(users::table.filter(users::uuid.eq(id)))
                .set((
                    users::akey.eq("meanwhile:user-key"),
                    users::private_key.eq("meanwhile:private-key"),
                    users::password_hash.eq(b"meanwhile".to_vec()),
                    users::security_stamp.eq("meanwhile-stamp"),
                ))
                .execute(conn)
        })
        .await
        .unwrap();
        User::find_by_uuid(&user.uuid, &conn).await.unwrap()
    }

    /// What sign-in writes, from a copy of her account read before her key
    /// changed: each saves only what it means to, nothing refuses it, and
    /// nothing older comes back. Without a change, the server's rehash of the
    /// password is saved; after one, it's left alone, and her sign-in goes on.
    async fn what_a_sign_in_writes_is_never_refused(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let first = kit("sign-in", &conn).await;
        // Rounds below the server's: the next sign-in rehashes.
        let mut fresh = User::find_by_uuid(&first.mia.uuid, &conn).await.unwrap();
        kdf_upgrade(&mut fresh, "old-hash", &conn).await.unwrap();
        let rehashed = User::find_by_uuid(&first.mia.uuid, &conn).await.unwrap();
        assert_eq!(rehashed.password_iterations, crate::CONFIG.password_iterations());
        assert!(rehashed.check_valid_password("old-hash"));
        assert_eq!(fresh.password_hash, rehashed.password_hash, "the copy in memory is what's saved");

        let kit = kit("sign-in-stale", &conn).await;
        let mut account = User::find_by_uuid(&kit.mia.uuid, &conn).await.unwrap();
        account.save_recovery_code(Some("old-code".to_owned()), false, &conn).await.unwrap();
        // Three sign-ins read her account, and her key changes before they write.
        let read = async || User::find_by_uuid(&kit.mia.uuid, &conn).await.unwrap();
        let (mut rehashing, mut reminding, mut recovering) = (read().await, read().await, read().await);
        super::reproductions::change_key(&kit, &pool).await;
        let changed_key = read().await;

        kdf_upgrade(&mut rehashing, "old-hash", &conn).await.unwrap();
        assert_eq!(rehashing.password_iterations, 1_000, "the copy in memory is left as it was read");
        let now = read().await;
        assert_eq!(differing(&changed_key, &now), Vec::<&str>::new(), "a rehash of the old password");

        reminding.last_verifying_at = Some(Utc::now().naive_utc());
        reminding.login_verify_count += 1;
        reminding.save_verification_reminder(&conn).await.unwrap();
        let after = read().await;
        assert_eq!(differing(&now, &after), ["updated_at", "last_verifying_at", "login_verify_count"]);

        recovering.save_recovery_code(None, false, &conn).await.unwrap();
        let again = read().await;
        assert_eq!(differing(&after, &again), ["updated_at", "totp_recover"]);
        assert!(again.check_valid_password("new-hash"));
    }

    crate::on_each_database!(what_a_sign_in_writes, 2, what_a_sign_in_writes_is_never_refused);

    /// The recovery code made with the first two-step method, and the API key
    /// made the first time it's asked for, are each made only for an account
    /// that has none: a request that read her account before another made
    /// them leaves those, and has them in its copy.
    async fn a_first_code_or_key_is_never_replaced(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let kit = kit("first-code", &conn).await;
        let read = async || User::find_by_uuid(&kit.mia.uuid, &conn).await.unwrap();
        let (mut first, mut stale) = (read().await, read().await);
        assert_eq!((stale.totp_recover.as_deref(), stale.api_key.as_deref()), (None, None));
        first.save_recovery_code(Some("first-code".to_owned()), true, &conn).await.unwrap();
        first.save_new_api_key(true, &conn).await.unwrap();
        let made = read().await;
        assert_eq!(made.totp_recover.as_deref(), Some("first-code"));
        assert!(made.api_key.is_some());

        stale.save_recovery_code(Some("stale-code".to_owned()), true, &conn).await.unwrap();
        stale.save_new_api_key(true, &conn).await.unwrap();
        let now = read().await;
        assert_eq!(differing(&made, &now), Vec::<&str>::new());
        assert_eq!((stale.totp_recover, stale.api_key), (made.totp_recover, made.api_key));
    }

    crate::on_each_database!(a_first_code_or_key, 2, a_first_code_or_key_is_never_replaced);

    /// Someone invited signs in with single sign-on for the first time and
    /// has no account yet, while another of their sessions sets a first
    /// master password: the sign-in records only that their address is
    /// verified, and their new password and keys stay.
    async fn a_first_single_sign_on_keeps_a_first_password(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let mut invited = User::new("invited@example.test", None);
        invited.create(&conn).await.unwrap();
        let mut sso = User::find_by_uuid(&invited.uuid, &conn).await.unwrap();
        let data = json!({
            "kdf": 0, "kdfIterations": 600_000, "key": "first:user-key", "masterPasswordHash": "first-hash",
            "keys": {"encryptedPrivateKey": "first:private-key", "publicKey": "first:public"},
            "keykeeperKemPublicKey": crate::keykeeper_hybrid::stand_in::public_key("first"),
            "keykeeperKemPrivateKey": crate::keykeeper_hybrid::stand_in::private_form("first"),
        });
        let set = post_set_password(json(data), signed_in(&invited, &conn).await, pool.get().await.unwrap());
        assert_eq!(set.await.map(drop).map_err(|e| e.message().to_owned()), Ok(()));
        sso.verified_at = Some(Utc::now().naive_utc());
        sso.name = "From the provider".to_owned();
        sso.save_verified_by_sso(&conn).await.unwrap();
        let saved = User::find_by_uuid(&invited.uuid, &conn).await.unwrap();
        assert!(saved.check_valid_password("first-hash"));
        assert_eq!(
            (saved.private_key.as_deref(), saved.name.as_str()),
            (Some("first:private-key"), "From the provider")
        );
        assert!(saved.verified_at.is_some());
    }

    crate::on_each_database!(a_first_single_sign_on, 2, a_first_single_sign_on_keeps_a_first_password);

    /// Each save of an account that reads it in its own request (an admin's,
    /// a legacy contact's takeover, account recovery, the end of sessions
    /// two-step login for admins makes, an expired stamp exception), while
    /// another request changes the account and commits before it saves: one
    /// that means to change only other columns is refused, the end of
    /// sessions saves only the stamp, and nothing older comes back.
    async fn a_save_that_reads_in_its_own_request(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        for (n, what) in [
            "an admin disables it",
            "an admin enables it",
            "an admin ends its sessions",
            "a legacy contact takes it over",
            "account recovery",
            "two-step login for admins ends its sessions",
            "an expired stamp exception",
            "an email address verified",
        ]
        .into_iter()
        .enumerate()
        {
            let kit = kit(&format!("own{n}"), &conn).await;
            if what == "a legacy contact takes it over" {
                let mut legacy = EmergencyAccess::find_by_uuid_and_grantor_uuid(&kit.legacy.uuid, &kit.mia.uuid, &conn)
                    .await
                    .unwrap();
                legacy.status = EmergencyAccessStatus::RecoveryApproved as i32;
                legacy.save(&conn).await.unwrap();
            }
            if what == "an expired stamp exception" {
                let mut user = User::find_by_uuid(&kit.mia.uuid, &conn).await.unwrap();
                let read = Credentials::of(&user);
                user.set_stamp_exception(vec!["post_rotatekey".to_owned()]);
                user.save_from(&read, &conn).await.unwrap();
            }
            // The request reads her account, another changes it, and then
            // the first saves.
            let copy = User::find_by_uuid(&kit.mia.uuid, &conn).await.unwrap();
            let meanwhile = account_changes(&kit.mia, &pool).await;
            let saved = own_request(what, copy, &pool).await;
            let now = User::find_by_uuid(&kit.mia.uuid, &conn).await.unwrap();
            match what {
                "an admin ends its sessions" | "two-step login for admins ends its sessions" => {
                    assert_eq!(saved, Ok(()), "{what}");
                    assert_eq!(differing(&meanwhile, &now), ["updated_at", "security_stamp"], "{what}");
                }
                _ => {
                    assert_eq!(saved, refused(), "{what}");
                    assert_eq!(differing(&meanwhile, &now), Vec::<&str>::new(), "{what}");
                }
            }
        }
    }

    crate::on_each_database!(a_save_reading_its_own_copy, 3, a_save_that_reads_in_its_own_request);

    /// An account deleted between a request's read and its save stays
    /// deleted: a password change, an admin's change, and a plain save from
    /// the older copy each save nothing and say so, and the address can make
    /// a new account afterwards.
    async fn a_deleted_account_stays_deleted(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let email = format!("deleted-{}@example.test", crate::util::get_uuid());
        let mut made = User::new(&email, None).with_pbkdf2();
        // Fewer of the server's own rounds than its default, to keep it quick.
        made.password_iterations = 1_000;
        made.set_password("first-hash", Some("first:user-key".to_owned()), true, None, &conn).await.unwrap();
        made.create(&conn).await.unwrap();
        let gone = Err((400, crate::db::models::ACCOUNT_GONE.to_owned()));
        for what in ["a password change", "an admin enables it"] {
            // The request reads the account, and it's deleted before the save.
            let mut copy = User::find_by_mail(&email, &conn).await.unwrap();
            let read = Credentials::of(&copy);
            copy.delete(&conn).await.unwrap();
            let saved = match what {
                "a password change" => {
                    copy.set_password("new-hash", Some("new:user-key".to_owned()), true, None, &conn).await.unwrap();
                    answer(copy.save_from(&read, &conn).await)
                }
                _ => {
                    copy.enabled = true;
                    answer(copy.save(&conn).await)
                }
            };
            assert_eq!(saved, gone, "{what}");
            assert!(User::find_by_uuid(&copy.uuid, &conn).await.is_none(), "{what}");
            assert!(User::find_by_mail(&email, &conn).await.is_none(), "{what}");
            // A new account at the same address is a new account.
            let mut again = User::new(&email, None).with_pbkdf2();
            again.create(&conn).await.unwrap();
            assert_ne!(again.uuid, copy.uuid);
            assert_eq!(User::find_by_mail(&email, &conn).await.unwrap().uuid, again.uuid);
        }
        // Adding never writes over an account that's there.
        let mut twin = User::new(&email, None).with_pbkdf2();
        assert!(twin.create(&conn).await.is_err());
    }

    crate::on_each_database!(a_deleted_account, 2, a_deleted_account_stays_deleted);

    /// The save `what` makes of her account, from a copy read before another
    /// request changed it, as the code makes it.
    async fn own_request(what: &str, mut user: User, pool: &DbPool) -> Result<(), (u16, String)> {
        let conn = pool.get().await.unwrap();
        let read = Credentials::of(&user);
        match what {
            // admin.rs, disable_user
            "an admin disables it" => {
                user.reset_security_stamp(&conn).await.unwrap();
                user.enabled = false;
                answer(user.save_from(&read, &conn).await)
            }
            // admin.rs, enable_user
            "an admin enables it" => {
                user.enabled = true;
                answer(user.save(&conn).await)
            }
            // admin.rs, deauth_user
            "an admin ends its sessions" | "two-step login for admins ends its sessions" => {
                answer(user.end_sessions_now(&conn).await)
            }
            // emergency_access.rs, password_emergency_access, which reads
            // the grantor itself: here, before the change committed.
            "a legacy contact takes it over" => {
                user.set_password("takeover-hash", Some("takeover:user-key".to_owned()), true, None, &conn)
                    .await
                    .unwrap();
                answer(user.save_from(&read, &conn).await)
            }
            // organizations.rs, recover_account
            "account recovery" => {
                user.set_password("recovered-hash", Some("recovered:user-key".to_owned()), true, None, &conn)
                    .await
                    .unwrap();
                answer(user.save_from(&read, &conn).await)
            }
            // auth.rs, the expired stamp exception
            "an expired stamp exception" => {
                user.reset_stamp_exception();
                answer(user.save_from(&read, &conn).await)
            }
            // accounts.rs, post_verify_email_token
            "an email address verified" => {
                user.verified_at = Some(Utc::now().naive_utc());
                answer(user.save(&conn).await)
            }
            _ => unreachable!("{what}"),
        }
    }

    /// A legacy contact's takeover through its endpoint, after her key
    /// changed: the grantor's account is read in the request, so it's the
    /// new one, and it's saved.
    async fn a_takeover_after_a_key_change(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let kit = kit("takeover", &conn).await;
        super::reproductions::change_key(&kit, &pool).await;
        let mut legacy =
            EmergencyAccess::find_by_uuid_and_grantor_uuid(&kit.legacy.uuid, &kit.mia.uuid, &conn).await.unwrap();
        legacy.status = EmergencyAccessStatus::RecoveryApproved as i32;
        legacy.save(&conn).await.unwrap();
        let data = json(json!({"newMasterPasswordHash": "takeover-hash", "key": "takeover:user-key"}));
        let session = signed_in(&kit.kin, &conn).await;
        let taken = password_emergency_access(
            kit.legacy.uuid.clone(),
            data,
            session,
            SignInMethod::master_password(),
            pool.get().await.unwrap(),
        );
        assert_eq!(answer(taken.await.map(drop)), Ok(()));
        let mia = User::find_by_uuid(&kit.mia.uuid, &conn).await.unwrap();
        assert!(mia.check_valid_password("takeover-hash"));
        assert_eq!((mia.akey.as_str(), mia.private_key.as_deref()), ("takeover:user-key", Some("new:private-key")));
    }

    crate::on_each_database!(a_takeover, 2, a_takeover_after_a_key_change);

    /// The session that changes the master password keeps working as before:
    /// its change is saved, and the key change its web vault sends next, with
    /// the account as it reads it then, is saved too.
    async fn the_session_changing_the_password_goes_on(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let kit = kit("password-session", &conn).await;
        super::reproductions::change_password(&kit, &pool).await;
        let after = User::find_by_uuid(&kit.mia.uuid, &conn).await.unwrap();
        assert!(after.stamp_exception.is_some(), "its next requests may use the old stamp");
        let mut change = key_change(&kit);
        change["oldMasterKeyAuthenticationHash"] = json!("other-hash");
        let data: KeyData = serde_json::from_value(change).unwrap();
        let changed = post_rotatekey(Json(data), signed_in(&kit.mia, &conn).await, pool.get().await.unwrap(), nt());
        assert_eq!(answer(changed.await), Ok(()));
        assert_eq!(User::find_by_uuid(&kit.mia.uuid, &conn).await.unwrap().akey, "new:user-key");
    }

    crate::on_each_database!(the_password_session, 2, the_session_changing_the_password_goes_on);

    /// Writes that aren't under her key aren't refused for a session that
    /// ended: Acme's item, which is under Acme's key, and her own item put in
    /// the trash, which changes only when. Her other session's ordinary saves
    /// after the key change go on too.
    async fn what_isnt_under_the_key_is_saved(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let kit = kit("not-under", &conn).await;
        let stale = signed_in(&kit.mia, &conn).await;
        super::reproductions::change_key(&kit, &pool).await;
        // Acme's, from the session that ended.
        let mut shared = Cipher::find_by_uuid(&kit.shared.uuid, &conn).await.unwrap();
        let data = serde_json::from_value(json!({
            "type": 2, "encryptedFor": kit.mia.uuid, "organizationId": kit.acme.uuid, "name": "acme:edited",
            "secureNote": {},
        }))
        .unwrap();
        let notify = nt();
        let edited = update_cipher_from_data(
            &mut shared,
            data,
            &stale,
            None,
            &conn,
            &notify,
            UpdateType::SyncCipherUpdate,
            ItemSave::Edit,
        );
        assert_eq!(answer(edited.await), Ok(()));
        let trashed =
            super::super::ciphers::delete_cipher_put(kit.item.uuid.clone(), stale, pool.get().await.unwrap(), nt());
        assert_eq!(answer(trashed.await), Ok(()));
        let item = Cipher::find_by_uuid(&kit.item.uuid, &conn).await.unwrap();
        assert_eq!((item.name.as_str(), item.deleted_at.is_some()), ("new:item", true));
        // Her new session's ordinary saves.
        let mut account = User::find_by_uuid(&kit.mia.uuid, &conn).await.unwrap();
        account.name = "Mia M.".to_owned();
        account.save(&conn).await.unwrap();
        let mut send = Send::find_by_uuid(&kit.send.uuid, &conn).await.unwrap();
        send.disabled = true;
        send.save(&conn).await.unwrap();
        let after = User::find_by_uuid(&kit.mia.uuid, &conn).await.unwrap();
        assert_eq!((after.name.as_str(), after.akey.as_str()), ("Mia M.", "new:user-key"));
    }

    crate::on_each_database!(what_isnt_under_the_key, 2, what_isnt_under_the_key_is_saved);

    /// A membership's recovery key changes only with its own saves: a
    /// withdrawal clears only it, and an enrollment from a session that
    /// ended is refused. An uploaded file's size is saved without its name
    /// and key.
    async fn a_key_changes_only_with_its_own_save(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let kit = kit("own-saves", &conn).await;
        let stale = SignedIn::of(&kit.mia);
        let mut file = Attachment::find_by_id(&kit.file.id, &conn).await.unwrap();
        super::reproductions::change_key(&kit, &pool).await;
        let mut member = Membership::find_by_uuid_and_org(&kit.in_acme.uuid, &kit.acme.uuid, &conn).await.unwrap();
        member.reset_password_key = Some("stale:recovery".to_owned());
        assert_eq!(answer(member.save_signed_in(&stale, &conn).await), ended());
        member.forget_recovery_key(&conn).await.unwrap();
        let stored = Membership::find_by_uuid_and_org(&kit.in_acme.uuid, &kit.acme.uuid, &conn).await.unwrap();
        assert_eq!((stored.reset_password_key, stored.atype), (None, kit.in_acme.atype));
        file.file_size = 11;
        file.save_size(&conn).await.unwrap();
        let stored = Attachment::find_by_id(&kit.file.id, &conn).await.unwrap();
        assert_eq!((stored.file_size, stored.akey.as_deref()), (11, Some("new:file-key")));
        // And without the session's check, an item's save needs none.
        let fresh = SignedIn::of(&User::find_by_uuid(&kit.mia.uuid, &conn).await.unwrap());
        let mut folder = Folder::new(kit.mia.uuid.clone(), "new:other".to_owned());
        assert_eq!(answer(folder.save_signed_in(&fresh, &conn).await), Ok(()));
        let settings = UserSettings::save(&kit.mia.uuid, Some(&stale), "2.YQ==|YQ==|YQ==", &conn).await;
        assert_eq!(settings.map(drop).map_err(|e| (e.status_code(), e.message().to_owned())), ended());
    }

    crate::on_each_database!(own_saves, 2, a_key_changes_only_with_its_own_save);

    /// An item saved (a new one, and an edit) by a session whose sign-in
    /// check passed before her sessions ended: `save_items` checks the
    /// session under its first lock, so each is refused as an ended
    /// session's (401) and every row stays as it was. The same save from a
    /// session signed in after that is saved.
    async fn an_item_from_a_session_that_ended_is_refused(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        for (n, what) in ["a new item", "an item edited"].into_iter().enumerate() {
            let kit = kit(&format!("item-ended{n}"), &conn).await;
            let session = signed_in(&kit.mia, &conn).await;
            // Another of her devices ends every session, after this one's
            // sign-in check.
            let mut mia = User::find_by_uuid(&kit.mia.uuid, &conn).await.unwrap();
            mia.end_sessions_now(&conn).await.unwrap();
            let rows = conn.every_row().await;
            assert_eq!(write(what, &kit, session, &pool).await, ended(), "{what}");
            assert_eq!(changed(&rows, &conn.every_row().await), Vec::<String>::new(), "{what}");
            let fresh = signed_in(&mia, &conn).await;
            assert_eq!(write(what, &kit, fresh, &pool).await, Ok(()), "{what}, from a session signed in after");
        }
    }

    crate::on_each_database!(an_item_from_a_session_that_ended, 2, an_item_from_a_session_that_ended_is_refused);

    // ---- A save next to a key change, in either order

    /// Each write under her key from a session, through its endpoint, at the
    /// same moment as her key change, many times, either one started first:
    /// each finishes (no deadlock, which PostgreSQL would end with an error),
    /// and the two are saved one after the other. Either the write came
    /// first and was saved, and the key change then saved everything, or was
    /// refused because it had changed what it checked; or the key change came
    /// first, and the write was refused as an ended session's. Never both
    /// refused, and nothing written under the old key stays.
    async fn each_write_next_to_a_key_change(pool: DbPool) {
        const TRIES: usize = 6;
        let conn = pool.get().await.unwrap();
        for (k, what) in WRITES.into_iter().enumerate() {
            for n in 0..TRIES {
                let kit = Arc::new(kit(&format!("race{k}-{n}"), &conn).await);
                let session = signed_in(&kit.mia, &conn).await;
                let start = Arc::new(tokio::sync::Barrier::new(2));
                let change = {
                    let (kit, pool, start) = (Arc::clone(&kit), pool.clone(), Arc::clone(&start));
                    tokio::spawn(async move {
                        let conn = pool.get().await.unwrap();
                        let headers = signed_in(&kit.mia, &conn).await;
                        let data: KeyData = serde_json::from_value(key_change(&kit)).unwrap();
                        start.wait().await;
                        if n % 2 == 1 {
                            tokio::task::yield_now().await;
                        }
                        answer(post_rotatekey(Json(data), headers, conn, nt()).await)
                    })
                };
                let written = {
                    let (kit, pool, start) = (Arc::clone(&kit), pool.clone(), Arc::clone(&start));
                    tokio::spawn(async move {
                        start.wait().await;
                        if n % 2 == 0 {
                            tokio::task::yield_now().await;
                        }
                        super::reproductions::write_or_enroll(what, &kit, session, &pool).await
                    })
                };
                let (changed_key, written) = (change.await.unwrap(), written.await.unwrap());
                let what = format!("{what}, try {n}");
                match (&changed_key, &written) {
                    // A sign-in's approval that comes after the key change finds
                    // its request gone with the account's sessions (end_ways_in)
                    // or its own session over: refused either way, nothing kept.
                    (Ok(()), Err(_)) if what.starts_with("a sign-in approved") => assert!(
                        written == ended()
                            || written == Err((404, "This sign-in request has expired or was answered".to_owned())),
                        "{what}: {written:?}"
                    ),
                    (Ok(()), Err(_)) => assert_eq!(written, ended(), "{what}"),
                    (Err((400, message)), Ok(())) => assert!(
                        [CHANGED_MEANWHILE, "All existing ciphers must be included in the rotation"]
                            .iter()
                            .chain(&["All existing folders must be included in the rotation"])
                            .chain(&["All existing sends must be included in the rotation"])
                            .chain(&["All existing emergency access keys must be included in the rotation"])
                            .any(|m| m == message),
                        "{what}: {message}"
                    ),
                    (Ok(()), Ok(())) => {}
                    _ => panic!("{what}: the key change {changed_key:?}, the write {written:?}"),
                }
                if changed_key.is_ok() {
                    // A file added before the key change read the account
                    // isn't in its request (DESIGN.md, "Not covered").
                    let known = |row: &str| what.starts_with("a new file") && row.contains("stale:file");
                    let stale = stale_rows(&kit, &conn).await.into_iter().filter(|row| !known(row)).count();
                    assert_eq!(stale, 0, "{what}: something under the old key stayed");
                }
            }
        }
    }

    crate::on_each_database!(writes_next_to_a_key_change, 4, each_write_next_to_a_key_change);

    /// Her rows that something from a session that ended wrote ("stale:"),
    /// and not another try's.
    async fn stale_rows(kit: &super::reproductions::Kit, conn: &crate::db::DbConn) -> Vec<String> {
        let rows = conn.every_row().await;
        let hers = |row: &String| row.contains(&*kit.mia.uuid) || row.contains(&*kit.item.uuid);
        rows.into_values().flatten().filter(|row| row.contains("stale:") && hers(row)).collect()
    }

    /// A key change's locks on PostgreSQL, while a write under her key from a
    /// session holds its own, and the other way round: with the write first,
    /// the key change waits for it; with the key change first (held up at its
    /// sessions' end, the last thing it writes, by another request's lock on
    /// her device), the write waits for it. Neither waits for the other while
    /// holding what the other needs, so PostgreSQL never ends one as a
    /// deadlock, and whichever comes second sees the first.
    #[cfg(postgresql)]
    mod in_either_order {
        use super::{
            super::{
                super::keykeeper_whole_saves::{ArchiveChange, Import, PreparedItem, save_items},
                reproductions::{ANOTHER_SAVE, Kit},
            },
            *,
        };
        use crate::db::{
            DbConn, DbConnInner,
            models::{AuthRequest, DeviceId},
            schema::devices,
        };

        type Write =
            for<'a> fn(&'a Kit, &'a SignedIn, &'a DbConn) -> futures::future::BoxFuture<'a, Result<(), (u16, String)>>;

        fn writes() -> Vec<(&'static str, Write)> {
            vec![
                ("an item", |kit, signed_in, conn| {
                    Box::pin(async move {
                        let mut cipher = Cipher::find_by_uuid(&kit.item.uuid, conn).await.unwrap();
                        cipher.name = "stale:item".to_owned();
                        let now = Utc::now().naive_utc();
                        cipher.updated_at = now;
                        let item = PreparedItem {
                            cipher,
                            history: crate::db::models::History::Saved,
                            attachments: Vec::new(),
                            folder: None,
                            favorite: None,
                            archived: ArchiveChange::Keep,
                            collections: Vec::new(),
                        };
                        answer(save_items(vec![item], &kit.mia.uuid, Some(signed_in), Vec::new(), now, conn).await)
                    })
                }),
                ("a folder", |kit, signed_in, conn| {
                    Box::pin(async move {
                        let mut folder = Folder::new(kit.mia.uuid.clone(), "stale:folder".to_owned());
                        answer(folder.save_signed_in(signed_in, conn).await)
                    })
                }),
                ("a Send", |kit, signed_in, conn| {
                    Box::pin(async move {
                        let mut send = Send::find_by_uuid(&kit.send.uuid, conn).await.unwrap();
                        send.akey = "stale:send".to_owned();
                        answer(send.save_signed_in(signed_in, conn).await)
                    })
                }),
                ("a legacy contact", |kit, signed_in, conn| {
                    Box::pin(async move {
                        let mut contact =
                            EmergencyAccess::find_by_uuid_and_grantor_uuid(&kit.waiting.uuid, &kit.mia.uuid, conn)
                                .await
                                .unwrap();
                        let read = crate::db::models::ContactRead::of(&contact);
                        contact.status = EmergencyAccessStatus::Confirmed as i32;
                        contact.key_encrypted = Some("stale:legacy".to_owned());
                        // As confirming it saves it (emergency_access.rs).
                        let columns = [crate::db::models::ContactColumn::Status, crate::db::models::ContactColumn::Key];
                        answer(contact.save_from(&read, &columns, Some(signed_in), conn).await)
                    })
                }),
                ("an enrollment", |kit, signed_in, conn| {
                    Box::pin(async move {
                        let mut member =
                            Membership::find_by_uuid_and_org(&kit.in_acme.uuid, &kit.acme.uuid, conn).await.unwrap();
                        member.reset_password_key = Some("stale:recovery".to_owned());
                        answer(member.save_signed_in(signed_in, conn).await)
                    })
                }),
                ("a file", |kit, signed_in, conn| {
                    Box::pin(async move {
                        let mut file = Attachment::find_by_id(&kit.file.id, conn).await.unwrap();
                        file.akey = Some("stale:file-key".to_owned());
                        answer(file.save_signed_in(Some(signed_in), conn).await)
                    })
                }),
                ("settings", |kit, signed_in, conn| {
                    Box::pin(async move {
                        let saved = UserSettings::save(&kit.mia.uuid, Some(signed_in), "2.YQ==|YQ==|YQ==", conn).await;
                        answer(saved.map(drop))
                    })
                }),
                ("an import", |kit, signed_in, conn| {
                    Box::pin(async move {
                        let import = Import {
                            folders: vec![Folder::new(kit.mia.uuid.clone(), "stale:imported".to_owned())],
                            signed_in: Some(signed_in.clone()),
                            ..Import::default()
                        };
                        answer(import.save(&kit.mia.uuid, conn).await)
                    })
                }),
                ("an approval", |kit, signed_in, conn| {
                    Box::pin(async move {
                        let mut request = AuthRequest::new(
                            kit.mia.uuid.clone(),
                            DeviceId::from(format!("phone-{}", kit.who)),
                            1,
                            "127.0.0.1".to_owned(),
                            "code".to_owned(),
                            "public-key".to_owned(),
                        );
                        request.save(conn).await.unwrap();
                        request.enc_key = Some("stale:approval".to_owned());
                        request.approved = Some(true);
                        answer(request.save_signed_in(signed_in, conn).await.map(drop))
                    })
                }),
                ("her account", |kit, _, conn| {
                    Box::pin(async move {
                        let mut user = User::find_by_uuid(&kit.mia.uuid, conn).await.unwrap();
                        let read = Credentials::of(&user);
                        user.set_password("stale-hash", Some("stale:user-key".to_owned()), true, None, conn)
                            .await
                            .unwrap();
                        answer(user.save_from(&read, conn).await)
                    })
                }),
                ("her sessions' end", |kit, _, conn| {
                    Box::pin(async move {
                        let mut user = User::find_by_uuid(&kit.mia.uuid, conn).await.unwrap();
                        answer(user.end_sessions_now(conn).await)
                    })
                }),
                ("an admin's change to her membership", |kit, _, conn| {
                    Box::pin(async move {
                        let member =
                            Membership::find_by_uuid_and_org(&kit.in_acme.uuid, &kit.acme.uuid, conn).await.unwrap();
                        answer(member.save(conn).await)
                    })
                }),
            ]
        }

        /// The write first: it holds its locks in a transaction that commits
        /// later, as a request still saving does.
        #[rocket::async_test]
        #[ignore = "needs a PostgreSQL server, named by KK_TEST_POSTGRESQL_URL"]
        async fn the_write_first_on_postgresql() {
            let pool = DbPool::for_test_postgresql_pool_of(4);
            let conn = pool.get().await.unwrap();
            for (n, (what, write)) in writes().into_iter().enumerate() {
                let kit = Arc::new(kit(&format!("write-first{n}"), &conn).await);
                let signed_in = SignedIn::of(&User::find_by_uuid(&kit.mia.uuid, &conn).await.unwrap());
                let other = pool.another_request().await;
                assert_eq!(write(&kit, &signed_in, &other).await, Ok(()), "{what}");
                let change = {
                    let (kit, pool) = (Arc::clone(&kit), pool.clone());
                    tokio::spawn(async move { super::super::reproductions::try_change_key(&kit, &pool).await })
                };
                tokio::time::sleep(ANOTHER_SAVE).await;
                let waits = !change.is_finished();
                other.commit_after(std::time::Duration::ZERO).await.unwrap();
                let changed_key = change.await.unwrap();
                assert!(waits, "{what}: the key change waits for the write");
                assert!(
                    changed_key.is_ok() || changed_key == Err((400, CHANGED_MEANWHILE.to_owned())),
                    "{what}: {changed_key:?}"
                );
            }
        }

        /// The key change first: it's held up at its last write, by another
        /// request holding her device's row, while it holds her account's.
        #[rocket::async_test]
        #[ignore = "needs a PostgreSQL server, named by KK_TEST_POSTGRESQL_URL"]
        async fn the_key_change_first_on_postgresql() {
            let pool = DbPool::for_test_postgresql_pool_of(5);
            let conn = pool.get().await.unwrap();
            for (n, (what, write)) in writes().into_iter().enumerate() {
                let kit = Arc::new(kit(&format!("change-first{n}"), &conn).await);
                let signed_in = SignedIn::of(&User::find_by_uuid(&kit.mia.uuid, &conn).await.unwrap());
                let holding = pool.another_request().await;
                let id = kit.mia.uuid.clone();
                holding
                    .run(move |conn| match conn {
                        DbConnInner::Postgresql(pg) => devices::table
                            .filter(devices::user_uuid.eq(id))
                            .select(devices::uuid)
                            .for_update()
                            .load::<DeviceId>(pg)
                            .map(drop),
                        #[cfg(sqlite)]
                        DbConnInner::Sqlite(_) => unreachable!(),
                    })
                    .await
                    .unwrap();
                let change = {
                    let (kit, pool) = (Arc::clone(&kit), pool.clone());
                    tokio::spawn(async move { super::super::reproductions::try_change_key(&kit, &pool).await })
                };
                tokio::time::sleep(ANOTHER_SAVE).await;
                assert!(!change.is_finished(), "{what}: the key change waits at its sessions' end");
                let written = {
                    let (kit, pool, signed_in) = (Arc::clone(&kit), pool.clone(), signed_in.clone());
                    tokio::spawn(async move {
                        let conn = pool.get().await.unwrap();
                        write(&kit, &signed_in, &conn).await
                    })
                };
                tokio::time::sleep(ANOTHER_SAVE).await;
                let waits = !written.is_finished();
                holding.commit_after(std::time::Duration::ZERO).await.unwrap();
                assert_eq!(change.await.unwrap(), Ok(()), "{what}");
                let written = written.await.unwrap();
                assert!(waits, "{what}: the write waits for the key change");
                match what {
                    "her account" | "her sessions' end" | "an admin's change to her membership" => {
                        assert!(written.is_ok() || written == refused(), "{what}: {written:?}");
                    }
                    _ => assert_eq!(written, ended(), "{what}"),
                }
                assert_eq!(stale_rows(&kit, &conn).await, Vec::<String>::new(), "{what}");
            }
        }
    }

    /// On PostgreSQL, a new item from a session that signed in before her key
    /// change, written while the key change holds its locks and hasn't
    /// committed: it waits for the key change, and is refused as an ended
    /// session's. Before, nothing it took conflicted with the key change's
    /// locks, so it was saved before the key change committed, under the old
    /// key, and the key change didn't know.
    #[cfg(postgresql)]
    #[rocket::async_test]
    #[ignore = "needs a PostgreSQL server, named by KK_TEST_POSTGRESQL_URL"]
    async fn a_new_item_while_a_key_change_commits_on_postgresql() {
        use super::reproductions::ANOTHER_SAVE;
        use crate::db::{DbConnInner, models::DeviceId, schema::devices};

        let pool = DbPool::for_test_postgresql_pool_of(5);
        let conn = pool.get().await.unwrap();
        let kit = Arc::new(kit("before-commit", &conn).await);
        let stale = signed_in(&kit.mia, &conn).await;
        let holding = pool.another_request().await;
        let id = kit.mia.uuid.clone();
        holding
            .run(move |conn| match conn {
                DbConnInner::Postgresql(pg) => devices::table
                    .filter(devices::user_uuid.eq(id))
                    .select(devices::uuid)
                    .for_update()
                    .load::<DeviceId>(pg)
                    .map(drop),
                #[cfg(sqlite)]
                DbConnInner::Sqlite(_) => unreachable!(),
            })
            .await
            .unwrap();
        let change = {
            let (kit, pool) = (Arc::clone(&kit), pool.clone());
            tokio::spawn(async move { super::reproductions::try_change_key(&kit, &pool).await })
        };
        tokio::time::sleep(ANOTHER_SAVE).await;
        let written = {
            let (kit, pool) = (Arc::clone(&kit), pool.clone());
            tokio::spawn(async move { super::reproductions::write_or_enroll("a new item", &kit, stale, &pool).await })
        };
        tokio::time::sleep(ANOTHER_SAVE).await;
        holding.commit_after(std::time::Duration::ZERO).await.unwrap();
        assert_eq!(change.await.unwrap(), Ok(()));
        assert_eq!(written.await.unwrap(), ended());
        assert_eq!(stale_rows(&kit, &conn).await, Vec::<String>::new());
    }
}

/// How the code saves an enrollment in account recovery from a session.
#[cfg(test)]
async fn enroll_as(
    member: &crate::db::models::Membership,
    session: &crate::auth::Headers,
    conn: &crate::db::DbConn,
) -> Result<(), (u16, String)> {
    let signed_in = crate::db::models::SignedIn::of(&session.user);
    reproductions::answer(member.save_signed_in(&signed_in, conn).await)
}

/// Keykeeper: a sign-in request is answered once (DESIGN.md, "Approving a
/// sign-in from another device", "Once"). Two approving sessions can both
/// read a request while it waits (put_auth_request's read, and its
/// `approved.is_some()` check); so can an approval and a denial, or a
/// "Resend" that replaces the request. Whichever answer is saved first wins,
/// and the other is told so, with nothing changed. The first test is the
/// review's QS4-R1 test (keykeeper-board, audits/2026-12-22-claude-review-qs4.md),
/// which failed before the answers were one conditional statement each.
#[cfg(test)]
mod answered_once {
    use super::reproductions::person;
    use crate::db::{
        DbConn, DbPool,
        models::{AuthRequest, DeviceId, SignedIn, User},
    };

    async fn waiting(who: &User, device: &str, conn: &DbConn) -> AuthRequest {
        let request = AuthRequest::new(
            who.uuid.clone(),
            DeviceId::from(device.to_owned()),
            1,
            "127.0.0.1".to_owned(),
            "code".to_owned(),
            "public-key".to_owned(),
        );
        request.save(conn).await.unwrap();
        AuthRequest::find_by_uuid(&request.uuid, conn).await.unwrap()
    }

    fn approved(mut request: AuthRequest, key: &str) -> AuthRequest {
        request.approved = Some(true);
        request.enc_key = Some(key.to_owned());
        request.response_device_id = Some(DeviceId::from("laptop".to_owned()));
        request.response_date = Some(chrono::Utc::now().naive_utc());
        request
    }

    /// The first approval is saved and the device that asked signs in with
    /// it; then the second's save lands. It must not make the used approval
    /// usable again, nor replace the key the device already read.
    async fn a_second_approval_doesnt_undo_the_first(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let mia = person("mia-twice", &conn).await;
        let signed_in = SignedIn::of(&mia);
        let first = waiting(&mia, "phone-twice", &conn).await;
        let second = AuthRequest::find_by_uuid(&first.uuid, &conn).await.unwrap();
        assert!(first.approved.is_none() && second.approved.is_none());
        let id = first.uuid.clone();
        assert!(approved(first, "first:approval").save_signed_in(&signed_in, &conn).await.unwrap());
        // The device that asked signs in with it (identity.rs), once.
        assert!(AuthRequest::set_authentication_date(&id, &conn).await.unwrap());
        assert!(!approved(second, "second:approval").save_signed_in(&signed_in, &conn).await.unwrap());
        let stored = AuthRequest::find_by_uuid(&id, &conn).await.unwrap();
        assert!(stored.authentication_date.is_some(), "the approval it signed in with is usable again");
        assert_eq!(stored.enc_key.as_deref(), Some("first:approval"));
        // Nor before the device signs in: a second approval of an answered
        // request isn't saved either.
        let again = waiting(&mia, "phone-again", &conn).await;
        let racing = AuthRequest::find_by_uuid(&again.uuid, &conn).await.unwrap();
        let id = again.uuid.clone();
        assert!(approved(again, "first:approval").save_signed_in(&signed_in, &conn).await.unwrap());
        assert!(!approved(racing, "second:approval").save_signed_in(&signed_in, &conn).await.unwrap());
        let stored = AuthRequest::find_by_uuid(&id, &conn).await.unwrap();
        assert_eq!(stored.enc_key.as_deref(), Some("first:approval"));
    }

    crate::on_each_database!(second_approval, 2, a_second_approval_doesnt_undo_the_first);

    /// An approval that races a denial (or a "Resend", which deletes the
    /// waiting request) isn't saved, and says so; a denial that races an
    /// approval doesn't delete it, and says so; a second denial is told the
    /// first came.
    async fn an_approval_and_a_denial_dont_both_count(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let mia = person("mia-deny", &conn).await;
        let signed_in = SignedIn::of(&mia);

        let denied = waiting(&mia, "phone-denied", &conn).await;
        let late = AuthRequest::find_by_uuid(&denied.uuid, &conn).await.unwrap();
        assert!(denied.delete_unanswered(&conn).await.unwrap());
        assert!(!approved(late, "too:late").save_signed_in(&signed_in, &conn).await.unwrap());
        assert!(AuthRequest::find_by_uuid(&denied.uuid, &conn).await.is_none());
        assert!(!denied.delete_unanswered(&conn).await.unwrap(), "a second denial");

        let first = waiting(&mia, "phone-approved", &conn).await;
        let late = AuthRequest::find_by_uuid(&first.uuid, &conn).await.unwrap();
        let id = first.uuid.clone();
        assert!(approved(first, "approval").save_signed_in(&signed_in, &conn).await.unwrap());
        assert!(!late.delete_unanswered(&conn).await.unwrap());
        let stored = AuthRequest::find_by_uuid(&id, &conn).await.unwrap();
        assert_eq!((stored.approved, stored.enc_key.as_deref()), (Some(true), Some("approval")));
    }

    crate::on_each_database!(approval_or_denial, 2, an_approval_and_a_denial_dont_both_count);
}
