use super::*;
use crate::{
    auth::AuthMethod,
    db::{
        DbPool,
        keykeeper_schema::{keykeeper_recovery_helpers as rows, keykeeper_recovery_requests as parents},
        models::{
            Msp, MspRole, MspStaff,
            keykeeper_recovery::{AccountRecovery, RequestKind, RequestState},
            keykeeper_recovery_helpers::commitment,
        },
    },
    keykeeper_hybrid::Purpose,
    util::get_uuid,
};
use chrono::{TimeDelta, Utc};
use data_encoding::HEXLOWER;
use diesel::prelude::*;
use recovery::tests::{PASSWORD, SENDS_EMAIL, account, sent, signed_in, state, waiting};
use seal::ValueKind::{Approval, Half};
use std::{fs, sync::LazyLock};

static V: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../../keykeeper_recovery/vectors/recovery-helpers-v1.json")).unwrap()
});
static KEY: LazyLock<seal::Key> =
    LazyLock::new(|| seal::for_test(&BASE64.decode(text(&V["seal"], "secret").as_bytes()).unwrap()));
fn text<'a>(row: &'a Value, key: &str) -> &'a str {
    row[key].as_str().unwrap()
}
fn hex(row: &Value, key: &str) -> Vec<u8> {
    HEXLOWER.decode(text(row, key).as_bytes()).unwrap()
}
/// A refusal, by the words the person reads.
#[track_caller]
fn says<T>(result: ApiResult<T>, words: &str) {
    match result {
        Ok(_) => panic!("taken, not refused with {words:?}"),
        Err(error) => assert!(error.message().contains(words), "{:?} instead of {words:?}", error.message()),
    }
}

/// The same, for a step inside the transaction.
#[track_caller]
fn stops<T>(result: QueryResult<T>, words: &str) {
    match result {
        Ok(_) => panic!("taken, not refused with {words:?}"),
        Err(error) => assert!(error.to_string().contains(words), "{error} instead of {words:?}"),
    }
}

const CHANGED: &str = "This helper changed. Check again.";
const ROUND: &str = "This comparison has ended. Check again.";
const COUNTER: &str = "Your helper list changed. Reload, then try again.";
const STAFF: &str = "MSP staff can't name helpers or be helpers.";

fn public(name: &str) -> &'static str {
    text(V["keys"].as_array().unwrap().iter().find(|k| k["name"] == name).unwrap(), "publicKey")
}

/// A notice that ends in a family's or a person's name has one period, also
/// when the name ends in one.
#[test]
fn a_notice_that_ends_in_a_name_has_one_period() {
    for (family, end) in [("Harbor Print Co.", "Harbor Print Co."), ("Acme Dental", "Acme Dental.")] {
        assert_eq!(turned_off_words("Ana", family), format!("Ana turned off family helpers for {end}"));
        assert_eq!(not_your_helper_words("Ana", family), format!("Ana is no longer your helper through {end}"));
        assert_eq!(not_helping_words("Ana", family), format!("You no longer help Ana through {end}"));
    }
    for (person, end) in [("Sam Hill Jr.", "Sam Hill Jr."), ("Ana Lopez", "Ana Lopez.")] {
        assert_eq!(
            not_helping_since_words(&format!("{person} turned on Strict"), person),
            format!("{person} turned on Strict, so you no longer help {end}")
        );
    }
}

/// Every route the server mounts, mounted as it mounts them: Rocket refuses to
/// start when two take the same request at the same rank, which only shows
/// when it starts (twice so far with the helpers' routes).
#[rocket::async_test]
async fn no_two_routes_take_the_same_request() {
    let rocket = rocket::build()
        .mount("/", crate::api::web_routes())
        .mount("/api", crate::api::core_routes())
        .mount("/admin", crate::api::admin_routes())
        .mount("/events", crate::api::core_events_routes())
        .mount("/identity", crate::api::identity_routes())
        .mount("/icons", crate::api::icons_routes())
        .mount("/notifications", crate::api::notifications_routes())
        .mount("/scim", crate::api::scim_routes());
    // Without the server's managed state it may stop for other reasons; only
    // a collision fails this.
    if let Err(e) = rocket.ignite().await {
        assert!(!matches!(e.kind(), rocket::error::ErrorKind::Collisions(_)), "{e:?}");
    }
}

#[test]
fn file_must_be_separate() {
    let root = std::env::temp_dir().join(get_uuid());
    let data = root.join("data");
    fs::create_dir_all(&data).unwrap();
    let inside = data.join("seal");
    let outside = root.join("seal");
    let load = |file: &std::path::Path| seal::load(data.to_str().unwrap(), file.to_str(), &[1; 32]);
    assert!(seal::load("", None, &[]).unwrap().is_none());
    fs::write(&inside, text(&V["seal"], "secret")).unwrap();
    let inside_data = "RECOVERY_SEAL_KEY_FILE must be outside DATA_FOLDER";
    says(load(&inside), inside_data);
    says(load(&data.join("../data/seal")), inside_data);
    #[cfg(unix)]
    {
        let link = root.join("alias");
        std::os::unix::fs::symlink(&inside, &link).unwrap();
        says(load(&link), inside_data);
        let alias = root.join("alias-data");
        std::os::unix::fs::symlink(&data, &alias).unwrap();
        says(seal::load(alias.to_str().unwrap(), inside.to_str(), &[]), inside_data);
    }
    fs::write(&outside, "bad").unwrap();
    says(load(&outside), "Can't use RECOVERY_SEAL_KEY_FILE because");
    fs::write(&outside, BASE64.encode(&[1; 32])).unwrap();
    says(load(&outside), "RECOVERY_SEAL_KEY_FILE needs a secret of its own.");
    fs::copy(inside, &outside).unwrap();
    assert!(load(&outside).unwrap().is_some());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn seals_and_refusals() {
    for e in V["entries"].as_array().unwrap() {
        let (id, user) = (text(e, "id"), text(e, "personId"));
        for (kind, field) in [(Half, "serverHalf"), (Approval, "approvalKey")] {
            let sealed = text(&e[format!("{field}Sealed")], "sealed");
            let bytes = hex(e, field);
            assert_eq!(*KEY.open(kind, id, user, sealed).unwrap(), bytes);
            let saved = KEY.seal(kind, id, user, &BASE64.encode(&bytes)).unwrap();
            assert_eq!(*KEY.open(kind, id, user, &saved).unwrap(), bytes);
            assert!(KEY.seal(kind, id, user, &BASE64.encode(&bytes[1..])).is_err());
        }
    }
    let other = seal::for_test(&[0x11; 32]);
    for r in V["sealRefusals"].as_array().unwrap() {
        let key = if r["secret"] == "another" {
            &other
        } else {
            &*KEY
        };
        let kind = if r["kind"] == "half" {
            Half
        } else {
            Approval
        };
        assert!(key.open(kind, text(r, "entryId"), text(r, "userId"), text(r, "sealed")).is_none(), "{}", r["name"]);
    }
}

#[test]
fn forms_and_commitments() {
    for (cases, purpose, field) in
        [("helperHalves", Purpose::RecoveryHelper, "helperKey"), ("handOffs", Purpose::RecoveryHandOff, "request")]
    {
        for r in V["forms"][cases].as_array().unwrap() {
            assert_eq!(
                keykeeper_hybrid::wrap(text(r, "value"), purpose, public(text(r, field))).is_ok(),
                r["valid"],
                "{}",
                r["name"]
            );
        }
    }
    for r in V["forms"]["thirtyTwoBytes"].as_array().unwrap() {
        assert_eq!(check_32(text(r, "value").into()).is_ok(), r["valid"]);
    }
    for c in V["confirms"].as_array().unwrap() {
        let nonce = thirty_two_bytes(text(c, "helperNonce")).unwrap();
        assert_eq!(
            commitment(
                text(c, "entryId"),
                u8::try_from(c["round"].as_u64().unwrap()).unwrap(),
                &hex(c, "helperKeySha256"),
                &nonce
            ),
            c["commitment"]
        );
    }
    for bad in ["", "2.x|y|z", "2.||", "1.x|y|z"] {
        assert!(type_two(bad.into()).is_err());
    }
}

async fn app(user: &User, device: &str, db: &DbConn) -> Headers {
    let mut headers = signed_in(user, device, db).await;
    headers.device.atype = 3;
    headers
}
fn method() -> SignInMethod {
    SignInMethod::master_password()
}
async fn name(user: &User, email: &str, pool: &DbPool) -> JsonResult {
    let conn = pool.get().await.unwrap();
    name_helper(
        Json(Invitation {
            email: email.into(),
        }),
        app(user, "phone", &conn).await,
        method(),
        conn,
    )
    .await
}
async fn register(user: &User, device: &str, password: Option<&str>, pool: &DbPool) -> EmptyResult {
    let conn = pool.get().await.unwrap();
    let data = KeyData {
        public_key: public("cleo helper").into(),
        master_password_hash: password.map(str::to_owned),
    };
    add_key(device, Json(data), app(user, device, &conn).await, method(), conn).await
}
crate::on_each_database!(eligibility, 2, eligibility_test);
async fn eligibility_test(pool: DbPool) {
    let db = pool.get().await.unwrap();
    let ana = account("ana-helpers@example.test", None, &db).await;
    let ben = account("ben-helpers@example.test", None, &db).await;
    let mut headers = signed_in(&ana, "web", &db).await;
    for kind in 0..=26 {
        headers.device.atype = kind;
        assert_eq!(writer(&headers, &method()).is_ok(), matches!(kind, 0..=8 | 15 | 16 | 19 | 20));
    }
    assert!(session(&SignInMethod::by(AuthMethod::Sso)).is_ok());
    for how in [AuthMethod::UserApiKey, AuthMethod::AuthRequest] {
        assert!(session(&SignInMethod::by(how)).is_err());
    }
    says(seal::TEST_KEY.scope(None, name(&ana, &ben.email, &pool)).await, seal::OFF);
    seal::TEST_KEY
        .scope(Some(&KEY), async {
            says(SENDS_EMAIL.scope(false, name(&ana, &ben.email, &pool)).await, recovery::NO_EMAIL);
            SENDS_EMAIL
                .scope(true, async {
                    says(name(&ana, &ana.email.to_uppercase(), &pool).await, "Enter someone else's email.");
                    let mut row = AccountRecovery::new(&ana.uuid);
                    row.strict = true;
                    row.save(&db).await.unwrap();
                    says(name(&ana, &ben.email, &pool).await, recovery::STRICT_REFUSED);
                    row.strict = false;
                    row.save(&db).await.unwrap();
                    let msp = Msp::new("Test".into());
                    msp.insert(&db).await.unwrap();
                    MspStaff::new(msp.uuid, ben.uuid.clone(), MspRole::Admin).insert(&db).await.unwrap();
                    // Naming an MSP staff member's address answers as any address does,
                    // and they can't accept; nor can they name helpers of their own.
                    assert_eq!(name(&ana, &ben.email, &pool).await.unwrap().0, json!({"message":"Invitation sent"}));
                    let offered = Entry::helping(&ben.uuid, &ben.email, &db).await.unwrap()[0].uuid.clone();
                    says(Entry::join(SignedIn::of(&ben), &ben.email, &offered, "phone", &db).await, STAFF);
                    says(name(&ben, &ana.email, &pool).await, STAFF);
                    for i in 0..4 {
                        let email = format!("future-{i}@example.test");
                        assert_eq!(name(&ana, &email, &pool).await.unwrap().0, json!({"message":"Invitation sent"}));
                        assert!(sent(&email).iter().any(|s| s.contains("HelperInvitation")));
                    }
                    says(name(&ana, "sixth@example.test", &pool).await, "You can name up to five helpers.");
                    for password in [None, Some("wrong")] {
                        says(register(&ana, "one", password, &pool).await, "Invalid password");
                    }
                    assert!(HelperKey::all(&ana.uuid, &db).await.unwrap().is_empty());
                    for device in ["one", "two", "three"] {
                        register(&ana, device, Some(PASSWORD), &pool).await.unwrap();
                    }
                    says(register(&ana, "four", Some(PASSWORD), &pool).await, "You can help from up to three devices.");
                    assert_eq!(HelperKey::all(&ana.uuid, &db).await.unwrap().len(), 3);
                    assert!(sent(&ana.email).iter().any(|s| s.contains("HelperKeyAdded")));
                })
                .await;
        })
        .await;
}

fn list(counter: i64) -> List {
    List {
        sealed: text(&V["lists"][0], "sealed").into(),
        counter,
    }
}

fn confirmation(counter: i64, valid: bool) -> Json<Confirmation> {
    let e = &V["entries"][0];
    let wrap = if valid {
        e
    } else {
        &V["entries"][1]
    };
    Json(
        serde_json::from_value(json!({
            "masterPasswordHash":PASSWORD,"round":1,"helperList":list(counter).sealed,"helperListCounter":counter,
            "helperHalfWrap":wrap["helperHalfWrap"]["wrap"],"serverHalf":BASE64.encode(&hex(e,"serverHalf")),
            "approvalKey":BASE64.encode(&hex(e,"approvalKey")),"keyWrap":e["keyWrap"]
        }))
        .unwrap(),
    )
}

crate::on_each_database!(confirmation_and_replacement, 2, confirm_test);
async fn confirm_test(pool: DbPool) {
    seal::TEST_KEY.scope(Some(&KEY), SENDS_EMAIL.scope(true, run_confirmation(pool))).await;
}
async fn run_confirmation(pool: DbPool) {
    let db = pool.get().await.unwrap();
    let ana = account("ana-confirm@example.test", None, &db).await;
    let ben = account("ben-confirm@example.test", None, &db).await;
    let person = || SignedIn::of(&ana);
    let helper = || SignedIn::of(&ben);
    register(&ben, "phone", Some(PASSWORD), &pool).await.unwrap();
    name(&ana, &ben.email, &pool).await.unwrap();
    let id = Entry::helping(&ben.uuid, &ben.email, &db).await.unwrap()[0].uuid.clone();
    says(Entry::join(person(), &ana.email, &id, "phone", &db).await, CHANGED);
    let mut row = Entry::join(helper(), &ben.email, &id, "phone", &db).await.unwrap();
    let key = public("cleo helper");
    let nonce = BASE64.encode(&[7; 32]);
    let start = || Message::Commit {
        public_key: key.into(),
        commitment: commitment(&id, 1, &hex(&V["entries"][0], "helperKeySha256"), &[7; 32]),
    };
    let now = Utc::now().naive_utc();
    stops(row.relay(2, start(), key, now), ROUND);
    row.relay(1, start(), key, now).unwrap();
    stops(row.relay(2, start(), key, now + TimeDelta::minutes(14)), ROUND);
    let later = now + TimeDelta::minutes(15);
    stops(row.relay(1, Message::Person(nonce.clone()), key, later), ROUND);
    row.relay(2, start(), key, later).unwrap();
    row.relay(2, Message::BackOut, key, later).unwrap();
    row.relay(3, start(), key, later).unwrap();
    row.relay(3, Message::BackOut, key, later).unwrap();
    stops(row.relay(4, start(), key, later), ROUND);
    let relay = |user, device, message| Entry::compare(user, device, &id, 1, message, &db);
    says(relay(helper(), "other", start()).await, CHANGED);
    relay(helper(), "phone", start()).await.unwrap();
    says(relay(helper(), "phone", start()).await, ROUND);
    says(relay(helper(), "phone", Message::Reveal(nonce.clone())).await, ROUND);
    relay(person(), "desktop", Message::Person(nonce.clone())).await.unwrap();
    says(relay(person(), "desktop", Message::Person(nonce.clone())).await, ROUND);
    says(
        relay(helper(), "phone", Message::Reveal(BASE64.encode(&[8; 32]))).await,
        "That number doesn't match the commitment.",
    );
    relay(helper(), "phone", Message::Reveal(nonce.clone())).await.unwrap();
    says(relay(helper(), "phone", Message::Reveal(nonce)).await, ROUND);
    let save = async |counter, valid| {
        let conn = pool.get().await.unwrap();
        confirm(&id, confirmation(counter, valid), app(&ana, "desktop", &conn).await, method(), conn).await
    };
    let conn = pool.get().await.unwrap();
    let mut wrong = confirmation(1, true);
    wrong.master_password_hash = "wrong".into();
    says(confirm(&id, wrong, app(&ana, "desktop", &conn).await, method(), conn).await, "Invalid password");
    says(save(1, true).await, "couldn't save its record of you, so");
    let pin_copy = text(&V["entries"][0]["helperPin"], "sealed");
    relay(helper(), "phone", Message::Pin(pin_copy.into())).await.unwrap();
    says(relay(helper(), "phone", Message::Pin(pin_copy.into())).await, ROUND);
    says(save(1, false).await, keykeeper_hybrid::OTHER_RECIPIENT);
    for counter in [-1, 0, 2, i64::MAX] {
        says(save(counter, true).await, COUNTER);
    }
    assert!(AccountRecovery::find(&ana.uuid, &db).await.unwrap().is_none_or(|r| r.helper_list_counter == 0));
    save(1, true).await.unwrap();
    says(save(2, true).await, ROUND);
    let saved = Entry::for_person(&ana.uuid, &db).await.unwrap().remove(0);
    assert_eq!(saved.pin.as_deref(), Some(pin_copy));
    assert_eq!(
        *KEY.open(Half, &id, &ana.uuid, &saved.server_half_sealed.unwrap()).unwrap(),
        hex(&V["entries"][0], "serverHalf")
    );
    assert_eq!(
        *KEY.open(Approval, &id, &ana.uuid, &saved.approval_key_sealed.unwrap()).unwrap(),
        hex(&V["entries"][0], "approvalKey")
    );
    says(list(1).save(person(), vec![], None, &db).await, COUNTER);
    list(2).save(person(), vec![], None, &db).await.unwrap();
    assert_eq!(AccountRecovery::find(&ana.uuid, &db).await.unwrap().unwrap().helper_list_counter, 2);
    let request = waiting(&ana, RequestKind::Helper, None, &db).await;
    db.run(|conn| diesel::update(parents::table.find(&request.uuid)).set(parents::approved_by.eq(&id)).execute(conn))
        .await
        .unwrap();
    HelperKey::replace(helper(), "phone", Some(keykeeper_hybrid::stand_in::public_key("replacement")), true, &db)
        .await
        .unwrap();
    assert_eq!(state(&request, &db).await, Some(RequestState::Canceled));
    let row = Entry::for_person(&ana.uuid, &db).await.unwrap().remove(0);
    assert!(
        row.needs_new_halves
            && row.pin.is_none()
            && row.helper_half_wrap.is_none()
            && row.approval_key_sealed.is_none()
            && row.server_half_sealed.is_none()
            && row.key_wrap.is_none()
    );
    says(Entry::remove(person(), &id, false, false, None, &db).await, COUNTER);
    Entry::remove(person(), &id, false, false, Some(list(3)), &db).await.unwrap();
    assert!(Entry::for_person(&ana.uuid, &db).await.unwrap().is_empty());
}

crate::on_each_database!(stopping, 2, stop_test);
async fn stop_test(pool: DbPool) {
    let db = pool.get().await.unwrap();
    let ana = account("ana-stop@example.test", None, &db).await;
    let ben = account("ben-stop@example.test", None, &db).await;
    let helper = || SignedIn::of(&ben);
    let id = Entry::invite(SignedIn::of(&ana), ben.email.clone(), &db).await.unwrap();
    for device in ["one", "two", "three"] {
        HelperKey::replace(helper(), device, Some(public("cleo helper").into()), true, &db).await.unwrap();
        Entry::join(helper(), &ben.email, &id, device, &db).await.unwrap();
    }
    HelperKey::replace(helper(), "two", None, false, &db).await.unwrap();
    assert_eq!(Entry::for_person(&ana.uuid, &db).await.unwrap().len(), 2);
    let gone = Entry::remove(helper(), &id, true, false, None, &db).await.unwrap();
    assert_eq!(gone.entries.len(), 2);
    assert!(Entry::helping(&ben.uuid, &ben.email, &db).await.unwrap().is_empty());
}

crate::on_each_database!(list_and_devices, 2, list_and_devices_test);
async fn list_and_devices_test(pool: DbPool) {
    seal::TEST_KEY.scope(Some(&KEY), SENDS_EMAIL.scope(true, lists(pool))).await;
}

async fn lists(pool: DbPool) {
    let db = pool.get().await.unwrap();
    let ana = account("ana-list@example.test", None, &db).await;
    let ben = account("ben-list@example.test", None, &db).await;
    let id = Entry::invite(SignedIn::of(&ana), ben.email.clone(), &db).await.unwrap();
    let conn = pool.get().await.unwrap();
    let joined = accept(&id, app(&ben, "phone", &conn).await, method(), conn).await.unwrap();
    assert_eq!(joined["id"], id);
    register(&ben, "phone", Some(PASSWORD), &pool).await.unwrap();
    let nonce = BASE64.encode(&[6; 32]);
    let key = public("cleo helper");
    let commit = commitment(&id, 1, &hex(&V["entries"][0], "helperKeySha256"), &[6; 32]);
    let conn = pool.get().await.unwrap();
    helper_compare(
        &id,
        Json(HelperMessage {
            round: 1,
            commitment: Some(commit.clone()),
            public_key: Some(key.into()),
            helper_nonce: None,
        }),
        app(&ben, "phone", &conn).await,
        method(),
        conn,
    )
    .await
    .unwrap();
    let conn = pool.get().await.unwrap();
    let view = helpers(signed_in(&ana, "web", &conn).await, method(), conn).await.unwrap();
    assert_eq!(view["entries"][0]["comparisonKey"], key);
    assert_eq!(view["entries"][0]["commitment"], commit);
    let conn = pool.get().await.unwrap();
    person_compare(
        &id,
        Json(PersonMessage {
            round: 1,
            person_nonce: Some(nonce.clone()),
            back_out: false,
        }),
        app(&ana, "app", &conn).await,
        method(),
        conn,
    )
    .await
    .unwrap();
    let conn = pool.get().await.unwrap();
    helper_compare(
        &id,
        Json(HelperMessage {
            round: 1,
            commitment: None,
            public_key: None,
            helper_nonce: Some(nonce),
        }),
        app(&ben, "phone", &conn).await,
        method(),
        conn,
    )
    .await
    .unwrap();
    let copy = text(&V["entries"][0]["helperPin"], "sealed");
    let conn = pool.get().await.unwrap();
    pin(
        &id,
        Json(Pin {
            round: 1,
            pin: copy.into(),
        }),
        app(&ben, "phone", &conn).await,
        method(),
        conn,
    )
    .await
    .unwrap();
    let conn = pool.get().await.unwrap();
    confirm(&id, confirmation(1, true), app(&ana, "app", &conn).await, method(), conn).await.unwrap();
    let conn = pool.get().await.unwrap();
    let view = helping(signed_in(&ben, "web", &conn).await, method(), conn).await.unwrap();
    let entry = &view["entries"][0];
    assert_eq!(entry["pin"], copy);
    assert_eq!(entry["status"], "confirmed");
    assert_eq!(entry["helperHalfWrap"], V["entries"][0]["helperHalfWrap"]["wrap"]);
    for field in ["serverHalf", "approvalKey", "keyWrap", "serverHalfSealed", "approvalKeySealed"] {
        assert!(entry.get(field).is_none());
    }
    // Stand in for a key change. A failed second entry rolls the first one back too.
    db.run(|conn| {
        diesel::update(rows::table.find(&id))
            .set((rows::needs_new_halves.eq(true), rows::helper_half_wrap.eq(None::<String>)))
            .execute(conn)
    })
    .await
    .unwrap();
    let update = async |ids: Vec<String>| {
        let conn = pool.get().await.unwrap();
        let data = ListUpdate {
            master_password_hash: PASSWORD.into(),
            list: confirmation(2, true).into_inner().list,
            halves: ids
                .into_iter()
                .map(|entry_id| NewHalves {
                    entry_id,
                    pair: confirmation(2, true).into_inner().pair,
                })
                .collect(),
        };
        put_list(Json(data), app(&ana, "app", &conn).await, method(), conn).await
    };
    says(update(vec![id.clone(), get_uuid()]).await, CHANGED);
    assert!(Entry::for_person(&ana.uuid, &db).await.unwrap()[0].helper_half_wrap.is_none());
    update(vec![id.clone()]).await.unwrap();
    assert!(!Entry::for_person(&ana.uuid, &db).await.unwrap()[0].needs_new_halves);
    let conn = pool.get().await.unwrap();
    stop(&id, None, app(&ben, "phone", &conn).await, method(), conn).await.unwrap();
    assert!(Entry::for_person(&ana.uuid, &db).await.unwrap().is_empty());
    assert!(sent(&ana.email).iter().any(|s| s.contains("stopped helping")));
}
mod family;
mod requests;

#[test]
fn blank_seal_key_env_turns_helpers_off_without_crashing() {
    let root = std::env::temp_dir().join(get_uuid());
    fs::create_dir_all(&root).unwrap();
    for path in ["", "   "] {
        assert!(seal::load(root.to_str().unwrap(), Some(path), &[1; 32]).unwrap().is_none());
    }
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn seal_key_has_only_one_link() {
    let root = std::env::temp_dir().join(get_uuid());
    let data = root.join("data");
    fs::create_dir_all(&data).unwrap();
    let key = root.join("key");
    fs::write(&key, text(&V["seal"], "secret")).unwrap();
    fs::hard_link(&key, data.join("copy")).unwrap();
    says(
        seal::load(data.to_str().unwrap(), key.to_str(), &[1; 32]),
        "RECOVERY_SEAL_KEY_FILE must be a file of its own, not a link to another.",
    );
    fs::remove_dir_all(root).unwrap();
}

crate::on_each_database!(deleted_entry_write_must_fail, 2, deleted_entry_write_must_fail_test);
async fn deleted_entry_write_must_fail_test(pool: DbPool) {
    let db = pool.get().await.unwrap();
    let ana = account("ana-race-write@example.test", None, &db).await;
    let ben = account("ben-race-write@example.test", None, &db).await;
    HelperKey::replace(SignedIn::of(&ben), "phone", Some(public("cleo helper").into()), true, &db).await.unwrap();
    let id = Entry::invite(SignedIn::of(&ana), ben.email.clone(), &db).await.unwrap();
    let mut stale = Entry::join(SignedIn::of(&ben), &ben.email, &id, "phone", &db).await.unwrap();
    AccountRecovery::turn_strict_on(&ben.uuid, false, "test", Utc::now().naive_utc(), &db).await.unwrap();
    stale.status = "confirmed".into();
    stops(db.run(move |conn| stale.write(conn)).await, CHANGED);
}

crate::on_each_database!(five_helper_cap_holds_across_email_change, 2, five_helper_cap_email_change_test);
async fn five_helper_cap_email_change_test(pool: DbPool) {
    let db = pool.get().await.unwrap();
    let ana = account("ana-six@example.test", None, &db).await;
    let mut ben = account("ben1-six@example.test", None, &db).await;
    let invite = |email: String| Entry::invite(SignedIn::of(&ana), email, &db);
    let id = invite(ben.email.clone()).await.unwrap();
    Entry::join(SignedIn::of(&ben), &ben.email, &id, "phone", &db).await.unwrap();
    for addr in ["ben2-six@example.test", "h3@example.test", "h4@example.test", "h5@example.test"] {
        let invited = invite(addr.into()).await.unwrap();
        assert_eq!(invite(addr.into()).await.unwrap(), invited);
    }
    let read = crate::db::models::Credentials::of(&ben);
    ben.email = "ben2-six@example.test".into();
    ben.save_from(&read, &db).await.unwrap();
    says(invite("h6@example.test".into()).await, "You can name up to five helpers.");
    says(invite(ben.email.clone()).await, "This person is already your helper.");
}

crate::on_each_database!(invitations_end, 2, invitations_end_test);
async fn invitations_end_test(pool: DbPool) {
    let db = pool.get().await.unwrap();
    let mut ana = account("ana-end@example.test", None, &db).await;
    let ben = account("ben-end@example.test", None, &db).await;
    let new = "new-end@example.test";
    for addr in [&ben.email[..], new] {
        Entry::invite(SignedIn::of(&ana), addr.into(), &db).await.unwrap();
    }
    let read = crate::db::models::Credentials::of(&ana);
    ana.email = new.into();
    ana.save_canceling(&read, Some(recovery::CANCELED_BY_EMAIL_CHANGE), &db).await.unwrap();
    let left = Entry::for_person(&ana.uuid, &db).await.unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].invited_email.as_ref(), Some(&ben.email));
    AccountRecovery::turn_strict_on(&ben.uuid, false, "test", Utc::now().naive_utc(), &db).await.unwrap();
    assert!(Entry::for_person(&ana.uuid, &db).await.unwrap().is_empty());
}

crate::on_each_database!(limit_invitations, 2, limit_invitations_test);
async fn limit_invitations_test(pool: DbPool) {
    seal::TEST_KEY
        .scope(
            Some(&KEY),
            SENDS_EMAIL.scope(true, async {
                let db = pool.get().await.unwrap();
                let ana = account("ana-rate@example.test", None, &db).await;
                let cy = account("cy-rate@example.test", None, &db).await;
                let email = "ben-rate@example.test";
                // Each from a network of its own: the limit is the account's.
                let invite = async |net| {
                    let mut headers = app(&ana, "phone", &db).await;
                    headers.ip.ip = std::net::Ipv4Addr::new(198, 51, net, 7).into();
                    name_helper(
                        Json(Invitation {
                            email: email.into(),
                        }),
                        headers,
                        method(),
                        pool.get().await.unwrap(),
                    )
                    .await
                };
                for net in 1..=10 {
                    invite(net).await.unwrap();
                }
                says(invite(11).await, "Too many invitations were sent.");
                assert_eq!(sent(email).len(), 10);
                // Naming helpers leaves the account's own codes by email alone.
                let ip = std::net::Ipv4Addr::new(198, 51, 1, 7).into();
                for _ in 0..5 {
                    crate::ratelimit::check_limit_recovery_email(&ana.uuid, &ip).unwrap();
                }
                // And someone else still invites the same person.
                name(&cy, email, &pool).await.unwrap();
                assert_eq!(sent(email).len(), 11);
            }),
        )
        .await;
}

crate::on_each_database!(unlisted_removal, 2, unlisted_removal_test);
async fn unlisted_removal_test(pool: DbPool) {
    let db = pool.get().await.unwrap();
    let ana = account("ana-remove@example.test", None, &db).await;
    let id = Entry::invite(SignedIn::of(&ana), "ben-remove@example.test".into(), &db).await.unwrap();
    says(Entry::remove(SignedIn::of(&ana), &id, false, false, Some(list(1)), &db).await, INVALID);
    Entry::remove(SignedIn::of(&ana), &id, false, false, None, &db).await.unwrap();
}
