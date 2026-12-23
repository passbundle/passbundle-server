// A family's owners as its members' helpers (D49), and what ends or resets
// entries: an owner who stops being one, a member who leaves, opting out, the
// person's key change, deleting an account, joining an MSP's staff, Strict
// turning on, and a lost seal key (DESIGN.md, "What changes them", and the
// table under "At a key change, an email change, deleting an account, and
// leaving a family").
use super::*;
use crate::db::models::{
    FAMILY_PRESET, MemberColumn, MemberRead, Membership, MembershipType, OrgSetup, Organization,
    keykeeper_recovery_helpers::FamilyChoice,
    keykeeper_recovery_steps::{KeyChangeRecovery, at_key_change},
};
use recovery::tests::member_of;

const NOT_MEMBER: &str = "You aren't a confirmed member of that family.";

async fn family(name: &str, owner: &User, db: &DbConn) -> Organization {
    let org = Organization::new(name.into(), &owner.email, None, None);
    org.save(db).await.unwrap();
    OrgSetup::new(org.uuid.clone(), Some(FAMILY_PRESET.into()), None, false).unwrap().insert(db).await.unwrap();
    member_of(owner, &org, MembershipType::Owner, db).await;
    org
}

/// The bound comparison, the helper's pin, and the person's confirmation, for
/// an entry the helper's "phone" (with the vectors' Cleo key) can take.
async fn confirm(person: &User, helper: &User, id: &str, db: &DbConn) {
    let nonce = BASE64.encode(&[4; 32]);
    let key = public("cleo helper");
    let commit = commitment(id, 1, &hex(&V["entries"][0], "helperKeySha256"), &[4; 32]);
    for (actor, msg) in [
        (
            SignedIn::of(helper),
            Message::Commit {
                commitment: commit,
                public_key: key.into(),
            },
        ),
        (SignedIn::of(person), Message::Person(nonce.clone())),
        (SignedIn::of(helper), Message::Reveal(nonce)),
        (SignedIn::of(helper), Message::Pin(list(1).sealed)),
    ] {
        Entry::compare(actor, "phone", id, 1, msg, db).await.unwrap();
    }
    let n = AccountRecovery::find(&person.uuid, db).await.unwrap().map_or(0, |r| r.helper_list_counter) + 1;
    let pair = confirmation(n, true).into_inner().pair.seal(id, &person.uuid).unwrap();
    list(n).save(SignedIn::of(person), vec![pair], Some(1), db).await.unwrap();
}

/// A named helper, accepted and confirmed.
async fn named(person: &User, helper: &User, db: &DbConn) -> String {
    let id = Entry::invite(SignedIn::of(person), helper.email.clone(), db).await.unwrap();
    Entry::join(SignedIn::of(helper), &helper.email, &id, "phone", db).await.unwrap();
    confirm(person, helper, &id, db).await;
    id
}

/// An entry as it's stored, or none.
async fn row(id: &str, db: &DbConn) -> Option<Entry> {
    let id = id.to_owned();
    db.run(move |conn| rows::table.find(&id).first(conn).optional()).await.unwrap()
}

fn kinds(rows: &[Entry]) -> Vec<&str> {
    rows.iter().map(|e| e.kind.as_str()).collect()
}

crate::on_each_database!(family_owners, 2, family_test);
async fn family_test(pool: DbPool) {
    seal::TEST_KEY
        .scope(
            Some(&KEY),
            SENDS_EMAIL.scope(true, async {
                let db = pool.get().await.unwrap();
                let ana = account("ana-family@example.test", None, &db).await;
                let cleo = account("cleo-family@example.test", None, &db).await;
                let ben = account("ben-family@example.test", None, &db).await;
                let dev = account("dev-family@example.test", None, &db).await;
                let eve = account("eve-family@example.test", None, &db).await;
                let org = family("Smith Family", &ana, &db).await;
                member_of(&cleo, &org, MembershipType::Owner, &db).await;
                member_of(&ben, &org, MembershipType::User, &db).await;
                member_of(&dev, &org, MembershipType::User, &db).await;
                register(&ana, "phone", Some(PASSWORD), &pool).await.unwrap();

                // Ana alone is offered: Cleo has no helper key, and nobody is
                // their own helper.
                let offered = async |user: &User| Entry::owner_helpers(&user.uuid, &org.uuid, &db).await;
                let (off, owners) = offered(&ben).await.unwrap();
                assert!(!off);
                assert_eq!(owners.iter().map(|o| &o.id).collect::<Vec<_>>(), [&ana.uuid]);
                assert_eq!(owners[0].keys.len(), 1);
                assert!(offered(&ana).await.unwrap().1.is_empty());
                says(offered(&eve).await, NOT_MEMBER);

                let add = async |person: &User, helper: &User| {
                    Entry::add_family(SignedIn::of(person), &org.uuid, &helper.uuid, "phone", &db).await
                };
                says(add(&eve, &ana).await, NOT_MEMBER);
                says(add(&ben, &ben).await, "You can't be your own helper.");
                says(add(&ben, &dev).await, "That person isn't an owner of this family.");
                says(add(&ben, &cleo).await, "That device has no helper key.");
                // A business isn't a family, whoever its owners are.
                let business = Organization::new("Acme Dental".into(), &ana.email, None, None);
                business.save(&db).await.unwrap();
                member_of(&ana, &business, MembershipType::Owner, &db).await;
                member_of(&ben, &business, MembershipType::User, &db).await;
                says(Entry::add_family(SignedIn::of(&ben), &business.uuid, &ana.uuid, "phone", &db).await, NOT_MEMBER);
                says(Entry::owner_helpers(&ben.uuid, &business.uuid, &db).await, NOT_MEMBER);

                // Made, compared, and confirmed like a named helper, and not
                // one of the five.
                let entry = add(&ben, &ana).await.unwrap();
                assert_eq!((entry.kind.as_str(), entry.status.as_str()), ("family", "accepted"));
                says(add(&ben, &ana).await, "already your helper in this family");
                confirm(&ben, &ana, &entry.uuid, &db).await;
                assert!(Entry::for_person(&ben.uuid, &db).await.unwrap()[0].ready());
                assert!(offered(&ben).await.unwrap().1.is_empty());
                for i in 0..5 {
                    let email = format!("named-{i}-family@example.test");
                    assert_eq!(name(&ben, &email, &pool).await.unwrap().0, json!({"message":"Invitation sent"}));
                }
                says(name(&ben, "sixth-family@example.test", &pool).await, "You can name up to five helpers.");

                // Opting out deletes the family's entries and offers nothing
                // more until it's on again.
                let dev_entry = add(&dev, &ana).await.unwrap();
                let (newly, removed) =
                    FamilyChoice::set(SignedIn::of(&dev), &org.uuid, false, None, &db).await.unwrap();
                assert!(newly);
                assert_eq!(removed.entries.iter().map(|e| &e.uuid).collect::<Vec<_>>(), [&dev_entry.uuid]);
                assert!(Entry::for_person(&dev.uuid, &db).await.unwrap().is_empty());
                let (off, owners) = offered(&dev).await.unwrap();
                assert!(off && owners.is_empty());
                says(add(&dev, &ana).await, "You turned off helpers for this family.");
                // Opting out with the list sent takes the master password, as
                // every write of the list does.
                let conn = pool.get().await.unwrap();
                let choice = FamilyChoiceData {
                    on: false,
                    helper_list: Some(list(9).sealed),
                    helper_list_counter: Some(9),
                    master_password_hash: None,
                };
                let headers = app(&dev, "app", &conn).await;
                says(
                    put_family_choice(org.uuid.clone(), Json(choice), headers, method(), conn).await,
                    "Invalid password",
                );
                says(FamilyChoice::set(SignedIn::of(&eve), &org.uuid, false, None, &db).await, NOT_MEMBER);
                FamilyChoice::set(SignedIn::of(&dev), &org.uuid, true, None, &db).await.unwrap();
                assert_eq!(offered(&dev).await.unwrap().1.len(), 1);

                // A member who leaves loses the family's entries, and one who
                // opted out loses that choice.
                add(&dev, &ana).await.unwrap();
                let leaving = Membership::find_by_user_and_org(&dev.uuid, &org.uuid, &db).await.unwrap();
                leaving.remove(None, &db).await.unwrap();
                assert!(Entry::for_person(&dev.uuid, &db).await.unwrap().is_empty());
                let hal = account("hal-family@example.test", None, &db).await;
                member_of(&hal, &org, MembershipType::User, &db).await;
                FamilyChoice::set(SignedIn::of(&hal), &org.uuid, false, None, &db).await.unwrap();
                let choices = |user: UserId| {
                    db.run(move |conn| {
                        crate::db::keykeeper_schema::keykeeper_family_helper_choices::table
                            .filter(crate::db::keykeeper_schema::keykeeper_family_helper_choices::user_uuid.eq(user))
                            .count()
                            .get_result::<i64>(conn)
                    })
                };
                assert_eq!(choices(hal.uuid.clone()).await.unwrap(), 1);
                let leaving = Membership::find_by_user_and_org(&hal.uuid, &org.uuid, &db).await.unwrap();
                leaving.remove(None, &db).await.unwrap();
                assert_eq!(choices(hal.uuid.clone()).await.unwrap(), 0);

                // An owner who stops being one stops being every member's
                // family helper there, and a request they approved ends.
                let request = waiting(&ben, RequestKind::Helper, None, &db).await;
                db.run(|conn| {
                    diesel::update(parents::table.find(&request.uuid))
                        .set(parents::approved_by.eq(&entry.uuid))
                        .execute(conn)
                })
                .await
                .unwrap();
                let mut owner = Membership::find_by_user_and_org(&ana.uuid, &org.uuid, &db).await.unwrap();
                let read = MemberRead::of(&owner, &db).await.unwrap();
                owner.atype = MembershipType::Admin as i32;
                owner.save_from(&read, &[MemberColumn::Type], &db).await.unwrap();
                assert_eq!(state(&request, &db).await, Some(RequestState::Canceled));
                assert!(!kinds(&Entry::for_person(&ben.uuid, &db).await.unwrap()).contains(&"family"));
                assert!(sent(&ben.email).iter().any(|s| s.contains("no longer an owner of Smith Family")));
            }),
        )
        .await;
}

crate::on_each_database!(what_ends_entries, 2, hooks_test);
async fn hooks_test(pool: DbPool) {
    seal::TEST_KEY
        .scope(
            Some(&KEY),
            SENDS_EMAIL.scope(true, async {
                let db = pool.get().await.unwrap();
                let now = Utc::now().naive_utc();
                let ana = account("ana-hooks@example.test", None, &db).await;
                let ben = account("ben-hooks@example.test", None, &db).await;
                let cleo = account("cleo-hooks@example.test", None, &db).await;
                for helper in [&ana, &ben] {
                    register(helper, "phone", Some(PASSWORD), &pool).await.unwrap();
                }
                // Ben helps Ana, and Ana helps Cleo.
                let ana_ben = named(&ana, &ben, &db).await;
                let cleo_ana = named(&cleo, &ana, &db).await;

                // Ana's key change: her list sealed again at the same counter,
                // and her own entries' halves gone; the one where she helps stays.
                let counter = AccountRecovery::find(&ana.uuid, &db).await.unwrap().unwrap().helper_list_counter;
                let change = |n: i64| {
                    let recovery = KeyChangeRecovery {
                        code: None,
                        signing_key: None,
                        helper_list: Some(List {
                            sealed: text(&V["lists"][2], "sealed").into(),
                            counter: n,
                        }),
                    };
                    let user = ana.uuid.clone();
                    db.run(move |conn| at_key_change(&user, recovery, now, conn))
                };
                stops(change(counter + 1).await, "Your helper list changed.");
                change(counter).await.unwrap();
                let stored = AccountRecovery::find(&ana.uuid, &db).await.unwrap().unwrap();
                assert_eq!(stored.helper_list_counter, counter);
                assert_eq!(stored.helper_list.as_deref(), Some(text(&V["lists"][2], "sealed")));
                let own = row(&ana_ben, &db).await.unwrap();
                assert!(own.needs_new_halves);
                assert!(own.helper_half_wrap.is_none() && own.server_half_sealed.is_none() && own.key_wrap.is_none());
                assert!(row(&cleo_ana, &db).await.unwrap().ready());

                // A lost seal key: entries whose seals don't open are marked.
                Entry::check_seal_key(&KEY, &db).await.unwrap();
                assert!(row(&cleo_ana, &db).await.unwrap().ready());
                Entry::check_seal_key(&seal::for_test(&[0x11; 32]), &db).await.unwrap();
                let lost = row(&cleo_ana, &db).await.unwrap();
                assert!(
                    lost.needs_new_halves && lost.server_half_sealed.is_none() && lost.approval_key_sealed.is_none()
                );

                // Strict turning on removes Ana's entries both ways, and the
                // people on the other side hear of it.
                let dev = account("dev-hooks@example.test", None, &db).await;
                let dev_ana = named(&dev, &ana, &db).await;
                AccountRecovery::turn_strict_on(&ana.uuid, false, "test", now, &db).await.unwrap();
                for id in [&ana_ben, &cleo_ana, &dev_ana] {
                    assert!(row(id, &db).await.is_none(), "{id}");
                }
                assert!(sent(&dev.email).iter().any(|s| s.contains("turned on Strict")));
                assert!(sent(&ben.email).iter().any(|s| s.contains("turned on Strict")));

                // Joining an MSP's staff removes Ben's entries both ways.
                let fay = account("fay-hooks@example.test", None, &db).await;
                let fay_ben = named(&fay, &ben, &db).await;
                let msp = Msp::new("Hooks MSP".into());
                msp.insert(&db).await.unwrap();
                MspStaff::new(msp.uuid, ben.uuid.clone(), MspRole::Admin).insert(&db).await.unwrap();
                assert!(row(&fay_ben, &db).await.is_none());
                assert!(sent(&fay.email).iter().any(|s| s.contains("joined an MSP's staff")));

                // Deleting an account removes its entries both ways, and each
                // person is told.
                let gus = account("gus-hooks@example.test", None, &db).await;
                register(&gus, "phone", Some(PASSWORD), &pool).await.unwrap();
                let fay_gus = named(&fay, &gus, &db).await;
                gus.delete(&db).await.unwrap();
                assert!(row(&fay_gus, &db).await.is_none());
                assert!(sent(&fay.email).iter().any(|s| s.contains("account was deleted, so")));
            }),
        )
        .await;
}

// Every write of the list takes the master password typed then (Settled),
// and one that only drops entries is written even under Strict, and without
// email or the seal key.
crate::on_each_database!(list_writes, 2, list_writes_test);
async fn list_writes_test(pool: DbPool) {
    seal::TEST_KEY
        .scope(
            Some(&KEY),
            SENDS_EMAIL.scope(true, async {
                let db = pool.get().await.unwrap();
                let ana = account("ana-writes@example.test", None, &db).await;
                let ben = account("ben-writes@example.test", None, &db).await;
                register(&ben, "phone", Some(PASSWORD), &pool).await.unwrap();
                let id = named(&ana, &ben, &db).await;
                let sealed = |n: i64| SealedList {
                    helper_list: list(n).sealed,
                    helper_list_counter: n,
                };
                let put = async |password: &str, n: i64| {
                    let conn = pool.get().await.unwrap();
                    let data = ListUpdate {
                        master_password_hash: password.into(),
                        list: sealed(n),
                        halves: vec![],
                    };
                    put_list(Json(data), app(&ana, "app", &conn).await, method(), conn).await
                };
                let drop_ben = async |password: Option<&str>| {
                    let conn = pool.get().await.unwrap();
                    let data = ListAndPassword {
                        list: sealed(2),
                        master_password_hash: password.map(str::to_owned),
                    };
                    remove(&id, Some(Json(data)), app(&ana, "app", &conn).await, method(), conn).await
                };
                for password in ["", "wrong"] {
                    says(put(password, 2).await, "Invalid password");
                }
                says(drop_ben(None).await, "Invalid password");
                says(drop_ben(Some("wrong")).await, "Invalid password");
                assert!(row(&id, &db).await.is_some());
                drop_ben(Some(PASSWORD)).await.unwrap();
                assert!(row(&id, &db).await.is_none());

                // Strict emptied it: the app writes it again, with the master password.
                AccountRecovery::turn_strict_on(&ana.uuid, false, "test", Utc::now().naive_utc(), &db).await.unwrap();
                says(put("", 3).await, "Invalid password");
                put(PASSWORD, 3).await.unwrap();
                SENDS_EMAIL.scope(false, put(PASSWORD, 4)).await.unwrap();
                seal::TEST_KEY.scope(None, put(PASSWORD, 5)).await.unwrap();
                assert_eq!(AccountRecovery::find(&ana.uuid, &db).await.unwrap().unwrap().helper_list_counter, 5);
            }),
        )
        .await;
}
