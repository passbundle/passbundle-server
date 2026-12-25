// Keykeeper: tests that removing someone from an organization is all or
// nothing (`Membership::remove`, src/db/models/keykeeper_stale_memberships.rs),
// and that nothing a removal sends goes out before it's saved. See DESIGN.md,
// "Key changes and imports: everything or nothing", "Removing someone from an
// organization: all or nothing". The tests of a move to another MSP are with
// the move's (src/api/core/keykeeper_msp_link.rs).
//
// `reproductions` uses only what the code before this had too, so it runs on
// both: each test there failed before. `checks` tests the rest.

#[cfg(test)]
mod reproductions {
    use std::time::Duration;

    use diesel::connection::{Connection, Instrumentation, InstrumentationEvent};
    use rocket::serde::json::Json;
    use serde_json::{Value, json};

    use super::super::organizations::edit_member;
    use crate::{
        api::EmptyResult,
        auth::{AdminHeaders, ClientIp},
        db::{
            DbConn, DbPool,
            models::{
                Collection, Device, DeviceId, Group, GroupUser, Membership, MembershipStatus, MembershipType,
                Organization, SsoLink, User,
                keykeeper_folder_permissions::{self as folder_permissions, Grid},
            },
        },
    };

    /// The answer to a save of a membership that changed meanwhile, in the
    /// words of the code that refuses it.
    pub(super) const MEMBERSHIP_CHANGED: &str =
        "This membership changed while this was being saved, so nothing was saved. Reload and try again.";
    /// How long the test lets the other request run, or reach the lock it
    /// waits for: far longer than either takes, and far less than SQLite's
    /// busy timeout.
    pub(super) const ANOTHER_SAVE: Duration = Duration::from_millis(300);

    pub(super) type Rows = std::collections::BTreeMap<String, Vec<String>>;

    pub(super) fn answer(result: EmptyResult) -> Result<(), (u16, String)> {
        result.map_err(|e| (e.status_code(), e.message().to_owned()))
    }

    pub(super) fn json<T: serde::de::DeserializeOwned>(value: Value) -> Json<T> {
        Json(serde_json::from_value(value).unwrap())
    }

    pub(super) async fn person(name: &str, conn: &DbConn) -> User {
        let mut user = User::new(&format!("{name}@example.test"), None);
        user.create(conn).await.unwrap();
        user
    }

    pub(super) fn device(user: &User) -> Device {
        // At most 40 characters: PostgreSQL's devices.uuid is VARCHAR(40).
        Device::new(DeviceId::from(format!("d-{}", user.uuid)), user.uuid.clone(), "test".to_owned(), 9)
    }

    /// An owner's or admin's session in the organization.
    pub(super) async fn admin(user: &User, org: &Organization, atype: MembershipType, conn: &DbConn) -> AdminHeaders {
        AdminHeaders {
            host: "https://127.0.0.1".to_owned(),
            device: device(user),
            user: User::find_by_uuid(&user.uuid, conn).await.unwrap(),
            membership_type: atype,
            ip: ClientIp {
                ip: "127.0.0.1".parse().unwrap(),
            },
            org_id: org.uuid.clone(),
            custom_permissions: None,
        }
    }

    pub(super) async fn join(user: &User, org: &Organization, atype: MembershipType, conn: &DbConn) -> Membership {
        let mut member = Membership::new(user.uuid.clone(), org.uuid.clone(), Some("olivia@example.test".to_owned()));
        member.atype = atype as i32;
        member.status = MembershipStatus::Confirmed as i32;
        member.access_all = atype != MembershipType::User;
        member.akey = format!("org-key-for-{}", user.email);
        member.save(conn).await.unwrap();
        member
    }

    /// Acme, its owner Olivia and admin Ann, and Bo, a member in its shared
    /// folder Team and its group Staff, who signs in to it with single
    /// sign-on. Docs and Ops are a shared folder and a group he isn't in.
    pub(super) struct Kit {
        pub(super) acme: Organization,
        pub(super) ann: User,
        pub(super) bo: User,
        pub(super) member: Membership,
        pub(super) docs: Collection,
        pub(super) ops: Group,
    }

    pub(super) async fn kit(who: &str, conn: &DbConn) -> Kit {
        let mut acme = Organization::new(format!("Acme {who}"), "billing@example.test", None, None);
        // Its quantum-safe key, which recovery keys are wrapped to (keykeeper_hybrid).
        acme.keykeeper_kem_public_key = Some(crate::keykeeper_hybrid::stand_in::public_key(&format!("acme-{who}")));
        acme.save(conn).await.unwrap();
        let olivia = person(&format!("olivia-{who}"), conn).await;
        join(&olivia, &acme, MembershipType::Owner, conn).await;
        let ann = person(&format!("ann-{who}"), conn).await;
        join(&ann, &acme, MembershipType::Admin, conn).await;
        let bo = person(&format!("bo-{who}"), conn).await;
        let member = join(&bo, &acme, MembershipType::User, conn).await;
        let team = Collection::new(acme.uuid.clone(), "team".to_owned(), None);
        team.save(conn).await.unwrap();
        let docs = Collection::new(acme.uuid.clone(), "docs".to_owned(), None);
        docs.save(conn).await.unwrap();
        let mut staff = Group::new(acme.uuid.clone(), "staff".to_owned(), false, None);
        staff.save(conn).await.unwrap();
        let mut ops = Group::new(acme.uuid.clone(), "ops".to_owned(), false, None);
        ops.save(conn).await.unwrap();
        // A grant with our grid, which upstream's preset doesn't say all of.
        folder_permissions::save_user(&bo.uuid, &team.uuid, &Grid::EVERY_ITEM, conn).await.unwrap();
        GroupUser::new(staff.uuid.clone(), member.uuid.clone()).save(conn).await.unwrap();
        let link = SsoLink::new(
            acme.uuid.clone(),
            "tenant".to_owned(),
            format!("object-{who}"),
            bo.uuid.clone(),
            bo.email.clone(),
        );
        assert!(link.insert(conn).await);
        Kit {
            acme,
            ann,
            bo,
            member,
            docs,
            ops,
        }
    }

    /// A row without its revision date (`updated_at`), which a removal moves.
    pub(super) fn without_revision(row: &str) -> String {
        let Some(at) = row.find("updated_at") else {
            return row.to_owned();
        };
        let rest = &row[at..];
        let end = rest.find(", ").or_else(|| rest.find('}')).unwrap_or(rest.len());
        format!("{}{}", &row[..at], &rest[end..])
    }

    /// Every row a removal of Bo on its own leaves, from `before`: none that
    /// names his membership (his groups, his custom role, the membership),
    /// none of his grants to Acme's shared folders or his link to its single
    /// sign-on, and his account's revision date as `after` has it.
    pub(super) fn removed(kit: &Kit, before: &Rows, after: &Rows) -> Rows {
        let (member, bo) = (kit.member.uuid.to_string(), kit.bo.uuid.to_string());
        let mut rows = Rows::new();
        for (table, of_table) in before {
            let bos =
                ["users_collections", "keykeeper_users_collections", "keykeeper_sso_links"].contains(&table.as_str());
            let mut kept: Vec<String> =
                of_table.iter().filter(|row| !row.contains(&member) && !(bos && row.contains(&bo))).cloned().collect();
            if table == "users" {
                // His revision date moved; nothing else of his account did.
                for row in &mut kept {
                    if row.contains(&bo)
                        && let Some(now) = after[table].iter().find(|r| r.contains(&bo))
                        && without_revision(now) == without_revision(row)
                    {
                        now.clone_into(row);
                    }
                }
                kept.sort();
            }
            rows.insert(table.clone(), kept);
        }
        rows
    }

    /// The tables whose rows aren't as `expected` has them, with the rows.
    pub(super) fn differences(expected: &Rows, after: &Rows) -> Vec<String> {
        expected
            .keys()
            .filter(|table| expected[*table] != after[*table])
            .map(|table| format!("{table}: expected {:?}, found {:?}", expected[table], after[table]))
            .collect()
    }

    /// Holds a connection at its first statement that deletes from `table`,
    /// before it runs, until the test lets it go, and says when it's there.
    pub(super) struct PauseAt {
        table: &'static str,
        reached: Option<tokio::sync::oneshot::Sender<()>>,
        go: std::sync::mpsc::Receiver<()>,
    }

    impl Instrumentation for PauseAt {
        fn on_connection_event(&mut self, event: InstrumentationEvent<'_>) {
            if let InstrumentationEvent::StartQuery {
                query,
                ..
            } = event
                && self.reached.is_some()
            {
                let sql = query.to_string();
                if sql.starts_with("DELETE FROM") && sql.contains(self.table) {
                    if let Some(reached) = self.reached.take() {
                        reached.send(()).ok();
                    }
                    self.go.recv().ok();
                }
            }
        }
    }

    /// Makes `conn` stop at its first statement that deletes from `table`:
    /// the answer says when it's there, and lets it go on.
    pub(super) async fn pause_at(
        table: &'static str,
        conn: &DbConn,
    ) -> (tokio::sync::oneshot::Receiver<()>, std::sync::mpsc::Sender<()>) {
        let (reached, there) = tokio::sync::oneshot::channel();
        let (go, wait) = std::sync::mpsc::channel();
        let pause = PauseAt {
            table,
            reached: Some(reached),
            go: wait,
        };
        conn.run(move |conn| conn.set_instrumentation(pause)).await;
        (there, go)
    }

    /// An admin removes Bo, and another admin's edit of him (`edit`, as the
    /// admin console sends it) comes while the removal is between his shared
    /// folders and groups and his membership: held there, just before it
    /// deletes his link to Acme's single sign-on. The removal is saved, the
    /// edit is refused, and every row is as the removal alone leaves it.
    /// Before, the removal deleted those one statement at a time, so the
    /// edit was saved in between.
    async fn a_removal_next_to_an_edit(
        pool: DbPool,
        who: &str,
        held_at: &'static str,
        edit: impl FnOnce(&Kit) -> Value,
    ) {
        let conn = pool.get().await.unwrap();
        let kit = kit(who, &conn).await;
        let edit = edit(&kit);
        let before = conn.every_row().await;

        let removing = pool.get().await.unwrap();
        let (there, go) = pause_at(held_at, &removing).await;
        let id = kit.member.uuid.clone();
        let removal = tokio::spawn(async move {
            let member = Membership::find_by_uuid(&id, &removing).await.unwrap();
            answer(member.delete(&removing).await)
        });
        there.await.unwrap();
        let headers = admin(&kit.ann, &kit.acme, MembershipType::Admin, &conn).await;
        let (org, id, editing) = (kit.acme.uuid.clone(), kit.member.uuid.clone(), pool.get().await.unwrap());
        let edited = tokio::spawn(async move { answer(edit_member(org, id, json(edit), headers, editing).await) });
        tokio::time::sleep(ANOTHER_SAVE).await;
        go.send(()).unwrap();
        let removed_answer = removal.await.unwrap();
        let edited = edited.await.unwrap();

        let after = conn.every_row().await;
        let mut wrong = differences(&removed(&kit, &before, &after), &after);
        if removed_answer != Ok(()) {
            wrong.push(format!("the removal answered {removed_answer:?}"));
        }
        if edited != Err((400, MEMBERSHIP_CHANGED.to_owned())) {
            wrong.push(format!("the edit answered {edited:?}"));
        }
        assert_eq!(wrong, Vec::<String>::new());
    }

    /// The edit gives Bo the shared folder Docs. Before, the grant stayed,
    /// for someone no longer a member, and would apply again if he were
    /// invited back.
    async fn a_removal_never_leaves_an_edits_grants(pool: DbPool) {
        a_removal_next_to_an_edit(pool, "grants", "keykeeper_sso_links", |kit| {
            json!({
                "type": 2,
                "collections": [{"id": kit.docs.uuid, "readOnly": false, "hidePasswords": false, "manage": false}],
                "groups": [],
                "permissions": {},
            })
        })
        .await;
    }

    /// The edit puts Bo in the group Ops. Before, the removal then failed on
    /// that group, with his shared folders, his other group, and his single
    /// sign-on link already gone.
    async fn a_removal_never_fails_on_an_edits_groups(pool: DbPool) {
        a_removal_next_to_an_edit(pool, "groups", "keykeeper_sso_links", |kit| {
            json!({
                "type": 2,
                "collections": [],
                "groups": [kit.ops.uuid],
                "permissions": {},
            })
        })
        .await;
    }

    /// The same edit giving Docs, with the removal held before its first
    /// delete, once it has read which shared folders he's in: on PostgreSQL
    /// only the membership's row, which the removal holds from its start,
    /// keeps the edit from coming in between. Before, the removal deleted
    /// the shared folders it had read, and the edit's stayed.
    async fn a_removal_held_at_its_start_never_leaves_an_edits_grants(pool: DbPool) {
        a_removal_next_to_an_edit(pool, "start", "users_collections", |kit| {
            json!({
                "type": 2,
                "collections": [{"id": kit.docs.uuid, "readOnly": false, "hidePasswords": false, "manage": false}],
                "groups": [],
                "permissions": {},
            })
        })
        .await;
    }

    crate::on_each_database!(a_removal_next_to_an_edit_giving_a_folder, 3, a_removal_never_leaves_an_edits_grants);
    crate::on_each_database!(
        a_removal_held_at_its_start_next_to_an_edit,
        3,
        a_removal_held_at_its_start_never_leaves_an_edits_grants
    );
    crate::on_each_database!(a_removal_next_to_an_edit_giving_a_group, 3, a_removal_never_fails_on_an_edits_groups);
}

#[cfg(test)]
mod checks {
    use std::sync::Arc;

    use diesel::connection::SimpleConnection;

    use super::{
        super::organizations::delete_member_impl,
        reproductions::{ANOTHER_SAVE, Kit, admin, answer, differences, kit, pause_at},
    };
    use crate::{
        api::Notify,
        db::{
            DbConn, DbPool,
            models::{
                DestinationAdded, EventDestination, EventKind, JoinSeal, MAX_DESTINATIONS, Membership, MembershipType,
                Msp, MspId, MspMembership, MspRole, MspStaff, RemovedMember, SealKind, User,
                keykeeper_roles::{self, CustomPermissions},
            },
        },
    };

    const FAILED: &str = "Error removing user from organization";

    fn nt() -> Notify<'static> {
        (&*crate::api::WS_USERS).into()
    }

    /// The kit, with Bo one of an MSP's people in Acme: on its staff, his
    /// membership the MSP's, with a custom role, his invitation's and staff
    /// seals there, and an event destination he set up for Acme.
    async fn msp_kit(who: &str, conn: &DbConn) -> (Kit, MspId) {
        let kit = kit(who, conn).await;
        let msp = Msp::new(format!("Northwind {who}"));
        msp.insert(conn).await.unwrap();
        MspStaff::new(msp.uuid.clone(), kit.bo.uuid.clone(), MspRole::Technician).insert(conn).await.unwrap();
        MspMembership::new(kit.member.uuid.clone(), msp.uuid.clone()).insert(conn).await.unwrap();
        let role = CustomPermissions {
            manage_users: true,
            ..Default::default()
        };
        keykeeper_roles::set(&kit.member.uuid, Some(&role), conn).await.unwrap();
        for kind in [SealKind::Invite, SealKind::Staff] {
            JoinSeal::set(
                &kit.acme.uuid,
                &kit.bo.email,
                kind,
                Some("Lzxr28jrCFbS8FDbf7uxBHX4MyVhlz+g1h1WL/9m2SE="),
                conn,
            )
            .await
            .unwrap();
        }
        let destination = EventDestination::new(
            Some(kit.acme.uuid.clone()),
            None,
            "SIEM".into(),
            EventKind::Webhook,
            kit.bo.uuid.clone(),
        );
        assert_eq!(destination.insert_capped(MAX_DESTINATIONS, conn).await.unwrap(), DestinationAdded::Yes);
        (kit, msp.uuid)
    }

    /// Ann, one of Acme's own admins, removes Bo on the Members page.
    async fn ann_removes_bo(kit: &Kit, conn: &DbConn) -> Result<(), (u16, String)> {
        let headers = admin(&kit.ann, &kit.acme, MembershipType::Admin, conn).await;
        answer(delete_member_impl(&kit.acme.uuid, &kit.member.uuid, &headers, conn, &nt()).await)
    }

    /// Makes a write fail in the database, as a full disk or a lost
    /// connection would: `event` is like "DELETE ON groups_users". Its
    /// answer undoes it.
    async fn fail(event: &str, conn: &DbConn) -> String {
        let table = event.split(' ').next_back().unwrap();
        let (make, undo) = if conn.is_sqlite().await {
            (
                format!("CREATE TRIGGER forced BEFORE {event} BEGIN SELECT RAISE(ABORT, 'forced'); END"),
                "DROP TRIGGER forced".to_owned(),
            )
        } else {
            (
                format!(
                    "CREATE OR REPLACE FUNCTION forced() RETURNS trigger LANGUAGE plpgsql AS \
                     $$ BEGIN RAISE EXCEPTION 'forced'; END $$; \
                     CREATE TRIGGER forced BEFORE {event} FOR EACH ROW EXECUTE FUNCTION forced()"
                ),
                format!("DROP TRIGGER forced ON {table}"),
            )
        };
        conn.run(move |conn| conn.batch_execute(&make)).await.expect("the write fails");
        undo
    }

    /// A database error at each of a removal's writes (his grant and its
    /// grid, his groups, his single sign-on link, his custom role and the
    /// MSP's mark, the membership, and Acme's record of the removal) leaves
    /// every row as it was: nothing removed, recorded, logged, or cleared,
    /// and his event destination still there. Then the removal is saved,
    /// with all of that.
    async fn a_removal_that_fails_changes_nothing(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let (kit, msp) = msp_kit("fails", &conn).await;
        let before = conn.every_row().await;
        for event in [
            "DELETE ON users_collections",
            "DELETE ON keykeeper_users_collections",
            "DELETE ON groups_users",
            "DELETE ON keykeeper_sso_links",
            "DELETE ON membership_permissions",
            "DELETE ON msp_memberships",
            "DELETE ON users_organizations",
            "INSERT ON removed_members",
        ] {
            let undo = fail(event, &conn).await;
            let answered = ann_removes_bo(&kit, &conn).await;
            conn.run(move |conn| conn.batch_execute(&undo)).await.unwrap();
            assert_eq!(answered, Err((400, FAILED.to_owned())), "{event}");
            assert_eq!(differences(&before, &conn.every_row().await), Vec::<String>::new(), "{event}");
        }

        assert_eq!(ann_removes_bo(&kit, &conn).await, Ok(()));
        assert!(Membership::find_by_uuid(&kit.member.uuid, &conn).await.is_none());
        let record = RemovedMember::try_find(&kit.acme.uuid, &kit.bo.uuid, &conn).await.unwrap().unwrap();
        assert_eq!((record.msp_uuid, record.revoked, record.with_msp), (Some(msp), false, false));
        for kind in [SealKind::Invite, SealKind::Staff] {
            assert_eq!(JoinSeal::find(&kit.acme.uuid, &kit.bo.email, kind, &conn).await, None);
        }
        assert!(EventDestination::find_by_org(&kit.acme.uuid, &conn).await.is_empty());
    }

    crate::on_each_database!(a_removal_that_fails, 2, a_removal_that_fails_changes_nothing);

    /// Two admins remove Bo at the same moment. The second waits for the
    /// first's transaction, finds him gone, and writes and sends nothing:
    /// every row is as the first alone leaves it, with one record, one
    /// entry in the event log, and one in the MSP's activity.
    async fn a_second_removal_removes_nothing(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let (kit, _) = msp_kit("twice", &conn).await;
        let kit = Arc::new(kit);

        let first = pool.get().await.unwrap();
        let (there, go) = pause_at("keykeeper_sso_links", &first).await;
        let removal = {
            let kit = Arc::clone(&kit);
            tokio::spawn(async move { ann_removes_bo(&kit, &first).await })
        };
        there.await.unwrap();
        let again = {
            let (kit, second) = (Arc::clone(&kit), pool.get().await.unwrap());
            tokio::spawn(async move { ann_removes_bo(&kit, &second).await })
        };
        tokio::time::sleep(ANOTHER_SAVE).await;
        let waited = !again.is_finished();
        go.send(()).unwrap();
        assert_eq!(removal.await.unwrap(), Ok(()));
        assert_eq!(again.await.unwrap(), Ok(()));
        assert!(waited, "the second waits for the first");

        let after = conn.every_row().await;
        let bo = kit.bo.uuid.to_string();
        let bos = |table: &str| after[table].iter().filter(|row| row.contains(&bo)).count();
        assert_eq!(bos("removed_members"), 1);
        let member = kit.member.uuid.to_string();
        assert_eq!(after["event"].iter().filter(|row| row.contains(&member)).count(), 1, "{:?}", after["event"]);
        let removed_staff = after["msp_events"].iter().filter(|row| row.contains("client_removed_staff")).count();
        assert_eq!(removed_staff, 1, "{:?}", after["msp_events"]);
    }

    crate::on_each_database!(a_second_removal_at_the_same_moment, 4, a_second_removal_removes_nothing);

    /// What an event destination Ann set up for Acme gets about Bo's removal
    /// names him as he was: his account and email, read before the removal,
    /// as before, although the event is logged once his membership is gone.
    async fn the_removals_event_names_the_member(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let kit = kit("event", &conn).await;
        let destination = EventDestination::new(
            Some(kit.acme.uuid.clone()),
            None,
            "SIEM".into(),
            EventKind::Webhook,
            kit.ann.uuid.clone(),
        );
        assert_eq!(destination.insert_capped(MAX_DESTINATIONS, &conn).await.unwrap(), DestinationAdded::Yes);
        assert_eq!(ann_removes_bo(&kit, &conn).await, Ok(()));
        let after = conn.every_row().await;
        let member = kit.member.uuid.to_string();
        let payloads: Vec<&String> = after["event_deliveries"].iter().filter(|row| row.contains(&member)).collect();
        assert_eq!(payloads.len(), 1, "{:?}", after["event_deliveries"]);
        let (bo, email) = (kit.bo.uuid.to_string(), kit.bo.email.clone());
        let target = format!(r#""target":{{"email":"{email}","id":"{member}","type":"member","userId":"{bo}"}}"#);
        // PostgreSQL's row is JSON, its payload a string in it.
        let escaped = target.replace('"', r#"\""#);
        assert!(payloads[0].contains(&target) || payloads[0].contains(&escaped), "{}", payloads[0]);
    }

    crate::on_each_database!(a_removals_event, 3, the_removals_event_names_the_member);

    /// Makes every write of an account's row fail. On SQLite the failure
    /// undoes the whole transaction it's in, as a failed statement does on
    /// PostgreSQL. Its answer undoes it.
    pub(super) async fn fail_account_writes(conn: &DbConn) -> String {
        let (make, undo) = if conn.is_sqlite().await {
            (
                "CREATE TRIGGER forced BEFORE UPDATE ON users BEGIN SELECT RAISE(ROLLBACK, 'forced'); END".to_owned(),
                "DROP TRIGGER forced".to_owned(),
            )
        } else {
            (
                "CREATE OR REPLACE FUNCTION forced() RETURNS trigger LANGUAGE plpgsql AS \
                 $$ BEGIN RAISE EXCEPTION 'forced'; END $$; \
                 CREATE TRIGGER forced BEFORE UPDATE ON users FOR EACH ROW EXECUTE FUNCTION forced()"
                    .to_owned(),
                "DROP TRIGGER forced ON users".to_owned(),
            )
        };
        conn.run(move |conn| conn.batch_execute(&make)).await.expect("the writes fail");
        undo
    }

    /// A removal writes no account's row in its transaction: with every
    /// write of one failing, Ann's removal of Bo is still saved, and only his
    /// revision date, moved once it's saved, isn't (which is only logged, as
    /// before).
    async fn a_removal_writes_no_account(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let kit = kit("accounts", &conn).await;
        let before = User::find_by_uuid(&kit.bo.uuid, &conn).await.unwrap().updated_at;
        let undo = fail_account_writes(&conn).await;
        let removed = ann_removes_bo(&kit, &conn).await;
        conn.run(move |conn| conn.batch_execute(&undo)).await.unwrap();
        assert_eq!(removed, Ok(()));
        assert!(Membership::find_by_uuid(&kit.member.uuid, &conn).await.is_none());
        assert_eq!(User::find_by_uuid(&kit.bo.uuid, &conn).await.unwrap().updated_at, before);
    }

    crate::on_each_database!(a_removal_and_its_account, 2, a_removal_writes_no_account);

    /// A removal next to the transactions it could share a lock with, each
    /// holding its locks first, in either order: each finishes, as it
    /// should, and whichever must waits for the other.
    #[cfg(postgresql)]
    mod on_postgresql {
        use std::{sync::Arc, time::Duration};

        use chrono::Utc;
        use rocket::serde::json::Json;
        use serde_json::json;

        use super::{
            super::{
                super::{
                    accounts::{KeyData, post_rotatekey},
                    keykeeper_whole_saves::{ArchiveChange, CHANGED_MEANWHILE, PreparedItem, save_items},
                },
                reproductions::{MEMBERSHIP_CHANGED, device},
            },
            *,
        };
        use crate::{
            auth::{ClientIp, Headers},
            db::models::{
                Cipher, CipherId, CipherVersion, Collection, CollectionCipher, Credentials, GrantsRemoved, History,
                MemberColumn, MemberEdit, MemberRead, RoleChange, SignedIn, keykeeper_folder_permissions::Grid,
            },
        };

        type Answer = Result<(), (u16, String)>;

        /// The kit, with Bo confirmed, a master password and keys, enrolled
        /// in Acme's account recovery, and an item in Acme's shared folder
        /// Team, which he's in.
        struct Enrolled {
            kit: Kit,
            item: CipherId,
        }

        async fn enrolled(who: &str, conn: &DbConn) -> Arc<Enrolled> {
            let kit = kit(who, conn).await;
            let mut bo = User::find_by_uuid(&kit.bo.uuid, conn).await.unwrap();
            let read = Credentials::of(&bo);
            bo.password_iterations = 1_000;
            bo.set_password("old-hash", Some("old:user-key".to_owned()), false, None, conn).await.unwrap();
            bo.private_key = Some("old:private-key".to_owned());
            bo.public_key = Some("public-key".to_owned());
            bo.save_from(&read, conn).await.unwrap();
            let mut member = Membership::find_by_uuid(&kit.member.uuid, conn).await.unwrap();
            member.reset_password_key = Some("old:recovery".to_owned());
            member.save_signed_in(&SignedIn::of(&bo), conn).await.unwrap();
            // His laptop, which his key change signs out.
            device(&bo).save(false, conn).await.unwrap();
            let team = Collection::find_by_organization(&kit.acme.uuid, conn)
                .await
                .into_iter()
                .find(|c| c.name == "team")
                .unwrap();
            let mut item = Cipher::new(2, "acme:item".to_owned());
            item.organization_uuid = Some(kit.acme.uuid.clone());
            item.data = json!({"field": "acme"}).to_string();
            CipherVersion::save_item(&mut item, History::Saved, &kit.ann.uuid, conn).await.unwrap();
            CollectionCipher::save(&item.uuid, &team.uuid, conn).await.unwrap();
            Arc::new(Enrolled {
                kit,
                item: item.uuid,
            })
        }

        /// The transactional part of an admin's removal of Bo, as
        /// `Membership::delete` saves it.
        async fn remove(e: &Enrolled, conn: &DbConn) -> Answer {
            let member = Membership::find_by_uuid(&e.kit.member.uuid, conn).await.unwrap();
            answer(member.remove(None, conn).await.map(drop))
        }

        /// An admin's edit of Bo, as edit_member saves it: Manager, in Docs,
        /// in Ops.
        async fn edit(e: &Enrolled, conn: &DbConn) -> Answer {
            let mut copy = Membership::find_by_uuid(&e.kit.member.uuid, conn).await.unwrap();
            let read = MemberRead::of(&copy, conn).await.unwrap();
            copy.atype = MembershipType::Manager as i32;
            let edit = MemberEdit {
                grants: Some((GrantsRemoved::All, vec![(e.kit.docs.uuid.clone(), Grid::ALL)])),
                groups: Some(vec![e.kit.ops.uuid.clone()]),
                role: RoleChange::Set(None),
            };
            answer(copy.save_edit(&read, &[MemberColumn::Type, MemberColumn::AllItems], &edit, conn).await)
        }

        /// Bo's key change, from a session that signs in now: everything his
        /// key protects is his recovery key in Acme.
        async fn change_key(e: &Enrolled, pool: &DbPool) -> Answer {
            let conn = pool.get().await.unwrap();
            let bo = User::find_by_uuid(&e.kit.bo.uuid, &conn).await.unwrap();
            let headers = Headers {
                host: "https://127.0.0.1".to_owned(),
                device: device(&bo),
                user: bo,
                ip: ClientIp {
                    ip: "127.0.0.1".parse().unwrap(),
                },
            };
            let data = json!({
                "oldMasterKeyAuthenticationHash": "old-hash",
                "accountUnlockData": {
                    "masterPasswordUnlockData": {
                        // The account's own settings, which a key change keeps.
                        "kdfType": e.kit.bo.client_kdf_type,
                        "kdfIterations": e.kit.bo.client_kdf_iter,
                        "kdfParallelism": e.kit.bo.client_kdf_parallelism,
                        "kdfMemory": e.kit.bo.client_kdf_memory,
                        "email": e.kit.bo.email,
                        "masterKeyAuthenticationHash": "new-hash",
                        "masterKeyEncryptedUserKey": "new:user-key",
                    },
                    "emergencyAccessUnlockData": [],
                    "organizationAccountRecoveryUnlockData": [
                        {
                            "organizationId": e.kit.acme.uuid,
                            "resetPasswordKey": crate::keykeeper_hybrid::stand_in::recovery_wrap(
                                e.kit.acme.keykeeper_kem_public_key.as_deref().expect("Acme's quantum-safe key"),
                            ),
                        },
                    ],
                },
                "accountKeys": {"userKeyEncryptedAccountPrivateKey": "new:private-key", "accountPublicKey": "public-key"},
                "accountData": {"ciphers": [], "folders": [], "sends": []},
            });
            let data: KeyData = serde_json::from_value(data).unwrap();
            answer(post_rotatekey(Json(data), headers, conn, nt()).await)
        }

        /// Bo edits Acme's item, as an edit of an organization's item is
        /// saved.
        async fn save_item(e: &Enrolled, conn: &DbConn) -> Answer {
            let mut cipher = Cipher::find_by_uuid(&e.item, conn).await.unwrap();
            cipher.name = "acme:edited".to_owned();
            let now = Utc::now().naive_utc();
            cipher.updated_at = now;
            let prepared = PreparedItem {
                cipher,
                history: History::Saved,
                attachments: Vec::new(),
                folder: None,
                favorite: None,
                archived: ArchiveChange::Keep,
                collections: Vec::new(),
            };
            answer(save_items(vec![prepared], &e.kit.bo.uuid, None, vec![e.kit.acme.uuid.clone()], now, conn).await)
        }

        /// Bo adds an event destination for Acme.
        async fn event_destination(e: &Enrolled, conn: &DbConn) -> Answer {
            let destination = EventDestination::new(
                Some(e.kit.acme.uuid.clone()),
                None,
                "SIEM".into(),
                EventKind::Webhook,
                e.kit.bo.uuid.clone(),
            );
            match destination.insert_capped(MAX_DESTINATIONS, conn).await {
                Ok(DestinationAdded::Yes) => Ok(()),
                other => Err((500, format!("{other:?}"))),
            }
        }

        type Other = for<'a> fn(&'a Enrolled, &'a DbConn) -> futures::future::BoxFuture<'a, Answer>;

        /// The others: what each answers when the removal comes first, and
        /// whether each of the two waits for the other.
        fn others() -> Vec<(&'static str, Other, Answer, bool)> {
            vec![
                ("an edit", |e, conn| Box::pin(edit(e, conn)), Err((400, MEMBERSHIP_CHANGED.to_owned())), true),
                ("an item save", |e, conn| Box::pin(save_item(e, conn)), Ok(()), false),
                ("an event destination", |e, conn| Box::pin(event_destination(e, conn)), Ok(()), true),
            ]
        }

        #[rocket::async_test]
        #[ignore = "needs a PostgreSQL server, named by KK_TEST_POSTGRESQL_URL"]
        async fn a_removal_next_to_the_others() {
            let pool = DbPool::for_test_postgresql_pool_of(5);
            let conn = pool.get().await.unwrap();
            for (n, (what, other, after_it, waits)) in others().into_iter().enumerate() {
                // The removal first: it holds its locks while the other starts.
                let e = enrolled(&format!("removal-first{n}"), &conn).await;
                let holding = pool.another_request().await;
                assert_eq!(remove(&e, &holding).await, Ok(()), "{what}");
                let second = {
                    let (e, pool) = (Arc::clone(&e), pool.clone());
                    tokio::spawn(async move {
                        let conn = pool.get().await.unwrap();
                        other(&e, &conn).await
                    })
                };
                tokio::time::sleep(ANOTHER_SAVE).await;
                let waited = !second.is_finished();
                holding.commit_after(Duration::ZERO).await.unwrap();
                assert_eq!(second.await.unwrap(), after_it, "{what}, after the removal");
                assert_eq!(waited, waits, "whether {what} waits for the removal");
                assert!(Membership::find_by_uuid(&e.kit.member.uuid, &conn).await.is_none(), "{what}");

                // The other first.
                let e = enrolled(&format!("other-first{n}"), &conn).await;
                let holding = pool.another_request().await;
                assert_eq!(other(&e, &holding).await, Ok(()), "{what}");
                let removal = {
                    let (e, pool) = (Arc::clone(&e), pool.clone());
                    tokio::spawn(async move {
                        let conn = pool.get().await.unwrap();
                        let member = Membership::find_by_uuid(&e.kit.member.uuid, &conn).await.unwrap();
                        answer(member.delete(&conn).await)
                    })
                };
                tokio::time::sleep(ANOTHER_SAVE).await;
                let waited = !removal.is_finished();
                holding.commit_after(Duration::ZERO).await.unwrap();
                assert_eq!(removal.await.unwrap(), Ok(()), "the removal, after {what}");
                assert_eq!(waited, waits, "whether the removal waits for {what}");
                assert!(Membership::find_by_uuid(&e.kit.member.uuid, &conn).await.is_none(), "{what}");
                // Nothing of his in Acme's shared folders or groups is left.
                let after = conn.every_row().await;
                let (bo, member) = (e.kit.bo.uuid.to_string(), e.kit.member.uuid.to_string());
                for table in ["users_collections", "groups_users"] {
                    let left = after[table].iter().filter(|r| r.contains(&bo) || r.contains(&member)).count();
                    assert_eq!(left, 0, "{what}: {table}");
                }
            }
        }

        /// Ann removes Bo while a third request holds his membership's row,
        /// so the removal waits there, holding its first locks; Bo then adds
        /// an event destination for Acme (his account, then Acme's row, for
        /// update), and the third lets go: both are saved, one after the
        /// other. The removal holds Bo's account from its start: without that,
        /// the destination would take it and wait for Acme's row, which the
        /// removal holds, while the removal's record of Bo waited for his
        /// account, and PostgreSQL would end one of the two.
        #[rocket::async_test]
        #[ignore = "needs a PostgreSQL server, named by KK_TEST_POSTGRESQL_URL"]
        async fn a_removal_held_at_the_membership_next_to_an_event_destination() {
            let pool = DbPool::for_test_postgresql_pool_of(5);
            let conn = pool.get().await.unwrap();
            let e = enrolled("held-destination", &conn).await;
            let holding = pool.another_request().await;
            let id = e.kit.member.uuid.clone();
            holding
                .run(move |conn| match conn {
                    crate::db::DbConnInner::Postgresql(pg) => {
                        use crate::db::schema::users_organizations;
                        use diesel::prelude::*;
                        users_organizations::table
                            .filter(users_organizations::uuid.eq(id))
                            .select(users_organizations::uuid)
                            .for_update()
                            .first::<crate::db::models::MembershipId>(pg)
                            .map(drop)
                    }
                    #[cfg(sqlite)]
                    crate::db::DbConnInner::Sqlite(_) => unreachable!(),
                })
                .await
                .unwrap();
            let removal = {
                let (e, pool) = (Arc::clone(&e), pool.clone());
                tokio::spawn(async move { ann_removes_bo(&e.kit, &pool.get().await.unwrap()).await })
            };
            tokio::time::sleep(ANOTHER_SAVE).await;
            let destination = {
                let (e, pool) = (Arc::clone(&e), pool.clone());
                tokio::spawn(async move { event_destination(&e, &pool.get().await.unwrap()).await })
            };
            tokio::time::sleep(ANOTHER_SAVE).await;
            assert!(!removal.is_finished() && !destination.is_finished(), "both wait");
            holding.commit_after(Duration::ZERO).await.unwrap();
            assert_eq!(removal.await.unwrap(), Ok(()), "the removal");
            assert_eq!(destination.await.unwrap(), Ok(()), "the destination");
            assert!(Membership::find_by_uuid(&e.kit.member.uuid, &conn).await.is_none());
            assert!(RemovedMember::try_find(&e.kit.acme.uuid, &e.kit.bo.uuid, &conn).await.unwrap().is_some());
        }

        /// A removal next to Bo's key change, which writes his recovery key
        /// in Acme: the removal first, the key change waits for it at the
        /// membership and is refused, since the membership it would write
        /// is gone; the key change first, held at its last write (its
        /// sessions' end) by another request holding Bo's laptop's row, the
        /// removal waits for it at the membership, and then removes him.
        #[rocket::async_test]
        #[ignore = "needs a PostgreSQL server, named by KK_TEST_POSTGRESQL_URL"]
        async fn a_removal_next_to_a_key_change() {
            let pool = DbPool::for_test_postgresql_pool_of(5);
            let conn = pool.get().await.unwrap();

            let e = enrolled("key-removal-first", &conn).await;
            let holding = pool.another_request().await;
            assert_eq!(remove(&e, &holding).await, Ok(()));
            let change = {
                let (e, pool) = (Arc::clone(&e), pool.clone());
                tokio::spawn(async move { change_key(&e, &pool).await })
            };
            tokio::time::sleep(ANOTHER_SAVE).await;
            let waited = !change.is_finished();
            holding.commit_after(Duration::ZERO).await.unwrap();
            assert_eq!(change.await.unwrap(), Err((400, CHANGED_MEANWHILE.to_owned())));
            assert!(waited, "the key change waits for the removal");
            assert!(Membership::find_by_uuid(&e.kit.member.uuid, &conn).await.is_none());
            let bo = User::find_by_uuid(&e.kit.bo.uuid, &conn).await.unwrap();
            assert_eq!(bo.akey, "old:user-key", "the key change saved nothing");

            let e = enrolled("key-change-first", &conn).await;
            let holding = pool.another_request().await;
            let id = e.kit.bo.uuid.clone();
            holding
                .run(move |conn| match conn {
                    crate::db::DbConnInner::Postgresql(pg) => {
                        use crate::db::schema::devices;
                        use diesel::prelude::*;
                        devices::table
                            .filter(devices::user_uuid.eq(id))
                            .select(devices::uuid)
                            .for_update()
                            .load::<crate::db::models::DeviceId>(pg)
                            .map(drop)
                    }
                    #[cfg(sqlite)]
                    crate::db::DbConnInner::Sqlite(_) => unreachable!(),
                })
                .await
                .unwrap();
            let change = {
                let (e, pool) = (Arc::clone(&e), pool.clone());
                tokio::spawn(async move { change_key(&e, &pool).await })
            };
            tokio::time::sleep(ANOTHER_SAVE).await;
            assert!(!change.is_finished(), "the key change waits at its sessions' end");
            let removal = {
                let (e, pool) = (Arc::clone(&e), pool.clone());
                tokio::spawn(async move {
                    let conn = pool.get().await.unwrap();
                    let member = Membership::find_by_uuid(&e.kit.member.uuid, &conn).await.unwrap();
                    answer(member.delete(&conn).await)
                })
            };
            tokio::time::sleep(ANOTHER_SAVE).await;
            let waited = !removal.is_finished();
            holding.commit_after(Duration::ZERO).await.unwrap();
            assert_eq!(change.await.unwrap(), Ok(()), "the key change");
            assert_eq!(removal.await.unwrap(), Ok(()), "the removal, after the key change");
            assert!(waited, "the removal waits for the key change");
            assert!(Membership::find_by_uuid(&e.kit.member.uuid, &conn).await.is_none());
            let bo = User::find_by_uuid(&e.kit.bo.uuid, &conn).await.unwrap();
            assert_eq!(bo.akey, "new:user-key");
        }
    }
}

// Keykeeper: an organization keeps a confirmed owner when two of its owners'
// places end at the same moment, each from the admin console: each checked
// that another owner was there before the other's change was saved. The
// change that's saved first goes; the other counts the owners again as it's
// saved, under the organization's lock, and is refused with nothing saved
// (keykeeper_stale_memberships, `KeepOwner`). Uses only what the code before
// this had too, so it runs on both.
#[cfg(test)]
mod owners {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    use rocket::serde::json::Json;
    use serde_json::json;

    use super::{
        super::organizations::{delete_member_impl, edit_member, revoke_member_impl},
        reproductions::{admin, answer, join, person},
    };
    use crate::{
        api::Notify,
        db::{
            DbConn, DbPool,
            models::{
                Membership, MembershipId, MembershipStatus, MembershipType, Organization, OrganizationId, User, UserId,
            },
        },
    };

    fn nt() -> Notify<'static> {
        (&*crate::api::WS_USERS).into()
    }

    /// What each owner does to the other: Olivia demotes Ann to admin, or
    /// revokes her; Ann removes Olivia.
    #[derive(Clone, Copy, Debug)]
    enum Change {
        Demote,
        Revoke,
        Remove,
    }

    /// `by` makes `what` change to the membership `of` in `org`, as read now.
    async fn change(
        what: Change,
        by: UserId,
        of: MembershipId,
        org: OrganizationId,
        conn: DbConn,
    ) -> Result<(), (u16, String)> {
        let (by, org) =
            (User::find_by_uuid(&by, &conn).await.unwrap(), Organization::find_by_uuid(&org, &conn).await.unwrap());
        let headers = admin(&by, &org, MembershipType::Owner, &conn).await;
        let done = match what {
            Change::Demote => {
                let data =
                    json!({ "type": MembershipType::Admin as i32, "collections": [], "groups": [], "permissions": {} });
                edit_member(org.uuid.clone(), of, Json(serde_json::from_value(data).unwrap()), headers, conn).await
            }
            Change::Revoke => revoke_member_impl(&org.uuid, &of, &headers, &conn).await,
            Change::Remove => delete_member_impl(&org.uuid, &of, &headers, &conn, &nt()).await,
        };
        answer(done)
    }

    /// Ann and Olivia own Acme: Olivia demotes Ann to admin, or revokes her,
    /// and Ann removes Olivia. The first change is held just after it counted
    /// two owners, outside any lock, while the second goes all the way; then
    /// the first goes on, and is refused with its own answer: one confirmed
    /// owner is left. Before, both were saved, and Acme had none.
    async fn two_owners_changed_at_once(pool: DbPool) {
        let cases = [
            (Change::Demote, Change::Remove, "Can't delete the last owner"),
            (Change::Revoke, Change::Remove, "Organization must have at least one confirmed owner"),
            (Change::Remove, Change::Revoke, "Can't delete the last owner"),
        ];
        for (n, (first, second, refused)) in cases.into_iter().enumerate() {
            let conn = pool.get().await.unwrap();
            let acme = Organization::new(format!("Acme {n}"), "billing@example.test", None, None);
            acme.save(&conn).await.unwrap();
            let olivia = person(&format!("olivia-{n}"), &conn).await;
            let ann = person(&format!("ann-{n}"), &conn).await;
            let olivias = join(&olivia, &acme, MembershipType::Owner, &conn).await;
            let anns = join(&ann, &acme, MembershipType::Owner, &conn).await;
            let whose = |what| match what {
                Change::Remove => (ann.uuid.clone(), olivias.uuid.clone()),
                Change::Demote | Change::Revoke => (olivia.uuid.clone(), anns.uuid.clone()),
            };

            let (held, other) = (pool.get().await.unwrap(), pool.get().await.unwrap());
            let seen = AtomicUsize::new(0);
            // The count of the organization's confirmed owners
            // (`count_confirmed_by_org_and_type`).
            let counted = move |sql: &str| {
                sql.starts_with("SELECT COUNT(*) FROM users_organizations")
                    && sql.contains(".atype")
                    && sql.contains(".status")
                    && seen.fetch_add(1, SeqCst) == 0
            };
            let (there, go) = held.pause_at(counted, true).await;
            let (by, of) = whose(first);
            let first_task = tokio::spawn(change(first, by, of, acme.uuid.clone(), held));
            let waited = tokio::time::timeout(std::time::Duration::from_secs(60), there).await;
            waited.expect("it reached the count it's held after").unwrap();
            let (by, of) = whose(second);
            let second_answer = change(second, by, of, acme.uuid.clone(), other).await;
            go.send(()).unwrap();
            let first_answer = first_task.await.unwrap();

            let what = format!("{first:?} then {second:?}: {first_answer:?}, {second_answer:?}");
            assert_eq!(second_answer, Ok(()), "{what}");
            assert_eq!(first_answer, Err((400, refused.to_owned())), "{what}");
            let owners = Membership::find_by_org(&acme.uuid, &conn)
                .await
                .into_iter()
                .filter(|m| m.atype == MembershipType::Owner as i32 && m.status == MembershipStatus::Confirmed as i32)
                .count();
            assert_eq!(owners, 1, "{what}");
        }
    }

    crate::on_each_database!(owners_changed_at_once, 3, two_owners_changed_at_once);
}
