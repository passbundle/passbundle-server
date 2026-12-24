// Keykeeper: tests that an old copy of a membership or a legacy contact never
// undoes a removal or a revocation, or puts back a role another admin changed
// (src/db/models/keykeeper_stale_memberships.rs). See DESIGN.md, "Key changes
// and imports: everything or nothing", "Memberships and legacy contacts from
// an old copy".
//
// `reproductions` uses only what the code before this had too, so it runs on
// both: each test there failed before. `checks` tests the rest.

#[cfg(test)]
mod reproductions {
    use std::time::Duration;

    use chrono::{Timelike, Utc};
    use diesel::prelude::*;
    use rocket::serde::json::Json;
    use serde_json::{Value, json};

    use super::super::{
        accept_org_invite,
        emergency_access::{initiate_emergency_access, post_emergency_access},
        keykeeper_device_approval::SignInMethod,
        keykeeper_two_step::{accept_membership, set_org_scope},
        organizations::{confirm_invite_impl, edit_member, restore_member_impl, revoke_member_impl},
    };
    use crate::{
        api::{EmptyResult, JsonResult, Notify},
        auth::{AdminHeaders, ClientIp, Headers},
        db::{
            DbConn, DbConnInner, DbPool,
            models::{
                Collection, Device, DeviceId, EmergencyAccess, EmergencyAccessStatus, EmergencyAccessType, Group,
                Membership, MembershipStatus, MembershipType, Organization, RevokedUntilAccepted, SignedIn,
                TwoStepScope, UnacceptedMembership, User,
            },
            schema::{emergency_access, users_organizations},
        },
    };

    /// The answers, in the words of the code that refuses them.
    pub(super) const MEMBERSHIP_CHANGED: &str =
        "This membership changed while this was being saved, so nothing was saved. Reload and try again.";
    pub(super) const CONTACT_CHANGED: &str =
        "This legacy contact changed while this was being saved, so nothing was saved. Reload and try again.";
    /// How long another request takes to commit: far longer than anything
    /// here takes to read what it reads, and far less than SQLite's busy
    /// timeout.
    pub(super) const ANOTHER_SAVE: Duration = Duration::from_millis(300);

    pub(super) type Rows = std::collections::BTreeMap<String, Vec<String>>;

    /// The tables whose rows aren't the same in both.
    pub(super) fn changed(before: &Rows, after: &Rows) -> Vec<String> {
        before.keys().filter(|table| before[*table] != after[*table]).cloned().collect()
    }

    pub(super) fn nt() -> Notify<'static> {
        (&*crate::api::WS_USERS).into()
    }

    pub(super) fn answer(result: EmptyResult) -> Result<(), (u16, String)> {
        result.map_err(|e| (e.status_code(), e.message().to_owned()))
    }

    pub(super) fn answered(result: JsonResult) -> Result<(), (u16, String)> {
        answer(result.map(drop))
    }

    pub(super) fn refused() -> Result<(), (u16, String)> {
        Err((400, MEMBERSHIP_CHANGED.to_owned()))
    }

    pub(super) fn refused_contact() -> Result<(), (u16, String)> {
        Err((400, CONTACT_CHANGED.to_owned()))
    }

    pub(super) fn json<T: serde::de::DeserializeOwned>(value: Value) -> Json<T> {
        Json(serde_json::from_value(value).unwrap())
    }

    pub(super) async fn person(name: &str, conn: &DbConn) -> User {
        let mut user = User::new(&format!("{name}@example.test"), None);
        // A hybrid key in the form the server takes, which organization keys
        // are wrapped to (keykeeper_hybrid).
        user.keykeeper_kem_public_key = Some(crate::keykeeper_hybrid::stand_in::public_key(name));
        user.create(conn).await.unwrap();
        user
    }

    /// An organization's key wrapped for them, in the form the server takes
    /// (keykeeper_hybrid).
    pub(super) fn org_key_for(user: &User) -> String {
        crate::keykeeper_hybrid::stand_in::wrap(user.keykeeper_kem_public_key.as_deref().expect("a hybrid key"))
    }

    pub(super) fn device(user: &User) -> Device {
        // At most 40 characters: PostgreSQL's devices.uuid is VARCHAR(40).
        Device::new(DeviceId::from(format!("d-{}", user.uuid)), user.uuid.clone(), "test".to_owned(), 9)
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

    pub(super) async fn join(
        user: &User,
        org: &Organization,
        atype: MembershipType,
        status: MembershipStatus,
        conn: &DbConn,
    ) -> Membership {
        let mut member = Membership::new(user.uuid.clone(), org.uuid.clone(), Some("ann@example.test".to_owned()));
        let confirmed = status == MembershipStatus::Confirmed;
        member.atype = atype as i32;
        member.status = status as i32;
        member.access_all = atype != MembershipType::User;
        if confirmed {
            member.akey = "org-key".to_owned();
        }
        member.save(conn).await.unwrap();
        member
    }

    /// Acme, its owner Olivia and admin Ann, and Bo, whose membership the
    /// tests change.
    pub(super) struct Kit {
        pub(super) acme: Organization,
        pub(super) olivia: User,
        pub(super) ann: User,
        pub(super) bo: User,
        pub(super) member: Membership,
        pub(super) team: Collection,
        pub(super) staff: Group,
    }

    pub(super) async fn kit(who: &str, status: MembershipStatus, conn: &DbConn) -> Kit {
        let mut acme = Organization::new(format!("Acme {who}"), "billing@example.test", None, None);
        // Its quantum-safe key, which recovery keys are wrapped to (keykeeper_hybrid).
        acme.keykeeper_kem_public_key = Some(crate::keykeeper_hybrid::stand_in::public_key(&format!("acme-{who}")));
        acme.save(conn).await.unwrap();
        let olivia = person(&format!("olivia-{who}"), conn).await;
        join(&olivia, &acme, MembershipType::Owner, MembershipStatus::Confirmed, conn).await;
        let ann = person(&format!("ann-{who}"), conn).await;
        join(&ann, &acme, MembershipType::Admin, MembershipStatus::Confirmed, conn).await;
        let bo = person(&format!("bo-{who}"), conn).await;
        let member = join(&bo, &acme, MembershipType::User, status, conn).await;
        let team = Collection::new(acme.uuid.clone(), "team".to_owned(), None);
        team.save(conn).await.unwrap();
        let mut staff = Group::new(acme.uuid.clone(), "staff".to_owned(), false, None);
        staff.save(conn).await.unwrap();
        // His laptop, which his key change signs out.
        device(&bo).save(false, conn).await.unwrap();
        Kit {
            acme,
            olivia,
            ann,
            bo,
            member,
            team,
            staff,
        }
    }

    /// Bo's membership as it's stored, every column, or None.
    pub(super) async fn stored(kit: &Kit, conn: &DbConn) -> Option<String> {
        Membership::find_by_uuid(&kit.member.uuid, conn).await.map(|m| whole(&m))
    }

    /// Every column of a membership.
    pub(super) fn whole(m: &Membership) -> String {
        format!(
            "user={} org={} invited_by={:?} access_all={} akey={:?} status={} type={} recovery={:?} external={:?}",
            m.user_uuid,
            m.org_uuid,
            m.invited_by_email,
            m.access_all,
            m.akey,
            m.status,
            m.atype,
            m.reset_password_key,
            m.external_id
        )
    }

    /// Another request writes to Bo's membership, and commits a little later:
    /// what a request that reads it before then reads is the old copy.
    pub(super) async fn meanwhile<F>(pool: &DbPool, write: F) -> tokio::task::JoinHandle<()>
    where
        F: FnOnce(&mut DbConnInner) -> QueryResult<usize> + Send + 'static,
    {
        let other = pool.another_request().await;
        assert_eq!(other.run(write).await, Ok(1), "the other request's write");
        other.commit_after(ANOTHER_SAVE)
    }

    /// Another admin revokes Bo: his row's status, as a revoke writes it.
    pub(super) fn revoke(kit: &Kit) -> impl FnOnce(&mut DbConnInner) -> QueryResult<usize> + Send + 'static {
        let id = kit.member.uuid.clone();
        move |conn| {
            diesel::update(users_organizations::table.filter(users_organizations::uuid.eq(id)))
                .set(users_organizations::status.eq(users_organizations::status - 128))
                .execute(conn)
        }
    }

    /// Another admin removes Bo: his row.
    pub(super) fn remove(kit: &Kit) -> impl FnOnce(&mut DbConnInner) -> QueryResult<usize> + Send + 'static {
        let id = kit.member.uuid.clone();
        move |conn| diesel::delete(users_organizations::table.filter(users_organizations::uuid.eq(id))).execute(conn)
    }

    /// What the stale request answered and left, against what it should:
    /// every row as the other request left it.
    #[expect(clippy::too_many_arguments, reason = "each says what's compared")]
    fn compare(
        what: &str,
        answered: &Result<(), (u16, String)>,
        expected: &Result<(), (u16, String)>,
        tables: &[String],
        expected_tables: &[&str],
        row: Option<&String>,
        expected_row: Option<&String>,
        wrong: &mut Vec<String>,
    ) {
        if answered != expected || tables != expected_tables || row != expected_row {
            wrong.push(format!(
                "{what}: answered {answered:?}, changed the tables {tables:?}, and left the row {row:?} (expected \
                 {expected:?}, {expected_tables:?}, {expected_row:?})"
            ));
        }
    }

    /// An admin edits Bo (his shared folders) in a request that read him
    /// before another admin revoked him, and saves after: refused, and Bo
    /// stays revoked, with nothing else changed. Before, the edit wrote his
    /// whole row back as it read it, so he was confirmed again.
    async fn an_edit_never_undoes_a_revocation(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let kit = kit("edit", MembershipStatus::Confirmed, &conn).await;
        let before = conn.every_row().await;
        let mut revoked = Membership::find_by_uuid(&kit.member.uuid, &conn).await.unwrap();
        revoked.revoke();
        let committed = meanwhile(&pool, revoke(&kit)).await;
        let data = json!({
            "type": 2,
            "collections": [{"id": kit.team.uuid, "readOnly": false, "hidePasswords": false, "manage": false}],
            "groups": [],
            "permissions": {},
        });
        let headers = admin(&kit.ann, &kit.acme, MembershipType::Admin, &conn).await;
        let edited =
            edit_member(kit.acme.uuid.clone(), kit.member.uuid.clone(), json(data), headers, pool.get().await.unwrap());
        let edited = answer(edited.await);
        committed.await.unwrap();
        let mut wrong = Vec::new();
        compare(
            "an edit after a revocation",
            &edited,
            &refused(),
            &changed(&before, &conn.every_row().await),
            &["users_organizations"],
            stored(&kit, &conn).await.as_ref(),
            Some(&whole(&revoked)),
            &mut wrong,
        );
        assert_eq!(wrong, Vec::<String>::new());
    }

    crate::on_each_database!(an_edit_after_a_revocation, 3, an_edit_never_undoes_a_revocation);

    /// An admin confirms Bo, who has accepted, in a request that read him
    /// before another admin revoked him, and saves after: refused, Bo stays
    /// revoked, and the organization's key isn't stored for him. Before, he
    /// was confirmed with the key.
    async fn a_confirmation_never_undoes_a_revocation(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let kit = kit("confirm", MembershipStatus::Accepted, &conn).await;
        let before = conn.every_row().await;
        let mut revoked = Membership::find_by_uuid(&kit.member.uuid, &conn).await.unwrap();
        revoked.revoke();
        let committed = meanwhile(&pool, revoke(&kit)).await;
        let headers = admin(&kit.ann, &kit.acme, MembershipType::Admin, &conn).await;
        let (c, notify) = (pool.get().await.unwrap(), nt());
        let key = org_key_for(&kit.bo);
        let confirmed = confirm_invite_impl(&kit.acme.uuid, &kit.member.uuid, &key, &headers, &c, &notify);
        let confirmed = answer(confirmed.await);
        committed.await.unwrap();
        let now = Membership::find_by_uuid(&kit.member.uuid, &conn).await.unwrap();
        let mut wrong = Vec::new();
        if !now.akey.is_empty() {
            wrong.push(format!("the organization's key is stored for him: {:?}", now.akey));
        }
        compare(
            "a confirmation after a revocation",
            &confirmed,
            &refused(),
            &changed(&before, &conn.every_row().await),
            &["users_organizations"],
            Some(&whole(&now)),
            Some(&whole(&revoked)),
            &mut wrong,
        );
        assert_eq!(wrong, Vec::<String>::new());
    }

    crate::on_each_database!(a_confirmation_after_a_revocation, 3, a_confirmation_never_undoes_a_revocation);

    /// The same, when another admin removed him: refused, and he isn't
    /// there. Before, he came back confirmed, with the key.
    async fn a_confirmation_never_brings_back_a_removed_member(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let kit = kit("confirm-removed", MembershipStatus::Accepted, &conn).await;
        let before = conn.every_row().await;
        let committed = meanwhile(&pool, remove(&kit)).await;
        let headers = admin(&kit.ann, &kit.acme, MembershipType::Admin, &conn).await;
        let (c, notify) = (pool.get().await.unwrap(), nt());
        let key = org_key_for(&kit.bo);
        let confirmed = confirm_invite_impl(&kit.acme.uuid, &kit.member.uuid, &key, &headers, &c, &notify);
        let confirmed = answer(confirmed.await);
        committed.await.unwrap();
        let mut wrong = Vec::new();
        compare(
            "a confirmation after a removal",
            &confirmed,
            &refused(),
            &changed(&before, &conn.every_row().await),
            &["users_organizations"],
            stored(&kit, &conn).await.as_ref(),
            None,
            &mut wrong,
        );
        assert_eq!(wrong, Vec::<String>::new());
    }

    crate::on_each_database!(a_confirmation_after_a_removal, 3, a_confirmation_never_brings_back_a_removed_member);

    /// Bo accepts his invitation in a request that read it before an admin
    /// removed it, and saves after: refused, and it stays removed. Before,
    /// it came back, accepted.
    async fn an_accepted_invitation_never_comes_back(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let kit = kit("accept", MembershipStatus::Invited, &conn).await;
        let before = conn.every_row().await;
        let copy = Membership::find_by_uuid(&kit.member.uuid, &conn).await.unwrap();
        let committed = meanwhile(&pool, remove(&kit)).await;
        committed.await.unwrap();
        let bo = User::find_by_uuid(&kit.bo.uuid, &conn).await.unwrap();
        let accepted = answer(accept_org_invite(&bo, copy, None, false, &pool.get().await.unwrap()).await);
        let mut wrong = Vec::new();
        compare(
            "an invitation accepted after its removal",
            &accepted,
            &refused(),
            &changed(&before, &conn.every_row().await),
            &["users_organizations"],
            stored(&kit, &conn).await.as_ref(),
            None,
            &mut wrong,
        );
        assert_eq!(wrong, Vec::<String>::new());
    }

    crate::on_each_database!(an_accepted_invitation, 3, an_accepted_invitation_never_comes_back);

    /// Keykeeper: accepting an invitation takes a recovery key only as a
    /// quantum-safe wrap (purpose 2) to the organization's current key
    /// (DESIGN.md, "Account recovery (piece 2)"): an RSA one, one to another
    /// organization's key, one made for something else, one that isn't a wrap,
    /// and any key where the organization has no quantum-safe key are refused,
    /// with nothing saved. The install command's join and single sign-on's
    /// first password accept through here too.
    async fn an_invitation_takes_only_a_quantum_safe_recovery_key(pool: DbPool) {
        use crate::keykeeper_hybrid::{
            NO_ORGANIZATION_KEY, NOT_A_WRAP, OTHER_ORGANIZATION_KEY, OTHER_PURPOSE, RSA_WRAP, stand_in,
        };
        let conn = pool.get().await.unwrap();
        let kit = kit("accept-keys", MembershipStatus::Invited, &conn).await;
        let bo = User::find_by_uuid(&kit.bo.uuid, &conn).await.unwrap();
        let acme_key = kit.acme.keykeeper_kem_public_key.clone().expect("Acme's quantum-safe key");
        let accept = async |key: String| {
            let copy = Membership::find_by_uuid(&kit.member.uuid, &conn).await.unwrap();
            answer(accept_org_invite(&bo, copy, Some(key), false, &conn).await).map_err(|(_, why)| why)
        };
        let before = conn.every_row().await;
        for (key, why) in [
            (format!("4.{}", data_encoding::BASE64.encode(&[7u8; 256])), RSA_WRAP),
            (stand_in::recovery_wrap(&stand_in::public_key("elsewhere")), OTHER_ORGANIZATION_KEY),
            (stand_in::wrap(&acme_key), OTHER_PURPOSE),
            ("2.AAAA|AAAA|AAAA".to_owned(), NOT_A_WRAP),
        ] {
            assert_eq!(accept(key).await, Err(why.to_owned()), "{why}");
        }
        assert_eq!(changed(&before, &conn.every_row().await), Vec::<String>::new());

        // An organization without a quantum-safe key takes none.
        let mut acme = Organization::find_by_uuid(&kit.acme.uuid, &conn).await.unwrap();
        acme.keykeeper_kem_public_key = None;
        acme.save(&conn).await.unwrap();
        assert_eq!(accept(stand_in::recovery_wrap(&acme_key)).await, Err(NO_ORGANIZATION_KEY.to_owned()));
        acme.keykeeper_kem_public_key = Some(acme_key.clone());
        acme.save(&conn).await.unwrap();

        // Its own: taken, as it came.
        let key = stand_in::recovery_wrap(&acme_key);
        assert_eq!(accept(key.clone()).await, Ok(()));
        let stored = Membership::find_by_uuid(&kit.member.uuid, &conn).await.unwrap();
        assert_eq!(stored.reset_password_key, Some(key));
    }

    crate::on_each_database!(an_invitation_recovery_key, 2, an_invitation_takes_only_a_quantum_safe_recovery_key);

    /// Mia and her legacy contact Kin, confirmed.
    pub(super) struct Contact {
        pub(super) mia: User,
        pub(super) kin: User,
        pub(super) contact: EmergencyAccess,
    }

    pub(super) async fn contact(who: &str, conn: &DbConn) -> Contact {
        let mia = person(&format!("mia-{who}"), conn).await;
        let kin = person(&format!("kin-{who}"), conn).await;
        let takeover = EmergencyAccessType::Takeover as i32;
        let confirmed = EmergencyAccessStatus::Confirmed as i32;
        let mut contact = EmergencyAccess::new(mia.uuid.clone(), kin.email.clone(), confirmed, takeover, 7);
        contact.grantee_uuid = Some(kin.uuid.clone());
        contact.email = None;
        contact.key_encrypted = Some("mia:user-key-for-kin".to_owned());
        contact.save(conn).await.unwrap();
        Contact {
            mia,
            kin,
            contact,
        }
    }

    /// Every column of a legacy contact but when it was last saved.
    pub(super) fn whole_contact(c: &EmergencyAccess) -> String {
        format!(
            "grantor={} grantee={:?} email={:?} key={:?} type={} status={} wait={} initiated={:?} notified={:?}",
            c.grantor_uuid,
            c.grantee_uuid,
            c.email,
            c.key_encrypted,
            c.atype,
            c.status,
            c.wait_time_days,
            c.recovery_initiated_at,
            c.last_notification_at
        )
    }

    pub(super) async fn stored_contact(c: &Contact, conn: &DbConn) -> Option<String> {
        EmergencyAccess::find_by_uuid_and_grantor_uuid(&c.contact.uuid, &c.mia.uuid, conn)
            .await
            .map(|c| whole_contact(&c))
    }

    /// Kin asks for access in a request that read the contact before Mia
    /// removed him: refused, and he stays removed. Before, he came back,
    /// with his request started.
    async fn a_legacy_contacts_request_never_brings_it_back(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let c = contact("initiate", &conn).await;
        let before = conn.every_row().await;
        let id = c.contact.uuid.clone();
        let committed = meanwhile(&pool, move |conn| {
            diesel::delete(emergency_access::table.filter(emergency_access::uuid.eq(id))).execute(conn)
        })
        .await;
        let session = signed_in(&c.kin, &conn).await;
        let initiated = initiate_emergency_access(
            c.contact.uuid.clone(),
            session,
            SignInMethod::master_password(),
            pool.get().await.unwrap(),
        );
        let initiated = answered(initiated.await);
        committed.await.unwrap();
        let mut wrong = Vec::new();
        compare(
            "a request for access after the contact's removal",
            &initiated,
            &refused_contact(),
            &changed(&before, &conn.every_row().await),
            &["emergency_access"],
            stored_contact(&c, &conn).await.as_ref(),
            None,
            &mut wrong,
        );
        assert_eq!(wrong, Vec::<String>::new());
    }

    crate::on_each_database!(a_legacy_contacts_request, 3, a_legacy_contacts_request_never_brings_it_back);

    /// Another request's write.
    type Write = Box<dyn FnOnce(&mut DbConnInner) -> QueryResult<usize> + Send>;

    /// The other saves of a membership or a legacy contact that read it in
    /// their request, while another request changes it and commits before
    /// they save. Each that would put back what the other changed is
    /// refused, and every row is as the other left it. An enrollment in
    /// account recovery saves only its key. Before, each wrote its whole row
    /// back as it read it.
    async fn other_saves_from_an_old_copy(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let mut wrong = Vec::new();
        for (n, what) in [
            "a revoke after a removal",
            "a restore after a removal",
            "a restore after an owner made him an admin",
            "an enrollment after a revocation",
            "accepting his role after an owner revoked him",
        ]
        .into_iter()
        .enumerate()
        {
            let kit = kit(&format!("other{n}"), MembershipStatus::Confirmed, &conn).await;
            if what.starts_with("a restore") {
                let mut member = Membership::find_by_uuid(&kit.member.uuid, &conn).await.unwrap();
                member.revoke();
                member.save(&conn).await.unwrap();
            }
            if what == "accepting his role after an owner revoked him" {
                // Bo is an admin the server accepted for him, held revoked
                // until he accepts it once his organization requires
                // two-step login of its admins.
                let mut member = Membership::find_by_uuid(&kit.member.uuid, &conn).await.unwrap();
                member.atype = MembershipType::Admin as i32;
                member.access_all = true;
                member.save(&conn).await.unwrap();
                UnacceptedMembership::mark(vec![kit.member.uuid.clone()], &conn).await.unwrap();
                let ip = "127.0.0.1".parse().unwrap();
                set_org_scope(&kit.acme.uuid, TwoStepScope::Admins, &kit.olivia.uuid, 9, &ip, &conn).await.unwrap();
                assert!(RevokedUntilAccepted::is(&kit.member.uuid, &conn).await, "{what}: held");
            }
            let before = conn.every_row().await;
            let mut expected = Membership::find_by_uuid(&kit.member.uuid, &conn).await;
            let copy = Membership::find_by_uuid(&kit.member.uuid, &conn).await.unwrap();
            let (write, tables): (Write, Vec<&str>) = match what {
                "a revoke after a removal" | "a restore after a removal" => {
                    expected = None;
                    (Box::new(remove(&kit)), vec!["users_organizations"])
                }
                "a restore after an owner made him an admin" => {
                    let id = kit.member.uuid.clone();
                    if let Some(e) = expected.as_mut() {
                        e.atype = MembershipType::Admin as i32;
                    }
                    let write = move |conn: &mut DbConnInner| {
                        diesel::update(users_organizations::table.filter(users_organizations::uuid.eq(id)))
                            .set(users_organizations::atype.eq(MembershipType::Admin as i32))
                            .execute(conn)
                    };
                    (Box::new(write), vec!["users_organizations"])
                }
                "an enrollment after a revocation" => {
                    if let Some(e) = expected.as_mut() {
                        e.revoke();
                        e.reset_password_key = Some("bo:recovery".to_owned());
                    }
                    // And the enrollment moves his revision date.
                    (Box::new(revoke(&kit)), vec!["users", "users_organizations"])
                }
                "accepting his role after an owner revoked him" => {
                    // An owner's revoke of someone held ends the hold, and
                    // holds his membership's row while it does.
                    let id = kit.member.uuid.clone();
                    let write = move |conn: &mut DbConnInner| {
                        match conn {
                            #[cfg(postgresql)]
                            DbConnInner::Postgresql(pg) => {
                                users_organizations::table
                                    .filter(users_organizations::uuid.eq(&id))
                                    .select(users_organizations::uuid)
                                    .for_update()
                                    .first::<crate::db::models::MembershipId>(pg)?;
                            }
                            #[cfg(sqlite)]
                            DbConnInner::Sqlite(_) => {}
                        }
                        diesel::delete(
                            crate::db::keykeeper_schema::revoked_until_accepted::table
                                .filter(crate::db::keykeeper_schema::revoked_until_accepted::membership_uuid.eq(id)),
                        )
                        .execute(conn)
                    };
                    (Box::new(write), vec!["revoked_until_accepted"])
                }
                _ => unreachable!("{what}"),
            };
            let committed = meanwhile(&pool, write).await;
            let ann = admin(&kit.ann, &kit.acme, MembershipType::Admin, &conn).await;
            let c = pool.get().await.unwrap();
            let saved = match what {
                "a revoke after a removal" => {
                    answer(revoke_member_impl(&kit.acme.uuid, &kit.member.uuid, &ann, &c).await)
                }
                "a restore after a removal" | "a restore after an owner made him an admin" => {
                    answer(restore_member_impl(&kit.acme.uuid, &kit.member.uuid, &ann, &c).await)
                }
                "an enrollment after a revocation" => {
                    // As put_reset_password_enrollment saves it, from the copy
                    // its request read.
                    let mut copy = copy;
                    copy.reset_password_key = Some("bo:recovery".to_owned());
                    let bo = User::find_by_uuid(&kit.bo.uuid, &conn).await.unwrap();
                    answer(copy.save_signed_in(&SignedIn::of(&bo), &c).await)
                }
                "accepting his role after an owner revoked him" => {
                    answered(accept_membership(kit.acme.uuid.clone(), signed_in(&kit.bo, &conn).await, c).await)
                }
                _ => unreachable!("{what}"),
            };
            committed.await.unwrap();
            let expected_answer = if what == "an enrollment after a revocation" {
                Ok(())
            } else {
                refused()
            };
            compare(
                what,
                &saved,
                &expected_answer,
                &changed(&before, &conn.every_row().await),
                &tables,
                stored(&kit, &conn).await.as_ref(),
                expected.as_ref().map(whole).as_ref(),
                &mut wrong,
            );
        }

        // Mia changes Kin's access in a request that read the contact before
        // Kin asked for access: refused, and his request stands. Before, it
        // was gone without a word.
        let c = contact("grantor-edit", &conn).await;
        let before = conn.every_row().await;
        let id = c.contact.uuid.clone();
        // In whole seconds, which PostgreSQL keeps as they are.
        let now = Utc::now().naive_utc().with_nanosecond(0).unwrap();
        let mut expected =
            EmergencyAccess::find_by_uuid_and_grantor_uuid(&c.contact.uuid, &c.mia.uuid, &conn).await.unwrap();
        expected.status = EmergencyAccessStatus::RecoveryInitiated as i32;
        expected.recovery_initiated_at = Some(now);
        expected.last_notification_at = Some(now);
        let committed = meanwhile(&pool, move |conn| {
            diesel::update(emergency_access::table.filter(emergency_access::uuid.eq(id)))
                .set((
                    emergency_access::status.eq(EmergencyAccessStatus::RecoveryInitiated as i32),
                    emergency_access::recovery_initiated_at.eq(now),
                    emergency_access::last_notification_at.eq(now),
                    emergency_access::updated_at.eq(now),
                ))
                .execute(conn)
        })
        .await;
        let session = signed_in(&c.mia, &conn).await;
        let data = json(json!({"type": 0, "waitTimeDays": 7}));
        let edited = post_emergency_access(
            c.contact.uuid.clone(),
            data,
            session,
            SignInMethod::master_password(),
            pool.get().await.unwrap(),
        );
        let edited = answered(edited.await);
        committed.await.unwrap();
        compare(
            "the grantor's change after the contact asked for access",
            &edited,
            &refused_contact(),
            &changed(&before, &conn.every_row().await),
            &["emergency_access"],
            stored_contact(&c, &conn).await.as_ref(),
            Some(&whole_contact(&expected)),
            &mut wrong,
        );
        assert_eq!(wrong, Vec::<String>::new());
    }

    crate::on_each_database!(other_saves, 3, other_saves_from_an_old_copy);
}

#[cfg(test)]
mod checks {
    use chrono::Utc;
    use diesel::prelude::*;

    use super::reproductions::{
        CONTACT_CHANGED, Kit, MEMBERSHIP_CHANGED, answer, changed, contact, kit, refused, refused_contact,
    };
    use crate::db::{
        DbConn, DbPool,
        models::{
            ContactColumn, ContactRead, EmergencyAccess, EmergencyAccessStatus, GrantsRemoved, GroupId, MemberColumn,
            MemberEdit, MemberRead, Membership, MembershipStatus, MembershipType, RevokedUntilAccepted, RoleChange,
            SignedIn, User,
            keykeeper_folder_permissions::Grid,
            keykeeper_roles::{self, CustomPermissions},
        },
        schema::{emergency_access, users_organizations},
    };

    /// The reproductions say the answers in their own words, which are the
    /// code's.
    #[test]
    fn the_answers_are_the_codes() {
        assert_eq!(MEMBERSHIP_CHANGED, crate::db::models::MEMBERSHIP_CHANGED);
        assert_eq!(CONTACT_CHANGED, crate::db::models::CONTACT_CHANGED);
    }

    /// Each save of a membership, with the columns the code saves it with,
    /// and the status Bo is in when it's asked for.
    const SAVES: [(&str, i32); 8] = [
        ("confirm", MembershipStatus::Accepted as i32),
        ("accept, enrolling", MembershipStatus::Invited as i32),
        ("edit", MembershipStatus::Confirmed as i32),
        ("revoke", MembershipStatus::Confirmed as i32),
        ("restore", MembershipStatus::Confirmed as i32 - 128),
        ("a family's restore", MembershipStatus::Confirmed as i32 - 128),
        ("hold until he accepts", MembershipStatus::Confirmed as i32),
        ("the directory's import", MembershipStatus::Confirmed as i32),
    ];

    /// Everything a save compares, each as another request changes it.
    const CHANGES: [&str; 6] =
        ["another status", "removed", "made an admin", "given every item", "given a custom role", "held"];

    /// Bo, in `status`.
    async fn bo_in(who: &str, status: i32, conn: &DbConn) -> Kit {
        let kit = kit(who, MembershipStatus::Confirmed, conn).await;
        let id = kit.member.uuid.clone();
        conn.run(move |conn| {
            diesel::update(users_organizations::table.filter(users_organizations::uuid.eq(id)))
                .set(users_organizations::status.eq(status))
                .execute(conn)
        })
        .await
        .unwrap();
        kit
    }

    /// Another request changes what `what` names, and commits.
    async fn change(what: &str, kit: &Kit, conn: &DbConn) {
        let id = kit.member.uuid.clone();
        let write = |id: crate::db::models::MembershipId, what: &'static str| {
            move |conn: &mut crate::db::DbConnInner| {
                let row = users_organizations::table.filter(users_organizations::uuid.eq(id.clone()));
                match what {
                    "removed" => diesel::delete(row).execute(conn),
                    "made an admin" => diesel::update(row)
                        .set(users_organizations::atype.eq(MembershipType::Admin as i32))
                        .execute(conn),
                    "given every item" => {
                        diesel::update(row).set(users_organizations::access_all.eq(true)).execute(conn)
                    }
                    _ => {
                        let status: i32 = users_organizations::table
                            .filter(users_organizations::uuid.eq(&id))
                            .select(users_organizations::status)
                            .first(conn)?;
                        let other = if status >= 0 {
                            status - 128
                        } else {
                            status + 128
                        };
                        diesel::update(row).set(users_organizations::status.eq(other)).execute(conn)
                    }
                }
            }
        };
        match what {
            "given a custom role" => {
                let role = CustomPermissions {
                    manage_users: true,
                    ..Default::default()
                };
                keykeeper_roles::set(&id, Some(&role), conn).await.unwrap();
            }
            "held" => RevokedUntilAccepted::hold(&id, conn).await.unwrap(),
            "removed" => assert_eq!(conn.run(write(id, "removed")).await, Ok(1)),
            "made an admin" => assert_eq!(conn.run(write(id, "made an admin")).await, Ok(1)),
            "given every item" => assert_eq!(conn.run(write(id, "given every item")).await, Ok(1)),
            "another status" => assert_eq!(conn.run(write(id, "another status")).await, Ok(1)),
            _ => unreachable!("{what}"),
        }
    }

    /// The save `what` makes, from Bo's membership as its request read it, as
    /// the code makes it.
    async fn save(
        what: &str,
        kit: &Kit,
        mut copy: Membership,
        read: &MemberRead,
        conn: &DbConn,
    ) -> Result<(), (u16, String)> {
        let id = copy.uuid.clone();
        match what {
            // organizations.rs, confirm_invite_marked
            "confirm" => {
                copy.status = MembershipStatus::Confirmed as i32;
                copy.akey = "org-key-for-bo".to_owned();
                answer(copy.save_from(read, &[MemberColumn::Status, MemberColumn::OrgKey], conn).await)
            }
            // mod.rs, accept_org_invite, with an enrollment
            "accept, enrolling" => {
                copy.status = MembershipStatus::Accepted as i32;
                copy.reset_password_key = Some("bo:recovery".to_owned());
                let bo = User::find_by_uuid(&kit.bo.uuid, conn).await.unwrap();
                let columns = [MemberColumn::Status, MemberColumn::InvitedBy, MemberColumn::RecoveryKey];
                answer(copy.save_from_with(read, &columns, Some(&SignedIn::of(&bo)), conn, |_| Ok(())).await)
            }
            // organizations.rs, edit_member
            "edit" => {
                copy.atype = MembershipType::Manager as i32;
                let edit = MemberEdit {
                    grants: Some((GrantsRemoved::All, vec![(kit.team.uuid.clone(), Grid::ALL)])),
                    groups: Some(vec![kit.staff.uuid.clone()]),
                    role: RoleChange::Set(None),
                };
                answer(copy.save_edit(read, &[MemberColumn::Type, MemberColumn::AllItems], &edit, conn).await)
            }
            // organizations.rs, revoke_member_impl
            "revoke" => {
                copy.revoke();
                let saved = copy.save_from_with(read, &[MemberColumn::Status], None, conn, |c| {
                    RevokedUntilAccepted::end_in(&id, c)
                });
                answer(saved.await)
            }
            // organizations.rs, restore_member_impl
            "restore" => {
                copy.restore();
                let saved = super::super::keykeeper_plan_limits::save_counted_from(&copy, read, conn, |c| {
                    RevokedUntilAccepted::end_in(&id, c)
                });
                answer(saved.await)
            }
            // keykeeper_family_people.rs, for a family with room for six
            "a family's restore" => {
                copy.restore();
                let saved = copy.save_within_from(6, read, conn, |c| RevokedUntilAccepted::end_in(&id, c));
                answer(saved.await.map(drop))
            }
            // keykeeper_two_step.rs, hold_unaccepted_roles
            "hold until he accepts" => {
                copy.revoke();
                let saved = copy.save_from_with(read, &[MemberColumn::Status], None, conn, |c| {
                    RevokedUntilAccepted::hold_in(&id, c)
                });
                answer(saved.await)
            }
            // public.rs, ldap_import
            "the directory's import" => {
                copy.revoke();
                copy.external_id = Some("directory-bo".to_owned());
                answer(copy.save_from(read, &[MemberColumn::Status, MemberColumn::ExternalId], conn).await)
            }
            _ => unreachable!("{what}"),
        }
    }

    /// Each save of a membership, from a copy read before another request
    /// changed one thing a save compares: refused, and every row as the
    /// other request left it. Taking out any one comparison makes one of
    /// these save.
    async fn each_change_refuses_each_save(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let mut wrong = Vec::new();
        for (s, (what, status)) in SAVES.into_iter().enumerate() {
            for (c, meanwhile) in CHANGES.into_iter().enumerate() {
                let kit = bo_in(&format!("matrix{s}-{c}"), status, &conn).await;
                let copy = Membership::find_by_uuid(&kit.member.uuid, &conn).await.unwrap();
                let read = MemberRead::of(&copy, &conn).await.unwrap();
                change(meanwhile, &kit, &conn).await;
                let rows = conn.every_row().await;
                let saved = save(what, &kit, copy, &read, &conn).await;
                let tables = changed(&rows, &conn.every_row().await);
                if saved != refused() || !tables.is_empty() {
                    wrong.push(format!("{what}, {meanwhile} meanwhile: answered {saved:?}, changed {tables:?}"));
                }
            }
        }
        assert_eq!(wrong, Vec::<String>::new());
    }

    crate::on_each_database!(each_change_refuses_each_save, 3, each_change_refuses_each_save);

    /// The same saves with nothing changed meanwhile: each is saved.
    async fn each_save_with_nothing_changed(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let mut wrong = Vec::new();
        for (s, (what, status)) in SAVES.into_iter().enumerate() {
            let kit = bo_in(&format!("unchanged{s}"), status, &conn).await;
            let copy = Membership::find_by_uuid(&kit.member.uuid, &conn).await.unwrap();
            let read = MemberRead::of(&copy, &conn).await.unwrap();
            let saved = save(what, &kit, copy, &read, &conn).await;
            if saved.is_err() {
                wrong.push(format!("{what}: {saved:?}"));
            }
        }
        assert_eq!(wrong, Vec::<String>::new());
    }

    crate::on_each_database!(each_save_with_nothing_changed, 3, each_save_with_nothing_changed);

    /// A save writes only its columns: what another request changed meanwhile
    /// in the others (the external ID, who invited him, his recovery key, the
    /// organization's key) stays. Before, the whole row came back as read.
    async fn a_save_writes_only_its_columns(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let kit = kit("only-its-columns", MembershipStatus::Confirmed, &conn).await;
        let copy = Membership::find_by_uuid(&kit.member.uuid, &conn).await.unwrap();
        let read = MemberRead::of(&copy, &conn).await.unwrap();
        let id = kit.member.uuid.clone();
        conn.run(move |conn| {
            diesel::update(users_organizations::table.filter(users_organizations::uuid.eq(id)))
                .set((
                    users_organizations::external_id.eq("meanwhile-directory"),
                    users_organizations::invited_by_email.eq("meanwhile@example.test"),
                    users_organizations::reset_password_key.eq("meanwhile:recovery"),
                    users_organizations::akey.eq("meanwhile:org-key"),
                ))
                .execute(conn)
        })
        .await
        .unwrap();
        let mut expected = Membership::find_by_uuid(&kit.member.uuid, &conn).await.unwrap();
        expected.atype = MembershipType::Manager as i32;
        assert_eq!(save("edit", &kit, copy, &read, &conn).await, Ok(()));
        let stored = Membership::find_by_uuid(&kit.member.uuid, &conn).await.unwrap();
        assert_eq!(super::reproductions::whole(&stored), super::reproductions::whole(&expected));

        // And the recovery key only from his session: accepting an invitation
        // without enrolling leaves the stored one.
        let invited = super::reproductions::kit("only-its-columns-invited", MembershipStatus::Invited, &conn).await;
        let mut copy = Membership::find_by_uuid(&invited.member.uuid, &conn).await.unwrap();
        let read = MemberRead::of(&copy, &conn).await.unwrap();
        let id = invited.member.uuid.clone();
        conn.run(move |conn| {
            diesel::update(users_organizations::table.filter(users_organizations::uuid.eq(id)))
                .set(users_organizations::reset_password_key.eq("meanwhile:recovery"))
                .execute(conn)
        })
        .await
        .unwrap();
        copy.status = MembershipStatus::Accepted as i32;
        let columns = [MemberColumn::Status, MemberColumn::InvitedBy, MemberColumn::RecoveryKey];
        assert_eq!(answer(copy.save_from_with(&read, &columns, None, &conn, |_| Ok(())).await), Ok(()));
        let stored = Membership::find_by_uuid(&invited.member.uuid, &conn).await.unwrap();
        assert_eq!(
            (stored.status, stored.reset_password_key.as_deref()),
            (MembershipStatus::Accepted as i32, Some("meanwhile:recovery"))
        );
    }

    crate::on_each_database!(a_save_writes_only_its_columns, 2, a_save_writes_only_its_columns);

    /// An edit saves the membership, its shared folders, groups, and custom
    /// role together, or none of them: one that fails at its last write (a
    /// group that isn't there) leaves every row as it was. Before, its shared
    /// folders were already saved.
    async fn an_edit_is_saved_whole_or_not_at_all(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let kit = kit("whole-edit", MembershipStatus::Confirmed, &conn).await;
        let mut copy = Membership::find_by_uuid(&kit.member.uuid, &conn).await.unwrap();
        let read = MemberRead::of(&copy, &conn).await.unwrap();
        let rows = conn.every_row().await;
        copy.atype = MembershipType::Manager as i32;
        let edit = MemberEdit {
            grants: Some((GrantsRemoved::All, vec![(kit.team.uuid.clone(), Grid::ALL)])),
            groups: Some(vec![kit.staff.uuid.clone(), GroupId::from("no-such-group".to_owned())]),
            role: RoleChange::Set(Some(CustomPermissions {
                access_reports: true,
                ..Default::default()
            })),
        };
        let saved = copy.save_edit(&read, &[MemberColumn::Type], &edit, &conn).await;
        assert!(saved.is_err(), "{saved:?}");
        assert_eq!(changed(&rows, &conn.every_row().await), Vec::<String>::new());

        // And without it, all of it is saved.
        let edit = MemberEdit {
            groups: Some(vec![kit.staff.uuid.clone()]),
            ..edit
        };
        assert_eq!(answer(copy.save_edit(&read, &[MemberColumn::Type], &edit, &conn).await), Ok(()));
        let tables = changed(&rows, &conn.every_row().await);
        let expected = ["groups_users", "membership_permissions", "users", "users_collections", "users_organizations"];
        assert_eq!(tables, expected);
    }

    crate::on_each_database!(an_edit_is_saved_whole_or_not_at_all, 2, an_edit_is_saved_whole_or_not_at_all);

    /// A save from Bo's session that ended after its sign-in check (accepting
    /// an invitation with an enrollment, which writes his user key): nothing
    /// is saved, and the answer is an ended session's.
    async fn a_save_from_a_session_that_ended(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let kit = kit("ended", MembershipStatus::Invited, &conn).await;
        let copy = Membership::find_by_uuid(&kit.member.uuid, &conn).await.unwrap();
        let read = MemberRead::of(&copy, &conn).await.unwrap();
        let session = SignedIn::of(&User::find_by_uuid(&kit.bo.uuid, &conn).await.unwrap());
        let mut bo = User::find_by_uuid(&kit.bo.uuid, &conn).await.unwrap();
        bo.end_sessions_now(&conn).await.unwrap();
        let rows = conn.every_row().await;
        let mut copy = copy;
        copy.status = MembershipStatus::Accepted as i32;
        copy.reset_password_key = Some("stale:recovery".to_owned());
        let columns = [MemberColumn::Status, MemberColumn::InvitedBy, MemberColumn::RecoveryKey];
        let saved = answer(copy.save_from_with(&read, &columns, Some(&session), &conn, |_| Ok(())).await);
        assert_eq!(saved, Err((401, crate::db::models::SESSION_ENDED.to_owned())));
        assert_eq!(changed(&rows, &conn.every_row().await), Vec::<String>::new());
    }

    crate::on_each_database!(a_save_from_a_session_that_ended, 2, a_save_from_a_session_that_ended);

    /// Bo's enrollment in account recovery, from a copy read before an admin
    /// removed him: it writes only his key, so nothing could come back, and
    /// it's refused rather than said to be saved.
    async fn an_enrollment_after_a_removal(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let kit = kit("enroll-removed", MembershipStatus::Confirmed, &conn).await;
        let mut copy = Membership::find_by_uuid(&kit.member.uuid, &conn).await.unwrap();
        let id = kit.member.uuid.clone();
        conn.run(move |conn| {
            diesel::delete(users_organizations::table.filter(users_organizations::uuid.eq(id))).execute(conn)
        })
        .await
        .unwrap();
        let rows = conn.every_row().await;
        copy.reset_password_key = Some("bo:recovery".to_owned());
        let bo = User::find_by_uuid(&kit.bo.uuid, &conn).await.unwrap();
        assert_eq!(answer(copy.save_signed_in(&SignedIn::of(&bo), &conn).await), refused());
        assert_eq!(changed(&rows, &conn.every_row().await), Vec::<String>::new());
    }

    crate::on_each_database!(an_enrollment_after_a_removal, 2, an_enrollment_after_a_removal);

    /// A membership the install command's join makes for someone nobody
    /// invited is added; one that's already there is never replaced.
    async fn a_join_adds_a_membership_only_once(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let kit = kit("join-adds", MembershipStatus::Confirmed, &conn).await;
        let cy = super::reproductions::person("cy-join-adds", &conn).await;
        let mut joining = Membership::new(cy.uuid.clone(), kit.acme.uuid.clone(), None);
        joining.status = MembershipStatus::Accepted as i32;
        assert_eq!(answer(joining.add_signed_in(None, &conn).await), Ok(()));
        let added = Membership::find_by_uuid(&joining.uuid, &conn).await.unwrap();
        assert_eq!(super::reproductions::whole(&added), super::reproductions::whole(&joining));
        let rows = conn.every_row().await;
        joining.status = MembershipStatus::Confirmed as i32;
        joining.akey = "stale:org-key".to_owned();
        assert_eq!(answer(joining.add_signed_in(None, &conn).await), refused());
        assert_eq!(changed(&rows, &conn.every_row().await), Vec::<String>::new());
    }

    crate::on_each_database!(a_join_adds_a_membership_only_once, 2, a_join_adds_a_membership_only_once);

    // ---- Legacy contacts

    /// Each save of a legacy contact, with the columns the code saves it
    /// with, whether it's from the grantor's session, and the status the
    /// contact is in when it's asked for.
    const CONTACT_SAVES: [(&str, i32); 7] = [
        ("the grantor's change", EmergencyAccessStatus::Confirmed as i32),
        ("the grantor's change with a key", EmergencyAccessStatus::Confirmed as i32),
        ("accepted", EmergencyAccessStatus::Invited as i32),
        ("confirmed", EmergencyAccessStatus::Accepted as i32),
        ("asked for access", EmergencyAccessStatus::Confirmed as i32),
        ("approved", EmergencyAccessStatus::RecoveryInitiated as i32),
        ("rejected", EmergencyAccessStatus::RecoveryInitiated as i32),
    ];

    async fn save_contact(
        what: &str,
        mia: &User,
        mut copy: EmergencyAccess,
        read: &ContactRead,
        conn: &DbConn,
    ) -> Result<(), (u16, String)> {
        let session = SignedIn::of(&User::find_by_uuid(&mia.uuid, conn).await.unwrap());
        let (columns, signed_in): (Vec<ContactColumn>, bool) = match what {
            // emergency_access.rs, post_emergency_access
            "the grantor's change" => {
                copy.atype = 0;
                copy.wait_time_days = 3;
                (vec![ContactColumn::Type, ContactColumn::WaitTime], false)
            }
            "the grantor's change with a key" => {
                copy.atype = 0;
                copy.key_encrypted = Some("mia:other-key".to_owned());
                (vec![ContactColumn::Type, ContactColumn::WaitTime, ContactColumn::Key], true)
            }
            // emergency_access.rs (models), accept_invite
            "accepted" => {
                copy.status = EmergencyAccessStatus::Accepted as i32;
                copy.email = None;
                (vec![ContactColumn::Status, ContactColumn::Grantee, ContactColumn::Email], false)
            }
            // emergency_access.rs, confirm_emergency_access
            "confirmed" => {
                copy.status = EmergencyAccessStatus::Confirmed as i32;
                copy.key_encrypted = Some("mia:user-key-for-kin".to_owned());
                (vec![ContactColumn::Status, ContactColumn::Key, ContactColumn::Email], true)
            }
            // emergency_access.rs, initiate_emergency_access
            "asked for access" => {
                let now = Utc::now().naive_utc();
                copy.status = EmergencyAccessStatus::RecoveryInitiated as i32;
                copy.recovery_initiated_at = Some(now);
                copy.last_notification_at = Some(now);
                (vec![ContactColumn::Status, ContactColumn::AskedAt, ContactColumn::RemindedAt], false)
            }
            "approved" => {
                copy.status = EmergencyAccessStatus::RecoveryApproved as i32;
                (vec![ContactColumn::Status], false)
            }
            "rejected" => {
                copy.status = EmergencyAccessStatus::Confirmed as i32;
                (vec![ContactColumn::Status], false)
            }
            _ => unreachable!("{what}"),
        };
        answer(copy.save_from(read, &columns, signed_in.then_some(&session), conn).await)
    }

    /// Mia's contact Kin in `status`.
    async fn kin_in(who: &str, status: i32, conn: &DbConn) -> super::reproductions::Contact {
        let c = contact(who, conn).await;
        let id = c.contact.uuid.clone();
        conn.run(move |conn| {
            diesel::update(emergency_access::table.filter(emergency_access::uuid.eq(id)))
                .set(emergency_access::status.eq(status))
                .execute(conn)
        })
        .await
        .unwrap();
        c
    }

    /// Each save of a legacy contact, from a copy read before another request
    /// changed its status or type, or removed it: refused, and every row as
    /// the other request left it. With nothing changed, each is saved.
    async fn each_change_refuses_each_contact_save(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let mut wrong = Vec::new();
        for (s, (what, status)) in CONTACT_SAVES.into_iter().enumerate() {
            for (c, meanwhile) in ["another status", "another type", "removed", "nothing"].into_iter().enumerate() {
                let kin = kin_in(&format!("contact{s}-{c}"), status, &conn).await;
                let copy = EmergencyAccess::find_by_uuid_and_grantor_uuid(&kin.contact.uuid, &kin.mia.uuid, &conn)
                    .await
                    .unwrap();
                let read = ContactRead::of(&copy);
                let id = kin.contact.uuid.clone();
                conn.run(move |conn| {
                    let row = emergency_access::table.filter(emergency_access::uuid.eq(id));
                    match meanwhile {
                        "another status" => {
                            diesel::update(row).set(emergency_access::status.eq(status + 1)).execute(conn)
                        }
                        "another type" => diesel::update(row).set(emergency_access::atype.eq(0)).execute(conn),
                        "removed" => diesel::delete(row).execute(conn),
                        _ => Ok(1),
                    }
                })
                .await
                .unwrap();
                let rows = conn.every_row().await;
                let saved = save_contact(what, &kin.mia, copy, &read, &conn).await;
                let tables = changed(&rows, &conn.every_row().await);
                let right = if meanwhile == "nothing" {
                    saved == Ok(()) && tables == ["emergency_access", "users"]
                } else {
                    saved == refused_contact() && tables.is_empty()
                };
                if !right {
                    wrong.push(format!("{what}, {meanwhile} meanwhile: answered {saved:?}, changed {tables:?}"));
                }
            }
        }
        assert_eq!(wrong, Vec::<String>::new());
    }

    crate::on_each_database!(each_change_refuses_each_contact_save, 2, each_change_refuses_each_contact_save);

    /// A legacy contact's save writes only its columns: the key a key change
    /// wrote, and the wait the grantor set, stay when the contact asks for
    /// access from a copy read before them.
    async fn a_contacts_save_writes_only_its_columns(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let kin = contact("contact-columns", &conn).await;
        let copy =
            EmergencyAccess::find_by_uuid_and_grantor_uuid(&kin.contact.uuid, &kin.mia.uuid, &conn).await.unwrap();
        let read = ContactRead::of(&copy);
        let id = kin.contact.uuid.clone();
        conn.run(move |conn| {
            diesel::update(emergency_access::table.filter(emergency_access::uuid.eq(id)))
                .set((emergency_access::key_encrypted.eq("new:legacy"), emergency_access::wait_time_days.eq(3)))
                .execute(conn)
        })
        .await
        .unwrap();
        assert_eq!(save_contact("asked for access", &kin.mia, copy, &read, &conn).await, Ok(()));
        let stored =
            EmergencyAccess::find_by_uuid_and_grantor_uuid(&kin.contact.uuid, &kin.mia.uuid, &conn).await.unwrap();
        assert_eq!(
            (stored.status, stored.key_encrypted.as_deref(), stored.wait_time_days),
            (EmergencyAccessStatus::RecoveryInitiated as i32, Some("new:legacy"), 3)
        );
        assert!(stored.recovery_initiated_at.is_some());

        // And the key only from the grantor's session.
        let read = ContactRead::of(&stored);
        let mut copy = stored;
        copy.key_encrypted = Some("stale:legacy".to_owned());
        assert_eq!(answer(copy.save_from(&read, &[ContactColumn::Key], None, &conn).await), Ok(()));
        let stored =
            EmergencyAccess::find_by_uuid_and_grantor_uuid(&kin.contact.uuid, &kin.mia.uuid, &conn).await.unwrap();
        assert_eq!(stored.key_encrypted.as_deref(), Some("new:legacy"));
    }

    crate::on_each_database!(a_contacts_save_writes_only_its_columns, 2, a_contacts_save_writes_only_its_columns);

    // ---- On PostgreSQL, next to what else locks these rows

    /// A save of a membership next to a key change, an item save, an import,
    /// a removal, and an event destination's locks, with either one holding
    /// its locks first: each finishes, so PostgreSQL ends neither as a
    /// deadlock, and whichever comes second sees the first. Named for tier 1's
    /// PostgreSQL job, which runs the tests named `on_postgresql`.
    #[cfg(postgresql)]
    mod on_postgresql {
        use std::{sync::Arc, time::Duration};

        use rocket::serde::json::Json;
        use serde_json::json;

        use super::{
            super::{
                super::{
                    accounts::{KeyData, post_rotatekey},
                    keykeeper_whole_saves::{ArchiveChange, Import, PreparedItem, save_items},
                },
                reproductions::{ANOTHER_SAVE, nt, signed_in},
            },
            *,
        };
        use crate::db::{
            DbConnInner,
            models::{
                Cipher, CipherId, CipherVersion, CollectionCipher, Credentials, DeviceId, History, OrganizationId,
                UserId, keykeeper_folder_permissions as folder_permissions,
            },
            schema::{devices, organizations, users},
        };

        /// Bo, confirmed, with a master password and keys, enrolled in Acme's
        /// account recovery, and in its shared folder.
        async fn enrolled(who: &str, conn: &DbConn) -> Arc<Kit> {
            let kit = kit(who, MembershipStatus::Confirmed, conn).await;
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
            folder_permissions::save_user(&bo.uuid, &kit.team.uuid, &Grid::ALL, conn).await.unwrap();
            Arc::new(kit)
        }

        /// Bo's membership as a request reads it.
        async fn read_bo(kit: &Kit, conn: &DbConn) -> (Membership, MemberRead) {
            let copy = Membership::find_by_uuid(&kit.member.uuid, conn).await.unwrap();
            let read = MemberRead::of(&copy, conn).await.unwrap();
            (copy, read)
        }

        /// An admin's edit of Bo, as edit_member saves it.
        async fn edit(kit: &Kit, mut copy: Membership, read: &MemberRead, conn: &DbConn) -> Result<(), (u16, String)> {
            copy.atype = MembershipType::Manager as i32;
            let edit = MemberEdit {
                grants: Some((GrantsRemoved::All, vec![(kit.team.uuid.clone(), Grid::ALL)])),
                groups: Some(vec![kit.staff.uuid.clone()]),
                role: RoleChange::Set(None),
            };
            answer(copy.save_edit(read, &[MemberColumn::Type, MemberColumn::AllItems], &edit, conn).await)
        }

        /// The edit, on its own connection, started now.
        fn edit_now(
            kit: &Arc<Kit>,
            copy: Membership,
            read: MemberRead,
            pool: &DbPool,
        ) -> tokio::task::JoinHandle<Result<(), (u16, String)>> {
            let (kit, pool) = (Arc::clone(kit), pool.clone());
            tokio::spawn(async move {
                let conn = pool.get().await.unwrap();
                edit(&kit, copy, &read, &conn).await
            })
        }

        /// Bo's type and recovery key, as stored, or None once he's removed.
        async fn stored(kit: &Kit, conn: &DbConn) -> Option<(i32, Option<String>)> {
            Membership::find_by_uuid(&kit.member.uuid, conn).await.map(|m| (m.atype, m.reset_password_key))
        }

        /// Bo's key change, from a session that signs in now: everything his
        /// key protects is his recovery key in Acme.
        /// Bo's recovery key in Acme as his key change sends it: a purpose 2
        /// stand-in to Acme's quantum-safe key (keykeeper_hybrid).
        fn new_recovery_key(kit: &Kit) -> String {
            crate::keykeeper_hybrid::stand_in::recovery_wrap_marked(
                kit.acme.keykeeper_kem_public_key.as_deref().expect("Acme's quantum-safe key"),
                "new:recovery",
            )
        }

        async fn change_key(kit: &Kit, pool: &DbPool) -> Result<(), (u16, String)> {
            let conn = pool.get().await.unwrap();
            let headers = signed_in(&kit.bo, &conn).await;
            let data = json!({
                "oldMasterKeyAuthenticationHash": "old-hash",
                "accountUnlockData": {
                    "masterPasswordUnlockData": {
                        // The account's own settings, which a key change keeps.
                        "kdfType": kit.bo.client_kdf_type,
                        "kdfIterations": kit.bo.client_kdf_iter,
                        "kdfParallelism": kit.bo.client_kdf_parallelism,
                        "kdfMemory": kit.bo.client_kdf_memory,
                        "email": kit.bo.email,
                        "masterKeyAuthenticationHash": "new-hash",
                        "masterKeyEncryptedUserKey": "new:user-key",
                    },
                    "emergencyAccessUnlockData": [],
                    "organizationAccountRecoveryUnlockData": [
                        {"organizationId": kit.acme.uuid, "resetPasswordKey": new_recovery_key(kit)},
                    ],
                },
                "accountKeys": {
                    "userKeyEncryptedAccountPrivateKey": "new:private-key",
                    "accountPublicKey": "public-key",
                    // His hybrid private key under the new key, which a key
                    // change of an account with a hybrid key carries (keykeeper_hybrid).
                    "keykeeperKemPrivateKey": crate::keykeeper_hybrid::stand_in::private_form("bo-new"),
                },
                "accountData": {"ciphers": [], "folders": [], "sends": []},
            });
            let data: KeyData = serde_json::from_value(data).unwrap();
            answer(post_rotatekey(Json(data), headers, conn, nt()).await)
        }

        #[rocket::async_test]
        #[ignore = "needs a PostgreSQL server, named by KK_TEST_POSTGRESQL_URL"]
        async fn a_members_save_next_to_a_key_change() {
            let pool = DbPool::for_test_postgresql_pool_of(5);
            let conn = pool.get().await.unwrap();

            // The save first: it holds the membership's row, where Bo's key
            // change writes his recovery key, so the key change waits for it.
            let kit = enrolled("key-save-first", &conn).await;
            let (copy, read) = read_bo(&kit, &conn).await;
            let other = pool.another_request().await;
            assert_eq!(edit(&kit, copy, &read, &other).await, Ok(()));
            let change = {
                let (kit, pool) = (Arc::clone(&kit), pool.clone());
                tokio::spawn(async move { change_key(&kit, &pool).await })
            };
            tokio::time::sleep(ANOTHER_SAVE).await;
            let waits = !change.is_finished();
            other.commit_after(Duration::ZERO).await.unwrap();
            assert_eq!(change.await.unwrap(), Ok(()), "the key change, after the save");
            assert!(waits, "the key change waits for the save");
            let edited = Some((MembershipType::Manager as i32, Some(new_recovery_key(&kit))));
            assert_eq!(stored(&kit, &conn).await, edited);

            // The key change first: held up at its last write (its sessions'
            // end) by another request holding Bo's laptop's row, it holds his
            // account and the membership's row, and the save waits for it.
            let kit = enrolled("key-change-first", &conn).await;
            let (copy, read) = read_bo(&kit, &conn).await;
            let holding = pool.another_request().await;
            let id = kit.bo.uuid.clone();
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
                tokio::spawn(async move { change_key(&kit, &pool).await })
            };
            tokio::time::sleep(ANOTHER_SAVE).await;
            assert!(!change.is_finished(), "the key change waits at its sessions' end");
            let saved = edit_now(&kit, copy, read, &pool);
            tokio::time::sleep(ANOTHER_SAVE).await;
            let waits = !saved.is_finished();
            holding.commit_after(Duration::ZERO).await.unwrap();
            assert_eq!(change.await.unwrap(), Ok(()), "the key change");
            assert_eq!(saved.await.unwrap(), Ok(()), "the save, after the key change");
            assert!(waits, "the save waits for the key change");
            // This kit's Acme has a quantum-safe key of its own.
            let edited = Some((MembershipType::Manager as i32, Some(new_recovery_key(&kit))));
            assert_eq!(stored(&kit, &conn).await, edited);
        }

        /// An org item in the shared folder Bo is in.
        async fn acme_item(kit: &Kit, conn: &DbConn) -> CipherId {
            let mut item = Cipher::new(2, "acme:item".to_owned());
            item.organization_uuid = Some(kit.acme.uuid.clone());
            item.data = json!({"field": "acme"}).to_string();
            CipherVersion::save_item(&mut item, History::Saved, &kit.olivia.uuid, conn).await.unwrap();
            CollectionCipher::save(&item.uuid, &kit.team.uuid, conn).await.unwrap();
            item.uuid
        }

        /// Bo edits it, as an edit of an organization's item is saved.
        async fn save_item(kit: &Kit, item: &CipherId, conn: &DbConn) -> Result<(), (u16, String)> {
            let mut cipher = Cipher::find_by_uuid(item, conn).await.unwrap();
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
            answer(save_items(vec![prepared], &kit.bo.uuid, None, vec![kit.acme.uuid.clone()], now, conn).await)
        }

        /// Ann imports an item into Acme's shared folder.
        async fn import(kit: &Kit, conn: &DbConn) -> Result<(), (u16, String)> {
            let mut cipher = Cipher::new(2, "acme:imported".to_owned());
            cipher.organization_uuid = Some(kit.acme.uuid.clone());
            cipher.data = json!({"field": "imported"}).to_string();
            let item = PreparedItem {
                cipher,
                history: History::Saved,
                attachments: Vec::new(),
                folder: None,
                favorite: None,
                archived: ArchiveChange::Keep,
                collections: vec![kit.team.uuid.clone()],
            };
            let import = Import {
                items: vec![item],
                ..Import::default()
            };
            answer(import.save(&kit.ann.uuid, conn).await)
        }

        /// An admin removes Bo.
        async fn remove(kit: &Kit, conn: &DbConn) -> Result<(), (u16, String)> {
            answer(Membership::find_by_uuid(&kit.member.uuid, conn).await.unwrap().delete(conn).await)
        }

        /// Bo adds an event destination for Acme: its locks, as
        /// `EventDestination::insert_capped` takes them, his account's row and
        /// then the organization's, `FOR UPDATE`.
        async fn event_destination(kit: &Kit, conn: &DbConn) -> Result<(), (u16, String)> {
            let (bo, acme) = (kit.bo.uuid.clone(), kit.acme.uuid.clone());
            conn.run(move |conn| match conn {
                DbConnInner::Postgresql(pg) => {
                    users::table.filter(users::uuid.eq(bo)).select(users::uuid).for_update().first::<UserId>(pg)?;
                    organizations::table
                        .filter(organizations::uuid.eq(acme))
                        .select(organizations::uuid)
                        .for_update()
                        .first::<OrganizationId>(pg)
                        .map(drop)
                }
                #[cfg(sqlite)]
                DbConnInner::Sqlite(_) => unreachable!(),
            })
            .await
            .map_err(|e| (500, e.to_string()))
        }

        type Answer = Result<(), (u16, String)>;
        type Other = for<'a> fn(&'a Kit, &'a DbConn) -> futures::future::BoxFuture<'a, Answer>;

        /// The others, each with what the save answers when the other comes
        /// first, and whether either must wait for the other.
        fn others() -> Vec<(&'static str, Other, Answer, bool)> {
            vec![
                (
                    "an item save",
                    |kit, conn| {
                        Box::pin(async move {
                            let item = Cipher::find_by_org(&kit.acme.uuid, conn).await.into_iter().next().unwrap();
                            save_item(kit, &item.uuid, conn).await
                        })
                    },
                    Ok(()),
                    false,
                ),
                ("an import", |kit, conn| Box::pin(import(kit, conn)), Ok(()), false),
                ("a removal", |kit, conn| Box::pin(remove(kit, conn)), refused(), true),
                ("an event destination", |kit, conn| Box::pin(event_destination(kit, conn)), Ok(()), true),
            ]
        }

        /// Each of the others next to a save of Bo's membership: the save
        /// holding its locks first, then the other; and the other holding its
        /// locks first, then the save. Each finishes, as it should.
        #[rocket::async_test]
        #[ignore = "needs a PostgreSQL server, named by KK_TEST_POSTGRESQL_URL"]
        async fn a_members_save_next_to_the_others() {
            let pool = DbPool::for_test_postgresql_pool_of(5);
            let conn = pool.get().await.unwrap();
            for (n, (what, other, after_it, waits)) in others().into_iter().enumerate() {
                // The save first.
                let kit = enrolled(&format!("others-save-first{n}"), &conn).await;
                acme_item(&kit, &conn).await;
                let (copy, read) = read_bo(&kit, &conn).await;
                let holding = pool.another_request().await;
                assert_eq!(edit(&kit, copy, &read, &holding).await, Ok(()), "{what}");
                let second = {
                    let (kit, pool) = (Arc::clone(&kit), pool.clone());
                    tokio::spawn(async move {
                        let conn = pool.another_request().await;
                        let done = other(&kit, &conn).await;
                        conn.commit_after(Duration::ZERO).await.unwrap();
                        done
                    })
                };
                tokio::time::sleep(ANOTHER_SAVE).await;
                let waited = !second.is_finished();
                holding.commit_after(Duration::ZERO).await.unwrap();
                assert_eq!(second.await.unwrap(), Ok(()), "{what}, after the save");
                if waits {
                    assert!(waited, "{what} waits for the save");
                }

                // The other first.
                let kit = enrolled(&format!("others-other-first{n}"), &conn).await;
                acme_item(&kit, &conn).await;
                let (copy, read) = read_bo(&kit, &conn).await;
                let holding = pool.another_request().await;
                assert_eq!(other(&kit, &holding).await, Ok(()), "{what}");
                let saved = edit_now(&kit, copy, read, &pool);
                tokio::time::sleep(ANOTHER_SAVE).await;
                let waited = !saved.is_finished();
                holding.commit_after(Duration::ZERO).await.unwrap();
                assert_eq!(saved.await.unwrap(), after_it, "the save, after {what}");
                if waits {
                    assert!(waited, "the save waits for {what}");
                }
            }
        }
    }
}
