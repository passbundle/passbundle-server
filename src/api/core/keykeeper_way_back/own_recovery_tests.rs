//! Nobody recovers their own account with "Recover account" (DESIGN.md,
//! "Nobody recovers their own account"), through the route as the web vault
//! and older clients ask it, on SQLite and PostgreSQL.

use std::sync::Arc;

use rocket::{
    http::{ContentType, Header},
    local::asynchronous::Client,
};
use serde_json::{Value, json};

use super::super::{
    keykeeper_device_approval::SignInMethod,
    keykeeper_recovery::tests::{PASSWORD, account, authenticator, ip, member_of, signed_in, totp},
};
use crate::{
    api::{WS_ANONYMOUS_SUBSCRIPTIONS, WS_USERS},
    auth::AuthMethod,
    db::{
        DbConn, DbPool,
        models::{
            EmergencyAccess, EmergencyAccessStatus, EmergencyAccessType, Membership, MembershipType, Msp,
            MspMembership, OrgPolicy, OrgPolicyType, Organization, TwoFactor, User,
            keykeeper_recovery::RecoveryCode,
            keykeeper_roles::{self, CustomPermissions},
        },
    },
    keykeeper_hybrid::stand_in,
};

const REFUSED: &str =
    "You can't recover your own account. If you know your master password, change it in Settings, Security.";

/// The whole server, as it starts (main.rs, `with_routes`), on this database.
async fn server(pool: &DbPool) -> Client {
    crate::auth::signing_key_for_tests();
    let server = crate::with_routes(rocket::build(), "")
        .manage(pool.clone())
        .manage(Arc::clone(&WS_USERS))
        .manage(Arc::clone(&WS_ANONYMOUS_SUBSCRIPTIONS));
    Client::untracked(server).await.unwrap()
}

/// An address nobody else calls from.
fn address() -> std::net::SocketAddr {
    (ip().ip, 443).into()
}

/// A password sign-in from the web vault, with the authenticator app's code
/// for someone who has one (and nothing asked of anyone else): its access
/// token.
async fn signs_in(server: &Client, user: &User) -> String {
    let form = format!(
        "grant_type=password&username={}&password={}&scope=api%20offline_access&client_id=web&device_identifier={}&device_name=firefox&device_type=10&keykeeperChoosesPassword=1&twoFactorProvider=0&twoFactorToken={}",
        user.email.replace('@', "%40"),
        PASSWORD.replace('=', "%3D"),
        crate::util::get_uuid(),
        totp(),
    );
    let answer =
        server.post("/identity/connect/token").header(ContentType::Form).body(form).remote(address()).dispatch().await;
    let status = answer.status().code;
    let body: Value = answer.into_json().await.unwrap_or_default();
    assert_eq!(status, 200, "{} signs in: {body}", user.email);
    body["access_token"].as_str().unwrap().to_owned()
}

/// "Recover account" on `member`, asked with `body`: the status and the message.
async fn recovers(server: &Client, access: &str, member: &Membership, body: Value) -> (u16, String) {
    let answer = server
        .put(format!("/api/organizations/{}/users/{}/recover-account", member.org_uuid, member.uuid))
        .header(ContentType::JSON)
        .header(Header::new("Authorization", format!("Bearer {access}")))
        .remote(address())
        .body(body.to_string())
        .dispatch()
        .await;
    let status = answer.status().code;
    let body: Value = answer.into_json().await.unwrap_or_default();
    (status, body["message"].as_str().unwrap_or_default().to_owned())
}

/// Every form of the request: a new master password as the web vault sends it
/// now and as older clients did, two-step login alone, both, and neither.
fn every_form(user: &User) -> Vec<(&'static str, Value)> {
    let kdf = json!({
        "kdfType": user.client_kdf_type,
        "iterations": user.client_kdf_iter,
        "memory": user.client_kdf_memory,
        "parallelism": user.client_kdf_parallelism,
    });
    let salt = user.master_password_salt();
    let current = json!({
        "authenticationData": {"salt": salt, "kdf": kdf, "masterPasswordAuthenticationHash": "taken"},
        "unlockData": {"salt": salt, "kdf": kdf, "masterKeyWrappedUserKey": "2.taken-key"},
    });
    let with = |extra: Value| {
        let mut body = current.clone();
        body.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        body
    };
    vec![
        ("a new master password", with(json!({"resetMasterPassword": true, "resetTwoFactor": false}))),
        (
            "an older client's",
            json!({"newMasterPasswordHash": "taken", "key": "2.taken-key", "resetMasterPassword": true}),
        ),
        ("two-step login alone", json!({"resetMasterPassword": false, "resetTwoFactor": true})),
        ("both", with(json!({"resetMasterPassword": true, "resetTwoFactor": true}))),
        ("neither", json!({})),
    ]
}

/// Harbor Print Co., with account recovery on, and Maria its only owner, with
/// an authenticator app; each person enrolled in its account recovery.
async fn harbor(conn: &DbConn) -> (Organization, User, Membership) {
    let mut org = Organization::new("Harbor Print Co.".to_owned(), "billing@example.test", None, None);
    org.keykeeper_kem_public_key = Some(stand_in::public_key("harbor"));
    org.save(conn).await.unwrap();
    OrgPolicy::new(org.uuid.clone(), OrgPolicyType::ResetPassword, true, "{}".to_owned()).save(conn).await.unwrap();
    let maria = account("maria@example.test", None, conn).await;
    authenticator(&maria, conn).await;
    let place = enrolled(&maria, &org, MembershipType::Owner, conn).await;
    (org, maria, place)
}

async fn enrolled(user: &User, org: &Organization, role: MembershipType, conn: &DbConn) -> Membership {
    let mut member = member_of(user, org, role, conn).await;
    member.reset_password_key = Some(stand_in::recovery_wrap(&stand_in::public_key("harbor")));
    member.save(conn).await.unwrap();
    member
}

/// Nobody recovers their own account, in any form of the request, whoever
/// they are there: an owner, an admin, a custom role that recovers, an MSP's
/// technician in a client. Each is refused before anything changes, saying
/// where to go; their master password, security stamp and two-step login are
/// as they were. Someone else's recovery isn't refused for it.
async fn nobody_recovers_their_own_account(pool: DbPool) {
    let server = server(&pool).await;
    let conn = pool.get().await.unwrap();
    let (org, maria, maria_place) = harbor(&conn).await;
    let ada = account("ada@example.test", None, &conn).await;
    let ada_place = enrolled(&ada, &org, MembershipType::Admin, &conn).await;
    let cal = account("cal@example.test", None, &conn).await;
    let cal_place = enrolled(&cal, &org, MembershipType::User, &conn).await;
    let recovers_people = CustomPermissions {
        manage_users: true,
        manage_reset_password: true,
        ..Default::default()
    };
    keykeeper_roles::set(&cal_place.uuid, Some(&recovers_people), &conn).await.unwrap();
    let tim = account("tim@example.test", None, &conn).await;
    let tim_place = enrolled(&tim, &org, MembershipType::Owner, &conn).await;
    let northwind = Msp::new("Northwind IT".to_owned());
    northwind.insert(&conn).await.unwrap();
    MspMembership::new(tim_place.uuid.clone(), northwind.uuid.clone()).insert(&conn).await.unwrap();
    let mia = account("mia@example.test", None, &conn).await;
    let mia_place = enrolled(&mia, &org, MembershipType::User, &conn).await;

    let mut marias = String::new();
    for (who, place) in [(&maria, &maria_place), (&ada, &ada_place), (&cal, &cal_place), (&tim, &tim_place)] {
        let access = signs_in(&server, who).await;
        if who.uuid == maria.uuid {
            marias.clone_from(&access);
        }
        let before = User::find_by_uuid(&who.uuid, &conn).await.unwrap();
        let methods = TwoFactor::find_by_user(&who.uuid, &conn).await.len();
        for (form, body) in every_form(&before) {
            let (status, message) = recovers(&server, &access, place, body).await;
            assert_eq!(status, 400, "{}, {form}: {message}", who.email);
            assert!(message.starts_with(REFUSED), "{}, {form}: {message}", who.email);
            let after = User::find_by_uuid(&who.uuid, &conn).await.unwrap();
            assert!(after.check_valid_password(PASSWORD), "{}, {form}", who.email);
            assert_eq!(after.security_stamp, before.security_stamp, "{}, {form}", who.email);
            assert_eq!(TwoFactor::find_by_user(&who.uuid, &conn).await.len(), methods, "{}, {form}", who.email);
        }
    }

    // Someone else's: not refused for this (here, by the server sending no email).
    let (_, message) = recovers(&server, &marias, &mia_place, every_form(&mia).remove(0).1).await;
    assert!(!message.starts_with(REFUSED), "{message}");
}

crate::on_each_database!(own_recovery, 6, nobody_recovers_their_own_account);

/// What the refusal says is only what's true for the person: where to change
/// a master password they know; then, if they forgot it, each way back that
/// would really work for them, and nothing for a lone owner who has none. The
/// web vault's own row in Members shows the same words.
async fn the_words_say_only_what_s_true(pool: DbPool) {
    let server = server(&pool).await;
    let conn = pool.get().await.unwrap();
    let (org, maria, _) = harbor(&conn).await;
    let own = async |user: &User| {
        super::own_recovery_refused(&User::find_by_uuid(&user.uuid, &conn).await.unwrap(), true, &conn).await.unwrap()
    };

    // Maria, the lone owner, with nothing else: nobody else can.
    assert_eq!(own(&maria).await, format!("{REFUSED} If you forgot it, nobody else can recover it for you."));

    // Her two-step recovery code, once she has one.
    let mut with_code = User::find_by_uuid(&maria.uuid, &conn).await.unwrap();
    with_code
        .save_recovery_code(Some(User::two_step_recovery_hash("abcdefghijklmnopqrstuvwxyz234567")), false, &conn)
        .await
        .unwrap();
    assert!(own(&maria).await.ends_with(
        " If you lost your two-step login method, sign out, then use your two-step recovery code when you sign in."
    ));

    // A recovery code, and a legacy contact who can take over.
    let (_, hash, wrap) = super::super::keykeeper_recovery::tests::code(0);
    RecoveryCode::new(&maria.uuid, &hash, &wrap, chrono::Utc::now().naive_utc()).unwrap().save(&conn).await.unwrap();
    let paul = account("paul@example.test", None, &conn).await;
    let mut contact = EmergencyAccess::new(
        maria.uuid.clone(),
        paul.email.clone(),
        EmergencyAccessStatus::Confirmed as i32,
        EmergencyAccessType::Takeover as i32,
        7,
    );
    contact.grantee_uuid = Some(paul.uuid.clone());
    contact.save(&conn).await.unwrap();
    assert!(own(&maria).await.starts_with(&format!(
        "{REFUSED} If you forgot it, use your recovery code, which takes 3 days; or ask your legacy contact to take over your account."
    )));

    // Theo, a member.
    let theo = account("theo@example.test", None, &conn).await;
    enrolled(&theo, &org, MembershipType::User, &conn).await;
    // Only where the server sends email can anyone recover anyone, so here
    // nobody is named.
    assert_eq!(own(&theo).await, format!("{REFUSED} If you forgot it, nobody else can recover it for you."));

    // The web vault's own row asks the same, from a session that proved who
    // it is.
    let access = signs_in(&server, &maria).await;
    let answer = server
        .get("/api/keykeeper/own-recovery")
        .header(Header::new("Authorization", format!("Bearer {access}")))
        .remote(address())
        .dispatch()
        .await;
    let body: Value = answer.into_json().await.unwrap();
    assert_eq!(body["message"].as_str(), Some(own(&maria).await.as_str()));

    // A session that didn't prove who it is (another device approved it, or
    // an API key) learns no more than where to change a master password they
    // know, from the refusal and from the own row alike: one place decides.
    let maria = User::find_by_uuid(&maria.uuid, &conn).await.unwrap();
    assert_eq!(super::own_recovery_refused(&maria, false, &conn).await.unwrap(), REFUSED);
    for method in [AuthMethod::AuthRequest, AuthMethod::UserApiKey] {
        let headers = signed_in(&maria, "maria-tablet", &conn).await;
        let answer = super::get_own_recovery(headers, SignInMethod::by(method.clone()), pool.get().await.unwrap())
            .await
            .unwrap();
        assert_eq!(answer.into_inner()["message"].as_str(), Some(REFUSED), "{method:?}");
    }
}

crate::on_each_database!(own_recovery_words, 6, the_words_say_only_what_s_true);
