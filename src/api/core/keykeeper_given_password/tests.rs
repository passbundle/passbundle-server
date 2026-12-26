//! Tests of keykeeper_given_password: someone whose organization recovered
//! their account chooses their own master password before anything else.

use std::sync::Arc;

use chrono::Utc;
use diesel::prelude::*;
use rocket::{
    http::{ContentType, Header, Method},
    local::asynchronous::Client,
};
use serde_json::{Value, json};

use super::{
    super::keykeeper_recovery::tests::{NEW_PASSWORD, PASSWORD, account, authenticator, member_of, totp},
    CHOOSE_FIRST, LET_THROUGH, REFUSED,
};
use crate::{
    CONFIG,
    api::{WS_ANONYMOUS_SUBSCRIPTIONS, WS_USERS},
    auth::NOT_NOW,
    db::{
        DbConn, DbPool,
        models::{
            AuthRequest, Cipher, Credentials, Device, DeviceId, Folder, Membership, MembershipType, OrgAdminTwoStep,
            OrgPolicy, OrgPolicyType, Organization, RecoveryAllowed, SignedIn, TwoFactor, TwoStepReset, TwoStepScope,
            User,
            keykeeper_recovery::{AccountRecovery, CANCELED_BY_PASSWORD_CHANGE},
        },
        schema::users,
    },
    keykeeper_hybrid::stand_in,
};

/// The hash of the master password an owner typed for the member.
const GIVEN: &str = "Z2l2ZW4gcGFzc3dvcmQ=";
const GIVEN_AGAIN: &str = "Z2l2ZW4gYWdhaW4=";

/// Acme Dental, with account recovery on, its owner Olivia, and Mia, a member
/// enrolled in it, with a login and a folder in her vault.
struct Acme {
    org: Organization,
    owner: Membership,
    mia: User,
    member: Membership,
    key: String,
}

impl Acme {
    async fn set_up(conn: &DbConn) -> Self {
        crate::auth::signing_key_for_tests();
        let mut org = Organization::new("Acme Dental".to_owned(), "billing@example.test", None, None);
        org.keykeeper_kem_public_key = Some(stand_in::public_key("acme"));
        org.save(conn).await.unwrap();
        for (policy, data) in
            [(OrgPolicyType::ResetPassword, "{}"), (OrgPolicyType::MasterPassword, r#"{"minLength":16}"#)]
        {
            OrgPolicy::new(org.uuid.clone(), policy, true, data.to_owned()).save(conn).await.unwrap();
        }
        let olivia = account("olivia@example.test", None, conn).await;
        let owner = member_of(&olivia, &org, MembershipType::Owner, conn).await;
        let mia = account("mia@example.test", None, conn).await;
        let mut member = member_of(&mia, &org, MembershipType::User, conn).await;
        let key = stand_in::recovery_wrap(&stand_in::public_key("acme"));
        member.reset_password_key = Some(key.clone());
        member.save_signed_in(&SignedIn::of(&mia), conn).await.unwrap();
        let mut login = Cipher::new(1, "2.a login of hers".to_owned());
        login.user_uuid = Some(mia.uuid.clone());
        login.data = "{}".to_owned();
        login.save(conn).await.unwrap();
        Folder::new(mia.uuid.clone(), "2.a folder of hers".to_owned()).save(conn).await.unwrap();
        Self {
            org,
            owner,
            mia,
            member,
            key,
        }
    }

    /// Olivia recovers Mia's account, as the endpoint saves it
    /// (organizations.rs, `recover_account`): with this new master password,
    /// or only two-step login.
    async fn recovers(&self, password: Option<&str>, conn: &DbConn) {
        self.tries_to_recover(password, conn).await.unwrap();
    }

    async fn tries_to_recover(&self, password: Option<&str>, conn: &DbConn) -> crate::api::EmptyResult {
        let mut user = now(&self.mia, conn).await;
        let read = Credentials::of(&user);
        if let Some(password) = password {
            user.set_password(password, Some("2.recovered-key".to_owned()), true, None, conn).await?;
        }
        let allowed = RecoveryAllowed {
            member: self.member.uuid.clone(),
            member_type: self.member.atype,
            org: self.org.uuid.clone(),
            key: self.key.clone(),
            admin: self.owner.uuid.clone(),
            admin_type: self.owner.atype,
        };
        let two_step = password.is_none().then_some(TwoStepReset {
            email: None,
        });
        let cancel = password.map(|_| CANCELED_BY_PASSWORD_CHANGE);
        user.save_recovered(&read, cancel, allowed, two_step, conn).await.map(drop)
    }
}

async fn now(user: &User, conn: &DbConn) -> User {
    User::find_by_uuid(&user.uuid, conn).await.unwrap()
}

/// The account's two marks: "must change", and "it was given".
async fn marks(user: &User, conn: &DbConn) -> (bool, bool) {
    AccountRecovery::find(&user.uuid, conn)
        .await
        .unwrap()
        .map_or((false, false), |row| (row.must_change_password, row.password_given))
}

const HELD: (bool, bool) = (true, true);
const FREE: (bool, bool) = (false, false);

/// The whole server, as it starts (main.rs, `with_routes`), on this database.
async fn server(pool: &DbPool) -> Client {
    let server = crate::with_routes(rocket::build(), "")
        .manage(pool.clone())
        .manage(Arc::clone(&WS_USERS))
        .manage(Arc::clone(&WS_ANONYMOUS_SUBSCRIPTIONS));
    Client::untracked(server).await.unwrap()
}

/// Device IDs as long as real ones: PostgreSQL pads a shorter one.
const LAPTOP: &str = "3d5e7a90-6c14-4f2b-8b71-c0a94e6d2f58";
const PHONE: &str = "8a1f6c1e-2b7d-4c53-9d0e-5f3a7b2c9e14";

/// An address nobody else calls from.
fn address() -> std::net::SocketAddr {
    (super::super::keykeeper_recovery::tests::ip().ip, 443).into()
}

/// An app's sign-in: the web vault, which asks for a new master password, or
/// one that doesn't.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum App {
    Asks,
    Doesnt,
}

/// What the token endpoint answers to a form.
async fn token(server: &Client, form: String) -> (u16, Value) {
    let request = server.post("/identity/connect/token").header(ContentType::Form).body(form).remote(address());
    let answer = request.dispatch().await;
    let status = answer.status().code;
    (status, answer.into_json().await.unwrap_or_default())
}

fn sign_in_form(user: &User, password: &str, device: &str, app: App, more: &str) -> String {
    let encoded = |text: &str| text.replace('=', "%3D").replace('@', "%40");
    let asks = if app == App::Asks {
        "&keykeeperChoosesPassword=1"
    } else {
        ""
    };
    format!(
        "grant_type=password&username={}&password={}&scope=api%20offline_access&client_id=web&device_identifier={device}&device_name=firefox&device_type=10{asks}{more}",
        encoded(&user.email),
        encoded(password),
    )
}

async fn signs_in(server: &Client, user: &User, password: &str, app: App) -> (u16, Value) {
    token(server, sign_in_form(user, password, LAPTOP, app, "")).await
}

/// The access token of a sign-in that went through.
fn access(answer: &(u16, Value)) -> String {
    assert_eq!(answer.0, 200, "{}", answer.1);
    answer.1["access_token"].as_str().unwrap().to_owned()
}

/// What asks for a live connection. Without them, no such route is found.
const LIVE: [(&str, &str); 4] = [
    ("Connection", "Upgrade"),
    ("Upgrade", "websocket"),
    ("Sec-WebSocket-Version", "13"),
    ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="),
];

/// A request with an access token, and what it answers: its status and body.
async fn asked(server: &Client, method: Method, path: &str, access: Option<&str>, body: Option<Value>) -> (u16, Value) {
    let mut request = server.req(method, path.to_owned()).remote(address());
    if let Some(access) = access {
        request = request.header(Header::new("Authorization", format!("Bearer {access}")));
    }
    if path.starts_with("/notifications/") {
        LIVE.iter().for_each(|(name, value)| request.add_header(Header::new(*name, *value)));
    }
    if let Some(body) = body {
        request = request.json(&body);
    }
    let answer = request.dispatch().await;
    let status = answer.status().code;
    let text = answer.into_string().await.unwrap_or_default();
    (status, serde_json::from_str(&text).unwrap_or(Value::String(text)))
}

/// The KDF settings a change says its hash was made with.
#[derive(Clone, Copy)]
enum Kdf {
    Theirs,
    Another,
}

/// The web vault's change of the master password, `old` to `new`.
async fn chooses(server: &Client, access: &str, user: &User, old: &str, new: &str, kdf: Kdf) -> (u16, String) {
    let kdf = match kdf {
        Kdf::Theirs => json!({
            "kdfType": user.client_kdf_type,
            "iterations": user.client_kdf_iter,
            "memory": user.client_kdf_memory,
            "parallelism": user.client_kdf_parallelism,
        }),
        Kdf::Another => json!({ "kdfType": 0, "iterations": 700_000 }),
    };
    let body = json!({
        "masterPasswordHash": old,
        "authenticationData": { "kdf": kdf, "masterPasswordAuthenticationHash": new, "salt": user.email },
        "unlockData": { "kdf": kdf, "masterKeyWrappedUserKey": "2.their-own-key", "salt": user.email },
    });
    let (status, answer) = asked(server, Method::Post, "/api/accounts/password", Some(access), Some(body)).await;
    (status, answer["message"].as_str().unwrap_or_default().to_owned())
}

/// The whole way: Olivia recovers Mia's account, and Mia's vault stays closed
/// wherever and however often she signs in with the password she was given,
/// until she has chosen her own. A second recovery starts it again.
async fn from_given_to_her_own(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let acme = Acme::set_up(&conn).await;
    let (mia, server) = (&acme.mia, server(&pool).await);
    assert_eq!(marks(mia, &conn).await, FREE);

    // Only two-step login: nobody else knows her master password.
    acme.recovers(None, &conn).await;
    assert_eq!(marks(mia, &conn).await, FREE);
    let before = signs_in(&server, mia, PASSWORD, App::Doesnt).await;
    assert_eq!(before.1["ForcePasswordReset"], false);

    for given in [GIVEN, GIVEN_AGAIN] {
        acme.recovers(Some(given), &conn).await;
        assert_eq!(marks(mia, &conn).await, HELD);

        // Every sign-in, not only the first.
        for _ in 0..2 {
            let signed_in = signs_in(&server, mia, given, App::Asks).await;
            let session = access(&signed_in);
            assert_eq!(signed_in.1["ForcePasswordReset"], true);

            let (status, profile) = asked(&server, Method::Get, "/api/accounts/profile", Some(&session), None).await;
            assert_eq!(status, 200, "{profile}");
            assert_eq!(
                (&profile["forcePasswordReset"], &profile["keykeeperMustChangePassword"]),
                (&json!(true), &json!(true))
            );
            let (status, sync) = asked(&server, Method::Get, "/api/sync", Some(&session), None).await;
            assert_eq!(status, 200, "{sync}");
            assert_eq!(sync["profile"]["forcePasswordReset"], true);
            for nothing in ["ciphers", "folders", "collections", "sends"] {
                assert_eq!(sync[nothing], json!([]), "{nothing}");
            }
            assert!(!sync.to_string().contains("of hers"), "nothing of her vault");
            // Acme's rule for a master password, which her new one has to meet.
            let policies = sync["policies"].as_array().unwrap();
            assert!(policies.iter().any(|p| p["type"] == 1 && p["data"]["minLength"] == 16), "{policies:?}");

            // A refresh goes on, and changes nothing.
            let refresh = signed_in.1["refresh_token"].as_str().unwrap();
            let refreshed =
                token(&server, format!("grant_type=refresh_token&client_id=web&refresh_token={refresh}")).await;
            let session = access(&refreshed);
            let (status, refused) = asked(&server, Method::Get, "/api/ciphers", Some(&session), None).await;
            assert_eq!((status, refused["message"].as_str()), (REFUSED.code, Some(CHOOSE_FIRST)));
        }

        // Choosing takes the one she was given, and hers can't be the same,
        // whatever KDF settings its hash claims.
        let session = access(&signs_in(&server, mia, given, App::Asks).await);
        let refusals = [
            (PASSWORD, NEW_PASSWORD, Kdf::Theirs, "Invalid password"),
            (given, given, Kdf::Theirs, "That's the master password you were given. Choose a different one."),
            (
                given,
                NEW_PASSWORD,
                Kdf::Another,
                "Choose your own master password first. Then you can change how it's protected.",
            ),
        ];
        for (old, new, kdf, why) in refusals {
            assert_eq!(chooses(&server, &session, mia, old, new, kdf).await, (400, why.to_owned()));
            assert_eq!(marks(mia, &conn).await, HELD, "{why}");
            assert!(now(mia, &conn).await.check_valid_password(given), "{why}");
        }
        assert_eq!(chooses(&server, &session, mia, given, NEW_PASSWORD, Kdf::Theirs).await, (200, String::new()));
        assert_eq!(marks(mia, &conn).await, FREE);

        // The given one opens nothing now, nor does the session it began.
        assert_eq!(asked(&server, Method::Get, "/api/sync", Some(&session), None).await.0, 401);
        assert_eq!(signs_in(&server, mia, given, App::Asks).await.0, 400);
        let own = signs_in(&server, mia, NEW_PASSWORD, App::Doesnt).await;
        assert_eq!(own.1["ForcePasswordReset"], false);
        let (_, sync) = asked(&server, Method::Get, "/api/sync", Some(&access(&own)), None).await;
        assert_eq!(sync["profile"]["forcePasswordReset"], false);
        assert_eq!(
            (sync["ciphers"][0]["name"].as_str(), sync["folders"][0]["name"].as_str()),
            (Some("2.a login of hers"), Some("2.a folder of hers"))
        );
    }
}

crate::on_each_database!(given_then_own, 6, from_given_to_her_own);

/// The server raised its own rounds since she was given it, so signing in
/// hashes it again. It's still the one she was given.
async fn hashed_again_at_a_sign_in(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let acme = Acme::set_up(&conn).await;
    let (mia, server) = (&acme.mia, server(&pool).await);
    acme.recovers(Some(GIVEN), &conn).await;
    let (id, fewer) = (mia.uuid.clone(), CONFIG.password_iterations() - 1);
    let hash = crate::crypto::hash_password(GIVEN.as_bytes(), &now(mia, &conn).await.salt, fewer.cast_unsigned());
    conn.run(move |conn| {
        diesel::update(users::table.filter(users::uuid.eq(id)))
            .set((users::password_hash.eq(hash), users::password_iterations.eq(fewer)))
            .execute(conn)
    })
    .await
    .unwrap();

    let session = access(&signs_in(&server, mia, GIVEN, App::Asks).await);
    assert_eq!(now(mia, &conn).await.password_iterations, CONFIG.password_iterations());
    assert_eq!(marks(mia, &conn).await, HELD);
    assert_eq!(asked(&server, Method::Get, "/api/ciphers", Some(&session), None).await.0, REFUSED.code);
    assert_eq!(chooses(&server, &session, mia, GIVEN, GIVEN, Kdf::Theirs).await.0, 400);
    assert_eq!(chooses(&server, &session, mia, GIVEN, NEW_PASSWORD, Kdf::Theirs).await.0, 200);
    assert_eq!(marks(mia, &conn).await, FREE);
}

crate::on_each_database!(hashed_again, 6, hashed_again_at_a_sign_in);

/// An app that doesn't ask for a new master password signs nobody in with one
/// they were given: it's told to use the web vault, in words it shows as they
/// are, before a second step is asked for, and without a session. So is an
/// API key.
async fn an_app_that_doesnt_ask(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let mut acme = Acme::set_up(&conn).await;
    acme.mia.save_new_api_key(false, &conn).await.unwrap();
    let server = server(&pool).await;
    acme.recovers(Some(GIVEN), &conn).await;
    let mia = now(&acme.mia, &conn).await;
    authenticator(&mia, &conn).await;

    let said = format!(
        "Your organization gave you a new master password, so choose your own first. Open {} in a browser, sign in with the one you were given, and choose your own there. Then sign in here with your own.",
        CONFIG.domain()
    );
    let (status, answer) = signs_in(&server, &mia, GIVEN, App::Doesnt).await;
    assert_eq!((status, &answer["error"]), (400, &json!("invalid_grant")));
    assert_eq!(
        (answer["error_description"].as_str(), answer["ErrorModel"]["Message"].as_str()),
        (Some(said.as_str()), Some(said.as_str()))
    );
    assert_eq!((&answer["KeykeeperChoosePassword"], &answer["TwoFactorProviders"]), (&json!(true), &Value::Null));
    // As the apps' core and the extension read it, neither a wrong password
    // nor a wrong code, nor any other step.
    let lower = said.to_lowercase();
    for step in ["password is incorrect", "access code", "auth request", "new device verification"] {
        assert!(!lower.contains(step), "{step}");
    }
    // A wrong password says what it always says.
    let (_, wrong) = signs_in(&server, &mia, PASSWORD, App::Doesnt).await;
    assert_eq!(wrong["message"], "Username or password is incorrect. Try again", "{wrong}");

    // The web vault asks for the second step first, and then lets her in to
    // choose.
    let (_, asked_for) = signs_in(&server, &mia, GIVEN, App::Asks).await;
    assert_eq!(asked_for["TwoFactorProviders"], json!(["0"]));
    let second = format!("&twoFactorProvider=0&twoFactorToken={}", totp());
    let (status, _) = token(&server, sign_in_form(&mia, GIVEN, LAPTOP, App::Doesnt, &second)).await;
    assert_eq!(status, 400);
    let none = Device::find_by_uuid_and_user(&DeviceId::from(LAPTOP.to_owned()), &mia.uuid, &conn).await;
    assert!(none.is_none(), "no device signed in");
    let session = access(&token(&server, sign_in_form(&mia, GIVEN, LAPTOP, App::Asks, &second)).await);

    let key = format!(
        "grant_type=client_credentials&client_id=user.{}&client_secret={}&scope=api&device_identifier=script&device_name=cli&device_type=8",
        mia.uuid,
        mia.api_key.clone().unwrap()
    );
    let (status, answer) = token(&server, key.clone()).await;
    let message = answer["message"].as_str().unwrap_or_default();
    assert_eq!(status, 400, "{answer}");
    assert!(message.contains("An API key can't sign in until you've chosen your own"), "{answer}");

    assert_eq!(chooses(&server, &session, &mia, GIVEN, NEW_PASSWORD, Kdf::Theirs).await.0, 200);
    assert_eq!(token(&server, key).await.0, 200, "the API key works again");
}

crate::on_each_database!(older_apps, 6, an_app_that_doesnt_ask);

/// Every route the server has, asked by someone signed in with a master
/// password they were given: each answers `REFUSED`, but for the few that
/// choosing their own needs (`LET_THROUGH`), and those that take no sign-in
/// at all (`TAKES_NO_SIGN_IN`), which answer them as they answer anyone.
/// A route that's new is refused by itself, or fails this until it's named.
async fn every_route(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let acme = Acme::set_up(&conn).await;
    let server = server(&pool).await;
    acme.recovers(Some(GIVEN), &conn).await;
    let session = access(&signs_in(&server, &acme.mia, GIVEN, App::Asks).await);

    let mut wrong = Vec::new();
    let (mut refused, mut let_through, mut named) = (0, Vec::new(), std::collections::HashSet::new());
    for route in server.rocket().routes() {
        let method = route.method;
        let path = route.uri.path().to_owned();
        let name = format!("{method} {path}");
        let mut address = path.clone();
        for (param, value) in [
            ("<org_id>", acme.org.uuid.to_string()),
            ("<member_id>", acme.member.uuid.to_string()),
            ("<user_id>", acme.mia.uuid.to_string()),
        ] {
            address = address.replace(param, &value);
        }
        while let (Some(from), Some(to)) = (address.find('<'), address.find('>')) {
            address.replace_range(from..=to, stand_in_for(&address[from + 1..to]));
        }
        if let Some(query) = query_of(&name) {
            address = format!("{address}?{query}");
        }
        // With the content type the route takes: any other never reaches it.
        let format = route.format.as_ref().map(ToString::to_string);
        let ask = async |access: Option<&str>| {
            let mut request = server.req(method, address.clone()).remote(self::address());
            for (name, value) in
                [("Authorization", access.map(|access| format!("Bearer {access}"))), ("Content-Type", format.clone())]
            {
                if let Some(value) = value {
                    request.add_header(Header::new(name, value));
                }
            }
            if path.starts_with("/notifications/") {
                LIVE.iter().for_each(|(name, value)| request.add_header(Header::new(*name, *value)));
            }
            let answer = request.dispatch().await;
            (answer.status().code, answer.into_string().await.unwrap_or_default())
        };
        let (status, body) = ask(Some(&session)).await;
        if LET_THROUGH.iter().any(|(m, p)| *m == method && path == format!("/api{p}")) {
            assert_ne!(status, REFUSED.code, "{name}");
            let_through.push(name);
        } else if TAKES_NO_SIGN_IN.contains(&name.as_str()) {
            let nobody = (name == TAKES_ITS_OWN_TOKEN).then_some("a.b.c");
            let (nobodys, theirs) = ask(nobody).await;
            if status != nobodys || (body != theirs && !NEVER_THE_SAME.contains(&name.as_str())) {
                wrong.push(format!("{name}: {status} for her, {nobodys} for anyone"));
            }
            named.insert(name);
        } else if status == REFUSED.code {
            refused += 1;
        } else {
            wrong.push(format!("{name} ({address}): {status} {}", body.chars().take(160).collect::<String>()));
        }
    }
    assert!(wrong.is_empty(), "{} answered:\n{}", wrong.len(), wrong.join("\n"));
    assert_eq!(let_through.len(), LET_THROUGH.len(), "{let_through:?}");
    let gone: Vec<_> = TAKES_NO_SIGN_IN.iter().filter(|name| !named.contains(**name)).collect();
    assert!(gone.is_empty(), "no such routes: {gone:?}");
    assert!(refused > 300, "only {refused} routes were refused");
}

crate::on_each_database!(all_routes, 6, every_route);

/// `every_route`'s check for another reason of the hold (keykeeper_hold's
/// tests, the two-step hold): every route the server has, asked with
/// `access`, answers `REFUSED`, but for those `let_through` names, and those
/// that take no sign-in at all, which answer as they answer anyone. `ids`
/// fill the routes' own parameters.
pub(crate) async fn held_on_every_route(
    server: &Client,
    access: &str,
    ids: &[(&str, String)],
    let_through: &[(Method, &str)],
) {
    let mut wrong = Vec::new();
    let (mut refused, mut passed) = (0, Vec::new());
    for route in server.rocket().routes() {
        let method = route.method;
        let path = route.uri.path().to_owned();
        let name = format!("{method} {path}");
        let mut address = path.clone();
        for (param, value) in ids {
            address = address.replace(param, value);
        }
        while let (Some(from), Some(to)) = (address.find('<'), address.find('>')) {
            address.replace_range(from..=to, stand_in_for(&address[from + 1..to]));
        }
        if let Some(query) = query_of(&name) {
            address = format!("{address}?{query}");
        }
        let format = route.format.as_ref().map(ToString::to_string);
        let ask = async |access: Option<&str>| {
            let mut request = server.req(method, address.clone()).remote(self::address());
            for (name, value) in
                [("Authorization", access.map(|access| format!("Bearer {access}"))), ("Content-Type", format.clone())]
            {
                if let Some(value) = value {
                    request.add_header(Header::new(name, value));
                }
            }
            if path.starts_with("/notifications/") {
                LIVE.iter().for_each(|(name, value)| request.add_header(Header::new(*name, *value)));
            }
            let answer = request.dispatch().await;
            (answer.status().code, answer.into_string().await.unwrap_or_default())
        };
        let (status, body) = ask(Some(access)).await;
        if let_through.iter().any(|(m, p)| *m == method && path == format!("/api{p}")) {
            assert_ne!(status, REFUSED.code, "{name}");
            passed.push(name);
        } else if TAKES_NO_SIGN_IN.contains(&name.as_str()) {
            let nobody = (name == TAKES_ITS_OWN_TOKEN).then_some("a.b.c");
            let (nobodys, theirs) = ask(nobody).await;
            if status != nobodys || (body != theirs && !NEVER_THE_SAME.contains(&name.as_str())) {
                wrong.push(format!("{name}: {status} held, {nobodys} for anyone"));
            }
        } else if status == REFUSED.code {
            refused += 1;
        } else {
            wrong.push(format!("{name} ({address}): {status} {}", body.chars().take(160).collect::<String>()));
        }
    }
    assert!(wrong.is_empty(), "{} answered:\n{}", wrong.len(), wrong.join("\n"));
    assert_eq!(passed.len(), let_through.len(), "{passed:?}");
    assert!(refused > 300, "only {refused} routes were refused");
}

/// A value a route's parameter takes.
fn stand_in_for(param: &str) -> &'static str {
    match param {
        "atype" | "pol_type" | "provider" | "version" | "n" => "1",
        "provider_type" => "0",
        "path.." | "p.." => "a",
        _ => "11111111-1111-4111-8111-111111111111",
    }
}

/// The query a route takes, so it's asked for what it gives.
fn query_of(name: &str) -> Option<&'static str> {
    match name {
        "GET /attachments/<cipher_id>/<file_id>" => Some("token=a.b.c"),
        "GET /api/sends/<send_id>/<file_id>" => Some("t=a.b.c"),
        "GET /api/auth-requests/<auth_request_id>/response" => Some("code=a"),
        "GET /notifications/anonymous-hub" => Some("token=11111111-1111-4111-8111-111111111111"),
        "GET /icons/change-password-uri" => Some("uri=https://example.test"),
        "GET /identity/sso/prevalidate" => Some("domainHint=nobody"),
        _ => None,
    }
}

/// The routes that take no sign-in, so a session makes no difference to them.
/// Each answers someone held back as it answers anyone. A new one is named
/// here with what it takes instead.
const TAKES_NO_SIGN_IN: &[&str] = &[
    // What anyone may read: the web vault's pages, and what an app asks
    // before a sign-in.
    "HEAD /",
    "HEAD /alive",
    "GET /",
    "GET /<p..>",
    "GET /alive",
    "GET /index.html",
    "GET /app-id.json",
    "GET /.well-known/apple-app-site-association",
    "GET /css/vaultwarden.css",
    "GET /vw_static/<filename>",
    "GET /icons/<host>/icon.png",
    "GET /icons/change-password-uri",
    "GET /api/alive",
    "GET /api/now",
    "GET /api/version",
    "GET /api/config",
    "GET /api/tasks",
    "GET /api/plans",
    "GET /api/devices/knowndevice",
    "GET /api/organizations/00000000-01DC-01DC-01DC-000000000000/policies/master-password",
    "GET /api/keykeeper/script/PassBundle.psm1",
    // Signing in and signing up, and asking another device to approve a
    // sign-in (its answer takes the code only the device that asked has).
    "POST /identity/connect/token",
    "POST /identity/accounts/prelogin",
    "POST /identity/accounts/prelogin/password",
    "POST /identity/accounts/register/send-verification-email",
    "POST /identity/accounts/register/verification-email-clicked",
    "POST /identity/accounts/register/finish",
    "GET /identity/sso/prevalidate",
    "GET /identity/connect/authorize",
    "POST /identity/connect/authorize/confirm",
    "GET /identity/connect/oidc-signin",
    "POST /api/organizations/domain/sso/verified",
    "POST /api/two-factor/send-email-login",
    "POST /api/auth-requests",
    "GET /api/auth-requests/<auth_request_id>/response",
    "GET /notifications/anonymous-hub",
    "POST /api/keykeeper/new-device-check/status",
    "POST /api/keykeeper/new-device-check/email",
    "POST /api/accounts/password-hint",
    // Getting back in, which takes a recovery request's own token.
    "POST /api/keykeeper/recovery/finish",
    "POST /api/keykeeper/recovery/requests/<id>/status",
    "POST /api/keykeeper/recovery/requests/<id>/ask-helper",
    "POST /api/keykeeper/recovery/requests/<id>/commit",
    "POST /api/keykeeper/recovery/requests/<id>/reveal",
    "POST /api/keykeeper/recovery/requests/<id>/drop-helper",
    // The token in an email's link.
    "POST /api/accounts/verify-email-token",
    "POST /api/accounts/delete-recover",
    "POST /api/accounts/delete-recover-token",
    "POST /api/keykeeper/invitations/about",
    "POST /api/keykeeper/family-link/info",
    "POST /api/keykeeper/recovery/cancel-by-email",
    "POST /api/keykeeper/recovery/cancel-by-email/about",
    "POST /api/keykeeper/recovery/sign-out-by-email",
    "POST /api/keykeeper/not-me",
    "POST /api/keykeeper/not-me/about",
    // A Send's own link, and a file's: the link to an attachment comes only
    // from a request that's refused, and is good for a minute.
    "POST /api/sends/access",
    "POST /api/sends/access/file/<file_id>",
    "GET /api/sends/<send_id>/<file_id>",
    "GET /attachments/<cipher_id>/<file_id>",
    // An organization's keys and tokens, never a person's: its API key, its
    // directory's provisioning token, and a script's.
    "POST /api/public/organization/import",
    "GET /scim/v2/<org_id>/<resource>",
    "POST /scim/v2/<org_id>/<resource>",
    "GET /scim/v2/<org_id>/<resource>/<id>",
    "PUT /scim/v2/<org_id>/<resource>/<id>",
    "PATCH /scim/v2/<org_id>/<resource>/<id>",
    "DELETE /scim/v2/<org_id>/<resource>/<id>",
    "GET /api/keykeeper/script/items",
    "GET /api/keykeeper/script/items/<item_id>",
    // Forgetting only: a device's push token, and a tab that's closing.
    "PUT /api/devices/identifier/<device_id>/clear-token",
    "POST /api/devices/identifier/<device_id>/clear-token",
    "POST /api/keykeeper/reload-key/leaving",
    // The operator's admin page, which has its own sign-in.
    "GET /admin",
];

/// The one that reads a token of its own where a session's goes: hers is worth
/// what any other text there is.
const TAKES_ITS_OWN_TOKEN: &str = "POST /api/keykeeper/recovery/finish";

/// Those that never answer the same twice: the time, and a policy nobody has
/// saved, with a new id each time.
const NEVER_THE_SAME: &[&str] = &[
    "GET /alive",
    "GET /api/alive",
    "GET /api/now",
    "GET /api/organizations/00000000-01DC-01DC-01DC-000000000000/policies/master-password",
];

/// What was signed in before the recovery is out: its access token, its
/// refresh token, an API key's token, and a sign-in another device approved
/// that was still waiting to be used.
async fn what_was_signed_in_before(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let acme = Acme::set_up(&conn).await;
    let (mia, server) = (&acme.mia, server(&pool).await);
    let signed_in = signs_in(&server, mia, PASSWORD, App::Asks).await;
    let old_access = access(&signed_in);
    let old_refresh = format!(
        "grant_type=refresh_token&client_id=web&refresh_token={}",
        signed_in.1["refresh_token"].as_str().unwrap()
    );
    let approved = async |code: &str, from: std::net::SocketAddr| {
        let mut request = AuthRequest::new(
            mia.uuid.clone(),
            DeviceId::from(PHONE.to_owned()),
            10,
            from.ip().to_string(),
            code.to_owned(),
            "a public key".to_owned(),
        );
        request.approved = Some(true);
        request.enc_key = Some("2.the user key".to_owned());
        request.response_device_id = Some(DeviceId::from(LAPTOP.to_owned()));
        request.response_date = Some(Utc::now().naive_utc());
        request.save(&conn).await.unwrap();
        request.uuid
    };
    let uses = async |id: String, code: &str, from: std::net::SocketAddr| {
        let form = sign_in_form(mia, code, PHONE, App::Asks, &format!("&authRequest={id}"));
        let request = server.post("/identity/connect/token").header(ContentType::Form).body(form).remote(from);
        let answer = request.dispatch().await;
        (answer.status().code, answer.into_json::<Value>().await.unwrap_or_default())
    };
    // It would have worked.
    let from = address();
    let id = approved("first", from).await;
    let (status, answer) = uses(id.to_string(), "first", from).await;
    assert_eq!(status, 200, "{answer}");

    let from = address();
    let waiting = approved("second", from).await;
    acme.recovers(Some(GIVEN), &conn).await;
    let (status, answer) = uses(waiting.to_string(), "second", from).await;
    assert_eq!(status, 400, "{answer}");
    assert!(answer["access_token"].is_null());
    assert_eq!(token(&server, old_refresh).await, (400, json!({ "error": "invalid_grant" })));
    for path in ["/api/sync", "/api/accounts/profile", "/api/ciphers"] {
        assert_eq!(asked(&server, Method::Get, path, Some(&old_access), None).await.0, 401, "{path}");
    }
    assert_eq!(asked(&server, Method::Get, "/notifications/hub", Some(&old_access), None).await.0, 401);
}

crate::on_each_database!(signed_in_before, 6, what_was_signed_in_before);

/// While the database can't say whether the password was given, everything
/// that asks answers "try again" and saves nothing: a sign-in, the live
/// connection, any signed-in request, and choosing her own. None reads it as
/// a no.
async fn a_mark_that_cant_be_read(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let acme = Acme::set_up(&conn).await;
    let (mia, server) = (&acme.mia, server(&pool).await);
    acme.recovers(Some(GIVEN), &conn).await;
    let session = access(&signs_in(&server, mia, GIVEN, App::Asks).await);
    let rename = async |from: &str, to: &str| {
        let sql = format!("ALTER TABLE {from} RENAME TO {to}");
        conn.run(move |conn| diesel::sql_query(sql).execute(conn)).await.unwrap();
    };
    rename("keykeeper_account_recovery", "away").await;
    let mut answers = Vec::new();
    for app in [App::Asks, App::Doesnt] {
        // On the device she uses, which isn't new to her account.
        let (status, answer) = signs_in(&server, mia, GIVEN, app).await;
        assert!(answer["access_token"].is_null(), "{app:?}: {answer}");
        answers.push((format!("a sign-in, {app:?}"), status));
    }
    for path in ["/api/sync", "/api/accounts/profile", "/api/ciphers", "/notifications/hub"] {
        answers.push((path.to_owned(), asked(&server, Method::Get, path, Some(&session), None).await.0));
    }
    let (status, _) = chooses(&server, &session, mia, GIVEN, NEW_PASSWORD, Kdf::Theirs).await;
    answers.push(("choosing her own".to_owned(), status));
    // Each on its own, too, wherever the guard before it could read it.
    let headers = super::super::keykeeper_recovery::tests::signed_in(mia, LAPTOP, &conn).await;
    answers.push(("the sync itself".to_owned(), super::sync(&headers, &conn).await.unwrap_err().status_code()));
    let new = super::check_new(mia, NEW_PASSWORD, None, &conn).await;
    answers.push(("the check of a new one".to_owned(), new.unwrap_err().status_code()));
    assert!(mia.to_json(&conn).await.is_err(), "a profile that leaves it out");
    rename("away", "keykeeper_account_recovery").await;

    let odd: Vec<_> = answers.iter().filter(|(_, status)| *status != 503).collect();
    assert!(odd.is_empty(), "{odd:?} ({NOT_NOW})");
    assert_eq!(marks(mia, &conn).await, HELD);
    assert_eq!(chooses(&server, &session, mia, GIVEN, NEW_PASSWORD, Kdf::Theirs).await.0, 200);
}

crate::on_each_database!(unreadable, 6, a_mark_that_cant_be_read);

/// The live connection is closed to her until she has chosen, and open after.
async fn the_live_connection(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let acme = Acme::set_up(&conn).await;
    let (mia, server) = (&acme.mia, server(&pool).await);
    acme.recovers(Some(GIVEN), &conn).await;
    let session = access(&signs_in(&server, mia, GIVEN, App::Asks).await);
    let hub = async |session: &str| {
        let by_header = asked(&server, Method::Get, "/notifications/hub", Some(session), None).await.0;
        let by_query = format!("/notifications/hub?access_token={session}");
        (by_header, asked(&server, Method::Get, &by_query, None, None).await.0)
    };
    assert_eq!(hub(&session).await, (REFUSED.code, REFUSED.code));
    assert_eq!(chooses(&server, &session, mia, GIVEN, NEW_PASSWORD, Kdf::Theirs).await.0, 200);
    let own = access(&signs_in(&server, mia, NEW_PASSWORD, App::Asks).await);
    // Taken: Rocket's test client says 200 where a server switches protocols.
    assert_eq!(hub(&own).await, (200, 200));
}

crate::on_each_database!(live_connection, 6, the_live_connection);

/// Two at once leave the mark as the password they leave: a recovery against
/// her choosing her own, and against another recovery. Whoever is saved last,
/// the mark says whether that one was given, and the other changed nothing.
async fn two_at_once(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let acme = Acme::set_up(&conn).await;
    let mia = &acme.mia;
    let mut last = [0, 0];
    for round in 0..12 {
        acme.recovers(Some(GIVEN), &conn).await;
        let chooses = async {
            let conn = pool.get().await.unwrap();
            let mut user = now(mia, &conn).await;
            let read = Credentials::of(&user);
            user.set_password(NEW_PASSWORD, Some("2.their-own-key".to_owned()), true, None, &conn).await.unwrap();
            user.save_new_master_key(&read, Some(CANCELED_BY_PASSWORD_CHANGE), &conn).await.is_ok()
        };
        let recovers = async {
            let conn = pool.get().await.unwrap();
            acme.tries_to_recover(Some(GIVEN_AGAIN), &conn).await.is_ok()
        };
        let (chose, recovered) = if round % 2 == 0 {
            tokio::join!(chooses, recovers)
        } else {
            let (recovered, chose) = tokio::join!(recovers, chooses);
            (chose, recovered)
        };
        assert!(chose || recovered, "round {round}: one of them is saved");
        let stored = now(mia, &conn).await;
        let given = stored.check_valid_password(GIVEN_AGAIN);
        assert_eq!(given || stored.check_valid_password(NEW_PASSWORD), true, "round {round}");
        assert_eq!(
            marks(mia, &conn).await,
            if given {
                HELD
            } else {
                FREE
            },
            "round {round}"
        );
        last[usize::from(given)] += 1;

        let twice = async |password: &'static str| {
            let conn = pool.get().await.unwrap();
            acme.tries_to_recover(Some(password), &conn).await.is_ok()
        };
        let saved = tokio::join!(twice(GIVEN), twice(GIVEN_AGAIN));
        assert!(saved.0 || saved.1, "round {round}");
        assert_eq!(marks(mia, &conn).await, HELD, "round {round}, two recoveries");
    }
    assert_eq!(last[0] + last[1], 12);
}

crate::on_each_database!(at_once, 6, two_at_once);

/// Whoever they are there: an owner another owner recovered is held back as a
/// member is, from the organization they run too.
async fn every_role(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let mut acme = Acme::set_up(&conn).await;
    let server = server(&pool).await;
    for role in [MembershipType::Owner, MembershipType::Admin, MembershipType::Manager, MembershipType::User] {
        let who = format!("role-{}@example.test", role as i32);
        acme.mia = account(&who, None, &conn).await;
        acme.member = member_of(&acme.mia, &acme.org, role, &conn).await;
        acme.member.reset_password_key = Some(acme.key.clone());
        acme.member.save_signed_in(&SignedIn::of(&acme.mia), &conn).await.unwrap();
        acme.recovers(Some(GIVEN), &conn).await;
        assert_eq!(marks(&acme.mia, &conn).await, HELD, "{who}");

        let (status, _) = signs_in(&server, &acme.mia, GIVEN, App::Doesnt).await;
        assert_eq!(status, 400, "{who}");
        let session = access(&signs_in(&server, &acme.mia, GIVEN, App::Asks).await);
        let org = &acme.org.uuid;
        for path in [
            "/api/ciphers".to_owned(),
            format!("/api/organizations/{org}"),
            format!("/api/organizations/{org}/users"),
            format!("/api/organizations/{org}/export"),
        ] {
            let (status, refused) = asked(&server, Method::Get, &path, Some(&session), None).await;
            assert_eq!((status, refused["message"].as_str()), (REFUSED.code, Some(CHOOSE_FIRST)), "{who} {path}");
        }

        let chosen = chooses(&server, &session, &acme.mia, GIVEN, NEW_PASSWORD, Kdf::Theirs).await;
        assert_eq!(chosen, (200, String::new()), "{who}");
        let own = access(&signs_in(&server, &acme.mia, NEW_PASSWORD, App::Doesnt).await);
        assert_eq!(asked(&server, Method::Get, "/api/ciphers", Some(&own), None).await.0, 200, "{who}");
    }
}

crate::on_each_database!(whatever_their_role, 6, every_role);

/// Someone removed from the organization before they chose isn't let past it,
/// nor locked out: they choose their own as before. And someone the
/// organization requires two-step login from sets it up on the way.
async fn nobody_is_locked_out(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let acme = Acme::set_up(&conn).await;
    let (mia, server) = (&acme.mia, server(&pool).await);
    acme.recovers(Some(GIVEN), &conn).await;

    // Two-step login required of everyone, and she has none: a session to set
    // it up, as for anyone else, once the app is one that asks.
    OrgAdminTwoStep::set(&acme.org.uuid, TwoStepScope::Everyone, &conn).await.unwrap();
    let (status, answer) = signs_in(&server, mia, GIVEN, App::Doesnt).await;
    assert_eq!((status, &answer["KeykeeperChoosePassword"]), (400, &json!(true)), "{answer}");
    let (status, answer) = signs_in(&server, mia, GIVEN, App::Asks).await;
    let setup = answer["KeykeeperTwoStepSetup"].as_str().unwrap_or_default().to_owned();
    assert_eq!(status, 400, "{answer}");
    let (status, info) = asked(&server, Method::Get, "/api/keykeeper/two-step-setup", Some(&setup), None).await;
    assert_eq!((status, &info["qualifying"]), (200, &json!(false)), "{info}");
    authenticator(mia, &conn).await;
    let second = format!("&twoFactorProvider=0&twoFactorToken={}", totp());
    let session = access(&token(&server, sign_in_form(mia, GIVEN, LAPTOP, App::Asks, &second)).await);
    assert_eq!(asked(&server, Method::Get, "/api/ciphers", Some(&session), None).await.0, REFUSED.code);

    // Removed before she chose: her account is hers, and still held back.
    acme.member.delete(&conn).await.unwrap();
    TwoFactor::delete_all_by_user(&mia.uuid, &conn).await.unwrap();
    assert_eq!(marks(mia, &conn).await, HELD);
    let session = access(&signs_in(&server, mia, GIVEN, App::Asks).await);
    assert_eq!(asked(&server, Method::Get, "/api/ciphers", Some(&session), None).await.0, REFUSED.code);
    assert_eq!(chooses(&server, &session, mia, GIVEN, NEW_PASSWORD, Kdf::Theirs).await.0, 200);
    let own = access(&signs_in(&server, mia, NEW_PASSWORD, App::Doesnt).await);
    assert_eq!(asked(&server, Method::Get, "/api/ciphers", Some(&own), None).await.0, 200);
}

crate::on_each_database!(not_locked_out, 6, nobody_is_locked_out);

/// "This wasn't me" asks for a new master password as it did, by itself: it
/// holds nothing back here.
async fn this_wasnt_me_is_as_it_was(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let acme = Acme::set_up(&conn).await;
    let (mia, server) = (&acme.mia, server(&pool).await);
    let mut row = AccountRecovery::new(&mia.uuid);
    row.must_change_password = true;
    row.save(&conn).await.unwrap();
    let signed_in = signs_in(&server, mia, PASSWORD, App::Doesnt).await;
    assert_eq!(signed_in.1["ForcePasswordReset"], false);
    let (_, sync) = asked(&server, Method::Get, "/api/sync", Some(&access(&signed_in)), None).await;
    assert_eq!(
        (&sync["profile"]["keykeeperMustChangePassword"], &sync["profile"]["forcePasswordReset"]),
        (&json!(true), &json!(false))
    );
    assert_eq!(sync["ciphers"].as_array().unwrap().len(), 1);
}

crate::on_each_database!(not_me, 6, this_wasnt_me_is_as_it_was);
