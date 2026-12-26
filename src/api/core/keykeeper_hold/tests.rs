//! Tests of the hold's second reason: a two-step rule that comes to cover
//! someone who has no method that counts holds the web vault they signed in to
//! back to setting one up, and ends every other session at once, without a new
//! security stamp (DESIGN.md, "Straight to set-up").

use std::sync::Arc;

use chrono::{TimeDelta, Utc};
use data_encoding::BASE32;
use diesel::prelude::*;
use rocket::{
    http::{ContentType, Header, Method},
    local::asynchronous::Client,
};
use serde_json::{Value, json};

use super::{
    super::{
        keykeeper_given_password::{CHOOSE_FIRST, tests as given},
        keykeeper_recovery::tests::{PASSWORD, account, authenticator, ip, member_of},
        keykeeper_two_step::{SET_UP_FIRST_LETS_THROUGH, Watch, unmet_in_session},
    },
    REFUSED,
};
use crate::{
    api::{WS_ANONYMOUS_SUBSCRIPTIONS, WS_USERS, notifications::WebSocketUsers},
    auth::{AuthMethod, AuthTokens},
    db::{
        DbConn, DbPool,
        keykeeper_schema::{keykeeper_device_sessions, two_step_setup_marks},
        models::{
            AuthRequest, Device, DeviceId, KnownDeviceToken, Membership, MembershipType, Msp, MspRole, MspStaff,
            NewDeviceCheck, OrgAdminTwoStep, Organization, SetupCause, SetupMark, SsoConfig, SsoLink, TwoFactor,
            TwoFactorType, TwoStepScope, User,
            keykeeper_recovery::AccountRecovery,
            keykeeper_recovery_sign_ins::{SessionProof, hold_for_two_step},
        },
        schema::{auth_requests, devices, users},
    },
};

mod method_taken;
mod waiting_request;
mod who_goes_on;

/// What a held request is told.
const WORDS: &str = "Harbor Print Co. requires two-step login. Set it up before you go on.";

/// Devices, with IDs as long as real ones: PostgreSQL pads a shorter one.
const LAPTOP: &str = "3d5e7a90-6c14-4f2b-8b71-c0a94e6d2f58";
const EXTENSION: &str = "5b2e9c47-1d3a-4e8f-a6b0-7c9d2e1f4a35";
const DESKTOP: &str = "9e4c1a6b-3f2d-4b7e-8c5a-1d0f6e2b9a73";
const APPROVED: &str = "8a1f6c1e-2b7d-4c53-9d0e-5f3a7b2c9e14";
const PHONE: &str = "2f7b8d15-90ce-4a36-b1f4-6e3c5a0d7b82";
const NEW: &str = "c4a90e63-5d18-4b72-9f3a-e81b6d2c7f05";

/// Harbor Print Co., and Nora, one of its admins, who has no two-step login.
struct Harbor {
    org: Organization,
    nora: User,
    member: Membership,
}

impl Harbor {
    async fn set_up(conn: &DbConn) -> Self {
        crate::auth::signing_key_for_tests();
        let org = Organization::new("Harbor Print Co.".to_owned(), "billing@example.test", None, None);
        org.save(conn).await.unwrap();
        let nora = account("nora@example.test", None, conn).await;
        let member = member_of(&nora, &org, MembershipType::Admin, conn).await;
        Self {
            org,
            nora,
            member,
        }
    }

    /// Two-step login for admins, turned on as Settings turns it on.
    async fn requires_it(&self, conn: &DbConn) {
        let watch = Watch::user(&self.nora.uuid, conn).await.unwrap();
        OrgAdminTwoStep::set(&self.org.uuid, TwoStepScope::Admins, conn).await.unwrap();
        watch.settle(conn).await.unwrap();
    }

    async fn nora(&self, conn: &DbConn) -> User {
        User::find_by_uuid(&self.nora.uuid, conn).await.unwrap()
    }
}

/// The whole server, as it starts (main.rs, `with_routes`), on this database.
async fn server(pool: &DbPool) -> Client {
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

/// What the token endpoint answers to a form.
async fn token(server: &Client, form: String) -> (u16, Value) {
    token_from(server, form, address()).await
}

/// The same, from this address: a device's approval lets in only the one that
/// asked for it.
async fn token_from(server: &Client, form: String, from: std::net::SocketAddr) -> (u16, Value) {
    let request = server.post("/identity/connect/token").header(ContentType::Form).body(form).remote(from);
    let answer = request.dispatch().await;
    let status = answer.status().code;
    (status, answer.into_json().await.unwrap_or_default())
}

/// A password sign-in from a device of this type (10, the web vault in
/// Firefox; 2, the extension; 7, the Mac app), with `more`.
fn password_form(user: &User, password: &str, device: &str, device_type: u8, more: &str) -> String {
    format!(
        "grant_type=password&username={}&password={}&scope=api%20offline_access&client_id=web&device_identifier={device}&device_name=firefox&device_type={device_type}{more}",
        user.email.replace('@', "%40"),
        password.replace('=', "%3D"),
    )
}

/// A session's tokens: its access token, and a refresh with its refresh
/// token.
struct Session {
    access: String,
    refresh: Option<String>,
}

impl Session {
    #[track_caller]
    fn of(answer: &(u16, Value)) -> Self {
        assert_eq!(answer.0, 200, "{}", answer.1);
        Self {
            access: answer.1["access_token"].as_str().unwrap().to_owned(),
            refresh: answer.1["refresh_token"]
                .as_str()
                .map(|r| format!("grant_type=refresh_token&client_id=web&refresh_token={r}")),
        }
    }
}

/// A sign-in with the master password on a device the account has used before,
/// which the new-device check knows by its token.
async fn signed_in_on(server: &Client, user: &User, device: &str, device_type: u8, conn: &DbConn) -> Session {
    let id = DeviceId::from(device.to_owned());
    let known = KnownDeviceToken::issue(&user.uuid, &id, Utc::now().naive_utc(), conn).await;
    let known = format!("&twoFactorProvider=5&twoFactorToken={known}");
    Session::of(&token(server, password_form(user, PASSWORD, device, device_type, &known)).await)
}

/// The account's `device` was remembered at an earlier two-step login: the
/// token that says so.
async fn remembered_on(user: &User, device: &str, conn: &DbConn) -> String {
    let mut device = Device::find_by_uuid_and_user(&device.to_owned().into(), &user.uuid, conn).await.unwrap();
    let token = device.refresh_twofactor_remember();
    conn.run(move |conn| {
        diesel::update(
            devices::table.filter(devices::user_uuid.eq(device.user_uuid)).filter(devices::uuid.eq(device.uuid)),
        )
        .set(devices::twofactor_remember.eq(device.twofactor_remember))
        .execute(conn)
    })
    .await
    .unwrap();
    token
}

/// A web vault on a computer of Nora's that `device` approved the sign-in of,
/// so she typed no master password there, with `more`.
async fn approved_by(server: &Client, nora: &User, device: &str, more: &str, conn: &DbConn) -> Session {
    let from = address();
    let mut request = AuthRequest::new(
        nora.uuid.clone(),
        DeviceId::from(APPROVED.to_owned()),
        10,
        from.ip().to_string(),
        "the-access-code".to_owned(),
        "a public key".to_owned(),
    );
    (request.approved, request.enc_key) = (Some(true), Some("2.the user key".to_owned()));
    (request.response_device_id, request.response_date) =
        (Some(DeviceId::from(device.to_owned())), Some(Utc::now().naive_utc()));
    request.save(conn).await.unwrap();
    let more = format!("&authRequest={}{more}", request.uuid);
    let form = password_form(nora, "the-access-code", APPROVED, 10, &more);
    Session::of(&token_from(server, form, from).await)
}

/// Every kind of session Nora can have before the rule: the web vault she
/// signed in to with her master password, the extension, the Mac app, a web
/// vault another device approved, and an API key's.
async fn every_kind(server: &Client, nora: &User, conn: &DbConn) -> Vec<(&'static str, Session)> {
    let mut sessions = Vec::new();
    for (name, device, device_type) in [("web vault", LAPTOP, 10), ("extension", EXTENSION, 2), ("Mac app", DESKTOP, 7)]
    {
        sessions.push((name, signed_in_on(server, nora, device, device_type, conn).await));
    }
    sessions.push(("web vault another device approved", approved_by(server, nora, LAPTOP, "", conn).await));
    let user = nora.uuid.clone();
    conn.run(move |conn| {
        diesel::update(users::table.filter(users::uuid.eq(user)))
            .set(users::api_key.eq("an-api-key-of-hers"))
            .execute(conn)
    })
    .await
    .unwrap();
    let key = format!(
        "grant_type=client_credentials&client_id=user.{}&client_secret=an-api-key-of-hers&scope=api&device_identifier=6d0b3e82-4f19-4c7a-a5d2-93e7c1f08b46&device_name=cli&device_type=25",
        nora.uuid
    );
    sessions.push(("API key", Session::of(&token(server, key).await)));
    sessions
}

/// What asks for a live connection. Without them, no such route is found.
const LIVE: [(&str, &str); 4] = [
    ("Connection", "Upgrade"),
    ("Upgrade", "websocket"),
    ("Sec-WebSocket-Version", "13"),
    ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="),
];

/// A request with an access token, and what it answers: its status and body.
async fn asked(server: &Client, method: Method, path: &str, access: &str, body: Option<Value>) -> (u16, Value) {
    let mut request = server
        .req(method, path.to_owned())
        .remote(address())
        .header(Header::new("Authorization", format!("Bearer {access}")));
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

/// The rule comes to cover Nora, an admin with no method that counts, with a
/// session of every kind open from before. Her web vault stays, held back:
/// it reads who she is, her organizations' rules and an empty vault, sets up
/// a method, and refreshes; anything else is refused with the words, and its
/// live connection isn't taken. Every other session ended at once, with no new
/// security stamp: its token from before is refused for requests, refreshes,
/// and the live connection. Setting up a method in that web vault lets it on
/// into her vault, with nothing ended or asked again.
async fn the_web_vault_goes_straight_to_set_up(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let harbor = Harbor::set_up(&conn).await;
    let server = server(&pool).await;
    let sessions = every_kind(&server, &harbor.nora, &conn).await;
    let stamp = harbor.nora(&conn).await.security_stamp;

    harbor.requires_it(&conn).await;
    assert_eq!(harbor.nora(&conn).await.security_stamp, stamp, "no new security stamp");
    let [(_, web), ended @ ..] = &sessions[..] else {
        unreachable!()
    };

    // Her web vault: held back.
    let (status, sync) = asked(&server, Method::Get, "/api/sync", &web.access, None).await;
    assert_eq!(status, 200, "{sync}");
    assert_eq!(
        (&sync["keykeeperHeld"], &sync["keykeeperTwoStepRequiredBy"]),
        (&json!("setUpTwoStep"), &json!(["Harbor Print Co."]))
    );
    assert_eq!((&sync["ciphers"], &sync["collections"], &sync["folders"]), (&json!([]), &json!([]), &json!([])));
    for path in ["/api/accounts/profile", "/api/keykeeper/two-step-setup"] {
        assert_eq!(asked(&server, Method::Get, path, &web.access, None).await.0, 200, "{path}");
    }
    for path in
        ["/api/ciphers", "/api/organizations/11111111-1111-4111-8111-111111111111/collections", "/notifications/hub"]
    {
        let (status, answer) = asked(&server, Method::Get, path, &web.access, None).await;
        assert_eq!(status, REFUSED.code, "{path}: {answer}");
        if !path.starts_with("/notifications/") {
            assert_eq!(
                (&answer["message"], &answer["keykeeperHeld"]),
                (&json!(WORDS), &json!("setUpTwoStep")),
                "{path}"
            );
        }
    }
    let (status, refreshed) = token(&server, web.refresh.clone().unwrap()).await;
    assert_eq!(status, 200, "a held web vault refreshes: {refreshed}");
    let web = Session::of(&(status, refreshed));
    assert_eq!(asked(&server, Method::Get, "/api/ciphers", &web.access, None).await.0, REFUSED.code, "and stays held");

    // Every other session: ended.
    for (name, session) in ended {
        for path in ["/api/sync", "/api/accounts/profile", "/api/ciphers", "/notifications/hub"] {
            assert_eq!(asked(&server, Method::Get, path, &session.access, None).await.0, 401, "{name}: {path}");
        }
        if let Some(refresh) = &session.refresh {
            assert_eq!(token(&server, refresh.clone()).await, (400, json!({ "error": "invalid_grant" })), "{name}");
        }
    }

    // She sets up an authenticator app in the web vault she has open.
    let (turned_on, _) = sets_up(&server, &web.access).await;
    assert!(turned_on["keykeeperRecoveryCode"].is_string(), "{turned_on}");
    assert_eq!(asked(&server, Method::Get, "/api/ciphers", &web.access, None).await.0, 200, "on into her vault");
    assert_eq!(AccountRecovery::holds(&harbor.nora.uuid, &conn).await.unwrap(), (false, false));
    assert_eq!(harbor.nora(&conn).await.security_stamp, stamp);
}

crate::on_each_database!(straight_to_set_up, 6, the_web_vault_goes_straight_to_set_up);

/// Sets up an authenticator app with this access token, or a setup session's:
/// what turning it on answered, and the app's key.
async fn sets_up(server: &Client, access: &str) -> (Value, String) {
    let password = json!({ "masterPasswordHash": PASSWORD });
    let (status, started) =
        asked(server, Method::Post, "/api/two-factor/get-authenticator", access, Some(password)).await;
    assert_eq!(status, 200, "{started}");
    let key = started["authenticator"]["key"].as_str().unwrap().to_owned();
    let body = json!({
        "key": key,
        "token": code(&key),
        "userVerificationToken": started["userVerificationToken"],
    });
    let (status, turned_on) = asked(server, Method::Post, "/api/two-factor/authenticator", access, Some(body)).await;
    assert_eq!(status, 200, "{turned_on}");
    (turned_on, key)
}

/// An authenticator key's code now.
fn code(key: &str) -> String {
    code_at(key, u64::try_from(Utc::now().timestamp()).unwrap())
}

/// Its code at this time, in seconds.
fn code_at(key: &str, at: u64) -> String {
    totp_lite::totp_custom::<totp_lite::Sha1>(30, 6, &BASE32.decode(key.to_uppercase().as_bytes()).unwrap(), at)
}

/// The hold never becomes a dead end. Past the mark's 7 days, the held web
/// vault still sets it up. Closed halfway, a sign-in again leads back to
/// set-up. And it goes, with its rule: turned off, Nora no longer an admin
/// there, or the organization deleted.
async fn the_hold_is_never_a_dead_end(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let server = server(&pool).await;

    // Past 7 days.
    let harbor = Harbor::set_up(&conn).await;
    let first = token(&server, password_form(&harbor.nora, PASSWORD, LAPTOP, 10, "")).await;
    let web = Session::of(&first);
    harbor.requires_it(&conn).await;
    let (user, long_ago) = (harbor.nora.uuid.clone(), Utc::now().naive_utc() - TimeDelta::days(8));
    conn.run(move |conn| {
        diesel::update(two_step_setup_marks::table.filter(two_step_setup_marks::user_uuid.eq(user)))
            .set(two_step_setup_marks::set_at.eq(long_ago))
            .execute(conn)
    })
    .await
    .unwrap();
    let web = Session::of(&token(&server, web.refresh.clone().unwrap()).await);
    let password = json!({ "masterPasswordHash": PASSWORD });
    let (status, started) =
        asked(&server, Method::Post, "/api/two-factor/get-authenticator", &web.access, Some(password)).await;
    assert_eq!(status, 200, "after 7 days: {started}");

    // Closed halfway, and signed in to again in the same browser, which the
    // server knows by the token it was given: set-up.
    let known = first.1["TwoFactorToken"].as_str().unwrap_or_else(|| panic!("{}", first.1));
    let known = format!("&twoFactorProvider=5&twoFactorToken={known}");
    let (status, again) = token(&server, password_form(&harbor.nora, PASSWORD, LAPTOP, 10, &known)).await;
    assert_eq!(status, 400, "{again}");
    assert!(again["KeykeeperTwoStepSetup"].is_string(), "{again}");

    // Each way the rule stops covering her ends the hold.
    for (n, end) in ["the rule turned off", "no longer an admin", "the organization deleted"].into_iter().enumerate() {
        let conn = pool.get().await.unwrap();
        let mut harbor = Harbor::set_up_as(&conn, n).await;
        let web = Session::of(&token(&server, password_form(&harbor.nora, PASSWORD, LAPTOP, 10, "")).await);
        harbor.requires_it(&conn).await;
        assert_eq!(asked(&server, Method::Get, "/api/ciphers", &web.access, None).await.0, REFUSED.code, "{end}");
        match n {
            0 => OrgAdminTwoStep::set(&harbor.org.uuid, TwoStepScope::Off, &conn).await.unwrap(),
            1 => {
                harbor.member.atype = MembershipType::User as i32;
                harbor.member.save(&conn).await.unwrap();
            }
            _ => harbor.org.delete(&conn).await.unwrap(),
        }
        assert_eq!(asked(&server, Method::Get, "/api/ciphers", &web.access, None).await.0, 200, "{end}");
        assert_eq!(AccountRecovery::holds(&harbor.nora.uuid, &conn).await.unwrap(), (false, false), "{end}");
    }
}

crate::on_each_database!(never_a_dead_end, 6, the_hold_is_never_a_dead_end);

impl Harbor {
    /// Another Harbor Print Co., with another Nora, for the `n`th case.
    async fn set_up_as(conn: &DbConn, n: usize) -> Self {
        crate::auth::signing_key_for_tests();
        let org = Organization::new("Harbor Print Co.".to_owned(), "billing@example.test", None, None);
        org.save(conn).await.unwrap();
        let nora = account(&format!("nora{n}@example.test"), None, conn).await;
        let member = member_of(&nora, &org, MembershipType::Admin, conn).await;
        Self {
            org,
            nora,
            member,
        }
    }
}

/// With both marks, set-up comes first, then the master password: Nora's
/// organization recovered her account and gave her one, and the rule came to
/// cover her too.
async fn set_up_first_then_the_password(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let harbor = Harbor::set_up(&conn).await;
    let server = server(&pool).await;
    let web = Session::of(&token(&server, password_form(&harbor.nora, PASSWORD, LAPTOP, 10, "")).await);
    let mut row = AccountRecovery::new(&harbor.nora.uuid);
    (row.must_change_password, row.password_given) = (true, true);
    row.save(&conn).await.unwrap();
    harbor.requires_it(&conn).await;

    let (status, answer) = asked(&server, Method::Get, "/api/ciphers", &web.access, None).await;
    assert_eq!((status, answer["message"].as_str()), (REFUSED.code, Some(WORDS)));
    let (_, sync) = asked(&server, Method::Get, "/api/sync", &web.access, None).await;
    assert_eq!(sync["keykeeperHeld"], "setUpTwoStep");

    sets_up(&server, &web.access).await;

    let (status, answer) = asked(&server, Method::Get, "/api/ciphers", &web.access, None).await;
    assert_eq!((status, answer["message"].as_str()), (REFUSED.code, Some(CHOOSE_FIRST)), "then the password");
}

crate::on_each_database!(both_marks, 6, set_up_first_then_the_password);

/// Every route the server has, asked by Nora's held web vault: each answers
/// `REFUSED`, but for the few that setting up a method needs
/// (`SET_UP_FIRST_LETS_THROUGH`), and those that take no sign-in at all, which
/// answer her as they answer anyone. A route that's new is refused by itself.
async fn every_route_is_held(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let harbor = Harbor::set_up(&conn).await;
    let server = server(&pool).await;
    let web = Session::of(&token(&server, password_form(&harbor.nora, PASSWORD, LAPTOP, 10, "")).await);
    harbor.requires_it(&conn).await;
    let ids = [
        ("<org_id>", harbor.org.uuid.to_string()),
        ("<member_id>", harbor.member.uuid.to_string()),
        ("<user_id>", harbor.nora.uuid.to_string()),
    ];
    given::held_on_every_route(&server, &web.access, &ids, SET_UP_FIRST_LETS_THROUGH).await;
}

crate::on_each_database!(all_routes_held, 6, every_route_is_held);

/// What Nora's open apps hear as the rule comes to cover her: the web vault
/// she signed in to is told to sync, and the extension that it's signed out,
/// with who requires two-step login. Then both connections close.
async fn her_apps_hear_it(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let harbor = Harbor::set_up(&conn).await;
    let server = server(&pool).await;
    signed_in_on(&server, &harbor.nora, LAPTOP, 10, &conn).await;
    signed_in_on(&server, &harbor.nora, EXTENSION, 2, &conn).await;
    let open = |device: &str| WS_USERS.open_on_for_test(&harbor.nora.uuid, DeviceId::from(device.to_owned()));
    let (mut laptop, mut extension) = (open(LAPTOP), open(EXTENSION));

    harbor.requires_it(&conn).await;
    let wait = std::time::Duration::from_secs(5);
    let heard = tokio::time::timeout(wait, laptop.recv()).await.unwrap().expect("told");
    let (kind, payload) = WebSocketUsers::read_for_test(&heard);
    assert_eq!(kind, 5, "sync");
    let says = |payload: &rmpv::Value, name: &str| {
        payload.as_map().unwrap().iter().find(|(key, _)| key.as_str() == Some(name)).map(|(_, value)| value.clone())
    };
    assert!(says(&payload, "KeykeeperReason").is_none(), "{payload}");
    assert!(laptop.recv().await.is_none(), "then it closes");

    let heard = tokio::time::timeout(wait, extension.recv()).await.unwrap().expect("told");
    let (kind, payload) = WebSocketUsers::read_for_test(&heard);
    assert_eq!(kind, 11, "a sign-out");
    assert_eq!(says(&payload, "KeykeeperReason"), Some("setUpTwoStep".into()));
    assert_eq!(says(&payload, "KeykeeperRequiredBy"), Some(rmpv::Value::Array(vec!["Harbor Print Co.".into()])));
    assert!(extension.recv().await.is_none(), "then it closes");
}

crate::on_each_database!(apps_hear_it, 4, her_apps_hear_it);

/// The sign-out push goes out when a phone that hears pushes went, and only
/// then: the save says so, since by then the phone's device is gone.
async fn a_phone_that_went_is_told(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    for (n, push) in [Some("a push address".to_owned()), None].into_iter().enumerate() {
        let nora = account(&format!("nora{n}@example.test"), None, &conn).await;
        let mut phone = Device::new(DeviceId::from(PHONE.to_owned()), nora.uuid.clone(), "android".to_owned(), 0);
        phone.push_token.clone_from(&push);
        phone.save_signed_in(&nora, None, &conn).await.unwrap();
        let now = Utc::now().naive_utc();
        let held = hold_for_two_step(&nora.uuid, now, &conn).await.unwrap();
        assert_eq!((held.kept.len(), held.ended.len(), held.phones), (0, 1, push.is_some()));
        assert!(!Device::check_user_has_push_device(&nora.uuid, &conn).await, "the phone's device is gone");
    }
}

crate::on_each_database!(phones_told, 4, a_phone_that_went_is_told);

/// A held web vault never lets another device in. A sign-in waiting for its
/// approval from before the rule isn't approved from it, by either way of
/// approving, and a new device isn't told to wait for it, also after a
/// refresh: while the mark stands, the new device gets in to set two-step
/// login up (here, on a server that sends no email, without a code), and once
/// it's over it's refused, as when nothing is signed in anywhere.
async fn a_held_web_vault_approves_nothing(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let harbor = Harbor::set_up(&conn).await;
    let server = server(&pool).await;
    let web = signed_in_on(&server, &harbor.nora, LAPTOP, 10, &conn).await;
    let new_device = async || token(&server, password_form(&harbor.nora, PASSWORD, NEW, 10, "")).await;
    let (status, waiting) = new_device().await;
    let check = &waiting["KeykeeperNewDeviceCheck"];
    assert_eq!(
        (status, &check["approvers"]),
        (400, &json!(true)),
        "before the rule, her web vault approves: {waiting}"
    );
    let (id, number) = (check["id"].as_str().unwrap().to_owned(), check["number"].clone());
    let request = AuthRequest::new(
        harbor.nora.uuid.clone(),
        DeviceId::from(APPROVED.to_owned()),
        10,
        address().ip().to_string(),
        "the-access-code".to_owned(),
        "a public key".to_owned(),
    );
    request.save(&conn).await.unwrap();

    harbor.requires_it(&conn).await;
    let web = Session::of(&token(&server, web.refresh.clone().unwrap()).await);
    let approve = format!("/api/keykeeper/new-device-checks/{id}/approve");
    let (status, answer) = asked(&server, Method::Post, &approve, &web.access, Some(json!({ "number": number }))).await;
    assert_eq!((status, answer["message"].as_str()), (REFUSED.code, Some(WORDS)));
    let body = json!({ "deviceIdentifier": LAPTOP, "key": "2.the user key", "requestApproved": true });
    let approve = format!("/api/auth-requests/{}", request.uuid);
    let (status, answer) = asked(&server, Method::Put, &approve, &web.access, Some(body)).await;
    assert_eq!((status, answer["message"].as_str()), (REFUSED.code, Some(WORDS)));
    let kept = NewDeviceCheck::find(&id, &conn).await.unwrap();
    assert!(kept.approved_at.is_none() && kept.denied_at.is_none(), "still waiting");
    assert_ne!(AuthRequest::find_by_uuid(&request.uuid, &conn).await.unwrap().approved, Some(true));

    let (status, answer) = new_device().await;
    assert_eq!(status, 400, "{answer}");
    assert!(answer["KeykeeperTwoStepSetup"].is_string(), "in, to set it up: {answer}");
    SetupMark::end(&harbor.nora.uuid, &conn).await.unwrap();
    let (status, answer) = new_device().await;
    assert_eq!(status, 400, "{answer}");
    assert!(answer["KeykeeperTwoStepSetup"].is_null() && answer["KeykeeperNewDeviceCheck"].is_null(), "{answer}");
    assert!(answer["message"].as_str().unwrap_or_default().contains("and none is"), "{answer}");
}

crate::on_each_database!(approves_nothing, 6, a_held_web_vault_approves_nothing);

/// Single sign-on at `org`, which signs `user` in: on, linked, and, for an
/// open session, the tokens a sign-in with it gives (identity.rs,
/// `sso_login`), on `device`.
async fn single_sign_on(org: &Organization, user: &User, device: &str, conn: &DbConn) -> Session {
    let mut config = SsoConfig::new(org.uuid.clone(), "billing@example.test");
    (config.enabled, config.identifier) = (true, org.uuid.to_string());
    (config.tenant_id, config.client_id) = ("tenant".to_owned(), "client".to_owned());
    config.client_secret = Some("kept encrypted".to_owned());
    config.save(conn).await.unwrap();
    let link =
        SsoLink::new(org.uuid.clone(), "tenant".into(), user.uuid.to_string(), user.uuid.clone(), user.email.clone());
    assert!(link.insert(conn).await);
    let mut device = Device::new(DeviceId::from(device.to_owned()), user.uuid.clone(), "firefox".to_owned(), 10);
    let tokens =
        AuthTokens::new(&device, user, AuthMethod::Sso, Some("web".to_owned())).with_sso_org(Some(org.uuid.clone()));
    device.save_signed_in_with(user, Some(SessionProof::SingleSignOn), None, conn).await.unwrap();
    Session {
        access: tokens.access_token(),
        refresh: Some(format!("grant_type=refresh_token&client_id=web&refresh_token={}", tokens.refresh_token())),
    }
}

/// Whether a session is held back, whoever asks: a request, the sync, and the
/// live connection say the same.
async fn is_held(server: &Client, session: &Session, what: &str) -> Option<Value> {
    let (status, answer) = asked(server, Method::Get, "/api/ciphers", &session.access, None).await;
    let held = status == REFUSED.code;
    assert!(held || status == 200, "{what}: {status} {answer}");
    let (status, sync) = asked(server, Method::Get, "/api/sync", &session.access, None).await;
    assert_eq!(status, 200, "{what}: {sync}");
    assert_eq!(sync["keykeeperHeld"].is_string(), held, "{what}: the sync says the same: {sync}");
    let (live, _) = asked(server, Method::Get, "/notifications/hub", &session.access, None).await;
    assert_eq!(live == REFUSED.code, held, "{what}: and the live connection: {live}");
    held.then(|| answer["message"].clone())
}

/// A session that a company's own single sign-on started meets that company's
/// rule for its admins, as it does at a sign-in and a refresh, so it carries on
/// while the same person's master password session is held back. It meets
/// nobody else's: once Acme Dental requires two-step login of her too, it's
/// held back, and only Acme Dental is named. And it counts only while that
/// single sign-on still signs her in.
async fn a_single_sign_on_that_counts_isn_t_held(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let harbor = Harbor::set_up(&conn).await;
    let server = server(&pool).await;
    let typed = signed_in_on(&server, &harbor.nora, LAPTOP, 10, &conn).await;
    let single = single_sign_on(&harbor.org, &harbor.nora, NEW, &conn).await;

    harbor.requires_it(&conn).await;
    assert_eq!(is_held(&server, &single, "her company's single sign-on").await, None);
    assert_eq!(is_held(&server, &typed, "her master password").await, Some(json!(WORDS)));
    assert_eq!(is_held(&server, &single, "still not, after the other was asked").await, None);
    assert_eq!(AccountRecovery::holds(&harbor.nora.uuid, &conn).await.unwrap(), (false, true));
    let single = Session::of(&token(&server, single.refresh.clone().unwrap()).await);
    assert_eq!(is_held(&server, &single, "after a refresh").await, None);

    // A second company she runs, which requires it too.
    let acme = Organization::new("Acme Dental".to_owned(), "billing@example.test", None, None);
    acme.save(&conn).await.unwrap();
    member_of(&harbor.nora, &acme, MembershipType::Admin, &conn).await;
    let watch = Watch::user(&harbor.nora.uuid, &conn).await.unwrap();
    OrgAdminTwoStep::set(&acme.uuid, TwoStepScope::Admins, &conn).await.unwrap();
    watch.settle(&conn).await.unwrap();
    let acmes = json!("Acme Dental requires two-step login. Set it up before you go on.");
    assert_eq!(is_held(&server, &single, "Acme Dental's rule").await, Some(acmes));
    OrgAdminTwoStep::set(&acme.uuid, TwoStepScope::Off, &conn).await.unwrap();
    assert_eq!(is_held(&server, &single, "without Acme Dental's rule").await, None);

    // Harbor Print Co.'s single sign-on is off with the session open: it no
    // longer counts, for the hold as for a refresh, which ends the session.
    // (Turning it off in Settings ends it at once, keykeeper_sso.)
    let mut config = SsoConfig::find(&harbor.org.uuid, &conn).await.unwrap();
    config.enabled = false;
    config.save(&conn).await.unwrap();
    assert_eq!(is_held(&server, &single, "its single sign-on off").await, Some(json!(WORDS)));
    assert_eq!(token(&server, single.refresh.unwrap()).await, (400, json!({ "error": "invalid_grant" })));
    let unmet = unmet_in_session(&harbor.nora.uuid, Some(&harbor.org.uuid), &conn).await.unwrap();
    assert_eq!(unmet.len(), 1, "as a refresh decides");
}

crate::on_each_database!(single_sign_on_counts, 6, a_single_sign_on_that_counts_isn_t_held);

/// Single sign-on doesn't meet the rule for an owner, who can always sign in
/// with their password, nor for MSP staff, whom no client's single sign-on
/// signs in: their sessions from it are held back.
async fn owners_and_msp_staff_are_held(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let mut harbor = Harbor::set_up(&conn).await;
    let server = server(&pool).await;
    harbor.member.atype = MembershipType::Owner as i32;
    harbor.member.save(&conn).await.unwrap();
    let owner = single_sign_on(&harbor.org, &harbor.nora, LAPTOP, &conn).await;
    harbor.requires_it(&conn).await;
    assert_eq!(is_held(&server, &owner, "an owner").await, Some(json!(WORDS)));

    // Staff of an MSP, which requires it of them, and an admin of Harbor Print
    // Co., whose own requirement her single sign-on meets.
    let staff = Harbor::set_up_as(&conn, 1).await;
    let single = single_sign_on(&staff.org, &staff.nora, LAPTOP, &conn).await;
    let watch = Watch::user(&staff.nora.uuid, &conn).await.unwrap();
    OrgAdminTwoStep::set(&staff.org.uuid, TwoStepScope::Admins, &conn).await.unwrap();
    let msp = Msp::new("Northwind IT".to_owned());
    msp.insert(&conn).await.unwrap();
    MspStaff::new(msp.uuid.clone(), staff.nora.uuid.clone(), MspRole::Admin).insert(&conn).await.unwrap();
    watch.settle(&conn).await.unwrap();
    let northwind = json!("Northwind IT requires two-step login. Set it up before you go on.");
    assert_eq!(is_held(&server, &single, "MSP staff").await, Some(northwind));
}

crate::on_each_database!(owners_and_staff, 6, owners_and_msp_staff_are_held);

/// What Nora's session on `device` is kept with: what she showed to start it,
/// and which device approved it.
async fn session_row(user: &User, device: &str, conn: &DbConn) -> Option<(Option<String>, Option<DeviceId>)> {
    let (user, device) = (user.uuid.clone(), DeviceId::from(device.to_owned()));
    conn.run(move |conn| {
        keykeeper_device_sessions::table
            .filter(keykeeper_device_sessions::user_uuid.eq(user))
            .filter(keykeeper_device_sessions::device_uuid.eq(device))
            .select((keykeeper_device_sessions::proof, keykeeper_device_sessions::approved_by))
            .first(conn)
            .optional()
    })
    .await
    .unwrap()
}

/// Nora has the extension, then types her master password in the web vault on
/// a new computer, which the extension approves. She proved who she is there,
/// so when the rule comes it stays, held back, though the extension that
/// approved it goes; and it still says which one did. A web vault let in by an
/// approval alone ends, and so does one that doesn't say what was shown, as
/// from before it was kept, or that says something the server doesn't know.
/// What a sign-in sends about it changes nothing.
async fn a_password_typed_there_stays_held(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let harbor = Harbor::set_up(&conn).await;
    let server = server(&pool).await;
    let nora = &harbor.nora;
    let extension = signed_in_on(&server, nora, EXTENSION, 2, &conn).await;

    let typed = password_form(nora, PASSWORD, NEW, 10, "");
    let (status, waiting) = token(&server, typed.clone()).await;
    let check = &waiting["KeykeeperNewDeviceCheck"];
    assert_eq!(status, 400, "{waiting}");
    let approve = format!("/api/keykeeper/new-device-checks/{}/approve", check["id"].as_str().unwrap());
    let number = json!({ "number": check["number"] });
    let (status, answer) = asked(&server, Method::Post, &approve, &extension.access, Some(number)).await;
    assert_eq!(status, 200, "{answer}");
    let token_of_check = check["token"].as_str().unwrap();
    let typed = Session::of(&token(&server, format!("{typed}&newDeviceOtp={token_of_check}")).await);

    let approved = approved_by(&server, nora, EXTENSION, "&proof=password", &conn).await;

    let mut unknown = Vec::new();
    for (device, says) in [(DESKTOP, None), (PHONE, Some("something else"))] {
        let session = signed_in_on(&server, nora, device, 10, &conn).await;
        assert_eq!(session_row(nora, device, &conn).await, Some((Some("password".to_owned()), None)));
        let (user, id) = (nora.uuid.clone(), DeviceId::from(device.to_owned()));
        conn.run(move |conn| {
            diesel::update(
                keykeeper_device_sessions::table
                    .filter(keykeeper_device_sessions::user_uuid.eq(user))
                    .filter(keykeeper_device_sessions::device_uuid.eq(id)),
            )
            .set(keykeeper_device_sessions::proof.eq(says))
            .execute(conn)
        })
        .await
        .unwrap();
        unknown.push((says, session));
    }
    let by_extension = Some(DeviceId::from(EXTENSION.to_owned()));
    let kept = Some((Some("password".to_owned()), by_extension.clone()));
    assert_eq!(session_row(nora, NEW, &conn).await, kept, "typed there, then approved");
    assert_eq!(session_row(nora, APPROVED, &conn).await, Some((None, by_extension)), "approved, whatever it sent");

    harbor.requires_it(&conn).await;
    assert_eq!(is_held(&server, &typed, "typed there, then approved").await, Some(json!(WORDS)));
    assert_eq!(session_row(nora, NEW, &conn).await, kept, "it still says which device approved it");
    let ended = [("the extension", &extension), ("approved alone", &approved)];
    let unknown = unknown.iter().map(|(says, session)| (says.unwrap_or("nothing kept"), session));
    for (name, session) in ended.into_iter().chain(unknown) {
        let (status, answer) = asked(&server, Method::Get, "/api/sync", &session.access, None).await;
        assert_eq!(status, 401, "{name}: {answer}");
        let (status, answer) = token(&server, session.refresh.clone().unwrap()).await;
        assert_ne!(status, 200, "{name}: {answer}");
    }
}

crate::on_each_database!(typed_there, 6, a_password_typed_there_stays_held);
