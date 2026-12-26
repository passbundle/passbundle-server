//! The two-step recovery code for someone a rule covers, through the token
//! endpoint and the setup endpoints as the apps reach them, on a real
//! database: it takes nothing until a new method that counts is saved, and
//! then takes everything at once (DESIGN.md, "The two-step recovery code where
//! a company requires two-step login").

use data_encoding::BASE32;
use rocket::{
    http::{ContentType, Header},
    local::asynchronous::Client,
};
use serde_json::{Value, json};

use super::super::{
    emergency_access::{EmergencyAccessPasswordData, password_emergency_access, taken_over_in},
    keykeeper_device_approval::SignInMethod,
    keykeeper_recovery::{
        CANCELED_BY_PASSWORD_CHANGE,
        tests::{NEW_PASSWORD, PASSWORD, account, authenticator, member_of, signed_in, totp},
    },
};
use crate::db::{
    DbConn, DbPool,
    models::{
        Credentials, Device, DeviceId, EmergencyAccess, EmergencyAccessStatus, EmergencyAccessType, KnownDeviceToken,
        MembershipType, OrgAdminTwoStep, Organization, OrganizationId, SetupCause, SetupMark, TwoFactor, TwoFactorType,
        TwoStepScope, TwoStepSetupSession, User, keykeeper_recovery::AccountRecovery,
    },
};

const CODE: &str = "abcdefghijklmnopqrstuvwxyz234567";

/// What the new-device check says first when it refuses someone a rule
/// covers.
const NOBODY: &str = "Your organization requires two-step login, so this new device needs approval from a device where you're signed in, and none is.";

/// The token endpoint and the two-step setup endpoints, on this test's
/// database.
pub(in crate::api::core) async fn server(pool: &DbPool) -> Client {
    crate::auth::signing_key_for_tests();
    Client::tracked(
        rocket::build()
            .manage(pool.clone())
            .mount("/identity", crate::api::identity_routes())
            .mount("/api", crate::api::core::two_factor::routes())
            .mount("/api", super::routes()),
    )
    .await
    .unwrap()
}

/// An address of its own for each sign-in, so the login limits by network
/// never decide a test.
fn address() -> std::net::SocketAddr {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let [_, a, b, c] = (n << 8 | 9).to_be_bytes();
    std::net::SocketAddr::from(([10, a, b, c], 443))
}

/// Ana owns Acme Dental, which requires two-step login of its admins, as a
/// new Business does; she has an authenticator app, the two-step recovery
/// code `CODE`, and a laptop she's signed in on.
async fn ana(conn: &DbConn) -> (User, OrganizationId) {
    let ana = account("ana@example.test", None, conn).await;
    let acme = Organization::new("Acme Dental".to_owned(), "billing@example.test", None, None);
    acme.save(conn).await.unwrap();
    member_of(&ana, &acme, MembershipType::Owner, conn).await;
    OrgAdminTwoStep::set(&acme.uuid, TwoStepScope::Admins, conn).await.unwrap();
    authenticator(&ana, conn).await;
    let mut ana = User::find_by_uuid(&ana.uuid, conn).await.unwrap();
    ana.save_recovery_code(Some(User::two_step_recovery_hash(CODE)), false, conn).await.unwrap();
    signed_in(&ana, "laptop", conn).await;
    (User::find_by_uuid(&ana.uuid, conn).await.unwrap(), acme.uuid)
}

/// A sign-in with the master password and a two-step recovery code, from
/// `device` of `device_type`: the status and the body.
async fn with_code(
    server: &Client,
    user: &User,
    password: &str,
    code: &str,
    device: &str,
    device_type: u8,
) -> (u16, Value) {
    let form = format!(
        "grant_type=password&username={}&password={}&scope=api%20offline_access&client_id=web&device_identifier={device}&device_name=firefox&device_type={device_type}&twoFactorProvider=8&twoFactorToken={code}",
        user.email.replace('@', "%40"),
        password.replace('=', "%3D"),
    );
    let answer =
        server.post("/identity/connect/token").header(ContentType::Form).body(form).remote(address()).dispatch().await;
    let status = answer.status().code;
    (status, answer.into_json::<Value>().await.unwrap_or_default())
}

/// The setup session a sign-in got, or a panic saying what it got instead.
pub(in crate::api::core) fn setup_session((status, body): &(u16, Value), what: &str) -> String {
    assert_eq!(*status, 400, "{what}: {body}");
    body["KeykeeperTwoStepSetup"].as_str().unwrap_or_else(|| panic!("{what}: no setup session: {body}")).to_owned()
}

/// A setup endpoint, with a setup session's token.
async fn setup(server: &Client, session: &str, path: &str, body: Value) -> (u16, Value) {
    let answer = server
        .post(format!("/api/two-factor/{path}"))
        .header(ContentType::JSON)
        .header(Header::new("Authorization", format!("Bearer {session}")))
        .body(body.to_string())
        .dispatch()
        .await;
    let status = answer.status().code;
    (status, answer.into_json::<Value>().await.unwrap_or_default())
}

/// A new authenticator key's code now.
fn code_for(key: &str) -> String {
    let now = u64::try_from(chrono::Utc::now().timestamp()).unwrap();
    totp_lite::totp_custom::<totp_lite::Sha1>(30, 6, &BASE32.decode(key.to_uppercase().as_bytes()).unwrap(), now)
}

/// Sets up a new authenticator app in `session`: what saving it answered,
/// or what refused the session before that.
pub(in crate::api::core) async fn new_authenticator(server: &Client, session: &str) -> (u16, Value) {
    new_authenticator_with(server, session, PASSWORD).await
}

/// `new_authenticator`, for someone whose master password is `password`.
pub(in crate::api::core) async fn new_authenticator_with(
    server: &Client,
    session: &str,
    password: &str,
) -> (u16, Value) {
    let (status, got) = setup(server, session, "get-authenticator", json!({ "masterPasswordHash": password })).await;
    if status != 200 {
        return (status, got);
    }
    let key = got["authenticator"]["key"].as_str().unwrap().to_owned();
    let body = json!({
        "key": key,
        "token": code_for(&key),
        "userVerificationToken": got["userVerificationToken"],
    });
    setup(server, session, "authenticator", body).await
}

/// What the account's two-step login is: its methods (type and data), its
/// code's hash, its security stamp, and its devices' remembered tokens.
async fn as_it_is(user: &User, conn: &DbConn) -> (Vec<(i32, String)>, Option<String>, String, Vec<Option<String>>) {
    let user = User::find_by_uuid(&user.uuid, conn).await.unwrap();
    let mut methods: Vec<(i32, String)> =
        TwoFactor::find_by_user(&user.uuid, conn).await.into_iter().map(|t| (t.atype, t.data)).collect();
    methods.sort();
    let remembered = Device::find_by_user(&user.uuid, conn).await.into_iter().map(|d| d.twofactor_remember).collect();
    (methods, user.totp_recover, user.security_stamp, remembered)
}

/// The code gets someone a rule covers a session to set up a new method,
/// though they still have one that counts, and takes nothing: their methods,
/// the code, their remembered devices, and their other sessions stay. Given
/// up at any step, the code works again, from the same device, a new one,
/// and an app.
async fn the_code_takes_nothing_until_a_new_method_is_saved(pool: DbPool) {
    let server = server(&pool).await;
    let conn = pool.get().await.unwrap();
    let (ana, _) = ana(&conn).await;
    let mut laptop =
        Device::find_by_uuid_and_user(&DeviceId::from("laptop".to_owned()), &ana.uuid, &conn).await.unwrap();
    laptop.twofactor_remember = Some("remembered".to_owned());
    laptop.save(false, &conn).await.unwrap();
    let before = as_it_is(&ana, &conn).await;

    let session = setup_session(&with_code(&server, &ana, PASSWORD, CODE, "browser", 10).await, "the code");
    assert_eq!(as_it_is(&ana, &conn).await, before, "the code took nothing");

    // Each step given up halfway: the session's new key, a wrong code for it.
    let (status, got) = setup(&server, &session, "get-authenticator", json!({ "masterPasswordHash": PASSWORD })).await;
    assert_eq!(status, 200, "{got}");
    let key = got["authenticator"]["key"].as_str().unwrap();
    assert_ne!(key, "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", "never the account's own key");
    assert_eq!(got["authenticator"]["enabled"], false);
    let wrong = json!({ "key": key, "token": "000000", "userVerificationToken": got["userVerificationToken"] });
    let (status, _) = setup(&server, &session, "authenticator", wrong).await;
    assert_eq!(status, 400);
    assert_eq!(as_it_is(&ana, &conn).await, before, "given up halfway");

    for (device, device_type) in [("browser", 10), ("other-computer", 10), ("phone", 0)] {
        let again = with_code(&server, &ana, PASSWORD, CODE, device, device_type).await;
        setup_session(&again, &format!("the code again from {device}"));
        assert_eq!(as_it_is(&ana, &conn).await, before, "{device}");
    }
}

crate::on_each_database!(takes_nothing, 4, the_code_takes_nothing_until_a_new_method_is_saved);

/// Saving a method that counts in that session takes every old one, the old
/// code, the remembered devices, and every other session, at once, and
/// answers with a new code; the old one is refused from then on. No session is
/// left to hold back to setting one up either (keykeeper_hold).
async fn saving_takes_everything_at_once(pool: DbPool) {
    let server = server(&pool).await;
    let conn = pool.get().await.unwrap();
    let (ana, _) = ana(&conn).await;
    TwoFactor::new(ana.uuid.clone(), TwoFactorType::Email, "{}".to_owned()).save(&conn).await.unwrap();
    let (_, code_before, stamp_before, _) = as_it_is(&ana, &conn).await;
    let mut row =
        AccountRecovery::find(&ana.uuid, &conn).await.unwrap().unwrap_or_else(|| AccountRecovery::new(&ana.uuid));
    row.two_step_held = true;
    row.save(&conn).await.unwrap();

    let session = setup_session(&with_code(&server, &ana, PASSWORD, CODE, "browser", 10).await, "the code");
    let (status, saved) = new_authenticator(&server, &session).await;
    assert_eq!(status, 200, "{saved}");
    let new_code = saved["keykeeperRecoveryCode"].as_str().expect("a new code").to_owned();

    let (methods, code, stamp, remembered) = as_it_is(&ana, &conn).await;
    assert_eq!(methods.len(), 1, "{methods:?}");
    assert_eq!(methods[0].0, TwoFactorType::Authenticator as i32);
    assert_eq!(methods[0].1, saved["authenticator"]["key"].as_str().unwrap().to_uppercase());
    assert_ne!(code, code_before);
    assert_eq!(code, Some(User::two_step_recovery_hash(&new_code.to_ascii_lowercase())));
    assert_ne!(stamp, stamp_before, "every other session ended");
    assert!(remembered.iter().all(Option::is_none));
    assert!(TwoStepSetupSession::find(&session, &conn).await.is_none(), "the session ended");
    assert!(!AccountRecovery::holds(&ana.uuid, &conn).await.unwrap().1, "nothing is held back");

    let (status, body) = with_code(&server, &ana, PASSWORD, CODE, "browser", 10).await;
    assert_eq!(status, 400, "{body}");
    assert!(body["KeykeeperTwoStepSetup"].is_null(), "the old code is used up: {body}");
}

crate::on_each_database!(saves_at_once, 4, saving_takes_everything_at_once);

/// A save is refused, with nothing changed, when what the session began with
/// changed meanwhile: a method added, the master password changed, the code
/// made again, or Strict's tick for only a passkey or security key turned on.
/// A second session from the code ends the first one.
async fn a_change_meanwhile_refuses_the_save(pool: DbPool) {
    let server = server(&pool).await;
    let conn = pool.get().await.unwrap();
    for (n, change) in ["a method", "the password", "the code", "the tick", "another session"].into_iter().enumerate() {
        let ana = account(&format!("ana{n}@example.test"), None, &conn).await;
        let acme = Organization::new(format!("Acme {n}"), "billing@example.test", None, None);
        acme.save(&conn).await.unwrap();
        member_of(&ana, &acme, MembershipType::Owner, &conn).await;
        OrgAdminTwoStep::set(&acme.uuid, TwoStepScope::Admins, &conn).await.unwrap();
        authenticator(&ana, &conn).await;
        let mut ana = User::find_by_uuid(&ana.uuid, &conn).await.unwrap();
        ana.save_recovery_code(Some(User::two_step_recovery_hash(CODE)), false, &conn).await.unwrap();

        let session = setup_session(&with_code(&server, &ana, PASSWORD, CODE, "browser", 10).await, change);
        let mut ana = User::find_by_uuid(&ana.uuid, &conn).await.unwrap();
        match change {
            "a method" => {
                TwoFactor::new(ana.uuid.clone(), TwoFactorType::Email, "{}".to_owned()).save(&conn).await.unwrap()
            }
            "the password" => ana.end_sessions_now(&conn).await.unwrap(),
            "the code" => {
                ana.save_recovery_code(Some(User::two_step_recovery_hash("other")), false, &conn).await.unwrap()
            }
            "the tick" => {
                let mut row = AccountRecovery::new(&ana.uuid);
                row.strict_passkey_only = true;
                row.save(&conn).await.unwrap();
            }
            _ => {
                setup_session(&with_code(&server, &ana, PASSWORD, CODE, "phone", 0).await, change);
            }
        }
        let changed = as_it_is(&ana, &conn).await;
        let (status, body) = new_authenticator(&server, &session).await;
        assert!(status == 400 || status == 401, "{change}: {status} {body}");
        assert!(body["keykeeperRecoveryCode"].is_null(), "{change}: {body}");
        assert_eq!(as_it_is(&ana, &conn).await, changed, "{change}: nothing saved");
    }
}

crate::on_each_database!(changed_meanwhile, 4, a_change_meanwhile_refuses_the_save);

/// The rule turned off between the session's start and its save: the save
/// still does all of it.
async fn the_rule_turned_off_meanwhile(pool: DbPool) {
    let server = server(&pool).await;
    let conn = pool.get().await.unwrap();
    let (ana, acme) = ana(&conn).await;
    let session = setup_session(&with_code(&server, &ana, PASSWORD, CODE, "browser", 10).await, "the code");
    OrgAdminTwoStep::set(&acme, TwoStepScope::Off, &conn).await.unwrap();
    let (status, saved) = new_authenticator(&server, &session).await;
    assert_eq!(status, 200, "{saved}");
    let (methods, _, _, _) = as_it_is(&ana, &conn).await;
    assert_eq!(methods.len(), 1, "{methods:?}");
}

crate::on_each_database!(rule_off_meanwhile, 4, the_rule_turned_off_meanwhile);

/// A wrong master password or a wrong code says what it said before, and
/// changes nothing; someone no rule covers is as before: the code turns
/// two-step login off and signs them in.
async fn wrong_and_uncovered_as_before(pool: DbPool) {
    let server = server(&pool).await;
    let conn = pool.get().await.unwrap();
    let (ana, _) = ana(&conn).await;
    let before = as_it_is(&ana, &conn).await;
    let (status, body) = with_code(&server, &ana, PASSWORD, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "browser", 10).await;
    assert_eq!((status, body["message"].as_str()), (400, Some("Two-step token is invalid. Try again.")), "{body}");
    let (status, body) = with_code(&server, &ana, "d3Jvbmc=", CODE, "browser", 10).await;
    assert_eq!(status, 400, "{body}");
    assert!(body["message"].as_str().unwrap().starts_with("Username or password is incorrect"), "{body}");
    assert_eq!(as_it_is(&ana, &conn).await, before);

    let ben = account("ben@example.test", None, &conn).await;
    authenticator(&ben, &conn).await;
    let mut ben = User::find_by_uuid(&ben.uuid, &conn).await.unwrap();
    ben.save_recovery_code(Some(User::two_step_recovery_hash(CODE)), false, &conn).await.unwrap();
    let (status, body) = with_code(&server, &ben, PASSWORD, CODE, "browser", 10).await;
    assert_eq!(status, 200, "{body}");
    assert!(body["access_token"].is_string(), "{body}");
    let (methods, code, _, _) = as_it_is(&ben, &conn).await;
    assert!(methods.is_empty() && code.is_none(), "{methods:?}");
}

crate::on_each_database!(as_before, 4, wrong_and_uncovered_as_before);

/// No other route turns two-step login off with the master password and the
/// code: upstream's `/two-factor/recover` isn't served.
#[rocket::async_test]
async fn no_older_route_takes_the_code() {
    let server = server(&DbPool::for_test_pool_of(1)).await;
    let answer = server
        .post("/api/two-factor/recover")
        .header(ContentType::JSON)
        .body(json!({ "email": "ana@example.test", "masterPasswordHash": PASSWORD, "recoveryCode": CODE }).to_string())
        .dispatch()
        .await;
    assert_eq!(answer.status().code, 404);
}

/// A sign-in with the master password from `device`, with two-step login's
/// remembered token when there's one: the status and the body.
pub(in crate::api::core) async fn with_device_token(
    server: &Client,
    user: &User,
    device: &str,
    token: Option<&str>,
) -> (u16, Value) {
    let remembered = token.map(|t| format!("&twoFactorProvider=5&twoFactorToken={t}")).unwrap_or_default();
    let form = format!(
        "grant_type=password&username={}&password={}&scope=api%20offline_access&client_id=web&device_identifier={device}&device_name=firefox&device_type=10{remembered}",
        user.email.replace('@', "%40"),
        PASSWORD.replace('=', "%3D"),
    );
    let answer =
        server.post("/identity/connect/token").header(ContentType::Form).body(form).remote(address()).dispatch().await;
    let status = answer.status().code;
    (status, answer.into_json::<Value>().await.unwrap_or_default())
}

/// A new owner's first sign-in passes the new-device check (it's the
/// account's first) and is answered with a setup session, which carries the
/// device's token. Given up halfway, the next sign-in from that browser, with
/// the token, isn't a new device; one without it is.
async fn a_set_up_answer_carries_the_device_token(pool: DbPool) {
    let server = server(&pool).await;
    let conn = pool.get().await.unwrap();
    let carla = account("carla@example.test", None, &conn).await;
    let acme = Organization::new("Acme Dental".to_owned(), "billing@example.test", None, None);
    acme.save(&conn).await.unwrap();
    member_of(&carla, &acme, MembershipType::Owner, &conn).await;
    OrgAdminTwoStep::set(&acme.uuid, TwoStepScope::Admins, &conn).await.unwrap();

    let first = with_device_token(&server, &carla, "browser", None).await;
    setup_session(&first, "the first sign-in");
    let token = first.1["TwoFactorToken"].as_str().expect("the device's token").to_owned();

    let again = with_device_token(&server, &carla, "browser", Some(&token)).await;
    setup_session(&again, "the same browser with its token");
    assert!(again.1["TwoFactorToken"].is_null(), "nothing new to keep: {}", again.1);

    // Without "has to set up two-step login", which lets a new device in by
    // email for a while (`the_mark_lets_a_new_device_in`).
    SetupMark::end(&carla.uuid, &conn).await.unwrap();
    let (status, body) = with_device_token(&server, &carla, "other-browser", Some(&token)).await;
    assert_eq!(status, 400, "{body}");
    assert!(body["KeykeeperTwoStepSetup"].is_null(), "another device's token is no token: {body}");
}

crate::on_each_database!(device_token, 4, a_set_up_answer_carries_the_device_token);

/// When the mark was set, if it's there at all, whether it stands or not.
pub(in crate::api::core) async fn marked_at(user: &User, conn: &DbConn) -> Option<chrono::NaiveDateTime> {
    use crate::db::keykeeper_schema::two_step_setup_marks;
    use diesel::prelude::*;
    let user = user.uuid.clone();
    conn.run(move |conn| {
        two_step_setup_marks::table
            .filter(two_step_setup_marks::user_uuid.eq(user))
            .select(two_step_setup_marks::set_at)
            .first(conn)
            .optional()
            .unwrap()
    })
    .await
}

/// "Has to set up two-step login" stands for as long as its cause lasts: an
/// admin's reset 24 hours, every other cause 7 days. Another reset starts its
/// 24 hours again, even while it stands, as its email says; while it stands,
/// no other cause makes it last longer. Otherwise the same cause again doesn't
/// move it, a new one sets it anew, and a finished sign-in ends it.
async fn the_mark_stands_for_a_while(pool: DbPool) {
    let server = server(&pool).await;
    let conn = pool.get().await.unwrap();
    let ben = account("ben@example.test", None, &conn).await;
    let now = chrono::Utc::now().naive_utc();
    let ago = |hours: i64| now - chrono::TimeDelta::hours(hours);
    let set = async |cause: SetupCause, when: chrono::NaiveDateTime| {
        let id = ben.uuid.clone();
        conn.run(move |conn| SetupMark::set_in(&id, cause, when, conn)).await.unwrap();
    };

    // An admin's reset.
    set(SetupCause::Reset, ago(50)).await;
    let reset = marked_at(&ben, &conn).await;
    for other in [SetupCause::Rule, SetupCause::SetUpAnswer, SetupCause::Takeover] {
        set(other, ago(49)).await;
        assert_eq!(marked_at(&ben, &conn).await, reset, "{other:?} doesn't make a reset's mark last longer");
    }
    set(SetupCause::Reset, ago(30)).await;
    let reset = marked_at(&ben, &conn).await;
    assert!(reset > Some(ago(50)), "another reset starts its 24 hours again");
    assert!(!SetupMark::stands(&ben.uuid, &conn).await.unwrap(), "24 hours, no more");
    // A set-up answer, a known device's sign-in with the master password
    // alone, never takes its place, even after its 24 hours.
    set(SetupCause::SetUpAnswer, ago(2)).await;
    assert_eq!(marked_at(&ben, &conn).await, reset, "a set-up answer after a reset's 24 hours");
    assert!(!SetupMark::stands(&ben.uuid, &conn).await.unwrap(), "still over");

    // Every other cause: 7 days.
    set(SetupCause::Rule, ago(1)).await;
    assert!(SetupMark::stands(&ben.uuid, &conn).await.unwrap());
    let rule = marked_at(&ben, &conn).await;
    assert!(rule > Some(ago(30)), "once the reset's mark no longer stands, another cause sets it anew");
    set(SetupCause::Rule, ago(0)).await;
    assert_eq!(marked_at(&ben, &conn).await, rule, "the same cause doesn't move it");
    SetupMark::end(&ben.uuid, &conn).await.unwrap();
    set(SetupCause::Rule, ago(8 * 24)).await;
    assert!(!SetupMark::stands(&ben.uuid, &conn).await.unwrap(), "7 days, no more");
    set(SetupCause::Takeover, ago(0)).await;
    assert!(SetupMark::stands(&ben.uuid, &conn).await.unwrap(), "a new cause sets it anew");

    // A reset 23 hours ago stands.
    SetupMark::end(&ben.uuid, &conn).await.unwrap();
    set(SetupCause::Reset, ago(23)).await;
    assert!(SetupMark::stands(&ben.uuid, &conn).await.unwrap(), "23 hours");

    // A sign-in that finishes ends it: Ben is someone no rule covers, on a
    // server without email, so his new device goes through.
    let (status, body) = with_device_token(&server, &ben, "browser", None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(marked_at(&ben, &conn).await, None);
}

crate::on_each_database!(mark_stands, 4, the_mark_stands_for_a_while);

/// A sign-in that passed the new-device check and got a session to set up two-step
/// login marks them; then a new device is let in as for someone no rule
/// covers (here, a server without email, so it goes through), and gets a
/// set-up answer with its own token. Without the mark it's refused. The
/// rule turned on for someone without a method that counts marks them too.
async fn the_mark_lets_a_new_device_in(pool: DbPool) {
    let server = server(&pool).await;
    let conn = pool.get().await.unwrap();
    let carla = account("carla@example.test", None, &conn).await;
    let acme = Organization::new("Acme Dental".to_owned(), "billing@example.test", None, None);
    acme.save(&conn).await.unwrap();
    member_of(&carla, &acme, MembershipType::Owner, &conn).await;
    OrgAdminTwoStep::set(&acme.uuid, TwoStepScope::Admins, &conn).await.unwrap();

    setup_session(&with_device_token(&server, &carla, "browser", None).await, "the first sign-in");
    assert!(SetupMark::stands(&carla.uuid, &conn).await.unwrap(), "a set-up answer to a device that passed");
    let other = with_device_token(&server, &carla, "other-browser", None).await;
    setup_session(&other, "another browser, by the mark");
    assert!(other.1["TwoFactorToken"].is_string(), "{}", other.1);

    SetupMark::end(&carla.uuid, &conn).await.unwrap();
    let (status, body) = with_device_token(&server, &carla, "third-browser", None).await;
    assert_eq!(status, 400, "{body}");
    assert!(body["KeykeeperTwoStepSetup"].is_null(), "without the mark: {body}");
    // Acme Dental's only owner: nobody can get her in, so nobody is named,
    // and the browser she first signed in on still gets past the check.
    assert_eq!(body["message"], format!("{NOBODY} Sign in on a device you've used before."), "{body}");
    assert!(!SetupMark::stands(&carla.uuid, &conn).await.unwrap(), "a refused sign-in never sets it");

    // Dana is an admin of Contoso, which turns the rule on: she has no method.
    let dana = account("dana@example.test", None, &conn).await;
    let contoso = Organization::new("Contoso".to_owned(), "billing@example.test", None, None);
    contoso.save(&conn).await.unwrap();
    member_of(&dana, &contoso, MembershipType::Admin, &conn).await;
    let watch = super::Watch::user(&dana.uuid, &conn).await.unwrap();
    OrgAdminTwoStep::set(&contoso.uuid, TwoStepScope::Admins, &conn).await.unwrap();
    watch.settle(&conn).await.unwrap();
    assert!(SetupMark::stands(&dana.uuid, &conn).await.unwrap(), "the rule turned on");
}

crate::on_each_database!(mark_lets_in, 4, the_mark_lets_a_new_device_in);

/// The rule that comes to cover someone with no method that counts signs her
/// extension out with why: it hears who requires two-step login, for the
/// sign-in page to say, and then nothing more. Harbor Print Co.'s name ends
/// with a period of its own. The web vault she signed in to stays
/// (keykeeper_hold, `her_apps_hear_it`).
async fn the_rule_s_sign_out_says_who_requires_it(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let olga = account("olga@example.test", None, &conn).await;
    let harbor = Organization::new("Harbor Print Co.".to_owned(), "billing@example.test", None, None);
    harbor.save(&conn).await.unwrap();
    member_of(&olga, &harbor, MembershipType::Owner, &conn).await;
    let mut extension = crate::api::WS_USERS.open_for_test(&olga.uuid);

    let watch = super::Watch::user(&olga.uuid, &conn).await.unwrap();
    OrgAdminTwoStep::set(&harbor.uuid, TwoStepScope::Admins, &conn).await.unwrap();
    watch.settle(&conn).await.unwrap();

    let heard = tokio::time::timeout(std::time::Duration::from_secs(5), extension.recv()).await.unwrap().expect("told");
    let (kind, payload) = crate::api::notifications::WebSocketUsers::read_for_test(&heard);
    assert_eq!(kind, 11, "a sign-out");
    let field =
        |name: &str| payload.as_map().unwrap().iter().find(|(k, _)| k.as_str() == Some(name)).map(|(_, v)| v.clone());
    assert_eq!(field("UserId").and_then(|v| v.as_str().map(str::to_owned)), Some(olga.uuid.to_string()));
    assert_eq!(field("KeykeeperReason").and_then(|v| v.as_str().map(str::to_owned)).as_deref(), Some("setUpTwoStep"));
    let names: Vec<String> = field("KeykeeperRequiredBy")
        .and_then(|v| v.as_array().cloned())
        .expect("who requires it")
        .iter()
        .map(|n| n.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(names, ["Harbor Print Co."]);
    assert!(field("Reason").is_none(), "upstream's field stays out: its values skip the sign-out");
    assert!(extension.recv().await.is_none(), "then the connection closes");
}

crate::on_each_database!(sign_out_says_who, 4, the_rule_s_sign_out_says_who_requires_it);

/// The refusal names only someone who can really get them in. Erin, an
/// admin of Acme Dental, isn't enrolled in account recovery, but Frank, an
/// owner, can change her role or the rule: she's told to ask an owner of Acme
/// Dental for help. Once Frank makes her a member, whom the rule doesn't
/// cover, her new device gets in (here, a server without email, so it goes
/// through).
async fn the_refusal_names_who_can_help(pool: DbPool) {
    let server = server(&pool).await;
    let conn = pool.get().await.unwrap();
    let frank = account("frank@example.test", None, &conn).await;
    let erin = account("erin@example.test", None, &conn).await;
    let acme = Organization::new("Acme Dental".to_owned(), "billing@example.test", None, None);
    acme.save(&conn).await.unwrap();
    member_of(&frank, &acme, MembershipType::Owner, &conn).await;
    let mut erins = member_of(&erin, &acme, MembershipType::Admin, &conn).await;
    OrgAdminTwoStep::set(&acme.uuid, TwoStepScope::Admins, &conn).await.unwrap();

    setup_session(&with_device_token(&server, &erin, "browser", None).await, "her first sign-in");
    SetupMark::end(&erin.uuid, &conn).await.unwrap();
    let (status, body) = with_device_token(&server, &erin, "other-browser", None).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(
        body["message"],
        format!("{NOBODY} Sign in on a device you've used before, or ask an owner of Acme Dental for help."),
        "{body}"
    );

    erins.atype = MembershipType::User as i32;
    erins.save(&conn).await.unwrap();
    let (status, body) = with_device_token(&server, &erin, "other-browser", None).await;
    assert_eq!(status, 200, "once she's a member: {body}");
}

crate::on_each_database!(names_who_can_help, 4, the_refusal_names_who_can_help);

/// An admin's reset lets a new device in by email for 24 hours, and no
/// longer. Erin, an admin of Acme Dental, which requires two-step login of
/// its admins: within the 24 hours her new device gets in, to set it up; after
/// them it's refused, naming who can help; a new reset lets her in again, so
/// nobody is stuck.
async fn a_reset_lets_in_for_24_hours(pool: DbPool) {
    use crate::db::keykeeper_schema::two_step_setup_marks;
    use diesel::prelude::*;
    let server = server(&pool).await;
    let conn = pool.get().await.unwrap();
    let frank = account("frank@example.test", None, &conn).await;
    let erin = account("erin@example.test", None, &conn).await;
    let acme = Organization::new("Acme Dental".to_owned(), "billing@example.test", None, None);
    acme.save(&conn).await.unwrap();
    member_of(&frank, &acme, MembershipType::Owner, &conn).await;
    member_of(&erin, &acme, MembershipType::Admin, &conn).await;
    OrgAdminTwoStep::set(&acme.uuid, TwoStepScope::Admins, &conn).await.unwrap();
    let reset_hours_ago = async |hours: i64| {
        SetupMark::set(&erin.uuid, SetupCause::Reset, &conn).await.unwrap();
        let (id, at) = (erin.uuid.clone(), chrono::Utc::now().naive_utc() - chrono::TimeDelta::hours(hours));
        conn.run(move |conn| {
            diesel::update(two_step_setup_marks::table.filter(two_step_setup_marks::user_uuid.eq(id)))
                .set(two_step_setup_marks::set_at.eq(at))
                .execute(conn)
        })
        .await
        .unwrap();
    };

    reset_hours_ago(23).await;
    let first = with_device_token(&server, &erin, "browser-one", None).await;
    setup_session(&first, "23 hours after the reset");
    let known = first.1["TwoFactorToken"].as_str().expect("the device token").to_owned();

    reset_hours_ago(25).await;
    let (status, body) = with_device_token(&server, &erin, "browser-two", None).await;
    assert_eq!(status, 400, "{body}");
    assert!(body["KeykeeperTwoStepSetup"].is_null(), "25 hours after the reset: {body}");
    // The browser she used within them has a device token that still gets
    // past the check.
    assert_eq!(
        body["message"],
        format!("{NOBODY} Sign in on a device you've used before, or ask an owner of Acme Dental for help."),
        "{body}"
    );
    // That browser still gets in to set it up, and its set-up answer doesn't
    // open the emailed code again for a new one.
    setup_session(&with_device_token(&server, &erin, "browser-one", Some(&known)).await, "the browser she used");
    let (status, body) = with_device_token(&server, &erin, "browser-two", None).await;
    assert_eq!(status, 400, "a new device after the known one's set-up answer: {body}");
    assert!(body["KeykeeperTwoStepSetup"].is_null(), "{body}");

    // Frank resets it again: in.
    SetupMark::set(&erin.uuid, SetupCause::Reset, &conn).await.unwrap();
    setup_session(&with_device_token(&server, &erin, "browser-two", None).await, "after another reset");
}

crate::on_each_database!(reset_24_hours, 4, a_reset_lets_in_for_24_hours);

/// "Deauthorize sessions" (accounts.rs, `post_sstamp`), and the admin page's
/// deauthorize, delete every device, and with them what their tokens were
/// worth: a removed laptop with its token is a new device again, its sign-in
/// held for approval, and still on its second try, when its row is there
/// again.
async fn a_removed_device_is_new_again(pool: DbPool) {
    let server = server(&pool).await;
    let conn = pool.get().await.unwrap();
    for (n, how) in ["Deauthorize sessions", "the admin page"].into_iter().enumerate() {
        let mut gus = account(&format!("gus{n}@example.test"), None, &conn).await;
        let first = with_device_token(&server, &gus, "laptop", None).await;
        assert_eq!(first.0, 200, "{how}: {}", first.1);
        let token = first.1["TwoFactorToken"].as_str().expect("the device's token").to_owned();
        let known = with_device_token(&server, &gus, "laptop", Some(&token)).await;
        assert_eq!(known.0, 200, "{how}: {}", known.1);

        gus = User::find_by_uuid(&gus.uuid, &conn).await.unwrap();
        if n == 0 {
            gus.end_sessions_now(&conn).await.unwrap();
            Device::delete_all_by_user(&gus.uuid, &conn).await.unwrap();
        } else {
            Device::delete_all_by_user(&gus.uuid, &conn).await.unwrap();
            gus.end_sessions_now(&conn).await.unwrap();
        }
        // A desktop signs in since, so there's a device that can approve.
        let desktop = with_device_token(&server, &gus, "desktop", None).await;
        assert_eq!(desktop.0, 200, "{how}: {}", desktop.1);

        for attempt in ["first", "second"] {
            let (status, body) = with_device_token(&server, &gus, "laptop", Some(&token)).await;
            assert_eq!(status, 400, "{how}, {attempt} try: {body}");
            assert!(body["KeykeeperNewDeviceCheck"].is_object(), "{how}, {attempt} try: {body}");
        }
    }
}

crate::on_each_database!(removed_device, 4, a_removed_device_is_new_again);

/// The setup page's details, for a session the code started, name who
/// requires it and say no method counts yet, though the old ones still stand.
async fn the_code_s_session_is_described_as_one_to_set_up(pool: DbPool) {
    let server = server(&pool).await;
    let conn = pool.get().await.unwrap();
    let (ana, _) = ana(&conn).await;
    let session = setup_session(&with_code(&server, &ana, PASSWORD, CODE, "browser", 10).await, "the code");
    let answer = server
        .get("/api/keykeeper/two-step-setup")
        .header(Header::new("Authorization", format!("Bearer {session}")))
        .dispatch()
        .await;
    assert_eq!(answer.status().code, 200);
    let info: Value = answer.into_json().await.unwrap();
    assert_eq!(info["requiredBy"], json!(["Acme Dental"]), "{info}");
    assert_eq!(info["qualifying"], false, "{info}");
}

crate::on_each_database!(setup_info, 4, the_code_s_session_is_described_as_one_to_set_up);

/// A session from the code starts only while the account's security stamp
/// and code are still the ones the sign-in checked the code on: one made
/// again in between ties no session to itself.
async fn a_code_made_again_meanwhile_starts_nothing(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let (ana, _) = ana(&conn).await;
    let checked = User::find_by_uuid(&ana.uuid, &conn).await.unwrap();
    assert!(TwoStepSetupSession::generate_recovery(&checked, 10, &conn).await.is_ok());

    let mut fresh = User::find_by_uuid(&ana.uuid, &conn).await.unwrap();
    fresh.save_recovery_code(Some(User::two_step_recovery_hash("made-again")), false, &conn).await.unwrap();
    let refused = TwoStepSetupSession::generate_recovery(&checked, 10, &conn).await;
    assert!(refused.is_err(), "a new code meanwhile");

    let checked = User::find_by_uuid(&ana.uuid, &conn).await.unwrap();
    fresh = User::find_by_uuid(&ana.uuid, &conn).await.unwrap();
    fresh.end_sessions_now(&conn).await.unwrap();
    assert!(TwoStepSetupSession::generate_recovery(&checked, 10, &conn).await.is_err(), "a new stamp meanwhile");
}

crate::on_each_database!(code_made_again, 4, a_code_made_again_meanwhile_starts_nothing);

/// The mark is read only for someone a rule covers: while it can't be read,
/// someone no rule covers still gets through the new-device check as before
/// (here, a server without email and no device to approve).
async fn the_mark_decides_nothing_for_anyone_else(pool: DbPool) {
    use crate::api::core::keykeeper_new_device::{SignIn, check_sign_in};
    use diesel::prelude::*;
    let server = server(&pool).await;
    let conn = pool.get().await.unwrap();
    let ben = account("ben@example.test", None, &conn).await;
    let (status, body) = with_device_token(&server, &ben, "laptop", None).await;
    assert_eq!(status, 200, "{body}");
    // His sessions ended since, so no device of his can approve.
    let mut ben = User::find_by_uuid(&ben.uuid, &conn).await.unwrap();
    ben.end_sessions_now(&conn).await.unwrap();
    let phone = Device::new(DeviceId::from("phone".to_owned()), ben.uuid.clone(), "phone".to_owned(), 0);
    let rename = async |from: &str, to: &str| {
        let sql = format!("ALTER TABLE {from} RENAME TO {to}");
        conn.run(move |conn| diesel::sql_query(sql).execute(conn)).await.unwrap();
    };
    rename("two_step_setup_marks", "away").await;
    let ip: std::net::IpAddr = [10, 9, 9, 9].into();
    let checked = check_sign_in(
        SignIn {
            user: &ben,
            device: &phone,
            ip: &ip,
            two_step_on: false,
            remembered: None,
            otp: None,
        },
        &conn,
    )
    .await;
    rename("away", "two_step_setup_marks").await;
    assert!(checked.is_ok_and(|token| token.is_some()), "through, as before");
}

crate::on_each_database!(mark_unread, 4, the_mark_decides_nothing_for_anyone_else);

/// The refusal never tells someone to sign in on a device they've used
/// before when no such device would get past the check. Ivy, Acme Dental's
/// only owner, signed in on her laptop with her authenticator app, so it never
/// got a device token. Once she has no method left and nothing marks her, the
/// laptop is refused like any new device, and the refusal says only what's
/// true.
async fn the_refusal_says_only_what_s_true(pool: DbPool) {
    let server = server(&pool).await;
    let conn = pool.get().await.unwrap();
    let ivy = account("ivy@example.test", None, &conn).await;
    let acme = Organization::new("Acme Dental".to_owned(), "billing@example.test", None, None);
    acme.save(&conn).await.unwrap();
    member_of(&ivy, &acme, MembershipType::Owner, &conn).await;
    OrgAdminTwoStep::set(&acme.uuid, TwoStepScope::Admins, &conn).await.unwrap();
    authenticator(&ivy, &conn).await;
    let form = format!(
        "grant_type=password&username=ivy%40example.test&password={}&scope=api%20offline_access&client_id=web&device_identifier=laptop&device_name=firefox&device_type=10&twoFactorProvider=0&twoFactorToken={}",
        PASSWORD.replace('=', "%3D"),
        totp(),
    );
    let answer =
        server.post("/identity/connect/token").header(ContentType::Form).body(form).remote(address()).dispatch().await;
    assert_eq!(answer.status().code, 200);
    assert!(answer.into_json::<Value>().await.unwrap()["TwoFactorToken"].is_null(), "no device token");

    // Her two-step login goes, her sessions end, and nothing marks her.
    let mut ivy = User::find_by_uuid(&ivy.uuid, &conn).await.unwrap();
    TwoFactor::delete_all_by_user(&ivy.uuid, &conn).await.unwrap();
    ivy.end_sessions_now(&conn).await.unwrap();
    SetupMark::end(&ivy.uuid, &conn).await.unwrap();

    let (status, body) = with_device_token(&server, &ivy, "laptop", None).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["message"], NOBODY, "her laptop: {body}");
}

crate::on_each_database!(only_what_s_true, 4, the_refusal_says_only_what_s_true);

/// A way back that would skip the second step, for someone a rule covers,
/// says only what's true for them: Kim, Acme Dental's only owner and only
/// admin, is told nobody's name; her two-step recovery code once she has one,
/// but only where she proved her master password ("I lost my second step"
/// from a sign-in), since the code needs it and isn't a second step of the
/// ways back for a forgotten one; and another owner, once there is one.
async fn can_t_be_skipped_says_only_what_s_true(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let kim = account("kim@example.test", None, &conn).await;
    let acme = Organization::new("Acme Dental".to_owned(), "billing@example.test", None, None);
    acme.save(&conn).await.unwrap();
    member_of(&kim, &acme, MembershipType::Owner, &conn).await;
    OrgAdminTwoStep::set(&acme.uuid, TwoStepScope::Admins, &conn).await.unwrap();
    let names = vec!["Acme Dental".to_owned()];
    let said = async |password_proven: bool| {
        super::cannot_be_skipped_for(&kim.uuid, &names, password_proven, &conn).await.unwrap()
    };
    let start = "Acme Dental requires two-step login, so it can't be skipped.";

    assert_eq!(said(true).await, start);
    assert_eq!(said(false).await, start);
    let mut with_code = User::find_by_uuid(&kim.uuid, &conn).await.unwrap();
    with_code.save_recovery_code(Some(User::two_step_recovery_hash(CODE)), false, &conn).await.unwrap();
    assert_eq!(said(true).await, format!("{start} Use your two-step recovery code."));
    assert_eq!(said(false).await, start, "a forgotten master password: the code needs it");

    let lee = account("lee@example.test", None, &conn).await;
    member_of(&lee, &acme, MembershipType::Owner, &conn).await;
    assert_eq!(
        said(true).await,
        format!("{start} Use your two-step recovery code, or ask an owner of Acme Dental for help.")
    );
    assert_eq!(said(false).await, format!("{start} Ask an owner of Acme Dental for help."));
    with_code.save_recovery_code(None, false, &conn).await.unwrap();
    assert_eq!(said(true).await, format!("{start} Ask an owner of Acme Dental for help."));
}

crate::on_each_database!(cant_be_skipped, 4, can_t_be_skipped_says_only_what_s_true);

/// Someone two-step login for admins covers, with the methods given: an
/// authenticator app (`app`), and a security key (`key`).
async fn covered_with(email: &str, app: bool, key: bool, conn: &DbConn) -> (User, Option<String>) {
    let who = account(email, None, conn).await;
    let acme = Organization::new(format!("Acme {email}"), "billing@example.test", None, None);
    acme.save(conn).await.unwrap();
    member_of(&who, &acme, MembershipType::Owner, conn).await;
    OrgAdminTwoStep::set(&acme.uuid, TwoStepScope::Admins, conn).await.unwrap();
    if app {
        authenticator(&who, conn).await;
    }
    let kept = key.then(|| {
        let key = crate::api::core::two_factor::webauthn::TestKey::new();
        key.kept()
    });
    if let Some(kept) = &kept {
        TwoFactor::new(who.uuid.clone(), TwoFactorType::Webauthn, kept.clone()).save(conn).await.unwrap();
    }
    (User::find_by_uuid(&who.uuid, conn).await.unwrap(), kept)
}

/// Removing the last method that counts, while a two-step rule covers you, is
/// refused, for each kind of method, and it stays; one of two goes. Someone
/// no rule covers removes their last as before, and Strict's tick for only a
/// passkey or security key keeps its own rule and words.
async fn the_last_method_stays(pool: DbPool) {
    use crate::db::models::keykeeper_recovery_steps::KeysRemoved;
    let conn = pool.get().await.unwrap();
    let app = async |user: &User| {
        AccountRecovery::remove_counted_method(&user.uuid, TwoFactorType::Authenticator, None, None, &conn).await
    };
    let keys =
        async |user: &User, read: String| AccountRecovery::remove_webauthn_keys(&user.uuid, read, None, &conn).await;
    let methods = async |user: &User| TwoFactor::find_by_user(&user.uuid, &conn).await.len();

    // The last one, of each kind.
    let (only_app, _) = covered_with("only-app@example.test", true, false, &conn).await;
    assert_eq!(app(&only_app).await.unwrap(), KeysRemoved::LastMethodStays);
    assert_eq!(methods(&only_app).await, 1);
    let (only_key, kept) = covered_with("only-key@example.test", false, true, &conn).await;
    assert_eq!(keys(&only_key, kept.unwrap()).await.unwrap(), KeysRemoved::LastMethodStays);
    assert_eq!(methods(&only_key).await, 1);

    // One of two goes; then the other is the last.
    let (both, kept) = covered_with("both@example.test", true, true, &conn).await;
    assert_eq!(app(&both).await.unwrap(), KeysRemoved::Done);
    assert_eq!(keys(&both, kept.unwrap()).await.unwrap(), KeysRemoved::LastMethodStays);
    assert_eq!(methods(&both).await, 1);
    let (both, kept) = covered_with("both-again@example.test", true, true, &conn).await;
    assert_eq!(keys(&both, kept.unwrap()).await.unwrap(), KeysRemoved::Done);
    assert_eq!(app(&both).await.unwrap(), KeysRemoved::LastMethodStays);

    // Email codes on as well don't count: the authenticator app is still the
    // last method that counts.
    let (with_email, _) = covered_with("with-email@example.test", true, false, &conn).await;
    TwoFactor::new(with_email.uuid.clone(), TwoFactorType::Email, "{}".to_owned()).save(&conn).await.unwrap();
    assert_eq!(app(&with_email).await.unwrap(), KeysRemoved::LastMethodStays);
    assert_eq!(methods(&with_email).await, 2);

    // Someone no rule covers, as before.
    let ben = account("ben@example.test", None, &conn).await;
    authenticator(&ben, &conn).await;
    assert_eq!(app(&ben).await.unwrap(), KeysRemoved::Done);
    assert_eq!(methods(&ben).await, 0);

    // Strict's tick keeps the last key with its own words, covered or not.
    for (email, covered) in [("strict@example.test", false), ("strict-covered@example.test", true)] {
        let (who, _kept) = if covered {
            covered_with(email, false, true, &conn).await
        } else {
            let who = account(email, None, &conn).await;
            let key = crate::api::core::two_factor::webauthn::TestKey::new();
            TwoFactor::new(who.uuid.clone(), TwoFactorType::Webauthn, key.kept()).save(&conn).await.unwrap();
            (who, Some(key.kept()))
        };
        let mut row = AccountRecovery::new(&who.uuid);
        row.strict_passkey_only = true;
        row.save(&conn).await.unwrap();
        let read = TwoFactor::find_by_user_and_type(&who.uuid, TwoFactorType::Webauthn, &conn).await.unwrap().data;
        assert_eq!(keys(&who, read).await.unwrap(), KeysRemoved::LastKeyStays, "{email}");
    }

    // The words, for what stays: a new phone scans the authenticator app's
    // code; nobody with only a security key reads about a phone.
    let said = async |kept| super::last_method_stays(&only_app.uuid, kept, &conn).await.unwrap();
    let start = "Acme only-app@example.test requires two-step login, so this can't be turned off yet.";
    assert_eq!(
        said(super::LastMethod::Authenticator).await,
        format!(
            "{start} Add a passkey or a security key first. New phone? Scan the code above with it. Lost the old one? Sign out, then use your two-step recovery code when you sign in, so the old one stops working."
        )
    );
    assert_eq!(
        said(super::LastMethod::Duo).await,
        format!("{start} Add a passkey, a security key, or an authenticator app first.")
    );
    assert_eq!(
        said(super::LastMethod::Key).await,
        format!("{start} Add another passkey or security key, or an authenticator app, first.")
    );
    assert!(!said(super::LastMethod::Key).await.contains("phone"));
}

crate::on_each_database!(last_method_stays, 4, the_last_method_stays);

/// Two removals at the same moment, of someone's two methods that count while
/// a rule covers them: one goes, and the other is refused as the last.
async fn two_removals_at_once_leave_one(pool: DbPool) {
    use crate::db::models::keykeeper_recovery_steps::KeysRemoved;
    let conn = pool.get().await.unwrap();
    let (both, kept) = covered_with("both@example.test", true, true, &conn).await;
    let kept = kept.unwrap();
    let (held, other) = (pool.get().await.unwrap(), pool.get().await.unwrap());
    let (there, go) = held.pause_at(|sql| sql.starts_with("DELETE FROM twofactor "), false).await;
    let user = both.uuid.clone();
    let first = tokio::spawn(async move {
        AccountRecovery::remove_counted_method(&user, TwoFactorType::Authenticator, None, None, &held).await.unwrap()
    });
    tokio::time::timeout(std::time::Duration::from_secs(60), there).await.unwrap().unwrap();
    let user = both.uuid.clone();
    let second =
        tokio::spawn(async move { AccountRecovery::remove_webauthn_keys(&user, kept, None, &other).await.unwrap() });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    go.send(()).unwrap();
    let outcomes = [first.await.unwrap(), second.await.unwrap()];
    assert!(outcomes.contains(&KeysRemoved::Done) && outcomes.contains(&KeysRemoved::LastMethodStays), "{outcomes:?}");
    assert_eq!(TwoFactor::find_by_user(&both.uuid, &conn).await.len(), 1, "one method stays");
}

crate::on_each_database!(two_removals, 4, two_removals_at_once_leave_one);

// A legacy contact's takeover (DESIGN.md, "Legacy contacts").

/// Device IDs as long as real ones, where a test compares them with what the
/// database keeps: PostgreSQL pads a shorter one.
const LEO_LAPTOP: &str = "5b0c2e4a-7d31-4f68-9a2e-c4b71d08e93f";
const OTHER_BROWSER: &str = "e1a94c37-28b5-4d0f-b6c2-7f3e905a1d84";

/// The account's KDF settings, as a request carries them.
fn kdf_of(user: &User) -> Value {
    json!({
        "kdfType": user.client_kdf_type,
        "iterations": user.client_kdf_iter,
        "memory": user.client_kdf_memory,
        "parallelism": user.client_kdf_parallelism,
    })
}

/// A takeover's body: a new master password for `grantor`, with their own
/// KDF settings.
fn takeover_body(grantor: &User, hash: &str) -> rocket::serde::json::Json<EmergencyAccessPasswordData> {
    let kdf = kdf_of(grantor);
    let salt = grantor.master_password_salt();
    rocket::serde::json::Json(
        serde_json::from_value(json!({
            "authenticationData": {"salt": salt, "kdf": kdf, "masterPasswordAuthenticationHash": hash},
            "unlockData": {"salt": salt, "kdf": kdf, "masterKeyWrappedUserKey": "2.new-key"},
        }))
        .unwrap(),
    )
}

/// `contact` is `grantor`'s legacy contact for takeover, approved.
async fn approved_contact(grantor: &User, contact: &User, conn: &DbConn) -> EmergencyAccess {
    let mut access = EmergencyAccess::new(
        grantor.uuid.clone(),
        contact.email.clone(),
        EmergencyAccessStatus::RecoveryApproved as i32,
        EmergencyAccessType::Takeover as i32,
        1,
    );
    access.grantee_uuid = Some(contact.uuid.clone());
    access.save(conn).await.unwrap();
    access
}

/// The account's methods' types.
pub(in crate::api::core) async fn methods_of(user: &User, conn: &DbConn) -> Vec<i32> {
    TwoFactor::find_by_user(&user.uuid, conn).await.into_iter().map(|t| t.atype).collect()
}

/// How many device tokens the account has for `device`, working or not.
async fn token_rows(user: &User, device: &DeviceId, conn: &DbConn) -> i64 {
    use crate::db::keykeeper_schema::known_device_tokens;
    use diesel::prelude::*;
    let (user, device) = (user.uuid.clone(), device.clone());
    conn.run(move |conn| {
        known_device_tokens::table
            .filter(known_device_tokens::user_uuid.eq(user))
            .filter(known_device_tokens::device_uuid.eq(device))
            .count()
            .get_result(conn)
            .unwrap()
    })
    .await
}

/// A sign-in with `password` from `device`, with the device token when
/// there's one: the status and the body.
async fn with_password(
    server: &Client,
    user: &User,
    password: &str,
    device: &str,
    token: Option<&str>,
) -> (u16, Value) {
    let remembered = token.map(|t| format!("&twoFactorProvider=5&twoFactorToken={t}")).unwrap_or_default();
    let form = format!(
        "grant_type=password&username={}&password={}&scope=api%20offline_access&client_id=web&device_identifier={device}&device_name=firefox&device_type=10{remembered}",
        user.email.replace('@', "%40"),
        password.replace('=', "%3D"),
    );
    let answer =
        server.post("/identity/connect/token").header(ContentType::Form).body(form).remote(address()).dispatch().await;
    let status = answer.status().code;
    (status, answer.into_json::<Value>().await.unwrap_or_default())
}

/// A takeover turns the grantor's two-step login off in the transaction
/// that saves the new master password, so both are saved or neither: a save
/// refused because the account changed since the takeover read it leaves the
/// methods, a failure after the methods went leaves the password and the
/// methods, and a takeover that's saved leaves no method.
async fn a_takeover_s_methods_go_with_its_password(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let ivy = account("ivy@example.test", None, &conn).await;
    authenticator(&ivy, &conn).await;
    let jack = account("jack@example.test", None, &conn).await;

    // Refused: Ivy's account changed after the takeover read it.
    let mut taking = User::find_by_uuid(&ivy.uuid, &conn).await.unwrap();
    let read = Credentials::of(&taking);
    let mut meanwhile = User::find_by_uuid(&ivy.uuid, &conn).await.unwrap();
    meanwhile.set_password(NEW_PASSWORD, Some("2.meanwhile-key".to_owned()), true, None, &conn).await.unwrap();
    meanwhile.save_from(&read, &conn).await.unwrap();
    taking.set_password("taken", Some("2.taken-key".to_owned()), true, None, &conn).await.unwrap();
    let laptop = signed_in(&jack, "jack-laptop", &conn).await.device;
    let refused = taking
        .save_new_master_key_with(&read, Some(CANCELED_BY_PASSWORD_CHANGE), &conn, |user, conn| {
            taken_over_in(user, &laptop, conn)
        })
        .await;
    assert!(refused.is_err(), "a save from an older copy");
    assert_eq!(methods_of(&ivy, &conn).await, [TwoFactorType::Authenticator as i32], "refused: the methods stay");
    assert!(!User::find_by_uuid(&ivy.uuid, &conn).await.unwrap().check_valid_password("taken"));
    assert_eq!(token_rows(&ivy, &laptop.uuid, &conn).await, 0, "refused: no device token");
    assert!(Device::find_by_uuid_and_user(&laptop.uuid, &ivy.uuid, &conn).await.is_none(), "refused: no device");

    // A failure after the methods went, in the same transaction: nothing.
    let mut taking = User::find_by_uuid(&ivy.uuid, &conn).await.unwrap();
    let read = Credentials::of(&taking);
    taking.set_password("taken", Some("2.taken-key".to_owned()), true, None, &conn).await.unwrap();
    let failed = taking
        .save_new_master_key_with(&read, Some(CANCELED_BY_PASSWORD_CHANGE), &conn, |user, conn| {
            taken_over_in(user, &laptop, conn)?;
            Err::<(), _>(diesel::result::Error::RollbackTransaction)
        })
        .await;
    assert!(failed.is_err());
    assert_eq!(methods_of(&ivy, &conn).await, [TwoFactorType::Authenticator as i32], "failed: the methods stay");
    assert!(User::find_by_uuid(&ivy.uuid, &conn).await.unwrap().check_valid_password(NEW_PASSWORD));
    assert_eq!(token_rows(&ivy, &laptop.uuid, &conn).await, 0, "failed: no device token");
    assert!(Device::find_by_uuid_and_user(&laptop.uuid, &ivy.uuid, &conn).await.is_none(), "failed: no device");

    // Saved, through the takeover itself: the new password, and no method.
    // Her organization had given her the master password she had: the
    // contact's new one is nobody's given one, so nobody is asked to choose
    // another (DESIGN.md, "Someone recovered chooses their own").
    let mut row = AccountRecovery::new(&ivy.uuid);
    (row.must_change_password, row.password_given) = (true, true);
    row.save(&conn).await.unwrap();
    let access = approved_contact(&ivy, &jack, &conn).await;
    let ivy = User::find_by_uuid(&ivy.uuid, &conn).await.unwrap();
    password_emergency_access(
        access.uuid.clone(),
        takeover_body(&ivy, "taken"),
        signed_in(&jack, "jack-laptop", &conn).await,
        SignInMethod::master_password(),
        pool.get().await.unwrap(),
    )
    .await
    .unwrap();
    assert!(User::find_by_uuid(&ivy.uuid, &conn).await.unwrap().check_valid_password("taken"));
    assert!(methods_of(&ivy, &conn).await.is_empty(), "saved: no method");
    let row = AccountRecovery::find(&ivy.uuid, &conn).await.unwrap().unwrap();
    assert_eq!((row.must_change_password, row.password_given), (false, false), "not a given password");
    assert!(!AccountRecovery::password_is_given(&ivy.uuid, &conn).await.unwrap());
}

crate::on_each_database!(takeover_together, 4, a_takeover_s_methods_go_with_its_password);

/// The takeover's answer carries a device token for the account, bound to
/// the device the contact's session is on, never to one the request names,
/// and given only with a finished takeover. Kim, the only owner of Lark
/// Dental, which requires two-step login of its admins, has an authenticator
/// app and has signed in on her phone; Leo is her legacy contact.
/// - Refused takeovers give nothing: the wrong KDF settings, and a contact
///   approved for View only.
/// - The finished one answers with the token, and Kim's account lists Leo's
///   laptop, as a device that hasn't finished a sign-in.
/// - From Leo's laptop, with the token, Kim's sign-in gets past the
///   new-device check, to the session that sets up two-step login. Without
///   it, Kim's covered and nobody can approve, so she's refused.
/// - From another device, or for another account, it's no token.
/// - A second call, without a new approval, gives nothing new.
/// - "Deauthorize sessions" ends it.
async fn a_takeover_gives_the_contact_s_device_a_token(pool: DbPool) {
    let server = server(&pool).await;
    let conn = pool.get().await.unwrap();
    let kim = account("kim@example.test", None, &conn).await;
    let lark = Organization::new("Lark Dental".to_owned(), "billing@example.test", None, None);
    lark.save(&conn).await.unwrap();
    member_of(&kim, &lark, MembershipType::Owner, &conn).await;
    OrgAdminTwoStep::set(&lark.uuid, TwoStepScope::Admins, &conn).await.unwrap();
    authenticator(&kim, &conn).await;
    signed_in(&kim, "kim-phone", &conn).await;
    let leo = account("leo@example.test", None, &conn).await;
    let laptop = DeviceId::from(LEO_LAPTOP.to_owned());
    let take_over = async |access: &EmergencyAccess, body| {
        password_emergency_access(
            access.uuid.clone(),
            body,
            signed_in(&leo, LEO_LAPTOP, &conn).await,
            SignInMethod::master_password(),
            pool.get().await.unwrap(),
        )
        .await
    };
    let kim_now = User::find_by_uuid(&kim.uuid, &conn).await.unwrap();

    // Refused: the wrong KDF settings.
    let access = approved_contact(&kim, &leo, &conn).await;
    let salt = kim_now.master_password_salt();
    let other_kdf = json!({"kdfType": 0, "iterations": 600_000});
    let wrong = rocket::serde::json::Json(
        serde_json::from_value(json!({
            "authenticationData": {"salt": salt, "kdf": other_kdf, "masterPasswordAuthenticationHash": "taken"},
            "unlockData": {"salt": salt, "kdf": other_kdf, "masterKeyWrappedUserKey": "2.new-key"},
        }))
        .unwrap(),
    );
    assert!(take_over(&access, wrong).await.is_err(), "the wrong KDF settings");
    // Refused: approved for View only.
    let mut view = approved_contact(&kim, &leo, &conn).await;
    view.atype = EmergencyAccessType::View as i32;
    view.save(&conn).await.unwrap();
    assert!(take_over(&view, takeover_body(&kim_now, "taken")).await.is_err(), "View only");
    assert_eq!(token_rows(&kim, &laptop, &conn).await, 0, "refused: no token");
    assert!(Device::find_by_uuid_and_user(&laptop, &kim.uuid, &conn).await.is_none(), "refused: no device");
    assert_eq!(methods_of(&kim, &conn).await, [TwoFactorType::Authenticator as i32]);

    // Finished, with a device identifier in the body, which is nothing to it.
    let mut named: Value = json!({
        "authenticationData": {"salt": salt, "kdf": kdf_of(&kim_now), "masterPasswordAuthenticationHash": "taken"},
        "unlockData": {"salt": salt, "kdf": kdf_of(&kim_now), "masterKeyWrappedUserKey": "2.new-key"},
    });
    named["deviceIdentifier"] = json!(OTHER_BROWSER);
    let named = rocket::serde::json::Json(serde_json::from_value(named).unwrap());
    let answer = take_over(&access, named).await.unwrap().into_inner();
    let token = answer["TwoFactorToken"].as_str().expect("the takeover's device token").to_owned();
    let listed = Device::find_by_uuid_and_user(&laptop, &kim.uuid, &conn).await.expect("Kim's account lists it");
    assert!(listed.is_new(), "a device that hasn't finished a sign-in");
    assert!(KnownDeviceToken::matches(&kim.uuid, &laptop, &token, &conn).await);
    let other = DeviceId::from(OTHER_BROWSER.to_owned());
    assert_eq!(token_rows(&kim, &other, &conn).await, 0, "nothing for the device the body named");

    // From Leo's laptop, with it: past the check, to set up two-step login.
    // Without "has to set up two-step login", which lets a new device in by
    // email for a while, so only the token gets it past.
    SetupMark::end(&kim.uuid, &conn).await.unwrap();
    setup_session(&with_password(&server, &kim, "taken", LEO_LAPTOP, Some(&token)).await, "Leo's laptop");
    let (status, body) = with_password(&server, &kim, "taken", LEO_LAPTOP, None).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["message"], NOBODY, "without the token: {body}");

    // From another device, or for another account: no token.
    let (status, body) = with_password(&server, &kim, "taken", OTHER_BROWSER, Some(&token)).await;
    assert_eq!(status, 400, "{body}");
    assert!(body["KeykeeperTwoStepSetup"].is_null(), "another device: {body}");
    assert!(!KnownDeviceToken::matches(&kim.uuid, &other, &token, &conn).await);
    assert!(!KnownDeviceToken::matches(&leo.uuid, &laptop, &token, &conn).await, "Leo's own account");
    let mia = account("mia@example.test", None, &conn).await;
    let wren = Organization::new("Wren Dental".to_owned(), "billing@example.test", None, None);
    wren.save(&conn).await.unwrap();
    member_of(&mia, &wren, MembershipType::Owner, &conn).await;
    OrgAdminTwoStep::set(&wren.uuid, TwoStepScope::Admins, &conn).await.unwrap();
    setup_session(&with_password(&server, &mia, PASSWORD, "mia-phone", None).await, "Mia's first sign-in");
    SetupMark::end(&mia.uuid, &conn).await.unwrap();
    let (status, body) = with_password(&server, &mia, PASSWORD, LEO_LAPTOP, Some(&token)).await;
    assert_eq!(status, 400, "{body}");
    assert!(body["KeykeeperTwoStepSetup"].is_null(), "another account: {body}");

    // A second call, without a new approval: nothing new.
    let again = take_over(&access, takeover_body(&kim_now, "taken-again")).await;
    assert_eq!(again.unwrap_err().message(), "Emergency access not valid.");
    assert!(KnownDeviceToken::matches(&kim.uuid, &laptop, &token, &conn).await, "the same token");

    // "Deauthorize sessions": gone.
    let mut kim = User::find_by_uuid(&kim.uuid, &conn).await.unwrap();
    kim.end_sessions_now(&conn).await.unwrap();
    Device::delete_all_by_user(&kim.uuid, &conn).await.unwrap();
    assert!(!KnownDeviceToken::matches(&kim.uuid, &laptop, &token, &conn).await);
    SetupMark::end(&kim.uuid, &conn).await.unwrap();
    let (status, body) = with_password(&server, &kim, "taken", LEO_LAPTOP, Some(&token)).await;
    assert_eq!(status, 400, "{body}");
    assert!(body["KeykeeperTwoStepSetup"].is_null(), "after Deauthorize sessions: {body}");
}

crate::on_each_database!(takeover_token, 4, a_takeover_gives_the_contact_s_device_a_token);

/// A takeover marks the grantor as having to set up two-step login, in its
/// transaction: Nora, the only owner of Pine Dental, which requires it of its
/// admins, then signs in on a device that isn't her contact's, which is let
/// in as for someone no rule covers (here, a server without email, so it goes
/// through), to set it up.
async fn a_takeover_marks_the_grantor(pool: DbPool) {
    let server = server(&pool).await;
    let conn = pool.get().await.unwrap();
    let nora = account("nora@example.test", None, &conn).await;
    let pine = Organization::new("Pine Dental".to_owned(), "billing@example.test", None, None);
    pine.save(&conn).await.unwrap();
    member_of(&nora, &pine, MembershipType::Owner, &conn).await;
    OrgAdminTwoStep::set(&pine.uuid, TwoStepScope::Admins, &conn).await.unwrap();
    authenticator(&nora, &conn).await;
    signed_in(&nora, "nora-phone", &conn).await;
    let otto = account("otto@example.test", None, &conn).await;
    let access = approved_contact(&nora, &otto, &conn).await;
    assert!(!SetupMark::stands(&nora.uuid, &conn).await.unwrap());

    let nora_now = User::find_by_uuid(&nora.uuid, &conn).await.unwrap();
    password_emergency_access(
        access.uuid.clone(),
        takeover_body(&nora_now, "taken"),
        signed_in(&otto, "otto-laptop", &conn).await,
        SignInMethod::master_password(),
        pool.get().await.unwrap(),
    )
    .await
    .unwrap();
    assert!(SetupMark::stands(&nora.uuid, &conn).await.unwrap(), "the takeover marks her");
    setup_session(&with_password(&server, &nora, "taken", "nora-desk", None).await, "another device, by the mark");
}

crate::on_each_database!(takeover_marks, 4, a_takeover_marks_the_grantor);

// Both marks at once (DESIGN.md, "Someone recovered chooses their own", and
// "Has to set up two-step login").

/// The hash of the master password an owner typed for the member.
const GIVEN: &str = "Z2l2ZW4gcGFzc3dvcmQ=";
/// Device IDs as long as real ones (above).
const MIAS_LAPTOP: &str = "3d5e7a90-6c14-4f2b-8b71-c0a94e6d2f58";
const MIAS_PHONE: &str = "8a1f6c1e-2b7d-4c53-9d0e-5f3a7b2c9e14";

/// The whole server, as it starts (main.rs, `with_routes`), on this database.
pub(in crate::api::core) async fn whole_server(pool: &DbPool) -> Client {
    crate::auth::signing_key_for_tests();
    let server = crate::with_routes(rocket::build(), "")
        .manage(pool.clone())
        .manage(std::sync::Arc::clone(&crate::api::WS_USERS))
        .manage(std::sync::Arc::clone(&crate::api::WS_ANONYMOUS_SUBSCRIPTIONS));
    Client::untracked(server).await.unwrap()
}

/// A sign-in with `password`, from the web vault, which asks for a new master
/// password, or from an app that doesn't; with `more` (a second step).
pub(in crate::api::core) async fn app_signs_in(
    server: &Client,
    user: &User,
    password: &str,
    device: &str,
    asks: bool,
    more: &str,
) -> (u16, Value) {
    let asks = if asks {
        "&keykeeperChoosesPassword=1"
    } else {
        ""
    };
    let form = format!(
        "grant_type=password&username={}&password={}&scope=api%20offline_access&client_id=web&device_identifier={device}&device_name=firefox&device_type=10{asks}{more}",
        user.email.replace('@', "%40"),
        password.replace('=', "%3D"),
    );
    let answer =
        server.post("/identity/connect/token").header(ContentType::Form).body(form).remote(address()).dispatch().await;
    let status = answer.status().code;
    (status, answer.into_json::<Value>().await.unwrap_or_default())
}

/// A new authenticator key's code `offset` seconds from now.
fn code_at(key: &str, offset: i64) -> String {
    let at = u64::try_from(chrono::Utc::now().timestamp() + offset).unwrap();
    totp_lite::totp_custom::<totp_lite::Sha1>(30, 6, &BASE32.decode(key.to_uppercase().as_bytes()).unwrap(), at)
}

/// A request with a session's access token: the status and the body.
pub(in crate::api::core) async fn with_session(
    server: &Client,
    method: rocket::http::Method,
    path: &str,
    access: &str,
    body: Option<Value>,
) -> (u16, Value) {
    let mut request = server
        .req(method, path.to_owned())
        .header(Header::new("Authorization", format!("Bearer {access}")))
        .remote(address());
    if let Some(body) = body {
        request = request.header(ContentType::JSON).body(body.to_string());
    }
    let answer = request.dispatch().await;
    let status = answer.status().code;
    let text = answer.into_string().await.unwrap_or_default();
    (status, serde_json::from_str(&text).unwrap_or(Value::String(text)))
}

/// An owner's "Recover account" with a new master password and a two-step
/// reset at once, for a member a rule covers: she sets up two-step login first,
/// then chooses her own master password, then her vault opens. An app that
/// doesn't ask for a new master password is told to use the web vault, before
/// and after she's set it up, never that a code is wrong.
/// Mia is a member of Acme Dental, which requires two-step login of everyone
/// and has account recovery on; she has an authenticator app and something in
/// her vault, and Olivia, its owner, recovers her account.
async fn recovered_with_both_marks(pool: DbPool) {
    use crate::{
        db::models::{Cipher, Credentials, OrgPolicy, OrgPolicyType, RecoveryAllowed, SignedIn, TwoStepReset},
        keykeeper_hybrid::stand_in,
    };
    use rocket::http::Method;
    let conn = pool.get().await.unwrap();
    let server = whole_server(&pool).await;
    let mut acme = Organization::new("Acme Dental".to_owned(), "billing@example.test", None, None);
    acme.keykeeper_kem_public_key = Some(stand_in::public_key("acme"));
    acme.save(&conn).await.unwrap();
    OrgPolicy::new(acme.uuid.clone(), OrgPolicyType::ResetPassword, true, "{}".to_owned()).save(&conn).await.unwrap();
    let olivia = account("olivia@example.test", None, &conn).await;
    let owner = member_of(&olivia, &acme, MembershipType::Owner, &conn).await;
    let mia = account("mia@example.test", None, &conn).await;
    let mut member = member_of(&mia, &acme, MembershipType::User, &conn).await;
    let key = stand_in::recovery_wrap(&stand_in::public_key("acme"));
    member.reset_password_key = Some(key.clone());
    member.save_signed_in(&SignedIn::of(&mia), &conn).await.unwrap();
    OrgAdminTwoStep::set(&acme.uuid, TwoStepScope::Everyone, &conn).await.unwrap();
    authenticator(&mia, &conn).await;
    let mut login = Cipher::new(1, "2.a login of hers".to_owned());
    login.user_uuid = Some(mia.uuid.clone());
    login.data = "{}".to_owned();
    login.save(&conn).await.unwrap();
    // Her laptop, signed in with her authenticator app.
    let first = app_signs_in(
        &server,
        &mia,
        PASSWORD,
        MIAS_LAPTOP,
        true,
        &format!("&twoFactorProvider=0&twoFactorToken={}", totp()),
    )
    .await;
    assert_eq!(first.0, 200, "{}", first.1);

    // Olivia: a new master password and two-step login reset, in one save.
    let mut user = User::find_by_uuid(&mia.uuid, &conn).await.unwrap();
    let read = Credentials::of(&user);
    user.set_password(GIVEN, Some("2.recovered-key".to_owned()), true, None, &conn).await.unwrap();
    let allowed = RecoveryAllowed {
        member: member.uuid.clone(),
        member_type: member.atype,
        org: acme.uuid.clone(),
        key,
        admin: owner.uuid.clone(),
        admin_type: owner.atype,
    };
    user.save_recovered(
        &read,
        Some(CANCELED_BY_PASSWORD_CHANGE),
        allowed,
        Some(TwoStepReset {
            email: None,
        }),
        &conn,
    )
    .await
    .unwrap();
    assert!(AccountRecovery::password_is_given(&mia.uuid, &conn).await.unwrap(), "the first mark");
    assert!(SetupMark::stands(&mia.uuid, &conn).await.unwrap(), "the second mark");
    assert!(methods_of(&mia, &conn).await.is_empty());

    // An app that doesn't ask for a new master password: the web vault, in
    // words, and no session to set up two-step login.
    let older = app_signs_in(&server, &mia, GIVEN, MIAS_PHONE, false, "").await;
    assert_eq!(older.0, 400, "{}", older.1);
    assert_eq!(older.1["KeykeeperChoosePassword"], true, "{}", older.1);
    assert!(older.1["KeykeeperTwoStepSetup"].is_null(), "{}", older.1);
    assert!(!older.1.to_string().contains("code didn't work"), "{}", older.1);

    // The web vault, on her laptop: first a session to set up two-step login.
    let session = setup_session(&app_signs_in(&server, &mia, GIVEN, MIAS_LAPTOP, true, "").await, "the web vault");
    let (status, got) = setup(&server, &session, "get-authenticator", json!({ "masterPasswordHash": GIVEN })).await;
    assert_eq!(status, 200, "{got}");
    let new_key = got["authenticator"]["key"].as_str().unwrap().to_owned();
    let body = json!({
        "key": new_key,
        "token": code_at(&new_key, -30),
        "userVerificationToken": got["userVerificationToken"],
    });
    let (status, saved) = setup(&server, &session, "authenticator", body).await;
    assert_eq!(status, 200, "set up between the two marks: {saved}");

    // The app that doesn't ask, now with her new method: still the web vault,
    // not a wrong code.
    let older = app_signs_in(
        &server,
        &mia,
        GIVEN,
        MIAS_PHONE,
        false,
        &format!("&twoFactorProvider=0&twoFactorToken={}", code_at(&new_key, 0)),
    )
    .await;
    assert_eq!((older.0, &older.1["KeykeeperChoosePassword"]), (400, &json!(true)), "{}", older.1);

    // Then she signs in with it, and chooses her own master password.
    let signed_in = app_signs_in(
        &server,
        &mia,
        GIVEN,
        MIAS_LAPTOP,
        true,
        &format!("&twoFactorProvider=0&twoFactorToken={}", code_at(&new_key, 0)),
    )
    .await;
    assert_eq!(signed_in.0, 200, "{}", signed_in.1);
    assert_eq!(signed_in.1["ForcePasswordReset"], true);
    let access = signed_in.1["access_token"].as_str().unwrap().to_owned();
    let kdf = kdf_of(&User::find_by_uuid(&mia.uuid, &conn).await.unwrap());
    let choose = json!({
        "masterPasswordHash": GIVEN,
        "authenticationData": { "kdf": kdf, "masterPasswordAuthenticationHash": NEW_PASSWORD, "salt": mia.email },
        "unlockData": { "kdf": kdf, "masterKeyWrappedUserKey": "2.her-own-key", "salt": mia.email },
    });
    let (status, chose) = with_session(&server, Method::Post, "/api/accounts/password", &access, Some(choose)).await;
    assert_eq!(status, 200, "{chose}");
    assert!(!AccountRecovery::password_is_given(&mia.uuid, &conn).await.unwrap());

    // Her vault, with her own master password and her new method.
    let own = app_signs_in(
        &server,
        &mia,
        NEW_PASSWORD,
        MIAS_LAPTOP,
        true,
        &format!("&twoFactorProvider=0&twoFactorToken={}", code_at(&new_key, 30)),
    )
    .await;
    assert_eq!(own.0, 200, "{}", own.1);
    assert_eq!(own.1["ForcePasswordReset"], false);
    let (status, sync) =
        with_session(&server, Method::Get, "/api/sync", own.1["access_token"].as_str().unwrap(), None).await;
    assert_eq!(status, 200, "{sync}");
    assert_eq!(sync["ciphers"][0]["name"].as_str(), Some("2.a login of hers"), "{sync}");
}

crate::on_each_database!(both_marks, 6, recovered_with_both_marks);
