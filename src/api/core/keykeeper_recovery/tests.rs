//! Getting back in through its grants, routes, and hooks, on a real database.
//! A unit test's server sends no email (R5), so the steps that take a code by
//! email are tested on the model's own functions here, and through the token
//! endpoint in the meta repo's end-to-end tests. Login limits aren't tested,
//! nor the recovery grants' (the owner's rule); each call comes from an
//! address of its own, so they never come into it. Where a test is of a server
//! that sends email, it says so (`SENDS_EMAIL`); the emails themselves can't
//! be sent, and are the end-to-end tests' too.

use std::sync::atomic::{AtomicU32, Ordering};

use chrono::{NaiveDateTime, TimeDelta, Utc};
use data_encoding::{BASE32, BASE64};
use diesel::prelude::*;
use ring::{
    digest,
    rand::SystemRandom,
    signature::{ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
};
use rocket::serde::json::Json;
use serde_json::Value;

use super::{
    clock,
    deleting::put_only_owner_of,
    finishing::{FinishData, NewKdf, finish_with},
    grants::{StatusData, status},
    notices::{LinkData, cancel_by_email, cancel_by_email_about, sign_out_by_email},
    settings::{CheckUpData, StrictPolicy, check_up, policy_of},
    *,
};
use crate::{
    api::{
        JsonResult,
        core::{
            keykeeper_two_step::way_back_tests::{app_signs_in, methods_of, server},
            two_factor::email::EmailTokenData,
        },
        identity_master_password_policy,
    },
    auth::ClientIp,
    db::{
        DbPool,
        keykeeper_schema::{keykeeper_recovery_requests, keykeeper_sign_in_history},
        models::{
            AuthRequest, KnownDeviceToken, Membership, MembershipStatus, MembershipType, OrgAdminTwoStep, OrgPolicy,
            OrgPolicyType, Organization, SignedIn, TwoStepScope,
            keykeeper_recovery::{
                CANCELED_BY_EMAIL_LINK, CANCELED_BY_NO_EMAIL, RecoverySession, RequestSecondStep, StateChange,
                StateChanged, WaitChange, WaitHours, Waits,
            },
            keykeeper_recovery_sign_ins::{DeviceSession, NotMeToken, SignInHow, SignInRecord},
            keykeeper_recovery_steps::{
                CodeEntered, CodeReleased, EmailAsked, Finish, Finished, NotMade, RELEASED_DAYS, REMINDER_HOURS,
                UNCLAIMED_DAYS, at_key_change,
            },
        },
        schema::{twofactor, users},
        write_locked,
    },
};

tokio::task_local! {
    /// Whether the server of the test that runs sends email (`sends_email`).
    pub static SENDS_EMAIL: bool;
    /// Whether its mail service takes what's handed to it
    /// (`notices::deliver`); left out, it's this test's server's, which has
    /// none to send with.
    pub static MAIL_WORKS: bool;
    /// A request the test cancels from the email while its finish is being
    /// told (`notices::finishing`).
    static CANCEL_WHILE_FINISHING: String;
    /// What happens elsewhere while a request's start is being told
    /// (`notices::started`).
    pub static WHILE_STARTING: WhileStarting;
    /// What runs after a finish is saved fails, as an organization's notice
    /// may when the mail service refuses it (`after_the_save`).
    static FAILS_AFTER_THE_SAVE: bool;
    /// What another request does, on a connection of its own, while a
    /// finish's notice goes out (`while_finishing`), or between a release's
    /// check and its save (`while_releasing`).
    pub(super) static ELSEWHERE: Elsewhere;
}

/// Another request's work, which a test has run at one moment of a step.
pub(super) type Elsewhere =
    std::sync::Arc<dyn Fn() -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// `work`, as another request's (`ELSEWHERE`).
pub(super) fn elsewhere<F: Future<Output = ()> + Send + 'static>(
    work: impl Fn() -> F + Send + Sync + 'static,
) -> Elsewhere {
    std::sync::Arc::new(move || Box::pin(work()))
}

/// Runs what the test has another request do between a release's check of
/// two-step login's rule and its save (`ELSEWHERE`).
pub async fn while_releasing() {
    if let Ok(work) = ELSEWHERE.try_with(std::sync::Arc::clone) {
        work().await;
    }
}

/// What runs after a finish is saved, failing if the test asked
/// (`FAILS_AFTER_THE_SAVE`).
pub fn after_the_save(done: EmptyResult) -> EmptyResult {
    if FAILS_AFTER_THE_SAVE.try_with(|fails| *fails).unwrap_or(false) {
        err!("SMTP client error: the mail service refused it")
    }
    done
}

/// What a test has happen while a request's start is being told.
#[derive(Clone, Copy)]
pub enum WhileStarting {
    /// The scheduled job runs, this long after now, as the server's own job
    /// may.
    Clock(TimeDelta),
    /// Another device ends every session of the account ("Deauthorize
    /// sessions").
    EndSessions,
}

/// What a test's server handed to the mail service, by address.
static SENT: std::sync::Mutex<Vec<(String, String)>> = std::sync::Mutex::new(Vec::new());

pub fn keep_sent(address: &str, notice: &RecoveryNotice<'_>) {
    SENT.lock().unwrap().push((address.to_owned(), format!("{notice:?}")));
}

/// The notices sent to `address`, each as its kind and fields.
pub(in crate::api::core) fn sent(address: &str) -> Vec<String> {
    SENT.lock().unwrap().iter().filter(|(to, _)| to == address).map(|(_, notice)| notice.clone()).collect()
}

/// Cancels the request the test named, as if from the email, while its
/// finish is being told.
pub async fn while_finishing(request: &str, conn: &DbConn) {
    if CANCEL_WHILE_FINISHING.try_with(|id| id == request).unwrap_or(false) {
        let cancel = StateChange::Cancel {
            by: CANCELED_BY_EMAIL_LINK.to_owned(),
        };
        RecoveryRequest::change_state(request, cancel, Utc::now().naive_utc(), conn).await.unwrap();
    }
    if let Ok(work) = ELSEWHERE.try_with(std::sync::Arc::clone) {
        work().await;
    }
}

/// Has what the test asked for happen while `user`'s request's start is
/// being told (`WHILE_STARTING`).
pub async fn while_starting(user: &User, conn: &DbConn) {
    match WHILE_STARTING.try_with(|what| *what) {
        Ok(WhileStarting::Clock(later)) => Box::pin(clock::run(Utc::now().naive_utc() + later, conn)).await,
        Ok(WhileStarting::EndSessions) => fresh(user, conn).await.end_sessions_now(conn).await.unwrap(),
        Err(_) => {}
    }
}

pub(in crate::api::core) const VECTORS: &str =
    include_str!("../../../keykeeper_recovery/vectors/recovery-code-v1.json");
pub(in crate::api::core) const PASSWORD: &str = "cGFzc3dvcmQ=";
pub(in crate::api::core) const NEW_PASSWORD: &str = "bmV3IHBhc3N3b3Jk";
const SECRET: &str = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";

/// One of the vectors' recovery codes: its proof, the proof's hash, and the
/// wrap.
pub(in crate::api::core) fn code(n: usize) -> (String, String, String) {
    let v: Value = serde_json::from_str(VECTORS).unwrap();
    let code = &v["codes"][n];
    let text = |name: &str| code[name].as_str().unwrap().to_owned();
    (text("proof"), text("proofHash"), text("wrap"))
}

/// An address nobody else calls from, on a network of its own.
pub(in crate::api::core) fn ip() -> ClientIp {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let [_, a, b, c] = (n << 8 | 7).to_be_bytes();
    ClientIp {
        ip: std::net::Ipv4Addr::new(10, a, b, c).into(),
    }
}

/// A user key's signing key, as a device derives it: here a random one.
pub(in crate::api::core) struct Signer(EcdsaKeyPair);

impl Signer {
    pub(in crate::api::core) fn new() -> Self {
        let random = SystemRandom::new();
        let made = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &random).unwrap();
        Self(EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, made.as_ref(), &random).unwrap())
    }

    pub(in crate::api::core) fn public_key(&self) -> String {
        BASE64.encode(self.0.public_key().as_ref())
    }

    /// The message put together here on its own, from the design.
    pub(in crate::api::core) fn sign(&self, purpose: &str, user: &UserId, challenge: &str, hash: &[u8]) -> String {
        let mut message = format!("passbundle user key proof v1\0{purpose}\0{user}\0").into_bytes();
        message.extend(BASE64.decode(challenge.as_bytes()).unwrap());
        message.extend(hash);
        BASE64.encode(self.0.sign(&SystemRandom::new(), &message).unwrap().as_ref())
    }

    fn register(&self, user: &UserId, challenge: &str) -> String {
        let hash = digest::digest(&digest::SHA256, self.0.public_key().as_ref());
        self.sign("register", user, challenge, hash.as_ref())
    }
}

/// An account with a master password, and, with `signer`, its signing key
/// registered and the vectors' first recovery code.
pub(in crate::api::core) async fn account(email: &str, signer: Option<&Signer>, conn: &DbConn) -> User {
    let mut user = User::new(email, None);
    // Fewer of the server's own rounds than its default, to keep these quick.
    user.password_iterations = 1_000;
    user.set_password(PASSWORD, Some("2.old-key".to_owned()), false, None, conn).await.unwrap();
    user.private_key = Some("2.private-key".to_owned());
    user.create(conn).await.unwrap();
    if let Some(signer) = signer {
        let mut row = AccountRecovery::new(&user.uuid);
        row.signing_key = Some(signer.public_key());
        row.save(conn).await.unwrap();
        let (_, hash, wrap) = code(0);
        RecoveryCode::new(&user.uuid, &hash, &wrap, Utc::now().naive_utc()).unwrap().save(conn).await.unwrap();
    }
    user
}

pub(in crate::api::core) async fn authenticator(user: &User, conn: &DbConn) {
    TwoFactor::new(user.uuid.clone(), TwoFactorType::Authenticator, SECRET.to_owned()).save(conn).await.unwrap();
}

/// The authenticator app's code now.
pub(in crate::api::core) fn totp() -> String {
    let now = u64::try_from(Utc::now().timestamp()).unwrap();
    totp_lite::totp_custom::<totp_lite::Sha1>(30, 6, &BASE32.decode(SECRET.as_bytes()).unwrap(), now)
}

pub(in crate::api::core) async fn signed_in(user: &User, device: &str, conn: &DbConn) -> Headers {
    let id = DeviceId::from(device.to_owned());
    let device = if let Some(device) = Device::find_by_uuid_and_user(&id, &user.uuid, conn).await {
        device
    } else {
        let mut device = Device::new(id, user.uuid.clone(), "firefox".to_owned(), 10);
        device.save(true, conn).await.unwrap();
        DeviceSession::keep(&device, conn).await;
        device
    };
    Headers {
        host: "https://127.0.0.1".to_owned(),
        device,
        user: User::find_by_uuid(&user.uuid, conn).await.unwrap(),
        ip: ip(),
    }
}

pub(in crate::api::core) fn fields<'a>(device: &'a DeviceId, email: &'a str, proof: &'a str) -> GrantFields<'a> {
    GrantFields {
        username: Some(email),
        device_identifier: Some(device),
        device_type: Some("10"),
        device_name: Some("firefox"),
        two_factor_provider: None,
        two_factor_token: None,
        proof: Some(proof),
        request_key: None,
        commitment: None,
        request_id: None,
        request_token: None,
        email_code: None,
        lost_second_step: None,
    }
}

/// A refusal as it's sent: its status, and its body.
pub(in crate::api::core) fn refused(answer: JsonResult) -> (u16, Value) {
    let error = answer.map(|body| body.into_inner()).expect_err("refused");
    (error.status_code(), serde_json::from_str(&error.to_string()).unwrap())
}

pub(in crate::api::core) fn message(answer: JsonResult) -> String {
    let (_, body) = refused(answer);
    body["message"].as_str().or(body["error_description"].as_str()).unwrap().to_owned()
}

/// The recovery stage a 400 carries.
fn stage_of(answer: JsonResult) -> Value {
    let (status, body) = refused(answer);
    assert_eq!((status, body["error"].as_str()), (400, Some("invalid_grant")), "{body}");
    body["KeykeeperRecovery"].clone()
}

async fn request(id: &Value, conn: &DbConn) -> RecoveryRequest {
    RecoveryRequest::find(id.as_str().unwrap(), conn).await.unwrap().expect("the request")
}

/// As if the request's wait had ended a minute ago.
pub(in crate::api::core) async fn end_wait(id: &str, conn: &DbConn) {
    let (id, ended) = (id.to_owned(), Utc::now().naive_utc() - TimeDelta::minutes(1));
    conn.run(move |conn| {
        diesel::update(keykeeper_recovery_requests::table.filter(keykeeper_recovery_requests::uuid.eq(id)))
            .set(keykeeper_recovery_requests::ends_at.eq(Some(ended)))
            .execute(conn)
    })
    .await
    .unwrap();
}

/// A request of `kind` whose wait started, straight into the database.
pub(in crate::api::core) async fn waiting(
    user: &User,
    kind: RequestKind,
    device: Option<&Device>,
    conn: &DbConn,
) -> RecoveryRequest {
    let now = Utc::now().naive_utc();
    let mut request = RecoveryRequest::new(&user.uuid, kind, RequestState::Email, device, "203.0.113.7", now);
    request.set_second_step(RequestSecondStep::NoTwoStep);
    request.insert(conn).await.unwrap();
    let start = StateChange::Start {
        taken: Waits::default().taken(now),
    };
    match RecoveryRequest::change_state(&request.uuid, start, now, conn).await.unwrap() {
        StateChanged::Changed(request) => request,
        other => panic!("its wait didn't start: {other:?}"),
    }
}

pub(in crate::api::core) async fn state(request: &RecoveryRequest, conn: &DbConn) -> Option<RequestState> {
    RecoveryRequest::find(&request.uuid, conn).await.unwrap().and_then(|r| r.state())
}

pub(in crate::api::core) async fn fresh(user: &User, conn: &DbConn) -> User {
    User::find_by_uuid(&user.uuid, conn).await.expect("the account")
}

// ---------------------------------------------------------------------------
// The recovery code's grant.

/// An email with no account, an account without a code, a wrong code, a proof
/// that isn't one, and an account set to Strict get the same answer, whole,
/// and nothing is kept.
async fn a_stranger_learns_nothing(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let ana = account("ana@example.test", Some(&signer), &conn).await;
    account("ben@example.test", None, &conn).await;
    let strict = account("strict@example.test", Some(&signer), &conn).await;
    let mut row = AccountRecovery::find(&strict.uuid, &conn).await.unwrap().unwrap();
    row.strict = true;
    row.save(&conn).await.unwrap();

    let device = DeviceId::from("new".to_owned());
    let (right, hash, _) = code(0);
    let (wrong, ..) = code(1);
    let mut answers = Vec::new();
    for (email, proof) in [
        ("nobody@example.test", &right),
        ("ben@example.test", &right),
        ("ana@example.test", &wrong),
        ("ana@example.test", &hash),
        ("ana@example.test", &"not a proof".to_owned()),
        ("strict@example.test", &right),
    ] {
        answers.push(refused(code_grant(&fields(&device, email, proof), &ip(), &conn).await));
        // "I lost my second step too" tells no more.
        let lost = GrantFields {
            lost_second_step: Some("start"),
            ..fields(&device, email, proof)
        };
        answers.push(refused(code_grant(&lost, &ip(), &conn).await));
    }
    assert_eq!(answers[0].1["message"], NOT_RIGHT);
    assert_eq!(answers[0].0, 400);
    assert!(answers.iter().all(|answer| *answer == answers[0]), "{answers:?}");
    for user in [&ana, &strict] {
        assert!(RecoveryRequest::find_by_user(&user.uuid, &conn).await.unwrap().is_empty());
    }
    // An id that names no request, and another's, the same.
    let gone = GrantFields {
        request_id: Some("not-a-request"),
        request_token: Some("not-a-token"),
        ..fields(&device, "ana@example.test", &right)
    };
    assert_eq!(message(code_grant(&gone, &ip(), &conn).await), ENDED);
}

crate::on_each_database!(stranger, 1, a_stranger_learns_nothing);

/// An account with no signing key is refused where it starts, once the code
/// checks out (L-b).
async fn a_code_needs_a_signing_key(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let user = account("ana@example.test", None, &conn).await;
    let (proof, hash, wrap) = code(0);
    RecoveryCode::new(&user.uuid, &hash, &wrap, Utc::now().naive_utc()).unwrap().save(&conn).await.unwrap();
    let device = DeviceId::from("new".to_owned());
    let answer = code_grant(&fields(&device, "ana@example.test", &proof), &ip(), &conn).await;
    assert_eq!(message(answer), NO_SIGNING_KEY);
    let (wrong, ..) = code(1);
    let answer = code_grant(&fields(&device, "ana@example.test", &wrong), &ip(), &conn).await;
    assert_eq!(message(answer), NOT_RIGHT, "only someone with the code is told");
}

crate::on_each_database!(needs_signing_key, 1, a_code_needs_a_signing_key);

/// The whole way back with a code, on a server that sends no email: the wait,
/// the release only to the device that asked with its token and the code, the
/// wrap once, a fresh session with nothing else, and a finish that takes the
/// user key's signature over these values, after which the old password, the
/// old code, and every other session and request are gone.
async fn the_way_back_with_a_code(pool: DbPool) {
    crate::auth::signing_key_for_tests();
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let ana = account("ana@example.test", Some(&signer), &conn).await;
    let laptop = signed_in(&ana, "laptop", &conn).await;
    let other = waiting(&ana, RequestKind::Code, Some(&laptop.device), &conn).await;
    let (proof, _, wrap) = code(0);
    let device = DeviceId::from("new".to_owned());

    let begun = stage_of(code_grant(&fields(&device, " Ana@example.test ", &proof), &ip(), &conn).await);
    assert_eq!(begun["stage"], "waiting");
    let (id, token) = (begun["id"].as_str().unwrap(), begun["token"].as_str().unwrap());
    let kept = request(&begun["id"], &conn).await;
    assert_eq!(kept.ends_at.unwrap() - kept.started_at.unwrap(), TimeDelta::hours(72));
    assert_eq!(kept.second_step(), Some(RequestSecondStep::NoTwoStep));
    assert!(kept.token_hash.as_deref() != Some(token) && kept.token_matches(token), "only its hash is kept");
    assert!(Device::find_by_uuid_and_user(&device, &ana.uuid, &conn).await.is_none(), "not one of her devices yet");

    let again = |proof, token| GrantFields {
        request_id: Some(id),
        request_token: Some(token),
        ..fields(&device, "ana@example.test", proof)
    };
    let early = stage_of(code_grant(&again(&proof, token), &ip(), &conn).await);
    assert_eq!((&early["stage"], &early["endsAt"]), (&begun["stage"], &begun["endsAt"]));
    assert!(early.get("token").is_none());
    end_wait(id, &conn).await;

    // Another device, another type, another token, and another code: nothing
    // is released.
    let elsewhere = DeviceId::from("elsewhere".to_owned());
    let (wrong, ..) = code(1);
    for (who, answer) in [
        (
            "another device",
            GrantFields {
                device_identifier: Some(&elsewhere),
                ..again(&proof, token)
            },
        ),
        (
            "another type",
            GrantFields {
                device_type: Some("9"),
                ..again(&proof, token)
            },
        ),
        ("another token", again(&proof, "not-the-token")),
        ("another code", again(&wrong, token)),
    ] {
        let said = message(code_grant(&answer, &ip(), &conn).await);
        assert_eq!(
            said,
            if who == "another code" {
                NOT_RIGHT
            } else {
                ENDED
            },
            "{who}"
        );
        assert_eq!(state(&kept, &conn).await, Some(RequestState::Waiting), "{who}");
    }

    let released = code_grant(&again(&proof, token), &ip(), &conn).await.unwrap().into_inner();
    assert_eq!(released["KeykeeperRecovery"]["kind"], "code");
    assert_eq!(released["KeykeeperRecovery"]["wrap"], wrap);
    assert_eq!(released["PrivateKey"], "2.private-key");
    assert_eq!(released["UserId"], json!(ana.uuid));
    for never in ["Key", "access_token", "refresh_token"] {
        assert!(released.get(never).is_none(), "{never}");
    }
    assert!(!released.to_string().contains("2.old-key"), "never the user key under the master key");

    // Again: a fresh session and its challenge, and nothing else. The last
    // one ended.
    let first = released["KeykeeperRecoverySession"].as_str().unwrap().to_owned();
    let answer = code_grant(&again(&proof, token), &ip(), &conn).await.unwrap().into_inner();
    let mut names: Vec<&String> = answer.as_object().unwrap().keys().collect();
    names.sort();
    assert_eq!(names, ["KeykeeperRecovery", "KeykeeperRecoverySession", "MasterPasswordPolicy", "expires_in"]);
    assert_eq!(answer["KeykeeperRecovery"].as_object().unwrap().len(), 2);
    assert_eq!(answer["KeykeeperRecovery"]["kind"], "session");
    let session = answer["KeykeeperRecoverySession"].as_str().unwrap().to_owned();
    let challenge = answer["KeykeeperRecovery"]["challenge"].as_str().unwrap().to_owned();
    assert_ne!(answer["KeykeeperRecovery"]["challenge"], released["KeykeeperRecovery"]["challenge"]);

    // Finishing: refused without the right signature, and with nothing saved.
    let good = finish_data(&signer, &ana.uuid, id, &challenge, 1);
    let before = conn.every_row().await;
    let stranger = Signer::new();
    let mut other_password = finish_data(&signer, &ana.uuid, id, &challenge, 1);
    other_password.master_password_hash = "b3RoZXI=".to_owned();
    let mut weak = finish_data(&signer, &ana.uuid, id, &challenge, 1);
    weak.kdf.iterations = 599_999;
    for (what, token, data, status) in [
        ("another user key", &session, finish_data(&stranger, &ana.uuid, id, &challenge, 1), 400),
        ("other values", &session, other_password, 400),
        ("the used code again", &session, finish_data(&signer, &ana.uuid, id, &challenge, 0), 400),
        ("a weak KDF", &session, weak, 400),
        ("the session that ended", &first, finish_data(&signer, &ana.uuid, id, &challenge, 1), 401),
        ("no such session", &"nothing".to_owned(), finish_data(&signer, &ana.uuid, id, &challenge, 1), 401),
    ] {
        let (answered, body) = refused(finish_with(token, &data, &ip(), &conn).await);
        assert_eq!(answered, status, "{what}: {body}");
        assert_eq!(conn.every_row().await, before, "{what} changed something");
    }

    let stamp = fresh(&ana, &conn).await.security_stamp;
    let before = other_ways_in(&ana, &laptop.device, &conn).await;
    let done = finish_with(&session, &good, &ip(), &conn).await.unwrap().into_inner();
    before.are_over(&conn).await;
    assert!(done["access_token"].is_string() && done["refresh_token"].is_string());
    assert_eq!(done["Key"], good.key);
    assert_eq!(done["KeykeeperRecovered"]["Id"], id);
    let saved = fresh(&ana, &conn).await;
    assert!(saved.check_valid_password(NEW_PASSWORD) && !saved.check_valid_password(PASSWORD));
    assert_eq!((saved.akey.as_str(), saved.client_kdf_type, saved.client_kdf_iter), (good.key.as_str(), 1, 6));
    assert_ne!(saved.security_stamp, stamp, "every other session ended");
    let known = Device::find_by_uuid_and_user(&laptop.device.uuid, &ana.uuid, &conn).await.unwrap();
    assert_ne!(known.refresh_token, laptop.device.refresh_token);
    let claims = crate::auth::decode_login(done["access_token"].as_str().unwrap()).unwrap();
    assert_eq!((claims.sstamp, claims.device), (saved.security_stamp, device.clone()));
    let code_now = RecoveryCode::find(&ana.uuid, &conn).await.unwrap().unwrap();
    assert!(code_now.proof_matches(&wrong) && !code_now.proof_matches(&proof));
    assert_eq!(state(&kept, &conn).await, Some(RequestState::Done));
    // A signed-in device may answer it with "This wasn't me", until the
    // account's sessions end again.
    assert!(RecoveryRequest::find(&kept.uuid, &conn).await.unwrap().unwrap().not_me_open);
    assert_eq!(done["KeykeeperRecovered"]["MayAnswer"], true);
    assert_eq!(state(&other, &conn).await, Some(RequestState::Canceled), "a new master password cancels the rest");
    let history = SignInRecord::find_by_user(&ana.uuid, &conn).await.unwrap();
    assert!(history.iter().any(|s| s.device_uuid == device && SignInHow::parse(&s.how) == Some(SignInHow::Recovery)));

    // Once.
    assert_eq!(refused(finish_with(&session, &good, &ip(), &conn).await).0, 401);
    assert_eq!(message(code_grant(&again(&proof, token), &ip(), &conn).await), ENDED);
}

crate::on_each_database!(way_back, 1, the_way_back_with_a_code);

/// A recovery code's request of `user`'s, from its start to its release on a
/// new device once its wait has ended: the release's answer, and a fresh
/// session's after it.
async fn release_answers(user: &User, conn: &DbConn) -> (Value, Value) {
    let device = DeviceId::from("new".to_owned());
    let (proof, ..) = code(0);
    let begun = stage_of(code_grant(&fields(&device, &user.email, &proof), &ip(), conn).await);
    let (id, token) = (begun["id"].as_str().unwrap(), begun["token"].as_str().unwrap());
    end_wait(id, conn).await;
    let back = GrantFields {
        request_id: Some(id),
        request_token: Some(token),
        ..fields(&device, &user.email, &proof)
    };
    let opened = code_grant(&back, &ip(), conn).await.unwrap().into_inner();
    let again = code_grant(&back, &ip(), conn).await.unwrap().into_inner();
    assert_eq!(again["KeykeeperRecovery"]["kind"], "session");
    (opened, again)
}

/// A new master password at the end of a recovery has to meet the master
/// password policy of the person's organizations, which the device that sets
/// it can't read: it isn't signed in. So the release carries the policy, and
/// so does each fresh session after it, exactly as a password sign-in's
/// answer carries it. Someone in no organization with one gets what a
/// sign-in gives them: a policy that asks for nothing.
async fn the_release_carries_the_master_password_policy(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let org = Organization::new("Acme Dental".to_owned(), "billing@example.test", None, None);
    org.save(&conn).await.unwrap();
    let data = r#"{"minComplexity":3,"minLength":14,"requireLower":false,"requireUpper":true,"requireNumbers":true,"requireSpecial":false,"enforceOnLogin":true}"#;
    OrgPolicy::new(org.uuid.clone(), OrgPolicyType::MasterPassword, true, data.to_owned()).save(&conn).await.unwrap();
    let ana = account("ana@example.test", Some(&signer), &conn).await;
    member_of(&ana, &org, MembershipType::User, &conn).await;
    let ben = account("ben@example.test", Some(&signer), &conn).await;
    let required = json!({
        "MinComplexity": 3,
        "MinLength": 14,
        "RequireLower": false,
        "RequireUpper": true,
        "RequireNumbers": true,
        "RequireSpecial": false,
        "EnforceOnLogin": true,
        "Object": "masterPasswordPolicy",
    });
    let none = json!({ "Object": "masterPasswordPolicy" });
    for (user, policy) in [(&ana, required), (&ben, none)] {
        assert_eq!(identity_master_password_policy(user, &conn).await, policy, "{}: a sign-in's", user.email);
        let (opened, again) = release_answers(user, &conn).await;
        assert_eq!(opened["KeykeeperRecovery"]["kind"], "code");
        assert_eq!(opened["MasterPasswordPolicy"], policy, "{}: the release", user.email);
        assert_eq!(again["MasterPasswordPolicy"], policy, "{}: a fresh session", user.email);
    }
}

crate::on_each_database!(release_policy, 1, the_release_carries_the_master_password_policy);

/// What gets into an account without its master password: a sign-in another
/// device approved, the personal API key, a device it's known by, and what a
/// stamp exception still lets through.
struct OtherWaysIn {
    user: UserId,
    device: DeviceId,
    approved: AuthRequest,
    known: String,
}

async fn other_ways_in(user: &User, device: &Device, conn: &DbConn) -> OtherWaysIn {
    let mut user = fresh(user, conn).await;
    let read = Credentials::of(&user);
    user.api_key = Some("the-api-key".to_owned());
    user.set_stamp_exception(vec!["get_contacts".to_owned()]);
    user.save_from(&read, conn).await.unwrap();
    let mut approved = AuthRequest::new(
        user.uuid.clone(),
        DeviceId::from("tablet".to_owned()),
        10,
        "203.0.113.9".to_owned(),
        "access-code".to_owned(),
        "key".to_owned(),
    );
    approved.approved = Some(true);
    approved.save(conn).await.unwrap();
    let now = Utc::now().naive_utc();
    OtherWaysIn {
        known: KnownDeviceToken::issue(&user.uuid, &device.uuid, now, conn).await,
        user: user.uuid,
        device: device.uuid.clone(),
        approved,
    }
}

impl OtherWaysIn {
    async fn are_over(&self, conn: &DbConn) {
        let user = User::find_by_uuid(&self.user, conn).await.unwrap();
        assert!(!user.check_valid_api_key("the-api-key"), "the API key");
        assert_eq!(user.stamp_exception, None);
        assert!(AuthRequest::find_by_uuid(&self.approved.uuid, conn).await.is_none(), "an approved sign-in");
        assert!(!KnownDeviceToken::matches(&self.user, &self.device, &self.known, conn).await, "a known device");
    }
}

/// What a device sends to finish: the vectors' code `n` as the new one, and a
/// signature over it all, with the values' hash worked out here.
pub(super) fn finish_data(signer: &Signer, user: &UserId, request: &str, challenge: &str, n: usize) -> FinishData {
    let (_, proof_hash, wrap) = code(n);
    let key = code(2).2;
    let values = format!(
        "passbundle new master password v1\0{request}\0{NEW_PASSWORD}\0{key}\x001:6:64:4\0{proof_hash}\0{wrap}\0\0\0\0\0"
    );
    let hash = digest::digest(&digest::SHA256, values.as_bytes());
    FinishData {
        master_password_hash: NEW_PASSWORD.to_owned(),
        key,
        kdf: NewKdf {
            kdf_type: 1,
            iterations: 6,
            memory: Some(64),
            parallelism: Some(4),
        },
        pair: None,
        recovery_code_proof_hash: proof_hash,
        recovery_code_wrap: wrap,
        signature: signer.sign("finish", user, challenge, hash.as_ref()),
        client_id: Some("web".to_owned()),
    }
}

/// A released request with a recovery session, and its token and challenge.
pub(super) async fn released(
    user: &User,
    second_step: RequestSecondStep,
    conn: &DbConn,
) -> (RecoveryRequest, String, String) {
    let device = Device::new(DeviceId::from("new".to_owned()), user.uuid.clone(), "firefox".to_owned(), 10);
    let now = Utc::now().naive_utc();
    let asked =
        RecoveryRequest::asking(&user.uuid, RequestKind::Code, &device, "203.0.113.7", now, conn).await.unwrap();
    let started = RecoveryRequest::start_without_email(
        &asked.uuid,
        second_step,
        sso_hash("token"),
        sso_hash("cancel"),
        now,
        conn,
    );
    assert!(matches!(started.await.unwrap(), Started::Waiting(_)));
    end_wait(&asked.uuid, conn).await;
    let device = DeviceId::from("new".to_owned());
    let (proof, ..) = code(0);
    let back = GrantFields {
        request_id: Some(&asked.uuid),
        request_token: Some("token"),
        ..fields(&device, &user.email, &proof)
    };
    let answer = code_grant(&back, &ip(), conn).await.unwrap().into_inner();
    let text = |value: &Value| value.as_str().unwrap().to_owned();
    (
        RecoveryRequest::find(&asked.uuid, conn).await.unwrap().unwrap(),
        text(&answer["KeykeeperRecoverySession"]),
        text(&answer["KeykeeperRecovery"]["challenge"]),
    )
}

/// Only an authenticator app and a security key count here (H-D): the 400
/// offers them alone, and a remembered device, the two-step recovery code,
/// and email codes aren't taken (M2). A wrong code is told, a used one is
/// refused, and the right one takes the code wait and keeps two-step login.
async fn the_second_step_that_counts(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let ana = account("ana@example.test", Some(&signer), &conn).await;
    authenticator(&ana, &conn).await;
    TwoFactor::new(ana.uuid.clone(), TwoFactorType::YubiKey, "{}".to_owned()).save(&conn).await.unwrap();
    let (proof, ..) = code(0);
    let device = DeviceId::from("new".to_owned());
    let with = |provider, token| GrantFields {
        two_factor_provider: provider,
        two_factor_token: token,
        ..fields(&device, "ana@example.test", &proof)
    };
    for (provider, token) in [
        (None, None),
        (Some(0), None),
        (Some(0), Some(" ")),
        (Some(5), Some("remembered")),
        (Some(8), Some("JBSWY3DPEHPK3PXPKRSXG2LOMVZXG43U")),
        (Some(3), Some("cccccccccccccccccccccccccccccccccccccccccccc")),
        (Some(1), Some("123456")),
    ] {
        let (status, body) = refused(code_grant(&with(provider, token), &ip(), &conn).await);
        assert_eq!((status, &body["TwoFactorProviders"]), (400, &json!(["0"])), "{provider:?}: {body}");
        assert_eq!(body["KeykeeperRecovery"]["stage"], "second-step");
        // This server sends no email, so a second step can't be lost here.
        assert_eq!(body["KeykeeperRecovery"]["lostSecondStep"], false);
        assert!(body["KeykeeperRecovery"].get("token").is_none());
    }
    let asked = RecoveryRequest::find_by_user(&ana.uuid, &conn).await.unwrap();
    assert_eq!(asked.len(), 1, "one request, however often the device asks");
    assert_eq!((asked[0].state(), asked[0].second_step_misses), (Some(RequestState::SecondStep), 0));

    let now = totp();
    let wrong = if now == "000000" {
        "000001"
    } else {
        "000000"
    };
    assert_eq!(refused(code_grant(&with(Some(0), Some(wrong)), &ip(), &conn).await).0, 400);
    let missed = request(&json!(asked[0].uuid), &conn).await;
    assert_eq!((missed.state(), missed.second_step_misses), (Some(RequestState::SecondStep), 1));

    let lost = GrantFields {
        lost_second_step: Some("start"),
        ..with(None, None)
    };
    assert_eq!(message(code_grant(&lost, &ip(), &conn).await), NO_EMAIL);

    let right = totp();
    let passed = stage_of(code_grant(&with(Some(0), Some(&right)), &ip(), &conn).await);
    assert_eq!((&passed["stage"], &passed["endsTwoStep"]), (&json!("waiting"), &json!(false)));
    let kept = request(&passed["id"], &conn).await;
    assert_eq!(kept.uuid, asked[0].uuid);
    assert_eq!((kept.second_step(), kept.second_step_misses), (Some(RequestSecondStep::Authenticator), 1));
    assert_eq!(kept.ends_at.unwrap() - kept.started_at.unwrap(), TimeDelta::hours(72));
    // The same code again, for another request.
    let (_, body) = refused(code_grant(&with(Some(0), Some(&right)), &ip(), &conn).await);
    assert!(body["message"].as_str().unwrap().contains("Invalid TOTP code"), "{body}");
}

crate::on_each_database!(second_step, 1, the_second_step_that_counts);

/// An account whose only second steps don't count here goes on without one,
/// waits at least 7 days, and ends with two-step login off; with one that
/// counted, or none on the account, two-step login stays as it was.
async fn two_step_login_at_the_end(pool: DbPool) {
    crate::auth::signing_key_for_tests();
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let ben = account("ben@example.test", Some(&signer), &conn).await;
    TwoFactor::new(ben.uuid.clone(), TwoFactorType::Email, "{}".to_owned()).save(&conn).await.unwrap();
    let (proof, ..) = code(0);
    let device = DeviceId::from("new".to_owned());
    let begun = stage_of(code_grant(&fields(&device, "ben@example.test", &proof), &ip(), &conn).await);
    assert_eq!((&begun["stage"], &begun["endsTwoStep"]), (&json!("waiting"), &json!(true)));
    let kept = request(&begun["id"], &conn).await;
    assert_eq!(kept.ends_at.unwrap() - kept.started_at.unwrap(), TimeDelta::days(7));

    for (email, second_step, stays) in [
        ("off@example.test", RequestSecondStep::NotCounted, false),
        ("on@example.test", RequestSecondStep::Authenticator, true),
    ] {
        let mut user = account(email, Some(&signer), &conn).await;
        authenticator(&user, &conn).await;
        user.save_recovery_code(Some("h1.kept".to_owned()), false, &conn).await.unwrap();
        let (request, session, challenge) = released(&user, second_step, &conn).await;
        let data = finish_data(&signer, &user.uuid, &request.uuid, &challenge, 1);
        finish_with(&session, &data, &ip(), &conn).await.unwrap();
        assert_eq!(TwoFactor::find_by_user(&user.uuid, &conn).await.is_empty(), !stays, "{email}");
        assert_eq!(fresh(&user, &conn).await.totp_recover.is_some(), stays, "{email}");
    }
}

crate::on_each_database!(two_step_at_the_end, 1, two_step_login_at_the_end);

/// What runs after a finish is saved (an organization's two-step rule and its
/// notice, the sign-out push, the event log) can fail, as when the mail
/// service refuses the notice. The recovery is saved by then: the new master
/// password and recovery code are what the server keeps, so the device is
/// answered as a saved finish is, and never told it wasn't.
async fn a_failure_after_the_save(pool: DbPool) {
    crate::auth::signing_key_for_tests();
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let mut user = account("ana@example.test", Some(&signer), &conn).await;
    authenticator(&user, &conn).await;
    user.save_recovery_code(Some("h1.kept".to_owned()), false, &conn).await.unwrap();
    // Two-step login ends with this one, so the organizations' two-step rule runs.
    let (request, session, challenge) = released(&user, RequestSecondStep::NotCounted, &conn).await;
    let data = finish_data(&signer, &user.uuid, &request.uuid, &challenge, 1);
    let answer = FAILS_AFTER_THE_SAVE.scope(true, finish_with(&session, &data, &ip(), &conn)).await;
    let answer = answer.expect("answered as saved").into_inner();
    assert!(answer["access_token"].is_string(), "{answer}");
    assert_eq!(state(&request, &conn).await, Some(RequestState::Done));
    assert!(fresh(&user, &conn).await.check_valid_password(NEW_PASSWORD));
}

crate::on_each_database!(failure_after_save, 1, a_failure_after_the_save);

/// A Cancel, Strict, or a new master password after the release: the request
/// can't finish, its recovery sessions end, and nothing of it is saved.
async fn nothing_finishes_after_a_cancel(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    for (email, what) in
        [("a@example.test", "a cancel"), ("b@example.test", "Strict"), ("c@example.test", "a new password")]
    {
        let user = account(email, Some(&signer), &conn).await;
        let (request, session, challenge) = released(&user, RequestSecondStep::NoTwoStep, &conn).await;
        let now = Utc::now().naive_utc();
        match what {
            "a cancel" => {
                let found = RecoveryRequest::find_by_cancel_link(&sso_hash("cancel"), &conn).await.unwrap();
                assert_eq!(found.map(|r| r.uuid), Some(request.uuid.clone()), "its email's link still names it");
                let cancel = StateChange::Cancel {
                    by: CANCELED_BY_EMAIL_LINK.to_owned(),
                };
                RecoveryRequest::change_state(&request.uuid, cancel, now, &conn).await.unwrap();
            }
            "Strict" => {
                AccountRecovery::turn_strict_on(&user.uuid, false, "laptop", now, &conn).await.unwrap();
            }
            _ => {
                let mut changed = fresh(&user, &conn).await;
                let read = Credentials::of(&changed);
                changed.set_password("YW5vdGhlcg==", None, true, None, &conn).await.unwrap();
                let canceled = changed.save_canceling(&read, Some(CANCELED_BY_PASSWORD_CHANGE), &conn).await.unwrap();
                assert_eq!(canceled.len(), 1);
                assert!(canceled[0].released_at.is_some());
            }
        }
        assert_eq!(state(&request, &conn).await, Some(RequestState::Canceled), "{what}");
        let before = conn.every_row().await;
        let data = finish_data(&signer, &user.uuid, &request.uuid, &challenge, 1);
        assert_eq!(refused(finish_with(&session, &data, &ip(), &conn).await).0, 401, "{what}");
        assert_eq!(conn.every_row().await, before, "{what}");
    }
}

crate::on_each_database!(after_a_cancel, 1, nothing_finishes_after_a_cancel);

/// A finish and a Cancel at the same moment: the second waits for the first
/// on the request's lock, and only one wins.
async fn finishing_and_canceling_at_once(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let ana = account("ana@example.test", Some(&signer), &conn).await;
    let (request, _, _) = released(&ana, RequestSecondStep::NoTwoStep, &conn).await;
    let cancel = StateChange::Cancel {
        by: CANCELED_BY_EMAIL_LINK.to_owned(),
    };
    let now = Utc::now().naive_utc();
    let other = pool.another_request().await;
    assert!(matches!(
        RecoveryRequest::change_state(&request.uuid, cancel, now, &other).await.unwrap(),
        StateChanged::Changed(_)
    ));
    let committed = other.commit_after(std::time::Duration::from_millis(300));
    let finished = RecoveryRequest::may_finish(&request.uuid, now, &conn).await.unwrap();
    committed.await.unwrap();
    match finished {
        Finished::Refused(found) => assert_eq!(found.state(), Some(RequestState::Canceled)),
        other => panic!("finished while a Cancel held the request: {other:?}"),
    }
}

crate::on_each_database!(finish_and_cancel, 2, finishing_and_canceling_at_once);

// ---------------------------------------------------------------------------
// A request's code by email.

/// The code by email: a wrong one spends a try, the right one starts the wait
/// with the waits in effect then, an email that couldn't be sent isn't
/// counted, and one that ran out, or is refused under Strict, starts nothing.
async fn a_code_by_email(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    let device = Device::new(DeviceId::from("new".to_owned()), ana.uuid.clone(), "firefox".to_owned(), 10);
    let now = Utc::now().naive_utc();
    let ask = async |now: NaiveDateTime| {
        let asked =
            RecoveryRequest::asking(&ana.uuid, RequestKind::SecondStep, &device, "203.0.113.7", now, &conn).await;
        asked.unwrap()
    };
    let enter = async |id: &str, code: &str, at: NaiveDateTime| {
        RecoveryRequest::enter_email_code(id, sso_hash(code), sso_hash("cancel"), at, &conn).await.unwrap()
    };

    let request = ask(now).await;
    let id = request.uuid.clone();
    assert_eq!(ask(now).await.uuid, id, "the same request until its second step is settled");
    let asked = request.ask_email_code(RequestSecondStep::NotCounted, sso_hash("t"), sso_hash("12345678"), now, &conn);
    let EmailAsked::Asked(asked) = asked.await.unwrap() else {
        panic!("no code asked for")
    };
    assert_eq!((asked.state(), asked.started_at), (Some(RequestState::Email), None), "nothing is told or counted yet");
    assert!(matches!(enter(&id, "87654321", now).await, CodeEntered::Wrong));
    assert!(matches!(enter(&id, "12345678", now + TimeDelta::minutes(10)).await, CodeEntered::Spent));
    RecoveryRequest::email_code_not_sent(&id, sso_hash("12345678"), &conn).await.unwrap();
    let kept = RecoveryRequest::find(&id, &conn).await.unwrap().unwrap();
    assert_eq!((kept.email_code_sends, kept.email_code_tries), (0, 1));
    assert!(matches!(enter(&id, "12345678", now).await, CodeEntered::Spent), "no code is good until another is sent");
    let sent = RecoveryRequest::another_email_code(&id, sso_hash("11112222"), now, &conn).await.unwrap().unwrap();
    assert_eq!((sent.email_code_sends, sent.email_code_tries), (1, 1), "its tries go on counting");

    // Under Strict, the right code starts nothing and isn't spent.
    let mut row = AccountRecovery::new(&ana.uuid);
    row.strict = true;
    row.save(&conn).await.unwrap();
    assert!(matches!(enter(&id, "11112222", now).await, CodeEntered::Right(Started::Strict)));
    row.strict = false;
    row.save(&conn).await.unwrap();

    // The waits as they are when it's entered.
    let hours = |hours: i64| Some(WaitHours::try_from(hours).unwrap());
    let signed = SignedIn::of(&fresh(&ana, &conn).await);
    let (code, second_step, helper) = Waits::change(&signed, None, hours(336), hours(24), now, &conn).await.unwrap();
    assert_eq!(helper, WaitChange::Unchanged);
    assert_eq!(code, WaitChange::Unchanged);
    assert_eq!(
        second_step,
        WaitChange::Raised {
            from: 168,
            to: 336
        }
    );
    let CodeEntered::Right(Started::Waiting(started)) = enter(&id, "11112222", now).await else {
        panic!("the right code didn't start its wait")
    };
    assert_eq!(started.ends_at.unwrap() - started.started_at.unwrap(), TimeDelta::days(14));
    assert_eq!(started.email_code_hash, None);
    Waits::change(&signed, None, hours(0), None, now, &conn).await.unwrap();
    let kept = RecoveryRequest::find(&id, &conn).await.unwrap().unwrap();
    assert_eq!(kept.ends_at.unwrap() - kept.started_at.unwrap(), TimeDelta::days(14), "it keeps its wait");
    // Lowered from 14 days to none, the wait is still 14 days.
    let next = ask(now).await;
    let begun = RecoveryRequest::start_without_email(
        &next.uuid,
        RequestSecondStep::NotCounted,
        sso_hash("t"),
        sso_hash("c"),
        now,
        &conn,
    );
    let Started::Waiting(begun) = begun.await.unwrap() else {
        panic!("not started")
    };
    assert_eq!(begun.ends_at.unwrap() - begun.started_at.unwrap(), TimeDelta::days(14));
}

crate::on_each_database!(email_code, 1, a_code_by_email);

// ---------------------------------------------------------------------------
// A lost second step.

/// Off on a server that sends no email (R5) and for an account set to Strict;
/// nothing at all for an account with no second step. Finishing one turns
/// every method off and ends every session, only once its wait has ended, and
/// never after a Cancel.
async fn a_lost_second_step(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let mut ana = account("ana@example.test", None, &conn).await;
    let mut laptop = signed_in(&ana, "laptop", &conn).await.device;
    let id = laptop.uuid.clone();
    let start = GrantFields {
        lost_second_step: Some("start"),
        proof: None,
        ..fields(&id, "ana@example.test", "")
    };
    assert_eq!(lost_second_step(&start, &mut ana, &mut laptop, &ip(), &conn).await.unwrap(), None, "none to lose");
    authenticator(&ana, &conn).await;
    let plain = GrantFields {
        lost_second_step: None,
        ..start
    };
    assert_eq!(lost_second_step(&plain, &mut ana, &mut laptop, &ip(), &conn).await.unwrap(), None);
    let start = GrantFields {
        lost_second_step: Some("start"),
        ..plain
    };
    let refused = lost_second_step(&start, &mut ana, &mut laptop, &ip(), &conn).await.unwrap_err();
    assert_eq!(refused.message(), NO_EMAIL);
    let now = Utc::now().naive_utc();
    AccountRecovery::turn_strict_on(&ana.uuid, false, "laptop", now, &conn).await.unwrap();
    let refused = lost_second_step(&start, &mut ana, &mut laptop, &ip(), &conn).await.unwrap_err();
    assert_eq!(refused.message(), STRICT_REFUSED);
    assert!(RecoveryRequest::find_by_user(&ana.uuid, &conn).await.unwrap().is_empty());

    // One whose code by email was entered, its wait going.
    let mut row = AccountRecovery::find(&ana.uuid, &conn).await.unwrap().unwrap();
    row.strict = false;
    row.save(&conn).await.unwrap();
    let mut lost = waiting(&ana, RequestKind::SecondStep, Some(&laptop), &conn).await;
    let token = lost.new_token();
    set_token(&lost, &conn).await;
    let back = GrantFields {
        request_id: Some(&lost.uuid),
        request_token: Some(&token),
        ..start
    };
    let early = lost_second_step(&back, &mut ana, &mut laptop, &ip(), &conn).await.unwrap_err();
    let early: Value = serde_json::from_str(&early.to_string()).unwrap();
    assert_eq!(early["KeykeeperRecovery"]["stage"], "waiting");
    assert!(!TwoFactor::find_by_user(&ana.uuid, &conn).await.is_empty());

    end_wait(&lost.uuid, &conn).await;
    let (stamp, refresh) = (ana.security_stamp.clone(), laptop.refresh_token.clone());
    let tablet = signed_in(&ana, "tablet", &conn).await.device;
    let before = other_ways_in(&ana, &tablet, &conn).await;
    // The server stopped sending email meanwhile: it doesn't finish, even
    // before the job cancels it.
    let stopped = lost_second_step(&back, &mut ana, &mut laptop, &ip(), &conn).await.unwrap_err();
    assert_eq!(stopped.message(), EMAIL_STOPPED);
    assert_eq!(state(&lost, &conn).await, Some(RequestState::Waiting));
    // Someone else's request, on a device they both use.
    let mut ben = account("ben@example.test", None, &conn).await;
    authenticator(&ben, &conn).await;
    let mut bens = signed_in(&ben, "laptop", &conn).await.device;
    let theirs = SENDS_EMAIL.scope(true, lost_second_step(&back, &mut ben, &mut bens, &ip(), &conn)).await;
    assert_eq!(theirs.unwrap_err().message(), ENDED);
    assert!(!TwoFactor::find_by_user(&ben.uuid, &conn).await.is_empty());
    assert_eq!(state(&lost, &conn).await, Some(RequestState::Waiting));

    let known = SENDS_EMAIL.scope(true, lost_second_step(&back, &mut ana, &mut laptop, &ip(), &conn)).await.unwrap();
    assert!(known.is_some(), "the sign-in goes on, with the token this device is known by");
    before.are_over(&conn).await;
    assert!(KnownDeviceToken::matches(&ana.uuid, &laptop.uuid, &known.unwrap(), &conn).await);
    assert!(TwoFactor::find_by_user(&ana.uuid, &conn).await.is_empty());
    let saved = fresh(&ana, &conn).await;
    assert_ne!(saved.security_stamp, stamp);
    assert_eq!(saved.security_stamp, ana.security_stamp, "the sign-in is on the account as it is now");
    assert_ne!(laptop.refresh_token, refresh);
    assert_eq!(state(&lost, &conn).await, Some(RequestState::Done));
    assert!(RecoveryRequest::find(&lost.uuid, &conn).await.unwrap().unwrap().not_me_open, "This wasn't me answers it");
    // Once.
    let again = lost_second_step(&back, &mut ana, &mut laptop, &ip(), &conn).await.unwrap_err();
    assert_eq!(again.message(), ENDED);

    // Canceled, it never finishes.
    let canceled = waiting(&ana, RequestKind::SecondStep, Some(&laptop), &conn).await;
    end_wait(&canceled.uuid, &conn).await;
    let cancel = StateChange::Cancel {
        by: "laptop".to_owned(),
    };
    RecoveryRequest::change_state(&canceled.uuid, cancel, now, &conn).await.unwrap();
    assert!(matches!(
        RecoveryRequest::finish_second_step(&ana.uuid, &canceled.uuid, Utc::now().naive_utc(), &conn).await.unwrap(),
        Finished::Refused(_)
    ));
}

async fn set_token(request: &RecoveryRequest, conn: &DbConn) {
    let (id, hash) = (request.uuid.clone(), request.token_hash.clone());
    conn.run(move |conn| {
        diesel::update(keykeeper_recovery_requests::table.filter(keykeeper_recovery_requests::uuid.eq(id)))
            .set(keykeeper_recovery_requests::token_hash.eq(hash))
            .execute(conn)
    })
    .await
    .unwrap();
}

/// Keeps a request's link hashes as this copy has them.
pub(in crate::api::core) async fn set_links(request: &RecoveryRequest, conn: &DbConn) {
    let (id, hash) = (request.uuid.clone(), request.cancel_token_hash.clone());
    conn.run(move |conn| {
        diesel::update(keykeeper_recovery_requests::table.filter(keykeeper_recovery_requests::uuid.eq(id)))
            .set(keykeeper_recovery_requests::cancel_token_hash.eq(hash))
            .execute(conn)
    })
    .await
    .unwrap();
}

crate::on_each_database!(lost_step, 1, a_lost_second_step);

// ---------------------------------------------------------------------------
// Strict (D54).

/// Turning Strict on is at once: the code's wrap and proof hash go, and every
/// request is canceled; with the tick, the two-step recovery code and
/// remembered devices too. A code is refused at sign-up, as a new one, and in
/// a key change. Turning it off waits 7 days, and Cancel keeps it on.
async fn strict_on_and_off(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let mut ana = account("ana@example.test", Some(&signer), &conn).await;
    ana.save_recovery_code(Some("h1.kept".to_owned()), false, &conn).await.unwrap();
    let mut laptop = signed_in(&ana, "laptop", &conn).await;
    laptop.device.twofactor_remember = Some("remembered".to_owned());
    laptop.device.save(true, &conn).await.unwrap();
    let going = waiting(&ana, RequestKind::Code, Some(&laptop.device), &conn).await;
    let now = Utc::now().naive_utc();

    let turned = AccountRecovery::turn_strict_on(&ana.uuid, false, "laptop", now, &conn).await.unwrap();
    assert!(turned.newly && !turned.ticked);
    assert_eq!(turned.canceled.len(), 1);
    assert_eq!(state(&going, &conn).await, Some(RequestState::Canceled));
    assert!(RecoveryCode::find(&ana.uuid, &conn).await.unwrap().is_none());
    assert!(fresh(&ana, &conn).await.totp_recover.is_some(), "it opens nothing without the master password");
    let turned = AccountRecovery::turn_strict_on(&ana.uuid, true, "laptop", now, &conn).await.unwrap();
    assert!(!turned.newly && turned.ticked);
    assert!(fresh(&ana, &conn).await.totp_recover.is_none());
    let device = Device::find_by_uuid_and_user(&laptop.device.uuid, &ana.uuid, &conn).await.unwrap();
    assert_eq!(device.twofactor_remember, None);
    let row = AccountRecovery::find(&ana.uuid, &conn).await.unwrap().unwrap();
    assert_eq!(row.signing_key, Some(signer.public_key()), "nothing else of the row changes");

    // No recovery code under Strict, wherever one could come from.
    let (_, hash, wrap) = code(1);
    for (proof_hash, wrap) in [(Some(&hash), Some(&wrap)), (Some(&hash), None), (None, Some(&wrap))] {
        let both = SignUp::check(proof_hash.map(String::as_str), wrap.map(String::as_str), true);
        assert_eq!(both.err().expect("refused").message(), NO_CODE_UNDER_STRICT);
    }
    assert!(matches!(SignUp::check(None, None, true), Ok(SignUp::Strict)));
    assert!(matches!(SignUp::check(None, None, false), Ok(SignUp::Neither)), "taken until W4-1");
    assert!(
        SignUp::check(Some(&hash), None, false).is_err() && SignUp::check(Some("AAAA"), Some(&wrap), false).is_err()
    );
    let made = RecoveryCode::new(&ana.uuid, &hash, &wrap, now).unwrap();
    let signed = SignedIn::of(&fresh(&ana, &conn).await);
    let made = RecoveryCode::change(&signed, Some(made), "laptop", now, &conn).await.unwrap();
    assert_eq!(made.expect_err("refused"), NotMade::Strict);
    let with_a_code = KeyChangeData {
        recovery_code_proof_hash: Some(hash),
        recovery_code_wrap: Some(wrap),
        ..KeyChangeData::default()
    };
    let headers = signed_in(&ana, "laptop", &conn).await;
    let refused = key_change(&with_a_code, &headers, &conn).await.err().expect("refused");
    assert_eq!(refused.message(), NO_CODE_UNDER_STRICT);
    assert!(key_change(&KeyChangeData::default(), &headers, &conn).await.unwrap().code.is_none());
    assert!(RecoveryCode::find(&ana.uuid, &conn).await.unwrap().is_none());
    // Strict turned on since the key change was checked: all of it is refused.
    let late = KeyChangeRecovery {
        code: RecoveryCode::new(&ana.uuid, &code(1).1, &code(1).2, now),
        signing_key: None,
        helper_list: None,
    };
    let user = ana.uuid.clone();
    let changed =
        conn.run(move |conn| write_locked(conn, |_| Ok(()), |conn| at_key_change(&user, late, now, conn))).await;
    assert!(changed.is_err());
    assert!(RecoveryCode::find(&ana.uuid, &conn).await.unwrap().is_none());

    // Off: 7 days, one at a time, and Cancel keeps it on.
    start_turning_off(&ana, RequestKind::StrictOff, &headers, &conn).await.unwrap();
    start_turning_off(&ana, RequestKind::StrictOff, &headers, &conn).await.unwrap();
    let off = open_of(&ana, RequestKind::StrictOff, &conn).await;
    assert_eq!(off.len(), 1);
    assert_eq!(off[0].ends_at.unwrap() - off[0].started_at.unwrap(), TimeDelta::days(7));
    clock::run(now, &conn).await;
    assert!(Strict::of(&ana.uuid, &conn).await.unwrap().on, "not before its 7 days have passed");
    let canceled =
        RecoveryRequest::cancel_from(&ana.uuid, &off[0].uuid, &laptop.device.uuid, sso_hash("out"), now, &conn).await;
    assert!(matches!(canceled.unwrap(), StateChanged::Changed(_)));
    end_wait(&off[0].uuid, &conn).await;
    clock::run(Utc::now().naive_utc(), &conn).await;
    assert!(Strict::of(&ana.uuid, &conn).await.unwrap().on);

    // The tick by itself, and then Strict.
    start_turning_off(&ana, RequestKind::PasskeyOnlyOff, &headers, &conn).await.unwrap();
    end_wait(&open_of(&ana, RequestKind::PasskeyOnlyOff, &conn).await[0].uuid, &conn).await;
    clock::run(Utc::now().naive_utc(), &conn).await;
    let after = Strict::of(&ana.uuid, &conn).await.unwrap();
    assert!(after.on && !after.passkey_only);
    assert!(start_turning_off(&ana, RequestKind::PasskeyOnlyOff, &headers, &conn).await.is_err(), "it isn't on");
    start_turning_off(&ana, RequestKind::StrictOff, &headers, &conn).await.unwrap();
    end_wait(&open_of(&ana, RequestKind::StrictOff, &conn).await[0].uuid, &conn).await;
    clock::run(Utc::now().naive_utc(), &conn).await;
    assert_eq!(Strict::of(&ana.uuid, &conn).await.unwrap(), Strict::default());
    assert!(RecoveryCode::find(&ana.uuid, &conn).await.unwrap().is_none(), "nothing comes back by itself");
}

async fn open_of(user: &User, kind: RequestKind, conn: &DbConn) -> Vec<RecoveryRequest> {
    let requests = RecoveryRequest::find_by_user(&user.uuid, conn).await.unwrap();
    requests.into_iter().filter(|r| r.kind() == Some(kind) && r.state() == Some(RequestState::Waiting)).collect()
}

crate::on_each_database!(strict, 1, strict_on_and_off);

/// The recovery settings take the master password typed then, from a session
/// its person proved who they are to start; Strict, one that signed in with
/// the master password itself. Never one from another device's approval, or
/// an API key's.
#[rocket::async_test]
async fn which_sessions_change_the_settings() {
    use super::settings::{confirm, confirm_strict};
    use crate::{api::core::keykeeper_device_approval::SignInMethod, auth::AuthMethod};

    let conn = DbPool::for_test().await;
    let ana = account("ana@example.test", None, &conn).await;
    for (method, changes, changes_strict) in [
        (AuthMethod::Password, true, true),
        (AuthMethod::Sso, true, false),
        (AuthMethod::AuthRequest, false, false),
        (AuthMethod::UserApiKey, false, false),
    ] {
        let session = SignInMethod::by(method.clone());
        assert_eq!(confirm(&ana, &session, PASSWORD).is_ok(), changes, "{method:?}");
        assert_eq!(confirm_strict(&ana, &session, PASSWORD).is_ok(), changes_strict, "{method:?}");
        for wrong in ["", NEW_PASSWORD] {
            assert!(confirm(&ana, &session, wrong).is_err() && confirm_strict(&ana, &session, wrong).is_err());
        }
    }
    let mut nobody = User::new("sso-only@example.test", None);
    nobody.create(&conn).await.unwrap();
    let session = SignInMethod::master_password();
    assert!(confirm_strict(&nobody, &session, "").is_err(), "an account without a master password can't");
}

/// The tick counts only for an account with a passkey or security key: one
/// whose two-step login an organization's admin reset isn't locked out.
async fn only_a_passkey(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    AccountRecovery::turn_strict_on(&ana.uuid, true, "laptop", Utc::now().naive_utc(), &conn).await.unwrap();
    authenticator(&ana, &conn).await;
    assert!(!passkey_only(&ana.uuid, &conn).await.unwrap());
    let key = TwoFactor::new(ana.uuid.clone(), TwoFactorType::Webauthn, r#"[{"id":1}]"#.to_owned());
    key.save(&conn).await.unwrap();
    assert!(passkey_only(&ana.uuid, &conn).await.unwrap());
}

crate::on_each_database!(passkeys, 1, only_a_passkey);

pub(in crate::api::core) async fn member_of(
    user: &User,
    org: &Organization,
    atype: MembershipType,
    conn: &DbConn,
) -> Membership {
    let mut member = Membership::new(user.uuid.clone(), org.uuid.clone(), None);
    member.status = MembershipStatus::Confirmed as i32;
    member.atype = atype as i32;
    member.save(conn).await.unwrap();
    member
}

/// An organization's policy forces Strict on for its members at once, and off
/// after 7 days that they can't cancel; owners are exempt, as from its other
/// member policies; and a request it started stops when they leave.
async fn an_organizations_strict_policy(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let org = Organization::new("Acme Dental".to_owned(), "billing@example.test", None, None);
    org.save(&conn).await.unwrap();
    let owner = account("owner@example.test", Some(&signer), &conn).await;
    let ben = account("ben@example.test", Some(&signer), &conn).await;
    member_of(&owner, &org, MembershipType::Owner, &conn).await;
    let membership = member_of(&ben, &org, MembershipType::User, &conn).await;
    let policy = async |data: &str, enabled: bool| {
        let mut policy = match OrgPolicy::find_by_org_and_type(&org.uuid, OrgPolicyType::Strict, &conn).await {
            Some(policy) => policy,
            None => OrgPolicy::new(org.uuid.clone(), OrgPolicyType::Strict, true, String::new()),
        };
        (policy.data, policy.enabled) = (data.to_owned(), enabled);
        policy.save(&conn).await.unwrap();
        apply_strict_policies(&conn).await;
    };

    assert_eq!(policy_of(&ben.uuid, &conn).await.unwrap(), StrictPolicy::MembersChoose);
    policy(r#"{"strict":"on"}"#, true).await;
    assert_eq!(policy_of(&ben.uuid, &conn).await.unwrap(), StrictPolicy::On("Acme Dental".to_owned()));
    assert!(Strict::of(&ben.uuid, &conn).await.unwrap().on);
    assert!(RecoveryCode::find(&ben.uuid, &conn).await.unwrap().is_none());
    assert!(!Strict::of(&owner.uuid, &conn).await.unwrap().on);
    assert!(RecoveryCode::find(&owner.uuid, &conn).await.unwrap().is_some());

    policy(r#"{"strict":"off"}"#, true).await;
    apply_strict_policies(&conn).await;
    let off = open_of(&ben, RequestKind::StrictOff, &conn).await;
    assert_eq!(off.len(), 1, "one, however often the policy is applied");
    assert!(off[0].started_by_policy && Strict::of(&ben.uuid, &conn).await.unwrap().on);
    assert_eq!(off[0].ends_at.unwrap() - off[0].started_at.unwrap(), TimeDelta::days(7));
    let now = Utc::now().naive_utc();
    let phone = DeviceId::from("phone".to_owned());
    let tried = RecoveryRequest::cancel_from(&ben.uuid, &off[0].uuid, &phone, sso_hash("x"), now, &conn).await;
    assert!(matches!(tried.unwrap(), StateChanged::ByPolicy(_)));

    // Members choose again, and then off again, for someone who leaves.
    policy("null", false).await;
    assert_eq!(state(&off[0], &conn).await, Some(RequestState::Canceled));
    assert!(Strict::of(&ben.uuid, &conn).await.unwrap().on);
    policy(r#"{"strict":"off"}"#, true).await;
    let off = open_of(&ben, RequestKind::StrictOff, &conn).await;
    membership.delete(&conn).await.unwrap();
    end_wait(&off[0].uuid, &conn).await;
    clock::run(Utc::now().naive_utc(), &conn).await;
    assert_eq!(state(&off[0], &conn).await, Some(RequestState::Canceled));
    assert!(Strict::of(&ben.uuid, &conn).await.unwrap().on, "he left before it ended");

    member_of(&ben, &org, MembershipType::User, &conn).await;
    apply_strict_policies(&conn).await;
    end_wait(&open_of(&ben, RequestKind::StrictOff, &conn).await[0].uuid, &conn).await;
    clock::run(Utc::now().naive_utc(), &conn).await;
    assert!(!Strict::of(&ben.uuid, &conn).await.unwrap().on);
}

crate::on_each_database!(strict_policy, 1, an_organizations_strict_policy);

// ---------------------------------------------------------------------------
// Cancel, and what cancels everything.

/// Follows a link in an email, as its page does.
macro_rules! follow {
    ($route:ident, $token:expr, $pool:expr) => {{
        let link = Json(LinkData {
            token: $token.to_owned(),
        });
        $route(link, ip(), $pool.get().await.unwrap()).await
    }};
}

/// Only the account's own sessions cancel its requests. The cancel email's
/// link signs the device that canceled out, once, with every request it
/// started, but not one that has proved itself since (M2): here by finishing
/// getting back in.
async fn canceling_and_signing_the_canceler_out(pool: DbPool) {
    crate::auth::signing_key_for_tests();
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let ana = account("ana@example.test", Some(&signer), &conn).await;
    let ben = account("ben@example.test", None, &conn).await;
    let laptop = signed_in(&ana, "laptop", &conn).await.device;
    let hers = waiting(&ana, RequestKind::SecondStep, None, &conn).await;
    let laptops = waiting(&ana, RequestKind::PinReset, Some(&laptop), &conn).await;
    let now = Utc::now().naive_utc();

    let tried = RecoveryRequest::cancel_from(&ben.uuid, &hers.uuid, &laptop.uuid, sso_hash("out"), now, &conn).await;
    assert!(matches!(tried.unwrap(), StateChanged::Gone));
    assert_eq!(state(&hers, &conn).await, Some(RequestState::Waiting));
    let canceled = RecoveryRequest::cancel_from(&ana.uuid, &hers.uuid, &laptop.uuid, sso_hash("out"), now, &conn).await;
    assert!(matches!(canceled.unwrap(), StateChanged::Changed(_)));
    assert!(RecoveryRequest::find_by_cancel_link(&sso_hash("out"), &conn).await.unwrap().is_none());

    let found = RecoveryRequest::find_by_sign_out_link(&sso_hash("out"), now, &conn).await.unwrap().expect("its link");
    assert_eq!(found.canceled_by.as_deref(), Some("device:laptop"));
    let later = now + TimeDelta::days(8);
    assert!(RecoveryRequest::find_by_sign_out_link(&sso_hash("out"), later, &conn).await.unwrap().is_none());
    // The history says how a device signed in: by another's approval, or
    // before the request started, it proves nothing.
    let since = found.created_at;
    for (how, when) in [(SignInHow::Password, since - TimeDelta::minutes(1)), (SignInHow::DeviceApproval, now)] {
        SignInRecord::new(&ana.uuid, &laptop, how, "203.0.113.7", when).insert(&conn).await.unwrap();
    }

    // Another device cancels one, and then gets back in with the code.
    let second = waiting(&ana, RequestKind::SecondStep, None, &conn).await;
    let (request, session, challenge) = released(&ana, RequestSecondStep::NoTwoStep, &conn).await;
    let new = DeviceId::from("new".to_owned());
    RecoveryRequest::cancel_from(&ana.uuid, &second.uuid, &new, sso_hash("new-out"), now, &conn).await.unwrap();
    let finish = finish_data(&signer, &ana.uuid, &request.uuid, &challenge, 1);

    drop(conn);
    let out = follow!(sign_out_by_email, "out", pool).unwrap().into_inner();
    assert!(out["signedOut"].is_string());
    let conn = pool.get().await.unwrap();
    assert_eq!(state(&laptops, &conn).await, Some(RequestState::Canceled), "and what it started");
    assert!(Device::find_by_uuid_and_user(&laptop.uuid, &ana.uuid, &conn).await.is_none());
    finish_with(&session, &finish, &ip(), &conn).await.unwrap();
    drop(conn);
    assert_eq!(refused(follow!(sign_out_by_email, "out", pool)).0, 404, "once");
    assert_eq!(message(follow!(sign_out_by_email, "new-out", pool)), notices::PROVED_ITSELF);
    let conn = pool.get().await.unwrap();
    assert!(Device::find_by_uuid_and_user(&new, &ana.uuid, &conn).await.is_some());
}

crate::on_each_database!(cancel, 1, canceling_and_signing_the_canceler_out);

/// The mailbox alone signs none of the person's devices out: a delete by the
/// emailed link, which it starts by itself, has no such link when a device
/// cancels it, and the first email's Cancel link never becomes one, whatever
/// else on a device cancels the request.
async fn the_mailbox_alone_signs_nobody_out(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let now = Utc::now().naive_utc();
    let laptop = DeviceId::from("laptop".to_owned());

    let ana = account("ana@example.test", None, &conn).await;
    signed_in(&ana, "laptop", &conn).await;
    let delete = waiting(&ana, RequestKind::Delete, None, &conn).await;
    let canceled =
        RecoveryRequest::cancel_from(&ana.uuid, &delete.uuid, &laptop, sso_hash("out"), now, &conn).await.unwrap();
    let StateChanged::Changed(canceled) = canceled else {
        panic!("not canceled")
    };
    assert_eq!(canceled.cancel_token_hash, None);

    let mut devices = vec![ana];
    for (email, what) in [("ben@example.test", "Strict"), ("cleo@example.test", "a new recovery code")] {
        let user = account(email, Some(&signer), &conn).await;
        signed_in(&user, "laptop", &conn).await;
        let mut request = waiting(&user, RequestKind::Code, None, &conn).await;
        request.cancel_token_hash = Some(sso_hash(email));
        set_cancel_link(&request, &conn).await;
        if what == "Strict" {
            AccountRecovery::turn_strict_on(&user.uuid, false, "laptop", now, &conn).await.unwrap();
        } else {
            RecoveryCode::change(&SignedIn::of(&user), None, "laptop", now, &conn).await.unwrap().unwrap();
        }
        assert_eq!(state(&request, &conn).await, Some(RequestState::Canceled), "{what}");
        devices.push(user);
    }
    drop(conn);
    for token in ["out", "ben@example.test", "cleo@example.test"] {
        assert_eq!(refused(follow!(sign_out_by_email, token, pool)).0, 404, "{token}");
        assert_eq!(refused(follow!(cancel_by_email, token, pool)).0, 404, "{token}");
    }
    let conn = pool.get().await.unwrap();
    for user in &devices {
        assert!(Device::find_by_uuid_and_user(&laptop, &user.uuid, &conn).await.is_some(), "{}", user.email);
    }
}

async fn set_cancel_link(request: &RecoveryRequest, conn: &DbConn) {
    let (id, hash) = (request.uuid.clone(), request.cancel_token_hash.clone());
    conn.run(move |conn| {
        diesel::update(keykeeper_recovery_requests::table.filter(keykeeper_recovery_requests::uuid.eq(id)))
            .set(keykeeper_recovery_requests::cancel_token_hash.eq(hash))
            .execute(conn)
    })
    .await
    .unwrap();
}

/// A request of `kind` whose wait started, with the cancel link `token`.
async fn waiting_with_link(user: &User, kind: RequestKind, device: Option<&Device>, token: &str, conn: &DbConn) {
    let mut request = waiting(user, kind, device, conn).await;
    request.cancel_token_hash = Some(sso_hash(token));
    set_cancel_link(&request, conn).await;
}

/// The cancel email's page asks first what its link is about, a recovery or
/// a delete: the kind, the device that started it (none for a delete), and
/// when its wait started and ends. Asking changes nothing, and the link still
/// cancels after. A link that doesn't work gets just what Cancel answers it:
/// one that never was, and one whose request has ended (here the reminder's,
/// whose hash stays with the canceled request).
async fn what_a_cancel_link_is_about(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    let laptop = signed_in(&ana, "laptop", &conn).await.device;
    waiting_with_link(&ana, RequestKind::Code, Some(&laptop), "code-link", &conn).await;
    waiting_with_link(&ana, RequestKind::Delete, None, "delete-link", &conn).await;
    waiting_with_link(&ana, RequestKind::SecondStep, Some(&laptop), "ended-link", &conn).await;
    let ended = RecoveryRequest::find_by_cancel_link(&sso_hash("ended-link"), &conn).await.unwrap().unwrap();
    let now = Utc::now().naive_utc();
    let reminded = RecoveryRequest::reserve_reminder(&ended.uuid, sso_hash("ended-reminder"), now, &conn).await;
    assert!(reminded.unwrap().is_some(), "its reminder's link");
    let cancel = StateChange::Cancel {
        by: CANCELED_BY_EMAIL_LINK.to_owned(),
    };
    RecoveryRequest::change_state(&ended.uuid, cancel, now, &conn).await.unwrap();
    let code = open_of(&ana, RequestKind::Code, &conn).await.remove(0);
    let before = conn.every_row().await;
    drop(conn);

    let about = follow!(cancel_by_email_about, "code-link", pool).unwrap().into_inner();
    assert_eq!(
        about,
        json!({
            "kind": "code",
            "device": "Web vault in Firefox",
            "startedAt": format_date(&code.started_at.unwrap()),
            "endsAt": format_date(&code.ends_at.unwrap()),
            "mayCancel": true,
            "object": "keykeeperCancelLink",
        })
    );
    let about = follow!(cancel_by_email_about, "delete-link", pool).unwrap().into_inner();
    assert_eq!((&about["kind"], &about["device"]), (&json!("delete"), &Value::Null));
    assert!(about["endsAt"].is_string());
    assert_eq!(pool.get().await.unwrap().every_row().await, before, "asking changes nothing");

    let doesnt_work = "This link doesn't work any more. The request may have ended already.";
    for token in ["", "nothing", "ended-link", "ended-reminder", &sso_hash("code-link")] {
        let about = refused(follow!(cancel_by_email_about, token, pool));
        assert_eq!((about.0, about.1["message"].as_str()), (404, Some(doesnt_work)), "{token}");
        assert_eq!(about, refused(follow!(cancel_by_email, token, pool)), "{token}: as Cancel answers it");
    }
    assert_eq!(pool.get().await.unwrap().every_row().await, before, "nor a link that doesn't work");

    let canceled = follow!(cancel_by_email, "code-link", pool).unwrap().into_inner();
    assert_eq!((&canceled["id"], &canceled["kind"]), (&json!(code.uuid), &json!("code")));
    assert_eq!(refused(follow!(cancel_by_email_about, "code-link", pool)).0, 404, "not once it's canceled");
}

crate::on_each_database!(cancel_link_about, 1, what_a_cancel_link_is_about);

/// Someone's own request to turn Strict off, that an organization's policy
/// took over since, can't be canceled from its email's link any more: only
/// the policy cancels it. So the cancel email's page learns that before it
/// asks (`mayCancel`, true for every other request), and Cancel refuses it
/// with the policy's own sentence, changing nothing.
async fn a_cancel_link_to_a_policys_request(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let org = Organization::new("Acme Dental".to_owned(), "billing@example.test", None, None);
    org.save(&conn).await.unwrap();
    let ben = account("ben@example.test", None, &conn).await;
    member_of(&ben, &org, MembershipType::User, &conn).await;
    let now = Utc::now().naive_utc();
    AccountRecovery::turn_strict_on(&ben.uuid, false, "laptop", now, &conn).await.unwrap();
    let headers = signed_in(&ben, "laptop", &conn).await;
    start_turning_off(&ben, RequestKind::StrictOff, &headers, &conn).await.unwrap();
    let mut own = open_of(&ben, RequestKind::StrictOff, &conn).await.remove(0);
    own.cancel_token_hash = Some(sso_hash("strict-off-link"));
    set_cancel_link(&own, &conn).await;
    drop(conn);
    let about = follow!(cancel_by_email_about, "strict-off-link", pool).unwrap().into_inner();
    assert_eq!((&about["kind"], &about["mayCancel"]), (&json!("strict-off"), &json!(true)), "her own");

    let conn = pool.get().await.unwrap();
    let mut policy = OrgPolicy::new(org.uuid.clone(), OrgPolicyType::Strict, true, r#"{"strict":"off"}"#.to_owned());
    policy.save(&conn).await.unwrap();
    apply_strict_policies(&conn).await;
    let taken = open_of(&ben, RequestKind::StrictOff, &conn).await;
    assert_eq!((&taken[0].uuid, taken[0].started_by_policy), (&own.uuid, true), "the policy's now");
    let before = conn.every_row().await;
    drop(conn);
    let about = follow!(cancel_by_email_about, "strict-off-link", pool).unwrap().into_inner();
    assert_eq!((&about["kind"], &about["mayCancel"]), (&json!("strict-off"), &json!(false)));
    let (status, body) = refused(follow!(cancel_by_email, "strict-off-link", pool));
    let policy_refused = crate::db::models::keykeeper_recovery::POLICY_CANCEL_REFUSED;
    assert_eq!((status, body["message"].as_str()), (400, Some(policy_refused)));
    assert_eq!(pool.get().await.unwrap().every_row().await, before, "nothing changes");
}

crate::on_each_database!(cancel_link_policy, 1, a_cancel_link_to_a_policys_request);

crate::on_each_database!(mailbox_alone, 1, the_mailbox_alone_signs_nobody_out);

/// The same link followed twice at the same moment works once: the second
/// has found it before the first uses it up.
async fn the_sign_out_link_works_once(pool: DbPool) {
    use crate::db::models::keykeeper_recovery_steps::DeviceOut;

    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    let laptop = signed_in(&ana, "laptop", &conn).await.device.uuid;
    let request = waiting(&ana, RequestKind::SecondStep, None, &conn).await;
    let now = Utc::now().naive_utc();
    RecoveryRequest::cancel_from(&ana.uuid, &request.uuid, &laptop, sso_hash("out"), now, &conn).await.unwrap();
    let other = pool.another_request().await;
    let first = RecoveryRequest::sign_device_out(&ana.uuid, &laptop, Some(&request.uuid), now, &other).await.unwrap();
    assert!(matches!(first, DeviceOut::SignedOut(_)));
    assert!(RecoveryRequest::find_by_sign_out_link(&sso_hash("out"), now, &conn).await.unwrap().is_some());
    let committed = other.commit_after(std::time::Duration::from_millis(300));
    let second = RecoveryRequest::sign_device_out(&ana.uuid, &laptop, Some(&request.uuid), now, &conn).await.unwrap();
    committed.await.unwrap();
    assert!(matches!(second, DeviceOut::LinkUsed), "{second:?}");
}

crate::on_each_database!(link_once, 2, the_sign_out_link_works_once);

/// An account's id isn't secret: someone who asks about it again and again
/// without a request's token uses up nothing that its Cancel link needs, or
/// the check-up in Settings.
async fn an_id_alone_uses_nothing_up(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    let laptop = signed_in(&ana, "laptop", &conn).await;
    let mut request = waiting(&ana, RequestKind::SecondStep, None, &conn).await;
    let token = request.new_token();
    set_token(&request, &conn).await;
    request.cancel_token_hash = Some(sso_hash("keep-me"));
    set_cancel_link(&request, &conn).await;
    drop(conn);

    let ask = async |id: String, token: String| {
        let token = Json(StatusData {
            token,
        });
        status(&id, token, ip(), pool.get().await.unwrap()).await
    };
    for id in [ana.uuid.to_string(), request.uuid.clone()] {
        for _ in 0..70 {
            assert_eq!(refused(ask(id.clone(), "not-its-token".to_owned()).await).0, 404);
        }
    }
    assert_eq!(ask(request.uuid.clone(), token).await.unwrap().into_inner()["stage"], "waiting");
    let none = Json(CheckUpData {
        two_factor_provider: None,
        two_factor_token: None,
    });
    assert_eq!(refused(check_up(none, laptop, pool.get().await.unwrap()).await).0, 400);
    assert_eq!(follow!(cancel_by_email, "keep-me", pool).unwrap().into_inner()["canceled"], true);
}

crate::on_each_database!(id_alone, 1, an_id_alone_uses_nothing_up);

/// A new master password or email cancels every request in the transaction
/// that saves it, and cancels none if it's refused.
async fn a_refused_change_cancels_nothing(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    let mut row = AccountRecovery::new(&ana.uuid);
    (row.must_change_password, row.password_given) = (true, true);
    row.save(&conn).await.unwrap();
    let going = waiting(&ana, RequestKind::Code, None, &conn).await;
    let mut stale = fresh(&ana, &conn).await;
    let read = Credentials::of(&stale);
    let mut newer = fresh(&ana, &conn).await;
    newer.end_sessions_now(&conn).await.unwrap();

    stale.set_password(NEW_PASSWORD, None, true, None, &conn).await.unwrap();
    assert!(stale.save_canceling(&read, Some(CANCELED_BY_PASSWORD_CHANGE), &conn).await.is_err());
    assert_eq!(state(&going, &conn).await, Some(RequestState::Waiting));
    let must = async || {
        let row = AccountRecovery::find(&ana.uuid, &conn).await.unwrap().unwrap();
        assert_eq!(row.must_change_password, row.password_given, "both or neither");
        row.must_change_password
    };
    assert!(must().await);

    let mut now = fresh(&ana, &conn).await;
    let read = Credentials::of(&now);
    now.set_password(NEW_PASSWORD, None, true, None, &conn).await.unwrap();
    let canceled = now.save_canceling(&read, Some(CANCELED_BY_PASSWORD_CHANGE), &conn).await.unwrap();
    assert_eq!(canceled.iter().map(|r| &r.uuid).collect::<Vec<_>>(), [&going.uuid]);
    assert!(!must().await, "the next unlock needn't ask for a new one");
}

crate::on_each_database!(refused_change, 1, a_refused_change_cancels_nothing);

// ---------------------------------------------------------------------------
// The signing key, deleting, and the check-up.

/// The signing key is registered with its own signature over a challenge this
/// device was given, taken once and only when it's saved.
async fn registering_the_signing_key(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    let signed = SignedIn::of(&ana);
    let (laptop, phone) = (DeviceId::from("laptop".to_owned()), DeviceId::from("phone".to_owned()));
    let now = Utc::now().naive_utc();
    let challenge = async || {
        use crate::db::models::keykeeper_recovery::{ChallengePurpose, RecoveryChallenge};
        let made = RecoveryChallenge::new(&ana.uuid, &laptop, ChallengePurpose::Register, now);
        made.replace(&conn).await.unwrap();
        made.challenge
    };
    let (first, second) = (Signer::new(), Signer::new());
    let given = challenge().await;
    let key = signing::registered_key(&ana.uuid, &first.public_key(), &given, &first.register(&ana.uuid, &given));
    let key = key.unwrap();
    let borrowed = signing::registered_key(&ana.uuid, &first.public_key(), &given, &second.register(&ana.uuid, &given));
    assert!(borrowed.is_err(), "another key's signature");
    let save = async |device: &DeviceId, key: &str, given: &str| {
        AccountRecovery::register_signing_key(&signed, device, key.to_owned(), given.to_owned(), now, &conn)
            .await
            .unwrap()
    };
    assert_eq!(save(&phone, &key, &given).await, Err(NotMade::Challenge), "another device's challenge");
    assert_eq!(save(&laptop, &key, &given).await, Ok(false));
    assert_eq!(save(&laptop, &key, &given).await, Err(NotMade::Challenge), "used once");
    assert_eq!(save(&laptop, &key, &challenge().await).await, Ok(false), "the same key again replaces nothing");
    assert_eq!(save(&laptop, &second.public_key(), &challenge().await).await, Ok(true));
    let mut profile = json!({});
    crate::db::models::keykeeper_recovery::put_in_profile(&mut profile, &ana.uuid, &conn).await.unwrap();
    assert_eq!(profile["keykeeperSigningKey"], second.public_key());
    assert_eq!(
        (&profile["keykeeperMustChangePassword"], &profile["keykeeperStrict"], &profile["keykeeperRecoveryCode"]),
        (&json!(false), &json!(false), &json!(false))
    );
}

crate::on_each_database!(signing_key, 1, registering_the_signing_key);

/// The emailed link waits 7 days, once at a time; Cancel keeps the account;
/// at its end the account goes, unless it's an organization's only owner's,
/// which is kept; and Strict has no such link. Deleting at once takes the
/// master password.
async fn deleting_by_the_emailed_link(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    SENDS_EMAIL.scope(true, deleting_with_email(&conn)).await;
}

/// The emailed link, made now, is followed: what it answers.
async fn followed(user: &User, conn: &DbConn) -> ApiResult<Value> {
    let link = crate::auth::generate_delete_claims(&fresh(user, conn).await).unwrap();
    delete_link_followed(user, link, &ip().ip, conn).await.map(Json::into_inner)
}

/// As if the request's reminder had gone out.
/// As if the request's reminder had gone out at `at`.
async fn reminded_at(request: &RecoveryRequest, token: &str, at: NaiveDateTime, conn: &DbConn) {
    let reserved = RecoveryRequest::reserve_reminder(&request.uuid, sso_hash(token), at, conn).await.unwrap();
    assert!(reserved.is_some(), "reserved");
    RecoveryRequest::reminder_accepted(&request.uuid, sso_hash(token), at, conn).await.unwrap();
}

/// As if it had gone out more than a day ago.
async fn reminded(request: &RecoveryRequest, conn: &DbConn) {
    reminded_at(request, "reminder", Utc::now().naive_utc() - TimeDelta::hours(25), conn).await;
}

async fn deleting_with_email(conn: &DbConn) {
    for none in [None, Some("")] {
        assert!(deleting(none).is_err(), "an emailed one-time code isn't enough");
    }
    assert!(deleting(Some("a hash")).is_ok());

    let ana = account("ana@example.test", None, conn).await;
    let first = followed(&ana, conn).await.unwrap();
    let again = followed(&ana, conn).await.unwrap();
    let asked = open_of(&ana, RequestKind::Delete, conn).await;
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].ends_at.unwrap() - asked[0].started_at.unwrap(), TimeDelta::days(7));
    // The page says when: the request's end, and the same end again while
    // it waits.
    let ends = json!({ "endsAt": format_date(&asked[0].ends_at.unwrap()), "object": "keykeeperDeleteRequest" });
    assert_eq!((&first, &again), (&ends, &ends));
    clock::run(Utc::now().naive_utc(), conn).await;
    assert!(User::find_by_uuid(&ana.uuid, conn).await.is_some());
    let now = Utc::now().naive_utc();
    let laptop = DeviceId::from("laptop".to_owned());
    let before = fresh(&ana, conn).await.security_stamp;
    RecoveryRequest::cancel_from(&ana.uuid, &asked[0].uuid, &laptop, sso_hash("x"), now, conn).await.unwrap();
    end_wait(&asked[0].uuid, conn).await;
    clock::run(Utc::now().naive_utc(), conn).await;
    assert_eq!(fresh(&ana, conn).await.security_stamp, before, "it keeps the account, and signs nobody out");

    followed(&ana, conn).await.unwrap();
    let asked = open_of(&ana, RequestKind::Delete, conn).await.remove(0);
    reminded(&asked, conn).await;
    end_wait(&asked.uuid, conn).await;
    clock::run(Utc::now().naive_utc(), conn).await;
    assert!(User::find_by_uuid(&ana.uuid, conn).await.is_none());

    let org = Organization::new("Smith Family".to_owned(), "billing@example.test", None, None);
    org.save(conn).await.unwrap();
    let owner = account("owner@example.test", None, conn).await;
    member_of(&owner, &org, MembershipType::Owner, conn).await;
    followed(&owner, conn).await.unwrap();
    let asked = open_of(&owner, RequestKind::Delete, conn).await.remove(0);
    end_wait(&asked.uuid, conn).await;
    clock::run(Utc::now().naive_utc(), conn).await;
    assert!(User::find_by_uuid(&owner.uuid, conn).await.is_some());
    assert_eq!(state(&asked, conn).await, Some(RequestState::Expired));
    let told = sent("owner@example.test").pop().unwrap();
    assert!(told.starts_with("NotDeleted") && told.contains(r#"only_owner_of: ["Smith Family"]"#), "{told}");

    let strict = account("strict@example.test", None, conn).await;
    AccountRecovery::turn_strict_on(&strict.uuid, false, "laptop", now, conn).await.unwrap();
    let refused = followed(&strict, conn).await.unwrap_err();
    assert!(refused.message().contains("set to Strict"), "{}", refused.message());
    assert!(open_of(&strict, RequestKind::Delete, conn).await.is_empty());
}

crate::on_each_database!(delete_link, 1, deleting_by_the_emailed_link);

/// A delete an organization's only owner asked for says so wherever it says
/// when: the link's answer, the devices' list (`put_only_owner_of`), and the
/// emails name the organizations that keep the account. Only those: not one
/// with another confirmed owner, one they're an admin or a member of, one
/// whose owner they were only invited to be, or anyone else's. Once each has
/// another owner, nothing keeps the account, and nothing says so.
async fn an_only_owner_is_told_the_account_stays(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let maria = account("maria@example.test", None, &conn).await;
    let ben = account("ben@example.test", None, &conn).await;
    let org = async |name: &str| {
        let org = Organization::new(name.to_owned(), "billing@example.test", None, None);
        org.save(&conn).await.unwrap();
        org
    };
    let lone = org("Harbor Print Co").await;
    member_of(&maria, &lone, MembershipType::Owner, &conn).await;
    member_of(&ben, &lone, MembershipType::Admin, &conn).await;
    let family = org("Delgado Family").await;
    member_of(&maria, &family, MembershipType::Owner, &conn).await;
    let mut invited = member_of(&ben, &family, MembershipType::Owner, &conn).await;
    invited.status = MembershipStatus::Accepted as i32;
    invited.save(&conn).await.unwrap();
    let shared = org("Harbor Signs").await;
    member_of(&maria, &shared, MembershipType::Owner, &conn).await;
    member_of(&ben, &shared, MembershipType::Owner, &conn).await;
    for (name, role) in [("Pier Cafe", MembershipType::Admin), ("Dock Books", MembershipType::User)] {
        let theirs = org(name).await;
        member_of(&ben, &theirs, MembershipType::Owner, &conn).await;
        member_of(&maria, &theirs, role, &conn).await;
    }
    let not_yet = org("Quay Bikes").await;
    let mut asked = member_of(&maria, &not_yet, MembershipType::Owner, &conn).await;
    asked.status = MembershipStatus::Invited as i32;
    asked.save(&conn).await.unwrap();

    let keep = json!(["Delgado Family", "Harbor Print Co"]);
    let first = followed(&maria, &conn).await.unwrap();
    let again = followed(&maria, &conn).await.unwrap();
    assert_eq!((&first["onlyOwnerOf"], &again["onlyOwnerOf"]), (&keep, &keep));
    let named = r#"only_owner_of: ["Delgado Family", "Harbor Print Co"]"#;
    let told = |kind: &str| sent("maria@example.test").into_iter().rfind(|n| n.starts_with(kind)).unwrap_or_default();
    assert!(told("DeleteStarted").contains(named), "{}", told("DeleteStarted"));

    let request = open_of(&maria, RequestKind::Delete, &conn).await.remove(0);
    let mut listed = json!({ "kind": "delete" });
    put_only_owner_of(&mut listed, &request, &conn).await;
    assert_eq!(listed["onlyOwnerOf"], keep);
    // Only a delete: nothing else about the account ends for it.
    let other = waiting(&maria, RequestKind::Code, None, &conn).await;
    let mut listed = json!({ "kind": "code" });
    put_only_owner_of(&mut listed, &other, &conn).await;
    assert_eq!(listed, json!({ "kind": "code" }));
    // Ben owns others' organizations beside another owner, or alone: his own
    // delete names his alone.
    let bens = followed(&ben, &conn).await.unwrap();
    assert_eq!(bens["onlyOwnerOf"], json!(["Dock Books", "Pier Cafe"]));

    // The day before.
    let day_before = request.ends_at.unwrap() - TimeDelta::hours(23);
    SENDS_EMAIL.scope(true, MAIL_WORKS.scope(true, job_at(day_before, &conn))).await;
    assert!(told("Reminder").contains(named), "{}", told("Reminder"));

    // Each gets another owner: nothing keeps the account.
    invited.status = MembershipStatus::Confirmed as i32;
    invited.save(&conn).await.unwrap();
    let cy = account("cy@example.test", None, &conn).await;
    member_of(&cy, &lone, MembershipType::Owner, &conn).await;
    let now = followed(&maria, &conn).await.unwrap();
    assert_eq!(now.get("onlyOwnerOf"), None, "{now}");
}

crate::on_each_database!(only_owner_told, 1, an_only_owner_is_told_the_account_stays);

/// An emailed delete link holds for the account as it was when it was made:
/// not after a Cancel, however it was canceled, a new master password, or
/// another email, nor for another account. One made since works.
async fn a_delete_link_ends(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let link = async |user: &User| crate::auth::generate_delete_claims(&fresh(user, &conn).await).unwrap();
    let follow = async |user: &User, link| {
        let user = fresh(user, &conn).await;
        delete_link_followed(&user, link, &ip().ip, &conn).await.map(drop).map_err(|e| e.message().to_owned())
    };
    let ended = Err("This link doesn't work any more. Ask for a new one from the sign-in page.".to_owned());
    let now = || Utc::now().naive_utc();
    for (email, what) in [
        ("a@example.test", "Keep my account, from a device"),
        ("b@example.test", "Keep my account, from the email"),
        ("c@example.test", "a new master password"),
        ("d@example.test", "a new email"),
        ("e@example.test", "Deauthorize sessions"),
    ] {
        let user = account(email, None, &conn).await;
        let (used, unused) = (link(&user).await, link(&user).await);
        follow(&user, used).await.unwrap();
        let request = open_of(&user, RequestKind::Delete, &conn).await.remove(0);
        let mut changed = fresh(&user, &conn).await;
        let read = Credentials::of(&changed);
        match what {
            "Keep my account, from a device" => {
                let laptop = DeviceId::from("laptop".to_owned());
                let hash = sso_hash("out");
                RecoveryRequest::cancel_from(&user.uuid, &request.uuid, &laptop, hash, now(), &conn).await.unwrap();
            }
            "Keep my account, from the email" => {
                let cancel = StateChange::Cancel {
                    by: CANCELED_BY_EMAIL_LINK.to_owned(),
                };
                RecoveryRequest::change_state(&request.uuid, cancel, now(), &conn).await.unwrap();
            }
            "a new master password" => {
                changed.set_password(NEW_PASSWORD, None, true, None, &conn).await.unwrap();
                changed.save_canceling(&read, Some(CANCELED_BY_PASSWORD_CHANGE), &conn).await.unwrap();
            }
            "a new email" => {
                changed.email = format!("new-{email}");
                changed.save_canceling(&read, Some(CANCELED_BY_EMAIL_CHANGE), &conn).await.unwrap();
            }
            _ => {
                let cancel = StateChange::Cancel {
                    by: "laptop".to_owned(),
                };
                // Canceled before the link was made, so only the stamp ends it.
                let before = now() - TimeDelta::hours(1);
                RecoveryRequest::change_state(&request.uuid, cancel, before, &conn).await.unwrap();
                changed.end_sessions_now(&conn).await.unwrap();
            }
        }
        assert_eq!(follow(&user, unused).await, ended, "{what}");
        assert!(open_of(&user, RequestKind::Delete, &conn).await.is_empty(), "{what}");
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        follow(&user, link(&user).await).await.unwrap();
        assert_eq!(open_of(&user, RequestKind::Delete, &conn).await.len(), 1, "{what}: a new one works");
    }
    let (ana, ben) = (account("ana@x.test", None, &conn).await, account("ben@x.test", None, &conn).await);
    assert_eq!(follow(&ben, link(&ana).await).await, ended, "another account's");
}

crate::on_each_database!(delete_link_ends, 1, a_delete_link_ends);

/// Nobody's account is deleted without its reminder, or on time the job
/// didn't run. After hours in which it didn't (the server was down, or a
/// backup from then was restored), every wait ends as much later as it stood
/// still, once; and a delete gets another reminder, with a day to answer it.
/// A job that's a little late, or a wait that had ended before, moves nothing.
async fn after_an_outage(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    SENDS_EMAIL.scope(true, an_outage(&conn)).await;
}

async fn an_outage(conn: &DbConn) {
    let start = Utc::now().naive_utc();
    let row = async |request: &RecoveryRequest| RecoveryRequest::find(&request.uuid, conn).await.unwrap().unwrap();
    let ends = async |request: &RecoveryRequest| row(request).await.ends_at.unwrap();
    let ana = account("ana@example.test", None, conn).await;
    let there = async || User::find_by_uuid(&ana.uuid, conn).await.is_some();
    clock::run(start, conn).await;
    let delete = waiting(&ana, RequestKind::Delete, None, conn).await;
    let code = waiting(&ana, RequestKind::Code, None, conn).await;
    let ended = waiting(&ana, RequestKind::SecondStep, None, conn).await;
    end_wait(&ended.uuid, conn).await;
    let before = (ends(&delete).await, ends(&code).await, ends(&ended).await);

    clock::run(start + TimeDelta::minutes(90), conn).await;
    assert_eq!((ends(&delete).await, ends(&code).await, ends(&ended).await), before, "late, but not an outage");

    // Down from an hour and a half in, for longer than the whole wait.
    let back = start + TimeDelta::days(8);
    clock::run(back, conn).await;
    assert!(there().await, "nobody could cancel it");
    let moved = back - (start + TimeDelta::minutes(90));
    let near = |got: NaiveDateTime, expected: NaiveDateTime| (got - expected).abs() <= TimeDelta::minutes(1);
    assert!(near(ends(&delete).await, before.0 + moved), "{:?}", ends(&delete).await);
    assert!(near(ends(&code).await, before.1 + moved), "{:?}", ends(&code).await);
    assert_eq!(ends(&ended).await, before.2, "it had ended before");
    let once = ends(&delete).await;
    clock::run(back + TimeDelta::minutes(1), conn).await;
    assert_eq!(ends(&delete).await, once, "once");

    // Its day comes, and the reminder can't be sent: the account stays, and
    // it's tried again an hour later, a day before the end.
    let run_at = async |at: NaiveDateTime| {
        RecoveryRequest::catch_up(at - TimeDelta::minutes(1), |_| None, conn).await.unwrap();
        clock::run(at, conn).await;
    };
    let day_before = once - TimeDelta::hours(20);
    run_at(day_before).await;
    assert_eq!(row(&delete).await.reminder_token_hash, None, "this test's server can't send it");
    assert_eq!(ends(&delete).await, day_before + TimeDelta::hours(25));
    // Past its end without one, however that came about.
    end_at(&delete, day_before, conn).await;
    let late = day_before + TimeDelta::hours(3);
    RecoveryRequest::catch_up(late, |_| None, conn).await.unwrap();
    assert!(!RecoveryRequest::take_delete(&delete.uuid, late, conn).await.unwrap());
    assert_eq!(ends(&delete).await, late + TimeDelta::hours(24));
    assert!(there().await);

    // It went out. Down again just before the end: another one goes, with
    // another day, and the first one's link still cancels.
    reminded_at(&delete, "reminder", late, conn).await;
    end_at(&delete, late + TimeDelta::minutes(5), conn).await;
    let back = late + TimeDelta::hours(30);
    RecoveryRequest::catch_up(back, |after| Some(after + TimeDelta::minutes(1)), conn).await.unwrap();
    assert_eq!((ends(&delete).await, row(&delete).await.reminder_token_hash), (back + TimeDelta::hours(24), None));
    let found = RecoveryRequest::find_by_cancel_link(&sso_hash("reminder"), conn).await.unwrap();
    assert_eq!(found.map(|r| r.uuid), Some(delete.uuid.clone()));

    // With its reminder out and its day over, the account goes.
    reminded_at(&delete, "another", back, conn).await;
    run_at(back + TimeDelta::hours(23)).await;
    assert!(there().await);
    run_at(back + TimeDelta::hours(24)).await;
    assert!(!there().await);
}

async fn end_at(request: &RecoveryRequest, at: NaiveDateTime, conn: &DbConn) {
    let id = request.uuid.clone();
    conn.run(move |conn| {
        diesel::update(keykeeper_recovery_requests::table.filter(keykeeper_recovery_requests::uuid.eq(id)))
            .set(keykeeper_recovery_requests::ends_at.eq(Some(at)))
            .execute(conn)
    })
    .await
    .unwrap();
}

crate::on_each_database!(outage, 1, after_an_outage);

/// Two servers on one database come back from the same outage: it counts
/// once.
async fn an_outage_counts_once(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    let start = Utc::now().naive_utc();
    let next = |after: NaiveDateTime| Some(after + TimeDelta::minutes(1));
    RecoveryRequest::catch_up(start, next, &conn).await.unwrap();
    let request = waiting(&ana, RequestKind::Code, None, &conn).await;
    let back = start + TimeDelta::days(1);
    let other = pool.another_request().await;
    assert_eq!(RecoveryRequest::catch_up(back, next, &other).await.unwrap(), 1);
    let committed = other.commit_after(std::time::Duration::from_millis(300));
    assert_eq!(RecoveryRequest::catch_up(back, next, &conn).await.unwrap(), 0);
    committed.await.unwrap();
    let now = RecoveryRequest::find(&request.uuid, &conn).await.unwrap().unwrap();
    assert!(now.ends_at.unwrap() - request.ends_at.unwrap() <= TimeDelta::days(1));
}

crate::on_each_database!(outage_once, 2, an_outage_counts_once);

/// A delete that was taken, whose person became an organization's only owner
/// before the account went, ends and says so instead of failing at every run;
/// one a server that stopped sending email can't remind of is canceled; and
/// both are cleaned up after 90 days, as every request that ended is.
async fn deletes_that_cant_go_on(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let now = Utc::now().naive_utc();
    let owner = account("owner@example.test", None, &conn).await;
    let taken = waiting(&owner, RequestKind::Delete, None, &conn).await;
    reminded(&taken, &conn).await;
    end_wait(&taken.uuid, &conn).await;
    assert!(RecoveryRequest::take_delete(&taken.uuid, now, &conn).await.unwrap());
    let org = Organization::new("Smith Family".to_owned(), "billing@example.test", None, None);
    org.save(&conn).await.unwrap();
    member_of(&owner, &org, MembershipType::Owner, &conn).await;
    let ben = account("ben@example.test", None, &conn).await;
    let no_email = waiting(&ben, RequestKind::Delete, None, &conn).await;

    clock::run(now + TimeDelta::minutes(11), &conn).await;
    assert!(User::find_by_uuid(&owner.uuid, &conn).await.is_some());
    let ended = RecoveryRequest::find(&taken.uuid, &conn).await.unwrap().unwrap();
    assert_eq!((ended.state(), ended.canceled_by.as_deref()), (Some(RequestState::Expired), Some("only-owner")));
    let canceled = RecoveryRequest::find(&no_email.uuid, &conn).await.unwrap().unwrap();
    assert_eq!(
        (canceled.state(), canceled.canceled_by.as_deref()),
        (Some(RequestState::Canceled), Some(CANCELED_BY_NO_EMAIL))
    );

    clock::run(now + TimeDelta::days(89), &conn).await;
    assert!(state(&taken, &conn).await.is_some() && state(&no_email, &conn).await.is_some());
    clock::run(now + TimeDelta::days(91), &conn).await;
    assert_eq!((state(&taken, &conn).await, state(&no_email, &conn).await), (None, None));
}

crate::on_each_database!(stuck_deletes, 1, deletes_that_cant_go_on);

/// The check-up is due a week after the second step was set up, if nothing
/// has used it since. A remembered device isn't a use.
async fn the_check_up(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    second_step_set_up(&ana.uuid, &conn).await;
    let due = async |days: i64| {
        let row = AccountRecovery::find(&ana.uuid, &conn).await.unwrap().unwrap();
        row.second_step_due(Utc::now().naive_utc() + TimeDelta::days(days))
    };
    assert!(!due(6).await);
    assert!(due(7).await);
    second_step_worked(&ana.uuid, TwoFactorType::Remember as i32, &conn).await;
    second_step_worked(&ana.uuid, TwoFactorType::RecoveryCode as i32, &conn).await;
    assert!(due(7).await);
    second_step_worked(&ana.uuid, TwoFactorType::Authenticator as i32, &conn).await;
    assert!(!due(30).await);
    second_step_set_up(&ana.uuid, &conn).await;
    assert!(due(7).await, "set up again, it counts from then");
}

crate::on_each_database!(check_up_due, 1, the_check_up);

/// Requests nobody went on with end, and a server that stopped sending email
/// cancels the ones that need it, and says so to the account.
async fn what_the_clock_ends(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let ana = account("ana@example.test", Some(&signer), &conn).await;
    let device = Device::new(DeviceId::from("new".to_owned()), ana.uuid.clone(), "firefox".to_owned(), 10);
    let now = Utc::now().naive_utc();
    let asked = RecoveryRequest::asking(&ana.uuid, RequestKind::Code, &device, "203.0.113.7", now, &conn);
    let asked = asked.await.unwrap();
    let lost = waiting(&ana, RequestKind::SecondStep, None, &conn).await;
    let with_code = waiting(&ana, RequestKind::Code, None, &conn).await;
    AccountRecovery::server_sent_email(&ana.uuid, true, &conn).await.unwrap();

    clock::run(now, &conn).await;
    assert_eq!(state(&asked, &conn).await, Some(RequestState::SecondStep));
    assert_eq!(state(&lost, &conn).await, Some(RequestState::Canceled), "this server sends no email");
    assert_eq!(state(&with_code, &conn).await, Some(RequestState::Waiting), "a recovery code still works");
    let mut profile = json!({});
    crate::db::models::keykeeper_recovery::put_in_profile(&mut profile, &ana.uuid, &conn).await.unwrap();
    assert_eq!(profile["keykeeperEmailStopped"], true);

    // The job has run all along.
    let run_at = async |at: NaiveDateTime| {
        RecoveryRequest::catch_up(at - TimeDelta::minutes(1), |_| None, &conn).await.unwrap();
        clock::run(at, &conn).await;
    };
    run_at(now + TimeDelta::hours(1)).await;
    assert_eq!(state(&asked, &conn).await, Some(RequestState::Expired));
    run_at(now + TimeDelta::days(32)).await;
    assert_eq!(state(&with_code, &conn).await, Some(RequestState::Waiting), "its device may still come back");
    run_at(now + TimeDelta::days(34)).await;
    assert_eq!(state(&with_code, &conn).await, Some(RequestState::Expired));
}

crate::on_each_database!(clock_ends, 1, what_the_clock_ends);

/// The tables a finish writes that nothing here reads otherwise.
#[rocket::async_test]
async fn a_deleted_account_takes_its_rows_with_it() {
    let conn = DbPool::for_test().await;
    let ana = account("ana@example.test", Some(&Signer::new()), &conn).await;
    authenticator(&ana, &conn).await;
    waiting(&ana, RequestKind::Code, None, &conn).await;
    ana.delete(&conn).await.unwrap();
    let left: (i64, i64, i64, i64) = conn
        .run(|conn| {
            (
                keykeeper_recovery_requests::table.count().get_result(conn).unwrap(),
                keykeeper_sign_in_history::table.count().get_result(conn).unwrap(),
                twofactor::table.count().get_result(conn).unwrap(),
                users::table.count().get_result(conn).unwrap(),
            )
        })
        .await;
    assert_eq!(left, (0, 0, 0, 0));
    assert!(RecoveryCode::find(&ana.uuid, &conn).await.unwrap().is_none());
}

// ---------------------------------------------------------------------------
// A code replaced, a rule that came later, and the limits in time.

/// A request that got as far as `stage`, with the vectors' first code.
async fn as_far_as(user: &User, stage: RequestState, conn: &DbConn) -> RecoveryRequest {
    let device = Device::new(DeviceId::from("new".to_owned()), user.uuid.clone(), "firefox".to_owned(), 10);
    let now = Utc::now().naive_utc();
    let none = RequestSecondStep::NoTwoStep;
    let asked = async || {
        RecoveryRequest::asking(&user.uuid, RequestKind::Code, &device, "203.0.113.7", now, conn).await.unwrap()
    };
    let request = match stage {
        RequestState::SecondStep => asked().await,
        RequestState::Email => {
            match asked().await.ask_email_code(none, sso_hash("token"), sso_hash("12345678"), now, conn).await.unwrap()
            {
                EmailAsked::Asked(request) => request,
                other => panic!("{other:?}"),
            }
        }
        RequestState::Waiting => waiting(user, RequestKind::Code, Some(&device), conn).await,
        RequestState::Released => released(user, none, conn).await.0,
        _ => unreachable!("{stage:?}"),
    };
    assert_eq!(request.state(), Some(stage));
    request
}

/// A new recovery code, or turning it off, ends every request made with the
/// old one, wherever it got to, so a sheet someone else has takes nothing
/// from then on. A lost second step, which has nothing to do with the code,
/// goes on.
async fn a_new_code_ends_what_the_old_one_started(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let stages = [RequestState::SecondStep, RequestState::Email, RequestState::Waiting, RequestState::Released];
    for (n, stage) in stages.into_iter().enumerate() {
        for replaced in [true, false] {
            let what = format!("{stage:?}, replaced: {replaced}");
            let ana = account(&format!("ana-{n}-{replaced}@example.test"), Some(&signer), &conn).await;
            let request = as_far_as(&ana, stage, &conn).await;
            let lost = waiting(&ana, RequestKind::SecondStep, None, &conn).await;
            let now = Utc::now().naive_utc();
            let new = replaced.then(|| RecoveryCode::new(&ana.uuid, &code(1).1, &code(1).2, now).unwrap());
            let signed = SignedIn::of(&fresh(&ana, &conn).await);
            let changed = RecoveryCode::change(&signed, new, "laptop", now, &conn).await.unwrap().unwrap();
            assert!(changed.changed, "{what}");
            assert_eq!(changed.canceled.iter().map(|r| &r.uuid).collect::<Vec<_>>(), [&request.uuid], "{what}");
            let ended = RecoveryRequest::find(&request.uuid, &conn).await.unwrap().unwrap();
            assert_eq!(ended.state(), Some(RequestState::Canceled), "{what}");
            assert_eq!(ended.canceled_by.as_deref(), Some("laptop"), "{what}");
            assert_eq!(state(&lost, &conn).await, Some(RequestState::Waiting), "{what}");

            // Its device, with everything it had.
            let entered =
                RecoveryRequest::enter_email_code(&request.uuid, sso_hash("12345678"), sso_hash("c"), now, &conn);
            assert!(matches!(entered.await.unwrap(), CodeEntered::Right(Started::Gone)), "{what}");
            end_wait(&request.uuid, &conn).await;
            for n in [0, 1] {
                let (proof, ..) = code(n);
                let released = RecoveryRequest::release_code(&request.uuid, &proof, sso_hash("r"), now, &conn);
                let released = released.await.unwrap();
                assert!(
                    matches!(released, Some(CodeReleased::Ended(_) | CodeReleased::NotRight)),
                    "{what}: {released:?}"
                );
            }
            let kept = RecoveryCode::find(&ana.uuid, &conn).await.unwrap();
            assert_eq!(kept.is_some_and(|kept| kept.proof_matches(&code(1).0)), replaced, "{what}");
        }
    }

    // One waiting for its code by email doesn't go on once the server sends
    // none, even before the job cancels it.
    let ben = account("ben@example.test", Some(&signer), &conn).await;
    let request = as_far_as(&ben, RequestState::Email, &conn).await;
    let device = DeviceId::from("new".to_owned());
    let (proof, ..) = code(0);
    let entered = GrantFields {
        request_id: Some(&request.uuid),
        request_token: Some("token"),
        email_code: Some("12345678"),
        ..fields(&device, "ben@example.test", &proof)
    };
    assert_eq!(message(code_grant(&entered, &ip(), &conn).await), EMAIL_STOPPED);
    let with_email = SENDS_EMAIL.scope(true, code_grant(&entered, &ip(), &conn)).await;
    assert_eq!(stage_of(with_email)["stage"], "waiting");

    // One with its recovery session open can't finish with it.
    let ana = account("ana@example.test", Some(&signer), &conn).await;
    let (request, session, challenge) = released(&ana, RequestSecondStep::NoTwoStep, &conn).await;
    let signed = SignedIn::of(&fresh(&ana, &conn).await);
    let now = Utc::now().naive_utc();
    RecoveryCode::change(&signed, None, "laptop", now, &conn).await.unwrap().unwrap();
    let before = conn.every_row().await;
    let data = finish_data(&signer, &ana.uuid, &request.uuid, &challenge, 1);
    assert_eq!(refused(finish_with(&session, &data, &ip(), &conn).await).0, 401);
    assert_eq!(conn.every_row().await, before);
}

crate::on_each_database!(new_code, 1, a_new_code_ends_what_the_old_one_started);

/// Someone who becomes an organization's admin, whose role requires two-step
/// login, while their request that skips it waits: it's refused at its
/// release and at its finish, on both paths, for as long as the rule covers
/// them. One that passed the second step goes on, and so does the request of
/// an admin whose only method is Duo, which doesn't count here: they set one
/// up again at their next sign-in.
async fn a_rule_that_comes_later(pool: DbPool) {
    crate::auth::signing_key_for_tests();
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let org = Organization::new("Acme Dental".to_owned(), "billing@example.test", None, None);
    org.save(&conn).await.unwrap();
    OrgAdminTwoStep::set(&org.uuid, TwoStepScope::Admins, &conn).await.unwrap();
    // Nobody else runs Acme Dental, and she has no two-step recovery code:
    // only that it can't be skipped.
    let cant = "Acme Dental requires two-step login, so it can't be skipped.";
    let device = DeviceId::from("new".to_owned());

    // The code, with "I lost my second step too".
    let ana = account("ana@example.test", Some(&signer), &conn).await;
    authenticator(&ana, &conn).await;
    let (request, session, challenge) = released(&ana, RequestSecondStep::NotCounted, &conn).await;
    let member = member_of(&ana, &org, MembershipType::Admin, &conn).await;
    let data = finish_data(&signer, &ana.uuid, &request.uuid, &challenge, 1);
    let before = rows_but_the_clock(&conn).await;
    assert_eq!(message(finish_with(&session, &data, &ip(), &conn).await), cant);
    let (proof, ..) = code(0);
    let back = |id| GrantFields {
        request_id: Some(id),
        request_token: Some("token"),
        ..fields(&device, "ana@example.test", &proof)
    };
    assert_eq!(message(code_grant(&back(&request.uuid), &ip(), &conn).await), cant, "a fresh session");
    assert_eq!(rows_but_the_clock(&conn).await, before);
    // Not released yet, it isn't.
    let mut unreleased = waiting(&ana, RequestKind::Code, None, &conn).await;
    unreleased.set_second_step(RequestSecondStep::NotCounted);
    unreleased.token_hash = Some(sso_hash("token"));
    (unreleased.device_uuid, unreleased.device_type) = (Some(device.clone()), Some(10));
    save_whole(&unreleased, &conn).await;
    assert_eq!(stage_of(code_grant(&back(&unreleased.uuid), &ip(), &conn).await)["stage"], "waiting");
    end_wait(&unreleased.uuid, &conn).await;
    assert_eq!(message(code_grant(&back(&unreleased.uuid), &ip(), &conn).await), cant);
    assert_eq!(state(&unreleased, &conn).await, Some(RequestState::Waiting));
    // She isn't an admin any more.
    member.delete(&conn).await.unwrap();
    finish_with(&session, &data, &ip(), &conn).await.unwrap();
    assert!(fresh(&ana, &conn).await.check_valid_password(NEW_PASSWORD));

    // A lost second step.
    let mut ben = account("ben@example.test", None, &conn).await;
    authenticator(&ben, &conn).await;
    let mut laptop = signed_in(&ben, "laptop", &conn).await.device;
    let mut lost = waiting(&ben, RequestKind::SecondStep, Some(&laptop), &conn).await;
    let token = lost.new_token();
    set_token(&lost, &conn).await;
    end_wait(&lost.uuid, &conn).await;
    member_of(&ben, &org, MembershipType::Admin, &conn).await;
    let id = laptop.uuid.clone();
    let back = GrantFields {
        request_id: Some(&lost.uuid),
        request_token: Some(&token),
        ..fields(&id, "ben@example.test", "")
    };
    let answer = SENDS_EMAIL.scope(true, lost_second_step(&back, &mut ben, &mut laptop, &ip(), &conn)).await;
    assert_eq!(answer.unwrap_err().message(), cant);
    assert_eq!(state(&lost, &conn).await, Some(RequestState::Waiting));
    assert!(!TwoFactor::find_by_user(&ben.uuid, &conn).await.is_empty());

    // The second step passed; and only Duo, which doesn't count here.
    for (email, method, second_step) in [
        ("cleo@example.test", TwoFactorType::Authenticator as i32, RequestSecondStep::Authenticator),
        ("dev@example.test", TwoFactorType::Duo as i32, RequestSecondStep::NotCounted),
    ] {
        let user = account(email, Some(&signer), &conn).await;
        let kind = TwoFactorType::from_i32(method).unwrap();
        TwoFactor::new(user.uuid.clone(), kind, SECRET.to_owned()).save(&conn).await.unwrap();
        member_of(&user, &org, MembershipType::Admin, &conn).await;
        let (request, session, challenge) = released(&user, second_step, &conn).await;
        let data = finish_data(&signer, &user.uuid, &request.uuid, &challenge, 1);
        let answer = finish_with(&session, &data, &ip(), &conn).await;
        assert_eq!(state(&request, &conn).await, Some(RequestState::Done), "{email}");
        assert!(fresh(&user, &conn).await.check_valid_password(NEW_PASSWORD), "{email}");
        if method == TwoFactorType::Duo as i32 {
            // Its two-step login is off now, and the rule still covers her:
            // a setup session only, and no session that opens the vault.
            let (_, body) = refused(answer);
            assert!(body["KeykeeperTwoStepSetup"].is_string(), "{body}");
            assert!(body.get("access_token").is_none() && body.get("refresh_token").is_none());
            assert!(TwoFactor::find_by_user(&user.uuid, &conn).await.is_empty());
        } else {
            assert!(answer.unwrap().into_inner()["access_token"].is_string(), "{email}");
        }
    }
}

/// Every row, but when the server last checked its clock, which a release
/// keeps (`clock::catch_up`).
async fn rows_but_the_clock(conn: &DbConn) -> std::collections::BTreeMap<String, Vec<String>> {
    let mut rows = conn.every_row().await;
    rows.remove("keykeeper_recovery_job");
    rows
}

pub(super) async fn save_whole(request: &RecoveryRequest, conn: &DbConn) {
    let row = request.clone();
    conn.run(move |conn| {
        diesel::update(keykeeper_recovery_requests::table.filter(keykeeper_recovery_requests::uuid.eq(&row.uuid)))
            .set(&row)
            .execute(conn)
    })
    .await
    .unwrap();
}

crate::on_each_database!(later_rule, 1, a_rule_that_comes_later);

/// A legacy contact `grantor` approved, for takeover.
pub async fn approved_contact(grantor: &User, conn: &DbConn) -> crate::db::models::EmergencyAccessId {
    use crate::db::models::{EmergencyAccess, EmergencyAccessStatus, EmergencyAccessType};
    let mut contact = EmergencyAccess::new(
        grantor.uuid.clone(),
        format!("contact-of-{}", grantor.email),
        EmergencyAccessStatus::RecoveryApproved as i32,
        EmergencyAccessType::Takeover as i32,
        7,
    );
    contact.key_encrypted = Some("2.wrapped".to_owned());
    contact.recovery_initiated_at = Some(Utc::now().naive_utc());
    contact.save(conn).await.unwrap();
    contact.uuid
}

/// A legacy contact's status.
pub async fn contact_status(grantor: &User, contact: &crate::db::models::EmergencyAccessId, conn: &DbConn) -> i32 {
    crate::db::models::EmergencyAccess::find_by_uuid_and_grantor_uuid(contact, &grantor.uuid, conn)
        .await
        .unwrap()
        .status
}

/// What `finish_recovery` takes from a device whose request was released.
async fn a_finish(user: &User, request: &str, session: RecoverySession, conn: &DbConn) -> Finish {
    let now = Utc::now().naive_utc();
    let mut user = fresh(user, conn).await;
    let read = Credentials::of(&user);
    user.set_password(NEW_PASSWORD, Some(code(2).2), true, None, conn).await.unwrap();
    let device = Device::new(DeviceId::from("new".to_owned()), user.uuid.clone(), "firefox".to_owned(), 10);
    let sign_in = SignInRecord::new(&user.uuid, &device, SignInHow::Recovery, "203.0.113.7", now);
    let (not_me, _) = NotMeToken::new(&sign_in, now);
    Finish {
        request: request.to_owned(),
        session,
        replacement: crate::db::models::keykeeper_recovery_steps::Replacement::Code(
            RecoveryCode::new(&user.uuid, &code(1).1, &code(1).2, now).unwrap(),
        ),
        user,
        read,
        sign_in,
        not_me,
    }
}

/// The finish itself checks again, under its locks, what was checked before
/// the notices went out: its session hasn't ended, the account is as it was
/// read, and the 7 days a released request has aren't over. Refused, it saves
/// nothing. And a request whose wait ended 30 days ago isn't released.
async fn the_finish_checks_again(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let ana = account("ana@example.test", Some(&signer), &conn).await;
    // A legacy contact she approved: a refused finish leaves them as they
    // were; the finish, a new master key, puts them back to confirmed.
    let contact = approved_contact(&ana, &conn).await;
    let (request, token, challenge) = released(&ana, RequestSecondStep::NoTwoStep, &conn).await;
    let now = Utc::now().naive_utc();
    let session = async || RecoverySession::find(&token, now, &conn).await.unwrap().expect("its session");
    let finish = async |finish: Finish, at: NaiveDateTime| {
        let before = conn.every_row().await;
        let finished = RecoveryRequest::finish_recovery(finish, at, &conn).await;
        assert_eq!(conn.every_row().await, before, "refused, it saves nothing");
        finished
    };

    // Its session ended.
    let late = a_finish(&ana, &request.uuid, session().await, &conn).await;
    assert!(matches!(finish(late, now + TimeDelta::minutes(16)).await.unwrap(), Finished::SessionEnded));
    let (gone, _) = RecoverySession::new(&request.uuid, now);
    let gone = a_finish(&ana, &request.uuid, gone, &conn).await;
    assert!(matches!(finish(gone, now).await.unwrap(), Finished::SessionEnded), "one that's not there");

    // The account changed since it was read.
    let stale = a_finish(&ana, &request.uuid, session().await, &conn).await;
    let mut changed = fresh(&ana, &conn).await;
    changed.end_sessions_now(&conn).await.unwrap();
    assert!(finish(stale, now).await.is_err());

    // Its 7 days are over, with a session that's still good.
    let over = request.released_at.unwrap() + TimeDelta::days(RELEASED_DAYS);
    let (good, _) = RecoverySession::new(&request.uuid, over);
    good.insert(&conn).await.unwrap();
    let late = a_finish(&ana, &request.uuid, good, &conn).await;
    assert!(matches!(finish(late, over).await.unwrap(), Finished::Refused(_)));
    let mut week_old = request.clone();
    week_old.released_at = Some(now - TimeDelta::days(RELEASED_DAYS));
    save_whole(&week_old, &conn).await;
    let data = finish_data(&signer, &ana.uuid, &request.uuid, &challenge, 1);
    let checked = RecoveryRequest::may_finish(&request.uuid, now, &conn).await.unwrap();
    assert!(matches!(checked, Finished::Refused(_)), "no notice goes out for it: {checked:?}");
    assert_eq!(message(finish_with(&token, &data, &ip(), &conn).await), ENDED);
    save_whole(&request, &conn).await;

    // As it was, it finishes.
    let approved = crate::db::models::EmergencyAccessStatus::RecoveryApproved as i32;
    assert_eq!(contact_status(&ana, &contact, &conn).await, approved);
    let good = a_finish(&ana, &request.uuid, session().await, &conn).await;
    assert!(matches!(RecoveryRequest::finish_recovery(good, now, &conn).await.unwrap(), Finished::Done { .. }));
    let confirmed = crate::db::models::EmergencyAccessStatus::Confirmed as i32;
    assert_eq!(contact_status(&ana, &contact, &conn).await, confirmed);

    // A release 30 days after the wait's end, and just before.
    let ben = account("ben@example.test", Some(&signer), &conn).await;
    let waiting = waiting(&ben, RequestKind::Code, None, &conn).await;
    let end = waiting.ends_at.unwrap();
    let release = async |at: NaiveDateTime| {
        RecoveryRequest::release_code(&waiting.uuid, &code(0).0, sso_hash("r"), at, &conn).await.unwrap()
    };
    let released = release(end + TimeDelta::days(UNCLAIMED_DAYS)).await;
    assert!(matches!(released, Some(CodeReleased::Ended(_))), "{released:?}");
    let released = release(end + TimeDelta::days(UNCLAIMED_DAYS) - TimeDelta::minutes(1)).await;
    assert!(matches!(released, Some(CodeReleased::Opened { .. })), "{released:?}");
}

crate::on_each_database!(finish_again, 1, the_finish_checks_again);

/// The check-up in Settings, which any session may start, keeps its security
/// key challenge apart from the one a sign-in or a recovery waits on: that
/// one is still there, whatever was sent to the check-up, and each takes its
/// own touch.
async fn the_check_ups_own_challenge(pool: DbPool) {
    use crate::api::core::two_factor::webauthn::{TestKey, generate_webauthn_login, validate_webauthn_login};

    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    let key = TestKey::new();
    TwoFactor::new(ana.uuid.clone(), TwoFactorType::Webauthn, key.kept()).save(&conn).await.unwrap();
    let asked = generate_webauthn_login(&ana.uuid, &conn).await.unwrap().into_inner();
    drop(conn);
    let send = async |provider: Option<i32>, token: Option<String>| {
        let conn = pool.get().await.unwrap();
        let session = signed_in(&ana, "laptop", &conn).await;
        let data = Json(CheckUpData {
            two_factor_provider: provider,
            two_factor_token: token,
        });
        check_up(data, session, conn).await
    };
    let (_, first) = refused(send(None, None).await);
    let junk = send(Some(7), Some("{}".to_owned())).await.unwrap().into_inner();
    assert_eq!(junk["works"], false);
    let used = send(Some(7), Some(key.touch(&first["TwoFactorProviders2"]["7"]))).await.unwrap().into_inner();
    assert_eq!(used["works"], false, "the junk answer used its challenge up");
    let (_, again) = refused(send(None, None).await);
    let works = send(Some(7), Some(key.touch(&again["TwoFactorProviders2"]["7"]))).await.unwrap().into_inner();
    assert_eq!(works["works"], true);

    let conn = pool.get().await.unwrap();
    validate_webauthn_login(&ana.uuid, &key.touch(&asked), &conn).await.expect("the sign-in's challenge is as it was");
}

crate::on_each_database!(check_up_challenge, 1, the_check_ups_own_challenge);

/// At most three requests wait at once, also when two start at the same
/// moment.
async fn three_wait_at_most(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    for _ in 0..2 {
        waiting(&ana, RequestKind::Code, None, &conn).await;
    }
    let now = Utc::now().naive_utc();
    let mut ids = Vec::new();
    for name in ["three", "four"] {
        let device = Device::new(DeviceId::from(name.to_owned()), ana.uuid.clone(), "firefox".to_owned(), 10);
        let asked = RecoveryRequest::asking(&ana.uuid, RequestKind::Code, &device, "203.0.113.7", now, &conn);
        let asked = asked.await.unwrap();
        ids.push(asked.uuid.clone());
        let none = RequestSecondStep::NoTwoStep;
        let asked = asked.ask_email_code(none, sso_hash("t"), sso_hash("12345678"), now, &conn).await.unwrap();
        assert!(matches!(asked, EmailAsked::Asked(_)));
    }
    let other = pool.another_request().await;
    let first = RecoveryRequest::enter_email_code(&ids[0], sso_hash("12345678"), sso_hash("c3"), now, &other).await;
    assert!(matches!(first.unwrap(), CodeEntered::Right(Started::Waiting(_))));
    let committed = other.commit_after(std::time::Duration::from_millis(300));
    let second = RecoveryRequest::enter_email_code(&ids[1], sso_hash("12345678"), sso_hash("c4"), now, &conn).await;
    committed.await.unwrap();
    let second = second.unwrap();
    assert!(matches!(second, CodeEntered::Right(Started::TooMany)), "{second:?}");
    assert_eq!(open_of(&ana, RequestKind::Code, &conn).await.len(), 3);
}

crate::on_each_database!(three_waiting, 2, three_wait_at_most);

/// New KDF settings take the master password, so they cancel every request to
/// get back in as a new master password does, and a refused change cancels
/// none.
async fn new_kdf_settings_cancel(pool: DbPool) {
    use crate::api::core::accounts::post_kdf;

    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let ana = account("ana@example.test", Some(&signer), &conn).await;
    let waits = waiting(&ana, RequestKind::SecondStep, None, &conn).await;
    let (released, ..) = released(&ana, RequestSecondStep::NoTwoStep, &conn).await;
    drop(conn);
    let change = async |password: &str| {
        let kdf = json!({ "kdfType": 0, "iterations": 700_000, "memory": null, "parallelism": null });
        let data = json!({
            "authenticationData": {
                "salt": ana.email, "kdf": kdf, "masterPasswordAuthenticationHash": NEW_PASSWORD,
            },
            "unlockData": { "salt": ana.email, "kdf": kdf, "masterKeyWrappedUserKey": "2.new-key" },
            "masterPasswordHash": password,
        });
        let conn = pool.get().await.unwrap();
        let session = signed_in(&ana, "laptop", &conn).await;
        post_kdf(Json(serde_json::from_value(data).unwrap()), session, conn, (&*WS_USERS).into()).await
    };
    let states = async || {
        let conn = pool.get().await.unwrap();
        (state(&waits, &conn).await.unwrap(), state(&released, &conn).await.unwrap())
    };
    change("d3Jvbmc=").await.unwrap_err();
    assert_eq!(states().await, (RequestState::Waiting, RequestState::Released));
    change(PASSWORD).await.unwrap();
    assert_eq!(states().await, (RequestState::Canceled, RequestState::Canceled));
    let conn = pool.get().await.unwrap();
    let canceled = RecoveryRequest::find(&released.uuid, &conn).await.unwrap().unwrap();
    assert_eq!(canceled.canceled_by.as_deref(), Some("device:laptop"));
}

crate::on_each_database!(new_kdf, 1, new_kdf_settings_cancel);

/// A sign-up makes the account with its recovery code, or set to Strict, and
/// one whose code can't be saved makes no account.
async fn a_sign_up_is_whole(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let with = |n: usize| {
        let (_, proof_hash, wrap) = code(n);
        SignUp::Code {
            proof_hash,
            wrap,
        }
    };
    let up = async |email: &str, recovery: SignUp| {
        let mut user = User::new(email, None);
        user.password_iterations = 1_000;
        user.set_password(PASSWORD, Some("2.key".to_owned()), true, None, &conn).await.unwrap();
        sign_up(&mut user, None, recovery, None, &conn).await.map(|()| user)
    };
    let ana = up("ana@example.test", with(0)).await.unwrap();
    assert!(RecoveryCode::find(&ana.uuid, &conn).await.unwrap().unwrap().proof_matches(&code(0).0));
    assert!(fresh(&ana, &conn).await.check_valid_password(PASSWORD));
    let ben = up("ben@example.test", SignUp::Strict).await.unwrap();
    assert!(Strict::of(&ben.uuid, &conn).await.unwrap().on);
    assert!(RecoveryCode::find(&ben.uuid, &conn).await.unwrap().is_none());
    let cleo = up("cleo@example.test", SignUp::Neither).await.unwrap();
    assert!(!Strict::of(&cleo.uuid, &conn).await.unwrap().on);

    conn.run(|conn| diesel::sql_query("DROP TABLE keykeeper_recovery_codes").execute(conn)).await.unwrap();
    assert!(up("dev@example.test", with(1)).await.is_err());
    assert!(User::find_by_mail("dev@example.test", &conn).await.is_none(), "an account without its code");
}

crate::on_each_database!(whole_sign_up, 1, a_sign_up_is_whole);

/// A member whose organization turns Strict off can't put that off by
/// canceling a request of their own just before it ends and starting another:
/// the policy takes it over, with the end it has.
async fn a_member_cant_put_a_policy_off(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let org = Organization::new("Acme Dental".to_owned(), "billing@example.test", None, None);
    org.save(&conn).await.unwrap();
    let ben = account("ben@example.test", None, &conn).await;
    member_of(&ben, &org, MembershipType::User, &conn).await;
    let now = Utc::now().naive_utc();
    AccountRecovery::turn_strict_on(&ben.uuid, false, "laptop", now, &conn).await.unwrap();
    let headers = signed_in(&ben, "laptop", &conn).await;
    start_turning_off(&ben, RequestKind::StrictOff, &headers, &conn).await.unwrap();
    let own = open_of(&ben, RequestKind::StrictOff, &conn).await.remove(0);
    let mut policy = OrgPolicy::new(org.uuid.clone(), OrgPolicyType::Strict, true, r#"{"strict":"off"}"#.to_owned());
    policy.save(&conn).await.unwrap();
    apply_strict_policies(&conn).await;

    let taken = open_of(&ben, RequestKind::StrictOff, &conn).await;
    assert_eq!(taken.len(), 1);
    assert_eq!((&taken[0].uuid, taken[0].ends_at, taken[0].started_by_policy), (&own.uuid, own.ends_at, true));
    let laptop = &headers.device.uuid;
    let tried = RecoveryRequest::cancel_from(&ben.uuid, &own.uuid, laptop, sso_hash("x"), now, &conn).await;
    assert!(matches!(tried.unwrap(), StateChanged::ByPolicy(_)));
    end_wait(&own.uuid, &conn).await;
    clock::run(Utc::now().naive_utc(), &conn).await;
    assert!(!Strict::of(&ben.uuid, &conn).await.unwrap().on);
}

crate::on_each_database!(policy_put_off, 1, a_member_cant_put_a_policy_off);

/// An organization's policy that can't be applied to one member is applied to
/// the others.
async fn one_member_doesnt_stop_the_others(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let org = Organization::new("Acme Dental".to_owned(), "billing@example.test", None, None);
    org.save(&conn).await.unwrap();
    for n in 0..3 {
        let user = account(&format!("member-{n}@example.test"), None, &conn).await;
        member_of(&user, &org, MembershipType::User, &conn).await;
    }
    let members = Membership::find_confirmed_by_org(&org.uuid, &conn).await.unwrap();
    let first = members[0].user_uuid.clone();
    // Nothing can be saved for the first one the policy comes to.
    let refuses = if conn.is_sqlite().await {
        format!(
            "CREATE TRIGGER refuses BEFORE INSERT ON keykeeper_account_recovery WHEN NEW.user_uuid = '{first}'
             BEGIN SELECT RAISE(ABORT, 'refused'); END"
        )
    } else {
        format!("ALTER TABLE keykeeper_account_recovery ADD CONSTRAINT refuses CHECK (user_uuid <> '{first}')")
    };
    conn.run(move |conn| diesel::sql_query(refuses).execute(conn)).await.unwrap();
    let mut policy = OrgPolicy::new(org.uuid.clone(), OrgPolicyType::Strict, true, r#"{"strict":"on"}"#.to_owned());
    policy.save(&conn).await.unwrap();
    apply_strict_policies(&conn).await;
    for member in members {
        let on = Strict::of(&member.user_uuid, &conn).await.unwrap().on;
        assert_eq!(on, member.user_uuid != first);
    }
}

crate::on_each_database!(others_go_on, 1, one_member_doesnt_stop_the_others);

// ---------------------------------------------------------------------------
// Reminders the mail service took, time the server wasn't checking, sessions
// that ended, and what's told before and after a save.

/// Runs the job at `at`, as if it had run a minute before too.
async fn job_at(at: NaiveDateTime, conn: &DbConn) {
    RecoveryRequest::catch_up(at - TimeDelta::minutes(1), |_| None, conn).await.unwrap();
    clock::run(at, conn).await;
}

async fn request_now(request: &RecoveryRequest, conn: &DbConn) -> RecoveryRequest {
    RecoveryRequest::find(&request.uuid, conn).await.unwrap().expect("the request")
}

/// A delete is taken only a full day after a reminder the mail service
/// took: not after one the server kept as on its way and then stopped (it
/// goes again an hour later), and not on its old end when the first reminder
/// only went with 23 hours left.
async fn a_day_after_the_reminder_went(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    SENDS_EMAIL.scope(true, reminders(&conn)).await;
}

async fn reminders(conn: &DbConn) {
    let gone = async |user: &User| User::find_by_uuid(&user.uuid, conn).await.is_none();

    // The server stopped right after keeping the reminder as on its way.
    let ana = account("ana@example.test", None, conn).await;
    let delete = waiting(&ana, RequestKind::Delete, None, conn).await;
    let end = delete.ends_at.unwrap();
    let kept = end - TimeDelta::hours(20);
    RecoveryRequest::reserve_reminder(&delete.uuid, sso_hash("lost"), kept, conn).await.unwrap().unwrap();
    MAIL_WORKS.scope(true, job_at(end, conn)).await;
    assert!(!gone(&ana).await, "its old end, with no reminder taken");
    let retry = request_now(&delete, conn).await;
    assert_eq!(retry.reminder_sent_at, None);
    assert!(retry.ends_at.unwrap() >= end + TimeDelta::hours(REMINDER_HOURS) - TimeDelta::minutes(1));
    // It's tried again, and taken: a full day from then.
    let again = end + TimeDelta::minutes(30);
    MAIL_WORKS.scope(true, job_at(again, conn)).await;
    let reminded = request_now(&delete, conn).await;
    let took = reminded.reminder_sent_at.expect("the mail service took it");
    assert!(took >= again && took - again < TimeDelta::minutes(1));
    assert!(reminded.ends_at.unwrap() >= took + TimeDelta::hours(REMINDER_HOURS));
    let found = RecoveryRequest::find_by_cancel_link(&sso_hash("lost"), conn).await.unwrap();
    assert_eq!(found.map(|r| r.uuid), Some(delete.uuid.clone()), "the first one's link, if it went, still cancels");
    MAIL_WORKS.scope(true, job_at(took + TimeDelta::hours(23), conn)).await;
    assert!(!gone(&ana).await);
    MAIL_WORKS.scope(true, job_at(took + TimeDelta::hours(24) + TimeDelta::minutes(1), conn)).await;
    assert!(gone(&ana).await);

    // The first reminder goes with 23 hours left.
    let ben = account("ben@example.test", None, conn).await;
    let delete = waiting(&ben, RequestKind::Delete, None, conn).await;
    let end = delete.ends_at.unwrap();
    MAIL_WORKS.scope(true, job_at(end - TimeDelta::hours(23), conn)).await;
    let took = request_now(&delete, conn).await.reminder_sent_at.expect("taken");
    MAIL_WORKS.scope(true, job_at(end + TimeDelta::minutes(1), conn)).await;
    assert!(!gone(&ben).await, "only 23 hours after its reminder");
    MAIL_WORKS.scope(true, job_at(took + TimeDelta::hours(24) + TimeDelta::minutes(1), conn)).await;
    assert!(gone(&ben).await);

    // The mail service refuses it: it's tried again an hour later.
    let cleo = account("cleo@example.test", None, conn).await;
    let delete = waiting(&cleo, RequestKind::Delete, None, conn).await;
    let end = delete.ends_at.unwrap();
    let day_before = end - TimeDelta::hours(20);
    MAIL_WORKS.scope(false, job_at(day_before, conn)).await;
    let refused = request_now(&delete, conn).await;
    assert_eq!((refused.reminder_token_hash.as_deref(), refused.reminder_sent_at), (None, None));
    MAIL_WORKS.scope(true, job_at(day_before + TimeDelta::minutes(30), conn)).await;
    assert_eq!(request_now(&delete, conn).await.reminder_sent_at, None, "not before the hour");
    MAIL_WORKS.scope(true, job_at(day_before + TimeDelta::minutes(61), conn)).await;
    assert!(request_now(&delete, conn).await.reminder_sent_at.is_some());
}

crate::on_each_database!(reminder_taken, 1, a_day_after_the_reminder_went);

/// As if `hours` had passed since the request was made.
async fn aged(request: &RecoveryRequest, hours: i64, conn: &DbConn) -> RecoveryRequest {
    let mut row = request_now(request, conn).await;
    let back = TimeDelta::hours(hours);
    row.created_at -= back;
    row.started_at = row.started_at.map(|at| at - back);
    row.ends_at = row.ends_at.map(|at| at - back);
    save_whole(&row, conn).await;
    row
}

/// After a backup from days ago is restored, or the server was down, a wait
/// that ended meanwhile hasn't: its device is told it's waiting, before the
/// job has run, on the code's path and a lost second step's. A delete that
/// was due at the first tick the server missed gets a reminder of its own and
/// a day after it.
async fn after_a_restore(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let now = Utc::now().naive_utc();
    let backup = now - TimeDelta::days(5);

    // The code's: started 4 days ago, with a 3-day wait.
    let ana = account("ana@example.test", Some(&signer), &conn).await;
    let device = DeviceId::from("new".to_owned());
    let asked = as_far_as(&ana, RequestState::SecondStep, &conn).await;
    let started = RecoveryRequest::start_without_email(
        &asked.uuid,
        RequestSecondStep::NoTwoStep,
        sso_hash("token"),
        sso_hash("cancel"),
        now,
        &conn,
    );
    assert!(matches!(started.await.unwrap(), Started::Waiting(_)));
    let with_code = aged(&asked, 4 * 24, &conn).await;
    assert!(with_code.ends_at.unwrap() < now, "its wait ended, by the clock");
    RecoveryRequest::catch_up(backup, |_| None, &conn).await.unwrap();
    let (proof, ..) = code(0);
    let back = GrantFields {
        request_id: Some(&with_code.uuid),
        request_token: Some("token"),
        ..fields(&device, "ana@example.test", &proof)
    };
    assert_eq!(stage_of(code_grant(&back, &ip(), &conn).await)["stage"], "waiting");
    assert_eq!(state(&with_code, &conn).await, Some(RequestState::Waiting));

    // A lost second step's: started 8 days ago, with a 7-day wait; and a
    // delete due at the first tick the server missed, whose reminder went.
    let mut ben = account("ben@example.test", None, &conn).await;
    authenticator(&ben, &conn).await;
    let mut laptop = signed_in(&ben, "laptop", &conn).await.device;
    let mut lost = waiting(&ben, RequestKind::SecondStep, Some(&laptop), &conn).await;
    let token = lost.new_token();
    set_token(&lost, &conn).await;
    aged(&lost, 8 * 24, &conn).await;
    let cleo = account("cleo@example.test", None, &conn).await;
    let delete = waiting(&cleo, RequestKind::Delete, None, &conn).await;
    reminded(&delete, &conn).await;
    RecoveryRequest::catch_up(backup, |_| None, &conn).await.unwrap();
    end_at(&delete, clock_next(backup), &conn).await;

    let id = laptop.uuid.clone();
    let lost_back = GrantFields {
        request_id: Some(&lost.uuid),
        request_token: Some(&token),
        ..fields(&id, "ben@example.test", "")
    };
    let early = SENDS_EMAIL.scope(true, lost_second_step(&lost_back, &mut ben, &mut laptop, &ip(), &conn)).await;
    let early: Value = serde_json::from_str(&early.unwrap_err().to_string()).unwrap();
    assert_eq!(early["KeykeeperRecovery"]["stage"], "waiting");
    assert!(!TwoFactor::find_by_user(&ben.uuid, &conn).await.is_empty());

    let restored = request_now(&delete, &conn).await;
    assert_eq!((restored.reminder_sent_at, restored.reminder_token_hash.as_deref()), (None, None));
    assert!(restored.ends_at.unwrap() >= now + TimeDelta::hours(REMINDER_HOURS));
    SENDS_EMAIL.scope(true, clock::run(Utc::now().naive_utc(), &conn)).await;
    assert!(User::find_by_uuid(&cleo.uuid, &conn).await.is_some());
}

/// When the job is due after `after`, by this server's schedule.
fn clock_next(after: NaiveDateTime) -> NaiveDateTime {
    let schedule: job_scheduler_ng::Schedule = CONFIG.recovery_schedule().parse().unwrap();
    schedule.after(&after.and_utc()).next().unwrap().naive_utc()
}

crate::on_each_database!(restore, 1, after_a_restore);

/// A change confirmed before a new master password landed is refused as an
/// ended session, with nothing changed: Strict, the waits, starting to turn
/// Strict off, and deleting the account at once.
async fn a_change_from_a_session_that_ended(pool: DbPool) {
    use super::settings::{put_strict, put_waits, strict_off};
    use crate::api::core::{accounts::delete_account, keykeeper_device_approval::SignInMethod};

    for what in ["Strict", "waits", "Strict off", "delete"] {
        let conn = pool.get().await.unwrap();
        let email = format!("{}@example.test", what.replace(' ', "-").to_lowercase());
        let ana = account(&email, None, &conn).await;
        if what == "Strict off" {
            AccountRecovery::turn_strict_on(&ana.uuid, false, "laptop", Utc::now().naive_utc(), &conn).await.unwrap();
        }
        let session = signed_in(&ana, "laptop", &conn).await;
        drop(conn);

        // A new master password, saved meanwhile.
        let other = pool.another_request().await;
        let mut changed = fresh(&ana, &other).await;
        let read = Credentials::of(&changed);
        changed.set_password(NEW_PASSWORD, None, true, None, &other).await.unwrap();
        changed.save_canceling(&read, Some(CANCELED_BY_PASSWORD_CHANGE), &other).await.unwrap();
        let committed = other.commit_after(std::time::Duration::from_millis(300));
        let conn = pool.get().await.unwrap();
        let confirm = json!({ "masterPasswordHash": PASSWORD });
        let status = match what {
            "Strict" => {
                let data = Json(serde_json::from_value(confirm).unwrap());
                refused(put_strict(data, session, SignInMethod::master_password(), conn).await).0
            }
            "waits" => {
                let data = json!({ "masterPasswordHash": PASSWORD, "code": 0 });
                let data = Json(serde_json::from_value(data).unwrap());
                refused(put_waits(data, session, SignInMethod::master_password(), conn).await).0
            }
            "Strict off" => {
                let data = Json(serde_json::from_value(confirm).unwrap());
                refused(strict_off(data, session, SignInMethod::master_password(), conn).await).0
            }
            _ => {
                let data = Json(serde_json::from_value(confirm).unwrap());
                let deleted = delete_account(data, session, conn, (&*WS_USERS).into());
                deleted.await.expect_err("refused").status_code()
            }
        };
        committed.await.unwrap();
        assert_eq!(status, 401, "{what}");
        let conn = pool.get().await.unwrap();
        assert!(fresh(&ana, &conn).await.check_valid_password(NEW_PASSWORD), "{what}");
        let strict = Strict::of(&ana.uuid, &conn).await.unwrap();
        assert_eq!(strict.on, what == "Strict off", "{what}");
        assert!(open_of(&ana, RequestKind::StrictOff, &conn).await.is_empty(), "{what}");
        let waits = Waits::of(&ana.uuid, &conn).await.unwrap();
        assert_eq!(waits.code.in_effect(Utc::now().naive_utc()), 72, "{what}");
        assert_eq!(waits.code.lowered, None, "{what}");
    }
}

crate::on_each_database!(ended_session, 2, a_change_from_a_session_that_ended);

/// Another code by email doesn't give a request more tries, and an email
/// that failed late doesn't take away a code sent since.
async fn resends_keep_their_tries(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    let request = as_far_as(&ana, RequestState::Email, &conn).await;
    let now = Utc::now().naive_utc();
    let enter = async |code: &str| {
        RecoveryRequest::enter_email_code(&request.uuid, sso_hash(code), sso_hash("c"), now, &conn).await.unwrap()
    };
    for _ in 0..4 {
        assert!(matches!(enter("00000000").await, CodeEntered::Wrong));
    }
    for code in ["11111111", "22222222"] {
        RecoveryRequest::another_email_code(&request.uuid, sso_hash(code), now, &conn).await.unwrap().unwrap();
    }
    // The first of the two failed, after the second was sent.
    RecoveryRequest::email_code_not_sent(&request.uuid, sso_hash("11111111"), &conn).await.unwrap();
    let kept = request_now(&request, &conn).await;
    assert_eq!(
        (kept.email_code_hash, kept.email_code_sends, kept.email_code_tries),
        (Some(sso_hash("22222222")), 3, 4)
    );
    assert!(matches!(enter("33333333").await, CodeEntered::Wrong), "its fifth and last try");
    assert!(matches!(enter("22222222").await, CodeEntered::Spent));

    // With tries left, the newest code works.
    let ben = account("ben@example.test", None, &conn).await;
    let request = as_far_as(&ben, RequestState::Email, &conn).await;
    for code in ["11111111", "22222222"] {
        RecoveryRequest::another_email_code(&request.uuid, sso_hash(code), now, &conn).await.unwrap().unwrap();
    }
    RecoveryRequest::email_code_not_sent(&request.uuid, sso_hash("11111111"), &conn).await.unwrap();
    let entered = RecoveryRequest::enter_email_code(&request.uuid, sso_hash("22222222"), sso_hash("c"), now, &conn);
    assert!(matches!(entered.await.unwrap(), CodeEntered::Right(Started::Waiting(_))));
}

crate::on_each_database!(resend_tries, 1, resends_keep_their_tries);

/// The emailed delete link answers alike, and changes nothing, for another
/// account's id, an id with no account, a link that isn't one, and the link
/// of an account that's gone.
async fn one_answer_for_a_delete_link_that_doesnt_work(pool: DbPool) {
    use crate::api::core::accounts::post_delete_recover_token;

    crate::auth::signing_key_for_tests();
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    let ben = account("ben@example.test", None, &conn).await;
    let token = crate::auth::encode_jwt(&crate::auth::generate_delete_claims(&ana).unwrap());
    // And a link of an account that's gone.
    let cleo = account("cleo@example.test", None, &conn).await;
    let gone = crate::auth::encode_jwt(&crate::auth::generate_delete_claims(&cleo).unwrap());
    cleo.delete(&conn).await.unwrap();
    let before = conn.every_row().await;
    drop(conn);
    let mut answers = Vec::new();
    for (id, token) in [
        (ben.uuid.to_string(), token.clone()),
        (crate::util::get_uuid(), token.clone()),
        (ana.uuid.to_string(), "not-a-link".to_owned()),
        (cleo.uuid.to_string(), gone),
    ] {
        let data = Json(serde_json::from_value(json!({ "userId": id, "token": token })).unwrap());
        let refused = post_delete_recover_token(data, ip(), pool.get().await.unwrap()).await.unwrap_err();
        answers.push((refused.status_code(), refused.to_string()));
    }
    assert!(answers.iter().all(|answer| *answer == answers[0]), "{answers:?}");
    assert!(answers[0].1.contains(LINK_ENDED));
    assert_eq!(pool.get().await.unwrap().every_row().await, before);
}

crate::on_each_database!(delete_link_answer, 1, one_answer_for_a_delete_link_that_doesnt_work);

/// The emailed delete link's page says when the account will be deleted: the
/// route answers with its request's end, and with the same end when the link
/// is followed again while that request waits, which starts nothing more.
async fn the_delete_link_says_when(pool: DbPool) {
    use crate::api::core::accounts::post_delete_recover_token;

    crate::auth::signing_key_for_tests();
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    let token = crate::auth::encode_jwt(&crate::auth::generate_delete_claims(&ana).unwrap());
    let data = || Json(serde_json::from_value(json!({ "userId": ana.uuid, "token": token })).unwrap());
    drop(conn);
    let first = post_delete_recover_token(data(), ip(), pool.get().await.unwrap()).await.unwrap().into_inner();
    let again = post_delete_recover_token(data(), ip(), pool.get().await.unwrap()).await.unwrap().into_inner();
    let conn = pool.get().await.unwrap();
    let asked = open_of(&ana, RequestKind::Delete, &conn).await;
    assert_eq!(asked.len(), 1, "one at a time");
    assert_eq!(asked[0].ends_at.unwrap() - asked[0].started_at.unwrap(), TimeDelta::days(7));
    let ends = json!({ "endsAt": format_date(&asked[0].ends_at.unwrap()), "object": "keykeeperDeleteRequest" });
    assert_eq!(first, ends);
    assert_eq!(again, ends, "the same request's end");
}

crate::on_each_database!(delete_link_when, 1, the_delete_link_says_when);

/// An organization's policy that can't be read is logged, not a stop: the
/// rest of the job still runs, and nobody's Strict changes for it.
async fn a_policy_that_cant_be_read(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let org = Organization::new("Acme Dental".to_owned(), "billing@example.test", None, None);
    org.save(&conn).await.unwrap();
    let ben = account("ben@example.test", None, &conn).await;
    member_of(&ben, &org, MembershipType::User, &conn).await;
    let mut policy = OrgPolicy::new(org.uuid.clone(), OrgPolicyType::Strict, true, r#"{"strict":"on"}"#.to_owned());
    policy.save(&conn).await.unwrap();
    let delete = waiting(&ben, RequestKind::Delete, None, &conn).await;
    let end = delete.ends_at.unwrap();
    // His own membership alone, whose every column is read after the policy
    // was found: not that he has none there.
    conn.run(|conn| {
        diesel::sql_query("ALTER TABLE users_organizations RENAME COLUMN external_id TO away").execute(conn)
    })
    .await
    .unwrap();
    assert!(policy_of(&ben.uuid, &conn).await.is_err(), "an error, not no member");
    conn.run(|conn| {
        diesel::sql_query("ALTER TABLE users_organizations RENAME COLUMN away TO external_id").execute(conn)
    })
    .await
    .unwrap();
    // Nor does whether he accepted his place there himself: the policy covers
    // only someone who did.
    conn.run(|conn| diesel::sql_query("ALTER TABLE unaccepted_memberships RENAME TO accepted_gone").execute(conn))
        .await
        .unwrap();
    assert!(policy_of(&ben.uuid, &conn).await.is_err(), "an error, not accepted");
    apply_strict_policies(&conn).await;
    assert!(!Strict::of(&ben.uuid, &conn).await.unwrap().on);
    conn.run(|conn| diesel::sql_query("ALTER TABLE accepted_gone RENAME TO unaccepted_memberships").execute(conn))
        .await
        .unwrap();
    conn.run(|conn| diesel::sql_query("ALTER TABLE org_policies RENAME TO org_policies_gone").execute(conn))
        .await
        .unwrap();
    assert!(policy_of(&ben.uuid, &conn).await.is_err(), "an error, not members choose");
    SENDS_EMAIL.scope(true, MAIL_WORKS.scope(true, job_at(end - TimeDelta::hours(20), &conn))).await;
    assert!(request_now(&delete, &conn).await.reminder_sent_at.is_some(), "its reminder still went");
    assert!(!Strict::of(&ben.uuid, &conn).await.unwrap().on);

    conn.run(|conn| diesel::sql_query("ALTER TABLE users_organizations RENAME TO members_gone").execute(conn))
        .await
        .unwrap();
    assert!(Membership::find_confirmed_by_org(&org.uuid, &conn).await.is_err(), "an error, not nobody");
}

crate::on_each_database!(unreadable_policy, 1, a_policy_that_cant_be_read);

/// What's told before a recovery is saved says it's finishing; its receipt,
/// with the "This wasn't me" link, goes only once it's saved. A Cancel that
/// wins while the first goes out leaves no receipt, and nothing saved.
async fn the_receipt_comes_after_the_save(pool: DbPool) {
    crate::auth::signing_key_for_tests();
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let kinds = |address: &str| -> Vec<String> {
        sent(address).iter().map(|notice| notice.split([' ', '{']).next().unwrap().to_owned()).collect()
    };

    let ana = account("receipt-ana@example.test", Some(&signer), &conn).await;
    let (request, session, challenge) = released(&ana, RequestSecondStep::NoTwoStep, &conn).await;
    let data = finish_data(&signer, &ana.uuid, &request.uuid, &challenge, 1);
    let from = ip();
    let finished = CANCEL_WHILE_FINISHING.scope(request.uuid.clone(), finish_with(&session, &data, &from, &conn));
    assert_eq!(message(finished.await), CANCELED);
    let told = kinds(&ana.email);
    assert!(told.contains(&"Finishing".to_owned()) && !told.contains(&"Finished".to_owned()), "{told:?}");
    assert!(fresh(&ana, &conn).await.check_valid_password(PASSWORD), "nothing saved");
    assert_eq!(state(&request, &conn).await, Some(RequestState::Canceled));

    let ben = account("receipt-ben@example.test", Some(&signer), &conn).await;
    let (request, session, challenge) = released(&ben, RequestSecondStep::NoTwoStep, &conn).await;
    let data = finish_data(&signer, &ben.uuid, &request.uuid, &challenge, 1);
    finish_with(&session, &data, &ip(), &conn).await.unwrap();
    let told = kinds(&ben.email);
    let at = |kind: &str| told.iter().position(|k| k == kind).unwrap_or_else(|| panic!("no {kind}: {told:?}"));
    assert!(at("Finishing") < at("Finished"), "{told:?}");
    assert!(sent(&ben.email)[at("Finished")].contains("not_me_token: Some("), "the receipt has its link");
}

crate::on_each_database!(receipt_after, 1, the_receipt_comes_after_the_save);

/// Turning Strict on newly still sends a released request's cancel email,
/// which says to change the encryption key; and a request that ends with
/// two-step login off says so when it starts.
async fn what_the_emails_say(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let ana = account("emails-ana@example.test", Some(&signer), &conn).await;
    let (request, ..) = released(&ana, RequestSecondStep::NoTwoStep, &conn).await;
    let laptop = signed_in(&ana, "laptop", &conn).await;
    drop(conn);
    let confirm = Json(serde_json::from_value(json!({ "masterPasswordHash": PASSWORD })).unwrap());
    let method = crate::api::core::keykeeper_device_approval::SignInMethod::master_password();
    settings::put_strict(confirm, laptop, method, pool.get().await.unwrap()).await.unwrap();
    let told = sent(&ana.email);
    assert!(told.iter().any(|notice| notice.starts_with("StrictOn")), "{told:?}");
    assert!(told.iter().any(|notice| notice.starts_with("Canceled") && notice.contains("after_release: true")));
    let conn = pool.get().await.unwrap();
    assert_eq!(state(&request, &conn).await, Some(RequestState::Canceled));

    for (email, second_step, off) in [
        ("emails-ben@example.test", RequestSecondStep::NotCounted, true),
        ("emails-cleo@example.test", RequestSecondStep::Authenticator, false),
    ] {
        let user = account(email, Some(&signer), &conn).await;
        let asked = as_far_as(&user, RequestState::SecondStep, &conn).await;
        let started = RecoveryRequest::start_without_email(
            &asked.uuid,
            second_step,
            sso_hash("t"),
            sso_hash("c"),
            Utc::now().naive_utc(),
            &conn,
        );
        let Started::Waiting(started) = started.await.unwrap() else {
            panic!("not started")
        };
        notices::started(&user, &started, "cancel", &conn).await;
        let told = sent(email);
        assert!(told[0].contains(&format!("ends_two_step: {off}")), "{told:?}");
    }
}

crate::on_each_database!(emails_say, 1, what_the_emails_say);

/// A server that stopped sending email tells an account with a request still
/// waiting too, and the request goes on.
async fn email_stopped_with_a_wait_going(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    let request = waiting(&ana, RequestKind::Code, None, &conn).await;
    AccountRecovery::server_sent_email(&ana.uuid, true, &conn).await.unwrap();
    clock::run(Utc::now().naive_utc(), &conn).await;
    let mut profile = json!({});
    crate::db::models::keykeeper_recovery::put_in_profile(&mut profile, &ana.uuid, &conn).await.unwrap();
    assert_eq!(profile["keykeeperEmailStopped"], true);
    assert_eq!(state(&request, &conn).await, Some(RequestState::Waiting));
    let ben = account("ben@example.test", None, &conn).await;
    AccountRecovery::server_sent_email(&ben.uuid, true, &conn).await.unwrap();
    let mut profile = json!({});
    crate::db::models::keykeeper_recovery::put_in_profile(&mut profile, &ben.uuid, &conn).await.unwrap();
    assert_eq!(profile["keykeeperEmailStopped"], false, "nothing going, nothing to say");
}

crate::on_each_database!(stopped_with_wait, 1, email_stopped_with_a_wait_going);

/// A device that confirms a change in Settings has proved itself as a sign-in
/// would: the master password typed for the waits, on an account
/// without a second step that counts, or an authenticator app's code in the
/// check-up, after a request started, and the cancel email's link refuses it.
async fn a_confirmation_in_settings_is_proof(pool: DbPool) {
    use super::settings::{WaitsData, put_waits};
    use crate::{api::core::keykeeper_device_approval::SignInMethod, db::models::keykeeper_recovery_steps::DeviceOut};
    for what in ["waits", "check-up"] {
        let conn = pool.get().await.unwrap();
        let ana = account(&format!("{what}@example.test"), None, &conn).await;
        if what == "check-up" {
            authenticator(&ana, &conn).await;
        }
        let laptop = signed_in(&ana, "laptop", &conn).await;
        let request = waiting(&ana, RequestKind::Code, None, &conn).await;
        let now = Utc::now().naive_utc();
        RecoveryRequest::cancel_from(&ana.uuid, &request.uuid, &laptop.device.uuid, sso_hash("out"), now, &conn)
            .await
            .unwrap();
        if what == "waits" {
            let data: WaitsData = serde_json::from_value(json!({ "masterPasswordHash": PASSWORD })).unwrap();
            put_waits(Json(data), laptop, SignInMethod::master_password(), pool.get().await.unwrap()).await.unwrap();
        } else {
            let data = Json(CheckUpData {
                two_factor_provider: Some(TwoFactorType::Authenticator as i32),
                two_factor_token: Some(totp()),
            });
            let checked = check_up(data, laptop, pool.get().await.unwrap()).await.unwrap().into_inner();
            assert_eq!(checked["works"], true);
        }
        let laptop = DeviceId::from("laptop".to_owned());
        let out = RecoveryRequest::sign_device_out(&ana.uuid, &laptop, Some(&request.uuid), now, &conn).await;
        assert!(matches!(out.unwrap(), DeviceOut::ProvedItself), "{what}");
    }
}

crate::on_each_database!(settings_proof, 2, a_confirmation_in_settings_is_proof);

// ---------------------------------------------------------------------------
// At the same moment: two requests, each on a connection of its own, one held
// at a statement while the other goes.

/// How long a test lets another request run, or reach the lock it waits for:
/// far longer than either takes, and far less than SQLite's busy timeout.
const ANOTHER_SAVE: std::time::Duration = std::time::Duration::from_millis(300);

/// Whether `sql` counts an organization's confirmed owners, as the checks
/// before an owner's place ends do (`count_confirmed_by_org_and_type`).
fn counts_owners(sql: &str) -> bool {
    sql.starts_with("SELECT COUNT(*) FROM users_organizations") && sql.contains(".atype") && sql.contains(".status")
}

/// Waits for a connection held by `pause_at` to reach its statement.
async fn reached(there: tokio::sync::oneshot::Receiver<()>) {
    let waited = tokio::time::timeout(std::time::Duration::from_secs(60), there).await;
    waited.expect("it reached the statement it's held at").unwrap();
}

async fn delete_at_once(user: User, conn: DbConn) -> Result<(), String> {
    user.delete(&conn).await.map_err(|e| e.message().to_owned())
}

async fn delete_by_link(request: RecoveryRequest, conn: DbConn) -> Result<(), String> {
    deleting::finish_delete(&request, Utc::now().naive_utc(), &conn).await.map_err(|e| e.message().to_owned())
}

/// Two owners of one family deleted at the same moment: Ann at once, from
/// her app, and Olivia as her emailed link's 7 days end. Each reads two
/// owners before the other's deletion is saved. One goes, and the other
/// stays the family's owner, with nothing of hers changed: her folder is
/// there, and Olivia's request ends as an only owner's does (R6). Each
/// order, held after the last count either makes outside its locks, and
/// again inside the first one's own transaction, where on PostgreSQL the
/// second waits for the family's row. Before, both counted two and both
/// were deleted, leaving the family with no owner.
async fn two_owners_deleted_at_once(pool: DbPool) {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    let runs = [(true, true), (false, true), (true, false), (false, false)];
    for (n, (at_once_held, at_the_count)) in runs.into_iter().enumerate() {
        let conn = pool.get().await.unwrap();
        let family = Organization::new(format!("Smith Family {n}"), "billing@example.test", None, None);
        family.save(&conn).await.unwrap();
        let ann = account(&format!("ann-{n}@example.test"), None, &conn).await;
        let olivia = account(&format!("olivia-{n}@example.test"), None, &conn).await;
        for owner in [&ann, &olivia] {
            member_of(owner, &family, MembershipType::Owner, &conn).await;
            crate::db::models::Folder::new(owner.uuid.clone(), "Taxes".to_owned()).save(&conn).await.unwrap();
        }
        let link = waiting(&olivia, RequestKind::Delete, None, &conn).await;
        reminded(&link, &conn).await;
        end_wait(&link.uuid, &conn).await;
        let link = RecoveryRequest::find(&link.uuid, &conn).await.unwrap().unwrap();
        let ann_now = fresh(&ann, &conn).await;

        let (held, other) = (pool.get().await.unwrap(), pool.get().await.unwrap());
        let (there, go) = if at_the_count {
            // The deletion's own count, and before it, the link's check.
            let last = if at_once_held {
                1
            } else {
                2
            };
            let seen = AtomicUsize::new(0);
            held.pause_at(move |sql| counts_owners(sql) && seen.fetch_add(1, SeqCst) + 1 == last, true).await
        } else {
            held.pause_at(|sql| sql.starts_with("DELETE FROM") && sql.contains("groups_users"), false).await
        };
        let (first, second) = if at_once_held {
            let first = tokio::spawn(delete_at_once(ann_now, held));
            reached(there).await;
            (first, tokio::spawn(delete_by_link(link.clone(), other)))
        } else {
            let first = tokio::spawn(delete_by_link(link.clone(), held));
            reached(there).await;
            (first, tokio::spawn(delete_at_once(ann_now, other)))
        };
        let second = if at_the_count {
            // It holds nothing, so the other goes all the way first.
            let second = second.await.unwrap();
            go.send(()).unwrap();
            second
        } else {
            tokio::time::sleep(ANOTHER_SAVE).await;
            go.send(()).unwrap();
            second.await.unwrap()
        };
        let first = first.await.unwrap();
        let (ann_answer, link_answer) = if at_once_held {
            (first, second)
        } else {
            (second, first)
        };

        let what = format!("run {n}: Ann {ann_answer:?}, Olivia {link_answer:?}");
        let mut kept = Vec::new();
        for user in [&ann, &olivia] {
            if User::find_by_uuid(&user.uuid, &conn).await.is_some() {
                kept.push(user);
            }
        }
        assert_eq!(kept.len(), 1, "{what}");
        let owners: Vec<_> = Membership::find_by_org(&family.uuid, &conn)
            .await
            .into_iter()
            .filter(|m| m.atype == MembershipType::Owner as i32 && m.status == MembershipStatus::Confirmed as i32)
            .map(|m| m.user_uuid)
            .collect();
        assert_eq!(owners, vec![kept[0].uuid.clone()], "{what}");
        assert_eq!(crate::db::models::Folder::find_by_user(&kept[0].uuid, &conn).await.len(), 1, "{what}");
        if kept[0].uuid == ann.uuid {
            assert_eq!(ann_answer, Err(crate::db::models::LAST_OWNER_NOT_DELETED.to_owned()), "{what}");
        } else {
            assert_eq!(link_answer, Ok(()), "{what}");
            assert_eq!(state(&link, &conn).await, Some(RequestState::Expired), "{what}");
        }
    }
}

crate::on_each_database!(owners_deleted_at_once, 3, two_owners_deleted_at_once);

/// A membership read that fails is an error, never "owns nothing": deleting
/// a family's only owner while her memberships can't be read changes
/// nothing. Before, it read none, deleted her folder and the rest, and
/// failed only at the end.
async fn an_owner_whose_memberships_cant_be_read(pool: DbPool) {
    use diesel::connection::SimpleConnection;

    let conn = pool.get().await.unwrap();
    let family = Organization::new("Lee Family".to_owned(), "billing@example.test", None, None);
    family.save(&conn).await.unwrap();
    let ann = account("ann@example.test", None, &conn).await;
    member_of(&ann, &family, MembershipType::Owner, &conn).await;
    crate::db::models::Folder::new(ann.uuid.clone(), "Taxes".to_owned()).save(&conn).await.unwrap();
    let ann = fresh(&ann, &conn).await;
    let before = conn.every_row().await;
    let rename = |from: &str, to: &str| format!("ALTER TABLE {from} RENAME TO {to}");
    let (away, back) =
        (rename("users_organizations", "memberships_away"), rename("memberships_away", "users_organizations"));
    conn.run(move |conn| conn.batch_execute(&away)).await.unwrap();
    let deleted = ann.delete(&conn).await;
    conn.run(move |conn| conn.batch_execute(&back)).await.unwrap();
    assert!(deleted.is_err());
    assert_eq!(conn.every_row().await, before, "nothing changed");
}

crate::on_each_database!(memberships_unread, 1, an_owner_whose_memberships_cant_be_read);

async fn put_strict_from(data: Json<settings::StrictData>, session: Headers, conn: DbConn) -> Result<(), String> {
    let method = crate::api::core::keykeeper_device_approval::SignInMethod::master_password();
    settings::put_strict(data, session, method, conn).await.map(drop).map_err(|e| e.message().to_owned())
}

async fn remove_keys_from(token: String, session: Headers, conn: DbConn) -> Result<(), String> {
    let removed = crate::api::core::two_factor::webauthn::inner_delete_webauthns(&token, |_| false, session, &conn);
    removed.await.map(drop).map_err(|e| e.message().to_owned())
}

/// Strict's tick for only a passkey or security key, from one of Ana's
/// sessions, and the removal of her last key, from another, at the same
/// moment: one wins whole, and the tick is never on with no key left. The
/// removal held just before its delete while the tick goes: it's saved, and
/// the tick is refused. The tick held as it's saved while the removal goes:
/// it's saved, and the last key stays. Before, each checked the other
/// before either was saved, and both were.
async fn a_tick_and_the_last_keys_removal_at_once(pool: DbPool) {
    use crate::api::core::{keykeeper_recovery::LAST_KEY_STAYS, two_factor::webauthn::TestKey};
    crate::auth::signing_key_for_tests();

    for removal_held in [true, false] {
        let conn = pool.get().await.unwrap();
        let ana = account(&format!("tick-{removal_held}@example.test"), None, &conn).await;
        let key = TestKey::new();
        TwoFactor::new(ana.uuid.clone(), TwoFactorType::Webauthn, key.kept()).save(&conn).await.unwrap();
        let strict = |token: Option<String>| {
            let data = json!({ "masterPasswordHash": PASSWORD, "passkeyOnly": true, "twoFactorToken": token });
            Json(serde_json::from_value::<settings::StrictData>(data).unwrap())
        };
        let laptop = signed_in(&ana, "laptop", &conn).await;
        let method = crate::api::core::keykeeper_device_approval::SignInMethod::master_password();
        let (_, asked) = refused(settings::put_strict(strict(None), laptop, method, pool.get().await.unwrap()).await);
        let tick = strict(Some(key.touch(&asked["TwoFactorProviders2"]["7"])));
        let token = crate::auth::two_factor::webauthn_token(ana.uuid.clone(), vec![1], true);
        let (laptop, tablet) = (signed_in(&ana, "laptop", &conn).await, signed_in(&ana, "tablet", &conn).await);

        let (held, other) = (pool.get().await.unwrap(), pool.get().await.unwrap());
        let (removed, ticked) = if removal_held {
            let (there, go) = held.pause_at(|sql| sql.starts_with("DELETE FROM twofactor "), false).await;
            let removing = tokio::spawn(remove_keys_from(token, tablet, held));
            reached(there).await;
            let ticking = tokio::spawn(put_strict_from(tick, laptop, other));
            tokio::time::sleep(ANOTHER_SAVE).await;
            go.send(()).unwrap();
            (removing.await.unwrap(), ticking.await.unwrap())
        } else {
            let (there, go) =
                held.pause_at(|sql| sql.starts_with("INSERT") && sql.contains("strict_passkey_only"), false).await;
            let ticking = tokio::spawn(put_strict_from(tick, laptop, held));
            reached(there).await;
            let removing = tokio::spawn(remove_keys_from(token, tablet, other));
            tokio::time::sleep(ANOTHER_SAVE).await;
            go.send(()).unwrap();
            (removing.await.unwrap(), ticking.await.unwrap())
        };

        let what = format!("removal held: {removal_held}, removed {removed:?}, ticked {ticked:?}");
        let has_key = TwoFactor::find_by_user_and_type(&ana.uuid, TwoFactorType::Webauthn, &conn).await.is_some();
        let tick_on = Strict::of(&ana.uuid, &conn).await.unwrap().passkey_only;
        assert!(has_key || !tick_on, "the tick with no key: {what}");
        if removal_held {
            assert!(removed.is_ok() && ticked.is_err() && !has_key && !tick_on, "{what}");
        } else {
            assert_eq!(removed, Err(LAST_KEY_STAYS.to_owned()), "{what}");
            assert!(ticked.is_ok() && has_key && tick_on, "{what}");
        }
    }
}

crate::on_each_database!(tick_and_last_key, 3, a_tick_and_the_last_keys_removal_at_once);

/// Strict's tick for only a passkey or security key, from one of Ana's
/// sessions, and a sign-in with her two-step recovery code at the same
/// moment, each held at its write while the other runs. The code turns
/// every method off, the tick deletes the code: either the code goes first
/// and the tick, finding no key, is refused, or the tick goes first and the
/// code is refused. Never the tick on with no key. Before, the sign-in
/// checked the code it had read and then removed every method, unlocked.
async fn a_tick_and_a_two_step_recovery_code_at_once(pool: DbPool) {
    use crate::api::core::two_factor::webauthn::TestKey;
    crate::auth::signing_key_for_tests();

    for code_held in [true, false] {
        let conn = pool.get().await.unwrap();
        let mut ana = account(&format!("tick-code-{code_held}@example.test"), None, &conn).await;
        let key = TestKey::new();
        TwoFactor::new(ana.uuid.clone(), TwoFactorType::Webauthn, key.kept()).save(&conn).await.unwrap();
        let code = "abcdefghijklmnopqrstuvwxyz234567".to_owned();
        ana.save_recovery_code(Some(User::two_step_recovery_hash(&code)), false, &conn).await.unwrap();
        let strict = |token: Option<String>| {
            let data = json!({ "masterPasswordHash": PASSWORD, "passkeyOnly": true, "twoFactorToken": token });
            Json(serde_json::from_value::<settings::StrictData>(data).unwrap())
        };
        let laptop = signed_in(&ana, "laptop", &conn).await;
        let method = crate::api::core::keykeeper_device_approval::SignInMethod::master_password();
        let (_, asked) = refused(settings::put_strict(strict(None), laptop, method, pool.get().await.unwrap()).await);
        let tick = strict(Some(key.touch(&asked["TwoFactorProviders2"]["7"])));
        let laptop = signed_in(&ana, "laptop", &conn).await;

        let (held, other) = (pool.get().await.unwrap(), pool.get().await.unwrap());
        async fn take(conn: DbConn, user: UserId, code: String) -> bool {
            AccountRecovery::take_two_step_recovery_code(&user, code, &conn).await.unwrap()
        }
        let (taken, ticked) = if code_held {
            let (there, go) = held.pause_at(|sql| sql.starts_with("DELETE FROM twofactor "), false).await;
            let taking = tokio::spawn(take(held, ana.uuid.clone(), code.clone()));
            reached(there).await;
            let ticking = tokio::spawn(put_strict_from(tick, laptop, other));
            tokio::time::sleep(ANOTHER_SAVE).await;
            go.send(()).unwrap();
            (taking.await.unwrap(), ticking.await.unwrap())
        } else {
            let (there, go) =
                held.pause_at(|sql| sql.starts_with("INSERT") && sql.contains("strict_passkey_only"), false).await;
            let ticking = tokio::spawn(put_strict_from(tick, laptop, held));
            reached(there).await;
            let taking = tokio::spawn(take(other, ana.uuid.clone(), code.clone()));
            tokio::time::sleep(ANOTHER_SAVE).await;
            go.send(()).unwrap();
            (taking.await.unwrap(), ticking.await.unwrap())
        };

        let what = format!("code held: {code_held}, taken {taken}, ticked {ticked:?}");
        let has_key = TwoFactor::find_by_user_and_type(&ana.uuid, TwoFactorType::Webauthn, &conn).await.is_some();
        let tick_on = Strict::of(&ana.uuid, &conn).await.unwrap().passkey_only;
        assert!(has_key || !tick_on, "the tick with no key: {what}");
        if code_held {
            assert!(taken && ticked.is_err() && !has_key && !tick_on, "{what}");
        } else {
            assert!(!taken && ticked.is_ok() && has_key && tick_on, "{what}");
        }
    }
}

crate::on_each_database!(tick_and_code, 3, a_tick_and_a_two_step_recovery_code_at_once);

/// An organization of its own for `user`, with them an admin, whose two-step
/// rule is off for now.
async fn admin_of(user: &User, name: &str, conn: &DbConn) -> Organization {
    let org = Organization::new(name.to_owned(), "billing@example.test", None, None);
    org.save(conn).await.unwrap();
    member_of(user, &org, MembershipType::Admin, conn).await;
    org
}

/// The organization turns two-step login for admins on (`on`) or off, from
/// another request on a connection of its own.
fn rule_turned(pool: &DbPool, org: &Organization, on: bool) -> Elsewhere {
    let (pool, org) = (pool.clone(), org.uuid.clone());
    let scope = if on {
        TwoStepScope::Admins
    } else {
        TwoStepScope::Off
    };
    elsewhere(move || {
        let (pool, org) = (pool.clone(), org.clone());
        async move {
            let conn = pool.get().await.unwrap();
            OrgAdminTwoStep::set(&org, scope, &conn).await.unwrap();
        }
    })
}

fn cant(org: &str) -> String {
    format!("{org} requires two-step login, so it can't be skipped.")
}

/// Every row but the clock's and the two-step rules', which the tests below
/// change on purpose.
async fn rows_but_the_rules(conn: &DbConn) -> std::collections::BTreeMap<String, Vec<String>> {
    let mut rows = rows_but_the_clock(conn).await;
    rows.remove("org_admin_two_step");
    rows
}

/// Two-step login's rule, turned on for an admin by another request while
/// her recovery that skips her second step is being saved: while the
/// finish's notice goes out, and between a release's check and its save.
/// Each checks again under its locks and is refused, with nothing saved: her
/// password and her methods stay, and the request is as it was. A lost
/// second step's finish too. Once the rule covers her no more, the same
/// requests are released and finish. Before, the check came only before
/// the notice, and the finish erased the methods the rule requires.
async fn a_rule_that_comes_while_saving(pool: DbPool) {
    crate::auth::signing_key_for_tests();
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let device = DeviceId::from("new".to_owned());
    let (proof, ..) = code(0);

    // A finish.
    let ana = account("ana@example.test", Some(&signer), &conn).await;
    authenticator(&ana, &conn).await;
    let acme = admin_of(&ana, "Acme A", &conn).await;
    let (request, session, challenge) = released(&ana, RequestSecondStep::NotCounted, &conn).await;
    let data = finish_data(&signer, &ana.uuid, &request.uuid, &challenge, 1);
    let (before, from) = (rows_but_the_rules(&conn).await, ip());
    let finished = ELSEWHERE.scope(rule_turned(&pool, &acme, true), finish_with(&session, &data, &from, &conn));
    assert_eq!(message(finished.await), cant("Acme A"));
    assert_eq!(rows_but_the_rules(&conn).await, before, "nothing saved");

    // A release.
    let ben = account("ben@example.test", Some(&signer), &conn).await;
    authenticator(&ben, &conn).await;
    let bens = admin_of(&ben, "Acme B", &conn).await;
    let mut waits = waiting(&ben, RequestKind::Code, None, &conn).await;
    waits.set_second_step(RequestSecondStep::NotCounted);
    waits.token_hash = Some(sso_hash("token"));
    (waits.device_uuid, waits.device_type) = (Some(device.clone()), Some(10));
    save_whole(&waits, &conn).await;
    end_wait(&waits.uuid, &conn).await;
    let back = GrantFields {
        request_id: Some(&waits.uuid),
        request_token: Some("token"),
        ..fields(&device, "ben@example.test", &proof)
    };
    let (before, from) = (rows_but_the_rules(&conn).await, ip());
    let released_now = ELSEWHERE.scope(rule_turned(&pool, &bens, true), code_grant(&back, &from, &conn));
    assert_eq!(message(released_now.await), cant("Acme B"));
    assert_eq!(rows_but_the_rules(&conn).await, before, "nothing released");

    // A lost second step's finish.
    let mut cleo = account("cleo@example.test", None, &conn).await;
    authenticator(&cleo, &conn).await;
    let cleos = admin_of(&cleo, "Acme C", &conn).await;
    let mut laptop = signed_in(&cleo, "laptop", &conn).await.device;
    let mut lost = waiting(&cleo, RequestKind::SecondStep, Some(&laptop), &conn).await;
    let token = lost.new_token();
    set_token(&lost, &conn).await;
    end_wait(&lost.uuid, &conn).await;
    let id = laptop.uuid.clone();
    let lost_back = GrantFields {
        request_id: Some(&lost.uuid),
        request_token: Some(&token),
        ..fields(&id, "cleo@example.test", "")
    };
    let from = ip();
    let finished = lost_second_step(&lost_back, &mut cleo, &mut laptop, &from, &conn);
    let finished = SENDS_EMAIL.scope(true, ELSEWHERE.scope(rule_turned(&pool, &cleos, true), finished)).await;
    assert_eq!(finished.unwrap_err().message(), cant("Acme C"));
    assert_eq!(state(&lost, &conn).await, Some(RequestState::Waiting));
    assert!(!TwoFactor::find_by_user(&cleo.uuid, &conn).await.is_empty());

    // The rule covers them no more: each goes on, the same request.
    for org in [&acme, &bens, &cleos] {
        OrgAdminTwoStep::set(&org.uuid, TwoStepScope::Off, &conn).await.unwrap();
    }
    finish_with(&session, &data, &ip(), &conn).await.unwrap();
    assert!(fresh(&ana, &conn).await.check_valid_password(NEW_PASSWORD));
    assert!(TwoFactor::find_by_user(&ana.uuid, &conn).await.is_empty());
    assert!(code_grant(&back, &ip(), &conn).await.unwrap().into_inner()["KeykeeperRecoverySession"].is_string());
    let finished = SENDS_EMAIL.scope(true, lost_second_step(&lost_back, &mut cleo, &mut laptop, &ip(), &conn)).await;
    assert!(finished.unwrap().is_some());
    assert!(TwoFactor::find_by_user(&cleo.uuid, &conn).await.is_empty());
}

crate::on_each_database!(rule_while_saving, 3, a_rule_that_comes_while_saving);

/// A recovery session's 15 minutes run out while the finish's notice goes
/// out: the finish goes by the time it's saved, and is refused, with nothing
/// saved. Before, it went by the time it started.
async fn a_session_that_ends_while_finishing(pool: DbPool) {
    crate::auth::signing_key_for_tests();
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let ana = account("ana@example.test", Some(&signer), &conn).await;
    let (request, session, challenge) = released(&ana, RequestSecondStep::NoTwoStep, &conn).await;
    let data = finish_data(&signer, &ana.uuid, &request.uuid, &challenge, 1);
    let (other, id) = (pool.clone(), request.uuid.clone());
    // Its end, now: by the time the finish is saved, it's over.
    let ends = elsewhere(move || {
        let (pool, id) = (other.clone(), id.clone());
        async move {
            let conn = pool.get().await.unwrap();
            let now = Utc::now().naive_utc();
            conn.run(move |conn| {
                use crate::db::keykeeper_schema::keykeeper_recovery_sessions as sessions;
                diesel::update(sessions::table.filter(sessions::request_uuid.eq(id)))
                    .set(sessions::expires_at.eq(now))
                    .execute(conn)
            })
            .await
            .unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    });
    let mut before = rows_but_the_clock(&conn).await;
    before.remove("keykeeper_recovery_sessions");
    let finished = ELSEWHERE.scope(ends, finish_with(&session, &data, &ip(), &conn)).await;
    assert_eq!(refused(finished).0, 401);
    let mut after = rows_but_the_clock(&conn).await;
    after.remove("keykeeper_recovery_sessions");
    assert_eq!(after, before, "nothing saved");
    assert!(fresh(&ana, &conn).await.check_valid_password(PASSWORD));
}

crate::on_each_database!(session_ends_while_finishing, 2, a_session_that_ends_while_finishing);

/// A finish that skips the second step holds what decides two-step login's
/// rule while it's saved: an admin turning the rule on at that moment waits
/// for it, and turning it on comes after the finish, whole. Before, on
/// PostgreSQL, the rule was saved while the finish that had checked it
/// before went on.
async fn a_finish_holds_off_a_rule_change(pool: DbPool) {
    crate::auth::signing_key_for_tests();
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let ana = account("ana@example.test", Some(&signer), &conn).await;
    authenticator(&ana, &conn).await;
    let acme = admin_of(&ana, "Acme", &conn).await;
    let (request, session, challenge) = released(&ana, RequestSecondStep::NotCounted, &conn).await;
    let data = finish_data(&signer, &ana.uuid, &request.uuid, &challenge, 1);

    let finishing = pool.get().await.unwrap();
    let (there, go) =
        finishing.pause_at(|sql| sql.starts_with("UPDATE") && sql.contains("keykeeper_recovery_requests"), false).await;
    // Its answer is a sign-in, which may meet the rule by then: what was
    // saved is what counts here.
    let finished = tokio::spawn(async move { drop(finish_with(&session, &data, &ip(), &finishing).await) });
    reached(there).await;
    let (other, org) = (pool.get().await.unwrap(), acme.uuid.clone());
    let turned = tokio::spawn(async move { OrgAdminTwoStep::set(&org, TwoStepScope::Admins, &other).await });
    tokio::time::sleep(ANOTHER_SAVE).await;
    let waited = !turned.is_finished();
    go.send(()).unwrap();
    finished.await.unwrap();
    turned.await.unwrap().unwrap();
    assert!(waited, "the rule's change waited for the finish");
    assert!(fresh(&ana, &conn).await.check_valid_password(NEW_PASSWORD), "the finish was saved");
    assert!(TwoFactor::find_by_user(&ana.uuid, &conn).await.is_empty());
    assert_eq!(OrgAdminTwoStep::scope(&acme.uuid, &conn).await.unwrap(), TwoStepScope::Admins);
}

crate::on_each_database!(finish_holds_off_rule, 3, a_finish_holds_off_a_rule_change);

/// The server stops sending email with three requests going: Ana's recovery
/// code waiting with "I lost my second step too", Ben's the same and
/// released, and Cleo's, which passed her authenticator app. Before any job
/// runs, Ana's isn't released and Ben's doesn't finish, as the job decides,
/// and Cleo's is released; every one of them hears that email stopped. Then
/// the job cancels Ana's and Ben's and leaves Cleo's. Before, a route went
/// on with what the job would cancel.
async fn email_stopping_before_the_job(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let device = DeviceId::from("new".to_owned());
    let (proof, ..) = code(0);
    let back = |id, email| GrantFields {
        request_id: Some(id),
        request_token: Some("token"),
        ..fields(&device, email, &proof)
    };

    let ana = account("ana@example.test", Some(&signer), &conn).await;
    authenticator(&ana, &conn).await;
    let mut anas = waiting(&ana, RequestKind::Code, None, &conn).await;
    anas.set_second_step(RequestSecondStep::LostToo);
    anas.token_hash = Some(sso_hash("token"));
    (anas.device_uuid, anas.device_type) = (Some(device.clone()), Some(10));
    save_whole(&anas, &conn).await;
    end_wait(&anas.uuid, &conn).await;

    let ben = account("ben@example.test", Some(&signer), &conn).await;
    authenticator(&ben, &conn).await;
    let (bens, session, challenge) = SENDS_EMAIL.scope(true, released(&ben, RequestSecondStep::LostToo, &conn)).await;
    let data = finish_data(&signer, &ben.uuid, &bens.uuid, &challenge, 1);

    let cleo = account("cleo@example.test", Some(&signer), &conn).await;
    authenticator(&cleo, &conn).await;
    let mut cleos = waiting(&cleo, RequestKind::Code, None, &conn).await;
    cleos.set_second_step(RequestSecondStep::Authenticator);
    cleos.token_hash = Some(sso_hash("token"));
    (cleos.device_uuid, cleos.device_type) = (Some(device.clone()), Some(10));
    save_whole(&cleos, &conn).await;
    end_wait(&cleos.uuid, &conn).await;
    for user in [&ana, &ben, &cleo] {
        AccountRecovery::server_sent_email(&user.uuid, true, &conn).await.unwrap();
    }

    // Email stopped (this test's server sends none), and the job hasn't run.
    assert_eq!(message(code_grant(&back(anas.uuid.as_str(), "ana@example.test"), &ip(), &conn).await), EMAIL_STOPPED);
    assert_eq!(state(&anas, &conn).await, Some(RequestState::Waiting));
    assert_eq!(message(finish_with(&session, &data, &ip(), &conn).await), EMAIL_STOPPED);
    assert!(fresh(&ben, &conn).await.check_valid_password(PASSWORD));
    let cleos_now =
        code_grant(&back(cleos.uuid.as_str(), "cleo@example.test"), &ip(), &conn).await.unwrap().into_inner();
    assert!(cleos_now["KeykeeperRecoverySession"].is_string(), "{cleos_now}");
    for user in [&ana, &ben, &cleo] {
        let mut profile = json!({});
        crate::db::models::keykeeper_recovery::put_in_profile(&mut profile, &user.uuid, &conn).await.unwrap();
        assert_eq!(profile["keykeeperEmailStopped"], true, "{}", user.email);
    }

    clock::run(Utc::now().naive_utc(), &conn).await;
    for (request, canceled) in [(&anas, true), (&bens, true), (&cleos, false)] {
        let now = RecoveryRequest::find(&request.uuid, &conn).await.unwrap().unwrap();
        let by_job = now.canceled_by.as_deref() == Some(CANCELED_BY_NO_EMAIL);
        assert_eq!(by_job, canceled, "{:?}", now.state());
    }
    assert_eq!(state(&cleos, &conn).await, Some(RequestState::Released));
}

crate::on_each_database!(email_stops_before_the_job, 1, email_stopping_before_the_job);

/// What turning email off does to a recovery code's request rests on why it
/// skipped the second step, as it was kept, not on the methods the account
/// has by then: Dana's account had no method that counts, and she has added
/// an authenticator app since, so hers goes on; Eli chose "I lost my second
/// step too", and has removed his since, so his stops. The routes and the
/// job agree. Before, the job went by the methods there were when it ran.
async fn what_email_stopping_does_rests_on_the_request(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let device = DeviceId::from("new".to_owned());
    let (proof, ..) = code(0);
    let mut requests = Vec::new();
    for (email, second_step) in
        [("dana@example.test", RequestSecondStep::NotCounted), ("eli@example.test", RequestSecondStep::LostToo)]
    {
        let user = account(email, Some(&signer), &conn).await;
        if second_step == RequestSecondStep::NotCounted {
            authenticator(&user, &conn).await;
        }
        let mut request = waiting(&user, RequestKind::Code, None, &conn).await;
        request.set_second_step(second_step);
        request.token_hash = Some(sso_hash("token"));
        (request.device_uuid, request.device_type) = (Some(device.clone()), Some(10));
        save_whole(&request, &conn).await;
        end_wait(&request.uuid, &conn).await;
        requests.push((user, request));
    }
    let back = |id, email| GrantFields {
        request_id: Some(id),
        request_token: Some("token"),
        ..fields(&device, email, &proof)
    };
    let (dana, danas) = &requests[0];
    let (eli, elis) = &requests[1];
    assert!(!TwoFactor::find_by_user(&dana.uuid, &conn).await.is_empty(), "added since");
    assert!(TwoFactor::find_by_user(&eli.uuid, &conn).await.is_empty(), "removed since");
    assert_eq!(message(code_grant(&back(elis.uuid.as_str(), eli.email.as_str()), &ip(), &conn).await), EMAIL_STOPPED);

    clock::run(Utc::now().naive_utc(), &conn).await;
    assert_eq!(state(danas, &conn).await, Some(RequestState::Waiting));
    let elis_now = RecoveryRequest::find(&elis.uuid, &conn).await.unwrap().unwrap();
    assert_eq!(elis_now.canceled_by.as_deref(), Some(CANCELED_BY_NO_EMAIL));
    let danas_now =
        code_grant(&back(danas.uuid.as_str(), dana.email.as_str()), &ip(), &conn).await.unwrap().into_inner();
    assert!(danas_now["KeykeeperRecoverySession"].is_string(), "{danas_now}");
}

crate::on_each_database!(email_stopping_rests_on_the_request, 1, what_email_stopping_does_rests_on_the_request);

/// Two-step login they turn on while a recovery waits, on an account that had
/// none when it started, is asked for when it's done, by an authenticator app
/// or by codes by email, which don't count here: the new master password is
/// saved and nothing signs in, and the next sign-in asks for the second step.
/// Without one, it signs in as before.
async fn two_step_set_up_while_a_recovery_waits(pool: DbPool) {
    let server = server(&pool).await;
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    for (email, turned_on) in [
        ("turned-on-ana@example.test", Some("authenticator app")),
        ("turned-on-ben@example.test", Some("codes by email")),
        ("turned-on-cleo@example.test", None),
    ] {
        let user = account(email, Some(&signer), &conn).await;
        let (request, session, challenge) = released(&user, RequestSecondStep::NoTwoStep, &conn).await;
        match turned_on {
            Some("authenticator app") => authenticator(&user, &conn).await,
            Some(_) => {
                let kept = EmailTokenData::new(email.to_owned(), None).to_json();
                TwoFactor::new(user.uuid.clone(), TwoFactorType::Email, kept).save(&conn).await.unwrap();
            }
            None => (),
        }
        let data = finish_data(&signer, &user.uuid, &request.uuid, &challenge, 1);
        let answer = finish_with(&session, &data, &ip(), &conn).await;
        assert_eq!(state(&request, &conn).await, Some(RequestState::Done), "{email}");
        assert!(fresh(&user, &conn).await.check_valid_password(NEW_PASSWORD), "{email}");
        assert_eq!(methods_of(&user, &conn).await.len(), usize::from(turned_on.is_some()), "{email}: left as it is");
        if turned_on.is_none() {
            assert!(answer.unwrap().into_inner()["access_token"].is_string(), "{email}");
            continue;
        }
        assert!(answer.is_err(), "{email}: nothing signs in");
        let (status, body) = refused(answer);
        assert_eq!(status, 400, "{body}");
        assert_eq!(
            body["message"], "Your new master password is saved. Sign in with it and your second step.",
            "{email}"
        );
        assert_eq!(body["KeykeeperAskSecondStep"], true, "{email}: for the page to say it's saved");
        let next = app_signs_in(&server, &user, NEW_PASSWORD, "new", false, "").await;
        assert_eq!(next.0, 400, "{email}: {}", next.1);
        assert!(next.1["access_token"].is_null(), "{email}: {}", next.1);
        if turned_on == Some("authenticator app") {
            assert_eq!(next.1["TwoFactorProviders"][0], "0", "{}", next.1);
        }
    }
}

crate::on_each_database!(turned_on_while_waiting, 4, two_step_set_up_while_a_recovery_waits);
