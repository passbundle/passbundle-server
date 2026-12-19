//! Getting back in through its grants, routes, and hooks, on a real database.
//! A unit test's server sends no email (R5), so the steps that take a code by
//! email are tested on the model's own functions here, and through the token
//! endpoint in the meta repo's end-to-end tests. Login limits aren't tested,
//! nor the recovery grants' (the owner's rule); each call comes from an
//! address of its own, so they never come into it.

use std::sync::atomic::{AtomicU32, Ordering};

use chrono::{NaiveDateTime, TimeDelta, Utc};
use data_encoding::{BASE32, BASE64};
use diesel::prelude::*;
use ring::{
    digest,
    rand::SystemRandom,
    signature::{ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
};
use serde_json::Value;

use super::{
    clock,
    finishing::{FinishData, NewKdf, finish_with},
    settings::{StrictPolicy, policy_of},
    *,
};
use crate::{
    api::JsonResult,
    auth::ClientIp,
    db::{
        DbPool,
        keykeeper_schema::{keykeeper_recovery_requests, keykeeper_sign_in_history},
        models::{
            Credentials, Device, Membership, MembershipStatus, MembershipType, OrgPolicy, OrgPolicyType, Organization,
            SignedIn,
            keykeeper_recovery::{
                CANCELED_BY_EMAIL_LINK, RequestSecondStep, StateChange, StateChanged, WaitChange, WaitHours, Waits,
            },
            keykeeper_recovery_sign_ins::{SignInHow, SignInRecord},
            keykeeper_recovery_steps::{CodeEntered, EmailAsked, Finished, NotMade},
        },
        schema::{twofactor, users},
    },
};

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
    user.save(conn).await.unwrap();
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
        device
    };
    Headers {
        host: "https://127.0.0.1".to_owned(),
        device,
        user: User::find_by_uuid(&user.uuid, conn).await.unwrap(),
        ip: ip(),
    }
}

fn fields<'a>(device: &'a DeviceId, email: &'a str, proof: &'a str) -> GrantFields<'a> {
    GrantFields {
        username: Some(email),
        device_identifier: Some(device),
        device_type: Some("10"),
        device_name: Some("firefox"),
        two_factor_provider: None,
        two_factor_token: None,
        proof: Some(proof),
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
    assert_eq!(names, ["KeykeeperRecovery", "KeykeeperRecoverySession", "expires_in"]);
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
    let done = finish_with(&session, &good, &ip(), &conn).await.unwrap().into_inner();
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
    assert_eq!(state(&other, &conn).await, Some(RequestState::Canceled), "a new master password cancels the rest");
    let history = SignInRecord::find_by_user(&ana.uuid, &conn).await.unwrap();
    assert!(history.iter().any(|s| s.device_uuid == device && SignInHow::parse(&s.how) == Some(SignInHow::Recovery)));

    // Once.
    assert_eq!(refused(finish_with(&session, &good, &ip(), &conn).await).0, 401);
    assert_eq!(message(code_grant(&again(&proof, token), &ip(), &conn).await), ENDED);
}

crate::on_each_database!(way_back, 1, the_way_back_with_a_code);

/// What a device sends to finish: the vectors' code `n` as the new one, and a
/// signature over it all, with the values' hash worked out here.
fn finish_data(signer: &Signer, user: &UserId, request: &str, challenge: &str, n: usize) -> FinishData {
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
        recovery_code_proof_hash: proof_hash,
        recovery_code_wrap: wrap,
        signature: signer.sign("finish", user, challenge, hash.as_ref()),
        client_id: Some("web".to_owned()),
    }
}

/// A released request with a recovery session, and its token and challenge.
async fn released(user: &User, second_step: RequestSecondStep, conn: &DbConn) -> (RecoveryRequest, String, String) {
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
    RecoveryRequest::email_code_not_sent(&id, &conn).await.unwrap();
    let kept = RecoveryRequest::find(&id, &conn).await.unwrap().unwrap();
    assert_eq!((kept.email_code_sends, kept.email_code_tries), (0, 1));
    assert!(matches!(enter(&id, "12345678", now).await, CodeEntered::Spent), "no code is good until another is sent");
    let sent = RecoveryRequest::another_email_code(&id, sso_hash("11112222"), now, &conn).await.unwrap().unwrap();
    assert_eq!((sent.email_code_sends, sent.email_code_tries), (1, 0));

    // Under Strict, the right code starts nothing and isn't spent.
    let mut row = AccountRecovery::new(&ana.uuid);
    row.strict = true;
    row.save(&conn).await.unwrap();
    assert!(matches!(enter(&id, "11112222", now).await, CodeEntered::Right(Started::Strict)));
    row.strict = false;
    row.save(&conn).await.unwrap();

    // The waits as they are when it's entered.
    let hours = |hours: i64| Some(WaitHours::try_from(hours).unwrap());
    let (code, second_step) = Waits::change(&ana.uuid, None, hours(336), now, &conn).await.unwrap();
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
    Waits::change(&ana.uuid, None, hours(0), now, &conn).await.unwrap();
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
    let known = lost_second_step(&back, &mut ana, &mut laptop, &ip(), &conn).await.unwrap();
    assert!(known.is_some(), "the sign-in goes on, with the token this device is known by");
    assert!(TwoFactor::find_by_user(&ana.uuid, &conn).await.is_empty());
    let saved = fresh(&ana, &conn).await;
    assert_ne!(saved.security_stamp, stamp);
    assert_eq!(saved.security_stamp, ana.security_stamp, "the sign-in is on the account as it is now");
    assert_ne!(laptop.refresh_token, refresh);
    assert_eq!(state(&lost, &conn).await, Some(RequestState::Done));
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
    assert_eq!(RecoveryCode::change(&signed, Some(made), &conn).await.unwrap(), Err(NotMade::Strict));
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
    nobody.save(&conn).await.unwrap();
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

async fn member_of(user: &User, org: &Organization, atype: MembershipType, conn: &DbConn) -> Membership {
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

    assert_eq!(policy_of(&ben.uuid, &conn).await, StrictPolicy::MembersChoose);
    policy(r#"{"strict":"on"}"#, true).await;
    assert_eq!(policy_of(&ben.uuid, &conn).await, StrictPolicy::On("Acme Dental".to_owned()));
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

/// Only the account's own sessions cancel its requests. The cancel email's
/// link signs the device that canceled out, once, with every request it
/// started, but not one that has shown the master password since (M2).
async fn canceling_and_signing_the_canceler_out(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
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
    assert_eq!(found.canceled_by.as_deref(), Some("laptop"));
    let later = now + TimeDelta::days(8);
    assert!(RecoveryRequest::find_by_sign_out_link(&sso_hash("out"), later, &conn).await.unwrap().is_none());
    // What counts as proof since is the sign-in history's
    // (keykeeper_sign_in_history/tests.rs).
    let before = found.created_at - TimeDelta::minutes(1);
    SignInRecord::new(&ana.uuid, &laptop, SignInHow::Password, "203.0.113.7", before).insert(&conn).await.unwrap();
    let out = RecoveryRequest::sign_device_out(&ana.uuid, &laptop.uuid, Some(&found.uuid), now, &conn).await.unwrap();
    let DeviceOut::SignedOut(ended) = out else {
        panic!("it hasn't shown the master password since: {out:?}")
    };
    assert_eq!(ended.iter().map(|r| &r.uuid).collect::<Vec<_>>(), [&laptops.uuid]);
    assert!(Device::find_by_uuid_and_user(&laptop.uuid, &ana.uuid, &conn).await.is_none());
    assert!(RecoveryRequest::find_by_sign_out_link(&sso_hash("out"), now, &conn).await.unwrap().is_none(), "once");
}

crate::on_each_database!(cancel, 1, canceling_and_signing_the_canceler_out);

/// A new master password or email cancels every request in the transaction
/// that saves it, and cancels none if it's refused.
async fn a_refused_change_cancels_nothing(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    let mut row = AccountRecovery::new(&ana.uuid);
    row.must_change_password = true;
    row.save(&conn).await.unwrap();
    let going = waiting(&ana, RequestKind::Code, None, &conn).await;
    let mut stale = fresh(&ana, &conn).await;
    let read = Credentials::of(&stale);
    let mut newer = fresh(&ana, &conn).await;
    newer.end_sessions_now(&conn).await.unwrap();

    stale.set_password(NEW_PASSWORD, None, true, None, &conn).await.unwrap();
    assert!(stale.save_canceling(&read, Some(CANCELED_BY_PASSWORD_CHANGE), &conn).await.is_err());
    assert_eq!(state(&going, &conn).await, Some(RequestState::Waiting));
    let must = async || AccountRecovery::find(&ana.uuid, &conn).await.unwrap().unwrap().must_change_password;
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
    crate::db::models::keykeeper_recovery::put_in_profile(&mut profile, &ana.uuid, &conn).await;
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
    for none in [None, Some("")] {
        assert!(deleting(none).is_err(), "an emailed one-time code isn't enough");
    }
    assert!(deleting(Some("a hash")).is_ok());

    let ana = account("ana@example.test", None, &conn).await;
    let address = ip().ip;
    delete_link_followed(&ana, &address, &conn).await.unwrap();
    delete_link_followed(&ana, &address, &conn).await.unwrap();
    let asked = open_of(&ana, RequestKind::Delete, &conn).await;
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].ends_at.unwrap() - asked[0].started_at.unwrap(), TimeDelta::days(7));
    clock::run(Utc::now().naive_utc(), &conn).await;
    assert!(User::find_by_uuid(&ana.uuid, &conn).await.is_some());
    let now = Utc::now().naive_utc();
    let laptop = DeviceId::from("laptop".to_owned());
    let before = fresh(&ana, &conn).await.security_stamp;
    RecoveryRequest::cancel_from(&ana.uuid, &asked[0].uuid, &laptop, sso_hash("x"), now, &conn).await.unwrap();
    end_wait(&asked[0].uuid, &conn).await;
    clock::run(Utc::now().naive_utc(), &conn).await;
    assert_eq!(fresh(&ana, &conn).await.security_stamp, before, "it keeps the account, and signs nobody out");

    delete_link_followed(&ana, &address, &conn).await.unwrap();
    end_wait(&open_of(&ana, RequestKind::Delete, &conn).await[0].uuid, &conn).await;
    clock::run(Utc::now().naive_utc(), &conn).await;
    assert!(User::find_by_uuid(&ana.uuid, &conn).await.is_none());

    let org = Organization::new("Smith Family".to_owned(), "billing@example.test", None, None);
    org.save(&conn).await.unwrap();
    let owner = account("owner@example.test", None, &conn).await;
    member_of(&owner, &org, MembershipType::Owner, &conn).await;
    delete_link_followed(&owner, &address, &conn).await.unwrap();
    let asked = open_of(&owner, RequestKind::Delete, &conn).await.remove(0);
    end_wait(&asked.uuid, &conn).await;
    clock::run(Utc::now().naive_utc(), &conn).await;
    assert!(User::find_by_uuid(&owner.uuid, &conn).await.is_some());
    assert_eq!(state(&asked, &conn).await, Some(RequestState::Expired));

    let strict = account("strict@example.test", None, &conn).await;
    AccountRecovery::turn_strict_on(&strict.uuid, false, "laptop", now, &conn).await.unwrap();
    let refused = delete_link_followed(&strict, &address, &conn).await.unwrap_err();
    assert!(refused.message().contains("set to Strict"), "{}", refused.message());
    assert!(open_of(&strict, RequestKind::Delete, &conn).await.is_empty());
}

crate::on_each_database!(delete_link, 1, deleting_by_the_emailed_link);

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

crate::on_each_database!(check_up, 1, the_check_up);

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
    crate::db::models::keykeeper_recovery::put_in_profile(&mut profile, &ana.uuid, &conn).await;
    assert_eq!(profile["keykeeperEmailStopped"], true);

    clock::run(now + TimeDelta::hours(1), &conn).await;
    assert_eq!(state(&asked, &conn).await, Some(RequestState::Expired));
    clock::run(now + TimeDelta::days(32), &conn).await;
    assert_eq!(state(&with_code, &conn).await, Some(RequestState::Waiting), "its device may still come back");
    clock::run(now + TimeDelta::days(34), &conn).await;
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
