//! Resets from a device that still unlocks, through their routes and the
//! scheduled job, on a real database. A unit test's server sends no email
//! (R5), so the code by email is tested on the model's own functions here, and
//! through the routes in the meta repo's end-to-end tests. The limits on wrong
//! second steps aren't tested, as no login limit is.

use chrono::TimeDelta;
use diesel::prelude::*;
use ring::digest;

use super::{
    super::{
        keykeeper_recovery::{
            clock,
            tests::{
                NEW_PASSWORD, PASSWORD, Signer, VECTORS, account, approved_contact, authenticator, code,
                contact_status, end_wait, fresh, message, refused, signed_in as session, state, totp, waiting,
            },
        },
        keykeeper_sign_in_history,
    },
    *,
};
use crate::{
    auth::AuthMethod,
    db::{
        DbPool,
        keykeeper_schema::keykeeper_recovery_requests,
        models::{
            Device, DeviceId, UserId,
            keykeeper_recovery::{
                CANCELED_BY_SIGN_OUT, RecoveryCode, RequestState, StateChange, StateChanged, WaitHours,
            },
            keykeeper_recovery_sign_ins::NotMeLink,
            keykeeper_recovery_steps::{MAX_EMAIL_CODE_SENDS, MAX_EMAIL_CODE_TRIES},
        },
        schema::devices,
    },
};

fn by_password() -> SignInMethod {
    SignInMethod::master_password()
}

async fn ask(user: &User, device: &str, pool: &DbPool, conn: &DbConn) -> JsonResult {
    let headers = session(user, device, conn).await;
    challenge(Json(ChallengeData::default()), headers, by_password(), pool.get().await.unwrap()).await
}

/// A fresh challenge for the device, which its request is made with.
async fn challenged(user: &User, device: &str, pool: &DbPool, conn: &DbConn) -> String {
    ask(user, device, pool, conn).await.unwrap()["challenge"].as_str().unwrap().to_owned()
}

/// What a device sends, with the signature worked out here from the design:
/// the values' hash has no request id and no new recovery code.
fn data(signer: &Signer, user: &UserId, challenge: &str) -> ResetData {
    let key = code(2).2;
    let values = format!("passbundle new master password v1\0\0{NEW_PASSWORD}\0{key}\x001:6:64:4\0\0\0\0\0\0\0");
    let hash = digest::digest(&digest::SHA256, values.as_bytes());
    ResetData {
        master_password_hash: NEW_PASSWORD.to_owned(),
        key,
        kdf: NewKdf {
            kdf_type: 1,
            iterations: 6,
            memory: Some(64),
            parallelism: Some(4),
        },
        challenge: challenge.to_owned(),
        signature: signer.sign("without-current", user, challenge, hash.as_ref()),
        email_code: None,
        two_factor_provider: None,
        two_factor_token: None,
        client_id: None,
    }
}

async fn send(user: &User, device: &str, data: ResetData, pool: &DbPool, conn: &DbConn) -> JsonResult {
    let headers = session(user, device, conn).await;
    let by = SignInMethod::on(AuthMethod::Password, &headers.device);
    without_current(Json(data), headers, by, pool.get().await.unwrap()).await
}

/// A reset from `device` that waits.
async fn started(user: &User, signer: &Signer, device: &str, pool: &DbPool, conn: &DbConn) -> RecoveryRequest {
    let given = challenged(user, device, pool, conn).await;
    let answer = send(user, device, data(signer, &user.uuid, &given), pool, conn).await.unwrap().into_inner();
    assert_eq!(answer["stage"], "waiting", "{answer}");
    RecoveryRequest::find(answer["id"].as_str().unwrap(), conn).await.unwrap().expect("its request")
}

async fn run_clock(conn: &DbConn) {
    clock::run(Utc::now().naive_utc(), conn).await;
}

async fn old_password_works(user: &User, conn: &DbConn) -> bool {
    let now = fresh(user, conn).await;
    now.check_valid_password(PASSWORD) && !now.check_valid_password(NEW_PASSWORD)
}

/// The vectors' `without-current` signature: the values' hash worked out here
/// is theirs, it verifies, and not for another purpose, nor does a finish's
/// signature for this one.
#[test]
fn signatures_against_the_vectors() {
    let v: Value = serde_json::from_str(VECTORS).unwrap();
    let text = |value: &Value| value.as_str().unwrap().to_owned();
    let key_of = |name: &Value| {
        let keys = v["signingKeys"].as_array().unwrap();
        let key = keys.iter().find(|key| key["name"] == *name).expect("its signing key");
        signing::public_key_form(key["publicKey"].as_str().unwrap()).unwrap()
    };
    let hex = |value: &Value| -> [u8; 32] {
        data_encoding::HEXLOWER.decode(value.as_str().unwrap().as_bytes()).unwrap().try_into().unwrap()
    };
    let ours: Vec<&Value> =
        v["challenges"].as_array().unwrap().iter().filter(|case| case["purpose"] == "without-current").collect();
    assert!(!ours.is_empty());
    for case in ours {
        let values = &case["values"];
        let hash = NewValues {
            request_id: "",
            master_password_hash: &text(&values["masterPasswordHash"]),
            key: &text(&values["key"]),
            kdf: &text(&values["kdf"]),
            code_proof_hash: "",
            code_wrap: "",
        }
        .hash();
        assert_eq!(hash, hex(&case["hash"]));
        let user = UserId::from(text(&case["userId"]));
        let (key, given, signature) = (key_of(&case["signingKey"]), text(&case["challenge"]), text(&case["signature"]));
        assert!(signing::verify(&key, Purpose::WithoutCurrent, &user, &given, &hash, &signature));
        for other in [Purpose::Register, Purpose::Finish] {
            assert!(!signing::verify(&key, other, &user, &given, &hash, &signature));
        }
        assert!(!signing::verify(&key, Purpose::WithoutCurrent, &user, &given, &[0; 32], &signature));
    }
    let mut refusals = 0;
    for case in v["signatureRefusals"].as_array().unwrap().iter().filter(|c| c["purpose"] == "without-current") {
        let user = UserId::from(text(&case["userId"]));
        let (given, signature) = (text(&case["challenge"]), text(&case["signature"]));
        assert!(!signing::verify(
            &key_of(&case["signingKey"]),
            Purpose::WithoutCurrent,
            &user,
            &given,
            &hex(&case["hash"]),
            &signature
        ));
        refusals += 1;
    }
    assert!(refusals > 0);
}

/// The whole way: it waits the recovery code's wait, the old master password
/// and every session last until then, and at its end the new one is saved as
/// a password change saves it, with two-step login and the recovery code as
/// they were, every session ended, and the other requests canceled.
async fn a_new_password_after_the_wait(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let ana = account("ana@example.test", Some(&signer), &conn).await;
    authenticator(&ana, &conn).await;
    let phone = session(&ana, "phone", &conn).await.device;
    let mut row = AccountRecovery::find(&ana.uuid, &conn).await.unwrap().unwrap();
    (row.must_change_password, row.password_given) = (true, true);
    row.save(&conn).await.unwrap();
    let other = waiting(&ana, RequestKind::Code, None, &conn).await;

    let asked = ask(&ana, "laptop", &pool, &conn).await.unwrap().into_inner();
    assert_eq!(asked["TwoFactorProviders"], json!(["0"]));
    assert_eq!(
        (&asked["emailTo"], &asked["emailSent"], &asked["waitHours"]),
        (&Value::Null, &json!(false), &json!(72))
    );
    let given = asked["challenge"].as_str().unwrap();
    let mut with = data(&signer, &ana.uuid, given);
    (with.two_factor_provider, with.two_factor_token) = (Some(0), Some(totp()));
    let answer = send(&ana, "laptop", with, &pool, &conn).await.unwrap().into_inner();
    assert_eq!((&answer["stage"], &answer["kind"]), (&json!("waiting"), &json!("pin-reset")));

    let request = RecoveryRequest::find(answer["id"].as_str().unwrap(), &conn).await.unwrap().unwrap();
    assert_eq!(request.ends_at.unwrap() - request.started_at.unwrap(), TimeDelta::hours(72));
    assert_eq!(request.second_step(), Some(RequestSecondStep::Authenticator));
    let kept = request.new_password.clone().expect("the new values");
    assert!(!kept.contains(NEW_PASSWORD), "the server's own hash, not what signs in");
    run_clock(&conn).await;
    assert!(old_password_works(&ana, &conn).await, "not before its wait ends");
    let before = fresh(&ana, &conn).await;

    end_wait(&request.uuid, &conn).await;
    run_clock(&conn).await;
    let after = fresh(&ana, &conn).await;
    assert!(after.check_valid_password(NEW_PASSWORD) && !after.check_valid_password(PASSWORD));
    assert_eq!(after.akey, code(2).2);
    assert_eq!(
        (after.client_kdf_type, after.client_kdf_iter, after.client_kdf_memory, after.client_kdf_parallelism),
        (1, 6, Some(64), Some(4))
    );
    assert_ne!(after.security_stamp, before.security_stamp);
    assert_eq!(after.private_key, before.private_key);
    for (id, token) in [("laptop", None), ("phone", Some(phone.refresh_token))] {
        let now = Device::find_by_uuid_and_user(&DeviceId::from(id.to_owned()), &ana.uuid, &conn).await.unwrap();
        assert!(token.is_none_or(|token| token != now.refresh_token), "every session ended");
    }
    assert!(!TwoFactor::find_by_user(&ana.uuid, &conn).await.is_empty(), "two-step login stays on (M6)");
    assert!(RecoveryCode::find(&ana.uuid, &conn).await.unwrap().is_some(), "the recovery code stays");
    let row = AccountRecovery::find(&ana.uuid, &conn).await.unwrap().unwrap();
    assert!(!row.must_change_password && !row.password_given && row.signing_key == Some(signer.public_key()));
    let done = RecoveryRequest::find(&request.uuid, &conn).await.unwrap().unwrap();
    assert_eq!((done.state(), done.new_password), (Some(RequestState::Done), None), "its values are gone");
    assert!(done.not_me_open, "a signed-in device may answer it with This wasn't me");
    assert_eq!(state(&other, &conn).await, Some(RequestState::Canceled));
    // Once.
    let before = conn.every_row().await;
    assert!(!save(&request, Utc::now().naive_utc(), &conn).await.unwrap());
    assert_eq!(conn.every_row().await, before);
}

crate::on_each_database!(after_the_wait, 2, a_new_password_after_the_wait);

/// What's refused, with nothing changed: a session from an approval or an API
/// key; an account with no signing key, at its challenge (L-b); a signature
/// by another key, or over other values; a challenge made up, used, another
/// device's, or run out; and values no account can have.
async fn what_is_refused(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let ana = account("ana@example.test", Some(&signer), &conn).await;
    let bare = account("bare@example.test", None, &conn).await;
    assert_eq!(message(ask(&bare, "laptop", &pool, &conn).await), NO_SIGNING_KEY);
    assert!(RecoveryRequest::find_by_user(&bare.uuid, &conn).await.unwrap().is_empty());

    for method in [AuthMethod::AuthRequest, AuthMethod::UserApiKey] {
        let headers = session(&ana, "laptop", &conn).await;
        let by = SignInMethod::by(method.clone());
        let answer = challenge(Json(ChallengeData::default()), headers, by, pool.get().await.unwrap()).await;
        assert_eq!(message(answer), WRONG_SESSION);
        let headers = session(&ana, "laptop", &conn).await;
        let by = SignInMethod::by(method);
        let sent = Json(data(&signer, &ana.uuid, "AAAA"));
        assert_eq!(message(without_current(sent, headers, by, pool.get().await.unwrap()).await), WRONG_SESSION);
    }

    let phones = challenged(&ana, "phone", &pool, &conn).await;
    let given = challenged(&ana, "laptop", &pool, &conn).await;
    let before = conn.every_row().await;
    let good = || data(&signer, &ana.uuid, &given);
    let mut other_key = good();
    other_key.key = code(1).2;
    let mut other_kdf = good();
    other_kdf.kdf.memory = Some(65);
    let mut other_password = good();
    other_password.master_password_hash = "b3RoZXI=".to_owned();
    let mut weak = good();
    weak.kdf.iterations = 1;
    let mut empty = good();
    empty.master_password_hash.clear();
    let mut not_a_wrap = good();
    not_a_wrap.key = "not a wrap".to_owned();
    let made_up = BASE64.encode(&[7; 32]);
    for (what, sent, said) in [
        ("another user key's signature", data(&Signer::new(), &ana.uuid, &given), NOT_SIGNED),
        ("another key wrap", other_key, NOT_SIGNED),
        ("other KDF settings", other_kdf, NOT_SIGNED),
        ("another master password", other_password, NOT_SIGNED),
        ("a weak KDF", weak, "Argon2id needs 2 to 10 iterations."),
        ("no master password", empty, NOT_A_PASSWORD),
        ("a key that isn't a wrap", not_a_wrap, NOT_A_PASSWORD),
        ("a made-up challenge", data(&signer, &ana.uuid, &made_up), TOOK_TOO_LONG),
        ("another device's challenge", data(&signer, &ana.uuid, &phones), TOOK_TOO_LONG),
    ] {
        assert_eq!(message(send(&ana, "laptop", sent, &pool, &conn).await), said, "{what}");
        assert_eq!(conn.every_row().await, before, "{what} changed something");
    }
    // A device that asked for nothing.
    session(&ana, "tablet", &conn).await;
    assert_eq!(message(send(&ana, "tablet", good(), &pool, &conn).await), TOOK_TOO_LONG);
    // Five minutes on.
    let late = ResetAsk {
        signed_in: SignedIn::of(&ana),
        device: DeviceId::from("laptop".to_owned()),
        session_hash: sso_hash(&session(&ana, "laptop", &conn).await.device.refresh_token),
        request: RecoveryRequest::reset_asked(
            &ana.uuid,
            &DeviceId::from("laptop".to_owned()),
            Utc::now().naive_utc(),
            &conn,
        )
        .await
        .unwrap()
        .unwrap()
        .uuid,
        challenge: given.clone(),
        code_hash: None,
    };
    let later = Utc::now().naive_utc() + TimeDelta::minutes(5);
    assert_eq!(RecoveryRequest::check_reset(&late, later, &conn).await.unwrap().unwrap_err(), ResetRefused::Challenge);

    // The right one, and then the same again.
    send(&ana, "laptop", good(), &pool, &conn).await.unwrap();
    assert_eq!(message(send(&ana, "laptop", good(), &pool, &conn).await), ALREADY_WAITING);
    assert_eq!(message(ask(&ana, "phone", &pool, &conn).await), ALREADY_WAITING, "one at a time, from any device");
    let waits = RecoveryRequest::find_by_user(&ana.uuid, &conn).await.unwrap();
    assert_eq!(waits.iter().filter(|r| r.state() == Some(RequestState::Waiting)).count(), 1);
    let laptop = session(&ana, "laptop", &conn).await;
    let open = waits.iter().find(|r| r.state() == Some(RequestState::Waiting)).unwrap();
    let now = Utc::now().naive_utc();
    RecoveryRequest::cancel_from(&ana.uuid, &open.uuid, &laptop.device.uuid, sso_hash("x"), now, &conn).await.unwrap();
    assert_eq!(message(send(&ana, "laptop", good(), &pool, &conn).await), TOOK_TOO_LONG, "a challenge is used once");
}

crate::on_each_database!(refusals, 2, what_is_refused);

/// The second step as a sign-in asks it: any method, but never a remembered
/// device or the two-step recovery code; nothing is started without it, and a
/// wrong one uses up neither the challenge nor the request. An account whose
/// only method is email codes is asked for nothing more on a server that
/// sends none, and keeps it on.
async fn the_second_step(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let ana = account("ana@example.test", Some(&signer), &conn).await;
    authenticator(&ana, &conn).await;
    let mut laptop = session(&ana, "laptop", &conn).await.device;
    laptop.twofactor_remember = Some("remembered".to_owned());
    laptop.save(true, &conn).await.unwrap();
    let given = challenged(&ana, "laptop", &pool, &conn).await;
    let with = |provider, token: Option<&str>| ResetData {
        two_factor_provider: provider,
        two_factor_token: token.map(str::to_owned),
        ..data(&signer, &ana.uuid, &given)
    };
    for (provider, token) in [
        (None, None),
        (Some(0), Some(" ")),
        (Some(5), Some("remembered")),
        (Some(8), Some("JBSWY3DPEHPK3PXPKRSXG2LOMVZXG43U")),
        (Some(1), Some("123456")),
    ] {
        let (status, body) = refused(send(&ana, "laptop", with(provider, token), &pool, &conn).await);
        assert_eq!((status, &body["TwoFactorProviders"]), (400, &json!(["0"])), "{provider:?}: {body}");
    }
    let right = totp();
    let wrong = if right == "000000" {
        "000001"
    } else {
        "000000"
    };
    assert_eq!(refused(send(&ana, "laptop", with(Some(0), Some(wrong)), &pool, &conn).await).0, 400);
    assert!(!RecoveryRequest::has_reset_waiting(&ana.uuid, &conn).await.unwrap());
    let answer = send(&ana, "laptop", with(Some(0), Some(&totp())), &pool, &conn).await.unwrap().into_inner();
    let request = RecoveryRequest::find(answer["id"].as_str().unwrap(), &conn).await.unwrap().unwrap();
    assert_eq!(
        (request.second_step(), request.second_step_misses, request.ends_two_step()),
        (Some(RequestSecondStep::Authenticator), 1, false)
    );

    let ben = account("ben@example.test", Some(&signer), &conn).await;
    let kept = EmailTokenData::new("ben@example.test".to_owned(), None).to_json();
    TwoFactor::new(ben.uuid.clone(), TwoFactorType::Email, kept).save(&conn).await.unwrap();
    let request = started(&ben, &signer, "laptop", &pool, &conn).await;
    assert_eq!(request.second_step(), Some(RequestSecondStep::NotCounted));
    assert_eq!(request.ends_at.unwrap() - request.started_at.unwrap(), TimeDelta::hours(72), "no 7-day floor (M6)");
    end_wait(&request.uuid, &conn).await;
    run_clock(&conn).await;
    assert!(fresh(&ben, &conn).await.check_valid_password(NEW_PASSWORD));
    assert_eq!(TwoFactor::find_by_user(&ben.uuid, &conn).await.len(), 1, "it stays on");
}

crate::on_each_database!(second_step, 2, the_second_step);

/// An account with an authenticator app, and email codes to its own address
/// too: the reset's own code by email goes to that same mailbox, so a code
/// from those email codes adds nothing to it, and the reset's code stands for
/// a second step only where email codes are the account's only method (L-d).
/// So email isn't offered here, and picking it, with or without one of its
/// codes, asks for the authenticator, which is what starts it.
async fn email_codes_beside_an_authenticator(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let ana = account("ana@example.test", Some(&signer), &conn).await;
    authenticator(&ana, &conn).await;
    let kept = EmailTokenData::new("Ana@Example.test".to_owned(), None).to_json();
    TwoFactor::new(ana.uuid.clone(), TwoFactorType::Email, kept).save(&conn).await.unwrap();
    let asked = ask(&ana, "laptop", &pool, &conn).await.unwrap().into_inner();
    assert_eq!(asked["TwoFactorProviders"], json!(["0"]), "{asked}");
    let given = asked["challenge"].as_str().unwrap().to_owned();
    let with = |provider, token: Option<&str>| ResetData {
        two_factor_provider: provider,
        two_factor_token: token.map(str::to_owned),
        ..data(&signer, &ana.uuid, &given)
    };
    for (provider, token) in [(Some(1), None), (Some(1), Some("123456")), (None, None)] {
        let (status, body) = refused(send(&ana, "laptop", with(provider, token), &pool, &conn).await);
        assert_eq!((status, &body["TwoFactorProviders"]), (400, &json!(["0"])), "{provider:?}: {body}");
    }
    assert!(!RecoveryRequest::has_reset_waiting(&ana.uuid, &conn).await.unwrap(), "nothing started");
    let answer = send(&ana, "laptop", with(Some(0), Some(&totp())), &pool, &conn).await.unwrap().into_inner();
    let request = RecoveryRequest::find(answer["id"].as_str().unwrap(), &conn).await.unwrap().unwrap();
    assert_eq!(request.second_step(), Some(RequestSecondStep::Authenticator));
}

crate::on_each_database!(email_beside_authenticator, 2, email_codes_beside_an_authenticator);

/// The second step a reset offers, where this server sends email codes: never
/// email codes to the account's own address beside another method, since the
/// reset's own code goes to that mailbox (L-d); email codes to another
/// address are a second mailbox, and count; and none where a sign-in leaves
/// email codes out.
#[test]
fn email_codes_offered_only_from_another_mailbox() {
    let user = User::new("ana@example.test", None);
    let email = |address: &str| EmailTokenData::new(address.to_owned(), None).to_json();
    let offered = |methods: &[(i32, String)], email_refused: bool| -> Vec<i32> {
        let data_of = |provider: i32| methods.iter().find(|(p, _)| *p == provider).map(|(_, data)| data.as_str());
        offered_methods(&user, data_of, email_refused).into_iter().map(|(provider, _)| provider).collect()
    };
    let (app, key, own, other) = (
        (TwoFactorType::Authenticator as i32, "JBSWY3DPEHPK3PXP".to_owned()),
        (TwoFactorType::Webauthn as i32, "[{}]".to_owned()),
        (EMAIL, email("Ana@Example.test")),
        (EMAIL, email("ana@other.test")),
    );
    assert_eq!(offered(&[app.clone(), own.clone()], false), [app.0], "beside an authenticator app");
    assert_eq!(offered(&[key.clone(), own.clone()], false), [key.0], "beside a security key or passkey");
    assert_eq!(offered(&[app.clone(), other.clone()], false), [app.0, EMAIL], "another mailbox counts");
    assert_eq!(offered(&[app.clone(), other], true), [app.0], "where a sign-in leaves them out");
}

/// Email codes to the account's own address, should they ever be offered, are
/// still a second step only with one of their own codes: the reset's code by
/// email is never taken for them.
async fn the_own_mailbox_never_passes_by_itself(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let ana = account("ana@example.test", Some(&signer), &conn).await;
    let headers = session(&ana, "laptop", &conn).await;
    let own = EmailTokenData::new("ana@example.test".to_owned(), None).to_json();
    let asked =
        SecondStep::Asked(vec![(TwoFactorType::Authenticator as i32, "JBSWY3DPEHPK3PXP".to_owned()), (EMAIL, own)]);
    let request = RecoveryRequest::new(
        &ana.uuid,
        RequestKind::PinReset,
        RequestState::SecondStep,
        Some(&headers.device),
        "203.0.113.7",
        Utc::now().naive_utc(),
    );
    let sent = ResetData {
        two_factor_provider: Some(EMAIL),
        two_factor_token: None,
        ..data(&signer, &ana.uuid, &challenged(&ana, "laptop", &pool, &conn).await)
    };
    let passed = asked.pass(&ana, &request, &sent, &headers, &conn).await;
    assert!(passed.is_err(), "{:?}", passed.ok());
}

crate::on_each_database!(own_mailbox_alone, 2, the_own_mailbox_never_passes_by_itself);

/// Whose codes the reset's own code by email stands for: the account's own
/// address, however it's written, and no other.
#[test]
fn one_mailbox_or_two() {
    let user = User::new("ana@example.test", None);
    let method = |email: &str| EmailTokenData::new(email.to_owned(), None).to_json();
    assert!(same_mailbox(&user, &method("Ana@Example.test")));
    assert!(!same_mailbox(&user, &method("ana@other.test")));
    assert!(!same_mailbox(&user, "{}"));
}

/// Strict (D54) refuses a reset at its challenge, when its wait starts, at
/// its wait's end, and when it's saved; and turning it on cancels one that
/// waits, whose values go.
async fn strict_refuses_it_everywhere(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let ana = account("ana@example.test", Some(&signer), &conn).await;
    let strict = async |on: bool| {
        let mut row = AccountRecovery::find(&ana.uuid, &conn).await.unwrap().unwrap();
        row.strict = on;
        row.save(&conn).await.unwrap();
    };
    let now = Utc::now().naive_utc();

    strict(true).await;
    assert_eq!(message(ask(&ana, "laptop", &pool, &conn).await), STRICT_REFUSED);
    strict(false).await;
    let given = challenged(&ana, "laptop", &pool, &conn).await;
    strict(true).await;
    assert_eq!(message(send(&ana, "laptop", data(&signer, &ana.uuid, &given), &pool, &conn).await), STRICT_REFUSED);
    // Turned on between the route's own look and the start: read again under
    // the locks.
    let laptop = session(&ana, "laptop", &conn).await;
    let asked = RecoveryRequest::reset_asked(&ana.uuid, &laptop.device.uuid, now, &conn).await.unwrap().unwrap();
    let late = ResetAsk {
        signed_in: SignedIn::of(&ana),
        device: laptop.device.uuid.clone(),
        session_hash: sso_hash(&laptop.device.refresh_token),
        request: asked.uuid.clone(),
        challenge: given.clone(),
        code_hash: None,
    };
    let values = data(&signer, &ana.uuid, &given).values(&ana);
    let before = conn.every_row().await;
    let refused = RecoveryRequest::start_reset(
        &late,
        RequestSecondStep::NoTwoStep,
        &values,
        sso_hash("cancel"),
        Utc::now().naive_utc(),
        &conn,
    );
    assert_eq!(refused.await.unwrap().unwrap_err(), ResetRefused::Strict);
    assert_eq!(conn.every_row().await, before);

    // At its end: the flag set by itself, as no route does, so the end's own
    // check is what refuses it.
    strict(false).await;
    let request = started(&ana, &signer, "laptop", &pool, &conn).await;
    end_wait(&request.uuid, &conn).await;
    strict(true).await;
    let now = Utc::now().naive_utc();
    assert!(!request.may_save_reset(now, &conn).await.unwrap());
    assert!(matches!(request.save_reset(sso_hash("not-me"), now, &conn).await.unwrap(), ResetSaved::Strict));
    let ended = RecoveryRequest::find(&request.uuid, &conn).await.unwrap().unwrap();
    assert_eq!((ended.state(), ended.new_password), (Some(RequestState::Expired), None));
    assert!(old_password_works(&ana, &conn).await);

    strict(false).await;
    let request = started(&ana, &signer, "laptop", &pool, &conn).await;
    AccountRecovery::turn_strict_on(&ana.uuid, false, "phone", now, &conn).await.unwrap();
    let canceled = RecoveryRequest::find(&request.uuid, &conn).await.unwrap().unwrap();
    assert_eq!((canceled.state(), canceled.new_password), (Some(RequestState::Canceled), None));
    end_wait(&request.uuid, &conn).await;
    run_clock(&conn).await;
    assert!(old_password_works(&ana, &conn).await);
}

crate::on_each_database!(strict, 2, strict_refuses_it_everywhere);

/// It's saved only if the device that started it still has that session at
/// its end (M1): not once it was signed out, its account's sessions ended, or
/// it went unused until its session ran out. And never after a Cancel.
async fn only_while_its_session_lasts(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    for (email, what) in [
        ("a@example.test", "signed out"),
        ("b@example.test", "its sessions ended"),
        ("c@example.test", "unused for 30 days"),
        ("d@example.test", "canceled"),
        ("e@example.test", "this wasn't me"),
    ] {
        let user = account(email, Some(&signer), &conn).await;
        let request = started(&user, &signer, "laptop", &pool, &conn).await;
        session(&user, "phone", &conn).await;
        let laptop = DeviceId::from("laptop".to_owned());
        let now = Utc::now().naive_utc();
        let by = match what {
            "signed out" => {
                super::super::keykeeper_recovery::sign_device_out(&user, &laptop, &conn).await.unwrap();
                CANCELED_BY_SIGN_OUT
            }
            "its sessions ended" => {
                fresh(&user, &conn).await.end_sessions_now(&conn).await.unwrap();
                CANCELED_BY_SIGN_OUT
            }
            "unused for 30 days" => {
                let (id, device) = (user.uuid.clone(), laptop.clone());
                conn.run(move |conn| {
                    diesel::update(devices::table.filter(devices::user_uuid.eq(id)).filter(devices::uuid.eq(device)))
                        .set(devices::updated_at.eq(now - TimeDelta::days(30)))
                        .execute(conn)
                        .unwrap()
                })
                .await;
                CANCELED_BY_SIGN_OUT
            }
            "canceled" => {
                let phone = DeviceId::from("phone".to_owned());
                RecoveryRequest::cancel_from(&user.uuid, &request.uuid, &phone, sso_hash("out"), now, &conn)
                    .await
                    .unwrap();
                "device:phone"
            }
            _ => {
                let record = crate::db::models::keykeeper_recovery_sign_ins::SignInRecord::new(
                    &user.uuid,
                    &session(&user, "phone", &conn).await.device,
                    crate::db::models::keykeeper_recovery_sign_ins::SignInHow::Password,
                    "203.0.113.7",
                    now,
                );
                record.insert(&conn).await.unwrap();
                let (link, token) = crate::db::models::keykeeper_recovery_sign_ins::NotMeToken::new(&record, now);
                link.insert(&conn).await.unwrap();
                let link = NotMeLink::find(&token, now, &conn).await.unwrap().unwrap();
                link.sign_out(now, &conn).await.unwrap().unwrap();
                "not-me"
            }
        };
        end_wait(&request.uuid, &conn).await;
        run_clock(&conn).await;
        let ended = RecoveryRequest::find(&request.uuid, &conn).await.unwrap().unwrap();
        assert_eq!(
            (ended.state(), ended.canceled_by.as_deref(), ended.new_password),
            (Some(RequestState::Canceled), Some(by), None),
            "{what}"
        );
        assert!(old_password_works(&user, &conn).await, "{what}");
    }
}

crate::on_each_database!(session_lasts, 2, only_while_its_session_lasts);

/// Another sign-in on the device that started it (a second tab of the web
/// vault, the same device) leaves the session it came from as it was: it's
/// saved at its end. Signing that device out still ends it.
async fn a_second_tab_keeps_it(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    for (email, signed_out) in [("a@example.test", false), ("b@example.test", true)] {
        let user = account(email, Some(&signer), &conn).await;
        let request = started(&user, &signer, "laptop", &pool, &conn).await;
        let laptop = DeviceId::from("laptop".to_owned());
        let mut second_tab = Device::find_by_uuid_and_user(&laptop, &user.uuid, &conn).await.unwrap();
        second_tab.refresh_token = Device::generate_refresh_token();
        second_tab.save_signed_in(&fresh(&user, &conn).await, None, &conn).await.unwrap();
        if signed_out {
            super::super::keykeeper_recovery::sign_device_out(&user, &laptop, &conn).await.unwrap();
        }
        end_wait(&request.uuid, &conn).await;
        run_clock(&conn).await;
        let ended = RecoveryRequest::find(&request.uuid, &conn).await.unwrap().unwrap();
        let expected = if signed_out {
            RequestState::Canceled
        } else {
            RequestState::Done
        };
        assert_eq!(ended.state(), Some(expected), "signed out: {signed_out}");
        assert_eq!(old_password_works(&user, &conn).await, signed_out);
    }
}

crate::on_each_database!(second_tab, 2, a_second_tab_keeps_it);

/// Its end and a Cancel at the same moment: the second waits for the first on
/// the account's locks, and finds it canceled, so nothing is saved.
async fn its_end_and_a_cancel_at_once(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let ana = account("ana@example.test", Some(&signer), &conn).await;
    let request = started(&ana, &signer, "laptop", &pool, &conn).await;
    end_wait(&request.uuid, &conn).await;
    let now = Utc::now().naive_utc();
    let other = pool.another_request().await;
    let cancel = StateChange::Cancel {
        by: "phone".to_owned(),
    };
    let canceled = RecoveryRequest::change_state(&request.uuid, cancel, now, &other).await.unwrap();
    assert!(matches!(canceled, StateChanged::Changed(_)));
    let committed = other.commit_after(std::time::Duration::from_millis(300));
    let saved = request.save_reset(sso_hash("not-me"), now, &conn).await.unwrap();
    committed.await.unwrap();
    assert!(matches!(saved, ResetSaved::Refused), "{saved:?}");
    assert_eq!(state(&request, &conn).await, Some(RequestState::Canceled));
    assert!(old_password_works(&ana, &conn).await);
}

crate::on_each_database!(end_and_cancel, 2, its_end_and_a_cancel_at_once);

/// With a wait of none it's saved at once. The "changed" email's "This wasn't
/// me" link then signs the device that set it out, once, and says a new
/// master password was set; the link that canceled it does nothing any more.
async fn no_wait_and_this_wasnt_me(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let ana = account("ana@example.test", Some(&signer), &conn).await;
    let long_ago = Utc::now().naive_utc() - TimeDelta::days(4);
    let none = Some(WaitHours::try_from(0_i64).unwrap());
    Waits::change(&SignedIn::of(&ana), none, None, None, long_ago, &conn).await.unwrap();
    let given = challenged(&ana, "laptop", &pool, &conn).await;
    let sent = data(&signer, &ana.uuid, &given);
    let answer = send(&ana, "laptop", sent, &pool, &conn).await.unwrap().into_inner();
    assert_eq!(answer["stage"], "done");
    assert!(fresh(&ana, &conn).await.check_valid_password(NEW_PASSWORD));

    // Another, whose link's token the test knows.
    let ana = fresh(&ana, &conn).await;
    let higher = Some(WaitHours::try_from(72_i64).unwrap());
    Waits::change(&SignedIn::of(&ana), higher, None, None, long_ago, &conn).await.unwrap();
    let ana = fresh(&ana, &conn).await;
    // The first one ended every session: the laptop signs in again.
    let mut laptop =
        Device::find_by_uuid_and_user(&DeviceId::from("laptop".to_owned()), &ana.uuid, &conn).await.unwrap();
    laptop.refresh_token = Device::generate_refresh_token();
    laptop.save_signed_in(&ana, None, &conn).await.unwrap();
    let request = started(&ana, &signer, "laptop", &pool, &conn).await;
    let first_link = request.cancel_token_hash.clone().unwrap();
    end_wait(&request.uuid, &conn).await;
    // A legacy contact she approved: the reset, a new master key, puts them
    // back to confirmed (DESIGN.md, "Legacy contacts").
    let contact = approved_contact(&ana, &conn).await;
    let now = Utc::now().naive_utc();
    let saved = request.save_reset(sso_hash("not-me"), now, &conn).await.unwrap();
    assert!(matches!(saved, ResetSaved::Saved { .. }));
    let confirmed = crate::db::models::EmergencyAccessStatus::Confirmed as i32;
    assert_eq!(contact_status(&ana, &contact, &conn).await, confirmed);
    assert!(RecoveryRequest::find_by_cancel_link(&first_link, &conn).await.unwrap().is_none());
    let kept = RecoveryRequest::find(&request.uuid, &conn).await.unwrap().unwrap();
    assert_ne!(kept.cancel_token_hash, Some(first_link));
    assert!(NotMeLink::find("not-me", now + TimeDelta::days(7), &conn).await.unwrap().is_none(), "for 7 days");

    let link = NotMeLink::find("not-me", now, &conn).await.unwrap().expect("its link");
    assert!(link.new_password_set() && link.how.is_none() && link.device.to_string() == "laptop");
    link.sign_out(now, &conn).await.unwrap().expect("it works once");
    assert!(link.sign_out(now, &conn).await.unwrap().is_none());
    assert!(Device::find_by_uuid_and_user(&link.device, &ana.uuid, &conn).await.is_none());
    // That device set the master password, which the person answering never
    // knew, so nothing asks for it (review RW2-1).
    assert!(!AccountRecovery::find(&ana.uuid, &conn).await.unwrap().unwrap().must_change_password);
    keykeeper_sign_in_history::clean_up(now, &conn).await.unwrap();
}

crate::on_each_database!(no_wait, 2, no_wait_and_this_wasnt_me);

/// The server's own job saves every reset whose wait has ended, once a second
/// in the end-to-end tests' servers, and may run while the route is between
/// a reset's start and its own save, which with a wait of none is at once.
/// The job leaves a wait of none to the route for a minute, so the route
/// saves it, and says "done"; and if the job saves it first (the route was
/// that slow), the route says "done" too. Either way it's saved once, with
/// one notice that it's being saved and one that it was.
async fn no_wait_and_the_job_at_once(pool: DbPool) {
    use super::super::keykeeper_recovery::tests::{WHILE_STARTING, WhileStarting, sent};
    for (what, later) in [("at the same moment", TimeDelta::zero()), ("a minute later", TimeDelta::seconds(61))] {
        let conn = pool.get().await.unwrap();
        let signer = Signer::new();
        // An address of this test's own: what was sent is kept by address.
        let email = format!("ana-{}@example.test", crate::util::get_uuid());
        let ana = account(&email, Some(&signer), &conn).await;
        let long_ago = Utc::now().naive_utc() - TimeDelta::days(4);
        let none = Some(WaitHours::try_from(0_i64).unwrap());
        Waits::change(&SignedIn::of(&ana), none, None, None, long_ago, &conn).await.unwrap();
        let given = challenged(&ana, "laptop", &pool, &conn).await;
        let sent_data = data(&signer, &ana.uuid, &given);
        let answer = WHILE_STARTING.scope(WhileStarting::Clock(later), send(&ana, "laptop", sent_data, &pool, &conn));
        let answer = answer.await;
        let answer = answer.unwrap().into_inner();
        assert_eq!(answer["stage"], "done", "{what}: {answer}");
        let request = RecoveryRequest::find(answer["id"].as_str().unwrap(), &conn).await.unwrap().unwrap();
        assert_eq!(request.state(), Some(RequestState::Done), "{what}");
        assert!(fresh(&ana, &conn).await.check_valid_password(NEW_PASSWORD), "{what}");
        let told = sent(&email);
        let count = |kind: &str| told.iter().filter(|notice| notice.starts_with(kind)).count();
        assert_eq!((count("Finishing "), count("Finished ")), (1, 1), "{what}: {told:?}");
    }
}

crate::on_each_database!(no_wait_job, 2, no_wait_and_the_job_at_once);

/// If the session that started a reset with a wait of none ends before the
/// route saves it (another device's "Deauthorize sessions" at that moment),
/// it's canceled, not saved, and the route says so: "canceled", with why, as
/// the devices' list of what ended says it, so the app shows the right
/// sentence. Nothing is saved.
async fn no_wait_and_its_session_ends_at_once(pool: DbPool) {
    use super::super::keykeeper_recovery::tests::{WHILE_STARTING, WhileStarting};
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let ana = account("ana@example.test", Some(&signer), &conn).await;
    let long_ago = Utc::now().naive_utc() - TimeDelta::days(4);
    let none = Some(WaitHours::try_from(0_i64).unwrap());
    Waits::change(&SignedIn::of(&ana), none, None, None, long_ago, &conn).await.unwrap();
    let given = challenged(&ana, "laptop", &pool, &conn).await;
    let sent_data = data(&signer, &ana.uuid, &given);
    let answer = WHILE_STARTING.scope(WhileStarting::EndSessions, send(&ana, "laptop", sent_data, &pool, &conn));
    let answer = answer.await.unwrap().into_inner();
    assert_eq!(answer["stage"], "canceled", "{answer}");
    assert_eq!(answer["canceledBy"], json!({ "by": CANCELED_BY_SIGN_OUT, "device": null }), "{answer}");
    let request = RecoveryRequest::find(answer["id"].as_str().unwrap(), &conn).await.unwrap().unwrap();
    assert_eq!(request.state(), Some(RequestState::Canceled));
    assert!(request.new_password.is_none(), "its values are gone");
    assert!(old_password_works(&ana, &conn).await);
}

crate::on_each_database!(no_wait_session_ends, 2, no_wait_and_its_session_ends_at_once);

/// The code by email: sent once while it still works, again when asked, at
/// most three times; a wrong one spends a try and nothing else, the right one
/// spends nothing until the wait starts, and then takes the challenge with it.
/// A session that ended meanwhile starts nothing.
async fn the_code_by_email(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let ana = account("ana@example.test", Some(&signer), &conn).await;
    let laptop = session(&ana, "laptop", &conn).await;
    let given = challenged(&ana, "laptop", &pool, &conn).await;
    let now = Utc::now().naive_utc();
    let id = RecoveryRequest::reset_asked(&ana.uuid, &laptop.device.uuid, now, &conn).await.unwrap().unwrap().uuid;
    let code = async |text: &str, another: bool| {
        RecoveryRequest::reset_code(&id, sso_hash(text), another, now, &conn).await.unwrap()
    };
    let ask = |text: &str| ResetAsk {
        signed_in: SignedIn::of(&ana),
        device: laptop.device.uuid.clone(),
        session_hash: sso_hash(&laptop.device.refresh_token),
        request: id.clone(),
        challenge: given.clone(),
        code_hash: Some(sso_hash(text)),
    };
    let check = async |text: &str, at: NaiveDateTime| {
        RecoveryRequest::check_reset(&ask(text), at, &conn).await.unwrap().map(|r| r.email_code_tries)
    };
    assert_eq!(check("11112222", now).await, Err(ResetRefused::CodeSpent), "none was sent");
    assert!(matches!(code("11112222", false).await, ResetCode::New(_)));
    assert!(matches!(code("33334444", false).await, ResetCode::StillGood(_)));
    assert_eq!(check("33334444", now).await, Err(ResetRefused::WrongCode), "that one was never kept");
    assert_eq!(check("11112222", now).await, Ok(1));
    assert_eq!(check("11112222", now).await, Ok(1), "right, it spends nothing");
    let ResetCode::New(again) = code("55556666", true).await else {
        panic!("asked for another")
    };
    assert_eq!((again.email_code_sends, again.email_code_tries), (2, 1), "its tries go on counting");
    assert_eq!(check("11112222", now).await, Err(ResetRefused::WrongCode), "one at a time");
    assert!(matches!(code("77778888", true).await, ResetCode::New(_)));
    assert!(matches!(code("99990000", true).await, ResetCode::TooMany), "{MAX_EMAIL_CODE_SENDS} at most");

    let values = data(&signer, &ana.uuid, &given).values(&ana);
    let start = async |ask: &ResetAsk| {
        let second_step = RequestSecondStep::NoTwoStep;
        RecoveryRequest::start_reset(ask, second_step, &values, sso_hash("cancel"), now, &conn).await.unwrap()
    };
    let before = conn.every_row().await;
    let mut stale = ask("77778888");
    stale.signed_in.stamp = "an older stamp".to_owned();
    assert_eq!(start(&stale).await.unwrap_err(), ResetRefused::SessionEnded);
    let mut stale = ask("77778888");
    stale.session_hash = sso_hash("an older session");
    assert_eq!(start(&stale).await.unwrap_err(), ResetRefused::SessionEnded);
    assert_eq!(conn.every_row().await, before);
    let began = start(&ask("77778888")).await.unwrap();
    assert_eq!((began.state(), began.email_code_hash.as_ref()), (Some(RequestState::Waiting), None));
    assert!(began.started_by_session_of(&laptop.device));
    assert_eq!(start(&ask("77778888")).await.unwrap_err(), ResetRefused::AlreadyWaiting);

    // Nobody goes on with one that was only asked for.
    let phone = session(&ana, "phone", &conn).await;
    let ip = "203.0.113.7";
    let unused = RecoveryRequest::asking(&ana.uuid, RequestKind::PinReset, &phone.device, ip, now, &conn);
    let unused = unused.await.unwrap();
    clock::run(now + TimeDelta::hours(1), &conn).await;
    assert_eq!(state(&unused, &conn).await, Some(RequestState::Expired));
    let left: i64 = conn
        .run(|conn| {
            keykeeper_recovery_requests::table
                .filter(keykeeper_recovery_requests::state.eq("second-step"))
                .count()
                .get_result(conn)
                .unwrap()
        })
        .await;
    assert_eq!(left, 0);
}

crate::on_each_database!(email_code, 2, the_code_by_email);

/// Another code by email doesn't bring more tries, as for recovery: five
/// wrong codes in all, whichever was sent, and then no code is sent again. Each one that would be sent counts against the codes by
/// email (`reset_code_sends`), the first or not.
async fn five_tries_in_all(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let ana = account("ana@example.test", Some(&signer), &conn).await;
    let laptop = session(&ana, "laptop", &conn).await;
    let given = challenged(&ana, "laptop", &pool, &conn).await;
    let now = Utc::now().naive_utc();
    let id = RecoveryRequest::reset_asked(&ana.uuid, &laptop.device.uuid, now, &conn).await.unwrap().unwrap().uuid;
    let code = async |text: &str, another: bool| {
        RecoveryRequest::reset_code(&id, sso_hash(text), another, now, &conn).await.unwrap()
    };
    let wrong = ResetAsk {
        signed_in: SignedIn::of(&ana),
        device: laptop.device.uuid.clone(),
        session_hash: sso_hash(&laptop.device.refresh_token),
        request: id.clone(),
        challenge: given.clone(),
        code_hash: Some(sso_hash("00000000")),
    };
    let ResetCode::New(sent) = code("11111111", false).await else {
        panic!("the first code")
    };
    assert!(!sent.reset_code_sends(false, now), "it still works");
    assert!(sent.reset_code_sends(true, now) && sent.reset_code_sends(false, now + TimeDelta::hours(1)));
    for _ in 0..4 {
        assert_eq!(
            RecoveryRequest::check_reset(&wrong, now, &conn).await.unwrap().unwrap_err(),
            ResetRefused::WrongCode
        );
    }
    let ResetCode::New(resent) = code("22222222", true).await else {
        panic!("another code")
    };
    assert_eq!(resent.email_code_tries, 4, "another code isn't five more tries");
    assert_eq!(RecoveryRequest::check_reset(&wrong, now, &conn).await.unwrap().unwrap_err(), ResetRefused::WrongCode);
    let right = ResetAsk {
        code_hash: Some(sso_hash("22222222")),
        ..wrong
    };
    assert_eq!(RecoveryRequest::check_reset(&right, now, &conn).await.unwrap().unwrap_err(), ResetRefused::CodeSpent);
    let spent = RecoveryRequest::find(&id, &conn).await.unwrap().unwrap();
    assert_eq!(spent.email_code_tries, MAX_EMAIL_CODE_TRIES);
    assert!(!spent.reset_code_sends(true, now), "nothing more is sent");
    for another in [true, false] {
        assert!(matches!(code("33333333", another).await, ResetCode::TriesUsed));
    }
}

crate::on_each_database!(five_tries, 2, five_tries_in_all);

/// A reset that's saved ends every other way in from before, as a recovery
/// does: the personal API key, the tokens of the devices the account
/// knew, and the sign-ins another device approved or was asked to.
async fn a_saved_reset_ends_other_ways_in(pool: DbPool) {
    use crate::db::models::{AuthRequest, Credentials, KnownDeviceToken};
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let mut ana = account("ana@example.test", Some(&signer), &conn).await;
    let read = Credentials::of(&ana);
    ana.api_key = Some("a personal API key".to_owned());
    ana.save_from(&read, &conn).await.unwrap();
    let phone = session(&ana, "phone", &conn).await.device;
    let known = KnownDeviceToken::issue(&ana.uuid, &phone.uuid, Utc::now().naive_utc(), &conn).await;
    let mut approved = AuthRequest::new(
        ana.uuid.clone(),
        DeviceId::from("thief".to_owned()),
        10,
        "203.0.113.7".to_owned(),
        "an access code".to_owned(),
        "a public key".to_owned(),
    );
    approved.approved = Some(true);
    approved.response_device_id = Some(phone.uuid.clone());
    approved.save(&conn).await.unwrap();

    let request = started(&ana, &signer, "laptop", &pool, &conn).await;
    end_wait(&request.uuid, &conn).await;
    run_clock(&conn).await;
    let after = fresh(&ana, &conn).await;
    assert!(after.check_valid_password(NEW_PASSWORD));
    assert_eq!(after.api_key, None);
    assert!(!KnownDeviceToken::matches(&ana.uuid, &phone.uuid, &known, &conn).await);
    assert!(AuthRequest::find_by_uuid_and_user(&approved.uuid, &ana.uuid, &conn).await.is_none());
}

crate::on_each_database!(other_ways_in, 2, a_saved_reset_ends_other_ways_in);

/// The reset's security key challenge is its own: asking for one never
/// replaces the challenge a sign-in, or Strict's tick, is waiting on, and the
/// reset takes only the touch of its own.
async fn its_own_security_key_challenge(pool: DbPool) {
    use crate::api::core::two_factor::webauthn::{TestKey, generate_webauthn_login, validate_webauthn_login};
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let ana = account("ana@example.test", Some(&signer), &conn).await;
    let key = TestKey::new();
    TwoFactor::new(ana.uuid.clone(), TwoFactorType::Webauthn, key.kept()).save(&conn).await.unwrap();
    let signing_in = generate_webauthn_login(&ana.uuid, &conn).await.unwrap().into_inner();
    let asked = ask(&ana, "laptop", &pool, &conn).await.unwrap().into_inner();
    let resets = &asked["TwoFactorProviders2"]["7"];
    assert!(resets.is_object(), "{asked}");
    assert_ne!(resets, &signing_in, "a challenge of its own");
    // The sign-in still takes the touch of its own challenge.
    validate_webauthn_login(&ana.uuid, &key.touch(&signing_in), &conn).await.expect("the sign-in's challenge stays");

    let given = asked["challenge"].as_str().unwrap();
    let mut with = data(&signer, &ana.uuid, given);
    (with.two_factor_provider, with.two_factor_token) = (Some(7), Some(key.touch(resets)));
    let answer = send(&ana, "laptop", with, &pool, &conn).await.unwrap().into_inner();
    assert_eq!(answer["stage"], "waiting", "{answer}");
}

crate::on_each_database!(own_challenge, 2, its_own_security_key_challenge);
