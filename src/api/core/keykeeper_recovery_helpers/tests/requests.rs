use super::*;
use crate::{
    api::core::two_factor::webauthn::TestKey,
    db::{
        keykeeper_schema::{keykeeper_helper_challenges as challenges, keykeeper_helper_rounds as rounds},
        models::{
            DeviceId, MembershipType, OrgAdminTwoStep, Organization, TwoFactor, TwoFactorType, TwoStepScope,
            keykeeper_recovery::{RecoveryCode, RecoveryRequest, RecoverySession, RequestSecondStep as Step},
            keykeeper_recovery_helpers::{
                APPROVED_GOING_ON, CheckInChallenge, HelperRequest,
                requests::{self as relay, Ask, CheckIn, Help, Number, Proof},
            },
        },
    },
};
use recovery::{
    GrantFields, helper_grant,
    tests::{MAIL_WORKS, NEW_PASSWORD, Signer, authenticator, code, end_wait, fields, ip, member_of, refused, totp},
};
use ring::{
    digest::{SHA256, digest},
    hmac,
};

fn round(c: &Value) -> u8 {
    u8::try_from(c["round"].as_u64().unwrap()).unwrap()
}
fn un64(c: &Value, field: &str) -> Vec<u8> {
    BASE64.decode(text(c, field).as_bytes()).unwrap()
}
fn entry(c: &Value) -> &'static Value {
    V["entries"].as_array().unwrap().iter().find(|e| e["name"] == c["entry"] || e["id"] == c["entryId"]).unwrap()
}
fn number(c: &Value) -> Vec<u8> {
    Number {
        request: text(c, "requestId"),
        entry: text(c, "entryId"),
        person: text(c, "personId"),
        helper: text(c, "helperId"),
        round: round(c),
        request_hash: &hex(c, "requestKeySha256"),
        person_hash: &hex(c, "personKeySha256"),
        asker_nonce: text(c, "askerNonce"),
        helper_nonce: text(c, "helperNonce"),
    }
    .hash()
    .unwrap()
    .as_ref()
    .to_vec()
}
fn digits(hash: &[u8]) -> String {
    format!("{:06}", u64::from_be_bytes(hash[..8].try_into().unwrap()) % 1_000_000)
}

#[test]
fn every_input_and_mac() {
    let reveal = |c: &Value| {
        relay::reveal(
            text(c, "requestId"),
            round(c),
            &hex(c, "requestKeySha256"),
            text(c, "askerNonce"),
            text(c, "commitment"),
        )
    };
    for c in V["approvals"].as_array().unwrap() {
        reveal(c).unwrap();
        let hash = number(c);
        assert_eq!(hash, hex(c, "hash"));
        assert_eq!(digits(&hash), c["number"]);
        for (kind, field, tail) in [
            ("open", "openMac", un64(c, "commitment")),
            ("approval", "approvalMac", hash.clone()),
            ("wrong number", "wrongNumberMac", hash),
            ("deny", "denyMac", vec![]),
        ] {
            relay::check_mac(
                &hex(entry(c), "approvalKey"),
                kind,
                text(c, "requestId"),
                text(c, "entryId"),
                round(c),
                &tail,
                text(c, field),
            )
            .unwrap();
        }
    }
    let first = &V["approvals"][0];
    for d in V["approvalDiffers"].as_array().unwrap() {
        let mut c = first.clone();
        c[text(d, "field")] = d["value"].clone();
        assert_eq!(digits(&number(&c)), d["number"]);
        assert_ne!(number(&c), number(first));
    }
    for c in V["commitmentRefusals"].as_array().unwrap() {
        stops(reveal(c), "doesn't match the commitment");
    }
    for c in V["macRefusals"].as_array().unwrap() {
        let kind = text(c, "kind");
        let tail = match kind {
            "open" => un64(
                if c["commitment"].is_string() {
                    c
                } else {
                    first
                },
                "commitment",
            ),
            "deny" => vec![],
            _ => hex(c, "hash"),
        };
        let e = entry(c);
        stops(
            relay::check_mac(
                &hex(e, "approvalKey"),
                if kind == "approve" {
                    "approval"
                } else {
                    kind
                },
                text(c, "requestId"),
                text(e, "id"),
                round(c),
                &tail,
                text(c, "mac"),
            ),
            relay::BAD_MAC,
        );
    }
    let alive = &V["alive"];
    let check = |c: &Value| {
        relay::verify(
            &hex(entry(c), "approvalKey"),
            &format!("passbundle helper alive v1\0{}\0", text(entry(c), "id")),
            &un64(c, "challenge"),
            text(alive, "mac"),
        )
    };
    check(alive).unwrap();
    for c in alive["refusals"].as_array().unwrap() {
        stops(check(c), relay::BAD_MAC);
    }
}

#[test]
fn approval_never_lengthens_the_wait() {
    let start = Utc::now().naive_utc();
    for (kind, step, hours, cut) in [
        (RequestKind::Helper, Step::SecurityKey, 24, 24),
        (RequestKind::Helper, Step::NoTwoStep, 24, 24),
        (RequestKind::Helper, Step::Authenticator, 168, 168),
        (RequestKind::Helper, Step::NotCounted, 240, 168),
        (RequestKind::Helper, Step::LostToo, 240, 168),
        (RequestKind::Code, Step::Authenticator, 72, 24),
        (RequestKind::Code, Step::NotCounted, 240, 168),
        (RequestKind::Code, Step::LostToo, 240, 168),
        (RequestKind::SecondStep, Step::NotCounted, 240, 168),
        (RequestKind::SecondStep, Step::NotCounted, 12, 12),
    ] {
        let mut r = RecoveryRequest::new(&UserId::from(get_uuid()), kind, RequestState::Waiting, None, "", start);
        r.set_second_step(step);
        r.started_at = Some(start);
        r.ends_at = Some(start + TimeDelta::hours(hours));
        r.code_wait_hours = Some(72);
        r.helper_wait_hours = Some(24);
        r.second_step_wait_hours = Some(if hours == 12 {
            12
        } else {
            240
        });
        assert_eq!(relay::approved_end(&r, start).unwrap(), start + TimeDelta::hours(cut));
        assert_eq!(relay::approved_end(&r, start + TimeDelta::days(30)).unwrap(), r.ends_at.unwrap());
    }
}

async fn person(name: &str, signer: &Signer, db: &DbConn) -> User {
    let mut ana = account(&format!("{name}-asks@example.test"), Some(signer), db).await;
    // The account's hybrid key is the vectors' Ben's, so the numbers and the
    // hand-off are the vectors' own. Its keys change only through save_from.
    let read = crate::db::models::Credentials::of(&ana);
    ana.keykeeper_kem_public_key = Some(public("ben account").into());
    ana.save_from(&read, db).await.unwrap();
    ana
}

async fn confirmed(ana: &User, name: &str, db: &DbConn) -> (User, String) {
    let ben = account(&format!("{name}-helps@example.test"), None, db).await;
    let helper = || SignedIn::of(&ben);
    let key = public("cleo helper");
    HelperKey::replace(helper(), "phone", Some(key.into()), true, db).await.unwrap();
    let id = Entry::invite(SignedIn::of(ana), ben.email.clone(), db).await.unwrap();
    Entry::join(helper(), &ben.email, &id, "phone", db).await.unwrap();
    let nonce = BASE64.encode(&[3; 32]);
    for (actor, msg) in [
        (
            helper(),
            Message::Commit {
                commitment: commitment(&id, 1, &hex(&V["entries"][0], "helperKeySha256"), &[3; 32]),
                public_key: key.into(),
            },
        ),
        (SignedIn::of(ana), Message::Person(nonce.clone())),
        (helper(), Message::Reveal(nonce)),
        (helper(), Message::Pin(list(1).sealed)),
    ] {
        Entry::compare(actor, "phone", &id, 1, msg, db).await.unwrap();
    }
    let n = AccountRecovery::find(&ana.uuid, db).await.unwrap().unwrap().helper_list_counter + 1;
    let pair = confirmation(n, true).into_inner().pair.seal(&id, &ana.uuid).unwrap();
    list(n).save(SignedIn::of(ana), vec![pair], Some(1), db).await.unwrap();
    (ben, id)
}

fn commit(id: &str, n: u8) -> String {
    let mut bytes = format!("passbundle helper number v1\0commit\0{id}\0").into_bytes();
    bytes.push(n);
    bytes.extend(hex(&V["approvals"][0], "requestKeySha256"));
    bytes.extend([5; 32]);
    BASE64.encode(digest(&SHA256, &bytes).as_ref())
}

struct Asking {
    device: DeviceId,
    id: String,
    token: String,
    email: String,
}
impl Asking {
    fn new(email: &str) -> Self {
        Self {
            device: DeviceId::from(get_uuid()),
            id: get_uuid(),
            token: String::new(),
            email: email.into(),
        }
    }
    fn fields(&self) -> GrantFields<'_> {
        GrantFields {
            request_id: Some(&self.id),
            request_token: Some(&self.token),
            ..fields(&self.device, &self.email, "")
        }
    }
    async fn begin(&self, db: &DbConn) -> JsonResult {
        helper_grant(
            &GrantFields {
                request_token: None,
                request_key: Some(public("request")),
                commitment: Some(&commit(&self.id, 1)),
                ..self.fields()
            },
            &ip(),
            db,
        )
        .await
    }
    async fn start(&mut self, db: &DbConn) -> Value {
        let (status, mut body) = refused(self.begin(db).await);
        assert_eq!(status, 400);
        let stage = &mut body["KeykeeperRecovery"];
        assert_eq!(stage["stage"], "email", "{stage}");
        assert_eq!(stage["id"], self.id);
        self.token = text(stage, "token").into();
        assert!(stage["expiresAt"].is_string());
        for name in ["token", "id", "expiresAt"] {
            stage[name] = Value::Null;
        }
        body
    }
    fn emailed(&self) -> String {
        sent(&self.email)
            .iter()
            .rev()
            .find_map(|notice| notice.split_once("code: \"").map(|(_, s)| s[..8].to_owned()))
            .unwrap()
    }
    async fn enter(&self, code: &str, db: &DbConn) -> JsonResult {
        helper_grant(
            &GrantFields {
                email_code: Some(code),
                ..self.fields()
            },
            &ip(),
            db,
        )
        .await
    }
    async fn wait(&mut self, db: &DbConn) -> RecoveryRequest {
        self.start(db).await;
        let (_, body) = refused(self.enter(&self.emailed(), db).await);
        assert_eq!(body["KeykeeperRecovery"]["stage"], "waiting", "{body}");
        RecoveryRequest::find(&self.id, db).await.unwrap().unwrap()
    }
    async fn ask(&self, action: Ask, db: &DbConn) -> ApiResult<RecoveryRequest> {
        HelperRequest::ask(&self.id, &self.token, action, db).await
    }
    async fn help(&self, who: &(User, String), n: u8, action: Help, db: &DbConn) -> ApiResult<RecoveryRequest> {
        let (helper, id) = who;
        let (kind, tail) = match &action {
            Help::Open(_) => ("open", BASE64.decode(commit(&self.id, n).as_bytes()).unwrap()),
            Help::Deny => ("deny", vec![]),
            Help::Wrong | Help::Approve(_) => {
                let row = RecoveryRequest::find(&self.id, db).await.unwrap().unwrap();
                let hash = Number {
                    request: &self.id,
                    entry: id,
                    person: &row.user_uuid,
                    helper: &helper.uuid,
                    round: n,
                    request_hash: &hex(&V["approvals"][0], "requestKeySha256"),
                    person_hash: &hex(&V["approvals"][0], "personKeySha256"),
                    asker_nonce: &BASE64.encode(&[5; 32]),
                    helper_nonce: &BASE64.encode(&[6; 32]),
                }
                .hash()
                .unwrap();
                (
                    if matches!(action, Help::Wrong) {
                        "wrong number"
                    } else {
                        "approval"
                    },
                    hash.as_ref().to_vec(),
                )
            }
        };
        let mac = sign(&format!("passbundle helper {kind} v1\0{}\0{id}\0", self.id), &[vec![n], tail].concat());
        HelperRequest::help(
            &self.id,
            SignedIn::of(helper),
            "phone",
            Proof {
                entry_id: id.clone(),
                round: i32::from(n),
                mac,
            },
            action,
            &KEY,
            db,
        )
        .await
    }
}
fn sign(prefix: &str, tail: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, &hex(&V["entries"][0], "approvalKey"));
    BASE64.encode(hmac::sign(&key, &[prefix.as_bytes(), tail].concat()).as_ref())
}
/// A hand-off in the form the server takes, wrapped to another key.
fn hand_off_to(recipient: &str) -> String {
    let wrap = keykeeper_hybrid::stand_in::wrap(recipient);
    let mut raw = BASE64.decode(wrap.strip_prefix("pq1.").unwrap().as_bytes()).unwrap();
    raw[7] = 8;
    format!("pq1.{}", BASE64.encode(&raw))
}
fn open() -> Help {
    Help::Open(BASE64.encode(&[6; 32]))
}
fn reveal(n: i32) -> Ask {
    Ask::Reveal {
        round: n,
        nonce: BASE64.encode(&[5; 32]),
    }
}

crate::on_each_database!(email_and_policy, 2, email_test);
async fn email_test(pool: DbPool) {
    seal::TEST_KEY
        .scope(
            Some(&KEY),
            SENDS_EMAIL.scope(true, async {
                let db = pool.get().await.unwrap();
                let signer = Signer::new();
                let ana = person("policy", &signer, &db).await;
                let mut ask = Asking::new(&ana.email);
                says(SENDS_EMAIL.scope(false, ask.begin(&db)).await, recovery::NO_EMAIL);
                ask.id = "ABC".into();
                says(ask.begin(&db).await, "request id");
                let mut nobody = Asking::new("unknown-helper@example.test");
                let answer = nobody.start(&db).await;
                says(nobody.begin(&db).await, "request id");
                says(nobody.enter("wrong", &db).await, "That code didn't work");
                let mut empty = Asking::new(&ana.email);
                assert_eq!(answer, empty.start(&db).await);
                assert!(sent(&ana.email).last().unwrap().contains("no_helpers: true"));
                says(empty.enter("wrong", &db).await, "That code didn't work");
                says(empty.enter(&empty.emailed(), &db).await, relay::NO_HALVES);
                let other = account("without-key@example.test", None, &db).await;
                let mut missing = Asking::new(&other.email);
                missing.start(&db).await;
                says(missing.enter(&missing.emailed(), &db).await, "needs one unlock");
                let mut strict = AccountRecovery::new(&other.uuid);
                strict.strict = true;
                strict.save(&db).await.unwrap();
                missing = Asking::new(&other.email);
                missing.start(&db).await;
                says(missing.enter(&missing.emailed(), &db).await, "Strict");
                confirmed(&ana, "policy", &db).await;
                let mut duo = Asking::new(&ana.email);
                assert_eq!(answer, duo.start(&db).await);
                let org = Organization::new("Acme Dental".into(), "billing@example.test", None, None);
                org.save(&db).await.unwrap();
                OrgAdminTwoStep::set(&org.uuid, TwoStepScope::Admins, &db).await.unwrap();
                member_of(&ana, &org, MembershipType::Admin, &db).await;
                TwoFactor::new(ana.uuid.clone(), TwoFactorType::Duo, "{}".into()).save(&db).await.unwrap();
                let cant = "Acme Dental requires two-step login";
                says(duo.enter(&duo.emailed(), &db).await, cant);
                authenticator(&ana, &db).await;
                says(
                    helper_grant(
                        &GrantFields {
                            lost_second_step: Some("start"),
                            ..duo.fields()
                        },
                        &ip(),
                        &db,
                    )
                    .await,
                    cant,
                );
            }),
        )
        .await;
}

crate::on_each_database!(second_steps, 2, steps_test);
async fn steps_test(pool: DbPool) {
    seal::TEST_KEY
        .scope(
            Some(&KEY),
            SENDS_EMAIL.scope(true, async {
                let db = pool.get().await.unwrap();
                let signer = Signer::new();
                let ana = person("second", &signer, &db).await;
                let ben = confirmed(&ana, "second", &db).await;
                authenticator(&ana, &db).await;
                let key = TestKey::new();
                TwoFactor::new(ana.uuid.clone(), TwoFactorType::Webauthn, key.kept()).save(&db).await.unwrap();
                TwoFactor::new(ana.uuid.clone(), TwoFactorType::YubiKey, "{}".into()).save(&db).await.unwrap();
                let mut used = String::new();
                // "I lost my second step too", with methods that count: kept
                // as chosen (`LostToo`), not as an account without any.
                for step in [Step::Authenticator, Step::SecurityKey, Step::LostToo] {
                    let mut ask = Asking::new(&ana.email);
                    ask.start(&db).await;
                    let (_, body) = refused(ask.enter(&ask.emailed(), &db).await);
                    assert_eq!(body["KeykeeperRecovery"]["stage"], "second-step");
                    let (_, body) = refused(
                        helper_grant(
                            &GrantFields {
                                two_factor_provider: Some(5),
                                two_factor_token: Some("remember"),
                                ..ask.fields()
                            },
                            &ip(),
                            &db,
                        )
                        .await,
                    );
                    let mut offered = body["TwoFactorProviders"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|p| p.as_str().unwrap())
                        .collect::<Vec<_>>();
                    offered.sort_unstable();
                    assert_eq!(offered, ["0", "7"]);
                    let mut fields = ask.fields();
                    let touch;
                    match step {
                        Step::Authenticator => {
                            used = totp();
                            fields.two_factor_provider = Some(0);
                            fields.two_factor_token = Some(&used);
                        }
                        Step::SecurityKey => {
                            says(
                                helper_grant(
                                    &GrantFields {
                                        two_factor_provider: Some(0),
                                        two_factor_token: Some(&used),
                                        ..ask.fields()
                                    },
                                    &ip(),
                                    &db,
                                )
                                .await,
                                "Invalid TOTP code",
                            );
                            touch = key.touch(&body["TwoFactorProviders2"]["7"]);
                            fields.two_factor_provider = Some(7);
                            fields.two_factor_token = Some(&touch);
                        }
                        _ => fields.lost_second_step = Some("start"),
                    }
                    let (_, body) = refused(helper_grant(&fields, &ip(), &db).await);
                    assert_eq!(body["KeykeeperRecovery"]["stage"], "waiting", "{body}");
                    let row = RecoveryRequest::find(&ask.id, &db).await.unwrap().unwrap();
                    assert_eq!(row.second_step(), Some(step));
                    assert_eq!(row.ends_two_step(), step == Step::LostToo);
                    assert_eq!(
                        (row.ends_at.unwrap() - row.started_at.unwrap()).num_hours(),
                        if step == Step::SecurityKey {
                            24
                        } else {
                            168
                        }
                    );
                    if step == Step::LostToo {
                        // A rule that comes to cover Ana after her request
                        // started refuses it at its release (R2).
                        let org = Organization::new("Acme Dental".into(), "billing@example.test", None, None);
                        org.save(&db).await.unwrap();
                        OrgAdminTwoStep::set(&org.uuid, TwoStepScope::Admins, &db).await.unwrap();
                        member_of(&ana, &org, MembershipType::Admin, &db).await;
                        ask.help(&ben, 1, open(), &db).await.unwrap();
                        ask.ask(reveal(1), &db).await.unwrap();
                        let wrap = text(&V["handOff"], "wrap");
                        ask.help(&ben, 1, Help::Approve(Some(wrap.into())), &db).await.unwrap();
                        end_wait(&ask.id, &db).await;
                        says(helper_grant(&ask.fields(), &ip(), &db).await, "Acme Dental requires two-step login");
                    }
                    RecoveryRequest::change_state(
                        &ask.id,
                        crate::db::models::keykeeper_recovery::StateChange::Cancel {
                            by: "test".into(),
                        },
                        Utc::now().naive_utc(),
                        &db,
                    )
                    .await
                    .unwrap();
                }
            }),
        )
        .await;
}

crate::on_each_database!(takeover_and_check_in, 2, rounds_test);
async fn rounds_test(pool: DbPool) {
    seal::TEST_KEY
        .scope(
            Some(&KEY),
            SENDS_EMAIL.scope(true, async {
                let db = pool.get().await.unwrap();
                let signer = Signer::new();
                let ana = person("rounds", &signer, &db).await;
                let ben = confirmed(&ana, "round-ben", &db).await;
                let cleo = confirmed(&ana, "round-cleo", &db).await;
                let mut ask = Asking::new(&ana.email);
                let row = ask.wait(&db).await;
                assert!(sent(&ben.0.email).iter().any(|s| s.contains("Where it comes from isn't shown")));
                // Nor is the device or the address, before a second step (L-n).
                assert!(
                    sent(&ben.0.email)
                        .iter()
                        .any(|s| s.contains("HelperAsked") && s.contains("device: None") && s.contains("ip: \"\""))
                );
                says(ask.ask(reveal(1), &db).await, ROUND);
                ask.help(&ben, 1, open(), &db).await.unwrap();
                says(ask.help(&cleo, 1, open(), &db).await, "helpers is helping already");
                let next = |n: u8| Ask::Commit {
                    round: i32::from(n),
                    commitment: commit(&ask.id, n),
                };
                says(ask.ask(next(2), &db).await, ROUND);
                db.run(|conn| {
                    diesel::update(rounds::table.find((&ask.id, 1)))
                        .set(rounds::opened_at.eq(Utc::now().naive_utc() - TimeDelta::minutes(15)))
                        .execute(conn)
                })
                .await
                .unwrap();
                ask.ask(next(2), &db).await.unwrap();
                ask.help(&cleo, 2, open(), &db).await.unwrap();
                let handle = HelperRequest::status(&ask.id, &db).await.unwrap().unwrap().0.handle.unwrap();
                assert_eq!(BASE64.decode(handle.as_bytes()).unwrap().len(), 16);
                ask.ask(Ask::Drop(handle), &db).await.unwrap();
                says(ask.help(&cleo, 2, Help::Deny, &db).await, relay::DROPPED);
                ask.ask(next(3), &db).await.unwrap();
                says(ask.help(&cleo, 3, open(), &db).await, relay::DROPPED);
                ask.help(&ben, 3, open(), &db).await.unwrap();
                says(
                    ask.ask(
                        Ask::Reveal {
                            round: 3,
                            nonce: BASE64.encode(&[0; 32]),
                        },
                        &db,
                    )
                    .await,
                    "doesn't match",
                );
                ask.ask(reveal(3), &db).await.unwrap();
                says(ask.ask(reveal(3), &db).await, ROUND);
                ask.help(&ben, 3, Help::Wrong, &db).await.unwrap();
                assert_eq!(state(&row, &db).await, Some(RequestState::Canceled));
                says(ask.help(&ben, 3, Help::Deny, &db).await, relay::ENDED);
                let mut second = Asking::new(&ana.email);
                let row = second.wait(&db).await;
                // Its wait over, a request no helper approved still waits.
                end_wait(&second.id, &db).await;
                let (_, body) = refused(helper_grant(&second.fields(), &ip(), &db).await);
                assert_eq!(body["KeykeeperRecovery"]["stage"], "waiting", "{body}");
                second.help(&ben, 1, Help::Deny, &db).await.unwrap();
                assert_eq!(state(&row, &db).await, Some(RequestState::Canceled));
                let mut third = Asking::new(&ana.email);
                let row = third.wait(&db).await;
                HelperRequest::end_stale(row.started_at.unwrap() + TimeDelta::hours(24), &db).await.unwrap();
                assert_eq!(state(&row, &db).await, Some(RequestState::Expired));

                let issue = || CheckInChallenge::issue(SignedIn::of(&ben.0), "phone", &db);
                let take = |mac| {
                    CheckInChallenge::take(
                        SignedIn::of(&ben.0),
                        "phone",
                        vec![CheckIn {
                            entry_id: ben.1.clone(),
                            mac,
                        }],
                        &KEY,
                        &db,
                    )
                };
                let mac = |c: &CheckInChallenge| {
                    sign(
                        &format!("passbundle helper alive v1\0{}\0", ben.1),
                        &BASE64.decode(c.challenge.as_bytes()).unwrap(),
                    )
                };
                let first = mac(&issue().await.unwrap()[0]);
                says(take(BASE64.encode(&[0; 32])).await, relay::BAD_MAC);
                take(first.clone()).await.unwrap();
                says(take(first).await, relay::USED);
                assert!(Entry::helping(&ben.0.uuid, &ben.0.email, &db).await.unwrap()[0].last_check_in.is_some());
                let latest = mac(&issue().await.unwrap()[0]);
                db.run(|conn| {
                    diesel::update(challenges::table.find(&ben.1))
                        .set(challenges::expires_at.eq(Utc::now().naive_utc()))
                        .execute(conn)
                })
                .await
                .unwrap();
                says(take(latest).await, relay::USED);
            }),
        )
        .await;
}

crate::on_each_database!(walked_away, 2, walked_away_test);
async fn walked_away_test(pool: DbPool) {
    seal::TEST_KEY
        .scope(
            Some(&KEY),
            SENDS_EMAIL.scope(true, async {
                let db = pool.get().await.unwrap();
                let ana = person("walked", &Signer::new(), &db).await;
                let ben = confirmed(&ana, "walked-ben", &db).await;
                // A helper who opens a request and walks away doesn't keep it
                // waiting, which would keep the person from asking again: it
                // ends a day after that round runs out.
                let mut ask = Asking::new(&ana.email);
                let row = ask.wait(&db).await;
                ask.help(&ben, 1, open(), &db).await.unwrap();
                let opened = Utc::now().naive_utc();
                HelperRequest::end_stale(opened + TimeDelta::hours(24), &db).await.unwrap();
                assert_eq!(state(&row, &db).await, Some(RequestState::Waiting));
                HelperRequest::end_stale(opened + TimeDelta::hours(24) + TimeDelta::minutes(16), &db).await.unwrap();
                assert_eq!(state(&row, &db).await, Some(RequestState::Expired));
            }),
        )
        .await;
}

crate::on_each_database!(helper_finish, 2, finish_test);
async fn finish_test(pool: DbPool) {
    crate::auth::signing_key_for_tests();
    seal::TEST_KEY
        .scope(
            Some(&KEY),
            SENDS_EMAIL.scope(
                true,
                MAIL_WORKS.scope(true, async {
                    let db = pool.get().await.unwrap();
                    let signer = Signer::new();
                    let ana = person("finish", &signer, &db).await;
                    let ben = confirmed(&ana, "finish-ben", &db).await;
                    let mut previous: Option<(RecoveryRequest, String)> = None;
                    for first in [true, false] {
                        let mut ask = Asking::new(&ana.email);
                        let row = ask.wait(&db).await;
                        if let Some((ref old, ref token)) = previous {
                            assert_eq!(state(old, &db).await, Some(RequestState::Canceled));
                            assert!(RecoverySession::find(token, Utc::now().naive_utc(), &db).await.unwrap().is_none());
                        }
                        ask.help(&ben, 1, open(), &db).await.unwrap();
                        ask.ask(reveal(1), &db).await.unwrap();
                        says(ask.help(&ben, 1, Help::Approve(None), &db).await, keykeeper_hybrid::NOT_A_WRAP);
                        // A hand-off to any key but the request's own is refused.
                        let elsewhere = hand_off_to(public("other request"));
                        says(
                            ask.help(&ben, 1, Help::Approve(Some(elsewhere)), &db).await,
                            keykeeper_hybrid::OTHER_RECIPIENT,
                        );
                        let wrap = text(&V["handOff"], "wrap");
                        let approved = ask.help(&ben, 1, Help::Approve(Some(wrap.into())), &db).await.unwrap();
                        assert_eq!(approved.approved_by.as_ref(), Some(&ben.1));
                        let again = async || helper_grant(&ask.fields(), &ip(), &db).await;
                        assert_eq!(refused(again().await).1["KeykeeperRecovery"]["stage"], "waiting");
                        end_wait(&ask.id, &db).await;
                        says(ask.enter(&ask.emailed(), &db).await, "can't be used anymore");
                        // Strict is checked again at the release.
                        let mut strict = AccountRecovery::find(&ana.uuid, &db).await.unwrap().unwrap();
                        strict.strict = true;
                        strict.save(&db).await.unwrap();
                        says(again().await, recovery::STRICT_REFUSED);
                        strict.strict = false;
                        strict.save(&db).await.unwrap();
                        says(
                            helper_grant(
                                &GrantFields {
                                    device_type: Some("3"),
                                    ..ask.fields()
                                },
                                &ip(),
                                &db,
                            )
                            .await,
                            relay::ENDED,
                        );
                        let other = DeviceId::from(get_uuid());
                        let elsewhere = GrantFields {
                            device_identifier: Some(&other),
                            ..ask.fields()
                        };
                        says(helper_grant(&elsewhere, &ip(), &db).await, relay::ENDED);
                        assert_eq!(refused(again().await).1["KeykeeperRecovery"]["stage"], "email");
                        says(ask.enter("wrong", &db).await, "That code didn't work");
                        let released = ask.enter(&ask.emailed(), &db).await.unwrap();
                        let got = &released["KeykeeperRecovery"];
                        assert_eq!(got["kind"], "helper");
                        assert_eq!(got["handOff"], wrap);
                        assert_eq!(got["serverHalf"], BASE64.encode(&hex(&V["entries"][0], "serverHalf")));
                        assert_eq!(got["keyWrap"], V["entries"][0]["keyWrap"]);
                        assert_eq!(got["entryId"], ben.1);
                        assert_eq!(got["helperId"], ben.0.uuid.to_string());
                        assert_eq!(got["personKeySha256"], V["approvals"][0]["personKeySha256"]);
                        assert!(released.get("Key").is_none());
                        let old = text(&released, "KeykeeperRecoverySession");
                        if first {
                            previous = Some((row, old.to_owned()));
                            continue;
                        }
                        says(ask.enter(&ask.emailed(), &db).await, "can't be used anymore");
                        assert_eq!(refused(again().await).1["KeykeeperRecovery"]["stage"], "email");
                        let fresh = ask.enter(&ask.emailed(), &db).await.unwrap();
                        let mut names: Vec<&String> = fresh.as_object().unwrap().keys().collect();
                        names.sort();
                        assert_eq!(
                            names,
                            ["KeykeeperRecovery", "KeykeeperRecoverySession", "MasterPasswordPolicy", "expires_in"]
                        );
                        let values = &fresh["KeykeeperRecovery"];
                        assert_eq!(values.as_object().unwrap().len(), 2);
                        assert_eq!(values["kind"], "session");
                        assert_ne!(values["challenge"], got["challenge"]);
                        let token = text(&fresh, "KeykeeperRecoverySession");
                        let mut pair = confirmation(1, true).into_inner().pair;
                        pair.server_half = BASE64.encode(&[91; 64]);
                        pair.approval_key = BASE64.encode(&[34; 32]);
                        let key = code(2).2;
                        let hash = recovery::signing::NewValues {
                            request_id: &ask.id,
                            master_password_hash: NEW_PASSWORD,
                            key: &key,
                            kdf: "1:6:64:4",
                            code_proof_hash: "",
                            code_wrap: "",
                        }
                        .with_halves(pair.values());
                        let signature = signer.sign("finish", &ana.uuid, text(values, "challenge"), &hash);
                        let mut data: recovery::finishing::FinishData = serde_json::from_value(json!({
                            "masterPasswordHash": NEW_PASSWORD,
                            "key": key,
                            "kdf": {"kdfType": 1, "iterations": 6, "memory": 64, "parallelism": 4},
                            "signature": signature,
                            "helperHalfWrap": pair.helper_half_wrap,
                            "serverHalf": pair.server_half,
                            "approvalKey": pair.approval_key,
                            "keyWrap": pair.key_wrap,
                            "clientId": "web",
                        }))
                        .unwrap();
                        data.pair.as_mut().unwrap().server_half = BASE64.encode(&[90; 64]);
                        says(recovery::finishing::finish_with(token, &data, &ip(), &db).await, "couldn't show");
                        // The halves this request gave out are never used again.
                        let old = confirmation(1, true).into_inner().pair;
                        let stale = recovery::signing::NewValues {
                            request_id: &ask.id,
                            master_password_hash: NEW_PASSWORD,
                            key: &key,
                            kdf: "1:6:64:4",
                            code_proof_hash: "",
                            code_wrap: "",
                        }
                        .with_halves(old.values());
                        data.signature = signer.sign("finish", &ana.uuid, text(values, "challenge"), &stale);
                        data.pair = Some(old);
                        says(
                            recovery::finishing::finish_with(token, &data, &ip(), &db).await,
                            "Make new halves for the helper who helped.",
                        );
                        data.signature = signature;
                        data.pair = Some(pair);
                        recovery::finishing::finish_with(token, &data, &ip(), &db).await.unwrap();
                        assert_eq!(state(&row, &db).await, Some(RequestState::Done));
                        assert!(RecoveryCode::find(&ana.uuid, &db).await.unwrap().unwrap().proof_matches(&code(0).0));
                        let saved = Entry::for_person(&ana.uuid, &db).await.unwrap().remove(0);
                        assert_eq!(
                            *KEY.open(Half, &ben.1, &ana.uuid, &saved.server_half_sealed.unwrap()).unwrap(),
                            vec![91; 64]
                        );
                    }
                }),
            ),
        )
        .await;
}

crate::on_each_database!(turned_on_while_waiting, 2, turned_on_while_waiting_test);
/// Two-step login they turn on while a helper's request waits, on an account
/// that had none when it started, is asked for when it's done: the new master
/// password is saved, and nothing signs in. Codes by email, which don't count
/// here, are asked for too. Without one it signs in as before.
async fn turned_on_while_waiting_test(pool: DbPool) {
    crate::auth::signing_key_for_tests();
    let work = async {
        let db = pool.get().await.unwrap();
        let signer = Signer::new();
        for (name, turned_on) in
            [("turned-on", Some("authenticator app")), ("turned-on-email", Some("codes by email")), ("left-off", None)]
        {
            let ana = person(name, &signer, &db).await;
            let ben = confirmed(&ana, &format!("{name}-ben"), &db).await;
            let mut ask = Asking::new(&ana.email);
            let row = ask.wait(&db).await;
            assert_eq!(row.second_step(), Some(Step::NoTwoStep));
            ask.help(&ben, 1, open(), &db).await.unwrap();
            ask.ask(reveal(1), &db).await.unwrap();
            let wrap = text(&V["handOff"], "wrap");
            ask.help(&ben, 1, Help::Approve(Some(wrap.into())), &db).await.unwrap();
            match turned_on {
                Some("authenticator app") => authenticator(&ana, &db).await,
                Some(_) => {
                    TwoFactor::new(ana.uuid.clone(), TwoFactorType::Email, "{}".to_owned()).save(&db).await.unwrap()
                }
                None => (),
            }
            end_wait(&ask.id, &db).await;
            assert_eq!(refused(helper_grant(&ask.fields(), &ip(), &db).await).1["KeykeeperRecovery"]["stage"], "email");
            let released = ask.enter(&ask.emailed(), &db).await.unwrap();
            let mut pair = confirmation(1, true).into_inner().pair;
            pair.server_half = BASE64.encode(&[91; 64]);
            pair.approval_key = BASE64.encode(&[34; 32]);
            let key = code(2).2;
            let hash = recovery::signing::NewValues {
                request_id: &ask.id,
                master_password_hash: NEW_PASSWORD,
                key: &key,
                kdf: "1:6:64:4",
                code_proof_hash: "",
                code_wrap: "",
            }
            .with_halves(pair.values());
            let challenge = text(&released["KeykeeperRecovery"], "challenge");
            let data: recovery::finishing::FinishData = serde_json::from_value(json!({
                "masterPasswordHash": NEW_PASSWORD,
                "key": key,
                "kdf": {"kdfType": 1, "iterations": 6, "memory": 64, "parallelism": 4},
                "signature": signer.sign("finish", &ana.uuid, challenge, &hash),
                "helperHalfWrap": pair.helper_half_wrap,
                "serverHalf": pair.server_half,
                "approvalKey": pair.approval_key,
                "keyWrap": pair.key_wrap,
                "clientId": "web",
            }))
            .unwrap();
            let session = text(&released, "KeykeeperRecoverySession");
            let answer = recovery::finishing::finish_with(session, &data, &ip(), &db).await;
            assert_eq!(state(&row, &db).await, Some(RequestState::Done), "{name}");
            let saved = User::find_by_uuid(&ana.uuid, &db).await.unwrap();
            assert!(saved.check_valid_password(NEW_PASSWORD), "{name}");
            if turned_on.is_none() {
                assert!(answer.unwrap().into_inner()["access_token"].is_string(), "{name}");
                continue;
            }
            assert!(answer.is_err(), "{name}: nothing signs in");
            let (_, body) = refused(answer);
            assert_eq!(body["message"], "Your new master password is saved. Sign in with it and your second step.");
        }
    };
    seal::TEST_KEY.scope(Some(&KEY), SENDS_EMAIL.scope(true, MAIL_WORKS.scope(true, work))).await;
}

crate::on_each_database!(another_wait, 2, another_wait_test);
async fn another_wait_test(pool: DbPool) {
    seal::TEST_KEY
        .scope(
            Some(&KEY),
            SENDS_EMAIL.scope(true, async {
                let db = pool.get().await.unwrap();
                let ana = person("another", &Signer::new(), &db).await;
                let ben = confirmed(&ana, "another", &db).await;
                for kind in [RequestKind::Code, RequestKind::SecondStep] {
                    let row = waiting(&ana, kind, None, &db).await;
                    let mut ask = Asking::new(&ana.email);
                    ask.id = row.uuid.clone();
                    ask.token = get_uuid();
                    db.run(|conn| {
                        diesel::update(parents::table.find(&ask.id))
                            .set(parents::token_hash.eq(crate::db::models::sso_hash(&ask.token)))
                            .execute(conn)
                    })
                    .await
                    .unwrap();
                    ask.ask(
                        Ask::Attach {
                            public_key: public("request").into(),
                            commitment: commit(&ask.id, 1),
                        },
                        &db,
                    )
                    .await
                    .unwrap();
                    if kind == RequestKind::Code {
                        ask.help(&ben, 1, open(), &db).await.unwrap();
                        ask.ask(reveal(1), &db).await.unwrap();
                        let saved = ask.help(&ben, 1, Help::Approve(None), &db).await.unwrap();
                        assert_eq!(saved.ends_at.unwrap() - saved.started_at.unwrap(), TimeDelta::hours(24));
                        assert_eq!(saved.approved_by.as_ref(), Some(&ben.1));
                    } else {
                        for n in 1..=3 {
                            ask.help(&ben, n, open(), &db).await.unwrap();
                            db.run(|conn| {
                                diesel::update(rounds::table.find((&ask.id, i32::from(n))))
                                    .set(rounds::opened_at.eq(Utc::now().naive_utc() - TimeDelta::minutes(16)))
                                    .execute(conn)
                            })
                            .await
                            .unwrap();
                            let result = ask
                                .ask(
                                    Ask::Commit {
                                        round: i32::from(n + 1),
                                        commitment: commit(&ask.id, n + 1),
                                    },
                                    &db,
                                )
                                .await;
                            if n == 3 {
                                says(result, ROUND);
                            } else {
                                result.unwrap();
                            }
                        }
                    }
                }
            }),
        )
        .await;
}

use crate::db::keykeeper_schema::keykeeper_helper_requests as relays;

async fn set_end(ask: &Asking, hours: i64, db: &DbConn) {
    db.run(|conn| {
        diesel::update(relays::table.find(&ask.id))
            .set(relays::expires_at.eq(Utc::now().naive_utc() + TimeDelta::hours(hours)))
            .execute(conn)
    })
    .await
    .unwrap();
}

crate::on_each_database!(renew_round_or_expire, 2, renew_round_or_expire_test);
async fn renew_round_or_expire_test(pool: DbPool) {
    seal::TEST_KEY
        .scope(
            Some(&KEY),
            SENDS_EMAIL.scope(true, async {
                let db = pool.get().await.unwrap();
                let ana = person("new-round", &Signer::new(), &db).await;
                let ben = confirmed(&ana, "new-round", &db).await;
                let mut ask = Asking::new(&ana.email);
                let row = ask.wait(&db).await;
                ask.help(&ben, 1, open(), &db).await.unwrap();
                let handle = HelperRequest::status(&ask.id, &db).await.unwrap().unwrap().0.handle.unwrap();
                ask.ask(Ask::Drop(handle), &db).await.unwrap();
                let next = || Ask::Commit {
                    round: 2,
                    commitment: commit(&ask.id, 2),
                };
                set_end(&ask, 0, &db).await;
                says(ask.ask(next(), &db).await, relay::ENDED);
                set_end(&ask, 1, &db).await;
                let before = Utc::now().naive_utc();
                ask.ask(next(), &db).await.unwrap();
                let end = db
                    .run(|conn| {
                        relays::table
                            .find(&ask.id)
                            .select(relays::expires_at)
                            .first::<Option<chrono::NaiveDateTime>>(conn)
                    })
                    .await
                    .unwrap()
                    .unwrap();
                assert!(end >= before + TimeDelta::hours(relay::UNOPENED_HOURS));
                set_end(&ask, 0, &db).await;
                Asking::new(&ana.email).wait(&db).await;
                assert_eq!(state(&row, &db).await, Some(RequestState::Expired));
            }),
        )
        .await;
}

crate::on_each_database!(attach_after_outage, 2, attach_after_outage_test);
async fn attach_after_outage_test(pool: DbPool) {
    seal::TEST_KEY
        .scope(
            Some(&KEY),
            SENDS_EMAIL.scope(true, async {
                let db = pool.get().await.unwrap();
                let ana = person("outage", &Signer::new(), &db).await;
                confirmed(&ana, "outage", &db).await;
                let row = waiting(&ana, RequestKind::Code, None, &db).await;
                let token = get_uuid();
                let now = Utc::now().naive_utc();
                db.run(|conn| {
                    diesel::update(parents::table.find(&row.uuid))
                        .set((
                            parents::token_hash.eq(crate::db::models::sso_hash(&token)),
                            parents::started_at.eq(now - TimeDelta::hours(8)),
                            parents::ends_at.eq(now - TimeDelta::hours(1)),
                        ))
                        .execute(conn)
                })
                .await
                .unwrap();
                let key = public("request");
                let commitment = commit(&row.uuid, 1);
                says(
                    HelperRequest::ask(
                        &row.uuid,
                        &token,
                        Ask::Attach {
                            public_key: key.into(),
                            commitment: commitment.clone(),
                        },
                        &db,
                    )
                    .await,
                    relay::ENDED,
                );
                recovery::clock::catch_up(now - TimeDelta::hours(5), &db).await.unwrap();
                let data =
                    serde_json::from_value(json!({"token":token,"requestKey":key,"commitment":commitment})).unwrap();
                super::super::requests::ask_request(&row.uuid, Json(data), ip(), pool.get().await.unwrap())
                    .await
                    .unwrap();
                let moved = RecoveryRequest::find(&row.uuid, &db).await.unwrap().unwrap();
                assert!(moved.ends_at.unwrap() > now);
            }),
        )
        .await;
}

crate::on_each_database!(pending_account_gone, 2, pending_account_gone_test);
async fn pending_account_gone_test(pool: DbPool) {
    seal::TEST_KEY
        .scope(
            Some(&KEY),
            SENDS_EMAIL.scope(true, async {
                let db = pool.get().await.unwrap();
                let ana = account("pending-gone@example.test", None, &db).await;
                let mut ask = Asking::new(&ana.email);
                ask.start(&db).await;
                let code = ask.emailed();
                ana.delete(&db).await.unwrap();
                says(ask.enter(&code, &db).await, relay::ENDED);
            }),
        )
        .await;
}

#[test]
fn no_account_uses_a_random_secret() {
    let value = recovery::helper_email_code(None);
    assert_eq!(data_encoding::BASE64URL_NOPAD.decode(value.as_bytes()).unwrap().len(), 32);
    assert_ne!(value, recovery::helper_email_code(None));
}

async fn approved(tag: &str, db: &DbConn) -> (User, Asking, RecoveryRequest) {
    let ana = person(tag, &Signer::new(), db).await;
    let ben = confirmed(&ana, tag, db).await;
    let mut ask = Asking::new(&ana.email);
    ask.wait(db).await;
    ask.help(&ben, 1, open(), db).await.unwrap();
    ask.ask(reveal(1), db).await.unwrap();
    let row = ask.help(&ben, 1, Help::Approve(Some(text(&V["handOff"], "wrap").into())), db).await.unwrap();
    end_wait(&ask.id, db).await;
    (ana, ask, row)
}

// A stolen helper session can't end a request (DESIGN.md, "A stolen session
// token"): stopping helping, or dropping the helping device's key, cancels
// what the helper approved, so while that's going on it takes the master
// password. Without an approval going on, it doesn't.
crate::on_each_database!(stop_while_approved, 2, stop_while_approved_test);
async fn stop_while_approved_test(pool: DbPool) {
    seal::TEST_KEY
        .scope(
            Some(&KEY),
            SENDS_EMAIL.scope(
                true,
                MAIL_WORKS.scope(true, async {
                    let db = pool.get().await.unwrap();
                    let ana = person("stop-approved", &Signer::new(), &db).await;
                    let ben = confirmed(&ana, "stop-approved", &db).await;
                    let mut ask = Asking::new(&ana.email);
                    ask.wait(&db).await;
                    ask.help(&ben, 1, open(), &db).await.unwrap();
                    ask.ask(reveal(1), &db).await.unwrap();
                    let row =
                        ask.help(&ben, 1, Help::Approve(Some(text(&V["handOff"], "wrap").into())), &db).await.unwrap();
                    let helper = || SignedIn::of(&ben.0);
                    says(HelperKey::replace(helper(), "phone", None, false, &db).await, APPROVED_GOING_ON);
                    says(Entry::remove(helper(), &ben.1, true, false, None, &db).await, APPROVED_GOING_ON);
                    let stop_with = async |hash: &str| {
                        stop(
                            &ben.1,
                            Some(Json(Stopping {
                                master_password_hash: hash.into(),
                            })),
                            app(&ben.0, "phone", &db).await,
                            method(),
                            pool.get().await.unwrap(),
                        )
                        .await
                    };
                    let stop_without = async || {
                        stop(&ben.1, None, app(&ben.0, "phone", &db).await, method(), pool.get().await.unwrap()).await
                    };
                    says(stop_without().await, APPROVED_GOING_ON);
                    says(stop_with("not it").await, "Invalid password");
                    assert_eq!(state(&row, &db).await, Some(RequestState::Waiting));
                    assert_eq!(Entry::for_person(&ana.uuid, &db).await.unwrap().len(), 1);
                    stop_with(PASSWORD).await.unwrap();
                    assert_eq!(state(&row, &db).await, Some(RequestState::Canceled));

                    // With nothing approved, a helper stops with the session alone.
                    let cleo = person("stop-idle", &Signer::new(), &db).await;
                    let dev = confirmed(&cleo, "stop-idle", &db).await;
                    Entry::remove(SignedIn::of(&dev.0), &dev.1, true, false, None, &db).await.unwrap();
                }),
            ),
        )
        .await;
}

// A new master password at the end of a helper's recovery has to meet the
// master password policy of the person's organizations, which the asking
// device can't read anywhere else: it isn't signed in. So the release
// carries it, and so does each fresh session after it, as a password
// sign-in's answer does.
crate::on_each_database!(release_policy, 2, release_policy_test);
async fn release_policy_test(pool: DbPool) {
    use crate::db::models::{OrgPolicy, OrgPolicyType};
    seal::TEST_KEY
        .scope(
            Some(&KEY),
            SENDS_EMAIL.scope(
                true,
                MAIL_WORKS.scope(true, async {
                    let db = pool.get().await.unwrap();
                    let (ana, ask, _) = approved("release-policy", &db).await;
                    let org = Organization::new("Acme Dental".into(), "billing@example.test", None, None);
                    org.save(&db).await.unwrap();
                    let data = r#"{"minComplexity":3,"minLength":14,"requireLower":false,"requireUpper":true,"requireNumbers":true,"requireSpecial":false,"enforceOnLogin":true}"#;
                    OrgPolicy::new(org.uuid.clone(), OrgPolicyType::MasterPassword, true, data.into())
                        .save(&db)
                        .await
                        .unwrap();
                    member_of(&ana, &org, MembershipType::User, &db).await;
                    let policy = crate::api::identity_master_password_policy(&ana, &db).await;
                    assert_eq!(policy["MinLength"], 14);
                    let send = async || helper_grant(&ask.fields(), &ip(), &db).await;
                    assert_eq!(refused(send().await).1["KeykeeperRecovery"]["stage"], "email");
                    let released = ask.enter(&ask.emailed(), &db).await.unwrap();
                    assert_eq!(released["KeykeeperRecovery"]["kind"], "helper");
                    assert_eq!(released["MasterPasswordPolicy"], policy);
                    assert_eq!(refused(send().await).1["KeykeeperRecovery"]["stage"], "email");
                    let fresh = ask.enter(&ask.emailed(), &db).await.unwrap();
                    assert_eq!(fresh["KeykeeperRecovery"]["kind"], "session");
                    assert_eq!(fresh["MasterPasswordPolicy"], policy);
                }),
            ),
        )
        .await;
}

crate::on_each_database!(release_email_expires, 2, release_email_expires_test);
async fn release_email_expires_test(pool: DbPool) {
    seal::TEST_KEY
        .scope(
            Some(&KEY),
            SENDS_EMAIL.scope(
                true,
                MAIL_WORKS.scope(true, async {
                    let db = pool.get().await.unwrap();
                    let (_, ask, _) = approved("resend", &db).await;
                    let send = async || helper_grant(&ask.fields(), &ip(), &db).await;
                    for _ in 0..3 {
                        assert_eq!(refused(send().await).1["KeykeeperRecovery"]["stage"], "email");
                    }
                    says(send().await, "A code was sent three times already.");
                    db.run(|conn| {
                        diesel::update(parents::table.find(&ask.id))
                            .set(parents::email_code_expires_at.eq(Utc::now().naive_utc()))
                            .execute(conn)
                    })
                    .await
                    .unwrap();
                    says(ask.enter(&ask.emailed(), &db).await, "That code can't be used anymore.");
                    assert_eq!(refused(send().await).1["KeykeeperRecovery"]["stage"], "email");
                    assert_eq!(RecoveryRequest::find(&ask.id, &db).await.unwrap().unwrap().email_code_sends, 1);
                    ask.enter(&ask.emailed(), &db).await.unwrap();
                }),
            ),
        )
        .await;
}

crate::on_each_database!(lost_seal_cancels, 2, lost_seal_cancels_test);
async fn lost_seal_cancels_test(pool: DbPool) {
    seal::TEST_KEY
        .scope(
            Some(&KEY),
            SENDS_EMAIL.scope(
                true,
                MAIL_WORKS.scope(true, async {
                    let db = pool.get().await.unwrap();
                    let (ana, ask, row) = approved("lost-seal", &db).await;
                    assert_eq!(
                        refused(helper_grant(&ask.fields(), &ip(), &db).await).1["KeykeeperRecovery"]["stage"],
                        "email"
                    );
                    let released = ask.enter(&ask.emailed(), &db).await.unwrap();
                    let token = text(&released, "KeykeeperRecoverySession");
                    let code = waiting(&ana, RequestKind::Code, None, &db).await;
                    let other = waiting(&ana, RequestKind::SecondStep, None, &db).await;
                    db.run(|conn| {
                        diesel::update(parents::table.find(&code.uuid))
                            .set(parents::approved_by.eq(&row.approved_by))
                            .execute(conn)
                    })
                    .await
                    .unwrap();
                    Entry::check_seal_key(&seal::for_test(&[18; 32]), true, &db).await.unwrap();
                    for canceled in [&row, &code] {
                        assert_eq!(state(canceled, &db).await, Some(RequestState::Canceled));
                    }
                    assert_eq!(state(&other, &db).await, Some(RequestState::Waiting));
                    assert!(RecoverySession::find(token, Utc::now().naive_utc(), &db).await.unwrap().is_none());
                    let entry = Entry::for_person(&ana.uuid, &db).await.unwrap().remove(0);
                    assert!(entry.needs_new_halves && entry.helper_half_wrap.is_none() && entry.key_wrap.is_none());
                    assert_eq!(
                        sent(&ana.email)
                            .iter()
                            .filter(|s| s.contains("Canceled") && s.contains("HelperChange"))
                            .count(),
                        2
                    );
                }),
            ),
        )
        .await;
}

crate::on_each_database!(helpers_off, 2, helpers_off_test);
async fn helpers_off_test(pool: DbPool) {
    seal::TEST_KEY
        .scope(
            None,
            SENDS_EMAIL.scope(true, async {
                let db = pool.get().await.unwrap();
                let ana = account("helpers-off@example.test", None, &db).await;
                let row = waiting(&ana, RequestKind::Helper, None, &db).await;
                let code = waiting(&ana, RequestKind::Code, None, &db).await;
                recovery::clock::run(Utc::now().naive_utc(), &db).await;
                assert_eq!(state(&row, &db).await, Some(RequestState::Canceled));
                assert_eq!(state(&code, &db).await, Some(RequestState::Waiting));
                assert!(sent(&ana.email).iter().any(|s| s.contains("Canceled") && s.contains("HelpersOff")));
            }),
        )
        .await;
}

// A family that stops being one by plan (here, by preset: plans aren't
// enforced in tests, and both go through `family_still_in`) has nothing to
// say so, so the clock's step cancels what its entries approved, a cut wait
// on a recovery code included, as a deleted family's are. Until then it
// leaves them alone.
crate::on_each_database!(lapsed_family_approvals, 2, lapsed_family_approvals_test);
async fn lapsed_family_approvals_test(pool: DbPool) {
    use crate::db::keykeeper_schema::org_setups;
    seal::TEST_KEY
        .scope(
            Some(&KEY),
            SENDS_EMAIL.scope(
                true,
                MAIL_WORKS.scope(true, async {
                    let db = pool.get().await.unwrap();
                    let ana = person("lapsed-family", &Signer::new(), &db).await;
                    let ben = account("ben-lapsed-family@example.test", None, &db).await;
                    let org = family::family("Lapsed Family", &ben, &db).await;
                    member_of(&ana, &org, MembershipType::User, &db).await;
                    register(&ben, "phone", Some(PASSWORD), &pool).await.unwrap();
                    let entry =
                        Entry::add_family(SignedIn::of(&ana), &org.uuid, &ben.uuid, "phone", &db).await.unwrap();
                    family::confirm(&ana, &ben, &entry.uuid, &db).await;
                    let ben = (ben, entry.uuid.clone());
                    let mut ask = Asking::new(&ana.email);
                    let row = ask.wait(&db).await;
                    ask.help(&ben, 1, open(), &db).await.unwrap();
                    ask.ask(reveal(1), &db).await.unwrap();
                    ask.help(&ben, 1, Help::Approve(Some(text(&V["handOff"], "wrap").into())), &db).await.unwrap();
                    let code = waiting(&ana, RequestKind::Code, None, &db).await;
                    db.run(|conn| {
                        diesel::update(parents::table.find(&code.uuid))
                            .set(parents::approved_by.eq(Some(&entry.uuid)))
                            .execute(conn)
                    })
                    .await
                    .unwrap();
                    let lapsed =
                        async || crate::db::models::keykeeper_recovery_helpers::end_lapsed_family_approvals(&db).await;
                    assert!(lapsed().await.unwrap().canceled.is_empty());
                    assert_eq!(state(&row, &db).await, Some(RequestState::Waiting));
                    db.run(|conn| {
                        diesel::update(org_setups::table.filter(org_setups::org_uuid.eq(&org.uuid)))
                            .set(org_setups::preset.eq(None::<String>))
                            .execute(conn)
                    })
                    .await
                    .unwrap();
                    let ended = lapsed().await.unwrap();
                    assert_eq!(ended.canceled.len(), 2);
                    for canceled in [&row, &code] {
                        assert_eq!(state(canceled, &db).await, Some(RequestState::Canceled));
                    }
                    assert!(Entry::for_person(&ana.uuid, &db).await.unwrap().iter().any(|e| e.uuid == entry.uuid));
                }),
            ),
        )
        .await;
}

crate::on_each_database!(family_request_checks, 2, family_request_checks_test);
async fn family_request_checks_test(pool: DbPool) {
    use crate::db::{
        keykeeper_schema::msp_clients,
        models::{MspClient, init_install_token_key},
        schema::users_organizations as members,
    };
    seal::TEST_KEY
        .scope(
            Some(&KEY),
            SENDS_EMAIL.scope(
                true,
                MAIL_WORKS.scope(true, async {
                    let db = pool.get().await.unwrap();
                    let signer = Signer::new();
                    let ana = person("still-family", &signer, &db).await;
                    let ben = account("ben-still-family@example.test", None, &db).await;
                    let org = family::family("Rivera Family", &ben, &db).await;
                    member_of(&ana, &org, MembershipType::User, &db).await;
                    register(&ben, "phone", Some(PASSWORD), &pool).await.unwrap();
                    let entry =
                        Entry::add_family(SignedIn::of(&ana), &org.uuid, &ben.uuid, "phone", &db).await.unwrap();
                    family::confirm(&ana, &ben, &entry.uuid, &db).await;
                    let ben = (ben, entry.uuid);
                    let mut ask = Asking::new(&ana.email);
                    let row = ask.wait(&db).await;
                    // Change the underlying rows directly to exercise the checks on an existing entry.
                    let role = async |role: MembershipType| {
                        db.run(|conn| {
                            diesel::update(
                                members::table
                                    .filter(members::org_uuid.eq(&org.uuid))
                                    .filter(members::user_uuid.eq(&ben.0.uuid)),
                            )
                            .set(members::atype.eq(role as i32))
                            .execute(conn)
                        })
                        .await
                        .unwrap();
                    };
                    role(MembershipType::Admin).await;
                    says(ask.help(&ben, 1, open(), &db).await, CHANGED);
                    role(MembershipType::Owner).await;
                    ask.help(&ben, 1, open(), &db).await.unwrap();
                    ask.ask(reveal(1), &db).await.unwrap();
                    init_install_token_key(b"keykeeper msp link tests");
                    let msp = Msp::new("Rivera".into());
                    msp.insert(&db).await.unwrap();
                    let client = MspClient::new(org.uuid.clone(), msp.uuid, None, None).unwrap();
                    db.run(|conn| diesel::insert_into(msp_clients::table).values(&client).execute(conn)).await.unwrap();
                    let approve = || Help::Approve(Some(text(&V["handOff"], "wrap").into()));
                    says(ask.help(&ben, 1, approve(), &db).await, CHANGED);
                    db.run(|conn| diesel::delete(msp_clients::table.find(&org.uuid)).execute(conn)).await.unwrap();
                    ask.help(&ben, 1, approve(), &db).await.unwrap();
                    end_wait(&ask.id, &db).await;
                    assert_eq!(
                        refused(helper_grant(&ask.fields(), &ip(), &db).await).1["KeykeeperRecovery"]["stage"],
                        "email"
                    );
                    let emailed = ask.emailed();
                    role(MembershipType::Admin).await;
                    says(ask.enter(&emailed, &db).await, CHANGED);
                    assert_eq!(state(&row, &db).await, Some(RequestState::Waiting));
                    role(MembershipType::Owner).await;
                    let released = ask.enter(&emailed, &db).await.unwrap();
                    let token = text(&released, "KeykeeperRecoverySession");
                    role(MembershipType::Admin).await;
                    let mut pair = confirmation(1, true).into_inner().pair;
                    pair.server_half = BASE64.encode(&[91; 64]);
                    pair.approval_key = BASE64.encode(&[34; 32]);
                    let key = code(2).2;
                    let hash = recovery::signing::NewValues {
                        request_id: &ask.id,
                        master_password_hash: NEW_PASSWORD,
                        key: &key,
                        kdf: "1:6:64:4",
                        code_proof_hash: "",
                        code_wrap: "",
                    }
                    .with_halves(pair.values());
                    let signature =
                        signer.sign("finish", &ana.uuid, text(&released["KeykeeperRecovery"], "challenge"), &hash);
                    let data = serde_json::from_value(json!({
                        "masterPasswordHash": NEW_PASSWORD,
                        "key": key,
                        "kdf": {"kdfType": 1, "iterations": 6, "memory": 64, "parallelism": 4},
                        "signature": signature,
                        "helperHalfWrap": pair.helper_half_wrap,
                        "serverHalf": pair.server_half,
                        "approvalKey": pair.approval_key,
                        "keyWrap": pair.key_wrap,
                        "clientId": "web",
                    }))
                    .unwrap();
                    says(recovery::finishing::finish_with(token, &data, &ip(), &db).await, CHANGED);
                    assert_eq!(state(&row, &db).await, Some(RequestState::Released));
                    assert!(RecoverySession::find(token, Utc::now().naive_utc(), &db).await.unwrap().is_some());
                }),
            ),
        )
        .await;
}
