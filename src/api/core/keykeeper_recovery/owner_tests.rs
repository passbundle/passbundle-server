//! An organization's own owner getting past a lost second step while its rule
//! requires two-step login of them (DESIGN.md, "People a two-step rule
//! covers"): the standard flow, to the session that sets it up again; who is
//! still refused; the 7 days; who hears of it; and what an admin's reset does
//! to it. Through the token endpoint where the answer counts, on a real
//! database. The codes by email are read from what the test's server handed
//! to its mail service.

use chrono::{NaiveDateTime, SubsecRound, TimeDelta, Utc};
use diesel::prelude::*;
use rocket::{http::Method, local::asynchronous::Client, serde::json::Json};
use serde_json::Value;

use super::{
    finishing::finish_with,
    grants::StatusData,
    settings::{WaitsData, put_waits},
    tests::*,
    *,
};
use crate::{
    api::core::{
        keykeeper_device_approval::SignInMethod,
        keykeeper_two_step::{
            cannot_be_skipped_for,
            way_back_tests::{
                app_signs_in, marked_at, methods_of, new_authenticator, new_authenticator_with, server, setup_session,
                whole_server, with_device_token, with_session,
            },
        },
    },
    auth::{AuthMethod, AuthTokens},
    db::{
        DbPool,
        keykeeper_schema::two_step_setup_marks,
        models::{
            Event, Membership, MembershipStatus, MembershipType, Msp, MspMembership, MspRole, MspStaff,
            MspStaffTwoStep, OrgAdminTwoStep, OrgPolicy, OrgPolicyType, Organization, RecoveryAllowed, SetupCause,
            SetupMark, TwoStepReset, TwoStepScope,
            keykeeper_recovery::{RequestState, StateChange, StateChanged, WaitHours, Waits},
            keykeeper_recovery_sign_ins::{SessionProof, hold_for_two_step},
            keykeeper_recovery_steps::{CodeEntered, Finished},
        },
        schema::{event, users_organizations},
    },
};

const DAY: i64 = 24;

/// An organization that requires two-step login of its admins and owners, with
/// its account recovery on.
async fn requires_it(name: &str, conn: &DbConn) -> Organization {
    let org = Organization::new(name.to_owned(), "billing@example.test", None, None);
    org.save(conn).await.unwrap();
    OrgAdminTwoStep::set(&org.uuid, TwoStepScope::Admins, conn).await.unwrap();
    OrgPolicy::new(org.uuid.clone(), OrgPolicyType::ResetPassword, true, "{}".to_owned()).save(conn).await.unwrap();
    org
}

/// An account with an authenticator app, in this role there.
async fn person(email: &str, org: &Organization, role: MembershipType, conn: &DbConn) -> (User, Membership) {
    let user = account(email, None, conn).await;
    authenticator(&user, conn).await;
    let member = member_of(&user, org, role, conn).await;
    (user, member)
}

/// The last code by email that went to this address.
fn emailed_code(address: &str) -> String {
    let told = sent(address);
    let last = told.iter().rev().find(|notice| notice.starts_with("EmailCode")).expect("a code by email");
    last.split("code: \"").nth(1).unwrap()[..8].to_owned()
}

/// "I lost my second step" from `device`, through its code by email: the
/// request, and the device's token.
async fn loses_it(user: &User, device: &str, conn: &DbConn) -> ApiResult<(RecoveryRequest, String)> {
    let mut device = signed_in(user, device, conn).await.device;
    let id = device.uuid.clone();
    let mut user = fresh(user, conn).await;
    let email = user.email.clone();
    let start = GrantFields {
        lost_second_step: Some("start"),
        proof: None,
        ..fields(&id, &email, "")
    };
    let asked = with_email(lost_second_step(&start, &mut user, &mut device, &ip(), conn)).await;
    let asked = recovery_of(asked.expect_err("a code by email first"))?;
    let (request_id, token) = (asked["id"].as_str().unwrap().to_owned(), asked["token"].as_str().unwrap().to_owned());
    let code = emailed_code(&email);
    let enter = GrantFields {
        request_id: Some(&request_id),
        request_token: Some(&token),
        email_code: Some(&code),
        ..fields(&id, &email, "")
    };
    let waits = with_email(lost_second_step(&enter, &mut user, &mut device, &ip(), conn)).await;
    assert_eq!(recovery_of(waits.expect_err("the wait"))?["stage"], "waiting");
    Ok((RecoveryRequest::find(&request_id, conn).await?.unwrap(), token))
}

/// On a server that sends email, and whose mail works.
async fn with_email<T>(work: impl Future<Output = T>) -> T {
    SENDS_EMAIL.scope(true, MAIL_WORKS.scope(true, work)).await
}

/// The stage a 400 carries, or the refusal.
fn recovery_of(answer: crate::error::Error) -> ApiResult<Value> {
    let body: Value = serde_json::from_str(&answer.to_string()).unwrap_or_default();
    match &body["KeykeeperRecovery"] {
        Value::Null => Err(answer),
        stage => Ok(stage.clone()),
    }
}

fn why<T>(answer: ApiResult<T>) -> String {
    answer.err().expect("refused").message().to_owned()
}

/// Back on the device after the wait, through the token endpoint.
async fn comes_back(server: &Client, user: &User, device: &str, request: &str, token: &str) -> (u16, Value) {
    let more = format!("&keykeeperRecoveryId={request}&keykeeperRecoveryToken={token}");
    with_email(app_signs_in(server, user, PASSWORD, device, false, &more)).await
}

async fn waits_of(request: &RecoveryRequest, conn: &DbConn) -> i64 {
    let kept = RecoveryRequest::find(&request.uuid, conn).await.unwrap().unwrap();
    (kept.ends_at.unwrap() - kept.started_at.unwrap()).num_hours()
}

async fn set_wait(user: &User, hours: i64, conn: &DbConn) {
    let signed = SignedIn::of(&fresh(user, conn).await);
    // Long ago, so a lower one is in effect now.
    let at = Utc::now().naive_utc() - TimeDelta::days(100);
    Waits::change(&signed, None, Some(WaitHours::try_from(hours).unwrap()), None, at, conn).await.unwrap();
}

/// The owner events there, oldest first: the code, whose place it is about,
/// who did it, and whether it says from what address.
async fn logged(org: &Organization, conn: &DbConn) -> Vec<(i32, String, String, bool)> {
    let org = org.uuid.clone();
    let mut rows: Vec<Event> = conn
        .run(move |conn| {
            event::table
                .filter(event::org_uuid.eq(org))
                .filter(event::event_type.between(1592, 1594))
                .load::<Event>(conn)
                .unwrap()
        })
        .await;
    rows.sort_by_key(|row| (row.event_date, row.event_type));
    rows.into_iter()
        .map(|row| {
            assert!(row.keykeeper_detail.is_some_and(|device| !device.is_empty()), "the device that asked");
            (
                row.event_type,
                row.org_user_uuid.unwrap().to_string(),
                row.act_user_uuid.unwrap().to_string(),
                row.ip_address.is_some(),
            )
        })
        .collect()
}

async fn mark_set_at(user: &User, at: NaiveDateTime, conn: &DbConn) {
    let id = user.uuid.clone();
    conn.run(move |conn| {
        diesel::update(two_step_setup_marks::table.filter(two_step_setup_marks::user_uuid.eq(id)))
            .set(two_step_setup_marks::set_at.eq(at))
            .execute(conn)
    })
    .await
    .unwrap();
}

/// Enrolls this member in their organization's account recovery, with the key
/// it's kept with. A save from a copy leaves it as it is.
async fn enroll(member: &Membership, conn: &DbConn) -> String {
    let id = member.uuid.clone();
    conn.run(move |conn| {
        diesel::update(users_organizations::table.filter(users_organizations::uuid.eq(id)))
            .set(users_organizations::reset_password_key.eq("4.key"))
            .execute(conn)
    })
    .await
    .unwrap();
    "4.key".to_owned()
}

/// What another owner's "Recover account" saves for two-step login alone, and
/// what follows it for the person's requests.
async fn reset_by(admin: &User, admins: &Membership, user: &User, member: &Membership, conn: &DbConn) {
    let mut read = fresh(user, conn).await;
    let allowed = RecoveryAllowed {
        member: member.uuid.clone(),
        member_type: member.atype,
        org: member.org_uuid.clone(),
        key: enroll(member, conn).await,
        admin: admins.uuid.clone(),
        admin_type: admins.atype,
    };
    let reset = Some(TwoStepReset {
        email: None,
    });
    let credentials = Credentials::of(&read);
    let requests = read.save_recovered(&credentials, None, allowed, reset, conn).await.unwrap();
    two_step_reset(user, admin, &requests, conn).await;
}

// ---------------------------------------------------------------------------
// The whole way.

/// Ana, Acme Dental's only owner, whose rule requires two-step login of her
/// and who set no wait at all: "I lost my second step", 7 days, and on the
/// same browser a session to set two-step login up, with nothing else open.
/// The browser is known from then on. Given up halfway there, and then months
/// later on a browser nobody knows, she still gets in only to set it up, until
/// she has.
async fn an_only_owner_gets_back_in(pool: DbPool) {
    let server = server(&pool).await;
    let conn = pool.get().await.unwrap();
    let acme = requires_it("Acme Dental", &conn).await;
    let (ana, _) = person("way-ana@example.test", &acme, MembershipType::Owner, &conn).await;
    set_wait(&ana, 0, &conn).await;

    let (request, token) = loses_it(&ana, "browser", &conn).await.unwrap();
    assert_eq!(waits_of(&request, &conn).await, 7 * DAY);
    let (status, early) = comes_back(&server, &ana, "browser", &request.uuid, &token).await;
    assert_eq!((status, early["KeykeeperRecovery"]["stage"].as_str()), (400, Some("waiting")), "{early}");
    assert_eq!(methods_of(&ana, &conn).await, [0], "nothing goes off before the wait ends");

    end_wait(&request.uuid, &conn).await;
    let back = comes_back(&server, &ana, "browser", &request.uuid, &token).await;
    setup_session(&back, "after the wait");
    assert!(back.1.get("access_token").is_none() && back.1.get("refresh_token").is_none(), "{}", back.1);
    let known = back.1["TwoFactorToken"].as_str().expect("the browser's token").to_owned();
    assert!(methods_of(&ana, &conn).await.is_empty());
    assert_eq!(state(&request, &conn).await, Some(RequestState::Done));

    // Given up there. The same browser, by its token, though nothing marks her.
    let mark = marked_at(&ana, &conn).await.expect("she has to set it up");
    SetupMark::end(&ana.uuid, &conn).await.unwrap();
    setup_session(&with_device_token(&server, &ana, "browser", Some(&known)).await, "the same browser");
    // Another browser, months later, by the mark; a set-up answer meanwhile
    // gave it no end.
    SetupMark::end(&ana.uuid, &conn).await.unwrap();
    SetupMark::set(&ana.uuid, SetupCause::Recovery, &conn).await.unwrap();
    mark_set_at(&ana, mark - TimeDelta::days(200), &conn).await;
    for browser in ["other", "third"] {
        let other = with_device_token(&server, &ana, browser, None).await;
        let session = setup_session(&other, browser);
        assert_eq!(marked_at(&ana, &conn).await, Some(mark - TimeDelta::days(200)), "{browser}");
        if browser == "third" {
            let (status, saved) = new_authenticator(&server, &session).await;
            assert_eq!(status, 200, "{saved}");
        }
    }
    // Set up: the mark is over, and her sign-in asks for it.
    assert_eq!(marked_at(&ana, &conn).await, None);
    let (status, asked) = with_device_token(&server, &ana, "other", None).await;
    assert_eq!(status, 400, "{asked}");
    assert!(asked["TwoFactorProviders2"]["0"].is_null() && asked["TwoFactorProviders"][0] == "0", "{asked}");
    assert!(asked["KeykeeperTwoStepSetup"].is_null(), "{asked}");
}

crate::on_each_database!(only_owner, 4, an_only_owner_gets_back_in);

/// The recovery code with "I lost my second step too", which her sign-in with
/// the code offers: at least 7 days, a new master password, and the session
/// that sets two-step login up, with the browser's token.
async fn with_the_recovery_code(pool: DbPool) {
    crate::auth::signing_key_for_tests();
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let acme = requires_it("Acme Dental", &conn).await;
    let ana = account("code-ana@example.test", Some(&signer), &conn).await;
    authenticator(&ana, &conn).await;
    member_of(&ana, &acme, MembershipType::Owner, &conn).await;
    set_wait(&ana, 0, &conn).await;
    let device = DeviceId::from("new".to_owned());
    let (proof, ..) = code(0);
    let first = fields(&device, &ana.email, &proof);
    let asked = refused(with_email(code_grant(&first, &ip(), &conn)).await).1;
    assert_eq!(asked["KeykeeperRecovery"], json!({ "stage": "second-step", "lostSecondStep": true }));

    let (request, token) = loses_it_too(&ana, &conn).await;
    assert_eq!((request.second_step(), waits_of(&request, &conn).await), (Some(RequestSecondStep::LostToo), 7 * DAY));
    end_wait(&request.uuid, &conn).await;
    let (session, challenge) = opens(&ana, &request, &token, &conn).await;
    let data = finish_data(&signer, &ana.uuid, &request.uuid, &challenge, 1);
    let (status, body) = refused(with_email(finish_with(&session, &data, &ip(), &conn)).await);
    assert_eq!(status, 400, "{body}");
    assert!(body["KeykeeperTwoStepSetup"].is_string() && body["TwoFactorToken"].is_string(), "{body}");
    assert!(body.get("access_token").is_none(), "{body}");
    assert!(fresh(&ana, &conn).await.check_valid_password(NEW_PASSWORD));
    assert!(methods_of(&ana, &conn).await.is_empty());
    assert!(marked_at(&ana, &conn).await.is_some());
    let codes: Vec<i32> = logged(&acme, &conn).await.iter().map(|row| row.0).collect();
    assert_eq!(codes, [1592, 1594]);
}

crate::on_each_database!(recovery_code, 2, with_the_recovery_code);

/// "I lost my second step too" with the recovery code, on a new browser, through
/// its code by email: the request, and its token.
async fn loses_it_too(user: &User, conn: &DbConn) -> (RecoveryRequest, String) {
    let device = DeviceId::from("new".to_owned());
    let (proof, ..) = code(0);
    let start = GrantFields {
        lost_second_step: Some("start"),
        ..fields(&device, &user.email, &proof)
    };
    let asked = refused(with_email(code_grant(&start, &ip(), conn)).await).1["KeykeeperRecovery"].clone();
    let (id, token) = (asked["id"].as_str().unwrap().to_owned(), asked["token"].as_str().unwrap().to_owned());
    let emailed = emailed_code(&user.email);
    let enter = GrantFields {
        request_id: Some(&id),
        request_token: Some(&token),
        email_code: Some(&emailed),
        ..fields(&device, &user.email, &proof)
    };
    let waits = refused(with_email(code_grant(&enter, &ip(), conn)).await).1;
    assert_eq!(waits["KeykeeperRecovery"]["stage"], "waiting", "{waits}");
    (RecoveryRequest::find(&id, conn).await.unwrap().unwrap(), token)
}

/// The release of a recovery code's request whose wait has ended: its
/// session and challenge.
async fn opens(user: &User, request: &RecoveryRequest, token: &str, conn: &DbConn) -> (String, String) {
    let device = DeviceId::from("new".to_owned());
    let (proof, ..) = code(0);
    let back = GrantFields {
        request_id: Some(&request.uuid),
        request_token: Some(token),
        ..fields(&device, &user.email, &proof)
    };
    let opened = with_email(code_grant(&back, &ip(), conn)).await.unwrap().into_inner();
    let text = |value: &Value| value.as_str().unwrap().to_owned();
    (text(&opened["KeykeeperRecoverySession"]), text(&opened["KeykeeperRecovery"]["challenge"]))
}

// ---------------------------------------------------------------------------
// Who is still refused.

/// Everyone else a rule covers is refused as before, in the words of before,
/// and nothing is kept: an admin, a custom role, a member, an owner whom a rule
/// covers elsewhere as an admin, an owner who isn't confirmed yet, one who's
/// there through an MSP, and an MSP's staff whether or not the MSP requires it
/// of them.
async fn everyone_else_is_refused(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let acme = requires_it("Acme Dental", &conn).await;
    let labs = requires_it("Acme Labs", &conn).await;
    let all = requires_it("Contoso", &conn).await;
    OrgAdminTwoStep::set(&all.uuid, TwoStepScope::Everyone, &conn).await.unwrap();
    person("no-olga@example.test", &acme, MembershipType::Owner, &conn).await;

    let (admin, _) = person("no-admin@example.test", &acme, MembershipType::Admin, &conn).await;
    let (custom, _) = person("no-custom@example.test", &all, MembershipType::Manager, &conn).await;
    let (member, _) = person("no-member@example.test", &all, MembershipType::User, &conn).await;
    let (elsewhere, _) = person("no-elsewhere@example.test", &acme, MembershipType::Owner, &conn).await;
    member_of(&elsewhere, &labs, MembershipType::Admin, &conn).await;
    let (accepted, mut accepteds) = person("no-accepted@example.test", &acme, MembershipType::Owner, &conn).await;
    accepteds.status = MembershipStatus::Accepted as i32;
    accepteds.save(&conn).await.unwrap();
    let northwind = Msp::new("Northwind IT".to_owned());
    northwind.insert(&conn).await.unwrap();
    // Her place as an owner came through the MSP, which she has left.
    let (through, throughs) = person("no-through@example.test", &acme, MembershipType::Owner, &conn).await;
    MspMembership::new(throughs.uuid.clone(), northwind.uuid.clone()).insert(&conn).await.unwrap();
    let (staff, _) = person("no-staff@example.test", &acme, MembershipType::Owner, &conn).await;
    MspStaff::new(northwind.uuid.clone(), staff.uuid.clone(), MspRole::Technician).insert(&conn).await.unwrap();

    for (who, names) in [
        (&admin, "Acme Dental requires"),
        (&custom, "Contoso requires"),
        (&member, "Contoso requires"),
        (&elsewhere, "Acme Dental and Acme Labs require"),
        (&accepted, "Acme Dental requires"),
        (&through, "Acme Dental requires"),
        (&staff, ""),
    ] {
        for mspas_rule in [true, false] {
            MspStaffTwoStep::set(&northwind.uuid, mspas_rule, &conn).await.unwrap();
            let required_by = keykeeper_two_step::skipping(&who.uuid, &conn).await.unwrap().names();
            let said = why(loses_it(who, "browser", &conn).await);
            let today = cannot_be_skipped_for(&who.uuid, &required_by, true, &conn).await.unwrap();
            assert_eq!(said, today, "{}", who.email);
            assert!(said.starts_with(names) && said.contains("two-step login, so it can't be skipped."), "{said}");
            assert!(RecoveryRequest::find_by_user(&who.uuid, &conn).await.unwrap().is_empty(), "{}", who.email);
        }
    }
    assert!(logged(&acme, &conn).await.is_empty());
}

crate::on_each_database!(refused_as_before, 2, everyone_else_is_refused);

/// A helper's request without the second step stays refused for an owner too:
/// it isn't offered, and one that waits is refused at its release.
async fn a_helpers_request_is_refused(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let acme = requires_it("Acme Dental", &conn).await;
    let (ana, _) = person("helper-ana@example.test", &acme, MembershipType::Owner, &conn).await;
    let mut request = waiting(&ana, RequestKind::Helper, None, &conn).await;
    for step in [RequestSecondStep::NoTwoStep, RequestSecondStep::NotCounted, RequestSecondStep::LostToo] {
        request.set_second_step(step);
        save_whole(&request, &conn).await;
        assert!(!request.open_to_owners(), "{step:?}");
        assert!(why(grants::may_still_skip(&request, &conn).await).starts_with("Acme Dental requires"), "{step:?}");
        let row = request.clone();
        let refusal = conn.run(move |conn| rule_refuses_in(&row, conn)).await.unwrap();
        assert_eq!(refusal.unwrap(), "Acme Dental requires two-step login, so it can't be skipped.", "{step:?}");
    }
}

crate::on_each_database!(helper_refused, 2, a_helpers_request_is_refused);

// ---------------------------------------------------------------------------
// Decided again at each step.

/// The rule and the roles are read again as the emailed code starts the wait,
/// at the release, and as it's saved, with the words of before.
async fn decided_again_at_each_step(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let acme = requires_it("Acme Dental", &conn).await;
    let cant = "Acme Dental requires two-step login, so it can't be skipped.";
    let ask = async |user: &User| {
        let device = signed_in(user, "browser", &conn).await.device;
        let now = Utc::now().naive_utc();
        let asked = RecoveryRequest::asking(&user.uuid, RequestKind::SecondStep, &device, "203.0.113.7", now, &conn);
        let asked = asked.await.unwrap();
        asked
            .clone()
            .ask_email_code(RequestSecondStep::NotCounted, sso_hash("t"), sso_hash("12345678"), now, &conn)
            .await
            .unwrap();
        asked.uuid.clone()
    };
    let enter = async |id: &str| {
        let now = Utc::now().naive_utc();
        RecoveryRequest::enter_email_code(id, sso_hash("12345678"), sso_hash("c"), now, &conn).await
    };

    // Free as the code went out, and an admin as she types it: nothing starts,
    // and the code isn't spent.
    let bea = account("again-bea@example.test", None, &conn).await;
    authenticator(&bea, &conn).await;
    let id = ask(&bea).await;
    let mut beas = member_of(&bea, &acme, MembershipType::Admin, &conn).await;
    assert_eq!(why(enter(&id).await), cant);
    assert_eq!(RecoveryRequest::find(&id, &conn).await.unwrap().unwrap().state(), Some(RequestState::Email));
    // An owner by then: at least 7 days, though she'd set none.
    beas.atype = MembershipType::Owner as i32;
    beas.save(&conn).await.unwrap();
    set_wait(&bea, 0, &conn).await;
    let CodeEntered::Right(Started::Waiting(started)) = enter(&id).await.unwrap() else {
        panic!("the wait didn't start")
    };
    assert_eq!(waits_of(&started, &conn).await, 7 * DAY);

    // Made an admin while she waited: refused at the release, by the check
    // before the notices and by the one that decides, under the locks.
    beas.atype = MembershipType::Admin as i32;
    beas.save(&conn).await.unwrap();
    end_wait(&id, &conn).await;
    let refusal = async |user: &User, id: &str| {
        let now = Utc::now().naive_utc();
        why(RecoveryRequest::finish_second_step(&user.uuid, id, now, &conn).await)
    };
    assert_eq!(refusal(&bea, &id).await, cant);
    let mut device = signed_in(&bea, "browser", &conn).await.device;
    let browser = device.uuid.clone();
    let back = GrantFields {
        request_id: Some(&id),
        request_token: Some("t"),
        ..fields(&browser, &bea.email, "")
    };
    let mut user = fresh(&bea, &conn).await;
    let before = sent(&bea.email).len();
    let said = why(with_email(lost_second_step(&back, &mut user, &mut device, &ip(), &conn)).await);
    assert_eq!(said, cant);
    assert_eq!(sent(&bea.email).len(), before, "nothing says it's finishing");
    assert_eq!(methods_of(&bea, &conn).await, [0]);
    // An owner again, and made an admin while the notice that it's finishing
    // goes out: refused by the check under the locks.
    beas.atype = MembershipType::Owner as i32;
    beas.save(&conn).await.unwrap();
    let (other, place) = (pool.clone(), (beas.uuid.clone(), beas.org_uuid.clone()));
    let demote = elsewhere(move || {
        let (pool, (member, org)) = (other.clone(), place.clone());
        async move {
            let conn = pool.get().await.unwrap();
            let mut place = Membership::find_by_uuid_and_org(&member, &org, &conn).await.unwrap();
            place.atype = MembershipType::Admin as i32;
            place.save(&conn).await.unwrap();
        }
    });
    let from = ip();
    let finish = with_email(lost_second_step(&back, &mut user, &mut device, &from, &conn));
    assert_eq!(why(ELSEWHERE.scope(demote, finish).await), cant);
    assert_eq!(methods_of(&bea, &conn).await, [0]);
    assert!(!sent(&bea.email).iter().any(|notice| notice.starts_with("Finished")));

    // A request of 3 days, from before the rule covered her as an owner, is
    // refused at the release, and one of 7 isn't.
    for (email, hours, goes_on) in
        [("again-cleo@example.test", 3 * DAY, false), ("again-dev@example.test", 7 * DAY, true)]
    {
        let user = account(email, None, &conn).await;
        authenticator(&user, &conn).await;
        set_wait(&user, hours, &conn).await;
        let (request, _) = loses_it(&user, "browser", &conn).await.unwrap();
        assert_eq!(waits_of(&request, &conn).await, hours, "no rule covers them yet");
        member_of(&user, &acme, MembershipType::Owner, &conn).await;
        // An outage's hours don't make a short wait a long one.
        let mut row = RecoveryRequest::find(&request.uuid, &conn).await.unwrap().unwrap();
        row.started_at = row.started_at.map(|at| at - TimeDelta::days(30));
        save_whole(&row, &conn).await;
        end_wait(&request.uuid, &conn).await;
        let now = Utc::now().naive_utc();
        let finished = RecoveryRequest::finish_second_step(&user.uuid, &request.uuid, now, &conn).await;
        if goes_on {
            assert!(matches!(finished.unwrap(), Finished::Done { .. }), "{email}");
        } else {
            assert_eq!(why(finished), cant, "{email}");
        }
        assert_eq!(methods_of(&user, &conn).await.is_empty(), goes_on, "{email}");
    }
}

crate::on_each_database!(decided_again, 3, decided_again_at_each_step);

/// At least 7 days while the rule covers them; a longer wait of their own
/// counts; and lowering it after the start changes nothing about the request.
/// The settings say it, with every organization that requires it of them as
/// their own owner and no other, and only to them.
async fn at_least_seven_days(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let acme = requires_it("Acme Dental", &conn).await;
    let labs = requires_it("Acme Labs", &conn).await;
    let quiet = Organization::new("Quiet Street LLC".to_owned(), "billing@example.test", None, None);
    quiet.save(&conn).await.unwrap();
    for (email, own, waits) in [
        ("floor-none@example.test", 0, 7 * DAY),
        ("floor-three@example.test", 3 * DAY, 7 * DAY),
        ("floor-more@example.test", 14 * DAY, 14 * DAY),
    ] {
        let (user, _) = person(email, &acme, MembershipType::Owner, &conn).await;
        member_of(&user, &quiet, MembershipType::Owner, &conn).await;
        set_wait(&user, own, &conn).await;
        let (request, _) = loses_it(&user, "browser", &conn).await.unwrap();
        assert_eq!(waits_of(&request, &conn).await, waits, "{email}");
        // Lowered while it waits.
        set_wait(&user, 0, &conn).await;
        assert_eq!(waits_of(&request, &conn).await, waits, "{email}");
        end_wait(&request.uuid, &conn).await;
        let now = Utc::now().naive_utc();
        let finished = RecoveryRequest::finish_second_step(&user.uuid, &request.uuid, now, &conn).await.unwrap();
        assert!(matches!(finished, Finished::Done { .. }), "{email}");
    }

    let at_least = async |user: &User| {
        let method = SignInMethod::master_password();
        let data: WaitsData = serde_json::from_value(json!({ "masterPasswordHash": PASSWORD })).unwrap();
        let session = signed_in(user, "browser", &conn).await;
        let page = put_waits(Json(data), session, method, pool.get().await.unwrap()).await;
        page.unwrap().into_inner()["waits"]["secondStep"]["atLeast"].clone()
    };
    let (ana, _) = person("floor-ana@example.test", &acme, MembershipType::Owner, &conn).await;
    member_of(&ana, &quiet, MembershipType::Owner, &conn).await;
    assert_eq!(at_least(&ana).await, json!({ "hours": 168, "requiredBy": ["Acme Dental"] }));
    // The same with a request open.
    loses_it(&ana, "browser", &conn).await.unwrap();
    assert_eq!(at_least(&ana).await, json!({ "hours": 168, "requiredBy": ["Acme Dental"] }));
    member_of(&ana, &labs, MembershipType::Owner, &conn).await;
    let mut both = at_least(&ana).await["requiredBy"].as_array().unwrap().clone();
    both.sort_by_key(ToString::to_string);
    assert_eq!(both, ["Acme Dental", "Acme Labs"]);
    let (admin, _) = person("floor-admin@example.test", &acme, MembershipType::Admin, &conn).await;
    let free = account("floor-free@example.test", None, &conn).await;
    assert_eq!((at_least(&admin).await, at_least(&free).await), (Value::Null, Value::Null));
}

crate::on_each_database!(seven_days, 4, at_least_seven_days);

// ---------------------------------------------------------------------------
// Who hears of it.

/// The other owners of the organizations that require it get one email each as
/// it starts, naming only those of them they own too, and what each can do
/// there; an organization without the rule isn't named, and its owners and its
/// log hear nothing. Its log says it started, was canceled, and finished, once
/// each.
async fn who_hears_of_it(pool: DbPool) {
    let server = whole_server(&pool).await;
    let conn = pool.get().await.unwrap();
    let acme = requires_it("Acme Dental", &conn).await;
    let labs = requires_it("Acme Labs", &conn).await;
    let quiet = Organization::new("Quiet Street LLC".to_owned(), "billing@example.test", None, None);
    quiet.save(&conn).await.unwrap();
    let (ana, at_acme) = person("hears-ana@example.test", &acme, MembershipType::Owner, &conn).await;
    enroll(&at_acme, &conn).await;
    let at_labs = member_of(&ana, &labs, MembershipType::Owner, &conn).await;
    member_of(&ana, &quiet, MembershipType::Owner, &conn).await;

    let (omar, _) = person("hears-omar@example.test", &acme, MembershipType::Owner, &conn).await;
    let (cy, _) = person("hears-cy@example.test", &acme, MembershipType::Owner, &conn).await;
    member_of(&cy, &labs, MembershipType::Owner, &conn).await;
    member_of(&cy, &quiet, MembershipType::Owner, &conn).await;
    let (pat, pats) = person("hears-pat@example.test", &acme, MembershipType::Owner, &conn).await;
    let northwind = Msp::new("Northwind IT".to_owned());
    northwind.insert(&conn).await.unwrap();
    MspMembership::new(pats.uuid.clone(), northwind.uuid.clone()).insert(&conn).await.unwrap();
    let (bea, _) = person("hears-bea@example.test", &quiet, MembershipType::Owner, &conn).await;
    let (admin, _) = person("hears-admin@example.test", &acme, MembershipType::Admin, &conn).await;
    let (invited, mut inviteds) = person("hears-invited@example.test", &acme, MembershipType::Owner, &conn).await;
    inviteds.status = MembershipStatus::Accepted as i32;
    inviteds.save(&conn).await.unwrap();

    let (request, token) = loses_it(&ana, "browser", &conn).await.unwrap();
    let told = |user: &User| -> Vec<String> {
        sent(&user.email).into_iter().filter(|notice| notice.starts_with("OwnerLostSecondStep")).collect()
    };
    for (reader, orgs, reset_in, revoke_in) in [
        (&omar, &["Acme Dental"][..], &["Acme Dental"][..], &["Acme Dental"][..]),
        // She isn't in Acme Labs' account recovery.
        (&cy, &["Acme Dental", "Acme Labs"], &["Acme Dental"], &["Acme Dental", "Acme Labs"]),
        (&pat, &["Acme Dental"], &[], &[]),
    ] {
        let one = told(reader);
        assert_eq!(one.len(), 1, "{}: {one:?}", reader.email);
        for (field, names) in [("orgs", orgs), ("reset_in", reset_in), ("revoke_in", revoke_in)] {
            let rest = one[0].split(&format!(" {field}: [")).nth(1).unwrap();
            let mut listed: Vec<&str> =
                rest.split(']').next().unwrap().split(", ").map(|name| name.trim_matches('"')).collect();
            listed.retain(|name| !name.is_empty());
            listed.sort_unstable();
            assert_eq!(listed, names, "{} {field}", reader.email);
        }
        assert!(one[0].contains(&format!("email: \"{}\"", ana.email)), "{one:?}");
        assert!(one[0].contains(&format!("ends: {:?}", request.ends_at.unwrap())), "{one:?}");
    }
    for other in [&bea, &admin, &invited, &ana] {
        assert!(told(other).is_empty(), "{}", other.email);
    }

    // Canceled from her laptop, then started and finished: no more emails.
    let more = format!("&twoFactorProvider=0&twoFactorToken={}", totp());
    let laptop = app_signs_in(&server, &ana, PASSWORD, "laptop", false, &more).await;
    let access = laptop.1["access_token"].as_str().unwrap_or_else(|| panic!("{}", laptop.1)).to_owned();
    // Meanwhile she's an admin at another company with the rule, which hears
    // nothing of it: she isn't its owner.
    let harbor = requires_it("Harbor Print", &conn).await;
    let at_harbor = member_of(&ana, &harbor, MembershipType::Admin, &conn).await;
    let cancel = format!("/api/keykeeper/recovery/requests/{}/cancel", request.uuid);
    let (status, body) = with_session(&server, Method::Post, &cancel, &access, None).await;
    assert_eq!(status, 200, "{body}");
    assert!(logged(&harbor, &conn).await.is_empty(), "she isn't its owner");
    at_harbor.delete(&conn).await.unwrap();
    assert!(why(finishes(&ana, &request, &token, &conn).await).contains("canceled"), "she canceled it");
    let (second, token) = loses_it(&ana, "browser", &conn).await.unwrap();
    end_wait(&second.uuid, &conn).await;
    finishes(&ana, &second, &token, &conn).await.unwrap();
    assert_eq!((told(&omar).len(), told(&cy).len(), told(&pat).len()), (2, 2, 2), "one for each start");

    let me = ana.uuid.to_string();
    let expected = |place: &Membership| -> Vec<(i32, String, String, bool)> {
        [(1592, true), (1593, false), (1592, true), (1594, true)]
            .map(|(code, from)| (code, place.uuid.to_string(), me.clone(), from))
            .to_vec()
    };
    assert_eq!(logged(&acme, &conn).await, expected(&at_acme));
    assert_eq!(logged(&labs, &conn).await, expected(&at_labs));
    assert!(logged(&quiet, &conn).await.is_empty(), "it has no such rule");
}

crate::on_each_database!(who_hears, 4, who_hears_of_it);

/// Finishes a lost second step on its browser.
async fn finishes(user: &User, request: &RecoveryRequest, token: &str, conn: &DbConn) -> ApiResult<Option<String>> {
    let mut device = signed_in(user, "browser", conn).await.device;
    let id = device.uuid.clone();
    let back = GrantFields {
        request_id: Some(&request.uuid),
        request_token: Some(token),
        ..fields(&id, &user.email, "")
    };
    let mut user = fresh(user, conn).await;
    with_email(lost_second_step(&back, &mut user, &mut device, &ip(), conn)).await
}

/// A cancel that comes with something else is in the log too, once: a new
/// master password, a new email, whose notice goes to both addresses, and a
/// server that no longer sends email. A request that never started its wait
/// isn't. Someone no rule covers has nobody told and nothing logged.
async fn every_cancel_is_logged_once(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let acme = requires_it("Acme Dental", &conn).await;
    let (ana, _) = person("cancels-ana@example.test", &acme, MembershipType::Owner, &conn).await;
    let canceled = |rows: &[(i32, String, String, bool)]| rows.iter().filter(|row| row.0 == 1593).count();
    let by = |by: &str| StateChange::Cancel {
        by: by.to_owned(),
    };
    let now = Utc::now().naive_utc();
    for (nth, how) in ["password", "email", "server"].into_iter().enumerate() {
        let (request, _) = loses_it(&ana, "browser", &conn).await.unwrap();
        if how == "server" {
            // The job, on a server that has stopped sending email.
            SENDS_EMAIL.scope(false, clock::run(now, &conn)).await;
        } else {
            let StateChanged::Changed(request) =
                RecoveryRequest::change_state(&request.uuid, by(how), now, &conn).await.unwrap()
            else {
                panic!("not canceled")
            };
            if how == "password" {
                password_changed(&ana, &[request], &conn).await;
            } else {
                email_changed(&ana, "old-ana@example.test", &[request], &conn).await;
            }
        }
        assert_eq!(state(&request, &conn).await, Some(RequestState::Canceled), "{how}");
        assert_eq!(canceled(&logged(&acme, &conn).await), nth + 1, "{how}");
    }
    let mut never = RecoveryRequest::new(&ana.uuid, RequestKind::SecondStep, RequestState::Email, None, "ip", now);
    never.set_second_step(RequestSecondStep::NotCounted);
    password_changed(&ana, &[never], &conn).await;
    assert_eq!(canceled(&logged(&acme, &conn).await), 3, "one that never started");

    let free = account("cancels-free@example.test", None, &conn).await;
    authenticator(&free, &conn).await;
    member_of(&free, &acme, MembershipType::User, &conn).await;
    let before = (logged(&acme, &conn).await.len(), told_as_owner(&ana));
    let (request, token) = loses_it(&free, "browser", &conn).await.unwrap();
    end_wait(&request.uuid, &conn).await;
    finishes(&free, &request, &token, &conn).await.unwrap();
    assert_eq!((logged(&acme, &conn).await.len(), told_as_owner(&ana)), before);
}

/// How many emails told this owner of another's lost second step.
fn told_as_owner(user: &User) -> usize {
    sent(&user.email).iter().filter(|notice| notice.starts_with("OwnerLostSecondStep")).count()
}

crate::on_each_database!(cancels_logged, 2, every_cancel_is_logged_once);

// ---------------------------------------------------------------------------
// Another owner's reset, and a phone that turns up.

/// Another owner resets Ana's two-step login on day 2 of her wait: it's
/// canceled there and then, her email says who reset it, and on day 7 it
/// doesn't turn off what she has set up since. The log names who did it.
async fn a_reset_ends_a_lost_second_step(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let acme = requires_it("Acme Dental", &conn).await;
    let (ana, anas) = person("reset-ana@example.test", &acme, MembershipType::Owner, &conn).await;
    let (mut omar, omars) = person("reset-omar@example.test", &acme, MembershipType::Owner, &conn).await;
    omar.name = "Omar Haddad".to_owned();
    let (request, token) = loses_it(&ana, "browser", &conn).await.unwrap();
    reset_by(&omar, &omars, &ana, &anas, &conn).await;

    let kept = RecoveryRequest::find(&request.uuid, &conn).await.unwrap().unwrap();
    assert_eq!((kept.state(), kept.canceled_by.as_deref()), (Some(RequestState::Canceled), Some("two-step-reset")));
    let told = sent(&ana.email);
    assert!(told.last().unwrap().contains("TwoStepReset(\"Omar Haddad\")"), "{told:?}");
    authenticator(&ana, &conn).await;
    end_wait(&request.uuid, &conn).await;
    assert_eq!(why(finishes(&ana, &request, &token, &conn).await), TWO_STEP_RESET);
    let now = Utc::now().naive_utc();
    let finished = RecoveryRequest::finish_second_step(&ana.uuid, &request.uuid, now, &conn).await.unwrap();
    assert!(matches!(finished, Finished::Refused(_)));
    assert_eq!(methods_of(&ana, &conn).await, [0], "the one she set up since");
    let rows = logged(&acme, &conn).await;
    let who: Vec<(i32, String)> = rows.iter().map(|row| (row.0, row.2.clone())).collect();
    assert_eq!(who, [(1592, ana.uuid.to_string()), (1593, omar.uuid.to_string())]);

    // A lost second step's request of someone no rule covers ends the same way.
    let (ben, bens) = person("reset-ben@example.test", &acme, MembershipType::User, &conn).await;
    let (request, _) = loses_it(&ben, "browser", &conn).await.unwrap();
    reset_by(&omar, &omars, &ben, &bens, &conn).await;
    assert_eq!(state(&request, &conn).await, Some(RequestState::Canceled));
}

crate::on_each_database!(reset_ends_it, 2, a_reset_ends_a_lost_second_step);

/// A recovery code's request with "I lost my second step too", through a reset
/// on day 2: it keeps its date, and goes on to the new master password. A
/// second step set up meanwhile is still on at the end, and is asked for:
/// nothing signs in, and her sign-in with the new master password asks for it.
/// Without one it finishes as before: an owner sets two-step login up, and a
/// member no rule covers is signed in.
async fn a_reset_leaves_the_recovery_code(pool: DbPool) {
    let server = server(&pool).await;
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let acme = requires_it("Acme Dental", &conn).await;
    let (omar, omars) = person("kept-omar@example.test", &acme, MembershipType::Owner, &conn).await;
    for (email, role, set_up_since) in [
        ("kept-ana@example.test", MembershipType::Owner, true),
        ("kept-bea@example.test", MembershipType::Owner, false),
        ("kept-cleo@example.test", MembershipType::User, true),
        ("kept-dev@example.test", MembershipType::User, false),
    ] {
        let user = account(email, Some(&signer), &conn).await;
        authenticator(&user, &conn).await;
        let member = member_of(&user, &acme, role, &conn).await;
        let (request, token) = loses_it_too(&user, &conn).await;
        let hours = waits_of(&request, &conn).await;
        reset_by(&omar, &omars, &user, &member, &conn).await;

        let kept = RecoveryRequest::find(&request.uuid, &conn).await.unwrap().unwrap();
        assert_eq!((kept.state(), kept.ends_at), (Some(RequestState::Waiting), request.ends_at), "{email}");
        assert_eq!((kept.second_step(), kept.ends_two_step()), (Some(RequestSecondStep::Reset), false), "{email}");
        assert_eq!(waits_of(&request, &conn).await, hours);
        assert!(!sent(email).iter().any(|notice| notice.starts_with("Canceled")), "{email}: it goes on");
        let status = Json(serde_json::from_value::<StatusData>(json!({ "token": token })).unwrap());
        let asked = grants::status(&request.uuid, status, ip(), pool.get().await.unwrap()).await.unwrap().into_inner();
        assert_eq!((asked["stage"].as_str(), asked["endsTwoStep"].as_bool()), (Some("waiting"), Some(false)));
        if set_up_since {
            authenticator(&user, &conn).await;
        }
        end_wait(&request.uuid, &conn).await;
        let (session, challenge) = opens(&user, &request, &token, &conn).await;
        let data = finish_data(&signer, &user.uuid, &request.uuid, &challenge, 1);
        let answer = with_email(finish_with(&session, &data, &ip(), &conn)).await;
        assert_eq!(state(&request, &conn).await, Some(RequestState::Done), "{email}");
        assert!(fresh(&user, &conn).await.check_valid_password(NEW_PASSWORD), "{email}");
        assert_eq!(methods_of(&user, &conn).await.len(), usize::from(set_up_since), "{email}");
        match (set_up_since, role) {
            (true, _) => {
                let (status, body) = refused(answer);
                assert_eq!(status, 400, "{body}");
                assert_eq!(
                    body["message"], "Your new master password is saved. Sign in with it and your second step.",
                    "{email}"
                );
                assert!(body.get("access_token").is_none() && body["KeykeeperTwoStepSetup"].is_null(), "{body}");
                assert!(body["TwoFactorToken"].is_null(), "{body}");
                let next = app_signs_in(&server, &user, NEW_PASSWORD, "new", false, "").await;
                assert_eq!((next.0, next.1["TwoFactorProviders"][0].as_str()), (400, Some("0")), "{}", next.1);
            }
            (false, MembershipType::Owner) => {
                let (_, body) = refused(answer);
                assert!(body["KeykeeperTwoStepSetup"].is_string(), "{body}");
            }
            (false, _) => assert!(answer.unwrap().into_inner()["access_token"].is_string(), "{email}"),
        }
    }
    // Two owners' waits started, and their part past the second step was
    // ended by Omar; what went on to the end says nothing more.
    let rows: Vec<(i32, bool)> =
        logged(&acme, &conn).await.iter().map(|row| (row.0, row.2 == omar.uuid.to_string())).collect();
    assert_eq!(rows, [(1592, false), (1593, true), (1592, false), (1593, true)]);
}

crate::on_each_database!(reset_keeps_code, 4, a_reset_leaves_the_recovery_code);

/// She finds her phone and signs in as usual: the request stays open, her
/// devices still show it, and she can still cancel it.
async fn a_phone_that_turns_up(pool: DbPool) {
    let server = whole_server(&pool).await;
    let conn = pool.get().await.unwrap();
    let acme = requires_it("Acme Dental", &conn).await;
    let (ana, _) = person("found-ana@example.test", &acme, MembershipType::Owner, &conn).await;
    let (request, _) = loses_it(&ana, "browser", &conn).await.unwrap();
    let more = format!("&twoFactorProvider=0&twoFactorToken={}", totp());
    let (status, body) = app_signs_in(&server, &ana, PASSWORD, "laptop", false, &more).await;
    assert_eq!(status, 200, "{body}");
    let access = body["access_token"].as_str().unwrap().to_owned();
    assert_eq!(state(&request, &conn).await, Some(RequestState::Waiting));
    let shown = with_session(&server, Method::Get, "/api/keykeeper/recovery/waiting", &access, None).await.1;
    assert!(shown.to_string().contains(&request.uuid), "{shown}");
    let cancel = format!("/api/keykeeper/recovery/requests/{}/cancel", request.uuid);
    assert_eq!(with_session(&server, Method::Post, &cancel, &access, None).await.0, 200);
    assert_eq!(state(&request, &conn).await, Some(RequestState::Canceled));
}

crate::on_each_database!(found_phone, 4, a_phone_that_turns_up);

// ---------------------------------------------------------------------------
// "Has to set up two-step login", after a finished recovery.

/// It has no end for someone who is still an organization's own owner, and a
/// set-up answer or a rule doesn't give it one. An owner made an admin since,
/// or who joined an MSP's staff, has 7 days from when it was set.
async fn the_mark_of_a_finished_recovery(pool: DbPool) {
    let server = server(&pool).await;
    let conn = pool.get().await.unwrap();
    let acme = requires_it("Acme Dental", &conn).await;
    // As PostgreSQL keeps it, to the microsecond.
    let now = Utc::now().naive_utc().trunc_subsecs(6);
    let days_ago = |days: i64| now - TimeDelta::days(days);
    let finished = async |user: &User, days: i64| {
        SetupMark::end(&user.uuid, &conn).await.unwrap();
        SetupMark::set(&user.uuid, SetupCause::Recovery, &conn).await.unwrap();
        mark_set_at(user, days_ago(days), &conn).await;
    };
    let gets_in = async |user: &User, browser: &str| {
        let (status, body) = with_device_token(&server, user, browser, None).await;
        assert_eq!(status, 400, "{body}");
        body["KeykeeperTwoStepSetup"].is_string()
    };
    let ana = account("mark-ana@example.test", None, &conn).await;
    let mut anas = member_of(&ana, &acme, MembershipType::Owner, &conn).await;
    // Her account's first sign-in is over, so a new browser is a new device.
    assert!(gets_in(&ana, "laptop").await, "her first sign-in");

    finished(&ana, 400).await;
    for cause in [SetupCause::SetUpAnswer, SetupCause::Rule, SetupCause::Removed, SetupCause::Recovery] {
        SetupMark::set(&ana.uuid, cause, &conn).await.unwrap();
        assert_eq!(marked_at(&ana, &conn).await, Some(days_ago(400)), "{cause:?}");
    }
    assert!(gets_in(&ana, "one").await, "still an owner, 400 days later");
    SetupMark::set(&ana.uuid, SetupCause::Takeover, &conn).await.unwrap();
    assert!(marked_at(&ana, &conn).await > Some(days_ago(1)), "a legacy contact's account now");

    // Made an admin after the finish: in on day 6, refused on day 8.
    person("mark-olga@example.test", &acme, MembershipType::Owner, &conn).await;
    anas.atype = MembershipType::Admin as i32;
    anas.save(&conn).await.unwrap();
    finished(&ana, 6).await;
    assert!(SetupMark::stands(&ana.uuid, &conn).await.unwrap(), "an admin on day 6");
    assert!(gets_in(&ana, "two").await, "an admin on day 6");
    finished(&ana, 8).await;
    assert!(!gets_in(&ana, "three").await, "an admin on day 8");
    // A rule that newly covers her then sets it anew, as for anyone.
    SetupMark::set(&ana.uuid, SetupCause::Rule, &conn).await.unwrap();
    assert!(SetupMark::stands(&ana.uuid, &conn).await.unwrap());
    // An owner again: no end again, whoever changed it.
    finished(&ana, 8).await;
    anas.atype = MembershipType::Owner as i32;
    anas.save(&conn).await.unwrap();
    assert!(gets_in(&ana, "four").await, "an owner again");
    // On an MSP's staff, whose own rule is off.
    let northwind = Msp::new("Northwind IT".to_owned());
    northwind.insert(&conn).await.unwrap();
    MspStaffTwoStep::set(&northwind.uuid, false, &conn).await.unwrap();
    MspStaff::new(northwind.uuid.clone(), ana.uuid.clone(), MspRole::Technician).insert(&conn).await.unwrap();
    finished(&ana, 6).await;
    assert!(SetupMark::stands(&ana.uuid, &conn).await.unwrap(), "an MSP's staff on day 6");
    finished(&ana, 8).await;
    assert!(!SetupMark::stands(&ana.uuid, &conn).await.unwrap(), "an MSP's staff on day 8");
}

crate::on_each_database!(recovery_mark, 4, the_mark_of_a_finished_recovery);

/// Another owner's reset after a finished recovery, before two-step login is
/// set up: its 24 hours start then, as its email says. In at 23 hours, refused
/// at 25, and in again after another reset.
async fn a_reset_after_a_finished_recovery(pool: DbPool) {
    let server = server(&pool).await;
    let conn = pool.get().await.unwrap();
    let acme = requires_it("Acme Dental", &conn).await;
    let (ana, anas) = person("after-ana@example.test", &acme, MembershipType::Owner, &conn).await;
    let (omar, omars) = person("after-omar@example.test", &acme, MembershipType::Owner, &conn).await;
    let (request, token) = loses_it(&ana, "browser", &conn).await.unwrap();
    end_wait(&request.uuid, &conn).await;
    finishes(&ana, &request, &token, &conn).await.unwrap();
    mark_set_at(&ana, Utc::now().naive_utc() - TimeDelta::days(30), &conn).await;
    let gets_in = async |browser: &str| {
        let (status, body) = with_device_token(&server, &ana, browser, None).await;
        assert_eq!(status, 400, "{body}");
        body["KeykeeperTwoStepSetup"].is_string()
    };
    assert!(gets_in("one").await, "30 days after the recovery");

    reset_by(&omar, &omars, &ana, &anas, &conn).await;
    let reset = marked_at(&ana, &conn).await.unwrap();
    assert!(reset > Utc::now().naive_utc() - TimeDelta::minutes(5), "its 24 hours start with the reset");
    mark_set_at(&ana, reset - TimeDelta::hours(23), &conn).await;
    assert!(gets_in("two").await, "23 hours after the reset");
    mark_set_at(&ana, reset - TimeDelta::hours(25), &conn).await;
    assert!(!gets_in("three").await, "25 hours after the reset");
    reset_by(&omar, &omars, &ana, &anas, &conn).await;
    assert!(gets_in("four").await, "after another reset");
}

crate::on_each_database!(reset_after_recovery, 4, a_reset_after_a_finished_recovery);

// ---------------------------------------------------------------------------
// A web vault held back to setting it up (keykeeper_hold).

/// The web vault this person has open in a browser, signed in with their master
/// password: its access token.
async fn has_open(user: &User, browser: &str, conn: &DbConn) -> String {
    let user = fresh(user, conn).await;
    let mut device = Device::new(DeviceId::from(browser.to_owned()), user.uuid.clone(), "chrome".to_owned(), 10);
    let tokens = AuthTokens::new(&device, &user, AuthMethod::Password, Some("web".to_owned()));
    device.save_signed_in_with(&user, Some(SessionProof::Password), None, conn).await.unwrap();
    tokens.access_token()
}

/// What a session's request for their items gets.
async fn items(server: &Client, access: &str) -> u16 {
    with_session(server, Method::Get, "/api/ciphers", access, None).await.0
}

/// An owner whose web vault is held back to setting two-step login up gets
/// back in with the recovery code, and another one past a lost second step:
/// that ends the web vault they had open. One opened since, while the rule was
/// off, and held back as it came on again, ends as they set it up in the
/// session the recovery led to, with the hold and their mark, though the mark
/// of a lost second step has no end of its own.
async fn a_web_vault_held_back_ends_with_it(pool: DbPool) {
    const LAPTOP: &str = "0b6f2c1d-3e4a-4b5c-8d7e-9f0a1b2c3d4e";
    const OTHER: &str = "1c7a3d2e-4f5b-4c6d-9e8f-0a1b2c3d4e5f";
    let server = whole_server(&pool).await;
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let acme = requires_it("Acme Dental", &conn).await;
    let holds = async |user: &User, browser: &str| {
        let now = Utc::now().naive_utc();
        let held = hold_for_two_step(&user.uuid, SetupCause::Rule, now, &conn).await.unwrap();
        assert_eq!(held.kept, [DeviceId::from(browser.to_owned())], "{}", user.email);
    };

    for (email, lost) in [("held-ana@example.test", false), ("held-bea@example.test", true)] {
        let user = account(email, Some(&signer), &conn).await;
        member_of(&user, &acme, MembershipType::Owner, &conn).await;
        let web = has_open(&user, LAPTOP, &conn).await;
        assert_eq!(items(&server, &web).await, 200, "{email}");
        let answer = if lost {
            authenticator(&user, &conn).await;
            let (request, token) = loses_it(&user, "browser", &conn).await.unwrap();
            end_wait(&request.uuid, &conn).await;
            comes_back(&server, &user, "browser", &request.uuid, &token).await
        } else {
            holds(&user, LAPTOP).await;
            assert_eq!(items(&server, &web).await, 423, "{email}: held back");
            let (request, session, challenge) = released(&user, RequestSecondStep::NoTwoStep, &conn).await;
            let data = finish_data(&signer, &user.uuid, &request.uuid, &challenge, 1);
            refused(with_email(finish_with(&session, &data, &ip(), &conn)).await)
        };
        let setup = setup_session(&answer, email);
        assert_eq!(items(&server, &web).await, 401, "{email}: it ended");

        let since = has_open(&user, OTHER, &conn).await;
        holds(&user, OTHER).await;
        assert_eq!(items(&server, &since).await, 423, "{email}: held back since");
        assert!(marked_at(&user, &conn).await.is_some(), "{email}: has to set it up");
        let password = if lost {
            PASSWORD
        } else {
            NEW_PASSWORD
        };
        let (status, saved) = new_authenticator_with(&server, &setup, password).await;
        assert_eq!(status, 200, "{email}: {saved}");
        assert_eq!(items(&server, &since).await, 401, "{email}: set up elsewhere");
        assert_eq!(AccountRecovery::holds(&user.uuid, &conn).await.unwrap(), (false, false), "{email}");
        assert_eq!(marked_at(&user, &conn).await, None, "{email}");
    }
}

crate::on_each_database!(held_back, 6, a_web_vault_held_back_ends_with_it);
