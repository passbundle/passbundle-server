//! The sign-in history, "Sign out this device", and "This wasn't me", on a
//! real database. A unit test's server sends no email, so the emails and
//! their links go through the meta repo's end-to-end tests; here a link's
//! token is made as its email would carry it.

use std::sync::Arc;

use chrono::{NaiveDateTime, TimeDelta, Utc};
use diesel::prelude::*;
use rocket::{
    Data, Request,
    http::{ContentType, Header},
    local::asynchronous::Client,
    request::{FromRequest, Outcome},
};

use super::{
    super::keykeeper_device_approval::{approval_can_sign_in, approved_sign_in_rules},
    super::keykeeper_recovery::{
        apply_strict_policies, clock,
        tests::{
            PASSWORD, Signer, account, authenticator, code, ip, member_of, message, refused, sent,
            signed_in as session, state, waiting,
        },
    },
    super::keykeeper_two_step::{
        API_KEY_REFUSED, api_key_refused, must_accept_first, require_accepted_to_confirm, require_accepted_to_promote,
        restore_waits_for_them, set_org_scope,
    },
    super::organizations::{PolicyData, set_policy},
    *,
};
use crate::{
    api::{ApiResult, WS_ANONYMOUS_SUBSCRIPTIONS, WS_USERS},
    auth::{LoginJwtClaims, NOT_NOW, encode_jwt},
    db::{
        DbPool,
        keykeeper_schema::{keykeeper_not_me_tokens, keykeeper_sign_in_history, new_device_checks},
        models::{
            AuthRequest, KnownDeviceToken, Membership, MembershipStatus, MembershipType, Msp, MspClient, MspMembership,
            MspRole, MspStaff, MspStaffTwoStep, NewDeviceCheck, OrgAdminTwoStep, OrgPolicy, OrgPolicyType,
            Organization, OrganizationId, RevokedUntilAccepted, SsoConfig, SsoLink, TwoFactor, TwoStepScope,
            UnacceptedMembership, UserId,
            keykeeper_recovery::{
                AccountRecovery, CANCELED_BY_NOT_ME, RecoveryCode, RecoveryRequest, RecoverySession, RequestKind,
                RequestState, StateChange, StateChanged, Strict,
            },
            keykeeper_recovery_sign_ins::{DeviceProof, DeviceSession},
            keykeeper_recovery_steps::DeviceOut,
            keykeeper_roles::{self, CANT_DO_THAT_HERE, CustomPermissions},
            sso_hash,
        },
        schema::{auth_requests, devices},
    },
};

const ADDRESS: &str = "203.0.113.7";

fn link(token: &str) -> Json<LinkData> {
    Json(LinkData {
        token: token.to_owned(),
    })
}

async fn history(user: &User, conn: &DbConn) -> Vec<SignInRecord> {
    SignInRecord::find_by_user(&user.uuid, conn).await.unwrap()
}

/// A sign-in on `device` at `at`, with its "This wasn't me" token.
async fn signed_in_at(user: &User, device: &Device, how: SignInHow, at: NaiveDateTime, conn: &DbConn) -> String {
    let sign_in = SignInRecord::new(&user.uuid, device, how, ADDRESS, at);
    sign_in.insert(conn).await.unwrap();
    let (not_me, token) = NotMeToken::new(&sign_in, at);
    not_me.insert(conn).await.unwrap();
    token
}

async fn must_change(user: &UserId, conn: &DbConn) -> bool {
    AccountRecovery::find(user, conn).await.unwrap().is_some_and(|a| a.must_change_password)
}

/// Each way to sign in adds its row, with how, the address, and a second step
/// that counts; an organization's API key signs nobody in.
async fn every_sign_in_is_kept(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    let mut laptop = session(&ana, "laptop", &conn).await.device;
    let from: IpAddr = ADDRESS.parse().unwrap();
    for (method, second_step) in [
        (AuthMethod::Password, None),
        (AuthMethod::Sso, Some(RequestSecondStep::SecurityKey)),
        (AuthMethod::AuthRequest, Some(RequestSecondStep::Authenticator)),
        (AuthMethod::UserApiKey, None),
        (AuthMethod::OrgApiKey, None),
    ] {
        let told = signing_in(&ana, &laptop, &method, Shown::second_step(second_step), &from, &conn).await;
        assert!(!told.by_email, "this server sends no email, so it told nobody: {method:?}");
        assert_eq!(told.kept.is_some(), method != AuthMethod::OrgApiKey);
        laptop.save_signed_in(&ana, told.kept, &conn).await.unwrap();
    }
    let mut kept: Vec<(String, Option<String>)> =
        history(&ana, &conn).await.into_iter().map(|s| (s.how, s.second_step)).collect();
    kept.sort();
    let text = |s: &str| Some(s.to_owned());
    assert_eq!(
        kept,
        [
            ("api-key".to_owned(), None),
            ("device".to_owned(), text("authenticator")),
            ("password".to_owned(), None),
            ("sso".to_owned(), text("security-key")),
        ]
    );
    let row = &history(&ana, &conn).await[0];
    assert_eq!((row.ip.as_str(), row.device_type, row.device_name.as_str()), (ADDRESS, 10, "firefox"));
}

crate::on_each_database!(kept, 1, every_sign_in_is_kept);

/// A sign-in's session and its row are saved together or not at all: not when
/// the row can't be kept, when the master password it was checked with was
/// changed meanwhile, or when its device was signed out meanwhile, which stays
/// signed out.
async fn a_session_and_its_row_are_one(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    session(&ana, "laptop", &conn).await;
    let laptop = DeviceId::from("laptop".to_owned());
    let read = async || Device::find_by_uuid_and_user(&laptop, &ana.uuid, &conn).await;
    let now = Utc::now().naive_utc();
    let row = |device: &Device| SignInRecord::new(&ana.uuid, device, SignInHow::Password, ADDRESS, now);
    let kept = |sign_in: SignInRecord| {
        let (link, _) = NotMeToken::new(&sign_in, now);
        Some(KeptSignIn {
            sign_in,
            not_me: Some(link),
            approved_by: None,
        })
    };

    let mut device = read().await.unwrap();
    let good = row(&device);
    device.save_signed_in(&ana, kept(good.clone()), &conn).await.unwrap();
    assert_eq!(history(&ana, &conn).await.len(), 1);

    // The same row again can't be kept.
    let before = conn.every_row().await;
    let mut device = read().await.unwrap();
    device.refresh_token = "another session".to_owned();
    assert!(device.save_signed_in(&ana, kept(good), &conn).await.is_err());
    assert_eq!(conn.every_row().await, before, "no session without its row");

    let mut stale = User::find_by_uuid(&ana.uuid, &conn).await.unwrap();
    stale.security_stamp = "an older stamp".to_owned();
    let refused = device.save_signed_in(&stale, kept(row(&device)), &conn).await.unwrap_err();
    assert_eq!(refused.message(), "Your account changed while you were signing in. Try again.");
    assert_eq!((refused.status_code(), conn.every_row().await), (400, before));

    RecoveryRequest::sign_device_out(&ana.uuid, &laptop, None, now, &conn).await.unwrap();
    let before = conn.every_row().await;
    assert!(device.save_signed_in(&ana, kept(row(&device)), &conn).await.is_err());
    assert_eq!(conn.every_row().await, before);
}

crate::on_each_database!(one_transaction, 1, a_session_and_its_row_are_one);

/// A sign-in with the master password and the cancel email's link at the same
/// moment: the link waits for the sign-in, sees it, and refuses.
async fn a_sign_in_and_the_link_at_once(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    let mut laptop = session(&ana, "laptop", &conn).await.device;
    let request = waiting(&ana, RequestKind::Code, None, &conn).await;
    let now = Utc::now().naive_utc();
    RecoveryRequest::cancel_from(&ana.uuid, &request.uuid, &laptop.uuid, sso_hash("out"), now, &conn).await.unwrap();

    let other = pool.another_request().await;
    let sign_in = SignInRecord::new(&ana.uuid, &laptop, SignInHow::Password, ADDRESS, Utc::now().naive_utc());
    let kept = KeptSignIn {
        sign_in,
        not_me: None,
        approved_by: None,
    };
    laptop.save_signed_in(&ana, Some(kept), &other).await.unwrap();
    let committed = other.commit_after(std::time::Duration::from_millis(300));
    let out = RecoveryRequest::sign_device_out(&ana.uuid, &laptop.uuid, Some(&request.uuid), now, &conn).await;
    committed.await.unwrap();
    assert!(matches!(out.unwrap(), DeviceOut::ProvedItself));
    assert!(Device::find_by_uuid_and_user(&laptop.uuid, &ana.uuid, &conn).await.is_some());
}

crate::on_each_database!(at_once, 2, a_sign_in_and_the_link_at_once);

/// The history is the session's own account's, newest first, and only the
/// last 90 days, whether or not the job has run; the job deletes the rest,
/// and links that ran out, and nothing else.
async fn the_last_90_days_of_her_own(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    let ben = account("ben@example.test", None, &conn).await;
    let laptop = session(&ana, "laptop", &conn).await.device;
    let gone = Device::new(DeviceId::from("gone".to_owned()), ana.uuid.clone(), "firefox".to_owned(), 10);
    let bens = session(&ben, "bens", &conn).await.device;
    let now = Utc::now().naive_utc();
    let ago = |days: i64| now - TimeDelta::days(days);
    let late = ago(90) - TimeDelta::minutes(1);
    signed_in_at(&ana, &laptop, SignInHow::Password, late, &conn).await;
    signed_in_at(&ana, &gone, SignInHow::SingleSignOn, ago(89), &conn).await;
    signed_in_at(&ana, &laptop, SignInHow::Password, ago(1), &conn).await;
    signed_in_at(&ben, &bens, SignInHow::Password, ago(2), &conn).await;

    let shown = sign_ins(session(&ana, "laptop", &conn).await, pool.get().await.unwrap()).await.unwrap().into_inner();
    let rows: Vec<(&str, &str, bool, bool)> = shown["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            (
                row["deviceIdentifier"].as_str().unwrap(),
                row["how"].as_str().unwrap(),
                row["thisDevice"].as_bool().unwrap(),
                row["canSignOut"].as_bool().unwrap(),
            )
        })
        .collect();
    assert_eq!(rows, [("laptop", "password", true, true), ("gone", "sso", false, false)]);
    let first = &shown["data"][0];
    assert_eq!((&first["device"], &first["ipAddress"]), (&json!("Web vault in Firefox"), &json!(ADDRESS)));
    assert!(!shown.to_string().contains("bens"), "nobody else's");

    let counts = async || {
        conn.run(|conn| {
            let rows: i64 = keykeeper_sign_in_history::table.count().get_result(conn).unwrap();
            let links: i64 = keykeeper_not_me_tokens::table.count().get_result(conn).unwrap();
            (rows, links)
        })
        .await
    };
    assert_eq!(counts().await, (4, 4));
    clock::run(now, &conn).await;
    // The row past 90 days took its link with it, and the one from 89 days
    // ago lost its link, good for 7.
    assert_eq!(counts().await, (3, 2));
    clock::run(now + TimeDelta::days(1) + TimeDelta::minutes(1), &conn).await;
    assert_eq!(counts().await, (2, 2));
    ana.delete(&conn).await.unwrap();
    assert_eq!(counts().await, (1, 1), "her history goes with her account, and Ben's stays");
}

crate::on_each_database!(ninety_days, 2, the_last_90_days_of_her_own);

/// "Sign out this device": the device goes with its session, the token it's
/// known by, and an approval it hasn't used, and every request it started is
/// canceled (M1). Nothing of another device's, and no other account's device.
async fn signing_a_device_out(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    let ben = account("ben@example.test", None, &conn).await;
    let laptop = session(&ana, "laptop", &conn).await.device;
    let phone = session(&ana, "phone", &conn).await.device;
    session(&ben, "bens", &conn).await;
    let now = Utc::now().naive_utc();
    let known = KnownDeviceToken::issue(&ana.uuid, &laptop.uuid, now, &conn).await;
    for device in ["laptop", "phone"] {
        let approved = AuthRequest::new(
            ana.uuid.clone(),
            DeviceId::from(device.to_owned()),
            10,
            ADDRESS.to_owned(),
            "an access code".to_owned(),
            "a public key".to_owned(),
        );
        approved.save(&conn).await.unwrap();
    }
    let laptops = waiting(&ana, RequestKind::PinReset, Some(&laptop), &conn).await;
    let phones = waiting(&ana, RequestKind::PinReset, Some(&phone), &conn).await;

    for other in ["bens", "nothing"] {
        let before = conn.every_row().await;
        let headers = session(&ana, "phone", &conn).await;
        let answer = sign_out(DeviceId::from(other.to_owned()), headers, pool.get().await.unwrap()).await;
        let (status, body) = refused(answer);
        assert_eq!((status, body["message"].as_str()), (404, Some(NOT_SIGNED_IN)), "{other}");
        assert_eq!(conn.every_row().await, before, "{other}");
    }

    let headers = session(&ana, "phone", &conn).await;
    let out = sign_out(laptop.uuid.clone(), headers, pool.get().await.unwrap()).await.unwrap().into_inner();
    assert_eq!(out["signedOut"], "Web vault in Firefox");
    assert!(Device::find_by_uuid_and_user(&laptop.uuid, &ana.uuid, &conn).await.is_none());
    assert!(!KnownDeviceToken::matches(&ana.uuid, &laptop.uuid, &known, &conn).await);
    assert_eq!(state(&laptops, &conn).await, Some(RequestState::Canceled));
    assert_eq!(state(&phones, &conn).await, Some(RequestState::Waiting));
    let left: Vec<String> = conn
        .run(|conn| auth_requests::table.select(auth_requests::request_device_identifier).load(conn).unwrap())
        .await;
    // PostgreSQL keeps these at a fixed 36 characters, a real id's length.
    let left: Vec<&str> = left.iter().map(|id| id.trim_end()).collect();
    assert_eq!(left, ["phone"], "an approval it hadn't used");
    assert!(Device::find_by_uuid_and_user(&phone.uuid, &ana.uuid, &conn).await.is_some());

    // A device signs itself out the same way.
    let headers = session(&ana, "phone", &conn).await;
    sign_out(phone.uuid.clone(), headers, pool.get().await.unwrap()).await.unwrap();
    assert!(Device::find_by_uuid_and_user(&phone.uuid, &ana.uuid, &conn).await.is_none());
    assert_eq!(state(&phones, &conn).await, Some(RequestState::Canceled));
    assert!(!must_change(&ana.uuid, &conn).await);
}

crate::on_each_database!(sign_out_device, 2, signing_a_device_out);

/// "This wasn't me": the page learns what the link is about and changes
/// nothing; then the device goes, every request is canceled, waiting or
/// released, with its recovery sessions, and the account's next unlock asks
/// for a new master password. Once, for 7 days, and only with that token.
async fn this_wasnt_me(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    let laptop = session(&ana, "laptop", &conn).await.device;
    let phone = session(&ana, "phone", &conn).await.device;
    let now = Utc::now().naive_utc();
    let token = signed_in_at(&ana, &laptop, SignInHow::Password, now, &conn).await;
    let old = signed_in_at(&ana, &laptop, SignInHow::Password, now - TimeDelta::days(7), &conn).await;
    let phones = waiting(&ana, RequestKind::Code, Some(&phone), &conn).await;
    let (recovery, _) = RecoverySession::new(&phones.uuid, now);
    recovery.insert(&conn).await.unwrap();
    let by_policy = {
        let mut request = waiting(&ana, RequestKind::StrictOff, None, &conn).await;
        request.started_by_policy = true;
        let id = request.uuid.clone();
        conn.run(move |conn| {
            use crate::db::keykeeper_schema::keykeeper_recovery_requests as requests;
            diesel::update(requests::table.filter(requests::uuid.eq(id)))
                .set(requests::started_by_policy.eq(true))
                .execute(conn)
                .unwrap()
        })
        .await;
        request
    };

    let before = conn.every_row().await;
    for wrong in ["", "nothing", &sso_hash(&token), &old] {
        for about in [true, false] {
            let (data, conn) = (link(wrong), pool.get().await.unwrap());
            let answer = if about {
                not_me_about(data, ip(), conn).await
            } else {
                not_me(data, ip(), conn).await
            };
            let (status, body) = refused(answer);
            assert_eq!((status, body["message"].as_str()), (404, Some(LINK_DOESNT_WORK)), "{wrong}");
        }
    }
    let about = not_me_about(link(&token), ip(), pool.get().await.unwrap()).await.unwrap().into_inner();
    assert_eq!(
        (&about["device"], &about["how"], &about["newPasswordSet"]),
        (&json!("Web vault in Firefox"), &json!("password"), &json!(false))
    );
    assert_eq!(conn.every_row().await, before, "asking what it's about changes nothing");

    let done = not_me(link(&token), ip(), pool.get().await.unwrap()).await.unwrap().into_inner();
    assert_eq!(
        (&done["signedOut"], &done["mustChangePassword"], &done["newPasswordSet"]),
        (&json!("Web vault in Firefox"), &json!(true), &json!(false))
    );
    assert!(Device::find_by_uuid_and_user(&laptop.uuid, &ana.uuid, &conn).await.is_none());
    assert!(Device::find_by_uuid_and_user(&phone.uuid, &ana.uuid, &conn).await.is_some(), "only that device");
    let canceled = RecoveryRequest::find(&phones.uuid, &conn).await.unwrap().unwrap();
    assert_eq!(
        (canceled.state(), canceled.canceled_by.as_deref()),
        (Some(RequestState::Canceled), Some(CANCELED_BY_NOT_ME))
    );
    assert!(canceled.new_password.is_none());
    assert_eq!(state(&by_policy, &conn).await, Some(RequestState::Waiting), "only the policy cancels its own");
    assert!(must_change(&ana.uuid, &conn).await);
    let mut profile = json!({});
    crate::db::models::keykeeper_recovery::put_in_profile(&mut profile, &ana.uuid, &conn).await.unwrap();
    assert_eq!(profile["keykeeperMustChangePassword"], true);
    assert_eq!(message(not_me(link(&token), ip(), pool.get().await.unwrap()).await), LINK_DOESNT_WORK, "once");
    assert_eq!(history(&ana, &conn).await.len(), 2, "her history stays");
}

crate::on_each_database!(wasnt_me, 2, this_wasnt_me);

/// After someone else's recovery, the same link signs their device out and
/// says a new master password was set. Whoever recovered set that master
/// password, and the person answering never knew it, so the account isn't
/// marked: every unlock would go to a page that asks for it (review RW2-1).
/// They set their own from a device that still unlocks instead. An account
/// with no master password isn't asked to change one either.
async fn after_a_recovery_and_without_a_password(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    let stranger = session(&ana, "stranger", &conn).await.device;
    let now = Utc::now().naive_utc();
    let token = signed_in_at(&ana, &stranger, SignInHow::Recovery, now, &conn).await;
    let done = not_me(link(&token), ip(), pool.get().await.unwrap()).await.unwrap().into_inner();
    assert_eq!((&done["newPasswordSet"], &done["mustChangePassword"]), (&json!(true), &json!(false)));
    assert!(Device::find_by_uuid_and_user(&stranger.uuid, &ana.uuid, &conn).await.is_none());
    assert!(!must_change(&ana.uuid, &conn).await, "nothing asks for a master password she never knew");

    let mut bo = User::new("bo@example.test", None);
    bo.create(&conn).await.unwrap();
    let laptop = session(&bo, "laptop", &conn).await.device;
    let token = signed_in_at(&bo, &laptop, SignInHow::SingleSignOn, now, &conn).await;
    let done = not_me(link(&token), ip(), pool.get().await.unwrap()).await.unwrap().into_inner();
    assert_eq!(done["mustChangePassword"], false);
    assert!(!must_change(&bo.uuid, &conn).await);
}

crate::on_each_database!(after_recovery, 2, after_a_recovery_and_without_a_password);

/// A recovery of `kind` that `device` finished `days` ago, with no end of the
/// account's sessions since, as a finish leaves it (`not_me_open`).
async fn recovered_on(user: &User, kind: RequestKind, device: &Device, days: i64, conn: &DbConn) -> RecoveryRequest {
    let request = waiting(user, kind, Some(device), conn).await;
    let (id, at) = (request.uuid.clone(), Utc::now().naive_utc() - TimeDelta::days(days));
    conn.run(move |conn| {
        use crate::db::keykeeper_schema::keykeeper_recovery_requests as requests;
        diesel::update(requests::table.filter(requests::uuid.eq(id)))
            .set((
                requests::state.eq(RequestState::Done.as_str()),
                requests::finished_at.eq(Some(at)),
                requests::not_me_open.eq(true),
            ))
            .execute(conn)
            .unwrap()
    })
    .await;
    RecoveryRequest::find(&request.uuid, conn).await.unwrap().unwrap()
}

/// "This wasn't me" from a signed-in device, answering the notice its sign-in
/// carried of a recovery another device finished, does what the email's link
/// does for that device: it goes, with the token it's known by, every request
/// is canceled, and the email and every device hear of it. The account's next
/// unlock asks for a new master password only where that recovery set none
/// (a lost second step's): a code's, a helper's, or a reset's set one the
/// person never knew (review RW2-1). It acts once for each recovery: asked
/// again, it answers as it did and does nothing more (review RW2-3). Only for
/// one of the account's own recoveries that finished in the last 90 days on
/// another device: the same 404 for any other request, and nothing changes.
async fn this_wasnt_me_from_a_signed_in_device(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    // An address of this test's own: what was sent is kept by address.
    let email = &format!("ana-{}@example.test", crate::util::get_uuid());
    let ana = account(email, None, &conn).await;
    let laptop = session(&ana, "laptop", &conn).await.device;
    let stranger = session(&ana, "stranger", &conn).await.device;
    let phone = session(&ana, "phone", &conn).await.device;
    let now = Utc::now().naive_utc();
    let known = KnownDeviceToken::issue(&ana.uuid, &stranger.uuid, now, &conn).await;
    let recovered = recovered_on(&ana, RequestKind::Code, &stranger, 1, &conn).await;

    let ben = account("recovered-ben@example.test", None, &conn).await;
    let bens_device = session(&ben, "bens", &conn).await.device;
    let bens = recovered_on(&ben, RequestKind::Code, &bens_device, 1, &conn).await;
    let too_old = recovered_on(&ana, RequestKind::PinReset, &stranger, 91, &conn).await;
    let own = recovered_on(&ana, RequestKind::Code, &laptop, 1, &conn).await;
    let not_a_recovery = recovered_on(&ana, RequestKind::StrictOff, &stranger, 1, &conn).await;
    let canceled = waiting(&ana, RequestKind::Code, Some(&stranger), &conn).await;
    let cancel = StateChange::Cancel {
        by: "phone".to_owned(),
    };
    RecoveryRequest::change_state(&canceled.uuid, cancel, now, &conn).await.unwrap();
    let open = waiting(&ana, RequestKind::Code, Some(&phone), &conn).await;

    let before = conn.every_row().await;
    for (what, id) in [
        ("another account's", bens.uuid.as_str()),
        ("an unknown one", "nothing"),
        ("one that finished 91 days ago", too_old.uuid.as_str()),
        ("one this device finished", own.uuid.as_str()),
        ("one that isn't a recovery", not_a_recovery.uuid.as_str()),
        ("one that was canceled", canceled.uuid.as_str()),
        ("one that's open", open.uuid.as_str()),
    ] {
        let headers = session(&ana, "laptop", &conn).await;
        let (status, body) = refused(recovered_not_me(id, headers, pool.get().await.unwrap()).await);
        assert_eq!((status, body["message"].as_str()), (404, Some(NOT_ANSWERABLE)), "{what}");
        assert_eq!(conn.every_row().await, before, "{what}");
    }
    assert!(sent(email).is_empty(), "nobody was told anything");

    let headers = session(&ana, "laptop", &conn).await;
    let done = recovered_not_me(&recovered.uuid, headers, pool.get().await.unwrap()).await.unwrap().into_inner();
    let answer = json!({
        "signedOut": "Web vault in Firefox",
        "mustChangePassword": false,
        "newPasswordSet": true,
        "object": "keykeeperNotMe",
    });
    assert_eq!(done, answer);
    assert!(Device::find_by_uuid_and_user(&stranger.uuid, &ana.uuid, &conn).await.is_none());
    assert!(!KnownDeviceToken::matches(&ana.uuid, &stranger.uuid, &known, &conn).await);
    for stays in [&laptop, &phone] {
        assert!(Device::find_by_uuid_and_user(&stays.uuid, &ana.uuid, &conn).await.is_some(), "{}", stays.uuid);
    }
    assert!(Device::find_by_uuid_and_user(&bens_device.uuid, &ben.uuid, &conn).await.is_some());
    let open = RecoveryRequest::find(&open.uuid, &conn).await.unwrap().unwrap();
    assert_eq!((open.state(), open.canceled_by.as_deref()), (Some(RequestState::Canceled), Some(CANCELED_BY_NOT_ME)));
    assert!(!must_change(&ana.uuid, &conn).await, "the code's recovery set a master password she never knew");
    assert!(!must_change(&ben.uuid, &conn).await);
    let told = sent(email);
    assert!(
        told.iter().any(|notice| notice.starts_with("NotMe") && notice.contains("Web vault in Firefox")),
        "{told:?}"
    );
    assert!(told.iter().any(|notice| notice.starts_with("Canceled")), "{told:?}");

    // Again, from another device, with a request of hers waiting now and a
    // tab that stays unlocked across a reload: it answers as it did, and
    // nothing changes, nobody is told, nothing is canceled, no tab locks.
    let waits = waiting(&ana, RequestKind::Code, Some(&phone), &conn).await;
    let tab = crate::util::get_uuid().replace('-', "");
    super::super::keykeeper_reload_keys::keep_for_test(&ana.uuid, &phone.uuid, &tab);
    let headers = session(&ana, "phone", &conn).await;
    let told = sent(email).len();
    let before = conn.every_row().await;
    let again = recovered_not_me(&recovered.uuid, headers, pool.get().await.unwrap()).await.unwrap().into_inner();
    assert_eq!(again, answer);
    assert_eq!(conn.every_row().await, before, "a second time does nothing");
    assert_eq!(sent(email).len(), told, "nobody is told again");
    assert_eq!(state(&waits, &conn).await, Some(RequestState::Waiting));
    assert!(super::super::keykeeper_reload_keys::kept_for_test(&tab), "no tab locks");

    // A lost second step's recovery set no new master password, so the
    // person knows the current one and is asked for a new one; a reset's set
    // one, which nobody asks her for.
    for (kind, new_password) in [(RequestKind::PinReset, true), (RequestKind::SecondStep, false)] {
        let stranger = session(&ana, "stranger", &conn).await.device;
        let recovered = recovered_on(&ana, kind, &stranger, 89, &conn).await;
        let headers = session(&ana, "laptop", &conn).await;
        let done = recovered_not_me(&recovered.uuid, headers, pool.get().await.unwrap()).await.unwrap().into_inner();
        assert_eq!(done["newPasswordSet"], new_password, "{kind:?}");
        assert_eq!(done["mustChangePassword"], !new_password, "{kind:?}");
        assert_eq!(must_change(&ana.uuid, &conn).await, !new_password, "{kind:?}");
        assert!(Device::find_by_uuid_and_user(&stranger.uuid, &ana.uuid, &conn).await.is_none(), "{kind:?}");
    }
}

crate::on_each_database!(wasnt_me_signed_in, 2, this_wasnt_me_from_a_signed_in_device);

/// "This wasn't me", from the email's link or from a signed-in device, ends
/// every web vault tab's reload key of the account, on every device, not only
/// the one it signs out: a tab still open elsewhere finds its vault locked at
/// its next reload, and its lock screen asks for a new master password. A
/// same-tab reload passes no lock screen otherwise. Another account's tabs
/// keep theirs.
async fn not_me_ends_every_reload_key(pool: DbPool) {
    use super::super::keykeeper_reload_keys::{keep_for_test, kept_for_test};
    let tab = || crate::util::get_uuid().replace('-', "");
    let conn = pool.get().await.unwrap();
    let ana = account(&format!("ana-{}@example.test", tab()), None, &conn).await;
    let laptop = session(&ana, "laptop", &conn).await.device;
    let phone = session(&ana, "phone", &conn).await.device;
    let stranger = session(&ana, "stranger", &conn).await.device;
    let ben = account(&format!("ben-{}@example.test", tab()), None, &conn).await;
    let bens = session(&ben, "laptop", &conn).await.device;
    let (laptops, phones, bens_tab) = (tab(), tab(), tab());
    keep_for_test(&ana.uuid, &laptop.uuid, &laptops);
    keep_for_test(&ana.uuid, &phone.uuid, &phones);
    keep_for_test(&ben.uuid, &bens.uuid, &bens_tab);

    let token = signed_in_at(&ana, &stranger, SignInHow::Password, Utc::now().naive_utc(), &conn).await;
    not_me(link(&token), ip(), pool.get().await.unwrap()).await.unwrap();
    assert!(!kept_for_test(&laptops) && !kept_for_test(&phones), "every tab of hers, on every device");
    assert!(kept_for_test(&bens_tab), "not another account's");

    // The same from a signed-in device, for a recovery another device finished.
    let (laptops, phones) = (tab(), tab());
    keep_for_test(&ana.uuid, &laptop.uuid, &laptops);
    keep_for_test(&ana.uuid, &phone.uuid, &phones);
    let thief = session(&ana, "thief", &conn).await.device;
    let recovered = recovered_on(&ana, RequestKind::Code, &thief, 1, &conn).await;
    let headers = session(&ana, "phone", &conn).await;
    recovered_not_me(&recovered.uuid, headers, pool.get().await.unwrap()).await.unwrap();
    assert!(!kept_for_test(&laptops) && !kept_for_test(&phones), "from a signed-in device too");
    assert!(kept_for_test(&bens_tab));
}

crate::on_each_database!(not_me_reload_keys, 2, not_me_ends_every_reload_key);

/// Once the account's sessions end after a recovery (a new master password,
/// "Sign out everywhere"), "This wasn't me" from a signed-in device can't
/// answer that recovery any more, as its email's link can't: every device was
/// signed out then, that one too, and answering now would only ask for yet
/// another new master password and cancel what waits now. The person is told
/// so, and nothing changes. One already answered answers as it did, and
/// changes nothing either. A recovery that finished after can be answered.
async fn not_me_for_a_recovery_ends_with_the_sessions(pool: DbPool) {
    use super::super::keykeeper_recovery::tests::{NEW_PASSWORD, fresh};
    use crate::db::models::{Credentials, keykeeper_recovery::CANCELED_BY_PASSWORD_CHANGE};
    for what in ["a new master password", "sign out everywhere"] {
        let conn = pool.get().await.unwrap();
        let ana = account(&format!("{}@example.test", what.replace(' ', "-")), None, &conn).await;
        let stranger = session(&ana, "stranger", &conn).await.device;
        let unanswered = recovered_on(&ana, RequestKind::SecondStep, &stranger, 1, &conn).await;
        let other = session(&ana, "other", &conn).await.device;
        let answered = recovered_on(&ana, RequestKind::SecondStep, &other, 1, &conn).await;
        let headers = session(&ana, "laptop", &conn).await;
        let first = recovered_not_me(&answered.uuid, headers, pool.get().await.unwrap()).await.unwrap().into_inner();
        assert!(must_change(&ana.uuid, &conn).await, "{what}");

        let mut changed = fresh(&ana, &conn).await;
        if what == "sign out everywhere" {
            changed.end_sessions_now(&conn).await.unwrap();
        } else {
            let read = Credentials::of(&changed);
            changed.set_password(NEW_PASSWORD, None, true, None, &conn).await.unwrap();
            changed.save_canceling(&read, Some(CANCELED_BY_PASSWORD_CHANGE), &conn).await.unwrap();
            assert!(!must_change(&ana.uuid, &conn).await, "the new one cleared the mark");
        }
        // She's signed in again, and a request of hers waits now.
        let headers = session(&ana, "laptop", &conn).await;
        let open = waiting(&ana, RequestKind::Code, Some(&headers.device), &conn).await;
        let before = conn.every_row().await;
        let (status, body) = refused(recovered_not_me(&unanswered.uuid, headers, pool.get().await.unwrap()).await);
        assert_eq!((status, body["message"].as_str()), (400, Some(SESSIONS_ENDED_SINCE)), "{what}");
        assert_eq!(conn.every_row().await, before, "{what}: nothing changes");
        let headers = session(&ana, "laptop", &conn).await;
        let again = recovered_not_me(&answered.uuid, headers, pool.get().await.unwrap()).await.unwrap().into_inner();
        assert_eq!(again, first, "{what}: as it answered");
        assert_eq!(conn.every_row().await, before, "{what}: nothing changes");
        assert_eq!(state(&open, &conn).await, Some(RequestState::Waiting), "{what}");

        let thief = session(&ana, "thief", &conn).await.device;
        let later = recovered_on(&ana, RequestKind::SecondStep, &thief, 0, &conn).await;
        let headers = session(&ana, "laptop", &conn).await;
        let done = recovered_not_me(&later.uuid, headers, pool.get().await.unwrap()).await.unwrap().into_inner();
        assert_eq!(done["mustChangePassword"], true, "{what}: one after works");
    }
}

crate::on_each_database!(not_me_sessions_ended, 2, not_me_for_a_recovery_ends_with_the_sessions);

/// Each emailed link does its one thing: the token that cancels a request, the
/// one that signs the canceler out, and a "This wasn't me" one are never each
/// other.
async fn each_link_does_one_thing(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    let laptop = session(&ana, "laptop", &conn).await.device;
    let now = Utc::now().naive_utc();
    let not_me_token = signed_in_at(&ana, &laptop, SignInHow::DeviceApproval, now, &conn).await;
    let mut open = waiting(&ana, RequestKind::PinReset, Some(&laptop), &conn).await;
    let cancel_token = open.new_cancel_token();
    super::super::keykeeper_recovery::tests::set_links(&open, &conn).await;
    let other = waiting(&ana, RequestKind::Code, None, &conn).await;
    RecoveryRequest::cancel_from(&ana.uuid, &other.uuid, &laptop.uuid, sso_hash("out"), now, &conn).await.unwrap();

    for token in [cancel_token.as_str(), "out"] {
        assert!(NotMeLink::find(token, now, &conn).await.unwrap().is_none(), "{token}");
    }
    for token in [not_me_token.as_str(), "out"] {
        assert!(RecoveryRequest::find_by_cancel_link(&sso_hash(token), &conn).await.unwrap().is_none(), "{token}");
    }
    for token in [not_me_token.as_str(), &cancel_token] {
        assert!(RecoveryRequest::find_by_sign_out_link(&sso_hash(token), now, &conn).await.unwrap().is_none());
    }
    assert!(RecoveryRequest::find_by_cancel_link(&sso_hash(&cancel_token), &conn).await.unwrap().is_some());
    assert!(NotMeLink::find(&not_me_token, now, &conn).await.unwrap().is_some());
}

crate::on_each_database!(one_thing, 1, each_link_does_one_thing);

/// The cancel email's "sign that device out" refuses a device that has shown
/// the master password, or a second step that counts, since the request
/// started (M2), leaves the link as it is, and signs any other out, once.
async fn who_an_email_can_sign_out(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    for (n, how, second_step, minutes, proved) in [
        (0, SignInHow::Password, None, 1, true),
        (1, SignInHow::Recovery, None, 1, true),
        (2, SignInHow::SingleSignOn, Some(RequestSecondStep::SecurityKey), 1, true),
        (3, SignInHow::DeviceApproval, Some(RequestSecondStep::Authenticator), 1, true),
        (4, SignInHow::Password, Some(RequestSecondStep::SecurityKey), -1, false),
        (5, SignInHow::SingleSignOn, None, 1, false),
        (6, SignInHow::DeviceApproval, None, 1, false),
        (7, SignInHow::ApiKey, None, 1, false),
    ] {
        let user = account(&format!("person-{n}@example.test"), None, &conn).await;
        let laptop = session(&user, "laptop", &conn).await.device;
        let phone = session(&user, "phone", &conn).await.device;
        let request = waiting(&user, RequestKind::Code, None, &conn).await;
        let now = Utc::now().naive_utc();
        RecoveryRequest::cancel_from(&user.uuid, &request.uuid, &laptop.uuid, sso_hash("out"), now, &conn)
            .await
            .unwrap();
        let at = request.created_at + TimeDelta::minutes(minutes);
        for (device, how, second_step) in [
            (&laptop, how, second_step),
            // Another device's proof is its own.
            (&phone, SignInHow::Password, Some(RequestSecondStep::Authenticator)),
        ] {
            let sign_in = SignInRecord::new(&user.uuid, device, how, ADDRESS, at).with_second_step(second_step);
            sign_in.insert(&conn).await.unwrap();
        }
        let before = conn.every_row().await;
        let out = async || {
            RecoveryRequest::sign_device_out(&user.uuid, &laptop.uuid, Some(&request.uuid), now, &conn).await.unwrap()
        };
        if proved {
            assert!(matches!(out().await, DeviceOut::ProvedItself), "{how:?} {second_step:?}");
            assert_eq!(conn.every_row().await, before, "{how:?}: nothing changes, the link included");
        } else {
            assert!(matches!(out().await, DeviceOut::SignedOut(_)), "{how:?} {second_step:?} {minutes}");
            assert!(Device::find_by_uuid_and_user(&laptop.uuid, &user.uuid, &conn).await.is_none());
            assert!(Device::find_by_uuid_and_user(&phone.uuid, &user.uuid, &conn).await.is_some());
            assert!(matches!(out().await, DeviceOut::LinkUsed), "once");
        }
    }
}

crate::on_each_database!(by_email, 1, who_an_email_can_sign_out);

/// A request that read the device just before it was signed out, a refresh
/// or a new push address, doesn't bring it back, or an old refresh token.
async fn a_session_that_ended_stays_ended(pool: DbPool) {
    crate::auth::signing_key_for_tests();
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    let now = Utc::now().naive_utc();
    let copy = async |id: &str| Device::find_by_uuid_and_user(&DeviceId::from(id.to_owned()), &ana.uuid, &conn).await;

    let laptop = session(&ana, "laptop", &conn).await.device;
    let mut read = copy("laptop").await.unwrap();
    assert!(read.session_used(&conn).await.unwrap() && read.save_push(&conn).await.unwrap());
    RecoveryRequest::sign_device_out(&ana.uuid, &laptop.uuid, None, now, &conn).await.unwrap();
    assert!(!read.session_used(&conn).await.unwrap() && !read.save_push(&conn).await.unwrap());
    assert!(copy("laptop").await.is_none(), "still signed out");

    session(&ana, "phone", &conn).await;
    let mut read = copy("phone").await.unwrap();
    let tokens = crate::auth::AuthTokens::new(&read, &ana, AuthMethod::Password, Some("web".to_owned()));
    let refresh = async || -> ApiResult<()> {
        crate::auth::refresh_tokens(&ip(), &tokens.refresh_token(), Some("web".to_owned()), &conn).await.map(drop)
    };
    refresh().await.unwrap();
    let mut other = User::find_by_uuid(&ana.uuid, &conn).await.unwrap();
    other.end_sessions_now(&conn).await.unwrap();
    assert!(!read.session_used(&conn).await.unwrap() && !read.save_push(&conn).await.unwrap());
    assert_ne!(copy("phone").await.unwrap().refresh_token, read.refresh_token);
    assert!(refresh().await.is_err());
}

crate::on_each_database!(stays_ended, 1, a_session_that_ended_stays_ended);

/// A device that was signed out is a new one the next time, so what the
/// account's two-step login or new-device check let through before counts for
/// nothing: its row, its remembered two-step login, and a check of its own
/// that was approved and not used.
async fn a_new_device_the_next_time(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    authenticator(&ana, &conn).await;
    let mut laptop = session(&ana, "laptop", &conn).await.device;
    laptop.twofactor_remember = Some("remembered".to_owned());
    laptop.save(true, &conn).await.unwrap();
    let now = Utc::now().naive_utc();
    let (id, user) = (laptop.uuid.clone(), ana.uuid.clone());
    conn.run(move |conn| {
        diesel::insert_into(new_device_checks::table)
            .values((
                new_device_checks::uuid.eq("a-check"),
                new_device_checks::user_uuid.eq(user),
                new_device_checks::device_uuid.eq(id),
                new_device_checks::device_type.eq(10),
                new_device_checks::device_name.eq("firefox"),
                new_device_checks::ip.eq(ADDRESS),
                new_device_checks::token_hash.eq("hash"),
                new_device_checks::number.eq(42),
                new_device_checks::created_at.eq(now),
                new_device_checks::expires_at.eq(now + TimeDelta::minutes(10)),
                new_device_checks::approved_at.eq(Some(now)),
                new_device_checks::code_sends.eq(0),
                new_device_checks::code_tries.eq(0),
            ))
            .execute(conn)
            .unwrap()
    })
    .await;
    let token = signed_in_at(&ana, &laptop, SignInHow::Password, now, &conn).await;
    not_me(link(&token), ip(), pool.get().await.unwrap()).await.unwrap();
    let left: (i64, i64) = conn
        .run(|conn| {
            (
                new_device_checks::table.count().get_result(conn).unwrap(),
                devices::table.count().get_result(conn).unwrap(),
            )
        })
        .await;
    assert_eq!(left, (0, 0));
}

crate::on_each_database!(new_again, 2, a_new_device_the_next_time);

/// An approval `approver` gave `asking`'s sign-in, not used yet.
fn approval_by(user: &User, approver: &Device, asking: &str) -> AuthRequest {
    let mut approval = AuthRequest::new(
        user.uuid.clone(),
        DeviceId::from(asking.to_owned()),
        10,
        ADDRESS.to_owned(),
        "an access code".to_owned(),
        "a public key".to_owned(),
    );
    approval.approved = Some(true);
    approval.enc_key = Some("2.the user key".to_owned());
    approval.response_device_id = Some(approver.uuid.clone());
    approval.response_date = Some(Utc::now().naive_utc());
    approval
}

/// `id` signs in, with `approver`'s approval or none.
async fn signs_in_on(user: &User, id: &str, approver: Option<&Device>, conn: &DbConn) -> Device {
    let mut device = Device::new(DeviceId::from(id.to_owned()), user.uuid.clone(), "firefox".to_owned(), 10);
    let how = if approver.is_some() {
        SignInHow::DeviceApproval
    } else {
        SignInHow::Password
    };
    let kept = KeptSignIn {
        sign_in: SignInRecord::new(&user.uuid, &device, how, ADDRESS, Utc::now().naive_utc()),
        not_me: None,
        approved_by: approver.map(|device| device.uuid.clone()),
    };
    device.save_signed_in(user, Some(kept), conn).await.unwrap();
    device
}

async fn signed_in_still(user: &User, id: &str, conn: &DbConn) -> bool {
    Device::find_by_uuid_and_user(&DeviceId::from(id.to_owned()), &user.uuid, conn).await.is_some()
}

/// Whoever holds a device could have let someone else in with it.
/// Signing it out ends an approval it gave that wasn't used yet, and signs
/// out each device whose session came from its approval, and from theirs in
/// turn; not one that has signed in another way since. "This wasn't me" ends
/// every approval of the account, given or asked for.
async fn what_a_device_let_in_goes_with_it(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    let phone = session(&ana, "phone", &conn).await.device;
    let unused = approval_by(&ana, &phone, "thief");
    unused.save(&conn).await.unwrap();
    let tablet = signs_in_on(&ana, "tablet", Some(&phone), &conn).await;
    signs_in_on(&ana, "desk", Some(&tablet), &conn).await;
    // The TV got in with the phone's approval once, then with its password.
    signs_in_on(&ana, "tv", Some(&phone), &conn).await;
    signs_in_on(&ana, "tv", None, &conn).await;

    let laptop = session(&ana, "laptop", &conn).await;
    sign_out(phone.uuid.clone(), laptop, pool.get().await.unwrap()).await.unwrap();
    assert!(AuthRequest::find_by_uuid_and_user(&unused.uuid, &ana.uuid, &conn).await.is_none(), "not redeemable");
    for (id, still) in [("phone", false), ("tablet", false), ("desk", false), ("tv", true), ("laptop", true)] {
        assert_eq!(signed_in_still(&ana, id, &conn).await, still, "{id}");
    }

    // "This wasn't me": every approval, the laptop's and a stranger's request.
    let token = signed_in_at(&ana, &tablet, SignInHow::DeviceApproval, Utc::now().naive_utc(), &conn).await;
    let laptop = session(&ana, "laptop", &conn).await.device;
    approval_by(&ana, &laptop, "another").save(&conn).await.unwrap();
    let asking = AuthRequest::new(
        ana.uuid.clone(),
        DeviceId::from("stranger".to_owned()),
        10,
        ADDRESS.to_owned(),
        "a code".to_owned(),
        "a key".to_owned(),
    );
    asking.save(&conn).await.unwrap();
    not_me(link(&token), ip(), pool.get().await.unwrap()).await.unwrap();
    let left: i64 = conn.run(|conn| auth_requests::table.count().get_result(conn).unwrap()).await;
    assert_eq!(left, 0);
}

crate::on_each_database!(let_in, 2, what_a_device_let_in_goes_with_it);

/// A sign-in takes only a device identifier "Sign out this device" can name
///: what the apps send, never anything its URL would refuse.
#[test]
fn device_identifiers_a_sign_in_takes() {
    use rocket::request::FromParam;
    for id in ["5f0e1d2c-3b4a-4958-8675-647382910abc", "laptop", "policy", "A-1", &"a".repeat(40)] {
        let device = DeviceId::from(id.to_owned());
        assert!(device.is_well_formed(), "{id}");
        assert!(DeviceId::from_param(id).is_ok(), "{id}");
    }
    for id in ["", "stealth_1", "device.1", "device:1", "a/b", "a b", "café", &"a".repeat(41)] {
        assert!(!DeviceId::from(id.to_owned()).is_well_formed(), "{id}");
    }
}

/// A device's identifier is kept apart from what else cancels a request
///: a session whose device calls itself "policy" can't cancel what an
/// organization's policy started, and one that calls itself "email" is told
/// as the device it is.
async fn a_device_named_like_a_cause(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    let by_policy = waiting(&ana, RequestKind::StrictOff, None, &conn).await;
    let id = by_policy.uuid.clone();
    conn.run(move |conn| {
        use crate::db::keykeeper_schema::keykeeper_recovery_requests as requests;
        diesel::update(requests::table.filter(requests::uuid.eq(id)))
            .set(requests::started_by_policy.eq(true))
            .execute(conn)
            .unwrap()
    })
    .await;
    let now = Utc::now().naive_utc();
    let policy = DeviceId::from("policy".to_owned());
    let tried = RecoveryRequest::cancel_from(&ana.uuid, &by_policy.uuid, &policy, sso_hash("out"), now, &conn).await;
    assert!(matches!(tried.unwrap(), StateChanged::ByPolicy(_)));
    assert_eq!(state(&by_policy, &conn).await, Some(RequestState::Waiting));

    let own = waiting(&ana, RequestKind::Code, None, &conn).await;
    let email = DeviceId::from("email".to_owned());
    let StateChanged::Changed(canceled) =
        RecoveryRequest::cancel_from(&ana.uuid, &own.uuid, &email, sso_hash("out-2"), now, &conn).await.unwrap()
    else {
        panic!("her own request")
    };
    assert_eq!(canceled.canceled_by.as_deref(), Some("device:email"));
    assert_eq!(canceled.canceling_device(), Some(email));
}

crate::on_each_database!(named_like_a_cause, 1, a_device_named_like_a_cause);

/// On an account with a second step that counts, the cancel email's link
/// takes a device as proved only by that second step or a recovery: a
/// sign-in that showed the master password alone, with a remembered device in
/// place of the second step, or the master password typed in Settings, proves
/// nothing there. Without one, the master password proves it.
async fn what_proves_a_device_with_two_step_login(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    for (n, two_step, how, second_step, in_settings, proved) in [
        (0, true, Some(SignInHow::Password), None, None, false),
        (1, true, Some(SignInHow::Password), Some(RequestSecondStep::Authenticator), None, true),
        (2, true, Some(SignInHow::Recovery), None, None, true),
        (3, true, None, None, Some(DeviceProof::PASSWORD), false),
        (4, true, None, None, Some(DeviceProof::SECOND_STEP), true),
        (5, false, None, None, Some(DeviceProof::PASSWORD), true),
        (6, false, Some(SignInHow::Password), None, None, true),
    ] {
        let user = account(&format!("proof-{n}@example.test"), None, &conn).await;
        if two_step {
            authenticator(&user, &conn).await;
        }
        let laptop = session(&user, "laptop", &conn).await.device;
        let request = waiting(&user, RequestKind::Code, None, &conn).await;
        let now = Utc::now().naive_utc();
        RecoveryRequest::cancel_from(&user.uuid, &request.uuid, &laptop.uuid, sso_hash("out"), now, &conn)
            .await
            .unwrap();
        let at = request.created_at + TimeDelta::minutes(1);
        if let Some(how) = how {
            let sign_in = SignInRecord::new(&user.uuid, &laptop, how, ADDRESS, at).with_second_step(second_step);
            sign_in.insert(&conn).await.unwrap();
        }
        if let Some(kind) = in_settings {
            DeviceProof::record(&user.uuid, &laptop.uuid, kind, at, &conn).await;
        }
        let out = RecoveryRequest::sign_device_out(&user.uuid, &laptop.uuid, Some(&request.uuid), now, &conn).await;
        if proved {
            assert!(matches!(out.unwrap(), DeviceOut::ProvedItself), "{n}");
        } else {
            assert!(matches!(out.unwrap(), DeviceOut::SignedOut(_)), "{n}");
        }
    }
}

crate::on_each_database!(proof_with_two_step, 1, what_proves_a_device_with_two_step_login);

/// While the account is set to Strict, the cancel email's link signs no
/// device out, proved or not: a mailbox alone doesn't get past
/// Strict. Nothing changes, and the history's "Sign out this device" still
/// works.
async fn strict_keeps_the_device(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    let laptop = session(&ana, "laptop", &conn).await.device;
    let request = waiting(&ana, RequestKind::SecondStep, None, &conn).await;
    let now = Utc::now().naive_utc();
    RecoveryRequest::cancel_from(&ana.uuid, &request.uuid, &laptop.uuid, sso_hash("out"), now, &conn).await.unwrap();
    AccountRecovery::turn_strict_on(&ana.uuid, false, "device:laptop", now, &conn).await.unwrap();
    let before = conn.every_row().await;
    let out = RecoveryRequest::sign_device_out(&ana.uuid, &laptop.uuid, Some(&request.uuid), now, &conn).await;
    assert!(matches!(out.unwrap(), DeviceOut::Strict));
    assert_eq!(conn.every_row().await, before);
    let phone = session(&ana, "phone", &conn).await;
    sign_out(laptop.uuid.clone(), phone, pool.get().await.unwrap()).await.unwrap();
    assert!(!signed_in_still(&ana, "laptop", &conn).await);
}

crate::on_each_database!(under_strict, 2, strict_keeps_the_device);

/// Every device signed in now is listed with "Sign out this device", however
/// long ago it signed in and however many sign-ins came since: a
/// phone kept signed in past 90 days, and a device whose sign-in 500 others
/// pushed out of the history. One whose session ended isn't.
async fn every_device_signed_in_now(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    let now = Utc::now().naive_utc();
    let phone = session(&ana, "lost-phone", &conn).await.device;
    signed_in_at(&ana, &phone, SignInHow::Password, now - TimeDelta::days(95), &conn).await;
    clock::run(now, &conn).await;
    let intruder = session(&ana, "intruder-laptop", &conn).await.device;
    signed_in_at(&ana, &intruder, SignInHow::Password, now - TimeDelta::minutes(10), &conn).await;
    let script = Device::new(DeviceId::from("cli-script".to_owned()), ana.uuid.clone(), "cli".to_owned(), 25);
    for i in 0..500 {
        SignInRecord::new(&ana.uuid, &script, SignInHow::ApiKey, ADDRESS, now - TimeDelta::seconds(i))
            .insert(&conn)
            .await
            .unwrap();
    }
    // A session that ended has no row.
    let ended = session(&ana, "old-tablet", &conn).await.device;
    let (id, user) = (ended.uuid.clone(), ana.uuid.clone());
    conn.run(move |conn| {
        use crate::db::keykeeper_schema::keykeeper_device_sessions as sessions;
        diesel::delete(sessions::table.filter(sessions::device_uuid.eq(id)).filter(sessions::user_uuid.eq(user)))
            .execute(conn)
            .unwrap()
    })
    .await;

    let shown =
        sign_ins(session(&ana, "my-laptop", &conn).await, pool.get().await.unwrap()).await.unwrap().into_inner();
    let mut listed: Vec<(&str, bool, bool)> = shown["signedIn"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| {
            (
                d["deviceIdentifier"].as_str().unwrap(),
                d["thisDevice"].as_bool().unwrap(),
                d["canSignOut"].as_bool().unwrap(),
            )
        })
        .collect();
    listed.sort_unstable();
    assert_eq!(
        listed,
        [("intruder-laptop", false, true), ("lost-phone", false, true), ("my-laptop", true, true)],
        "not the one whose session ended"
    );
    let rows = shown["data"].as_array().unwrap();
    assert_eq!(rows.len(), 500, "only the history is capped");
    assert!(rows.iter().all(|row| row["deviceIdentifier"] == "cli-script" && row["canSignOut"] == false));
}

crate::on_each_database!(signed_in_now, 2, every_device_signed_in_now);

/// Once the account's sessions end (a new master password, "Deauthorize
/// sessions"), none of its devices is signed in: the history says so,
/// and the next sign-in on any of them is a new one, which the person hears
/// of, with its "This wasn't me" link. One still signed in isn't.
async fn after_every_session_ends(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    let laptop = session(&ana, "laptop", &conn).await.device;
    signed_in_at(&ana, &laptop, SignInHow::Password, Utc::now().naive_utc(), &conn).await;
    let from: IpAddr = ADDRESS.parse().unwrap();
    let told = signing_in(&ana, &laptop, &AuthMethod::Password, Shown::default(), &from, &conn).await;
    assert!(!told.fresh, "signed in now");
    // A sign-in there again starts a session of its own, with a new refresh
    // token: still not a new device.
    let mut again = Device::find_by_uuid_and_user(&laptop.uuid, &ana.uuid, &conn).await.unwrap();
    again.refresh_token = Device::generate_refresh_token();
    assert!(!signing_in(&ana, &again, &AuthMethod::Password, Shown::default(), &from, &conn).await.fresh);

    let mut ended = User::find_by_uuid(&ana.uuid, &conn).await.unwrap();
    ended.end_sessions_now(&conn).await.unwrap();
    let headers = session(&ended, "laptop", &conn).await;
    let shown = sign_ins(headers, pool.get().await.unwrap()).await.unwrap().into_inner();
    assert_eq!(shown["signedIn"], json!([]));
    assert_eq!(shown["data"][0]["canSignOut"], false);
    let laptop = Device::find_by_uuid_and_user(&laptop.uuid, &ana.uuid, &conn).await.unwrap();
    let told = signing_in(&ended, &laptop, &AuthMethod::Password, Shown::default(), &from, &conn).await;
    assert!(told.fresh, "a new sign-in on that device");
}

crate::on_each_database!(sessions_ended, 2, after_every_session_ends);

/// A new master password, or Strict turned on, ends the account's earlier
/// "This wasn't me" links, a reset's included: what they'd sign out
/// is a session they didn't see. A link from a sign-in after works.
async fn earlier_links_end(pool: DbPool) {
    use super::super::keykeeper_recovery::tests::{NEW_PASSWORD, fresh};
    use crate::db::models::{Credentials, keykeeper_recovery::CANCELED_BY_PASSWORD_CHANGE};
    for what in ["a new master password", "Strict"] {
        let conn = pool.get().await.unwrap();
        let ana = account(&format!("{}@example.test", what.replace(' ', "-")), None, &conn).await;
        let laptop = session(&ana, "laptop", &conn).await.device;
        let now = Utc::now().naive_utc();
        let token = signed_in_at(&ana, &laptop, SignInHow::Password, now, &conn).await;
        let reset = waiting(&ana, RequestKind::PinReset, Some(&laptop), &conn).await;
        let id = reset.uuid.clone();
        conn.run(move |conn| {
            use crate::db::keykeeper_schema::keykeeper_recovery_requests as requests;
            diesel::update(requests::table.filter(requests::uuid.eq(id)))
                .set((
                    requests::state.eq(RequestState::Done.as_str()),
                    requests::finished_at.eq(Some(now)),
                    requests::cancel_token_hash.eq(Some(sso_hash("the reset's link"))),
                ))
                .execute(conn)
                .unwrap()
        })
        .await;
        assert!(NotMeLink::find("the reset's link", now, &conn).await.unwrap().is_some());

        if what == "Strict" {
            AccountRecovery::turn_strict_on(&ana.uuid, false, "device:laptop", now, &conn).await.unwrap();
        } else {
            let mut changed = fresh(&ana, &conn).await;
            let read = Credentials::of(&changed);
            changed.set_password(NEW_PASSWORD, None, true, None, &conn).await.unwrap();
            changed.save_canceling(&read, Some(CANCELED_BY_PASSWORD_CHANGE), &conn).await.unwrap();
        }
        for old in [token.as_str(), "the reset's link"] {
            assert!(NotMeLink::find(old, now, &conn).await.unwrap().is_none(), "{what}: {old}");
        }
        let before = conn.every_row().await;
        assert_eq!(message(not_me(link(&token), ip(), pool.get().await.unwrap()).await), LINK_DOESNT_WORK);
        assert_eq!(conn.every_row().await, before, "{what}");
        let after = signed_in_at(&ana, &laptop, SignInHow::Password, Utc::now().naive_utc(), &conn).await;
        assert!(NotMeLink::find(&after, now, &conn).await.unwrap().is_some(), "{what}");
    }
}

crate::on_each_database!(earlier_links, 2, earlier_links_end);

/// The notifications hub takes only a session that goes on: not a
/// token of a device signed out since, or from before the account's sessions
/// ended.
async fn the_hub_takes_only_a_session_that_goes_on(pool: DbPool) {
    use crate::auth::session_goes_on;
    crate::auth::signing_key_for_tests();
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    let laptop = session(&ana, "laptop", &conn).await.device;
    let phone = session(&ana, "phone", &conn).await.device;
    let token = |device: &Device| LoginJwtClaims::default(device, &ana, &AuthMethod::Password, None);
    assert!(session_goes_on(&token(&laptop), &conn).await.unwrap());
    assert!(session_goes_on(&token(&phone), &conn).await.unwrap());

    sign_out(phone.uuid.clone(), session(&ana, "laptop", &conn).await, pool.get().await.unwrap()).await.unwrap();
    assert!(!session_goes_on(&token(&phone), &conn).await.unwrap(), "signed out");
    let mut ended = User::find_by_uuid(&ana.uuid, &conn).await.unwrap();
    ended.end_sessions_now(&conn).await.unwrap();
    assert!(!session_goes_on(&token(&laptop), &conn).await.unwrap(), "every session ended");
}

crate::on_each_database!(hub_sessions, 2, the_hub_takes_only_a_session_that_goes_on);

/// A new-device check `approver` approved for `asking`, not used yet.
async fn check_approved_by(user: &User, approver: &Device, asking: &str, conn: &DbConn) -> NewDeviceCheck {
    let now = Utc::now().naive_utc();
    let check = NewDeviceCheck {
        uuid: crate::util::get_uuid(),
        user_uuid: user.uuid.clone(),
        device_uuid: DeviceId::from(asking.to_owned()),
        device_type: 10,
        device_name: "firefox".to_owned(),
        ip: ADDRESS.to_owned(),
        token_hash: sso_hash(&format!("{asking}-token")),
        number: 47,
        created_at: now,
        expires_at: now + TimeDelta::minutes(10),
        approved_at: Some(now),
        approved_how: Some("device".to_owned()),
        approved_by: Some(approver.uuid.to_string()),
        denied_at: None,
        denied_why: None,
        email_after: None,
        code_hash: None,
        code_sends: 0,
        code_tries: 0,
        used_at: None,
    };
    check.insert(conn).await.unwrap();
    check
}

/// Every way the account's sessions end also ends what would let a device in
/// without signing in again: sign-ins another device approved or was asked
/// to, new-device checks waiting or approved, and the setup and single
/// sign-on link sessions. A new master password, and "Deauthorize sessions".
async fn ended_sessions_end_every_way_in(pool: DbPool) {
    use super::super::keykeeper_recovery::tests::{NEW_PASSWORD, fresh};
    use crate::db::models::{Credentials, TwoStepSetupSession, keykeeper_recovery::CANCELED_BY_PASSWORD_CHANGE};
    for what in ["a new master password", "Deauthorize sessions"] {
        let conn = pool.get().await.unwrap();
        let ana = account(&format!("{}@example.test", what.replace(' ', "-")), None, &conn).await;
        let phone = session(&ana, "phone", &conn).await.device;
        let approved = approval_by(&ana, &phone, "thief");
        approved.save(&conn).await.unwrap();
        let check = check_approved_by(&ana, &phone, "thief-laptop", &conn).await;
        let (setup, row) = TwoStepSetupSession::generate(ana.uuid.clone(), 10);
        row.insert(&conn).await.unwrap();

        let mut user = fresh(&ana, &conn).await;
        if what == "Deauthorize sessions" {
            user.end_sessions_now(&conn).await.unwrap();
        } else {
            let read = Credentials::of(&user);
            user.set_password(NEW_PASSWORD, None, true, None, &conn).await.unwrap();
            user.save_canceling(&read, Some(CANCELED_BY_PASSWORD_CHANGE), &conn).await.unwrap();
        }
        assert!(AuthRequest::find_by_uuid_and_user(&approved.uuid, &ana.uuid, &conn).await.is_none(), "{what}");
        assert!(NewDeviceCheck::find(&check.uuid, &conn).await.is_none(), "{what}");
        assert!(TwoStepSetupSession::find(&setup, &conn).await.is_none(), "{what}");
        assert!(DeviceSession::live(&ana.uuid, Utc::now().naive_utc(), &conn).await.unwrap().is_empty(), "{what}");
    }
}

crate::on_each_database!(ways_in_end, 1, ended_sessions_end_every_way_in);

/// Signing a device out ends a new-device check it approved that wasn't used,
/// and a sign-in that used its approval is signed out with it. One with the
/// approval of a device signed out meanwhile gets no session.
async fn new_device_approvals_go_with_their_device(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    let phone = session(&ana, "phone", &conn).await.device;
    let unused = check_approved_by(&ana, &phone, "thief-laptop", &conn).await;
    signs_in_on(&ana, "tablet", Some(&phone), &conn).await;
    let laptop = session(&ana, "laptop", &conn).await;
    sign_out(phone.uuid.clone(), laptop, pool.get().await.unwrap()).await.unwrap();
    assert!(NewDeviceCheck::find(&unused.uuid, &conn).await.is_none());
    assert!(!signed_in_still(&ana, "tablet", &conn).await);

    // The approval was checked as the sign-in was saved: phone is out by now.
    let mut desk = Device::new(DeviceId::from("desk".to_owned()), ana.uuid.clone(), "firefox".to_owned(), 10);
    let kept = KeptSignIn {
        sign_in: SignInRecord::new(&ana.uuid, &desk, SignInHow::DeviceApproval, ADDRESS, Utc::now().naive_utc()),
        not_me: None,
        approved_by: Some(phone.uuid.clone()),
    };
    let before = conn.every_row().await;
    assert!(desk.save_signed_in(&ana, Some(kept), &conn).await.is_err());
    assert_eq!(conn.every_row().await, before);
}

crate::on_each_database!(approvals_go, 2, new_device_approvals_go_with_their_device);

/// An API key's sign-in on a device has a session of its own: it never
/// replaces the device's sign-in session, or what approved it, and two at
/// once share one. Each access token is taken only while its own session is
/// live; one from a session that ended never comes back, whatever signs in on
/// that device after, in the same second or not.
async fn each_token_names_its_session(pool: DbPool) {
    use crate::auth::session_goes_on;
    crate::auth::signing_key_for_tests();
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    let phone = session(&ana, "phone", &conn).await.device;
    let tablet = signs_in_on(&ana, "tablet", Some(&phone), &conn).await;
    let token = |device: &Device, method: AuthMethod| LoginJwtClaims::default(device, &ana, &method, None);
    let signed_in = token(&tablet, AuthMethod::AuthRequest);

    // The CLI signs in on the tablet with an API key, twice.
    let api_key = async || {
        let mut read = Device::find_by_uuid_and_user(&tablet.uuid, &ana.uuid, &conn).await.unwrap();
        read.save_api_key_signed_in(&ana, None, &conn).await.unwrap()
    };
    let first = api_key().await;
    assert_eq!(api_key().await, first, "one API key session for the device");
    let mut by_key = token(&tablet, AuthMethod::UserApiKey);
    by_key.keykeeper_session = Some(first.clone());
    assert!(session_goes_on(&signed_in, &conn).await.unwrap() && session_goes_on(&by_key, &conn).await.unwrap());
    let kept = Device::find_by_uuid_and_user(&tablet.uuid, &ana.uuid, &conn).await.unwrap();
    assert_eq!(kept.refresh_token, tablet.refresh_token, "the sign-in's session is as it was");

    // Signing the phone out still signs the tablet out: its approval stands.
    sign_out(phone.uuid.clone(), session(&ana, "laptop", &conn).await, pool.get().await.unwrap()).await.unwrap();
    assert!(!signed_in_still(&ana, "tablet", &conn).await);

    // The tablet comes back at once, with the API key, in the same second as
    // the token it had: that token stays dead, and so does its API key's.
    let mut again = Device::new(tablet.uuid.clone(), ana.uuid.clone(), "cli".to_owned(), 25);
    again.created_at = chrono::DateTime::from_timestamp(signed_in.nbf, 0).unwrap().naive_utc();
    again.updated_at = again.created_at;
    let fresh_key = again.save_api_key_signed_in(&ana, None, &conn).await.unwrap();
    assert_ne!(fresh_key, first);
    assert!(!session_goes_on(&signed_in, &conn).await.unwrap(), "a signed-out sign-in's token");
    assert!(!session_goes_on(&by_key, &conn).await.unwrap(), "a signed-out API key session's token");
    by_key.keykeeper_session = Some(fresh_key);
    assert!(session_goes_on(&by_key, &conn).await.unwrap());
    let mut unnamed = token(&tablet, AuthMethod::Password);
    unnamed.keykeeper_session = None;
    assert!(!session_goes_on(&unnamed, &conn).await.unwrap(), "a token that names no session");

    // Ending every sign-in session another way (single sign-on unlinked): the
    // history shows none, and their tokens aren't taken either.
    let laptop = session(&ana, "sso-laptop", &conn).await.device;
    let by_sso = token(&laptop, AuthMethod::Sso);
    assert!(session_goes_on(&by_sso, &conn).await.unwrap());
    Device::rotate_refresh_tokens_by_user(&ana.uuid, &conn).await.unwrap();
    let shown =
        sign_ins(session(&ana, "my-laptop", &conn).await, pool.get().await.unwrap()).await.unwrap().into_inner();
    assert!(!shown["signedIn"].as_array().unwrap().iter().any(|d| d["deviceIdentifier"] == "sso-laptop"));
    assert!(!session_goes_on(&by_sso, &conn).await.unwrap());
}

crate::on_each_database!(token_sessions, 2, each_token_names_its_session);

/// A device that finishes a sign-in in the microsecond it was made still
/// reads as one that has: it's listed, and its session is live.
async fn a_sign_in_in_the_same_microsecond(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    let mut quick = Device::new(DeviceId::from("quick".to_owned()), ana.uuid.clone(), "cli".to_owned(), 25);
    // Its clock reads the same, or even behind, when the sign-in is saved.
    quick.created_at = Utc::now().naive_utc() + TimeDelta::milliseconds(50);
    quick.updated_at = quick.created_at;
    quick.save_api_key_signed_in(&ana, None, &conn).await.unwrap();
    let kept = Device::find_by_uuid_and_user(&quick.uuid, &ana.uuid, &conn).await.unwrap();
    assert!(kept.updated_at > kept.created_at && !kept.is_new());
    let live = DeviceSession::live(&ana.uuid, Utc::now().naive_utc(), &conn).await.unwrap();
    assert!(live.iter().any(|(d, _)| d.uuid == quick.uuid));
}

crate::on_each_database!(same_microsecond, 1, a_sign_in_in_the_same_microsecond);

/// "This wasn't me" also ends what would let someone in without signing in
/// again: two-step login's setup sessions, single sign-on's link sessions and
/// tickets, and every new-device check.
async fn not_me_ends_setup_and_link_sessions(pool: DbPool) {
    use crate::db::models::{Organization, SsoLinkSession, SsoLinkTicket, TwoStepSetupSession};
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    let laptop = session(&ana, "laptop", &conn).await.device;
    let phone = session(&ana, "phone", &conn).await.device;
    let token = signed_in_at(&ana, &laptop, SignInHow::Recovery, Utc::now().naive_utc(), &conn).await;
    let (setup, row) = TwoStepSetupSession::generate(ana.uuid.clone(), 10);
    row.insert(&conn).await.unwrap();
    let org = Organization::new("Acme".to_owned(), "billing@example.test", None, None);
    org.save(&conn).await.unwrap();
    let (linking, row) = SsoLinkSession::generate(ana.uuid.clone(), org.uuid.clone());
    row.insert(&conn).await.unwrap();
    let (_, _, ticket) = SsoLinkTicket::generate(ana.uuid.clone(), Some(org.uuid.clone()), "a-session".to_owned());
    ticket.insert(&conn).await.unwrap();
    let check = check_approved_by(&ana, &phone, "thief-laptop", &conn).await;

    not_me(link(&token), ip(), pool.get().await.unwrap()).await.unwrap();
    assert!(TwoStepSetupSession::find(&setup, &conn).await.is_none());
    assert!(SsoLinkSession::find(&linking, &conn).await.is_none());
    assert!(NewDeviceCheck::find(&check.uuid, &conn).await.is_none());
    let tickets: i64 = conn
        .run(|conn| {
            use crate::db::keykeeper_schema::keykeeper_sso_link_tickets as tickets;
            tickets::table.count().get_result(conn).unwrap()
        })
        .await;
    assert_eq!(tickets, 0);
}

crate::on_each_database!(not_me_setup, 2, not_me_ends_setup_and_link_sessions);

/// A sign-in with the master password on device `id`, as the token endpoint
/// saves it: the device the account knows by that identifier gets a new
/// refresh token, and the sign-in's session is kept with its row. Gives back
/// the tokens the sign-in answers with.
async fn signs_in_with_password(user: &User, id: &str, conn: &DbConn) -> crate::auth::AuthTokens {
    let id = DeviceId::from(id.to_owned());
    let mut device = match Device::find_by_uuid_and_user(&id, &user.uuid, conn).await {
        Some(device) => device,
        None => Device::new(id, user.uuid.clone(), "firefox".to_owned(), 10),
    };
    device.refresh_token = Device::generate_refresh_token();
    let kept = KeptSignIn {
        sign_in: SignInRecord::new(&user.uuid, &device, SignInHow::Password, ADDRESS, Utc::now().naive_utc()),
        not_me: None,
        approved_by: None,
    };
    device.save_signed_in(user, Some(kept), conn).await.unwrap();
    crate::auth::AuthTokens::new(&device, user, AuthMethod::Password, Some("web".to_owned()))
}

/// Whether a session's access token is still taken.
async fn taken(tokens: &crate::auth::AuthTokens, conn: &DbConn) -> bool {
    crate::auth::session_goes_on(&tokens.access_claims, conn).await.unwrap()
}

/// The tokens a refresh of this session answers with, if it's refreshed.
async fn refreshed(tokens: &crate::auth::AuthTokens, conn: &DbConn) -> Option<crate::auth::AuthTokens> {
    crate::auth::refresh_tokens(&ip(), &tokens.refresh_token(), Some("web".to_owned()), conn).await.ok().map(|(_, t)| t)
}

/// Two tabs of the web vault in one browser are one device: the second
/// tab's sign-in starts a session of its own and leaves the first tab's as it
/// was. Each tab's token is taken, each refreshes, and a refresh goes on with
/// its own session, never the other tab's. The device is listed once.
async fn a_second_sign_in_keeps_the_first(pool: DbPool) {
    crate::auth::signing_key_for_tests();
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    let first = signs_in_with_password(&ana, "browser", &conn).await;
    let second = signs_in_with_password(&ana, "browser", &conn).await;
    assert_ne!(first.access_claims.keykeeper_session, second.access_claims.keykeeper_session);
    for (tab, tokens) in [("first", &first), ("second", &second)] {
        assert!(taken(tokens, &conn).await, "the {tab} tab's token");
        let again = refreshed(tokens, &conn).await.unwrap_or_else(|| panic!("the {tab} tab refreshes"));
        assert_eq!(again.access_claims.keykeeper_session, tokens.access_claims.keykeeper_session, "{tab}");
        assert_eq!(again.refresh_claims.device_token, tokens.refresh_claims.device_token, "{tab}");
        assert!(taken(&again, &conn).await, "the {tab} tab's refreshed token");
        assert!(refreshed(&again, &conn).await.is_some(), "the {tab} tab refreshes again");
    }
    assert!(taken(&first, &conn).await && taken(&second, &conn).await, "neither refresh ended the other");
    let shown = sign_ins(session(&ana, "laptop", &conn).await, pool.get().await.unwrap()).await.unwrap().into_inner();
    let browsers = shown["signedIn"].as_array().unwrap().iter().filter(|d| d["deviceIdentifier"] == "browser").count();
    assert_eq!(browsers, 1, "one device, listed once");
}

crate::on_each_database!(second_sign_in, 2, a_second_sign_in_keeps_the_first);

/// What ends a device's sessions ends every one of them: neither tab's token
/// is taken after it, and neither refreshes. "This wasn't me" for one tab's
/// sign-in ends the other tab's too, since the device is in doubt; "Sign out
/// this device", "Deauthorize sessions", and a new master password end both.
async fn every_session_of_a_device_ends_together(pool: DbPool) {
    crate::auth::signing_key_for_tests();
    let conn = pool.get().await.unwrap();
    for how in ["not me", "sign out", "deauthorize", "new master password"] {
        let ana = account(&format!("ana-{}@example.test", how.replace(' ', "-")), None, &conn).await;
        let first = signs_in_with_password(&ana, "browser", &conn).await;
        let second = signs_in_with_password(&ana, "browser", &conn).await;
        let other = signs_in_with_password(&ana, "phone", &conn).await;
        let browser =
            Device::find_by_uuid_and_user(&DeviceId::from("browser".to_owned()), &ana.uuid, &conn).await.unwrap();
        match how {
            "not me" => {
                let token = signed_in_at(&ana, &browser, SignInHow::Password, Utc::now().naive_utc(), &conn).await;
                not_me(link(&token), ip(), pool.get().await.unwrap()).await.unwrap();
            }
            "sign out" => {
                let phone = session(&ana, "phone", &conn).await;
                sign_out(browser.uuid.clone(), phone, pool.get().await.unwrap()).await.unwrap();
            }
            _ => {
                let mut user = User::find_by_uuid(&ana.uuid, &conn).await.unwrap();
                if how == "deauthorize" {
                    user.end_sessions_now(&conn).await.unwrap();
                } else {
                    let read = crate::db::models::Credentials::of(&user);
                    user.set_password("a new hash", Some("2.a new key".to_owned()), true, None, &conn).await.unwrap();
                    user.save_from(&read, &conn).await.unwrap();
                }
            }
        }
        for (tab, tokens) in [("first", &first), ("second", &second)] {
            assert!(!taken(tokens, &conn).await, "{how}: the {tab} tab's token");
            assert!(refreshed(tokens, &conn).await.is_none(), "{how}: the {tab} tab's refresh");
        }
        let phone_goes_on = matches!(how, "not me" | "sign out");
        assert_eq!(taken(&other, &conn).await, phone_goes_on, "{how}: another device");
        assert_eq!(refreshed(&other, &conn).await.is_some(), phone_goes_on, "{how}: another device's refresh");
    }
}

crate::on_each_database!(ends_together, 2, every_session_of_a_device_ends_together);

/// A device keeps at most 10 sign-in sessions: the 11th sign-in ends the one
/// that started first, whose token isn't taken and which doesn't refresh,
/// and the other 10 go on. An API key's session isn't one of them.
async fn ten_sign_in_sessions_a_device(pool: DbPool) {
    crate::auth::signing_key_for_tests();
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    let mut sessions = Vec::new();
    for _ in 0..10 {
        sessions.push(signs_in_with_password(&ana, "browser", &conn).await);
    }
    let mut read =
        Device::find_by_uuid_and_user(&DeviceId::from("browser".to_owned()), &ana.uuid, &conn).await.unwrap();
    let by_key = read.save_api_key_signed_in(&ana, None, &conn).await.unwrap();
    for tokens in &sessions {
        assert!(taken(tokens, &conn).await, "ten go on");
    }
    let eleventh = signs_in_with_password(&ana, "browser", &conn).await;
    assert!(!taken(&sessions[0], &conn).await, "the first ended");
    assert!(refreshed(&sessions[0], &conn).await.is_none(), "and doesn't refresh");
    for tokens in sessions[1..].iter().chain([&eleventh]) {
        assert!(taken(tokens, &conn).await);
        assert!(refreshed(tokens, &conn).await.is_some());
    }
    let (user, device) = (ana.uuid.clone(), read.uuid.clone());
    let kinds: Vec<String> = conn
        .run(move |conn| {
            use crate::db::keykeeper_schema::keykeeper_device_sessions as sessions;
            sessions::table
                .filter(sessions::user_uuid.eq(user))
                .filter(sessions::device_uuid.eq(device))
                .select(sessions::kind)
                .load(conn)
                .unwrap()
        })
        .await;
    assert_eq!(kinds.iter().filter(|k| *k == "refresh").count(), 10);
    assert_eq!(kinds.iter().filter(|k| *k == "api-key").count(), 1, "the API key's session stays");
    let mut by_key_token = LoginJwtClaims::default(&read, &ana, &AuthMethod::UserApiKey, None);
    by_key_token.keykeeper_session = Some(by_key);
    assert!(crate::auth::session_goes_on(&by_key_token, &conn).await.unwrap());
}

crate::on_each_database!(ten_a_device, 2, ten_sign_in_sessions_a_device);

/// The token endpoint as the apps reach it, on this test's database.
async fn token_endpoint(pool: &DbPool) -> Client {
    Client::tracked(rocket::build().manage(pool.clone()).mount("/identity", crate::api::identity_routes()))
        .await
        .unwrap()
}

/// What it answers to a refresh: the status and the body, whole.
async fn refresh_answer(endpoint: &Client, token: &str) -> (u16, String) {
    let form = format!("grant_type=refresh_token&client_id=web&refresh_token={token}");
    let answer = endpoint.post("/identity/connect/token").header(ContentType::Form).body(form).dispatch().await;
    (answer.status().code, answer.into_string().await.unwrap_or_default())
}

/// The one answer that ends a session, the same bytes whatever the reason.
fn over() -> (u16, String) {
    (400, r#"{"error":"invalid_grant"}"#.to_owned())
}

/// "Try again later": not the answer that ends a session, in any of the
/// ways a client could read it.
fn assert_not_now((status, body): &(u16, String), what: &str) {
    assert_eq!(*status, 503, "{what}: {body}");
    assert!(!body.contains("invalid_grant"), "{what}: {body}");
    let said: Value = serde_json::from_str(body).unwrap();
    assert_eq!(said["message"], "The server can't do this just now. Try again in a moment.", "{what}");
}

/// Runs `ask` while `table` can't be read, as with a locked or lost database.
async fn without_table<T>(table: &str, conn: &DbConn, ask: impl Future<Output = T>) -> T {
    let rename = async |from: &str, to: &str| {
        let sql = format!("ALTER TABLE {from} RENAME TO {to}");
        conn.run(move |conn| diesel::sql_query(sql).execute(conn)).await.unwrap();
    };
    rename(table, "away").await;
    let answer = ask.await;
    rename("away", table).await;
    answer
}

/// Runs `ask` while it can be told who didn't come from an MSP, and not who
/// did: a database that goes away partway through.
async fn without_who_came_from_an_msp<T>(conn: &DbConn, ask: impl Future<Output = T>) -> T {
    let run = async |sql: &'static str| {
        conn.run(move |conn| diesel::connection::SimpleConnection::batch_execute(conn, sql)).await.unwrap();
    };
    // The smallest number has no absolute value: an error for each row read.
    run("ALTER TABLE msp_memberships RENAME TO away; \
         CREATE VIEW msp_memberships AS SELECT * FROM away \
         WHERE abs(CASE WHEN msp_uuid = '' THEN 0 ELSE CAST('-9223372036854775808' AS BIGINT) END) = 0")
    .await;
    let answer = ask.await;
    run("DROP VIEW msp_memberships; ALTER TABLE away RENAME TO msp_memberships").await;
    answer
}

/// While the database can't be asked or can't write, a refresh says "try
/// again later", and the same refresh token works once it can: nobody is
/// signed out by an outage. What it was doing when the database failed
/// doesn't matter: finding the session, its device, its account, or what the
/// person's organizations require, or noting the session's use.
async fn an_outage_ends_no_session(pool: DbPool) {
    crate::auth::signing_key_for_tests();
    let endpoint = token_endpoint(&pool).await;
    let conn = pool.get().await.unwrap();
    let ana = account("ana@example.test", None, &conn).await;
    let acme = Organization::new("Acme Dental".to_owned(), "billing@example.test", None, None);
    acme.save(&conn).await.unwrap();
    let mut member = Membership::new(ana.uuid.clone(), acme.uuid.clone(), None);
    member.status = MembershipStatus::Confirmed as i32;
    member.save(&conn).await.unwrap();
    let mut sso = SsoConfig::new(acme.uuid.clone(), &ana.email);
    sso.enabled = true;
    sso.identifier = "acme".to_owned();
    sso.tenant_id = "tenant".to_owned();
    sso.client_id = "client".to_owned();
    sso.client_secret = Some("sealed".to_owned());
    sso.save(&conn).await.unwrap();
    let link =
        SsoLink::new(acme.uuid.clone(), "tenant".to_owned(), "ana".to_owned(), ana.uuid.clone(), ana.email.clone());
    assert!(link.insert(&conn).await);

    let password = signs_in_with_password(&ana, "browser", &conn).await;
    let device = Device::find_by_uuid_and_user(&DeviceId::from("browser".to_owned()), &ana.uuid, &conn).await.unwrap();
    let by_sso = crate::auth::AuthTokens::new(&device, &ana, AuthMethod::Sso, Some("web".to_owned()))
        .with_sso_org(Some(acme.uuid.clone()));

    let both = ["keykeeper_device_sessions", "devices", "users", "org_admin_two_step"];
    let sso_only = ["keykeeper_sso_links", "keykeeper_sso"];
    for (how, tokens, tables) in
        [("password", &password, both.to_vec()), ("single sign-on", &by_sso, [&both[..], &sso_only[..]].concat())]
    {
        let token = tokens.refresh_token();
        for table in tables {
            let what = format!("{how}, {table}");
            let answer = without_table(table, &conn, refresh_answer(&endpoint, &token)).await;
            assert_not_now(&answer, &what);
            assert_eq!(refresh_answer(&endpoint, &token).await.0, 200, "{what}: once it's back");
        }
        // Upstream's lookups that stop the request instead: a server error,
        // which ends no session either. A refresh by single sign-on reads
        // the memberships first for the two-step rule (`requirements_in`),
        // whose failed read says to try again.
        for table in ["users_organizations", "twofactor"] {
            let answer = without_table(table, &conn, refresh_answer(&endpoint, &token)).await;
            if how == "single sign-on" && table == "users_organizations" {
                assert_not_now(&answer, &format!("{how}, {table}"));
            } else {
                let (status, body) = &answer;
                assert_eq!(*status, 500, "{how}, {table}: {body}");
                assert!(!body.contains("invalid_grant"), "{how}, {table}: {body}");
            }
            assert_eq!(refresh_answer(&endpoint, &token).await.0, 200, "{how}, {table}: once it's back");
        }
        // The session is found, and noting its use fails: nothing is half done.
        conn.make_writes_fail("UPDATE ON devices").await;
        let answer = refresh_answer(&endpoint, &token).await;
        conn.writes_work_again("UPDATE ON devices").await;
        assert_not_now(&answer, how);
        // Its use is noted, and noting it once more, just before the answer,
        // fails: the session goes on all the same.
        let long_ago = "UPDATE devices SET updated_at = '2020-01-01 00:00:00'";
        conn.run(move |conn| diesel::sql_query(long_ago).execute(conn)).await.unwrap();
        conn.make_writes_fail_when("UPDATE ON devices", "OLD.updated_at > '2021-01-01 00:00:00'").await;
        let answer = refresh_answer(&endpoint, &token).await;
        conn.writes_work_again("UPDATE ON devices").await;
        assert_not_now(&answer, &format!("{how}, the second time"));
        let noted = Device::find_by_uuid_and_user(&device.uuid, &ana.uuid, &conn).await.unwrap().updated_at;
        assert!(noted > Utc::now().naive_utc() - TimeDelta::hours(1), "{how}: the first time was noted, {noted}");
        let (status, body) = refresh_answer(&endpoint, &token).await;
        assert_eq!(status, 200, "{how}: {body}");
        // The refresh token it already had goes on, as does the one it gets.
        let answered: Value = serde_json::from_str(&body).unwrap();
        for next in [token.as_str(), answered["refresh_token"].as_str().unwrap()] {
            assert_eq!(refresh_answer(&endpoint, next).await.0, 200, "{how}");
        }
        assert!(taken(tokens, &conn).await, "{how}: the access token too");
    }
}

crate::on_each_database!(outage, 2, an_outage_ends_no_session);

/// Acme Dental, a client of Northwind IT, requires its single sign-on, and
/// Contoso requires two-step login of its admins: everyone those rules reach
/// or leave alone, by name, with whether their session goes on.
async fn under_the_rules(conn: &DbConn) -> (Organization, Organization, Vec<(User, bool)>) {
    let organization = async |name: &str| {
        let org = Organization::new(name.to_owned(), "billing@example.test", None, None);
        org.save(conn).await.unwrap();
        org
    };
    let person = async |name: &str| account(&format!("{name}@example.test"), None, conn).await;
    let acme = organization("Acme Dental").await;
    let mut sso = SsoConfig::new(acme.uuid.clone(), "olive@example.test");
    sso.enabled = true;
    sso.identifier = "acme".to_owned();
    sso.tenant_id = "tenant".to_owned();
    sso.client_id = "client".to_owned();
    sso.client_secret = Some("sealed".to_owned());
    sso.save(conn).await.unwrap();
    OrgPolicy::new(acme.uuid.clone(), OrgPolicyType::RequireSso, true, "null".to_owned()).save(conn).await.unwrap();
    let msp = Msp::new("Northwind IT".to_owned());
    msp.insert(conn).await.unwrap();
    MspStaffTwoStep::set(&msp.uuid, false, conn).await.unwrap();
    // MspClient::new seals an install token with the server's keys, which
    // tests don't load.
    let client = MspClient {
        org_uuid: acme.uuid.clone(),
        msp_uuid: msp.uuid.clone(),
        created_at: Utc::now().naive_utc(),
        preset: None,
        enrollment_token: None,
        enrollment_token_created_at: None,
        everyone_collection: None,
        templates_collection: None,
        enrollment_secret: None,
        enrollment_token_hash: None,
        client_seal: None,
        joined_with_code: false,
        client_pays: false,
    };
    client.insert(conn).await.unwrap();

    // The members it covers: gus, linked, and lee, who isn't.
    let gus = person("gus").await;
    member_of(&gus, &acme, MembershipType::User, conn).await;
    let link =
        SsoLink::new(acme.uuid.clone(), "tenant".to_owned(), "gus".to_owned(), gus.uuid.clone(), gus.email.clone());
    assert!(link.insert(conn).await);
    let lee = person("lee").await;
    member_of(&lee, &acme, MembershipType::User, conn).await;
    // Those it doesn't: its owner, a membership that came through its MSP,
    // and its MSP's staff.
    let olive = person("olive").await;
    member_of(&olive, &acme, MembershipType::Owner, conn).await;
    let tess = person("tess").await;
    let through = member_of(&tess, &acme, MembershipType::User, conn).await;
    MspMembership::new(through.uuid, msp.uuid.clone()).insert(conn).await.unwrap();
    let sam = person("sam").await;
    member_of(&sam, &acme, MembershipType::User, conn).await;
    MspStaff::new(msp.uuid, sam.uuid.clone(), MspRole::Technician).insert(conn).await.unwrap();
    // An admin of Contoso whose role the server accepted for them, and who
    // hasn't, so its rule doesn't count them yet.
    let contoso = organization("Contoso").await;
    let ana = person("ana").await;
    let unaccepted = member_of(&ana, &contoso, MembershipType::Admin, conn).await;
    UnacceptedMembership::mark(vec![unaccepted.uuid], conn).await.unwrap();
    OrgAdminTwoStep::set(&contoso.uuid, TwoStepScope::Admins, conn).await.unwrap();
    (acme, contoso, vec![(gus, false), (lee, false), (olive, true), (tess, true), (sam, true), (ana, true)])
}

/// The tables each of them is judged by, past the ones everyone is.
fn judged_by(name: &str) -> Vec<&'static str> {
    let staff = ["org_policies", "msp_memberships", "msp_clients", "msp_staff"];
    match name {
        "gus" | "lee" => [&staff[..], &["keykeeper_sso"]].concat(),
        "olive" => vec!["org_policies"],
        "tess" => vec!["org_policies", "msp_memberships"],
        "sam" => staff.to_vec(),
        "ana" => vec!["org_policies", "org_admin_two_step", "unaccepted_memberships"],
        _ => unreachable!(),
    }
}

/// While an organization's rule can't be read, a refresh neither ends the
/// session of someone it leaves alone nor lets one go on that it ends: it's
/// "try again later" for both, and each gets their own answer once it can
/// be. Required single sign-on leaves alone owners and an MSP's people, and
/// two-step login for admins someone who hasn't accepted their role.
async fn an_unread_rule_decides_nobodys_session(pool: DbPool) {
    crate::auth::signing_key_for_tests();
    let endpoint = token_endpoint(&pool).await;
    let conn = pool.get().await.unwrap();
    let (_, _, people) = under_the_rules(&conn).await;
    let mut wrong = Vec::new();
    for (user, goes_on) in &people {
        let name = user.email.split('@').next().unwrap();
        let token = signs_in_with_password(user, "browser", &conn).await.refresh_token();
        let own_answer = async |when: &str| {
            let answer = refresh_answer(&endpoint, &token).await;
            if *goes_on {
                assert_eq!(answer.0, 200, "{name}, {when}")
            } else {
                assert_eq!(answer, over(), "{name}, {when}")
            }
        };
        own_answer("before").await;
        for table in judged_by(name) {
            let (status, body) = without_table(table, &conn, refresh_answer(&endpoint, &token)).await;
            if status == 503 {
                assert_not_now(&(status, body), &format!("{name}, {table}"));
            } else {
                wrong.push(format!("{name} without {table}: {status}"));
            }
            own_answer(table).await;
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
}

crate::on_each_database!(outage_of_a_rule, 2, an_unread_rule_decides_nobodys_session);

/// A sign-in with this account's password, at the token endpoint, from an
/// address of its own.
async fn password_answer(endpoint: &Client, user: &User, address: &str) -> (u16, String) {
    let password = PASSWORD.replace('=', "%3D");
    let form = format!(
        "grant_type=password&username={}&password={password}&scope=api%20offline_access&client_id=web&device_identifier=tablet&device_name=firefox&device_type=10",
        user.email.replace('@', "%40"),
    );
    let request = endpoint.post("/identity/connect/token").header(ContentType::Form).body(form);
    let answer = request.remote(format!("{address}:443").parse().unwrap()).dispatch().await;
    (answer.status().code, answer.into_string().await.unwrap_or_default())
}

/// The same rules where they're asked about for something else: a sign-in
/// with a password or a device's approval, approving one, confirming,
/// promoting, or restoring someone, and turning two-step login on.
/// While one can't be read, each is refused for now, with nothing changed:
/// nobody is let past the rule, and nobody is told it applies.
async fn an_unread_rule_lets_nobody_past(pool: DbPool) {
    crate::auth::signing_key_for_tests();
    let endpoint = token_endpoint(&pool).await;
    let conn = pool.get().await.unwrap();
    let (acme, contoso, people) = under_the_rules(&conn).await;
    let device = Device::new(DeviceId::from("laptop".to_owned()), people[0].0.uuid.clone(), "firefox".to_owned(), 10);
    let mut wrong = Vec::new();
    let mut n = 0;
    for (user, goes_on) in &people {
        let name = user.email.split('@').next().unwrap();
        for table in judged_by(name) {
            n += 1;
            let (password, sign_in, approving) = without_table(table, &conn, async {
                (
                    password_answer(&endpoint, user, &format!("203.0.113.{n}")).await,
                    approved_sign_in_rules(user, &device, &conn).await,
                    approval_can_sign_in(user, &conn).await,
                )
            })
            .await;
            if password.0 != 503 || password.1.contains("SsoOrganizationIdentifier") {
                wrong.push(format!("{name} signs in without {table}: {password:?}"));
            }
            for (what, answer) in [("an approved sign-in", sign_in), ("approving", approving)] {
                if !answer.as_ref().is_err_and(|e| e.is_database()) {
                    wrong.push(format!("{name}, {what} without {table}: {answer:?}"));
                }
            }
        }
        let own = approval_can_sign_in(user, &conn).await;
        assert_eq!(own.is_ok(), *goes_on, "{name}");
    }
    // Linked or not decides which way in a password gets.
    let unlinked =
        without_table("keykeeper_sso_links", &conn, password_answer(&endpoint, &people[0].0, "203.0.113.99"));
    let unlinked = unlinked.await;
    if unlinked.0 != 503 {
        wrong.push(format!("gus signs in without keykeeper_sso_links: {unlinked:?}"));
    }

    // Contoso: ana, and someone in no role its rule covers.
    let ana = Membership::find_by_user_and_org(&people[5].0.uuid, &contoso.uuid, &conn).await.unwrap();
    let ben = account("ben@example.test", None, &conn).await;
    let ben = member_of(&ben, &contoso, MembershipType::User, &conn).await;
    UnacceptedMembership::mark(vec![ben.uuid.clone()], &conn).await.unwrap();
    let mut revoked = Membership::find_by_uuid(&ana.uuid, &conn).await.unwrap();
    revoked.revoke();
    for table in ["unaccepted_memberships", "org_admin_two_step"] {
        let answers = without_table(table, &conn, async {
            [
                ("waiting to accept", must_accept_first(&ana, &conn).await.map(|_| ())),
                ("confirming", require_accepted_to_confirm(&ana, &conn).await),
                ("promoting", require_accepted_to_promote(&ben, true, &conn).await),
                ("restoring", restore_waits_for_them(&revoked, &conn).await.map(|_| ())),
            ]
        })
        .await;
        for (what, answer) in answers {
            if !answer.as_ref().is_err_and(|e| e.is_database()) {
                wrong.push(format!("{what} without {table}: {answer:?}"));
            }
        }
        assert!(!RevokedUntilAccepted::is(&ana.uuid, &conn).await, "{table}");
    }
    assert!(must_accept_first(&ana, &conn).await.unwrap());
    // Acme turns it on while one of its admins hasn't accepted their role.
    let olive = &people[2].0.uuid;
    let sam = Membership::find_by_user_and_org(&people[4].0.uuid, &acme.uuid, &conn).await.unwrap();
    UnacceptedMembership::mark(vec![sam.uuid.clone()], &conn).await.unwrap();
    let turn_on = async || set_org_scope(&acme.uuid, TwoStepScope::Everyone, olive, 0, &ip().ip, &conn).await;
    let answer = without_table("unaccepted_memberships", &conn, turn_on()).await;
    if !answer.as_ref().is_err_and(|e| e.is_database()) {
        wrong.push(format!("turning two-step login on: {answer:?}"));
    }
    assert_eq!(OrgAdminTwoStep::scope(&acme.uuid, &conn).await.unwrap(), TwoStepScope::Off);
    assert_eq!(wrong, Vec::<String>::new());
}

crate::on_each_database!(outage_lets_nobody_past, 2, an_unread_rule_lets_nobody_past);

/// A policy isn't saved while the database can't say who came from an MSP,
/// whom most policies leave alone: the answer is "try again later", and
/// nobody is changed. Strict forced on takes the recovery code of each member
/// it covers for good, and requiring two-step login or a single organization
/// revokes them. The same change goes through once it can be told.
async fn an_unread_member_is_changed_by_no_policy(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let northwind = Msp::new("Northwind IT".to_owned());
    northwind.insert(&conn).await.unwrap();
    let elsewhere = Organization::new("Contoso".to_owned(), "billing@example.test", None, None);
    elsewhere.save(&conn).await.unwrap();
    let person = async |name: String| {
        let user = account(&format!("{name}@example.test"), Some(&signer), &conn).await;
        member_of(&user, &elsewhere, MembershipType::User, &conn).await;
        user
    };
    let place = async |user: &User, org: &Organization, atype, from_msp| {
        let place = member_of(user, org, atype, &conn).await.uuid;
        if from_msp {
            MspMembership::new(place.clone(), northwind.uuid.clone()).insert(&conn).await.unwrap();
        }
        place
    };
    let is_strict = async |user: &User| Strict::of(&user.uuid, &conn).await.unwrap().on;
    let has_code = async |user: &User| RecoveryCode::find(&user.uuid, &conn).await.unwrap().is_some();
    let mut wrong = Vec::new();
    let mut check = |right: bool, what: String| {
        if !right {
            wrong.push(what);
        }
    };

    for (name, policy, covers_msp) in [
        ("strict", OrgPolicyType::Strict, false),
        ("two-step", OrgPolicyType::TwoFactorAuthentication, true),
        ("one-organization", OrgPolicyType::SingleOrg, false),
    ] {
        let org = Organization::new(name.to_owned(), "billing@example.test", None, None);
        org.save(&conn).await.unwrap();
        let olive = person(format!("{name}-olive")).await;
        place(&olive, &org, MembershipType::Owner, false).await;
        // Before the MSP's people, so what covers him is known first.
        let ben = person(format!("{name}-ben")).await;
        let bens = place(&ben, &org, MembershipType::User, false).await;
        let tess = person(format!("{name}-tess")).await;
        place(&tess, &org, MembershipType::User, true).await;
        let tom = person(format!("{name}-tom")).await;
        let toms = place(&tom, &org, MembershipType::Admin, true).await;
        let save = async || {
            let data = PolicyData {
                enabled: true,
                data: (policy == OrgPolicyType::Strict).then(|| json!({ "strict": "on" })),
            };
            set_policy(&org.uuid, policy, data, &olive.uuid, 9, &ip().ip, &conn).await.map(|_| ())
        };

        // From the first question, then only once Ben is known to be covered.
        for from in ["the start", "partway"] {
            let before = conn.every_row().await;
            let answer = if from == "partway" {
                without_who_came_from_an_msp(&conn, async {
                    let known = MspMembership::try_is_msp_membership(&bens, &conn).await;
                    check(matches!(known, Ok(false)), format!("{name}: it can't be told that Ben didn't"));
                    let unknown = MspMembership::try_is_msp_membership(&toms, &conn).await;
                    check(unknown.is_err(), format!("{name}: it can be told that Tom did"));
                    save().await
                })
                .await
            } else {
                without_table("msp_memberships", &conn, save()).await
            };
            let after = conn.every_row().await;
            for (table, rows) in &before {
                check(after[table] == *rows, format!("{name}, from {from}: {table} changed"));
            }
            let said = answer.as_ref().map_err(|e| (e.status_code(), e.message().to_owned()));
            let not_now = (503, "The server can't do this just now. Try again in a moment.".to_owned());
            check(said == Err(not_now), format!("{name}, from {from}: {said:?}"));
            for user in [&tess, &tom] {
                let as_was = has_code(user).await && !is_strict(user).await;
                check(as_was, format!("{name}, from {from}: {} is set to Strict", user.email));
            }
        }

        // Once it's back.
        save().await.unwrap();
        let strict = policy == OrgPolicyType::Strict;
        for (user, covered) in [(&olive, false), (&ben, true), (&tess, covers_msp), (&tom, covers_msp)] {
            let member = Membership::find_by_user_and_org(&user.uuid, &org.uuid, &conn).await.unwrap();
            let confirmed = member.status == MembershipStatus::Confirmed as i32;
            check(confirmed == (strict || !covered), format!("{name}, once it's back: {}'s place", user.email));
            let kept = has_code(user).await && !is_strict(user).await;
            check(kept == !(strict && covered), format!("{name}, once it's back: {}'s recovery code", user.email));
        }
        if !strict {
            continue;
        }

        // Someone who joins after it was saved is the job's to change: not
        // while it can't be told, and then once, with one email.
        let zoe = person(format!("{name}-zoe")).await;
        place(&zoe, &org, MembershipType::User, false).await;
        let max = person(format!("{name}-max")).await;
        place(&max, &org, MembershipType::User, true).await;
        without_table("msp_memberships", &conn, apply_strict_policies(&conn)).await;
        for user in [&zoe, &max] {
            check(has_code(user).await && !is_strict(user).await, format!("the job: {} is set to Strict", user.email));
        }
        for _ in 0..2 {
            apply_strict_policies(&conn).await;
        }
        check(is_strict(&zoe).await && !has_code(&zoe).await, "the job, once it's back: zoe isn't".to_owned());
        check(has_code(&max).await && !is_strict(&max).await, "the job, once it's back: max is".to_owned());
        for (user, times) in [(&olive, 0), (&ben, 1), (&zoe, 1), (&tess, 0), (&tom, 0), (&max, 0)] {
            let told = sent(&user.email).iter().filter(|notice| notice.starts_with("StrictOn")).count();
            check(told == times, format!("{} is told {told} times", user.email));
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
}

crate::on_each_database!(outage_changes_nobody, 1, an_unread_member_is_changed_by_no_policy);

/// Joining an organization, being confirmed or restored in one, and what its
/// policies forbid: while a policy, or whether it covers someone, can't be
/// read, each is refused for now, neither let past nor told that it applies.
async fn an_unread_policy_lets_nobody_in(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let acme = Organization::new("Acme Dental".to_owned(), "billing@example.test", None, None);
    acme.save(&conn).await.unwrap();
    for policy in [OrgPolicyType::TwoFactorAuthentication, OrgPolicyType::SingleOrg] {
        OrgPolicy::new(acme.uuid.clone(), policy, true, "null".to_owned()).save(&conn).await.unwrap();
    }
    let northwind = Msp::new("Northwind IT".to_owned());
    northwind.insert(&conn).await.unwrap();
    let ben = account("ben@example.test", None, &conn).await;
    let ben = member_of(&ben, &acme, MembershipType::User, &conn).await;
    let tom = account("tom@example.test", None, &conn).await;
    let tom = member_of(&tom, &acme, MembershipType::Admin, &conn).await;
    MspMembership::new(tom.uuid.clone(), northwind.uuid).insert(&conn).await.unwrap();

    let answers = async |member: &Membership| {
        [
            ("joining", OrgPolicy::check_user_allowed(member, "join", &conn).await),
            ("waiting for two-step login", OrgPolicy::waits_for_two_step(member, &conn).await.map(|_| ())),
        ]
    };
    let forbids =
        async || OrgPolicy::is_applicable_to_user(&ben.user_uuid, OrgPolicyType::SingleOrg, None, &conn).await;
    let mut wrong = Vec::new();
    // Whether an admin came from an MSP decides whether two-step login is
    // required of them; a member's own role does that by itself.
    for (name, member, table) in
        [("ben", &ben, "org_policies"), ("tom", &tom, "org_policies"), ("tom", &tom, "msp_memberships")]
    {
        for (what, answer) in without_table(table, &conn, answers(member)).await {
            if !answer.as_ref().is_err_and(|e| e.is_database()) {
                wrong.push(format!("{what}, {name} without {table}: {answer:?}"));
            }
        }
    }
    for table in ["org_policies", "msp_memberships"] {
        let answer = without_table(table, &conn, forbids()).await;
        if !answer.as_ref().is_err_and(|e| e.is_database()) {
            wrong.push(format!("what a single organization forbids without {table}: {answer:?}"));
        }
    }
    // The membership alone: finding the policy takes fewer of its columns.
    let rename = async |from: &str, to: &str| {
        let sql = format!("ALTER TABLE users_organizations RENAME COLUMN {from} TO {to}");
        conn.run(move |conn| diesel::sql_query(sql).execute(conn)).await.unwrap();
    };
    rename("external_id", "away").await;
    let answer = forbids().await;
    rename("away", "external_id").await;
    if !answer.as_ref().is_err_and(|e| e.is_database()) {
        wrong.push(format!("what a single organization forbids without the membership: {answer:?}"));
    }
    assert_eq!(wrong, Vec::<String>::new());
    // Once they're back, both are told to turn two-step login on.
    for member in [&ben, &tom] {
        assert!(OrgPolicy::waits_for_two_step(member, &conn).await.unwrap());
        let refused = OrgPolicy::check_user_allowed(member, "join", &conn).await.unwrap_err();
        assert!(!refused.is_database() && refused.message().contains("2FA is required"), "{refused:?}");
    }
    assert!(forbids().await.unwrap());
}

crate::on_each_database!(outage_lets_nobody_in, 1, an_unread_policy_lets_nobody_in);

/// While accounts can't be looked up, no way of signing in says that what was
/// typed is wrong, or gives the settings of an email nobody has: it's "try
/// again later", the same whether the address has an account or not, and
/// nothing is written down about it. Then each gets their own answer.
async fn an_outage_is_no_wrong_password(pool: DbPool) {
    crate::auth::signing_key_for_tests();
    let endpoint = token_endpoint(&pool).await;
    let conn = pool.get().await.unwrap();
    let signer = Signer::new();
    let mut ana = account("ana@example.test", Some(&signer), &conn).await;
    ana.save_new_api_key(false, &conn).await.unwrap();
    let key = ana.api_key.clone().unwrap();
    let mut nobody = User::new("nobody@example.test", None);
    nobody.uuid = UserId::from(crate::util::get_uuid());
    let (proof, ..) = code(0);
    let proof = proof.replace('+', "%2B").replace('/', "%2F").replace('=', "%3D");
    let from = std::cell::Cell::new(0);
    let post = async |path: &str, kind: ContentType, body: String| {
        from.set(from.get() + 1);
        let address = format!("198.51.100.{}:443", from.get());
        let request = endpoint.post(path.to_owned()).header(kind).body(body).remote(address.parse().unwrap());
        let answer = request.dispatch().await;
        (answer.status().code, answer.into_string().await.unwrap_or_default())
    };
    let answers = async |user: &User| {
        let email = user.email.replace('@', "%40");
        let device = "device_identifier=tablet&device_name=firefox&device_type=10";
        let token = "/identity/connect/token";
        from.set(from.get() + 1);
        [
            ("a password", password_answer(&endpoint, user, &format!("198.51.100.{}", from.get())).await),
            (
                "an API key",
                post(
                    token,
                    ContentType::Form,
                    format!(
                        "grant_type=client_credentials&client_id=user.{}&client_secret={key}&scope=api&{device}",
                        user.uuid
                    ),
                )
                .await,
            ),
            (
                "a recovery code",
                post(
                    token,
                    ContentType::Form,
                    format!(
                        "grant_type=keykeeper_recovery_code&client_id=web&username={email}&keykeeperRecoveryProof={proof}&{device}"
                    ),
                )
                .await,
            ),
            (
                "the settings a password is worked out with",
                post("/identity/accounts/prelogin", ContentType::JSON, json!({ "email": user.email }).to_string()).await,
            ),
        ]
    };

    let before = conn.every_row().await;
    let (hers, nobodys) = without_table("users", &conn, async { (answers(&ana).await, answers(&nobody).await) }).await;
    let mut wrong = Vec::new();
    for ((what, hers), (_, nobodys)) in hers.iter().zip(&nobodys) {
        if hers.0 != 503 || !hers.1.contains("Try again in a moment.") {
            wrong.push(format!("{what}: {hers:?}"));
        }
        if hers != nobodys {
            wrong.push(format!("{what}, for an address nobody has: {nobodys:?}"));
        }
    }
    // Nor is an approval that can't be looked up a failed sign-in.
    let approved = async || {
        let form = format!(
            "grant_type=password&username=ana%40example.test&password=code&authrequest={}&scope=api%20offline_access&client_id=web&device_identifier=tablet&device_name=firefox&device_type=10",
            nobody.uuid
        );
        post("/identity/connect/token", ContentType::Form, form).await
    };
    let unread = without_table("auth_requests", &conn, approved()).await;
    if unread.0 != 503 {
        wrong.push(format!("a device's approval: {unread:?}"));
    }
    let after = conn.every_row().await;
    wrong.extend(before.iter().filter(|(t, rows)| after[*t] != **rows).map(|(t, _)| format!("{t} changed")));
    assert_eq!(wrong, Vec::<String>::new());

    assert!(approved().await.1.contains("Auth request not found"));
    let (hers, nobodys) = (answers(&ana).await, answers(&nobody).await);
    assert!(hers[0].1.0 == 200 && hers[1].1.0 == 200 && hers[3].1.0 == 200, "{hers:?}");
    assert!(nobodys[0].1.1.contains("Username or password is incorrect"), "{nobodys:?}");
    assert_eq!(nobodys.map(|(_, answer)| answer.0), [400, 400, 400, 200]);
}

crate::on_each_database!(outage_is_no_wrong_password, 2, an_outage_is_no_wrong_password);

/// A two-step login method isn't removed while what someone's organizations
/// require can't be read: removed anyway, it left them in one that requires
/// two-step login without any. The same request works once it can be, and
/// revokes them there.
async fn an_unread_rule_keeps_the_method(pool: DbPool) {
    crate::auth::signing_key_for_tests();
    let server = guarded(Some(&pool)).await;
    let conn = pool.get().await.unwrap();
    let acme = Organization::new("Acme Dental".to_owned(), "billing@example.test", None, None);
    acme.save(&conn).await.unwrap();
    let mut policy = OrgPolicy::new(acme.uuid.clone(), OrgPolicyType::TwoFactorAuthentication, true, "null".to_owned());
    policy.save(&conn).await.unwrap();
    let northwind = Msp::new("Northwind IT".to_owned());
    northwind.insert(&conn).await.unwrap();
    // An MSP's admin is under the rule and the client's own admin isn't, which
    // is what the last table says.
    let tom = account("tom@example.test", None, &conn).await;
    let place = member_of(&tom, &acme, MembershipType::Admin, &conn).await;
    MspMembership::new(place.uuid, northwind.uuid).insert(&conn).await.unwrap();
    let ben = account("ben@example.test", None, &conn).await;
    member_of(&ben, &acme, MembershipType::User, &conn).await;
    let mut wrong = Vec::new();
    for (user, tables) in [(&tom, &["org_policies", "msp_memberships"][..]), (&ben, &["org_policies"][..])] {
        authenticator(user, &conn).await;
        let token = signs_in_with_password(user, "laptop", &conn).await.access_token();
        let bearer = || Header::new("Authorization", format!("Bearer {token}"));
        let shown = server
            .post("/real/two-factor/get-authenticator")
            .header(ContentType::JSON)
            .header(bearer())
            .body(json!({ "masterPasswordHash": PASSWORD }).to_string());
        let shown: Value = serde_json::from_str(&shown.dispatch().await.into_string().await.unwrap()).unwrap();
        let body = json!({
            "key": shown["authenticator"]["key"],
            "userVerificationToken": shown["userVerificationToken"],
        });
        let remove = async || {
            let request = server.delete("/real/two-factor/authenticator").header(ContentType::JSON).header(bearer());
            let answer = request.body(body.to_string()).dispatch().await;
            (answer.status().code, answer.into_string().await.unwrap_or_default())
        };
        let left = async || {
            let member = Membership::find_by_user_and_org(&user.uuid, &acme.uuid, &conn).await.unwrap();
            let methods = TwoFactor::find_by_user(&user.uuid, &conn).await.len();
            (methods, member.status == MembershipStatus::Confirmed as i32)
        };
        for table in tables {
            let answer = without_table(table, &conn, remove()).await;
            let left = left().await;
            if answer.0 != 503 || left != (1, true) {
                wrong.push(format!("{} without {table}: {answer:?}, left with {left:?}", user.email));
            }
            if left.0 == 0 {
                authenticator(user, &conn).await;
            }
        }
        let answer = remove().await;
        if answer.0 != 200 || left().await != (0, false) {
            wrong.push(format!("{} once it's back: {answer:?}, left with {:?}", user.email, left().await));
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
}

crate::on_each_database!(outage_keeps_the_method, 2, an_unread_rule_keeps_the_method);

/// A session that's really over is over, in the one answer it always was,
/// whatever the reason, so it tells a stranger nothing: a token that isn't
/// one, one the server never kept, a device signed out, sessions ended, and
/// an account turned off or gone. While the database is away, the server
/// can't tell a session it has from one it doesn't, and says so to both.
async fn a_session_thats_over_is_over(pool: DbPool) {
    crate::auth::signing_key_for_tests();
    let endpoint = token_endpoint(&pool).await;
    let conn = pool.get().await.unwrap();
    assert_eq!(refresh_answer(&endpoint, "not-a-token").await, over());

    let ana = account("ana@example.test", None, &conn).await;
    let live = signs_in_with_password(&ana, "laptop", &conn).await;
    let stranger = Device::new(DeviceId::from("stranger".to_owned()), ana.uuid.clone(), "firefox".to_owned(), 10);
    let unknown = crate::auth::AuthTokens::new(&stranger, &ana, AuthMethod::Password, Some("web".to_owned()));
    assert_eq!(refresh_answer(&endpoint, &unknown.refresh_token()).await, over(), "never kept");
    let (known, not) = without_table("keykeeper_device_sessions", &conn, async {
        let known = refresh_answer(&endpoint, &live.refresh_token()).await;
        (known, refresh_answer(&endpoint, &unknown.refresh_token()).await)
    })
    .await;
    assert_not_now(&known, "during an outage");
    assert_eq!(known, not, "the same to a stranger");
    assert_eq!(refresh_answer(&endpoint, "not-a-token").await, over());

    let id = DeviceId::from("laptop".to_owned());
    RecoveryRequest::sign_device_out(&ana.uuid, &id, None, Utc::now().naive_utc(), &conn).await.unwrap();
    assert_eq!(refresh_answer(&endpoint, &live.refresh_token()).await, over(), "a device signed out");

    let tokens = signs_in_with_password(&ana, "phone", &conn).await;
    User::find_by_uuid(&ana.uuid, &conn).await.unwrap().end_sessions_now(&conn).await.unwrap();
    assert_eq!(refresh_answer(&endpoint, &tokens.refresh_token()).await, over(), "sessions ended");

    // Turned off as the admin page does it, and deleted.
    let mut bo = account("bo@example.test", None, &conn).await;
    let tokens = signs_in_with_password(&bo, "laptop", &conn).await;
    assert_eq!(refresh_answer(&endpoint, &tokens.refresh_token()).await.0, 200);
    bo.enabled = false;
    bo.save(&conn).await.unwrap();
    Device::delete_all_by_user(&bo.uuid, &conn).await.unwrap();
    assert_eq!(refresh_answer(&endpoint, &tokens.refresh_token()).await, over(), "an account turned off");
    bo.delete(&conn).await.unwrap();
    assert_eq!(refresh_answer(&endpoint, &tokens.refresh_token()).await, over(), "an account deleted");
}

crate::on_each_database!(really_over, 2, a_session_thats_over_is_over);

/// What a guard says to a request: "let in", or its status and its words.
fn says<'r, T: for<'x> FromRequest<'x, Error = &'static str>>(
    request: &'r Request<'_>,
    _data: Data<'r>,
) -> rocket::route::BoxFuture<'r> {
    Box::pin(async move {
        let said = match T::from_request(request).await {
            Outcome::Success(_) => LET_IN.to_owned(),
            Outcome::Error((status, words)) => format!("{} {words}", status.code),
            Outcome::Forward(status) => format!("forward {}", status.code),
        };
        rocket::route::Outcome::from(request, said)
    })
}

const LET_IN: &str = "let in";

/// The manager guards' way of turning someone away, by itself: it asks for
/// their role again, after a guard that couldn't has answered already.
struct TurnedAway;

const TURNED_AWAY: &str = "Not one of their folders";

#[rocket::async_trait]
impl<'r> FromRequest<'r> for TurnedAway {
    type Error = &'static str;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let headers = rocket::outcome::try_outcome!(crate::auth::OrgHeaders::from_request(request).await);
        keykeeper_roles::refuse_on_manager_route(request, &headers.membership, TURNED_AWAY).await
    }
}

/// Every guard a signed-in request passes, on paths of its own or, where a
/// custom role's permissions go by the path, on one they cover, then the real
/// endpoints of an account and of the notifications hub.
async fn guarded(pool: Option<&DbPool>) -> Client {
    use crate::auth::{AdminHeaders, ManagerHeaders, ManagerHeadersLoose, OrgHeaders, OrgMemberHeaders, OwnerHeaders};
    let get = |path: &str, handler: for<'r> fn(&'r Request<'_>, Data<'r>) -> rocket::route::BoxFuture<'r>| {
        Route::new(rocket::http::Method::Get, path, handler)
    };
    let guards = vec![
        get("/anyone", says::<Headers>),
        get("/keykeeper/organizations/anyone", says::<Headers>),
        get("/organizations/<org_id>/guard", says::<OrgHeaders>),
        get("/organizations/<org_id>/member", says::<OrgMemberHeaders>),
        get("/organizations/<org_id>/owner", says::<OwnerHeaders>),
        get("/organizations/<org_id>/users", says::<AdminHeaders>),
        get("/organizations/<org_id>/admin", says::<AdminHeaders>),
        get("/organizations/<org_id>/collections/details", says::<ManagerHeadersLoose>),
        get("/organizations/<org_id>/collections/<col_id>/details", says::<ManagerHeaders>),
        get("/organizations/<org_id>/turned-away", says::<TurnedAway>),
    ];
    let mut server = rocket::build()
        .mount("/api", guards)
        .mount("/notifications", crate::api::notifications_routes())
        .manage(Arc::clone(&WS_USERS))
        .manage(Arc::clone(&WS_ANONYMOUS_SUBSCRIPTIONS));
    if let Some(pool) = pool {
        // One of the endpoints won't start without a database at all.
        server = server.manage(pool.clone()).mount("/real", crate::api::core_routes());
    }
    Client::tracked(server).await.unwrap()
}

/// What `path` answers to this access token: its status, and what it says.
async fn asked(server: &Client, path: &str, token: &str) -> (u16, String) {
    let mut request = server.get(path.to_owned()).header(Header::new("Authorization", format!("Bearer {token}")));
    if path.starts_with("/notifications") {
        for (name, value) in [
            ("Connection", "Upgrade"),
            ("Upgrade", "websocket"),
            ("Sec-WebSocket-Version", "13"),
            ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="),
        ] {
            request.add_header(Header::new(name, value));
        }
    }
    let answer = request.dispatch().await;
    let status = answer.status().code;
    // A connection taken by the hub has no body to read to its end.
    if status == 101 {
        return (status, String::new());
    }
    (status, answer.into_string().await.unwrap_or_default())
}

/// The people the guards are asked about, and an organization.
struct Asking {
    org: OrganizationId,
    /// The owner's access token, and one of theirs from an API key.
    owner: String,
    owner_key: String,
    /// A member whose custom role manages users and shared folders.
    custom: String,
    /// API keys' tokens of others the admins' rule covers: that custom role,
    /// an MSP's technician in a client with a regular member's role, and
    /// someone on an MSP's staff in no organization.
    covered_keys: [String; 3],
    /// A regular member.
    member: String,
    /// Someone signed in, in no organization.
    stranger: String,
    /// The owner's, from a device signed out, and from a session that isn't
    /// the device's.
    signed_out: String,
    ended: String,
}

impl Asking {
    async fn set_up(conn: &DbConn) -> Self {
        crate::auth::signing_key_for_tests();
        let acme = Organization::new("Acme Dental".to_owned(), "billing@example.test", None, None);
        acme.save(conn).await.unwrap();
        let ana = account("ana@example.test", None, conn).await;
        member_of(&ana, &acme, MembershipType::Owner, conn).await;
        let cam = account("cam@example.test", None, conn).await;
        let custom = member_of(&cam, &acme, MembershipType::User, conn).await;
        let role = CustomPermissions {
            manage_users: true,
            manage_collections: true,
            ..CustomPermissions::default()
        };
        keykeeper_roles::set(&custom.uuid, Some(&role), conn).await.unwrap();
        let ben = account("ben@example.test", None, conn).await;
        member_of(&ben, &acme, MembershipType::User, conn).await;
        let sam = account("sam@example.test", None, conn).await;

        let owner = signs_in_with_password(&ana, "laptop", conn).await;
        let by_key = async |user: &User| {
            signs_in_with_password(user, "script", conn).await;
            let id = DeviceId::from("script".to_owned());
            let mut script = Device::find_by_uuid_and_user(&id, &user.uuid, conn).await.unwrap();
            let mut claims = LoginJwtClaims::default(&script, user, &AuthMethod::UserApiKey, None);
            claims.keykeeper_session = Some(script.save_api_key_signed_in(user, None, conn).await.unwrap());
            encode_jwt(&claims)
        };
        let northwind = Msp::new("Northwind IT".to_owned());
        northwind.insert(conn).await.unwrap();
        let tia = account("tia@example.test", None, conn).await;
        let place = member_of(&tia, &acme, MembershipType::User, conn).await;
        MspMembership::new(place.uuid, northwind.uuid.clone()).insert(conn).await.unwrap();
        let max = account("max@example.test", None, conn).await;
        MspStaff::new(northwind.uuid.clone(), max.uuid.clone(), MspRole::Technician).insert(conn).await.unwrap();
        let id = DeviceId::from("laptop".to_owned());
        let laptop = Device::find_by_uuid_and_user(&id, &ana.uuid, conn).await.unwrap();
        let mut ended = LoginJwtClaims::default(&laptop, &ana, &AuthMethod::Password, None);
        ended.keykeeper_session = Some("another".to_owned());
        let phone = signs_in_with_password(&ana, "phone", conn).await;
        let id = DeviceId::from("phone".to_owned());
        RecoveryRequest::sign_device_out(&ana.uuid, &id, None, Utc::now().naive_utc(), conn).await.unwrap();
        Self {
            org: acme.uuid,
            owner: owner.access_token(),
            owner_key: by_key(&ana).await,
            covered_keys: [by_key(&cam).await, by_key(&tia).await, by_key(&max).await],
            custom: signs_in_with_password(&cam, "laptop", conn).await.access_token(),
            member: signs_in_with_password(&ben, "laptop", conn).await.access_token(),
            stranger: signs_in_with_password(&sam, "laptop", conn).await.access_token(),
            signed_out: phone.access_token(),
            ended: encode_jwt(&ended),
        }
    }

    /// The guards' own paths: a session's, and an organization's.
    fn paths(&self) -> (Vec<String>, Vec<String>) {
        let org = &self.org;
        let folder = "11111111-1111-4111-8111-111111111111";
        (
            vec!["/api/anyone".to_owned(), "/api/keykeeper/organizations/anyone".to_owned()],
            ["guard", "member", "owner", "users", "admin", "collections/details"]
                .into_iter()
                .map(|path| format!("/api/organizations/{org}/{path}"))
                .chain([format!("/api/organizations/{org}/collections/{folder}/details")])
                .collect(),
        )
    }
}

/// When the database can't say who's asking or what they may do, each guard
/// answers "try again later" and not 401, which signs the web vault and the
/// extension out. Once it can, the same token gets what it got before.
async fn a_guard_that_cant_ask_signs_nobody_out(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let asking = Asking::set_up(&conn).await;
    let server = guarded(Some(&pool)).await;
    let not_now = format!("503 {NOT_NOW}");
    let (anyone, in_org) = asking.paths();
    let of_a_session = ["devices", "users", "keykeeper_device_sessions"];

    let check = async |path: &str, token: &str, table: &str, before: &str| {
        let what = format!("{path}, {table}");
        assert_eq!(asked(&server, path, token).await.1, before, "{what}: before");
        assert_eq!(without_table(table, &conn, asked(&server, path, token)).await.1, not_now, "{what}");
        assert_eq!(asked(&server, path, token).await.1, before, "{what}: once it's back");
    };
    for path in anyone.iter().chain(in_org.iter().take(6)) {
        for table in of_a_session {
            check(path, &asking.owner, table, LET_IN).await;
        }
    }
    for path in in_org.iter().take(6) {
        check(path, &asking.owner, "users_organizations", LET_IN).await;
    }
    // A custom role: what it covers, and what it doesn't, where the answer
    // is a 404 so that it signs nobody out.
    let [_, _, owner, users, admin, folders, folder] = &in_org[..] else {
        panic!("seven guards")
    };
    for path in [users, folders, folder] {
        check(path, &asking.custom, "membership_permissions", LET_IN).await;
    }
    for path in [owner, admin] {
        check(path, &asking.custom, "membership_permissions", &format!("404 {CANT_DO_THAT_HERE}")).await;
    }
    // Turning a member away asks for their role too.
    let turned_away = format!("/api/organizations/{}/turned-away", asking.org);
    check(&turned_away, &asking.custom, "membership_permissions", &format!("404 {CANT_DO_THAT_HERE}")).await;
    check(&turned_away, &asking.member, "membership_permissions", &format!("404 {TURNED_AWAY}")).await;
    // An API key's token, where admins act.
    for path in [&anyone[1], owner, users, folders] {
        check(path, &asking.owner_key, "org_admin_two_step", LET_IN).await;
    }
    OrgAdminTwoStep::set(&asking.org, TwoStepScope::Admins, &conn).await.unwrap();
    for path in [&anyone[1], owner, users, folders, folder] {
        check(path, &asking.owner_key, "org_admin_two_step", &format!("401 {API_KEY_REFUSED}")).await;
    }

    // No connection at all.
    let away = guarded(None).await;
    for path in anyone.iter().chain(&in_org) {
        assert_eq!(asked(&away, path, &asking.owner).await.1, not_now, "{path}: no connection");
    }
    // Nor one by the time a guard asks whether an API key's token may do this.
    let by_key = away.get("/").header(Header::new("Authorization", format!("Bearer {}", asking.owner_key)));
    let answer = api_key_refused(by_key.inner(), &UserId::from("ana".to_owned())).await;
    assert_eq!(answer.map_err(|e| e.status_code()), Err(503), "an API key, no connection");

    // The endpoints themselves answer with that status, and so does the
    // notifications hub.
    let hub = format!("/notifications/hub?access_token={}", asking.owner);
    for path in ["/real/accounts/revision-date", &hub] {
        assert_eq!(asked(&server, path, &asking.owner).await.0, 200, "{path}");
        for table in of_a_session {
            let (status, body) = without_table(table, &conn, asked(&server, path, &asking.owner)).await;
            assert_eq!(status, 503, "{path}, {table}: {body}");
        }
        assert_eq!(asked(&server, path, &asking.owner).await.0, 200, "{path}: once it's back");
    }
    assert_eq!(asked(&away, &hub, &asking.owner).await.0 / 100, 5, "no connection");
}

// The test's own connection, the request's, and one each for its API key and
// its role.
crate::on_each_database!(guards_outage, 4, a_guard_that_cant_ask_signs_nobody_out);

/// And a guard that can't ask lets nobody in: whichever lookup fails, whoever
/// was refused still is, and so is whoever that lookup would have let in. When
/// nothing fails, someone whose session or membership is really gone gets the
/// 401 and the words they always did.
async fn a_guard_that_cant_ask_lets_nobody_in(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let asking = Asking::set_up(&conn).await;
    OrgAdminTwoStep::set(&asking.org, TwoStepScope::Admins, &conn).await.unwrap();
    let server = guarded(Some(&pool)).await;
    let (anyone, in_org) = asking.paths();
    let every: Vec<&String> = anyone.iter().chain(&in_org).collect();
    let [_, _, owner, users, admin, folders, folder] = &in_org[..] else {
        panic!("seven guards")
    };
    let by_key = format!("401 {API_KEY_REFUSED}");
    let by_role = format!("404 {CANT_DO_THAT_HERE}");
    let mut refused = vec![
        (&asking.signed_out, every.clone(), "401 Invalid device id"),
        (&asking.ended, every, "401 This device's session has ended"),
        (&asking.stranger, in_org.iter().collect(), "401 The current user isn't member of the organization"),
        (&asking.owner_key, vec![&anyone[1], owner, users, admin, folders, folder], &by_key),
        (&asking.custom, vec![owner, admin], &by_role),
        (&asking.member, vec![owner], "401 You need to be Owner to call this endpoint"),
        (&asking.member, vec![users, admin], "401 You need to be Admin or Owner to call this endpoint"),
        (&asking.member, vec![folders, folder], "404 You need to be a Manager, Admin or Owner to call this endpoint"),
    ];
    refused.extend(asking.covered_keys.iter().map(|token| (token, vec![&anyone[1]], by_key.as_str())));
    let lookups = [
        "devices",
        "users",
        "keykeeper_device_sessions",
        "users_organizations",
        "membership_permissions",
        "org_admin_two_step",
        "msp_memberships",
        "msp_staff",
        "msps",
        "msp_staff_two_step",
    ];
    for (token, paths, words) in refused {
        for path in paths {
            assert_eq!(asked(&server, path, token).await.1, words, "{path}");
            for table in lookups {
                let (_, said) = without_table(table, &conn, asked(&server, path, token)).await;
                assert_ne!(said, LET_IN, "{path}, {table}");
            }
        }
    }
    let let_in = [
        (&asking.owner, in_org.iter().take(6).collect::<Vec<_>>(), &lookups[..4]),
        (&asking.owner, anyone.iter().collect(), &lookups[..3]),
        (&asking.custom, vec![users, folders, folder], &lookups[..5]),
    ];
    for (token, paths, needed) in let_in {
        for path in paths {
            assert_eq!(asked(&server, path, token).await.1, LET_IN, "{path}");
            for table in needed {
                let (_, said) = without_table(table, &conn, asked(&server, path, token)).await;
                assert_ne!(said, LET_IN, "{path}, {table}");
            }
        }
    }

    let hub = |token: &str| format!("/notifications/hub?access_token={token}");
    for path in ["/real/accounts/revision-date".to_owned(), hub(&asking.signed_out)] {
        assert_eq!(asked(&server, &path, &asking.signed_out).await.0, 401, "{path}");
        for table in &lookups[..3] {
            let (status, _) = without_table(table, &conn, asked(&server, &path, &asking.signed_out)).await;
            assert!([401, 503].contains(&status), "{path}, {table}: {status}");
        }
    }
    assert_eq!(asked(&server, &hub(&asking.ended), &asking.ended).await.0, 401);
}

crate::on_each_database!(guards_refuse, 4, a_guard_that_cant_ask_lets_nobody_in);
