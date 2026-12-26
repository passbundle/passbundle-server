// Keykeeper: once someone held back has a method that counts, only the session
// they set it up or showed it in goes on (DESIGN.md, "Straight to set-up"):
// every other one ends with the hold, in one transaction, and until then stays
// held back. Through the whole server, on both databases.

use super::*;

/// Asked with an ended session's tokens: every request, the live connection,
/// and a refresh refuse it.
async fn is_over(server: &Client, session: &Session, what: &str) {
    for path in ["/api/sync", "/api/accounts/profile", "/api/ciphers", "/notifications/hub"] {
        assert_eq!(asked(server, Method::Get, path, &session.access, None).await.0, 401, "{what}: {path}");
    }
    let refreshed = token(server, session.refresh.clone().unwrap()).await;
    assert_eq!(refreshed, (400, json!({ "error": "invalid_grant" })), "{what}: refresh");
}

/// A session that goes on: into the vault, the live connection, and past a
/// refresh.
async fn goes_on(server: &Client, session: &Session, what: &str) {
    assert_eq!(is_held(server, session, what).await, None, "{what}");
    let refreshed = Session::of(&token(server, session.refresh.clone().unwrap()).await);
    assert_eq!(is_held(server, &refreshed, what).await, None, "{what}, refreshed");
}

/// An authenticator key's code in the next half minute, which the server takes
/// too: it takes none twice.
fn next_code(key: &str) -> String {
    code_at(key, u64::try_from(Utc::now().timestamp()).unwrap() + 30)
}

/// A session whose sign-in was checked before the rule came to cover Nora, and
/// is saved only now.
async fn saved_late(nora: &User, conn: &DbConn) -> Session {
    let mut device = Device::new(DeviceId::from(EXTENSION.to_owned()), nora.uuid.clone(), "chrome".to_owned(), 2);
    let tokens = AuthTokens::new(&device, nora, AuthMethod::Password, Some("browser".to_owned()));
    device.save_signed_in_with(nora, Some(SessionProof::Password), None, conn).await.unwrap();
    Session {
        access: tokens.access_token(),
        refresh: Some(format!("grant_type=refresh_token&client_id=browser&refresh_token={}", tokens.refresh_token())),
    }
}

/// Nora has her web vault open in two browsers, in two tabs of one of them, and
/// in a third browser with her company's single sign-on, which meets the rule;
/// and a sign-in that was under way as the rule came on is saved after it. She
/// sets two-step login up in the first: it goes on into her vault, and all the
/// others are over. The one with a live connection hears that it's signed out.
async fn only_the_one_it_was_set_up_in(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let harbor = Harbor::set_up(&conn).await;
    let server = server(&pool).await;
    let here = signed_in_on(&server, &harbor.nora, LAPTOP, 10, &conn).await;
    let tab = signed_in_on(&server, &harbor.nora, LAPTOP, 10, &conn).await;
    let elsewhere = signed_in_on(&server, &harbor.nora, NEW, 9, &conn).await;
    let single = single_sign_on(&harbor.org, &harbor.nora, DESKTOP, &conn).await;

    harbor.requires_it(&conn).await;
    let late = saved_late(&harbor.nora, &conn).await;
    for (what, session) in [("here", &here), ("a tab", &tab), ("elsewhere", &elsewhere), ("saved late", &late)] {
        assert_eq!(is_held(&server, session, what).await, Some(json!(WORDS)), "{what}");
    }
    assert_eq!(is_held(&server, &single, "single sign-on").await, None);
    let mut open = WS_USERS.open_on_for_test(&harbor.nora.uuid, DeviceId::from(DESKTOP.to_owned()));

    sets_up(&server, &here.access).await;
    assert_eq!(AccountRecovery::holds(&harbor.nora.uuid, &conn).await.unwrap(), (false, false));
    goes_on(&server, &here, "where it was set up").await;
    let others = [("another tab", &tab), ("elsewhere", &elsewhere), ("single sign-on", &single), ("saved late", &late)];
    for (what, session) in others {
        is_over(&server, session, what).await;
    }
    let wait = std::time::Duration::from_secs(5);
    let heard = tokio::time::timeout(wait, open.recv()).await.unwrap().expect("told");
    let (kind, payload) = WebSocketUsers::read_for_test(&heard);
    assert_eq!(kind, 11, "a sign-out");
    assert!(
        payload.as_map().unwrap().iter().all(|(key, _)| key.as_str() != Some("KeykeeperReason")),
        "not that she has to set it up: {payload}"
    );
    assert!(open.recv().await.is_none(), "then it closes");
}

crate::on_each_database!(only_there, 6, only_the_one_it_was_set_up_in);

/// Nora signs in on another computer while her web vault is held back, and sets
/// it up there, before that sign-in is finished: the held one is over, and
/// signs in with the new method.
async fn set_up_at_another_sign_in(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let harbor = Harbor::set_up(&conn).await;
    let server = server(&pool).await;
    let held = signed_in_on(&server, &harbor.nora, LAPTOP, 10, &conn).await;
    harbor.requires_it(&conn).await;

    let known =
        KnownDeviceToken::issue(&harbor.nora.uuid, &DeviceId::from(NEW.to_owned()), Utc::now().naive_utc(), &conn)
            .await;
    let known = format!("&twoFactorProvider=5&twoFactorToken={known}");
    let (status, answer) = token(&server, password_form(&harbor.nora, PASSWORD, NEW, 10, &known)).await;
    let setup = answer["KeykeeperTwoStepSetup"].as_str().unwrap_or_else(|| panic!("{status} {answer}"));
    assert_eq!(is_held(&server, &held, "until it's set up").await, Some(json!(WORDS)));
    let (_, key) = sets_up(&server, setup).await;

    is_over(&server, &held, "held back meanwhile").await;
    assert_eq!(AccountRecovery::holds(&harbor.nora.uuid, &conn).await.unwrap(), (false, false));
    let more = format!("&twoFactorProvider=0&twoFactorToken={}", next_code(&key));
    let again = Session::of(&token(&server, password_form(&harbor.nora, PASSWORD, LAPTOP, 10, &more)).await);
    goes_on(&server, &again, "with the new method").await;
}

crate::on_each_database!(at_a_sign_in, 6, set_up_at_another_sign_in);

/// The method is saved, and the hold not ended yet: every web vault stays held
/// back, also after a refresh. The server stopped there. It's no dead end:
/// Nora's next sign-in shows the method, which no remembered browser skips, and
/// that ends the hold and the sessions held back, before its own is saved, here
/// in a browser that has one of them.
async fn stopped_between_the_two_saves(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let harbor = Harbor::set_up(&conn).await;
    let server = server(&pool).await;
    let here = signed_in_on(&server, &harbor.nora, LAPTOP, 10, &conn).await;
    let elsewhere = signed_in_on(&server, &harbor.nora, NEW, 10, &conn).await;
    harbor.requires_it(&conn).await;

    let key = BASE32.encode(b"twenty bytes of a key");
    let key = &key[..32];
    TwoFactor::new(harbor.nora.uuid.clone(), TwoFactorType::Authenticator, key.to_owned()).save(&conn).await.unwrap();
    for (what, session) in [("here", &here), ("elsewhere", &elsewhere)] {
        assert_eq!(is_held(&server, session, what).await, Some(json!(WORDS)), "between the two saves: {what}");
        let refreshed = Session::of(&token(&server, session.refresh.clone().unwrap()).await);
        assert_eq!(is_held(&server, &refreshed, what).await, Some(json!(WORDS)), "refreshed: {what}");
    }
    assert_eq!(AccountRecovery::holds(&harbor.nora.uuid, &conn).await.unwrap(), (false, true), "still held");
    let (_, info) = asked(&server, Method::Get, "/api/keykeeper/two-step-setup", &here.access, None).await;
    assert_eq!(
        (&info["requiredBy"], &info["qualifying"]),
        (&json!(["Harbor Print Co."]), &json!(true)),
        "its set-up page can say to sign in again: {info}"
    );

    let mut laptop =
        Device::find_by_uuid_and_user(&DeviceId::from(LAPTOP.to_owned()), &harbor.nora.uuid, &conn).await.unwrap();
    let remembered = laptop.refresh_twofactor_remember();
    let (user, kept) = (harbor.nora.uuid.clone(), laptop.twofactor_remember.clone());
    conn.run(move |conn| {
        diesel::update(devices::table.filter(devices::user_uuid.eq(user)).filter(devices::uuid.eq(laptop.uuid)))
            .set(devices::twofactor_remember.eq(kept))
            .execute(conn)
    })
    .await
    .unwrap();
    let more = format!("&twoFactorProvider=5&twoFactorToken={remembered}");
    let (status, answer) = token(&server, password_form(&harbor.nora, PASSWORD, LAPTOP, 10, &more)).await;
    assert_eq!((status, &answer["TwoFactorProviders"]), (400, &json!(["0"])), "it's asked for: {answer}");
    assert_eq!(is_held(&server, &here, "a sign-in without it").await, Some(json!(WORDS)));

    let more = format!("&twoFactorProvider=0&twoFactorToken={}", code(key));
    let signed_in = Session::of(&token(&server, password_form(&harbor.nora, PASSWORD, LAPTOP, 10, &more)).await);
    goes_on(&server, &signed_in, "the sign-in that showed it").await;
    is_over(&server, &here, "held back in the same browser").await;
    is_over(&server, &elsewhere, "held back elsewhere").await;
    assert_eq!(AccountRecovery::holds(&harbor.nora.uuid, &conn).await.unwrap(), (false, false));

    // From then on a sign-in ends nothing.
    let more = format!("&twoFactorProvider=0&twoFactorToken={}", next_code(key));
    Session::of(&token(&server, password_form(&harbor.nora, PASSWORD, NEW, 10, &more)).await);
    goes_on(&server, &signed_in, "after another sign-in").await;
}

crate::on_each_database!(stopped_between, 6, stopped_between_the_two_saves);

/// Nobody requires it of Nora: turning a method on ends no session, as before.
async fn setting_it_up_unasked_ends_nothing(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let harbor = Harbor::set_up(&conn).await;
    let server = server(&pool).await;
    let here = signed_in_on(&server, &harbor.nora, LAPTOP, 10, &conn).await;
    let elsewhere = signed_in_on(&server, &harbor.nora, NEW, 10, &conn).await;
    let extension = signed_in_on(&server, &harbor.nora, EXTENSION, 2, &conn).await;
    sets_up(&server, &here.access).await;
    for (what, session) in [("here", &here), ("elsewhere", &elsewhere), ("the extension", &extension)] {
        goes_on(&server, session, what).await;
    }
}

crate::on_each_database!(unasked, 6, setting_it_up_unasked_ends_nothing);

/// A web vault held back to choosing a master password approves no new device
/// either, so a new device isn't told to wait for it. This server sends no
/// email, so with nothing to wait for the sign-in goes on, to choosing one too.
async fn choosing_a_password_approves_nothing(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let harbor = Harbor::set_up(&conn).await;
    let server = server(&pool).await;
    signed_in_on(&server, &harbor.nora, LAPTOP, 10, &conn).await;
    let new_device = async |device: &str| {
        token(&server, password_form(&harbor.nora, PASSWORD, device, 10, "&keykeeperChoosesPassword=1")).await
    };
    let (status, waiting) = new_device(DESKTOP).await;
    assert_eq!((status, &waiting["KeykeeperNewDeviceCheck"]["approvers"]), (400, &json!(true)), "{waiting}");

    let mut row = AccountRecovery::new(&harbor.nora.uuid);
    (row.must_change_password, row.password_given) = (true, true);
    row.save(&conn).await.unwrap();
    let signed_in = Session::of(&new_device(NEW).await);
    assert_eq!(is_held(&server, &signed_in, "to choosing one").await, Some(json!(CHOOSE_FIRST)));
}

crate::on_each_database!(password_given, 6, choosing_a_password_approves_nothing);
