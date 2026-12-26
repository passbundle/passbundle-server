// Keykeeper: where a method that counts is taken away, by an admin's reset or
// anything else, every session ends, the web vault's too, as before the hold
// (DESIGN.md, "Straight to set-up"): only a rule that comes to cover someone
// holds the web vault back. Through the whole server, on both databases.

use super::*;

/// Nora's web vault, her extension and an API key's session, each open and in
/// her vault.
async fn all_open(server: &Client, nora: &User, conn: &DbConn) -> Vec<(&'static str, Session)> {
    let sessions: Vec<_> = every_kind(server, nora, conn)
        .await
        .into_iter()
        .filter(|(name, _)| ["web vault", "extension", "API key"].contains(name))
        .collect();
    assert_eq!(sessions.len(), 3);
    for (name, session) in &sessions {
        assert_eq!(is_held(server, session, name).await, None, "{name}");
    }
    sessions
}

/// Every one of them is over: requests, the live connection, and refreshes.
async fn all_over(server: &Client, sessions: &[(&str, Session)]) {
    for (name, session) in sessions {
        for path in ["/api/sync", "/api/accounts/profile", "/api/ciphers", "/notifications/hub"] {
            assert_eq!(asked(server, Method::Get, path, &session.access, None).await.0, 401, "{name}: {path}");
        }
        if let Some(refresh) = &session.refresh {
            assert_eq!(token(server, refresh.clone()).await.0, 400, "{name}: refresh");
        }
    }
}

/// Nora has no method any more: what an admin's reset of her two-step login
/// alone saves (`User::save_recovered`).
pub(super) async fn reset(nora: &User, conn: &DbConn) {
    TwoFactor::delete_all_by_user(&nora.uuid, conn).await.unwrap();
    SetupMark::set(&nora.uuid, SetupCause::Reset, conn).await.unwrap();
}

/// Nothing is held back, she has to set it up, and her next sign-in with the
/// master password on a computer she has used leads there.
async fn sets_it_up_next(server: &Client, nora: &User, conn: &DbConn) {
    assert_eq!(AccountRecovery::holds(&nora.uuid, conn).await.unwrap(), (false, false), "nothing is held back");
    assert!(SetupMark::stands(&nora.uuid, conn).await.unwrap());
    let known = KnownDeviceToken::issue(&nora.uuid, &LAPTOP.to_owned().into(), Utc::now().naive_utc(), conn).await;
    let known = format!("&twoFactorProvider=5&twoFactorToken={known}");
    let (status, answer) = token(server, password_form(nora, PASSWORD, LAPTOP, 10, &known)).await;
    assert_eq!(status, 400, "{answer}");
    assert!(answer["KeykeeperTwoStepSetup"].is_string(), "{answer}");
}

/// Harbor Print Co. requires two-step login, and Nora has an authenticator app.
/// An owner resets her two-step login alone, or her last method goes some other
/// way: her web vault, her extension and her API key's session end at once, and
/// her web vault hears that it's signed out, with who requires two-step login.
async fn every_session_ends(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let harbor = Harbor::set_up(&conn).await;
    let server = server(&pool).await;
    for by_an_admin in [true, false] {
        OrgAdminTwoStep::set(&harbor.org.uuid, TwoStepScope::Off, &conn).await.unwrap();
        let sessions = all_open(&server, &harbor.nora, &conn).await;
        authenticator(&harbor.nora, &conn).await;
        harbor.requires_it(&conn).await;
        assert_eq!(is_held(&server, &sessions[0].1, "has a method").await, None);
        let mut laptop = WS_USERS.open_on_for_test(&harbor.nora.uuid, DeviceId::from(LAPTOP.to_owned()));

        let watch = Watch::user(&harbor.nora.uuid, &conn).await.unwrap();
        if by_an_admin {
            reset(&harbor.nora, &conn).await;
            watch.settle_reset(&conn).await.unwrap();
        } else {
            TwoFactor::delete_all_by_user(&harbor.nora.uuid, &conn).await.unwrap();
            watch.settle(&conn).await.unwrap();
        }
        all_over(&server, &sessions).await;
        let heard =
            tokio::time::timeout(std::time::Duration::from_secs(5), laptop.recv()).await.unwrap().expect("told");
        let (kind, payload) = WebSocketUsers::read_for_test(&heard);
        assert_eq!(kind, 11, "a sign-out");
        let says = |name: &str| {
            payload.as_map().unwrap().iter().find(|(key, _)| key.as_str() == Some(name)).map(|(_, value)| value.clone())
        };
        assert_eq!(says("KeykeeperReason"), Some("setUpTwoStep".into()));
        assert_eq!(says("KeykeeperRequiredBy"), Some(rmpv::Value::Array(vec!["Harbor Print Co.".into()])));
        assert!(laptop.recv().await.is_none(), "then it closes");
        sets_it_up_next(&server, &harbor.nora, &conn).await;
    }
}

crate::on_each_database!(every_session, 6, every_session_ends);

/// Nora has no method that counts. While no rule covers her, a reset ends
/// nothing. Then the rule comes on, and her web vault is held back: another
/// change to her place there leaves it so, and an owner's reset of her
/// two-step login ends it, with the hold.
async fn a_reset_of_someone_held_back(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let harbor = Harbor::set_up(&conn).await;
    let server = server(&pool).await;
    let sessions = all_open(&server, &harbor.nora, &conn).await;
    Watch::user(&harbor.nora.uuid, &conn).await.unwrap().settle_reset(&conn).await.unwrap();
    for (name, session) in &sessions {
        assert_eq!(is_held(&server, session, name).await, None, "no rule covers her: {name}");
    }
    harbor.requires_it(&conn).await;
    let web = &sessions[0].1;
    assert_eq!(is_held(&server, web, "the rule came on").await, Some(json!(WORDS)));

    Watch::user(&harbor.nora.uuid, &conn).await.unwrap().settle(&conn).await.unwrap();
    assert_eq!(is_held(&server, web, "another change").await, Some(json!(WORDS)));

    let watch = Watch::user(&harbor.nora.uuid, &conn).await.unwrap();
    reset(&harbor.nora, &conn).await;
    watch.settle_reset(&conn).await.unwrap();
    all_over(&server, &sessions).await;
    sets_it_up_next(&server, &harbor.nora, &conn).await;
}

crate::on_each_database!(reset_while_held, 6, a_reset_of_someone_held_back);

/// An owner starts a reset while Nora is held back, and she finishes setting
/// two-step login up before it's saved: her new method goes with it, and so
/// does the session that went on into her vault.
async fn set_up_while_a_reset_was_under_way(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let harbor = Harbor::set_up(&conn).await;
    let server = server(&pool).await;
    let here = signed_in_on(&server, &harbor.nora, LAPTOP, 10, &conn).await;
    harbor.requires_it(&conn).await;

    let watch = Watch::user(&harbor.nora.uuid, &conn).await.unwrap();
    sets_up(&server, &here.access).await;
    assert_eq!(is_held(&server, &here, "it's set up").await, None);
    reset(&harbor.nora, &conn).await;
    watch.settle_reset(&conn).await.unwrap();
    all_over(&server, &[("where she set it up", here)]).await;
    sets_it_up_next(&server, &harbor.nora, &conn).await;
}

crate::on_each_database!(set_up_meanwhile, 6, set_up_while_a_reset_was_under_way);

/// Nora's two-step login was reset, and she's back in with her company's single
/// sign-on, which meets its rule without a method of hers. Another reset ends
/// that session too.
async fn a_reset_ends_single_sign_on_too(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let harbor = Harbor::set_up(&conn).await;
    let server = server(&pool).await;
    authenticator(&harbor.nora, &conn).await;
    harbor.requires_it(&conn).await;
    let resets = async || {
        let watch = Watch::user(&harbor.nora.uuid, &conn).await.unwrap();
        reset(&harbor.nora, &conn).await;
        watch.settle_reset(&conn).await.unwrap();
    };
    resets().await;

    let single = single_sign_on(&harbor.org, &harbor.nora(&conn).await, DESKTOP, &conn).await;
    assert_eq!(is_held(&server, &single, "single sign-on meets it").await, None);
    resets().await;
    all_over(&server, &[("single sign-on", single)]).await;
    sets_it_up_next(&server, &harbor.nora, &conn).await;
}

crate::on_each_database!(single_sign_on_too, 6, a_reset_ends_single_sign_on_too);

/// The rule comes to cover Nora in the same change that takes her authenticator
/// app: every session ends.
async fn covered_as_her_method_goes(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let harbor = Harbor::set_up(&conn).await;
    let server = server(&pool).await;
    let sessions = all_open(&server, &harbor.nora, &conn).await;
    authenticator(&harbor.nora, &conn).await;

    let watch = Watch::user(&harbor.nora.uuid, &conn).await.unwrap();
    TwoFactor::delete_all_by_user(&harbor.nora.uuid, &conn).await.unwrap();
    OrgAdminTwoStep::set(&harbor.org.uuid, TwoStepScope::Admins, &conn).await.unwrap();
    watch.settle(&conn).await.unwrap();
    all_over(&server, &sessions).await;
    sets_it_up_next(&server, &harbor.nora, &conn).await;
}

crate::on_each_database!(both_at_once, 6, covered_as_her_method_goes);
