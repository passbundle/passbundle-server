use chrono::{TimeDelta, Utc};
use data_encoding::BASE32;
use num_traits::FromPrimitive;
use rocket::{Route, serde::json::Json};
use serde::Deserialize;
use serde_json::Value;

use crate::{
    CONFIG,
    api::{
        ApiResult, EmptyResult, JsonResult, PasswordOrOtpData,
        core::{keykeeper_recovery, log_event},
    },
    auth::Headers,
    crypto,
    db::{
        DbConn, DbPool,
        models::{
            Device, DeviceType, EventType, Membership, MembershipType, OrgPolicyType, Organization, OrganizationId,
            TwoFactor, TwoFactorIncomplete, TwoFactorType, User, UserId, exempt_from_two_step_policy,
        },
    },
    mail,
};

pub mod authenticator;
pub mod duo;
pub mod duo_oidc;
pub mod email;
pub mod protected_actions;
pub mod webauthn;
pub mod yubikey;

pub(crate) fn has_global_duo_credentials() -> bool {
    CONFIG._enable_duo() && CONFIG.duo_host().is_some() && CONFIG.duo_ikey().is_some() && CONFIG.duo_skey().is_some()
}

pub fn is_twofactor_provider_usable(provider_type: &TwoFactorType, provider_data: Option<&str>) -> bool {
    #[derive(Deserialize)]
    struct DuoProviderData {
        host: String,
        ik: String,
        sk: String,
    }

    match provider_type {
        TwoFactorType::Authenticator | TwoFactorType::RecoveryCode => true,
        TwoFactorType::Email => CONFIG._enable_email_2fa(),
        TwoFactorType::Duo | TwoFactorType::OrganizationDuo => {
            provider_data
                .and_then(|raw| serde_json::from_str::<DuoProviderData>(raw).ok())
                .is_some_and(|duo| !duo.host.is_empty() && !duo.ik.is_empty() && !duo.sk.is_empty())
                || has_global_duo_credentials()
        }
        TwoFactorType::YubiKey => {
            CONFIG._enable_yubico() && CONFIG.yubico_client_id().is_some() && CONFIG.yubico_secret_key().is_some()
        }
        TwoFactorType::Webauthn => CONFIG.is_webauthn_2fa_supported(),
        TwoFactorType::Remember => !CONFIG.disable_2fa_remember(),
        TwoFactorType::U2f
        | TwoFactorType::U2fRegisterChallenge
        | TwoFactorType::U2fLoginChallenge
        | TwoFactorType::EmailVerificationChallenge
        | TwoFactorType::WebauthnRegisterChallenge
        | TwoFactorType::WebauthnLoginChallenge
        | TwoFactorType::WebauthnCheckUpChallenge
        | TwoFactorType::WebauthnWithoutCurrentChallenge
        | TwoFactorType::ProtectedActions => false,
    }
}

pub fn routes() -> Vec<Route> {
    let mut routes = routes![get_twofactor, get_recover, get_device_verification_settings];

    routes.append(&mut authenticator::routes());
    routes.append(&mut duo::routes());
    routes.append(&mut email::routes());
    routes.append(&mut webauthn::routes());
    routes.append(&mut yubikey::routes());
    routes.append(&mut protected_actions::routes());

    routes
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VerificationTokenData {
    user_verification_token: String,
}

#[get("/two-factor")]
async fn get_twofactor(headers: Headers, conn: DbConn) -> Json<Value> {
    let twofactors = TwoFactor::find_by_user(&headers.user.uuid, &conn).await;
    let twofactors_json: Vec<Value> = twofactors
        .iter()
        .filter_map(|tf| {
            let provider_type = TwoFactorType::from_i32(tf.atype)?;
            is_twofactor_provider_usable(&provider_type, Some(&tf.data)).then(|| TwoFactor::to_json_provider(tf))
        })
        .collect();

    Json(json!({
        "data": twofactors_json,
        "object": "list",
        "continuationToken": null,
    }))
}

// Keykeeper: "Make a new recovery code" in Settings, Two-step login (upstream's
// "View recovery code"). The server keeps only the code's hash
// (User::check_valid_recovery_code), so it can't show the code again: this
// asks for the master password, makes a new code, keeps its hash, and answers
// with the code, once. The old one stops working. See DESIGN.md, "Two-step
// login at sign-up", in the meta repo.
#[post("/two-factor/get-recover", data = "<data>")]
async fn get_recover(data: Json<PasswordOrOtpData>, headers: Headers, conn: DbConn) -> JsonResult {
    let data: PasswordOrOtpData = data.into_inner();
    let mut user = headers.user;

    // Keykeeper: none with Strict's tick for only a passkey or security key
    // (DESIGN.md, "Strict: no way back").
    if keykeeper_recovery::passkey_only(&user.uuid, &conn).await? {
        err!(keykeeper_recovery::NO_TWO_STEP_CODE)
    }
    data.validate(&user, true, &conn).await?;

    let made = new_recovery_code();
    // Only that column (keykeeper_stale_saves).
    user.save_recovery_code(Some(made.hash), false, &conn).await?;

    Ok(Json(json!({
        "code": made.code,
        "object": "twoFactorRecover"
    })))
}

/// Keykeeper: a new two-step recovery code, upstream's 20 random bytes in
/// base32, and its hash, which is all the server keeps of it. The code goes
/// only into the answer to the request that made it.
pub struct NewRecoveryCode {
    pub code: String,
    pub hash: String,
}

pub fn new_recovery_code() -> NewRecoveryCode {
    let code = crypto::encode_random_bytes::<20>(&BASE32);
    let hash = User::two_step_recovery_hash(&code.to_ascii_lowercase());
    NewRecoveryCode {
        code,
        hash,
    }
}

/// Makes the two-step recovery code when the first method is turned on (an
/// account that has none). Keykeeper: returns the code when this request
/// made it, for its answer (`show_recovery_code`), the one time it's shown.
async fn generate_recover_code(user: &mut User, conn: &DbConn) -> Option<String> {
    // Keykeeper: a second step was set up, so its check-up counts from now
    // (keykeeper_recovery::second_step_set_up); and with Strict's tick for
    // only a passkey or security key there's no code.
    keykeeper_recovery::second_step_set_up(&user.uuid, conn).await;
    if user.totp_recover.is_some() || keykeeper_recovery::passkey_only(&user.uuid, conn).await.unwrap_or(true) {
        return None;
    }
    let made = new_recovery_code();
    // Keykeeper: only that column, and only for an account that still has
    // none (keykeeper_stale_saves): another request may have made one first,
    // and then that one is kept and this one is never shown.
    user.save_recovery_code(Some(made.hash.clone()), true, conn).await.ok()?;
    (user.totp_recover.as_deref() == Some(made.hash.as_str())).then_some(made.code)
}

/// Keykeeper: puts the two-step recovery code that turning a method on made
/// (`generate_recover_code`) into that request's answer, as
/// `keykeeperRecoveryCode`, which the web vault shows once.
fn show_recovery_code(answer: &mut Value, made: Option<String>) {
    if let Some(code) = made {
        answer["keykeeperRecoveryCode"] = Value::String(code);
    }
}

/// Keykeeper: call before a 2FA provider, or one of its keys, is removed. What
/// their organizations require is read first, so if it can't be, nothing is
/// removed, rather than someone left in one that requires a second step
/// without one. One of these methods may be their last that counts for
/// two-step login for admins, which ends their sessions: `settle` the answer
/// once it's gone (keykeeper_two_step::Watch).
async fn before_removing(user: &UserId, conn: &DbConn) -> ApiResult<super::keykeeper_two_step::Watch> {
    let read = async {
        for member in Membership::find_by_user_and_policy(user, OrgPolicyType::TwoFactorAuthentication, conn).await? {
            exempt_from_two_step_policy(&member, conn).await?;
        }
        super::keykeeper_two_step::Watch::user(user, conn).await
    };
    read.await.map_err(crate::api::identity::try_again)
}

/// Keykeeper: what a removal under the account's lock came to
/// (`AccountRecovery::remove_counted_method`), as the request answers it.
async fn removal_said(
    removed: crate::db::models::keykeeper_recovery_steps::KeysRemoved,
    kept: super::keykeeper_two_step::LastMethod,
    user: &UserId,
    conn: &DbConn,
) -> EmptyResult {
    use crate::db::models::keykeeper_recovery_steps::KeysRemoved;
    match removed {
        KeysRemoved::Done => Ok(()),
        KeysRemoved::LastMethodStays => err!(super::keykeeper_two_step::last_method_stays(user, kept, conn).await?),
        KeysRemoved::LastKeyStays | KeysRemoved::Changed => {
            err!("Your two-step login changed meanwhile. Reload and try again.")
        }
    }
}

/// Call after a 2FA provider, or one of its keys, was removed. No remembered device may keep skipping
/// the providers that are left, and once every provider is gone the 2FA policy applies.
pub async fn check_2fa_state(user: &User, device_type: i32, ip: &std::net::IpAddr, conn: &DbConn) -> EmptyResult {
    Device::clear_twofactor_remember_by_user(&user.uuid, conn).await?;
    if TwoFactor::find_by_user(&user.uuid, conn).await.is_empty() {
        enforce_2fa_policy(user, &user.uuid, device_type, ip, conn).await?;
    }
    Ok(())
}

pub async fn enforce_2fa_policy(
    user: &User,
    act_user_id: &UserId,
    device_type: i32,
    ip: &std::net::IpAddr,
    conn: &DbConn,
) -> EmptyResult {
    for member in Membership::find_by_user_and_policy(&user.uuid, OrgPolicyType::TwoFactorAuthentication, conn).await? {
        // Policy only applies to non-Owner/non-Admin members who have accepted joining the org
        // Keykeeper: and to an MSP's staff, except an MSP's owners, so a
        // client is never left without one; they can't be confirmed again
        // until they turn two-step login back on.
        if !exempt_from_two_step_policy(&member, conn).await? && member.atype != MembershipType::Owner as i32 {
            // Keykeeper: only the status, compared with what this read
            // (keykeeper_stale_memberships), and emailed once it's saved.
            let read = crate::db::models::MemberRead::of(&member, conn).await?;
            let mut member = member;
            member.revoke();
            member.save_from(&read, &[crate::db::models::MemberColumn::Status], conn).await?;
            // Keykeeper: the notice is best effort. A mail service that
            // refuses one never stops the rest: every organization the rule
            // applies to is left, and each is logged, whatever the mail does.
            if CONFIG.mail_enabled()
                && let Some(org) = Organization::find_by_uuid(&member.org_uuid, conn).await
                && let Err(e) = mail::send_2fa_removed_from_org(&user.email, &org.name).await
            {
                error!("The notice that two-step login's rule revoked a membership wasn't sent: {e:#?}");
            }

            log_event(
                EventType::OrganizationUserRevokedTwoFactorNonCompliance,
                &member.uuid,
                &member.org_uuid,
                act_user_id,
                device_type,
                ip,
                conn,
            )
            .await;
        }
    }

    Ok(())
}

pub async fn enforce_2fa_policy_for_org(
    org_id: &OrganizationId,
    act_user_id: &UserId,
    device_type: i32,
    ip: &std::net::IpAddr,
    conn: &DbConn,
) -> EmptyResult {
    let org = Organization::find_by_uuid(org_id, conn).await.unwrap();
    // Keykeeper: who it applies to is settled before anyone is revoked, so
    // one that can't be read refuses the change with nobody revoked.
    let mut without = Vec::new();
    for member in Membership::find_confirmed_by_org(org_id, conn).await? {
        // Don't enforce the policy for Admins and Owners.
        // Keykeeper: but do for an MSP's staff, except its owners (see above).
        if !exempt_from_two_step_policy(&member, conn).await?
            && member.atype != MembershipType::Owner as i32
            && TwoFactor::find_by_user(&member.user_uuid, conn).await.is_empty()
        {
            without.push(member);
        }
    }
    for mut member in without {
        // Keykeeper: only the status, compared with what this read
        // (keykeeper_stale_memberships), and emailed once it's saved.
        let read = crate::db::models::MemberRead::of(&member, conn).await?;
        member.revoke();
        member.save_from(&read, &[crate::db::models::MemberColumn::Status], conn).await?;
        if CONFIG.mail_enabled() {
            let user = User::find_by_uuid(&member.user_uuid, conn).await.unwrap();
            mail::send_2fa_removed_from_org(&user.email, &org.name).await?;
        }

        log_event(
            EventType::OrganizationUserRevokedTwoFactorNonCompliance,
            &member.uuid,
            org_id,
            act_user_id,
            device_type,
            ip,
            conn,
        )
        .await;
    }

    Ok(())
}

pub async fn send_incomplete_2fa_notifications(pool: DbPool) {
    debug!("Sending notifications for incomplete 2FA logins");

    if CONFIG.incomplete_2fa_time_limit() == 0 || !CONFIG.mail_enabled() {
        return;
    }

    let Ok(conn) = pool.get().await else {
        error!("Failed to get DB connection in send_incomplete_2fa_notifications()");
        return;
    };

    let now = Utc::now().naive_utc();
    let Some(time_limit) = TimeDelta::try_minutes(i64::from(CONFIG.incomplete_2fa_time_limit())) else {
        error!("Failed to calculate the time limit for sending incomplete 2fa attempts");
        return;
    };
    let Some(time_before) = now.checked_sub_signed(time_limit) else {
        error!("Failed to calculate the timestamp for sending incomplete 2fa attempts");
        return;
    };

    let incomplete_logins = TwoFactorIncomplete::find_logins_before(&time_before, &conn).await;
    for login in incomplete_logins {
        let Some(user) = User::find_by_uuid(&login.user_uuid, &conn).await else {
            error!("User '{}', not found!", login.user_uuid);
            continue;
        };
        info!(
            "User {} did not complete a 2FA login within the configured time limit. IP: {}",
            user.email, login.ip_address
        );
        match mail::send_incomplete_2fa_login(
            &user.email,
            &login.ip_address,
            &login.login_time,
            &login.device_name,
            &DeviceType::from_i32(login.device_type).to_string(),
        )
        .await
        {
            Ok(()) => {
                if let Err(e) = login.delete(&conn).await {
                    error!("Error deleting incomplete 2FA record: {e:#?}");
                }
            }
            Err(e) => {
                error!("Error sending incomplete 2FA email: {e:#?}");
            }
        }
    }
}

// This function currently is just a dummy and the actual part is not implemented yet.
// This also prevents 404 errors.
//
// See the following Bitwarden PR's regarding this feature.
// https://github.com/bitwarden/clients/pull/2843
// https://github.com/bitwarden/clients/pull/2839
// https://github.com/bitwarden/server/pull/2016
//
// The HTML part is hidden via the CSS patches done via the bw_web_build repo
#[get("/two-factor/get-device-verification-settings")]
fn get_device_verification_settings(_headers: Headers, _conn: DbConn) -> Json<Value> {
    Json(json!({
        "isDeviceVerificationSectionEnabled":false,
        "unknownDeviceVerificationEnabled":false,
        "object":"deviceVerificationSettings"
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_two_step_recovery_code_is_upstreams_and_only_its_hash_is_kept() {
        let made = new_recovery_code();
        // 20 random bytes in base32, as upstream shows it.
        assert_eq!(made.code.len(), 32);
        assert!(made.code.bytes().all(|b| matches!(b, b'A'..=b'Z' | b'2'..=b'7')), "{}", made.code);
        let canonical = User::two_step_recovery_canonical(&made.code).unwrap();
        assert_eq!(made.hash, User::two_step_recovery_hash(&canonical));
        assert!(made.hash.starts_with("h1."));
        assert!(!made.hash.to_lowercase().contains(&canonical));
        assert_ne!(new_recovery_code().code, made.code);
    }

    /// Turning the first method on makes the code, keeps only its hash, and
    /// gives the code to that request's answer, once: a second method, or a
    /// request that read the account before the first made it, shows none.
    async fn the_first_method_makes_a_code_and_shows_it_once(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let mut user = User::new("first-method@example.test", None);
        user.create(&conn).await.unwrap();
        let mut stale = User::find_by_uuid(&user.uuid, &conn).await.unwrap();

        let shown = generate_recover_code(&mut user, &conn).await.expect("the first method's code");
        let kept = User::find_by_uuid(&user.uuid, &conn).await.unwrap();
        assert_eq!(kept.totp_recover, Some(User::two_step_recovery_hash(&shown.to_ascii_lowercase())));
        assert_eq!(user.totp_recover, kept.totp_recover, "the account in memory has what's kept");
        assert!(kept.check_valid_recovery_code(&shown));
        let mut answer = json!({ "authenticator": { "enabled": true } });
        show_recovery_code(&mut answer, Some(shown.clone()));
        assert_eq!(answer, json!({ "authenticator": { "enabled": true }, "keykeeperRecoveryCode": shown }));

        // A second method: the code is made already, and nothing shows it.
        let mut again = User::find_by_uuid(&user.uuid, &conn).await.unwrap();
        assert_eq!(generate_recover_code(&mut again, &conn).await, None);
        // A request that read the account before: it keeps the first's code.
        assert_eq!(stale.totp_recover, None);
        assert_eq!(generate_recover_code(&mut stale, &conn).await, None);
        assert_eq!(stale.totp_recover, kept.totp_recover);
        let mut answer = json!({});
        show_recovery_code(&mut answer, None);
        assert_eq!(answer, json!({}));
        let now = User::find_by_uuid(&user.uuid, &conn).await.unwrap();
        assert_eq!(now.totp_recover, kept.totp_recover);
        assert!(now.check_valid_recovery_code(&shown));
    }

    crate::on_each_database!(first_method_code, 2, the_first_method_makes_a_code_and_shows_it_once);

    /// With Strict's tick for only a passkey or security key there's no
    /// two-step recovery code: turning a method on makes none, and "Make a new
    /// recovery code" is refused, with the master password too.
    async fn no_recovery_code_under_stricts_tick(pool: DbPool) {
        use crate::{
            auth::ClientIp,
            db::models::{Device, DeviceId, TwoFactorType, keykeeper_recovery::AccountRecovery},
        };

        let conn = pool.get().await.unwrap();
        let mut user = User::new("no-code@example.test", None);
        user.password_iterations = 1_000;
        user.set_password("cGFzc3dvcmQ=", None, false, None, &conn).await.unwrap();
        user.create(&conn).await.unwrap();
        let key = webauthn::TestKey::new();
        TwoFactor::new(user.uuid.clone(), TwoFactorType::Webauthn, key.kept()).save(&conn).await.unwrap();
        let now = Utc::now().naive_utc();
        AccountRecovery::turn_strict_on(&user.uuid, true, "laptop", now, &conn).await.unwrap();

        assert_eq!(generate_recover_code(&mut user, &conn).await, None);
        let id = user.uuid.clone();
        let headers = Headers {
            host: "http://localhost".to_owned(),
            device: Device::new(DeviceId::from("laptop".to_owned()), user.uuid.clone(), "firefox".to_owned(), 10),
            user,
            ip: ClientIp {
                ip: "203.0.113.7".parse().unwrap(),
            },
        };
        drop(conn);
        let data = serde_json::from_value(json!({ "masterPasswordHash": "cGFzc3dvcmQ=" })).unwrap();
        let refused = get_recover(Json(data), headers, pool.get().await.unwrap()).await;
        assert_eq!(refused.expect_err("refused").message(), keykeeper_recovery::NO_TWO_STEP_CODE);
        let conn = pool.get().await.unwrap();
        assert_eq!(User::find_by_uuid(&id, &conn).await.unwrap().totp_recover, None);
    }

    crate::on_each_database!(no_code_under_the_tick, 1, no_recovery_code_under_stricts_tick);

    /// The migration of 2026-12-15 clears codes kept in the clear from before,
    /// which match nothing now, and leaves hashes and accounts without one.
    async fn the_migration_clears_codes_kept_in_the_clear(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let mut accounts = Vec::new();
        for (name, kept) in [
            ("in-the-clear", Some("JBSWY3DPEHPK3PXPKRSXG2LOMVZXG43U".to_owned())),
            ("in-the-clear-lowercase", Some("mfrggzdfmztwq2lknnwg23tpobyxe43u".to_owned())),
            ("hashed", Some(new_recovery_code().hash)),
            ("none", None),
        ] {
            let mut user = User::new(&format!("{name}@example.test"), None);
            user.create(&conn).await.unwrap();
            user.save_recovery_code(kept.clone(), false, &conn).await.unwrap();
            accounts.push((user.uuid, kept));
        }

        conn.migrate_again_from("2026-12-15-120000").await;

        for (id, before) in accounts {
            let after = User::find_by_uuid(&id, &conn).await.unwrap().totp_recover;
            let kept = before.clone().filter(|k| k.starts_with("h1."));
            assert_eq!(after, kept, "{before:?}");
        }
    }

    crate::on_each_database!(cleared_in_the_clear, 1, the_migration_clears_codes_kept_in_the_clear);
}
