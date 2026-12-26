use chrono::Utc;
use num_traits::FromPrimitive;
use rocket::{
    Route,
    form::{Form, FromForm},
    http::{Accept, Cookie, CookieJar, MediaType, SameSite, Status},
    response::Redirect,
    serde::json::Json,
};
use serde_json::Value;

use crate::{
    CONFIG,
    // Keykeeper: signing in with a device's approval.
    api::core::keykeeper_device_approval,
    api::core::keykeeper_given_password,
    // Keykeeper: the new-device check.
    api::core::keykeeper_new_device,
    // Keykeeper: getting back into a personal account.
    api::core::keykeeper_recovery,
    // Keykeeper: the sign-in history.
    api::core::keykeeper_sign_in_history::{self, Shown},
    // Keykeeper: each organization's own single sign-on.
    api::core::keykeeper_sso,
    // Keykeeper: two-step login for admins.
    api::core::keykeeper_two_step,
    api::{
        ApiResult, EmptyResult, JsonResult,
        core::{
            accounts::{PreloginData, RegisterData, kdf_upgrade, prelogin, register},
            log_user_event,
            two_factor::{
                authenticator, duo_oidc, email, enforce_2fa_policy, is_twofactor_provider_usable, webauthn, yubikey,
            },
        },
        identity_master_password_policy,
        push::register_push_device,
    },
    auth,
    auth::{AuthMethod, ClientHeaders, ClientIp, Secure, generate_organization_api_key_login_claims},
    // Keykeeper: the plain reason a new account is turned down.
    config::NewAccountRefusal,
    crypto,
    db::{
        DbConn,
        models::{
            AuthRequest, AuthRequestId, Device, DeviceId, EventType, Invitation, KnownDeviceToken,
            OIDCCodeResponseError, OrganizationApiKey, OrganizationId, SendId, SetupMark, SsoAuth, SsoUser, TwoFactor,
            TwoFactorIncomplete, TwoFactorType, User, UserId,
            keykeeper_recovery::{AccountRecovery, RequestSecondStep},
            keykeeper_recovery_sign_ins::{self, GoesOn, KeptSignIn, SessionProof},
        },
    },
    error::MapResult,
    mail,
    sso,
    sso::{OIDCCode, OIDCCodeChallenge, OIDCCodeVerifier, OIDCState},
    util,
};

pub fn routes() -> Vec<Route> {
    routes![
        login,
        post_prelogin,
        prelogin_password,
        register_verification_email,
        register_verification_email_clicked,
        register_finish,
        prevalidate,
        authorize,
        authorize_confirm,
        oidcsignin,
        oidcsignin_error
    ]
}

#[post("/connect/token", data = "<data>")]
async fn login(data: Form<ConnectData>, client_header: ClientHeaders, conn: DbConn) -> JsonResult {
    let data: ConnectData = data.into_inner();
    // Keykeeper: a device identifier a session can be signed out by.
    if data.device_identifier.as_ref().is_some_and(|id| !id.is_well_formed()) {
        err!(NOT_A_DEVICE_ID)
    }

    let mut user_id: Option<UserId> = None;

    let login_result = match data.grant_type.as_ref() {
        "refresh_token" => {
            check_is_some(data.refresh_token.as_ref(), "refresh_token cannot be blank")?;
            refresh_login(data, &conn, &client_header.ip).await
        }
        "password" if CONFIG.sso_enabled() && CONFIG.sso_only() => err!("SSO sign-in is required"),
        "password" => {
            check_is_some(data.client_id.as_ref(), "client_id cannot be blank")?;
            check_is_some(data.password.as_ref(), "password cannot be blank")?;
            check_is_some(data.scope.as_ref(), "scope cannot be blank")?;
            check_is_some(data.username.as_ref(), "username cannot be blank")?;

            check_is_some(data.device_identifier.as_ref(), "device_identifier cannot be blank")?;
            check_is_some(data.device_name.as_ref(), "device_name cannot be blank")?;
            check_is_some(data.device_type.as_ref(), "device_type cannot be blank")?;

            password_login(data, &mut user_id, &conn, &client_header.ip).await
        }
        "client_credentials" => {
            check_is_some(data.client_id.as_ref(), "client_id cannot be blank")?;
            check_is_some(data.client_secret.as_ref(), "client_secret cannot be blank")?;
            check_is_some(data.scope.as_ref(), "scope cannot be blank")?;

            api_key_login(data, &mut user_id, &conn, &client_header.ip).await
        }
        "authorization_code" if CONFIG.sso_enabled() => {
            check_is_some(data.client_id.as_ref(), "client_id cannot be blank")?;
            check_is_some(data.code.as_ref(), "code cannot be blank")?;
            check_is_some(data.code_verifier.as_ref(), "code verifier cannot be blank")?;

            check_is_some(data.device_identifier.as_ref(), "device_identifier cannot be blank")?;
            check_is_some(data.device_name.as_ref(), "device_name cannot be blank")?;
            check_is_some(data.device_type.as_ref(), "device_type cannot be blank")?;

            sso_login(data, &mut user_id, &conn, &client_header.ip).await
        }
        // Keykeeper: each organization's own single sign-on (keykeeper_sso).
        // The server refuses SSO_ENABLED, so this is the only way in.
        "authorization_code" => {
            check_is_some(data.client_id.as_ref(), "client_id cannot be blank")?;
            check_is_some(data.code.as_ref(), "code cannot be blank")?;
            check_is_some(data.code_verifier.as_ref(), "code verifier cannot be blank")?;
            check_is_some(data.redirect_uri.as_ref(), "redirect_uri cannot be blank")?;

            check_is_some(data.device_identifier.as_ref(), "device_identifier cannot be blank")?;
            check_is_some(data.device_name.as_ref(), "device_name cannot be blank")?;
            check_is_some(data.device_type.as_ref(), "device_type cannot be blank")?;

            keykeeper_sso_login(data, &mut user_id, &conn, &client_header.ip).await
        }
        "send_access" => {
            crate::ratelimit::check_limit_unauthenticated(&client_header.ip.ip)?;
            check_is_some(data.client_id.as_ref(), "client_id cannot be blank")?;
            check_is_some(data.send_id.as_ref(), "send_id cannot be blank")?;

            let tokens = auth::SendTokens::generate_tokens(
                data.send_id.as_ref().unwrap(),
                data.password_hash_b64,
                &client_header.ip,
                &conn,
            )
            .await?;
            Ok(Json(tokens.to_json()))
        }
        // Keykeeper: getting back in with the recovery code (DESIGN.md,
        // "Using it"). Each of its steps is answered here, as a sign-in's
        // are, so the second step works as it does at sign-in.
        "keykeeper_recovery_helper" => {
            keykeeper_recovery::helper_grant(&recovery_fields(&data), &client_header.ip, &conn).await
        }
        "keykeeper_recovery_code" => {
            keykeeper_recovery::code_grant(&recovery_fields(&data), &client_header.ip, &conn).await
        }
        t => err!("Invalid type", t.escape_debug().to_string()),
    };

    if let Some(user_id) = user_id {
        match &login_result {
            Ok(_) => {
                log_user_event(
                    EventType::UserLoggedIn,
                    &user_id,
                    client_header.device_type,
                    &client_header.ip.ip,
                    &conn,
                )
                .await;
            }
            Err(e) => {
                if let Some(ev) = e.get_event() {
                    log_user_event(ev.event, &user_id, client_header.device_type, &client_header.ip.ip, &conn).await;
                }
            }
        }
    }

    login_result.map_err(try_again)
}

/// Keykeeper: what a refresh, a sign-in, or a policy change says while the
/// database can't be asked, or can't write, whoever asks.
const TRY_AGAIN: &str = "The server can't do this just now. Try again in a moment.";

/// Keykeeper: a refresh or a sign-in the database is the reason for not
/// answering. It says "try again later" (503). A refresh never says
/// `invalid_grant` for it, which every client takes for a session that's over:
/// the web vault and the extension sign out, and our apps take the
/// organizations' items off the device. The refresh token is as good as it
/// was, since a refresh never replaces it (AuthTokens::new keeps the session's
/// own). A sign-in whose organizations' rules can't be read is neither let in
/// past them nor told they apply. Nor is a policy saved while the database
/// can't say who it covers (`set_policy`).
fn not_now(err: crate::error::Error) -> crate::error::Error {
    err.with_msg(TRY_AGAIN).with_code(Status::ServiceUnavailable.code)
}

/// Keykeeper: `not_now` for what the database is the reason for, and anything
/// else as it is.
pub(super) fn try_again(err: crate::error::Error) -> crate::error::Error {
    if err.is_database() {
        not_now(err)
    } else {
        err
    }
}

async fn refresh_login(data: ConnectData, conn: &DbConn, ip: &ClientIp) -> JsonResult {
    // When a refresh token is invalid or missing we need to respond with an HTTP BadRequest (400)
    // It also needs to return a json which holds at least a key `error` with the value `invalid_grant`
    // See the link below for details
    // https://github.com/bitwarden/clients/blob/2ee158e720a5e7dbe3641caf80b569e97a1dd91b/libs/common/src/services/api.service.ts#L1786-L1797

    let Some(refresh_token) = data.refresh_token else {
        err_json!(json!({"error": "invalid_grant"}), "Missing refresh_token")
    };

    // ---
    // Disabled this variable, it was used to generate the JWT
    // Because this might get used in the future, and is add by the Bitwarden Server, lets keep it, but then commented out
    // See: https://github.com/dani-garcia/vaultwarden/issues/4156
    // ---
    // let members = Membership::find_confirmed_by_user(&user.uuid, conn).await;
    match auth::refresh_tokens(ip, &refresh_token, data.client_id, conn).await {
        Err(err) if err.is_database() => Err(not_now(err)),
        Err(err) => {
            err_json!(
                json!({"error": "invalid_grant"}),
                format!("Unable to refresh login credentials: {}", err.message())
            )
        }
        Ok((mut device, auth_tokens)) => {
            // Save to update `device.updated_at` to track usage and toggle new status
            // Keykeeper: only while the session is still the device's
            // (Device::session_used): a device signed out, or an account
            // whose sessions ended, while this was answered gets no tokens.
            if !device.session_used(conn).await.map_err(not_now)? {
                err_json!(json!({"error": "invalid_grant"}), "The session ended while it was refreshed")
            }

            let result = json!({
                "refresh_token": auth_tokens.refresh_token(),
                "access_token": auth_tokens.access_token(),
                "expires_in": auth_tokens.expires_in(),
                "token_type": "Bearer",
                "scope": auth_tokens.scope(),
            });

            Ok(Json(result))
        }
    }
}

// After exchanging the code we need to check first if 2FA is needed before continuing
async fn sso_login(data: ConnectData, user_id: &mut Option<UserId>, conn: &DbConn, ip: &ClientIp) -> JsonResult {
    AuthMethod::Sso.check_scope(data.scope.as_ref())?;

    // Ratelimit the login
    crate::ratelimit::check_limit_login(&ip.ip)?;

    let (code, code_verifier) = match (data.code.as_ref(), data.code_verifier.as_ref()) {
        (None, _) => err!(
            "Got no code in OIDC data",
            ErrorEvent {
                event: EventType::UserFailedLogIn
            }
        ),
        (_, None) => err!(
            "Got no code verifier in OIDC data",
            ErrorEvent {
                event: EventType::UserFailedLogIn
            }
        ),
        (Some(code), Some(code_verifier)) => (code, code_verifier.clone()),
    };

    let (sso_auth, user_infos) = sso::exchange_code(code, code_verifier, conn).await?;
    let user_with_sso = match SsoUser::find_by_identifier(&user_infos.identifier, conn).await {
        None => match SsoUser::find_by_mail(&user_infos.email, conn).await {
            None => None,
            Some((user, Some(_))) => {
                error!(
                    "Login failure ({}), existing SSO user ({}) with same email ({})",
                    user_infos.identifier, user.uuid, user.email
                );
                err_silent!(
                    "Existing SSO user with same email",
                    ErrorEvent {
                        event: EventType::UserFailedLogIn
                    }
                )
            }
            Some((user, None))
                if user.private_key.is_none()
                    && !CONFIG.sso_signups_allowed()
                    && !CONFIG.is_email_domain_allowed(&user.email)
                    && !CONFIG.mail_enabled()
                    && Invitation::find_by_mail(&user.email, conn).await.is_none() =>
            {
                error!(
                    "Login failure ({}), no invitation with email ({}) was found",
                    user_infos.identifier, user.email
                );
                err_silent!(
                    "Missing invitation",
                    ErrorEvent {
                        event: EventType::UserFailedLogIn
                    }
                )
            }
            Some((user, None)) if user.private_key.is_some() && !CONFIG.sso_signups_match_email() => {
                error!(
                    "Login failure ({}), existing non SSO user ({}) with same email ({}) and association is disabled",
                    user_infos.identifier, user.uuid, user.email
                );
                err_silent!(
                    "Existing non SSO user with same email",
                    ErrorEvent {
                        event: EventType::UserFailedLogIn
                    }
                )
            }
            Some((user, None)) => match user_infos.email_verified {
                None if !CONFIG.sso_allow_unknown_email_verification() => {
                    error!(
                        "Login failure ({}), existing non SSO user ({}) with same email ({}) and email verification status is unknown",
                        user_infos.identifier, user.uuid, user.email
                    );
                    err_silent!(
                        "Email verification status is unknown",
                        ErrorEvent {
                            event: EventType::UserFailedLogIn
                        }
                    )
                }
                Some(false) => {
                    error!(
                        "Login failure ({}), existing non SSO user ({}) with same email ({}) and email is not verified",
                        user_infos.identifier, user.uuid, user.email
                    );
                    err_silent!(
                        "Email is not verified by the SSO provider",
                        ErrorEvent {
                            event: EventType::UserFailedLogIn
                        }
                    )
                }
                _ => Some((user, None)),
            },
        },
        Some((user, sso_user)) => Some((user, Some(sso_user))),
    };

    let now = Utc::now().naive_utc();
    // Will trigger 2FA flow if needed
    let (user, mut device, (twofactor_token, counted_method), sso_user) = match user_with_sso {
        None => {
            if !CONFIG.is_sso_signup_allowed(&user_infos.email) {
                if CONFIG.signups_domains_whitelist().is_empty() {
                    err!(
                        "Signups are disabled. You will need an invitation",
                        ErrorEvent {
                            event: EventType::UserFailedLogIn
                        }
                    );
                }
                err!(
                    "Email domain not allowed",
                    ErrorEvent {
                        event: EventType::UserFailedLogIn
                    }
                );
            }

            match user_infos.email_verified {
                None if !CONFIG.sso_allow_unknown_email_verification() => err!(
                    "Your provider does not send email verification status.\n\
                    You will need to change the server configuration (check `SSO_ALLOW_UNKNOWN_EMAIL_VERIFICATION`) to log in.",
                    ErrorEvent {
                        event: EventType::UserFailedLogIn
                    }
                ),
                Some(false) => err!(
                    "You need to verify your email with your provider before you can log in",
                    ErrorEvent {
                        event: EventType::UserFailedLogIn
                    }
                ),
                _ => (),
            }

            let mut user = User::new(&user_infos.email, user_infos.user_name.clone());
            user.verified_at = Some(now);
            user.create(conn).await?;

            let device = get_device_for_session(&data, conn, &user).await?;

            (user, device, (None, false), None)
        }
        Some((user, _)) if !user.enabled => {
            err!(
                "This user has been disabled",
                format!("IP: {}. Username: {}.", ip.ip, user.email),
                ErrorEvent {
                    event: EventType::UserFailedLogIn
                }
            )
        }
        Some((mut user, sso_user)) => {
            let mut device = get_device_for_session(&data, conn, &user).await?;

            // Keykeeper: as for a password (password_login).
            keykeeper_given_password::check_sign_in(&user, data.keykeeper_chooses_password.as_deref(), conn).await?;
            let past = twofactor_auth(&mut user, &data, &mut device, ip, conn).await?;
            // Keykeeper: the recovery code gets someone a rule covers only a
            // session to set up a new method, which this sign-in can't give.
            if past.by_recovery_code {
                err!("Sign in with your master password to use your two-step recovery code.")
            }
            let past = (past.remember, past.counted_method);

            if user.private_key.is_none() {
                // User was invited a stub was created
                user.verified_at = Some(now);
                if let Some(ref user_name) = user_infos.user_name {
                    user.name = user_name.clone();
                }

                // Keykeeper: only those columns, so a sign-in never waits or
                // fails for another save (keykeeper_stale_saves).
                user.save_verified_by_sso(conn).await?;
            }

            if user.email != user_infos.email {
                if CONFIG.mail_enabled() {
                    mail::send_sso_change_email(&user_infos.email).await?;
                }
                info!("User {} email changed in SSO provider from {} to {}", user.uuid, user.email, user_infos.email);
            }

            (user, device, past, sso_user)
        }
    };

    // Set the user_uuid here to be passed back used for event logging.
    *user_id = Some(user.uuid.clone());

    // Keykeeper: for the sign-in history.
    let second_step = counted_second_step(&user, &data, conn).await;

    // We passed 2FA get auth tokens
    let auth_tokens = sso::redeem(&device, &user, data.client_id, sso_user, sso_auth, user_infos, conn).await?;

    authenticated_response(
        &user,
        &mut device,
        auth_tokens,
        twofactor_token,
        Shown::single_sign_on(second_step, counted_method),
        conn,
        ip,
    )
    .await
}

/// Keykeeper: a sign-in with an organization's own single sign-on, once the
/// web vault redeems the code this server gave it. keykeeper_sso decides who
/// it is (never by the email Microsoft sends); two-step login works as for a
/// password; and the master password still unlocks, so the answer is a
/// password login's. See DESIGN.md, "Sign in with Microsoft Entra ID".
async fn keykeeper_sso_login(
    data: ConnectData,
    user_id: &mut Option<UserId>,
    conn: &DbConn,
    ip: &ClientIp,
) -> JsonResult {
    AuthMethod::Sso.check_scope(data.scope.as_ref())?;
    crate::ratelimit::check_limit_login(&ip.ip)?;
    let (Some(code), Some(verifier)) = (data.code.as_ref(), data.code_verifier.as_ref()) else {
        err!("Got no code in OIDC data")
    };
    let (login, mut user) = keykeeper_sso::redeem_code(
        code,
        verifier,
        data.client_id.as_deref(),
        data.redirect_uri.as_deref(),
        &ip.ip,
        conn,
    )
    .await?;
    *user_id = Some(user.uuid.clone());

    let mut device = get_device_for_session(&data, conn, &user).await?;
    // Keykeeper: as for a password (password_login).
    keykeeper_given_password::check_sign_in(&user, data.keykeeper_chooses_password.as_deref(), conn).await?;
    let past = twofactor_auth(&mut user, &data, &mut device, ip, conn).await?;
    let twofactor_token = past.remember;
    // Keykeeper: past two-step login, the code is used up, whether this ends
    // in a login or in a session to set up two-step login, so it makes one
    // of either, never more.
    keykeeper_sso::use_code(&login, conn).await?;

    if user.private_key.is_none() {
        // Invited, with no account yet: Entra vouched for them, so their
        // email counts as verified, and the apps ask them for a master
        // password next (upstream's first single sign-on).
        user.verified_at = Some(Utc::now().naive_utc());
        // Keykeeper: only those columns (keykeeper_stale_saves).
        user.save_verified_by_sso(conn).await?;
    }

    // Keykeeper: two-step login for admins. This organization's single
    // sign-on meets its own requirement for its admins and custom roles
    // (unless its ID token says the sign-in had no MFA), and the session
    // records it for its refreshes; any other that isn't met gets a setup
    // session instead of a login.
    let sso_org = login.counts_for_two_step().then(|| login.org_id().clone());
    keykeeper_two_step::check_sign_in(&user, sso_org.as_ref(), device.atype, past.by_recovery_code, None, conn).await?;

    keykeeper_sso::finish_login(&login, &user, device.atype, &ip.ip, conn).await?;
    let second_step = counted_second_step(&user, &data, conn).await;
    let auth_tokens = auth::AuthTokens::new(&device, &user, AuthMethod::Sso, data.client_id).with_sso_org(sso_org);
    authenticated_response(
        &user,
        &mut device,
        auth_tokens,
        twofactor_token,
        Shown::single_sign_on(second_step, past.counted_method),
        conn,
        ip,
    )
    .await
}

async fn password_login(data: ConnectData, user_id: &mut Option<UserId>, conn: &DbConn, ip: &ClientIp) -> JsonResult {
    // Validate scope
    AuthMethod::Password.check_scope(data.scope.as_ref())?;

    // Ratelimit the login
    crate::ratelimit::check_limit_login(&ip.ip)?;

    // Get the user
    let username = data.username.as_ref().unwrap().trim();
    let log_username = username.escape_debug();
    // Keykeeper: an account that can't be looked up is neither a wrong password
    // nor a try against the account's limits, whoever asks (`try_again`).
    let found = User::try_find_by_mail(username, conn).await?;
    // Keykeeper: and the account's own limits, whether or not it exists. A
    // device already signed in to it gets a limit of its own across the
    // account instead, so its owner's own devices get through guesses from
    // elsewhere, but a device id, which isn't secret, doesn't mean unlimited
    // guesses. See DESIGN.md, "Login limits".
    let known_device = match (&found, data.device_identifier.as_ref()) {
        (Some(user), Some(device)) => Device::find_by_uuid_and_user(device, &user.uuid, conn).await.is_some(),
        _ => false,
    };
    if known_device {
        crate::ratelimit::check_limit_login_known_device(username)?;
    } else {
        crate::ratelimit::check_limit_login_account(username, &ip.ip)?;
    }
    let Some(mut user) = found else {
        err!("Username or password is incorrect. Try again", format!("IP: {}. Username: {log_username}.", ip.ip))
    };

    // Set the user_id here to be passed back used for event logging.
    *user_id = Some(user.uuid.clone());

    let password = data.password.as_ref().unwrap();

    // Keykeeper: the device whose approval this sign-in comes with, if any:
    // signing that one out signs this one out too.
    let mut approved_by = None;
    // Keykeeper: whether the master password was typed here and taken, for the
    // session (SessionProof).
    let mut proof = None;
    // If we get an auth request, we don't check the user's password, but the access code of the auth request
    if let Some(ref auth_request_id) = data.auth_request {
        let Some(auth_request) = AuthRequest::try_find_by_uuid_and_user(auth_request_id, &user.uuid, conn).await?
        else {
            err!(
                "Auth request not found. Try again.",
                format!("IP: {}. Username: {log_username}.", ip.ip),
                ErrorEvent {
                    event: EventType::UserFailedLogIn,
                }
            )
        };

        // Keykeeper: the request's own 15 minutes, as everywhere else, and
        // only the device that asked, as the type it asked as (DESIGN.md,
        // "Approving a sign-in from another device").
        let request_expired = auth_request.is_expired();
        let same_device = keykeeper_device_approval::is_requesting_device(
            &auth_request,
            data.device_identifier.as_ref(),
            util::try_parse_string(data.device_type.as_ref()).unwrap_or(14),
        );

        if auth_request.user_uuid != user.uuid
            || !auth_request.approved.unwrap_or(false)
            || auth_request.authentication_date.is_some()
            || request_expired
            || !same_device
            || ip.ip.to_string() != auth_request.request_ip
            || !auth_request.check_access_code(password)
        {
            err!(
                "Username or access code is incorrect. Try again",
                format!("IP: {}. Username: {log_username}.", ip.ip),
                ErrorEvent {
                    event: EventType::UserFailedLogIn,
                }
            )
        }
        approved_by = auth_request.response_device_id;
    } else if user.check_valid_password(password) {
        proof = Some(SessionProof::Password);
    } else {
        err!(
            "Username or password is incorrect. Try again",
            format!("IP: {}. Username: {log_username}.", ip.ip),
            ErrorEvent {
                event: EventType::UserFailedLogIn,
            }
        )
    }

    // Check if the user is disabled
    if !user.enabled {
        err!(
            "This user has been disabled",
            format!("IP: {}. Username: {log_username}.", ip.ip),
            ErrorEvent {
                event: EventType::UserFailedLogIn
            }
        )
    }

    // Keykeeper: someone an organization requires to sign in with its single
    // sign-on is sent there, once their password checked out, so the answer
    // says nothing to anyone without it. Owners and an MSP's staff are never
    // required. Someone not linked to it yet goes on to two-step login, and
    // then gets a linking session instead of a login (below). See
    // keykeeper_sso::password_requirement.
    let requirement = keykeeper_sso::password_requirement(&user.uuid, conn).await?;
    let use_sso = match &requirement {
        Some(keykeeper_sso::PasswordRequirement::UseSso(identifier)) => Some(identifier.clone()),
        // Signing in with a device's approval proves no password: it can't
        // start linking.
        Some(keykeeper_sso::PasswordRequirement::LinkFirst(_, identifier)) if data.auth_request.is_some() => {
            Some(identifier.clone())
        }
        _ => None,
    };
    if let Some(identifier) = use_sso {
        let message = "Your organization requires you to sign in with single sign-on.";
        err_json!(
            json!({
                "error": "invalid_grant",
                "error_description": message,
                "SsoOrganizationIdentifier": identifier,
                "ErrorModel": { "Message": message, "Object": "error" },
            }),
            format!("IP: {}. Username: {log_username}. Single sign-on required.", ip.ip)
        )
    }

    // Keykeeper: someone whose organization gave them this master password
    // chooses their own where the app asks for it, or else in the web vault.
    // Before two-step login (keykeeper_given_password::check_sign_in).
    keykeeper_given_password::check_sign_in(&user, data.keykeeper_chooses_password.as_deref(), conn).await?;

    // Change the KDF Iterations (only when not logging in with an auth request)
    if data.auth_request.is_none() {
        kdf_upgrade(&mut user, password, conn).await?;
    }

    let now = Utc::now().naive_utc();

    if user.verified_at.is_none() && CONFIG.mail_enabled() && CONFIG.signups_verify() {
        if user.last_verifying_at.is_none()
            || now.signed_duration_since(user.last_verifying_at.unwrap()).num_seconds()
                > i64::from(CONFIG.signups_verify_resend_time())
        {
            let resend_limit = i32::from(CONFIG.signups_verify_resend_limit());
            if resend_limit == 0 || user.login_verify_count < resend_limit {
                // We want to send another email verification if we require signups to verify
                // their email address, and we haven't sent them a reminder in a while...
                user.last_verifying_at = Some(now);
                user.login_verify_count += 1;

                // Keykeeper: only those columns (keykeeper_stale_saves).
                if let Err(e) = user.save_verification_reminder(conn).await {
                    error!("Error updating user: {e:#?}");
                }

                if let Err(e) = mail::send_verify_email(&user.email, &user.uuid).await {
                    error!("Error auto-sending email verification email: {e:#?}");
                }
            }
        }

        // We still want the login to fail until they actually verified the email address
        err!(
            "Please verify your email before trying again.",
            format!("IP: {}. Username: {log_username}.", ip.ip),
            ErrorEvent {
                event: EventType::UserFailedLogIn
            }
        )
    }

    let mut device = get_device_for_session(&data, conn, &user).await?;

    // Keykeeper: whether the account has two-step login, before a recovery
    // code can turn it off: that's a second step too.
    let two_step_on = TwoFactor::find_by_user(&user.uuid, conn).await.iter().any(|tf| tf.enabled);

    // Keykeeper: a lost second step (DESIGN.md, "A lost second step"). Once
    // the master password has checked out (a device's approval doesn't prove
    // it), its request starts, takes its code by email, and waits; once its
    // wait has ended, two-step login is off, and the sign-in goes on with the
    // token this device is known by from now on
    // (keykeeper_recovery::lost_second_step).
    let past_second_step = if data.auth_request.is_none() {
        keykeeper_recovery::lost_second_step(&recovery_fields(&data), &mut user, &mut device, ip, conn).await?
    } else {
        None
    };
    let recovered = past_second_step.is_some();
    let past = if recovered {
        PastTwoStep {
            remember: past_second_step,
            by_recovery_code: false,
            counted_method: false,
        }
    } else {
        twofactor_auth(&mut user, &data, &mut device, ip, conn).await?
    };
    let (twofactor_token, by_recovery_code) = (past.remember, past.by_recovery_code);

    // Keykeeper: the organizations' rules for a sign-in with a device's
    // approval, which proves no password: the hook for any rule that must
    // hold for it as well as for a password (requiring single sign-on, and
    // two-step login for admins). See
    // keykeeper_device_approval::approved_sign_in_rules.
    if data.auth_request.is_some() {
        keykeeper_device_approval::approved_sign_in_rules(&user, &device, conn).await?;
    }

    // Keykeeper: the new-device check. An account without two-step login
    // signing in with its password on a device it has never used waits
    // until the person approves it from another of their devices (typing
    // the number this one shows), or with a code by email. Before the
    // linking and setup sessions below, so neither is reached with a
    // password alone on a new device. A device that's in gets a token of its
    // own, in two-step login's TwoFactorToken answer, which upstream's
    // clients send back next time as the "remember" token. A device's
    // approval comes only from a device that has signed in before, so it
    // isn't asked. See keykeeper_new_device.
    let device_token = if data.auth_request.is_none() {
        keykeeper_new_device::check_sign_in(
            keykeeper_new_device::SignIn {
                user: &user,
                device: &device,
                ip: &ip.ip,
                two_step_on: two_step_on || recovered,
                remembered: data
                    .two_factor_token
                    .as_deref()
                    .filter(|_| data.two_factor_provider == Some(TwoFactorType::Remember as i32)),
                otp: data.new_device_otp.as_deref(),
            },
            conn,
        )
        .await?
    } else {
        None
    };
    // Keykeeper: a sign-in another device approved through the new-device
    // check keeps that device, as one with a device's approval does.
    if device_token.is_some() && approved_by.is_none() {
        approved_by =
            keykeeper_recovery_sign_ins::new_device_approver(&user.uuid, &device.uuid, Utc::now().naive_utc(), conn)
                .await;
    }

    // Keykeeper: required to use single sign-on and not linked yet: their
    // password and two-step login checked out, so they get a linking session,
    // which can only link them to that organization's single sign-on, and no
    // login. The web vault takes them through linking, then single sign-on.
    if let Some(keykeeper_sso::PasswordRequirement::LinkFirst(org_id, identifier)) = requirement {
        let session = keykeeper_sso::start_linking(&user.uuid, &org_id, conn).await?;
        let message = "Your organization requires single sign-on. Link your Microsoft account to continue.";
        // Keykeeper: the device's token too, when this sign-in passed the
        // new-device check, so the next one from this device isn't new.
        let mut body = json!({
            "error": "invalid_grant",
            "error_description": message,
            "SsoOrganizationIdentifier": identifier,
            "KeykeeperSsoLinkSession": session,
            "ErrorModel": { "Message": message, "Object": "error" },
        });
        if let Some(token) = &device_token {
            body["TwoFactorToken"] = json!(token);
        }
        err_json!(body, format!("IP: {}. Username: {log_username}. Single sign-on required; linking first.", ip.ip))
    }

    // Keykeeper: two-step login for admins. Someone whose role requires it
    // and who has no method that counts (an authenticator app, a security key
    // or passkey, or Duo; email codes don't) gets a setup session, which can
    // only set one up, instead of a login. A device's approval proves no
    // password, so it gets none: approved_sign_in_rules refused it above.
    // The two-step recovery code gets someone a rule covers a setup session
    // whatever methods they have (twofactor_auth). See keykeeper_two_step.
    if data.auth_request.is_none() {
        // A finished wait past a lost second step gave the device its token
        // too (an organization's own owner, whom the rule still covers): it's
        // known from now on, however far they get with setting it up.
        let known = device_token.as_deref().or(twofactor_token.as_deref().filter(|_| recovered));
        keykeeper_two_step::check_sign_in(&user, None, device.atype, by_recovery_code, known, conn).await?;
    }

    // Like upstream, an auth request can be used for one login only. Marked after 2FA so a 2FA prompt doesn't use it up.
    if let Some(ref auth_request_id) = data.auth_request
        && !AuthRequest::set_authentication_date(auth_request_id, conn).await?
    {
        err!(
            "Username or access code is incorrect. Try again",
            format!("IP: {}. Username: {log_username}.", ip.ip),
            ErrorEvent {
                event: EventType::UserFailedLogIn,
            }
        )
    }

    // Keykeeper: a session that came from a device's approval says so, and
    // never approves another sign-in itself.
    let method = if data.auth_request.is_some() {
        AuthMethod::AuthRequest
    } else {
        AuthMethod::Password
    };
    let shown = Shown {
        second_step: counted_second_step(&user, &data, conn).await,
        approved_by,
        proof,
        counted_method: past.counted_method,
    };
    let auth_tokens = auth::AuthTokens::new(&device, &user, method, data.client_id);

    authenticated_response(&user, &mut device, auth_tokens, twofactor_token.or(device_token), shown, conn, ip).await
}

/// Keykeeper: the second step a sign-in passed, once two-step login let it
/// through, where it's one that counts on the ways back (H-D: an
/// authenticator app's code, or a security key or passkey): what the sign-in
/// history keeps of it. Only a method the account has on, since two-step
/// login then checked it (`twofactor_auth`); what a sign-in sends without one
/// was never looked at.
async fn counted_second_step(user: &User, data: &ConnectData, conn: &DbConn) -> Option<RequestSecondStep> {
    let provider = data.two_factor_provider?;
    let (method, counted) = match TwoFactorType::from_i32(provider)? {
        method @ TwoFactorType::Authenticator => (method, RequestSecondStep::Authenticator),
        method @ TwoFactorType::Webauthn => (method, RequestSecondStep::SecurityKey),
        _ => return None,
    };
    TwoFactor::find_by_user_and_type(&user.uuid, method, conn).await.filter(|kept| kept.enabled).map(|_| counted)
}

async fn authenticated_response(
    user: &User,
    device: &mut Device,
    auth_tokens: auth::AuthTokens,
    twofactor_token: Option<String>,
    shown: Shown,
    conn: &DbConn,
    ip: &ClientIp,
) -> JsonResult {
    // Keykeeper: the sign-in history keeps each sign-in that gets a session,
    // in the transaction that saves the session (Device::save_signed_in_with), and
    // tells the person of a new device itself, with a "This wasn't me" link
    // (keykeeper_sign_in_history::signing_in). Upstream's email goes only when
    // that one couldn't.
    let method = &auth_tokens.refresh_claims.sub;
    // Keykeeper: a sign-in finishes, so "has to set up two-step login" ends
    // (SetupMark).
    SetupMark::end(&user.uuid, conn).await?;
    let (proof, counted_method) = (shown.proof, shown.counted_method);
    let told = keykeeper_sign_in_history::signing_in(user, device, method, shown, &ip.ip, conn).await;
    if !told.by_email && CONFIG.mail_enabled() && told.fresh {
        let now = Utc::now().naive_utc();
        if let Err(e) = mail::send_new_device_logged_in(&user.email, &ip.ip.to_string(), &now, device).await {
            error!("Error sending new device email: {e:#?}");

            if CONFIG.require_device_email() {
                err!(
                    "Could not send login notification email. Please contact your administrator.",
                    ErrorEvent {
                        event: EventType::UserFailedLogIn
                    }
                )
            }
        }
    }

    // Keykeeper: someone still held back to setting up two-step login, whose
    // method was saved and nothing more, as when the server stopped there. This
    // sign-in showed it, so the hold ends, and every session it wasn't shown in,
    // before this one is saved. For anyone else it's one read.
    if counted_method {
        keykeeper_two_step::end_hold_with_method(user, GoesOn::SignIn(device.uuid.clone()), conn).await?;
    }

    signed_in_answer(user, device, &auth_tokens, twofactor_token, (proof, told.kept), conn, ip).await
}

/// Keykeeper: the sign-in a finished recovery ends in (DESIGN.md,
/// "Finishing"): what a password sign-in's is once the password and two-step
/// login checked out. An organization that requires its single sign-on still
/// sends them there, and a rule that requires two-step login of them gives a
/// setup session, both as at a password sign-in. The finish keeps the sign-in
/// in the history itself, and told the person. The device's token for the
/// new-device check goes with either: the recovery's wait has passed on it, so
/// it's known from now on, however far they get with setting up two-step login.
/// With `ask_second_step` nothing signs in here: it's saved, and the sign-in
/// that comes next asks for the second step.
pub async fn recovered_sign_in(
    user: &User,
    device: &mut Device,
    client_id: Option<String>,
    ask_second_step: bool,
    ip: &ClientIp,
    conn: &DbConn,
) -> JsonResult {
    if let Some(
        keykeeper_sso::PasswordRequirement::UseSso(identifier)
        | keykeeper_sso::PasswordRequirement::LinkFirst(_, identifier),
    ) = keykeeper_sso::password_requirement(&user.uuid, conn).await?
    {
        let message = "Your organization requires you to sign in with single sign-on.";
        err_json!(
            json!({
                "error": "invalid_grant",
                "error_description": message,
                "SsoOrganizationIdentifier": identifier,
                "ErrorModel": { "Message": message, "Object": "error" },
            }),
            format!("IP: {}. Username: {}. Recovered; single sign-on required.", ip.ip, user.email)
        )
    }
    if ask_second_step {
        let message = "Your new master password is saved. Sign in with it and your second step.";
        err_json!(
            json!({
                "message": message,
                "error": "invalid_grant",
                "error_description": message,
                "KeykeeperAskSecondStep": true,
                "ErrorModel": { "Message": message, "Object": "error" },
            }),
            format!("IP: {}. Username: {}. Recovered; the second step is asked for next.", ip.ip, user.email)
        )
    }
    let device_token = KnownDeviceToken::issue(&user.uuid, &device.uuid, Utc::now().naive_utc(), conn).await;
    keykeeper_two_step::check_sign_in(user, None, device.atype, false, Some(&device_token), conn).await?;
    SetupMark::end(&user.uuid, conn).await?;
    let auth_tokens = auth::AuthTokens::new(device, user, AuthMethod::Password, client_id);
    let answer = signed_in_answer(
        user,
        device,
        &auth_tokens,
        Some(device_token),
        (Some(SessionProof::Password), None),
        conn,
        ip,
    )
    .await?;
    log_user_event(EventType::UserLoggedIn, &user.uuid, device.atype, &ip.ip, conn).await;
    Ok(answer)
}

/// Keykeeper: the rest of `authenticated_response`, which a finished recovery
/// answers with too (`recovered_sign_in`): with what the session is kept as
/// proven by, and what the history keeps of it.
async fn signed_in_answer(
    user: &User,
    device: &mut Device,
    auth_tokens: &auth::AuthTokens,
    twofactor_token: Option<String>,
    (proof, kept): (Option<SessionProof>, Option<KeptSignIn>),
    conn: &DbConn,
    ip: &ClientIp,
) -> JsonResult {
    // Keykeeper: whether they were given this master password, before anything
    // is saved, so a database that can't say signs nobody in. Until they've
    // chosen their own, the device isn't told of changes to the vault either.
    let password_given = AccountRecovery::password_is_given(&user.uuid, conn).await?;

    // register push device
    if !device.is_new() && !password_given {
        register_push_device(device, conn).await?;
    }

    // Save to update `device.updated_at` to track usage and toggle new status
    // Keykeeper: the session, with the sign-in's row in the history
    // (Device::save_signed_in_with): both or neither.
    device.save_signed_in_with(user, proof, kept, conn).await?;

    let master_password_policy = identity_master_password_policy(user, conn).await;

    let has_master_password = !user.password_hash.is_empty();
    let master_password_unlock = if has_master_password {
        json!({
            "Kdf": {
                "KdfType": user.client_kdf_type,
                "Iterations": user.client_kdf_iter,
                "Memory": user.client_kdf_memory,
                "Parallelism": user.client_kdf_parallelism
            },
            // This field is named inconsistently and will be removed and replaced by the "wrapped" variant in the apps.
            // https://github.com/bitwarden/android/blob/release/2025.12-rc41/network/src/main/kotlin/com/bitwarden/network/model/MasterPasswordUnlockDataJson.kt#L22-L26
            "MasterKeyEncryptedUserKey": user.akey,
            "MasterKeyWrappedUserKey": user.akey,
            "Salt": user.email
        })
    } else {
        Value::Null
    };

    let account_keys = if user.private_key.is_some() {
        json!({
            "publicKeyEncryptionKeyPair": {
                "wrappedPrivateKey": user.private_key,
                "publicKey": user.public_key,
                "Object": "publicKeyEncryptionKeyPair"
            },
            "Object": "privateKeys"
        })
    } else {
        Value::Null
    };

    let mut result = json!({
        "access_token": auth_tokens.access_token(),
        "expires_in": auth_tokens.expires_in(),
        "token_type": "Bearer",
        "refresh_token": auth_tokens.refresh_token(),
        "PrivateKey": user.private_key,
        // Keykeeper: the account's hybrid key pair (keykeeper_hybrid).
        "KeykeeperKemPublicKey": user.keykeeper_kem_public_key,
        "KeykeeperKemPrivateKey": user.keykeeper_kem_private_key,
        "Kdf": user.client_kdf_type,
        "KdfIterations": user.client_kdf_iter,
        "KdfMemory": user.client_kdf_memory,
        "KdfParallelism": user.client_kdf_parallelism,
        "ForcePasswordReset": password_given,
        "MasterPasswordPolicy": master_password_policy,
        "scope": auth_tokens.scope(),
        "AccountKeys": account_keys,
        "UserDecryptionOptions": {
            "HasMasterPassword": has_master_password,
            "MasterPasswordUnlock": master_password_unlock,
            "Object": "userDecryptionOptions"
        },
    });

    if !user.akey.is_empty() {
        result["Key"] = Value::String(user.akey.clone());
    }

    if let Some(token) = twofactor_token {
        result["TwoFactorToken"] = Value::String(token);
    }

    // Keykeeper: the account's latest finished recovery, so a device whose
    // session it ended can say so (keykeeper_recovery::put_in_sign_in).
    keykeeper_recovery::put_in_sign_in(&mut result, user, conn).await;

    info!("User {} logged in successfully. IP: {}", user.email, ip.ip);
    Ok(Json(result))
}

async fn api_key_login(data: ConnectData, user_id: &mut Option<UserId>, conn: &DbConn, ip: &ClientIp) -> JsonResult {
    // Ratelimit the login
    crate::ratelimit::check_limit_login(&ip.ip)?;

    // Validate scope
    match data.scope.as_ref() {
        Some(scope) if scope == &AuthMethod::UserApiKey.scope() => {
            // Like upstream, only the user API key logs in a device
            check_is_some(data.device_identifier.as_ref(), "device_identifier cannot be blank")?;
            check_is_some(data.device_name.as_ref(), "device_name cannot be blank")?;
            check_is_some(data.device_type.as_ref(), "device_type cannot be blank")?;

            user_api_key_login(data, user_id, conn, ip).await
        }
        Some(scope) if scope == &AuthMethod::OrgApiKey.scope() => organization_api_key_login(data, conn, ip).await,
        _ => err!("Scope not supported"),
    }
}

async fn user_api_key_login(
    data: ConnectData,
    user_id: &mut Option<UserId>,
    conn: &DbConn,
    ip: &ClientIp,
) -> JsonResult {
    // Get the user via the client_id
    let client_id = data.client_id.as_ref().unwrap();
    let Some(client_user_id) = client_id.strip_prefix("user.") else {
        err!("Malformed client_id", format!("IP: {}.", ip.ip))
    };
    let client_user_id: UserId = client_user_id.into();
    let Some(user) = User::try_find_by_uuid(&client_user_id, conn).await? else {
        err!("Invalid client_id", format!("IP: {}.", ip.ip))
    };

    // Set the user_id here to be passed back used for event logging.
    *user_id = Some(user.uuid.clone());

    // Check if the user is disabled
    if !user.enabled {
        err!(
            "This user has been disabled (API key login)",
            format!("IP: {}. Username: {}.", ip.ip, user.email),
            ErrorEvent {
                event: EventType::UserFailedLogIn
            }
        )
    }

    // Check API key. Note that API key logins bypass 2FA.
    let client_secret = data.client_secret.as_ref().unwrap();
    if !user.check_valid_api_key(client_secret) {
        err!(
            "Incorrect client_secret",
            format!("IP: {}. Username: {}.", ip.ip, user.email),
            ErrorEvent {
                event: EventType::UserFailedLogIn
            }
        )
    }

    // Keykeeper: an API key skips two-step login, so it doesn't sign in
    // someone whose role requires two-step login and who hasn't set it up.
    keykeeper_two_step::check_api_key(&user, conn).await?;
    // Nor, with Strict's tick, someone who takes only a passkey or security
    // key: the API key would be a way past it (keykeeper_recovery).
    keykeeper_recovery::check_api_key(&user, conn).await?;
    // Nor someone whose organization gave them their master password, until
    // they've chosen their own (keykeeper_given_password).
    keykeeper_given_password::check_api_key(&user, conn).await?;

    let mut device = get_device(&data, conn, &user).await?;

    // Keykeeper: the sign-in history, as for every other sign-in
    // (authenticated_response).
    let told =
        keykeeper_sign_in_history::signing_in(&user, &device, &AuthMethod::UserApiKey, Shown::default(), &ip.ip, conn)
            .await;
    if !told.by_email && CONFIG.mail_enabled() && told.fresh {
        let now = Utc::now().naive_utc();
        if let Err(e) = mail::send_new_device_logged_in(&user.email, &ip.ip.to_string(), &now, &device).await {
            error!("Error sending new device email: {e:#?}");

            if CONFIG.require_device_email() {
                err!(
                    "Could not send login notification email. Please contact your administrator.",
                    ErrorEvent {
                        event: EventType::UserFailedLogIn
                    }
                )
            }
        }
    }

    // ---
    // Disabled this variable, it was used to generate the JWT
    // Because this might get used in the future, and is add by the Bitwarden Server, lets keep it, but then commented out
    // See: https://github.com/dani-garcia/vaultwarden/issues/4156
    // ---
    // let orgs = Membership::find_confirmed_by_user(&user.uuid, conn).await;
    let mut access_claims = auth::LoginJwtClaims::default(&device, &user, &AuthMethod::UserApiKey, data.client_id);

    // Save to update `device.updated_at` to track usage and toggle new status
    // Keykeeper: with the sign-in's row in the history, both or neither. An
    // API key's session is the device's own, apart from a sign-in's, which it
    // never replaces, and its token names it.
    access_claims.keykeeper_session = Some(device.save_api_key_signed_in(&user, told.kept, conn).await?);

    info!("User {} logged in successfully via API key. IP: {}", user.email, ip.ip);

    let has_master_password = !user.password_hash.is_empty();
    let master_password_unlock = if has_master_password {
        json!({
            "Kdf": {
                "KdfType": user.client_kdf_type,
                "Iterations": user.client_kdf_iter,
                "Memory": user.client_kdf_memory,
                "Parallelism": user.client_kdf_parallelism
            },
            // This field is named inconsistently and will be removed and replaced by the "wrapped" variant in the apps.
            // https://github.com/bitwarden/android/blob/release/2025.12-rc41/network/src/main/kotlin/com/bitwarden/network/model/MasterPasswordUnlockDataJson.kt#L22-L26
            "MasterKeyEncryptedUserKey": user.akey,
            "MasterKeyWrappedUserKey": user.akey,
            "Salt": user.email
        })
    } else {
        Value::Null
    };

    let account_keys = if user.private_key.is_some() {
        json!({
            "publicKeyEncryptionKeyPair": {
                "wrappedPrivateKey": user.private_key,
                "publicKey": user.public_key,
                "Object": "publicKeyEncryptionKeyPair"
            },
            "Object": "privateKeys"
        })
    } else {
        Value::Null
    };

    // Note: No refresh_token is returned. The CLI just repeats the
    // client_credentials login flow when the existing token expires.
    let result = json!({
        "access_token": access_claims.token(),
        "expires_in": access_claims.expires_in(),
        "token_type": "Bearer",
        "Key": user.akey,
        "PrivateKey": user.private_key,
        // Keykeeper: the account's hybrid key pair (keykeeper_hybrid).
        "KeykeeperKemPublicKey": user.keykeeper_kem_public_key,
        "KeykeeperKemPrivateKey": user.keykeeper_kem_private_key,

        "Kdf": user.client_kdf_type,
        "KdfIterations": user.client_kdf_iter,
        "KdfMemory": user.client_kdf_memory,
        "KdfParallelism": user.client_kdf_parallelism,
        "ForcePasswordReset": false,
        "scope": AuthMethod::UserApiKey.scope(),
        "AccountKeys": account_keys,
        "UserDecryptionOptions": {
            "HasMasterPassword": has_master_password,
            "MasterPasswordUnlock": master_password_unlock,
            "Object": "userDecryptionOptions"
        },
    });

    Ok(Json(result))
}

async fn organization_api_key_login(data: ConnectData, conn: &DbConn, ip: &ClientIp) -> JsonResult {
    // Get the org via the client_id
    let client_id = data.client_id.as_ref().unwrap();
    let Some(org_id) = client_id.strip_prefix("organization.") else {
        err!("Malformed client_id", format!("IP: {}.", ip.ip))
    };
    let org_id: OrganizationId = org_id.to_owned().into();
    let Some(org_api_key) = OrganizationApiKey::find_by_org_uuid(&org_id, conn).await else {
        err!("Invalid client_id", format!("IP: {}.", ip.ip))
    };

    // Check API key.
    let client_secret = data.client_secret.as_ref().unwrap();
    if !org_api_key.check_valid_api_key(client_secret) {
        err!("Incorrect client_secret", format!("IP: {}. Organization: {}.", ip.ip, org_api_key.org_uuid))
    }

    let claim = generate_organization_api_key_login_claims(org_api_key.uuid, org_api_key.org_uuid);
    let access_token = auth::encode_jwt(&claim);

    Ok(Json(json!({
        "access_token": access_token,
        "expires_in": 3600,
        "token_type": "Bearer",
        "scope": AuthMethod::OrgApiKey.scope(),
    })))
}

/// Keykeeper: what a sign-in with a device identifier that isn't one is told.
const NOT_A_DEVICE_ID: &str = "device_identifier isn't one";

/// Retrieves an existing device or creates a new device from ConnectData and the User
/// Keykeeper: a new one only in memory. Its row is made once the sign-in
/// finishes, in the transaction that saves its session
/// (`Device::save_signed_in`), so a sign-in that two-step login or the
/// new-device check holds or refuses leaves none.
async fn get_device(data: &ConnectData, conn: &DbConn, user: &User) -> ApiResult<Device> {
    // On iOS, device_type sends "iOS", on others it sends a number
    // When unknown or unable to parse, return 14, which is 'Unknown Browser'
    let device_type = util::try_parse_string(data.device_type.as_ref()).unwrap_or(14);
    let device_id = data.device_identifier.clone().expect("No device id provided");
    let device_name = data.device_name.clone().expect("No device name provided");
    if !device_id.is_well_formed() {
        err!(NOT_A_DEVICE_ID)
    }

    // Find device or create new
    if let Some(device) = Device::find_by_uuid_and_user(&device_id, &user.uuid, conn).await {
        Ok(device)
    } else {
        Ok(Device::new(device_id, user.uuid.clone(), device_name, device_type))
    }
}

/// Keykeeper: the device for a sign-in that starts a session of its own, a
/// password's, single sign-on's, or a device's approval's: a new refresh
/// token, whose session starts beside the device's others once it's saved
/// (`DeviceSession::start`), so a second tab of the web vault, the same device,
/// keeps the first tab's, and neither goes on as the other. An API key's
/// sign-in keeps the device's token (`user_api_key_login`).
async fn get_device_for_session(data: &ConnectData, conn: &DbConn, user: &User) -> ApiResult<Device> {
    let mut device = get_device(data, conn, user).await?;
    device.refresh_token = Device::generate_refresh_token();
    Ok(device)
}

/// Keykeeper: what two-step login let through.
struct PastTwoStep {
    /// The device's remembered two-step login token, when it asked for one.
    remember: Option<String>,
    /// The two-step recovery code got someone a rule covers past it. Nothing
    /// was taken: the sign-in gets a session to set up a new method, whose
    /// save takes the old ones (keykeeper_two_step::check_sign_in).
    by_recovery_code: bool,
    /// The person showed a method that two-step login rules count
    /// (keykeeper_two_step, `counts`), just now.
    counted_method: bool,
}

async fn twofactor_auth(
    user: &mut User,
    data: &ConnectData,
    device: &mut Device,
    ip: &ClientIp,
    conn: &DbConn,
) -> ApiResult<PastTwoStep> {
    let twofactors = TwoFactor::find_by_user(&user.uuid, conn).await;

    // No twofactor token if twofactor is disabled
    if twofactors.is_empty() {
        enforce_2fa_policy(user, &user.uuid, device.atype, &ip.ip, conn).await?;
        return Ok(PastTwoStep {
            remember: None,
            by_recovery_code: false,
            counted_method: false,
        });
    }

    TwoFactorIncomplete::mark_incomplete(&user.uuid, &device.uuid, &device.name, device.atype, ip, conn).await?;

    let mut twofactor_ids: Vec<_> = twofactors
        .iter()
        .filter_map(|tf| {
            let provider_type = TwoFactorType::from_i32(tf.atype)?;
            (tf.enabled && is_twofactor_provider_usable(&provider_type, Some(&tf.data))).then_some(tf.atype)
        })
        .collect();
    // Keykeeper: someone whose role requires two-step login, and who has a
    // method that counts, signs in with it: email codes aren't offered or
    // taken, since the people who run their mailbox could read them.
    if keykeeper_two_step::email_codes_refused(&user.uuid, conn).await {
        twofactor_ids.retain(|t| *t != TwoFactorType::Email as i32);
    }
    // Keykeeper: with Strict's tick for only a passkey or security key, no
    // other method is offered or taken, nor a remembered device or the
    // two-step recovery code (DESIGN.md, "Strict: no way back").
    let passkey_only = keykeeper_recovery::passkey_only(&user.uuid, conn).await?;
    if passkey_only {
        twofactor_ids.retain(|t| *t == TwoFactorType::Webauthn as i32);
    }
    if twofactor_ids.is_empty() {
        err!("No enabled and usable two factor providers are available for this account")
    }

    let selected_id = data.two_factor_provider.unwrap_or(twofactor_ids[0]); // If we aren't given a two factor provider, assume the first one
    // Ignore Remember and RecoveryCode Types during this check, these are special
    // Keykeeper: unless only a passkey or security key is taken.
    if (passkey_only || ![TwoFactorType::Remember as i32, TwoFactorType::RecoveryCode as i32].contains(&selected_id))
        && !twofactor_ids.contains(&selected_id)
    {
        err_json!(json_err_twofactor(&twofactor_ids, user, data, conn).await?, "Invalid two factor provider")
    }

    // Like upstream, a blank token counts as not provided
    let Some(twofactor_code) = data.two_factor_token.as_deref().filter(|t| !t.trim().is_empty()) else {
        err_json!(json_err_twofactor(&twofactor_ids, user, data, conn).await?, "2FA token not provided")
    };

    let has_counted = twofactors.iter().any(keykeeper_two_step::counts);
    let selected_twofactor = twofactors.into_iter().find(|tf| tf.atype == selected_id && tf.enabled);
    let counted_method = selected_twofactor.as_ref().is_some_and(keykeeper_two_step::counts);

    let selected_data = selected_data(selected_twofactor);

    match TwoFactorType::from_i32(selected_id) {
        Some(TwoFactorType::Authenticator) => {
            authenticator::validate_totp_code_str(&user.uuid, twofactor_code, &selected_data?, ip, conn).await?;
        }
        Some(TwoFactorType::Webauthn) => webauthn::validate_webauthn_login(&user.uuid, twofactor_code, conn).await?,
        Some(TwoFactorType::YubiKey) => yubikey::validate_yubikey_login(twofactor_code, &selected_data?).await?,
        Some(TwoFactorType::Duo) => {
            duo_oidc::validate_duo_login(
                &user.email,
                twofactor_code,
                data.client_id.as_ref().unwrap(),
                data.device_identifier.as_ref().unwrap(),
                conn,
            )
            .await?;
        }
        Some(TwoFactorType::Email) => {
            email::validate_email_code_str(&user.uuid, twofactor_code, &selected_data?, &ip.ip, conn).await?;
        }
        Some(TwoFactorType::Remember) => {
            // Keykeeper: someone held back to setting up two-step login, whose
            // method that counts is there already, shows it once, whatever was
            // remembered before it: that ends the hold (`authenticated_response`).
            let shows_it = has_counted && AccountRecovery::holds(&user.uuid, conn).await?.1;
            match device.twofactor_remember {
                // When a 2FA Remember token is used, check and validate this JWT token, if it is valid, just continue
                // If it is invalid we need to trigger the 2FA Login prompt
                Some(ref token)
                    if !CONFIG.disable_2fa_remember()
                        && !shows_it
                        && (crypto::ct_eq(token, twofactor_code)
                            && auth::decode_2fa_remember(twofactor_code)
                                .is_ok_and(|t| t.sub == device.uuid && t.user_uuid == user.uuid)) => {}
                _ => {
                    // Keykeeper: a wrong token leaves the device's own as it
                    // is: whoever sent it hasn't shown they hold the device.
                    // Its next sign-in with the second step replaces it.
                    err_json!(
                        json_err_twofactor(&twofactor_ids, user, data, conn).await?,
                        "2FA Remember token not provided or expired"
                    )
                }
            }
        }
        Some(TwoFactorType::RecoveryCode) => {
            // Like upstream, spaces and case don't matter. Keykeeper: but
            // only those, tabs, line breaks, and hyphens, taken out in the
            // code's canonical form. Anything else that isn't a code, a
            // non-breaking space at either end included, is refused: this
            // used to trim every kind of white space first.
            let recovery_code = User::two_step_recovery_canonical(twofactor_code);
            // Keykeeper: someone a rule covers keeps every method, the code,
            // their remembered devices, and their other sessions until a new
            // method that counts is saved, all in one transaction then
            // (keykeeper_two_step, `finish_recovery_setup`). So a setup given up
            // halfway changes nothing, and the code still works. Strict's tick
            // refused the code above.
            if !keykeeper_two_step::requirements(&user.uuid, conn).await?.is_empty() {
                if !recovery_code.is_some_and(|code| user.check_valid_recovery_code(&code)) {
                    err!(
                        "Two-step token is invalid. Try again.",
                        ErrorEvent {
                            event: EventType::UserFailedLogIn2fa
                        }
                    )
                }
                TwoFactorIncomplete::mark_complete(&user.uuid, &device.uuid, conn).await?;
                return Ok(PastTwoStep {
                    remember: None,
                    by_recovery_code: true,
                    counted_method: false,
                });
            }
            // Keykeeper: checked again, and every method, the code, and the
            // remembered devices removed, in one transaction under the
            // account's lock, which a tick for only a passkey or security key
            // takes too (keykeeper_recovery_steps).
            let taken = match recovery_code {
                Some(code) if user.check_valid_recovery_code(&code) => {
                    AccountRecovery::take_two_step_recovery_code(&user.uuid, code, conn).await?
                }
                _ => false,
            };
            if !taken {
                err!(
                    "Two-step token is invalid. Try again.",
                    ErrorEvent {
                        event: EventType::UserFailedLogIn2fa
                    }
                )
            }

            // No device may keep skipping 2FA once every second factor is gone.
            // `device` is cleared in memory too, since saving it later would restore its token.
            device.delete_twofactor_remember();

            enforce_2fa_policy(user, &user.uuid, device.atype, &ip.ip, conn).await?;

            log_user_event(EventType::UserRecovered2fa, &user.uuid, device.atype, &ip.ip, conn).await;

            if CONFIG.mail_enabled()
                && let Err(e) =
                    mail::send_recover_twofactor(&user.email, &ip.ip.to_string(), &Utc::now().naive_utc()).await
            {
                error!("Error sending two-step login recovered email: {e:#?}");
            }

            // Remove the recovery code, not needed without twofactors
            // Keykeeper: only that column, so a sign-in never waits or fails
            // for another save (keykeeper_stale_saves).
            user.save_recovery_code(None, false, conn).await?;
            // Keykeeper: someone two-step login for admins covers now has no
            // method that counts, so their other sessions end (as Watch does),
            // and this sign-in gets a setup session.
            if !keykeeper_two_step::requirements(&user.uuid, conn).await?.is_empty() {
                user.end_sessions_now(conn).await?;
            }
        }
        _ => err!(
            "Invalid two factor provider",
            ErrorEvent {
                event: EventType::UserFailedLogIn2fa
            }
        ),
    }

    TwoFactorIncomplete::mark_complete(&user.uuid, &device.uuid, conn).await?;
    // Keykeeper: when the second step last worked, for its check-up
    // (keykeeper_recovery::second_step_worked).
    keykeeper_recovery::second_step_worked(&user.uuid, selected_id, conn).await;

    let remember = data.two_factor_remember.unwrap_or(0);
    // Keykeeper: no device is remembered while Strict's tick takes only a
    // passkey or security key: it would skip that once the tick is off.
    let two_factor = if !CONFIG.disable_2fa_remember() && remember == 1 && !passkey_only {
        Some(device.refresh_twofactor_remember())
    } else {
        None
    };
    Ok(PastTwoStep {
        remember: two_factor,
        by_recovery_code: false,
        counted_method,
    })
}

fn selected_data(tf: Option<TwoFactor>) -> ApiResult<String> {
    tf.map(|t| t.data).map_res("Two factor doesn't exist")
}

async fn json_err_twofactor(providers: &[i32], user: &User, data: &ConnectData, conn: &DbConn) -> ApiResult<Value> {
    let user_id = &user.uuid;
    let mut result = json!({
        "error" : "invalid_grant",
        "error_description" : "Two factor required.",
        "TwoFactorProviders" : providers.iter().map(ToString::to_string).collect::<Vec<String>>(),
        "TwoFactorProviders2" : {}, // { "0" : null }
        "MasterPasswordPolicy": identity_master_password_policy(user, conn).await,
    });

    for provider in providers {
        result["TwoFactorProviders2"][provider.to_string()] = Value::Null;

        match TwoFactorType::from_i32(*provider) {
            Some(TwoFactorType::Webauthn) if CONFIG.is_webauthn_2fa_supported() => {
                let request = webauthn::generate_webauthn_login(user_id, conn).await?;
                result["TwoFactorProviders2"][provider.to_string()] = request.0;
            }

            Some(TwoFactorType::Duo) => {
                let auth_url = duo_oidc::get_duo_auth_url(
                    &user.email,
                    data.client_id.as_ref().unwrap(),
                    data.device_identifier.as_ref().unwrap(),
                    conn,
                )
                .await?;

                result["TwoFactorProviders2"][provider.to_string()] = json!({
                    "AuthUrl": auth_url,
                });
            }

            Some(tf_type @ TwoFactorType::YubiKey) => {
                let Some(twofactor) = TwoFactor::find_by_user_and_type(user_id, tf_type, conn).await else {
                    err!("No YubiKey devices registered")
                };

                let yubikey_metadata: yubikey::YubikeyMetadata = serde_json::from_str(&twofactor.data)?;

                result["TwoFactorProviders2"][provider.to_string()] = json!({
                    "Nfc": yubikey_metadata.nfc,
                });
            }

            Some(tf_type @ TwoFactorType::Email) => {
                let Some(twofactor) = TwoFactor::find_by_user_and_type(user_id, tf_type, conn).await else {
                    err!("No twofactor email registered")
                };

                let email_data = email::EmailTokenData::from_json(&twofactor.data)?;
                result["TwoFactorProviders2"][provider.to_string()] = json!({
                    "Email": email::obscure_email(&email_data.email),
                });
            }

            None
            | Some(
                TwoFactorType::Authenticator
                | TwoFactorType::EmailVerificationChallenge
                | TwoFactorType::OrganizationDuo
                | TwoFactorType::ProtectedActions
                | TwoFactorType::RecoveryCode
                | TwoFactorType::Remember
                | TwoFactorType::U2f
                | TwoFactorType::U2fLoginChallenge
                | TwoFactorType::U2fRegisterChallenge
                | TwoFactorType::Webauthn
                | TwoFactorType::WebauthnLoginChallenge
                | TwoFactorType::WebauthnCheckUpChallenge
                | TwoFactorType::WebauthnWithoutCurrentChallenge
                | TwoFactorType::WebauthnRegisterChallenge,
            ) => { /* Nothing special to do for these providers */ }
        }
    }

    Ok(result)
}

#[post("/accounts/prelogin", data = "<data>")]
async fn post_prelogin(data: Json<PreloginData>, ip: ClientIp, conn: DbConn) -> JsonResult {
    prelogin(data, ip, conn).await
}

#[post("/accounts/prelogin/password", data = "<data>")]
async fn prelogin_password(data: Json<PreloginData>, ip: ClientIp, conn: DbConn) -> JsonResult {
    prelogin(data, ip, conn).await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RegisterVerificationData {
    email: String,
    name: Option<String>,
    // receiveMarketingEmails: bool,
    /// Keykeeper: a family's invite link, which opens sign-up on a server
    /// that isn't taking new accounts, for that family only.
    #[serde(default)]
    keykeeper_family_link: Option<crate::api::core::accounts::SignUpLink>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RegisterVerificationEmailClickedData {
    email: String,
    email_verification_token: String,
}

#[derive(rocket::Responder)]
enum RegisterVerificationResponse {
    #[response(status = 204)]
    NoContent(()),
    Token(Json<String>),
    PlainToken(String),
}

// Return JSON only when the client explicitly requests it, otherwise return plain text.
fn accepts_json(accept: Option<&Accept>) -> bool {
    accept.is_some_and(|accept| accept.preferred().media_type() == &MediaType::JSON)
}

/// Keykeeper: the answer to a refused first sign-up step. It has the shape of every other
/// error, so an app that shows the server's `message` says the plain sentence, plus
/// `keykeeperNewAccounts`, which the web vault and the extension read to say it in their own
/// words. Nothing in it comes from the address that asked.
fn new_account_refused(refusal: NewAccountRefusal) -> crate::Error {
    let message = refusal.message();
    let body = json!({
        "message": message,
        "validationErrors": { "": [message] },
        "errorModel": { "message": message, "object": "error" },
        "error": "",
        "error_description": "",
        "exceptionMessage": null,
        "exceptionStackTrace": null,
        "innerExceptionMessage": null,
        "keykeeperNewAccounts": refusal.code(),
        "object": "error",
    });
    (format!("Refused a new account. {message}"), body).into()
}

#[post("/accounts/register/send-verification-email", data = "<data>")]
async fn register_verification_email(
    data: Json<RegisterVerificationData>,
    accept: Option<&Accept>,
    ip: ClientIp,
    conn: DbConn,
) -> ApiResult<RegisterVerificationResponse> {
    crate::ratelimit::check_limit_unauthenticated(&ip.ip)?;

    let data = data.into_inner();

    // the registration can only continue if signup is allowed or there exists an invitation
    //
    // Keykeeper: a refused address is told why in plain words. Which reason it gets is settled
    // by the server's settings and the address's domain alone, before anything is looked up
    // about the address, so the answer is the same whether or not an account exists for it.
    // Who gets through is as upstream has it: sign-up allowed for the address, or, on a
    // server that sends no email, an invitation waiting for it. And someone with a family's
    // invite link, which gets the link's answer if it doesn't work or the family is full:
    // the account is made only with its place in that family (accounts::register).
    let family_link = match &data.keykeeper_family_link {
        Some(link) => Some(crate::api::core::accounts::sign_up_family(link, &conn).await?),
        None => None,
    };
    if let Some(refusal) = CONFIG.new_account_refusal(&data.email)
        && family_link.is_none()
        && (CONFIG.mail_enabled() || Invitation::find_by_mail(&data.email, &conn).await.is_none())
    {
        return Err(new_account_refused(refusal));
    }

    let should_send_mail = CONFIG.mail_enabled() && CONFIG.signups_verify();

    let token_claims = auth::generate_register_verify_claims(data.email.clone(), data.name.clone(), should_send_mail);
    let token = auth::encode_jwt(&token_claims);

    if should_send_mail {
        let user = User::find_by_mail(&data.email, &conn).await;
        if user.as_ref().is_some_and(|u| u.private_key.is_some()) {
            // There is still a timing side channel here in that the code
            // paths that send mail take noticeably longer than ones that don't.
            // Add a randomized sleep to mitigate this somewhat.
            use rand::{RngExt, rngs::SmallRng};
            let mut rng: SmallRng = rand::make_rng();
            let sleep_ms: u64 = rng.random_range(900..=1100);
            tokio::time::sleep(tokio::time::Duration::from_millis(sleep_ms)).await;
        } else {
            mail::send_register_verify_email(&data.email, &token).await?;
        }

        Ok(RegisterVerificationResponse::NoContent(()))
    } else {
        // If email verification is not required, return the token directly
        // the clients will use this token to finish the registration
        Ok(if accepts_json(accept) {
            RegisterVerificationResponse::Token(Json(token))
        } else {
            RegisterVerificationResponse::PlainToken(token)
        })
    }
}

#[post("/accounts/register/verification-email-clicked", data = "<data>")]
async fn register_verification_email_clicked(
    data: Json<RegisterVerificationEmailClickedData>,
    conn: DbConn,
) -> EmptyResult {
    let data = data.into_inner();
    let token_valid = auth::decode_register_verify(&data.email_verification_token)
        .is_ok_and(|claims| claims.verified && claims.sub.eq_ignore_ascii_case(&data.email));
    let user_exists = User::find_by_mail(&data.email, &conn)
        .await
        .is_some_and(|user| !user.password_hash.is_empty() || user.private_key.is_some());

    if !token_valid || user_exists {
        err!("Expired link. Please restart registration or try logging in. You may already have an account")
    }

    Ok(())
}

#[post("/accounts/register/finish", data = "<data>")]
async fn register_finish(data: Json<RegisterData>, ip: ClientIp, conn: DbConn) -> JsonResult {
    crate::ratelimit::check_limit_unauthenticated(&ip.ip)?;
    register(data, conn).await
}

// https://github.com/bitwarden/jslib/blob/master/common/src/models/request/tokenRequest.ts
// https://github.com/bitwarden/mobile/blob/master/src/Core/Models/Request/TokenRequest.cs
#[derive(Debug, Clone, Default, FromForm)]
struct ConnectData {
    #[field(name = uncased("grant_type"))]
    #[field(name = uncased("granttype"))]
    grant_type: String, // refresh_token, password, client_credentials (API key)

    // Needed for grant_type="refresh_token"
    #[field(name = uncased("refresh_token"))]
    #[field(name = uncased("refreshtoken"))]
    refresh_token: Option<String>,

    // Needed for grant_type = "password" | "client_credentials"
    #[field(name = uncased("client_id"))]
    #[field(name = uncased("clientid"))]
    client_id: Option<String>, // web, cli, desktop, browser, mobile
    #[field(name = uncased("client_secret"))]
    #[field(name = uncased("clientsecret"))]
    client_secret: Option<String>,
    #[field(name = uncased("password"))]
    password: Option<String>,
    #[field(name = uncased("scope"))]
    scope: Option<String>,
    #[field(name = uncased("username"))]
    username: Option<String>,

    #[field(name = uncased("device_identifier"))]
    #[field(name = uncased("deviceidentifier"))]
    device_identifier: Option<DeviceId>,
    #[field(name = uncased("device_name"))]
    #[field(name = uncased("devicename"))]
    device_name: Option<String>,
    #[field(name = uncased("device_type"))]
    #[field(name = uncased("devicetype"))]
    device_type: Option<String>,
    #[allow(unused)]
    #[field(name = uncased("device_push_token"))]
    #[field(name = uncased("devicepushtoken"))]
    _device_push_token: Option<String>, // Unused; mobile device push not yet supported.

    // Needed for two-factor auth
    #[field(name = uncased("two_factor_provider"))]
    #[field(name = uncased("twofactorprovider"))]
    two_factor_provider: Option<i32>,
    #[field(name = uncased("two_factor_token"))]
    #[field(name = uncased("twofactortoken"))]
    two_factor_token: Option<String>,
    #[field(name = uncased("two_factor_remember"))]
    #[field(name = uncased("twofactorremember"))]
    two_factor_remember: Option<i32>,
    #[field(name = uncased("authrequest"))]
    auth_request: Option<AuthRequestId>,
    // Keykeeper: upstream's field for its new device verification's code,
    // which carries the new-device check's token once it's approved, or the
    // code sent by email (keykeeper_new_device).
    #[field(name = uncased("newdeviceotp"))]
    new_device_otp: Option<String>,
    // Keykeeper: getting back in (keykeeper_recovery::GrantFields): the
    // recovery code's proof, a request's id, its device's token, and its code
    // by email, on the recovery code's grant and the password grant; and the
    // password grant's start of a lost second step.
    #[field(name = uncased("keykeeperrecoveryproof"))]
    keykeeper_recovery_proof: Option<String>,
    #[field(name = uncased("keykeeperrecoveryid"))]
    keykeeper_recovery_id: Option<String>,
    #[field(name = uncased("keykeeperrecoveryrequestkey"))]
    keykeeper_recovery_request_key: Option<String>,
    #[field(name = uncased("keykeeperrecoverycommitment"))]
    keykeeper_recovery_commitment: Option<String>,
    #[field(name = uncased("keykeeperrecoverytoken"))]
    keykeeper_recovery_token: Option<String>,
    #[field(name = uncased("keykeeperrecoveryemailcode"))]
    keykeeper_recovery_email_code: Option<String>,
    #[field(name = uncased("keykeeperlostsecondstep"))]
    keykeeper_lost_second_step: Option<String>,
    // Keykeeper: "1" from an app that asks someone whose organization gave
    // them their master password to choose their own (keykeeper_given_password).
    #[field(name = uncased("keykeeperchoosespassword"))]
    keykeeper_chooses_password: Option<String>,

    // Needed for authorization code
    #[field(name = uncased("code"))]
    code: Option<OIDCCode>,
    #[field(name = uncased("code_verifier"))]
    code_verifier: Option<OIDCCodeVerifier>,
    // Keykeeper: checked against the one the sign-in started with.
    #[field(name = uncased("redirect_uri"))]
    redirect_uri: Option<String>,

    // Needed for send access
    send_id: Option<SendId>,
    password_hash_b64: Option<String>,
}

/// Keykeeper: what the token endpoint's form carries for getting back in.
fn recovery_fields(data: &ConnectData) -> keykeeper_recovery::GrantFields<'_> {
    keykeeper_recovery::GrantFields {
        username: data.username.as_deref(),
        device_identifier: data.device_identifier.as_ref(),
        device_type: data.device_type.as_deref(),
        device_name: data.device_name.as_deref(),
        two_factor_provider: data.two_factor_provider,
        two_factor_token: data.two_factor_token.as_deref(),
        proof: data.keykeeper_recovery_proof.as_deref(),
        request_key: data.keykeeper_recovery_request_key.as_deref(),
        commitment: data.keykeeper_recovery_commitment.as_deref(),
        request_id: data.keykeeper_recovery_id.as_deref(),
        request_token: data.keykeeper_recovery_token.as_deref(),
        email_code: data.keykeeper_recovery_email_code.as_deref(),
        lost_second_step: data.keykeeper_lost_second_step.as_deref(),
    }
}

fn check_is_some<T>(value: Option<&T>, msg: &str) -> EmptyResult {
    if value.is_none() {
        err!(msg)
    }
    Ok(())
}

#[derive(FromForm)]
struct PrevalidateData {
    #[field(name = uncased("domainHint"))]
    domain_hint: Option<String>,
}

#[get("/sso/prevalidate?<data..>")]
async fn prevalidate(data: PrevalidateData, ip: ClientIp, conn: DbConn) -> JsonResult {
    // Keykeeper: each organization's own single sign-on.
    if !CONFIG.sso_enabled() {
        return keykeeper_sso::prevalidate(data.domain_hint.as_deref(), &ip.ip, &conn).await;
    }
    if CONFIG.sso_enabled() {
        let sso_token = sso::encode_ssotoken_claims();
        Ok(Json(json!({
            "token": sso_token,
        })))
    } else {
        err!("SSO sign-in is not available")
    }
}

const SSO_BINDING_COOKIE: &str = "VW_SSO_BINDING";

#[get("/connect/oidc-signin?<code>&<state>", rank = 1)]
async fn oidcsignin(
    code: OIDCCode,
    state: String,
    cookies: &CookieJar<'_>,
    ip: ClientIp,
    mut conn: DbConn,
) -> ApiResult<Redirect> {
    // Keykeeper: each organization's own single sign-on.
    if !CONFIG.sso_enabled() {
        return keykeeper_sso::callback(&state, Some(&*code), None, cookies, &ip.ip, &conn).await;
    }
    oidcsignin_redirect(state, code, None, cookies, &mut conn).await
}

// Bitwarden client appear to only care for code and state
// We save the error in the database and set the encoded state as the code to be able to retrieve them later on
// cf: https://github.com/bitwarden/clients/blob/afd36d290ce18fb0048e0575e7d5a8f78b5dbffc/libs/auth/src/angular/sso/sso.component.ts#L156
#[get("/connect/oidc-signin?<state>&<error>&<error_description>", rank = 2)]
async fn oidcsignin_error(
    state: String,
    error: String,
    error_description: Option<String>,
    cookies: &CookieJar<'_>,
    ip: ClientIp,
    mut conn: DbConn,
) -> ApiResult<Redirect> {
    // Keykeeper: each organization's own single sign-on.
    if !CONFIG.sso_enabled() {
        let error = Some((error.as_str(), error_description.as_deref()));
        return keykeeper_sso::callback(&state, None, error, cookies, &ip.ip, &conn).await;
    }
    oidcsignin_redirect(
        state.clone(),
        state.into(),
        Some(OIDCCodeResponseError {
            error,
            error_description,
        }),
        cookies,
        &mut conn,
    )
    .await
}

// The state was encoded using Base64 to ensure no issue with providers.
// iss and scope parameters are needed for redirection to work on IOS.
// We pass the state as the code to get it back later on.
async fn oidcsignin_redirect(
    base64_state: String,
    code: OIDCCode,
    error: Option<OIDCCodeResponseError>,
    cookies: &CookieJar<'_>,
    conn: &mut DbConn,
) -> ApiResult<Redirect> {
    let state = sso::decode_state(&base64_state)?;

    let Some(mut sso_auth) = SsoAuth::find(&state, conn).await else {
        err!(format!("Cannot retrieve sso_auth for {}", state.escape_debug()))
    };

    // Browser-binding check
    // The cookie was set on /connect/authorize and must come from the same browser that initiated the flow.
    let cookie_value = cookies.get(SSO_BINDING_COOKIE).map(|c| c.value().to_owned());
    let provided_hash = cookie_value.as_deref().map(|v| crypto::sha256_hex(v.as_bytes()));
    match (sso_auth.binding_hash.as_deref(), provided_hash.as_deref()) {
        (Some(expected), Some(actual)) if crypto::ct_eq(expected, actual) => {}
        _ => err!(format!("SSO session binding mismatch for {}", state.escape_debug())),
    }
    cookies
        .remove(Cookie::build(SSO_BINDING_COOKIE).path(format!("{}/identity/connect/", CONFIG.domain_path())).build());

    sso_auth.code_response = Some(code.clone());
    sso_auth.code_response_error = error;
    sso_auth.updated_at = Utc::now().naive_utc();
    sso_auth.save(conn).await?;

    let mut url = match url::Url::parse(&sso_auth.redirect_uri) {
        Ok(url) => url,
        Err(err) => err!(format!("Failed to parse redirect uri ({}): {err}", sso_auth.redirect_uri)),
    };

    url.query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("state", &state)
        .append_pair("scope", &AuthMethod::Sso.scope())
        .append_pair("iss", &CONFIG.domain());

    debug!("Redirection to {url}");

    Ok(Redirect::temporary(String::from(url)))
}

#[derive(Debug, Clone, Default, FromForm)]
struct AuthorizeData {
    #[field(name = uncased("client_id"))]
    #[field(name = uncased("clientid"))]
    client_id: String,
    #[field(name = uncased("redirect_uri"))]
    #[field(name = uncased("redirecturi"))]
    redirect_uri: String,
    #[allow(unused)]
    response_type: Option<String>,
    #[allow(unused)]
    scope: Option<String>,
    state: OIDCState,
    code_challenge: OIDCCodeChallenge,
    code_challenge_method: String,
    #[allow(unused)]
    response_mode: Option<String>,
    domain_hint: Option<String>,
    #[allow(unused)]
    #[field(name = uncased("ssoToken"))]
    sso_token: Option<String>,
    // Keykeeper: upstream's Link SSO passes a signed-in session's ticket.
    #[field(name = uncased("user_identifier"))]
    user_identifier: Option<String>,
}

// The `redirect_uri` will change depending of the client (web, android, ios ..)
#[get("/connect/authorize?<data..>")]
async fn authorize(
    data: AuthorizeData,
    cookies: &CookieJar<'_>,
    secure: Secure,
    ip: ClientIp,
    conn: DbConn,
) -> ApiResult<keykeeper_sso::AuthorizeAnswer> {
    let AuthorizeData {
        client_id,
        redirect_uri,
        state,
        code_challenge,
        code_challenge_method,
        domain_hint,
        user_identifier,
        ..
    } = data;

    // Keykeeper: each organization's own single sign-on.
    if !CONFIG.sso_enabled() {
        let a = keykeeper_sso::Authorize {
            client_id,
            redirect_uri,
            state: state.to_string(),
            code_challenge: code_challenge.to_string(),
            code_challenge_method,
            domain_hint,
            user_identifier,
        };
        return keykeeper_sso::authorize(a, cookies, &ip.ip, &conn).await;
    }

    if code_challenge_method != "S256" {
        err!("Unsupported code challenge method");
    }

    // Generate browser-binding token. Stored hashed in DB; raw value handed to the browser as a cookie.
    // Validated on /connect/oidc-signin
    let binding_token = data_encoding::BASE64URL_NOPAD.encode(&crypto::get_random_bytes::<32>());
    let binding_hash = crypto::sha256_hex(binding_token.as_bytes());

    let auth_url =
        sso::authorize_url(state, code_challenge, &client_id, &redirect_uri, Some(binding_hash), conn).await?;

    cookies.add(
        Cookie::build((SSO_BINDING_COOKIE, binding_token))
            .path(format!("{}/identity/connect/", CONFIG.domain_path()))
            .max_age(time::Duration::seconds(sso::SSO_AUTH_EXPIRATION.num_seconds()))
            .same_site(SameSite::Lax) // Lax is needed because the IdP runs on a different FQDN
            .http_only(true)
            .secure(secure.https)
            .build(),
    );

    Ok(keykeeper_sso::AuthorizeAnswer::Redirect(Box::new(Redirect::temporary(String::from(auth_url)))))
}

/// Keykeeper: the Continue on the page that the native apps' sign-ins (the
/// command-line tool's, and PassBundle's desktop and phone apps') ask first
/// (keykeeper_sso::confirm_app).
#[derive(FromForm)]
struct AppConfirmData {
    token: String,
}

#[post("/connect/authorize/confirm", data = "<data>")]
async fn authorize_confirm(
    data: Form<AppConfirmData>,
    from: keykeeper_sso::RequestOrigin,
    cookies: &CookieJar<'_>,
    ip: ClientIp,
    conn: DbConn,
) -> ApiResult<Redirect> {
    keykeeper_sso::confirm_app(&data.token, from, cookies, &ip.ip, &conn).await
}

#[cfg(test)]
mod keykeeper_tests {
    use chrono::Utc;
    use data_encoding::BASE32;
    use serde_json::Value;

    use super::{ConnectData, json_err_twofactor, password_login, twofactor_auth, user_api_key_login};
    use crate::{
        api::core::two_factor::webauthn::TestKey,
        auth::ClientIp,
        db::{
            DbConn, DbPool,
            models::{
                AuthRequest, Credentials, Device, DeviceId, TwoFactor, TwoFactorType, User,
                keykeeper_recovery::{AccountRecovery, RecoveryRequest, RequestKind, RequestState},
                keykeeper_recovery_sign_ins::SignInRecord,
                keykeeper_recovery_steps::DeviceOut,
                sso_hash,
            },
        },
    };

    const LAPTOP: &str = "5f0e1d2c-3b4a-4958-8675-647382910abc";

    fn ip() -> ClientIp {
        ClientIp {
            ip: "203.0.113.7".parse().unwrap(),
        }
    }

    /// An account with a master password that signs in on `LAPTOP`, and what
    /// that sign-in sends.
    async fn signs_in(email: &str, conn: &DbConn) -> (User, ConnectData) {
        crate::auth::signing_key_for_tests();
        let mut user = User::new(email, None);
        user.password_iterations = 1_000;
        user.set_password("cGFzc3dvcmQ=", Some("2.key".to_owned()), false, None, conn).await.unwrap();
        user.private_key = Some("2.private-key".to_owned());
        user.create(conn).await.unwrap();
        let data = ConnectData {
            username: Some(email.to_owned()),
            password: Some("cGFzc3dvcmQ=".to_owned()),
            scope: Some("api offline_access".to_owned()),
            client_id: Some("web".to_owned()),
            device_identifier: Some(DeviceId::from(LAPTOP.to_owned())),
            device_name: Some("firefox".to_owned()),
            device_type: Some("10".to_owned()),
            ..ConnectData::default()
        };
        (user, data)
    }

    /// Another device's approval proves no master password, so a sign-in with
    /// one never starts a lost second step: it's asked for the second step,
    /// and nothing starts.
    async fn an_approval_doesnt_lose_a_second_step(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let (user, data) = signs_in("approved@example.test", &conn).await;
        TwoFactor::new(user.uuid.clone(), TwoFactorType::Webauthn, TestKey::new().kept()).save(&conn).await.unwrap();
        let mut request = AuthRequest::new(
            user.uuid.clone(),
            DeviceId::from(LAPTOP.to_owned()),
            10,
            ip().ip.to_string(),
            "access-code".to_owned(),
            "key".to_owned(),
        );
        request.approved = Some(true);
        request.save(&conn).await.unwrap();
        let data = ConnectData {
            password: Some("access-code".to_owned()),
            auth_request: Some(request.uuid.clone()),
            keykeeper_lost_second_step: Some("start".to_owned()),
            ..data
        };
        let refused = password_login(data, &mut None, &conn, &ip()).await.expect_err("the second step is asked for");
        let body: Value = serde_json::from_str(&refused.to_string()).unwrap();
        assert_eq!(body["TwoFactorProviders"], json!(["7"]), "{body}");
        assert!(RecoveryRequest::find_by_user(&user.uuid, &conn).await.unwrap().is_empty());
    }

    crate::on_each_database!(approval, 1, an_approval_doesnt_lose_a_second_step);

    /// With Strict's tick for only a passkey or security key, the personal
    /// API key, which skips the second step, doesn't sign in, and a sign-in
    /// with the key leaves no remembered device to skip it later. Without the
    /// tick, both work.
    async fn nothing_skips_the_passkey_under_stricts_tick(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let (mut user, data) = signs_in("no-way-past@example.test", &conn).await;
        let read = Credentials::of(&user);
        user.api_key = Some("the-api-key".to_owned());
        user.save_from(&read, &conn).await.unwrap();
        let key = TestKey::new();
        TwoFactor::new(user.uuid.clone(), TwoFactorType::Webauthn, key.kept()).save(&conn).await.unwrap();
        let mut account = AccountRecovery::new(&user.uuid);
        account.save(&conn).await.unwrap();
        let with_api_key = async || {
            let data = ConnectData {
                scope: Some("api".to_owned()),
                client_id: Some(format!("user.{}", user.uuid)),
                client_secret: Some("the-api-key".to_owned()),
                device_identifier: Some(DeviceId::from("script".to_owned())),
                device_name: Some("cli".to_owned()),
                device_type: Some("8".to_owned()),
                ..ConnectData::default()
            };
            user_api_key_login(data, &mut None, &conn, &ip()).await
        };
        let with_the_key = async || {
            let mut user = User::find_by_uuid(&user.uuid, &conn).await.unwrap();
            let mut device =
                Device::new(DeviceId::from(LAPTOP.to_owned()), user.uuid.clone(), "firefox".to_owned(), 10);
            let asked = json_err_twofactor(&[7], &user, &data, &conn).await.unwrap();
            let data = ConnectData {
                two_factor_provider: Some(7),
                two_factor_token: Some(key.touch(&asked["TwoFactorProviders2"]["7"])),
                two_factor_remember: Some(1),
                ..ConnectData::default()
            };
            twofactor_auth(&mut user, &data, &mut device, &ip(), &conn).await.unwrap().remember
        };

        with_api_key().await.expect("without the tick, it signs in");
        assert!(with_the_key().await.is_some(), "without the tick, the device is remembered");
        (account.strict, account.strict_passkey_only) = (true, true);
        account.save(&conn).await.unwrap();
        let refused = with_api_key().await.expect_err("the API key skips the passkey");
        assert!(refused.message().contains("only a passkey or security key"), "{}", refused.message());
        assert_eq!(with_the_key().await, None, "nothing remembers this device");
        account.strict_passkey_only = false;
        account.save(&conn).await.unwrap();
        with_api_key().await.expect("Strict alone leaves the API key as it was");
    }

    crate::on_each_database!(under_the_tick, 1, nothing_skips_the_passkey_under_stricts_tick);

    const SECRET: &str = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";

    /// The authenticator app's code `ago` seconds ago, or from that far ahead.
    fn totp(ago: i64) -> String {
        let at = u64::try_from(Utc::now().timestamp() - ago).unwrap();
        totp_lite::totp_custom::<totp_lite::Sha1>(30, 6, &BASE32.decode(SECRET.as_bytes()).unwrap(), at)
    }

    /// Someone signs in with their master password through the token
    /// endpoint's own code, alone or with an authenticator app's code after
    /// it: the history has it, and the cancel email's "sign that device out"
    /// refuses the device they signed in on since the request started, and
    /// not the one they last used before.
    async fn a_password_sign_in_is_proof(pool: DbPool) {
        crate::auth::signing_key_for_tests();
        let conn = pool.get().await.unwrap();
        for (n, with_second_step) in [(1, false), (2, true)] {
            let mut user = User::new(&format!("signs-in-{n}@example.test"), None);
            user.password_iterations = 1_000;
            user.set_password("cGFzc3dvcmQ=", Some("2.key".to_owned()), false, None, &conn).await.unwrap();
            user.private_key = Some("2.private-key".to_owned());
            user.create(&conn).await.unwrap();
            if with_second_step {
                let method = TwoFactor::new(user.uuid.clone(), TwoFactorType::Authenticator, SECRET.to_owned());
                method.save(&conn).await.unwrap();
            }
            let signs_in = async |device: &str, code_from: i64| {
                let ip = ClientIp {
                    ip: format!("203.0.{n}.7").parse().unwrap(),
                };
                let data = ConnectData {
                    grant_type: "password".to_owned(),
                    username: Some(user.email.clone()),
                    password: Some("cGFzc3dvcmQ=".to_owned()),
                    scope: Some("api offline_access".to_owned()),
                    client_id: Some("web".to_owned()),
                    device_identifier: Some(DeviceId::from(device.to_owned())),
                    device_name: Some("firefox".to_owned()),
                    device_type: Some("10".to_owned()),
                    two_factor_provider: with_second_step.then_some(0),
                    two_factor_token: with_second_step.then(|| totp(code_from)),
                    ..ConnectData::default()
                };
                password_login(data, &mut None, &conn, &ip).await.unwrap()
            };
            let canceled_from = async |device: &str| {
                let device = DeviceId::from(device.to_owned());
                let now = Utc::now().naive_utc();
                let (kind, state) = (RequestKind::SecondStep, RequestState::Waiting);
                let request = RecoveryRequest::new(&user.uuid, kind, state, None, "203.0.113.7", now);
                request.insert(&conn).await.unwrap();
                RecoveryRequest::cancel_from(&user.uuid, &request.uuid, &device, sso_hash("out"), now, &conn)
                    .await
                    .unwrap();
                request
            };
            let link = async |request: &RecoveryRequest, device: &str| {
                let (device, now) = (DeviceId::from(device.to_owned()), Utc::now().naive_utc());
                RecoveryRequest::sign_device_out(&user.uuid, &device, Some(&request.uuid), now, &conn).await.unwrap()
            };

            // The second code is the next one, which two-step login takes
            // too: one from before could run out while the first is checked.
            signs_in("laptop", 0).await;
            let request = canceled_from("laptop").await;
            signs_in("laptop", -30).await;
            let history = SignInRecord::find_by_user(&user.uuid, &conn).await.unwrap();
            let second_step = with_second_step.then_some("authenticator");
            let kept: Vec<_> = history.iter().map(|s| (s.how.as_str(), s.second_step.as_deref())).collect();
            assert_eq!(kept, [("password", second_step), ("password", second_step)]);
            assert!(matches!(link(&request, "laptop").await, DeviceOut::ProvedItself), "{with_second_step}");
            let request = canceled_from("laptop").await;
            assert!(matches!(link(&request, "laptop").await, DeviceOut::SignedOut(_)), "nothing since this one");
        }
    }

    crate::on_each_database!(password_sign_in, 1, a_password_sign_in_is_proof);

    /// A device that shows a second step that counts without the master
    /// password, after the request started, has proved itself too: here a
    /// sign-in with another device's approval and an authenticator app's code,
    /// through the token endpoint's own code, and one with single sign-on and
    /// a security key, as its path records it. The cancel email's "sign that
    /// device out" is refused, and its session stays. The same approval
    /// without a second step proves nothing.
    async fn a_second_step_without_the_password_is_proof(pool: DbPool) {
        use crate::{
            api::core::keykeeper_sign_in_history::{Shown, signing_in},
            auth::AuthMethod,
            db::models::keykeeper_recovery::RequestSecondStep,
        };
        let conn = pool.get().await.unwrap();
        let canceled_from = async |user: &User, device: &str| {
            let (device, now) = (DeviceId::from(device.to_owned()), Utc::now().naive_utc());
            let (kind, state) = (RequestKind::Code, RequestState::Waiting);
            let request = RecoveryRequest::new(&user.uuid, kind, state, None, "203.0.113.9", now);
            request.insert(&conn).await.unwrap();
            RecoveryRequest::cancel_from(&user.uuid, &request.uuid, &device, sso_hash("out"), now, &conn)
                .await
                .unwrap();
            request
        };
        let link = async |user: &User, request: &RecoveryRequest, device: &str| {
            let (device, now) = (DeviceId::from(device.to_owned()), Utc::now().naive_utc());
            RecoveryRequest::sign_device_out(&user.uuid, &device, Some(&request.uuid), now, &conn).await.unwrap()
        };
        let session = async |user: &User, device: &str| {
            Device::find_by_uuid_and_user(&DeviceId::from(device.to_owned()), &user.uuid, &conn)
                .await
                .map(|device| device.refresh_token)
        };

        for (email, with_second_step) in [("approved@example.test", true), ("approved-only@example.test", false)] {
            let (user, data) = signs_in(email, &conn).await;
            if with_second_step {
                let method = TwoFactor::new(user.uuid.clone(), TwoFactorType::Authenticator, SECRET.to_owned());
                method.save(&conn).await.unwrap();
            }
            let request = canceled_from(&user, LAPTOP).await;
            let mut approval = AuthRequest::new(
                user.uuid.clone(),
                DeviceId::from(LAPTOP.to_owned()),
                10,
                ip().ip.to_string(),
                "access-code".to_owned(),
                "key".to_owned(),
            );
            approval.approved = Some(true);
            approval.save(&conn).await.unwrap();
            let data = ConnectData {
                password: Some("access-code".to_owned()),
                auth_request: Some(approval.uuid.clone()),
                two_factor_provider: with_second_step.then_some(0),
                two_factor_token: with_second_step.then(|| totp(0)),
                ..data
            };
            password_login(data, &mut None, &conn, &ip()).await.unwrap();
            let kept: Vec<_> = SignInRecord::find_by_user(&user.uuid, &conn)
                .await
                .unwrap()
                .into_iter()
                .map(|s| (s.how, s.second_step))
                .collect();
            let second_step = with_second_step.then(|| "authenticator".to_owned());
            assert_eq!(kept, [("device".to_owned(), second_step)]);
            let before = session(&user, LAPTOP).await.expect("signed in");
            if with_second_step {
                assert!(matches!(link(&user, &request, LAPTOP).await, DeviceOut::ProvedItself));
                assert_eq!(session(&user, LAPTOP).await, Some(before), "its session stays as it was");
            } else {
                assert!(matches!(link(&user, &request, LAPTOP).await, DeviceOut::SignedOut(_)), "nothing proved");
                assert_eq!(session(&user, LAPTOP).await, None);
            }
        }

        // Single sign-on with a security key: what its sign-in keeps.
        let (user, _) = signs_in("sso@example.test", &conn).await;
        let request = canceled_from(&user, LAPTOP).await;
        let mut device = Device::new(DeviceId::from(LAPTOP.to_owned()), user.uuid.clone(), "firefox".to_owned(), 10);
        device.save(false, &conn).await.unwrap();
        let told = signing_in(
            &user,
            &device,
            &AuthMethod::Sso,
            Shown::second_step(Some(RequestSecondStep::SecurityKey)),
            &ip().ip,
            &conn,
        )
        .await;
        device.save_signed_in(&user, told.kept, &conn).await.unwrap();
        let before = session(&user, LAPTOP).await;
        assert!(matches!(link(&user, &request, LAPTOP).await, DeviceOut::ProvedItself));
        assert_eq!(session(&user, LAPTOP).await, before);
    }

    crate::on_each_database!(second_step_alone, 1, a_second_step_without_the_password_is_proof);

    const VECTORS: &str = include_str!("../keykeeper_recovery/vectors/recovery-code-v1.json");

    /// A two-step recovery code as the token endpoint takes it: as typed,
    /// into its canonical form (recovery-code-v1.json, `twoStep`). Spaces,
    /// tabs, line breaks, and hyphens at either end are taken out; a
    /// non-breaking space, a form feed, or any other white space there is
    /// refused, which upstream's trim let through.
    #[test]
    fn a_two_step_recovery_code_with_other_white_space_at_either_end_is_refused() {
        let v: Value = serde_json::from_str(VECTORS).unwrap();
        let code = &v["twoStep"]["codes"][0];
        let (typed, canonical, stored) =
            (code["typed"].as_str().unwrap(), code["canonical"].as_str().unwrap(), code["stored"].as_str().unwrap());
        let mut user = User::new("two-step-recovery@example.test", None);
        user.totp_recover = Some(stored.to_owned());
        assert!(user.check_valid_recovery_code(typed));

        for around in ['\u{a0}', '\u{c}', '\u{b}', '\u{2003}', '\u{feff}'] {
            for typed in [format!("{around}{typed}"), format!("{typed}{around}"), format!("{around}{typed}{around}")] {
                assert_eq!(User::two_step_recovery_canonical(&typed), None, "{typed:?}");
                assert!(!user.check_valid_recovery_code(&typed), "{typed:?}");
            }
        }
        for around in [' ', '\t', '\n', '\r', '-'] {
            let typed = format!("{around}{typed}{around}");
            assert_eq!(User::two_step_recovery_canonical(&typed).as_deref(), Some(canonical), "{typed:?}");
            assert!(user.check_valid_recovery_code(&typed), "{typed:?}");
        }
    }

    /// With Strict's tick for only a passkey or security key (D54), a sign-in
    /// takes no other second step: not a right authenticator code, a
    /// remembered device, or the two-step recovery code, and none of them is
    /// used up by trying. Without the tick, the same authenticator code passes.
    #[rocket::async_test]
    async fn only_a_passkey_gets_past_stricts_tick() {
        crate::auth::signing_key_for_tests();
        let conn = DbPool::for_test().await;
        let ip = ClientIp {
            ip: "203.0.113.7".parse().unwrap(),
        };
        let v: Value = serde_json::from_str(VECTORS).unwrap();
        let code = &v["twoStep"]["codes"][0];
        let mut user = User::new("only-a-passkey@example.test", None);
        user.create(&conn).await.unwrap();
        user.save_recovery_code(code["stored"].as_str().map(str::to_owned), false, &conn).await.unwrap();
        for (kind, data) in [(TwoFactorType::Authenticator, SECRET), (TwoFactorType::Webauthn, r#"[{"id":1}]"#)] {
            TwoFactor::new(user.uuid.clone(), kind, data.to_owned()).save(&conn).await.unwrap();
        }
        let mut device = Device::new(DeviceId::from("laptop".to_owned()), user.uuid.clone(), "firefox".to_owned(), 10);
        let remembered = device.refresh_twofactor_remember();
        device.save(true, &conn).await.unwrap();
        let mut account = AccountRecovery::new(&user.uuid);
        (account.strict, account.strict_passkey_only) = (true, true);
        account.save(&conn).await.unwrap();

        let totp = || totp(0);
        let with = |provider: i32, token: String| ConnectData {
            two_factor_provider: Some(provider),
            two_factor_token: Some(token),
            ..ConnectData::default()
        };
        for (provider, token) in [(0, totp()), (5, remembered.clone()), (8, code["typed"].as_str().unwrap().to_owned())]
        {
            let refused = twofactor_auth(&mut user, &with(provider, token), &mut device, &ip, &conn).await;
            assert!(refused.is_err(), "provider {provider}");
        }
        assert_eq!(TwoFactor::find_by_user(&user.uuid, &conn).await.len(), 2, "two-step login is as it was");
        assert_eq!(device.twofactor_remember, Some(remembered.clone()));

        account.strict_passkey_only = false;
        account.save(&conn).await.unwrap();
        twofactor_auth(&mut user, &with(5, remembered), &mut device, &ip, &conn).await.unwrap();
        twofactor_auth(&mut user, &with(0, totp()), &mut device, &ip, &conn).await.unwrap();
    }

    /// A sign-in takes only a device identifier "Sign out this device" can
    /// name, and makes no device with one it refuses.
    async fn a_device_identifier_that_isnt_one(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let (user, data) = signs_in("stealth@example.test", &conn).await;
        for id in ["stealth_1", "device.1", "a/b", ""] {
            let data = ConnectData {
                device_identifier: Some(DeviceId::from(id.to_owned())),
                ..data.clone()
            };
            let refused = password_login(data, &mut None, &conn, &ip()).await.unwrap_err();
            assert_eq!(refused.message(), super::NOT_A_DEVICE_ID, "{id}");
            assert!(Device::find_by_uuid_and_user(&DeviceId::from(id.to_owned()), &user.uuid, &conn).await.is_none());
        }
    }

    crate::on_each_database!(not_a_device_id, 1, a_device_identifier_that_isnt_one);

    /// A sign-in that two-step login or the new-device check holds or refuses
    /// leaves no device behind, and a wrong remembered-device token
    /// leaves the device's own as it was. The one that gets through makes its
    /// device, with its session.
    async fn a_sign_in_that_doesnt_finish_makes_no_device(pool: DbPool) {
        use crate::db::models::keykeeper_recovery_sign_ins::DeviceSession;
        let conn = pool.get().await.unwrap();
        let (user, data) = signs_in("held@example.test", &conn).await;
        TwoFactor::new(user.uuid.clone(), TwoFactorType::Authenticator, SECRET.to_owned()).save(&conn).await.unwrap();
        let phone = DeviceId::from("stolen-phone".to_owned());
        let on_phone = |provider: Option<i32>, token: Option<String>| ConnectData {
            device_identifier: Some(phone.clone()),
            two_factor_provider: provider,
            two_factor_token: token,
            ..data.clone()
        };
        for (provider, token) in [(None, None), (Some(0), Some("000000".to_owned())), (Some(5), Some("x".to_owned()))] {
            assert!(password_login(on_phone(provider, token), &mut None, &conn, &ip()).await.is_err());
            assert!(Device::find_by_uuid_and_user(&phone, &user.uuid, &conn).await.is_none(), "{provider:?}");
        }

        let mut laptop = Device::new(DeviceId::from(LAPTOP.to_owned()), user.uuid.clone(), "firefox".to_owned(), 10);
        let remembered = laptop.refresh_twofactor_remember();
        laptop.save(true, &conn).await.unwrap();
        let wrong = ConnectData {
            two_factor_provider: Some(5),
            two_factor_token: Some("a wrong token".to_owned()),
            ..data.clone()
        };
        assert!(password_login(wrong, &mut None, &conn, &ip()).await.is_err());
        let kept = Device::find_by_uuid_and_user(&laptop.uuid, &user.uuid, &conn).await.unwrap();
        assert_eq!(kept.twofactor_remember, Some(remembered));

        password_login(on_phone(Some(0), Some(totp(0))), &mut None, &conn, &ip()).await.unwrap();
        let made = Device::find_by_uuid_and_user(&phone, &user.uuid, &conn).await.expect("signed in");
        assert!(!made.is_new() && DeviceSession::established(&made, Utc::now().naive_utc(), &conn).await);

        // The new-device check holds a sign-in on a new device: no device yet.
        let (user, data) = signs_in("checked@example.test", &conn).await;
        password_login(data.clone(), &mut None, &conn, &ip()).await.expect("the account's first sign-in");
        let tablet = DeviceId::from("tablet".to_owned());
        let held = ConnectData {
            device_identifier: Some(tablet.clone()),
            ..data
        };
        let refused = password_login(held, &mut None, &conn, &ip()).await.unwrap_err();
        assert!(refused.to_string().contains("KeykeeperNewDeviceCheck"), "{refused}");
        assert!(Device::find_by_uuid_and_user(&tablet, &user.uuid, &conn).await.is_none());
    }

    crate::on_each_database!(no_device_until_in, 1, a_sign_in_that_doesnt_finish_makes_no_device);

    /// On an account with an authenticator app, a sign-in with the master
    /// password and a remembered device, after the request started, proves
    /// nothing: the cancel email's link signs that device out.
    async fn a_remembered_device_proves_nothing(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let (user, data) = signs_in("remembered@example.test", &conn).await;
        TwoFactor::new(user.uuid.clone(), TwoFactorType::Authenticator, SECRET.to_owned()).save(&conn).await.unwrap();
        let with_code = ConnectData {
            two_factor_provider: Some(0),
            two_factor_token: Some(totp(0)),
            two_factor_remember: Some(1),
            ..data.clone()
        };
        let answer = password_login(with_code, &mut None, &conn, &ip()).await.unwrap().into_inner();
        let remembered = answer["TwoFactorToken"].as_str().expect("remembered").to_owned();
        let now = Utc::now().naive_utc();
        let request =
            RecoveryRequest::new(&user.uuid, RequestKind::Code, RequestState::Waiting, None, "203.0.113.9", now);
        request.insert(&conn).await.unwrap();
        let laptop = DeviceId::from(LAPTOP.to_owned());
        RecoveryRequest::cancel_from(&user.uuid, &request.uuid, &laptop, sso_hash("out"), now, &conn).await.unwrap();

        let with_remembered = ConnectData {
            two_factor_provider: Some(5),
            two_factor_token: Some(remembered),
            ..data
        };
        password_login(with_remembered, &mut None, &conn, &ip()).await.unwrap();
        let out = RecoveryRequest::sign_device_out(&user.uuid, &laptop, Some(&request.uuid), now, &conn).await;
        assert!(matches!(out.unwrap(), DeviceOut::SignedOut(_)));
        assert!(Device::find_by_uuid_and_user(&laptop, &user.uuid, &conn).await.is_none());
    }

    crate::on_each_database!(remembered_alone, 1, a_remembered_device_proves_nothing);

    /// A device signed out, or every one once the account's sessions ended,
    /// can't approve a new device's sign-in: the new-device check counts only
    /// devices signed in now. With none, on a server that sends no email, the
    /// sign-in goes through as it did before the check.
    async fn only_a_device_signed_in_now_approves(pool: DbPool) {
        use crate::db::models::keykeeper_recovery_sign_ins::DeviceSession;
        let conn = pool.get().await.unwrap();
        let (user, data) = signs_in("sofia-ndc@example.test", &conn).await;
        password_login(data.clone(), &mut None, &conn, &ip()).await.expect("her first sign-in");
        let mut ended = User::find_by_uuid(&user.uuid, &conn).await.unwrap();
        ended.end_sessions_now(&conn).await.unwrap();
        assert!(DeviceSession::live(&user.uuid, Utc::now().naive_utc(), &conn).await.unwrap().is_empty());
        let on_new_phone = ConnectData {
            device_identifier: Some(DeviceId::from("new-phone".to_owned())),
            ..data
        };
        let answer = password_login(on_new_phone, &mut None, &conn, &ip()).await;
        assert!(answer.is_ok(), "no device can approve it: {:?}", answer.err().map(|e| e.to_string()));
    }

    crate::on_each_database!(dead_approvers, 1, only_a_device_signed_in_now_approves);

    /// A sign-in another device approved through the new-device check keeps
    /// that device: signing it out signs this one out too.
    async fn a_new_device_check_approval_keeps_its_approver(pool: DbPool) {
        use crate::db::{keykeeper_schema::new_device_checks as checks, models::keykeeper_recovery::RecoveryRequest};
        use diesel::prelude::*;
        let conn = pool.get().await.unwrap();
        let (user, data) = signs_in("ndc-approver@example.test", &conn).await;
        password_login(data.clone(), &mut None, &conn, &ip()).await.expect("her first sign-in, on the laptop");
        let tablet = DeviceId::from("tablet".to_owned());
        let on_tablet = ConnectData {
            device_identifier: Some(tablet.clone()),
            ..data
        };
        let held = password_login(on_tablet.clone(), &mut None, &conn, &ip()).await.unwrap_err();
        let body: Value = serde_json::from_str(&held.to_string()).unwrap();
        let token = body["KeykeeperNewDeviceCheck"]["token"].as_str().expect("held").to_owned();
        // The laptop approves it (as `approve` saves it).
        let (id, approver) = (user.uuid.clone(), LAPTOP.to_owned());
        conn.run(move |conn| {
            diesel::update(checks::table.filter(checks::user_uuid.eq(id)))
                .set((
                    checks::approved_at.eq(Some(Utc::now().naive_utc())),
                    checks::approved_how.eq(Some("device")),
                    checks::approved_by.eq(Some(approver)),
                ))
                .execute(conn)
                .unwrap()
        })
        .await;
        let finished = ConnectData {
            new_device_otp: Some(token),
            ..on_tablet
        };
        password_login(finished, &mut None, &conn, &ip()).await.expect("approved");
        assert!(Device::find_by_uuid_and_user(&tablet, &user.uuid, &conn).await.is_some());

        let laptop = DeviceId::from(LAPTOP.to_owned());
        RecoveryRequest::sign_device_out(&user.uuid, &laptop, None, Utc::now().naive_utc(), &conn).await.unwrap();
        assert!(Device::find_by_uuid_and_user(&tablet, &user.uuid, &conn).await.is_none(), "signed out with it");
    }

    crate::on_each_database!(check_approver, 1, a_new_device_check_approval_keeps_its_approver);
}
