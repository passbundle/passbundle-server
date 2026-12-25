pub mod accounts;
pub mod two_factor;

mod ciphers;
mod emergency_access;
mod events;
mod folders;
// Keykeeper
mod keykeeper_attachment_uploads;
mod keykeeper_billing;
pub mod keykeeper_browser_autofill;
mod keykeeper_cipher_history;
pub mod keykeeper_device_approval;
mod keykeeper_enrollment;
mod keykeeper_event_streaming;
mod keykeeper_everyone;
mod keykeeper_family_link;
mod keykeeper_folder_looks;
mod keykeeper_joining;
mod keykeeper_member_health;
mod keykeeper_msp;
mod keykeeper_msp_activity;
mod keykeeper_msp_billing;
mod keykeeper_msp_link;
mod keykeeper_msp_own_company;
mod keykeeper_msp_policies;
pub mod keykeeper_msp_seats;
mod keykeeper_msp_templates;
pub mod keykeeper_new_device;
mod keykeeper_offboarding;
mod keykeeper_orgs;
mod keykeeper_own_folders;
pub mod keykeeper_passkey_ask_again;
mod keykeeper_password_change;
mod keykeeper_plan_clock;
mod keykeeper_plan_limits;
pub mod keykeeper_plans;
mod keykeeper_provisioning;
mod keykeeper_push;
// Keykeeper: getting back into a personal account, its first part.
pub mod keykeeper_recovery;
pub mod keykeeper_recovery_helpers;
mod keykeeper_reload_keys;
pub mod keykeeper_scim;
mod keykeeper_script_access;
mod keykeeper_seals;
pub mod keykeeper_sign_in_history;
mod keykeeper_site_fixes;
pub mod keykeeper_site_rules;
mod keykeeper_sorted_items;
pub mod keykeeper_sso;
mod keykeeper_stale_memberships;
mod keykeeper_stale_saves;
pub mod keykeeper_two_step;
mod keykeeper_unlocked_reset;
mod keykeeper_user_settings;
mod keykeeper_vault_lock;
mod keykeeper_whole_removals;
mod keykeeper_whole_saves;
mod keykeeper_work_sites;
mod organizations;
mod public;
mod sends;

pub use accounts::purge_auth_requests;
pub use ciphers::{CipherData, CipherSyncData, CipherSyncType, purge_trashed_ciphers};
pub use emergency_access::{emergency_notification_reminder_job, emergency_request_timeout_job};
pub use events::{event_cleanup_job, log_event, log_user_event, log_user_event_detail};
// Keykeeper: an event destination sends only while its maker has access.
pub use keykeeper_offboarding::destination_may_send;
// Keykeeper: the daily look for attachments whose file never came.
pub use keykeeper_attachment_uploads::unfinished_uploads_job;
// Keykeeper: the daily reading of MSP clients' seats.
pub use keykeeper_msp_seats::record_client_seats_job;
// Keykeeper: the plans' clock: trials, sync notices, and reminders.
pub use keykeeper_plan_clock::plan_clock_job;
// Keykeeper: requests to get back into an account, as their waits end.
pub use keykeeper_recovery::recovery_job;
// Keykeeper: a tab's reload key goes when its account's sessions do.
pub use keykeeper_reload_keys::forget_user as forget_reload_keys;
// Keykeeper: the end of an account's sessions, in the transaction that saves
// its new security stamp (keykeeper_whole_saves, keykeeper_stale_saves).
pub(crate) use keykeeper_whole_saves::end_sessions;
// Keykeeper: provisioning (SCIM), mounted at /scim.
pub use keykeeper_scim::{catchers as scim_catchers, routes as scim_routes};
pub use sends::purge_sends;

use reqwest::Method;
use rocket::{Catcher, Route, serde::json::Json, serde::json::Value};

use crate::{
    CONFIG,
    api::{EmptyResult, JsonResult, Notify, UpdateType},
    auth::Headers,
    db::{
        DbConn,
        models::{Membership, MembershipStatus, OrgPolicy, Organization, User},
    },
    error::Error,
    http_client::make_http_request,
    mail,
    util::{FeatureFlagFilter, parse_experimental_client_feature_flags},
};

pub fn routes() -> Vec<Route> {
    let mut eq_domains_routes = routes![get_settings_domains, post_settings_domains, put_settings_domains];
    let mut hibp_routes = routes![hibp_breach];
    let mut meta_routes = routes![alive, now, version, config, get_api_webauthn];

    let mut routes = Vec::new();
    routes.append(&mut accounts::routes());
    routes.append(&mut ciphers::routes());
    routes.append(&mut emergency_access::routes());
    routes.append(&mut events::routes());
    routes.append(&mut folders::routes());
    routes.append(&mut organizations::routes());
    routes.append(&mut keykeeper_cipher_history::routes());
    routes.append(&mut keykeeper_joining::routes());
    routes.append(&mut keykeeper_member_health::routes());
    routes.append(&mut keykeeper_event_streaming::routes());
    routes.append(&mut keykeeper_folder_looks::routes());
    // Keykeeper: work and personal accounts (DESIGN.md, "Work and personal").
    routes.append(&mut keykeeper_own_folders::routes());
    routes.append(&mut keykeeper_sorted_items::routes());
    routes.append(&mut keykeeper_work_sites::routes());
    routes.append(&mut keykeeper_msp::routes());
    routes.append(&mut keykeeper_msp_activity::routes());
    routes.append(&mut keykeeper_msp_billing::routes());
    routes.append(&mut keykeeper_msp_link::routes());
    routes.append(&mut keykeeper_msp_own_company::routes());
    routes.append(&mut keykeeper_msp_policies::routes());
    routes.append(&mut keykeeper_msp_seats::routes());
    routes.append(&mut keykeeper_msp_templates::routes());
    routes.append(&mut keykeeper_new_device::routes());
    routes.append(&mut keykeeper_enrollment::routes());
    routes.append(&mut keykeeper_family_link::routes());
    routes.append(&mut keykeeper_orgs::routes());
    routes.append(&mut keykeeper_password_change::routes());
    routes.append(&mut keykeeper_plans::routes());
    routes.append(&mut keykeeper_browser_autofill::routes());
    routes.append(&mut keykeeper_passkey_ask_again::routes());
    // Keykeeper: only where plans are enforced and a payment provider is set.
    routes.append(&mut keykeeper_billing::routes());
    routes.append(&mut keykeeper_provisioning::routes());
    routes.append(&mut keykeeper_push::routes());
    // Keykeeper: getting back into a personal account, the sign-in history,
    // and a new master password from a device that still unlocks.
    routes.append(&mut keykeeper_recovery::routes());
    routes.append(&mut keykeeper_recovery_helpers::routes());
    routes.append(&mut keykeeper_sign_in_history::routes());
    routes.append(&mut keykeeper_unlocked_reset::routes());
    routes.append(&mut keykeeper_reload_keys::routes());
    routes.append(&mut keykeeper_seals::routes());
    routes.append(&mut keykeeper_script_access::routes());
    routes.append(&mut keykeeper_site_fixes::routes());
    routes.append(&mut keykeeper_site_rules::routes());
    routes.append(&mut keykeeper_sso::routes());
    routes.append(&mut keykeeper_two_step::routes());
    routes.append(&mut keykeeper_user_settings::routes());
    routes.append(&mut two_factor::routes());
    routes.append(&mut sends::routes());
    routes.append(&mut public::routes());
    routes.append(&mut eq_domains_routes);
    routes.append(&mut hibp_routes);
    routes.append(&mut meta_routes);

    routes
}

pub fn events_routes() -> Vec<Route> {
    let mut routes = Vec::new();
    routes.append(&mut events::main_routes());

    routes
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GlobalDomain {
    r#type: i32,
    domains: Vec<String>,
    excluded: bool,
}

const GLOBAL_DOMAINS: &str = include_str!("../../static/global_domains.json");

#[expect(clippy::needless_pass_by_value, reason = "Not beneficial for Headers")]
#[get("/settings/domains")]
fn get_settings_domains(headers: Headers) -> Json<Value> {
    get_eq_domains(&headers, false)
}

fn get_eq_domains(headers: &Headers, no_excluded: bool) -> Json<Value> {
    use serde_json::from_str;

    let user = &headers.user;

    let equivalent_domains: Vec<Vec<String>> = from_str(&user.equivalent_domains).unwrap();
    let excluded_globals: Vec<i32> = from_str(&user.excluded_globals).unwrap();

    let mut globals: Vec<GlobalDomain> = from_str(GLOBAL_DOMAINS).unwrap();

    for global in &mut globals {
        global.excluded = excluded_globals.contains(&global.r#type);
    }

    if no_excluded {
        globals.retain(|g| !g.excluded);
    }

    Json(json!({
        "equivalentDomains": equivalent_domains,
        "globalEquivalentDomains": globals,
        "object": "domains",
    }))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct EquivDomainData {
    excluded_global_equivalent_domains: Option<Vec<i32>>,
    equivalent_domains: Option<Vec<Vec<String>>>,
}

#[post("/settings/domains", data = "<data>")]
pub(super) async fn post_settings_domains(
    data: Json<EquivDomainData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    use serde_json::to_string;

    let data: EquivDomainData = data.into_inner();

    let excluded_globals = data.excluded_global_equivalent_domains.unwrap_or_default();
    let equivalent_domains = data.equivalent_domains.unwrap_or_default();

    let mut user = headers.user;

    user.excluded_globals = to_string(&excluded_globals).unwrap_or_else(|_| "[]".to_owned());
    user.equivalent_domains = to_string(&equivalent_domains).unwrap_or_else(|_| "[]".to_owned());

    user.save(&conn).await?;

    nt.send_user_update(UpdateType::SyncSettings, &user, headers.device.push_uuid.as_ref(), &conn).await;

    Ok(Json(json!({})))
}

#[put("/settings/domains", data = "<data>")]
async fn put_settings_domains(
    data: Json<EquivDomainData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    post_settings_domains(data, headers, conn, nt).await
}

#[get("/hibp/breach?<username>")]
async fn hibp_breach(username: &str, headers: Headers, conn: DbConn) -> JsonResult {
    let username: String = url::form_urlencoded::byte_serialize(username.as_bytes()).collect();
    if let Some(api_key) = CONFIG.hibp_api_key() {
        // Keykeeper: the report is Premium's, where plans are enforced. Checked
        // here, where the server makes the lookup with its own key, and not
        // for the answer below: that one is a link to the other site's free
        // page, which a plan can't gate.
        keykeeper_plan_limits::breach_report_needs_premium(&headers.user.uuid, &conn).await?;

        let url = format!(
            "https://haveibeenpwned.com/api/v3/breachedaccount/{username}?truncateResponse=false&includeUnverified=false"
        );

        let res = make_http_request(Method::GET, &url)?.header("hibp-api-key", api_key).send().await?;

        // If we get a 404, return a 404, it means no breached accounts
        if res.status() == 404 {
            return Err(Error::empty().with_code(404));
        }

        let value: Value = res.error_for_status()?.json().await?;
        Ok(Json(value))
    } else {
        Ok(Json(json!([{
            "name": "HaveIBeenPwned",
            "title": "Manual HIBP Check",
            "domain": "haveibeenpwned.com",
            "breachDate": "2019-08-18T00:00:00Z",
            "addedDate": "2019-08-18T00:00:00Z",
            "description": format!("Go to: <a href=\"https://haveibeenpwned.com/account/{username}\" target=\"_blank\" rel=\"noreferrer\">https://haveibeenpwned.com/account/{username}</a> for a manual check.<br/><br/>HaveIBeenPwned API key not set!<br/>Go to <a href=\"https://haveibeenpwned.com/API/Key\" target=\"_blank\" rel=\"noreferrer\">https://haveibeenpwned.com/API/Key</a> to purchase an API key from HaveIBeenPwned.<br/><br/>"),
            "logoPath": "vw_static/hibp.png",
            "pwnCount": 0,
            "dataClasses": [
                "Error - No API key set!"
            ]
        }])))
    }
}

// We use DbConn here to let the alive healthcheck also verify the database connection.
#[get("/alive")]
fn alive(_conn: DbConn) -> Json<String> {
    now()
}

#[get("/now")]
pub fn now() -> Json<String> {
    Json(crate::util::format_date(&chrono::Utc::now().naive_utc()))
}

#[get("/version")]
fn version() -> Json<&'static str> {
    Json(crate::VERSION.unwrap_or_default())
}

#[get("/webauthn")]
fn get_api_webauthn(_headers: Headers) -> Json<Value> {
    // Prevent a 404 error, which also causes key-rotation issues
    // It looks like this is used when login with passkeys is enabled, which Vaultwarden does not (yet) support
    // An empty list/data also works fine
    Json(json!({
        "object": "list",
        "data": [],
        "continuationToken": null
    }))
}

#[get("/config")]
fn config() -> Json<Value> {
    let domain = CONFIG.domain();
    // Official available feature flags can be found here:
    // Server (v2026.2.1): https://github.com/bitwarden/server/blob/0e42725d0837bd1c0dabd864ff621a579959744b/src/Core/Constants.cs#L135
    // Client (v2026.2.1): https://github.com/bitwarden/clients/blob/f96380c3138291a028bdd2c7a5fee540d5c98ba5/libs/common/src/enums/feature-flag.enum.ts#L12
    // Android (v2026.2.1): https://github.com/bitwarden/android/blob/6902c19c0093fa476bbf74ccaa70c9f14afbb82f/core/src/main/kotlin/com/bitwarden/core/data/manager/model/FlagKey.kt#L31
    // iOS (v2026.2.1): https://github.com/bitwarden/ios/blob/cdd9ba1770ca2ffc098d02d12cc3208e3a830454/BitwardenShared/Core/Platform/Models/Enum/FeatureFlag.swift#L7
    let mut feature_states = parse_experimental_client_feature_flags(
        &CONFIG.experimental_client_feature_flags(),
        &FeatureFlagFilter::ValidOnly,
    );
    feature_states.insert("pm-19148-innovation-archive".to_owned(), true);
    // Keykeeper: no Fill Assist rules feed (the default) means Fill Assist is off.
    crate::config::fill_assist_flag_for_clients(&CONFIG.fill_assist_rules_url(), &mut feature_states);

    Json(json!({
        // Note: The clients use this version to handle backwards compatibility concerns
        // This means they expect a version that closely matches the Bitwarden server version
        // We should make sure that we keep this updated when we support the new server features
        // Version history:
        // - Individual cipher key encryption: 2024.2.0
        // - Mobile app support for MasterPasswordUnlockData: 2025.8.0
        "version": "2026.6.0",
        "gitHash": option_env!("GIT_REV"),
        "server": {
          "name": "PassBundle",
          // AGPL-3.0 section 13: point network users at this server's source.
          "url": "https://github.com/passbundle/passbundle-server"
        },
        "settings": {
            "disableUserRegistration": CONFIG.is_signup_disabled(),
            // When enabled, this setting signals to clients that onboarding interstitials
            // (post-login welcome dialogs, extension install prompts, setup extension redirects, and premium upsell modals) should be suppressed
            "suppressOnboardingInterstitials": CONFIG.client_suppress_onboarding(),
        },
        "environment": {
          "vault": domain,
          "api": format!("{domain}/api"),
          "identity": format!("{domain}/identity"),
          "notifications": format!("{domain}/notifications"),
          "sso": "",
          "cloudRegion": null,
          // Keykeeper: empty unless the operator sets a feed.
          "fillAssistRules": CONFIG.fill_assist_rules_url(),
        },
        // Bitwarden uses this for the self-hosted servers to indicate the default push technology
        "push": {
          "pushTechnology": 0,
          "vapidPublicKey": null
        },
        "featureStates": feature_states,
        // Keykeeper: what the sign-up and sign-in screens say depends on
        // (DESIGN.md, "Two-step login at sign-up", "A server that sends no
        // email"): whether the server sends email, and whether it checks new
        // devices.
        "keykeeper": {
            "sendsEmail": CONFIG.mail_enabled(),
            "newDeviceCheck": CONFIG.new_device_check(),
        },
        // Not supported right now
        // Used for by clients to learn if the server requires extra work to establish a connection.
        // See: https://github.com/bitwarden/server/pull/6892 | https://github.com/bitwarden/server/commit/52955d1860b4dfb905f67bbe39d9b10bbd61ded0
        "communication": null,
        "object": "config",
    }))
}

pub fn catchers() -> Vec<Catcher> {
    catchers![api_not_found]
}

#[catch(404)]
fn api_not_found(request: &rocket::Request<'_>) -> Json<Value> {
    // Keykeeper: a custom member's role doesn't cover the request
    // (keykeeper_roles::refuse). Upstream's error shape, so the web vault
    // shows the words.
    if crate::db::models::keykeeper_roles::refused_by_role(request) {
        let message = crate::db::models::keykeeper_roles::CANT_DO_THAT_HERE;
        return Json(json!({
            "message": message,
            "validationErrors": { "": [message] },
            "errorModel": { "message": message, "object": "error" },
            "error": "",
            "error_description": "",
            "exceptionMessage": null,
            "exceptionStackTrace": null,
            "innerExceptionMessage": null,
            "object": "error",
        }));
    }
    Json(json!({
        "error": {
            "code": 404,
            "reason": "Not Found",
            "description": "The requested resource could not be found."
        }
    }))
}

/// Keykeeper: a member's account recovery key, wherever one is stored, is
/// a quantum-safe wrap (purpose 2) to the organization's current hybrid
/// public key; RSA is refused (keykeeper_hybrid::recovery_key; DESIGN.md,
/// "Account recovery (piece 2)"). The server can't open it or check whose
/// user key it holds: only its form and recipient.
pub(super) async fn check_recovery_key(
    org_id: &crate::db::models::OrganizationId,
    key: &str,
    conn: &DbConn,
) -> EmptyResult {
    let Some(org) = Organization::find_by_uuid(org_id, conn).await else {
        err!("Organization not found")
    };
    if let Err(why) = crate::keykeeper_hybrid::recovery_key(key, org.keykeeper_kem_public_key.as_deref()) {
        err!(why)
    }
    Ok(())
}

async fn accept_org_invite(
    user: &User,
    member: Membership,
    reset_password_key: Option<String>,
    // Keykeeper: a join with the install command emails the client's owners
    // itself (keykeeper_enrollment.rs).
    notify_inviter: bool,
    conn: &DbConn,
) -> EmptyResult {
    accept_org_invite_as(user, member, reset_password_key, notify_inviter, false, conn).await
}

/// Keykeeper: `accept_org_invite`, for an invitation the caller read
/// (`added` false), or for a membership it made and hasn't saved (`added`:
/// a join with the install command of someone nobody invited), which is
/// added, accepted.
async fn accept_org_invite_as(
    user: &User,
    mut member: Membership,
    reset_password_key: Option<String>,
    notify_inviter: bool,
    added: bool,
    conn: &DbConn,
) -> EmptyResult {
    if member.status != MembershipStatus::Invited as i32 {
        err!("User already accepted the invitation");
    }
    // Keykeeper: as the caller read it, for its save (keykeeper_stale_memberships).
    let read = if added {
        None
    } else {
        Some(crate::db::models::MemberRead::of(&member, conn).await?)
    };

    // Keykeeper: an MSP's staff never join any organization's account
    // recovery: their account reaches every client they work in. See
    // DESIGN.md, "MSP staff and account recovery".
    if reset_password_key.is_some() && crate::db::models::MspStaff::is_staff_anywhere(&user.uuid, conn).await {
        err!(
            "MSP staff can't join an organization's account recovery. Ask its admins to turn off automatic enrollment for you, or join with another account."
        )
    }
    // Keykeeper: only a quantum-safe recovery key, to the organization's
    // current key (accepting an invitation, the install command's join, and
    // single sign-on's first password all come through here).
    if let Some(key) = &reset_password_key {
        check_recovery_key(&member.org_uuid, key, conn).await?;
    }
    // Keykeeper: joining may bring them under two-step login for admins.
    let watch = keykeeper_two_step::Watch::user(&user.uuid, conn).await?;
    member.status = MembershipStatus::Accepted as i32;
    let enrolls = reset_password_key.is_some();
    member.reset_password_key = reset_password_key;

    // This check is also done at accept_invite, _confirm_invite, _activate_member, edit_member, admin::update_membership_type
    OrgPolicy::check_user_allowed(&member, "join", conn).await?;

    // Keykeeper: the status and who invited them, only while it's still the
    // invitation the caller read, never one removed or revoked meanwhile
    // (keykeeper_stale_memberships); their user key, for account recovery,
    // only if the session hasn't ended since it signed in (keykeeper_stale_saves).
    let signed_in = enrolls.then(|| crate::db::models::SignedIn::of(user));
    let columns = [
        crate::db::models::MemberColumn::Status,
        crate::db::models::MemberColumn::InvitedBy,
        crate::db::models::MemberColumn::RecoveryKey,
    ];
    match &read {
        Some(read) => member.save_from_with(read, &columns, signed_in.as_ref(), conn, |_| Ok(())).await?,
        None => member.add_signed_in(signed_in.as_ref(), conn).await?,
    }
    watch.settle(conn).await?;

    if CONFIG.mail_enabled() && notify_inviter {
        let Some(org) = Organization::find_by_uuid(&member.org_uuid, conn).await else {
            err!("Organization not found.")
        };
        let inviter = member.invited_by_email.clone().unwrap_or(org.billing_email);
        // Keykeeper: where joining is automatic, nobody confirms them, so the
        // inviter hears that they're in. See DESIGN.md, "Joining". Someone the
        // directory invited still waits for an owner or admin to let them in
        // ("Provisioning from Entra ID").
        let auto = crate::db::models::effective_joining(&org.uuid, conn).await.0.auto_confirm;
        if crate::db::models::confirms_automatically(auto, &member, conn).await {
            mail::send_member_joined(&inviter, &user.email, &org.name, &org.uuid, mail::JoinedWith::Invitation, false)
                .await?;
        } else {
            // User was invited to an organization, so they must be confirmed manually after acceptance
            mail::send_invite_accepted(&user.email, &inviter, &org.name).await?;
        }
    }

    Ok(())
}
