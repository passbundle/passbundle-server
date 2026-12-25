// Keykeeper: sign in with Microsoft Entra ID, per organization. Each of an
// MSP's clients (or any organization) connects its own Entra tenant on its
// Settings page: the tenant id, an app registration's client id and secret,
// an identifier people type, and optionally email domains it proves with DNS,
// so typing an email finds it. Single sign-on proves who someone is; their
// master password still unlocks their vault, so nothing about keys changes.
//
// The flow is OpenID Connect's authorization code flow with PKCE, a state,
// and a nonce, against the tenant's own `/v2.0` endpoints: this server is the
// OpenID client (it holds the app's secret, redeems the code, and checks the
// ID token in token.rs), and the web vault is this server's client, with its
// own state and PKCE challenge, exactly as upstream's apps expect:
//
// 1. The web vault's /sso page asks /identity/sso/prevalidate for the
//    identifier, then opens /identity/connect/authorize (authorize below).
// 2. This server sends the browser to Microsoft with its own state, nonce,
//    and PKCE challenge, and a cookie tying the answer to this browser.
// 3. Microsoft sends the browser back to /identity/connect/oidc-signin
//    (callback below), the one redirect URI each app registration has. This
//    server redeems the code at once, checks the ID token, and hands the web
//    vault a one-time code of its own.
// 4. The web vault redeems that code at /identity/connect/token with its PKCE
//    verifier (redeem_code below), and link.rs decides which account it is.
//
// The native apps (the command-line tool, and PassBundle's desktop and phone
// apps) are this server's clients the same way, each answered only at its
// own listener on the computer or its scheme on the phone
// (redirect_allowed), and authorize asks the person first for them, on a
// page of this server's (ask_app).
//
// Linking an account that already has keys takes a session that proved the
// master password, and that session's confirmation ("Linking an account"
// below). With "Require single sign-on" on, a member who isn't linked yet
// gets a linking session from their password and two-step login, which can
// do that and nothing else (password_requirement).
//
// See DESIGN.md, "Sign in with Microsoft Entra ID", in the meta repo, for the
// threat model and what's out of scope (trusted-device unlock, creating
// accounts, other directories).

pub mod dns;
mod entra;
pub mod link;
pub mod secret;
pub mod token;

use std::{
    net::IpAddr,
    sync::LazyLock,
    time::{Duration, Instant},
};

use chrono::Utc;
use dashmap::DashMap;
use rocket::{
    Request, Responder, Route,
    http::{Cookie, CookieJar, SameSite, Status},
    request::{FromRequest, Outcome},
    response::{Redirect, content::RawHtml},
    serde::json::Json,
};
use serde_json::{Value, json};

use self::{
    link::{Candidate, Decision, Facts},
    token::{Expected, Identity},
};
use super::{keykeeper_msp::Audit, keykeeper_script_access::is_token_admin};
use crate::{
    CONFIG,
    api::{ApiResult, EmptyResult, JsonResult, PasswordOrOtpData, WS_USERS},
    auth::{ClientIp, Headers},
    crypto::ct_eq,
    db::{
        DbConn,
        models::{
            CONSUMER_TENANT, Event, EventType, Membership, MembershipId, MembershipStatus, MembershipType, MspClient,
            MspMembership, MspStaff, OrgPolicy, OrgPolicyType, Organization, OrganizationId, SsoAuthRow, SsoConfig,
            SsoDomain, SsoLink, SsoLinkSession, SsoLinkTicket, User, UserId, email_domain, normalize_domain,
            normalize_guid, normalize_identifier, pkce_challenge, save_with_extras, sso_hash, sso_random, txt_value,
        },
    },
    mail,
    util::format_date,
};

pub fn routes() -> Vec<Route> {
    routes![
        get_sso,
        put_sso,
        add_domain,
        verify_domain,
        remove_domain,
        unlink,
        rotate_api_keys,
        link_ticket,
        link_pending,
        link_confirm,
        unlink_self
    ]
}

/// What this server asks Entra for: an ID token with the person's object id
/// and tenant (`profile`), and their email as a suggestion (`email`).
pub const SCOPES: &str = "openid profile email";

/// The redirect URI each organization's app registration has in Entra.
pub fn callback_uri() -> String {
    format!("{}/identity/connect/oidc-signin", CONFIG.domain())
}

/// Where the web vault and the browser extension want the answer: the web
/// vault's SSO connector page.
fn connector_uri() -> String {
    format!("{}/sso-connector.html", CONFIG.domain())
}

/// Where the answer may go, by app: the web vault's SSO connector page for
/// the web vault and the browser extension; for the command-line tool, its
/// own listener on the computer it runs on, exactly as upstream's tool asks
/// for it (`http://localhost:<port>`, the first free port of 8065 to 8070), as
/// a native app's loopback redirect (RFC 8252); for PassBundle's desktop app,
/// its own listener on a port the OS gave it (`desktop_listener`); for
/// PassBundle's phone apps, their private-use scheme (`PHONE_REDIRECT`).
/// Nothing else is accepted. The code the answer carries works only with the
/// app's PKCE verifier, the same client, and the same redirect URI
/// (`redeem_code`). See DESIGN.md, "In the desktop and phone apps".
fn redirect_allowed(client_id: &str, redirect_uri: &str) -> Result<(), &'static str> {
    match client_id {
        "web" | "browser" if redirect_uri == connector_uri() => Ok(()),
        "cli" if CLI_LISTENER_PORTS.into_iter().any(|port| redirect_uri == format!("http://localhost:{port}")) => {
            Ok(())
        }
        "desktop" if desktop_listener(redirect_uri) => Ok(()),
        "mobile" if redirect_uri == PHONE_REDIRECT => Ok(()),
        "web" | "browser" | "cli" | "desktop" | "mobile" => Err("Unsupported redirect URI"),
        _ => Err(
            "Single sign-on works from the web vault, the browser extension, the command-line tool, and the PassBundle apps.",
        ),
    }
}

/// PassBundle's phone apps' redirect: a private-use scheme named after the
/// apps' own reverse domain name (RFC 8252, 7.1), which is their Android
/// application id and iOS bundle id.
pub const PHONE_REDIRECT: &str = "com.passbundle.app:/sso";

/// The lowest port the desktop app's listener may be on. The OS never hands
/// out a lower one (only an administrator's program can hold one).
const DESKTOP_LOWEST_PORT: u16 = 1024;

/// Whether this is PassBundle's desktop app's listener, exactly as it asks
/// for it: `http://127.0.0.1:<port>/sso`, the port the OS gave it (RFC 8252,
/// 7.3, has a server take any port for a loopback redirect), written in
/// plain digits, from 1024 to 65535, and nothing else around it: never
/// `localhost` or `[::1]` (RFC 8252, 8.3), never another path, a query, a
/// fragment, or user info.
fn desktop_listener(redirect_uri: &str) -> bool {
    let Some(port) = redirect_uri.strip_prefix("http://127.0.0.1:").and_then(|rest| rest.strip_suffix("/sso")) else {
        return false;
    };
    let digits = !port.is_empty() && port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit());
    digits && !port.starts_with('0') && port.parse::<u16>().is_ok_and(|p| p >= DESKTOP_LOWEST_PORT)
}

/// The native apps, whose answer goes to a listener or a scheme on the
/// person's own device: authorize asks first, on a page of this server's
/// (`ask_app`).
fn native_app(client_id: &str) -> bool {
    matches!(client_id, "cli" | "desktop" | "mobile")
}

/// The most email domains one organization may add.
const MAX_DOMAINS: usize = 20;

/// Owners and admins of the organization, and an MSP's admins in its clients
/// (never other MSP staff), as for provisioning. Anyone else gets "not
/// found": upstream's web vault signs out on 403.
async fn require_admin(org_id: &OrganizationId, headers: &Headers, conn: &DbConn) -> EmptyResult {
    if !is_token_admin(org_id, &headers.user.uuid, conn).await {
        err_code!("Organization not found", Status::NotFound.code)
    }
    Ok(())
}

/// An organization event about single sign-on, with or without a person.
#[expect(clippy::too_many_arguments)]
async fn log_sso_event(
    event_type: EventType,
    org_id: &OrganizationId,
    member: Option<&MembershipId>,
    act_user: Option<&UserId>,
    detail: Option<String>,
    device_type: Option<i32>,
    ip: &IpAddr,
    conn: &DbConn,
) {
    if !CONFIG.org_events_enabled() {
        return;
    }
    let mut event = Event::new(event_type as i32, None);
    event.org_uuid = Some(org_id.clone());
    event.org_user_uuid = member.cloned();
    event.user_uuid = act_user.cloned();
    event.act_user_uuid = act_user.cloned();
    event.device_type = device_type;
    event.ip_address = Some(ip.to_string());
    event.keykeeper_detail = detail.map(|d| d.chars().take(300).collect());
    event.save(conn).await.unwrap_or(());
}

/// A refusal for the organization's event log: who, if anyone, a few words
/// of this server's own about why (never text a browser brought), and a
/// fixed reason code that security tools get, so refusals for different
/// reasons are never merged into one event (keykeeper_event_streaming).
async fn log_refusal(
    org_id: &OrganizationId,
    member: Option<&MembershipId>,
    user: Option<&UserId>,
    reason: &'static str,
    detail: String,
    ip: &IpAddr,
    conn: &DbConn,
) {
    let mut event = Event::new(EventType::KeykeeperSsoRefused as i32, None);
    event.org_uuid = Some(org_id.clone());
    event.org_user_uuid = member.cloned();
    event.user_uuid = user.cloned();
    event.act_user_uuid = user.cloned();
    event.ip_address = Some(ip.to_string());
    event.keykeeper_detail = Some(detail.chars().take(300).collect());
    save_with_extras(&event, json!({ "reason": reason }), conn).await;
}

/// For an MSP's client, its activity log; nothing for other organizations.
async fn record_for_msp(
    org_id: &OrganizationId,
    event: &'static str,
    detail: Option<String>,
    headers: &Headers,
    conn: &DbConn,
) -> EmptyResult {
    let Some(client) = MspClient::find_by_org(org_id, conn).await else {
        return Ok(());
    };
    let name = Organization::find_by_uuid(org_id, conn).await.map(|o| o.name).unwrap_or_default();
    let mut audit = Audit::by(event, headers).org(org_id, &name);
    if let Some(detail) = detail {
        audit = audit.detail(detail);
    }
    audit.record(&client.msp_uuid, conn).await
}

/// Ends these people's sessions on every device, when the single sign-on that
/// may have started them changes: a new security stamp, so access tokens stop
/// now and not when they expire, and their apps hear it at once where they
/// listen.
async fn end_sessions(users: &[UserId], conn: &DbConn) -> EmptyResult {
    let mut seen = std::collections::HashSet::new();
    for id in users {
        if seen.insert(id)
            && let Some(mut user) = User::find_by_uuid(id, conn).await
        {
            user.end_sessions_now(conn).await?;
            WS_USERS.send_logout(&user, None, conn).await;
        }
    }
    Ok(())
}

/// Whether an organization's policy is on. A database error is an error,
/// neither a yes nor a no.
async fn policy_on(org_id: &OrganizationId, policy: OrgPolicyType, conn: &DbConn) -> ApiResult<bool> {
    // Keykeeper: only a policy that holds: never a family's (OrgPolicy::in_force).
    Ok(OrgPolicy::try_find_in_force(org_id, policy, conn).await?.is_some_and(|p| p.enabled))
}

// ---------------------------------------------------------------------------
// The settings page.

/// The page. Each change reads it before it saves anything as well as after,
/// so one the page can't be shown after is refused ("try again later"), and
/// never saved and answered with an error, whose second try would say the
/// domain is already there or the link is gone.
async fn view(org_id: &OrganizationId, conn: &DbConn) -> ApiResult<Value> {
    read_view(org_id, conn).await.map_err(crate::api::identity::try_again)
}

async fn read_view(org_id: &OrganizationId, conn: &DbConn) -> ApiResult<Value> {
    let config = SsoConfig::try_find(org_id, conn).await?;
    let mut domains = Vec::new();
    for d in SsoDomain::find_by_org(org_id, conn).await {
        let elsewhere = d.verified_at.is_none()
            && SsoDomain::find_verified(&d.domain, conn).await.is_some_and(|v| &v.org_uuid != org_id);
        domains.push(json!({
            "id": d.uuid,
            "domain": d.domain,
            "txtName": d.domain,
            "txtValue": txt_value(&d.txt_token),
            "verifiedAt": d.verified_at.as_ref().map(format_date),
            "lastCheckedAt": d.last_checked_at.as_ref().map(format_date),
            "verifiedElsewhere": elsewhere,
        }));
    }
    let found_links = SsoLink::find_by_org(org_id, conn).await;
    // Who the policy covers (or would) and isn't linked yet: with it on,
    // their next password sign-in asks them to link first.
    let mut unlinked = Vec::new();
    for m in Membership::find_by_org(org_id, conn).await {
        if m.status < MembershipStatus::Accepted as i32
            || found_links.iter().any(|l| l.user_uuid == m.user_uuid)
            || exempt_from_requirement(&m.user_uuid, &m, conn).await?
        {
            continue;
        }
        if let Some(user) = User::find_by_uuid(&m.user_uuid, conn).await {
            unlinked.push(json!({ "memberId": m.uuid, "userId": user.uuid, "email": user.email, "name": user.name }));
        }
    }
    let mut links = Vec::new();
    for l in found_links {
        let member = Membership::find_by_user_and_org(&l.user_uuid, org_id, conn).await;
        let email = User::find_by_uuid(&l.user_uuid, conn).await.map_or(l.email.clone(), |u| u.email);
        links.push(json!({
            "userId": l.user_uuid,
            "memberId": member.map(|m| m.uuid),
            "email": email,
            "linkedAt": format_date(&l.created_at),
            "lastUsedAt": l.last_used_at.as_ref().map(format_date),
        }));
    }
    Ok(json!({
        "enabled": config.as_ref().is_some_and(|c| c.enabled),
        "identifier": config.as_ref().map(|c| c.identifier.clone()),
        "tenantId": config.as_ref().map(|c| c.tenant_id.clone()),
        "clientId": config.as_ref().map(|c| c.client_id.clone()),
        "secretSavedAt": config.as_ref().and_then(|c| c.secret_set_at.as_ref().map(format_date)),
        // False when the server's keys changed since it was saved, so sign-ins
        // fail until an admin enters it again (secret.rs).
        "secretReadable": config.as_ref().and_then(|c| c.client_secret.as_deref()).map(|s| secret::open(org_id, s).is_ok()),
        "updatedBy": config.as_ref().map(|c| c.updated_by.clone()),
        "updatedAt": config.as_ref().map(|c| format_date(&c.updated_at)),
        "callbackUrl": callback_uri(),
        "signInUrl": config.as_ref().map(|c| format!("{}/#/sso?identifier={}", CONFIG.domain(), c.identifier)),
        "requireSso": policy_on(org_id, OrgPolicyType::RequireSso, conn).await?,
        "singleOrg": policy_on(org_id, OrgPolicyType::SingleOrg, conn).await?,
        "domains": domains,
        "links": links,
        "unlinked": unlinked,
    }))
}

#[get("/keykeeper/organizations/<org_id>/sso")]
async fn get_sso(org_id: OrganizationId, headers: Headers, conn: DbConn) -> JsonResult {
    require_admin(&org_id, &headers, &conn).await?;
    Ok(Json(view(&org_id, &conn).await?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SsoSettings {
    enabled: bool,
    identifier: String,
    tenant_id: String,
    client_id: String,
    /// A new secret, or nothing to keep the saved one.
    client_secret: Option<String>,
    /// The caller's master password or a one-time code.
    #[serde(flatten)]
    verification: PasswordOrOtpData,
}

/// Saves the organization's single sign-on settings. Turning it on checks
/// that Microsoft knows the tenant. The secret is never sent back. The caller
/// confirms it with their master password or a one-time code, so a session
/// single sign-on started can't change single sign-on on its own.
#[put("/keykeeper/organizations/<org_id>/sso", data = "<data>")]
async fn put_sso(org_id: OrganizationId, data: Json<SsoSettings>, headers: Headers, conn: DbConn) -> JsonResult {
    require_admin(&org_id, &headers, &conn).await?;
    view(&org_id, &conn).await?;
    let data = data.into_inner();
    // Keykeeper: single sign-on is a company feature, which a family doesn't
    // have. Turning it off goes on.
    if data.enabled {
        crate::api::core::keykeeper_plan_limits::refuse_company_feature(&org_id, &conn).await?;
    }
    data.verification.confirm_change(&headers.user, &conn).await?;
    let Some(identifier) = normalize_identifier(&data.identifier) else {
        err!("The SSO identifier is 3 to 40 lowercase letters, digits, and hyphens, such as acme-dental.")
    };
    let Some(tenant_id) = normalize_guid(&data.tenant_id) else {
        err!(
            "The tenant ID is the Directory (tenant) ID on the app's Overview page in Entra, a GUID such as 72f988bf-86f1-41af-91ab-2d7cd011db47."
        )
    };
    if tenant_id == CONSUMER_TENANT {
        err!("That's the tenant for personal Microsoft accounts. Use your organization's own tenant ID.")
    }
    let Some(client_id) = normalize_guid(&data.client_id) else {
        err!("The client ID is the Application (client) ID on the app's Overview page in Entra, a GUID.")
    };
    let new_secret = data.client_secret.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if new_secret.is_some_and(|s| s.len() > 512 || s.chars().any(char::is_control)) {
        err!(
            "That doesn't look like a client secret. Copy its Value (not its Secret ID) from Certificates & secrets in Entra."
        )
    }
    if let Some(other) = SsoConfig::find_by_identifier(&identifier, &conn).await
        && other.org_uuid != org_id
    {
        err!("Another organization uses that SSO identifier. Choose another.")
    }

    // Settings that can't be read aren't new ones, which would skip the checks
    // below and lose the client secret.
    let old = SsoConfig::try_find(&org_id, &conn).await.map_err(crate::api::identity::try_again)?;
    let mut config = old.clone().unwrap_or_else(|| SsoConfig::new(org_id.clone(), &headers.user.email));
    let was_enabled = old.as_ref().is_some_and(|c| c.enabled);
    let required = policy_on(&org_id, OrgPolicyType::RequireSso, &conn).await?;
    if was_enabled && !data.enabled && required {
        err!("Turn off the Require single sign-on policy first, so members can still sign in.")
    }
    // A new tenant unlinks everyone (their links name the old tenant's
    // people), which the policy would turn into everyone linking again at
    // once: so not while it's on.
    if required && old.as_ref().is_some_and(|c| c.tenant_id != tenant_id) {
        err!(
            "Turn off the Require single sign-on policy before changing the tenant: a new tenant unlinks everyone, and each member links again at their next sign-in."
        )
    }
    if data.enabled && new_secret.is_none() && config.client_secret.is_none() {
        err!("Paste the app's client secret to turn on single sign-on.")
    }

    let mut changed = Vec::new();
    if old.as_ref().is_none_or(|c| c.identifier != identifier) {
        changed.push("identifier");
    }
    if old.as_ref().is_none_or(|c| c.tenant_id != tenant_id) {
        changed.push("tenant");
    }
    if old.as_ref().is_none_or(|c| c.client_id != client_id) {
        changed.push("app");
    }
    if new_secret.is_some() {
        changed.push("client secret");
    }

    if data.enabled {
        // Microsoft must know the tenant before anyone is sent there.
        entra::forget(&tenant_id);
        if let Err(e) = entra::provider(&tenant_id).await {
            err!(format!("Microsoft didn't recognize the tenant {tenant_id}: {e}. Check the tenant ID."))
        }
    }

    config.enabled = data.enabled;
    config.identifier = identifier;
    config.tenant_id = tenant_id;
    config.client_id = client_id;
    if let Some(s) = new_secret {
        config.client_secret = Some(match secret::seal(&org_id, s) {
            Ok(sealed) => sealed,
            Err(e) => err!(e),
        });
        config.secret_set_at = Some(Utc::now().naive_utc());
    }
    config.updated_by = headers.user.email.clone();
    config.save(&conn).await?;

    // Sessions that single sign-on started end when what vouched for them
    // goes, once the new settings are saved, so a sign-in that starts after
    // this can't go by the old ones and get a session that outlives them:
    // the old tenant's people lose their links, and turning it off ends
    // every linked person's sessions.
    let mut ended = Vec::new();
    if old.as_ref().is_some_and(|c| c.tenant_id != config.tenant_id) {
        // Links name the old tenant's people, who can't sign in here anymore.
        for l in SsoLink::find_by_org(&org_id, &conn).await {
            if l.tenant_id != config.tenant_id {
                SsoLink::delete(&org_id, &l.user_uuid, &conn).await?;
                ended.push(l.user_uuid);
            }
        }
    }
    if was_enabled && !data.enabled {
        ended.extend(SsoLink::find_by_org(&org_id, &conn).await.into_iter().map(|l| l.user_uuid));
    }
    end_sessions(&ended, &conn).await?;

    let (dt, ip) = (Some(headers.device.atype), headers.ip.ip);
    if data.enabled != was_enabled {
        let (event, audit) = if data.enabled {
            (EventType::OrganizationEnabledSso, "sso_turned_on")
        } else {
            (EventType::OrganizationDisabledSso, "sso_turned_off")
        };
        log_sso_event(event, &org_id, None, Some(&headers.user.uuid), None, dt, &ip, &conn).await;
        record_for_msp(&org_id, audit, None, &headers, &conn).await?;
    }
    if !changed.is_empty() {
        let detail = changed.join(", ");
        log_sso_event(
            EventType::KeykeeperSsoSettingsChanged,
            &org_id,
            None,
            Some(&headers.user.uuid),
            Some(detail.clone()),
            dt,
            &ip,
            &conn,
        )
        .await;
        record_for_msp(&org_id, "sso_settings_changed", Some(detail), &headers, &conn).await?;
    }
    Ok(Json(view(&org_id, &conn).await?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DomainData {
    domain: String,
}

#[post("/keykeeper/organizations/<org_id>/sso/domains", data = "<data>")]
async fn add_domain(org_id: OrganizationId, data: Json<DomainData>, headers: Headers, conn: DbConn) -> JsonResult {
    require_admin(&org_id, &headers, &conn).await?;
    view(&org_id, &conn).await?;
    // Keykeeper: not for a family (company features). Removing one goes on.
    crate::api::core::keykeeper_plan_limits::refuse_company_feature(&org_id, &conn).await?;
    let raw = data.into_inner().domain;
    let raw = raw.trim();
    let raw = raw.rsplit_once('@').map_or(raw, |(_, d)| d);
    let Some(domain) = normalize_domain(raw) else {
        err!("Enter a domain such as acmedental.com.")
    };
    let existing = SsoDomain::find_by_org(&org_id, &conn).await;
    if existing.iter().any(|d| d.domain == domain) {
        err!(format!("{domain} is already on the list."))
    }
    if existing.len() >= MAX_DOMAINS {
        err!(format!("An organization can verify up to {MAX_DOMAINS} domains."))
    }
    if SsoDomain::find_verified(&domain, &conn).await.is_some() {
        err!(format!("Another organization verified {domain}. A domain belongs to one organization."))
    }
    SsoDomain::new(org_id.clone(), domain.clone(), &headers.user.email).insert(&conn).await?;
    log_sso_event(
        EventType::OrganizationDomainAdded,
        &org_id,
        None,
        Some(&headers.user.uuid),
        Some(domain.clone()),
        Some(headers.device.atype),
        &headers.ip.ip,
        &conn,
    )
    .await;
    record_for_msp(&org_id, "sso_domain_added", Some(domain), &headers, &conn).await?;
    Ok(Json(view(&org_id, &conn).await?))
}

/// Looks for the domain's TXT record now. Found: the domain is verified,
/// unless another organization verified it first.
#[post("/keykeeper/organizations/<org_id>/sso/domains/<domain_id>/verify")]
async fn verify_domain(org_id: OrganizationId, domain_id: &str, headers: Headers, conn: DbConn) -> JsonResult {
    require_admin(&org_id, &headers, &conn).await?;
    view(&org_id, &conn).await?;
    // Keykeeper: not for a family (company features).
    crate::api::core::keykeeper_plan_limits::refuse_company_feature(&org_id, &conn).await?;
    let Some(d) = SsoDomain::find(domain_id, &org_id, &conn).await else {
        err_code!("Domain not found", Status::NotFound.code)
    };
    if d.verified_at.is_some() {
        return Ok(Json(view(&org_id, &conn).await?));
    }
    if SsoDomain::find_verified(&d.domain, &conn).await.is_some() {
        err!(format!("Another organization verified {} first. A domain belongs to one organization.", d.domain))
    }
    let records = match dns::txt_records(&d.domain).await {
        Ok(r) => r,
        Err(e) => {
            d.mark_checked(&conn).await?;
            err!(format!("Couldn't check {}: {e}. Try again in a few minutes.", d.domain))
        }
    };
    let (dt, ip) = (Some(headers.device.atype), headers.ip.ip);
    let found = dns::has_record(&records, &txt_value(&d.txt_token));
    if found {
        if !d.mark_verified(&conn).await {
            err!(format!("Another organization verified {} first. A domain belongs to one organization.", d.domain))
        }
        log_sso_event(
            EventType::OrganizationDomainVerified,
            &org_id,
            None,
            Some(&headers.user.uuid),
            Some(d.domain.clone()),
            dt,
            &ip,
            &conn,
        )
        .await;
        record_for_msp(&org_id, "sso_domain_verified", Some(d.domain.clone()), &headers, &conn).await?;
    } else {
        d.mark_checked(&conn).await?;
        log_sso_event(
            EventType::OrganizationDomainNotVerified,
            &org_id,
            None,
            Some(&headers.user.uuid),
            Some(d.domain.clone()),
            dt,
            &ip,
            &conn,
        )
        .await;
    }
    let mut answer = view(&org_id, &conn).await?;
    answer["check"] = json!({ "domain": d.domain, "found": found });
    Ok(Json(answer))
}

#[delete("/keykeeper/organizations/<org_id>/sso/domains/<domain_id>")]
async fn remove_domain(org_id: OrganizationId, domain_id: &str, headers: Headers, conn: DbConn) -> JsonResult {
    require_admin(&org_id, &headers, &conn).await?;
    view(&org_id, &conn).await?;
    let Some(d) = SsoDomain::find(domain_id, &org_id, &conn).await else {
        err_code!("Domain not found", Status::NotFound.code)
    };
    d.delete(&conn).await?;
    log_sso_event(
        EventType::OrganizationDomainRemoved,
        &org_id,
        None,
        Some(&headers.user.uuid),
        Some(d.domain.clone()),
        Some(headers.device.atype),
        &headers.ip.ip,
        &conn,
    )
    .await;
    record_for_msp(&org_id, "sso_domain_removed", Some(d.domain), &headers, &conn).await?;
    Ok(Json(view(&org_id, &conn).await?))
}

/// Unlinks an account: the next time its person signs in with the
/// organization's single sign-on, they're linked again under the rules (say,
/// to a new Entra account after theirs was recreated).
#[delete("/keykeeper/organizations/<org_id>/sso/links/<user_id>")]
async fn unlink(org_id: OrganizationId, user_id: UserId, headers: Headers, conn: DbConn) -> JsonResult {
    require_admin(&org_id, &headers, &conn).await?;
    view(&org_id, &conn).await?;
    let Some(link) = SsoLink::find_by_user(&org_id, &user_id, &conn).await else {
        err_code!("Link not found", Status::NotFound.code)
    };
    SsoLink::delete(&org_id, &user_id, &conn).await?;
    // Sessions it started end; they sign in again (and link again) from scratch.
    end_sessions(std::slice::from_ref(&user_id), &conn).await?;
    let member = Membership::find_by_user_and_org(&user_id, &org_id, &conn).await.map(|m| m.uuid);
    log_sso_event(
        EventType::OrganizationUserUnlinkedSso,
        &org_id,
        member.as_ref(),
        Some(&headers.user.uuid),
        Some(link.email.clone()),
        Some(headers.device.atype),
        &headers.ip.ip,
        &conn,
    )
    .await;
    if let Some(client) = MspClient::find_by_org(&org_id, &conn).await {
        let name = Organization::find_by_uuid(&org_id, &conn).await.map(|o| o.name).unwrap_or_default();
        Audit::by("sso_unlinked", &headers)
            .org(&org_id, &name)
            .target(&link.email)
            .record(&client.msp_uuid, &conn)
            .await?;
    }
    Ok(Json(view(&org_id, &conn).await?))
}

/// With "Require single sign-on" on, replaces the API keys of the members it
/// covers: an API key signs in without single sign-on (the CLI's
/// client_credentials, as upstream allows), so an admin can make the old
/// keys stop working. Members get a new key from their account settings,
/// after signing in with single sign-on.
#[post("/keykeeper/organizations/<org_id>/sso/rotate-api-keys")]
async fn rotate_api_keys(org_id: OrganizationId, headers: Headers, conn: DbConn) -> JsonResult {
    require_admin(&org_id, &headers, &conn).await?;
    view(&org_id, &conn).await?;
    if !policy_on(&org_id, OrgPolicyType::RequireSso, &conn).await? {
        err!("Turn on the Require single sign-on policy first.")
    }
    // Whom it covers is settled before any key is replaced.
    let mut covered = Vec::new();
    for m in Membership::find_by_org(&org_id, &conn).await {
        if m.status >= MembershipStatus::Accepted as i32 && !exempt_from_requirement(&m.user_uuid, &m, &conn).await? {
            covered.push(m);
        }
    }
    let mut replaced = 0;
    for m in covered {
        if let Some(mut user) = User::find_by_uuid(&m.user_uuid, &conn).await
            && user.api_key.is_some()
        {
            // Only that column (keykeeper_stale_saves).
            user.save_new_api_key(false, &conn).await?;
            replaced += 1;
        }
    }
    let detail = format!("{replaced} members' API keys replaced");
    log_sso_event(
        EventType::KeykeeperSsoSettingsChanged,
        &org_id,
        None,
        Some(&headers.user.uuid),
        Some(detail.clone()),
        Some(headers.device.atype),
        &headers.ip.ip,
        &conn,
    )
    .await;
    record_for_msp(&org_id, "sso_api_keys_replaced", Some(replaced.to_string()), &headers, &conn).await?;
    let mut answer = view(&org_id, &conn).await?;
    answer["apiKeysReplaced"] = json!(replaced);
    Ok(Json(answer))
}

// ---------------------------------------------------------------------------
// Linking an account (upstream's Link SSO), in four steps:
//
// 1. A session asks for a ticket (`link_ticket`): a signed-in session with
//    its master password or a one-time code, or a linking session, which a
//    password sign-in gets when single sign-on is required of someone who
//    isn't linked yet. The answer sets a cookie the ticket only works with.
// 2. The web vault starts a sign-in with the ticket as `user_identifier`
//    (`authorize`), from the same browser; Microsoft is asked to let the
//    person pick their account.
// 3. Microsoft's answer (`callback`) is held as a pending link, and the
//    browser goes back to the web vault with a one-time code.
// 4. The web vault shows which Microsoft account it is, and the session that
//    asked confirms it (`link_confirm`). Only then is the link made.

/// Who's asking to link: a signed-in session (a login token, never an API
/// key's), or a linking session. A linking session's token isn't a login
/// token, so no other request takes it.
pub enum LinkCaller {
    Session(Box<Headers>),
    Linking(SsoLinkSession, IpAddr),
}

impl LinkCaller {
    fn user_id(&self) -> &UserId {
        match self {
            Self::Session(h) => &h.user.uuid,
            Self::Linking(s, _) => &s.user_uuid,
        }
    }

    /// Which session this is, as tickets and pending links remember it.
    fn session_ref(&self) -> String {
        match self {
            Self::Session(h) => format!("device:{}", h.device.uuid),
            Self::Linking(s, _) => format!("link:{}", s.session_hash),
        }
    }

    fn ip(&self) -> &IpAddr {
        match self {
            Self::Session(h) => &h.ip.ip,
            Self::Linking(_, ip) => ip,
        }
    }
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for LinkCaller {
    type Error = &'static str;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let Some(token) = request.headers().get_one("Authorization").and_then(|a| a.strip_prefix("Bearer ")) else {
            return Outcome::Error((Status::Unauthorized, "No access token provided"));
        };
        if let Ok(claims) = crate::auth::decode_login(token) {
            // An API key's token (the CLI's client_credentials) proves no
            // master password, so it can't link anything.
            if !claims.scope.iter().any(|s| s == "offline_access") {
                return Outcome::Error((Status::Unauthorized, "An API key can't link single sign-on"));
            }
            return request.guard::<Headers>().await.map(|h| Self::Session(Box::new(h)));
        }
        let Outcome::Success(conn) = request.guard::<DbConn>().await else {
            return Outcome::Error((Status::ServiceUnavailable, "Error getting DB"));
        };
        let Outcome::Success(ip) = request.guard::<ClientIp>().await else {
            return Outcome::Error((Status::BadRequest, "Error getting Client IP"));
        };
        match SsoLinkSession::find(token, &conn).await {
            Some(session) => Outcome::Success(Self::Linking(session, ip.ip)),
            None => Outcome::Error((Status::Unauthorized, "This linking session expired. Sign in again.")),
        }
    }
}

const LINK_COOKIE: &str = "PB_SSO_LINK";

/// Step one: a ticket that names the account and the session, and a cookie it
/// works only with. A signed-in session proves its master password first (a
/// one-time code only for an account without one); a linking session already did, with its password and
/// two-step login, and its ticket works only for its organization. Five
/// minutes, once.
#[post("/accounts/sso/user-identifier", data = "<data>")]
async fn link_ticket(
    data: Json<PasswordOrOtpData>,
    caller: LinkCaller,
    cookies: &CookieJar<'_>,
    conn: DbConn,
) -> JsonResult {
    crate::ratelimit::check_limit_prelogin(caller.ip())?;
    let org = match &caller {
        LinkCaller::Session(h) => {
            // An account with a master password proves it: a one-time code
            // only proves the mailbox, which a stolen session's thief may
            // have too. Only an account without one uses a code.
            if !h.user.password_hash.is_empty() && (data.master_password_hash.is_none() || data.otp.is_some()) {
                err!("Enter your master password to link single sign-on.")
            }
            data.validate(&h.user, true, &conn).await?;
            None
        }
        LinkCaller::Linking(s, _) => Some(s.org_uuid.clone()),
    };
    let (ticket, binding, row) = SsoLinkTicket::generate(caller.user_id().clone(), org, caller.session_ref());
    row.insert(&conn).await?;
    cookies.add(
        Cookie::build((LINK_COOKIE, binding))
            .path(binding_cookie_path())
            .max_age(time::Duration::minutes(crate::db::models::SSO_LINK_TICKET_MINUTES))
            // Only from this site: the web vault starts the sign-in itself.
            .same_site(SameSite::Strict)
            .http_only(true)
            .secure(CONFIG.domain().starts_with("https://"))
            .build(),
    );
    Ok(Json(json!(ticket)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PendingLinkData {
    code: String,
}

/// A pending link, if it's this caller's: the same account and session.
fn pending_for<'a>(row: &'a SsoAuthRow, caller: &LinkCaller) -> Option<&'a SsoAuthRow> {
    let same_user = row.link_user_uuid.as_ref() == Some(caller.user_id());
    let same_session = row.link_session.as_deref().is_some_and(|s| ct_eq(s, caller.session_ref()));
    (same_user && same_session).then_some(row)
}

const LINK_EXPIRED: &str = "This request to link single sign-on expired, or was started somewhere else. Start again.";

/// Step four, first half: what the web vault shows before the person confirms:
/// which Microsoft account would be linked, to which PassBundle account, in
/// which organization, or why it didn't work.
#[post("/accounts/sso/link/pending", data = "<data>")]
async fn link_pending(data: Json<PendingLinkData>, caller: LinkCaller, conn: DbConn) -> JsonResult {
    crate::ratelimit::check_limit_prelogin(caller.ip())?;
    let row = SsoAuthRow::find_by_code(&data.code, &conn).await;
    let Some(row) = row.as_ref().and_then(|r| pending_for(r, &caller)) else {
        err!(LINK_EXPIRED)
    };
    let org = Organization::find_by_uuid(&row.org_uuid, &conn).await;
    let identifier = SsoConfig::find(&row.org_uuid, &conn).await.map(|c| c.identifier);
    let account = User::find_by_uuid(caller.user_id(), &conn).await.map(|u| u.email);
    let identity = row.identity.as_deref().and_then(|i| serde_json::from_str::<Identity>(i).ok());
    Ok(Json(json!({
        "organizationName": org.map(|o| o.name),
        "identifier": identifier,
        "accountEmail": account,
        "microsoftName": identity.as_ref().and_then(|i| i.name.clone()),
        "microsoftEmail": identity.as_ref().and_then(|i| i.email.clone()),
        "error": row.error,
    })))
}

/// Step four: the session that asked confirms the link, once. A linking
/// session ends here; the person then signs in with single sign-on.
#[post("/accounts/sso/link/confirm", data = "<data>")]
async fn link_confirm(data: Json<PendingLinkData>, caller: LinkCaller, conn: DbConn) -> JsonResult {
    crate::ratelimit::check_limit_prelogin(caller.ip())?;
    // Only the session that asked can take it, so another one can't use up
    // its code either.
    let Some(found) = SsoAuthRow::find_by_code(&data.code, &conn).await else {
        err!(LINK_EXPIRED)
    };
    if pending_for(&found, &caller).is_none() {
        err!(LINK_EXPIRED)
    }
    let Some(row) = SsoAuthRow::take_by_code(&data.code, &conn).await else {
        err!(LINK_EXPIRED)
    };
    if let Some(message) = row.error.clone() {
        err!(message)
    }
    let Some(identity) = row.identity.as_deref().and_then(|i| serde_json::from_str::<Identity>(i).ok()) else {
        err!(LINK_EXPIRED)
    };
    let Some(config) = SsoConfig::find(&row.org_uuid, &conn).await.filter(SsoConfig::ready) else {
        err!("Single sign-on is turned off for this organization.")
    };
    if config.tenant_id != identity.tenant_id {
        err!("This organization's single sign-on changed while you were linking. Start again.")
    }
    link_session(&row, &identity, caller.ip(), &conn).await?;
    if let LinkCaller::Linking(session, _) = &caller {
        session.delete(&conn).await?;
    }
    Ok(Json(json!({ "identifier": config.identifier })))
}

/// Upstream's Unlink SSO: someone unlinks their own account from an
/// organization's single sign-on. Its sessions end.
#[delete("/accounts/sso/<org_id>")]
async fn unlink_self(org_id: OrganizationId, headers: Headers, conn: DbConn) -> EmptyResult {
    let Some(link) = SsoLink::find_by_user(&org_id, &headers.user.uuid, &conn).await else {
        err_code!("Link not found", Status::NotFound.code)
    };
    SsoLink::delete(&org_id, &headers.user.uuid, &conn).await?;
    let member = Membership::find_by_user_and_org(&headers.user.uuid, &org_id, &conn).await.map(|m| m.uuid);
    log_sso_event(
        EventType::OrganizationUserUnlinkedSso,
        &org_id,
        member.as_ref(),
        Some(&headers.user.uuid),
        Some(link.email),
        Some(headers.device.atype),
        &headers.ip.ip,
        &conn,
    )
    .await;
    User::update_uuid_revision(&headers.user.uuid, &conn).await;
    // Other devices' sessions end; this one signs in again too.
    end_sessions(std::slice::from_ref(&headers.user.uuid), &conn).await
}

/// For the apps: the organization's SSO identifier, when its single sign-on
/// is on, and whether this account is linked to it. Upstream's apps offer
/// Link SSO, or Unlink SSO, from these.
pub async fn profile_fields(org_id: &OrganizationId, user_id: &UserId, conn: &DbConn) -> (Option<String>, bool) {
    match SsoConfig::find(org_id, conn).await.filter(SsoConfig::ready) {
        Some(config) => (Some(config.identifier), SsoLink::find_by_user(org_id, user_id, conn).await.is_some()),
        None => (None, false),
    }
}

// ---------------------------------------------------------------------------
// What the rest of the server asks.

/// The organizations that let someone find them by email: the one that
/// verified the email's domain, if its single sign-on is on. Answers
/// upstream's /organizations/domain/sso/verified, which the web vault's /sso
/// page asks before anything is typed.
pub async fn verified_for_email(email: &str, conn: &DbConn) -> Value {
    let mut data = Vec::new();
    if let Some(domain) = email_domain(email)
        && let Some(d) = SsoDomain::find_verified(&domain, conn).await
        && let Some(config) = SsoConfig::find(&d.org_uuid, conn).await.filter(SsoConfig::ready)
    {
        // Only the identifier, which is all the web vault uses: anyone can ask,
        // so the answer doesn't name the organization.
        data.push(json!({ "organizationIdentifier": config.identifier }));
    }
    json!({ "object": "list", "data": data, "continuationToken": null })
}

/// The organization an SSO identifier names, for upstream's first sign-in
/// (setting a master password, enrolling in account recovery).
pub async fn org_for_identifier(identifier: &str, conn: &DbConn) -> Option<Organization> {
    let config = SsoConfig::find_by_identifier(identifier, conn).await?;
    Organization::find_by_uuid(&config.org_uuid, conn).await
}

/// Whether someone is on an MSP's staff, or in any organization through an
/// MSP. Their account reaches every client they work in, so no client's
/// single sign-on signs them in. Fails closed: a database error counts as
/// staff (MspStaff::is_staff_anywhere).
async fn msp_person(user_id: &UserId, memberships: &[Membership], conn: &DbConn) -> bool {
    if MspStaff::is_staff_anywhere(user_id, conn).await {
        return true;
    }
    for m in memberships {
        if MspMembership::find_by_membership(&m.uuid, conn).await.is_some() {
            return true;
        }
    }
    false
}

/// Whether "Require single sign-on" leaves this membership alone: an owner,
/// a membership that came through an MSP, or staff of the MSP that manages
/// this organization. Decided per organization, so joining some other MSP's
/// staff (or making one) never gets anyone out of it. A database error is an
/// error, not "covered", which would end the session of someone who isn't.
async fn exempt_from_requirement(user_id: &UserId, member: &Membership, conn: &DbConn) -> ApiResult<bool> {
    if member.atype == MembershipType::Owner as i32 {
        return Ok(true);
    }
    if MspMembership::try_is_msp_membership(&member.uuid, conn).await? {
        return Ok(true);
    }
    match MspClient::try_find_by_org(&member.org_uuid, conn).await? {
        Some(client) => MspStaff::try_is_staff(&client.msp_uuid, user_id, conn).await,
        None => Ok(false),
    }
}

/// The organizations that require this person to sign in with their single
/// sign-on, with each one's SSO identifier: "Require single sign-on" is on,
/// its single sign-on is on, and they've joined it (accepted or confirmed)
/// and aren't exempt there. A database error is an error, here and in what
/// rests on it below: at a refresh, "required" would end a session it
/// shouldn't, and "not required" would let one go on that should end.
pub async fn required_orgs(user_id: &UserId, conn: &DbConn) -> ApiResult<Vec<(OrganizationId, String)>> {
    let mut required = Vec::new();
    for m in Membership::find_by_user(user_id, conn).await {
        if m.status < MembershipStatus::Accepted as i32 {
            continue;
        }
        if !policy_on(&m.org_uuid, OrgPolicyType::RequireSso, conn).await? {
            continue;
        }
        if exempt_from_requirement(user_id, &m, conn).await? {
            continue;
        }
        if let Some(config) = SsoConfig::try_find(&m.org_uuid, conn).await?.filter(SsoConfig::ready) {
            required.push((m.org_uuid, config.identifier));
        }
    }
    Ok(required)
}

/// The SSO identifier of an organization that requires this person to sign
/// in with its single sign-on, if one does (`required_orgs`). The password
/// login answers with it, and the apps take the person to that sign-in.
pub async fn required_identifier(user_id: &UserId, conn: &DbConn) -> ApiResult<Option<String>> {
    Ok(required_orgs(user_id, conn).await?.into_iter().next().map(|(_, identifier)| identifier))
}

/// What a password sign-in comes to for someone an organization requires to
/// sign in with its single sign-on.
pub enum PasswordRequirement {
    /// Linked to it: they sign in with single sign-on (its identifier).
    UseSso(String),
    /// Not linked yet: once their password and two-step login check out,
    /// a linking session for that organization, and nothing else
    /// (`start_linking`). Without this, the policy would lock them out: a
    /// password sends them to single sign-on, which needs a link, which
    /// needs a session.
    LinkFirst(OrganizationId, String),
}

/// Whether, and how, an organization's requirement applies to a password
/// sign-in that checked out (`required_orgs`).
pub async fn password_requirement(user_id: &UserId, conn: &DbConn) -> ApiResult<Option<PasswordRequirement>> {
    let required = required_orgs(user_id, conn).await?;
    for (org, identifier) in &required {
        if SsoLink::try_find_by_user(org, user_id, conn).await?.is_none() {
            return Ok(Some(PasswordRequirement::LinkFirst(org.clone(), identifier.clone())));
        }
    }
    Ok(required.into_iter().next().map(|(_, identifier)| PasswordRequirement::UseSso(identifier)))
}

/// A linking session for someone whose password and two-step login just
/// checked out: its token, which only the link endpoints take.
pub async fn start_linking(user_id: &UserId, org_id: &OrganizationId, conn: &DbConn) -> ApiResult<String> {
    let (token, row) = SsoLinkSession::generate(user_id.clone(), org_id.clone());
    row.insert(conn).await?;
    Ok(token)
}

/// Whether a session single sign-on started may go on: the account is still
/// linked in an organization whose single sign-on is on. Checked at every
/// refresh. A database error is an error, not a no, which would end it.
pub async fn sso_session_live(user_id: &UserId, conn: &DbConn) -> ApiResult<bool> {
    Ok(!live_sso_orgs(user_id, conn).await?.is_empty())
}

/// The organizations whose single sign-on still signs this account in: it's
/// linked there, and single sign-on is on with the same tenant. A session
/// single sign-on started came from one of them (two-step login for admins
/// counts it for these, keykeeper_two_step::may_refresh).
pub async fn live_sso_orgs(user_id: &UserId, conn: &DbConn) -> ApiResult<Vec<OrganizationId>> {
    let mut orgs = Vec::new();
    for link in SsoLink::find_all_by_user(user_id, conn).await? {
        let config = SsoConfig::try_find(&link.org_uuid, conn).await?;
        if config.is_some_and(|c| c.ready() && c.tenant_id == link.tenant_id) {
            orgs.push(link.org_uuid);
        }
    }
    Ok(orgs)
}

/// The checks for "Require single sign-on" and what it depends on, run
/// wherever a policy changes (upstream's put_policy and MSP defaults).
pub async fn check_policy(org_id: &OrganizationId, policy: OrgPolicyType, enabled: bool, conn: &DbConn) -> EmptyResult {
    match policy {
        OrgPolicyType::RequireSso if enabled => {
            if !SsoConfig::try_find(org_id, conn).await?.is_some_and(|c| c.ready()) {
                err!("Turn on single sign-on (Settings, Single sign-on) before requiring it.")
            }
            if !policy_on(org_id, OrgPolicyType::SingleOrg, conn).await? {
                err!("Turn on the Single organization policy before requiring single sign-on.")
            }
        }
        OrgPolicyType::SingleOrg if !enabled && policy_on(org_id, OrgPolicyType::RequireSso, conn).await? => {
            err!("Turn off Require single sign-on before turning off Single organization.")
        }
        _ => {}
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Signing in (called from api/identity.rs).

/// Before leaving for Microsoft, the web vault checks the identifier.
pub async fn prevalidate(identifier: Option<&str>, ip: &IpAddr, conn: &DbConn) -> JsonResult {
    crate::ratelimit::check_limit_prelogin(ip)?;
    match identifier {
        Some(id) if SsoConfig::find_by_identifier(id, conn).await.is_some_and(|c| c.ready()) => {
            // The apps pass this back to authorize, which doesn't need it.
            Ok(Json(json!({ "token": "" })))
        }
        _ => err!("No organization uses that SSO identifier, or its single sign-on is turned off."),
    }
}

/// What the app sent to /identity/connect/authorize.
#[derive(Clone)]
pub struct Authorize {
    pub client_id: String,
    pub redirect_uri: String,
    pub state: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub domain_hint: Option<String>,
    /// Upstream's Link SSO: a session's link ticket
    /// (`/api/accounts/sso/user-identifier`).
    pub user_identifier: Option<String>,
}

const BINDING_COOKIE: &str = "PB_SSO_BINDING";

fn binding_cookie_path() -> String {
    format!("{}/identity/connect/", CONFIG.domain_path())
}

/// A PKCE challenge as the apps make it: base64url of a SHA-256.
fn looks_like_challenge(challenge: &str) -> bool {
    challenge.len() == 43 && challenge.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// What /identity/connect/authorize answers: the way to the organization's
/// tenant, or, for the native apps, a page that asks first (`ask_app`).
#[derive(Responder)]
pub enum AuthorizeAnswer {
    Redirect(Box<Redirect>),
    Confirm(RawHtml<String>),
}

/// Starts a sign-in: checks what the app sent, remembers it, and sends the
/// browser to the organization's tenant; for the native apps (the
/// command-line tool, and PassBundle's desktop and phone apps), first to a
/// page of this server's that asks (`ask_app`).
pub async fn authorize(
    a: Authorize,
    cookies: &CookieJar<'_>,
    ip: &IpAddr,
    conn: &DbConn,
) -> ApiResult<AuthorizeAnswer> {
    // Each start keeps a row for ten minutes, so starts are limited per
    // address, with the allowance pre-login gets.
    crate::ratelimit::check_limit_prelogin(ip)?;
    SsoAuthRow::purge_expired(conn).await;
    if let Err(refused) = redirect_allowed(&a.client_id, &a.redirect_uri) {
        err!(refused)
    }
    if a.code_challenge_method != "S256" || !looks_like_challenge(&a.code_challenge) {
        err!("Unsupported code challenge")
    }
    if a.state.is_empty() || a.state.len() > 1024 {
        err!("Unsupported state")
    }
    // The web vault puts the identifier in domain_hint and at the end of its state.
    let identifier = a
        .domain_hint
        .clone()
        .filter(|h| !h.is_empty())
        .or_else(|| a.state.rsplit_once("_identifier=").map(|(_, id)| id.to_owned()))
        .unwrap_or_default();
    let Some(config) = SsoConfig::find_by_identifier(&identifier, conn).await.filter(SsoConfig::ready) else {
        err!("No organization uses that SSO identifier, or its single sign-on is turned off.")
    };
    // Linking: the ticket names the account and the session, once, and only
    // from the browser it was issued to (its cookie).
    let link = match a.user_identifier.as_deref().filter(|t| !t.is_empty()) {
        Some(ticket) => {
            let binding = cookies.get(LINK_COOKIE).map(|c| c.value().to_owned());
            cookies.remove(Cookie::build(LINK_COOKIE).path(binding_cookie_path()).build());
            match SsoLinkTicket::take(ticket, binding.as_deref(), conn).await {
                Some(used)
                    if a.client_id == "web" && used.org_uuid.as_ref().is_none_or(|org| org == &config.org_uuid) =>
                {
                    Some(used)
                }
                _ => err!(
                    "This request to link single sign-on expired, or was started in another browser. Start again from this one."
                ),
            }
        }
        None => None,
    };
    if native_app(&a.client_id) {
        return Ok(AuthorizeAnswer::Confirm(ask_app(a, &config, cookies, conn).await?));
    }
    let link = link.map(|l| (l.user_uuid, l.session_ref));
    let url = start_sign_in(a, &config, link, cookies, conn).await?;
    Ok(AuthorizeAnswer::Redirect(Box::new(Redirect::temporary(url))))
}

/// Sends the browser to the organization's tenant: remembers the app's
/// request, makes this server's own state, nonce, and PKCE verifier, and sets
/// the cookie that ties Microsoft's answer to this browser. For linking,
/// `link` is the account and the session that asked. The address to go to.
async fn start_sign_in(
    a: Authorize,
    config: &SsoConfig,
    link: Option<(UserId, String)>,
    cookies: &CookieJar<'_>,
    conn: &DbConn,
) -> ApiResult<String> {
    let provider = match entra::provider(&config.tenant_id).await {
        Ok(p) => p,
        Err(e) => err!(format!("Microsoft sign-in isn't available for this organization right now: {e}.")),
    };

    let (state, nonce, verifier, binding) = (sso_random(), sso_random(), sso_random(), sso_random());
    SsoAuthRow {
        state_hash: sso_hash(&state),
        org_uuid: config.org_uuid.clone(),
        client_id: a.client_id,
        redirect_uri: a.redirect_uri,
        client_state: a.state,
        client_challenge: a.code_challenge,
        nonce: nonce.clone(),
        code_verifier: verifier.clone(),
        binding_hash: sso_hash(&binding),
        code_hash: None,
        link_user_uuid: link.as_ref().map(|(user, _)| user.clone()),
        link_session: link.as_ref().map(|(_, session)| session.clone()),
        identity: None,
        error: None,
        created_at: Utc::now().naive_utc(),
        returned_at: None,
    }
    .insert(conn)
    .await?;

    let Ok(mut url) = url::Url::parse_with_params(
        &provider.authorization_endpoint,
        &[
            ("client_id", config.client_id.as_str()),
            ("response_type", "code"),
            ("redirect_uri", &callback_uri()),
            ("response_mode", "query"),
            ("scope", SCOPES),
            ("state", &state),
            ("nonce", &nonce),
            ("code_challenge", &pkce_challenge(&verifier)),
            ("code_challenge_method", "S256"),
        ],
    ) else {
        err!("The tenant's sign-in address isn't a URL")
    };
    if link.is_some() {
        // Linking: the person picks the Microsoft account, rather than the
        // browser using whichever one is signed in.
        url.query_pairs_mut().append_pair("prompt", "select_account");
    }

    cookies.add(
        Cookie::build((BINDING_COOKIE, binding))
            .path(binding_cookie_path())
            .max_age(time::Duration::minutes(crate::db::models::SSO_AUTH_MINUTES))
            // Lax: Microsoft's answer is a top-level navigation from another site.
            .same_site(SameSite::Lax)
            .http_only(true)
            // From the server's own address, never a request header.
            .secure(CONFIG.domain().starts_with("https://"))
            .build(),
    );
    Ok(String::from(url))
}

// ---------------------------------------------------------------------------
// The native apps' sign-ins ask first: the command-line tool's, and
// PassBundle's desktop and phone apps'. Their answer goes to a listener on
// the computer (`http://localhost:<port>` for the tool,
// `http://127.0.0.1:<port>/sso` for the desktop app) or to a private-use
// scheme on the phone (`com.passbundle.app:`), where anything else listening
// on that port (another person's program, on a shared computer), or another
// app that claims the scheme, could take it. So a link alone, which anyone
// can send, must never get as far as Microsoft, which may sign someone in
// without asking (RFC 8252, 8.6): authorize answers with a page of this
// server's that says what the sign-in is for, and only a same-origin POST
// from that page (its one-time token, and a SameSite=Strict cookie that no
// other site's page can make a browser send) goes on. See DESIGN.md, "Sign in
// with Microsoft Entra ID", "In the desktop and phone apps" and "Threat
// model".

const APP_CONFIRM_COOKIE: &str = "PB_SSO_APP_CONFIRM";
/// How long the page's question stands, as a sign-in's state does.
const APP_CONFIRM_TTL: Duration = Duration::from_mins(10);
/// At most this many waiting questions; a start beyond them is refused.
const APP_CONFIRM_MAX: usize = 10_000;

/// A question the page asks, by its token's hash: what the app sent, and the
/// hash of the cookie the page's browser got with it.
struct AppConfirmation {
    authorize: Authorize,
    org_uuid: OrganizationId,
    cookie_hash: String,
    expires: Instant,
}

/// The waiting questions, in this server's memory only: one is good for ten
/// minutes, once, from the browser it was asked in. A restart forgets them,
/// and the person starts the sign-in again.
#[derive(Default)]
struct AppConfirmations {
    entries: DashMap<String, AppConfirmation>,
}

impl AppConfirmations {
    fn remember(&self, token_hash: String, confirmation: AppConfirmation, now: Instant) -> bool {
        self.entries.retain(|_, c| c.expires > now);
        if self.entries.len() >= APP_CONFIRM_MAX {
            return false;
        }
        self.entries.insert(token_hash, confirmation);
        true
    }

    /// The question for this token, once, if it hasn't expired and the cookie
    /// is the one its browser got.
    fn take(&self, token_hash: &str, cookie: Option<&str>, now: Instant) -> Option<AppConfirmation> {
        let (_, confirmation) = self.entries.remove(token_hash)?;
        let cookie_matches = cookie.is_some_and(|c| ct_eq(sso_hash(c), &confirmation.cookie_hash));
        (confirmation.expires > now && cookie_matches).then_some(confirmation)
    }
}

static APP_CONFIRMATIONS: LazyLock<AppConfirmations> = LazyLock::new(AppConfirmations::default);

/// Text for an HTML page.
fn html_escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

/// What the page says, by app: its title and heading, then its paragraphs,
/// in HTML, with what came from elsewhere (the organization's name, the
/// listener's address) escaped.
fn confirm_words(client_id: &str, organization: &str, listener: &str) -> (&'static str, &'static str, String) {
    let organization = html_escape(organization);
    let listener = html_escape(listener);
    match client_id {
        "cli" => (
            "Sign in to the command-line tool",
            "Sign in to the PassBundle command-line tool?",
            format!(
                "<p>This signs in the <code>passbundle</code> command on the computer this browser runs on, with {organization}'s single sign-on, and hands the sign-in to the program listening at <code>{listener}</code>.</p>\n<p>Go on only if you just ran <code>passbundle login --sso</code> yourself. If a link someone sent you opened this page, close it.</p>"
            ),
        ),
        "mobile" => (
            "Sign in to the PassBundle app",
            "Sign in to the PassBundle app?",
            format!(
                "<p>This signs in the PassBundle app on this phone or tablet, with {organization}'s single sign-on.</p>\n<p>Go on only if you just chose Use single sign-on in the PassBundle app yourself. If a link someone sent you opened this page, close it.</p>"
            ),
        ),
        _ => (
            "Sign in to the PassBundle app",
            "Sign in to the PassBundle app?",
            format!(
                "<p>This signs in the PassBundle app on the computer this browser runs on, with {organization}'s single sign-on, and hands the sign-in to the program listening at <code>{listener}</code>.</p>\n<p>Go on only if you just chose Use single sign-on in the PassBundle app yourself. If a link someone sent you opened this page, close it.</p>"
            ),
        ),
    }
}

/// The page that asks: which app, which organization, for a computer which
/// listener, and to go on only for a sign-in the person just started
/// themselves.
fn confirm_page(client_id: &str, organization: &str, listener: &str, token: &str) -> String {
    let (title, heading, words) = confirm_words(client_id, organization, listener);
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>body{{font-family:system-ui,sans-serif;max-width:36rem;margin:3rem auto;padding:0 1rem;line-height:1.5}}button{{font:inherit;padding:.5rem 1rem}}</style>
</head>
<body>
<main>
<h1>{heading}</h1>
{words}
<form method="post" action="{action}">
<input type="hidden" name="token" value="{token}">
<button type="submit">Continue to Microsoft</button>
</form>
</main>
</body>
</html>
"#,
        action = html_escape(&format!("{}/identity/connect/authorize/confirm", CONFIG.domain())),
        token = html_escape(token),
    )
}

/// The command-line tool's listeners, as upstream's tool asks for them.
const CLI_LISTENER_PORTS: std::ops::RangeInclusive<u16> = 8065..=8070;

/// What the page's policy adds to `form-action`, by path: the page's Continue
/// posts to this server, which sends the browser on to the tenant's sign-in,
/// back here, and on to the app, and browsers hold every step of that to the
/// policy of the page the form was on. So the native apps' page (authorize's
/// answer) names the sign-in's host, the command-line tool's listeners, the
/// desktop app's (`http://127.0.0.1` on any port: the OS picks it), and the
/// phones' scheme; no other page does.
pub fn form_action_sources(path: &str) -> String {
    if !path.ends_with("/identity/connect/authorize") {
        return String::new();
    }
    let authority = url::Url::parse(CONFIG.sso_entra_authority().trim_end_matches('/'))
        .map(|a| format!(" {}", a.origin().ascii_serialization()))
        .unwrap_or_default();
    let listeners: Vec<String> = CLI_LISTENER_PORTS.map(|port| format!("http://localhost:{port}")).collect();
    let phones = PHONE_REDIRECT.split_once(':').map(|(scheme, _)| scheme).unwrap_or_default();
    format!("{authority} {} http://127.0.0.1:* {phones}:", listeners.join(" "))
}

/// For the native apps: remembers the app's request, and answers with the
/// page that asks, with a cookie only this server's own pages make a browser
/// send.
async fn ask_app(
    a: Authorize,
    config: &SsoConfig,
    cookies: &CookieJar<'_>,
    conn: &DbConn,
) -> ApiResult<RawHtml<String>> {
    let organization = Organization::find_by_uuid(&config.org_uuid, conn).await.map(|o| o.name).unwrap_or_default();
    let (token, cookie) = (sso_random(), sso_random());
    let (client_id, listener) = (a.client_id.clone(), a.redirect_uri.clone());
    let confirmation = AppConfirmation {
        authorize: a,
        org_uuid: config.org_uuid.clone(),
        cookie_hash: sso_hash(&cookie),
        expires: Instant::now() + APP_CONFIRM_TTL,
    };
    if !APP_CONFIRMATIONS.remember(sso_hash(&token), confirmation, Instant::now()) {
        err!("Too many sign-ins are waiting. Try again in a few minutes.")
    }
    cookies.add(
        Cookie::build((APP_CONFIRM_COOKIE, cookie))
            .path(binding_cookie_path())
            .max_age(time::Duration::minutes(10))
            // Strict: a page of another site can't make the browser send it.
            .same_site(SameSite::Strict)
            .http_only(true)
            .secure(CONFIG.domain().starts_with("https://"))
            .build(),
    );
    Ok(RawHtml(confirm_page(&client_id, &organization, &listener, &token)))
}

/// Where a request came from, as the browser says: its `Origin`, and its
/// `Sec-Fetch-Site` if it sends one.
pub struct RequestOrigin {
    origin: Option<String>,
    fetch_site: Option<String>,
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for RequestOrigin {
    type Error = ();

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let headers = request.headers();
        Outcome::Success(Self {
            origin: headers.get_one("Origin").map(str::to_owned),
            fetch_site: headers.get_one("Sec-Fetch-Site").map(str::to_owned),
        })
    }
}

impl RequestOrigin {
    /// From this server's own page: the same origin, and no browser saying otherwise.
    fn same_origin(&self) -> bool {
        self.origin.as_deref() == Some(CONFIG.domain_origin().as_str())
            && self.fetch_site.as_deref().is_none_or(|s| s == "same-origin")
    }
}

/// The page's Continue: the question's token, from the page itself, in the
/// browser it was asked in, once. Then on to the tenant, as for any app.
pub async fn confirm_app(
    token: &str,
    from: RequestOrigin,
    cookies: &CookieJar<'_>,
    ip: &IpAddr,
    conn: &DbConn,
) -> ApiResult<Redirect> {
    crate::ratelimit::check_limit_prelogin(ip)?;
    let cookie = cookies.get(APP_CONFIRM_COOKIE).map(|c| c.value().to_owned());
    cookies.remove(Cookie::build(APP_CONFIRM_COOKIE).path(binding_cookie_path()).build());
    if !from.same_origin() {
        err!("Continue from the sign-in page itself.")
    }
    let Some(confirmation) = APP_CONFIRMATIONS.take(&sso_hash(token), cookie.as_deref(), Instant::now()) else {
        err!(
            "This sign-in expired, was already used, or was started in another browser. Start it again from PassBundle (for the command-line tool, run passbundle login --sso again)."
        )
    };
    let Some(config) = SsoConfig::find(&confirmation.org_uuid, conn).await.filter(SsoConfig::ready) else {
        err!("No organization uses that SSO identifier, or its single sign-on is turned off.")
    };
    let url = start_sign_in(confirmation.authorize, &config, None, cookies, conn).await?;
    // 303: the browser goes there with a GET, not this POST again.
    Ok(Redirect::to(url))
}

/// Redeems Microsoft's code and checks the ID token it returns.
/// Redeems Microsoft's code and checks the ID token it returns, or says why
/// not: a fixed reason code (each ID token check has its own, so a code
/// Microsoft refused can't merge with a bad signature) and a few words.
async fn exchange(row: &SsoAuthRow, code: &str, conn: &DbConn) -> Result<Identity, (&'static str, String)> {
    // The settings are read again: they may have changed since the sign-in started.
    let Some(config) = SsoConfig::find(&row.org_uuid, conn).await.filter(SsoConfig::ready) else {
        return Err(("sso_turned_off", "Single sign-on was turned off for this organization.".to_owned()));
    };
    let client_secret = secret::open(&row.org_uuid, config.client_secret.as_deref().unwrap_or_default())
        .map_err(|e| ("client_secret_unreadable", e))?;
    let provider = entra::provider(&config.tenant_id).await.map_err(|e| ("discovery_failed", e))?;
    let id_token = entra::redeem(
        &provider,
        &entra::Redeem {
            client_id: &config.client_id,
            client_secret: &client_secret,
            code,
            code_verifier: &row.code_verifier,
            redirect_uri: &callback_uri(),
        },
    )
    .await
    .map_err(|e| ("code_redeem_failed", e))?;
    let expected = Expected {
        issuer: &provider.issuer,
        tenant_id: &config.tenant_id,
        client_id: &config.client_id,
        nonce: &row.nonce,
        now: Utc::now().timestamp(),
    };
    let keys = entra::keys(&config.tenant_id, &provider, false).await.map_err(|e| ("keys_unavailable", e))?;
    let checked = match token::validate(&id_token, &keys, &expected) {
        // Microsoft rolled its keys: fetch them again, once.
        Err(token::Refusal::UnknownKey) => {
            let keys = entra::keys(&config.tenant_id, &provider, true).await.map_err(|e| ("keys_unavailable", e))?;
            token::validate(&id_token, &keys, &expected)
        }
        other => other,
    };
    checked.map_err(|r| (r.code(), r.detail().to_owned()))
}

/// Microsoft's answer (/identity/connect/oidc-signin): taken once, from the
/// browser that started the sign-in. Whatever it comes to, the app gets a
/// one-time code of this server's own, and learns the outcome when it
/// redeems it, so the person sees what went wrong.
pub async fn callback(
    state: &str,
    code: Option<&str>,
    error: Option<(&str, Option<&str>)>,
    cookies: &CookieJar<'_>,
    ip: &IpAddr,
    conn: &DbConn,
) -> ApiResult<Redirect> {
    const START_AGAIN: &str = "This sign-in expired or was already used. Go back to PassBundle and sign in again.";
    let Some(row) = SsoAuthRow::find_waiting(state, conn).await else {
        err!(START_AGAIN)
    };
    // Taken now, whatever happens next: a state never works twice.
    if !row.take(conn).await {
        err!(START_AGAIN)
    }
    let binding = cookies.get(BINDING_COOKIE).map(|c| c.value().to_owned());
    cookies.remove(Cookie::build(BINDING_COOKIE).path(binding_cookie_path()).build());
    if !binding.is_some_and(|b| ct_eq(sso_hash(&b), &row.binding_hash)) {
        log_refusal(
            &row.org_uuid,
            None,
            None,
            "another_browser",
            "Microsoft's answer reached a browser that didn't start the sign-in".to_owned(),
            ip,
            conn,
        )
        .await;
        err!("This sign-in was started in another browser. Sign in again from this one.")
    }

    // Who it is, or what the person is told, a reason code, and a few words
    // of this server's own for the event log. Anything the browser brought
    // (Microsoft's error and its description) can be made up by whoever
    // started the sign-in, so the log keeps only an error code that fits
    // OAuth's grammar, and never the description.
    let outcome: Result<Identity, (String, &'static str, String)> = match (error, code) {
        (Some((error, description)), _) => {
            let error = oauth_error_code(error);
            let description = description.and_then(oauth_error_description).unwrap_or_default();
            Err((
                format!("Microsoft didn't sign you in ({error}). {description}").trim().to_owned(),
                "microsoft_refused",
                format!("Microsoft refused, as the browser reported it: {error}"),
            ))
        }
        (None, Some(code)) => exchange(&row, code, conn).await.map_err(|(reason, detail)| {
            (
                format!(
                    "Microsoft's sign-in for this organization didn't check out ({detail}). Ask your administrator to check its single sign-on settings."
                ),
                reason,
                detail,
            )
        }),
        (None, None) => Err((
            "Microsoft's answer had no code.".to_owned(),
            "no_code",
            "Microsoft's answer had no code".to_owned(),
        )),
    };
    let our_code = sso_random();
    let (identity, error) = match outcome {
        Ok(identity) => (Some(serde_json::to_string(&identity)?), None),
        Err((message, reason, detail)) => {
            log_refusal(&row.org_uuid, None, row.link_user_uuid.as_ref(), reason, detail, ip, conn).await;
            (None, Some(message))
        }
    };
    row.finish(&our_code, identity, error, conn).await?;
    // Linking: the link waits for the session that asked to confirm it, on
    // the web vault's linking page.
    if row.link_user_uuid.is_some() {
        return Ok(Redirect::temporary(format!("{}/#/sso-link?code={our_code}", CONFIG.domain())));
    }
    let Ok(mut url) = url::Url::parse(&row.redirect_uri) else {
        err!("Unsupported redirect URI")
    };
    url.query_pairs_mut().append_pair("code", &our_code).append_pair("state", &row.client_state);
    Ok(Redirect::temporary(String::from(url)))
}

/// Microsoft's `error`, if it looks like an OAuth error code (lowercase
/// letters, digits, and underscores, as RFC 6749's are, at most 64);
/// otherwise a fixed word, since the browser brought it.
fn oauth_error_code(error: &str) -> &str {
    let fits = (1..=64).contains(&error.len())
        && error.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if fits {
        error
    } else {
        "unrecognized_error"
    }
}

/// Microsoft's `error_description`, for the person only, if it fits OAuth's
/// grammar for one (RFC 6749, 5.2: printable ASCII without quotes or
/// backslashes) and isn't long.
fn oauth_error_description(description: &str) -> Option<String> {
    let fits =
        description.len() <= 500 && description.bytes().all(|b| matches!(b, 0x20..=0x21 | 0x23..=0x5B | 0x5D..=0x7E));
    fits.then(|| description.to_owned())
}

/// Links the account whose session asked to the Microsoft account that
/// signed in (upstream's Link SSO), once that session confirmed it, under the
/// rules in link.rs, then tells the account by email and logs it.
async fn link_session(row: &SsoAuthRow, identity: &Identity, ip: &IpAddr, conn: &DbConn) -> EmptyResult {
    let (Some(user_id), Some(org)) =
        (row.link_user_uuid.as_ref(), Organization::find_by_uuid(&row.org_uuid, conn).await)
    else {
        err!("This request to link single sign-on expired. Choose Link SSO again.")
    };
    let Some(user) = User::find_by_uuid(user_id, conn).await else {
        err!("This account no longer exists.")
    };
    let account = candidate(user, &org.uuid, identity, conn).await;
    let facts = link::SessionFacts {
        microsoft_account_linked_to: SsoLink::find(&org.uuid, &identity.tenant_id, &identity.object_id, conn)
            .await
            .map(|l| l.user_uuid),
        account,
    };
    let member = facts.account.membership.as_ref().map(|(id, _)| id.clone());
    match link::decide_session(&facts) {
        Decision::SignIn(_) => Ok(()),
        Decision::Link(user_id) => {
            let Some(user) = User::find_by_uuid(&user_id, conn).await else {
                err!("This account no longer exists.")
            };
            make_link(&org, identity, &user, member.as_ref(), None, ip, conn).await
        }
        Decision::Refuse(refusal) => {
            log_refusal(&org.uuid, member.as_ref(), Some(user_id), refusal.code(), refusal.detail(), ip, conn).await;
            err!(refusal.message(&org.name))
        }
    }
}

/// Makes a link and says so: the organization's event log (the person's
/// first single sign-on), and an email to the account, so a link nobody
/// expected is seen.
async fn make_link(
    org: &Organization,
    identity: &Identity,
    user: &User,
    member: Option<&MembershipId>,
    device_type: Option<i32>,
    ip: &IpAddr,
    conn: &DbConn,
) -> EmptyResult {
    let link = SsoLink::new(
        org.uuid.clone(),
        identity.tenant_id.clone(),
        identity.object_id.clone(),
        user.uuid.clone(),
        identity.email.clone().unwrap_or_else(|| user.email.clone()),
    );
    if !link.insert(conn).await {
        err!("This account or Microsoft account was just linked to another. Ask your administrator.")
    }
    // The apps learn of the link (Link SSO becomes Unlink SSO) at their next sync.
    User::update_uuid_revision(&user.uuid, conn).await;
    log_sso_event(
        EventType::OrganizationUserFirstSsoLogin,
        &org.uuid,
        member,
        Some(&user.uuid),
        identity.email.clone(),
        device_type,
        ip,
        conn,
    )
    .await;
    if CONFIG.mail_enabled()
        && let Err(e) = mail::send_sso_linked(&user.email, &org.name, identity.email.as_deref()).await
    {
        error!("Error sending the single sign-on link email: {e:#?}");
    }
    Ok(())
}

/// What the decision needs to know about one account.
async fn candidate(user: User, org_id: &OrganizationId, identity: &Identity, conn: &DbConn) -> Candidate {
    let memberships = Membership::find_any_state_by_user(&user.uuid, conn).await;
    let here = memberships.iter().find(|m| &m.org_uuid == org_id).map(|m| (m.uuid.clone(), m.status));
    let other_orgs = memberships.iter().filter(|m| &m.org_uuid != org_id).count();
    let msp_staff = msp_person(&user.uuid, &memberships, conn).await;
    let domain_verified = match email_domain(&user.email) {
        Some(domain) => SsoDomain::is_verified_for(org_id, &domain, conn).await,
        None => false,
    };
    let linked_elsewhere = SsoLink::find_by_user(org_id, &user.uuid, conn)
        .await
        .is_some_and(|l| l.tenant_id != identity.tenant_id || l.object_id != identity.object_id);
    Candidate {
        user_id: user.uuid.clone(),
        email: user.email.clone(),
        enabled: user.enabled,
        msp_staff,
        has_keys: user.private_key.is_some(),
        membership: here,
        other_orgs,
        domain_verified,
        linked_elsewhere,
    }
}

async fn load_facts(org_id: &OrganizationId, identity: &Identity, conn: &DbConn) -> Facts {
    let linked = match SsoLink::find(org_id, &identity.tenant_id, &identity.object_id, conn).await {
        Some(l) => match User::find_by_uuid(&l.user_uuid, conn).await {
            Some(user) => Some(candidate(user, org_id, identity, conn).await),
            None => None,
        },
        None => None,
    };
    let email_domain_verified = match identity.email.as_deref().and_then(email_domain) {
        Some(domain) => SsoDomain::is_verified_for(org_id, &domain, conn).await,
        None => false,
    };
    let by_email = match (&linked, identity.email.as_deref()) {
        (None, Some(email)) => match User::find_by_mail(email, conn).await {
            Some(user) => Some(candidate(user, org_id, identity, conn).await),
            None => None,
        },
        _ => None,
    };
    Facts {
        linked,
        email: identity.email.clone(),
        email_edov: identity.email_edov,
        guest: identity.guest,
        email_domain_verified,
        by_email,
    }
}

/// A sign-in the app redeemed: who it is, and whether to link them.
pub struct SsoLogin {
    row: SsoAuthRow,
    identity: Identity,
    org_id: OrganizationId,
    new_link: bool,
    member: Option<MembershipId>,
}

impl SsoLogin {
    /// The organization whose single sign-on this is.
    pub fn org_id(&self) -> &OrganizationId {
        &self.org_id
    }

    /// Whether this sign-in counts for two-step login for admins: the
    /// tenant's own MFA (Conditional Access) is what covers it, so not when
    /// the ID token says it had none (`amr` without "mfa").
    pub fn counts_for_two_step(&self) -> bool {
        !self.identity.without_mfa
    }
}

/// The app redeems the code this server gave it (grant type
/// authorization_code at /identity/connect/token): from the same client, to
/// the same redirect URI, with the PKCE verifier for the challenge it started
/// with. Then link.rs decides which account it is. The code works again only
/// for the two-step login that may follow; `use_code` ends it.
pub async fn redeem_code(
    code: &str,
    verifier: &str,
    client_id: Option<&str>,
    redirect_uri: Option<&str>,
    ip: &IpAddr,
    conn: &DbConn,
) -> ApiResult<(SsoLogin, User)> {
    let Some(row) = SsoAuthRow::find_by_code(code, conn).await else {
        err!("This sign-in expired or was already used. Sign in again.")
    };
    // A link's code is only ever confirmed by the session that asked
    // (link_confirm), never redeemed as a sign-in.
    if row.link_user_uuid.is_some() {
        err!("This sign-in expired or was already used. Sign in again.")
    }
    if client_id != Some(row.client_id.as_str())
        || redirect_uri != Some(row.redirect_uri.as_str())
        || !ct_eq(pkce_challenge(verifier), &row.client_challenge)
    {
        row.delete(conn).await?;
        err!("This sign-in didn't come from the app that started it. Sign in again.")
    }
    if let Some(message) = row.error.clone() {
        row.delete(conn).await?;
        err!(message)
    }
    let Some(identity) = row.identity.as_deref().and_then(|i| serde_json::from_str::<Identity>(i).ok()) else {
        row.delete(conn).await?;
        err!("This sign-in didn't finish. Sign in again.")
    };
    let config = SsoConfig::find(&row.org_uuid, conn).await.filter(SsoConfig::ready);
    let (Some(config), Some(org)) = (config, Organization::find_by_uuid(&row.org_uuid, conn).await) else {
        row.delete(conn).await?;
        err!("Single sign-on is turned off for this organization.")
    };
    if config.tenant_id != identity.tenant_id {
        row.delete(conn).await?;
        err!("This organization's single sign-on changed during the sign-in. Sign in again.")
    }

    let facts = load_facts(&org.uuid, &identity, conn).await;
    let (user_id, new_link) = match link::decide(&facts) {
        Decision::SignIn(user_id) => (user_id, false),
        Decision::Link(user_id) => (user_id, true),
        Decision::Refuse(refusal) => {
            let who = facts.linked.as_ref().or(facts.by_email.as_ref());
            let member = who.and_then(|c| c.membership.as_ref().map(|(id, _)| id.clone()));
            let user = who.map(|c| c.user_id.clone());
            log_refusal(&org.uuid, member.as_ref(), user.as_ref(), refusal.code(), refusal.detail(), ip, conn).await;
            row.delete(conn).await?;
            err!(refusal.message(&org.name))
        }
    };
    let Some(user) = User::find_by_uuid(&user_id, conn).await else {
        row.delete(conn).await?;
        err!("This account no longer exists.")
    };
    let member = Membership::find_by_user_and_org(&user.uuid, &org.uuid, conn).await.map(|m| m.uuid);
    // Another organization that requires its own single sign-on of this
    // person isn't satisfied by this one's.
    let required = required_orgs(&user.uuid, conn).await?;
    if !required.is_empty() && !required.iter().any(|(id, _)| id == &org.uuid) {
        let (other, _) = &required[0];
        let other = Organization::find_by_uuid(other, conn).await.map(|o| o.name).unwrap_or_default();
        // This organization's log doesn't name the other one; only the
        // person is told which.
        log_refusal(
            &org.uuid,
            member.as_ref(),
            Some(&user.uuid),
            "another_org_requires_its_own",
            format!("{} must sign in with the single sign-on of another organization that requires it", user.email),
            ip,
            conn,
        )
        .await;
        row.delete(conn).await?;
        err!(format!("{other} requires you to sign in with its own single sign-on. Use that instead."))
    }
    Ok((
        SsoLogin {
            row,
            identity,
            org_id: org.uuid,
            new_link,
            member,
        },
        user,
    ))
}

/// The sign-in passed two-step login: its code never works again, whatever
/// comes next (a login, or a session to set up two-step login for admins).
/// Of two requests with one code, only the one that ends it goes on.
pub async fn use_code(login: &SsoLogin, conn: &DbConn) -> EmptyResult {
    if !login.row.delete(conn).await? {
        err!("This sign-in expired or was already used. Sign in again.")
    }
    Ok(())
}

/// The sign-in is a login (`use_code` came first): link the person if
/// they're new here, and log it.
pub async fn finish_login(login: &SsoLogin, user: &User, device_type: i32, ip: &IpAddr, conn: &DbConn) -> EmptyResult {
    let SsoLogin {
        row: _,
        identity,
        org_id,
        new_link,
        member,
    } = login;
    if *new_link {
        let Some(org) = Organization::find_by_uuid(org_id, conn).await else {
            err!("Organization not found")
        };
        make_link(&org, identity, user, member.as_ref(), Some(device_type), ip, conn).await?;
    } else if let Some(link) = SsoLink::find(org_id, &identity.tenant_id, &identity.object_id, conn).await {
        link.touch(conn).await?;
    }
    log_sso_event(
        EventType::KeykeeperSsoSignedIn,
        org_id,
        member.as_ref(),
        Some(&user.uuid),
        None,
        Some(device_type),
        ip,
        conn,
    )
    .await;
    Ok(())
}

/// For the server's request log: the identity routes' query strings carry
/// codes and states, so they're never logged.
pub fn redacts(path: &str) -> bool {
    path.starts_with("/identity/connect/")
}

#[cfg(test)]
mod tests {
    use chrono::TimeDelta;

    use super::*;
    use crate::db::{
        DbPool,
        models::{Device, DeviceId},
    };

    async fn person(name: &str, conn: &DbConn) -> User {
        let mut user = User::new(&format!("{name}@example.test"), None);
        user.create(conn).await.unwrap();
        user
    }

    /// Two requests that both found the code before either ended it, the
    /// first not committed yet when the second comes: one signs in, and the
    /// other is told it was used.
    async fn two_requests_with_one_code_make_one_session(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let org = Organization::new("Contoso".to_owned(), "billing@example.test", None, None);
        org.save(&conn).await.unwrap();
        let ana = person("ana", &conn).await;
        let row = SsoAuthRow {
            state_hash: sso_hash("state"),
            org_uuid: org.uuid.clone(),
            client_id: "web".to_owned(),
            redirect_uri: "https://vault.example.test/sso-connector.html".to_owned(),
            client_state: "client-state".to_owned(),
            client_challenge: "challenge".to_owned(),
            nonce: "nonce".to_owned(),
            code_verifier: "verifier".to_owned(),
            binding_hash: sso_hash("binding"),
            code_hash: Some(sso_hash("code")),
            link_user_uuid: None,
            link_session: None,
            identity: None,
            error: None,
            created_at: Utc::now().naive_utc(),
            returned_at: Some(Utc::now().naive_utc()),
        };
        row.insert(&conn).await.unwrap();
        let login = |row: SsoAuthRow| SsoLogin {
            row,
            identity: Identity {
                tenant_id: "11111111-1111-4111-8111-111111111111".to_owned(),
                object_id: "22222222-2222-4222-8222-222222222222".to_owned(),
                email: None,
                email_edov: None,
                guest: false,
                name: None,
                without_mfa: false,
            },
            org_id: org.uuid.clone(),
            new_link: false,
            member: None,
        };
        let first = login(SsoAuthRow::find_by_code("code", &conn).await.unwrap());
        let second = login(SsoAuthRow::find_by_code("code", &conn).await.unwrap());
        let ip = IpAddr::from([192, 0, 2, 1]);
        let other = pool.another_request().await;
        assert!(use_code(&first, &other).await.is_ok());
        let committed = other.commit_after(Duration::from_millis(300));
        assert!(use_code(&second, &conn).await.is_err());
        committed.await.unwrap();
        assert!(finish_login(&first, &ana, 9, &ip, &conn).await.is_ok());
        // Used, and later brought again: refused too.
        assert!(SsoAuthRow::find_by_code("code", &conn).await.is_none());
    }

    crate::on_each_database!(one_code_redeemed_twice, 2, two_requests_with_one_code_make_one_session);

    /// Whether an organization requires its single sign-on, and of whom, while
    /// the database can't say: another organization's single sign-on signs
    /// nobody in past it, and its code still works once the database can; the
    /// settings page says neither; nobody's API key is replaced; and neither
    /// policy the other rests on is turned on or off.
    async fn an_unread_requirement_is_neither_yes_nor_no(pool: DbPool) {
        use crate::api::core::keykeeper_recovery::tests::{account, member_of, signed_in};
        let conn = pool.get().await.unwrap();
        let without = async |table: &str, back: bool| {
            let (from, to) = if back {
                ("away", table)
            } else {
                (table, "away")
            };
            let sql = format!("ALTER TABLE {from} RENAME TO {to}");
            conn.run(move |conn| diesel::RunQueryDsl::execute(diesel::sql_query(sql), conn)).await.unwrap();
        };
        let organization = async |name: &str, identifier: &str| {
            let org = Organization::new(name.to_owned(), "billing@example.test", None, None);
            org.save(&conn).await.unwrap();
            let mut sso = SsoConfig::new(org.uuid.clone(), "owner@example.test");
            sso.enabled = true;
            sso.identifier = identifier.to_owned();
            sso.tenant_id = "tenant".to_owned();
            sso.client_id = "client".to_owned();
            sso.client_secret = Some("sealed".to_owned());
            sso.save(&conn).await.unwrap();
            org
        };
        let contoso = organization("Contoso", "contoso").await;
        let acme = organization("Acme Dental", "acme").await;
        for policy in [OrgPolicyType::SingleOrg, OrgPolicyType::RequireSso] {
            OrgPolicy::new(acme.uuid.clone(), policy, true, "null".to_owned()).save(&conn).await.unwrap();
        }
        let owner = account("owner@example.test", None, &conn).await;
        member_of(&owner, &acme, MembershipType::Owner, &conn).await;
        let mut ana = account("ana@example.test", None, &conn).await;
        ana.save_new_api_key(false, &conn).await.unwrap();
        for org in [&contoso, &acme] {
            member_of(&ana, org, MembershipType::User, &conn).await;
        }
        let link =
            SsoLink::new(contoso.uuid.clone(), "tenant".into(), "ana".into(), ana.uuid.clone(), ana.email.clone());
        assert!(link.insert(&conn).await);
        let verifier = "a-verifier-the-app-made-up-for-this-sign-in";
        let identity = json!({
            "tenantId": "tenant", "objectId": "ana", "email": null, "emailEdov": null, "guest": false, "name": null,
            "withoutMfa": false,
        });
        let row = SsoAuthRow {
            state_hash: sso_hash("state"),
            org_uuid: contoso.uuid.clone(),
            client_id: "web".to_owned(),
            redirect_uri: "https://vault.example.test/sso-connector.html".to_owned(),
            client_state: "client-state".to_owned(),
            client_challenge: pkce_challenge(verifier),
            nonce: "nonce".to_owned(),
            code_verifier: "verifier".to_owned(),
            binding_hash: sso_hash("binding"),
            code_hash: Some(sso_hash("code")),
            link_user_uuid: None,
            link_session: None,
            identity: Some(identity.to_string()),
            error: None,
            created_at: Utc::now().naive_utc(),
            returned_at: Some(Utc::now().naive_utc()),
        };
        row.insert(&conn).await.unwrap();
        let ip = IpAddr::from([192, 0, 2, 1]);
        let sign_in = async || {
            let redirect = Some("https://vault.example.test/sso-connector.html");
            redeem_code("code", verifier, Some("web"), redirect, &ip, &conn).await.map(|_| ())
        };
        let replace_keys = async || {
            let headers = signed_in(&owner, "laptop", &conn).await;
            rotate_api_keys(acme.uuid.clone(), headers, pool.get().await.unwrap()).await.map(|_| ())
        };
        let settings = async || {
            let headers = signed_in(&owner, "laptop", &conn).await;
            get_sso(acme.uuid.clone(), headers, pool.get().await.unwrap()).await.map(Json::into_inner)
        };
        let key = async || User::find_by_uuid(&ana.uuid, &conn).await.unwrap().api_key;

        let mut wrong = Vec::new();
        for table in ["org_policies", "msp_memberships", "msp_clients"] {
            without(table, false).await;
            let mut answers = vec![
                ("Contoso's single sign-on", sign_in().await),
                ("replacing API keys", replace_keys().await),
                ("the settings page", settings().await.map(|_| ())),
            ];
            if table == "org_policies" {
                let off = check_policy(&acme.uuid, OrgPolicyType::SingleOrg, false, &conn).await;
                answers.push(("turning Single organization off", off));
                let on = check_policy(&acme.uuid, OrgPolicyType::RequireSso, true, &conn).await;
                answers.push(("turning Require single sign-on on", on));
            }
            without(table, true).await;
            for (what, answer) in answers {
                if !answer.as_ref().is_err_and(|e| e.is_database()) {
                    wrong.push(format!("{what} without {table}: {answer:?}"));
                }
            }
            assert_eq!(key().await, ana.api_key, "{table}");
        }
        without("keykeeper_sso", false).await;
        let on = check_policy(&acme.uuid, OrgPolicyType::RequireSso, true, &conn).await;
        without("keykeeper_sso", true).await;
        if !on.as_ref().is_err_and(|e| e.is_database()) {
            wrong.push(format!("turning Require single sign-on on without keykeeper_sso: {on:?}"));
        }
        assert_eq!(wrong, Vec::<String>::new());

        // Once it can say: the code is still good, and gets its own answer.
        let refused = sign_in().await.unwrap_err();
        assert_eq!(
            refused.message(),
            "Acme Dental requires you to sign in with its own single sign-on. Use that instead."
        );
        let shown = settings().await.unwrap();
        assert_eq!((&shown["requireSso"], &shown["singleOrg"]), (&json!(true), &json!(true)));
        assert_eq!(shown["unlinked"].as_array().unwrap().len(), 1, "ana, and not the owner");
        replace_keys().await.unwrap();
        assert_ne!(key().await, ana.api_key);
    }

    crate::on_each_database!(outage_of_a_requirement, 3, an_unread_requirement_is_neither_yes_nor_no);

    /// A change on the settings page is refused before anything is saved
    /// while the page can't be read, never saved and answered with an error:
    /// a second try would hear that the domain is already there, or that it
    /// or the link isn't found. The same change goes through once it can be.
    async fn a_change_the_page_cant_show_isnt_made(pool: DbPool) {
        use crate::api::core::keykeeper_recovery::tests::{account, member_of, signed_in};
        let conn = pool.get().await.unwrap();
        let acme = Organization::new("Acme Dental".to_owned(), "billing@example.test", None, None);
        acme.save(&conn).await.unwrap();
        let mut sso = SsoConfig::new(acme.uuid.clone(), "owner@example.test");
        sso.enabled = true;
        sso.identifier = "acme".to_owned();
        sso.tenant_id = "tenant".to_owned();
        sso.client_id = "client".to_owned();
        sso.client_secret = Some("sealed".to_owned());
        sso.save(&conn).await.unwrap();
        for policy in [OrgPolicyType::SingleOrg, OrgPolicyType::RequireSso] {
            OrgPolicy::new(acme.uuid.clone(), policy, true, "null".to_owned()).save(&conn).await.unwrap();
        }
        let owner = account("owner@example.test", None, &conn).await;
        member_of(&owner, &acme, MembershipType::Owner, &conn).await;
        let ana = account("ana@example.test", None, &conn).await;
        member_of(&ana, &acme, MembershipType::User, &conn).await;
        let ben = account("ben@example.test", None, &conn).await;
        member_of(&ben, &acme, MembershipType::User, &conn).await;
        let link = SsoLink::new(acme.uuid.clone(), "tenant".into(), "ana".into(), ana.uuid.clone(), ana.email.clone());
        assert!(link.insert(&conn).await);
        let old = SsoDomain::new(acme.uuid.clone(), "old.example.test".to_owned(), &owner.email);
        let old_id = old.uuid.clone();
        old.insert(&conn).await.unwrap();

        let headers = async || signed_in(&owner, "laptop", &conn).await;
        let domains = async || {
            let mut domains: Vec<String> =
                SsoDomain::find_by_org(&acme.uuid, &conn).await.into_iter().map(|d| d.domain).collect();
            domains.sort();
            domains
        };
        let answers = async |without: Option<&'static str>| {
            // Whoever asks is known before the table goes.
            let (adding, removing, unlinking) = (headers().await, headers().await, headers().await);
            let away = async |from: &str, to: &str| {
                let sql = format!("ALTER TABLE {from} RENAME TO {to}");
                conn.run(move |conn| diesel::RunQueryDsl::execute(diesel::sql_query(sql), conn)).await.unwrap();
            };
            if let Some(table) = without {
                away(table, "away").await;
            }
            let new = Json(DomainData {
                domain: "new.example.test".to_owned(),
            });
            let answers = [
                ("adding a domain", add_domain(acme.uuid.clone(), new, adding, pool.get().await.unwrap()).await),
                (
                    "removing a domain",
                    remove_domain(acme.uuid.clone(), &old_id, removing, pool.get().await.unwrap()).await,
                ),
                ("unlinking", unlink(acme.uuid.clone(), ana.uuid.clone(), unlinking, pool.get().await.unwrap()).await),
            ];
            if let Some(table) = without {
                away("away", table).await;
            }
            answers.map(|(what, answer)| (what, answer.map(Json::into_inner)))
        };

        headers().await;
        let before = conn.every_row().await;
        let mut wrong = Vec::new();
        for table in ["org_policies", "msp_memberships", "keykeeper_sso"] {
            for (what, answer) in answers(Some(table)).await {
                if !answer.as_ref().is_err_and(|e| e.status_code() == 503) {
                    wrong.push(format!("{what} without {table}: {:?}", answer.map(|_| "saved")));
                }
            }
            let after = conn.every_row().await;
            wrong.extend(before.iter().filter(|(t, rows)| after[*t] != **rows).map(|(t, _)| format!("{t}, {table}")));
        }
        assert_eq!(wrong, Vec::<String>::new());

        for (what, answer) in answers(None).await {
            assert!(answer.is_ok(), "{what}: {answer:?}");
        }
        assert_eq!(domains().await, ["new.example.test"]);
        assert!(SsoLink::find_by_user(&acme.uuid, &ana.uuid, &conn).await.is_none());
    }

    crate::on_each_database!(outage_of_the_page, 2, a_change_the_page_cant_show_isnt_made);

    #[rocket::async_test]
    async fn ending_sessions_ends_the_access_tokens_too() {
        let conn = DbPool::for_test().await;
        let org = Organization::new("Contoso".to_owned(), "billing@example.test", None, None);
        org.save(&conn).await.unwrap();
        let (ana, ben) = (person("ana", &conn).await, person("ben", &conn).await);
        // Each signed in on a device a day ago, and had ways to link single
        // sign-on going: a linking session, and a ticket.
        let mut links = Vec::new();
        for who in [&ana, &ben] {
            let mut device =
                Device::new(DeviceId::from(format!("{}-device", who.email)), who.uuid.clone(), "chrome".into(), 9);
            device.created_at -= TimeDelta::days(2);
            device.updated_at -= TimeDelta::days(1);
            device.save(false, &conn).await.unwrap();
            let (session, row) = SsoLinkSession::generate(who.uuid.clone(), org.uuid.clone());
            row.insert(&conn).await.unwrap();
            let (ticket, binding, row) =
                SsoLinkTicket::generate(who.uuid.clone(), Some(org.uuid.clone()), "device:test".to_owned());
            row.insert(&conn).await.unwrap();
            links.push((session, ticket, binding));
        }

        end_sessions(&[ana.uuid.clone(), ana.uuid.clone()], &conn).await.unwrap();
        // Every request checks its token's security stamp against the account's.
        let stamp = async |user: &User| User::find_by_uuid(&user.uuid, &conn).await.unwrap().security_stamp;
        assert_ne!(stamp(&ana).await, ana.security_stamp);
        assert_eq!(stamp(&ben).await, ben.security_stamp);
        // When hers ended is kept, so no device it signed out approves a new
        // one until it signs in again (keykeeper_new_device).
        assert!(crate::db::models::SessionsEnded::last(&ana.uuid, &conn).await.is_some());
        assert!(crate::db::models::SessionsEnded::last(&ben.uuid, &conn).await.is_none());
        // Ana's ways to link went with her sessions; Ben's are as they were.
        let (session, ticket, binding) = &links[0];
        assert!(SsoLinkSession::find(session, &conn).await.is_none());
        assert!(SsoLinkTicket::take(ticket, Some(binding), &conn).await.is_none());
        let (session, ticket, binding) = &links[1];
        assert!(SsoLinkSession::find(session, &conn).await.is_some());
        assert!(SsoLinkTicket::take(ticket, Some(binding), &conn).await.is_some());
    }

    #[test]
    fn challenges_are_s256_shaped() {
        assert!(looks_like_challenge("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"));
        for bad in ["", "short", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-c=", &"a".repeat(44)] {
            assert!(!looks_like_challenge(bad), "{bad}");
        }
    }

    #[test]
    fn each_app_gets_the_answer_only_where_it_listens() {
        let connector = connector_uri();
        assert_eq!(redirect_allowed("web", &connector), Ok(()));
        assert_eq!(redirect_allowed("browser", &connector), Ok(()));
        for port in 8065..=8070 {
            assert_eq!(redirect_allowed("cli", &format!("http://localhost:{port}")), Ok(()));
        }
        for (client, uri) in [
            ("cli", connector.as_str()),
            ("cli", "http://localhost:8064"),
            ("cli", "http://localhost:8071"),
            ("cli", "http://localhost:8065/"),
            ("cli", "http://localhost:8065/callback"),
            ("cli", "http://localhost:8065?x=1"),
            ("cli", "https://localhost:8065"),
            ("cli", "http://127.0.0.1:8065"),
            ("cli", "http://localhost.example.com:8065"),
            ("cli", "http://localhost:8065@evil.example"),
            ("web", "http://localhost:8065"),
            ("browser", "http://localhost:8065"),
            ("web", "https://evil.example/sso-connector.html"),
        ] {
            assert_eq!(redirect_allowed(client, uri), Err("Unsupported redirect URI"), "{client} {uri}");
        }
        for client in ["connector", "", "Desktop"] {
            assert!(redirect_allowed(client, &connector).is_err(), "{client}");
        }
    }

    #[test]
    fn passbundles_apps_get_the_answer_only_at_their_own_listener_or_scheme() {
        for port in [1024, 8065, 49152, 51004, 65535] {
            assert_eq!(redirect_allowed("desktop", &format!("http://127.0.0.1:{port}/sso")), Ok(()), "{port}");
        }
        assert_eq!(redirect_allowed("mobile", PHONE_REDIRECT), Ok(()));
        let connector = connector_uri();
        for (client, uri) in [
            // The desktop app: 127.0.0.1, a port the OS hands out, /sso, nothing else.
            ("desktop", "http://127.0.0.1:1023/sso"),
            ("desktop", "http://127.0.0.1:0/sso"),
            ("desktop", "http://127.0.0.1:65536/sso"),
            ("desktop", "http://127.0.0.1:99999/sso"),
            ("desktop", "http://127.0.0.1:051004/sso"),
            ("desktop", "http://127.0.0.1:+5100/sso"),
            ("desktop", "http://127.0.0.1:/sso"),
            ("desktop", "http://127.0.0.1/sso"),
            ("desktop", "http://127.0.0.1:51004"),
            ("desktop", "http://127.0.0.1:51004/"),
            ("desktop", "http://127.0.0.1:51004/sso/"),
            ("desktop", "http://127.0.0.1:51004/ssox"),
            ("desktop", "http://127.0.0.1:51004/sso?x=1"),
            ("desktop", "http://127.0.0.1:51004/sso#x"),
            ("desktop", "http://127.0.0.1:51004/callback"),
            ("desktop", "http://127.0.0.1:51004/SSO"),
            ("desktop", "https://127.0.0.1:51004/sso"),
            ("desktop", "http://localhost:51004/sso"),
            ("desktop", "http://[::1]:51004/sso"),
            ("desktop", "http://127.0.0.2:51004/sso"),
            ("desktop", "http://127.0.0.1.example.com:51004/sso"),
            ("desktop", "http://user@127.0.0.1:51004/sso"),
            ("desktop", "http://127.0.0.1:51004@evil.example/sso"),
            ("desktop", "http://127.0.0.1:51004/sso@evil.example"),
            ("desktop", "http://localhost:8065"),
            ("desktop", PHONE_REDIRECT),
            ("desktop", connector.as_str()),
            // The phones: exactly their scheme's address.
            ("mobile", "com.passbundle.app:/sso/"),
            ("mobile", "com.passbundle.app:/sso?x=1"),
            ("mobile", "com.passbundle.app://sso"),
            ("mobile", "com.passbundle.app:sso"),
            ("mobile", "com.passbundle.app:/callback"),
            ("mobile", "COM.PASSBUNDLE.APP:/sso"),
            ("mobile", "com.passbundle.app.evil:/sso"),
            ("mobile", "passbundle://sso-callback"),
            ("mobile", "passbundle://duo-callback"),
            ("mobile", "bitwarden://sso-callback"),
            ("mobile", "http://127.0.0.1:51004/sso"),
            ("mobile", connector.as_str()),
            // And neither app's address for another app.
            ("cli", "http://127.0.0.1:51004/sso"),
            ("cli", PHONE_REDIRECT),
            ("web", "http://127.0.0.1:51004/sso"),
            ("web", PHONE_REDIRECT),
            ("browser", "http://127.0.0.1:51004/sso"),
            ("browser", PHONE_REDIRECT),
        ] {
            assert_eq!(redirect_allowed(client, uri), Err("Unsupported redirect URI"), "{client} {uri}");
        }
    }

    #[test]
    fn the_native_apps_ask_first_and_the_web_vaults_dont() {
        for client in ["cli", "desktop", "mobile"] {
            assert!(native_app(client), "{client}");
        }
        for client in ["web", "browser", "connector", ""] {
            assert!(!native_app(client), "{client}");
        }
    }

    #[test]
    fn the_phones_redirect_is_one_the_server_can_send_the_browser_to() {
        let mut url = url::Url::parse(PHONE_REDIRECT).unwrap();
        url.query_pairs_mut().append_pair("code", "a-b_c").append_pair("state", "s=1&2");
        assert_eq!(url.as_str(), "com.passbundle.app:/sso?code=a-b_c&state=s%3D1%262");
        assert!(rocket::http::uri::Reference::parse_owned(String::from(url)).is_ok());
        let mut url = url::Url::parse("http://127.0.0.1:51004/sso").unwrap();
        url.query_pairs_mut().append_pair("code", "c");
        assert_eq!(url.as_str(), "http://127.0.0.1:51004/sso?code=c");
    }

    fn waiting(cookie: &str, expires: Instant) -> AppConfirmation {
        AppConfirmation {
            authorize: Authorize {
                client_id: "cli".to_owned(),
                redirect_uri: "http://localhost:8065".to_owned(),
                state: "state".to_owned(),
                code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".to_owned(),
                code_challenge_method: "S256".to_owned(),
                domain_hint: Some("contoso".to_owned()),
                user_identifier: None,
            },
            org_uuid: OrganizationId::from("org".to_owned()),
            cookie_hash: sso_hash(cookie),
            expires,
        }
    }

    #[test]
    fn the_apps_question_goes_on_once_only_with_its_browsers_cookie_in_time() {
        let now = Instant::now();
        let later = now + APP_CONFIRM_TTL;
        let asked = AppConfirmations::default();

        assert!(asked.remember(sso_hash("token"), waiting("cookie", later), now));
        assert!(asked.take(&sso_hash("token"), Some("cookie"), now).is_some());
        // Once.
        assert!(asked.take(&sso_hash("token"), Some("cookie"), now).is_none());

        // Another browser's cookie, or none, ends the question too.
        for cookie in [Some("another"), None] {
            assert!(asked.remember(sso_hash("token"), waiting("cookie", later), now));
            assert!(asked.take(&sso_hash("token"), cookie, now).is_none());
            assert!(asked.take(&sso_hash("token"), Some("cookie"), now).is_none());
        }

        // Too late.
        assert!(asked.remember(sso_hash("token"), waiting("cookie", later), now));
        assert!(asked.take(&sso_hash("token"), Some("cookie"), later).is_none());

        // A token that was never asked.
        assert!(asked.take(&sso_hash("made up"), Some("cookie"), now).is_none());
    }

    #[test]
    fn the_apps_questions_are_capped_and_expired_ones_make_room() {
        let now = Instant::now();
        let asked = AppConfirmations::default();
        for i in 0..APP_CONFIRM_MAX {
            assert!(asked.remember(sso_hash(&i.to_string()), waiting("c", now + APP_CONFIRM_TTL), now));
        }
        assert!(!asked.remember(sso_hash("one more"), waiting("c", now + APP_CONFIRM_TTL), now));
        // Once they've expired, they make room.
        let later = now + APP_CONFIRM_TTL + Duration::from_secs(1);
        assert!(asked.remember(sso_hash("one more"), waiting("c", later + APP_CONFIRM_TTL), later));
        assert_eq!(asked.entries.len(), 1);
    }

    #[test]
    fn only_the_native_apps_page_may_post_on_to_the_tenant_and_the_apps() {
        let authority = url::Url::parse(CONFIG.sso_entra_authority().trim_end_matches('/')).unwrap();
        assert_eq!(
            form_action_sources("/identity/connect/authorize"),
            format!(
                " {} http://localhost:8065 http://localhost:8066 http://localhost:8067 http://localhost:8068 http://localhost:8069 http://localhost:8070 http://127.0.0.1:* com.passbundle.app:",
                authority.origin().ascii_serialization()
            )
        );
        for path in ["/", "/identity/connect/token", "/identity/connect/authorize/confirm", "/api/sync"] {
            assert_eq!(form_action_sources(path), "", "{path}");
        }
    }

    #[test]
    fn the_apps_page_escapes_what_it_shows() {
        for client in ["cli", "desktop", "mobile"] {
            let page = confirm_page(client, "<b>Acme</b> & \"Co\"", "http://127.0.0.1:1/<i>", "tok'en");
            assert!(page.contains("&lt;b&gt;Acme&lt;/b&gt; &amp; &quot;Co&quot;"), "{client}");
            assert!(!page.contains("<b>") && !page.contains("<i>"), "{client}");
            assert!(page.contains("value=\"tok&#39;en\""), "{client}");
            assert!(page.contains("<form method=\"post\""), "{client}");
            assert!(page.contains("Continue to Microsoft"), "{client}");
            assert!(!page.contains("<script"), "{client}");
        }
    }

    #[test]
    fn the_apps_page_says_which_app_it_signs_in() {
        let tool = confirm_page("cli", "Acme", "http://localhost:8065", "t");
        assert!(tool.contains("<h1>Sign in to the PassBundle command-line tool?</h1>"));
        assert!(tool.contains("<code>http://localhost:8065</code>"));
        assert!(tool.contains("passbundle login --sso"));
        let desktop = confirm_page("desktop", "Acme", "http://127.0.0.1:51004/sso", "t");
        assert!(desktop.contains("<h1>Sign in to the PassBundle app?</h1>"));
        assert!(desktop.contains("on the computer this browser runs on, with Acme's single sign-on"));
        assert!(desktop.contains("<code>http://127.0.0.1:51004/sso</code>"));
        assert!(desktop.contains("Use single sign-on in the PassBundle app yourself"));
        let phone = confirm_page("mobile", "Acme", PHONE_REDIRECT, "t");
        assert!(phone.contains("<h1>Sign in to the PassBundle app?</h1>"));
        assert!(phone.contains("on this phone or tablet, with Acme's single sign-on"));
        assert!(phone.contains("Use single sign-on in the PassBundle app yourself"));
        assert!(!phone.contains("listening"));
        for page in [&tool, &desktop, &phone] {
            assert!(page.contains("If a link someone sent you opened this page, close it."));
        }
    }

    #[test]
    fn microsofts_error_is_kept_only_when_it_looks_like_an_error_code() {
        assert_eq!(oauth_error_code("access_denied"), "access_denied");
        assert_eq!(oauth_error_code("consent_required"), "consent_required");
        assert_eq!(oauth_error_code("server_error2"), "server_error2");
        for made_up in [
            "",
            "say \"hello\"",
            "back\\slash",
            "line\nbreak",
            "caf\u{e9}",
            "Access_Denied",
            "call 555-0100",
            "a-b",
            &"a".repeat(65),
        ] {
            assert_eq!(oauth_error_code(made_up), "unrecognized_error", "{made_up}");
        }
        assert_eq!(
            oauth_error_description("AADSTS50105: The signed in user is not assigned to a role.").as_deref(),
            Some("AADSTS50105: The signed in user is not assigned to a role.")
        );
        for made_up in ["tab\there", "<script>\"x\"</script>", &"a".repeat(501)] {
            assert_eq!(oauth_error_description(made_up), None, "{made_up}");
        }
    }
}
