// Keykeeper: script access (docs/script-access.md in the meta repo). Admin
// endpoints for an organization's owners and admins, its MSP's admins, and
// its MSP's technicians with script access who are admins there (never other
// MSP staff); refreshing a copy for anyone who can edit the item; and script
// endpoints authenticated by nothing but a token's auth secret.
// The server stores copies it can't read: the token key that encrypts them is
// derived from a seed only the admin's browser and the script ever have.

use std::{
    collections::VecDeque,
    net::IpAddr,
    sync::{LazyLock, Mutex},
    time::{Duration, Instant},
};

use chrono::{DateTime, NaiveDateTime, TimeDelta, Utc};
use dashmap::DashMap;
use data_encoding::{BASE64, BASE64URL_NOPAD};
use ring::digest;
use rocket::{
    Request, Route,
    http::{ContentType, Status},
    request::{FromRequest, Outcome},
    serde::json::Json,
};
use serde_json::{Value, json};

use crate::{
    CONFIG,
    api::{EmptyResult, JsonResult, PasswordOrOtpData},
    auth::{ClientIp, Headers},
    crypto::ct_eq,
    db::{
        DbConn,
        models::{
            Cipher, CipherId, GrantWrite, GrantWritten, Membership, MembershipStatus, MembershipType, MspClient,
            MspMembership, MspRole, MspStaff, Organization, OrganizationId, ScriptGrant, ScriptRead, ScriptToken, User,
            parse_networks, valid_encrypted_secret,
        },
    },
    util::format_date,
};

use super::keykeeper_msp::{Audit, staff_role};

pub fn routes() -> Vec<Route> {
    routes![
        list_tokens,
        create_token,
        revoke_token,
        set_grant,
        remove_grant,
        token_reads,
        stale_grants,
        script_items,
        script_item,
        script_module
    ]
}

/// The longest a token may last.
const MAX_LIFETIME_DAYS: i64 = 366;
/// Grants per token.
const MAX_GRANTS: usize = 100;
/// A copy's size, encrypted.
const MAX_COPY: usize = 64 * 1024;
/// A sealed spec's size, encrypted.
const MAX_SPEC: usize = 8 * 1024;
const MAX_NAME: usize = 100;
/// Refreshing a copy for a grant that no longer copies what the app thought.
const GRANT_CHANGED: &str = "What that token gets from the item changed. Reload and try again.";

/// Reads a token may make in any minute.
const READS_PER_MINUTE: usize = 60;
const MINUTE: Duration = Duration::from_secs(60);

/// At most READS_PER_MINUTE reads per token in any minute: when each token's
/// reads of the last minute were, and a read is refused while there are 60.
/// (A token bucket, which lets 60 through at once and then one a second,
/// would let up to 119 through in a minute.)
#[derive(Default)]
struct ReadLimit {
    reads: DashMap<String, VecDeque<Instant>>,
    pruned: Mutex<Option<Instant>>,
}

impl ReadLimit {
    /// Counts a read now, or refuses it and says how long until the token
    /// may read again.
    fn check(&self, token: &str) -> Result<(), Duration> {
        self.check_at(token, Instant::now())
    }

    fn check_at(&self, token: &str, now: Instant) -> Result<(), Duration> {
        let answer = {
            let mut reads = self.reads.entry(token.to_owned()).or_default();
            while reads.front().is_some_and(|&at| now.saturating_duration_since(at) >= MINUTE) {
                reads.pop_front();
            }
            match reads.front() {
                Some(&oldest) if reads.len() >= READS_PER_MINUTE => {
                    Err(MINUTE.saturating_sub(now.saturating_duration_since(oldest)))
                }
                _ => {
                    reads.push_back(now);
                    Ok(())
                }
            }
        };
        // Forgets tokens that haven't read in the last minute, every few minutes.
        if let Ok(mut pruned) = self.pruned.lock()
            && pruned.is_none_or(|at| now.saturating_duration_since(at) >= 5 * MINUTE)
        {
            *pruned = Some(now);
            self.reads.retain(|_, reads| reads.back().is_some_and(|&at| now.saturating_duration_since(at) < MINUTE));
        }
        answer
    }
}

static SCRIPT_READS: LazyLock<ReadLimit> = LazyLock::new(ReadLimit::default);

/// An encrypted value as upstream writes it (`2.<iv>|<data>|<mac>`), at most `max` long.
fn valid_enc_string(value: &str, max: usize) -> bool {
    let Some(parts) = value.strip_prefix("2.") else {
        return false;
    };
    let parts: Vec<&str> = parts.split('|').collect();
    value.len() <= max && parts.len() == 3 && parts.iter().all(|p| !p.is_empty() && BASE64.decode(p.as_bytes()).is_ok())
}

/// Whether a copy's revision is the item's revision. Apps hold revisions as
/// JavaScript dates, to the millisecond; the server writes microseconds.
fn same_revision(revision: &str, updated_at: &NaiveDateTime) -> bool {
    DateTime::parse_from_rfc3339(revision)
        .is_ok_and(|r| r.timestamp_millis() == updated_at.and_utc().timestamp_millis())
}

/// The base64 SHA-256 of an auth secret, as a token stores it.
fn auth_hash(secret: &[u8]) -> String {
    BASE64.encode(digest::digest(&digest::SHA256, secret).as_ref())
}

/// The caller may make and manage tokens for the organization
/// (`manages_script_tokens`). Errors never use 403, which upstream's web
/// vault answers by signing out.
async fn require_token_admin(org_id: &OrganizationId, headers: &Headers, conn: &DbConn) -> EmptyResult {
    if !manages_script_tokens(org_id, &headers.user.uuid, conn).await {
        err_code!("Organization not found", Status::NotFound.code)
    }
    Ok(())
}

/// A new token, or another item on one, is refused to an organization whose
/// plan ended, and to a family, whose plan has no company features. Its
/// tokens go on: narrowing, refreshing, and revoking them, and their reads.
async fn refuse_new(org_id: &OrganizationId, conn: &DbConn) -> EmptyResult {
    super::keykeeper_plan_limits::refuse_if_ended(org_id, conn).await?;
    super::keykeeper_plan_limits::refuse_company_feature(org_id, conn).await
}

/// Who makes, sees, and revokes the organization's script tokens: a token
/// admin (`is_token_admin`), or one of its MSP's technicians with script
/// access who is a confirmed admin there (`technician_with_script_access`).
/// Only script tokens: the other settings `is_token_admin` guards stay with
/// owners, admins, and MSP admins.
pub(super) async fn manages_script_tokens(
    org_id: &OrganizationId,
    user_id: &crate::db::models::UserId,
    conn: &DbConn,
) -> bool {
    is_token_admin(org_id, user_id, conn).await || technician_with_script_access(org_id, user_id, conn).await
}

/// One of the organization's MSP's technicians whose MSP admins gave them
/// script access, with a confirmed admin's place there that came from that
/// MSP (their role in this client is admin, not a custom role), in a client
/// they reach. Taking away their script access, their admin role in the
/// client, or their place on the MSP's staff ends it, as does the client
/// revoking or removing them, or removing its MSP. See DESIGN.md, "Script
/// access", in the meta repo.
async fn technician_with_script_access(
    org_id: &OrganizationId,
    user_id: &crate::db::models::UserId,
    conn: &DbConn,
) -> bool {
    let Some(member) = Membership::find_by_user_and_org(user_id, org_id, conn)
        .await
        .filter(|m| m.status == MembershipStatus::Confirmed as i32 && m.atype == MembershipType::Admin as i32)
    else {
        return false;
    };
    let (Some(link), Some(client)) =
        (MspMembership::find_by_membership(&member.uuid, conn).await, MspClient::find_by_org(org_id, conn).await)
    else {
        return false;
    };
    if link.msp_uuid != client.msp_uuid {
        return false;
    }
    let Some(staff) = MspStaff::find(&client.msp_uuid, user_id, conn).await else {
        return false;
    };
    staff.role() == Some(MspRole::Technician)
        && staff.script_access
        && staff.reach(conn).await.is_none_or(|reach| reach.contains(org_id))
}

pub(super) async fn is_token_admin(
    org_id: &OrganizationId,
    user_id: &crate::db::models::UserId,
    conn: &DbConn,
) -> bool {
    let Some(member) = Membership::find_by_user_and_org(user_id, org_id, conn).await.filter(|m| {
        m.status == MembershipStatus::Confirmed as i32
            && (m.atype == MembershipType::Owner as i32 || m.atype == MembershipType::Admin as i32)
    }) else {
        return false;
    };
    if MspMembership::find_by_membership(&member.uuid, conn).await.is_none() {
        return true;
    }
    match MspClient::find_by_org(org_id, conn).await {
        Some(client) => matches!(staff_role(&client.msp_uuid, user_id, conn).await, Ok(MspRole::Admin)),
        None => false,
    }
}

/// Whoever made a token still manages the organization: their account is
/// enabled and they're still a token admin there (`is_token_admin`). A token
/// works only while they do, so removing or revoking them, demoting them, or
/// a client removing its MSP stops what they made. See DESIGN.md,
/// "Offboarding", in the meta repo. Provisioning tokens and event
/// destinations go by this too; script tokens by `maker_manages_tokens`.
pub(super) async fn creator_has_access(
    org_id: &OrganizationId,
    creator: &crate::db::models::UserId,
    conn: &DbConn,
) -> bool {
    User::find_by_uuid(creator, conn).await.is_some_and(|u| u.enabled) && is_token_admin(org_id, creator, conn).await
}

/// Whoever made a script token still manages the organization's tokens:
/// their account is enabled and `manages_script_tokens` still holds for
/// them. A token works only while it does: for one of the MSP's technicians,
/// while they're still a technician with script access and an admin there.
async fn maker_manages_tokens(org_id: &OrganizationId, maker: &crate::db::models::UserId, conn: &DbConn) -> bool {
    User::find_by_uuid(maker, conn).await.is_some_and(|u| u.enabled) && manages_script_tokens(org_id, maker, conn).await
}

/// Records an event in the MSP's activity log when the organization is an MSP's client.
async fn record_for_msp(
    org_id: &OrganizationId,
    event: &'static str,
    actor: Option<&User>,
    ip: Option<String>,
    detail: String,
    conn: &DbConn,
) -> EmptyResult {
    let Some(client) = MspClient::find_by_org(org_id, conn).await else {
        return Ok(());
    };
    let name = Organization::find_by_uuid(org_id, conn).await.map(|o| o.name).unwrap_or_default();
    Audit {
        event,
        actor,
        ip,
        org: Some((org_id, &name)),
        target_email: None,
        detail: Some(detail),
    }
    .record(&client.msp_uuid, conn)
    .await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GrantData {
    item_id: CipherId,
    copy: String,
    revision: String,
    sealed_spec: String,
}

/// A grant's item: in the organization, not in the trash, visible to the
/// caller, and at the revision the copy was made from.
async fn granted_item(
    org_id: &OrganizationId,
    grant: &GrantData,
    headers: &Headers,
    conn: &DbConn,
) -> Result<Cipher, crate::error::Error> {
    let cipher = match Cipher::find_by_uuid(&grant.item_id, conn).await {
        Some(c) if c.organization_uuid.as_ref() == Some(org_id) && c.deleted_at.is_none() => c,
        _ => err!("Item not found"),
    };
    if !cipher.is_accessible_to_user(&headers.user.uuid, conn).await {
        err!("Item not found")
    }
    if !valid_enc_string(&grant.copy, MAX_COPY) || !valid_enc_string(&grant.sealed_spec, MAX_SPEC) {
        err!("A grant's copy or spec isn't encrypted the way PassBundle encrypts")
    }
    if !same_revision(&grant.revision, &cipher.updated_at) {
        err!("An item changed since you opened it. Reload and try again.")
    }
    Ok(cipher)
}

async fn token_view(token: &ScriptToken, conn: &DbConn) -> Value {
    let mut grants = Vec::new();
    for grant in ScriptGrant::find_for_token(&token.uuid, conn).await {
        let current = Cipher::find_by_uuid(&grant.cipher_uuid, conn).await;
        grants.push(json!({
            "itemId": grant.cipher_uuid,
            "revision": grant.revision,
            "sealedSpec": grant.sealed_spec,
            "itemDeleted": current.as_ref().is_none_or(|c| c.deleted_at.is_some()),
            "upToDate": current.as_ref().is_some_and(|c| same_revision(&grant.revision, &c.updated_at)),
        }));
    }
    let networks: Vec<String> = serde_json::from_str(&token.networks).unwrap_or_default();
    let created_by = User::find_by_uuid(&token.created_by, conn).await.map(|u| u.email);
    // Keykeeper: a token stops when whoever made it no longer manages the organization.
    let stopped = token.revoked_at.is_none() && !maker_manages_tokens(&token.org_uuid, &token.created_by, conn).await;
    json!({
        "creatorLostAccess": stopped,
        "id": token.uuid,
        "organizationId": token.org_uuid,
        "name": token.name,
        "createdBy": created_by,
        "createdAt": format_date(&token.created_at),
        "expiresAt": format_date(&token.expires_at),
        "revokedAt": token.revoked_at.as_ref().map(format_date),
        "networks": networks,
        "sealedKey": token.sealed_key,
        "lastUsedAt": token.last_used_at.as_ref().map(format_date),
        "lastUsedIp": token.last_used_ip,
        "grants": grants,
    })
}

#[get("/keykeeper/organizations/<org_id>/script-tokens")]
async fn list_tokens(org_id: OrganizationId, headers: Headers, conn: DbConn) -> JsonResult {
    require_token_admin(&org_id, &headers, &conn).await?;
    let mut data = Vec::new();
    for token in ScriptToken::find_by_org(&org_id, &conn).await {
        data.push(token_view(&token, &conn).await);
    }
    Ok(Json(json!({ "data": data })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NewTokenData {
    id: String,
    name: String,
    expires_at: String,
    #[serde(default)]
    networks: Vec<String>,
    auth_hash: String,
    sealed_key: String,
    grants: Vec<GrantData>,
    /// The caller's master password or a one-time code (DESIGN.md,
    /// "Confirming sensitive changes").
    #[serde(flatten)]
    verification: PasswordOrOtpData,
}

/// When a token expires: in the future, and at most a year away.
fn checked_expiry(text: &str, now: NaiveDateTime) -> Result<NaiveDateTime, String> {
    let expires = DateTime::parse_from_rfc3339(text).map_err(|_| "That isn't a date and time".to_owned())?.naive_utc();
    if expires <= now + TimeDelta::hours(1) {
        return Err("A token must last at least an hour".into());
    }
    if expires > now + TimeDelta::days(MAX_LIFETIME_DAYS) {
        return Err("A token lasts at most a year".into());
    }
    Ok(expires)
}

#[post("/keykeeper/organizations/<org_id>/script-tokens", data = "<data>")]
async fn create_token(org_id: OrganizationId, data: Json<NewTokenData>, headers: Headers, conn: DbConn) -> JsonResult {
    require_token_admin(&org_id, &headers, &conn).await?;
    refuse_new(&org_id, &conn).await?;
    let data = data.into_inner();
    data.verification.confirm_change(&headers.user, &conn).await?;
    let now = Utc::now().naive_utc();

    let Ok(id) = uuid::Uuid::parse_str(&data.id).map(|id| id.hyphenated().to_string()) else {
        err!("A token's id is a UUID")
    };
    if ScriptToken::find(&id, &conn).await.is_some() {
        err!("A token with that id exists")
    }
    let name = data.name.trim();
    if name.is_empty() || name.chars().count() > MAX_NAME || name.chars().any(char::is_control) {
        err!(format!("Name the token in {MAX_NAME} characters or fewer"))
    }
    let expires_at = match checked_expiry(&data.expires_at, now) {
        Ok(e) => e,
        Err(e) => err!(e),
    };
    let networks = match parse_networks(&data.networks) {
        Ok(n) => n.iter().map(ToString::to_string).collect::<Vec<_>>(),
        Err(e) => err!(e),
    };
    if !BASE64.decode(data.auth_hash.as_bytes()).is_ok_and(|h| h.len() == 32) {
        err!("A token's auth hash is a base64 SHA-256")
    }
    if !valid_encrypted_secret(&data.sealed_key) {
        err!("A token's key must be sealed with the organization's key")
    }
    if data.grants.is_empty() || data.grants.len() > MAX_GRANTS {
        err!(format!("Grant between 1 and {MAX_GRANTS} items"))
    }
    let mut grants = Vec::new();
    for grant in &data.grants {
        granted_item(&org_id, grant, &headers, &conn).await?;
        if grants.iter().any(|g: &ScriptGrant| g.cipher_uuid == grant.item_id) {
            err!("An item is granted twice")
        }
        grants.push(ScriptGrant {
            token_uuid: id.clone(),
            cipher_uuid: grant.item_id.clone(),
            copy: grant.copy.clone(),
            revision: grant.revision.clone(),
            sealed_spec: grant.sealed_spec.clone(),
        });
    }

    let token = ScriptToken {
        uuid: id,
        org_uuid: org_id.clone(),
        name: name.to_owned(),
        created_by: headers.user.uuid.clone(),
        created_at: now,
        expires_at,
        revoked_at: None,
        auth_hash: data.auth_hash,
        networks: serde_json::to_string(&networks).unwrap_or_else(|_| "[]".into()),
        sealed_key: data.sealed_key,
        last_used_at: None,
        last_used_ip: None,
    };
    token.insert(&conn).await?;
    for grant in &grants {
        match grant.write(GrantWrite::Add, MAX_GRANTS, &conn).await? {
            GrantWritten::Saved | GrantWritten::NotGranted => {}
            GrantWritten::TokenGone => err!("That token was revoked or expired"),
            GrantWritten::Full => err!(format!("A token has at most {MAX_GRANTS} items")),
        }
    }
    let detail = format!(
        "{}: {} item{}",
        token.name,
        grants.len(),
        if grants.len() == 1 {
            ""
        } else {
            "s"
        }
    );
    record_for_msp(
        &org_id,
        "script_token_created",
        Some(&headers.user),
        Some(headers.ip.ip.to_string()),
        detail,
        &conn,
    )
    .await?;
    Ok(Json(token_view(&token, &conn).await))
}

async fn org_token(org_id: &OrganizationId, token_id: &str, conn: &DbConn) -> Result<ScriptToken, crate::error::Error> {
    match ScriptToken::find(token_id, conn).await {
        Some(t) if &t.org_uuid == org_id => Ok(t),
        _ => err_code!("Token not found", Status::NotFound.code),
    }
}

#[delete("/keykeeper/organizations/<org_id>/script-tokens/<token_id>")]
async fn revoke_token(org_id: OrganizationId, token_id: &str, headers: Headers, conn: DbConn) -> JsonResult {
    require_token_admin(&org_id, &headers, &conn).await?;
    let mut token = org_token(&org_id, token_id, &conn).await?;
    // Keykeeper: recorded once, by the revocation that revoked it.
    if token.revoked_at.is_none() && token.revoke(&conn).await? {
        record_for_msp(
            &org_id,
            "script_token_revoked",
            Some(&headers.user),
            Some(headers.ip.ip.to_string()),
            token.name.clone(),
            &conn,
        )
        .await?;
    }
    Ok(Json(token_view(&token, &conn).await))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CopyData {
    copy: String,
    revision: String,
    sealed_spec: String,
    /// Adding an item to a token, or changing which of its fields it gets,
    /// needs a token admin's master password or a one-time code; refreshing
    /// a copy doesn't.
    #[serde(flatten)]
    verification: PasswordOrOtpData,
}

/// Whether someone who doesn't manage the organization's tokens may refresh a
/// grant's copy: they're a confirmed member there, and can edit the item,
/// which is the organization's, and see its passwords, as the apps require
/// before they remake a copy (`is_in_editable_collection_by_user`).
async fn may_refresh(
    org_id: &OrganizationId,
    grant: &ScriptGrant,
    user_id: &crate::db::models::UserId,
    conn: &DbConn,
) -> bool {
    if Membership::find_confirmed_by_user_and_org(user_id, org_id, conn).await.is_none() {
        return false;
    }
    match Cipher::find_by_uuid(&grant.cipher_uuid, conn).await {
        Some(c) if c.organization_uuid.as_ref() == Some(org_id) => {
            c.is_in_editable_collection_by_user(user_id, conn).await
        }
        _ => false,
    }
}

/// Adds a grant or changes which fields it copies (token admins, who confirm
/// it with their master password or a one-time code), or refreshes an
/// existing one's copy (anyone who can edit the item, for the item's current
/// revision, which apps do on their own). A refresh never changes what the
/// grant copies, and someone who doesn't manage the organization's tokens
/// hears back only about the copy they sent.
#[put("/keykeeper/organizations/<org_id>/script-tokens/<token_id>/grants/<item_id>", data = "<data>")]
async fn set_grant(
    org_id: OrganizationId,
    token_id: &str,
    item_id: CipherId,
    data: Json<CopyData>,
    headers: Headers,
    conn: DbConn,
) -> JsonResult {
    let data = data.into_inner();
    // Who's asking comes before anything about the token: for anyone who
    // neither manages the organization's tokens nor can refresh this grant,
    // a token that ended and one that never was are the same "not found".
    let admin = manages_script_tokens(&org_id, &headers.user.uuid, &conn).await;
    let token = org_token(&org_id, token_id, &conn).await?;
    let existing = ScriptGrant::find(&token.uuid, &item_id, &conn).await;
    if !admin {
        let allowed = match &existing {
            Some(e) => may_refresh(&org_id, e, &headers.user.uuid, &conn).await,
            None => false,
        };
        if !allowed {
            err_code!("Token not found", Status::NotFound.code)
        }
    }
    // Why a token stopped is said only to those who manage the tokens: to
    // anyone else, one that stopped is one that never was.
    let stopped = if !token.is_live(Utc::now().naive_utc()) {
        Some("That token was revoked or expired")
    } else if !maker_manages_tokens(&org_id, &token.created_by, &conn).await {
        Some("That token stopped working: whoever made it no longer manages this organization")
    } else {
        None
    };
    if let Some(why) = stopped {
        if !admin {
            err_code!("Token not found", Status::NotFound.code)
        }
        err!(why)
    }
    let grant = GrantData {
        item_id: item_id.clone(),
        copy: data.copy,
        revision: data.revision,
        sealed_spec: data.sealed_spec,
    };
    // Adding an item, or changing which of its fields a token gets, is a
    // token admin's, with their confirmation; refreshing a copy as it was
    // needs neither (grant_write). Keykeeper: the write itself reads the
    // token and the grant again under the token's lock (ScriptGrant::write).
    let how = grant_write(admin, existing.as_ref(), &grant.sealed_spec);
    if how == GrantWrite::Add {
        if existing.is_none() {
            refuse_new(&org_id, &conn).await?;
            if ScriptGrant::find_for_token(&token.uuid, &conn).await.len() >= MAX_GRANTS {
                err!(format!("A token has at most {MAX_GRANTS} items"))
            }
        }
        data.verification.confirm_change(&headers.user, &conn).await?;
    } else if existing.as_ref().is_none_or(|e| e.sealed_spec != grant.sealed_spec) {
        err!(GRANT_CHANGED)
    }
    granted_item(&org_id, &grant, &headers, &conn).await?;
    let grant = ScriptGrant {
        token_uuid: token.uuid.clone(),
        cipher_uuid: item_id,
        copy: grant.copy,
        revision: grant.revision,
        sealed_spec: grant.sealed_spec,
    };
    match grant.write(how, MAX_GRANTS, &conn).await? {
        GrantWritten::Saved => {}
        // Revoked or ended since it was checked: said only to those who
        // manage the tokens, as above.
        GrantWritten::TokenGone if admin => err!("That token was revoked or expired"),
        GrantWritten::TokenGone => err_code!("Token not found", Status::NotFound.code),
        GrantWritten::Full => err!(format!("A token has at most {MAX_GRANTS} items")),
        // Removed, or other fields chosen, since the request read it.
        GrantWritten::NotGranted => err!(GRANT_CHANGED),
    }
    if !admin {
        return Ok(Json(json!({ "itemId": grant.cipher_uuid, "revision": grant.revision, "upToDate": true })));
    }
    Ok(Json(token_view(&token, &conn).await))
}

/// How `set_grant` writes a grant. A token admin's change of what the token
/// gets (a new item, or other fields) adds it, once they confirm it. Anything
/// else, an admin's refresh as it was or anyone else's, only refreshes the
/// grant that's there, as it is: it never adds one back that was removed,
/// nor changes which fields the token gets.
fn grant_write(admin: bool, existing: Option<&ScriptGrant>, sealed_spec: &str) -> GrantWrite {
    if admin && existing.is_none_or(|e| e.sealed_spec != sealed_spec) {
        GrantWrite::Add
    } else {
        GrantWrite::Refresh
    }
}

#[delete("/keykeeper/organizations/<org_id>/script-tokens/<token_id>/grants/<item_id>")]
async fn remove_grant(
    org_id: OrganizationId,
    token_id: &str,
    item_id: CipherId,
    headers: Headers,
    conn: DbConn,
) -> JsonResult {
    require_token_admin(&org_id, &headers, &conn).await?;
    let token = org_token(&org_id, token_id, &conn).await?;
    ScriptGrant::delete(&token.uuid, &item_id, &conn).await?;
    Ok(Json(token_view(&token, &conn).await))
}

#[get("/keykeeper/organizations/<org_id>/script-tokens/<token_id>/reads")]
async fn token_reads(org_id: OrganizationId, token_id: &str, headers: Headers, conn: DbConn) -> JsonResult {
    require_token_admin(&org_id, &headers, &conn).await?;
    let token = org_token(&org_id, token_id, &conn).await?;
    let reads: Vec<Value> = ScriptRead::recent(&token.uuid, 200, &conn)
        .await
        .iter()
        .map(|r| {
            json!({
                "itemId": r.cipher_uuid,
                "at": format_date(&r.read_at),
                "ip": r.ip,
                "allowed": r.allowed,
                "reason": r.reason,
            })
        })
        .collect();
    Ok(Json(json!({ "data": reads })))
}

/// Grants whose copy is behind its item, on items the caller can edit and see
/// the passwords of (as the apps require before they remake a copy), in
/// tokens that still work, with what an app needs to refresh them: the
/// sealed token key, the sealed spec, and the item's current revision.
#[get("/keykeeper/script-grants/stale")]
async fn stale_grants(headers: Headers, conn: DbConn) -> JsonResult {
    let now = Utc::now().naive_utc();
    let mut data = Vec::new();
    for member in Membership::find_confirmed_by_user(&headers.user.uuid, &conn).await {
        for token in ScriptToken::find_by_org(&member.org_uuid, &conn).await {
            // Keykeeper: never a token whose maker no longer manages the
            // organization: refreshing it would hand them the new password.
            if !token.is_live(now) || !maker_manages_tokens(&token.org_uuid, &token.created_by, &conn).await {
                continue;
            }
            for grant in ScriptGrant::find_for_token(&token.uuid, &conn).await {
                let Some(cipher) = Cipher::find_by_uuid(&grant.cipher_uuid, &conn).await else {
                    continue;
                };
                let revision = format_date(&cipher.updated_at);
                if cipher.deleted_at.is_some()
                    || same_revision(&grant.revision, &cipher.updated_at)
                    || !cipher.is_in_editable_collection_by_user(&headers.user.uuid, &conn).await
                {
                    continue;
                }
                data.push(json!({
                    "organizationId": token.org_uuid,
                    "tokenId": token.uuid,
                    "itemId": grant.cipher_uuid,
                    "revision": revision,
                    "sealedKey": token.sealed_key,
                    "sealedSpec": grant.sealed_spec,
                }));
            }
        }
    }
    Ok(Json(json!({ "data": data })))
}

/// A script, authenticated by `Authorization: PassBundleScript <token id>.<auth
/// secret>` and nothing else: the token exists, the secret matches, it's
/// neither revoked nor expired, the address is in its networks, and it's
/// within its reads per minute. Refusals for a known token are logged.
pub struct ScriptCaller {
    token: ScriptToken,
    ip: IpAddr,
}

/// The token id and auth secret in a script's Authorization header.
fn parse_authorization(value: &str) -> Option<(String, Vec<u8>)> {
    let (id, secret) = value.strip_prefix("PassBundleScript ")?.trim().split_once('.')?;
    let id = uuid::Uuid::parse_str(id).ok()?.hyphenated().to_string();
    let secret = BASE64URL_NOPAD.decode(secret.as_bytes()).ok().filter(|s| s.len() == 32)?;
    Some((id, secret))
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for ScriptCaller {
    type Error = &'static str;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let ip = match ClientIp::from_request(request).await {
            Outcome::Success(client) => client.ip,
            _ => return Outcome::Error((Status::BadRequest, "No client address")),
        };
        let Outcome::Success(conn) = DbConn::from_request(request).await else {
            return Outcome::Error((Status::ServiceUnavailable, "No database"));
        };
        let refused = Outcome::Error((Status::Unauthorized, "That token doesn't work"));
        let Some((id, secret)) = request.headers().get_one("Authorization").and_then(parse_authorization) else {
            return refused;
        };
        let Some(token) = ScriptToken::find(&id, &conn).await else {
            return refused;
        };
        let reason = if !ct_eq(auth_hash(&secret), &token.auth_hash) {
            Some("wrong secret")
        } else if token.revoked_at.is_some() {
            Some("revoked")
        } else if !token.is_live(Utc::now().naive_utc()) {
            Some("expired")
        } else if !token.allows(&ip) {
            Some("outside its networks")
        } else if Organization::find_by_uuid(&token.org_uuid, &conn).await.is_none() {
            Some("organization gone")
        } else if !maker_manages_tokens(&token.org_uuid, &token.created_by, &conn).await {
            // Keykeeper: checked on every use (DESIGN.md, "Offboarding").
            Some("its maker no longer manages the organization")
        } else if super::keykeeper_plan_limits::shared_items_closed(&token.created_by, &token.org_uuid, &conn).await {
            // Keykeeper: 30 days after its plan ended, until it's paid for,
            // only its own owners open its items (DESIGN.md, "What happens
            // when payment stops").
            Some("its organization's plan has ended")
        } else if SCRIPT_READS.check(&token.uuid).is_err() {
            Some("too many reads")
        } else {
            None
        };
        if let Some(reason) = reason {
            // The log is best effort: a refusal stands either way.
            if let Err(e) = ScriptRead::record(&token.uuid, None, &ip, false, reason, &conn).await {
                warn!("Couldn't log a refused script read: {e:?}");
            }
            return if reason == "too many reads" {
                Outcome::Error((Status::TooManyRequests, "Too many reads; try again in a minute"))
            } else {
                refused
            };
        }
        Outcome::Success(ScriptCaller {
            token,
            ip,
        })
    }
}

/// Marks the token used, and tells the MSP the first time it's used from an address.
async fn mark_used(caller: &ScriptCaller, conn: &DbConn) -> EmptyResult {
    let ip = caller.ip.to_string();
    if !ScriptRead::seen_from(&caller.token.uuid, &ip, conn).await {
        record_for_msp(
            &caller.token.org_uuid,
            "script_token_new_address",
            None,
            Some(ip.clone()),
            caller.token.name.clone(),
            conn,
        )
        .await?;
    }
    caller.token.mark_used(&ip, conn).await
}

fn copy_json(grant: &ScriptGrant, cipher: &Cipher) -> Value {
    json!({
        "itemId": grant.cipher_uuid,
        "copy": grant.copy,
        "upToDate": same_revision(&grant.revision, &cipher.updated_at),
    })
}

/// Every copy the token has, for a script that asks by name.
#[get("/keykeeper/script/items")]
async fn script_items(caller: ScriptCaller, conn: DbConn) -> JsonResult {
    mark_used(&caller, &conn).await?;
    let mut data = Vec::new();
    for grant in ScriptGrant::find_for_token(&caller.token.uuid, &conn).await {
        let Some(cipher) = Cipher::find_by_uuid(&grant.cipher_uuid, &conn).await.filter(|c| c.deleted_at.is_none())
        else {
            continue;
        };
        ScriptRead::record(&caller.token.uuid, Some(&grant.cipher_uuid), &caller.ip, true, "read", &conn).await?;
        data.push(copy_json(&grant, &cipher));
    }
    Ok(Json(json!({ "data": data })))
}

#[get("/keykeeper/script/items/<item_id>")]
async fn script_item(item_id: CipherId, caller: ScriptCaller, conn: DbConn) -> JsonResult {
    let grant = ScriptGrant::find(&caller.token.uuid, &item_id, &conn).await;
    let cipher = Cipher::find_by_uuid(&item_id, &conn).await.filter(|c| c.deleted_at.is_none());
    let (Some(grant), Some(cipher)) = (grant, cipher) else {
        ScriptRead::record(&caller.token.uuid, Some(&item_id), &caller.ip, false, "not granted", &conn).await?;
        err_code!("Item not found", Status::NotFound.code)
    };
    mark_used(&caller, &conn).await?;
    ScriptRead::record(&caller.token.uuid, Some(&item_id), &caller.ip, true, "read", &conn).await?;
    Ok(Json(copy_json(&grant, &cipher)))
}

/// The PowerShell module scripts use, with this server's address filled in.
#[get("/keykeeper/script/PassBundle.psm1")]
fn script_module() -> (ContentType, String) {
    let module = include_str!("../../static/scripts/PassBundle.psm1");
    (ContentType::Plain, module.replace("{{SERVER}}", &powershell_literal_text(&CONFIG.domain())))
}

/// Text to put inside the module's single-quoted string: PowerShell ends one
/// at the apostrophe and at three curly quote characters, so none of them stay.
fn powershell_literal_text(text: &str) -> String {
    text.replace(['\'', '\u{2018}', '\u{2019}', '\u{201A}', '\u{201B}'], "")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{
        DbPool,
        models::{Msp, TechnicianAccess},
    };

    async fn person(name: &str, conn: &DbConn) -> User {
        let mut user = User::new(&format!("{name}@example.test"), None);
        user.create(conn).await.unwrap();
        user
    }

    /// A client of the MSP, as keykeeper_offboarding's tests make one:
    /// MspClient::new seals an install token with the server's keys, which
    /// tests don't load.
    async fn msp_client(name: &str, msp: &Msp, conn: &DbConn) -> Organization {
        let org = Organization::new(name.to_owned(), "billing@example.test", None, None);
        org.save(conn).await.unwrap();
        MspClient {
            org_uuid: org.uuid.clone(),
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
        }
        .insert(conn)
        .await
        .unwrap();
        org
    }

    /// A place in a client, made by the MSP (`from_msp`) or by the client itself.
    async fn place(
        user: &User,
        org: &Organization,
        atype: MembershipType,
        status: MembershipStatus,
        from_msp: Option<&Msp>,
        conn: &DbConn,
    ) -> Membership {
        let mut member = Membership::new(user.uuid.clone(), org.uuid.clone(), None);
        member.atype = atype as i32;
        member.status = status as i32;
        member.save(conn).await.unwrap();
        if let Some(msp) = from_msp {
            MspMembership::new(member.uuid.clone(), msp.uuid.clone()).insert(conn).await.unwrap();
        }
        member
    }

    async fn give(msp: &Msp, user: &User, access: TechnicianAccess, conn: &DbConn) {
        let mut staff = MspStaff::find(&msp.uuid, &user.uuid, conn).await.unwrap();
        staff.set_access(&access, conn).await.unwrap();
    }

    fn with_script_access() -> TechnicianAccess {
        TechnicianAccess {
            script_access: true,
            ..TechnicianAccess::default()
        }
    }

    /// DESIGN.md, "Script access": a technician manages a client's script
    /// tokens only with script access, as an admin there through the MSP, in
    /// a client they reach; and the token they made stops when any of that
    /// ends. Nothing else `is_token_admin` guards comes with it.
    #[rocket::async_test]
    async fn a_technician_manages_script_tokens_only_with_script_access_as_an_admin_there() {
        let conn = DbPool::for_test().await;
        let msp = Msp::new("Northwind IT".to_owned());
        msp.insert(&conn).await.unwrap();
        let acme = msp_client("Acme Dental", &msp, &conn).await;
        let baker = msp_client("Baker Law", &msp, &conn).await;
        let tech = person("tech", &conn).await;
        MspStaff::new(msp.uuid.clone(), tech.uuid.clone(), MspRole::Technician).insert(&conn).await.unwrap();
        // Admin at Acme, a custom role (helpdesk) at Baker.
        place(&tech, &acme, MembershipType::Admin, MembershipStatus::Confirmed, Some(&msp), &conn).await;
        place(&tech, &baker, MembershipType::Manager, MembershipStatus::Confirmed, Some(&msp), &conn).await;

        // Without script access: neither, as before it existed.
        assert!(!manages_script_tokens(&acme.uuid, &tech.uuid, &conn).await);
        assert!(!maker_manages_tokens(&acme.uuid, &tech.uuid, &conn).await);

        // With it: Acme, where they're an admin; not Baker.
        give(&msp, &tech, with_script_access(), &conn).await;
        assert!(manages_script_tokens(&acme.uuid, &tech.uuid, &conn).await);
        assert!(!manages_script_tokens(&baker.uuid, &tech.uuid, &conn).await);
        assert!(maker_manages_tokens(&acme.uuid, &tech.uuid, &conn).await);
        // Only script tokens: the other settings stay with owners, admins, and MSP admins.
        assert!(!is_token_admin(&acme.uuid, &tech.uuid, &conn).await);
        assert!(!creator_has_access(&acme.uuid, &tech.uuid, &conn).await);

        // Their account turned off: what they made stops; on again, it works.
        let mut account = User::find_by_uuid(&tech.uuid, &conn).await.unwrap();
        account.enabled = false;
        account.save(&conn).await.unwrap();
        assert!(!maker_manages_tokens(&acme.uuid, &tech.uuid, &conn).await);
        account.enabled = true;
        account.save(&conn).await.unwrap();
        assert!(maker_manages_tokens(&acme.uuid, &tech.uuid, &conn).await);

        // Script access taken away: it stops at once.
        give(&msp, &tech, TechnicianAccess::default(), &conn).await;
        assert!(!manages_script_tokens(&acme.uuid, &tech.uuid, &conn).await);
        assert!(!maker_manages_tokens(&acme.uuid, &tech.uuid, &conn).await);

        // A client they no longer reach, even before their place there goes.
        give(
            &msp,
            &tech,
            TechnicianAccess {
                all_clients: false,
                clients: vec![baker.uuid.clone()],
                ..with_script_access()
            },
            &conn,
        )
        .await;
        assert!(!manages_script_tokens(&acme.uuid, &tech.uuid, &conn).await);
        give(&msp, &tech, with_script_access(), &conn).await;
        assert!(manages_script_tokens(&acme.uuid, &tech.uuid, &conn).await);

        // Made an MSP admin and back to a technician: still theirs while
        // they're a technician with script access.
        let mut staff = MspStaff::find(&msp.uuid, &tech.uuid, &conn).await.unwrap();
        staff.set_role(MspRole::Admin, &conn).await.unwrap();
        assert!(
            manages_script_tokens(&acme.uuid, &tech.uuid, &conn).await,
            "an MSP admin manages tokens as they always did"
        );
        staff.set_role(MspRole::Technician, &conn).await.unwrap();
        assert!(manages_script_tokens(&acme.uuid, &tech.uuid, &conn).await);

        // Off the MSP's staff: it stops, even if their place in the client stayed.
        MspStaff::find(&msp.uuid, &tech.uuid, &conn).await.unwrap().delete(&conn).await.unwrap();
        assert!(!manages_script_tokens(&acme.uuid, &tech.uuid, &conn).await);
        assert!(!maker_manages_tokens(&acme.uuid, &tech.uuid, &conn).await);
    }

    /// The place has to be a confirmed admin's, and it has to come from the
    /// client's own MSP.
    #[rocket::async_test]
    async fn a_technicians_script_access_needs_a_confirmed_admin_place_from_the_clients_msp() {
        let conn = DbPool::for_test().await;
        let msp = Msp::new("Northwind IT".to_owned());
        msp.insert(&conn).await.unwrap();
        let other = Msp::new("Contoso Partners".to_owned());
        other.insert(&conn).await.unwrap();
        let acme = msp_client("Acme Dental", &msp, &conn).await;

        for (name, atype, status, from) in [
            ("waiting", MembershipType::Admin, MembershipStatus::Accepted, Some(&msp)),
            ("revoked", MembershipType::Admin, MembershipStatus::Revoked, Some(&msp)),
            ("member", MembershipType::User, MembershipStatus::Confirmed, Some(&msp)),
            ("custom", MembershipType::Manager, MembershipStatus::Confirmed, Some(&msp)),
            ("elsewhere", MembershipType::Admin, MembershipStatus::Confirmed, Some(&other)),
        ] {
            let tech = person(name, &conn).await;
            let staff_of = from.unwrap();
            MspStaff::new(staff_of.uuid.clone(), tech.uuid.clone(), MspRole::Technician).insert(&conn).await.unwrap();
            give(staff_of, &tech, with_script_access(), &conn).await;
            place(&tech, &acme, atype, status, from, &conn).await;
            assert!(!manages_script_tokens(&acme.uuid, &tech.uuid, &conn).await, "{name}");
        }

        // The client's own admin who is also one of the MSP's technicians
        // manages tokens there as the client's admin, script access or not.
        let own = person("own-admin", &conn).await;
        MspStaff::new(msp.uuid.clone(), own.uuid.clone(), MspRole::Technician).insert(&conn).await.unwrap();
        place(&own, &acme, MembershipType::Admin, MembershipStatus::Confirmed, None, &conn).await;
        assert!(manages_script_tokens(&acme.uuid, &own.uuid, &conn).await);
    }

    /// Only a token admin's change of what a token gets adds a grant: a new
    /// item, or other fields. An admin's refresh as it was, and an editor's
    /// whatever it sends, only refresh the grant that's there.
    #[test]
    fn only_an_admins_change_adds_a_grant() {
        let there = ScriptGrant {
            token_uuid: "token".to_owned(),
            cipher_uuid: CipherId::from("item".to_owned()),
            copy: "Y29weQ==".to_owned(),
            revision: "2026-12-23T00:00:00.000000Z".to_owned(),
            sealed_spec: "2.c3BlYw==|c3BlYw==|bWFj".to_owned(),
        };
        let (same, other) = (there.sealed_spec.as_str(), "2.d2lkZXI=|d2lkZXI=|bWFj");
        assert_eq!(grant_write(true, None, same), GrantWrite::Add, "an admin's new item");
        assert_eq!(grant_write(true, Some(&there), other), GrantWrite::Add, "an admin's other fields");
        assert_eq!(grant_write(true, Some(&there), same), GrantWrite::Refresh, "an admin's refresh as it was");
        for (existing, spec) in [(Some(&there), same), (Some(&there), other), (None, same)] {
            assert_eq!(grant_write(false, existing, spec), GrantWrite::Refresh, "an editor's");
        }
    }

    #[test]
    fn the_server_address_never_ends_the_modules_string() {
        assert_eq!(powershell_literal_text("https://vault.example.com"), "https://vault.example.com");
        assert_eq!(
            powershell_literal_text("https://x.example/'+(iwr evil)+'\u{2019}\u{2018}\u{201A}\u{201B}"),
            "https://x.example/+(iwr evil)+"
        );
    }

    #[test]
    fn takes_version_3_seals_as_apps_make_them() {
        // docs/vectors/script-grants-v3.json in the meta repo (a copy is in
        // db/models/vectors here): the server can't open the seals, which now
        // carry when the token ends, and keeps them as they come, within its
        // limits; the apps decide what they open to.
        let v: Value = serde_json::from_str(include_str!("../../db/models/vectors/script-grants-v3.json")).unwrap();
        assert!(valid_encrypted_secret(v["sealedTokenKey"]["encString"].as_str().unwrap()));
        assert!(valid_enc_string(v["sealedSpec"]["encString"].as_str().unwrap(), MAX_SPEC));
        for c in v["checks"].as_array().unwrap() {
            assert!(valid_encrypted_secret(c["sealedKey"].as_str().unwrap()), "{}", c["why"]);
            assert!(valid_enc_string(c["sealedSpec"].as_str().unwrap(), MAX_SPEC), "{}", c["why"]);
        }
    }

    #[test]
    fn reads_the_vectors_authorization_header() {
        // docs/vectors/script-access-v1.json in the meta repo.
        let (id, secret) = parse_authorization(
            "PassBundleScript 5b0f3c1a-7e2d-4a9b-8c6d-1f2e3a4b5c6d.x5JMlrHWMMx4vpDRzp0kDKZlkLs_rEbg20FwpFqleC8",
        )
        .unwrap();
        assert_eq!(id, "5b0f3c1a-7e2d-4a9b-8c6d-1f2e3a4b5c6d");
        assert_eq!(auth_hash(&secret), "gjAVeo8WlaVyb7i9c+u32QFR4TyEhU8afI62fU5VFp8=");
    }

    #[test]
    fn refuses_other_authorization_headers() {
        for header in [
            "Bearer x5JMlrHWMMx4vpDRzp0kDKZlkLs_rEbg20FwpFqleC8",
            "PassBundleScript not-a-uuid.x5JMlrHWMMx4vpDRzp0kDKZlkLs_rEbg20FwpFqleC8",
            "PassBundleScript 5b0f3c1a-7e2d-4a9b-8c6d-1f2e3a4b5c6d",
            "PassBundleScript 5b0f3c1a-7e2d-4a9b-8c6d-1f2e3a4b5c6d.c2hvcnQ",
        ] {
            assert!(parse_authorization(header).is_none(), "{header}");
        }
    }

    /// 60 reads in any minute, however they're spread: a token that read 60
    /// times at once can't read again a second later (as a token bucket
    /// would let it), only once the first read is a minute old.
    #[test]
    fn a_token_reads_at_most_60_times_in_any_minute() {
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        let limit = ReadLimit::default();
        for _ in 0..60 {
            assert!(limit.check_at("burst", at(0)).is_ok());
        }
        assert_eq!(limit.check_at("burst", at(0)), Err(MINUTE));
        assert_eq!(limit.check_at("burst", at(1_000)), Err(Duration::from_secs(59)));
        assert_eq!(limit.check_at("burst", at(59_999)), Err(Duration::from_millis(1)));
        // Refusals don't count: once the burst is a minute old, 60 more.
        for _ in 0..60 {
            assert!(limit.check_at("burst", at(60_000)).is_ok());
        }
        assert!(limit.check_at("burst", at(60_000)).is_err());

        // One a second: a 61st, half a second before the first read is a
        // minute old, waits that half second; then one more each second.
        let spread = ReadLimit::default();
        for i in 0..60 {
            assert!(spread.check_at("spread", at(i * 1_000)).is_ok(), "{i}");
        }
        assert_eq!(spread.check_at("spread", at(59_500)), Err(Duration::from_millis(500)));
        assert!(spread.check_at("spread", at(60_000)).is_ok());
        assert!(spread.check_at("spread", at(60_500)).is_err());
        assert!(spread.check_at("spread", at(61_000)).is_ok());

        // Each token has its own minute.
        assert!(limit.check_at("another", at(60_000)).is_ok());
    }

    #[test]
    fn tokens_that_stopped_reading_are_forgotten() {
        let t0 = Instant::now();
        let limit = ReadLimit::default();
        assert!(limit.check_at("old", t0).is_ok());
        assert!(limit.check_at("new", t0 + Duration::from_secs(250)).is_ok());
        assert_eq!(limit.reads.len(), 2);
        // Five minutes after the last time it pruned (the first read), it
        // forgets the token whose reads are all over a minute old.
        assert!(limit.check_at("new", t0 + Duration::from_secs(300)).is_ok());
        assert_eq!(limit.reads.len(), 1);
        assert!(limit.reads.contains_key("new"));
    }

    #[test]
    fn a_token_lasts_an_hour_to_a_year() {
        let now = DateTime::parse_from_rfc3339("2026-10-20T00:00:00Z").unwrap().naive_utc();
        assert!(checked_expiry("2027-01-18T00:00:00Z", now).is_ok());
        assert!(checked_expiry("2026-10-20T00:30:00Z", now).is_err());
        assert!(checked_expiry("2026-10-19T00:00:00Z", now).is_err());
        assert!(checked_expiry("2027-10-22T00:00:00Z", now).is_err());
        assert!(checked_expiry("next week", now).is_err());
    }

    #[test]
    fn a_revision_to_the_millisecond_is_the_same_revision() {
        let updated = DateTime::parse_from_rfc3339("2026-10-20T18:00:00.123456Z").unwrap().naive_utc();
        assert!(same_revision("2026-10-20T18:00:00.123Z", &updated));
        assert!(same_revision("2026-10-20T18:00:00.123456Z", &updated));
        assert!(!same_revision("2026-10-20T18:00:00.124Z", &updated));
        assert!(!same_revision("yesterday", &updated));
    }

    #[test]
    fn copies_and_specs_are_encrypted_strings() {
        assert!(valid_enc_string("2.UFFSU1RVVldYWVpbXF1eXw==|bmFtZQ==|bWFj", MAX_COPY));
        assert!(!valid_enc_string("plain text", MAX_COPY));
        assert!(!valid_enc_string("2.only|two", MAX_COPY));
        assert!(!valid_enc_string(&format!("2.{}|YQ==|YQ==", "A".repeat(MAX_SPEC)), MAX_SPEC));
    }
}
