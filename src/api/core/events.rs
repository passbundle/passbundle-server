use std::{collections::HashMap, net::IpAddr};

use chrono::{NaiveDateTime, Utc};
use rocket::{Route, form::FromForm, serde::json::Json};
use serde_json::Value;

use crate::{
    CONFIG,
    api::{ApiResult, EmptyResult, JsonResult},
    auth::{AdminHeaders, Headers},
    db::{
        DbConn, DbPool,
        models::{
            Cipher, CipherId, Event, EventType, Membership, MembershipId, OrganizationId, UserId, app_event_date,
            dated_by_apps,
        },
    },
    error::MapResult,
    util::parse_date,
};

/// ###############################################################################################################
/// /api routes
pub fn routes() -> Vec<Route> {
    routes![get_org_events, get_cipher_events, get_user_events,]
}

#[derive(FromForm)]
struct EventRange {
    start: String,
    end: String,
    #[field(name = "continuationToken")]
    continuation_token: Option<String>,
}

impl EventRange {
    fn date_range(&self) -> ApiResult<(NaiveDateTime, NaiveDateTime)> {
        let start_date = parse_date(&self.start).map_res("Invalid start date")?;
        let end_date = parse_date(self.continuation_token.as_ref().unwrap_or(&self.end)).map_res("Invalid end date")?;
        Ok((start_date, end_date))
    }
}

// Upstream: https://github.com/bitwarden/server/blob/9ebe16587175b1c0e9208f84397bb75d0d595510/src/Api/AdminConsole/Controllers/EventsController.cs#L87
#[get("/organizations/<org_id>/events?<data..>")]
async fn get_org_events(org_id: OrganizationId, data: EventRange, headers: AdminHeaders, conn: DbConn) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }

    // Return an empty vec when we org events are disabled.
    // This prevents client errors
    // Keykeeper: and for a family, which has no event log (company features).
    let events_on =
        CONFIG.org_events_enabled() && super::keykeeper_plan_limits::company_features_on(&org_id, &conn).await?;
    let events_json: Vec<Value> = if events_on {
        let (start_date, end_date) = data.date_range()?;

        Event::find_by_organization_uuid(&org_id, &start_date, &end_date, &conn)
            .await
            .iter()
            .map(Event::to_json)
            .collect()
    } else {
        Vec::new()
    };

    Ok(Json(json!({
        "data": events_json,
        "object": "list",
        "continuationToken": get_continuation_token(&events_json),
    })))
}

#[get("/ciphers/<cipher_id>/events?<data..>")]
async fn get_cipher_events(cipher_id: CipherId, data: EventRange, headers: Headers, conn: DbConn) -> JsonResult {
    // Return an empty vec when org events are disabled.
    // This prevents client errors
    // Keykeeper: and for a family's items, since a family has no event log
    // (company features).
    let events_json: Vec<Value> = if CONFIG.org_events_enabled()
        && Membership::user_has_ge_admin_access_to_cipher(&headers.user.uuid, &cipher_id, &conn).await
        && event_log_of_cipher(&cipher_id, &conn).await?
    {
        let (start_date, end_date) = data.date_range()?;

        Event::find_by_cipher_uuid(&cipher_id, &start_date, &end_date, &conn).await.iter().map(Event::to_json).collect()
    } else {
        Vec::new()
    };

    Ok(Json(json!({
        "data": events_json,
        "object": "list",
        "continuationToken": get_continuation_token(&events_json),
    })))
}

#[get("/organizations/<org_id>/users/<member_id>/events?<data..>")]
async fn get_user_events(
    org_id: OrganizationId,
    member_id: MembershipId,
    data: EventRange,
    headers: AdminHeaders,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    // Return an empty vec when we org events are disabled.
    // This prevents client errors
    // Keykeeper: and for a family, which has no event log (company features).
    let events_on =
        CONFIG.org_events_enabled() && super::keykeeper_plan_limits::company_features_on(&org_id, &conn).await?;
    let events_json: Vec<Value> = if events_on {
        let (start_date, end_date) = data.date_range()?;

        Event::find_by_org_and_member(&org_id, &member_id, &start_date, &end_date, &conn)
            .await
            .iter()
            .map(Event::to_json)
            .collect()
    } else {
        Vec::new()
    };

    Ok(Json(json!({
        "data": events_json,
        "object": "list",
        "continuationToken": get_continuation_token(&events_json),
    })))
}

/// Keykeeper: whether the organization that owns an item has an event log: a
/// family has none (company features). The check before it already leaves
/// out an item no organization owns.
async fn event_log_of_cipher(cipher_id: &CipherId, conn: &DbConn) -> ApiResult<bool> {
    match Cipher::find_by_uuid(cipher_id, conn).await.and_then(|cipher| cipher.organization_uuid) {
        Some(org) => super::keykeeper_plan_limits::company_features_on(&org, conn).await,
        None => Ok(true),
    }
}

fn get_continuation_token(events_json: &[Value]) -> Option<&str> {
    // When the length of the vec equals the max page_size there probably is more data
    // When it is less, then all events are loaded.
    #[expect(clippy::cast_possible_truncation, reason = "PAGE_SIZE fits within usize")]
    if events_json.len() == Event::PAGE_SIZE as usize {
        if let Some(last_event) = events_json.last() {
            last_event["date"].as_str()
        } else {
            None
        }
    } else {
        None
    }
}

/// ###############################################################################################################
/// /events routes
pub fn main_routes() -> Vec<Route> {
    routes![post_events_collect,]
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EventCollection {
    // Mandatory
    r#type: i32,
    date: String,

    // Optional
    cipher_id: Option<CipherId>,
    organization_id: Option<OrganizationId>,
}

// Upstream:
// https://github.com/bitwarden/server/blob/9ebe16587175b1c0e9208f84397bb75d0d595510/src/Events/Controllers/CollectController.cs
// https://github.com/bitwarden/server/blob/9ebe16587175b1c0e9208f84397bb75d0d595510/src/Core/AdminConsole/Services/Implementations/EventService.cs
#[post("/collect", format = "application/json", data = "<data>")]
async fn post_events_collect(data: Json<Vec<EventCollection>>, headers: Headers, conn: DbConn) -> EmptyResult {
    if !CONFIG.org_events_enabled() {
        return Ok(());
    }
    // Keykeeper: at most MAX_COLLECTED events a request (more is refused, not
    // cut short, and our apps send them in batches that size), and a few
    // requests a second per person, so one member's app can't flood the
    // event log and the organization's security tools (keykeeper_streaming).
    let most = crate::keykeeper_streaming::MAX_COLLECTED;
    if data.len() > most {
        err_code!(
            format!("Send at most {most} events at once; this had {}. Nothing was recorded.", data.len()),
            rocket::http::Status::PayloadTooLarge.code
        )
    }
    if !crate::keykeeper_streaming::collect_allowed(&headers.user.uuid) {
        err_code!("Too many events at once. Try again later.", rocket::http::Status::TooManyRequests.code)
    }

    // Keykeeper: an app's own date is kept only within the last week and not
    // ahead of the server's clock, and only an organization with the company
    // features keeps what its members' apps send: a family has no event log
    // (DESIGN.md, "When a login was last used").
    let arrived = Utc::now().naive_utc();
    let mut takes: HashMap<OrganizationId, bool> = HashMap::new();
    for event in data.iter() {
        let event_date = app_event_date(parse_date(&event.date).map_res("Invalid event date")?, arrived);
        if !dated_by_apps(event.r#type) {
            continue;
        }
        // Only the event types upstream accepts from clients, the rest are written server-side.
        match event.r#type {
            t if t == EventType::UserClientExportedVault as i32 => {
                log_user_event_impl(
                    event.r#type,
                    &headers.user.uuid,
                    headers.device.atype,
                    Some(event_date),
                    &headers.ip.ip,
                    None,
                    &conn,
                )
                .await;
            }
            t if t == EventType::OrganizationClientExportedVault as i32 => {
                // Only allow logging events for an organization the user is actually a member of.
                if let Some(org_id) = &event.organization_id
                    && Membership::find_confirmed_by_user_and_org(&headers.user.uuid, org_id, &conn).await.is_some()
                    && takes_events(org_id, &mut takes, &conn).await
                {
                    log_event_impl(
                        event.r#type,
                        org_id,
                        org_id,
                        &headers.user.uuid,
                        headers.device.atype,
                        Some(event_date),
                        &headers.ip.ip,
                        &conn,
                    )
                    .await;
                }
            }
            // Only the vault notification banner click is accepted from clients. The rest of
            // the 1500..=1599 range is written server-side and must not be forgeable by a client.
            t if t == EventType::OrganizationUserNotificationBannerActionClicked as i32 => {
                if let Some(org_id) = &event.organization_id
                    && let Some(membership) =
                        Membership::find_confirmed_by_user_and_org(&headers.user.uuid, org_id, &conn).await
                    && takes_events(org_id, &mut takes, &conn).await
                {
                    log_event_impl(
                        event.r#type,
                        &membership.uuid,
                        org_id,
                        &headers.user.uuid,
                        headers.device.atype,
                        Some(event_date),
                        &headers.ip.ip,
                        &conn,
                    )
                    .await;
                }
            }
            // Keykeeper: an assisted password change saved a new password to an
            // organization's item, or someone put its earlier one back after one
            // (keykeeper_password_change). Only for an item the person can edit and
            // see the password of, in an organization that allows it.
            t if t == EventType::KeykeeperCipherPasswordChanged as i32
                || t == EventType::KeykeeperCipherPasswordPutBack as i32 =>
            {
                if let Some(cipher_uuid) = &event.cipher_id
                    && let Some(cipher) = Cipher::find_by_uuid(cipher_uuid, &conn).await
                    && let Some(org_id) =
                        super::keykeeper_password_change::takes_cipher_event(&cipher, &headers.user.uuid, &conn).await
                    && takes_events(&org_id, &mut takes, &conn).await
                {
                    log_event_impl(
                        event.r#type,
                        cipher_uuid,
                        &org_id,
                        &headers.user.uuid,
                        headers.device.atype,
                        Some(event_date),
                        &headers.ip.ip,
                        &conn,
                    )
                    .await;
                }
            }
            // Client-side cipher events (viewed, copied, toggled, autofilled, HTTP auth).
            1107..=1114 | 1117 | 1119..=1133 => {
                // The cipher determines the organization the event is logged to, so make sure the
                // user can actually access it instead of trusting the provided cipher uuid.
                if let Some(cipher_uuid) = &event.cipher_id
                    && let Some(cipher) = Cipher::find_by_uuid(cipher_uuid, &conn).await
                    && cipher.is_accessible_to_user(&headers.user.uuid, &conn).await
                    && let Some(org_id) = cipher.organization_uuid
                    && takes_events(&org_id, &mut takes, &conn).await
                {
                    log_event_impl(
                        event.r#type,
                        cipher_uuid,
                        &org_id,
                        &headers.user.uuid,
                        headers.device.atype,
                        Some(event_date),
                        &headers.ip.ip,
                        &conn,
                    )
                    .await;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Keykeeper: whether an organization's log keeps what its members' apps
/// send: only with the company features, so a family's never holds who used
/// which shared login, and switching it to Business later shows nothing from
/// before. Asked once a request for each organization.
async fn takes_events(org: &OrganizationId, seen: &mut HashMap<OrganizationId, bool>, conn: &DbConn) -> bool {
    if let Some(takes) = seen.get(org) {
        return *takes;
    }
    let takes = super::keykeeper_plan_limits::company_features_on(org, conn).await.unwrap_or(false);
    seen.insert(org.clone(), takes);
    takes
}

pub async fn log_user_event(event_type: EventType, user_id: &UserId, device_type: i32, ip: &IpAddr, conn: &DbConn) {
    if !CONFIG.org_events_enabled() {
        return;
    }
    log_user_event_impl(event_type as i32, user_id, device_type, None, ip, None, conn).await;
}

/// Keykeeper: a person's event with a few words about it (`keykeeper_detail`),
/// such as how a new device's sign-in was approved.
pub async fn log_user_event_detail(
    event_type: EventType,
    user_id: &UserId,
    device_type: i32,
    ip: &IpAddr,
    detail: &str,
    conn: &DbConn,
) {
    if !CONFIG.org_events_enabled() {
        return;
    }
    log_user_event_impl(event_type as i32, user_id, device_type, None, ip, Some(detail), conn).await;
}

async fn log_user_event_impl(
    event_type: i32,
    user_id: &UserId,
    device_type: i32,
    event_date: Option<NaiveDateTime>,
    ip: &IpAddr,
    detail: Option<&str>,
    conn: &DbConn,
) {
    let memberships = Membership::find_confirmed_by_user(user_id, conn).await;
    let mut events: Vec<Event> = Vec::with_capacity(memberships.len() + 1); // We need an event per org and one without an org

    // Upstream saves the event also without any org_id.
    let mut event = Event::new(event_type, event_date);
    event.user_uuid = Some(user_id.clone());
    event.act_user_uuid = Some(user_id.clone());
    event.device_type = Some(device_type);
    event.ip_address = Some(ip.to_string());
    event.keykeeper_detail = detail.map(str::to_owned);
    events.push(event);

    // For each org a user is a member of store these events per org
    for membership in memberships {
        let mut event = Event::new(event_type, event_date);
        event.user_uuid = Some(user_id.clone());
        event.org_uuid = Some(membership.org_uuid);
        event.org_user_uuid = Some(membership.uuid);
        event.act_user_uuid = Some(user_id.clone());
        event.device_type = Some(device_type);
        event.ip_address = Some(ip.to_string());
        event.keykeeper_detail = detail.map(str::to_owned);
        events.push(event);
    }

    Event::save_user_event(events, conn).await.unwrap_or(());
}

pub async fn log_event(
    event_type: EventType,
    source_uuid: &str,
    org_id: &OrganizationId,
    act_user_id: &UserId,
    device_type: i32,
    ip: &IpAddr,
    conn: &DbConn,
) {
    if !CONFIG.org_events_enabled() {
        return;
    }
    log_event_impl(event_type as i32, source_uuid, org_id, act_user_id, device_type, None, ip, conn).await;
}

/// Keykeeper: upstream's system user for provisioning, which the web vault's
/// event log shows as "SCIM".
pub const SYSTEM_USER_SCIM: i32 = 1;

/// Keykeeper: an organization event that provisioning (SCIM) did, with no
/// person acting: the directory's address, and SCIM as upstream's system user.
/// See DESIGN.md, "Provisioning from Entra ID".
pub async fn log_scim_event(
    event_type: EventType,
    source_uuid: &str,
    org_id: &OrganizationId,
    ip: &IpAddr,
    conn: &DbConn,
) {
    if !CONFIG.org_events_enabled() {
        return;
    }
    let mut event = Event::new(event_type as i32, None);
    match event_type as i32 {
        1400..=1499 => event.group_uuid = Some(source_uuid.to_owned().into()),
        1500..=1599 => event.org_user_uuid = Some(source_uuid.to_owned().into()),
        _ => {}
    }
    event.org_uuid = Some(org_id.clone());
    event.ip_address = Some(ip.to_string());
    event.system_actor = Some(SYSTEM_USER_SCIM);
    event.save(conn).await.unwrap_or(());
}

#[expect(clippy::too_many_arguments)]
async fn log_event_impl(
    event_type: i32,
    source_uuid: &str,
    org_id: &OrganizationId,
    act_user_id: &UserId,
    device_type: i32,
    event_date: Option<NaiveDateTime>,
    ip: &IpAddr,
    conn: &DbConn,
) {
    // Create a new empty event
    let mut event = Event::new(event_type, event_date);
    match event_type {
        // 1000..=1099 Are user events, they need to be logged via log_user_event()
        // Cipher Events
        1100..=1199 => {
            event.cipher_uuid = Some(source_uuid.to_owned().into());
        }
        // Collection Events
        1300..=1399 => {
            event.collection_uuid = Some(source_uuid.to_owned().into());
        }
        // Group Events
        1400..=1499 => {
            event.group_uuid = Some(source_uuid.to_owned().into());
        }
        // Org User Events
        1500..=1599 => {
            event.org_user_uuid = Some(source_uuid.to_owned().into());
        }
        // 1600..=1699 Are organizational events, and they do not need the source_uuid
        // Policy Events
        1700..=1799 => {
            event.policy_uuid = Some(source_uuid.to_owned().into());
        }
        // Ignore others
        _ => {}
    }

    event.org_uuid = Some(org_id.clone());
    event.act_user_uuid = Some(act_user_id.clone());
    event.device_type = Some(device_type);
    event.ip_address = Some(ip.to_string());
    event.save(conn).await.unwrap_or(());
}

pub async fn event_cleanup_job(pool: DbPool) {
    debug!("Start events cleanup job");
    if CONFIG.events_days_retain().is_none_or(|d| d == 0) {
        debug!("events_days_retain is not configured or set to 0, skipping");
        return;
    }

    let Ok(conn) = pool.get().await else {
        error!("Failed to get DB connection while trying to cleanup the events table");
        return;
    };

    if let Err(e) = Event::clean_events(&conn).await {
        error!("Failed to cleanup the events table: {e}");
    }
}
