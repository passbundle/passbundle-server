// Keykeeper: the browser extensions on the computers of an organization's
// people, with alerts (DESIGN.md, "Browser extension management", D58). A
// member's desktop app reads each browser profile's extensions on the
// computer and sends them here; the organization's owners and admins see them
// in the admin console's Reports, by extension and by computer, and its MSP's
// staff who manage it see a summary in the MSP console. A flagged extension
// new to a computer is an event in the organization's log, and so goes to its
// security tools, never more than once per extension per computer.
//
// Only where the organization has "Browser extensions on computers" on (its
// own setting: on by default for a business and an MSP's client, off for one
// made the upstream way). A member's apps ask first which of their
// organizations see their computers (`seen-by`), and send only while one
// does; the server keeps a report only then, and deletes the reports once no
// organization sees them (ExtensionReport::forget_unless_seen).

use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    num::NonZeroU32,
    sync::{
        LazyLock,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use governor::{Quota, RateLimiter, clock::DefaultClock, state::keyed::DashMapStateStore};
use rocket::{Route, http::Status, serde::json::Json};
use serde_json::{Value, json};

use super::{
    keykeeper_member_health::{msp_clients_seen, owner_or_admin},
    keykeeper_msp::Audit,
    keykeeper_script_access::is_token_admin,
    log_event,
};
use crate::{
    CONFIG,
    api::{ApiResult, JsonResult},
    auth::Headers,
    db::{
        DbConn,
        models::{
            Event, EventType, ExtensionAlert, ExtensionInventory, ExtensionReport, Membership, Msp, MspClient, MspId,
            OrgExtensionInventory, Organization, OrganizationId, User, UserId, extension_alert_words,
            msp_memberships_among,
        },
    },
    util::format_date,
};

pub fn routes() -> Vec<Route> {
    routes![put_inventory, seen_by, org_inventory, msp_inventory, get_setting, put_setting]
}

/// Our desktop app's device types: Windows, macOS, and Linux. Only it reads
/// a computer's browsers.
const DESKTOP: [i32; 3] = [6, 7, 8];

/// The most new alerts one report makes in one organization; the rest come
/// with the next report.
pub const MOST_ALERTS: usize = 20;

type Limiter<K> = RateLimiter<K, DashMapStateStore<K>, DefaultClock>;

/// Each account's reports: 10 at once, then one every 10 minutes (6 an
/// hour). The apps send at most once an hour while unlocked, and only when
/// something changed or a day passed.
static LIMITER: LazyLock<Limiter<UserId>> = LazyLock::new(|| {
    RateLimiter::keyed(
        Quota::with_period(Duration::from_secs(600))
            .expect("Non-zero period")
            .allow_burst(NonZeroU32::new(10).expect("Non-zero burst")),
    )
});
static CHECKS: AtomicU32 = AtomicU32::new(0);

fn report_allowed(user: &UserId) -> bool {
    // Forgets the accounts whose allowance has filled back up, now and then.
    if CHECKS.fetch_add(1, Ordering::Relaxed) % 1024 == 1023 {
        LIMITER.retain_recent();
        LIMITER.shrink_to_fit();
    }
    LIMITER.check_key(user).is_ok()
}

/// The organizations that see someone's computers, by id and name.
async fn seen_by_json(orgs: &[OrganizationId], conn: &DbConn) -> Vec<Value> {
    let mut seen = Vec::new();
    for org_id in orgs {
        if let Some(org) = Organization::find_by_uuid(org_id, conn).await {
            seen.push(json!({ "id": org.uuid, "name": org.name }));
        }
    }
    seen.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    seen
}

/// A member's desktop app reports the browser extensions on the computer it
/// runs on: each profile's (another profile only as "another profile"),
/// checked field by field, kept for this account and device only while an
/// organization the person has joined sees it. Otherwise it's ignored (200,
/// `kept: false`), and anything kept from before is deleted: a report can
/// cross a switch turning off, which isn't something the person can fix.
/// Each organization that sees it gets an alert for each flagged extension
/// new to this computer (`alert_new`).
#[put("/keykeeper/extension-inventory", data = "<data>")]
async fn put_inventory(data: Json<Value>, headers: Headers, conn: DbConn) -> JsonResult {
    if !DESKTOP.contains(&headers.device.atype) {
        err!("Only PassBundle's desktop app reports browser extensions.")
    }
    if !report_allowed(&headers.user.uuid) {
        err_code!("Too many reports of browser extensions. Try again later.", Status::TooManyRequests.code)
    }
    let inventory = match ExtensionInventory::from_json(&data) {
        Ok(inventory) => inventory,
        Err(why) => err!(why),
    };
    let seen = ExtensionReport::seen_by(&headers.user.uuid, &conn).await?;
    if seen.is_empty() {
        ExtensionReport::delete_for_user(&headers.user.uuid, &conn).await?;
        return Ok(Json(json!({ "object": "keykeeperExtensionInventory", "kept": false, "seenBy": [], "alerts": 0 })));
    }
    ExtensionReport::save(&headers.user.uuid, &headers.device.uuid, headers.device.atype, &inventory, &conn).await?;
    let mut alerts = 0;
    for org_id in &seen {
        alerts += alert_new(org_id, &inventory, &headers, &conn).await?;
    }
    Ok(Json(json!({
        "object": "keykeeperExtensionInventory",
        "kept": true,
        "seenBy": seen_by_json(&seen, &conn).await,
        "alerts": alerts,
    })))
}

/// An event in the organization's log for each flagged extension it wasn't
/// alerted about on this computer before, at most MOST_ALERTS a report:
/// about the member, by them and their device, with the computer, the
/// extension, and its flags in words. An extension is one alert per
/// computer, whichever profile, browser, or account it's in, and even if it's
/// removed and comes back. Answers how many it made.
async fn alert_new(
    org_id: &OrganizationId,
    inventory: &ExtensionInventory,
    headers: &Headers,
    conn: &DbConn,
) -> ApiResult<usize> {
    if !CONFIG.org_events_enabled() {
        return Ok(0);
    }
    let Some(member) = Membership::find_by_user_and_org(&headers.user.uuid, org_id, conn).await else {
        return Ok(0);
    };
    let device = &headers.device.uuid;
    let mut done = ExtensionAlert::already(org_id, device, conn).await?;
    let mut made = 0;
    for (profile, extension) in inventory.flagged() {
        if made >= MOST_ALERTS {
            break;
        }
        if !done.insert(extension.id.clone()) || !ExtensionAlert::record(org_id, device, &extension.id, conn).await? {
            continue;
        }
        let mut event = Event::new(EventType::KeykeeperExtensionFlagged as i32, None);
        event.org_uuid = Some(org_id.clone());
        event.org_user_uuid = Some(member.uuid.clone());
        event.act_user_uuid = Some(headers.user.uuid.clone());
        event.device_type = Some(headers.device.atype);
        event.ip_address = Some(headers.ip.ip.to_string());
        event.keykeeper_detail = Some(extension_alert_words(profile, extension, inventory.computer.as_deref()));
        event.save(conn).await.unwrap_or(());
        made += 1;
    }
    Ok(made)
}

/// For the person: the organizations whose owners and admins see the
/// browser extensions on their computers, by name, for their apps to decide
/// whether to send them and to tell them who sees them. Empty when none does.
#[get("/keykeeper/extension-inventory/seen-by")]
async fn seen_by(headers: Headers, conn: DbConn) -> JsonResult {
    let seen = ExtensionReport::seen_by(&headers.user.uuid, &conn).await?;
    let data = seen_by_json(&seen, &conn).await;
    Ok(Json(json!({ "object": "list", "data": data, "continuationToken": null })))
}

/// The organization's own confirmed members, not an MSP's people: whose
/// computers it sees.
async fn own_members(org_id: &OrganizationId, conn: &DbConn) -> ApiResult<Vec<Membership>> {
    let confirmed = Membership::find_confirmed_by_org(org_id, conn).await;
    let from_msp = msp_memberships_among(confirmed.iter().map(|m| m.uuid.clone()).collect(), conn).await?;
    Ok(confirmed.into_iter().filter(|m| !from_msp.contains(&m.uuid)).collect())
}

/// Each computer of the organization's own members that reported, with its
/// person, newest report first within each person, people by email.
async fn computer_rows(org_id: &OrganizationId, conn: &DbConn) -> ApiResult<Vec<Value>> {
    let members = own_members(org_id, conn).await?;
    let by_user: HashMap<UserId, &Membership> = members.iter().map(|m| (m.user_uuid.clone(), m)).collect();
    let mut reports = ExtensionReport::find_by_users(by_user.keys().cloned().collect(), conn).await?;
    let mut people: HashMap<UserId, (String, Option<String>)> = HashMap::new();
    for user_id in by_user.keys() {
        if let Some(user) = User::find_by_uuid(user_id, conn).await {
            people.insert(user_id.clone(), (user.email, Some(user.name).filter(|n| !n.is_empty())));
        }
    }
    let email = |r: &ExtensionReport| people.get(&r.user_uuid).map(|p| p.0.clone()).unwrap_or_default();
    reports.sort_by(|a, b| email(a).cmp(&email(b)).then(b.reported_at.cmp(&a.reported_at)));
    Ok(reports
        .iter()
        .filter_map(|r| {
            let member = by_user.get(&r.user_uuid)?;
            let (email, name) = people.get(&r.user_uuid)?;
            Some(json!({
                "memberId": member.uuid,
                "email": email,
                "name": name,
                "deviceId": r.device_uuid,
                "deviceType": r.device_type,
                "computer": r.computer,
                "reportedAt": format_date(&r.reported_at),
                "profiles": r.profiles(),
            }))
        })
        .collect())
}

/// For an organization's owners and admins: the browser extensions on its
/// people's computers, each computer with its person and profiles. An MSP's
/// people in a client are left out: a client never sees its MSP's people's
/// computers. Anyone else gets "not found", whether the organization exists
/// or not: upstream's web vault signs out on 403. With the setting off, it
/// answers as if nobody had reported (`on: false`), so the page can say it's
/// off and where to turn it on.
#[get("/keykeeper/organizations/<org_id>/extension-inventory")]
async fn org_inventory(org_id: OrganizationId, headers: Headers, conn: DbConn) -> JsonResult {
    if !owner_or_admin(&org_id, &headers.user.uuid, &conn).await {
        err_code!("Organization not found", Status::NotFound.code)
    }
    if !OrgExtensionInventory::enabled(&org_id, &conn).await? {
        return Ok(Json(json!({ "object": "keykeeperExtensionInventory", "on": false, "computers": [] })));
    }
    let computers = computer_rows(&org_id, &conn).await?;
    Ok(Json(json!({ "object": "keykeeperExtensionInventory", "on": true, "computers": computers })))
}

/// One client in the MSP console: whether it sees its people's browser
/// extensions and, only then, how many computers report, how many different
/// extensions have a flag, how many are other password managers, and on how
/// many computers there's one.
async fn client_summary(org_id: &OrganizationId, conn: &DbConn) -> ApiResult<Value> {
    if !OrgExtensionInventory::enabled(org_id, conn).await? {
        return Ok(json!({
            "organizationId": org_id, "on": false, "computers": 0, "flagged": 0,
            "passwordManagers": 0, "computersWithPasswordManagers": 0,
        }));
    }
    let members = own_members(org_id, conn).await?;
    let reports = ExtensionReport::find_by_users(members.into_iter().map(|m| m.user_uuid).collect(), conn).await?;
    let mut computers = HashSet::new();
    let mut flagged = HashSet::new();
    let mut managers = HashSet::new();
    let mut with_managers = HashSet::new();
    for report in &reports {
        computers.insert(report.device_uuid.to_string());
        for profile in report.profiles() {
            for extension in profile["extensions"].as_array().into_iter().flatten() {
                let (Some(id), Some(flags)) = (extension["id"].as_str(), extension["flags"].as_array()) else {
                    continue;
                };
                if !flags.is_empty() {
                    flagged.insert(id.to_owned());
                }
                if flags.iter().any(|f| f == "passwordManager") {
                    managers.insert(id.to_owned());
                    with_managers.insert(report.device_uuid.to_string());
                }
            }
        }
    }
    Ok(json!({
        "organizationId": org_id,
        "on": true,
        "computers": computers.len(),
        "flagged": flagged.len(),
        "passwordManagers": managers.len(),
        "computersWithPasswordManagers": with_managers.len(),
    }))
}

/// For an MSP's console: each client the caller manages (a client they reach
/// where they're a confirmed owner or admin, as for "Members' own
/// passwords"), with a summary of the browser extensions on its people's
/// computers; the client's own page, in its admin console, has the rest.
/// Anyone who isn't the MSP's staff gets "not found".
#[get("/keykeeper/msp/<msp_id>/extension-inventory")]
async fn msp_inventory(msp_id: MspId, headers: Headers, conn: DbConn) -> JsonResult {
    let mut data = Vec::new();
    for org_id in msp_clients_seen(&msp_id, &headers.user.uuid, &conn).await? {
        data.push(client_summary(&org_id, &conn).await?);
    }
    Ok(Json(json!({ "object": "list", "data": data, "continuationToken": null })))
}

/// Turns an organization's "Browser extensions on computers" on or off, if
/// that's a change, with an event in its log. Off, it deletes the reports of
/// its members that no other organization sees.
pub async fn set_org_extension_inventory(
    org_id: &OrganizationId,
    enabled: bool,
    actor: &UserId,
    device_type: i32,
    ip: &IpAddr,
    conn: &DbConn,
) -> ApiResult<bool> {
    if OrgExtensionInventory::enabled(org_id, conn).await? == enabled {
        return Ok(false);
    }
    OrgExtensionInventory::set(org_id, enabled, conn).await?;
    if !enabled {
        for member in Membership::find_by_org(org_id, conn).await {
            ExtensionReport::forget_unless_seen(&member.user_uuid, conn).await?;
        }
    }
    let event = if enabled {
        EventType::KeykeeperExtensionInventoryOn
    } else {
        EventType::KeykeeperExtensionInventoryOff
    };
    log_event(event, org_id, org_id, actor, device_type, ip, conn).await;
    Ok(true)
}

async fn setting_view(org_id: &OrganizationId, conn: &DbConn) -> ApiResult<Value> {
    let msp = match MspClient::find_by_org(org_id, conn).await {
        Some(client) => {
            Msp::find_by_uuid(&client.msp_uuid, conn).await.map(|m| json!({ "id": m.uuid, "name": m.name }))
        }
        None => None,
    };
    Ok(json!({
        "enabled": OrgExtensionInventory::enabled(org_id, conn).await?,
        "msp": msp,
    }))
}

/// The organization's "Browser extensions on computers", for its owners and
/// admins (and its MSP's admins, not technicians), as its Settings page shows
/// it. Anyone else gets "not found": upstream's web vault signs out on 403.
#[get("/keykeeper/organizations/<org_id>/extension-inventory-setting")]
async fn get_setting(org_id: OrganizationId, headers: Headers, conn: DbConn) -> JsonResult {
    if !is_token_admin(&org_id, &headers.user.uuid, &conn).await {
        err_code!("Organization not found", Status::NotFound.code)
    }
    Ok(Json(setting_view(&org_id, &conn).await?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SettingData {
    enabled: bool,
}

/// Turns "Browser extensions on computers" on or off. For an MSP's client,
/// the change goes in the MSP's activity log too.
#[put("/keykeeper/organizations/<org_id>/extension-inventory-setting", data = "<data>")]
async fn put_setting(org_id: OrganizationId, headers: Headers, data: Json<SettingData>, conn: DbConn) -> JsonResult {
    if !is_token_admin(&org_id, &headers.user.uuid, &conn).await {
        err_code!("Organization not found", Status::NotFound.code)
    }
    let enabled = data.into_inner().enabled;
    let changed =
        set_org_extension_inventory(&org_id, enabled, &headers.user.uuid, headers.device.atype, &headers.ip.ip, &conn)
            .await?;
    if changed && let Some(client) = MspClient::find_by_org(&org_id, &conn).await {
        let name = Organization::find_by_uuid(&org_id, &conn).await.map(|o| o.name).unwrap_or_default();
        Audit::by("client_extension_inventory_set", &headers)
            .org(&org_id, &name)
            .detail(if enabled {
                "on"
            } else {
                "off"
            })
            .record(&client.msp_uuid, &conn)
            .await?;
    }
    Ok(Json(setting_view(&org_id, &conn).await?))
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::db::{
        DbPool,
        models::{DeviceId, MembershipStatus, MembershipType, MspMembership, OrgSetup},
    };

    async fn person(name: &str, conn: &DbConn) -> User {
        let mut user = User::new(&format!("{name}@example.test"), None);
        user.save(conn).await.unwrap();
        user
    }

    async fn organization(name: &str, conn: &DbConn) -> Organization {
        let org = Organization::new(name.to_owned(), "billing@example.test", None, None);
        org.save(conn).await.unwrap();
        org
    }

    async fn join(
        user: &User,
        org: &Organization,
        atype: MembershipType,
        status: MembershipStatus,
        conn: &DbConn,
    ) -> Membership {
        let mut member = Membership::new(user.uuid.clone(), org.uuid.clone(), None);
        member.atype = atype as i32;
        member.status = status as i32;
        member.save(conn).await.unwrap();
        member
    }

    /// A client of the MSP, as keykeeper_member_health's tests make one.
    async fn msp_client(name: &str, msp: &Msp, conn: &DbConn) -> Organization {
        let org = organization(name, conn).await;
        MspClient {
            org_uuid: org.uuid.clone(),
            msp_uuid: msp.uuid.clone(),
            created_at: chrono::Utc::now().naive_utc(),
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

    async fn turn(org: &Organization, on: bool, actor: &User, conn: &DbConn) -> bool {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        set_org_extension_inventory(&org.uuid, on, &actor.uuid, 0, &ip, conn).await.unwrap()
    }

    fn inventory(extensions: Value) -> ExtensionInventory {
        ExtensionInventory::from_json(&json!({
            "computer": "DESKTOP-7Q2",
            "profiles": [{ "browser": "chrome", "work": true, "name": "Work", "extensions": extensions }],
        }))
        .unwrap()
    }

    fn lastpass() -> Value {
        json!({
            "id": "hdokiejnpimakedhajhdlcegeplioahd", "name": "LastPass", "version": "4.150.0",
            "source": "store", "enabled": true, "permissions": ["tabs"], "hosts": ["<all_urls>"],
            "flags": ["passwordManager", "allSites"],
        })
    }

    async fn reported(user: &User, conn: &DbConn) -> usize {
        ExtensionReport::find_by_users(vec![user.uuid.clone()], conn).await.unwrap().len()
    }

    #[rocket::async_test]
    async fn on_by_default_for_a_business_and_an_msps_client_and_off_for_a_family() {
        let conn = DbPool::for_test().await;
        let family = organization("Family", &conn).await;
        assert!(!OrgExtensionInventory::enabled(&family.uuid, &conn).await.unwrap());
        let business = organization("Contoso", &conn).await;
        OrgSetup::new(business.uuid.clone(), Some("business".to_owned()), None, false)
            .unwrap()
            .insert(&conn)
            .await
            .unwrap();
        assert!(OrgExtensionInventory::enabled(&business.uuid, &conn).await.unwrap());
        let made_as_family = organization("Rivera Family", &conn).await;
        OrgSetup::new(made_as_family.uuid.clone(), Some("family".to_owned()), None, false)
            .unwrap()
            .insert(&conn)
            .await
            .unwrap();
        assert!(!OrgExtensionInventory::enabled(&made_as_family.uuid, &conn).await.unwrap());
        let msp = Msp::new("Northwind IT".to_owned());
        msp.insert(&conn).await.unwrap();
        let client = msp_client("Fabrikam", &msp, &conn).await;
        assert!(OrgExtensionInventory::enabled(&client.uuid, &conn).await.unwrap());

        // Its own setting wins over the default, either way, and saving what's
        // already there isn't a change.
        let owner = person("owner", &conn).await;
        assert!(!turn(&business, true, &owner, &conn).await);
        assert!(turn(&business, false, &owner, &conn).await);
        assert!(!OrgExtensionInventory::enabled(&business.uuid, &conn).await.unwrap());
        assert!(turn(&family, true, &owner, &conn).await);
        assert!(OrgExtensionInventory::enabled(&family.uuid, &conn).await.unwrap());
    }

    #[rocket::async_test]
    async fn only_a_confirmed_members_own_organizations_with_it_on_see_their_computers() {
        let conn = DbPool::for_test().await;
        let owner = person("owner", &conn).await;
        let ana = person("ana", &conn).await;
        let family = organization("Family", &conn).await;
        let contoso = organization("Contoso", &conn).await;
        join(&ana, &family, MembershipType::User, MembershipStatus::Confirmed, &conn).await;
        join(&ana, &contoso, MembershipType::User, MembershipStatus::Confirmed, &conn).await;
        assert!(ExtensionReport::seen_by(&ana.uuid, &conn).await.unwrap().is_empty());
        turn(&contoso, true, &owner, &conn).await;
        assert_eq!(ExtensionReport::seen_by(&ana.uuid, &conn).await.unwrap(), vec![contoso.uuid.clone()]);

        // Invited, accepted, or revoked: not yet, or no longer.
        let ben = person("ben", &conn).await;
        for status in [MembershipStatus::Invited, MembershipStatus::Accepted, MembershipStatus::Revoked] {
            let member = join(&ben, &contoso, MembershipType::User, status, &conn).await;
            assert!(ExtensionReport::seen_by(&ben.uuid, &conn).await.unwrap().is_empty());
            member.delete(&conn).await.unwrap();
        }

        // An MSP's person in a client: the client never sees their computers.
        let tech = person("tech", &conn).await;
        let through_msp = join(&tech, &contoso, MembershipType::Admin, MembershipStatus::Confirmed, &conn).await;
        let msp = Msp::new("Northwind IT".to_owned());
        msp.insert(&conn).await.unwrap();
        MspMembership::new(through_msp.uuid.clone(), msp.uuid.clone()).insert(&conn).await.unwrap();
        assert!(ExtensionReport::seen_by(&tech.uuid, &conn).await.unwrap().is_empty());
    }

    #[rocket::async_test]
    async fn a_report_replaces_the_last_from_its_computer_and_goes_when_nobody_sees_it() {
        let conn = DbPool::for_test().await;
        let owner = person("owner", &conn).await;
        let ana = person("ana", &conn).await;
        let contoso = organization("Contoso", &conn).await;
        let fabrikam = organization("Fabrikam", &conn).await;
        for org in [&contoso, &fabrikam] {
            join(&ana, org, MembershipType::User, MembershipStatus::Confirmed, &conn).await;
            turn(org, true, &owner, &conn).await;
        }
        let laptop = DeviceId::from("3a1b5c7d-0000-4000-8000-0000000000a1".to_owned());
        let desktop = DeviceId::from("3a1b5c7d-0000-4000-8000-0000000000a2".to_owned());
        ExtensionReport::save(&ana.uuid, &laptop, 6, &inventory(json!([lastpass()])), &conn).await.unwrap();
        ExtensionReport::save(&ana.uuid, &laptop, 6, &inventory(json!([])), &conn).await.unwrap();
        ExtensionReport::save(&ana.uuid, &desktop, 8, &inventory(json!([lastpass()])), &conn).await.unwrap();
        let kept = ExtensionReport::find_by_users(vec![ana.uuid.clone()], &conn).await.unwrap();
        assert_eq!(kept.len(), 2);
        let on_laptop = kept.iter().find(|r| r.device_uuid == laptop).unwrap();
        assert_eq!(on_laptop.profiles()[0]["extensions"], json!([]));
        assert_eq!(on_laptop.computer.as_deref(), Some("DESKTOP-7Q2"));

        // Fabrikam still sees them; then nobody does.
        turn(&contoso, false, &owner, &conn).await;
        assert_eq!(reported(&ana, &conn).await, 2);
        turn(&fabrikam, false, &owner, &conn).await;
        assert_eq!(reported(&ana, &conn).await, 0);

        // Leaving or being revoked from the last one that sees them deletes
        // them too, from the same places as Members' own passwords.
        turn(&contoso, true, &owner, &conn).await;
        ExtensionReport::save(&ana.uuid, &laptop, 6, &inventory(json!([lastpass()])), &conn).await.unwrap();
        let mut in_contoso = Membership::find_by_user_and_org(&ana.uuid, &contoso.uuid, &conn).await.unwrap();
        assert!(in_contoso.revoke());
        in_contoso.save(&conn).await.unwrap();
        assert_eq!(reported(&ana, &conn).await, 0);
    }

    #[rocket::async_test]
    async fn an_alert_is_recorded_once_per_extension_per_computer() {
        let conn = DbPool::for_test().await;
        let contoso = organization("Contoso", &conn).await;
        let fabrikam = organization("Fabrikam", &conn).await;
        let laptop = DeviceId::from("3a1b5c7d-0000-4000-8000-0000000000a1".to_owned());
        let desktop = DeviceId::from("3a1b5c7d-0000-4000-8000-0000000000a2".to_owned());
        let lastpass = "hdokiejnpimakedhajhdlcegeplioahd";
        assert!(ExtensionAlert::record(&contoso.uuid, &laptop, lastpass, &conn).await.unwrap());
        assert!(!ExtensionAlert::record(&contoso.uuid, &laptop, lastpass, &conn).await.unwrap());
        // Another computer, and another organization, each get their own.
        assert!(ExtensionAlert::record(&contoso.uuid, &desktop, lastpass, &conn).await.unwrap());
        assert!(ExtensionAlert::record(&fabrikam.uuid, &laptop, lastpass, &conn).await.unwrap());
        assert_eq!(
            ExtensionAlert::already(&contoso.uuid, &laptop, &conn).await.unwrap(),
            HashSet::from([lastpass.to_owned()])
        );
        assert!(ExtensionAlert::already(&fabrikam.uuid, &desktop, &conn).await.unwrap().is_empty());
    }

    #[rocket::async_test]
    async fn a_clients_summary_counts_its_own_peoples_computers_only() {
        let conn = DbPool::for_test().await;
        let msp = Msp::new("Northwind IT".to_owned());
        msp.insert(&conn).await.unwrap();
        let contoso = msp_client("Contoso", &msp, &conn).await;
        let ana = person("ana", &conn).await;
        join(&ana, &contoso, MembershipType::User, MembershipStatus::Confirmed, &conn).await;
        let bo = person("bo", &conn).await;
        join(&bo, &contoso, MembershipType::User, MembershipStatus::Confirmed, &conn).await;
        let tech = person("tech", &conn).await;
        let theirs = join(&tech, &contoso, MembershipType::Admin, MembershipStatus::Confirmed, &conn).await;
        MspMembership::new(theirs.uuid.clone(), msp.uuid.clone()).insert(&conn).await.unwrap();

        let device = |n: u8| DeviceId::from(format!("3a1b5c7d-0000-4000-8000-0000000000{n:02x}"));
        let cookies = json!({
            "id": "abcdefghijklmnopabcdefghijklmnop", "name": "Cookie Jar", "version": "1.0",
            "source": "sideloaded", "enabled": false, "permissions": ["cookies"], "hosts": [],
            "flags": ["cookies", "sideloaded"],
        });
        let plain = json!({
            "id": "ddkjiahejlhfcafbddmgiahcphecmpfh", "name": "uBlock Origin Lite", "version": "2025.1.1",
            "source": "store", "enabled": true, "permissions": [], "hosts": [], "flags": [],
        });
        ExtensionReport::save(&ana.uuid, &device(1), 6, &inventory(json!([lastpass(), plain])), &conn).await.unwrap();
        ExtensionReport::save(&bo.uuid, &device(2), 7, &inventory(json!([cookies])), &conn).await.unwrap();
        // Ana and Bo share a computer too.
        ExtensionReport::save(&bo.uuid, &device(1), 6, &inventory(json!([lastpass()])), &conn).await.unwrap();
        // The MSP's own person's computer is never the client's.
        ExtensionReport::save(&tech.uuid, &device(3), 6, &inventory(json!([lastpass()])), &conn).await.unwrap();

        assert_eq!(
            client_summary(&contoso.uuid, &conn).await.unwrap(),
            json!({
                "organizationId": contoso.uuid, "on": true, "computers": 2, "flagged": 2,
                "passwordManagers": 1, "computersWithPasswordManagers": 1,
            })
        );
        let rows = computer_rows(&contoso.uuid, &conn).await.unwrap();
        assert_eq!(rows.len(), 3);
        assert!(rows.iter().all(|r| r["email"] != json!("tech@example.test")), "{rows:?}");
        for row in &rows {
            let mut keys: Vec<&str> = row.as_object().unwrap().keys().map(String::as_str).collect();
            keys.sort_unstable();
            assert_eq!(
                keys,
                ["computer", "deviceId", "deviceType", "email", "memberId", "name", "profiles", "reportedAt"]
            );
        }
    }
}
