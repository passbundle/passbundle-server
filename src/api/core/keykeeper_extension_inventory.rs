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
// does. A report is kept for exactly the organizations that saw it when it
// came, and shown only while the same ones see the person: when that
// changes, it goes, and the apps send a fresh one (the model's
// `forget_out_of_scope_in`).

use std::{
    collections::{HashMap, HashSet},
    num::NonZeroU32,
    sync::{
        LazyLock,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use chrono::NaiveDateTime;
use governor::{Quota, RateLimiter, clock::DefaultClock, state::keyed::DashMapStateStore};
use rocket::{Route, http::Status, serde::json::Json};
use serde_json::{Value, json};

use super::keykeeper_member_health::msp_clients_seen;
use crate::{
    CONFIG,
    api::{ApiResult, JsonResult},
    auth::Headers,
    db::{
        DbConn,
        models::{
            ExtensionActor, ExtensionInventory, ExtensionReport, ExtensionReporter, ExtensionSwitched, MspId,
            OrgExtensionInventory, OrganizationId, User, UserId,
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

/// The organizations that see someone's computers, by id and name, sorted by
/// name.
async fn seen_by_json(orgs: Vec<OrganizationId>, conn: &DbConn) -> ApiResult<Vec<Value>> {
    Ok(OrgExtensionInventory::names(orgs, conn)
        .await?
        .into_iter()
        .map(|(id, name)| json!({ "id": id, "name": name }))
        .collect())
}

/// A member's desktop app reports the browser extensions on the computer it
/// runs on: each profile's (another profile only as "another profile"),
/// checked field by field, whether the read was complete, and its count of
/// reads on this computer. It's kept for this account and device for the
/// organizations that see the person now, unless a newer read from here is
/// kept already (`newer`, its count). With none, it's ignored (200,
/// `kept: false`), and anything kept from before goes: a report can cross a
/// switch turning off, which isn't something the person can fix. Each
/// organization that sees it records the flagged extensions new to this
/// computer, and makes events for up to 20 waiting (`alerts`, how many).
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
    let reporter = ExtensionReporter {
        user: headers.user.uuid.clone(),
        device: headers.device.uuid.clone(),
        device_type: headers.device.atype,
        ip: headers.ip.ip.to_string(),
    };
    let accepted = ExtensionReport::accept(&reporter, &inventory, CONFIG.org_events_enabled(), &conn).await?;
    Ok(Json(json!({
        "object": "keykeeperExtensionInventory",
        "kept": accepted.kept,
        "newer": accepted.newer,
        "seenBy": seen_by_json(accepted.seen_by, &conn).await?,
        "alerts": accepted.alerts,
    })))
}

/// For the person: the organizations whose owners and admins see the
/// browser extensions on their computers, by name, for their apps to decide
/// whether to send them and to tell them who sees them. Empty when none does.
#[get("/keykeeper/extension-inventory/seen-by")]
async fn seen_by(headers: Headers, conn: DbConn) -> JsonResult {
    let seen = ExtensionReport::seen_by(&headers.user.uuid, &conn).await?;
    let data = seen_by_json(seen, &conn).await?;
    Ok(Json(json!({ "object": "list", "data": data, "continuationToken": null })))
}

/// Each report the organization sees (`ExtensionReport::visible_to`), with its
/// person: one row per person and computer, so a shared computer has a dated
/// row for each person who reported from it. People by email, then newest
/// first. None when it has the inventory off.
async fn computer_rows(org_id: &OrganizationId, conn: &DbConn) -> ApiResult<Option<Vec<Value>>> {
    let Some(reports) = ExtensionReport::visible_to(org_id, conn).await? else {
        return Ok(None);
    };
    let mut people: HashMap<UserId, (String, Option<String>)> = HashMap::new();
    for (_, report) in &reports {
        if people.contains_key(&report.user_uuid) {
            continue;
        }
        if let Some(user) = User::find_by_uuid(&report.user_uuid, conn).await {
            people.insert(report.user_uuid.clone(), (user.email, Some(user.name).filter(|n| !n.is_empty())));
        }
    }
    // Each row with what it's sorted by: the person's email, then newest first.
    let mut rows: Vec<(String, NaiveDateTime, Value)> = reports
        .iter()
        .filter_map(|(member, r)| {
            let (email, name) = people.get(&r.user_uuid)?;
            let profiles = r.profiles();
            let row = json!({
                "memberId": member,
                "email": email,
                "name": name,
                "deviceId": r.device_uuid,
                "deviceType": r.device_type,
                "computer": r.computer,
                "reportedAt": format_date(&r.reported_at),
                // A read that left something out, or one kept that can't be
                // read now, is incomplete: never "no extensions".
                "complete": r.complete && profiles.is_some(),
                "completeAt": r.complete_at.as_ref().map(format_date),
                "profiles": profiles.unwrap_or_default(),
            });
            Some((email.clone(), r.reported_at, row))
        })
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
    Ok(Some(rows.into_iter().map(|(_, _, row)| row).collect()))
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
    if !OrgExtensionInventory::sees(&org_id, &headers.user.uuid, &conn).await? {
        err_code!("Organization not found", Status::NotFound.code)
    }
    let Some(computers) = computer_rows(&org_id, &conn).await? else {
        return Ok(Json(json!({ "object": "keykeeperExtensionInventory", "on": false, "computers": [] })));
    };
    Ok(Json(json!({ "object": "keykeeperExtensionInventory", "on": true, "computers": computers })))
}

/// One client in the MSP console: whether it sees its people's browser
/// extensions and, only then, how many computers report (a shared computer
/// once), how many of those last sent an incomplete read, how many different
/// extensions have a flag, how many are other password managers, and on how
/// many computers there's one.
async fn client_summary(org_id: &OrganizationId, conn: &DbConn) -> ApiResult<Value> {
    let Some(reports) = ExtensionReport::visible_to(org_id, conn).await? else {
        return Ok(json!({
            "organizationId": org_id, "on": false, "computers": 0, "incomplete": 0, "flagged": 0,
            "passwordManagers": 0, "computersWithPasswordManagers": 0,
        }));
    };
    let mut computers = HashSet::new();
    let mut incomplete = HashSet::new();
    let mut flagged = HashSet::new();
    let mut managers = HashSet::new();
    let mut with_managers = HashSet::new();
    for (_, report) in &reports {
        let device = report.device_uuid.to_string();
        computers.insert(device.clone());
        let profiles = report.profiles();
        if !report.complete || profiles.is_none() {
            incomplete.insert(device.clone());
        }
        for profile in profiles.unwrap_or_default() {
            for extension in profile["extensions"].as_array().into_iter().flatten() {
                let (Some(id), Some(flags)) = (extension["id"].as_str(), extension["flags"].as_array()) else {
                    continue;
                };
                if !flags.is_empty() {
                    flagged.insert(id.to_owned());
                }
                if flags.iter().any(|f| f == "passwordManager") {
                    managers.insert(id.to_owned());
                    with_managers.insert(device.clone());
                }
            }
        }
    }
    Ok(json!({
        "organizationId": org_id,
        "on": true,
        "computers": computers.len(),
        "incomplete": incomplete.len(),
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

async fn setting_view(org_id: &OrganizationId, conn: &DbConn) -> ApiResult<Value> {
    let msp = OrgExtensionInventory::msp_of(org_id, conn).await?.map(|(id, name)| json!({ "id": id, "name": name }));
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
    if !OrgExtensionInventory::may_switch(&org_id, &headers.user.uuid, &conn).await? {
        err_code!("Organization not found", Status::NotFound.code)
    }
    Ok(Json(setting_view(&org_id, &conn).await?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SettingData {
    enabled: bool,
}

/// Turns "Browser extensions on computers" on or off, with an event in the
/// organization's log and, for an MSP's client, an entry in the MSP's
/// activity log, all in one transaction with the cleanup of its people's
/// reports (`OrgExtensionInventory::switch`). Who may is decided inside it.
#[put("/keykeeper/organizations/<org_id>/extension-inventory-setting", data = "<data>")]
async fn put_setting(org_id: OrganizationId, headers: Headers, data: Json<SettingData>, conn: DbConn) -> JsonResult {
    let actor = ExtensionActor {
        user: headers.user.uuid.clone(),
        email: headers.user.email.clone(),
        device_type: headers.device.atype,
        ip: headers.ip.ip.to_string(),
    };
    let enabled = data.into_inner().enabled;
    match OrgExtensionInventory::switch(&org_id, enabled, &actor, CONFIG.org_events_enabled(), &conn).await? {
        ExtensionSwitched::NotAllowed => err_code!("Organization not found", Status::NotFound.code),
        ExtensionSwitched::Unchanged | ExtensionSwitched::Changed => Ok(Json(setting_view(&org_id, &conn).await?)),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use diesel::{connection::SimpleConnection, prelude::*};

    use super::*;
    use crate::{
        auth::ClientIp,
        db::{
            DbPool,
            keykeeper_schema::{keykeeper_extension_reports, msp_events},
            models::{
                Device, DeviceId, EventType, ExtensionAccepted, ExtensionAlert, MOST_EXTENSION_ALERTS, Membership,
                MembershipId, MembershipStatus, MembershipType, Msp, MspClient, MspMembership, MspRole, MspStaff,
                OrgSetup, Organization,
            },
            schema::event,
        },
    };

    /// How long another request holds its transaction before it commits.
    const ANOTHER_SAVE: Duration = Duration::from_millis(300);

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

    async fn business(name: &str, conn: &DbConn) -> Organization {
        let org = organization(name, conn).await;
        OrgSetup::new(org.uuid.clone(), Some("business".to_owned()), None, false).unwrap().insert(conn).await.unwrap();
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

    async fn member(user: &User, org: &Organization, conn: &DbConn) -> Membership {
        join(user, org, MembershipType::User, MembershipStatus::Confirmed, conn).await
    }

    /// A client of the MSP, as keykeeper_member_health's tests make one.
    async fn msp_client(name: &str, msp: &Msp, preset: Option<&str>, conn: &DbConn) -> Organization {
        let org = organization(name, conn).await;
        MspClient {
            org_uuid: org.uuid.clone(),
            msp_uuid: msp.uuid.clone(),
            created_at: chrono::Utc::now().naive_utc(),
            preset: preset.map(str::to_owned),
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

    fn actor(user: &User) -> ExtensionActor {
        ExtensionActor {
            user: user.uuid.clone(),
            email: user.email.clone(),
            device_type: 9,
            ip: "127.0.0.1".to_owned(),
        }
    }

    async fn turn(org: &Organization, on: bool, by: &User, conn: &DbConn) -> ExtensionSwitched {
        OrgExtensionInventory::switch(&org.uuid, on, &actor(by), true, conn).await.unwrap()
    }

    fn device(n: u8) -> DeviceId {
        DeviceId::from(format!("3a1b5c7d-0000-4000-8000-0000000000{n:02x}"))
    }

    fn from(user: &User, n: u8) -> ExtensionReporter {
        ExtensionReporter {
            user: user.uuid.clone(),
            device: device(n),
            device_type: 6,
            ip: "198.51.100.7".to_owned(),
        }
    }

    fn inventory(extensions: Value, revision: i64) -> ExtensionInventory {
        read(extensions, revision, true)
    }

    fn read(extensions: Value, revision: i64, complete: bool) -> ExtensionInventory {
        ExtensionInventory::from_json(&json!({
            "computer": "DESKTOP-7Q2",
            "complete": complete,
            "revision": revision,
            "profiles": [{ "browser": "chrome", "work": true, "name": "Work", "extensions": extensions }],
        }))
        .unwrap()
    }

    async fn send(user: &User, n: u8, extensions: Value, revision: i64, conn: &DbConn) -> ExtensionAccepted {
        ExtensionReport::accept(&from(user, n), &inventory(extensions, revision), true, conn).await.unwrap()
    }

    fn lastpass() -> Value {
        json!({
            "id": "hdokiejnpimakedhajhdlcegeplioahd", "name": "LastPass", "version": "4.150.0",
            "source": "store", "enabled": true, "permissions": ["tabs"], "hosts": ["<all_urls>"],
            "flags": ["passwordManager", "allSites"],
        })
    }

    /// A sideloaded extension of its own, `n`.
    fn sideloaded(n: usize) -> Value {
        json!({
            "id": format!("sideloaded{n:03}"), "name": format!("Helper {n}"), "version": "1.0",
            "source": "sideloaded", "enabled": true, "permissions": [], "hosts": [], "flags": ["sideloaded"],
        })
    }

    async fn reported(user: &User, conn: &DbConn) -> usize {
        ExtensionReport::find_by_users(vec![user.uuid.clone()], conn).await.unwrap().len()
    }

    /// The people whose reports the organization's page shows.
    async fn shown(org: &Organization, conn: &DbConn) -> Vec<String> {
        computer_rows(&org.uuid, conn)
            .await
            .unwrap()
            .unwrap_or_default()
            .iter()
            .map(|r| r["email"].as_str().unwrap().to_owned())
            .collect()
    }

    async fn events(org: &Organization, kind: EventType, conn: &DbConn) -> Vec<Option<String>> {
        let (org, kind) = (org.uuid.clone(), kind as i32);
        conn.run(move |c| {
            event::table
                .filter(event::org_uuid.eq(org))
                .filter(event::event_type.eq(kind))
                .select(event::keykeeper_detail)
                .load::<Option<String>>(c)
        })
        .await
        .unwrap()
    }

    async fn msp_entries(org: &Organization, conn: &DbConn) -> Vec<Option<String>> {
        let org = org.uuid.clone();
        conn.run(move |c| {
            msp_events::table
                .filter(msp_events::org_uuid.eq(org))
                .filter(msp_events::event.eq("client_extension_inventory_set"))
                .select(msp_events::detail)
                .load::<Option<String>>(c)
        })
        .await
        .unwrap()
    }

    /// SQL run as is, to make a read or a write fail (SQLite).
    async fn sql(statements: &'static str, conn: &DbConn) {
        conn.run(move |c| crate::on_its_database!(c, c.batch_execute(statements))).await.unwrap();
    }

    #[rocket::async_test]
    async fn on_by_default_for_a_business_and_an_msps_client_and_off_for_a_family() {
        let conn = DbPool::for_test().await;
        let family = organization("Family", &conn).await;
        assert!(!OrgExtensionInventory::enabled(&family.uuid, &conn).await.unwrap());
        let contoso = business("Contoso", &conn).await;
        assert!(OrgExtensionInventory::enabled(&contoso.uuid, &conn).await.unwrap());
        let made_as_family = organization("Rivera Family", &conn).await;
        OrgSetup::new(made_as_family.uuid.clone(), Some("family".to_owned()), None, false)
            .unwrap()
            .insert(&conn)
            .await
            .unwrap();
        assert!(!OrgExtensionInventory::enabled(&made_as_family.uuid, &conn).await.unwrap());
        let msp = Msp::new("Northwind IT".to_owned());
        msp.insert(&conn).await.unwrap();
        let fabrikam = msp_client("Fabrikam", &msp, None, &conn).await;
        assert!(OrgExtensionInventory::enabled(&fabrikam.uuid, &conn).await.unwrap());

        // Its own setting wins over the default, either way, and saving what's
        // already there isn't a change.
        let owner = person("owner", &conn).await;
        for org in [&family, &contoso] {
            join(&owner, org, MembershipType::Owner, MembershipStatus::Confirmed, &conn).await;
        }
        assert_eq!(turn(&contoso, true, &owner, &conn).await, ExtensionSwitched::Unchanged);
        assert_eq!(turn(&contoso, false, &owner, &conn).await, ExtensionSwitched::Changed);
        assert!(!OrgExtensionInventory::enabled(&contoso.uuid, &conn).await.unwrap());
        assert_eq!(turn(&family, true, &owner, &conn).await, ExtensionSwitched::Changed);
        assert!(OrgExtensionInventory::enabled(&family.uuid, &conn).await.unwrap());
        assert_eq!(events(&contoso, EventType::KeykeeperExtensionInventoryOff, &conn).await.len(), 1);

        // Only its owners and admins, and its MSP's admins, turn it: not a
        // member, one who's only invited, or the MSP's technician.
        let ana = person("ana", &conn).await;
        member(&ana, &fabrikam, &conn).await;
        let invited = person("invited", &conn).await;
        join(&invited, &fabrikam, MembershipType::Admin, MembershipStatus::Invited, &conn).await;
        let (tech, boss) = (person("tech", &conn).await, person("boss", &conn).await);
        for (who, role) in [(&tech, MspRole::Technician), (&boss, MspRole::Admin)] {
            let theirs = join(who, &fabrikam, MembershipType::Admin, MembershipStatus::Confirmed, &conn).await;
            MspMembership::new(theirs.uuid.clone(), msp.uuid.clone()).insert(&conn).await.unwrap();
            MspStaff::new(msp.uuid.clone(), who.uuid.clone(), role).insert(&conn).await.unwrap();
        }
        for who in [&ana, &invited, &tech] {
            assert_eq!(turn(&fabrikam, false, who, &conn).await, ExtensionSwitched::NotAllowed);
            assert!(!OrgExtensionInventory::may_switch(&fabrikam.uuid, &who.uuid, &conn).await.unwrap());
        }
        assert!(OrgExtensionInventory::enabled(&fabrikam.uuid, &conn).await.unwrap());
        assert_eq!(turn(&fabrikam, false, &boss, &conn).await, ExtensionSwitched::Changed);
        assert_eq!(msp_entries(&fabrikam, &conn).await, [Some("off".to_owned())]);
    }

    #[rocket::async_test]
    async fn only_a_confirmed_members_own_organizations_with_it_on_see_their_computers() {
        let conn = DbPool::for_test().await;
        let ana = person("ana", &conn).await;
        let family = organization("Family", &conn).await;
        let contoso = business("Contoso", &conn).await;
        member(&ana, &family, &conn).await;
        assert!(ExtensionReport::seen_by(&ana.uuid, &conn).await.unwrap().is_empty());
        member(&ana, &contoso, &conn).await;
        assert_eq!(ExtensionReport::seen_by(&ana.uuid, &conn).await.unwrap(), vec![contoso.uuid.clone()]);

        // Invited, accepted, or revoked: not yet, or no longer.
        let ben = person("ben", &conn).await;
        for status in [MembershipStatus::Invited, MembershipStatus::Accepted, MembershipStatus::Revoked] {
            let joined = join(&ben, &contoso, MembershipType::User, status, &conn).await;
            assert!(ExtensionReport::seen_by(&ben.uuid, &conn).await.unwrap().is_empty());
            joined.delete(&conn).await.unwrap();
        }

        // An MSP's person in a client: the client never sees their computers.
        let tech = person("tech", &conn).await;
        let through_msp = join(&tech, &contoso, MembershipType::Admin, MembershipStatus::Confirmed, &conn).await;
        let msp = Msp::new("Northwind IT".to_owned());
        msp.insert(&conn).await.unwrap();
        MspMembership::new(through_msp.uuid.clone(), msp.uuid.clone()).insert(&conn).await.unwrap();
        assert!(ExtensionReport::seen_by(&tech.uuid, &conn).await.unwrap().is_empty());
        let ignored = send(&tech, 9, json!([lastpass()]), 1, &conn).await;
        assert!(!ignored.kept && ignored.seen_by.is_empty() && ignored.alerts == 0);
        assert_eq!(reported(&tech, &conn).await, 0);
    }

    /// A read replaces this computer's last one only if it's newer: one that
    /// took longer on the way is kept out, and the answer says which read
    /// the server has.
    #[rocket::async_test]
    async fn only_a_newer_read_replaces_the_last() {
        let conn = DbPool::for_test().await;
        let ana = person("ana", &conn).await;
        let contoso = business("Contoso", &conn).await;
        member(&ana, &contoso, &conn).await;
        let first = send(&ana, 1, json!([lastpass()]), 5, &conn).await;
        assert!(first.kept && first.newer.is_none());
        let late = send(&ana, 1, json!([]), 4, &conn).await;
        assert_eq!((late.kept, late.newer), (true, Some(5)));
        let same = send(&ana, 1, json!([]), 5, &conn).await;
        assert_eq!(same.newer, Some(5));
        let kept = ExtensionReport::find_by_users(vec![ana.uuid.clone()], &conn).await.unwrap();
        assert_eq!((kept.len(), kept[0].revision), (1, 5));
        assert_eq!(kept[0].profiles().unwrap()[0]["extensions"][0]["id"], json!("hdokiejnpimakedhajhdlcegeplioahd"));
        let next = send(&ana, 1, json!([]), 6, &conn).await;
        assert!(next.newer.is_none());
        let kept = ExtensionReport::find_by_users(vec![ana.uuid.clone()], &conn).await.unwrap();
        assert_eq!((kept[0].revision, kept[0].profiles().unwrap()[0]["extensions"].clone()), (6, json!([])));
        // Another computer of hers has a count of its own.
        assert!(send(&ana, 2, json!([]), 1, &conn).await.newer.is_none());
        assert_eq!(reported(&ana, &conn).await, 2);
    }

    /// When the organizations that see someone change, what was read for the
    /// ones before is shown to nobody and goes, and their apps send a fresh
    /// one: a new viewer never sees what was read before it could see, and
    /// one that stops seeing takes the read made with it along.
    #[rocket::async_test]
    async fn a_new_viewer_never_inherits_an_older_read() {
        let conn = DbPool::for_test().await;
        let owner = person("owner", &conn).await;
        let ana = person("ana", &conn).await;
        let acme = business("Acme", &conn).await;
        let baker = organization("Baker", &conn).await;
        for org in [&acme, &baker] {
            join(&owner, org, MembershipType::Owner, MembershipStatus::Confirmed, &conn).await;
            member(&ana, org, &conn).await;
        }
        // Her laptop reports while only Acme sees it.
        assert!(send(&ana, 1, json!([lastpass()]), 1, &conn).await.kept);
        assert_eq!(shown(&acme, &conn).await, ["ana@example.test"]);

        // Baker turns it on; then Acme turns it off. The laptop is offline:
        // Baker sees nothing of the read made for Acme, and it's gone.
        turn(&baker, true, &owner, &conn).await;
        assert!(shown(&baker, &conn).await.is_empty());
        assert!(shown(&acme, &conn).await.is_empty());
        turn(&acme, false, &owner, &conn).await;
        assert!(shown(&baker, &conn).await.is_empty());
        assert_eq!(reported(&ana, &conn).await, 0);

        // It syncs again: a fresh read, for Baker.
        let fresh = send(&ana, 1, json!([lastpass()]), 2, &conn).await;
        assert_eq!(fresh.seen_by, [baker.uuid.clone()]);
        assert_eq!(shown(&baker, &conn).await, ["ana@example.test"]);

        // Joining another organization that sees it, without a switch: the
        // read made for Baker alone is shown to neither until the next one.
        let carver = business("Carver", &conn).await;
        member(&ana, &carver, &conn).await;
        assert!(shown(&carver, &conn).await.is_empty());
        assert!(shown(&baker, &conn).await.is_empty());
        send(&ana, 1, json!([lastpass()]), 3, &conn).await;
        assert_eq!(shown(&carver, &conn).await, ["ana@example.test"]);
        assert_eq!(shown(&baker, &conn).await, ["ana@example.test"]);

        // Leaving one, or being revoked there, takes the read along.
        let mut in_carver = Membership::find_by_user_and_org(&ana.uuid, &carver.uuid, &conn).await.unwrap();
        assert!(in_carver.revoke());
        in_carver.save(&conn).await.unwrap();
        assert_eq!(reported(&ana, &conn).await, 0);
        send(&ana, 1, json!([lastpass()]), 4, &conn).await;
        Membership::find_by_user_and_org(&ana.uuid, &baker.uuid, &conn).await.unwrap().delete(&conn).await.unwrap();
        assert_eq!(reported(&ana, &conn).await, 0);
    }

    #[rocket::async_test]
    async fn an_alert_is_made_once_per_extension_per_computer() {
        let conn = DbPool::for_test().await;
        let ana = person("ana", &conn).await;
        let contoso = business("Contoso", &conn).await;
        let fabrikam = business("Fabrikam", &conn).await;
        let in_contoso = member(&ana, &contoso, &conn).await;
        member(&ana, &fabrikam, &conn).await;
        assert_eq!(send(&ana, 1, json!([lastpass()]), 1, &conn).await.alerts, 2);
        // Again, or after it's gone and back: nothing new.
        assert_eq!(send(&ana, 1, json!([]), 2, &conn).await.alerts, 0);
        assert_eq!(send(&ana, 1, json!([lastpass()]), 3, &conn).await.alerts, 0);
        // Another computer gets its own.
        assert_eq!(send(&ana, 2, json!([lastpass()]), 1, &conn).await.alerts, 2);
        let made = events(&contoso, EventType::KeykeeperExtensionFlagged, &conn).await;
        assert_eq!(made.len(), 2);
        assert_eq!(
            made[0].as_deref(),
            Some(
                "LastPass 4.150.0 (hdokiejnpimakedhajhdlcegeplioahd) in Chrome on DESKTOP-7Q2: another password \
                 manager, access to all sites"
            )
        );
        let (org, member_id) = (contoso.uuid.clone(), in_contoso.uuid.clone());
        let about: Vec<(Option<MembershipId>, Option<UserId>, Option<i32>)> = conn
            .run(move |c| {
                event::table
                    .filter(event::org_uuid.eq(org))
                    .filter(event::event_type.eq(EventType::KeykeeperExtensionFlagged as i32))
                    .select((event::org_user_uuid, event::act_user_uuid, event::device_type))
                    .load(c)
            })
            .await
            .unwrap();
        assert!(about.iter().all(|a| *a == (Some(member_id.clone()), Some(ana.uuid.clone()), Some(6))), "{about:?}");
        assert!(ExtensionAlert::of(&contoso.uuid, &conn).await.iter().all(|a| a.alerted_at.is_some()));
    }

    /// A report makes at most 20 events in each organization that sees it.
    /// The rest wait and go out once, with that organization's next report,
    /// as they were seen, even if the extension was removed in between.
    #[rocket::async_test]
    async fn twenty_alerts_a_report_and_the_rest_with_the_next() {
        let conn = DbPool::for_test().await;
        let ana = person("ana", &conn).await;
        let (acme, baker) = (business("Acme", &conn).await, business("Baker", &conn).await);
        for org in [&acme, &baker] {
            member(&ana, org, &conn).await;
        }
        let flagged: Vec<Value> = (0..=MOST_EXTENSION_ALERTS).map(sideloaded).collect();
        assert_eq!(send(&ana, 1, json!(flagged), 1, &conn).await.alerts, 2 * MOST_EXTENSION_ALERTS);
        for org in [&acme, &baker] {
            assert_eq!(events(org, EventType::KeykeeperExtensionFlagged, &conn).await.len(), MOST_EXTENSION_ALERTS);
        }
        let waiting: Vec<String> = ExtensionAlert::of(&acme.uuid, &conn)
            .await
            .into_iter()
            .filter(|a| a.alerted_at.is_none())
            .map(|a| a.extension_id)
            .collect();
        assert_eq!(waiting.len(), 1);

        // It's removed before the next report, which makes the waiting one's
        // event, as it was seen, once.
        let rest: Vec<Value> = flagged.into_iter().filter(|e| e["id"] != json!(waiting[0])).collect();
        assert_eq!(send(&ana, 1, json!(rest), 2, &conn).await.alerts, 2);
        for org in [&acme, &baker] {
            let made = events(org, EventType::KeykeeperExtensionFlagged, &conn).await;
            assert_eq!(made.len(), MOST_EXTENSION_ALERTS + 1);
            assert_eq!(made.iter().filter(|d| d.as_deref().unwrap_or_default().contains(&waiting[0])).count(), 1);
        }
        assert_eq!(send(&ana, 1, json!([]), 3, &conn).await.alerts, 0);
        // Each at its own time, so the log's pages, which go by time, keep
        // them all.
        let (org, kind) = (acme.uuid.clone(), EventType::KeykeeperExtensionFlagged as i32);
        let dates: Vec<NaiveDateTime> = conn
            .run(move |c| {
                event::table
                    .filter(event::org_uuid.eq(org))
                    .filter(event::event_type.eq(kind))
                    .select(event::event_date)
                    .load(c)
            })
            .await
            .unwrap();
        assert_eq!(dates.iter().collect::<HashSet<_>>().len(), MOST_EXTENSION_ALERTS + 1);
    }

    /// A shared computer is one computer, with a dated report for each person
    /// who reported from it; an MSP's person's computer is never the
    /// client's.
    #[rocket::async_test]
    async fn a_clients_summary_counts_its_own_peoples_computers_once_each() {
        let conn = DbPool::for_test().await;
        let msp = Msp::new("Northwind IT".to_owned());
        msp.insert(&conn).await.unwrap();
        let contoso = msp_client("Contoso", &msp, None, &conn).await;
        let ana = person("ana", &conn).await;
        member(&ana, &contoso, &conn).await;
        let bo = person("bo", &conn).await;
        member(&bo, &contoso, &conn).await;
        let tech = person("tech", &conn).await;
        let theirs = join(&tech, &contoso, MembershipType::Admin, MembershipStatus::Confirmed, &conn).await;
        MspMembership::new(theirs.uuid.clone(), msp.uuid.clone()).insert(&conn).await.unwrap();

        let cookies = json!({
            "id": "abcdefghijklmnopabcdefghijklmnop", "name": "Cookie Jar", "version": "1.0",
            "source": "sideloaded", "enabled": false, "permissions": ["cookies"], "hosts": [],
            "flags": ["cookies", "sideloaded"],
        });
        let plain = json!({
            "id": "ddkjiahejlhfcafbddmgiahcphecmpfh", "name": "uBlock Origin Lite", "version": "2025.1.1",
            "source": "store", "enabled": true, "permissions": [], "hosts": [], "flags": [],
        });
        send(&ana, 1, json!([lastpass(), plain]), 1, &conn).await;
        // Bo's computer's read was cut short.
        ExtensionReport::accept(&from(&bo, 2), &read(json!([cookies]), 1, false), true, &conn).await.unwrap();
        // Ana and Bo share a computer too.
        send(&bo, 1, json!([lastpass()]), 1, &conn).await;
        // The MSP's own person's computer is never the client's.
        assert!(!send(&tech, 3, json!([lastpass()]), 1, &conn).await.kept);

        assert_eq!(
            client_summary(&contoso.uuid, &conn).await.unwrap(),
            json!({
                "organizationId": contoso.uuid, "on": true, "computers": 2, "incomplete": 1, "flagged": 2,
                "passwordManagers": 1, "computersWithPasswordManagers": 1,
            })
        );
        let rows = computer_rows(&contoso.uuid, &conn).await.unwrap().unwrap();
        assert_eq!(rows.len(), 3);
        let shared: Vec<&Value> = rows.iter().filter(|r| r["deviceId"] == json!(device(1))).collect();
        assert_eq!(shared.len(), 2);
        assert!(rows.iter().all(|r| r["email"] != json!("tech@example.test")), "{rows:?}");
        for row in &rows {
            let mut keys: Vec<&str> = row.as_object().unwrap().keys().map(String::as_str).collect();
            keys.sort_unstable();
            assert_eq!(
                keys,
                [
                    "complete",
                    "completeAt",
                    "computer",
                    "deviceId",
                    "deviceType",
                    "email",
                    "memberId",
                    "name",
                    "profiles",
                    "reportedAt"
                ]
            );
        }
    }

    /// "No extensions" only after a complete read: an incomplete one keeps
    /// the time of the last complete read, and a kept report that can't be
    /// read is incomplete too.
    #[rocket::async_test]
    async fn an_incomplete_read_keeps_the_last_complete_time() {
        let conn = DbPool::for_test().await;
        let ana = person("ana", &conn).await;
        let contoso = business("Contoso", &conn).await;
        member(&ana, &contoso, &conn).await;
        let row = async || computer_rows(&contoso.uuid, &conn).await.unwrap().unwrap()[0].clone();
        send(&ana, 1, json!([lastpass()]), 1, &conn).await;
        let whole = row().await;
        assert_eq!(whole["complete"], json!(true));
        assert_eq!(whole["completeAt"], whole["reportedAt"]);

        ExtensionReport::accept(&from(&ana, 1), &read(json!([]), 2, false), true, &conn).await.unwrap();
        let cut = row().await;
        assert_eq!(cut["complete"], json!(false));
        assert_eq!(cut["completeAt"], whole["completeAt"]);
        assert_eq!(cut["profiles"][0]["extensions"], json!([]));

        let user = ana.uuid.clone();
        conn.run(move |c| {
            diesel::update(keykeeper_extension_reports::table.filter(keykeeper_extension_reports::user_uuid.eq(user)))
                .set((
                    keykeeper_extension_reports::report.eq("not a report"),
                    keykeeper_extension_reports::complete.eq(true),
                ))
                .execute(c)
        })
        .await
        .unwrap();
        let unreadable = row().await;
        assert_eq!((unreadable["complete"].clone(), unreadable["profiles"].clone()), (json!(false), json!([])));
        assert_eq!(client_summary(&contoso.uuid, &conn).await.unwrap()["incomplete"], json!(1));

        send(&ana, 1, json!([]), 3, &conn).await;
        let again = row().await;
        assert_eq!(again["complete"], json!(true));
        assert_eq!(again["completeAt"], again["reportedAt"]);
    }

    /// An MSP's person with an organization of their own: the client never
    /// counts them, not even as they leave it, and their own organization
    /// keeps seeing their computer.
    #[rocket::async_test]
    async fn an_msps_person_is_never_the_clients_own_even_as_they_leave() {
        let conn = DbPool::for_test().await;
        let msp = Msp::new("Northwind IT".to_owned());
        msp.insert(&conn).await.unwrap();
        let client = msp_client("Contoso", &msp, None, &conn).await;
        let own = business("Tech's Own", &conn).await;
        let tech = person("tech", &conn).await;
        member(&tech, &own, &conn).await;
        let theirs = join(&tech, &client, MembershipType::Admin, MembershipStatus::Confirmed, &conn).await;
        MspMembership::new(theirs.uuid.clone(), msp.uuid.clone()).insert(&conn).await.unwrap();
        assert_eq!(send(&tech, 1, json!([lastpass()]), 1, &conn).await.seen_by, [own.uuid.clone()]);
        let check = async || {
            assert!(shown(&client, &conn).await.is_empty());
            assert_eq!(client_summary(&client.uuid, &conn).await.unwrap()["computers"], json!(0));
            assert_eq!(ExtensionReport::seen_by(&tech.uuid, &conn).await.unwrap(), [own.uuid.clone()]);
            assert_eq!(shown(&own, &conn).await, ["tech@example.test"]);
        };
        check().await;
        theirs.delete(&conn).await.unwrap();
        check().await;
    }

    /// A read that fails is an error: never an empty list, nobody, or a
    /// direct admin. Nothing changes, and what's kept stays.
    #[rocket::async_test]
    async fn a_failed_read_is_an_error_and_changes_nothing() {
        let conn = DbPool::for_test().await;
        let msp = Msp::new("Northwind IT".to_owned());
        msp.insert(&conn).await.unwrap();
        let client = msp_client("Contoso", &msp, None, &conn).await;
        let boss = person("boss", &conn).await;
        let theirs = join(&boss, &client, MembershipType::Owner, MembershipStatus::Confirmed, &conn).await;
        MspMembership::new(theirs.uuid.clone(), msp.uuid.clone()).insert(&conn).await.unwrap();
        MspStaff::new(msp.uuid.clone(), boss.uuid.clone(), MspRole::Admin).insert(&conn).await.unwrap();
        let ana = person("ana", &conn).await;
        member(&ana, &client, &conn).await;
        // Bo's only viewer is a business, on by its preset.
        let bo = person("bo", &conn).await;
        let own = business("Bo's", &conn).await;
        member(&bo, &own, &conn).await;
        send(&ana, 1, json!([lastpass()]), 1, &conn).await;
        send(&bo, 2, json!([lastpass()]), 1, &conn).await;

        // The MSP admin's role can't be read: no yes and no change.
        sql("ALTER TABLE msp_staff RENAME TO msp_staff_away", &conn).await;
        assert!(OrgExtensionInventory::may_switch(&client.uuid, &boss.uuid, &conn).await.is_err());
        assert!(OrgExtensionInventory::switch(&client.uuid, false, &actor(&boss), true, &conn).await.is_err());
        sql("ALTER TABLE msp_staff_away RENAME TO msp_staff", &conn).await;
        assert!(OrgExtensionInventory::enabled(&client.uuid, &conn).await.unwrap());

        // Which memberships are an MSP's can't be read: no page, no summary,
        // nobody seeing, and the reports stay.
        sql("ALTER TABLE msp_memberships RENAME TO msp_memberships_away", &conn).await;
        assert!(computer_rows(&client.uuid, &conn).await.is_err());
        assert!(client_summary(&client.uuid, &conn).await.is_err());
        assert!(ExtensionReport::seen_by(&ana.uuid, &conn).await.is_err());
        assert!(ExtensionReport::accept(&from(&ana, 1), &inventory(json!([]), 2), true, &conn).await.is_err());
        assert!(ExtensionReport::forget_out_of_scope(&ana.uuid, &conn).await.is_err());
        sql("ALTER TABLE msp_memberships_away RENAME TO msp_memberships", &conn).await;

        // Bo's organization's preset can't be read: it isn't "off", and his
        // report stays.
        sql("ALTER TABLE org_setups RENAME TO org_setups_away", &conn).await;
        assert!(OrgExtensionInventory::enabled(&own.uuid, &conn).await.is_err());
        assert!(ExtensionReport::accept(&from(&bo, 2), &inventory(json!([]), 2), true, &conn).await.is_err());
        assert!(ExtensionReport::forget_out_of_scope(&bo.uuid, &conn).await.is_err());
        sql("ALTER TABLE org_setups_away RENAME TO org_setups", &conn).await;

        for (who, org) in [(&ana, &client), (&bo, &own)] {
            let kept = ExtensionReport::find_by_users(vec![who.uuid.clone()], &conn).await.unwrap();
            assert_eq!((kept.len(), kept[0].revision), (1, 1));
            assert_eq!(shown(org, &conn).await.len(), 1);
        }
    }

    async fn headers(user: &User, conn: &DbConn) -> Headers {
        Headers {
            host: "https://127.0.0.1".to_owned(),
            device: Device::new(
                DeviceId::from(format!("device-{}", user.uuid)),
                user.uuid.clone(),
                "test".to_owned(),
                9,
            ),
            user: User::find_by_uuid(&user.uuid, conn).await.unwrap(),
            ip: ClientIp {
                ip: "127.0.0.1".parse().unwrap(),
            },
        }
    }

    /// Its owner removes the MSP, as the route does.
    async fn remove_msp(org: &Organization, owner: &User, conn: &DbConn) {
        let client = MspClient::find_by_org(&org.uuid, conn).await.unwrap();
        let h = headers(owner, conn).await;
        super::super::keykeeper_msp::detach_msp(&org.uuid, client, &h, "client_removed_msp", conn).await.unwrap();
        OrgExtensionInventory::forget_unless_on(&org.uuid, conn).await.unwrap();
    }

    /// A client that saw its people's browser extensions only as its MSP's
    /// client stops when it removes the MSP, and what they sent goes: turned
    /// back on, it starts empty. With its own setting on, or the Business
    /// preset, it still sees them.
    #[rocket::async_test]
    async fn removing_the_msp_turns_off_what_only_it_turned_on() {
        let conn = DbPool::for_test().await;
        let msp = Msp::new("Northwind IT".to_owned());
        msp.insert(&conn).await.unwrap();
        let owner = person("owner", &conn).await;
        let other = business("Other", &conn).await;
        let mut n = 0;
        // (preset, its own setting on, the person seen by another too, still on after)
        for (preset, set_on, elsewhere, stays) in [
            (None, false, false, false),
            (None, false, true, false),
            (None, true, false, true),
            (Some("business"), false, false, true),
        ] {
            n += 1;
            let client = msp_client(&format!("Client {n}"), &msp, preset, &conn).await;
            join(&owner, &client, MembershipType::Owner, MembershipStatus::Confirmed, &conn).await;
            let ana = person(&format!("ana{n}"), &conn).await;
            member(&ana, &client, &conn).await;
            if elsewhere {
                member(&ana, &other, &conn).await;
            }
            if set_on {
                turn(&client, false, &owner, &conn).await;
                turn(&client, true, &owner, &conn).await;
            }
            assert!(send(&ana, n, json!([lastpass()]), 1, &conn).await.kept);
            remove_msp(&client, &owner, &conn).await;
            assert_eq!(OrgExtensionInventory::enabled(&client.uuid, &conn).await.unwrap(), stays, "{n}");
            if stays {
                assert_eq!(shown(&client, &conn).await.len(), 1, "{n}");
            } else {
                // What was read for it goes, even where another still sees
                // her: that one gets a fresh read.
                assert_eq!(reported(&ana, &conn).await, 0, "{n}");
                assert_eq!(turn(&client, true, &owner, &conn).await, ExtensionSwitched::Changed);
                assert!(shown(&client, &conn).await.is_empty(), "{n}");
            }
        }
    }

    /// An alert's mark and its event are written together: an event that
    /// can't be written leaves no mark, so the next report makes it.
    #[rocket::async_test]
    async fn an_alert_whose_event_fails_is_made_by_the_next_report() {
        let conn = DbPool::for_test().await;
        let ana = person("ana", &conn).await;
        let contoso = business("Contoso", &conn).await;
        member(&ana, &contoso, &conn).await;
        sql("CREATE TRIGGER no_events BEFORE INSERT ON event BEGIN SELECT RAISE(ABORT, 'no events'); END;", &conn)
            .await;
        assert!(
            ExtensionReport::accept(&from(&ana, 1), &inventory(json!([lastpass()]), 1), true, &conn).await.is_err()
        );
        assert!(ExtensionAlert::of(&contoso.uuid, &conn).await.is_empty());
        assert_eq!(reported(&ana, &conn).await, 0);
        sql("DROP TRIGGER no_events;", &conn).await;
        assert_eq!(send(&ana, 1, json!([lastpass()]), 1, &conn).await.alerts, 1);
        assert_eq!(send(&ana, 1, json!([lastpass()]), 2, &conn).await.alerts, 0);
        assert_eq!(ExtensionAlert::of(&contoso.uuid, &conn).await.len(), 1);
        assert_eq!(events(&contoso, EventType::KeykeeperExtensionFlagged, &conn).await.len(), 1);
    }

    /// A switch writes its setting, the cleanup of its people's reports, its
    /// event, and its MSP's entry together: one that fails at any of them
    /// changes nothing, and trying again does all of it, once.
    #[rocket::async_test]
    async fn a_switch_that_fails_partway_changes_nothing_and_a_retry_does_it_all() {
        let conn = DbPool::for_test().await;
        let msp = Msp::new("Northwind IT".to_owned());
        msp.insert(&conn).await.unwrap();
        let client = msp_client("Contoso", &msp, None, &conn).await;
        let owner = person("owner", &conn).await;
        join(&owner, &client, MembershipType::Owner, MembershipStatus::Confirmed, &conn).await;
        let (ana, bo) = (person("ana", &conn).await, person("bo", &conn).await);
        for (n, who) in [(1, &ana), (2, &bo)] {
            member(who, &client, &conn).await;
            send(who, n, json!([]), 1, &conn).await;
        }
        let failures: [(&'static str, &'static str); 3] = [
            (
                "CREATE TRIGGER fail_here BEFORE DELETE ON keykeeper_extension_reports WHEN OLD.device_uuid = \
                 '3a1b5c7d-0000-4000-8000-000000000002' BEGIN SELECT RAISE(ABORT, 'second'); END;",
                "DROP TRIGGER fail_here;",
            ),
            (
                "CREATE TRIGGER fail_here BEFORE INSERT ON event BEGIN SELECT RAISE(ABORT, 'event'); END;",
                "DROP TRIGGER fail_here;",
            ),
            (
                "CREATE TRIGGER fail_here BEFORE INSERT ON msp_events BEGIN SELECT RAISE(ABORT, 'msp'); END;",
                "DROP TRIGGER fail_here;",
            ),
        ];
        for (fail, fixed) in failures {
            sql(fail, &conn).await;
            assert!(OrgExtensionInventory::switch(&client.uuid, false, &actor(&owner), true, &conn).await.is_err());
            sql(fixed, &conn).await;
            assert!(OrgExtensionInventory::enabled(&client.uuid, &conn).await.unwrap());
            assert_eq!(reported(&ana, &conn).await + reported(&bo, &conn).await, 2);
            assert!(events(&client, EventType::KeykeeperExtensionInventoryOff, &conn).await.is_empty());
            assert!(msp_entries(&client, &conn).await.is_empty());
        }
        for answer in [ExtensionSwitched::Changed, ExtensionSwitched::Unchanged] {
            assert_eq!(turn(&client, false, &owner, &conn).await, answer);
            assert!(!OrgExtensionInventory::enabled(&client.uuid, &conn).await.unwrap());
            assert_eq!(reported(&ana, &conn).await + reported(&bo, &conn).await, 0);
            assert_eq!(events(&client, EventType::KeykeeperExtensionInventoryOff, &conn).await.len(), 1);
            assert_eq!(msp_entries(&client, &conn).await, [Some("off".to_owned())]);
        }
    }

    /// The people, organizations, and reports most of the tests at once use.
    struct Scene {
        owner: User,
        ana: User,
        acme: Organization,
    }

    async fn scene(conn: &DbConn) -> Scene {
        let owner = person("owner", conn).await;
        let ana = person("ana", conn).await;
        let msp = Msp::new("Northwind IT".to_owned());
        msp.insert(conn).await.unwrap();
        let acme = msp_client("Acme", &msp, None, conn).await;
        join(&owner, &acme, MembershipType::Owner, MembershipStatus::Confirmed, conn).await;
        member(&ana, &acme, conn).await;
        Scene {
            owner,
            ana,
            acme,
        }
    }

    /// Two owners turn it off at the same moment: one does, once, and the
    /// other finds it done.
    async fn two_switches_at_once(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let s = scene(&conn).await;
        let other = pool.get().await.unwrap();
        let (first, second) = (actor(&s.owner), actor(&s.owner));
        let (one, two) = tokio::join!(
            OrgExtensionInventory::switch(&s.acme.uuid, false, &first, true, &conn),
            OrgExtensionInventory::switch(&s.acme.uuid, false, &second, true, &other),
        );
        let mut answers = [one.unwrap(), two.unwrap()];
        answers.sort_by_key(|a| *a == ExtensionSwitched::Unchanged);
        assert_eq!(answers, [ExtensionSwitched::Changed, ExtensionSwitched::Unchanged]);
        assert_eq!(events(&s.acme, EventType::KeykeeperExtensionInventoryOff, &conn).await.len(), 1);
        assert_eq!(msp_entries(&s.acme, &conn).await.len(), 1);
    }

    /// The same report twice at once: one mark and one event, counted by the
    /// one that made it.
    async fn the_same_report_twice_at_once(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let s = scene(&conn).await;
        let other = pool.get().await.unwrap();
        let (reporter, report) = (from(&s.ana, 1), inventory(json!([lastpass()]), 1));
        let (one, two) = tokio::join!(
            ExtensionReport::accept(&reporter, &report, true, &conn),
            ExtensionReport::accept(&reporter, &report, true, &other),
        );
        assert_eq!(one.unwrap().alerts + two.unwrap().alerts, 1);
        assert_eq!(ExtensionAlert::of(&s.acme.uuid, &conn).await.len(), 1);
        assert_eq!(events(&s.acme, EventType::KeykeeperExtensionFlagged, &conn).await.len(), 1);
    }

    /// A report and a switch turning the organization off, each paused in
    /// its transaction while the other comes: whichever is first, nothing is
    /// kept after, and no alert is made after the switch.
    async fn a_report_and_a_switch_off_at_once(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let s = scene(&conn).await;

        // The switch first.
        let other = pool.another_request().await;
        OrgExtensionInventory::switch(&s.acme.uuid, false, &actor(&s.owner), true, &other).await.unwrap();
        let committed = other.commit_after(ANOTHER_SAVE);
        let late = ExtensionReport::accept(&from(&s.ana, 1), &inventory(json!([lastpass()]), 1), true, &conn).await;
        committed.await.unwrap();
        let late = late.unwrap();
        assert!(!late.kept && late.alerts == 0 && late.seen_by.is_empty(), "{late:?}");
        assert_eq!(reported(&s.ana, &conn).await, 0);
        assert!(ExtensionAlert::of(&s.acme.uuid, &conn).await.is_empty());

        // The report first.
        turn(&s.acme, true, &s.owner, &conn).await;
        let other = pool.another_request().await;
        ExtensionReport::accept(&from(&s.ana, 1), &inventory(json!([lastpass()]), 2), true, &other).await.unwrap();
        let committed = other.commit_after(ANOTHER_SAVE);
        let switched = OrgExtensionInventory::switch(&s.acme.uuid, false, &actor(&s.owner), true, &conn).await;
        committed.await.unwrap();
        assert_eq!(switched.unwrap(), ExtensionSwitched::Changed);
        assert_eq!(reported(&s.ana, &conn).await, 0);
    }

    /// A report and the person's removal, each paused while the other
    /// comes: whichever is first, nothing is kept after.
    async fn a_report_and_a_removal_at_once(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let s = scene(&conn).await;

        // The report first.
        let other = pool.another_request().await;
        ExtensionReport::accept(&from(&s.ana, 1), &inventory(json!([]), 1), true, &other).await.unwrap();
        let committed = other.commit_after(ANOTHER_SAVE);
        let membership = Membership::find_by_user_and_org(&s.ana.uuid, &s.acme.uuid, &conn).await.unwrap();
        let removed = membership.delete(&conn).await;
        committed.await.unwrap();
        removed.unwrap();
        assert_eq!(reported(&s.ana, &conn).await, 0);

        // The removal first.
        let joined = member(&s.ana, &s.acme, &conn).await;
        let other = pool.another_request().await;
        assert!(joined.remove(None, &other).await.unwrap());
        let committed = other.commit_after(ANOTHER_SAVE);
        let late = ExtensionReport::accept(&from(&s.ana, 1), &inventory(json!([]), 2), true, &conn).await;
        committed.await.unwrap();
        assert!(!late.unwrap().kept);
        assert_eq!(reported(&s.ana, &conn).await, 0);
    }

    /// A report and the person's revocation: the report first, then the
    /// revocation takes it along.
    async fn a_report_and_a_revocation_at_once(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let s = scene(&conn).await;
        let other = pool.another_request().await;
        ExtensionReport::accept(&from(&s.ana, 1), &inventory(json!([]), 1), true, &other).await.unwrap();
        let committed = other.commit_after(ANOTHER_SAVE);
        let mut membership = Membership::find_by_user_and_org(&s.ana.uuid, &s.acme.uuid, &conn).await.unwrap();
        assert!(membership.revoke());
        let revoked = membership.save(&conn).await;
        committed.await.unwrap();
        revoked.unwrap();
        assert_eq!(reported(&s.ana, &conn).await, 0);
    }

    /// The organization turns it on while a report from another of her
    /// computers waits: the report is kept for it, and the other computer's
    /// report, sent after, is kept beside it.
    async fn a_report_and_a_switch_on_at_once(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let s = scene(&conn).await;
        turn(&s.acme, false, &s.owner, &conn).await;
        assert!(!send(&s.ana, 1, json!([]), 1, &conn).await.kept);
        let other = pool.another_request().await;
        OrgExtensionInventory::switch(&s.acme.uuid, true, &actor(&s.owner), true, &other).await.unwrap();
        let committed = other.commit_after(ANOTHER_SAVE);
        let waited = ExtensionReport::accept(&from(&s.ana, 2), &inventory(json!([]), 1), true, &conn).await;
        committed.await.unwrap();
        assert!(waited.unwrap().kept);
        assert!(send(&s.ana, 1, json!([]), 2, &conn).await.kept);
        assert_eq!(reported(&s.ana, &conn).await, 2);
    }

    /// An older read paused before it's saved while a newer one from the same
    /// computer is: the newer one stays, with its time; and the other way
    /// round, the newer one replaces the older.
    async fn an_older_read_never_replaces_a_newer_one(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let s = scene(&conn).await;
        let other = pool.another_request().await;
        ExtensionReport::accept(&from(&s.ana, 1), &inventory(json!([lastpass()]), 2), true, &other).await.unwrap();
        let committed = other.commit_after(ANOTHER_SAVE);
        let older = ExtensionReport::accept(&from(&s.ana, 1), &inventory(json!([]), 1), true, &conn).await;
        committed.await.unwrap();
        assert_eq!(older.unwrap().newer, Some(2));
        let kept = ExtensionReport::find_by_users(vec![s.ana.uuid.clone()], &conn).await.unwrap();
        assert_eq!(kept[0].revision, 2);
        let reported_at = kept[0].reported_at;

        let other = pool.another_request().await;
        ExtensionReport::accept(&from(&s.ana, 1), &inventory(json!([]), 3), true, &other).await.unwrap();
        let committed = other.commit_after(ANOTHER_SAVE);
        let newer = ExtensionReport::accept(&from(&s.ana, 1), &inventory(json!([]), 4), true, &conn).await;
        committed.await.unwrap();
        assert!(newer.unwrap().newer.is_none());
        let kept = ExtensionReport::find_by_users(vec![s.ana.uuid.clone()], &conn).await.unwrap();
        assert_eq!(kept[0].revision, 4);
        assert!(kept[0].reported_at >= reported_at);
    }

    crate::on_each_database!(switches_at_once, 2, two_switches_at_once);
    crate::on_each_database!(reports_at_once, 2, the_same_report_twice_at_once);
    crate::on_each_database!(report_and_switch_off, 2, a_report_and_a_switch_off_at_once);
    crate::on_each_database!(report_and_removal, 2, a_report_and_a_removal_at_once);
    crate::on_each_database!(report_and_revocation, 2, a_report_and_a_revocation_at_once);
    crate::on_each_database!(report_and_switch_on, 2, a_report_and_a_switch_on_at_once);
    crate::on_each_database!(older_and_newer_reads, 2, an_older_read_never_replaces_a_newer_one);
}
