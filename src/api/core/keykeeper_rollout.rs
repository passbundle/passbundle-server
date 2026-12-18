// Keykeeper: the Rollout page. An MSP running a rollout, or a company running
// its own, sees per organization and per person whether people started using
// PassBundle and kept using it, and whom to go and help: who's invited,
// waiting, and joined; who signed in on the extension, the desktop app, and a
// phone; who's active this week, who stopped (nothing for 14 days or more),
// and who never started; who has two-step login and a way back. See
// DESIGN.md, "Rollout", in the meta repo.
//
// Everything here is read from what the server already keeps: memberships,
// devices, the organization's own event log (sign-ins, and views, copies,
// fills, and saves of its items), two-step login and recovery state, and
// "Members' own passwords". Nothing new is recorded, nothing about a personal
// account is read, and nothing names an item or a device.
//
// Who sees it: an organization's confirmed owners and admins, and custom
// roles with Access reports; and an MSP's staff for the clients they reach,
// by the same rule there. The page loads no items, so a "reports only" role
// sees who's using PassBundle without opening a password. The numbers about
// people's own passwords stay with owners and admins, as "Members' own
// passwords" decided. Everyone else gets "not found", never 401 or 403, on
// which the web vault signs out.

use std::collections::{HashMap, HashSet};

use chrono::{NaiveDateTime, Utc};
use rocket::{Route, http::Status, serde::json::Json};
use serde_json::{Value, json};

use crate::{
    CONFIG,
    api::{ApiResult, JsonResult},
    auth::Headers,
    db::{
        DbConn,
        models::{
            MemberHealth, Membership, MembershipId, MembershipStatus, MembershipType, MspClient, MspId,
            OrgMemberHealth, Organization, OrganizationId, UserId, keykeeper_roles,
            keykeeper_rollout::{self as rollout_db, DeviceSeen, Newest, Person},
            msp_memberships_among,
        },
    },
    util::format_date,
};

pub fn routes() -> Vec<Route> {
    routes![org_rollout, msp_rollout]
}

/// Active this week: something in the last 7 days.
const ACTIVE_DAYS: i64 = 7;
/// Stopped using it: nothing for 14 days or more.
const STOPPED_DAYS: i64 = 14;

/// What a person did in an organization, from its event log: signing in;
/// viewing one of its items or showing a secret in it; copying one; filling
/// one (and an HTTP sign-in from it); and saving one, new or edited. The
/// server records sign-ins and saves; the apps report views, copies, and
/// fills of the organization's items (upstream's client events).
const ACTIVITY: &[i32] = &[
    1000, // signed in
    1100, 1101, // saved a new item, edited one
    1107, 1108, 1109, 1110, 1117, 1121, 1122, 1124, 1126, 1128, 1130, 1132, // viewed, showed a secret
    1111, 1112, 1113, 1119, 1120, 1123, 1125, 1127, 1129, 1131, // copied
    1114, 1133, // filled
];

const NOT_FOUND: &str = "Organization not found";

/// One of an organization's own people, as the page needs them.
struct Member {
    id: MembershipId,
    user: UserId,
    status: i32,
    /// Enrolled in the organization's account recovery.
    org_can_recover: bool,
}

/// What an organization's page is worked out from.
struct Facts {
    /// Its own people: invited, waiting, and joined, never revoked and never
    /// an MSP's people.
    members: Vec<Member>,
    people: HashMap<UserId, Person>,
    devices: Vec<DeviceSeen>,
    two_step: HashSet<UserId>,
    codes: HashSet<UserId>,
    strict: HashSet<UserId>,
    newest: Vec<Newest>,
    joined: HashMap<MembershipId, NaiveDateTime>,
    shared_logins: usize,
    /// The server keeps an event log (`ORG_EVENTS_ENABLED`, on by default).
    event_log: bool,
}

/// A person's status on the page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Standing {
    Using,
    Stopped,
    NeverStarted,
    Invited,
    /// Accepted, waiting for an owner or admin to let them in.
    Waiting,
}

impl Standing {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Using => "using",
            Self::Stopped => "stopped",
            Self::NeverStarted => "neverStarted",
            Self::Invited => "invited",
            Self::Waiting => "waiting",
        }
    }

    /// Someone invited, waiting, or joined; once joined, by their last
    /// activity: none is "never started", 14 days or more ago "stopped".
    fn of(member_status: i32, last_active: Option<NaiveDateTime>, now: NaiveDateTime) -> Self {
        if member_status == MembershipStatus::Invited as i32 {
            return Self::Invited;
        }
        if member_status == MembershipStatus::Accepted as i32 {
            return Self::Waiting;
        }
        match last_active {
            None => Self::NeverStarted,
            Some(at) if (now - at).num_days() >= STOPPED_DAYS => Self::Stopped,
            Some(_) => Self::Using,
        }
    }
}

/// What kind of device a device type is, by upstream's device types.
const fn device_kind(atype: i32) -> &'static str {
    match atype {
        0 | 1 | 15 => "phone",
        2..=5 | 19 | 20 => "extension",
        6..=8 | 16 => "desktop",
        9..=14 | 17 | 18 | 26 => "web",
        _ => "other",
    }
}

/// Each person's newest activity: its event type and when. An event an app
/// dated later than now counts as now.
fn newest_by_person(newest: &[Newest], now: NaiveDateTime) -> HashMap<UserId, (i32, NaiveDateTime)> {
    let mut by: HashMap<UserId, (i32, NaiveDateTime)> = HashMap::new();
    for event in newest {
        let at = event.at.min(now);
        let newer = by.get(&event.user).is_none_or(|&(event_type, seen)| (at, event.event_type) > (seen, event_type));
        if newer {
            by.insert(event.user.clone(), (event.event_type, at));
        }
    }
    by
}

/// Each person's devices, one per device type with when it was last seen,
/// newest first.
fn devices_by_person(devices: &[DeviceSeen]) -> HashMap<UserId, Vec<(i32, NaiveDateTime)>> {
    let mut by: HashMap<UserId, Vec<(i32, NaiveDateTime)>> = HashMap::new();
    for device in devices {
        let seen = by.entry(device.user.clone()).or_default();
        if let Some(same) = seen.iter_mut().find(|(atype, _)| *atype == device.atype) {
            same.1 = same.1.max(device.last);
        } else {
            seen.push((device.atype, device.last));
        }
    }
    for seen in by.values_mut() {
        seen.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    }
    by
}

/// The page's numbers, added up over an organization's people.
#[derive(Default)]
struct Counts {
    invited: usize,
    waiting: usize,
    joined: usize,
    extension: usize,
    desktop: usize,
    phone: usize,
    active_week: usize,
    using: usize,
    stopped: usize,
    never_started: usize,
    two_step: usize,
    way_back: usize,
}

impl Counts {
    /// Counts one person. Set up, using it, and safer count only people who
    /// joined.
    fn add(&mut self, status: Standing, active_days: Option<i64>, kinds: &[&str], two_step: bool, way_back: bool) {
        match status {
            Standing::Invited => {
                self.invited += 1;
                return;
            }
            Standing::Waiting => {
                self.waiting += 1;
                return;
            }
            Standing::Using => self.using += 1,
            Standing::Stopped => self.stopped += 1,
            Standing::NeverStarted => self.never_started += 1,
        }
        self.joined += 1;
        self.extension += usize::from(kinds.contains(&"extension"));
        self.desktop += usize::from(kinds.contains(&"desktop"));
        self.phone += usize::from(kinds.contains(&"phone"));
        self.active_week += usize::from(active_days.is_some_and(|days| days < ACTIVE_DAYS));
        self.two_step += usize::from(two_step);
        self.way_back += usize::from(way_back);
    }
}

/// The page for one organization at `now`: its numbers and its people. A
/// person's last activity comes from the event log, or, on a server without
/// one, from their devices' last sign-in or session renewal.
fn work_out(facts: &Facts, now: NaiveDateTime) -> Value {
    let newest = newest_by_person(&facts.newest, now);
    let devices = devices_by_person(&facts.devices);
    let mut order: Vec<&Member> = facts.members.iter().collect();
    order.sort_by_cached_key(|m| facts.people.get(&m.user).map(|p| p.email.to_lowercase()));
    let mut counts = Counts::default();
    let mut members = Vec::with_capacity(order.len());
    for member in order {
        let seen: &[(i32, NaiveDateTime)] = devices.get(&member.user).map_or(&[][..], Vec::as_slice);
        let action = if facts.event_log {
            newest.get(&member.user).copied()
        } else {
            None
        };
        let last_active = if facts.event_log {
            action.map(|(_, at)| at)
        } else {
            seen.iter().map(|(_, at)| *at).max().map(|at| at.min(now))
        };
        let status = Standing::of(member.status, last_active, now);
        let two_step = facts.two_step.contains(&member.user);
        let code = facts.codes.contains(&member.user);
        let strict = facts.strict.contains(&member.user);
        let kinds: Vec<&str> = seen.iter().map(|(atype, _)| device_kind(*atype)).collect();
        counts.add(
            status,
            last_active.map(|at| (now - at).num_days()),
            &kinds,
            two_step,
            member.org_can_recover || code || strict,
        );
        let person = facts.people.get(&member.user);
        // Upstream names someone only once they've accepted.
        let name = person
            .filter(|_| member.status != MembershipStatus::Invited as i32)
            .map(|p| p.name.as_str())
            .filter(|name| !name.is_empty());
        let device_rows: Vec<Value> = seen
            .iter()
            .map(|(atype, last)| json!({ "type": atype, "kind": device_kind(*atype), "lastSeenAt": format_date(last) }))
            .collect();
        members.push(json!({
            "memberId": member.id,
            "name": name,
            "email": person.map(|p| p.email.as_str()),
            "status": status.as_str(),
            "joinedAt": facts.joined.get(&member.id).map(format_date),
            "lastActiveAt": last_active.as_ref().map(format_date),
            "lastAction": action.map(|(event_type, at)| json!({ "type": event_type, "at": format_date(&at) })),
            "devices": device_rows,
            "twoStep": two_step,
            "wayBack": { "organization": member.org_can_recover, "code": code, "strict": strict },
        }));
    }
    json!({
        "eventLog": facts.event_log,
        "people": { "invited": counts.invited, "waiting": counts.waiting, "joined": counts.joined },
        "setUp": { "extension": counts.extension, "desktop": counts.desktop, "phone": counts.phone },
        "movedIn": { "sharedLogins": facts.shared_logins },
        "using": {
            "activeWeek": counts.active_week,
            "using": counts.using,
            "stopped": counts.stopped,
            "neverStarted": counts.never_started,
            "waiting": counts.invited + counts.waiting,
        },
        "safer": { "twoStep": counts.two_step, "wayBack": counts.way_back },
        "members": members,
    })
}

/// Reads what an organization's page is worked out from.
async fn gather(org_id: &OrganizationId, conn: &DbConn) -> ApiResult<Facts> {
    let all: Vec<Membership> = Membership::find_by_org(org_id, conn)
        .await
        .into_iter()
        .filter(|m| m.status >= MembershipStatus::Invited as i32)
        .collect();
    let from_msp = msp_memberships_among(all.iter().map(|m| m.uuid.clone()).collect(), conn).await?;
    let members: Vec<Member> = all
        .into_iter()
        .filter(|m| !from_msp.contains(&m.uuid))
        .map(|m| Member {
            org_can_recover: m.reset_password_key.is_some(),
            id: m.uuid,
            user: m.user_uuid,
            status: m.status,
        })
        .collect();
    let users: Vec<UserId> = members.iter().map(|m| m.user.clone()).collect();
    Ok(Facts {
        people: rollout_db::people(users.clone(), conn).await?,
        devices: rollout_db::devices_of(users.clone(), conn).await?,
        two_step: rollout_db::with_two_step(users.clone(), conn).await?,
        codes: rollout_db::with_recovery_code(users.clone(), conn).await?,
        strict: rollout_db::with_strict(users, conn).await?,
        newest: rollout_db::newest_activity(org_id, ACTIVITY, conn).await?,
        joined: rollout_db::joined_at(org_id, conn).await?,
        shared_logins: rollout_db::logins_in_shared_folders(org_id, conn).await?,
        event_log: CONFIG.org_events_enabled(),
        members,
    })
}

/// "Members' own passwords" added up over the people who joined and whose
/// apps reported, for owners and admins, while the organization has it on.
async fn health(org_id: &OrganizationId, members: &[Member], conn: &DbConn) -> ApiResult<Value> {
    if !OrgMemberHealth::enabled(org_id, conn).await? {
        return Ok(json!({ "on": false, "reported": 0, "weak": 0, "reused": 0 }));
    }
    let joined: Vec<UserId> =
        members.iter().filter(|m| m.status == MembershipStatus::Confirmed as i32).map(|m| m.user.clone()).collect();
    let rows = MemberHealth::find_by_users(joined, conn).await?;
    let weak: i64 = rows.iter().map(|row| i64::from(row.weak)).sum();
    let reused: i64 = rows.iter().map(|row| i64::from(row.reused)).sum();
    Ok(json!({ "on": true, "reported": rows.len(), "weak": weak, "reused": reused }))
}

/// Who may see an organization's Rollout page, and how much of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Viewer {
    /// A confirmed owner or admin: all of it.
    OwnerOrAdmin,
    /// A confirmed custom role with Access reports: all but the numbers about
    /// people's own passwords.
    Reports,
}

/// Whether someone sees an organization's Rollout page, or why not, in the
/// words of the 404 they get: "You can't do that here." for a custom role
/// without Access reports (B30), "not found" for everyone else.
async fn viewer(org_id: &OrganizationId, user: &UserId, conn: &DbConn) -> Result<Viewer, &'static str> {
    let Some(member) = Membership::find_by_user_and_org(user, org_id, conn).await else {
        return Err(NOT_FOUND);
    };
    if member.status != MembershipStatus::Confirmed as i32 {
        return Err(NOT_FOUND);
    }
    if member.atype == MembershipType::Owner as i32 || member.atype == MembershipType::Admin as i32 {
        return Ok(Viewer::OwnerOrAdmin);
    }
    if member.atype != MembershipType::User as i32 {
        return Err(NOT_FOUND);
    }
    match keykeeper_roles::find(&member.uuid, conn).await {
        Some(role) if role.access_reports => Ok(Viewer::Reports),
        Some(_) => Err(keykeeper_roles::CANT_DO_THAT_HERE),
        None => Err(NOT_FOUND),
    }
}

/// An organization's page, as a viewer sees it at `now`.
async fn page(org: &Organization, viewer: Viewer, now: NaiveDateTime, conn: &DbConn) -> ApiResult<Value> {
    let facts = gather(&org.uuid, conn).await?;
    let mut view = work_out(&facts, now);
    view["object"] = json!("keykeeperRollout");
    view["organizationId"] = json!(org.uuid);
    view["name"] = json!(org.name);
    view["asOf"] = json!(format_date(&now));
    view["health"] = match viewer {
        Viewer::OwnerOrAdmin => health(&org.uuid, &facts.members, conn).await?,
        Viewer::Reports => Value::Null,
    };
    Ok(view)
}

/// An organization's Rollout page: its numbers and each of its own people.
#[get("/keykeeper/organizations/<org_id>/rollout")]
async fn org_rollout(org_id: OrganizationId, headers: Headers, conn: DbConn) -> JsonResult {
    let viewer = match viewer(&org_id, &headers.user.uuid, &conn).await {
        Ok(viewer) => viewer,
        Err(why) => err_code!(why, Status::NotFound.code),
    };
    let Some(org) = Organization::find_by_uuid(&org_id, &conn).await else {
        err_code!(NOT_FOUND, Status::NotFound.code)
    };
    Ok(Json(page(&org, viewer, Utc::now().naive_utc(), &conn).await?))
}

/// The clients of an MSP whose Rollout one of its staff sees: those they
/// reach (a technician limited to chosen clients reaches only those) where
/// their place sees it, as a client's own people's does. Anyone who isn't the
/// MSP's staff gets "not found", as for the rest of the MSP's API.
async fn msp_clients_seen(msp_id: &MspId, user: &UserId, conn: &DbConn) -> ApiResult<Vec<(OrganizationId, Viewer)>> {
    let staff = super::keykeeper_msp::staff_member(msp_id, user, conn).await?;
    let reach = staff.reach(conn).await;
    let mut seen = Vec::new();
    for client in MspClient::find_by_msp(msp_id, conn).await {
        if reach.as_ref().is_some_and(|r| !r.contains(&client.org_uuid)) {
            continue;
        }
        if let Ok(viewer) = viewer(&client.org_uuid, user, conn).await {
            seen.push((client.org_uuid, viewer));
        }
    }
    Ok(seen)
}

/// The MSP console's Rollout page: each client the person sees, with its
/// numbers. A client's people come from the organization's own route.
#[get("/keykeeper/msp/<msp_id>/rollout")]
async fn msp_rollout(msp_id: MspId, headers: Headers, conn: DbConn) -> JsonResult {
    let now = Utc::now().naive_utc();
    let mut data = Vec::new();
    for (org_id, viewer) in msp_clients_seen(&msp_id, &headers.user.uuid, &conn).await? {
        let Some(org) = Organization::find_by_uuid(&org_id, &conn).await else {
            continue;
        };
        let mut card = page(&org, viewer, now, &conn).await?;
        if let Some(fields) = card.as_object_mut() {
            fields.remove("members");
        }
        data.push(card);
    }
    Ok(Json(json!({ "object": "list", "data": data, "continuationToken": null })))
}

#[cfg(test)]
mod tests {
    use super::*;

    use chrono::{NaiveDate, TimeDelta};

    use crate::db::{
        DbPool,
        models::{
            Cipher, Collection, CollectionCipher, Device, DeviceId, Event, Msp, MspMembership, MspRole, MspStaff,
            TechnicianAccess, TwoFactor, TwoFactorType, User,
            keykeeper_recovery::{AccountRecovery, RecoveryCode},
            keykeeper_roles::CustomPermissions,
        },
    };

    fn now() -> NaiveDateTime {
        NaiveDate::from_ymd_opt(2026, 12, 17).unwrap().and_hms_opt(12, 0, 0).unwrap()
    }

    fn ago(days: i64, hours: i64) -> NaiveDateTime {
        now() - TimeDelta::try_days(days).unwrap() - TimeDelta::try_hours(hours).unwrap()
    }

    fn user(name: &str) -> UserId {
        UserId::from(format!("user-{name}"))
    }

    fn member(name: &str, status: MembershipStatus) -> Member {
        Member {
            id: MembershipId::from(format!("member-{name}")),
            user: user(name),
            status: status as i32,
            org_can_recover: false,
        }
    }

    fn facts(members: Vec<Member>) -> Facts {
        let people = members
            .iter()
            .map(|m| {
                let name = m.user.to_string().trim_start_matches("user-").to_owned();
                (
                    m.user.clone(),
                    Person {
                        email: format!("{name}@example.test"),
                        name,
                    },
                )
            })
            .collect();
        Facts {
            members,
            people,
            devices: Vec::new(),
            two_step: HashSet::new(),
            codes: HashSet::new(),
            strict: HashSet::new(),
            newest: Vec::new(),
            joined: HashMap::new(),
            shared_logins: 0,
            event_log: true,
        }
    }

    fn did(name: &str, event_type: i32, at: NaiveDateTime) -> Newest {
        Newest {
            user: user(name),
            event_type,
            at,
        }
    }

    fn device(name: &str, atype: i32, last: NaiveDateTime) -> DeviceSeen {
        DeviceSeen {
            user: user(name),
            atype,
            last,
        }
    }

    /// The person's row on the page, by email.
    fn row<'a>(page: &'a Value, name: &str) -> &'a Value {
        let email = format!("{name}@example.test");
        page["members"].as_array().unwrap().iter().find(|m| m["email"] == json!(email)).unwrap()
    }

    #[test]
    fn each_status_comes_from_the_last_activity_with_stopped_at_14_days() {
        let mut f = facts(vec![
            member("today", MembershipStatus::Confirmed),
            member("week", MembershipStatus::Confirmed),
            member("almost", MembershipStatus::Confirmed),
            member("fourteen", MembershipStatus::Confirmed),
            member("long", MembershipStatus::Confirmed),
            member("never", MembershipStatus::Confirmed),
            member("invited", MembershipStatus::Invited),
            member("waiting", MembershipStatus::Accepted),
        ]);
        f.newest = vec![
            did("today", 1114, ago(0, 2)),
            did("week", 1111, ago(6, 23)),
            did("almost", 1100, ago(13, 23)),
            did("fourteen", 1000, ago(14, 0)),
            did("long", 1107, ago(90, 0)),
            // Activity of someone invited or waiting doesn't make them joined.
            did("invited", 1000, ago(0, 1)),
            did("waiting", 1000, ago(0, 1)),
        ];
        let page = work_out(&f, now());
        let status = |name: &str| row(&page, name)["status"].as_str().unwrap().to_owned();
        assert_eq!(status("today"), "using");
        assert_eq!(status("week"), "using");
        // 13 days and 23 hours: still using it, though not this week.
        assert_eq!(status("almost"), "using");
        // Exactly 14 days: stopped.
        assert_eq!(status("fourteen"), "stopped");
        assert_eq!(status("long"), "stopped");
        assert_eq!(status("never"), "neverStarted");
        assert_eq!(status("invited"), "invited");
        assert_eq!(status("waiting"), "waiting");

        assert_eq!(page["people"], json!({ "invited": 1, "waiting": 1, "joined": 6 }));
        assert_eq!(
            page["using"],
            json!({ "activeWeek": 2, "using": 3, "stopped": 2, "neverStarted": 1, "waiting": 2 })
        );
        // Upstream names someone only once they've accepted.
        assert!(row(&page, "invited")["name"].is_null());
        assert_eq!(row(&page, "waiting")["name"], "waiting");
    }

    #[test]
    fn what_someone_last_did_is_their_newest_event_and_a_later_date_counts_as_now() {
        let mut f = facts(vec![member("ana", MembershipStatus::Confirmed), member("ben", MembershipStatus::Confirmed)]);
        f.newest = vec![
            did("ana", 1000, ago(3, 0)),
            did("ana", 1114, ago(1, 0)),
            did("ana", 1111, ago(2, 0)),
            // An app dated this a day ahead: it counts as now, never as later.
            did("ben", 1114, now() + TimeDelta::try_days(1).unwrap()),
        ];
        let page = work_out(&f, now());
        assert_eq!(row(&page, "ana")["lastAction"], json!({ "type": 1114, "at": format_date(&ago(1, 0)) }));
        assert_eq!(row(&page, "ana")["lastActiveAt"], json!(format_date(&ago(1, 0))));
        assert_eq!(row(&page, "ben")["lastActiveAt"], json!(format_date(&now())));
        assert_eq!(row(&page, "ben")["status"], "using");
    }

    #[test]
    fn set_up_counts_joined_people_by_the_kinds_of_device_they_signed_in_on() {
        let mut f = facts(vec![
            member("ana", MembershipStatus::Confirmed),
            member("ben", MembershipStatus::Confirmed),
            member("cy", MembershipStatus::Accepted),
        ]);
        f.devices = vec![
            // Ana: the Chrome extension twice (two installs), the Mac app, and an iPhone.
            device("ana", 2, ago(5, 0)),
            device("ana", 2, ago(1, 0)),
            device("ana", 7, ago(2, 0)),
            device("ana", 1, ago(3, 0)),
            // Ben: the web vault and Edge's extension.
            device("ben", 9, ago(0, 1)),
            device("ben", 5, ago(4, 0)),
            // Cy is waiting: not counted as set up.
            device("cy", 2, ago(0, 1)),
        ];
        let page = work_out(&f, now());
        assert_eq!(page["setUp"], json!({ "extension": 2, "desktop": 1, "phone": 1 }));
        // One per device type, newest first, by kind and never by name.
        assert_eq!(
            row(&page, "ana")["devices"],
            json!([
                { "type": 2, "kind": "extension", "lastSeenAt": format_date(&ago(1, 0)) },
                { "type": 7, "kind": "desktop", "lastSeenAt": format_date(&ago(2, 0)) },
                { "type": 1, "kind": "phone", "lastSeenAt": format_date(&ago(3, 0)) },
            ])
        );
        // With the event log on, a device's renewal isn't activity: an app
        // left open renews its session whether or not anyone uses it.
        assert_eq!(row(&page, "ben")["status"], "neverStarted");
        assert!(row(&page, "ben")["lastActiveAt"].is_null());
    }

    #[test]
    fn without_an_event_log_activity_is_the_devices_last_sign_in() {
        let mut f = facts(vec![
            member("ana", MembershipStatus::Confirmed),
            member("ben", MembershipStatus::Confirmed),
            member("cy", MembershipStatus::Confirmed),
        ]);
        f.event_log = false;
        f.devices = vec![device("ana", 2, ago(1, 0)), device("ben", 9, ago(20, 0))];
        let page = work_out(&f, now());
        assert_eq!(page["eventLog"], false);
        assert_eq!(row(&page, "ana")["status"], "using");
        assert_eq!(row(&page, "ben")["status"], "stopped");
        assert_eq!(row(&page, "cy")["status"], "neverStarted");
        assert!(row(&page, "ana")["lastAction"].is_null());
    }

    #[test]
    fn safer_counts_two_step_and_each_way_back_for_joined_people() {
        let mut org = member("org", MembershipStatus::Confirmed);
        org.org_can_recover = true;
        let mut waiting = member("waiting", MembershipStatus::Accepted);
        waiting.org_can_recover = true;
        let mut f = facts(vec![
            org,
            member("code", MembershipStatus::Confirmed),
            member("strict", MembershipStatus::Confirmed),
            member("none", MembershipStatus::Confirmed),
            waiting,
        ]);
        f.codes = HashSet::from([user("code")]);
        f.strict = HashSet::from([user("strict")]);
        f.two_step = HashSet::from([user("code"), user("none"), user("waiting")]);
        let page = work_out(&f, now());
        assert_eq!(page["safer"], json!({ "twoStep": 2, "wayBack": 3 }));
        assert_eq!(row(&page, "org")["wayBack"], json!({ "organization": true, "code": false, "strict": false }));
        assert_eq!(row(&page, "code")["wayBack"], json!({ "organization": false, "code": true, "strict": false }));
        assert_eq!(row(&page, "strict")["wayBack"], json!({ "organization": false, "code": false, "strict": true }));
        assert_eq!(row(&page, "none")["twoStep"], true);
        assert_eq!(row(&page, "org")["twoStep"], false);
    }

    #[test]
    fn device_kinds_follow_upstreams_device_types() {
        for (atype, kind) in [
            (0, "phone"),
            (1, "phone"),
            (15, "phone"),
            (2, "extension"),
            (3, "extension"),
            (5, "extension"),
            (19, "extension"),
            (20, "extension"),
            (6, "desktop"),
            (7, "desktop"),
            (8, "desktop"),
            (9, "web"),
            (10, "web"),
            (17, "web"),
            (23, "other"),
            (25, "other"),
        ] {
            assert_eq!(device_kind(atype), kind, "{atype}");
        }
    }

    #[test]
    fn both_routes_are_mounted() {
        let routes = crate::api::core_routes();
        for path in ["/keykeeper/organizations/<org_id>/rollout", "/keykeeper/msp/<msp_id>/rollout"] {
            assert!(
                routes
                    .iter()
                    .any(|r| r.method == rocket::http::Method::Get && r.uri.unmounted_origin.path().as_str() == path),
                "{path}"
            );
        }
    }

    // On a real database: what's read for an organization, and who sees it.

    async fn person(name: &str, conn: &DbConn) -> User {
        let mut account = User::new(&format!("{name}@example.test"), None);
        account.name = name.to_owned();
        account.save(conn).await.unwrap();
        account
    }

    async fn organization(name: &str, conn: &DbConn) -> Organization {
        let org = Organization::new(name.to_owned(), "billing@example.test", None, None);
        org.save(conn).await.unwrap();
        org
    }

    async fn join(
        account: &User,
        org: &Organization,
        atype: MembershipType,
        status: MembershipStatus,
        conn: &DbConn,
    ) -> Membership {
        let mut membership = Membership::new(account.uuid.clone(), org.uuid.clone(), None);
        membership.atype = atype as i32;
        membership.status = status as i32;
        membership.save(conn).await.unwrap();
        membership
    }

    /// An event in the organization's log by this person, at this time.
    async fn log(org: &Organization, by: &User, event_type: i32, at: NaiveDateTime, conn: &DbConn) {
        let mut event = Event::new(event_type, Some(at));
        event.org_uuid = Some(org.uuid.clone());
        event.user_uuid = Some(by.uuid.clone());
        event.act_user_uuid = Some(by.uuid.clone());
        event.save(conn).await.unwrap();
    }

    /// A device this person signed in on, last seen at this time.
    async fn sign_in(by: &User, atype: i32, last: NaiveDateTime, conn: &DbConn) {
        let mut seen =
            Device::new(DeviceId::from(crate::util::get_uuid()), by.uuid.clone(), "Device".to_owned(), atype);
        seen.updated_at = last;
        seen.save(false, conn).await.unwrap();
    }

    /// An item of the organization's, in these shared folders.
    async fn item(org: &Organization, atype: i32, folders: &[&Collection], trashed: bool, conn: &DbConn) {
        let mut cipher = Cipher::new(atype, "2.name".to_owned());
        cipher.organization_uuid = Some(org.uuid.clone());
        if trashed {
            cipher.deleted_at = Some(Utc::now().naive_utc());
        }
        cipher.save(conn).await.unwrap();
        for folder in folders {
            CollectionCipher::save(&cipher.uuid, &folder.uuid, conn).await.unwrap();
        }
    }

    #[rocket::async_test]
    async fn a_seeded_organization_is_counted_from_what_the_server_keeps() {
        let conn = DbPool::for_test().await;
        let contoso = organization("Contoso", &conn).await;
        let fabrikam = organization("Fabrikam", &conn).await;
        let owner = person("owner", &conn).await;
        join(&owner, &contoso, MembershipType::Owner, MembershipStatus::Confirmed, &conn).await;
        let ana = person("ana", &conn).await;
        let anas = join(&ana, &contoso, MembershipType::User, MembershipStatus::Confirmed, &conn).await;
        let ben = person("ben", &conn).await;
        join(&ben, &contoso, MembershipType::User, MembershipStatus::Confirmed, &conn).await;
        let cy = person("cy", &conn).await;
        join(&cy, &contoso, MembershipType::User, MembershipStatus::Confirmed, &conn).await;
        let dee = person("dee", &conn).await;
        join(&dee, &contoso, MembershipType::User, MembershipStatus::Invited, &conn).await;
        let eve = person("eve", &conn).await;
        join(&eve, &contoso, MembershipType::User, MembershipStatus::Accepted, &conn).await;
        // Revoked, and the MSP's technician: never on the page.
        let gone = person("gone", &conn).await;
        let mut gones = join(&gone, &contoso, MembershipType::User, MembershipStatus::Confirmed, &conn).await;
        assert!(gones.revoke());
        gones.save(&conn).await.unwrap();
        let tech = person("tech", &conn).await;
        let techs = join(&tech, &contoso, MembershipType::Admin, MembershipStatus::Confirmed, &conn).await;
        let msp = Msp::new("Northwind IT".to_owned());
        msp.insert(&conn).await.unwrap();
        MspMembership::new(techs.uuid.clone(), msp.uuid.clone()).insert(&conn).await.unwrap();

        let now = Utc::now().naive_utc();
        let days = |n: i64| now - TimeDelta::try_days(n).unwrap();
        // Ana filled a login yesterday; Ben signed in 20 days ago; Cy never
        // did anything. The technician's and Fabrikam's events don't count.
        log(&contoso, &ana, 1114, days(1), &conn).await;
        log(&contoso, &ana, 1000, days(3), &conn).await;
        log(&contoso, &ben, 1000, days(20), &conn).await;
        log(&contoso, &tech, 1114, days(0), &conn).await;
        log(&fabrikam, &cy, 1114, days(0), &conn).await;
        // Not activity: a member removed from the log's point of view.
        log(&contoso, &cy, 1503, days(0), &conn).await;
        // When Ana was let in.
        let mut confirmed = Event::new(1501, Some(days(30)));
        confirmed.org_uuid = Some(contoso.uuid.clone());
        confirmed.org_user_uuid = Some(anas.uuid.clone());
        confirmed.save(&conn).await.unwrap();

        sign_in(&ana, 2, days(1), &conn).await;
        sign_in(&ana, 0, days(2), &conn).await;
        sign_in(&ben, 6, days(20), &conn).await;
        sign_in(&eve, 2, days(0), &conn).await;

        TwoFactor::new(ana.uuid.clone(), TwoFactorType::Authenticator, String::new()).save(&conn).await.unwrap();
        RecoveryCode {
            user_uuid: ben.uuid.clone(),
            proof_hash: "hash".to_owned(),
            wrap: "wrap".to_owned(),
            created_at: now,
        }
        .save(&conn)
        .await
        .unwrap();
        let mut strict = AccountRecovery::new(&cy.uuid);
        strict.strict = true;
        strict.save(&conn).await.unwrap();

        // Logins in shared folders: two, once each, though one is in two
        // folders. Not a note, a login in the trash, one in no folder, or
        // another organization's.
        let shared = Collection::new(contoso.uuid.clone(), "2.shared".to_owned(), None);
        shared.save(&conn).await.unwrap();
        let other = Collection::new(contoso.uuid.clone(), "2.other".to_owned(), None);
        other.save(&conn).await.unwrap();
        let elsewhere = Collection::new(fabrikam.uuid.clone(), "2.elsewhere".to_owned(), None);
        elsewhere.save(&conn).await.unwrap();
        item(&contoso, 1, &[&shared, &other], false, &conn).await;
        item(&contoso, 1, &[&other], false, &conn).await;
        item(&contoso, 2, &[&shared], false, &conn).await;
        item(&contoso, 1, &[&shared], true, &conn).await;
        item(&contoso, 1, &[], false, &conn).await;
        item(&fabrikam, 1, &[&elsewhere], false, &conn).await;

        let f = gather(&contoso.uuid, &conn).await.unwrap();
        let page = work_out(&f, now);
        let emails: Vec<&str> =
            page["members"].as_array().unwrap().iter().map(|m| m["email"].as_str().unwrap()).collect();
        assert_eq!(
            emails,
            [
                "ana@example.test",
                "ben@example.test",
                "cy@example.test",
                "dee@example.test",
                "eve@example.test",
                "owner@example.test"
            ]
        );
        assert_eq!(page["people"], json!({ "invited": 1, "waiting": 1, "joined": 4 }));
        assert_eq!(page["setUp"], json!({ "extension": 1, "desktop": 1, "phone": 1 }));
        assert_eq!(page["movedIn"], json!({ "sharedLogins": 2 }));
        assert_eq!(
            page["using"],
            json!({ "activeWeek": 1, "using": 1, "stopped": 1, "neverStarted": 2, "waiting": 2 })
        );
        assert_eq!(page["safer"], json!({ "twoStep": 1, "wayBack": 2 }));

        let anas_row = row(&page, "ana");
        assert_eq!(anas_row["status"], "using");
        assert_eq!(anas_row["lastAction"]["type"], 1114);
        assert_eq!(anas_row["joinedAt"], json!(format_date(&days(30))));
        assert_eq!(anas_row["memberId"], json!(anas.uuid));
        assert_eq!(anas_row["name"], "ana");
        assert_eq!(row(&page, "ben")["status"], "stopped");
        assert_eq!(row(&page, "ben")["lastAction"]["type"], 1000);
        assert!(row(&page, "ben")["joinedAt"].is_null());
        assert_eq!(row(&page, "cy")["status"], "neverStarted");
        assert_eq!(row(&page, "cy")["wayBack"]["strict"], true);
        assert_eq!(row(&page, "eve")["status"], "waiting");
        // Nothing on the page names an item or a device, or a member's address.
        let text = page.to_string();
        for never in ["2.name", "2.shared", "Device", "tech@example.test", "gone@example.test"] {
            assert!(!text.contains(never), "{never}");
        }
    }

    /// A custom role with these permissions, as the member dialog gives one.
    async fn custom(account: &User, org: &Organization, reports: bool, conn: &DbConn) {
        let membership = join(account, org, MembershipType::User, MembershipStatus::Confirmed, conn).await;
        let role = CustomPermissions {
            access_reports: reports,
            access_event_logs: !reports,
            ..CustomPermissions::default()
        };
        keykeeper_roles::set(&membership.uuid, Some(&role), conn).await.unwrap();
    }

    #[rocket::async_test]
    async fn owners_admins_and_custom_roles_with_access_reports_see_it_and_nobody_else() {
        let conn = DbPool::for_test().await;
        let contoso = organization("Contoso", &conn).await;
        let fabrikam = organization("Fabrikam", &conn).await;

        for (name, atype, status, expected) in [
            ("owner", MembershipType::Owner, MembershipStatus::Confirmed, Some(Viewer::OwnerOrAdmin)),
            ("admin", MembershipType::Admin, MembershipStatus::Confirmed, Some(Viewer::OwnerOrAdmin)),
            ("manager", MembershipType::Manager, MembershipStatus::Confirmed, None),
            ("member", MembershipType::User, MembershipStatus::Confirmed, None),
            ("invited", MembershipType::Admin, MembershipStatus::Invited, None),
            ("waiting", MembershipType::Admin, MembershipStatus::Accepted, None),
            ("revoked", MembershipType::Admin, MembershipStatus::Revoked, None),
        ] {
            let who = person(name, &conn).await;
            join(&who, &contoso, atype, status, &conn).await;
            assert_eq!(viewer(&contoso.uuid, &who.uuid, &conn).await.ok(), expected, "{name}");
            assert_eq!(viewer(&fabrikam.uuid, &who.uuid, &conn).await, Err(NOT_FOUND), "{name} in another");
        }

        // A custom role with Access reports sees it, without the numbers about
        // people's own passwords; one without gets "You can't do that here."
        let reports = person("reports", &conn).await;
        custom(&reports, &contoso, true, &conn).await;
        assert_eq!(viewer(&contoso.uuid, &reports.uuid, &conn).await, Ok(Viewer::Reports));
        let events = person("events", &conn).await;
        custom(&events, &contoso, false, &conn).await;
        assert_eq!(viewer(&contoso.uuid, &events.uuid, &conn).await, Err(keykeeper_roles::CANT_DO_THAT_HERE));

        let page_for_reports = page(&contoso, Viewer::Reports, Utc::now().naive_utc(), &conn).await.unwrap();
        assert!(page_for_reports["health"].is_null());
        let page_for_owner = page(&contoso, Viewer::OwnerOrAdmin, Utc::now().naive_utc(), &conn).await.unwrap();
        assert_eq!(page_for_owner["health"]["on"], false);
    }

    /// A client of the MSP, as keykeeper_member_health's tests make one:
    /// MspClient::new seals an install token with the server's keys, which
    /// tests don't load.
    async fn msp_client(name: &str, msp: &Msp, conn: &DbConn) -> Organization {
        let org = organization(name, conn).await;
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

    async fn staff(name: &str, msp: &Msp, role: MspRole, conn: &DbConn) -> User {
        let account = person(name, conn).await;
        MspStaff::new(msp.uuid.clone(), account.uuid.clone(), role).insert(conn).await.unwrap();
        account
    }

    async fn through(msp: &Msp, account: &User, org: &Organization, atype: MembershipType, conn: &DbConn) {
        let membership = join(account, org, atype, MembershipStatus::Confirmed, conn).await;
        MspMembership::new(membership.uuid.clone(), msp.uuid.clone()).insert(conn).await.unwrap();
    }

    async fn seen_in_console(msp: &Msp, account: &User, conn: &DbConn) -> Result<HashSet<OrganizationId>, String> {
        msp_clients_seen(&msp.uuid, &account.uuid, conn)
            .await
            .map(|seen| seen.into_iter().map(|(org, _)| org).collect())
            .map_err(|e| e.message().to_owned())
    }

    fn set(orgs: &[&Organization]) -> Result<HashSet<OrganizationId>, String> {
        Ok(orgs.iter().map(|o| o.uuid.clone()).collect())
    }

    #[rocket::async_test]
    async fn an_msps_staff_see_only_the_clients_they_reach_where_their_role_sees_it() {
        let conn = DbPool::for_test().await;
        let northwind = Msp::new("Northwind IT".to_owned());
        northwind.insert(&conn).await.unwrap();
        let litware = Msp::new("Litware IT".to_owned());
        litware.insert(&conn).await.unwrap();
        let contoso = msp_client("Contoso", &northwind, &conn).await;
        let fabrikam = msp_client("Fabrikam", &northwind, &conn).await;
        let woodgrove = msp_client("Woodgrove", &litware, &conn).await;

        let admin = staff("admin", &northwind, MspRole::Admin, &conn).await;
        for org in [&contoso, &fabrikam] {
            through(&northwind, &admin, org, MembershipType::Owner, &conn).await;
        }
        assert_eq!(seen_in_console(&northwind, &admin, &conn).await, set(&[&contoso, &fabrikam]));

        // A technician assigned to Fabrikam only.
        let tech = staff("tech", &northwind, MspRole::Technician, &conn).await;
        let mut record = MspStaff::find(&northwind.uuid, &tech.uuid, &conn).await.unwrap();
        let only_fabrikam = TechnicianAccess {
            all_clients: false,
            clients: vec![fabrikam.uuid.clone()],
            ..TechnicianAccess::default()
        };
        record.set_access(&only_fabrikam, &conn).await.unwrap();
        through(&northwind, &tech, &fabrikam, MembershipType::Admin, &conn).await;
        join(&tech, &contoso, MembershipType::Admin, MembershipStatus::Confirmed, &conn).await;
        assert_eq!(seen_in_console(&northwind, &tech, &conn).await, set(&[&fabrikam]));

        // A technician whose role in a client is a custom one: with Access
        // reports they see it, without it they don't.
        let helpdesk = staff("helpdesk", &northwind, MspRole::Technician, &conn).await;
        let reporter = staff("reporter", &northwind, MspRole::Technician, &conn).await;
        for (who, reports) in [(&helpdesk, false), (&reporter, true)] {
            let membership = join(who, &contoso, MembershipType::User, MembershipStatus::Confirmed, &conn).await;
            MspMembership::new(membership.uuid.clone(), northwind.uuid.clone()).insert(&conn).await.unwrap();
            let role = CustomPermissions {
                manage_users: !reports,
                access_reports: reports,
                ..CustomPermissions::default()
            };
            keykeeper_roles::set(&membership.uuid, Some(&role), &conn).await.unwrap();
        }
        assert_eq!(seen_in_console(&northwind, &helpdesk, &conn).await, set(&[]));
        assert_eq!(seen_in_console(&northwind, &reporter, &conn).await, set(&[&contoso]));

        // Another MSP's staff, even an owner of Contoso; Contoso's own admin;
        // an MSP that doesn't exist: "not found".
        let other = staff("other", &litware, MspRole::Admin, &conn).await;
        join(&other, &contoso, MembershipType::Owner, MembershipStatus::Confirmed, &conn).await;
        through(&litware, &other, &woodgrove, MembershipType::Owner, &conn).await;
        assert_eq!(seen_in_console(&northwind, &other, &conn).await, Err("MSP not found".to_owned()));
        assert_eq!(seen_in_console(&litware, &other, &conn).await, set(&[&woodgrove]));
        let own_admin = person("own-admin", &conn).await;
        join(&own_admin, &contoso, MembershipType::Admin, MembershipStatus::Confirmed, &conn).await;
        assert_eq!(seen_in_console(&northwind, &own_admin, &conn).await, Err("MSP not found".to_owned()));
        let nowhere = Msp::new("Nowhere".to_owned());
        assert_eq!(seen_in_console(&nowhere, &admin, &conn).await, Err("MSP not found".to_owned()));

        // The client's page never lists the MSP's own people.
        let f = gather(&contoso.uuid, &conn).await.unwrap();
        let page = work_out(&f, Utc::now().naive_utc());
        let emails: Vec<&str> =
            page["members"].as_array().unwrap().iter().map(|m| m["email"].as_str().unwrap()).collect();
        assert_eq!(emails, ["other@example.test", "own-admin@example.test", "tech@example.test"]);
    }
}
