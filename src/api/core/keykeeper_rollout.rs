// Keykeeper: the Rollout page. An MSP running a rollout, or a company running
// its own, sees per organization and per person whether people started using
// PassBundle and kept using it, and whom to go and help: who's invited,
// waiting, and joined; who signed in on the extension, the desktop app, and a
// phone; who's active this week, who stopped (nothing for 14 days or more),
// and who never started; and who has two-step login and a way back. See
// DESIGN.md, "Rollout", in the meta repo.
//
// Everything here is read from what the server already keeps: memberships,
// devices, the organization's own event log (sign-ins, and views, copies,
// fills, and saves of its items), two-step login and recovery state, and
// "Members' own passwords". Nothing new is recorded, nothing about a personal
// account is read, and nothing names an item or a device. A row describes an
// account only once an owner or admin has let the person in: before that, it
// has their address and status and nothing else.
//
// Who sees it: an organization's confirmed owners and admins, and custom
// roles with Access reports, where the organization has the company features
// (a family doesn't, where plans are enforced); and an MSP's staff for the
// clients they reach, by the same rule there. The page loads no items, so a
// "reports only" role sees who's using PassBundle without opening a password.
// The numbers about people's own passwords stay with owners and admins, as
// "Members' own passwords" decided. Everyone else gets "not found", never 401
// or 403, on which the web vault signs out.

use std::collections::HashMap;

use chrono::{NaiveDateTime, TimeDelta, Utc};
use rocket::{Route, http::Status, serde::json::Json};
use serde_json::{Value, json};

use crate::{
    CONFIG,
    api::{ApiResult, JsonResult},
    auth::Headers,
    db::{
        DbConn,
        models::{
            MembershipStatus, MembershipType, MspId, OrgMemberHealth, OrganizationId, UserId, keykeeper_roles,
            keykeeper_rollout::{self as rollout_db, DeviceSeen, Facts, Newest, RosterEntry},
        },
    },
    util::format_date,
};

use super::keykeeper_plan_limits::company_features_on;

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

/// How much of people's activity the server still has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct History {
    /// The server keeps an event log (`ORG_EVENTS_ENABLED`, on by default).
    /// Without one, activity is the devices' last check-in.
    event_log: bool,
    /// The log keeps this many days (`EVENTS_DAYS_RETAIN`), or everything.
    kept_days: Option<i64>,
}

impl History {
    fn of_this_server() -> Self {
        Self {
            event_log: CONFIG.org_events_enabled(),
            kept_days: CONFIG.events_days_retain().filter(|days| *days != 0).map(i64::from),
        }
    }

    /// Whether everything someone did since they were let in is still there:
    /// the log is on, and it keeps everything, or they were let in within the
    /// days it keeps.
    fn complete_since(self, joined: Option<NaiveDateTime>, now: NaiveDateTime) -> bool {
        self.event_log
            && match self.kept_days {
                None => true,
                Some(days) => joined.is_some_and(|at| (now - at).num_days() < days),
            }
    }
}

/// A person's status on the page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Standing {
    Using,
    Stopped,
    NeverStarted,
    /// Nothing in the history the server still has, which may not go back
    /// to when they joined.
    NoRecord,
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
            Self::NoRecord => "noRecord",
            Self::Invited => "invited",
            Self::Waiting => "waiting",
        }
    }

    /// Someone let in, by their last activity: none is "never started" where
    /// the history is complete and "no recorded activity" where it may not
    /// be; 14 days or more ago is "stopped".
    fn of_joined(last_active: Option<NaiveDateTime>, complete: bool, now: NaiveDateTime) -> Self {
        match last_active {
            None if complete => Self::NeverStarted,
            None => Self::NoRecord,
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

/// Each person's newest activity in their current membership: its event type
/// and when, from the events since they were let in (all of them where the
/// log doesn't say when). Two at the same moment: the higher type, so it's
/// the same answer every time.
fn newest_by_person(
    newest: &[Newest],
    joined: &HashMap<&UserId, Option<NaiveDateTime>>,
) -> HashMap<UserId, (i32, NaiveDateTime)> {
    let mut by: HashMap<UserId, (i32, NaiveDateTime)> = HashMap::new();
    for event in newest {
        let Some(&joined_at) = joined.get(&event.user) else {
            continue;
        };
        if joined_at.is_some_and(|since| event.at < since) {
            continue;
        }
        let newer =
            by.get(&event.user).is_none_or(|&(event_type, seen)| (event.at, event.event_type) > (seen, event_type));
        if newer {
            by.insert(event.user.clone(), (event.event_type, event.at));
        }
    }
    by
}

/// Each person's devices, one per device type with when it last checked in,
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
    no_record: usize,
    two_step: usize,
    way_back: usize,
}

/// What the page says of someone let in.
struct Joined<'a> {
    standing: Standing,
    active_days: Option<i64>,
    kinds: &'a [&'a str],
    two_step: bool,
    way_back: bool,
}

impl Counts {
    fn add_joined(&mut self, person: &Joined<'_>) {
        match person.standing {
            Standing::Using => self.using += 1,
            Standing::Stopped => self.stopped += 1,
            Standing::NeverStarted => self.never_started += 1,
            Standing::NoRecord => self.no_record += 1,
            Standing::Invited | Standing::Waiting => return,
        }
        self.joined += 1;
        self.extension += usize::from(person.kinds.contains(&"extension"));
        self.desktop += usize::from(person.kinds.contains(&"desktop"));
        self.phone += usize::from(person.kinds.contains(&"phone"));
        self.active_week += usize::from(person.active_days.is_some_and(|days| days < ACTIVE_DAYS));
        self.two_step += usize::from(person.two_step);
        self.way_back += usize::from(person.way_back);
    }
}

/// A row for someone not let in yet: their address and status, and nothing
/// about their account, which may be a personal one (blank, never "no").
fn pending_row(entry: &RosterEntry, email: Option<&str>, standing: Standing) -> Value {
    json!({
        "memberId": entry.member,
        "name": null,
        "email": email,
        "status": standing.as_str(),
        "joinedAt": null,
        "lastActiveAt": null,
        "lastAction": null,
        "devices": null,
        "twoStep": null,
        "wayBack": null,
    })
}

/// The page for one organization at `now`: its numbers and its people. A
/// person's last activity comes from the event log in their current
/// membership, or, on a server without one, from their devices' last
/// check-in.
fn work_out(facts: &Facts, history: History, now: NaiveDateTime) -> Value {
    let joined_at: HashMap<&UserId, Option<NaiveDateTime>> = facts
        .roster
        .iter()
        .filter(|entry| entry.confirmed())
        .map(|entry| (&entry.user, facts.joined.get(&entry.member).copied()))
        .collect();
    let newest = newest_by_person(&facts.newest, &joined_at);
    let devices = devices_by_person(&facts.devices);
    let mut order: Vec<&RosterEntry> = facts.roster.iter().collect();
    order.sort_by_cached_key(|entry| facts.emails.get(&entry.user).map(|email| email.to_lowercase()));
    let mut counts = Counts::default();
    let mut members = Vec::with_capacity(order.len());
    for entry in order {
        let email = facts.emails.get(&entry.user).map(String::as_str);
        if !entry.confirmed() {
            let standing = if entry.status == MembershipStatus::Invited as i32 {
                counts.invited += 1;
                Standing::Invited
            } else {
                counts.waiting += 1;
                Standing::Waiting
            };
            members.push(pending_row(entry, email, standing));
            continue;
        }
        let joined = facts.joined.get(&entry.member).copied();
        let seen: &[(i32, NaiveDateTime)] = devices.get(&entry.user).map_or(&[][..], Vec::as_slice);
        let action = if history.event_log {
            newest.get(&entry.user).copied()
        } else {
            None
        };
        let last_active = if history.event_log {
            action.map(|(_, at)| at)
        } else {
            seen.iter().map(|(_, at)| *at).filter(|at| joined.is_none_or(|since| *at >= since)).max()
        };
        let standing = Standing::of_joined(last_active, history.complete_since(joined, now), now);
        let two_step = facts.two_step.contains(&entry.user);
        let code = facts.codes.contains(&entry.user);
        let strict = facts.strict.contains(&entry.user);
        let kinds: Vec<&str> = seen.iter().map(|(atype, _)| device_kind(*atype)).collect();
        counts.add_joined(&Joined {
            standing,
            active_days: last_active.map(|at| (now - at).num_days()),
            kinds: &kinds,
            two_step,
            way_back: entry.org_can_recover || code || strict,
        });
        let name = facts.names.get(&entry.user).map(String::as_str).filter(|name| !name.is_empty());
        let device_rows: Vec<Value> = seen
            .iter()
            .map(|(atype, last)| json!({ "type": atype, "kind": device_kind(*atype), "lastSeenAt": format_date(last) }))
            .collect();
        members.push(json!({
            "memberId": entry.member,
            "name": name,
            "email": email,
            "status": standing.as_str(),
            "joinedAt": joined.as_ref().map(format_date),
            "lastActiveAt": last_active.as_ref().map(format_date),
            "lastAction": action.map(|(event_type, at)| json!({ "type": event_type, "at": format_date(&at) })),
            "devices": device_rows,
            "twoStep": two_step,
            "wayBack": { "organization": entry.org_can_recover, "code": code, "strict": strict },
        }));
    }
    let since = history.kept_days.and_then(TimeDelta::try_days).map(|kept| format_date(&(now - kept)));
    json!({
        "eventLog": history.event_log,
        "history": { "eventLog": history.event_log, "keptDays": history.kept_days, "since": since },
        "people": { "invited": counts.invited, "waiting": counts.waiting, "joined": counts.joined },
        "setUp": { "extension": counts.extension, "desktop": counts.desktop, "phone": counts.phone },
        "movedIn": { "sharedLogins": facts.shared_logins },
        "using": {
            "activeWeek": counts.active_week,
            "using": counts.using,
            "stopped": counts.stopped,
            "neverStarted": counts.never_started,
            "noRecord": counts.no_record,
            "waiting": counts.invited + counts.waiting,
        },
        "safer": { "twoStep": counts.two_step, "wayBack": counts.way_back },
        "members": members,
    })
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
/// without Access reports (B30), "not found" for everyone else, a family's
/// people included where plans are enforced. Errors reading are errors.
async fn viewer(org_id: &OrganizationId, user: &UserId, conn: &DbConn) -> ApiResult<Result<Viewer, &'static str>> {
    let Some((member, status, atype)) = rollout_db::membership_of(org_id, user, conn).await? else {
        return Ok(Err(NOT_FOUND));
    };
    if status != MembershipStatus::Confirmed as i32 {
        return Ok(Err(NOT_FOUND));
    }
    let seen = if atype == MembershipType::Owner as i32 || atype == MembershipType::Admin as i32 {
        Viewer::OwnerOrAdmin
    } else if atype == MembershipType::User as i32 {
        match keykeeper_roles::find(&member, conn).await {
            Some(role) if role.access_reports => Viewer::Reports,
            Some(_) => return Ok(Err(keykeeper_roles::CANT_DO_THAT_HERE)),
            None => return Ok(Err(NOT_FOUND)),
        }
    } else {
        return Ok(Err(NOT_FOUND));
    };
    // A company feature: a family has none where plans are enforced.
    if !company_features_on(org_id, conn).await? {
        return Ok(Err(NOT_FOUND));
    }
    Ok(Ok(seen))
}

/// An organization's page, as a viewer sees it at `now`.
async fn page(org: &OrganizationId, name: &str, viewer: Viewer, now: NaiveDateTime, conn: &DbConn) -> ApiResult<Value> {
    let own_numbers = viewer == Viewer::OwnerOrAdmin && OrgMemberHealth::enabled(org, conn).await?;
    let facts = rollout_db::page_facts(org, ACTIVITY, own_numbers, conn).await?;
    let mut view = work_out(&facts, History::of_this_server(), now);
    view["object"] = json!("keykeeperRollout");
    view["organizationId"] = json!(org);
    view["name"] = json!(name);
    view["asOf"] = json!(format_date(&now));
    view["health"] = match (viewer, facts.own) {
        (Viewer::Reports, _) => Value::Null,
        (Viewer::OwnerOrAdmin, Some(own)) => {
            json!({ "on": true, "reported": own.reported, "weak": own.weak, "reused": own.reused })
        }
        (Viewer::OwnerOrAdmin, None) => json!({ "on": false, "reported": 0, "weak": 0, "reused": 0 }),
    };
    Ok(view)
}

/// An organization's Rollout page: its numbers and each of its own people.
#[get("/keykeeper/organizations/<org_id>/rollout")]
async fn org_rollout(org_id: OrganizationId, headers: Headers, conn: DbConn) -> JsonResult {
    let viewer = match viewer(&org_id, &headers.user.uuid, &conn).await? {
        Ok(viewer) => viewer,
        Err(why) => err_code!(why, Status::NotFound.code),
    };
    let Some(name) = rollout_db::organization_name(&org_id, &conn).await? else {
        err_code!(NOT_FOUND, Status::NotFound.code)
    };
    Ok(Json(page(&org_id, &name, viewer, Utc::now().naive_utc(), &conn).await?))
}

/// The clients of an MSP whose Rollout one of its staff sees: those they
/// reach (a technician limited to chosen clients reaches only those) where
/// their place sees it, as a client's own people's does, and that have the
/// company features. Anyone who isn't the MSP's staff gets "not found", as
/// for the rest of the MSP's API.
async fn msp_clients_seen(msp_id: &MspId, user: &UserId, conn: &DbConn) -> ApiResult<Vec<(OrganizationId, Viewer)>> {
    let staff = super::keykeeper_msp::staff_member(msp_id, user, conn).await?;
    let reach = staff.reach(conn).await;
    let mut seen = Vec::new();
    for org in rollout_db::msp_client_orgs(msp_id, conn).await? {
        if reach.as_ref().is_some_and(|r| !r.contains(&org)) {
            continue;
        }
        if let Ok(viewer) = viewer(&org, user, conn).await? {
            seen.push((org, viewer));
        }
    }
    Ok(seen)
}

/// Each client's card for the MSP console: its numbers, without its people,
/// which come from the organization's own route.
async fn msp_cards(msp_id: &MspId, user: &UserId, now: NaiveDateTime, conn: &DbConn) -> ApiResult<Vec<Value>> {
    let mut cards = Vec::new();
    for (org, viewer) in msp_clients_seen(msp_id, user, conn).await? {
        let Some(name) = rollout_db::organization_name(&org, conn).await? else {
            continue;
        };
        let mut card = page(&org, &name, viewer, now, conn).await?;
        if let Some(fields) = card.as_object_mut() {
            fields.remove("members");
        }
        cards.push(card);
    }
    Ok(cards)
}

/// The MSP console's Rollout page: each client the person sees, with its
/// numbers.
#[get("/keykeeper/msp/<msp_id>/rollout")]
async fn msp_rollout(msp_id: MspId, headers: Headers, conn: DbConn) -> JsonResult {
    let data = msp_cards(&msp_id, &headers.user.uuid, Utc::now().naive_utc(), &conn).await?;
    Ok(Json(json!({ "object": "list", "data": data, "continuationToken": null })))
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::HashSet;

    use chrono::NaiveDate;

    use crate::db::{
        DbPool,
        models::{
            Cipher, Collection, CollectionCipher, Device, DeviceId, Event, MemberHealth, Membership, MembershipId, Msp,
            MspClient, MspMembership, MspRole, MspStaff, Organization, OwnCounts, TechnicianAccess, TwoFactor,
            TwoFactorType, User,
            keykeeper_recovery::{AccountRecovery, RecoveryCode},
            keykeeper_roles::CustomPermissions,
            keykeeper_rollout::{CHUNK, OwnNumbers},
        },
    };

    const EVERYTHING: History = History {
        event_log: true,
        kept_days: None,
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

    fn member(name: &str, status: MembershipStatus) -> RosterEntry {
        RosterEntry {
            member: MembershipId::from(format!("member-{name}")),
            user: user(name),
            status: status as i32,
            org_can_recover: false,
        }
    }

    fn facts(roster: Vec<RosterEntry>) -> Facts {
        let emails = roster
            .iter()
            .map(|m| {
                let name = m.user.to_string().trim_start_matches("user-").to_owned();
                (m.user.clone(), format!("{name}@example.test"))
            })
            .collect();
        let names = roster
            .iter()
            .filter(|m| m.confirmed())
            .map(|m| (m.user.clone(), m.user.to_string().trim_start_matches("user-").to_owned()))
            .collect();
        Facts {
            roster,
            emails,
            names,
            devices: Vec::new(),
            two_step: HashSet::new(),
            codes: HashSet::new(),
            strict: HashSet::new(),
            newest: Vec::new(),
            joined: HashMap::new(),
            shared_logins: 0,
            own: None,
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
            member("seven", MembershipStatus::Confirmed),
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
            did("seven", 1107, ago(7, 0)),
            did("almost", 1100, ago(13, 23)),
            did("fourteen", 1000, ago(14, 0)),
            did("long", 1107, ago(90, 0)),
            // Activity of someone invited or waiting doesn't make them joined.
            did("invited", 1000, ago(0, 1)),
            did("waiting", 1000, ago(0, 1)),
        ];
        let page = work_out(&f, EVERYTHING, now());
        let status = |name: &str| row(&page, name)["status"].as_str().unwrap().to_owned();
        assert_eq!(status("today"), "using");
        assert_eq!(status("week"), "using");
        // Exactly 7 days: still using it, and no longer this week.
        assert_eq!(status("seven"), "using");
        // 13 days and 23 hours: still using it, though not this week.
        assert_eq!(status("almost"), "using");
        // Exactly 14 days: stopped.
        assert_eq!(status("fourteen"), "stopped");
        assert_eq!(status("long"), "stopped");
        assert_eq!(status("never"), "neverStarted");
        assert_eq!(status("invited"), "invited");
        assert_eq!(status("waiting"), "waiting");

        assert_eq!(page["people"], json!({ "invited": 1, "waiting": 1, "joined": 7 }));
        assert_eq!(
            page["using"],
            json!({ "activeWeek": 2, "using": 4, "stopped": 2, "neverStarted": 1, "noRecord": 0, "waiting": 2 })
        );
    }

    #[test]
    fn a_row_describes_an_account_only_once_the_person_is_let_in() {
        let mut invited = member("invited", MembershipStatus::Invited);
        invited.org_can_recover = true;
        let mut f = facts(vec![invited, member("waiting", MembershipStatus::Accepted)]);
        // Whatever the account has, it may be someone's personal one.
        f.two_step = HashSet::from([user("invited"), user("waiting")]);
        f.codes = HashSet::from([user("waiting")]);
        f.devices = vec![device("invited", 2, ago(0, 1)), device("waiting", 7, ago(1, 0))];
        f.newest = vec![did("waiting", 1114, ago(0, 1))];
        f.names = HashMap::from([(user("waiting"), "Waiting Person".to_owned())]);
        let page = work_out(&f, EVERYTHING, now());
        for (name, status) in [("invited", "invited"), ("waiting", "waiting")] {
            let theirs = row(&page, name);
            assert_eq!(theirs["status"], status);
            for blank in ["name", "joinedAt", "lastActiveAt", "lastAction", "devices", "twoStep", "wayBack"] {
                assert!(theirs[blank].is_null(), "{name} {blank}: {theirs}");
            }
        }
        assert_eq!(page["setUp"], json!({ "extension": 0, "desktop": 0, "phone": 0 }));
        assert_eq!(page["safer"], json!({ "twoStep": 0, "wayBack": 0 }));
        assert_eq!(page["people"], json!({ "invited": 1, "waiting": 1, "joined": 0 }));
    }

    #[test]
    fn what_someone_last_did_is_their_newest_event_and_ties_pick_the_same_one_every_time() {
        let mut f = facts(vec![member("ana", MembershipStatus::Confirmed), member("ben", MembershipStatus::Confirmed)]);
        f.newest = vec![
            did("ana", 1000, ago(3, 0)),
            did("ana", 1114, ago(1, 0)),
            did("ana", 1111, ago(2, 0)),
            did("ben", 1111, ago(1, 0)),
            did("ben", 1107, ago(1, 0)),
        ];
        let page = work_out(&f, EVERYTHING, now());
        assert_eq!(row(&page, "ana")["lastAction"], json!({ "type": 1114, "at": format_date(&ago(1, 0)) }));
        assert_eq!(row(&page, "ana")["lastActiveAt"], json!(format_date(&ago(1, 0))));
        f.newest.reverse();
        let again = work_out(&f, EVERYTHING, now());
        assert_eq!(row(&page, "ben")["lastAction"]["type"], 1111);
        assert_eq!(row(&again, "ben")["lastAction"]["type"], 1111);
    }

    #[test]
    fn activity_counts_for_the_current_membership_only() {
        let mut f =
            facts(vec![member("back", MembershipStatus::Confirmed), member("ana", MembershipStatus::Confirmed)]);
        // Back used it 40 days ago, left, and was let in again 10 days ago.
        f.joined = HashMap::from([
            (MembershipId::from("member-back".to_owned()), ago(10, 0)),
            (MembershipId::from("member-ana".to_owned()), ago(10, 0)),
        ]);
        f.newest = vec![did("back", 1114, ago(40, 0)), did("ana", 1114, ago(3, 0))];
        let page = work_out(&f, EVERYTHING, now());
        assert_eq!(row(&page, "back")["status"], "neverStarted");
        assert!(row(&page, "back")["lastAction"].is_null());
        assert_eq!(row(&page, "back")["joinedAt"], json!(format_date(&ago(10, 0))));
        assert_eq!(row(&page, "ana")["status"], "using");
    }

    #[test]
    fn where_the_log_keeps_only_some_days_nothing_found_is_no_recorded_activity() {
        let mut f = facts(vec![
            member("old", MembershipStatus::Confirmed),
            member("new", MembershipStatus::Confirmed),
            member("unknown", MembershipStatus::Confirmed),
        ]);
        // Old joined before the 7 days the log keeps; New within them;
        // Unknown's joining isn't in the log any more.
        f.joined = HashMap::from([
            (MembershipId::from("member-old".to_owned()), ago(30, 0)),
            (MembershipId::from("member-new".to_owned()), ago(2, 0)),
        ]);
        let week = History {
            event_log: true,
            kept_days: Some(7),
        };
        let page = work_out(&f, week, now());
        assert_eq!(row(&page, "old")["status"], "noRecord");
        assert_eq!(row(&page, "new")["status"], "neverStarted");
        assert_eq!(row(&page, "unknown")["status"], "noRecord");
        assert_eq!(page["using"]["noRecord"], 2);
        assert_eq!(page["using"]["neverStarted"], 1);
        assert_eq!(page["history"], json!({ "eventLog": true, "keptDays": 7, "since": format_date(&ago(7, 0)) }));
        // Keeping everything, the same people never started.
        let all = work_out(&f, EVERYTHING, now());
        assert_eq!(all["using"]["neverStarted"], 3);
        assert_eq!(all["history"], json!({ "eventLog": true, "keptDays": null, "since": null }));
    }

    #[test]
    fn set_up_counts_joined_people_by_the_kinds_of_device_they_signed_in_on() {
        let mut f = facts(vec![member("ana", MembershipStatus::Confirmed), member("ben", MembershipStatus::Confirmed)]);
        f.devices = vec![
            // Ana: the Chrome extension twice (two installs), the Mac app, and an iPhone.
            device("ana", 2, ago(5, 0)),
            device("ana", 2, ago(1, 0)),
            device("ana", 7, ago(2, 0)),
            device("ana", 1, ago(3, 0)),
            // Ben: the web vault and Edge's extension.
            device("ben", 9, ago(0, 1)),
            device("ben", 5, ago(4, 0)),
        ];
        let page = work_out(&f, EVERYTHING, now());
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
        // With the event log on, a device's check-in isn't activity: an app
        // left open renews its session whether or not anyone uses it.
        assert_eq!(row(&page, "ben")["status"], "neverStarted");
        assert!(row(&page, "ben")["lastActiveAt"].is_null());
    }

    #[test]
    fn without_an_event_log_activity_is_the_devices_last_check_in_and_nothing_is_no_recorded_activity() {
        let mut f = facts(vec![
            member("ana", MembershipStatus::Confirmed),
            member("ben", MembershipStatus::Confirmed),
            member("cy", MembershipStatus::Confirmed),
        ]);
        f.devices = vec![device("ana", 2, ago(1, 0)), device("ben", 9, ago(20, 0))];
        let off = History {
            event_log: false,
            kept_days: None,
        };
        let page = work_out(&f, off, now());
        assert_eq!(page["eventLog"], false);
        assert_eq!(page["history"]["eventLog"], false);
        assert_eq!(row(&page, "ana")["status"], "using");
        assert_eq!(row(&page, "ben")["status"], "stopped");
        assert_eq!(row(&page, "cy")["status"], "noRecord");
        assert!(row(&page, "ana")["lastAction"].is_null());
    }

    #[test]
    fn safer_counts_two_step_and_each_way_back_for_joined_people_once() {
        let mut org = member("org", MembershipStatus::Confirmed);
        org.org_can_recover = true;
        let mut all = member("all", MembershipStatus::Confirmed);
        all.org_can_recover = true;
        let mut f = facts(vec![
            org,
            all,
            member("code", MembershipStatus::Confirmed),
            member("strict", MembershipStatus::Confirmed),
            member("none", MembershipStatus::Confirmed),
        ]);
        f.codes = HashSet::from([user("code"), user("all")]);
        f.strict = HashSet::from([user("strict"), user("all")]);
        f.two_step = HashSet::from([user("code"), user("none")]);
        let page = work_out(&f, EVERYTHING, now());
        // Someone with all three ways back counts once.
        assert_eq!(page["safer"], json!({ "twoStep": 2, "wayBack": 4 }));
        assert_eq!(row(&page, "all")["wayBack"], json!({ "organization": true, "code": true, "strict": true }));
        assert_eq!(row(&page, "org")["wayBack"], json!({ "organization": true, "code": false, "strict": false }));
        assert_eq!(row(&page, "none")["wayBack"], json!({ "organization": false, "code": false, "strict": false }));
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

    // On a real database, SQLite and PostgreSQL: what's read for an
    // organization, and who sees it.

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

    /// When an owner or admin let this membership in.
    async fn let_in(org: &Organization, membership: &Membership, at: NaiveDateTime, conn: &DbConn) {
        let mut confirmed = Event::new(1501, Some(at));
        confirmed.org_uuid = Some(org.uuid.clone());
        confirmed.org_user_uuid = Some(membership.uuid.clone());
        confirmed.save(conn).await.unwrap();
    }

    /// A device this person finished signing in on, last checked in at this time.
    async fn sign_in(by: &User, atype: i32, last: NaiveDateTime, conn: &DbConn) {
        let mut seen =
            Device::new(DeviceId::from(crate::util::get_uuid()), by.uuid.clone(), "Device".to_owned(), atype);
        seen.updated_at = last;
        seen.save(false, conn).await.unwrap();
    }

    /// A device whose sign-in only started (its first password, no second step yet).
    async fn start_signing_in(by: &User, atype: i32, conn: &DbConn) {
        let mut started =
            Device::new(DeviceId::from(crate::util::get_uuid()), by.uuid.clone(), "Unfinished".to_owned(), atype);
        started.save(false, conn).await.unwrap();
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

    async fn facts_of(org: &Organization, own_numbers: bool, conn: &DbConn) -> Facts {
        rollout_db::page_facts(&org.uuid, ACTIVITY, own_numbers, conn).await.unwrap()
    }

    fn emails(page: &Value) -> Vec<String> {
        page["members"].as_array().unwrap().iter().map(|m| m["email"].as_str().unwrap().to_owned()).collect()
    }

    async fn a_seeded_organization_is_counted_from_what_the_server_keeps(pool: DbPool) {
        let conn = pool.get().await.unwrap();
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
        // Ana was let in 30 days ago and filled a login yesterday; Ben signed
        // in 20 days ago; Cy never did anything. The technician's and
        // Fabrikam's events don't count.
        let_in(&contoso, &anas, days(30), &conn).await;
        log(&contoso, &ana, 1114, days(1), &conn).await;
        log(&contoso, &ana, 1000, days(3), &conn).await;
        log(&contoso, &ben, 1000, days(20), &conn).await;
        log(&contoso, &tech, 1114, days(0), &conn).await;
        log(&fabrikam, &cy, 1114, days(0), &conn).await;
        // Not activity: a member removed, from the log's point of view.
        log(&contoso, &cy, 1503, days(0), &conn).await;

        sign_in(&ana, 2, days(1), &conn).await;
        sign_in(&ana, 0, days(2), &conn).await;
        sign_in(&ben, 6, days(20), &conn).await;
        // Cy's extension only started signing in: no device, nothing set up.
        start_signing_in(&cy, 2, &conn).await;
        // Eve, waiting, and Dee, invited, have accounts with a device and
        // two-step login: none of it is on the page.
        sign_in(&eve, 2, days(0), &conn).await;
        sign_in(&dee, 7, days(0), &conn).await;
        for who in [&ana, &eve, &dee] {
            TwoFactor::new(who.uuid.clone(), TwoFactorType::Authenticator, String::new()).save(&conn).await.unwrap();
        }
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

        let page = work_out(&facts_of(&contoso, false, &conn).await, EVERYTHING, now);
        assert_eq!(
            emails(&page),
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
            json!({ "activeWeek": 1, "using": 1, "stopped": 1, "neverStarted": 2, "noRecord": 0, "waiting": 2 })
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
        assert_eq!(row(&page, "cy")["devices"], json!([]));
        assert_eq!(row(&page, "cy")["wayBack"]["strict"], true);
        for pending in ["dee", "eve"] {
            for blank in ["name", "devices", "twoStep", "wayBack", "lastActiveAt"] {
                assert!(row(&page, pending)[blank].is_null(), "{pending} {blank}");
            }
        }
        // Nothing on the page names an item or a device, or the address of
        // someone who isn't one of the organization's own people.
        let text = page.to_string();
        for never in ["2.name", "2.shared", "Device", "Unfinished", "tech@example.test", "gone@example.test"] {
            assert!(!text.contains(never), "{never}");
        }
    }

    crate::on_each_database!(a_seeded_organization, 1, a_seeded_organization_is_counted_from_what_the_server_keeps);

    async fn a_technician_removed_while_the_page_is_read_is_never_the_clients(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let contoso = organization("Contoso", &conn).await;
        let ana = person("ana", &conn).await;
        join(&ana, &contoso, MembershipType::User, MembershipStatus::Confirmed, &conn).await;
        let tech = person("tech", &conn).await;
        let techs = join(&tech, &contoso, MembershipType::Admin, MembershipStatus::Confirmed, &conn).await;
        let msp = Msp::new("Northwind IT".to_owned());
        msp.insert(&conn).await.unwrap();
        MspMembership::new(techs.uuid.clone(), msp.uuid.clone()).insert(&conn).await.unwrap();
        log(&contoso, &tech, 1114, Utc::now().naive_utc(), &conn).await;

        // The roster is read; then the MSP takes the technician out of the
        // client (the account stays), and the rest of the page is read.
        let org = contoso.uuid.clone();
        let roster = conn.run(move |c| rollout_db::read_roster(&org, c)).await.unwrap();
        assert_eq!(roster.len(), 1);
        techs.delete(&conn).await.unwrap();
        let org = contoso.uuid.clone();
        let during = conn.run(move |c| rollout_db::read_facts(&org, roster, ACTIVITY, false, c)).await.unwrap();
        let after = facts_of(&contoso, false, &conn).await;
        for f in [during, after] {
            let page = work_out(&f, EVERYTHING, Utc::now().naive_utc());
            assert_eq!(emails(&page), ["ana@example.test"]);
            assert_eq!(page["people"]["joined"], 1);
            assert_eq!(page["using"]["activeWeek"], 0);
            assert!(!page.to_string().contains("tech@example.test"));
        }
    }

    crate::on_each_database!(
        a_technician_removed_mid_read,
        1,
        a_technician_removed_while_the_page_is_read_is_never_the_clients
    );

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

    async fn owners_admins_and_custom_roles_with_access_reports_see_it_and_nobody_else(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let contoso = organization("Contoso", &conn).await;
        let fabrikam = organization("Fabrikam", &conn).await;
        let sees = |who: ApiResult<Result<Viewer, &'static str>>| who.unwrap().ok();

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
            assert_eq!(sees(viewer(&contoso.uuid, &who.uuid, &conn).await), expected, "{name}");
            assert_eq!(viewer(&fabrikam.uuid, &who.uuid, &conn).await.unwrap(), Err(NOT_FOUND), "{name} in another");
        }

        // A custom role with Access reports sees it, without the numbers about
        // people's own passwords; one without gets "You can't do that here."
        let reports = person("reports", &conn).await;
        custom(&reports, &contoso, true, &conn).await;
        assert_eq!(viewer(&contoso.uuid, &reports.uuid, &conn).await.unwrap(), Ok(Viewer::Reports));
        let events = person("events", &conn).await;
        custom(&events, &contoso, false, &conn).await;
        assert_eq!(viewer(&contoso.uuid, &events.uuid, &conn).await.unwrap(), Err(keykeeper_roles::CANT_DO_THAT_HERE));

        let now = Utc::now().naive_utc();
        let for_reports = page(&contoso.uuid, "Contoso", Viewer::Reports, now, &conn).await.unwrap();
        assert!(for_reports["health"].is_null());
        let for_owner = page(&contoso.uuid, "Contoso", Viewer::OwnerOrAdmin, now, &conn).await.unwrap();
        assert_eq!(for_owner["health"]["on"], false);
    }

    crate::on_each_database!(who_sees_it, 1, owners_admins_and_custom_roles_with_access_reports_see_it_and_nobody_else);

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

    async fn an_msps_staff_see_only_the_clients_they_reach_where_their_role_sees_it(pool: DbPool) {
        let conn = pool.get().await.unwrap();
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
        let page = work_out(&facts_of(&contoso, false, &conn).await, EVERYTHING, Utc::now().naive_utc());
        assert_eq!(emails(&page), ["other@example.test", "own-admin@example.test", "tech@example.test"]);
    }

    crate::on_each_database!(msp_reach, 1, an_msps_staff_see_only_the_clients_they_reach_where_their_role_sees_it);

    /// More people than one batch of ids: every one is counted, the last
    /// batch's report included, and the MSP's list still answers.
    async fn more_people_than_one_batch_are_all_counted(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let northwind = Msp::new("Northwind IT".to_owned());
        northwind.insert(&conn).await.unwrap();
        let contoso = msp_client("Contoso", &northwind, &conn).await;
        let admin = staff("admin", &northwind, MspRole::Admin, &conn).await;
        through(&northwind, &admin, &contoso, MembershipType::Owner, &conn).await;
        OrgMemberHealth::set(&contoso.uuid, true, &conn).await.unwrap();
        let many = CHUNK + 1;
        let mut last = None;
        for n in 0..many {
            let who = person(&format!("p{n:04}"), &conn).await;
            join(&who, &contoso, MembershipType::User, MembershipStatus::Confirmed, &conn).await;
            last = Some(who);
        }
        let last = last.unwrap();
        let counts = OwnCounts {
            logins: 10,
            weak: 3,
            reused: 4,
            exposed: None,
        };
        MemberHealth::report(&last.uuid, counts, &conn).await.unwrap();

        let facts = facts_of(&contoso, true, &conn).await;
        assert_eq!(
            facts.own,
            Some(OwnNumbers {
                reported: 1,
                weak: 3,
                reused: 4
            })
        );
        assert_eq!(facts.emails.len(), many);
        let cards = msp_cards(&northwind.uuid, &admin.uuid, Utc::now().naive_utc(), &conn).await.unwrap();
        assert_eq!(cards.len(), 1);
        assert_eq!(cards[0]["people"]["joined"], many);
        assert_eq!(cards[0]["health"], json!({ "on": true, "reported": 1, "weak": 3, "reused": 4 }));
        assert!(cards[0].get("members").is_none());
    }

    crate::on_each_database!(more_than_one_batch, 1, more_people_than_one_batch_are_all_counted);
}
