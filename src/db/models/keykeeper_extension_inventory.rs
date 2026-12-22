// Keykeeper: the browser extensions on the computers of an organization's
// people (DESIGN.md, "Browser extension management"). A member's desktop app
// reads each browser profile's extensions from the profile's own files (never
// history, browsing data, or an extension's storage) and sends, for the
// computer it runs on: each profile's browser, whether it's a work profile
// (and then its name), and each extension's id, name, version, where it came
// from, whether it's on, its permissions and host access, and its flags. The
// server checks every field and keeps only those, one report per account and
// device, and only while an organization the person has joined sees them.
//
// Every write here (a report, a switch, the cleanup when someone's
// organizations change) runs in one transaction that takes its locks first,
// in one order (`crate::db::write_locked`): the person, their memberships,
// then organizations. So what it decided from is still so when it writes,
// and a write that fails part way leaves nothing behind for a retry to skip.

use std::collections::{BTreeSet, HashMap, HashSet};

use chrono::{NaiveDateTime, TimeDelta, Utc};
use diesel::prelude::*;
use serde::Serialize;
use serde_json::Value;

use crate::{
    api::{ApiResult, EmptyResult},
    db::{
        DbConn, DbConnInner,
        keykeeper_schema::{
            keykeeper_extension_alerts, keykeeper_extension_reports, msp_clients, msp_events, msp_memberships,
            msp_staff, msps, org_extension_inventory, org_setups,
        },
        schema::{event, organizations, users_organizations},
        write_locked,
    },
    error::MapResult,
};

use super::{
    DeviceId, Event, EventType, MembershipId, MembershipStatus, MembershipType, MspEvent, MspId, MspRole,
    OrganizationId, UserId,
};

/// The browsers a report may name, as the apps' browsers crate keys them.
pub const BROWSERS: [&str; 7] = ["chrome", "edge", "brave", "vivaldi", "opera", "chromium", "firefox"];
/// Where an extension came from.
pub const SOURCES: [&str; 4] = ["store", "policy", "unpacked", "sideloaded"];
/// The flags, in the order they're kept and said.
pub const FLAGS: [&str; 9] = [
    "passwordManager",
    "allSites",
    "everyPage",
    "cookies",
    "managesExtensions",
    "capturesScreen",
    "sideloaded",
    "unpacked",
    "offStore",
];
/// The most profiles one report has: more than anyone keeps on a computer.
pub const MOST_PROFILES: usize = 50;
/// The most extensions in one profile.
pub const MOST_EXTENSIONS: usize = 300;
/// The most permissions, or hosts, one extension has.
pub const MOST_LISTED: usize = 200;
/// The most a report's profiles come to, as JSON: far below the server's
/// 20 MB for a request, and far above any real computer's. The apps keep to
/// it, and say the read was incomplete when they had to leave some out.
pub const MOST_REPORT_BYTES: usize = 4 << 20;
/// The most events one report makes in one organization; the rest wait, and
/// go out with that organization's next report.
pub const MOST_ALERTS: usize = 20;
/// The organization preset that has it on by default (keykeeper_orgs).
const BUSINESS_PRESET: &str = "business";

/// One extension, as checked: only these fields are kept.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Extension {
    pub id: String,
    pub name: String,
    pub version: String,
    pub source: String,
    pub enabled: bool,
    pub permissions: Vec<String>,
    pub hosts: Vec<String>,
    pub flags: Vec<String>,
}

/// One browser profile: a work profile with its name, or "Another profile on
/// this computer", with none.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Profile {
    pub browser: String,
    pub work: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub extensions: Vec<Extension>,
}

/// What one computer reported.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inventory {
    /// The computer's own name, as its OS has it.
    pub computer: Option<String>,
    pub profiles: Vec<Profile>,
    /// Every profile and file was read, and nothing was left out for a
    /// limit. "No extensions" is said only after such a read.
    pub complete: bool,
    /// The app's own count of its reads on this computer, for this account:
    /// a report replaces only one with a lower count, so one that took longer
    /// on the way never replaces a newer read.
    pub revision: i64,
}

/// No control characters (line breaks included), which a name never needs
/// and an event's detail or a log must not carry.
fn plain(text: &str) -> bool {
    !text.chars().any(char::is_control)
}

/// Letters, digits, and punctuation only, as extension ids are.
fn visible(text: &str) -> bool {
    text.chars().all(|c| c.is_ascii_graphic())
}

/// A string field: trimmed, within `most` characters, and plain.
fn field(value: &Value, most: usize) -> Option<String> {
    let text = value.as_str()?.trim();
    (text.chars().count() <= most && plain(text)).then(|| text.to_owned())
}

/// A list of strings, each within `most` characters and plain, at most
/// MOST_LISTED of them: sorted, each once. Missing is empty.
fn list(value: Option<&Value>, most: usize) -> Option<Vec<String>> {
    let Some(value) = value.filter(|v| !v.is_null()) else {
        return Some(Vec::new());
    };
    let items = value.as_array()?;
    if items.len() > MOST_LISTED {
        return None;
    }
    let mut kept = BTreeSet::new();
    for item in items {
        let text = field(item, most).filter(|t| !t.is_empty())?;
        kept.insert(text);
    }
    Some(kept.into_iter().collect())
}

impl Extension {
    fn from_json(data: &Value) -> Result<Extension, &'static str> {
        const ID: &str = "Each extension has an id of 1 to 128 letters, digits, and punctuation";
        const NAME: &str = "Each extension has a name of 1 to 128 characters";
        const VERSION: &str = "An extension's version is at most 64 characters";
        const SOURCE: &str = "Each extension says where it came from: store, policy, unpacked, or sideloaded";
        const ENABLED: &str = "Say whether each extension is on (enabled)";
        const LISTS: &str =
            "An extension's permissions and hosts are lists of at most 200 texts of up to 256 characters";
        const FLAG: &str = "An extension's flags are from the list: passwordManager, allSites, everyPage, cookies, managesExtensions, capturesScreen, sideloaded, unpacked, and offStore";
        if !data.is_object() {
            return Err(ID);
        }
        let id = data["id"].as_str().filter(|id| (1..=128).contains(&id.len()) && visible(id)).ok_or(ID)?;
        let name = field(&data["name"], 128).filter(|n| !n.is_empty()).ok_or(NAME)?;
        let version = match &data["version"] {
            Value::Null => String::new(),
            v => field(v, 64).ok_or(VERSION)?,
        };
        let source = data["source"].as_str().filter(|s| SOURCES.contains(s)).ok_or(SOURCE)?;
        let enabled = data["enabled"].as_bool().ok_or(ENABLED)?;
        let permissions = list(data.get("permissions"), 256).ok_or(LISTS)?;
        let hosts = list(data.get("hosts"), 256).ok_or(LISTS)?;
        let named = list(data.get("flags"), 64).ok_or(FLAG)?;
        if named.iter().any(|f| !FLAGS.contains(&f.as_str())) {
            return Err(FLAG);
        }
        // In the list's order, each once.
        let flags = FLAGS.iter().filter(|f| named.iter().any(|n| n == *f)).map(|f| (*f).to_owned()).collect();
        Ok(Extension {
            id: id.to_owned(),
            name,
            version,
            source: source.to_owned(),
            enabled,
            permissions,
            hosts,
            flags,
        })
    }
}

impl Profile {
    fn from_json(data: &Value) -> Result<Profile, &'static str> {
        const BROWSER: &str =
            "Each profile names its browser: chrome, edge, brave, vivaldi, opera, chromium, or firefox";
        const WORK: &str = "Say whether each profile is a work profile";
        const NAMED: &str = "Only a work profile is sent with its name.";
        const NAME: &str = "A work profile's name is 1 to 128 characters";
        const EXTENSIONS: &str = "A profile has a list of at most 300 extensions";
        if !data.is_object() {
            return Err(BROWSER);
        }
        let browser = data["browser"].as_str().filter(|b| BROWSERS.contains(b)).ok_or(BROWSER)?;
        let work = data["work"].as_bool().ok_or(WORK)?;
        let name = match (&data["name"], work) {
            (Value::Null, _) => None,
            // Another profile is never named: the server keeps no name of one
            // even if an app sent it.
            (_, false) => return Err(NAMED),
            (named, true) => Some(field(named, 128).filter(|n| !n.is_empty()).ok_or(NAME)?),
        };
        let listed: &[Value] = match &data["extensions"] {
            Value::Null => &[],
            Value::Array(listed) if listed.len() <= MOST_EXTENSIONS => listed,
            _ => return Err(EXTENSIONS),
        };
        let mut extensions = listed.iter().map(Extension::from_json).collect::<Result<Vec<_>, _>>()?;
        extensions.sort_by(|a, b| a.id.cmp(&b.id));
        // The same id twice in a profile is one extension, with everything
        // either copy says it has: a flag is never lost to the copy before it.
        extensions.dedup_by(|later, kept| {
            if later.id != kept.id {
                return false;
            }
            kept.enabled |= later.enabled;
            for (into, from) in [(&mut kept.permissions, &later.permissions), (&mut kept.hosts, &later.hosts)] {
                let merged: BTreeSet<String> = into.drain(..).chain(from.iter().cloned()).collect();
                into.extend(merged.into_iter().take(MOST_LISTED));
            }
            kept.flags = FLAGS
                .iter()
                .filter(|f| kept.flags.iter().chain(&later.flags).any(|n| n == *f))
                .map(|f| (*f).to_owned())
                .collect();
            true
        });
        Ok(Profile {
            browser: browser.to_owned(),
            work,
            name,
            extensions,
        })
    }
}

impl Inventory {
    /// A report as an app sends it, checked field by field: anything it
    /// doesn't know is dropped, and anything wrong is refused in plain words.
    pub fn from_json(data: &Value) -> Result<Inventory, &'static str> {
        const SHAPE: &str = "Send the report as an object with a list of at most 50 profiles";
        const COMPUTER: &str = "The computer's name is at most 64 characters, on one line";
        const COMPLETE: &str = "Say whether every profile was read in full (complete)";
        const REVISION: &str = "Number each read on this computer (revision), counting up from 1";
        const SIZE: &str = "A report's profiles come to at most 4 MB. Leave some out and say it's incomplete.";
        if !data.is_object() {
            return Err(SHAPE);
        }
        let complete = data["complete"].as_bool().ok_or(COMPLETE)?;
        let revision = data["revision"].as_i64().filter(|r| *r > 0).ok_or(REVISION)?;
        let computer = match &data["computer"] {
            Value::Null => None,
            v => Some(field(v, 64).ok_or(COMPUTER)?).filter(|c| !c.is_empty()),
        };
        let listed: &[Value] = match &data["profiles"] {
            Value::Array(listed) if listed.len() <= MOST_PROFILES => listed,
            _ => return Err(SHAPE),
        };
        let profiles = listed.iter().map(Profile::from_json).collect::<Result<Vec<_>, _>>()?;
        let inventory = Inventory {
            computer,
            profiles,
            complete,
            revision,
        };
        if inventory.kept_json().len() > MOST_REPORT_BYTES {
            return Err(SIZE);
        }
        Ok(inventory)
    }

    /// What's kept: the profiles, as JSON.
    pub fn kept_json(&self) -> String {
        serde_json::to_string(&self.profiles).expect("a report always serializes")
    }

    /// Each extension with a flag, with its profile, in the report's order.
    pub fn flagged(&self) -> impl Iterator<Item = (&Profile, &Extension)> {
        self.profiles.iter().flat_map(|p| p.extensions.iter().map(move |e| (p, e))).filter(|(_, e)| !e.flags.is_empty())
    }
}

/// A browser's name in a sentence.
pub fn browser_words(key: &str) -> &'static str {
    match key {
        "chrome" => "Chrome",
        "edge" => "Edge",
        "brave" => "Brave",
        "vivaldi" => "Vivaldi",
        "opera" => "Opera",
        "chromium" => "Chromium",
        "firefox" => "Firefox",
        _ => "a browser",
    }
}

/// A flag in a sentence.
pub fn flag_words(flag: &str) -> &'static str {
    match flag {
        "passwordManager" => "another password manager",
        "allSites" => "access to all sites",
        "everyPage" => "reads or changes every page",
        "cookies" => "reads cookies",
        "managesExtensions" => "manages other extensions",
        "capturesScreen" => "captures the screen",
        "sideloaded" => "sideloaded",
        "unpacked" => "unpacked",
        "offStore" => "taken down from its store",
        _ => "flagged",
    }
}

/// An alert's detail: the extension, where it is, and its flags, in words
/// ("LastPass 4.150.0 (hdokiejnpimakedhajhdlcegeplioahd) in Chrome on
/// DESKTOP-7Q2: another password manager").
pub fn alert_words(profile: &Profile, extension: &Extension, computer: Option<&str>) -> String {
    let named = if extension.version.is_empty() {
        format!("{} ({})", extension.name, extension.id)
    } else {
        format!("{} {} ({})", extension.name, extension.version, extension.id)
    };
    let flags: Vec<&str> = extension.flags.iter().map(|f| flag_words(f)).collect();
    format!(
        "{named} in {} on {}: {}",
        browser_words(&profile.browser),
        computer.unwrap_or("a computer"),
        flags.join(", ")
    )
}

/// One account's report from one computer (its device), as kept.
#[derive(Clone, Debug, Queryable, Insertable)]
#[diesel(table_name = keykeeper_extension_reports)]
pub struct ExtensionReport {
    pub user_uuid: UserId,
    pub device_uuid: DeviceId,
    pub device_type: i32,
    pub computer: Option<String>,
    pub report: String,
    pub reported_at: NaiveDateTime,
    pub revision: i64,
    /// The organizations that saw it when it came, as `audience_of` writes them.
    pub audience: String,
    pub complete: bool,
    pub complete_at: Option<NaiveDateTime>,
}

/// Who sends a report: the account, its device, and where from.
pub struct Reporter {
    pub user: UserId,
    pub device: DeviceId,
    pub device_type: i32,
    pub ip: String,
}

/// What became of a report.
#[derive(Debug, Default)]
pub struct Accepted {
    /// The organizations that see this person's computers now.
    pub seen_by: Vec<OrganizationId>,
    /// Kept for them: false when none sees it.
    pub kept: bool,
    /// The server has a newer read from this computer (this count), kept in
    /// place of this one.
    pub newer: Option<i64>,
    /// The events it made.
    pub alerts: usize,
}

/// The organizations that see someone's computers, each with the person's
/// membership there, by id.
type Viewers = Vec<(OrganizationId, MembershipId)>;

/// A membership that isn't an MSP's, as part of the statement that reads the
/// membership (SQL). Read together, a removal at the same moment (whose
/// cascade takes the MSP's marker with it) can't make an MSP's person look
/// like one of the organization's own.
const NOT_FROM_AN_MSP: &str =
    "NOT EXISTS (SELECT 1 FROM msp_memberships WHERE msp_memberships.membership_uuid = users_organizations.uuid)";

fn not_from_an_msp() -> diesel::expression::SqlLiteral<diesel::sql_types::Bool> {
    diesel::dsl::sql::<diesel::sql_types::Bool>(NOT_FROM_AN_MSP)
}

/// An audience as it's kept: the organizations' ids, sorted, as JSON.
fn audience_of(viewers: &Viewers) -> String {
    let mut ids: Vec<String> = viewers.iter().map(|(org, _)| org.to_string()).collect();
    ids.sort_unstable();
    serde_json::to_string(&ids).expect("ids always serialize")
}

/// Which of these organizations have the inventory on: their own setting, or
/// the default (on for one made with the Business preset and for an MSP's
/// client). A read that fails is an error, never "off".
fn enabled_among_in(orgs: &[OrganizationId], conn: &mut DbConnInner) -> QueryResult<HashSet<OrganizationId>> {
    if orgs.is_empty() {
        return Ok(HashSet::new());
    }
    let set: Vec<(OrganizationId, bool)> = org_extension_inventory::table
        .filter(org_extension_inventory::org_uuid.eq_any(orgs))
        .select((org_extension_inventory::org_uuid, org_extension_inventory::enabled))
        .load(conn)?;
    let mut on: HashSet<OrganizationId> = set.iter().filter(|(_, enabled)| *enabled).map(|(o, _)| o.clone()).collect();
    let unset: Vec<OrganizationId> = orgs.iter().filter(|o| !set.iter().any(|(s, _)| s == *o)).cloned().collect();
    if unset.is_empty() {
        return Ok(on);
    }
    on.extend(
        org_setups::table
            .filter(org_setups::org_uuid.eq_any(&unset))
            .filter(org_setups::preset.eq(BUSINESS_PRESET))
            .select(org_setups::org_uuid)
            .load::<OrganizationId>(conn)?,
    );
    on.extend(
        msp_clients::table
            .filter(msp_clients::org_uuid.eq_any(&unset))
            .select(msp_clients::org_uuid)
            .load::<OrganizationId>(conn)?,
    );
    Ok(on)
}

fn enabled_in(org: &OrganizationId, conn: &mut DbConnInner) -> QueryResult<bool> {
    Ok(enabled_among_in(std::slice::from_ref(org), conn)?.contains(org))
}

/// The organizations that see these people's computers now: those where
/// they're a confirmed member of their own (not through an MSP: a client
/// never sees its MSP's people's computers) that have the inventory on.
/// Each person's sorted; someone no organization sees is left out.
fn viewers_in(users: &[UserId], conn: &mut DbConnInner) -> QueryResult<HashMap<UserId, Viewers>> {
    if users.is_empty() {
        return Ok(HashMap::new());
    }
    let rows: Vec<(UserId, OrganizationId, MembershipId)> = users_organizations::table
        .filter(users_organizations::user_uuid.eq_any(users))
        .filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
        .filter(not_from_an_msp())
        .select((users_organizations::user_uuid, users_organizations::org_uuid, users_organizations::uuid))
        .load(conn)?;
    let orgs: Vec<OrganizationId> = rows.iter().map(|(_, org, _)| org.clone()).collect();
    let on = enabled_among_in(&orgs, conn)?;
    let mut viewers: HashMap<UserId, Viewers> = HashMap::new();
    for (user, org, member) in rows {
        if on.contains(&org) {
            viewers.entry(user).or_default().push((org, member));
        }
    }
    for seen in viewers.values_mut() {
        seen.sort_by_key(|(org, _)| org.to_string());
    }
    Ok(viewers)
}

/// An organization's own confirmed members (not an MSP's people), in one
/// statement: whose computers it sees.
fn own_members_in(org: &OrganizationId, conn: &mut DbConnInner) -> QueryResult<Vec<(MembershipId, UserId)>> {
    users_organizations::table
        .filter(users_organizations::org_uuid.eq(org))
        .filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
        .filter(not_from_an_msp())
        .select((users_organizations::uuid, users_organizations::user_uuid))
        .load(conn)
}

/// Deletes these people's reports that were made for other organizations
/// than see them now: when someone leaves, is removed, revoked, or joins, or
/// an organization's setting changes, what was read for the old audience is
/// no longer anyone's (DESIGN.md, "A new viewer never inherits"). Their apps
/// send a fresh one. How many went.
fn forget_out_of_scope_in(users: &[UserId], conn: &mut DbConnInner) -> QueryResult<usize> {
    if users.is_empty() {
        return Ok(0);
    }
    let viewers = viewers_in(users, conn)?;
    let kept: Vec<(UserId, DeviceId, String)> = keykeeper_extension_reports::table
        .filter(keykeeper_extension_reports::user_uuid.eq_any(users))
        .select((
            keykeeper_extension_reports::user_uuid,
            keykeeper_extension_reports::device_uuid,
            keykeeper_extension_reports::audience,
        ))
        .load(conn)?;
    let mut gone = 0;
    for (user, device, audience) in kept {
        if viewers.get(&user).is_some_and(|v| audience_of(v) == audience) {
            continue;
        }
        gone += diesel::delete(
            keykeeper_extension_reports::table
                .filter(keykeeper_extension_reports::user_uuid.eq(&user))
                .filter(keykeeper_extension_reports::device_uuid.eq(&device)),
        )
        .execute(conn)?;
    }
    Ok(gone)
}

/// The same for one person, inside a transaction the caller holds: a
/// removal, revocation, or confirmation, in the same transaction as the
/// membership's change (keykeeper_stale_memberships), so it can't be left
/// half done.
pub(super) fn forget_out_of_scope_of(user: &UserId, conn: &mut DbConnInner) -> QueryResult<()> {
    forget_out_of_scope_in(std::slice::from_ref(user), conn).map(drop)
}

/// Deletes every report of an organization's own people, when what it sees
/// changes as a whole (its setting, or removing its MSP): what they sent was
/// for the audience before.
fn forget_for_org_in(org: &OrganizationId, conn: &mut DbConnInner) -> QueryResult<usize> {
    let users: Vec<UserId> = own_members_in(org, conn)?.into_iter().map(|(_, user)| user).collect();
    if users.is_empty() {
        return Ok(0);
    }
    diesel::delete(keykeeper_extension_reports::table.filter(keykeeper_extension_reports::user_uuid.eq_any(users)))
        .execute(conn)
}

/// A report's locks on PostgreSQL, before it reads anything, in the order
/// every writer here takes them: the person's account (`FOR NO KEY UPDATE`:
/// one report, or one cleanup, of theirs at a time), their memberships
/// (`FOR SHARE`: a removal, revocation, or confirmation waits for the
/// report, or the report waits for it), and their organizations
/// (`FOR SHARE`: a switch waits for the report, or the report for it). On
/// SQLite the transaction holds the write lock already.
fn lock_reporter(user: &UserId, conn: &mut DbConnInner) -> QueryResult<()> {
    match conn {
        #[cfg(postgresql)]
        DbConnInner::Postgresql(pg) => {
            use crate::db::schema::users;
            users::table.filter(users::uuid.eq(user)).select(users::uuid).for_no_key_update().load::<UserId>(pg)?;
            users_organizations::table
                .filter(users_organizations::user_uuid.eq(user))
                .select(users_organizations::uuid)
                .order(users_organizations::uuid)
                .for_share()
                .load::<MembershipId>(pg)?;
            organizations::table
                .filter(
                    organizations::uuid.eq_any(
                        users_organizations::table
                            .filter(users_organizations::user_uuid.eq(user))
                            .select(users_organizations::org_uuid),
                    ),
                )
                .select(organizations::uuid)
                .order(organizations::uuid)
                .for_share()
                .load::<OrganizationId>(pg)
                .map(drop)
        }
        #[cfg(sqlite)]
        DbConnInner::Sqlite(_) => {
            let _ = user;
            Ok(())
        }
    }
}

/// A switch's locks on PostgreSQL: the organization's row, `FOR UPDATE` (one
/// switch at a time, and reports of its people wait), then the membership of
/// whoever turns it, `FOR SHARE`, so their role can't change while it's
/// decided. On SQLite the transaction holds the write lock already.
fn lock_organization(org: &OrganizationId, actor: Option<&UserId>, conn: &mut DbConnInner) -> QueryResult<()> {
    match conn {
        #[cfg(postgresql)]
        DbConnInner::Postgresql(pg) => {
            organizations::table
                .filter(organizations::uuid.eq(org))
                .select(organizations::uuid)
                .for_update()
                .load::<OrganizationId>(pg)?;
            match actor {
                Some(actor) => users_organizations::table
                    .filter(users_organizations::org_uuid.eq(org))
                    .filter(users_organizations::user_uuid.eq(actor))
                    .select(users_organizations::uuid)
                    .for_share()
                    .load::<MembershipId>(pg)
                    .map(drop),
                None => Ok(()),
            }
        }
        #[cfg(sqlite)]
        DbConnInner::Sqlite(_) => {
            let _ = (org, actor);
            Ok(())
        }
    }
}

/// A report, inside the transaction `lock_reporter` began: the organizations
/// that see this person now are decided here, and everything it writes
/// follows from that. What was kept for another audience goes first; then
/// the report replaces this device's last one unless that one is a newer
/// read; then each organization that sees it records the flagged extensions
/// it hasn't seen on this computer, and makes events for up to MOST_ALERTS
/// of those waiting, oldest first. `events`: whether organizations' event
/// logs are on. Answers with the events to stream once it's committed.
fn accept_in(
    reporter: &Reporter,
    inventory: &Inventory,
    events: bool,
    conn: &mut DbConnInner,
) -> QueryResult<(Accepted, Vec<Event>)> {
    let user = &reporter.user;
    let viewers = viewers_in(std::slice::from_ref(user), conn)?.remove(user).unwrap_or_default();
    forget_out_of_scope_in(std::slice::from_ref(user), conn)?;
    let mut accepted = Accepted {
        seen_by: viewers.iter().map(|(org, _)| org.clone()).collect(),
        ..Accepted::default()
    };
    if viewers.is_empty() {
        return Ok((accepted, Vec::new()));
    }
    accepted.kept = true;
    let row = || {
        keykeeper_extension_reports::table
            .filter(keykeeper_extension_reports::user_uuid.eq(user))
            .filter(keykeeper_extension_reports::device_uuid.eq(&reporter.device))
    };
    let before: Option<(i64, Option<NaiveDateTime>)> = row()
        .select((keykeeper_extension_reports::revision, keykeeper_extension_reports::complete_at))
        .first(conn)
        .optional()?;
    let now = Utc::now().naive_utc();
    if let Some((revision, _)) = before.filter(|(revision, _)| *revision >= inventory.revision) {
        accepted.newer = Some(revision);
    } else {
        let report = ExtensionReport {
            user_uuid: user.clone(),
            device_uuid: reporter.device.clone(),
            device_type: reporter.device_type,
            computer: inventory.computer.clone(),
            report: inventory.kept_json(),
            reported_at: now,
            revision: inventory.revision,
            audience: audience_of(&viewers),
            complete: inventory.complete,
            // An incomplete read keeps the time of the last whole one.
            complete_at: if inventory.complete {
                Some(now)
            } else {
                before.and_then(|(_, at)| at)
            },
        };
        if before.is_some() {
            diesel::delete(row()).execute(conn)?;
        }
        diesel::insert_into(keykeeper_extension_reports::table).values(&report).execute(conn)?;
    }
    // What's seen is recorded even from a read that came late: a flagged
    // extension that was there is worth knowing about.
    let mut made = Vec::new();
    if events {
        for (org, member) in &viewers {
            ExtensionAlert::observe_in(org, member, reporter, inventory, now, conn)?;
            made.extend(ExtensionAlert::drain_in(org, now, conn)?);
        }
    }
    accepted.alerts = made.len();
    Ok((accepted, made))
}

impl ExtensionReport {
    /// Its profiles, as kept; None if what's kept can't be read, which
    /// counts as an incomplete read.
    pub fn profiles(&self) -> Option<Vec<Value>> {
        match serde_json::from_str::<Value>(&self.report) {
            Ok(Value::Array(profiles)) => Some(profiles),
            _ => None,
        }
    }

    /// Takes a report from this person's computer (`accept_in`), in one
    /// transaction with its locks, and then streams the events it made.
    pub async fn accept(
        reporter: &Reporter,
        inventory: &Inventory,
        events: bool,
        conn: &DbConn,
    ) -> ApiResult<Accepted> {
        let (accepted, made) = conn
            .run(move |conn| {
                write_locked(
                    conn,
                    |conn| lock_reporter(&reporter.user, conn),
                    |conn| accept_in(reporter, inventory, events, conn),
                )
                .map_res("Error saving the browser extensions on this computer")
            })
            .await?;
        for event in &made {
            super::keykeeper_event_streaming::stream(event, conn).await;
        }
        Ok(accepted)
    }

    /// The organizations that see this person's computers now, sorted by id.
    pub async fn seen_by(user: &UserId, conn: &DbConn) -> ApiResult<Vec<OrganizationId>> {
        conn.run(move |conn| {
            viewers_in(std::slice::from_ref(user), conn)
                .map(|mut v| v.remove(user).unwrap_or_default().into_iter().map(|(org, _)| org).collect())
                .map_res("Error reading which organizations see your computers")
        })
        .await
    }

    /// For an organization: its own confirmed members' reports, each with
    /// their membership, that were made for exactly the organizations that
    /// see them now (a report made before this one saw them, or for one that
    /// no longer does, isn't shown, whatever became of its cleanup). None
    /// when it has the inventory off.
    pub async fn visible_to(
        org: &OrganizationId,
        conn: &DbConn,
    ) -> ApiResult<Option<Vec<(MembershipId, ExtensionReport)>>> {
        conn.run(move |conn| {
            let read = |conn: &mut DbConnInner| -> QueryResult<Option<Vec<(MembershipId, ExtensionReport)>>> {
                if !enabled_in(org, conn)? {
                    return Ok(None);
                }
                let members: HashMap<UserId, MembershipId> =
                    own_members_in(org, conn)?.into_iter().map(|(member, user)| (user, member)).collect();
                let users: Vec<UserId> = members.keys().cloned().collect();
                if users.is_empty() {
                    return Ok(Some(Vec::new()));
                }
                let viewers = viewers_in(&users, conn)?;
                let reports: Vec<ExtensionReport> = keykeeper_extension_reports::table
                    .filter(keykeeper_extension_reports::user_uuid.eq_any(&users))
                    .load(conn)?;
                Ok(Some(
                    reports
                        .into_iter()
                        .filter(|r| viewers.get(&r.user_uuid).is_some_and(|v| audience_of(v) == r.audience))
                        .filter_map(|r| Some((members.get(&r.user_uuid)?.clone(), r)))
                        .collect(),
                ))
            };
            read(conn).map_res("Error reading the browser extensions on people's computers")
        })
        .await
    }

    /// Deletes this person's reports that were made for other organizations
    /// than see them now (`forget_out_of_scope_in`), in a transaction of its
    /// own with a report's locks: after a change to their memberships that
    /// didn't do it in its own transaction.
    pub async fn forget_out_of_scope(user: &UserId, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            write_locked(conn, |conn| lock_reporter(user, conn), |conn| forget_out_of_scope_of(user, conn))
                .map_res("Error deleting the browser extensions on your computers")
        })
        .await
    }

    /// Every report kept for these people, as stored (tests).
    #[cfg(test)]
    pub async fn find_by_users(users: Vec<UserId>, conn: &DbConn) -> ApiResult<Vec<Self>> {
        conn.run(move |conn| {
            keykeeper_extension_reports::table
                .filter(keykeeper_extension_reports::user_uuid.eq_any(users))
                .load::<Self>(conn)
                .map_res("Error reading the browser extensions on people's computers")
        })
        .await
    }
}

/// Whoever turns an organization's switch, for its event and its MSP's log.
pub struct Actor {
    pub user: UserId,
    pub email: String,
    pub device_type: i32,
    pub ip: String,
}

/// What a switch did.
#[derive(Debug, PartialEq, Eq)]
pub enum Switched {
    /// Whoever asked may not turn it: nothing changed.
    NotAllowed,
    /// It was so already.
    Unchanged,
    Changed,
}

/// An organization's "Browser extensions on computers": whether its owners
/// and admins see the browser extensions on its people's computers.
#[derive(Identifiable, Queryable, Insertable)]
#[diesel(table_name = org_extension_inventory)]
#[diesel(primary_key(org_uuid))]
pub struct OrgExtensionInventory {
    pub org_uuid: OrganizationId,
    pub enabled: bool,
}

/// Whether someone may turn an organization's switch: a confirmed owner or
/// admin of their own, or an MSP's person there who is that MSP's admin
/// (not a technician). A read that fails is an error, never a yes or a no.
fn may_switch_in(org: &OrganizationId, user: &UserId, conn: &mut DbConnInner) -> QueryResult<bool> {
    let Some(member) = admin_in(org, user, conn)? else {
        return Ok(false);
    };
    let from_msp =
        msp_memberships::table.filter(msp_memberships::membership_uuid.eq(&member)).count().get_result::<i64>(conn)?
            > 0;
    if !from_msp {
        return Ok(true);
    }
    let Some(msp) = msp_clients::table
        .filter(msp_clients::org_uuid.eq(org))
        .select(msp_clients::msp_uuid)
        .first::<MspId>(conn)
        .optional()?
    else {
        return Ok(false);
    };
    let role = msp_staff::table
        .filter(msp_staff::msp_uuid.eq(&msp))
        .filter(msp_staff::user_uuid.eq(user))
        .select(msp_staff::role)
        .first::<i32>(conn)
        .optional()?;
    Ok(role == Some(MspRole::Admin as i32))
}

/// Someone's membership if they're a confirmed owner or admin of the
/// organization (an MSP's person too, with that role there).
fn admin_in(org: &OrganizationId, user: &UserId, conn: &mut DbConnInner) -> QueryResult<Option<MembershipId>> {
    users_organizations::table
        .filter(users_organizations::org_uuid.eq(org))
        .filter(users_organizations::user_uuid.eq(user))
        .filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
        .filter(users_organizations::atype.eq_any([MembershipType::Owner as i32, MembershipType::Admin as i32]))
        .select(users_organizations::uuid)
        .first(conn)
        .optional()
}

/// The switch, inside the transaction `lock_organization` began: who may
/// turn it and whether it's a change are decided under the organization's
/// lock, and the setting, the cleanup of its people's reports, its event,
/// and its MSP's log entry are written together. A failure anywhere writes
/// none of it, so trying again does all of it, once.
fn switch_in(
    org: &OrganizationId,
    enabled: bool,
    actor: &Actor,
    events: bool,
    conn: &mut DbConnInner,
) -> QueryResult<(Switched, Option<Event>, Option<MspEvent>)> {
    if !may_switch_in(org, &actor.user, conn)? {
        return Ok((Switched::NotAllowed, None, None));
    }
    if enabled_in(org, conn)? == enabled {
        return Ok((Switched::Unchanged, None, None));
    }
    diesel::delete(org_extension_inventory::table.filter(org_extension_inventory::org_uuid.eq(org))).execute(conn)?;
    diesel::insert_into(org_extension_inventory::table)
        .values(OrgExtensionInventory {
            org_uuid: org.clone(),
            enabled,
        })
        .execute(conn)?;
    forget_for_org_in(org, conn)?;
    let event = if events {
        let kind = if enabled {
            EventType::KeykeeperExtensionInventoryOn
        } else {
            EventType::KeykeeperExtensionInventoryOff
        };
        let mut event = Event::new(kind as i32, None);
        event.org_uuid = Some(org.clone());
        event.act_user_uuid = Some(actor.user.clone());
        event.device_type = Some(actor.device_type);
        event.ip_address = Some(actor.ip.clone());
        diesel::insert_into(event::table).values(&event).execute(conn)?;
        Some(event)
    } else {
        None
    };
    let msp = msp_clients::table
        .filter(msp_clients::org_uuid.eq(org))
        .select(msp_clients::msp_uuid)
        .first::<MspId>(conn)
        .optional()?;
    let logged = match msp {
        Some(msp) => {
            let name: String =
                organizations::table.filter(organizations::uuid.eq(org)).select(organizations::name).first(conn)?;
            let mut entry = MspEvent::new(msp, "client_extension_inventory_set");
            entry.actor_uuid = Some(actor.user.clone());
            entry.actor_email = Some(actor.email.clone());
            entry.ip = Some(actor.ip.clone());
            entry.org_uuid = Some(org.clone());
            entry.org_name = Some(name);
            entry.detail = Some(
                if enabled {
                    "on"
                } else {
                    "off"
                }
                .to_owned(),
            );
            diesel::insert_into(msp_events::table).values(&entry).execute(conn)?;
            Some(entry)
        }
        None => None,
    };
    Ok((Switched::Changed, event, logged))
}

impl OrgExtensionInventory {
    /// Whether the organization has it on: its own setting, or the default.
    pub async fn enabled(org_uuid: &OrganizationId, conn: &DbConn) -> ApiResult<bool> {
        conn.run(move |conn| {
            enabled_in(org_uuid, conn).map_res("Error reading an organization's browser extensions setting")
        })
        .await
    }

    /// Whether someone may see and turn the organization's switch (`may_switch_in`).
    pub async fn may_switch(org: &OrganizationId, user: &UserId, conn: &DbConn) -> ApiResult<bool> {
        conn.run(move |conn| {
            may_switch_in(org, user, conn).map_res("Error reading who manages an organization's settings")
        })
        .await
    }

    /// Whether someone is a confirmed owner or admin of the organization,
    /// who sees its people's computers.
    pub async fn sees(org: &OrganizationId, user: &UserId, conn: &DbConn) -> ApiResult<bool> {
        let member =
            conn.run(move |conn| admin_in(org, user, conn).map_res("Error reading an organization's admins")).await?;
        Ok(member.is_some())
    }

    /// Turns it on or off for whoever asks, if they may (`switch_in`), in
    /// one transaction with the organization's lock; its event and MSP log
    /// entry stream once that's committed. `events`: whether organizations'
    /// event logs are on.
    pub async fn switch(
        org: &OrganizationId,
        enabled: bool,
        actor: &Actor,
        events: bool,
        conn: &DbConn,
    ) -> ApiResult<Switched> {
        let (switched, event, logged) = conn
            .run(move |conn| {
                write_locked(
                    conn,
                    |conn| lock_organization(org, Some(&actor.user), conn),
                    |conn| switch_in(org, enabled, actor, events, conn),
                )
                .map_res("Error saving an organization's browser extensions setting")
            })
            .await?;
        if let Some(event) = &event {
            super::keykeeper_event_streaming::stream(event, conn).await;
        }
        if let Some(entry) = &logged
            && !super::keykeeper_msp::CLIENT_ONLY_EVENTS.contains(&entry.event.as_str())
        {
            super::keykeeper_event_streaming::stream_msp(entry, conn).await;
        }
        Ok(switched)
    }

    /// After an organization's MSP is removed: if that turned the inventory
    /// off (it was on only by being the MSP's client), its people's reports
    /// go, as switching it off does. With its own setting, or the Business
    /// preset, nothing changes.
    pub async fn forget_unless_on(org: &OrganizationId, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            write_locked(
                conn,
                |conn| lock_organization(org, None, conn),
                |conn| {
                    if enabled_in(org, conn)? {
                        return Ok(());
                    }
                    forget_for_org_in(org, conn).map(drop)
                },
            )
            .map_res("Error deleting the browser extensions on an organization's computers")
        })
        .await
    }

    /// The organization's MSP, by id and name, for its Settings page.
    pub async fn msp_of(org: &OrganizationId, conn: &DbConn) -> ApiResult<Option<(MspId, String)>> {
        conn.run(move |conn| {
            let read = |conn: &mut DbConnInner| -> QueryResult<Option<(MspId, String)>> {
                let Some(msp) = msp_clients::table
                    .filter(msp_clients::org_uuid.eq(org))
                    .select(msp_clients::msp_uuid)
                    .first::<MspId>(conn)
                    .optional()?
                else {
                    return Ok(None);
                };
                let name: Option<String> =
                    msps::table.filter(msps::uuid.eq(&msp)).select(msps::name).first(conn).optional()?;
                Ok(name.map(|name| (msp, name)))
            };
            read(conn).map_res("Error reading an organization's MSP")
        })
        .await
    }

    /// The names of these organizations, by id, sorted by name.
    pub async fn names(orgs: Vec<OrganizationId>, conn: &DbConn) -> ApiResult<Vec<(OrganizationId, String)>> {
        if orgs.is_empty() {
            return Ok(Vec::new());
        }
        conn.run(move |conn| {
            organizations::table
                .filter(organizations::uuid.eq_any(orgs))
                .select((organizations::uuid, organizations::name))
                .order((organizations::name, organizations::uuid))
                .load(conn)
                .map_res("Error reading organizations' names")
        })
        .await
    }
}

/// A flagged extension an organization was told about on a computer, or is
/// to be (`alerted_at` empty), with what was seen.
#[derive(Debug, Queryable, Insertable)]
#[diesel(table_name = keykeeper_extension_alerts)]
pub struct ExtensionAlert {
    pub org_uuid: OrganizationId,
    pub device_uuid: DeviceId,
    pub extension_id: String,
    /// When it was seen.
    pub created_at: NaiveDateTime,
    /// When its event was written; None while it waits.
    pub alerted_at: Option<NaiveDateTime>,
    /// Whose report it was in, and their membership there.
    pub member_uuid: MembershipId,
    pub user_uuid: UserId,
    pub device_type: i32,
    pub ip_address: String,
    /// The event's detail (`alert_words`).
    pub detail: String,
}

impl ExtensionAlert {
    /// Records each flagged extension in a report that the organization
    /// hasn't seen on this computer, to be told about (`drain_in`). An
    /// extension is one alert per computer, whichever profile, browser, or
    /// account it's in, and even if it's removed and comes back. A record
    /// made by another report at the same moment is left as it is, without
    /// failing the transaction.
    fn observe_in(
        org: &OrganizationId,
        member: &MembershipId,
        reporter: &Reporter,
        inventory: &Inventory,
        now: NaiveDateTime,
        conn: &mut DbConnInner,
    ) -> QueryResult<()> {
        let mut seen = HashSet::new();
        for (profile, extension) in inventory.flagged() {
            if !seen.insert(extension.id.as_str()) {
                continue;
            }
            let row = Self {
                org_uuid: org.clone(),
                device_uuid: reporter.device.clone(),
                extension_id: extension.id.clone(),
                created_at: now,
                alerted_at: None,
                member_uuid: member.clone(),
                user_uuid: reporter.user.clone(),
                device_type: reporter.device_type,
                ip_address: reporter.ip.clone(),
                detail: alert_words(profile, extension, inventory.computer.as_deref()),
            };
            crate::on_its_database!(
                conn,
                diesel::insert_into(keykeeper_extension_alerts::table)
                    .values(&row)
                    .on_conflict((
                        keykeeper_extension_alerts::org_uuid,
                        keykeeper_extension_alerts::device_uuid,
                        keykeeper_extension_alerts::extension_id,
                    ))
                    .do_nothing()
                    .execute(conn)
            )?;
        }
        Ok(())
    }

    /// Makes an event in the organization's log for each alert waiting
    /// there, oldest first, at most MOST_ALERTS: about the member, by them
    /// and their device, with the computer, the extension, and its flags in
    /// words, as they were seen. Each is dated when it's made, a microsecond
    /// after the one before: the log pages by time, and events of the same
    /// moment could fall between its pages. Each alert's mark and its event
    /// are written together, and an alert another report is telling at the
    /// same moment is left to that one. Answers with the events made.
    fn drain_in(org: &OrganizationId, now: NaiveDateTime, conn: &mut DbConnInner) -> QueryResult<Vec<Event>> {
        let waiting: Vec<Self> = keykeeper_extension_alerts::table
            .filter(keykeeper_extension_alerts::org_uuid.eq(org))
            .filter(keykeeper_extension_alerts::alerted_at.is_null())
            .order((
                keykeeper_extension_alerts::created_at,
                keykeeper_extension_alerts::device_uuid,
                keykeeper_extension_alerts::extension_id,
            ))
            .limit(i64::try_from(MOST_ALERTS).expect("a small number"))
            .load(conn)?;
        let mut made = Vec::new();
        let mut at = now;
        for alert in waiting {
            let marked = diesel::update(
                keykeeper_extension_alerts::table
                    .filter(keykeeper_extension_alerts::org_uuid.eq(&alert.org_uuid))
                    .filter(keykeeper_extension_alerts::device_uuid.eq(&alert.device_uuid))
                    .filter(keykeeper_extension_alerts::extension_id.eq(&alert.extension_id))
                    .filter(keykeeper_extension_alerts::alerted_at.is_null()),
            )
            .set(keykeeper_extension_alerts::alerted_at.eq(now))
            .execute(conn)?;
            if marked == 0 {
                continue;
            }
            let mut event = Event::new(EventType::KeykeeperExtensionFlagged as i32, Some(at));
            at += TimeDelta::microseconds(1);
            event.org_uuid = Some(alert.org_uuid);
            event.org_user_uuid = Some(alert.member_uuid);
            event.act_user_uuid = Some(alert.user_uuid);
            event.device_type = Some(alert.device_type);
            event.ip_address = Some(alert.ip_address);
            event.keykeeper_detail = Some(alert.detail);
            diesel::insert_into(event::table).values(&event).execute(conn)?;
            made.push(event);
        }
        Ok(made)
    }

    /// An organization's alerts, told and waiting (tests).
    #[cfg(test)]
    pub async fn of(org: &OrganizationId, conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| {
            keykeeper_extension_alerts::table
                .filter(keykeeper_extension_alerts::org_uuid.eq(org))
                .order(keykeeper_extension_alerts::extension_id)
                .load(conn)
                .unwrap()
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn lastpass() -> Value {
        json!({
            "id": "hdokiejnpimakedhajhdlcegeplioahd",
            "name": "LastPass: Free Password Manager",
            "version": "4.150.0",
            "source": "store",
            "enabled": true,
            "permissions": ["tabs", "storage", "scripting", "tabs"],
            "hosts": ["<all_urls>"],
            "flags": ["everyPage", "passwordManager", "allSites"],
            "storage": { "vault": "never kept" },
        })
    }

    fn report(profiles: Value) -> Value {
        json!({ "computer": "DESKTOP-7Q2", "profiles": profiles, "complete": true, "revision": 1 })
    }

    /// A body as an app sends it: whole, and its first read.
    fn whole(mut body: Value) -> Value {
        if let Some(fields) = body.as_object_mut() {
            fields.entry("complete").or_insert(json!(true));
            fields.entry("revision").or_insert(json!(1));
        }
        body
    }

    #[test]
    fn a_report_keeps_only_the_fields_it_knows_sorted_and_each_once() {
        let inventory = Inventory::from_json(&json!({
            "computer": "  DESKTOP-7Q2 ",
            "complete": false,
            "revision": 7,
            "history": ["https://history.example.test/"],
            "profiles": [
                { "browser": "chrome", "work": true, "name": "Work", "email": "ana@acme.test", "extensions": [lastpass()] },
                { "browser": "firefox", "work": false, "folder": "abc.default-release", "extensions": [] },
            ],
        }))
        .unwrap();
        assert_eq!(inventory.computer.as_deref(), Some("DESKTOP-7Q2"));
        assert_eq!((inventory.complete, inventory.revision), (false, 7));
        let kept = inventory.kept_json();
        for never in ["history.example.test", "ana@acme.test", "abc.default-release", "never kept"] {
            assert!(!kept.contains(never), "{never} in {kept}");
        }
        let ext = &inventory.profiles[0].extensions[0];
        assert_eq!(ext.permissions, ["scripting", "storage", "tabs"]);
        // In the list's order.
        assert_eq!(ext.flags, ["passwordManager", "allSites", "everyPage"]);
        let profiles: Value = serde_json::from_str(&kept).unwrap();
        assert_eq!(
            profiles[0]["extensions"][0].as_object().unwrap().keys().cloned().collect::<BTreeSet<_>>(),
            ["enabled", "flags", "hosts", "id", "name", "permissions", "source", "version"]
                .into_iter()
                .map(str::to_owned)
                .collect::<BTreeSet<_>>()
        );
        // Another profile has no name at all.
        assert_eq!(profiles[1], json!({ "browser": "firefox", "work": false, "extensions": [] }));
    }

    #[test]
    fn another_profile_is_never_named() {
        let named = report(json!([{ "browser": "chrome", "work": false, "name": "Personal", "extensions": [] }]));
        assert_eq!(Inventory::from_json(&named), Err("Only a work profile is sent with its name."));
        let unnamed = report(json!([{ "browser": "chrome", "work": false, "name": null, "extensions": [] }]));
        assert!(Inventory::from_json(&unnamed).is_ok());
    }

    #[test]
    fn anything_wrong_is_refused() {
        let with = |key: &str, value: Value| {
            let mut ext = lastpass();
            ext[key] = value;
            report(json!([{ "browser": "chrome", "work": true, "name": "Work", "extensions": [ext] }]))
        };
        let too_many_profiles: Vec<Value> = (0..51).map(|_| json!({ "browser": "chrome", "work": false })).collect();
        let too_many_extensions: Vec<Value> = (0..301)
            .map(|n| {
                let mut ext = lastpass();
                ext["id"] = json!(format!("ext{n}"));
                ext
            })
            .collect();
        let too_many_hosts: Vec<String> = (0..201).map(|n| format!("https://{n}.example.test/*")).collect();
        let refused = [
            json!([]),
            whole(json!({ "profiles": "none" })),
            whole(json!({ "profiles": too_many_profiles })),
            whole(json!({ "computer": "x".repeat(65), "profiles": [] })),
            whole(json!({ "computer": "two\nlines", "profiles": [] })),
            json!({ "profiles": [], "revision": 1 }),
            json!({ "profiles": [], "complete": "yes", "revision": 1 }),
            json!({ "profiles": [], "complete": true }),
            json!({ "profiles": [], "complete": true, "revision": 0 }),
            json!({ "profiles": [], "complete": true, "revision": -3 }),
            json!({ "profiles": [], "complete": true, "revision": "2" }),
            report(json!([{ "browser": "safari", "work": true, "extensions": [] }])),
            report(json!([{ "browser": "chrome", "extensions": [] }])),
            report(json!([{ "browser": "chrome", "work": true, "name": "", "extensions": [] }])),
            report(json!([{ "browser": "chrome", "work": false, "extensions": too_many_extensions }])),
            with("id", json!("")),
            with("id", json!("has space")),
            with("id", json!("x".repeat(129))),
            with("name", json!("")),
            with("name", json!("line\nbreak")),
            with("version", json!("1".repeat(65))),
            with("source", json!("website")),
            with("enabled", json!("yes")),
            with("permissions", json!("tabs")),
            with("hosts", json!(too_many_hosts)),
            with("hosts", json!(["x".repeat(257)])),
            with("flags", json!(["dangerous"])),
        ];
        for body in refused {
            assert!(Inventory::from_json(&body).is_err(), "{body}");
        }
        // The limits themselves are fine.
        let fifty: Vec<Value> =
            (0..50).map(|_| json!({ "browser": "edge", "work": false, "extensions": [] })).collect();
        let most = report(json!(fifty));
        assert!(Inventory::from_json(&most).is_ok());
        assert!(Inventory::from_json(&whole(json!({ "computer": "x".repeat(64), "profiles": [] }))).is_ok());
        let three_hundred: Vec<Value> = too_many_extensions[..300].to_vec();
        assert!(
            Inventory::from_json(&report(json!([{ "browser": "chrome", "work": false, "extensions": three_hundred }])))
                .is_ok()
        );
        assert!(Inventory::from_json(&with("hosts", json!(too_many_hosts[..200]))).is_ok());
        assert!(Inventory::from_json(&with("hosts", json!(["x".repeat(256)]))).is_ok());
    }

    /// The same id twice in a profile is one extension with what both copies
    /// say, whichever comes first: a flagged copy after a plain one keeps its
    /// flags.
    #[test]
    fn a_duplicate_keeps_every_flag_of_both_copies() {
        let mut plain = lastpass();
        plain["flags"] = json!([]);
        plain["enabled"] = json!(false);
        plain["hosts"] = json!(["https://a.example.test/*"]);
        for order in [[plain.clone(), lastpass()], [lastpass(), plain.clone()]] {
            let inventory =
                Inventory::from_json(&report(json!([{ "browser": "chrome", "work": false, "extensions": order }])))
                    .unwrap();
            let extensions = &inventory.profiles[0].extensions;
            assert_eq!(extensions.len(), 1);
            assert_eq!(extensions[0].flags, ["passwordManager", "allSites", "everyPage"]);
            assert_eq!(extensions[0].hosts, ["<all_urls>", "https://a.example.test/*"]);
            assert!(extensions[0].enabled);
            assert_eq!(inventory.flagged().count(), 1);
        }
    }

    /// A report's profiles come to at most MOST_REPORT_BYTES, to the byte.
    #[test]
    fn a_report_is_at_most_four_megabytes() {
        let host = |n: usize, len: usize| {
            let start = format!("https://{n:07}.example.test/");
            format!("{start}{}", "a".repeat(len - start.len()))
        };
        let extension = |n: usize, hosts: Vec<String>| Extension {
            id: format!("{n:032}"),
            name: "Filler".to_owned(),
            version: "1".to_owned(),
            source: "store".to_owned(),
            enabled: true,
            permissions: Vec::new(),
            hosts,
            flags: Vec::new(),
        };
        let size = |e: &Extension| serde_json::to_string(e).unwrap().len();
        let profile = |extensions: Vec<Extension>| Profile {
            browser: "chrome".to_owned(),
            work: false,
            name: None,
            extensions,
        };
        let empty = serde_json::to_string(&[profile(Vec::new())]).unwrap().len();
        // Extensions of 60 hosts each (fewer than 300 of them fill it), then
        // one that makes up the rest exactly, with one host of the length
        // that's left.
        let mut next = 0;
        let full = |next: &mut usize| {
            let hosts = (0..60)
                .map(|_| {
                    *next += 1;
                    host(*next, 250)
                })
                .collect();
            extension(*next, hosts)
        };
        let mut extensions = vec![full(&mut next)];
        let each = size(&extensions[0]);
        let mut total = empty + each;
        while total + 2 * (each + 1) < MOST_REPORT_BYTES {
            extensions.push(full(&mut next));
            total += each + 1;
        }
        let left = MOST_REPORT_BYTES - total - 1;
        let mut hosts: Vec<String> = Vec::new();
        let mut last = extension(next + 1, Vec::new());
        while size(&last) + 250 < left {
            next += 1;
            hosts.push(host(next, 200));
            last = extension(next + 1, hosts.clone());
        }
        let short = size(&extension(next + 1, [hosts.clone(), vec![host(next + 1, 40)]].concat()));
        hosts.push(host(next + 1, 40 + left - short));
        extensions.push(extension(next + 2, hosts));
        assert!(extensions.len() <= MOST_EXTENSIONS);
        assert!(extensions.iter().all(|e| e.hosts.len() <= MOST_LISTED));
        let at_most = profile(extensions);
        assert_eq!(serde_json::to_string(&[&at_most]).unwrap().len(), MOST_REPORT_BYTES);
        let body = |p: &Profile| report(serde_json::to_value([p]).unwrap());
        assert!(Inventory::from_json(&body(&at_most)).is_ok());
        let mut over = at_most;
        over.extensions[0].name.push('s');
        assert_eq!(
            Inventory::from_json(&body(&over)),
            Err("A report's profiles come to at most 4 MB. Leave some out and say it's incomplete.")
        );
    }

    #[test]
    fn an_alert_says_the_extension_where_it_is_and_its_flags() {
        let inventory = Inventory::from_json(&report(json!([
            { "browser": "chrome", "work": false, "extensions": [lastpass(), {
                "id": "ddkjiahejlhfcafbddmgiahcphecmpfh",
                "name": "uBlock Origin Lite",
                "version": "2025.1.1",
                "source": "store",
                "enabled": true,
                "permissions": ["declarativeNetRequest", "storage"],
            }] },
        ])))
        .unwrap();
        let flagged: Vec<_> = inventory.flagged().collect();
        assert_eq!(flagged.len(), 1);
        let (profile, ext) = flagged[0];
        assert_eq!(
            alert_words(profile, ext, inventory.computer.as_deref()),
            "LastPass: Free Password Manager 4.150.0 (hdokiejnpimakedhajhdlcegeplioahd) in Chrome on DESKTOP-7Q2: \
             another password manager, access to all sites, reads or changes every page"
        );
        let mut no_version = ext.clone();
        no_version.version = String::new();
        assert_eq!(
            alert_words(profile, &no_version, None),
            "LastPass: Free Password Manager (hdokiejnpimakedhajhdlcegeplioahd) in Chrome on a computer: \
             another password manager, access to all sites, reads or changes every page"
        );
    }
}
