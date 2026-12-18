// Keykeeper: the browser extensions on the computers of an organization's
// people (DESIGN.md, "Browser extension management"). A member's desktop app
// reads each browser profile's extensions from the profile's own files (never
// history, browsing data, or an extension's storage) and sends, for the
// computer it runs on: each profile's browser, whether it's a work profile
// (and then its name), and each extension's id, name, version, where it came
// from, whether it's on, its permissions and host access, and its flags. The
// server checks every field and keeps only those, one report per account and
// device, and only while an organization the person has joined sees them.

use std::collections::{BTreeSet, HashSet};

use chrono::{NaiveDateTime, Utc};
use diesel::prelude::*;
use serde::Serialize;
use serde_json::Value;

use crate::{
    api::{ApiResult, EmptyResult},
    db::{
        DbConn,
        keykeeper_schema::{keykeeper_extension_alerts, keykeeper_extension_reports, org_extension_inventory},
    },
    error::MapResult,
};

use super::{DeviceId, Membership, MspClient, OrgSetup, OrganizationId, UserId, msp_memberships_among};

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
        extensions.dedup_by(|a, b| a.id == b.id);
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
        if !data.is_object() {
            return Err(SHAPE);
        }
        let computer = match &data["computer"] {
            Value::Null => None,
            v => Some(field(v, 64).ok_or(COMPUTER)?).filter(|c| !c.is_empty()),
        };
        let listed: &[Value] = match &data["profiles"] {
            Value::Array(listed) if listed.len() <= MOST_PROFILES => listed,
            _ => return Err(SHAPE),
        };
        let profiles = listed.iter().map(Profile::from_json).collect::<Result<Vec<_>, _>>()?;
        Ok(Inventory {
            computer,
            profiles,
        })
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
}

impl ExtensionReport {
    /// Its profiles, as kept; none if what's kept can't be read.
    pub fn profiles(&self) -> Vec<Value> {
        match serde_json::from_str::<Value>(&self.report) {
            Ok(Value::Array(profiles)) => profiles,
            _ => Vec::new(),
        }
    }

    /// Replaces this account's report from this device. It writes before it
    /// reads, so two reports at once never wait on each other's read
    /// (SQLite), and the second of two first reports updates the row the
    /// first made.
    pub async fn save(
        user: &UserId,
        device: &DeviceId,
        device_type: i32,
        inventory: &Inventory,
        conn: &DbConn,
    ) -> EmptyResult {
        let row = Self {
            user_uuid: user.clone(),
            device_uuid: device.clone(),
            device_type,
            computer: inventory.computer.clone(),
            report: inventory.kept_json(),
            reported_at: Utc::now().naive_utc(),
        };
        conn.run(move |conn| {
            let save = |conn: &mut crate::db::DbConnInner| {
                conn.transaction(|conn| {
                    let updated = diesel::update(
                        keykeeper_extension_reports::table
                            .filter(keykeeper_extension_reports::user_uuid.eq(&row.user_uuid))
                            .filter(keykeeper_extension_reports::device_uuid.eq(&row.device_uuid)),
                    )
                    .set((
                        keykeeper_extension_reports::device_type.eq(row.device_type),
                        keykeeper_extension_reports::computer.eq(&row.computer),
                        keykeeper_extension_reports::report.eq(&row.report),
                        keykeeper_extension_reports::reported_at.eq(row.reported_at),
                    ))
                    .execute(conn)?;
                    if updated == 0 {
                        diesel::insert_into(keykeeper_extension_reports::table).values(&row).execute(conn)?;
                    }
                    Ok::<(), diesel::result::Error>(())
                })
            };
            match save(conn) {
                // Another report from this device made the row first: update it.
                Err(diesel::result::Error::DatabaseError(diesel::result::DatabaseErrorKind::UniqueViolation, _)) => {
                    save(conn)
                }
                other => other,
            }
            .map_res("Error saving the browser extensions on this computer")
        })
        .await
    }

    /// The reports these people's computers last sent; anyone who hasn't
    /// reported is left out.
    pub async fn find_by_users(users: Vec<UserId>, conn: &DbConn) -> ApiResult<Vec<Self>> {
        if users.is_empty() {
            return Ok(Vec::new());
        }
        conn.run(move |conn| {
            keykeeper_extension_reports::table
                .filter(keykeeper_extension_reports::user_uuid.eq_any(users))
                .load::<Self>(conn)
                .map_res("Error reading the browser extensions on people's computers")
        })
        .await
    }

    /// Deletes every report this account's computers sent.
    pub async fn delete_for_user(user: &UserId, conn: &DbConn) -> EmptyResult {
        let user = user.clone();
        conn.run(move |conn| {
            diesel::delete(keykeeper_extension_reports::table.filter(keykeeper_extension_reports::user_uuid.eq(user)))
                .execute(conn)
                .map(|_| ())
                .map_res("Error deleting the browser extensions on your computers")
        })
        .await
    }

    /// The organizations that see this person's computers: those they're a
    /// confirmed member of, not through an MSP (a client never sees its
    /// MSP's people's computers), that have the inventory on. Their apps send
    /// only while there's one, and the server keeps a report only then.
    pub async fn seen_by(user: &UserId, conn: &DbConn) -> ApiResult<Vec<OrganizationId>> {
        let confirmed = Membership::find_confirmed_by_user(user, conn).await;
        let from_msp = msp_memberships_among(confirmed.iter().map(|m| m.uuid.clone()).collect(), conn).await?;
        let orgs = confirmed.into_iter().filter(|m| !from_msp.contains(&m.uuid)).map(|m| m.org_uuid).collect();
        OrgExtensionInventory::enabled_among(orgs, conn).await
    }

    /// Deletes someone's reports once no organization sees them: when the
    /// last one that has it on turns it off, or they leave it, are removed,
    /// or are revoked there. True when they were deleted, or there were none.
    pub async fn forget_unless_seen(user: &UserId, conn: &DbConn) -> ApiResult<bool> {
        if !Self::seen_by(user, conn).await?.is_empty() {
            return Ok(false);
        }
        Self::delete_for_user(user, conn).await?;
        Ok(true)
    }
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

impl OrgExtensionInventory {
    /// Without a row: on for an organization made with the Business preset
    /// and for an MSP's client, off for one made the upstream way (a family
    /// or a group).
    pub async fn by_default(org_uuid: &OrganizationId, conn: &DbConn) -> bool {
        OrgSetup::find_by_org(org_uuid, conn).await.is_some_and(|s| s.preset.as_deref() == Some(BUSINESS_PRESET))
            || MspClient::find_by_org(org_uuid, conn).await.is_some()
    }

    /// Whether the organization has it on: its own setting, or the default.
    pub async fn enabled(org_uuid: &OrganizationId, conn: &DbConn) -> ApiResult<bool> {
        let org = org_uuid.clone();
        let set: Option<bool> = conn
            .run(move |conn| {
                org_extension_inventory::table
                    .filter(org_extension_inventory::org_uuid.eq(org))
                    .select(org_extension_inventory::enabled)
                    .first::<bool>(conn)
                    .optional()
                    .map_res("Error reading an organization's browser extensions setting")
            })
            .await?;
        match set {
            Some(enabled) => Ok(enabled),
            None => Ok(Self::by_default(org_uuid, conn).await),
        }
    }

    /// Which of these organizations have it on.
    pub async fn enabled_among(orgs: Vec<OrganizationId>, conn: &DbConn) -> ApiResult<Vec<OrganizationId>> {
        let mut on = Vec::new();
        for org in orgs {
            if Self::enabled(&org, conn).await? {
                on.push(org);
            }
        }
        Ok(on)
    }

    pub async fn set(org_uuid: &OrganizationId, enabled: bool, conn: &DbConn) -> EmptyResult {
        let row = Self {
            org_uuid: org_uuid.clone(),
            enabled,
        };
        conn.run(move |conn| {
            conn.transaction(|conn| {
                diesel::delete(
                    org_extension_inventory::table.filter(org_extension_inventory::org_uuid.eq(&row.org_uuid)),
                )
                .execute(conn)?;
                diesel::insert_into(org_extension_inventory::table).values(&row).execute(conn)
            })
            .map(|_| ())
            .map_res("Error saving an organization's browser extensions setting")
        })
        .await
    }
}

/// A flagged extension an organization was alerted about on a computer.
#[derive(Queryable, Insertable)]
#[diesel(table_name = keykeeper_extension_alerts)]
pub struct ExtensionAlert {
    pub org_uuid: OrganizationId,
    pub device_uuid: DeviceId,
    pub extension_id: String,
    pub created_at: NaiveDateTime,
}

impl ExtensionAlert {
    /// The extensions this organization was already alerted about on this
    /// computer.
    pub async fn already(org_uuid: &OrganizationId, device: &DeviceId, conn: &DbConn) -> ApiResult<HashSet<String>> {
        let (org, device) = (org_uuid.clone(), device.clone());
        conn.run(move |conn| {
            keykeeper_extension_alerts::table
                .filter(keykeeper_extension_alerts::org_uuid.eq(org))
                .filter(keykeeper_extension_alerts::device_uuid.eq(device))
                .select(keykeeper_extension_alerts::extension_id)
                .load::<String>(conn)
                .map(|ids| ids.into_iter().collect())
                .map_res("Error reading which browser extensions were alerted")
        })
        .await
    }

    /// Records an alert; true when it's new. Two reports at once can't both
    /// record the same one: the second finds the first's row.
    pub async fn record(
        org_uuid: &OrganizationId,
        device: &DeviceId,
        extension: &str,
        conn: &DbConn,
    ) -> ApiResult<bool> {
        let row = Self {
            org_uuid: org_uuid.clone(),
            device_uuid: device.clone(),
            extension_id: extension.to_owned(),
            created_at: Utc::now().naive_utc(),
        };
        conn.run(move |conn| {
            match diesel::insert_into(keykeeper_extension_alerts::table).values(&row).execute(conn) {
                Ok(_) => Ok(true),
                Err(diesel::result::Error::DatabaseError(diesel::result::DatabaseErrorKind::UniqueViolation, _)) => {
                    Ok(false)
                }
                Err(e) => Err(e),
            }
            .map_res("Error recording a browser extension's alert")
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
        json!({ "computer": "DESKTOP-7Q2", "profiles": profiles })
    }

    #[test]
    fn a_report_keeps_only_the_fields_it_knows_sorted_and_each_once() {
        let inventory = Inventory::from_json(&json!({
            "computer": "  DESKTOP-7Q2 ",
            "history": ["https://history.example.test/"],
            "profiles": [
                { "browser": "chrome", "work": true, "name": "Work", "email": "ana@acme.test", "extensions": [lastpass()] },
                { "browser": "firefox", "work": false, "folder": "abc.default-release", "extensions": [] },
            ],
        }))
        .unwrap();
        assert_eq!(inventory.computer.as_deref(), Some("DESKTOP-7Q2"));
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
            json!({ "profiles": "none" }),
            json!({ "profiles": too_many_profiles }),
            json!({ "computer": "x".repeat(65), "profiles": [] }),
            json!({ "computer": "two\nlines", "profiles": [] }),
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
        assert!(Inventory::from_json(&json!({ "computer": "x".repeat(64), "profiles": [] })).is_ok());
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
