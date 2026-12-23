// Keykeeper: site fixes people chose to share from the fill picker, problem
// reports about sites, and MSPs' site rules. A fix says how to recognize a
// field on a site and which kind of value goes there (username, password,
// one-time code, or never), never a value. No stored row says which account
// sent it: a person is counted once per fix by a keyed hash only this server
// can make, with a key derived from the server's secret, never kept in the
// database, so a copy of the database can't tell who sent what. The tables
// are bounded: so many problem reports at most, and fixes nobody confirmed
// are forgotten. See DESIGN.md, "Site fixes (opt-in)".

use std::sync::OnceLock;

use chrono::{NaiveDateTime, TimeDelta, Utc};
use diesel::prelude::*;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::{
    api::EmptyResult,
    db::{
        DbConn,
        keykeeper_schema::{msp_site_fix_reports, msp_site_rules, site_fix_reporters, site_fixes, site_problems},
    },
    error::MapResult,
    util::get_uuid,
};

use super::{MspId, UserId};

/// Which kind of value goes in a field. Custom fields are never shared: their
/// names can say something about the person.
pub const FILLS: [&str; 4] = ["username", "password", "totp", "never"];

/// How a fix recognizes a field: what a fill rule records. Missing parts are
/// empty strings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct FixField {
    pub id: String,
    pub name: String,
    pub label: String,
}

/// A fix as an app sends it, checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fix {
    pub host: String,
    pub field: FixField,
    pub fill: String,
}

const MAX_TEXT: usize = 200;

/// A site's host as the extension records it (a URL's host, with any port),
/// lowercased, or an error that names what's wrong.
pub fn checked_host(host: &str) -> Result<String, String> {
    let host = host.trim().to_lowercase();
    let ok = !host.is_empty()
        && host.len() <= 253
        && host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'));
    if ok {
        Ok(host)
    } else {
        Err("That isn't a website's host, like example.com".into())
    }
}

/// A short piece of page text: a field's id, name, label, type, or hint.
fn checked_text(text: &str) -> Result<String, String> {
    let text = text.trim();
    if text.chars().count() > MAX_TEXT || text.chars().any(char::is_control) {
        return Err(format!("A field's id, name, or label is at most {MAX_TEXT} characters"));
    }
    Ok(text.to_owned())
}

impl Fix {
    pub fn checked(host: &str, field: &FixField, fill: &str) -> Result<Self, String> {
        let field = FixField {
            id: checked_text(&field.id)?,
            name: checked_text(&field.name)?,
            label: checked_text(&field.label)?.to_lowercase(),
        };
        if field.id.is_empty() && field.name.is_empty() && field.label.is_empty() {
            return Err("A fix needs the field's id, name, or label".into());
        }
        if !FILLS.contains(&fill) {
            return Err("A fix fills the username, the password, the one-time code, or nothing".into());
        }
        Ok(Self {
            host: checked_host(host)?,
            field,
            fill: fill.to_owned(),
        })
    }

    pub fn to_json(&self) -> Value {
        json!({ "host": self.host, "field": self.field, "fill": self.fill })
    }
}

/// The key for reporters' hashes: HKDF-SHA256 of the server's secret over
/// this label, as event streaming derives its key over its own
/// (keykeeper_server_secret). Test vectors: docs/vectors/server-secrets-v2.json
/// in the meta repo (a copy is in src/vectors here).
const REPORTER_LABEL: &[u8] = b"passbundle site fix reporters v2";
static REPORTER_KEY: OnceLock<Zeroizing<[u8; 32]>> = OnceLock::new();

/// Derives and keeps the reporters' key. Called once at startup, by
/// auth::initialize_keys.
pub fn init_reporter_key(server_secret: &[u8]) {
    // A second call (tests) keeps the first key.
    drop(REPORTER_KEY.set(crate::keykeeper_streaming::secrets::derive_key_for(REPORTER_LABEL, server_secret)));
}

fn reporter_key() -> Result<&'static [u8; 32], crate::error::Error> {
    let Some(key) = REPORTER_KEY.get() else {
        err!("The server's keys aren't loaded yet")
    };
    Ok(key)
}

/// A person, for one fix: the same person sending it twice gives the same
/// hash, and nothing links it to them or to their other fixes without the key.
fn reporter_hash(key: &[u8; 32], user: &UserId, fix_uuid: &str) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
    let tag = ring::hmac::sign(&key, format!("{user}\u{0}{fix_uuid}").as_bytes());
    data_encoding::BASE64.encode(tag.as_ref())
}

/// Fixes nobody else confirmed are forgotten after this long without anyone
/// sending them again.
const UNCONFIRMED_DAYS: i64 = 180;
/// The most fixes kept that don't apply yet; past it, the ones sent longest
/// ago go first.
const MAX_UNCONFIRMED: i64 = 20_000;
/// The most problem reports kept; past it, the oldest go first.
pub const MAX_PROBLEMS: i64 = 5_000;
/// Problem reports are kept this long.
const PROBLEM_DAYS: i64 = 90;

#[derive(Identifiable, Queryable, Insertable)]
#[diesel(table_name = site_fixes)]
#[diesel(primary_key(uuid))]
pub struct SiteFix {
    pub uuid: String,
    pub host: String,
    pub field_id: String,
    pub field_name: String,
    pub field_label: String,
    pub fill: String,
    pub reporters: i32,
    pub first_seen: NaiveDateTime,
    pub last_seen: NaiveDateTime,
    /// When the server's operator approved it, where SITE_FIXES_NEED_APPROVAL
    /// asks for that.
    pub approved_at: Option<NaiveDateTime>,
}

/// Whether a fix applies to everyone: enough different people sent it, and
/// the server's operator approved it where they must.
pub fn fix_applies(reporters: i32, approved: bool) -> bool {
    let threshold = i32::try_from(crate::CONFIG.site_fix_reporters()).unwrap_or(i32::MAX);
    reporters >= threshold && (approved || !crate::CONFIG.site_fixes_need_approval())
}

impl SiteFix {
    fn fix(&self) -> Fix {
        Fix {
            host: self.host.clone(),
            field: FixField {
                id: self.field_id.clone(),
                name: self.field_name.clone(),
                label: self.field_label.clone(),
            },
            fill: self.fill.clone(),
        }
    }

    /// Records that someone sent a fix, counting each person once. Returns
    /// whether it applies to everyone now. It looks for the fix and its
    /// reporter before it writes, so the transaction holds the lock from its
    /// start (`crate::db::write_locked`): a write elsewhere at the same moment
    /// makes it wait its turn instead of failing.
    pub async fn record(fix: &Fix, user: &UserId, conn: &DbConn) -> Result<bool, crate::error::Error> {
        let key = reporter_key()?;
        let fix = fix.clone();
        let user = user.clone();
        conn.run(move |conn| {
            crate::db::write_locked(conn, lock_reporter(&user), |conn| {
                let now = Utc::now().naive_utc();
                let uuid = if let Some(uuid) = find_fix(conn, &fix)? {
                    uuid
                } else {
                    let row = SiteFix {
                        uuid: get_uuid(),
                        host: fix.host.clone(),
                        field_id: fix.field.id.clone(),
                        field_name: fix.field.name.clone(),
                        field_label: fix.field.label.clone(),
                        fill: fix.fill.clone(),
                        reporters: 0,
                        first_seen: now,
                        last_seen: now,
                        approved_at: None,
                    };
                    // Someone else may be sending the same new fix at this
                    // moment: then this insert waits for theirs and leaves it
                    // (site_fixes_key), and this person is counted on theirs.
                    let inserted = crate::on_its_database!(
                        conn,
                        diesel::insert_into(site_fixes::table)
                            .values(&row)
                            .on_conflict((
                                site_fixes::host,
                                site_fixes::field_id,
                                site_fixes::field_name,
                                site_fixes::field_label,
                                site_fixes::fill,
                            ))
                            .do_nothing()
                            .execute(conn)
                    )?;
                    if inserted == 0 {
                        find_fix(conn, &fix)?.ok_or(diesel::result::Error::NotFound)?
                    } else {
                        forget_unconfirmed(conn)?;
                        row.uuid
                    }
                };
                let hash = reporter_hash(key, &user, &uuid);
                let seen = site_fix_reporters::table
                    .filter(site_fix_reporters::fix_uuid.eq(&uuid))
                    .filter(site_fix_reporters::reporter_hash.eq(&hash))
                    .count()
                    .get_result::<i64>(conn)?;
                if seen == 0 {
                    diesel::insert_into(site_fix_reporters::table)
                        .values((site_fix_reporters::fix_uuid.eq(&uuid), site_fix_reporters::reporter_hash.eq(&hash)))
                        .execute(conn)?;
                    diesel::update(site_fixes::table.filter(site_fixes::uuid.eq(&uuid)))
                        .set((site_fixes::reporters.eq(site_fixes::reporters + 1), site_fixes::last_seen.eq(now)))
                        .execute(conn)?;
                }
                site_fixes::table
                    .filter(site_fixes::uuid.eq(&uuid))
                    .select((site_fixes::reporters, site_fixes::approved_at))
                    .first::<(i32, Option<NaiveDateTime>)>(conn)
            })
            .map(|(reporters, approved_at)| fix_applies(reporters, approved_at.is_some()))
            .map_res("Error recording a site fix")
        })
        .await
    }

    /// The fixes that apply to everyone, for every app on the server.
    pub async fn confirmed(conn: &DbConn) -> Vec<Fix> {
        let threshold = i32::try_from(crate::CONFIG.site_fix_reporters()).unwrap_or(i32::MAX);
        conn.run(move |conn| {
            site_fixes::table
                .filter(site_fixes::reporters.ge(threshold))
                .order(site_fixes::host.asc())
                .load::<SiteFix>(conn)
                .unwrap_or_default()
        })
        .await
        .iter()
        .filter(|row| fix_applies(row.reporters, row.approved_at.is_some()))
        .map(SiteFix::fix)
        .collect()
    }

    /// The server's operator approves a fix, or takes the approval back.
    /// False when there's no such fix.
    pub async fn set_approved(uuid: &str, approved: bool, conn: &DbConn) -> Result<bool, crate::error::Error> {
        let uuid = uuid.to_owned();
        let at = approved.then(|| Utc::now().naive_utc());
        conn.run(move |conn| {
            diesel::update(site_fixes::table.filter(site_fixes::uuid.eq(uuid)))
                .set(site_fixes::approved_at.eq(at))
                .execute(conn)
                .map(|n| n > 0)
                .map_res("Error approving a site fix")
        })
        .await
    }

    /// Every fix with its count, newest first, for the server's admin page.
    pub async fn all(conn: &DbConn) -> Vec<Value> {
        conn.run(move |conn| {
            site_fixes::table.order(site_fixes::last_seen.desc()).limit(500).load::<SiteFix>(conn).unwrap_or_default()
        })
        .await
        .iter()
        .map(|row| {
            let mut json = row.fix().to_json();
            json["id"] = json!(row.uuid);
            json["reporters"] = json!(row.reporters);
            json["lastSeen"] = json!(crate::util::format_date(&row.last_seen));
            json["approved"] = json!(row.approved_at.is_some());
            json["applies"] = json!(fix_applies(row.reporters, row.approved_at.is_some()));
            json
        })
        .collect()
    }
}

/// The id of the fix stored as `fix`, if there's one.
fn find_fix(conn: &mut crate::db::DbConnInner, fix: &Fix) -> Result<Option<String>, diesel::result::Error> {
    site_fixes::table
        .filter(site_fixes::host.eq(&fix.host))
        .filter(site_fixes::field_id.eq(&fix.field.id))
        .filter(site_fixes::field_name.eq(&fix.field.name))
        .filter(site_fixes::field_label.eq(&fix.field.label))
        .filter(site_fixes::fill.eq(&fix.fill))
        .select(site_fixes::uuid)
        .first::<String>(conn)
        .optional()
}

/// `SiteFix::record`'s lock on PostgreSQL: the reporter's own account row,
/// locked for update, so one person's reports go one at a time and count
/// them once, even when their apps send the same fix at the same moment. A
/// fix nobody has sent yet has no row to lock: two people sending the same
/// new fix at the same moment both insert it, and the second's insert waits
/// for the first's and leaves it (`record`). On SQLite the transaction holds
/// the write lock already.
fn lock_reporter(user: &UserId) -> impl FnOnce(&mut crate::db::DbConnInner) -> Result<(), diesel::result::Error> + '_ {
    move |conn| {
        #[cfg(not(postgresql))]
        let _ = user;
        match conn {
            #[cfg(postgresql)]
            crate::db::DbConnInner::Postgresql(conn) => {
                use crate::db::schema::users;
                users::table
                    .filter(users::uuid.eq(user))
                    .select(users::uuid)
                    .for_update()
                    .first::<UserId>(conn)
                    .optional()
                    .map(drop)
            }
            #[cfg(sqlite)]
            crate::db::DbConnInner::Sqlite(_) => Ok(()),
        }
    }
}

/// `SiteProblem::save`'s lock on PostgreSQL: the reports' table, locked
/// `SHARE ROW EXCLUSIVE`, which one transaction holds at a time and which
/// waits for an insert or delete of reports in progress. A site's share and
/// the most reports kept are counts over the table, with no one row their
/// writers share. Reading reports isn't held up. On SQLite the transaction
/// holds the write lock already.
fn lock_problems(conn: &mut crate::db::DbConnInner) -> Result<(), diesel::result::Error> {
    match conn {
        #[cfg(postgresql)]
        crate::db::DbConnInner::Postgresql(conn) => {
            diesel::sql_query("LOCK TABLE site_problems IN SHARE ROW EXCLUSIVE MODE").execute(conn).map(drop)
        }
        #[cfg(sqlite)]
        crate::db::DbConnInner::Sqlite(_) => Ok(()),
    }
}

/// Forgets fixes that don't apply yet and nobody sent for UNCONFIRMED_DAYS,
/// and past MAX_UNCONFIRMED of them, the ones sent longest ago, with their
/// reporters' hashes. A fix the operator approved stays.
fn forget_unconfirmed(conn: &mut crate::db::DbConnInner) -> Result<(), diesel::result::Error> {
    let threshold = i32::try_from(crate::CONFIG.site_fix_reporters()).unwrap_or(i32::MAX);
    let unconfirmed =
        || site_fixes::table.filter(site_fixes::reporters.lt(threshold)).filter(site_fixes::approved_at.is_null());
    let since = Utc::now().naive_utc() - TimeDelta::days(UNCONFIRMED_DAYS);
    let mut forget: Vec<String> =
        unconfirmed().filter(site_fixes::last_seen.lt(since)).select(site_fixes::uuid).load(conn)?;
    let count: i64 = unconfirmed().count().get_result(conn)?;
    let over = count - i64::try_from(forget.len()).unwrap_or(0) - MAX_UNCONFIRMED;
    if over > 0 {
        forget.extend(
            unconfirmed()
                .filter(site_fixes::last_seen.ge(since))
                .order(site_fixes::last_seen.asc())
                .limit(over)
                .select(site_fixes::uuid)
                .load::<String>(conn)?,
        );
    }
    for chunk in forget.chunks(500) {
        diesel::delete(site_fix_reporters::table.filter(site_fix_reporters::fix_uuid.eq_any(chunk))).execute(conn)?;
        diesel::delete(site_fixes::table.filter(site_fixes::uuid.eq_any(chunk))).execute(conn)?;
    }
    Ok(())
}

/// At most this many problem reports per site a day are kept.
pub const PROBLEMS_PER_SITE_PER_DAY: i64 = 20;

/// One field of a page, as a problem report describes it.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct ProblemField {
    pub id: String,
    pub name: String,
    pub label: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub autocomplete: String,
}

#[derive(Identifiable, Queryable, Insertable)]
#[diesel(table_name = site_problems)]
#[diesel(primary_key(uuid))]
pub struct SiteProblem {
    pub uuid: String,
    pub host: String,
    pub fields: String,
    pub note: Option<String>,
    pub created_at: NaiveDateTime,
}

impl SiteProblem {
    /// A report, checked: the host, at most 50 fields' shapes, and a short note.
    pub fn checked(host: &str, fields: &[ProblemField], note: Option<&str>) -> Result<Self, String> {
        if fields.len() > 50 {
            return Err("At most 50 fields".into());
        }
        let fields = fields
            .iter()
            .map(|f| {
                Ok(ProblemField {
                    id: checked_text(&f.id)?,
                    name: checked_text(&f.name)?,
                    label: checked_text(&f.label)?,
                    kind: checked_text(&f.kind)?,
                    autocomplete: checked_text(&f.autocomplete)?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let note = note.map(str::trim).filter(|n| !n.is_empty());
        if note.is_some_and(|n| n.chars().count() > 1000 || n.chars().any(|c| c.is_control() && c != '\n')) {
            return Err("A note is at most 1,000 characters".into());
        }
        Ok(Self {
            uuid: get_uuid(),
            host: checked_host(host)?,
            fields: serde_json::to_string(&fields).unwrap_or_default(),
            note: note.map(str::to_owned),
            created_at: Utc::now().naive_utc(),
        })
    }

    /// Keeps the report, unless the site already has today's share. Returns
    /// whether it was kept. Reports older than PROBLEM_DAYS go, and past
    /// MAX_PROBLEMS, the oldest. It counts before it writes, so the counts
    /// and the writes are one transaction that holds the lock from its start
    /// (`crate::db::write_locked`, `lock_problems`): two reports at once
    /// can't both get under a site's share, and a write elsewhere at the same
    /// moment makes it wait its turn.
    pub async fn save(self, conn: &DbConn) -> Result<bool, crate::error::Error> {
        conn.run(move |conn| {
            crate::db::write_locked(conn, lock_problems, |conn| {
                let now = Utc::now().naive_utc();
                let since = now - TimeDelta::days(1);
                let today = site_problems::table
                    .filter(site_problems::host.eq(&self.host))
                    .filter(site_problems::created_at.gt(since))
                    .count()
                    .get_result::<i64>(conn)?;
                if today >= PROBLEMS_PER_SITE_PER_DAY {
                    return Ok(false);
                }
                diesel::insert_into(site_problems::table).values(&self).execute(conn)?;
                diesel::delete(
                    site_problems::table.filter(site_problems::created_at.lt(now - TimeDelta::days(PROBLEM_DAYS))),
                )
                .execute(conn)?;
                let count: i64 = site_problems::table.count().get_result(conn)?;
                if count > MAX_PROBLEMS {
                    let oldest: Vec<String> = site_problems::table
                        .order(site_problems::created_at.asc())
                        .limit(count - MAX_PROBLEMS)
                        .select(site_problems::uuid)
                        .load(conn)?;
                    for chunk in oldest.chunks(500) {
                        diesel::delete(site_problems::table.filter(site_problems::uuid.eq_any(chunk))).execute(conn)?;
                    }
                }
                Ok(true)
            })
        })
        .await
        .map_res("Error saving a site problem report")
    }

    /// The newest reports, for the server's admin page.
    pub async fn recent(conn: &DbConn) -> Vec<Value> {
        conn.run(move |conn| {
            site_problems::table
                .order(site_problems::created_at.desc())
                .limit(500)
                .load::<SiteProblem>(conn)
                .unwrap_or_default()
        })
        .await
        .iter()
        .map(|row| {
            json!({
                "host": row.host,
                "fields": serde_json::from_str::<Value>(&row.fields).unwrap_or_default(),
                "note": row.note,
                "createdAt": crate::util::format_date(&row.created_at),
            })
        })
        .collect()
    }
}

#[derive(Identifiable, Queryable, Insertable)]
#[diesel(table_name = msp_site_fix_reports)]
#[diesel(primary_key(uuid))]
pub struct MspSiteFixReport {
    pub uuid: String,
    pub msp_uuid: MspId,
    pub host: String,
    pub field_id: String,
    pub field_name: String,
    pub field_label: String,
    pub fill: String,
    pub reporter_email: String,
    pub created_at: NaiveDateTime,
}

/// An MSP's console shows its staff's latest fixes, this many at most.
const MSP_REPORTS_KEPT: i64 = 200;

impl MspSiteFixReport {
    pub async fn record(msp: &MspId, fix: &Fix, email: &str, conn: &DbConn) -> EmptyResult {
        let row = Self {
            uuid: get_uuid(),
            msp_uuid: msp.clone(),
            host: fix.host.clone(),
            field_id: fix.field.id.clone(),
            field_name: fix.field.name.clone(),
            field_label: fix.field.label.clone(),
            fill: fix.fill.clone(),
            reporter_email: email.to_owned(),
            created_at: Utc::now().naive_utc(),
        };
        conn.run(move |conn| {
            diesel::insert_into(msp_site_fix_reports::table).values(&row).execute(conn)?;
            // Only the newest are kept.
            let keep: Vec<String> = msp_site_fix_reports::table
                .filter(msp_site_fix_reports::msp_uuid.eq(&row.msp_uuid))
                .order(msp_site_fix_reports::created_at.desc())
                .limit(MSP_REPORTS_KEPT)
                .select(msp_site_fix_reports::uuid)
                .load(conn)?;
            diesel::delete(
                msp_site_fix_reports::table
                    .filter(msp_site_fix_reports::msp_uuid.eq(&row.msp_uuid))
                    .filter(msp_site_fix_reports::uuid.ne_all(keep)),
            )
            .execute(conn)
            .map(|_| ())
        })
        .await
        .map_res("Error recording an MSP's site fix")
    }

    pub async fn find_by_msp(msp: &MspId, conn: &DbConn) -> Vec<Value> {
        let msp = msp.clone();
        conn.run(move |conn| {
            msp_site_fix_reports::table
                .filter(msp_site_fix_reports::msp_uuid.eq(msp))
                .order(msp_site_fix_reports::created_at.desc())
                .load::<Self>(conn)
                .unwrap_or_default()
        })
        .await
        .iter()
        .map(|row| {
            let fix = Fix {
                host: row.host.clone(),
                field: FixField {
                    id: row.field_id.clone(),
                    name: row.field_name.clone(),
                    label: row.field_label.clone(),
                },
                fill: row.fill.clone(),
            };
            let mut json = fix.to_json();
            json["id"] = json!(row.uuid);
            json["reportedBy"] = json!(row.reporter_email);
            json["reportedAt"] = json!(crate::util::format_date(&row.created_at));
            json
        })
        .collect()
    }
}

#[derive(Identifiable, Queryable, Insertable)]
#[diesel(table_name = msp_site_rules)]
#[diesel(primary_key(uuid))]
pub struct MspSiteRule {
    pub uuid: String,
    pub msp_uuid: MspId,
    pub host: String,
    pub field_id: String,
    pub field_name: String,
    pub field_label: String,
    pub fill: String,
    pub created_at: NaiveDateTime,
}

impl MspSiteRule {
    pub fn fix(&self) -> Fix {
        Fix {
            host: self.host.clone(),
            field: FixField {
                id: self.field_id.clone(),
                name: self.field_name.clone(),
                label: self.field_label.clone(),
            },
            fill: self.fill.clone(),
        }
    }

    pub fn to_json(&self) -> Value {
        let mut json = self.fix().to_json();
        json["id"] = json!(self.uuid);
        json["createdAt"] = json!(crate::util::format_date(&self.created_at));
        json
    }

    /// Adds a rule; the same one twice stays one. Returns the rule. It's
    /// inserted unless it's there already in one statement (ON CONFLICT DO
    /// NOTHING, on the rules' key), so the same rule added twice at the same
    /// moment (a double click, or two admins) can't both insert it: the
    /// second waits for the first and leaves it, and both answer that rule.
    pub async fn add(msp: &MspId, fix: &Fix, conn: &DbConn) -> Result<Self, crate::error::Error> {
        let row = Self {
            uuid: get_uuid(),
            msp_uuid: msp.clone(),
            host: fix.host.clone(),
            field_id: fix.field.id.clone(),
            field_name: fix.field.name.clone(),
            field_label: fix.field.label.clone(),
            fill: fix.fill.clone(),
            created_at: Utc::now().naive_utc(),
        };
        conn.run(move |conn| {
            crate::on_its_database!(
                conn,
                diesel::insert_into(msp_site_rules::table)
                    .values(&row)
                    .on_conflict((
                        msp_site_rules::msp_uuid,
                        msp_site_rules::host,
                        msp_site_rules::field_id,
                        msp_site_rules::field_name,
                        msp_site_rules::field_label,
                        msp_site_rules::fill,
                    ))
                    .do_nothing()
                    .execute(conn)
            )?;
            msp_site_rules::table
                .filter(msp_site_rules::msp_uuid.eq(&row.msp_uuid))
                .filter(msp_site_rules::host.eq(&row.host))
                .filter(msp_site_rules::field_id.eq(&row.field_id))
                .filter(msp_site_rules::field_name.eq(&row.field_name))
                .filter(msp_site_rules::field_label.eq(&row.field_label))
                .filter(msp_site_rules::fill.eq(&row.fill))
                .first::<Self>(conn)
        })
        .await
        .map_res("Error adding a site rule")
    }

    pub async fn find_by_msp(msp: &MspId, conn: &DbConn) -> Vec<Self> {
        let msp = msp.clone();
        conn.run(move |conn| {
            msp_site_rules::table
                .filter(msp_site_rules::msp_uuid.eq(msp))
                .order(msp_site_rules::host.asc())
                .load::<Self>(conn)
                .unwrap_or_default()
        })
        .await
    }

    pub async fn find(msp: &MspId, uuid: &str, conn: &DbConn) -> Option<Self> {
        let msp = msp.clone();
        let uuid = uuid.to_owned();
        conn.run(move |conn| {
            msp_site_rules::table
                .filter(msp_site_rules::msp_uuid.eq(msp))
                .filter(msp_site_rules::uuid.eq(uuid))
                .first::<Self>(conn)
                .ok()
        })
        .await
    }

    pub async fn delete(self, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::delete(msp_site_rules::table.filter(msp_site_rules::uuid.eq(self.uuid)))
                .execute(conn)
                .map(|_| ())
                .map_res("Error removing a site rule")
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fix_is_a_host_a_field_and_a_kind_of_value() {
        let field = FixField {
            id: "custno".into(),
            name: String::new(),
            label: "  Customer Number ".into(),
        };
        let fix = Fix::checked("Bank.Example.com:8443", &field, "username").unwrap();
        assert_eq!(fix.host, "bank.example.com:8443");
        assert_eq!(fix.field.label, "customer number");
        // Custom fields, values, and anything that isn't a host are refused.
        assert!(Fix::checked("bank.example.com", &field, "field").is_err());
        assert!(Fix::checked("https://bank.example.com/login", &field, "password").is_err());
        assert!(Fix::checked("bank.example.com", &FixField::default(), "password").is_err());
        let long = FixField {
            id: "x".repeat(201),
            ..FixField::default()
        };
        assert!(Fix::checked("bank.example.com", &long, "password").is_err());
    }

    #[test]
    fn a_person_is_the_same_hash_for_one_fix_and_unlinkable_across_fixes() {
        let user: UserId = "user-1".to_string().into();
        let a = reporter_hash(&[1; 32], &user, "fix-a");
        assert_eq!(a, reporter_hash(&[1; 32], &user, "fix-a"));
        assert_ne!(a, reporter_hash(&[1; 32], &user, "fix-b"));
        assert_ne!(a, reporter_hash(&[2; 32], &user, "fix-a"));
    }

    /// docs/vectors/server-secrets-v2.json, made with Node's crypto.
    #[test]
    fn the_reporters_key_and_hashes_match_the_test_vectors() {
        let v: Value = serde_json::from_str(include_str!("../../vectors/server-secrets-v2.json")).unwrap();
        let secret = data_encoding::BASE64.decode(v["secret"].as_str().unwrap().as_bytes()).unwrap();
        let k = &v["keys"]["siteFixReporters"];
        assert_eq!(k["label"].as_str().unwrap().as_bytes(), REPORTER_LABEL);
        let key = crate::keykeeper_streaming::secrets::derive_key_for(REPORTER_LABEL, &secret);
        assert_eq!(data_encoding::HEXLOWER.encode(key.as_ref()), k["key"].as_str().unwrap());
        let r = &v["siteFixReporters"];
        for case in r["cases"].as_array().unwrap() {
            let user: UserId = case["user"].as_str().unwrap().to_owned().into();
            assert_eq!(reporter_hash(&key, &user, case["fix"].as_str().unwrap()), case["hash"].as_str().unwrap());
        }
    }

    #[test]
    fn a_problem_report_has_only_the_fields_shape_and_a_short_note() {
        let field = ProblemField {
            id: "pw".into(),
            kind: "password".into(),
            ..ProblemField::default()
        };
        let report = SiteProblem::checked("bank.example.com", &[field.clone()], Some("Fills the PIN box")).unwrap();
        assert!(report.fields.contains("\"type\":\"password\""));
        assert!(SiteProblem::checked("bank.example.com", &vec![field; 51], None).is_err());
        assert!(SiteProblem::checked("bank.example.com", &[], Some(&"n".repeat(1001))).is_err());
    }
}

/// Recording fixes while other connections write to the database.
#[cfg(all(test, sqlite))]
mod record_tests {
    use super::*;
    use crate::db::{DbPool, models::User};

    /// Someone sends a fix while a write elsewhere holds the database's write
    /// lock for a moment, as event streaming's worker and any request that
    /// writes do: the fix waits for that write instead of failing with "Error
    /// recording a site fix", and they're counted once however often they
    /// send it.
    #[rocket::async_test]
    async fn a_fix_waits_for_a_write_in_progress() {
        init_reporter_key(b"keykeeper site fix tests");
        let pool = DbPool::for_test_pool_of(2);
        let conn = pool.get().await.unwrap();
        let mut ana = User::new("ana@example.test", None);
        ana.create(&conn).await.unwrap();
        let field = FixField {
            id: "custno".into(),
            ..FixField::default()
        };
        let fix = Fix::checked("bank.example.com", &field, "username").unwrap();

        let released = pool.hold_write_lock(std::time::Duration::from_millis(300)).await;
        let recorded = SiteFix::record(&fix, &ana.uuid, &conn).await;
        released.await.unwrap();
        recorded.map_err(|e| e.message().to_owned()).expect("the fix waits for the other write, and is recorded");
        SiteFix::record(&fix, &ana.uuid, &conn).await.unwrap();
        let reporters = conn.run(|conn| site_fixes::table.select(site_fixes::reporters).load::<i32>(conn)).await;
        assert_eq!(reporters.unwrap(), [1]);
    }
}

/// Recording a new fix while someone else sends the same one.
#[cfg(test)]
mod race_tests {
    use super::*;
    use crate::db::{DbPool, models::User};

    /// How long the other request takes to commit: far longer than recording
    /// a fix takes, and far less than SQLite's busy timeout (5 seconds).
    const ANOTHER_SEND: std::time::Duration = std::time::Duration::from_millis(300);

    /// Two people send the same fix nobody had sent, at the same moment: one
    /// has recorded it and hasn't committed yet when the other comes. The
    /// second waits for the first and is counted on the same fix, instead of
    /// failing with "Error recording a site fix": on PostgreSQL, both found
    /// no such fix, both inserted it, and the second met the first's key
    /// (site_fixes_key).
    async fn two_people_send_a_new_fix_at_once(pool: DbPool) {
        init_reporter_key(b"keykeeper site fix tests");
        let conn = pool.get().await.unwrap();
        let mut ana = User::new("ana@example.test", None);
        ana.create(&conn).await.unwrap();
        let mut ben = User::new("ben@example.test", None);
        ben.create(&conn).await.unwrap();
        let field = FixField {
            id: "custno".into(),
            ..FixField::default()
        };
        let fix = Fix::checked("bank.example.com", &field, "username").unwrap();

        let other = pool.another_request().await;
        SiteFix::record(&fix, &ana.uuid, &other).await.unwrap();
        let committed = other.commit_after(ANOTHER_SEND);
        let recorded = SiteFix::record(&fix, &ben.uuid, &conn).await;
        committed.await.unwrap();
        recorded.map_err(|e| e.message().to_owned()).expect("the second waits for the first, and is counted");
        let reporters = conn.run(|conn| site_fixes::table.select(site_fixes::reporters).load::<i32>(conn)).await;
        assert_eq!(reporters.unwrap(), [2], "one fix, sent by two people");
    }

    crate::on_each_database!(a_new_fix_sent_twice_at_once, 2, two_people_send_a_new_fix_at_once);

    /// A site has all but one of today's share of problem reports, and two
    /// more come at once: one is kept and hasn't committed yet when the other
    /// comes. The second waits for the first, counts it, and isn't kept, so
    /// the site keeps its share and no more: before, both counted the
    /// reports there were before either, and both were kept.
    async fn two_reports_for_a_sites_last_place_at_once(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let report = || SiteProblem::checked("bank.example.com", &[], None).unwrap();
        for _ in 1..PROBLEMS_PER_SITE_PER_DAY {
            assert!(report().save(&conn).await.unwrap());
        }

        let other = pool.another_request().await;
        assert!(report().save(&other).await.unwrap(), "the first takes the last place");
        let committed = other.commit_after(ANOTHER_SEND);
        let kept = report().save(&conn).await;
        committed.await.unwrap();
        assert_eq!(
            kept.map_err(|e| e.message().to_owned()),
            Ok(false),
            "the second waits for the first, and isn't kept"
        );
        let today = conn.run(|conn| site_problems::table.count().get_result::<i64>(conn)).await.unwrap();
        assert_eq!(today, PROBLEMS_PER_SITE_PER_DAY);
    }

    crate::on_each_database!(a_sites_last_report_sent_twice_at_once, 2, two_reports_for_a_sites_last_place_at_once);

    /// An MSP's admin adds the same site rule twice at once (a double click,
    /// or two admins): one has added it and hasn't committed yet when the
    /// other comes. The second waits for the first and answers that rule,
    /// instead of failing with "Error adding a site rule": both found no such
    /// rule, both inserted it, and the second met the first's key
    /// (msp_site_rules_key).
    async fn the_same_rule_added_twice_at_once(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let msp = super::super::Msp::new("Northwind IT".to_owned());
        msp.insert(&conn).await.unwrap();
        let field = FixField {
            id: "custno".into(),
            ..FixField::default()
        };
        let fix = Fix::checked("bank.example.com", &field, "username").unwrap();

        let other = pool.another_request().await;
        let first = MspSiteRule::add(&msp.uuid, &fix, &other).await.unwrap();
        let committed = other.commit_after(ANOTHER_SEND);
        let added = MspSiteRule::add(&msp.uuid, &fix, &conn).await;
        committed.await.unwrap();
        let second =
            added.map_err(|e| e.message().to_owned()).expect("the second waits for the first, and answers its rule");
        assert_eq!(second.uuid, first.uuid);
        assert_eq!(MspSiteRule::find_by_msp(&msp.uuid, &conn).await.len(), 1);
    }

    crate::on_each_database!(a_rule_added_twice_at_once, 2, the_same_rule_added_twice_at_once);
}
