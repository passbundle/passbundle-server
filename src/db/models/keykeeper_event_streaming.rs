// Keykeeper: where an organization's events go besides its event log (its
// security tools: a SIEM or an MDR service), and the queue of events waiting
// to go there. An organization's owners and admins set up its destinations; an
// MSP's admins can set up one for the MSP that gets every client's events and
// the MSP's own activity log. Every event saved to the event log is copied
// into event_deliveries for each destination that takes it, in the one format
// every destination shares (event_json), so a restart loses nothing and a
// slow destination holds up no one else. The worker in keykeeper_streaming
// sends them. Nothing here holds vault data: events name items, folders, and
// members by id, and people by email.
// See DESIGN.md, "Sending events to security tools".

use std::sync::LazyLock;

use chrono::{NaiveDateTime, SubsecRound, TimeDelta, Utc};
use diesel::prelude::*;
use serde_json::{Value, json};
use tokio::sync::Notify;

use crate::{
    api::EmptyResult,
    db::{
        DbConn,
        keykeeper_schema::{event_deliveries, event_destinations},
    },
    error::MapResult,
    util::format_date,
};

use super::{
    DeviceType, Event, Membership, MembershipId, Msp, MspClient, MspEvent, MspId, OrgPolicy, Organization,
    OrganizationId, User, UserId,
};

/// Destinations per organization, and per MSP.
pub const MAX_DESTINATIONS: i64 = 5;
/// The organizations and MSPs one person can have set up destinations in,
/// so no one account (which can make as many organizations as it likes) can
/// take up the worker with hundreds of them. An MSP's feed covers every
/// client in one.
pub const MAX_SCOPES_PER_PERSON: usize = 20;
/// Events waiting per destination. When it's full, the least important go
/// first (EventDelivery::enqueue), and the destination counts them as dropped.
pub const MAX_QUEUED: i64 = 10_000;

/// Wakes the delivery worker when there's something new to send.
pub static WAKE: LazyLock<Notify> = LazyLock::new(Notify::new);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// HTTPS POST of each event as JSON, signed.
    Webhook,
    /// RFC 5424 messages over TLS (RFC 5425), JSON or CEF.
    Syslog,
    /// Microsoft Sentinel, through Azure Monitor's Logs Ingestion API.
    Sentinel,
}

impl Kind {
    pub fn from_str(text: &str) -> Option<Self> {
        match text {
            "webhook" => Some(Self::Webhook),
            "syslog" => Some(Self::Syslog),
            "sentinel" => Some(Self::Sentinel),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Webhook => "webhook",
            Self::Syslog => "syslog",
            Self::Sentinel => "sentinel",
        }
    }
}

/// A destination's settings that aren't secret, as stored (JSON).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    /// Syslog: the collector's host and port, and the message format.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    /// Webhook and syslog: a certificate authority (PEM) to trust instead of
    /// the system's, for a collector with a private CA. Public, not secret.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ca_certificate: Option<String>,
    /// Webhook: an extra header's name, such as Authorization. Its value is a secret.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header_name: Option<String>,
    /// Sentinel: the app registration and the data collection rule.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stream: Option<String>,
}

/// A destination's secrets, stored encrypted (keykeeper_streaming::secrets).
/// Missing ones read as none.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Secrets {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signing_secret: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header_value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
}

impl Drop for Secrets {
    /// Wiped from memory once they're no longer needed.
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for secret in [&mut self.url, &mut self.signing_secret, &mut self.header_value, &mut self.client_secret] {
            if let Some(s) = secret.as_mut() {
                s.zeroize();
            }
        }
    }
}

#[derive(Clone, Debug, Identifiable, Queryable, Insertable)]
#[diesel(table_name = event_destinations)]
#[diesel(primary_key(uuid))]
pub struct EventDestination {
    pub uuid: String,
    pub org_uuid: Option<OrganizationId>,
    pub msp_uuid: Option<MspId>,
    pub name: String,
    pub kind: String,
    pub settings: String,
    pub secrets: String,
    /// What the console shows of where events go: a webhook's host, never its path.
    pub shown_target: String,
    pub enabled: bool,
    /// Why the server turned it off, when it did.
    pub paused_reason: Option<String>,
    /// Failed attempts in a row.
    pub failures: i32,
    pub failing_since: Option<NaiveDateTime>,
    pub last_success_at: Option<NaiveDateTime>,
    pub last_error: Option<String>,
    pub last_error_at: Option<NaiveDateTime>,
    /// Events that never went: the queue was full, or they waited too long.
    pub dropped: i32,
    /// A worker owns the destination until then, so two never send its events at once.
    pub lease_until: Option<NaiveDateTime>,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
    /// Not tried again before then: it failed or answered slowly.
    pub retry_at: Option<NaiveDateTime>,
    /// When its people were last emailed that it stopped (at most once a day).
    pub notified_at: Option<NaiveDateTime>,
    /// Events waiting, kept as a running count so queueing an event doesn't
    /// count the queue. Recounted whenever it looks full.
    pub queued: i32,
    /// Who set it up: the worker shares its time fairly between people, as
    /// well as between organizations and MSPs. None once that account is
    /// deleted (the destination stays with its organization or MSP).
    pub created_by: Option<UserId>,
    /// Turns in a row that were slow (but delivered): it's held back longer
    /// each time, without counting as failing.
    pub slow_count: i32,
    /// When its earliest waiting event is due, so finding work never scans
    /// the queue.
    pub next_due_at: Option<NaiveDateTime>,
}

/// Whose destinations one shares a turn with: its organization's or MSP's.
fn scope_key(org: Option<&OrganizationId>, msp: Option<&MspId>, uuid: &str) -> String {
    match (org, msp) {
        (Some(org), _) => format!("org:{org}"),
        (None, Some(msp)) => format!("msp:{msp}"),
        (None, None) => format!("dest:{uuid}"),
    }
}

/// What adding a destination ran into.
#[derive(Debug, PartialEq, Eq)]
pub enum Added {
    Yes,
    /// The organization or MSP has MAX_DESTINATIONS.
    ScopeFull,
    /// The person has destinations in MAX_SCOPES_PER_PERSON others.
    PersonFull,
}

impl EventDestination {
    pub fn new(
        org_uuid: Option<OrganizationId>,
        msp_uuid: Option<MspId>,
        name: String,
        kind: Kind,
        created_by: UserId,
    ) -> Self {
        let now = Utc::now().naive_utc();
        Self {
            uuid: crate::util::get_uuid(),
            org_uuid,
            msp_uuid,
            name,
            kind: kind.as_str().to_owned(),
            settings: "{}".into(),
            secrets: String::new(),
            shown_target: String::new(),
            enabled: true,
            paused_reason: None,
            failures: 0,
            failing_since: None,
            last_success_at: None,
            last_error: None,
            last_error_at: None,
            dropped: 0,
            lease_until: None,
            created_at: now,
            updated_at: now,
            retry_at: None,
            notified_at: None,
            queued: 0,
            created_by: Some(created_by),
            slow_count: 0,
            next_due_at: None,
        }
    }

    pub fn kind(&self) -> Option<Kind> {
        Kind::from_str(&self.kind)
    }

    /// Whose it is: the organization's or the MSP's id.
    pub fn owner(&self) -> &str {
        match (&self.org_uuid, &self.msp_uuid) {
            (Some(org), _) => org.as_ref(),
            (None, Some(msp)) => msp.as_ref(),
            (None, None) => "",
        }
    }

    /// What its secrets' encryption is bound to.
    pub fn binding(&self) -> crate::keykeeper_streaming::secrets::Binding<'_> {
        crate::keykeeper_streaming::secrets::Binding {
            id: &self.uuid,
            owner: self.owner(),
            kind: &self.kind,
        }
    }

    /// Whose destinations it shares a turn with, so one organization or MSP
    /// never has more than one being sent to at a time.
    pub fn scope_key(&self) -> String {
        scope_key(self.org_uuid.as_ref(), self.msp_uuid.as_ref(), &self.uuid)
    }

    pub fn settings(&self) -> Settings {
        serde_json::from_str(&self.settings).unwrap_or_default()
    }

    /// Adds it unless its organization or MSP already has `max`, or the
    /// person adding it already has destinations in MAX_SCOPES_PER_PERSON
    /// other organizations or MSPs. The counts and the insert are one
    /// transaction that holds a write lock, so two requests at once can't
    /// both get under a limit: SQLite's immediate transaction, or
    /// PostgreSQL's locks on the owner's and the person's rows.
    pub async fn insert_capped(&self, max: i64, conn: &DbConn) -> Result<Added, crate::Error> {
        let row = self.clone();
        // The same counts and insert for either database.
        macro_rules! count_and_insert {
            ($conn:ident) => {{
                let mut mine = event_destinations::table.into_boxed();
                mine = match (&row.org_uuid, &row.msp_uuid) {
                    (Some(org), _) => mine.filter(event_destinations::org_uuid.eq(org)),
                    (None, Some(msp)) => mine.filter(event_destinations::msp_uuid.eq(msp)),
                    (None, None) => mine,
                };
                let have: i64 = mine.count().get_result($conn)?;
                let scopes: std::collections::HashSet<(Option<String>, Option<String>)> = match &row.created_by {
                    Some(person) => event_destinations::table
                        .filter(event_destinations::created_by.eq(person))
                        .select((event_destinations::org_uuid, event_destinations::msp_uuid))
                        .load::<(Option<String>, Option<String>)>($conn)?
                        .into_iter()
                        .collect(),
                    None => std::collections::HashSet::new(),
                };
                let here =
                    (row.org_uuid.as_ref().map(ToString::to_string), row.msp_uuid.as_ref().map(ToString::to_string));
                if have >= max {
                    Ok(Added::ScopeFull)
                } else if !scopes.contains(&here) && scopes.len() >= MAX_SCOPES_PER_PERSON {
                    Ok(Added::PersonFull)
                } else {
                    diesel::insert_into(event_destinations::table).values(&row).execute($conn)?;
                    Ok(Added::Yes)
                }
            }};
        }
        let result: Result<Added, diesel::result::Error> = db_run! { conn:
            sqlite {
                conn.immediate_transaction(|conn| count_and_insert!(conn))
            }
            postgresql {
                conn.transaction(|conn| {
                    use crate::db::{keykeeper_schema::msps, schema::{organizations, users}};
                    if let Some(person) = &row.created_by {
                        users::table
                            .filter(users::uuid.eq(person))
                            .select(users::uuid)
                            .for_update()
                            .first::<UserId>(conn)?;
                    }
                    match (&row.org_uuid, &row.msp_uuid) {
                        (Some(org), _) => {
                            organizations::table
                                .filter(organizations::uuid.eq(org))
                                .select(organizations::uuid)
                                .for_update()
                                .first::<OrganizationId>(conn)?;
                        }
                        (None, Some(msp)) => {
                            msps::table.filter(msps::uuid.eq(msp)).select(msps::uuid).for_update().first::<MspId>(conn)?;
                        }
                        (None, None) => {}
                    }
                    count_and_insert!(conn)
                })
            }
        };
        result.map_err(Into::into)
    }

    /// Saves what people change: the name, settings, and secrets. Turning it
    /// on or off is set_enabled; what the worker records (its lease, errors,
    /// counts, a pause) is left as the worker last wrote it.
    pub async fn save_settings(&self, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::update(event_destinations::table.filter(event_destinations::uuid.eq(&self.uuid)))
                .set((
                    event_destinations::name.eq(&self.name),
                    event_destinations::settings.eq(&self.settings),
                    event_destinations::secrets.eq(&self.secrets),
                    event_destinations::shown_target.eq(&self.shown_target),
                    event_destinations::updated_at.eq(self.updated_at),
                ))
                .execute(conn)
                .map_res("Error saving an event destination")
        })
        .await
    }

    pub async fn delete(&self, conn: &DbConn) -> EmptyResult {
        let uuid = self.uuid.clone();
        conn.run(move |conn| {
            diesel::delete(event_destinations::table.filter(event_destinations::uuid.eq(uuid)))
                .execute(conn)
                .map_res("Error removing an event destination")
        })
        .await
    }

    pub async fn find(uuid: &str, conn: &DbConn) -> Option<Self> {
        let uuid = uuid.to_owned();
        conn.run(move |conn| {
            event_destinations::table.filter(event_destinations::uuid.eq(uuid)).first::<Self>(conn).ok()
        })
        .await
    }

    pub async fn find_by_org(org_uuid: &OrganizationId, conn: &DbConn) -> Vec<Self> {
        let org_uuid = org_uuid.clone();
        conn.run(move |conn| {
            event_destinations::table
                .filter(event_destinations::org_uuid.eq(org_uuid))
                .order(event_destinations::created_at.asc())
                .load::<Self>(conn)
                .unwrap_or_default()
        })
        .await
    }

    pub async fn find_by_msp(msp_uuid: &MspId, conn: &DbConn) -> Vec<Self> {
        let msp_uuid = msp_uuid.clone();
        conn.run(move |conn| {
            event_destinations::table
                .filter(event_destinations::msp_uuid.eq(msp_uuid))
                .order(event_destinations::created_at.asc())
                .load::<Self>(conn)
                .unwrap_or_default()
        })
        .await
    }

    /// The destinations an organization's events go to: its own, and its
    /// MSP's, while they're on or paused by the server (they keep queueing
    /// then, so turning one back on sends what it missed). One turned off on
    /// purpose takes nothing.
    async fn taking_org(org_uuid: &OrganizationId, msp_uuid: Option<MspId>, conn: &DbConn) -> Vec<Self> {
        let org_uuid = org_uuid.clone();
        conn.run(move |conn| {
            let mut query = event_destinations::table
                .filter(event_destinations::enabled.eq(true).or(event_destinations::paused_reason.is_not_null()))
                .into_boxed();
            query = match msp_uuid {
                Some(msp) => {
                    query.filter(event_destinations::org_uuid.eq(org_uuid).or(event_destinations::msp_uuid.eq(msp)))
                }
                None => query.filter(event_destinations::org_uuid.eq(org_uuid)),
            };
            query.load::<Self>(conn).unwrap_or_default()
        })
        .await
    }

    async fn taking_msp(msp_uuid: &MspId, conn: &DbConn) -> Vec<Self> {
        let msp_uuid = msp_uuid.clone();
        conn.run(move |conn| {
            event_destinations::table
                .filter(event_destinations::enabled.eq(true).or(event_destinations::paused_reason.is_not_null()))
                .filter(event_destinations::msp_uuid.eq(msp_uuid))
                .load::<Self>(conn)
                .unwrap_or_default()
        })
        .await
    }

    /// Takes the destination for a worker for `lease`, unless another holds
    /// it, and returns the lease's end, which only that worker knows. In whole
    /// seconds, so it compares equal however the database stores it.
    pub async fn claim(uuid: &str, lease: TimeDelta, conn: &DbConn) -> Option<NaiveDateTime> {
        let uuid = uuid.to_owned();
        let now = Utc::now();
        let until = chrono::DateTime::from_timestamp(now.timestamp() + lease.num_seconds(), 0)?.naive_utc();
        let now = now.naive_utc();
        conn.run(move |conn| {
            diesel::update(
                event_destinations::table
                    .filter(event_destinations::uuid.eq(uuid))
                    .filter(event_destinations::enabled.eq(true))
                    .filter(event_destinations::lease_until.is_null().or(event_destinations::lease_until.lt(now))),
            )
            .set(event_destinations::lease_until.eq(Some(until)))
            .execute(conn)
            .is_ok_and(|n| n == 1)
            .then_some(until)
        })
        .await
    }

    /// Gives the destination back, if this worker still holds it.
    pub async fn release(uuid: &str, lease: NaiveDateTime, conn: &DbConn) {
        let uuid = uuid.to_owned();
        conn.run(move |conn| {
            diesel::update(
                event_destinations::table
                    .filter(event_destinations::uuid.eq(uuid))
                    .filter(event_destinations::lease_until.eq(Some(lease))),
            )
            .set(event_destinations::lease_until.eq(None::<NaiveDateTime>))
            .execute(conn)
            .ok();
        })
        .await;
    }

    /// Gives back each of these leases (a destination and when its lease
    /// ends) that its holder still has: a server's own, as it stops normally.
    /// A lease that ran out and another server took ends at another time, so
    /// it stays that server's. Returns how many were given back.
    pub async fn release_all(held: Vec<(String, NaiveDateTime)>, conn: &DbConn) -> usize {
        if held.is_empty() {
            return 0;
        }
        conn.run(move |conn| {
            held.into_iter()
                .map(|(uuid, lease)| {
                    diesel::update(
                        event_destinations::table
                            .filter(event_destinations::uuid.eq(uuid))
                            .filter(event_destinations::lease_until.eq(Some(lease))),
                    )
                    .set(event_destinations::lease_until.eq(None::<NaiveDateTime>))
                    .execute(conn)
                    .unwrap_or(0)
                })
                .sum()
        })
        .await
    }

    /// Records a turn that delivered, quickly: no longer failing or slow.
    pub async fn succeeded(uuid: &str, conn: &DbConn) {
        let uuid = uuid.to_owned();
        let now = Utc::now().naive_utc();
        conn.run(move |conn| {
            diesel::update(event_destinations::table.filter(event_destinations::uuid.eq(uuid)))
                .set((
                    event_destinations::failures.eq(0),
                    event_destinations::failing_since.eq(None::<NaiveDateTime>),
                    event_destinations::last_success_at.eq(Some(now)),
                    event_destinations::retry_at.eq(None::<NaiveDateTime>),
                    event_destinations::slow_count.eq(0),
                ))
                .execute(conn)
                .ok();
        })
        .await;
    }

    /// Records a turn that delivered, but slowly: it's held back for a while
    /// that grows with each slow turn in a row (10 seconds to 10 minutes),
    /// without counting as failing, so it's never turned off for being slow.
    pub async fn slowed(uuid: &str, why: &str, conn: &DbConn) {
        let uuid = uuid.to_owned();
        let why: String = why.chars().take(500).collect();
        let now = Utc::now().naive_utc();
        conn.run(move |conn| {
            let row = event_destinations::table.filter(event_destinations::uuid.eq(&uuid));
            // One update, so nobody sees it slow without its wait (the worker
            // holds the lease, so the count can't change in between).
            let slow = row.select(event_destinations::slow_count).first::<i32>(conn).unwrap_or(0) + 1;
            let wait = backoff(slow).min(TimeDelta::seconds(600));
            diesel::update(row)
                .set((
                    event_destinations::failures.eq(0),
                    event_destinations::failing_since.eq(None::<NaiveDateTime>),
                    event_destinations::last_success_at.eq(Some(now)),
                    event_destinations::slow_count.eq(slow),
                    event_destinations::last_error.eq(Some(why)),
                    event_destinations::last_error_at.eq(Some(now)),
                    event_destinations::retry_at.eq(Some(now + wait)),
                ))
                .execute(conn)
                .ok();
        })
        .await;
    }

    /// Records an attempt that failed, holds the destination back for a
    /// growing while, and returns it as it is now.
    pub async fn failed(uuid: &str, error: &str, conn: &DbConn) -> Option<Self> {
        let uuid = uuid.to_owned();
        let error: String = error.chars().take(500).collect();
        let now = Utc::now().naive_utc();
        conn.run(move |conn| {
            // One update, so nobody sees it failing without its wait (the
            // worker holds the lease, so nothing else changes these meanwhile).
            let row = event_destinations::table.filter(event_destinations::uuid.eq(&uuid));
            let before = row.first::<Self>(conn).ok()?;
            let failures = before.failures + 1;
            let failing_since = before.failing_since.unwrap_or(now);
            let retry_at = now + backoff(failures);
            diesel::update(row)
                .set((
                    event_destinations::failures.eq(failures),
                    event_destinations::failing_since.eq(Some(failing_since)),
                    event_destinations::last_error.eq(Some(error.clone())),
                    event_destinations::last_error_at.eq(Some(now)),
                    event_destinations::retry_at.eq(Some(retry_at)),
                ))
                .execute(conn)
                .ok()?;
            Some(Self {
                failures,
                failing_since: Some(failing_since),
                last_error: Some(error),
                last_error_at: Some(now),
                retry_at: Some(retry_at),
                ..before
            })
        })
        .await
    }

    /// The destinations with events due now and nothing holding them back,
    /// soonest first, at most `limit`, as (id, scope, who set it up): one
    /// query on the destinations' `next_due_at` index, never a scan of the
    /// queue. A destination held back (failing or slow) has `next_due_at` no
    /// earlier than its `retry_at`, so it's outside the range until then. One
    /// that a worker is sending to, on this server or another, is left out
    /// until it's let go or its lease runs out: nobody else can take it, and
    /// picking it would spend a turn that a destination nobody holds is
    /// waiting for.
    pub async fn due(limit: i64, conn: &DbConn) -> Vec<(String, String, Option<UserId>)> {
        let now = Utc::now().naive_utc();
        conn.run(move |conn| {
            event_destinations::table
                .filter(event_destinations::next_due_at.le(now))
                .filter(event_destinations::enabled.eq(true))
                .filter(event_destinations::retry_at.is_null().or(event_destinations::retry_at.le(now)))
                .filter(event_destinations::lease_until.is_null().or(event_destinations::lease_until.lt(now)))
                .order(event_destinations::next_due_at.asc())
                .select((
                    event_destinations::uuid,
                    event_destinations::org_uuid,
                    event_destinations::msp_uuid,
                    event_destinations::created_by,
                ))
                .limit(limit)
                .load::<(String, Option<OrganizationId>, Option<MspId>, Option<UserId>)>(conn)
                .unwrap_or_default()
        })
        .await
        .into_iter()
        .map(|(uuid, org, msp, person)| {
            let scope = scope_key(org.as_ref(), msp.as_ref(), &uuid);
            (uuid, scope, person)
        })
        .collect()
    }

    /// Sets when it next has something to send: its earliest waiting event,
    /// but not before it's no longer held back.
    ///
    /// An event queued while this runs, after the queue is read but before
    /// the time is written, finds the old time (still due) and leaves it, so
    /// the time written here, from a queue read without that event, would
    /// hide it until another event is queued. So the queue is read again
    /// after writing, and the time is written again while something sooner
    /// than what it was set from is waiting. An event queued after the write
    /// finds the new time and sets its own, as enqueue does.
    pub async fn refresh_due(uuid: &str, conn: &DbConn) {
        let uuid = uuid.to_owned();
        conn.run(move |conn| {
            let mut earliest = earliest_waiting(&uuid, conn);
            // Again only when an event came meanwhile, so twice at most in
            // practice: events queued later are due later.
            for _ in 0..5 {
                let retry_at: Option<NaiveDateTime> = event_destinations::table
                    .filter(event_destinations::uuid.eq(&uuid))
                    .select(event_destinations::retry_at)
                    .first(conn)
                    .unwrap_or(None);
                let next = match (earliest, retry_at) {
                    (Some(next), Some(retry)) => Some(next.max(retry)),
                    (next, _) => next,
                };
                diesel::update(event_destinations::table.filter(event_destinations::uuid.eq(&uuid)))
                    .set(event_destinations::next_due_at.eq(next))
                    .execute(conn)
                    .ok();
                let now = earliest_waiting(&uuid, conn);
                if !sooner(now, earliest) {
                    break;
                }
                earliest = now;
            }
        })
        .await;
    }

    /// Whether its people should be emailed that it stopped: not if they were
    /// in the last day. Marks it emailed.
    pub async fn take_notice(uuid: &str, conn: &DbConn) -> bool {
        let uuid = uuid.to_owned();
        let now = Utc::now().naive_utc();
        let day_ago = now - TimeDelta::hours(24);
        conn.run(move |conn| {
            diesel::update(
                event_destinations::table
                    .filter(event_destinations::uuid.eq(uuid))
                    .filter(event_destinations::notified_at.is_null().or(event_destinations::notified_at.lt(day_ago))),
            )
            .set(event_destinations::notified_at.eq(Some(now)))
            .execute(conn)
            .is_ok_and(|n| n == 1)
        })
        .await
    }

    /// Moves the running count of waiting events by `by`.
    async fn count_queue(uuid: &str, by: i32, conn: &DbConn) {
        if by == 0 {
            return;
        }
        let uuid = uuid.to_owned();
        conn.run(move |conn| {
            diesel::update(event_destinations::table.filter(event_destinations::uuid.eq(uuid)))
                .set(event_destinations::queued.eq(event_destinations::queued + by))
                .execute(conn)
                .ok();
        })
        .await;
    }

    /// Turns the destination off, saying why. Its queue stays, held until
    /// it's turned on again, so the worker doesn't keep finding it due.
    pub async fn pause(uuid: &str, reason: &str, conn: &DbConn) {
        let id = uuid.to_owned();
        let reason: String = reason.chars().take(500).collect();
        let now = Utc::now().naive_utc();
        conn.run(move |conn| {
            diesel::update(event_destinations::table.filter(event_destinations::uuid.eq(&id)))
                .set((
                    event_destinations::enabled.eq(false),
                    event_destinations::paused_reason.eq(Some(reason)),
                    event_destinations::updated_at.eq(now),
                ))
                .execute(conn)
                .ok();
            diesel::update(event_deliveries::table.filter(event_deliveries::destination_uuid.eq(&id)))
                .set(event_deliveries::next_attempt_at.eq(held()))
                .execute(conn)
                .ok();
        })
        .await;
        Self::refresh_due(uuid, conn).await;
    }

    /// Turns the destination on (a fresh start: no failures, no pause) or
    /// off on purpose. Only these columns, so nothing the worker wrote in the
    /// meantime is overwritten.
    pub async fn set_enabled(uuid: &str, enabled: bool, conn: &DbConn) -> EmptyResult {
        let uuid = uuid.to_owned();
        let now = Utc::now().naive_utc();
        conn.run(move |conn| {
            let row = event_destinations::table.filter(event_destinations::uuid.eq(uuid));
            if enabled {
                diesel::update(row)
                    .set((
                        event_destinations::enabled.eq(true),
                        event_destinations::paused_reason.eq(None::<String>),
                        event_destinations::failures.eq(0),
                        event_destinations::failing_since.eq(None::<NaiveDateTime>),
                        event_destinations::retry_at.eq(None::<NaiveDateTime>),
                        event_destinations::slow_count.eq(0),
                        event_destinations::updated_at.eq(now),
                    ))
                    .execute(conn)
            } else {
                diesel::update(row)
                    .set((
                        event_destinations::enabled.eq(false),
                        event_destinations::paused_reason.eq(None::<String>),
                        event_destinations::updated_at.eq(now),
                    ))
                    .execute(conn)
            }
            .map_res("Error saving an event destination")
        })
        .await
    }

    async fn add_dropped(uuid: &str, count: i32, conn: &DbConn) {
        if count == 0 {
            return;
        }
        let uuid = uuid.to_owned();
        conn.run(move |conn| {
            diesel::update(event_destinations::table.filter(event_destinations::uuid.eq(uuid)))
                .set(event_destinations::dropped.eq(event_destinations::dropped + count))
                .execute(conn)
                .ok();
        })
        .await;
    }
}

/// An event waiting to go to one destination.
#[derive(Clone, Debug, Identifiable, Queryable, Insertable)]
#[diesel(table_name = event_deliveries)]
#[diesel(primary_key(destination_uuid, event_uuid))]
pub struct EventDelivery {
    pub destination_uuid: String,
    pub event_uuid: String,
    /// The event as every destination gets it (event_json), as JSON text.
    pub payload: String,
    pub created_at: NaiveDateTime,
    pub attempts: i32,
    pub next_attempt_at: NaiveDateTime,
    /// 0 to 3, low, medium, high, and kept (changes to who can do what): a
    /// full queue drops the least important events first and never drops a
    /// kept one, so a flood can't push out an export or a removed member.
    pub priority: i32,
    /// Events that are merged while they wait (anything an app reports, and
    /// failed logins): one row per kind, person, and minute, with a count.
    pub merge_key: Option<String>,
    /// The organization the event came from. In an MSP's feed, a full queue
    /// drops from the client with the most waiting, so one client can't
    /// crowd out the others.
    pub source: Option<String>,
}

/// Kept: never dropped from a full queue.
pub const KEPT: i32 = 3;

/// An event's priority in the queue: kept for changes to who can do what
/// (members, groups, shared folders, the organization's settings, single
/// sign-on and its domains, policies, where events go, and the MSP's staff
/// and clients), otherwise by severity. Single sign-on's sign-ins and
/// refusals (1590 and 1591) go by severity, as logins do.
pub fn priority(code: i32, severity: &str) -> i32 {
    let kept = matches!(
        code,
        1300..=1302 | 1400..=1499 | 1600 | 1601 | 1604 | 1605 | 1688 | 1689 | 1690..=1699 | 1700 | 2000..=2002
    ) || (matches!(code, 1500..=1599) && !matches!(code, 1522 | 1590 | 1591))
        || (matches!(code, 9100..=9199) && !matches!(code, 9120 | 9121 | 9199));
    if kept {
        return KEPT;
    }
    match severity {
        "high" => 2,
        "medium" => 1,
        _ => 0,
    }
}

/// Which events are merged while they wait, by type: what apps report
/// (views, shows, copies, fills, exports, notice clicks), failed logins, and
/// single sign-on's refusals, which anyone can make many of (anyone can start
/// a sign-in and send back a bad answer). Not what the server records itself,
/// such as moving items to the trash.
pub fn merges(code: i32) -> bool {
    matches!(code, 1005 | 1006 | 1007 | 1107..=1114 | 1117..=1132 | 1522 | 1591 | 1602)
}

/// When a paused destination's events are due: not until it's turned on again.
fn held() -> NaiveDateTime {
    Utc::now().naive_utc() + TimeDelta::days(3650)
}

/// When a destination's earliest waiting event is due, if any is waiting.
fn earliest_waiting(destination: &str, conn: &mut crate::db::DbConnInner) -> Option<NaiveDateTime> {
    event_deliveries::table
        .filter(event_deliveries::destination_uuid.eq(destination))
        .select(diesel::dsl::min(event_deliveries::next_attempt_at))
        .first(conn)
        .unwrap_or(None)
}

/// Whether the queue, read again, has an event due sooner than it had (or
/// one, where it had none). Fewer events (some sent) isn't sooner.
fn sooner(now: Option<NaiveDateTime>, before: Option<NaiveDateTime>) -> bool {
    match (now, before) {
        (Some(now), Some(before)) => now < before,
        (Some(_), None) => true,
        (None, _) => false,
    }
}

/// How long an event keeps being retried before it's dropped: three days, as
/// Standard Webhooks suggests.
pub const GIVE_UP_AFTER: TimeDelta = TimeDelta::days(3);

/// What an event adds to a destination's queue.
pub struct Queued<'a> {
    pub event_uuid: &'a str,
    pub payload: String,
    pub priority: i32,
    pub merge_key: Option<String>,
    pub source: Option<String>,
}

/// Adds one more to a merged event's payload: its count, its last time, and
/// up to 20 different targets and addresses.
fn merge_into(waiting: &str, new: &str) -> Option<String> {
    let mut w: Value = serde_json::from_str(waiting).ok()?;
    let n: Value = serde_json::from_str(new).ok()?;
    let count = w["count"].as_i64().unwrap_or(1) + 1;
    w["count"] = json!(count);
    w["lastTime"] = n["time"].clone();
    for (field, from) in [("targets", "target"), ("ips", "ip")] {
        let mut list: Vec<Value> = w[field]
            .as_array()
            .cloned()
            .unwrap_or_else(|| w.get(from).filter(|v| !v.is_null()).map(|v| vec![v.clone()]).unwrap_or_default());
        if let Some(v) = n.get(from).filter(|v| !v.is_null())
            && !list.contains(v)
            && list.len() < 20
        {
            list.push(v.clone());
        }
        if !list.is_empty() {
            w[field] = Value::Array(list);
        }
    }
    Some(w.to_string())
}

impl EventDelivery {
    /// Queues an event for a destination: due now (the worker skips a
    /// destination that's waiting out a failure), or held while the server
    /// has it paused. An event that merges joins one of its kind, person, and
    /// minute that's still waiting. A full queue loses its least important,
    /// oldest events (in an MSP's feed, from the client with the most
    /// waiting, or those tied for the most), never kept ones, counted on the
    /// destination, the same events on SQLite and PostgreSQL. Each step is
    /// its own statement, not one transaction, so SQLite's busy wait covers
    /// each.
    pub async fn enqueue(destination: &EventDestination, event: Queued<'_>, conn: &DbConn) -> EmptyResult {
        Self::enqueue_within(destination, event, MAX_QUEUED, conn).await
    }

    /// Queues an event as enqueue does, in a queue of at most `max` events
    /// (twice that with kept events only): MAX_QUEUED, or a few in the tests
    /// of what a full queue drops, since filling one of 10,000 is too slow.
    async fn enqueue_within(destination: &EventDestination, event: Queued<'_>, max: i64, conn: &DbConn) -> EmptyResult {
        // In whole microseconds, as PostgreSQL keeps a time (SQLite would keep
        // a Linux clock's nanoseconds), so events order the same, oldest
        // first, on either database.
        let now = Utc::now().naive_utc().trunc_subsecs(6);
        let next_attempt_at = if destination.enabled {
            now
        } else {
            held()
        };
        let row = Self {
            destination_uuid: destination.uuid.clone(),
            event_uuid: event.event_uuid.to_owned(),
            payload: event.payload,
            created_at: now,
            attempts: 0,
            next_attempt_at,
            priority: event.priority,
            merge_key: event.merge_key,
            source: event.source,
        };
        let enabled = destination.enabled;
        let is_feed = destination.msp_uuid.is_some();
        let dropped = conn
            .run(move |conn| {
                let mine = event_deliveries::destination_uuid.eq(row.destination_uuid.clone());
                let dest = event_destinations::table.filter(event_destinations::uuid.eq(&row.destination_uuid));
                if let Some(key) = &row.merge_key {
                    // Joins the waiting one, unless the worker has taken it
                    // to send (it then has no merge key) or another event
                    // joined it meanwhile (its payload changed): then it
                    // looks again, and after a few tries it waits on its own.
                    for _ in 0..3 {
                        let waiting: Option<(String, String)> = event_deliveries::table
                            .filter(mine.clone())
                            .filter(event_deliveries::merge_key.eq(key))
                            .select((event_deliveries::event_uuid, event_deliveries::payload))
                            .first(conn)
                            .optional()?;
                        let Some((uuid, payload)) = waiting else {
                            break;
                        };
                        let Some(merged) = merge_into(&payload, &row.payload) else {
                            break;
                        };
                        let joined = diesel::update(
                            event_deliveries::table
                                .filter(mine.clone())
                                .filter(event_deliveries::event_uuid.eq(uuid))
                                .filter(event_deliveries::merge_key.eq(key))
                                .filter(event_deliveries::payload.eq(payload)),
                        )
                        .set(event_deliveries::payload.eq(merged))
                        .execute(conn)?;
                        if joined == 1 {
                            return Ok(0);
                        }
                    }
                }
                match diesel::insert_into(event_deliveries::table).values(&row).execute(conn) {
                    Ok(_) => {}
                    // The same event queued twice is queued once.
                    Err(diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::UniqueViolation,
                        _,
                    )) => return Ok(0),
                    Err(e) => return Err(e),
                }
                diesel::update(dest)
                    .set(event_destinations::queued.eq(event_destinations::queued + 1))
                    .execute(conn)?;
                if enabled {
                    // It has something due now, or when it's no longer held back.
                    diesel::update(
                        dest.filter(event_destinations::retry_at.is_null().or(event_destinations::retry_at.le(now)))
                            .filter(
                                event_destinations::next_due_at.is_null().or(event_destinations::next_due_at.gt(now)),
                            ),
                    )
                    .set(event_destinations::next_due_at.eq(Some(now)))
                    .execute(conn)?;
                    diesel::update(
                        dest.filter(event_destinations::retry_at.gt(now)).filter(
                            event_destinations::next_due_at
                                .is_null()
                                .or(event_destinations::next_due_at.gt(event_destinations::retry_at)),
                        ),
                    )
                    .set(event_destinations::next_due_at.eq(event_destinations::retry_at))
                    .execute(conn)?;
                }
                let counted: i32 = dest.select(event_destinations::queued).first(conn)?;
                if i64::from(counted) <= max {
                    return Ok(0);
                }
                // Looks full: count for real, drop the least important (from
                // the busiest client, in an MSP's feed), and set the count to
                // what's left.
                let queued: i64 = event_deliveries::table.filter(mine.clone()).count().get_result(conn)?;
                let droppable: i64 = event_deliveries::table
                    .filter(mine.clone())
                    .filter(event_deliveries::priority.lt(KEPT))
                    .count()
                    .get_result(conn)?;
                let over = queued - max;
                let mut gone = 0;
                if over > 0 && droppable > 0 {
                    let mut least = event_deliveries::table
                        .filter(mine.clone())
                        .filter(event_deliveries::priority.lt(KEPT))
                        .into_boxed();
                    if is_feed {
                        // The client with the most that could go (the MSP's
                        // own entries count as one more). Clients tied for
                        // the most lose together: the order below picks from
                        // all of their events, never one client by whatever
                        // order the database groups them in.
                        let counts: Vec<(Option<String>, i64)> = event_deliveries::table
                            .filter(mine.clone())
                            .filter(event_deliveries::priority.lt(KEPT))
                            .group_by(event_deliveries::source)
                            .select((event_deliveries::source, diesel::dsl::count_star()))
                            .load(conn)?;
                        let most = counts.iter().map(|(_, n)| *n).max().unwrap_or(0);
                        let mut msps_own = false;
                        let mut clients = Vec::new();
                        for (source, n) in counts {
                            if n == most {
                                match source {
                                    Some(client) => clients.push(client),
                                    None => msps_own = true,
                                }
                            }
                        }
                        least = if msps_own {
                            least
                                .filter(event_deliveries::source.eq_any(clients).or(event_deliveries::source.is_null()))
                        } else {
                            least.filter(event_deliveries::source.eq_any(clients))
                        };
                    }
                    // Least important, then oldest, then by id (UUIDs,
                    // which sort the same under any collation), so the same
                    // events go on every database.
                    let ids: Vec<String> = least
                        .order((
                            event_deliveries::priority.asc(),
                            event_deliveries::created_at.asc(),
                            event_deliveries::event_uuid.asc(),
                        ))
                        .select(event_deliveries::event_uuid)
                        .limit(over)
                        .load(conn)?;
                    gone = diesel::delete(
                        event_deliveries::table.filter(mine).filter(event_deliveries::event_uuid.eq_any(ids)),
                    )
                    .execute(conn)?;
                } else if queued > 2 * max {
                    // Only kept events, and too many even for those: the oldest go.
                    let ids: Vec<String> = event_deliveries::table
                        .filter(mine.clone())
                        .order((event_deliveries::created_at.asc(), event_deliveries::event_uuid.asc()))
                        .select(event_deliveries::event_uuid)
                        .limit(queued - 2 * max)
                        .load(conn)?;
                    gone = diesel::delete(
                        event_deliveries::table.filter(mine).filter(event_deliveries::event_uuid.eq_any(ids)),
                    )
                    .execute(conn)?;
                }
                let left = i32::try_from(queued).unwrap_or(i32::MAX) - i32::try_from(gone).unwrap_or(0);
                diesel::update(dest).set(event_destinations::queued.eq(left)).execute(conn)?;
                Ok(gone)
            })
            .await
            .map_err(Into::<crate::Error>::into)?;
        EventDestination::add_dropped(&destination.uuid, i32::try_from(dropped).unwrap_or(i32::MAX), conn).await;
        Ok(())
    }

    /// A destination's events due now, oldest first.
    /// A destination's events due now, oldest first, taken to send: from
    /// now on, nothing more merges into them (an event that would waits on
    /// its own), so a count can't grow after it was read to send. They stop
    /// merging first and are read after, so nothing that merged is missed.
    pub async fn due(destination: &str, limit: i64, conn: &DbConn) -> Vec<Self> {
        let destination = destination.to_owned();
        let now = Utc::now().naive_utc();
        conn.run(move |conn| {
            let mine = event_deliveries::destination_uuid.eq(destination);
            let ids: Vec<String> = event_deliveries::table
                .filter(mine.clone())
                .filter(event_deliveries::next_attempt_at.le(now))
                .order((event_deliveries::created_at.asc(), event_deliveries::event_uuid.asc()))
                .select(event_deliveries::event_uuid)
                .limit(limit)
                .load(conn)
                .unwrap_or_default();
            diesel::update(
                event_deliveries::table
                    .filter(mine.clone())
                    .filter(event_deliveries::event_uuid.eq_any(&ids))
                    .filter(event_deliveries::merge_key.is_not_null()),
            )
            .set(event_deliveries::merge_key.eq(None::<String>))
            .execute(conn)
            .ok();
            event_deliveries::table
                .filter(mine)
                .filter(event_deliveries::event_uuid.eq_any(&ids))
                .order((event_deliveries::created_at.asc(), event_deliveries::event_uuid.asc()))
                .load::<Self>(conn)
                .unwrap_or_default()
        })
        .await
    }

    pub async fn count(destination: &str, conn: &DbConn) -> i64 {
        let destination = destination.to_owned();
        conn.run(move |conn| {
            event_deliveries::table
                .filter(event_deliveries::destination_uuid.eq(destination))
                .count()
                .get_result(conn)
                .unwrap_or(0)
        })
        .await
    }

    /// Delivered: forgotten.
    pub async fn done(destination: &str, events: Vec<String>, conn: &DbConn) {
        let dest = destination.to_owned();
        let gone = conn
            .run(move |conn| {
                diesel::delete(
                    event_deliveries::table
                        .filter(event_deliveries::destination_uuid.eq(dest))
                        .filter(event_deliveries::event_uuid.eq_any(events)),
                )
                .execute(conn)
                .unwrap_or(0)
            })
            .await;
        EventDestination::count_queue(destination, -i32::try_from(gone).unwrap_or(0), conn).await;
    }

    /// Not delivered: tried again after a growing wait (with some jitter),
    /// or dropped once it has waited too long. Returns how many were dropped.
    pub async fn retry_later(destination: &str, deliveries: Vec<Self>, conn: &DbConn) -> i32 {
        let now = Utc::now().naive_utc();
        let mut dropped = Vec::new();
        let mut later = Vec::new();
        for d in deliveries {
            if now - d.created_at >= GIVE_UP_AFTER {
                dropped.push(d.event_uuid);
            } else {
                let attempts = d.attempts + 1;
                later.push((d.event_uuid, attempts, now + backoff(attempts)));
            }
        }
        let dest = destination.to_owned();
        let count = conn
            .run(move |conn| {
                let gone = diesel::delete(
                    event_deliveries::table
                        .filter(event_deliveries::destination_uuid.eq(&dest))
                        .filter(event_deliveries::event_uuid.eq_any(dropped)),
                )
                .execute(conn)
                .unwrap_or(0);
                for (event, attempts, next) in later {
                    diesel::update(
                        event_deliveries::table
                            .filter(event_deliveries::destination_uuid.eq(&dest))
                            .filter(event_deliveries::event_uuid.eq(event)),
                    )
                    .set((event_deliveries::attempts.eq(attempts), event_deliveries::next_attempt_at.eq(next)))
                    .execute(conn)
                    .ok();
                }
                i32::try_from(gone).unwrap_or(0)
            })
            .await;
        EventDestination::add_dropped(destination, count, conn).await;
        EventDestination::count_queue(destination, -count, conn).await;
        count
    }

    /// Forgets everything queued for a destination, as when it's turned off on purpose.
    pub async fn forget_all(destination: &str, conn: &DbConn) {
        let destination = destination.to_owned();
        conn.run(move |conn| {
            diesel::delete(event_deliveries::table.filter(event_deliveries::destination_uuid.eq(&destination)))
                .execute(conn)
                .ok();
            diesel::update(event_destinations::table.filter(event_destinations::uuid.eq(&destination)))
                .set((event_destinations::queued.eq(0), event_destinations::next_due_at.eq(None::<NaiveDateTime>)))
                .execute(conn)
                .ok();
        })
        .await;
    }

    /// Everything queued for a destination is due now, for when it's turned on again.
    pub async fn due_now(destination: &str, conn: &DbConn) {
        let destination = destination.to_owned();
        let now = Utc::now().naive_utc();
        conn.run(move |conn| {
            let changed =
                diesel::update(event_deliveries::table.filter(event_deliveries::destination_uuid.eq(&destination)))
                    .set(event_deliveries::next_attempt_at.eq(now))
                    .execute(conn)
                    .unwrap_or(0);
            if changed > 0 {
                diesel::update(event_destinations::table.filter(event_destinations::uuid.eq(&destination)))
                    .set(event_destinations::next_due_at.eq(Some(now)))
                    .execute(conn)
                    .ok();
            }
        })
        .await;
    }
}

/// The wait before attempt `attempts + 1`: 10 seconds, then growing to at
/// most an hour, plus up to a fifth more at random so destinations that
/// failed together don't all retry together.
pub fn backoff(attempts: i32) -> TimeDelta {
    let base: i64 = match attempts {
        ..=1 => 10,
        2 => 30,
        3 => 120,
        4 => 300,
        5 => 900,
        6 => 1800,
        _ => 3600,
    };
    let jitter = i64::from(crate::keykeeper_streaming::secrets::random::<1>()[0]) * base / 5 / 255;
    TimeDelta::seconds(base + jitter)
}

/// What kind of thing an event is about, its name in words, and how much a
/// security team should care, by upstream's event type codes. Codes 1190 to
/// 1193, 1590 to 1594, 1680 to 1684, 1688, 1689, and 1690 to 1698 are ours.
pub fn describe(code: i32) -> (&'static str, &'static str, &'static str) {
    let (name, severity) = match code {
        1000 => ("Logged in", "low"),
        1001 => ("Changed their master password", "medium"),
        1002 => ("Updated two-step login", "medium"),
        1003 => ("Turned off two-step login", "high"),
        1004 => ("Recovered their account with a two-step recovery code", "high"),
        // Medium, not high: anyone can make many, and a full queue drops
        // medium before high.
        1005 => ("Failed to log in: wrong password", "medium"),
        1006 => ("Failed to log in: wrong two-step code", "medium"),
        1007 => ("Exported their vault", "high"),
        1010 => ("Asked to approve a new device", "low"),
        1090 => ("Signed in on a new device, waiting for approval", "low"),
        1091 => ("Approved a sign-in on a new device", "medium"),
        1092 => ("Denied a sign-in on a new device", "high"),
        1093 => ("Asked for a code by email to sign in on a new device", "high"),
        1100 => ("Created an item", "low"),
        1101 => ("Edited an item", "low"),
        1102 => ("Deleted an item for good", "medium"),
        1103 => ("Added an attachment", "low"),
        1104 => ("Deleted an attachment", "low"),
        1105 => ("Moved an item to the organization", "low"),
        1106 => ("Changed an item's shared folders", "low"),
        1107 => ("Viewed an item", "low"),
        1108 => ("Showed an item's password", "low"),
        1109 => ("Showed an item's hidden field", "low"),
        1110 => ("Showed a card's security code", "low"),
        1111 => ("Copied an item's password", "low"),
        1112 => ("Copied an item's hidden field", "low"),
        1113 => ("Copied a card's security code", "low"),
        1114 => ("Filled an item", "low"),
        1115 => ("Moved an item to the trash", "low"),
        1116 => ("Restored an item from the trash", "low"),
        1117 => ("Showed a card's number", "low"),
        1118 => ("Showed an item's authenticator key", "low"),
        1119 => ("Copied a bank account number", "low"),
        1120 => ("Copied a bank account PIN", "low"),
        1121 => ("Showed a bank account number", "low"),
        1122 => ("Showed a bank account PIN", "low"),
        1123 => ("Copied a license number", "low"),
        1124 => ("Showed a license number", "low"),
        1125 => ("Copied a passport number", "low"),
        1126 => ("Showed a passport number", "low"),
        1127 => ("Copied a SWIFT code", "low"),
        1128 => ("Showed a SWIFT code", "low"),
        1129 => ("Copied an IBAN", "low"),
        1130 => ("Showed an IBAN", "low"),
        1131 => ("Copied a national ID number", "low"),
        1132 => ("Showed a national ID number", "low"),
        1190 => ("Cleared an item's history", "medium"),
        1191 => ("Deleted a past version of an item", "medium"),
        // Medium, above a plain edit: a shared password changed on its site,
        // and the people who use it need the new one.
        1192 => ("Changed an item's password on its website", "medium"),
        1193 => ("Put back an item's earlier password after a password change", "medium"),
        1300 => ("Created a shared folder", "low"),
        1301 => ("Edited a shared folder", "low"),
        1302 => ("Deleted a shared folder", "medium"),
        1400 => ("Created a group", "low"),
        1401 => ("Edited a group", "low"),
        1402 => ("Deleted a group", "medium"),
        1500 => ("Invited a member", "low"),
        1501 => ("Confirmed a member", "low"),
        1502 => ("Edited a member's role or access", "high"),
        1503 => ("Removed a member", "medium"),
        1504 => ("Changed a member's groups", "low"),
        1505 => ("Unlinked a member's single sign-on", "medium"),
        1506 => ("Enrolled in account recovery", "low"),
        1507 => ("Withdrew from account recovery", "medium"),
        1508 => ("Reset a member's master password", "high"),
        1510 => ("Linked an account to single sign-on", "high"),
        1511 => ("Revoked a member", "medium"),
        1512 => ("Restored a member", "low"),
        1513 => ("Approved a device for a member", "medium"),
        1514 => ("Denied a device for a member", "low"),
        1515 => ("Deleted a member's account", "high"),
        1516 => ("Left the organization", "low"),
        1519 => ("Reset a member's two-step login", "high"),
        1522 => ("Opened a notice from the organization", "low"),
        1590 => ("Signed in with single sign-on", "low"),
        1591 => ("Single sign-on refused someone", "medium"),
        1592 => ("Started getting past a lost second step, as an owner", "high"),
        1593 => ("Getting past a lost second step was canceled, as an owner", "medium"),
        1594 => ("Got past a lost second step, as an owner", "high"),
        1600 => ("Edited the organization's settings", "medium"),
        1601 => ("Purged the organization's vault", "high"),
        1602 => ("Exported the organization's vault", "high"),
        1604 => ("Turned on single sign-on", "high"),
        1605 => ("Turned off single sign-on", "high"),
        // Medium: it gives nobody more than their folders let them do by hand.
        1680 => ("Turned on assisted password change", "medium"),
        1681 => ("Turned off assisted password change", "medium"),
        // Medium: a browser feature, not who gets in or what they see.
        1682 => ("Left the browsers' card and address autofill as they are", "medium"),
        1683 => ("Turned off the browsers' card and address autofill", "medium"),
        1684 => ("Turned off the browsers' card and address autofill, offering to bring them in", "medium"),
        // Medium: what the apps ask before signing in to other sites with a
        // passkey, not who gets in to PassBundle or what they see.
        1685 => ("Stopped asking again before a passkey sign-in", "medium"),
        1686 => ("Turned on asking again before a passkey sign-in, on every site", "medium"),
        1687 => ("Turned on asking again before a passkey sign-in, on chosen sites", "medium"),
        1688 => ("Turned on Members' own passwords", "medium"),
        1689 => ("Turned off Members' own passwords", "medium"),
        1690 => ("Added a place events are sent", "high"),
        1691 => ("Changed a place events are sent", "high"),
        1692 => ("Removed a place events are sent", "high"),
        1693 => ("The server stopped sending to a place events are sent", "high"),
        1694 => ("Changed the single sign-on settings", "high"),
        1695 => ("Turned on two-step login for admins", "high"),
        1696 => ("Turned off two-step login for admins", "high"),
        1697 => ("Required two-step login of everyone", "high"),
        1698 => ("Stopped requiring two-step login of everyone", "high"),
        1700 => ("Changed a policy", "medium"),
        2000 => ("Added a domain for single sign-on", "high"),
        2001 => ("Removed a domain from single sign-on", "high"),
        2002 => ("Verified a domain for single sign-on", "high"),
        2003 => ("Checked a domain that isn't verified yet", "low"),
        crate::keykeeper_streaming::TEST_EVENT_TYPE => ("Test event", "low"),
        _ => ("Event", "low"),
    };
    let category = match code {
        1000..=1099 => "user",
        1100..=1199 => "item",
        1300..=1399 => "folder",
        1400..=1499 => "group",
        1500..=1599 => "member",
        // 2000 to 2099: single sign-on's domains.
        1600..=1699 | 2000..=2099 => "organization",
        1700..=1799 => "policy",
        9100..=9199 => "msp",
        crate::keykeeper_streaming::TEST_EVENT_TYPE => "test",
        _ => "other",
    };
    (category, name, severity)
}

/// The event as every destination gets it. Ids and emails, never names of
/// items or folders (the server can't read them anyway), never values.
pub async fn event_json(event: &Event, org: &Organization, msp: Option<&Msp>, conn: &DbConn) -> Value {
    let (category, name, severity) = describe(event.event_type);
    let mut out = json!({
        "id": event.uuid,
        "time": format_date(&event.event_date),
        "type": event.event_type,
        "name": name,
        "category": category,
        "severity": severity,
        "organization": { "id": org.uuid, "name": org.name },
        "actor": actor_json(event.act_user_uuid.as_ref(), event.system_actor, conn).await,
    });
    if let Some(target) = target_json(event, conn).await {
        out["target"] = target;
    }
    if let Some(device) = event.device_type {
        out["device"] = json!({ "type": device, "name": DeviceType::from_i32(device).to_string() });
    }
    if let Some(ip) = &event.ip_address {
        out["ip"] = json!(ip);
    }
    if let Some(msp) = msp {
        out["msp"] = json!({ "id": msp.uuid, "name": msp.name });
    }
    // Single sign-on's events say what changed, which domain, or why someone
    // was refused (keykeeper_sso): never a secret.
    if let Some(detail) = &event.keykeeper_detail {
        out["detail"] = json!(detail);
    }
    out
}

async fn actor_json(user: Option<&UserId>, system: Option<i32>, conn: &DbConn) -> Value {
    match (user, system) {
        (Some(id), _) => {
            let email = User::find_by_uuid(id, conn).await.map(|u| u.email);
            json!({ "type": "user", "id": id, "email": email })
        }
        // No person acted: provisioning from the directory (upstream's
        // system user 1), or something else the server did.
        (None, Some(1)) => json!({ "type": "system", "name": "scim" }),
        (None, _) => json!({ "type": "system" }),
    }
}

/// The member an event is about, as destinations get them, read now: for
/// an event logged once they're no longer a member (a removal, or leaving),
/// whose own target then has only the membership's id. Given to its save
/// with `EVENT_EXTRAS` (keykeeper_offboarding, `MemberEvent`).
pub async fn member_as_target(member: &MembershipId, conn: &DbConn) -> Value {
    member_target(member, conn).await
}

async fn member_target(member: &MembershipId, conn: &DbConn) -> Value {
    let mut target = json!({ "type": "member", "id": member });
    if let Some(m) = Membership::find_by_uuid(member, conn).await {
        target["userId"] = json!(m.user_uuid);
        if let Some(user) = User::find_by_uuid(&m.user_uuid, conn).await {
            target["email"] = json!(user.email);
        }
    }
    target
}

async fn target_json(event: &Event, conn: &DbConn) -> Option<Value> {
    if let Some(item) = &event.cipher_uuid {
        return Some(json!({ "type": "item", "id": item }));
    }
    if let Some(folder) = &event.collection_uuid {
        return Some(json!({ "type": "folder", "id": folder }));
    }
    if let Some(group) = &event.group_uuid {
        return Some(json!({ "type": "group", "id": group }));
    }
    if let Some(policy) = &event.policy_uuid {
        let mut target = json!({ "type": "policy", "id": policy });
        if let Some(org) = &event.org_uuid
            && let Some(p) =
                OrgPolicy::find_by_org(org, conn).await.unwrap_or_default().into_iter().find(|p| &p.uuid == policy)
        {
            target["policyType"] = json!(p.atype);
        }
        return Some(target);
    }
    if let Some(member) = &event.org_user_uuid {
        // A person's own events (logins and the like) are about themselves.
        if event.event_type >= 1500 {
            return Some(member_target(member, conn).await);
        }
    }
    None
}

/// Copies an event that was just saved into the queue of each destination
/// that takes it. Called for every saved event; costs two small queries for
/// an organization without destinations. Never fails the action that logged
/// it.
pub async fn stream(event: &Event, conn: &DbConn) {
    let Some(org_uuid) = &event.org_uuid else {
        return;
    };
    let msp_uuid = MspClient::find_by_org(org_uuid, conn).await.map(|c| c.msp_uuid);
    let destinations = EventDestination::taking_org(org_uuid, msp_uuid.clone(), conn).await;
    if destinations.is_empty() {
        return;
    }
    let Some(org) = Organization::find_by_uuid(org_uuid, conn).await else {
        return;
    };
    let msp = match &msp_uuid {
        Some(id) if destinations.iter().any(|d| d.msp_uuid.is_some()) => Msp::find_by_uuid(id, conn).await,
        _ => None,
    };
    let mut own = event_json(event, &org, None, conn).await;
    // What the code that logged it added for destinations (which destination
    // changed, and how, or why single sign-on refused someone).
    let mut reason = None;
    if let Some((_, extra)) = EVENT_EXTRAS.remove(event.uuid.as_str())
        && let Some(extra) = extra.as_object()
    {
        reason = extra.get("reason").and_then(Value::as_str).map(str::to_owned);
        for (k, v) in extra {
            own[k] = v.clone();
        }
    }
    let own = own.to_string();
    let rank = priority(event.event_type, describe(event.event_type).2);
    let merge_key = merge_key(event, Utc::now().timestamp() / 60, reason.as_deref());
    let for_msp = msp.as_ref().map(|m| {
        let mut v: Value = serde_json::from_str(&own).unwrap_or_default();
        v["msp"] = json!({ "id": m.uuid, "name": m.name });
        v.to_string()
    });
    for d in destinations {
        let payload = if d.msp_uuid.is_some() {
            for_msp.clone()
        } else {
            Some(own.clone())
        };
        if let Some(payload) = payload {
            let queued = Queued {
                event_uuid: event.uuid.as_str(),
                payload,
                priority: rank,
                merge_key: merge_key.clone(),
                source: Some(org_uuid.to_string()),
            };
            if let Err(e) = EventDelivery::enqueue(&d, queued, conn).await {
                warn!("Couldn't queue an event for destination {}: {e:?}", d.uuid);
            }
        }
    }
    WAKE.notify_one();
}

/// What an event merges with while it waits, if it's of a kind that merges:
/// the same kind, organization, and person (or account, for failed logins),
/// in the same minute of the server's clock (an app says when its events
/// happened, so not theirs). The organization keeps a person in several of
/// an MSP's clients from merging across them in the MSP's feed. A reason
/// code (single sign-on's refusals) keeps different reasons apart.
fn merge_key(event: &Event, minute: i64, reason: Option<&str>) -> Option<String> {
    if !merges(event.event_type) {
        return None;
    }
    let org = event.org_uuid.as_ref().map(ToString::to_string).unwrap_or_default();
    let who = event.act_user_uuid.as_ref().or(event.user_uuid.as_ref()).map(ToString::to_string).unwrap_or_default();
    let reason = reason.unwrap_or_default();
    Some(format!("{}:{org}:{who}:{minute}:{reason}", event.event_type))
}

/// Fields that the code logging an event adds to what destinations get, by
/// the event's id, taken when it's saved: which destination an event about
/// event streaming is about, and what changed. Use save_with_extras.
pub static EVENT_EXTRAS: LazyLock<dashmap::DashMap<String, Value>> = LazyLock::new(dashmap::DashMap::new);

/// Saves an organization event (when the server keeps them) with fields
/// that only destinations get (the event log has no place for them).
pub async fn save_with_extras(event: &Event, extras: Value, conn: &DbConn) {
    if !crate::CONFIG.org_events_enabled() {
        return;
    }
    EVENT_EXTRAS.insert(event.uuid.as_str().to_owned(), extras);
    if let Err(e) = event.save(conn).await {
        warn!("Couldn't save an event about event streaming: {e:?}");
    }
    // Not left behind if it wasn't streamed.
    EVENT_EXTRAS.remove(event.uuid.as_str());
}

/// What events about a destination say it is: its id, name, kind, and what
/// the console shows of where it sends (never a secret).
pub fn destination_target(d: &EventDestination) -> Value {
    json!({
        "type": "eventDestination",
        "id": d.uuid,
        "name": d.name,
        "kind": d.kind,
        "shownTarget": d.shown_target,
        "enabled": d.enabled,
    })
}

/// The MSP activity log's entries, by the codes destinations get. 9100 to
/// 9199 are PassBundle's own; an entry without a code here gets 9199 with its
/// action named.
fn msp_code(action: &str) -> (i32, &'static str, &'static str) {
    match action {
        "msp_created" => (9100, "Created the MSP", "low"),
        "client_created" => (9101, "Added a client", "low"),
        "client_removed_msp" => (9102, "A client stopped being managed by the MSP", "high"),
        "link_code_created" => (9103, "Made a code for an organization to join the MSP", "medium"),
        "link_code_revoked" => (9104, "Revoked a code for joining the MSP", "low"),
        "link_code_used" => (9105, "An organization's owner used a code to join the MSP", "medium"),
        "client_joined" => (9106, "An organization that already used PassBundle joined as a client", "medium"),
        // Like a client removing its MSP: the MSP's people lose it at once.
        "client_moved_away" => (9107, "A client moved to another MSP", "high"),
        "own_company_marked" => (9108, "Marked a client as the MSP's own company", "medium"),
        "own_company_cleared" => (9109, "Stopped marking a client as the MSP's own company", "medium"),
        // Who pays for a client (DESIGN.md, "Who pays for a client").
        "client_billed_to_pool" => (9118, "Set a client to be billed to the MSP's pool", "medium"),
        "client_pays_directly" => (9119, "Set a client to pay for PassBundle directly", "medium"),
        "staff_invited" => (9110, "Invited someone to the MSP's staff", "medium"),
        "staff_added" => (9116, "Added someone to the MSP's staff", "medium"),
        "staff_invite_accepted" => (9111, "Joined the MSP's staff", "medium"),
        "staff_invite_cancelled" => (9112, "Cancelled a staff invitation", "low"),
        "staff_role_changed" => (9113, "Changed a staff member's role", "high"),
        "staff_access_changed" => (9114, "Changed a technician's access", "high"),
        "staff_removed" => (9115, "Removed someone from the MSP's staff", "medium"),
        "member_confirmed" => (9120, "Confirmed a member in a client", "low"),
        "joined_with_install_command" => (9121, "Joined a client with its install command", "low"),
        "install_token_replaced" => (9122, "Replaced a client's install command", "medium"),
        "install_domains_set" => (9123, "Changed which email domains a client's install command takes", "medium"),
        "joining_default_set" => (9124, "Changed how people join clients by default", "medium"),
        "client_joining_set" => (9125, "A client set how people join it", "medium"),
        "client_joining_default" => (9126, "A client went back to the MSP's joining default", "low"),
        "default_policy_changed" => (9130, "Changed a default policy", "medium"),
        "client_policy_default" => (9131, "Put a client back on a default policy", "medium"),
        // It overrides what clients chose, and locks it there.
        "default_policy_required" => (9132, "Required a policy for every client", "high"),
        "default_policy_unrequired" => (9133, "Stopped requiring a policy for every client", "medium"),
        "template_added" | "template_sent" => (9140, "Shared a template with clients", "low"),
        "template_changed" => (9141, "Changed a shared template", "low"),
        "template_stopped" => (9142, "Stopped sharing a template", "low"),
        "templates_collection_set" => (9143, "Set a client's templates folder", "low"),
        "site_rule_added" => (9150, "Added a site rule for every client", "low"),
        "site_rule_removed" => (9151, "Removed a site rule", "low"),
        "script_token_created" => (9160, "Made a script access token in a client", "high"),
        "script_token_revoked" => (9161, "Revoked a script access token", "medium"),
        "script_token_new_address" => (9162, "A script access token was used from a new address", "medium"),
        "provisioning_token_created" => (9165, "Made a provisioning token for a client", "high"),
        "provisioning_token_replaced" => (9166, "Replaced a client's provisioning token", "high"),
        "provisioning_token_revoked" => (9167, "Revoked a client's provisioning token", "medium"),
        "provisioning_let_in" => (9168, "Let in people the directory added to a client", "medium"),
        "event_stream_added" => (9170, "Added a place the MSP's events are sent", "high"),
        "event_stream_changed" => (9171, "Changed a place the MSP's events are sent", "high"),
        "event_stream_removed" => (9172, "Removed a place the MSP's events are sent", "high"),
        "event_stream_paused" => (9173, "Stopped sending to a place that kept failing", "high"),
        "sso_turned_on" => (9180, "Turned on a client's single sign-on", "high"),
        "sso_turned_off" => (9181, "Turned off a client's single sign-on", "high"),
        "sso_settings_changed" => (9182, "Changed a client's single sign-on settings", "high"),
        "sso_domain_added" => (9183, "Added a domain to a client's single sign-on", "high"),
        "sso_domain_verified" => (9184, "Verified a domain for a client's single sign-on", "high"),
        "sso_domain_removed" => (9185, "Removed a domain from a client's single sign-on", "high"),
        "sso_unlinked" => (9186, "Unlinked someone's single sign-on in a client", "medium"),
        "sso_api_keys_replaced" => (9187, "Replaced a client's members' API keys for single sign-on", "high"),
        "staff_two_step_set" => (9190, "Changed whether the MSP's staff must use two-step login", "high"),
        "client_admin_two_step_set" => (9191, "Changed whether a client's admins must use two-step login", "high"),
        "client_everyone_two_step_set" => {
            (9193, "Changed whether everyone in a client must use two-step login", "high")
        }
        "client_password_change_set" => (9194, "Changed whether a client allows assisted password change", "medium"),
        "client_browser_autofill_set" => {
            (9195, "Changed what a client does with the browsers' card and address autofill", "medium")
        }
        "client_passkey_ask_again_set" => {
            (9196, "Changed whether a client asks again before a passkey sign-in", "medium")
        }
        "admin_two_step_default_set" => {
            (9192, "Changed whether clients' admins must use two-step login by default", "high")
        }
        "client_member_health_set" => {
            (9138, "Changed whether a client's admins see counts of members' own passwords", "medium")
        }
        _ => (9199, "MSP activity", "low"),
    }
}

/// An MSP activity log entry as the MSP's destinations get it.
pub fn msp_event_json(event: &MspEvent, msp: &Msp) -> Value {
    let (code, name, severity) = msp_code(&event.event);
    let mut out = json!({
        "id": event.uuid,
        "time": format_date(&event.created_at),
        "type": code,
        "name": name,
        "category": "msp",
        "severity": severity,
        "action": event.event,
        "msp": { "id": msp.uuid, "name": msp.name },
        "actor": match &event.actor_uuid {
            Some(id) => json!({ "type": "user", "id": id, "email": event.actor_email }),
            None => json!({ "type": "system" }),
        },
    });
    if let Some(org) = &event.org_uuid {
        out["organization"] = json!({ "id": org, "name": event.org_name });
    }
    if let Some(email) = &event.target_email {
        out["target"] = json!({ "type": "person", "email": email });
    }
    if let Some(detail) = &event.detail {
        out["detail"] = json!(detail);
    }
    if let Some(ip) = &event.ip {
        out["ip"] = json!(ip);
    }
    out
}

/// Copies an MSP activity log entry into the MSP's destinations' queues.
pub async fn stream_msp(event: &MspEvent, conn: &DbConn) {
    let destinations = EventDestination::taking_msp(&event.msp_uuid, conn).await;
    if destinations.is_empty() {
        return;
    }
    let Some(msp) = Msp::find_by_uuid(&event.msp_uuid, conn).await else {
        return;
    };
    let payload = msp_event_json(event, &msp).to_string();
    let (code, _, severity) = msp_code(&event.event);
    let rank = priority(code, severity);
    for d in destinations {
        let queued = Queued {
            event_uuid: &event.uuid,
            payload: payload.clone(),
            priority: rank,
            merge_key: None,
            source: event.org_uuid.as_ref().map(ToString::to_string),
        };
        if let Err(e) = EventDelivery::enqueue(&d, queued, conn).await {
            warn!("Couldn't queue an MSP event for destination {}: {e:?}", d.uuid);
        }
    }
    WAKE.notify_one();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_upstream_event_type_has_a_name() {
        for code in [1000, 1005, 1100, 1107, 1300, 1400, 1500, 1503, 1600, 1700, 1690, 1691, 1692, 1693] {
            assert_ne!(describe(code).1, "Event", "{code}");
        }
        assert_eq!(describe(1005), ("user", "Failed to log in: wrong password", "medium"));
        assert_eq!(describe(1503).0, "member");
        assert_eq!(describe(1131), ("item", "Copied a national ID number", "low"));
        assert_eq!(describe(1189), ("item", "Event", "low"));
        assert_eq!(describe(9101).0, "msp");
    }

    #[test]
    fn retries_wait_longer_each_time_up_to_an_hour() {
        let mut last = TimeDelta::zero();
        for attempts in 1..=7 {
            let wait = backoff(attempts);
            assert!(wait > last, "{attempts}");
            last = TimeDelta::seconds(match attempts {
                1 => 10,
                2 => 30,
                3 => 120,
                4 => 300,
                5 => 900,
                6 => 1800,
                _ => 3600,
            });
            assert!(wait >= last && wait <= last + last / 5, "{attempts}: {wait}");
        }
        assert!(backoff(50) <= TimeDelta::seconds(3600 + 720));
    }

    /// What makes refresh_due write the time again: an event that came while
    /// it ran, into an empty queue or due before the rest.
    #[test]
    fn an_event_queued_while_the_due_time_is_written_is_seen() {
        let t = |s: i64| chrono::DateTime::from_timestamp(1_800_000_000 + s, 0).unwrap().naive_utc();
        assert!(sooner(Some(t(5)), None));
        assert!(sooner(Some(t(5)), Some(t(9))));
        // Later events, or fewer (some were sent), change nothing.
        assert!(!sooner(Some(t(9)), Some(t(9))));
        assert!(!sooner(Some(t(12)), Some(t(9))));
        assert!(!sooner(None, Some(t(9))));
        assert!(!sooner(None, None));
    }

    #[test]
    fn changes_to_who_can_do_what_are_kept_and_floods_merge() {
        // Members, groups, shared folders, settings, policies, destinations,
        // and the MSP's staff: never dropped from a full queue.
        for code in [1300, 1400, 1401, 1500, 1502, 1503, 1508, 1511, 1600, 1601, 1690, 1693, 1700, 9113, 9170, 9173] {
            assert_eq!(priority(code, describe(code).2), KEPT, "{code}");
        }
        // What anyone can make many of isn't kept, and merges.
        for code in [1005, 1006, 1107, 1111, 1114, 1522, 1602] {
            assert!(priority(code, describe(code).2) < KEPT, "{code}");
            assert!(merges(code), "{code}");
        }
        for code in [1000, 1100, 1115, 1116, 1502, 1690] {
            assert!(!merges(code), "{code}");
        }
        assert_eq!(priority(1007, "high"), 2);
        assert_eq!(priority(1101, "low"), 0);
    }

    #[test]
    fn single_sign_on_events_are_described_and_its_changes_kept() {
        assert_eq!(describe(1510), ("member", "Linked an account to single sign-on", "high"));
        assert_eq!(describe(1590), ("member", "Signed in with single sign-on", "low"));
        assert_eq!(describe(1591), ("member", "Single sign-on refused someone", "medium"));
        assert_eq!(describe(1604), ("organization", "Turned on single sign-on", "high"));
        assert_eq!(describe(1605), ("organization", "Turned off single sign-on", "high"));
        assert_eq!(describe(1694), ("organization", "Changed the single sign-on settings", "high"));
        for code in [2000, 2001, 2002] {
            assert_eq!(describe(code).0, "organization", "{code}");
            assert_eq!(describe(code).2, "high", "{code}");
        }
        assert_eq!(describe(2003).2, "low");
        // Settings, domains, and links are never dropped from a full queue.
        for code in [1510, 1604, 1605, 1694, 2000, 2001, 2002] {
            assert_eq!(priority(code, describe(code).2), KEPT, "{code}");
            assert!(!merges(code), "{code}");
        }
        // Sign-ins go by severity, as logins do, and refusals merge, as
        // failed logins do.
        assert_eq!(priority(1590, describe(1590).2), 0);
        assert_eq!(priority(1591, describe(1591).2), 1);
        assert!(!merges(1590));
        assert!(merges(1591));
        // In an MSP's feed, too.
        for (action, code, severity) in [
            ("sso_turned_on", 9180, "high"),
            ("sso_turned_off", 9181, "high"),
            ("sso_settings_changed", 9182, "high"),
            ("sso_domain_added", 9183, "high"),
            ("sso_domain_verified", 9184, "high"),
            ("sso_domain_removed", 9185, "high"),
            ("sso_unlinked", 9186, "medium"),
            ("sso_api_keys_replaced", 9187, "high"),
        ] {
            let (c, _, s) = msp_code(action);
            assert_eq!((c, s), (code, severity), "{action}");
            assert_eq!(priority(c, s), KEPT, "{action}");
        }
    }

    #[test]
    fn who_pays_for_a_client_has_its_own_codes() {
        assert_eq!(msp_code("client_billed_to_pool"), (9118, "Set a client to be billed to the MSP's pool", "medium"));
        assert_eq!(msp_code("client_pays_directly"), (9119, "Set a client to pay for PassBundle directly", "medium"));
    }

    #[test]
    fn requiring_a_policy_for_every_client_is_high_and_kept() {
        let (code, _, severity) = msp_code("default_policy_required");
        assert_eq!((code, severity), (9132, "high"));
        assert_eq!(priority(code, severity), KEPT);
        assert_eq!(msp_code("default_policy_unrequired").0, 9133);
    }

    #[test]
    fn two_step_login_for_admins_is_high_and_kept() {
        assert_eq!(describe(1695), ("organization", "Turned on two-step login for admins", "high"));
        assert_eq!(describe(1696), ("organization", "Turned off two-step login for admins", "high"));
        assert_eq!(describe(1697), ("organization", "Required two-step login of everyone", "high"));
        assert_eq!(describe(1698), ("organization", "Stopped requiring two-step login of everyone", "high"));
        for code in [1695, 1696, 1697, 1698] {
            assert_eq!(priority(code, describe(code).2), KEPT, "{code}");
            assert!(!merges(code), "{code}");
        }
        for (action, code) in [
            ("staff_two_step_set", 9190),
            ("client_admin_two_step_set", 9191),
            ("admin_two_step_default_set", 9192),
            ("client_everyone_two_step_set", 9193),
        ] {
            let (c, _, s) = msp_code(action);
            assert_eq!((c, s), (code, "high"), "{action}");
            assert_eq!(priority(c, s), KEPT, "{action}");
        }
    }

    #[test]
    fn assisted_password_change_is_medium_and_never_merged() {
        assert_eq!(describe(1192), ("item", "Changed an item's password on its website", "medium"));
        assert_eq!(describe(1193), ("item", "Put back an item's earlier password after a password change", "medium"));
        assert_eq!(describe(1680), ("organization", "Turned on assisted password change", "medium"));
        assert_eq!(describe(1681), ("organization", "Turned off assisted password change", "medium"));
        for code in [1192, 1193, 1680, 1681] {
            // Each one is someone's change: never merged with another.
            assert!(!merges(code), "{code}");
        }
        assert_eq!(
            msp_code("client_password_change_set"),
            (9194, "Changed whether a client allows assisted password change", "medium")
        );
    }

    #[test]
    fn members_own_passwords_on_or_off_is_a_kept_organization_change() {
        assert_eq!(describe(1688), ("organization", "Turned on Members' own passwords", "medium"));
        assert_eq!(describe(1689), ("organization", "Turned off Members' own passwords", "medium"));
        for code in [1688, 1689] {
            assert_eq!(priority(code, describe(code).2), KEPT, "{code}");
            assert!(!merges(code), "{code}");
        }
        let (code, _, severity) = msp_code("client_member_health_set");
        assert_eq!((code, severity), (9138, "medium"));
        assert_eq!(priority(code, severity), KEPT);
    }

    #[test]
    fn the_browsers_autofill_setting_is_medium_and_never_merged() {
        assert_eq!(
            describe(1682),
            ("organization", "Left the browsers' card and address autofill as they are", "medium")
        );
        assert_eq!(describe(1683), ("organization", "Turned off the browsers' card and address autofill", "medium"));
        assert_eq!(
            describe(1684),
            ("organization", "Turned off the browsers' card and address autofill, offering to bring them in", "medium")
        );
        for code in [1682, 1683, 1684] {
            assert!(!merges(code), "{code}");
        }
        assert_eq!(
            msp_code("client_browser_autofill_set"),
            (9195, "Changed what a client does with the browsers' card and address autofill", "medium")
        );
    }

    #[test]
    fn asking_again_before_a_passkey_sign_in_is_medium_and_never_merged() {
        assert_eq!(describe(1685), ("organization", "Stopped asking again before a passkey sign-in", "medium"));
        assert_eq!(
            describe(1686),
            ("organization", "Turned on asking again before a passkey sign-in, on every site", "medium")
        );
        assert_eq!(
            describe(1687),
            ("organization", "Turned on asking again before a passkey sign-in, on chosen sites", "medium")
        );
        for code in [1685, 1686, 1687] {
            assert!(!merges(code), "{code}");
        }
        assert_eq!(
            msp_code("client_passkey_ask_again_set"),
            (9196, "Changed whether a client asks again before a passkey sign-in", "medium")
        );
    }

    #[test]
    fn events_merge_only_within_one_organization_person_and_minute() {
        let event = |org: &str, user: &str, code: i32| {
            let mut e = Event::new(code, None);
            e.org_uuid = Some(org.to_owned().into());
            e.user_uuid = Some(user.to_owned().into());
            e.act_user_uuid = Some(user.to_owned().into());
            e
        };
        let a = merge_key(&event("org-a", "x", 1005), 100, None).unwrap();
        // The same person failing to log in to two of an MSP's clients: two
        // events in the MSP's feed, one per client.
        assert_ne!(a, merge_key(&event("org-b", "x", 1005), 100, None).unwrap());
        assert_ne!(a, merge_key(&event("org-a", "y", 1005), 100, None).unwrap());
        assert_ne!(a, merge_key(&event("org-a", "x", 1006), 100, None).unwrap());
        assert_ne!(a, merge_key(&event("org-a", "x", 1005), 101, None).unwrap());
        assert_eq!(a, merge_key(&event("org-a", "x", 1005), 100, None).unwrap());
        assert!(merge_key(&event("org-a", "x", 1502), 100, None).is_none());
        // Single sign-on's refusals merge only with refusals for the same reason.
        let refused = merge_key(&event("org-a", "x", 1591), 100, Some("not_member")).unwrap();
        assert_eq!(refused, merge_key(&event("org-a", "x", 1591), 100, Some("not_member")).unwrap());
        assert_ne!(refused, merge_key(&event("org-a", "x", 1591), 100, Some("microsoft_refused")).unwrap());
    }

    #[test]
    fn merged_events_count_and_keep_a_few_targets_and_addresses() {
        let first = json!({ "id": "e1", "time": "t1", "type": 1107, "target": { "type": "item", "id": "c1" }, "ip": "203.0.113.1" });
        let mut waiting = first.to_string();
        for i in 2..=30 {
            let next = json!({ "id": format!("e{i}"), "time": format!("t{i}"), "type": 1107, "target": { "type": "item", "id": format!("c{}", i % 25) }, "ip": "203.0.113.1" });
            waiting = merge_into(&waiting, &next.to_string()).unwrap();
        }
        let merged: Value = serde_json::from_str(&waiting).unwrap();
        assert_eq!(merged["id"], "e1");
        assert_eq!(merged["count"], 30);
        assert_eq!(merged["time"], "t1");
        assert_eq!(merged["lastTime"], "t30");
        assert_eq!(merged["targets"].as_array().unwrap().len(), 20);
        assert_eq!(merged["ips"], json!(["203.0.113.1"]));
        assert!(merge_into("not json", &first.to_string()).is_none());
    }

    #[test]
    fn msp_entries_carry_their_action_and_no_more_than_the_log_has() {
        let msp = Msp {
            uuid: MspId::from("msp-1".to_owned()),
            name: "Northwind IT".into(),
            created_at: Utc::now().naive_utc(),
        };
        let mut event = MspEvent::new(msp.uuid.clone(), "staff_access_changed");
        event.actor_uuid = Some(UserId::from("user-1".to_owned()));
        event.actor_email = Some("boss@northwind.example".into());
        event.target_email = Some("tech@northwind.example".into());
        event.detail = Some("Admin in Contoso".into());
        let json = msp_event_json(&event, &msp);
        assert_eq!(json["type"], 9114);
        assert_eq!(json["category"], "msp");
        assert_eq!(json["action"], "staff_access_changed");
        assert_eq!(json["severity"], "high");
        assert_eq!(json["actor"]["email"], "boss@northwind.example");
        assert_eq!(json["target"], json!({ "type": "person", "email": "tech@northwind.example" }));
        assert_eq!(json["msp"]["name"], "Northwind IT");
        assert!(json.get("organization").is_none());
        let unknown = msp_event_json(&MspEvent::new(msp.uuid.clone(), "something_new"), &msp);
        assert_eq!(unknown["type"], 9199);
        assert_eq!(unknown["action"], "something_new");
        assert_eq!(unknown["actor"], json!({ "type": "system" }));
    }
}

/// The queue and the lease on real rows, in a SQLite database of the test's
/// own: what a full queue drops (with a cap of a few events, through the
/// same code a cap of 10,000 runs), and that one worker at a time holds a
/// destination, however many servers share the database.
#[cfg(all(test, sqlite))]
mod queue_tests {
    use std::sync::Arc;

    use super::*;
    use crate::db::DbPool;

    /// The queue's cap in these tests.
    const CAP: i64 = 4;
    const LOW: i32 = 0;
    const MEDIUM: i32 = 1;
    const HIGH: i32 = 2;

    async fn owner(conn: &DbConn) -> User {
        let mut user = User::new(&format!("{}@example.test", crate::util::get_uuid()), None);
        user.create(conn).await.unwrap();
        user
    }

    /// A destination of an organization's own.
    async fn of_organization(conn: &DbConn) -> EventDestination {
        let org = Organization::new("Contoso".to_owned(), "billing@example.test", None, None);
        org.save(conn).await.unwrap();
        let d = EventDestination::new(Some(org.uuid), None, "SIEM".into(), Kind::Webhook, owner(conn).await.uuid);
        assert_eq!(d.insert_capped(MAX_DESTINATIONS, conn).await.unwrap(), Added::Yes);
        d
    }

    /// An MSP's feed, which gets every client's events.
    async fn of_msp(conn: &DbConn) -> EventDestination {
        let msp = Msp::new("Northwind IT".to_owned());
        msp.insert(conn).await.unwrap();
        let d = EventDestination::new(None, Some(msp.uuid), "SOC".into(), Kind::Syslog, owner(conn).await.uuid);
        assert_eq!(d.insert_capped(MAX_DESTINATIONS, conn).await.unwrap(), Added::Yes);
        d
    }

    /// Queues event `id` with a priority, from a client, in a queue of CAP.
    /// The ids sort in the order they're queued.
    async fn queue(d: &EventDestination, id: &str, priority: i32, client: &str, conn: &DbConn) {
        queue_from(d, id, priority, Some(client), conn).await;
    }

    /// The same, from a client or (None) the MSP's own activity log.
    async fn queue_from(d: &EventDestination, id: &str, priority: i32, source: Option<&str>, conn: &DbConn) {
        let event = Queued {
            event_uuid: id,
            payload: json!({ "id": id }).to_string(),
            priority,
            merge_key: None,
            source: source.map(str::to_owned),
        };
        EventDelivery::enqueue_within(d, event, CAP, conn).await.unwrap();
    }

    /// What waits, in the order it was queued, and the destination's running
    /// count of it, which must be the real count.
    async fn waiting(d: &EventDestination, conn: &DbConn) -> Vec<String> {
        let uuid = d.uuid.clone();
        let ids: Vec<String> = conn
            .run(move |conn| {
                event_deliveries::table
                    .filter(event_deliveries::destination_uuid.eq(uuid))
                    .select(event_deliveries::event_uuid)
                    .order(event_deliveries::event_uuid.asc())
                    .load(conn)
                    .unwrap()
            })
            .await;
        let now = EventDestination::find(&d.uuid, conn).await.unwrap();
        assert_eq!(i64::from(now.queued), EventDelivery::count(&d.uuid, conn).await, "the running count");
        assert_eq!(usize::try_from(now.queued).unwrap(), ids.len());
        ids
    }

    async fn dropped(d: &EventDestination, conn: &DbConn) -> i32 {
        EventDestination::find(&d.uuid, conn).await.unwrap().dropped
    }

    /// DESIGN.md, "A bounded queue": past the cap, low severity goes first,
    /// then medium, then high, oldest first, and each is counted. Kept events
    /// (changes to who can do what) are never dropped for that: they can fill
    /// the queue to twice the cap, and only past that do the oldest go.
    #[rocket::async_test]
    async fn a_full_queue_drops_the_least_important_oldest_first_and_kept_events_last() {
        let conn = DbPool::for_test().await;
        let d = of_organization(&conn).await;
        let org = d.org_uuid.clone().unwrap().to_string();

        queue(&d, "e01", LOW, &org, &conn).await;
        queue(&d, "e02", MEDIUM, &org, &conn).await;
        queue(&d, "e03", HIGH, &org, &conn).await;
        queue(&d, "e04", KEPT, &org, &conn).await;
        assert_eq!(waiting(&d, &conn).await, ["e01", "e02", "e03", "e04"]);
        assert_eq!(dropped(&d, &conn).await, 0);

        // One past the cap: the oldest low goes.
        queue(&d, "e05", LOW, &org, &conn).await;
        assert_eq!(waiting(&d, &conn).await, ["e02", "e03", "e04", "e05"]);
        // Low before medium, even a newer low.
        queue(&d, "e06", MEDIUM, &org, &conn).await;
        assert_eq!(waiting(&d, &conn).await, ["e02", "e03", "e04", "e06"]);
        // Medium before high, the oldest first.
        queue(&d, "e07", HIGH, &org, &conn).await;
        assert_eq!(waiting(&d, &conn).await, ["e03", "e04", "e06", "e07"]);
        // A new event that's the least important goes itself.
        queue(&d, "e08", LOW, &org, &conn).await;
        assert_eq!(waiting(&d, &conn).await, ["e03", "e04", "e06", "e07"]);
        assert_eq!(dropped(&d, &conn).await, 4);

        // Kept events push out the rest: medium, then high, oldest first.
        queue(&d, "e09", KEPT, &org, &conn).await;
        assert_eq!(waiting(&d, &conn).await, ["e03", "e04", "e07", "e09"]);
        queue(&d, "e10", KEPT, &org, &conn).await;
        assert_eq!(waiting(&d, &conn).await, ["e04", "e07", "e09", "e10"]);
        queue(&d, "e11", KEPT, &org, &conn).await;
        assert_eq!(waiting(&d, &conn).await, ["e04", "e09", "e10", "e11"]);
        assert_eq!(dropped(&d, &conn).await, 7);

        // With only kept events waiting, the queue grows to twice the cap...
        for id in ["e12", "e13", "e14", "e15"] {
            queue(&d, id, KEPT, &org, &conn).await;
        }
        assert_eq!(waiting(&d, &conn).await, ["e04", "e09", "e10", "e11", "e12", "e13", "e14", "e15"]);
        assert_eq!(dropped(&d, &conn).await, 7);
        // ...and past that, the oldest kept event goes.
        queue(&d, "e16", KEPT, &org, &conn).await;
        assert_eq!(waiting(&d, &conn).await, ["e09", "e10", "e11", "e12", "e13", "e14", "e15", "e16"]);
        assert_eq!(dropped(&d, &conn).await, 8);
        // Anything else that comes now goes at once.
        queue(&d, "e17", HIGH, &org, &conn).await;
        assert_eq!(waiting(&d, &conn).await, ["e09", "e10", "e11", "e12", "e13", "e14", "e15", "e16"]);
        assert_eq!(dropped(&d, &conn).await, 9);
    }

    /// In an MSP's feed, the client with the most events that could go loses
    /// first, its least important and oldest, even when another client's
    /// event is older or less important: one client's member can't crowd out
    /// the others. A busy client's kept events stay.
    #[rocket::async_test]
    async fn in_an_msps_feed_the_client_with_the_most_waiting_loses_first() {
        let conn = DbPool::for_test().await;
        let d = of_msp(&conn).await;

        queue(&d, "e01", LOW, "client-b", &conn).await;
        queue(&d, "e02", KEPT, "client-a", &conn).await;
        queue(&d, "e03", MEDIUM, "client-a", &conn).await;
        queue(&d, "e04", MEDIUM, "client-a", &conn).await;
        assert_eq!(waiting(&d, &conn).await, ["e01", "e02", "e03", "e04"]);

        // Client A has three that could go and B one: A's oldest medium goes,
        // not B's older low.
        queue(&d, "e05", HIGH, "client-a", &conn).await;
        assert_eq!(waiting(&d, &conn).await, ["e01", "e02", "e04", "e05"]);
        // Still A: its new low goes.
        queue(&d, "e06", LOW, "client-a", &conn).await;
        assert_eq!(waiting(&d, &conn).await, ["e01", "e02", "e04", "e05"]);
        // A has two, B and C one each: A's medium goes.
        queue(&d, "e07", MEDIUM, "client-c", &conn).await;
        assert_eq!(waiting(&d, &conn).await, ["e01", "e02", "e05", "e07"]);
        // Now B has the most: its low goes, and A's high and kept stay.
        queue(&d, "e08", HIGH, "client-b", &conn).await;
        assert_eq!(waiting(&d, &conn).await, ["e02", "e05", "e07", "e08"]);
        assert_eq!(dropped(&d, &conn).await, 4);
    }

    /// Clients tied for the most waiting lose together: of all their events,
    /// the least important goes, then the oldest, then by id. Never one
    /// client by the order the database happens to group them in, which
    /// differs between SQLite and PostgreSQL, so the same events go on both.
    /// The client that loses is B at one step (not the first by name) and A
    /// at another (not the last), so no fixed order of clients passes.
    #[rocket::async_test]
    async fn in_an_msps_feed_clients_tied_for_the_most_lose_their_least_important_oldest_first() {
        let conn = DbPool::for_test().await;
        let d = of_msp(&conn).await;

        queue(&d, "e01", HIGH, "client-a", &conn).await;
        queue(&d, "e02", LOW, "client-b", &conn).await;
        queue(&d, "e03", MEDIUM, "client-a", &conn).await;
        queue(&d, "e04", MEDIUM, "client-b", &conn).await;
        assert_eq!(waiting(&d, &conn).await, ["e01", "e02", "e03", "e04"]);

        // A and B have two each, C one: B's low is the least important of
        // theirs, so it goes.
        queue(&d, "e05", HIGH, "client-c", &conn).await;
        assert_eq!(waiting(&d, &conn).await, ["e01", "e03", "e04", "e05"]);
        // A and B tied again: B's new low goes itself.
        queue(&d, "e06", LOW, "client-b", &conn).await;
        assert_eq!(waiting(&d, &conn).await, ["e01", "e03", "e04", "e05"]);
        // A and C tied: of their mediums, A's is older, so it goes.
        queue(&d, "e07", MEDIUM, "client-c", &conn).await;
        assert_eq!(waiting(&d, &conn).await, ["e01", "e04", "e05", "e07"]);
        // A and C tied: C's medium goes before anyone's high.
        queue(&d, "e08", HIGH, "client-a", &conn).await;
        assert_eq!(waiting(&d, &conn).await, ["e01", "e04", "e05", "e08"]);
        assert_eq!(dropped(&d, &conn).await, 4);
    }

    /// In an MSP's feed, the MSP's own activity log counts as one more
    /// client: when it has the most waiting, its own least important go,
    /// not another client's, even an older or less important one.
    #[rocket::async_test]
    async fn in_an_msps_feed_its_own_entries_count_as_one_more_client() {
        let conn = DbPool::for_test().await;
        let d = of_msp(&conn).await;

        queue(&d, "e01", LOW, "client-a", &conn).await;
        queue_from(&d, "e02", MEDIUM, None, &conn).await;
        queue_from(&d, "e03", MEDIUM, None, &conn).await;
        queue(&d, "e04", HIGH, "client-a", &conn).await;
        assert_eq!(waiting(&d, &conn).await, ["e01", "e02", "e03", "e04"]);

        // The MSP's own have three, A two: the MSP's oldest medium goes, not
        // A's older low.
        queue_from(&d, "e05", HIGH, None, &conn).await;
        assert_eq!(waiting(&d, &conn).await, ["e01", "e03", "e04", "e05"]);
        // Tied, two each: A's low goes before the MSP's medium.
        queue(&d, "e06", HIGH, "client-b", &conn).await;
        assert_eq!(waiting(&d, &conn).await, ["e03", "e04", "e05", "e06"]);
        assert_eq!(dropped(&d, &conn).await, 2);
    }

    /// Queued times are whole microseconds, as PostgreSQL keeps them, so
    /// "oldest first" orders events the same on SQLite (which would keep a
    /// Linux clock's nanoseconds) and PostgreSQL.
    #[rocket::async_test]
    async fn queued_times_are_whole_microseconds() {
        let conn = DbPool::for_test().await;
        let d = of_organization(&conn).await;
        let org = d.org_uuid.clone().unwrap().to_string();
        for id in ["e01", "e02", "e03"] {
            queue(&d, id, LOW, &org, &conn).await;
        }
        let uuid = d.uuid.clone();
        let times: Vec<NaiveDateTime> = conn
            .run(move |conn| {
                event_deliveries::table
                    .filter(event_deliveries::destination_uuid.eq(uuid))
                    .select(event_deliveries::created_at)
                    .load(conn)
                    .unwrap()
            })
            .await;
        assert_eq!(times.len(), 3);
        for t in times {
            assert_eq!(t.and_utc().timestamp_subsec_nanos() % 1_000, 0, "{t}");
        }
    }

    /// Two servers on one database: a look for work leaves out what the other
    /// server is sending to, so its turns go to destinations it can take.
    /// What the other server lets go of is there again, and so is what it
    /// held when it died, once the lease runs out.
    #[rocket::async_test]
    async fn a_look_for_work_leaves_out_what_another_server_is_sending_to() {
        async fn due(conn: &DbConn) -> Vec<String> {
            let mut due: Vec<String> =
                EventDestination::due(500, conn).await.into_iter().map(|(uuid, _, _)| uuid).collect();
            due.sort();
            due
        }
        let lease = TimeDelta::seconds(120);
        let conn = DbPool::for_test().await;
        let mut all = Vec::new();
        for _ in 0..3 {
            let d = of_organization(&conn).await;
            let org = d.org_uuid.clone().unwrap().to_string();
            queue(&d, "e01", LOW, &org, &conn).await;
            all.push(d.uuid);
        }
        all.sort();
        assert_eq!(due(&conn).await, all);

        // The other server sends to the first two: only the third is left.
        let first = EventDestination::claim(&all[0], lease, &conn).await.expect("free");
        let second = EventDestination::claim(&all[1], lease, &conn).await.expect("free");
        assert_eq!(due(&conn).await, all[2..]);

        // It lets go of the first.
        EventDestination::release(&all[0], first, &conn).await;
        assert_eq!(due(&conn).await, [all[0].clone(), all[2].clone()]);

        // It died while it held the second, whose lease ran out.
        EventDestination::release(&all[1], second, &conn).await;
        EventDestination::claim(&all[1], TimeDelta::seconds(-1), &conn).await.expect("free");
        assert_eq!(due(&conn).await, all);
    }

    /// Two servers on one database each run a worker. When several reach for
    /// one destination at once, each on its own connection, exactly one gets
    /// it. Nobody else gets it until that one lets go or its lease runs out
    /// (as when its server stopped mid-turn), and only the holder can let go.
    #[rocket::async_test]
    async fn one_worker_at_a_time_holds_a_destination() {
        const AT_ONCE: u32 = 8;
        let lease = TimeDelta::seconds(120);
        let pool = Arc::new(DbPool::for_test_pool_of(AT_ONCE));
        let conn = pool.get().await.unwrap();
        let d = of_organization(&conn).await;
        drop(conn);

        let start = Arc::new(tokio::sync::Barrier::new(AT_ONCE as usize));
        let mut tasks = Vec::new();
        for _ in 0..AT_ONCE {
            let (pool, start, id) = (Arc::clone(&pool), Arc::clone(&start), d.uuid.clone());
            tasks.push(tokio::spawn(async move {
                let conn = pool.get().await.unwrap();
                start.wait().await;
                EventDestination::claim(&id, lease, &conn).await
            }));
        }
        let mut held = Vec::new();
        for task in tasks {
            held.extend(task.await.unwrap());
        }
        assert_eq!(held.len(), 1, "{held:?}");
        let first = held[0];

        let conn = pool.get().await.unwrap();
        assert!(EventDestination::claim(&d.uuid, lease, &conn).await.is_none());
        // Someone else's lease doesn't let it go.
        EventDestination::release(&d.uuid, first - TimeDelta::seconds(1), &conn).await;
        assert!(EventDestination::claim(&d.uuid, lease, &conn).await.is_none());
        // Its holder does.
        EventDestination::release(&d.uuid, first, &conn).await;
        let second = EventDestination::claim(&d.uuid, lease, &conn).await.expect("free once let go");
        EventDestination::release(&d.uuid, second, &conn).await;

        // A holder that never let go (its server stopped mid-turn), whose
        // lease ran out a second ago: another takes it, and the old holder
        // letting go late doesn't free it.
        let ran_out = chrono::DateTime::from_timestamp(Utc::now().timestamp() - 1, 0).expect("a time").naive_utc();
        let id = d.uuid.clone();
        conn.run(move |conn| {
            diesel::update(event_destinations::table.filter(event_destinations::uuid.eq(id)))
                .set(event_destinations::lease_until.eq(Some(ran_out)))
                .execute(conn)
                .unwrap()
        })
        .await;
        let third = EventDestination::claim(&d.uuid, lease, &conn).await.expect("free once the lease ran out");
        EventDestination::release(&d.uuid, ran_out, &conn).await;
        assert!(EventDestination::claim(&d.uuid, lease, &conn).await.is_none());
        EventDestination::release(&d.uuid, third, &conn).await;
        assert!(EventDestination::claim(&d.uuid, lease, &conn).await.is_some());
    }
}
