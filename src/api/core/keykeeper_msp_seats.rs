// Keykeeper: seats by client, for MSPs that bill each client for its own.
// PassBundle bills an MSP for one pool of seats across all its clients; this
// gives the MSP the per-client breakdown. A seat is a member of a client who
// has joined (accepted or confirmed), isn't revoked, and isn't one of the
// MSP's staff: neither a membership the MSP made nor anyone on its staff now.
// Someone in two clients counts in each.
//
// The server records each client's seats once a day (the MSP_SEATS_SCHEDULE
// job; a reading counts for the UTC day it's taken on, and a later reading
// the same day replaces it), and counts today's live, as a reading taken now.
// Seats are billed by the day: a seat counts for each day it's there at that
// day's reading. For a month (in UTC), each client gets its seat-days (its
// seats on each day, added up), its prorated seats (seat-days divided by the
// days in the month, to two decimals), and its peak (most seats on any day),
// for reference. This month counts through today, as it is now. MSP admins
// only; everyone else gets "not found", never 403, which would sign the web
// vault out. See DESIGN.md, "Seats by client".
//
// The same arithmetic, on the same readings, is what a month's invoice is
// worked out from (`month_to_invoice`, for the month job in
// `src/keykeeper_billing/invoices.rs`), so an MSP's invoice and the report it
// bills its own clients from can't disagree. Where plans are enforced and a
// payment provider is set, the daily job also reads each organization with a
// Business plan of its own (`org_seats`), by the same rule for what a seat is.
//
// Each reading also records whether the client was marked as the MSP's own
// company then. From those, and nothing else, a month works out whether the
// own company's seats are free (`Summary::own_company`, `OwnCompanyTerms`),
// for the invoice and the report alike, so marking a client later never
// changes a past month. Only where plans are enforced and
// MSP_OWN_COMPANY_SEATS isn't 0; elsewhere the report and its CSV don't
// mention it. See DESIGN.md, "An MSP's own company".
//
// Each reading also records whether the plan that pays for the seats (the
// MSP's pool, or an organization's own) was in effect then: in a trial, paid,
// or in grace while a failed payment is retried. A day it wasn't isn't billed
// (`Summary::billed`), so an invoice never covers days the plan had ended,
// such as those between a trial that ended with no card and the card added
// later (DESIGN.md, "Plans and billing", "Learning who has paid"). The
// report still shows every seat-day.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fmt::Write as _,
};

use chrono::{Datelike, NaiveDate, NaiveDateTime, Utc};
use rocket::{
    Request, Route,
    http::{ContentType, Header, Status},
    response::{self, Responder},
    serde::json::Json,
};
use serde_json::Value;

use crate::{
    CONFIG,
    api::{ApiResult, EmptyResult},
    auth::Headers,
    db::{
        DbConn, DbPool,
        models::{
            ClientSeats, MembershipId, MspId, MspMembership, MspOwnCompany, MspRole, OrgSeats, OrganizationId, Payers,
            Plan, PlanInvoice, PlanOwner, business_orgs_of_their_own,
            keykeeper_msp_seats::{self, all_msps, clients_now, joined_members, staff_users},
        },
    },
    error::Error,
};

use super::keykeeper_msp::staff_member;

pub fn routes() -> Vec<Route> {
    routes![seats]
}

/// A client's seats as they are now.
#[derive(Clone, Debug)]
struct Reading {
    org: OrganizationId,
    name: String,
    seats: i64,
    /// Whether it's marked as the MSP's own company now.
    own_company: bool,
    /// Whether the MSP's pool is in effect now.
    in_effect: bool,
    /// Whether it pays directly now, so the pool counts none of its seats
    /// (DESIGN.md, "Who pays for a client").
    pays_directly: bool,
}

/// Whether the plan that pays for `whose` seats (an MSP's pool, or an
/// organization's own plan) is in effect now: in a trial, paid, or in grace
/// while a failed payment is retried. Where plans aren't enforced, always. A
/// database error is an error, never a guess.
async fn in_effect_now(whose: &PlanOwner, conn: &DbConn) -> ApiResult<bool> {
    if !CONFIG.plans_enforced() {
        return Ok(true);
    }
    let row = Plan::find(whose, conn).await?;
    Ok(in_effect_at(row.as_ref(), Utc::now().naive_utc(), CONFIG.plan_grace_days()))
}

/// Whether a plan's own row is in effect at `at`. No row is in effect: a pool
/// or an organization with none gets a trial the moment the plans' one
/// function finds it ("The trial clock").
fn in_effect_at(row: Option<&Plan>, at: NaiveDateTime, grace_days: i64) -> bool {
    row.is_none_or(|row| row.state_at(at, grace_days).in_effect())
}

/// Each of the MSP's clients now, as `payers` has them, with its seats: none
/// for a client that pays directly, whose seats are its own and never the
/// pool's. A database error is an error, never a count of none.
async fn read_now(msp_id: &MspId, payers: &Payers, conn: &DbConn) -> ApiResult<Vec<Reading>> {
    let staff = staff_users(msp_id, conn).await?;
    let ours: HashSet<MembershipId> =
        MspMembership::try_find_by_msp(msp_id, conn).await?.into_iter().map(|m| m.membership_uuid).collect();
    let own_company = MspOwnCompany::find(msp_id, conn).await?;
    let in_effect = in_effect_now(&PlanOwner::Msp(msp_id.clone()), conn).await?;
    let mut readings = Vec::new();
    for (org, name, pays_directly) in clients_now(msp_id, payers, conn).await? {
        let seats = if pays_directly {
            0
        } else {
            let joined = joined_members(&org, conn).await?;
            joined.iter().filter(|(member, user)| !ours.contains(member) && !staff.contains(user)).count()
        };
        readings.push(Reading {
            own_company: own_company.as_ref() == Some(&org),
            org,
            name,
            seats: i64::try_from(seats).unwrap_or(i64::MAX),
            in_effect,
            pays_directly,
        });
    }
    Ok(readings)
}

/// An organization's seats as its own: its members who joined, without the
/// people of an MSP whose client it is, which only a client that pays
/// directly is while it's read as its own (DESIGN.md, "Who pays for a
/// client"). A database error is an error, never a count of none.
async fn own_seats(org: &OrganizationId, conn: &DbConn) -> ApiResult<usize> {
    let joined = joined_members(org, conn).await?;
    let Some(client) = crate::db::models::MspClient::find_by_org(org, conn).await else {
        return Ok(joined.len());
    };
    let staff = staff_users(&client.msp_uuid, conn).await?;
    let ours: HashSet<MembershipId> =
        MspMembership::try_find_by_msp(&client.msp_uuid, conn).await?.into_iter().map(|m| m.membership_uuid).collect();
    Ok(joined.iter().filter(|(member, user)| !ours.contains(member) && !staff.contains(user)).count())
}

/// A day as the table keeps it.
pub(crate) fn day_text(day: NaiveDate) -> String {
    day.format("%Y-%m-%d").to_string()
}

/// A month as the API names it.
pub(crate) fn month_text(first: NaiveDate) -> String {
    first.format("%Y-%m").to_string()
}

pub(crate) fn first_of_month(day: NaiveDate) -> NaiveDate {
    day.with_day(1).unwrap_or(day)
}

pub(crate) fn next_month(first: NaiveDate) -> NaiveDate {
    let (year, month) = if first.month() == 12 {
        (first.year() + 1, 1)
    } else {
        (first.year(), first.month() + 1)
    };
    NaiveDate::from_ymd_opt(year, month, 1).unwrap_or(first)
}

/// The month's last day.
fn last_of_month(first: NaiveDate) -> NaiveDate {
    next_month(first).pred_opt().unwrap_or(first)
}

/// 28 to 31: what a month's seat-days are divided by.
pub(crate) fn days_in_month(first: NaiveDate) -> i64 {
    (last_of_month(first) - first).num_days() + 1
}

/// `YYYY-MM`, and nothing else.
pub(crate) fn parse_month(text: &str) -> Option<NaiveDate> {
    let bytes = text.as_bytes();
    if bytes.len() != 7 || bytes[4] != b'-' || !bytes.iter().enumerate().all(|(i, b)| i == 4 || b.is_ascii_digit()) {
        return None;
    }
    NaiveDate::from_ymd_opt(text[..4].parse().ok()?, text[5..].parse().ok()?, 1)
}

/// Every client's seats for one MSP, for today, as `payers` has them.
async fn read_msp(msp_id: &MspId, day: &str, payers: &Payers, conn: &DbConn) -> ApiResult<Vec<ClientSeats>> {
    Ok(read_now(msp_id, payers, conn)
        .await?
        .into_iter()
        .map(|r| ClientSeats {
            msp_uuid: msp_id.clone(),
            org_uuid: r.org,
            day: day.to_owned(),
            seats: i32::try_from(r.seats).unwrap_or(i32::MAX),
            org_name: r.name,
            own_company: r.own_company,
            in_effect: r.in_effect,
        })
        .collect())
}

/// The seats of each organization with a Business plan of its own, for
/// today: its members who joined and aren't revoked, the rule for what a
/// seat is, and whether its plan is in effect. While an MSP's pool covers it
/// its seats are the MSP's, so its own reading is 0. A client that pays
/// directly has its own plan, and its MSP's people aren't its seats. Whose
/// seats they are is as `payers` has it, the same reading the pools' got.
async fn read_own_orgs(day: &str, payers: &Payers, conn: &DbConn) -> ApiResult<Vec<OrgSeats>> {
    let mut rows = Vec::new();
    for (org, client) in business_orgs_of_their_own(payers, conn).await? {
        let (seats, in_effect) = if client {
            (0, true)
        } else {
            (own_seats(&org, conn).await?, in_effect_now(&PlanOwner::Organization(org.clone()), conn).await?)
        };
        rows.push(OrgSeats {
            org_uuid: org,
            day: day.to_owned(),
            seats: i32::try_from(seats).unwrap_or(i32::MAX),
            in_effect,
        });
    }
    Ok(rows)
}

/// Keykeeper: reads the day's seats, every MSP's clients and, with
/// `own_too`, each organization billed on its own, all as `payers` has them,
/// and records them together (`record_day`), so each organization's
/// readings of the day are replaced on every side at once, and an MSP whose
/// pool counted a client earlier that month that another pays for now gets
/// a reading of 0 for it. A reading that fails records nothing that run: a
/// day with no reading counts as one the server was down (DESIGN.md, "Seats
/// by client"), where half a day's readings could count a client on both
/// sides.
async fn record_day(day: &str, payers: &Payers, own_too: bool, conn: &DbConn) -> EmptyResult {
    let mut pool = Vec::new();
    for msp_id in all_msps(conn).await? {
        match read_msp(&msp_id, day, payers, conn).await {
            Ok(rows) => pool.extend(rows),
            Err(e) => {
                error!("Couldn't read the seats of MSP {msp_id}'s clients: {e:?}");
                return Err(e);
            }
        }
    }
    let own = if own_too {
        read_own_orgs(day, payers, conn).await?
    } else {
        Vec::new()
    };
    keykeeper_msp_seats::record_day(pool, own, conn).await
}

/// The daily job: records each MSP client's seats for today (UTC), and,
/// where plans are enforced and a payment provider is set, each organization
/// billed on its own. Who pays for each client is read once, first, and both
/// come from that one reading (`Payers`), so a client whose payer changes
/// while the job runs is counted by exactly one side; and both are written
/// in one transaction, replacing each organization's earlier readings of the
/// day on every side, so the job run again that day, after a move to another
/// MSP or a run that stopped partway, still counts its seats once. Two runs
/// at once go one at a time.
pub async fn record_client_seats_job(pool: DbPool) {
    debug!("Recording MSP clients' seats");
    let Ok(conn) = pool.get().await else {
        error!("Failed to get DB connection while recording MSP clients' seats");
        return;
    };
    let day = day_text(Utc::now().date_naive());
    let payers = match Payers::now(&conn).await {
        Ok(payers) => payers,
        Err(e) => {
            error!("Couldn't record MSP clients' seats: {e:?}");
            return;
        }
    };
    let own_too = crate::keykeeper_billing::billing().is_some();
    if let Err(e) = record_day(&day, &payers, own_too, &conn).await {
        error!("Couldn't record the day's seats: {e:?}");
    }
}

/// One client's line for a month.
#[derive(Debug, PartialEq, Eq)]
struct Line {
    id: OrganizationId,
    name: String,
    /// Whether it's a client now.
    current: bool,
    /// Its seats on each day the month counts, added up: what it's billed on.
    seat_days: i64,
    /// Its most seats on any day, for reference.
    most: i64,
    /// This month only, and only for a client now.
    today: Option<i64>,
    /// Its seats as each day of the month counts them, from the first
    /// through the last day counted: what `seat_days` adds up.
    by_day: Vec<i64>,
    /// The days it has a reading on (today's is as it is now, this month).
    read_on: BTreeSet<String>,
    /// Those on which it was marked as the MSP's own company.
    marked_on: BTreeSet<String>,
}

impl Line {
    /// Its seat-days on the days that are billed: after the month's first
    /// `free_days`, and only those `billed` says the plan was in effect on.
    fn billed_seat_days(&self, free_days: i64, billed: &[bool]) -> i64 {
        self.by_day
            .iter()
            .zip(billed)
            .skip(usize::try_from(free_days).unwrap_or(usize::MAX))
            .filter(|(_, billed)| **billed)
            .map(|(seats, _)| seats)
            .sum()
    }
}

/// A month's seats, by client.
#[derive(Debug, PartialEq, Eq)]
struct Summary {
    /// 28 to 31: what seat-days are divided by, even while the month runs.
    days_in_month: i64,
    /// The last day counted: today in this month, the month's last day before.
    through: NaiveDate,
    lines: Vec<Line>,
    /// The days any client has a reading on, in order.
    read: Vec<String>,
    /// For each day from the first through `through`, as `Line::by_day`:
    /// whether the plan was in effect then, so the day can be billed. A day
    /// is, unless a reading of it said the plan wasn't in effect; a day with
    /// no reading is only if the readings either side of it are.
    billed: Vec<bool>,
}

impl Summary {
    /// The client the month counts for as the MSP's own company: the only one
    /// marked on any day with a reading, and there and marked on every one.
    /// In the month the MSP was made (`new_msp`), on every one from the
    /// client's first. So for a month in which the mark was made, replaced,
    /// or cleared partway through, or its client left, there's none.
    fn own_company(&self, new_msp: bool) -> Option<&Line> {
        let mut marked = self.lines.iter().filter(|line| !line.marked_on.is_empty());
        let only = marked.next()?;
        if marked.next().is_some() {
            return None;
        }
        Self::marked_throughout(only, &self.read, new_msp).then_some(only)
    }

    /// Whether `line` is there and marked on every one of `days`; with
    /// `new_msp`, on every one from its first reading.
    fn marked_throughout(line: &Line, days: &[String], new_msp: bool) -> bool {
        days.iter().skip_while(|day| new_msp && !line.read_on.contains(*day)).all(|day| line.marked_on.contains(day))
    }

    /// This month (`through` is today): whether it can still count for
    /// `line`'s client if it's the one marked now and stays marked. A mark
    /// another client has now would be replaced, so only one it had on an
    /// earlier day stands in the way, or one that a client that has since
    /// left had at a reading today.
    fn counts_if_marked(&self, line: &Line, new_msp: bool) -> bool {
        let today = day_text(self.through);
        let no_other = self
            .lines
            .iter()
            .filter(|other| other.id != line.id)
            .all(|other| other.marked_on.iter().all(|day| other.current && *day == today));
        let before: Vec<String> = self.read.iter().filter(|day| **day < today).cloned().collect();
        no_other && Self::marked_throughout(line, &before, new_msp)
    }

    /// Billed seat-days after the first `free_days`, on the days the plan
    /// was in effect: those of `company`, and everyone else's.
    fn split(&self, company: Option<&OrganizationId>, free_days: i64) -> (i64, i64) {
        let (mut own, mut others) = (0, 0);
        for line in &self.lines {
            if Some(&line.id) == company {
                own += line.billed_seat_days(free_days, &self.billed);
            } else {
                others += line.billed_seat_days(free_days, &self.billed);
            }
        }
        (own, others)
    }

    /// How many days after the first `free_days` aren't billed because the
    /// plan had ended then.
    fn ended_days(&self, free_days: i64) -> i64 {
        let ended = self
            .billed
            .iter()
            .skip(usize::try_from(free_days).unwrap_or(usize::MAX))
            .filter(|billed| !**billed)
            .count();
        i64::try_from(ended).unwrap_or(i64::MAX)
    }

    fn seat_days(&self) -> i64 {
        self.lines.iter().map(|l| l.seat_days).sum()
    }

    fn most(&self) -> i64 {
        self.lines.iter().map(|l| l.most).sum()
    }

    fn today(&self) -> Option<i64> {
        let mut todays = self.lines.iter().filter_map(|l| l.today).peekable();
        todays.peek()?;
        Some(todays.sum())
    }

    /// Prorated seats in hundredths: seat-days over the days in the month.
    fn prorated(&self, seat_days: i64) -> i64 {
        hundredths(seat_days, self.days_in_month)
    }
}

/// `sum / days` in hundredths, rounded half up: to two decimals.
pub(crate) fn hundredths(sum: i64, days: i64) -> i64 {
    if days <= 0 {
        0
    } else {
        (200 * sum + days) / (2 * days)
    }
}

/// `10.37` for 1037 hundredths.
fn hundredths_text(hundredths: i64) -> String {
    format!("{}.{:02}", hundredths / 100, hundredths % 100)
}

pub(crate) fn hundredths_value(hundredths: i64) -> Value {
    // The nearest double to two decimals, which JSON writes as those two
    // decimals, for any count of seats a client has.
    #[expect(clippy::cast_precision_loss, reason = "hundredths of seat-days stay far below 2^53")]
    let value = hundredths as f64 / 100.0;
    json!(value)
}

/// One client's seats on one day, as the report counts them: a reading of
/// the server's (`msp_client_seats`, or an organization's own, `org_seats`),
/// with the client's name that day.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DayReading {
    pub org: OrganizationId,
    pub day: String,
    pub seats: i64,
    pub name: String,
    /// Whether it was marked as its MSP's own company then.
    pub own_company: bool,
    /// Whether the plan that pays for its seats was in effect then.
    pub in_effect: bool,
}

impl From<&ClientSeats> for DayReading {
    fn from(row: &ClientSeats) -> Self {
        Self {
            org: row.org_uuid.clone(),
            day: row.day.clone(),
            seats: i64::from(row.seats),
            name: row.org_name.clone(),
            own_company: row.own_company,
            in_effect: row.in_effect,
        }
    }
}

impl From<&OrgSeats> for DayReading {
    fn from(row: &OrgSeats) -> Self {
        Self {
            org: row.org_uuid.clone(),
            day: row.day.clone(),
            seats: i64::from(row.seats),
            name: String::new(),
            own_company: false,
            in_effect: row.in_effect,
        }
    }
}

/// Where a day's seats come from.
enum Source {
    /// The day's reading: a client without one wasn't a client that day.
    Reading(String),
    /// No reading that day (the server was down at that time): each client
    /// counts the lower of its readings on the closest days either side.
    Between(String, String),
    /// No reading that day, and none before or after it that month.
    Nothing,
}

/// A month's lines from what the server recorded for the MSP (`rows`) and
/// its clients now (`now`). `today` is today's date when the month is this
/// month: a client now then counts today as it is now, in place of a reading
/// already taken today, while one that left since keeps that reading, and
/// the month counts through today.
fn summarize(first: NaiveDate, rows: &[DayReading], now: &[Reading], today: Option<NaiveDate>) -> Summary {
    struct Client {
        id: OrganizationId,
        name: String,
        name_day: String,
        days: BTreeMap<String, i64>,
        marked_on: BTreeSet<String>,
    }
    let through = today.unwrap_or_else(|| last_of_month(first));
    let (first_text, through_text) = (day_text(first), day_text(through));
    let today_text = today.map(day_text);
    // By the organization's id.
    let mut clients: BTreeMap<String, Client> = BTreeMap::new();
    // The days with a reading. The job reads every client of an MSP at once,
    // so a day with none was missed, or had no clients. Only a client with
    // readings on both sides counts on it. One that another MSP's pool, or
    // its own plan, paid for on a day has a reading of 0 here that day (the
    // job's `record_day` writes it), so a day it was away isn't one with no
    // reading, even when it was the MSP's only client.
    let mut read: BTreeSet<String> = BTreeSet::new();
    // The days a reading said the plan wasn't in effect.
    let mut ended: BTreeSet<String> = BTreeSet::new();
    for row in rows.iter().filter(|r| r.day >= first_text && r.day <= through_text) {
        read.insert(row.day.clone());
        if !row.in_effect {
            ended.insert(row.day.clone());
        }
        let client = clients.entry(row.org.to_string()).or_insert_with(|| Client {
            id: row.org.clone(),
            name: row.name.clone(),
            name_day: row.day.clone(),
            days: BTreeMap::new(),
            marked_on: BTreeSet::new(),
        });
        if row.day >= client.name_day {
            client.name.clone_from(&row.name);
            client.name_day.clone_from(&row.day);
        }
        client.days.insert(row.day.clone(), row.seats);
        if row.own_company {
            client.marked_on.insert(row.day.clone());
        }
    }
    if let Some(today) = &today_text {
        read.insert(today.clone());
        for reading in now {
            if !reading.in_effect {
                ended.insert(today.clone());
            }
            let client = clients.entry(reading.org.to_string()).or_insert_with(|| Client {
                id: reading.org.clone(),
                name: reading.name.clone(),
                name_day: today.clone(),
                days: BTreeMap::new(),
                marked_on: BTreeSet::new(),
            });
            client.name.clone_from(&reading.name);
            client.name_day.clone_from(today);
            client.days.insert(today.clone(), reading.seats);
            // As its mark is now, too, in place of one read earlier today.
            if reading.own_company {
                client.marked_on.insert(today.clone());
            } else {
                client.marked_on.remove(today);
            }
        }
    }
    let sources: Vec<Source> = first
        .iter_days()
        .take_while(|day| *day <= through)
        .map(|day| {
            let day = day_text(day);
            if read.contains(&day) {
                return Source::Reading(day);
            }
            match (read.range(..day.clone()).next_back(), read.range(day..).next()) {
                (Some(before), Some(after)) => Source::Between(before.clone(), after.clone()),
                _ => Source::Nothing,
            }
        })
        .collect();
    let billed: Vec<bool> = sources
        .iter()
        .map(|source| match source {
            Source::Reading(day) => !ended.contains(day),
            Source::Between(before, after) => !ended.contains(before) && !ended.contains(after),
            Source::Nothing => true,
        })
        .collect();
    let current: HashSet<&OrganizationId> = now.iter().map(|r| &r.org).collect();
    let mut lines: Vec<Line> = clients
        .into_values()
        .map(|client| {
            let on = |day: &String| client.days.get(day).copied().unwrap_or(0);
            let by_day: Vec<i64> = sources
                .iter()
                .map(|source| match source {
                    Source::Reading(day) => on(day),
                    Source::Between(before, after) => on(before).min(on(after)),
                    Source::Nothing => 0,
                })
                .collect();
            let is_current = current.contains(&client.id);
            Line {
                seat_days: by_day.iter().sum(),
                by_day,
                most: client.days.values().copied().max().unwrap_or(0),
                today: today_text.as_ref().filter(|_| is_current).and_then(|t| client.days.get(t).copied()),
                current: is_current,
                name: client.name,
                id: client.id,
                read_on: client.days.into_keys().collect(),
                marked_on: client.marked_on,
            }
        })
        .collect();
    lines.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()).then_with(|| (*a.id).cmp(&*b.id)));
    Summary {
        days_in_month: days_in_month(first),
        through,
        lines,
        read: read.into_iter().collect(),
        billed,
    }
}

/// The terms on which an MSP's own company's seats are free, where they are
/// at all (DESIGN.md, "An MSP's own company").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OwnCompanyTerms {
    /// The other clients' prorated seats it takes (MSP_OWN_COMPANY_SEATS).
    seats: i64,
    /// How many of those there are for each free one (MSP_OWN_COMPANY_RATIO).
    ratio: i64,
}

impl OwnCompanyTerms {
    /// None where plans aren't enforced or `seats` is 0, which turns this
    /// off. Neither is ever below 1 otherwise: a ratio of 0 would be no cap.
    pub fn new(enforced: bool, seats: i64, ratio: i64) -> Option<Self> {
        (enforced && seats > 0 && ratio > 0).then_some(Self {
            seats,
            ratio,
        })
    }

    pub fn from_config() -> Option<Self> {
        Self::new(CONFIG.plans_enforced(), CONFIG.msp_own_company_seats(), CONFIG.msp_own_company_ratio())
    }

    /// How many of the own company's `own` seat-days are free, beside its
    /// other clients' `others`, both on the days the bill counts: none unless
    /// the others come to enough, and then one for every `ratio` of theirs at
    /// most, to a whole seat-day. Never more than `own`.
    fn free_seat_days(self, own: i64, others: i64, days_in_month: i64) -> i64 {
        if others < self.seats.saturating_mul(days_in_month) {
            0
        } else {
            own.min(others / self.ratio)
        }
    }
}

/// What working out an MSP's month needs to know about its own company.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OwnCompanyRule {
    pub terms: OwnCompanyTerms,
    /// The month is the one the MSP was made in.
    pub new_msp: bool,
}

impl OwnCompanyRule {
    /// For an MSP made at `made_at`, for the month that starts on `first`.
    pub fn new(terms: OwnCompanyTerms, made_at: NaiveDateTime, first: NaiveDate) -> Self {
        Self {
            terms,
            new_msp: first_of_month(made_at.date()) == first,
        }
    }
}

/// What a month's invoice is worked out from, for a plan billed by the day.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct InvoiceFigures {
    /// 28 to 31: what the seat-days are divided by, whatever was free.
    pub days_in_month: i64,
    /// The seat-days that are billed: those of the days that are, without
    /// the MSP's own company's free ones.
    pub seat_days: i64,
    /// The days that aren't: those that start before `free_until`.
    pub free_days: i64,
    /// The days after those that aren't billed either, because the plan had
    /// ended then.
    pub ended_days: i64,
    /// Prorated seats in hundredths: `seat_days` over `days_in_month`,
    /// rounded half up.
    pub prorated: i64,
    /// The MSP's own company's seat-days that are free, on the days that are
    /// billed. 0 unless the month counts for it.
    pub own_free_seat_days: i64,
    /// The whole pool's prorated seats in hundredths, the free ones too:
    /// what picks the price. Without free ones, the same as `prorated`.
    pub pool: i64,
}

/// The first day of `first`'s month that's billed: the first that starts at
/// or after `free_until`. Days that start before it are free, so a free
/// period that ends partway through a day leaves that day free.
fn first_billed_day(first: NaiveDate, free_until: Option<NaiveDateTime>) -> NaiveDate {
    let Some(free_until) = free_until else {
        return first;
    };
    let day = free_until.date();
    let from = if free_until == day.and_hms_opt(0, 0, 0).unwrap_or(free_until) {
        day
    } else {
        day.succ_opt().unwrap_or(day)
    };
    from.max(first)
}

/// How many of the days of `first`'s month aren't billed: those that start
/// before `free_until`.
fn free_days_in(first: NaiveDate, free_until: Option<NaiveDateTime>) -> i64 {
    (first_billed_day(first, free_until) - first).num_days().clamp(0, days_in_month(first))
}

/// A month that has ended, for an invoice: the same lines as the report for
/// the same readings (`summarize`), added up over the days that are billed,
/// and prorated over all of the month's days with the report's rounding. Days
/// that start before `free_until` aren't billed, and neither are days the
/// readings say the plan had ended, so a month that's partly free, or partly
/// ended, bills only its other days' seat-days, still divided by all of its
/// days. With `rule`, an MSP's own company's free seat-days aren't billed
/// either, but still count toward what picks the price. None for a month that
/// isn't `YYYY-MM`.
pub(crate) fn month_to_invoice(
    month: &str,
    readings: &[DayReading],
    free_until: Option<NaiveDateTime>,
    rule: Option<OwnCompanyRule>,
) -> Option<InvoiceFigures> {
    let first = parse_month(month)?;
    let summary = summarize(first, readings, &[], None);
    let days = summary.days_in_month;
    let free_days = free_days_in(first, free_until);
    let (_, whole_pool) = summary.split(None, free_days);
    let own_free_seat_days = rule.map_or(0, |rule| match summary.own_company(rule.new_msp) {
        Some(company) => {
            let (own, others) = summary.split(Some(&company.id), free_days);
            rule.terms.free_seat_days(own, others, days)
        }
        None => 0,
    });
    let seat_days = whole_pool - own_free_seat_days;
    Some(InvoiceFigures {
        days_in_month: days,
        seat_days,
        free_days,
        ended_days: summary.ended_days(free_days),
        prorated: hundredths(seat_days, days),
        own_free_seat_days,
        pool: hundredths(whole_pool, days),
    })
}

/// A month's report of the MSP's own company, where plans are enforced and
/// MSP_OWN_COMPANY_SEATS isn't 0. Seat-days here are those the bill counts.
#[derive(Debug, PartialEq, Eq)]
struct OwnCompanyReport {
    terms: OwnCompanyTerms,
    /// This month, the client marked now; in an earlier one, the client the
    /// month counts for.
    company: Option<OrganizationId>,
    /// Whether the month counts for it: so far, this month.
    counts: bool,
    /// Its seat-days, its free ones, and the other clients'.
    own: i64,
    free: i64,
    others: i64,
    /// This month only: what the others' come to at its end, if every day
    /// left has today's seats.
    others_expected: Option<i64>,
    /// How many of the month's first days aren't billed.
    free_days: i64,
    /// This month only: the clients the pool covers now that the month can
    /// still count for, if marked now.
    can_count: BTreeSet<String>,
}

impl OwnCompanyReport {
    /// From the same lines, the same terms, and the same free days as the
    /// month's invoice. An earlier month that has an invoice has that
    /// invoice's free days and free seats, whatever they'd be now.
    fn new(
        summary: &Summary,
        rule: OwnCompanyRule,
        free_until: Option<NaiveDateTime>,
        invoice: Option<&PlanInvoice>,
        this_month: bool,
    ) -> Self {
        let days = summary.days_in_month;
        let today = day_text(summary.through);
        let free_days = invoice
            .map_or_else(|| free_days_in(first_of_month(summary.through), free_until), |row| i64::from(row.free_days));
        let counted = summary.own_company(rule.new_msp).map(|line| line.id.clone());
        let company = if this_month {
            summary.lines.iter().find(|line| line.current && line.marked_on.contains(&today)).map(|l| l.id.clone())
        } else {
            counted.clone()
        };
        let counts = company.is_some() && company == counted;
        let (own, others) = summary.split(company.as_ref(), free_days);
        let free = match invoice {
            Some(row) => row.own_free_seat_days,
            None if counts => rule.terms.free_seat_days(own, others, days),
            None => 0,
        };
        let others_expected = this_month.then(|| {
            let billed_days_left = days - i64::from(summary.through.day()).max(free_days);
            let others_today: i64 =
                summary.lines.iter().filter(|line| Some(&line.id) != company.as_ref()).filter_map(|l| l.today).sum();
            others + others_today * billed_days_left
        });
        let can_count = summary
            .lines
            .iter()
            .filter(|line| this_month && line.current && summary.counts_if_marked(line, rule.new_msp))
            .map(|line| line.id.to_string())
            .collect();
        Self {
            terms: rule.terms,
            company,
            counts,
            own,
            free,
            others,
            others_expected,
            free_days,
            can_count,
        }
    }

    fn to_json(&self, summary: &Summary) -> Value {
        let seats = |seat_days| hundredths_value(summary.prorated(seat_days));
        let name = summary.lines.iter().find(|line| Some(&line.id) == self.company.as_ref()).map(|line| &line.name);
        json!({
            "id": self.company,
            "name": name,
            "counts": self.counts,
            "seatsNeeded": self.terms.seats,
            "ratio": self.terms.ratio,
            "freeDays": self.free_days,
            "otherSeats": seats(self.others),
            "otherSeatsExpected": self.others_expected.map(seats),
            "seats": seats(self.own),
            "freeSeats": seats(self.free),
        })
    }
}

/// A CSV field: quoted when it must be, and never read as a formula by a
/// spreadsheet (a client's own owners name it, so it could start with `=`).
fn csv_field(text: &str) -> String {
    let text = if text.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{text}")
    } else {
        text.to_owned()
    };
    if text.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", text.replace('"', "\"\""))
    } else {
        text
    }
}

/// The month as CSV, with a byte order mark so spreadsheets read names with
/// accents right. Each line has what its prorated seats come from (seat-days
/// and the days in the month) and the last day counted, so a file saved
/// partway through a month says so. Today's column is empty for earlier
/// months. With `own`, four more columns say which client is the MSP's own
/// company, its free seats, and, on the Total line, the other clients' seats
/// and how many it takes.
fn csv(month: &str, summary: &Summary, own: Option<&OwnCompanyReport>) -> String {
    let through = day_text(summary.through);
    let days = summary.days_in_month;
    let today = |t: Option<i64>| t.map(|n| n.to_string()).unwrap_or_default();
    let seats = |seat_days| hundredths_text(summary.prorated(seat_days));
    let mut out = String::from("\u{feff}Month,Through,Client,Seat-days,Days in month,Prorated seats,Peak,Today");
    if own.is_some() {
        out.push_str(",Own company,Free seats,Other clients' seats,Seats needed");
    }
    out.push_str("\r\n");
    for line in &summary.lines {
        let _ = write!(
            out,
            "{month},{through},{},{},{days},{},{},{}",
            csv_field(&line.name),
            line.seat_days,
            seats(line.seat_days),
            line.most,
            today(line.today),
        );
        if let Some(own) = own {
            if own.counts && own.company.as_ref() == Some(&line.id) {
                let _ = write!(out, ",yes,{},,", seats(own.free));
            } else if line.marked_on.is_empty() {
                out.push_str(",,,,");
            } else {
                out.push_str(",part of the month,,,");
            }
        }
        out.push_str("\r\n");
    }
    let _ = write!(
        out,
        "{month},{through},Total,{},{days},{},{},{}",
        summary.seat_days(),
        seats(summary.seat_days()),
        summary.most(),
        today(summary.today()),
    );
    if let Some(own) = own {
        let _ = write!(out, ",,{},{},{}", seats(own.free), seats(own.others), own.terms.seats);
    }
    out.push_str("\r\n");
    out
}

/// A CSV file to download.
struct Csv {
    body: String,
    filename: String,
}

impl<'r> Responder<'r, 'static> for Csv {
    fn respond_to(self, request: &'r Request<'_>) -> response::Result<'static> {
        let mut response = (ContentType::CSV, self.body).respond_to(request)?;
        response.set_header(Header::new("Content-Disposition", format!("attachment; filename=\"{}\"", self.filename)));
        response.set_header(Header::new("Cache-Control", "no-store"));
        Ok(response)
    }
}

#[derive(Responder)]
enum SeatsAnswer {
    Json(Json<Value>),
    Csv(Csv),
}

/// A month's seats by client: each client's seat-days, its prorated seats
/// (seat-days over the days in the month, two decimals), its peak (most on
/// any day), and today's (this month only), with totals, and the months
/// there are figures for. `format=csv` gives the same as a CSV file. Where
/// plans are enforced and MSP_OWN_COMPANY_SEATS isn't 0, both say what the
/// month comes to for the MSP's own company.
#[get("/keykeeper/msp/<msp_id>/seats?<month>&<format>")]
async fn seats(
    msp_id: MspId,
    month: Option<&str>,
    format: Option<&str>,
    headers: Headers,
    conn: DbConn,
) -> Result<SeatsAnswer, Error> {
    // MSP admins only. Technicians, like anyone off the staff, get "not
    // found": the web vault signs out on 403.
    let caller = staff_member(&msp_id, &headers.user.uuid, &conn).await?;
    if caller.role() != Some(MspRole::Admin) {
        err_code!("MSP not found", Status::NotFound.code)
    }
    let as_csv = match format {
        None | Some("json") => false,
        Some("csv") => true,
        Some(_) => err!("The format is json or csv"),
    };
    let today = Utc::now().date_naive();
    let this_month = first_of_month(today);
    let first = match month.map(parse_month) {
        None => this_month,
        Some(Some(first)) => first,
        Some(None) => err!("Choose a month as YYYY-MM"),
    };
    if first > this_month {
        err!("That month hasn't started yet")
    }
    let is_this_month = first == this_month;

    let rows: Vec<DayReading> =
        ClientSeats::find_between(&msp_id, &day_text(first), &day_text(next_month(first)), &conn)
            .await?
            .iter()
            .map(DayReading::from)
            .collect();
    let now = read_now(&msp_id, &Payers::now(&conn).await?, &conn).await?;
    let summary = summarize(first, &rows, &now, is_this_month.then_some(today));
    let month_name = month_text(first);

    let own = match OwnCompanyTerms::from_config() {
        Some(terms) => {
            let whose = PlanOwner::Msp(msp_id.clone());
            let rule = OwnCompanyRule::new(terms, MspOwnCompany::msp_made_at(&msp_id, &conn).await?, first);
            let free_until = Plan::find(&whose, &conn).await?.and_then(|plan| plan.free_until);
            let invoice = if is_this_month {
                None
            } else {
                PlanInvoice::find(&whose, &month_name, &conn).await?
            };
            Some(OwnCompanyReport::new(&summary, rule, free_until, invoice.as_ref(), is_this_month))
        }
        None => None,
    };

    if as_csv {
        return Ok(SeatsAnswer::Csv(Csv {
            body: csv(&month_name, &summary, own.as_ref()),
            filename: format!("seats-{month_name}.csv"),
        }));
    }

    let this_month_text = month_text(this_month);
    let mut months: BTreeSet<String> = ClientSeats::days(&msp_id, &conn)
        .await?
        .iter()
        .filter_map(|day| day.get(..7).map(str::to_owned))
        .filter(|m| *m <= this_month_text)
        .collect();
    months.insert(this_month_text);

    let prorated = |seat_days| hundredths_value(summary.prorated(seat_days));
    // Clients now that pay directly: the pool counts none of their seats,
    // and they can't be its own company (DESIGN.md, "Who pays for a client").
    let paying: HashSet<&OrganizationId> = now.iter().filter(|r| r.pays_directly).map(|r| &r.org).collect();
    let clients: Vec<Value> = summary
        .lines
        .iter()
        .map(|line| {
            let pays_directly = line.current && paying.contains(&line.id);
            let mut client = json!({
                "id": line.id,
                "name": line.name,
                "current": line.current,
                "seatDays": line.seat_days,
                "prorated": prorated(line.seat_days),
                "most": line.most,
                "today": line.today,
            });
            // Only where plans are enforced, where a client can pay
            // directly: anywhere else the report is what it always was.
            if CONFIG.plans_enforced() {
                client["paysDirectly"] = pays_directly.into();
            }
            if let Some(own) = own.as_ref().filter(|_| is_this_month && line.current && !pays_directly) {
                client["markCounts"] = own.can_count.contains(line.id.as_ref()).into();
            }
            client
        })
        .collect();
    let mut answer = json!({
        "month": month_name,
        "thisMonth": is_this_month,
        "months": months.into_iter().rev().collect::<Vec<_>>(),
        "daysInMonth": summary.days_in_month,
        "through": day_text(summary.through),
        "clients": clients,
        "totals": {
            "seatDays": summary.seat_days(),
            "prorated": prorated(summary.seat_days()),
            "most": summary.most(),
            "today": if is_this_month { Some(summary.today().unwrap_or(0)) } else { None },
        },
    });
    if let Some(own) = &own {
        answer["ownCompany"] = own.to_json(&summary);
    }
    Ok(SeatsAnswer::Json(Json(answer)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[rocket::async_test]
    async fn a_client_that_pays_directly_is_read_as_its_own_not_the_pools() {
        // DESIGN.md, "Who pays for a client": the MSP's readings count none
        // of its seats while it pays directly, and its own leave the MSP's
        // people out. One that joined with a code is the pool's like any
        // other until the MSP chooses otherwise.
        use crate::db::{
            DbPool,
            models::{Membership, MembershipStatus, MembershipType, Msp, MspClient, MspStaff, Organization, User},
        };
        let conn = DbPool::for_test().await;
        let msp = Msp::new("Northwind IT".to_owned());
        msp.insert(&conn).await.unwrap();
        let mut people = Vec::new();
        for name in ["admin", "owner", "member"] {
            let mut user = User::new(&format!("{name}@example.test"), None);
            user.save(&conn).await.unwrap();
            people.push(user);
        }
        MspStaff::new(msp.uuid.clone(), people[0].uuid.clone(), MspRole::Admin).insert(&conn).await.unwrap();
        let mut clients = Vec::new();
        for (name, pays) in [("Acme Dental", true), ("Baker Law", false), ("Cara Clinic", false)] {
            let org = Organization::new(name.to_owned(), "billing@example.test", None, None);
            org.save(&conn).await.unwrap();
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
                // Cara joined with a code: the pool's all the same.
                joined_with_code: name == "Cara Clinic",
                client_pays: pays,
            }
            .insert(&conn)
            .await
            .unwrap();
            for (user, atype) in [
                (&people[0], MembershipType::Owner),
                (&people[1], MembershipType::Owner),
                (&people[2], MembershipType::User),
            ] {
                let mut member = Membership::new(user.uuid.clone(), org.uuid.clone(), None);
                member.atype = atype as i32;
                member.status = MembershipStatus::Confirmed as i32;
                member.save(&conn).await.unwrap();
                if user.uuid == people[0].uuid {
                    MspMembership::new(member.uuid.clone(), msp.uuid.clone()).insert(&conn).await.unwrap();
                }
            }
            clients.push(org);
        }
        let read: Vec<(String, i64, bool)> = read_now(&msp.uuid, &Payers::now(&conn).await.unwrap(), &conn)
            .await
            .unwrap()
            .into_iter()
            .map(|r| (r.name, r.seats, r.pays_directly))
            .collect();
        assert_eq!(
            read,
            vec![
                ("Acme Dental".to_owned(), 0, true),
                ("Baker Law".to_owned(), 2, false),
                ("Cara Clinic".to_owned(), 2, false),
            ]
        );
        assert_eq!(own_seats(&clients[0].uuid, &conn).await.unwrap(), 2);

        // The day's record has the client paying directly at 0, so a day on
        // which it was the MSP's only client still has a reading.
        record_day("2026-11-20", &Payers::now(&conn).await.unwrap(), false, &conn).await.unwrap();
        let mut recorded: Vec<(String, i32)> = ClientSeats::find_between(&msp.uuid, "2026-11-20", "2026-11-21", &conn)
            .await
            .unwrap()
            .into_iter()
            .map(|row| (row.org_name, row.seats))
            .collect();
        recorded.sort();
        assert_eq!(
            recorded,
            vec![("Acme Dental".to_owned(), 0), ("Baker Law".to_owned(), 2), ("Cara Clinic".to_owned(), 2)]
        );

        // Switched to the pool, it's read as the pool's from then on.
        MspClient::set_client_pays(&clients[0].uuid, false, &conn).await.unwrap();
        let acme = read_now(&msp.uuid, &Payers::now(&conn).await.unwrap(), &conn)
            .await
            .unwrap()
            .into_iter()
            .find(|r| r.name == "Acme Dental")
            .unwrap();
        assert_eq!((acme.seats, acme.pays_directly), (2, false));

        // Its payer changes while the day's job runs, between the pools' pass
        // and the pass over organizations billed on their own: both come from
        // the job's one reading of who pays, so its two seats are counted
        // once. The job again that day, with the change seen: still once.
        use crate::db::models::{Billed, PlanName, PlanWrite, SetBy, Standing};
        let acme_id = clients[0].uuid.clone();
        let business = PlanWrite {
            plan: PlanName::Business,
            free_until: None,
            free_why: None,
            standing: Standing::Open,
            until: None,
            renews: true,
            billed: Billed::ByTheDay,
        };
        Plan::set(&PlanOwner::Organization(acme_id.clone()), business, SetBy::Server, &conn).await.unwrap();
        let counted = async |day: &str| {
            let next = "2026-11-22";
            let pool: i32 = ClientSeats::find_between(&msp.uuid, day, next, &conn)
                .await
                .unwrap()
                .into_iter()
                .filter(|row| row.org_uuid == acme_id)
                .map(|row| row.seats)
                .sum();
            let own: i32 = OrgSeats::find_between(&acme_id, day, next, &conn)
                .await
                .unwrap()
                .into_iter()
                .map(|row| row.seats)
                .sum();
            (pool, own)
        };
        for (pays_after, expected) in [(true, (2, 0)), (false, (0, 2))] {
            let payers = Payers::now(&conn).await.unwrap();
            let pool = read_msp(&msp.uuid, "2026-11-21", &payers, &conn).await.unwrap();
            MspClient::set_client_pays(&acme_id, pays_after, &conn).await.unwrap();
            let own = read_own_orgs("2026-11-21", &payers, &conn).await.unwrap();
            keykeeper_msp_seats::record_day(pool, own, &conn).await.unwrap();
            assert_eq!(counted("2026-11-21").await, expected, "switched to paying directly: {pays_after}");
            // Again that day, with the switch seen.
            record_day("2026-11-21", &Payers::now(&conn).await.unwrap(), true, &conn).await.unwrap();
            let (pool, own) = counted("2026-11-21").await;
            assert_eq!(pool + own, 2, "switched to paying directly: {pays_after}");
        }
    }

    fn client_of(org: &OrganizationId, msp: &MspId, pays: bool) -> crate::db::models::MspClient {
        crate::db::models::MspClient {
            org_uuid: org.clone(),
            msp_uuid: msp.clone(),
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
            client_pays: pays,
        }
    }

    /// A day's readings replace a client's earlier ones of that day on every
    /// side at once (DESIGN.md, "Who pays for a client", "The day it
    /// changes"). Three seats read under one MSP's pool, the client moved to
    /// another MSP, and the job run again that day: three, all the new MSP's.
    /// Then a run that stops after the pools' readings and before the
    /// organizations' own: the day stays as it was, and its retry still
    /// counts three.
    async fn a_day_counts_a_clients_seats_once_after_a_move_or_a_stopped_run(pool: DbPool) {
        use crate::db::models::{
            Billed, Membership, MembershipStatus, Msp, MspClient, Organization, PlanName, PlanWrite, SetBy, Standing,
            User,
        };
        let conn = pool.get().await.unwrap();
        let (northwind, contoso) = (Msp::new("Northwind IT".to_owned()), Msp::new("Contoso IT".to_owned()));
        northwind.insert(&conn).await.unwrap();
        contoso.insert(&conn).await.unwrap();
        let acme = Organization::new("Acme Dental".to_owned(), "billing@example.test", None, None);
        acme.save(&conn).await.unwrap();
        for name in ["ana", "ben", "cy"] {
            let mut user = User::new(&format!("{name}@example.test"), None);
            user.save(&conn).await.unwrap();
            let mut member = Membership::new(user.uuid.clone(), acme.uuid.clone(), None);
            member.status = MembershipStatus::Confirmed as i32;
            member.save(&conn).await.unwrap();
        }
        let day = "2026-11-20";
        // Acme's seats that day: in Northwind's pool, in Contoso's, its own.
        let counted = async || {
            let mut sides = Vec::new();
            for msp in [&northwind.uuid, &contoso.uuid] {
                let rows = ClientSeats::find_between(msp, day, "2026-11-21", &conn).await.unwrap();
                sides.push(rows.iter().filter(|r| r.org_uuid == acme.uuid).map(|r| r.seats).sum::<i32>());
            }
            let own = OrgSeats::find_between(&acme.uuid, day, "2026-11-21", &conn).await.unwrap();
            sides.push(own.iter().map(|r| r.seats).sum());
            sides
        };

        client_of(&acme.uuid, &northwind.uuid, false).insert(&conn).await.unwrap();
        record_day(day, &Payers::now(&conn).await.unwrap(), true, &conn).await.unwrap();
        assert_eq!(counted().await, [3, 0, 0]);
        // Moved to Contoso, and the job again that day.
        MspClient::find_by_org(&acme.uuid, &conn).await.unwrap().delete(&conn).await.unwrap();
        client_of(&acme.uuid, &contoso.uuid, false).insert(&conn).await.unwrap();
        record_day(day, &Payers::now(&conn).await.unwrap(), true, &conn).await.unwrap();
        assert_eq!(counted().await, [0, 3, 0]);

        // Contoso sets it to pay directly, on a Business plan of its own.
        let business = PlanWrite {
            plan: PlanName::Business,
            free_until: None,
            free_why: None,
            standing: Standing::Open,
            until: None,
            renews: true,
            billed: Billed::ByTheDay,
        };
        Plan::set(&PlanOwner::Organization(acme.uuid.clone()), business, SetBy::Server, &conn).await.unwrap();
        MspClient::set_client_pays(&acme.uuid, true, &conn).await.unwrap();
        record_day(day, &Payers::now(&conn).await.unwrap(), true, &conn).await.unwrap();
        assert_eq!(counted().await, [0, 0, 3]);
        // Back on the pool. A run reads both sides, and its write stops after
        // the pools' readings (here a second reading of Acme's own fails it):
        // nothing of it stays, so the pool's three never sit beside the
        // earlier own three.
        MspClient::set_client_pays(&acme.uuid, false, &conn).await.unwrap();
        let payers = Payers::now(&conn).await.unwrap();
        let pools = read_msp(&contoso.uuid, day, &payers, &conn).await.unwrap();
        let mut own = read_own_orgs(day, &payers, &conn).await.unwrap();
        assert_eq!(own.len(), 1);
        own.push(own[0].clone());
        assert!(keykeeper_msp_seats::record_day(pools, own, &conn).await.is_err());
        assert_eq!(counted().await, [0, 0, 3]);
        // Its retry: three, the pool's.
        record_day(day, &payers, true, &conn).await.unwrap();
        assert_eq!(counted().await, [0, 3, 0]);
    }

    crate::on_each_database!(
        a_day_counts_once_after_a_move_or_a_stopped_run,
        1,
        a_day_counts_a_clients_seats_once_after_a_move_or_a_stopped_run
    );

    /// Two MSPs, and a client with three seats, which has no Business plan
    /// of its own, joined to the first.
    async fn two_msps_and_a_client(conn: &DbConn) -> (MspId, MspId, OrganizationId) {
        use crate::db::models::{Membership, MembershipStatus, Msp, Organization, User};
        let (northwind, contoso) = (Msp::new("Northwind IT".to_owned()), Msp::new("Contoso IT".to_owned()));
        northwind.insert(conn).await.unwrap();
        contoso.insert(conn).await.unwrap();
        let acme = Organization::new("Acme Dental".to_owned(), "billing@example.test", None, None);
        acme.save(conn).await.unwrap();
        for name in ["ana", "ben", "cy"] {
            let mut user = User::new(&format!("{name}@example.test"), None);
            user.save(conn).await.unwrap();
            let mut member = Membership::new(user.uuid.clone(), acme.uuid.clone(), None);
            member.status = MembershipStatus::Confirmed as i32;
            member.save(conn).await.unwrap();
        }
        client_of(&acme.uuid, &northwind.uuid, false).insert(conn).await.unwrap();
        (northwind.uuid, contoso.uuid, acme.uuid)
    }

    /// Moves `org` to `msp`'s clients, as a move between MSPs does.
    async fn move_client(org: &OrganizationId, msp: &MspId, conn: &DbConn) {
        crate::db::models::MspClient::find_by_org(org, conn).await.unwrap().delete(conn).await.unwrap();
        client_of(org, msp, false).insert(conn).await.unwrap();
    }

    /// A client moved to another MSP for a day and back, while it was the
    /// first MSP's only client: the first MSP's month has a reading of 0 on
    /// the day between, never one taken from the days either side, so its
    /// three seats are billed once a day, in both MSPs' invoices and reports
    /// alike (DESIGN.md, "Who pays for a client", "The day it changes"). The
    /// first MSP on the 19th and 21st, the other on the 20th, read twice that
    /// day: 6 seat-days and 3. A day the server was down still takes a
    /// client's seats from the days either side.
    async fn a_client_away_for_a_day_and_back_is_billed_for_it_once(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let (northwind, contoso, acme) = two_msps_and_a_client(&conn).await;
        let run = async |day: &str| record_day(day, &Payers::now(&conn).await.unwrap(), true, &conn).await.unwrap();
        // Each MSP's November: its invoice's seat-days, the report's the same.
        let billed = async || {
            let mut both = Vec::new();
            for msp in [&northwind, &contoso] {
                let rows: Vec<DayReading> = ClientSeats::find_between(msp, "2026-11-01", "2026-12-01", &conn)
                    .await
                    .unwrap()
                    .iter()
                    .map(DayReading::from)
                    .collect();
                let invoice = month_to_invoice("2026-11", &rows, None, None).unwrap();
                assert_eq!(summarize(month("2026-11"), &rows, &[], None).seat_days(), invoice.seat_days);
                both.push(invoice.seat_days);
            }
            both
        };

        run("2026-11-19").await;
        run("2026-11-20").await;
        // Moved to Contoso after the 20th's reading, and the job again that day.
        move_client(&acme, &contoso, &conn).await;
        run("2026-11-20").await;
        // Back the next day.
        move_client(&acme, &northwind, &conn).await;
        run("2026-11-21").await;
        assert_eq!(billed().await, [6, 3]);
        run("2026-11-21").await;
        assert_eq!(billed().await, [6, 3]);
        // No reading on the 22nd (the server was down): Northwind's month
        // takes it from the 21st and the 23rd, as before.
        run("2026-11-23").await;
        assert_eq!(billed().await, [12, 3]);
    }

    crate::on_each_database!(away_for_a_day_and_back, 1, a_client_away_for_a_day_and_back_is_billed_for_it_once);

    /// Two runs of the day's job at once (one that outlasted the schedule, or
    /// two servers on one database) on a day not read yet, with the client
    /// moved to another MSP between their readings of who pays: the second
    /// waits for the first to commit and replaces its reading, so the day
    /// has one payer's. On PostgreSQL both used to find nothing to replace
    /// and both add their own, under different MSPs: six seats for three.
    async fn two_runs_at_once_leave_one_payers_reading(pool: DbPool) {
        const FIRST_RUN_COMMITS: std::time::Duration = std::time::Duration::from_millis(300);
        let conn = pool.get().await.unwrap();
        let (northwind, contoso, acme) = two_msps_and_a_client(&conn).await;
        let day = "2026-11-20";
        let read = async || {
            let payers = Payers::now(&conn).await.unwrap();
            let mut rows = Vec::new();
            for msp in [&northwind, &contoso] {
                rows.extend(read_msp(msp, day, &payers, &conn).await.unwrap());
            }
            rows
        };
        let first = read().await;
        move_client(&acme, &contoso, &conn).await;
        let second = read().await;

        let other = pool.another_request().await;
        keykeeper_msp_seats::record_day(first, Vec::new(), &other).await.unwrap();
        let committed = other.commit_after(FIRST_RUN_COMMITS);
        keykeeper_msp_seats::record_day(second, Vec::new(), &conn).await.unwrap();
        committed.await.unwrap();
        let mut sides = Vec::new();
        for msp in [&northwind, &contoso] {
            let rows = ClientSeats::find_between(msp, day, "2026-11-21", &conn).await.unwrap();
            sides.push(rows.iter().filter(|r| r.org_uuid == acme).map(|r| r.seats).sum::<i32>());
        }
        assert_eq!(sides, [0, 3]);
    }

    crate::on_each_database!(two_runs_at_once, 2, two_runs_at_once_leave_one_payers_reading);

    /// The day's readings of both MSPs' clients and of the organizations
    /// billed on their own, as the day's job takes them (`record_day`), for a
    /// test to record when it chooses.
    async fn read_day(day: &str, msps: [&MspId; 2], conn: &DbConn) -> (Vec<ClientSeats>, Vec<OrgSeats>) {
        let payers = Payers::now(conn).await.unwrap();
        let mut pool = Vec::new();
        for msp in msps {
            pool.extend(read_msp(msp, day, &payers, conn).await.unwrap());
        }
        (pool, read_own_orgs(day, &payers, conn).await.unwrap())
    }

    /// Records a day's readings that `read_day` took.
    async fn record_read(read: (Vec<ClientSeats>, Vec<OrgSeats>), conn: &DbConn) {
        keykeeper_msp_seats::record_day(read.0, read.1, conn).await.unwrap();
    }

    /// Each MSP's invoice seat-days for the month `which` (`YYYY-MM`), from
    /// the readings recorded, as the month's invoice works them out. The
    /// report's are the same.
    async fn invoiced(which: &str, msps: [&MspId; 2], conn: &DbConn) -> [i64; 2] {
        let first = month(which);
        let (from, until) = (day_text(first), day_text(next_month(first)));
        let mut both = [0; 2];
        for (msp, seat_days) in msps.into_iter().zip(&mut both) {
            let rows: Vec<DayReading> = ClientSeats::find_between(msp, &from, &until, conn)
                .await
                .unwrap()
                .iter()
                .map(DayReading::from)
                .collect();
            let invoice = month_to_invoice(which, &rows, None, None).unwrap();
            assert_eq!(summarize(first, &rows, &[], None).seat_days(), invoice.seat_days);
            *seat_days = invoice.seat_days;
        }
        both
    }

    /// A day recorded after a later one (DESIGN.md, "Who pays for a
    /// client", "The day it changes"): a client with three seats read under
    /// Northwind's pool on the 19th, under Contoso's on the 20th, and on the
    /// 21st under Contoso's still or back under Northwind's. The 19th's run
    /// records after the 20th's, as when it read late, or waited for the
    /// 20th's lock. The 20th's run found no reading before it to give
    /// Northwind a reading of 0 on the 20th from, so the 19th's gives it one:
    /// nine seat-days between the two invoices, split as with the days in
    /// order. Without it, Northwind's month took the 20th from the 19th and
    /// the 21st, and with the client back on the 21st billed the 20th beside
    /// Contoso.
    async fn a_day_recorded_after_a_later_one_is_billed_once(pool: DbPool) {
        #[derive(Clone, Copy, Debug)]
        enum Recorded {
            InOrder,
            TheLaterDayFirst,
            WaitingForTheLaterDaysLock,
        }
        const LATER_DAY_COMMITS: std::time::Duration = std::time::Duration::from_millis(300);
        let conn = pool.get().await.unwrap();
        let (northwind, contoso, acme) = two_msps_and_a_client(&conn).await;
        let msps = [&northwind, &contoso];
        // A month of its own for each way, so none sees another's readings.
        let mut months = ["2026-07", "2026-08", "2026-09", "2026-10", "2026-11", "2026-12"].into_iter();
        for back in [false, true] {
            for recorded in [Recorded::InOrder, Recorded::TheLaterDayFirst, Recorded::WaitingForTheLaterDaysLock] {
                let which = months.next().unwrap();
                move_client(&acme, &northwind, &conn).await;
                let nineteenth = read_day(&format!("{which}-19"), msps, &conn).await;
                move_client(&acme, &contoso, &conn).await;
                let twentieth = read_day(&format!("{which}-20"), msps, &conn).await;
                if back {
                    move_client(&acme, &northwind, &conn).await;
                }
                let twenty_first = read_day(&format!("{which}-21"), msps, &conn).await;
                match recorded {
                    Recorded::InOrder => {
                        record_read(nineteenth, &conn).await;
                        record_read(twentieth, &conn).await;
                    }
                    Recorded::TheLaterDayFirst => {
                        record_read(twentieth, &conn).await;
                        record_read(nineteenth, &conn).await;
                    }
                    Recorded::WaitingForTheLaterDaysLock => {
                        let other = pool.another_request().await;
                        record_read(twentieth, &other).await;
                        let committed = other.commit_after(LATER_DAY_COMMITS);
                        record_read(nineteenth, &conn).await;
                        committed.await.unwrap();
                    }
                }
                record_read(twenty_first, &conn).await;
                let billed = invoiced(which, msps, &conn).await;
                let as_in_order = if back {
                    [6, 3]
                } else {
                    [3, 6]
                };
                assert_eq!(billed.iter().sum::<i64>(), 9, "{recorded:?}, back on the 21st: {back}");
                assert_eq!(billed, as_in_order, "{recorded:?}, back on the 21st: {back}");
            }
        }
    }

    crate::on_each_database!(a_day_recorded_after_a_later_one, 2, a_day_recorded_after_a_later_one_is_billed_once);

    /// A day with no reading at all (the server was down) between two of a
    /// client's under the same MSP still takes its seats from the days either
    /// side, whatever order the days were recorded in. Three seats under
    /// Northwind's pool on the 19th and the 21st, nothing read on the 20th,
    /// and under Contoso's on the 22nd: Northwind's invoice has nine
    /// seat-days and Contoso's three, with the 19th recorded first or last.
    async fn a_day_with_no_reading_is_still_filled_when_recorded_late(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let (northwind, contoso, acme) = two_msps_and_a_client(&conn).await;
        let msps = [&northwind, &contoso];
        for (which, order) in [("2026-10", [19, 21, 22]), ("2026-11", [22, 21, 19])] {
            move_client(&acme, &northwind, &conn).await;
            let mut days = BTreeMap::new();
            for day in [19, 21] {
                days.insert(day, read_day(&format!("{which}-{day}"), msps, &conn).await);
            }
            move_client(&acme, &contoso, &conn).await;
            days.insert(22, read_day(&format!("{which}-22"), msps, &conn).await);
            for day in order {
                record_read(days.remove(&day).unwrap(), &conn).await;
            }
            assert_eq!(invoiced(which, msps, &conn).await, [9, 3], "recorded in the order {order:?}");
        }
    }

    crate::on_each_database!(
        a_day_with_no_reading_recorded_late,
        1,
        a_day_with_no_reading_is_still_filled_when_recorded_late
    );

    /// Across a month's end, a reading recorded late adds nothing in the
    /// other month: a client under Northwind's pool on October 31 and, on
    /// November 1, paying directly or under Contoso's pool, recorded in
    /// either order. Northwind has only its own day's readings each month (a
    /// 0 on November 1 only where the client paid directly, as that day's
    /// reading says), and both months' invoices are the same either way.
    async fn a_late_reading_adds_nothing_across_a_months_end(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let (northwind, contoso, acme) = two_msps_and_a_client(&conn).await;
        let msps = [&northwind, &contoso];
        let mut invoices = Vec::new();
        // A year of its own for each case, so none sees another's readings.
        for (year, direct, november_first) in
            [(2025, true, false), (2024, true, true), (2023, false, false), (2022, false, true)]
        {
            move_client(&acme, &northwind, &conn).await;
            crate::db::models::MspClient::set_client_pays(&acme, false, &conn).await.unwrap();
            let october = read_day(&format!("{year}-10-31"), msps, &conn).await;
            if direct {
                crate::db::models::MspClient::set_client_pays(&acme, true, &conn).await.unwrap();
            } else {
                move_client(&acme, &contoso, &conn).await;
            }
            let november = read_day(&format!("{year}-11-01"), msps, &conn).await;
            if november_first {
                record_read(november, &conn).await;
                record_read(october, &conn).await;
            } else {
                record_read(october, &conn).await;
                record_read(november, &conn).await;
            }
            let northwinds = async |from: String, until: String| -> Vec<(String, i32)> {
                ClientSeats::find_between(&northwind, &from, &until, &conn)
                    .await
                    .unwrap()
                    .into_iter()
                    .filter(|row| row.org_uuid == acme)
                    .map(|row| (row.day, row.seats))
                    .collect()
            };
            let case = format!("paying directly: {direct}, November recorded first: {november_first}");
            assert_eq!(
                northwinds(format!("{year}-10-01"), format!("{year}-11-01")).await,
                vec![(format!("{year}-10-31"), 3)],
                "{case}"
            );
            let november_zero = if direct {
                vec![(format!("{year}-11-01"), 0)]
            } else {
                Vec::new()
            };
            assert_eq!(northwinds(format!("{year}-11-01"), format!("{year}-12-01")).await, november_zero, "{case}");
            invoices.push((
                invoiced(&format!("{year}-10"), msps, &conn).await,
                invoiced(&format!("{year}-11"), msps, &conn).await,
            ));
        }
        assert_eq!(invoices[0], invoices[1], "paying directly, either order");
        assert_eq!(invoices[2], invoices[3], "under Contoso, either order");
    }

    crate::on_each_database!(a_late_reading_across_a_months_end, 1, a_late_reading_adds_nothing_across_a_months_end);

    /// The days a client paid directly count none of its seats in the pool's
    /// month, in the report and the invoice alike, even when it was the MSP's
    /// only client then: those days have a reading of 0, never one taken from
    /// the days either side (DESIGN.md, "Who pays for a client").
    #[test]
    fn days_a_client_paid_directly_arent_the_pools() {
        // Acme: 5 seats, paying directly from the 11th to the 20th, then back.
        let mut rows = readings("a", "2026-11", 1, 10, 5, "Acme");
        rows.extend(readings("a", "2026-11", 11, 20, 0, "Acme"));
        rows.extend(readings("a", "2026-11", 21, 30, 5, "Acme"));
        let report = summarize(month("2026-11"), &rows, &[], None);
        assert_eq!(report.seat_days(), 100);
        let invoice = month_to_invoice("2026-11", &rows, None, None).unwrap();
        assert_eq!((invoice.seat_days, invoice.prorated), (100, 333));
        // Without those readings, the days between would be taken from either
        // side, as for a day the server was down: 150.
        let mut missing = readings("a", "2026-11", 1, 10, 5, "Acme");
        missing.extend(readings("a", "2026-11", 21, 30, 5, "Acme"));
        assert_eq!(month_to_invoice("2026-11", &missing, None, None).unwrap().seat_days, 150);
        // This month, a client paying directly now counts 0 today.
        let mut paying = now("a", "Acme", 0);
        paying.pays_directly = true;
        let so_far = summarize(month("2026-11"), &rows[..10], &[paying], Some(day("2026-11-11")));
        assert_eq!((so_far.seat_days(), so_far.today()), (50, Some(0)));
    }

    fn row(org: &str, day: &str, seats: i32, name: &str) -> DayReading {
        DayReading::from(&ClientSeats {
            msp_uuid: MspId::from("msp".to_owned()),
            org_uuid: OrganizationId::from(org.to_owned()),
            day: day.to_owned(),
            seats,
            org_name: name.to_owned(),
            own_company: false,
            in_effect: true,
        })
    }

    /// A client's readings on days `from` to `to` of `month` (`YYYY-MM`).
    fn readings(org: &str, month: &str, from: u32, to: u32, seats: i32, name: &str) -> Vec<DayReading> {
        (from..=to).map(|d| row(org, &format!("{month}-{d:02}"), seats, name)).collect()
    }

    fn now(org: &str, name: &str, seats: i64) -> Reading {
        Reading {
            org: OrganizationId::from(org.to_owned()),
            name: name.to_owned(),
            seats,
            own_company: false,
            in_effect: true,
            pays_directly: false,
        }
    }

    fn month(text: &str) -> NaiveDate {
        parse_month(text).unwrap()
    }

    fn day(text: &str) -> NaiveDate {
        NaiveDate::parse_from_str(text, "%Y-%m-%d").unwrap()
    }

    /// A line as the report shows it: name, seat-days, prorated seats, peak,
    /// today, and whether it's a client now.
    type Figures<'a> = (&'a str, i64, String, i64, Option<i64>, bool);

    fn figures(summary: &Summary) -> Vec<Figures<'_>> {
        summary
            .lines
            .iter()
            .map(|l| {
                let prorated = hundredths_text(summary.prorated(l.seat_days));
                (l.name.as_str(), l.seat_days, prorated, l.most, l.today, l.current)
            })
            .collect()
    }

    #[test]
    fn months_have_their_own_number_of_days_and_leap_februaries_29() {
        assert_eq!(days_in_month(month("2026-02")), 28);
        assert_eq!(days_in_month(month("2028-02")), 29);
        assert_eq!(days_in_month(month("2000-02")), 29);
        assert_eq!(days_in_month(month("2100-02")), 28);
        assert_eq!(days_in_month(month("2026-04")), 30);
        assert_eq!(days_in_month(month("2026-11")), 30);
        assert_eq!(days_in_month(month("2026-12")), 31);
        assert_eq!(days_in_month(month("2027-01")), 31);
        assert_eq!(last_of_month(month("2026-12")), day("2026-12-31"));
        assert_eq!(last_of_month(month("2028-02")), day("2028-02-29"));
    }

    #[test]
    fn prorated_seats_round_half_up_to_two_decimals() {
        assert_eq!(hundredths(311, 30), 1037); // 10.366…
        assert_eq!(hundredths(1, 3), 33);
        assert_eq!(hundredths(2, 3), 67);
        assert_eq!(hundredths(1, 8), 13); // 0.125
        assert_eq!(hundredths(60, 30), 200);
        assert_eq!(hundredths(5, 0), 0);
        assert_eq!(hundredths_text(1037), "10.37");
        assert_eq!(hundredths_text(200), "2.00");
        assert_eq!(hundredths_text(7), "0.07");
        assert_eq!(hundredths_value(1037), json!(10.37));
        // JSON never writes more than the two decimals.
        for h in 0..=200_000 {
            let text = hundredths_value(h).to_string();
            assert!(text.split('.').nth(1).is_none_or(|d| d.len() <= 2), "{h}: {text}");
        }
    }

    #[test]
    fn a_seat_added_on_the_20th_of_a_30_day_month_pays_11_30ths() {
        // November 2026: ten seats, and an eleventh from the 20th.
        let mut rows = readings("a", "2026-11", 1, 19, 10, "Acme");
        rows.extend(readings("a", "2026-11", 20, 30, 11, "Acme"));
        let summary = summarize(month("2026-11"), &rows, &[now("a", "Acme", 11)], None);
        assert_eq!(summary.days_in_month, 30);
        assert_eq!(summary.through, day("2026-11-30"));
        // 19 × 10 + 11 × 11 = 311 seat-days: ten seats, and 11/30 of one.
        assert_eq!(figures(&summary), vec![("Acme", 311, "10.37".to_owned(), 11, None, true)]);
    }

    #[test]
    fn a_seat_removed_mid_month_stops_counting_on_its_day_in_a_31_day_month() {
        // December 2026: five seats, one removed on the 16th, before its reading.
        let mut rows = readings("a", "2026-12", 1, 15, 5, "Acme");
        rows.extend(readings("a", "2026-12", 16, 31, 4, "Acme"));
        let summary = summarize(month("2026-12"), &rows, &[], None);
        assert_eq!(summary.days_in_month, 31);
        // 15 × 5 + 16 × 4 = 139 seat-days over 31 days.
        assert_eq!(figures(&summary), vec![("Acme", 139, "4.48".to_owned(), 5, None, false)]);
    }

    #[test]
    fn a_client_added_mid_month_counts_from_its_first_day_in_a_28_day_month() {
        // February 2026: Acme all month, Bolt from the 15th.
        let mut rows = readings("a", "2026-02", 1, 28, 2, "Acme");
        rows.extend(readings("b", "2026-02", 15, 28, 3, "Bolt"));
        let summary = summarize(month("2026-02"), &rows, &[], None);
        assert_eq!(summary.days_in_month, 28);
        assert_eq!(
            figures(&summary),
            vec![("Acme", 56, "2.00".to_owned(), 2, None, false), ("Bolt", 42, "1.50".to_owned(), 3, None, false)]
        );
        assert_eq!(summary.seat_days(), 98);
        assert_eq!(summary.prorated(summary.seat_days()), 350);
        // The peaks added up, for reference.
        assert_eq!(summary.most(), 5);
    }

    #[test]
    fn a_leap_february_divides_by_29() {
        // February 2028: two seats, and a third on the 29th only.
        let mut rows = readings("a", "2028-02", 1, 28, 2, "Acme");
        rows.push(row("a", "2028-02-29", 3, "Acme"));
        let summary = summarize(month("2028-02"), &rows, &[], None);
        assert_eq!(summary.days_in_month, 29);
        assert_eq!(summary.through, day("2028-02-29"));
        // 28 × 2 + 3 = 59 seat-days, and 59 / 29 = 2.034…
        assert_eq!(figures(&summary), vec![("Acme", 59, "2.03".to_owned(), 3, None, false)]);
        // The same seats every day are exactly those seats.
        let summary = summarize(month("2028-02"), &readings("a", "2028-02", 1, 29, 4, "Acme"), &[], None);
        assert_eq!(figures(&summary), vec![("Acme", 116, "4.00".to_owned(), 4, None, false)]);
    }

    #[test]
    fn a_past_month_names_each_client_as_on_its_last_day_and_one_that_left_keeps_its_days() {
        let rows = [
            row("a", "2026-10-01", 3, "Acme"),
            row("a", "2026-10-02", 5, "Acme"),
            row("a", "2026-10-03", 4, "Acme Dental"),
            // Left after one day: its other days count as none.
            row("b", "2026-10-01", 2, "Bolt"),
        ];
        let summary = summarize(month("2026-10"), &rows, &[now("a", "Acme Dental Group", 9)], None);
        assert_eq!(
            summary.lines,
            vec![
                Line {
                    id: OrganizationId::from("a".to_owned()),
                    // The name on its last day that month, not today's.
                    name: "Acme Dental".to_owned(),
                    current: true,
                    seat_days: 12,
                    most: 5,
                    today: None,
                    by_day: [vec![3, 5, 4], vec![0; 28]].concat(),
                    read_on: ["2026-10-01", "2026-10-02", "2026-10-03"].map(str::to_owned).into(),
                    marked_on: BTreeSet::new(),
                },
                Line {
                    id: OrganizationId::from("b".to_owned()),
                    name: "Bolt".to_owned(),
                    current: false,
                    seat_days: 2,
                    most: 2,
                    today: None,
                    by_day: [vec![2], vec![0; 30]].concat(),
                    read_on: ["2026-10-01"].map(str::to_owned).into(),
                    marked_on: BTreeSet::new(),
                },
            ]
        );
        // Over October's 31 days, the days after the last reading counting
        // as none.
        assert_eq!(summary.days_in_month, 31);
        assert_eq!(summary.prorated(12), 39);
        assert_eq!(summary.prorated(2), 6);
        assert_eq!(summary.seat_days(), 14);
        assert_eq!(summary.prorated(summary.seat_days()), 45);
        assert_eq!(summary.most(), 7);
        assert_eq!(summary.today(), None);
    }

    #[test]
    fn a_day_with_no_reading_counts_the_lower_of_the_days_either_side() {
        // November 2026: the server missed the 10th and 11th, and the 29th
        // and 30th.
        let mut rows = readings("a", "2026-11", 1, 9, 4, "Acme");
        rows.extend(readings("a", "2026-11", 12, 28, 6, "Acme"));
        // Bolt left before the 12th's reading, and Cara joined by it.
        rows.extend(readings("b", "2026-11", 1, 9, 3, "Bolt"));
        rows.extend(readings("c", "2026-11", 12, 28, 1, "Cara"));
        let summary = summarize(month("2026-11"), &rows, &[], None);
        assert_eq!(
            figures(&summary),
            vec![
                // 9 × 4, the 10th and 11th at the lower 4, and 17 × 6: no
                // reading after the 28th, so nothing then.
                ("Acme", 146, "4.87".to_owned(), 6, None, false),
                ("Bolt", 27, "0.90".to_owned(), 3, None, false),
                ("Cara", 17, "0.57".to_owned(), 1, None, false),
            ]
        );
    }

    #[test]
    fn this_month_counts_through_today_as_it_is_now_over_all_its_days() {
        let rows = [
            // The MSP's first reading: nothing before it counts.
            row("a", "2026-11-03", 3, "Acme"),
            row("a", "2026-11-04", 3, "Acme"),
            // Taken earlier today: today counts as it is now instead.
            row("a", "2026-11-06", 1, "Acme"),
            row("gone", "2026-11-03", 4, "Gone Ltd"),
            // Left after this morning's reading, which stays.
            row("gone", "2026-11-06", 5, "Gone Ltd"),
        ];
        let summary = summarize(
            month("2026-11"),
            &rows,
            &[now("a", "Acme 2", 6), now("new", "New Co", 2)],
            Some(day("2026-11-06")),
        );
        assert_eq!(summary.days_in_month, 30);
        assert_eq!(summary.through, day("2026-11-06"));
        assert_eq!(
            figures(&summary),
            vec![
                // The 5th had no reading: the lower of the 4th's and today's.
                ("Acme 2", 15, "0.50".to_owned(), 6, Some(6), true),
                ("Gone Ltd", 9, "0.30".to_owned(), 5, None, false),
                ("New Co", 2, "0.07".to_owned(), 2, Some(2), true),
            ]
        );
        assert_eq!(summary.seat_days(), 26);
        assert_eq!(summary.prorated(summary.seat_days()), 87);
        assert_eq!(summary.most(), 13);
        assert_eq!(summary.today(), Some(8));
    }

    #[test]
    fn a_month_with_nothing_has_no_seat_days() {
        let summary = summarize(month("2026-11"), &[], &[], Some(day("2026-11-02")));
        assert_eq!(summary.days_in_month, 30);
        assert_eq!(summary.through, day("2026-11-02"));
        assert!(summary.lines.is_empty());
        assert_eq!(summary.today(), None);
        assert_eq!(summary.prorated(summary.seat_days()), 0);
    }

    #[test]
    fn months_are_exactly_year_dash_month() {
        assert_eq!(parse_month("2026-11"), NaiveDate::from_ymd_opt(2026, 11, 1));
        assert_eq!(parse_month("2026-01"), NaiveDate::from_ymd_opt(2026, 1, 1));
        for bad in ["2026-13", "2026-00", "2026-1", "2026/11", "26-11", "2026-11-01", "", "２０２６-11", "+026-11"]
        {
            assert_eq!(parse_month(bad), None, "{bad}");
        }
        let december = NaiveDate::from_ymd_opt(2026, 12, 1).unwrap();
        assert_eq!(next_month(december), NaiveDate::from_ymd_opt(2027, 1, 1).unwrap());
        assert_eq!(
            first_of_month(NaiveDate::from_ymd_opt(2026, 11, 30).unwrap()),
            NaiveDate::from_ymd_opt(2026, 11, 1).unwrap()
        );
    }

    /// A month's invoice is the report's own figures for the same readings:
    /// months of 28, 29, 30, and 31 days, each with a seat added and one
    /// removed mid-month, a client added mid-month, and days with no reading.
    #[test]
    fn a_months_invoice_is_the_reports_figures_for_the_same_readings() {
        for text in ["2026-02", "2028-02", "2026-11", "2026-12"] {
            let first = month(text);
            let days = u32::try_from(days_in_month(first)).unwrap();
            let mut rows = readings("a", text, 1, 9, 10, "Acme");
            // No reading on the 10th or the 11th, and a seat more from the 12th.
            rows.extend(readings("a", text, 12, days, 11, "Acme"));
            // Bolt from the 15th, and a seat less for its last three days.
            rows.extend(readings("b", text, 15, days - 3, 4, "Bolt"));
            rows.extend(readings("b", text, days - 2, days, 3, "Bolt"));
            let report = summarize(first, &rows, &[], None);
            let invoice = month_to_invoice(text, &rows, None, None).unwrap();
            assert_eq!(
                invoice,
                InvoiceFigures {
                    days_in_month: report.days_in_month,
                    seat_days: report.seat_days(),
                    free_days: 0,
                    ended_days: 0,
                    prorated: report.prorated(report.seat_days()),
                    own_free_seat_days: 0,
                    pool: report.prorated(report.seat_days()),
                },
                "{text}"
            );
            assert_eq!(invoice.days_in_month, i64::from(days), "{text}");
            // The route reads the same month beside the clients now: the same figures.
            let route = summarize(first, &rows, &[now("a", "Acme Dental", 99), now("c", "Cara", 7)], None);
            assert_eq!((route.seat_days(), route.prorated(route.seat_days())), (invoice.seat_days, invoice.prorated));
        }
        // November 2026 by hand: 9 × 10, the 10th and 11th at the lower 10,
        // 19 × 11, and Bolt's 13 × 4 and 3 × 3: 90 + 20 + 209 + 52 + 9.
        let mut rows = readings("a", "2026-11", 1, 9, 10, "Acme");
        rows.extend(readings("a", "2026-11", 12, 30, 11, "Acme"));
        rows.extend(readings("b", "2026-11", 15, 27, 4, "Bolt"));
        rows.extend(readings("b", "2026-11", 28, 30, 3, "Bolt"));
        let invoice = month_to_invoice("2026-11", &rows, None, None).unwrap();
        assert_eq!((invoice.seat_days, invoice.prorated), (380, 1267));
        // Not a month.
        assert_eq!(month_to_invoice("2026-13", &rows, None, None), None);
    }

    #[test]
    fn days_before_free_until_arent_billed_and_the_rest_are_over_all_the_months_days() {
        let at = |day: &str, time: &str| {
            NaiveDateTime::parse_from_str(&format!("{day} {time}"), "%Y-%m-%d %H:%M:%S").unwrap()
        };
        // November 2026: ten seats every day, one more from the 20th.
        let mut rows = readings("a", "2026-11", 1, 19, 10, "Acme");
        rows.extend(readings("a", "2026-11", 20, 30, 11, "Acme"));
        let whole = month_to_invoice("2026-11", &rows, None, None).unwrap();
        assert_eq!((whole.seat_days, whole.free_days, whole.prorated), (311, 0, 1037));
        // Free until the 15th at midnight: the 1st to the 14th aren't billed.
        let from_15th = month_to_invoice("2026-11", &rows, Some(at("2026-11-15", "00:00:00")), None).unwrap();
        assert_eq!(
            from_15th,
            InvoiceFigures {
                days_in_month: 30,
                seat_days: 5 * 10 + 11 * 11,
                free_days: 14,
                ended_days: 0,
                // 171 over all 30 days: 5.70.
                prorated: 570,
                own_free_seat_days: 0,
                pool: 570,
            }
        );
        // A free period that ends partway through the 15th leaves the 15th free.
        let after_15th = month_to_invoice("2026-11", &rows, Some(at("2026-11-15", "09:30:00")), None).unwrap();
        assert_eq!((after_15th.seat_days, after_15th.free_days), (4 * 10 + 11 * 11, 15));
        // Free until before the month, or after it.
        assert_eq!(month_to_invoice("2026-11", &rows, Some(at("2026-10-20", "12:00:00")), None).unwrap(), whole);
        let all_free = month_to_invoice("2026-11", &rows, Some(at("2026-12-01", "00:00:00")), None).unwrap();
        assert_eq!((all_free.seat_days, all_free.free_days, all_free.prorated), (0, 30, 0));
        let later = month_to_invoice("2026-11", &rows, Some(at("2027-05-01", "00:00:00")), None).unwrap();
        assert_eq!((later.seat_days, later.free_days), (0, 30));
        // Its first day free.
        let first_day = month_to_invoice("2026-11", &rows, Some(at("2026-11-01", "00:00:01")), None).unwrap();
        assert_eq!((first_day.seat_days, first_day.free_days), (301, 1));
    }

    /// The same readings, each saying the plan wasn't in effect that day.
    fn ended(mut rows: Vec<DayReading>) -> Vec<DayReading> {
        for row in &mut rows {
            row.in_effect = false;
        }
        rows
    }

    /// Only the days the plan was in effect are billed (DESIGN.md, "Learning
    /// who has paid"): a trial that ended with no card, and a card added
    /// later in the month. Only the days the plan was in effect are billed: not the
    /// free ones, and not those between the trial's end and the card. The
    /// report still shows every seat-day.
    #[test]
    fn days_the_plan_had_ended_arent_billed_and_the_report_still_shows_them() {
        let at = |day: &str| NaiveDateTime::parse_from_str(&format!("{day} 00:00:00"), "%Y-%m-%d %H:%M:%S").unwrap();
        // November 2026: ten seats every day. Free until the 5th, ended from
        // the 5th to the 14th, and a card on file from the 15th.
        let mut rows = readings("a", "2026-11", 1, 4, 10, "Acme");
        rows.extend(ended(readings("a", "2026-11", 5, 14, 10, "Acme")));
        rows.extend(readings("a", "2026-11", 15, 30, 10, "Acme"));
        let report = summarize(month("2026-11"), &rows, &[], None);
        assert_eq!(report.seat_days(), 300);
        let invoice = month_to_invoice("2026-11", &rows, Some(at("2026-11-05")), None).unwrap();
        assert_eq!(
            invoice,
            InvoiceFigures {
                days_in_month: 30,
                // The 15th to the 30th.
                seat_days: 16 * 10,
                free_days: 4,
                ended_days: 10,
                // 160 over all 30 days: 5.33.
                prorated: 533,
                own_free_seat_days: 0,
                pool: 533,
            }
        );

        // Grace while a failed payment is retried is in effect, so it's billed:
        // only the days after it ended aren't.
        let mut rows = readings("a", "2026-11", 1, 20, 10, "Acme");
        rows.extend(ended(readings("a", "2026-11", 21, 30, 10, "Acme")));
        let invoice = month_to_invoice("2026-11", &rows, None, None).unwrap();
        assert_eq!((invoice.seat_days, invoice.free_days, invoice.ended_days), (200, 0, 10));

        // A day with no reading is billed only if the plan was in effect on
        // the days either side: the 10th, after an ended 9th, isn't; the
        // 20th, between two days in effect, is.
        let mut rows = ended(readings("a", "2026-11", 1, 9, 10, "Acme"));
        rows.extend(readings("a", "2026-11", 11, 19, 10, "Acme"));
        rows.extend(readings("a", "2026-11", 21, 30, 10, "Acme"));
        let invoice = month_to_invoice("2026-11", &rows, None, None).unwrap();
        assert_eq!((invoice.seat_days, invoice.ended_days), (20 * 10, 10));
        let report = summarize(month("2026-11"), &rows, &[], None);
        assert_eq!(report.seat_days(), 300);

        // Several clients: a day the pool had ended is billed for none of them.
        let mut rows = readings("a", "2026-11", 1, 30, 10, "Acme");
        rows.extend(readings("b", "2026-11", 1, 30, 5, "Bolt"));
        for row in rows.iter_mut().filter(|row| row.day.as_str() >= "2026-11-26") {
            row.in_effect = false;
        }
        let invoice = month_to_invoice("2026-11", &rows, None, None).unwrap();
        assert_eq!((invoice.seat_days, invoice.ended_days), (25 * 15, 5));
    }

    /// What each reading records: whether the plan's own row is in effect at
    /// that moment. A trial, a paid plan, and grace while a failed payment is
    /// retried are; a trial that ended with no card, and a plan past its
    /// grace or canceled and past its date, aren't. A renewal nobody could
    /// check since its date still is. No row is, as it gets a trial the
    /// moment it's found.
    #[test]
    fn a_reading_records_whether_the_plan_was_in_effect() {
        let noon = day("2026-11-15").and_hms_opt(12, 0, 0).unwrap();
        let days = |n: i64| chrono::TimeDelta::try_days(n).unwrap();
        let row =
            |free_until: Option<NaiveDateTime>, standing: &str, until: Option<NaiveDateTime>, renews: bool| Plan {
                uuid: "plan".to_owned(),
                user_uuid: None,
                org_uuid: None,
                msp_uuid: Some(MspId::from("msp".to_owned())),
                plan: "msp".to_owned(),
                free_until,
                free_why: free_until.map(|_| "trial".to_owned()),
                standing: standing.to_owned(),
                until,
                renews,
                billed: "by_the_day".to_owned(),
                set_by: "provider".to_owned(),
                provider: None,
                provider_customer: None,
                provider_subscription: None,
                // The provider's last answer, given today.
                checked_at: Some(noon),
                updated_at: noon,
            };
        let grace = 7;
        assert!(in_effect_at(None, noon, grace));
        // In a trial, and once it ended with no card.
        assert!(in_effect_at(Some(&row(Some(noon + days(1)), "none", None, false)), noon, grace));
        assert!(!in_effect_at(Some(&row(Some(noon - days(1)), "none", None, false)), noon, grace));
        // A card on file with nothing unpaid.
        assert!(in_effect_at(Some(&row(Some(noon - days(1)), "open", None, true)), noon, grace));
        // A failed payment: in grace, then past it.
        assert!(in_effect_at(Some(&row(None, "until", Some(noon - days(3)), true)), noon, grace));
        assert!(!in_effect_at(Some(&row(None, "until", Some(noon - days(8)), true)), noon, grace));
        // A renewal the provider hasn't answered about since its date.
        let unchecked = Plan {
            checked_at: Some(noon - days(9)),
            ..row(None, "until", Some(noon - days(8)), true)
        };
        assert!(in_effect_at(Some(&unchecked), noon, grace));
        // Canceled, and past its date: no grace.
        assert!(!in_effect_at(Some(&row(None, "until", Some(noon - days(1)), false)), noon, grace));
    }

    #[test]
    fn csv_fields_are_quoted_and_never_formulas() {
        assert_eq!(csv_field("Acme Dental"), "Acme Dental");
        assert_eq!(csv_field("Smith, Jones & Co"), "\"Smith, Jones & Co\"");
        assert_eq!(csv_field("The \"Best\" Bakery"), "\"The \"\"Best\"\" Bakery\"");
        assert_eq!(csv_field("=HYPERLINK(\"x\")"), "\"'=HYPERLINK(\"\"x\"\")\"");
        assert_eq!(csv_field("+1 Plumbing"), "'+1 Plumbing");
        assert_eq!(csv_field("-dash"), "'-dash");
        assert_eq!(csv_field("@home"), "'@home");
        assert_eq!(csv_field("Line\nbreak"), "\"Line\nbreak\"");
        assert_eq!(csv_field("Café Rio"), "Café Rio");
    }

    #[test]
    fn the_csv_has_a_line_per_client_and_the_total() {
        let rows = [
            row("a", "2026-10-01", 3, "Acme"),
            row("a", "2026-10-02", 5, "Acme"),
            row("b", "2026-10-01", 2, "Bolt, Inc"),
        ];
        let summary = summarize(month("2026-10"), &rows, &[], None);
        assert_eq!(
            csv("2026-10", &summary, None),
            "\u{feff}Month,Through,Client,Seat-days,Days in month,Prorated seats,Peak,Today\r\n\
             2026-10,2026-10-31,Acme,8,31,0.26,5,\r\n\
             2026-10,2026-10-31,\"Bolt, Inc\",2,31,0.06,2,\r\n\
             2026-10,2026-10-31,Total,10,31,0.32,7,\r\n"
        );
        let summary = summarize(month("2026-11"), &[], &[now("a", "Acme", 3)], Some(day("2026-11-06")));
        assert_eq!(
            csv("2026-11", &summary, None),
            "\u{feff}Month,Through,Client,Seat-days,Days in month,Prorated seats,Peak,Today\r\n\
             2026-11,2026-11-06,Acme,3,30,0.10,3,3\r\n\
             2026-11,2026-11-06,Total,3,30,0.10,3,3\r\n"
        );
    }

    // An MSP's own company (DESIGN.md, "An MSP's own company"). What a month
    // is billed is tested on a database in src/keykeeper_billing/invoices.rs.

    /// 50 seats, and one free for every five of them, for an MSP that wasn't
    /// made in the month.
    fn rule() -> OwnCompanyRule {
        OwnCompanyRule {
            terms: OwnCompanyTerms::new(true, 50, 5).unwrap(),
            new_msp: false,
        }
    }

    fn marked(mut rows: Vec<DayReading>) -> Vec<DayReading> {
        for row in &mut rows {
            row.own_company = true;
        }
        rows
    }

    fn marked_now(org: &str, name: &str, seats: i64) -> Reading {
        Reading {
            own_company: true,
            ..now(org, name, seats)
        }
    }

    fn can_count(report: &OwnCompanyReport) -> Vec<&str> {
        report.can_count.iter().map(String::as_str).collect()
    }

    #[rocket::async_test]
    async fn each_reading_records_the_mark_then_and_only_todays_can_change() {
        use crate::db::models::{Msp, MspClient, Organization};
        let conn = DbPool::for_test().await;
        let msp = Msp::new("Northwind IT".to_owned());
        msp.insert(&conn).await.unwrap();
        let mut clients = Vec::new();
        for name in ["Acme", "Northwind"] {
            let org = Organization::new(name.to_owned(), "billing@example.test", None, None);
            org.save(&conn).await.unwrap();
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
            .insert(&conn)
            .await
            .unwrap();
            clients.push(org);
        }
        let (acme, northwind) = (&clients[0], &clients[1]);
        // The reading as the daily job takes it, on a day of the test's.
        record_day("2026-11-01", &Payers::now(&conn).await.unwrap(), false, &conn).await.unwrap();
        MspOwnCompany::set(&msp.uuid, Some(&northwind.uuid), &conn).await.unwrap();
        record_day("2026-11-02", &Payers::now(&conn).await.unwrap(), false, &conn).await.unwrap();
        record_day("2026-11-03", &Payers::now(&conn).await.unwrap(), false, &conn).await.unwrap();
        // A later reading the same day replaces the day's, mark and all.
        MspOwnCompany::set(&msp.uuid, Some(&acme.uuid), &conn).await.unwrap();
        record_day("2026-11-03", &Payers::now(&conn).await.unwrap(), false, &conn).await.unwrap();
        MspOwnCompany::set(&msp.uuid, None, &conn).await.unwrap();
        record_day("2026-11-04", &Payers::now(&conn).await.unwrap(), false, &conn).await.unwrap();
        let read: Vec<(String, String)> = ClientSeats::find_between(&msp.uuid, "2026-11-01", "2026-12-01", &conn)
            .await
            .unwrap()
            .into_iter()
            .filter(|row| row.own_company)
            .map(|row| (row.day, row.org_name))
            .collect();
        assert_eq!(
            read,
            vec![("2026-11-02".to_owned(), "Northwind".to_owned()), ("2026-11-03".to_owned(), "Acme".to_owned())]
        );
    }

    #[test]
    fn this_month_says_where_the_others_are_where_theyll_be_and_what_is_free() {
        // November 10: 60 seats, and 8 of its own marked all month.
        let mut rows = readings("a", "2026-11", 1, 9, 60, "Acme");
        rows.extend(marked(readings("n", "2026-11", 1, 9, 8, "Northwind")));
        let clients = [now("a", "Acme", 60), marked_now("n", "Northwind", 8)];
        let summary = summarize(month("2026-11"), &rows, &clients, Some(day("2026-11-10")));
        let report = OwnCompanyReport::new(&summary, rule(), None, None, true);
        assert_eq!(
            report.to_json(&summary),
            json!({
                "id": "n",
                "name": "Northwind",
                "counts": true,
                "seatsNeeded": 50,
                "ratio": 5,
                "freeDays": 0,
                // 600 seat-days so far, and 1,800 at the end.
                "otherSeats": 20.0,
                "otherSeatsExpected": 60.0,
                "seats": 2.67,
                "freeSeats": 0.0,
            })
        );
        // It's the only one the month can still count for.
        assert_eq!(can_count(&report), vec!["n"]);

        // Enough already, with the cap below what its own company has: 1,500
        // seat-days, so at most 300 free of its 400.
        let mut rows = readings("a", "2026-11", 1, 9, 150, "Acme");
        rows.extend(marked(readings("n", "2026-11", 1, 9, 40, "Northwind")));
        let clients = [now("a", "Acme", 150), marked_now("n", "Northwind", 40)];
        let summary = summarize(month("2026-11"), &rows, &clients, Some(day("2026-11-10")));
        let report = OwnCompanyReport::new(&summary, rule(), None, None, true);
        assert_eq!((report.others, report.own, report.free), (1500, 400, 300));
        assert_eq!(report.others_expected, Some(4500));

        // Free until the 21st: nothing counts yet, and then ten days will.
        let free_until = day("2026-11-21").and_hms_opt(0, 0, 0);
        let report = OwnCompanyReport::new(&summary, rule(), free_until, None, true);
        assert_eq!((report.free_days, report.others, report.own, report.free), (20, 0, 0, 0));
        assert_eq!(report.others_expected, Some(1500));
        // Free for all of it: none will.
        let free_until = day("2026-12-05").and_hms_opt(0, 0, 0);
        let report = OwnCompanyReport::new(&summary, rule(), free_until, None, true);
        assert_eq!((report.free_days, report.others_expected), (30, Some(0)));
    }

    #[test]
    fn this_month_says_whether_it_can_still_count_before_the_mark_changes() {
        let today = Some(day("2026-11-10"));
        let new_msp = OwnCompanyRule {
            new_msp: true,
            ..rule()
        };
        let report = |rows: &[DayReading], clients: &[Reading], rule| {
            let summary = summarize(month("2026-11"), rows, clients, today);
            OwnCompanyReport::new(&summary, rule, None, None, true)
        };
        let unmarked: Vec<DayReading> =
            ["a", "n"].iter().flat_map(|org| readings(org, "2026-11", 1, 9, 9, org)).collect();

        // Nobody was marked before today: too late for any client that was
        // there. In the MSP's first month, not for one added today.
        let clients = [now("a", "a", 9), now("n", "n", 9), now("new", "new", 9)];
        let none = report(&unmarked, &clients, rule());
        assert_eq!((none.company.as_ref(), none.counts, can_count(&none)), (None, false, vec![]));
        // Nobody's its own company, so everyone's an other client.
        assert_eq!((none.own, none.others), (0, 2 * 10 * 9 + 9));
        assert_eq!(can_count(&report(&unmarked, &clients, new_msp)), vec!["new"]);

        // Marked today, too late: it's the one marked now, and doesn't count.
        let clients = [now("a", "a", 9), marked_now("n", "n", 9)];
        let late = report(&unmarked, &clients, rule());
        assert_eq!(late.company.as_deref().map(AsRef::as_ref), Some("n"));
        assert_eq!((late.counts, late.free, can_count(&late)), (false, 0, vec![]));

        // Marked on every reading, and cleared since: it can still count,
        // marked again before today's reading. The one marked instead can't.
        let mut rows = readings("a", "2026-11", 1, 9, 9, "a");
        rows.extend(marked(readings("n", "2026-11", 1, 9, 9, "n")));
        for clients in [[now("a", "a", 9), now("n", "n", 9)], [marked_now("a", "a", 9), now("n", "n", 9)]] {
            let changed = report(&rows, &clients, rule());
            assert_eq!((changed.counts, can_count(&changed)), (false, vec!["n"]));
        }
        // Nor can one added today in the first month, after another was marked.
        let clients = [now("a", "a", 9), now("n", "n", 9), now("new", "new", 9)];
        assert_eq!(can_count(&report(&rows, &clients, new_msp)), vec!["n"]);

        // On the month's first day, any client can count, unless one that
        // left was marked at a reading earlier that day, which stays.
        let first = |rows: &[DayReading]| {
            let clients = [marked_now("a", "a", 9), now("n", "n", 9)];
            let summary = summarize(month("2026-11"), rows, &clients, Some(day("2026-11-01")));
            let report = OwnCompanyReport::new(&summary, rule(), None, None, true);
            (report.counts, can_count(&report).into_iter().map(str::to_owned).collect::<Vec<_>>())
        };
        // An earlier reading of a client that's still here is replaced.
        let earlier = marked(readings("n", "2026-11", 1, 1, 9, "n"));
        assert_eq!(first(&earlier), (true, vec!["a".to_owned(), "n".to_owned()]));
        let left = marked(readings("gone", "2026-11", 1, 1, 9, "gone"));
        assert_eq!(first(&left), (false, vec![]));
    }

    #[test]
    fn an_earlier_month_says_what_its_invoice_said() {
        let mut rows = readings("a", "2026-10", 1, 31, 60, "Acme");
        rows.extend(marked(readings("n", "2026-10", 1, 31, 8, "Northwind")));
        // The client marked now has nothing to do with it.
        let clients = [marked_now("a", "Acme", 60), now("n", "Northwind", 8)];
        let summary = summarize(month("2026-10"), &rows, &clients, None);
        let report = OwnCompanyReport::new(&summary, rule(), None, None, false);
        assert_eq!(report.company.as_deref().map(AsRef::as_ref), Some("n"));
        assert_eq!((report.counts, report.others, report.own, report.free), (true, 1860, 248, 248));
        assert_eq!((report.others_expected, can_count(&report)), (None, vec![]));

        // Its invoice was made with other settings, and its first day free.
        let mut invoice = PlanInvoice {
            uuid: "row".to_owned(),
            org_uuid: None,
            msp_uuid: Some("msp".to_owned().into()),
            month: "2026-10".to_owned(),
            plan: "msp".to_owned(),
            seat_days: 2040 - 100,
            free_days: 1,
            days_in_month: 31,
            prorated: 6258,
            price_cents: 150,
            amount_cents: 9387,
            currency: "usd".to_owned(),
            provider: "standin".to_owned(),
            provider_customer: "cus_1".to_owned(),
            provider_invoice: None,
            created_at: day("2026-11-01").and_hms_opt(0, 35, 0).unwrap(),
            sent_at: None,
            own_free_seat_days: 100,
            ended_days: 0,
        };
        let report = OwnCompanyReport::new(&summary, rule(), None, Some(&invoice), false);
        assert_eq!((report.free_days, report.others, report.own, report.free), (1, 1800, 240, 100));
        invoice.own_free_seat_days = 0;
        let report = OwnCompanyReport::new(&summary, rule(), None, Some(&invoice), false);
        assert_eq!((report.counts, report.free), (true, 0));
    }

    #[test]
    fn the_csv_says_which_is_its_own_company_only_where_this_is_on() {
        let mut rows = readings("a", "2026-11", 1, 30, 60, "Acme");
        rows.extend(marked(readings("n", "2026-11", 1, 30, 8, "Northwind")));
        let summary = summarize(month("2026-11"), &rows, &[], None);
        let report = OwnCompanyReport::new(&summary, rule(), None, None, false);
        assert_eq!(
            csv("2026-11", &summary, Some(&report)),
            "\u{feff}Month,Through,Client,Seat-days,Days in month,Prorated seats,Peak,Today,Own company,Free seats,Other clients' seats,Seats needed\r\n\
             2026-11,2026-11-30,Acme,1800,30,60.00,60,,,,,\r\n\
             2026-11,2026-11-30,Northwind,240,30,8.00,8,,yes,8.00,,\r\n\
             2026-11,2026-11-30,Total,2040,30,68.00,68,,,8.00,60.00,50\r\n"
        );
        // Marked for part of the month: it doesn't count, and it's one of the
        // clients a month with no own company has.
        rows[30].own_company = false;
        let summary = summarize(month("2026-11"), &rows, &[], None);
        let report = OwnCompanyReport::new(&summary, rule(), None, None, false);
        assert_eq!(
            csv("2026-11", &summary, Some(&report)).lines().skip(1).collect::<Vec<_>>(),
            vec![
                "2026-11,2026-11-30,Acme,1800,30,60.00,60,,,,,",
                "2026-11,2026-11-30,Northwind,240,30,8.00,8,,part of the month,,,",
                "2026-11,2026-11-30,Total,2040,30,68.00,68,,,0.00,68.00,50",
            ]
        );
        // Off, the file doesn't mention it, whatever the readings say.
        assert!(csv("2026-11", &summary, None).starts_with(
            "\u{feff}Month,Through,Client,Seat-days,Days in month,Prorated seats,Peak,Today\r\n\
             2026-11,2026-11-30,Acme,1800,30,60.00,60,\r\n"
        ));
    }
}
