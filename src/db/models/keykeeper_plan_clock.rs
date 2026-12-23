// Keykeeper: the trial clock, and what the clock does to a plan by itself
// (DESIGN.md, "Plans and billing": "The trial clock" and "What happens when
// payment stops", in the meta repo).
//
// - The server writes a trial (`free_until` PLAN_TRIAL_DAYS out, reason
//   `trial`) for a new organization, a new MSP's pool, a client the moment it
//   leaves its MSP, and an organization or an MSP found with no row. An
//   organization made as a family starts on Families, any other on Business.
// - The reminders: a trial's 7 and 1 days before `free_until`, and for a plan
//   set to renew, when its payment failed, 3 days before its grace ends, and
//   when it has. Which one is due is worked out from a row and a time
//   (`reminder_due`), and `plan_reminder_sends` sends each to each person who
//   manages the plan once, trying again one that didn't go. Just before each
//   goes, it's looked at again (`ReminderSend::check`): still due, still
//   theirs, to their address then.
// - When the clock moves a plan into another state, the people it reaches
//   are sent the sync notice once (`clock_changes_at`), and once more when
//   only an organization's own owners can open its shared items, 30 days
//   after its plan ended (PLAN_OWNERS_ONLY_DAYS), so open devices drop them
//   then. Each is noted once it went (`SyncNotice::sent`), so a run that
//   stopped before sending it leaves it to the next.
//
// All of it only where plans are enforced: the callers check, and with
// PLANS_ENFORCED off nothing here is called. Nothing here takes a payment or
// talks to a provider, and no request from a signed-in person writes a plan.

use std::collections::HashSet;

use chrono::{NaiveDateTime, TimeDelta, Utc};
use diesel::prelude::*;

use crate::{
    CONFIG,
    api::ApiResult,
    db::{
        DbConn, DbConnInner,
        keykeeper_schema::{msp_clients, msp_staff, msps, org_setups, plan_notices, plan_reminder_sends, plans},
        schema::{organizations, users, users_organizations},
    },
    error::MapResult,
};

use super::{
    MembershipStatus, MembershipType, MspId, MspRole, OrganizationId, UserId,
    keykeeper_plans::{
        Billed, FreeWhy, Plan, PlanName, PlanOwner, PlanState, SetBy, Standing, Terms, find_row, owner_exists,
        owners_only_from, writing_plan,
    },
};

type Query<T> = Result<T, diesel::result::Error>;

/// Runs `insert` in a savepoint of its own and answers whether it wrote
/// anything: false when a row with the same key was there already (written
/// by another request or job at the same moment), which isn't an error.
fn insert_once(conn: &mut DbConnInner, insert: impl FnOnce(&mut DbConnInner) -> Query<usize>) -> Query<bool> {
    match conn.transaction(insert) {
        Ok(written) => Ok(written > 0),
        Err(diesel::result::Error::DatabaseError(diesel::result::DatabaseErrorKind::UniqueViolation, _)) => Ok(false),
        Err(e) => Err(e),
    }
}

/// The trial the server writes for an organization that isn't a family, or
/// an MSP: `days` from `at`, nothing paid.
#[cfg(test)]
fn trial_row(whose: &PlanOwner, at: NaiveDateTime, days: i64) -> Option<Plan> {
    trial_row_of(whose, at, days, false)
}

/// The trial the server writes for an organization or an MSP: `days` from
/// `at`, nothing paid. A person gets none: Free is how a person tries
/// PassBundle. An organization made as a family (`family`) gets Families',
/// with a family's limits from its first day, and is asked to pay for
/// Families (decided by the owner: a family starts on Families limits),
/// billed for the year; any other organization gets Business's.
fn trial_row_of(whose: &PlanOwner, at: NaiveDateTime, days: i64, family: bool) -> Option<Plan> {
    let (org_uuid, msp_uuid, plan) = match whose {
        PlanOwner::Organization(id) if family => (Some(id.clone()), None, PlanName::Families),
        PlanOwner::Organization(id) => (Some(id.clone()), None, PlanName::Business),
        PlanOwner::Msp(id) => (None, Some(id.clone()), PlanName::Msp),
        PlanOwner::User(_) => return None,
    };
    let billed = if family {
        Billed::Prepaid
    } else {
        Billed::ByTheDay
    };
    Some(Plan {
        uuid: crate::util::get_uuid(),
        user_uuid: None,
        org_uuid,
        msp_uuid,
        plan: plan.as_str().to_owned(),
        free_until: at.checked_add_signed(TimeDelta::try_days(days)?),
        free_why: Some(FreeWhy::Trial.as_str().to_owned()),
        standing: Standing::None.as_str().to_owned(),
        until: None,
        renews: false,
        billed: billed.as_str().to_owned(),
        set_by: SetBy::Server.as_str().to_owned(),
        provider: None,
        provider_customer: None,
        provider_subscription: None,
        checked_at: None,
        updated_at: at,
    })
}

/// Gives an organization or an MSP with no row a trial from `at`, and
/// answers the row it has then. A row that's already there is left as it is,
/// and so is a person, who gets no trial, and an owner that doesn't exist.
/// The row is looked for again with the plan's lock held (`writing_plan`),
/// so an operator's save at the same moment is never written over, nor fails.
pub(super) fn start_trial(
    conn: &mut DbConnInner,
    whose: &PlanOwner,
    at: NaiveDateTime,
    days: i64,
) -> Query<Option<Plan>> {
    if let Some(row) = find_row(conn, whose)? {
        return Ok(Some(row));
    }
    let family = match whose {
        PlanOwner::Organization(org) => made_as_family(conn, org)?,
        _ => false,
    };
    let Some(trial) = trial_row_of(whose, at, days, family) else {
        return Ok(None);
    };
    writing_plan(conn, whose, |conn| {
        if let Some(row) = find_row(conn, whose)? {
            return Ok(Some(row));
        }
        if !owner_exists(conn, whose)? {
            return Ok(None);
        }
        insert_once(conn, |conn| diesel::insert_into(plans::table).values(&trial).execute(conn))?;
        find_row(conn, whose)
    })
}

/// Whether the organization was made as a family (`OrgSetup::made_as_family`),
/// on the caller's connection.
fn made_as_family(conn: &mut DbConnInner, org: &OrganizationId) -> Query<bool> {
    Ok(org_setups::table
        .filter(org_setups::org_uuid.eq(org))
        .filter(org_setups::preset.eq(super::FAMILY_PRESET))
        .count()
        .get_result::<i64>(conn)?
        > 0)
}

/// The organization or the MSP was just created: its trial starts now
/// (PLAN_TRIAL_DAYS), Families' for an organization made as a family. Only
/// where plans are enforced.
pub async fn start_trial_now(whose: &PlanOwner, conn: &DbConn) -> ApiResult<()> {
    if !CONFIG.plans_enforced() {
        return Ok(());
    }
    let (at, days) = (Utc::now().naive_utc(), CONFIG.plan_trial_days());
    conn.run(move |conn| {
        start_trial(conn, whose, at, days)?;
        families_from_the_start(conn, whose)
    })
    .await
    .map_res("Error starting a trial")
}

/// Keykeeper: an organization made as a family whose trial was written as
/// Business's in the moment between its making and its being remembered as a
/// family (by the plans' clock, or a sync that found it with no plan): that
/// trial is Families' after all, with the same dates, so a family never
/// starts on Business. Only a trial the server gave that nothing has paid
/// for or changed.
fn families_from_the_start(conn: &mut DbConnInner, whose: &PlanOwner) -> Query<()> {
    let PlanOwner::Organization(org) = whose else {
        return Ok(());
    };
    if !made_as_family(conn, org)? {
        return Ok(());
    }
    writing_plan(conn, whose, |conn| {
        let Some(row) = find_row(conn, whose)? else {
            return Ok(());
        };
        if row.plan == PlanName::Business.as_str()
            && row.set_by == SetBy::Server.as_str()
            && row.free_why.as_deref() == Some(FreeWhy::Trial.as_str())
            && row.standing() == Standing::None
        {
            diesel::update(plans::table.filter(plans::uuid.eq(&row.uuid)))
                .set((plans::plan.eq(PlanName::Families.as_str()), plans::billed.eq(Billed::Prepaid.as_str())))
                .execute(conn)?;
        }
        Ok(())
    })
}

/// An MSP's client its MSP's admins just set to pay directly (DESIGN.md,
/// "Who pays for a client"): with no row of its own, it gets a trial of
/// `days` from `at`; a row it already has (from before it was a client, from
/// leaving an MSP, or from an earlier switch) stays as it is, so switching
/// back and forth never gives more free days. The caller checks that plans
/// are enforced.
pub async fn start_trial_at(whose: &PlanOwner, at: NaiveDateTime, days: i64, conn: &DbConn) -> ApiResult<()> {
    conn.run(move |conn| start_trial(conn, whose, at, days).map(|_| ()).map_res("Error starting a trial")).await
}

/// A client that leaves its MSP gets `days` from `at` to make its own
/// arrangement: its own row's `free_until` moves out to then, unless it was
/// later already, and it gets a trial if it has no row. A plan of its own
/// that's paid for stays paid for.
pub(super) fn left_msp(conn: &mut DbConnInner, org: &OrganizationId, at: NaiveDateTime, days: i64) -> Query<()> {
    let whose = PlanOwner::Organization(org.clone());
    let Some(until) = TimeDelta::try_days(days).and_then(|days| at.checked_add_signed(days)) else {
        return Ok(());
    };
    writing_plan(conn, &whose, |conn| match find_row(conn, &whose)? {
        Some(row) if row.free_until.is_some_and(|free_until| free_until >= until) => Ok(()),
        // Keykeeper: a plan the provider set stays the provider's, so the
        // billing job keeps asking about it and its answers keep counting:
        // the trial is added beside what it says, never in its place
        // (DESIGN.md, "Learning who has paid"). A plan the operator set stays
        // the operator's.
        Some(row) => {
            let set_by = if row.set_by == SetBy::Provider.as_str() {
                SetBy::Provider
            } else if row.set_by == SetBy::Operator.as_str() {
                SetBy::Operator
            } else {
                SetBy::Server
            };
            diesel::update(plans::table.filter(plans::uuid.eq(&row.uuid)))
                .set((
                    plans::free_until.eq(Some(until)),
                    plans::free_why.eq(Some(FreeWhy::Trial.as_str())),
                    plans::set_by.eq(set_by.as_str()),
                    plans::updated_at.eq(at),
                ))
                .execute(conn)
                .map(|_| ())
        }
        None => start_trial(conn, &whose, at, days).map(|_| ()),
    })
}

/// The organization just left its MSP. Only where plans are enforced.
pub async fn after_leaving_msp(org: &OrganizationId, conn: &DbConn) -> ApiResult<()> {
    if !CONFIG.plans_enforced() {
        return Ok(());
    }
    let (at, days) = (Utc::now().naive_utc(), CONFIG.plan_trial_days());
    conn.run(move |conn| {
        left_msp(conn, org, at, days).map_res("Error starting a trial for an organization that left its MSP")
    })
    .await
}

/// Every organization that isn't an MSP's client, and every MSP, with no row
/// gets a trial from `at`: the job finds them, so the clock starts for an
/// organization nobody has opened since enforcement was turned on. A client
/// that pays directly has a plan of its own (pool_clients), so it counts as
/// an organization here.
fn start_missing_trials(conn: &mut DbConnInner, at: NaiveDateTime, days: i64) -> Query<usize> {
    let with_rows: HashSet<String> = plans::table
        .select((plans::org_uuid, plans::msp_uuid))
        .load::<(Option<OrganizationId>, Option<MspId>)>(conn)?
        .into_iter()
        .flat_map(|(org, msp)| [org.map(|id| id.to_string()), msp.map(|id| id.to_string())])
        .flatten()
        .collect();
    let clients = pool_clients(conn)?;
    let mut missing: Vec<PlanOwner> = organizations::table
        .select(organizations::uuid)
        .load::<OrganizationId>(conn)?
        .into_iter()
        .filter(|org| !clients.contains(org) && !with_rows.contains(org.as_ref()))
        .map(PlanOwner::Organization)
        .collect();
    missing.extend(
        msps::table
            .select(msps::uuid)
            .load::<MspId>(conn)?
            .into_iter()
            .filter(|msp| !with_rows.contains(msp.as_ref()))
            .map(PlanOwner::Msp),
    );
    for whose in &missing {
        start_trial(conn, whose, at, days)?;
    }
    Ok(missing.len())
}

/// The reminder emails ("What happens when payment stops").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reminder {
    /// A trial or an offer that ends in 7 days or less, with nothing paid.
    TrialSevenDays,
    /// The same, in a day or less.
    TrialOneDay,
    /// A plan set to renew whose payment failed: in grace, with more than 3
    /// days of it left. Only once the provider has said so, since a renewal
    /// nobody could check keeps the plan in effect.
    PaymentFailed,
    /// A plan set to renew, in grace, whose grace ends in 3 days or less.
    GraceThreeDays,
    /// The same plan, whose grace has ended, or that ended when the provider
    /// gave up on its payment.
    GraceEnded,
}

/// A trial's reminders, in days before it ends.
const TRIAL_FIRST: i64 = 7;
const TRIAL_LAST: i64 = 1;
/// Grace's reminder, in days before it ends.
const GRACE_LAST: i64 = 3;
/// How long after grace ends its email may still go, for a job that didn't
/// run then. Past it, the email would be news to nobody.
const ENDED_LATE: i64 = 7;

impl Reminder {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TrialSevenDays => "trial_7_days",
            Self::TrialOneDay => "trial_1_day",
            Self::PaymentFailed => "payment_failed",
            Self::GraceThreeDays => "grace_3_days",
            Self::GraceEnded => "grace_ended",
        }
    }
}

/// Which reminder is due for `row` at `at`, if any, and the moment it's
/// about: when the free time ends, or the grace. At most one is due at a
/// time, so a job that runs late sends the one that's true now and not the
/// ones it missed.
///
/// - A trial's, while it's a trial that ends with nothing to follow it: not
///   once it's paid for, nor when grace would follow it.
/// - Grace's, while payment is due, for a plan that was set to renew: the
///   failure's, then 3 days before the end.
/// - Grace's end, for such a plan once its grace has ended, unless free time
///   ran on past it, and for one that ended when the provider gave up on its
///   payment (`ended_unpaid`, `ENDED_UNPAID`), whose row no longer renews.
pub fn reminder_due(
    row: &Plan,
    at: NaiveDateTime,
    grace_days: i64,
    ended_unpaid: bool,
) -> Option<(Reminder, NaiveDateTime)> {
    match row.state_at(at, grace_days) {
        PlanState::Trial => {
            let free_until = row.free_until?;
            if row.state_at(free_until, grace_days) != PlanState::Ended {
                return None;
            }
            let left = free_until - at;
            if left <= TimeDelta::days(TRIAL_LAST) {
                Some((Reminder::TrialOneDay, free_until))
            } else if left <= TimeDelta::days(TRIAL_FIRST) {
                Some((Reminder::TrialSevenDays, free_until))
            } else {
                None
            }
        }
        PlanState::PaymentDue => {
            let ends = row.grace_ends(grace_days)?;
            if ends - at <= TimeDelta::days(GRACE_LAST) {
                Some((Reminder::GraceThreeDays, ends))
            } else {
                Some((Reminder::PaymentFailed, ends))
            }
        }
        PlanState::Ended => {
            let ends = row.ends_at(grace_days)?;
            let ended_by_grace = row.grace_ends(grace_days) == Some(ends);
            ((ended_by_grace || ended_unpaid) && at - ends <= TimeDelta::days(ENDED_LATE))
                .then_some((Reminder::GraceEnded, ends))
        }
        PlanState::Active => None,
    }
}

/// What the plans' clock has already done (`plan_notices`).
#[derive(Clone, Debug, PartialEq, Eq, Identifiable, Queryable, Insertable)]
#[diesel(table_name = plan_notices)]
#[diesel(primary_key(plan_uuid, notice, about))]
pub struct PlanNotice {
    pub plan_uuid: String,
    pub notice: String,
    pub about: NaiveDateTime,
    pub sent_at: NaiveDateTime,
}

/// Notes that `notice` about `about` went for the plan, and answers whether
/// it's the first time.
fn note(conn: &mut DbConnInner, plan: &str, notice: &str, about: NaiveDateTime, at: NaiveDateTime) -> Query<bool> {
    let row = PlanNotice {
        plan_uuid: plan.to_owned(),
        notice: notice.to_owned(),
        about,
        sent_at: at,
    };
    insert_once(conn, |conn| diesel::insert_into(plan_notices::table).values(&row).execute(conn))
}

/// Whether `notice` about `about` was noted for the plan.
fn noted(conn: &mut DbConnInner, plan: &str, notice: &str, about: NaiveDateTime) -> Query<bool> {
    let found = plan_notices::table
        .filter(plan_notices::plan_uuid.eq(plan))
        .filter(plan_notices::notice.eq(notice))
        .filter(plan_notices::about.eq(about))
        .count()
        .get_result::<i64>(conn)?;
    Ok(found > 0)
}

/// A plan's owner, from its row.
fn owner_of(row: &Plan) -> Option<PlanOwner> {
    match (&row.user_uuid, &row.org_uuid, &row.msp_uuid) {
        (Some(user), None, None) => Some(PlanOwner::User(user.clone())),
        (None, Some(org), None) => Some(PlanOwner::Organization(org.clone())),
        (None, None, Some(msp)) => Some(PlanOwner::Msp(msp.clone())),
        _ => None,
    }
}

/// The clients an MSP's pool covers: every MSP's client except those the
/// MSP's admins chose to have pay directly, whose own plan applies (DESIGN.md,
/// "Who pays for a client").
fn pool_clients(conn: &mut DbConnInner) -> Query<HashSet<OrganizationId>> {
    Ok(msp_clients::table
        .filter(msp_clients::client_pays.eq(false))
        .select(msp_clients::org_uuid)
        .load::<OrganizationId>(conn)?
        .into_iter()
        .collect())
}

/// The rows the clock looks at: every one but a client's own, which is
/// ignored while its MSP's pool covers it.
fn rows_in_force(conn: &mut DbConnInner) -> Query<Vec<(Plan, PlanOwner)>> {
    let clients = pool_clients(conn)?;
    Ok(plans::table
        .load::<Plan>(conn)?
        .into_iter()
        .filter_map(|row| owner_of(&row).map(|whose| (row, whose)))
        .filter(|(_, whose)| !matches!(whose, PlanOwner::Organization(org) if clients.contains(org)))
        .collect())
}

/// A sync notice the clock owes the people a plan reaches (`clock_changes_at`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncNotice {
    pub whose: PlanOwner,
    plan_uuid: String,
    /// What's noted for the plan once it went: each notice, and what it's
    /// about.
    notes: Vec<(String, NaiveDateTime)>,
}

impl SyncNotice {
    /// The notice went: it's noted, so no later run sends it again. Until
    /// then a later run finds it owed again, so a run that stopped before
    /// sending it never loses it; two runs at once may both send it, which
    /// only has devices sync twice.
    pub async fn sent(&self, at: NaiveDateTime, conn: &DbConn) -> ApiResult<()> {
        let (plan, notes) = (self.plan_uuid.clone(), self.notes.clone());
        conn.run(move |conn| {
            for (notice, about) in &notes {
                note(conn, &plan, notice, *about, at)?;
            }
            Ok::<(), diesel::result::Error>(())
        })
        .await
        .map_res("Error noting a plan's sync notice as sent")
    }
}

/// The plans whose state the clock has moved since they were written, each
/// owed the sync notice once for each state it moves into, until it's noted
/// as sent (`SyncNotice::sent`). A plan's state at the moment it was written
/// is what its writer already told people (the operator's route sends the
/// notice), so only a state that differs from it counts.
fn clock_changes_at(
    conn: &mut DbConnInner,
    at: NaiveDateTime,
    grace_days: i64,
    owners_only_days: i64,
) -> Query<Vec<SyncNotice>> {
    let terms = Terms {
        grace_days,
        owners_only_days,
        ..Terms::from_config()
    };
    let mut changed = Vec::new();
    for (row, whose) in rows_in_force(conn)? {
        let now = row.state_at(at, grace_days);
        // Keykeeper: only an organization's own owners can open its shared
        // items from this moment, so the people it reaches sync once then
        // (DESIGN.md, "What happens when payment stops"). A person's plan has
        // no shared items.
        let owners_only = match (&whose, now) {
            (PlanOwner::Organization(_) | PlanOwner::Msp(_), PlanState::Ended) => {
                owners_only_from(&row, now, &terms).filter(|from| at >= *from)
            }
            _ => None,
        };
        let mut notes = Vec::new();
        if let Some(from) = owners_only
            && !noted(conn, &row.uuid, "owners_only", from)?
        {
            notes.push(("owners_only".to_owned(), from));
        }
        let state = format!("state_{}", now.as_str());
        if now != row.state_at(row.updated_at, grace_days) && !noted(conn, &row.uuid, &state, row.updated_at)? {
            notes.push((state, row.updated_at));
        }
        if !notes.is_empty() {
            changed.push(SyncNotice {
                whose,
                plan_uuid: row.uuid,
                notes,
            });
        }
    }
    Ok(changed)
}

/// A reminder to send: whose plan it is, what for, and to whom.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DueReminder {
    pub plan_uuid: String,
    pub whose: PlanOwner,
    pub reminder: Reminder,
    /// The moment it's about: when the free time ends, or the grace.
    pub about: NaiveDateTime,
    /// The plan as it stands, for the dates in the email.
    pub row: Plan,
    /// The organization's or the MSP's name. None for a person.
    pub name: Option<String>,
    /// How many clients an MSP's pool covers.
    pub clients: usize,
    /// Whoever manages the plan and hasn't had it: the person, an
    /// organization's confirmed owners, or an MSP's admins.
    pub to: Vec<Recipient>,
    /// When this run took it to send (`claim`), so it knows the reminder is
    /// still its own to send when it comes to it (`ReminderSend::check`).
    pub taken_at: NaiveDateTime,
}

impl DueReminder {
    /// The same for every time this reminder is sent to `user`: its plan,
    /// which reminder, what it's about, and the person, hashed so the
    /// message says nothing of them. It's the email's Message-ID, so a mail
    /// app shows one that went twice (a run that stopped after sending it and
    /// before noting it) as the one message.
    pub fn delivery_id(&self, user: &UserId) -> String {
        let about = self.about.format("%Y-%m-%dT%H:%M:%S%.6f");
        let key = format!("{}|{}|{about}|{user}", self.plan_uuid, self.reminder.as_str());
        format!("plan-reminder.{}", crate::crypto::sha256_hex(key.as_bytes()))
    }
}

/// Whoever manages a plan, with their email addresses (the rule in
/// `may_manage`, keykeeper_plans.rs, for a plan that isn't a covered client's).
fn managers(conn: &mut DbConnInner, whose: &PlanOwner) -> Query<Vec<Recipient>> {
    let people: Vec<UserId> = match whose {
        PlanOwner::User(user) => vec![user.clone()],
        PlanOwner::Organization(org) => users_organizations::table
            .filter(users_organizations::org_uuid.eq(org))
            .filter(users_organizations::atype.eq(MembershipType::Owner as i32))
            .filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
            .select(users_organizations::user_uuid)
            .load::<UserId>(conn)?,
        PlanOwner::Msp(msp) => msp_staff::table
            .filter(msp_staff::msp_uuid.eq(msp))
            .filter(msp_staff::role.eq(MspRole::Admin as i32))
            .select(msp_staff::user_uuid)
            .load::<UserId>(conn)?,
    };
    let mut found: Vec<Recipient> = users::table
        .filter(users::uuid.eq_any(people))
        .select((users::uuid, users::email))
        .load::<(UserId, String)>(conn)?
        .into_iter()
        .map(|(user, email)| Recipient {
            user,
            email,
        })
        .collect();
    found.sort_by(|a, b| a.email.cmp(&b.email));
    Ok(found)
}

/// Whom a reminder goes to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recipient {
    pub user: UserId,
    pub email: String,
}

/// How long a run of the job that took a reminder to send has to send it
/// before another run takes it again: the job runs hourly, so the next run
/// after one that stopped.
const CLAIM_FOR: TimeDelta = TimeDelta::minutes(30);

/// Takes the reminder for `user` to send at `at`, and answers whether it's
/// this run's to send: the first time, or when the run that took it before
/// never said it went and has had `CLAIM_FOR`. Never once it went.
fn claim(
    conn: &mut DbConnInner,
    plan: &str,
    reminder: Reminder,
    about: NaiveDateTime,
    user: &UserId,
    at: NaiveDateTime,
) -> Query<bool> {
    let row = (
        plan_reminder_sends::plan_uuid.eq(plan),
        plan_reminder_sends::notice.eq(reminder.as_str()),
        plan_reminder_sends::about.eq(about),
        plan_reminder_sends::user_uuid.eq(user.to_string()),
        plan_reminder_sends::claimed_at.eq(at),
    );
    if insert_once(conn, |conn| diesel::insert_into(plan_reminder_sends::table).values(row).execute(conn))? {
        return Ok(true);
    }
    let taken = diesel::update(
        plan_reminder_sends::table
            .filter(plan_reminder_sends::plan_uuid.eq(plan))
            .filter(plan_reminder_sends::notice.eq(reminder.as_str()))
            .filter(plan_reminder_sends::about.eq(about))
            .filter(plan_reminder_sends::user_uuid.eq(user.to_string()))
            .filter(plan_reminder_sends::sent_at.is_null())
            .filter(plan_reminder_sends::claimed_at.le(at - CLAIM_FOR)),
    )
    .set(plan_reminder_sends::claimed_at.eq(at))
    .execute(conn)?;
    Ok(taken > 0)
}

/// The notice `write_provider_answer` leaves when the provider says a plan set
/// to renew is over after its date (its payment never came, and the provider
/// gave up), about the moment it ended: the row no longer renews, so it's how
/// the clock knows to send the end's email.
pub const ENDED_UNPAID: &str = "ended_unpaid";

/// Whether the provider said the plan ended unpaid at `ends`.
fn ended_unpaid(conn: &mut DbConnInner, plan: &str, ends: Option<NaiveDateTime>) -> Query<bool> {
    let Some(ends) = ends else {
        return Ok(false);
    };
    let found = plan_notices::table
        .filter(plan_notices::plan_uuid.eq(plan))
        .filter(plan_notices::notice.eq(ENDED_UNPAID))
        .filter(plan_notices::about.eq(ends))
        .count()
        .get_result::<i64>(conn)?;
    Ok(found > 0)
}

/// Leaves the `ENDED_UNPAID` notice for `plan`, ended at `ends`, once.
pub fn note_ended_unpaid(conn: &mut DbConnInner, plan: &str, ends: NaiveDateTime, at: NaiveDateTime) -> Query<()> {
    note(conn, plan, ENDED_UNPAID, ends, at).map(drop)
}

/// The reminders due at `at`, each to whoever manages its plan now and
/// hasn't had it, taken by this run to send (`claim`) before it's answered,
/// so none goes twice. Just before each goes it's looked at again
/// (`ReminderSend::check`). Each one sent is marked as sent
/// (`ReminderSend::sent`); one that couldn't be sent, or isn't due to that
/// person any more, is let go (`ReminderSend::release`) and tried at the next
/// run while it's still due, as is one a run took and never said it sent.
fn due_reminders_at(conn: &mut DbConnInner, at: NaiveDateTime, grace_days: i64) -> Query<Vec<DueReminder>> {
    let mut due = Vec::new();
    for (row, whose) in rows_in_force(conn)? {
        let unpaid = ended_unpaid(conn, &row.uuid, row.ends_at(grace_days))?;
        let Some((reminder, about)) = reminder_due(&row, at, grace_days, unpaid) else {
            continue;
        };
        let mut to = Vec::new();
        for recipient in managers(conn, &whose)? {
            if claim(conn, &row.uuid, reminder, about, &recipient.user, at)? {
                to.push(recipient);
            }
        }
        if to.is_empty() {
            continue;
        }
        let (name, clients) = match &whose {
            PlanOwner::User(_) => (None, 0),
            PlanOwner::Organization(org) => (
                organizations::table
                    .filter(organizations::uuid.eq(org))
                    .select(organizations::name)
                    .first::<String>(conn)
                    .optional()?,
                0,
            ),
            PlanOwner::Msp(msp) => {
                let name =
                    msps::table.filter(msps::uuid.eq(msp)).select(msps::name).first::<String>(conn).optional()?;
                let clients = msp_clients::table
                    .filter(msp_clients::msp_uuid.eq(msp))
                    .filter(msp_clients::client_pays.eq(false))
                    .count()
                    .get_result::<i64>(conn)?;
                (name, usize::try_from(clients).unwrap_or(0))
            }
        };
        due.push(DueReminder {
            plan_uuid: row.uuid.clone(),
            whose,
            reminder,
            about,
            row,
            name,
            clients,
            to,
            taken_at: at,
        });
    }
    Ok(due)
}

/// Removes what the clock noted about rows that are gone (their owner was
/// deleted, or the operator removed the row), in one statement: it looks at
/// the plans as it deletes, so a plan written and noted by another run of the
/// clock at the same moment keeps its notes, where looking first and
/// deleting after forgot them as a gone plan's.
fn forget_gone(conn: &mut DbConnInner) -> Query<usize> {
    diesel::delete(
        plan_reminder_sends::table.filter(plan_reminder_sends::plan_uuid.ne_all(plans::table.select(plans::uuid))),
    )
    .execute(conn)?;
    diesel::delete(plan_notices::table.filter(plan_notices::plan_uuid.ne_all(plans::table.select(plans::uuid))))
        .execute(conn)
}

/// One run of the plans' clock, handed a time: trials for whatever has no
/// row, then the plans the clock moved (for the sync notice, noted once the
/// caller sent it), then the reminders due (for the emails), each taken so
/// none goes twice.
pub async fn run_clock(at: NaiveDateTime, conn: &DbConn) -> ApiResult<(Vec<SyncNotice>, Vec<DueReminder>)> {
    let (grace_days, owners_only_days, trial_days) =
        (CONFIG.plan_grace_days(), CONFIG.plan_owners_only_days(), CONFIG.plan_trial_days());
    let mail = CONFIG.mail_enabled();
    conn.run(move |conn| {
        clock_at(conn, at, grace_days, owners_only_days, trial_days, mail).map_res("Error running the plans' clock")
    })
    .await
}

fn clock_at(
    conn: &mut DbConnInner,
    at: NaiveDateTime,
    grace_days: i64,
    owners_only_days: i64,
    trial_days: i64,
    mail: bool,
) -> Query<(Vec<SyncNotice>, Vec<DueReminder>)> {
    start_missing_trials(conn, at, trial_days)?;
    forget_gone(conn)?;
    let changed = clock_changes_at(conn, at, grace_days, owners_only_days)?;
    let due = if mail {
        due_reminders_at(conn, at, grace_days)?
    } else {
        Vec::new()
    };
    Ok((changed, due))
}

/// The reminder for `user`, looked at again just before it goes, at `at`
/// (`ReminderSend::check`).
fn check_before_sending(
    conn: &mut DbConnInner,
    due: &DueReminder,
    user: &UserId,
    at: NaiveDateTime,
    grace_days: i64,
) -> Query<BeforeSending> {
    let ours = plan_reminder_sends::table
        .filter(plan_reminder_sends::plan_uuid.eq(&due.plan_uuid))
        .filter(plan_reminder_sends::notice.eq(due.reminder.as_str()))
        .filter(plan_reminder_sends::about.eq(due.about))
        .filter(plan_reminder_sends::user_uuid.eq(user.to_string()))
        .filter(plan_reminder_sends::sent_at.is_null())
        .filter(plan_reminder_sends::claimed_at.eq(due.taken_at))
        .count()
        .get_result::<i64>(conn)?;
    if ours == 0 {
        return Ok(BeforeSending::NotOurs);
    }
    // The plan as it stands: still there, still in force (not a client's own
    // row while its MSP's pool covers it), with the same reminder due about
    // the same moment.
    let Some(row) = plans::table.filter(plans::uuid.eq(&due.plan_uuid)).first::<Plan>(conn).optional()? else {
        return Ok(BeforeSending::LetGo);
    };
    let Some(whose) = owner_of(&row) else {
        return Ok(BeforeSending::LetGo);
    };
    if let PlanOwner::Organization(org) = &whose {
        let covered = msp_clients::table
            .filter(msp_clients::org_uuid.eq(org))
            .filter(msp_clients::client_pays.eq(false))
            .count()
            .get_result::<i64>(conn)?;
        if covered > 0 {
            return Ok(BeforeSending::LetGo);
        }
    }
    let unpaid = ended_unpaid(conn, &row.uuid, row.ends_at(grace_days))?;
    if reminder_due(&row, at, grace_days, unpaid) != Some((due.reminder, due.about)) {
        return Ok(BeforeSending::LetGo);
    }
    // The person still manages it, at their address now.
    Ok(match managers(conn, &whose)?.into_iter().find(|manager| manager.user == *user) {
        Some(manager) => BeforeSending::Send(manager.email),
        None => BeforeSending::LetGo,
    })
}

/// What a reminder this run took finds when it comes to send it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BeforeSending {
    /// Still this run's, still due for the plan as it stands, and the person
    /// still manages it: send it now, to this address, theirs now.
    Send(String),
    /// Not to them any more: the plan is gone, paid, or has another reminder
    /// due, or they no longer manage it. Let it go (`ReminderSend::release`),
    /// so it goes to them at a later run if it's due to them again.
    LetGo,
    /// Another run has taken it since (this one took longer than `CLAIM_FOR`),
    /// or it went: that's for the other run.
    NotOurs,
}

/// One reminder to one person (`plan_reminder_sends`).
pub struct ReminderSend;

impl ReminderSend {
    /// Looks again at the reminder for `user`, as things stand at `at`, just
    /// before it goes: whether this run still holds it, whether the plan
    /// still has it due about the same moment, and whether they still manage
    /// the plan, with their address now. A plan paid, an owner removed, or a
    /// run that stalled while another took it over, between taking it and
    /// sending it, sends nothing.
    pub async fn check(
        due: &DueReminder,
        user: &UserId,
        at: NaiveDateTime,
        grace_days: i64,
        conn: &DbConn,
    ) -> ApiResult<BeforeSending> {
        let (due, user) = (due.clone(), user.clone());
        conn.run(move |conn| {
            conn.transaction(|conn| check_before_sending(conn, &due, &user, at, grace_days))
                .map_res("Error looking again at a reminder before sending it")
        })
        .await
    }

    /// The reminder went to `user` at `at`: it never goes to them again.
    pub async fn sent(due: &DueReminder, user: &UserId, at: NaiveDateTime, conn: &DbConn) -> ApiResult<()> {
        let (plan, notice, about, user) = (due.plan_uuid.clone(), due.reminder.as_str(), due.about, user.clone());
        conn.run(move |conn| {
            diesel::update(
                plan_reminder_sends::table
                    .filter(plan_reminder_sends::plan_uuid.eq(plan))
                    .filter(plan_reminder_sends::notice.eq(notice))
                    .filter(plan_reminder_sends::about.eq(about))
                    .filter(plan_reminder_sends::user_uuid.eq(user.to_string())),
            )
            .set(plan_reminder_sends::sent_at.eq(Some(at)))
            .execute(conn)
            .map(drop)
            .map_res("Error noting a reminder as sent")
        })
        .await
    }

    /// The reminder couldn't be sent to `user`, or isn't theirs to have now:
    /// the next run tries again, while it's still due and they still manage
    /// the plan. Only while this run still holds it: one another run took
    /// over is that run's.
    pub async fn release(due: &DueReminder, user: &UserId, conn: &DbConn) -> ApiResult<()> {
        let (plan, notice, about, user) = (due.plan_uuid.clone(), due.reminder.as_str(), due.about, user.clone());
        let taken_at = due.taken_at;
        conn.run(move |conn| {
            diesel::delete(
                plan_reminder_sends::table
                    .filter(plan_reminder_sends::plan_uuid.eq(plan))
                    .filter(plan_reminder_sends::notice.eq(notice))
                    .filter(plan_reminder_sends::about.eq(about))
                    .filter(plan_reminder_sends::user_uuid.eq(user.to_string()))
                    .filter(plan_reminder_sends::sent_at.is_null())
                    .filter(plan_reminder_sends::claimed_at.eq(taken_at)),
            )
            .execute(conn)
            .map(drop)
            .map_res("Error letting a reminder go")
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Noon on March 1, 2027.
    fn noon() -> NaiveDateTime {
        chrono::NaiveDate::from_ymd_opt(2027, 3, 1).unwrap().and_hms_opt(12, 0, 0).unwrap()
    }

    fn second() -> TimeDelta {
        TimeDelta::seconds(1)
    }

    fn days(n: i64) -> TimeDelta {
        TimeDelta::days(n)
    }

    const GRACE: i64 = 14;

    fn trial(ends: NaiveDateTime) -> Plan {
        trial_row(&PlanOwner::Organization("acme".to_owned().into()), ends - days(30), 30).unwrap()
    }

    fn paid(until: NaiveDateTime, renews: bool) -> Plan {
        Plan {
            free_until: None,
            free_why: None,
            standing: Standing::Until.as_str().to_owned(),
            until: Some(until),
            renews,
            ..trial(noon())
        }
    }

    #[test]
    fn the_server_writes_a_business_trial_for_an_organization_and_a_pool_and_none_for_a_person() {
        let org = trial_row(&PlanOwner::Organization("acme".to_owned().into()), noon(), 30).unwrap();
        assert_eq!(org.org_uuid.as_ref().map(ToString::to_string).as_deref(), Some("acme"));
        assert_eq!((org.user_uuid.as_ref(), org.msp_uuid.as_ref()), (None, None));
        assert_eq!(org.plan, "business");
        assert_eq!(org.free_until, Some(noon() + days(30)));
        assert_eq!(org.free_why.as_deref(), Some("trial"));
        assert_eq!((org.standing.as_str(), org.until, org.renews), ("none", None, false));
        assert_eq!((org.set_by.as_str(), org.updated_at), ("server", noon()));
        assert_eq!(org.state_at(noon(), GRACE), PlanState::Trial);
        assert_eq!(org.state_at(noon() + days(30) - second(), GRACE), PlanState::Trial);
        // No grace after a trial.
        assert_eq!(org.state_at(noon() + days(30), GRACE), PlanState::Ended);

        let pool = trial_row(&PlanOwner::Msp("northwind".to_owned().into()), noon(), 30).unwrap();
        assert_eq!(pool.plan, "msp");
        assert_eq!(pool.msp_uuid.as_ref().map(ToString::to_string).as_deref(), Some("northwind"));
        assert_eq!(pool.free_until, Some(noon() + days(30)));

        assert_eq!(trial_row(&PlanOwner::User("ana".to_owned().into()), noon(), 30), None);
        // The setting's length, and a length too long to add is no trial.
        assert_eq!(
            trial_row(&PlanOwner::Organization("acme".to_owned().into()), noon(), 7).unwrap().free_until,
            Some(noon() + days(7))
        );
        assert_eq!(trial_row(&PlanOwner::Organization("acme".to_owned().into()), noon(), i64::MAX), None);
    }

    #[test]
    fn a_trials_reminders_come_7_days_and_1_day_before_it_ends() {
        let ends = noon();
        let row = trial(ends);
        let due = |at: NaiveDateTime| reminder_due(&row, at, GRACE, false);

        assert_eq!(due(ends - days(30)), None);
        assert_eq!(due(ends - days(7) - second()), None);
        assert_eq!(due(ends - days(7)), Some((Reminder::TrialSevenDays, ends)));
        assert_eq!(due(ends - days(1) - second()), Some((Reminder::TrialSevenDays, ends)));
        assert_eq!(due(ends - days(1)), Some((Reminder::TrialOneDay, ends)));
        assert_eq!(due(ends - second()), Some((Reminder::TrialOneDay, ends)));
        // At its end and after, nothing: a trial ends with no email of its own.
        assert_eq!(due(ends), None);
        assert_eq!(due(ends + days(1)), None);

        // An offer's free months get the same reminders.
        let offer = Plan {
            free_why: Some("offer".to_owned()),
            ..row.clone()
        };
        assert_eq!(reminder_due(&offer, ends - days(3), GRACE, false), Some((Reminder::TrialSevenDays, ends)));

        // Paid for during the trial: no reminder, since nothing stops.
        let paying = Plan {
            standing: "open".to_owned(),
            renews: true,
            ..row.clone()
        };
        assert_eq!(reminder_due(&paying, ends - days(3), GRACE, false), None);
        let paid_past_it = Plan {
            standing: "until".to_owned(),
            until: Some(ends + days(300)),
            ..row.clone()
        };
        assert_eq!(reminder_due(&paid_past_it, ends - second(), GRACE, false), None);
        // Free time over a payment that's due, where grace runs on past it:
        // nothing stops at its end either, so no trial reminder.
        let grace_after = Plan {
            standing: "until".to_owned(),
            until: Some(ends - days(5)),
            renews: true,
            ..row
        };
        assert_eq!(grace_after.state_at(ends - days(3), GRACE), PlanState::Trial);
        assert_eq!(reminder_due(&grace_after, ends - days(3), GRACE, false), None);
    }

    #[test]
    fn grace_has_its_reminders_at_the_failure_3_days_before_it_ends_and_when_it_has() {
        let until = noon();
        // The provider said the payment failed, the moment it was due.
        let row = Plan {
            set_by: SetBy::Provider.as_str().to_owned(),
            checked_at: Some(until),
            ..paid(until, true)
        };
        let grace_ends = until + days(GRACE);
        let due = |at: NaiveDateTime| reminder_due(&row, at, GRACE, false);

        assert_eq!(due(until), None);
        assert_eq!(due(until + second()), Some((Reminder::PaymentFailed, grace_ends)));
        assert_eq!(due(grace_ends - days(3) - second()), Some((Reminder::PaymentFailed, grace_ends)));
        assert_eq!(due(grace_ends - days(3)), Some((Reminder::GraceThreeDays, grace_ends)));
        assert_eq!(due(grace_ends), Some((Reminder::GraceThreeDays, grace_ends)));
        assert_eq!(due(grace_ends + second()), Some((Reminder::GraceEnded, grace_ends)));
        assert_eq!(due(grace_ends + days(7)), Some((Reminder::GraceEnded, grace_ends)));
        // A week late, it would be news to nobody.
        assert_eq!(due(grace_ends + days(7) + second()), None);

        // The grace is the setting's.
        assert_eq!(reminder_due(&row, until + days(5), 7, false), Some((Reminder::GraceThreeDays, until + days(7))));
        // With none, the plan ends at until, and that email goes.
        assert_eq!(reminder_due(&row, until + second(), 0, false), Some((Reminder::GraceEnded, until)));

        // A renewal nobody could check since its date: nothing, since nothing
        // stops until the provider answers.
        let unchecked = Plan {
            checked_at: Some(until - days(1)),
            ..row.clone()
        };
        for at in [until + second(), grace_ends, grace_ends + days(1)] {
            assert_eq!(reminder_due(&unchecked, at, GRACE, false), None, "{at}");
        }

        // The provider gave up on the payment on the grace's last day, before
        // the clock ran: the row ends then and no longer renews, and the end's
        // email still goes, once the provider's word is noted.
        let gave_up = Plan {
            until: Some(grace_ends),
            renews: false,
            checked_at: Some(grace_ends),
            ..row.clone()
        };
        assert_eq!(
            reminder_due(&gave_up, grace_ends + second(), GRACE, true),
            Some((Reminder::GraceEnded, grace_ends))
        );
        assert_eq!(reminder_due(&gave_up, grace_ends + second(), GRACE, false), None);
        assert_eq!(reminder_due(&gave_up, grace_ends + days(8), GRACE, true), None);

        // A plan someone canceled ends as they chose, with no email.
        let canceled = paid(until, false);
        for at in [until - days(2), until + second(), until + days(2)] {
            assert_eq!(reminder_due(&canceled, at, GRACE, false), None, "{at}");
        }
        // Good with no end: nothing.
        let open = Plan {
            standing: "open".to_owned(),
            until: None,
            ..row.clone()
        };
        assert_eq!(reminder_due(&open, until + days(400), GRACE, false), None);
        // Free time that runs past grace ends it, not grace: no grace email.
        let free_later = Plan {
            free_until: Some(grace_ends + days(10)),
            free_why: Some("offer".to_owned()),
            ..row
        };
        assert_eq!(reminder_due(&free_later, grace_ends + second(), GRACE, false), None);
        assert_eq!(
            reminder_due(&free_later, grace_ends + days(4), GRACE, false),
            Some((Reminder::TrialSevenDays, grace_ends + days(10)))
        );
        assert_eq!(reminder_due(&free_later, grace_ends + days(10) + second(), GRACE, false), None);
    }
}

// With a database: the trial clock's writes, and what the clock finds due.
#[cfg(all(test, sqlite))]
mod database_tests {
    use super::*;
    use crate::db::{
        DbPool,
        models::{Membership, Msp, MspClient, MspStaff, Organization, PlanWrite, User},
    };

    /// Noon on March 1, 2027.
    fn noon() -> NaiveDateTime {
        chrono::NaiveDate::from_ymd_opt(2027, 3, 1).unwrap().and_hms_opt(12, 0, 0).unwrap()
    }

    fn second() -> TimeDelta {
        TimeDelta::seconds(1)
    }

    fn days(n: i64) -> TimeDelta {
        TimeDelta::days(n)
    }

    const GRACE: i64 = 14;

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

    async fn owner_of_org(user: &User, org: &Organization, conn: &DbConn) {
        let mut member = Membership::new(user.uuid.clone(), org.uuid.clone(), None);
        member.atype = MembershipType::Owner as i32;
        member.status = MembershipStatus::Confirmed as i32;
        member.save(conn).await.unwrap();
    }

    async fn take_on(msp: &Msp, org: &Organization, conn: &DbConn) {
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
    }

    fn of_org(org: &Organization) -> PlanOwner {
        PlanOwner::Organization(org.uuid.clone())
    }

    async fn row_of(whose: &PlanOwner, conn: &DbConn) -> Option<Plan> {
        Plan::find(whose, conn).await.unwrap()
    }

    /// The job sent each reminder that was due to each person it was for.
    async fn sent_all(due: &[DueReminder], at: NaiveDateTime, conn: &DbConn) {
        for reminder in due {
            for to in &reminder.to {
                ReminderSend::sent(reminder, &to.user, at, conn).await.unwrap();
            }
        }
    }

    /// A run of the clock, and its sync notices sent, as the job sends them.
    async fn clock(at: NaiveDateTime, conn: &DbConn) -> (Vec<PlanOwner>, Vec<DueReminder>) {
        let (notices, due) = conn.run(move |conn| clock_at(conn, at, GRACE, 30, 30, true)).await.unwrap();
        for notice in &notices {
            notice.sent(at, conn).await.unwrap();
        }
        (notices.into_iter().map(|notice| notice.whose).collect(), due)
    }

    #[rocket::async_test]
    async fn a_trial_starts_once_and_never_over_a_row_thats_there() {
        let conn = DbPool::for_test().await;
        let acme = organization("Acme", &conn).await;
        let whose = of_org(&acme);

        let first = conn.run(|conn| start_trial(conn, &whose, noon(), 30)).await.unwrap().unwrap();
        assert_eq!(first.free_until, Some(noon() + days(30)));
        // Found again later: the same trial, not a new one.
        let again = conn.run(|conn| start_trial(conn, &whose, noon() + days(10), 30)).await.unwrap().unwrap();
        assert_eq!(again, first);
        // An owner that doesn't exist, and a person, get none.
        let nobody = PlanOwner::Organization("nobody".to_owned().into());
        assert_eq!(conn.run(move |conn| start_trial(conn, &nobody, noon(), 30)).await.unwrap(), None);
        let ana = person("ana", &conn).await;
        let hers = PlanOwner::User(ana.uuid.clone());
        assert_eq!(conn.run(move |conn| start_trial(conn, &hers, noon(), 30)).await.unwrap(), None);
    }

    /// An organization made as a family starts on Families' trial, with a
    /// family's limits from its first day and Families to pay for; any other
    /// organization starts on Business's. Both when it's made and when the
    /// clock finds one with no plan.
    #[rocket::async_test]
    async fn a_family_starts_on_families_and_any_other_organization_on_business() {
        let conn = DbPool::for_test().await;
        let rivera = organization("Rivera family", &conn).await;
        crate::db::models::OrgSetup::new(
            rivera.uuid.clone(),
            Some(crate::db::models::FAMILY_PRESET.to_owned()),
            None,
            false,
        )
        .unwrap()
        .insert(&conn)
        .await
        .unwrap();
        let acme = organization("Acme", &conn).await;
        let started = noon();
        let whose = of_org(&rivera);
        conn.run(move |conn| start_trial(conn, &whose, started, 30)).await.unwrap();
        clock(started, &conn).await;

        let family = row_of(&of_org(&rivera), &conn).await.unwrap();
        assert_eq!(
            (family.plan.as_str(), family.free_until, family.free_why.as_deref(), family.billed.as_str()),
            ("families", Some(started + days(30)), Some("trial"), "prepaid")
        );
        assert_eq!(family.state_at(started + days(1), GRACE), PlanState::Trial);
        let business = row_of(&of_org(&acme), &conn).await.unwrap();
        assert_eq!((business.plan.as_str(), business.free_why.as_deref()), ("business", Some("trial")));
        assert_eq!(business.free_until, Some(started + days(30)));

        // The family's people limit is a family's from its first day.
        let terms = Terms::from_config();
        let plan =
            conn.run(move |conn| super::super::keykeeper_plans::adding_to(conn, &rivera.uuid, true)).await.unwrap();
        assert_eq!(plan.limit, Some(terms.families_people));
        let other =
            conn.run(move |conn| super::super::keykeeper_plans::adding_to(conn, &acme.uuid, true)).await.unwrap();
        assert_eq!(other.limit, None);
    }

    /// A family is written with its organization, so a making that stops
    /// right after (before its trial is started) still leaves a family: the
    /// clock, finding it with no plan, gives it Families' trial, and every
    /// read after says so.
    #[rocket::async_test]
    async fn a_family_whose_making_stopped_is_still_a_family() {
        let conn = DbPool::for_test().await;
        let rivera = Organization::new("Rivera family".to_owned(), "billing@example.test", None, None);
        let setup = crate::db::models::OrgSetup::new(
            rivera.uuid.clone(),
            Some(crate::db::models::FAMILY_PRESET.to_owned()),
            None,
            false,
        )
        .unwrap();
        rivera.insert_new_with(&conn, move |c| setup.insert_in(c)).await.unwrap();
        // The making stopped here. The clock runs.
        clock(noon(), &conn).await;
        for _ in 0..2 {
            let row = row_of(&of_org(&rivera), &conn).await.unwrap();
            assert_eq!(
                (row.plan.as_str(), row.billed.as_str(), row.free_why.as_deref(), row.free_until),
                ("families", "prepaid", Some("trial"), Some(noon() + days(30)))
            );
        }
    }

    /// A family whose trial was written as Business's in the moment between
    /// its making and its being remembered as a family (the clock, or a sync
    /// that found it with no plan) gets Families' all the same, with the same
    /// dates; a trial anything paid for or changed stays as it is.
    #[rocket::async_test]
    async fn a_family_never_starts_on_business_even_when_the_clock_got_there_first() {
        let conn = DbPool::for_test().await;
        let rivera = organization("Rivera family", &conn).await;
        let started = noon();
        // The clock finds it before it's remembered as a family.
        clock(started, &conn).await;
        let first = row_of(&of_org(&rivera), &conn).await.unwrap();
        assert_eq!(first.plan, "business");
        crate::db::models::OrgSetup::new(
            rivera.uuid.clone(),
            Some(crate::db::models::FAMILY_PRESET.to_owned()),
            None,
            false,
        )
        .unwrap()
        .insert(&conn)
        .await
        .unwrap();
        let whose = of_org(&rivera);
        conn.run(move |conn| families_from_the_start(conn, &whose)).await.unwrap();
        let row = row_of(&of_org(&rivera), &conn).await.unwrap();
        assert_eq!(
            (row.plan.as_str(), row.billed.as_str(), row.free_until, row.free_why.as_deref()),
            ("families", "prepaid", first.free_until, Some("trial"))
        );

        // A Business trial the operator gave, for a family, stays.
        let other = organization("Okafor family", &conn).await;
        crate::db::models::OrgSetup::new(
            other.uuid.clone(),
            Some(crate::db::models::FAMILY_PRESET.to_owned()),
            None,
            false,
        )
        .unwrap()
        .insert(&conn)
        .await
        .unwrap();
        let by_hand = PlanWrite {
            plan: PlanName::Business,
            free_until: Some(started + days(60)),
            free_why: Some(FreeWhy::Trial),
            standing: Standing::None,
            until: None,
            renews: false,
            billed: Billed::ByTheDay,
        };
        Plan::set(&of_org(&other), by_hand, SetBy::Operator, &conn).await.unwrap();
        let whose = of_org(&other);
        conn.run(move |conn| families_from_the_start(conn, &whose)).await.unwrap();
        assert_eq!(row_of(&of_org(&other), &conn).await.unwrap().plan, "business");
    }

    #[rocket::async_test]
    async fn a_client_that_leaves_its_msp_gets_30_days_from_that_moment() {
        let conn = DbPool::for_test().await;
        let left = noon();
        let bare = organization("Bare", &conn).await;
        let ended = organization("Ended", &conn).await;
        let paying = organization("Paying", &conn).await;
        let offered = organization("Offered", &conn).await;
        let until = left + days(30);

        // No row of its own: a trial, from the moment it leaves.
        let id = bare.uuid.clone();
        conn.run(move |conn| left_msp(conn, &id, left, 30)).await.unwrap();
        let row = row_of(&of_org(&bare), &conn).await.unwrap();
        assert_eq!(
            (row.plan.as_str(), row.free_until, row.free_why.as_deref()),
            ("business", Some(until), Some("trial"))
        );
        assert_eq!(row.state_at(until - second(), GRACE), PlanState::Trial);
        assert_eq!(row.state_at(until, GRACE), PlanState::Ended);

        // A row of its own that ended long ago: 30 days on it, still the
        // operator's.
        let old = PlanWrite {
            plan: PlanName::Business,
            free_until: None,
            free_why: None,
            standing: Standing::Until,
            until: Some(left - days(400)),
            renews: false,
            billed: Billed::ByHand,
        };
        Plan::set(&of_org(&ended), old.clone(), SetBy::Operator, &conn).await.unwrap();
        let id = ended.uuid.clone();
        conn.run(move |conn| left_msp(conn, &id, left, 30)).await.unwrap();
        let row = row_of(&of_org(&ended), &conn).await.unwrap();
        assert_eq!(
            (row.free_until, row.free_why.as_deref(), row.set_by.as_str()),
            (Some(until), Some("trial"), "operator")
        );
        assert_eq!(row.until, Some(left - days(400)));
        assert_eq!(row.state_at(left, GRACE), PlanState::Trial);

        // One that's paid stays paid, with the 30 days beside it.
        let paid_for = PlanWrite {
            standing: Standing::Open,
            until: None,
            renews: true,
            ..old.clone()
        };
        Plan::set(&of_org(&paying), paid_for, SetBy::Operator, &conn).await.unwrap();
        let id = paying.uuid.clone();
        conn.run(move |conn| left_msp(conn, &id, left, 30)).await.unwrap();
        assert_eq!(
            row_of(&of_org(&paying), &conn).await.unwrap().state_at(until + days(100), GRACE),
            PlanState::Active
        );

        // Free time that runs later already is left as it is.
        let later = PlanWrite {
            free_until: Some(left + days(90)),
            free_why: Some(FreeWhy::Offer),
            standing: Standing::None,
            until: None,
            ..old
        };
        let written = Plan::set(&of_org(&offered), later, SetBy::Operator, &conn).await.unwrap().unwrap().1;
        let id = offered.uuid.clone();
        conn.run(move |conn| left_msp(conn, &id, left, 30)).await.unwrap();
        assert_eq!(row_of(&of_org(&offered), &conn).await.unwrap(), written);
    }

    /// A client that leaves its MSP with a plan of its own the provider set
    /// (a card on file, billed by the day) gets its 30 days beside it, and the
    /// plan stays the provider's: when the card goes, the trial is what's left,
    /// and then the plan ends on its date.
    #[rocket::async_test]
    async fn a_plan_the_provider_set_stays_the_providers_when_its_client_leaves() {
        let conn = DbPool::for_test().await;
        let left = noon();
        let shop = organization("Shop", &conn).await;
        let whose = of_org(&shop);
        let open = crate::db::models::ProviderAnswer::new(
            PlanName::Business,
            Standing::Open,
            None,
            true,
            Billed::ByTheDay,
            None,
        )
        .unwrap();
        crate::db::models::write_provider_answer(&whose, "standin", "cus_shop", Some(&open), left - days(40), &conn)
            .await
            .unwrap();
        let id = shop.uuid.clone();
        conn.run(move |conn| left_msp(conn, &id, left, 30)).await.unwrap();
        let row = row_of(&whose, &conn).await.unwrap();
        assert_eq!((row.set_by.as_str(), row.free_until), ("provider", Some(left + days(30))));
        assert!(
            crate::db::models::plans_a_provider_set("standin", &conn)
                .await
                .unwrap()
                .iter()
                .any(|(owner, customer, _, _)| *owner == whose && customer == "cus_shop")
        );
        // The card goes: the provider's word counts, and the trial is left.
        crate::db::models::write_provider_answer(&whose, "standin", "cus_shop", None, left + days(1), &conn)
            .await
            .unwrap();
        let row = row_of(&whose, &conn).await.unwrap();
        assert_eq!(row.state_at(left + days(2), GRACE), PlanState::Trial);
        assert_eq!(row.state_at(left + days(30), GRACE), PlanState::Ended);
    }

    /// A client that leaves its MSP keeps its 30 days, and its people their
    /// shared items, whatever the provider says of a Families year it paid
    /// for before: one over 60 days ago, or one still in effect for three
    /// more days. Only a payment the plan didn't know of ends a trial. An
    /// operator's plan stays the operator's.
    #[rocket::async_test]
    async fn leaving_an_msp_after_an_earlier_families_year_keeps_its_30_days() {
        use crate::db::models::{PaidAndEnded, ProviderAnswer, write_provider_answer};
        let conn = DbPool::for_test().await;
        let left = noon();
        let families = |standing: Standing, until: Option<NaiveDateTime>, renews: bool| {
            ProviderAnswer::new(
                PlanName::Families,
                standing,
                until,
                renews,
                Billed::Prepaid,
                Some("sub_old".to_owned()),
            )
            .unwrap()
        };

        // A year over 60 days ago: the 30 days stay, and so do its people's
        // shared items, read after read.
        let shop = organization("Families Shop", &conn).await;
        let member = person("shop-member", &conn).await;
        let mut place = Membership::new(member.uuid.clone(), shop.uuid.clone(), None);
        place.status = MembershipStatus::Confirmed as i32;
        place.save(&conn).await.unwrap();
        let whose = of_org(&shop);
        let over = families(Standing::None, None, false).ended(Some(PaidAndEnded {
            plan: PlanName::Families,
            at: left - days(60),
            subscription: Some("sub_old".to_owned()),
        }));
        write_provider_answer(&whose, "stripe", "cus_shop", Some(&over), left - days(60), &conn).await.unwrap();
        let id = shop.uuid.clone();
        conn.run(move |conn| left_msp(conn, &id, left, 30)).await.unwrap();
        for at in [left + TimeDelta::minutes(5), left + days(1)] {
            write_provider_answer(&whose, "stripe", "cus_shop", Some(&over), at, &conn).await.unwrap();
            let row = row_of(&whose, &conn).await.unwrap();
            assert_eq!(row.free_until, Some(left + days(30)), "{at}");
            assert_eq!(row.state_at(left + days(1), GRACE), PlanState::Trial, "{at}");
            let plan = super::super::plan_at(&whose, Some(&member.uuid), left + days(1), &conn).await.unwrap();
            assert!(plan.shared_items_open, "{at}");
        }

        // A year still in effect for three more days: the 30 days stay.
        let still = organization("Families Still", &conn).await;
        let whose = of_org(&still);
        let ending = families(Standing::Until, Some(left + days(3)), false);
        write_provider_answer(&whose, "stripe", "cus_still", Some(&ending), left - days(300), &conn).await.unwrap();
        let id = still.uuid.clone();
        conn.run(move |conn| left_msp(conn, &id, left, 30)).await.unwrap();
        write_provider_answer(&whose, "stripe", "cus_still", Some(&ending), left + TimeDelta::minutes(5), &conn)
            .await
            .unwrap();
        let row = row_of(&whose, &conn).await.unwrap();
        assert_eq!(row.free_until, Some(left + days(30)));
        assert_eq!(row.state_at(left + days(10), GRACE), PlanState::Trial);

        // A payment for Families made after leaving ends the trial, as paying
        // during any trial does.
        let paid = ProviderAnswer::new(
            PlanName::Families,
            Standing::Until,
            Some(left + days(365)),
            true,
            Billed::Prepaid,
            Some("sub_new".to_owned()),
        )
        .unwrap();
        write_provider_answer(&whose, "stripe", "cus_still", Some(&paid), left + days(2), &conn).await.unwrap();
        let row = row_of(&whose, &conn).await.unwrap();
        assert_eq!((row.free_until, row.free_why), (None, None));

        // An operator's plan stays the operator's when its client leaves.
        let set = organization("Operator Set", &conn).await;
        let whose = of_org(&set);
        let write = PlanWrite {
            plan: PlanName::Business,
            free_until: None,
            free_why: None,
            standing: Standing::Until,
            until: Some(left + days(5)),
            renews: false,
            billed: Billed::ByTheDay,
        };
        Plan::set(&whose, write, SetBy::Operator, &conn).await.unwrap();
        let id = set.uuid.clone();
        conn.run(move |conn| left_msp(conn, &id, left, 30)).await.unwrap();
        assert_eq!(row_of(&whose, &conn).await.unwrap().set_by, "operator");
    }

    /// A client leaving its MSP has its 30 days written in a transaction that
    /// waits for a write in progress elsewhere instead of failing, with a row
    /// of its own or without one. Inside a transaction the caller holds (a
    /// move to another MSP is one), it's part of that transaction: undone
    /// with it, and kept with it.
    #[rocket::async_test]
    async fn leaving_waits_for_a_write_in_progress_and_is_part_of_a_move() {
        let pool = DbPool::for_test_pool_of(2);
        let conn = pool.get().await.unwrap();
        let left = noon();
        let ended = organization("Ended", &conn).await;
        let old = PlanWrite {
            plan: PlanName::Business,
            free_until: None,
            free_why: None,
            standing: Standing::Until,
            until: Some(left - days(400)),
            renews: false,
            billed: Billed::ByHand,
        };
        Plan::set(&of_org(&ended), old, SetBy::Operator, &conn).await.unwrap();
        let bare = organization("Bare", &conn).await;
        for org in [&ended, &bare] {
            let released = pool.hold_write_lock(std::time::Duration::from_millis(300)).await;
            let id = org.uuid.clone();
            let written = conn.run(move |conn| left_msp(conn, &id, left, 30)).await;
            released.await.unwrap();
            written.expect("leaving waits for the other write, and is written");
            let row = row_of(&of_org(org), &conn).await.unwrap();
            assert_eq!((row.free_until, row.free_why.as_deref()), (Some(left + days(30)), Some("trial")));
        }

        let moved = organization("Moved", &conn).await;
        let id = moved.uuid.clone();
        let undone = conn
            .run(move |conn| {
                conn.transaction(|conn| {
                    left_msp(conn, &id, left, 30)?;
                    Err::<(), _>(diesel::result::Error::RollbackTransaction)
                })
            })
            .await;
        assert!(matches!(undone, Err(diesel::result::Error::RollbackTransaction)));
        assert_eq!(row_of(&of_org(&moved), &conn).await, None);
        let id = moved.uuid.clone();
        conn.run(move |conn| conn.transaction(|conn| left_msp(conn, &id, left, 30))).await.unwrap();
        assert_eq!(row_of(&of_org(&moved), &conn).await.unwrap().free_until, Some(left + days(30)));
    }

    #[rocket::async_test]
    async fn the_clock_finds_whatever_has_no_row_and_leaves_clients_to_their_msp() {
        let conn = DbPool::for_test().await;
        let acme = organization("Acme", &conn).await;
        let clinic = organization("Clinic", &conn).await;
        let northwind = Msp::new("Northwind IT".to_owned());
        northwind.insert(&conn).await.unwrap();
        take_on(&northwind, &clinic, &conn).await;

        clock(noon(), &conn).await;
        assert_eq!(row_of(&of_org(&acme), &conn).await.unwrap().free_until, Some(noon() + days(30)));
        let pool = row_of(&PlanOwner::Msp(northwind.uuid.clone()), &conn).await.unwrap();
        assert_eq!((pool.plan.as_str(), pool.free_until), ("msp", Some(noon() + days(30))));
        // A client is covered by its MSP's pool, and gets no row of its own.
        assert_eq!(row_of(&of_org(&clinic), &conn).await, None);
    }

    #[rocket::async_test]
    async fn each_reminder_goes_once_to_whoever_manages_the_plan() {
        let conn = DbPool::for_test().await;
        let acme = organization("Acme", &conn).await;
        let owner = person("owner", &conn).await;
        let other_owner = person("other-owner", &conn).await;
        let member = person("member", &conn).await;
        owner_of_org(&owner, &acme, &conn).await;
        owner_of_org(&other_owner, &acme, &conn).await;
        let mut plain = Membership::new(member.uuid.clone(), acme.uuid.clone(), None);
        plain.status = MembershipStatus::Confirmed as i32;
        plain.save(&conn).await.unwrap();
        let northwind = Msp::new("Northwind IT".to_owned());
        northwind.insert(&conn).await.unwrap();
        let admin = person("msp-admin", &conn).await;
        let tech = person("msp-tech", &conn).await;
        MspStaff::new(northwind.uuid.clone(), admin.uuid.clone(), MspRole::Admin).insert(&conn).await.unwrap();
        MspStaff::new(northwind.uuid.clone(), tech.uuid.clone(), MspRole::Technician).insert(&conn).await.unwrap();
        let clinic = organization("Clinic", &conn).await;
        take_on(&northwind, &clinic, &conn).await;

        // Both trials end at noon, started 30 days before.
        let started = noon() - days(30);
        clock(started, &conn).await;
        assert!(clock(started + days(1), &conn).await.1.is_empty());

        // Seven days out: one reminder each, to the owners and to the MSP's admins.
        let (_, due) = clock(noon() - days(7), &conn).await;
        sent_all(&due, noon() - days(7), &conn).await;
        let emails = |d: &DueReminder| d.to.iter().map(|r| r.email.clone()).collect::<Vec<_>>();
        let mut sent: Vec<(Reminder, Option<String>, Vec<String>, usize)> =
            due.iter().map(|d| (d.reminder, d.name.clone(), emails(d), d.clients)).collect();
        sent.sort_by(|a, b| a.1.cmp(&b.1));
        assert_eq!(
            sent,
            vec![
                (
                    Reminder::TrialSevenDays,
                    Some("Acme".to_owned()),
                    vec!["other-owner@example.test".to_owned(), "owner@example.test".to_owned()],
                    0
                ),
                (
                    Reminder::TrialSevenDays,
                    Some("Northwind IT".to_owned()),
                    vec!["msp-admin@example.test".to_owned()],
                    1
                ),
            ]
        );
        assert!(due.iter().all(|d| d.about == noon()));
        // The next run, and the next day's: nothing, since each went once.
        assert!(clock(noon() - days(7) + TimeDelta::hours(1), &conn).await.1.is_empty());
        assert!(clock(noon() - days(2), &conn).await.1.is_empty());
        // The day before: the last one, once.
        let (_, due) = clock(noon() - days(1), &conn).await;
        sent_all(&due, noon() - days(1), &conn).await;
        assert_eq!(due.iter().map(|d| d.reminder).collect::<Vec<_>>(), vec![Reminder::TrialOneDay; 2]);
        assert!(clock(noon() - TimeDelta::hours(1), &conn).await.1.is_empty());

        // The operator gives Acme new dates: its reminders can go again, for them.
        let more = PlanWrite {
            plan: PlanName::Business,
            free_until: Some(noon() + days(10)),
            free_why: Some(FreeWhy::Trial),
            standing: Standing::None,
            until: None,
            renews: false,
            billed: Billed::ByTheDay,
        };
        Plan::set(&of_org(&acme), more, SetBy::Operator, &conn).await.unwrap();
        let (_, due) = clock(noon() + days(3), &conn).await;
        assert_eq!(due.len(), 1);
        assert_eq!((due[0].reminder, due[0].about), (Reminder::TrialSevenDays, noon() + days(10)));

        // A reminder that couldn't be sent to one owner goes to them, and only
        // them, at the next run; one sent never goes again.
        let (owner_one, owner_two) = (&due[0].to[0], &due[0].to[1]);
        ReminderSend::sent(&due[0], &owner_one.user, noon() + days(3), &conn).await.unwrap();
        ReminderSend::release(&due[0], &owner_two.user, &conn).await.unwrap();
        let (_, again) = clock(noon() + days(3), &conn).await;
        assert_eq!(again.len(), 1);
        assert_eq!(emails(&again[0]), vec![owner_two.email.clone()]);
        ReminderSend::sent(&again[0], &owner_two.user, noon() + days(3), &conn).await.unwrap();
        assert!(clock(noon() + days(3) + TimeDelta::hours(2), &conn).await.1.is_empty());

        // Without email, nothing is due and nothing is noted.
        let (_, due) = conn
            .run(|conn| clock_at(conn, noon() + days(9) + TimeDelta::hours(13), GRACE, 30, 30, false))
            .await
            .unwrap();
        assert!(due.is_empty());
        assert_eq!(clock(noon() + days(9) + TimeDelta::hours(13), &conn).await.1.len(), 1);
    }

    /// A run that stopped after taking its reminders and before sending them
    /// leaves them to a later run, which takes them again half an hour on,
    /// for whoever still manages the plan, and only while they're still due.
    #[rocket::async_test]
    async fn a_reminder_a_run_never_sent_goes_at_a_later_run() {
        let conn = DbPool::for_test().await;
        let acme = organization("Acme", &conn).await;
        let owner = person("owner", &conn).await;
        let leaving = person("leaving", &conn).await;
        owner_of_org(&owner, &acme, &conn).await;
        owner_of_org(&leaving, &acme, &conn).await;
        clock(noon() - days(30), &conn).await;
        let emails = |d: &DueReminder| d.to.iter().map(|r| r.email.clone()).collect::<Vec<_>>();

        let taken = noon() - days(7);
        let (_, due) = clock(taken, &conn).await;
        assert_eq!(due.len(), 1);
        assert_eq!(emails(&due[0]), vec!["leaving@example.test".to_owned(), "owner@example.test".to_owned()]);
        // That run stopped. Another soon after leaves them to it.
        assert!(clock(taken + TimeDelta::minutes(29), &conn).await.1.is_empty());
        // Half an hour on, they're taken again, without the owner who left.
        Membership::find_by_user_and_org(&leaving.uuid, &acme.uuid, &conn).await.unwrap().delete(&conn).await.unwrap();
        let (_, again) = clock(taken + TimeDelta::minutes(30), &conn).await;
        assert_eq!(again.len(), 1);
        assert_eq!(emails(&again[0]), vec!["owner@example.test".to_owned()]);
        // Paid for meanwhile: nothing's due any more, so nothing goes.
        let paid = PlanWrite {
            plan: PlanName::Business,
            free_until: None,
            free_why: None,
            standing: Standing::Open,
            until: None,
            renews: true,
            billed: Billed::ByTheDay,
        };
        Plan::set(&of_org(&acme), paid, SetBy::Operator, &conn).await.unwrap();
        assert!(clock(taken + TimeDelta::hours(2), &conn).await.1.is_empty());
    }

    /// A failed renewal gets three emails, once each: when the provider says
    /// it failed (never before, as crossing the date proves nothing), 3 days
    /// before grace ends, and at the end, even when the provider's last word
    /// that nothing is paid came before the clock ran.
    #[rocket::async_test]
    async fn a_failed_payment_gets_its_three_emails_once_each_even_when_the_end_is_said_first() {
        let conn = DbPool::for_test().await;
        let family = organization("Family", &conn).await;
        let owner = person("owner", &conn).await;
        owner_of_org(&owner, &family, &conn).await;
        let whose = of_org(&family);
        let grace = CONFIG.plan_grace_days();
        let clock = async |at: NaiveDateTime| {
            let (_, due) = conn.run(move |conn| clock_at(conn, at, grace, 30, 30, true)).await.expect("the clock runs");
            for reminder in &due {
                for to in &reminder.to {
                    ReminderSend::sent(reminder, &to.user, at, &conn).await.unwrap();
                }
            }
            due.iter().map(|d| (d.reminder, d.about)).collect::<Vec<_>>()
        };
        let until = noon();
        let grace_ends = until + days(grace);
        let year = super::super::ProviderAnswer::new(
            PlanName::Families,
            Standing::Until,
            Some(until),
            true,
            Billed::Prepaid,
            Some("sub_1".to_owned()),
        )
        .unwrap();
        let answer = async |answer: Option<&super::super::ProviderAnswer>, at: NaiveDateTime| {
            super::super::write_provider_answer(&whose, "standin", "cus_1", answer, at, &conn).await.unwrap();
        };
        answer(Some(&year), until - days(30)).await;

        // Its date passes with nobody able to ask the provider: nothing.
        assert_eq!(clock(until + days(1)).await, vec![]);
        // The provider says the renewal failed: its email, once.
        // Read after the date with the same period, and nobody said it
        // failed: still nothing.
        answer(Some(&year), until + days(1)).await;
        assert_eq!(clock(until + days(1) + TimeDelta::minutes(30)).await, vec![]);
        let failed = year.clone().failed(true);
        answer(Some(&failed), until + days(1)).await;
        assert_eq!(clock(until + days(1) + TimeDelta::hours(1)).await, vec![(Reminder::PaymentFailed, grace_ends)]);
        assert_eq!(clock(until + days(2)).await, vec![]);
        // Three days before the end, once.
        answer(Some(&failed), grace_ends - days(3)).await;
        assert_eq!(clock(grace_ends - days(3)).await, vec![(Reminder::GraceThreeDays, grace_ends)]);
        assert_eq!(clock(grace_ends - days(1)).await, vec![]);
        // The provider gives up just after the end, before the clock runs:
        // the end's email still goes, once, about the end.
        answer(None, grace_ends + TimeDelta::hours(1)).await;
        let row = row_of(&whose, &conn).await.unwrap();
        assert_eq!((row.until, row.renews), (Some(grace_ends), false));
        assert_eq!(clock(grace_ends + TimeDelta::hours(2)).await, vec![(Reminder::GraceEnded, grace_ends)]);
        assert_eq!(clock(grace_ends + days(1)).await, vec![]);
        // Said again later, nothing moves and nothing goes again.
        answer(None, grace_ends + days(3)).await;
        assert_eq!(clock(grace_ends + days(3)).await, vec![]);

        // A plan canceled by the person, over at its date: no email.
        let ana = person("ana", &conn).await;
        let premium = super::super::ProviderAnswer::new(
            PlanName::Premium,
            Standing::Until,
            Some(until),
            false,
            Billed::Prepaid,
            Some("sub_2".to_owned()),
        )
        .unwrap();
        let mine = PlanOwner::User(ana.uuid.clone());
        super::super::write_provider_answer(&mine, "standin", "cus_2", Some(&premium), until - days(30), &conn)
            .await
            .unwrap();
        super::super::write_provider_answer(&mine, "standin", "cus_2", None, until + days(1), &conn).await.unwrap();
        assert_eq!(clock(until + days(1) + TimeDelta::hours(1)).await, vec![]);
    }

    /// A year paid for and over long ago, then a new one whose renewal the
    /// provider said failed and gave up on just after grace, before the clock
    /// ran: the end's email goes once to each owner, as it does without the
    /// earlier year. A refund of the year itself sends none.
    #[rocket::async_test]
    async fn an_earlier_paid_year_never_keeps_this_years_end_email() {
        let conn = DbPool::for_test().await;
        let grace = CONFIG.plan_grace_days();
        let until = noon();
        let grace_ends = until + days(grace);
        let year = super::super::ProviderAnswer::new(
            PlanName::Families,
            Standing::Until,
            Some(until),
            true,
            Billed::Prepaid,
            Some("sub_1".to_owned()),
        )
        .unwrap();
        let earlier = Some(super::super::PaidAndEnded {
            plan: PlanName::Families,
            at: until - days(400),
            subscription: Some("sub_0".to_owned()),
        });
        let refunded = Some(super::super::PaidAndEnded {
            plan: PlanName::Families,
            at: until - days(10),
            subscription: Some("sub_1".to_owned()),
        });
        for (name, ended, emails) in [("without", None, 2), ("earlier", earlier, 2), ("refunded", refunded, 0)] {
            let family = organization(name, &conn).await;
            let (ana, ben) = (person(&format!("{name}-ana"), &conn).await, person(&format!("{name}-ben"), &conn).await);
            owner_of_org(&ana, &family, &conn).await;
            owner_of_org(&ben, &family, &conn).await;
            let whose = of_org(&family);
            let customer = format!("cus_{}", family.uuid);
            let answer = async |answer: &super::super::ProviderAnswer, at: NaiveDateTime| {
                super::super::write_provider_answer(&whose, "standin", &customer, Some(answer), at, &conn)
                    .await
                    .unwrap();
            };
            answer(&year, until - days(30)).await;
            answer(&year.clone().failed(true), until + days(1)).await;
            let over = super::super::ProviderAnswer::new(
                PlanName::Families,
                Standing::None,
                None,
                false,
                Billed::Prepaid,
                Some("sub_1".to_owned()),
            )
            .unwrap()
            .ended(ended);
            answer(&over, grace_ends + TimeDelta::hours(1)).await;
            let row = row_of(&whose, &conn).await.unwrap();
            let end = if emails > 0 {
                grace_ends
            } else {
                until - days(10)
            };
            assert_eq!((row.plan.as_str(), row.until, row.renews), ("families", Some(end), false), "{name}");
            let mut sent = 0;
            for at in [grace_ends + TimeDelta::hours(2), grace_ends + TimeDelta::hours(3)] {
                let (_, due) = conn.run(move |conn| clock_at(conn, at, grace, 30, 30, true)).await.unwrap();
                for reminder in due.iter().filter(|due| due.whose == whose) {
                    assert_eq!((reminder.reminder, reminder.about), (Reminder::GraceEnded, grace_ends), "{name}");
                    for to in &reminder.to {
                        ReminderSend::sent(reminder, &to.user, at, &conn).await.unwrap();
                        sent += 1;
                    }
                }
            }
            assert_eq!(sent, emails, "{name}");
        }
    }

    #[rocket::async_test]
    async fn the_clock_tells_people_to_sync_once_for_each_state_it_moves_a_plan_into() {
        let conn = DbPool::for_test().await;
        let acme = organization("Acme", &conn).await;
        let ana = person("ana", &conn).await;
        let hers = PlanOwner::User(ana.uuid.clone());
        let until = noon();
        let renewing = PlanWrite {
            plan: PlanName::Premium,
            free_until: None,
            free_why: None,
            standing: Standing::Until,
            until: Some(until),
            renews: true,
            billed: Billed::Prepaid,
        };
        Plan::set(&hers, renewing, SetBy::Operator, &conn).await.unwrap();
        // The row was written now, and is good through noon: nothing changed yet.
        let written = row_of(&hers, &conn).await.unwrap().updated_at;
        assert!(written < until, "the row is written before its date");
        let changed = |list: &[PlanOwner]| list.iter().filter(|w| **w == hers).count();

        let (first, _) = clock(written.max(until - days(1)), &conn).await;
        assert_eq!(changed(&first), 0);
        // Into grace: once.
        assert_eq!(changed(&clock(until + second(), &conn).await.0), 1);
        assert_eq!(changed(&clock(until + days(1), &conn).await.0), 0);
        // Grace's end: once.
        assert_eq!(changed(&clock(until + days(GRACE) + second(), &conn).await.0), 1);
        assert_eq!(changed(&clock(until + days(GRACE + 1), &conn).await.0), 0);

        // The organization's trial, which the clock wrote itself, ends: once.
        let trial_ends = row_of(&of_org(&acme), &conn).await.unwrap().free_until.unwrap();
        let theirs = of_org(&acme);
        let ended = clock(trial_ends, &conn).await.0;
        assert_eq!(ended.iter().filter(|w| **w == theirs).count(), 1);
        assert_eq!(clock(trial_ends + days(1), &conn).await.0.iter().filter(|w| **w == theirs).count(), 0);

        // A row that's gone takes what was noted about it with it.
        let uuid = row_of(&hers, &conn).await.unwrap().uuid;
        Plan::remove(&hers, &conn).await.unwrap();
        clock(until + days(GRACE + 2), &conn).await;
        let left = conn
            .run(move |conn| {
                plan_notices::table.filter(plan_notices::plan_uuid.eq(uuid)).count().get_result::<i64>(conn)
            })
            .await
            .unwrap();
        assert_eq!(left, 0);
    }

    #[rocket::async_test]
    async fn the_clock_tells_people_to_sync_once_when_only_its_own_owners_can_open_its_items() {
        let conn = DbPool::for_test().await;
        let acme = organization("Acme", &conn).await;
        let theirs = of_org(&acme);
        let trial = PlanWrite {
            plan: PlanName::Business,
            free_until: Some(noon()),
            free_why: Some(FreeWhy::Trial),
            standing: Standing::None,
            until: None,
            renews: false,
            billed: Billed::ByTheDay,
        };
        Plan::set(&theirs, trial, SetBy::Operator, &conn).await.unwrap();
        let count = |list: &[PlanOwner]| list.iter().filter(|w| **w == theirs).count();

        // The trial's end: once, for the state.
        assert_eq!(count(&clock(noon() + second(), &conn).await.0), 1);
        assert_eq!(count(&clock(noon() + days(30) - second(), &conn).await.0), 0);
        // 30 days on: once more, as only its own owners can open its items.
        assert_eq!(count(&clock(noon() + days(30), &conn).await.0), 1);
        assert_eq!(count(&clock(noon() + days(31), &conn).await.0), 0);
    }

    fn paid_for() -> PlanWrite {
        PlanWrite {
            plan: PlanName::Business,
            free_until: None,
            free_why: None,
            standing: Standing::Open,
            until: None,
            renews: true,
            billed: Billed::ByTheDay,
        }
    }

    /// Just before a reminder goes it's looked at again. Between the run
    /// taking it and sending it: an owner removed gets nothing, an owner
    /// whose address changed gets it at the new one, and once the plan is
    /// paid for it goes to nobody. What's let go is free for a later run,
    /// which finds nothing due once it's paid.
    async fn a_reminder_looks_again_just_before_it_goes(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let acme = organization("Acme", &conn).await;
        let owner = person("owner", &conn).await;
        let leaving = person("leaving", &conn).await;
        owner_of_org(&owner, &acme, &conn).await;
        owner_of_org(&leaving, &acme, &conn).await;
        // Its trial ends at noon.
        clock(noon() - days(30), &conn).await;
        let taken = noon() - days(7);
        let (_, due) = clock(taken, &conn).await;
        assert_eq!(due.len(), 1);
        let reminder = &due[0];
        assert_eq!(reminder.to.len(), 2);
        let sending = taken + TimeDelta::minutes(1);
        let check = async |user: &UserId| ReminderSend::check(reminder, user, sending, GRACE, &conn).await.unwrap();
        assert_eq!(check(&leaving.uuid).await, BeforeSending::Send("leaving@example.test".to_owned()));

        // An owner removed: nothing to them.
        Membership::find_by_user_and_org(&leaving.uuid, &acme.uuid, &conn).await.unwrap().delete(&conn).await.unwrap();
        assert_eq!(check(&leaving.uuid).await, BeforeSending::LetGo);
        ReminderSend::release(reminder, &leaving.uuid, &conn).await.unwrap();
        // An address changed: the new one.
        let id = owner.uuid.clone();
        conn.run(move |conn| {
            diesel::update(users::table.filter(users::uuid.eq(id)))
                .set(users::email.eq("owner-new@example.test"))
                .execute(conn)
        })
        .await
        .unwrap();
        assert_eq!(check(&owner.uuid).await, BeforeSending::Send("owner-new@example.test".to_owned()));
        // Paid for: nothing to anyone.
        Plan::set(&of_org(&acme), paid_for(), SetBy::Operator, &conn).await.unwrap();
        assert_eq!(check(&owner.uuid).await, BeforeSending::LetGo);
        ReminderSend::release(reminder, &owner.uuid, &conn).await.unwrap();
        assert!(clock(taken + TimeDelta::hours(1), &conn).await.1.is_empty());
        let left = conn.run(|conn| plan_reminder_sends::table.count().get_result::<i64>(conn)).await.unwrap();
        assert_eq!(left, 0, "nothing is left taken");
    }

    crate::on_each_database!(looking_again_before_a_reminder_goes, 1, a_reminder_looks_again_just_before_it_goes);

    /// A run that stopped (a restart) between taking a reminder and sending
    /// it leaves it to a run half an hour on, which sends it once. If the
    /// first run was only slow and comes back to it, it isn't its own any
    /// more: it sends nothing and leaves the later run's alone, before that
    /// one sends it and after. Both would have sent it with the same
    /// Message-ID.
    async fn a_reminder_taken_over_after_a_restart_goes_once(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let acme = organization("Acme", &conn).await;
        let owner = person("owner", &conn).await;
        owner_of_org(&owner, &acme, &conn).await;
        clock(noon() - days(30), &conn).await;
        let taken = noon() - days(7);
        let (_, first) = clock(taken, &conn).await;
        assert_eq!(first.len(), 1);
        assert!(clock(taken + TimeDelta::minutes(29), &conn).await.1.is_empty());
        let later = taken + TimeDelta::minutes(30);
        let (_, again) = clock(later, &conn).await;
        assert_eq!(again.len(), 1);
        let check = async |due: &DueReminder| ReminderSend::check(due, &owner.uuid, later, GRACE, &conn).await.unwrap();

        assert_eq!(check(&first[0]).await, BeforeSending::NotOurs);
        ReminderSend::release(&first[0], &owner.uuid, &conn).await.unwrap();
        assert_eq!(check(&again[0]).await, BeforeSending::Send("owner@example.test".to_owned()));
        ReminderSend::sent(&again[0], &owner.uuid, later, &conn).await.unwrap();
        assert_eq!(check(&first[0]).await, BeforeSending::NotOurs);
        assert_eq!(check(&again[0]).await, BeforeSending::NotOurs);
        assert!(clock(taken + TimeDelta::hours(2), &conn).await.1.is_empty());

        assert_eq!(first[0].delivery_id(&owner.uuid), again[0].delivery_id(&owner.uuid));
        let other = person("other", &conn).await;
        assert_ne!(first[0].delivery_id(&owner.uuid), first[0].delivery_id(&other.uuid));
        assert!(!first[0].delivery_id(&owner.uuid).contains(&first[0].plan_uuid));
    }

    crate::on_each_database!(a_reminder_after_a_restart, 1, a_reminder_taken_over_after_a_restart_goes_once);

    /// A run that stopped after finding a plan the clock moved and before
    /// telling its people leaves the sync notice to the next run, which still
    /// owes it; once it's noted as sent, no run owes it again.
    async fn a_sync_notice_a_run_never_sent_goes_at_the_next(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let acme = organization("Acme", &conn).await;
        let theirs = of_org(&acme);
        let trial = PlanWrite {
            plan: PlanName::Business,
            free_until: Some(noon()),
            free_why: Some(FreeWhy::Trial),
            standing: Standing::None,
            until: None,
            renews: false,
            billed: Billed::ByTheDay,
        };
        Plan::set(&theirs, trial, SetBy::Operator, &conn).await.unwrap();
        let owed = async |at: NaiveDateTime| {
            let (notices, _) = conn.run(move |conn| clock_at(conn, at, GRACE, 30, 30, false)).await.unwrap();
            notices.into_iter().filter(|notice| notice.whose == theirs).collect::<Vec<_>>()
        };

        // The trial ends; that run stops before telling anyone.
        assert_eq!(owed(noon() + second()).await.len(), 1);
        // The next run still owes it, and sends it.
        let next = owed(noon() + TimeDelta::hours(1)).await;
        assert_eq!(next.len(), 1);
        next[0].sent(noon() + TimeDelta::hours(1), &conn).await.unwrap();
        assert!(owed(noon() + TimeDelta::hours(2)).await.is_empty());
    }

    crate::on_each_database!(a_sync_notice_after_a_stop, 1, a_sync_notice_a_run_never_sent_goes_at_the_next);
}

/// The clock forgetting what it noted while another run of it writes.
#[cfg(test)]
mod race_tests {
    use super::*;
    use crate::db::{DbPool, models::Organization};

    /// How long the other run takes to commit: far longer than forgetting
    /// takes, and far less than SQLite's busy timeout (5 seconds).
    const ANOTHER_RUN: std::time::Duration = std::time::Duration::from_millis(300);

    /// Two runs of the clock at once (a run that outlasts the schedule, or
    /// two servers on one database): one writes an organization's trial and
    /// notes its reminder, and hasn't committed yet when the other forgets
    /// what was noted about plans that are gone. That plan isn't gone, and
    /// its note stays, so the reminder doesn't go twice. On SQLite the
    /// forgetting waits for the other run's write: it looked at the plans
    /// first, and then forgot the new plan's note as a gone plan's. On
    /// PostgreSQL it doesn't wait, and can't see what isn't committed yet.
    async fn forgetting_keeps_what_another_run_just_noted(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let acme = Organization::new("Acme".to_owned(), "billing@example.test", None, None);
        acme.save(&conn).await.unwrap();
        let whose = PlanOwner::Organization(acme.uuid.clone());
        let at = Utc::now().naive_utc();

        let other = pool.another_request().await;
        let plan = other
            .run(move |conn| {
                let trial = start_trial(conn, &whose, at, 7)?.expect("Acme's trial");
                let ends = trial.free_until.expect("its end");
                note(conn, &trial.uuid, Reminder::TrialSevenDays.as_str(), ends, at)?;
                Ok::<_, diesel::result::Error>(trial.uuid)
            })
            .await
            .unwrap();
        let committed = other.commit_after(ANOTHER_RUN);
        let forgot = conn.run(forget_gone).await;
        committed.await.unwrap();
        assert_eq!(forgot.unwrap(), 0, "no plan is gone");
        let notes = conn
            .run(move |conn| {
                plan_notices::table.filter(plan_notices::plan_uuid.eq(plan)).count().get_result::<i64>(conn)
            })
            .await
            .unwrap();
        assert_eq!(notes, 1, "the reminder's note stays");
    }

    crate::on_each_database!(forgetting_during_another_run, 2, forgetting_keeps_what_another_run_just_noted);
}
