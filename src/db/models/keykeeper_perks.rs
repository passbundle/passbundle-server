// Keykeeper: perks, perk codes, referral codes, and the price lock (DESIGN.md,
// "Plans and billing", "Perks, referral codes and the price lock", in the meta
// repo; the owner's answers D55, D50, and D50.1).
//
// - A perk is something an account, an organization, or an MSP has: Premium
//   free for life, Families free for life, or a price lock. A free-for-life
//   perk counts as paid with no provider: the one function reads it before the
//   plan's own row (`apply_perks`, from `plan_now`).
// - A perk code is how the owner hands a perk out, a limited number of times.
//   Redeeming one at sign-up counts a use only while it's on and `uses <
//   use_limit`, in one statement under the code's lock (`redeem_perk_code`).
// - A referral code only records who brought whom, once, at sign-up, with the
//   share in force then. It never gives anybody a perk.
// - The price lock keeps the price of the first payment, automatically for
//   anyone whose first paid day (or the trial that led to it) is in the first
//   year (PLAN_FIRST_YEAR_ENDS).
//
// Rows are written by the server at sign-up and when a provider answers, and
// by the owner on the admin page. No request from a signed-in person writes a
// perk.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;

use chrono::{Datelike, NaiveDate, NaiveDateTime, TimeDelta, Utc};
use diesel::prelude::*;
use serde_json::Value;

use crate::{
    CONFIG,
    api::ApiResult,
    db::{
        DbConn, DbConnInner,
        keykeeper_schema::{
            msp_clients, msp_invites, msp_memberships, msp_staff, msps, org_setups, perk_codes, perks, plan_invoices,
            plan_payments, referral_codes, referral_rates, referrals,
        },
        schema::{organizations, users, users_organizations},
    },
    error::MapResult,
    util::format_date,
};

use super::{
    Billed, FAMILY_PRESET, FreeWhy, MembershipStatus, MembershipType, MspId, MspRole, OrganizationId, Plan, PlanName,
    PlanOwner, PlanState, PlanWrite, ProviderAnswer, SetBy, Standing, UserId,
};

type Query<T> = Result<T, diesel::result::Error>;

/// Which perk.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PerkKind {
    /// Premium free for life: a person's.
    Premium,
    /// Families free for life: an organization's, or a person's for the
    /// family they own.
    Families,
    /// The price they pay never goes up.
    PriceLock,
}

impl PerkKind {
    /// Its name in the database.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Premium => "premium",
            Self::Families => "families",
            Self::PriceLock => "price_lock",
        }
    }

    /// Its name in the API and the sync.
    pub fn json(self) -> &'static str {
        match self {
            Self::Premium => "premium",
            Self::Families => "families",
            Self::PriceLock => "priceLock",
        }
    }

    /// From either name.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "premium" => Some(Self::Premium),
            "families" => Some(Self::Families),
            "price_lock" | "priceLock" => Some(Self::PriceLock),
            _ => None,
        }
    }

    /// The plan a free-for-life perk makes paid. None for a price lock.
    pub fn plan(self) -> Option<PlanName> {
        match self {
            Self::Premium => Some(PlanName::Premium),
            Self::Families => Some(PlanName::Families),
            Self::PriceLock => None,
        }
    }

    /// Whether `holder` can have it: Premium is a person's; Families a
    /// person's (for their family) or an organization's; a price lock
    /// anyone's.
    pub fn fits(self, holder: &PlanOwner) -> bool {
        matches!(
            (self, holder),
            (Self::Premium, PlanOwner::User(_))
                | (Self::Families, PlanOwner::User(_) | PlanOwner::Organization(_))
                | (Self::PriceLock, _)
        )
    }
}

/// Where a perk came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PerkSource {
    /// A perk code, at sign-up.
    Code,
    /// The owner, by hand, on the admin page.
    Owner,
    /// The first year's price lock, by the server.
    FirstYear,
}

impl PerkSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Code => "code",
            Self::Owner => "owner",
            Self::FirstYear => "first_year",
        }
    }

    pub fn json(self) -> &'static str {
        match self {
            Self::Code => "code",
            Self::Owner => "owner",
            Self::FirstYear => "firstYear",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "code" => Some(Self::Code),
            "owner" => Some(Self::Owner),
            "first_year" => Some(Self::FirstYear),
            _ => None,
        }
    }
}

/// One perk code.
#[derive(Clone, Debug, PartialEq, Eq, Identifiable, Queryable, Insertable)]
#[diesel(table_name = perk_codes)]
#[diesel(primary_key(uuid))]
pub struct PerkCode {
    pub uuid: String,
    /// Letters and digits, in capitals.
    pub code: String,
    pub perk: String,
    pub use_limit: i32,
    pub uses: i32,
    pub enabled: bool,
    pub note: Option<String>,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
}

/// One perk. Exactly one of `user_uuid`, `org_uuid`, and `msp_uuid` is set:
/// who has it.
#[derive(Clone, Debug, PartialEq, Eq, Identifiable, Queryable, Insertable)]
#[diesel(table_name = perks)]
#[diesel(primary_key(uuid))]
pub struct Perk {
    pub uuid: String,
    pub user_uuid: Option<UserId>,
    pub org_uuid: Option<OrganizationId>,
    pub msp_uuid: Option<MspId>,
    /// A person's Families perk: the family it covers, once they have one.
    pub covers_org: Option<OrganizationId>,
    pub perk: String,
    pub source: String,
    pub code_uuid: Option<String>,
    /// The code's text, kept for the list.
    pub code: Option<String>,
    pub note: Option<String>,
    pub granted_at: NaiveDateTime,
    /// None: for life.
    pub ends_at: Option<NaiveDateTime>,
    /// A price lock's plan and price: the provider's id for the price, or for
    /// a plan billed by the day its seat prices as the setting writes them.
    pub locked_plan: Option<String>,
    pub locked_price: Option<String>,
    pub locked_amount_cents: Option<i64>,
    pub locked_currency: Option<String>,
    pub locked_interval: Option<String>,
    pub locked_at: Option<NaiveDateTime>,
}

impl Perk {
    pub fn kind(&self) -> Option<PerkKind> {
        PerkKind::parse(&self.perk)
    }

    pub fn source(&self) -> Option<PerkSource> {
        PerkSource::parse(&self.source)
    }

    /// Who has it.
    pub fn holder(&self) -> Option<PlanOwner> {
        owner_of(self.user_uuid.clone(), self.org_uuid.clone(), self.msp_uuid.clone())
    }

    /// The plan a free-for-life perk makes paid: a person's own for Premium,
    /// and for Families the organization that has it, or the family a
    /// person's covers. None for a price lock, and for a person's Families
    /// perk that covers no family yet.
    fn plan_it_gives(&self) -> Option<PlanOwner> {
        match (self.kind()?, self.holder()?) {
            (PerkKind::Premium, holder @ PlanOwner::User(_))
            | (PerkKind::Families, holder @ PlanOwner::Organization(_)) => Some(holder),
            (PerkKind::Families, PlanOwner::User(_)) => self.covers_org.clone().map(PlanOwner::Organization),
            _ => None,
        }
    }
}

/// A referral code's row.
#[derive(Clone, Debug, PartialEq, Eq, Queryable, Insertable)]
#[diesel(table_name = referral_codes)]
struct ReferralCode {
    code: String,
    user_uuid: Option<UserId>,
    org_uuid: Option<OrganizationId>,
    msp_uuid: Option<MspId>,
    created_at: NaiveDateTime,
}

/// Who referred whom: one row for each referred account, never changed.
#[derive(Clone, Debug, PartialEq, Eq, Queryable, Insertable)]
#[diesel(table_name = referrals)]
struct Referral {
    /// The account that signed up.
    user_uuid: UserId,
    ref_user: Option<UserId>,
    ref_org: Option<OrganizationId>,
    ref_msp: Option<MspId>,
    code: String,
    /// The share in force when it was recorded, for as long as they pay.
    share_percent: i32,
    created_at: NaiveDateTime,
}

impl Referral {
    fn referrer(&self) -> Option<PlanOwner> {
        owner_of(self.ref_user.clone(), self.ref_org.clone(), self.ref_msp.clone())
    }
}

/// A period a provider said was paid.
#[derive(Clone, Debug, PartialEq, Eq, Queryable, Insertable)]
#[diesel(table_name = plan_payments)]
struct PlanPayment {
    uuid: String,
    user_uuid: Option<UserId>,
    org_uuid: Option<OrganizationId>,
    msp_uuid: Option<MspId>,
    plan: String,
    provider: String,
    subscription: String,
    period_start: NaiveDateTime,
    amount_cents: i64,
    currency: String,
    recorded_at: NaiveDateTime,
}

fn owner_of(user: Option<UserId>, org: Option<OrganizationId>, msp: Option<MspId>) -> Option<PlanOwner> {
    match (user, org, msp) {
        (Some(user), None, None) => Some(PlanOwner::User(user)),
        (None, Some(org), None) => Some(PlanOwner::Organization(org)),
        (None, None, Some(msp)) => Some(PlanOwner::Msp(msp)),
        _ => None,
    }
}

type OwnerColumns = (Option<UserId>, Option<OrganizationId>, Option<MspId>);

fn columns(whose: &PlanOwner) -> OwnerColumns {
    match whose {
        PlanOwner::User(id) => (Some(id.clone()), None, None),
        PlanOwner::Organization(id) => (None, Some(id.clone()), None),
        PlanOwner::Msp(id) => (None, None, Some(id.clone())),
    }
}

/// Runs `insert` in a savepoint of its own and answers whether it wrote
/// anything: false when a row with the same key was there already, which
/// isn't an error.
fn insert_once(conn: &mut DbConnInner, insert: impl FnOnce(&mut DbConnInner) -> Query<usize>) -> Query<bool> {
    match conn.transaction(insert) {
        Ok(written) => Ok(written > 0),
        Err(diesel::result::Error::DatabaseError(diesel::result::DatabaseErrorKind::UniqueViolation, _)) => Ok(false),
        Err(e) => Err(e),
    }
}

// Codes.

/// A code as people type it: spaces and dashes left out, capitals, and 3 to
/// 32 letters and digits. None for anything else, which is no code at all.
pub fn normalize_code(text: &str) -> Option<String> {
    let code: String =
        text.chars().filter(|c| !c.is_whitespace() && *c != '-').collect::<String>().to_ascii_uppercase();
    ((3..=32).contains(&code.len()) && code.bytes().all(|b| b.is_ascii_alphanumeric())).then_some(code)
}

/// What a code is, as checking it at sign-up answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Checked {
    Perk {
        perk: PerkKind,
        code: String,
    },
    Referral {
        code: String,
    },
}

impl Checked {
    pub fn to_json(&self) -> Value {
        match self {
            Self::Perk {
                perk,
                code,
            } => json!({ "kind": "perk", "perk": perk.json(), "code": code }),
            Self::Referral {
                code,
            } => json!({ "kind": "referral", "code": code }),
        }
    }

    /// Checks a code at sign-up, writing and counting nothing.
    pub async fn check(text: &str, conn: &DbConn) -> ApiResult<Result<Self, Refused>> {
        let text = text.to_owned();
        conn.run(move |conn| check_at(conn, &text).map_res("Error checking a code")).await
    }
}

/// Why a code wasn't taken. Each is a plain sentence, and a code that was
/// never made reads the same as text that can't be a code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    NotValid,
    UsedUp,
    TurnedOff,
    /// A referral code of the person signing up, of an organization they're
    /// joining, or of its MSP or that MSP's other clients.
    OwnReferral,
    /// They have that perk already.
    AlreadyHave,
    /// They were referred already.
    AlreadyReferred,
}

impl Refused {
    pub fn message(self) -> &'static str {
        match self {
            Self::NotValid => "That code isn't valid.",
            Self::UsedUp => "That code has been used up.",
            Self::TurnedOff => "That code has been turned off.",
            Self::OwnReferral => "A referral code can't be your own, or your organization's or its MSP's.",
            Self::AlreadyHave => "Your account already has what that code gives.",
            Self::AlreadyReferred => "Your account was already referred.",
        }
    }
}

fn find_code(conn: &mut DbConnInner, code: &str) -> Query<Option<PerkCode>> {
    perk_codes::table.filter(perk_codes::code.eq(code)).first::<PerkCode>(conn).optional()
}

fn find_referral_code(conn: &mut DbConnInner, code: &str) -> Query<Option<ReferralCode>> {
    referral_codes::table.filter(referral_codes::code.eq(code)).first::<ReferralCode>(conn).optional()
}

fn check_at(conn: &mut DbConnInner, text: &str) -> Query<Result<Checked, Refused>> {
    let Some(code) = normalize_code(text) else {
        return Ok(Err(Refused::NotValid));
    };
    if let Some(found) = find_code(conn, &code)? {
        let Some(perk) = PerkKind::parse(&found.perk) else {
            return Ok(Err(Refused::NotValid));
        };
        if !found.enabled {
            return Ok(Err(Refused::TurnedOff));
        }
        if found.uses >= found.use_limit {
            return Ok(Err(Refused::UsedUp));
        }
        return Ok(Ok(Checked::Perk {
            perk,
            code: found.code,
        }));
    }
    if find_referral_code(conn, &code)?.is_some() {
        return Ok(Ok(Checked::Referral {
            code,
        }));
    }
    Ok(Err(Refused::NotValid))
}

/// What a code gave at sign-up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Redeemed {
    Perk(PerkKind),
    Referral,
}

impl Redeemed {
    pub fn kind(self) -> &'static str {
        match self {
            Self::Perk(_) => "perk",
            Self::Referral => "referral",
        }
    }

    /// Redeems a code for `user`, who just signed up: a perk code gives its
    /// perk and counts a use, and a referral code records who referred them.
    /// A code that's refused changes nothing.
    pub async fn redeem(user: &UserId, text: &str, conn: &DbConn) -> ApiResult<Result<Self, Refused>> {
        let text = text.to_owned();
        let at = Utc::now().naive_utc();
        conn.run(move |conn| redeem_at(conn, user, &text, at).map_res("Error redeeming a code")).await
    }
}

fn redeem_at(conn: &mut DbConnInner, user: &UserId, text: &str, at: NaiveDateTime) -> Query<Result<Redeemed, Refused>> {
    let Some(code) = normalize_code(text) else {
        return Ok(Err(Refused::NotValid));
    };
    if let Some(found) = find_code(conn, &code)? {
        return redeem_perk_code(conn, user, &found.uuid, at);
    }
    match find_referral_code(conn, &code)? {
        Some(referral) => record_referral(conn, user, &referral, at),
        None => Ok(Err(Refused::NotValid)),
    }
}

/// The code's own row, locked for update on PostgreSQL. On SQLite the
/// transaction holds the write lock already.
fn lock_code(conn: &mut DbConnInner, code_uuid: &str) -> Query<()> {
    #[cfg(not(postgresql))]
    let _ = code_uuid;
    match conn {
        #[cfg(postgresql)]
        DbConnInner::Postgresql(conn) => perk_codes::table
            .filter(perk_codes::uuid.eq(code_uuid))
            .select(perk_codes::uuid)
            .for_update()
            .first::<String>(conn)
            .optional()
            .map(drop),
        #[cfg(sqlite)]
        DbConnInner::Sqlite(_) => Ok(()),
    }
}

/// Redeems perk code `code_uuid` for `user`: one transaction holding the
/// code's lock, which counts the use and writes the perk, or neither.
fn redeem_perk_code(
    conn: &mut DbConnInner,
    user: &UserId,
    code_uuid: &str,
    at: NaiveDateTime,
) -> Query<Result<Redeemed, Refused>> {
    crate::db::write_locked(
        conn,
        |conn| lock_code(conn, code_uuid),
        |conn| {
            let code = perk_codes::table.filter(perk_codes::uuid.eq(code_uuid)).first::<PerkCode>(conn)?;
            let Some(kind) = PerkKind::parse(&code.perk) else {
                return Ok(Err(Refused::NotValid));
            };
            if !code.enabled {
                return Ok(Err(Refused::TurnedOff));
            }
            let holder = PlanOwner::User(user.clone());
            if find_perk(conn, &holder, kind)?.is_some() {
                return Ok(Err(Refused::AlreadyHave));
            }
            // The code's limit: a use is counted only while it's on and
            // there's one left, in one statement, so two sign-ups racing for
            // the last use can't both have it.
            let counted = diesel::update(
                perk_codes::table
                    .filter(perk_codes::uuid.eq(code_uuid))
                    .filter(perk_codes::enabled.eq(true))
                    .filter(perk_codes::uses.lt(perk_codes::use_limit)),
            )
            .set((perk_codes::uses.eq(perk_codes::uses + 1), perk_codes::updated_at.eq(at)))
            .execute(conn)?;
            if counted == 0 {
                return Ok(Err(Refused::UsedUp));
            }
            insert_perk(conn, &holder, kind, PerkSource::Code, Some(&code), None, None, at)?;
            if kind == PerkKind::Families {
                bind_family(conn, user)?;
            }
            Ok(Ok(Redeemed::Perk(kind)))
        },
    )
}

/// Whether `referrer` is on the side of the person signing up: the person
/// themselves; an organization they're in or invited to; the MSP of any of
/// those organizations, an MSP whose staff they're on or invited to, or any
/// client of those MSPs. Nobody refers themselves (D50.1).
fn own_referral(conn: &mut DbConnInner, user: &UserId, referrer: &PlanOwner) -> Query<bool> {
    if let PlanOwner::User(id) = referrer {
        return Ok(id == user);
    }
    let orgs: Vec<OrganizationId> = users_organizations::table
        .filter(users_organizations::user_uuid.eq(user))
        .select(users_organizations::org_uuid)
        .load::<OrganizationId>(conn)?;
    let mut their_msps: HashSet<MspId> = HashSet::new();
    if !orgs.is_empty() {
        their_msps.extend(
            msp_clients::table
                .filter(msp_clients::org_uuid.eq_any(&orgs))
                .select(msp_clients::msp_uuid)
                .load::<MspId>(conn)?,
        );
    }
    their_msps.extend(
        msp_staff::table.filter(msp_staff::user_uuid.eq(user)).select(msp_staff::msp_uuid).load::<MspId>(conn)?,
    );
    let email = users::table.filter(users::uuid.eq(user)).select(users::email).first::<String>(conn).optional()?;
    if let Some(email) = email {
        their_msps.extend(
            msp_invites::table
                .filter(msp_invites::email.eq(email.to_lowercase()))
                .select(msp_invites::msp_uuid)
                .load::<MspId>(conn)?,
        );
    }
    match referrer {
        PlanOwner::Msp(msp) => Ok(their_msps.contains(msp)),
        PlanOwner::Organization(org) => {
            if orgs.contains(org) {
                return Ok(true);
            }
            let msps_clients = msp_clients::table
                .filter(msp_clients::org_uuid.eq(org))
                .select(msp_clients::msp_uuid)
                .first::<MspId>(conn)
                .optional()?;
            Ok(msps_clients.is_some_and(|msp| their_msps.contains(&msp)))
        }
        PlanOwner::User(_) => Ok(false),
    }
}

/// Records that `user`, who just signed up, was referred by `code`'s owner,
/// with the share in force now. Nothing else: a referral gives nobody a perk.
fn record_referral(
    conn: &mut DbConnInner,
    user: &UserId,
    code: &ReferralCode,
    at: NaiveDateTime,
) -> Query<Result<Redeemed, Refused>> {
    let Some(referrer) = owner_of(code.user_uuid.clone(), code.org_uuid.clone(), code.msp_uuid.clone()) else {
        return Ok(Err(Refused::NotValid));
    };
    if own_referral(conn, user, &referrer)? {
        return Ok(Err(Refused::OwnReferral));
    }
    let (ref_user, ref_org, ref_msp) = columns(&referrer);
    let row = Referral {
        user_uuid: user.clone(),
        ref_user,
        ref_org,
        ref_msp,
        code: code.code.clone(),
        share_percent: current_rate(conn)?,
        created_at: at,
    };
    let written = insert_once(conn, |conn| diesel::insert_into(referrals::table).values(&row).execute(conn))?;
    Ok(if written {
        Ok(Redeemed::Referral)
    } else {
        Err(Refused::AlreadyReferred)
    })
}

impl PerkCode {
    pub fn kind(&self) -> Option<PerkKind> {
        PerkKind::parse(&self.perk)
    }

    pub fn to_json(&self) -> Value {
        json!({
            "code": self.code,
            "perk": self.kind().map(PerkKind::json),
            "useLimit": self.use_limit,
            "uses": self.uses,
            "left": (self.use_limit - self.uses).max(0),
            "on": self.enabled,
            "note": self.note,
            "createdAt": format_date(&self.created_at),
        })
    }

    /// The owner makes a code. Answers why not, when it can't be made.
    pub async fn create(
        text: &str,
        kind: PerkKind,
        use_limit: i64,
        note: Option<String>,
        conn: &DbConn,
    ) -> ApiResult<Result<Self, &'static str>> {
        let code = text.trim().to_ascii_uppercase();
        if !(3..=32).contains(&code.len()) || !code.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Ok(Err("A code is 3 to 32 letters and digits."));
        }
        let Ok(use_limit) = i32::try_from(use_limit) else {
            return Ok(Err("A code can be used 1 to 100,000 times."));
        };
        if !(1..=100_000).contains(&use_limit) {
            return Ok(Err("A code can be used 1 to 100,000 times."));
        }
        let at = Utc::now().naive_utc();
        let row = Self {
            uuid: crate::util::get_uuid(),
            code,
            perk: kind.as_str().to_owned(),
            use_limit,
            uses: 0,
            enabled: true,
            note: clean_note(note),
            created_at: at,
            updated_at: at,
        };
        conn.run(move |conn| create_code(conn, row).map_res("Error making a perk code")).await
    }

    /// The owner switches a code on or off. Answers whether it was on before,
    /// and the code now, or nothing for a code that doesn't exist.
    pub async fn switch(text: &str, on: bool, conn: &DbConn) -> ApiResult<Option<(bool, Self)>> {
        let Some(code) = normalize_code(text) else {
            return Ok(None);
        };
        let at = Utc::now().naive_utc();
        conn.run(move |conn| switch_code(conn, &code, on, at).map_res("Error switching a perk code")).await
    }
}

fn create_code(conn: &mut DbConnInner, row: PerkCode) -> Query<Result<PerkCode, &'static str>> {
    if find_referral_code(conn, &row.code)?.is_some() {
        return Ok(Err("That's someone's referral code."));
    }
    let written = insert_once(conn, |conn| diesel::insert_into(perk_codes::table).values(&row).execute(conn))?;
    Ok(if written {
        Ok(row)
    } else {
        Err("There's a code with that text already.")
    })
}

fn switch_code(conn: &mut DbConnInner, code: &str, on: bool, at: NaiveDateTime) -> Query<Option<(bool, PerkCode)>> {
    conn.transaction::<_, diesel::result::Error, _>(|conn| {
        let Some(before) = find_code(conn, code)? else {
            return Ok(None);
        };
        diesel::update(perk_codes::table.filter(perk_codes::uuid.eq(&before.uuid)))
            .set((perk_codes::enabled.eq(on), perk_codes::updated_at.eq(at)))
            .execute(conn)?;
        let now = perk_codes::table.filter(perk_codes::uuid.eq(&before.uuid)).first::<PerkCode>(conn)?;
        Ok(Some((before.enabled, now)))
    })
}

/// A note as the owner typed it: trimmed, at most 500 characters, and none
/// when it's empty.
fn clean_note(note: Option<String>) -> Option<String> {
    note.map(|note| note.trim().chars().take(500).collect::<String>()).filter(|note| !note.is_empty())
}

// Perks.

fn find_perk(conn: &mut DbConnInner, holder: &PlanOwner, kind: PerkKind) -> Query<Option<Perk>> {
    let of_kind = perks::table.filter(perks::perk.eq(kind.as_str()));
    match holder {
        PlanOwner::User(id) => of_kind.filter(perks::user_uuid.eq(id)).first::<Perk>(conn).optional(),
        PlanOwner::Organization(id) => of_kind.filter(perks::org_uuid.eq(id)).first::<Perk>(conn).optional(),
        PlanOwner::Msp(id) => of_kind.filter(perks::msp_uuid.eq(id)).first::<Perk>(conn).optional(),
    }
}

/// The Families perk that makes `org` paid: its own, or the one of a person
/// that covers it.
fn families_perk_of(conn: &mut DbConnInner, org: &OrganizationId) -> Query<Option<Perk>> {
    perks::table
        .filter(perks::perk.eq(PerkKind::Families.as_str()))
        .filter(perks::org_uuid.eq(org).or(perks::covers_org.eq(org)))
        .order(perks::granted_at.asc())
        .first::<Perk>(conn)
        .optional()
}

#[allow(clippy::too_many_arguments)]
fn insert_perk(
    conn: &mut DbConnInner,
    holder: &PlanOwner,
    kind: PerkKind,
    source: PerkSource,
    code: Option<&PerkCode>,
    ends_at: Option<NaiveDateTime>,
    note: Option<String>,
    at: NaiveDateTime,
) -> Query<Perk> {
    let (user_uuid, org_uuid, msp_uuid) = columns(holder);
    let row = Perk {
        uuid: crate::util::get_uuid(),
        user_uuid,
        org_uuid,
        msp_uuid,
        covers_org: None,
        perk: kind.as_str().to_owned(),
        source: source.as_str().to_owned(),
        code_uuid: code.map(|code| code.uuid.clone()),
        code: code.map(|code| code.code.clone()),
        note,
        granted_at: at,
        ends_at,
        locked_plan: None,
        locked_price: None,
        locked_amount_cents: None,
        locked_currency: None,
        locked_interval: None,
        locked_at: None,
    };
    diesel::insert_into(perks::table).values(&row).execute(conn)?;
    Ok(row)
}

/// A person's Families perk that covers no family yet covers the oldest
/// organization made as a family that they own and no other perk covers.
/// Answers the family it covers now, if any.
fn bind_family(conn: &mut DbConnInner, user: &UserId) -> Query<Option<OrganizationId>> {
    let Some(perk) = perks::table
        .filter(perks::user_uuid.eq(user))
        .filter(perks::perk.eq(PerkKind::Families.as_str()))
        .first::<Perk>(conn)
        .optional()?
    else {
        return Ok(None);
    };
    if perk.covers_org.is_some() {
        return Ok(perk.covers_org);
    }
    let owned: Vec<OrganizationId> = users_organizations::table
        .filter(users_organizations::user_uuid.eq(user))
        .filter(users_organizations::atype.eq(MembershipType::Owner as i32))
        .filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
        .select(users_organizations::org_uuid)
        .load::<OrganizationId>(conn)?;
    if owned.is_empty() {
        return Ok(None);
    }
    let families: Vec<OrganizationId> = org_setups::table
        .filter(org_setups::org_uuid.eq_any(&owned))
        .filter(org_setups::preset.eq(FAMILY_PRESET))
        .order(org_setups::created_at.asc())
        .select(org_setups::org_uuid)
        .load::<OrganizationId>(conn)?;
    for family in families {
        if families_perk_of(conn, &family)?.is_some() {
            continue;
        }
        let bound = insert_once(conn, |conn| {
            diesel::update(perks::table.filter(perks::uuid.eq(&perk.uuid)).filter(perks::covers_org.is_null()))
                .set(perks::covers_org.eq(&family))
                .execute(conn)
        })?;
        if bound {
            return Ok(Some(family));
        }
    }
    Ok(None)
}

/// The person just made `org` as a family: a Families perk of theirs that
/// covers no family yet covers this one. Answers whether it did.
pub async fn family_made(user: &UserId, org: &OrganizationId, conn: &DbConn) -> bool {
    match conn.run(move |conn| bind_family(conn, user)).await {
        Ok(bound) => bound.as_ref() == Some(org),
        Err(e) => {
            error!("A Families perk couldn't be given to a new family: {e:#?}");
            false
        }
    }
}

/// What a plan's perks add when it's worked out (`plan_now`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PerksNow {
    /// `keykeeperPlan.perk`, for whoever manages the plan.
    pub perk: Option<Value>,
    /// `keykeeperPlan.priceLock`, for whoever manages the plan.
    pub price_lock: Option<Value>,
    /// The plan's state comes from a free-for-life perk in good standing: no
    /// provider is involved, and nothing is there to pay.
    pub free_for_life: bool,
}

/// What a set-by of `perk` means in a row made from a perk, which is never
/// written to `plans`.
const PERK_SET_BY: &str = "perk";

/// A free-for-life perk as the row of `plans` it stands for: paid with no end
/// set, or through `ends_at` and then the usual grace, until the plans' clock
/// removes it (`end_perks_due`).
fn row_of(perk: &Perk, whose: &PlanOwner) -> Option<Plan> {
    let name = perk.kind()?.plan()?;
    if !name.fits(whose) {
        return None;
    }
    let (user_uuid, org_uuid, msp_uuid) = columns(whose);
    let standing = if perk.ends_at.is_some() {
        Standing::Until
    } else {
        Standing::Open
    };
    Some(Plan {
        uuid: perk.uuid.clone(),
        user_uuid,
        org_uuid,
        msp_uuid,
        plan: name.as_str().to_owned(),
        free_until: None,
        free_why: None,
        standing: standing.as_str().to_owned(),
        until: perk.ends_at,
        renews: perk.ends_at.is_some(),
        billed: Billed::ByHand.as_str().to_owned(),
        set_by: PERK_SET_BY.to_owned(),
        provider: None,
        provider_customer: None,
        provider_subscription: None,
        checked_at: None,
        updated_at: perk.granted_at,
    })
}

/// Whether a free-for-life perk's row (`perk`) comes before the plan's own
/// (`row`) at `at`: a perk in good standing always does; a row in effect comes
/// before a perk that isn't in good standing; otherwise the perk, while it's
/// in effect.
fn perk_wins(perk: &Plan, row: Option<&Plan>, at: NaiveDateTime, grace_days: i64) -> bool {
    let perk_state = perk.state_at(at, grace_days);
    if perk_state == PlanState::Active {
        return true;
    }
    let row_in_effect = row.is_some_and(|row| row.state_at(at, grace_days).in_effect());
    !row_in_effect && perk_state.in_effect()
}

/// The perk as `keykeeperPlan.perk` says it.
fn perk_json(conn: &mut DbConnInner, perk: &Perk, whose: &PlanOwner) -> Query<Value> {
    let family = match (whose, perk.kind(), &perk.covers_org) {
        (PlanOwner::User(_), Some(PerkKind::Families), Some(org)) => organizations::table
            .filter(organizations::uuid.eq(org))
            .select(organizations::name)
            .first::<String>(conn)
            .optional()?
            .map(|name| json!({ "id": org, "name": name })),
        _ => None,
    };
    Ok(json!({
        "perk": perk.kind().map(PerkKind::json),
        "code": perk.code,
        "from": perk.source().map(PerkSource::json),
        "endsAt": perk.ends_at.map(|date| format_date(&date)),
        "family": family,
    }))
}

/// A price lock as `keykeeperPlan.priceLock` says it.
fn price_lock_json(lock: &Perk) -> Value {
    let seat_prices = lock.locked_price.is_some()
        && matches!(lock.locked_plan.as_deref(), Some(plan) if plan == PlanName::Business.as_str() || plan == PlanName::Msp.as_str());
    let (amount, currency, interval) = if seat_prices {
        (None, None, None)
    } else {
        (lock.locked_amount_cents, lock.locked_currency.clone(), lock.locked_interval.clone())
    };
    json!({
        "plan": lock.locked_plan,
        "amountCents": amount,
        "currency": currency,
        "interval": interval,
        "seatPrices": seat_prices,
        "lockedAt": lock.locked_at.map(|date| format_date(&date)),
        "from": lock.source().map(PerkSource::json),
    })
}

/// The one function's step for perks (`applying_row`): the row that applies
/// to `whose` at `at` once its free-for-life perk is read, before the row the
/// provider or the owner wrote (`perk_wins`). A client its MSP's pool covers
/// (`covered`) keeps the pool's plan.
pub(super) fn perk_overlay(
    conn: &mut DbConnInner,
    whose: &PlanOwner,
    covered: bool,
    row: Option<Plan>,
    at: NaiveDateTime,
    grace_days: i64,
) -> Query<Option<Plan>> {
    if covered {
        return Ok(row);
    }
    let free = match whose {
        PlanOwner::User(_) => find_perk(conn, whose, PerkKind::Premium)?,
        PlanOwner::Organization(org) => families_perk_of(conn, org)?,
        PlanOwner::Msp(_) => None,
    };
    if let Some(perk) = &free
        && let Some(perk_row) = row_of(perk, whose)
        && perk_wins(&perk_row, row.as_ref(), at, grace_days)
    {
        return Ok(Some(perk_row));
    }
    Ok(row)
}

/// What `whose` perks add to its plan as it's told (`plan_now`), given the
/// row that applies (`perk_overlay`): the perk it's paid by, if that row is
/// one, or for a person their Families perk, and a price lock.
pub(super) fn perks_now(
    conn: &mut DbConnInner,
    whose: &PlanOwner,
    row: Option<&Plan>,
    at: NaiveDateTime,
    grace_days: i64,
) -> Query<PerksNow> {
    let mut now = PerksNow {
        // A first year's lock from a trial is said once it has its price; a
        // lock from a code or by hand says it waits for one.
        price_lock: find_perk(conn, whose, PerkKind::PriceLock)?
            .filter(|lock| lock.locked_at.is_some() || lock.source() != Some(PerkSource::FirstYear))
            .map(|lock| price_lock_json(&lock)),
        ..PerksNow::default()
    };
    if let Some(row) = row
        && row.set_by == PERK_SET_BY
        && let Some(perk) = perks::table.filter(perks::uuid.eq(&row.uuid)).first::<Perk>(conn).optional()?
    {
        now.free_for_life = row.state_at(at, grace_days) == PlanState::Active;
        now.perk = Some(perk_json(conn, &perk, whose)?);
        return Ok(now);
    }
    // A person's Families perk shows on their own plan, whichever family it
    // covers, or that it waits for one.
    if matches!(whose, PlanOwner::User(_))
        && let Some(perk) = find_perk(conn, whose, PerkKind::Families)?
    {
        now.perk = Some(perk_json(conn, &perk, whose)?);
    }
    Ok(now)
}

/// A client's perk, as the MSP console shows it on the client's row: its own
/// Families perk or one that covers it. None for none.
pub async fn perk_shown_for_client(org: &OrganizationId, conn: &DbConn) -> Option<Value> {
    let whose = PlanOwner::Organization(org.clone());
    let found = conn.run(move |conn| client_perk_at(conn, org, &whose)).await;
    match found {
        Ok(found) => found,
        Err(e) => {
            warn!("A client's perk couldn't be read for the MSP console: {e:#?}");
            None
        }
    }
}

fn client_perk_at(conn: &mut DbConnInner, org: &OrganizationId, whose: &PlanOwner) -> Query<Option<Value>> {
    match families_perk_of(conn, org)? {
        Some(perk) => perk_json(conn, &perk, whose).map(Some),
        None => Ok(None),
    }
}

/// Whether `holder` exists.
fn holder_exists(conn: &mut DbConnInner, holder: &PlanOwner) -> Query<bool> {
    let found = match holder {
        PlanOwner::User(id) => users::table.filter(users::uuid.eq(id)).count().get_result::<i64>(conn)?,
        PlanOwner::Organization(id) => {
            organizations::table.filter(organizations::uuid.eq(id)).count().get_result::<i64>(conn)?
        }
        PlanOwner::Msp(id) => msps::table.filter(msps::uuid.eq(id)).count().get_result::<i64>(conn)?,
    };
    Ok(found > 0)
}

impl Perk {
    /// The owner gives `holder` a perk by hand. Answers why not, when it
    /// can't be given; nothing when there's no such account, organization,
    /// or MSP.
    pub async fn grant(
        holder: &PlanOwner,
        kind: PerkKind,
        ends_at: Option<NaiveDateTime>,
        note: Option<String>,
        conn: &DbConn,
    ) -> ApiResult<Option<Result<Self, &'static str>>> {
        if !kind.fits(holder) {
            return Ok(Some(Err(
                "That perk doesn't fit: Premium is a person's, Families a person's or an organization's, and a price lock anyone's.",
            )));
        }
        let at = Utc::now().naive_utc();
        let note = clean_note(note);
        conn.run(move |conn| grant_at(conn, holder, kind, ends_at, note, at).map_res("Error giving a perk")).await
    }

    /// Removes perk `uuid`, by hand (`SetBy::Operator`) or because its end
    /// date passed (`SetBy::Server`), and puts the plan it made paid back on
    /// its own row with the usual notices and grace (`grace_after_removal`).
    /// Answers the perk and that plan's owner, or nothing for no such perk.
    pub async fn remove(uuid: &str, set_by: SetBy, conn: &DbConn) -> ApiResult<Option<(Self, Option<PlanOwner>)>> {
        let uuid = uuid.to_owned();
        let removed = conn.run(move |conn| remove_at(conn, &uuid).map_res("Error removing a perk")).await?;
        let Some(perk) = removed else {
            return Ok(None);
        };
        let gave = perk.plan_it_gives();
        if let (Some(whose), Some(name)) = (&gave, perk.kind().and_then(PerkKind::plan)) {
            let at = Utc::now().naive_utc();
            let row = Plan::find(whose, conn).await?;
            if let Some(write) = grace_after_removal(row.as_ref(), name, at, CONFIG.plan_grace_days()) {
                Plan::set(whose, write, set_by, conn).await?;
            }
        }
        Ok(Some((perk, gave)))
    }

    /// As the owner's page lists it, with whose it is in words.
    fn to_json(&self, who: &str, covers: Option<&str>) -> Value {
        json!({
            "id": self.uuid,
            "who": who,
            "holder": self.holder().map(|holder| holder_json(&holder)),
            "perk": self.kind().map(PerkKind::json),
            "from": self.source().map(PerkSource::json),
            "code": self.code,
            "note": self.note,
            "grantedAt": format_date(&self.granted_at),
            "endsAt": self.ends_at.map(|date| format_date(&date)),
            "covers": covers,
            "lockedPrice": self.locked_price,
            "lockedAmountCents": self.locked_amount_cents,
            "lockedCurrency": self.locked_currency,
            "lockedInterval": self.locked_interval,
            "lockedAt": self.locked_at.map(|date| format_date(&date)),
        })
    }
}

fn grant_at(
    conn: &mut DbConnInner,
    holder: &PlanOwner,
    kind: PerkKind,
    ends_at: Option<NaiveDateTime>,
    note: Option<String>,
    at: NaiveDateTime,
) -> Query<Option<Result<Perk, &'static str>>> {
    conn.transaction::<_, diesel::result::Error, _>(|conn| {
        if !holder_exists(conn, holder)? {
            return Ok(None);
        }
        if find_perk(conn, holder, kind)?.is_some() {
            return Ok(Some(Err("They have that perk already.")));
        }
        if kind == PerkKind::Families
            && let PlanOwner::Organization(org) = holder
            && families_perk_of(conn, org)?.is_some()
        {
            return Ok(Some(Err("A person's Families perk covers that organization already.")));
        }
        let mut perk = insert_perk(conn, holder, kind, PerkSource::Owner, None, ends_at, note, at)?;
        if kind == PerkKind::Families
            && let PlanOwner::User(user) = holder
        {
            perk.covers_org = bind_family(conn, user)?;
        }
        Ok(Some(Ok(perk)))
    })
}

fn remove_at(conn: &mut DbConnInner, uuid: &str) -> Query<Option<Perk>> {
    conn.transaction::<_, diesel::result::Error, _>(|conn| {
        let Some(perk) = perks::table.filter(perks::uuid.eq(uuid)).first::<Perk>(conn).optional()? else {
            return Ok(None);
        };
        diesel::delete(perks::table.filter(perks::uuid.eq(uuid))).execute(conn)?;
        Ok(Some(perk))
    })
}

fn holder_json(holder: &PlanOwner) -> Value {
    match holder {
        PlanOwner::User(id) => json!({ "kind": "user", "id": id }),
        PlanOwner::Organization(id) => json!({ "kind": "organization", "id": id }),
        PlanOwner::Msp(id) => json!({ "kind": "msp", "id": id }),
    }
}

/// What removing a free-for-life perk writes to the plan it made paid, at
/// `at`: free until PLAN_GRACE_DAYS from then (reason `offer`, so the trial
/// reminders go and the banners say when it ends), as the perk's plan,
/// keeping whatever was paid. None when the plan's own row is in effect for
/// at least that long already, so nothing it pays for is touched.
fn grace_after_removal(row: Option<&Plan>, name: PlanName, at: NaiveDateTime, grace_days: i64) -> Option<PlanWrite> {
    let free_until = at.checked_add_signed(TimeDelta::try_days(grace_days).unwrap_or_default()).unwrap_or(at);
    if let Some(row) = row
        && row.state_at(at, grace_days).in_effect()
        && row.ends_at(grace_days).is_none_or(|end| end >= free_until)
    {
        return None;
    }
    let same_plan = row.filter(|row| row.name() == Some(name));
    let billed = same_plan.and_then(|row| Billed::parse(&row.billed)).unwrap_or(Billed::ByHand);
    let (standing, until, renews) = match same_plan.map(|row| (row.standing(), row.until, row.renews)) {
        Some((Standing::Until, Some(until), renews)) => (Standing::Until, Some(until), renews),
        _ => (Standing::None, None, false),
    };
    Some(PlanWrite {
        plan: name,
        free_until: Some(free_until),
        free_why: Some(FreeWhy::Offer),
        standing,
        until,
        renews,
        billed,
    })
}

/// The plans' clock: removes each perk whose end date has passed, as the
/// owner removing it would, and answers the plans that changed, for the sync
/// notice.
pub async fn end_perks_due(at: NaiveDateTime, conn: &DbConn) -> Vec<PlanOwner> {
    let due = conn
        .run(move |conn| {
            perks::table
                .filter(perks::ends_at.le(at))
                .select(perks::uuid)
                .load::<String>(conn)
                .map_res("Error loading the perks whose end date passed")
        })
        .await;
    let due = match due {
        Ok(due) => due,
        Err(e) => {
            error!("The perks whose end date passed couldn't be read: {e:#?}");
            return Vec::new();
        }
    };
    let mut changed = Vec::new();
    for uuid in due {
        match Perk::remove(&uuid, SetBy::Server, conn).await {
            Ok(Some((perk, gave))) => {
                info!(
                    "A perk's end date passed, so it was removed: {} for {}.",
                    perk.perk,
                    perk.holder().as_ref().map_or_else(|| "nobody".to_owned(), ToString::to_string)
                );
                changed.extend(gave);
            }
            Ok(None) => {}
            Err(e) => error!("A perk whose end date passed couldn't be removed: {e:#?}"),
        }
    }
    changed
}

// The price lock.

/// The first moment after the first year (PLAN_FIRST_YEAR_ENDS, a day in UTC).
fn first_year_end(last_day: &str) -> Option<NaiveDateTime> {
    NaiveDate::parse_from_str(last_day.trim(), "%Y-%m-%d").ok()?.succ_opt()?.and_hms_opt(0, 0, 0)
}

/// Whether `at` is in the first year: on or before PLAN_FIRST_YEAR_ENDS.
fn in_first_year(at: NaiveDateTime, last_day: &str) -> bool {
    first_year_end(last_day).is_some_and(|end| at < end)
}

/// A price lock with no price yet, for `holder`, unless they have one.
fn lock_without_price(conn: &mut DbConnInner, holder: &PlanOwner, source: PerkSource, at: NaiveDateTime) -> Query<()> {
    if find_perk(conn, holder, PerkKind::PriceLock)?.is_some() {
        return Ok(());
    }
    insert_once(conn, |conn| insert_perk(conn, holder, PerkKind::PriceLock, source, None, None, None, at).map(|_| 1))?;
    Ok(())
}

/// A trial starts for `whose` at `at` (`start_trial`): in the first year, its
/// price will be locked when it's first paid for, since the Pricing page says
/// "a paid plan or a trial".
pub(super) fn lock_at_trial_start(conn: &mut DbConnInner, whose: &PlanOwner, at: NaiveDateTime) -> Query<()> {
    if !in_first_year(at, &CONFIG.plan_first_year_ends()) {
        return Ok(());
    }
    lock_without_price(conn, whose, PerkSource::FirstYear, at)
}

/// After a provider's answer about `whose` plan is written: a period it says
/// is paid is recorded for the referral report, and on the first paid day the
/// price is locked, automatically in the first year (`last_day`), and for a
/// lock that waits for its price. `seat_prices` is what billing by the day
/// charges a seat of the answer's plan now. Answers whether a price was
/// locked.
fn paid_answer(
    conn: &mut DbConnInner,
    whose: &PlanOwner,
    provider: &str,
    answer: &ProviderAnswer,
    seat_prices: Option<&str>,
    at: NaiveDateTime,
    last_day: &str,
) -> Query<bool> {
    if answer.standing == Standing::None {
        return Ok(false);
    }
    if let (Some(paid), Some(subscription)) = (&answer.paid, &answer.subscription) {
        let (user_uuid, org_uuid, msp_uuid) = columns(whose);
        let payment = PlanPayment {
            uuid: crate::util::get_uuid(),
            user_uuid,
            org_uuid,
            msp_uuid,
            plan: answer.plan.as_str().to_owned(),
            provider: provider.to_owned(),
            subscription: subscription.clone(),
            period_start: paid.period_start,
            amount_cents: paid.amount_cents,
            currency: paid.currency.clone(),
            recorded_at: at,
        };
        insert_once(conn, |conn| diesel::insert_into(plan_payments::table).values(&payment).execute(conn))?;
    }
    if in_first_year(at, last_day) {
        lock_without_price(conn, whose, PerkSource::FirstYear, at)?;
    }
    let Some(lock) = find_perk(conn, whose, PerkKind::PriceLock)? else {
        return Ok(false);
    };
    if lock.locked_at.is_some() {
        return Ok(false);
    }
    let locked = diesel::update(perks::table.filter(perks::uuid.eq(&lock.uuid)).filter(perks::locked_at.is_null()));
    let written = match (answer.billed, &answer.paid, seat_prices) {
        (Billed::ByTheDay, _, Some(seat_prices)) => locked
            .set((
                perks::locked_plan.eq(answer.plan.as_str()),
                perks::locked_price.eq(seat_prices),
                perks::locked_at.eq(at),
            ))
            .execute(conn)?,
        (Billed::Prepaid, Some(paid), _) => locked
            .set((
                perks::locked_plan.eq(answer.plan.as_str()),
                perks::locked_price.eq(&paid.price),
                perks::locked_amount_cents.eq(paid.amount_cents),
                perks::locked_currency.eq(&paid.currency),
                perks::locked_interval.eq(&paid.interval),
                perks::locked_at.eq(at),
            ))
            .execute(conn)?,
        _ => 0,
    };
    Ok(written > 0)
}

/// See `paid_answer`. The billing look calls it after writing a provider's
/// answer; a failure is logged and changes nothing about the plan.
pub async fn after_provider_answer(
    whose: &PlanOwner,
    provider: &str,
    answer: Option<&ProviderAnswer>,
    at: NaiveDateTime,
    conn: &DbConn,
) {
    let Some(answer) = answer.filter(|answer| answer.standing != Standing::None).cloned() else {
        return;
    };
    let seat_prices = crate::keykeeper_billing::seat_prices_text(answer.plan);
    let last_day = CONFIG.plan_first_year_ends();
    let done =
        conn.run(move |conn| paid_answer(conn, whose, provider, &answer, seat_prices.as_deref(), at, &last_day)).await;
    match done {
        Ok(true) => info!("The price of the plan of {whose} is locked from its first payment."),
        Ok(false) => {}
        Err(e) => error!("A payment for the plan of {whose} couldn't be recorded: {e:#?}"),
    }
}

/// The provider's price `whose` is locked to for `plan`, a year or a month at
/// a time: what Checkout uses when they pay again.
pub async fn locked_price(whose: &PlanOwner, plan: PlanName, conn: &DbConn) -> Option<String> {
    let lock = conn.run(move |conn| find_perk(conn, whose, PerkKind::PriceLock)).await.ok().flatten()?;
    if lock.locked_plan.as_deref() != Some(plan.as_str()) || lock.locked_amount_cents.is_none() {
        return None;
    }
    lock.locked_price
}

/// The seat prices `whose` plan, billed by the day, is locked to, as the
/// setting wrote them, with the plan they're for.
pub async fn locked_seat_prices(whose: &PlanOwner, conn: &DbConn) -> Option<(PlanName, String)> {
    let lock = conn.run(move |conn| find_perk(conn, whose, PerkKind::PriceLock)).await.ok().flatten()?;
    let plan = PlanName::parse(lock.locked_plan.as_deref()?)?;
    if !matches!(plan, PlanName::Business | PlanName::Msp) {
        return None;
    }
    Some((plan, lock.locked_price?))
}

// Referral codes.

/// What a referral code is made of: capitals and digits that can't be misread.
const REFERRAL_ALPHABET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
const REFERRAL_LENGTH: usize = 8;

fn referral_code_of(conn: &mut DbConnInner, whose: &PlanOwner) -> Query<Option<String>> {
    let codes = referral_codes::table.select(referral_codes::code);
    match whose {
        PlanOwner::User(id) => codes.filter(referral_codes::user_uuid.eq(id)).first::<String>(conn).optional(),
        PlanOwner::Organization(id) => codes.filter(referral_codes::org_uuid.eq(id)).first::<String>(conn).optional(),
        PlanOwner::Msp(id) => codes.filter(referral_codes::msp_uuid.eq(id)).first::<String>(conn).optional(),
    }
}

fn referral_code_at(conn: &mut DbConnInner, whose: &PlanOwner, at: NaiveDateTime) -> Query<String> {
    for _ in 0..20 {
        if let Some(code) = referral_code_of(conn, whose)? {
            return Ok(code);
        }
        let code = crate::crypto::get_random_string(REFERRAL_ALPHABET, REFERRAL_LENGTH);
        if find_code(conn, &code)?.is_some() {
            continue;
        }
        let (user_uuid, org_uuid, msp_uuid) = columns(whose);
        let row = ReferralCode {
            code: code.clone(),
            user_uuid,
            org_uuid,
            msp_uuid,
            created_at: at,
        };
        // Taken: the code was someone's, or `whose` got one at the same
        // moment, which the next turn finds.
        if insert_once(conn, |conn| diesel::insert_into(referral_codes::table).values(&row).execute(conn))? {
            return Ok(code);
        }
    }
    Err(diesel::result::Error::NotFound)
}

/// `whose` referral code, made the first time it's asked for.
pub async fn referral_code_for(whose: &PlanOwner, conn: &DbConn) -> ApiResult<String> {
    let at = Utc::now().naive_utc();
    conn.run(move |conn| referral_code_at(conn, whose, at).map_res("Error making a referral code")).await
}

/// The share new referrals get with no change made on the admin page.
pub const DEFAULT_SHARE_PERCENT: i32 = 20;

fn current_rate(conn: &mut DbConnInner) -> Query<i32> {
    referral_rates::table
        .order((referral_rates::set_at.desc(), referral_rates::uuid.desc()))
        .select(referral_rates::share_percent)
        .first::<i32>(conn)
        .optional()
        .map(|rate| rate.unwrap_or(DEFAULT_SHARE_PERCENT))
}

/// The share new referrals get now, in whole percent.
pub async fn referral_rate(conn: &DbConn) -> ApiResult<i32> {
    conn.run(|conn| current_rate(conn).map_res("Error reading the referral share")).await
}

/// The owner changes the share new referrals get, from 0 to 100 percent.
/// Referrals recorded before keep theirs. Answers the share before.
pub async fn set_referral_rate(percent: i32, conn: &DbConn) -> ApiResult<Result<i32, &'static str>> {
    if !(0..=100).contains(&percent) {
        return Ok(Err("The share is a whole percent from 0 to 100."));
    }
    let at = Utc::now().naive_utc();
    conn.run(move |conn| set_rate_at(conn, percent, at).map(Ok).map_res("Error changing the referral share")).await
}

fn set_rate_at(conn: &mut DbConnInner, percent: i32, at: NaiveDateTime) -> Query<i32> {
    conn.transaction::<_, diesel::result::Error, _>(|conn| {
        let before = current_rate(conn)?;
        diesel::insert_into(referral_rates::table)
            .values((
                referral_rates::uuid.eq(crate::util::get_uuid()),
                referral_rates::share_percent.eq(percent),
                referral_rates::set_at.eq(at),
            ))
            .execute(conn)?;
        Ok(before)
    })
}

// The owner's page.

/// An account, an organization, or an MSP, in words: an email or a name.
fn name_of(conn: &mut DbConnInner, whose: &PlanOwner) -> Query<String> {
    let name = match whose {
        PlanOwner::User(id) => {
            users::table.filter(users::uuid.eq(id)).select(users::email).first::<String>(conn).optional()?
        }
        PlanOwner::Organization(id) => organizations::table
            .filter(organizations::uuid.eq(id))
            .select(organizations::name)
            .first::<String>(conn)
            .optional()?,
        PlanOwner::Msp(id) => {
            msps::table.filter(msps::uuid.eq(id)).select(msps::name).first::<String>(conn).optional()?
        }
    };
    Ok(name.unwrap_or_else(|| whose.to_string()))
}

/// Every code, every perk, and the share, for the owner's page.
pub async fn perks_overview(conn: &DbConn) -> ApiResult<Value> {
    conn.run(|conn| overview_at(conn).map_res("Error loading the perks")).await
}

fn overview_at(conn: &mut DbConnInner) -> Query<Value> {
    let codes = perk_codes::table.order(perk_codes::created_at.desc()).load::<PerkCode>(conn)?;
    let all = perks::table.order(perks::granted_at.desc()).load::<Perk>(conn)?;
    let mut listed = Vec::new();
    for perk in &all {
        let who = match perk.holder() {
            Some(holder) => name_of(conn, &holder)?,
            None => String::new(),
        };
        let covers = match &perk.covers_org {
            Some(org) => Some(name_of(conn, &PlanOwner::Organization(org.clone()))?),
            None => None,
        };
        listed.push(perk.to_json(&who, covers.as_deref()));
    }
    let share = current_rate(conn)?;
    Ok(json!({
        "codes": codes.iter().map(PerkCode::to_json).collect::<Vec<_>>(),
        "perks": listed,
        "sharePercent": share,
    }))
}

/// How deep a referral tree goes before it stops: far past anything real.
const TREE_DEPTH: usize = 50;

fn tree_below(
    conn: &mut DbConnInner,
    all: &[Referral],
    referrer: &PlanOwner,
    seen: &mut HashSet<UserId>,
    depth: usize,
) -> Query<Vec<Value>> {
    let mut brought = Vec::new();
    if depth >= TREE_DEPTH {
        return Ok(brought);
    }
    for referral in all.iter().filter(|referral| referral.referrer().as_ref() == Some(referrer)) {
        if !seen.insert(referral.user_uuid.clone()) {
            continue;
        }
        let person = PlanOwner::User(referral.user_uuid.clone());
        let below = tree_below(conn, all, &person, seen, depth + 1)?;
        let who = name_of(conn, &person)?;
        brought.push(json!({
            "userId": referral.user_uuid,
            "who": who,
            "since": format_date(&referral.created_at),
            "code": referral.code,
            "sharePercent": referral.share_percent,
            "brought": below,
        }));
    }
    Ok(brought)
}

/// Who `root` brought in, and who those people brought in, all the way down.
pub async fn referral_tree(root: &PlanOwner, conn: &DbConn) -> ApiResult<Value> {
    conn.run(move |conn| tree_at(conn, root).map_res("Error loading a referral tree")).await
}

fn tree_at(conn: &mut DbConnInner, root: &PlanOwner) -> Query<Value> {
    let all = referrals::table.order(referrals::created_at.asc()).load::<Referral>(conn)?;
    let mut seen = HashSet::new();
    let brought = tree_below(conn, &all, root, &mut seen, 0)?;
    let who = name_of(conn, root)?;
    Ok(json!({
        "who": who,
        "holder": holder_json(root),
        "brought": brought,
    }))
}

// The month's referral report.

/// A payment counts toward the share once it's this old: the refund window.
pub const REFUND_WINDOW_DAYS: i64 = 30;
/// A referrer's share is paid once it comes to this much, in cents; less
/// rolls into the next month.
pub const PAY_AT_LEAST_CENTS: i64 = 2_500;

/// One payment by a referred customer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportPayment {
    pub customer: String,
    pub what: String,
    pub paid_on: NaiveDateTime,
    pub amount_cents: i64,
    pub share_percent: i32,
    pub share_cents: i64,
    /// When it's 30 days old and counts toward the share.
    pub counts_from: NaiveDateTime,
}

/// One referrer's month.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportReferrer {
    pub referrer: String,
    /// The payments their customers made in the month.
    pub payments: Vec<ReportPayment>,
    /// The shares of payments that turned 30 days old in the month.
    pub counted_cents: i64,
    /// What was under the least paid in earlier months, carried in.
    pub carried_in_cents: i64,
    /// What's owed this month: everything counted so far, once it's at least
    /// PAY_AT_LEAST_CENTS, and otherwise 0.
    pub owed_cents: i64,
    /// What rolls into the next month instead.
    pub rolls_over_cents: i64,
}

/// The month's referral report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReferralReport {
    /// `YYYY-MM`.
    pub month: String,
    pub referrers: Vec<ReportReferrer>,
}

/// The first moment of month `month` (`YYYY-MM`) and of the next.
fn month_bounds(month: &str) -> Option<(NaiveDateTime, NaiveDateTime)> {
    let (year, number) = month.split_once('-')?;
    if year.len() != 4 || number.len() != 2 {
        return None;
    }
    let first = NaiveDate::from_ymd_opt(year.parse().ok()?, number.parse().ok()?, 1)?;
    let next = if first.month() == 12 {
        NaiveDate::from_ymd_opt(first.year() + 1, 1, 1)?
    } else {
        NaiveDate::from_ymd_opt(first.year(), first.month() + 1, 1)?
    };
    Some((first.and_hms_opt(0, 0, 0)?, next.and_hms_opt(0, 0, 0)?))
}

fn month_of(at: NaiveDateTime) -> String {
    format!("{:04}-{:02}", at.year(), at.month())
}

/// A share of `amount_cents` at `percent`, to the cent, rounded half up.
fn share_of(amount_cents: i64, percent: i32) -> i64 {
    amount_cents.saturating_mul(i64::from(percent)).saturating_add(50).div_euclid(100)
}

/// A payment as the report reads it, before it's put with a referrer.
struct Paid {
    owner: PlanOwner,
    what: String,
    paid_on: NaiveDateTime,
    amount_cents: i64,
}

/// One referrer's month, from the shares of all their customers' payments
/// (each with when it was paid and its share): the shares count once they're
/// 30 days old, and add up month after month until they reach the least that's
/// paid, which is then owed and starts again from 0.
fn referrer_month(month: &str, shares: &[(NaiveDateTime, i64)]) -> (i64, i64, i64, i64) {
    let mut by_month: BTreeMap<String, i64> = BTreeMap::new();
    for (paid_on, share) in shares {
        let counts_from = *paid_on + TimeDelta::days(REFUND_WINDOW_DAYS);
        *by_month.entry(month_of(counts_from)).or_default() += share;
    }
    let mut carry = 0;
    for (counted_month, counted) in &by_month {
        if counted_month.as_str() >= month {
            break;
        }
        carry += counted;
        if carry >= PAY_AT_LEAST_CENTS {
            carry = 0;
        }
    }
    let counted = by_month.get(month).copied().unwrap_or(0);
    let total = carry + counted;
    if total >= PAY_AT_LEAST_CENTS {
        (counted, carry, total, 0)
    } else {
        (counted, carry, 0, total)
    }
}

/// Every organization `user` owns (confirmed, and not a place an MSP made),
/// and every MSP they're an admin of.
fn owned_by(conn: &mut DbConnInner, user: &UserId) -> Query<Vec<PlanOwner>> {
    let places: Vec<(String, OrganizationId)> = users_organizations::table
        .filter(users_organizations::user_uuid.eq(user))
        .filter(users_organizations::atype.eq(MembershipType::Owner as i32))
        .filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
        .select((users_organizations::uuid, users_organizations::org_uuid))
        .load::<(String, OrganizationId)>(conn)?;
    let mut owned = Vec::new();
    for (place, org) in places {
        let from_msp = msp_memberships::table
            .filter(msp_memberships::membership_uuid.eq(&place))
            .count()
            .get_result::<i64>(conn)?;
        if from_msp == 0 {
            owned.push(PlanOwner::Organization(org));
        }
    }
    owned.extend(
        msp_staff::table
            .filter(msp_staff::user_uuid.eq(user))
            .filter(msp_staff::role.eq(MspRole::Admin as i32))
            .select(msp_staff::msp_uuid)
            .load::<MspId>(conn)?
            .into_iter()
            .map(PlanOwner::Msp),
    );
    Ok(owned)
}

fn report_at(conn: &mut DbConnInner, month: &str, start: NaiveDateTime, end: NaiveDateTime) -> Query<ReferralReport> {
    let all =
        referrals::table.order((referrals::created_at.asc(), referrals::user_uuid.asc())).load::<Referral>(conn)?;
    // Each customer under the first referral that reaches it.
    let mut customer_of: HashMap<PlanOwner, usize> = HashMap::new();
    for (n, referral) in all.iter().enumerate() {
        customer_of.entry(PlanOwner::User(referral.user_uuid.clone())).or_insert(n);
        for place in owned_by(conn, &referral.user_uuid)? {
            customer_of.entry(place).or_insert(n);
        }
    }

    let mut paid = Vec::new();
    for payment in plan_payments::table.load::<PlanPayment>(conn)? {
        if let Some(owner) = owner_of(payment.user_uuid, payment.org_uuid, payment.msp_uuid) {
            let what = match PlanName::parse(&payment.plan) {
                Some(PlanName::Premium) => "Premium",
                Some(PlanName::Families) => "Families",
                Some(PlanName::Business) => "Business",
                _ => "MSP seat pool",
            };
            paid.push(Paid {
                owner,
                what: what.to_owned(),
                paid_on: payment.period_start,
                amount_cents: payment.amount_cents,
            });
        }
    }
    let invoices = plan_invoices::table
        .filter(plan_invoices::sent_at.is_not_null())
        .select((
            plan_invoices::org_uuid,
            plan_invoices::msp_uuid,
            plan_invoices::month,
            plan_invoices::plan,
            plan_invoices::amount_cents,
            plan_invoices::sent_at.assume_not_null(),
        ))
        .load::<(Option<OrganizationId>, Option<MspId>, String, String, i64, NaiveDateTime)>(conn)?;
    for (org, msp, invoiced_month, plan, amount_cents, sent_at) in invoices {
        if let Some(owner) = owner_of(None, org, msp) {
            let what = if plan == PlanName::Msp.as_str() {
                "MSP seat pool"
            } else {
                "Business"
            };
            paid.push(Paid {
                owner,
                what: format!("{what}, {invoiced_month}"),
                paid_on: sent_at,
                amount_cents,
            });
        }
    }

    // Each referrer's payments, in the order referrers first referred someone.
    let mut referrers: Vec<PlanOwner> = Vec::new();
    let mut theirs: HashMap<PlanOwner, Vec<(usize, Paid)>> = HashMap::new();
    for payment in paid {
        let Some(&n) = customer_of.get(&payment.owner) else {
            continue;
        };
        let Some(referrer) = all[n].referrer() else {
            continue;
        };
        theirs.entry(referrer).or_default().push((n, payment));
    }
    for referral in &all {
        if let Some(referrer) = referral.referrer()
            && theirs.contains_key(&referrer)
            && !referrers.contains(&referrer)
        {
            referrers.push(referrer);
        }
    }

    let mut report = ReferralReport {
        month: month.to_owned(),
        referrers: Vec::new(),
    };
    for referrer in referrers {
        let mut payments = theirs.remove(&referrer).unwrap_or_default();
        payments.sort_by_key(|(_, payment)| payment.paid_on);
        let mut shares = Vec::new();
        let mut lines = Vec::new();
        for (n, payment) in &payments {
            let percent = all[*n].share_percent;
            let share = share_of(payment.amount_cents, percent);
            shares.push((payment.paid_on, share));
            if payment.paid_on >= start && payment.paid_on < end {
                lines.push(ReportPayment {
                    customer: name_of(conn, &payment.owner)?,
                    what: payment.what.clone(),
                    paid_on: payment.paid_on,
                    amount_cents: payment.amount_cents,
                    share_percent: percent,
                    share_cents: share,
                    counts_from: payment.paid_on + TimeDelta::days(REFUND_WINDOW_DAYS),
                });
            }
        }
        let (counted, carried_in, owed, rolls_over) = referrer_month(month, &shares);
        if lines.is_empty() && counted == 0 && carried_in == 0 {
            continue;
        }
        report.referrers.push(ReportReferrer {
            referrer: name_of(conn, &referrer)?,
            payments: lines,
            counted_cents: counted,
            carried_in_cents: carried_in,
            owed_cents: owed,
            rolls_over_cents: rolls_over,
        });
    }
    Ok(report)
}

/// Cents as dollars: "15.00".
fn dollars(cents: i64) -> String {
    let sign = if cents < 0 {
        "-"
    } else {
        ""
    };
    let cents = cents.unsigned_abs();
    format!("{sign}{}.{:02}", cents / 100, cents % 100)
}

fn day(at: &NaiveDateTime) -> String {
    at.format("%Y-%m-%d").to_string()
}

/// A CSV field: quoted when it must be, and never read as a formula by a
/// spreadsheet (people name their own organizations).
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

impl ReferralReport {
    /// Month `month` (`YYYY-MM`), or nothing when that isn't a month.
    pub async fn for_month(month: &str, conn: &DbConn) -> ApiResult<Option<Self>> {
        let Some((start, end)) = month_bounds(month) else {
            return Ok(None);
        };
        let month = month.to_owned();
        conn.run(move |conn| {
            report_at(conn, &month, start, end).map(Some).map_res("Error working out a referral report")
        })
        .await
    }

    pub fn to_json(&self) -> Value {
        let referrers: Vec<Value> = self
            .referrers
            .iter()
            .map(|referrer| {
                json!({
                    "referrer": referrer.referrer,
                    "payments": referrer.payments.iter().map(|payment| json!({
                        "customer": payment.customer,
                        "what": payment.what,
                        "paidOn": format_date(&payment.paid_on),
                        "amountCents": payment.amount_cents,
                        "sharePercent": payment.share_percent,
                        "shareCents": payment.share_cents,
                        "countsFrom": format_date(&payment.counts_from),
                    })).collect::<Vec<_>>(),
                    "countedCents": referrer.counted_cents,
                    "carriedInCents": referrer.carried_in_cents,
                    "owedCents": referrer.owed_cents,
                    "rollsOverCents": referrer.rolls_over_cents,
                })
            })
            .collect();
        json!({
            "month": self.month,
            "refundWindowDays": REFUND_WINDOW_DAYS,
            "payAtLeastCents": PAY_AT_LEAST_CENTS,
            "referrers": referrers,
        })
    }

    /// As CSV, with a byte order mark so spreadsheets read names with accents
    /// right: one line for each payment made in the month, then for each
    /// referrer what counted this month, what was carried in, and what's owed
    /// this month or rolls into the next.
    pub fn to_csv(&self) -> String {
        let mut out = String::from("\u{feff}Referrer,Customer,What,Paid on,Paid,Share,Owed,Counts from\r\n");
        for referrer in &self.referrers {
            let who = csv_field(&referrer.referrer);
            for payment in &referrer.payments {
                let _ = write!(
                    out,
                    "{who},{},{},{},{},{}%,{},{}\r\n",
                    csv_field(&payment.customer),
                    csv_field(&payment.what),
                    day(&payment.paid_on),
                    dollars(payment.amount_cents),
                    payment.share_percent,
                    dollars(payment.share_cents),
                    day(&payment.counts_from),
                );
            }
            let _ = write!(out, "{who},,Counted this month,,,,{},\r\n", dollars(referrer.counted_cents));
            let _ = write!(out, "{who},,Carried from earlier months,,,,{},\r\n", dollars(referrer.carried_in_cents));
            if referrer.owed_cents > 0 {
                let _ = write!(out, "{who},,Owed this month,,,,{},\r\n", dollars(referrer.owed_cents));
            } else {
                let _ = write!(out, "{who},,Rolls into next month,,,,{},\r\n", dollars(referrer.rolls_over_cents));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::db::{
        DbPool,
        models::{Membership, Msp, OrgSetup, Organization, PaidPeriod, Terms, User, plan_at, what_a_person_gets},
    };

    /// Noon on March 1, 2027, in the first year.
    fn noon() -> NaiveDateTime {
        NaiveDate::from_ymd_opt(2027, 3, 1).unwrap().and_hms_opt(12, 0, 0).unwrap()
    }

    fn date(year: i32, month: u32, day: u32) -> NaiveDateTime {
        NaiveDate::from_ymd_opt(year, month, day).unwrap().and_hms_opt(12, 0, 0).unwrap()
    }

    fn days(n: i64) -> TimeDelta {
        TimeDelta::days(n)
    }

    fn row(plan: PlanName) -> Plan {
        Plan {
            uuid: crate::util::get_uuid(),
            user_uuid: None,
            org_uuid: None,
            msp_uuid: None,
            plan: plan.as_str().to_owned(),
            free_until: None,
            free_why: None,
            standing: Standing::None.as_str().to_owned(),
            until: None,
            renews: false,
            billed: Billed::ByHand.as_str().to_owned(),
            set_by: SetBy::Operator.as_str().to_owned(),
            provider: None,
            provider_customer: None,
            provider_subscription: None,
            checked_at: None,
            updated_at: noon(),
        }
    }

    // Codes as people type them.

    #[test]
    fn a_code_is_letters_and_digits_whatever_the_case() {
        assert_eq!(normalize_code(" family ").as_deref(), Some("FAMILY"));
        assert_eq!(normalize_code("fam-ily").as_deref(), Some("FAMILY"));
        assert_eq!(normalize_code("Ab Cd 23").as_deref(), Some("ABCD23"));
        assert_eq!(normalize_code("ab"), None);
        assert_eq!(normalize_code("f@mily"), None);
        assert_eq!(normalize_code("famíly"), None);
        assert_eq!(normalize_code(&"A".repeat(33)), None);
        assert_eq!(normalize_code(&"a".repeat(32)).as_deref(), Some("A".repeat(32).as_str()));
    }

    // A perk's row, and which comes first.

    #[test]
    fn a_free_perk_is_paid_with_no_end_and_comes_before_the_row() {
        let ana = PlanOwner::User("ana".to_owned().into());
        let perk = Perk {
            uuid: "perk-1".to_owned(),
            user_uuid: Some("ana".to_owned().into()),
            org_uuid: None,
            msp_uuid: None,
            covers_org: None,
            perk: PerkKind::Premium.as_str().to_owned(),
            source: PerkSource::Code.as_str().to_owned(),
            code_uuid: None,
            code: Some("FOUNDERS".to_owned()),
            note: None,
            granted_at: noon(),
            ends_at: None,
            locked_plan: None,
            locked_price: None,
            locked_amount_cents: None,
            locked_currency: None,
            locked_interval: None,
            locked_at: None,
        };
        let free = row_of(&perk, &ana).unwrap();
        assert_eq!(free.name(), Some(PlanName::Premium));
        assert_eq!(free.state_at(noon() + days(36_500), 14), PlanState::Active);
        assert_eq!(free.ends_at(14), None);
        // Premium is a person's: it's no organization's row.
        assert_eq!(row_of(&perk, &PlanOwner::Organization("acme".to_owned().into())), None);

        // Before a row that ended, a trial, or one paid for.
        let ended = Plan {
            free_until: Some(noon() - days(1)),
            free_why: Some("trial".to_owned()),
            ..row(PlanName::Premium)
        };
        assert!(perk_wins(&free, None, noon(), 14));
        assert!(perk_wins(&free, Some(&ended), noon(), 14));
        let paid = Plan {
            standing: "until".to_owned(),
            until: Some(noon() + days(300)),
            renews: true,
            ..row(PlanName::Premium)
        };
        assert!(perk_wins(&free, Some(&paid), noon(), 14));

        // One with an end date: then the usual grace, and a row in effect
        // comes first once it isn't in good standing.
        let ending = Perk {
            ends_at: Some(noon()),
            ..perk
        };
        let ending = row_of(&ending, &ana).unwrap();
        assert_eq!(ending.state_at(noon(), 14), PlanState::Active);
        assert_eq!(ending.state_at(noon() + days(1), 14), PlanState::PaymentDue);
        assert!(perk_wins(&ending, Some(&ended), noon() + days(1), 14));
        assert!(!perk_wins(&ending, Some(&paid), noon() + days(1), 14));
        assert!(!perk_wins(&ending, None, noon() + days(15), 14));
    }

    #[test]
    fn removing_a_perk_gives_the_usual_grace_unless_the_plan_is_paid_for_longer() {
        let at = noon();
        // Nothing underneath: free until the grace's end, as the perk's plan.
        let write = grace_after_removal(None, PlanName::Premium, at, 7).unwrap();
        assert_eq!(write.plan, PlanName::Premium);
        assert_eq!(write.free_until, Some(at + days(7)));
        assert_eq!(write.free_why, Some(FreeWhy::Offer));
        assert_eq!(write.standing, Standing::None);
        assert!(write.refusal(&PlanOwner::User("ana".to_owned().into())).is_none());

        // A Business trial long over under a family's perk: the family keeps
        // being a family through the grace.
        let trial = Plan {
            free_until: Some(at - days(60)),
            free_why: Some("trial".to_owned()),
            ..row(PlanName::Business)
        };
        let write = grace_after_removal(Some(&trial), PlanName::Families, at, 7).unwrap();
        assert_eq!(write.plan, PlanName::Families);
        assert_eq!(write.free_until, Some(at + days(7)));
        assert!(write.refusal(&PlanOwner::Organization("acme".to_owned().into())).is_none());

        // Paid for a year: nothing is written.
        let paid = Plan {
            standing: "until".to_owned(),
            until: Some(at + days(300)),
            renews: true,
            ..row(PlanName::Premium)
        };
        assert_eq!(grace_after_removal(Some(&paid), PlanName::Premium, at, 7), None);

        // Paid through tomorrow and canceled: free for the grace, keeping what
        // was paid.
        let ending = Plan {
            standing: "until".to_owned(),
            until: Some(at + days(1)),
            renews: false,
            billed: Billed::Prepaid.as_str().to_owned(),
            ..row(PlanName::Premium)
        };
        let write = grace_after_removal(Some(&ending), PlanName::Premium, at, 7).unwrap();
        assert_eq!((write.standing, write.until, write.billed), (Standing::Until, Some(at + days(1)), Billed::Prepaid));
        assert_eq!(write.free_until, Some(at + days(7)));
    }

    // The price lock's first year.

    #[test]
    fn the_first_year_ends_after_its_last_day_in_utc() {
        let last = "2027-12-31";
        let end = date(2028, 1, 1) - TimeDelta::hours(12);
        assert!(in_first_year(date(2027, 12, 30), last));
        assert!(in_first_year(end - TimeDelta::seconds(1), last));
        assert!(!in_first_year(end, last));
        assert!(!in_first_year(date(2028, 1, 2), last));
        // A setting that isn't a day locks nobody.
        assert!(!in_first_year(date(2027, 3, 1), "December 31, 2027"));
    }

    // The month's report.

    #[test]
    fn a_share_is_rounded_half_up_to_the_cent() {
        assert_eq!(share_of(1500, 20), 300);
        assert_eq!(share_of(3600, 20), 720);
        assert_eq!(share_of(1, 50), 1);
        assert_eq!(share_of(2, 20), 0);
        assert_eq!(share_of(1234, 15), 185);
        assert_eq!(share_of(1500, 0), 0);
    }

    #[test]
    fn shares_count_after_30_days_and_roll_over_until_they_reach_25_dollars() {
        // Paid March 5: counts from April 4, in April.
        let one = [(date(2027, 3, 5), 300)];
        assert_eq!(referrer_month("2027-03", &one), (0, 0, 0, 0));
        assert_eq!(referrer_month("2027-04", &one), (300, 0, 0, 300));
        // Nothing new in May: April's rolls in, and on.
        assert_eq!(referrer_month("2027-05", &one), (0, 300, 0, 300));

        // Enough by June: everything counted so far is owed then, and starts
        // again from 0.
        let more = [(date(2027, 3, 5), 300), (date(2027, 5, 10), 2_000), (date(2027, 5, 20), 200)];
        assert_eq!(referrer_month("2027-06", &more), (2_200, 300, 2_500, 0));
        assert_eq!(referrer_month("2027-07", &more), (0, 0, 0, 0));
        // Just under: rolls over.
        let under = [(date(2027, 5, 10), 2_499)];
        assert_eq!(referrer_month("2027-06", &under), (2_499, 0, 0, 2_499));
        // Thirty days after January 31 is March 2.
        let late = [(date(2027, 1, 31), 2_500)];
        assert_eq!(referrer_month("2027-02", &late), (0, 0, 0, 0));
        assert_eq!(referrer_month("2027-03", &late), (2_500, 0, 2_500, 0));
    }

    #[test]
    fn the_csv_quotes_names_and_never_starts_a_formula() {
        assert_eq!(csv_field("Acme, Inc."), "\"Acme, Inc.\"");
        assert_eq!(csv_field("=HYPERLINK(1)"), "'=HYPERLINK(1)");
        assert_eq!(csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(dollars(1500), "15.00");
        assert_eq!(dollars(5), "0.05");
        let report = ReferralReport {
            month: "2027-04".to_owned(),
            referrers: vec![ReportReferrer {
                referrer: "ref@example.test".to_owned(),
                payments: vec![ReportPayment {
                    customer: "Rivera, family".to_owned(),
                    what: "Families".to_owned(),
                    paid_on: date(2027, 4, 2),
                    amount_cents: 3600,
                    share_percent: 20,
                    share_cents: 720,
                    counts_from: date(2027, 5, 2),
                }],
                counted_cents: 300,
                carried_in_cents: 0,
                owed_cents: 0,
                rolls_over_cents: 300,
            }],
        };
        let csv = report.to_csv();
        assert!(csv.starts_with("\u{feff}Referrer,Customer,What,Paid on,Paid,Share,Owed,Counts from\r\n"));
        assert!(csv.contains("ref@example.test,\"Rivera, family\",Families,2027-04-02,36.00,20%,7.20,2027-05-02\r\n"));
        assert!(csv.contains("ref@example.test,,Counted this month,,,,3.00,\r\n"));
        assert!(csv.contains("ref@example.test,,Rolls into next month,,,,3.00,\r\n"));
        assert!(!csv.contains("Owed this month"));
    }

    // On a database.

    async fn person(name: &str, conn: &DbConn) -> User {
        let mut user = User::new(&format!("{name}-{}@example.test", crate::util::get_uuid()), None);
        user.save(conn).await.unwrap();
        user
    }

    async fn organization(name: &str, conn: &DbConn) -> Organization {
        let org = Organization::new(name.to_owned(), "billing@example.test", None, None);
        org.save(conn).await.unwrap();
        org
    }

    async fn join(user: &User, org: &Organization, atype: MembershipType, status: MembershipStatus, conn: &DbConn) {
        let mut member = Membership::new(user.uuid.clone(), org.uuid.clone(), None);
        member.atype = atype as i32;
        member.status = status as i32;
        member.save(conn).await.unwrap();
    }

    /// An organization `owner` made as a family, as New organization makes one.
    async fn family(name: &str, owner: &User, conn: &DbConn) -> Organization {
        let org = organization(name, conn).await;
        join(owner, &org, MembershipType::Owner, MembershipStatus::Confirmed, conn).await;
        OrgSetup::new(org.uuid.clone(), Some(FAMILY_PRESET.to_owned()), None, false)
            .unwrap()
            .insert(conn)
            .await
            .unwrap();
        org
    }

    async fn client_of(msp: &Msp, org: &Organization, conn: &DbConn) {
        let (org, msp) = (org.uuid.clone(), msp.uuid.clone());
        conn.run(move |conn| {
            diesel::insert_into(msp_clients::table)
                .values((
                    msp_clients::org_uuid.eq(org),
                    msp_clients::msp_uuid.eq(msp),
                    msp_clients::created_at.eq(Utc::now().naive_utc()),
                ))
                .execute(conn)
        })
        .await
        .unwrap();
    }

    async fn code(text: &str, kind: PerkKind, limit: i64, conn: &DbConn) -> PerkCode {
        PerkCode::create(text, kind, limit, None, conn).await.unwrap().unwrap()
    }

    async fn perks_of(holder: &PlanOwner, conn: &DbConn) -> Vec<String> {
        let holder = holder.clone();
        conn.run(move |conn| {
            let (user, org, msp) = columns(&holder);
            perks::table
                .filter(perks::user_uuid.eq(user).or(perks::org_uuid.eq(org)).or(perks::msp_uuid.eq(msp)))
                .select(perks::perk)
                .order(perks::perk.asc())
                .load::<String>(conn)
        })
        .await
        .unwrap()
    }

    async fn uses_of(text: &str, conn: &DbConn) -> i32 {
        let text = text.to_owned();
        conn.run(move |conn| find_code(conn, &text)).await.unwrap().unwrap().uses
    }

    async fn redeem(user: &User, text: &str, conn: &DbConn) -> Result<Redeemed, Refused> {
        Redeemed::redeem(&user.uuid, text, conn).await.unwrap()
    }

    /// Each perk's effect on Standing: what the one function makes of a
    /// person's Premium and an organization's Families, free for life.
    async fn perks_in_standing(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let at = Utc::now().naive_utc();

        // Premium free for life: a Free account is paid for, with nothing to pay.
        let ana = person("ana", &conn).await;
        let whose = PlanOwner::User(ana.uuid.clone());
        assert_eq!(plan_at(&whose, Some(&ana.uuid), at, &conn).await.unwrap().state, None);
        code("FOUNDERS", PerkKind::Premium, 50, &conn).await;
        assert_eq!(redeem(&ana, "founders", &conn).await, Ok(Redeemed::Perk(PerkKind::Premium)));
        let plan = plan_at(&whose, Some(&ana.uuid), at, &conn).await.unwrap();
        assert_eq!(plan.state, Some(PlanState::Active));
        assert_eq!(plan.row.as_ref().and_then(Plan::name), Some(PlanName::Premium));
        assert!(plan.perks.free_for_life);
        let shown = plan.perks.perk.clone().unwrap();
        assert_eq!(shown["perk"], "premium");
        assert_eq!(shown["code"], "FOUNDERS");
        assert_eq!(shown["from"], "code");
        assert!(what_a_person_gets(&ana.uuid, at, &conn).await.unwrap().premium);
        // Nothing to pay: the Plan page has no Pay button, whatever the provider.
        let terms = Terms {
            payments: true,
            ..Terms::from_config()
        };
        assert!(!plan.can_pay(&terms));
        // Only whoever manages it is told where it came from.
        let json = plan.to_json(&terms);
        assert_eq!(json["perk"]["code"], "FOUNDERS");
        assert_eq!(json["canPay"], false);
        let stranger = person("stranger", &conn).await;
        let theirs = plan_at(&whose, Some(&stranger.uuid), at, &conn).await.unwrap();
        assert_eq!(theirs.to_json(&terms)["perk"], Value::Null);

        // A row in effect stays under it, and comes back when it goes.
        let paid = PlanWrite {
            plan: PlanName::Premium,
            free_until: None,
            free_why: None,
            standing: Standing::Until,
            until: Some(at + days(300)),
            renews: true,
            billed: Billed::Prepaid,
        };
        Plan::set(&whose, paid, SetBy::Operator, &conn).await.unwrap();
        assert!(plan_at(&whose, Some(&ana.uuid), at, &conn).await.unwrap().perks.free_for_life);

        // Families free for life, on an organization whose own trial ended:
        // a family, paid for, of six with no company features, and its people
        // have Premium's features through it.
        let lopez = organization("Lopez family", &conn).await;
        let owner = person("owner", &conn).await;
        join(&owner, &lopez, MembershipType::Owner, MembershipStatus::Confirmed, &conn).await;
        let family = PlanOwner::Organization(lopez.uuid.clone());
        let ended_trial = PlanWrite {
            plan: PlanName::Business,
            free_until: Some(at - days(40)),
            free_why: Some(FreeWhy::Trial),
            standing: Standing::None,
            until: None,
            renews: false,
            billed: Billed::ByTheDay,
        };
        Plan::set(&family, ended_trial, SetBy::Server, &conn).await.unwrap();
        assert_eq!(plan_at(&family, None, at, &conn).await.unwrap().state, Some(PlanState::Ended));
        assert!(!what_a_person_gets(&owner.uuid, at, &conn).await.unwrap().premium_from_organization);
        Perk::grant(&family, PerkKind::Families, None, Some("The owner's family".to_owned()), &conn)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let plan = plan_at(&family, Some(&owner.uuid), at, &conn).await.unwrap();
        assert_eq!(plan.state, Some(PlanState::Active));
        assert!(plan.is_family());
        assert_eq!(plan.people_limit(), Some(CONFIG.plan_families_people()));
        assert!(!plan.company_features());
        assert_eq!(plan.to_json(&terms)["perk"]["from"], "owner");
        assert!(what_a_person_gets(&owner.uuid, at, &conn).await.unwrap().premium_from_organization);

        // A client its MSP's pool covers keeps the pool's plan, perk or not.
        let northwind = Msp::new("Northwind IT".to_owned());
        northwind.insert(&conn).await.unwrap();
        let clinic = organization("Lakeside Clinic", &conn).await;
        client_of(&northwind, &clinic, &conn).await;
        let client = PlanOwner::Organization(clinic.uuid.clone());
        Perk::grant(&client, PerkKind::Families, None, None, &conn).await.unwrap().unwrap().unwrap();
        let plan = plan_at(&client, None, at, &conn).await.unwrap();
        assert!(plan.covered_by.is_some());
        assert!(!plan.is_family());
        assert!(!plan.perks.free_for_life);
        // The console still shows it on the client's row.
        assert_eq!(perk_shown_for_client(&clinic.uuid, &conn).await.unwrap()["perk"], "families");

        // Premium isn't an organization's, and nobody has a perk twice.
        assert!(Perk::grant(&family, PerkKind::Premium, None, None, &conn).await.unwrap().unwrap().is_err());
        assert!(Perk::grant(&family, PerkKind::Families, None, None, &conn).await.unwrap().unwrap().is_err());
        // Nobody there: nothing.
        let nobody = PlanOwner::User("nobody".to_owned().into());
        assert!(Perk::grant(&nobody, PerkKind::Premium, None, None, &conn).await.unwrap().is_none());
    }

    crate::on_each_database!(each_perk_in_standing, 1, perks_in_standing);

    /// Eight sign-ups at once for a code's last use, each on its own
    /// connection: exactly one gets it, the rest are told it's used up, and
    /// it's counted to its limit and no further.
    async fn last_use_at_once(pool: DbPool) {
        const AT_ONCE: usize = 8;
        let pool = Arc::new(pool);
        let conn = pool.get().await.unwrap();
        code("FAMILY", PerkKind::Families, 3, &conn).await;
        for n in 0..2 {
            let early = person(&format!("early{n}"), &conn).await;
            assert_eq!(redeem(&early, "FAMILY", &conn).await, Ok(Redeemed::Perk(PerkKind::Families)));
        }
        let mut late = Vec::new();
        for n in 0..AT_ONCE {
            late.push(person(&format!("late{n}"), &conn).await);
        }
        drop(conn);

        let start = Arc::new(tokio::sync::Barrier::new(AT_ONCE));
        let mut tasks = Vec::new();
        for user in late {
            let (pool, start) = (Arc::clone(&pool), Arc::clone(&start));
            tasks.push(tokio::spawn(async move {
                let conn = pool.get().await.unwrap();
                start.wait().await;
                Redeemed::redeem(&user.uuid, "family", &conn).await.unwrap()
            }));
        }
        let mut got = 0;
        for task in tasks {
            match task.await.unwrap() {
                Ok(Redeemed::Perk(PerkKind::Families)) => got += 1,
                Err(refused) => assert_eq!(refused.message(), "That code has been used up."),
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(got, 1);
        let conn = pool.get().await.unwrap();
        assert_eq!(uses_of("FAMILY", &conn).await, 3);
        let given = conn
            .run(|conn| perks::table.filter(perks::code.eq("FAMILY")).count().get_result::<i64>(conn))
            .await
            .unwrap();
        assert_eq!(given, 3);
    }

    crate::on_each_database!(a_codes_last_use_at_once, 8, last_use_at_once);

    /// A switched-off code, a used-up one, and a wrong one, each refused with
    /// its sentence, counted no further, and giving nothing.
    async fn refused_codes(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let once = code("ONCE", PerkKind::Premium, 1, &conn).await;
        assert_eq!(once.code, "ONCE");
        code("PAUSED", PerkKind::Premium, 5, &conn).await;
        let first = person("first", &conn).await;
        assert_eq!(redeem(&first, "once", &conn).await, Ok(Redeemed::Perk(PerkKind::Premium)));

        // Used up.
        let second = person("second", &conn).await;
        assert_eq!(redeem(&second, "ONCE", &conn).await, Err(Refused::UsedUp));
        assert_eq!(Checked::check("once", &conn).await.unwrap(), Err(Refused::UsedUp));
        assert_eq!(Refused::UsedUp.message(), "That code has been used up.");
        assert_eq!(uses_of("ONCE", &conn).await, 1);

        // Switched off, then on again.
        let (was_on, now) = PerkCode::switch("paused", false, &conn).await.unwrap().unwrap();
        assert!(was_on && !now.enabled);
        assert_eq!(redeem(&second, "PAUSED", &conn).await, Err(Refused::TurnedOff));
        assert_eq!(Checked::check("PAUSED", &conn).await.unwrap(), Err(Refused::TurnedOff));
        assert_eq!(Refused::TurnedOff.message(), "That code has been turned off.");
        assert_eq!(uses_of("PAUSED", &conn).await, 0);
        PerkCode::switch("PAUSED", true, &conn).await.unwrap().unwrap();
        assert_eq!(
            Checked::check("paused", &conn).await.unwrap(),
            Ok(Checked::Perk {
                perk: PerkKind::Premium,
                code: "PAUSED".to_owned()
            })
        );

        // Wrong: one sentence for a code never made and for text that can't
        // be one, which says nothing about what codes there are.
        for wrong in ["NOPE", "no", "x@y!", ""] {
            assert_eq!(redeem(&second, wrong, &conn).await, Err(Refused::NotValid), "{wrong}");
            assert_eq!(Checked::check(wrong, &conn).await.unwrap(), Err(Refused::NotValid), "{wrong}");
        }
        assert_eq!(Refused::NotValid.message(), "That code isn't valid.");
        assert!(perks_of(&PlanOwner::User(second.uuid.clone()), &conn).await.is_empty());

        // The owner's own limits on a code.
        assert!(PerkCode::create("ONCE", PerkKind::Premium, 1, None, &conn).await.unwrap().is_err());
        assert!(PerkCode::create("A-B", PerkKind::Premium, 1, None, &conn).await.unwrap().is_err());
        assert!(PerkCode::create("ZERO", PerkKind::Premium, 0, None, &conn).await.unwrap().is_err());
        assert!(PerkCode::switch("NEVERMADE", false, &conn).await.unwrap().is_none());
    }

    crate::on_each_database!(refused_codes_give_nothing, 1, refused_codes);

    /// A referral is recorded once, at sign-up, with the share then, and
    /// never carries a perk either way, whatever perks the referrer has.
    async fn referrals_carry_no_perks(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        code("FAMILY", PerkKind::Families, 10, &conn).await;
        code("FOUNDERS", PerkKind::Premium, 10, &conn).await;
        let referrer = person("referrer", &conn).await;
        assert_eq!(redeem(&referrer, "FAMILY", &conn).await, Ok(Redeemed::Perk(PerkKind::Families)));
        let referrer_owner = PlanOwner::User(referrer.uuid.clone());
        Perk::grant(&referrer_owner, PerkKind::Premium, None, None, &conn).await.unwrap().unwrap().unwrap();
        let theirs = referral_code_for(&referrer_owner, &conn).await.unwrap();
        assert_eq!(theirs.len(), REFERRAL_LENGTH);
        assert!(theirs.bytes().all(|b| REFERRAL_ALPHABET.contains(&b)));
        assert_eq!(referral_code_for(&referrer_owner, &conn).await.unwrap(), theirs, "one code each");
        assert_eq!(
            Checked::check(&theirs.to_lowercase(), &conn).await.unwrap(),
            Ok(Checked::Referral {
                code: theirs.clone()
            })
        );

        let referred = person("referred", &conn).await;
        assert_eq!(redeem(&referred, &theirs, &conn).await, Ok(Redeemed::Referral));
        // Nothing for the new account, and nothing more for the referrer.
        assert!(perks_of(&PlanOwner::User(referred.uuid.clone()), &conn).await.is_empty());
        assert_eq!(perks_of(&referrer_owner, &conn).await, ["families", "premium"]);
        assert!(!what_a_person_gets(&referred.uuid, Utc::now().naive_utc(), &conn).await.unwrap().premium);

        // Once: a second code changes nothing.
        let other = person("other", &conn).await;
        let others = referral_code_for(&PlanOwner::User(other.uuid.clone()), &conn).await.unwrap();
        assert_eq!(redeem(&referred, &others, &conn).await, Err(Refused::AlreadyReferred));
        let tree = referral_tree(&referrer_owner, &conn).await.unwrap();
        assert_eq!(tree["brought"].as_array().unwrap().len(), 1);
        assert_eq!(tree["brought"][0]["userId"], referred.uuid.to_string());
        assert_eq!(tree["brought"][0]["sharePercent"], DEFAULT_SHARE_PERCENT);
        assert!(
            referral_tree(&PlanOwner::User(other.uuid.clone()), &conn).await.unwrap()["brought"]
                .as_array()
                .unwrap()
                .is_empty()
        );

        // The share is kept on each referral: a change applies to later ones.
        assert_eq!(referral_rate(&conn).await.unwrap(), 20);
        assert_eq!(set_referral_rate(15, &conn).await.unwrap(), Ok(20));
        assert!(set_referral_rate(101, &conn).await.unwrap().is_err());
        let later = person("later", &conn).await;
        assert_eq!(redeem(&later, &theirs, &conn).await, Ok(Redeemed::Referral));
        // And who those people brought in, all the way down.
        let below = person("below", &conn).await;
        let laters = referral_code_for(&PlanOwner::User(later.uuid.clone()), &conn).await.unwrap();
        assert_eq!(redeem(&below, &laters, &conn).await, Ok(Redeemed::Referral));
        let tree = referral_tree(&referrer_owner, &conn).await.unwrap();
        let brought = tree["brought"].as_array().unwrap();
        assert_eq!(brought.len(), 2);
        assert_eq!(brought[0]["sharePercent"], 20);
        assert_eq!(brought[1]["sharePercent"], 15);
        assert_eq!(brought[1]["brought"][0]["userId"], below.uuid.to_string());

        // A perk code's text can't be someone's referral code.
        assert_eq!(
            PerkCode::create(&theirs, PerkKind::Premium, 1, None, &conn).await.unwrap().err(),
            Some("That's someone's referral code.")
        );
    }

    crate::on_each_database!(referrals_are_recorded_once_and_carry_no_perks, 1, referrals_carry_no_perks);

    /// Nobody refers themselves (D50.1): not with their own code, nor their
    /// organization's, nor its MSP's or that MSP's other clients'.
    async fn no_self_referrals(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let own = Refused::OwnReferral;
        // Their own: an account that was invited, so it exists, with a code.
        let ana = person("ana", &conn).await;
        let anas = referral_code_for(&PlanOwner::User(ana.uuid.clone()), &conn).await.unwrap();
        assert_eq!(redeem(&ana, &anas, &conn).await, Err(own));
        assert_eq!(own.message(), "A referral code can't be your own, or your organization's or its MSP's.");

        // The organization they're invited to.
        let acme = organization("Acme", &conn).await;
        let acmes = referral_code_for(&PlanOwner::Organization(acme.uuid.clone()), &conn).await.unwrap();
        let invited = person("invited", &conn).await;
        join(&invited, &acme, MembershipType::User, MembershipStatus::Invited, &conn).await;
        assert_eq!(redeem(&invited, &acmes, &conn).await, Err(own));

        // An MSP's client: the MSP's code, and another client's.
        let northwind = Msp::new("Northwind IT".to_owned());
        northwind.insert(&conn).await.unwrap();
        let clinic = organization("Lakeside Clinic", &conn).await;
        let dental = organization("Bright Dental", &conn).await;
        client_of(&northwind, &clinic, &conn).await;
        client_of(&northwind, &dental, &conn).await;
        let northwinds = referral_code_for(&PlanOwner::Msp(northwind.uuid.clone()), &conn).await.unwrap();
        let dentals = referral_code_for(&PlanOwner::Organization(dental.uuid.clone()), &conn).await.unwrap();
        let nurse = person("nurse", &conn).await;
        join(&nurse, &clinic, MembershipType::User, MembershipStatus::Invited, &conn).await;
        assert_eq!(redeem(&nurse, &northwinds, &conn).await, Err(own));
        assert_eq!(redeem(&nurse, &dentals, &conn).await, Err(own));
        // Someone joining the MSP's own staff.
        let tech = person("tech", &conn).await;
        crate::db::models::MspStaff::new(northwind.uuid.clone(), tech.uuid.clone(), MspRole::Technician)
            .insert(&conn)
            .await
            .unwrap();
        assert_eq!(redeem(&tech, &dentals, &conn).await, Err(own));
        assert!(perks_of(&PlanOwner::User(nurse.uuid.clone()), &conn).await.is_empty());

        // Anyone else's code is theirs to use.
        assert_eq!(redeem(&nurse, &acmes, &conn).await, Ok(Redeemed::Referral));
        assert_eq!(redeem(&invited, &northwinds, &conn).await, Ok(Redeemed::Referral));
    }

    crate::on_each_database!(nobody_refers_themselves, 1, no_self_referrals);

    fn paid_answer_for(plan: PlanName, start: NaiveDateTime, cents: i64) -> ProviderAnswer {
        ProviderAnswer::new(
            plan,
            Standing::Until,
            Some(start + days(365)),
            true,
            Billed::Prepaid,
            Some(format!("sub_{}", plan.as_str())),
        )
        .unwrap()
        .with_paid(PaidPeriod {
            price: format!("price_{}", plan.as_str()),
            amount_cents: cents,
            currency: "usd".to_owned(),
            interval: Some("year".to_owned()),
            period_start: start,
        })
    }

    async fn price_lock_of(whose: &PlanOwner, conn: &DbConn) -> Option<Perk> {
        let whose = whose.clone();
        conn.run(move |conn| find_perk(conn, &whose, PerkKind::PriceLock)).await.unwrap()
    }

    async fn answered(whose: &PlanOwner, answer: &ProviderAnswer, at: NaiveDateTime, conn: &DbConn) -> bool {
        let (whose, answer) = (whose.clone(), answer.clone());
        conn.run(move |conn| paid_answer(conn, &whose, "standin", &answer, None, at, "2027-12-31")).await.unwrap()
    }

    /// The year-one price lock, by first paid day; a lock without a price
    /// taking the first payment's; and each period paid recorded once.
    async fn first_year_lock(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        // Paid on the first year's last day: locked at that payment's price.
        let early = person("early", &conn).await;
        let whose = PlanOwner::User(early.uuid.clone());
        let answer = paid_answer_for(PlanName::Premium, date(2027, 12, 31), 1500);
        assert!(answered(&whose, &answer, date(2027, 12, 31), &conn).await);
        let lock = price_lock_of(&whose, &conn).await.unwrap();
        assert_eq!(lock.source(), Some(PerkSource::FirstYear));
        assert_eq!(lock.locked_price.as_deref(), Some("price_premium"));
        assert_eq!(lock.locked_amount_cents, Some(1500));
        assert_eq!(lock.locked_interval.as_deref(), Some("year"));
        assert_eq!(locked_price(&whose, PlanName::Premium, &conn).await.as_deref(), Some("price_premium"));
        assert_eq!(locked_price(&whose, PlanName::Families, &conn).await, None);
        // A later payment at another price changes nothing about it.
        let dearer = paid_answer_for(PlanName::Premium, date(2028, 12, 31), 1900);
        assert!(!answered(&whose, &dearer, date(2028, 12, 31), &conn).await);
        assert_eq!(price_lock_of(&whose, &conn).await.unwrap().locked_amount_cents, Some(1500));
        let plan = plan_at(&whose, Some(&early.uuid), date(2029, 1, 1), &conn).await.unwrap();
        assert_eq!(plan.perks.price_lock.as_ref().unwrap()["amountCents"], 1500);
        assert_eq!(plan.perks.price_lock.as_ref().unwrap()["from"], "firstYear");

        // First paid the day after: not locked.
        let late = person("late", &conn).await;
        let late_whose = PlanOwner::User(late.uuid.clone());
        assert!(
            !answered(
                &late_whose,
                &paid_answer_for(PlanName::Premium, date(2028, 1, 1), 1500),
                date(2028, 1, 1),
                &conn
            )
            .await
        );
        assert_eq!(price_lock_of(&late_whose, &conn).await, None);

        // A lock from a code waits for the first payment, whenever it is.
        code("LOCKED", PerkKind::PriceLock, 5, &conn).await;
        let coded = person("coded", &conn).await;
        let coded_whose = PlanOwner::User(coded.uuid.clone());
        assert_eq!(redeem(&coded, "LOCKED", &conn).await, Ok(Redeemed::Perk(PerkKind::PriceLock)));
        assert_eq!(price_lock_of(&coded_whose, &conn).await.unwrap().locked_at, None);
        let plan = plan_at(&coded_whose, Some(&coded.uuid), date(2028, 3, 1), &conn).await.unwrap();
        assert_eq!(plan.perks.price_lock.as_ref().unwrap()["amountCents"], Value::Null);
        assert!(
            answered(
                &coded_whose,
                &paid_answer_for(PlanName::Premium, date(2029, 6, 1), 1800),
                date(2029, 6, 1),
                &conn
            )
            .await
        );
        assert_eq!(price_lock_of(&coded_whose, &conn).await.unwrap().locked_amount_cents, Some(1800));

        // A trial started in the first year: locked when first paid for, after it.
        let acme = organization("Acme", &conn).await;
        let acme_whose = PlanOwner::Organization(acme.uuid.clone());
        conn.run({
            let acme_whose = acme_whose.clone();
            move |conn| lock_at_trial_start(conn, &acme_whose, date(2027, 12, 20))
        })
        .await
        .unwrap();
        // Said once it has its price, not while the trial runs.
        let trial = plan_at(&acme_whose, None, date(2028, 1, 5), &conn).await.unwrap();
        assert_eq!(trial.perks.price_lock, None);
        assert!(
            answered(
                &acme_whose,
                &paid_answer_for(PlanName::Families, date(2028, 1, 19), 3600),
                date(2028, 1, 19),
                &conn
            )
            .await
        );
        assert_eq!(price_lock_of(&acme_whose, &conn).await.unwrap().locked_amount_cents, Some(3600));
        let paid = plan_at(&acme_whose, None, date(2028, 1, 20), &conn).await.unwrap();
        assert_eq!(paid.perks.price_lock.unwrap()["amountCents"], 3600);

        // Each period paid is recorded once, however often it's answered.
        let payments = conn.run(|conn| plan_payments::table.count().get_result::<i64>(conn)).await.unwrap();
        assert!(!answered(&whose, &answer, date(2028, 1, 5), &conn).await);
        let again = conn.run(|conn| plan_payments::table.count().get_result::<i64>(conn)).await.unwrap();
        assert_eq!(payments, again);
        assert_eq!(payments, 5);
    }

    crate::on_each_database!(the_first_years_price_lock, 1, first_year_lock);

    /// Removing a perk: with nothing underneath, the usual grace as free
    /// time; with a plan paid for longer, nothing changes.
    async fn removing_perks(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let grace = CONFIG.plan_grace_days();
        let ana = person("ana", &conn).await;
        let whose = PlanOwner::User(ana.uuid.clone());
        let perk = Perk::grant(&whose, PerkKind::Premium, None, None, &conn).await.unwrap().unwrap().unwrap();
        let before = Utc::now().naive_utc();
        let (removed, gave) = Perk::remove(&perk.uuid, SetBy::Operator, &conn).await.unwrap().unwrap();
        assert_eq!(removed.uuid, perk.uuid);
        assert_eq!(gave.as_ref(), Some(&whose));
        let row = Plan::find(&whose, &conn).await.unwrap().unwrap();
        assert_eq!(row.name(), Some(PlanName::Premium));
        assert_eq!(row.free_why(), Some(FreeWhy::Offer));
        let free_until = row.free_until.unwrap();
        assert!(free_until >= before + days(grace) && free_until <= Utc::now().naive_utc() + days(grace));
        let at = Utc::now().naive_utc();
        let state = plan_at(&whose, Some(&ana.uuid), at, &conn).await.unwrap().state;
        assert_eq!(
            state,
            Some(if grace > 0 {
                PlanState::Trial
            } else {
                PlanState::Ended
            })
        );
        assert!(Perk::remove(&perk.uuid, SetBy::Operator, &conn).await.unwrap().is_none());

        // Paid for a year underneath: left as it is.
        let bo = person("bo", &conn).await;
        let bos = PlanOwner::User(bo.uuid.clone());
        let paid = PlanWrite {
            plan: PlanName::Premium,
            free_until: None,
            free_why: None,
            standing: Standing::Until,
            until: Some(at + days(300)),
            renews: true,
            billed: Billed::Prepaid,
        };
        Plan::set(&bos, paid, SetBy::Operator, &conn).await.unwrap().unwrap();
        // As the database keeps it (PostgreSQL keeps microseconds).
        let written = Plan::find(&bos, &conn).await.unwrap();
        assert!(written.is_some());
        let perk = Perk::grant(&bos, PerkKind::Premium, None, None, &conn).await.unwrap().unwrap().unwrap();
        Perk::remove(&perk.uuid, SetBy::Operator, &conn).await.unwrap().unwrap();
        assert_eq!(Plan::find(&bos, &conn).await.unwrap(), written);

        // A perk whose end date passed is removed by the clock, the same way.
        let cy = person("cy", &conn).await;
        let cys = PlanOwner::User(cy.uuid.clone());
        Perk::grant(&cys, PerkKind::Premium, Some(at - days(1)), None, &conn).await.unwrap().unwrap().unwrap();
        assert_eq!(end_perks_due(at, &conn).await, vec![cys.clone()]);
        assert!(perks_of(&cys, &conn).await.is_empty());
        assert_eq!(Plan::find(&cys, &conn).await.unwrap().unwrap().free_why(), Some(FreeWhy::Offer));
    }

    crate::on_each_database!(removing_a_perk_gives_grace, 1, removing_perks);

    /// A person's Families perk covers the family they make, and the next one
    /// if that one is deleted.
    async fn families_perk_covers_their_family(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        code("FAMILY", PerkKind::Families, 10, &conn).await;
        let rosa = person("rosa", &conn).await;
        assert_eq!(redeem(&rosa, "FAMILY", &conn).await, Ok(Redeemed::Perk(PerkKind::Families)));
        let hers = PlanOwner::User(rosa.uuid.clone());
        let at = Utc::now().naive_utc();
        let own = plan_at(&hers, Some(&rosa.uuid), at, &conn).await.unwrap();
        assert_eq!(own.perks.perk.as_ref().unwrap()["family"], Value::Null);

        // A business they own isn't a family.
        let shop = organization("Rosa's shop", &conn).await;
        join(&rosa, &shop, MembershipType::Owner, MembershipStatus::Confirmed, &conn).await;
        let rivera = family("Rivera family", &rosa, &conn).await;
        assert!(family_made(&rosa.uuid, &rivera.uuid, &conn).await);
        let plan = plan_at(&PlanOwner::Organization(rivera.uuid.clone()), Some(&rosa.uuid), at, &conn).await.unwrap();
        assert_eq!(plan.state, Some(PlanState::Active));
        assert!(plan.is_family());
        assert_eq!(plan.perks.perk.as_ref().unwrap()["code"], "FAMILY");
        let shop_plan = plan_at(&PlanOwner::Organization(shop.uuid.clone()), None, at, &conn).await.unwrap();
        assert!(!shop_plan.is_family());
        let own = plan_at(&hers, Some(&rosa.uuid), at, &conn).await.unwrap();
        assert_eq!(own.perks.perk.as_ref().unwrap()["family"]["name"], "Rivera family");
        assert!(what_a_person_gets(&rosa.uuid, at, &conn).await.unwrap().premium_from_organization);

        // One family only: a second waits.
        let second = family("Second family", &rosa, &conn).await;
        assert!(!family_made(&rosa.uuid, &second.uuid, &conn).await);

        // The family deleted: the perk covers the next one.
        rivera.delete(&conn).await.unwrap();
        let third = family("Third family", &rosa, &conn).await;
        assert!(
            family_made(&rosa.uuid, &third.uuid, &conn).await || family_made(&rosa.uuid, &second.uuid, &conn).await
        );
        let covered = conn.run(move |conn| bind_family(conn, &rosa.uuid)).await.unwrap();
        assert!(covered == Some(second.uuid.clone()) || covered == Some(third.uuid.clone()));
    }

    crate::on_each_database!(a_persons_families_perk_covers_their_family, 1, families_perk_covers_their_family);

    /// The month's report: each referrer's customers' payments, the share
    /// each referral keeps, 30 days before it counts, and what's owed.
    async fn the_months_report(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let referrer = person("referrer", &conn).await;
        let theirs = referral_code_for(&PlanOwner::User(referrer.uuid.clone()), &conn).await.unwrap();
        let customer = person("customer", &conn).await;
        assert_eq!(redeem(&customer, &theirs, &conn).await, Ok(Redeemed::Referral));
        // An organization the customer owns counts as theirs.
        let lopez = organization("Lopez family", &conn).await;
        join(&customer, &lopez, MembershipType::Owner, MembershipStatus::Confirmed, &conn).await;
        let whose = PlanOwner::User(customer.uuid.clone());
        let family = PlanOwner::Organization(lopez.uuid.clone());
        answered(&whose, &paid_answer_for(PlanName::Premium, date(2027, 3, 5), 1500), date(2027, 3, 5), &conn).await;
        answered(&family, &paid_answer_for(PlanName::Families, date(2027, 3, 20), 15_000), date(2027, 3, 20), &conn)
            .await;

        let march = ReferralReport::for_month("2027-03", &conn).await.unwrap().unwrap();
        assert_eq!(march.referrers.len(), 1);
        let line = &march.referrers[0];
        assert_eq!(line.referrer, referrer.email);
        assert_eq!(line.payments.len(), 2);
        assert_eq!((line.payments[0].amount_cents, line.payments[0].share_cents), (1500, 300));
        assert_eq!((line.payments[1].amount_cents, line.payments[1].share_cents), (15_000, 3_000));
        assert_eq!(line.payments[1].customer, "Lopez family");
        assert_eq!((line.counted_cents, line.owed_cents), (0, 0));

        // April: $3 counts on April 4 and $30 on April 19, so $33 is owed,
        // at the share the referral was recorded with, whatever the share
        // for new referrals is now.
        assert_eq!(set_referral_rate(10, &conn).await.unwrap(), Ok(20));
        let april = ReferralReport::for_month("2027-04", &conn).await.unwrap().unwrap();
        let line = &april.referrers[0];
        assert!(line.payments.is_empty());
        assert_eq!((line.counted_cents, line.carried_in_cents, line.owed_cents), (3_300, 0, 3_300));
        assert!(april.to_csv().contains(",,Owed this month,,,,33.00,\r\n"));
        assert_eq!(april.to_json()["referrers"][0]["owedCents"], 3_300);
        // Nothing for May.
        assert!(ReferralReport::for_month("2027-05", &conn).await.unwrap().unwrap().referrers.is_empty());
        assert!(ReferralReport::for_month("March", &conn).await.unwrap().is_none());
    }

    crate::on_each_database!(a_months_referral_report, 1, the_months_report);
}
