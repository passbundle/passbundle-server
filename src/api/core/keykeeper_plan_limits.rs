// Keykeeper: what a plan lets someone add, on a server that enforces plans
// (DESIGN.md, "Plans and billing", "What the server refuses", in the meta
// repo): attachments by the plan of whoever owns the item, file Sends, the
// data breach report, and anything new in an organization whose plan has
// ended, or added by an MSP whose pool has ("What happens when payment
// stops"). The routes call `refuse_if_ended` and `refuse_if_pool_ended`.
// And, 30 days after an organization's plan ended, until it's paid for, only
// its own owners open its shared items: the grid and the items a person is
// sent leave it out for everyone else (`shared_items_closed_to` in
// `src/db/models/keykeeper_plans.rs`), and the routes that list, export, or
// purge its items, or read them for a script, ask `shared_items_closed`.
// And a family's two limits: its people, counted at every way in
// (`refuse_if_family_full`, `save_counted`), and the company features it
// doesn't have (`refuse_company_feature`, and for the directory's ways in,
// again with the count, `Needs::CompanyFeatures`).
//
// Only adding is checked. Downloading and deleting never look at a plan, so
// nothing here is called from those routes: a file attached while a plan was
// in effect still downloads and can be removed after it, and storage that's
// over its limit refuses new uploads and nothing else.
//
// Who has Premium's features is decided in one place, `what_a_person_gets`
// in `src/db/models/keykeeper_plans.rs`, and an organization's plan in
// `plan_at` beside it. A plan that can't be read is the server's ordinary
// error, never Free and never Premium: every read below passes its error on.
//
// A refusal is the server's ordinary 400 with one sentence, which the web
// vault, the extension, and the apps show as it is. The sentences are here,
// written once.
//
// Where plans aren't enforced, nothing here looks anything up, and every
// answer is the one the server has always given.

use chrono::{NaiveDateTime, Utc};

use diesel::QueryResult;

use crate::{
    CONFIG,
    api::{ApiResult, EmptyResult},
    db::{
        DbConn, DbConnInner,
        models::{
            Attachment, Cipher, FamilyLimit, FamilyWithin, MemberColumn, MemberRead, Membership, MspId, Organization,
            OrganizationId, PersonGets, PlanNow, PlanOwner, PlanState, RevokedUntilAccepted, StorageOwner, StorageRoom,
            Terms, UserId, plan_at, plan_at_in, what_a_person_gets, what_a_person_gets_in,
        },
    },
};

const ATTACHING_IS_PREMIUM: &str = "Attaching files is part of Premium.";
const SENDING_FILES_IS_PREMIUM: &str = "Sending files is part of Premium. Sending text is free.";
const BREACH_REPORT_IS_PREMIUM: &str = "The data breach report is part of Premium.";
/// The design's sentence for anything added to an organization whose plan has
/// ended ("What happens when payment stops").
pub(super) const ORGANIZATION_ENDED: &str =
    "This organization's plan has ended, so nothing new can be added. Nothing in it is deleted.";
/// The same, in an MSP's console, for what it would add to its clients.
const POOL_ENDED: &str =
    "This MSP's plan has ended, so nothing new can be added to its clients. Nothing in them is deleted.";
/// The design's sentence for someone who isn't one of an organization's own
/// owners, once only they can open its items ("What happens when payment
/// stops").
pub(super) const ITEMS_CLOSED: &str = "Only this organization's owners can open its items until its plan is paid for.";
/// The design's sentence for a company feature in a family ("What the server
/// refuses").
pub(super) const BUSINESS_PLAN: &str = "That's part of the Business plan.";
/// The server's own sentence where its operator turned attachments off for
/// everyone (a cap of 0), whatever anyone's plan.
const ATTACHMENTS_OFF: &str = "Attachments are disabled";

const KB: i64 = 1024;
const MB: i64 = 1024 * KB;
const GB: i64 = 1024 * MB;

/// What the plan of whoever owns an item gives for attachments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Allowance {
    /// A plan in effect, and its attachments in whole GB.
    Gb(i64),
    /// No plan in effect: a person on Free (who never had Premium, or whose
    /// Premium ended), or an organization nobody has set a plan for.
    NoPlan,
    /// An organization whose plan has ended.
    Ended,
}

/// Why a file can't be attached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refusal {
    /// The operator turned attachments off.
    Off,
    NoPlan,
    Ended,
    /// The plan is in effect and gives no storage: its figure is set to 0.
    NoneInPlan,
    /// No room for this file. Carries the limit, in bytes, so the sentence
    /// says the real figure.
    Full(i64),
}

/// The most an owner may keep, in bytes: what the plan gives, and never more
/// than a cap the operator set (in KB, as `USER_ATTACHMENT_LIMIT` and
/// `ORG_ATTACHMENT_LIMIT` are).
fn limit_bytes(plan_gb: i64, cap_kb: Option<i64>) -> i64 {
    let plan = plan_gb.saturating_mul(GB);
    match cap_kb {
        Some(cap_kb) => plan.min(cap_kb.saturating_mul(KB)),
        None => plan,
    }
}

/// Whether a file of `size` bytes may be added to what its owner already
/// keeps (`used` bytes). `credit` is what `used` already counts for this same
/// file: the record the v2 upload made before the data arrived.
fn fits(allowance: Allowance, cap_kb: Option<i64>, used: i64, credit: i64, size: i64) -> Result<(), Refusal> {
    if cap_kb == Some(0) {
        return Err(Refusal::Off);
    }
    let plan_gb = match allowance {
        Allowance::Gb(gb) if gb > 0 => gb,
        Allowance::Gb(_) => return Err(Refusal::NoneInPlan),
        Allowance::NoPlan => return Err(Refusal::NoPlan),
        Allowance::Ended => return Err(Refusal::Ended),
    };
    let limit = limit_bytes(plan_gb, cap_kb);
    let left = limit.saturating_sub(used).saturating_add(credit);
    if left <= 0 || size > left {
        return Err(Refusal::Full(limit));
    }
    Ok(())
}

/// A size as a person reads it: "5 GB", "1.5 GB", "512 MB", "100 KB". A
/// whole figure as it is, and anything else to one decimal place, rounded
/// down, so a sentence never promises more room than there is.
fn size_words(bytes: i64) -> String {
    for (unit, size) in [("GB", GB), ("MB", MB), ("KB", KB)] {
        if bytes >= size {
            let tenths = i128::from(bytes) * 10 / i128::from(size);
            let (whole, tenth) = (tenths / 10, tenths % 10);
            return if tenth == 0 {
                format!("{whole} {unit}")
            } else {
                format!("{whole}.{tenth} {unit}")
            };
        }
    }
    format!("{bytes} bytes")
}

impl Refusal {
    /// The one sentence the person reads. `organization` is the name of the
    /// organization that owns the item, and None for a person's own item.
    fn sentence(self, organization: Option<&str>) -> String {
        match (self, organization) {
            (Self::Off, _) => ATTACHMENTS_OFF.to_owned(),
            (Self::NoPlan | Self::Ended, None) => ATTACHING_IS_PREMIUM.to_owned(),
            (Self::NoPlan, Some(name)) => format!("{name} has no plan, so files can't be attached to its items."),
            (Self::Ended, Some(_)) => ORGANIZATION_ENDED.to_owned(),
            (Self::NoneInPlan, None) => "Your plan doesn't include attachments.".to_owned(),
            (Self::NoneInPlan, Some(name)) => format!("{name}'s plan doesn't include attachments."),
            (Self::Full(limit), None) => {
                format!("Your {} for attachments is full. Delete some to make room.", size_words(limit))
            }
            (Self::Full(limit), Some(name)) => {
                format!("{name}'s {} for attachments is full. Delete some to make room.", size_words(limit))
            }
        }
    }
}

/// The operator's caps on attachments, in KB, as the settings give them: None
/// for no cap, and 0 for attachments turned off.
#[derive(Clone, Copy, Debug)]
struct Caps {
    /// USER_ATTACHMENT_LIMIT
    person_kb: Option<i64>,
    /// ORG_ATTACHMENT_LIMIT
    organization_kb: Option<i64>,
}

/// Whether plans are enforced for files and for the counted writes
/// (PLANS_ENFORCED).
#[cfg(not(test))]
fn enforced() -> bool {
    CONFIG.plans_enforced()
}

/// The servers that tests run on don't enforce plans, so a test of the
/// upload routes, or of a counted write, says they are for what it runs
/// (`ENFORCED_IN_TEST`).
#[cfg(test)]
fn enforced() -> bool {
    ENFORCED_IN_TEST.try_with(|enforced| *enforced).unwrap_or_else(|_| CONFIG.plans_enforced())
}

#[cfg(test)]
tokio::task_local! {
    /// Plans enforced for files and the counted writes, in what a test runs
    /// with `ENFORCED_IN_TEST.scope(true, ...)`, and in nothing else at once.
    pub(super) static ENFORCED_IN_TEST: bool;
}

/// Premium's features, as the one function answers: through the person's own
/// plan, a seat in an organization whose plan is in effect, or an MSP's
/// staff.
fn has_premium(gets: &PersonGets) -> bool {
    gets.premium || gets.premium_from_organization
}

/// What a person's plans give for their own items' files.
fn persons_allowance(gets: &PersonGets, terms: &Terms) -> Allowance {
    if has_premium(gets) {
        Allowance::Gb(gets.own.storage_gb(terms).unwrap_or(0))
    } else {
        Allowance::NoPlan
    }
}

/// What an organization's plan gives for its shared items' files.
fn organizations_allowance(plan: &PlanNow, terms: &Terms) -> Allowance {
    match plan.state {
        None => Allowance::NoPlan,
        Some(PlanState::Ended) => Allowance::Ended,
        Some(_) => Allowance::Gb(plan.storage_gb(terms).unwrap_or(0)),
    }
}

/// Whose storage the files of `cipher` count toward, the operator's cap on
/// it, and the organization's name for its sentences (None for a person's
/// own item).
async fn storage_of(
    cipher: &Cipher,
    caps: Caps,
    conn: &DbConn,
) -> ApiResult<(StorageOwner, Option<i64>, Option<String>)> {
    if let Some(user) = &cipher.user_uuid {
        Ok((StorageOwner::User(user.clone()), caps.person_kb, None))
    } else if let Some(org) = &cipher.organization_uuid {
        let name =
            Organization::find_by_uuid(org, conn).await.map_or_else(|| "This organization".to_owned(), |o| o.name);
        Ok((StorageOwner::Organization(org.clone()), caps.organization_kb, Some(name)))
    } else {
        err!("Cipher is neither owned by a user nor an organization")
    }
}

/// What the plan of whoever owns `cipher` gives for files at `at`: whose
/// storage it counts toward, the allowance, the operator's cap on it, and the
/// organization's name for its sentences (None for a person's own item).
async fn allowance_at(
    cipher: &Cipher,
    at: NaiveDateTime,
    caps: Caps,
    conn: &DbConn,
) -> ApiResult<(StorageOwner, Allowance, Option<i64>, Option<String>)> {
    let terms = Terms::from_config();
    let (owner, cap_kb, name) = storage_of(cipher, caps, conn).await?;
    let allowance = match &owner {
        StorageOwner::User(user) => persons_allowance(&what_a_person_gets(user, at, conn).await?, &terms),
        StorageOwner::Organization(org) => {
            organizations_allowance(&plan_at(&PlanOwner::Organization(org.clone()), None, at, conn).await?, &terms)
        }
    };
    Ok((owner, allowance, cap_kb, name))
}

/// The attachment check, handed the time and the caps.
async fn attachment_fits_at(
    cipher: &Cipher,
    size: i64,
    credit: i64,
    at: NaiveDateTime,
    caps: Caps,
    conn: &DbConn,
) -> EmptyResult {
    let (owner, allowance, cap_kb, name) = allowance_at(cipher, at, caps, conn).await?;
    let used = match &owner {
        StorageOwner::User(user) => Attachment::size_by_user(user, conn).await,
        StorageOwner::Organization(org) => Attachment::size_by_org(org, conn).await,
    };
    if let Err(why) = fits(allowance, cap_kb, used, credit, size) {
        err!(why.sentence(name.as_deref()))
    }
    Ok(())
}

/// Where plans are enforced, the room for files of whoever owns `cipher`,
/// for the write that adds a file's row, or adds to what one counts, to check
/// under the owner's lock with what the owner keeps then and the plan as it
/// is then (`StorageRoom`, `attachment_fits_now`). None where plans aren't
/// enforced, with nothing looked up.
pub async fn attachment_room(cipher: &Cipher, conn: &DbConn) -> ApiResult<Option<StorageRoom>> {
    if !enforced() {
        return Ok(None);
    }
    let caps = Caps {
        person_kb: CONFIG.user_attachment_limit(),
        organization_kb: CONFIG.org_attachment_limit(),
    };
    let (owner, cap_kb, name) = storage_of(cipher, caps, conn).await?;
    Ok(Some(StorageRoom {
        owner,
        cap_kb,
        name,
    }))
}

/// The check `attachment_must_fit` makes, made again by the write that adds
/// a file's row, or adds to what one counts, in its transaction, once it
/// holds the owner's storage lock (`StorageRoom`): with what the owner keeps
/// then (`kept`, of which `credit` is this same file's already), and the plan
/// read again then, on that transaction, so a plan that changed since the
/// request looked (a family's pool that shrank as someone left, or a plan
/// that ended) is the one it's held to. The sentence that refuses `size`
/// bytes, if they don't fit.
pub(crate) fn attachment_fits_now(
    room: &StorageRoom,
    kept: i64,
    credit: i64,
    size: i64,
    conn: &mut DbConnInner,
) -> QueryResult<Result<(), String>> {
    let (terms, at) = (Terms::from_config(), Utc::now().naive_utc());
    let allowance = match &room.owner {
        StorageOwner::User(user) => persons_allowance(&what_a_person_gets_in(conn, user, at, &terms)?, &terms),
        StorageOwner::Organization(org) => {
            organizations_allowance(&plan_at_in(conn, &PlanOwner::Organization(org.clone()), at, &terms)?, &terms)
        }
    };
    Ok(fits(allowance, room.cap_kb, kept, credit, size).map_err(|why| why.sentence(room.name.as_deref())))
}

/// Refuses a file of `size` bytes that the plan of whoever owns `cipher`
/// gives no room for: the person's plan for their own item, and the
/// organization's for a shared one. `credit` is what's already counted for
/// this same file (see `fits`).
///
/// Where plans aren't enforced this does nothing, and the server's own check
/// (`attachment_size_limit` in `ciphers.rs`), which runs after it either way,
/// decides as it always has.
pub async fn attachment_must_fit(cipher: &Cipher, size: i64, credit: i64, conn: &DbConn) -> EmptyResult {
    if !enforced() {
        return Ok(());
    }
    let caps = Caps {
        person_kb: CONFIG.user_attachment_limit(),
        organization_kb: CONFIG.org_attachment_limit(),
    };
    attachment_fits_at(cipher, size, credit, Utc::now().naive_utc(), caps, conn).await
}

/// Whether `whose` plan has ended at `at`: an organization's (for an MSP's
/// client, its MSP's pool), or an MSP's pool. Only an ended plan counts: one
/// in a trial, active, or in grace adds as it always has.
async fn ended_at(whose: &PlanOwner, at: NaiveDateTime, conn: &DbConn) -> ApiResult<bool> {
    Ok(plan_at(whose, None, at, conn).await?.state == Some(PlanState::Ended))
}

/// Whether the organization's plan has ended, so nothing new can be added to
/// it ("What happens when payment stops"): new people by any route, new
/// shared items and items moved or imported into it, new shared folders and
/// groups, new attachments on shared items, and new event destinations.
/// Everything else goes on: reading, editing, exporting, deleting, leaving,
/// and removing and revoking people. Where plans aren't enforced, never.
pub async fn organization_has_ended(org: &OrganizationId, conn: &DbConn) -> ApiResult<bool> {
    if !CONFIG.plans_enforced() {
        return Ok(false);
    }
    ended_at(&PlanOwner::Organization(org.clone()), Utc::now().naive_utc(), conn).await
}

/// Refuses an addition to an organization whose plan has ended, with the
/// design's sentence.
pub async fn refuse_if_ended(org: &OrganizationId, conn: &DbConn) -> EmptyResult {
    if organization_has_ended(org, conn).await? {
        err!(ORGANIZATION_ENDED)
    }
    Ok(())
}

/// Whether `user` can't open the organization's shared items now: 30 days
/// after its plan ended, until it's paid for, only its own owners can (for an
/// MSP's client, its own owners, never the MSP's people). Where plans aren't
/// enforced, never, with nothing looked up.
pub async fn shared_items_closed(user: &UserId, org: &OrganizationId, conn: &DbConn) -> bool {
    crate::db::models::shared_items_closed_to(user, conn).await.contains(org)
}

/// Refuses someone who can't open the organization's shared items now
/// (`shared_items_closed`) with the design's sentence: its export, and purging
/// its vault.
pub async fn refuse_if_items_closed(user: &UserId, org: &OrganizationId, conn: &DbConn) -> EmptyResult {
    if shared_items_closed(user, org, conn).await {
        err!(ITEMS_CLOSED)
    }
    Ok(())
}

/// Refuses what an MSP's console would add to its clients once its pool has
/// ended: a new client, a new member of its staff (who would join its
/// clients), and a new event destination. Removing staff, changing their
/// access, and handing a client back go on.
pub async fn refuse_if_pool_ended(msp: &MspId, conn: &DbConn) -> EmptyResult {
    if !CONFIG.plans_enforced() {
        return Ok(());
    }
    if ended_at(&PlanOwner::Msp(msp.clone()), Utc::now().naive_utc(), conn).await? {
        err!(POOL_ENDED)
    }
    Ok(())
}

/// The design's sentence for a family with no room: "A Families plan covers 6
/// people, and this one has 6. Remove someone first.", with the plan's figure
/// and the people it has now.
pub(super) fn family_full(limit: i64, has: i64) -> String {
    let people = if limit == 1 {
        "1 person".to_owned()
    } else {
        format!("{limit} people")
    };
    format!("A Families plan covers {people}, and this one has {has}. Remove someone first.")
}

/// How many people the organization's plan covers: a family's figure, and
/// None for no limit. Where plans aren't enforced, None, with nothing looked
/// up.
async fn people_limit(org: &OrganizationId, conn: &DbConn) -> ApiResult<Option<i64>> {
    Ok(people_limit_why(org, conn).await?.0)
}

/// `people_limit`, and whether it's a family's only because a payment for
/// Families is under way (`adding_to`).
async fn people_limit_why(org: &OrganizationId, conn: &DbConn) -> ApiResult<(Option<i64>, bool)> {
    if !CONFIG.plans_enforced() {
        return Ok((None, false));
    }
    let org = org.clone();
    let adding = conn
        .run(move |conn| crate::db::models::adding_to(conn, &org, true))
        .await
        .map_err(|e| crate::error::Error::new("Error working out a family's limit", e.to_string()))?;
    Ok((adding.limit, adding.pending))
}

/// The sentence for an organization held to a family's limit because a
/// payment for Families is under way: why, and what to do.
pub(super) fn families_pending(limit: i64, has: i64) -> String {
    format!(
        "A payment for Families is under way, and Families covers {limit} people: this organization has {has}. Remove someone first, or wait until the payment is settled."
    )
}

/// Refuses `adding` more people to a family that has no room for them, before
/// anything is written: everyone invited or joined who isn't revoked counts,
/// the owner included (`Membership::people_counted`). `adding` is 0 for
/// someone already counted (an invitation sent again, accepting, confirming),
/// who is refused only while the family has more people than its plan covers.
/// The write that adds or restores someone counts again under a lock
/// (`save_counted`). Where plans aren't enforced, nothing is looked up.
pub async fn refuse_if_family_full(org: &OrganizationId, adding: i64, conn: &DbConn) -> EmptyResult {
    let (Some(limit), pending) = people_limit_why(org, conn).await? else {
        return Ok(());
    };
    let has = Membership::people_counted(org, conn).await?;
    if has.saturating_add(adding) > limit {
        if pending {
            err!(families_pending(limit, has))
        }
        err!(family_full(limit, has))
    }
    Ok(())
}

/// What a counted write needs of the plan it reads with its count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Needs {
    /// A place, in a plan that hasn't ended: an invitation, a join, an owner's
    /// or admin's restore.
    Place,
    /// A place, and the company features too: the directory's adds and
    /// restores, since provisioning is one of them. A plan paid for as
    /// Families while the directory's request waited refuses it with the
    /// sentence the directory's own check gives (`BUSINESS_PLAN`).
    CompanyFeatures,
}

impl Needs {
    /// The limit a counted write is held to, where plans are enforced.
    const fn limit(self) -> FamilyLimit {
        match self {
            Self::Place => FamilyLimit::plan(true),
            Self::CompanyFeatures => FamilyLimit::company_feature(true),
        }
    }
}

/// Saves a membership on a way into an organization: invited, or restored.
/// Where plans are enforced, the plan is read, the people counted, and the
/// membership written in one locked transaction (`Membership::save_within`,
/// `FamilyLimit::plan`), so invitations at once can't both take a family's
/// last place, and one that waited while the plan was paid for as Families,
/// or ended, is held to that plan, and to what it `needs` of it. Wherever
/// plans aren't enforced it's `save`, as it always was.
pub async fn save_counted(member: &Membership, needs: Needs, conn: &DbConn) -> EmptyResult {
    if !enforced() {
        return member.save(conn).await;
    }
    within(member.save_within(needs.limit(), conn).await?)
}

/// `save_counted`, for a new membership of someone signed in, joining with
/// the install command (`Membership::add_signed_in_within`), a company
/// feature: refused with the plan's sentence, with nothing written.
pub async fn add_counted(
    member: &Membership,
    signed_in: Option<&crate::db::models::SignedIn>,
    conn: &DbConn,
) -> EmptyResult {
    if !enforced() {
        return member.add_signed_in(signed_in, conn).await;
    }
    within(member.add_signed_in_within(signed_in, Needs::CompanyFeatures.limit(), conn).await?)
}

/// `save_counted`, for a restore of a membership its request read as `read`:
/// its status alone, only if what decides the member's access is still
/// `read`, with `also` in the same transaction (keykeeper_stale_memberships).
pub async fn save_counted_from(
    member: &Membership,
    read: &MemberRead,
    needs: Needs,
    conn: &DbConn,
    also: impl FnOnce(&mut DbConnInner) -> QueryResult<()> + Send,
) -> EmptyResult {
    if !enforced() {
        return member.save_from_with(read, &[MemberColumn::Status], None, conn, also).await;
    }
    within(member.save_within_from(needs.limit(), read, conn, also).await?)
}

/// Holds a revoked member's place until they accept their role, for a restore
/// that waits for them (keykeeper_two_step, `restore_waits_for_them`) and read
/// their membership as `read`: counted under the same lock as every other way
/// in (`Membership::hold_within`), held to what the restore `needs` of the
/// plan, and only while what decides the member's access is still `read`, so
/// an owner's revoke meanwhile isn't undone. Where plans aren't enforced,
/// compared the same way, with nothing counted.
pub async fn hold_counted(member: &Membership, read: &MemberRead, needs: Needs, conn: &DbConn) -> EmptyResult {
    if !enforced() {
        let id = member.uuid.clone();
        return member.save_from_with(read, &[], None, conn, |c| RevokedUntilAccepted::hold_in(&id, c)).await;
    }
    within(member.hold_within(needs.limit(), read, conn).await?)
}

/// A counted write's answer, as the route's: a family's sentence when it was
/// full, with the plan's figure (every Families plan covers the same), the
/// ended plan's, and the Business plan's for a company feature a family
/// doesn't have.
pub(super) fn within(within: FamilyWithin) -> EmptyResult {
    match within {
        FamilyWithin::Saved => Ok(()),
        FamilyWithin::Full {
            has,
            pending: false,
        } => err!(family_full(CONFIG.plan_families_people(), has)),
        FamilyWithin::Full {
            has,
            pending: true,
        } => err!(families_pending(CONFIG.plan_families_people(), has)),
        FamilyWithin::Ended => err!(ORGANIZATION_ENDED),
        FamilyWithin::NoCompanyFeatures => err!(BUSINESS_PLAN),
    }
}

/// The seats a family has taken, for the web vault's invite form, which stops
/// at the seats left (upstream's `organizationOccupiedSeats`). None for every
/// other organization, and wherever plans aren't enforced, with nothing
/// looked up: the server answers 0 for them, as it always has.
pub async fn family_seats_taken(org: &OrganizationId, conn: &DbConn) -> ApiResult<Option<i64>> {
    if people_limit(org, conn).await?.is_none() {
        return Ok(None);
    }
    Membership::people_counted(org, conn).await.map(Some)
}

/// Whether the organization's plan gives the company features: a family's
/// doesn't (`PlanNow::company_features`). Where plans aren't enforced, always,
/// with nothing looked up.
pub async fn company_features_on(org: &OrganizationId, conn: &DbConn) -> ApiResult<bool> {
    if !CONFIG.plans_enforced() {
        return Ok(true);
    }
    let plan = plan_at(&PlanOwner::Organization(org.clone()), None, Utc::now().naive_utc(), conn).await?;
    Ok(plan.company_features())
}

/// Refuses a company feature to an organization whose plan doesn't give them,
/// a family, with the design's sentence. The routes call it where a feature
/// would be added or turned on: policies, groups, event destinations, single
/// sign-on, provisioning, account recovery, custom roles, the install
/// command, and the organization's API key. Turning one off, removing what's
/// there, and reading go on.
pub async fn refuse_company_feature(org: &OrganizationId, conn: &DbConn) -> EmptyResult {
    if !company_features_on(org, conn).await? {
        err!(BUSINESS_PLAN)
    }
    Ok(())
}

/// Refuses with `sentence` unless the person has Premium's features at `at`.
async fn needs_premium_at(user: &UserId, sentence: &'static str, at: NaiveDateTime, conn: &DbConn) -> EmptyResult {
    if !has_premium(&what_a_person_gets(user, at, conn).await?) {
        err!(sentence)
    }
    Ok(())
}

/// Creating a file Send is Premium's. Text Sends are free, and a file Send
/// that already exists is never checked: it keeps working until it expires or
/// is deleted. How much a person may send stays the server's
/// (`USER_SEND_LIMIT`), whatever their plan.
pub async fn file_send_needs_premium(user: &UserId, conn: &DbConn) -> EmptyResult {
    if !CONFIG.plans_enforced() {
        return Ok(());
    }
    needs_premium_at(user, SENDING_FILES_IS_PREMIUM, Utc::now().naive_utc(), conn).await
}

/// The data breach report is Premium's. Checked only where the server makes
/// the lookup itself, with its own key: without one the answer is a link to
/// the other site's free page, which a plan can't gate and doesn't pretend
/// to.
pub async fn breach_report_needs_premium(user: &UserId, conn: &DbConn) -> EmptyResult {
    if !CONFIG.plans_enforced() {
        return Ok(());
    }
    needs_premium_at(user, BREACH_REPORT_IS_PREMIUM, Utc::now().naive_utc(), conn).await
}

#[cfg(test)]
mod tests {
    use super::*;

    const PERSON: Option<&str> = None;
    const ACME: Option<&str> = Some("Acme");

    #[test]
    fn a_plan_never_gives_more_than_a_cap_the_operator_set() {
        // No cap: what the plan gives.
        assert_eq!(limit_bytes(5, None), 5 * GB);
        // A cap under the plan wins. 1048576 KB is the hosted default, 1 GB.
        assert_eq!(limit_bytes(5, Some(1_048_576)), GB);
        assert_eq!(limit_bytes(5, Some(2048)), 2 * MB);
        // A cap over the plan changes nothing: the plan never gives more than it says.
        assert_eq!(limit_bytes(5, Some(10 * 1_048_576)), 5 * GB);
        // The cap exactly at the plan.
        assert_eq!(limit_bytes(5, Some(5 * 1_048_576)), 5 * GB);
        // Figures too big to multiply stop at the top and never wrap around.
        assert_eq!(limit_bytes(i64::MAX, None), i64::MAX);
        assert_eq!(limit_bytes(i64::MAX, Some(i64::MAX)), i64::MAX);
        assert_eq!(limit_bytes(i64::MAX, Some(1)), KB);
    }

    #[test]
    fn a_file_fits_up_to_the_last_byte_and_not_one_past_it() {
        let premium = Allowance::Gb(5);
        assert_eq!(fits(premium, None, 0, 0, 1), Ok(()));
        assert_eq!(fits(premium, None, 0, 0, 5 * GB), Ok(()));
        assert_eq!(fits(premium, None, 0, 0, 5 * GB + 1), Err(Refusal::Full(5 * GB)));
        assert_eq!(fits(premium, None, 5 * GB - 10, 0, 10), Ok(()));
        assert_eq!(fits(premium, None, 5 * GB - 10, 0, 11), Err(Refusal::Full(5 * GB)));
        // Full: nothing more, not even an empty file, as the server's own check has it.
        assert_eq!(fits(premium, None, 5 * GB, 0, 0), Err(Refusal::Full(5 * GB)));
        assert_eq!(fits(premium, None, 5 * GB, 0, 1), Err(Refusal::Full(5 * GB)));
        // Over the limit, after a lapse or a lowered limit: new uploads are refused.
        assert_eq!(fits(premium, None, 9 * GB, 0, 1), Err(Refusal::Full(5 * GB)));
        // A total the database couldn't add up counts as full.
        assert_eq!(fits(premium, None, i64::MAX, 0, 1), Err(Refusal::Full(5 * GB)));
    }

    #[test]
    fn the_record_a_v2_upload_already_made_isnt_counted_twice() {
        let premium = Allowance::Gb(5);
        // The record for this 1 GB file is already in `used`, which the file fills to the brim.
        assert_eq!(fits(premium, None, 5 * GB, GB, GB), Ok(()));
        // The data may be a little bigger than the record said, while there's room.
        assert_eq!(fits(premium, None, 4 * GB, GB, GB + MB), Ok(()));
        assert_eq!(fits(premium, None, 5 * GB, GB, GB + 1), Err(Refusal::Full(5 * GB)));
        // Storage over the limit by more than the record: still refused.
        assert_eq!(fits(premium, None, 7 * GB, GB, GB), Err(Refusal::Full(5 * GB)));
    }

    #[test]
    fn the_operators_cap_counts_when_its_lower_than_the_plan() {
        let premium = Allowance::Gb(5);
        // 2 MB for everyone: the plan's 5 GB doesn't lift it, and the figure is the cap's.
        assert_eq!(fits(premium, Some(2048), 0, 0, 2 * MB), Ok(()));
        assert_eq!(fits(premium, Some(2048), 0, 0, 2 * MB + 1), Err(Refusal::Full(2 * MB)));
        assert_eq!(fits(premium, Some(2048), 2 * MB, 0, 1), Err(Refusal::Full(2 * MB)));
        // A cap over the plan doesn't raise it.
        assert_eq!(fits(premium, Some(100 * 1_048_576), 5 * GB, 0, 1), Err(Refusal::Full(5 * GB)));
        // Attachments turned off are off for everyone, and that's what's said, whatever the plan.
        for allowance in [premium, Allowance::NoPlan, Allowance::Ended, Allowance::Gb(0)] {
            assert_eq!(fits(allowance, Some(0), 0, 0, 1), Err(Refusal::Off));
        }
    }

    #[test]
    fn without_a_plan_in_effect_nothing_is_attached_however_small() {
        for (allowance, why) in [
            (Allowance::NoPlan, Refusal::NoPlan),
            (Allowance::Ended, Refusal::Ended),
            (Allowance::Gb(0), Refusal::NoneInPlan),
            (Allowance::Gb(-1), Refusal::NoneInPlan),
        ] {
            for cap_kb in [None, Some(1_048_576)] {
                assert_eq!(fits(allowance, cap_kb, 0, 0, 0), Err(why));
                assert_eq!(fits(allowance, cap_kb, 0, 0, 1), Err(why));
                // Nor into the room a v2 record seemed to hold.
                assert_eq!(fits(allowance, cap_kb, GB, GB, 1), Err(why));
            }
        }
    }

    #[test]
    fn sizes_read_as_people_write_them() {
        assert_eq!(size_words(5 * GB), "5 GB");
        assert_eq!(size_words(GB), "1 GB");
        assert_eq!(size_words(50 * GB), "50 GB");
        assert_eq!(size_words(GB + GB / 2), "1.5 GB");
        assert_eq!(size_words(2 * MB), "2 MB");
        assert_eq!(size_words(512 * MB), "512 MB");
        assert_eq!(size_words(100 * KB), "100 KB");
        assert_eq!(size_words(KB + KB / 2), "1.5 KB");
        // Rounded down, never up: a sentence doesn't promise room that isn't there.
        assert_eq!(size_words(2 * GB - 1), "1.9 GB");
        assert_eq!(size_words(GB + 1), "1 GB");
        assert_eq!(size_words(GB - 1), "1023.9 MB");
        assert_eq!(size_words(i64::MAX), "8589934591.9 GB");
        assert_eq!(size_words(512), "512 bytes");
    }

    #[test]
    fn each_refusal_is_one_sentence() {
        assert_eq!(Refusal::NoPlan.sentence(PERSON), "Attaching files is part of Premium.");
        // A person whose Premium ended is on Free.
        assert_eq!(Refusal::Ended.sentence(PERSON), "Attaching files is part of Premium.");
        assert_eq!(
            Refusal::Full(5 * GB).sentence(PERSON),
            "Your 5 GB for attachments is full. Delete some to make room."
        );
        // The figure is the real one: another setting, or the operator's cap.
        assert_eq!(
            Refusal::Full(20 * GB).sentence(PERSON),
            "Your 20 GB for attachments is full. Delete some to make room."
        );
        assert_eq!(
            Refusal::Full(2 * MB).sentence(PERSON),
            "Your 2 MB for attachments is full. Delete some to make room."
        );
        assert_eq!(Refusal::NoneInPlan.sentence(PERSON), "Your plan doesn't include attachments.");

        // A shared item: the same, naming the organization.
        assert_eq!(Refusal::NoPlan.sentence(ACME), "Acme has no plan, so files can't be attached to its items.");
        assert_eq!(
            Refusal::Ended.sentence(ACME),
            "This organization's plan has ended, so nothing new can be added. Nothing in it is deleted."
        );
        assert_eq!(
            Refusal::Full(5 * GB).sentence(ACME),
            "Acme's 5 GB for attachments is full. Delete some to make room."
        );
        assert_eq!(Refusal::NoneInPlan.sentence(ACME), "Acme's plan doesn't include attachments.");

        // The operator's switch reads as it always has, for a person's item and a shared one.
        assert_eq!(Refusal::Off.sentence(PERSON), "Attachments are disabled");
        assert_eq!(Refusal::Off.sentence(ACME), "Attachments are disabled");

        assert_eq!(SENDING_FILES_IS_PREMIUM, "Sending files is part of Premium. Sending text is free.");
        assert_eq!(BREACH_REPORT_IS_PREMIUM, "The data breach report is part of Premium.");
    }

    #[test]
    fn a_familys_sentences() {
        assert_eq!(family_full(6, 6), "A Families plan covers 6 people, and this one has 6. Remove someone first.");
        // Over its figure (it had more people before it was a family): the real count.
        assert_eq!(family_full(6, 8), "A Families plan covers 6 people, and this one has 8. Remove someone first.");
        // The figure is the setting's.
        assert_eq!(family_full(4, 4), "A Families plan covers 4 people, and this one has 4. Remove someone first.");
        assert_eq!(family_full(1, 1), "A Families plan covers 1 person, and this one has 1. Remove someone first.");
        assert_eq!(BUSINESS_PLAN, "That's part of the Business plan.");
    }
}

// With a database: each check's decision, by the plans in it, handed a time.
#[cfg(all(test, sqlite))]
mod database_tests {
    use chrono::TimeDelta;
    use diesel::RunQueryDsl;

    use super::*;
    use crate::db::{
        DbPool,
        models::{
            Billed, Membership, MembershipStatus, MembershipType, Msp, MspRole, MspStaff, Plan, PlanName, PlanWrite,
            SetBy, Standing, User,
        },
    };

    /// Noon on March 1, 2027: the moment every check below is made.
    fn noon() -> NaiveDateTime {
        chrono::NaiveDate::from_ymd_opt(2027, 3, 1).unwrap().and_hms_opt(12, 0, 0).unwrap()
    }

    const NO_CAPS: Caps = Caps {
        person_kb: None,
        organization_kb: None,
    };

    /// Paid through `until`, and canceled, so it ends there with no grace.
    fn paid(plan: PlanName, until: NaiveDateTime) -> PlanWrite {
        PlanWrite {
            plan,
            free_until: None,
            free_why: None,
            standing: Standing::Until,
            until: Some(until),
            renews: false,
            billed: Billed::ByHand,
        }
    }

    fn in_effect(plan: PlanName) -> PlanWrite {
        paid(plan, noon() + TimeDelta::days(30))
    }

    fn ended(plan: PlanName) -> PlanWrite {
        paid(plan, noon() - TimeDelta::days(30))
    }

    async fn set(whose: PlanOwner, write: PlanWrite, conn: &DbConn) {
        Plan::set(&whose, write, SetBy::Operator, conn).await.unwrap().expect("the owner exists");
    }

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

    async fn join(user: &User, org: &Organization, status: MembershipStatus, conn: &DbConn) {
        let mut member = Membership::new(user.uuid.clone(), org.uuid.clone(), None);
        member.atype = MembershipType::User as i32;
        member.status = status as i32;
        member.save(conn).await.unwrap();
    }

    /// An item of the person's own.
    async fn own_item(user: &User, conn: &DbConn) -> Cipher {
        let mut cipher = Cipher::new(1, "2.item".to_owned());
        cipher.user_uuid = Some(user.uuid.clone());
        cipher.save(conn).await.unwrap();
        cipher
    }

    /// An item the organization owns.
    async fn shared_item(org: &Organization, conn: &DbConn) -> Cipher {
        let mut cipher = Cipher::new(1, "2.item".to_owned());
        cipher.organization_uuid = Some(org.uuid.clone());
        cipher.save(conn).await.unwrap();
        cipher
    }

    /// A file of `size` bytes already attached to `cipher`: its record, which
    /// is all the check counts.
    async fn attached(cipher: &Cipher, size: i64, conn: &DbConn) {
        let id = crate::crypto::generate_attachment_id();
        Attachment::new(id, cipher.uuid.clone(), "2.name".to_owned(), size, Some("2.key".to_owned()))
            .save(conn)
            .await
            .unwrap();
    }

    /// What the person reads when a file of `size` bytes is attached to
    /// `cipher` at noon. None: it's attached.
    async fn attaching(cipher: &Cipher, size: i64, caps: Caps, conn: &DbConn) -> Option<String> {
        attachment_fits_at(cipher, size, 0, noon(), caps, conn).await.err().map(|refused| refused.message().to_owned())
    }

    async fn sending_a_file(user: &User, conn: &DbConn) -> Option<String> {
        needs_premium_at(&user.uuid, SENDING_FILES_IS_PREMIUM, noon(), conn)
            .await
            .err()
            .map(|refused| refused.message().to_owned())
    }

    async fn the_breach_report(user: &User, conn: &DbConn) -> Option<String> {
        needs_premium_at(&user.uuid, BREACH_REPORT_IS_PREMIUM, noon(), conn)
            .await
            .err()
            .map(|refused| refused.message().to_owned())
    }

    fn says(sentence: &str) -> Option<String> {
        Some(sentence.to_owned())
    }

    /// Someone waiting to be let into a family (accepted, not yet confirmed)
    /// holds one of its six places and gets nothing from its plan yet: no
    /// Premium's features, so no file Sends and no files of their own. Once
    /// confirmed, they get them. And a family's storage is for six people,
    /// however many were in it before it was a family.
    #[rocket::async_test]
    async fn someone_waiting_for_a_familys_key_gets_nothing_from_it_yet() {
        let conn = DbPool::for_test().await;
        let family = organization("Rivera family", &conn).await;
        set(PlanOwner::Organization(family.uuid.clone()), in_effect(PlanName::Families), &conn).await;
        let waiting = person("waiting-for-the-key", &conn).await;
        join(&waiting, &family, MembershipStatus::Accepted, &conn).await;
        assert_eq!(Membership::people_counted(&family.uuid, &conn).await.unwrap(), 1);
        let gets = what_a_person_gets(&waiting.uuid, noon(), &conn).await.unwrap();
        assert!(!gets.premium_from_organization);
        assert_eq!(sending_a_file(&waiting, &conn).await, says(SENDING_FILES_IS_PREMIUM));

        let mut member = Membership::find_by_user_and_org(&waiting.uuid, &family.uuid, &conn).await.unwrap();
        member.status = MembershipStatus::Confirmed as i32;
        member.save(&conn).await.unwrap();
        assert!(what_a_person_gets(&waiting.uuid, noon(), &conn).await.unwrap().premium_from_organization);
        assert_eq!(sending_a_file(&waiting, &conn).await, None);

        let twelve = organization("Twelve before it was a family", &conn).await;
        for n in 0..12 {
            join(&person(&format!("twelve-{n}"), &conn).await, &twelve, MembershipStatus::Confirmed, &conn).await;
        }
        set(PlanOwner::Organization(twelve.uuid.clone()), in_effect(PlanName::Families), &conn).await;
        let item = shared_item(&twelve, &conn).await;
        let six_people = PlanName::Families.gives(6, &Terms::from_config()).storage_gb;
        assert_eq!(attaching(&item, six_people * GB, NO_CAPS, &conn).await, None);
        assert!(attaching(&item, (six_people + 1) * GB, NO_CAPS, &conn).await.is_some());
    }

    #[rocket::async_test]
    async fn on_free_nothing_is_attached_or_sent_and_theres_no_breach_report() {
        let conn = DbPool::for_test().await;
        let ana = person("ana", &conn).await;
        let item = own_item(&ana, &conn).await;

        assert_eq!(attaching(&item, 1, NO_CAPS, &conn).await, says("Attaching files is part of Premium."));
        assert_eq!(attaching(&item, 0, NO_CAPS, &conn).await, says("Attaching files is part of Premium."));
        assert_eq!(sending_a_file(&ana, &conn).await, says("Sending files is part of Premium. Sending text is free."));
        assert_eq!(the_breach_report(&ana, &conn).await, says("The data breach report is part of Premium."));

        // A plan that ended is Free again, and says the same.
        set(PlanOwner::User(ana.uuid.clone()), ended(PlanName::Premium), &conn).await;
        assert_eq!(attaching(&item, 1, NO_CAPS, &conn).await, says("Attaching files is part of Premium."));
        assert_eq!(sending_a_file(&ana, &conn).await, says("Sending files is part of Premium. Sending text is free."));
        assert_eq!(the_breach_report(&ana, &conn).await, says("The data breach report is part of Premium."));
    }

    #[rocket::async_test]
    async fn premium_attaches_up_to_its_storage_and_says_the_figure_when_full() {
        let conn = DbPool::for_test().await;
        let ana = person("ana", &conn).await;
        let item = own_item(&ana, &conn).await;
        set(PlanOwner::User(ana.uuid.clone()), in_effect(PlanName::Premium), &conn).await;
        let full = "Your 5 GB for attachments is full. Delete some to make room.";

        assert_eq!(attaching(&item, 1, NO_CAPS, &conn).await, None);
        assert_eq!(sending_a_file(&ana, &conn).await, None);
        assert_eq!(the_breach_report(&ana, &conn).await, None);

        // Somebody else's files don't count against hers.
        let ben = person("ben", &conn).await;
        attached(&own_item(&ben, &conn).await, 5 * GB, &conn).await;
        assert_eq!(attaching(&item, 1, NO_CAPS, &conn).await, None);

        attached(&item, 5 * GB - 100, &conn).await;
        assert_eq!(attaching(&item, 100, NO_CAPS, &conn).await, None);
        assert_eq!(attaching(&item, 101, NO_CAPS, &conn).await, says(full));
        // Files on another of her items count too.
        attached(&own_item(&ana, &conn).await, 100, &conn).await;
        assert_eq!(attaching(&item, 1, NO_CAPS, &conn).await, says(full));

        // The data for a record a v2 upload already made isn't counted twice.
        let noon = noon();
        assert!(attachment_fits_at(&item, 100, 100, noon, NO_CAPS, &conn).await.is_ok());
        assert_eq!(attachment_fits_at(&item, 101, 100, noon, NO_CAPS, &conn).await.unwrap_err().message(), full);

        // Full storage stops her sending no file and reading no report.
        assert_eq!(sending_a_file(&ana, &conn).await, None);
        assert_eq!(the_breach_report(&ana, &conn).await, None);
    }

    #[rocket::async_test]
    async fn the_operators_cap_wins_when_its_lower_and_never_raises_a_plan() {
        let conn = DbPool::for_test().await;
        let ana = person("ana", &conn).await;
        let item = own_item(&ana, &conn).await;
        set(PlanOwner::User(ana.uuid.clone()), in_effect(PlanName::Premium), &conn).await;
        let two_mb = Caps {
            person_kb: Some(2048),
            organization_kb: None,
        };

        assert_eq!(attaching(&item, 2 * MB, two_mb, &conn).await, None);
        assert_eq!(
            attaching(&item, 2 * MB + 1, two_mb, &conn).await,
            says("Your 2 MB for attachments is full. Delete some to make room.")
        );

        // A cap on organizations is no cap on a person, and a cap over the plan gives no more than the plan.
        let on_organizations = Caps {
            person_kb: None,
            organization_kb: Some(2048),
        };
        assert_eq!(attaching(&item, 3 * MB, on_organizations, &conn).await, None);
        let generous = Caps {
            person_kb: Some(100 * 1_048_576),
            organization_kb: None,
        };
        assert_eq!(
            attaching(&item, 5 * GB + 1, generous, &conn).await,
            says("Your 5 GB for attachments is full. Delete some to make room.")
        );

        // Attachments turned off: off for Premium too, and a cap never gives Free what its plan doesn't.
        let off = Caps {
            person_kb: Some(0),
            organization_kb: None,
        };
        assert_eq!(attaching(&item, 1, off, &conn).await, says("Attachments are disabled"));
        let ben = person("ben", &conn).await;
        let bens = own_item(&ben, &conn).await;
        assert_eq!(attaching(&bens, 1, generous, &conn).await, says("Attaching files is part of Premium."));
    }

    #[rocket::async_test]
    async fn a_seat_or_an_msps_staff_gives_premium_for_a_persons_own_items() {
        let conn = DbPool::for_test().await;
        let acme = organization("Acme", &conn).await;
        set(PlanOwner::Organization(acme.uuid.clone()), in_effect(PlanName::Business), &conn).await;

        // A seat in an organization whose plan is in effect.
        let member = person("member", &conn).await;
        join(&member, &acme, MembershipStatus::Confirmed, &conn).await;
        let item = own_item(&member, &conn).await;
        assert_eq!(attaching(&item, 5 * GB, NO_CAPS, &conn).await, None);
        assert_eq!(
            attaching(&item, 5 * GB + 1, NO_CAPS, &conn).await,
            says("Your 5 GB for attachments is full. Delete some to make room.")
        );
        assert_eq!(sending_a_file(&member, &conn).await, None);
        assert_eq!(the_breach_report(&member, &conn).await, None);

        // Invited isn't joined, and revoked holds no seat.
        for (name, status) in [("invited", MembershipStatus::Invited), ("revoked", MembershipStatus::Revoked)] {
            let outside = person(name, &conn).await;
            join(&outside, &acme, status, &conn).await;
            let item = own_item(&outside, &conn).await;
            assert_eq!(
                attaching(&item, 1, NO_CAPS, &conn).await,
                says("Attaching files is part of Premium."),
                "{name}"
            );
            assert!(sending_a_file(&outside, &conn).await.is_some(), "{name}");
            assert!(the_breach_report(&outside, &conn).await.is_some(), "{name}");
        }

        // An MSP's staff, while its pool is in effect.
        let msp = Msp::new("Northwind IT".to_owned());
        msp.insert(&conn).await.unwrap();
        let tech = person("tech", &conn).await;
        MspStaff::new(msp.uuid.clone(), tech.uuid.clone(), MspRole::Technician).insert(&conn).await.unwrap();
        let techs = own_item(&tech, &conn).await;
        assert_eq!(attaching(&techs, 1, NO_CAPS, &conn).await, says("Attaching files is part of Premium."));
        set(PlanOwner::Msp(msp.uuid.clone()), in_effect(PlanName::Msp), &conn).await;
        assert_eq!(attaching(&techs, 1, NO_CAPS, &conn).await, None);
        assert_eq!(sending_a_file(&tech, &conn).await, None);
        assert_eq!(the_breach_report(&tech, &conn).await, None);

        // When the organization's plan ends, so does what its members had through it.
        set(PlanOwner::Organization(acme.uuid.clone()), ended(PlanName::Business), &conn).await;
        assert_eq!(attaching(&item, 1, NO_CAPS, &conn).await, says("Attaching files is part of Premium."));
        assert_eq!(
            sending_a_file(&member, &conn).await,
            says("Sending files is part of Premium. Sending text is free.")
        );
        assert_eq!(the_breach_report(&member, &conn).await, says("The data breach report is part of Premium."));
    }

    #[rocket::async_test]
    async fn a_shared_item_goes_by_its_organizations_plan_and_names_it() {
        let conn = DbPool::for_test().await;
        let acme = organization("Acme", &conn).await;
        let item = shared_item(&acme, &conn).await;
        // Whoever attaches, with Premium of their own or without: it's the organization's plan that counts.
        let member = person("member", &conn).await;
        join(&member, &acme, MembershipStatus::Confirmed, &conn).await;
        set(PlanOwner::User(member.uuid.clone()), in_effect(PlanName::Premium), &conn).await;

        // No plan.
        assert_eq!(
            attaching(&item, 1, NO_CAPS, &conn).await,
            says("Acme has no plan, so files can't be attached to its items.")
        );

        // A plan in effect: 1 GB a person, pooled, and never less than 5 GB.
        set(PlanOwner::Organization(acme.uuid.clone()), in_effect(PlanName::Business), &conn).await;
        assert_eq!(attaching(&item, 5 * GB, NO_CAPS, &conn).await, None);
        let full = "Acme's 5 GB for attachments is full. Delete some to make room.";
        assert_eq!(attaching(&item, 5 * GB + 1, NO_CAPS, &conn).await, says(full));
        // What a member keeps in their own vault isn't the organization's.
        attached(&own_item(&member, &conn).await, 5 * GB, &conn).await;
        assert_eq!(attaching(&item, 5 * GB, NO_CAPS, &conn).await, None);
        // Files on any of the organization's items count.
        attached(&shared_item(&acme, &conn).await, 5 * GB, &conn).await;
        assert_eq!(attaching(&item, 1, NO_CAPS, &conn).await, says(full));

        // More seats, more room: seven people pool 7 GB.
        for n in 2..=7 {
            let more = person(&format!("member{n}"), &conn).await;
            join(&more, &acme, MembershipStatus::Confirmed, &conn).await;
        }
        assert_eq!(attaching(&item, 2 * GB, NO_CAPS, &conn).await, None);
        assert_eq!(
            attaching(&item, 2 * GB + 1, NO_CAPS, &conn).await,
            says("Acme's 7 GB for attachments is full. Delete some to make room.")
        );

        // The operator's cap on organizations, when it's lower.
        let one_gb = Caps {
            person_kb: None,
            organization_kb: Some(1_048_576),
        };
        assert_eq!(
            attaching(&item, 1, one_gb, &conn).await,
            says("Acme's 1 GB for attachments is full. Delete some to make room.")
        );
        let off = Caps {
            person_kb: None,
            organization_kb: Some(0),
        };
        assert_eq!(attaching(&item, 1, off, &conn).await, says("Attachments are disabled"));

        // The plan ends: nothing new, in the sentence for everything an ended organization refuses.
        set(PlanOwner::Organization(acme.uuid.clone()), ended(PlanName::Business), &conn).await;
        assert_eq!(
            attaching(&item, 1, NO_CAPS, &conn).await,
            says("This organization's plan has ended, so nothing new can be added. Nothing in it is deleted.")
        );
    }

    #[rocket::async_test]
    async fn a_family_gets_its_organizations_storage_too() {
        let conn = DbPool::for_test().await;
        let family = organization("Rivera family", &conn).await;
        let item = shared_item(&family, &conn).await;
        set(PlanOwner::Organization(family.uuid.clone()), in_effect(PlanName::Families), &conn).await;

        assert_eq!(attaching(&item, 5 * GB, NO_CAPS, &conn).await, None);
        assert_eq!(
            attaching(&item, 5 * GB + 1, NO_CAPS, &conn).await,
            says("Rivera family's 5 GB for attachments is full. Delete some to make room.")
        );
    }

    /// A family's storage is its people's, 1 GB each and never less than
    /// 5 GB, and the write that adds a file's row reads it again, in its
    /// transaction: the sixth person leaving after the upload was checked
    /// (6 GB to 5 GB) is seen there, and the file is refused with the figure
    /// the family has then, with nothing written. With them back, it fits.
    async fn a_family_that_shrank_since_the_check_holds_the_file_to_its_storage_then(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let family = organization("Rivera family", &conn).await;
        let mut people = Vec::new();
        for n in 0..6 {
            let rivera = person(&format!("rivera-{n}"), &conn).await;
            join(&rivera, &family, MembershipStatus::Confirmed, &conn).await;
            people.push(rivera);
        }
        let now = Utc::now().naive_utc();
        set(PlanOwner::Organization(family.uuid.clone()), paid(PlanName::Families, now + TimeDelta::days(30)), &conn)
            .await;
        let item = shared_item(&family, &conn).await;
        attached(&item, 5 * GB, &conn).await;

        // Six people: 6 GB, so half a GB more fits.
        assert_eq!(
            attachment_fits_at(&item, GB / 2, 0, now, NO_CAPS, &conn).await.map_err(|e| e.message().to_owned()),
            Ok(())
        );
        let room = ENFORCED_IN_TEST.scope(true, attachment_room(&item, &conn)).await.unwrap().expect("plans enforced");
        let sixth = Membership::find_by_user_and_org(&people[5].uuid, &family.uuid, &conn).await.unwrap();
        sixth.delete(&conn).await.unwrap();

        let file = Attachment::new(
            crate::crypto::generate_attachment_id(),
            item.uuid.clone(),
            "2.name".to_owned(),
            GB / 2,
            Some("2.key".to_owned()),
        );
        let refused = file.save_new_within(None, Some(&room), &conn).await.map_err(|e| e.message().to_owned());
        assert_eq!(refused, Err("Rivera family's 5 GB for attachments is full. Delete some to make room.".to_owned()));
        assert_eq!(Attachment::size_by_org(&family.uuid, &conn).await, 5 * GB);

        join(&people[5], &family, MembershipStatus::Confirmed, &conn).await;
        file.save_new_within(None, Some(&room), &conn).await.unwrap();
        assert_eq!(Attachment::size_by_org(&family.uuid, &conn).await, 5 * GB + GB / 2);
    }

    crate::on_each_database!(
        a_family_that_shrank,
        1,
        a_family_that_shrank_since_the_check_holds_the_file_to_its_storage_then
    );

    /// A plan that can't be read is the server's ordinary error: never Free,
    /// and never Premium.
    #[rocket::async_test]
    async fn a_plan_that_cant_be_read_fails_the_request() {
        let conn = DbPool::for_test().await;
        let ana = person("ana", &conn).await;
        let own = own_item(&ana, &conn).await;
        let acme = organization("Acme", &conn).await;
        let shared = shared_item(&acme, &conn).await;
        set(PlanOwner::User(ana.uuid.clone()), in_effect(PlanName::Premium), &conn).await;
        set(PlanOwner::Organization(acme.uuid.clone()), in_effect(PlanName::Business), &conn).await;
        assert_eq!(attaching(&own, 1, NO_CAPS, &conn).await, None);
        assert_eq!(attaching(&shared, 1, NO_CAPS, &conn).await, None);

        // The plans can no longer be read.
        conn.run(|conn| diesel::sql_query("DROP TABLE plans").execute(conn)).await.unwrap();

        let person_error = "Error working out what a person's plans give";
        assert_eq!(attaching(&own, 1, NO_CAPS, &conn).await, says(person_error));
        assert_eq!(sending_a_file(&ana, &conn).await, says(person_error));
        assert_eq!(the_breach_report(&ana, &conn).await, says(person_error));
        assert_eq!(attaching(&shared, 1, NO_CAPS, &conn).await, says("Error working out a plan"));
    }

    /// Where plans aren't enforced, as on the server these tests run, the
    /// owners-only rule closes nothing, however long ago an organization's
    /// plan ended: purging its items, its folders' item list, and its script
    /// tokens' reads ask `shared_items_closed` and `refuse_if_items_closed`,
    /// which look nothing up there (DESIGN.md, "What happens when payment
    /// stops"). Where plans are enforced, who they close to is tested on the
    /// model, `closed_to` in keykeeper_plans.rs, and the routes over HTTP in
    /// the meta repo's `e2e/tests/api/plans.spec.ts`.
    #[rocket::async_test]
    async fn where_plans_arent_enforced_purging_listing_and_scripts_are_closed_to_nobody() {
        assert!(!CONFIG.plans_enforced(), "these tests run where plans aren't enforced");
        let conn = DbPool::for_test().await;
        let acme = organization("Acme", &conn).await;
        let member = person("member", &conn).await;
        join(&member, &acme, MembershipStatus::Confirmed, &conn).await;
        // Ended long ago: where plans are enforced, only its owners would
        // open its items now.
        set(PlanOwner::Organization(acme.uuid.clone()), paid(PlanName::Business, noon() - TimeDelta::days(400)), &conn)
            .await;
        assert!(!shared_items_closed(&member.uuid, &acme.uuid, &conn).await);
        assert!(refuse_if_items_closed(&member.uuid, &acme.uuid, &conn).await.is_ok());
        assert!(crate::db::models::shared_items_closed_to(&member.uuid, &conn).await.is_empty());
    }
}
