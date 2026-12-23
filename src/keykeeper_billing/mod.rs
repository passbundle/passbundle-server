// Keykeeper: learning who has paid (DESIGN.md, "Plans and billing", "Learning
// who has paid" and "Self-hosted servers", in the meta repo).
//
// Everything specific to a payment provider sits behind five calls (`Provider`)
// and the rest of the server knows only their answers:
//
//   1. a page to pay, or to put a card on file, for a plan and whose it is;
//   2. a page to manage it: the card, past invoices, canceling;
//   3. invoice a customer for some lines, once, for a month;
//   4. whether a webhook is really the provider's, and which customer it's about;
//   5. a customer's standing now: which plan, good through when, renewing or not;
//
// and one more, for when an account or an organization is deleted: cancel at
// once whatever the provider bills that customer for (`cancel_at_provider`).
//
// A webhook only ever causes a look: the server never writes a plan from what a
// webhook's body says. It asks the provider (call 5) and writes that answer
// (`look`). So an event that comes twice, late, out of order, or replayed can
// only cause one more look at the truth. A plan never ends on a guess: when the
// provider can't be asked, the last answer stands and the look is tried again.
//
// All of it is a second switch, BILLING_PROVIDER, which does nothing unless
// PLANS_ENFORCED is on. Without both, `billing()` is None: no route here
// exists, no job runs, and nothing is asked of anyone. Billing by the day
// after each month, for an MSP's pool and a Business organization with no
// MSP (`invoices.rs`), is on where BILLING_INVOICE_SCHEDULE isn't blank too,
// with a seat's prices from the environment (`by_the_day()`).
//
// The provider's secrets come from the environment only (`init`). They're
// never in CONFIG, so the admin page, its diagnostics, and the config file
// never see them, and `Secret` can't be printed, so no log or error can carry one.

mod invoices;
mod signature;
mod standin;
mod stripe;

pub use invoices::{ByTheDay, invoice_month_job};

use std::{
    collections::{BTreeMap, HashMap},
    sync::{LazyLock, Mutex, OnceLock, PoisonError},
    time::{Duration, Instant},
};

use chrono::{NaiveDateTime, TimeDelta, Utc};

use crate::{
    CONFIG,
    api::{ApiResult, Notify, WS_USERS, core::keykeeper_plans::plan_changed},
    db::{
        DbConn, DbPool,
        models::{
            BillingCheckout, BillingCustomer, BillingDeletion, BillingEvent, FamilyWithin, FirstPage, Membership,
            OrganizationId, Plan, PlanName, PlanNow, PlanOwner, ProviderAnswer, Standing, Terms, UserId,
            may_manage_plan, plan_at, plans_a_provider_set, write_provider_answer,
        },
    },
};

/// A secret from the environment. It has no Debug or Display, so it can't
/// reach a log, an error, or a page by accident.
pub struct Secret(String);

impl Secret {
    pub fn new(value: String) -> Self {
        Self(value)
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

/// The provider couldn't be asked, or its answer couldn't be read. It says
/// nothing more on purpose: what went wrong is logged where it happened,
/// without a secret or a body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unreachable;

/// Keykeeper: why call 1 gave no page. Only a provider that said no and made
/// nothing is `Refused`: an answer that was lost or couldn't be read may
/// have made a page, which asking again with the same attempt gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotMade {
    Unreachable,
    Refused,
}

impl From<Unreachable> for NotMade {
    fn from(_: Unreachable) -> Self {
        Self::Unreachable
    }
}

/// Call 1's answer: the page, and the provider's customer it's for.
pub struct PayPage {
    pub url: String,
    pub customer: String,
    /// Keykeeper: the provider's id for the page, and when it stops taking a
    /// payment, where the provider says.
    pub session: Option<String>,
    pub expires_at: Option<NaiveDateTime>,
}

/// Call 5's answer: what the provider says about a customer now (None when it
/// has nothing to say of a plan), and, apart from that, whether anything it
/// holds can still charge them (`collectible`): a subscription in good
/// standing, past due, unpaid, paused, or a first payment still under way,
/// even when nothing is paid yet. Someone it can still charge is sent to
/// manage what they have, never to a second subscription.
///
/// Keykeeper: and, apart from both, the provider's ids of what it holds that
/// is over for good (`over_for_good`: canceled, or a first payment that never
/// came), which can't charge anyone again, however it was or wasn't paid.
/// A page whose purchase is one of them is done with: any paid end it had is
/// in the answer. And the ids of what's still collecting its first payment
/// (`under_way`: Stripe's `incomplete`, which ends as paid, or as
/// `incomplete_expired`), which no clock settles.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StandingRead {
    pub answer: Option<ProviderAnswer>,
    pub collectible: bool,
    pub over_for_good: Vec<String>,
    pub under_way: Vec<String>,
}

impl StandingRead {
    /// An answer, and that it can charge them if something is paid now.
    pub fn of(answer: Option<ProviderAnswer>) -> Self {
        let collectible = answer.as_ref().is_some_and(|answer| answer.standing != Standing::None);
        Self {
            answer,
            collectible,
            over_for_good: Vec::new(),
            under_way: Vec::new(),
        }
    }
}

/// Keykeeper: what a page the provider says was completed did: started a
/// subscription (named where the provider names it), or put a card on file,
/// which buys nothing by itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Bought {
    Subscription(String),
    Card,
    Unnamed,
}

/// Keykeeper: where a page to pay stands at the provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PageState {
    /// It can still take a payment.
    Open,
    /// It was completed, and what that did.
    Complete(Bought),
    /// It can't take one any more.
    Expired,
}

/// One line of a month's invoice (call 3), in `invoices::CURRENCY`.
pub struct InvoiceLine {
    pub description: String,
    pub amount_cents: i64,
}

/// What call 4 takes from a webhook whose signature checked out: its id, its
/// mode, and the customer it's about, and nothing else.
#[derive(Debug)]
pub struct Event {
    pub id: String,
    /// The provider's live mode, not a test one.
    pub live: bool,
    pub customer: Option<String>,
}

/// What the rest of the server asks a payment provider. An adapter for each
/// provider implements it; `Adapter` picks the one BILLING_PROVIDER names.
pub trait Provider {
    /// Whether this server's account at the provider is its live one. An
    /// event for the other mode is dropped.
    fn live(&self) -> bool;

    /// The request header a webhook's signature comes in.
    fn signature_header(&self) -> &'static str;

    /// Whether people can pay for `plan` on the provider's pages yet.
    fn takes(&self, plan: PlanName) -> bool;

    /// Call 1: a page on the provider's site to pay for `plan`, or for a pool to
    /// put a card on file, for `whose` plan, as `customer` when the provider
    /// already has one for it. `back` is where the provider sends them after.
    /// `attempt` is the same every time this one page is asked for, so a
    /// request whose answer was lost gets the same page, not a second one.
    async fn pay_page(
        &self,
        whose: &PlanOwner,
        plan: PlanName,
        customer: Option<&str>,
        back: &str,
        attempt: &str,
    ) -> Result<PayPage, NotMade>;

    /// Keykeeper: closes page `session`, so nothing can be paid on it any
    /// more. One that's paid or closed already is fine.
    async fn expire_page(&self, session: &str) -> Result<(), Unreachable>;

    /// Keykeeper: where page `session` stands: still open, paid, or expired.
    async fn page_state(&self, session: &str) -> Result<PageState, Unreachable>;

    /// Call 2: a page on the provider's site to manage what `customer` pays for.
    async fn manage_page(&self, customer: &str, back: &str) -> Result<String, Unreachable>;

    /// Call 3: invoice `customer` for `lines`, once for `month` ("2027-01"),
    /// whatever happens: `key` is the same every time it's asked for that
    /// plan and month, and asking again with it finds what the first asking
    /// made. The invoice collects from the card on file by itself. Answers the
    /// provider's id for the invoice.
    async fn invoice(
        &self,
        customer: &str,
        month: &str,
        lines: &[InvoiceLine],
        key: &str,
    ) -> Result<String, Unreachable>;

    /// Call 4: whether a webhook is really the provider's (its signature, against
    /// each secret in use, and its timestamp), and if so its id, mode, and
    /// customer. Nothing in the body is read until the signature checks out.
    fn event(&self, signature: Option<&str>, body: &[u8], now: i64) -> Result<Event, &'static str>;

    /// Call 5: `customer`'s standing now, as the customer that pays for
    /// `whose` plan (the server's own record says whose), with whether
    /// anything can still charge them. No answer when the provider has
    /// nothing for them: never paid, or nothing started.
    async fn standing(&self, customer: &str, whose: &PlanOwner) -> Result<StandingRead, Unreachable>;

    /// When the account or organization `customer` pays for is deleted: cancel
    /// at once everything the provider bills them for. Answers how many things
    /// it canceled.
    async fn cancel(&self, customer: &str) -> Result<usize, Unreachable>;
}

/// The provider BILLING_PROVIDER names.
pub enum Adapter {
    /// `standin`: the test stand-in in the meta repo's e2e/, which only talks
    /// to a loopback address.
    Standin(standin::Standin),
    /// `stripe`: Stripe, for Premium and Families.
    Stripe(stripe::Stripe),
}

impl Provider for Adapter {
    fn live(&self) -> bool {
        match self {
            Self::Standin(p) => p.live(),
            Self::Stripe(p) => p.live(),
        }
    }

    fn signature_header(&self) -> &'static str {
        match self {
            Self::Standin(p) => p.signature_header(),
            Self::Stripe(p) => p.signature_header(),
        }
    }

    fn takes(&self, plan: PlanName) -> bool {
        match self {
            Self::Standin(p) => p.takes(plan),
            Self::Stripe(p) => p.takes(plan),
        }
    }

    async fn pay_page(
        &self,
        whose: &PlanOwner,
        plan: PlanName,
        customer: Option<&str>,
        back: &str,
        attempt: &str,
    ) -> Result<PayPage, NotMade> {
        match self {
            Self::Standin(p) => p.pay_page(whose, plan, customer, back, attempt).await,
            Self::Stripe(p) => p.pay_page(whose, plan, customer, back, attempt).await,
        }
    }

    async fn expire_page(&self, session: &str) -> Result<(), Unreachable> {
        match self {
            Self::Standin(p) => p.expire_page(session).await,
            Self::Stripe(p) => p.expire_page(session).await,
        }
    }

    async fn page_state(&self, session: &str) -> Result<PageState, Unreachable> {
        match self {
            Self::Standin(p) => p.page_state(session).await,
            Self::Stripe(p) => p.page_state(session).await,
        }
    }

    async fn manage_page(&self, customer: &str, back: &str) -> Result<String, Unreachable> {
        match self {
            Self::Standin(p) => p.manage_page(customer, back).await,
            Self::Stripe(p) => p.manage_page(customer, back).await,
        }
    }

    async fn invoice(
        &self,
        customer: &str,
        month: &str,
        lines: &[InvoiceLine],
        key: &str,
    ) -> Result<String, Unreachable> {
        match self {
            Self::Standin(p) => p.invoice(customer, month, lines, key).await,
            Self::Stripe(p) => p.invoice(customer, month, lines, key).await,
        }
    }

    fn event(&self, signature: Option<&str>, body: &[u8], now: i64) -> Result<Event, &'static str> {
        match self {
            Self::Standin(p) => p.event(signature, body, now),
            Self::Stripe(p) => p.event(signature, body, now),
        }
    }

    async fn standing(&self, customer: &str, whose: &PlanOwner) -> Result<StandingRead, Unreachable> {
        match self {
            Self::Standin(p) => p.standing(customer, whose).await,
            Self::Stripe(p) => p.standing(customer, whose).await,
        }
    }

    async fn cancel(&self, customer: &str) -> Result<usize, Unreachable> {
        match self {
            Self::Standin(p) => p.cancel(customer).await,
            Self::Stripe(p) => p.cancel(customer).await,
        }
    }
}

/// The provider this server learns from, where PLANS_ENFORCED and
/// BILLING_PROVIDER are both set.
pub struct Billing {
    /// BILLING_PROVIDER, which names the webhook route and is written on
    /// the plans it sets.
    pub name: &'static str,
    adapter: Adapter,
    /// Billing by the day: a seat's prices, where BILLING_INVOICE_SCHEDULE
    /// isn't blank. None: no month is invoiced, and Stripe doesn't take a
    /// card for Business or a pool.
    by_the_day: Option<ByTheDay>,
}

impl Billing {
    pub fn provider(&self) -> &Adapter {
        &self.adapter
    }
}

/// The settings and secrets, as read from the environment once at start.
static BILLING: OnceLock<Option<Billing>> = OnceLock::new();

/// The provider, where PLANS_ENFORCED and BILLING_PROVIDER are both set, and
/// None everywhere else.
pub fn billing() -> Option<&'static Billing> {
    BILLING.get().and_then(Option::as_ref)
}

/// Billing by the day after each month, and its prices: where PLANS_ENFORCED
/// and BILLING_PROVIDER are both set and BILLING_INVOICE_SCHEDULE isn't blank.
pub fn by_the_day() -> Option<(&'static Billing, &'static ByTheDay)> {
    billing().and_then(|billing| billing.by_the_day.as_ref().map(|prices| (billing, prices)))
}

/// Whether people can be sent to a provider's pages: plans are enforced and
/// a provider is set. `Terms::payments`, and through it the sync's `canPay`
/// and the payment routes, ask here.
pub fn payments_on() -> bool {
    billing().is_some()
}

/// A provider's secrets, by the names the server reads them under.
const API_KEY: &str = "BILLING_API_KEY";
const WEBHOOK_SECRET: &str = "BILLING_WEBHOOK_SECRET";
const WEBHOOK_SECRET_OLD: &str = "BILLING_WEBHOOK_SECRET_OLD";
/// Stripe's prices for Premium and Families. They aren't secrets, and are
/// read from the environment beside them.
const PRICE_PREMIUM: &str = "BILLING_PRICE_PREMIUM";
const PRICE_FAMILIES: &str = "BILLING_PRICE_FAMILIES";

/// An http or https address on this machine, written as one: a name could be
/// made to point anywhere. The only address BILLING_API_BASE may be.
pub(super) fn loopback_url(api_base: &str) -> Option<url::Url> {
    let url = url::Url::parse(api_base).ok()?;
    let ip = match url.host()? {
        url::Host::Ipv4(ip) => std::net::IpAddr::V4(ip),
        url::Host::Ipv6(ip) => std::net::IpAddr::V6(ip),
        url::Host::Domain(_) => return None,
    };
    (ip.is_loopback() && matches!(url.scheme(), "http" | "https")).then_some(url)
}

/// Works out the provider from the settings and the environment. Pure, so
/// each way a server can be set up is tested. The problems name settings
/// and never hold a value. `invoicing` is whether BILLING_INVOICE_SCHEDULE
/// isn't blank: then a seat's prices are needed, whichever the provider.
fn from_settings(
    enforced: bool,
    provider: &str,
    api_base: &str,
    invoicing: bool,
    env: &dyn Fn(&'static str) -> Option<String>,
) -> Result<Option<Billing>, String> {
    if provider.is_empty() || !enforced {
        return Ok(None);
    }
    let by_the_day = if invoicing {
        Some(ByTheDay::from_env(env)?)
    } else {
        None
    };
    let secret = |name| env(name).filter(|value| !value.is_empty()).map(Secret::new);
    let api_key = secret(API_KEY).ok_or("`BILLING_PROVIDER` needs `BILLING_API_KEY` in the environment")?;
    let mut webhook_secrets =
        vec![secret(WEBHOOK_SECRET).ok_or("`BILLING_PROVIDER` needs `BILLING_WEBHOOK_SECRET` in the environment")?];
    webhook_secrets.extend(secret(WEBHOOK_SECRET_OLD));
    let (name, adapter) = match provider {
        "standin" => ("standin", Adapter::Standin(standin::Standin::new(api_base, api_key, webhook_secrets)?)),
        "stripe" => {
            let prices = stripe::Prices {
                premium: env(PRICE_PREMIUM).unwrap_or_default(),
                families: env(PRICE_FAMILIES).unwrap_or_default(),
            };
            let stripe = stripe::Stripe::new(api_base, api_key, webhook_secrets, prices, by_the_day.is_some())?;
            ("stripe", Adapter::Stripe(stripe))
        }
        _ => {
            return Err(
                "`BILLING_PROVIDER` names a provider this server doesn't have: leave it empty, set `stripe`, or set `standin` for tests".to_owned(),
            );
        }
    };
    Ok(Some(Billing {
        name,
        adapter,
        by_the_day,
    }))
}

/// Reads the provider's settings and secrets, once, before any route is
/// mounted or job scheduled. A server set up wrong doesn't start.
pub fn init() {
    let provider = CONFIG.billing_provider();
    let invoicing = !CONFIG.billing_invoice_schedule().is_empty();
    match from_settings(
        CONFIG.plans_enforced(),
        &provider,
        &CONFIG.billing_api_base(),
        invoicing,
        &crate::util::get_env_str_value,
    ) {
        Ok(found) => {
            match &found {
                Some(billing) if billing.by_the_day.is_some() => info!(
                    "Plans are paid for through the payment provider `{}`, and Business and MSPs' pools by the day after each month.",
                    billing.name
                ),
                Some(billing) => info!("Plans are paid for through the payment provider `{}`.", billing.name),
                None if !provider.is_empty() => warn!("BILLING_PROVIDER does nothing while PLANS_ENFORCED is off."),
                None => {}
            }
            BILLING.get_or_init(|| found);
        }
        Err(problem) => {
            error!("{problem}");
            std::process::exit(1);
        }
    }
}

/// What the provider answered about something the server gave it, checked
/// before it's written: ids short and plain, so they're safe to keep and
/// put in a path.
pub fn plain_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 255 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// One look, or one new customer, at a time: so the answer written last is
/// the one fetched last, and an owner never gets two customers at once.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// What a look came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Looked {
    /// The provider answered, and its answer is written.
    Answered,
    /// The provider couldn't be asked, or answered something that can't be
    /// written. The last answer stands, and the look is tried again.
    Failed,
}

/// Asks the provider about `customer`, who pays for `whose` plan, and writes
/// its answer to `plans`, with when it was asked and that the provider set
/// it. The people a change reaches are told to sync. Every webhook about the
/// customer that came before it asked is then answered; one that came while
/// it waited for the answer is still owed a look, since the answer may be
/// from before what that webhook says changed.
pub async fn look(billing: &Billing, whose: &PlanOwner, customer: &str, conn: &DbConn) -> Looked {
    let _one = ONE_AT_A_TIME.lock().await;
    look_held(billing, whose, customer, conn).await
}

/// The billing job's look, decided on at `since`: none if the provider has
/// answered about the plan since then, which a webhook's look or an earlier
/// run of the job still going may have done while this one waited its turn.
/// The schedule starts a run on each tick without waiting for the last.
async fn look_unless_answered_since(
    billing: &Billing,
    whose: &PlanOwner,
    customer: &str,
    since: NaiveDateTime,
    conn: &DbConn,
) -> Looked {
    let _one = ONE_AT_A_TIME.lock().await;
    if let Ok(Some(row)) = Plan::find(whose, conn).await
        && answered_since(row.checked_at, since)
    {
        return Looked::Answered;
    }
    look_held(billing, whose, customer, conn).await
}

/// Whether the provider's last answer, at `checked_at`, came at or after
/// `since`.
fn answered_since(checked_at: Option<NaiveDateTime>, since: NaiveDateTime) -> bool {
    checked_at.is_some_and(|checked_at| checked_at >= since)
}

/// `look`, with `ONE_AT_A_TIME` held.
async fn look_held(billing: &Billing, whose: &PlanOwner, customer: &str, conn: &DbConn) -> Looked {
    if look_held_answer(billing, whose, customer, conn).await.is_some() {
        Looked::Answered
    } else {
        Looked::Failed
    }
}

/// `look_held`, answering what the provider said (None when the look
/// failed). When something can charge them, the page open for them is
/// settled (`settle_open_page`), which may read again: the answer is the
/// latest read.
async fn look_held_answer(billing: &Billing, whose: &PlanOwner, customer: &str, conn: &DbConn) -> Option<StandingRead> {
    let read = fetch_standing(billing, whose, customer, conn).await?;
    if read.collectible {
        return Some(settle_open_page(billing, whose, customer, read, conn).await);
    }
    Some(read)
}

/// Keykeeper: one read of `customer`'s standing, written to `whose` plan,
/// with nothing else done: no page is settled here, so a read made while
/// settling one never leads to another.
async fn fetch_standing(billing: &Billing, whose: &PlanOwner, customer: &str, conn: &DbConn) -> Option<StandingRead> {
    // Keykeeper: the answer is as of when the read began, not when it came:
    // one fetched just before a renewal and received just after says nothing
    // about the renewal (DESIGN.md, "Learning who has paid").
    let asked_at = Utc::now().naive_utc();
    let Ok(read) = billing.provider().standing(customer, whose).await else {
        warn!(
            "The payment provider couldn't be asked about the plan of {whose}. Its last answer stands, and it'll be asked again."
        );
        return None;
    };
    let answer = read.answer.clone();
    if let Some(answer) = &answer
        && !answer.plan.fits(whose)
    {
        error!(
            "The payment provider answered a `{}` plan for {whose}, which that plan can't be. Nothing was written, and it'll be asked again.",
            answer.plan.as_str()
        );
        return None;
    }
    let changed = match write_provider_answer(whose, billing.name, customer, answer.as_ref(), asked_at, conn).await {
        Ok(changed) => changed,
        Err(e) => {
            error!("The payment provider's answer about the plan of {whose} couldn't be written: {e:#?}");
            return None;
        }
    };
    if let Err(e) = BillingEvent::answered(billing.name, customer, asked_at, conn).await {
        warn!("Couldn't note that the webhooks about the plan of {whose} were answered: {e:#?}");
    }
    if changed {
        info!("The payment provider's answer changed the plan of {whose}.");
        let nt: Notify<'_> = (&*WS_USERS).into();
        plan_changed(whose, conn, nt).await;
    }
    Some(read)
}

/// Keykeeper: the page open for `customer`, if any, once something can
/// charge them (`read`). One still open is expired first, never just
/// forgotten. One the provider says was completed is decided by one more
/// read, made now (a refund can come between the two): done with when what
/// it bought shows, or came to nothing for good, and kept, with its hold on a
/// family's places, until then, or when that read fails. One expired is done
/// with. A page the provider can't be asked about stays, and is asked about
/// again. Answers the latest read.
async fn settle_open_page(
    billing: &Billing,
    whose: &PlanOwner,
    customer: &str,
    read: StandingRead,
    conn: &DbConn,
) -> StandingRead {
    let Ok(Some(open)) = BillingCheckout::of(billing.name, customer, conn).await else {
        return read;
    };
    if open.payer_gone_at.is_some() {
        return read;
    }
    let (done, read) = match &open.session {
        Some(session) => {
            // Expired, or paid meanwhile: the provider's word after asking it
            // to close the page says which.
            let state = match billing.provider().page_state(session).await {
                Ok(PageState::Open) => {
                    let _ = billing.provider().expire_page(session).await;
                    billing.provider().page_state(session).await
                }
                state => state,
            };
            match state {
                Ok(PageState::Expired) => (true, read),
                Ok(PageState::Complete(bought)) => match fetch_standing(billing, whose, customer, conn).await {
                    Some(fresh) => (settled(&open, &bought, &fresh, Utc::now().naive_utc()) != Payment::NotYet, fresh),
                    None => (false, read),
                },
                Ok(PageState::Open) | Err(Unreachable) => (false, read),
            }
        }
        // Asked for, and its answer never came: it can't be told apart from
        // one that's open, so it stays until it can't be paid any more.
        None => (Utc::now().naive_utc() > open.expires_at + PAGE_LATE_BY, read),
    };
    if done && let Err(e) = close_page(billing, whose, &open, conn).await {
        warn!("The open page to pay for the plan of {whose} couldn't be noted as done with: {e:#?}");
    }
    read
}

/// Keykeeper: `page` is done with (`BillingCheckout::close_attempt`, which
/// ends its hold on a family's places with it), and for a page to pay for
/// Families, whoever sees the plan is told to sync: the hold's end changes
/// what the Plan page says, after the plan itself was written.
async fn close_page(billing: &Billing, whose: &PlanOwner, page: &BillingCheckout, conn: &DbConn) -> ApiResult<()> {
    BillingCheckout::close_attempt(billing.name, &page.customer, &page.attempt, conn).await?;
    if page.plan == PlanName::Families.as_str() {
        let nt: Notify<'_> = (&*WS_USERS).into();
        plan_changed(whose, conn, nt).await;
    }
    Ok(())
}

/// Keykeeper: what the provider says now of what a completed page did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Payment {
    /// In effect (or past due): the answer is that plan.
    Shows,
    /// Nothing can come of it any more: paid for and over since (refunded,
    /// or canceled early), never paid and over for good, or a card put on
    /// file that's gone.
    Done,
    /// Not in the answer yet: nothing may be decided on it.
    NotYet,
}

/// Keykeeper: whether what completed `page` (`bought`) shows in `read`, a
/// standing asked for after the page was seen completed. Where the provider
/// named the subscription, only that counts: in effect, over after being paid,
/// or over for good without ever being paid. A card put on file shows while
/// something can charge them, and is done with once nothing can. Where the
/// provider named nothing, a plan in effect, or one that ended after the page
/// was made.
fn payment_on(page: &BillingCheckout, bought: &Bought, read: &StandingRead) -> Payment {
    let answer = read.answer.as_ref();
    match bought {
        Bought::Card if read.collectible => Payment::Shows,
        Bought::Card => Payment::Done,
        Bought::Subscription(id) => {
            if answer.is_some_and(|a| a.standing != Standing::None && a.subscription.as_deref() == Some(id)) {
                Payment::Shows
            } else if answer.and_then(|a| a.ended.as_ref()).is_some_and(|e| e.subscription.as_deref() == Some(id))
                || read.over_for_good.contains(id)
            {
                Payment::Done
            } else {
                Payment::NotYet
            }
        }
        Bought::Unnamed => {
            if answer.is_some_and(|a| a.standing != Standing::None) {
                Payment::Shows
            } else if answer.and_then(|a| a.ended.as_ref()).is_some_and(|e| e.at >= page.created_at) {
                Payment::Done
            } else {
                Payment::NotYet
            }
        }
    }
}

/// Keykeeper: how long a completed page waits for what it bought to show
/// while the provider answers, where the provider says nothing of it at all:
/// past it, what the provider says then settles it (`settled`). A purchase
/// the provider names as still collecting its first payment waits for its
/// final answer instead (paid, or over for good), however long that takes.
const COMPLETE_SETTLES_WITHIN: TimeDelta = TimeDelta::days(3);

/// Keykeeper: `payment_on`, for a page completed at least
/// `COMPLETE_SETTLES_WITHIN` ago whose purchase the provider doesn't name as
/// still under way, settled on what the provider says now: theirs to manage
/// if something can still charge them, and done with if nothing can.
fn settled(page: &BillingCheckout, bought: &Bought, read: &StandingRead, now: NaiveDateTime) -> Payment {
    let under_way = matches!(bought, Bought::Subscription(id) if read.under_way.contains(id));
    match payment_on(page, bought, read) {
        Payment::NotYet if !under_way && now - page.created_at > COMPLETE_SETTLES_WITHIN => {
            if read.collectible {
                Payment::Shows
            } else {
                Payment::Done
            }
        }
        payment => payment,
    }
}

/// Keykeeper: what a person reads when a payment was just taken on the page
/// they'd be given, and the provider doesn't show it yet.
pub const PAYMENT_UNDER_WAY: &str =
    "A payment for this plan was just made and is still being confirmed. Try again in a few minutes.";

/// Keykeeper: what a person reads when the provider turned down making a page.
pub const PAGE_REFUSED: &str = "The payment provider couldn't open a page to pay right now. Try again later.";

/// Keykeeper: a page found completed while asking for another (`pay_page`):
/// the provider is asked again, now, and that decides. What it bought, shown,
/// is theirs to manage; done with (refunded, never paid, a card gone) leaves
/// the way open for a new page; not shown yet keeps the page, and its hold on
/// a family's places, and is reported as under way, or sent to manage what
/// can still charge them.
async fn after_payment(
    billing: &Billing,
    whose: &PlanOwner,
    customer: &str,
    page: &BillingCheckout,
    bought: &Bought,
    back: &str,
    conn: &DbConn,
) -> ApiResult<Option<String>> {
    let Some(read) = fetch_standing(billing, whose, customer, conn).await else {
        err!(PROVIDER_UNREACHABLE)
    };
    match settled(page, bought, &read, Utc::now().naive_utc()) {
        Payment::Done => {
            close_page(billing, whose, page, conn).await?;
            if read.collectible {
                return manage_or_unreachable(billing, whose, back, conn).await.map(Some);
            }
            Ok(None)
        }
        Payment::Shows => {
            close_page(billing, whose, page, conn).await?;
            manage_or_unreachable(billing, whose, back, conn).await.map(Some)
        }
        Payment::NotYet if read.collectible => manage_or_unreachable(billing, whose, back, conn).await.map(Some),
        Payment::NotYet => err!(PAYMENT_UNDER_WAY),
    }
}

/// The page to manage `whose` plan, or the provider can't be reached.
async fn manage_or_unreachable(billing: &Billing, whose: &PlanOwner, back: &str, conn: &DbConn) -> ApiResult<String> {
    let Some(url) = manage_page(billing, whose, back, conn).await? else {
        err!(PROVIDER_UNREACHABLE)
    };
    Ok(url)
}

/// The look webhook `event_id` asked for, about `customer`, once it's its
/// turn: none if a look that began after the webhook came (another
/// webhook's, or the billing job's) has answered it already, since that
/// answer says what the webhook was about.
pub async fn look_for_webhook(billing: &Billing, customer: &str, event_id: &str, conn: &DbConn) -> Looked {
    let _one = ONE_AT_A_TIME.lock().await;
    match BillingEvent::owed(billing.name, event_id, conn).await {
        Ok(false) => return Looked::Answered,
        Ok(true) => {}
        Err(e) => warn!("Couldn't tell whether a webhook was answered already, so it's looked at: {e:#?}"),
    }
    look_at_customer_held(billing, customer, conn).await
}

/// The look the webhooks about `customer` are owed. A customer the server
/// never gave the provider is nobody it knows: the webhooks are dropped.
pub async fn look_at_customer(billing: &Billing, customer: &str, conn: &DbConn) -> Looked {
    let _one = ONE_AT_A_TIME.lock().await;
    look_at_customer_held(billing, customer, conn).await
}

/// `look_at_customer`, with `ONE_AT_A_TIME` held.
async fn look_at_customer_held(billing: &Billing, customer: &str, conn: &DbConn) -> Looked {
    // Keykeeper: a customer whose payer is being deleted, or was: whatever
    // they paid for since is canceled, never looked at as a plan, even while
    // the rest of the deletion is still under way.
    let gone = matches!(
        BillingCheckout::of(billing.name, customer, conn).await,
        Ok(Some(ref note)) if note.payer_gone_at.is_some()
    );
    match BillingCustomer::whose(billing.name, customer, conn).await {
        Ok(Some(whose)) if !gone => look_held(billing, &whose, customer, conn).await,
        Ok(_) => {
            // Keykeeper: a customer whose payer was deleted: whatever they
            // paid for since is canceled.
            if let Ok(Some(gone)) = BillingCheckout::of(billing.name, customer, conn).await
                && gone.payer_gone_at.is_some()
            {
                let now = Utc::now().naive_utc();
                match settle_gone_payer(billing, &gone, now, conn).await {
                    Ok(canceled) => info!(
                        "A payment came for customer {customer}, whose payer was deleted, so {canceled} subscription(s) were canceled."
                    ),
                    Err(Unreachable) => warn!(
                        "A payment came for customer {customer}, whose payer was deleted, and couldn't be canceled yet. The billing job asks again."
                    ),
                }
            }
            info!(
                "A webhook from the payment provider was about a customer whose payer is gone, or one this server doesn't know, and was dropped."
            );
            if let Err(e) = BillingEvent::answered(billing.name, customer, Utc::now().naive_utc(), conn).await {
                warn!("Couldn't drop the webhooks about a customer this server doesn't know: {e:#?}");
            }
            Looked::Answered
        }
        Err(e) => {
            warn!("Couldn't find whose plan a webhook was about, so it'll be looked at again: {e:#?}");
            Looked::Failed
        }
    }
}

/// How long a provider may go without answering about a plan before the
/// operator is told.
const TELL_THE_OPERATOR_AFTER: TimeDelta = TimeDelta::days(1);

/// How long a webhook's id is kept: longer than a provider resends one.
const KEEP_EVENTS_FOR: TimeDelta = TimeDelta::days(35);

/// Whether the provider is asked again about a plan it set, last answered at
/// `checked_at` and good through `until`, at `now`: once its last answer is a
/// day old, and once `until` has passed since that answer.
pub fn due_a_look(checked_at: Option<NaiveDateTime>, until: Option<NaiveDateTime>, now: NaiveDateTime) -> bool {
    let Some(checked_at) = checked_at else {
        return true;
    };
    checked_at <= now - TimeDelta::days(1) || until.is_some_and(|until| until < now && checked_at <= until)
}

/// The billing job (BILLING_LOOK_SCHEDULE): asks the provider again about
/// each plan it set that's due a look (`due_a_look`) and about each customer
/// a webhook asked about whose look got no answer, and clears webhooks' ids
/// after 35 days. A plan whose provider hasn't answered for a day is the
/// operator's to know about: one error in the log for each run, with how
/// many, while the plans' `checkedAt` on the admin page says since when.
pub async fn look_again_job(pool: DbPool) {
    let Some(billing) = billing() else {
        return;
    };
    let Ok(conn) = pool.get().await else {
        error!("Failed to get DB connection while asking the payment provider again");
        return;
    };
    let now = Utc::now().naive_utc();
    if let Err(e) = BillingEvent::clear_before(now - KEEP_EVENTS_FOR, &conn).await {
        warn!("Couldn't clear old webhooks' ids: {e:#?}");
    }
    reconcile_pages(billing, now, &conn).await;

    // Each customer once, with whose plan it pays for and since when the
    // provider's word about it has been owed.
    let mut asking: BTreeMap<String, (PlanOwner, NaiveDateTime)> = BTreeMap::new();
    match plans_a_provider_set(billing.name, &conn).await {
        Ok(plans) => {
            for (whose, customer, checked_at, until) in plans {
                if due_a_look(checked_at, until, now) {
                    asking.insert(customer, (whose, checked_at.unwrap_or(now)));
                }
            }
        }
        Err(e) => error!("Couldn't load the plans to ask the payment provider about: {e:#?}"),
    }
    match BillingEvent::pending(billing.name, &conn).await {
        Ok(pending) => {
            for (customer, since) in pending {
                match BillingCustomer::whose(billing.name, &customer, &conn).await {
                    Ok(Some(whose)) => {
                        let entry = asking.entry(customer).or_insert((whose, since));
                        entry.1 = entry.1.min(since);
                    }
                    Ok(None) => {
                        look_at_customer(billing, &customer, &conn).await;
                    }
                    Err(e) => warn!("Couldn't find whose plan a webhook was about: {e:#?}"),
                }
            }
        }
        Err(e) => error!("Couldn't load the webhooks still owed a look: {e:#?}"),
    }

    let mut unanswered_for_a_day = 0_usize;
    for (customer, (whose, since)) in asking {
        if look_unless_answered_since(billing, &whose, &customer, now, &conn).await == Looked::Failed
            && since <= now - TELL_THE_OPERATOR_AFTER
        {
            unanswered_for_a_day += 1;
        }
    }
    if unanswered_for_a_day > 0 {
        error!(
            "The payment provider `{}` hasn't answered about {unanswered_for_a_day} plan(s) for more than a day. Their last answers stand, and the server keeps asking (BILLING_LOOK_SCHEDULE). Each plan's checkedAt on the admin page says when it last answered.",
            billing.name
        );
    }
}

/// When each plan was last looked at because someone asked, so it's at most
/// once a minute for each.
static ASKED: LazyLock<Mutex<HashMap<PlanOwner, Instant>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

const ASK_AT_MOST_EVERY: Duration = Duration::from_secs(60);

/// Whether someone who manages `whose` plan may have it looked at now: at
/// most once a minute for each plan.
pub fn may_look_now(whose: &PlanOwner) -> bool {
    let now = Instant::now();
    let mut asked = ASKED.lock().unwrap_or_else(PoisonError::into_inner);
    asked.retain(|_, at| now.duration_since(*at) < ASK_AT_MOST_EVERY);
    if asked.contains_key(whose) {
        return false;
    }
    asked.insert(whose.clone(), now);
    true
}

/// What a person reads when the provider can't be reached for a page.
pub const PROVIDER_UNREACHABLE: &str = "The payment provider can't be reached right now. Try again in a few minutes.";

/// What a person reads when they ask to pay for a plan the provider can't
/// take: with Stripe, a pool's card on file and Business, while billing by
/// the day is off (BILLING_INVOICE_SCHEDULE blank).
pub fn not_yet(plan: PlanName) -> &'static str {
    match plan {
        PlanName::Msp => "An MSP's plan can't be paid for online yet.",
        PlanName::Business => "Business can't be paid for online yet.",
        PlanName::Premium | PlanName::Families => "This plan can't be paid for online yet.",
    }
}

/// How long a page to pay is taken to stay open where the provider doesn't
/// say: Stripe's Checkout Sessions last a day.
const PAGE_OPEN_FOR: TimeDelta = TimeDelta::hours(24);

/// How old a page has to be before the billing job asks about it, a webhook
/// having had its chance, and how often it asks after.
const PAGE_LOOK_AFTER: TimeDelta = TimeDelta::minutes(10);
const PAGE_LOOK_EVERY: TimeDelta = TimeDelta::hours(1);

/// How long after its page expires a payment made on it can still turn up:
/// the billing job looks for one this long.
const PAGE_LATE_BY: TimeDelta = TimeDelta::days(2);

/// How long a first page's key is asked with again: within the day a
/// provider honors an idempotency key (Stripe's is 24 hours).
const FIRST_PAGE_KEY_FOR: TimeDelta = TimeDelta::hours(23);

/// How long a deletion keeps pages from opening for what it deletes: past
/// it, the deletion is done, or it stopped partway and its owner may pay.
const DELETION_HOLDS_FOR: TimeDelta = TimeDelta::days(1);

/// A page to pay for `plan` (call 1), for `whose` plan. The provider's
/// customer for it is recorded the first time, and the same one is used
/// after, so a payment's webhooks are about someone the server knows.
///
/// One payer, one page at a time (DESIGN.md, "One page to pay at a time"),
/// all of it with `ONE_AT_A_TIME` held, so two clicks, two tabs, or two
/// owners can't open two:
///
/// - the provider is asked first, and an answer that can't be had stops here
///   rather than risk a second subscription;
/// - someone it already bills for a plan in effect gets the page to manage
///   it instead, whatever the button they pressed said;
/// - a page still open for the same plan is the page; one for another plan is
///   closed first;
/// - a new page is written down before the provider is asked, with an
///   idempotency key, so an answer lost on the way back gets the same page,
///   which is handed out only once the provider says it's still open.
///
/// Keykeeper: whoever asked is asked again (`may_still_pay`) with the lock
/// still held, once the provider has answered: someone who may no longer pay
/// (an owner removed meanwhile, a pool now covering it) gets "not found"
/// whatever came of it, and a page made by this request for them is closed
/// before anyone else's request is served. A page someone else made, or one
/// asked for before, is theirs, and stays, with its hold.
pub async fn pay_page(
    billing: &Billing,
    whose: &PlanOwner,
    plan: PlanName,
    back: &str,
    asker: &UserId,
    conn: &DbConn,
) -> ApiResult<String> {
    let _one = ONE_AT_A_TIME.lock().await;
    let made = pay_page_held(billing, whose, plan, back, asker, conn).await;
    if !may_pay(asker, whose, conn).await {
        if let Ok(PaidPage {
            attempt: Some(attempt),
            made_here: true,
            ..
        }) = &made
        {
            retire_held(billing, whose, attempt, conn).await;
        }
        err_code!("Plan not found", rocket::http::Status::NotFound.code)
    }
    made.map(|page| page.url)
}

/// Keykeeper: the page to manage `whose` plan (`manage_page`), for `asker`,
/// asked again once the provider has answered, with `ONE_AT_A_TIME` held:
/// "not found" for someone who may no longer, whatever came of it.
pub async fn manage_page_for(
    billing: &Billing,
    whose: &PlanOwner,
    back: &str,
    asker: &UserId,
    conn: &DbConn,
) -> ApiResult<Option<String>> {
    let _one = ONE_AT_A_TIME.lock().await;
    let page = manage_page(billing, whose, back, conn).await;
    if !may_pay(asker, whose, conn).await {
        err_code!("Plan not found", rocket::http::Status::NotFound.code)
    }
    page
}

/// Keykeeper: whether `asker` may pay for and manage `whose` plan: they manage
/// it, a provider is set, and the plan says they can pay (`PlanNow::can_pay`,
/// which the sync's `canPay` is too). Anything that can't be read is a no.
pub async fn may_pay(asker: &UserId, whose: &PlanOwner, conn: &DbConn) -> bool {
    if !may_manage_plan(asker, whose, conn).await.unwrap_or(false) {
        return false;
    }
    let plan: ApiResult<PlanNow> = plan_at(whose, Some(asker), Utc::now().naive_utc(), conn).await;
    plan.is_ok_and(|plan| billing().is_some() && plan.can_pay(&Terms::from_config()))
}

/// `pay_page`, with `ONE_AT_A_TIME` held. Answers the page, with the key it
/// was asked for with (none for the page to manage what they have), and
/// whether this request made it.
async fn pay_page_held(
    billing: &Billing,
    whose: &PlanOwner,
    plan: PlanName,
    back: &str,
    asker: &UserId,
    conn: &DbConn,
) -> ApiResult<PaidPage> {
    // Keykeeper: whoever asked may still pay once their turn came, or nothing
    // is done for them; and again below, once the provider has been read,
    // before this request changes any page or hold.
    if !may_pay(asker, whose, conn).await {
        err_code!("Plan not found", rocket::http::Status::NotFound.code)
    }
    // Keykeeper: nothing opens for an account or an organization that's being
    // deleted (`cancel_at_provider`).
    if BillingDeletion::marked(whose, conn).await? {
        err_code!("Plan not found", rocket::http::Status::NotFound.code)
    }
    let known = BillingCustomer::of(billing.name, whose, conn).await?;
    let now = Utc::now().naive_utc();
    let manage = async || -> ApiResult<PaidPage> {
        Ok(PaidPage {
            url: manage_or_unreachable(billing, whose, back, conn).await?,
            attempt: None,
            made_here: false,
        })
    };
    // The page open for them, and where it stands at the provider.
    let mut open: Option<(BillingCheckout, Option<PageState>)> = None;
    if let Some(customer) = &known {
        // Keykeeper: whatever can still charge them (past due, after our own
        // grace, included) is theirs to manage; a second subscription is
        // possible only once nothing can (decided by the owner, December 21,
        // 2026). Whether the plan gives anything now doesn't decide this. The
        // read is the latest: a completed page read again when settled.
        let Some(read) = look_held_answer(billing, whose, customer, conn).await else {
            err!(PROVIDER_UNREACHABLE)
        };
        if read.collectible {
            info!(
                "The provider can still charge for the plan of {whose}, so asking to pay again gets the page to manage it."
            );
            return manage().await;
        }
        // Keykeeper: the page open for them, as the provider says it stands
        // now. One completed since the read above is decided by asking again
        // (`after_payment`), never by that read; one expired is done with.
        if let Some(page) =
            BillingCheckout::of(billing.name, customer, conn).await?.filter(|page| page.payer_gone_at.is_none())
        {
            let state = match &page.session {
                Some(session) => {
                    let Ok(state) = billing.provider().page_state(session).await else {
                        err!(PROVIDER_UNREACHABLE)
                    };
                    Some(state)
                }
                None => None,
            };
            match state {
                Some(PageState::Complete(bought)) => {
                    if let Some(url) = after_payment(billing, whose, customer, &page, &bought, back, conn).await? {
                        return Ok(PaidPage {
                            url,
                            attempt: None,
                            made_here: false,
                        });
                    }
                }
                Some(PageState::Expired) => {
                    close_page(billing, whose, &page, conn).await?;
                }
                // Asked for, its answer never came, and too long ago for
                // anything to be paid on it.
                None if page.url.is_none() && now > page.expires_at + PAGE_LATE_BY => {
                    BillingCheckout::close_attempt(billing.name, customer, &page.attempt, conn).await?;
                }
                state => open = Some((page, state)),
            }
        }
    }
    if !may_pay(asker, whose, conn).await {
        err_code!("Plan not found", rocket::http::Status::NotFound.code)
    }
    // Someone who pays already gets the page to manage it, whatever they
    // asked for; a plan the provider doesn't take yet is refused here.
    if !billing.provider().takes(plan) {
        err!(not_yet(plan))
    }
    // Keykeeper: the organization a page for Families is for, which is held
    // to a family's limit while its payment is unresolved.
    let families = match whose {
        PlanOwner::Organization(org) if plan == PlanName::Families => Some(org.clone()),
        _ => None,
    };
    // A key reused from an earlier asking, whose page is handed out only once
    // the provider says it's still open.
    let mut reused = None;
    if let (Some(customer), Some((open, state))) = (&known, open) {
        match (&open.url, &state) {
            // The same plan's page, which the provider says can still take its
            // payment: the page.
            (Some(url), Some(PageState::Open)) if open.plan == plan.as_str() => {
                return Ok(PaidPage {
                    url: url.clone(),
                    attempt: Some(open.attempt.clone()),
                    made_here: false,
                });
            }
            (Some(url), None) if open.plan == plan.as_str() && now < open.expires_at => {
                return Ok(PaidPage {
                    url: url.clone(),
                    attempt: Some(open.attempt.clone()),
                    made_here: false,
                });
            }
            // Asked for before, and the answer never came: the same key.
            (None, None) if open.plan == plan.as_str() => reused = Some(open.attempt.clone()),
            // Another plan's page: closed first, never just forgotten. One
            // whose answer never came is asked for again with its own key,
            // which gets the same page, to close it; one the provider turns
            // down made nothing, and is done with. Writing the new page below
            // ends the old one, with any hold for it.
            _ => {
                let mut turned_down = false;
                let session = match &open.session {
                    Some(session) => Some(session.clone()),
                    None => match PlanName::parse(&open.plan) {
                        Some(old) => {
                            match billing.provider().pay_page(whose, old, Some(customer), back, &open.attempt).await {
                                Ok(page) => page.session,
                                Err(NotMade::Refused) => {
                                    BillingCheckout::close_attempt(billing.name, customer, &open.attempt, conn).await?;
                                    turned_down = true;
                                    None
                                }
                                Err(NotMade::Unreachable) => err!(PROVIDER_UNREACHABLE),
                            }
                        }
                        None => None,
                    },
                };
                match session {
                    Some(session) => {
                        // Expired, or paid meanwhile: the provider's word after
                        // asking it to close the page says which.
                        let _ = billing.provider().expire_page(&session).await;
                        match billing.provider().page_state(&session).await {
                            Ok(PageState::Expired) => {}
                            Ok(PageState::Complete(bought)) => {
                                if let Some(url) =
                                    after_payment(billing, whose, customer, &open, &bought, back, conn).await?
                                {
                                    return Ok(PaidPage {
                                        url,
                                        attempt: None,
                                        made_here: false,
                                    });
                                }
                            }
                            Ok(PageState::Open) | Err(Unreachable) => err!(PROVIDER_UNREACHABLE),
                        }
                    }
                    None if turned_down => {}
                    None => err!(PROVIDER_UNREACHABLE),
                }
            }
        }
    }
    // Keykeeper: a page made for a key used before is checked with the
    // provider before it's handed out: one expired meanwhile is done with,
    // with its hold, and a new page is asked for once.
    let mut fresh_only = false;
    loop {
        let (attempt, recovered) = if let Some(customer) = &known {
            // A first page whose customer was made but whose page was never
            // written down: the same key, so the same page.
            let (attempt, recovered) = match reused.take() {
                Some(attempt) => (attempt, true),
                None if fresh_only => (crate::util::get_uuid(), false),
                None => {
                    match FirstPage::fresh(billing.name, whose, plan.as_str(), now, FIRST_PAGE_KEY_FOR, conn).await? {
                        Some(attempt) => (attempt, true),
                        None => (crate::util::get_uuid(), false),
                    }
                }
            };
            hold_families(families.as_ref(), &attempt, conn).await?;
            let asking = BillingCheckout {
                provider: billing.name.to_owned(),
                customer: customer.clone(),
                plan: plan.as_str().to_owned(),
                attempt: attempt.clone(),
                session: None,
                url: None,
                created_at: now,
                expires_at: now + PAGE_OPEN_FOR,
                payer_gone_at: None,
                looked_at: None,
            };
            BillingCheckout::write(asking, conn).await?;
            (attempt, recovered)
        } else {
            // Keykeeper: no customer yet: the key is the owner's, written down
            // before the provider is asked, so a first answer lost on the way
            // back gets the same customer and the same page.
            let (attempt, recovered) =
                FirstPage::attempt(billing.name, whose, plan.as_str(), now, FIRST_PAGE_KEY_FOR, conn).await?;
            hold_families(families.as_ref(), &attempt, conn).await?;
            (attempt, recovered)
        };
        // Done with an attempt that made nothing usable, and its hold.
        let retire = async |attempt: &str| -> ApiResult<()> {
            if let Some(customer) = &known {
                BillingCheckout::close_attempt(billing.name, customer, attempt, conn).await?;
            }
            FirstPage::retire(billing.name, whose, attempt, conn).await
        };
        let reply = billing.provider().pay_page(whose, plan, known.as_deref(), back, &attempt).await;
        let usable = reply.as_ref().is_ok_and(|page| {
            plain_id(&page.customer) && web_page(&page.url) && page.session.as_deref().is_none_or(plain_id)
        });
        let page = match reply {
            Ok(page) if usable => page,
            Ok(_) => {
                error!("The payment provider's page to pay for the plan of {whose} couldn't be used.");
                err!(PROVIDER_UNREACHABLE)
            }
            Err(NotMade::Unreachable) => err!(PROVIDER_UNREACHABLE),
            // Keykeeper: the provider said no and made nothing: the attempt is
            // done with, and so is its hold on a family's places, at once. A
            // lost answer keeps both, to be asked for again with the same key.
            Err(NotMade::Refused) => {
                warn!("The payment provider turned down a page to pay for the plan of {whose}.");
                retire(&attempt).await?;
                err!(PAGE_REFUSED)
            }
        };
        if known.as_ref().is_some_and(|known| *known != page.customer) {
            error!("The payment provider answered another customer for the plan of {whose}, so its page wasn't used.");
            err!(PROVIDER_UNREACHABLE)
        }
        let mut under_way = false;
        if recovered && let Some(session) = &page.session {
            match billing.provider().page_state(session).await {
                Ok(PageState::Open) => {}
                Ok(PageState::Expired) if !fresh_only => {
                    retire(&attempt).await?;
                    fresh_only = true;
                    continue;
                }
                // Completed: written down below for the billing job to settle,
                // never handed out again.
                Ok(PageState::Complete(_)) => under_way = true,
                Ok(PageState::Expired) | Err(Unreachable) => err!(PROVIDER_UNREACHABLE),
            }
        }
        let opened = BillingCheckout {
            provider: billing.name.to_owned(),
            customer: page.customer.clone(),
            plan: plan.as_str().to_owned(),
            attempt: attempt.clone(),
            session: page.session.clone(),
            url: Some(page.url.clone()),
            created_at: now,
            expires_at: page.expires_at.filter(|at| *at > now).unwrap_or(now + PAGE_OPEN_FOR),
            payer_gone_at: None,
            looked_at: None,
        };
        // Keykeeper: written only while its asking and, for Families, its hold
        // are still there, so a page is never handed out without its hold.
        let recorded = if known.is_some() {
            BillingCheckout::write_opened(opened, families.clone(), conn).await?
        } else {
            BillingCustomer::record_with_page(whose, now, opened, families.clone(), conn).await?
        };
        if !recorded {
            error!(
                "The page to pay for the plan of {whose} came back after its asking or its hold was gone, so it wasn't used."
            );
            err!(PROVIDER_UNREACHABLE)
        }
        if under_way {
            err!(PAYMENT_UNDER_WAY)
        }
        return Ok(PaidPage {
            url: page.url,
            attempt: Some(attempt),
            made_here: !recovered,
        });
    }
}

/// Keykeeper: `pay_page_held`'s answer: the page, the key a page to pay was
/// asked for with (none for the page to manage what they have), and whether
/// this request made it (not one open already, nor one asked for before),
/// which alone is closed if it mustn't be handed out after all
/// (`retire_held`).
struct PaidPage {
    url: String,
    attempt: Option<String>,
    made_here: bool,
}

/// Keykeeper: what someone with more people than Families covers reads when
/// they ask to pay for it (decided by the owner, December 21, 2026).
pub const TOO_MANY_FOR_FAMILIES: &str = "Families is for up to six people: remove someone first, or stay on Business.";

/// Keykeeper: holds `org` to a family's limit for the page to pay for
/// Families asked for with `attempt`, counted under the lock every way in
/// takes: refused while it has more people than that (holds included).
/// Nothing for any other page.
async fn hold_families(org: Option<&OrganizationId>, attempt: &str, conn: &DbConn) -> ApiResult<()> {
    let Some(org) = org else {
        return Ok(());
    };
    if Membership::reserve_families(org, CONFIG.plan_families_people(), attempt, conn).await? != FamilyWithin::Saved {
        err!(TOO_MANY_FOR_FAMILIES)
    }
    Ok(())
}

/// Keykeeper: closes the page to pay that's open for `whose` plan, made for
/// someone who may no longer pay for it by the time it was made (DESIGN.md,
/// "One page to pay at a time"), with `ONE_AT_A_TIME` held. When the provider
/// can't be reached, the page is left to expire. Only the page asked for
/// with `attempt`.
async fn retire_held(billing: &Billing, whose: &PlanOwner, attempt: &str, conn: &DbConn) {
    let Ok(Some(customer)) = BillingCustomer::of(billing.name, whose, conn).await else {
        return;
    };
    let Ok(Some(open)) = BillingCheckout::of(billing.name, &customer, conn).await else {
        return;
    };
    if open.payer_gone_at.is_some() || open.attempt != attempt {
        return;
    }
    let Some(session) = &open.session else {
        // Its answer never came: it stays until it can't be paid any more.
        return;
    };
    // Keykeeper: done with only once the provider says it's expired; one paid
    // meanwhile stays for the billing job, which waits for its payment to show.
    let _ = billing.provider().expire_page(session).await;
    if billing.provider().page_state(session).await != Ok(PageState::Expired) {
        warn!("A page to pay for the plan of {whose} couldn't be closed, and expires on its own.");
        return;
    }
    if let Err(e) = BillingCheckout::close_attempt(billing.name, &customer, &open.attempt, conn).await {
        warn!("A closed page to pay for the plan of {whose} couldn't be noted: {e:#?}");
    }
}

/// A page to manage `whose` plan (call 2): its card, past invoices, and
/// canceling. None when nothing has been paid for it at this provider.
pub async fn manage_page(billing: &Billing, whose: &PlanOwner, back: &str, conn: &DbConn) -> ApiResult<Option<String>> {
    let Some(customer) = BillingCustomer::of(billing.name, whose, conn).await? else {
        return Ok(None);
    };
    match billing.provider().manage_page(&customer, back).await {
        Ok(url) if web_page(&url) => Ok(Some(url)),
        Ok(_) => {
            error!("The payment provider's page to manage the plan of {whose} couldn't be used.");
            err!(PROVIDER_UNREACHABLE)
        }
        Err(Unreachable) => err!(PROVIDER_UNREACHABLE),
    }
}

/// Before an account or an organization is deleted: asks the provider to
/// cancel at once whatever it bills `whose` customer for, so nobody is
/// charged for something that's gone. Whoever has a customer at the provider
/// is asked about, whatever their plan says now, since the server's record of
/// who is a customer is what says who could be billed.
///
/// A provider that can't be reached never stops the deletion: the operator
/// is told in the log, with the provider's id for the customer, the deletion
/// goes ahead, and the billing job asks again from the note left. Only the
/// server's own notes failing to be written stops it, with nothing deleted.
/// Where PLANS_ENFORCED or BILLING_PROVIDER is off, it does nothing and reads
/// nothing.
pub async fn cancel_at_provider(whose: &PlanOwner, conn: &DbConn) -> ApiResult<()> {
    let Some(billing) = billing() else {
        return Ok(());
    };
    // Keykeeper: no page is opened for them while this runs, nor after, until
    // they're gone: noted first, under the same lock as every page, with the
    // note that whatever their customer pays for from now on is canceled
    // (keeping the page that's open), all in one transaction, before anything
    // of them is removed. If that can't be written, nothing is deleted: the
    // deletion is refused, to be tried again. A provider that can't be
    // reached never stops it: the billing job asks again.
    let _one = ONE_AT_A_TIME.lock().await;
    let now = Utc::now().naive_utc();
    let Some(gone) = BillingDeletion::begin(billing.name, whose, now, conn).await? else {
        return Ok(());
    };
    let customer = gone.customer.clone();
    match settle_gone_payer(billing, &gone, now, conn).await {
        Ok(0) => {}
        Ok(canceled) => info!(
            "{whose} is being deleted, so the payment provider `{}` canceled {canceled} subscription(s) of its customer {customer}.",
            billing.name
        ),
        Err(Unreachable) => error!(
            "{whose} is being deleted, and the payment provider `{}` couldn't be asked to cancel what its customer {customer} pays for. The deletion goes ahead, and the billing job asks again.",
            billing.name
        ),
    }
    Ok(())
}

/// Keykeeper: for a customer whose payer was deleted, closes the page that
/// was open for them and cancels whatever the provider bills them for. Once
/// that's done and nothing on the page can be paid any more, the note goes:
/// at once for a page the provider says expired, or when there was no page
/// at all; otherwise (a page paid, one the provider can't be asked about,
/// or one whose answer never came) two days after it would have expired, so
/// a payment that shows up late is still canceled. Answers how many
/// subscriptions it canceled.
async fn settle_gone_payer(
    billing: &Billing,
    gone: &BillingCheckout,
    now: NaiveDateTime,
    conn: &DbConn,
) -> Result<usize, Unreachable> {
    let closed = match &gone.session {
        Some(session) => {
            if now < gone.expires_at {
                let _ = billing.provider().expire_page(session).await;
            }
            billing.provider().page_state(session).await == Ok(PageState::Expired)
        }
        // The note written when no page was open: nothing to close.
        None => gone.url.is_none() && gone.expires_at <= gone.created_at,
    };
    let canceled = billing.provider().cancel(&gone.customer).await?;
    if (closed || now > gone.expires_at + PAGE_LATE_BY)
        && let Err(e) = BillingCheckout::close_attempt(billing.name, &gone.customer, &gone.attempt, conn).await
    {
        warn!("The note to cancel what customer {} pays for couldn't be cleared: {e:#?}", gone.customer);
    }
    Ok(canceled)
}

/// Keykeeper: the billing job's part for pages to pay (DESIGN.md, "One page
/// to pay at a time"): a page whose payer was deleted is closed and what it
/// bought canceled; a page still open, or paid without its webhook, is
/// looked at until the provider says it's paid or it's long expired. A
/// first payment whose webhook was lost is found this way.
async fn reconcile_pages(billing: &Billing, now: NaiveDateTime, conn: &DbConn) {
    let pages = match BillingCheckout::all(billing.name, conn).await {
        Ok(pages) => pages,
        Err(e) => {
            error!("Couldn't load the open pages to pay: {e:#?}");
            return;
        }
    };
    for listed in pages {
        if !page_due(&listed, now) {
            continue;
        }
        let _one = ONE_AT_A_TIME.lock().await;
        // Keykeeper: read again with the lock held: a deletion, a new page, or
        // another run may have changed it since the list was read, and only
        // the page as it is now is acted on, by its own key.
        let page = match BillingCheckout::of(billing.name, &listed.customer, conn).await {
            Ok(Some(page))
                if page_due(&page, now) && (page.attempt == listed.attempt || page.payer_gone_at.is_some()) =>
            {
                page
            }
            Ok(_) => continue,
            Err(e) => {
                warn!("Couldn't read an open page to pay again: {e:#?}");
                continue;
            }
        };
        if let Err(e) = BillingCheckout::looked(billing.name, &page.customer, &page.attempt, now, conn).await {
            warn!("A look at an open page to pay couldn't be noted: {e:#?}");
        }
        if page.payer_gone_at.is_some() {
            if settle_gone_payer(billing, &page, now, conn).await.is_err() {
                warn!("What customer {} pays for, whose payer was deleted, couldn't be canceled yet.", page.customer);
            }
            continue;
        }
        let whose = match BillingCustomer::whose(billing.name, &page.customer, conn).await {
            Ok(Some(whose)) => whose,
            Ok(None) => {
                // Its payer is gone without the note (deleted by hand):
                // whatever it bought is canceled, as for a noted deletion.
                if settle_gone_payer(billing, &page, now, conn).await.is_err() {
                    warn!("What customer {} pays for, whose payer is gone, couldn't be canceled yet.", page.customer);
                }
                continue;
            }
            Err(e) => {
                warn!("Couldn't find whose an open page to pay is: {e:#?}");
                continue;
            }
        };
        // A look settles a page once something can charge them. Otherwise
        // the page is done with once the provider says it can't take a
        // payment (expired, or paid and over since), or, for one whose answer
        // never came, two days after it would have expired; and a hold on a
        // family's places for it ends then, at once.
        let Some(read) = look_held_answer(billing, &whose, &page.customer, conn).await else {
            continue;
        };
        if read.collectible {
            continue;
        }
        // Keykeeper: a page completed is done with only once what it bought
        // shows in an answer asked for after it was seen completed (in effect,
        // over since, never paid for good, or a card gone). Until then it
        // stays, with its hold on a family's places, and is asked about again,
        // however long the provider takes.
        let done = match &page.session {
            Some(session) => match billing.provider().page_state(session).await {
                Ok(PageState::Expired) => true,
                Ok(PageState::Complete(bought)) => match fetch_standing(billing, &whose, &page.customer, conn).await {
                    Some(again) => settled(&page, &bought, &again, now) != Payment::NotYet,
                    None => false,
                },
                Ok(PageState::Open) | Err(Unreachable) => false,
            },
            None => now > page.expires_at + PAGE_LATE_BY,
        };
        if done && let Err(e) = close_page(billing, &whose, &page, conn).await {
            warn!("A page to pay that's done with couldn't be cleared: {e:#?}");
        }
    }
    // Keykeeper: a hold on a family's places for a payment whose page was
    // never written down (the provider's answer never came, and nobody asked
    // again) ends once that page can no longer be paid.
    if let Err(e) = Membership::release_orphan_families(now - PAGE_OPEN_FOR - PAGE_LATE_BY, conn).await {
        warn!("Old holds on families' places couldn't be ended: {e:#?}");
    }
    // Keykeeper: deletions done (or stopped) a day ago, and first pages' keys
    // the provider no longer honors, are forgotten: the keys with the lock
    // held, so never one a request is asking with right now.
    if let Err(e) = BillingDeletion::forget_before(now - DELETION_HOLDS_FOR, conn).await {
        warn!("Old deletions couldn't be forgotten: {e:#?}");
    }
    forget_first_pages(now, conn).await;
}

/// Keykeeper: forgets the first pages' keys older than the provider honors
/// (`FIRST_PAGE_KEY_FOR`), with their holds, with `ONE_AT_A_TIME` held: a
/// request asking with one of them right now finishes first, and writes its
/// page (retiring the key) or loses it before this runs.
pub(crate) async fn forget_first_pages(now: NaiveDateTime, conn: &DbConn) {
    let _one = ONE_AT_A_TIME.lock().await;
    if let Err(e) = FirstPage::forget_before(now - FIRST_PAGE_KEY_FOR, conn).await {
        warn!("Old first pages' keys couldn't be forgotten: {e:#?}");
    }
}

/// For tests: what a request asking the provider for a page holds meanwhile.
#[cfg(test)]
pub(crate) async fn hold_one_at_a_time() -> tokio::sync::MutexGuard<'static, ()> {
    ONE_AT_A_TIME.lock().await
}

/// Whether the billing job asks about `page` at `now`: a payer's deletion
/// at once, and any other page once it's ten minutes old; then once an hour.
fn page_due(page: &BillingCheckout, now: NaiveDateTime) -> bool {
    page.looked_at.is_none_or(|looked| looked <= now - PAGE_LOOK_EVERY)
        && (page.payer_gone_at.is_some() || page.created_at <= now - PAGE_LOOK_AFTER)
}

/// A page a person's browser can open.
fn web_page(url: &str) -> bool {
    url::Url::parse(url).is_ok_and(|url| matches!(url.scheme(), "https" | "http") && url.host().is_some())
}

/// Where the provider sends someone after its page: the web vault's Plan
/// page for that plan, a person's in their settings, an organization's in its
/// admin console, and a pool's in the MSP console.
pub fn back_to_plan(whose: &PlanOwner) -> String {
    let domain = CONFIG.domain();
    match whose {
        PlanOwner::User(_) => format!("{domain}/#/settings/plan"),
        PlanOwner::Organization(id) => format!("{domain}/#/organizations/{id}/plan"),
        PlanOwner::Msp(_) => format!("{domain}/#/msp"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::models::{PlanNow, Terms, not_enforced_json};

    fn env<'a>(values: &'a [(&'static str, &'static str)]) -> impl Fn(&'static str) -> Option<String> + 'a {
        move |name| values.iter().find(|(n, _)| *n == name).map(|(_, v)| (*v).to_owned())
    }

    const SECRETS: [(&str, &str); 2] =
        [("BILLING_API_KEY", "sk_test_standin"), ("BILLING_WEBHOOK_SECRET", "whsec_standin")];

    /// Stripe's settings, every value made up.
    const STRIPE: [(&str, &str); 4] = [
        ("BILLING_API_KEY", "rk_test_made_up"),
        ("BILLING_WEBHOOK_SECRET", "whsec_made_up"),
        ("BILLING_PRICE_PREMIUM", "price_premium_made_up"),
        ("BILLING_PRICE_FAMILIES", "price_families_made_up"),
    ];

    /// Stripe's settings with one changed, or without it when `value` is None.
    fn stripe_with(name: &'static str, value: Option<&'static str>) -> Vec<(&'static str, &'static str)> {
        let mut values: Vec<_> = STRIPE.iter().copied().filter(|(n, _)| *n != name).collect();
        if let Some(value) = value {
            values.push((name, value));
        }
        values
    }

    /// A completed page waits for what it bought to show only so long while
    /// the provider answers: past it, what the provider says then settles it.
    #[test]
    fn a_completed_page_never_waits_forever() {
        let now = chrono::NaiveDate::from_ymd_opt(2027, 3, 1).unwrap().and_hms_opt(12, 0, 0).unwrap();
        let page = |age: TimeDelta| BillingCheckout {
            provider: "standin".to_owned(),
            customer: "cus_1".to_owned(),
            plan: "families".to_owned(),
            attempt: "att_1".to_owned(),
            session: Some("cs_1".to_owned()),
            url: None,
            created_at: now - age,
            expires_at: now - age + PAGE_OPEN_FOR,
            payer_gone_at: None,
            looked_at: None,
        };
        let bought = Bought::Subscription("sub_1".to_owned());
        let nothing = StandingRead::of(None);
        let under_way = StandingRead {
            collectible: true,
            ..StandingRead::of(None)
        };
        let young = page(TimeDelta::days(1));
        let old = page(COMPLETE_SETTLES_WITHIN + TimeDelta::seconds(1));
        assert_eq!(settled(&young, &bought, &nothing, now), Payment::NotYet);
        assert_eq!(settled(&young, &bought, &under_way, now), Payment::NotYet);
        assert_eq!(settled(&old, &bought, &nothing, now), Payment::Done);
        assert_eq!(settled(&old, &bought, &under_way, now), Payment::Shows);
        // Exactly that old: still waiting.
        assert_eq!(settled(&page(COMPLETE_SETTLES_WITHIN), &bought, &nothing, now), Payment::NotYet);
        // Its own first payment named as still under way (a bank debit
        // clearing): it waits for the final answer, however old the page.
        let clearing = StandingRead {
            collectible: true,
            under_way: vec!["sub_1".to_owned()],
            ..StandingRead::of(None)
        };
        assert_eq!(settled(&old, &bought, &clearing, now), Payment::NotYet);
        assert_eq!(settled(&page(TimeDelta::days(30)), &bought, &clearing, now), Payment::NotYet);
        // Another purchase under way says nothing of this one.
        let another = StandingRead {
            collectible: true,
            under_way: vec!["sub_2".to_owned()],
            ..StandingRead::of(None)
        };
        assert_eq!(settled(&old, &bought, &another, now), Payment::Shows);
    }

    #[test]
    fn stripe_starts_only_with_a_restricted_key_its_signing_secret_and_both_prices() {
        let started = |base: &str, values: &[(&'static str, &'static str)]| {
            from_settings(true, "stripe", base, false, &env(values))
        };
        // Stripe's own address, with BILLING_API_BASE empty, in either mode.
        let test = started("", &STRIPE).unwrap().unwrap();
        assert_eq!(test.name, "stripe");
        assert!(!test.provider().live());
        assert_eq!(test.provider().signature_header(), "Stripe-Signature");
        let live = started("", &stripe_with("BILLING_API_KEY", Some("rk_live_made_up"))).unwrap().unwrap();
        assert!(live.provider().live());
        // The stand-in on this machine, with a test key.
        assert!(started("http://127.0.0.1:8128", &STRIPE).unwrap().is_some());
        // Nothing without PLANS_ENFORCED, and nothing is checked.
        assert!(from_settings(false, "stripe", "https://api.example.com", false, &env(&[])).unwrap().is_none());

        let refused = |base: &str, values: Vec<(&'static str, &'static str)>| {
            started(base, &values).err().unwrap_or_else(|| "it was taken".to_owned())
        };
        // A live key is only ever sent to Stripe: never beside BILLING_API_BASE.
        assert!(
            refused("http://127.0.0.1:8128", stripe_with("BILLING_API_KEY", Some("rk_live_made_up"))).contains("live")
        );
        // BILLING_API_BASE is only an address on this machine.
        for base in ["https://api.example.com", "http://localhost:8128", "http://192.0.2.10:8128"] {
            assert!(refused(base, STRIPE.to_vec()).contains("BILLING_API_BASE"), "{base}");
        }
        // The account's full secret key, in either mode, for a restricted one.
        for key in ["sk_live_made_up", "sk_test_made_up"] {
            assert!(refused("", stripe_with("BILLING_API_KEY", Some(key))).contains("restricted key"), "{key}");
        }
        assert!(refused("", stripe_with("BILLING_API_KEY", Some("pk_live_made_up"))).contains("restricted key"));
        // Each setting is needed.
        assert!(refused("", stripe_with("BILLING_API_KEY", None)).contains("BILLING_API_KEY"));
        assert!(refused("", stripe_with("BILLING_WEBHOOK_SECRET", None)).contains("BILLING_WEBHOOK_SECRET"));
        for price in ["BILLING_PRICE_PREMIUM", "BILLING_PRICE_FAMILIES"] {
            assert!(refused("", stripe_with(price, None)).contains(price), "{price}");
            assert!(refused("", stripe_with(price, Some(""))).contains(price), "{price}");
            assert!(refused("", stripe_with(price, Some("prod_made_up"))).contains(price), "{price}");
        }
        // A signing secret that isn't one.
        assert!(refused("", stripe_with("BILLING_WEBHOOK_SECRET", Some("rk_test_made_up"))).contains("whsec_"));
        let mut old = STRIPE.to_vec();
        old.push(("BILLING_WEBHOOK_SECRET_OLD", "not_a_secret"));
        assert!(refused("", old).contains("BILLING_WEBHOOK_SECRET_OLD"));
        // No problem holds a value.
        for values in [
            stripe_with("BILLING_API_KEY", Some("sk_live_made_up")),
            stripe_with("BILLING_API_KEY", Some("rk_live_made_up")),
            stripe_with("BILLING_PRICE_PREMIUM", Some("prod_made_up")),
        ] {
            let problem = refused("http://127.0.0.1:8128", values);
            assert!(!problem.contains("made_up"), "{problem}");
        }
    }

    /// Billing by the day: on where BILLING_INVOICE_SCHEDULE isn't blank, and
    /// then a seat's prices are needed and checked at start, with Stripe or
    /// the stand-in. Off, nothing about them is read.
    #[test]
    fn billing_by_the_day_needs_a_seats_prices_and_then_stripe_takes_a_card() {
        let with_prices = |msp: Option<&'static str>, business: Option<&'static str>| {
            let mut values = STRIPE.to_vec();
            values.extend(msp.map(|value| ("BILLING_SEAT_PRICES_MSP", value)));
            values.extend(business.map(|value| ("BILLING_SEAT_PRICES_BUSINESS", value)));
            values
        };
        let prices = with_prices(Some("1:1.50,500:1.25,2500:1.00"), Some("1:2.00,250:1.75"));
        let on = from_settings(true, "stripe", "", true, &env(&prices)).unwrap().unwrap();
        let by_the_day = on.by_the_day.as_ref().unwrap();
        assert_eq!(by_the_day.msp.price_for(50_000), 125);
        assert_eq!(by_the_day.business.price_for(24_900), 200);
        assert!(on.provider().takes(PlanName::Business) && on.provider().takes(PlanName::Msp));
        // Off: no prices needed, none read, and Business and a pool aren't taken.
        let off = from_settings(true, "stripe", "", false, &env(&prices)).unwrap().unwrap();
        assert!(off.by_the_day.is_none());
        assert!(!off.provider().takes(PlanName::Business) && !off.provider().takes(PlanName::Msp));
        assert!(from_settings(true, "stripe", "", false, &env(&STRIPE)).unwrap().unwrap().by_the_day.is_none());
        // On without both prices, or with one that doesn't read: no start.
        for (values, missing) in [
            (with_prices(None, Some("1:2.00")), "BILLING_SEAT_PRICES_MSP"),
            (with_prices(Some("1:1.50"), None), "BILLING_SEAT_PRICES_BUSINESS"),
            (with_prices(Some("1:1.50"), Some("2:2.00")), "BILLING_SEAT_PRICES_BUSINESS"),
            (with_prices(Some("1.50"), Some("1:2.00")), "BILLING_SEAT_PRICES_MSP"),
        ] {
            let problem = from_settings(true, "stripe", "", true, &env(&values)).err().unwrap();
            assert!(problem.contains(missing), "{problem}");
        }
        // The stand-in needs them too.
        assert!(from_settings(true, "standin", "http://127.0.0.1:1", true, &env(&SECRETS)).is_err());
        // Nothing without PLANS_ENFORCED or a provider.
        assert!(from_settings(false, "stripe", "", true, &env(&[])).unwrap().is_none());
        assert!(from_settings(true, "", "", true, &env(&[])).unwrap().is_none());
    }

    #[test]
    fn both_signing_secrets_while_stripes_is_rolled() {
        let mut two = STRIPE.to_vec();
        two.push(("BILLING_WEBHOOK_SECRET_OLD", "whsec_old_made_up"));
        let billing = from_settings(true, "stripe", "", false, &env(&two)).unwrap().unwrap();
        let Adapter::Stripe(stripe) = billing.provider() else {
            panic!("Stripe")
        };
        assert_eq!(stripe.webhook_secrets(), 2);
    }

    #[test]
    fn what_stripe_doesnt_take_yet_says_so() {
        assert_eq!(not_yet(PlanName::Business), "Business can't be paid for online yet.");
        assert_eq!(not_yet(PlanName::Msp), "An MSP's plan can't be paid for online yet.");
        let billing = from_settings(true, "stripe", "", false, &env(&STRIPE)).unwrap().unwrap();
        for (plan, takes) in
            [(PlanName::Premium, true), (PlanName::Families, true), (PlanName::Business, false), (PlanName::Msp, false)]
        {
            assert_eq!(billing.provider().takes(plan), takes, "{plan:?}");
        }
        // The stand-in takes every plan.
        let standin = from_settings(true, "standin", "http://127.0.0.1:1", false, &env(&SECRETS)).unwrap().unwrap();
        assert!(
            [PlanName::Premium, PlanName::Families, PlanName::Business, PlanName::Msp]
                .into_iter()
                .all(|plan| standin.provider().takes(plan))
        );
    }

    #[test]
    fn the_same_loopback_rule_for_every_provider() {
        for base in ["http://127.0.0.1:8128", "https://127.0.0.1", "http://127.8.9.10:1", "http://[::1]:8128/v1/"] {
            assert!(loopback_url(base).is_some(), "{base}");
        }
        for base in [
            "",
            "http://localhost:8128",
            "http://127.0.0.1.example.com",
            "http://[::ffff:127.0.0.1]:8128",
            "http://10.0.0.5",
            "ftp://127.0.0.1",
            "https://api.stripe.com",
        ] {
            assert!(loopback_url(base).is_none(), "{base}");
        }
    }

    #[test]
    fn the_provider_is_a_second_switch() {
        let secrets = env(&SECRETS);
        let loopback = "http://127.0.0.1:8124";
        // No provider: nothing, whatever else is set.
        assert!(from_settings(true, "", loopback, false, &secrets).unwrap().is_none());
        assert!(from_settings(false, "", loopback, false, &secrets).unwrap().is_none());
        // A provider does nothing without PLANS_ENFORCED, and nothing is checked.
        assert!(from_settings(false, "standin", loopback, false, &secrets).unwrap().is_none());
        assert!(from_settings(false, "standin", "https://api.example.com", false, &env(&[])).unwrap().is_none());
        // With both, there's a provider.
        let billing = from_settings(true, "standin", loopback, false, &secrets).unwrap().unwrap();
        assert_eq!(billing.name, "standin");
        assert!(!billing.provider().live());
    }

    #[test]
    fn a_server_set_up_wrong_doesnt_start() {
        let loopback = "http://127.0.0.1:8124";
        let refused = |provider, base, values: &[(&'static str, &'static str)]| {
            from_settings(true, provider, base, false, &env(values)).err().unwrap_or_else(|| "it was taken".to_owned())
        };
        // A provider this server doesn't have.
        assert!(refused("nonesuch", loopback, &SECRETS).contains("doesn't have"));
        assert!(refused("Standin", loopback, &SECRETS).contains("doesn't have"));
        assert!(refused("Stripe", loopback, &STRIPE).contains("doesn't have"));
        // Each secret is needed, and an empty one is none.
        assert!(refused("standin", loopback, &[SECRETS[1]]).contains("BILLING_API_KEY"));
        assert!(refused("standin", loopback, &[SECRETS[0]]).contains("BILLING_WEBHOOK_SECRET"));
        assert!(refused("standin", loopback, &[("BILLING_API_KEY", ""), SECRETS[1]]).contains("BILLING_API_KEY"));
        // The stand-in talks only to this machine.
        for base in [
            "",
            "https://api.example.com",
            "http://localhost:8124",
            "http://10.0.0.5:8124",
            "http://192.168.1.2",
            "http://[fd00::5]:8124",
            "http://0.0.0.0:8124",
            "ftp://127.0.0.1",
            "not a url",
        ] {
            assert!(refused("standin", base, &SECRETS).contains("BILLING_API_BASE"), "{base}");
        }
        for base in ["http://127.0.0.1:8124", "https://127.0.0.1", "http://127.8.9.10:1", "http://[::1]:8124/v1/"] {
            assert!(from_settings(true, "standin", base, false, &env(&SECRETS)).is_ok(), "{base}");
        }
        // A key that looks like a live one is never sent to the stand-in.
        let live = [("BILLING_API_KEY", "rk_live_123"), SECRETS[1]];
        assert!(refused("standin", loopback, &live).contains("live"));
        // No problem holds a value.
        for values in [&SECRETS[..1], &SECRETS[1..], &live[..]] {
            let problem = refused("standin", "https://api.example.com", values);
            assert!(!problem.contains("sk_test") && !problem.contains("whsec") && !problem.contains("rk_live"));
        }
    }

    #[test]
    fn both_webhook_secrets_while_one_is_replaced() {
        let one = from_settings(true, "standin", "http://127.0.0.1:1", false, &env(&SECRETS)).unwrap().unwrap();
        let Adapter::Standin(standin) = one.provider() else {
            panic!("the stand-in")
        };
        assert_eq!(standin.webhook_secrets(), 1);
        let two = [SECRETS[0], SECRETS[1], ("BILLING_WEBHOOK_SECRET_OLD", "whsec_old")];
        let two = from_settings(true, "standin", "http://127.0.0.1:1", false, &env(&two)).unwrap().unwrap();
        let Adapter::Standin(standin) = two.provider() else {
            panic!("the stand-in")
        };
        assert_eq!(standin.webhook_secrets(), 2);
        // An empty old one is none.
        let empty = [SECRETS[0], SECRETS[1], ("BILLING_WEBHOOK_SECRET_OLD", "")];
        let empty = from_settings(true, "standin", "http://127.0.0.1:1", false, &env(&empty)).unwrap().unwrap();
        let Adapter::Standin(standin) = empty.provider() else {
            panic!("the stand-in")
        };
        assert_eq!(standin.webhook_secrets(), 1);
    }

    fn at(day: u32, hour: u32) -> NaiveDateTime {
        chrono::NaiveDate::from_ymd_opt(2027, 3, day).unwrap().and_hms_opt(hour, 0, 0).unwrap()
    }

    #[test]
    fn when_a_plan_a_provider_set_is_looked_at_again() {
        let now = at(10, 12);
        let second = TimeDelta::seconds(1);
        // Never answered.
        assert!(due_a_look(None, None, now));
        // Once a day.
        assert!(!due_a_look(Some(now - TimeDelta::hours(23)), None, now));
        assert!(!due_a_look(Some(now - TimeDelta::days(1) + second), None, now));
        assert!(due_a_look(Some(now - TimeDelta::days(1)), None, now));
        assert!(due_a_look(Some(now - TimeDelta::days(30)), Some(now + TimeDelta::days(300)), now));
        // When `until` has passed since the last answer, and not before.
        let checked = now - TimeDelta::hours(2);
        assert!(!due_a_look(Some(checked), Some(now), now));
        assert!(due_a_look(Some(checked), Some(now - second), now));
        assert!(due_a_look(Some(checked), Some(checked), now));
        // Answered since it passed: the answer already says what came after.
        assert!(!due_a_look(Some(checked), Some(checked - second), now));
        assert!(!due_a_look(Some(checked), Some(now + TimeDelta::days(30)), now));
    }

    #[test]
    fn the_job_leaves_a_plan_answered_after_it_began() {
        let began = chrono::NaiveDate::from_ymd_opt(2026, 11, 16).unwrap().and_hms_opt(12, 0, 0).unwrap();
        // A webhook's look, or another run's, answered while this run waited.
        assert!(answered_since(Some(began), began));
        assert!(answered_since(Some(began + TimeDelta::seconds(3)), began));
        // Answered before the run began, or never: the run asks.
        assert!(!answered_since(Some(began - TimeDelta::seconds(1)), began));
        assert!(!answered_since(None, began));
    }

    #[test]
    fn someone_may_have_a_plan_looked_at_once_a_minute() {
        let ana = PlanOwner::User("look-once-ana".to_owned().into());
        let acme = PlanOwner::Organization("look-once-acme".to_owned().into());
        assert!(may_look_now(&ana));
        assert!(!may_look_now(&ana));
        // Each plan has its own minute.
        assert!(may_look_now(&acme));
        assert!(!may_look_now(&acme));
        // A minute on, it may again.
        ASKED.lock().unwrap().insert(ana.clone(), Instant::now().checked_sub(ASK_AT_MOST_EVERY).unwrap());
        assert!(may_look_now(&ana));
        assert!(!may_look_now(&ana));
    }

    #[test]
    fn ids_are_short_and_plain() {
        for id in ["cus_123", "evt_1AbC-x", "a", &"x".repeat(255)] {
            assert!(plain_id(id), "{id}");
        }
        for id in ["", "cus 1", "cus/1", "../x", "cus_1\n", "cüs", &"x".repeat(256)] {
            assert!(!plain_id(id), "{id}");
        }
    }

    #[test]
    fn only_web_pages() {
        assert!(web_page("https://pay.example.com/c/1"));
        assert!(web_page("http://127.0.0.1:8124/pay/1"));
        for url in ["javascript:alert(1)", "data:text/html,x", "file:///etc/passwd", "/relative", "https://", ""] {
            assert!(!web_page(url), "{url}");
        }
    }

    /// `keykeeperPlan` as the sync and `GET /api/keykeeper/plan` carry it, on
    /// a server set up each way, for someone who manages the plan or not.
    fn keykeeper_plan(enforced: bool, provider: &str, may_manage: bool, covered: bool) -> serde_json::Value {
        let billing = from_settings(enforced, provider, "http://127.0.0.1:1", false, &env(&SECRETS)).unwrap();
        if !enforced {
            return not_enforced_json();
        }
        let terms = Terms {
            grace_days: 14,
            owners_only_days: 30,
            trial_days: 30,
            // As these tests ask only how a plan reads, never a trial started.
            starts_trials: false,
            premium_storage_gb: 5,
            families_people: 6,
            org_storage_gb_per_person: 1,
            org_storage_min_gb: 5,
            payments: billing.is_some(),
        };
        PlanNow {
            whose: PlanOwner::Organization("acme".to_owned().into()),
            row: None,
            state: None,
            gives: None,
            covered_by: covered.then(|| ("northwind".to_owned().into(), "Northwind IT".to_owned())),
            may_manage,
            through_organization: false,
            shared_items_open: true,
            families_pending_since: None,
        }
        .to_json(&terms)
    }

    #[test]
    fn can_pay_only_where_plans_are_enforced_a_provider_is_set_and_they_manage_the_plan() {
        for enforced in [false, true] {
            for provider in ["", "standin"] {
                for may_manage in [false, true] {
                    let plan = keykeeper_plan(enforced, provider, may_manage, false);
                    let case = format!("enforced {enforced}, provider {provider:?}, manages {may_manage}");
                    if enforced {
                        assert_eq!(plan["canManage"], may_manage, "{case}");
                        assert_eq!(plan["canPay"], may_manage && !provider.is_empty(), "{case}");
                    } else {
                        // Absent, as every plan field is.
                        assert_eq!(plan, not_enforced_json(), "{case}");
                        assert!(plan.get("canPay").is_none(), "{case}");
                    }
                }
            }
        }
        // A client's plan is paid for through its MSP: never here.
        assert_eq!(keykeeper_plan(true, "standin", true, true)["canPay"], false);
    }
}
