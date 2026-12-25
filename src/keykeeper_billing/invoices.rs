// Keykeeper: billing by the day, after each month (DESIGN.md, "Plans and
// billing", "Learning who has paid", in the meta repo), for an MSP's pool and
// for a Business organization with no MSP (decision 8).
//
// - Prices: a seat's price at each pool size where it changes, from the
//   hosted server's environment (`BILLING_SEAT_PRICES_MSP`,
//   `BILLING_SEAT_PRICES_BUSINESS`), never in the code. Which price a month
//   gets is decision 9 (`SeatPrices::price_for`): the month's prorated seats,
//   rounded up to whole seats, pick the tier, and every prorated seat is
//   billed at that tier's price. Monthly prices only: commitments wait until
//   after launch (decision 10).
// - An MSP's own company's free seats (DESIGN.md, "An MSP's own company"):
//   not billed, and a line of their own at zero. They still count toward the
//   pool that picks the tier, so the price is the one the month would have
//   without them, and they never make a bill go up.
// - The month job (BILLING_INVOICE_SCHEDULE): after each month ends, for each
//   plan billed by the day whose card the provider has had, the month's
//   figures from the same readings and the same arithmetic as the seat report
//   (`month_to_invoice` in keykeeper_msp_seats.rs), for the days the plan was
//   in effect, one `plan_invoices` row written first, then the provider asked
//   (call 3), then the row completed with the provider's id. One invoice for
//   each plan and month, ever: a crash or a rerun at any step finds the row,
//   sends what it says, with the same key, and never makes a second.
//
// All of it only where PLANS_ENFORCED and BILLING_PROVIDER are both set and
// BILLING_INVOICE_SCHEDULE isn't blank (`super::by_the_day`).

use chrono::{NaiveDate, NaiveDateTime, Utc};

use super::{InvoiceLine, Provider, Unreachable, plain_id};
use crate::{
    api::core::keykeeper_msp_seats::{
        DayReading, InvoiceFigures, OwnCompanyRule, OwnCompanyTerms, day_text, first_of_month, month_text,
        month_to_invoice, next_month, parse_month,
    },
    db::{
        DbConn, DbPool,
        models::{
            BillingCustomer, ClientSeats, MspOwnCompany, OrgSeats, Plan, PlanInvoice, PlanName, PlanOwner,
            plans_billed_by_the_day,
        },
    },
};

/// What every invoice is in. Other currencies aren't built yet.
pub const CURRENCY: &str = "usd";

/// The settings that hold a seat's prices.
pub const MSP_PRICES: &str = "BILLING_SEAT_PRICES_MSP";
pub const BUSINESS_PRICES: &str = "BILLING_SEAT_PRICES_BUSINESS";

/// The most tiers a price setting may have, and the most a seat may cost a
/// month, in cents: far past anything the site sells, to catch a typo.
const MAX_TIERS: usize = 20;
const MAX_SEAT_CENTS: i64 = 100_000;

/// A seat's price a month at each pool size where it changes, in cents:
/// `(from, cents)`, the first from 1, each from more seats than the last.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeatPrices(Vec<(i64, i64)>);

/// A price as the settings write it: dollars, with up to two decimals.
fn parse_cents(text: &str) -> Option<i64> {
    let (dollars, cents) = text.split_once('.').unwrap_or((text, ""));
    if dollars.is_empty()
        || dollars.len() > 4
        || cents.len() > 2
        || !dollars.bytes().all(|b| b.is_ascii_digit())
        || !cents.bytes().all(|b| b.is_ascii_digit())
        || (text.contains('.') && cents.is_empty())
    {
        return None;
    }
    let cents = format!("{cents:0<2}");
    Some(dollars.parse::<i64>().ok()? * 100 + cents.parse::<i64>().ok()?)
}

impl SeatPrices {
    /// From a setting such as `1:1.50, 500:1.25, 2500:1.00`: from 1 seat, $1.50
    /// a seat; from 500, $1.25; from 2,500, $1.00. The problem names the
    /// setting and never holds its value.
    pub fn parse(setting: &'static str, text: &str) -> Result<Self, String> {
        let problem = || {
            format!(
                "`{setting}` is a seat's price a month at each pool size where it changes, such as 1:1.50,500:1.25,2500:1.00: the first from 1 seat, each from more seats than the last, each price in dollars and cents above 0"
            )
        };
        let mut tiers: Vec<(i64, i64)> = Vec::new();
        for part in text.split(',') {
            let (from, price) = part.trim().split_once(':').ok_or_else(problem)?;
            let from = from.trim();
            if from.is_empty() || from.len() > 9 || !from.bytes().all(|b| b.is_ascii_digit()) {
                return Err(problem());
            }
            let from: i64 = from.parse().map_err(|_| problem())?;
            let cents = parse_cents(price.trim()).ok_or_else(problem)?;
            let follows = tiers.last().map_or(from == 1, |(last, _)| from > *last);
            if !follows || cents <= 0 || cents > MAX_SEAT_CENTS {
                return Err(problem());
            }
            tiers.push((from, cents));
        }
        if tiers.is_empty() || tiers.len() > MAX_TIERS {
            return Err(problem());
        }
        Ok(Self(tiers))
    }

    /// Decision 9: the price a seat for a month whose prorated seats come to
    /// `prorated` hundredths. The prorated total, rounded up to whole seats,
    /// picks the tier; a month of less than one seat is in the first.
    pub fn price_for(&self, prorated: i64) -> i64 {
        let whole = prorated.saturating_add(99).div_euclid(100).max(1);
        self.0.iter().take_while(|(from, _)| *from <= whole).last().map_or(self.0[0].1, |(_, cents)| *cents)
    }
}

/// Every prorated seat at the tier's price: `prorated` hundredths of a seat
/// times `price` cents, to the cent, rounded half up. None if it's too much
/// to be a real month.
pub fn amount_cents(prorated: i64, price: i64) -> Option<i64> {
    prorated.checked_mul(price)?.checked_add(50).map(|sum| sum.div_euclid(100))
}

/// The prices for billing by the day, read at start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ByTheDay {
    pub msp: SeatPrices,
    pub business: SeatPrices,
}

impl ByTheDay {
    /// Both settings, each needed.
    pub fn from_env(env: &dyn Fn(&'static str) -> Option<String>) -> Result<Self, String> {
        let read = |setting: &'static str| {
            let text = env(setting).unwrap_or_default();
            if text.trim().is_empty() {
                return Err(format!(
                    "Billing by the day (`BILLING_INVOICE_SCHEDULE`) needs `{setting}` in the environment, a seat's price a month at each pool size where it changes, such as 1:1.50,500:1.25,2500:1.00; or set `BILLING_INVOICE_SCHEDULE` blank to leave Business and MSPs' pools unbilled"
                ));
            }
            SeatPrices::parse(setting, &text)
        };
        Ok(Self {
            msp: read(MSP_PRICES)?,
            business: read(BUSINESS_PRICES)?,
        })
    }

    fn prices(&self, plan: PlanName) -> Option<&SeatPrices> {
        match plan {
            PlanName::Msp => Some(&self.msp),
            PlanName::Business => Some(&self.business),
            PlanName::Premium | PlanName::Families => None,
        }
    }
}

/// What a run of the month job works months out with: a seat's prices, and
/// the terms on which an MSP's own company's seats are free, where they are.
#[derive(Clone, Copy)]
pub struct Rates<'a> {
    prices: &'a ByTheDay,
    own_company: Option<OwnCompanyTerms>,
}

impl SeatPrices {
    /// A month's price a seat and its amount, in cents. The whole pool picks
    /// the price, free seats included, and only the billed seats are charged
    /// it: the same price as without free seats, for the same seats or fewer.
    /// None if it's too much to be a real month.
    fn charge(&self, figures: &InvoiceFigures) -> Option<(i64, i64)> {
        let price = self.price_for(figures.pool);
        Some((price, amount_cents(figures.prorated, price)?))
    }
}

/// The month before the one `day` is in, as `YYYY-MM`: the month that has
/// just ended.
pub fn month_before(day: NaiveDate) -> String {
    let first = first_of_month(day);
    month_text(first.pred_opt().map_or(first, first_of_month))
}

/// A month's first and last seconds, as the provider takes a period (Unix
/// seconds, both inclusive).
pub fn month_period(month: &str) -> Option<(i64, i64)> {
    let first = parse_month(month)?;
    let start = first.and_hms_opt(0, 0, 0)?.and_utc().timestamp();
    let end = next_month(first).and_hms_opt(0, 0, 0)?.and_utc().timestamp() - 1;
    Some((start, end))
}

/// `$1.50`.
fn dollars(cents: i64) -> String {
    format!("${}.{:02}", cents / 100, cents % 100)
}

/// `November 2026`.
pub(super) fn month_in_words(month: &str) -> String {
    parse_month(month).map_or_else(|| month.to_owned(), |first| first.format("%B %Y").to_string())
}

/// `10.37` for 1037 hundredths of a seat.
fn seats_text(hundredths: i64) -> String {
    format!("{}.{:02}", hundredths / 100, hundredths % 100)
}

/// The invoice's lines: what's billed, and, when an MSP's own company has
/// free seats, those at zero. Made from the row alone, so asking again sends
/// the same lines.
fn lines(invoice: &PlanInvoice) -> Vec<InvoiceLine> {
    let mut lines = vec![InvoiceLine {
        description: description(invoice),
        amount_cents: invoice.amount_cents,
    }];
    if invoice.own_free_seat_days > 0 {
        lines.push(InvoiceLine {
            description: format!(
                "Your own company, {}: {} seat-days over the month's {} days, {} seats at $0.00 a seat",
                month_in_words(&invoice.month),
                invoice.own_free_seat_days,
                invoice.days_in_month,
                seats_text(invoice.own_free_prorated()),
            ),
            amount_cents: 0,
        });
    }
    lines
}

/// The line that's billed, as the person paying reads it: the plan and the
/// month, the seat-days, the days in the month and which of them weren't
/// billed, the prorated seats to two decimals, and the price a seat. Beside
/// free seats, it also says which seats set that price.
pub fn description(invoice: &PlanInvoice) -> String {
    let plan = if invoice.plan == PlanName::Msp.as_str() {
        "MSP seat pool"
    } else {
        "Business"
    };
    let mut not_billed = Vec::new();
    // Keykeeper: days the operator recorded as paid by hand are already paid,
    // not free.
    let why = if invoice.free_why.as_deref() == Some(crate::db::models::FreeWhy::Paid.as_str()) {
        "already paid"
    } else {
        "free"
    };
    match invoice.free_days {
        0 => {}
        1 => not_billed.push(format!("its first day {why}")),
        days => not_billed.push(format!("its first {days} days {why}")),
    }
    match invoice.ended_days {
        0 => {}
        1 => not_billed.push("1 day the plan had ended, not billed".to_owned()),
        days => not_billed.push(format!("{days} days the plan had ended, not billed")),
    }
    let unbilled = if not_billed.is_empty() {
        String::new()
    } else {
        format!(" ({})", not_billed.join("; "))
    };
    let pool = if invoice.own_free_seat_days > 0 {
        format!(", the price for {} seats with your own company's free ones", seats_text(invoice.pool_prorated()))
    } else {
        String::new()
    };
    format!(
        "{plan}, {}: {} seat-days over the month's {} days{unbilled}, {} seats at {} a seat{pool}",
        month_in_words(&invoice.month),
        invoice.seat_days,
        invoice.days_in_month,
        seats_text(invoice.prorated),
        dollars(invoice.price_cents),
    )
}

/// What the month job came to for one plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invoiced {
    /// The provider has no customer for it: nobody to invoice.
    NoCustomer,
    /// The month had no seat-days to bill.
    Nothing,
    /// The provider has the month's invoice: made now, or before.
    Sent,
    /// The provider couldn't be asked, or the row couldn't be read or
    /// written. The row, if it was written, stays, and the next run sends it.
    Failed,
}

/// The readings a plan's month is worked out from: an MSP's clients', or an
/// organization's own.
async fn readings(whose: &PlanOwner, month: &str, conn: &DbConn) -> crate::api::ApiResult<Vec<DayReading>> {
    let Some(first) = parse_month(month) else {
        return Ok(Vec::new());
    };
    let (from, until) = (day_text(first), day_text(next_month(first)));
    Ok(match whose {
        PlanOwner::Msp(id) => {
            ClientSeats::find_between(id, &from, &until, conn).await?.iter().map(DayReading::from).collect()
        }
        PlanOwner::Organization(id) => {
            OrgSeats::find_between(id, &from, &until, conn).await?.iter().map(DayReading::from).collect()
        }
        PlanOwner::User(_) => Vec::new(),
    })
}

/// Asks the provider for the invoice a row says, with the row's own key, and
/// completes the row with the provider's id.
async fn send<P: Provider>(provider: &P, invoice: &PlanInvoice, now: NaiveDateTime, conn: &DbConn) -> Invoiced {
    let whose = invoice.whose().map_or_else(|| "nobody".to_owned(), |whose| whose.to_string());
    match provider.invoice(&invoice.provider_customer, &invoice.month, &lines(invoice), &invoice.key()).await {
        Ok(id) if plain_id(&id) => match invoice.complete(&id, now, conn).await {
            Ok(_) => {
                info!("The payment provider has the {} invoice of {whose}.", invoice.month);
                Invoiced::Sent
            }
            Err(e) => {
                error!(
                    "The payment provider made the {} invoice of {whose}, and it couldn't be noted. It'll be asked again with the same key, which finds it: {e:#?}",
                    invoice.month
                );
                Invoiced::Failed
            }
        },
        Ok(_) => {
            error!("The payment provider's id for the {} invoice of {whose} couldn't be kept.", invoice.month);
            Invoiced::Failed
        }
        Err(Unreachable) => {
            warn!(
                "The payment provider couldn't be asked for the {} invoice of {whose}. It's written down, and the next run sends it.",
                invoice.month
            );
            Invoiced::Failed
        }
    }
}

/// How a month works out `whose` own company's free seats: None for an
/// organization's own plan, and wherever they're off.
async fn own_company_rule(
    whose: &PlanOwner,
    month: &str,
    terms: Option<OwnCompanyTerms>,
    conn: &DbConn,
) -> crate::api::ApiResult<Option<OwnCompanyRule>> {
    let (PlanOwner::Msp(msp), Some(terms), Some(first)) = (whose, terms, parse_month(month)) else {
        return Ok(None);
    };
    Ok(Some(OwnCompanyRule::new(terms, MspOwnCompany::msp_made_at(msp, conn).await?, first)))
}

/// The month job for one plan billed by the day: `month` (`YYYY-MM`, one that
/// has ended), worked out from the readings and the row's free days and
/// written, then every month of its the provider doesn't have yet, oldest
/// first, sent and completed. Every step can be run again: the row is found, its
/// figures are sent as they were written, and the key is the same.
pub async fn invoice_plan<P: Provider>(
    provider_name: &str,
    provider: &P,
    rates: Rates<'_>,
    plan: &Plan,
    month: &str,
    now: NaiveDateTime,
    conn: &DbConn,
) -> Invoiced {
    let (whose, name) = match (&plan.org_uuid, &plan.msp_uuid, plan.name()) {
        (Some(org), None, Some(PlanName::Business)) => (PlanOwner::Organization(org.clone()), PlanName::Business),
        (None, Some(msp), Some(PlanName::Msp)) => (PlanOwner::Msp(msp.clone()), PlanName::Msp),
        _ => return Invoiced::Nothing,
    };
    let customer = match BillingCustomer::of(provider_name, &whose, conn).await {
        Ok(Some(customer)) => customer,
        Ok(None) => return Invoiced::NoCustomer,
        Err(e) => {
            error!("Couldn't find the payment provider's customer for {whose}: {e:#?}");
            return Invoiced::Failed;
        }
    };

    // The month that has just ended is written down first, whatever happens
    // to the months before it: a month the provider couldn't be asked about
    // never keeps a later one from being worked out. Each month's row is
    // written once, by its plan and month.
    let prepared = prepare_month(provider_name, rates, plan, &whose, name, customer, month, now, conn).await;
    // Then every month written down and not sent, oldest first, so the
    // provider gets them in order.
    match PlanInvoice::unsent(&whose, conn).await {
        Ok(unsent) => {
            for invoice in unsent {
                if send(provider, &invoice, now, conn).await != Invoiced::Sent {
                    return Invoiced::Failed;
                }
            }
        }
        Err(e) => {
            error!("Couldn't load the invoices of {whose} still to send: {e:#?}");
            return Invoiced::Failed;
        }
    }
    match prepared {
        Month::Written => Invoiced::Sent,
        Month::Nothing => Invoiced::Nothing,
        Month::Failed => Invoiced::Failed,
    }
}

/// What working out a month came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Month {
    /// Its row is written down, now or before.
    Written,
    /// Nothing to bill for it.
    Nothing,
    /// It couldn't be worked out or written, and the next run tries again.
    Failed,
}

/// Works out `month` for `whose` plan and writes its row, once, without
/// sending it.
#[allow(clippy::too_many_arguments)]
async fn prepare_month(
    provider_name: &str,
    rates: Rates<'_>,
    plan: &Plan,
    whose: &PlanOwner,
    name: PlanName,
    customer: String,
    month: &str,
    now: NaiveDateTime,
    conn: &DbConn,
) -> Month {
    match PlanInvoice::find(whose, month, conn).await {
        Ok(Some(_)) => return Month::Written,
        Ok(None) => {}
        Err(e) => {
            error!("Couldn't load the {month} invoice of {whose}: {e:#?}");
            return Month::Failed;
        }
    }

    let readings = match readings(whose, month, conn).await {
        Ok(readings) => readings,
        Err(e) => {
            error!("Couldn't load the seats of {whose} for {month}: {e:#?}");
            return Month::Failed;
        }
    };
    // If it can't be read, the month waits for the next run rather than being
    // billed without its free seats.
    let rule = match own_company_rule(whose, month, rates.own_company, conn).await {
        Ok(rule) => rule,
        Err(e) => {
            error!("Couldn't work out {month} for {whose}: {e:#?}");
            return Month::Failed;
        }
    };
    let Some(figures) = month_to_invoice(month, &readings, plan.free_until, rule) else {
        return Month::Nothing;
    };
    if figures.seat_days <= 0 {
        return Month::Nothing;
    }
    let Some(prices) = rates.prices.prices(name) else {
        return Month::Nothing;
    };
    let Some((price, amount)) = prices.charge(&figures) else {
        error!("The {month} invoice of {whose} comes to more than the server can bill, so it wasn't sent.");
        return Month::Failed;
    };
    let (org_uuid, msp_uuid) = match whose {
        PlanOwner::Organization(id) => (Some(id.clone()), None),
        PlanOwner::Msp(id) => (None, Some(id.clone())),
        PlanOwner::User(_) => return Month::Nothing,
    };
    let row = PlanInvoice {
        uuid: crate::util::get_uuid(),
        org_uuid,
        msp_uuid,
        month: month.to_owned(),
        plan: name.as_str().to_owned(),
        seat_days: figures.seat_days,
        free_days: i32::try_from(figures.free_days).unwrap_or(0),
        ended_days: i32::try_from(figures.ended_days).unwrap_or(0),
        days_in_month: i32::try_from(figures.days_in_month).unwrap_or(0),
        prorated: figures.prorated,
        price_cents: price,
        amount_cents: amount,
        currency: CURRENCY.to_owned(),
        provider: provider_name.to_owned(),
        provider_customer: customer,
        provider_invoice: None,
        created_at: now,
        sent_at: None,
        own_free_seat_days: figures.own_free_seat_days,
        free_why: plan.free_why.clone().filter(|_| figures.free_days > 0),
    };
    // Written before the provider is asked: from here on, every run sends
    // this row and nothing else for the month.
    match PlanInvoice::write_once(row, conn).await {
        Ok(_) => Month::Written,
        Err(e) => {
            error!("The {month} invoice of {whose} couldn't be written down, so it wasn't sent: {e:#?}");
            Month::Failed
        }
    }
}

/// One run of the month job at a time: a run that's still going when the
/// next is due lets it pass.
static INVOICING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The month job (BILLING_INVOICE_SCHEDULE): the month that has just ended,
/// for every plan billed by the day. A plan the provider couldn't be asked
/// about is tried again on the next run, and the operator is told in the log.
pub async fn invoice_month_job(pool: DbPool) {
    let Some((billing, prices)) = super::by_the_day() else {
        return;
    };
    let Ok(_one) = INVOICING.try_lock() else {
        return;
    };
    let Ok(conn) = pool.get().await else {
        error!("Failed to get DB connection while invoicing the month");
        return;
    };
    let now = Utc::now().naive_utc();
    let month = month_before(now.date());
    let plans = match plans_billed_by_the_day(billing.name, &conn).await {
        Ok(plans) => plans,
        Err(e) => {
            error!("Couldn't load the plans billed by the day: {e:#?}");
            return;
        }
    };
    let rates = Rates {
        prices,
        own_company: OwnCompanyTerms::from_config(),
    };
    let mut failed = 0_usize;
    for plan in &plans {
        if invoice_plan(billing.name, billing.provider(), rates, plan, &month, now, &conn).await == Invoiced::Failed {
            failed += 1;
        }
    }
    if failed > 0 {
        error!(
            "{failed} plan(s) billed by the day couldn't be invoiced for {month} through the payment provider `{}`. What was worked out is kept, and the next run of BILLING_INVOICE_SCHEDULE sends it.",
            billing.name
        );
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        sync::{
            Mutex,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use super::*;
    use crate::{
        api::core::keykeeper_msp_seats::hundredths,
        db::models::{
            Billed, FreeWhy, Membership, MembershipStatus, Msp, MspClient, Organization, PlanState, PlanWrite,
            ProviderAnswer, SetBy, Standing, User, write_provider_answer,
        },
        keykeeper_billing::{Event, PayPage},
    };

    fn prices(text: &str) -> SeatPrices {
        SeatPrices::parse("BILLING_SEAT_PRICES_MSP", text).unwrap()
    }

    #[test]
    fn seat_prices_are_read_from_one_setting_or_the_server_doesnt_start() {
        assert_eq!(prices("1:1.50,500:1.25,2500:1.00"), SeatPrices(vec![(1, 150), (500, 125), (2500, 100)]));
        assert_eq!(prices(" 1 : 2 , 250 : 1.75 "), SeatPrices(vec![(1, 200), (250, 175)]));
        assert_eq!(prices("1:0.85"), SeatPrices(vec![(1, 85)]));
        assert_eq!(prices("1:1.5"), SeatPrices(vec![(1, 150)]));
        for bad in [
            "",
            "1.50",
            "2:1.50",
            "0:1.50",
            "1:1.50,500:1.25,500:1.00",
            "1:1.50,500:1.25,400:1.00",
            "1:0",
            "1:0.00",
            "1:-1",
            "1:1.505",
            "1:1.",
            "1:.50",
            "1:$1.50",
            "1:1,50",
            "1:1.50;500:1.25",
            "1:1000.01",
            "one:1.50",
            "1:1.50,",
            "1:1.50,2,500:1.00",
        ] {
            let problem = SeatPrices::parse("BILLING_SEAT_PRICES_MSP", bad).unwrap_err();
            assert!(problem.contains("BILLING_SEAT_PRICES_MSP"), "{bad}: {problem}");
            // The same sentence whatever was set, so it never says the value back.
            assert_eq!(problem, SeatPrices::parse("BILLING_SEAT_PRICES_MSP", "x").unwrap_err(), "{bad}");
        }
        let many: Vec<String> = (0..21).map(|i| format!("{}:1.00", i * 10 + 1)).collect();
        assert!(SeatPrices::parse("BILLING_SEAT_PRICES_MSP", &many.join(",")).is_err());
    }

    #[test]
    fn both_settings_are_needed() {
        let env = |values: &'static [(&'static str, &'static str)]| {
            move |name: &'static str| values.iter().find(|(n, _)| *n == name).map(|(_, v)| (*v).to_owned())
        };
        let both = ByTheDay::from_env(&env(&[
            ("BILLING_SEAT_PRICES_MSP", "1:1.50,500:1.25,2500:1.00"),
            ("BILLING_SEAT_PRICES_BUSINESS", "1:2.00,250:1.75"),
        ]))
        .unwrap();
        assert_eq!(both.business, SeatPrices(vec![(1, 200), (250, 175)]));
        let missing = ByTheDay::from_env(&env(&[("BILLING_SEAT_PRICES_MSP", "1:1.50")])).unwrap_err();
        assert!(missing.contains("BILLING_SEAT_PRICES_BUSINESS") && missing.contains("BILLING_INVOICE_SCHEDULE"));
        let empty =
            ByTheDay::from_env(&env(&[("BILLING_SEAT_PRICES_MSP", " "), ("BILLING_SEAT_PRICES_BUSINESS", "1:2.00")]))
                .unwrap_err();
        assert!(empty.contains("BILLING_SEAT_PRICES_MSP"));
    }

    /// Decision 9 at its steps: the prorated total, rounded up to whole
    /// seats, picks the tier, and every prorated seat is billed at it, so 499
    /// seats cost more than 500.
    #[test]
    fn the_price_tiers_at_their_steps() {
        let msp = prices("1:1.50,500:1.25,2500:1.00");
        // 499.00 seats: the first tier.
        assert_eq!(msp.price_for(49_900), 150);
        assert_eq!(amount_cents(49_900, 150), Some(74_850));
        // 499.01 rounds up to 500: the second tier, for every seat.
        assert_eq!(msp.price_for(49_901), 125);
        assert_eq!(amount_cents(49_901, 125), Some(62_376));
        // 500.00: the second tier.
        assert_eq!(msp.price_for(50_000), 125);
        assert_eq!(amount_cents(50_000, 125), Some(62_500));
        assert!(amount_cents(49_900, 150) > amount_cents(50_000, 125));
        // 2,499 and 2,500.
        assert_eq!(msp.price_for(249_900), 125);
        assert_eq!(msp.price_for(249_901), 100);
        assert_eq!(msp.price_for(250_000), 100);
        // Less than a seat, and none, are in the first tier.
        assert_eq!(msp.price_for(1), 150);
        assert_eq!(msp.price_for(0), 150);
        // Business: 249 and 250 people.
        let business = SeatPrices::parse("BILLING_SEAT_PRICES_BUSINESS", "1:2.00,250:1.75").unwrap();
        assert_eq!(business.price_for(24_900), 200);
        assert_eq!(business.price_for(24_901), 175);
        assert_eq!(business.price_for(25_000), 175);
    }

    #[test]
    fn the_amount_is_to_the_cent_rounded_half_up() {
        // 10.37 seats at $1.50: $15.555, so $15.56.
        assert_eq!(amount_cents(1037, 150), Some(1556));
        // 10.37 at $1.25: $12.9625, so $12.96.
        assert_eq!(amount_cents(1037, 125), Some(1296));
        // 0.01 at $0.50: half a cent, so a cent.
        assert_eq!(amount_cents(1, 50), Some(1));
        assert_eq!(amount_cents(1, 49), Some(0));
        assert_eq!(amount_cents(0, 150), Some(0));
        assert_eq!(amount_cents(i64::MAX, 150), None);
    }

    #[test]
    fn the_month_just_ended_and_its_period() {
        let day = |y, m, d| NaiveDate::from_ymd_opt(y, m, d).unwrap();
        assert_eq!(month_before(day(2026, 12, 1)), "2026-11");
        assert_eq!(month_before(day(2026, 12, 31)), "2026-11");
        assert_eq!(month_before(day(2027, 1, 1)), "2026-12");
        assert_eq!(month_before(day(2028, 3, 1)), "2028-02");
        // November 2026: from its first second to its last, both inclusive.
        let (start, end) = month_period("2026-11").unwrap();
        assert_eq!(start, day(2026, 11, 1).and_hms_opt(0, 0, 0).unwrap().and_utc().timestamp());
        assert_eq!(end + 1, day(2026, 12, 1).and_hms_opt(0, 0, 0).unwrap().and_utc().timestamp());
        assert_eq!((end + 1 - start) / 86_400, 30);
        assert_eq!(month_period("2026-13"), None);
    }

    fn invoice(month: &str, free_days: i32) -> PlanInvoice {
        PlanInvoice {
            uuid: "row".to_owned(),
            org_uuid: None,
            msp_uuid: Some("northwind".to_owned().into()),
            month: month.to_owned(),
            plan: "msp".to_owned(),
            seat_days: 311,
            free_days,
            days_in_month: 30,
            prorated: 1037,
            price_cents: 150,
            amount_cents: 1556,
            currency: CURRENCY.to_owned(),
            provider: "standin".to_owned(),
            provider_customer: "cus_1".to_owned(),
            provider_invoice: None,
            created_at: NaiveDate::from_ymd_opt(2026, 12, 1).unwrap().and_hms_opt(0, 35, 0).unwrap(),
            sent_at: None,
            own_free_seat_days: 0,
            ended_days: 0,
            free_why: None,
        }
    }

    #[test]
    fn the_line_says_what_its_amount_comes_from() {
        assert_eq!(
            description(&invoice("2026-11", 0)),
            "MSP seat pool, November 2026: 311 seat-days over the month's 30 days, 10.37 seats at $1.50 a seat"
        );
        assert_eq!(
            description(&invoice("2026-11", 12)),
            "MSP seat pool, November 2026: 311 seat-days over the month's 30 days (its first 12 days free), 10.37 seats at $1.50 a seat"
        );
        let mut business = invoice("2026-11", 1);
        business.plan = "business".to_owned();
        business.prorated = 7;
        business.price_cents = 200;
        assert_eq!(
            description(&business),
            "Business, November 2026: 311 seat-days over the month's 30 days (its first day free), 0.07 seats at $2.00 a seat"
        );
        // Keykeeper: days the operator recorded as paid by hand are already paid.
        business.free_days = 12;
        business.free_why = Some("paid".to_owned());
        assert_eq!(
            description(&business),
            "Business, November 2026: 311 seat-days over the month's 30 days (its first 12 days already paid), 0.07 seats at $2.00 a seat"
        );
        business.free_days = 1;
        assert!(description(&business).contains("(its first day already paid)"));
        // Days the plan had ended aren't billed, and the line says how many.
        let mut ended = invoice("2026-11", 4);
        ended.ended_days = 10;
        assert_eq!(
            description(&ended),
            "MSP seat pool, November 2026: 311 seat-days over the month's 30 days (its first 4 days free; 10 days the plan had ended, not billed), 10.37 seats at $1.50 a seat"
        );
        ended.free_days = 0;
        ended.ended_days = 1;
        assert_eq!(
            description(&ended),
            "MSP seat pool, November 2026: 311 seat-days over the month's 30 days (1 day the plan had ended, not billed), 10.37 seats at $1.50 a seat"
        );
        // The key is whose plan and the month, the same every time.
        assert_eq!(invoice("2026-11", 0).key(), "passbundle-invoice-msp-northwind-2026-11");
    }

    /// A provider for the month job's tests: it makes an invoice once for
    /// each key, as Stripe's idempotency keys and the adapter's lookups do,
    /// and can fail before making it or after.
    #[derive(Default)]
    struct Fake {
        /// key -> (invoice id, customer, month, amount, description)
        made: Mutex<HashMap<String, (String, String, String, i64, String)>>,
        /// key -> each line's description and amount, as the invoice was made
        lines: Mutex<HashMap<String, Vec<(String, i64)>>>,
        asked: AtomicUsize,
        /// Fail this many calls before making anything.
        fail_before: AtomicUsize,
        /// Make the invoice, then fail to answer, this many times.
        fail_after: AtomicUsize,
    }

    impl Fake {
        fn made(&self) -> usize {
            self.made.lock().unwrap().len()
        }
    }

    impl Provider for Fake {
        fn live(&self) -> bool {
            false
        }

        fn signature_header(&self) -> &'static str {
            "Fake-Signature"
        }

        fn takes(&self, _plan: PlanName) -> bool {
            true
        }

        async fn pay_page(
            &self,
            _whose: &PlanOwner,
            _plan: PlanName,
            _customer: Option<&str>,
            _back: &str,
        ) -> Result<PayPage, Unreachable> {
            Err(Unreachable)
        }

        async fn manage_page(&self, _customer: &str, _back: &str) -> Result<String, Unreachable> {
            Err(Unreachable)
        }

        async fn invoice(
            &self,
            customer: &str,
            month: &str,
            lines: &[InvoiceLine],
            key: &str,
        ) -> Result<String, Unreachable> {
            self.asked.fetch_add(1, Ordering::SeqCst);
            if self.fail_before.load(Ordering::SeqCst) > 0 {
                self.fail_before.fetch_sub(1, Ordering::SeqCst);
                return Err(Unreachable);
            }
            let id = {
                let mut made = self.made.lock().unwrap();
                let next = made.len() + 1;
                let line = &lines[0];
                let all = lines.iter().map(|line| (line.description.clone(), line.amount_cents)).collect();
                self.lines.lock().unwrap().entry(key.to_owned()).or_insert(all);
                made.entry(key.to_owned())
                    .or_insert_with(|| {
                        (
                            format!("in_{next}"),
                            customer.to_owned(),
                            month.to_owned(),
                            line.amount_cents,
                            line.description.clone(),
                        )
                    })
                    .0
                    .clone()
            };
            if self.fail_after.load(Ordering::SeqCst) > 0 {
                self.fail_after.fetch_sub(1, Ordering::SeqCst);
                return Err(Unreachable);
            }
            Ok(id)
        }

        fn event(&self, _signature: Option<&str>, _body: &[u8], _now: i64) -> Result<Event, &'static str> {
            Err("no")
        }

        async fn standing(&self, _customer: &str, _whose: &PlanOwner) -> Result<Option<ProviderAnswer>, Unreachable> {
            Err(Unreachable)
        }

        async fn cancel(&self, _customer: &str) -> Result<usize, Unreachable> {
            Ok(0)
        }
    }

    fn by_the_day() -> ByTheDay {
        ByTheDay {
            msp: prices("1:1.50,500:1.25,2500:1.00"),
            business: SeatPrices::parse("BILLING_SEAT_PRICES_BUSINESS", "1:2.00,250:1.75").unwrap(),
        }
    }

    fn at(month: u32, day: u32, hour: u32) -> NaiveDateTime {
        NaiveDate::from_ymd_opt(2026, month, day).unwrap().and_hms_opt(hour, 0, 0).unwrap()
    }

    async fn msp(conn: &DbConn) -> Msp {
        let msp = Msp::new("Northwind IT".to_owned());
        msp.insert(conn).await.unwrap();
        msp
    }

    /// Makes `org` a client of `msp`, as the plans' tests do: MspClient::new
    /// seals an install token with the server's keys, which tests don't load.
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

    /// An MSP with a client whose seats were read every day of November 2026
    /// (ten seats, eleven from the 20th), whose pool has a card on file at
    /// the stand-in and nothing free after `free_until`.
    async fn pool(conn: &DbConn, free_until: Option<NaiveDateTime>) -> (PlanOwner, Plan) {
        let msp = msp(conn).await;
        let client = Organization::new("Acme".to_owned(), "billing@example.test", None, None);
        client.save(conn).await.unwrap();
        take_on(&msp, &client, conn).await;
        let mut rows = Vec::new();
        for day in 1..=30 {
            rows.push(ClientSeats {
                msp_uuid: msp.uuid.clone(),
                org_uuid: client.uuid.clone(),
                day: format!("2026-11-{day:02}"),
                seats: if day < 20 {
                    10
                } else {
                    11
                },
                org_name: "Acme".to_owned(),
                own_company: false,
                in_effect: true,
            });
        }
        ClientSeats::record(rows, conn).await.unwrap();
        let whose = PlanOwner::Msp(msp.uuid.clone());
        card_on_file(&whose, PlanName::Msp, free_until, conn).await
    }

    /// The plan an operator gave, and then the provider's word that a card
    /// is on file, as a look writes it.
    async fn card_on_file(
        whose: &PlanOwner,
        plan: PlanName,
        free_until: Option<NaiveDateTime>,
        conn: &DbConn,
    ) -> (PlanOwner, Plan) {
        let write = PlanWrite {
            plan,
            free_until,
            free_why: free_until.map(|_| FreeWhy::Offer),
            standing: Standing::None,
            until: None,
            renews: false,
            billed: Billed::ByTheDay,
        };
        Plan::set(whose, write, SetBy::Operator, conn).await.unwrap();
        assert!(BillingCustomer::record("standin", "cus_1", whose, at(11, 1, 0), conn).await.unwrap());
        let open = ProviderAnswer::new(plan, Standing::Open, None, true, Billed::ByTheDay, None).unwrap();
        write_provider_answer(whose, "standin", "cus_1", Some(&open), at(11, 1, 0), conn).await.unwrap();
        (whose.clone(), Plan::find(whose, conn).await.unwrap().unwrap())
    }

    async fn run(fake: &Fake, plan: &Plan, conn: &DbConn) -> Invoiced {
        run_with(fake, plan, None, conn).await
    }

    async fn run_with(fake: &Fake, plan: &Plan, own_company: Option<OwnCompanyTerms>, conn: &DbConn) -> Invoiced {
        let rates = Rates {
            prices: &by_the_day(),
            own_company,
        };
        invoice_plan("standin", fake, rates, plan, "2026-11", at(12, 1, 0), conn).await
    }

    #[rocket::async_test]
    async fn a_month_is_invoiced_once_with_the_seat_reports_figures() {
        let conn = DbPool::for_test().await;
        let (whose, plan) = pool(&conn, None).await;
        let fake = Fake::default();
        assert_eq!(run(&fake, &plan, &conn).await, Invoiced::Sent);
        let row = PlanInvoice::find(&whose, "2026-11", &conn).await.unwrap().unwrap();
        // 19 × 10 + 11 × 11 = 311 seat-days, 10.37 seats at $1.50: $15.56.
        assert_eq!(
            (row.seat_days, row.free_days, row.days_in_month, row.prorated, row.price_cents, row.amount_cents),
            (311, 0, 30, 1037, 150, 1556)
        );
        assert_eq!((row.provider_invoice.as_deref(), row.provider_customer.as_str()), (Some("in_1"), "cus_1"));
        assert_eq!(row.sent_at, Some(at(12, 1, 0)));
        let made = fake.made.lock().unwrap().get(&row.key()).cloned().unwrap();
        assert_eq!((made.1.as_str(), made.2.as_str(), made.3), ("cus_1", "2026-11", 1556));
        assert_eq!(made.4, description(&row));

        // Run again, and again: nothing more is asked or made.
        assert_eq!(run(&fake, &plan, &conn).await, Invoiced::Sent);
        assert_eq!(run(&fake, &plan, &conn).await, Invoiced::Sent);
        assert_eq!((fake.made(), fake.asked.load(Ordering::SeqCst)), (1, 1));
        assert_eq!(PlanInvoice::of(&whose, &conn).await.unwrap().len(), 1);
    }

    #[rocket::async_test]
    async fn free_days_arent_billed_and_the_rest_are_over_all_the_months_days() {
        let conn = DbPool::for_test().await;
        // Free until the 20th at noon: the 1st to the 20th are free.
        let (whose, plan) = pool(&conn, Some(at(11, 20, 12))).await;
        let fake = Fake::default();
        assert_eq!(run(&fake, &plan, &conn).await, Invoiced::Sent);
        let row = PlanInvoice::find(&whose, "2026-11", &conn).await.unwrap().unwrap();
        // The 21st to the 30th, 10 × 11 = 110 seat-days, over 30 days: 3.67 seats.
        assert_eq!((row.seat_days, row.free_days, row.days_in_month, row.prorated), (110, 20, 30, 367));
        assert_eq!(row.amount_cents, 551);

        // Free through the whole month: nothing to bill, and nothing written.
        let conn = DbPool::for_test().await;
        let (whose, plan) = pool(&conn, Some(at(12, 1, 0))).await;
        assert_eq!(run(&fake, &plan, &conn).await, Invoiced::Nothing);
        assert_eq!(PlanInvoice::find(&whose, "2026-11", &conn).await.unwrap(), None);
    }

    /// Only the days the plan was in effect are billed (DESIGN.md, "Learning
    /// who has paid"): a trial that ended on the 5th with no card, and a card
    /// on file from the 15th. The days in between aren't billed, and the line
    /// and the Plan page say how many there were.
    #[rocket::async_test]
    async fn days_the_plan_had_ended_arent_billed() {
        let conn = DbPool::for_test().await;
        let (whose, plan) = pool(&conn, Some(at(11, 5, 0))).await;
        let PlanOwner::Msp(msp) = &whose else {
            panic!("a pool");
        };
        // The readings from the 5th to the 14th said the pool had ended.
        let read = ClientSeats::find_between(msp, "2026-11-05", "2026-11-15", &conn).await.unwrap();
        assert_eq!(read.len(), 10);
        let ended = read
            .into_iter()
            .map(|row| ClientSeats {
                in_effect: false,
                ..row
            })
            .collect();
        ClientSeats::record(ended, &conn).await.unwrap();

        let fake = Fake::default();
        assert_eq!(run(&fake, &plan, &conn).await, Invoiced::Sent);
        let row = PlanInvoice::find(&whose, "2026-11", &conn).await.unwrap().unwrap();
        // The 15th to the 19th at 10 and the 20th to the 30th at 11: 171
        // seat-days over 30 days, 5.70 seats at $1.50, $8.55.
        assert_eq!(
            (row.seat_days, row.free_days, row.ended_days, row.days_in_month, row.prorated),
            (5 * 10 + 11 * 11, 4, 10, 30, 570)
        );
        assert_eq!(row.amount_cents, 855);
        assert_eq!(
            description(&row),
            "MSP seat pool, November 2026: 171 seat-days over the month's 30 days (its first 4 days free; 10 days the plan had ended, not billed), 5.70 seats at $1.50 a seat"
        );
        assert_eq!(fake.made.lock().unwrap().get(&row.key()).unwrap().4, description(&row));
        assert_eq!(row.to_json()["endedDays"], 10);
    }

    #[rocket::async_test]
    async fn the_provider_unreachable_before_it_makes_the_invoice_leaves_the_row_and_the_next_run_sends_it() {
        let conn = DbPool::for_test().await;
        let (whose, plan) = pool(&conn, None).await;
        let fake = Fake::default();
        fake.fail_before.store(2, Ordering::SeqCst);
        assert_eq!(run(&fake, &plan, &conn).await, Invoiced::Failed);
        let row = PlanInvoice::find(&whose, "2026-11", &conn).await.unwrap().unwrap();
        assert!(!row.sent());
        assert_eq!(fake.made(), 0);
        assert_eq!(run(&fake, &plan, &conn).await, Invoiced::Failed);
        // The seats change after the row was written: the row's figures are what's sent.
        ClientSeats::record(
            vec![ClientSeats {
                msp_uuid: row.msp_uuid.clone().unwrap(),
                org_uuid: ClientSeats::find_between(row.msp_uuid.as_ref().unwrap(), "2026-11-01", "2026-11-02", &conn)
                    .await
                    .unwrap()[0]
                    .org_uuid
                    .clone(),
                day: "2026-11-01".to_owned(),
                seats: 500,
                org_name: "Acme".to_owned(),
                own_company: false,
                in_effect: true,
            }],
            &conn,
        )
        .await
        .unwrap();
        assert_eq!(run(&fake, &plan, &conn).await, Invoiced::Sent);
        let sent = PlanInvoice::find(&whose, "2026-11", &conn).await.unwrap().unwrap();
        assert_eq!((sent.uuid, sent.amount_cents, sent.provider_invoice.as_deref()), (row.uuid, 1556, Some("in_1")));
        assert_eq!(fake.made.lock().unwrap().get(&sent_key(&whose)).unwrap().3, 1556);
        assert_eq!((fake.made(), fake.asked.load(Ordering::SeqCst)), (1, 3));
    }

    fn sent_key(whose: &PlanOwner) -> String {
        let mut row = invoice("2026-11", 0);
        row.msp_uuid = match whose {
            PlanOwner::Msp(id) => Some(id.clone()),
            _ => None,
        };
        row.key()
    }

    #[rocket::async_test]
    async fn a_crash_after_the_provider_made_it_finds_the_same_invoice_and_makes_no_second() {
        let conn = DbPool::for_test().await;
        let (whose, plan) = pool(&conn, None).await;
        let fake = Fake::default();
        // The provider made it, and its answer never came back.
        fake.fail_after.store(1, Ordering::SeqCst);
        assert_eq!(run(&fake, &plan, &conn).await, Invoiced::Failed);
        assert!(!PlanInvoice::find(&whose, "2026-11", &conn).await.unwrap().unwrap().sent());
        assert_eq!(fake.made(), 1);
        // The next run asks with the same key and gets the same invoice.
        assert_eq!(run(&fake, &plan, &conn).await, Invoiced::Sent);
        let row = PlanInvoice::find(&whose, "2026-11", &conn).await.unwrap().unwrap();
        assert_eq!(row.provider_invoice.as_deref(), Some("in_1"));
        assert_eq!((fake.made(), fake.asked.load(Ordering::SeqCst)), (1, 2));
    }

    #[rocket::async_test]
    async fn a_crash_between_the_row_and_the_provider_sends_the_row_as_written() {
        let conn = DbPool::for_test().await;
        let (whose, plan) = pool(&conn, None).await;
        // A row a run wrote before the server stopped, with figures of its own.
        let mut written = invoice("2026-11", 0);
        written.uuid = crate::util::get_uuid();
        written.msp_uuid = match &whose {
            PlanOwner::Msp(id) => Some(id.clone()),
            _ => None,
        };
        written.amount_cents = 1234;
        let written = PlanInvoice::write_once(written, &conn).await.unwrap();
        // Writing it again, as a second run at the same moment would, finds it.
        let mut again = written.clone();
        again.uuid = crate::util::get_uuid();
        again.amount_cents = 9999;
        assert_eq!(PlanInvoice::write_once(again, &conn).await.unwrap(), written);

        let fake = Fake::default();
        assert_eq!(run(&fake, &plan, &conn).await, Invoiced::Sent);
        assert_eq!(fake.made.lock().unwrap().get(&written.key()).unwrap().3, 1234);
        assert_eq!(fake.made(), 1);
        let row = PlanInvoice::find(&whose, "2026-11", &conn).await.unwrap().unwrap();
        assert_eq!((row.uuid, row.provider_invoice.as_deref()), (written.uuid, Some("in_1")));
        // Completing it twice keeps the first id.
        let row = PlanInvoice::find(&whose, "2026-11", &conn).await.unwrap().unwrap();
        assert_eq!(
            row.complete("in_other", at(12, 2, 0), &conn).await.unwrap().provider_invoice.as_deref(),
            Some("in_1")
        );
    }

    /// The provider couldn't be asked from November to the start of January:
    /// each month is still written down when it ends, and January's run sends
    /// October, November, and December, once each, in that order.
    #[rocket::async_test]
    async fn a_month_is_written_down_however_long_an_earlier_one_waits() {
        let conn = DbPool::for_test().await;
        let msp = msp(&conn).await;
        let client = Organization::new("Acme".to_owned(), "billing@example.test", None, None);
        client.save(&conn).await.unwrap();
        take_on(&msp, &client, &conn).await;
        let mut rows = Vec::new();
        for (month, days) in [("2026-10", 31), ("2026-11", 30), ("2026-12", 31)] {
            for day in 1..=days {
                rows.push(ClientSeats {
                    msp_uuid: msp.uuid.clone(),
                    org_uuid: client.uuid.clone(),
                    day: format!("{month}-{day:02}"),
                    seats: 10,
                    org_name: "Acme".to_owned(),
                    own_company: false,
                    in_effect: true,
                });
            }
        }
        ClientSeats::record(rows, &conn).await.unwrap();
        let (whose, plan) = card_on_file(&PlanOwner::Msp(msp.uuid.clone()), PlanName::Msp, None, &conn).await;
        let rates = Rates {
            prices: &by_the_day(),
            own_company: None,
        };
        let january = NaiveDate::from_ymd_opt(2027, 1, 1).unwrap().and_hms_opt(0, 35, 0).unwrap();
        let fake = Fake::default();
        fake.fail_before.store(usize::MAX, Ordering::SeqCst);
        for (month, now) in [("2026-10", at(11, 1, 0)), ("2026-11", at(12, 1, 0)), ("2026-12", january)] {
            let ran = invoice_plan("standin", &fake, rates, &plan, month, now, &conn).await;
            assert_eq!(ran, Invoiced::Failed, "{month}");
        }
        let written = PlanInvoice::of(&whose, &conn).await.unwrap();
        assert_eq!(
            written.iter().map(|row| (row.month.as_str(), row.sent())).collect::<Vec<_>>(),
            vec![("2026-12", false), ("2026-11", false), ("2026-10", false)]
        );
        assert_eq!(fake.made(), 0);

        fake.fail_before.store(0, Ordering::SeqCst);
        let later = january + chrono::TimeDelta::hours(1);
        assert_eq!(invoice_plan("standin", &fake, rates, &plan, "2026-12", later, &conn).await, Invoiced::Sent);
        assert_eq!(invoice_plan("standin", &fake, rates, &plan, "2026-12", later, &conn).await, Invoiced::Sent);
        let made = fake.made.lock().unwrap();
        assert_eq!(made.len(), 3);
        let id_of = |month: &str| {
            let row = written.iter().find(|row| row.month == month).unwrap();
            made.get(&row.key()).unwrap().0.clone()
        };
        assert_eq!(
            (id_of("2026-10"), id_of("2026-11"), id_of("2026-12")),
            ("in_1".into(), "in_2".into(), "in_3".into())
        );
        drop(made);
        let sent = PlanInvoice::of(&whose, &conn).await.unwrap();
        assert!(sent.iter().all(PlanInvoice::sent));
    }

    #[rocket::async_test]
    async fn an_earlier_month_still_to_send_goes_first() {
        let conn = DbPool::for_test().await;
        let (whose, plan) = pool(&conn, None).await;
        let mut october = invoice("2026-10", 0);
        october.uuid = crate::util::get_uuid();
        october.msp_uuid = match &whose {
            PlanOwner::Msp(id) => Some(id.clone()),
            _ => None,
        };
        let october = PlanInvoice::write_once(october, &conn).await.unwrap();
        let fake = Fake::default();
        // October can't be sent: November is written down, and waits for it.
        fake.fail_before.store(1, Ordering::SeqCst);
        assert_eq!(run(&fake, &plan, &conn).await, Invoiced::Failed);
        assert!(!PlanInvoice::find(&whose, "2026-11", &conn).await.unwrap().unwrap().sent());
        assert_eq!(run(&fake, &plan, &conn).await, Invoiced::Sent);
        let sent = PlanInvoice::of(&whose, &conn).await.unwrap();
        assert_eq!(
            sent.iter().map(|row| (row.month.as_str(), row.sent())).collect::<Vec<_>>(),
            vec![("2026-11", true), ("2026-10", true)]
        );
        let made = fake.made.lock().unwrap();
        assert_eq!(made.get(&october.key()).unwrap().0, "in_1");
        assert_eq!(made.len(), 2);
    }

    #[rocket::async_test]
    async fn a_business_with_no_msp_is_billed_from_its_own_readings_and_never_for_days_it_was_a_client() {
        let conn = DbPool::for_test().await;
        let acme = Organization::new("Acme".to_owned(), "billing@example.test", None, None);
        acme.save(&conn).await.unwrap();
        let whose = PlanOwner::Organization(acme.uuid.clone());
        // Its own for the 1st to the 10th, an MSP's client (0 of its own) to the
        // 20th, and its own again after.
        let rows = (1..=30)
            .map(|day| OrgSeats {
                org_uuid: acme.uuid.clone(),
                day: format!("2026-11-{day:02}"),
                seats: if (11..=20).contains(&day) {
                    0
                } else {
                    3
                },
                in_effect: true,
            })
            .collect();
        OrgSeats::record(rows, &conn).await.unwrap();
        let (_, plan) = card_on_file(&whose, PlanName::Business, None, &conn).await;
        let fake = Fake::default();
        assert_eq!(run(&fake, &plan, &conn).await, Invoiced::Sent);
        let row = PlanInvoice::find(&whose, "2026-11", &conn).await.unwrap().unwrap();
        // 20 days of 3 seats: 60 seat-days, 2.00 seats at Business's $2.00.
        assert_eq!((row.plan.as_str(), row.seat_days, row.prorated, row.price_cents), ("business", 60, 200, 200));
        assert_eq!(row.amount_cents, 400);
        assert!(description(&row).starts_with("Business, November 2026: 60 seat-days"));
    }

    /// Keykeeper: an organization's own readings for each day of `month`
    /// (`days` of them), each day's seats and whether the plan was in effect.
    async fn days_of(org: &Organization, month: &str, days: u32, day: impl Fn(u32) -> (i32, bool), conn: &DbConn) {
        let rows = (1..=days)
            .map(|n| {
                let (seats, in_effect) = day(n);
                OrgSeats {
                    org_uuid: org.uuid.clone(),
                    day: format!("{month}-{n:02}"),
                    seats,
                    in_effect,
                }
            })
            .collect();
        OrgSeats::record(rows, conn).await.unwrap();
    }

    /// Keykeeper: three people on Business, billed by the day over two month
    /// ends as the month job bills them, on each database. A trial that ended
    /// on October's 11th, with a card put on file before it, and a fourth
    /// person in from the 15th to the 20th; a payment that failed on November
    /// 1st and was paid on the 3rd; November whole; and the card removed on
    /// December's 5th, after which nothing is billed. Each month once.
    async fn three_people_over_two_month_ends(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let acme = Organization::new("Acme".to_owned(), "billing@example.test", None, None);
        acme.save(&conn).await.unwrap();
        let whose = PlanOwner::Organization(acme.uuid.clone());
        let trial = PlanWrite {
            plan: PlanName::Business,
            free_until: Some(at(10, 11, 0)),
            free_why: Some(FreeWhy::Trial),
            standing: Standing::None,
            until: None,
            renews: false,
            billed: Billed::ByHand,
        };
        Plan::set(&whose, trial, SetBy::Server, &conn).await.unwrap();
        assert!(BillingCustomer::record("standin", "cus_acme", &whose, at(10, 5, 0), &conn).await.unwrap());
        let answer = async |standing: Standing, until: Option<NaiveDateTime>, renews: bool, at: NaiveDateTime| {
            let said =
                ProviderAnswer::new(PlanName::Business, standing, until, renews, Billed::ByTheDay, None).unwrap();
            write_provider_answer(&whose, "standin", "cus_acme", Some(&said), at, &conn).await.unwrap();
        };
        answer(Standing::Open, None, true, at(10, 5, 0)).await;

        let fake = Fake::default();
        let invoice = async |month: &str, now: NaiveDateTime| {
            let plan = Plan::find(&whose, &conn).await.unwrap().unwrap();
            let rates = Rates {
                prices: &by_the_day(),
                own_company: None,
            };
            let invoiced = invoice_plan("standin", &fake, rates, &plan, month, now, &conn).await;
            (invoiced, PlanInvoice::find(&whose, month, &conn).await.unwrap())
        };

        // October: its first 10 days free, then three people, four from the
        // 15th to the 20th: 69 seat-days over 31 days, 2.23 seats.
        days_of(
            &acme,
            "2026-10",
            31,
            |day| {
                (
                    if (15..=20).contains(&day) {
                        4
                    } else {
                        3
                    },
                    true,
                )
            },
            &conn,
        )
        .await;
        let (invoiced, october) = invoice("2026-10", at(11, 1, 0)).await;
        assert_eq!(invoiced, Invoiced::Sent);
        let october = october.unwrap();
        assert_eq!(
            (october.seat_days, october.free_days, october.prorated, october.price_cents, october.amount_cents),
            (69, 10, 223, 200, 446)
        );
        assert_eq!(
            description(&october),
            "Business, October 2026: 69 seat-days over the month's 31 days (its first 10 days free), 2.23 seats at $2.00 a seat"
        );
        assert_eq!(october.to_json()["freeWhy"], "trial");

        // Its payment failed as the invoice was made, and was paid two days
        // later: in grace meanwhile, and in effect throughout.
        answer(Standing::Until, Some(at(11, 1, 0)), true, at(11, 1, 1)).await;
        let row = Plan::find(&whose, &conn).await.unwrap().unwrap();
        assert_eq!(row.state_at(at(11, 2, 0), 7), PlanState::PaymentDue);
        answer(Standing::Open, None, true, at(11, 3, 0)).await;
        assert_eq!(Plan::find(&whose, &conn).await.unwrap().unwrap().state_at(at(11, 3, 1), 7), PlanState::Active);

        // November whole: 90 seat-days, three seats.
        days_of(&acme, "2026-11", 30, |_| (3, true), &conn).await;
        let (invoiced, november) = invoice("2026-11", at(12, 1, 0)).await;
        assert_eq!(invoiced, Invoiced::Sent);
        let november = november.unwrap();
        assert_eq!(
            (november.seat_days, november.free_days, november.ended_days, november.prorated, november.amount_cents),
            (90, 0, 0, 300, 600)
        );
        assert_eq!(november.to_json()["freeWhy"], serde_json::Value::Null);

        // The card removed on December's 5th: the plan ends then, and the
        // days after aren't billed.
        let removed = at(12, 5, 12);
        let nothing =
            ProviderAnswer::new(PlanName::Business, Standing::None, None, false, Billed::ByTheDay, None).unwrap();
        write_provider_answer(&whose, "standin", "cus_acme", Some(&nothing), removed, &conn).await.unwrap();
        let row = Plan::find(&whose, &conn).await.unwrap().unwrap();
        assert_eq!((row.standing(), row.until, row.renews), (Standing::Until, Some(removed), false));
        days_of(&acme, "2026-12", 31, |day| (3, day <= 5), &conn).await;
        let new_year = NaiveDate::from_ymd_opt(2027, 1, 1).unwrap().and_hms_opt(0, 0, 0).unwrap();
        let (invoiced, december) = invoice("2026-12", new_year).await;
        assert_eq!(invoiced, Invoiced::Sent);
        let december = december.unwrap();
        assert_eq!(
            (december.seat_days, december.ended_days, december.prorated, december.amount_cents),
            (15, 26, 48, 96)
        );
        assert_eq!(
            description(&december),
            "Business, December 2026: 15 seat-days over the month's 31 days (26 days the plan had ended, not billed), 0.48 seats at $2.00 a seat"
        );

        // Each month once, however often the job runs.
        for (month, now) in [("2026-10", at(11, 2, 0)), ("2026-11", at(12, 2, 0)), ("2026-12", new_year)] {
            assert_eq!(invoice(month, now).await.0, Invoiced::Sent);
        }
        assert_eq!(fake.made(), 3);
    }

    crate::on_each_database!(a_business_over_two_month_ends, 1, three_people_over_two_month_ends);

    #[rocket::async_test]
    async fn no_customer_no_invoice_and_the_seats_job_reads_organizations_billed_on_their_own() {
        let conn = DbPool::for_test().await;
        let msp = msp(&conn).await;
        let whose = PlanOwner::Msp(msp.uuid.clone());
        let write = PlanWrite {
            plan: PlanName::Msp,
            free_until: None,
            free_why: None,
            standing: Standing::Open,
            until: None,
            renews: true,
            billed: Billed::ByTheDay,
        };
        let (_, plan) = Plan::set(&whose, write, SetBy::Operator, &conn).await.unwrap().unwrap();
        assert_eq!(run(&Fake::default(), &plan, &conn).await, Invoiced::NoCustomer);

        // Who the seats job reads: a Business organization with a plan of its
        // own, its seats, and 0 while it's an MSP's client.
        let own = Organization::new("Own".to_owned(), "billing@example.test", None, None);
        own.save(&conn).await.unwrap();
        let mut ana = User::new("ana@example.test", None);
        ana.create(&conn).await.unwrap();
        let mut member = Membership::new(ana.uuid.clone(), own.uuid.clone(), None);
        member.status = MembershipStatus::Confirmed as i32;
        member.save(&conn).await.unwrap();
        let business = |free: NaiveDateTime| PlanWrite {
            plan: PlanName::Business,
            free_until: Some(free),
            free_why: Some(FreeWhy::Trial),
            standing: Standing::None,
            until: None,
            renews: false,
            billed: Billed::ByTheDay,
        };
        Plan::set(&PlanOwner::Organization(own.uuid.clone()), business(at(12, 1, 0)), SetBy::Server, &conn)
            .await
            .unwrap();
        let client = Organization::new("Client".to_owned(), "billing@example.test", None, None);
        client.save(&conn).await.unwrap();
        Plan::set(&PlanOwner::Organization(client.uuid.clone()), business(at(12, 1, 0)), SetBy::Server, &conn)
            .await
            .unwrap();
        take_on(&msp, &client, &conn).await;
        // A client that pays directly is read as its own (DESIGN.md, "Who
        // pays for a client").
        let direct = Organization::new("Direct".to_owned(), "billing@example.test", None, None);
        direct.save(&conn).await.unwrap();
        Plan::set(&PlanOwner::Organization(direct.uuid.clone()), business(at(12, 1, 0)), SetBy::Server, &conn)
            .await
            .unwrap();
        take_on(&msp, &direct, &conn).await;
        MspClient::set_client_pays(&direct.uuid, true, &conn).await.unwrap();
        let mut read = crate::db::models::business_orgs_of_their_own(&conn).await.unwrap();
        read.sort_by_key(|(org, _)| org.to_string());
        let mut expected = vec![(own.uuid.clone(), false), (client.uuid.clone(), true), (direct.uuid.clone(), false)];
        expected.sort_by_key(|(org, _)| org.to_string());
        assert_eq!(read, expected);
        // An organization with no plan of its own, and a family, aren't read.
        assert_eq!(read.len(), 3);
    }

    // An MSP's own company (DESIGN.md, "An MSP's own company").

    /// 50 seats, and one free for every five of them: the defaults.
    fn terms() -> OwnCompanyTerms {
        OwnCompanyTerms::new(true, 50, 5).unwrap()
    }

    /// An MSP whose pool has a card on file, with its own company and another
    /// client, whose readings each test takes a day at a time, with whichever
    /// client is marked then.
    struct Shop {
        msp: Msp,
        own: Organization,
        client: Organization,
        whose: PlanOwner,
        plan: Plan,
    }

    impl Shop {
        /// Made in October 2026, so November isn't its first month.
        async fn open(conn: &DbConn) -> Self {
            Self::made(at(10, 5, 9), None, conn).await
        }

        async fn made(made_at: NaiveDateTime, free_until: Option<NaiveDateTime>, conn: &DbConn) -> Self {
            let mut msp = Msp::new("Northwind IT".to_owned());
            msp.created_at = made_at;
            msp.insert(conn).await.unwrap();
            let mut orgs = Vec::new();
            for name in ["Northwind", "Acme"] {
                let org = Organization::new(name.to_owned(), "billing@example.test", None, None);
                org.save(conn).await.unwrap();
                take_on(&msp, &org, conn).await;
                orgs.push(org);
            }
            let (client, own) = (orgs.pop().unwrap(), orgs.pop().unwrap());
            let (whose, plan) = card_on_file(&PlanOwner::Msp(msp.uuid.clone()), PlanName::Msp, free_until, conn).await;
            Self {
                msp,
                own,
                client,
                whose,
                plan,
            }
        }

        async fn mark(&self, org: Option<&Organization>, conn: &DbConn) {
            MspOwnCompany::set(&self.msp.uuid, org.map(|org| &org.uuid), conn).await.unwrap();
        }

        /// November `day`'s reading of `seats`, recording the mark as it is now.
        async fn read(&self, day: u32, seats: &[(&Organization, i32)], conn: &DbConn) {
            let marked = MspOwnCompany::find(&self.msp.uuid, conn).await.unwrap();
            let rows = seats
                .iter()
                .map(|(org, seats)| ClientSeats {
                    msp_uuid: self.msp.uuid.clone(),
                    org_uuid: org.uuid.clone(),
                    day: format!("2026-11-{day:02}"),
                    seats: *seats,
                    org_name: org.name.clone(),
                    own_company: marked.as_ref() == Some(&org.uuid),
                    in_effect: true,
                })
                .collect();
            ClientSeats::record(rows, conn).await.unwrap();
        }

        /// November's readings: the own company's seats every day, and the
        /// client's `each`, with one more on its last `extra` days.
        async fn read_month(&self, own: i32, each: i32, extra: u32, conn: &DbConn) {
            for day in 1..=30 {
                let client = each + i32::from(day > 30 - extra);
                self.read(day, &[(&self.own, own), (&self.client, client)], conn).await;
            }
        }

        /// November's invoice, made now with `terms`: the billed seat-days,
        /// the free ones, the billed prorated seats, and the amount.
        async fn bill(&self, terms: Option<OwnCompanyTerms>, conn: &DbConn) -> (i64, i64, i64, i64) {
            assert_eq!(run_with(&Fake::default(), &self.plan, terms, conn).await, Invoiced::Sent);
            let row = PlanInvoice::find(&self.whose, "2026-11", conn).await.unwrap().unwrap();
            (row.seat_days, row.own_free_seat_days, row.prorated, row.amount_cents)
        }
    }

    #[rocket::async_test]
    async fn the_own_companys_seats_are_free_from_exactly_the_number_of_the_others() {
        // The other client at 49.97, 50.00, and 50.03 seats, beside 10 of its own.
        for (each, extra, expected) in
            [(49, 29, (1499 + 300, 0, 5997, 8996)), (50, 0, (1500, 300, 5000, 7500)), (50, 1, (1501, 300, 5003, 7505))]
        {
            let conn = DbPool::for_test().await;
            let shop = Shop::open(&conn).await;
            shop.mark(Some(&shop.own), &conn).await;
            shop.read_month(10, each, extra, &conn).await;
            assert_eq!(shop.bill(Some(terms()), &conn).await, expected, "{each} and {extra}");
        }
    }

    #[rocket::async_test]
    async fn the_own_companys_seats_never_count_toward_the_number() {
        let conn = DbPool::for_test().await;
        let shop = Shop::open(&conn).await;
        shop.mark(Some(&shop.own), &conn).await;
        // 49.97 seats, and 500 of its own.
        shop.read_month(500, 49, 29, &conn).await;
        let (billed, free, ..) = shop.bill(Some(terms()), &conn).await;
        assert_eq!((billed, free), (1499 + 15_000, 0));
    }

    #[rocket::async_test]
    async fn seats_over_the_cap_are_billed_and_the_cap_rounds_down_to_a_seat_day() {
        let conn = DbPool::for_test().await;
        let shop = Shop::open(&conn).await;
        shop.mark(Some(&shop.own), &conn).await;
        // 51.37 seats: 1541 seat-days, so at most 308 free (1541 / 5 = 308.2)
        // of its own company's 360. The other 52 are billed.
        shop.read_month(12, 51, 11, &conn).await;
        assert_eq!(shop.bill(Some(terms()), &conn).await, (1541 + 52, 308, 5310, 7965));
    }

    #[rocket::async_test]
    async fn the_invoice_has_the_free_seats_as_a_line_at_zero() {
        let conn = DbPool::for_test().await;
        let shop = Shop::open(&conn).await;
        shop.mark(Some(&shop.own), &conn).await;
        // 450 seats and 60 of its own: 510 pick the $1.25 tier, for the 450
        // billed. Alone, the 450 would have been at $1.50.
        shop.read_month(60, 450, 0, &conn).await;
        let fake = Fake::default();
        assert_eq!(run_with(&fake, &shop.plan, Some(terms()), &conn).await, Invoiced::Sent);
        let row = PlanInvoice::find(&shop.whose, "2026-11", &conn).await.unwrap().unwrap();
        assert_eq!((row.price_cents, row.amount_cents), (125, 56_250));
        assert_eq!((row.own_free_prorated(), row.pool_prorated()), (6000, 51_000));
        assert_eq!(
            fake.lines.lock().unwrap().get(&row.key()).unwrap(),
            &vec![
                (
                    "MSP seat pool, November 2026: 13500 seat-days over the month's 30 days, 450.00 seats at $1.25 a seat, the price for 510.00 seats with your own company's free ones".to_owned(),
                    56_250,
                ),
                (
                    "Your own company, November 2026: 1800 seat-days over the month's 30 days, 60.00 seats at $0.00 a seat".to_owned(),
                    0,
                ),
            ]
        );
    }

    #[rocket::async_test]
    async fn a_mark_made_changed_or_cleared_partway_means_nobodys_seats_are_free() {
        for what in ["made", "changed", "cleared"] {
            let conn = DbPool::for_test().await;
            let shop = Shop::open(&conn).await;
            let other = Organization::new("Baker".to_owned(), "billing@example.test", None, None);
            other.save(&conn).await.unwrap();
            take_on(&shop.msp, &other, &conn).await;
            if what != "made" {
                shop.mark(Some(&shop.own), &conn).await;
            }
            for day in 1..=30 {
                match (what, day) {
                    ("made", 2) => shop.mark(Some(&shop.own), &conn).await,
                    ("changed", 30) => shop.mark(Some(&other), &conn).await,
                    ("cleared", 30) => shop.mark(None, &conn).await,
                    _ => {}
                }
                shop.read(day, &[(&shop.own, 10), (&shop.client, 100), (&other, 10)], &conn).await;
            }
            // Marking it again after the month changes nothing about it.
            shop.mark(Some(&shop.own), &conn).await;
            let (billed, free, ..) = shop.bill(Some(terms()), &conn).await;
            assert_eq!((billed, free), (3600, 0), "{what}");
        }
    }

    #[rocket::async_test]
    async fn marking_a_client_later_never_changes_a_past_month() {
        let conn = DbPool::for_test().await;
        let shop = Shop::open(&conn).await;
        shop.read_month(10, 100, 0, &conn).await;
        // It's marked before the month is billed, and nothing is free.
        shop.mark(Some(&shop.own), &conn).await;
        let (billed, free, ..) = shop.bill(Some(terms()), &conn).await;
        assert_eq!((billed, free), (3300, 0));
    }

    #[rocket::async_test]
    async fn a_marked_client_that_leaves_or_moves_partway_loses_the_mark_and_isnt_free() {
        for moves in [false, true] {
            let conn = DbPool::for_test().await;
            let shop = Shop::open(&conn).await;
            let new_msp = msp(&conn).await;
            shop.mark(Some(&shop.own), &conn).await;
            for day in 1..=15 {
                shop.read(day, &[(&shop.own, 10), (&shop.client, 100)], &conn).await;
            }
            let mut client = MspClient::find_by_org(&shop.own.uuid, &conn).await.unwrap();
            MspClient::find_by_org(&shop.own.uuid, &conn).await.unwrap().delete(&conn).await.unwrap();
            assert_eq!(MspOwnCompany::find(&shop.msp.uuid, &conn).await.unwrap(), None);
            if moves {
                // As moving does: it joins the new MSP with a code, and its
                // mark doesn't come with it.
                client.msp_uuid = new_msp.uuid.clone();
                client.joined_with_code = true;
                client.insert(&conn).await.unwrap();
                assert_eq!(MspOwnCompany::find(&new_msp.uuid, &conn).await.unwrap(), None);
                // A mark the new MSP saves for it is the new MSP's, never the old one's.
                MspOwnCompany::set(&new_msp.uuid, Some(&shop.own.uuid), &conn).await.unwrap();
                assert_eq!(MspOwnCompany::find(&new_msp.uuid, &conn).await.unwrap().as_ref(), Some(&shop.own.uuid));
                assert_eq!(MspOwnCompany::find(&shop.msp.uuid, &conn).await.unwrap(), None);
                // And while it pays directly, a mark counts for nothing.
                MspClient::set_client_pays(&shop.own.uuid, true, &conn).await.unwrap();
                assert_eq!(MspOwnCompany::find(&new_msp.uuid, &conn).await.unwrap(), None);
            }
            for day in 16..=30 {
                shop.read(day, &[(&shop.client, 100)], &conn).await;
            }
            let (billed, free, ..) = shop.bill(Some(terms()), &conn).await;
            assert_eq!((billed, free), (3000 + 150, 0), "moves: {moves}");
        }
    }

    #[rocket::async_test]
    async fn with_the_setting_at_0_or_plans_not_enforced_the_month_is_billed_as_before() {
        assert_eq!(OwnCompanyTerms::new(true, 0, 5), None);
        assert_eq!(OwnCompanyTerms::new(false, 50, 5), None);
        // Never a month with no cap.
        assert_eq!(OwnCompanyTerms::new(true, 50, 0), None);
        // A test's server doesn't enforce plans, as by default.
        assert_eq!(OwnCompanyTerms::from_config(), None);
        for off in [OwnCompanyTerms::new(true, 0, 5), OwnCompanyTerms::new(false, 50, 5)] {
            let conn = DbPool::for_test().await;
            let shop = Shop::open(&conn).await;
            shop.mark(Some(&shop.own), &conn).await;
            shop.read_month(10, 100, 0, &conn).await;
            let fake = Fake::default();
            assert_eq!(run_with(&fake, &shop.plan, off, &conn).await, Invoiced::Sent);
            let row = PlanInvoice::find(&shop.whose, "2026-11", &conn).await.unwrap().unwrap();
            assert_eq!((row.seat_days, row.own_free_seat_days, row.amount_cents), (3300, 0, 16_500));
            assert_eq!(
                fake.lines.lock().unwrap().get(&row.key()).unwrap(),
                &vec![(
                    "MSP seat pool, November 2026: 3300 seat-days over the month's 30 days, 110.00 seats at $1.50 a seat"
                        .to_owned(),
                    16_500
                )]
            );
        }
    }

    #[rocket::async_test]
    async fn in_the_msps_first_month_the_mark_counts_from_the_day_its_client_was_added() {
        // Whether the MSP was made in November, the day its own company was
        // added, the day it was marked, and whether its seats are free.
        for (made, added, marked, free) in [
            (at(11, 2, 9), 5, 5, true),
            // Marked after its first day.
            (at(11, 2, 9), 5, 6, false),
            // Not the MSP's first month, so it needed all of it.
            (at(10, 31, 23), 5, 5, false),
        ] {
            let conn = DbPool::for_test().await;
            let shop = Shop::made(made, None, &conn).await;
            for day in 2..=30 {
                if day == marked {
                    shop.mark(Some(&shop.own), &conn).await;
                }
                if day < added {
                    shop.read(day, &[(&shop.client, 100)], &conn).await;
                } else {
                    shop.read(day, &[(&shop.own, 10), (&shop.client, 100)], &conn).await;
                }
            }
            let (billed, own_free, ..) = shop.bill(Some(terms()), &conn).await;
            let expected = if free {
                (2900, 260)
            } else {
                (2900 + 260, 0)
            };
            assert_eq!((billed, own_free), expected, "{made}, added {added}, marked {marked}");
        }
    }

    #[rocket::async_test]
    async fn in_the_first_month_too_a_mark_on_another_client_first_means_nobodys_seats_are_free() {
        let conn = DbPool::for_test().await;
        let shop = Shop::made(at(11, 1, 9), None, &conn).await;
        shop.mark(Some(&shop.client), &conn).await;
        for day in 1..=4 {
            shop.read(day, &[(&shop.client, 100)], &conn).await;
        }
        // Its own company is added on the 5th, and marked since.
        shop.mark(Some(&shop.own), &conn).await;
        for day in 5..=30 {
            shop.read(day, &[(&shop.own, 10), (&shop.client, 100)], &conn).await;
        }
        let (billed, free, ..) = shop.bill(Some(terms()), &conn).await;
        assert_eq!((billed, free), (3260, 0));
    }

    #[rocket::async_test]
    async fn a_day_with_no_reading_takes_nothing_from_the_mark_and_counts_as_it_does_for_seats() {
        let conn = DbPool::for_test().await;
        let shop = Shop::open(&conn).await;
        shop.mark(Some(&shop.own), &conn).await;
        // No reading on the 1st, which counts none, or on the 10th and 11th,
        // which count the lower of the days either side.
        for day in (2..=9).chain(12..=30) {
            let (own, client) = if day < 10 {
                (8, 60)
            } else {
                (10, 70)
            };
            shop.read(day, &[(&shop.own, own), (&shop.client, client)], &conn).await;
        }
        let others = 10 * 60 + 19 * 70;
        assert_eq!(others, 1930);
        let (billed, free, ..) = shop.bill(Some(terms()), &conn).await;
        assert_eq!((billed, free), (others, 10 * 8 + 19 * 10));
    }

    #[rocket::async_test]
    async fn only_the_days_that_are_billed_count_toward_the_number_and_the_mark_needs_them_all() {
        // Free until the 16th: 15 days are billed, so it takes 100 seats on
        // each to come to 50. The last was marked on the billed days alone.
        for (each, from, expected) in [(100, 1, (1500, 150)), (99, 1, (1485 + 150, 0)), (100, 16, (1500 + 150, 0))] {
            let conn = DbPool::for_test().await;
            let shop = Shop::made(at(10, 5, 9), Some(at(11, 16, 0)), &conn).await;
            for day in 1..=30 {
                if day == from {
                    shop.mark(Some(&shop.own), &conn).await;
                }
                shop.read(day, &[(&shop.own, 10), (&shop.client, each)], &conn).await;
            }
            let (billed, free, ..) = shop.bill(Some(terms()), &conn).await;
            assert_eq!((billed, free), expected, "{each} from the {from}");
        }
    }

    #[rocket::async_test]
    async fn an_invoice_already_made_never_changes_whatever_happens_to_the_mark_the_settings_or_the_readings() {
        for (sent, with_free) in [(true, true), (false, true), (true, false), (false, false)] {
            let conn = DbPool::for_test().await;
            let shop = Shop::open(&conn).await;
            if with_free {
                shop.mark(Some(&shop.own), &conn).await;
            }
            shop.read_month(10, 100, 0, &conn).await;
            let fake = Fake::default();
            if !sent {
                fake.fail_before.store(1, Ordering::SeqCst);
            }
            let first = run_with(&fake, &shop.plan, Some(terms()), &conn).await;
            assert_eq!(first == Invoiced::Sent, sent);
            let row = PlanInvoice::find(&shop.whose, "2026-11", &conn).await.unwrap().unwrap();
            assert_eq!(row.own_free_seat_days > 0, with_free);
            // Everything it was worked out from changes.
            let (mark, changed) = if with_free {
                (None, None)
            } else {
                (Some(&shop.own), OwnCompanyTerms::new(true, 1, 1))
            };
            shop.mark(mark, &conn).await;
            shop.read_month(40, 70, 0, &conn).await;
            assert_eq!(run_with(&fake, &shop.plan, changed, &conn).await, Invoiced::Sent);
            let again = PlanInvoice::find(&shop.whose, "2026-11", &conn).await.unwrap().unwrap();
            assert_eq!(
                (again.uuid, again.seat_days, again.own_free_seat_days, again.amount_cents),
                (row.uuid.clone(), row.seat_days, row.own_free_seat_days, row.amount_cents)
            );
            assert_eq!(fake.made(), 1);
            let lines = fake.lines.lock().unwrap().get(&row.key()).cloned().unwrap();
            assert_eq!(
                lines.len(),
                if with_free {
                    2
                } else {
                    1
                }
            );
            assert_eq!(lines[0], (description(&row), row.amount_cents));
        }
    }

    #[rocket::async_test]
    async fn an_organizations_own_plan_never_has_an_own_company() {
        let conn = DbPool::for_test().await;
        let org = Organization::new("Acme".to_owned(), "billing@example.test", None, None);
        org.save(&conn).await.unwrap();
        let whose = PlanOwner::Organization(org.uuid.clone());
        let rows = (1..=30).map(|day| OrgSeats {
            org_uuid: org.uuid.clone(),
            day: format!("2026-11-{day:02}"),
            seats: 100,
            in_effect: true,
        });
        OrgSeats::record(rows.collect(), &conn).await.unwrap();
        let (_, plan) = card_on_file(&whose, PlanName::Business, None, &conn).await;
        assert_eq!(run_with(&Fake::default(), &plan, OwnCompanyTerms::new(true, 1, 1), &conn).await, Invoiced::Sent);
        let row = PlanInvoice::find(&whose, "2026-11", &conn).await.unwrap().unwrap();
        assert_eq!((row.seat_days, row.own_free_seat_days, row.amount_cents), (3000, 0, 20_000));
    }

    /// Numbers that are the same on every run (xorshift64*).
    struct Generated(u64);

    impl Generated {
        /// From `from` through `to`.
        fn pick(&mut self, from: i64, to: i64) -> i64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            let drawn = i64::try_from(self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33).unwrap();
            from + drawn % (to - from + 1)
        }
    }

    /// Across generated pools, months, free periods, terms, and prices, the
    /// month with free seats never costs more than without. The other choice,
    /// the billed seats alone picking the price, does for some of them.
    #[test]
    fn free_seats_never_make_a_bill_go_up() {
        let all_prices = [
            "1:1.50,500:1.25,2500:1.00",
            "1:2.00",
            "1:10.00,50:5.00,60:4.99,100:0.01",
            // A price that goes up with size, which a setting may say.
            "1:1.00,60:3.00,200:2.00,600:4.00",
        ]
        .map(prices);
        let mut generated = Generated(0x9E37_79B9_7F4A_7C15);
        let mut pick = |from: i64, to: i64| generated.pick(from, to);
        let (mut with_free, mut other_choice_costs_more) = (0, 0);
        for pool in 0..2_000 {
            let month = ["2026-02", "2028-02", "2026-11", "2026-12"][usize::try_from(pick(0, 3)).unwrap()];
            let first = parse_month(month).unwrap();
            let days = (next_month(first) - first).num_days();
            // Sizes near where the prices change, as well as any.
            let size = [49, 60, 100, 199, 499, 600, 2499][usize::try_from(pick(0, 6)).unwrap()];
            let clients = pick(1, 6);
            let own = pick(0, clients);
            let mut readings = Vec::new();
            let missing = pick(0, days * 2);
            let seats: Vec<i64> = (0..=clients).map(|_| (size / clients + pick(0, 12) - 6).max(0)).collect();
            for day in 1..=days {
                if day == missing {
                    continue;
                }
                for client in 0..=clients {
                    let count = &seats[usize::try_from(client).unwrap()];
                    readings.push(DayReading {
                        org: format!("client-{client}").into(),
                        day: format!("{month}-{day:02}"),
                        seats: (count + pick(0, 2) - 1).max(0),
                        name: format!("Client {client}"),
                        own_company: client == own,
                        in_effect: true,
                    });
                }
            }
            let free_until = (pick(0, 3) == 0).then(|| {
                let day = u32::try_from(pick(1, 28)).unwrap();
                first.and_hms_opt(0, 0, 0).unwrap() + chrono::TimeDelta::days(i64::from(day))
            });
            let terms = OwnCompanyTerms::new(true, pick(1, 120), pick(1, 8)).unwrap();
            let rule = OwnCompanyRule {
                terms,
                new_msp: false,
            };
            let without = month_to_invoice(month, &readings, free_until, None).unwrap();
            let with = month_to_invoice(month, &readings, free_until, Some(rule)).unwrap();
            assert_eq!(with.seat_days + with.own_free_seat_days, without.seat_days, "pool {pool}");
            assert!(with.own_free_seat_days >= 0 && with.seat_days >= 0, "pool {pool}");
            for prices in &all_prices {
                let (price, amount) = prices.charge(&without).unwrap();
                let (price_with, amount_with) = prices.charge(&with).unwrap();
                assert!(amount_with <= amount, "pool {pool}: {amount_with} with, {amount} without, {with:?}");
                assert_eq!(price_with, price, "pool {pool}");
                // Decision 9's rounding still holds: the pool's prorated seats,
                // rounded up, pick the price, and the prorated seats are billed at it.
                assert_eq!(price, prices.price_for(hundredths(without.seat_days, days)), "pool {pool}");
                assert_eq!(Some(amount_with), amount_cents(hundredths(with.seat_days, days), price), "pool {pool}");
                if amount_cents(with.prorated, prices.price_for(with.prorated)).unwrap() > amount {
                    other_choice_costs_more += 1;
                }
            }
            if with.own_free_seat_days > 0 {
                with_free += 1;
            }
        }
        assert!(with_free > 500, "{with_free} pools had free seats");
        assert!(other_choice_costs_more > 50, "{other_choice_costs_more} bills would have gone up");
    }
}
