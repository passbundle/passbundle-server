// Keykeeper: what the server keeps to learn who has paid (DESIGN.md, "Plans
// and billing", "Learning who has paid"): the ids of the provider's webhooks,
// whose plan each of the provider's customers pays for, and the provider's
// answers, written to `plans`. Only `src/keykeeper_billing` calls this, and
// only where PLANS_ENFORCED and BILLING_PROVIDER are both set.

use chrono::NaiveDateTime;
use diesel::prelude::*;

use crate::{
    CONFIG,
    api::ApiResult,
    db::{
        DbConn, DbConnInner,
        keykeeper_schema::{billing_customers, billing_events, plans},
    },
    error::MapResult,
    keykeeper_billing::plain_id,
};

use super::{
    Billed, FreeWhy, MspId, OrganizationId, Plan, PlanName, PlanOwner, SetBy, Standing, UserId,
    keykeeper_plans::{find_row, writing_plan},
};

type Query<T> = Result<T, diesel::result::Error>;

/// What a provider says about a customer now (the fifth call), checked to fit
/// together before it's anything.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderAnswer {
    pub plan: PlanName,
    pub standing: Standing,
    /// Good through this moment, with `standing` `until`, and only then.
    pub until: Option<NaiveDateTime>,
    pub renews: bool,
    pub billed: Billed,
    /// The provider's id for what's paid, which means nothing outside it.
    pub subscription: Option<String>,
}

impl ProviderAnswer {
    /// None when the parts don't fit together, as the operator's route refuses
    /// a plan that doesn't (`PlanWrite::refusal`).
    pub fn new(
        plan: PlanName,
        standing: Standing,
        until: Option<NaiveDateTime>,
        renews: bool,
        billed: Billed,
        subscription: Option<String>,
    ) -> Option<Self> {
        if (standing == Standing::Until) != until.is_some() {
            return None;
        }
        if subscription.as_deref().is_some_and(|id| !plain_id(id)) {
            return None;
        }
        Some(Self {
            plan,
            standing,
            until,
            renews,
            billed,
            subscription,
        })
    }
}

/// The ids of the provider's webhooks, so a repeat is dropped.
pub struct BillingEvent;

impl BillingEvent {
    /// Records a webhook's id, with the customer a look is owed for, if any.
    /// False when the id was there already: a repeat, which is dropped.
    pub async fn record(
        provider: &str,
        event_id: &str,
        pending_customer: Option<&str>,
        received_at: NaiveDateTime,
        conn: &DbConn,
    ) -> ApiResult<bool> {
        conn.run(move |conn| {
            let inserted = diesel::insert_into(billing_events::table)
                .values((
                    billing_events::provider.eq(provider),
                    billing_events::event_id.eq(event_id),
                    billing_events::pending_customer.eq(pending_customer),
                    billing_events::received_at.eq(received_at),
                ))
                .execute(conn);
            match inserted {
                Ok(_) => Ok(true),
                Err(diesel::result::Error::DatabaseError(diesel::result::DatabaseErrorKind::UniqueViolation, _)) => {
                    Ok(false)
                }
                Err(e) => Err(e),
            }
            .map_res("Error recording a billing event")
        })
        .await
    }

    /// The customers a look is still owed for, each with when the first of
    /// their webhooks came.
    pub async fn pending(provider: &str, conn: &DbConn) -> ApiResult<Vec<(String, NaiveDateTime)>> {
        let rows = conn
            .run(move |conn| {
                billing_events::table
                    .filter(billing_events::provider.eq(provider))
                    .filter(billing_events::pending_customer.is_not_null())
                    .select((billing_events::pending_customer.assume_not_null(), billing_events::received_at))
                    .load::<(String, NaiveDateTime)>(conn)
                    .map_res("Error loading the billing events owed a look")
            })
            .await?;
        let mut first: std::collections::BTreeMap<String, NaiveDateTime> = std::collections::BTreeMap::new();
        for (customer, received_at) in rows {
            first.entry(customer).and_modify(|since| *since = (*since).min(received_at)).or_insert(received_at);
        }
        Ok(first.into_iter().collect())
    }

    /// Whether webhook `event_id` is still owed a look: no look about its
    /// customer has asked the provider since it came.
    pub async fn owed(provider: &str, event_id: &str, conn: &DbConn) -> ApiResult<bool> {
        conn.run(move |conn| {
            diesel::select(diesel::dsl::exists(
                billing_events::table
                    .filter(billing_events::provider.eq(provider))
                    .filter(billing_events::event_id.eq(event_id))
                    .filter(billing_events::pending_customer.is_not_null()),
            ))
            .get_result(conn)
            .map_res("Error reading whether a billing event is owed a look")
        })
        .await
    }

    /// Keykeeper: whether any webhook about `customer` is still owed a look.
    pub async fn owed_for(provider: &str, customer: &str, conn: &DbConn) -> ApiResult<bool> {
        conn.run(move |conn| {
            diesel::select(diesel::dsl::exists(
                billing_events::table
                    .filter(billing_events::provider.eq(provider))
                    .filter(billing_events::pending_customer.eq(customer)),
            ))
            .get_result(conn)
            .map_res("Error reading whether a customer's webhooks are owed a look")
        })
        .await
    }

    /// The provider was asked about `customer` at `asked_at` and answered: no
    /// look is owed for the webhooks about them that came by then. One that
    /// came later is still owed one, since the answer may be from before
    /// what it says changed.
    pub async fn answered(provider: &str, customer: &str, asked_at: NaiveDateTime, conn: &DbConn) -> ApiResult<()> {
        conn.run(move |conn| {
            diesel::update(
                billing_events::table
                    .filter(billing_events::provider.eq(provider))
                    .filter(billing_events::pending_customer.eq(customer))
                    .filter(billing_events::received_at.le(asked_at)),
            )
            .set(billing_events::pending_customer.eq(None::<String>))
            .execute(conn)
            .map(|_| ())
            .map_res("Error noting a billing event's look")
        })
        .await
    }

    /// Clears the ids of webhooks that came before `before`.
    pub async fn clear_before(before: NaiveDateTime, conn: &DbConn) -> ApiResult<usize> {
        conn.run(move |conn| {
            diesel::delete(billing_events::table.filter(billing_events::received_at.lt(before)))
                .execute(conn)
                .map_res("Error clearing old billing events")
        })
        .await
    }
}

/// Whose plan each of the provider's customers pays for. The server's own
/// record: written when it first asks the provider for a page to pay, and
/// never from what a provider or a webhook says.
pub struct BillingCustomer;

type OwnerColumns = (Option<UserId>, Option<OrganizationId>, Option<MspId>);

fn owner_columns(whose: &PlanOwner) -> OwnerColumns {
    match whose {
        PlanOwner::User(id) => (Some(id.clone()), None, None),
        PlanOwner::Organization(id) => (None, Some(id.clone()), None),
        PlanOwner::Msp(id) => (None, None, Some(id.clone())),
    }
}

fn customer_of(conn: &mut DbConnInner, provider: &str, whose: &PlanOwner) -> Query<Option<String>> {
    let mine = billing_customers::table.filter(billing_customers::provider.eq(provider));
    match whose {
        PlanOwner::User(id) => {
            mine.filter(billing_customers::user_uuid.eq(id)).select(billing_customers::customer).first::<String>(conn)
        }
        PlanOwner::Organization(id) => {
            mine.filter(billing_customers::org_uuid.eq(id)).select(billing_customers::customer).first::<String>(conn)
        }
        PlanOwner::Msp(id) => {
            mine.filter(billing_customers::msp_uuid.eq(id)).select(billing_customers::customer).first::<String>(conn)
        }
    }
    .optional()
}

impl BillingCustomer {
    /// The provider's customer for `whose` plan, if it has one.
    pub async fn of(provider: &str, whose: &PlanOwner, conn: &DbConn) -> ApiResult<Option<String>> {
        conn.run(move |conn| customer_of(conn, provider, whose).map_res("Error loading a billing customer")).await
    }

    /// Whose plan `customer` pays for. None: nobody this server knows.
    pub async fn whose(provider: &str, customer: &str, conn: &DbConn) -> ApiResult<Option<PlanOwner>> {
        conn.run(move |conn| {
            billing_customers::table
                .filter(billing_customers::provider.eq(provider))
                .filter(billing_customers::customer.eq(customer))
                .select((billing_customers::user_uuid, billing_customers::org_uuid, billing_customers::msp_uuid))
                .first::<OwnerColumns>(conn)
                .optional()
                .map(|found| {
                    found.and_then(|owner| match owner {
                        (Some(user), None, None) => Some(PlanOwner::User(user)),
                        (None, Some(org), None) => Some(PlanOwner::Organization(org)),
                        (None, None, Some(msp)) => Some(PlanOwner::Msp(msp)),
                        _ => None,
                    })
                })
                .map_res("Error loading whose plan a billing customer pays for")
        })
        .await
    }

    /// Records that `customer` pays for `whose` plan. False when either is
    /// taken already: the customer pays for another plan, or the plan has
    /// another customer.
    pub async fn record(
        provider: &str,
        customer: &str,
        whose: &PlanOwner,
        created_at: NaiveDateTime,
        conn: &DbConn,
    ) -> ApiResult<bool> {
        let (user_uuid, org_uuid, msp_uuid) = owner_columns(whose);
        conn.run(move |conn| {
            let inserted = diesel::insert_into(billing_customers::table)
                .values((
                    billing_customers::provider.eq(provider),
                    billing_customers::customer.eq(customer),
                    billing_customers::user_uuid.eq(user_uuid),
                    billing_customers::org_uuid.eq(org_uuid),
                    billing_customers::msp_uuid.eq(msp_uuid),
                    billing_customers::created_at.eq(created_at),
                ))
                .execute(conn);
            match inserted {
                Ok(_) => Ok(true),
                Err(diesel::result::Error::DatabaseError(diesel::result::DatabaseErrorKind::UniqueViolation, _)) => {
                    Ok(false)
                }
                Err(e) => Err(e),
            }
            .map_res("Error recording a billing customer")
        })
        .await
    }
}

/// Writes a provider's answer about `customer` to `whose` plan, as asked at
/// `at`, and says whether what the plan gives changed.
///
/// - An answer that something is or was paid (a standing of `until` or
///   `open`) is the plan now: its name, standing, date, whether it renews, and
///   how it's billed, set by the provider, with the provider's ids. A free
///   period the server or the operator gave stays.
/// - An answer that nothing is paid (no answer, or a standing of `none`)
///   ends only a plan the provider set. A trial the server gave, or a plan the
///   operator set by hand, stands, and a person or an organization with no
///   plan still has none.
///
/// Either way `checked_at` says when the provider last answered. The row is
/// read and written with the plan's lock held (`writing_plan`), so an
/// operator's save or the plans' clock at the same moment waits its turn.
fn write_answer(
    conn: &mut DbConnInner,
    whose: &PlanOwner,
    provider: &str,
    customer: &str,
    answer: Option<&ProviderAnswer>,
    at: NaiveDateTime,
) -> Query<bool> {
    writing_plan(conn, whose, |conn| {
        let old = find_row(conn, whose)?;
        let paid = answer.filter(|answer| answer.standing != Standing::None);
        let provider_set = |row: &Plan| row.set_by == SetBy::Provider.as_str();
        let (plan, standing, until, renews, billed, subscription) = match (paid, &old) {
            (Some(answer), _) => (
                answer.plan.as_str().to_owned(),
                answer.standing,
                answer.until,
                answer.renews,
                answer.billed.as_str().to_owned(),
                answer.subscription.clone(),
            ),
            // Keykeeper: the plan ends when it was last in effect, which for
            // a plan with nothing on file any more (a card removed from a plan
            // billed by the day) is the moment that's first seen. A later read
            // finds the same end, so the 30 days after it stay where they are.
            (None, Some(row)) if provider_set(row) => {
                let ended = row.last_in_effect(at, CONFIG.plan_grace_days());
                (
                    answer.map_or_else(|| row.plan.clone(), |answer| answer.plan.as_str().to_owned()),
                    if ended.is_some() {
                        Standing::Until
                    } else {
                        Standing::None
                    },
                    ended,
                    false,
                    answer.map_or_else(|| row.billed.clone(), |answer| answer.billed.as_str().to_owned()),
                    answer.and_then(|answer| answer.subscription.clone()),
                )
            }
            (None, Some(row)) => {
                diesel::update(plans::table.filter(plans::uuid.eq(&row.uuid)))
                    .set(plans::checked_at.eq(at))
                    .execute(conn)?;
                return Ok(false);
            }
            (None, None) => return Ok(false),
        };
        let Some(row) = old else {
            let (user_uuid, org_uuid, msp_uuid) = owner_columns(whose);
            diesel::insert_into(plans::table)
                .values((
                    plans::uuid.eq(crate::util::get_uuid()),
                    plans::user_uuid.eq(user_uuid),
                    plans::org_uuid.eq(org_uuid),
                    plans::msp_uuid.eq(msp_uuid),
                    plans::plan.eq(&plan),
                    plans::free_until.eq(None::<NaiveDateTime>),
                    plans::free_why.eq(None::<String>),
                    plans::standing.eq(standing.as_str()),
                    plans::until.eq(until),
                    plans::renews.eq(renews),
                    plans::billed.eq(&billed),
                    plans::set_by.eq(SetBy::Provider.as_str()),
                    plans::provider.eq(provider),
                    plans::provider_customer.eq(customer),
                    plans::provider_subscription.eq(&subscription),
                    plans::checked_at.eq(at),
                    plans::updated_at.eq(at),
                ))
                .execute(conn)?;
            return Ok(true);
        };
        // Keykeeper: a plan the operator recorded as paid through a date (paid
        // by hand, before billing by the day) that billing by the day takes
        // over keeps that date as free time, so the month job never bills a
        // day that was paid for already: not in the month it takes over, nor
        // in the month before, which the job invoices until it has.
        let paid_by_hand = paid
            .filter(|answer| answer.billed == Billed::ByTheDay)
            .and(row.until)
            .filter(|_| row.set_by == SetBy::Operator.as_str() && row.standing() == Standing::Until)
            .filter(|paid_through| row.free_until.is_none_or(|free_until| free_until < *paid_through));
        if let Some(paid_through) = paid_by_hand {
            diesel::update(plans::table.filter(plans::uuid.eq(&row.uuid)))
                .set((plans::free_until.eq(Some(paid_through)), plans::free_why.eq(Some(FreeWhy::Paid.as_str()))))
                .execute(conn)?;
        }
        let changed = paid_by_hand.is_some()
            || row.plan != plan
            || row.standing() != standing
            || row.until != until
            || row.renews != renews
            || row.billed != billed;
        diesel::update(plans::table.filter(plans::uuid.eq(&row.uuid)))
            .set((
                plans::plan.eq(&plan),
                plans::standing.eq(standing.as_str()),
                plans::until.eq(until),
                plans::renews.eq(renews),
                plans::billed.eq(&billed),
                plans::set_by.eq(SetBy::Provider.as_str()),
                plans::provider.eq(provider),
                plans::provider_customer.eq(customer),
                plans::provider_subscription.eq(&subscription),
                plans::checked_at.eq(at),
            ))
            .execute(conn)?;
        if changed || row.set_by != SetBy::Provider.as_str() {
            diesel::update(plans::table.filter(plans::uuid.eq(&row.uuid)))
                .set(plans::updated_at.eq(at))
                .execute(conn)?;
        }
        Ok(changed)
    })
}

/// See `write_answer`. Only the server calls this, with what the provider
/// answered when it asked: no request writes a plan from what it says.
pub async fn write_provider_answer(
    whose: &PlanOwner,
    provider: &str,
    customer: &str,
    answer: Option<&ProviderAnswer>,
    at: NaiveDateTime,
    conn: &DbConn,
) -> ApiResult<bool> {
    conn.run(move |conn| {
        write_answer(conn, whose, provider, customer, answer, at).map_res("Error writing a provider's answer")
    })
    .await
}

/// Every plan `provider` set, with its customer, when the provider last
/// answered about it, and when it's good through: what the billing job
/// decides whether to look at again from.
pub async fn plans_a_provider_set(
    provider: &str,
    conn: &DbConn,
) -> ApiResult<Vec<(PlanOwner, String, Option<NaiveDateTime>, Option<NaiveDateTime>)>> {
    conn.run(move |conn| {
        plans::table
            .filter(plans::set_by.eq(SetBy::Provider.as_str()))
            .filter(plans::provider.eq(provider))
            .filter(plans::provider_customer.is_not_null())
            .load::<Plan>(conn)
            .map(|rows| {
                rows.into_iter()
                    .filter_map(|row| {
                        let whose = match (row.user_uuid, row.org_uuid, row.msp_uuid) {
                            (Some(user), None, None) => PlanOwner::User(user),
                            (None, Some(org), None) => PlanOwner::Organization(org),
                            (None, None, Some(msp)) => PlanOwner::Msp(msp),
                            _ => return None,
                        };
                        Some((whose, row.provider_customer?, row.checked_at, row.until))
                    })
                    .collect()
            })
            .map_res("Error loading the plans a provider set")
    })
    .await
}

#[cfg(all(test, sqlite))]
mod tests {
    use chrono::TimeDelta;

    use super::*;
    use crate::db::{
        DbPool,
        models::{FreeWhy, Organization, PlanState, PlanWrite, Terms, User},
    };

    fn noon() -> NaiveDateTime {
        chrono::NaiveDate::from_ymd_opt(2027, 3, 1).unwrap().and_hms_opt(12, 0, 0).unwrap()
    }

    fn paid(plan: PlanName, until: NaiveDateTime, renews: bool) -> ProviderAnswer {
        ProviderAnswer::new(plan, Standing::Until, Some(until), renews, Billed::Prepaid, Some("sub_1".to_owned()))
            .unwrap()
    }

    fn over(plan: PlanName) -> ProviderAnswer {
        ProviderAnswer::new(plan, Standing::None, None, false, Billed::Prepaid, None).unwrap()
    }

    async fn person(conn: &DbConn) -> PlanOwner {
        let mut user = User::new(&format!("{}@example.test", crate::util::get_uuid()), None);
        user.create(conn).await.unwrap();
        PlanOwner::User(user.uuid)
    }

    async fn write(whose: &PlanOwner, answer: Option<&ProviderAnswer>, at: NaiveDateTime, conn: &DbConn) -> bool {
        write_provider_answer(whose, "standin", "cus_1", answer, at, conn).await.unwrap()
    }

    #[test]
    fn an_answer_fits_together_or_isnt_one() {
        assert!(ProviderAnswer::new(PlanName::Premium, Standing::Until, None, true, Billed::Prepaid, None).is_none());
        assert!(
            ProviderAnswer::new(PlanName::Msp, Standing::Open, Some(noon()), true, Billed::ByTheDay, None).is_none()
        );
        assert!(ProviderAnswer::new(PlanName::Msp, Standing::Open, None, true, Billed::ByTheDay, None).is_some());
        assert!(
            ProviderAnswer::new(
                PlanName::Premium,
                Standing::None,
                None,
                false,
                Billed::Prepaid,
                Some("../x".to_owned())
            )
            .is_none()
        );
    }

    #[rocket::async_test]
    async fn the_providers_word_is_the_plan_it_set() {
        let conn = DbPool::for_test().await;
        let ana = person(&conn).await;
        let year = noon() + TimeDelta::days(365);

        // Nothing paid, and no plan: still none.
        assert!(!write(&ana, None, noon(), &conn).await);
        assert!(!write(&ana, Some(&over(PlanName::Premium)), noon(), &conn).await);
        assert_eq!(Plan::find(&ana, &conn).await.unwrap(), None);

        // Paid: the plan, set by the provider, with its ids and when it answered.
        assert!(write(&ana, Some(&paid(PlanName::Premium, year, true)), noon(), &conn).await);
        let row = Plan::find(&ana, &conn).await.unwrap().unwrap();
        assert_eq!(
            (row.plan.as_str(), row.standing(), row.until, row.renews),
            ("premium", Standing::Until, Some(year), true)
        );
        assert_eq!((row.set_by.as_str(), row.provider.as_deref()), ("provider", Some("standin")));
        assert_eq!(
            (row.provider_customer.as_deref(), row.provider_subscription.as_deref()),
            (Some("cus_1"), Some("sub_1"))
        );
        assert_eq!((row.checked_at, row.updated_at), (Some(noon()), noon()));

        // The same answer later changes nothing but when it was asked.
        let later = noon() + TimeDelta::hours(5);
        assert!(!write(&ana, Some(&paid(PlanName::Premium, year, true)), later, &conn).await);
        let row = Plan::find(&ana, &conn).await.unwrap().unwrap();
        assert_eq!((row.checked_at, row.updated_at), (Some(later), noon()));

        // Canceled, then over: the provider's plan ends when it says so, and
        // a later word that it's over keeps that end.
        assert!(write(&ana, Some(&paid(PlanName::Premium, year, false)), later, &conn).await);
        assert!(write(&ana, None, later, &conn).await);
        let row = Plan::find(&ana, &conn).await.unwrap().unwrap();
        assert_eq!(
            (row.plan.as_str(), row.standing(), row.until, row.renews),
            ("premium", Standing::Until, Some(later), false)
        );
        assert_eq!(row.provider_subscription, None);
        assert!(!write(&ana, None, later + TimeDelta::days(9), &conn).await);
        assert_eq!(Plan::find(&ana, &conn).await.unwrap().unwrap().until, Some(later));
    }

    async fn business(conn: &DbConn) -> PlanOwner {
        let acme = Organization::new("Acme".to_owned(), "billing@example.test", None, None);
        acme.save(conn).await.unwrap();
        PlanOwner::Organization(acme.uuid)
    }

    fn by_the_day() -> ProviderAnswer {
        ProviderAnswer::new(PlanName::Business, Standing::Open, None, true, Billed::ByTheDay, None).unwrap()
    }

    fn nothing_on_file() -> ProviderAnswer {
        ProviderAnswer::new(PlanName::Business, Standing::None, None, false, Billed::ByTheDay, None).unwrap()
    }

    /// A card removed from a plan billed by the day ends it when that's first
    /// seen, and a later read keeps that end, so its members open its shared
    /// items for the 30 days after it. Before, the end was left empty, and the
    /// 30 days counted from the trial's end, long past: they lost them at once.
    #[rocket::async_test]
    async fn a_card_removed_ends_a_plan_billed_by_the_day_when_its_first_seen() {
        let conn = DbPool::for_test().await;
        let acme = business(&conn).await;
        let trial = PlanWrite {
            plan: PlanName::Business,
            free_until: Some(noon() - TimeDelta::days(90)),
            free_why: Some(FreeWhy::Trial),
            standing: Standing::None,
            until: None,
            renews: false,
            billed: Billed::ByHand,
        };
        Plan::set(&acme, trial, SetBy::Server, &conn).await.unwrap();
        assert!(write(&acme, Some(&by_the_day()), noon() - TimeDelta::days(60), &conn).await);

        let removed = noon();
        assert!(write(&acme, Some(&nothing_on_file()), removed, &conn).await);
        assert!(!write(&acme, Some(&nothing_on_file()), removed + TimeDelta::days(4), &conn).await);
        let row = Plan::find(&acme, &conn).await.unwrap().unwrap();
        assert_eq!(
            (row.standing(), row.until, row.renews, row.billed.as_str()),
            (Standing::Until, Some(removed), false, "by_the_day")
        );
        let terms = Terms {
            grace_days: 7,
            owners_only_days: 30,
            ..Terms::from_config()
        };
        assert_eq!(row.state_at(removed + TimeDelta::hours(1), 7), PlanState::Ended);
        assert_eq!(row.ends_at(7), Some(removed));
        assert_eq!(
            super::super::keykeeper_plans::owners_only_from(&row, PlanState::Ended, &terms),
            Some(removed + TimeDelta::days(30))
        );

        // A card put on file again: the plan billed by the day again.
        assert!(write(&acme, Some(&by_the_day()), removed + TimeDelta::days(5), &conn).await);
        let row = Plan::find(&acme, &conn).await.unwrap().unwrap();
        assert_eq!((row.standing(), row.until), (Standing::Open, None));
    }

    /// A plan the operator recorded as paid through a date, paid by hand,
    /// that billing by the day takes over keeps that date as free time, so the
    /// month job never bills a day that was paid already: a date ahead, and a
    /// date past, whose month the job still invoices. A later free time
    /// stays, and a yearly plan's payment changes no free time.
    #[rocket::async_test]
    async fn days_paid_by_hand_stay_unbilled_once_billing_by_the_day_takes_over() {
        let conn = DbPool::for_test().await;
        let paid_by_hand = |until: NaiveDateTime| PlanWrite {
            plan: PlanName::Business,
            free_until: None,
            free_why: None,
            standing: Standing::Until,
            until: Some(until),
            renews: false,
            billed: Billed::ByHand,
        };
        for paid_through in [noon() + TimeDelta::days(10), noon() - TimeDelta::days(5)] {
            let acme = business(&conn).await;
            Plan::set(&acme, paid_by_hand(paid_through), SetBy::Operator, &conn).await.unwrap();
            assert!(write(&acme, Some(&by_the_day()), noon(), &conn).await);
            let row = Plan::find(&acme, &conn).await.unwrap().unwrap();
            assert_eq!(
                (row.set_by.as_str(), row.standing(), row.billed.as_str()),
                ("provider", Standing::Open, "by_the_day")
            );
            assert_eq!((row.free_until, row.free_why()), (Some(paid_through), Some(FreeWhy::Paid)));
            // Read again: nothing moves.
            assert!(!write(&acme, Some(&by_the_day()), noon() + TimeDelta::hours(1), &conn).await);
            assert_eq!(Plan::find(&acme, &conn).await.unwrap().unwrap().free_until, Some(paid_through));
        }

        // Free time later than the paid date stays as it was.
        let offered = business(&conn).await;
        let offer = PlanWrite {
            free_until: Some(noon() + TimeDelta::days(60)),
            free_why: Some(FreeWhy::Offer),
            ..paid_by_hand(noon() + TimeDelta::days(10))
        };
        Plan::set(&offered, offer, SetBy::Operator, &conn).await.unwrap();
        assert!(write(&offered, Some(&by_the_day()), noon(), &conn).await);
        assert_eq!(Plan::find(&offered, &conn).await.unwrap().unwrap().free_until, Some(noon() + TimeDelta::days(60)));

        // A yearly payment over a plan paid by hand: no free time from it.
        let ana = person(&conn).await;
        let premium_by_hand = PlanWrite {
            plan: PlanName::Premium,
            ..paid_by_hand(noon() + TimeDelta::days(10))
        };
        Plan::set(&ana, premium_by_hand, SetBy::Operator, &conn).await.unwrap();
        assert!(write(&ana, Some(&paid(PlanName::Premium, noon() + TimeDelta::days(365), true)), noon(), &conn).await);
        assert_eq!(Plan::find(&ana, &conn).await.unwrap().unwrap().free_until, None);
    }

    /// A provider's answer waits for a write in progress elsewhere (the
    /// plans' clock's, or a request's), as the operator's save does, instead
    /// of failing with "database is locked".
    #[rocket::async_test]
    async fn an_answer_waits_for_a_write_in_progress() {
        let pool = DbPool::for_test_pool_of(2);
        let conn = pool.get().await.unwrap();
        let ana = person(&conn).await;
        let year = noon() + TimeDelta::days(365);
        for answer in [paid(PlanName::Premium, year, true), paid(PlanName::Premium, year, false)] {
            let released = pool.hold_write_lock(std::time::Duration::from_millis(300)).await;
            let written = write_provider_answer(&ana, "standin", "cus_1", Some(&answer), noon(), &conn).await;
            released.await.unwrap();
            assert!(written.map_err(|e| e.message().to_owned()).expect("the answer waits, and is written"));
        }
        let row = Plan::find(&ana, &conn).await.unwrap().unwrap();
        assert_eq!((row.set_by.as_str(), row.until, row.renews), ("provider", Some(year), false));
    }

    #[rocket::async_test]
    async fn nothing_paid_never_ends_a_trial_or_the_operators_plan() {
        let conn = DbPool::for_test().await;
        let acme = Organization::new("Acme".to_owned(), "billing@example.test", None, None);
        acme.save(&conn).await.unwrap();
        let acme = PlanOwner::Organization(acme.uuid);
        let trial_ends = noon() + TimeDelta::days(30);
        let trial = PlanWrite {
            plan: PlanName::Business,
            free_until: Some(trial_ends),
            free_why: Some(FreeWhy::Trial),
            standing: Standing::None,
            until: None,
            renews: false,
            billed: Billed::ByHand,
        };
        Plan::set(&acme, trial.clone(), SetBy::Server, &conn).await.unwrap();

        // The provider has nothing: the trial stands, and it was asked.
        assert!(!write(&acme, None, noon(), &conn).await);
        assert!(!write(&acme, Some(&over(PlanName::Business)), noon(), &conn).await);
        let row = Plan::find(&acme, &conn).await.unwrap().unwrap();
        assert_eq!((row.set_by.as_str(), row.free_until, row.checked_at), ("server", Some(trial_ends), Some(noon())));

        // Paid during the trial: the provider's plan, and the trial's days stay.
        let year = noon() + TimeDelta::days(365);
        assert!(write(&acme, Some(&paid(PlanName::Business, year, true)), noon(), &conn).await);
        let row = Plan::find(&acme, &conn).await.unwrap().unwrap();
        assert_eq!(
            (row.set_by.as_str(), row.standing(), row.free_until),
            ("provider", Standing::Until, Some(trial_ends))
        );

        // The operator's plan, set by hand, stands when the provider has nothing.
        let by_hand = PlanWrite {
            standing: Standing::Until,
            until: Some(year),
            renews: false,
            ..trial
        };
        Plan::set(&acme, by_hand, SetBy::Operator, &conn).await.unwrap();
        assert!(!write(&acme, None, noon(), &conn).await);
        let row = Plan::find(&acme, &conn).await.unwrap().unwrap();
        assert_eq!((row.set_by.as_str(), row.standing(), row.until), ("operator", Standing::Until, Some(year)));
    }

    #[rocket::async_test]
    async fn webhooks_once_each_and_the_looks_they_owe() {
        let conn = DbPool::for_test().await;
        let at = noon();
        assert!(BillingEvent::record("standin", "evt_1", Some("cus_1"), at, &conn).await.unwrap());
        // A repeat, at any time, is dropped.
        assert!(
            !BillingEvent::record("standin", "evt_1", Some("cus_1"), at + TimeDelta::days(3), &conn).await.unwrap()
        );
        assert!(!BillingEvent::record("standin", "evt_1", None, at, &conn).await.unwrap());
        // Another provider's id is its own.
        assert!(BillingEvent::record("other", "evt_1", None, at, &conn).await.unwrap());
        assert!(
            BillingEvent::record("standin", "evt_2", Some("cus_1"), at + TimeDelta::hours(1), &conn).await.unwrap()
        );
        assert!(
            BillingEvent::record("standin", "evt_3", Some("cus_2"), at + TimeDelta::hours(2), &conn).await.unwrap()
        );
        assert!(BillingEvent::record("standin", "evt_4", None, at, &conn).await.unwrap());

        let mut pending = BillingEvent::pending("standin", &conn).await.unwrap();
        pending.sort();
        assert_eq!(pending, vec![("cus_1".to_owned(), at), ("cus_2".to_owned(), at + TimeDelta::hours(2))]);
        assert!(BillingEvent::owed("standin", "evt_1", &conn).await.unwrap());
        assert!(!BillingEvent::owed("standin", "evt_4", &conn).await.unwrap());
        assert!(!BillingEvent::owed("standin", "evt_nobody", &conn).await.unwrap());
        // A look that asked between evt_1 and evt_2 answers evt_1 only: evt_2
        // came while it waited, and may say something its answer doesn't.
        BillingEvent::answered("standin", "cus_1", at + TimeDelta::minutes(30), &conn).await.unwrap();
        assert!(!BillingEvent::owed("standin", "evt_1", &conn).await.unwrap());
        assert!(BillingEvent::owed("standin", "evt_2", &conn).await.unwrap());
        let mut pending = BillingEvent::pending("standin", &conn).await.unwrap();
        pending.sort();
        assert_eq!(
            pending,
            vec![("cus_1".to_owned(), at + TimeDelta::hours(1)), ("cus_2".to_owned(), at + TimeDelta::hours(2))]
        );
        // One that asked as evt_2 came answers it too, and nobody else's.
        BillingEvent::answered("standin", "cus_1", at + TimeDelta::hours(1), &conn).await.unwrap();
        assert!(!BillingEvent::owed("standin", "evt_2", &conn).await.unwrap());
        assert!(BillingEvent::owed("standin", "evt_3", &conn).await.unwrap());
        assert_eq!(
            BillingEvent::pending("standin", &conn).await.unwrap(),
            vec![("cus_2".to_owned(), at + TimeDelta::hours(2))]
        );
        // Answered isn't forgotten: the id still drops a repeat.
        assert!(!BillingEvent::record("standin", "evt_2", Some("cus_1"), at, &conn).await.unwrap());

        // Kept 35 days: cleared by when they came.
        assert_eq!(BillingEvent::clear_before(at + TimeDelta::minutes(30), &conn).await.unwrap(), 3);
        assert!(BillingEvent::record("standin", "evt_1", None, at, &conn).await.unwrap());
        assert!(!BillingEvent::record("standin", "evt_2", None, at, &conn).await.unwrap());
    }

    #[rocket::async_test]
    async fn a_customer_pays_for_one_plan() {
        let conn = DbPool::for_test().await;
        let ana = person(&conn).await;
        let bo = person(&conn).await;
        assert_eq!(BillingCustomer::of("standin", &ana, &conn).await.unwrap(), None);
        assert!(BillingCustomer::record("standin", "cus_a", &ana, noon(), &conn).await.unwrap());
        assert_eq!(BillingCustomer::of("standin", &ana, &conn).await.unwrap().as_deref(), Some("cus_a"));
        assert_eq!(BillingCustomer::whose("standin", "cus_a", &conn).await.unwrap(), Some(ana.clone()));
        assert_eq!(BillingCustomer::whose("standin", "cus_nobody", &conn).await.unwrap(), None);
        // Neither the customer nor the plan takes a second.
        assert!(!BillingCustomer::record("standin", "cus_a", &bo, noon(), &conn).await.unwrap());
        assert!(!BillingCustomer::record("standin", "cus_b", &ana, noon(), &conn).await.unwrap());
        // At another provider, a plan has a customer of its own.
        assert!(BillingCustomer::record("other", "cus_a", &bo, noon(), &conn).await.unwrap());
        assert_eq!(BillingCustomer::whose("standin", "cus_a", &conn).await.unwrap(), Some(ana));
    }
}
