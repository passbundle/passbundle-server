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
        keykeeper_schema::{
            billing_checkouts, billing_customers, billing_deletions, billing_events, billing_first_pages,
            families_reservations, plans,
        },
        write_locked,
    },
    error::MapResult,
    keykeeper_billing::plain_id,
};

use super::{
    Billed, FreeWhy, MspId, OrganizationId, Plan, PlanName, PlanOwner, SetBy, Standing, UserId,
    keykeeper_plan_clock::note_ended_unpaid,
    keykeeper_plans::{find_row, lock_owner, writing_plan},
};

type Query<T> = Result<T, diesel::result::Error>;

/// Keykeeper: the lock a page's writes for `customer` take on PostgreSQL
/// (`write_locked`): the customer's own row, locked for update. A customer
/// not written down yet has nothing to lock. On SQLite the transaction holds
/// the write lock already.
fn lock_customer(conn: &mut DbConnInner, provider: &str, customer: &str) -> Query<()> {
    #[cfg(not(postgresql))]
    let _ = (provider, customer);
    match conn {
        #[cfg(postgresql)]
        DbConnInner::Postgresql(pg) => billing_customers::table
            .filter(billing_customers::provider.eq(provider))
            .filter(billing_customers::customer.eq(customer))
            .select(billing_customers::customer)
            .for_update()
            .load::<String>(pg)
            .map(drop),
        #[cfg(sqlite)]
        DbConnInner::Sqlite(_) => Ok(()),
    }
}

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
    /// Keykeeper: the provider says a renewal's payment failed. Only this
    /// starts a renewal's grace: a renewal past its date that nobody said
    /// failed keeps the plan as it was until a look says what happened.
    pub failed: bool,
    /// Keykeeper: with nothing paid now, a plan that was paid for and has
    /// ended since (canceled early, or refunded and canceled), and when: the
    /// first thing the server may hear of a payment.
    pub ended: Option<PaidAndEnded>,
}

/// A plan paid for and over (`ProviderAnswer::ended`): which, the moment it
/// stopped being in effect, and the provider's id for what was paid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaidAndEnded {
    pub plan: PlanName,
    pub at: NaiveDateTime,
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
            failed: false,
            ended: None,
        })
    }

    /// The provider says the renewal's payment failed.
    #[must_use]
    pub const fn failed(mut self, failed: bool) -> Self {
        self.failed = failed;
        self
    }

    /// A plan paid for that has ended since, with nothing paid now.
    #[must_use]
    pub fn ended(mut self, ended: Option<PaidAndEnded>) -> Self {
        self.ended = ended;
        self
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

/// Keykeeper: the page to pay that's open for one of the provider's
/// customers (DESIGN.md, "One page to pay at a time"), kept with no tie to
/// whoever it's for, so it outlives them.
#[derive(Clone, Debug, PartialEq, Eq, Queryable, Insertable)]
#[diesel(table_name = billing_checkouts)]
pub struct Checkout {
    pub provider: String,
    pub customer: String,
    pub plan: String,
    /// The idempotency key the page was asked for with.
    pub attempt: String,
    /// The provider's id for the page, and its address, once it answered.
    pub session: Option<String>,
    pub url: Option<String>,
    pub created_at: NaiveDateTime,
    pub expires_at: NaiveDateTime,
    /// Whoever it was for was deleted.
    pub payer_gone_at: Option<NaiveDateTime>,
    /// When the billing job last asked about it.
    pub looked_at: Option<NaiveDateTime>,
}

impl Checkout {
    /// The page open for `customer`, if any.
    pub async fn of(provider: &str, customer: &str, conn: &DbConn) -> ApiResult<Option<Self>> {
        conn.run(move |conn| {
            billing_checkouts::table
                .filter(billing_checkouts::provider.eq(provider))
                .filter(billing_checkouts::customer.eq(customer))
                .first::<Self>(conn)
                .optional()
                .map_res("Error loading an open checkout")
        })
        .await
    }

    /// Writes `row`, in place of whatever page was open for its customer,
    /// but never in place of the note that its payer was deleted, which is
    /// replaced only by another such note. A page it replaces is done with,
    /// and so is any hold on a family's places for it, in the same
    /// transaction: callers replace only a page nothing can be paid on.
    pub async fn write(row: Self, conn: &DbConn) -> ApiResult<()> {
        conn.run(move |conn| {
            write_locked(
                conn,
                |conn| lock_customer(conn, &row.provider, &row.customer),
                |conn| {
                    let theirs = billing_checkouts::table
                        .filter(billing_checkouts::provider.eq(&row.provider))
                        .filter(billing_checkouts::customer.eq(&row.customer));
                    let replaced: Vec<String> = theirs
                        .filter(billing_checkouts::attempt.ne(&row.attempt))
                        .select(billing_checkouts::attempt)
                        .load(conn)?;
                    diesel::delete(
                        families_reservations::table.filter(families_reservations::attempt.eq_any(&replaced)),
                    )
                    .execute(conn)?;
                    if row.payer_gone_at.is_some() {
                        diesel::delete(theirs).execute(conn)?;
                    } else {
                        diesel::delete(theirs.filter(billing_checkouts::payer_gone_at.is_null())).execute(conn)?;
                    }
                    diesel::insert_into(billing_checkouts::table).values(&row).execute(conn)?;
                    Ok(())
                },
            )
            .map_res("Error writing an open checkout")
        })
        .await
    }

    /// Keykeeper: the page the provider made for the page asked for (`row`,
    /// by its key), written in its place, only while that asking is still
    /// there (not closed, replaced, or noted gone meanwhile) and, for a page
    /// to pay for Families (`families`), while its hold on the family's places
    /// is too: false, with nothing written, otherwise, so a page is never
    /// handed out without its hold.
    pub async fn write_opened(row: Self, families: Option<OrganizationId>, conn: &DbConn) -> ApiResult<bool> {
        conn.run(move |conn| {
            write_locked(
                conn,
                |conn| lock_customer(conn, &row.provider, &row.customer),
                |conn| {
                    let asking = billing_checkouts::table
                        .filter(billing_checkouts::provider.eq(&row.provider))
                        .filter(billing_checkouts::customer.eq(&row.customer))
                        .filter(billing_checkouts::attempt.eq(&row.attempt))
                        .filter(billing_checkouts::payer_gone_at.is_null());
                    let asked = diesel::select(diesel::dsl::exists(asking)).get_result::<bool>(conn)?;
                    if !asked || !held_for(families.as_ref(), &row.attempt, conn)? {
                        return Ok(false);
                    }
                    diesel::delete(asking).execute(conn)?;
                    diesel::insert_into(billing_checkouts::table).values(&row).execute(conn)?;
                    Ok(true)
                },
            )
            .map_res("Error writing an open checkout")
        })
        .await
    }

    /// The page for `customer` asked for with `attempt` is done with: only
    /// that page, so a newer one (or the note that its payer was deleted)
    /// written meanwhile stays. Any hold on a family's places for it ends in
    /// the same transaction.
    pub async fn close_attempt(provider: &str, customer: &str, attempt: &str, conn: &DbConn) -> ApiResult<()> {
        conn.run(move |conn| {
            conn.transaction::<_, diesel::result::Error, _>(|conn| {
                diesel::delete(
                    billing_checkouts::table
                        .filter(billing_checkouts::provider.eq(provider))
                        .filter(billing_checkouts::customer.eq(customer))
                        .filter(billing_checkouts::attempt.eq(attempt)),
                )
                .execute(conn)?;
                diesel::delete(families_reservations::table.filter(families_reservations::attempt.eq(attempt)))
                    .execute(conn)?;
                Ok(())
            })
            .map_res("Error closing an open checkout")
        })
        .await
    }

    /// The billing job asked about the page for `customer` asked for with
    /// `attempt` at `at`.
    pub async fn looked(
        provider: &str,
        customer: &str,
        attempt: &str,
        at: NaiveDateTime,
        conn: &DbConn,
    ) -> ApiResult<()> {
        conn.run(move |conn| {
            diesel::update(
                billing_checkouts::table
                    .filter(billing_checkouts::provider.eq(provider))
                    .filter(billing_checkouts::customer.eq(customer))
                    .filter(billing_checkouts::attempt.eq(attempt)),
            )
            .set(billing_checkouts::looked_at.eq(Some(at)))
            .execute(conn)
            .map(|_| ())
            .map_res("Error noting a look at an open checkout")
        })
        .await
    }

    /// Every page still to be watched, for the billing job.
    pub async fn all(provider: &str, conn: &DbConn) -> ApiResult<Vec<Self>> {
        conn.run(move |conn| {
            billing_checkouts::table
                .filter(billing_checkouts::provider.eq(provider))
                .load::<Self>(conn)
                .map_res("Error loading the open checkouts")
        })
        .await
    }
}

/// Keykeeper: whether `org`'s places are held for the page asked for with
/// `attempt` (true for a page that isn't for Families, with no `org`).
fn held_for(org: Option<&OrganizationId>, attempt: &str, conn: &mut DbConnInner) -> QueryResult<bool> {
    let Some(org) = org else {
        return Ok(true);
    };
    diesel::select(diesel::dsl::exists(
        families_reservations::table
            .filter(families_reservations::org_uuid.eq(org))
            .filter(families_reservations::attempt.eq(attempt)),
    ))
    .get_result::<bool>(conn)
}

/// Keykeeper: how a plan's owner is named where its row may be gone:
/// `user:`, `organization:` or `msp:` and its id.
pub fn owner_key(whose: &PlanOwner) -> String {
    match whose {
        PlanOwner::User(id) => format!("user:{id}"),
        PlanOwner::Organization(id) => format!("organization:{id}"),
        PlanOwner::Msp(id) => format!("msp:{id}"),
    }
}

/// Keykeeper: the idempotency key of the first page asked for an owner the
/// provider has no customer for yet (`billing_first_pages`), so a first
/// answer lost on the way back gets the same customer and page.
pub struct FirstPage;

impl FirstPage {
    /// The key to ask with for `whose` first page for `plan`: the one asked
    /// with before, if it was for the same plan and is younger than `fresh`
    /// (with true: a page asked for before, which may be out there), or a new
    /// one, written down before the provider is asked.
    pub async fn attempt(
        provider: &str,
        whose: &PlanOwner,
        plan: &str,
        now: NaiveDateTime,
        fresh: chrono::TimeDelta,
        conn: &DbConn,
    ) -> ApiResult<(String, bool)> {
        let key = owner_key(whose);
        conn.run(move |conn| {
            write_locked(
                conn,
                |conn| lock_owner(conn, whose),
                |conn| {
                    let before = billing_first_pages::table
                        .filter(billing_first_pages::provider.eq(provider))
                        .filter(billing_first_pages::whose.eq(&key))
                        .select((
                            billing_first_pages::plan,
                            billing_first_pages::attempt,
                            billing_first_pages::created_at,
                        ))
                        .first::<(String, String, NaiveDateTime)>(conn)
                        .optional()?;
                    match before {
                        Some((asked_for, attempt, created_at)) if asked_for == plan && created_at > now - fresh => {
                            return Ok((attempt, true));
                        }
                        // Keykeeper: a first page asked for before and never answered
                        // is one nobody was given, so nothing can be paid on it: any
                        // hold on a family's places for it ends with its key.
                        Some((_, replaced, _)) => {
                            diesel::delete(
                                families_reservations::table.filter(families_reservations::attempt.eq(replaced)),
                            )
                            .execute(conn)?;
                        }
                        None => {}
                    }
                    diesel::delete(
                        billing_first_pages::table
                            .filter(billing_first_pages::provider.eq(provider))
                            .filter(billing_first_pages::whose.eq(&key)),
                    )
                    .execute(conn)?;
                    let attempt = crate::util::get_uuid();
                    diesel::insert_into(billing_first_pages::table)
                        .values((
                            billing_first_pages::provider.eq(provider),
                            billing_first_pages::whose.eq(&key),
                            billing_first_pages::plan.eq(plan),
                            billing_first_pages::attempt.eq(&attempt),
                            billing_first_pages::created_at.eq(now),
                        ))
                        .execute(conn)?;
                    Ok((attempt, false))
                },
            )
            .map_res("Error writing down a first page to pay")
        })
        .await
    }

    /// The key asked with for `whose` first page for `plan`, if one younger
    /// than `fresh` is still written down: a first answer lost after its
    /// customer was made, picked up with the same key.
    pub async fn fresh(
        provider: &str,
        whose: &PlanOwner,
        plan: &str,
        now: NaiveDateTime,
        fresh: chrono::TimeDelta,
        conn: &DbConn,
    ) -> ApiResult<Option<String>> {
        let key = owner_key(whose);
        conn.run(move |conn| {
            billing_first_pages::table
                .filter(billing_first_pages::provider.eq(provider))
                .filter(billing_first_pages::whose.eq(key))
                .filter(billing_first_pages::plan.eq(plan))
                .filter(billing_first_pages::created_at.gt(now - fresh))
                .select(billing_first_pages::attempt)
                .first::<String>(conn)
                .optional()
                .map_res("Error reading a first page's key")
        })
        .await
    }

    /// The first page for `whose` is written down with its customer: its key
    /// is done with (`BillingCustomer::record_with_page` does it with the page).
    #[cfg(test)]
    pub async fn done(provider: &str, whose: &PlanOwner, conn: &DbConn) -> ApiResult<()> {
        let key = owner_key(whose);
        conn.run(move |conn| {
            diesel::delete(
                billing_first_pages::table
                    .filter(billing_first_pages::provider.eq(provider))
                    .filter(billing_first_pages::whose.eq(key)),
            )
            .execute(conn)
            .map(drop)
            .map_res("Error clearing a first page to pay")
        })
        .await
    }

    /// Keykeeper: the provider refused `whose` first page asked for with
    /// `attempt` and made nothing: its key is done with, and so is any hold on
    /// a family's places for it, together.
    pub async fn retire(provider: &str, whose: &PlanOwner, attempt: &str, conn: &DbConn) -> ApiResult<()> {
        let key = owner_key(whose);
        conn.run(move |conn| {
            conn.transaction::<_, diesel::result::Error, _>(|conn| {
                diesel::delete(
                    billing_first_pages::table
                        .filter(billing_first_pages::provider.eq(provider))
                        .filter(billing_first_pages::whose.eq(key))
                        .filter(billing_first_pages::attempt.eq(attempt)),
                )
                .execute(conn)?;
                diesel::delete(families_reservations::table.filter(families_reservations::attempt.eq(attempt)))
                    .execute(conn)?;
                Ok(())
            })
            .map_res("Error retiring a first page to pay")
        })
        .await
    }

    /// Forgets keys asked with before `before`, which the provider no longer
    /// honors, with any hold on a family's places for them: nobody was given
    /// those pages, so nothing can be paid on them.
    pub async fn forget_before(before: NaiveDateTime, conn: &DbConn) -> ApiResult<()> {
        conn.run(move |conn| {
            // Everyone's old keys: no one owner's row to lock on PostgreSQL,
            // where the requests that write keys lock their own owners'.
            write_locked(
                conn,
                |_| Ok(()),
                |conn| {
                    let old = billing_first_pages::table.filter(billing_first_pages::created_at.lt(before));
                    let attempts: Vec<String> = old.select(billing_first_pages::attempt).load(conn)?;
                    diesel::delete(
                        families_reservations::table.filter(families_reservations::attempt.eq_any(&attempts)),
                    )
                    .execute(conn)?;
                    diesel::delete(old).execute(conn)?;
                    Ok(())
                },
            )
            .map_res("Error forgetting old first pages to pay")
        })
        .await
    }
}

/// Keykeeper: an account, an organization or an MSP being deleted
/// (`billing_deletions`): no page to pay opens for it from the moment what
/// the provider bills for it is canceled.
pub struct BillingDeletion;

impl BillingDeletion {
    /// `whose` is being deleted, from `at` (`begin` does it with its note).
    #[cfg(test)]
    pub async fn mark(whose: &PlanOwner, at: NaiveDateTime, conn: &DbConn) -> ApiResult<()> {
        let key = owner_key(whose);
        conn.run(move |conn| {
            diesel::delete(billing_deletions::table.filter(billing_deletions::whose.eq(&key))).execute(conn)?;
            diesel::insert_into(billing_deletions::table)
                .values((billing_deletions::whose.eq(&key), billing_deletions::started_at.eq(at)))
                .execute(conn)
                .map(drop)
        })
        .await
        .map_res("Error noting a deletion")
    }

    /// Whether `whose` is being deleted.
    pub async fn marked(whose: &PlanOwner, conn: &DbConn) -> ApiResult<bool> {
        let key = owner_key(whose);
        conn.run(move |conn| {
            billing_deletions::table
                .filter(billing_deletions::whose.eq(key))
                .count()
                .get_result::<i64>(conn)
                .map(|n| n > 0)
                .map_res("Error reading a deletion")
        })
        .await
    }

    /// Keykeeper: begins `whose` deletion for the provider, all of it or none,
    /// before anything of it is removed: notes the deletion (so no page opens
    /// for it), and, for a customer the provider has, the note with no tie to
    /// them that whatever is paid for that customer from now on is canceled,
    /// keeping the page that's open (its id, address and date), so it's closed
    /// and anything paid on it is canceled whatever happens next. Answers that
    /// note, or None for someone the provider has no customer for.
    pub async fn begin(
        provider: &str,
        whose: &PlanOwner,
        at: NaiveDateTime,
        conn: &DbConn,
    ) -> ApiResult<Option<Checkout>> {
        let key = owner_key(whose);
        conn.run(move |conn| {
            conn.transaction::<_, diesel::result::Error, _>(|conn| {
                diesel::delete(billing_deletions::table.filter(billing_deletions::whose.eq(&key))).execute(conn)?;
                diesel::insert_into(billing_deletions::table)
                    .values((billing_deletions::whose.eq(&key), billing_deletions::started_at.eq(at)))
                    .execute(conn)?;
                let Some(customer) = customer_of(conn, provider, whose)? else {
                    return Ok(None);
                };
                let open = billing_checkouts::table
                    .filter(billing_checkouts::provider.eq(provider))
                    .filter(billing_checkouts::customer.eq(&customer))
                    .first::<Checkout>(conn)
                    .optional()?;
                if let Some(open) = open.as_ref().filter(|open| open.payer_gone_at.is_some()) {
                    return Ok(Some(open.clone()));
                }
                let gone = Checkout {
                    provider: provider.to_owned(),
                    customer: customer.clone(),
                    plan: open.as_ref().map_or_else(String::new, |open| open.plan.clone()),
                    attempt: open.as_ref().map_or_else(crate::util::get_uuid, |open| open.attempt.clone()),
                    session: open.as_ref().and_then(|open| open.session.clone()),
                    url: open.as_ref().and_then(|open| open.url.clone()),
                    created_at: open.as_ref().map_or(at, |open| open.created_at),
                    expires_at: open.as_ref().map_or(at, |open| open.expires_at),
                    payer_gone_at: Some(at),
                    looked_at: Some(at),
                };
                diesel::delete(
                    billing_checkouts::table
                        .filter(billing_checkouts::provider.eq(provider))
                        .filter(billing_checkouts::customer.eq(&customer)),
                )
                .execute(conn)?;
                diesel::insert_into(billing_checkouts::table).values(&gone).execute(conn)?;
                Ok(Some(gone))
            })
            .map_res("Error noting a deletion for the payment provider")
        })
        .await
    }

    /// Forgets deletions begun before `before`: their owner is gone, or its
    /// deletion stopped partway and it may pay again.
    pub async fn forget_before(before: NaiveDateTime, conn: &DbConn) -> ApiResult<()> {
        conn.run(move |conn| {
            diesel::delete(billing_deletions::table.filter(billing_deletions::started_at.lt(before)))
                .execute(conn)
                .map(drop)
                .map_res("Error forgetting old deletions")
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
    /// another customer. (A page's first payment writes it with its page:
    /// `record_with_page`.)
    #[cfg(test)]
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

    /// Keykeeper: a first page to pay, written down whole: that `customer`
    /// pays for `whose` plan, the page (`page`, for that customer), and that
    /// the owner's first key is done with, in one transaction, so a stop
    /// between them never leaves a customer whose page is forgotten. False,
    /// with nothing written, when the customer or the plan is taken already.
    pub async fn record_with_page(
        whose: &PlanOwner,
        created_at: NaiveDateTime,
        page: Checkout,
        families: Option<OrganizationId>,
        conn: &DbConn,
    ) -> ApiResult<bool> {
        let (user_uuid, org_uuid, msp_uuid) = owner_columns(whose);
        let key = owner_key(whose);
        conn.run(move |conn| {
            write_locked(
                conn,
                |conn| lock_owner(conn, whose),
                |conn| {
                    // Keykeeper: only while the key it was asked with is still
                    // written down and, for Families, its hold is still there: a
                    // key forgotten meanwhile took its hold with it, and its page
                    // is never handed out.
                    let first = billing_first_pages::table
                        .filter(billing_first_pages::provider.eq(&page.provider))
                        .filter(billing_first_pages::whose.eq(&key))
                        .filter(billing_first_pages::attempt.eq(&page.attempt));
                    if !diesel::select(diesel::dsl::exists(first)).get_result::<bool>(conn)?
                        || !held_for(families.as_ref(), &page.attempt, conn)?
                    {
                        return Ok(false);
                    }
                    let inserted = conn.transaction(|conn| {
                        diesel::insert_into(billing_customers::table)
                            .values((
                                billing_customers::provider.eq(&page.provider),
                                billing_customers::customer.eq(&page.customer),
                                billing_customers::user_uuid.eq(&user_uuid),
                                billing_customers::org_uuid.eq(&org_uuid),
                                billing_customers::msp_uuid.eq(&msp_uuid),
                                billing_customers::created_at.eq(created_at),
                            ))
                            .execute(conn)
                    });
                    match inserted {
                        Ok(_) => {}
                        Err(diesel::result::Error::DatabaseError(
                            diesel::result::DatabaseErrorKind::UniqueViolation,
                            _,
                        )) => {
                            return Ok(false);
                        }
                        Err(e) => return Err(e),
                    }
                    diesel::delete(
                        billing_checkouts::table
                            .filter(billing_checkouts::provider.eq(&page.provider))
                            .filter(billing_checkouts::customer.eq(&page.customer))
                            .filter(billing_checkouts::payer_gone_at.is_null()),
                    )
                    .execute(conn)?;
                    diesel::insert_into(billing_checkouts::table).values(&page).execute(conn)?;
                    diesel::delete(
                        billing_first_pages::table
                            .filter(billing_first_pages::provider.eq(&page.provider))
                            .filter(billing_first_pages::whose.eq(&key)),
                    )
                    .execute(conn)?;
                    Ok(true)
                },
            )
            .map_res("Error writing down a first page to pay")
        })
        .await
    }
}

/// Writes a provider's answer about `customer` to `whose` plan, as asked at
/// `at` (when the read began, not when its answer came), and says whether
/// what the plan gives changed.
///
/// - An answer that something is or was paid (a standing of `until` or
///   `open`) is the plan now: its name, standing, date, whether it renews, and
///   how it's billed, set by the provider, with the provider's ids. A free
///   period the server or the operator gave stays.
/// - An answer that nothing is paid (no answer, or a standing of `none`)
///   ends only a plan the provider set. A trial the server gave, or a plan the
///   operator set by hand, stands, and a person or an organization with no
///   plan still has none, unless the provider says a plan was paid for and
///   has ended since (`ProviderAnswer::ended`): that plan, over then.
///
/// `checked_at` says when the provider last answered, except for a renewal
/// past its date that the provider neither renewed nor said failed: that
/// answer proves nothing, so the plan stays unconfirmed and is asked about
/// again. The row is read and written with the plan's lock held
/// (`writing_plan`), so an operator's save or the plans' clock at the same
/// moment waits its turn.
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
        let ended_paid = answer.filter(|_| paid.is_none()).and_then(|answer| answer.ended.clone());
        let provider_set = |row: &Plan| row.set_by == SetBy::Provider.as_str();
        // Keykeeper: a renewal past its date that wasn't renewed and wasn't
        // said to have failed: an answer from before the renewal ran, or one
        // the provider hasn't got to. It confirms nothing (DESIGN.md, "Learning
        // who has paid").
        let unadvanced = paid.is_some_and(|answer| {
            answer.standing == Standing::Until
                && answer.renews
                && !answer.failed
                && answer.until.is_some_and(|until| until <= at)
        });
        // Keykeeper: whether a subscription the provider names is one the
        // plan's row doesn't already know of: one it recorded before (a year
        // paid for before an MSP covered it, say) is nothing new.
        let new_to_row = |subscription: &Option<String>| {
            old.as_ref().is_none_or(|row| subscription.is_none() || *subscription != row.provider_subscription)
        };
        // A plan paid for and ended, for a row it may be written over: a trial
        // the server gave, or none, and only for a payment the row didn't know
        // of. A plan the operator set stands.
        let ended_over_server_row = ended_paid.clone().filter(|paid| {
            old.as_ref().is_none_or(|row| row.set_by == SetBy::Server.as_str()) && new_to_row(&paid.subscription)
        });
        let (plan, standing, until, renews, billed, subscription) = match (paid, &old, ended_over_server_row) {
            (Some(answer), _, _) => (
                answer.plan.as_str().to_owned(),
                answer.standing,
                answer.until,
                answer.renews,
                answer.billed.as_str().to_owned(),
                answer.subscription.clone(),
            ),
            // Keykeeper: nothing paid now keeps when the plan was last in
            // effect as its end, so the 30 days that follow (and every date
            // after) count from it however late or often this is said: the
            // end of what was paid, with a failed renewal's grace, or now,
            // for one ended early (DESIGN.md, "What happens when payment
            // stops"). A plan paid for and ended since that the server never
            // heard of ends when it did, if that's later.
            (None, Some(row), _) if provider_set(row) => {
                // What the plan's own row establishes: its paid end, with
                // grace only for a renewal the provider said failed.
                let established = row.last_in_effect(at, CONFIG.plan_grace_days());
                // The provider's paid end for what it says is over: for the
                // subscription the row is, that end itself, however late it's
                // read (a refund on day three read on day ten ended on day
                // three; a year whose cancellation was missed ended with the
                // year); for another one, the later of it and the row's own.
                // Which gives the end: the provider's paid end (`proven`), or
                // the row's own.
                let (ended, proven) = match &ended_paid {
                    Some(paid) if paid.subscription.is_some() && paid.subscription == row.provider_subscription => {
                        (Some(paid.at.min(at)), Some(paid))
                    }
                    Some(paid) => match established {
                        Some(end) if end >= paid.at.min(at) => (Some(end), None),
                        _ => (Some(paid.at.min(at)), Some(paid)),
                    },
                    None => (established, None),
                };
                // A renewal past its date that the provider said failed, then
                // gave up on, whose grace gives the end: its payment never
                // came, which the clock's email at the end says
                // (keykeeper_plan_clock, `ENDED_UNPAID`), whatever an earlier
                // year paid for says. Never on the renewal's date alone, and
                // never for an end the provider proved (a refund).
                let renewal_failed = proven.is_none()
                    && row.standing() == Standing::Until
                    && row.until.is_some_and(|until| until < at && row.renewal_failed(until));
                if let Some(ended) = ended.filter(|_| renewal_failed) {
                    note_ended_unpaid(conn, &row.uuid, ended, at)?;
                }
                // Keykeeper: the plan, how it was billed, and the provider's id
                // for it are those of whichever period gives the end: the paid
                // subscription the provider proved, or the row itself. So a
                // second read finds the same period and never moves the end,
                // and a plan billed by the day stays in the month's invoices.
                let (plan, billed, subscription) = match proven {
                    Some(paid) => {
                        (paid.plan.as_str().to_owned(), Billed::Prepaid.as_str().to_owned(), paid.subscription.clone())
                    }
                    None => (row.plan.clone(), row.billed.clone(), row.provider_subscription.clone()),
                };
                (
                    plan,
                    if ended.is_some() {
                        Standing::Until
                    } else {
                        Standing::None
                    },
                    ended,
                    false,
                    billed,
                    subscription,
                )
            }
            // Keykeeper: a trial the server gave, or no plan, and a plan paid
            // for and ended before any look saw it: that plan, ended then. A
            // plan the operator set stands.
            (None, _, Some(paid)) => (
                paid.plan.as_str().to_owned(),
                Standing::Until,
                Some(paid.at.min(at)),
                false,
                Billed::Prepaid.as_str().to_owned(),
                paid.subscription,
            ),
            (None, Some(row), None) => {
                diesel::update(plans::table.filter(plans::uuid.eq(&row.uuid)))
                    .set(plans::checked_at.eq(at))
                    .execute(conn)?;
                return Ok(false);
            }
            (None, None, None) => return Ok(false),
        };
        // Families paid for, now or before it ended. (A hold on a family's
        // places for a page to pay ends only with that page, once its own
        // payment is matched: `keykeeper_billing::settle_open_page`.)
        let families_paid = plan == PlanName::Families.as_str() && (paid.is_some() || ended_paid.is_some());
        // Keykeeper: and that payment one the row didn't know of, so a trial
        // given after it (the 30 days a client gets when it leaves its MSP)
        // isn't ended by a year paid for before.
        let new_payment = paid.is_some_and(|paid| new_to_row(&paid.subscription))
            || ended_paid.as_ref().is_some_and(|paid| new_to_row(&paid.subscription));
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
                    plans::checked_at.eq((!unadvanced).then_some(at)),
                    plans::updated_at.eq(at),
                ))
                .execute(conn)?;
            return Ok(true);
        };
        // Keykeeper: paying for Families ends the organization's introductory
        // trial (a family's own, or the Business trial it began on), so it
        // never comes back if the year ends early, even when the first the
        // server hears of the payment is that it was refused back; an offer
        // stays (DESIGN.md, "Learning who has paid").
        let ends_trial = families_paid && new_payment && row.free_why.as_deref() == Some(FreeWhy::Trial.as_str());
        if ends_trial {
            diesel::update(plans::table.filter(plans::uuid.eq(&row.uuid)))
                .set((plans::free_until.eq(None::<NaiveDateTime>), plans::free_why.eq(None::<String>)))
                .execute(conn)?;
        }
        let changed = ends_trial
            || row.plan != plan
            || row.standing() != standing
            || row.until != until
            || row.renews != renews
            || row.billed != billed;
        let checked_at = if unadvanced {
            row.checked_at
        } else {
            Some(at)
        };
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
                plans::checked_at.eq(checked_at),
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
        models::{FreeWhy, Organization, PlanState, PlanWrite, User},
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
        user.save(conn).await.unwrap();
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

        // Canceled, then over: the provider's plan ends when it says so,
        // and that moment is kept as its end.
        assert!(write(&ana, Some(&paid(PlanName::Premium, year, false)), later, &conn).await);
        assert!(write(&ana, None, later, &conn).await);
        let row = Plan::find(&ana, &conn).await.unwrap().unwrap();
        assert_eq!(
            (row.plan.as_str(), row.standing(), row.until, row.renews),
            ("premium", Standing::Until, Some(later), false)
        );
        // Its own period gives the end, so it keeps its own id.
        assert_eq!(row.provider_subscription.as_deref(), Some("sub_1"));
    }

    async fn organization(conn: &DbConn) -> PlanOwner {
        let org = Organization::new("Family".to_owned(), "billing@example.test", None, None);
        org.save(conn).await.unwrap();
        PlanOwner::Organization(org.uuid)
    }

    async fn free(whose: &PlanOwner, until: NaiveDateTime, why: FreeWhy, conn: &DbConn) {
        let write = PlanWrite {
            plan: PlanName::Business,
            free_until: Some(until),
            free_why: Some(why),
            standing: Standing::None,
            until: None,
            renews: false,
            billed: Billed::ByTheDay,
        };
        Plan::set(whose, write, SetBy::Server, conn).await.unwrap();
    }

    /// The provider's word that nothing is paid keeps the last moment the
    /// plan was in effect as its end, however late or often it's said: so
    /// the 30 days after it, and an organization's shared items, count from
    /// it, never from a trial long before. Paying for Families ends the
    /// trial it began in; an offer stays, and so does a Business trial paid
    /// for during it.
    #[rocket::async_test]
    async fn the_end_stays_where_it_was_however_late_or_often_its_said() {
        let conn = DbPool::for_test().await;
        let terms = crate::db::models::Terms::from_config();
        let days = TimeDelta::days;
        let year = noon() + days(365);

        // A trial long before, then a year canceled to end with the year.
        let family = organization(&conn).await;
        free(&family, noon() - days(330), FreeWhy::Trial, &conn).await;
        assert!(write(&family, Some(&paid(PlanName::Families, year, false)), noon(), &conn).await);
        let row = Plan::find(&family, &conn).await.unwrap().unwrap();
        assert_eq!((row.free_until, row.free_why), (None, None));
        for at in [year + days(1), year + days(5), year + days(5)] {
            write(&family, Some(&over(PlanName::Families)), at, &conn).await;
            let row = Plan::find(&family, &conn).await.unwrap().unwrap();
            assert_eq!((row.standing(), row.until, row.renews), (Standing::Until, Some(year), false), "{at}");
            assert_eq!(row.ends_at(terms.grace_days), Some(year));
            let state = row.state_at(at, terms.grace_days);
            assert_eq!(state, PlanState::Ended);
            assert_eq!(
                crate::db::models::keykeeper_plans::owners_only_from(&row, state, &terms),
                Some(year + days(30))
            );
        }

        // A renewal that failed, its grace used up, said a month late: the
        // end of its grace.
        let ana = person(&conn).await;
        assert!(write(&ana, Some(&paid(PlanName::Premium, noon(), true).failed(true)), noon() + days(1), &conn).await);
        write(&ana, None, noon() + days(30), &conn).await;
        let row = Plan::find(&ana, &conn).await.unwrap().unwrap();
        assert_eq!(row.until, Some(noon() + days(terms.grace_days)));

        // Refunded on its tenth day: that day is its end, and the Business
        // trial it began in doesn't come back.
        let refunded = organization(&conn).await;
        free(&refunded, noon() + days(20), FreeWhy::Trial, &conn).await;
        write(&refunded, Some(&paid(PlanName::Families, year, true)), noon(), &conn).await;
        write(&refunded, Some(&over(PlanName::Families)), noon() + days(10), &conn).await;
        let row = Plan::find(&refunded, &conn).await.unwrap().unwrap();
        assert_eq!((row.until, row.free_until), (Some(noon() + days(10)), None));
        assert_eq!(row.state_at(noon() + days(11), terms.grace_days), PlanState::Ended);

        // An offer isn't a trial: it stays under a year paid for.
        let offered = organization(&conn).await;
        free(&offered, noon() + days(100), FreeWhy::Offer, &conn).await;
        write(&offered, Some(&paid(PlanName::Families, year, true)), noon(), &conn).await;
        let row = Plan::find(&offered, &conn).await.unwrap().unwrap();
        assert_eq!((row.free_until, row.free_why()), (Some(noon() + days(100)), Some(FreeWhy::Offer)));
    }

    /// The first the server hears of a payment can be that it's over: paid
    /// on a family's second trial day, refunded and canceled on its third,
    /// before any look saw it. That plan, over then, is the plan: the trial
    /// is retired and the 30 days count from the refund, however often it's
    /// said. A newer paid year over a long-lapsed one ends when it did. An
    /// offer stays, the operator's plan stands, and a page left unpaid
    /// changes nothing.
    #[rocket::async_test]
    async fn a_plan_paid_for_and_over_before_any_look_is_still_the_plan() {
        let conn = DbPool::for_test().await;
        let terms = crate::db::models::Terms::from_config();
        let days = TimeDelta::days;
        let started = noon() - days(2);
        let refunded = noon();
        let ended = |plan: PlanName, at: NaiveDateTime| {
            over(plan).ended(Some(PaidAndEnded {
                plan,
                at,
                subscription: Some("sub_refunded".to_owned()),
            }))
        };

        let family = organization(&conn).await;
        free(&family, started + days(30), FreeWhy::Trial, &conn).await;
        for at in [noon() + days(1), noon() + days(4)] {
            write(&family, Some(&ended(PlanName::Families, refunded)), at, &conn).await;
            let row = Plan::find(&family, &conn).await.unwrap().unwrap();
            assert_eq!(
                (row.plan.as_str(), row.standing(), row.until, row.renews, row.set_by.as_str()),
                ("families", Standing::Until, Some(refunded), false, "provider"),
                "{at}"
            );
            assert_eq!((row.free_until, row.free_why.as_deref()), (None, None));
            let state = row.state_at(at, terms.grace_days);
            assert_eq!(state, PlanState::Ended);
            assert_eq!(
                crate::db::models::keykeeper_plans::owners_only_from(&row, state, &terms),
                Some(refunded + days(30))
            );
        }

        // A year paid long ago, and a new one paid and refunded between two
        // looks: the new one's end.
        let ana = person(&conn).await;
        write(&ana, Some(&paid(PlanName::Premium, noon() - days(300), false)), noon() - days(400), &conn).await;
        write(&ana, Some(&ended(PlanName::Premium, noon() - days(1))), noon(), &conn).await;
        let row = Plan::find(&ana, &conn).await.unwrap().unwrap();
        assert_eq!(row.until, Some(noon() - days(1)));

        // An offer stays beside it.
        let offered = organization(&conn).await;
        free(&offered, noon() + days(100), FreeWhy::Offer, &conn).await;
        write(&offered, Some(&ended(PlanName::Families, refunded)), noon() + days(1), &conn).await;
        let row = Plan::find(&offered, &conn).await.unwrap().unwrap();
        assert_eq!((row.free_until, row.free_why()), (Some(noon() + days(100)), Some(FreeWhy::Offer)));
        assert_eq!(row.until, Some(refunded));

        // The operator's plan stands.
        let by_hand = organization(&conn).await;
        let operator = PlanWrite {
            plan: PlanName::Business,
            free_until: None,
            free_why: None,
            standing: Standing::Until,
            until: Some(noon() + days(200)),
            renews: false,
            billed: Billed::ByHand,
        };
        Plan::set(&by_hand, operator, SetBy::Operator, &conn).await.unwrap();
        write(&by_hand, Some(&ended(PlanName::Families, refunded)), noon() + days(1), &conn).await;
        let row = Plan::find(&by_hand, &conn).await.unwrap().unwrap();
        assert_eq!(
            (row.set_by.as_str(), row.plan.as_str(), row.until),
            ("operator", "business", Some(noon() + days(200)))
        );

        // A page left unpaid: over, with nothing paid, changes nothing.
        let unpaid = organization(&conn).await;
        free(&unpaid, started + days(30), FreeWhy::Trial, &conn).await;
        assert!(!write(&unpaid, Some(&over(PlanName::Families)), noon() + days(1), &conn).await);
        let row = Plan::find(&unpaid, &conn).await.unwrap().unwrap();
        assert_eq!((row.set_by.as_str(), row.free_until), ("server", Some(started + days(30))));
    }

    /// Beginning a deletion is all the server's own bookkeeping, in one
    /// transaction, before anything is removed: the deletion noted, and the
    /// note that what the customer pays for is canceled, keeping the open
    /// page's id, address and date, so it's closed whatever happens next.
    #[rocket::async_test]
    async fn a_deletion_begins_with_every_note_it_needs_at_once() {
        let conn = DbPool::for_test().await;
        let family = organization(&conn).await;
        // Nobody the provider knows: the deletion is noted, and that's all.
        assert_eq!(BillingDeletion::begin("standin", &family, noon(), &conn).await.unwrap(), None);
        assert!(BillingDeletion::marked(&family, &conn).await.unwrap());

        let paying = organization(&conn).await;
        assert!(BillingCustomer::record("standin", "cus_9", &paying, noon(), &conn).await.unwrap());
        let open = Checkout {
            provider: "standin".to_owned(),
            customer: "cus_9".to_owned(),
            plan: "families".to_owned(),
            attempt: "try_1".to_owned(),
            session: Some("cs_1".to_owned()),
            url: Some("https://pay.example.test/cs_1".to_owned()),
            created_at: noon(),
            expires_at: noon() + TimeDelta::days(1),
            payer_gone_at: None,
            looked_at: None,
        };
        Checkout::write(open.clone(), &conn).await.unwrap();
        let later = noon() + TimeDelta::hours(1);
        let gone = BillingDeletion::begin("standin", &paying, later, &conn).await.unwrap().unwrap();
        assert_eq!(
            (gone.session.as_deref(), gone.url.as_deref(), gone.attempt.as_str(), gone.expires_at, gone.payer_gone_at),
            (Some("cs_1"), open.url.as_deref(), "try_1", open.expires_at, Some(later))
        );
        assert_eq!(Checkout::of("standin", "cus_9", &conn).await.unwrap(), Some(gone.clone()));
        assert!(BillingDeletion::marked(&paying, &conn).await.unwrap());
        // Begun again (a deletion tried again): the same note, kept.
        assert_eq!(
            BillingDeletion::begin("standin", &paying, later + TimeDelta::hours(1), &conn).await.unwrap(),
            Some(gone)
        );
    }

    /// A delayed word that a plan is over never moves its end: the provider's
    /// paid end for that subscription is the end, however late it's read. A
    /// refund on day three read on day ten ends on day three; a year whose
    /// cancellation was missed, read on day 390, ends on day 365. Grace and
    /// the end's email only follow a renewal the provider said failed.
    #[rocket::async_test]
    async fn a_late_word_that_a_plan_is_over_never_moves_its_end() {
        use crate::db::keykeeper_schema::plan_notices;
        let conn = DbPool::for_test().await;
        let terms = crate::db::models::Terms::from_config();
        let day = |n: i64| noon() + TimeDelta::days(n);
        let over_at = |at: NaiveDateTime| {
            over(PlanName::Families).ended(Some(PaidAndEnded {
                plan: PlanName::Families,
                at,
                subscription: Some("sub_1".to_owned()),
            }))
        };
        let ended_unpaid = async |whose: &PlanOwner| {
            let plan = Plan::find(whose, &conn).await.unwrap().unwrap().uuid;
            conn.run(move |conn| {
                plan_notices::table
                    .filter(plan_notices::plan_uuid.eq(plan))
                    .filter(plan_notices::notice.eq("ended_unpaid"))
                    .count()
                    .get_result::<i64>(conn)
            })
            .await
            .unwrap()
        };
        let end_of = async |whose: &PlanOwner, at: NaiveDateTime| {
            let row = Plan::find(whose, &conn).await.unwrap().unwrap();
            let state = row.state_at(at, terms.grace_days);
            (row.until, crate::db::models::keykeeper_plans::owners_only_from(&row, state, &terms))
        };

        // Refunded on day three, read on day ten, and again on day twelve.
        let refunded = organization(&conn).await;
        write(&refunded, Some(&paid(PlanName::Families, day(365), true)), day(0), &conn).await;
        for at in [day(10), day(12)] {
            write(&refunded, Some(&over_at(day(3))), at, &conn).await;
            assert_eq!(end_of(&refunded, at).await, (Some(day(3)), Some(day(33))), "{at}");
        }
        assert_eq!(ended_unpaid(&refunded).await, 0);

        // Canceled to end with the year, the cancellation never seen, read on
        // day 390.
        let missed = organization(&conn).await;
        write(&missed, Some(&paid(PlanName::Families, day(365), true)), day(0), &conn).await;
        for at in [day(390), day(391)] {
            write(&missed, Some(&over_at(day(365))), at, &conn).await;
            assert_eq!(end_of(&missed, at).await, (Some(day(365)), Some(day(395))), "{at}");
        }
        assert_eq!(ended_unpaid(&missed).await, 0);

        // Over, with no paid end said, and no failure ever said: the paid end,
        // no grace, no email.
        let unsaid = organization(&conn).await;
        write(&unsaid, Some(&paid(PlanName::Families, day(365), true)), day(0), &conn).await;
        write(&unsaid, Some(&over(PlanName::Families)), day(390), &conn).await;
        assert_eq!(end_of(&unsaid, day(390)).await.0, Some(day(365)));
        assert_eq!(ended_unpaid(&unsaid).await, 0);

        // The provider said the renewal failed, then gave up: grace, and the
        // end's email.
        let failed = organization(&conn).await;
        write(&failed, Some(&paid(PlanName::Families, day(365), true)), day(0), &conn).await;
        write(&failed, Some(&paid(PlanName::Families, day(365), true).failed(true)), day(366), &conn).await;
        write(&failed, Some(&over(PlanName::Families)), day(390), &conn).await;
        assert_eq!(end_of(&failed, day(390)).await.0, Some(day(365 + terms.grace_days)));
        assert_eq!(ended_unpaid(&failed).await, 1);
    }

    /// The plan, how it's billed, and the provider's id for it are those of
    /// the period that gives the end, read after read. Families paid for and
    /// over 60 days ago, then Business with a card on file, whose card is
    /// removed today: Business by the day, ended today, with 30 days of
    /// shared access after, and still in the month's invoices, however often
    /// it's read. Families with a failed renewal given up on after its grace,
    /// read with nothing but an empty pool (a Business card removed before):
    /// Families, prepaid, ended with its grace, and the end's email.
    #[rocket::async_test]
    async fn the_period_that_gives_the_end_keeps_its_name() {
        use crate::db::keykeeper_schema::plan_notices;
        let conn = DbPool::for_test().await;
        let terms = crate::db::models::Terms::from_config();
        let day = |n: i64| noon() + TimeDelta::days(n);
        let families = |sub: &str, until: NaiveDateTime| {
            ProviderAnswer::new(
                PlanName::Families,
                Standing::Until,
                Some(until),
                true,
                Billed::Prepaid,
                Some(sub.to_owned()),
            )
            .unwrap()
        };
        let empty_pool =
            ProviderAnswer::new(PlanName::Business, Standing::None, None, false, Billed::ByTheDay, None).unwrap();

        // Families over 60 days ago, Business since, its card removed today.
        let moved = organization(&conn).await;
        write(&moved, Some(&families("sub_f", day(-60))), day(-425), &conn).await;
        let over_then = ProviderAnswer::new(
            PlanName::Families,
            Standing::None,
            None,
            false,
            Billed::Prepaid,
            Some("sub_f".to_owned()),
        )
        .unwrap()
        .ended(Some(PaidAndEnded {
            plan: PlanName::Families,
            at: day(-60),
            subscription: Some("sub_f".to_owned()),
        }));
        write(&moved, Some(&over_then), day(-59), &conn).await;
        let card = ProviderAnswer::new(PlanName::Business, Standing::Open, None, true, Billed::ByTheDay, None).unwrap();
        write(&moved, Some(&card), day(-30), &conn).await;
        for at in [day(0), day(0) + TimeDelta::hours(1), day(1)] {
            write(&moved, Some(&over_then), at, &conn).await;
            let row = Plan::find(&moved, &conn).await.unwrap().unwrap();
            assert_eq!(
                (row.plan.as_str(), row.billed.as_str(), row.provider_subscription.as_deref(), row.until),
                ("business", "by_the_day", None, Some(day(0))),
                "{at}"
            );
            let state = row.state_at(at, terms.grace_days);
            assert_eq!(
                crate::db::models::keykeeper_plans::owners_only_from(&row, state, &terms),
                Some(day(30)),
                "{at}"
            );
            let billed =
                crate::db::models::keykeeper_plan_invoices::plans_billed_by_the_day("standin", &conn).await.unwrap();
            assert!(billed.iter().any(|plan| plan.uuid == row.uuid), "{at}: in the month's invoices");
        }

        // Families, its renewal failed and given up on after grace, read with
        // an empty pool and no paid end, twice: Families still, and its email.
        let lapsed = organization(&conn).await;
        write(&lapsed, Some(&families("sub_g", day(0))), day(-30), &conn).await;
        write(&lapsed, Some(&families("sub_g", day(0)).failed(true)), day(1), &conn).await;
        let grace_ends = day(terms.grace_days);
        for at in [grace_ends + TimeDelta::hours(1), grace_ends + TimeDelta::days(1)] {
            write(&lapsed, Some(&empty_pool), at, &conn).await;
            let row = Plan::find(&lapsed, &conn).await.unwrap().unwrap();
            assert_eq!(
                (row.plan.as_str(), row.billed.as_str(), row.provider_subscription.as_deref(), row.until),
                ("families", "prepaid", Some("sub_g"), Some(grace_ends)),
                "{at}"
            );
        }
        let plan = Plan::find(&lapsed, &conn).await.unwrap().unwrap().uuid;
        let notes = conn
            .run(move |conn| {
                plan_notices::table
                    .filter(plan_notices::plan_uuid.eq(plan))
                    .filter(plan_notices::notice.eq("ended_unpaid"))
                    .count()
                    .get_result::<i64>(conn)
            })
            .await
            .unwrap();
        assert_eq!(notes, 1);
    }

    /// An answer read just before a renewal and taken in just after looks
    /// like one that says the renewal never came. Only the provider's word
    /// that the payment failed starts grace; until then the plan stays as it
    /// was, unconfirmed, and is asked about again.
    #[rocket::async_test]
    async fn an_answer_from_before_a_renewal_proves_nothing() {
        let conn = DbPool::for_test().await;
        let grace = crate::db::models::Terms::from_config().grace_days;
        let days = TimeDelta::days;
        let renewal = noon();
        let ana = person(&conn).await;
        write(&ana, Some(&paid(PlanName::Premium, renewal, true)), renewal - days(30), &conn).await;
        // The same period, read after its date: nothing confirmed.
        write(&ana, Some(&paid(PlanName::Premium, renewal, true)), renewal + TimeDelta::seconds(1), &conn).await;
        let row = Plan::find(&ana, &conn).await.unwrap().unwrap();
        assert_eq!(row.checked_at, Some(renewal - days(30)));
        assert_eq!(row.state_at(renewal + days(9), grace), PlanState::Active);
        // Read before the date and taken in after it: nothing either.
        write(&ana, Some(&paid(PlanName::Premium, renewal, true).failed(true)), renewal - TimeDelta::seconds(1), &conn)
            .await;
        let row = Plan::find(&ana, &conn).await.unwrap().unwrap();
        assert_eq!(row.state_at(renewal + days(9), grace), PlanState::Active);
        // The provider says it failed, asked after the date: grace from the date.
        write(&ana, Some(&paid(PlanName::Premium, renewal, true).failed(true)), renewal + days(1), &conn).await;
        let row = Plan::find(&ana, &conn).await.unwrap().unwrap();
        assert_eq!(row.checked_at, Some(renewal + days(1)));
        assert_eq!(row.state_at(renewal + days(1), grace), PlanState::PaymentDue);
        assert_eq!(row.state_at(renewal + days(grace) + TimeDelta::seconds(1), grace), PlanState::Ended);
        // Renewed after all: the new period.
        write(&ana, Some(&paid(PlanName::Premium, renewal + days(365), true)), renewal + days(2), &conn).await;
        let row = Plan::find(&ana, &conn).await.unwrap().unwrap();
        assert_eq!(row.state_at(renewal + days(9), grace), PlanState::Active);
    }

    /// Pages to pay are acted on only as they are now: closing or noting a
    /// look by an older page's key leaves a newer page alone; an open page
    /// never replaces the note that its payer was deleted; the first page's
    /// key is the owner's until the provider knows them; and a deletion,
    /// noted, keeps pages from opening until it's forgotten.
    #[rocket::async_test]
    async fn pages_to_pay_are_acted_on_only_as_they_are_now() {
        let conn = DbPool::for_test().await;
        let page = |attempt: &str, gone: Option<NaiveDateTime>| Checkout {
            provider: "standin".to_owned(),
            customer: "cus_1".to_owned(),
            plan: "families".to_owned(),
            attempt: attempt.to_owned(),
            session: Some(format!("cs_{attempt}")),
            url: None,
            created_at: noon(),
            expires_at: noon() + TimeDelta::days(1),
            payer_gone_at: gone,
            looked_at: None,
        };
        Checkout::write(page("new", None), &conn).await.unwrap();
        Checkout::close_attempt("standin", "cus_1", "old", &conn).await.unwrap();
        Checkout::looked("standin", "cus_1", "old", noon(), &conn).await.unwrap();
        let now = Checkout::of("standin", "cus_1", &conn).await.unwrap().unwrap();
        assert_eq!((now.attempt.as_str(), now.looked_at), ("new", None));
        Checkout::looked("standin", "cus_1", "new", noon(), &conn).await.unwrap();
        assert_eq!(Checkout::of("standin", "cus_1", &conn).await.unwrap().unwrap().looked_at, Some(noon()));

        // The note that the payer was deleted stays under a page written after.
        Checkout::write(page("gone", Some(noon())), &conn).await.unwrap();
        assert!(Checkout::write(page("later", None), &conn).await.is_err());
        let now = Checkout::of("standin", "cus_1", &conn).await.unwrap().unwrap();
        assert_eq!((now.attempt.as_str(), now.payer_gone_at), ("gone", Some(noon())));
        Checkout::close_attempt("standin", "cus_1", "gone", &conn).await.unwrap();
        assert_eq!(Checkout::of("standin", "cus_1", &conn).await.unwrap(), None);

        // The first page's key: the same for the same plan within its time.
        let ana = person(&conn).await;
        let fresh = TimeDelta::hours(23);
        let (first, asked_before) = FirstPage::attempt("standin", &ana, "premium", noon(), fresh, &conn).await.unwrap();
        assert!(!asked_before);
        let again =
            FirstPage::attempt("standin", &ana, "premium", noon() + TimeDelta::hours(1), fresh, &conn).await.unwrap();
        assert_eq!(again, (first.clone(), true));
        let first = (first, false);
        let other_plan =
            FirstPage::attempt("standin", &ana, "families", noon() + TimeDelta::hours(2), fresh, &conn).await.unwrap();
        assert_ne!(other_plan, first);
        let late =
            FirstPage::attempt("standin", &ana, "families", noon() + TimeDelta::days(2), fresh, &conn).await.unwrap();
        assert_ne!(late, other_plan);
        FirstPage::done("standin", &ana, &conn).await.unwrap();
        assert_ne!(
            FirstPage::attempt("standin", &ana, "families", noon() + TimeDelta::days(2), fresh, &conn).await.unwrap(),
            late
        );

        // A deletion, noted, until it's forgotten.
        let family = organization(&conn).await;
        assert!(!BillingDeletion::marked(&family, &conn).await.unwrap());
        BillingDeletion::mark(&family, noon(), &conn).await.unwrap();
        assert!(BillingDeletion::marked(&family, &conn).await.unwrap());
        BillingDeletion::forget_before(noon(), &conn).await.unwrap();
        assert!(BillingDeletion::marked(&family, &conn).await.unwrap());
        BillingDeletion::forget_before(noon() + TimeDelta::seconds(1), &conn).await.unwrap();
        assert!(!BillingDeletion::marked(&family, &conn).await.unwrap());
    }

    /// A hold on a family's places ends with the page or the key it's for,
    /// in the same transaction, and with nothing else: a page closed, a page
    /// written over another, a first page's key replaced, turned down, or
    /// forgotten. Another attempt's hold stays.
    #[rocket::async_test]
    async fn a_hold_ends_with_its_page_and_only_then() {
        use crate::db::models::Membership;
        let conn = DbPool::for_test().await;
        let held = async |whose: &PlanOwner| {
            let PlanOwner::Organization(org) = whose.clone() else {
                unreachable!()
            };
            conn.run(move |conn| crate::db::models::keykeeper_plans::families_pending(conn, &org)).await.unwrap()
        };
        let hold = async |whose: &PlanOwner, attempt: &str| {
            let PlanOwner::Organization(org) = whose else {
                unreachable!()
            };
            Membership::reserve_families(org, 6, attempt, &conn).await.unwrap();
        };
        let page = |customer: &str, attempt: &str| Checkout {
            provider: "standin".to_owned(),
            customer: customer.to_owned(),
            plan: "families".to_owned(),
            attempt: attempt.to_owned(),
            session: Some(format!("cs_{attempt}")),
            url: Some(format!("https://pay.example.test/{attempt}")),
            created_at: noon(),
            expires_at: noon() + TimeDelta::days(1),
            payer_gone_at: None,
            looked_at: None,
        };

        // Closed by its own key: ended. By another's: it stays.
        let closed = organization(&conn).await;
        hold(&closed, "a1").await;
        Checkout::write(page("cus_closed", "a1"), &conn).await.unwrap();
        Checkout::close_attempt("standin", "cus_closed", "other", &conn).await.unwrap();
        assert!(held(&closed).await);
        Checkout::close_attempt("standin", "cus_closed", "a1", &conn).await.unwrap();
        assert!(!held(&closed).await);

        // Written over by a page for something else: the old one's hold ends;
        // written again with the same key (its answer came): it stays.
        let replaced = organization(&conn).await;
        hold(&replaced, "r1").await;
        Checkout::write(page("cus_replaced", "r1"), &conn).await.unwrap();
        Checkout::write(page("cus_replaced", "r1"), &conn).await.unwrap();
        assert!(held(&replaced).await);
        Checkout::write(
            Checkout {
                plan: "business".to_owned(),
                ..page("cus_replaced", "r2")
            },
            &conn,
        )
        .await
        .unwrap();
        assert!(!held(&replaced).await);

        // A first page's key: kept while it's asked for again, ended when it's
        // replaced for another plan, turned down, or forgotten.
        let fresh = TimeDelta::hours(23);
        for (label, end) in [("replaced", 0), ("refused", 1), ("forgotten", 2)] {
            let family = organization(&conn).await;
            let (first, _) = FirstPage::attempt("standin", &family, "families", noon(), fresh, &conn).await.unwrap();
            hold(&family, &first).await;
            let again = FirstPage::attempt("standin", &family, "families", noon(), fresh, &conn).await.unwrap();
            assert_eq!(again, (first.clone(), true));
            assert!(held(&family).await, "{label}");
            match end {
                0 => {
                    FirstPage::attempt("standin", &family, "business", noon(), fresh, &conn).await.unwrap();
                }
                1 => {
                    FirstPage::retire("standin", &family, "not it", &conn).await.unwrap();
                    assert!(held(&family).await, "{label}");
                    FirstPage::retire("standin", &family, &first, &conn).await.unwrap();
                }
                _ => {
                    FirstPage::forget_before(noon(), &conn).await.unwrap();
                    assert!(held(&family).await, "{label}");
                    FirstPage::forget_before(noon() + TimeDelta::seconds(1), &conn).await.unwrap();
                }
            }
            assert!(!held(&family).await, "{label}");
        }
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

    /// Writing down a first page's key, its customer with its page, a page
    /// asked for, the page the provider made for it, and forgetting old keys
    /// each read before they write: each waits for a write in progress
    /// elsewhere (a webhook's record of itself, a job's, another request's)
    /// instead of failing with "database is locked", which SQLite answers at
    /// once to a transaction that has read when it comes to write while
    /// another connection holds the write lock. A page to pay that failed so
    /// answered with no page.
    #[rocket::async_test]
    async fn pages_to_pay_and_their_keys_wait_for_a_write_in_progress() {
        const ANOTHER_WRITE: std::time::Duration = std::time::Duration::from_millis(300);
        let pool = DbPool::for_test_pool_of(2);
        let conn = pool.get().await.unwrap();
        let ana = person(&conn).await;
        let page = |attempt: &str, url: Option<&str>| Checkout {
            provider: "standin".to_owned(),
            customer: "cus_ana".to_owned(),
            plan: "premium".to_owned(),
            attempt: attempt.to_owned(),
            session: Some(format!("cs_{attempt}")),
            url: url.map(str::to_owned),
            created_at: noon(),
            expires_at: noon() + TimeDelta::days(1),
            payer_gone_at: None,
            looked_at: None,
        };
        // Each one's own, with what it needs written first, so each says
        // whether it waited.
        let mut refused = Vec::new();
        let mut waited = |what: &str, e: &crate::error::Error| refused.push(format!("{what}: {}", e.message()));
        let fresh = TimeDelta::hours(23);

        let released = pool.hold_write_lock(ANOTHER_WRITE).await;
        let first = FirstPage::attempt("standin", &ana, "premium", noon(), fresh, &conn).await;
        released.await.unwrap();
        if let Err(e) = &first {
            waited("a first page's key", e);
        }

        let (first, _) = FirstPage::attempt("standin", &ana, "premium", noon(), fresh, &conn).await.unwrap();
        let released = pool.hold_write_lock(ANOTHER_WRITE).await;
        let recorded = BillingCustomer::record_with_page(
            &ana,
            noon(),
            page(&first, Some("https://pay.example.test/first")),
            None,
            &conn,
        )
        .await;
        released.await.unwrap();
        match &recorded {
            Ok(recorded) => assert!(recorded, "its key is there"),
            Err(e) => waited("the customer with its page", e),
        }

        let released = pool.hold_write_lock(ANOTHER_WRITE).await;
        let asked = Checkout::write(page("second", None), &conn).await;
        released.await.unwrap();
        if let Err(e) = &asked {
            waited("a page asked for", e);
            Checkout::write(page("second", None), &conn).await.unwrap();
        }

        let released = pool.hold_write_lock(ANOTHER_WRITE).await;
        let opened = Checkout::write_opened(page("second", Some("https://pay.example.test/second")), None, &conn).await;
        released.await.unwrap();
        match &opened {
            Ok(opened) => assert!(opened, "it was asked for"),
            Err(e) => waited("the page the provider made", e),
        }

        let released = pool.hold_write_lock(ANOTHER_WRITE).await;
        let forgotten = FirstPage::forget_before(noon() + TimeDelta::days(2), &conn).await;
        released.await.unwrap();
        if let Err(e) = &forgotten {
            waited("forgetting old keys", e);
        }
        assert_eq!(refused, Vec::<String>::new(), "each waits for the other write");

        assert_eq!(BillingCustomer::of("standin", &ana, &conn).await.unwrap().as_deref(), Some("cus_ana"));
        let open = Checkout::of("standin", "cus_ana", &conn).await.unwrap().unwrap();
        assert_eq!((open.attempt.as_str(), open.url.as_deref()), ("second", Some("https://pay.example.test/second")));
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
