// Keykeeper: the plans' clock (DESIGN.md, "Plans and billing", "What happens
// when payment stops", in the meta repo), a scheduled job
// (PLAN_REMINDERS_SCHEDULE) that does nothing unless PLANS_ENFORCED is on:
//
// - organizations and MSPs with no plan get a trial (`run_clock`);
// - when the clock moves a plan into another state (a trial ending, grace
//   starting or ending), the people it reaches are sent the sync notice the
//   apps already act on, once;
// - when only an organization's own owners can open its shared items, 30
//   days after its plan ended (PLAN_OWNERS_ONLY_DAYS), the same notice, once,
//   so open devices drop its items then;
// - owners get the reminders, once each: a trial ending in 7 days and in 1
//   day, and for a renewing plan in grace, 3 days before grace ends and when
//   it has. An MSP's go to its admins, and a person's Premium to them. Each
//   says when only an organization's own owners would open its shared items.
//
// What's due, and that nothing goes twice, is worked out in
// `src/db/models/keykeeper_plan_clock.rs`. The words are here. "At the
// failure" of a payment needs a payment provider, and isn't sent yet.

use chrono::{NaiveDateTime, TimeDelta, Utc};

use crate::{
    CONFIG,
    api::notifications::WebSocketUsers,
    db::{
        DbConn, DbPool,
        models::{BeforeSending, DueReminder, FreeWhy, PlanName, PlanOwner, Reminder, ReminderSend, run_clock},
    },
    mail,
};

use super::keykeeper_plans::tell_people_to_sync;

/// The job. Where plans aren't enforced it does nothing at all.
pub async fn plan_clock_job(pool: DbPool) {
    if !CONFIG.plans_enforced() {
        return;
    }
    let Ok(conn) = pool.get().await else {
        error!("Failed to get a database connection for the plans' clock");
        return;
    };
    run(Utc::now().naive_utc(), &conn, &crate::api::WS_USERS).await;
}

async fn run(at: NaiveDateTime, conn: &DbConn, ws: &WebSocketUsers) {
    // The run's own time, `at` and however long it has taken since.
    let started = std::time::Instant::now();
    let now = || at + TimeDelta::from_std(started.elapsed()).unwrap_or_default();
    let (changed, due) = match run_clock(at, conn).await {
        Ok(found) => found,
        Err(e) => {
            error!("The plans' clock couldn't run: {e:#?}");
            return;
        }
    };
    for whose in &changed {
        tell_people_to_sync(whose, conn, ws).await;
    }
    let grace_days = CONFIG.plan_grace_days();
    for reminder in due {
        let (subject, paragraphs) = words(&reminder, grace_days);
        // Taken to send before it went, so it never goes twice, and looked at
        // again just before it goes. Each one that went is marked so; one
        // that didn't, or that isn't due to that person any more, is let go
        // and tried again at the next run while it's still due, and so is one
        // this run never got to. Its Message-ID is the same each time it's
        // sent to that person.
        for to in &reminder.to {
            let noted = match ReminderSend::check(&reminder, &to.user, now(), grace_days, conn).await {
                Ok(BeforeSending::Send(address)) => {
                    let id = reminder.delivery_id(&to.user);
                    match mail::send_plan_reminder(&address, &subject, &paragraphs, &id).await {
                        Ok(()) => ReminderSend::sent(&reminder, &to.user, now(), conn).await,
                        Err(e) => {
                            warn!("A plan's reminder couldn't be sent to {address}: {e:#?}");
                            ReminderSend::release(&reminder, &to.user, conn).await
                        }
                    }
                }
                Ok(BeforeSending::LetGo) => ReminderSend::release(&reminder, &to.user, conn).await,
                Ok(BeforeSending::NotOurs) => Ok(()),
                // Left taken: a later run takes it again once `CLAIM_FOR` has passed.
                Err(e) => Err(e),
            };
            if let Err(e) = noted {
                error!("Whether a plan's reminder went to {} couldn't be checked or noted: {e:#?}", to.email);
            }
        }
    }
}

/// A day, in words: "March 1, 2027".
fn day(date: &NaiveDateTime) -> String {
    date.format("%B %-d, %Y").to_string()
}

/// A moment, in words, in UTC: "Monday, March 1, 2027, at 12:00 PM UTC".
fn moment(date: &NaiveDateTime) -> String {
    date.format("%A, %B %-d, %Y, at %-I:%M %p UTC").to_string()
}

/// Two-step codes, which the apps show only with Premium (DESIGN.md, "What the
/// server refuses", decision 2): said for Premium and Families, whose people
/// lose them when the plan ends. The keys stay in the items.
const CODES_YOURS: &str = "Without Premium, two-step login codes don't show on your items; their keys stay, and the codes come back with Premium.";
const CODES_MEMBERS: &str = "Without Premium, members' two-step login codes don't show on their own items; the keys stay, and the codes come back with Premium.";

/// What stops for whose plan it is, said as of then (`after`) or of now.
fn what_stops(whose: &PlanOwner, plan: Option<PlanName>, name: &str, after: bool) -> String {
    let (nothing, now, have, stop) = if after {
        ("After that, nothing", "", "have", "stop too")
    } else {
        ("Nothing", " now", "had", "have stopped too")
    };
    match whose {
        PlanOwner::User(_) => format!(
            "{}our own plan no longer gives you attaching files, sending files, or the data breach report. {CODES_YOURS}",
            if after {
                "After that, y"
            } else {
                "Y"
            }
        ),
        PlanOwner::Organization(_) => format!(
            "{nothing} new can be added to {name}{now}: no new people, shared items, shared folders, groups, or attachments. Premium features its members {have} through {name} {stop}.{}",
            if plan == Some(PlanName::Families) {
                format!(" {CODES_MEMBERS}")
            } else {
                String::new()
            }
        ),
        PlanOwner::Msp(_) => format!(
            "{nothing} new can be added to {name}'s clients{now}: no new people, shared items, shared folders, groups, or attachments, and {name} can't take on new clients or invite staff. Premium features your staff and your clients' people {have} through {name} {stop}."
        ),
    }
}

/// What keeps working, which is everything that's there: for a person, all of
/// it; for an organization or a pool, everything until `owners_only`
/// (PLAN_OWNERS_ONLY_DAYS after the plan stops being in effect), and then,
/// until it's paid for, only for its own owners (DESIGN.md, "What happens
/// when payment stops").
fn what_keeps(whose: &PlanOwner, name: &str, owners_only: &NaiveDateTime) -> String {
    match whose {
        PlanOwner::User(_) => "Nothing is deleted. Your items and the files already attached to them stay, and you can still open, change, export, and delete all of it.".to_owned(),
        PlanOwner::Organization(_) => format!(
            "Nothing is deleted. Everyone in {name} can still sign in, and open, change, export, and delete everything in it until {}. After that, until it's paid for, only its own owners can open its shared items, and they can always export them.",
            moment(owners_only)
        ),
        PlanOwner::Msp(_) => format!(
            "Nothing is deleted. Everyone in your clients can still sign in, and open, change, export, and delete everything in them until {}, and your staff keep the MSP console and their places in each client. After that, until it's paid for, only each client's own owners can open its shared items, and your staff can't.",
            moment(owners_only)
        ),
    }
}

/// An MSP's clients, for its trial's email.
fn clients(count: usize) -> String {
    match count {
        0 => String::new(),
        1 => " It covers 1 client organization.".to_owned(),
        n => format!(" It covers {n} client organizations."),
    }
}

/// Keykeeper: what's missing when a bank account was put on file and its
/// small deposits haven't been confirmed, so nothing can be charged.
const BANK_UNCONFIRMED: &str = "The bank account put on file isn't confirmed yet, so it can't be charged. Look for two small deposits in it, which take 1 to 2 business days to arrive, and an email with a link to confirm them.";

/// The subject and the paragraphs of a reminder. Plain: whose plan, the date
/// in words, what's missing, what stops, and what keeps working.
fn words(due: &DueReminder, grace_days: i64) -> (String, Vec<String>) {
    let (mut subject, mut paragraphs) = reminder_words(due, grace_days);
    if let Some((instead, first)) = not_charged(due, grace_days)
        && let Some(paragraph) = paragraphs.first_mut()
    {
        *paragraph = first;
        if let Some(instead) = instead {
            subject = instead;
        }
    }
    if due.row.bank_unconfirmed {
        paragraphs.insert(1.min(paragraphs.len()), BANK_UNCONFIRMED.to_owned());
    }
    (subject, paragraphs)
}

/// Keykeeper: a payment-due reminder's first paragraph (and, where it says a
/// payment failed, its subject) when the month wasn't charged at all, because
/// the method on file had a payment disputed: what happened, not that a
/// payment failed. None for any other reminder.
fn not_charged(due: &DueReminder, grace_days: i64) -> Option<(Option<String>, String)> {
    let method = match due.row.payment_note.as_deref() {
        Some("not_charged_card") => "card",
        Some("not_charged_bank_account") => "bank account",
        _ => return None,
    };
    let name = due.name.as_deref().unwrap_or("Your organization");
    let ends = &due.about;
    let why = format!(
        "We didn't charge the {method} on file for {name}'s PassBundle plan, because an earlier payment with it was disputed."
    );
    match due.reminder {
        Reminder::PaymentFailed => Some((
            Some(format!("{name}'s PassBundle invoice wasn't charged")),
            format!(
                "{why} Everything keeps working until {}, and the plan ends then unless the invoice is paid. To pay it, or to add another payment method, open the plan's page in the web vault and choose Manage payment.",
                moment(ends)
            ),
        )),
        Reminder::GraceThreeDays => {
            let paid = due.row.until.map(|until| moment(&until)).unwrap_or_default();
            Some((
                None,
                format!(
                    "{why} It was paid through {paid}, and it ends on {} unless it's paid by then. Choose Manage payment on its Plan page to pay this month or add another payment method.",
                    moment(ends)
                ),
            ))
        }
        Reminder::GraceEnded => Some((
            None,
            format!(
                "{why} The plan ended on {}, {grace_days} days after that month was due. Choose Manage payment on its Plan page to pay it or add another payment method.",
                moment(ends)
            ),
        )),
        _ => None,
    }
}

/// See `words`: each reminder's own words.
fn reminder_words(due: &DueReminder, grace_days: i64) -> (String, Vec<String>) {
    let name = due.name.as_deref().unwrap_or("Your organization");
    let person = matches!(due.whose, PlanOwner::User(_));
    let offer = due.row.free_why() == Some(FreeWhy::Offer);
    let pool = if matches!(due.whose, PlanOwner::Msp(_)) {
        clients(due.clients)
    } else {
        String::new()
    };
    let ends = &due.about;
    // When only its own owners could open an organization's shared items.
    let owners_only = TimeDelta::try_days(CONFIG.plan_owners_only_days())
        .and_then(|days| ends.checked_add_signed(days))
        .unwrap_or(*ends);
    match due.reminder {
        Reminder::TrialSevenDays | Reminder::TrialOneDay => {
            let (subject, first) = match (person, offer) {
                // Keykeeper: days the operator recorded as paid by hand.
                _ if due.row.free_why() == Some(FreeWhy::Paid) => (
                    format!("What was paid for PassBundle for {name} ends on {}", day(ends)),
                    format!("What was paid for {name} lasts until {}.{pool}", moment(ends)),
                ),
                (true, false) => (
                    format!("Your PassBundle Premium trial ends on {}", day(ends)),
                    format!("Your free trial of Premium ends on {}.", moment(ends)),
                ),
                (true, true) => (
                    format!("Your free months of PassBundle Premium end on {}", day(ends)),
                    format!("Your free months of Premium end on {}.", moment(ends)),
                ),
                (false, false) => (
                    format!("The PassBundle trial for {name} ends on {}", day(ends)),
                    format!("The free trial for {name} ends on {}.{pool}", moment(ends)),
                ),
                (false, true) => (
                    format!("The free months of PassBundle for {name} end on {}", day(ends)),
                    format!("The free months for {name} end on {}.{pool}", moment(ends)),
                ),
            };
            (
                subject,
                vec![
                    first,
                    what_stops(&due.whose, due.row.name(), name, true),
                    what_keeps(&due.whose, name, &owners_only),
                ],
            )
        }
        // Keykeeper: only a plan billed by the day has it (`reminder_due`):
        // an organization's or an MSP's pool, billed after each month.
        Reminder::PaymentFailed => (
            format!("The payment for {name}'s PassBundle invoice didn't go through"),
            vec![
                format!(
                    "The payment for {name}'s PassBundle invoice didn't go through.{pool} Everything keeps working until {}, and the plan ends then unless the invoice is paid. To pay it, or to change how it's paid, open the plan's page in the web vault and choose Manage payment.",
                    moment(ends)
                ),
                what_stops(&due.whose, due.row.name(), name, true),
                what_keeps(&due.whose, name, &owners_only),
            ],
        ),
        Reminder::GraceThreeDays => {
            let paid = due.row.until.map(|until| moment(&until)).unwrap_or_default();
            let (subject, first) = if person {
                (
                    format!("Your PassBundle Premium ends on {} unless it's paid", day(ends)),
                    format!(
                        "The payment for your Premium hasn't come through. It was paid through {paid}, and it ends on {} unless it's paid by then.",
                        moment(ends)
                    ),
                )
            } else {
                (
                    format!("{name}'s PassBundle plan ends on {} unless it's paid", day(ends)),
                    format!(
                        "The payment for {name}'s PassBundle plan hasn't come through. It was paid through {paid}, and it ends on {} unless it's paid by then.",
                        moment(ends)
                    ),
                )
            };
            (
                subject,
                vec![
                    first,
                    what_stops(&due.whose, due.row.name(), name, true),
                    what_keeps(&due.whose, name, &owners_only),
                ],
            )
        }
        Reminder::GraceEnded => {
            let (subject, first) = if person {
                (
                    "Your PassBundle Premium has ended".to_owned(),
                    format!(
                        "Your Premium ended on {}, {grace_days} days after it was due, because its payment didn't come through.",
                        moment(ends)
                    ),
                )
            } else {
                (
                    format!("{name}'s PassBundle plan has ended"),
                    format!(
                        "{name}'s PassBundle plan ended on {}, {grace_days} days after it was due, because its payment didn't come through.",
                        moment(ends)
                    ),
                )
            };
            let mut keeps = what_keeps(&due.whose, name, &owners_only);
            keeps.push_str(" Once it's paid, everything works as it did.");
            (subject, vec![first, what_stops(&due.whose, due.row.name(), name, false), keeps])
        }
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeDelta;

    use super::*;
    use crate::db::models::{Billed, Plan, SetBy, Standing};

    fn noon() -> NaiveDateTime {
        chrono::NaiveDate::from_ymd_opt(2027, 3, 1).unwrap().and_hms_opt(12, 0, 0).unwrap()
    }

    fn row(free_why: Option<&str>, until: Option<NaiveDateTime>) -> Plan {
        Plan {
            uuid: "plan".to_owned(),
            user_uuid: None,
            org_uuid: None,
            msp_uuid: None,
            plan: "business".to_owned(),
            free_until: free_why.map(|_| noon()),
            free_why: free_why.map(str::to_owned),
            standing: if until.is_some() {
                Standing::Until
            } else {
                Standing::None
            }
            .as_str()
            .to_owned(),
            until,
            renews: until.is_some(),
            billed: Billed::ByHand.as_str().to_owned(),
            set_by: SetBy::Operator.as_str().to_owned(),
            provider: None,
            provider_customer: None,
            provider_subscription: None,
            checked_at: None,
            updated_at: noon(),
            bank_unconfirmed: false,
            payment_note: None,
        }
    }

    fn due(whose: PlanOwner, name: Option<&str>, reminder: Reminder, row: Plan) -> DueReminder {
        DueReminder {
            plan_uuid: row.uuid.clone(),
            about: match reminder {
                Reminder::TrialSevenDays | Reminder::TrialOneDay => row.free_until.unwrap(),
                _ => row.until.unwrap() + TimeDelta::days(14),
            },
            whose,
            reminder,
            row,
            name: name.map(str::to_owned),
            clients: 3,
            to: vec![crate::db::models::Recipient {
                user: "owner".to_owned().into(),
                email: "owner@example.test".to_owned(),
            }],
            taken_at: noon(),
        }
    }

    /// A bank account put on file and not confirmed yet: each reminder says
    /// what's missing, right after its first line.
    #[test]
    fn a_reminder_says_when_the_bank_account_isnt_confirmed_yet() {
        let waiting = Plan {
            bank_unconfirmed: true,
            ..row(Some("trial"), None)
        };
        let (_, paragraphs) = words(&due(acme(), Some("Acme"), Reminder::TrialSevenDays, waiting), 14);
        assert_eq!(paragraphs.len(), 4);
        assert_eq!(
            paragraphs[1],
            "The bank account put on file isn't confirmed yet, so it can't be charged. Look for two small deposits in it, which take 1 to 2 business days to arrive, and an email with a link to confirm them."
        );
        let ended = Plan {
            bank_unconfirmed: true,
            ..row(None, Some(noon()))
        };
        let (_, paragraphs) = words(&due(acme(), Some("Acme"), Reminder::GraceEnded, ended), 14);
        assert_eq!(paragraphs[1], BANK_UNCONFIRMED);
        // Confirmed (or none put on file): not a word about it.
        let (_, paragraphs) = words(&due(acme(), Some("Acme"), Reminder::TrialSevenDays, row(Some("trial"), None)), 14);
        assert!(paragraphs.iter().all(|paragraph| !paragraph.contains("confirmed")));
    }

    /// A month not charged because the method on file had a payment
    /// disputed: the reminders say that, not that a payment failed.
    #[test]
    fn a_month_not_charged_says_why_and_where_to_pay() {
        let card = Plan {
            payment_note: Some("not_charged_card".to_owned()),
            ..row(None, Some(noon()))
        };
        let (_, paragraphs) = words(&due(acme(), Some("Acme"), Reminder::GraceThreeDays, card.clone()), 14);
        assert!(
            paragraphs[0].starts_with(
                "We didn't charge the card on file for Acme's PassBundle plan, because an earlier payment with it was disputed. It was paid through"
            ),
            "{}",
            paragraphs[0]
        );
        assert!(
            paragraphs[0]
                .ends_with("Choose Manage payment on its Plan page to pay this month or add another payment method.")
        );
        assert!(paragraphs.iter().all(|paragraph| !paragraph.contains("hasn't come through")));
        let bank = Plan {
            payment_note: Some("not_charged_bank_account".to_owned()),
            ..card
        };
        let (_, paragraphs) = words(&due(acme(), Some("Acme"), Reminder::GraceEnded, bank), 14);
        assert!(paragraphs[0].starts_with("We didn't charge the bank account on file for Acme's PassBundle plan"));
        assert!(paragraphs.iter().all(|paragraph| !paragraph.contains("didn't come through")));
        // A dispute not decided, or none: the reminder's own words.
        let disputed = Plan {
            payment_note: Some("disputed".to_owned()),
            ..row(None, Some(noon()))
        };
        let (_, own) = words(&due(acme(), Some("Acme"), Reminder::GraceThreeDays, disputed), 14);
        assert!(own[0].starts_with("The payment for Acme's PassBundle plan hasn't come through."));
        // The email at once: its subject too.
        let card = Plan {
            payment_note: Some("not_charged_card".to_owned()),
            ..row(None, Some(noon()))
        };
        let (subject, paragraphs) = words(&due(acme(), Some("Acme"), Reminder::PaymentFailed, card), 14);
        assert_eq!(subject, "Acme's PassBundle invoice wasn't charged");
        assert!(paragraphs[0].starts_with("We didn't charge the card on file for Acme's PassBundle plan, because an earlier payment with it was disputed. Everything keeps working until"));
        assert!(paragraphs.iter().all(|paragraph| !paragraph.contains("didn't go through")));
    }

    fn acme() -> PlanOwner {
        PlanOwner::Organization("acme".to_owned().into())
    }

    #[test]
    fn dates_read_in_words_in_utc() {
        assert_eq!(day(&noon()), "March 1, 2027");
        assert_eq!(moment(&noon()), "Monday, March 1, 2027, at 12:00 PM UTC");
        let morning = noon() - TimeDelta::hours(3) - TimeDelta::minutes(55);
        assert_eq!(moment(&morning), "Monday, March 1, 2027, at 8:05 AM UTC");
    }

    #[test]
    fn a_trials_reminder_says_the_date_what_stops_and_that_nothing_is_deleted() {
        let (subject, paragraphs) =
            words(&due(acme(), Some("Acme"), Reminder::TrialSevenDays, row(Some("trial"), None)), 14);
        assert_eq!(subject, "The PassBundle trial for Acme ends on March 1, 2027");
        assert_eq!(
            paragraphs,
            vec![
                "The free trial for Acme ends on Monday, March 1, 2027, at 12:00 PM UTC.",
                "After that, nothing new can be added to Acme: no new people, shared items, shared folders, groups, or attachments. Premium features its members have through Acme stop too.",
                "Nothing is deleted. Everyone in Acme can still sign in, and open, change, export, and delete everything in it until Wednesday, March 31, 2027, at 12:00 PM UTC. After that, until it's paid for, only its own owners can open its shared items, and they can always export them.",
            ]
        );
        // The day before says the same.
        assert_eq!(
            words(&due(acme(), Some("Acme"), Reminder::TrialOneDay, row(Some("trial"), None)), 14),
            (subject, paragraphs)
        );

        // An offer's free months.
        let (subject, paragraphs) =
            words(&due(acme(), Some("Acme"), Reminder::TrialOneDay, row(Some("offer"), None)), 14);
        assert_eq!(subject, "The free months of PassBundle for Acme end on March 1, 2027");
        assert_eq!(paragraphs[0], "The free months for Acme end on Monday, March 1, 2027, at 12:00 PM UTC.");

        // An MSP's pool, to its admins.
        let msp = PlanOwner::Msp("northwind".to_owned().into());
        let (subject, paragraphs) =
            words(&due(msp, Some("Northwind IT"), Reminder::TrialSevenDays, row(Some("trial"), None)), 14);
        assert_eq!(subject, "The PassBundle trial for Northwind IT ends on March 1, 2027");
        assert_eq!(
            paragraphs,
            vec![
                "The free trial for Northwind IT ends on Monday, March 1, 2027, at 12:00 PM UTC. It covers 3 client organizations.",
                "After that, nothing new can be added to Northwind IT's clients: no new people, shared items, shared folders, groups, or attachments, and Northwind IT can't take on new clients or invite staff. Premium features your staff and your clients' people have through Northwind IT stop too.",
                "Nothing is deleted. Everyone in your clients can still sign in, and open, change, export, and delete everything in them until Wednesday, March 31, 2027, at 12:00 PM UTC, and your staff keep the MSP console and their places in each client. After that, until it's paid for, only each client's own owners can open its shared items, and your staff can't.",
            ]
        );

        // A person's Premium.
        let ana = PlanOwner::User("ana".to_owned().into());
        let (subject, paragraphs) = words(&due(ana, None, Reminder::TrialSevenDays, row(Some("trial"), None)), 14);
        assert_eq!(subject, "Your PassBundle Premium trial ends on March 1, 2027");
        assert_eq!(
            paragraphs,
            vec![
                "Your free trial of Premium ends on Monday, March 1, 2027, at 12:00 PM UTC.",
                "After that, your own plan no longer gives you attaching files, sending files, or the data breach report. Without Premium, two-step login codes don't show on your items; their keys stay, and the codes come back with Premium.",
                "Nothing is deleted. Your items and the files already attached to them stay, and you can still open, change, export, and delete all of it.",
            ]
        );
    }

    #[test]
    fn grace_says_when_it_ends_and_then_that_it_has() {
        let paid = row(None, Some(noon()));
        let (subject, paragraphs) = words(&due(acme(), Some("Acme"), Reminder::GraceThreeDays, paid.clone()), 14);
        assert_eq!(subject, "Acme's PassBundle plan ends on March 15, 2027 unless it's paid");
        assert_eq!(
            paragraphs,
            vec![
                "The payment for Acme's PassBundle plan hasn't come through. It was paid through Monday, March 1, 2027, at 12:00 PM UTC, and it ends on Monday, March 15, 2027, at 12:00 PM UTC unless it's paid by then.",
                "After that, nothing new can be added to Acme: no new people, shared items, shared folders, groups, or attachments. Premium features its members have through Acme stop too.",
                "Nothing is deleted. Everyone in Acme can still sign in, and open, change, export, and delete everything in it until Wednesday, April 14, 2027, at 12:00 PM UTC. After that, until it's paid for, only its own owners can open its shared items, and they can always export them.",
            ]
        );

        let (subject, paragraphs) = words(&due(acme(), Some("Acme"), Reminder::GraceEnded, paid.clone()), 14);
        assert_eq!(subject, "Acme's PassBundle plan has ended");
        assert_eq!(
            paragraphs,
            vec![
                "Acme's PassBundle plan ended on Monday, March 15, 2027, at 12:00 PM UTC, 14 days after it was due, because its payment didn't come through.",
                "Nothing new can be added to Acme now: no new people, shared items, shared folders, groups, or attachments. Premium features its members had through Acme have stopped too.",
                "Nothing is deleted. Everyone in Acme can still sign in, and open, change, export, and delete everything in it until Wednesday, April 14, 2027, at 12:00 PM UTC. After that, until it's paid for, only its own owners can open its shared items, and they can always export them. Once it's paid, everything works as it did.",
            ]
        );

        let ana = PlanOwner::User("ana".to_owned().into());
        let (subject, paragraphs) = words(&due(ana.clone(), None, Reminder::GraceThreeDays, paid.clone()), 14);
        assert_eq!(subject, "Your PassBundle Premium ends on March 15, 2027 unless it's paid");
        assert_eq!(
            paragraphs[0],
            "The payment for your Premium hasn't come through. It was paid through Monday, March 1, 2027, at 12:00 PM UTC, and it ends on Monday, March 15, 2027, at 12:00 PM UTC unless it's paid by then."
        );
        let (subject, paragraphs) = words(&due(ana, None, Reminder::GraceEnded, paid.clone()), 14);
        assert_eq!(subject, "Your PassBundle Premium has ended");
        assert_eq!(
            paragraphs[1],
            "Your own plan no longer gives you attaching files, sending files, or the data breach report. Without Premium, two-step login codes don't show on your items; their keys stay, and the codes come back with Premium."
        );

        let msp = PlanOwner::Msp("northwind".to_owned().into());
        let (subject, paragraphs) = words(&due(msp, Some("Northwind IT"), Reminder::GraceEnded, paid), 14);
        assert_eq!(subject, "Northwind IT's PassBundle plan has ended");
        assert_eq!(
            paragraphs[1],
            "Nothing new can be added to Northwind IT's clients now: no new people, shared items, shared folders, groups, or attachments, and Northwind IT can't take on new clients or invite staff. Premium features your staff and your clients' people had through Northwind IT have stopped too."
        );
    }

    /// Two-step codes need Premium in the apps (decision 2), so the reminders
    /// for Premium and Families say what happens to them; Business's and a
    /// pool's don't, since their members' shared items keep their codes.
    #[test]
    fn premium_and_families_reminders_say_two_step_codes_stop_showing_and_the_keys_stay() {
        let family = |r: Plan| Plan {
            plan: "families".to_owned(),
            ..r
        };
        let (_, paragraphs) =
            words(&due(acme(), Some("The Lopez family"), Reminder::TrialOneDay, family(row(Some("offer"), None))), 14);
        assert_eq!(
            paragraphs[1],
            "After that, nothing new can be added to The Lopez family: no new people, shared items, shared folders, groups, or attachments. Premium features its members have through The Lopez family stop too. Without Premium, members' two-step login codes don't show on their own items; the keys stay, and the codes come back with Premium."
        );
        let paid = family(row(None, Some(noon())));
        let (_, paragraphs) = words(&due(acme(), Some("The Lopez family"), Reminder::GraceThreeDays, paid.clone()), 14);
        assert!(paragraphs[1].ends_with(
            "Without Premium, members' two-step login codes don't show on their own items; the keys stay, and the codes come back with Premium."
        ));
        let (_, paragraphs) = words(&due(acme(), Some("The Lopez family"), Reminder::GraceEnded, paid), 14);
        assert_eq!(
            paragraphs[1],
            "Nothing new can be added to The Lopez family now: no new people, shared items, shared folders, groups, or attachments. Premium features its members had through The Lopez family have stopped too. Without Premium, members' two-step login codes don't show on their own items; the keys stay, and the codes come back with Premium."
        );

        // A person's Premium, before it ends and once it has.
        let ana = PlanOwner::User("ana".to_owned().into());
        let premium = |r: Plan| Plan {
            plan: "premium".to_owned(),
            ..r
        };
        for reminder in [Reminder::TrialSevenDays, Reminder::TrialOneDay] {
            let (_, paragraphs) = words(&due(ana.clone(), None, reminder, premium(row(Some("offer"), None))), 14);
            assert!(paragraphs[1].ends_with(
                "Without Premium, two-step login codes don't show on your items; their keys stay, and the codes come back with Premium."
            ));
        }
        for reminder in [Reminder::GraceThreeDays, Reminder::GraceEnded] {
            let (_, paragraphs) = words(&due(ana.clone(), None, reminder, premium(row(None, Some(noon())))), 14);
            assert!(paragraphs[1].ends_with(
                "Without Premium, two-step login codes don't show on your items; their keys stay, and the codes come back with Premium."
            ));
        }

        // Business and a pool say nothing about codes.
        let msp = PlanOwner::Msp("northwind".to_owned().into());
        for reminder in [Reminder::TrialSevenDays, Reminder::GraceThreeDays, Reminder::GraceEnded] {
            let plan_row = if reminder == Reminder::TrialSevenDays {
                row(Some("trial"), None)
            } else {
                row(None, Some(noon()))
            };
            for whose in [acme(), msp.clone()] {
                let (_, paragraphs) = words(&due(whose, Some("Acme"), reminder, plan_row.clone()), 14);
                assert!(paragraphs.iter().all(|p| !p.contains("two-step")), "{paragraphs:?}");
            }
        }
    }
}
