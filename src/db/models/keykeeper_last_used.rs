// Keykeeper: when a login was last used (DESIGN.md, "When a login was last
// used"). Each account keeps a map of its items' ids to the day each was last
// used, which its apps encrypt with the account's key, so the server keeps a
// ciphertext it can't read and never learns which item was used. For an
// organization's owners and admins, the latest use of each of its items in
// its event log, with who, and where its log starts.

use std::collections::{HashMap, HashSet};

use chrono::{NaiveDateTime, TimeDelta, Utc};
use diesel::prelude::*;

use crate::{
    db::{
        DbConn,
        keykeeper_schema::keykeeper_last_used,
        schema::{ciphers, event},
    },
    error::MapResult,
};

use super::{OrganizationId, SignedIn, UserId, encrypted_within};

/// The longest encrypted map the server keeps: about 70 characters an item,
/// so about 14,000 items. The apps drop the oldest days first past it.
pub const MAX_LAST_USED: usize = 1024 * 1024;

/// Encrypted with a symmetric key as upstream does (`2.<iv>|<data>|<mac>`),
/// and no longer than `MAX_LAST_USED`.
pub fn valid_last_used(data: &str) -> bool {
    encrypted_within(data, MAX_LAST_USED)
}

#[derive(Identifiable, Queryable, Insertable)]
#[diesel(table_name = keykeeper_last_used)]
#[diesel(primary_key(user_uuid))]
pub struct LastUsedDays {
    pub user_uuid: UserId,
    pub data: String,
    pub revision_date: NaiveDateTime,
}

impl LastUsedDays {
    /// Someone's map, or none saved. A database error is an error, not
    /// "none": an app given none would start counting again.
    pub async fn find(user: &UserId, conn: &DbConn) -> Result<Option<Self>, crate::error::Error> {
        let user = user.clone();
        conn.run(move |conn| {
            keykeeper_last_used::table
                .filter(keykeeper_last_used::user_uuid.eq(user))
                .first::<Self>(conn)
                .optional()
                .map_res("Error reading when items were last used")
        })
        .await
    }

    /// Replaces someone's map with this one, already checked, in one
    /// statement, as `UserSettings::save` does: two first saves at once can't
    /// both insert. It's under the account's key, so from a session it's
    /// saved only if the session hasn't ended since it signed in
    /// (keykeeper_stale_saves). Nothing else changes: not the account's
    /// revision date, and no item.
    pub async fn save(
        user: &UserId,
        signed_in: Option<&SignedIn>,
        data: &str,
        conn: &DbConn,
    ) -> Result<Self, crate::error::Error> {
        let row = Self {
            user_uuid: user.clone(),
            data: data.to_owned(),
            revision_date: Utc::now().naive_utc(),
        };
        let saved = &row;
        super::write_signed_in(
            signed_in,
            conn,
            "Error saving when items were last used",
            |_| Ok(()),
            |conn| {
                crate::on_its_database!(
                    conn,
                    diesel::insert_into(keykeeper_last_used::table)
                        .values(saved)
                        .on_conflict(keykeeper_last_used::user_uuid)
                        .do_update()
                        .set((
                            keykeeper_last_used::data.eq(&saved.data),
                            keykeeper_last_used::revision_date.eq(saved.revision_date),
                        ))
                        .execute(conn)
                )
                .map(drop)
            },
        )
        .await?;
        Ok(row)
    }

    /// Forgets someone's map, in the caller's transaction, which saves their
    /// account's new key (keykeeper_whole_saves): nothing can read it
    /// anymore. The next app to sync writes its own anew.
    pub fn forget(user: &UserId, conn: &mut crate::db::DbConnInner) -> QueryResult<()> {
        diesel::delete(keykeeper_last_used::table.filter(keykeeper_last_used::user_uuid.eq(user)))
            .execute(conn)
            .map(drop)
    }
}

/// How many days back an app's own date for an event is kept
/// (`app_event_date`): an app that couldn't send for a while sends what
/// waited, as ours do (passbundle-apps' activity queue).
pub const APP_DATE_DAYS_BACK: i64 = 7;

/// How far ahead of the server's clock an app's own date is kept, for a
/// device whose clock runs a little fast.
pub const APP_DATE_MINUTES_AHEAD: i64 = 5;

/// The event types an app sends with its own date, which `/events/collect`
/// takes (api/core/events.rs, which takes nothing else): an export, a
/// banner's button, an assisted password change, and an item's uses.
/// Everything else in an organization's log the server dates itself, when
/// it happens.
pub fn dated_by_apps(event_type: i32) -> bool {
    matches!(event_type, 1007 | 1107..=1114 | 1117 | 1119..=1133 | 1192 | 1193 | 1522 | 1602)
}

/// The same types, listed, for a query.
fn dated_by_apps_list() -> Vec<i32> {
    (1000..2000).filter(|t| dated_by_apps(*t)).collect()
}

/// The date kept for an event an app sends: its own, when that's within
/// the last `APP_DATE_DAYS_BACK` days and no later than the server's clock
/// allows (`APP_DATE_MINUTES_AHEAD`); otherwise the time it arrived. So no
/// member, and no device with a wrong clock, can date a use years ahead,
/// which would keep an item off the "Not used" lists for good, or months
/// back. A wrong date errs toward "used lately", never toward "not used".
pub fn app_event_date(sent: NaiveDateTime, arrived: NaiveDateTime) -> NaiveDateTime {
    let earliest = arrived - TimeDelta::days(APP_DATE_DAYS_BACK);
    let latest = arrived + TimeDelta::minutes(APP_DATE_MINUTES_AHEAD);
    if sent < earliest || sent > latest {
        arrived
    } else {
        sent
    }
}

/// An item's latest use in its organization's event log, and who.
#[derive(Debug, PartialEq, Eq)]
pub struct OrgLastUse {
    pub cipher: String,
    /// The account's id, as the event log's `actingUserId`.
    pub user: Option<String>,
    pub date: NaiveDateTime,
}

/// What an organization's event log says of its items' use.
#[derive(Debug, PartialEq, Eq)]
pub struct OrgLastUsed {
    /// The oldest event the organization's log holds that the server dated
    /// itself (`dated_by_apps`): what it knows starts there, and no date an
    /// app sends moves it. None when it holds none.
    pub since: Option<NaiveDateTime>,
    /// Each of its items with a use in the log, the latest, by item id.
    pub uses: Vec<OrgLastUse>,
}

impl OrgLastUsed {
    /// Read with one query grouped by item and person, on the index of the
    /// organization's events (`event_org_cipher_date`), and one for where
    /// its log starts (`event_org_date`). Only items still in the
    /// organization; the latest use of each, and the person whose it was
    /// (the later id when two people's uses share a time, so it's always the
    /// same answer). A use dated later than the server's clock allows, which
    /// `/events/collect` no longer keeps, is left out.
    pub async fn of(org: &OrganizationId, conn: &DbConn) -> Result<Self, crate::error::Error> {
        let org = org.clone();
        let newest = Utc::now().naive_utc() + TimeDelta::minutes(APP_DATE_MINUTES_AHEAD);
        conn.run(move |conn| -> QueryResult<Self> {
            let since: Option<NaiveDateTime> = event::table
                .filter(event::org_uuid.eq(&org))
                .filter(event::event_type.ne_all(dated_by_apps_list()))
                .select(diesel::dsl::min(event::event_date))
                .first(conn)?;
            // A use is what the apps report of an item being used or looked
            // at, upstream's client events as `/events/collect` takes them:
            // viewed, a secret shown or copied, filled. Never its saves.
            let rows: Vec<(Option<String>, Option<String>, Option<NaiveDateTime>)> = event::table
                .filter(event::org_uuid.eq(&org))
                .filter(event::cipher_uuid.is_not_null())
                .filter(
                    event::event_type
                        .between(1107, 1114)
                        .or(event::event_type.eq(1117))
                        .or(event::event_type.between(1119, 1133)),
                )
                .filter(event::event_date.le(newest))
                .group_by((event::cipher_uuid, event::act_user_uuid))
                .select((event::cipher_uuid, event::act_user_uuid, diesel::dsl::max(event::event_date)))
                .load(conn)?;
            let in_org: HashSet<String> = ciphers::table
                .filter(ciphers::organization_uuid.eq(&org))
                .select(ciphers::uuid)
                .load::<String>(conn)?
                .into_iter()
                .collect();
            Ok(Self {
                since,
                uses: latest(rows, &in_org),
            })
        })
        .await
        .map_res("Error reading the organization's event log")
    }
}

/// The latest use of each item in `in_org`, from rows of item, person, and
/// that person's latest use of it.
fn latest(
    rows: Vec<(Option<String>, Option<String>, Option<NaiveDateTime>)>,
    in_org: &HashSet<String>,
) -> Vec<OrgLastUse> {
    let mut latest: HashMap<String, (NaiveDateTime, Option<String>)> = HashMap::new();
    for (cipher, user, date) in rows {
        let (Some(cipher), Some(date)) = (cipher, date) else {
            continue;
        };
        if !in_org.contains(&cipher) {
            continue;
        }
        let this = (date, user);
        if latest.get(&cipher).is_none_or(|seen| *seen < this) {
            latest.insert(cipher, this);
        }
    }
    let mut uses: Vec<OrgLastUse> = latest
        .into_iter()
        .map(|(cipher, (date, user))| OrgLastUse {
            cipher,
            user,
            date,
        })
        .collect();
    uses.sort_by(|a, b| a.cipher.cmp(&b.cipher));
    uses
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_encrypted_map_up_to_a_megabyte_is_kept() {
        assert!(valid_last_used("2.UFFSU1RVVldYWVpbXF1eXw==|eyJpdGVtcyI6e319|bWFj"));
        assert!(!valid_last_used(r#"{"type":"passbundle.last-used","items":{}}"#));
        assert!(!valid_last_used("2.only|two"));
        assert!(!valid_last_used("2.UFFSU1RVVldYWVpbXF1eXw==||bWFj"));
        assert!(!valid_last_used("2.not base64!|YQ==|YQ=="));
        // Far more than the settings document takes, and no more than 1 MB.
        let big = |n: usize| format!("2.YQ==|{}|YQ==", "A".repeat(n));
        assert!(valid_last_used(&big(64 * 1024)));
        assert!(valid_last_used(&big(MAX_LAST_USED - 12)));
        assert!(!valid_last_used(&big(MAX_LAST_USED - 11)));
    }

    /// An app's own date is kept within the last week and up to five
    /// minutes ahead; anything else is dated when it arrived.
    #[test]
    fn an_apps_date_is_kept_only_within_the_last_week_and_not_ahead() {
        let arrived = at(20, 12);
        let kept = |sent: NaiveDateTime| app_event_date(sent, arrived);
        assert_eq!(kept(arrived), arrived);
        assert_eq!(kept(at(13, 12)), at(13, 12));
        assert_eq!(kept(at(14, 9)), at(14, 9));
        assert_eq!(kept(arrived + TimeDelta::minutes(5)), arrived + TimeDelta::minutes(5));
        // Too far back, or ahead: when it arrived.
        assert_eq!(kept(at(13, 11)), arrived);
        assert_eq!(kept(at(1, 9)), arrived);
        assert_eq!(kept(arrived + TimeDelta::minutes(6)), arrived);
        let year_2099 = chrono::NaiveDate::from_ymd_opt(2099, 12, 31).unwrap().and_hms_opt(23, 59, 59).unwrap();
        assert_eq!(kept(year_2099), arrived);
        assert_eq!(kept(chrono::NaiveDate::from_ymd_opt(2000, 1, 1).unwrap().and_hms_opt(0, 0, 0).unwrap()), arrived);
    }

    /// Exactly what `/events/collect` takes with an app's date; the rest of
    /// the log is the server's.
    #[test]
    fn the_types_apps_date_are_those_the_collect_route_takes() {
        let listed = dated_by_apps_list();
        let mut expected = vec![1007];
        expected.extend(1107..=1114);
        expected.push(1117);
        expected.extend(1119..=1133);
        expected.extend([1192, 1193, 1522, 1602]);
        assert_eq!(listed, expected);
        // Made, edited, a member confirmed, a policy changed: the server's.
        for server in [1000, 1100, 1101, 1300, 1503, 1600, 1700] {
            assert!(!dated_by_apps(server), "{server}");
        }
    }

    fn at(day: u32, hour: u32) -> NaiveDateTime {
        chrono::NaiveDate::from_ymd_opt(2026, 6, day).unwrap().and_hms_opt(hour, 0, 0).unwrap()
    }

    #[test]
    fn each_item_gets_its_latest_use_and_whose_it_was() {
        let in_org: HashSet<String> = ["bank", "wifi"].map(str::to_owned).into();
        let row =
            |cipher: &str, user: Option<&str>, date| (Some(cipher.to_owned()), user.map(str::to_owned), Some(date));
        let uses = latest(
            vec![
                row("wifi", Some("ana"), at(3, 9)),
                row("bank", Some("ana"), at(1, 9)),
                row("bank", Some("ben"), at(2, 9)),
                // Not the organization's anymore (moved out, or deleted).
                row("gone", Some("ana"), at(5, 9)),
                // Two people at the same time: always the same answer.
                row("wifi", Some("cy"), at(3, 9)),
                (None, Some("ana".to_owned()), Some(at(9, 9))),
                (Some("bank".to_owned()), Some("dee".to_owned()), None),
            ],
            &in_org,
        );
        assert_eq!(
            uses,
            vec![
                OrgLastUse {
                    cipher: "bank".to_owned(),
                    user: Some("ben".to_owned()),
                    date: at(2, 9),
                },
                OrgLastUse {
                    cipher: "wifi".to_owned(),
                    user: Some("cy".to_owned()),
                    date: at(3, 9),
                },
            ]
        );
    }
}

/// The organization's rows from a log seeded on a real database.
#[cfg(test)]
mod log_tests {
    use chrono::TimeDelta;

    use super::*;
    use crate::db::{
        DbPool,
        models::{Cipher, Event, Organization, User},
    };

    async fn event(
        event_type: i32,
        org: &OrganizationId,
        cipher: Option<&str>,
        who: &User,
        when: NaiveDateTime,
        conn: &DbConn,
    ) {
        let mut event = Event::new(event_type, Some(when));
        event.org_uuid = Some(org.clone());
        event.cipher_uuid = cipher.map(|c| c.to_owned().into());
        event.act_user_uuid = Some(who.uuid.clone());
        event.user_uuid = Some(who.uuid.clone());
        event.save(conn).await.unwrap();
    }

    async fn item(org: Option<&OrganizationId>, user: &User, conn: &DbConn) -> String {
        let mut cipher = Cipher::new(1, "2.YQ==|YQ==|YQ==".to_owned());
        match org {
            Some(org) => cipher.organization_uuid = Some(org.clone()),
            None => cipher.user_uuid = Some(user.uuid.clone()),
        }
        cipher.save(conn).await.unwrap();
        cipher.uuid.to_string()
    }

    async fn a_seeded_log_gives_each_items_latest_use(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let mut ana = User::new("ana.last-used@example.test", None);
        ana.save(&conn).await.unwrap();
        let mut ben = User::new("ben.last-used@example.test", None);
        ben.save(&conn).await.unwrap();
        let acme = Organization::new("Acme".to_owned(), "acme@example.test", None, None);
        acme.save(&conn).await.unwrap();
        let other = Organization::new("Other".to_owned(), "other@example.test", None, None);
        other.save(&conn).await.unwrap();

        let bank = item(Some(&acme.uuid), &ana, &conn).await;
        let wifi = item(Some(&acme.uuid), &ana, &conn).await;
        let unused = item(Some(&acme.uuid), &ana, &conn).await;
        let elsewhere = item(Some(&other.uuid), &ana, &conn).await;
        let own = item(None, &ana, &conn).await;

        let now = Utc::now().naive_utc();
        let months_ago = now - TimeDelta::days(240);
        // The oldest thing in Acme's log: a policy changed eight months ago.
        event(1700, &acme.uuid, None, &ana, months_ago, &conn).await;
        // The bank login: filled by Ana seven months ago, its password
        // copied by Ben two days ago, edited by Ana yesterday (not a use).
        event(1114, &acme.uuid, Some(&bank), &ana, now - TimeDelta::days(210), &conn).await;
        event(1111, &acme.uuid, Some(&bank), &ben, now - TimeDelta::days(2), &conn).await;
        event(1101, &acme.uuid, Some(&bank), &ana, now - TimeDelta::days(1), &conn).await;
        // The Wi-Fi login: only viewed, by Ana, seven months ago.
        event(1107, &acme.uuid, Some(&wifi), &ana, now - TimeDelta::days(200), &conn).await;
        // The unused one: made and moved, never used.
        event(1100, &acme.uuid, Some(&unused), &ana, now - TimeDelta::days(220), &conn).await;
        // Another organization's item, used today, and its own older log.
        event(1114, &other.uuid, Some(&elsewhere), &ben, now, &conn).await;
        event(1700, &other.uuid, None, &ben, now - TimeDelta::days(400), &conn).await;
        // An item that left Acme still has Acme's events: it isn't Acme's.
        event(1114, &acme.uuid, Some(&own), &ana, now, &conn).await;

        let seen = OrgLastUsed::of(&acme.uuid, &conn).await.unwrap();
        // Microseconds aside, as each database keeps them.
        let close = |a: NaiveDateTime, b: NaiveDateTime| (a - b).num_milliseconds().abs() < 2;
        assert!(close(seen.since.unwrap(), months_ago), "{:?}", seen.since);
        let by_item: HashMap<&str, &OrgLastUse> = seen.uses.iter().map(|u| (u.cipher.as_str(), u)).collect();
        assert_eq!(by_item.len(), 2, "{:?}", seen.uses);
        assert_eq!(by_item[bank.as_str()].user, Some(ben.uuid.to_string()));
        assert!(close(by_item[bank.as_str()].date, now - TimeDelta::days(2)));
        assert_eq!(by_item[wifi.as_str()].user, Some(ana.uuid.to_string()));
        assert!(close(by_item[wifi.as_str()].date, now - TimeDelta::days(200)));
        assert!(!by_item.contains_key(unused.as_str()));
        assert!(!by_item.contains_key(own.as_str()));

        // An organization with nothing in its log yet.
        let empty = Organization::new("Empty".to_owned(), "empty@example.test", None, None);
        empty.save(&conn).await.unwrap();
        assert_eq!(
            OrgLastUsed::of(&empty.uuid, &conn).await.unwrap(),
            OrgLastUsed {
                since: None,
                uses: Vec::new()
            }
        );
    }

    crate::on_each_database!(a_seeded_log, 2, a_seeded_log_gives_each_items_latest_use);

    /// Dates an app sent before `/events/collect` checked them: one far
    /// back doesn't move where the log starts, and one years ahead doesn't
    /// hide later uses or say who used it last.
    async fn an_apps_wrong_dates_move_nothing(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let mut ana = User::new("ana.wrong-dates@example.test", None);
        ana.save(&conn).await.unwrap();
        let mut mal = User::new("mal.wrong-dates@example.test", None);
        mal.save(&conn).await.unwrap();
        let acme = Organization::new("Acme".to_owned(), "acme.wrong-dates@example.test", None, None);
        acme.save(&conn).await.unwrap();
        let bank = item(Some(&acme.uuid), &ana, &conn).await;

        let now = Utc::now().naive_utc();
        let close = |a: NaiveDateTime, b: NaiveDateTime| (a - b).num_milliseconds().abs() < 2;
        // Only what apps sent: no start yet.
        let year_2000 = chrono::NaiveDate::from_ymd_opt(2000, 1, 1).unwrap().and_hms_opt(0, 0, 0).unwrap();
        event(1107, &acme.uuid, Some(&bank), &mal, year_2000, &conn).await;
        assert_eq!(OrgLastUsed::of(&acme.uuid, &conn).await.unwrap().since, None);

        // The bank login made three days ago, as the server logged it.
        event(1100, &acme.uuid, Some(&bank), &ana, now - TimeDelta::days(3), &conn).await;
        // Mal's app said 2099; Ana copied its password two days ago.
        let year_2099 = chrono::NaiveDate::from_ymd_opt(2099, 12, 31).unwrap().and_hms_opt(23, 59, 59).unwrap();
        event(1114, &acme.uuid, Some(&bank), &mal, year_2099, &conn).await;
        event(1111, &acme.uuid, Some(&bank), &ana, now - TimeDelta::days(2), &conn).await;

        let seen = OrgLastUsed::of(&acme.uuid, &conn).await.unwrap();
        assert!(close(seen.since.unwrap(), now - TimeDelta::days(3)), "{:?}", seen.since);
        assert_eq!(seen.uses.len(), 1, "{:?}", seen.uses);
        assert_eq!(seen.uses[0].user, Some(ana.uuid.to_string()));
        assert!(close(seen.uses[0].date, now - TimeDelta::days(2)), "{:?}", seen.uses);
    }

    crate::on_each_database!(wrong_dates, 2, an_apps_wrong_dates_move_nothing);

    /// A map saved from a session that ended since it signed in isn't
    /// saved; from one that's current, it is, and it replaces the last.
    async fn only_a_current_session_saves_a_map(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let mut mia = User::new("mia.last-used@example.test", None);
        mia.save(&conn).await.unwrap();
        let current = SignedIn::of(&mia);
        LastUsedDays::save(&mia.uuid, Some(&current), "2.Zmlyc3Q=|Zmlyc3Q=|bWFj", &conn).await.unwrap();
        LastUsedDays::save(&mia.uuid, Some(&current), "2.c2Vjb25k|c2Vjb25k|bWFj", &conn).await.unwrap();
        assert_eq!(LastUsedDays::find(&mia.uuid, &conn).await.unwrap().unwrap().data, "2.c2Vjb25k|c2Vjb25k|bWFj");

        let mut mia = User::find_by_uuid(&mia.uuid, &conn).await.unwrap();
        mia.end_sessions_now(&conn).await.unwrap();
        let stale = LastUsedDays::save(&mia.uuid, Some(&current), "2.c3RhbGU=|c3RhbGU=|bWFj", &conn).await;
        assert_eq!(stale.map(drop).map_err(|e| e.status_code()), Err(401));
        assert_eq!(LastUsedDays::find(&mia.uuid, &conn).await.unwrap().unwrap().data, "2.c2Vjb25k|c2Vjb25k|bWFj");
    }

    crate::on_each_database!(a_current_session, 2, only_a_current_session_saves_a_map);
}
