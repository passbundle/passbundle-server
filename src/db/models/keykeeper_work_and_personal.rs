// Keykeeper: work and personal accounts (DESIGN.md, "Work and personal", in
// the meta repo; the owner's D57). What the server keeps for them besides
// each member's own folder (two columns of `collections`, collection.rs):
//
// - An organization's work sites ("Work sites"): domains its owners and
//   admins list, which count as work for everyone in it. Each member's sync
//   carries them (`keykeeperWorkSites`), and only the classifier on their
//   devices reads them.
// - The logins an import sorted ("Fixing a sort (7 days)"): each for the
//   person it was sorted for, with when its import made it, so that person,
//   and only for 7 days, can move one out of Work. Ids and dates only: the
//   server never learns what was sorted where, or why.
// - Who made each item, when, and whether anyone else has changed its
//   contents since: the server's own record, written as it saves a new item
//   (keykeeper_cipher_versions.rs, `write_item`), never from anything an app
//   says. Only an item a person's own import made in the last 15 minutes can
//   be marked as sorted, and only one nobody else has changed can be moved
//   out of Work.

use chrono::{NaiveDateTime, TimeDelta};
use diesel::prelude::*;

use crate::{
    api::EmptyResult,
    db::{
        DbConn, DbConnInner,
        keykeeper_schema::{keykeeper_cipher_creators, keykeeper_sorted_items, keykeeper_work_sites},
        schema::collections,
    },
    error::MapResult,
};

use super::{
    CipherId, Collection, Msp, MspClient, OrgPolicy, OrgPolicyType, OrganizationId, User, UserId,
    keykeeper_folder_permissions::{Grid, write_user_grant},
};

/// Whether the organization keeps items out of Personal: upstream's "Remove
/// individual vault" (personal ownership, type 5) is on. Its accounts are
/// work accounts (DESIGN.md, "Work and personal").
pub async fn removes_individual_vault(org_uuid: &OrganizationId, conn: &DbConn) -> bool {
    OrgPolicy::find_by_org_and_type(org_uuid, OrgPolicyType::PersonalOwnership, conn).await.is_some_and(|p| p.enabled)
}

/// The name of the organization's MSP, for an MSP's client; none for any
/// other organization. The apps say who can see a work account's contents
/// with it (DESIGN.md, "Saying plainly what's the company's").
pub async fn msp_name_of(org_uuid: &OrganizationId, conn: &DbConn) -> Option<String> {
    let client = MspClient::find_by_org(org_uuid, conn).await?;
    Msp::find_by_uuid(&client.msp_uuid, conn).await.map(|msp| msp.name)
}

impl Collection {
    /// Saves a member's new own folder and their grant to it, both or
    /// neither: a folder without its grant would count as made, and its
    /// member would never reach it.
    pub async fn save_own_folder(&self, user: &UserId, grid: &Grid, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            conn.transaction::<_, diesel::result::Error, _>(|conn| {
                diesel::insert_into(collections::table).values(self).execute(conn)?;
                write_user_grant(conn, user, &self.uuid, grid)
            })
            .map_res("Error saving a member's own folder")
        })
        .await?;
        // Everyone who reaches it, its member and anyone with every folder,
        // so their apps sync it.
        self.update_users_revision(conn).await;
        User::update_uuid_revision(user, conn).await;
        Ok(())
    }
}

/// The most work sites an organization lists.
pub const MAX_WORK_SITES: usize = 50;

/// The longest a work site may be, as a host name is.
const MAX_WORK_SITE: usize = 253;

/// How long after an import its person may move a login it sorted.
pub const SORT_WINDOW_DAYS: i64 = 7;

/// How soon after an import made an item it may be marked as sorted: the
/// import's own marks follow it at once, so this is only room for a slow one.
pub const MARK_WITHIN_MINUTES: i64 = 15;

/// A work site as typed, kept: trimmed and lower case, without one leading
/// "@" or any trailing dot; then a domain of letters, digits, and hyphens
/// between dots, at least two parts, each 1 to 63 characters that doesn't
/// start or end with a hyphen, at most 253 in all. A scheme, a path, a port,
/// a space, or anything else isn't one. An internationalized name is kept in
/// its `xn--` form.
pub fn work_site(line: &str) -> Option<String> {
    let site = line.trim().to_lowercase();
    let site = site.strip_prefix('@').unwrap_or(&site);
    let site = site.trim_end_matches('.');
    if site.is_empty() || site.len() > MAX_WORK_SITE {
        return None;
    }
    let parts: Vec<&str> = site.split('.').collect();
    let good = |part: &&str| {
        !part.is_empty()
            && part.len() <= 63
            && part.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !part.starts_with('-')
            && !part.ends_with('-')
    };
    if parts.len() < 2 || !parts.iter().all(good) {
        return None;
    }
    Some(site.to_owned())
}

/// An organization's work sites, as typed: each checked (work_site), the same
/// one kept once, in their order. Blank lines don't count; none at all is
/// none, which clears the list. Refused with the first line that isn't a
/// domain, as typed, and when there are more than MAX_WORK_SITES.
pub fn work_sites(lines: &[String]) -> Result<Vec<String>, String> {
    let mut sites: Vec<String> = Vec::new();
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let Some(site) = work_site(line) else {
            return Err(format!("{} isn't a website's domain, like example.com.", line.trim()));
        };
        if !sites.contains(&site) {
            sites.push(site);
        }
    }
    if sites.len() > MAX_WORK_SITES {
        return Err(format!("At most {MAX_WORK_SITES} work sites."));
    }
    Ok(sites)
}

#[derive(Identifiable, Queryable, Insertable)]
#[diesel(table_name = keykeeper_work_sites)]
#[diesel(primary_key(org_uuid))]
pub struct WorkSites {
    pub org_uuid: OrganizationId,
    /// The sites, separated by spaces.
    pub sites: String,
}

impl WorkSites {
    /// An organization's work sites; none without a row, or when it can't
    /// be read (a missing list only means fewer logins count as work).
    pub async fn for_org(org_uuid: &OrganizationId, conn: &DbConn) -> Vec<String> {
        let org_uuid = org_uuid.clone();
        conn.run(move |conn| {
            keykeeper_work_sites::table
                .filter(keykeeper_work_sites::org_uuid.eq(org_uuid))
                .select(keykeeper_work_sites::sites)
                .first::<String>(conn)
                .optional()
                .map_res("Error reading an organization's work sites")
        })
        .await
        .inspect_err(|e| error!("{e:?}"))
        .ok()
        .flatten()
        .map(|sites| sites.split_whitespace().filter_map(work_site).collect())
        .unwrap_or_default()
    }

    /// Saves an organization's work sites, already checked (work_sites).
    /// None keeps no row.
    pub async fn set(org_uuid: &OrganizationId, sites: &[String], conn: &DbConn) -> EmptyResult {
        let row = Self {
            org_uuid: org_uuid.clone(),
            sites: sites.join(" "),
        };
        let empty = sites.is_empty();
        conn.run(move |conn| {
            conn.transaction::<_, diesel::result::Error, _>(|conn| {
                diesel::delete(keykeeper_work_sites::table.filter(keykeeper_work_sites::org_uuid.eq(&row.org_uuid)))
                    .execute(conn)?;
                if !empty {
                    diesel::insert_into(keykeeper_work_sites::table).values(&row).execute(conn)?;
                }
                Ok(())
            })
            .map_res("Error saving an organization's work sites")
        })
        .await
    }
}

/// A login an import sorted, for the person it was sorted for.
#[derive(Clone, Debug, Identifiable, Queryable, Insertable)]
#[diesel(table_name = keykeeper_sorted_items)]
#[diesel(primary_key(cipher_uuid))]
pub struct SortedItem {
    pub cipher_uuid: CipherId,
    pub user_uuid: UserId,
    pub sorted_at: NaiveDateTime,
    /// When its person moved it to their other account, if they have.
    pub moved_at: Option<NaiveDateTime>,
}

impl SortedItem {
    /// Whether its 7 days are still running at `now`.
    pub fn within_window(&self, now: NaiveDateTime) -> bool {
        self.sorted_at >= now - TimeDelta::days(SORT_WINDOW_DAYS)
    }

    /// Marks an item as sorted for this person, unless it has a mark already:
    /// one mark per item, ever, never replaced or moved later, so its 7 days
    /// can't be started again. Whether this one was kept. One statement, so
    /// two marks of the same item at once can't fail each other: the second
    /// waits for the first, and is left out.
    pub async fn mark(&self, conn: &DbConn) -> Result<bool, crate::error::Error> {
        let row = self.clone();
        conn.run(move |conn| {
            crate::on_its_database!(
                conn,
                diesel::insert_into(keykeeper_sorted_items::table)
                    .values(&row)
                    .on_conflict(keykeeper_sorted_items::cipher_uuid)
                    .do_nothing()
                    .execute(conn)
            )
            .map(|inserted| inserted == 1)
            .map_res("Error marking a sorted item")
        })
        .await
    }

    /// An item's mark, if an import sorted it.
    pub async fn find(cipher_uuid: &CipherId, conn: &DbConn) -> Option<Self> {
        let cipher_uuid = cipher_uuid.clone();
        conn.run(move |conn| {
            keykeeper_sorted_items::table
                .filter(keykeeper_sorted_items::cipher_uuid.eq(cipher_uuid))
                .first::<Self>(conn)
                .ok()
        })
        .await
    }

    /// When each item sorted for this person was sorted, for their sync.
    pub async fn for_user(user_uuid: &UserId, conn: &DbConn) -> std::collections::HashMap<CipherId, NaiveDateTime> {
        let user_uuid = user_uuid.clone();
        conn.run(move |conn| {
            keykeeper_sorted_items::table
                .filter(keykeeper_sorted_items::user_uuid.eq(user_uuid))
                .select((keykeeper_sorted_items::cipher_uuid, keykeeper_sorted_items::sorted_at))
                .load::<(CipherId, NaiveDateTime)>(conn)
                .unwrap_or_default()
        })
        .await
        .into_iter()
        .collect()
    }
}

/// Who made an item, when, and whether anyone else has changed its contents
/// since: the server's own record, written as it saves a new item.
#[derive(Clone, Debug, Identifiable, Queryable, Insertable)]
#[diesel(table_name = keykeeper_cipher_creators)]
#[diesel(primary_key(cipher_uuid))]
pub struct CipherCreator {
    pub cipher_uuid: CipherId,
    pub created_by: UserId,
    pub created_at: NaiveDateTime,
    pub others_edited: bool,
}

impl CipherCreator {
    /// Records who made a new item, now, in the save's own transaction. An
    /// item that has a record keeps it.
    pub fn record_new(cipher: &CipherId, by: &UserId, conn: &mut DbConnInner) -> QueryResult<()> {
        let known = keykeeper_cipher_creators::table
            .filter(keykeeper_cipher_creators::cipher_uuid.eq(cipher))
            .count()
            .get_result::<i64>(conn)?;
        if known == 0 {
            let row = Self {
                cipher_uuid: cipher.clone(),
                created_by: by.clone(),
                created_at: chrono::Utc::now().naive_utc(),
                others_edited: false,
            };
            diesel::insert_into(keykeeper_cipher_creators::table).values(&row).execute(conn)?;
        }
        Ok(())
    }

    /// Notes that someone changed an item, in the change's own transaction:
    /// its contents, a file added or deleted, or the item taken out of the
    /// trash. By anyone but its maker, once, and for good: it's the
    /// organization's to keep from then on.
    pub fn note_change(cipher: &CipherId, by: &UserId, conn: &mut DbConnInner) -> QueryResult<()> {
        diesel::update(
            keykeeper_cipher_creators::table
                .filter(keykeeper_cipher_creators::cipher_uuid.eq(cipher))
                .filter(keykeeper_cipher_creators::created_by.ne(by)),
        )
        .set(keykeeper_cipher_creators::others_edited.eq(true))
        .execute(conn)?;
        Ok(())
    }

    /// An item's record, if the server made one as it saved the item.
    pub async fn find(cipher: &CipherId, conn: &DbConn) -> Option<Self> {
        let cipher = cipher.clone();
        conn.run(move |conn| {
            keykeeper_cipher_creators::table
                .filter(keykeeper_cipher_creators::cipher_uuid.eq(cipher))
                .first::<Self>(conn)
                .ok()
        })
        .await
    }

    /// Whether this person made it, at most 15 minutes before `now`: an
    /// item their own import just made, which the import may mark as sorted.
    pub fn just_made_by(&self, user: &UserId, now: NaiveDateTime) -> bool {
        self.created_by == *user
            && self.created_at >= now - TimeDelta::minutes(MARK_WITHIN_MINUTES)
            && self.created_at <= now + TimeDelta::minutes(1)
    }

    /// Whether this person made it and nobody else has changed it since.
    pub fn only_theirs(&self, user: &UserId) -> bool {
        self.created_by == *user && !self.others_edited
    }

    /// For tests: makes a record look older, as if the item had been made
    /// `ago` before now.
    #[cfg(test)]
    pub async fn backdate(cipher: &CipherId, ago: TimeDelta, conn: &DbConn) {
        let cipher = cipher.clone();
        conn.run(move |conn| {
            diesel::update(keykeeper_cipher_creators::table.filter(keykeeper_cipher_creators::cipher_uuid.eq(cipher)))
                .set(keykeeper_cipher_creators::created_at.eq(chrono::Utc::now().naive_utc() - ago))
                .execute(conn)
        })
        .await
        .unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{
        DbPool,
        models::{Membership, MembershipStatus, Organization, User},
    };
    use serde_json::{Value, json};

    /// An organization with a confirmed member, the policy on or off, and an
    /// MSP's client when `msp` names one.
    async fn organization(policy_on: bool, msp: Option<&str>, conn: &DbConn) -> (Organization, Membership) {
        let org = Organization::new("Harbor Dental".to_owned(), "billing@example.test", None, None);
        org.save(conn).await.unwrap();
        if policy_on {
            OrgPolicy::new(org.uuid.clone(), OrgPolicyType::PersonalOwnership, true, "{}".to_owned())
                .save(conn)
                .await
                .unwrap();
        }
        if let Some(name) = msp {
            let msp = Msp::new(name.to_owned());
            msp.insert(conn).await.unwrap();
            // As other tests make one: MspClient::new seals an install token
            // with the server's keys, which tests don't load.
            MspClient {
                org_uuid: org.uuid.clone(),
                msp_uuid: msp.uuid.clone(),
                created_at: chrono::Utc::now().naive_utc(),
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
        let mut user = User::new(&format!("ana-{}@example.test", org.uuid), None);
        user.save(conn).await.unwrap();
        let mut member = Membership::new(user.uuid.clone(), org.uuid.clone(), None);
        member.status = MembershipStatus::Confirmed as i32;
        member.save(conn).await.unwrap();
        (org, member)
    }

    #[rocket::async_test]
    async fn a_work_account_and_its_msp_are_known_and_sent_to_members() {
        let conn = DbPool::for_test().await;
        let (own, own_member) = organization(true, None, &conn).await;
        let (client, client_member) = organization(true, Some("Northwind IT"), &conn).await;
        let (family, family_member) = organization(false, None, &conn).await;

        assert!(removes_individual_vault(&own.uuid, &conn).await);
        assert!(removes_individual_vault(&client.uuid, &conn).await);
        assert!(!removes_individual_vault(&family.uuid, &conn).await);
        assert_eq!(msp_name_of(&own.uuid, &conn).await, None);
        assert_eq!(msp_name_of(&client.uuid, &conn).await.as_deref(), Some("Northwind IT"));

        // Each member's sync names the MSP, or null, beside the work sites.
        WorkSites::set(&client.uuid, &["intuit.com".to_owned()], &conn).await.unwrap();
        let json = client_member.to_json(&conn).await;
        assert_eq!(json["keykeeperMspName"], "Northwind IT");
        assert_eq!(json["keykeeperWorkSites"], json!(["intuit.com"]));
        let json = own_member.to_json(&conn).await;
        assert_eq!(json["keykeeperMspName"], Value::Null);
        assert_eq!(json["keykeeperWorkSites"], json!([]));
        assert_eq!(family_member.to_json(&conn).await["keykeeperMspName"], Value::Null);
    }

    #[test]
    fn work_sites_are_kept_as_domains() {
        for (typed, kept) in [
            ("intuit.com", "intuit.com"),
            ("  Intuit.COM  ", "intuit.com"),
            ("@payroll.example", "payroll.example"),
            ("dentalsupply.example.", "dentalsupply.example"),
            ("shop.dentalsupply.example", "shop.dentalsupply.example"),
            ("xn--bcher-kva.example", "xn--bcher-kva.example"),
            ("a-b.example", "a-b.example"),
        ] {
            assert_eq!(work_site(typed).as_deref(), Some(kept), "{typed}");
        }
        for refused in [
            "",
            "  ",
            "intuit",
            "https://intuit.com",
            "intuit.com/login",
            "intuit.com:443",
            "in tuit.com",
            "ana@intuit.com",
            "-intuit.com",
            "intuit-.com",
            "intuit..com",
            "*.intuit.com",
        ] {
            assert_eq!(work_site(refused), None, "{refused}");
        }
        let long = format!("{}.example", "a.".repeat(130));
        assert_eq!(work_site(&long), None);
    }

    #[test]
    fn a_list_is_checked_kept_once_and_at_most_fifty() {
        let lines = |l: &[&str]| l.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            work_sites(&lines(&["intuit.com", "", "Intuit.com", "dentalsupply.example"])).unwrap(),
            vec!["intuit.com", "dentalsupply.example"]
        );
        assert_eq!(work_sites(&lines(&[])).unwrap(), Vec::<String>::new());
        assert_eq!(
            work_sites(&lines(&["intuit.com", " https://bank.example/login "])).unwrap_err(),
            "https://bank.example/login isn't a website's domain, like example.com."
        );
        let fifty: Vec<String> = (0..50).map(|n| format!("site{n}.example")).collect();
        assert_eq!(work_sites(&fifty).unwrap().len(), 50);
        let more: Vec<String> = (0..51).map(|n| format!("site{n}.example")).collect();
        assert_eq!(work_sites(&more).unwrap_err(), "At most 50 work sites.");
    }

    #[test]
    fn a_sort_can_be_fixed_for_seven_days() {
        let now = chrono::Utc::now().naive_utc();
        let sorted = |days: i64, minutes: i64| SortedItem {
            cipher_uuid: CipherId::from("c".to_owned()),
            user_uuid: UserId::from("u".to_owned()),
            sorted_at: now - TimeDelta::days(days) - TimeDelta::minutes(minutes),
            moved_at: None,
        };
        assert!(sorted(0, 0).within_window(now));
        assert!(sorted(6, 0).within_window(now));
        assert!(sorted(7, 0).within_window(now));
        assert!(!sorted(7, 1).within_window(now));
        assert!(!sorted(8, 0).within_window(now));
    }

    #[test]
    fn only_an_item_its_person_just_made_counts_as_just_made() {
        let now = chrono::Utc::now().naive_utc();
        let made = |by: &str, minutes: i64, others_edited: bool| CipherCreator {
            cipher_uuid: CipherId::from("c".to_owned()),
            created_by: UserId::from(by.to_owned()),
            created_at: now - TimeDelta::minutes(minutes),
            others_edited,
        };
        let ana = UserId::from("ana".to_owned());
        assert!(made("ana", 0, false).just_made_by(&ana, now));
        assert!(made("ana", 15, false).just_made_by(&ana, now));
        assert!(!made("ana", 16, false).just_made_by(&ana, now));
        assert!(!made("owner", 0, false).just_made_by(&ana, now));
        assert!(made("ana", 60, false).only_theirs(&ana));
        assert!(!made("ana", 60, true).only_theirs(&ana));
        assert!(!made("owner", 60, false).only_theirs(&ana));
    }

    /// Two marks of the same item at once, the first not saved yet when the
    /// second comes, with another item after it in the second: both answer,
    /// the first mark stays, and the other item is marked too.
    async fn two_marks_at_once_fail_neither(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let (_, member) = organization(true, None, &conn).await;
        let mut items = Vec::new();
        for _ in 0..2 {
            let mut c = crate::db::models::Cipher::new(1, "2.aXY=|Y3Q=|bWFj".to_owned());
            c.user_uuid = Some(member.user_uuid.clone());
            c.save(&conn).await.unwrap();
            items.push(c.uuid);
        }
        let (first, second) = (items[0].clone(), items[1].clone());
        let mark = |id: &CipherId, at: NaiveDateTime| SortedItem {
            cipher_uuid: id.clone(),
            user_uuid: member.user_uuid.clone(),
            sorted_at: at,
            moved_at: None,
        };
        let earlier = chrono::Utc::now().naive_utc() - TimeDelta::days(1);
        let other = pool.another_request().await;
        assert!(mark(&first, earlier).mark(&other).await.unwrap());
        let committed = other.commit_after(std::time::Duration::from_millis(300));
        let now = chrono::Utc::now().naive_utc();
        let again = mark(&first, now).mark(&conn).await;
        let next = mark(&second, now).mark(&conn).await;
        committed.await.unwrap();
        assert_eq!(again.map_err(|e| e.message().to_owned()), Ok(false), "the second waits, and is left out");
        assert_eq!(next.map_err(|e| e.message().to_owned()), Ok(true), "the next item is marked");
        let kept = SortedItem::find(&first, &conn).await.unwrap();
        assert!((kept.sorted_at - earlier).num_seconds().abs() <= 1, "the first mark stays");
    }

    crate::on_each_database!(two_marks_at_once, 2, two_marks_at_once_fail_neither);
}
