// Keykeeper: work and personal accounts (DESIGN.md, "Work and personal", in
// the meta repo; the owner's D57). What the server keeps for them besides
// each member's own folder (two columns of `collections`, collection.rs):
//
// - An organization's work sites ("Work sites"): domains its owners and
//   admins list, which count as work for everyone in it. Each member's sync
//   carries them (`keykeeperWorkSites`), and only the classifier on their
//   devices reads them.
// - The logins an import sorted ("Fixing a sort (7 days)"): each for the
//   person it was sorted for, with when, so that person, and only for 7 days,
//   can move one out of Work. Ids and dates only: the server never learns
//   what was sorted where, or why.

use chrono::{NaiveDateTime, TimeDelta};
use diesel::prelude::*;

use crate::{
    api::EmptyResult,
    db::{
        DbConn,
        keykeeper_schema::{keykeeper_sorted_items, keykeeper_work_sites},
    },
    error::MapResult,
};

use super::{CipherId, OrganizationId, UserId};

/// The most work sites an organization lists.
pub const MAX_WORK_SITES: usize = 50;

/// The longest a work site may be, as a host name is.
const MAX_WORK_SITE: usize = 253;

/// How long after an import its person may move a login it sorted.
pub const SORT_WINDOW_DAYS: i64 = 7;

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
}

impl SortedItem {
    /// Whether its 7 days are still running at `now`.
    pub fn within_window(&self, now: NaiveDateTime) -> bool {
        self.sorted_at >= now - TimeDelta::days(SORT_WINDOW_DAYS)
    }

    /// Marks an item as sorted for this person at this time, in place of any
    /// earlier mark.
    pub async fn mark(&self, conn: &DbConn) -> EmptyResult {
        let row = self.clone();
        conn.run(move |conn| {
            conn.transaction::<_, diesel::result::Error, _>(|conn| {
                diesel::delete(
                    keykeeper_sorted_items::table.filter(keykeeper_sorted_items::cipher_uuid.eq(&row.cipher_uuid)),
                )
                .execute(conn)?;
                diesel::insert_into(keykeeper_sorted_items::table).values(&row).execute(conn)?;
                Ok(())
            })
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

#[cfg(test)]
mod tests {
    use super::*;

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
        };
        assert!(sorted(0, 0).within_window(now));
        assert!(sorted(6, 0).within_window(now));
        assert!(sorted(7, 0).within_window(now));
        assert!(!sorted(7, 1).within_window(now));
        assert!(!sorted(8, 0).within_window(now));
    }
}
