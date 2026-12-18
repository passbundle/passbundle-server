// Keykeeper: fixing a sort (DESIGN.md, "Work and personal", "Fixing a sort
// (7 days)", in the meta repo). An import into a work account sorts each
// login into Work (the person's own folder) or their personal account, and a
// sort can be wrong, so for 7 days after the import its person can move a
// login it sorted to the other account.
//
// - Each import marks what it sorted on the server of the account it went to
//   (`mark_sorted`): only the caller's own Personal items and the items in
//   their own folder. Their sync says when (`keykeeperSortedAt`, to them
//   alone: Cipher::to_json).
// - Moving one out of Work is never silent: the person's app saves the copy
//   in their personal account first, then asks this server to take the item
//   out (`move_to_personal`), which deletes it for good and logs an event in
//   the organization's log, by the item's id. Only the person it was sorted
//   for, only from their own folder, and only within the 7 days.
// - Moving one into Work is a new item in their own folder, which the app
//   marks with the same date. Nothing about the personal account reaches
//   the work account's server but that item.

use chrono::{DateTime, NaiveDateTime, TimeDelta, Utc};
use rocket::{Route, http::Status, serde::json::Json};
use serde_json::json;

use super::{
    ciphers::{CipherDeleteOptions, delete_cipher_by_uuid},
    log_event,
};
use crate::{
    api::{JsonResult, Notify},
    auth::Headers,
    db::{
        DbConn,
        models::{Cipher, CipherId, Collection, EventType, Membership, OrganizationId, SortedItem, UserId},
    },
};

pub fn routes() -> Vec<Route> {
    routes![mark_sorted, move_to_personal]
}

/// The most items one request marks: more than an import sends at once.
const MAX_MARKS: usize = 1000;

/// How far ahead of the server's clock an import's date may be, for a
/// device whose clock runs a little fast. It's kept as the server's now.
const CLOCK_SKEW_MINUTES: i64 = 5;

/// What anyone is told who may not move an item out of Work.
const REFUSED: &str = "Items in Work can be moved to Personal only in the 7 days after an import sorted them.";

/// Whether an organization's item is in this person's own folder there.
async fn in_own_folder(cipher: &Cipher, user: &UserId, org_id: &OrganizationId, conn: &DbConn) -> bool {
    let Some(member) = Membership::find_confirmed_by_user_and_org(user, org_id, conn).await else {
        return false;
    };
    let Some(folder) = Collection::find_own_by_member(&member.uuid, conn).await else {
        return false;
    };
    folder.org_uuid == *org_id && folder.holds(&cipher.uuid, conn).await
}

/// Whether this person may mark this item as sorted: one of their own
/// Personal items, or an item in their own folder.
async fn markable(cipher: &Cipher, user: &UserId, conn: &DbConn) -> bool {
    match &cipher.organization_uuid {
        None => cipher.user_uuid.as_ref() == Some(user),
        Some(org_id) => in_own_folder(cipher, user, org_id, conn).await,
    }
}

/// Whether this person may move this item out of Work now: an import sorted
/// it for them, within the 7 days, and it's in their own folder.
async fn may_move_out(cipher: &Cipher, user: &UserId, now: NaiveDateTime, conn: &DbConn) -> bool {
    let Some(org_id) = &cipher.organization_uuid else {
        return false;
    };
    let sorted = SortedItem::find(&cipher.uuid, conn).await;
    sorted.is_some_and(|s| s.user_uuid == *user && s.within_window(now))
        && in_own_folder(cipher, user, org_id, conn).await
}

/// When an import sorted its items: the date given, as RFC 3339, or now. Not
/// in the future (beyond a fast clock's few minutes, kept as now), and not
/// more than 7 days ago.
fn sorted_at(given: Option<&str>, now: NaiveDateTime) -> Result<NaiveDateTime, &'static str> {
    let Some(text) = given else {
        return Ok(now);
    };
    let Ok(at) = DateTime::parse_from_rfc3339(text) else {
        return Err("An import's date must be a date and time, like 2026-12-17T09:30:00Z.");
    };
    let at = at.naive_utc();
    if at > now + TimeDelta::minutes(CLOCK_SKEW_MINUTES) {
        return Err("An import's date can't be in the future.");
    }
    if at < now - TimeDelta::days(crate::db::models::SORT_WINDOW_DAYS) {
        return Err("An import's date must be within the last 7 days.");
    }
    Ok(at.min(now))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SortedData {
    ids: Vec<CipherId>,
    sorted_at: Option<String>,
}

/// Marks the items an import sorted, for the caller: only their own Personal
/// items and the items in their own folder; any other id is left out of the
/// answer's `marked`, without an error, so a mark can't be used to learn
/// about other items.
#[post("/keykeeper/ciphers/sorted", data = "<data>")]
async fn mark_sorted(data: Json<SortedData>, headers: Headers, conn: DbConn) -> JsonResult {
    let data = data.into_inner();
    if data.ids.len() > MAX_MARKS {
        err!("Mark at most 1,000 items at a time.")
    }
    let now = Utc::now().naive_utc();
    let at = match sorted_at(data.sorted_at.as_deref(), now) {
        Ok(at) => at,
        Err(message) => err!(message),
    };
    let mut marked: Vec<CipherId> = Vec::new();
    for id in data.ids {
        if marked.contains(&id) {
            continue;
        }
        let Some(cipher) = Cipher::find_by_uuid(&id, &conn).await else {
            continue;
        };
        if !markable(&cipher, &headers.user.uuid, &conn).await {
            continue;
        }
        SortedItem {
            cipher_uuid: id.clone(),
            user_uuid: headers.user.uuid.clone(),
            sorted_at: at,
        }
        .mark(&conn)
        .await?;
        marked.push(id);
    }
    Ok(Json(json!({ "marked": marked })))
}

/// Takes an item an import sorted into Work out of the organization, for the
/// person it was sorted for, once their app has saved it in their personal
/// account: deleted for good (upstream's delete, with its own event), and
/// logged as moved to its person's personal account. An item they can't see
/// is "not found"; anything else that isn't allowed is a 400 in plain words.
#[post("/keykeeper/ciphers/<cipher_id>/move-to-personal")]
async fn move_to_personal(cipher_id: CipherId, headers: Headers, conn: DbConn, nt: Notify<'_>) -> JsonResult {
    let Some(cipher) = Cipher::find_by_uuid(&cipher_id, &conn).await else {
        err_code!("Item not found", Status::NotFound.code)
    };
    if !cipher.is_accessible_to_user(&headers.user.uuid, &conn).await {
        err_code!("Item not found", Status::NotFound.code)
    }
    let Some(org_id) = cipher.organization_uuid.clone() else {
        err!(REFUSED)
    };
    if !may_move_out(&cipher, &headers.user.uuid, Utc::now().naive_utc(), &conn).await {
        err!(REFUSED)
    }
    delete_cipher_by_uuid(&cipher.uuid, &headers, &conn, &CipherDeleteOptions::HardSingle, &nt).await?;
    log_event(
        EventType::KeykeeperCipherMovedToPersonal,
        &cipher.uuid,
        &org_id,
        &headers.user.uuid,
        headers.device.atype,
        &headers.ip.ip,
        &conn,
    )
    .await;
    Ok(Json(json!({})))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{
        DbPool,
        models::{
            CollectionCipher, MembershipStatus, MembershipType, OrgPolicy, OrgPolicyType, Organization, User,
            keykeeper_folder_permissions::{self, Grid},
        },
    };

    async fn person(name: &str, conn: &DbConn) -> User {
        let mut user = User::new(&format!("{name}@example.test"), None);
        user.save(conn).await.unwrap();
        user
    }

    async fn join(user: &User, org: &Organization, atype: MembershipType, conn: &DbConn) -> Membership {
        let mut member = Membership::new(user.uuid.clone(), org.uuid.clone(), None);
        member.atype = atype as i32;
        member.status = MembershipStatus::Confirmed as i32;
        member.save(conn).await.unwrap();
        member
    }

    /// A member's own folder, as keykeeper_own_folders makes it.
    async fn own_folder(member: &Membership, email: &str, conn: &DbConn) -> Collection {
        let mut folder = Collection::new(member.org_uuid.clone(), "2.aXY=|Y3Q=|bWFj".to_owned(), None);
        folder.keykeeper_own_member = Some(member.uuid.clone());
        folder.keykeeper_own_email = Some(email.to_owned());
        folder.save(conn).await.unwrap();
        keykeeper_folder_permissions::save_user(
            &member.user_uuid,
            &folder.uuid,
            &Grid::preset(false, false, false),
            conn,
        )
        .await
        .unwrap();
        folder
    }

    async fn item_in(
        org: Option<&Organization>,
        owner: Option<&User>,
        folder: Option<&Collection>,
        conn: &DbConn,
    ) -> Cipher {
        let mut cipher = Cipher::new(1, "2.aXY=|Y3Q=|bWFj".to_owned());
        cipher.organization_uuid = org.map(|o| o.uuid.clone());
        cipher.user_uuid = owner.map(|u| u.uuid.clone());
        cipher.save(conn).await.unwrap();
        if let Some(folder) = folder {
            CollectionCipher::save(&cipher.uuid, &folder.uuid, conn).await.unwrap();
        }
        cipher
    }

    #[test]
    fn an_imports_date_is_now_or_within_seven_days() {
        let now = Utc::now().naive_utc();
        assert_eq!(sorted_at(None, now), Ok(now));
        let two_days = (now - TimeDelta::days(2)).and_utc().to_rfc3339();
        let kept = sorted_at(Some(two_days.as_str()), now).unwrap();
        assert!((now - TimeDelta::days(2) - kept).num_seconds().abs() <= 1);
        // A fast clock's few minutes are now.
        let ahead = (now + TimeDelta::minutes(2)).and_utc().to_rfc3339();
        assert_eq!(sorted_at(Some(ahead.as_str()), now), Ok(now));
        let future = (now + TimeDelta::hours(1)).and_utc().to_rfc3339();
        assert!(sorted_at(Some(future.as_str()), now).is_err());
        let old = (now - TimeDelta::days(8)).and_utc().to_rfc3339();
        assert!(sorted_at(Some(old.as_str()), now).is_err());
        assert!(sorted_at(Some("yesterday"), now).is_err());
    }

    #[rocket::async_test]
    async fn only_ones_own_personal_items_and_own_folders_items_are_marked() {
        let conn = DbPool::for_test().await;
        let org = Organization::new("Harbor Dental".to_owned(), "billing@example.test", None, None);
        org.save(&conn).await.unwrap();
        OrgPolicy::new(org.uuid.clone(), OrgPolicyType::PersonalOwnership, true, "{}".to_owned())
            .save(&conn)
            .await
            .unwrap();
        let ana_user = person("ana", &conn).await;
        let ana = join(&ana_user, &org, MembershipType::User, &conn).await;
        let bo_user = person("bo", &conn).await;
        let bo = join(&bo_user, &org, MembershipType::User, &conn).await;
        let anas_folder = own_folder(&ana, "ana@example.test", &conn).await;
        let bos_folder = own_folder(&bo, "bo@example.test", &conn).await;

        let anas_own = item_in(None, Some(&ana_user), None, &conn).await;
        let bos_own = item_in(None, Some(&bo_user), None, &conn).await;
        let in_anas_folder = item_in(Some(&org), None, Some(&anas_folder), &conn).await;
        let in_bos_folder = item_in(Some(&org), None, Some(&bos_folder), &conn).await;

        assert!(markable(&anas_own, &ana_user.uuid, &conn).await);
        assert!(markable(&in_anas_folder, &ana_user.uuid, &conn).await);
        assert!(!markable(&bos_own, &ana_user.uuid, &conn).await);
        assert!(!markable(&in_bos_folder, &ana_user.uuid, &conn).await);
    }

    #[rocket::async_test]
    async fn only_its_person_moves_an_item_out_of_their_own_folder_within_seven_days() {
        let conn = DbPool::for_test().await;
        let org = Organization::new("Harbor Dental".to_owned(), "billing@example.test", None, None);
        org.save(&conn).await.unwrap();
        let owner_user = person("owner", &conn).await;
        join(&owner_user, &org, MembershipType::Owner, &conn).await;
        let ana_user = person("ana", &conn).await;
        let ana = join(&ana_user, &org, MembershipType::User, &conn).await;
        let folder = own_folder(&ana, "ana@example.test", &conn).await;
        let item = item_in(Some(&org), None, Some(&folder), &conn).await;
        let now = Utc::now().naive_utc();

        // Not sorted: no move.
        assert!(!may_move_out(&item, &ana_user.uuid, now, &conn).await);

        let mark = |days: i64| SortedItem {
            cipher_uuid: item.uuid.clone(),
            user_uuid: ana_user.uuid.clone(),
            sorted_at: now - TimeDelta::days(days),
        };
        mark(2).mark(&conn).await.unwrap();
        assert!(may_move_out(&item, &ana_user.uuid, now, &conn).await);
        // Someone else, the owner included, can't move it out as theirs.
        assert!(!may_move_out(&item, &owner_user.uuid, now, &conn).await);
        // On the 8th day, not anymore.
        mark(8).mark(&conn).await.unwrap();
        assert!(!may_move_out(&item, &ana_user.uuid, now, &conn).await);
        assert_eq!(SortedItem::for_user(&ana_user.uuid, &conn).await.len(), 1);

        // An item of the organization in another folder isn't in her own.
        let elsewhere = item_in(Some(&org), None, None, &conn).await;
        SortedItem {
            cipher_uuid: elsewhere.uuid.clone(),
            user_uuid: ana_user.uuid.clone(),
            sorted_at: now,
        }
        .mark(&conn)
        .await
        .unwrap();
        assert!(!may_move_out(&elsewhere, &ana_user.uuid, now, &conn).await);
    }

    #[test]
    fn moving_out_is_its_own_event() {
        assert_eq!(EventType::KeykeeperCipherMovedToPersonal as i32, 1194);
    }
}
