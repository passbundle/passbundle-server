// Keykeeper: fixing a sort (DESIGN.md, "Work and personal", "Fixing a sort
// (7 days)", in the meta repo). An import into a work account sorts each
// login into Work (the person's own folder) or their personal account, and a
// sort can be wrong, so for 7 days after the import its person can move a
// login it sorted to the other account.
//
// - Each import marks what it sorted on the server of the account it went to
//   (`mark_sorted`): only items the caller's own import just made, by the
//   server's own record of who made each item and when (CipherCreator), in
//   their Personal or their own folder. The mark's time is when the item was
//   made; an app's date isn't taken. One mark per item, ever. Their sync says
//   when (`keykeeperSortedAt`, to them alone: Cipher::to_json).
// - Moving one out of Work is never silent: the person's app saves the copy
//   in their personal account first, then asks this server to take the item
//   out (`move_to_personal`), which moves it to the organization's trash,
//   where an owner or admin can restore it, and logs an event in the
//   organization's log, by the item's id. Only the person it was sorted for,
//   only within the 7 days, only while it's in their own folder and no other,
//   and only if nobody else has changed it.
// - Moving one into Work is a new item in their own folder, which their
//   import's mark follows as any import's does. Nothing about the personal
//   account reaches the work account's server but that item.

use chrono::{NaiveDateTime, Utc};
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
        models::{
            Cipher, CipherCreator, CipherId, Collection, EventType, Membership, OrganizationId, SortedItem, UserId,
            keykeeper_folder_permissions::collections_of,
        },
    },
};

pub fn routes() -> Vec<Route> {
    routes![mark_sorted, move_to_personal]
}

/// The most items one request marks: more than an import sends at once.
const MAX_MARKS: usize = 1000;

/// What anyone is told who may not move an item out of Work.
const REFUSED: &str = "Items in Work can be moved to Personal only in the 7 days after an import sorted them.";

/// This person's own folder in an organization, if they're a confirmed
/// member there with one.
async fn own_folder_of(user: &UserId, org_id: &OrganizationId, conn: &DbConn) -> Option<Collection> {
    let member = Membership::find_confirmed_by_user_and_org(user, org_id, conn).await?;
    Collection::find_own_by_member(&member.uuid, conn).await.filter(|f| f.org_uuid == *org_id)
}

/// Whether an organization's item is in this person's own folder there.
async fn in_own_folder(cipher: &Cipher, user: &UserId, org_id: &OrganizationId, conn: &DbConn) -> bool {
    match own_folder_of(user, org_id, conn).await {
        Some(folder) => folder.holds(&cipher.uuid, conn).await,
        None => false,
    }
}

/// When this person's import made this item, if they may mark it as sorted
/// now: the server's record says they made it, at most 15 minutes ago, and
/// it's one of their own Personal items or in their own folder. Anything
/// else (an older item, someone else's, one an admin put in their folder, or
/// one the server has no record of) can't be marked.
async fn markable(cipher: &Cipher, user: &UserId, now: NaiveDateTime, conn: &DbConn) -> Option<NaiveDateTime> {
    let made = CipherCreator::find(&cipher.uuid, conn).await?;
    if !made.just_made_by(user, now) {
        return None;
    }
    let theirs = match &cipher.organization_uuid {
        None => cipher.user_uuid.as_ref() == Some(user),
        Some(org_id) => in_own_folder(cipher, user, org_id, conn).await,
    };
    theirs.then_some(made.created_at)
}

/// Whether this person may move this item out of Work now: an import sorted
/// it for them, within the 7 days; they made it and nobody else has changed
/// it; it's not in the trash; and it's in their own folder and no other.
async fn may_move_out(cipher: &Cipher, user: &UserId, now: NaiveDateTime, conn: &DbConn) -> bool {
    let Some(org_id) = &cipher.organization_uuid else {
        return false;
    };
    if cipher.deleted_at.is_some() {
        return false;
    }
    let sorted = SortedItem::find(&cipher.uuid, conn).await;
    if !sorted.is_some_and(|s| s.user_uuid == *user && s.within_window(now)) {
        return false;
    }
    if !CipherCreator::find(&cipher.uuid, conn).await.is_some_and(|c| c.only_theirs(user)) {
        return false;
    }
    let Some(folder) = own_folder_of(user, org_id, conn).await else {
        return false;
    };
    // In their own folder and no other: one another folder's people reach
    // isn't theirs to take out.
    collections_of(&cipher.uuid, conn).await.is_ok_and(|folders| folders == [folder.uuid])
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SortedData {
    /// The items an import made and sorted. An app may send a date too
    /// (`sortedAt`), which isn't taken: the mark's time is when the server
    /// made the item.
    ids: Vec<CipherId>,
}

/// Marks the items an import sorted, for the caller: only those their own
/// import just made (`markable`), each once; any other id, or one marked
/// already, is left out of the answer's `marked`, without an error, so a mark
/// can't be used to learn about other items.
#[post("/keykeeper/ciphers/sorted", data = "<data>")]
async fn mark_sorted(data: Json<SortedData>, headers: Headers, conn: DbConn) -> JsonResult {
    let data = data.into_inner();
    if data.ids.len() > MAX_MARKS {
        err!("Mark at most 1,000 items at a time.")
    }
    let now = Utc::now().naive_utc();
    let mut marked: Vec<CipherId> = Vec::new();
    for id in data.ids {
        if marked.contains(&id) {
            continue;
        }
        let Some(cipher) = Cipher::find_by_uuid(&id, &conn).await else {
            continue;
        };
        let Some(made_at) = markable(&cipher, &headers.user.uuid, now, &conn).await else {
            continue;
        };
        let kept = SortedItem {
            cipher_uuid: id.clone(),
            user_uuid: headers.user.uuid.clone(),
            sorted_at: made_at,
        }
        .mark(&conn)
        .await?;
        if kept {
            marked.push(id);
        }
    }
    Ok(Json(json!({ "marked": marked })))
}

/// Takes an item an import sorted into Work out of the person's own folder,
/// once their app has saved it in their personal account: into the
/// organization's trash (upstream's soft delete, with its own event), where
/// an owner or admin can restore it, and logged as moved to its person's
/// personal account. An item they can't see is "not found"; anything else
/// that isn't allowed is a 400 in plain words.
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
    delete_cipher_by_uuid(&cipher.uuid, &headers, &conn, &CipherDeleteOptions::SoftSingle, &nt).await?;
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
    use chrono::TimeDelta;

    use super::*;
    use crate::db::{
        DbPool,
        models::{
            CipherVersion, CollectionCipher, History, MembershipStatus, MembershipType, OrgPolicy, OrgPolicyType,
            Organization, User,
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

    /// An item someone made, saved as an app saves one, so the server
    /// records who made it: their own when `org` is none, else the
    /// organization's, in `folder`.
    async fn made_by(by: &User, org: Option<&Organization>, folder: Option<&Collection>, conn: &DbConn) -> Cipher {
        let mut item = Cipher::new(1, "2.aXY=|Y3Q=|bWFj".to_owned());
        item.user_uuid = org.is_none().then(|| by.uuid.clone());
        item.organization_uuid = org.map(|o| o.uuid.clone());
        CipherVersion::save_item(&mut item, History::Saved, &by.uuid, conn).await.unwrap();
        if let Some(folder) = folder {
            CollectionCipher::save(&item.uuid, &folder.uuid, conn).await.unwrap();
        }
        item
    }

    /// Someone changes an item's contents, as an edit saves it.
    async fn edited_by(item: &Cipher, by: &User, conn: &DbConn) {
        let mut item = Cipher::find_by_uuid(&item.uuid, conn).await.unwrap();
        let before = CipherVersion::of(&item);
        item.name = format!("{}-edited", item.name);
        CipherVersion::save_item(&mut item, History::Replaced(Box::new(before)), &by.uuid, conn).await.unwrap();
    }

    async fn policy_org(conn: &DbConn) -> Organization {
        let org = Organization::new("Harbor Dental".to_owned(), "billing@example.test", None, None);
        org.save(conn).await.unwrap();
        OrgPolicy::new(org.uuid.clone(), OrgPolicyType::PersonalOwnership, true, "{}".to_owned())
            .save(conn)
            .await
            .unwrap();
        org
    }

    fn mark_for(item: &Cipher, user: &User, at: NaiveDateTime) -> SortedItem {
        SortedItem {
            cipher_uuid: item.uuid.clone(),
            user_uuid: user.uuid.clone(),
            sorted_at: at,
        }
    }

    #[rocket::async_test]
    async fn only_what_ones_own_import_just_made_is_marked_at_when_it_was_made() {
        let conn = DbPool::for_test().await;
        let org = policy_org(&conn).await;
        let owner_user = person("owner", &conn).await;
        join(&owner_user, &org, MembershipType::Owner, &conn).await;
        let ana_user = person("ana", &conn).await;
        let ana = join(&ana_user, &org, MembershipType::User, &conn).await;
        let bo_user = person("bo", &conn).await;
        let bo = join(&bo_user, &org, MembershipType::User, &conn).await;
        let anas_folder = own_folder(&ana, "ana@example.test", &conn).await;
        let bos_folder = own_folder(&bo, "bo@example.test", &conn).await;
        let now = Utc::now().naive_utc();

        // Her import's own items, personal and in her folder: marked, at
        // when the server made them.
        let anas_own = made_by(&ana_user, None, None, &conn).await;
        let imported = made_by(&ana_user, Some(&org), Some(&anas_folder), &conn).await;
        for item in [&anas_own, &imported] {
            let at = markable(item, &ana_user.uuid, now, &conn).await.expect("hers, just made");
            let made = CipherCreator::find(&item.uuid, &conn).await.unwrap();
            assert_eq!(at, made.created_at);
        }

        // Not someone else's, in their Personal or their own folder.
        let bos_own = made_by(&bo_user, None, None, &conn).await;
        let in_bos_folder = made_by(&bo_user, Some(&org), Some(&bos_folder), &conn).await;
        assert_eq!(markable(&bos_own, &ana_user.uuid, now, &conn).await, None);
        assert_eq!(markable(&in_bos_folder, &ana_user.uuid, now, &conn).await, None);

        // Not one an admin put in her folder: her Microsoft 365 sign-in, say.
        let put_there = made_by(&owner_user, Some(&org), Some(&anas_folder), &conn).await;
        assert_eq!(markable(&put_there, &ana_user.uuid, now, &conn).await, None);
        // Not even after she edits it.
        edited_by(&put_there, &ana_user, &conn).await;
        assert_eq!(markable(&put_there, &ana_user.uuid, now, &conn).await, None);

        // Not an older one of hers.
        let old = made_by(&ana_user, Some(&org), Some(&anas_folder), &conn).await;
        CipherCreator::backdate(&old.uuid, TimeDelta::minutes(16), &conn).await;
        assert_eq!(markable(&old, &ana_user.uuid, now, &conn).await, None);
        CipherCreator::backdate(&old.uuid, TimeDelta::days(30), &conn).await;
        assert_eq!(markable(&old, &ana_user.uuid, now, &conn).await, None);

        // Not one the server has no record of making (made another way).
        let mut unrecorded = Cipher::new(1, "2.aXY=|Y3Q=|bWFj".to_owned());
        unrecorded.organization_uuid = Some(org.uuid.clone());
        unrecorded.save(&conn).await.unwrap();
        CollectionCipher::save(&unrecorded.uuid, &anas_folder.uuid, &conn).await.unwrap();
        assert_eq!(markable(&unrecorded, &ana_user.uuid, now, &conn).await, None);
    }

    #[rocket::async_test]
    async fn an_item_is_marked_once_and_its_mark_never_moves() {
        let conn = DbPool::for_test().await;
        let org = policy_org(&conn).await;
        let ana_user = person("ana", &conn).await;
        let ana = join(&ana_user, &org, MembershipType::User, &conn).await;
        let folder = own_folder(&ana, "ana@example.test", &conn).await;
        let item = made_by(&ana_user, Some(&org), Some(&folder), &conn).await;
        let now = Utc::now().naive_utc();

        assert!(mark_for(&item, &ana_user, now - TimeDelta::days(6)).mark(&conn).await.unwrap());
        // A second mark, later, is ignored: the 7 days don't start again.
        assert!(!mark_for(&item, &ana_user, now).mark(&conn).await.unwrap());
        let kept = SortedItem::find(&item.uuid, &conn).await.unwrap();
        assert!((kept.sorted_at - (now - TimeDelta::days(6))).num_seconds().abs() <= 1);
        assert!(!kept.within_window(now + TimeDelta::days(2)));
    }

    #[rocket::async_test]
    async fn only_its_person_moves_an_untouched_item_out_of_their_own_folder_alone_within_seven_days() {
        let conn = DbPool::for_test().await;
        let org = policy_org(&conn).await;
        let owner_user = person("owner", &conn).await;
        join(&owner_user, &org, MembershipType::Owner, &conn).await;
        let ana_user = person("ana", &conn).await;
        let ana = join(&ana_user, &org, MembershipType::User, &conn).await;
        let folder = own_folder(&ana, "ana@example.test", &conn).await;
        let now = Utc::now().naive_utc();
        let sorted = async |conn: &DbConn| {
            let item = made_by(&ana_user, Some(&org), Some(&folder), conn).await;
            let at = markable(&item, &ana_user.uuid, now, conn).await.unwrap();
            assert!(mark_for(&item, &ana_user, at).mark(conn).await.unwrap());
            item
        };

        // Sorted for her, untouched, in her folder alone: she may.
        let item = sorted(&conn).await;
        assert!(may_move_out(&item, &ana_user.uuid, now, &conn).await);
        // Nobody else, the owner included.
        assert!(!may_move_out(&item, &owner_user.uuid, now, &conn).await);
        // Not on the 8th day.
        assert!(!may_move_out(&item, &ana_user.uuid, now + TimeDelta::days(8), &conn).await);

        // Not one she never had marked.
        let unmarked = made_by(&ana_user, Some(&org), Some(&folder), &conn).await;
        assert!(!may_move_out(&unmarked, &ana_user.uuid, now, &conn).await);

        // Not once someone else changed it, even if she changes it again after.
        let changed = sorted(&conn).await;
        edited_by(&changed, &owner_user, &conn).await;
        edited_by(&changed, &ana_user, &conn).await;
        assert!(!may_move_out(&changed, &ana_user.uuid, now, &conn).await);
        // Her own changes don't stop it.
        let hers = sorted(&conn).await;
        edited_by(&hers, &ana_user, &conn).await;
        assert!(may_move_out(&hers, &ana_user.uuid, now, &conn).await);

        // Not while it's in another folder too, which others reach.
        let shared = sorted(&conn).await;
        let team = Collection::new(org.uuid.clone(), "2.aXY=|Y3Q=|bWFj".to_owned(), None);
        team.save(&conn).await.unwrap();
        CollectionCipher::save(&shared.uuid, &team.uuid, &conn).await.unwrap();
        assert!(!may_move_out(&shared, &ana_user.uuid, now, &conn).await);
        // Nor once it's only in another folder.
        CollectionCipher::delete(&shared.uuid, &folder.uuid, &conn).await.unwrap();
        assert!(!may_move_out(&shared, &ana_user.uuid, now, &conn).await);

        // Nor from the trash.
        let mut trashed = sorted(&conn).await;
        trashed.deleted_at = Some(now);
        assert!(!may_move_out(&trashed, &ana_user.uuid, now, &conn).await);
    }

    #[test]
    fn moving_out_is_its_own_event() {
        assert_eq!(EventType::KeykeeperCipherMovedToPersonal as i32, 1194);
    }
}
