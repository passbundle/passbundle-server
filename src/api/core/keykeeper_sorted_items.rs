// Keykeeper: fixing a sort (DESIGN.md, "Work and personal", "Fixing a sort
// (7 days)", in the meta repo). An import into a work account sorts each
// login into Work (the person's own folder) or their personal account, and a
// sort can be wrong, so for 7 days after the import its person can move a
// login it sorted to the other account.
//
// - Each import marks what it sorted on the server of the account it went to
//   (`mark_sorted`): only logins the caller's own import just made, by the
//   server's own record of who made each item and when (CipherCreator), in
//   their Personal or their own folder. The mark's time is when the item was
//   made, or an earlier date the app sends: the one the login was first
//   sorted at, when it was moved here, so moving it back and forth doesn't
//   start its 7 days again. A later date is never taken. One mark per item,
//   ever. Their sync says when (`keykeeperSortedAt`, to them alone:
//   Cipher::to_json).
// - This server is the judge of a move out of its account, either way: its
//   app asks first (`move_check`, with the revision of the login it has),
//   and copies the login to the other account only once this server says it
//   may go; then it asks this server to take it out (`move_to_personal` for
//   an organization's item, `move_to_work` for a Personal one), which checks
//   everything again, under the item's lock, in the same transaction that
//   moves it to the trash. Only the person it was sorted for, only within the
//   7 days, only the revision their app has, only if nobody else has changed
//   it, its files, or whether it's in the trash, and only without files. Out
//   of Work also only from their own folder and no other, and only while
//   their grant there lets them see its password, share it, and delete it.
// - A move out of Work is never silent: it's in the organization's trash,
//   where an owner or admin can restore it, and in its event log, by the
//   item's id. A move into Work puts the Personal one in its person's trash.
//   Each move is kept on its mark (`moved_at`), so an app whose answer was
//   lost can ask whether it went.

use chrono::{DateTime, NaiveDateTime, Utc};
use diesel::prelude::*;
use rocket::{Route, http::Status, serde::json::Json};
use serde_json::json;

use super::log_event;
use crate::{
    api::{ApiResult, JsonResult, Notify, UpdateType},
    auth::Headers,
    db::{
        DbConn, DbConnInner,
        keykeeper_schema::{keykeeper_cipher_creators, keykeeper_sorted_items},
        models::{
            AttachmentId, Cipher, CipherCreator, CipherId, Collection, CollectionId, EventType, Membership,
            MembershipId, MembershipStatus, OrganizationId, SortedItem, UserId,
            keykeeper_folder_permissions::{direct_grid, for_cipher},
            lock_item,
        },
        schema::{attachments, ciphers, ciphers_collections, collections, users_organizations},
        write_locked,
    },
    error::MapResult,
};

pub fn routes() -> Vec<Route> {
    routes![mark_sorted, move_check, move_to_personal, move_to_work]
}

/// The most items one request marks: more than an import sends at once.
const MAX_MARKS: usize = 1000;

/// What anyone is told who may not move an item out of Work.
const REFUSED: &str = "Items in Work can be moved to Personal only in the 7 days after an import sorted them.";

/// Someone else at the organization changed it, or its files, or took it out
/// of the trash.
const CHANGED: &str = "Someone else at your organization has changed this item, so it stays in Work.";

/// Their grant to the folder doesn't let them see its password, share it, or
/// delete it.
const NOT_ALLOWED: &str =
    "Your organization doesn't let you see this item's password and share it, so you can't move it to Personal.";

/// A copy in the personal account wouldn't have its files.
const HAS_FILES: &str = "This item has attachments, which can't move with it. Remove them first, or leave it in Work.";

/// An item's type for a login, the only kind a sort can be fixed for.
const LOGIN: i32 = 1;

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
/// now: it's a login, the server's record says they made it, at most 15
/// minutes ago, and it's one of their own Personal items or in their own
/// folder. Anything else (an older item, someone else's, one an admin put in
/// their folder, or one the server has no record of) can't be marked.
async fn markable(cipher: &Cipher, user: &UserId, now: NaiveDateTime, conn: &DbConn) -> Option<NaiveDateTime> {
    if cipher.atype != LOGIN {
        return None;
    }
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

/// When an import sorted an item the server made at `made_at`: then, or the
/// earlier date the app sends for a login moved here from the person's other
/// account, whose 7 days are already running. Only ever earlier, so a date
/// can shorten the 7 days and never lengthen them.
fn sorted_at(made_at: NaiveDateTime, sent: Option<NaiveDateTime>) -> NaiveDateTime {
    sent.map_or(made_at, |sent| sent.min(made_at))
}

/// The app's copy is from before the item's last change.
const OUT_OF_DATE: &str = "This login changed since your app last synced. Sync, then try again.";

/// An app that didn't say which revision it has.
const NO_REVISION: &str = "Update PassBundle to move this login.";

/// Reads rows for `check`: on PostgreSQL, with `locking`, held for share until
/// the transaction ends, so a change to them (a grant, a folder, a membership)
/// waits for the move, or the move for it. On SQLite the move's transaction
/// holds the database's write lock already (`write_locked`).
macro_rules! rows {
    ($conn:ident, $locking:expr, $query:expr, $t:ty) => {
        match $conn {
            #[cfg(postgresql)]
            DbConnInner::Postgresql(pg) => {
                if $locking {
                    $query.for_share().load::<$t>(pg)
                } else {
                    $query.load::<$t>(pg)
                }
            }
            #[cfg(sqlite)]
            DbConnInner::Sqlite(sqlite) => {
                let _ = $locking;
                $query.load::<$t>(sqlite)
            }
        }
    };
}

/// Whether this person may move this item out of its account now, or why
/// not, in plain words: an organization's item to their personal account, or
/// a Personal one to Work. The same rules for the app's question and, under
/// the item's lock, for the move itself (`take_out`). `revision` is the
/// item's revision as the person's app has it (None only in tests). `locking`
/// holds what it reads (`rows!`). Answers the item's organization, if any.
fn check(
    conn: &mut DbConnInner,
    cipher: &CipherId,
    user: &UserId,
    now: NaiveDateTime,
    revision: Option<NaiveDateTime>,
    locking: bool,
) -> QueryResult<Result<Option<OrganizationId>, &'static str>> {
    type Row = (Option<OrganizationId>, Option<UserId>, Option<NaiveDateTime>, NaiveDateTime, i32);
    let item = ciphers::table.filter(ciphers::uuid.eq(cipher)).select((
        ciphers::organization_uuid,
        ciphers::user_uuid,
        ciphers::deleted_at,
        ciphers::updated_at,
        ciphers::atype,
    ));
    let Some((org, owner, deleted_at, updated_at, atype)) = rows!(conn, locking, item, Row)?.pop() else {
        return Ok(Err(REFUSED));
    };
    if deleted_at.is_some() || atype != LOGIN {
        return Ok(Err(REFUSED));
    }
    let sorted = keykeeper_sorted_items::table.filter(keykeeper_sorted_items::cipher_uuid.eq(cipher));
    let Some(sorted) = rows!(conn, locking, sorted, SortedItem)?.pop() else {
        return Ok(Err(REFUSED));
    };
    if sorted.user_uuid != *user || !sorted.within_window(now) {
        return Ok(Err(REFUSED));
    }
    if revision.is_some_and(|r| r.and_utc().timestamp_millis() != updated_at.and_utc().timestamp_millis()) {
        return Ok(Err(OUT_OF_DATE));
    }
    let made = keykeeper_cipher_creators::table.filter(keykeeper_cipher_creators::cipher_uuid.eq(cipher));
    if !rows!(conn, locking, made, CipherCreator)?.pop().is_some_and(|c| c.only_theirs(user)) {
        return Ok(Err(CHANGED));
    }
    // Once: taken out of the trash again, it stays.
    if sorted.moved_at.is_some() {
        return Ok(Err(REFUSED));
    }
    let Some(org_id) = org else {
        // Into Work: their own Personal item.
        if owner.as_ref() != Some(user) {
            return Ok(Err(REFUSED));
        }
        return Ok(if has_files(conn, cipher, locking)? {
            Err(HAS_FILES)
        } else {
            Ok(None)
        });
    };
    // Out of Work: from their own folder and no other.
    let member = users_organizations::table
        .filter(users_organizations::user_uuid.eq(user))
        .filter(users_organizations::org_uuid.eq(&org_id))
        .filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
        .select(users_organizations::uuid);
    let Some(member) = rows!(conn, locking, member, MembershipId)?.pop() else {
        return Ok(Err(REFUSED));
    };
    let own = collections::table
        .filter(collections::org_uuid.eq(&org_id))
        .filter(collections::keykeeper_own_member.eq(&member))
        .select(collections::uuid);
    let Some(own) = rows!(conn, locking, own, CollectionId)?.pop() else {
        return Ok(Err(REFUSED));
    };
    let folders = ciphers_collections::table
        .filter(ciphers_collections::cipher_uuid.eq(cipher))
        .select(ciphers_collections::collection_uuid);
    if rows!(conn, locking, folders, CollectionId)? != [own.clone()] {
        return Ok(Err(REFUSED));
    }
    // What their grant to it lets them do, as it is now.
    if !direct_grid(conn, user, &own, locking)?.is_some_and(|g| g.see_passwords && g.share && g.delete) {
        return Ok(Err(NOT_ALLOWED));
    }
    Ok(if has_files(conn, cipher, locking)? {
        Err(HAS_FILES)
    } else {
        Ok(Some(org_id))
    })
}

/// Whether the item has a file, which a copy wouldn't have.
fn has_files(conn: &mut DbConnInner, cipher: &CipherId, locking: bool) -> QueryResult<bool> {
    let files = attachments::table.filter(attachments::cipher_uuid.eq(cipher)).select(attachments::id);
    Ok(!rows!(conn, locking, files, AttachmentId)?.is_empty())
}

/// `check` outside a move, without a revision: for tests.
#[cfg(test)]
async fn may_move_out(cipher: &Cipher, user: &UserId, now: NaiveDateTime, conn: &DbConn) -> Result<(), &'static str> {
    may_move(&cipher.uuid, user, now, None, conn).await.map(drop)
}

/// `check` outside a move, with the revision the app has. A database error
/// lets nothing out. Where an organization's plan has ended, its items are
/// closed to their people (`for_cipher`), so they don't leave either.
async fn may_move(
    cipher: &CipherId,
    user: &UserId,
    now: NaiveDateTime,
    revision: Option<NaiveDateTime>,
    conn: &DbConn,
) -> Result<Option<OrganizationId>, &'static str> {
    let checked = {
        let (cipher, user) = (cipher.clone(), user.clone());
        conn.run(move |conn| check(conn, &cipher, &user, now, revision, false)).await
    };
    let org = checked.map_err(|_| REFUSED)??;
    if org.is_some() {
        let Some(item) = Cipher::find_by_uuid(cipher, conn).await else {
            return Err(REFUSED);
        };
        if for_cipher(&item, user, conn).await.ok().flatten().is_none() {
            return Err(NOT_ALLOWED);
        }
    }
    Ok(org)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SortedData {
    /// The items an import made and sorted.
    ids: Vec<CipherId>,
    /// For a login moved here from the person's other account: when it was
    /// first sorted (RFC 3339), so its 7 days go on (`sorted_at`).
    sorted_at: Option<String>,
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
    // A date that can't be read is refused: ignoring it would start the 7
    // days again.
    let sent = match data.sorted_at.as_deref().map(DateTime::parse_from_rfc3339) {
        None => None,
        Some(Ok(sent)) => Some(sent.naive_utc()),
        Some(Err(_)) => err!("That isn't a date."),
    };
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
            sorted_at: sorted_at(made_at, sent),
            moved_at: None,
        }
        .mark(&conn)
        .await?;
        if kept {
            marked.push(id);
        }
    }
    Ok(Json(json!({ "marked": marked })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MoveData {
    /// The item's revision date as the person's app has it.
    revision_date: Option<String>,
}

/// The revision an app sent; refused without one.
fn revision_of(data: Option<Json<MoveData>>) -> Result<NaiveDateTime, crate::error::Error> {
    let sent = data.and_then(|d| d.into_inner().revision_date);
    match sent.as_deref().map(DateTime::parse_from_rfc3339) {
        Some(Ok(at)) => Ok(at.naive_utc()),
        Some(Err(_)) => Err(crate::error::Error::new("That isn't a date.", "")),
        None => Err(crate::error::Error::new(NO_REVISION, "")),
    }
}

/// The person's item, or "not found" for one they can't see.
async fn their_item(cipher_id: &CipherId, headers: &Headers, conn: &DbConn) -> ApiResult<Cipher> {
    match Cipher::find_by_uuid(cipher_id, conn).await {
        Some(cipher) if cipher.is_accessible_to_user(&headers.user.uuid, conn).await => Ok(cipher),
        _ => err_code!("Item not found", Status::NotFound.code),
    }
}

/// The app's question before it copies a login to the person's other
/// account: `{moved: false}` when it may move now, at the revision the app
/// has; `{moved: true}`, the receipt, when this person's move of it went and
/// it's still in the trash (the answer to a move whose reply was lost); 400
/// in plain words when it may not.
#[post("/keykeeper/ciphers/<cipher_id>/move-check", data = "<data>")]
async fn move_check(cipher_id: CipherId, data: Option<Json<MoveData>>, headers: Headers, conn: DbConn) -> JsonResult {
    let cipher = their_item(&cipher_id, &headers, &conn).await?;
    let moved = cipher.deleted_at.is_some()
        && SortedItem::find(&cipher_id, &conn)
            .await
            .is_some_and(|s| s.user_uuid == headers.user.uuid && s.moved_at.is_some());
    if moved {
        return Ok(Json(json!({ "moved": true })));
    }
    let revision = revision_of(data)?;
    if let Err(why) = may_move(&cipher_id, &headers.user.uuid, Utc::now().naive_utc(), Some(revision), &conn).await {
        err!(why)
    }
    Ok(Json(json!({ "moved": false })))
}

/// Takes the item out of its account, once the person's app has saved its
/// copy in the other: into the trash, with the move kept on its mark, after
/// every rule again (`check`), under the item's lock, in one transaction, so
/// a change since can't pass, and of two moves at once only one goes.
/// Answers the item's organization, if any.
async fn take_out(
    cipher_id: &CipherId,
    headers: &Headers,
    revision: NaiveDateTime,
    conn: &DbConn,
) -> ApiResult<Option<OrganizationId>> {
    // Closed by its organization's plan: asked first, outside the lock.
    if let Err(why) = may_move(cipher_id, &headers.user.uuid, Utc::now().naive_utc(), Some(revision), conn).await {
        err!(why)
    }
    let (id, user) = (cipher_id.clone(), headers.user.uuid.clone());
    let taken = conn
        .run(move |conn| {
            write_locked(conn, lock_item(&id), |conn| {
                let now = Utc::now().naive_utc();
                let org = match check(conn, &id, &user, now, Some(revision), true)? {
                    Ok(org) => org,
                    Err(why) => return Ok(Err(why)),
                };
                diesel::update(ciphers::table.filter(ciphers::uuid.eq(&id)))
                    .set((ciphers::deleted_at.eq(now), ciphers::updated_at.eq(now)))
                    .execute(conn)?;
                diesel::update(keykeeper_sorted_items::table.filter(keykeeper_sorted_items::cipher_uuid.eq(&id)))
                    .set(keykeeper_sorted_items::moved_at.eq(now))
                    .execute(conn)?;
                Ok(Ok(org))
            })
        })
        .await
        .map_res("Error moving an item")?;
    match taken {
        Ok(org) => Ok(org),
        Err(why) => err!(why),
    }
}

/// What everyone who has the item is told once it moved, and the
/// organization's log.
async fn moved(cipher_id: &CipherId, org: Option<&OrganizationId>, headers: &Headers, conn: &DbConn, nt: &Notify<'_>) {
    if let Some(cipher) = Cipher::find_by_uuid(cipher_id, conn).await {
        let told = cipher.update_users_revision(conn).await;
        nt.send_cipher_update(UpdateType::SyncCipherUpdate, &cipher, &told, &headers.device, None, conn).await;
    }
    if let Some(org_id) = org {
        for event in [EventType::CipherSoftDeleted, EventType::KeykeeperCipherMovedToPersonal] {
            log_event(event, cipher_id, org_id, &headers.user.uuid, headers.device.atype, &headers.ip.ip, conn).await;
        }
    }
}

/// An organization's item, out of Work, once its copy is in the person's
/// personal account: into the organization's trash, where an owner or admin
/// can restore it, logged as moved to its person's personal account. An item
/// they can't see is "not found"; anything else not allowed is a 400 in
/// plain words.
#[post("/keykeeper/ciphers/<cipher_id>/move-to-personal", data = "<data>")]
async fn move_to_personal(
    cipher_id: CipherId,
    data: Option<Json<MoveData>>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    let cipher = their_item(&cipher_id, &headers, &conn).await?;
    if cipher.organization_uuid.is_none() {
        err!(REFUSED)
    }
    let revision = revision_of(data)?;
    let org = take_out(&cipher_id, &headers, revision, &conn).await?;
    moved(&cipher_id, org.as_ref(), &headers, &conn, &nt).await;
    Ok(Json(json!({ "moved": true })))
}

/// A Personal item, into Work, once its copy is in the person's own folder:
/// into their own trash.
#[post("/keykeeper/ciphers/<cipher_id>/move-to-work", data = "<data>")]
async fn move_to_work(
    cipher_id: CipherId,
    data: Option<Json<MoveData>>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    let cipher = their_item(&cipher_id, &headers, &conn).await?;
    if cipher.organization_uuid.is_some() {
        err!(REFUSED)
    }
    let revision = revision_of(data)?;
    take_out(&cipher_id, &headers, revision, &conn).await?;
    moved(&cipher_id, None, &headers, &conn, &nt).await;
    Ok(Json(json!({ "moved": true })))
}

#[cfg(test)]
mod tests {
    use chrono::TimeDelta;

    use super::{
        super::ciphers::{
            CipherDeleteOptions, delete_attachment, delete_cipher_by_uuid, post_attachment_v2, restore_cipher_put,
        },
        *,
    };
    use crate::auth::ClientIp;
    use crate::db::{
        DbPool,
        models::{
            Attachment, CipherVersion, CollectionCipher, Device, DeviceId, History, MembershipType, OrgPolicy,
            OrgPolicyType, Organization, User,
            keykeeper_folder_permissions::{self, Grid},
        },
    };

    /// How long another request takes to commit in the tests of moves at the
    /// same moment.
    const ANOTHER_SAVE: std::time::Duration = std::time::Duration::from_millis(300);

    /// Runs a test that calls the server's routes on a thread of its own,
    /// failing it after a minute: something one waits on for good (a key
    /// nothing set, a lock) fails fast instead of holding the machine.
    fn within_a_minute(test: impl Future<Output = ()> + Send + 'static) {
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            rocket::async_test(test);
            let _ = done.send(());
        });
        match finished.recv_timeout(std::time::Duration::from_secs(60)) {
            Ok(()) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => panic!("still running after a minute"),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => panic!("failed, above"),
        }
    }

    fn nt() -> Notify<'static> {
        (&*crate::api::WS_USERS).into()
    }

    /// A session of theirs.
    async fn signed_in(user: &User, conn: &DbConn) -> Headers {
        Headers {
            host: "https://127.0.0.1".to_owned(),
            device: Device::new(DeviceId::from("laptop".to_owned()), user.uuid.clone(), "test".to_owned(), 9),
            user: User::find_by_uuid(&user.uuid, conn).await.unwrap(),
            ip: ClientIp {
                ip: "127.0.0.1".parse().unwrap(),
            },
        }
    }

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
            moved_at: None,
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
        assert_eq!(may_move_out(&item, &ana_user.uuid, now, &conn).await, Ok(()));
        // Nobody else, the owner included.
        assert_eq!(may_move_out(&item, &owner_user.uuid, now, &conn).await, Err(REFUSED));
        // Not on the 8th day.
        assert_eq!(may_move_out(&item, &ana_user.uuid, now + TimeDelta::days(8), &conn).await, Err(REFUSED));

        // Not one she never had marked.
        let unmarked = made_by(&ana_user, Some(&org), Some(&folder), &conn).await;
        assert_eq!(may_move_out(&unmarked, &ana_user.uuid, now, &conn).await, Err(REFUSED));

        // Not once someone else changed it, even if she changes it again after.
        let changed = sorted(&conn).await;
        edited_by(&changed, &owner_user, &conn).await;
        edited_by(&changed, &ana_user, &conn).await;
        assert_eq!(may_move_out(&changed, &ana_user.uuid, now, &conn).await, Err(CHANGED));
        // Her own changes don't stop it.
        let hers = sorted(&conn).await;
        edited_by(&hers, &ana_user, &conn).await;
        assert_eq!(may_move_out(&hers, &ana_user.uuid, now, &conn).await, Ok(()));

        // Not while it's in another folder too, which others reach.
        let shared = sorted(&conn).await;
        let team = Collection::new(org.uuid.clone(), "2.aXY=|Y3Q=|bWFj".to_owned(), None);
        team.save(&conn).await.unwrap();
        CollectionCipher::save(&shared.uuid, &team.uuid, &conn).await.unwrap();
        assert_eq!(may_move_out(&shared, &ana_user.uuid, now, &conn).await, Err(REFUSED));
        // Nor once it's only in another folder.
        CollectionCipher::delete(&shared.uuid, &folder.uuid, &conn).await.unwrap();
        assert_eq!(may_move_out(&shared, &ana_user.uuid, now, &conn).await, Err(REFUSED));

        // Nor one that isn't a login now.
        let changed_kind = sorted(&conn).await;
        let id = changed_kind.uuid.clone();
        conn.run(move |c| {
            diesel::update(ciphers::table.filter(ciphers::uuid.eq(&id))).set(ciphers::atype.eq(3)).execute(c)
        })
        .await
        .unwrap();
        assert_eq!(may_move_out(&changed_kind, &ana_user.uuid, now, &conn).await, Err(REFUSED));

        // Nor from the trash.
        let mut trashed = sorted(&conn).await;
        trashed.deleted_at = Some(now);
        crate::db::models::save_deleted_at(&mut trashed, None, &conn).await.unwrap();
        assert_eq!(may_move_out(&trashed, &ana_user.uuid, now, &conn).await, Err(REFUSED));
    }

    /// An item sorted into her folder, marked, that she may move out now.
    async fn sorted_for(user: &User, org: &Organization, folder: &Collection, conn: &DbConn) -> Cipher {
        let item = made_by(user, Some(org), Some(folder), conn).await;
        let now = Utc::now().naive_utc();
        let at = markable(&item, &user.uuid, now, conn).await.unwrap();
        assert!(mark_for(&item, user, at).mark(conn).await.unwrap());
        assert_eq!(may_move_out(&item, &user.uuid, now, conn).await, Ok(()));
        item
    }

    #[rocket::async_test]
    async fn an_item_whose_password_is_hidden_or_that_cant_be_shared_or_deleted_stays_in_work() {
        let conn = DbPool::for_test().await;
        let org = policy_org(&conn).await;
        let ana_user = person("ana", &conn).await;
        let ana = join(&ana_user, &org, MembershipType::User, &conn).await;
        let folder = own_folder(&ana, "ana@example.test", &conn).await;
        let item = sorted_for(&ana_user, &org, &folder, &conn).await;
        let now = Utc::now().naive_utc();
        let can_edit = Grid::preset(false, false, false);
        for (grid, what) in [
            (Grid::preset(false, true, false), "can edit except passwords"),
            (
                Grid {
                    share: false,
                    ..can_edit
                },
                "no share",
            ),
            (
                Grid {
                    delete: false,
                    ..can_edit
                },
                "no delete",
            ),
        ] {
            keykeeper_folder_permissions::save_user(&ana_user.uuid, &folder.uuid, &grid, &conn).await.unwrap();
            assert_eq!(may_move_out(&item, &ana_user.uuid, now, &conn).await, Err(NOT_ALLOWED), "{what}");
        }
        keykeeper_folder_permissions::save_user(&ana_user.uuid, &folder.uuid, &can_edit, &conn).await.unwrap();
        assert_eq!(may_move_out(&item, &ana_user.uuid, now, &conn).await, Ok(()));
    }

    #[test]
    fn a_date_an_app_sends_only_ever_shortens_the_seven_days() {
        let made = Utc::now().naive_utc();
        assert_eq!(sorted_at(made, None), made);
        assert_eq!(sorted_at(made, Some(made + TimeDelta::days(3))), made, "a later one isn't taken");
        let first = made - TimeDelta::days(6);
        assert_eq!(sorted_at(made, Some(first)), first);
        let mark = |at| SortedItem {
            cipher_uuid: CipherId::from("item".to_owned()),
            user_uuid: UserId::from("ana".to_owned()),
            sorted_at: sorted_at(made, Some(at)),
            moved_at: None,
        };
        // Moved on its sixth day, it has one more; past its seventh, none.
        assert!(mark(first).within_window(made));
        assert!(!mark(first).within_window(made + TimeDelta::days(2)));
        assert!(!mark(made - TimeDelta::days(8)).within_window(made));
    }

    #[test]
    fn the_seven_days_go_on_through_the_route_for_a_login_moved_here() {
        within_a_minute(the_seven_days_go_on());
    }

    async fn the_seven_days_go_on() {
        let pool = DbPool::for_test_pool_of(2);
        let conn = pool.get().await.unwrap();
        let ana = person("ana", &conn).await;
        let first = Utc::now() - TimeDelta::days(6);
        let mark = async |item: &Cipher, at: Option<&str>| {
            let data = SortedData {
                ids: vec![item.uuid.clone()],
                sorted_at: at.map(str::to_owned),
            };
            mark_sorted(Json(data), signed_in(&ana, &conn).await, pool.get().await.unwrap()).await
        };
        let item = made_by(&ana, None, None, &conn).await;
        // One that isn't a date is refused, not ignored.
        assert!(mark(&item, Some("yesterday")).await.is_err());
        assert!(SortedItem::find(&item.uuid, &conn).await.is_none());
        mark(&item, Some(&first.to_rfc3339())).await.unwrap();
        let kept = SortedItem::find(&item.uuid, &conn).await.unwrap();
        assert!((kept.sorted_at - first.naive_utc()).num_seconds().abs() <= 1);
    }

    #[rocket::async_test]
    async fn only_logins_are_marked() {
        let conn = DbPool::for_test().await;
        let ana = person("ana", &conn).await;
        let now = Utc::now().naive_utc();
        let mut item = made_by(&ana, None, None, &conn).await;
        assert!(markable(&item, &ana.uuid, now, &conn).await.is_some());
        // A note, a card, an identity, an SSH key.
        for atype in [2, 3, 4, 5] {
            item.atype = atype;
            assert_eq!(markable(&item, &ana.uuid, now, &conn).await, None, "type {atype}");
        }
    }

    #[test]
    fn once_someone_else_adds_a_file_deletes_one_or_restores_it_the_item_stays_in_work() {
        within_a_minute(someone_else_changes_it());
    }

    async fn someone_else_changes_it() {
        // The routes' answers sign each file's address with the server's key.
        crate::auth::signing_key_for_tests();
        let pool = DbPool::for_test_pool_of(2);
        let conn = pool.get().await.unwrap();
        let org = policy_org(&conn).await;
        let owner = person("owner", &conn).await;
        let mut owns = join(&owner, &org, MembershipType::Owner, &conn).await;
        owns.access_all = true;
        owns.save(&conn).await.unwrap();
        let ana_user = person("ana", &conn).await;
        let ana = join(&ana_user, &org, MembershipType::User, &conn).await;
        let folder = own_folder(&ana, "ana@example.test", &conn).await;
        let now = Utc::now().naive_utc();
        let add_file = async |item: &Cipher, by: &User| {
            let data = serde_json::from_value(
                json!({ "key": "2.aXY=|Y3Q=|bWFj", "fileName": "2.aXY=|Y3Q=|bWFj", "fileSize": 4 }),
            );
            let answer = post_attachment_v2(
                item.uuid.clone(),
                Json(data.unwrap()),
                signed_in(by, &conn).await,
                pool.get().await.unwrap(),
                nt(),
            )
            .await
            .unwrap()
            .into_inner();
            AttachmentId(answer["attachmentId"].as_str().unwrap().to_owned())
        };
        let delete_file = async |item: &Cipher, file: AttachmentId, by: &User| {
            delete_attachment(item.uuid.clone(), file, signed_in(by, &conn).await, pool.get().await.unwrap(), nt())
                .await
                .unwrap();
        };

        // Her own file: it can't move with it, and it can once it's gone.
        let hers = sorted_for(&ana_user, &org, &folder, &conn).await;
        let file = add_file(&hers, &ana_user).await;
        assert_eq!(may_move_out(&hers, &ana_user.uuid, now, &conn).await, Err(HAS_FILES));
        delete_file(&hers, file, &ana_user).await;
        assert_eq!(may_move_out(&hers, &ana_user.uuid, now, &conn).await, Ok(()));

        // The owner's file, even after it's deleted.
        let filed = sorted_for(&ana_user, &org, &folder, &conn).await;
        let file = add_file(&filed, &owner).await;
        assert_eq!(may_move_out(&filed, &ana_user.uuid, now, &conn).await, Err(CHANGED));
        delete_file(&filed, file, &ana_user).await;
        assert_eq!(may_move_out(&filed, &ana_user.uuid, now, &conn).await, Err(CHANGED));

        // Her file, which the owner deleted.
        let cleared = sorted_for(&ana_user, &org, &folder, &conn).await;
        let file = add_file(&cleared, &ana_user).await;
        delete_file(&cleared, file, &owner).await;
        assert_eq!(may_move_out(&cleared, &ana_user.uuid, now, &conn).await, Err(CHANGED));

        // One the owner took back out of the trash.
        let kept = sorted_for(&ana_user, &org, &folder, &conn).await;
        delete_cipher_by_uuid(
            &kept.uuid,
            &signed_in(&ana_user, &conn).await,
            &conn,
            &CipherDeleteOptions::SoftSingle,
            &nt(),
        )
        .await
        .unwrap();
        restore_cipher_put(kept.uuid.clone(), signed_in(&owner, &conn).await, pool.get().await.unwrap(), nt())
            .await
            .unwrap();
        let kept = Cipher::find_by_uuid(&kept.uuid, &conn).await.unwrap();
        assert!(kept.deleted_at.is_none());
        assert_eq!(may_move_out(&kept, &ana_user.uuid, now, &conn).await, Err(CHANGED));
    }

    /// A login sorted into Ana's own folder, marked, with what the move needs.
    struct Sorted {
        ana: User,
        owner: User,
        org: Organization,
        folder: Collection,
        item: Cipher,
    }

    async fn sorted_in_work(conn: &DbConn) -> Sorted {
        let org = policy_org(conn).await;
        let owner = person("owner", conn).await;
        let mut owns = join(&owner, &org, MembershipType::Owner, conn).await;
        owns.access_all = true;
        owns.save(conn).await.unwrap();
        let ana = person("ana", conn).await;
        let member = join(&ana, &org, MembershipType::User, conn).await;
        let folder = own_folder(&member, "ana@example.test", conn).await;
        let item = sorted_for(&ana, &org, &folder, conn).await;
        Sorted {
            ana,
            owner,
            org,
            folder,
            item,
        }
    }

    /// The item's revision now, as an app that synced would have it.
    async fn revision(item: &Cipher, conn: &DbConn) -> NaiveDateTime {
        Cipher::find_by_uuid(&item.uuid, conn).await.unwrap().updated_at
    }

    #[rocket::async_test]
    async fn the_check_goes_by_the_revision_the_app_has() {
        let conn = DbPool::for_test().await;
        let s = sorted_in_work(&conn).await;
        let now = Utc::now().naive_utc();
        let at = revision(&s.item, &conn).await;
        assert_eq!(may_move(&s.item.uuid, &s.ana.uuid, now, Some(at), &conn).await, Ok(Some(s.org.uuid.clone())));
        let older = at - TimeDelta::seconds(1);
        assert_eq!(may_move(&s.item.uuid, &s.ana.uuid, now, Some(older), &conn).await, Err(OUT_OF_DATE));
        // A Personal login of hers, into Work.
        let own = made_by(&s.ana, None, None, &conn).await;
        let at = markable(&own, &s.ana.uuid, now, &conn).await.unwrap();
        assert!(mark_for(&own, &s.ana, at).mark(&conn).await.unwrap());
        let at = revision(&own, &conn).await;
        assert_eq!(may_move(&own.uuid, &s.ana.uuid, now, Some(at), &conn).await, Ok(None));
        assert_eq!(may_move(&own.uuid, &s.owner.uuid, now, Some(at), &conn).await, Err(REFUSED));
    }

    /// Between the app's question and the move, the owner takes share away
    /// (keeping delete), or edits the login: the move, which waits for that
    /// change, is refused, and the login stays where it was.
    async fn a_change_meanwhile_stops_the_move(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let s = sorted_in_work(&conn).await;
        let as_ana = signed_in(&s.ana, &conn).await;
        let no_share = Grid {
            share: false,
            ..Grid::preset(false, false, false)
        };
        let at = revision(&s.item, &conn).await;
        let other = pool.another_request().await;
        keykeeper_folder_permissions::save_user(&s.ana.uuid, &s.folder.uuid, &no_share, &other).await.unwrap();
        let committed = other.commit_after(ANOTHER_SAVE);
        let taken = take_out(&s.item.uuid, &as_ana, at, &conn).await;
        committed.await.unwrap();
        assert_eq!(taken.map_err(|e| e.message().to_owned()), Err(NOT_ALLOWED.to_owned()), "share taken away");
        let kept = Cipher::find_by_uuid(&s.item.uuid, &conn).await.unwrap();
        assert!(kept.deleted_at.is_none());
        assert!(SortedItem::find(&s.item.uuid, &conn).await.unwrap().moved_at.is_none());

        // Share back; the owner edits it meanwhile.
        keykeeper_folder_permissions::save_user(&s.ana.uuid, &s.folder.uuid, &Grid::preset(false, false, false), &conn)
            .await
            .unwrap();
        let at = revision(&s.item, &conn).await;
        let other = pool.another_request().await;
        let mut edited = Cipher::find_by_uuid(&s.item.uuid, &other).await.unwrap();
        let before = CipherVersion::of(&edited);
        edited.name = format!("{}-edited", edited.name);
        CipherVersion::save_item(&mut edited, History::Replaced(Box::new(before)), &s.owner.uuid, &other)
            .await
            .unwrap();
        let committed = other.commit_after(ANOTHER_SAVE);
        let taken = take_out(&s.item.uuid, &as_ana, at, &conn).await;
        committed.await.unwrap();
        assert_eq!(taken.map_err(|e| e.message().to_owned()), Err(OUT_OF_DATE.to_owned()), "edited meanwhile");
        assert!(Cipher::find_by_uuid(&s.item.uuid, &conn).await.unwrap().deleted_at.is_none());
    }

    crate::on_each_database!(a_change_meanwhile, 2, a_change_meanwhile_stops_the_move);

    /// Two moves of the same login at once: one goes, and the other is
    /// refused, so only one is logged.
    async fn two_moves_at_once_one_goes(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let s = sorted_in_work(&conn).await;
        let at = revision(&s.item, &conn).await;
        let (a, b) = (pool.get().await.unwrap(), pool.get().await.unwrap());
        let (headers_a, headers_b) = (signed_in(&s.ana, &a).await, signed_in(&s.ana, &b).await);
        let (first, second) =
            tokio::join!(take_out(&s.item.uuid, &headers_a, at, &a), take_out(&s.item.uuid, &headers_b, at, &b));
        let answers = [first, second].map(|a| a.map(drop).map_err(|e| e.message().to_owned()));
        assert!(answers.contains(&Ok(())), "{answers:?}");
        assert!(answers.contains(&Err(REFUSED.to_owned())), "a refusal, never a database error: {answers:?}");
        let gone = Cipher::find_by_uuid(&s.item.uuid, &conn).await.unwrap();
        assert!(gone.deleted_at.is_some());
        assert!(SortedItem::find(&s.item.uuid, &conn).await.unwrap().moved_at.is_some());
    }

    crate::on_each_database!(two_moves_at_once, 3, two_moves_at_once_one_goes);

    #[test]
    fn a_move_whose_answer_was_lost_can_be_asked_about() {
        within_a_minute(asked_after_a_move());
    }

    async fn asked_after_a_move() {
        let pool = DbPool::for_test_pool_of(2);
        let conn = pool.get().await.unwrap();
        let s = sorted_in_work(&conn).await;
        let at = revision(&s.item, &conn).await.and_utc().to_rfc3339();
        let data = |at: &str| {
            Some(Json(MoveData {
                revision_date: Some(at.to_owned()),
            }))
        };
        let ask = async |at: &str| {
            move_check(s.item.uuid.clone(), data(at), signed_in(&s.ana, &conn).await, pool.get().await.unwrap())
                .await
                .map(|answer| answer.into_inner()["moved"].clone())
                .map_err(|e| e.message().to_owned())
        };
        assert_eq!(ask(&at).await, Ok(json!(false)));
        move_to_personal(
            s.item.uuid.clone(),
            data(&at),
            signed_in(&s.ana, &conn).await,
            pool.get().await.unwrap(),
            nt(),
        )
        .await
        .unwrap();
        // Asked again, whatever revision the app had: it went.
        assert_eq!(ask(&at).await, Ok(json!(true)));
        assert_eq!(ask("2020-01-01T00:00:00Z").await, Ok(json!(true)));
        // Without a revision, nothing moves.
        let none = move_to_personal(
            s.item.uuid.clone(),
            None,
            signed_in(&s.ana, &conn).await,
            pool.get().await.unwrap(),
            nt(),
        )
        .await;
        assert_eq!(none.map(drop).map_err(|e| e.message().to_owned()), Err(NO_REVISION.to_owned()));
        // Taken out of the trash by Ana herself: no receipt now, and it
        // doesn't move a second time.
        let restore = async |by: &User| {
            let mut back = Cipher::find_by_uuid(&s.item.uuid, &conn).await.unwrap();
            back.deleted_at = None;
            crate::db::models::save_deleted_at(&mut back, Some(&by.uuid), &conn).await.unwrap();
            revision(&s.item, &conn).await.and_utc().to_rfc3339()
        };
        let at = restore(&s.ana).await;
        assert_eq!(ask(&at).await, Err(REFUSED.to_owned()));
        // By the owner: it's the organization's to keep.
        let mut trashed = Cipher::find_by_uuid(&s.item.uuid, &conn).await.unwrap();
        trashed.deleted_at = Some(Utc::now().naive_utc());
        crate::db::models::save_deleted_at(&mut trashed, None, &conn).await.unwrap();
        let at = restore(&s.owner).await;
        assert_eq!(ask(&at).await, Err(CHANGED.to_owned()));
    }

    /// A change by someone else and the note of it are one: when the note
    /// can't be saved (here, the database refuses it), neither is the
    /// restore, the new file, or the file's deletion.
    #[test]
    fn someone_elses_change_is_saved_only_with_its_note() {
        within_a_minute(saved_with_its_note());
    }

    async fn saved_with_its_note() {
        crate::auth::signing_key_for_tests();
        let pool = DbPool::for_test_pool_of(2);
        let conn = pool.get().await.unwrap();
        let s = sorted_in_work(&conn).await;
        // Ana's file, and the item in the trash, before notes can't be saved.
        let data =
            serde_json::from_value(json!({ "key": "2.aXY=|Y3Q=|bWFj", "fileName": "2.aXY=|Y3Q=|bWFj", "fileSize": 4 }));
        let answer = post_attachment_v2(
            s.item.uuid.clone(),
            Json(data.unwrap()),
            signed_in(&s.ana, &conn).await,
            pool.get().await.unwrap(),
            nt(),
        )
        .await
        .unwrap()
        .into_inner();
        let file = AttachmentId(answer["attachmentId"].as_str().unwrap().to_owned());
        let mut trashed = Cipher::find_by_uuid(&s.item.uuid, &conn).await.unwrap();
        trashed.deleted_at = Some(Utc::now().naive_utc());
        crate::db::models::save_deleted_at(&mut trashed, None, &conn).await.unwrap();
        conn.run(|c| {
            diesel::sql_query(
                "CREATE TRIGGER no_notes BEFORE UPDATE ON keykeeper_cipher_creators BEGIN SELECT RAISE(ABORT, 'refused'); END",
            )
            .execute(c)
        })
        .await
        .unwrap();

        assert!(
            restore_cipher_put(s.item.uuid.clone(), signed_in(&s.owner, &conn).await, pool.get().await.unwrap(), nt())
                .await
                .is_err()
        );
        assert!(Cipher::find_by_uuid(&s.item.uuid, &conn).await.unwrap().deleted_at.is_some(), "still in the trash");
        let data =
            serde_json::from_value(json!({ "key": "2.aXY=|Y3Q=|bWFj", "fileName": "2.aXY=|Y3Q=|bWFj", "fileSize": 4 }));
        assert!(
            post_attachment_v2(
                s.item.uuid.clone(),
                Json(data.unwrap()),
                signed_in(&s.owner, &conn).await,
                pool.get().await.unwrap(),
                nt()
            )
            .await
            .is_err()
        );
        assert!(
            delete_attachment(
                s.item.uuid.clone(),
                file.clone(),
                signed_in(&s.owner, &conn).await,
                pool.get().await.unwrap(),
                nt()
            )
            .await
            .is_err()
        );
        let files = Attachment::find_by_cipher(&s.item.uuid, &conn).await;
        assert_eq!(files.iter().map(|a| a.id.clone()).collect::<Vec<_>>(), vec![file], "only hers, still there");
        assert!(!CipherCreator::find(&s.item.uuid, &conn).await.unwrap().others_edited);
    }

    #[test]
    fn moving_out_is_its_own_event() {
        assert_eq!(EventType::KeykeeperCipherMovedToPersonal as i32, 1194);
    }
}
