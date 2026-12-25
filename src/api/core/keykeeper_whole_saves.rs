// Keykeeper: a key change and an import, each saved whole or not at all. A
// key change puts everything the account's key protects under a new one, and
// upstream saved it a part at a time, the new key last: refused partway, it
// left folders, Sends, and items that nothing could open, and recovery keys
// and legacy contacts' keys that no longer opened the account. An import
// refused partway left what came before the refused item. Every other save of
// an item is saved whole too (`save_items`): upstream saved its files' keys
// before it checked the rest, so a refused move into an organization left
// files that nothing could open.
//
// Everything that can refuse either one is checked first, by the endpoints
// (accounts.rs, ciphers.rs, organizations.rs) and the functions every save of
// an item uses (`prepare_cipher_from_data`, ciphers.rs). Then all of it is
// written here, in one transaction. See DESIGN.md, "Key changes and imports:
// everything or nothing".

use std::collections::HashSet;

use chrono::{NaiveDateTime, Utc};
use diesel::{prelude::*, result::Error::NotFound};

use crate::{
    api::{ApiResult, EmptyResult},
    db::{
        DbConn, DbConnInner,
        keykeeper_schema::{keykeeper_sso_auth, push_endpoints, two_step_setup_sessions},
        models::{
            Attachment, AttachmentId, Cipher, CipherId, CipherVersion, Collection, CollectionId, Device, DeviceId,
            EmergencyAccess, EmergencyAccessId, EmergencyAccessStatus, Folder, FolderId, History, Membership,
            MembershipId, OrganizationId, Send, SendId, SignedIn, User, UserId, UserSettings, check_signed_in,
            keykeeper_recovery_steps::{self, KeyChangeRecovery},
            lock_own_items,
        },
        schema::{
            archives, attachments, ciphers, ciphers_collections, collections, devices, emergency_access, favorites,
            folders, folders_ciphers, sends, users, users_organizations,
        },
        write_locked,
    },
    error::MapResult,
};

/// A key change found something else than it checked once it held its lock.
pub const CHANGED_MEANWHILE: &str =
    "Something in your account changed while its key was being changed, so nothing was saved. Sync and try again.";

/// A save of items found something else than it checked once it held its
/// lock: a file it names was deleted meanwhile.
pub const ITEM_CHANGED_MEANWHILE: &str =
    "An item changed while it was being saved, so nothing was saved. Sync and try again.";

/// An item ready to be saved in one transaction with others, checked and
/// changed as its save would (`prepare_cipher_from_data`), and what its save
/// writes with it.
pub struct PreparedItem {
    pub cipher: Cipher,
    pub history: History,
    /// Its attachments that get other names and keys.
    pub attachments: Vec<Attachment>,
    /// The folder it goes in, or none.
    pub folder: Option<FolderId>,
    /// None leaves it as it is.
    pub favorite: Option<bool>,
    pub archived: ArchiveChange,
    /// The shared folders an import puts a new item in.
    pub collections: Vec<CollectionId>,
}

/// What a save does to when the saver archived an item.
pub enum ArchiveChange {
    Archive(NaiveDateTime),
    Unarchive,
    /// The date can't be read: it's left as it is, as upstream does.
    Keep,
}

impl ArchiveChange {
    /// From the date the app sends with the item.
    pub fn of(date: Option<String>) -> Self {
        match date {
            Some(dt_str) => match NaiveDateTime::parse_from_str(&dt_str, "%+") {
                Ok(dt) => Self::Archive(dt),
                Err(err) => {
                    warn!("Error parsing ArchivedDate '{}': {err}", dt_str.escape_debug());
                    Self::Keep
                }
            },
            None => Self::Unarchive,
        }
    }
}

/// A write to exactly one row. Any other number means the row isn't as it was
/// checked, which undoes the transaction (`KeyChange::save`).
fn one_row(written: usize) -> QueryResult<()> {
    if written == 1 {
        Ok(())
    } else {
        Err(NotFound)
    }
}

impl PreparedItem {
    /// Writes the item, its history, and everything that goes with it, in the
    /// caller's transaction: what `update_cipher_from_data` saves, in its
    /// order. Revision dates of people's accounts are the caller's.
    fn write(mut self, by: &UserId, now: NaiveDateTime, conn: &mut DbConnInner) -> QueryResult<()> {
        self.cipher.updated_at = now;
        let id = self.cipher.uuid.clone();
        for attachment in &self.attachments {
            one_row(
                diesel::update(
                    attachments::table
                        .filter(attachments::id.eq(&attachment.id))
                        .filter(attachments::cipher_uuid.eq(&id)),
                )
                .set((attachments::akey.eq(&attachment.akey), attachments::file_name.eq(&attachment.file_name)))
                .execute(conn)?,
            )?;
        }
        CipherVersion::write_item(&self.cipher, self.history, by, conn)?;

        // Its folder (upstream's `Cipher::move_to_folder`).
        let in_folder: Option<FolderId> = folders_ciphers::table
            .inner_join(folders::table)
            .filter(folders::user_uuid.eq(by))
            .filter(folders_ciphers::cipher_uuid.eq(&id))
            .select(folders_ciphers::folder_uuid)
            .first(conn)
            .optional()?;
        if in_folder != self.folder {
            if let Some(old) = in_folder {
                diesel::delete(
                    folders_ciphers::table
                        .filter(folders_ciphers::cipher_uuid.eq(&id))
                        .filter(folders_ciphers::folder_uuid.eq(old)),
                )
                .execute(conn)?;
            }
            // One that's there already stays, as upstream's `FolderCipher::save`.
            if let Some(new) = &self.folder {
                crate::on_its_database!(
                    conn,
                    diesel::insert_into(folders_ciphers::table)
                        .values((folders_ciphers::cipher_uuid.eq(&id), folders_ciphers::folder_uuid.eq(new)))
                        .on_conflict((folders_ciphers::cipher_uuid, folders_ciphers::folder_uuid))
                        .do_nothing()
                        .execute(conn)
                )?;
            }
        }

        // Whether it's a favorite (`Favorite::set_favorite`).
        let own_favorite = favorites::table.filter(favorites::user_uuid.eq(by)).filter(favorites::cipher_uuid.eq(&id));
        if let Some(favorite) = self.favorite
            && favorite != (own_favorite.count().get_result::<i64>(conn)? > 0)
        {
            if favorite {
                diesel::insert_into(favorites::table)
                    .values((favorites::user_uuid.eq(by), favorites::cipher_uuid.eq(&id)))
                    .execute(conn)?;
            } else {
                diesel::delete(own_favorite).execute(conn)?;
            }
        }

        // When it was archived (`Archive::save` and `delete_by_cipher`).
        match self.archived {
            ArchiveChange::Archive(at) => {
                crate::on_its_database!(
                    conn,
                    diesel::insert_into(archives::table)
                        .values((
                            archives::user_uuid.eq(by),
                            archives::cipher_uuid.eq(&id),
                            archives::archived_at.eq(at),
                        ))
                        .on_conflict((archives::user_uuid, archives::cipher_uuid))
                        .do_update()
                        .set(archives::archived_at.eq(at))
                        .execute(conn)
                )?;
            }
            ArchiveChange::Unarchive => {
                diesel::delete(
                    archives::table.filter(archives::user_uuid.eq(by)).filter(archives::cipher_uuid.eq(&id)),
                )
                .execute(conn)?;
            }
            ArchiveChange::Keep => {}
        }

        // Its shared folders (`CollectionCipher::save`). An import can name
        // the same one twice for an item, and a move one it's in already,
        // which stays.
        let mut linked = HashSet::new();
        for collection in self.collections.iter().filter(|c| linked.insert(*c)) {
            crate::on_its_database!(
                conn,
                diesel::insert_into(ciphers_collections::table)
                    .values((
                        ciphers_collections::cipher_uuid.eq(&id),
                        ciphers_collections::collection_uuid.eq(collection),
                    ))
                    .on_conflict((ciphers_collections::cipher_uuid, ciphers_collections::collection_uuid))
                    .do_nothing()
                    .execute(conn)
            )?;
        }
        Ok(())
    }
}

/// Saves items whose every check has passed (`prepare_item`, ciphers.rs),
/// each with its files' names and keys, its history, who saved it, its
/// folder, favorite, and archived date, and its links to shared folders, in
/// one transaction, or nothing: one item (an edit, a new item, or a move into
/// an organization), or every item of a bulk move. `into` is each
/// organization they go into, for a new organization item or a move.
/// `signed_in` is the saver's session when an item ends up personal, under
/// their key: nothing is saved if it has ended since it signed in (401,
/// keykeeper_stale_saves). The caller moves revision dates and sends events
/// and notifications once it's saved. See DESIGN.md, "Saving an item:
/// everything or nothing".
pub async fn save_items(
    items: Vec<PreparedItem>,
    by: &UserId,
    signed_in: Option<&SignedIn>,
    into: Vec<OrganizationId>,
    now: NaiveDateTime,
    conn: &DbConn,
) -> EmptyResult {
    let by = by.clone();
    let signed_in = signed_in.cloned();
    let ids: Vec<CipherId> = items.iter().map(|item| item.cipher.uuid.clone()).collect();
    let saved = conn
        .run(move |conn| {
            write_locked(
                conn,
                |conn| lock_saves(&by, signed_in.as_ref(), into, ids, conn),
                |conn| {
                    for item in items {
                        item.write(&by, now, conn)?;
                    }
                    Ok(())
                },
            )
        })
        .await;
    if matches!(saved, Err(NotFound)) {
        err!(ITEM_CHANGED_MEANWHILE)
    }
    crate::db::models::answer(saved, "Error saving cipher")
}

/// The locks of `save_items` on PostgreSQL, in the order a key change and an
/// import take theirs: the saver's row first (`lock_importer`, which checks
/// their session for an item under their key, on SQLite too); then each
/// organization the items go into, with the lock its rows' foreign keys take
/// anyway (`FOR KEY SHARE`), so before the items rather than when one is
/// written; then the items' own rows, locked for update in the order of their
/// ids, as a key change locks them. A new item has no row yet. On SQLite the
/// transaction holds the write lock already.
fn lock_saves(
    by: &UserId,
    signed_in: Option<&SignedIn>,
    mut into: Vec<OrganizationId>,
    mut items: Vec<CipherId>,
    conn: &mut DbConnInner,
) -> QueryResult<()> {
    lock_importer(by, signed_in, conn)?;
    #[cfg(not(postgresql))]
    let _ = (&mut into, &mut items);
    match conn {
        #[cfg(postgresql)]
        DbConnInner::Postgresql(pg) => {
            use crate::db::schema::organizations;
            into.sort_by_key(ToString::to_string);
            into.dedup();
            items.sort_by_key(ToString::to_string);
            items.dedup();
            for org in &into {
                organizations::table
                    .filter(organizations::uuid.eq(org))
                    .select(organizations::uuid)
                    .for_key_share()
                    .first::<OrganizationId>(pg)?;
            }
            for chunk in items.chunks(500) {
                ciphers::table
                    .filter(ciphers::uuid.eq_any(chunk))
                    .select(ciphers::uuid)
                    .order(ciphers::uuid)
                    .for_update()
                    .load::<CipherId>(pg)?;
            }
            Ok(())
        }
        #[cfg(sqlite)]
        DbConnInner::Sqlite(_) => Ok(()),
    }
}

/// Everything an import makes.
#[derive(Default)]
pub struct Import {
    /// New folders of the importer's own.
    pub folders: Vec<Folder>,
    /// New shared folders.
    pub collections: Vec<Collection>,
    pub items: Vec<PreparedItem>,
    /// The importer's session, for a personal import, which is under their
    /// account's key: checked first (`check_signed_in`).
    pub signed_in: Option<SignedIn>,
}

impl Import {
    /// Saves all of it, or nothing. Everything it writes is new. What each
    /// row refers to (the importer, the organization, and folders already
    /// there) is held from being deleted by its foreign key, the importer's
    /// first (`lock_importer`), and one that's gone already fails the import.
    pub async fn save(self, by: &UserId, conn: &DbConn) -> EmptyResult {
        let by = by.clone();
        let signed_in = self.signed_in.clone();
        let saved = conn.run(move |conn| {
            write_locked(
                conn,
                |conn| lock_importer(&by, signed_in.as_ref(), conn),
                |conn| {
                    let now = Utc::now().naive_utc();
                    for mut folder in self.folders {
                        folder.updated_at = now;
                        diesel::insert_into(folders::table).values(&folder).execute(conn)?;
                    }
                    for collection in &self.collections {
                        diesel::insert_into(collections::table).values(collection).execute(conn)?;
                    }
                    for item in self.items {
                        item.write(&by, now, conn)?;
                    }
                    Ok(())
                },
            )
        });
        crate::db::models::answer(saved.await, "The import couldn't be saved, so nothing was imported. Try again.")
    }
}

/// An import's first lock on PostgreSQL, and every other save of items'
/// (`lock_saves`): the importer's or saver's row, with the lock that the rows
/// naming them take for their foreign key anyway (`FOR KEY SHARE`), before
/// the organization's, which its new rows take the same way. Adding an event
/// destination (`EventDestination::insert_capped`) locks the person and then
/// the organization, so taking them the other way round could deadlock with
/// it. On SQLite the transaction holds the write lock already. A save under
/// the saver's own key (a personal import or item) takes the stronger `FOR
/// SHARE` instead, and checks their session (`check_signed_in`).
fn lock_importer(by: &UserId, signed_in: Option<&SignedIn>, conn: &mut DbConnInner) -> QueryResult<()> {
    if let Some(signed_in) = signed_in {
        return check_signed_in(signed_in, conn);
    }
    #[cfg(not(postgresql))]
    let _ = by;
    match conn {
        #[cfg(postgresql)]
        DbConnInner::Postgresql(pg) => {
            users::table.filter(users::uuid.eq(by)).select(users::uuid).for_key_share().first::<UserId>(pg).map(drop)
        }
        #[cfg(sqlite)]
        DbConnInner::Sqlite(_) => Ok(()),
    }
}

/// Whose apps an import into an organization tells to sync: the importer,
/// members with access to all of it (through a group too), and members of
/// the shared folders it names. Read before the import is saved, so nothing
/// after it is saved can fail it.
pub async fn told_of_import(
    by: &UserId,
    org: &OrganizationId,
    collections: &[CollectionId],
    conn: &DbConn,
) -> HashSet<UserId> {
    let mut members = Vec::new();
    for collection in collections {
        members.extend(Membership::find_by_collection_and_org(collection, org, conn).await);
    }
    // An item in none of its shared folders yet, as each was when it was saved
    // by itself: only members with access to all of it reach it.
    let no_item = Cipher::new(0, String::new()).uuid;
    members.extend(Membership::find_by_cipher_and_org(&no_item, org, conn).await);
    if crate::CONFIG.org_groups_enabled() {
        members.extend(Membership::find_by_cipher_and_org_with_group(&no_item, org, conn).await);
    }
    members.into_iter().map(|member| member.user_uuid).chain([by.clone()]).collect()
}

/// What a key change's checks rely on about the account itself.
#[derive(PartialEq, Eq)]
struct Account {
    email: String,
    password_hash: Vec<u8>,
    salt: Vec<u8>,
    password_iterations: i32,
    akey: String,
    private_key: Option<String>,
    public_key: Option<String>,
    kem: (Option<String>, Option<String>),
    security_stamp: String,
    kdf: (i32, i32, Option<i32>, Option<i32>),
}

impl Account {
    fn of(user: &User) -> Self {
        Self {
            email: user.email.clone(),
            password_hash: user.password_hash.clone(),
            salt: user.salt.clone(),
            password_iterations: user.password_iterations,
            akey: user.akey.clone(),
            private_key: user.private_key.clone(),
            public_key: user.public_key.clone(),
            kem: (user.keykeeper_kem_public_key.clone(), user.keykeeper_kem_private_key.clone()),
            security_stamp: user.security_stamp.clone(),
            kdf: (user.client_kdf_type, user.client_kdf_iter, user.client_kdf_memory, user.client_kdf_parallelism),
        }
    }
}

/// The attachments of someone's own items, each with its item. A key change
/// reads them with its checks and again under its lock, both times here, so
/// the two can differ only when something changed.
pub async fn own_attachments(user: &UserId, conn: &DbConn) -> ApiResult<HashSet<(AttachmentId, CipherId)>> {
    let user = user.clone();
    conn.run(move |conn| read_own_attachments(&user, conn)).await.map_res("Error reading the account's attachments")
}

fn read_own_attachments(user: &UserId, conn: &mut DbConnInner) -> QueryResult<HashSet<(AttachmentId, CipherId)>> {
    Ok(attachments::table
        .inner_join(ciphers::table)
        .filter(ciphers::user_uuid.eq(user).and(ciphers::organization_uuid.is_null()))
        .select((attachments::id, attachments::cipher_uuid))
        .load::<(AttachmentId, CipherId)>(conn)?
        .into_iter()
        .collect())
}

/// Everything else a key change's checks rely on that could change before it
/// holds its lock: which of each the account has, and its items' revision
/// dates.
#[derive(Default, PartialEq, Eq)]
struct Holdings {
    items: HashSet<(CipherId, NaiveDateTime)>,
    attachments: HashSet<(AttachmentId, CipherId)>,
    folders: HashSet<FolderId>,
    sends: HashSet<SendId>,
    emergency_access: HashSet<EmergencyAccessId>,
    recovery: HashSet<MembershipId>,
}

impl Holdings {
    /// As they are in the database now: the same rows the checks read.
    fn read(user: &UserId, conn: &mut DbConnInner) -> QueryResult<Self> {
        Ok(Self {
            items: ciphers::table
                .filter(ciphers::user_uuid.eq(user).and(ciphers::organization_uuid.is_null()))
                .select((ciphers::uuid, ciphers::updated_at))
                .load::<(CipherId, NaiveDateTime)>(conn)?
                .into_iter()
                .collect(),
            attachments: read_own_attachments(user, conn)?,
            folders: folders::table
                .filter(folders::user_uuid.eq(user))
                .select(folders::uuid)
                .load::<FolderId>(conn)?
                .into_iter()
                .collect(),
            sends: sends::table
                .filter(sends::user_uuid.eq(user))
                .select(sends::uuid)
                .load::<SendId>(conn)?
                .into_iter()
                .collect(),
            emergency_access: emergency_access::table
                .filter(emergency_access::grantor_uuid.eq(user))
                .filter(emergency_access::status.ge(EmergencyAccessStatus::Confirmed as i32))
                .select(emergency_access::uuid)
                .load::<EmergencyAccessId>(conn)?
                .into_iter()
                .collect(),
            recovery: users_organizations::table
                .filter(users_organizations::user_uuid.eq(user))
                .filter(users_organizations::reset_password_key.is_not_null())
                .select(users_organizations::uuid)
                .load::<MembershipId>(conn)?
                .into_iter()
                .collect(),
        })
    }
}

/// A key change: everything the account's key protects, under the new key,
/// once every check has passed.
pub struct KeyChange {
    account: Account,
    user: User,
    attachments: HashSet<(AttachmentId, CipherId)>,
    /// All of the account's, each with its new name or key.
    pub folders: Vec<Folder>,
    pub emergency_access: Vec<EmergencyAccess>,
    pub memberships: Vec<Membership>,
    pub sends: Vec<Send>,
    /// All of its own items, encrypted with the new key.
    pub items: Vec<PreparedItem>,
    /// The new recovery code and signing key, for getting back in.
    pub recovery: KeyChangeRecovery,
}

impl KeyChange {
    /// Of `user`, as the checks read it, with its own items' attachments as
    /// they were then (`own_attachments`). The caller sets everything the key
    /// change saves.
    pub fn of(user: User, attachments: HashSet<(AttachmentId, CipherId)>) -> Self {
        Self {
            account: Account::of(&user),
            user,
            attachments,
            folders: Vec::new(),
            emergency_access: Vec::new(),
            memberships: Vec::new(),
            sends: Vec::new(),
            items: Vec::new(),
            recovery: KeyChangeRecovery::default(),
        }
    }

    /// Saves all of it, or nothing, and gives back the account as it's saved.
    /// The new password hash is worked out before the transaction, which
    /// holds its locks for as short a time as it can. Its web vault tabs'
    /// reload keys are forgotten once it's saved, and not if it isn't; the
    /// caller signs its other devices out. `new_kem_private_key` is the
    /// account's hybrid private key under the new key, when it has a hybrid
    /// pair (accounts.rs, `rotated_kem_private_key`), saved with the rest.
    pub async fn save(
        mut self,
        password_hash: &str,
        new_key: String,
        new_private_key: String,
        new_kem_private_key: Option<String>,
        conn: &DbConn,
    ) -> ApiResult<User> {
        // As `User::save` checks.
        if !crate::util::is_valid_email(&self.user.email) {
            err!(format!("User email {} is not a valid email address", self.user.email.escape_debug()))
        }
        self.user.private_key = Some(new_private_key);
        if new_kem_private_key.is_some() {
            self.user.keykeeper_kem_private_key = new_kem_private_key;
        }
        // Its security stamp changes in the transaction, with its sessions.
        self.user.set_password(password_hash, Some(new_key), false, None, conn).await?;
        self.user.security_stamp = crate::util::get_uuid();

        let id = self.user.uuid.clone();
        let saved = conn
            .run(move |conn| {
                write_locked(
                    conn,
                    |conn| {
                        // The requests to get back in first, as every
                        // transaction that takes both locks them.
                        keykeeper_recovery_steps::lock_open_requests(&id, conn)?;
                        lock_account(&id, conn)
                    },
                    |conn| {
                        self.check_again(conn)?;
                        self.write(conn)
                    },
                )
            })
            .await;
        if matches!(saved, Err(NotFound)) {
            err!(CHANGED_MEANWHILE)
        }
        if let Err(diesel::result::Error::QueryBuilderError(e)) = &saved
            && e.is::<crate::db::models::keykeeper_recovery_helpers::Refused>()
        {
            err!(e.to_string())
        }
        let user = saved.map_res("The new key couldn't be saved, so nothing was changed. Try again.")?;
        super::forget_reload_keys(&user.uuid);
        Ok(user)
    }

    /// Refuses the change (`NotFound`) when anything its checks relied on has
    /// changed since: another key change or a new master password, an item
    /// edited, added, deleted, or moved, or anything else that's under the
    /// account's key added or gone.
    fn check_again(&self, conn: &mut DbConnInner) -> QueryResult<()> {
        let user = users::table.filter(users::uuid.eq(&self.user.uuid)).first::<User>(conn)?;
        let checked = Holdings {
            items: self.items.iter().map(|i| (i.cipher.uuid.clone(), i.cipher.updated_at)).collect(),
            attachments: self.attachments.clone(),
            folders: self.folders.iter().map(|f| f.uuid.clone()).collect(),
            sends: self.sends.iter().map(|s| s.uuid.clone()).collect(),
            emergency_access: self.emergency_access.iter().map(|e| e.uuid.clone()).collect(),
            recovery: self.memberships.iter().map(|m| m.uuid.clone()).collect(),
        };
        if Account::of(&user) == self.account && Holdings::read(&self.user.uuid, conn)? == checked {
            Ok(())
        } else {
            Err(NotFound)
        }
    }

    /// Writes all of it. Only what a key change changes, so anything else
    /// about these rows stays as it is now, not as it was when they were
    /// checked: how often a Send was opened. Each of its own items' rows is
    /// held by the lock, and written whole. A legacy contact gets the new key
    /// and goes back to confirmed in the same write: a request or an approval
    /// never outlives a key change, and the new key is never stored for a
    /// contact who could take over without a wait (DESIGN.md, "Legacy
    /// contacts").
    fn write(self, conn: &mut DbConnInner) -> QueryResult<User> {
        let mut user = self.user;
        let now = Utc::now().naive_utc();
        for folder in &self.folders {
            one_row(
                diesel::update(
                    folders::table.filter(folders::uuid.eq(&folder.uuid)).filter(folders::user_uuid.eq(&user.uuid)),
                )
                .set((folders::name.eq(&folder.name), folders::updated_at.eq(now)))
                .execute(conn)?,
            )?;
        }
        for contact in &self.emergency_access {
            one_row(
                diesel::update(
                    emergency_access::table
                        .filter(emergency_access::uuid.eq(&contact.uuid))
                        .filter(emergency_access::grantor_uuid.eq(&user.uuid))
                        .filter(emergency_access::status.ge(EmergencyAccessStatus::Confirmed as i32)),
                )
                .set((
                    emergency_access::key_encrypted.eq(&contact.key_encrypted),
                    emergency_access::status.eq(EmergencyAccessStatus::Confirmed as i32),
                    emergency_access::recovery_initiated_at.eq(None::<NaiveDateTime>),
                    emergency_access::last_notification_at.eq(None::<NaiveDateTime>),
                    emergency_access::updated_at.eq(now),
                ))
                .execute(conn)?,
            )?;
        }
        for membership in &self.memberships {
            // Still enrolled: one that just withdrew isn't enrolled again.
            one_row(
                diesel::update(
                    users_organizations::table
                        .filter(users_organizations::uuid.eq(&membership.uuid))
                        .filter(users_organizations::user_uuid.eq(&user.uuid))
                        .filter(users_organizations::reset_password_key.is_not_null()),
                )
                .set(users_organizations::reset_password_key.eq(&membership.reset_password_key))
                .execute(conn)?,
            )?;
        }
        for send in &self.sends {
            one_row(
                diesel::update(sends::table.filter(sends::uuid.eq(&send.uuid)).filter(sends::user_uuid.eq(&user.uuid)))
                    .set((sends::akey.eq(&send.akey), sends::revision_date.eq(now)))
                    .execute(conn)?,
            )?;
        }
        for item in self.items {
            item.write(&user.uuid, now, conn)?;
        }

        user.updated_at = now;
        // The stored key ID was the old key's, which the new one doesn't
        // have: forgotten, so its apps can record the new key's
        // (`post_user_key`).
        user.key_id = None;
        one_row(
            diesel::update(users::table.filter(users::uuid.eq(&user.uuid)))
                .set((
                    users::private_key.eq(&user.private_key),
                    users::keykeeper_kem_private_key.eq(&user.keykeeper_kem_private_key),
                    users::akey.eq(&user.akey),
                    users::password_hash.eq(&user.password_hash),
                    users::security_stamp.eq(&user.security_stamp),
                    users::key_id.eq(&user.key_id),
                    users::updated_at.eq(now),
                ))
                .execute(conn)?,
        )?;
        end_sessions(&user.uuid, conn)?;
        // Getting back in, in this transaction: every request canceled, and
        // the new recovery code and signing key in place of the old ones
        // (DESIGN.md, "At a key change"; keykeeper_recovery_steps).
        keykeeper_recovery_steps::at_key_change(&user.uuid, self.recovery, now, conn)?;

        // What nothing can open with the new key: the synced settings, which
        // the next app to save them writes anew (keykeeper_user_settings),
        // and the past versions of its own items (keykeeper_cipher_versions).
        // Organizations' items keep theirs.
        UserSettings::forget(&user.uuid, conn)?;
        CipherVersion::forget_own(&user.uuid, conn)?;
        Ok(user)
    }
}

/// Ends the account's sessions in the transaction that saves its new security
/// stamp (this key change's, or `User::save_from`'s): another refresh token
/// for each device, with its remembered two-step login forgotten, its phones'
/// push addresses gone, any two-step login setup ended, and any way to link
/// single sign-on it had going (a linking session, a ticket, a sign-in started
/// to link). The web vault tabs' reload keys, which are only in memory, go
/// once it's saved. When they ended is kept, so no device signed out by it
/// approves a new device's sign-in until it signs in again
/// (keykeeper_new_device, `can_approve`).
pub(crate) fn end_sessions(user: &UserId, conn: &mut DbConnInner) -> QueryResult<()> {
    crate::db::models::SessionsEnded::record(user, Utc::now().naive_utc(), conn)?;
    diesel::delete(push_endpoints::table.filter(push_endpoints::user_uuid.eq(user))).execute(conn)?;
    let own_devices: Vec<DeviceId> =
        devices::table.filter(devices::user_uuid.eq(user)).select(devices::uuid).order(devices::uuid).load(conn)?;
    for device in own_devices {
        diesel::update(devices::table.filter(devices::uuid.eq(device)).filter(devices::user_uuid.eq(user)))
            .set((
                devices::refresh_token.eq(Device::generate_refresh_token()),
                devices::twofactor_remember.eq(None::<String>),
            ))
            .execute(conn)?;
    }
    diesel::delete(two_step_setup_sessions::table.filter(two_step_setup_sessions::user_uuid.eq(user))).execute(conn)?;
    // A sign-in started to link single sign-on ends too; its linking session
    // and ticket go with `end_ways_in`.
    diesel::delete(keykeeper_sso_auth::table.filter(keykeeper_sso_auth::link_user_uuid.eq(user))).execute(conn)?;
    // The "This wasn't me" links of sign-ins and resets from before end too:
    // the sessions they name are over. So do the devices' sessions, which
    // their access tokens name, and what would let a device in without
    // signing in again.
    crate::db::models::keykeeper_recovery_sign_ins::end_not_me_links(user, conn)?;
    // And no recovery from before is answered with "This wasn't me" from a
    // signed-in device: its device was signed out now too.
    crate::db::models::keykeeper_recovery_sign_ins::close_not_me_answers(user, conn)?;
    crate::db::models::keykeeper_recovery_sign_ins::end_device_sessions(user, conn)?;
    crate::db::models::keykeeper_recovery_sign_ins::end_ways_in(user, conn)
}

/// A key change's locks on PostgreSQL: the account's row, so a second key
/// change waits and then finds another key, and then its own items' rows
/// (`lock_own_items`), always in that order.
///
/// The account's row is locked `FOR NO KEY UPDATE`, not `FOR UPDATE`. A save
/// of an item locks the item, and then a row that names its saver locks the
/// saver's row for its foreign key (`FOR KEY SHARE`), the other way round.
/// That waits for `FOR UPDATE`, while the key change waits for the item: a
/// deadlock. It doesn't wait for `FOR NO KEY UPDATE`, which still makes
/// another key change, and any other change to the account, wait. On SQLite
/// the transaction holds the write lock already.
fn lock_account(user: &UserId, conn: &mut DbConnInner) -> QueryResult<()> {
    match conn {
        #[cfg(postgresql)]
        DbConnInner::Postgresql(pg) => {
            users::table
                .filter(users::uuid.eq(user))
                .select(users::uuid)
                .for_no_key_update()
                .first::<UserId>(pg)
                .map(drop)?;
        }
        #[cfg(sqlite)]
        DbConnInner::Sqlite(_) => {}
    }
    lock_own_items(user, conn)
}

/// Key changes and imports through their endpoints, on a real database. What
/// each should leave alone is compared as every row of the database, whole.
/// What was there before a key change or an import is marked "old:" (or has
/// no mark), and what one saves with a mark of its own.
#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration};

    use chrono::TimeDelta;
    use diesel::connection::SimpleConnection;
    use rocket::{form::Form, serde::json::Json};
    use serde_json::{Value, json};

    use super::{
        super::{
            accounts::{KeyData, post_rotatekey},
            ciphers::{ImportData as PersonalImport, post_ciphers_import, update_cipher_from_data},
            organizations::{ImportData as OrgImport, OrgIdData, post_org_import},
        },
        *,
    };
    use crate::{
        api::{Notify, UpdateType},
        auth::{ClientIp, Headers, OrgMemberHeaders},
        db::{
            DbPool,
            models::{
                Archive, CollectionCipher, Credentials, EmergencyAccessType, Favorite, FolderCipher, ItemSave,
                KEY_CHANGE_ALLOWANCE, MAX_ITEM_BYTES, MembershipStatus, MembershipType, OrgPolicy, OrgPolicyType,
                Organization, PushEndpoint, SendType, TwoStepSetupSession, encrypted_size,
                keykeeper_folder_permissions::{self, Grid},
            },
        },
        util::format_date,
    };

    const POLICY: &str = "Due to an Enterprise Policy, you are restricted from saving items to your personal vault.";
    const STALE: &str = "The client copy of this cipher is out of date. Resync the client and try again.";
    const NOT_SAVED: &str = "The new key couldn't be saved, so nothing was changed. Try again.";
    const NOT_IMPORTED: &str = "The import couldn't be saved, so nothing was imported. Try again.";
    /// How long another request takes to commit: far longer than anything
    /// here takes to reach its lock, and far less than SQLite's busy timeout.
    const ANOTHER_SAVE: Duration = Duration::from_millis(300);

    // Ordinary saves of items: an edit, a new item, and moves into an
    // organization, one or several (`save_items`), in tests/item_saves.rs.
    mod item_saves;

    // An item's files, never lost or left half made, and links to another
    // organization's shared folders, in tests/attachment_uploads.rs.
    mod attachment_uploads;

    type Rows = std::collections::BTreeMap<String, Vec<String>>;

    /// The rows of each table that aren't the same in both.
    fn changed(before: &Rows, after: &Rows) -> Vec<String> {
        before.keys().filter(|table| before[*table] != after[*table]).cloned().collect()
    }

    fn same(before: &Rows, after: &Rows, what: &str) {
        assert_eq!(changed(before, after), Vec::<String>::new(), "{what}: these tables changed");
    }

    fn nt() -> Notify<'static> {
        (&*crate::api::WS_USERS).into()
    }

    fn device(user: &User) -> Device {
        Device::new(DeviceId::from("laptop".to_owned()), user.uuid.clone(), "test".to_owned(), 9)
    }

    fn ip() -> ClientIp {
        ClientIp {
            ip: "127.0.0.1".parse().unwrap(),
        }
    }

    async fn headers(user: &User, conn: &DbConn) -> Headers {
        Headers {
            host: "https://127.0.0.1".to_owned(),
            device: device(user),
            user: User::find_by_uuid(&user.uuid, conn).await.unwrap(),
            ip: ip(),
        }
    }

    fn answer(result: EmptyResult) -> Result<(), String> {
        result.map_err(|e| e.message().to_owned())
    }

    async fn person(name: &str, conn: &DbConn) -> User {
        let mut user = User::new(&format!("{name}@example.test"), None);
        // Fewer of the server's own rounds than its default, to keep these quick.
        user.password_iterations = 1_000;
        user.set_password("old-hash", Some("old:user-key".to_owned()), false, None, conn).await.unwrap();
        user.private_key = Some("old:private-key".to_owned());
        user.public_key = Some("public-key".to_owned());
        user.create(conn).await.unwrap();
        user
    }

    async fn organization(name: &str, conn: &DbConn) -> Organization {
        let mut org = Organization::new(name.to_owned(), "billing@example.test", None, None);
        // Its quantum-safe key, which recovery keys are wrapped to (keykeeper_hybrid).
        org.keykeeper_kem_public_key = Some(crate::keykeeper_hybrid::stand_in::public_key(name));
        org.save(conn).await.unwrap();
        org
    }

    async fn join(user: &User, org: &Organization, atype: MembershipType, conn: &DbConn) -> Membership {
        let mut member = Membership::new(user.uuid.clone(), org.uuid.clone(), None);
        member.status = MembershipStatus::Confirmed as i32;
        member.access_all = atype != MembershipType::User;
        member.atype = atype as i32;
        member.save(conn).await.unwrap();
        member
    }

    async fn folder(user: &User, name: &str, conn: &DbConn) -> Folder {
        let mut folder = Folder::new(user.uuid.clone(), name.to_owned());
        folder.save(conn).await.unwrap();
        folder
    }

    async fn send(user: &User, conn: &DbConn) -> Send {
        let in_a_week = Utc::now().naive_utc() + TimeDelta::days(7);
        let mut send =
            Send::new(SendType::Text as i32, "send".to_owned(), "{}".to_owned(), "old:send".to_owned(), in_a_week);
        send.user_uuid = Some(user.uuid.clone());
        send.save(conn).await.unwrap();
        send
    }

    async fn contact(grantor: &User, grantee: &User, status: EmergencyAccessStatus, conn: &DbConn) -> EmergencyAccess {
        let takeover = EmergencyAccessType::Takeover as i32;
        let mut contact = EmergencyAccess::new(grantor.uuid.clone(), grantee.email.clone(), status as i32, takeover, 7);
        contact.grantee_uuid = Some(grantee.uuid.clone());
        contact.key_encrypted = Some("old:legacy".to_owned());
        contact.save(conn).await.unwrap();
        contact
    }

    /// An item someone saved as an app saves one: their own, or an
    /// organization's.
    async fn item(atype: i32, name: &str, by: &User, org: Option<&Organization>, conn: &DbConn) -> Cipher {
        let mut item = Cipher::new(atype, format!("old:{name}"));
        item.user_uuid = org.is_none().then(|| by.uuid.clone());
        item.organization_uuid = org.map(|o| o.uuid.clone());
        item.data = json!({"field": format!("old:{name}")}).to_string();
        CipherVersion::save_item(&mut item, History::Saved, &by.uuid, conn).await.unwrap();
        item
    }

    /// An edit of it, which keeps a past version.
    async fn edit(item: &mut Cipher, notes: &str, by: &User, conn: &DbConn) {
        let history = History::of(&ItemSave::Edit, item, false);
        item.notes = Some(notes.to_owned());
        CipherVersion::save_item(item, history, &by.uuid, conn).await.unwrap();
    }

    async fn file(item: &Cipher, id: &str, conn: &DbConn) -> Attachment {
        let attachment = Attachment::new(
            AttachmentId(id.to_owned()),
            item.uuid.clone(),
            format!("old:{id}"),
            10,
            Some(format!("old:{id}-key")),
        );
        attachment.save(conn).await.unwrap();
        attachment
    }

    /// Mia, with everything an account's key protects, and other people's
    /// things beside it.
    struct Mia {
        who: String,
        user: User,
        acme: Organization,
        /// Enrolled in acme's account recovery, and not in beta's.
        in_acme: Membership,
        in_beta: Membership,
        bills: Folder,
        travel: Folder,
        legacy: EmergencyAccess,
        /// Not confirmed yet, so not part of a key change.
        waiting: EmergencyAccess,
        send: Send,
        /// In Bills, a favorite, with two files and a past version.
        bank: Cipher,
        /// Archived.
        note: Cipher,
        card: Cipher,
        /// Acme's, with a past version of its own.
        shared: Cipher,
        /// Someone else's.
        others_folder: Folder,
        others_send: Send,
        others_item: Cipher,
        others_contact: EmergencyAccess,
    }

    /// Mia, and what's around her. `who` keeps hers apart from another Mia's
    /// in the same database.
    async fn mia(who: &str, conn: &DbConn) -> Mia {
        let user = person(&format!("mia-{who}"), conn).await;
        let mut kin = person(&format!("kin-{who}"), conn).await;
        // Keykeeper: her legacy contact has a quantum-safe key, which hers is
        // wrapped to (DESIGN.md, "Legacy contacts", "On the hybrid wrap").
        let read = Credentials::of(&kin);
        kin.keykeeper_kem_public_key = Some(crate::keykeeper_hybrid::stand_in::public_key(&format!("kin-{who}")));
        kin.save_from(&read, conn).await.unwrap();
        let zoe = person(&format!("zoe-{who}"), conn).await;
        let acme = organization("Acme", conn).await;
        let beta = organization("Beta", conn).await;
        let mut in_acme = join(&user, &acme, MembershipType::User, conn).await;
        in_acme.reset_password_key = Some("old:recovery".to_owned());
        in_acme.save_signed_in(&SignedIn::of(&user), conn).await.unwrap();
        let in_beta = join(&user, &beta, MembershipType::User, conn).await;
        let mut zoe_in_beta = join(&zoe, &beta, MembershipType::User, conn).await;
        zoe_in_beta.reset_password_key = Some("old:others-recovery".to_owned());
        zoe_in_beta.save_signed_in(&SignedIn::of(&zoe), conn).await.unwrap();

        let bills = folder(&user, "old:bills", conn).await;
        let travel = folder(&user, "old:travel", conn).await;
        let legacy = contact(&user, &kin, EmergencyAccessStatus::Confirmed, conn).await;
        let waiting = contact(&user, &zoe, EmergencyAccessStatus::Accepted, conn).await;
        let others_contact = contact(&zoe, &kin, EmergencyAccessStatus::Confirmed, conn).await;
        let send_of_mia = send(&user, conn).await;

        let mut bank = item(1, "bank", &user, None, conn).await;
        edit(&mut bank, "old:bank-edited", &user, conn).await;
        FolderCipher::new(bills.uuid.clone(), bank.uuid.clone()).save(conn).await.unwrap();
        Favorite::set_favorite(true, &bank.uuid, &user.uuid, conn).await.unwrap();
        file(&bank, &format!("{who}-statement"), conn).await;
        file(&bank, &format!("{who}-photo"), conn).await;
        let note = item(2, "note", &user, None, conn).await;
        Archive::save(&user.uuid, &note.uuid, Utc::now().naive_utc(), conn).await.unwrap();
        let card = item(3, "card", &user, None, conn).await;
        let mut shared = item(1, "shared", &user, Some(&acme), conn).await;
        edit(&mut shared, "old:shared-edited", &user, conn).await;
        file(&shared, &format!("{who}-shared"), conn).await;

        UserSettings::save(&user.uuid, None, "old:settings", conn).await.unwrap();
        let mut laptop = device(&user);
        laptop.refresh_token = "old:refresh-token".to_owned();
        laptop.twofactor_remember = Some("old:remembered".to_owned());
        laptop.save(false, conn).await.unwrap();
        let endpoint = PushEndpoint {
            user_uuid: user.uuid.clone(),
            device_uuid: laptop.uuid,
            endpoint: "https://push.example.test/old".to_owned(),
            public_key: "key".to_owned(),
            auth: "auth".to_owned(),
            created_at: Utc::now().naive_utc(),
        };
        endpoint.save(conn).await.unwrap();
        TwoStepSetupSession::generate(user.uuid.clone(), 9).1.insert(conn).await.unwrap();

        let others_folder = folder(&zoe, "old:others-folder", conn).await;
        let others_send = send(&zoe, conn).await;
        let others_item = item(2, "others-item", &zoe, None, conn).await;
        Mia {
            who: who.to_owned(),
            user,
            acme,
            in_acme,
            in_beta,
            bills,
            travel,
            legacy,
            waiting,
            send: send_of_mia,
            bank,
            note,
            card,
            shared,
            others_folder,
            others_send,
            others_item,
            others_contact,
        }
    }

    impl Mia {
        /// Her user key wrapped to Kin, her legacy contact, as a key change
        /// marked `mark` sends it: a wrap can't carry "new:", so its bytes
        /// come from the mark instead.
        pub(super) fn legacy_key(&self, mark: &str) -> String {
            use crate::keykeeper_hybrid::{Purpose, stand_in};
            let kin = stand_in::public_key(&format!("kin-{}", self.who));
            stand_in::wrap_marked(&kin, Purpose::LegacyContact, &format!("{mark}:legacy"))
        }

        /// Her recovery key in Acme as a key change marked `mark` sends it: a
        /// purpose 2 stand-in to Acme's quantum-safe key (keykeeper_hybrid).
        fn recovery(&self, mark: &str) -> String {
            crate::keykeeper_hybrid::stand_in::recovery_wrap_marked(
                self.acme.keykeeper_kem_public_key.as_deref().expect("Acme's quantum-safe key"),
                &format!("{mark}:recovery"),
            )
        }

        /// Turns on "Remove individual vault" in Acme.
        async fn without_a_personal_vault(&self, conn: &DbConn) {
            OrgPolicy::new(self.acme.uuid.clone(), OrgPolicyType::PersonalOwnership, true, "{}".to_owned())
                .save(conn)
                .await
                .unwrap();
        }

        /// The key change her web vault sends, with what it saves marked
        /// `mark`. It moves the bank login to another folder and takes it out
        /// of her favorites, makes the note one and takes it out of the
        /// archive, and archives the card, so every write there is happens.
        fn key_change(&self, mark: &str) -> Value {
            let new = |what: &str| format!("{mark}:{what}");
            let item = |item: &Cipher, part: &str, more: Value| {
                let mut data = json!({
                    "id": item.uuid,
                    "type": item.atype,
                    "encryptedFor": self.user.uuid,
                    "organizationId": null,
                    "name": new("name"),
                    "notes": new("notes"),
                    "lastKnownRevisionDate": format_date(&item.updated_at),
                });
                data[part] = json!({"field": new("field")});
                data.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
                data
            };
            let (statement, photo) = (format!("{}-statement", self.who), format!("{}-photo", self.who));
            json!({
                "oldMasterKeyAuthenticationHash": "old-hash",
                "accountUnlockData": {
                    "masterPasswordUnlockData": {
                        // The account's own settings, which a key change keeps.
                        "kdfType": self.user.client_kdf_type,
                        "kdfIterations": self.user.client_kdf_iter,
                        "kdfParallelism": self.user.client_kdf_parallelism,
                        "kdfMemory": self.user.client_kdf_memory,
                        "email": self.user.email,
                        "masterKeyAuthenticationHash": format!("{mark}-hash"),
                        "masterKeyEncryptedUserKey": new("user-key"),
                    },
                    "emergencyAccessUnlockData": [{"id": self.legacy.uuid, "keyEncrypted": self.legacy_key(mark)}],
                    "organizationAccountRecoveryUnlockData": [
                        {"organizationId": self.acme.uuid, "resetPasswordKey": self.recovery(mark)},
                    ],
                },
                "accountKeys": {
                    "userKeyEncryptedAccountPrivateKey": new("private-key"),
                    "accountPublicKey": "public-key",
                },
                "accountData": {
                    "ciphers": [
                        item(&self.bank, "login", json!({
                            "folderId": self.travel.uuid,
                            "favorite": false,
                            "attachments2": {
                                statement: {"fileName": new("statement"), "key": new("statement-key")},
                                photo: {"fileName": new("photo"), "key": new("photo-key")},
                                "gone": {"fileName": new("gone"), "key": new("gone-key")},
                            },
                        })),
                        item(&self.note, "secureNote", json!({"favorite": true})),
                        item(&self.card, "card", json!({"archivedDate": "2026-12-01T10:00:00.000Z"})),
                    ],
                    "folders": [
                        {"id": null, "name": new("null-folder")},
                        {"id": self.bills.uuid, "name": new("bills")},
                        {"id": self.travel.uuid, "name": new("travel")},
                    ],
                    "sends": [{
                        "id": self.send.uuid,
                        "type": 0,
                        "key": new("send"),
                        "name": "not saved",
                        "text": {"text": "not saved"},
                        "deletionDate": "2030-01-01T00:00:00.000Z",
                        "disabled": true,
                    }],
                },
            })
        }
    }

    /// Sends a key change, signed in as her.
    async fn change_key(mia: &Mia, data: Value, pool: &DbPool) -> Result<(), String> {
        let conn = pool.get().await.unwrap();
        let headers = headers(&mia.user, &conn).await;
        let data: KeyData = serde_json::from_value(data).unwrap();
        answer(post_rotatekey(Json(data), headers, conn, nt()).await)
    }

    /// Makes a write fail in the database, as a full disk or a lost
    /// connection would: `event` is like "UPDATE ON sends", for the rows
    /// where `when` holds. Its answer undoes it.
    async fn fail(event: &str, when: &str, conn: &DbConn) -> String {
        let table = event.split(' ').next_back().unwrap();
        let (make, undo) = if conn.is_sqlite().await {
            (
                format!("CREATE TRIGGER forced BEFORE {event} WHEN {when} BEGIN SELECT RAISE(ABORT, 'forced'); END"),
                "DROP TRIGGER forced".to_owned(),
            )
        } else {
            (
                format!(
                    "CREATE OR REPLACE FUNCTION forced() RETURNS trigger LANGUAGE plpgsql AS \
                     $$ BEGIN RAISE EXCEPTION 'forced'; END $$; \
                     CREATE TRIGGER forced BEFORE {event} FOR EACH ROW WHEN ({when}) EXECUTE FUNCTION forced()"
                ),
                format!("DROP TRIGGER forced ON {table}"),
            )
        };
        conn.run(move |conn| conn.batch_execute(&make)).await.expect("the write fails");
        undo
    }

    // ---- Key changes

    /// Case 1, as it was reported: a member of an organization with "Remove
    /// individual vault" who has items from before it. Before this was fixed,
    /// the policy refused the first item after the folders, the legacy
    /// contact's key, the recovery key, and the Send were already saved under
    /// a key that never was. Now all of it is saved. The policy still refuses
    /// every other save, an import included.
    async fn a_member_without_a_personal_vault_changes_their_key(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let mia = mia("policy", &conn).await;
        mia.without_a_personal_vault(&conn).await;
        assert_eq!(change_key(&mia, mia.key_change("new"), &pool).await, Ok(()));
        let saved = conn.every_row().await;
        let recovery = mia.recovery("new");
        let legacy = mia.legacy_key("new");
        for (table, value) in [
            ("users", "new:user-key"),
            ("folders", "new:bills"),
            ("emergency_access", legacy.as_str()),
            ("users_organizations", recovery.as_str()),
            ("sends", "new:send"),
            ("ciphers", "new:name"),
        ] {
            assert!(saved[table].iter().any(|row| row.contains(value)), "{value} is saved");
        }

        // An edit of an item of hers, a new one, and an import.
        let headers = headers(&mia.user, &conn).await;
        for save in [ItemSave::Edit, ItemSave::New] {
            let data = serde_json::from_value(
                json!({"type": 2, "encryptedFor": mia.user.uuid, "name": "other:edit", "secureNote": {}}),
            )
            .unwrap();
            let mut item = Cipher::find_by_uuid(&mia.card.uuid, &conn).await.unwrap();
            let saved = update_cipher_from_data(
                &mut item,
                data,
                &headers,
                None,
                &conn,
                &nt(),
                UpdateType::SyncCipherUpdate,
                save,
            )
            .await;
            assert_eq!(answer(saved), Err(POLICY.to_owned()));
        }
        assert_eq!(import_personal(&mia, personal_import(&mia), &pool).await, Err(POLICY.to_owned()));
        // Nor one with only folders, which has no item to refuse.
        let mut only_folders = personal_import(&mia);
        only_folders["ciphers"] = json!([]);
        only_folders["folderRelationships"] = json!([]);
        assert_eq!(import_personal(&mia, only_folders, &pool).await, Err(POLICY.to_owned()));
        same(&saved, &conn.every_row().await, "refused saves");
    }

    crate::on_each_database!(a_member_without_a_personal_vault, 2, a_member_without_a_personal_vault_changes_their_key);

    /// A good key change saves everything under the new key, ends her
    /// sessions, and forgets what nothing could open anymore, and changes
    /// nothing else: no one else's row, and nothing of Acme's.
    async fn a_good_key_change_saves_everything(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let mia = mia("good", &conn).await;
        let before = conn.every_row().await;
        let stamp = User::find_by_uuid(&mia.user.uuid, &conn).await.unwrap().security_stamp;
        assert_eq!(change_key(&mia, mia.key_change("new"), &pool).await, Ok(()));
        let after = conn.every_row().await;

        assert_eq!(
            changed(&before, &after),
            [
                "archives",
                "attachments",
                "ciphers",
                "devices",
                "emergency_access",
                "favorites",
                "folders",
                "folders_ciphers",
                "keykeeper_cipher_versions",
                "keykeeper_user_settings",
                "push_endpoints",
                "sends",
                "two_step_setup_sessions",
                "users",
                "users_organizations",
            ]
        );
        // One row each of hers, or as many as she has, and nothing else.
        let replaced = |table: &str| {
            let kept = |row: &String| after[table].contains(row);
            before[table].iter().filter(|row| !kept(row)).count()
        };
        for (table, rows) in [
            ("attachments", 2),
            ("ciphers", 3),
            ("devices", 1),
            ("emergency_access", 1),
            ("folders", 2),
            ("sends", 1),
            ("users", 1),
            ("users_organizations", 1),
        ] {
            assert_eq!((replaced(table), after[table].len()), (rows, before[table].len()), "{table}");
        }

        let user = User::find_by_uuid(&mia.user.uuid, &conn).await.unwrap();
        assert_eq!((user.akey.as_str(), user.private_key.as_deref()), ("new:user-key", Some("new:private-key")));
        assert!(user.check_valid_password("new-hash") && !user.check_valid_password("old-hash"));
        assert_ne!(user.security_stamp, stamp);
        for (folder, name) in [(&mia.bills, "new:bills"), (&mia.travel, "new:travel")] {
            let folder = Folder::find_by_uuid_and_user(&folder.uuid, &user.uuid, &conn).await.unwrap();
            assert_eq!(folder.name, name);
        }
        let contacts = EmergencyAccess::find_all_by_grantor_uuid(&user.uuid, &conn).await;
        let key_of = |id: &EmergencyAccessId| {
            contacts.iter().find(|c| &c.uuid == id).and_then(|c| c.key_encrypted.as_deref()).map(str::to_owned)
        };
        assert_eq!(key_of(&mia.legacy.uuid), Some(mia.legacy_key("new")));
        assert_eq!(key_of(&mia.waiting.uuid).as_deref(), Some("old:legacy"), "not confirmed yet");
        let in_acme = Membership::find_by_uuid_and_org(&mia.in_acme.uuid, &mia.acme.uuid, &conn).await.unwrap();
        assert_eq!(in_acme.reset_password_key, Some(mia.recovery("new")));
        let saved = Send::find_by_uuid(&mia.send.uuid, &conn).await.unwrap();
        assert_eq!((saved.akey.as_str(), saved.name.as_str(), saved.disabled), ("new:send", "send", false));
        for item in [&mia.bank, &mia.note, &mia.card] {
            let saved = Cipher::find_by_uuid(&item.uuid, &conn).await.unwrap();
            assert_eq!((saved.name.as_str(), saved.notes.as_deref()), ("new:name", Some("new:notes")));
            assert_eq!(saved.data, r#"{"field":"new:field"}"#);
            assert_eq!(saved.user_uuid.as_ref(), Some(&user.uuid));
            assert_eq!(CipherVersion::find_by_cipher(&item.uuid, &conn).await.unwrap().len(), 0);
            assert_eq!(CipherVersion::saved_by(&item.uuid, &conn).await.as_ref(), Some(&user.uuid));
        }
        let mut files: Vec<(String, Option<String>)> = Attachment::find_by_cipher(&mia.bank.uuid, &conn)
            .await
            .into_iter()
            .map(|file| (file.file_name, file.akey))
            .collect();
        files.sort();
        let file = |name: &str| (format!("new:{name}"), Some(format!("new:{name}-key")));
        assert_eq!(files, [file("photo"), file("statement")]);
        // Acme's item keeps its past version.
        assert_eq!(CipherVersion::find_by_cipher(&mia.shared.uuid, &conn).await.unwrap().len(), 1);

        // Where she has each item now.
        assert_eq!(mia.bank.get_folder_uuid(&user.uuid, &conn).await, Some(mia.travel.uuid.clone()));
        assert!(!mia.bank.is_favorite(&user.uuid, &conn).await);
        assert!(mia.note.is_favorite(&user.uuid, &conn).await);
        assert_eq!(mia.note.get_archived_at(&user.uuid, &conn).await, None);
        assert!(mia.card.get_archived_at(&user.uuid, &conn).await.is_some());

        // Her sessions are over.
        let laptop = Device::find_by_user(&user.uuid, &conn).await.pop().unwrap();
        assert_ne!(laptop.refresh_token, "old:refresh-token");
        assert_eq!(laptop.twofactor_remember, None);
        for table in ["push_endpoints", "two_step_setup_sessions", "keykeeper_user_settings"] {
            assert!(after[table].is_empty(), "{table}");
        }
    }

    crate::on_each_database!(a_good_key_change, 2, a_good_key_change_saves_everything);

    /// Each thing that can refuse a key change, on the last item or part
    /// where it can be, so everything before it has passed: it's refused, and
    /// every row is as it was.
    async fn a_refused_key_change_changes_nothing(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let mia = mia("refused", &conn).await;
        mia.without_a_personal_vault(&conn).await;
        let before = conn.every_row().await;

        let note_limit = crate::CONFIG._max_note_size();
        let invalid = "Import validation errors";
        let missing = |what: &str| format!("All existing {what} must be included in the rotation");
        // Her unlock settings as PBKDF2 at these iterations, as an account
        // made before new accounts moved to Argon2id could send them.
        let pbkdf2_at = |iterations: i32| {
            let mut unlock = mia.key_change("new")["accountUnlockData"]["masterPasswordUnlockData"].clone();
            unlock["kdfType"] = json!(0);
            unlock["kdfIterations"] = json!(iterations);
            unlock["kdfMemory"] = Value::Null;
            unlock["kdfParallelism"] = Value::Null;
            unlock
        };
        // Keykeeper: her legacy contact's key, only the new key wrapped to
        // Kin's quantum-safe key (DESIGN.md, "Legacy contacts", "On the
        // hybrid wrap").
        let legacy_key = "/accountUnlockData/emergencyAccessUnlockData/0/keyEncrypted";
        let kin = crate::keykeeper_hybrid::stand_in::public_key(&format!("kin-{}", mia.who));
        let wrap_to = |key: &str, purpose| crate::keykeeper_hybrid::stand_in::wrap_marked(key, purpose, "new:legacy");
        let someone_else = crate::keykeeper_hybrid::stand_in::public_key("someone else");
        // What changes in the request, and the refusal.
        let refusals: Vec<(&str, Value, String)> = vec![
            ("/oldMasterKeyAuthenticationHash", json!("wrong"), "Invalid password".into()),
            (legacy_key, json!("4.c29tZSBSU0Egd3JhcA=="), crate::keykeeper_hybrid::RSA_WRAP.into()),
            (legacy_key, json!("new:legacy"), crate::keykeeper_hybrid::NOT_A_WRAP.into()),
            (
                legacy_key,
                json!(wrap_to(&someone_else, crate::keykeeper_hybrid::Purpose::LegacyContact)),
                crate::keykeeper_hybrid::OTHER_RECIPIENT.into(),
            ),
            (
                legacy_key,
                json!(wrap_to(&kin, crate::keykeeper_hybrid::Purpose::OrganizationKey)),
                crate::keykeeper_hybrid::OTHER_PURPOSE.into(),
            ),
            ("/accountData/ciphers/2/notes", json!("n".repeat(note_limit + 1)), invalid.into()),
            ("/accountData/ciphers/2/passwordHistory", json!([{"password": null}]), invalid.into()),
            // Her account's own KDF, a new account's Argon2id, below its floor;
            // PBKDF2 below its floor; and settings an account can have, but
            // not hers: Argon2id at 7 passes, and PBKDF2 at 600,000.
            (
                "/accountUnlockData/masterPasswordUnlockData/kdfIterations",
                json!(1),
                "Argon2id needs 2 to 10 iterations.".into(),
            ),
            (
                "/accountUnlockData/masterPasswordUnlockData",
                pbkdf2_at(599_999),
                "PBKDF2 needs at least 600,000 iterations.".into(),
            ),
            (
                "/accountUnlockData/masterPasswordUnlockData/kdfIterations",
                json!(7),
                "Changing the kdf variant or email is not supported during key rotation".into(),
            ),
            (
                "/accountUnlockData/masterPasswordUnlockData",
                pbkdf2_at(600_000),
                "Changing the kdf variant or email is not supported during key rotation".into(),
            ),
            (
                "/accountUnlockData/masterPasswordUnlockData/email",
                json!("other@example.test"),
                "Changing the kdf variant or email is not supported during key rotation".into(),
            ),
            (
                "/accountKeys/accountPublicKey",
                json!("another"),
                "Changing the asymmetric keypair is not possible during key rotation".into(),
            ),
            ("/accountData/ciphers/2", Value::Null, missing("ciphers")),
            ("/accountData/ciphers/2/organizationId", json!(mia.acme.uuid), missing("ciphers")),
            ("/accountData/folders/2", Value::Null, missing("folders")),
            ("/accountUnlockData/emergencyAccessUnlockData/0", Value::Null, missing("emergency access keys")),
            ("/accountUnlockData/organizationAccountRecoveryUnlockData/0", Value::Null, missing("reset password keys")),
            ("/accountData/sends/0", Value::Null, missing("sends")),
            (
                "/accountData/folders/-",
                json!({"id": mia.others_folder.uuid, "name": "new:x"}),
                "Folder doesn't exist".into(),
            ),
            (
                "/accountUnlockData/emergencyAccessUnlockData/-",
                json!({"id": mia.others_contact.uuid, "keyEncrypted": "new:x"}),
                "Emergency access doesn't exist or is not owned by the user".into(),
            ),
            // Not confirmed yet, so it has no key of hers.
            (
                "/accountUnlockData/emergencyAccessUnlockData/-",
                json!({"id": mia.waiting.uuid, "keyEncrypted": "new:x"}),
                "Emergency access doesn't exist or is not owned by the user".into(),
            ),
            // Not enrolled there.
            (
                "/accountUnlockData/organizationAccountRecoveryUnlockData/-",
                json!({"organizationId": mia.in_beta.org_uuid, "resetPasswordKey": "new:x"}),
                "Reset password doesn't exist".into(),
            ),
            // Her recovery key only as a quantum-safe wrap to Acme's current
            // key: never RSA, another organization's key, or another purpose
            // (DESIGN.md, "Account recovery (piece 2)").
            (
                "/accountUnlockData/organizationAccountRecoveryUnlockData/0/resetPasswordKey",
                json!(format!("4.{}", data_encoding::BASE64.encode(&[7u8; 256]))),
                crate::keykeeper_hybrid::RSA_WRAP.into(),
            ),
            (
                "/accountUnlockData/organizationAccountRecoveryUnlockData/0/resetPasswordKey",
                json!(crate::keykeeper_hybrid::stand_in::recovery_wrap(
                    &crate::keykeeper_hybrid::stand_in::public_key("Beta")
                )),
                crate::keykeeper_hybrid::OTHER_ORGANIZATION_KEY.into(),
            ),
            (
                "/accountUnlockData/organizationAccountRecoveryUnlockData/0/resetPasswordKey",
                json!(crate::keykeeper_hybrid::stand_in::wrap(mia.acme.keykeeper_kem_public_key.as_deref().unwrap())),
                crate::keykeeper_hybrid::OTHER_PURPOSE.into(),
            ),
            (
                "/accountUnlockData/organizationAccountRecoveryUnlockData/0/resetPasswordKey",
                json!("new:x"),
                crate::keykeeper_hybrid::NOT_A_WRAP.into(),
            ),
            (
                "/accountData/sends/-",
                json!({
                    "id": mia.others_send.uuid, "type": 0, "key": "new:x", "name": "x", "disabled": false,
                    "deletionDate": "2030-01-01T00:00:00.000Z"
                }),
                "Send doesn't exist".into(),
            ),
            // Nothing is added, and nothing moves in: not a new item, someone
            // else's, or Acme's; nor is one of hers saved twice.
            ("/accountData/ciphers/-", extra_item(&mia, None), "Cipher doesn't exist".into()),
            ("/accountData/ciphers/-", extra_item(&mia, Some(&mia.others_item)), "Cipher doesn't exist".into()),
            ("/accountData/ciphers/-", extra_item(&mia, Some(&mia.shared)), "Cipher doesn't exist".into()),
            ("/accountData/ciphers/-", extra_item(&mia, Some(&mia.bank)), "Cipher doesn't exist".into()),
            (
                "/accountData/ciphers/2/lastKnownRevisionDate",
                json!(format_date(&(mia.card.updated_at - TimeDelta::seconds(3)))),
                STALE.into(),
            ),
            ("/accountData/ciphers/2/folderId", json!(mia.others_folder.uuid), "Invalid folder".into()),
            (
                "/accountData/ciphers/2/attachments2",
                json!({"refused-shared": {"fileName": "new:x", "key": "new:x"}}),
                "Attachment is not owned by the cipher".into(),
            ),
            ("/accountData/ciphers/2/type", json!(99), "Invalid type".into()),
            ("/accountData/ciphers/2/card", Value::Null, "Data missing".into()),
            (
                "/accountData/ciphers/2/card/field",
                json!("x".repeat(MAX_ITEM_BYTES + KEY_CHANGE_ALLOWANCE)),
                "One of your items is too large to encrypt with a new key, so nothing was changed. Items can be up \
                 to 512 KB, not counting attachments."
                    .into(),
            ),
        ];
        for (at, value, refusal) in refusals {
            let what = format!("{at} to {}", value.to_string().chars().take(60).collect::<String>());
            let mut data = mia.key_change("new");
            put(&mut data, at, value);
            assert_eq!(change_key(&mia, data, &pool).await, Err(refusal), "{what}");
            same(&before, &conn.every_row().await, &what);
        }
        // And without any of those, it's saved.
        assert_eq!(change_key(&mia, mia.key_change("new"), &pool).await, Ok(()));
    }

    crate::on_each_database!(a_refused_key_change, 2, a_refused_key_change_changes_nothing);

    /// An account whose email address isn't valid can't be saved
    /// (`User::save`), so its key change is refused too, before anything is
    /// written.
    async fn an_invalid_email_refuses_a_key_change(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let mut mia = mia("email", &conn).await;
        mia.user.email = "not an email".to_owned();
        let (id, email) = (mia.user.uuid.clone(), mia.user.email.clone());
        conn.run(move |conn| {
            diesel::update(users::table.filter(users::uuid.eq(id))).set(users::email.eq(email)).execute(conn)
        })
        .await
        .unwrap();
        let before = conn.every_row().await;
        assert_eq!(
            change_key(&mia, mia.key_change("new"), &pool).await,
            Err("User email not an email is not a valid email address".to_owned())
        );
        same(&before, &conn.every_row().await, "an invalid email address");
    }

    crate::on_each_database!(an_invalid_email, 2, an_invalid_email_refuses_a_key_change);

    /// Changes what's at a path in a request. Null takes it out of a list,
    /// and `-` at the end of a path adds to its end.
    fn put(data: &mut Value, at: &str, value: Value) {
        let (parent, key) = at.rsplit_once('/').unwrap();
        match data.pointer_mut(parent).unwrap() {
            Value::Array(list) if key == "-" => list.push(value),
            Value::Array(list) if value.is_null() => drop(list.remove(key.parse().unwrap())),
            parent => parent[key] = value,
        }
    }

    /// A personal item a key change shouldn't have in it.
    fn extra_item(mia: &Mia, id: Option<&Cipher>) -> Value {
        json!({
            "id": id.map(|item| &item.uuid), "type": 2, "encryptedFor": mia.user.uuid, "organizationId": null,
            "name": "new:extra", "secureNote": {}
        })
    }

    /// The database fails at each step of a key change in turn: each kind of
    /// row it writes, and the last item after the others. It says nothing
    /// was changed, and nothing is. Without a failure, it's saved.
    async fn a_database_error_at_any_step_undoes_a_key_change(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let mia = mia("failed", &conn).await;
        let before = conn.every_row().await;
        let last_item = format!("NEW.uuid = '{}'", mia.card.uuid);
        let last_archived = format!("NEW.cipher_uuid = '{}'", mia.card.uuid);
        for (event, when) in [
            ("UPDATE ON folders", "1 = 1"),
            ("UPDATE ON emergency_access", "1 = 1"),
            ("UPDATE ON users_organizations", "1 = 1"),
            ("UPDATE ON sends", "1 = 1"),
            ("UPDATE ON attachments", "1 = 1"),
            ("DELETE ON folders_ciphers", "1 = 1"),
            ("INSERT ON folders_ciphers", "1 = 1"),
            ("DELETE ON favorites", "1 = 1"),
            ("INSERT ON favorites", "1 = 1"),
            ("DELETE ON archives", "1 = 1"),
            ("UPDATE ON ciphers", last_item.as_str()),
            ("INSERT ON archives", last_archived.as_str()),
            ("UPDATE ON users", "NEW.akey = 'new:user-key'"),
            ("DELETE ON push_endpoints", "1 = 1"),
            ("UPDATE ON devices", "1 = 1"),
            ("DELETE ON two_step_setup_sessions", "1 = 1"),
            ("DELETE ON keykeeper_user_settings", "1 = 1"),
            ("DELETE ON keykeeper_cipher_versions", "1 = 1"),
        ] {
            let undo = fail(event, when, &conn).await;
            assert_eq!(change_key(&mia, mia.key_change("new"), &pool).await, Err(NOT_SAVED.to_owned()), "{event}");
            conn.run(move |conn| conn.batch_execute(&undo)).await.unwrap();
            same(&before, &conn.every_row().await, event);
        }
        assert_eq!(change_key(&mia, mia.key_change("new"), &pool).await, Ok(()));
    }

    crate::on_each_database!(a_database_error_in_a_key_change, 2, a_database_error_at_any_step_undoes_a_key_change);

    /// Something another request does between a key change's checks and its
    /// lock.
    async fn meanwhile(what: &str, mia: &Mia, conn: &DbConn) {
        let user = &mia.user;
        // As each of these does first, so it holds the account's row until
        // it commits, and the key change waits for it.
        User::update_uuid_revision(&user.uuid, conn).await;
        match what {
            "a new folder" => drop(folder(user, "meanwhile", conn).await),
            "a folder deleted" => mia.bills.delete(conn).await.unwrap(),
            "a new Send" => drop(send(user, conn).await),
            "a Send deleted" => mia.send.delete(conn).await.unwrap(),
            "a legacy contact confirmed" => {
                let mut waiting =
                    EmergencyAccess::find_by_uuid_and_grantor_uuid(&mia.waiting.uuid, &user.uuid, conn).await.unwrap();
                waiting.status = EmergencyAccessStatus::Confirmed as i32;
                waiting.save(conn).await.unwrap();
            }
            "a legacy contact removed" => {
                let legacy = EmergencyAccess::find_by_uuid_and_grantor_uuid(&mia.legacy.uuid, &user.uuid, conn).await;
                legacy.unwrap().delete(conn).await.unwrap();
            }
            "enrolled in another recovery" | "withdrawn from recovery" => {
                let (id, org, key) = if what == "withdrawn from recovery" {
                    (&mia.in_acme.uuid, &mia.acme.uuid, None)
                } else {
                    (&mia.in_beta.uuid, &mia.in_beta.org_uuid, Some("old:beta".to_owned()))
                };
                let mut member = Membership::find_by_uuid_and_org(id, org, conn).await.unwrap();
                if key.is_some() {
                    member.reset_password_key = key;
                    member.save_signed_in(&SignedIn::of(user), conn).await.unwrap();
                } else {
                    member.forget_recovery_key(conn).await.unwrap();
                }
            }
            "a new item" => drop(item(2, "meanwhile", user, None, conn).await),
            "an item edited" | "an item in the trash" | "an item moved to Acme" => {
                let mut card = Cipher::find_by_uuid(&mia.card.uuid, conn).await.unwrap();
                match what {
                    "an item edited" => edit(&mut card, "meanwhile", user, conn).await,
                    "an item in the trash" => {
                        card.deleted_at = Some(Utc::now().naive_utc());
                        card.save(conn).await.unwrap();
                    }
                    _ => {
                        card.user_uuid = None;
                        card.organization_uuid = Some(mia.acme.uuid.clone());
                        card.save(conn).await.unwrap();
                    }
                }
            }
            "an item deleted" => mia.card.delete(conn).await.unwrap(),
            "a file added" => drop(file(&mia.card, "meanwhile", conn).await),
            "a file removed" => {
                Attachment::find_by_cipher(&mia.bank.uuid, conn).await[0].delete(conn).await.unwrap();
            }
            "a new master password" => {
                let mut user = User::find_by_uuid(&user.uuid, conn).await.unwrap();
                let read = Credentials::of(&user);
                user.set_password("other-hash", Some("old:other".to_owned()), true, None, conn).await.unwrap();
                user.save_from(&read, conn).await.unwrap();
            }
            "sessions ended" => {
                let mut user = User::find_by_uuid(&user.uuid, conn).await.unwrap();
                user.end_sessions_now(conn).await.unwrap();
            }
            "another private key" => {
                let mut user = User::find_by_uuid(&user.uuid, conn).await.unwrap();
                let read = Credentials::of(&user);
                user.private_key = Some("old:other".to_owned());
                user.save_from(&read, conn).await.unwrap();
            }
            "other KDF settings" => {
                let mut user = User::find_by_uuid(&user.uuid, conn).await.unwrap();
                let read = Credentials::of(&user);
                user.client_kdf_iter = 700_000;
                user.save_from(&read, conn).await.unwrap();
            }
            "a Send opened and a legacy contact's request" => {
                let mut sent = Send::find_by_uuid(&mia.send.uuid, conn).await.unwrap();
                assert!(sent.register_access(conn).await.unwrap());
                let mut legacy =
                    EmergencyAccess::find_by_uuid_and_grantor_uuid(&mia.legacy.uuid, &user.uuid, conn).await.unwrap();
                let (from, to) =
                    (EmergencyAccessStatus::Confirmed as i32, EmergencyAccessStatus::RecoveryInitiated as i32);
                legacy.update_access_status_and_save(from, to, &Utc::now().naive_utc(), conn).await.unwrap();
            }
            _ => unreachable!("{what}"),
        }
    }

    /// Anything the checks rely on that another request changes before the
    /// key change holds its lock refuses it, and leaves every row as that
    /// request left it. The other request commits after the checks have read
    /// what was there before it, and the key change waits for it.
    async fn a_change_since_the_checks_refuses_a_key_change(pool: DbPool) {
        for (n, what) in [
            "a new folder",
            "a folder deleted",
            "a new Send",
            "a Send deleted",
            "a legacy contact confirmed",
            "a legacy contact removed",
            "enrolled in another recovery",
            "withdrawn from recovery",
            "a new item",
            "an item edited",
            "an item in the trash",
            "an item moved to Acme",
            "an item deleted",
            "a file added",
            "a file removed",
            "a new master password",
            "sessions ended",
            "another private key",
            "other KDF settings",
        ]
        .into_iter()
        .enumerate()
        {
            let conn = pool.get().await.unwrap();
            let mia = mia(&format!("meanwhile{n}"), &conn).await;
            let other = pool.another_request().await;
            meanwhile(what, &mia, &other).await;
            let left = other.every_row().await;
            let committed = other.commit_after(ANOTHER_SAVE);
            let changed = change_key(&mia, mia.key_change("new"), &pool).await;
            committed.await.unwrap();
            assert_eq!(changed, Err(CHANGED_MEANWHILE.to_owned()), "{what}");
            same(&left, &conn.every_row().await, what);
        }
    }

    crate::on_each_database!(a_change_since_the_checks, 3, a_change_since_the_checks_refuses_a_key_change);

    /// What the checks don't rely on doesn't refuse it, and isn't undone: a
    /// Send opened meanwhile keeps its count. A legacy contact's request made
    /// meanwhile doesn't refuse it either, and ends with it, as every request
    /// does: the contact gets the new key, confirmed (DESIGN.md, "Legacy
    /// contacts").
    async fn a_key_change_undoes_nothing_else(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let mia = mia("undoes", &conn).await;
        let other = pool.another_request().await;
        meanwhile("a Send opened and a legacy contact's request", &mia, &other).await;
        let committed = other.commit_after(ANOTHER_SAVE);
        let changed = change_key(&mia, mia.key_change("new"), &pool).await;
        committed.await.unwrap();
        assert_eq!(changed, Ok(()));
        let sent = Send::find_by_uuid(&mia.send.uuid, &conn).await.unwrap();
        assert_eq!((sent.access_count, sent.akey.as_str()), (1, "new:send"));
        let legacy =
            EmergencyAccess::find_by_uuid_and_grantor_uuid(&mia.legacy.uuid, &mia.user.uuid, &conn).await.unwrap();
        let confirmed = EmergencyAccessStatus::Confirmed as i32;
        assert_eq!(
            (legacy.status, legacy.recovery_initiated_at, legacy.key_encrypted),
            (confirmed, None, Some(mia.legacy_key("new")))
        );
    }

    crate::on_each_database!(what_a_key_change_leaves, 3, a_key_change_undoes_nothing_else);

    /// An old row can have both an owner and an organization. It's the
    /// organization's item, so neither it nor its file is part of its owner's
    /// key change, and they don't keep them from changing their key.
    async fn an_item_with_an_owner_and_an_organization_is_left_alone(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let mia = mia("both", &conn).await;
        let mut shared = Cipher::find_by_uuid(&mia.shared.uuid, &conn).await.unwrap();
        shared.user_uuid = Some(mia.user.uuid.clone());
        shared.save(&conn).await.unwrap();
        let file = async || Attachment::find_by_cipher(&shared.uuid, &conn).await.pop().unwrap().akey;
        let key = file().await;
        assert_eq!(change_key(&mia, mia.key_change("new"), &pool).await, Ok(()));
        assert_eq!(file().await, key);
        assert_eq!(Cipher::find_by_uuid(&shared.uuid, &conn).await.unwrap().name, "old:shared");
        assert_eq!(CipherVersion::find_by_cipher(&shared.uuid, &conn).await.unwrap().len(), 1);
    }

    crate::on_each_database!(an_item_with_both_owners, 2, an_item_with_an_owner_and_an_organization_is_left_alone);

    /// Two key changes at once, both signed in and checked against the same
    /// key: one is saved, all of it, and the other is refused, none of it.
    async fn two_key_changes_at_once(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let mia = mia("twice", &conn).await;
        let start = Arc::new(tokio::sync::Barrier::new(2));
        let mut changes = Vec::new();
        for mark in ["first", "second"] {
            let conn = pool.get().await.unwrap();
            let headers = headers(&mia.user, &conn).await;
            let data: KeyData = serde_json::from_value(mia.key_change(mark)).unwrap();
            let start = Arc::clone(&start);
            changes.push(tokio::spawn(async move {
                start.wait().await;
                (mark, answer(post_rotatekey(Json(data), headers, conn, nt()).await))
            }));
        }
        let mut answers = Vec::new();
        for change in changes {
            answers.push(change.await.unwrap());
        }
        answers.sort_by_key(|(_, answer)| answer.is_err());
        let [(saved, Ok(())), (refused, Err(refusal))] = &answers[..] else {
            panic!("one is saved and the other refused: {answers:?}");
        };
        // Refused under the lock, or for its items' dates, when the first was
        // saved before it read them.
        assert!([CHANGED_MEANWHILE, STALE].contains(&refusal.as_str()), "{refusal}");
        let rows = conn.every_row().await;
        let all: Vec<&String> = rows.values().flatten().collect();
        assert!(!all.iter().any(|row| row.contains(&format!("{refused}:"))), "nothing of the refused one");
        assert!(!all.iter().any(|row| row.contains(&mia.recovery(refused))), "not the refused one's recovery key");
        assert!(!all.iter().any(|row| row.contains(&mia.legacy_key(refused))), "not the refused one's legacy key");
        for what in ["user-key", "private-key", "bills", "travel", "send", "name", "photo-key"] {
            assert!(all.iter().any(|row| row.contains(&format!("{saved}:{what}"))), "{what} of the saved one");
        }
        assert!(all.iter().any(|row| row.contains(&mia.recovery(saved))), "the saved one's recovery key");
        assert!(all.iter().any(|row| row.contains(&mia.legacy_key(saved))), "legacy of the saved one");
        let user = User::find_by_uuid(&mia.user.uuid, &conn).await.unwrap();
        assert!(user.check_valid_password(&format!("{saved}-hash")));
    }

    crate::on_each_database!(key_changes_at_once, 3, two_key_changes_at_once);

    /// A save of one of her items that already has the item's lock, as
    /// `CipherVersion::save_item` takes it, while a key change has the
    /// account's and waits for the item. The save then names its saver, whose
    /// row its foreign key locks, and must not wait for the key change: that
    /// was the order for a deadlock. The save is kept, and the key change,
    /// which checked the item before it, is refused.
    #[cfg(postgresql)]
    mod a_save_holding_its_item {
        use super::*;

        #[rocket::async_test]
        #[ignore = "needs a PostgreSQL server, named by KK_TEST_POSTGRESQL_URL"]
        async fn on_postgresql() {
            let pool = DbPool::for_test_postgresql_pool_of(3);
            let conn = pool.get().await.unwrap();
            let mia = mia("holding", &conn).await;
            let saving = pool.another_request().await;
            let id = mia.card.uuid.clone();
            saving
                .run(move |conn| match conn {
                    DbConnInner::Postgresql(conn) => ciphers::table
                        .filter(ciphers::uuid.eq(id))
                        .select(ciphers::uuid)
                        .for_update()
                        .first::<CipherId>(conn)
                        .map(drop),
                    #[cfg(sqlite)]
                    DbConnInner::Sqlite(_) => unreachable!(),
                })
                .await
                .unwrap();

            let data: KeyData = serde_json::from_value(mia.key_change("new")).unwrap();
            let headers = headers(&mia.user, &conn).await;
            let change = tokio::spawn(async move { answer(post_rotatekey(Json(data), headers, conn, nt()).await) });
            tokio::time::sleep(ANOTHER_SAVE).await;
            assert!(!change.is_finished(), "the key change waits for the item");

            let mut card = Cipher::find_by_uuid(&mia.card.uuid, &saving).await.unwrap();
            let history = History::of(&ItemSave::Edit, &card, false);
            card.notes = Some("meanwhile".to_owned());
            card.updated_at = Utc::now().naive_utc();
            let by = mia.user.uuid.clone();
            let saved = saving.run(move |conn| CipherVersion::write_item(&card, history, &by, conn)).await;
            assert_eq!(saved, Ok(()), "the save doesn't wait for the key change");
            saving.commit_after(Duration::ZERO).await.unwrap();
            assert_eq!(change.await.unwrap(), Err(CHANGED_MEANWHILE.to_owned()));
            let conn = pool.get().await.unwrap();
            let card = Cipher::find_by_uuid(&mia.card.uuid, &conn).await.unwrap();
            assert_eq!(card.notes.as_deref(), Some("meanwhile"));
            assert!(!conn.every_row().await.values().flatten().any(|row| row.contains("new:")));
        }
    }

    /// A write elsewhere holds SQLite's write lock for a moment: the key
    /// change waits for it instead of failing.
    #[cfg(sqlite)]
    #[rocket::async_test]
    async fn a_key_change_waits_for_a_write_in_progress() {
        let pool = DbPool::for_test_pool_of(3);
        let conn = pool.get().await.unwrap();
        let mia = mia("waits", &conn).await;
        let released = pool.hold_write_lock(ANOTHER_SAVE).await;
        let changed = change_key(&mia, mia.key_change("new"), &pool).await;
        released.await.unwrap();
        assert_eq!(changed, Ok(()));
    }

    /// An item's revision date in a key change is compared as in an ordinary
    /// save: one less than two seconds older than the stored one is taken (a
    /// difference of one whole second), and one two seconds older isn't. None
    /// isn't compared, nor is one that can't be read.
    async fn the_revision_date_an_app_last_saw(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        for (n, (older_ms, taken)) in
            [(Some(1_900), true), (Some(2_000), false), (Some(-5_000), true), (None, true)].into_iter().enumerate()
        {
            let mia = mia(&format!("date{n}"), &conn).await;
            let seen = older_ms.map(|ms| format_date(&(mia.card.updated_at - TimeDelta::milliseconds(ms))));
            let mut data = mia.key_change("new");
            put(&mut data, "/accountData/ciphers/2/lastKnownRevisionDate", json!(seen));
            let expected = if taken {
                Ok(())
            } else {
                Err(STALE.to_owned())
            };
            assert_eq!(change_key(&mia, data, &pool).await, expected, "{older_ms:?} ms older");
        }
        let mia = mia("date-unreadable", &conn).await;
        let mut data = mia.key_change("new");
        put(&mut data, "/accountData/ciphers/2/lastKnownRevisionDate", json!("yesterday"));
        assert_eq!(change_key(&mia, data, &pool).await, Ok(()));
    }

    crate::on_each_database!(a_stale_item, 2, the_revision_date_an_app_last_saw);

    /// A card whose encrypted size is this many bytes, as a save stores it.
    fn padding(mia: &Mia, bytes: usize) -> String {
        let mut card = Cipher::new(3, "new:name".to_owned());
        card.user_uuid = Some(mia.user.uuid.clone());
        card.notes = Some("new:notes".to_owned());
        card.data = json!({"field": ""}).to_string();
        "x".repeat(bytes - encrypted_size(&card))
    }

    /// On a key change, an item may end up exactly 8 KB over the limit, and
    /// not a byte more, which refuses the whole change. One that did can
    /// have its key changed again, up to the same size, and not past it. An
    /// ordinary save of the item keeps to the ordinary limit.
    async fn the_size_allowance(pool: DbPool) {
        const TOO_LARGE: &str = "One of your items is too large to encrypt with a new key, so nothing was changed. \
                                 Items can be up to 512 KB, not counting attachments.";
        let most = MAX_ITEM_BYTES + KEY_CHANGE_ALLOWANCE;
        let conn = pool.get().await.unwrap();
        let mia = mia("size", &conn).await;
        let sized = |bytes: usize| {
            let mut data = mia.key_change("new");
            put(&mut data, "/accountData/ciphers/2/card/field", json!(padding(&mia, bytes)));
            data
        };
        let before = conn.every_row().await;
        assert_eq!(change_key(&mia, sized(most + 1), &pool).await, Err(TOO_LARGE.to_owned()));
        same(&before, &conn.every_row().await, "a byte too many");
        assert_eq!(change_key(&mia, sized(most), &pool).await, Ok(()));
        let card = Cipher::find_by_uuid(&mia.card.uuid, &conn).await.unwrap();
        assert_eq!(encrypted_size(&card), most);

        // Again, now that it's over the limit: no further, but it isn't stuck.
        for (bytes, expected) in [(most + 1, Err(TOO_LARGE.to_owned())), (most, Ok(()))] {
            let mut data = sized(bytes);
            put(&mut data, "/oldMasterKeyAuthenticationHash", json!("new-hash"));
            let items = data["accountData"]["ciphers"].as_array_mut().unwrap();
            for item in items {
                item.as_object_mut().unwrap().remove("lastKnownRevisionDate");
            }
            assert_eq!(change_key(&mia, data, &pool).await, expected, "{bytes} bytes the second time");
        }

        let headers = headers(&mia.user, &conn).await;
        for (bytes, saved) in [(MAX_ITEM_BYTES + 1, false), (MAX_ITEM_BYTES, true)] {
            let data = json!({
                "type": 3, "encryptedFor": mia.user.uuid, "name": "new:name", "notes": "new:notes",
                "card": {"field": padding(&mia, bytes)}
            });
            let mut card = Cipher::find_by_uuid(&mia.card.uuid, &conn).await.unwrap();
            let (data, ut) = (serde_json::from_value(data).unwrap(), UpdateType::SyncCipherUpdate);
            let edited =
                update_cipher_from_data(&mut card, data, &headers, None, &conn, &nt(), ut, ItemSave::Edit).await;
            let expected = if saved {
                Ok(())
            } else {
                Err("This item is too large to save. Items can be up to 512 KB, not counting attachments.".to_owned())
            };
            assert_eq!(answer(edited), expected, "an ordinary save of {bytes} bytes");
        }
    }

    crate::on_each_database!(a_large_item, 2, the_size_allowance);

    // ---- Imports

    /// A personal import: an item in Bills (a favorite), one in a new folder
    /// (archived), and one in none. The first names a file of another item
    /// of hers, as a copied item can, which changes nothing.
    fn personal_import(mia: &Mia) -> Value {
        let who = &mia.who;
        let item = |name: &str, more: Value| {
            let mut data = json!({
                "type": 2, "encryptedFor": mia.user.uuid, "name": format!("imported:{name}"),
                "secureNote": {"field": "imported:field"}
            });
            data.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            data
        };
        json!({
            "ciphers": [
                item("one", json!({
                    "favorite": true,
                    "attachments2": {format!("{who}-statement"): {"fileName": "imported:x", "key": "imported:x"}}
                })),
                item("two", json!({"archivedDate": "2026-12-01T10:00:00.000Z"})),
                item("three", json!({})),
            ],
            "folders": [
                {"id": mia.bills.uuid, "name": "not saved"},
                {"id": null, "name": "imported:folder"},
            ],
            "folderRelationships": [{"key": 0, "value": 0}, {"key": 1, "value": 1}],
        })
    }

    async fn import_personal(mia: &Mia, data: Value, pool: &DbPool) -> Result<(), String> {
        let conn = pool.get().await.unwrap();
        let headers = headers(&mia.user, &conn).await;
        let data: PersonalImport = serde_json::from_value(data).unwrap();
        answer(post_ciphers_import(Json(data), headers, conn, nt()).await)
    }

    /// An organization's importer, and its members and folders.
    struct Team {
        org: Organization,
        owner: User,
        /// Can create in Team and nothing else.
        creator: User,
        team: Collection,
        other: Collection,
        existing: Cipher,
    }

    async fn team(conn: &DbConn) -> Team {
        let org = organization("Team Org", conn).await;
        let owner = person("owner", conn).await;
        join(&owner, &org, MembershipType::Owner, conn).await;
        let creator = person("creator", conn).await;
        join(&creator, &org, MembershipType::User, conn).await;
        let mut collections = Vec::new();
        for name in ["old:team", "old:other"] {
            let collection = Collection::new(org.uuid.clone(), name.to_owned(), None);
            collection.save(conn).await.unwrap();
            collections.push(collection);
        }
        let other = collections.pop().unwrap();
        let team = collections.pop().unwrap();
        keykeeper_folder_permissions::save_user(&creator.uuid, &team.uuid, &Grid::ALL, conn).await.unwrap();
        let existing = item(1, "existing", &owner, Some(&org), conn).await;
        CollectionCipher::save(&existing.uuid, &team.uuid, conn).await.unwrap();
        Team {
            org,
            owner,
            creator,
            team,
            other,
            existing,
        }
    }

    impl Team {
        /// Three items: one in Team, one in a new shared folder, and one in
        /// both, twice in the new one. Each is marked a favorite, and one
        /// archived, as the import allows.
        fn import(&self) -> Value {
            let item = |name: &str, more: Value| {
                let mut data = json!({
                    "type": 1, "encryptedFor": self.owner.uuid, "name": format!("imported:{name}"),
                    "login": {"field": "imported:field"}, "favorite": true
                });
                data.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
                data
            };
            json!({
                "ciphers": [
                    item("one", json!({})),
                    item("two", json!({"archivedDate": "2026-12-01T10:00:00.000Z"})),
                    item("three", json!({})),
                ],
                "collections": [
                    {"id": self.team.uuid, "name": "not saved"},
                    {"name": "imported:collection"},
                ],
                "collectionRelationships": [
                    {"key": 0, "value": 0},
                    {"key": 1, "value": 1},
                    {"key": 2, "value": 0},
                    {"key": 2, "value": 1},
                    {"key": 2, "value": 1},
                ],
            })
        }

        async fn import_as(&self, who: &User, data: Value, pool: &DbPool) -> Result<(), String> {
            let conn = pool.get().await.unwrap();
            let membership = Membership::find_by_user_and_org(&who.uuid, &self.org.uuid, &conn).await.unwrap();
            let headers = OrgMemberHeaders {
                host: "https://127.0.0.1".to_owned(),
                device: device(who),
                user: User::find_by_uuid(&who.uuid, &conn).await.unwrap(),
                membership,
                ip: ip(),
            };
            let query = Form::<OrgIdData>::parse(&format!("organizationId={}", self.org.uuid)).unwrap();
            let data: OrgImport = serde_json::from_value(data).unwrap();
            answer(post_org_import(query, Json(data), headers, conn).await)
        }
    }

    /// What a refused import changed in a request, and its refusal.
    fn item_refusals() -> Vec<(&'static str, Value, String)> {
        let note_limit = crate::CONFIG._max_note_size();
        let too_large = "This item is too large to save. Items can be up to 512 KB, not counting attachments.";
        vec![
            ("/ciphers/2/notes", json!("n".repeat(note_limit + 1)), "Import validation errors".into()),
            ("/ciphers/2/passwordHistory", json!([{"password": null}]), "Import validation errors".into()),
            ("/ciphers/2/type", json!(99), "Invalid type".into()),
            ("/ciphers/2/secureNote", Value::Null, "Data missing".into()),
            ("/ciphers/2/secureNote", json!({"field": "x".repeat(MAX_ITEM_BYTES)}), too_large.into()),
        ]
    }

    /// A personal import refused at its last item, for each reason one can
    /// be, leaves every row as it was, its new folder included. Without one
    /// it's saved, whole.
    async fn a_refused_personal_import_changes_nothing(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let mia = mia("import", &conn).await;
        let before = conn.every_row().await;
        for (at, value, refusal) in item_refusals() {
            let mut data = personal_import(&mia);
            put(&mut data, at, value);
            assert_eq!(import_personal(&mia, data, &pool).await, Err(refusal), "{at}");
            same(&before, &conn.every_row().await, at);
        }

        // A database error at each step, the last item's among them.
        for (event, when) in [
            ("INSERT ON folders", "1 = 1"),
            ("INSERT ON ciphers", "NEW.name = 'imported:three'"),
            ("INSERT ON keykeeper_cipher_saves", "1 = 1"),
            ("INSERT ON keykeeper_cipher_creators", "1 = 1"),
            ("INSERT ON folders_ciphers", "1 = 1"),
            ("INSERT ON favorites", "1 = 1"),
            ("INSERT ON archives", "1 = 1"),
        ] {
            let undo = fail(event, when, &conn).await;
            let imported = import_personal(&mia, personal_import(&mia), &pool).await;
            assert_eq!(imported, Err(NOT_IMPORTED.to_owned()), "{event}");
            conn.run(move |conn| conn.batch_execute(&undo)).await.unwrap();
            same(&before, &conn.every_row().await, event);
        }

        assert_eq!(import_personal(&mia, personal_import(&mia), &pool).await, Ok(()));
        let after = conn.every_row().await;
        let expected = [
            "archives",
            "ciphers",
            "favorites",
            "folders",
            "folders_ciphers",
            "keykeeper_cipher_creators",
            "keykeeper_cipher_saves",
            "users",
        ];
        assert_eq!(changed(&before, &after), expected);
        let folder = Folder::find_by_user(&mia.user.uuid, &conn)
            .await
            .into_iter()
            .find(|f| f.name == "imported:folder")
            .expect("the new folder");
        for (name, folder, favorite, archived) in [
            ("one", Some(mia.bills.uuid.clone()), true, false),
            ("two", Some(folder.uuid), false, true),
            ("three", None, false, false),
        ] {
            let items = Cipher::find_owned_by_user(&mia.user.uuid, &conn).await;
            let item = items.iter().find(|i| i.name == format!("imported:{name}")).expect(name);
            assert_eq!(item.get_folder_uuid(&mia.user.uuid, &conn).await, folder, "{name}");
            assert_eq!(item.is_favorite(&mia.user.uuid, &conn).await, favorite, "{name}");
            assert_eq!(item.get_archived_at(&mia.user.uuid, &conn).await.is_some(), archived, "{name}");
            assert_eq!(CipherVersion::saved_by(&item.uuid, &conn).await.as_ref(), Some(&mia.user.uuid), "{name}");
            assert!(CipherVersion::find_by_cipher(&item.uuid, &conn).await.unwrap().is_empty(), "{name}");
        }
    }

    crate::on_each_database!(a_refused_personal_import, 2, a_refused_personal_import_changes_nothing);

    /// An import into an organization, refused for each reason it can be, at
    /// its last item where it can be, would have made a new shared folder:
    /// every row is as it was, that folder's included. Every permission
    /// check is as before. Without one it's saved, whole: each item in the
    /// folders it named, and no others, and members told to sync.
    async fn a_refused_organization_import_changes_nothing(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let team = team(&conn).await;
        let before = conn.every_row().await;
        for (at, value, refusal) in item_refusals() {
            let mut data = team.import();
            put(&mut data, &at.replace("secureNote", "login"), value);
            assert_eq!(team.import_as(&team.owner, data, &pool).await, Err(refusal), "{at}");
            same(&before, &conn.every_row().await, at);
        }

        // What its creator may not do: the same refusals as before.
        let only_team = |data: &mut Value| {
            put(data, "/collections/1", Value::Null);
            data["collectionRelationships"] =
                json!([{"key": 0, "value": 0}, {"key": 1, "value": 0}, {"key": 2, "value": 0}]);
        };
        type Change = fn(&mut Value);
        let not_allowed: [(&str, Change, &str); 3] = [
            (
                "a folder that isn't in the import",
                |data| put(data, "/collectionRelationships/-", json!({"key": 2, "value": 9})),
                "Invalid collection relationship",
            ),
            ("a new shared folder", |_| {}, "The current user isn't allowed to create new collections"),
            (
                "an item outside their folders",
                |data| {
                    data["collectionRelationships"].as_array_mut().unwrap().truncate(2);
                },
                "You don't have permission to import items outside your shared folders",
            ),
        ];
        for (what, change, refusal) in not_allowed {
            let mut data = team.import();
            change(&mut data);
            assert_eq!(team.import_as(&team.creator, data, &pool).await, Err(refusal.to_owned()), "{what}");
            same(&before, &conn.every_row().await, what);
        }
        let mut data = team.import();
        only_team(&mut data);
        put(&mut data, "/collections/0/id", json!(team.other.uuid));
        assert_eq!(
            team.import_as(&team.creator, data, &pool).await,
            Err("The current user isn't allowed to manage this collection".to_owned())
        );
        same(&before, &conn.every_row().await, "a folder they can't create in");

        // A database error at each step. The last is the last item's last
        // link: it's never left in only some of its folders.
        for (event, when) in [
            ("INSERT ON collections", "1 = 1"),
            ("INSERT ON ciphers", "NEW.name = 'imported:three'"),
            ("INSERT ON keykeeper_cipher_saves", "1 = 1"),
            ("INSERT ON keykeeper_cipher_creators", "1 = 1"),
            ("INSERT ON favorites", "1 = 1"),
            ("INSERT ON archives", "1 = 1"),
            ("INSERT ON ciphers_collections", "1 = 1"),
            (
                "INSERT ON ciphers_collections",
                "(SELECT count(*) FROM ciphers_collections l WHERE l.cipher_uuid = NEW.cipher_uuid) = 1",
            ),
        ] {
            // PostgreSQL takes no query in a trigger's condition.
            if when.contains("SELECT") && !conn.is_sqlite().await {
                continue;
            }
            let undo = fail(event, when, &conn).await;
            let imported = team.import_as(&team.owner, team.import(), &pool).await;
            assert_eq!(imported, Err(NOT_IMPORTED.to_owned()), "{event} when {when}");
            conn.run(move |conn| conn.batch_execute(&undo)).await.unwrap();
            same(&before, &conn.every_row().await, event);
        }

        let creator_before = User::find_by_uuid(&team.creator.uuid, &conn).await.unwrap().updated_at;
        assert_eq!(team.import_as(&team.owner, team.import(), &pool).await, Ok(()));
        let after = conn.every_row().await;
        let expected = [
            "archives",
            "ciphers",
            "ciphers_collections",
            "collections",
            "favorites",
            "keykeeper_cipher_creators",
            "keykeeper_cipher_saves",
            "users",
        ];
        assert_eq!(changed(&before, &after), expected);
        let new = Collection::find_by_organization(&team.org.uuid, &conn)
            .await
            .into_iter()
            .find(|c| c.name == "imported:collection")
            .expect("the new shared folder");
        let items = Cipher::find_by_org(&team.org.uuid, &conn).await;
        assert_eq!(items.len(), 4);
        for (name, mut folders) in [
            ("one", vec![team.team.uuid.clone()]),
            ("two", vec![new.uuid.clone()]),
            ("three", vec![team.team.uuid.clone(), new.uuid.clone()]),
        ] {
            let item = items.iter().find(|i| i.name == format!("imported:{name}")).expect(name);
            assert_eq!((item.user_uuid.as_ref(), item.organization_uuid.as_ref()), (None, Some(&team.org.uuid)));
            let mut held = keykeeper_folder_permissions::collections_of(&item.uuid, &conn).await.unwrap();
            held.sort_by_key(ToString::to_string);
            folders.sort_by_key(ToString::to_string);
            assert_eq!(held, folders, "{name}");
            assert_eq!(CipherVersion::saved_by(&item.uuid, &conn).await.as_ref(), Some(&team.owner.uuid), "{name}");
            assert!(CipherVersion::find_by_cipher(&item.uuid, &conn).await.unwrap().is_empty(), "{name}");
        }
        assert!(items.iter().any(|i| i.uuid == team.existing.uuid));
        assert!(
            User::find_by_uuid(&team.creator.uuid, &conn).await.unwrap().updated_at > creator_before,
            "a member of Team's apps hear there's something to sync"
        );

        // And its creator's, into the folder they can create in.
        let mut data = team.import();
        only_team(&mut data);
        assert_eq!(team.import_as(&team.creator, data, &pool).await, Ok(()));
        assert_eq!(Cipher::find_by_org(&team.org.uuid, &conn).await.len(), 7);
    }

    crate::on_each_database!(a_refused_organization_import, 2, a_refused_organization_import_changes_nothing);
}
