use std::collections::{HashMap, HashSet};

use chrono::{NaiveDateTime, Utc};
use num_traits::ToPrimitive;
use rocket::{
    Route,
    form::{Form, FromForm},
    fs::TempFile,
    http::Status,
    serde::json::Json,
};
use serde_json::Value;

use crate::{
    CONFIG,
    api::{self, ApiResult, EmptyResult, JsonResult, Notify, PasswordOrOtpData, UpdateType, core::log_event},
    auth::ClientVersion,
    auth::{Headers, OrgIdGuard, OwnerHeaders},
    crypto,
    db::{
        DbConn, DbPool,
        models::{
            Archive, Attachment, AttachmentId, Cipher, CipherId, Collection, CollectionCipher, CollectionId, EventType,
            Favorite, Folder, FolderCipher, FolderId, History, ItemSave, KeyId, MAX_ITEM_BYTES, MAX_PASSWORD_HISTORY,
            Membership, MembershipType, OrgPolicy, OrgPolicyType, OrganizationId, RepromptType, Send, SignedIn, User,
            UserId, encrypted_size,
            keykeeper_folder_permissions::{Access, Grid, collections_of},
            save_deleted_at,
        },
    },
    util::{NumberOrString, deser_opt_nonempty_str},
};

use super::{
    folders::FolderData,
    keykeeper_two_step::SessionFacts,
    keykeeper_whole_saves::{ArchiveChange, Import, PreparedItem, save_items},
    sends::SIZE_525_MB,
};

/// Keykeeper: what someone who saves an item is told when it was saved
/// somewhere else after their app last read it.
pub const CHANGED_ELSEWHERE: &str = "This item was changed somewhere else while you had it open, so nothing was saved. Copy anything you typed, close it, and open it again.";

pub fn routes() -> Vec<Route> {
    // Note that many routes have an `admin` variant; this seems to be
    // because the stored procedure that upstream Bitwarden uses to determine
    // whether the user can edit a cipher doesn't take into account whether
    // the user is an org owner/admin. The `admin` variant first checks
    // whether the user is an owner/admin of the relevant org, and if so,
    // allows the operation unconditionally.
    //
    // vaultwarden factors in the org owner/admin status as part of
    // determining the write accessibility of a cipher, so most
    // admin/non-admin implementations can be shared.
    routes![
        sync,
        get_ciphers,
        get_cipher,
        get_cipher_admin,
        get_cipher_details,
        post_ciphers,
        put_cipher_admin,
        post_ciphers_admin,
        post_ciphers_create,
        post_ciphers_import,
        get_attachment,
        post_attachment_v2,
        post_attachment_v2_data,
        post_attachment,       // legacy
        post_attachment_admin, // legacy
        post_attachment_share,
        delete_attachment_post,
        delete_attachment_post_admin,
        delete_attachment,
        delete_attachment_admin,
        post_cipher_admin,
        post_cipher_share,
        put_cipher_share,
        put_cipher_share_selected,
        post_cipher,
        post_cipher_partial,
        put_cipher,
        put_cipher_partial,
        delete_cipher_post,
        delete_cipher_post_admin,
        delete_cipher_put,
        delete_cipher_put_admin,
        delete_cipher,
        delete_cipher_admin,
        delete_cipher_selected,
        delete_cipher_selected_post,
        delete_cipher_selected_put,
        delete_cipher_selected_admin,
        delete_cipher_selected_post_admin,
        delete_cipher_selected_put_admin,
        restore_cipher_put,
        restore_cipher_put_admin,
        restore_cipher_selected,
        restore_cipher_selected_admin,
        purge_org_vault,
        purge_personal_vault,
        move_cipher_selected,
        move_cipher_selected_put,
        put_collections2_update,
        post_collections2_update,
        put_collections_update,
        post_collections_update,
        post_collections_admin,
        put_collections_admin,
        archive_cipher_put,
        archive_cipher_selected,
        unarchive_cipher_put,
        unarchive_cipher_selected,
    ]
}

pub async fn purge_trashed_ciphers(pool: DbPool) {
    debug!("Purging trashed ciphers");
    if let Ok(conn) = pool.get().await {
        Cipher::purge_trash(&conn).await;
    } else {
        error!("Failed to get DB connection while purging trashed ciphers");
    }
}

#[derive(FromForm, Default)]
struct SyncData {
    #[field(name = "excludeDomains")]
    exclude_domains: bool, // Default: 'false'
}

#[get("/sync?<data..>")]
async fn sync(
    data: SyncData,
    headers: Headers,
    session: SessionFacts,
    client_version: Option<ClientVersion>,
    conn: DbConn,
) -> JsonResult {
    // Keykeeper: nothing of the vault for a session held back until its person
    // does one thing first (keykeeper_hold).
    if let Some(held_back) = api::core::keykeeper_hold::sync(&headers, session.sso_org.as_ref(), &conn).await? {
        return Ok(held_back);
    }
    let user_json = headers.user.to_json(&conn).await.map_err(api::identity::try_again)?;

    // Get all ciphers which are visible by the user
    let mut ciphers = Cipher::find_by_user_visible(&headers.user.uuid, &conn).await;

    // Filter out SSH keys if the client version is less than 2024.12.0
    let show_ssh_keys = if let Some(client_version) = client_version {
        let ver_match = semver::VersionReq::parse(">=2024.12.0").unwrap();
        ver_match.matches(&client_version.0)
    } else {
        false
    };
    if !show_ssh_keys {
        ciphers.retain(|c| c.atype != 5);
    }

    let cipher_sync_data = CipherSyncData::new(&headers.user.uuid, CipherSyncType::User, &conn).await?;

    // Lets generate the ciphers_json using all the gathered info
    let mut ciphers_json = Vec::with_capacity(ciphers.len());
    for c in ciphers {
        ciphers_json.push(
            c.to_json(&headers.host, &headers.user.uuid, Some(&cipher_sync_data), CipherSyncType::User, &conn).await?,
        );
    }

    let collections = Collection::find_by_user_uuid(headers.user.uuid.clone(), &conn).await;
    let mut collections_json = Vec::with_capacity(collections.len());
    for c in collections {
        collections_json.push(c.to_json_details(&headers.user.uuid, Some(&cipher_sync_data), &conn).await);
    }

    let folders_json: Vec<Value> =
        Folder::find_by_user(&headers.user.uuid, &conn).await.iter().map(Folder::to_json).collect();

    let sends_json: Vec<Value> =
        Send::find_by_user(&headers.user.uuid, &conn).await.iter().map(Send::to_json).collect();

    let policies_json: Vec<Value> =
        OrgPolicy::find_confirmed_by_user(&headers.user.uuid, &conn).await?.iter().map(OrgPolicy::to_json).collect();

    let policies_new_json: Vec<Value> = OrgPolicy::find_accepted_and_confirmed_by_user(&headers.user.uuid, &conn)
        .await?
        .iter()
        .map(OrgPolicy::to_json)
        .collect();

    let domains_json = if data.exclude_domains {
        Value::Null
    } else {
        api::core::get_eq_domains(&headers, true).into_inner()
    };

    Ok(Json(json!({
        "profile": user_json,
        "folders": folders_json,
        "collections": collections_json,
        "policies": policies_json,
        "policiesNew": policies_new_json,
        "ciphers": ciphers_json,
        "domains": domains_json,
        "sends": sends_json,
        "userDecryption": user_decryption(&headers.user),
        "object": "sync"
    })))
}

/// How the person's own key is unlocked, as the sync says it. Keykeeper: by
/// itself, so the sync of someone who has to choose their own master password
/// first says the same (keykeeper_given_password).
pub fn user_decryption(user: &User) -> Value {
    // This is very similar to the userDecryptionOptions sent in connect/token,
    // but as of 2025-12-19 they're both using different casing conventions.
    let has_master_password = !user.password_hash.is_empty();
    let master_password_unlock = if has_master_password {
        json!({
            "kdf": {
                "kdfType": user.client_kdf_type,
                "iterations": user.client_kdf_iter,
                "memory": user.client_kdf_memory,
                "parallelism": user.client_kdf_parallelism
            },
            // This field is named inconsistently and will be removed and replaced by the "wrapped" variant in the apps.
            // https://github.com/bitwarden/android/blob/release/2025.12-rc41/network/src/main/kotlin/com/bitwarden/network/model/MasterPasswordUnlockDataJson.kt#L22-L26
            "masterKeyEncryptedUserKey": user.akey,
            "masterKeyWrappedUserKey": user.akey,
            "salt": user.email
        })
    } else {
        Value::Null
    };
    json!({
        "masterPasswordUnlock": master_password_unlock,
        "userKeyId": user.key_id,
    })
}

#[get("/ciphers")]
async fn get_ciphers(headers: Headers, conn: DbConn) -> JsonResult {
    let ciphers = Cipher::find_by_user_visible(&headers.user.uuid, &conn).await;
    let cipher_sync_data = CipherSyncData::new(&headers.user.uuid, CipherSyncType::User, &conn).await?;

    let mut ciphers_json = Vec::with_capacity(ciphers.len());
    for c in ciphers {
        ciphers_json.push(
            c.to_json(&headers.host, &headers.user.uuid, Some(&cipher_sync_data), CipherSyncType::User, &conn).await?,
        );
    }

    Ok(Json(json!({
      "data": ciphers_json,
      "object": "list",
      "continuationToken": null
    })))
}

#[get("/ciphers/<cipher_id>")]
async fn get_cipher(cipher_id: CipherId, headers: Headers, conn: DbConn) -> JsonResult {
    let Some(cipher) = Cipher::find_by_uuid(&cipher_id, &conn).await else {
        err!("Cipher doesn't exist")
    };

    if !cipher.is_accessible_to_user(&headers.user.uuid, &conn).await {
        err!("Cipher is not owned by user")
    }

    Ok(Json(cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, &conn).await?))
}

#[get("/ciphers/<cipher_id>/admin")]
async fn get_cipher_admin(cipher_id: CipherId, headers: Headers, conn: DbConn) -> JsonResult {
    // TODO: Implement this correctly
    get_cipher(cipher_id, headers, conn).await
}

#[get("/ciphers/<cipher_id>/details")]
async fn get_cipher_details(cipher_id: CipherId, headers: Headers, conn: DbConn) -> JsonResult {
    get_cipher(cipher_id, headers, conn).await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CipherData {
    // Id is optional as it is included only in bulk share
    pub id: Option<CipherId>,
    // Folder id is not included in import
    #[serde(default, deserialize_with = "deser_opt_nonempty_str")]
    pub folder_id: Option<FolderId>,
    // TODO: Some of these might appear all the time, no need for Option
    #[serde(alias = "organizationID")]
    pub organization_id: Option<OrganizationId>,

    key: Option<String>,

    pub encrypted_for: UserId, // Added in web-v2025.6.0
    // Added in web-v2025.8.1, Optional for compat
    pub encrypted_by_key_id: Option<KeyId>,

    /*
    Login = 1,
    SecureNote = 2,
    Card = 3,
    Identity = 4,
    SshKey = 5
    BankAccount = 6
    DriversLicense = 7
    Passport = 8
    */
    pub r#type: i32,
    pub name: String,
    pub notes: Option<String>,
    fields: Option<Value>,

    // Only one of these should exist, depending on type
    login: Option<Value>,
    secure_note: Option<Value>,
    card: Option<Value>,
    identity: Option<Value>,
    ssh_key: Option<Value>,
    bank_account: Option<Value>,
    drivers_license: Option<Value>,
    passport: Option<Value>,

    favorite: Option<bool>,
    reprompt: Option<i32>,

    pub password_history: Option<Value>,

    // These are used during key rotation
    // 'Attachments' is unused, contains map of {id: filename}
    #[allow(dead_code)]
    attachments: Option<Value>,
    attachments2: Option<HashMap<AttachmentId, Attachments2Data>>,

    // The revision datetime (in ISO 8601 format) of the client's local copy
    // of the cipher. This is used to prevent a client from updating a cipher
    // when it doesn't have the latest version, as that can result in data
    // loss. It's not an error when no value is provided; this can happen
    // when using older client versions, or if the operation doesn't involve
    // updating an existing cipher.
    last_known_revision_date: Option<String>,
    archived_date: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PartialCipherData {
    #[serde(default, deserialize_with = "deser_opt_nonempty_str")]
    folder_id: Option<FolderId>,
    favorite: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Attachments2Data {
    file_name: String,
    key: String,
}

/// Called when an org admin clones an org cipher.
#[post("/ciphers/admin", data = "<data>")]
async fn post_ciphers_admin(data: Json<ShareCipherData>, headers: Headers, conn: DbConn, nt: Notify<'_>) -> JsonResult {
    post_ciphers_create(data, headers, conn, nt).await
}

/// Called when creating a new org-owned cipher, or cloning a cipher (whether
/// user- or org-owned). When cloning a cipher to a user-owned cipher,
/// `organizationId` is null.
#[post("/ciphers/create", data = "<data>")]
pub(super) async fn post_ciphers_create(
    data: Json<ShareCipherData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    let mut data: ShareCipherData = data.into_inner();

    if data.cipher.encrypted_for != headers.user.uuid {
        err_code!("Invalid user cipher", Status::UnprocessableEntity.code);
    }

    // This check is usually only needed in update_cipher_from_data(), but we
    // need it here as well to avoid creating an empty cipher in the call to
    // cipher.save() below.
    // Keykeeper: nothing is saved before the item is, whole (below), but it's
    // still refused here first, with the same message.
    enforce_personal_ownership_policy(Some(&data.cipher), &headers, &conn).await?;

    // Keykeeper: the new item is saved once everything is checked, with its
    // links to its shared folders, in one transaction, or not at all
    // (DESIGN.md, "Saving an item: everything or nothing"). Upstream saved an
    // empty item first and deleted it if the rest failed, so when the delete
    // failed too, it left an item no app could open, which kept its owner from
    // changing their key.
    let mut cipher = Cipher::new(data.cipher.r#type, data.cipher.name.clone());
    cipher.user_uuid = Some(headers.user.uuid.clone());

    // When cloning a cipher, the Bitwarden clients seem to set this field
    // based on the cipher being cloned (when creating a new cipher, it's set
    // to null as expected). However, `cipher.created_at` is initialized to
    // the current time, so the stale data check will end up failing down the
    // line. Since this function only creates new ciphers (whether by cloning
    // or otherwise), we can just ignore this field entirely.
    data.cipher.last_known_revision_date = None;

    let cipher = share_cipher(cipher, data, &headers, &conn, &nt, ItemSave::New).await?;
    Ok(Json(cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, &conn).await?))
}

/// Called when creating a new user-owned cipher.
#[post("/ciphers", data = "<data>")]
pub(super) async fn post_ciphers(data: Json<CipherData>, headers: Headers, conn: DbConn, nt: Notify<'_>) -> JsonResult {
    let mut data: CipherData = data.into_inner();

    if data.encrypted_for != headers.user.uuid {
        err_code!("Invalid user cipher", Status::UnprocessableEntity.code);
    }

    if let Some(cipher_key_id) = &data.encrypted_by_key_id
        && let Some(user_key_id) = &headers.user.key_id
        && cipher_key_id != user_key_id
    {
        err_code!("Invalid key cipher", Status::UnprocessableEntity.code);
    }

    // The web/browser clients set this field to null as expected, but the
    // mobile clients seem to set the invalid value `0001-01-01T00:00:00`,
    // which results in a warning message being logged. This field isn't
    // needed when creating a new cipher, so just ignore it unconditionally.
    data.last_known_revision_date = None;

    let mut cipher = Cipher::new(data.r#type, data.name.clone());
    update_cipher_from_data(&mut cipher, data, &headers, None, &conn, &nt, UpdateType::SyncCipherCreate, ItemSave::New)
        .await?;

    Ok(Json(cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, &conn).await?))
}

/// Enforces the personal ownership policy on user-owned ciphers, if applicable.
/// A non-owner/admin user belonging to an org with the personal ownership policy
/// enabled isn't allowed to create new user-owned ciphers or modify existing ones
/// (that were created before the policy was applicable to the user). The user is
/// allowed to delete or share such ciphers to an org, however.
///
/// Ref: https://bitwarden.com/help/article/policies/#personal-ownership
async fn enforce_personal_ownership_policy(data: Option<&CipherData>, headers: &Headers, conn: &DbConn) -> EmptyResult {
    if data.is_none() || data.unwrap().organization_id.is_none() {
        let user_id = &headers.user.uuid;
        let policy_type = OrgPolicyType::PersonalOwnership;
        if OrgPolicy::is_applicable_to_user(user_id, policy_type, None, conn).await? {
            err!("Due to an Enterprise Policy, you are restricted from saving items to your personal vault.")
        }
    }
    Ok(())
}

// Keykeeper: upstream's `update_cipher_from_data` in its parts, in its order:
// what it checks before it changes anything stored (`check_cipher_data`),
// the attachments it changes (`changed_attachments`), and the changes to the
// item's fields, with their checks (`set_cipher_data`). Below them,
// `prepare_item` readies an item with them, which is saved in one transaction
// (keykeeper_whole_saves): by itself (`update_cipher_from_data`), with the
// others of a bulk move, or with an import's or a key change's
// (`prepare_cipher_from_data`). See DESIGN.md, "Key changes and imports:
// everything or nothing" and "Saving an item: everything or nothing".

// Keykeeper: `save` says what the save does to the item's history
// (keykeeper_cipher_versions): a new item, an edit of an existing one, or the
// same contents under a rotated key. Sets whose the item is, and says whether
// it's moving into an organization, and what the save does to its history.
async fn check_cipher_data(
    cipher: &mut Cipher,
    data: &CipherData,
    headers: &Headers,
    shared_to_collections: Option<&[CollectionId]>,
    conn: &DbConn,
    ut: &UpdateType,
    save: &ItemSave,
) -> ApiResult<(bool, History)> {
    // Keykeeper: a key change saves nothing new, only what's there already,
    // encrypted again (DESIGN.md, "Key changes and imports").
    if !matches!(save, ItemSave::Rotation) {
        enforce_personal_ownership_policy(Some(data), headers, conn).await?;
    }

    // Check that the client isn't updating an existing cipher with stale data.
    // And only perform this check when not importing ciphers, else the date/time check will fail.
    // Keykeeper: a key change sends no updates either, but must never replace
    // an edit made on another device with this one's older copy.
    if (*ut != UpdateType::None || matches!(save, ItemSave::Rotation))
        && let Some(dt) = &data.last_known_revision_date
    {
        match NaiveDateTime::parse_from_str(dt, "%+") {
            // ISO 8601 format
            Err(err) => warn!("Error parsing LastKnownRevisionDate '{}': {err}", dt.escape_debug()),
            Ok(dt) if cipher.updated_at.signed_duration_since(dt).num_seconds() > 1 => {
                // Keykeeper: what someone who pressed Save can do about it. The
                // apps show it as it is. A key change has nothing typed to keep.
                if matches!(save, ItemSave::Rotation) {
                    err!("The client copy of this cipher is out of date. Resync the client and try again.")
                }
                err!(CHANGED_ELSEWHERE)
            }
            Ok(_) => (),
        }
    }

    if cipher.organization_uuid.is_some() && cipher.organization_uuid != data.organization_id {
        err!("Organization mismatch. Please resync the client before updating the cipher")
    }

    // Keykeeper: someone who can't see an item's passwords can't change its
    // websites, since autofill sends the password where they point. Our apps
    // send them back exactly as stored, encrypted, so a change shows here
    // even though the addresses don't (DESIGN.md, "Folders and permissions").
    // Every edit, a bulk move's included, which sends no update of its own;
    // by the stored item's type, never the request's, which a login sent as
    // another type would otherwise slip past.
    if matches!(save, ItemSave::Edit)
        && cipher.atype == 1
        && let Some(org_id) = cipher.organization_uuid.clone()
    {
        let access = Access::in_org(&headers.user.uuid, &org_id, conn).await?;
        let held = collections_of(&cipher.uuid, conn).await?;
        let item = access.for_item(&org_id, &held).unwrap_or(Grid::NONE);
        let stored: Value = serde_json::from_str(&cipher.data).unwrap_or(Value::Null);
        if !item.see_passwords && websites(&stored) != websites(data.login.as_ref().unwrap_or(&Value::Null)) {
            err!("You can't see this item's passwords, so you can't change its websites.")
        }
    }

    if let Some(note) = &data.notes {
        let max_note_size = CONFIG._max_note_size();
        if note.len() > max_note_size {
            err!(format!("The field Notes exceeds the maximum encrypted value length of {max_note_size} characters."))
        }
    }

    // Check if this cipher is being transferred from a personal to an organization vault
    let transfer_cipher = cipher.organization_uuid.is_none() && data.organization_id.is_some();

    // Keykeeper: the item as it's stored before this edit, kept as a past
    // version if the edit changes it, or forgotten when a personal item moves
    // into an organization (DESIGN.md, "Item history").
    let history = History::of(save, cipher, transfer_cipher);

    if let Some(org_id) = data.organization_id.clone() {
        match Membership::find_confirmed_by_user_and_org(&headers.user.uuid, &org_id, conn).await {
            None => err!("You don't have permission to add item to organization"),
            Some(member) => {
                // Keykeeper: no new shared item, and no item moved into it,
                // for an organization whose plan has ended. Its items can
                // still be edited (DESIGN.md, "What happens when payment stops").
                if matches!(save, ItemSave::New) || transfer_cipher {
                    super::keykeeper_plan_limits::refuse_if_ended(&org_id, conn).await?;
                }
                // A non-empty list of collections implies the caller already validated the user's write
                // access to them, so we can move the cipher into the organization on that basis.
                // Write access to the cipher itself only counts when it already belongs to this organization.
                if shared_to_collections.is_some_and(|cols| !cols.is_empty())
                    || member.has_full_access()
                    || (!transfer_cipher && cipher.is_write_accessible_to_user(&headers.user.uuid, conn).await)
                {
                    cipher.organization_uuid = Some(org_id);
                    // After some discussion in PR #1329 re-added the user_uuid = None again.
                    // TODO: Audit/Check the whole save/update cipher chain.
                    // Upstream uses the user_uuid to allow a cipher added by a user to an org to still allow the user to view/edit the cipher
                    // even when the user has hide-passwords configured as there policy.
                    // Removing the line below would fix that, but we have to check which effect this would have on the rest of the code.
                    cipher.user_uuid = None;
                } else {
                    err!("You don't have permission to add cipher directly to organization")
                }
            }
        }
    } else {
        cipher.user_uuid = Some(headers.user.uuid.clone());
    }

    if let Some(ref folder_id) = data.folder_id
        && Folder::find_by_uuid_and_user(folder_id, &headers.user.uuid, conn).await.is_none()
    {
        err!("Invalid folder", "Folder does not exist or belongs to another user");
    }

    Ok((transfer_cipher, history))
}

// Keykeeper: the item's attachments with the names and keys a save gives
// them, not saved yet.
async fn changed_attachments(
    cipher: &Cipher,
    attachments2: Option<HashMap<AttachmentId, Attachments2Data>>,
    conn: &DbConn,
    save: &ItemSave,
) -> ApiResult<Vec<Attachment>> {
    let mut changed = Vec::new();

    // Modify attachments name and keys when rotating
    if let Some(attachments) = attachments2 {
        for (id, attachment) in attachments {
            let Some(mut saved_att) = Attachment::find_by_id(&id, conn).await else {
                // Warn and continue here.
                // A missing attachment means it was removed via an other client.
                // Also the Desktop Client supports removing attachments and save an update afterwards.
                // Bitwarden it self ignores these mismatches server side.
                warn!("Attachment {} doesn't exist", id.escape_debug());
                continue;
            };

            if saved_att.cipher_uuid != cipher.uuid {
                // Keykeeper: stopping here would leave the item's other
                // attachments under the old key, so a key change is refused.
                if matches!(save, ItemSave::Rotation) {
                    err!("Attachment is not owned by the cipher")
                }
                // Warn and break here since cloning ciphers provides attachment data but will not be cloned.
                // If we error out here it will break the whole cloning and causes empty ciphers to appear.
                warn!("Attachment is not owned by the cipher");
                break;
            }

            saved_att.akey = Some(attachment.key);
            saved_att.file_name = attachment.file_name;

            changed.push(saved_att);
        }
    }

    Ok(changed)
}

// Keykeeper: changes the item's fields to `data`'s, once its type, its type's
// data, and its size are checked. Nothing is saved.
fn set_cipher_data(cipher: &mut Cipher, data: CipherData, save: &ItemSave) -> EmptyResult {
    // Cleanup cipher data, like removing the 'Response' key.
    // This key is somewhere generated during Javascript so no way for us this fix this.
    // Also, upstream only retrieves keys they actually want to store, and thus skip the 'Response' key.
    // We do not mind which data is in it, the keep our model more flexible when there are upstream changes.
    // But, we at least know we do not need to store and return this specific key.
    fn clean_cipher_data(mut json_data: Value) -> Value {
        if let Some(items) = json_data.as_array_mut() {
            for item in items.iter_mut().filter_map(Value::as_object_mut) {
                item.remove("response");
            }
        }
        json_data
    }

    // Keykeeper: the largest the item may be, from its size as it's stored.
    let max_bytes = save.max_bytes(encrypted_size(cipher));

    let type_data_opt = match data.r#type {
        1 => data.login,
        2 => data.secure_note,
        3 => data.card,
        4 => data.identity,
        5 => data.ssh_key,
        6 => data.bank_account,
        7 => data.drivers_license,
        8 => data.passport,
        _ => err!("Invalid type"),
    };

    let type_data = if let Some(mut data) = type_data_opt {
        // Remove the 'Response' key from the base object.
        if let Some(data_obj) = data.as_object_mut() {
            data_obj.remove("response");
        }
        // Remove the 'Response' key from every Uri.
        if data["uris"].is_array() {
            data["uris"] = clean_cipher_data(data["uris"].clone());
        }
        data
    } else {
        err!("Data missing")
    };

    cipher.key = data.key;
    cipher.name = data.name;
    cipher.notes = data.notes;
    cipher.fields = data.fields.map(|f| clean_cipher_data(f).to_string());
    cipher.data = type_data.to_string();
    // Keykeeper: at most MAX_PASSWORD_HISTORY entries, newest first as apps send them.
    cipher.password_history = data.password_history.map(|mut f| {
        if let Some(entries) = f.as_array_mut() {
            entries.truncate(MAX_PASSWORD_HISTORY);
        }
        f.to_string()
    });
    cipher.reprompt = data.reprompt.filter(|r| *r == RepromptType::None as i32 || *r == RepromptType::Password as i32);

    // Keykeeper: no item over MAX_ITEM_BYTES encrypted (attachments are
    // stored apart), or a little over it on a key change (ItemSave::max_bytes),
    // which doesn't say which item it is: the server can't read its name.
    if encrypted_size(cipher) > max_bytes {
        let kb = MAX_ITEM_BYTES / 1024;
        err!(if matches!(save, ItemSave::Rotation) {
            format!(
                "One of your items is too large to encrypt with a new key, so nothing was changed. Items can be up to {kb} KB, not counting attachments."
            )
        } else {
            format!("This item is too large to save. Items can be up to {kb} KB, not counting attachments.")
        })
    }
    Ok(())
}

// Keykeeper: an item checked and changed as `update_cipher_from_data` checks
// and changes it, in upstream's order, with nothing saved: whether it's
// moving into an organization (or is a new item of one), and the item with
// everything its save writes. `ut` is the update the save sends, which
// decides some checks, as upstream's did.
async fn prepare_item(
    mut cipher: Cipher,
    mut data: CipherData,
    headers: &Headers,
    shared_to_collections: Option<&[CollectionId]>,
    conn: &DbConn,
    ut: &UpdateType,
    save: ItemSave,
) -> ApiResult<(bool, PreparedItem)> {
    let (transfer_cipher, history) =
        check_cipher_data(&mut cipher, &data, headers, shared_to_collections, conn, ut, &save).await?;
    let attachments = changed_attachments(&cipher, data.attachments2.take(), conn, &save).await?;
    let (folder, favorite) = (data.folder_id.take(), data.favorite);
    let archived = ArchiveChange::of(data.archived_date.take());
    set_cipher_data(&mut cipher, data, &save)?;
    Ok((
        transfer_cipher,
        PreparedItem {
            cipher,
            history,
            attachments,
            folder,
            favorite,
            archived,
            collections: Vec::new(),
        },
    ))
}

// Keykeeper: an item ready to be saved in one transaction with an import's or
// a key change's others (keykeeper_whole_saves), checked and changed as
// `prepare_item` does. It sends no updates, as an import and a key change
// never do.
pub(super) async fn prepare_cipher_from_data(
    cipher: Cipher,
    data: CipherData,
    headers: &Headers,
    shared_to_collections: Option<&[CollectionId]>,
    conn: &DbConn,
    save: ItemSave,
) -> ApiResult<PreparedItem> {
    Ok(prepare_item(cipher, data, headers, shared_to_collections, conn, &UpdateType::None, save).await?.1)
}

#[expect(clippy::too_many_arguments, reason = "Upstream's arguments, plus what the save does to history")]
pub async fn update_cipher_from_data(
    cipher: &mut Cipher,
    data: CipherData,
    headers: &Headers,
    shared_to_collections: Option<Vec<CollectionId>>,
    conn: &DbConn,
    nt: &Notify<'_>,
    ut: UpdateType,
    save: ItemSave,
) -> EmptyResult {
    // Keykeeper: upstream's checks and changes, in its order (above), and then
    // the item, its files' names and keys, its history, its folder, favorite,
    // and archived date, and its links to the shared folders it's put in,
    // saved in one transaction, or nothing. Upstream saved the files before it
    // checked the rest, and linked the shared folders before that (DESIGN.md,
    // "Saving an item: everything or nothing").
    let (transfer_cipher, mut item) =
        prepare_item(cipher.clone(), data, headers, shared_to_collections.as_deref(), conn, &ut, save).await?;
    item.collections = shared_to_collections.clone().unwrap_or_default();
    let into = item.cipher.organization_uuid.clone().filter(|_| transfer_cipher);
    let now = Utc::now().naive_utc();
    item.cipher.updated_at = now;
    let saved = item.cipher.clone();
    // Keykeeper: a personal item is under its owner's key, so it's saved only
    // if this session hasn't ended since it signed in (keykeeper_stale_saves).
    let signed_in = saved.organization_uuid.is_none().then(|| SignedIn::of(&headers.user));
    save_items(vec![item], &headers.user.uuid, signed_in.as_ref(), into.into_iter().collect(), now, conn).await?;
    *cipher = saved;
    told_of_save(cipher, transfer_cipher, headers, shared_to_collections, conn, nt, ut).await;
    Ok(())
}

// Keykeeper: what a save of an item tells others, once it's saved, and not if
// it isn't: the revision dates of everyone upstream's writes moved them for
// (the members of each shared folder it's put in, everyone who reaches the
// item, and the saver), then the organization's event and the notification,
// as upstream sent them.
async fn told_of_save(
    cipher: &Cipher,
    transfer_cipher: bool,
    headers: &Headers,
    shared_to_collections: Option<Vec<CollectionId>>,
    conn: &DbConn,
    nt: &Notify<'_>,
    ut: UpdateType,
) {
    for collection in shared_to_collections.iter().flatten() {
        CollectionCipher::update_users_revision(collection, conn).await;
    }
    let reached = cipher.update_users_revision(conn).await;
    User::update_uuid_revision(&headers.user.uuid, conn).await;

    if ut != UpdateType::None {
        // Only log events for organizational ciphers
        if let Some(org_id) = &cipher.organization_uuid {
            let event_type = match (&ut, transfer_cipher) {
                (UpdateType::SyncCipherCreate, true) => EventType::CipherCreated,
                (UpdateType::SyncCipherUpdate, true) => EventType::CipherShared,
                (_, _) => EventType::CipherUpdated,
            };

            log_event(event_type, &cipher.uuid, org_id, &headers.user.uuid, headers.device.atype, &headers.ip.ip, conn)
                .await;
        }
        nt.send_cipher_update(ut, cipher, &reached, &headers.device, shared_to_collections, conn).await;
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ImportData {
    ciphers: Vec<CipherData>,
    folders: Vec<FolderData>,
    folder_relationships: Vec<RelationsData>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RelationsData {
    // Cipher id
    key: usize,
    // Folder id
    value: usize,
}

#[post("/ciphers/import", data = "<data>")]
pub(super) async fn post_ciphers_import(
    data: Json<ImportData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    enforce_personal_ownership_policy(None, &headers, &conn).await?;

    let data: ImportData = data.into_inner();

    // Validate the import before continuing
    // Bitwarden does not process the import if there is one item invalid.
    // Since we check for the size of the encrypted note length, we need to do that here to pre-validate it.
    // TODO: See if we can optimize the whole cipher adding/importing and prevent duplicate code and checks.
    Cipher::validate_cipher_data(&data.ciphers)?;

    // Read and create the folders
    let existing_folders: HashSet<Option<FolderId>> =
        Folder::find_by_user(&headers.user.uuid, &conn).await.into_iter().map(|f| Some(f.uuid)).collect();
    // Keykeeper: the new folders and the items are saved together once every item is checked, or not at all
    // (keykeeper_whole_saves; DESIGN.md, "Key changes and imports: everything or nothing").
    let mut import = Import::default();
    let mut folders: Vec<FolderId> = Vec::with_capacity(data.folders.len());
    for folder in data.folders {
        let folder_id = if existing_folders.contains(&folder.id) {
            folder.id.unwrap()
        } else {
            let new_folder = Folder::new(headers.user.uuid.clone(), folder.name);
            let folder_id = new_folder.uuid.clone();
            import.folders.push(new_folder);
            folder_id
        };

        folders.push(folder_id);
    }

    // Read the relations between folders and ciphers
    // Ciphers can only be in one folder at the same time
    let mut relations_map = HashMap::with_capacity(data.folder_relationships.len());
    for relation in data.folder_relationships {
        relations_map.insert(relation.key, relation.value);
    }

    // Read and create the ciphers
    for (index, mut cipher_data) in data.ciphers.into_iter().enumerate() {
        let folder_id = relations_map.get(&index).and_then(|i| folders.get(*i).cloned());
        // Keykeeper: one of their folders or a new one, which isn't saved yet, so it's set once the item is checked.
        cipher_data.folder_id = None;
        // A personal import always creates personal ciphers, the organization ID is ignored instead of rejected
        // Upstream: https://github.com/bitwarden/server/blob/b06b81c1fb33ce9c9872b96397ba2b4d879b66af/src/Api/Tools/Controllers/ImportCiphersController.cs#L58
        cipher_data.organization_id = None;

        let cipher = Cipher::new(cipher_data.r#type, cipher_data.name.clone());
        let mut item = prepare_cipher_from_data(cipher, cipher_data, &headers, None, &conn, ItemSave::New).await?;
        item.folder = folder_id;
        import.items.push(item);
    }
    // Keykeeper: under the importer's key, so saved only if this session hasn't ended since it signed in
    // (keykeeper_stale_saves).
    import.signed_in = Some(SignedIn::of(&headers.user));
    import.save(&headers.user.uuid, &conn).await?;

    // Keykeeper: the import is saved, so this only logs a failure: an error here would have it imported again.
    let mut user = headers.user;
    if let Err(e) = user.update_revision(&conn).await {
        warn!("Couldn't tell {}'s apps to sync after an import: {e:#?}", user.uuid);
    }
    nt.send_user_update(UpdateType::SyncVault, &user, headers.device.push_uuid.as_ref(), &conn).await;

    Ok(())
}

/// Called when an org admin modifies an existing org cipher.
#[put("/ciphers/<cipher_id>/admin", data = "<data>")]
async fn put_cipher_admin(
    cipher_id: CipherId,
    data: Json<CipherData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    // Only organization ciphers can be edited here, put_cipher() rejects an organization ID that isn't the cipher's
    if data.organization_id.is_none() {
        err_code!("Resource not found.", "Cipher is not an organization cipher", Status::NotFound.code);
    }

    put_cipher(cipher_id, data, headers, conn, nt).await
}

#[post("/ciphers/<cipher_id>/admin", data = "<data>")]
async fn post_cipher_admin(
    cipher_id: CipherId,
    data: Json<CipherData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    put_cipher_admin(cipher_id, data, headers, conn, nt).await
}

#[post("/ciphers/<cipher_id>", data = "<data>")]
async fn post_cipher(
    cipher_id: CipherId,
    data: Json<CipherData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    put_cipher(cipher_id, data, headers, conn, nt).await
}

/// Keykeeper: a login's websites as stored: each one's encrypted address and
/// checksum, and how it's matched. Missing and empty are the same.
fn websites(login: &Value) -> Vec<(Value, Value, Value)> {
    let part = |uri: &Value, names: &[&str]| {
        names.iter().find_map(|n| uri.get(*n)).cloned().filter(|v| !v.is_null()).unwrap_or(Value::Null)
    };
    login
        .get("uris")
        .or_else(|| login.get("Uris"))
        .and_then(Value::as_array)
        .map(|uris| {
            uris.iter()
                .map(|u| {
                    (part(u, &["uri", "Uri"]), part(u, &["uriChecksum", "UriChecksum"]), part(u, &["match", "Match"]))
                })
                .collect()
        })
        .unwrap_or_default()
}

#[put("/ciphers/<cipher_id>", data = "<data>")]
async fn put_cipher(
    cipher_id: CipherId,
    data: Json<CipherData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    let data: CipherData = data.into_inner();

    let Some(mut cipher) = Cipher::find_by_uuid(&cipher_id, &conn).await else {
        err!("Cipher doesn't exist")
    };

    // TODO: Check if only the folder ID or favorite status is being changed.
    // These are per-user properties that technically aren't part of the
    // cipher itself, so the user shouldn't need write access to change these.
    // Interestingly, upstream Bitwarden doesn't properly handle this either.

    if !cipher.is_write_accessible_to_user(&headers.user.uuid, &conn).await {
        err!("Cipher is not write accessible")
    }

    // Moving a cipher into an organization is only possible through the share endpoints
    if cipher.organization_uuid != data.organization_id {
        err!("Organization mismatch. Please resync the client before updating the cipher")
    }

    update_cipher_from_data(
        &mut cipher,
        data,
        &headers,
        None,
        &conn,
        &nt,
        UpdateType::SyncCipherUpdate,
        ItemSave::Edit,
    )
    .await?;

    Ok(Json(cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, &conn).await?))
}

#[post("/ciphers/<cipher_id>/partial", data = "<data>")]
async fn post_cipher_partial(
    cipher_id: CipherId,
    data: Json<PartialCipherData>,
    headers: Headers,
    conn: DbConn,
) -> JsonResult {
    put_cipher_partial(cipher_id, data, headers, conn).await
}

// Only update the folder and favorite for the user, since this cipher is read-only
#[put("/ciphers/<cipher_id>/partial", data = "<data>")]
async fn put_cipher_partial(
    cipher_id: CipherId,
    data: Json<PartialCipherData>,
    headers: Headers,
    conn: DbConn,
) -> JsonResult {
    let data: PartialCipherData = data.into_inner();

    let Some(cipher) = Cipher::find_by_uuid(&cipher_id, &conn).await else {
        err!("Cipher does not exist")
    };

    if !cipher.is_accessible_to_user(&headers.user.uuid, &conn).await {
        err!("Cipher does not exist", "Cipher is not accessible for the current user")
    }

    if let Some(ref folder_id) = data.folder_id
        && Folder::find_by_uuid_and_user(folder_id, &headers.user.uuid, &conn).await.is_none()
    {
        err!("Invalid folder", "Folder does not exist or belongs to another user");
    }

    // Move cipher
    cipher.move_to_folder(data.folder_id.clone(), &headers.user.uuid, &conn).await?;
    // Update favorite
    cipher.set_favorite(Some(data.favorite), &headers.user.uuid, &conn).await?;

    Ok(Json(cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, &conn).await?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CollectionsAdminData {
    #[serde(alias = "CollectionIds")]
    collection_ids: Vec<CollectionId>,
}

#[put("/ciphers/<cipher_id>/collections_v2", data = "<data>")]
async fn put_collections2_update(
    cipher_id: CipherId,
    data: Json<CollectionsAdminData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    post_collections2_update(cipher_id, data, headers, conn, nt).await
}

#[post("/ciphers/<cipher_id>/collections_v2", data = "<data>")]
async fn post_collections2_update(
    cipher_id: CipherId,
    data: Json<CollectionsAdminData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    let cipher_details = post_collections_update(cipher_id, data, headers, conn, nt).await?;
    Ok(Json(json!({ // AttachmentUploadDataResponseModel
        "object": "optionalCipherDetails",
        "unavailable": false,
        "cipher": *cipher_details
    })))
}

#[put("/ciphers/<cipher_id>/collections", data = "<data>")]
async fn put_collections_update(
    cipher_id: CipherId,
    data: Json<CollectionsAdminData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    post_collections_update(cipher_id, data, headers, conn, nt).await
}

#[post("/ciphers/<cipher_id>/collections", data = "<data>")]
async fn post_collections_update(
    cipher_id: CipherId,
    data: Json<CollectionsAdminData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    let data: CollectionsAdminData = data.into_inner();

    let Some(cipher) = Cipher::find_by_uuid(&cipher_id, &conn).await else {
        err!("Cipher doesn't exist")
    };

    let Some(ref org_uuid) = cipher.organization_uuid else {
        err!("Cipher is not owned by an organization")
    };

    let posted_collections = HashSet::<CollectionId>::from_iter(data.collection_ids);
    change_item_folders(&cipher, org_uuid, &posted_collections, &headers, &conn).await?;

    nt.send_cipher_update(
        UpdateType::SyncCipherUpdate,
        &cipher,
        &cipher.update_users_revision(&conn).await,
        &headers.device,
        Some(Vec::from_iter(posted_collections)),
        &conn,
    )
    .await;

    log_event(
        EventType::CipherUpdatedCollections,
        &cipher.uuid,
        org_uuid,
        &headers.user.uuid,
        headers.device.atype,
        &headers.ip.ip,
        &conn,
    )
    .await;

    Ok(Json(cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, &conn).await?))
}

/// Keykeeper: whether an organization's existing item may go into one more
/// of its folders: share on the item, as for copying it, since the folder's
/// people then see it under that folder's rules (a folder where the caller
/// can delete, or view its history), and create in the folder.
pub fn may_add_to(item: &Grid, folder: Option<Grid>) -> EmptyResult {
    if !item.share {
        err!("You don't have permission to share this item with another shared folder")
    }
    if !folder.is_some_and(|g| g.create) {
        err!("You don't have permission to add items to this shared folder")
    }
    Ok(())
}

/// Keykeeper: puts an item in the shared folders the caller asks for, among
/// those they reach (DESIGN.md, "Folders and permissions"). Changing an item's
/// folders needs edit with its passwords showing (upstream's rule, so moving
/// it can't show anyone passwords they couldn't see); each folder it's added
/// to needs create there and share on the item (adding it to a folder shows
/// it to that folder's people, under that folder's rules), and each it
/// leaves needs share there. Folders the caller doesn't reach stay as they
/// are, and the item stays in at least one folder for anyone who doesn't
/// reach every folder. Everything is checked before anything changes.
pub async fn change_item_folders(
    cipher: &Cipher,
    org_id: &OrganizationId,
    posted: &HashSet<CollectionId>,
    headers: &Headers,
    conn: &DbConn,
) -> EmptyResult {
    let access = Access::in_org(&headers.user.uuid, org_id, conn).await?;
    let held: HashSet<CollectionId> = collections_of(&cipher.uuid, conn).await?.into_iter().collect();
    let item = access.for_item(org_id, &held.iter().cloned().collect::<Vec<_>>()).unwrap_or(Grid::NONE);
    if !(item.edit && item.see_passwords) {
        err!("You don't have permission to change this item's shared folders")
    }

    let mut added = Vec::new();
    for collection in posted.difference(&held) {
        if Collection::find_by_uuid_and_org(collection, org_id, conn).await.is_none() {
            err!("Invalid collection ID provided")
        }
        may_add_to(&item, access.in_collection(org_id, collection))?;
        added.push(collection.clone());
    }
    let mut removed = Vec::new();
    for collection in held.difference(posted) {
        // A folder the caller doesn't reach isn't theirs to change.
        let Some(grid) = access.in_collection(org_id, collection) else {
            continue;
        };
        if !grid.share {
            err!("You don't have permission to move items out of this shared folder")
        }
        removed.push(collection.clone());
    }
    if !access.has_full(org_id) && held.len() - removed.len() + added.len() == 0 {
        err!("Items only leave their last shared folder by being deleted")
    }

    for collection in &added {
        CollectionCipher::save(&cipher.uuid, collection, conn).await?;
    }
    for collection in &removed {
        CollectionCipher::delete(&cipher.uuid, collection, conn).await?;
    }
    Ok(())
}

#[put("/ciphers/<cipher_id>/collections-admin", data = "<data>")]
async fn put_collections_admin(
    cipher_id: CipherId,
    data: Json<CollectionsAdminData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    post_collections_admin(cipher_id, data, headers, conn, nt).await
}

#[post("/ciphers/<cipher_id>/collections-admin", data = "<data>")]
async fn post_collections_admin(
    cipher_id: CipherId,
    data: Json<CollectionsAdminData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    let data: CollectionsAdminData = data.into_inner();

    let Some(cipher) = Cipher::find_by_uuid(&cipher_id, &conn).await else {
        err!("Cipher doesn't exist")
    };

    let Some(ref org_uuid) = cipher.organization_uuid else {
        err!("Cipher is not owned by an organization")
    };

    // Keykeeper: the same rules from the admin console's vault.
    let posted_collections = HashSet::<CollectionId>::from_iter(data.collection_ids);
    change_item_folders(&cipher, org_uuid, &posted_collections, &headers, &conn).await?;

    nt.send_cipher_update(
        UpdateType::SyncCipherUpdate,
        &cipher,
        &cipher.update_users_revision(&conn).await,
        &headers.device,
        Some(Vec::from_iter(posted_collections)),
        &conn,
    )
    .await;

    log_event(
        EventType::CipherUpdatedCollections,
        &cipher.uuid,
        org_uuid,
        &headers.user.uuid,
        headers.device.atype,
        &headers.ip.ip,
        &conn,
    )
    .await;

    Ok(Json(cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::Organization, &conn).await?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ShareCipherData {
    #[serde(alias = "Cipher")]
    cipher: CipherData,
    #[serde(alias = "CollectionIds")]
    collection_ids: Vec<CollectionId>,
}

#[post("/ciphers/<cipher_id>/share", data = "<data>")]
async fn post_cipher_share(
    cipher_id: CipherId,
    data: Json<ShareCipherData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    put_cipher_share(cipher_id, data, headers, conn, nt).await
}

#[put("/ciphers/<cipher_id>/share", data = "<data>")]
async fn put_cipher_share(
    cipher_id: CipherId,
    data: Json<ShareCipherData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    let data: ShareCipherData = data.into_inner();

    if data.cipher.organization_id.is_none() {
        err!("Cipher OrganizationId is required.")
    }

    if data.collection_ids.is_empty() {
        err!("You must select at least one collection.")
    }

    let cipher = share_cipher_by_uuid(&cipher_id, data, &headers, &conn, &nt).await?;
    Ok(Json(cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, &conn).await?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ShareSelectedCipherData {
    ciphers: Vec<CipherData>,
    collection_ids: Vec<CollectionId>,
}

// A bulk share returns cipherMini models, not the cipherDetails models used by
// the single-share route. Keep the encrypted legacy fields and a future v2
// `data` blob, but do not expose details-only fields in this response.
fn cipher_mini_from_json(mut cipher: Value) -> Value {
    const FIELDS: &[&str] = &[
        "id",
        "organizationId",
        "type",
        "data",
        "partialData",
        "name",
        "notes",
        "login",
        "card",
        "identity",
        "secureNote",
        "sshKey",
        "bankAccount",
        "driversLicense",
        "passport",
        "fields",
        "passwordHistory",
        "attachments",
        "organizationUseTotp",
        "revisionDate",
        "creationDate",
        "deletedDate",
        "reprompt",
        "key",
    ];

    let Some(object) = cipher.as_object_mut() else {
        return json!({ "object": "cipherMini" });
    };
    object.retain(|field, _| FIELDS.contains(&field.as_str()));
    object.insert("object".into(), "cipherMini".into());
    cipher
}

#[put("/ciphers/share", data = "<data>")]
async fn put_cipher_share_selected(
    data: Json<ShareSelectedCipherData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    let data: ShareSelectedCipherData = data.into_inner();

    if data.ciphers.is_empty() {
        err!("You must select at least one cipher.")
    }

    if data.collection_ids.is_empty() {
        err!("You must select at least one collection.")
    }

    for cipher in &data.ciphers {
        if cipher.id.is_none() {
            err!("Request missing ids field")
        }
        if cipher.organization_id.is_none() {
            err!("Cipher OrganizationId is required.")
        }
    }

    let mut responses = Vec::with_capacity(data.ciphers.len());
    for cipher in share_selected(data, &headers, &conn, &nt).await? {
        // Like upstream's VisibleToClient, withhold a cipher if sharing it
        // removed the user's access to it. Only then include its encrypted
        // mini response; the full single-share response stays internal.
        if cipher.is_accessible_to_user(&headers.user.uuid, &conn).await {
            let response = cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, &conn).await?;
            responses.push(cipher_mini_from_json(response));
        }
    }

    // Multi share actions do not send out a push for each cipher, we need to send a general sync here
    nt.send_user_update(UpdateType::SyncCiphers, &headers.user, headers.device.push_uuid.as_ref(), &conn).await;

    Ok(Json(json!({
        "data": responses,
        "object": "list",
        "continuationToken": null,
    })))
}

// Keykeeper: the items of a bulk move, each checked as a move of one item is,
// and then all saved in one transaction, or none (DESIGN.md, "Saving an item:
// everything or nothing"). Upstream saved each in turn, so a refusal left the
// items before it moved, and the refused one's files under the
// organization's key. Each sends no update of its own (`UpdateType::None`),
// as upstream's, and so skips the checks that depend on one. Returns the
// items as they're saved.
pub(super) async fn share_selected(
    data: ShareSelectedCipherData,
    headers: &Headers,
    conn: &DbConn,
    nt: &Notify<'_>,
) -> ApiResult<Vec<Cipher>> {
    let mut items = Vec::with_capacity(data.ciphers.len());
    let mut moves = Vec::with_capacity(data.ciphers.len());
    let mut into = Vec::new();
    for cipher in data.ciphers {
        let mut shared_cipher_data = ShareCipherData {
            cipher,
            collection_ids: data.collection_ids.clone(),
        };

        let Some(id) = shared_cipher_data.cipher.id.take() else {
            err!("Request missing ids field")
        };
        let Some(cipher) = Cipher::find_by_uuid(&id, conn).await else {
            err!("Cipher doesn't exist")
        };
        let shared_to_collections = shared_folders(&cipher, &shared_cipher_data, headers, conn).await?;
        let (transfer_cipher, mut item) = prepare_item(
            cipher,
            shared_cipher_data.cipher,
            headers,
            Some(&shared_to_collections),
            conn,
            &UpdateType::None,
            ItemSave::Edit,
        )
        .await?;
        if transfer_cipher && let Some(org_id) = &item.cipher.organization_uuid {
            into.push(org_id.clone());
        }
        item.collections.clone_from(&shared_to_collections);
        items.push(item);
        moves.push((transfer_cipher, shared_to_collections));
    }
    let now = Utc::now().naive_utc();
    let mut saved = Vec::with_capacity(items.len());
    for item in &mut items {
        item.cipher.updated_at = now;
        saved.push(item.cipher.clone());
    }
    // Keykeeper: moves end up in an organization; one that doesn't would be
    // under the owner's key, so checked as `update_cipher_from_data` checks it.
    let signed_in =
        items.iter().any(|item| item.cipher.organization_uuid.is_none()).then(|| SignedIn::of(&headers.user));
    save_items(items, &headers.user.uuid, signed_in.as_ref(), into, now, conn).await?;

    for (cipher, (transfer_cipher, shared_to_collections)) in saved.iter().zip(moves) {
        told_of_save(cipher, transfer_cipher, headers, Some(shared_to_collections), conn, nt, UpdateType::None).await;
    }
    Ok(saved)
}

// Keykeeper: an existing item moved into an organization, or put in more of
// its organization's shared folders. Several at once are checked and saved
// in `share_selected`. Returns the item as it's saved.
pub(super) async fn share_cipher_by_uuid(
    cipher_id: &CipherId,
    data: ShareCipherData,
    headers: &Headers,
    conn: &DbConn,
    nt: &Notify<'_>,
) -> ApiResult<Cipher> {
    let Some(cipher) = Cipher::find_by_uuid(cipher_id, conn).await else {
        err!("Cipher doesn't exist")
    };
    share_cipher(cipher, data, headers, conn, nt, ItemSave::Edit).await
}

// Keykeeper: `save` is New for the item post_ciphers_create makes, Edit for
// an existing one (keykeeper_cipher_versions). Its shared folders are
// checked, and then the item is saved with its links to them, in one
// transaction (`update_cipher_from_data`). Returns the item as it's saved.
async fn share_cipher(
    mut cipher: Cipher,
    data: ShareCipherData,
    headers: &Headers,
    conn: &DbConn,
    nt: &Notify<'_>,
    save: ItemSave,
) -> ApiResult<Cipher> {
    let shared_to_collections = shared_folders(&cipher, &data, headers, conn).await?;

    // When LastKnownRevisionDate is None, it is a new cipher, so send CipherCreate.
    // Keykeeper: several at once send no update each (`share_selected`).
    let ut = if data.cipher.last_known_revision_date.is_some() {
        UpdateType::SyncCipherUpdate
    } else {
        UpdateType::SyncCipherCreate
    };

    update_cipher_from_data(&mut cipher, data.cipher, headers, Some(shared_to_collections), conn, nt, ut, save).await?;
    Ok(cipher)
}

// Keykeeper: the shared folders an item is put in by a share, each checked,
// with nothing saved: upstream linked each as it went, before the item's own
// checks.
async fn shared_folders(
    cipher: &Cipher,
    data: &ShareCipherData,
    headers: &Headers,
    conn: &DbConn,
) -> ApiResult<Vec<CollectionId>> {
    if !cipher.is_write_accessible_to_user(&headers.user.uuid, conn).await {
        err!("Cipher is not write accessible")
    }

    // `update_cipher_from_data()` rejects this too, but only after the collections below were
    // already linked. There are no transactions, so that would leave the cipher linked to a
    // collection of another organization.
    // Keykeeper: nothing is linked before the item is saved now, but it's
    // still refused here first, with the same message.
    if cipher.organization_uuid.is_some() && cipher.organization_uuid != data.cipher.organization_id {
        err!("Organization mismatch. Please resync the client before updating the cipher")
    }

    let mut shared_to_collections = vec![];

    if let Some(organization_id) = &data.cipher.organization_id {
        // Keykeeper: an item comes into each folder only where the caller can
        // create (DESIGN.md, "Folders and permissions"). An organization's
        // own item going into more of its folders also needs to be editable
        // with its passwords showing, as for any change of its folders.
        // Every folder is checked before any is linked.
        let access = Access::in_org(&headers.user.uuid, organization_id, conn).await?;
        let existing = cipher.organization_uuid.is_some();
        let held: HashSet<CollectionId> = if existing {
            collections_of(&cipher.uuid, conn).await?.into_iter().collect()
        } else {
            HashSet::new()
        };
        // A personal item, new or moving in, is the caller's: create is
        // enough. An organization's item also needs edit with its passwords
        // showing and share, as for any change of its folders.
        let item = if existing {
            access.for_item(organization_id, &held.iter().cloned().collect::<Vec<_>>()).unwrap_or(Grid::NONE)
        } else {
            Grid::ALL
        };
        if existing && data.collection_ids.iter().any(|c| !held.contains(c)) && !(item.edit && item.see_passwords) {
            err!("You don't have permission to change this item's shared folders")
        }
        for col_id in &data.collection_ids {
            if Collection::find_by_uuid_and_org(col_id, organization_id, conn).await.is_none() {
                err!("Invalid collection ID provided")
            }
            if !held.contains(col_id) {
                may_add_to(&item, access.in_collection(organization_id, col_id))?;
            }
        }
        shared_to_collections.extend(data.collection_ids.iter().cloned());
    }
    Ok(shared_to_collections)
}

/// v2 API for downloading an attachment. This just redirects the client to
/// the actual location of an attachment.
///
/// Upstream added this v2 API to support direct download of attachments from
/// their object storage service. For self-hosted instances, it basically just
/// redirects to the same location as before the v2 API.
#[get("/ciphers/<cipher_id>/attachment/<attachment_id>")]
async fn get_attachment(
    cipher_id: CipherId,
    attachment_id: AttachmentId,
    headers: Headers,
    conn: DbConn,
) -> JsonResult {
    let Some(cipher) = Cipher::find_by_uuid(&cipher_id, &conn).await else {
        err!("Cipher doesn't exist")
    };

    if !cipher.is_accessible_to_user(&headers.user.uuid, &conn).await {
        err!("Cipher is not accessible")
    }

    match Attachment::find_by_id(&attachment_id, &conn).await {
        Some(attachment) if cipher_id == attachment.cipher_uuid => Ok(Json(attachment.to_json(&headers.host).await?)),
        Some(_) => err!("Attachment doesn't belong to cipher"),
        None => err!("Attachment doesn't exist"),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AttachmentRequestData {
    key: String,
    file_name: String,
    file_size: NumberOrString,
    admin_request: Option<bool>, // true when attaching from an org vault view
}

enum FileUploadType {
    Direct = 0,
    // Azure = 1, // only used upstream
}

/// Remaining attachment storage in bytes for the cipher's owner, `None` when unlimited.
/// `size_adjust` credits a v2 attachment whose record already counts as used.
async fn attachment_size_limit(cipher: &Cipher, size_adjust: i64, conn: &DbConn) -> ApiResult<Option<i64>> {
    let (limit_kb, already_used) = if let Some(ref user_id) = cipher.user_uuid {
        let Some(limit_kb) = CONFIG.user_attachment_limit() else {
            return Ok(None);
        };
        (limit_kb, Attachment::size_by_user(user_id, conn).await)
    } else if let Some(ref org_id) = cipher.organization_uuid {
        let Some(limit_kb) = CONFIG.org_attachment_limit() else {
            return Ok(None);
        };
        (limit_kb, Attachment::size_by_org(org_id, conn).await)
    } else {
        err!("Cipher is neither owned by a user nor an organization");
    };

    if limit_kb == 0 {
        err!("Attachments are disabled")
    }

    let Some(left) =
        limit_kb.checked_mul(1024).and_then(|l| l.checked_sub(already_used)).and_then(|l| l.checked_add(size_adjust))
    else {
        err!("Attachment size overflow");
    };

    if left <= 0 {
        err!("Attachment storage limit reached! Delete some attachments to free up space")
    }

    Ok(Some(left))
}

/// v2 API for creating an attachment associated with a cipher.
/// This redirects the client to the API it should use to upload the attachment.
/// For upstream's cloud-hosted service, it's an Azure object storage API.
/// For self-hosted instances, it's another API on the local instance.
#[post("/ciphers/<cipher_id>/attachment/v2", data = "<data>")]
pub(super) async fn post_attachment_v2(
    cipher_id: CipherId,
    data: Json<AttachmentRequestData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    let Some(cipher) = Cipher::find_by_uuid(&cipher_id, &conn).await else {
        err!("Cipher doesn't exist")
    };

    if !cipher.is_write_accessible_to_user(&headers.user.uuid, &conn).await {
        err!("Cipher is not write accessible")
    }

    let data: AttachmentRequestData = data.into_inner();
    let file_size = data.file_size.into_i64()?;

    if file_size < 0 {
        err!("Attachment size can't be negative")
    }
    // Matches the "file" upload limit in main.rs, nothing larger can be uploaded
    if file_size > SIZE_525_MB {
        err!("Max file size is 525 MB.")
    }

    // Keykeeper: by the plan of whoever owns the item, where plans are enforced.
    super::keykeeper_plan_limits::attachment_must_fit(&cipher, file_size, 0, &conn).await?;

    if let Some(size_limit) = attachment_size_limit(&cipher, 0, &conn).await?
        && file_size > size_limit
    {
        err!("Attachment storage limit exceeded with this file");
    }

    let attachment_id = crypto::generate_attachment_id();
    let attachment =
        Attachment::new(attachment_id.clone(), cipher.uuid.clone(), data.file_name, file_size, Some(data.key));
    // Keykeeper: a personal item's file is under its owner's key, so it's saved only if this session hasn't ended
    // since it signed in (keykeeper_stale_saves).
    let signed_in = cipher.organization_uuid.is_none().then(|| SignedIn::of(&headers.user));
    // Keykeeper: saved with a note that it waits for its file, so a refused
    // or failed upload deletes it, and the daily job deletes it if the file
    // never comes (keykeeper_attachment_uploads).
    attachment.save_unfinished(&headers.user.uuid, signed_in.as_ref(), &conn).await?;
    notify_attachment_created(&cipher, &headers, &conn, &nt).await;

    let url = format!("/ciphers/{}/attachment/{attachment_id}", cipher.uuid);
    let response_key = match data.admin_request {
        Some(b) if b => "cipherMiniResponse",
        _ => "cipherResponse",
    };

    Ok(Json(json!({ // AttachmentUploadDataResponseModel
        "object": "attachment-fileUpload",
        "attachmentId": attachment_id,
        "url": url,
        "fileUploadType": FileUploadType::Direct as i32,
        response_key: cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, &conn).await?,
    })))
}

#[derive(FromForm)]
pub(super) struct UploadData<'f> {
    pub(super) key: Option<String>,
    pub(super) data: TempFile<'f>,
}

/// Saves the data content of an attachment to a file. This is common code
/// shared between the v2 and legacy attachment APIs.
///
/// When used with the legacy API, this function is responsible for creating
/// the attachment database record, so `attachment` is None.
///
/// When used with the v2 API, post_attachment_v2() has already created the
/// database record, which is passed in as `attachment`.
async fn save_attachment(
    attachment: Option<Attachment>,
    cipher_id: CipherId,
    data: Form<UploadData<'_>>,
    headers: &Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> Result<(Cipher, DbConn), crate::error::Error> {
    let data = data.into_inner();

    // Keykeeper: the v2 API's file, whose row waits for it: any refusal or
    // failure from here deletes the row, with whatever of the file was
    // written (keykeeper_attachment_uploads). post_attachment_v2() already
    // notified the clients when it created the record.
    if let Some(attachment) = attachment {
        let cipher =
            super::keykeeper_attachment_uploads::upload(attachment, &cipher_id, data, headers, &conn, &nt).await?;
        return Ok((cipher, conn));
    }

    // Legacy API
    let (cipher, size) = check_upload(None, 0, &cipher_id, &data, headers, &conn).await?;

    // SAFETY: This value is only stored in the database and is not used to access the file system.
    // As a result, the conditions specified by Rocket [0] are met and this is safe to use.
    // [0]: https://docs.rs/rocket/latest/rocket/fs/struct.FileName.html#-danger-
    let encrypted_filename = data.data.raw_name().map(|s| s.dangerous_unsafe_unsanitized_raw().to_string());

    if encrypted_filename.is_none() {
        err!("No filename provided")
    }
    if data.key.is_none() {
        err!("No attachment key provided")
    }
    let attachment = Attachment::new(
        crypto::generate_attachment_id(),
        cipher_id.clone(),
        encrypted_filename.unwrap(),
        size,
        data.key,
    );
    // Keykeeper: the file first, then its row, which a personal item's
    // owner's session saves only if it hasn't ended since it signed in
    // (keykeeper_stale_saves). A row that can't be saved takes the file with
    // it (keykeeper_attachment_uploads).
    let signed_in = cipher.organization_uuid.is_none().then(|| SignedIn::of(&headers.user));
    super::keykeeper_attachment_uploads::write_then_save(&attachment, data.data, signed_in.as_ref(), &conn).await?;

    notify_attachment_created(&cipher, headers, &conn, &nt).await;

    Ok((cipher, conn))
}

/// Keykeeper: the checks of an upload, legacy or v2 (and of the old way to
/// move a file into an organization), in upstream's order: the file's size,
/// the item, write access, the owner's plan where plans are enforced, the
/// server's storage limits, and for a v2 file, its size against the one its
/// row was asked for, saved if it differs within the leeway. `credit` is
/// room the upload has already: a v2 file's row, which counts as used, or
/// the file it replaces. Answers the item and the file's size.
pub(super) async fn check_upload(
    attachment: Option<&mut Attachment>,
    credit: i64,
    cipher_id: &CipherId,
    data: &UploadData<'_>,
    headers: &Headers,
    conn: &DbConn,
) -> ApiResult<(Cipher, i64)> {
    let Some(size) = data.data.len().to_i64() else {
        err!("Attachment data size overflow");
    };
    if size < 0 {
        err!("Attachment size can't be negative")
    }

    let Some(cipher) = Cipher::find_by_uuid(cipher_id, conn).await else {
        err!("Cipher doesn't exist")
    };

    if !cipher.is_write_accessible_to_user(&headers.user.uuid, conn).await {
        err!("Cipher is not write accessible")
    }

    // Keykeeper: by the plan of whoever owns the item, where plans are enforced.
    super::keykeeper_plan_limits::attachment_must_fit(&cipher, size, credit, conn).await?;

    if let Some(size_limit) = attachment_size_limit(&cipher, credit, conn).await?
        && size > size_limit
    {
        err!("Attachment storage limit exceeded with this file");
    }

    if let Some(attachment) = attachment {
        // v2 API

        // Check the actual size against the size initially provided by
        // the client. Upstream allows +/- 1 MiB deviation from this
        // size, but it's not clear when or why this is needed.
        const LEEWAY: i64 = 1024 * 1024; // 1 MiB
        let Some(max_size) = attachment.file_size.checked_add(LEEWAY) else {
            err!("Invalid attachment size max")
        };
        let Some(min_size) = attachment.file_size.checked_sub(LEEWAY) else {
            err!("Invalid attachment size min")
        };

        if min_size <= size && size <= max_size {
            if size != attachment.file_size {
                // Update the attachment with the actual file size.
                attachment.file_size = size;
                // Keykeeper: only the size, so its name and key stay as they're stored (keykeeper_stale_saves).
                attachment.save_size(conn).await?;
            }
        } else {
            // Keykeeper: its row goes with the refusal, as with any other
            // (keykeeper_attachment_uploads).
            err!(format!("Attachment size mismatch (expected within [{min_size}, {max_size}], got {size})"));
        }
    }

    Ok((cipher, size))
}

/// Sends the cipher update to the clients and logs the attachment event
async fn notify_attachment_created(cipher: &Cipher, headers: &Headers, conn: &DbConn, nt: &Notify<'_>) {
    nt.send_cipher_update(
        UpdateType::SyncCipherUpdate,
        cipher,
        &cipher.update_users_revision(conn).await,
        &headers.device,
        None,
        conn,
    )
    .await;

    if let Some(org_id) = &cipher.organization_uuid {
        log_event(
            EventType::CipherAttachmentCreated,
            &cipher.uuid,
            org_id,
            &headers.user.uuid,
            headers.device.atype,
            &headers.ip.ip,
            conn,
        )
        .await;
    }
}

/// v2 API for uploading the actual data content of an attachment.
/// This route needs a rank specified so that Rocket prioritizes the
/// /ciphers/<cipher_id>/attachment/v2 route, which would otherwise conflict
/// with this one.
#[post("/ciphers/<cipher_id>/attachment/<attachment_id>", format = "multipart/form-data", data = "<data>", rank = 1)]
pub(super) async fn post_attachment_v2_data(
    cipher_id: CipherId,
    attachment_id: AttachmentId,
    data: Form<UploadData<'_>>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    let attachment = match Attachment::find_by_id(&attachment_id, &conn).await {
        Some(attachment) if cipher_id == attachment.cipher_uuid => Some(attachment),
        Some(_) => err!("Attachment doesn't belong to cipher"),
        None => err!("Attachment doesn't exist"),
    };

    save_attachment(attachment, cipher_id, data, &headers, conn, nt).await?;

    Ok(())
}

/// Legacy API for creating an attachment associated with a cipher.
#[post("/ciphers/<cipher_id>/attachment", format = "multipart/form-data", data = "<data>")]
pub(super) async fn post_attachment(
    cipher_id: CipherId,
    data: Form<UploadData<'_>>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    // Setting this as None signifies to save_attachment() that it should create
    // the attachment database record as well as saving the data to disk.
    let attachment = None;

    let (cipher, conn) = save_attachment(attachment, cipher_id, data, &headers, conn, nt).await?;

    Ok(Json(cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, &conn).await?))
}

#[post("/ciphers/<cipher_id>/attachment-admin", format = "multipart/form-data", data = "<data>")]
async fn post_attachment_admin(
    cipher_id: CipherId,
    data: Form<UploadData<'_>>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    post_attachment(cipher_id, data, headers, conn, nt).await
}

#[post("/ciphers/<cipher_id>/attachment/<attachment_id>/share", format = "multipart/form-data", data = "<data>")]
pub(super) async fn post_attachment_share(
    cipher_id: CipherId,
    attachment_id: AttachmentId,
    data: Form<UploadData<'_>>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    // Keykeeper: the new file is written before the old one's row is
    // replaced, and the old file is deleted last, so a refusal or a failure
    // never costs anyone a file (keykeeper_attachment_uploads).
    super::keykeeper_attachment_uploads::share(cipher_id, attachment_id, data.into_inner(), &headers, &conn, &nt).await
}

#[post("/ciphers/<cipher_id>/attachment/<attachment_id>/delete-admin")]
async fn delete_attachment_post_admin(
    cipher_id: CipherId,
    attachment_id: AttachmentId,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    delete_attachment(cipher_id, attachment_id, headers, conn, nt).await
}

#[post("/ciphers/<cipher_id>/attachment/<attachment_id>/delete")]
async fn delete_attachment_post(
    cipher_id: CipherId,
    attachment_id: AttachmentId,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    delete_attachment(cipher_id, attachment_id, headers, conn, nt).await
}

#[delete("/ciphers/<cipher_id>/attachment/<attachment_id>")]
pub(super) async fn delete_attachment(
    cipher_id: CipherId,
    attachment_id: AttachmentId,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    delete_cipher_attachment_by_id(&cipher_id, &attachment_id, &headers, &conn, &nt).await
}

#[delete("/ciphers/<cipher_id>/attachment/<attachment_id>/admin")]
async fn delete_attachment_admin(
    cipher_id: CipherId,
    attachment_id: AttachmentId,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    delete_cipher_attachment_by_id(&cipher_id, &attachment_id, &headers, &conn, &nt).await
}

#[post("/ciphers/<cipher_id>/delete")]
async fn delete_cipher_post(cipher_id: CipherId, headers: Headers, conn: DbConn, nt: Notify<'_>) -> EmptyResult {
    delete_cipher_by_uuid(&cipher_id, &headers, &conn, &CipherDeleteOptions::HardSingle, &nt).await
    // permanent delete
}

#[post("/ciphers/<cipher_id>/delete-admin")]
async fn delete_cipher_post_admin(cipher_id: CipherId, headers: Headers, conn: DbConn, nt: Notify<'_>) -> EmptyResult {
    delete_cipher_by_uuid(&cipher_id, &headers, &conn, &CipherDeleteOptions::HardSingle, &nt).await
    // permanent delete
}

#[put("/ciphers/<cipher_id>/delete")]
pub(super) async fn delete_cipher_put(
    cipher_id: CipherId,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    delete_cipher_by_uuid(&cipher_id, &headers, &conn, &CipherDeleteOptions::SoftSingle, &nt).await
    // soft delete
}

#[put("/ciphers/<cipher_id>/delete-admin")]
async fn delete_cipher_put_admin(cipher_id: CipherId, headers: Headers, conn: DbConn, nt: Notify<'_>) -> EmptyResult {
    delete_cipher_by_uuid(&cipher_id, &headers, &conn, &CipherDeleteOptions::SoftSingle, &nt).await
    // soft delete
}

#[delete("/ciphers/<cipher_id>")]
async fn delete_cipher(cipher_id: CipherId, headers: Headers, conn: DbConn, nt: Notify<'_>) -> EmptyResult {
    delete_cipher_by_uuid(&cipher_id, &headers, &conn, &CipherDeleteOptions::HardSingle, &nt).await
    // permanent delete
}

#[delete("/ciphers/<cipher_id>/admin")]
async fn delete_cipher_admin(cipher_id: CipherId, headers: Headers, conn: DbConn, nt: Notify<'_>) -> EmptyResult {
    delete_cipher_by_uuid(&cipher_id, &headers, &conn, &CipherDeleteOptions::HardSingle, &nt).await
    // permanent delete
}

#[delete("/ciphers", data = "<data>")]
async fn delete_cipher_selected(
    data: Json<CipherIdsData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    delete_multiple_ciphers(data, headers, conn, CipherDeleteOptions::HardMulti, nt).await
    // permanent delete
}

#[post("/ciphers/delete", data = "<data>")]
async fn delete_cipher_selected_post(
    data: Json<CipherIdsData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    delete_multiple_ciphers(data, headers, conn, CipherDeleteOptions::HardMulti, nt).await
    // permanent delete
}

#[put("/ciphers/delete", data = "<data>")]
async fn delete_cipher_selected_put(
    data: Json<CipherIdsData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    delete_multiple_ciphers(data, headers, conn, CipherDeleteOptions::SoftMulti, nt).await
    // soft delete
}

#[delete("/ciphers/admin", data = "<data>")]
async fn delete_cipher_selected_admin(
    data: Json<CipherIdsData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    delete_multiple_ciphers(data, headers, conn, CipherDeleteOptions::HardMulti, nt).await
    // permanent delete
}

#[post("/ciphers/delete-admin", data = "<data>")]
async fn delete_cipher_selected_post_admin(
    data: Json<CipherIdsData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    delete_multiple_ciphers(data, headers, conn, CipherDeleteOptions::HardMulti, nt).await
    // permanent delete
}

#[put("/ciphers/delete-admin", data = "<data>")]
async fn delete_cipher_selected_put_admin(
    data: Json<CipherIdsData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    delete_multiple_ciphers(data, headers, conn, CipherDeleteOptions::SoftMulti, nt).await
    // soft delete
}

#[put("/ciphers/<cipher_id>/restore")]
pub(super) async fn restore_cipher_put(
    cipher_id: CipherId,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    restore_cipher_by_uuid(&cipher_id, &headers, false, &conn, &nt).await
}

#[put("/ciphers/<cipher_id>/restore-admin")]
async fn restore_cipher_put_admin(cipher_id: CipherId, headers: Headers, conn: DbConn, nt: Notify<'_>) -> JsonResult {
    restore_cipher_by_uuid(&cipher_id, &headers, false, &conn, &nt).await
}

#[put("/ciphers/restore-admin", data = "<data>")]
async fn restore_cipher_selected_admin(
    data: Json<CipherIdsData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    restore_multiple_ciphers(data, &headers, &conn, &nt).await
}

#[put("/ciphers/restore", data = "<data>")]
async fn restore_cipher_selected(
    data: Json<CipherIdsData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    restore_multiple_ciphers(data, &headers, &conn, &nt).await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MoveCipherData {
    #[serde(default, deserialize_with = "deser_opt_nonempty_str")]
    folder_id: Option<FolderId>,
    ids: Vec<CipherId>,
}

#[post("/ciphers/move", data = "<data>")]
async fn move_cipher_selected(
    data: Json<MoveCipherData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    let data = data.into_inner();
    let user_id = &headers.user.uuid;

    // Validate the cipher IDs are well-formed before they reach the query.
    // Unlike path parameters (UuidFromParam), IDs deserialized from a JSON body
    // are not checked, so a malformed value (e.g. one containing a NUL byte)
    // would otherwise reach the database and error out.
    // Keykeeper: upstream's 2c9b7c06. On PostgreSQL that error was a panic, a 500.
    for cipher_id in &data.ids {
        if uuid::Uuid::parse_str(cipher_id.as_ref()).is_err() {
            err!("Invalid cipher ID provided")
        }
    }

    if let Some(ref folder_id) = data.folder_id
        && Folder::find_by_uuid_and_user(folder_id, user_id, &conn).await.is_none()
    {
        err!("Invalid folder", "Folder does not exist or belongs to another user");
    }

    let cipher_count = data.ids.len();
    let mut single_cipher: Option<Cipher> = None;

    // TODO: Convert this to use a single query (or at least less) to update all items
    // Find all ciphers a user has access to, all others will be ignored
    let accessible_ciphers = Cipher::find_by_user_and_ciphers(user_id, &data.ids, &conn).await;
    let accessible_ciphers_count = accessible_ciphers.len();
    let mut move_result = Ok(());
    for cipher in accessible_ciphers {
        move_result = cipher.move_to_folder_without_revision_update(data.folder_id.clone(), user_id, &conn).await;
        if move_result.is_err() {
            break;
        }
        if cipher_count == 1 {
            single_cipher = Some(cipher);
        }
    }
    // Update the revision once for the whole batch. Also when a move failed halfway,
    // since the ciphers moved before it are already changed.
    if accessible_ciphers_count > 0 {
        User::update_uuid_revision(user_id, &conn).await;
    }
    move_result?;

    if let Some(cipher) = single_cipher {
        nt.send_cipher_update(
            UpdateType::SyncCipherUpdate,
            &cipher,
            std::slice::from_ref(user_id),
            &headers.device,
            None,
            &conn,
        )
        .await;
    } else {
        // Multi move actions do not send out a push for each cipher, we need to send a general sync here
        nt.send_user_update(UpdateType::SyncCiphers, &headers.user, headers.device.push_uuid.as_ref(), &conn).await;
    }

    if cipher_count != accessible_ciphers_count {
        err!(format!(
            "Not all ciphers are moved! {accessible_ciphers_count} of the selected {cipher_count} were moved."
        ))
    }

    Ok(())
}

#[put("/ciphers/move", data = "<data>")]
async fn move_cipher_selected_put(
    data: Json<MoveCipherData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    move_cipher_selected(data, headers, conn, nt).await
}

#[derive(FromForm)]
struct OrganizationIdData {
    #[field(name = "organizationId")]
    org_id: OrganizationId,
}

// Use the OrgIdGuard here, to ensure there an organization id present.
// If there is no organization id present, it should be forwarded to purge_personal_vault.
// This guard needs to be the first argument, else OwnerHeaders will be triggered which will logout the user.
#[post("/ciphers/purge?<organization..>", data = "<data>")]
async fn purge_org_vault(
    _org_id_guard: OrgIdGuard,
    organization: OrganizationIdData,
    data: Json<PasswordOrOtpData>,
    headers: OwnerHeaders,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    if organization.org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }

    let data: PasswordOrOtpData = data.into_inner();
    let user = headers.user;

    data.validate(&user, true, &conn).await?;
    // Keykeeper: 30 days after its plan ended, until it's paid for, only its
    // own owners open its items, so only they purge them (DESIGN.md, "What
    // happens when payment stops").
    super::keykeeper_plan_limits::refuse_if_items_closed(&user.uuid, &organization.org_id, &conn).await?;

    match Membership::find_confirmed_by_user_and_org(&user.uuid, &organization.org_id, &conn).await {
        Some(member) if member.atype == MembershipType::Owner => {
            Cipher::delete_all_by_organization(&organization.org_id, &conn).await?;
            nt.send_user_update(UpdateType::SyncVault, &user, headers.device.push_uuid.as_ref(), &conn).await;

            log_event(
                EventType::OrganizationPurgedVault,
                &organization.org_id,
                &organization.org_id,
                &user.uuid,
                headers.device.atype,
                &headers.ip.ip,
                &conn,
            )
            .await;

            Ok(())
        }
        _ => err!("You don't have permission to purge the organization vault"),
    }
}

#[post("/ciphers/purge", data = "<data>")]
async fn purge_personal_vault(
    data: Json<PasswordOrOtpData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    let data: PasswordOrOtpData = data.into_inner();
    let mut user = headers.user;

    data.validate(&user, true, &conn).await?;

    for cipher in Cipher::find_owned_by_user(&user.uuid, &conn).await {
        cipher.delete(&conn).await?;
    }

    for f in Folder::find_by_user(&user.uuid, &conn).await {
        f.delete(&conn).await?;
    }

    user.update_revision(&conn).await?;
    nt.send_user_update(UpdateType::SyncVault, &user, headers.device.push_uuid.as_ref(), &conn).await;

    Ok(())
}

#[put("/ciphers/<cipher_id>/archive")]
async fn archive_cipher_put(cipher_id: CipherId, headers: Headers, conn: DbConn, nt: Notify<'_>) -> JsonResult {
    archive_cipher(&cipher_id, &headers, false, &conn, &nt).await
}

#[put("/ciphers/archive", data = "<data>")]
async fn archive_cipher_selected(
    data: Json<CipherIdsData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    archive_multiple_ciphers(data, &headers, &conn, &nt).await
}

#[put("/ciphers/<cipher_id>/unarchive")]
async fn unarchive_cipher_put(cipher_id: CipherId, headers: Headers, conn: DbConn, nt: Notify<'_>) -> JsonResult {
    unarchive_cipher(&cipher_id, &headers, false, &conn, &nt).await
}

#[put("/ciphers/unarchive", data = "<data>")]
async fn unarchive_cipher_selected(
    data: Json<CipherIdsData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    unarchive_multiple_ciphers(data, &headers, &conn, &nt).await
}

#[derive(PartialEq)]
pub enum CipherDeleteOptions {
    SoftSingle,
    SoftMulti,
    HardSingle,
    HardMulti,
}

async fn delete_cipher_by_uuid(
    cipher_id: &CipherId,
    headers: &Headers,
    conn: &DbConn,
    delete_options: &CipherDeleteOptions,
    nt: &Notify<'_>,
) -> EmptyResult {
    let Some(mut cipher) = Cipher::find_by_uuid(cipher_id, conn).await else {
        err!("Cipher doesn't exist")
    };

    // Keykeeper: delete, from the grid (DESIGN.md, "Folders and permissions").
    if !cipher.is_deletable_by_user(&headers.user.uuid, conn).await {
        err!("Cipher can't be deleted by user")
    }

    if *delete_options == CipherDeleteOptions::SoftSingle || *delete_options == CipherDeleteOptions::SoftMulti {
        cipher.deleted_at = Some(Utc::now().naive_utc());
        // Keykeeper: only when, so the rest stays as it's stored (keykeeper_stale_saves).
        save_deleted_at(&mut cipher, conn).await?;
        if *delete_options == CipherDeleteOptions::SoftSingle {
            nt.send_cipher_update(
                UpdateType::SyncCipherUpdate,
                &cipher,
                &cipher.update_users_revision(conn).await,
                &headers.device,
                None,
                conn,
            )
            .await;
        }
    } else {
        cipher.delete(conn).await?;
        if *delete_options == CipherDeleteOptions::HardSingle {
            nt.send_cipher_update(
                UpdateType::SyncLoginDelete,
                &cipher,
                &cipher.update_users_revision(conn).await,
                &headers.device,
                None,
                conn,
            )
            .await;
        }
    }

    if let Some(org_id) = cipher.organization_uuid {
        let event_type = if *delete_options == CipherDeleteOptions::SoftSingle
            || *delete_options == CipherDeleteOptions::SoftMulti
        {
            EventType::CipherSoftDeleted
        } else {
            EventType::CipherDeleted
        };

        log_event(event_type, &cipher.uuid, &org_id, &headers.user.uuid, headers.device.atype, &headers.ip.ip, conn)
            .await;
    }

    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CipherIdsData {
    ids: HashSet<CipherId>,
}

async fn delete_multiple_ciphers(
    data: Json<CipherIdsData>,
    headers: Headers,
    conn: DbConn,
    delete_options: CipherDeleteOptions,
    nt: Notify<'_>,
) -> EmptyResult {
    let data = data.into_inner();

    for cipher_id in data.ids {
        if let error @ Err(_) = delete_cipher_by_uuid(&cipher_id, &headers, &conn, &delete_options, &nt).await {
            return error;
        }
    }

    // Multi delete actions do not send out a push for each cipher, we need to send a general sync here
    nt.send_user_update(UpdateType::SyncCiphers, &headers.user, headers.device.push_uuid.as_ref(), &conn).await;

    Ok(())
}

async fn restore_cipher_by_uuid(
    cipher_id: &CipherId,
    headers: &Headers,
    multi_restore: bool,
    conn: &DbConn,
    nt: &Notify<'_>,
) -> JsonResult {
    let Some(mut cipher) = Cipher::find_by_uuid(cipher_id, conn).await else {
        err!("Cipher doesn't exist")
    };

    // Keykeeper: restoring from the trash is the other half of delete.
    if !cipher.is_deletable_by_user(&headers.user.uuid, conn).await {
        err!("Cipher can't be restored by user")
    }

    cipher.deleted_at = None;
    // Keykeeper: only when, so the rest stays as it's stored (keykeeper_stale_saves).
    save_deleted_at(&mut cipher, conn).await?;

    if !multi_restore {
        nt.send_cipher_update(
            UpdateType::SyncCipherUpdate,
            &cipher,
            &cipher.update_users_revision(conn).await,
            &headers.device,
            None,
            conn,
        )
        .await;
    }

    if let Some(org_id) = &cipher.organization_uuid {
        log_event(
            EventType::CipherRestored,
            &cipher.uuid.clone(),
            org_id,
            &headers.user.uuid,
            headers.device.atype,
            &headers.ip.ip,
            conn,
        )
        .await;
    }

    Ok(Json(cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, conn).await?))
}

async fn restore_multiple_ciphers(
    data: Json<CipherIdsData>,
    headers: &Headers,
    conn: &DbConn,
    nt: &Notify<'_>,
) -> JsonResult {
    let data = data.into_inner();

    let mut ciphers: Vec<Value> = Vec::new();
    for cipher_id in data.ids {
        match restore_cipher_by_uuid(&cipher_id, headers, true, conn, nt).await {
            Ok(json) => ciphers.push(json.into_inner()),
            err => return err,
        }
    }

    // Multi move actions do not send out a push for each cipher, we need to send a general sync here
    nt.send_user_update(UpdateType::SyncCiphers, &headers.user, headers.device.push_uuid.as_ref(), conn).await;

    Ok(Json(json!({
      "data": ciphers,
      "object": "list",
      "continuationToken": null
    })))
}

async fn delete_cipher_attachment_by_id(
    cipher_id: &CipherId,
    attachment_id: &AttachmentId,
    headers: &Headers,
    conn: &DbConn,
    nt: &Notify<'_>,
) -> JsonResult {
    let Some(attachment) = Attachment::find_by_id(attachment_id, conn).await else {
        // Keykeeper: one whose upload was refused or failed, which deleted
        // its row then, is answered as deleted, as the apps' clean-up after
        // a failed upload expects (keykeeper_attachment_uploads).
        if let Some(deleted) =
            super::keykeeper_attachment_uploads::deleted_already(cipher_id, attachment_id, headers, conn).await?
        {
            return Ok(deleted);
        }
        err!("Attachment doesn't exist")
    };

    if &attachment.cipher_uuid != cipher_id {
        err!("Attachment from other cipher")
    }

    let Some(cipher) = Cipher::find_by_uuid(cipher_id, conn).await else {
        err!("Cipher doesn't exist")
    };

    if !cipher.is_write_accessible_to_user(&headers.user.uuid, conn).await {
        err!("Cipher cannot be deleted by user")
    }

    // Delete attachment
    attachment.delete(conn).await?;
    nt.send_cipher_update(
        UpdateType::SyncCipherUpdate,
        &cipher,
        &cipher.update_users_revision(conn).await,
        &headers.device,
        None,
        conn,
    )
    .await;

    if let Some(ref org_id) = cipher.organization_uuid {
        log_event(
            EventType::CipherAttachmentDeleted,
            &cipher.uuid,
            org_id,
            &headers.user.uuid,
            headers.device.atype,
            &headers.ip.ip,
            conn,
        )
        .await;
    }
    let cipher_json = cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, conn).await?;
    Ok(Json(json!({"cipher":cipher_json})))
}

async fn archive_cipher(
    cipher_id: &CipherId,
    headers: &Headers,
    multi_archive: bool,
    conn: &DbConn,
    nt: &Notify<'_>,
) -> JsonResult {
    let Some(cipher) = Cipher::find_by_uuid(cipher_id, conn).await else {
        err!("Cipher doesn't exist")
    };

    if !cipher.is_accessible_to_user(&headers.user.uuid, conn).await {
        err!("Cipher is not accessible for the current user")
    }

    cipher.set_archived_at(Utc::now().naive_utc(), &headers.user.uuid, conn).await?;

    if !multi_archive {
        nt.send_cipher_update(
            UpdateType::SyncCipherUpdate,
            &cipher,
            &cipher.update_users_revision(conn).await,
            &headers.device,
            None,
            conn,
        )
        .await;
    }

    Ok(Json(cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, conn).await?))
}

async fn unarchive_cipher(
    cipher_id: &CipherId,
    headers: &Headers,
    multi_unarchive: bool,
    conn: &DbConn,
    nt: &Notify<'_>,
) -> JsonResult {
    let Some(cipher) = Cipher::find_by_uuid(cipher_id, conn).await else {
        err!("Cipher doesn't exist")
    };

    if !cipher.is_accessible_to_user(&headers.user.uuid, conn).await {
        err!("Cipher is not accessible for the current user")
    }

    cipher.unarchive(&headers.user.uuid, conn).await?;

    if !multi_unarchive {
        nt.send_cipher_update(
            UpdateType::SyncCipherUpdate,
            &cipher,
            &cipher.update_users_revision(conn).await,
            &headers.device,
            None,
            conn,
        )
        .await;
    }

    Ok(Json(cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, conn).await?))
}

async fn archive_multiple_ciphers(
    data: Json<CipherIdsData>,
    headers: &Headers,
    conn: &DbConn,
    nt: &Notify<'_>,
) -> JsonResult {
    let data = data.into_inner();

    let mut ciphers: Vec<Value> = Vec::new();
    for cipher_id in data.ids {
        match archive_cipher(&cipher_id, headers, true, conn, nt).await {
            Ok(json) => ciphers.push(json.into_inner()),
            err => return err,
        }
    }

    // Multi archive does not send out a push for each cipher, we need to send a general sync here
    nt.send_user_update(UpdateType::SyncCiphers, &headers.user, headers.device.push_uuid.as_ref(), conn).await;

    Ok(Json(json!({
      "data": ciphers,
      "object": "list",
      "continuationToken": null
    })))
}

async fn unarchive_multiple_ciphers(
    data: Json<CipherIdsData>,
    headers: &Headers,
    conn: &DbConn,
    nt: &Notify<'_>,
) -> JsonResult {
    let data = data.into_inner();

    let mut ciphers: Vec<Value> = Vec::new();
    for cipher_id in data.ids {
        match unarchive_cipher(&cipher_id, headers, true, conn, nt).await {
            Ok(json) => ciphers.push(json.into_inner()),
            err => return err,
        }
    }

    // Multi unarchive does not send out a push for each cipher, we need to send a general sync here
    nt.send_user_update(UpdateType::SyncCiphers, &headers.user, headers.device.push_uuid.as_ref(), conn).await;

    Ok(Json(json!({
      "data": ciphers,
      "object": "list",
      "continuationToken": null
    })))
}

/// This will hold all the necessary data to improve a full sync of all the ciphers
/// It can be used during the `Cipher::to_json()` call.
/// It will prevent the so called N+1 SQL issue by running just a few queries which will hold all the data needed.
/// This will not improve the speed of a single cipher.to_json() call that much, so better not to use it for those calls.
pub struct CipherSyncData {
    pub cipher_attachments: HashMap<CipherId, Vec<Attachment>>,
    pub cipher_folders: HashMap<CipherId, FolderId>,
    pub cipher_favorites: HashSet<CipherId>,
    pub cipher_collections: HashMap<CipherId, Vec<CollectionId>>,
    pub cipher_archives: HashMap<CipherId, NaiveDateTime>,
    pub members: HashMap<OrganizationId, Membership>,
    /// Keykeeper: what the person can do in each shared folder they reach,
    /// and in organizations where they reach every folder (DESIGN.md,
    /// "Folders and permissions").
    pub access: Access,
}

#[derive(Eq, PartialEq)]
pub enum CipherSyncType {
    User,
    Organization,
}

impl CipherSyncData {
    pub async fn new(user_id: &UserId, sync_type: CipherSyncType, conn: &DbConn) -> ApiResult<Self> {
        let cipher_folders: HashMap<CipherId, FolderId>;
        let cipher_favorites: HashSet<CipherId>;
        let cipher_archives: HashMap<CipherId, NaiveDateTime>;
        match sync_type {
            // User Sync supports Folders, Favorites, and Archives
            CipherSyncType::User => {
                // Generate a HashMap with the Cipher UUID as key and the Folder UUID as value
                cipher_folders = FolderCipher::find_by_user(user_id, conn).await.into_iter().collect();

                // Generate a HashSet of all the Cipher UUID's which are marked as favorite
                cipher_favorites = Favorite::get_all_cipher_uuid_by_user(user_id, conn).await.into_iter().collect();

                // Generate a HashMap with the Cipher UUID as key and the archived date time as value
                cipher_archives = Archive::find_by_user(user_id, conn).await.into_iter().collect();
            }
            // Organization Sync does not support Folders, Favorites, or Archives.
            // If these are set, it will cause issues in the web-vault.
            CipherSyncType::Organization => {
                cipher_folders = HashMap::new();
                cipher_favorites = HashSet::new();
                cipher_archives = HashMap::new();
            }
        }

        // Generate a HashMap with the Organization UUID as key and the Membership record
        let members: HashMap<OrganizationId, Membership> = Membership::find_confirmed_by_user(user_id, conn)
            .await
            .into_iter()
            .map(|m| (m.org_uuid.clone(), m))
            .collect();

        // Generate a list of Cipher UUID's containing a Vec with one or more Attachment records
        let orgs: Vec<OrganizationId> = members.keys().cloned().collect();
        let attachments = Attachment::find_all_by_user_and_orgs(user_id, &orgs, conn).await;
        let mut cipher_attachments: HashMap<CipherId, Vec<Attachment>> = HashMap::with_capacity(attachments.len());
        for attachment in attachments {
            cipher_attachments.entry(attachment.cipher_uuid.clone()).or_default().push(attachment);
        }

        // Generate a HashMap with the Cipher UUID as key and one or more Collection UUID's
        let user_cipher_collections = Cipher::get_collections_with_cipher_by_user(user_id.clone(), conn).await;
        let mut cipher_collections: HashMap<CipherId, Vec<CollectionId>> =
            HashMap::with_capacity(user_cipher_collections.len());
        for (cipher, collection) in user_cipher_collections {
            cipher_collections.entry(cipher).or_default().push(collection);
        }

        // Keykeeper: the person's capabilities in each folder, merged over
        // their own grants and their groups', in place of upstream's
        // per-collection rows.
        let access = Access::of(user_id, conn).await?;

        Ok(Self {
            cipher_attachments,
            cipher_folders,
            cipher_favorites,
            cipher_collections,
            cipher_archives,
            members,
            access,
        })
    }
}
