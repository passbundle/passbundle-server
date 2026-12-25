use std::collections::{HashMap, HashSet};

use num_traits::FromPrimitive;
use rocket::{Route, http::Status, serde::json::Json};
use serde_json::Value;

use crate::{
    CONFIG,
    api::admin::FAKE_ADMIN_UUID,
    api::{
        ApiResult, EmptyResult, JsonResult, Notify, PasswordOrOtpData, UpdateType,
        core::{CipherSyncData, CipherSyncType, accept_org_invite, log_event, two_factor},
    },
    auth::{
        AdminHeaders, ClientIp, Headers, ManagerHeaders, ManagerHeadersLoose, OrgMemberHeaders, OwnerHeaders,
        decode_invite,
    },
    db::{
        DbConn,
        models::{
            Cipher, CipherId, Collection, CollectionCipher, CollectionGroup, CollectionId, CollectionUser, Credentials,
            EventType, FillAssistPolicyData, GrantsRemoved, Group, GroupId, GroupUser, Invitation, MemberColumn,
            MemberEdit, MemberRead, Membership, MembershipId, MembershipStatus, MembershipType, OrgPolicy,
            OrgPolicyType, Organization, OrganizationApiKey, OrganizationId, RecoveryAllowed, RevokedUntilAccepted,
            RoleChange, SignedIn, TwoFactor, TwoFactorType, TwoStepReset, User, UserId, exempt_from_member_policies,
            invite_hours,
            keykeeper_folder_permissions::{self as folder_permissions, Access, Extras, Grid},
            keykeeper_roles::{self, FolderAccess, GroupState, Reach},
        },
    },
    mail,
    sso::FAKE_SSO_IDENTIFIER,
    util::{NumberOrString, convert_json_key_lcase_first},
};

use super::accounts::{AuthenticationData, UnlockData};

pub fn routes() -> Vec<Route> {
    routes![
        get_organization,
        create_organization,
        delete_organization,
        leave_organization,
        get_user_collections,
        get_org_collections,
        get_org_collections_details,
        get_org_collection_detail,
        get_collection_users,
        put_organization,
        post_organization_collections,
        post_bulk_access_collections,
        put_organization_collection_update,
        delete_organization_collection,
        bulk_delete_organization_collections,
        post_bulk_collections,
        get_org_details,
        get_org_details_assigned,
        get_org_domain_sso_verified,
        get_members,
        send_invite,
        reinvite_member,
        bulk_reinvite_members,
        confirm_invite,
        bulk_confirm_invite,
        accept_invite,
        get_org_user_mini_details,
        get_user,
        edit_member,
        delete_member,
        bulk_delete_member,
        post_org_import,
        list_policies,
        list_policies_token,
        get_dummy_master_password_policy,
        get_master_password_policy,
        get_policy,
        put_policy,
        get_plans,
        post_org_keys,
        get_organization_keys,
        get_organization_public_key,
        bulk_public_keys,
        revoke_member,
        bulk_revoke_members,
        restore_member,
        restore_member_vnext,
        bulk_restore_members,
        get_groups,
        get_groups_details,
        post_groups,
        get_group,
        put_group,
        get_group_details,
        delete_group,
        bulk_delete_groups,
        get_group_members,
        put_reset_password_enrollment,
        get_reset_password_details,
        put_recover_account,
        get_org_export,
        post_api_key,
        rotate_api_key,
        get_billing_warnings,
        get_auto_enroll_status,
        get_self_host_billing_metadata,
    ]
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OrgData {
    billing_email: String,
    collection_name: String,
    key: String,
    name: String,
    keys: Option<OrgKeyData>,
    #[allow(dead_code)]
    plan_type: NumberOrString, // Ignored, always use the same plan
    /// Keykeeper: the new organization's id and its hybrid key pair
    /// (keykeeper_orgs::NewOrganization).
    keykeeper_id: Option<String>,
    keykeeper_kem_public_key: Option<String>,
    keykeeper_kem_private_key: Option<String>,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct OrganizationUpdateData {
    billing_email: String,
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FullCollectionData {
    name: String,
    groups: Vec<CollectionGroupData>,
    users: Vec<CollectionMembershipData>,
    external_id: Option<String>,
}

impl FullCollectionData {
    pub async fn validate(&self, org_id: &OrganizationId, conn: &DbConn) -> EmptyResult {
        // Keykeeper: every grid follows the grid's rules, before anything changes.
        for g in &self.groups {
            g.grid()?;
        }
        for u in &self.users {
            u.grid()?;
        }

        let org_groups = Group::find_by_organization(org_id, conn).await;
        let org_group_ids: HashSet<&GroupId> = org_groups.iter().map(|c| &c.uuid).collect();
        if let Some(e) = self.groups.iter().find(|g| !org_group_ids.contains(&g.id)) {
            err!("Invalid group", format!("Group {} does not belong to organization {}!", e.id.escape_debug(), org_id))
        }

        let org_memberships = Membership::find_by_org(org_id, conn).await;
        let org_membership_ids: HashSet<&MembershipId> = org_memberships.iter().map(|m| &m.uuid).collect();
        if let Some(e) = self.users.iter().find(|m| !org_membership_ids.contains(&m.id)) {
            err!(
                "Invalid member",
                format!("Member {} does not belong to organization {}!", e.id.escape_debug(), org_id)
            )
        }

        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CollectionGroupData {
    hide_passwords: bool,
    id: GroupId,
    read_only: bool,
    manage: bool,
    /// Keykeeper: the grant's grid. Without it, the preset upstream's fields
    /// name (DESIGN.md, "Folders and permissions").
    #[serde(default)]
    keykeeper: Option<Grid>,
}

impl CollectionGroupData {
    fn grid(&self) -> ApiResult<Grid> {
        folder_permissions::requested(self.read_only, self.hide_passwords, self.manage, self.keykeeper.as_ref())
    }

    /// The grant to save over the stored one (folder_permissions::resolve).
    fn grid_over(&self, stored: Option<Grid>) -> ApiResult<Grid> {
        folder_permissions::resolve(self.read_only, self.hide_passwords, self.manage, self.keykeeper.as_ref(), stored)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CollectionMembershipData {
    hide_passwords: bool,
    id: MembershipId,
    read_only: bool,
    manage: bool,
    /// Keykeeper: as for CollectionGroupData.
    #[serde(default)]
    keykeeper: Option<Grid>,
}

impl CollectionMembershipData {
    fn grid(&self) -> ApiResult<Grid> {
        folder_permissions::requested(self.read_only, self.hide_passwords, self.manage, self.keykeeper.as_ref())
    }

    /// The grant to save over the stored one (folder_permissions::resolve).
    fn grid_over(&self, stored: Option<Grid>) -> ApiResult<Grid> {
        folder_permissions::resolve(self.read_only, self.hide_passwords, self.manage, self.keykeeper.as_ref(), stored)
    }
}

/// Keykeeper: a folder's access as a save asks for it, each grant resolved
/// over the stored one as the save will resolve it, for a custom role's check
/// (keykeeper_roles::check_folder_access). Members with access to all items
/// are left out, as the save skips them, and so is `skip` (a custom role's own
/// entry in a folder it makes).
async fn asked_folder_access(
    collection: &CollectionId,
    org_id: &OrganizationId,
    groups: &[CollectionGroupData],
    users: &[CollectionMembershipData],
    stored: &folder_permissions::Stored,
    skip: Option<&UserId>,
    conn: &DbConn,
) -> ApiResult<FolderAccess> {
    let mut asked = FolderAccess::default();
    for group in groups {
        asked.groups.push((group.id.clone(), group.grid_over(stored.group(collection, &group.id))?));
    }
    for user in users {
        let Some(member) = Membership::find_by_uuid_and_org(&user.id, org_id, conn).await else {
            err!("User is not part of organization")
        };
        if member.access_all || skip == Some(&member.user_uuid) {
            continue;
        }
        let grid = user.grid_over(stored.user(&member.user_uuid, collection))?;
        asked.users.push((member, grid));
    }
    Ok(asked)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OrgKeyData {
    encrypted_private_key: String,
    public_key: String,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct BulkGroupIds {
    ids: Vec<GroupId>,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct BulkMembershipIds {
    ids: Vec<MembershipId>,
}

#[post("/organizations", data = "<data>")]
async fn create_organization(headers: Headers, data: Json<OrgData>, conn: DbConn) -> JsonResult {
    if !CONFIG.is_org_creation_allowed(&headers.user.email) {
        err!("User not allowed to create organizations")
    }
    if OrgPolicy::is_applicable_to_user(&headers.user.uuid, OrgPolicyType::SingleOrg, None, &conn).await {
        err!(
            "You may not create an organization. You belong to an organization which has a policy that prohibits you from being a member of any other organization."
        )
    }

    let data: OrgData = data.into_inner();
    let (private_key, public_key) = if let Some(keys) = data.keys {
        (Some(keys.encrypted_private_key), Some(keys.public_key))
    } else {
        (None, None)
    };
    // Keykeeper: its id and hybrid key pair, and the owner's quantum-safe
    // wrap of its key, checked before anything is written.
    let new = super::keykeeper_orgs::NewOrganization::checked(
        data.keykeeper_id.as_deref(),
        data.keykeeper_kem_public_key.as_deref(),
        data.keykeeper_kem_private_key.as_deref(),
        &data.key,
        &headers.user,
    )?;

    let org = new.organization(data.name, &data.billing_email, private_key, public_key);
    let mut member = Membership::new(headers.user.uuid, org.uuid.clone(), None);
    let collection = Collection::new(org.uuid.clone(), data.collection_name, None);

    member.akey = data.key;
    member.access_all = true;
    member.atype = MembershipType::Owner as i32;
    member.status = MembershipStatus::Confirmed as i32;

    // Keykeeper: only if no organization has its id.
    org.insert_new(&conn).await?;
    member.save(&conn).await?;
    collection.save(&conn).await?;
    // Keykeeper: its trial starts now, where plans are enforced (DESIGN.md,
    // "The trial clock").
    crate::db::models::start_trial_now(&crate::db::models::PlanOwner::Organization(org.uuid.clone()), &conn).await?;

    Ok(Json(org.to_json()))
}

#[delete("/organizations/<org_id>", data = "<data>")]
async fn delete_organization(
    org_id: OrganizationId,
    data: Json<PasswordOrOtpData>,
    headers: OwnerHeaders,
    conn: DbConn,
) -> EmptyResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let data: PasswordOrOtpData = data.into_inner();

    data.validate(&headers.user, true, &conn).await?;
    // Keykeeper: an MSP's people can't delete a client that has owners of its own.
    super::keykeeper_offboarding::ensure_may_delete_org(&org_id, &headers.user, &conn).await?;

    match Organization::find_by_uuid(&org_id, &conn).await {
        None => err!("Organization not found"),
        Some(org) => org.delete(&conn).await,
    }
}

#[post("/organizations/<org_id>/leave")]
async fn leave_organization(
    org_id: OrganizationId,
    headers: OrgMemberHeaders,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    if headers.membership.status != MembershipStatus::Confirmed as i32 {
        err!("You need to be a Member of the Organization to call this endpoint")
    }
    let membership = headers.membership;

    if membership.atype == MembershipType::Owner
        && Membership::count_confirmed_by_org_and_type(&org_id, MembershipType::Owner, &conn).await <= 1
    {
        err!("The last owner can't leave")
    }
    // Keykeeper: an MSP's client keeps one owner of its own (DESIGN.md, "Every
    // client names one of its own people as an owner").
    super::keykeeper_offboarding::keep_an_own_owner(&membership, &conn).await?;

    // Keykeeper: leaving is remembered as a removal is, in the removal's
    // transaction, so an install command they kept only lets them ask to join
    // again (keykeeper_offboarding.rs); the event, and the rest, once it's
    // saved (keykeeper_stale_memberships, `remove`).
    let left = super::keykeeper_offboarding::MemberEvent::by(
        EventType::OrganizationUserLeft,
        &membership,
        &headers.user.uuid,
        headers.device.atype,
        &headers.ip.ip,
        &conn,
    )
    .await;
    if !membership.remove(Some(super::keykeeper_offboarding::LEAVING), &conn).await? {
        return Ok(());
    }
    membership.after_removed(&conn).await?;
    left.log(&conn).await;
    // Keykeeper: their other open apps (the extension beside the web vault
    // they left from, a phone) sync and drop the organization's items, as
    // after a removal, instead of filling them until their next sync.
    nt.send_user_update(UpdateType::SyncOrgKeys, &headers.user, headers.device.push_uuid.as_ref(), &conn).await;
    super::keykeeper_offboarding::after_leaving(&membership, &conn).await
}

#[get("/organizations/<org_id>")]
async fn get_organization(org_id: OrganizationId, headers: OwnerHeaders, conn: DbConn) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    if let Some(organization) = Organization::find_by_uuid(&org_id, &conn).await {
        // Keykeeper: its plan's true values, where plans are enforced.
        let mut json = organization.to_json();
        crate::db::models::put_on_organization(&mut json, &org_id, &headers.user.uuid, &conn).await;
        Ok(Json(json))
    } else {
        err!("Can't find organization details")
    }
}

#[put("/organizations/<org_id>", data = "<data>")]
async fn put_organization(
    org_id: OrganizationId,
    headers: OwnerHeaders,
    data: Json<OrganizationUpdateData>,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }

    let data: OrganizationUpdateData = data.into_inner();

    let Some(mut org) = Organization::find_by_uuid(&org_id, &conn).await else {
        err!("Organization not found")
    };

    org.name = data.name;
    org.billing_email = data.billing_email.to_lowercase();

    org.save(&conn).await?;

    log_event(
        EventType::OrganizationUpdated,
        org_id.as_ref(),
        &org_id,
        &headers.user.uuid,
        headers.device.atype,
        &headers.ip.ip,
        &conn,
    )
    .await;

    // Keykeeper: its plan's true values, where plans are enforced.
    let mut json = org.to_json();
    crate::db::models::put_on_organization(&mut json, &org_id, &headers.user.uuid, &conn).await;
    Ok(Json(json))
}

// GET /api/collections?writeOnly=false
#[get("/collections")]
async fn get_user_collections(headers: Headers, conn: DbConn) -> Json<Value> {
    // Keykeeper: a member's own folder by its member's email, except to them.
    let memberships = Membership::find_confirmed_by_user(&headers.user.uuid, &conn).await;
    Json(json!({
        "data":
            Collection::find_by_user_uuid(headers.user.uuid, &conn).await
            .iter()
            .map(|col| {
                let mut json_object = col.to_json();
                let viewer = memberships.iter().find(|m| m.org_uuid == col.org_uuid);
                col.hide_own_email(&mut json_object, viewer.map(|m| &m.uuid));
                json_object
            })
            .collect::<Value>(),
        "object": "list",
        "continuationToken": null,
    }))
}

// Called during the SSO enrollment
// The `identifier` should be the value returned by `get_org_domain_sso_verified`
// The returned `Id` will then be passed to `get_master_password_policy` which will mainly ignore it
#[get("/organizations/<identifier>/auto-enroll-status")]
async fn get_auto_enroll_status(identifier: &str, headers: Headers, conn: DbConn) -> JsonResult {
    let org = if identifier == FAKE_SSO_IDENTIFIER {
        match Membership::find_main_user_org(&headers.user.uuid, &conn).await {
            Some(member) => Organization::find_by_uuid(&member.org_uuid, &conn).await,
            None => None,
        }
    } else if let Some(org) = super::keykeeper_sso::org_for_identifier(identifier, &conn).await {
        // Keykeeper: an organization's own SSO identifier.
        Some(org)
    } else {
        Organization::find_by_uuid(&identifier.into(), &conn).await
    };

    let (id, identifier, rp_auto_enroll) = match org {
        None => (identifier.to_owned(), identifier.to_owned(), false),
        Some(org) => (
            org.uuid.to_string(),
            org.uuid.to_string(),
            OrgPolicy::org_is_reset_password_auto_enroll(&org.uuid, &conn).await,
        ),
    };

    Ok(Json(json!({
        "id": id,
        "identifier": identifier,
        "resetPasswordEnabled": rp_auto_enroll,
    })))
}

#[get("/organizations/<org_id>/collections")]
async fn get_org_collections(org_id: OrganizationId, headers: ManagerHeadersLoose, conn: DbConn) -> JsonResult {
    if org_id != headers.membership.org_uuid {
        err!("Organization not found", "Organization id's do not match");
    }

    // Keykeeper: a custom role the guard admitted here reads the list for the
    // Members page, without access to all items.
    if !headers.membership.has_full_access() && headers.custom_permissions.is_none() {
        err_code!("Resource not found.", "User does not have full access", Status::NotFound.code);
    }

    Ok(Json(json!({
        "data": get_org_collections_impl(&org_id, Some(&headers.membership.uuid), &conn).await,
        "object": "list",
        "continuationToken": null,
    })))
}

#[get("/organizations/<org_id>/collections/details")]
async fn get_org_collections_details(org_id: OrganizationId, headers: ManagerHeadersLoose, conn: DbConn) -> JsonResult {
    if org_id != headers.membership.org_uuid {
        err!("Organization not found", "Organization id's do not match");
    }

    let Some(member) = Membership::find_by_user_and_org(&headers.user.uuid, &org_id, &conn).await else {
        err!("User is not part of organization")
    };

    // get all collection memberships for the current organization
    let col_users = CollectionUser::find_by_organization_swap_user_uuid_with_member_uuid(&org_id, &conn).await;

    // check if current user has full access to the organization (either directly or via any group)
    let has_full_access_to_org = member.has_full_access()
        || (CONFIG.org_groups_enabled() && GroupUser::has_full_access_by_member(&org_id, &member.uuid, &conn).await);

    // Keykeeper: what the caller can do in each folder, and each grant's grid
    // (DESIGN.md, "Folders and permissions"). Someone who doesn't manage a
    // folder sees no one else's access to it: a regular member who manages
    // some folders gets this list for their dialogs, and it lists who
    // reaches only the folders they manage.
    let access = Access::in_org(&headers.user.uuid, &org_id, &conn).await?;
    let collections = Collection::find_by_organization(&org_id, &conn).await;
    let collection_ids: Vec<CollectionId> = collections.iter().map(|c| c.uuid.clone()).collect();
    let extras = Extras::for_collections(&collection_ids, &conn).await?;
    let sees_access = |col: &CollectionId| {
        headers.custom_permissions.is_some()
            || headers.membership.atype >= MembershipType::Manager
            || access.in_collection(&org_id, col).is_some_and(|g| g.manage)
    };

    // Get all admins, owners and managers who can manage/access all
    // Those are currently not listed in the col_users but need to be listed too.
    let manage_all_members: Vec<Value> = Membership::find_confirmed_and_manage_all_by_org(&org_id, &conn)
        .await
        .into_iter()
        .map(|member| Grid::ALL.grant_json(&member.uuid))
        .collect();

    let mut data = Vec::new();
    for col in collections {
        // check whether the current user has access to the given collection
        let assigned = has_full_access_to_org
            || CollectionUser::has_access_to_collection_by_user(&col.uuid, &member.user_uuid, &conn).await
            || (CONFIG.org_groups_enabled()
                && GroupUser::has_access_to_collection_by_member(&col.uuid, &member.uuid, &conn).await);

        // If the user is a manager, and is not assigned to this collection, skip this and continue with the next collection
        if !assigned {
            continue;
        }

        let (users, groups): (Vec<Value>, Vec<Value>) = if sees_access(&col.uuid) {
            // get the users assigned directly to the given collection
            let mut users: Vec<Value> = col_users
                .iter()
                .filter(|collection_member| collection_member.collection_uuid == col.uuid)
                .map(|collection_member| collection_member.to_json_details_for_member(&extras))
                .collect();
            users.extend_from_slice(&manage_all_members);

            // get the group details for the given collection
            let groups: Vec<Value> = if CONFIG.org_groups_enabled() {
                CollectionGroup::find_by_collection(&col.uuid, &conn)
                    .await
                    .iter()
                    .map(|g| g.to_json_details_for_group(&extras))
                    .collect()
            } else {
                Vec::new()
            };
            (users, groups)
        } else {
            (Vec::new(), Vec::new())
        };

        let mut json_object = col.to_json_with_grid(access.in_collection(&org_id, &col.uuid));
        // Keykeeper: a member's own folder by its member's email, except to them.
        col.hide_own_email(&mut json_object, Some(&member.uuid));
        json_object["assigned"] = json!(assigned);
        json_object["users"] = json!(users);
        json_object["groups"] = json!(groups);
        json_object["object"] = json!("collectionAccessDetails");
        json_object["unmanaged"] = json!(false);
        data.push(json_object);
    }

    Ok(Json(json!({
        "data": data,
        "object": "list",
        "continuationToken": null,
    })))
}

/// Keykeeper: `viewer` is the membership the answer is for, whose own folder
/// isn't named by their email to them.
async fn get_org_collections_impl(org_id: &OrganizationId, viewer: Option<&MembershipId>, conn: &DbConn) -> Value {
    Collection::find_by_organization(org_id, conn)
        .await
        .iter()
        .map(|col| {
            let mut json_object = col.to_json();
            col.hide_own_email(&mut json_object, viewer);
            json_object
        })
        .collect::<Value>()
}

/// Keykeeper: takes everyone's grant to a folder away, as upstream's route
/// does before it saves the ones it was sent, but a member's own folder
/// stays theirs (DESIGN.md, "Each member's own folder"): their grant is never
/// taken away here, not even for a moment. A change that names them replaces
/// it with what it says (`save_user`); one that doesn't leaves it.
async fn clear_grants(collection: &Collection, conn: &DbConn) -> EmptyResult {
    let keep = match &collection.keykeeper_own_member {
        Some(own) => Membership::find_by_uuid_and_org(own, &collection.org_uuid, conn).await.map(|m| m.user_uuid),
        None => None,
    };
    folder_permissions::delete_users_except(&collection.uuid, keep.as_ref(), conn).await
}

#[post("/organizations/<org_id>/collections", data = "<data>")]
async fn post_organization_collections(
    org_id: OrganizationId,
    headers: ManagerHeadersLoose,
    data: Json<FullCollectionData>,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.membership.org_uuid {
        err!("Organization not found", "Organization id's do not match");
    }
    let data: FullCollectionData = data.into_inner();
    data.validate(&org_id, &conn).await?;

    // Keykeeper: and a regular member who manages a folder (admitted to read
    // what its dialog needs) doesn't make folders: owners, admins, and custom
    // roles that manage shared folders do.
    let custom = headers.custom_permissions.as_ref().is_some_and(|r| r.manage_collections);
    if !custom
        && ((headers.membership.atype == MembershipType::Manager && !headers.membership.access_all)
            || headers.membership.atype == MembershipType::User)
    {
        err!("You don't have permission to create collections")
    }
    // Keykeeper: nothing new is added to an organization whose plan has
    // ended (DESIGN.md, "What happens when payment stops").
    super::keykeeper_plan_limits::refuse_if_ended(&org_id, &conn).await?;

    // Keykeeper: a custom role sets no directory id, and gives others no more
    // than it has in the new folder: every capability but manage, which it
    // gets itself (keykeeper_roles::check_folder_access). Its own entry, which
    // upstream's dialog adds as Can manage, is replaced by that.
    let external_id = if custom {
        None
    } else {
        data.external_id
    };
    let collection = Collection::new(org_id.clone(), data.name, external_id);
    let creator = custom.then(|| headers.membership.user_uuid.clone());
    if let Some(creator) = &creator {
        let reach = Reach::of(creator, &org_id, &conn).await?.with_new(&collection.uuid);
        let stored = folder_permissions::Stored::default();
        let asked =
            asked_folder_access(&collection.uuid, &org_id, &data.groups, &data.users, &stored, Some(creator), &conn)
                .await?;
        keykeeper_roles::check_folder_access(&reach, creator, &org_id, &collection.uuid, &stored, &asked, &conn)
            .await?;
    }
    collection.save(&conn).await?;

    log_event(
        EventType::CollectionCreated,
        &collection.uuid,
        &org_id,
        &headers.user.uuid,
        headers.device.atype,
        &headers.ip.ip,
        &conn,
    )
    .await;

    // Keykeeper: each grant with its grid, checked in validate().
    for group in data.groups {
        folder_permissions::save_group(&collection.uuid, &group.id, &org_id, &group.grid()?, &conn).await?;
    }

    for user in data.users {
        let Some(member) = Membership::find_by_uuid_and_org(&user.id, &org_id, &conn).await else {
            err!("User is not part of organization")
        };

        if member.access_all || creator.as_ref() == Some(&member.user_uuid) {
            continue;
        }

        folder_permissions::save_user(&member.user_uuid, &collection.uuid, &user.grid()?, &conn).await?;
    }
    if creator.is_some() && !headers.membership.access_all {
        folder_permissions::save_user(&headers.membership.user_uuid, &collection.uuid, &Grid::EVERY_ITEM, &conn)
            .await?;
    }

    // Keykeeper: with `assigned`, which upstream's web vault reads.
    Ok(Json(collection.to_json_saved(&headers.membership.user_uuid, &conn).await))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BulkCollectionAccessData {
    collection_ids: Vec<CollectionId>,
    groups: Vec<CollectionGroupData>,
    users: Vec<CollectionMembershipData>,
}

#[post("/organizations/<org_id>/collections/bulk-access", data = "<data>", rank = 1)]
async fn post_bulk_access_collections(
    org_id: OrganizationId,
    headers: ManagerHeadersLoose,
    data: Json<BulkCollectionAccessData>,
    conn: DbConn,
) -> EmptyResult {
    if org_id != headers.membership.org_uuid {
        err!("Organization not found", "Organization id's do not match");
    }
    let data: BulkCollectionAccessData = data.into_inner();

    if Organization::find_by_uuid(&org_id, &conn).await.is_none() {
        err!("Can't find organization details")
    }

    // The collections and members are checked below, the groups only here.
    let org_groups = Group::find_by_organization(&org_id, &conn).await;
    let org_group_ids: HashSet<&GroupId> = org_groups.iter().map(|g| &g.uuid).collect();
    if let Some(g) = data.groups.iter().find(|g| !org_group_ids.contains(&g.id)) {
        err!("Invalid group", format!("Group {} does not belong to organization {}!", g.id.escape_debug(), org_id))
    }
    // Keykeeper: every grid follows the grid's rules, and every folder is
    // one the caller manages, before anything changes.
    for g in &data.groups {
        g.grid()?;
    }
    for u in &data.users {
        u.grid()?;
    }
    // Keykeeper: a custom role that manages shared folders, on the folders it
    // reaches, giving no more than it has (keykeeper_roles::check_folder_access).
    let custom = headers.custom_permissions.is_some();
    if custom {
        let actor = &headers.membership.user_uuid;
        let reach = Reach::of(actor, &org_id, &conn).await?;
        for col_id in &data.collection_ids {
            if Collection::find_by_uuid_and_org(col_id, &org_id, &conn).await.is_none() {
                err!("Collection not found")
            }
            let stored = folder_permissions::Stored::of_collection(col_id, &conn).await?;
            let asked = asked_folder_access(col_id, &org_id, &data.groups, &data.users, &stored, None, &conn).await?;
            keykeeper_roles::check_folder_access(&reach, actor, &org_id, col_id, &stored, &asked, &conn).await?;
        }
    } else {
        for col_id in &data.collection_ids {
            if !folder_permissions::manages(&headers.membership.user_uuid, &org_id, col_id, &conn).await? {
                err!("Collection not found", "The current user isn't a manager for this collection")
            }
        }
    }

    for col_id in data.collection_ids {
        let Some(collection) = Collection::find_by_uuid_and_org(&col_id, &org_id, &conn).await else {
            err!("Collection not found")
        };

        if !custom && !collection.is_manageable_by_user(&headers.membership.user_uuid, &conn).await? {
            err!("Collection not found", "The current user isn't a manager for this collection")
        }

        // update collection modification date
        collection.save(&conn).await?;

        log_event(
            EventType::CollectionUpdated,
            &collection.uuid,
            &org_id,
            &headers.user.uuid,
            headers.device.atype,
            &headers.ip.ip,
            &conn,
        )
        .await;

        // Keykeeper: a grant sent back without our grid keeps the one it had.
        let stored = folder_permissions::Stored::of_collection(&col_id, &conn).await?;
        CollectionGroup::delete_all_by_collection(&col_id, &org_id, &conn).await?;
        for group in &data.groups {
            let grid = group.grid_over(stored.group(&col_id, &group.id))?;
            folder_permissions::save_group(&col_id, &group.id, &org_id, &grid, &conn).await?;
        }

        clear_grants(&collection, &conn).await?;
        for user in &data.users {
            let Some(member) = Membership::find_by_uuid_and_org(&user.id, &org_id, &conn).await else {
                err!("User is not part of organization")
            };

            // Keykeeper: their own folder's grant, during a turn with every
            // folder too, so it's what they have when the turn ends.
            if member.access_all && !collection.is_own_folder_of(&member.uuid) {
                continue;
            }

            let grid = user.grid_over(stored.user(&member.user_uuid, &col_id))?;
            folder_permissions::save_user(&member.user_uuid, &col_id, &grid, &conn).await?;
        }
    }

    Ok(())
}

#[put("/organizations/<org_id>/collections/<col_id>", data = "<data>")]
async fn put_organization_collection_update(
    org_id: OrganizationId,
    col_id: CollectionId,
    headers: ManagerHeaders,
    data: Json<FullCollectionData>,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let data: FullCollectionData = data.into_inner();
    data.validate(&org_id, &conn).await?;

    if Organization::find_by_uuid(&org_id, &conn).await.is_none() {
        err!("Can't find organization details")
    }

    let Some(mut collection) = Collection::find_by_uuid_and_org(&col_id, &org_id, &conn).await else {
        err!("Collection not found")
    };

    // Keykeeper: the grants as they are, so a grant sent back without our grid
    // keeps the one it had. A custom role that manages shared folders changes
    // only one it reaches, giving no more than it has, and leaves its
    // directory id alone (keykeeper_roles::check_folder_access).
    let stored = folder_permissions::Stored::of_collection(&col_id, &conn).await?;
    if headers.custom_permissions.is_some() {
        let actor = &headers.user.uuid;
        let reach = Reach::of(actor, &org_id, &conn).await?;
        let asked = asked_folder_access(&col_id, &org_id, &data.groups, &data.users, &stored, None, &conn).await?;
        keykeeper_roles::check_folder_access(&reach, actor, &org_id, &col_id, &stored, &asked, &conn).await?;
    } else {
        collection.external_id = match data.external_id {
            Some(external_id) if !external_id.trim().is_empty() => Some(external_id),
            _ => None,
        };
    }
    collection.name = data.name;

    collection.save(&conn).await?;

    log_event(
        EventType::CollectionUpdated,
        &collection.uuid,
        &org_id,
        &headers.user.uuid,
        headers.device.atype,
        &headers.ip.ip,
        &conn,
    )
    .await;

    // Keykeeper: each grant with its grid, checked in validate(), over the
    // one it had (read above).
    CollectionGroup::delete_all_by_collection(&col_id, &org_id, &conn).await?;

    for group in data.groups {
        let grid = group.grid_over(stored.group(&col_id, &group.id))?;
        folder_permissions::save_group(&col_id, &group.id, &org_id, &grid, &conn).await?;
    }

    clear_grants(&collection, &conn).await?;

    for user in data.users {
        let Some(member) = Membership::find_by_uuid_and_org(&user.id, &org_id, &conn).await else {
            err!("User is not part of organization")
        };

        // Keykeeper: their own folder's grant, during a turn with every
        // folder too, so it's what they have when the turn ends.
        if member.access_all && !collection.is_own_folder_of(&member.uuid) {
            continue;
        }

        let grid = user.grid_over(stored.user(&member.user_uuid, &col_id))?;
        folder_permissions::save_user(&member.user_uuid, &col_id, &grid, &conn).await?;
    }

    // Keykeeper: with `assigned`, which upstream's web vault reads.
    Ok(Json(collection.to_json_saved(&headers.user.uuid, &conn).await))
}

async fn delete_organization_collection_impl(
    org_id: &OrganizationId,
    col_id: &CollectionId,
    headers: &ManagerHeaders,
    conn: &DbConn,
) -> EmptyResult {
    if org_id != &headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let Some(collection) = Collection::find_by_uuid_and_org(col_id, org_id, conn).await else {
        err!("Collection not found", "Collection does not exist or does not belong to this organization")
    };
    // Keykeeper: a custom role that manages shared folders deletes one it
    // reaches and can delete items in (keykeeper_roles::Reach).
    if headers.custom_permissions.is_some() {
        Reach::of(&headers.user.uuid, org_id, conn).await?.ensure_may_delete_folder(col_id)?;
    }
    log_event(
        EventType::CollectionDeleted,
        &collection.uuid,
        org_id,
        &headers.user.uuid,
        headers.device.atype,
        &headers.ip.ip,
        conn,
    )
    .await;
    collection.delete(conn).await
}

#[delete("/organizations/<org_id>/collections/<col_id>")]
async fn delete_organization_collection(
    org_id: OrganizationId,
    col_id: CollectionId,
    headers: ManagerHeaders,
    conn: DbConn,
) -> EmptyResult {
    delete_organization_collection_impl(&org_id, &col_id, &headers, &conn).await
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct BulkCollectionIds {
    ids: Vec<CollectionId>,
}

#[delete("/organizations/<org_id>/collections", data = "<data>")]
async fn bulk_delete_organization_collections(
    org_id: OrganizationId,
    headers: ManagerHeadersLoose,
    data: Json<BulkCollectionIds>,
    conn: DbConn,
) -> EmptyResult {
    if org_id != headers.membership.org_uuid {
        err!("Organization not found", "Organization id's do not match");
    }
    let data: BulkCollectionIds = data.into_inner();

    let collections = data.ids;

    let headers = ManagerHeaders::from_loose(headers, &collections, &conn).await?;
    // Keykeeper: a custom role's folders are all checked before any goes.
    if headers.custom_permissions.is_some() {
        let reach = Reach::of(&headers.user.uuid, &org_id, &conn).await?;
        for col_id in &collections {
            reach.ensure_may_delete_folder(col_id)?;
        }
    }

    for col_id in collections {
        delete_organization_collection_impl(&org_id, &col_id, &headers, &conn).await?;
    }
    Ok(())
}

#[get("/organizations/<org_id>/collections/<col_id>/details")]
async fn get_org_collection_detail(
    org_id: OrganizationId,
    col_id: CollectionId,
    headers: ManagerHeaders,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    // Keykeeper: a custom role that manages shared folders reads the ones it
    // reaches.
    if headers.custom_permissions.is_some() {
        Reach::of(&headers.user.uuid, &org_id, &conn).await?.ensure_reaches(&col_id)?;
    }
    match Collection::find_by_uuid_and_user(&col_id, headers.user.uuid.clone(), &conn).await {
        None => err!("Collection not found"),
        Some(collection) => {
            if collection.org_uuid != org_id {
                err!("Collection is not owned by organization")
            }

            let Some(member) = Membership::find_by_user_and_org(&headers.user.uuid, &org_id, &conn).await else {
                err!("User is not part of organization")
            };

            // Keykeeper: each grant's grid.
            let extras = Extras::for_collections(std::slice::from_ref(&collection.uuid), &conn).await?;
            let groups: Vec<Value> = if CONFIG.org_groups_enabled() {
                CollectionGroup::find_by_collection(&collection.uuid, &conn)
                    .await
                    .iter()
                    .map(|g| g.to_json_details_for_group(&extras))
                    .collect()
            } else {
                // The Bitwarden clients seem to call this API regardless of whether groups are enabled,
                // so just act as if there are no groups.
                Vec::new()
            };

            let users: Vec<Value> =
                CollectionUser::find_by_org_and_coll_swap_user_uuid_with_member_uuid(&org_id, &collection.uuid, &conn)
                    .await
                    .iter()
                    .map(|collection_member| collection_member.to_json_details_for_member(&extras))
                    .collect();

            let assigned = Collection::can_access_collection(&member, &collection.uuid, &conn).await;

            let mut json_object = collection.to_json_details(&headers.user.uuid, None, &conn).await;
            json_object["assigned"] = json!(assigned);
            json_object["users"] = json!(users);
            json_object["groups"] = json!(groups);
            json_object["object"] = json!("collectionAccessDetails");

            Ok(Json(json_object))
        }
    }
}

#[get("/organizations/<org_id>/collections/<col_id>/users")]
async fn get_collection_users(
    org_id: OrganizationId,
    col_id: CollectionId,
    headers: ManagerHeaders,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    // Get org and collection, check that collection is from org
    let Some(collection) = Collection::find_by_uuid_and_org(&col_id, &org_id, &conn).await else {
        err!("Collection not found in Organization")
    };
    // Keykeeper: a custom role that manages shared folders reads the ones it
    // reaches.
    if headers.custom_permissions.is_some() {
        Reach::of(&headers.user.uuid, &org_id, &conn).await?.ensure_reaches(&col_id)?;
    }

    // Keykeeper: each grant's grid.
    let extras = Extras::for_collections(std::slice::from_ref(&collection.uuid), &conn).await?;
    let mut member_list = Vec::new();
    for col_user in CollectionUser::find_by_collection(&collection.uuid, &conn).await {
        member_list.push(
            Membership::find_by_user_and_org(&col_user.user_uuid, &org_id, &conn)
                .await
                .unwrap()
                .to_json_user_access_restrictions(&extras.user(&col_user)),
        );
    }

    Ok(Json(json!(member_list)))
}

#[derive(FromForm)]
pub(super) struct OrgIdData {
    #[field(name = "organizationId")]
    organization_id: OrganizationId,
}

/// Keykeeper: no items, for someone who can't open the organization's items
/// now: 30 days after its plan ended, until it's paid for, only its own owners
/// can (DESIGN.md, "What happens when payment stops"). An empty list, not an
/// error, so the admin console still opens.
fn no_org_items() -> Json<Value> {
    Json(json!({
        "data": [],
        "object": "list",
        "continuationToken": null,
    }))
}

#[get("/ciphers/organization-details?<data..>")]
async fn get_org_details(data: OrgIdData, headers: ManagerHeadersLoose, conn: DbConn) -> JsonResult {
    if data.organization_id != headers.membership.org_uuid {
        err_code!("Resource not found.", "Organization id's do not match", Status::NotFound.code);
    }
    if super::keykeeper_plan_limits::shared_items_closed(&headers.user.uuid, &data.organization_id, &conn).await {
        return Ok(no_org_items());
    }

    // Keykeeper: a custom role with reports, or that manages shared folders,
    // without access to all items, gets the items it reaches: what its own
    // vault shows of the organization (DESIGN.md, "Roles and permissions").
    if !headers.membership.has_full_access() {
        if headers.custom_permissions.is_none() {
            err_code!("Resource not found.", "User does not have full access", Status::NotFound.code);
        }
        let reached: Vec<Cipher> = Cipher::find_by_user_visible(&headers.user.uuid, &conn)
            .await
            .into_iter()
            .filter(|c| c.organization_uuid.as_ref() == Some(&data.organization_id))
            .collect();
        return Ok(Json(json!({
            "data": org_details_json(reached, &headers.host, &headers.user.uuid, &conn).await?,
            "object": "list",
            "continuationToken": null,
        })));
    }

    Ok(Json(json!({
        "data": get_org_details_impl(&data.organization_id, &headers.host, &headers.user.uuid, &conn).await?,
        "object": "list",
        "continuationToken": null,
    })))
}

// Keykeeper: the items on the admin console's Collections page for anyone
// upstream's web vault doesn't let edit every item: managers without access
// to all items, and every custom role (DESIGN.md, "Roles and permissions").
// Which items: assigned_items.
//
// Who: owners, admins, and managers (the guard), and custom roles with
// reports or that manage shared folders (the guard, by ROUTES in
// keykeeper_roles.rs). Everyone else gets 404: a regular member, a member
// admitted only because they manage a folder, and a custom role without
// either permission ("You can't do that here.").
#[get("/ciphers/organization-details/assigned?<data..>")]
async fn get_org_details_assigned(data: OrgIdData, headers: ManagerHeadersLoose, conn: DbConn) -> JsonResult {
    if data.organization_id != headers.membership.org_uuid {
        err_code!("Resource not found.", "Organization id's do not match", Status::NotFound.code);
    }
    if headers.folder_manager {
        err_code!("Resource not found.", "Not for a folder's manager", Status::NotFound.code);
    }
    if super::keykeeper_plan_limits::shared_items_closed(&headers.user.uuid, &data.organization_id, &conn).await {
        return Ok(no_org_items());
    }

    let (items, cipher_sync_data) = assigned_items(&headers.membership, &conn).await?;
    Ok(Json(json!({
        "data": org_items_json(items, &cipher_sync_data, &headers.host, &headers.user.uuid, &conn).await?,
        "object": "list",
        "continuationToken": null,
    })))
}

/// Keykeeper: of the organization's items this member already sees, those in
/// at least one shared folder they reach: never an item in a folder they
/// don't reach, or in no folder. Returned with their sync data, whose
/// cipher_collections (each item's folders they reach, as sync lists them)
/// decided it and are the answer's collectionIds.
async fn assigned_items(member: &Membership, conn: &DbConn) -> ApiResult<(Vec<Cipher>, CipherSyncData)> {
    let (user_id, org_id) = (&member.user_uuid, &member.org_uuid);

    // What they already see of the organization: every item with full access
    // (owners, admins, and access to all items), as get_org_details lists
    // them, and otherwise what their own vault shows of it, as get_org_details
    // lists them for a custom role.
    let seen: Vec<Cipher> = if member.has_full_access() {
        Cipher::find_by_org(org_id, conn).await
    } else {
        Cipher::find_by_user_visible(user_id, conn)
            .await
            .into_iter()
            .filter(|c| c.organization_uuid.as_ref() == Some(org_id))
            .collect()
    };

    // Of those, the ones in a shared folder they reach.
    let cipher_sync_data = CipherSyncData::new(user_id, CipherSyncType::Organization, conn).await?;
    let in_a_folder_they_reach =
        |c: &Cipher| cipher_sync_data.cipher_collections.get(&c.uuid).is_some_and(|folders| !folders.is_empty());
    let assigned: Vec<Cipher> = seen.into_iter().filter(in_a_folder_they_reach).collect();
    Ok((assigned, cipher_sync_data))
}

async fn get_org_details_impl(
    org_id: &OrganizationId,
    host: &str,
    user_id: &UserId,
    conn: &DbConn,
) -> Result<Value, crate::Error> {
    org_details_json(Cipher::find_by_org(org_id, conn).await, host, user_id, conn).await
}

/// Keykeeper: these items as the organization's admin view lists them.
async fn org_details_json(
    ciphers: Vec<Cipher>,
    host: &str,
    user_id: &UserId,
    conn: &DbConn,
) -> Result<Value, crate::error::Error> {
    let cipher_sync_data = CipherSyncData::new(user_id, CipherSyncType::Organization, conn).await?;
    org_items_json(ciphers, &cipher_sync_data, host, user_id, conn).await
}

/// Keykeeper: as org_details_json, with the caller's sync data already read.
async fn org_items_json(
    ciphers: Vec<Cipher>,
    cipher_sync_data: &CipherSyncData,
    host: &str,
    user_id: &UserId,
    conn: &DbConn,
) -> Result<Value, crate::error::Error> {
    let mut ciphers_json = Vec::with_capacity(ciphers.len());
    for c in ciphers {
        ciphers_json.push(c.to_json(host, user_id, Some(cipher_sync_data), CipherSyncType::Organization, conn).await?);
    }
    Ok(json!(ciphers_json))
}

// Returning a Domain/Organization here allow to prefill it and prevent prompting the user
// So we return a dummy value, since we only support a single SSO integration, and do not use the response anywhere
// In use since `v2025.6.0`, appears to use only the first `organizationIdentifier`
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OrgDomainSsoData {
    email: String,
}

// Keykeeper: the organization whose verified domain the email is at, if its
// single sign-on is on (keykeeper_sso). Upstream's server-wide SSO answered a
// dummy here.
#[post("/organizations/domain/sso/verified", data = "<data>")]
async fn get_org_domain_sso_verified(data: Json<OrgDomainSsoData>, ip: ClientIp, conn: DbConn) -> JsonResult {
    crate::ratelimit::check_limit_prelogin(&ip.ip)?;
    Ok(Json(super::keykeeper_sso::verified_for_email(&data.email, &conn).await))
}

#[derive(FromForm)]
struct GetOrgUserData {
    #[field(name = "includeCollections")]
    include_collections: Option<bool>,
    #[field(name = "includeGroups")]
    include_groups: Option<bool>,
}

#[get("/organizations/<org_id>/users?<data..>")]
async fn get_members(
    data: GetOrgUserData,
    org_id: OrganizationId,
    headers: ManagerHeadersLoose,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.membership.org_uuid {
        err!("Organization not found", "Organization id's do not match");
    }

    // Keykeeper: or a custom role that manages members or account recovery.
    if !headers.membership.has_full_access() && headers.custom_permissions.is_none() {
        err_code!("Resource not found.", "User does not have full access", Status::NotFound.code);
    }

    let mut users_json = Vec::new();
    for u in Membership::find_by_org(&org_id, &conn).await {
        // The user can be a manager instead of an admin, but we've checked above that they have full access
        users_json.push(
            u.to_json_details_for_admin(
                data.include_collections.unwrap_or(false),
                data.include_groups.unwrap_or(false),
                &conn,
            )
            .await?,
        );
    }

    Ok(Json(json!({
        "data": users_json,
        "object": "list",
        "continuationToken": null,
    })))
}

#[post("/organizations/<org_id>/keys", data = "<data>")]
async fn post_org_keys(
    org_id: OrganizationId,
    data: Json<OrgKeyData>,
    headers: AdminHeaders,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let data: OrgKeyData = data.into_inner();

    let mut org = if let Some(organization) = Organization::find_by_uuid(&org_id, &conn).await {
        if organization.private_key.is_some() && organization.public_key.is_some() {
            err!("Organization Keys already exist")
        }
        organization
    } else {
        err!("Can't find organization details")
    };

    org.private_key = Some(data.encrypted_private_key);
    org.public_key = Some(data.public_key);

    org.save(&conn).await?;

    Ok(Json(json!({
        "object": "organizationKeys",
        "publicKey": org.public_key,
        "privateKey": org.private_key,
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InviteData {
    emails: Vec<String>,
    groups: Vec<GroupId>,
    r#type: NumberOrString,
    collections: Option<Vec<CollectionData>>,
    #[serde(default)]
    permissions: HashMap<String, Value>,
    /// Keykeeper: seals the inviter's app made, by email, so apps confirming
    /// in the background know an admin invited each person. See DESIGN.md,
    /// "Joins a hacked server can't forge".
    #[serde(default)]
    keykeeper_seals: HashMap<String, String>,
}

impl InviteData {
    async fn validate(&self, org_id: &OrganizationId, conn: &DbConn) -> EmptyResult {
        // Keykeeper: every grid follows the grid's rules, before anything changes.
        for c in self.collections.iter().flatten() {
            c.grid()?;
        }
        let org_collections = Collection::find_by_organization(org_id, conn).await;
        let org_collection_ids: HashSet<&CollectionId> = org_collections.iter().map(|c| &c.uuid).collect();
        if let Some(e) = self.collections.iter().flatten().find(|c| !org_collection_ids.contains(&c.id)) {
            err!(
                "Invalid collection",
                format!("Collection {} does not belong to organization {}!", e.id.escape_debug(), org_id)
            )
        }

        let org_groups = Group::find_by_organization(org_id, conn).await;
        let org_group_ids: HashSet<&GroupId> = org_groups.iter().map(|c| &c.uuid).collect();
        if let Some(e) = self.groups.iter().find(|g| !org_group_ids.contains(g)) {
            err!("Invalid group", format!("Group {} does not belong to organization {}!", e.escape_debug(), org_id))
        }

        // Keykeeper: seals are checked before anyone is invited.
        for seal in self.keykeeper_seals.values() {
            super::keykeeper_enrollment::checked_expiring_seal(Some(seal))?;
        }

        Ok(())
    }
}

#[post("/organizations/<org_id>/users/invite", data = "<data>")]
async fn send_invite(
    org_id: OrganizationId,
    data: Json<InviteData>,
    headers: AdminHeaders,
    conn: DbConn,
) -> EmptyResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    // Keykeeper: nothing new is added to an organization whose plan has
    // ended (DESIGN.md, "What happens when payment stops").
    super::keykeeper_plan_limits::refuse_if_ended(&org_id, &conn).await?;
    let data: InviteData = data.into_inner();
    data.validate(&org_id, &conn).await?;
    // Keykeeper: a family has room for so many people, counting everyone
    // invited (DESIGN.md, "What the server refuses").
    let inviting = i64::try_from(data.emails.len()).unwrap_or(i64::MAX);
    super::keykeeper_plan_limits::refuse_if_family_full(&org_id, inviting, &conn).await?;

    // HACK: We need the raw user-type to be sure custom role is selected to determine the access_all permission
    // The from_str() will convert the custom role type into a manager role type
    let raw_type = &data.r#type.into_string();
    // Membership::from_str will convert custom (4) to manager (3)
    let new_type = if let Some(new_type) = MembershipType::from_str(raw_type) {
        new_type as i32
    } else {
        err!("Invalid type")
    };
    // Keykeeper: a Custom role with our permissions is a regular member plus those permissions.
    let custom_role = keykeeper_roles::CustomPermissions::from_request(raw_type, &data.permissions)?;
    // Keykeeper: custom roles are a company feature, which a family doesn't have.
    if raw_type == "4" {
        super::keykeeper_plan_limits::refuse_company_feature(&org_id, &conn).await?;
    }
    let new_type = if custom_role.is_some() {
        MembershipType::User as i32
    } else {
        new_type
    };

    if new_type != MembershipType::User && headers.membership_type != MembershipType::Owner {
        err!("Only Owners can invite Managers, Admins or Owners")
    }
    // Keykeeper: once the organization has an owner of its own, only its own
    // owners invite owners (keykeeper_offboarding.rs).
    if new_type == MembershipType::Owner {
        super::keykeeper_offboarding::check_owner_grant(&org_id, &headers.user, &conn).await?;
    }

    // HACK: This converts the Custom role which has the `Manage all collections` box checked into an access_all flag
    // Since the parent checkbox is not sent to the server we need to check and verify the child checkboxes
    // If the box is not checked, the user will still be a manager, but not with the access_all permission
    // Keykeeper: or a custom role given access to all items, which only owners
    // and admins give (ensure_regular_grant).
    let access_all = new_type >= MembershipType::Admin
        || (raw_type.eq("4")
            && data.permissions.get("editAnyCollection") == Some(&json!(true))
            && data.permissions.get("deleteAnyCollection") == Some(&json!(true))
            && data.permissions.get("createNewCollections") == Some(&json!(true)))
        || keykeeper_roles::access_all_requested(custom_role.as_ref(), &data.permissions);
    // Keykeeper: a custom role can only add regular members.
    keykeeper_roles::ensure_regular_grant(
        headers.custom_permissions.as_ref(),
        new_type,
        custom_role.as_ref(),
        access_all,
    )?;
    // Keykeeper: and only to collections it reaches, and to groups only with
    // manage groups, each within its reach.
    if let Some(acting_as) = &headers.custom_permissions {
        let reach = Reach::of(&headers.user.uuid, &org_id, &conn).await?;
        let asked: HashSet<GroupId> = data.groups.iter().cloned().collect();
        keykeeper_roles::check_member_groups(acting_as, &reach, &org_id, true, &HashSet::new(), &asked, &conn).await?;
        for col in data.collections.iter().flatten() {
            reach.ensure_grant(&col.id, &col.grid()?)?;
        }
    }

    let mut user_created: bool;
    for email in &data.emails {
        let mut member_status = MembershipStatus::Invited as i32;
        let user = match User::find_by_mail(email, &conn).await {
            None => {
                if !CONFIG.invitations_allowed() {
                    err!(format!("User does not exist: {}", email.escape_debug()))
                }

                if !CONFIG.is_email_domain_allowed(email) {
                    err!("Email domain not eligible for invitations")
                }

                if !CONFIG.mail_enabled() {
                    Invitation::new(email).save(&conn).await?;
                }

                let mut new_user = User::new(email, None);
                new_user.create(&conn).await?;
                user_created = true;
                new_user
            }
            Some(user) => {
                if Membership::find_by_user_and_org(&user.uuid, &org_id, &conn).await.is_some() {
                    err!(format!("User already in organization: {}", email.escape_debug()))
                }
                // Keykeeper: a new invitation clears an earlier removal (keykeeper_offboarding.rs).
                super::keykeeper_offboarding::on_invite(&org_id, &user, &headers.user, &conn).await?;

                if !CONFIG.mail_enabled() {
                    if user.password_hash.is_empty() {
                        Invitation::new(email).save(&conn).await?;
                    } else {
                        // automatically accept existing users if mail is disabled
                        member_status = MembershipStatus::Accepted as i32;
                    }
                }
                user_created = false;
                user
            }
        };

        // Keykeeper: an account invited without email joins at once, and may
        // come under two-step login for admins.
        let watch = super::keykeeper_two_step::Watch::user(&user.uuid, &conn).await?;
        let mut new_member = Membership::new(user.uuid.clone(), org_id.clone(), Some(headers.user.email.clone()));
        new_member.access_all = access_all;
        new_member.atype = new_type;
        new_member.status = member_status;
        // Keykeeper: a family's people are counted as each one is added, so
        // invitations at once can't take one place twice.
        if let Err(e) = super::keykeeper_plan_limits::save_counted(&new_member, &conn).await {
            if user_created {
                user.delete(&conn).await?;
            }
            return Err(e);
        }
        // Keykeeper: joined at once without email, so not by them.
        if member_status == MembershipStatus::Accepted as i32 {
            super::keykeeper_two_step::accepted_without_them(vec![new_member.uuid.clone()], &conn).await?;
        }
        if custom_role.is_some() {
            keykeeper_roles::set(&new_member.uuid, custom_role.as_ref(), &conn).await?;
        }
        // Keykeeper: the invitation's seal, or none, so an earlier one never vouches for this.
        let seal = data.keykeeper_seals.iter().find(|(e, _)| e.eq_ignore_ascii_case(email)).map(|(_, seal)| seal);
        crate::db::models::JoinSeal::set(
            &org_id,
            email,
            crate::db::models::SealKind::Invite,
            super::keykeeper_enrollment::checked_expiring_seal(seal)?,
            &conn,
        )
        .await?;

        if CONFIG.mail_enabled() {
            let org_name = if let Some(org) = Organization::find_by_uuid(&org_id, &conn).await {
                org.name
            } else {
                err!("Error looking up organization")
            };

            if let Err(e) = mail::send_invite(
                &user,
                org_id.clone(),
                new_member.uuid.clone(),
                &org_name,
                Some(headers.user.email.clone()),
                // Keykeeper: the organization's invitation lifetime, and
                // whether its admins see members' own passwords' numbers.
                invite_hours(&org_id, &conn).await,
                &super::keykeeper_own_folders::invite_notes(&org_id, &conn).await?,
            )
            .await
            {
                // Upon error delete the user, invite and org member records when needed
                if user_created {
                    user.delete(&conn).await?;
                } else {
                    new_member.delete(&conn).await?;
                }

                err!(format!("Error sending invite: {e:?} "));
            }
        }

        log_event(
            EventType::OrganizationUserInvited,
            &new_member.uuid,
            &org_id,
            &headers.user.uuid,
            headers.device.atype,
            &headers.ip.ip,
            &conn,
        )
        .await;

        // If no accessAll, add the collections received
        // Keykeeper: each grant with its grid, checked in validate().
        if !access_all {
            for col in data.collections.iter().flatten() {
                match Collection::find_by_uuid_and_org(&col.id, &org_id, &conn).await {
                    None => err!("Collection not found in Organization"),
                    Some(collection) => {
                        folder_permissions::save_user(&user.uuid, &collection.uuid, &col.grid()?, &conn).await?;
                    }
                }
            }
        }

        for group_id in &data.groups {
            if Group::find_by_uuid_and_org(group_id, &org_id, &conn).await.is_none() {
                err!("Group not found in Organization")
            }
            let mut group_entry = GroupUser::new(group_id.clone(), new_member.uuid.clone());
            group_entry.save(&conn).await?;
        }
        watch.settle(&conn).await?;
    }

    Ok(())
}

#[post("/organizations/<org_id>/users/reinvite", data = "<data>")]
async fn bulk_reinvite_members(
    org_id: OrganizationId,
    data: Json<BulkMembershipIds>,
    headers: AdminHeaders,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let data: BulkMembershipIds = data.into_inner();

    let mut bulk_response = Vec::new();
    for member_id in data.ids {
        let err_msg = match async {
            ensure_may_reinvite(&org_id, &member_id, &headers, &conn).await?;
            reinvite_member_impl(&org_id, &member_id, &headers.user.email, &conn).await
        }
        .await
        {
            Ok(()) => String::new(),
            Err(e) => {
                warn!("Unable to reinvite member {}: {e:?}", member_id.escape_debug());
                e.message().to_owned()
            }
        };

        bulk_response.push(json!(
            {
                "object": "OrganizationBulkConfirmResponseModel",
                "id": member_id,
                "error": err_msg
            }
        ));
    }

    Ok(Json(json!({
        "data": bulk_response,
        "object": "list",
        "continuationToken": null
    })))
}

#[post("/organizations/<org_id>/users/<member_id>/reinvite")]
async fn reinvite_member(
    org_id: OrganizationId,
    member_id: MembershipId,
    headers: AdminHeaders,
    conn: DbConn,
) -> EmptyResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    ensure_may_reinvite(&org_id, &member_id, &headers, &conn).await?;
    reinvite_member_impl(&org_id, &member_id, &headers.user.email, &conn).await
}

/// Keykeeper: a custom role resends invitations only to regular members.
async fn ensure_may_reinvite(
    org_id: &OrganizationId,
    member_id: &MembershipId,
    headers: &AdminHeaders,
    conn: &DbConn,
) -> EmptyResult {
    if let Some(member) = Membership::find_by_uuid_and_org(member_id, org_id, conn).await {
        keykeeper_roles::ensure_regular_target(headers.custom_permissions.as_ref(), &headers.user.uuid, &member, conn)
            .await?;
    }
    Ok(())
}

async fn reinvite_member_impl(
    org_id: &OrganizationId,
    member_id: &MembershipId,
    invited_by_email: &str,
    conn: &DbConn,
) -> EmptyResult {
    // Keykeeper: nothing new is added to an organization whose plan has
    // ended (DESIGN.md, "What happens when payment stops").
    super::keykeeper_plan_limits::refuse_if_ended(org_id, conn).await?;
    // Keykeeper: someone invited already counts in a family, so sending it
    // again is refused only while it has more people than its plan covers.
    super::keykeeper_plan_limits::refuse_if_family_full(org_id, 0, conn).await?;
    let Some(member) = Membership::find_by_uuid_and_org(member_id, org_id, conn).await else {
        err!("The user hasn't been invited to the organization.")
    };
    // Keykeeper: as read, for its save (keykeeper_stale_memberships).
    let read = MemberRead::of(&member, conn).await?;

    if member.status != MembershipStatus::Invited as i32 {
        err!("The user is already accepted or confirmed to the organization")
    }

    let Some(user) = User::find_by_uuid(&member.user_uuid, conn).await else {
        err!("User not found.")
    };

    if !CONFIG.invitations_allowed() && user.password_hash.is_empty() {
        err!("Invitations are not allowed.")
    }

    let org_name = if let Some(org) = Organization::find_by_uuid(org_id, conn).await {
        org.name
    } else {
        err!("Error looking up organization.")
    };

    if CONFIG.mail_enabled() {
        // Keykeeper: the organization's invitation lifetime, and whether its
        // admins see members' own passwords' numbers.
        let hours = invite_hours(org_id, conn).await;
        let notes = super::keykeeper_own_folders::invite_notes(org_id, conn).await?;
        mail::send_invite(
            &user,
            org_id.clone(),
            member.uuid,
            &org_name,
            Some(invited_by_email.to_owned()),
            hours,
            &notes,
        )
        .await?;
    } else if user.password_hash.is_empty() {
        let invitation = Invitation::new(&user.email);
        invitation.save(conn).await?;
    } else {
        Invitation::take(&user.email, conn).await;
        // Keykeeper: joining may bring them under two-step login for admins.
        let watch = super::keykeeper_two_step::Watch::user(&user.uuid, conn).await?;
        let mut member = member;
        member.status = MembershipStatus::Accepted as i32;
        // Keykeeper: only the status, and only if it's still the invitation
        // it read (keykeeper_stale_memberships).
        member.save_from(&read, &[MemberColumn::Status], conn).await?;
        // Keykeeper: joined at once without email, so not by them.
        super::keykeeper_two_step::accepted_without_them(vec![member.uuid.clone()], conn).await?;
        watch.settle(conn).await?;
    }

    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AcceptData {
    token: String,
    reset_password_key: Option<String>,
}

#[post("/organizations/<org_id>/users/<member_id>/accept", data = "<data>")]
async fn accept_invite(
    org_id: OrganizationId,
    member_id: MembershipId,
    data: Json<AcceptData>,
    headers: Headers,
    conn: DbConn,
) -> EmptyResult {
    // The web-vault passes org_id and member_id in the URL, but we are just reading them from the JWT instead
    let data: AcceptData = data.into_inner();
    let claims = decode_invite(&data.token)?;

    // Don't allow other users from accepting an invitation.
    if !claims.email.eq(&headers.user.email) {
        err!("Invitation was issued to a different account", "Claim does not match user_id")
    }

    // If a claim org_id does not match the one in from the URI, something is wrong.
    if !claims.org_id.eq(&org_id) {
        err!("Error accepting the invitation", "Claim does not match the org_id")
    }

    // If a claim does not have a member_id or it does not match the one in from the URI, something is wrong.
    if !claims.member_id.eq(&member_id) {
        err!("Error accepting the invitation", "Claim does not match the member_id")
    }

    let member_id = &claims.member_id;
    Invitation::take(&claims.email, &conn).await;

    // skip invitation logic when we were invited via the /admin panel
    if **member_id != FAKE_ADMIN_UUID {
        let Some(mut membership) = Membership::find_by_uuid_and_org(member_id, &claims.org_id, &conn).await else {
            err!("Error accepting the invitation")
        };

        let reset_password_key = match OrgPolicy::org_is_reset_password_auto_enroll(&membership.org_uuid, &conn).await {
            true if data.reset_password_key.is_none() => err!("Reset password key is required, but not provided."),
            true => data.reset_password_key,
            false => None,
        };

        // In case the user was invited before the mail was saved in db.
        membership.invited_by_email = membership.invited_by_email.or(claims.invited_by_email);

        // Keykeeper: nothing new is added to an organization whose plan has
        // ended (DESIGN.md, "What happens when payment stops").
        super::keykeeper_plan_limits::refuse_if_ended(&membership.org_uuid, &conn).await?;
        // Keykeeper: and not into a family with more people than its plan covers.
        super::keykeeper_plan_limits::refuse_if_family_full(&membership.org_uuid, 0, &conn).await?;
        accept_org_invite(&headers.user, membership, reset_password_key, true, &conn).await?;
    } else if CONFIG.mail_enabled() {
        // User was invited from /admin, so they are automatically confirmed
        let org_name = CONFIG.invitation_org_name();
        mail::send_invite_confirmed(&claims.email, &org_name).await?;
    }

    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConfirmData {
    id: Option<MembershipId>,
    key: Option<String>,
    // Keykeeper: the confirming app let them in on its own, without anyone
    // comparing fingerprints, which the MSP's activity log says. Only a
    // word for the log: it changes nothing about the confirm.
    #[serde(default)]
    keykeeper_automatic: bool,
    // Keykeeper: upstream's name for the member's own folder ("My items",
    // encrypted with the organization's key), which upstream's apps send
    // with every confirm; the server makes the folder with it where the
    // organization keeps items out of Personal (keykeeper_own_folders.rs).
    default_user_collection_name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BulkConfirmData {
    keys: Option<Vec<ConfirmData>>,
    // Keykeeper: one name for every member's own folder, as above.
    default_user_collection_name: Option<String>,
}

#[post("/organizations/<org_id>/users/confirm", data = "<data>")]
async fn bulk_confirm_invite(
    org_id: OrganizationId,
    data: Json<BulkConfirmData>,
    headers: AdminHeaders,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let data = data.into_inner();
    let folder_name = data.default_user_collection_name.as_deref();

    let mut bulk_response = Vec::new();
    match data.keys {
        Some(keys) => {
            for invite in keys {
                let Some(member_id) = invite.id else {
                    err!("Member id is required")
                };
                let user_key = invite.key.unwrap_or_default();
                let confirmed =
                    confirm_invite_marked(&org_id, &member_id, &user_key, false, folder_name, &headers, &conn, &nt)
                        .await;
                let err_msg = match confirmed {
                    Ok(()) => String::new(),
                    Err(e) => {
                        warn!("Unable to confirm member {}: {e:?}", member_id.escape_debug());
                        e.message().to_owned()
                    }
                };

                bulk_response.push(json!(
                    {
                        "object": "OrganizationBulkConfirmResponseModel",
                        "id": member_id,
                        "error": err_msg
                    }
                ));
            }
        }
        None => error!("No keys to confirm"),
    }

    Ok(Json(json!({
        "data": bulk_response,
        "object": "list",
        "continuationToken": null
    })))
}

#[post("/organizations/<org_id>/users/<member_id>/confirm", data = "<data>")]
async fn confirm_invite(
    org_id: OrganizationId,
    member_id: MembershipId,
    data: Json<ConfirmData>,
    headers: AdminHeaders,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    let data = data.into_inner();
    let user_key = data.key.unwrap_or_default();
    confirm_invite_marked(
        &org_id,
        &member_id,
        &user_key,
        data.keykeeper_automatic,
        data.default_user_collection_name.as_deref(),
        &headers,
        &conn,
        &nt,
    )
    .await
}

// Keykeeper: visible to its siblings, whose tests confirm members with it.
// Only tests do: the routes above name the member's own folder (or not).
#[cfg(test)]
pub(super) async fn confirm_invite_impl(
    org_id: &OrganizationId,
    member_id: &MembershipId,
    key: &str,
    headers: &AdminHeaders,
    conn: &DbConn,
    nt: &Notify<'_>,
) -> EmptyResult {
    confirm_invite_marked(org_id, member_id, key, false, None, headers, conn, nt).await
}

// Keykeeper: as confirm_invite_impl, with the name the app sent for the
// member's own folder, as upstream's apps send it (keykeeper_own_folders.rs).
#[cfg(test)]
pub(super) async fn confirm_invite_named(
    org_id: &OrganizationId,
    member_id: &MembershipId,
    key: &str,
    own_folder_name: Option<&str>,
    headers: &AdminHeaders,
    conn: &DbConn,
    nt: &Notify<'_>,
) -> EmptyResult {
    confirm_invite_marked(org_id, member_id, key, false, own_folder_name, headers, conn, nt).await
}

// Keykeeper: upstream's confirm, with whether the confirming app did it on
// its own (`automatic`), for the MSP's activity log only, and the name for
// the member's own folder, if the app sent one (keykeeper_own_folders.rs).
#[allow(clippy::too_many_arguments)]
async fn confirm_invite_marked(
    org_id: &OrganizationId,
    member_id: &MembershipId,
    key: &str,
    automatic: bool,
    own_folder_name: Option<&str>,
    headers: &AdminHeaders,
    conn: &DbConn,
    nt: &Notify<'_>,
) -> EmptyResult {
    if org_id != &headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    // Keykeeper: nothing new is added to an organization whose plan has
    // ended (DESIGN.md, "What happens when payment stops").
    super::keykeeper_plan_limits::refuse_if_ended(org_id, conn).await?;
    // Keykeeper: and not into a family with more people than its plan covers.
    super::keykeeper_plan_limits::refuse_if_family_full(org_id, 0, conn).await?;
    if key.is_empty() || member_id.is_empty() {
        err!("Key or UserId is not set, unable to process request");
    }

    let Some(mut member_to_confirm) = Membership::find_by_uuid_and_org(member_id, org_id, conn).await else {
        err!("The specified user isn't a member of the organization")
    };
    // Keykeeper: as read, for its save (keykeeper_stale_memberships).
    let read = MemberRead::of(&member_to_confirm, conn).await?;
    // Keykeeper: a custom role only confirms regular members.
    keykeeper_roles::ensure_regular_target(
        headers.custom_permissions.as_ref(),
        &headers.user.uuid,
        &member_to_confirm,
        conn,
    )
    .await?;

    if member_to_confirm.atype != MembershipType::User && headers.membership_type != MembershipType::Owner {
        err!("Only Owners can confirm Managers, Admins or Owners")
    }

    if member_to_confirm.status != MembershipStatus::Accepted as i32 {
        err!("User in invalid state")
    }
    // Keykeeper: a role the server accepted for its person waits for them to
    // accept it, where two-step login for admins covers it (keykeeper_two_step.rs).
    super::keykeeper_two_step::require_accepted_to_confirm(&member_to_confirm, conn).await?;
    // Keykeeper: the organization's key only as a quantum-safe wrap for this
    // person's current hybrid key, never one wrapped with RSA (DESIGN.md,
    // "Quantum-safe encryption"; keykeeper_hybrid).
    let recipient =
        User::find_by_uuid(&member_to_confirm.user_uuid, conn).await.and_then(|user| user.keykeeper_kem_public_key);
    if let Err(why) = crate::keykeeper_hybrid::wrap(
        key,
        crate::keykeeper_hybrid::Purpose::OrganizationKey,
        recipient.as_deref().unwrap_or_default(),
    ) {
        err!(why)
    }

    member_to_confirm.status = MembershipStatus::Confirmed as i32;
    member_to_confirm.akey = key.to_owned();

    // This check is also done at accept_invite, _confirm_invite, _activate_member, edit_member, admin::update_membership_type
    OrgPolicy::check_user_allowed(&member_to_confirm, "confirm", conn).await?;

    // Keykeeper: the status and the organization's key, only while they're
    // still accepted as this read them: never for someone revoked or removed
    // meanwhile (keykeeper_stale_memberships). Logged, and emailed, once
    // it's saved.
    member_to_confirm.save_from(&read, &[MemberColumn::Status, MemberColumn::OrgKey], conn).await?;

    log_event(
        EventType::OrganizationUserConfirmed,
        &member_to_confirm.uuid,
        org_id,
        &headers.user.uuid,
        headers.device.atype,
        &headers.ip.ip,
        conn,
    )
    .await;

    if CONFIG.mail_enabled() {
        let org_name = if let Some(org) = Organization::find_by_uuid(org_id, conn).await {
            org.name
        } else {
            err!("Error looking up organization.")
        };
        let address = if let Some(user) = User::find_by_uuid(&member_to_confirm.user_uuid, conn).await {
            user.email
        } else {
            err!("Error looking up user.")
        };
        mail::send_invite_confirmed(&address, &org_name).await?;
    }

    // Keykeeper: the seals that vouched for them are used up (DESIGN.md,
    // "Joins a hacked server can't forge").
    if let Some(user) = User::find_by_uuid(&member_to_confirm.user_uuid, conn).await {
        crate::db::models::JoinSeal::used_up(org_id, &user.email, conn).await?;
    }

    // Keykeeper: a client's own members get its Templates collection,
    // read-only, once they're in. Every way in ends here.
    if let Some(client) = crate::db::models::MspClient::find_by_org(org_id, conn).await {
        super::keykeeper_msp_templates::give_templates(&member_to_confirm, &client, conn).await?;
    }
    // Keykeeper: and everyone who joins as a member gets its Everyone
    // collection, invited by email or any other way (keykeeper_everyone.rs).
    super::keykeeper_everyone::give_everyone(&member_to_confirm, conn).await?;
    // Keykeeper: and, where the organization keeps items out of Personal, a
    // folder of their own, named by the app that confirmed them, which holds
    // the organization's key (DESIGN.md, "Work and personal"). Never fails
    // the confirm: an owner's or admin's app makes a missing one later.
    super::keykeeper_own_folders::make_at_confirm(&member_to_confirm, own_folder_name, headers, conn).await;
    // Keykeeper: an approval settles an earlier removal, and the invitation's
    // seal has done its work (keykeeper_offboarding.rs).
    super::keykeeper_offboarding::after_confirm(&member_to_confirm, conn).await?;

    if let Some(user) = User::find_by_uuid(&member_to_confirm.user_uuid, conn).await {
        nt.send_user_update(UpdateType::SyncOrgKeys, &user, headers.device.push_uuid.as_ref(), conn).await;
    }

    // Keykeeper: confirmations in an MSP's clients go in the MSP's audit log.
    super::keykeeper_msp::record_member_confirmed(
        org_id,
        &member_to_confirm.user_uuid,
        &headers.user,
        headers.ip.ip.to_string(),
        automatic,
        conn,
    )
    .await
}

// Keykeeper: a custom role that views event logs reads this too, so the event
// log can say who acted (keykeeper_roles.rs). The same fields, read only.
#[get("/organizations/<org_id>/users/mini-details", rank = 1)]
async fn get_org_user_mini_details(org_id: OrganizationId, headers: ManagerHeadersLoose, conn: DbConn) -> JsonResult {
    if org_id != headers.membership.org_uuid {
        err!("Organization not found", "Organization id's do not match");
    }
    let mut members_json = Vec::new();
    for m in Membership::find_by_org(&org_id, &conn).await {
        // Keykeeper: a member admitted because they manage a folder gets the
        // people they can give it to: accepted and confirmed members, not
        // invitations or revoked members.
        if headers.folder_manager && m.status < MembershipStatus::Accepted as i32 {
            continue;
        }
        members_json.push(m.to_json_mini_details(&conn).await);
    }

    Ok(Json(json!({
        "data": members_json,
        "object": "list",
        "continuationToken": null,
    })))
}

#[get("/organizations/<org_id>/users/<member_id>?<data..>", rank = 2)]
async fn get_user(
    org_id: OrganizationId,
    member_id: MembershipId,
    data: GetOrgUserData,
    headers: AdminHeaders,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let Some(user) = Membership::find_by_uuid_and_org(&member_id, &org_id, &conn).await else {
        err!("The specified user isn't a member of the organization")
    };

    // In this case, when groups are requested we also need to include collections.
    // Else these will not be shown in the interface, and could lead to missing collections when saved.
    let include_groups = data.include_groups.unwrap_or(false);
    Ok(Json(
        user.to_json_details_for_admin(data.include_collections.unwrap_or(include_groups), include_groups, &conn)
            .await?,
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct EditUserData {
    r#type: NumberOrString,
    collections: Option<Vec<CollectionData>>,
    groups: Option<Vec<GroupId>>,
    #[serde(default)]
    permissions: HashMap<String, Value>,
}

#[put("/organizations/<org_id>/users/<member_id>", data = "<data>", rank = 1)]
pub(super) async fn edit_member(
    org_id: OrganizationId,
    member_id: MembershipId,
    data: Json<EditUserData>,
    headers: AdminHeaders,
    conn: DbConn,
) -> EmptyResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let data: EditUserData = data.into_inner();
    // Keykeeper: every grid follows the grid's rules, before anything changes.
    for col in data.collections.iter().flatten() {
        col.grid()?;
    }

    // HACK: We need the raw user-type to be sure custom role is selected to determine the access_all permission
    // The from_str() will convert the custom role type into a manager role type
    let raw_type = &data.r#type.into_string();
    // MembershipType::from_str will convert custom (4) to manager (3)
    let Some(new_type) = MembershipType::from_str(raw_type) else {
        err!("Invalid type")
    };
    // Keykeeper: a Custom role with our permissions is a regular member plus those permissions.
    let custom_role = keykeeper_roles::CustomPermissions::from_request(raw_type, &data.permissions)?;
    // Keykeeper: custom roles are a company feature, which a family doesn't have.
    if raw_type == "4" {
        super::keykeeper_plan_limits::refuse_company_feature(&org_id, &conn).await?;
    }
    let new_type = if custom_role.is_some() {
        MembershipType::User
    } else {
        new_type
    };

    // HACK: This converts the Custom role which has the `Manage all collections` box checked into an access_all flag
    // Since the parent checkbox is not sent to the server we need to check and verify the child checkboxes
    // If the box is not checked, the user will still be a manager, but not with the access_all permission
    // Keykeeper: or a custom role given access to all items, which only owners
    // and admins give (ensure_regular_grant).
    let access_all = new_type >= MembershipType::Admin
        || (raw_type.eq("4")
            && data.permissions.get("editAnyCollection") == Some(&json!(true))
            && data.permissions.get("deleteAnyCollection") == Some(&json!(true))
            && data.permissions.get("createNewCollections") == Some(&json!(true)))
        || keykeeper_roles::access_all_requested(custom_role.as_ref(), &data.permissions);

    let Some(mut member_to_edit) = Membership::find_by_uuid_and_org(&member_id, &org_id, &conn).await else {
        err!("The specified user isn't member of the organization")
    };
    // Keykeeper: as read, for its save (keykeeper_stale_memberships).
    let read = MemberRead::of(&member_to_edit, &conn).await?;
    // Keykeeper: a custom role only edits regular members, and only into regular members.
    keykeeper_roles::ensure_regular_target(
        headers.custom_permissions.as_ref(),
        &headers.user.uuid,
        &member_to_edit,
        &conn,
    )
    .await?;
    keykeeper_roles::ensure_regular_grant(
        headers.custom_permissions.as_ref(),
        new_type as i32,
        custom_role.as_ref(),
        access_all,
    )?;
    // Keykeeper: the member's grants as they are, so a grant sent back without
    // our grid keeps the one it had (folder_permissions::resolve).
    let stored = folder_permissions::Stored::of_member(&member_to_edit.user_uuid, &org_id, &conn).await?;
    // Keykeeper: a custom role changes only collections it reaches, giving no
    // more than it has, and someone's groups only with manage groups, each
    // within its reach. A grant it leaves as it was isn't one it gives.
    let reach = if let Some(acting_as) = &headers.custom_permissions {
        let current: HashSet<GroupId> =
            GroupUser::find_by_member(&member_to_edit.uuid, &conn).await.into_iter().map(|g| g.groups_uuid).collect();
        let requested: HashSet<GroupId> = data.groups.iter().flatten().cloned().collect();
        let reach = Reach::of(&headers.user.uuid, &org_id, &conn).await?;
        keykeeper_roles::check_member_groups(acting_as, &reach, &org_id, false, &current, &requested, &conn).await?;
        for col in data.collections.iter().flatten() {
            let had = stored.user(&member_to_edit.user_uuid, &col.id);
            let grid = col.grid_over(had)?;
            if had != Some(grid) {
                reach.ensure_grant(&col.id, &grid)?;
            }
        }
        Some(reach)
    } else {
        None
    };

    if new_type != member_to_edit.atype
        && (member_to_edit.atype >= MembershipType::Admin || new_type >= MembershipType::Admin)
        && headers.membership_type != MembershipType::Owner
    {
        err!("Only Owners can grant and remove Admin or Owner privileges")
    }
    // Keykeeper: the client sets its MSP's people's roles by removing or
    // revoking them, and an MSP's people don't demote the client's own owners
    // (keykeeper_offboarding.rs).
    super::keykeeper_offboarding::check_role_change(
        &member_to_edit,
        new_type,
        access_all,
        custom_role.as_ref(),
        &headers.user,
        &conn,
    )
    .await?;

    if member_to_edit.atype == MembershipType::Owner && headers.membership_type != MembershipType::Owner {
        err!("Only Owners can edit Owner users")
    }

    if member_to_edit.atype == MembershipType::Owner
        && new_type != MembershipType::Owner
        && member_to_edit.status == MembershipStatus::Confirmed as i32
    {
        // Removing owner permission, check that there is at least one other confirmed owner
        if Membership::count_confirmed_by_org_and_type(&org_id, MembershipType::Owner, &conn).await <= 1 {
            err!("Can't delete the last owner")
        }
    }

    // Keykeeper: a new role may bring them under two-step login for admins.
    let watch = super::keykeeper_two_step::Watch::user(&member_to_edit.user_uuid, &conn).await?;
    member_to_edit.access_all = access_all;
    member_to_edit.atype = new_type as i32;

    // This check is also done at accept_invite, _confirm_invite, _activate_member, edit_member, admin::update_membership_type
    // We need to perform the check after changing the type since `admin` is exempt.
    OrgPolicy::check_user_allowed(&member_to_edit, "modify", &conn).await?;

    // Keykeeper: every shared folder and group checked first, with upstream's
    // messages, and then all of the edit saved in one transaction with the
    // membership, compared with what this read (keykeeper_stale_memberships).
    // Upstream deleted the member's shared folders first and refused at a
    // folder or group that isn't the organization's, after some were saved.
    let mut edit = MemberEdit::default();

    // Delete all the odd collections
    // Keykeeper: a custom role only the ones it reaches.
    let removed = match &reach {
        None => GrantsRemoved::All,
        Some(reach) => GrantsRemoved::Within(
            Collection::find_by_organization(&org_id, &conn)
                .await
                .into_iter()
                .map(|c| c.uuid)
                .filter(|c| reach.contains(c))
                .collect(),
        ),
    };

    // If no accessAll, add the collections received
    // Keykeeper: each grant with its grid, checked before anything changed.
    // Their own folder's too during a turn with every folder, so it's what
    // they have when the turn ends; an edit that says nothing of it leaves
    // it as it is (MemberEdit::write; DESIGN.md, "Each member's own folder").
    let mut grants = Vec::new();
    for col in data.collections.iter().flatten() {
        match Collection::find_by_uuid_and_org(&col.id, &org_id, &conn).await {
            None => err!("Collection not found in Organization"),
            Some(collection) if !access_all || collection.is_own_folder_of(&member_to_edit.uuid) => {
                let grid = col.grid_over(stored.user(&member_to_edit.user_uuid, &collection.uuid))?;
                grants.push((collection.uuid, grid));
            }
            Some(_) => {}
        }
    }
    edit.grants = Some((removed, grants));

    // Keykeeper: for a custom role, groups change only as checked above (none
    // at all without manage groups).
    if reach.is_none() || headers.custom_permissions.as_ref().is_some_and(|r| r.manage_groups) {
        let mut groups = Vec::new();
        for group_id in data.groups.iter().flatten() {
            if Group::find_by_uuid_and_org(group_id, &org_id, &conn).await.is_none() {
                err!("Group not found in Organization")
            }
            groups.push(group_id.clone());
        }
        edit.groups = Some(groups);
    }

    // Keykeeper: keep the custom role in step with the edit.
    edit.role = RoleChange::Set(custom_role);
    member_to_edit.save_edit(&read, &[MemberColumn::Type, MemberColumn::AllItems], &edit, &conn).await?;

    log_event(
        EventType::OrganizationUserUpdated,
        &member_to_edit.uuid,
        &org_id,
        &headers.user.uuid,
        headers.device.atype,
        &headers.ip.ip,
        &conn,
    )
    .await;

    watch.settle(&conn).await
}

#[delete("/organizations/<org_id>/users", data = "<data>")]
async fn bulk_delete_member(
    org_id: OrganizationId,
    data: Json<BulkMembershipIds>,
    headers: AdminHeaders,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let data: BulkMembershipIds = data.into_inner();

    let mut bulk_response = Vec::new();
    for member_id in data.ids {
        let err_msg = match delete_member_impl(&org_id, &member_id, &headers, &conn, &nt).await {
            Ok(()) => String::new(),
            Err(e) => {
                warn!("Unable to delete member {}: {e:?}", member_id.escape_debug());
                e.message().to_owned()
            }
        };

        bulk_response.push(json!(
            {
                "object": "OrganizationBulkConfirmResponseModel",
                "id": member_id,
                "error": err_msg
            }
        ));
    }

    Ok(Json(json!({
        "data": bulk_response,
        "object": "list",
        "continuationToken": null
    })))
}

#[delete("/organizations/<org_id>/users/<member_id>")]
async fn delete_member(
    org_id: OrganizationId,
    member_id: MembershipId,
    headers: AdminHeaders,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    delete_member_impl(&org_id, &member_id, &headers, &conn, &nt).await
}

pub(super) async fn delete_member_impl(
    org_id: &OrganizationId,
    member_id: &MembershipId,
    headers: &AdminHeaders,
    conn: &DbConn,
    nt: &Notify<'_>,
) -> EmptyResult {
    if org_id != &headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let Some(member_to_delete) = Membership::find_by_uuid_and_org(member_id, org_id, conn).await else {
        err!("User to delete isn't member of the organization")
    };
    // Keykeeper: a custom role only removes regular members.
    keykeeper_roles::ensure_regular_target(
        headers.custom_permissions.as_ref(),
        &headers.user.uuid,
        &member_to_delete,
        conn,
    )
    .await?;

    if member_to_delete.atype != MembershipType::User && headers.membership_type != MembershipType::Owner {
        err!("Only Owners can delete Admins or Owners")
    }

    if member_to_delete.atype == MembershipType::Owner && member_to_delete.status == MembershipStatus::Confirmed as i32
    {
        // Removing owner, check that there is at least one other confirmed owner
        if Membership::count_confirmed_by_org_and_type(org_id, MembershipType::Owner, conn).await <= 1 {
            err!("Can't delete the last owner")
        }
    }
    // Keykeeper: an MSP's people don't remove the client's own owners, and a
    // removal holds (keykeeper_offboarding.rs): the organization's record of
    // it is saved with it, in one transaction (keykeeper_stale_memberships,
    // `remove`), and the event, the push, and the rest go once it's saved.
    super::keykeeper_offboarding::protect_own_owner(&member_to_delete, &headers.user, "remove", conn).await?;
    let removal = super::keykeeper_offboarding::removal(
        &member_to_delete,
        super::keykeeper_offboarding::By::Member(&headers.user),
        conn,
    )
    .await;
    let removed = super::keykeeper_offboarding::MemberEvent::by(
        EventType::OrganizationUserRemoved,
        &member_to_delete,
        &headers.user.uuid,
        headers.device.atype,
        &headers.ip.ip,
        conn,
    )
    .await;
    if !member_to_delete.remove(removal.record(), conn).await? {
        return Ok(());
    }
    member_to_delete.after_removed(conn).await?;
    removal.after(conn).await?;
    removed.log(conn).await;

    if let Some(user) = User::find_by_uuid(&member_to_delete.user_uuid, conn).await {
        nt.send_user_update(UpdateType::SyncOrgKeys, &user, headers.device.push_uuid.as_ref(), conn).await;

        if !CONFIG.mail_enabled()
            && !Membership::find_invited_by_user(&user.uuid, conn)
                .await
                .into_iter()
                .any(|m| m.uuid != member_to_delete.uuid)
        {
            Invitation::take(&user.email, conn).await;
        }
    }
    Ok(())
}

#[post("/organizations/<org_id>/users/public-keys", data = "<data>")]
async fn bulk_public_keys(
    org_id: OrganizationId,
    data: Json<BulkMembershipIds>,
    headers: AdminHeaders,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let data: BulkMembershipIds = data.into_inner();

    let mut bulk_response = Vec::new();
    // Check all received Membership UUID's and find the matching User to retrieve the public-key.
    // If the user does not exists, just ignore it, and do not return any information regarding that Membership UUID.
    // The web-vault will then ignore that user for the following steps.
    for member_id in data.ids {
        match Membership::find_by_uuid_and_org(&member_id, &org_id, &conn).await {
            Some(member) => match User::find_by_uuid(&member.user_uuid, &conn).await {
                Some(user) => bulk_response.push(json!(
                    {
                        "object": "organizationUserPublicKeyResponseModel",
                        "id": member_id,
                        "userId": user.uuid,
                        "key": user.public_key,
                        // Keykeeper: the hybrid key confirming them wraps the
                        // organization's key to (keykeeper_hybrid).
                        "keykeeperKemPublicKey": user.keykeeper_kem_public_key
                    }
                )),
                None => debug!("User doesn't exist"),
            },
            None => debug!("Membership doesn't exist"),
        }
    }

    Ok(Json(json!({
        "data": bulk_response,
        "object": "list",
        "continuationToken": null
    })))
}

use super::ciphers::CipherData;
use super::ciphers::prepare_cipher_from_data;
// Keykeeper: an import makes new items (keykeeper_cipher_versions), and is
// saved whole or not at all (keykeeper_whole_saves).
use super::keykeeper_whole_saves::{Import, told_of_import};
use crate::db::models::ItemSave;

// The import endpoint only ever uses the name/id/external_id of a collection.
// Bitwarden's own server ignores `groups`/`users` here too, so do not make them
// mandatory: clients are free to leave them out.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ImportCollectionData {
    name: String,
    id: Option<CollectionId>,
    external_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ImportData {
    ciphers: Vec<CipherData>,
    collections: Vec<ImportCollectionData>,
    collection_relationships: Vec<RelationsData>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RelationsData {
    // Cipher index
    key: usize,
    // Collection index
    value: usize,
}

// https://github.com/bitwarden/server/blob/9ebe16587175b1c0e9208f84397bb75d0d595510/src/Api/Tools/Controllers/ImportCiphersController.cs#L62
#[post("/ciphers/import-organization?<query..>", data = "<data>")]
pub(super) async fn post_org_import(
    query: OrgIdData,
    data: Json<ImportData>,
    headers: OrgMemberHeaders,
    conn: DbConn,
) -> EmptyResult {
    let org_id = query.organization_id;
    if org_id != headers.membership.org_uuid {
        err!("Organization not found", "Organization id's do not match");
    }
    // OrgMemberHeaders also allows invited and accepted members, which are not allowed to import
    if headers.membership.status != MembershipStatus::Confirmed as i32 {
        err!("You need to be a Member of the Organization to call this endpoint")
    }
    let data: ImportData = data.into_inner();

    // Validate the import before continuing
    // Bitwarden does not process the import if there is one item invalid.
    // Since we check for the size of the encrypted note length, we need to do that here to pre-validate it.
    // TODO: See if we can optimize the whole cipher adding/importing and prevent duplicate code and checks.
    Cipher::validate_cipher_data(&data.ciphers)?;
    // Keykeeper: nothing new is added to an organization whose plan has
    // ended (DESIGN.md, "What happens when payment stops").
    super::keykeeper_plan_limits::refuse_if_ended(&org_id, &conn).await?;

    let existing_collections: HashMap<CollectionId, Collection> =
        Collection::find_by_organization(&org_id, &conn).await.into_iter().map(|c| (c.uuid.clone(), c)).collect();

    // Keykeeper: every relation names an item and a folder of this import,
    // checked before anything is saved, so nothing is left half done.
    let mut relations: HashMap<usize, Vec<usize>> = HashMap::new();
    for relation in &data.collection_relationships {
        if relation.key >= data.ciphers.len() || relation.value >= data.collections.len() {
            err!(Compact, "Invalid collection relationship")
        }
        relations.entry(relation.key).or_default().push(relation.value);
    }

    // Keykeeper: an import makes items, so each folder it puts them in needs
    // create, and someone who doesn't reach every folder can't leave an item
    // outside all of them (DESIGN.md, "Folders and permissions").
    let access = Access::in_org(&headers.membership.user_uuid, &org_id, &conn).await?;
    if !access.has_full(&org_id) && (0..data.ciphers.len()).any(|i| !relations.contains_key(&i)) {
        err!(Compact, "You don't have permission to import items outside your shared folders")
    }

    // Every folder is checked before any new one is made.
    for col in &data.collections {
        if let Some(collection) = col.id.as_ref().and_then(|col_id| existing_collections.get(col_id)) {
            // When not an Owner or Admin, check if the member is allowed to write to the collection.
            // Keykeeper: allowed to add items to it.
            if headers.membership.atype < MembershipType::Admin
                && !access.in_collection(&org_id, &collection.uuid).is_some_and(|g| g.create)
            {
                err!(Compact, "The current user isn't allowed to manage this collection")
            }
        } else if headers.membership.atype <= MembershipType::Manager && !headers.membership.has_full_access() {
            // We do not allow users or managers which can not manage all collections to create new collections
            // If there is any collection other than an existing import collection, abort the import.
            err!(Compact, "The current user isn't allowed to create new collections")
        }
    }
    // Keykeeper: the new folders, the items, and their links to their folders
    // are saved in one transaction once every item is checked too, or not at
    // all (keykeeper_whole_saves; DESIGN.md, "Key changes and imports:
    // everything or nothing").
    let mut import = Import::default();
    let mut collections: Vec<CollectionId> = Vec::with_capacity(data.collections.len());
    for col in data.collections {
        let existing = col.id.as_ref().and_then(|col_id| existing_collections.get(col_id));
        let collection_uuid = if let Some(collection) = existing {
            collection.uuid.clone()
        } else {
            let new_collection = Collection::new(org_id.clone(), col.name, col.external_id);
            let collection_uuid = new_collection.uuid.clone();
            import.collections.push(new_collection);
            collection_uuid
        };

        collections.push(collection_uuid);
    }

    let headers: Headers = headers.into();

    // Keykeeper: each item is saved at the same moment as its links to its
    // folders, and an item that can't be saved stops the import, rather than
    // being skipped: no item of this import is ever outside the folders it
    // named.
    for (index, mut cipher_data) in data.ciphers.into_iter().enumerate() {
        // Always clear folder_id's via an organization import
        cipher_data.folder_id = None;
        // Replace the client-provided, unvalidated organizationId with the real target org
        cipher_data.organization_id = Some(org_id.clone());
        let cipher = Cipher::new(cipher_data.r#type, cipher_data.name.clone());
        let mut item =
            prepare_cipher_from_data(cipher, cipher_data, &headers, Some(&collections), &conn, ItemSave::New).await?;
        for col_index in relations.get(&index).into_iter().flatten() {
            let Some(col_id) = collections.get(*col_index) else {
                err!(Compact, "Invalid collection relationship")
            };
            item.collections.push(col_id.clone());
        }
        import.items.push(item);
    }

    let told = told_of_import(&headers.user.uuid, &org_id, &collections, &conn).await;
    import.save(&headers.user.uuid, &conn).await?;

    // Keykeeper: the import is saved, so this only logs a failure: an error
    // here would have it imported again.
    for user_id in &told {
        User::update_uuid_revision(user_id, &conn).await;
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BulkCollectionsData {
    organization_id: OrganizationId,
    cipher_ids: HashSet<CipherId>,
    collection_ids: HashSet<CollectionId>,
    remove_collections: bool,
}

// This endpoint is only reachable via the organization view, therefore this endpoint is located here
// Also Bitwarden does not send out Notifications for these changes, it only does this for individual cipher collection updates
#[post("/ciphers/bulk-collections", data = "<data>")]
async fn post_bulk_collections(data: Json<BulkCollectionsData>, headers: Headers, conn: DbConn) -> EmptyResult {
    let data: BulkCollectionsData = data.into_inner();

    if Membership::find_confirmed_by_user_and_org(&headers.user.uuid, &data.organization_id, &conn).await.is_none() {
        err!("You need to be a Member of the Organization to call this endpoint")
    }

    // Keykeeper: the same rules as one item's folders (ciphers.rs,
    // change_item_folders): adding needs create in each folder and share on
    // the item, removing needs share there, the item must be editable with
    // its passwords showing, and
    // it stays in at least one folder for anyone who doesn't reach every
    // folder. Everything is checked before anything changes.
    let org_id = &data.organization_id;
    let access = Access::in_org(&headers.user.uuid, org_id, &conn).await?;
    for collection_uuid in &data.collection_ids {
        let grid = match Collection::find_by_uuid_and_org(collection_uuid, org_id, &conn).await {
            Some(_) => access.in_collection(org_id, collection_uuid),
            None => None,
        };
        let Some(grid) = grid else {
            err_code!("Resource not found", "User does not have access to a collection", 404)
        };
        let allowed = if data.remove_collections {
            grid.share
        } else {
            grid.create
        };
        if !allowed {
            err!(if data.remove_collections {
                "You don't have permission to move items out of this shared folder"
            } else {
                "You don't have permission to add items to this shared folder"
            })
        }
    }

    let mut changing = Vec::new();
    for cipher_id in &data.cipher_ids {
        // Only act on existing cipher uuid's
        // Do not abort the operation just ignore it, it could be a cipher was just deleted for example
        let Some(cipher) = Cipher::find_by_uuid_and_org(cipher_id, org_id, &conn).await else {
            continue;
        };
        let held: Vec<CollectionId> = folder_permissions::collections_of(&cipher.uuid, &conn).await?;
        let item = access.for_item(org_id, &held).unwrap_or(Grid::NONE);
        if !(item.edit && item.see_passwords) {
            err!("You don't have permission to change this item's shared folders")
        }
        let held: HashSet<CollectionId> = held.into_iter().collect();
        if data.remove_collections {
            if !access.has_full(org_id) && held.is_subset(&data.collection_ids) {
                err!("Items only leave their last shared folder by being deleted")
            }
        } else {
            // Adding an existing item to another folder needs share on it
            // (ciphers.rs, may_add_to); create in each folder was checked above.
            for collection in data.collection_ids.difference(&held) {
                super::ciphers::may_add_to(&item, access.in_collection(org_id, collection))?;
            }
        }
        changing.push(cipher);
    }

    for cipher in changing {
        // When selecting a specific collection from the left filter list, and use the bulk option, you can remove an item from that collection
        // In these cases the client will call this endpoint twice, once for adding the new collections and a second for deleting.
        if data.remove_collections {
            for collection in &data.collection_ids {
                CollectionCipher::delete(&cipher.uuid, collection, &conn).await?;
            }
        } else {
            for collection in &data.collection_ids {
                CollectionCipher::save(&cipher.uuid, collection, &conn).await?;
            }
        }
    }

    Ok(())
}

#[get("/organizations/<org_id>/policies")]
async fn list_policies(org_id: OrganizationId, headers: AdminHeaders, conn: DbConn) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let policies = OrgPolicy::find_by_org(&org_id, &conn).await?;
    let policies_json: Vec<Value> = policies.iter().map(OrgPolicy::to_json).collect();

    Ok(Json(json!({
        "data": policies_json,
        "object": "list",
        "continuationToken": null
    })))
}

#[get("/organizations/<org_id>/policies/token?<token>")]
async fn list_policies_token(org_id: OrganizationId, token: &str, conn: DbConn) -> JsonResult {
    let invite = decode_invite(token)?;

    if invite.org_id != org_id {
        err!("Token doesn't match request organization");
    }

    // exit early when we have been invited via /admin panel
    if org_id.as_ref() == FAKE_ADMIN_UUID {
        return Ok(Json(json!({})));
    }

    // TODO: We receive the invite token as ?token=<>, validate it contains the org id
    // Keykeeper: only those that hold, for the invited person's app to apply.
    let policies = OrgPolicy::find_in_force_by_org(&org_id, &conn).await?;
    let policies_json: Vec<Value> = policies.iter().map(OrgPolicy::to_json).collect();

    Ok(Json(json!({
        "data": policies_json,
        "object": "list",
        "continuationToken": null
    })))
}

// Called during the SSO enrollment return the default policy
#[get("/organizations/00000000-01DC-01DC-01DC-000000000000/policies/master-password", rank = 1)]
fn get_dummy_master_password_policy() -> JsonResult {
    let (enabled, data) = match CONFIG.sso_master_password_policy_value() {
        Some(policy) if CONFIG.sso_enabled() => (true, policy.to_string()),
        _ => (false, "null".to_owned()),
    };
    let policy = OrgPolicy::new(FAKE_SSO_IDENTIFIER.into(), OrgPolicyType::MasterPassword, enabled, data);
    Ok(Json(policy.to_json()))
}

// Called during the SSO enrollment return the org policy if it exists
#[get("/organizations/<org_id>/policies/master-password", rank = 2)]
async fn get_master_password_policy(org_id: OrganizationId, _headers: OrgMemberHeaders, conn: DbConn) -> JsonResult {
    // Keykeeper: only one that holds (OrgPolicy::in_force).
    let policy = OrgPolicy::find_in_force(&org_id, OrgPolicyType::MasterPassword, &conn).await.unwrap_or_else(|| {
        let (enabled, data) = match CONFIG.sso_master_password_policy_value() {
            Some(policy) if CONFIG.sso_enabled() => (true, policy.to_string()),
            _ => (false, "null".to_owned()),
        };

        OrgPolicy::new(org_id, OrgPolicyType::MasterPassword, enabled, data)
    });

    Ok(Json(policy.to_json()))
}

#[get("/organizations/<org_id>/policies/<pol_type>", rank = 3)]
async fn get_policy(org_id: OrganizationId, pol_type: i32, headers: AdminHeaders, conn: DbConn) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }

    let Some(pol_type_enum) = OrgPolicyType::from_i32(pol_type) else {
        err!("Invalid or unsupported policy type")
    };

    let policy = match OrgPolicy::find_by_org_and_type(&org_id, pol_type_enum, &conn).await {
        Some(p) => p,
        None => OrgPolicy::new(org_id.clone(), pol_type_enum, false, "null".to_owned()),
    };

    // Keykeeper: one the organization's MSP requires for every client can't
    // be changed here, so upstream's policy dialog doesn't offer to save it.
    let mut policy = policy.to_json();
    if super::keykeeper_msp_policies::is_locked(&org_id, pol_type, &conn).await {
        policy["canToggleState"] = json!(false);
    }
    Ok(Json(policy))
}

// Keykeeper: visible to keykeeper_msp_policies, which builds one per default.
#[derive(Deserialize)]
pub(super) struct PolicyData {
    pub enabled: bool,
    pub data: Option<Value>,
}

#[derive(Deserialize)]
struct PutPolicy {
    policy: PolicyData,
    // Ignore metadata for now as we do not yet support this
    // "metadata": {
    //     "defaultUserCollectionName": "2.xx|xx==|xx="
    // }
}

#[put("/organizations/<org_id>/policies/<pol_type>", data = "<data>")]
async fn put_policy(
    org_id: OrganizationId,
    pol_type: i32,
    data: Json<PutPolicy>,
    headers: AdminHeaders,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let data: PolicyData = data.into_inner().policy;

    let Some(pol_type_enum) = OrgPolicyType::from_i32(pol_type) else {
        err!("Invalid or unsupported policy type")
    };

    // Keykeeper: a policy the organization's MSP requires for every client
    // changes only in the MSP's console, whoever asks here (DESIGN.md,
    // "Required for every client"). A 400, which doesn't sign anyone out.
    super::keykeeper_msp_policies::refuse_if_required(&org_id, pol_type, data.enabled, &conn).await?;
    // Keykeeper: policies are a company feature, which a family doesn't have.
    // Turning one off goes on.
    if data.enabled {
        super::keykeeper_plan_limits::refuse_company_feature(&org_id, &conn).await?;
    }

    // Keykeeper: the rest is set_policy, shared with MSP default policies so a
    // default reaches each client with the same checks and side effects.
    let policy =
        set_policy(&org_id, pol_type_enum, data, &headers.user.uuid, headers.device.atype, &headers.ip.ip, &conn)
            .await?;

    Ok(Json(policy.to_json()))
}

/// Keykeeper: put_policy's body, unchanged except for its parameters. Also
/// used to apply an MSP's default policies to its clients.
pub(super) async fn set_policy(
    org_id: &OrganizationId,
    pol_type_enum: OrgPolicyType,
    data: PolicyData,
    act_user_id: &UserId,
    device_type: i32,
    ip: &std::net::IpAddr,
    conn: &DbConn,
) -> ApiResult<OrgPolicy> {
    let current_policy = OrgPolicy::find_by_org_and_type(org_id, pol_type_enum, conn).await;
    let is_currently_enabled = current_policy.as_ref().is_some_and(|policy| policy.enabled);

    // Fill Assist depends on Single Organization. Match Bitwarden's dependency checks by only checking when the
    // policy changes state.
    if pol_type_enum == OrgPolicyType::FillAssist && data.enabled && !is_currently_enabled {
        let single_org_policy_enabled =
            OrgPolicy::find_by_org_and_type(org_id, OrgPolicyType::SingleOrg, conn).await.is_some_and(|p| p.enabled);

        if !single_org_policy_enabled {
            err!("Turn on the Single organization policy because it is required for the Activate fill assist policy.")
        }
    }

    if pol_type_enum == OrgPolicyType::SingleOrg && !data.enabled && is_currently_enabled {
        let fill_assist_policy_enabled =
            OrgPolicy::find_by_org_and_type(org_id, OrgPolicyType::FillAssist, conn).await.is_some_and(|p| p.enabled);

        if fill_assist_policy_enabled {
            err!("Turn off the Activate fill assist policy because it requires the Single organization policy.")
        }
    }

    // Bitwarden only allows the Reset Password policy when Single Org policy is enabled
    // Vaultwarden encouraged to use multiple orgs instead of groups because groups were not available in the past
    // Now that groups are available we can enforce this option when wanted.
    // We put this behind a config option to prevent breaking current installation.
    // Maybe we want to enable this by default in the future, but currently it is disabled by default.
    if CONFIG.enforce_single_org_with_reset_pw_policy() {
        if pol_type_enum == OrgPolicyType::ResetPassword && data.enabled {
            let single_org_policy_enabled =
                match OrgPolicy::find_by_org_and_type(org_id, OrgPolicyType::SingleOrg, conn).await {
                    Some(p) => p.enabled,
                    None => false,
                };

            if !single_org_policy_enabled {
                err!("Single Organization policy is not enabled. It is mandatory for this policy to be enabled.")
            }
        }

        // Also prevent the Single Org Policy to be disabled if the Reset Password policy is enabled
        if pol_type_enum == OrgPolicyType::SingleOrg && !data.enabled {
            let reset_pw_policy_enabled =
                match OrgPolicy::find_by_org_and_type(org_id, OrgPolicyType::ResetPassword, conn).await {
                    Some(p) => p.enabled,
                    None => false,
                };

            if reset_pw_policy_enabled {
                err!("Account recovery policy is enabled. It is not allowed to disable this policy.")
            }
        }
    }

    // Keykeeper: "Require single sign-on" needs the organization's single
    // sign-on and Single organization on, and keeps Single organization on.
    super::keykeeper_sso::check_policy(org_id, pol_type_enum, data.enabled, conn).await?;

    // Keykeeper: only vault lock data the clients can read.
    if pol_type_enum == OrgPolicyType::MaximumVaultTimeout {
        super::keykeeper_vault_lock::check(&data)?;
    }

    // Keykeeper: only Strict set to on or off (keykeeper_recovery).
    if pol_type_enum == OrgPolicyType::Strict {
        super::keykeeper_recovery::check_strict_policy(&data)?;
    }

    if pol_type_enum == OrgPolicyType::FillAssist {
        let fill_assist_data = match data.data.as_ref() {
            None | Some(Value::Null) => FillAssistPolicyData {
                rules_url: None,
            },
            Some(data) => {
                let Ok(data) = serde_json::from_value::<FillAssistPolicyData>(data.clone()) else {
                    err!("Invalid data for FillAssist policy: rulesUrl has an invalid value.")
                };
                data
            }
        };

        if data.enabled {
            let Some(rules_url) = fill_assist_data.rules_url.filter(|url| !url.trim().is_empty()) else {
                err!("The RulesUrl field is required.")
            };
            let Ok(rules_url) = url::Url::parse(&rules_url) else {
                err!("The RulesUrl field is not a valid fully-qualified http, https, or ftp URL.")
            };

            if !rules_url.has_host() || !matches!(rules_url.scheme(), "http" | "https" | "ftp") {
                err!("The RulesUrl field is not a valid fully-qualified http, https, or ftp URL.")
            }

            if rules_url.scheme() != "https" {
                err!("RulesUrl must use HTTPS.")
            }
        }
    }

    // When enabling the TwoFactorAuthentication policy, revoke all members that do not have 2FA
    if pol_type_enum == OrgPolicyType::TwoFactorAuthentication && data.enabled {
        two_factor::enforce_2fa_policy_for_org(org_id, act_user_id, device_type, ip, conn).await?;
    }

    // When enabling the SingleOrg policy, remove this org's members that are members of other orgs
    if pol_type_enum == OrgPolicyType::SingleOrg && data.enabled {
        for mut member in Membership::find_by_org(org_id, conn).await {
            // Policy only applies to non-Owner/non-Admin members who have accepted joining the org
            // Exclude invited and revoked users when checking for this policy.
            // Those users will not be allowed to accept or be activated because of the policy checks done there.
            // Keykeeper: and not to MSP staff.
            if !exempt_from_member_policies(&member, conn).await
                && member.status != MembershipStatus::Invited as i32
                && Membership::count_accepted_and_confirmed_by_user(&member.user_uuid, &member.org_uuid, conn).await > 0
            {
                // Keykeeper: only the status, compared with what this read
                // (keykeeper_stale_memberships); emailed and logged once it's
                // saved.
                let read = MemberRead::of(&member, conn).await?;
                member.revoke();
                member.save_from(&read, &[MemberColumn::Status], conn).await?;

                if CONFIG.mail_enabled() {
                    let org = Organization::find_by_uuid(&member.org_uuid, conn).await.unwrap();
                    let user = User::find_by_uuid(&member.user_uuid, conn).await.unwrap();

                    mail::send_single_org_removed_from_org(&user.email, &org.name).await?;
                }

                log_event(
                    EventType::OrganizationUserRevokedSingleOrganizationNonCompliance,
                    &member.uuid,
                    org_id,
                    act_user_id,
                    device_type,
                    ip,
                    conn,
                )
                .await;
            }
        }
    }

    let mut policy = match current_policy {
        Some(p) => p,
        None => OrgPolicy::new(org_id.clone(), pol_type_enum, false, "{}".to_owned()),
    };

    policy.enabled = data.enabled;
    policy.data = serde_json::to_string(&data.data)?;
    policy.save(conn).await?;

    // Keykeeper: an app syncs at unlock only when the account changed, so
    // each member's account changes with the policy. Otherwise a member's
    // browser extension wouldn't learn of a new vault lock or any other
    // policy until something else changed.
    for member in Membership::find_by_org(org_id, conn).await {
        User::update_uuid_revision(&member.user_uuid, conn).await;
    }

    // Keykeeper: Strict forced on applies to members at once, and forced off
    // starts its 7 days (keykeeper_recovery).
    if pol_type_enum == OrgPolicyType::Strict {
        super::keykeeper_recovery::apply_strict_policies(conn).await;
    }

    log_event(EventType::PolicyUpdated, policy.uuid.as_ref(), org_id, act_user_id, device_type, ip, conn).await;

    Ok(policy)
}

#[get("/plans")]
fn get_plans() -> Json<Value> {
    // Respond with a minimal json just enough to allow the creation of an new organization.
    Json(json!({
        "object": "list",
        "data": [{
            "object": "plan",
            "type": 0,
            "product": 0,
            "name": "Free",
            "nameLocalizationKey": "planNameFree",
            "bitwardenProduct": 0,
            "maxUsers": 0,
            "descriptionLocalizationKey": "planDescFree"
        },{
            "object": "plan",
            "type": 0,
            "product": 1,
            "name": "Free",
            "nameLocalizationKey": "planNameFree",
            "bitwardenProduct": 1,
            "maxUsers": 0,
            "descriptionLocalizationKey": "planDescFree"
        }],
        "continuationToken": null
    }))
}

#[get("/organizations/<_org_id>/billing/vnext/warnings")]
fn get_billing_warnings(_org_id: OrganizationId, _headers: OrgMemberHeaders) -> Json<Value> {
    Json(json!({
        "freeTrial":null,
        "inactiveSubscription":null,
        "resellerRenewal":null,
        "taxId":null,
    }))
}

#[get("/organizations/<org_id>/billing/vnext/self-host/metadata")]
async fn get_self_host_billing_metadata(org_id: OrganizationId, headers: OrgMemberHeaders, conn: DbConn) -> JsonResult {
    // Keykeeper: a family's seats taken, counted as the server counts them,
    // so upstream's invite form stops at the seats left (DESIGN.md, "How a
    // plan reaches the clients"). Everyone else, and every organization where
    // plans aren't enforced, gets 0 as before.
    let taken = if org_id == headers.membership.org_uuid {
        super::keykeeper_plan_limits::family_seats_taken(&org_id, &conn).await?
    } else {
        None
    };
    // Prevent a 404 error, which also causes Javascript errors.
    Ok(Json(json!({
        "isOnSecretsManagerStandalone": false, // Secrets Manager is not supported by Vaultwarden
        "organizationOccupiedSeats": taken.unwrap_or(0) // Vaultwarden does not count seats
    })))
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct BulkRevokeMembershipIds {
    ids: Option<Vec<MembershipId>>,
}

#[put("/organizations/<org_id>/users/<member_id>/revoke")]
async fn revoke_member(
    org_id: OrganizationId,
    member_id: MembershipId,
    headers: AdminHeaders,
    conn: DbConn,
) -> EmptyResult {
    revoke_member_impl(&org_id, &member_id, &headers, &conn).await
}

#[put("/organizations/<org_id>/users/revoke", data = "<data>")]
async fn bulk_revoke_members(
    org_id: OrganizationId,
    data: Json<BulkRevokeMembershipIds>,
    headers: AdminHeaders,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let data = data.into_inner();

    let mut bulk_response = Vec::new();
    match data.ids {
        Some(members) => {
            for member_id in members {
                let err_msg = match revoke_member_impl(&org_id, &member_id, &headers, &conn).await {
                    Ok(()) => String::new(),
                    Err(e) => {
                        warn!("Unable to revoke member {}: {e:?}", member_id.escape_debug());
                        e.message().to_owned()
                    }
                };

                bulk_response.push(json!(
                    {
                        "object": "OrganizationUserBulkResponseModel",
                        "id": member_id,
                        "error": err_msg
                    }
                ));
            }
        }
        None => error!("No users to revoke"),
    }

    Ok(Json(json!({
        "data": bulk_response,
        "object": "list",
        "continuationToken": null
    })))
}

pub(super) async fn revoke_member_impl(
    org_id: &OrganizationId,
    member_id: &MembershipId,
    headers: &AdminHeaders,
    conn: &DbConn,
) -> EmptyResult {
    if org_id != &headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    // Keykeeper: someone revoked only until they accept their role (two-step
    // login for admins, keykeeper_two_step.rs) is already revoked, but would
    // come back by accepting it; an owner's or admin's revoke makes it an
    // ordinary one, with the same checks, so accepting no longer restores them.
    let found = Membership::find_by_uuid_and_org(member_id, org_id, conn).await;
    // Keykeeper: as read, for its save (keykeeper_stale_memberships).
    let read = match &found {
        Some(member) => Some(MemberRead::of(member, conn).await?),
        None => None,
    };
    let held = match &found {
        Some(member) => RevokedUntilAccepted::is(&member.uuid, conn).await,
        None => false,
    };
    match found {
        Some(mut member) if member.status > MembershipStatus::Revoked as i32 || held => {
            let already_revoked = member.status <= MembershipStatus::Revoked as i32;
            if member.user_uuid == headers.user.uuid {
                err!("You cannot revoke yourself")
            }
            // Keykeeper: a custom role only revokes regular members.
            keykeeper_roles::ensure_regular_target(
                headers.custom_permissions.as_ref(),
                &headers.user.uuid,
                &member,
                conn,
            )
            .await?;
            if member.atype == MembershipType::Owner && headers.membership_type != MembershipType::Owner {
                err!("Only owners can revoke other owners")
            }
            // (One already revoked isn't a confirmed owner any more.)
            if !already_revoked
                && member.atype == MembershipType::Owner
                && Membership::count_confirmed_by_org_and_type(org_id, MembershipType::Owner, conn).await <= 1
            {
                err!("Organization must have at least one confirmed owner")
            }
            // Keykeeper: an MSP's people don't revoke the client's own owners,
            // and a revoke of the MSP's people holds (keykeeper_offboarding.rs).
            super::keykeeper_offboarding::protect_own_owner(&member, &headers.user, "revoke", conn).await?;

            // Never one its person undoes by accepting their role.
            // Keykeeper: the hold ends with the status, in one save compared
            // with what this read (keykeeper_stale_memberships), so neither
            // an older copy nor their accepting at the same moment undoes it.
            let columns: &[MemberColumn] = if already_revoked {
                &[]
            } else {
                member.revoke();
                &[MemberColumn::Status]
            };
            let id = member.uuid.clone();
            let read = read.as_ref().expect("read with the membership");
            member.save_from_with(read, columns, None, conn, |c| RevokedUntilAccepted::end_in(&id, c)).await?;
            // Keykeeper: once it's saved, so a refused revoke records nothing.
            super::keykeeper_offboarding::before_revoke(
                &member,
                super::keykeeper_offboarding::By::Member(&headers.user),
                conn,
            )
            .await?;
            // Keykeeper: provisioning can't turn them back on (DESIGN.md,
            // "Provisioning from Entra ID").
            crate::db::models::ScimUser::admin_decided(&member.uuid, conn).await?;

            log_event(
                EventType::OrganizationUserRevoked,
                &member.uuid,
                org_id,
                &headers.user.uuid,
                headers.device.atype,
                &headers.ip.ip,
                conn,
            )
            .await;
        }
        Some(_) => err!("User is already revoked"),
        None => err!("User not found in organization"),
    }
    Ok(())
}

#[put("/organizations/<org_id>/users/<member_id>/restore/vnext")]
async fn restore_member_vnext(
    org_id: OrganizationId,
    member_id: MembershipId,
    headers: AdminHeaders,
    conn: DbConn,
) -> EmptyResult {
    // Vaultwarden does not (yet) support the per User Collection linked to the `Enforce organization data ownership` policy.
    // Therefor we ignore the `defaultUserCollectionName` data sent and just call restore_member
    restore_member_impl(&org_id, &member_id, &headers, &conn).await
}

#[put("/organizations/<org_id>/users/<member_id>/restore")]
async fn restore_member(
    org_id: OrganizationId,
    member_id: MembershipId,
    headers: AdminHeaders,
    conn: DbConn,
) -> EmptyResult {
    restore_member_impl(&org_id, &member_id, &headers, &conn).await
}

#[put("/organizations/<org_id>/users/restore", data = "<data>")]
async fn bulk_restore_members(
    org_id: OrganizationId,
    data: Json<BulkMembershipIds>,
    headers: AdminHeaders,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let data = data.into_inner();

    let mut bulk_response = Vec::new();
    for member_id in data.ids {
        let err_msg = match restore_member_impl(&org_id, &member_id, &headers, &conn).await {
            Ok(()) => String::new(),
            Err(e) => {
                warn!("Unable to restore member {}: {e:?}", member_id.escape_debug());
                e.message().to_owned()
            }
        };

        bulk_response.push(json!(
            {
                "object": "OrganizationUserBulkResponseModel",
                "id": member_id,
                "error": err_msg
            }
        ));
    }

    Ok(Json(json!({
        "data": bulk_response,
        "object": "list",
        "continuationToken": null
    })))
}

pub(super) async fn restore_member_impl(
    org_id: &OrganizationId,
    member_id: &MembershipId,
    headers: &AdminHeaders,
    conn: &DbConn,
) -> EmptyResult {
    if org_id != &headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    // Keykeeper: nothing new is added to an organization whose plan has
    // ended (DESIGN.md, "What happens when payment stops").
    super::keykeeper_plan_limits::refuse_if_ended(org_id, conn).await?;
    match Membership::find_by_uuid_and_org(member_id, org_id, conn).await {
        Some(mut member) if member.status < MembershipStatus::Accepted as i32 => {
            // Keykeeper: as read, for its save (keykeeper_stale_memberships).
            let read = MemberRead::of(&member, conn).await?;
            if member.user_uuid == headers.user.uuid {
                err!("You cannot restore yourself")
            }
            // Keykeeper: a custom role only restores regular members.
            keykeeper_roles::ensure_regular_target(
                headers.custom_permissions.as_ref(),
                &headers.user.uuid,
                &member,
                conn,
            )
            .await?;
            if member.atype == MembershipType::Owner && headers.membership_type != MembershipType::Owner {
                err!("Only owners can restore other owners")
            }
            // Keykeeper: only the client's own people restore its MSP's people
            // they revoked (keykeeper_offboarding.rs).
            let by = super::keykeeper_offboarding::By::Member(&headers.user);
            super::keykeeper_offboarding::check_restore(&member, by, conn).await?;
            // Keykeeper: a family has room for so many people. Someone whose
            // restore already waits for them holds their place.
            let held = RevokedUntilAccepted::is(&member.uuid, conn).await;
            super::keykeeper_plan_limits::refuse_if_family_full(org_id, i64::from(!held), conn).await?;
            // Keykeeper: a role its person never accepted, where it requires
            // two-step login, comes back only when they accept it.
            super::keykeeper_two_step::require_accepted_to_restore(&member, conn).await?;

            // Keykeeper: restored, they may come under two-step login for admins.
            let watch = super::keykeeper_two_step::Watch::user(&member.user_uuid, conn).await?;
            member.restore();
            // This check is also done at accept_invite, _confirm_invite, _activate_member, edit_member, admin::update_membership_type
            // This check need to be done after restoring to work with the correct status
            OrgPolicy::check_user_allowed(&member, "restore", conn).await?;
            // Keykeeper: counted again as they're written, for a family, and
            // the hold ends with the status, in one save compared with what
            // this read (keykeeper_stale_memberships).
            let id = member.uuid.clone();
            super::keykeeper_plan_limits::save_counted_from(&member, &read, conn, |c| {
                RevokedUntilAccepted::end_in(&id, c)
            })
            .await?;
            super::keykeeper_offboarding::after_restore(&member, by, conn).await?;
            watch.settle(conn).await?;
            // Keykeeper: so a later revoke here stays one provisioning can't undo.
            crate::db::models::ScimUser::admin_decided(&member.uuid, conn).await?;

            log_event(
                EventType::OrganizationUserRestored,
                &member.uuid,
                org_id,
                &headers.user.uuid,
                headers.device.atype,
                &headers.ip.ip,
                conn,
            )
            .await;
        }
        Some(_) => err!("User is already active"),
        None => err!("User not found in organization"),
    }
    Ok(())
}

async fn get_groups_data(
    details: bool,
    org_id: OrganizationId,
    headers: ManagerHeadersLoose,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.membership.org_uuid {
        err!("Organization not found", "Organization id's do not match");
    }

    // The details view (group→collection/user mappings) needs full org access; the plain list only
    // needs manage access to a collection, so a manager of a collection (directly or via a group)
    // can load it to assign groups.
    let has_full_access = headers.membership.has_full_access()
        || (CONFIG.org_groups_enabled()
            && GroupUser::has_full_access_by_member(&org_id, &headers.membership.uuid, &conn).await);
    // Keykeeper: a custom role the guard admitted here reads the groups, never
    // changes them (every other group endpoint needs an owner or admin): the
    // Members page lists each member's groups, and the member dialogs show
    // them and the collections they give.
    let custom = headers.custom_permissions.is_some();
    let allowed = custom
        || if details {
            has_full_access
        } else {
            has_full_access
                || Collection::has_manageable_collection_by_user(&org_id, &headers.membership.user_uuid, &conn).await
        };
    if !allowed {
        err_code!("Resource not found.", "User does not have access", Status::NotFound.code);
    }

    // Keykeeper: a family has no groups (company features), so it's answered
    // as a server without them answers.
    let groups_on =
        CONFIG.org_groups_enabled() && super::keykeeper_plan_limits::company_features_on(&org_id, &conn).await?;
    let groups: Vec<Value> = if groups_on {
        let groups = Group::find_by_organization(&org_id, &conn).await;
        let mut groups_json = Vec::with_capacity(groups.len());

        if details {
            // Keykeeper: without access to all items, a custom member sees in
            // each group only the collections they reach themselves, as in the
            // collection list the member dialogs load with it.
            let reach = if custom {
                Some(Reach::of(&headers.membership.user_uuid, &org_id, &conn).await?)
            } else {
                None
            };
            for g in groups {
                let mut group = g.to_json_details(&conn).await?;
                if custom || headers.folder_manager {
                    group["externalId"] = Value::Null;
                }
                if let Some(reach) = &reach {
                    shown_within_reach(&mut group, reach);
                }
                groups_json.push(group);
            }
        } else {
            for g in groups {
                let mut group = g.to_json();
                // Keykeeper: a directory's id is for owners and admins, not a
                // custom role or someone who manages a folder.
                if custom || headers.folder_manager {
                    group["externalId"] = Value::Null;
                }
                groups_json.push(group);
            }
        }
        groups_json
    } else {
        // The Bitwarden clients seem to call this API regardless of whether groups are enabled,
        // so just act as if there are no groups.
        Vec::new()
    };

    Ok(Json(json!({
        "data": groups,
        "object": "list",
        "continuationToken": null,
    })))
}

#[get("/organizations/<org_id>/groups")]
async fn get_groups(org_id: OrganizationId, headers: ManagerHeadersLoose, conn: DbConn) -> JsonResult {
    get_groups_data(false, org_id, headers, conn).await
}

#[get("/organizations/<org_id>/groups/details", rank = 1)]
async fn get_groups_details(org_id: OrganizationId, headers: ManagerHeadersLoose, conn: DbConn) -> JsonResult {
    get_groups_data(true, org_id, headers, conn).await
}

/// Keykeeper: a group as a custom role sees it: only the collections it
/// reaches itself, and no directory id (keykeeper_roles::check_group_change
/// keeps the rest as it was).
fn shown_within_reach(group: &mut Value, reach: &Reach) {
    group["externalId"] = Value::Null;
    if let Some(collections) = group["collections"].as_array_mut() {
        collections.retain(|c| c["id"].as_str().is_some_and(|id| reach.contains(&CollectionId::from(id.to_owned()))));
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GroupRequest {
    name: String,
    #[serde(default)]
    access_all: bool,
    external_id: Option<String>,
    collections: Vec<CollectionData>,
    users: Vec<MembershipId>,
}

impl GroupRequest {
    pub fn to_group(&self, org_uuid: &OrganizationId) -> Group {
        Group::new(org_uuid.clone(), self.name.clone(), self.access_all, self.external_id.clone())
    }

    /// Keykeeper: the group this request asks for, each grant resolved over
    /// the one it had (empty for a new group).
    fn asked(&self, group: &GroupId, stored: &folder_permissions::Stored) -> ApiResult<GroupState> {
        let mut grants = HashMap::new();
        for c in &self.collections {
            grants.insert(c.id.clone(), c.grid_over(stored.group(&c.id, group))?);
        }
        Ok(GroupState {
            access_all: self.access_all,
            grants,
            members: self.users.iter().cloned().collect(),
        })
    }

    pub fn update_group(&self, mut group: Group) -> Group {
        group.name.clone_from(&self.name);
        group.access_all = self.access_all;
        // Group Updates do not support changing the external_id
        // These input fields are in a disabled state, and can only be updated/added via ldap_import

        group
    }

    /// Validate if all the collections and members belong to the provided organization
    pub async fn validate(&self, org_id: &OrganizationId, conn: &DbConn) -> EmptyResult {
        // Keykeeper: every grid follows the grid's rules, before anything changes.
        for c in &self.collections {
            c.grid()?;
        }
        let org_collections = Collection::find_by_organization(org_id, conn).await;
        let org_collection_ids: HashSet<&CollectionId> = org_collections.iter().map(|c| &c.uuid).collect();
        if let Some(e) = self.collections.iter().find(|c| !org_collection_ids.contains(&c.id)) {
            err!(
                "Invalid collection",
                format!("Collection {} does not belong to organization {}!", e.id.escape_debug(), org_id)
            )
        }

        let org_memberships = Membership::find_by_org(org_id, conn).await;
        let org_membership_ids: HashSet<&MembershipId> = org_memberships.iter().map(|m| &m.uuid).collect();
        if let Some(e) = self.users.iter().find(|m| !org_membership_ids.contains(m)) {
            err!("Invalid member", format!("Member {} does not belong to organization {}!", e.escape_debug(), org_id))
        }

        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct CollectionData {
    id: CollectionId,
    read_only: bool,
    hide_passwords: bool,
    manage: bool,
    /// Keykeeper: the grant's grid. Without it, the preset upstream's fields
    /// name (DESIGN.md, "Folders and permissions").
    #[serde(default)]
    keykeeper: Option<Grid>,
}

impl CollectionData {
    fn grid(&self) -> ApiResult<Grid> {
        folder_permissions::requested(self.read_only, self.hide_passwords, self.manage, self.keykeeper.as_ref())
    }

    /// The grant to save over the stored one (folder_permissions::resolve).
    fn grid_over(&self, stored: Option<Grid>) -> ApiResult<Grid> {
        folder_permissions::resolve(self.read_only, self.hide_passwords, self.manage, self.keykeeper.as_ref(), stored)
    }
}

#[post("/organizations/<org_id>/groups", data = "<data>")]
async fn post_groups(
    org_id: OrganizationId,
    headers: AdminHeaders,
    data: Json<GroupRequest>,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    if !CONFIG.org_groups_enabled() {
        err!("Group support is disabled");
    }
    // Keykeeper: groups are a company feature, which a family doesn't have.
    super::keykeeper_plan_limits::refuse_company_feature(&org_id, &conn).await?;
    // Keykeeper: nothing new is added to an organization whose plan has
    // ended (DESIGN.md, "What happens when payment stops").
    super::keykeeper_plan_limits::refuse_if_ended(&org_id, &conn).await?;

    let group_request = data.into_inner();
    group_request.validate(&org_id, &conn).await?;

    let mut group = group_request.to_group(&org_id);
    let stored = folder_permissions::Stored::default();
    let asked = group_request.asked(&group.uuid, &stored)?;
    // Keykeeper: a custom role that manages groups makes one within what it
    // has, without a directory id (keykeeper_roles::check_group_change).
    let saved = if headers.custom_permissions.is_some() {
        group.external_id = None;
        let reach = Reach::of(&headers.user.uuid, &org_id, &conn).await?;
        keykeeper_roles::check_group_change(&reach, &headers.user.uuid, &org_id, None, asked, &conn).await?
    } else {
        asked
    };

    log_event(
        EventType::GroupCreated,
        &group.uuid,
        &org_id,
        &headers.user.uuid,
        headers.device.atype,
        &headers.ip.ip,
        &conn,
    )
    .await;

    add_update_group(group, saved, org_id, &headers, &conn).await
}

#[put("/organizations/<org_id>/groups/<group_id>", data = "<data>")]
async fn put_group(
    org_id: OrganizationId,
    group_id: GroupId,
    data: Json<GroupRequest>,
    headers: AdminHeaders,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    if !CONFIG.org_groups_enabled() {
        err!("Group support is disabled");
    }
    // Keykeeper: groups are a company feature, which a family doesn't have.
    // Deleting one goes on.
    super::keykeeper_plan_limits::refuse_company_feature(&org_id, &conn).await?;

    let Some(group) = Group::find_by_uuid_and_org(&group_id, &org_id, &conn).await else {
        err!("Group not found", "Group uuid is invalid or does not belong to the organization")
    };

    let group_request = data.into_inner();
    group_request.validate(&org_id, &conn).await?;

    // Keykeeper: a grant sent back without our grid keeps the one it had. A
    // custom role that manages groups changes one within what it has, and
    // leaves the collections it doesn't reach as they were
    // (keykeeper_roles::check_group_change).
    let stored = folder_permissions::Stored::of_group(&group_id, &org_id, &conn).await?;
    let asked = group_request.asked(&group_id, &stored)?;
    let saved = if headers.custom_permissions.is_some() {
        let reach = Reach::of(&headers.user.uuid, &org_id, &conn).await?;
        let current = GroupState::of(&group, &conn).await?;
        keykeeper_roles::check_group_change(&reach, &headers.user.uuid, &org_id, Some(&current), asked, &conn).await?
    } else {
        asked
    };

    let updated_group = group_request.update_group(group);
    CollectionGroup::delete_all_by_group(&group_id, &org_id, &conn).await?;
    GroupUser::delete_all_by_group(&group_id, &org_id, &conn).await?;

    log_event(
        EventType::GroupUpdated,
        &updated_group.uuid,
        &org_id,
        &headers.user.uuid,
        headers.device.atype,
        &headers.ip.ip,
        &conn,
    )
    .await;

    add_update_group(updated_group, saved, org_id, &headers, &conn).await
}

async fn add_update_group(
    mut group: Group,
    saved: GroupState,
    org_id: OrganizationId,
    headers: &AdminHeaders,
    conn: &DbConn,
) -> JsonResult {
    group.access_all = saved.access_all;
    group.save(conn).await?;

    // Keykeeper: each grant with its grid, checked in validate() and resolved
    // over the one it had (GroupRequest::asked).
    for (collection, grid) in &saved.grants {
        folder_permissions::save_group(collection, &group.uuid, &org_id, grid, conn).await?;
    }

    for assigned_member in saved.members {
        let mut user_entry = GroupUser::new(group.uuid.clone(), assigned_member.clone());
        user_entry.save(conn).await?;

        log_event(
            EventType::OrganizationUserUpdatedGroups,
            &assigned_member,
            &org_id,
            &headers.user.uuid,
            headers.device.atype,
            &headers.ip.ip,
            conn,
        )
        .await;
    }

    Ok(Json(json!({
        "id": group.uuid,
        "organizationId": group.organizations_uuid,
        "name": group.name,
        "externalId": group.external_id,
        "object": "group"
    })))
}

#[get("/organizations/<org_id>/groups/<group_id>/details")]
async fn get_group_details(
    org_id: OrganizationId,
    group_id: GroupId,
    headers: AdminHeaders,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    if !CONFIG.org_groups_enabled() {
        err!("Group support is disabled");
    }

    let Some(group) = Group::find_by_uuid_and_org(&group_id, &org_id, &conn).await else {
        err!("Group not found", "Group uuid is invalid or does not belong to the organization")
    };

    let mut details = group.to_json_details(&conn).await?;
    // Keykeeper: a custom role that manages groups sees the collections it
    // reaches, as in the group list.
    if headers.custom_permissions.is_some() {
        shown_within_reach(&mut details, &Reach::of(&headers.user.uuid, &org_id, &conn).await?);
    }
    Ok(Json(details))
}

#[delete("/organizations/<org_id>/groups/<group_id>")]
async fn delete_group(org_id: OrganizationId, group_id: GroupId, headers: AdminHeaders, conn: DbConn) -> EmptyResult {
    delete_group_impl(&org_id, &group_id, &headers, &conn).await
}

async fn delete_group_impl(
    org_id: &OrganizationId,
    group_id: &GroupId,
    headers: &AdminHeaders,
    conn: &DbConn,
) -> EmptyResult {
    if org_id != &headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    if !CONFIG.org_groups_enabled() {
        err!("Group support is disabled");
    }

    let Some(group) = Group::find_by_uuid_and_org(group_id, org_id, conn).await else {
        err!("Group not found", "Group uuid is invalid or does not belong to the organization")
    };
    // Keykeeper: a custom role that manages groups deletes one within its
    // reach (keykeeper_roles::ensure_may_delete_group).
    if headers.custom_permissions.is_some() {
        let reach = Reach::of(&headers.user.uuid, org_id, conn).await?;
        keykeeper_roles::ensure_may_delete_group(&reach, &GroupState::of(&group, conn).await?)?;
    }

    log_event(
        EventType::GroupDeleted,
        &group.uuid,
        org_id,
        &headers.user.uuid,
        headers.device.atype,
        &headers.ip.ip,
        conn,
    )
    .await;

    group.delete(org_id, conn).await
}

#[delete("/organizations/<org_id>/groups", data = "<data>")]
async fn bulk_delete_groups(
    org_id: OrganizationId,
    data: Json<BulkGroupIds>,
    headers: AdminHeaders,
    conn: DbConn,
) -> EmptyResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    if !CONFIG.org_groups_enabled() {
        err!("Group support is disabled");
    }

    let data: BulkGroupIds = data.into_inner();

    // Keykeeper: a custom role's groups are all checked before any goes.
    if headers.custom_permissions.is_some() {
        let reach = Reach::of(&headers.user.uuid, &org_id, &conn).await?;
        for group_id in &data.ids {
            let Some(group) = Group::find_by_uuid_and_org(group_id, &org_id, &conn).await else {
                err!("Group not found", "Group uuid is invalid or does not belong to the organization")
            };
            keykeeper_roles::ensure_may_delete_group(&reach, &GroupState::of(&group, &conn).await?)?;
        }
    }

    for group_id in data.ids {
        delete_group_impl(&org_id, &group_id, &headers, &conn).await?;
    }
    Ok(())
}

#[get("/organizations/<org_id>/groups/<group_id>", rank = 2)]
async fn get_group(org_id: OrganizationId, group_id: GroupId, headers: AdminHeaders, conn: DbConn) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    if !CONFIG.org_groups_enabled() {
        err!("Group support is disabled");
    }

    let Some(group) = Group::find_by_uuid_and_org(&group_id, &org_id, &conn).await else {
        err!("Group not found", "Group uuid is invalid or does not belong to the organization")
    };

    let mut shown = group.to_json();
    // Keykeeper: a directory's id is for owners and admins.
    if headers.custom_permissions.is_some() {
        shown["externalId"] = Value::Null;
    }
    Ok(Json(shown))
}

#[get("/organizations/<org_id>/groups/<group_id>/users")]
async fn get_group_members(
    org_id: OrganizationId,
    group_id: GroupId,
    headers: AdminHeaders,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    if !CONFIG.org_groups_enabled() {
        err!("Group support is disabled");
    }

    if Group::find_by_uuid_and_org(&group_id, &org_id, &conn).await.is_none() {
        err!("Group could not be found!", "Group uuid is invalid or does not belong to the organization")
    }

    let group_members: Vec<MembershipId> = GroupUser::find_by_group(&group_id, &org_id, &conn)
        .await
        .iter()
        .map(|entry| entry.users_organizations_uuid.clone())
        .collect();

    Ok(Json(json!(group_members)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct OrganizationUserResetPasswordEnrollmentRequest {
    reset_password_key: Option<String>,
    master_password_hash: Option<String>,
    otp: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OrganizationUserRecoverAccountRequest {
    // Legacy payload
    new_master_password_hash: Option<String>,
    key: Option<String>,

    // Current payload
    authentication_data: Option<AuthenticationData>,
    unlock_data: Option<UnlockData>,

    #[serde(default)]
    reset_master_password: bool,
    #[serde(default)]
    reset_two_factor: bool,
}

// Upstream reports this is the renamed endpoint instead of `/keys`
// But the clients do not seem to use this at all
// Just add it here in case they will
#[get("/organizations/<org_id>/public-key")]
async fn get_organization_public_key(org_id: OrganizationId, headers: OrgMemberHeaders, conn: DbConn) -> JsonResult {
    if org_id != headers.membership.org_uuid {
        err!("Organization not found", "Organization id's do not match");
    }
    let Some(org) = Organization::find_by_uuid(&org_id, &conn).await else {
        err!("Organization not found")
    };

    Ok(Json(organization_keys_json(&org, &headers.membership)))
}

/// Keykeeper: an organization's public keys, with its hybrid key pair
/// (keykeeper_hybrid): the public key for every member, and its private form,
/// under the organization's key, only for its owners and admins, as its RSA
/// private key is (keykeeper_seals, `get_org_private_key`). The private form
/// opens what's wrapped to the organization (account recovery keys), so a
/// member who holds the organization's key never gets it.
fn organization_keys_json(org: &Organization, caller: &Membership) -> Value {
    let manages = caller.atype == MembershipType::Owner as i32 || caller.atype == MembershipType::Admin as i32;
    json!({
        "object": "organizationPublicKey",
        "publicKey": org.public_key,
        "keykeeperKemPublicKey": org.keykeeper_kem_public_key,
        "keykeeperKemPrivateKey": org.keykeeper_kem_private_key.as_ref().filter(|_| manages),
    })
}

// Obsolete - Renamed to public-key (2023.8), left for backwards compatibility with older clients
// https://github.com/bitwarden/server/blob/9ebe16587175b1c0e9208f84397bb75d0d595510/src/Api/AdminConsole/Controllers/OrganizationsController.cs#L487-L492
#[get("/organizations/<org_id>/keys")]
async fn get_organization_keys(org_id: OrganizationId, headers: OrgMemberHeaders, conn: DbConn) -> JsonResult {
    get_organization_public_key(org_id, headers, conn).await
}

// Will allow to reset 2FA too
// https://github.com/bitwarden/clients/blob/web-v2026.4.2/libs/admin-console/src/common/organization-user/models/requests/organization-user-reset-password.request.ts
#[put("/organizations/<org_id>/users/<member_id>/recover-account", data = "<data>")]
async fn put_recover_account(
    org_id: OrganizationId,
    member_id: MembershipId,
    headers: AdminHeaders,
    data: Json<OrganizationUserRecoverAccountRequest>,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    recover_account(org_id, member_id, headers, data.into_inner(), conn, nt).await
}

async fn recover_account(
    org_id: OrganizationId,
    member_id: MembershipId,
    headers: AdminHeaders,
    req: OrganizationUserRecoverAccountRequest,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let Some(org) = Organization::find_by_uuid(&org_id, &conn).await else {
        err!("Required organization not found")
    };

    let Some(member) = Membership::find_by_uuid_and_org(&member_id, &org.uuid, &conn).await else {
        err!("User to reset isn't member of required organization")
    };

    let Some(mut user) = User::find_by_uuid(&member.user_uuid, &conn).await else {
        err!("User not found")
    };
    // Keykeeper: saved only if the account is still as this read it
    // (keykeeper_stale_saves).
    let read = Credentials::of(&user);

    check_reset_password_applicable_and_permissions(&org_id, &member_id, &headers, &conn).await?;

    // Keykeeper: only a recovery key the server would take now
    // (`usable_recovery_key`).
    let key = usable_recovery_key(&org_id, &member, &conn).await?;
    if member.status != (MembershipStatus::Confirmed as i32) {
        err!("Organization user must be confirmed for password reset functionality");
    }
    // The admin's own role as stored (a custom role's is its own type).
    let Some(admin) = Membership::find_by_user_and_org(&headers.user.uuid, &org_id, &conn).await else {
        err!("Organization not found")
    };
    let allowed = RecoveryAllowed {
        member: member.uuid.clone(),
        member_type: member.atype,
        org: org_id.clone(),
        key,
        admin: admin.uuid,
        admin_type: admin.atype,
    };

    let fallback_2fa_email = req.reset_two_factor
        && CONFIG.mail_enabled()
        && CONFIG.email_2fa_auto_fallback()
        && user.verified()
        && TwoFactor::find_by_user_and_type(&user.uuid, TwoFactorType::Email, &conn).await.is_none();

    // Check the new password before the email below, so that a rejected request doesn't tell the user
    // their password was reset
    let new_password = if req.reset_master_password {
        let (new_master_password_hash, new_key) = if let (Some(authentication_data), Some(unlock_data)) =
            (req.authentication_data, req.unlock_data)
        {
            authentication_data.check(&user, &unlock_data)?;

            if !authentication_data.kdf.matches_user(&user) {
                err!("KDF settings do not match the user account")
            }

            (authentication_data.master_password_authentication_hash, unlock_data.master_key_wrapped_user_key)
        } else if let (Some(new_master_password_hash), Some(new_key)) = (req.new_master_password_hash, req.key) {
            (new_master_password_hash, new_key)
        } else {
            err_code!("Unprocessable request", "Missing fields to reset password", Status::UnprocessableEntity.code);
        };
        Some((new_master_password_hash, new_key))
    } else {
        None
    };

    // Sending email first ensure working email configuration and the resulting user notification.
    // Also this might add some protection against security flaws and misuse
    if let Err(e) = mail::send_admin_account_recovery(
        &user.email,
        user.display_name(),
        &org.name,
        req.reset_master_password,
        req.reset_two_factor,
        fallback_2fa_email,
    )
    .await
    {
        err!(format!("Error sending user reset password email: {e:#?}"));
    }

    // Keykeeper: the email took time. What allowed this is read again before
    // anything is written, and once more as the account is saved, under its
    // lock and the membership's (`RecoveryAllowed`).
    allowed.check(&conn).await?;

    let new_master_key = new_password.is_some();
    if let Some((new_master_password_hash, new_key)) = new_password {
        user.set_password(&new_master_password_hash, Some(new_key), true, None, &conn).await?;
    }

    // Keykeeper: resetting two-step login may take the last method that counts
    // from someone two-step login for admins covers, which ends their sessions
    // (a new master password ends them anyway).
    let watch = super::keykeeper_two_step::Watch::user(&user.uuid, &conn).await?;
    // Keykeeper: two-step login is reset in the same transaction as the new
    // password, after what allowed this is read again there
    // (`User::save_recovered`): its methods and remembered devices go, and
    // two-step login by email takes their place where the server falls back
    // to it (`fallback_2fa_email` asks for a verified address, as
    // `activate_email_2fa` does).
    let two_step = req.reset_two_factor.then(|| TwoStepReset {
        email: fallback_2fa_email.then(|| {
            let data = two_factor::email::EmailTokenData::new(user.email.clone(), None);
            TwoFactor::new(user.uuid.clone(), TwoFactorType::Email, data.to_json())
        }),
    });

    // Keykeeper: a new master password cancels every request to get back in,
    // and puts every one of the member's legacy contacts who asked for access,
    // or was approved, back to confirmed, in the same transaction
    // (keykeeper_recovery::password_changed; DESIGN.md, "Legacy contacts";
    // `User::save_recovered`). Resetting only two-step login does neither.
    let cancel = new_master_key.then_some(super::keykeeper_recovery::CANCELED_BY_PASSWORD_CHANGE);
    let canceled = user.save_recovered(&read, cancel, allowed, two_step, &conn).await?;
    // Keykeeper: the recovery is saved, so what follows a saved one all runs
    // (the two-step watch, the notices, the sign-out push, the event log),
    // and only then is an error from any of it answered.
    // Without a method left, organizations that require two-step login revoke
    // them, as upstream does once it's reset.
    let enforced = if req.reset_two_factor && !fallback_2fa_email {
        two_factor::enforce_2fa_policy(&user, &headers.user.uuid, headers.device.atype, &headers.ip.ip, &conn).await
    } else {
        Ok(())
    };
    let settled = watch.settle(&conn).await;
    super::keykeeper_recovery::password_changed(&user, &canceled).await;

    nt.send_logout(&user, None, &conn).await;

    if req.reset_master_password {
        headers.log_event(EventType::OrganizationUserAdminResetPassword, &member_id, &org_id, &conn).await;
    }

    if req.reset_two_factor {
        headers.log_event(EventType::OrganizationUserAdminResetTwoFactor, &member_id, &org_id, &conn).await;
    }

    enforced?;
    settled
}

#[get("/organizations/<org_id>/users/<member_id>/reset-password-details")]
async fn get_reset_password_details(
    org_id: OrganizationId,
    member_id: MembershipId,
    headers: AdminHeaders,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let Some(org) = Organization::find_by_uuid(&org_id, &conn).await else {
        err!("Required organization not found")
    };

    let Some(member) = Membership::find_by_uuid_and_org(&member_id, &org_id, &conn).await else {
        err!("User to reset isn't member of required organization")
    };

    let Some(user) = User::find_by_uuid(&member.user_uuid, &conn).await else {
        err!("User not found")
    };

    check_reset_password_applicable_and_permissions(&org_id, &member_id, &headers, &conn).await?;

    // Keykeeper: a recovery key is served only if the server would take it
    // now (`usable_recovery_key`). None is served as none, as upstream does.
    if member.reset_password_key.is_some() {
        usable_recovery_key(&org_id, &member, &conn).await?;
    }

    // https://github.com/bitwarden/server/blob/9ebe16587175b1c0e9208f84397bb75d0d595510/src/Api/AdminConsole/Models/Response/Organizations/OrganizationUserResponseModel.cs#L190
    Ok(Json(json!({
        "object": "organizationUserResetPasswordDetails",
        "organizationUserId": member_id,
        "kdf": user.client_kdf_type,
        "kdfIterations": user.client_kdf_iter,
        "kdfMemory": user.client_kdf_memory,
        "kdfParallelism": user.client_kdf_parallelism,
        "masterPasswordSalt": user.master_password_salt(),
        "resetPasswordKey": member.reset_password_key,
        // Keykeeper: the organization's quantum-safe private form, which opens
        // the member's recovery key, and the member's user id, which it's bound
        // to, in place of upstream's RSA private key, which opens nothing a
        // recovery uses (DESIGN.md, "Account recovery (piece 2)").
        "keykeeperKemPrivateKey": org.keykeeper_kem_private_key,
        "keykeeperUserId": member.user_uuid,
    })))
}

/// What account recovery answers for a member who isn't enrolled.
const NOT_ENROLLED: &str = "Password reset not or not correctly enrolled";

/// Keykeeper: the member's recovery key, if the server would take it now
/// (`check_recovery_key`): quantum-safe, purpose 2, to the organization's
/// current key. One stored before that isn't (an RSA wrap, or one to another
/// key) is neither served nor used, and none is `NOT_ENROLLED`.
async fn usable_recovery_key(org_id: &OrganizationId, member: &Membership, conn: &DbConn) -> ApiResult<String> {
    let Some(key) = member.reset_password_key.clone() else {
        err!(NOT_ENROLLED)
    };
    super::check_recovery_key(org_id, &key, conn).await?;
    Ok(key)
}

async fn check_reset_password_applicable_and_permissions(
    org_id: &OrganizationId,
    member_id: &MembershipId,
    headers: &AdminHeaders,
    conn: &DbConn,
) -> EmptyResult {
    // Keykeeper: account recovery is a company feature, which a family doesn't have.
    super::keykeeper_plan_limits::refuse_company_feature(org_id, conn).await?;
    check_reset_password_applicable(org_id, conn).await?;

    let Some(target_user) = Membership::find_by_uuid_and_org(member_id, org_id, conn).await else {
        err!("Reset target user not found")
    };

    // Keykeeper: an MSP's staff are never recovered, through any membership:
    // their account reaches every client they work in. See DESIGN.md, "MSP
    // staff and account recovery".
    if super::keykeeper_msp::is_msp_membership(member_id, conn).await
        || crate::db::models::MspStaff::is_staff_anywhere(&target_user.user_uuid, conn).await
    {
        err!("MSP staff can't be recovered by an organization")
    }
    // Keykeeper: a custom role only recovers regular members.
    keykeeper_roles::ensure_regular_target(headers.custom_permissions.as_ref(), &headers.user.uuid, &target_user, conn)
        .await?;
    // Keykeeper: an MSP's people don't recover the client's own owners
    // (keykeeper_offboarding.rs).
    super::keykeeper_offboarding::protect_own_owner(&target_user, &headers.user, "recover", conn).await?;

    // Resetting user must be higher/equal to user to reset
    match headers.membership_type {
        MembershipType::Owner => Ok(()),
        MembershipType::Admin if target_user.atype <= MembershipType::Admin => Ok(()),
        _ => err!("No permission to reset this user's password"),
    }
}

async fn check_reset_password_applicable(org_id: &OrganizationId, conn: &DbConn) -> EmptyResult {
    if !CONFIG.mail_enabled() {
        err!("Password reset is not supported on an email-disabled instance.");
    }

    let Some(policy) = OrgPolicy::find_by_org_and_type(org_id, OrgPolicyType::ResetPassword, conn).await else {
        err!("Policy not found")
    };

    if !policy.enabled {
        err!("Reset password policy not enabled");
    }

    Ok(())
}

#[put("/organizations/<org_id>/users/<user_id>/reset-password-enrollment", data = "<data>")]
pub(super) async fn put_reset_password_enrollment(
    org_id: OrganizationId,
    user_id: UserId,
    headers: OrgMemberHeaders,
    data: Json<OrganizationUserResetPasswordEnrollmentRequest>,
    conn: DbConn,
) -> EmptyResult {
    if user_id != headers.user.uuid {
        err!("User to enroll isn't member of required organization", "The user_id and acting user do not match");
    }

    let mut membership = headers.membership;

    // Keykeeper: account recovery is a company feature, which a family
    // doesn't have. Withdrawing from it goes on.
    if data.reset_password_key.as_deref().is_some_and(|key| !key.is_empty()) {
        super::keykeeper_plan_limits::refuse_company_feature(&org_id, &conn).await?;
    }
    check_reset_password_applicable(&org_id, &conn).await?;

    let reset_request = data.into_inner();

    let reset_password_key = match reset_request.reset_password_key {
        None => None,
        Some(ref key) if key.is_empty() => None,
        Some(key) => Some(key),
    };

    if reset_password_key.is_none() && OrgPolicy::org_is_reset_password_auto_enroll(&org_id, &conn).await {
        err!("Reset password can't be withdrawn due to an enterprise policy");
    }

    // Keykeeper: an MSP's staff never join any organization's account
    // recovery (see DESIGN.md, "MSP staff and account recovery").
    if reset_password_key.is_some()
        && (super::keykeeper_msp::is_msp_membership(&membership.uuid, &conn).await
            || crate::db::models::MspStaff::is_staff_anywhere(&membership.user_uuid, &conn).await)
    {
        err!("MSP staff can't join an organization's account recovery")
    }

    // Keykeeper: only a quantum-safe recovery key, to the organization's
    // current key, before anything else is checked or kept (DESIGN.md,
    // "Account recovery (piece 2)").
    if let Some(key) = &reset_password_key {
        super::check_recovery_key(&org_id, key, &conn).await?;
    }

    if reset_password_key.is_some() {
        let proof = PasswordOrOtpData {
            master_password_hash: reset_request.master_password_hash,
            otp: reset_request.otp,
        };
        // Keykeeper: a confirmed member whose organization enrolls everyone
        // automatically, and who isn't enrolled yet, enrolls without their
        // master password, as accepting an invitation does. Their app does
        // this at unlock when the organization turned automatic enrollment on
        // after they joined, and an app unlocked with a PIN, biometrics, or a
        // reload doesn't have the password. Replacing an enrollment still
        // needs it, so a session alone can fill an empty enrollment the
        // organization requires but never change one. See DESIGN.md,
        // "Enrolling at unlock".
        let automatic = proof.master_password_hash.is_none()
            && proof.otp.is_none()
            && membership.status == MembershipStatus::Confirmed as i32
            && membership.reset_password_key.is_none()
            && OrgPolicy::org_is_reset_password_auto_enroll(&org_id, &conn).await;
        if !automatic {
            proof.validate(&headers.user, true, &conn).await?;
        }
    }

    // Keykeeper: someone who just set their master password after their first
    // single sign-on joins here, with the recovery key, as accepting an
    // emailed invitation does (accounts.rs, post_set_password). Only for an
    // account the organization's single sign-on linked.
    if membership.status == MembershipStatus::Invited as i32
        && reset_password_key.is_some()
        && crate::db::models::SsoLink::find_by_user(&org_id, &headers.user.uuid, &conn).await.is_some()
    {
        let member_id = membership.uuid.clone();
        accept_org_invite(&headers.user, membership, reset_password_key, true, &conn).await?;
        log_event(
            EventType::OrganizationUserResetPasswordEnroll,
            &member_id,
            &org_id,
            &headers.user.uuid,
            headers.device.atype,
            &headers.ip.ip,
            &conn,
        )
        .await;
        return Ok(());
    }

    // Keykeeper: the member's user key, saved only if this session hasn't
    // ended since it signed in; a withdrawal clears it by itself
    // (keykeeper_stale_saves).
    if reset_password_key.is_some() {
        membership.reset_password_key = reset_password_key;
        membership.save_signed_in(&SignedIn::of(&headers.user), &conn).await?;
    } else {
        membership.forget_recovery_key(&conn).await?;
    }

    let event_type = if membership.reset_password_key.is_some() {
        EventType::OrganizationUserResetPasswordEnroll
    } else {
        EventType::OrganizationUserResetPasswordWithdraw
    };

    log_event(event_type, &membership.uuid, &org_id, &headers.user.uuid, headers.device.atype, &headers.ip.ip, &conn)
        .await;

    Ok(())
}

// NOTE: It seems clients can't handle uppercase-first keys!!
//       We need to convert all keys so they have the first character to be a lowercase.
//       Else the export will be just an empty JSON file.
// We currently only support exports by members of the Admin or Owner status.
// Vaultwarden does not yet support exporting only managed collections!
// https://github.com/bitwarden/server/blob/9ebe16587175b1c0e9208f84397bb75d0d595510/src/Api/Tools/Controllers/OrganizationExportController.cs#L52
#[get("/organizations/<org_id>/export")]
async fn get_org_export(org_id: OrganizationId, headers: AdminHeaders, conn: DbConn) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    // Keykeeper: the export holds every item, so a custom role exports only
    // with access to all items, which owners and admins give it. Without it,
    // import and export covers import.
    if headers.custom_permissions.is_some()
        && !matches!(Reach::of(&headers.user.uuid, &org_id, &conn).await?, Reach::All)
    {
        err!("Exporting the organization's vault needs access to all items")
    }
    // Keykeeper: 30 days after its plan ended, until it's paid for, only its
    // own owners export it, and they always can (DESIGN.md, "What happens
    // when payment stops").
    super::keykeeper_plan_limits::refuse_if_items_closed(&headers.user.uuid, &org_id, &conn).await?;

    Ok(Json(json!({
        "collections": convert_json_key_lcase_first(get_org_collections_impl(&org_id, None, &conn).await),
        "ciphers": convert_json_key_lcase_first(get_org_details_impl(&org_id, &headers.host, &headers.user.uuid, &conn).await?),
    })))
}

async fn api_key(
    org_id: &OrganizationId,
    data: Json<PasswordOrOtpData>,
    rotate: bool,
    headers: OwnerHeaders,
    conn: DbConn,
) -> JsonResult {
    if org_id != &headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    // Keykeeper: the organization's API key (its directory import) is a
    // company feature, which a family doesn't have.
    super::keykeeper_plan_limits::refuse_company_feature(org_id, &conn).await?;
    let data: PasswordOrOtpData = data.into_inner();
    let user = headers.user;

    // Validate the owner users password/otp
    data.validate(&user, true, &conn).await?;

    let org_api_key = if let Some(mut org_api_key) = OrganizationApiKey::find_by_org_uuid(org_id, &conn).await {
        if rotate {
            org_api_key.api_key = crate::crypto::generate_api_key();
            org_api_key.revision_date = chrono::Utc::now().naive_utc();
            org_api_key.save(&conn).await.expect("Error rotating organization API Key");
        }
        org_api_key
    } else {
        let api_key = crate::crypto::generate_api_key();
        let new_org_api_key = OrganizationApiKey::new(org_id.clone(), api_key);
        new_org_api_key.save(&conn).await.expect("Error creating organization API Key");
        new_org_api_key
    };

    Ok(Json(json!({
      "apiKey": org_api_key.api_key,
      "revisionDate": crate::util::format_date(&org_api_key.revision_date),
      "object": "apiKey",
    })))
}

#[post("/organizations/<org_id>/api-key", data = "<data>")]
async fn post_api_key(
    org_id: OrganizationId,
    data: Json<PasswordOrOtpData>,
    headers: OwnerHeaders,
    conn: DbConn,
) -> JsonResult {
    api_key(&org_id, data, false, headers, conn).await
}

#[post("/organizations/<org_id>/rotate-api-key", data = "<data>")]
async fn rotate_api_key(
    org_id: OrganizationId,
    data: Json<PasswordOrOtpData>,
    headers: OwnerHeaders,
    conn: DbConn,
) -> JsonResult {
    api_key(&org_id, data, true, headers, conn).await
}

// Keykeeper: an owner's or admin's revoke of someone revoked only until they
// accept their role (two-step login for admins) is an ordinary revoke.
#[cfg(test)]
mod keykeeper_tests {
    use super::*;
    use crate::db::{
        DbPool,
        models::{
            Device, DeviceId, OrgAdminTwoStep, RECOVERY_CHANGED, RevokedUntilAccepted, TwoStepScope,
            UnacceptedMembership,
        },
    };

    async fn person(name: &str, conn: &DbConn) -> User {
        let mut user = User::new(&format!("{name}@example.test"), None);
        user.create(conn).await.unwrap();
        user
    }

    async fn join(user: &User, org: &Organization, atype: MembershipType, conn: &DbConn) -> Membership {
        let mut member = Membership::new(user.uuid.clone(), org.uuid.clone(), None);
        member.atype = atype as i32;
        member.status = MembershipStatus::Confirmed as i32;
        member.access_all = atype != MembershipType::User;
        member.save(conn).await.unwrap();
        member
    }

    async fn headers(user: &User, org: &Organization, membership_type: MembershipType, conn: &DbConn) -> AdminHeaders {
        AdminHeaders {
            host: "https://127.0.0.1".to_owned(),
            device: Device::new(
                DeviceId::from(format!("device-{}", user.uuid)),
                user.uuid.clone(),
                "test".to_owned(),
                9,
            ),
            user: User::find_by_uuid(&user.uuid, conn).await.unwrap(),
            membership_type,
            ip: ClientIp {
                ip: "127.0.0.1".parse().unwrap(),
            },
            org_id: org.uuid.clone(),
            custom_permissions: None,
        }
    }

    #[rocket::async_test]
    async fn an_owners_revoke_of_someone_held_until_they_accept_is_an_ordinary_revoke() {
        let conn = DbPool::for_test().await;
        let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let org = Organization::new("Contoso".to_owned(), "billing@example.test", None, None);
        org.save(&conn).await.unwrap();
        let olivia = person("olivia", &conn).await;
        join(&olivia, &org, MembershipType::Owner, &conn).await;
        let cy = person("cy", &conn).await;
        join(&cy, &org, MembershipType::Admin, &conn).await;
        // An admin and an owner, confirmed before the rule, who never accepted.
        let ana = person("ana", &conn).await;
        let admin = join(&ana, &org, MembershipType::Admin, &conn).await;
        let bo = person("bo", &conn).await;
        let owner = join(&bo, &org, MembershipType::Owner, &conn).await;
        UnacceptedMembership::mark(vec![admin.uuid.clone(), owner.uuid.clone()], &conn).await.unwrap();
        super::super::keykeeper_two_step::set_org_scope(&org.uuid, TwoStepScope::Admins, &olivia.uuid, 9, &ip, &conn)
            .await
            .unwrap();
        assert!(RevokedUntilAccepted::is(&admin.uuid, &conn).await);
        assert!(RevokedUntilAccepted::is(&owner.uuid, &conn).await);

        // An admin can't revoke an owner, held or not: the hold stays.
        assert!(
            revoke_member_impl(&org.uuid, &owner.uuid, &headers(&cy, &org, MembershipType::Admin, &conn).await, &conn)
                .await
                .is_err()
        );
        assert!(RevokedUntilAccepted::is(&owner.uuid, &conn).await);

        // The owner revokes the admin: still revoked, no longer on hold, so
        // accepting their role won't bring them back.
        revoke_member_impl(&org.uuid, &admin.uuid, &headers(&olivia, &org, MembershipType::Owner, &conn).await, &conn)
            .await
            .unwrap();
        let admin = Membership::find_by_uuid(&admin.uuid, &conn).await.unwrap();
        assert!(admin.status < MembershipStatus::Invited as i32);
        assert_eq!(admin.get_unrevoked_status(), MembershipStatus::Confirmed as i32);
        assert!(!RevokedUntilAccepted::is(&admin.uuid, &conn).await);
        // An ordinary revoke now: revoking again is refused as for anyone.
        assert!(
            revoke_member_impl(
                &org.uuid,
                &admin.uuid,
                &headers(&olivia, &org, MembershipType::Owner, &conn).await,
                &conn
            )
            .await
            .is_err()
        );
        // The rule is still on.
        assert!(OrgAdminTwoStep::required(&org.uuid, &conn).await.unwrap());
    }

    /// Account recovery sets someone's new master password with their own KDF
    /// settings, through the shared check (`AuthenticationData::check`, which
    /// `recover_account` runs before anything else about the new password):
    /// 599,999 iterations is refused with its plain message; their 600,000
    /// passes. (The route itself needs a server that sends email.)
    #[test]
    fn a_recovered_password_needs_600000_iterations() {
        // PBKDF2, as an account made before new accounts moved to Argon2id: this test is of its bounds.
        let member = User::new("member@example.test", None).with_pbkdf2();
        let request = |iterations: i32| -> (AuthenticationData, UnlockData) {
            let kdf = json!({"kdfType": 0, "iterations": iterations});
            let request: OrganizationUserRecoverAccountRequest = serde_json::from_value(json!({
                "authenticationData": {"salt": member.email, "kdf": kdf, "masterPasswordAuthenticationHash": "new"},
                "unlockData": {"salt": member.email, "kdf": kdf, "masterKeyWrappedUserKey": "2.new-key"},
                "resetMasterPassword": true,
                "resetTwoFactor": false
            }))
            .unwrap();
            (request.authentication_data.unwrap(), request.unlock_data.unwrap())
        };
        let (authentication, unlock) = request(599_999);
        assert_eq!(
            authentication.check(&member, &unlock).unwrap_err().message(),
            "PBKDF2 needs at least 600,000 iterations."
        );
        let (authentication, unlock) = request(600_000);
        assert!(authentication.check(&member, &unlock).is_ok());
        assert!(authentication.kdf.matches_user(&member));
    }

    /// DESIGN.md, "Each member's own folder": a member keeps their own folder
    /// through an admin's edit of them, a turn as an admin, and a change to
    /// who reaches the folder, none of which lists it; one that does list it
    /// is taken as it says. Its email goes to everyone but them.
    #[rocket::async_test]
    async fn a_member_keeps_their_own_folder_through_edits_that_leave_it_out() {
        let pool = DbPool::for_test_pool_of(2);
        let conn = pool.get().await.unwrap();
        let org = Organization::new("Contoso".to_owned(), "billing@example.test", None, None);
        org.save(&conn).await.unwrap();
        let olivia = person("olivia", &conn).await;
        let owner = join(&olivia, &org, MembershipType::Owner, &conn).await;
        let ana = person("ana", &conn).await;
        let member = join(&ana, &org, MembershipType::User, &conn).await;
        let team = folder(&org, &conn).await;
        let mut own = Collection::new(org.uuid.clone(), "2.aXY=|Y3Q=|bWFj".to_owned(), None);
        own.keykeeper_own_member = Some(member.uuid.clone());
        own.keykeeper_own_email = Some("ana@example.test".to_owned());
        let can_edit = Grid::preset(false, false, false);
        own.save_own_folder(&ana.uuid, &can_edit, &conn).await.unwrap();
        let grant = async || {
            let stored = folder_permissions::Stored::of_collection(&own.uuid, &conn).await.unwrap();
            stored.user(&ana.uuid, &own.uuid)
        };
        assert_eq!(grant().await, Some(can_edit));

        let edit = async |body: Value| {
            edit_member(
                org.uuid.clone(),
                member.uuid.clone(),
                Json(serde_json::from_value(body).unwrap()),
                headers(&olivia, &org, MembershipType::Owner, &conn).await,
                pool.get().await.unwrap(),
            )
            .await
            .unwrap();
        };
        let access = |id: &CollectionId, hide: bool| json!({ "id": id, "readOnly": false, "hidePasswords": hide, "manage": false });
        let hidden = Grid::preset(false, true, false);
        edit(json!({ "type": 2, "collections": [access(&team, false)], "groups": [], "permissions": {} })).await;
        assert_eq!(grant().await, Some(can_edit), "an edit that lists another folder");
        edit(json!({ "type": 1, "collections": [], "groups": [], "permissions": {} })).await;
        edit(json!({ "type": 2, "collections": [], "groups": [], "permissions": {} })).await;
        assert_eq!(grant().await, Some(can_edit), "a turn as an admin");

        // The edit's own transaction leaves an own folder it doesn't name
        // untouched: what it holds is the grant as it is when it's saved,
        // never one read before (a folder's change meanwhile stays).
        folder_permissions::save_user(&ana.uuid, &own.uuid, &hidden, &conn).await.unwrap();
        let member_now = Membership::find_by_uuid(&member.uuid, &conn).await.unwrap();
        let read = MemberRead::of(&member_now, &conn).await.unwrap();
        let nothing_of_it = MemberEdit {
            grants: Some((GrantsRemoved::All, vec![(team.clone(), can_edit)])),
            ..MemberEdit::default()
        };
        member_now.save_edit(&read, &[MemberColumn::Type], &nothing_of_it, &conn).await.unwrap();
        assert_eq!(grant().await, Some(hidden), "a member edit that says nothing of it");

        // Named during a turn as an admin, then not named when it ends: what
        // the owner said is what they have.
        edit(json!({ "type": 1, "collections": [access(&own.uuid, false)], "groups": [], "permissions": {} })).await;
        assert_eq!(grant().await, Some(can_edit), "named while they're an admin");
        edit(json!({ "type": 2, "collections": [], "groups": [], "permissions": {} })).await;
        assert_eq!(grant().await, Some(can_edit), "and still when they aren't");

        // A change to who reaches the folder: everyone else's grant goes
        // before it saves the ones it was sent; theirs is never gone, not
        // even for that moment.
        folder_permissions::save_user(&olivia.uuid, &own.uuid, &can_edit, &conn).await.unwrap();
        clear_grants(&own, &conn).await.unwrap();
        assert_eq!(grant().await, Some(can_edit), "theirs stays");
        assert!(
            CollectionUser::find_by_collection_and_user(&own.uuid, &olivia.uuid, &conn).await.is_none(),
            "anyone else's goes"
        );

        // Through both of the folder routes: one that leaves her out leaves
        // her grant, and one that names her gives what it says, while she's
        // an admin too, and that's what she has once she isn't.
        let as_owner = async || headers(&olivia, &org, MembershipType::Owner, &conn).await;
        let update = async |users: Value| {
            let h = as_owner().await;
            let manager = ManagerHeaders {
                host: h.host,
                device: h.device,
                user: h.user,
                ip: h.ip,
                org_id: h.org_id,
                custom_permissions: None,
            };
            let body = json!({ "name": "2.aXY=|Y3Q=|bWFj", "groups": [], "users": users });
            put_organization_collection_update(
                org.uuid.clone(),
                own.uuid.clone(),
                manager,
                Json(serde_json::from_value(body).unwrap()),
                pool.get().await.unwrap(),
            )
            .await
            .unwrap();
        };
        let bulk = async |users: Value| {
            let h = as_owner().await;
            let loose = ManagerHeadersLoose {
                custom_permissions: None,
                folder_manager: false,
                host: h.host,
                device: h.device,
                user: h.user,
                membership: Membership::find_by_uuid(&owner.uuid, &conn).await.unwrap(),
                ip: h.ip,
            };
            let body = json!({ "collectionIds": [own.uuid], "groups": [], "users": users });
            post_bulk_access_collections(
                org.uuid.clone(),
                loose,
                Json(serde_json::from_value(body).unwrap()),
                pool.get().await.unwrap(),
            )
            .await
            .unwrap();
        };
        let hers =
            |hide: bool| json!([{ "id": member.uuid, "readOnly": false, "hidePasswords": hide, "manage": false }]);
        update(json!([])).await;
        assert_eq!(grant().await, Some(can_edit), "the folder's own route, leaving her out");
        bulk(json!([])).await;
        assert_eq!(grant().await, Some(can_edit), "access for several folders, leaving her out");
        edit(json!({ "type": 1, "collections": [], "groups": [], "permissions": {} })).await;
        update(hers(true)).await;
        assert_eq!(grant().await, Some(hidden), "named while she's an admin");
        edit(json!({ "type": 2, "collections": [], "groups": [], "permissions": {} })).await;
        assert_eq!(grant().await, Some(hidden), "and still once she isn't");
        bulk(hers(false)).await;
        assert_eq!(grant().await, Some(can_edit), "named in access for several folders");

        // Their own folder's email, in both lists.
        let email_in = |list: &Value| {
            list.as_array().unwrap().iter().find(|c| c["id"] == json!(own.uuid)).unwrap()["defaultUserCollectionEmail"]
                .clone()
        };
        let hers = get_org_collections_impl(&org.uuid, Some(&member.uuid), &conn).await;
        assert_eq!(email_in(&hers), Value::Null);
        let owners = get_org_collections_impl(&org.uuid, Some(&owner.uuid), &conn).await;
        assert_eq!(email_in(&owners), "ana@example.test");
        let as_ana = headers(&ana, &org, MembershipType::User, &conn).await;
        let session = Headers {
            host: as_ana.host,
            device: as_ana.device,
            user: as_ana.user,
            ip: as_ana.ip,
        };
        let list = get_user_collections(session, pool.get().await.unwrap()).await.into_inner();
        assert_eq!(email_in(&list["data"]), Value::Null);
    }

    async fn folder(org: &Organization, conn: &DbConn) -> CollectionId {
        let collection = Collection::new(org.uuid.clone(), "2.aXY=|Y3Q=|bWFj".to_owned(), None);
        collection.save(conn).await.unwrap();
        collection.uuid
    }

    /// An item of the organization's in these shared folders (none: in no folder).
    async fn item(org: &Organization, folders: &[&CollectionId], conn: &DbConn) -> CipherId {
        let mut cipher = Cipher::new(1, "2.aXY=|Y3Q=|bWFj".to_owned());
        cipher.organization_uuid = Some(org.uuid.clone());
        cipher.save(conn).await.unwrap();
        for folder in folders {
            CollectionCipher::save(&cipher.uuid, folder, conn).await.unwrap();
        }
        cipher.uuid
    }

    async fn assigned_ids(member: &Membership, conn: &DbConn) -> HashSet<CipherId> {
        let (items, _) = assigned_items(member, conn).await.unwrap();
        items.into_iter().map(|c| c.uuid).collect()
    }

    /// The Collections page's items (get_org_details_assigned): each role gets
    /// the organization's items in the shared folders it reaches, and never an
    /// item in a folder it doesn't reach, in no folder, of its own, or of
    /// another organization. An item's folders are only those it reaches.
    #[rocket::async_test]
    async fn the_collections_page_lists_the_items_in_the_folders_each_role_reaches() {
        let conn = DbPool::for_test().await;
        let org = Organization::new("Contoso".to_owned(), "billing@example.test", None, None);
        org.save(&conn).await.unwrap();
        let elsewhere = Organization::new("Fabrikam".to_owned(), "billing@example.test", None, None);
        elsewhere.save(&conn).await.unwrap();
        let reached = folder(&org, &conn).await;
        let hidden = folder(&org, &conn).await;
        let in_reached = item(&org, &[&reached], &conn).await;
        let in_hidden = item(&org, &[&hidden], &conn).await;
        let in_both = item(&org, &[&reached, &hidden], &conn).await;
        item(&org, &[], &conn).await;
        let theirs = folder(&elsewhere, &conn).await;
        item(&elsewhere, &[&theirs], &conn).await;
        let view = Grid::preset(true, false, false);

        let owner = join(&person("owner", &conn).await, &org, MembershipType::Owner, &conn).await;
        // An admin and a manager without access to all items; the manager
        // reaches one folder.
        let mut admin = join(&person("admin", &conn).await, &org, MembershipType::Admin, &conn).await;
        admin.access_all = false;
        admin.save(&conn).await.unwrap();
        let mut manager = join(&person("manager", &conn).await, &org, MembershipType::Manager, &conn).await;
        manager.access_all = false;
        manager.save(&conn).await.unwrap();
        folder_permissions::save_user(&manager.user_uuid, &reached, &view, &conn).await.unwrap();
        // A custom role that manages shared folders reaches one folder here and
        // one in the other organization, and has an item of its own.
        let poc_user = person("poc", &conn).await;
        let poc = join(&poc_user, &org, MembershipType::User, &conn).await;
        let manages_folders = keykeeper_roles::CustomPermissions {
            manage_collections: true,
            ..Default::default()
        };
        keykeeper_roles::set(&poc.uuid, Some(&manages_folders), &conn).await.unwrap();
        folder_permissions::save_user(&poc_user.uuid, &reached, &view, &conn).await.unwrap();
        join(&poc_user, &elsewhere, MembershipType::User, &conn).await;
        folder_permissions::save_user(&poc_user.uuid, &theirs, &view, &conn).await.unwrap();
        let mut own = Cipher::new(1, "2.aXY=|Y3Q=|bWFj".to_owned());
        own.user_uuid = Some(poc_user.uuid.clone());
        own.save(&conn).await.unwrap();
        // One with reports reaches the folder through a group.
        let reports = keykeeper_roles::CustomPermissions {
            access_reports: true,
            ..Default::default()
        };
        let reporter = join(&person("reporter", &conn).await, &org, MembershipType::User, &conn).await;
        keykeeper_roles::set(&reporter.uuid, Some(&reports), &conn).await.unwrap();
        let mut group = Group::new(org.uuid.clone(), "Front desk".to_owned(), false, None);
        group.save(&conn).await.unwrap();
        GroupUser::new(group.uuid.clone(), reporter.uuid.clone()).save(&conn).await.unwrap();
        folder_permissions::save_group(&reached, &group.uuid, &org.uuid, &view, &conn).await.unwrap();
        // And one with reports and access to all items.
        let mut auditor = join(&person("auditor", &conn).await, &org, MembershipType::User, &conn).await;
        auditor.access_all = true;
        auditor.save(&conn).await.unwrap();
        keykeeper_roles::set(&auditor.uuid, Some(&reports), &conn).await.unwrap();

        let every_folder: HashSet<CipherId> = [&in_reached, &in_hidden, &in_both].into_iter().cloned().collect();
        let one_folder: HashSet<CipherId> = [&in_reached, &in_both].into_iter().cloned().collect();
        for (who, member) in [("owner", &owner), ("admin", &admin), ("access to all items", &auditor)] {
            assert_eq!(assigned_ids(member, &conn).await, every_folder, "{who}");
        }
        for (who, member) in [("manager", &manager), ("shared folders", &poc), ("reports by a group", &reporter)] {
            assert_eq!(assigned_ids(member, &conn).await, one_folder, "{who}");
        }

        // The item in both folders shows only the folder they reach.
        let (_, sync) = assigned_items(&poc, &conn).await.unwrap();
        assert_eq!(sync.cipher_collections.get(&in_both), Some(&vec![reached.clone()]));
        let (_, sync) = assigned_items(&owner, &conn).await.unwrap();
        let both: HashSet<CollectionId> =
            sync.cipher_collections.get(&in_both).into_iter().flatten().cloned().collect();
        assert_eq!(both, HashSet::from([reached, hidden]));
    }

    // Keykeeper: organization keys shared quantum-safe (keykeeper_hybrid;
    // DESIGN.md, "Quantum-safe encryption").

    fn nt() -> Notify<'static> {
        (&*crate::api::WS_USERS).into()
    }

    /// Someone with a hybrid key, as every account has from its sign-up.
    async fn person_with_key(name: &str, conn: &DbConn) -> User {
        let mut user = User::new(&format!("{name}@example.test"), None);
        user.keykeeper_kem_public_key = Some(crate::keykeeper_hybrid::stand_in::public_key(name));
        user.create(conn).await.unwrap();
        user
    }

    /// Someone with a hybrid key, waiting in an organization to be confirmed.
    async fn waiting(name: &str, org: &Organization, conn: &DbConn) -> (User, Membership) {
        waiting_as(person_with_key(name, conn).await, org, conn).await
    }

    async fn waiting_as(user: User, org: &Organization, conn: &DbConn) -> (User, Membership) {
        let mut member = Membership::new(user.uuid.clone(), org.uuid.clone(), None);
        member.status = MembershipStatus::Accepted as i32;
        member.save(conn).await.unwrap();
        (user, member)
    }

    /// A confirm takes only a quantum-safe wrap of the organization's key for
    /// the person's current hybrid key: never an RSA wrap (types 3 to 6),
    /// anything else, or a wrap for another key; until then they wait. Bulk
    /// confirm says why for each.
    #[rocket::async_test]
    async fn confirming_takes_only_a_quantum_safe_wrap_for_their_key() {
        use crate::keykeeper_hybrid::{NOT_A_WRAP, OTHER_PURPOSE, OTHER_RECIPIENT, RSA_WRAP, stand_in};
        let pool = DbPool::for_test_pool_of(2);
        let conn = pool.get().await.unwrap();
        let org = Organization::new("Contoso".to_owned(), "billing@example.test", None, None);
        org.save(&conn).await.unwrap();
        let olivia = person("olivia", &conn).await;
        join(&olivia, &org, MembershipType::Owner, &conn).await;
        let (bo, member) = waiting("bo", &org, &conn).await;
        let owners = headers(&olivia, &org, MembershipType::Owner, &conn).await;
        let bos_key = bo.keykeeper_kem_public_key.clone().unwrap();
        let mut other_purpose = data_encoding::BASE64.decode(stand_in::wrap(&bos_key)[4..].as_bytes()).unwrap();
        other_purpose[7] = 2;
        let refusals = [
            ("3.AAAA".to_owned(), RSA_WRAP),
            ("4.AAAA".to_owned(), RSA_WRAP),
            ("5.AAAA|AAAA".to_owned(), RSA_WRAP),
            ("6.AAAA|AAAA".to_owned(), RSA_WRAP),
            ("2.AAAA|AAAA|AAAA".to_owned(), NOT_A_WRAP),
            ("pq1.AAAA".to_owned(), NOT_A_WRAP),
            (format!("pq1.{}", data_encoding::BASE64.encode(&other_purpose)), OTHER_PURPOSE),
            (stand_in::wrap(&stand_in::public_key("someone-else")), OTHER_RECIPIENT),
        ];
        for (key, why) in &refusals {
            let refused = confirm_invite_impl(&org.uuid, &member.uuid, key, &owners, &conn, &nt()).await;
            assert_eq!(refused.map_err(|e| e.message().to_owned()), Err((*why).to_owned()), "{key}");
            let still = Membership::find_by_uuid(&member.uuid, &conn).await.unwrap();
            assert_eq!((still.status, still.akey.as_str()), (MembershipStatus::Accepted as i32, ""));
        }

        let keys: Vec<Value> = refusals.iter().map(|(key, _)| json!({"id": member.uuid, "key": key})).collect();
        let data: BulkConfirmData = serde_json::from_value(json!({ "keys": keys })).unwrap();
        let answered =
            bulk_confirm_invite(org.uuid.clone(), Json(data), owners, pool.get().await.unwrap(), nt()).await.unwrap();
        let answered = answered.into_inner();
        let errors: Vec<&Value> = answered["data"].as_array().unwrap().iter().map(|d| &d["error"]).collect();
        let whys: Vec<Value> = refusals.iter().map(|(_, why)| json!(why)).collect();
        assert_eq!(errors, whys.iter().collect::<Vec<&Value>>());

        let key = stand_in::wrap(&bos_key);
        let owners = headers(&olivia, &org, MembershipType::Owner, &conn).await;
        confirm_invite_impl(&org.uuid, &member.uuid, &key, &owners, &conn, &nt()).await.unwrap();
        let confirmed = Membership::find_by_uuid(&member.uuid, &conn).await.unwrap();
        assert_eq!((confirmed.status, confirmed.akey), (MembershipStatus::Confirmed as i32, key));

        // Someone with no hybrid key can't be confirmed.
        let (_, keyless) = waiting_as(person("cy", &conn).await, &org, &conn).await;
        let wrap = stand_in::wrap(&stand_in::public_key("cy"));
        let refused = confirm_invite_impl(&org.uuid, &keyless.uuid, &wrap, &owners, &conn, &nt()).await;
        assert_eq!(refused.map_err(|e| e.message().to_owned()), Err(OTHER_RECIPIENT.to_owned()));
    }

    /// The bulk confirm's keys, and an organization's keys, serve the hybrid
    /// public keys; the organization's hybrid private form only to its owners
    /// and admins.
    #[rocket::async_test]
    async fn the_hybrid_keys_served() {
        use crate::keykeeper_hybrid::stand_in;
        let pool = DbPool::for_test_pool_of(2);
        let conn = pool.get().await.unwrap();
        let mut org =
            Organization::new("Contoso".to_owned(), "billing@example.test", None, Some("org-public".to_owned()));
        org.keykeeper_kem_public_key = Some(stand_in::public_key("contoso"));
        org.keykeeper_kem_private_key = Some(stand_in::private_form("contoso"));
        org.save(&conn).await.unwrap();
        let olivia = person("olivia", &conn).await;
        join(&olivia, &org, MembershipType::Owner, &conn).await;
        let (bo, member) = waiting("bo", &org, &conn).await;

        let owners = headers(&olivia, &org, MembershipType::Owner, &conn).await;
        let ids: BulkMembershipIds = serde_json::from_value(json!({ "ids": [member.uuid] })).unwrap();
        let served = bulk_public_keys(org.uuid.clone(), Json(ids), owners, pool.get().await.unwrap()).await;
        let served = served.unwrap().into_inner();
        assert_eq!(served["data"][0]["keykeeperKemPublicKey"], bo.keykeeper_kem_public_key.unwrap());

        for (name, atype, sees) in [
            ("owner", MembershipType::Owner, true),
            ("admin", MembershipType::Admin, true),
            ("manager", MembershipType::Manager, false),
            ("user", MembershipType::User, false),
        ] {
            let user = person(&format!("{name}-keys"), &conn).await;
            let membership = join(&user, &org, atype, &conn).await;
            let keys = organization_keys_json(&org, &membership);
            assert_eq!(keys["keykeeperKemPublicKey"], stand_in::public_key("contoso"), "{name}");
            let private = if sees {
                json!(stand_in::private_form("contoso"))
            } else {
                Value::Null
            };
            assert_eq!(keys["keykeeperKemPrivateKey"], private, "{name}");
            assert_eq!(keys["publicKey"], "org-public", "{name}");
        }
    }

    /// Upstream's way to make an organization takes the same id, hybrid key
    /// pair, and owner's wrap as ours (keykeeper_orgs::NewOrganization), and
    /// never an id in use.
    #[rocket::async_test]
    async fn upstreams_creation_takes_the_id_its_owners_app_made() {
        use crate::keykeeper_hybrid::{NOT_AN_ORGANIZATION_ID, RSA_WRAP, stand_in};
        let pool = DbPool::for_test_pool_of(2);
        let conn = pool.get().await.unwrap();
        let ana = person_with_key("ana", &conn).await;
        let id = "0a3d6f9c-2e5b-4a8d-b1c4-7f0a3d6e9b27";
        let data = |id: &str, key: &str| -> Json<OrgData> {
            Json(
                serde_json::from_value(json!({
                    "billingEmail": "billing@example.test",
                    "collectionName": "2.everyone",
                    "key": key,
                    "name": "Acme",
                    "keys": {"encryptedPrivateKey": "2.org-private-key", "publicKey": "org-public-key"},
                    "planType": 0,
                    "keykeeperId": id,
                    "keykeeperKemPublicKey": stand_in::public_key("acme"),
                    "keykeeperKemPrivateKey": stand_in::private_form("acme"),
                }))
                .unwrap(),
            )
        };
        let signed_in = Headers {
            host: "https://127.0.0.1".to_owned(),
            device: Device::new(DeviceId::from(format!("d-{}", ana.uuid)), ana.uuid.clone(), "test".to_owned(), 9),
            user: User::find_by_uuid(&ana.uuid, &conn).await.unwrap(),
            ip: ClientIp {
                ip: "127.0.0.1".parse().unwrap(),
            },
        };
        let wrap = stand_in::wrap(&stand_in::public_key("ana"));
        let make = async |id: &str, key: &str| {
            let headers = Headers {
                host: signed_in.host.clone(),
                device: Device::new(signed_in.device.uuid.clone(), ana.uuid.clone(), "test".to_owned(), 9),
                user: User::find_by_uuid(&ana.uuid, &pool.get().await.unwrap()).await.unwrap(),
                ip: ClientIp {
                    ip: signed_in.ip.ip,
                },
            };
            create_organization(headers, data(id, key), pool.get().await.unwrap())
                .await
                .map(|org| org.into_inner()["id"].clone())
                .map_err(|e| e.message().to_owned())
        };
        assert_eq!(make(&id.to_uppercase(), &wrap).await, Err(NOT_AN_ORGANIZATION_ID.to_owned()));
        assert_eq!(make(id, "4.AAAA").await, Err(RSA_WRAP.to_owned()));
        assert!(Organization::get_all(&conn).await.is_empty());
        assert_eq!(make(id, &wrap).await, Ok(json!(id)));
        assert_eq!(make(id, &wrap).await, Err(crate::db::models::ORGANIZATION_ID_TAKEN.to_owned()));
        let org = Organization::find_by_uuid(&id.to_owned().into(), &conn).await.unwrap();
        assert_eq!(org.keykeeper_kem_public_key, Some(stand_in::public_key("acme")));
        assert_eq!(Organization::get_all(&conn).await.len(), 1);
    }

    /// Keykeeper: account recovery serves and uses only a recovery key the
    /// server would take now (`check_recovery_key`): quantum-safe, purpose 2,
    /// to the organization's current key. One stored before that isn't (an
    /// RSA wrap, or one to another key) is neither served nor used.
    #[rocket::async_test]
    async fn account_recovery_serves_and_uses_only_a_quantum_safe_recovery_key() {
        use crate::keykeeper_hybrid::{OTHER_ORGANIZATION_KEY, RSA_WRAP, stand_in};
        let conn = DbPool::for_test().await;
        let mut org = Organization::new("Acme".to_owned(), "billing@example.test", None, None);
        org.keykeeper_kem_public_key = Some(stand_in::public_key("acme"));
        org.save(&conn).await.unwrap();
        let mia = person_with_key("mia", &conn).await;
        let mut member = join(&mia, &org, MembershipType::User, &conn).await;
        let mut usable = async |key: Option<String>| {
            member.reset_password_key = key;
            usable_recovery_key(&org.uuid, &member, &conn).await.map_err(|e| e.message().to_owned())
        };
        assert_eq!(usable(None).await, Err(NOT_ENROLLED.to_owned()));
        assert_eq!(usable(Some(format!("4.{}", "A".repeat(344)))).await, Err(RSA_WRAP.to_owned()));
        assert_eq!(
            usable(Some(stand_in::recovery_wrap(&stand_in::public_key("fabrikam")))).await,
            Err(OTHER_ORGANIZATION_KEY.to_owned())
        );
        let key = stand_in::recovery_wrap(&stand_in::public_key("acme"));
        assert_eq!(usable(Some(key.clone())).await, Ok(key));
    }

    /// Keykeeper: what allowed account recovery, read before its email was
    /// sent, must still hold when the new password is saved and two-step
    /// login reset, or nothing is saved and nothing reset: the member still
    /// confirmed in the same role and enrolled with the same recovery key, the
    /// organization's account recovery still on, and the admin still
    /// confirmed in the same role, a custom role's permissions still letting
    /// it recover.
    async fn account_recovery_saves_only_what_is_still_allowed(pool: DbPool) {
        use crate::db::models::keykeeper_roles::CustomPermissions;
        use crate::keykeeper_hybrid::stand_in;
        let conn = pool.get().await.unwrap();
        let mut org = Organization::new("Acme".to_owned(), "billing@example.test", None, None);
        org.keykeeper_kem_public_key = Some(stand_in::public_key("acme"));
        org.save(&conn).await.unwrap();
        let mut policy = OrgPolicy::new(org.uuid.clone(), OrgPolicyType::ResetPassword, true, "{}".to_owned());
        policy.save(&conn).await.unwrap();
        let olivia = person_with_key("olivia", &conn).await;
        let mut admin = join(&olivia, &org, MembershipType::Admin, &conn).await;
        let key = stand_in::recovery_wrap(&stand_in::public_key("acme"));
        let enrolled = async |name: &str| {
            let user = person_with_key(name, &conn).await;
            let mut member = join(&user, &org, MembershipType::User, &conn).await;
            // Enrolled from her own session, as only that writes the key.
            member.reset_password_key = Some(key.clone());
            member.save_signed_in(&SignedIn::of(&user), &conn).await.unwrap();
            // With an authenticator app for two-step login.
            TwoFactor::new(user.uuid.clone(), TwoFactorType::Authenticator, "{}".to_owned()).save(&conn).await.unwrap();
            (user, member)
        };
        // By whom, as read: their membership and its stored type.
        let allowed_by = |member: &Membership, by: &(MembershipId, i32)| RecoveryAllowed {
            member: member.uuid.clone(),
            member_type: member.atype,
            org: org.uuid.clone(),
            key: key.clone(),
            admin: by.0.clone(),
            admin_type: by.1,
        };
        let as_admin = (admin.uuid.clone(), admin.atype);
        let allowed = |member: &Membership| allowed_by(member, &as_admin);
        // The admin's recovery, new password and two-step login, with what it
        // read before the email: (its answer, whether the new password is
        // stored, the two-step login methods left).
        let recover_with = async |user: &User, allowed: RecoveryAllowed, email: bool| {
            let mut user = User::find_by_uuid(&user.uuid, &conn).await.unwrap();
            let read = Credentials::of(&user);
            user.set_password("recovered-hash", Some("recovered:user-key".to_owned()), true, None, &conn)
                .await
                .unwrap();
            let two_step = TwoStepReset {
                email: email.then(|| TwoFactor::new(user.uuid.clone(), TwoFactorType::Email, "{}".to_owned())),
            };
            let saved = user
                .save_recovered(
                    &read,
                    Some(super::super::keykeeper_recovery::CANCELED_BY_PASSWORD_CHANGE),
                    allowed,
                    Some(two_step),
                    &conn,
                )
                .await
                .map(drop)
                .map_err(|e| e.message().to_owned());
            let stored = User::find_by_uuid(&user.uuid, &conn).await.unwrap();
            let methods: Vec<i32> = TwoFactor::find_by_user(&user.uuid, &conn).await.iter().map(|t| t.atype).collect();
            (saved, stored.password_hash == user.password_hash, methods)
        };
        let recover = async |user: &User, allowed: RecoveryAllowed| recover_with(user, allowed, false).await;
        let saved = (Ok(()), true, vec![]);
        let refused = (Err(RECOVERY_CHANGED.to_owned()), false, vec![TwoFactorType::Authenticator as i32]);

        // Still allowed: saved, and two-step login reset with it, to email
        // where the server falls back to it.
        let (mia, member) = enrolled("mia").await;
        assert_eq!(recover(&mia, allowed(&member)).await, saved);
        let (ian, member) = enrolled("ian").await;
        assert_eq!(recover_with(&ian, allowed(&member), true).await, (Ok(()), true, vec![TwoFactorType::Email as i32]));

        // She withdrew while the email was sent: nothing saved, and her
        // two-step login as it was.
        // (put_reset_password_enrollment's withdrawal, `forget_recovery_key`.)
        let (bo, mut member) = enrolled("bo").await;
        let read = allowed(&member);
        member.forget_recovery_key(&conn).await.unwrap();
        assert_eq!(recover(&bo, read).await, refused, "withdrew");

        // Enrolled again meanwhile, with another recovery key.
        let (cy, mut member) = enrolled("cy").await;
        let read = allowed(&member);
        member.reset_password_key = Some(stand_in::recovery_wrap_marked(&stand_in::public_key("acme"), "again"));
        member.save_signed_in(&SignedIn::of(&cy), &conn).await.unwrap();
        assert_eq!(recover(&cy, read).await, refused, "another recovery key");

        // He left, or was removed.
        let (dev, member) = enrolled("dev").await;
        let read = allowed(&member);
        member.delete(&conn).await.unwrap();
        assert_eq!(recover(&dev, read).await, refused, "left");

        // Revoked.
        let (eve, mut member) = enrolled("eve").await;
        let read = allowed(&member);
        member.status = MembershipStatus::Revoked as i32;
        member.save(&conn).await.unwrap();
        assert_eq!(recover(&eve, read).await, refused, "revoked");

        // Made an owner, whom an admin doesn't recover.
        let (jo, mut member) = enrolled("jo").await;
        let read = allowed(&member);
        member.atype = MembershipType::Owner as i32;
        member.save(&conn).await.unwrap();
        assert_eq!(recover(&jo, read).await, refused, "the member's role changed");

        // The admin was made a regular member.
        let (fay, member) = enrolled("fay").await;
        let read = allowed(&member);
        admin.atype = MembershipType::User as i32;
        admin.save(&conn).await.unwrap();
        assert_eq!(recover(&fay, read).await, refused, "the admin's role changed");
        admin.atype = MembershipType::Admin as i32;
        admin.save(&conn).await.unwrap();

        // The organization turned account recovery off.
        let (gus, member) = enrolled("gus").await;
        let read = allowed(&member);
        policy.enabled = false;
        policy.save(&conn).await.unwrap();
        assert_eq!(recover(&gus, read).await, refused, "account recovery off");
        policy.enabled = true;
        policy.save(&conn).await.unwrap();

        // A custom role that may recover: saved while it still may, and not
        // once its account recovery permission, or the role, is taken away.
        let carl = person_with_key("carl", &conn).await;
        let custom = join(&carl, &org, MembershipType::User, &conn).await;
        let role = |recovers: bool| CustomPermissions {
            manage_users: true,
            manage_reset_password: recovers,
            ..CustomPermissions::default()
        };
        keykeeper_roles::set(&custom.uuid, Some(&role(true)), &conn).await.unwrap();
        let as_custom = (custom.uuid.clone(), custom.atype);
        let (kim, member) = enrolled("kim").await;
        assert_eq!(recover(&kim, allowed_by(&member, &as_custom)).await, saved, "a custom role that recovers");
        let (lee, member) = enrolled("lee").await;
        let read = allowed_by(&member, &as_custom);
        keykeeper_roles::set(&custom.uuid, Some(&role(false)), &conn).await.unwrap();
        assert_eq!(recover(&lee, read).await, refused, "the custom role's account recovery taken away");
        keykeeper_roles::set(&custom.uuid, Some(&role(true)), &conn).await.unwrap();
        let (max, member) = enrolled("max").await;
        let read = allowed_by(&member, &as_custom);
        keykeeper_roles::set(&custom.uuid, None, &conn).await.unwrap();
        assert_eq!(recover(&max, read).await, refused, "the custom role taken away");

        // A custom role recovers only regular members without a custom role
        // of their own (`ensure_regular_target`): not one given a role
        // meanwhile, which keeps a regular member's stored type.
        keykeeper_roles::set(&custom.uuid, Some(&role(true)), &conn).await.unwrap();
        let (ned, member) = enrolled("ned").await;
        let read = allowed_by(&member, &as_custom);
        let help_desk = CustomPermissions {
            manage_users: true,
            ..CustomPermissions::default()
        };
        keykeeper_roles::set(&member.uuid, Some(&help_desk), &conn).await.unwrap();
        assert!(keykeeper_roles::ensure_regular_target(Some(&role(true)), &carl.uuid, &member, &conn).await.is_err());
        assert_eq!(recover(&ned, read).await, refused, "the member given a custom role");
        // An owner or admin still recovers them.
        let (oz, member) = enrolled("oz").await;
        keykeeper_roles::set(&member.uuid, Some(&help_desk), &conn).await.unwrap();
        assert_eq!(recover(&oz, allowed(&member)).await, saved, "an admin, a member with a custom role");

        // And the check before anything is written says the same.
        let (hal, mut member) = enrolled("hal").await;
        assert!(allowed(&member).check(&conn).await.is_ok());
        let read = allowed(&member);
        member.forget_recovery_key(&conn).await.unwrap();
        assert_eq!(read.check(&conn).await.map_err(|e| e.message().to_owned()), Err(RECOVERY_CHANGED.to_owned()));
        assert_eq!(recover(&hal, allowed(&member)).await, refused);
    }
    crate::on_each_database!(account_recovery_saves, 1, account_recovery_saves_only_what_is_still_allowed);
}
