// Keykeeper: the MSP API, under /api/keykeeper. An MSP's staff are ordinary
// members of each client organization (MSP admins as owners, technicians as
// admins), so client work uses the upstream organization endpoints. These
// endpoints only keep that membership in step with the MSP's staff and
// clients. The server never handles a key it could decrypt with: new
// memberships wait to be confirmed by a member who holds the org key, which the
// MSP console does automatically. See DESIGN.md, "MSP console".
//
// Callers who aren't staff of an MSP get "not found", so MSPs can't be probed.
//
// Technicians can be limited to chosen clients, to a custom role inside them,
// and away from install commands. One function, sync_staff_memberships, keeps
// a staff member's client memberships in step with their role and access, so
// every change applies to all of their clients at once.

use std::collections::{HashMap, HashSet};

use rocket::{Route, serde::json::Json};
use serde_json::Value;

use crate::{
    CONFIG,
    api::{
        ApiResult, EmptyResult, JsonResult,
        core::{keykeeper_msp_policies, keykeeper_two_step, log_event},
    },
    auth::Headers,
    db::{
        DbConn,
        models::{
            Collection, CustomRole, EventType, Invitation, MemberHealth, Membership, MembershipId, MembershipStatus,
            MembershipType, Msp, MspClient, MspEvent, MspId, MspInvite, MspMembership, MspRole, MspStaff,
            OrgMemberHealth, OrgSetup, Organization, OrganizationId, RemovalRecord, RemovedMember, TechnicianAccess,
            User, UserId, effective_joining, invite_hours,
            keykeeper_roles::{self, CustomPermissions, Permission},
        },
    },
    mail,
};

pub fn routes() -> Vec<Route> {
    routes![
        list_msps,
        create_msp,
        get_msp,
        create_client,
        add_staff,
        change_staff_role,
        set_staff_access,
        remove_staff,
        pending_confirmations,
        list_events,
        cancel_invite,
        invite_info,
        accept_invite,
        get_organization_msp,
        remove_organization_msp,
    ]
}

const MAX_NAME_LENGTH: usize = 100;

pub(super) fn clean_name(name: &str) -> Result<String, crate::error::Error> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > MAX_NAME_LENGTH {
        err!(format!("Name must be 1 to {MAX_NAME_LENGTH} characters"))
    }
    // Names go into email subjects and logs.
    if name.chars().any(char::is_control) {
        err!("Names can't contain line breaks or other control characters")
    }
    Ok(name.to_owned())
}

/// The caller's staff record in an MSP. Anyone who isn't staff gets "not found".
pub(super) async fn staff_member(
    msp_id: &MspId,
    user_id: &UserId,
    conn: &DbConn,
) -> Result<MspStaff, crate::error::Error> {
    match MspStaff::find(msp_id, user_id, conn).await {
        Some(staff) if staff.role().is_some() => Ok(staff),
        _ => err_code!("MSP not found", rocket::http::Status::NotFound.code),
    }
}

/// The caller's role in an MSP. Anyone who isn't staff gets "not found".
pub(super) async fn staff_role(
    msp_id: &MspId,
    user_id: &UserId,
    conn: &DbConn,
) -> Result<MspRole, crate::error::Error> {
    let Some(role) = staff_member(msp_id, user_id, conn).await?.role() else {
        err_code!("MSP not found", rocket::http::Status::NotFound.code)
    };
    Ok(role)
}

pub(super) async fn require_admin(msp_id: &MspId, user_id: &UserId, conn: &DbConn) -> EmptyResult {
    match staff_role(msp_id, user_id, conn).await? {
        MspRole::Admin => Ok(()),
        MspRole::Technician => err_code!("Only MSP admins can do this", rocket::http::Status::Forbidden.code),
    }
}

/// Whether a membership came from an MSP. MSP staff are never part of a
/// client's account recovery: recovery lets the client's admins reset the
/// staff member's master password and take over their account, which can see
/// every other client of the MSP.
pub(super) async fn is_msp_membership(member_id: &MembershipId, conn: &DbConn) -> bool {
    MspMembership::find_by_membership(member_id, conn).await.is_some()
}

/// What an MSP's audit log records about one action. Names and emails are
/// copied in, so the entry stays readable after the account or organization
/// is deleted.
pub(super) struct Audit<'a> {
    pub event: &'static str,
    pub actor: Option<&'a User>,
    pub ip: Option<String>,
    pub org: Option<(&'a OrganizationId, &'a str)>,
    pub target_email: Option<&'a str>,
    pub detail: Option<String>,
}

impl<'a> Audit<'a> {
    pub fn by(event: &'static str, headers: &'a Headers) -> Self {
        Self {
            event,
            actor: Some(&headers.user),
            ip: Some(headers.ip.ip.to_string()),
            org: None,
            target_email: None,
            detail: None,
        }
    }

    pub fn org(mut self, id: &'a OrganizationId, name: &'a str) -> Self {
        self.org = Some((id, name));
        self
    }

    pub fn target(mut self, email: &'a str) -> Self {
        self.target_email = Some(email);
        self
    }

    pub fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    pub async fn record(self, msp_id: &MspId, conn: &DbConn) -> EmptyResult {
        let mut event = MspEvent::new(msp_id.clone(), self.event);
        event.actor_uuid = self.actor.map(|u| u.uuid.clone());
        event.actor_email = self.actor.map(|u| u.email.clone());
        event.ip = self.ip;
        event.org_uuid = self.org.map(|(id, _)| id.clone());
        event.org_name = self.org.map(|(_, name)| name.to_owned());
        event.target_email = self.target_email.map(str::to_owned);
        event.detail = self.detail;
        event.insert(conn).await
    }
}

/// Logs a confirmation in a client organization, called from upstream's
/// confirm. Nothing happens for organizations without an MSP. `automatic`
/// is the confirming app saying it let them in on its own, as the MSP
/// console and the background work do, so nobody compared fingerprints
/// (DESIGN.md, "Key fingerprints"): the entry's detail says "automatic".
pub(super) async fn record_member_confirmed(
    org_id: &OrganizationId,
    member_user_id: &UserId,
    headers_user: &User,
    ip: String,
    automatic: bool,
    conn: &DbConn,
) -> EmptyResult {
    let Some(client) = MspClient::find_by_org(org_id, conn).await else {
        return Ok(());
    };
    let org_name = Organization::find_by_uuid(org_id, conn).await.map(|o| o.name).unwrap_or_default();
    let target = User::find_by_uuid(member_user_id, conn).await.map(|u| u.email).unwrap_or_default();
    Audit {
        event: "member_confirmed",
        actor: Some(headers_user),
        ip: Some(ip),
        org: Some((org_id, &org_name)),
        target_email: Some(&target),
        detail: automatic.then(|| "automatic".to_owned()),
    }
    .record(&client.msp_uuid, conn)
    .await
}

/// A change to one of the MSP's people in its clients, for each client's own
/// view of its MSP's actions (keykeeper_msp_activity.rs): who made it (or
/// invited the person, for someone joining the staff) and whom it's about.
/// The MSP's own Activity has the MSP-wide entry instead.
pub(super) struct StaffChange<'a> {
    pub msp_id: &'a MspId,
    pub actor: Option<&'a UserId>,
    pub actor_email: &'a str,
    pub target_email: &'a str,
}

impl StaffChange<'_> {
    pub async fn record(
        &self,
        event: &'static str,
        org_id: &OrganizationId,
        detail: Option<String>,
        conn: &DbConn,
    ) -> EmptyResult {
        let mut entry = MspEvent::new(self.msp_id.clone(), event);
        entry.actor_uuid = self.actor.cloned();
        entry.actor_email = Some(self.actor_email.to_owned());
        entry.org_uuid = Some(org_id.clone());
        entry.org_name = Organization::find_by_uuid(org_id, conn).await.map(|o| o.name);
        entry.target_email = Some(self.target_email.to_owned());
        entry.detail = detail;
        entry.insert(conn).await
    }
}

/// The memberships this MSP created, as a set.
async fn msp_membership_ids(msp_id: &MspId, conn: &DbConn) -> HashSet<MembershipId> {
    MspMembership::find_by_msp(msp_id, conn).await.into_iter().map(|m| m.membership_uuid).collect()
}

/// What a staff member's membership looks like in each client they reach.
pub(super) struct Grant {
    atype: MembershipType,
    /// Every vault item in the client.
    access_all: bool,
    custom: Option<CustomPermissions>,
}

impl Grant {
    /// MSP admins are owners. Technicians are admins, or regular members with
    /// their custom role and, if it includes them, every vault item.
    pub fn for_staff(staff: &MspStaff) -> Option<Self> {
        let role = staff.role()?;
        let custom = (role == MspRole::Technician).then(|| staff.custom_role()).flatten();
        Some(Self::with(role, custom))
    }

    /// The same, in one client: a technician's role there when it differs
    /// from their role in the rest (`roles`, from `MspStaff::client_roles`).
    fn for_staff_in(
        staff: &MspStaff,
        roles: &HashMap<OrganizationId, Option<CustomRole>>,
        client: &OrganizationId,
    ) -> Option<Self> {
        let role = staff.role()?;
        match roles.get(client) {
            Some(custom) if role == MspRole::Technician => Some(Self::with(role, custom.clone())),
            _ => Self::for_staff(staff),
        }
    }

    fn with(role: MspRole, custom: Option<CustomRole>) -> Self {
        match custom {
            None => Self {
                atype: role.membership_type(),
                access_all: true,
                custom: None,
            },
            Some(custom) => Self {
                atype: MembershipType::User,
                access_all: custom.vault_items,
                custom: Some(custom.permissions),
            },
        }
    }

    /// The role in a word, for a client's view of its MSP's actions: "owner",
    /// "admin", or "custom" (a custom role, with "items" when it sees every
    /// vault item).
    pub fn in_words(&self) -> &'static str {
        match (self.atype, &self.custom) {
            (MembershipType::Owner, _) => "owner",
            (MembershipType::Admin, _) => "admin",
            (_, Some(_)) if self.access_all => "custom items",
            _ => "custom",
        }
    }

    /// Whether a membership already has this role.
    async fn matches(&self, member: &Membership, conn: &DbConn) -> bool {
        member.atype == self.atype as i32
            && member.access_all == self.access_all
            && keykeeper_roles::find(&member.uuid, conn).await == self.custom
    }
}

/// Gives someone the MSP's access to one client: a new membership waiting to
/// be confirmed, recorded as the MSP's. Leaves any membership they already
/// have alone, since the client granted it, and never adds someone the client
/// removed or revoked (keykeeper_offboarding.rs). Says whether it added one.
/// Keykeeper: their revision date is the caller's to move once it's saved,
/// which for a move to another MSP is once the move is (keykeeper_msp_link).
pub(super) async fn add_msp_membership(
    msp_id: &MspId,
    org_id: &OrganizationId,
    user_id: &UserId,
    grant: &Grant,
    invited_by: &str,
    conn: &DbConn,
) -> Result<bool, crate::error::Error> {
    if Membership::find_by_user_and_org(user_id, org_id, conn).await.is_some()
        || RemovedMember::exists(org_id, user_id, conn).await
    {
        return Ok(false);
    }
    let mut member = Membership::new(user_id.clone(), org_id.clone(), Some(invited_by.to_owned()));
    member.atype = grant.atype as i32;
    member.access_all = grant.access_all;
    member.status = MembershipStatus::Accepted as i32;
    member.add_for_msp(conn).await?;
    MspMembership::new(member.uuid.clone(), msp_id.clone()).insert(conn).await?;
    if let Some(custom) = &grant.custom {
        keykeeper_roles::set(&member.uuid, Some(custom), conn).await?;
    }
    super::keykeeper_joining::tell_who_lets_in(&member, conn).await;
    Ok(true)
}

/// Brings someone's memberships in the MSP's clients in line with their role
/// and access, all at once: new memberships (waiting for the org key) in
/// clients they now reach, the right role and vault access in the rest, and
/// the MSP's memberships removed from clients they no longer reach.
/// Memberships a client granted itself are left alone, and so is anyone the
/// client removed or revoked. Additions and role changes happen only in
/// clients where `actor`, who made the change, has a place of their own
/// (keykeeper_offboarding.rs); removals happen everywhere. Each client
/// touched gets an entry in its own view of its MSP's actions: the person
/// added, given another role, or removed, by `actor` (`invited_by`).
pub(super) async fn sync_staff_memberships(
    msp_id: &MspId,
    staff: &MspStaff,
    actor: Option<&UserId>,
    invited_by: &str,
    conn: &DbConn,
) -> EmptyResult {
    let reach = staff.reach(conn).await;
    let roles = staff.client_roles(conn).await?;
    let ours = msp_membership_ids(msp_id, conn).await;
    let email = User::find_by_uuid(&staff.user_uuid, conn).await.map(|u| u.email).unwrap_or_default();
    let change = StaffChange {
        msp_id,
        actor,
        actor_email: invited_by,
        target_email: &email,
    };
    for client in MspClient::find_by_msp(msp_id, conn).await {
        let Some(grant) = Grant::for_staff_in(staff, &roles, &client.org_uuid) else {
            return Ok(());
        };
        let reached = reach.as_ref().is_none_or(|r| r.contains(&client.org_uuid));
        let allowed = match actor {
            Some(actor) => super::keykeeper_offboarding::has_client_place(&client.org_uuid, actor, true, conn).await,
            None => false,
        } && !RemovedMember::exists(&client.org_uuid, &staff.user_uuid, conn).await;
        match Membership::find_by_user_and_org(&staff.user_uuid, &client.org_uuid, conn).await {
            None if reached && allowed => {
                if add_msp_membership(msp_id, &client.org_uuid, &staff.user_uuid, &grant, invited_by, conn).await? {
                    User::update_uuid_revision(&staff.user_uuid, conn).await;
                    let words = Some(grant.in_words().to_owned());
                    change.record("client_staff_added", &client.org_uuid, words, conn).await?;
                }
            }
            Some(mut member) if ours.contains(&member.uuid) => {
                if reached && !allowed {
                    continue;
                }
                if reached {
                    // Keykeeper: as read, for its save (keykeeper_stale_memberships).
                    let read = crate::db::models::MemberRead::of(&member, conn).await?;
                    let changed = !grant.matches(&member, conn).await;
                    member.atype = grant.atype as i32;
                    member.access_all = grant.access_all;
                    // The role and access with the custom role, in one save
                    // compared with what this read.
                    let edit = crate::db::models::MemberEdit {
                        role: crate::db::models::RoleChange::Set(grant.custom.clone()),
                        ..Default::default()
                    };
                    let columns = [crate::db::models::MemberColumn::Type, crate::db::models::MemberColumn::AllItems];
                    // Keykeeper: an owner's place taken away keeps the client
                    // an owner, counted again in the save, under its lock
                    // (keykeeper_stale_memberships, `KeepOwner`).
                    let keep = crate::db::models::KeepOwner::Another;
                    if member.save_edit_keeping(&read, &columns, &edit, keep, conn).await?.is_err() {
                        return no_owner_left(&member.org_uuid, conn).await;
                    }
                    if changed {
                        let words = Some(grant.in_words().to_owned());
                        change.record("client_staff_role_changed", &client.org_uuid, words, conn).await?;
                    }
                } else {
                    remove_keeping_an_owner(&member, conn).await?;
                    change.record("client_staff_removed", &client.org_uuid, None, conn).await?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Confirmed owners of an organization, other than one membership.
async fn other_confirmed_owners(org_id: &OrganizationId, except: &MembershipId, conn: &DbConn) -> usize {
    Membership::find_by_org(org_id, conn)
        .await
        .iter()
        .filter(|m| {
            &m.uuid != except
                && m.atype == MembershipType::Owner as i32
                && m.status == MembershipStatus::Confirmed as i32
        })
        .count()
}

/// Someone's MSP memberships in this MSP's clients.
async fn staff_memberships(msp_id: &MspId, user_id: &UserId, conn: &DbConn) -> Vec<Membership> {
    let ours = msp_membership_ids(msp_id, conn).await;
    let mut result = Vec::new();
    for client in MspClient::find_by_msp(msp_id, conn).await {
        if let Some(member) = Membership::find_by_user_and_org(user_id, &client.org_uuid, conn).await
            && ours.contains(&member.uuid)
        {
            result.push(member);
        }
    }
    result
}

/// Refuses a change that would leave a client with no confirmed owner. The
/// change counts again under the client's lock (`remove_keeping_an_owner`,
/// and the role's save in `sync_staff_memberships`).
async fn ensure_owners_remain(memberships: &[Membership], conn: &DbConn) -> EmptyResult {
    for member in memberships {
        let is_confirmed_owner =
            member.atype == MembershipType::Owner as i32 && member.status == MembershipStatus::Confirmed as i32;
        if is_confirmed_owner && other_confirmed_owners(&member.org_uuid, &member.uuid, conn).await == 0 {
            return no_owner_left(&member.org_uuid, conn).await;
        }
    }
    Ok(())
}

/// What a change that would leave a client with no confirmed owner answers.
async fn no_owner_left(org_id: &OrganizationId, conn: &DbConn) -> EmptyResult {
    let name = Organization::find_by_uuid(org_id, conn).await.map(|o| o.name).unwrap_or_default();
    err!(format!("{name} would have no owner. Make someone else an owner there first."))
}

/// Removes one of the MSP's people from a client, keeping the client a
/// confirmed owner, counted again in the removal, under its lock
/// (keykeeper_stale_memberships, `KeepOwner`): two staff removed at once
/// never both take its last owners.
async fn remove_keeping_an_owner(member: &Membership, conn: &DbConn) -> EmptyResult {
    match member.remove_keeping(None, Some(crate::db::models::KeepOwner::Another), conn).await? {
        Ok(true) => member.after_removed(conn).await,
        Ok(false) => Ok(()),
        Err(_) => no_owner_left(&member.org_uuid, conn).await,
    }
}

/// What someone reads where they'd set up an MSP on a server that doesn't
/// allow it (`MSP_SIGNUPS_ALLOWED` off, the default when someone runs their
/// own server).
const SET_UP_REFUSED: &str = "This server doesn't allow setting up an MSP. Ask the person who runs it.";

/// The MSPs the person is staff of, with their role in each, and whether this
/// server lets them set one up, so the console can say so before anyone types
/// a name (DESIGN.md, "MSP console", "Getting there").
#[get("/keykeeper/msp")]
async fn list_msps(headers: Headers, conn: DbConn) -> JsonResult {
    let msps: Vec<Value> = Msp::find_by_staff_user(&headers.user.uuid, &conn)
        .await?
        .into_iter()
        .filter_map(|(msp, staff)| {
            staff.role().map(|role| {
                json!({
                    "id": msp.uuid,
                    "name": msp.name,
                    "role": role.as_str(),
                })
            })
        })
        .collect();
    Ok(Json(json!({ "data": msps, "setUpAllowed": CONFIG.msp_signups_allowed() })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateMspData {
    name: String,
}

#[post("/keykeeper/msp", data = "<data>")]
async fn create_msp(headers: Headers, data: Json<CreateMspData>, conn: DbConn) -> JsonResult {
    // A 400 with the sentence, never a 403, which signs the web vault out.
    if !CONFIG.msp_signups_allowed() {
        err!(SET_UP_REFUSED)
    }
    // Its staff come under two-step login for admins, on by default.
    let watch = keykeeper_two_step::Watch::user(&headers.user.uuid, &conn).await?;
    let msp = Msp::new(clean_name(&data.name)?);
    msp.insert(&conn).await?;
    MspStaff::new(msp.uuid.clone(), headers.user.uuid.clone(), MspRole::Admin).insert(&conn).await?;
    // Keykeeper: its pool's trial starts now, where plans are enforced
    // (DESIGN.md, "The trial clock").
    crate::db::models::start_trial_now(&crate::db::models::PlanOwner::Msp(msp.uuid.clone()), &conn).await?;
    end_recovery_enrollments(&headers.user.uuid, &conn).await?;
    keykeeper_msp_policies::seed_defaults(&msp.uuid, &conn).await?;
    Audit::by("msp_created", &headers).detail(msp.name.clone()).record(&msp.uuid, &conn).await?;
    watch.settle(&conn).await?;
    Ok(Json(json!({ "id": msp.uuid, "name": msp.name, "role": MspRole::Admin.as_str() })))
}

/// The MSP, its staff, and its clients. A technician limited to chosen
/// clients sees only those. Only MSP admins see each technician's access;
/// technicians see their own.
#[get("/keykeeper/msp/<msp_id>")]
async fn get_msp(msp_id: MspId, headers: Headers, conn: DbConn) -> JsonResult {
    let caller = staff_member(&msp_id, &headers.user.uuid, &conn).await?;
    let role = caller.role().unwrap_or(MspRole::Technician);
    let is_admin = role == MspRole::Admin;
    let reach = caller.reach(&conn).await;
    let Some(msp) = Msp::find_by_uuid(&msp_id, &conn).await else {
        err_code!("MSP not found", rocket::http::Status::NotFound.code)
    };

    // The MSP's people its clients removed or revoked themselves: they stay
    // out of those clients (keykeeper_offboarding.rs).
    let removed = RemovedMember::find_by_msp(&msp_id, &conn).await;
    let mut staff = Vec::new();
    for member in MspStaff::find_by_msp(&msp_id, &conn).await {
        if let (Some(user), Some(member_role)) = (User::find_by_uuid(&member.user_uuid, &conn).await, member.role()) {
            let access = if is_admin && member_role == MspRole::Technician {
                json!(member.access(&conn).await?)
            } else {
                Value::Null
            };
            let removed_by: Vec<Value> = removed
                .iter()
                .filter(|r| r.user_uuid == user.uuid && reach.as_ref().is_none_or(|reach| reach.contains(&r.org_uuid)))
                .map(|r| {
                    json!({
                        "organizationId": r.org_uuid,
                        "revoked": r.revoked,
                        "at": crate::util::format_date(&r.removed_at),
                    })
                })
                .collect();
            staff.push(json!({
                "userId": user.uuid,
                "email": user.email,
                "name": user.given_name(),
                "role": member_role.as_str(),
                "access": access,
                "removedByClient": removed_by,
                // Keykeeper: the public key the server holds for them, the
                // one clients' keys are encrypted to when they're confirmed,
                // so the console can show its fingerprint phrase to compare
                // with theirs (DESIGN.md, "Key fingerprints"). And their
                // hybrid key, which clients' keys are wrapped to now, and
                // whose 8-word phrase the console shows (keykeeper_hybrid).
                "publicKey": user.public_key,
                "keykeeperKemPublicKey": user.keykeeper_kem_public_key,
            }));
        }
    }

    // Member counts are the client's own people; the MSP's staff are left out.
    let ours = msp_membership_ids(&msp_id, &conn).await;
    let mut clients = Vec::new();
    for client in MspClient::find_by_msp(&msp_id, &conn).await {
        if reach.as_ref().is_some_and(|r| !r.contains(&client.org_uuid)) {
            continue;
        }
        let Some(org) = Organization::find_by_uuid(&client.org_uuid, &conn).await else {
            continue;
        };
        let (mut confirmed, mut accepted, mut invited, mut revoked) = (0, 0, 0, 0);
        let mut you = Value::Null;
        // Keykeeper: the client's own owners, invited or joined: never one of
        // the MSP's people (DESIGN.md, "Every client names one of its own
        // people as an owner").
        let mut own_owners = Vec::new();
        for member in Membership::find_by_org(&org.uuid, &conn).await {
            if member.user_uuid == headers.user.uuid {
                you = json!({
                    "memberId": member.uuid,
                    "status": member.status,
                    "type": member.atype,
                    "vaultItems": member.has_full_access(),
                });
            }
            if ours.contains(&member.uuid) {
                continue;
            }
            if member.atype == MembershipType::Owner as i32
                && member.status >= MembershipStatus::Invited as i32
                && let Some(user) = User::find_by_uuid(&member.user_uuid, &conn).await
            {
                own_owners.push(json!({
                    "email": user.email,
                    "joined": member.status == MembershipStatus::Confirmed as i32,
                }));
            }
            match member.status {
                s if s == MembershipStatus::Confirmed as i32 => confirmed += 1,
                s if s == MembershipStatus::Accepted as i32 => accepted += 1,
                s if s == MembershipStatus::Invited as i32 => invited += 1,
                _ => revoked += 1,
            }
        }
        let mut removed_here = Vec::new();
        for r in removed.iter().filter(|r| r.org_uuid == org.uuid) {
            removed_here.push(json!({
                "userId": r.user_uuid,
                "email": User::find_by_uuid(&r.user_uuid, &conn).await.map(|u| u.email),
                "revoked": r.revoked,
                "at": crate::util::format_date(&r.removed_at),
            }));
        }
        clients.push(json!({
            "id": org.uuid,
            "name": org.name,
            "preset": client.preset,
            "createdAt": crate::util::format_date(&client.created_at),
            "members": { "confirmed": confirmed, "accepted": accepted, "invited": invited, "revoked": revoked },
            "you": you,
            "ownOwners": own_owners,
            // That an MSP admin's browser, holding the client's key, made it this
            // MSP's client. The apps check it before writing anything there.
            "seal": client.client_seal,
            // Keykeeper: the organization joined with a code its own owner
            // entered, so its own owner confirms the MSP's first people there
            // (DESIGN.md, "An organization that already uses PassBundle").
            "joinedWithCode": client.joined_with_code,
            // Keykeeper: who pays for it, where plans are enforced: false is
            // "Billed to our pool", true "The client pays directly"
            // (DESIGN.md, "Who pays for a client"). Null elsewhere, where
            // nobody is billed and the console has no such choice.
            "clientPays": CONFIG.plans_enforced().then_some(client.client_pays),
            // Keykeeper: the MSP's people this client took out itself, and how
            // many people it removed since the install command's token was
            // made, who may still have the command (DESIGN.md, "Offboarding").
            "removedByClient": removed_here,
            "removedSinceToken": RemovedMember::count_since(&org.uuid, client.enrollment_token_created_at, &conn).await,
            // Keykeeper: whether the client provisions from Entra, and its last sync.
            "provisioning": crate::db::models::ScimToken::find(&org.uuid, &conn).await.map(|t| json!({
                "lastUsedAt": t.last_used_at.as_ref().map(crate::util::format_date),
            })),
        }));
    }

    let invites: Vec<Value> = MspInvite::find_by_msp(&msp_id, &conn)
        .await
        .into_iter()
        .map(|i| {
            json!({
                "id": i.uuid,
                "email": i.email,
                "role": i.role().map(MspRole::as_str),
                "access": if is_admin { json!(i.access()) } else { Value::Null },
                "createdAt": crate::util::format_date(&i.created_at),
            })
        })
        .collect();

    let access = if is_admin {
        Value::Null
    } else {
        json!(caller.access(&conn).await?)
    };
    Ok(Json(json!({
        "id": msp.uuid,
        "name": msp.name,
        "role": role.as_str(),
        "access": access,
        "staff": staff,
        "invites": invites,
        "clients": clients,
        // Keykeeper: whether adding a client needs one of its own people
        // named as an owner: where plans are enforced.
        "clientOwnerRequired": CONFIG.plans_enforced(),
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClientKeys {
    encrypted_private_key: String,
    public_key: String,
}

/// The preset a client started with: "business" is the MSP's default policies
/// and the Everyone and Admins collections. See DESIGN.md, "Default policies".
const BUSINESS_PRESET: &str = "business";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateClientData {
    name: String,
    billing_email: Option<String>,
    /// The default collection's name, encrypted with the new org key. With the
    /// Business preset, this is the "Everyone" collection.
    collection_name: String,
    /// With the Business preset: the "Admins" collection's name, encrypted with
    /// the new org key.
    admins_collection_name: Option<String>,
    /// "business" for the Business preset, or none.
    preset: Option<String>,
    /// The new org key, wrapped for the caller (keykeeper_hybrid).
    key: String,
    keys: ClientKeys,
    /// The new organization's id and its hybrid key pair
    /// (keykeeper_orgs::NewOrganization).
    keykeeper_id: Option<String>,
    keykeeper_kem_public_key: Option<String>,
    keykeeper_kem_private_key: Option<String>,
    /// Keykeeper: the email of one of the client's own people, invited as its
    /// owner. Needed where plans are enforced (DESIGN.md, "Every client names
    /// one of its own people as an owner").
    owner: Option<String>,
}

/// The sentences for naming a client's own owner.
const NAME_AN_OWNER: &str = "Name one of the client's own people as its owner.";
const NOT_YOUR_STAFF: &str = "Name someone at the client, not someone on your staff.";

/// The email of the client's own owner the admin named, checked: needed where
/// `required` (plans are enforced), and never someone on the MSP's staff or
/// invited to it, whose place in the client would be the MSP's. None where
/// none was named and none is needed.
async fn client_owner_email(
    msp_id: &MspId,
    named: Option<&str>,
    required: bool,
    conn: &DbConn,
) -> ApiResult<Option<String>> {
    let Some(email) = named.map(str::trim).filter(|e| !e.is_empty()).map(str::to_lowercase) else {
        if required {
            err!(NAME_AN_OWNER)
        }
        return Ok(None);
    };
    if email.len() > 255 || email.split('@').count() != 2 || email.starts_with('@') || email.ends_with('@') {
        err!("That isn't an email address. Name one of the client's own people as its owner.")
    }
    let on_staff = match User::find_by_mail(&email, conn).await {
        Some(user) => MspStaff::find_by_msp(msp_id, conn).await.iter().any(|s| s.user_uuid == user.uuid),
        None => false,
    };
    let invited = MspInvite::find_by_msp(msp_id, conn).await.iter().any(|i| i.email.eq_ignore_ascii_case(&email));
    if on_staff || invited {
        err!(NOT_YOUR_STAFF)
    }
    Ok(Some(email))
}

/// Invites the client's own owner the admin named (`client_owner_email`):
/// upstream's invitation, from the admin, as an owner with access to all
/// items, and as the organization's own, with no `msp_memberships` row, so
/// once confirmed they're one of its own owners. Nothing vouches for them,
/// so an owner confirms them by hand on its Members page, after comparing
/// fingerprint phrases. Emailed where the server sends email; where it
/// doesn't, an account that's there joins at once, as upstream has it.
async fn invite_client_owner(org: &Organization, email: &str, headers: &Headers, conn: &DbConn) -> EmptyResult {
    let mut status = MembershipStatus::Invited as i32;
    let user = if let Some(user) = User::find_by_mail(email, conn).await {
        if !CONFIG.mail_enabled() {
            if user.password_hash.is_empty() {
                Invitation::new(email).save(conn).await?;
            } else {
                status = MembershipStatus::Accepted as i32;
            }
        }
        user
    } else {
        if !CONFIG.invitations_allowed() {
            err!(format!(
                "{} has no account on this server, and it doesn't invite people who don't. Ask them to make one, then invite them on the client's Members page.",
                email.escape_debug()
            ))
        }
        if !CONFIG.is_email_domain_allowed(email) {
            err!("Email domain not eligible for invitations")
        }
        if !CONFIG.mail_enabled() {
            Invitation::new(email).save(conn).await?;
        }
        let mut user = User::new(email, None);
        user.create(conn).await?;
        user
    };
    // Joining at once may bring them under two-step login for admins.
    let watch = keykeeper_two_step::Watch::user(&user.uuid, conn).await?;
    let mut owner = Membership::new(user.uuid.clone(), org.uuid.clone(), Some(headers.user.email.clone()));
    owner.access_all = true;
    owner.atype = MembershipType::Owner as i32;
    owner.status = status;
    owner.save(conn).await?;
    if status == MembershipStatus::Accepted as i32 {
        keykeeper_two_step::accepted_without_them(vec![owner.uuid.clone()], conn).await?;
    }
    if CONFIG.mail_enabled()
        && let Err(e) = mail::send_invite(
            &user,
            org.uuid.clone(),
            owner.uuid.clone(),
            &org.name,
            mail::InvitedBy::Person(headers.user.email.clone()),
            invite_hours(&org.uuid, conn).await,
            OrgMemberHealth::enabled(&org.uuid, conn).await?,
        )
        .await
    {
        warn!("The invitation to a client's own owner couldn't be sent: {e:?}");
        err!(format!(
            "{} was added, but the invitation email to its owner couldn't be sent. Invite them again on its Members page.",
            org.name
        ))
    }
    log_event(
        EventType::OrganizationUserInvited,
        &owner.uuid,
        &org.uuid,
        &headers.user.uuid,
        headers.device.atype,
        &headers.ip.ip,
        conn,
    )
    .await;
    watch.settle(conn).await
}

/// Creates a client organization, owned by the caller, with every other staff
/// member added and waiting to be confirmed.
#[post("/keykeeper/msp/<msp_id>/clients", data = "<data>")]
async fn create_client(msp_id: MspId, headers: Headers, data: Json<CreateClientData>, conn: DbConn) -> JsonResult {
    require_admin(&msp_id, &headers.user.uuid, &conn).await?;
    // Keykeeper: an MSP whose pool has ended takes on no new clients
    // (DESIGN.md, "What happens when payment stops").
    super::keykeeper_plan_limits::refuse_if_pool_ended(&msp_id, &conn).await?;
    // Upstream's own checks for creating an organization.
    if !CONFIG.is_org_creation_allowed(&headers.user.email) {
        err!("User not allowed to create organizations")
    }
    if crate::db::models::OrgPolicy::is_applicable_to_user(
        &headers.user.uuid,
        crate::db::models::OrgPolicyType::SingleOrg,
        None,
        &conn,
    )
    .await?
    {
        err!(
            "You may not create an organization. You belong to an organization which has a policy that prohibits you from being a member of any other organization."
        )
    }
    let data = data.into_inner();
    let name = clean_name(&data.name)?;
    // Keykeeper: one of the client's own people, named as its owner, where
    // plans are enforced (DESIGN.md, "Every client names one of its own
    // people as an owner").
    let client_owner = client_owner_email(&msp_id, data.owner.as_deref(), CONFIG.plans_enforced(), &conn).await?;
    // The staff it reaches may come under two-step login for admins there.
    let staff_ids = MspStaff::find_by_msp(&msp_id, &conn).await.into_iter().map(|s| s.user_uuid);
    let watch = keykeeper_two_step::Watch::users(staff_ids, &conn).await?;
    let business = match data.preset.as_deref() {
        None | Some("none") => false,
        Some(BUSINESS_PRESET) => true,
        Some(_) => err!("Preset must be business or none"),
    };
    let admins_collection = match (business, data.admins_collection_name) {
        (true, Some(admins)) => Some(admins),
        (true, None) => err!("The Business preset needs the Admins collection's name"),
        (false, _) => None,
    };
    let billing_email = data.billing_email.filter(|e| !e.trim().is_empty()).unwrap_or(headers.user.email.clone());
    let new = super::keykeeper_orgs::NewOrganization::checked(
        data.keykeeper_id.as_deref(),
        data.keykeeper_kem_public_key.as_deref(),
        data.keykeeper_kem_private_key.as_deref(),
        &data.key,
        &headers.user,
    )?;

    let org = new.organization(name, &billing_email, Some(data.keys.encrypted_private_key), Some(data.keys.public_key));
    let mut owner = Membership::new(headers.user.uuid.clone(), org.uuid.clone(), None);
    owner.akey = data.key;
    owner.access_all = true;
    owner.atype = MembershipType::Owner as i32;
    owner.status = MembershipStatus::Confirmed as i32;
    let collection = Collection::new(org.uuid.clone(), data.collection_name, None);

    // Keykeeper: only if no organization has its id.
    org.insert_new(&conn).await?;
    owner.save(&conn).await?;
    collection.save(&conn).await?;
    if let Some(admins) = admins_collection {
        Collection::new(org.uuid.clone(), admins, None).save(&conn).await?;
    }
    // Keykeeper: without the default policies, still the ones the MSP requires
    // for every client (DESIGN.md, "Required for every client").
    keykeeper_msp_policies::apply_defaults_to_new_client(&msp_id, &org.uuid, !business, &headers, &conn).await?;
    MspClient::new(
        org.uuid.clone(),
        msp_id.clone(),
        business.then(|| BUSINESS_PRESET.to_owned()),
        business.then(|| collection.uuid.clone()),
    )?
    .insert(&conn)
    .await?;
    MspMembership::new(owner.uuid.clone(), msp_id.clone()).insert(&conn).await?;

    // New clients reach MSP admins and technicians with every client.
    let mut added = Vec::new();
    for staff in MspStaff::find_by_msp(&msp_id, &conn).await {
        if staff.user_uuid == headers.user.uuid || staff.reach(&conn).await.is_some() {
            continue;
        }
        if let Some(grant) = Grant::for_staff(&staff)
            && add_msp_membership(&msp_id, &org.uuid, &staff.user_uuid, &grant, &headers.user.email, &conn).await?
        {
            added.push((staff.user_uuid.clone(), grant.in_words()));
        }
    }

    // Keykeeper: the client's own owner, invited once its staff are in.
    if let Some(email) = &client_owner {
        invite_client_owner(&org, email, &headers, &conn).await?;
    }

    Audit::by("client_created", &headers)
        .org(&org.uuid, &org.name)
        .detail(if business {
            "Default policies"
        } else {
            "No defaults"
        })
        .record(&msp_id, &conn)
        .await?;
    // The new client's own view of its MSP's actions names who joined it.
    for (user_id, words) in added {
        let email = User::find_by_uuid(&user_id, &conn).await.map(|u| u.email).unwrap_or_default();
        StaffChange {
            msp_id: &msp_id,
            actor: Some(&headers.user.uuid),
            actor_email: &headers.user.email,
            target_email: &email,
        }
        .record("client_staff_added", &org.uuid, Some(words.to_owned()), &conn)
        .await?;
    }
    watch.settle(&conn).await?;
    Ok(Json(org.to_json()))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AddStaffData {
    email: String,
    role: String,
    /// For a technician: what they get in the MSP's clients. Without it,
    /// every client as admin, with install commands.
    access: Option<TechnicianAccess>,
}

/// No organization may recover a staff account (DESIGN.md, "MSP staff and
/// account recovery"), so any enrollment someone had ends when they join a
/// staff, or make an MSP.
async fn end_recovery_enrollments(user_id: &UserId, conn: &DbConn) -> EmptyResult {
    for mut member in Membership::find_by_user(user_id, conn).await {
        if member.reset_password_key.is_some() {
            // Keykeeper: only that column (keykeeper_stale_saves).
            member.forget_recovery_key(conn).await?;
        }
    }
    Ok(())
}

/// Puts someone on the MSP's staff and adds them to the clients they reach,
/// waiting for the org key: the clients where whoever invited them has a
/// place of their own, never one that removed or revoked whoever invited them.
pub(super) async fn add_to_staff(
    msp_id: &MspId,
    user: &User,
    role: MspRole,
    access: Option<&TechnicianAccess>,
    added_by: &str,
    conn: &DbConn,
) -> EmptyResult {
    // Joining the staff may bring them under two-step login for admins.
    let watch = keykeeper_two_step::Watch::user(&user.uuid, conn).await?;
    let mut staff = MspStaff::new(msp_id.clone(), user.uuid.clone(), role);
    staff.insert(conn).await?;
    end_recovery_enrollments(&user.uuid, conn).await?;
    MspInvite::delete_by_msp_and_email(msp_id, &user.email, conn).await?;
    if role == MspRole::Technician
        && let Some(access) = access
    {
        staff.set_access(access, conn).await?;
    }
    let inviter = User::find_by_mail(added_by, conn).await.map(|u| u.uuid);
    // Keykeeper: and a client that removed or revoked whoever invited them
    // keeps them out too, whoever makes the next staff change.
    if let Some(inviter) = &inviter {
        super::keykeeper_offboarding::carry_client_removals(msp_id, inviter, &user.uuid, conn).await?;
    }
    sync_staff_memberships(msp_id, &staff, inviter.as_ref(), added_by, conn).await?;
    watch.settle(conn).await
}

/// Checks a technician's access before storing it: chosen clients must be the
/// MSP's own, and a custom role needs at least one permission.
async fn validate_access(
    msp_id: &MspId,
    mut access: TechnicianAccess,
    conn: &DbConn,
) -> Result<TechnicianAccess, crate::error::Error> {
    if access.all_clients {
        access.clients.clear();
    } else {
        let clients: HashSet<OrganizationId> =
            MspClient::find_by_msp(msp_id, conn).await.into_iter().map(|c| c.org_uuid).collect();
        let mut seen = HashSet::new();
        access.clients.retain(|c| seen.insert(c.clone()));
        if access.clients.iter().any(|c| !clients.contains(c)) {
            err!("Client not found")
        }
    }
    if access.custom.as_ref().is_some_and(|c| !c.permissions.any()) {
        err!("Choose at least one permission for the custom role")
    }
    if let Some(custom) = &access.custom {
        keykeeper_roles::ensure_export_needs_items(Some(&custom.permissions), custom.vault_items)?;
    }
    // A different role in some clients: each client once, one they reach,
    // and a custom role there follows the same rules.
    let mut seen = HashSet::new();
    let clients: HashSet<OrganizationId> =
        MspClient::find_by_msp(msp_id, conn).await.into_iter().map(|c| c.org_uuid).collect();
    for role in &access.client_roles {
        if !seen.insert(role.client.clone()) {
            err!("Each client can have only one role")
        }
        if !clients.contains(&role.client) {
            err!("Client not found")
        }
        if !access.all_clients && !access.clients.contains(&role.client) {
            err!("A role is only for a client the technician reaches")
        }
        if let Some(custom) = &role.custom {
            if !custom.permissions.any() {
                err!("Choose at least one permission for the custom role")
            }
            keykeeper_roles::ensure_export_needs_items(Some(&custom.permissions), custom.vault_items)?;
        }
    }
    Ok(access)
}

/// A technician's access in a few words, for the audit log, with client
/// names copied in.
async fn describe_access(access: &TechnicianAccess, conn: &DbConn) -> String {
    let clients = if access.all_clients {
        "every client".to_owned()
    } else {
        let mut names = Vec::new();
        for id in &access.clients {
            if let Some(org) = Organization::find_by_uuid(id, conn).await {
                names.push(org.name);
            }
        }
        names.sort();
        match names.as_slice() {
            [] => "no clients".to_owned(),
            [one] => one.clone(),
            [first, second] => format!("{first} and {second}"),
            [rest @ .., last] => format!("{}, and {last}", rest.join(", ")),
        }
    };
    let role = role_in_words(access.custom.as_ref());
    let install = if access.install_commands {
        "install commands"
    } else {
        "no install commands"
    };
    let mut words = format!("{clients}, {role}, {install}");
    // Keykeeper: named only when on, so the log reads as it did before it existed.
    if access.script_access {
        words.push_str(", script access");
    }
    let mut differing = Vec::new();
    for role in &access.client_roles {
        if let Some(org) = Organization::find_by_uuid(&role.client, conn).await {
            differing.push(format!("{}, {}", org.name, role_in_words(role.custom.as_ref())));
        }
    }
    differing.sort();
    if !differing.is_empty() {
        words.push_str("; in ");
        words.push_str(&differing.join("; in "));
    }
    words
}

/// A role in a few words: "as admin", or "custom role (...), no vault items".
fn role_in_words(custom: Option<&CustomRole>) -> String {
    match custom {
        None => "as admin".to_owned(),
        Some(custom) => {
            let permissions: Vec<&str> =
                Permission::ALL.iter().filter(|p| custom.permissions.has(**p)).map(|p| p.label()).collect();
            let items = if custom.vault_items {
                "with vault items"
            } else {
                "no vault items"
            };
            format!("custom role ({}), {items}", permissions.join(", "))
        }
    }
}

/// Invitation emails an MSP may send in any hour, and to one address in any day.
const INVITES_PER_HOUR: i64 = 20;
const INVITES_PER_ADDRESS_PER_DAY: i64 = 3;

/// Refuses an invitation email past the MSP's limits, so a staff page can't
/// be used to flood someone's inbox. Each invitation counts once sent, even
/// if it's cancelled.
async fn check_invite_emails(msp_id: &MspId, email: &str, conn: &DbConn) -> EmptyResult {
    let now = chrono::Utc::now().naive_utc();
    let hour = MspEvent::count_since(msp_id, "staff_invited", now - chrono::TimeDelta::hours(1), None, conn).await;
    if hour >= INVITES_PER_HOUR {
        err!(format!("Your MSP has sent {INVITES_PER_HOUR} invitations in the last hour. Try again later."))
    }
    let day = MspEvent::count_since(msp_id, "staff_invited", now - chrono::TimeDelta::days(1), Some(email), conn).await;
    if day >= INVITES_PER_ADDRESS_PER_DAY {
        err!(format!(
            "{email} has had {INVITES_PER_ADDRESS_PER_DAY} invitations from your MSP today. Try again tomorrow, or pass on the link you have."
        ))
    }
    Ok(())
}

fn invite_url(token: &str) -> String {
    format!("{}/#/msp?invite={token}", CONFIG.domain())
}

/// Invites someone to the MSP's staff: emailed a link when the server sends
/// email, and the link is returned so the admin can pass it on. They join the
/// staff, and every client they reach, when they accept it.
#[post("/keykeeper/msp/<msp_id>/staff", data = "<data>")]
async fn add_staff(msp_id: MspId, headers: Headers, data: Json<AddStaffData>, conn: DbConn) -> JsonResult {
    require_admin(&msp_id, &headers.user.uuid, &conn).await?;
    // Keykeeper: a new member of the staff joins every client they reach, so
    // an MSP whose pool has ended invites nobody (DESIGN.md, "What happens
    // when payment stops"). Removing staff and changing their access go on.
    super::keykeeper_plan_limits::refuse_if_pool_ended(&msp_id, &conn).await?;
    let data = data.into_inner();
    let Some(role) = MspRole::from_str(&data.role) else {
        err!("Role must be admin or technician")
    };
    // MSP admins are owners of every client, so access applies to technicians only.
    let access = match (role, data.access) {
        (MspRole::Technician, Some(access)) => Some(validate_access(&msp_id, access, &conn).await?),
        _ => None,
    };
    let email = data.email.trim().to_lowercase();
    if email.is_empty() || !email.contains('@') {
        err!("Enter an email address")
    }

    // Everyone gets an invitation they accept themselves, whether or not they
    // have an account yet, and the answer is the same either way: adding
    // someone straight to the staff would make them an owner of every client
    // without asking, and would tell anyone which emails have accounts.
    if let Some(user) = User::find_by_mail(&email, &conn).await
        && MspStaff::find(&msp_id, &user.uuid, &conn).await.is_some()
    {
        err!("They're already on your staff")
    }
    if MspInvite::find_by_msp_and_email(&msp_id, &email, &conn).await.is_some() {
        err!("They're already invited. Cancel the invitation to send a new one.")
    }
    if CONFIG.mail_enabled() {
        check_invite_emails(&msp_id, &email, &conn).await?;
    }
    let Some(msp) = Msp::find_by_uuid(&msp_id, &conn).await else {
        err_code!("MSP not found", rocket::http::Status::NotFound.code)
    };
    let (invite, token) = MspInvite::new(msp_id.clone(), &email, role, access.as_ref(), &headers.user.email);
    invite.insert(&conn).await?;
    let url = invite_url(&token);
    let emailed = CONFIG.mail_enabled();
    if emailed {
        let role_name = if role == MspRole::Admin {
            "an admin"
        } else {
            "a technician"
        };
        mail::send_msp_invite(&email, &msp.name, role_name, &headers.user.email, &url).await?;
    }
    Audit::by("staff_invited", &headers).target(&email).detail(role.as_str()).record(&msp_id, &conn).await?;
    if let Some(access) = &access {
        let detail = describe_access(access, &conn).await;
        Audit::by("staff_access_changed", &headers).target(&email).detail(detail).record(&msp_id, &conn).await?;
    }
    Ok(Json(json!({
        "invited": true,
        "inviteId": invite.uuid,
        "email": email,
        "role": role.as_str(),
        "inviteUrl": url,
        "emailed": emailed,
    })))
}

/// Cancels an invitation. MSP admins only.
#[delete("/keykeeper/msp/<msp_id>/invites/<invite_id>")]
async fn cancel_invite(msp_id: MspId, invite_id: &str, headers: Headers, conn: DbConn) -> EmptyResult {
    require_admin(&msp_id, &headers.user.uuid, &conn).await?;
    let Some(invite) = MspInvite::find_by_msp_and_uuid(&msp_id, invite_id, &conn).await else {
        err_code!("Invitation not found", rocket::http::Status::NotFound.code)
    };
    let email = invite.email.clone();
    invite.delete(&conn).await?;
    Audit::by("staff_invite_cancelled", &headers).target(&email).record(&msp_id, &conn).await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InviteTokenData {
    token: String,
}

const INVALID_INVITE: &str = "This invitation isn't valid anymore. Ask the MSP for a new one.";

/// What an invitation is for, before accepting it.
#[post("/keykeeper/msp/invites/info", data = "<data>")]
async fn invite_info(data: Json<InviteTokenData>, headers: Headers, conn: DbConn) -> JsonResult {
    let Some(invite) = MspInvite::find_by_token(&data.token, &conn).await.filter(|i| !i.expired()) else {
        err_code!(INVALID_INVITE, rocket::http::Status::NotFound.code)
    };
    let Some(msp) = Msp::find_by_uuid(&invite.msp_uuid, &conn).await else {
        err_code!(INVALID_INVITE, rocket::http::Status::NotFound.code)
    };
    Ok(Json(json!({
        "mspName": msp.name,
        "role": invite.role().map(MspRole::as_str),
        "email": invite.email,
        "invitedBy": invite.invited_by_email,
        "forYou": invite.email == headers.user.email.to_lowercase(),
    })))
}

/// Accepts an invitation: needs its token and an account with the invited
/// email address, so neither a leaked link nor a look-alike account is enough.
#[post("/keykeeper/msp/invites/accept", data = "<data>")]
async fn accept_invite(data: Json<InviteTokenData>, headers: Headers, conn: DbConn) -> JsonResult {
    let Some(invite) = MspInvite::find_by_token(&data.token, &conn).await else {
        err_code!(INVALID_INVITE, rocket::http::Status::NotFound.code)
    };
    if invite.expired() {
        invite.delete(&conn).await?;
        err_code!(INVALID_INVITE, rocket::http::Status::NotFound.code)
    }
    if invite.email != headers.user.email.to_lowercase() {
        err!(format!("This invitation is for {}. Sign in with that account to accept it.", invite.email))
    }
    // Where the server sends email, only someone who proved the address can
    // take an invitation to it.
    if CONFIG.mail_enabled() && headers.user.verified_at.is_none() {
        err!("Verify your email address first: Settings, then My account, sends the email.")
    }
    let Some(role) = invite.role() else {
        err_code!(INVALID_INVITE, rocket::http::Status::NotFound.code)
    };
    let msp_id = invite.msp_uuid.clone();
    if MspStaff::find(&msp_id, &headers.user.uuid, &conn).await.is_none() {
        // Keykeeper: nor does anyone join it, for the same reason. The
        // invitation stays, for when the pool is paid for.
        super::keykeeper_plan_limits::refuse_if_pool_ended(&msp_id, &conn).await?;
        // Clients removed since the invitation drop out of its access, and
        // so do roles in them (or in clients it no longer reaches).
        let mut access = invite.access();
        if let Some(access) = &mut access {
            let clients: HashSet<OrganizationId> =
                MspClient::find_by_msp(&msp_id, &conn).await.into_iter().map(|c| c.org_uuid).collect();
            access.clients.retain(|c| clients.contains(c));
            let reached = access.clients.clone();
            let all_clients = access.all_clients;
            access.client_roles.retain(|r| clients.contains(&r.client) && (all_clients || reached.contains(&r.client)));
        }
        add_to_staff(&msp_id, &headers.user, role, access.as_ref(), &invite.invited_by_email, &conn).await?;
        Audit::by("staff_invite_accepted", &headers)
            .target(&headers.user.email)
            .detail(role.as_str())
            .record(&msp_id, &conn)
            .await?;
    }
    invite.delete(&conn).await?;
    Ok(Json(json!({ "mspId": msp_id, "role": role.as_str() })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChangeStaffRoleData {
    role: String,
}

/// Changes a staff member's role, and their role in every client with it. A
/// technician made an admin becomes an owner of every client; an admin made a
/// technician gets the access stored for them, every client as admin if none.
#[put("/keykeeper/msp/<msp_id>/staff/<user_id>", data = "<data>")]
async fn change_staff_role(
    msp_id: MspId,
    user_id: UserId,
    headers: Headers,
    data: Json<ChangeStaffRoleData>,
    conn: DbConn,
) -> EmptyResult {
    require_admin(&msp_id, &headers.user.uuid, &conn).await?;
    let Some(role) = MspRole::from_str(&data.role) else {
        err!("Role must be admin or technician")
    };
    let Some(mut staff) = MspStaff::find(&msp_id, &user_id, &conn).await else {
        err_code!("Staff member not found", rocket::http::Status::NotFound.code)
    };
    if staff.role() == Some(role) {
        return Ok(());
    }
    if role == MspRole::Technician {
        ensure_another_admin(&msp_id, &user_id, &conn).await?;
    }
    if role == MspRole::Technician {
        ensure_owners_remain(&staff_memberships(&msp_id, &user_id, &conn).await, &conn).await?;
    }
    let watch = keykeeper_two_step::Watch::user(&user_id, &conn).await?;
    staff.set_role(role, &conn).await?;
    sync_staff_memberships(&msp_id, &staff, Some(&headers.user.uuid), &headers.user.email, &conn).await?;
    watch.settle(&conn).await?;
    let email = User::find_by_uuid(&user_id, &conn).await.map(|u| u.email).unwrap_or_default();
    Audit::by("staff_role_changed", &headers).target(&email).detail(role.as_str()).record(&msp_id, &conn).await
}

/// Sets which clients a technician reaches, their role inside them, and
/// whether they see install commands, and applies it to all of their client
/// memberships at once. MSP admins only, and only for technicians: MSP admins
/// are owners of every client.
#[put("/keykeeper/msp/<msp_id>/staff/<user_id>/access", data = "<data>")]
async fn set_staff_access(
    msp_id: MspId,
    user_id: UserId,
    headers: Headers,
    data: Json<TechnicianAccess>,
    conn: DbConn,
) -> JsonResult {
    require_admin(&msp_id, &headers.user.uuid, &conn).await?;
    let Some(mut staff) = MspStaff::find(&msp_id, &user_id, &conn).await else {
        err_code!("Staff member not found", rocket::http::Status::NotFound.code)
    };
    if staff.role() != Some(MspRole::Technician) {
        err!("MSP admins are owners of every client. Make them a technician to limit their access.")
    }
    let access = validate_access(&msp_id, data.into_inner(), &conn).await?;
    let watch = keykeeper_two_step::Watch::user(&user_id, &conn).await?;
    staff.set_access(&access, &conn).await?;
    sync_staff_memberships(&msp_id, &staff, Some(&headers.user.uuid), &headers.user.email, &conn).await?;
    watch.settle(&conn).await?;
    let email = User::find_by_uuid(&user_id, &conn).await.map(|u| u.email).unwrap_or_default();
    // Clients they no longer reach lose their staff seal there too.
    if let Some(reach) = staff.reach(&conn).await {
        let unreached = MspClient::find_by_msp(&msp_id, &conn)
            .await
            .into_iter()
            .map(|c| c.org_uuid)
            .filter(|org| !reach.contains(org))
            .collect();
        crate::db::models::JoinSeal::delete_staff(unreached, &email, &conn).await?;
    }
    let detail = describe_access(&access, &conn).await;
    Audit::by("staff_access_changed", &headers).target(&email).detail(detail).record(&msp_id, &conn).await?;
    Ok(Json(json!(access)))
}

async fn ensure_another_admin(msp_id: &MspId, user_id: &UserId, conn: &DbConn) -> EmptyResult {
    let other_admins = MspStaff::find_by_msp(msp_id, conn)
        .await
        .iter()
        .filter(|s| &s.user_uuid != user_id && s.role() == Some(MspRole::Admin))
        .count();
    if other_admins == 0 {
        err!("An MSP needs at least one admin")
    }
    Ok(())
}

/// Removes someone from the MSP and from every client, at once.
#[delete("/keykeeper/msp/<msp_id>/staff/<user_id>")]
async fn remove_staff(msp_id: MspId, user_id: UserId, headers: Headers, conn: DbConn) -> EmptyResult {
    require_admin(&msp_id, &headers.user.uuid, &conn).await?;
    let Some(staff) = MspStaff::find(&msp_id, &user_id, &conn).await else {
        err_code!("Staff member not found", rocket::http::Status::NotFound.code)
    };
    if staff.role() == Some(MspRole::Admin) {
        ensure_another_admin(&msp_id, &user_id, &conn).await?;
    }
    let memberships = staff_memberships(&msp_id, &user_id, &conn).await;
    ensure_owners_remain(&memberships, &conn).await?;
    let email = User::find_by_uuid(&user_id, &conn).await.map(|u| u.email).unwrap_or_default();
    let change = StaffChange {
        msp_id: &msp_id,
        actor: Some(&headers.user.uuid),
        actor_email: &headers.user.email,
        target_email: &email,
    };
    for member in memberships {
        let org_id = member.org_uuid.clone();
        remove_keeping_an_owner(&member, &conn).await?;
        change.record("client_staff_removed", &org_id, None, &conn).await?;
    }
    staff.delete(&conn).await?;
    // An old invitation link mustn't bring them back, nor an old seal vouch for them.
    MspInvite::delete_by_msp_and_email(&msp_id, &email, &conn).await?;
    let clients = MspClient::find_by_msp(&msp_id, &conn).await.into_iter().map(|c| c.org_uuid).collect();
    crate::db::models::JoinSeal::delete_staff(clients, &email, &conn).await?;
    Audit::by("staff_removed", &headers).target(&email).record(&msp_id, &conn).await
}

/// Memberships waiting for the org key in clients where the caller can give
/// it: the caller is a confirmed owner or admin there. The console confirms
/// them with the upstream confirm endpoint.
#[get("/keykeeper/msp/<msp_id>/pending")]
async fn pending_confirmations(msp_id: MspId, headers: Headers, conn: DbConn) -> JsonResult {
    staff_role(&msp_id, &headers.user.uuid, &conn).await?;
    let ours = msp_membership_ids(&msp_id, &conn).await;
    let mut pending = Vec::new();
    for client in MspClient::find_by_msp(&msp_id, &conn).await {
        let Some(caller) = Membership::find_by_user_and_org(&headers.user.uuid, &client.org_uuid, &conn)
            .await
            .filter(|m| m.status == MembershipStatus::Confirmed as i32)
        else {
            continue;
        };
        let is_owner = caller.atype == MembershipType::Owner as i32;
        if !is_owner && caller.atype != MembershipType::Admin as i32 {
            continue;
        }
        // Background work skips clients that want an admin to approve joiners;
        // the console's Confirm button still offers them.
        let auto_confirm = effective_joining(&client.org_uuid, &conn).await.0.auto_confirm;
        for member in Membership::find_by_org(&client.org_uuid, &conn).await {
            // Upstream lets only owners confirm admins and owners, so a
            // technician (an admin) gets just the regular members.
            if member.status != MembershipStatus::Accepted as i32
                || (!is_owner && member.atype != MembershipType::User as i32)
            {
                continue;
            }
            let Some(user) = User::find_by_uuid(&member.user_uuid, &conn).await else {
                continue;
            };
            let Some(public_key) = user.public_key.clone() else {
                continue;
            };
            let from_msp = ours.contains(&member.uuid);
            let mut entry = json!({
                "organizationId": client.org_uuid,
                "memberId": member.uuid,
                "userId": user.uuid,
                "email": user.email,
                "name": user.given_name(),
                "publicKey": public_key,
                // Keykeeper: the hybrid key confirming them wraps the
                // client's key to (keykeeper_hybrid), or none.
                "keykeeperKemPublicKey": user.keykeeper_kem_public_key,
                "fromMsp": from_msp,
                "autoConfirm": crate::db::models::confirms_automatically(auto_confirm, &member, &conn).await
                    && !keykeeper_two_step::must_accept_first(&member, &conn).await?,
                "needsTwoStep": crate::db::models::OrgPolicy::waits_for_two_step(&member, &conn).await?,
            });
            super::keykeeper_joining::extend(
                &mut entry,
                super::keykeeper_joining::vouching(&client.org_uuid, &member, &user.email, from_msp, &conn).await,
            );
            pending.push(entry);
        }
    }
    Ok(Json(json!({ "data": pending })))
}

const MAX_EVENTS: i64 = 500;

pub(super) fn parse_before(before: Option<&str>) -> Result<Option<chrono::NaiveDateTime>, crate::error::Error> {
    let Some(before) = before.filter(|b| !b.is_empty()) else {
        return Ok(None);
    };
    let Ok(time) = chrono::DateTime::parse_from_rfc3339(before) else {
        err!("before must be a date and time like 2026-10-16T09:30:00Z")
    };
    Ok(Some(time.naive_utc()))
}

/// The MSP's audit log, newest first. Any of its staff, though a technician
/// limited to chosen clients doesn't see entries about other clients, and
/// nobody sees entries about a client that removed or revoked them. Pages
/// with `before`, the time of the oldest entry already shown.
#[get("/keykeeper/msp/<msp_id>/events?<before>&<limit>")]
async fn list_events(
    msp_id: MspId,
    before: Option<String>,
    limit: Option<i64>,
    headers: Headers,
    conn: DbConn,
) -> JsonResult {
    let caller = staff_member(&msp_id, &headers.user.uuid, &conn).await?;
    // Keykeeper: a client that removed or revoked them is out of their reach
    // here too (keykeeper_offboarding.rs).
    let closed = super::keykeeper_offboarding::clients_closed_to(&msp_id, &headers.user.uuid, &conn).await;
    let only = caller.reach(&conn).await.map(|r| r.into_iter().collect());
    let before_time = parse_before(before.as_deref())?;
    let limit = limit.unwrap_or(100).clamp(1, MAX_EVENTS);
    // Technicians see their clients' activity without where it came from,
    // and of the MSP's own changes to its staff, only their own.
    let technician = caller.role() != Some(MspRole::Admin);
    let events: Vec<Value> =
        MspEvent::find_by_msp(&msp_id, before_time, only, closed.into_iter().collect(), limit, &conn)
            .await
            .into_iter()
            .filter(|e| {
                !technician
                    || !e.event.starts_with("staff_")
                    || e.target_email.as_deref().is_some_and(|t| t.eq_ignore_ascii_case(&headers.user.email))
            })
            .map(|e| {
                json!({
                    "id": e.uuid,
                    "date": crate::util::format_date(&e.created_at),
                    "event": e.event,
                    "actorEmail": e.actor_email,
                    "organizationId": e.org_uuid,
                    "organizationName": e.org_name,
                    "targetEmail": e.target_email,
                    "detail": e.detail,
                    "ip": if technician { None } else { e.ip },
                })
            })
            .collect();
    Ok(Json(json!({ "data": events })))
}

/// For a client's own owners and admins: which MSP manages the organization,
/// its staff there with the role each has (owner, admin, a custom role and its
/// permissions, or a regular member) and whether they see vault items, and the
/// policies where the organization has its own setting rather than the MSP's
/// default.
#[get("/keykeeper/organizations/<org_id>/msp")]
async fn get_organization_msp(org_id: OrganizationId, headers: Headers, conn: DbConn) -> JsonResult {
    let Some(caller) = Membership::find_confirmed_by_user_and_org(&headers.user.uuid, &org_id, &conn).await else {
        err_code!("Organization not found", rocket::http::Status::NotFound.code)
    };
    if caller.atype != MembershipType::Owner as i32 && caller.atype != MembershipType::Admin as i32 {
        err_code!("Only owners and admins can see this", rocket::http::Status::Forbidden.code)
    }
    let Some(client) = MspClient::find_by_org(&org_id, &conn).await else {
        return Ok(Json(json!({ "msp": null, "staff": [] })));
    };
    let Some(msp) = Msp::find_by_uuid(&client.msp_uuid, &conn).await else {
        return Ok(Json(json!({ "msp": null, "staff": [] })));
    };
    let ours = msp_membership_ids(&msp.uuid, &conn).await;
    let mut staff = Vec::new();
    for member in Membership::find_by_org(&org_id, &conn).await {
        if !ours.contains(&member.uuid) {
            continue;
        }
        if let Some(user) = User::find_by_uuid(&member.user_uuid, &conn).await {
            let custom = keykeeper_roles::find(&member.uuid, &conn).await;
            let (role, vault_items) = if member.atype == MembershipType::Owner as i32 {
                ("owner", true)
            } else if member.atype == MembershipType::Admin as i32 {
                ("admin", true)
            } else if custom.is_some() {
                ("custom", member.access_all)
            } else {
                ("member", member.access_all)
            };
            let permissions: Vec<&str> = custom
                .map(|c| Permission::ALL.iter().filter(|p| c.has(**p)).map(|p| p.key()).collect())
                .unwrap_or_default();
            staff.push(json!({
                "memberId": member.uuid,
                // Keykeeper: their account and the public key the server holds
                // for it, the one confirming them encrypts the organization's
                // key to, so the Members page shows its fingerprint phrase
                // to compare with theirs (DESIGN.md, "An organization that
                // already uses PassBundle").
                "userId": user.uuid,
                "publicKey": user.public_key,
                "keykeeperKemPublicKey": user.keykeeper_kem_public_key,
                "email": user.email,
                "name": user.given_name(),
                "type": member.atype,
                "status": member.status,
                "role": role,
                "permissions": permissions,
                "vaultItems": vault_items,
                // Keykeeper: whether they make, see, and revoke the
                // organization's script tokens (keykeeper_script_access).
                "scriptAccess": super::keykeeper_script_access::manages_script_tokens(&org_id, &user.uuid, &conn).await,
            }));
        }
    }
    Ok(Json(json!({
        "msp": { "id": msp.uuid, "name": msp.name },
        "staff": staff,
        "ownPolicies": keykeeper_msp_policies::own_policies(&msp.uuid, &org_id, &conn).await?,
    })))
}

/// For a client's own owners: removes the MSP and all of its staff from the
/// organization in one step, and everything they made there that would keep
/// working without them: script and provisioning tokens, event destinations,
/// and staff seals (keykeeper_offboarding.rs). The MSP's own staff can't do
/// this. Answers with what went, for the owner to see, and the single
/// sign-on settings to review.
#[delete("/keykeeper/organizations/<org_id>/msp")]
async fn remove_organization_msp(org_id: OrganizationId, headers: Headers, conn: DbConn) -> JsonResult {
    let Some(caller) = Membership::find_confirmed_by_user_and_org(&headers.user.uuid, &org_id, &conn).await else {
        err_code!("Organization not found", rocket::http::Status::NotFound.code)
    };
    let Some(client) = MspClient::find_by_org(&org_id, &conn).await else {
        err_code!("This organization has no MSP", rocket::http::Status::NotFound.code)
    };
    let caller_is_msp = MspMembership::find_by_membership(&caller.uuid, &conn).await.is_some();
    if caller.atype != MembershipType::Owner as i32 || caller_is_msp {
        err_code!("Only the organization's own owners can remove its MSP", rocket::http::Status::Forbidden.code)
    }
    let (summary, removed) = detach_msp(&org_id, client, &headers, "client_removed_msp", &conn).await?;
    // Keykeeper: each removal is saved by now.
    for user in &removed {
        User::update_uuid_revision(user, &conn).await;
    }
    Ok(Json(summary))
}

/// Takes an MSP out of one of its clients, for removing it and for moving to
/// another (keykeeper_msp_link.rs): the MSP's people and what they made there
/// go, the organization keeps how people join, its preset, and the collection
/// people who join get as its own, and the MSP's activity log records `event`
/// by the client's owner. Answers with what went, for the owner to see, and
/// whom it took out, whose revision dates the caller moves once it's saved.
pub(super) async fn detach_msp(
    org_id: &OrganizationId,
    client: MspClient,
    headers: &Headers,
    event: &'static str,
    conn: &DbConn,
) -> Result<(Value, Vec<UserId>), crate::error::Error> {
    let msp_id = client.msp_uuid.clone();
    let msp_name = Msp::find_by_uuid(&msp_id, conn).await.map(|m| m.name).unwrap_or_default();
    // Fails closed: if the MSP's memberships can't be read, nothing changes
    // and the owner can try again.
    let ours: HashSet<MembershipId> =
        MspMembership::try_find_by_msp(&msp_id, conn).await?.into_iter().map(|m| m.membership_uuid).collect();
    let mut people = HashSet::new();
    for member in Membership::find_by_org(org_id, conn).await {
        if ours.contains(&member.uuid) {
            people.insert(member.user_uuid.clone());
        }
    }
    // What they made here stops working first, while it's still known whose it was.
    let mut summary = super::keykeeper_offboarding::cut_msp_out(org_id, &people, conn).await?;
    // Keykeeper: each removal whole, with the client's record that they were
    // taken out with the MSP, so joining an MSP with a code later doesn't
    // keep them out; a removal or revocation the client made itself stays as
    // it was (DESIGN.md, "Taken out with the MSP"). Their revision dates move
    // once it's saved: the caller moves them.
    let mut removed = Vec::new();
    for member in Membership::find_by_org(org_id, conn).await {
        if ours.contains(&member.uuid) && member.remove(Some(RemovalRecord::WithMsp(msp_id.clone())), conn).await? {
            MemberHealth::forget_unless_seen(&member.user_uuid, conn).await?;
            removed.push(member.user_uuid);
        }
    }
    // How people join stays as it was: a client that followed its MSP's
    // default keeps it as its own, rather than falling back to the server's.
    let (joining, _) = effective_joining(org_id, conn).await;
    if crate::db::models::OrgJoining::find(org_id, conn).await.is_none() {
        crate::db::models::OrgJoining::new(org_id.clone(), joining).save(conn).await?;
    }
    // The organization keeps its preset and the collection people who join
    // get, as a company's own. Not the install command: its token was the
    // MSP's, so the owners make a new one in the admin console.
    if OrgSetup::find_by_org(org_id, conn).await.is_none() {
        OrgSetup::new(org_id.clone(), client.preset.clone(), client.everyone_collection.clone(), false)?
            .insert(conn)
            .await?;
    }
    let client_pays = client.client_pays;
    client.delete(conn).await?;
    // Keykeeper: it has time from now to make its own arrangement, where
    // plans are enforced: the trial's days (PLAN_TRIAL_DAYS) if it never had
    // a trial, and PLAN_LEFT_MSP_DAYS if it had one (DESIGN.md, "The trial
    // clock").
    // One that paid directly already had a plan of its own, which stays as
    // it is (DESIGN.md, "Who pays for a client").
    if !client_pays {
        crate::db::models::after_leaving_msp(org_id, conn).await?;
    }
    // A staff change that ran at the same moment may have added one back.
    let ours: HashSet<MembershipId> =
        MspMembership::try_find_by_msp(&msp_id, conn).await?.into_iter().map(|m| m.membership_uuid).collect();
    for member in Membership::find_by_org(org_id, conn).await {
        if ours.contains(&member.uuid) {
            people.insert(member.user_uuid.clone());
            if member.remove_in_held_org(conn).await? {
                MemberHealth::forget_unless_seen(&member.user_uuid, conn).await?;
                removed.push(member.user_uuid);
            }
        }
    }
    // The MSP keeps a record that the client removed it.
    let org_name = Organization::find_by_uuid(org_id, conn).await.map(|o| o.name).unwrap_or_default();
    Audit::by(event, headers).org(org_id, &org_name).record(&msp_id, conn).await?;
    summary["msp"] = json!({ "id": msp_id, "name": msp_name });
    summary["peopleRemoved"] = json!(people.len());
    summary["installCommandRemoved"] = json!(true);
    Ok((summary, removed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::DbPool;

    /// Adding a client names one of its own people as its owner (DESIGN.md,
    /// "Every client names one of its own people as an owner").
    #[rocket::async_test]
    async fn a_client_names_one_of_its_own_people_as_its_owner() {
        let conn = DbPool::for_test().await;
        let msp = Msp::new("Northwind IT".to_owned());
        msp.insert(&conn).await.unwrap();
        let mut mia = User::new("mia@northwind.test", None);
        mia.create(&conn).await.unwrap();
        MspStaff::new(msp.uuid.clone(), mia.uuid.clone(), MspRole::Admin).insert(&conn).await.unwrap();
        let (invite, _) =
            MspInvite::new(msp.uuid.clone(), "tech@northwind.test", MspRole::Technician, None, "mia@northwind.test");
        invite.insert(&conn).await.unwrap();

        // Needed where plans are enforced, and optional elsewhere.
        assert!(client_owner_email(&msp.uuid, None, true, &conn).await.is_err());
        assert!(client_owner_email(&msp.uuid, Some("  "), true, &conn).await.is_err());
        assert_eq!(client_owner_email(&msp.uuid, None, false, &conn).await.unwrap(), None);
        // Trimmed, and in lower case, as upstream keeps addresses.
        assert_eq!(
            client_owner_email(&msp.uuid, Some(" Dana@Acme.test "), true, &conn).await.unwrap(),
            Some("dana@acme.test".to_owned())
        );
        // Never the MSP's staff or someone invited to it, whose place would be
        // the MSP's, and never something that isn't an address.
        for email in
            ["mia@northwind.test", "MIA@Northwind.test", "tech@northwind.test", "dana", "@acme.test", "dana@", "a@b@c"]
        {
            assert!(client_owner_email(&msp.uuid, Some(email), false, &conn).await.is_err(), "{email}");
        }
    }
}
