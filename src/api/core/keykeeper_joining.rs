// Keykeeper: how people join an organization (see the model in
// db/models/keykeeper_joining.rs): whether a member who accepts an invitation
// is confirmed automatically, and how long invitations last. An organization's
// owners and admins set its own; an MSP's admins set a default for its clients.
//
// Confirming needs the organization's key, which the server never holds, so
// "automatically" means an owner's or admin's unlocked web vault or extension
// does it in the background. They find who's waiting with GET
// /keykeeper/organizations/pending. See DESIGN.md, "Joining".

use chrono::Utc;
use rocket::{Route, serde::json::Json};
use serde_json::{Value, json};

use crate::{
    CONFIG,
    api::{EmptyResult, JsonResult, WS_USERS},
    auth::Headers,
    db::{
        DbConn,
        models::{
            EnrollmentDomains, INVITE_HOURS, JoinSeal, Joining, JoiningSeal, JoiningSealSource, JoiningSource,
            Membership, MembershipStatus, MembershipType, Msp, MspClient, MspEnrollmentJoin, MspId, MspJoining,
            MspMembership, OrgJoining, OrgPolicy, OrgSetup, Organization, OrganizationId, SealKind, SignUpInvitation,
            UnacceptedMembership, User, confirms_automatically, effective_joining, msp_default, valid_expiring_seal,
        },
    },
};

use super::keykeeper_msp::{Audit, require_admin, staff_member};

pub fn routes() -> Vec<Route> {
    routes![
        get_org_joining,
        set_org_joining,
        reset_org_joining,
        get_msp_joining,
        set_msp_joining,
        pending_for_caller,
        two_step_needed,
        waiting_to_join
    ]
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct JoiningData {
    auto_confirm: bool,
    invite_hours: i32,
    /// For an organization's own setting: the seal over it and the
    /// organization's email domains, from the app that saved it.
    seal: Option<String>,
    /// For an MSP's default: a seal per client that follows it.
    #[serde(default)]
    seals: std::collections::HashMap<OrganizationId, String>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SealData {
    seal: Option<String>,
}

impl JoiningData {
    fn checked(&self) -> Result<Joining, crate::error::Error> {
        if !INVITE_HOURS.contains(&self.invite_hours) {
            err!("Invitations last between 1 hour and 30 days")
        }
        Ok(Joining {
            auto_confirm: self.auto_confirm,
            invite_hours: self.invite_hours,
        })
    }
}

fn joining_json(joining: Joining) -> Value {
    json!({ "autoConfirm": joining.auto_confirm, "inviteHours": joining.invite_hours })
}

/// The caller's membership, if they're a confirmed owner or admin.
async fn owner_or_admin(org_id: &OrganizationId, headers: &Headers, conn: &DbConn) -> Option<Membership> {
    Membership::find_by_user_and_org(&headers.user.uuid, org_id, conn).await.filter(|m| {
        m.status == MembershipStatus::Confirmed as i32
            && (m.atype == MembershipType::Owner as i32 || m.atype == MembershipType::Admin as i32)
    })
}

/// Only an organization's owners and admins see or change how people join it.
async fn require_owner_or_admin(org_id: &OrganizationId, headers: &Headers, conn: &DbConn) -> EmptyResult {
    if owner_or_admin(org_id, headers, conn).await.is_none() {
        // The same answer whether the organization exists or not.
        err_code!("Organization not found", rocket::http::Status::NotFound.code)
    }
    Ok(())
}

async fn org_view(org_id: &OrganizationId, conn: &DbConn) -> Value {
    let (joining, source) = effective_joining(org_id, conn).await;
    let mut view = joining_json(joining);
    view["source"] = json!(match source {
        JoiningSource::Own => "own",
        JoiningSource::Msp => "msp",
        JoiningSource::Server => "server",
    });
    // What the seal covers with the setting, and the seal, so an app saving a
    // change can check what it's resealing.
    view["domains"] = json!(EnrollmentDomains::for_org(org_id, conn).await);
    view["seal"] = json!(JoiningSeal::find(org_id, conn).await);
    // For an MSP's client, the MSP and its default, whether the client
    // follows it or has its own: the admin console offers to go back to it.
    let msp = match MspClient::find_by_org(org_id, conn).await {
        Some(client) => Msp::find_by_uuid(&client.msp_uuid, conn).await,
        None => None,
    };
    if let Some(msp) = msp {
        view["mspName"] = json!(msp.name);
        view["default"] = joining_json(msp_default(&msp.uuid, conn).await);
    } else {
        view["default"] = joining_json(Joining::server_default());
    }
    view
}

/// For an MSP's client, its activity log; nothing for other organizations.
async fn record_for_msp(
    org_id: &OrganizationId,
    event: &'static str,
    detail: String,
    headers: &Headers,
    conn: &DbConn,
) -> EmptyResult {
    let Some(client) = MspClient::find_by_org(org_id, conn).await else {
        return Ok(());
    };
    let name = Organization::find_by_uuid(org_id, conn).await.map(|o| o.name).unwrap_or_default();
    Audit::by(event, headers).org(org_id, &name).detail(detail).record(&client.msp_uuid, conn).await
}

fn describe(joining: Joining) -> String {
    format!(
        "{}; invitations last {}",
        if joining.auto_confirm {
            "confirmed automatically"
        } else {
            "approved by an admin"
        },
        crate::mail::lifetime_words(i64::from(joining.invite_hours))
    )
}

#[get("/keykeeper/organizations/<org_id>/joining")]
async fn get_org_joining(org_id: OrganizationId, headers: Headers, conn: DbConn) -> JsonResult {
    require_owner_or_admin(&org_id, &headers, &conn).await?;
    Ok(Json(org_view(&org_id, &conn).await))
}

/// Sets the organization's own setting, which its MSP's default won't change.
#[put("/keykeeper/organizations/<org_id>/joining", data = "<data>")]
async fn set_org_joining(
    org_id: OrganizationId,
    data: Json<JoiningData>,
    headers: Headers,
    conn: DbConn,
) -> JsonResult {
    require_owner_or_admin(&org_id, &headers, &conn).await?;
    let data = data.into_inner();
    let seal = super::keykeeper_enrollment::checked_joining_seal(data.seal.as_ref(), Some(JoiningSealSource::Own))?;
    let joining = data.checked()?;
    OrgJoining::new(org_id.clone(), joining).save(&conn).await?;
    JoiningSeal::set(&org_id, seal, &conn).await?;
    record_for_msp(&org_id, "client_joining_set", describe(joining), &headers, &conn).await?;
    Ok(Json(org_view(&org_id, &conn).await))
}

/// Puts the organization back on its MSP's default, or the server's.
#[delete("/keykeeper/organizations/<org_id>/joining", data = "<data>")]
async fn reset_org_joining(
    org_id: OrganizationId,
    data: Option<Json<SealData>>,
    headers: Headers,
    conn: DbConn,
) -> JsonResult {
    require_owner_or_admin(&org_id, &headers, &conn).await?;
    let data = data.map(Json::into_inner).unwrap_or_default();
    let seal = super::keykeeper_enrollment::checked_joining_seal(data.seal.as_ref(), Some(JoiningSealSource::Default))?;
    OrgJoining::delete(&org_id, &conn).await?;
    JoiningSeal::set(&org_id, seal, &conn).await?;
    record_for_msp(&org_id, "client_joining_default", String::new(), &headers, &conn).await?;
    Ok(Json(org_view(&org_id, &conn).await))
}

/// The MSP's default, and which clients follow it. Any of its staff can see it.
#[get("/keykeeper/msp/<msp_id>/joining")]
async fn get_msp_joining(msp_id: MspId, headers: Headers, conn: DbConn) -> JsonResult {
    let caller = staff_member(&msp_id, &headers.user.uuid, &conn).await?;
    // A technician limited to some clients sees only those.
    let reach = caller.reach(&conn).await;
    let mut own = Vec::new();
    // The clients that follow the default, with what an MSP admin's app
    // reseals for each when the default changes.
    let mut following = Vec::new();
    for client in MspClient::find_by_msp(&msp_id, &conn).await {
        if reach.as_ref().is_some_and(|r| !r.contains(&client.org_uuid)) {
            continue;
        }
        if let Some(setting) = OrgJoining::find(&client.org_uuid, &conn).await {
            let name = Organization::find_by_uuid(&client.org_uuid, &conn).await.map(|o| o.name).unwrap_or_default();
            own.push(json!({
                "organizationId": client.org_uuid,
                "name": name,
                "autoConfirm": setting.auto_confirm,
                "inviteHours": setting.invite_hours,
            }));
        } else {
            following.push(json!({
                "organizationId": client.org_uuid,
                "domains": EnrollmentDomains::for_org(&client.org_uuid, &conn).await,
                "seal": JoiningSeal::find(&client.org_uuid, &conn).await,
            }));
        }
    }
    Ok(Json(json!({
        "default": joining_json(msp_default(&msp_id, &conn).await),
        "ownSettings": own,
        "following": following,
    })))
}

/// Sets the MSP's default. Clients with their own setting keep it.
#[put("/keykeeper/msp/<msp_id>/joining", data = "<data>")]
async fn set_msp_joining(msp_id: MspId, data: Json<JoiningData>, headers: Headers, conn: DbConn) -> JsonResult {
    require_admin(&msp_id, &headers.user.uuid, &conn).await?;
    let data = data.into_inner();
    let joining = data.checked()?;
    for seal in data.seals.values() {
        super::keykeeper_enrollment::checked_joining_seal(Some(seal), Some(JoiningSealSource::Default))?;
    }
    // Keykeeper: a client following the default where the caller has no place
    // of their own (it may have revoked them) keeps how people join it now,
    // as its own setting, with its seal (keykeeper_offboarding.rs).
    let before = msp_default(&msp_id, &conn).await;
    for client in MspClient::find_by_msp(&msp_id, &conn).await {
        if OrgJoining::find(&client.org_uuid, &conn).await.is_none()
            && !super::keykeeper_offboarding::has_client_place(&client.org_uuid, &headers.user.uuid, true, &conn).await
        {
            OrgJoining::new(client.org_uuid.clone(), before).save(&conn).await?;
        }
    }
    MspJoining::new(msp_id.clone(), joining).save(&conn).await?;
    // Every client that follows the default gets the seal the app made for
    // it, or none: then its joins need approval until an admin seals it.
    for client in MspClient::find_by_msp(&msp_id, &conn).await {
        if OrgJoining::find(&client.org_uuid, &conn).await.is_none() {
            JoiningSeal::set(&client.org_uuid, data.seals.get(&client.org_uuid).map(String::as_str), &conn).await?;
        }
    }
    Audit::by("joining_default_set", &headers).detail(describe(joining)).record(&msp_id, &conn).await?;
    get_msp_joining(msp_id, headers, conn).await
}

/// Whether an invitation's seal may vouch for the person invited. Not on a
/// server that sends no email: there, whoever signs up with an invited address
/// first could take it, since nothing proves they own it (upstream lets an
/// invited address register without a link), so an owner or admin approves
/// those joins, unless the server's operator says nobody else can reach it
/// (INVITE_JOINS_WITHOUT_EMAIL). See DESIGN.md, "Joining".
fn invitations_vouch() -> bool {
    CONFIG.mail_enabled() || CONFIG.invite_joins_without_email()
}

/// What an app needs to decide on its own whether to let someone waiting in,
/// without trusting the server: the organization's joining setting with its
/// seal, and whatever vouches for the person (an invitation's seal, an MSP
/// staff seal, or an install command join's proof with the command's
/// encrypted join secret). The server can't make any of these. See DESIGN.md,
/// "Joins a hacked server can't forge".
pub(super) async fn vouching(
    org_id: &OrganizationId,
    member: &Membership,
    email: &str,
    from_msp: bool,
    conn: &DbConn,
) -> Value {
    let proof = MspEnrollmentJoin::proof_for(&member.uuid, conn).await;
    let secret = match &proof {
        None => None,
        Some(_) => match MspClient::find_by_org(org_id, conn).await {
            Some(client) => client.enrollment_secret,
            None => OrgSetup::find_by_org(org_id, conn).await.and_then(|s| s.enrollment_secret),
        },
    };
    json!({
        "joining": sealed_joining(org_id, conn).await,
        "inviteSeal": if invitations_vouch() {
            JoinSeal::find(org_id, email, SealKind::Invite, conn).await
        } else {
            None
        },
        "staffSeal": if from_msp { JoinSeal::find(org_id, email, SealKind::Staff, conn).await } else { None },
        "joinProof": proof,
        "enrollmentSecret": secret,
    })
}

/// Adds the fields of `more` to `entry`.
pub(super) fn extend(entry: &mut Value, more: Value) {
    if let (Some(entry), Value::Object(more)) = (entry.as_object_mut(), more) {
        entry.extend(more);
    }
}

/// An organization's joining setting as it is now, its email domains, and
/// the seal over them, for an app to check.
async fn sealed_joining(org_id: &OrganizationId, conn: &DbConn) -> Value {
    let (joining, _) = effective_joining(org_id, conn).await;
    json!({
        "autoConfirm": joining.auto_confirm,
        "domains": EnrollmentDomains::for_org(org_id, conn).await,
        "seal": JoiningSeal::find(org_id, conn).await,
    })
}

/// Everyone waiting for an organization's key in organizations where the
/// caller can confirm them, with whether each organization confirms
/// automatically, and whether they first have to turn on two-step login
/// (confirming them fails until they do). Upstream's rules: owners confirm
/// anyone, admins only regular members.
///
/// And the joining setting with its seal of every organization where the
/// caller is an owner or admin (`joining`), whether or not anyone is waiting
/// there: their apps remember the newest seal of each, so the server can't
/// show them an older setting later (DESIGN.md, "Joins a hacked server can't
/// forge", version 3 joining seals).
#[get("/keykeeper/organizations/pending")]
pub(super) async fn pending_for_caller(headers: Headers, conn: DbConn) -> JsonResult {
    let mut pending = Vec::new();
    let mut organizations = Vec::new();
    for caller in Membership::find_confirmed_by_user(&headers.user.uuid, &conn).await {
        let is_owner = caller.atype == MembershipType::Owner as i32;
        if !is_owner && caller.atype != MembershipType::Admin as i32 {
            continue;
        }
        let mut sealed = sealed_joining(&caller.org_uuid, &conn).await;
        extend(&mut sealed, json!({ "organizationId": caller.org_uuid }));
        // Keykeeper: a family's invite link's sealed settings too, so its
        // owners' and admins' apps remember the newest (keykeeper_family_link.rs).
        if let Some(link) = super::keykeeper_family_link::sealed_settings(&caller.org_uuid, &conn).await {
            extend(&mut sealed, json!({ "familyLink": link }));
        }
        organizations.push(sealed);
        let (joining, _) = effective_joining(&caller.org_uuid, &conn).await;
        for member in Membership::find_by_org(&caller.org_uuid, &conn).await {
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
            let from_msp = MspMembership::find_by_membership(&member.uuid, &conn).await.is_some();
            let mut entry = json!({
                "organizationId": caller.org_uuid,
                "memberId": member.uuid,
                "userId": user.uuid,
                "email": user.email,
                "publicKey": public_key,
                // Keykeeper: the hybrid key confirming them wraps the
                // organization's key to (keykeeper_hybrid), or none.
                "keykeeperKemPublicKey": user.keykeeper_kem_public_key,
                "fromMsp": from_msp,
                "autoConfirm": confirms_automatically(joining.auto_confirm, &member, &conn).await
                    && !super::keykeeper_two_step::must_accept_first(&member, &conn).await?,
                "needsTwoStep": OrgPolicy::waits_for_two_step(&member, &conn).await?,
            });
            extend(&mut entry, vouching(&caller.org_uuid, &member, &user.email, from_msp, &conn).await);
            // Keykeeper: someone who joined a family with its invite link is
            // let in on the link's terms, never the organization's joining
            // setting (DESIGN.md, "A family's invite link").
            if let Some((link, automatic)) = super::keykeeper_family_link::link_join_entry(&member, &conn).await {
                let automatic = automatic && !super::keykeeper_two_step::must_accept_first(&member, &conn).await?;
                extend(&mut entry, json!({ "familyLink": link, "autoConfirm": automatic }));
            }
            pending.push(entry);
        }
    }
    Ok(Json(json!({ "data": pending, "joining": organizations })))
}

/// The caller's organizations that can't confirm them until they turn on
/// two-step login, so their apps can say so.
#[get("/keykeeper/organizations/two-step-needed")]
async fn two_step_needed(headers: Headers, conn: DbConn) -> JsonResult {
    let mut waiting = Vec::new();
    for member in Membership::find_accepted_and_confirmed_by_user(&headers.user.uuid, &conn).await {
        if member.status != MembershipStatus::Accepted as i32 || !OrgPolicy::waits_for_two_step(&member, &conn).await? {
            continue;
        }
        if let Some(org) = Organization::find_by_uuid(&member.org_uuid, &conn).await {
            waiting.push(json!({ "organizationId": org.uuid, "name": org.name }));
        }
    }
    Ok(Json(json!({ "data": waiting })))
}

/// Whether something an app can check vouches for someone, going by what the
/// server keeps for them (`vouching`): their organization's joining setting
/// has a seal, and they have an invitation's seal that hasn't ended or, where
/// the install command is limited to email domains, a join's proof. The
/// server can't check any of these; only the apps can.
fn something_vouches(vouching: &Value, has_hybrid_key: bool, now: i64) -> bool {
    let joining = &vouching["joining"];
    if !joining["seal"].is_string() {
        return false;
    }
    let invited = vouching["inviteSeal"].as_str().is_some_and(|seal| valid_expiring_seal(seal, now));
    let with_the_command = vouching["joinProof"].is_string()
        && vouching["enrollmentSecret"].is_string()
        && joining["domains"].as_array().is_some_and(|domains| !domains.is_empty())
        && has_hybrid_key;
    invited || with_the_command
}

/// Whether an owner's or admin's app lets `member` in on its own the next
/// time it looks (join-checks.ts in the apps), as far as the server can tell.
async fn let_in_on_its_own(member: &Membership, user: &User, conn: &DbConn) -> bool {
    if let Some((link, automatic)) = super::keykeeper_family_link::link_join_entry(member, conn).await {
        return automatic && link["joinProof"].is_string();
    }
    let (joining, _) = effective_joining(&member.org_uuid, conn).await;
    confirms_automatically(joining.auto_confirm, member, conn).await
        && something_vouches(
            &vouching(&member.org_uuid, member, &user.email, false, conn).await,
            user.keykeeper_kem_public_key.as_ref().is_some_and(|key| !key.is_empty()),
            Utc::now().timestamp(),
        )
}

/// The organizations the caller joined and isn't in yet, so their apps can
/// say why nothing of theirs shows: whether an owner's or admin's app lets
/// them in on its own (`automatic`), or someone has to; and whether only an
/// owner can (`ownersOnly`), as for anyone but a regular member. Only where
/// they accepted themselves, never a membership the server accepted for them
/// or their MSP gave them, and not where they first have to turn on two-step
/// login, which they're asked to do (two_step_needed). Nor where the plan has
/// ended: nobody gets in there until it's back.
///
/// With none of those, the one whose invitation they made their account from,
/// if they haven't accepted it yet (`invited`), for someone who closed the
/// tab first. Never another's: anyone can invite any address, and name the
/// organization as they like (SignUpInvitation). And only to a verified
/// address.
#[get("/keykeeper/organizations/waiting-to-join")]
async fn waiting_to_join(headers: Headers, conn: DbConn) -> JsonResult {
    let mut waiting = Vec::new();
    for member in Membership::find_accepted_and_confirmed_by_user(&headers.user.uuid, &conn).await {
        if member.status != MembershipStatus::Accepted as i32
            || UnacceptedMembership::is(&member.uuid, &conn).await?
            || MspMembership::find_by_membership(&member.uuid, &conn).await.is_some()
            || OrgPolicy::waits_for_two_step(&member, &conn).await?
            || super::keykeeper_plan_limits::refuse_if_ended(&member.org_uuid, &conn).await.is_err()
        {
            continue;
        }
        if let Some(org) = Organization::find_by_uuid(&member.org_uuid, &conn).await {
            waiting.push(json!({
                "organizationId": org.uuid,
                "name": org.name,
                "automatic": let_in_on_its_own(&member, &headers.user, &conn).await,
                "ownersOnly": member.atype != MembershipType::User as i32,
                "invited": false,
            }));
        }
    }
    if waiting.is_empty() && headers.user.verified_at.is_some() {
        for member in Membership::find_invited_by_user(&headers.user.uuid, &conn).await {
            if !SignUpInvitation::is(&member.uuid, &conn).await
                || super::keykeeper_plan_limits::refuse_if_ended(&member.org_uuid, &conn).await.is_err()
            {
                continue;
            }
            if let Some(org) = Organization::find_by_uuid(&member.org_uuid, &conn).await {
                waiting.push(json!({
                    "organizationId": org.uuid,
                    "name": org.name,
                    "automatic": false,
                    "ownersOnly": member.atype != MembershipType::User as i32,
                    "invited": true,
                }));
            }
        }
    }
    Ok(Json(json!({ "data": waiting })))
}

/// Tells the open apps of everyone who can let this person in, now that
/// they've joined, to look for who's waiting, instead of at their next look a
/// few minutes from now. And their own, to ask again what they wait for
/// (waiting_to_join), so none of them still says to open the invitation's
/// link. Who can let them in stays upstream's rule: owners let in
/// anyone, admins only regular members. A look is all it asks for: whether
/// they get in is still for those apps to check, and a notice that's lost
/// costs only the wait.
pub(super) async fn tell_who_lets_in(joined: &Membership, conn: &DbConn) {
    if joined.status != MembershipStatus::Accepted as i32 {
        return;
    }
    WS_USERS.tell_soon(&joined.user_uuid);
    let Ok(members) = Membership::find_confirmed_by_org(&joined.org_uuid, conn).await else {
        return;
    };
    for member in members {
        if member.atype == MembershipType::Owner as i32
            || (member.atype == MembershipType::Admin as i32 && joined.atype == MembershipType::User as i32)
        {
            WS_USERS.tell_soon(&member.user_uuid);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use rocket_ws::Message;
    use tokio::{sync::mpsc::Receiver, time::timeout};

    use super::*;
    use crate::{
        api::core::keykeeper_recovery::tests::signed_in,
        db::{
            DbPool,
            models::{FAMILY_PRESET, FamilyLink, FamilyLinkJoin, MembershipId, TwoFactor, TwoFactorType, UserId},
        },
    };

    const PROOF: &str = "v2.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const JOINING_SEAL: &str = "v3.own.1766000000.AAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    async fn person(name: &str, conn: &DbConn) -> User {
        let mut user = User::new(&format!("{name}-{}@example.test", crate::util::get_uuid()), None);
        user.name = name.to_owned();
        user.public_key = Some(format!("{name}-pub"));
        user.keykeeper_kem_public_key = Some(format!("{name}-kem"));
        user.create(conn).await.unwrap();
        user
    }

    async fn organization(name: &str, conn: &DbConn) -> Organization {
        let org = Organization::new(name.to_owned(), "billing@example.test", None, None);
        org.save(conn).await.unwrap();
        org
    }

    async fn place(
        user: &User,
        org: &Organization,
        atype: MembershipType,
        status: MembershipStatus,
        conn: &DbConn,
    ) -> MembershipId {
        let mut member = Membership::new(user.uuid.clone(), org.uuid.clone(), None);
        member.atype = atype as i32;
        member.status = status as i32;
        member.save(conn).await.unwrap();
        member.uuid
    }

    /// What `user`'s apps are told about organizations they wait to get into.
    async fn told(user: &User, pool: &DbPool) -> Value {
        let conn = pool.get().await.unwrap();
        let headers = signed_in(user, &format!("web-{}", user.uuid), &conn).await;
        waiting_to_join(headers, conn).await.unwrap().into_inner()["data"].clone()
    }

    crate::on_each_database!(waiting_is_said, 3, someone_who_joined_hears_what_theyre_waiting_for);
    async fn someone_who_joined_hears_what_theyre_waiting_for(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let org = organization("Harbor Print Co.", &conn).await;
        let (theo, ada, dan, noor) = (
            person("theo", &conn).await,
            person("ada", &conn).await,
            person("dan", &conn).await,
            person("noor", &conn).await,
        );
        let joined = place(&theo, &org, MembershipType::User, MembershipStatus::Accepted, &conn).await;
        place(&ada, &org, MembershipType::Admin, MembershipStatus::Accepted, &conn).await;
        place(&dan, &org, MembershipType::User, MembershipStatus::Invited, &conn).await;
        place(&noor, &org, MembershipType::Owner, MembershipStatus::Confirmed, &conn).await;

        // Nothing vouches for Theo, so someone has to let him in.
        let theos = |automatic: bool| {
            json!([{
                "organizationId": org.uuid,
                "name": "Harbor Print Co.",
                "automatic": automatic,
                "ownersOnly": false,
                "invited": false,
            }])
        };
        assert_eq!(told(&theo, &pool).await, theos(false));
        // Only an owner lets in an admin.
        assert_eq!(told(&ada, &pool).await[0]["ownersOnly"], json!(true));
        // Someone who hasn't accepted, and someone who's in, hear nothing.
        assert_eq!(told(&dan, &pool).await, json!([]));
        assert_eq!(told(&noor, &pool).await, json!([]));

        // With the install command, limited to the company's domains, and
        // its joining setting sealed, an app lets him in on its own.
        MspEnrollmentJoin::new(joined.clone(), org.uuid.clone(), Some(PROOF.to_owned())).insert(&conn).await.unwrap();
        let mut setup = OrgSetup::new(org.uuid.clone(), None, None, false).unwrap();
        setup.enrollment_secret = Some("2.secret".to_owned());
        setup.insert(&conn).await.unwrap();
        EnrollmentDomains::set(&org.uuid, &["example.test".to_owned()], &conn).await.unwrap();
        assert_eq!(told(&theo, &pool).await, theos(false), "nothing seals the setting yet");
        JoiningSeal::set(&org.uuid, Some(JOINING_SEAL), &conn).await.unwrap();
        assert_eq!(told(&theo, &pool).await, theos(true));
        // Not where the company approves each person.
        let by_hand = Joining {
            auto_confirm: false,
            invite_hours: 24,
        };
        OrgJoining::new(org.uuid.clone(), by_hand).save(&conn).await.unwrap();
        assert_eq!(told(&theo, &pool).await, theos(false));

        // A membership the server accepted for him isn't one he joined.
        UnacceptedMembership::mark(vec![joined.clone()], &conn).await.unwrap();
        assert_eq!(told(&theo, &pool).await, json!([]));
        UnacceptedMembership::accept(&joined, &conn).await.unwrap();
        assert_eq!(told(&theo, &pool).await, theos(false));

        // In, he hears nothing more.
        let mut member = Membership::find_by_uuid(&joined, &conn).await.unwrap();
        member.status = MembershipStatus::Confirmed as i32;
        member.save(&conn).await.unwrap();
        assert_eq!(told(&theo, &pool).await, json!([]));
    }

    /// Makes `user`'s account with `invitation`, as a sign-up does.
    async fn signs_up_with(mut user: User, invitation: &MembershipId, conn: &DbConn) -> User {
        let read = crate::db::models::Credentials::of(&user);
        user.password_iterations = 1_000;
        user.set_password("hash", Some("2.key".to_owned()), true, None, conn).await.unwrap();
        user.verified_at = Some(Utc::now().naive_utc());
        let neither = super::super::keykeeper_recovery::SignUp::Neither;
        super::super::keykeeper_recovery::sign_up(&mut user, Some(&read), neither, Some(invitation.clone()), conn)
            .await
            .unwrap();
        user
    }

    crate::on_each_database!(their_invitation_is_said, 3, only_the_invitation_they_signed_up_with_is_said);
    /// Theo made his account from Harbor's invitation and closed the tab, so
    /// it still waits. A stranger's invitation is never said, with a name
    /// that's anything they like.
    async fn only_the_invitation_they_signed_up_with_is_said(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let harbor = organization("Harbor Print Co.", &conn).await;
        let stranger = organization("Your account is locked, call 555-0100", &conn).await;
        let theo = person("theo", &conn).await;
        place(&theo, &stranger, MembershipType::User, MembershipStatus::Invited, &conn).await;
        let invited = place(&theo, &harbor, MembershipType::User, MembershipStatus::Invited, &conn).await;
        // Nobody signed up with either yet.
        assert_eq!(told(&theo, &pool).await, json!([]));

        let mut theo = signs_up_with(theo, &invited, &conn).await;
        let waits = json!([{
            "organizationId": harbor.uuid,
            "name": "Harbor Print Co.",
            "automatic": false,
            "ownersOnly": false,
            "invited": true,
        }]);
        assert_eq!(told(&theo, &pool).await, waits);
        // Someone else with an account of their own, invited there too.
        let ada = person("ada", &conn).await;
        place(&ada, &harbor, MembershipType::User, MembershipStatus::Invited, &conn).await;
        assert_eq!(told(&ada, &pool).await, json!([]));
        // Only once his address is verified.
        for verified in [None, Some(Utc::now().naive_utc())] {
            let read = crate::db::models::Credentials::of(&theo);
            theo.verified_at = verified;
            theo.save_from(&read, &conn).await.unwrap();
            assert_eq!(
                told(&theo, &pool).await,
                if verified.is_some() {
                    waits.clone()
                } else {
                    json!([])
                }
            );
        }

        // Joined, he hears what he waits for instead, never both.
        let mut member = Membership::find_by_uuid(&invited, &conn).await.unwrap();
        member.status = MembershipStatus::Accepted as i32;
        member.save(&conn).await.unwrap();
        let joined = told(&theo, &pool).await;
        assert_eq!((joined.as_array().unwrap().len(), &joined[0]["invited"]), (1, &json!(false)));
        // With one he joined, another's invitation waits its turn.
        let elsewhere = organization("Elsewhere", &conn).await;
        place(&theo, &elsewhere, MembershipType::User, MembershipStatus::Accepted, &conn).await;
        member.status = MembershipStatus::Invited as i32;
        member.save(&conn).await.unwrap();
        let joined = told(&theo, &pool).await;
        assert_eq!((joined.as_array().unwrap().len(), &joined[0]["name"]), (1, &json!("Elsewhere")));
        Membership::find_by_user_and_org(&theo.uuid, &elsewhere.uuid, &conn)
            .await
            .unwrap()
            .delete(&conn)
            .await
            .unwrap();
        assert_eq!(told(&theo, &pool).await, waits);

        // Withdrawn, it's gone; invited again, that's an invitation he didn't
        // make his account from.
        member.delete(&conn).await.unwrap();
        assert_eq!(told(&theo, &pool).await, json!([]));
        place(&theo, &harbor, MembershipType::User, MembershipStatus::Invited, &conn).await;
        assert_eq!(told(&theo, &pool).await, json!([]));
    }

    crate::on_each_database!(
        invitations_from_before,
        3,
        invitations_from_before_the_migration_say_nothing_and_still_work
    );
    /// A server upgraded with accounts and open invitations: nobody knows
    /// which of them an account was made from, so nothing is said of any. One
    /// that makes an account from here on is written down as usual.
    async fn invitations_from_before_the_migration_say_nothing_and_still_work(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let org = organization("Harbor Print Co.", &conn).await;
        let (theo, ada, noor) = (person("theo", &conn).await, person("ada", &conn).await, person("noor", &conn).await);
        let theos = place(&theo, &org, MembershipType::User, MembershipStatus::Invited, &conn).await;
        let theo = signs_up_with(theo, &theos, &conn).await;
        let adas = place(&ada, &org, MembershipType::User, MembershipStatus::Invited, &conn).await;
        let noors = place(&noor, &org, MembershipType::User, MembershipStatus::Accepted, &conn).await;

        conn.migrate_again_from("2026-12-25-041822").await;

        for (id, status) in [
            (&theos, MembershipStatus::Invited),
            (&adas, MembershipStatus::Invited),
            (&noors, MembershipStatus::Accepted),
        ] {
            assert_eq!(Membership::find_by_uuid(id, &conn).await.unwrap().status, status as i32);
            assert!(!SignUpInvitation::is(id, &conn).await);
        }
        assert_eq!(told(&theo, &pool).await, json!([]));
        assert_eq!(told(&noor, &pool).await[0]["invited"], json!(false));
        let ada = signs_up_with(ada, &adas, &conn).await;
        assert_eq!(told(&ada, &pool).await[0]["invited"], json!(true));
    }

    crate::on_each_database!(nothing_left_of_it, 3, nothing_is_left_of_it_once_the_account_or_organization_is_gone);
    async fn nothing_is_left_of_it_once_the_account_or_organization_is_gone(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let org = organization("Harbor Print Co.", &conn).await;
        let mut made = Vec::new();
        for name in ["theo", "ada"] {
            let user = person(name, &conn).await;
            let invited = place(&user, &org, MembershipType::User, MembershipStatus::Invited, &conn).await;
            made.push((signs_up_with(user, &invited, &conn).await, invited));
        }
        let [(theo, theos), (ada, adas)] = made.try_into().ok().unwrap();
        assert!(SignUpInvitation::is(&theos, &conn).await && SignUpInvitation::is(&adas, &conn).await);

        theo.delete(&conn).await.unwrap();
        assert!(!SignUpInvitation::is(&theos, &conn).await);
        assert!(SignUpInvitation::is(&adas, &conn).await, "another's went too");
        org.delete(&conn).await.unwrap();
        assert!(!SignUpInvitation::is(&adas, &conn).await);
        assert_eq!(told(&ada, &pool).await, json!([]));
    }

    crate::on_each_database!(two_step_is_said_elsewhere, 3, turning_on_two_step_login_first_is_said_instead);
    async fn turning_on_two_step_login_first_is_said_instead(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let org = organization("Harbor Print Co.", &conn).await;
        let theo = person("theo", &conn).await;
        place(&theo, &org, MembershipType::User, MembershipStatus::Accepted, &conn).await;
        let policy = crate::db::models::OrgPolicyType::TwoFactorAuthentication;
        OrgPolicy::new(org.uuid.clone(), policy, true, "{}".to_owned()).save(&conn).await.unwrap();
        assert_eq!(told(&theo, &pool).await, json!([]));
        TwoFactor::new(theo.uuid.clone(), TwoFactorType::Authenticator, "secret".to_owned()).save(&conn).await.unwrap();
        assert_eq!(told(&theo, &pool).await[0]["name"], "Harbor Print Co.");
    }

    /// A family's link lets people in on its own terms.
    #[rocket::async_test]
    async fn a_familys_link_says_whether_its_automatic() {
        let pool = DbPool::for_test_pool_of(3);
        let conn = pool.get().await.unwrap();
        let org = organization("Rivera family", &conn).await;
        OrgSetup::new(org.uuid.clone(), Some(FAMILY_PRESET.to_owned()), None, false)
            .unwrap()
            .insert(&conn)
            .await
            .unwrap();
        let (ana, ben) = (person("ana", &conn).await, person("ben", &conn).await);
        place(&ana, &org, MembershipType::Owner, MembershipStatus::Confirmed, &conn).await;
        let joined = place(&ben, &org, MembershipType::User, MembershipStatus::Accepted, &conn).await;
        let now = Utc::now().naive_utc();
        let mut link =
            FamilyLink::new(org.uuid.clone(), "token", "2.sealed".to_owned(), true, 7, ana.uuid.clone(), None, now);
        link.save(&conn).await.unwrap();
        let join = FamilyLinkJoin {
            membership_uuid: joined.clone(),
            org_uuid: org.uuid.clone(),
            proof: None,
            automatic: true,
            joined_at: now,
        };
        join.insert(&conn).await.unwrap();
        assert_eq!(told(&ben, &pool).await[0]["automatic"], json!(false), "no app can check the join yet");
        FamilyLinkJoin::add_proof(&joined, PROOF.to_owned(), &conn).await.unwrap();
        assert_eq!(told(&ben, &pool).await[0]["automatic"], json!(true));
        link.automatic = false;
        link.save(&conn).await.unwrap();
        assert_eq!(told(&ben, &pool).await[0]["automatic"], json!(false));
    }

    #[test]
    fn an_invitation_vouches_until_its_seal_ends() {
        let seal = |ends: i64| format!("v2.{ends}.AAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        let now = 1_766_000_000;
        let vouching = |setting: Value, invite: Value| {
            json!({
                "joining": {"autoConfirm": true, "domains": [], "seal": setting},
                "inviteSeal": invite,
                "joinProof": null,
                "enrollmentSecret": null,
            })
        };
        let sealed = || json!(JOINING_SEAL);
        assert!(something_vouches(&vouching(sealed(), json!(seal(now + 60))), true, now));
        assert!(!something_vouches(&vouching(sealed(), json!(seal(now - 60))), true, now), "it ended");
        assert!(!something_vouches(&vouching(sealed(), Value::Null), true, now), "no seal");
        assert!(!something_vouches(&vouching(Value::Null, json!(seal(now + 60))), true, now), "the setting has none");
    }

    /// How many notices reach an open app before a while goes by without one.
    async fn notices(app: &mut Receiver<Message>) -> usize {
        let mut heard = 0;
        while timeout(Duration::from_millis(2500), app.recv()).await.is_ok() {
            heard += 1;
        }
        heard
    }

    async fn accept(user: &User, org: &Organization, conn: &DbConn) {
        let member = Membership::find_by_user_and_org(&user.uuid, &org.uuid, conn).await.unwrap();
        super::super::accept_org_invite(user, member, None, false, conn).await.unwrap();
    }

    /// Someone accepting tells the open apps of those who can let them in to
    /// look, and nobody else's.
    #[rocket::async_test]
    async fn accepting_tells_those_who_can_let_them_in() {
        let conn = DbPool::for_test().await;
        let (org, other) = (organization("Harbor", &conn).await, organization("Elsewhere", &conn).await);
        let watching = async |name: &str, org: &Organization, atype, status| {
            let user = person(name, &conn).await;
            place(&user, org, atype, status, &conn).await;
            WS_USERS.open_for_test(&user.uuid)
        };
        let mut owner = watching("owner", &org, MembershipType::Owner, MembershipStatus::Confirmed).await;
        let mut admin = watching("admin", &org, MembershipType::Admin, MembershipStatus::Confirmed).await;
        let mut others = [
            watching("manager", &org, MembershipType::Manager, MembershipStatus::Confirmed).await,
            watching("member", &org, MembershipType::User, MembershipStatus::Confirmed).await,
            watching("not-in-yet", &org, MembershipType::Owner, MembershipStatus::Accepted).await,
            watching("elsewhere", &other, MembershipType::Owner, MembershipStatus::Confirmed).await,
        ];

        let theo = person("theo", &conn).await;
        let mut theos = WS_USERS.open_for_test(&theo.uuid);
        place(&theo, &org, MembershipType::User, MembershipStatus::Invited, &conn).await;
        accept(&theo, &org, &conn).await;
        assert_eq!((notices(&mut owner).await, notices(&mut admin).await), (1, 1));
        // And his own, in another tab, to say what he waits for now.
        assert_eq!(notices(&mut theos).await, 1);

        // Admins can't let in another admin, so only the owner looks.
        let ada = person("ada", &conn).await;
        place(&ada, &org, MembershipType::Admin, MembershipStatus::Invited, &conn).await;
        accept(&ada, &org, &conn).await;
        assert_eq!((notices(&mut owner).await, notices(&mut admin).await), (1, 0));
        for app in &mut others {
            assert_eq!(app.try_recv().ok(), None);
        }
    }

    /// Twenty people accepting together are one look, not twenty.
    #[rocket::async_test]
    async fn people_accepting_together_are_one_notice() {
        let conn = DbPool::for_test().await;
        let org = organization("Harbor", &conn).await;
        let owner = person("owner", &conn).await;
        place(&owner, &org, MembershipType::Owner, MembershipStatus::Confirmed, &conn).await;
        let mut app = WS_USERS.open_for_test(&owner.uuid);
        for n in 0..20 {
            let mut waiting = Membership::new(UserId::from(format!("joiner-{n}")), org.uuid.clone(), None);
            waiting.atype = MembershipType::User as i32;
            waiting.status = MembershipStatus::Accepted as i32;
            tell_who_lets_in(&waiting, &conn).await;
        }
        assert_eq!(notices(&mut app).await, 1);
        // And the next one afterwards is told again.
        let theo = person("theo", &conn).await;
        place(&theo, &org, MembershipType::User, MembershipStatus::Invited, &conn).await;
        accept(&theo, &org, &conn).await;
        assert_eq!(notices(&mut app).await, 1);
    }

    /// Joining without an invitation's link (here, a membership the server
    /// accepts at once on a server that sends no email) tells them too.
    #[rocket::async_test]
    async fn joining_at_once_tells_them_too() {
        let conn = DbPool::for_test().await;
        let org = organization("Harbor", &conn).await;
        let (owner, theo) = (person("owner", &conn).await, person("theo", &conn).await);
        place(&owner, &org, MembershipType::Owner, MembershipStatus::Confirmed, &conn).await;
        let mut app = WS_USERS.open_for_test(&owner.uuid);
        let joined = place(&theo, &org, MembershipType::User, MembershipStatus::Accepted, &conn).await;
        super::super::keykeeper_two_step::accepted_without_them(vec![joined], &conn).await.unwrap();
        assert_eq!(notices(&mut app).await, 1);
    }
}
