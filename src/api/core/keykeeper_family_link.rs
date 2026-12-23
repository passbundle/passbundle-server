// Keykeeper: a family's invite link (DESIGN.md, "A family's invite link", in
// the meta repo). Someone with the link opens the web vault's join page, signs
// in or makes an account with any email address, and joins as a member
// waiting for the family's key, counted against the family's people limit
// under the same lock as every other way in. An owner or admin then confirms
// them with one tap, or, where the owner chose automatic, an owner's or
// admin's unlocked web vault or extension lets them in with the install
// command's background work, after checking what the server can't forge.
//
// The server keeps only the SHA-256 of the link's token and never sees its
// join secret. Joining gives it nothing that decrypts anything: the family's
// key reaches a new member only through upstream's confirm.
//
// Only for families: an organization that isn't an MSP's client and was made
// as a family ("New organization" remembers it, `FAMILY_PRESET`), on any
// server, or whose plan is Families, on a server that enforces plans. Where
// plans aren't enforced, joining with the link has no people limit; where
// they are, it counts against the plan's, as every other way in does. Only
// its owners and admins see or change the link; anyone else, and any other
// organization, gets "not found", since the web vault signs out on 403.
//
// Also the suggestion to add a legacy contact that the owners of a family on
// the Families plan get.

use chrono::{NaiveDateTime, Utc};
use rocket::{Route, serde::json::Json};
use serde_json::{Value, json};

use crate::{
    CONFIG,
    api::{ApiResult, EmptyResult, JsonResult},
    auth::{ClientIp, Headers},
    db::{
        DbConn,
        models::{
            BeforeSending, Collection, CollectionId, Credentials, EmergencyAccess, FAMILY_LINK_DAYS, FamilyLimit,
            FamilyLink, FamilyLinkJoin, LegacyContactSuggestion, Membership, MembershipStatus, MembershipType,
            MspClient, NoticeClaim, OrgPolicy, OrgSetup, Organization, OrganizationId, PlanOwner, RemovedMember, User,
            UserId, plan_at, valid_family_link_token, valid_sealed_settings,
        },
    },
    mail,
};

pub fn routes() -> Vec<Route> {
    routes![
        get_link,
        make_link,
        set_approval,
        turn_off,
        link_info,
        join,
        legacy_contact_suggestion,
        dismiss_legacy_contact_suggestion
    ]
}

/// The one answer for every link that doesn't work, whatever the reason.
const LINK_DOESNT_WORK: &str = "This invite link doesn't work. Ask whoever sent it for a new one.";

fn not_found() -> crate::error::Error {
    crate::error::Error::new_msg("Organization not found").with_code(rocket::http::Status::NotFound.code)
}

fn doesnt_work() -> crate::error::Error {
    crate::error::Error::new_msg(LINK_DOESNT_WORK).with_code(rocket::http::Status::NotFound.code)
}

/// An organization that has the family invite link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Family {
    /// How many people joining with the link counts against: the plan's
    /// people limit, where plans are enforced (six on Families). None for no
    /// limit: on a server that doesn't enforce plans, and on a plan with none,
    /// such as the Business trial an organization not made as a family
    /// starts with (one made as a family starts on Families).
    limit: Option<i64>,
    /// Whether its plan is Families, on a server that enforces plans.
    on_families_plan: bool,
}

/// Whether the organization has the family invite link, and its people limit:
/// one made as a family (`OrgSetup::made_as_family`), on any server, or one
/// whose plan is Families, where plans are enforced (`enforced`). None for
/// every other organization: an MSP's client, a business, and one made the
/// upstream way or before the server remembered the choice that isn't on
/// Families.
async fn family_of(enforced: bool, org: &OrganizationId, conn: &DbConn) -> ApiResult<Option<Family>> {
    if MspClient::find_by_org(org, conn).await.is_some() {
        return Ok(None);
    }
    let made_as_family = OrgSetup::made_as_family(org, conn).await;
    if !enforced {
        return Ok(made_as_family.then_some(Family {
            limit: None,
            on_families_plan: false,
        }));
    }
    let plan = plan_at(&PlanOwner::Organization(org.clone()), None, Utc::now().naive_utc(), conn).await?;
    let on_families_plan = plan.is_family();
    if on_families_plan || made_as_family {
        Ok(Some(Family {
            limit: plan.people_limit(),
            on_families_plan,
        }))
    } else {
        Ok(None)
    }
}

/// Whether this person is a confirmed owner or admin of the organization.
async fn owner_or_admin(org: &OrganizationId, user: &UserId, conn: &DbConn) -> Option<Membership> {
    Membership::find_confirmed_by_user_and_org(user, org, conn)
        .await
        .filter(|m| m.atype == MembershipType::Owner as i32 || m.atype == MembershipType::Admin as i32)
}

/// The caller, if they may see and change this organization's link: one of
/// the owners or admins of a family. Everyone else, and every organization
/// that isn't a family, gets "not found", never 403.
async fn manager(org: &OrganizationId, user: &UserId, enforced: bool, conn: &DbConn) -> ApiResult<Membership> {
    let Some(member) = owner_or_admin(org, user, conn).await else {
        return Err(not_found());
    };
    if family_of(enforced, org, conn).await?.is_none() {
        return Err(not_found());
    }
    Ok(member)
}

/// The family's live link that `token` is, made by someone who's still one of
/// its owners or admins, in an organization that's still a family; or the one
/// answer, the same for a wrong, replaced, ended, or turned-off link, one whose
/// maker left, and one that isn't a family's. The token is compared in
/// constant time (FamilyLink::live_for_token), and whether the organization is
/// a family is looked up whatever the token, so the work doesn't depend on
/// it either.
async fn usable_link(
    org: &OrganizationId,
    token: &str,
    enforced: bool,
    now: NaiveDateTime,
    conn: &DbConn,
) -> ApiResult<(FamilyLink, Option<i64>)> {
    let family = family_of(enforced, org, conn).await?;
    let link = FamilyLink::live_for_token(org, token, now, conn).await;
    let maker_manages = match link.as_ref().and_then(|l| l.made_by.as_ref()) {
        Some(maker) => owner_or_admin(org, maker, conn).await.is_some(),
        None => false,
    };
    match (link, family) {
        (Some(link), Some(family)) if maker_manages => Ok((link, family.limit)),
        _ => Err(doesnt_work()),
    }
}

/// The link's card on the family's Joining and security page: whether it's
/// on, its approval and end, its sealed settings (for the browser to show the
/// link again), and who joined with it.
async fn link_view(org: &OrganizationId, conn: &DbConn) -> Value {
    let now = Utc::now().naive_utc();
    let link = FamilyLink::find(org, conn).await;
    let made_by = match link.as_ref().and_then(|l| l.made_by.as_ref()) {
        Some(maker) => User::find_by_uuid(maker, conn).await.map(|u| u.email),
        None => None,
    };
    let mut joins = Vec::new();
    for join in FamilyLinkJoin::for_org(org, conn).await {
        let Some(member) = Membership::find_by_uuid_and_org(&join.membership_uuid, org, conn).await else {
            continue;
        };
        let Some(user) = User::find_by_uuid(&member.user_uuid, conn).await else {
            continue;
        };
        joins.push(json!({
            "memberId": member.uuid,
            "email": user.email,
            "name": user.name,
            "joinedAt": crate::util::format_date(&join.joined_at),
            "automatic": join.automatic,
            "status": member.status,
        }));
    }
    json!({
        "on": link.as_ref().is_some_and(|l| l.token_hash.is_some()),
        "live": link.as_ref().is_some_and(|l| l.is_live(now)),
        "automatic": link.as_ref().is_some_and(|l| l.automatic),
        "expiresAt": link.as_ref().and_then(|l| l.expires_at.as_ref()).map(crate::util::format_date),
        "madeAt": link.as_ref().map(|l| crate::util::format_date(&l.made_at)),
        "madeBy": made_by,
        "collectionId": link.as_ref().and_then(|l| l.collection_uuid.clone()),
        "sealed": link.as_ref().map(|l| l.sealed.clone()),
        "joins": joins,
    })
}

/// Settings sealed by the browser, checked to look encrypted.
fn checked_sealed(sealed: &str) -> EmptyResult {
    if !valid_sealed_settings(sealed) {
        err!("The link's settings must be encrypted with the family's key")
    }
    Ok(())
}

/// The family's link, for its owners and admins. An owner or admin of an
/// organization that isn't a family is told so with null, not "not found":
/// the Members page asks on every organization it opens, and a 404 there is
/// an error in the browser's console. Anyone else still gets "not found".
#[get("/keykeeper/organizations/<org_id>/family-link")]
async fn get_link(org_id: OrganizationId, headers: Headers, conn: DbConn) -> JsonResult {
    if owner_or_admin(&org_id, &headers.user.uuid, &conn).await.is_none() {
        return Err(not_found());
    }
    if family_of(CONFIG.plans_enforced(), &org_id, &conn).await?.is_none() {
        return Ok(Json(Value::Null));
    }
    Ok(Json(link_view(&org_id, &conn).await))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MakeData {
    /// The new link's token, made by the browser: 32 random bytes. Kept only
    /// as its hash.
    token: String,
    /// The link's settings, encrypted with the family's key.
    sealed: String,
    automatic: bool,
    /// How long it works: 1, 7, or 30 days.
    days: i64,
    /// The shared folder people who join get, Can edit.
    collection_id: Option<CollectionId>,
}

/// Makes the family's link, or replaces it: the old one stops working at once.
#[put("/keykeeper/organizations/<org_id>/family-link", data = "<data>")]
async fn make_link(org_id: OrganizationId, data: Json<MakeData>, headers: Headers, conn: DbConn) -> JsonResult {
    manager(&org_id, &headers.user.uuid, CONFIG.plans_enforced(), &conn).await?;
    let data = data.into_inner();
    if !valid_family_link_token(&data.token) {
        err!("That invite link's token isn't one")
    }
    checked_sealed(&data.sealed)?;
    if !FAMILY_LINK_DAYS.contains(&data.days) {
        err!("An invite link works for 1, 7, or 30 days")
    }
    if let Some(collection) = &data.collection_id
        && Collection::find_by_uuid_and_org(collection, &org_id, &conn).await.is_none()
    {
        err!("That shared folder isn't this family's")
    }
    FamilyLink::new(
        org_id.clone(),
        &data.token,
        data.sealed,
        data.automatic,
        data.days,
        headers.user.uuid.clone(),
        data.collection_id,
        Utc::now().naive_utc(),
    )
    .save(&conn)
    .await?;
    Ok(Json(link_view(&org_id, &conn).await))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ApprovalData {
    automatic: bool,
    /// The link's settings with the new approval, encrypted with the family's key.
    sealed: String,
}

/// One tap or automatic, for the link that's on. The link and when it ends
/// stay as they are.
#[put("/keykeeper/organizations/<org_id>/family-link/approval", data = "<data>")]
async fn set_approval(org_id: OrganizationId, data: Json<ApprovalData>, headers: Headers, conn: DbConn) -> JsonResult {
    manager(&org_id, &headers.user.uuid, CONFIG.plans_enforced(), &conn).await?;
    let data = data.into_inner();
    checked_sealed(&data.sealed)?;
    let Some(mut link) = FamilyLink::find(&org_id, &conn).await.filter(|l| l.token_hash.is_some()) else {
        err!("Make an invite link first")
    };
    link.automatic = data.automatic;
    link.sealed = data.sealed;
    link.save(&conn).await?;
    Ok(Json(link_view(&org_id, &conn).await))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OffData {
    /// Settings that say the link is off, encrypted with the family's key.
    sealed: String,
}

/// Turns the link off: no token works until someone makes a new link.
#[delete("/keykeeper/organizations/<org_id>/family-link", data = "<data>")]
async fn turn_off(org_id: OrganizationId, data: Json<OffData>, headers: Headers, conn: DbConn) -> JsonResult {
    let caller = manager(&org_id, &headers.user.uuid, CONFIG.plans_enforced(), &conn).await?;
    let data = data.into_inner();
    checked_sealed(&data.sealed)?;
    let mut link = match FamilyLink::find(&org_id, &conn).await {
        Some(link) => link,
        // Never made: kept off, so the apps learn the newest settings.
        None => FamilyLink {
            org_uuid: org_id.clone(),
            token_hash: None,
            sealed: String::new(),
            automatic: false,
            expires_at: None,
            made_by: Some(caller.user_uuid.clone()),
            made_at: Utc::now().naive_utc(),
            collection_uuid: None,
        },
    };
    link.turn_off(data.sealed);
    link.save(&conn).await?;
    Ok(Json(link_view(&org_id, &conn).await))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LinkData {
    organization_id: OrganizationId,
    /// The link's token. In the request's body, never its address, so it
    /// isn't in any log.
    token: String,
}

/// What the join page shows before anyone signs in: the family's name and who
/// made the link, and nothing else. Every link that doesn't work gets the
/// same answer. Limited as the server's other questions asked without
/// signing in are.
#[post("/keykeeper/family-link/info", data = "<data>")]
async fn link_info(data: Json<LinkData>, ip: ClientIp, conn: DbConn) -> JsonResult {
    crate::ratelimit::check_limit_unauthenticated(&ip.ip)?;
    let data = data.into_inner();
    let now = Utc::now().naive_utc();
    let (link, _) = usable_link(&data.organization_id, &data.token, CONFIG.plans_enforced(), now, &conn).await?;
    let Some(org) = Organization::find_by_uuid(&data.organization_id, &conn).await else {
        return Err(doesnt_work());
    };
    let invited_by = match &link.made_by {
        Some(maker) => User::find_by_uuid(maker, &conn).await.map(|u| {
            if u.name.trim().is_empty() {
                u.email
            } else {
                u.name
            }
        }),
        None => None,
    };
    Ok(Json(json!({ "organizationName": org.name, "invitedBy": invited_by })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct JoinData {
    organization_id: OrganizationId,
    token: String,
    /// That the joining browser knew the link's join secret, bound to the
    /// person's hybrid public key (the install command's join proof, version
    /// 2).
    proof: Option<String>,
}

/// Joins the family a link is for, as a member waiting for its key. Limited
/// by address as the join page's question is.
#[post("/keykeeper/family-link/join", data = "<data>")]
async fn join(data: Json<JoinData>, headers: Headers, conn: DbConn) -> JsonResult {
    crate::ratelimit::check_limit_unauthenticated(&headers.ip.ip)?;
    let data = data.into_inner();
    let proof = super::keykeeper_enrollment::checked_join_proof(data.proof.as_ref())?.map(str::to_owned);
    let now = Utc::now().naive_utc();
    let (link, _) = usable_link(&data.organization_id, &data.token, CONFIG.plans_enforced(), now, &conn).await?;
    let Some(org) = Organization::find_by_uuid(&data.organization_id, &conn).await else {
        return Err(doesnt_work());
    };
    let limit = FamilyLimit::plan(CONFIG.plans_enforced());
    let automatic = joins_automatically(&link, &headers.user, &conn).await;
    let status = join_family(&headers.user, &org, &link, limit, proof, now, &conn).await?;
    if let Joined::New(join) = &status {
        tell_owners(&headers.user, &org, join, &conn).await?;
    }
    let member = Membership::find_by_user_and_org(&headers.user.uuid, &org.uuid, &conn).await;
    Ok(Json(json!({
        "organizationId": org.uuid,
        "organizationName": org.name,
        "status": member.map(|m| m.status),
        "automatic": automatic,
    })))
}

/// Whether a join with `link` now lets the person in without a tap: the link
/// is automatic, and the family hasn't removed them (or they left) since
/// anyone invited them again. Someone it removed who comes back with a link
/// they kept waits for an owner or admin, as with a kept install command
/// (DESIGN.md, "Offboarding").
async fn joins_automatically(link: &FamilyLink, user: &User, conn: &DbConn) -> bool {
    link.automatic && !RemovedMember::exists_for(&link.org_uuid, user, conn).await
}

/// For someone the family has already: Ok if they're in (waiting or
/// confirmed), and a refusal if it turned them off or invited them by email.
fn already_there(member: &Membership, org: &Organization) -> EmptyResult {
    if member.status >= MembershipStatus::Accepted as i32 {
        return Ok(());
    }
    if member.status < MembershipStatus::Invited as i32 {
        err!(format!("Your access to {} was turned off. Ask its owners.", org.name))
    }
    // An emailed invitation stays the inviter's: accepting it is how in.
    err!(format!("You have an emailed invitation to {}. Accept it from the email instead.", org.name))
}

/// A family's invite link, as the sign-up form carries it: the family's
/// organization and the link's token, in the request's body as everywhere.
/// On a server that isn't taking new accounts, it opens sign-up for that
/// family only (DESIGN.md, "A family's invite link", "Signing up with the
/// link").
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignUpLink {
    organization_id: OrganizationId,
    token: String,
}

/// The family a link at sign-up is for, checked before anything is written.
pub struct SignUpFamily {
    link: FamilyLink,
    org: Organization,
    /// Whether plans are enforced, as the look found it: the sign-up's
    /// count reads the plan with the same.
    enforced: bool,
}

/// The family `link` is for, before an account is made with it: a link that
/// doesn't work gets the link's one answer, and a family whose plan has
/// ended, or that's full, its sentence. A look without the lock, so nobody
/// is asked for a password only to be refused: the sign-up's own count
/// (`sign_up`) is what holds.
pub async fn sign_up_family(link: &SignUpLink, conn: &DbConn) -> ApiResult<SignUpFamily> {
    sign_up_family_on(CONFIG.plans_enforced(), link, Utc::now().naive_utc(), conn).await
}

async fn sign_up_family_on(
    enforced: bool,
    link: &SignUpLink,
    now: NaiveDateTime,
    conn: &DbConn,
) -> ApiResult<SignUpFamily> {
    let (found, limit) = usable_link(&link.organization_id, &link.token, enforced, now, conn).await?;
    let Some(org) = Organization::find_by_uuid(&link.organization_id, conn).await else {
        return Err(doesnt_work());
    };
    super::keykeeper_plan_limits::refuse_if_ended(&org.uuid, conn).await?;
    if let Some(limit) = limit {
        let has = Membership::people_counted(&org.uuid, conn).await?;
        if has.saturating_add(1) > limit {
            err!(super::keykeeper_plan_limits::family_full(limit, has))
        }
    }
    Ok(SignUpFamily {
        link: found,
        org,
        enforced,
    })
}

/// Saves the account `user` that a sign-up with a family's link makes, with
/// its place in the family: a member waiting for the family's key, as a join
/// with the link makes, with the join's record and Can edit in the link's
/// shared folder, in one transaction that counts the family's people against
/// its plan, read under its lock (`Membership::sign_up_within`). Nothing is
/// saved if the family filled meanwhile, its plan ended, or the address is
/// already in it, invited to it by email, or turned off there. The join has
/// no proof yet: the account had no id to bind one to, so the joining
/// browser sends it with its next join (`join_family`), and until then it
/// waits for a tap. The owners are told as with a join with the link; any
/// not told yet (an email that couldn't go, or the server stopped) are told
/// at that next join.
pub async fn sign_up(
    user: &User,
    read: &Credentials,
    family: SignUpFamily,
    writes: super::keykeeper_recovery::SignUpWrites,
    conn: &DbConn,
) -> EmptyResult {
    let SignUpFamily {
        link,
        org,
        enforced,
    } = family;
    if let Some(member) = Membership::find_by_user_and_org(&user.uuid, &org.uuid, conn).await {
        already_there(&member, &org)?;
        err!(format!("That address is already in {}. Sign in instead.", org.name))
    }
    let mut member = Membership::new(user.uuid.clone(), org.uuid.clone(), None);
    member.atype = MembershipType::User as i32;
    member.access_all = false;
    member.status = MembershipStatus::Accepted as i32;
    // As upstream's acceptance checks, before anything is written.
    OrgPolicy::check_user_allowed(&member, "join", conn).await?;
    let join = FamilyLinkJoin {
        membership_uuid: member.uuid.clone(),
        org_uuid: org.uuid.clone(),
        proof: None,
        automatic: joins_automatically(&link, user, conn).await,
        joined_at: Utc::now().naive_utc(),
        // Checked again with the write: only while it's the family's.
        collection_uuid: link.collection_uuid.clone(),
        completed_at: None,
    };
    let limit = FamilyLimit::plan(enforced);
    let (within, accepted) =
        member.sign_up_within(user, read, &join, limit, move |user, conn| writes.write(user, conn), conn).await?;
    super::keykeeper_plan_limits::within(within)?;
    // As upstream's sign-up after taking an invitation (accounts.rs).
    super::keykeeper_two_step::accepted_without_them(accepted, conn).await?;
    if let Err(e) = tell_owners(user, &org, &join, conn).await {
        error!("Error telling a family's owners about a sign-up with its link: {e:#?}");
    }
    Ok(())
}

/// What a join did.
#[derive(Debug)]
enum Joined {
    /// A member, waiting for the family's key, whose join isn't done yet:
    /// some of the family's owners haven't been told. The join's record.
    New(FamilyLinkJoin),
    /// Already in, waiting or confirmed, with the join done (or never one
    /// with the link): nothing changed.
    Already,
}

/// Joins `user` to the family `link` is for: with upstream's acceptance's
/// checks, before anything is written, as a regular member waiting for the
/// family's key, counted against its plan's people limit (read with the
/// count, `FamilyLimit::plan`, so a plan paid for as Families meanwhile is
/// the one counted against) in the same locked transaction as every other
/// way in, with the join's record (its proof, and whether approval is
/// automatic for them) and Can edit in the link's shared folder, so the
/// folder is given once, with the place, and never again. One account
/// joining several times at once gets one place: every join after the first
/// is told it's in already. A join that stopped partway (the server stopped,
/// or a step failed) is picked up where it stopped when its person tries
/// again, which its record says is theirs: telling the owners
/// (`tell_owners`). A join that's done changes nothing when they try again,
/// even once the family has a new link or other folders (decided by the
/// owner, December 21, 2026), except that the proof of a join made at
/// sign-up, which had none, is the first one their browser sends.
async fn join_family(
    user: &User,
    org: &Organization,
    link: &FamilyLink,
    limit: FamilyLimit,
    proof: Option<String>,
    now: NaiveDateTime,
    conn: &DbConn,
) -> ApiResult<Joined> {
    let record = if let Some(member) = Membership::find_by_user_and_org(&user.uuid, &org.uuid, conn).await {
        already_there(&member, org)?;
        // Someone who signed up with the link joined before their account
        // had an id to bind a proof to: their browser's next join brings it.
        if let Some(proof) = proof {
            FamilyLinkJoin::add_proof(&member.uuid, proof, conn).await?;
        }
        match FamilyLinkJoin::find(&member.uuid, conn).await {
            Some(record) if record.completed_at.is_none() => record,
            _ => return Ok(Joined::Already),
        }
    } else {
        // Nobody joins an organization whose plan has ended (and the
        // count says so again, under the lock).
        super::keykeeper_plan_limits::refuse_if_ended(&org.uuid, conn).await?;
        let mut member = Membership::new(user.uuid.clone(), org.uuid.clone(), None);
        member.atype = MembershipType::User as i32;
        member.access_all = false;
        member.status = MembershipStatus::Accepted as i32;
        // Upstream's acceptance's checks (single organization among them),
        // before anything is written. Joining may bring them under two-step
        // login for admins, as accepting does.
        OrgPolicy::check_user_allowed(&member, "join", conn).await?;
        let watch = super::keykeeper_two_step::Watch::user(&user.uuid, conn).await?;
        // The link's shared folder, while it's the family's (checked
        // again with the write).
        let folder = match &link.collection_uuid {
            Some(folder) if Collection::find_by_uuid_and_org(folder, &org.uuid, conn).await.is_some() => {
                Some(folder.clone())
            }
            _ => None,
        };
        let record = FamilyLinkJoin {
            membership_uuid: member.uuid.clone(),
            org_uuid: org.uuid.clone(),
            proof,
            automatic: joins_automatically(link, user, conn).await,
            joined_at: now,
            collection_uuid: folder,
            completed_at: None,
        };
        // Accepted, waiting for the family's key, with the join's record
        // and the folder, in the one write that takes the place, under the
        // lock, or refused with the plan's sentence.
        let (written, joiner) = (record.clone(), user.uuid.clone());
        match member.save_within_with(limit, conn, move |c| written.insert_in(&joiner, c)).await {
            Ok(within) => super::keykeeper_plan_limits::within(within)?,
            // One account has one membership (the database holds that):
            // another join of theirs at the same moment got in first, so
            // this one is in already.
            Err(e) => {
                return match Membership::find_by_user_and_org(&user.uuid, &org.uuid, conn).await {
                    Some(_) => Ok(Joined::Already),
                    None => Err(e),
                };
            }
        }
        watch.settle(conn).await?;
        record
    };
    Ok(Joined::New(record))
}

/// Emails the family's owners that someone joined with the link, or waits
/// for them to approve (not the person who joined), where the server sends
/// email: each owner once. Two tries of one join at the same moment don't
/// both email an owner (`FamilyLinkJoin::claim_notice`), and when the person
/// tries again, only an owner whose email didn't go hears again. Just before
/// each email goes it's looked at again, as a plan's reminder is
/// (`tell_one`): still this try's, to someone still one of the family's
/// owners, at their address then, with the same Message-ID each time it
/// goes to them. Once every owner is told, the join is done.
async fn tell_owners(user: &User, org: &Organization, join: &FamilyLinkJoin, conn: &DbConn) -> EmptyResult {
    let mail = CONFIG.mail_enabled();
    if mail {
        let owners = owners_to_tell(user, org, conn).await;
        for claim in claim_notices(join, &owners, Utc::now().naive_utc(), conn).await? {
            let delivery = claim.delivery_id();
            tell_one(&claim, conn, async move |address| {
                mail::send_member_joined_with_id(
                    &address,
                    &user.email,
                    &org.name,
                    &org.uuid,
                    mail::JoinedWith::InviteLink,
                    !join.automatic,
                    Some(&delivery),
                )
                .await
            })
            .await?;
        }
    }
    finish_if_told(join, mail, conn).await
}

/// The family's owners to tell about `user`'s join: its confirmed owners,
/// not the person who joined.
async fn owners_to_tell(user: &User, org: &Organization, conn: &DbConn) -> Vec<UserId> {
    Membership::find_by_org_and_type(&org.uuid, MembershipType::Owner, conn)
        .await
        .into_iter()
        .filter(|owner| owner.status == MembershipStatus::Confirmed as i32 && owner.user_uuid != user.uuid)
        .map(|owner| owner.user_uuid)
        .collect()
}

/// The emails to `owners` this try takes, at `now`, to send about the join:
/// each owner's not sent yet, and not being sent by another try just now.
async fn claim_notices(
    join: &FamilyLinkJoin,
    owners: &[UserId],
    now: NaiveDateTime,
    conn: &DbConn,
) -> ApiResult<Vec<NoticeClaim>> {
    let mut claimed = Vec::new();
    for owner in owners {
        if let Some(claim) = FamilyLinkJoin::claim_notice(&join.membership_uuid, owner, now, conn).await? {
            claimed.push(claim);
        }
    }
    Ok(claimed)
}

/// One owner's email about the join, as this try took it: looked at again
/// just before it goes (`NoticeClaim::check`), then sent with `send` to
/// their address now and noted, or let go so the person's next try takes it
/// again. Nothing is sent once another try took it over (this one stalled),
/// or to someone no longer one of the family's owners.
async fn tell_one<F, Sending>(claim: &NoticeClaim, conn: &DbConn, send: F) -> EmptyResult
where
    F: FnOnce(String) -> Sending,
    Sending: Future<Output = EmptyResult>,
{
    match claim.check(conn).await? {
        BeforeSending::Send(address) => {
            let delivered = send(address).await;
            if let Err(e) = &delivered {
                error!("Error sending the invite link's join email: {e:#?}");
            }
            noticed(claim, delivered.is_ok(), conn).await
        }
        BeforeSending::LetGo => claim.release(conn).await,
        BeforeSending::NotOurs => Ok(()),
    }
}

/// What became of this try's email: it went, and its owner is never emailed
/// about the join again, or it didn't, and the person's next try emails them
/// again. Either only while this try still holds it.
async fn noticed(claim: &NoticeClaim, sent: bool, conn: &DbConn) -> EmptyResult {
    if sent {
        claim.sent(Utc::now().naive_utc(), conn).await
    } else {
        claim.release(conn).await
    }
}

/// The join is done once each of the family's owners then has been told, by
/// this try or another (or at once, where the server sends no email): trying
/// again then changes nothing.
async fn finish_if_told(join: &FamilyLinkJoin, mail: bool, conn: &DbConn) -> EmptyResult {
    FamilyLinkJoin::complete_once_told(&join.membership_uuid, mail, Utc::now().naive_utc(), conn).await
}

/// For the list of who's waiting (keykeeper_joining.rs): a member who joined
/// with the family's link, with what an app checks before letting them in on
/// its own (the link's sealed settings and the join's proof), and whether the
/// server lets them in automatically: the family's link is live with approval
/// automatic, and was when they joined. None for anyone who didn't join with
/// the link.
pub(super) async fn link_join_entry(member: &Membership, conn: &DbConn) -> Option<(Value, bool)> {
    link_join_entry_on(CONFIG.plans_enforced(), member, Utc::now().naive_utc(), conn).await
}

async fn link_join_entry_on(
    enforced: bool,
    member: &Membership,
    now: NaiveDateTime,
    conn: &DbConn,
) -> Option<(Value, bool)> {
    let join = FamilyLinkJoin::find(&member.uuid, conn).await?;
    let link = FamilyLink::find(&member.org_uuid, conn).await;
    let family = family_of(enforced, &member.org_uuid, conn).await.ok().flatten().is_some();
    let automatic = family
        && join.automatic
        && link.as_ref().is_some_and(|l| l.automatic && l.is_live(now))
        // Never someone the family removed, or who left, since: they wait
        // for a tap until its own people invite them again.
        && !RemovedMember::exists(&member.org_uuid, &member.user_uuid, conn).await;
    Some((json!({ "sealed": link.map(|l| l.sealed), "joinProof": join.proof }), automatic))
}

/// The family's link's sealed settings, for an owner's or admin's apps to
/// remember the newest they've seen. None without one.
pub(super) async fn sealed_settings(org: &OrganizationId, conn: &DbConn) -> Option<String> {
    FamilyLink::find(org, conn).await.map(|l| l.sealed)
}

/// Whether to suggest a legacy contact: to an owner of a family on the
/// Families plan, where plans are enforced, who has named none and hasn't
/// said No thanks. Not to a family made as one on a plan of another kind, or
/// where plans aren't enforced, whose "family or group" may be a group.
async fn suggest_legacy_contact(user: &UserId, enforced: bool, conn: &DbConn) -> ApiResult<bool> {
    if !enforced
        || LegacyContactSuggestion::dismissed(user, conn).await
        || !EmergencyAccess::find_all_by_grantor_uuid(user, conn).await.is_empty()
    {
        return Ok(false);
    }
    for member in Membership::find_confirmed_by_user(user, conn).await {
        if member.atype == MembershipType::Owner as i32
            && family_of(enforced, &member.org_uuid, conn).await?.is_some_and(|family| family.on_families_plan)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[get("/keykeeper/legacy-contact-suggestion")]
async fn legacy_contact_suggestion(headers: Headers, conn: DbConn) -> JsonResult {
    let show = suggest_legacy_contact(&headers.user.uuid, CONFIG.plans_enforced(), &conn).await?;
    Ok(Json(json!({ "show": show })))
}

/// "No thanks": it doesn't come back, on any device.
#[post("/keykeeper/legacy-contact-suggestion/dismiss")]
async fn dismiss_legacy_contact_suggestion(headers: Headers, conn: DbConn) -> JsonResult {
    LegacyContactSuggestion::dismiss(&headers.user.uuid, Utc::now().naive_utc(), &conn).await?;
    Ok(Json(json!({ "show": false })))
}

#[cfg(all(test, sqlite))]
mod tests {
    use chrono::TimeDelta;

    use super::*;
    use crate::db::{
        DbPool,
        models::{
            Billed, CollectionUser, FAMILY_PRESET, Msp, MspId, OrgPolicy, OrgPolicyType, Plan, PlanName, PlanWrite,
            SetBy, Standing,
        },
    };

    const TOKEN: &str = "dGhpcnR5LXR3byBieXRlcyBvZiBhIHRlc3QgdG9rZW4";
    const OTHER: &str = "YW5vdGhlciB0aGlydHktdHdvLWJ5dGUgdG9rZW4uLi4";
    const SEALED: &str = "2.AAAAAAAAAAAAAAAAAAAAAA==|c2VhbGVk|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const PROOF: &str = "cHJvb2YtcHJvb2YtcHJvb2YtcHJvb2YtcHJvb2YtcHI=";

    fn now() -> NaiveDateTime {
        Utc::now().naive_utc()
    }

    /// A family's limit as the route reads it, on a server that enforces
    /// plans, and on one that doesn't.
    const FAMILIES: FamilyLimit = FamilyLimit::plan(true);
    const UNENFORCED: FamilyLimit = FamilyLimit::plan(false);

    async fn person(name: &str, conn: &DbConn) -> User {
        let local = name.to_lowercase().replace(|c: char| !c.is_ascii_alphanumeric(), "-");
        let mut user = User::new(&format!("{local}-{}@example.test", crate::util::get_uuid()), None);
        user.name = name.to_owned();
        user.save(conn).await.unwrap();
        user
    }

    async fn organization(name: &str, conn: &DbConn) -> Organization {
        let org = Organization::new(name.to_owned(), "billing@example.test", None, None);
        org.save(conn).await.unwrap();
        org
    }

    async fn set_plan(org: &Organization, plan: PlanName, conn: &DbConn) {
        let write = PlanWrite {
            plan,
            free_until: None,
            free_why: None,
            standing: Standing::Until,
            until: Some(now() + TimeDelta::days(30)),
            renews: false,
            billed: Billed::ByHand,
        };
        Plan::set(&PlanOwner::Organization(org.uuid.clone()), write, SetBy::Operator, conn).await.unwrap().unwrap();
    }

    async fn member(user: &User, org: &Organization, atype: MembershipType, status: MembershipStatus, conn: &DbConn) {
        let mut member = Membership::new(user.uuid.clone(), org.uuid.clone(), None);
        member.atype = atype as i32;
        member.status = status as i32;
        member.save(conn).await.unwrap();
    }

    /// A family on Families with its owner, and a live link the owner made.
    async fn family(automatic: bool, conn: &DbConn) -> (Organization, User) {
        let org = organization("Rivera family", conn).await;
        set_plan(&org, PlanName::Families, conn).await;
        let owner = person("Ana Rivera", conn).await;
        member(&owner, &org, MembershipType::Owner, MembershipStatus::Confirmed, conn).await;
        FamilyLink::new(org.uuid.clone(), TOKEN, SEALED.to_owned(), automatic, 7, owner.uuid.clone(), None, now())
            .save(conn)
            .await
            .unwrap();
        (org, owner)
    }

    /// Makes `org` an MSP's client, as the plans' tests do: MspClient::new
    /// seals an install token with the server's keys, which tests don't load.
    async fn take_on(org: &Organization, conn: &DbConn) -> MspId {
        let msp = Msp::new("Northwind IT".to_owned());
        msp.insert(conn).await.unwrap();
        MspClient {
            org_uuid: org.uuid.clone(),
            msp_uuid: msp.uuid.clone(),
            created_at: now(),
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
        msp.uuid
    }

    /// Remembers how "New organization" made `org`: as a family, or as a
    /// business (`keykeeper_orgs.rs`).
    async fn made_as(org: &Organization, preset: &str, conn: &DbConn) {
        OrgSetup::new(org.uuid.clone(), Some(preset.to_owned()), None, false).unwrap().insert(conn).await.unwrap();
    }

    /// The people limit of an organization that has the link, or None for
    /// one that hasn't, so a test can't mistake one for the other.
    async fn link_limit(enforced: bool, org: &Organization, conn: &DbConn) -> Option<Option<i64>> {
        family_of(enforced, &org.uuid, conn).await.unwrap().map(|family| family.limit)
    }

    #[rocket::async_test]
    async fn only_a_family_has_a_link() {
        let conn = DbPool::for_test().await;
        let no_plan = organization("No plan", &conn).await;
        let business = organization("Acme", &conn).await;
        set_plan(&business, PlanName::Business, &conn).await;
        let family = organization("Rivera family", &conn).await;
        set_plan(&family, PlanName::Families, &conn).await;
        let client = organization("A client", &conn).await;
        set_plan(&client, PlanName::Families, &conn).await;
        take_on(&client, &conn).await;

        assert_eq!(link_limit(true, &family, &conn).await, Some(Some(6)));
        for org in [&no_plan, &business, &client] {
            assert_eq!(link_limit(true, org, &conn).await, None, "{}", org.name);
        }
        // Where plans aren't enforced, a plan makes nobody a family: only
        // being made as one does.
        for org in [&no_plan, &business, &family, &client] {
            assert_eq!(link_limit(false, org, &conn).await, None, "{}", org.name);
        }
    }

    /// D39: an organization made as a family has the link on any server,
    /// with no people limit where plans aren't enforced and the plan's where
    /// they are. One made as a business, one made the upstream way, and an
    /// MSP's client made as a family don't.
    #[rocket::async_test]
    async fn an_organization_made_as_a_family_has_a_link_on_any_server() {
        let conn = DbPool::for_test().await;
        let family = organization("Okafor family", &conn).await;
        made_as(&family, FAMILY_PRESET, &conn).await;
        assert!(OrgSetup::made_as_family(&family.uuid, &conn).await);
        let business = organization("Cedar Builders", &conn).await;
        made_as(&business, "business", &conn).await;
        let upstream = organization("Made the upstream way", &conn).await;
        let client = organization("A client family", &conn).await;
        made_as(&client, FAMILY_PRESET, &conn).await;
        take_on(&client, &conn).await;

        assert!(!OrgSetup::made_as_family(&business.uuid, &conn).await);
        assert!(!OrgSetup::made_as_family(&upstream.uuid, &conn).await);

        // Where plans aren't enforced: no limit.
        assert_eq!(link_limit(false, &family, &conn).await, Some(None));
        for org in [&business, &upstream, &client] {
            assert_eq!(link_limit(false, org, &conn).await, None, "{}", org.name);
        }

        // Where plans are enforced: the plan's limit. None on a plan without
        // one (no plan here, or the Business trial an organization made the
        // upstream way starts with), and six once it's on Families.
        assert_eq!(link_limit(true, &family, &conn).await, Some(None));
        set_plan(&family, PlanName::Business, &conn).await;
        assert_eq!(link_limit(true, &family, &conn).await, Some(None));
        set_plan(&family, PlanName::Families, &conn).await;
        assert_eq!(link_limit(true, &family, &conn).await, Some(Some(6)));
        // A business made as one, on Business, still has none.
        set_plan(&business, PlanName::Business, &conn).await;
        for org in [&business, &upstream, &client] {
            assert_eq!(link_limit(true, org, &conn).await, None, "{}", org.name);
        }
    }

    /// Who manages the link of a family made as one, where plans aren't
    /// enforced: its owners and admins, and nobody else, as on Families.
    #[rocket::async_test]
    async fn a_family_made_as_one_is_managed_by_its_owners_and_admins_where_plans_arent_enforced() {
        let conn = DbPool::for_test().await;
        let org = organization("Haddad family", &conn).await;
        made_as(&org, FAMILY_PRESET, &conn).await;
        let owner = person("owner", &conn).await;
        member(&owner, &org, MembershipType::Owner, MembershipStatus::Confirmed, &conn).await;
        let admin = person("admin", &conn).await;
        member(&admin, &org, MembershipType::Admin, MembershipStatus::Confirmed, &conn).await;
        assert!(manager(&org.uuid, &owner.uuid, false, &conn).await.is_ok());
        assert!(manager(&org.uuid, &admin.uuid, false, &conn).await.is_ok());

        let mut refused = Vec::new();
        for (name, atype, status) in [
            ("member", MembershipType::User, MembershipStatus::Confirmed),
            ("manager", MembershipType::Manager, MembershipStatus::Confirmed),
            ("invited-owner", MembershipType::Owner, MembershipStatus::Invited),
            ("revoked-admin", MembershipType::Admin, MembershipStatus::Revoked),
        ] {
            let user = person(name, &conn).await;
            member(&user, &org, atype, status, &conn).await;
            refused.push((name, user));
        }
        refused.push(("outsider", person("outsider", &conn).await));
        for (name, user) in &refused {
            let e = manager(&org.uuid, &user.uuid, false, &conn).await.err().unwrap();
            assert_eq!((e.status_code(), e.message()), (404, "Organization not found"), "{name}");
        }

        // The owner of a business made as one, and of an organization made
        // the upstream way, get "not found" too.
        for preset in [Some("business"), None] {
            let other = organization("Acme", &conn).await;
            if let Some(preset) = preset {
                made_as(&other, preset, &conn).await;
            }
            let other_owner = person("other-owner", &conn).await;
            member(&other_owner, &other, MembershipType::Owner, MembershipStatus::Confirmed, &conn).await;
            let e = manager(&other.uuid, &other_owner.uuid, false, &conn).await.err().unwrap();
            assert_eq!((e.status_code(), e.message()), (404, "Organization not found"), "{preset:?}");
        }
    }

    /// Where plans aren't enforced, joining a family made as one with its link
    /// has no people limit: eight join, past the six a Families plan covers,
    /// and each waits for the family's key. The join page's question, the
    /// list of who's waiting, and automatic approval work as on Families.
    #[rocket::async_test]
    async fn joining_a_family_made_as_one_has_no_limit_where_plans_arent_enforced() {
        let conn = DbPool::for_test().await;
        let org = organization("Silva family", &conn).await;
        made_as(&org, FAMILY_PRESET, &conn).await;
        let owner = person("Rosa Silva", &conn).await;
        member(&owner, &org, MembershipType::Owner, MembershipStatus::Confirmed, &conn).await;
        FamilyLink::new(org.uuid.clone(), TOKEN, SEALED.to_owned(), true, 7, owner.uuid.clone(), None, now())
            .save(&conn)
            .await
            .unwrap();

        let (link, limit) = usable_link(&org.uuid, TOKEN, false, now(), &conn).await.unwrap();
        assert_eq!(limit, None);
        assert_eq!(answer(&org.uuid, OTHER, false, now(), &conn).await, (404, LINK_DOESNT_WORK.to_owned()));
        let mut joined = Vec::new();
        for n in 0..8 {
            let joiner = person(&format!("joiner{n}"), &conn).await;
            assert!(matches!(
                join_family(&joiner, &org, &link, UNENFORCED, Some(PROOF.to_owned()), now(), &conn).await.unwrap(),
                Joined::New(_)
            ));
            joined.push(joiner);
        }
        assert_eq!(Membership::people_counted(&org.uuid, &conn).await.unwrap(), 9);
        assert_eq!(FamilyLinkJoin::for_org(&org.uuid, &conn).await.len(), 8);
        for joiner in &joined {
            let in_family = Membership::find_by_user_and_org(&joiner.uuid, &org.uuid, &conn).await.unwrap();
            assert_eq!(in_family.status, MembershipStatus::Accepted as i32, "waiting for the family's key");
            assert!(in_family.akey.is_empty(), "no key from the server");
            let (_, automatic) = link_join_entry_on(false, &in_family, now(), &conn).await.unwrap();
            assert!(automatic);
        }

        // Its owners get no legacy contact suggestion: that stays with the
        // Families plan, where plans are enforced.
        assert!(!suggest_legacy_contact(&owner.uuid, false, &conn).await.unwrap());
        assert!(!suggest_legacy_contact(&owner.uuid, true, &conn).await.unwrap());
    }

    #[rocket::async_test]
    async fn only_a_familys_owners_and_admins_manage_it_and_everyone_else_gets_not_found() {
        let conn = DbPool::for_test().await;
        let (org, owner) = family(false, &conn).await;
        let admin = person("admin", &conn).await;
        member(&admin, &org, MembershipType::Admin, MembershipStatus::Confirmed, &conn).await;
        assert!(manager(&org.uuid, &owner.uuid, true, &conn).await.is_ok());
        assert!(manager(&org.uuid, &admin.uuid, true, &conn).await.is_ok());

        let mut refused = Vec::new();
        for (name, atype, status) in [
            ("member", MembershipType::User, MembershipStatus::Confirmed),
            ("manager", MembershipType::Manager, MembershipStatus::Confirmed),
            ("invited-owner", MembershipType::Owner, MembershipStatus::Invited),
            ("accepted-admin", MembershipType::Admin, MembershipStatus::Accepted),
            ("revoked-owner", MembershipType::Owner, MembershipStatus::Revoked),
        ] {
            let user = person(name, &conn).await;
            member(&user, &org, atype, status, &conn).await;
            refused.push((name, user));
        }
        refused.push(("outsider", person("outsider", &conn).await));
        // Not a family: the owner of a Business organization, and an MSP's
        // admin who is an owner in a client on Families.
        let business = organization("Acme", &conn).await;
        set_plan(&business, PlanName::Business, &conn).await;
        let business_owner = person("business-owner", &conn).await;
        member(&business_owner, &business, MembershipType::Owner, MembershipStatus::Confirmed, &conn).await;
        let client = organization("A client", &conn).await;
        set_plan(&client, PlanName::Families, &conn).await;
        take_on(&client, &conn).await;
        let msp_admin = person("msp-admin", &conn).await;
        member(&msp_admin, &client, MembershipType::Owner, MembershipStatus::Confirmed, &conn).await;

        for (name, user) in &refused {
            let e = manager(&org.uuid, &user.uuid, true, &conn).await.err().unwrap();
            assert_eq!((e.status_code(), e.message()), (404, "Organization not found"), "{name}");
        }
        for (org_id, user) in [(&business.uuid, &business_owner), (&client.uuid, &msp_admin)] {
            let e = manager(org_id, &user.uuid, true, &conn).await.err().unwrap();
            assert_eq!((e.status_code(), e.message()), (404, "Organization not found"));
        }
        // And nobody on a server that doesn't enforce plans, where a plan
        // makes nobody a family: this one wasn't made as one.
        let e = manager(&org.uuid, &owner.uuid, false, &conn).await.err().unwrap();
        assert_eq!(e.status_code(), 404);
    }

    /// What the join page is told about a link that doesn't work.
    async fn answer(
        org: &OrganizationId,
        token: &str,
        enforced: bool,
        at: NaiveDateTime,
        conn: &DbConn,
    ) -> (u16, String) {
        let e = usable_link(org, token, enforced, at, conn).await.unwrap_err();
        (e.status_code(), e.message().to_owned())
    }

    /// A wrong, replaced, ended, or turned-off link, one whose maker left,
    /// one for an organization that's no longer a family or on a server that
    /// doesn't enforce plans, and one for an organization with no link: the
    /// same answer, every time.
    #[rocket::async_test]
    async fn the_join_page_has_one_answer_for_every_link_that_doesnt_work() {
        let conn = DbPool::for_test().await;
        let (org, owner) = family(false, &conn).await;
        let (_, other_owner) = family(false, &conn).await;
        let no_link = organization("No link", &conn).await;
        set_plan(&no_link, PlanName::Families, &conn).await;
        let remake = async |maker: &User| {
            FamilyLink::new(org.uuid.clone(), TOKEN, SEALED.to_owned(), false, 7, maker.uuid.clone(), None, now())
                .save(&conn)
                .await
                .unwrap();
        };
        let mut answers = Vec::new();

        assert!(usable_link(&org.uuid, TOKEN, true, now(), &conn).await.is_ok());
        answers.push(answer(&org.uuid, OTHER, true, now(), &conn).await);
        answers.push(answer(&org.uuid, "", true, now(), &conn).await);
        answers.push(answer(&no_link.uuid, TOKEN, true, now(), &conn).await);
        answers.push(answer(&org.uuid, TOKEN, true, now() + TimeDelta::days(8), &conn).await);
        // Replaced.
        FamilyLink::new(org.uuid.clone(), OTHER, SEALED.to_owned(), false, 7, owner.uuid.clone(), None, now())
            .save(&conn)
            .await
            .unwrap();
        answers.push(answer(&org.uuid, TOKEN, true, now(), &conn).await);
        // Made by someone who's no longer an owner or admin here.
        remake(&other_owner).await;
        answers.push(answer(&org.uuid, TOKEN, true, now(), &conn).await);
        // Off.
        let mut link = FamilyLink::find(&org.uuid, &conn).await.unwrap();
        link.turn_off(SEALED.to_owned());
        link.save(&conn).await.unwrap();
        answers.push(answer(&org.uuid, TOKEN, true, now(), &conn).await);
        // On a server that doesn't enforce plans, and no longer a family.
        remake(&owner).await;
        assert!(usable_link(&org.uuid, TOKEN, true, now(), &conn).await.is_ok());
        answers.push(answer(&org.uuid, TOKEN, false, now(), &conn).await);
        set_plan(&org, PlanName::Business, &conn).await;
        answers.push(answer(&org.uuid, TOKEN, true, now(), &conn).await);

        assert_eq!(answers.len(), 9);
        assert!(answers.iter().all(|a| a == &(404, LINK_DOESNT_WORK.to_owned())), "{answers:?}");
    }

    #[rocket::async_test]
    async fn joining_waits_for_the_familys_key_and_is_recorded() {
        let conn = DbPool::for_test().await;
        let (org, _) = family(true, &conn).await;
        let collection = Collection::new(org.uuid.clone(), "2.family".to_owned(), None);
        collection.save(&conn).await.unwrap();
        let mut link = FamilyLink::find(&org.uuid, &conn).await.unwrap();
        link.collection_uuid = Some(collection.uuid.clone());
        link.save(&conn).await.unwrap();

        let ben = person("Ben", &conn).await;
        let joined = join_family(&ben, &org, &link, FAMILIES, Some(PROOF.to_owned()), now(), &conn).await.unwrap();
        assert!(matches!(joined, Joined::New(_)));
        let in_family = Membership::find_by_user_and_org(&ben.uuid, &org.uuid, &conn).await.unwrap();
        assert_eq!(in_family.status, MembershipStatus::Accepted as i32, "waiting for the family's key");
        assert_eq!(in_family.atype, MembershipType::User as i32);
        assert!(!in_family.access_all);
        assert!(in_family.akey.is_empty(), "no key from the server");
        let recorded = FamilyLinkJoin::find(&in_family.uuid, &conn).await.unwrap();
        assert_eq!((recorded.proof.as_deref(), recorded.automatic), (Some(PROOF), true));
        assert_eq!(recorded.collection_uuid.as_ref(), Some(&collection.uuid), "the folder it gave");
        assert!(CollectionUser::find_by_collection_and_user(&collection.uuid, &ben.uuid, &conn).await.is_some());
        // Until the owners are told, trying again tells them.
        assert_eq!(recorded.completed_at, None);
        assert!(matches!(join_family(&ben, &org, &link, FAMILIES, None, now(), &conn).await.unwrap(), Joined::New(_)));
        FamilyLinkJoin::complete_once_told(&in_family.uuid, false, now(), &conn).await.unwrap();

        // The list of who's waiting lets them in only while the link is live
        // and automatic, on a server that enforces plans.
        let (entry, automatic) = link_join_entry_on(true, &in_family, now(), &conn).await.unwrap();
        assert!(automatic);
        assert_eq!(entry["joinProof"], PROOF);
        assert_eq!(entry["sealed"], SEALED);
        assert!(!link_join_entry_on(true, &in_family, now() + TimeDelta::days(8), &conn).await.unwrap().1);
        assert!(!link_join_entry_on(false, &in_family, now(), &conn).await.unwrap().1);
        link.automatic = false;
        link.save(&conn).await.unwrap();
        assert!(!link_join_entry_on(true, &in_family, now(), &conn).await.unwrap().1);

        // Someone who joined while approval was one tap waits, even once it's automatic.
        let cleo = person("Cleo", &conn).await;
        join_family(&cleo, &org, &link, FAMILIES, Some(PROOF.to_owned()), now(), &conn).await.unwrap();
        link.automatic = true;
        link.save(&conn).await.unwrap();
        let cleo_member = Membership::find_by_user_and_org(&cleo.uuid, &org.uuid, &conn).await.unwrap();
        assert!(!link_join_entry_on(true, &cleo_member, now(), &conn).await.unwrap().1);
        // Nobody who didn't join with the link has an entry.
        let invited = person("Dee", &conn).await;
        member(&invited, &org, MembershipType::User, MembershipStatus::Accepted, &conn).await;
        let invited_member = Membership::find_by_user_and_org(&invited.uuid, &org.uuid, &conn).await.unwrap();
        assert!(link_join_entry_on(true, &invited_member, now(), &conn).await.is_none());

        // Joining again changes nothing.
        assert!(matches!(join_family(&ben, &org, &link, FAMILIES, None, now(), &conn).await.unwrap(), Joined::Already));
        assert_eq!(Membership::people_counted(&org.uuid, &conn).await.unwrap(), 4);
    }

    /// A family on Families with its owner Ana, a second owner Bo, and a
    /// live link that gives Can edit in its shared folder.
    async fn two_owners_and_a_folder(conn: &DbConn) -> (Organization, [User; 2], Collection, FamilyLink) {
        let (org, ana) = family(true, conn).await;
        let bo = person("Bo Rivera", conn).await;
        member(&bo, &org, MembershipType::Owner, MembershipStatus::Confirmed, conn).await;
        let collection = Collection::new(org.uuid.clone(), "2.family".to_owned(), None);
        collection.save(conn).await.unwrap();
        let mut link = FamilyLink::find(&org.uuid, conn).await.unwrap();
        link.collection_uuid = Some(collection.uuid.clone());
        link.save(conn).await.unwrap();
        (org, [ana, bo], collection, link)
    }

    /// A join that stopped after its place (accepted), its record, and its
    /// folder were written, before its owners were told (the server stopped).
    async fn stopped_before_telling(user: &User, org: &Organization, link: &FamilyLink, conn: &DbConn) {
        let mut half = Membership::new(user.uuid.clone(), org.uuid.clone(), None);
        half.atype = MembershipType::User as i32;
        half.access_all = false;
        half.status = MembershipStatus::Accepted as i32;
        let record = FamilyLinkJoin {
            membership_uuid: half.uuid.clone(),
            org_uuid: org.uuid.clone(),
            proof: Some(PROOF.to_owned()),
            automatic: true,
            joined_at: now(),
            collection_uuid: link.collection_uuid.clone(),
            completed_at: None,
        };
        let joiner = user.uuid.clone();
        assert_eq!(
            half.save_within_with(FAMILIES, conn, move |c| record.insert_in(&joiner, c)).await.unwrap(),
            crate::db::models::FamilyWithin::Saved
        );
    }

    /// The person's grants to the family's shared folders.
    async fn folders_of(user: &User, org: &Organization, conn: &DbConn) -> Vec<CollectionId> {
        let mut folders: Vec<CollectionId> =
            CollectionUser::find_by_organization_and_user_uuid(&org.uuid, &user.uuid, conn)
                .await
                .into_iter()
                .map(|grant| grant.collection_uuid)
                .collect();
        folders.sort_by_key(ToString::to_string);
        folders
    }

    /// What one try of a join does after `join_family`, as `tell_owners`
    /// does it where the server sends email, with each owner's email going
    /// except to those in `fails`: the owners it emailed, by name.
    async fn tell(
        join: &FamilyLinkJoin,
        user: &User,
        org: &Organization,
        fails: &[&UserId],
        conn: &DbConn,
    ) -> Vec<String> {
        let owners = owners_to_tell(user, org, conn).await;
        let mut emailed = Vec::new();
        for claim in claim_notices(join, &owners, now(), conn).await.unwrap() {
            let fails = fails.contains(&&claim.owner);
            if deliver(&claim, fails, conn).await.is_some() {
                emailed.push(name_of(&claim.owner, conn).await);
            }
        }
        finish_if_told(join, true, conn).await.unwrap();
        emailed.sort();
        emailed
    }

    /// One owner's email as `tell_owners` sends it (`tell_one`), going unless
    /// it `fails`: the address it was sent to, or None when nothing was sent.
    async fn deliver(claim: &NoticeClaim, fails: bool, conn: &DbConn) -> Option<String> {
        let mut to = None;
        tell_one(claim, conn, |address| {
            to = Some(address);
            std::future::ready(if fails {
                Err(crate::error::Error::new_msg("The mail server refused it"))
            } else {
                Ok(())
            })
        })
        .await
        .unwrap();
        to
    }

    async fn name_of(user: &UserId, conn: &DbConn) -> String {
        User::find_by_uuid(user, conn).await.unwrap().name
    }

    /// Whether the join is done.
    async fn is_done(join: &FamilyLinkJoin, conn: &DbConn) -> bool {
        FamilyLinkJoin::find(&join.membership_uuid, conn).await.unwrap().completed_at.is_some()
    }

    /// A join that stopped partway (the server stopped after the place, its
    /// record, and its folder were written) is picked up where it stopped
    /// when its person tries again: in the one place it took, with the one
    /// folder it gave, and its owners told. An emailed invitation is never
    /// taken for one.
    #[rocket::async_test]
    async fn a_join_that_stopped_partway_finishes_when_its_person_tries_again() {
        let conn = DbPool::for_test().await;
        let (org, _, collection, link) = two_owners_and_a_folder(&conn).await;

        // Stopped after the place, the record, and the folder.
        let dee = person("Dee", &conn).await;
        stopped_before_telling(&dee, &org, &link, &conn).await;
        assert_eq!(Membership::people_counted(&org.uuid, &conn).await.unwrap(), 3);
        assert_eq!(folders_of(&dee, &org, &conn).await, vec![collection.uuid.clone()], "given with the place");
        assert!(matches!(join_family(&dee, &org, &link, FAMILIES, None, now(), &conn).await.unwrap(), Joined::New(_)));
        let in_family = Membership::find_by_user_and_org(&dee.uuid, &org.uuid, &conn).await.unwrap();
        assert_eq!(in_family.status, MembershipStatus::Accepted as i32);
        assert_eq!(folders_of(&dee, &org, &conn).await, vec![collection.uuid.clone()]);
        assert_eq!(Membership::people_counted(&org.uuid, &conn).await.unwrap(), 3, "the one place it took");
        assert_eq!(FamilyLinkJoin::for_org(&org.uuid, &conn).await.len(), 1);

        // Stopped after accepting, before the owners were told: they're told
        // when Eli tries again, and then it's done.
        let eli = person("Eli", &conn).await;
        let Joined::New(join) = join_family(&eli, &org, &link, FAMILIES, None, now(), &conn).await.unwrap() else {
            panic!("a new join")
        };
        assert_eq!(tell(&join, &eli, &org, &[], &conn).await, ["Ana Rivera", "Bo Rivera"]);
        assert!(FamilyLinkJoin::find(&join.membership_uuid, &conn).await.unwrap().completed_at.is_some());
        assert!(matches!(join_family(&eli, &org, &link, FAMILIES, None, now(), &conn).await.unwrap(), Joined::Already));
        assert_eq!(Membership::people_counted(&org.uuid, &conn).await.unwrap(), 4);
    }

    /// Ana's email about Dee's join goes, Bo's doesn't. Meanwhile an owner
    /// takes Dee out of the link's folder and replaces the link with one for
    /// another folder. Dee tries again: the folder isn't given back and the
    /// new one isn't given, and only Bo is emailed, which finishes the join.
    /// The owners then change the folders and the link again, and Dee's next
    /// try changes nothing at all (decided by the owner, December 21, 2026).
    #[rocket::async_test]
    async fn a_join_never_gives_a_folder_twice_and_tells_only_who_wasnt_told() {
        let conn = DbPool::for_test().await;
        let (org, [ana, bo], collection, link) = two_owners_and_a_folder(&conn).await;
        let dee = person("Dee", &conn).await;
        let Joined::New(join) = join_family(&dee, &org, &link, FAMILIES, None, now(), &conn).await.unwrap() else {
            panic!("a new join")
        };
        assert_eq!(tell(&join, &dee, &org, &[&bo.uuid], &conn).await, ["Ana Rivera", "Bo Rivera"]);
        assert_eq!(FamilyLinkJoin::find(&join.membership_uuid, &conn).await.unwrap().completed_at, None);

        CollectionUser::delete_all_by_user_and_org(&dee.uuid, &org.uuid, &conn).await.unwrap();
        let other = Collection::new(org.uuid.clone(), "2.other".to_owned(), None);
        other.save(&conn).await.unwrap();
        let replaced = FamilyLink::new(
            org.uuid.clone(),
            OTHER,
            SEALED.to_owned(),
            true,
            7,
            ana.uuid.clone(),
            Some(other.uuid.clone()),
            now(),
        );
        replaced.save(&conn).await.unwrap();

        let Joined::New(again) = join_family(&dee, &org, &replaced, FAMILIES, None, now(), &conn).await.unwrap() else {
            panic!("not done yet")
        };
        assert_eq!(folders_of(&dee, &org, &conn).await, Vec::<CollectionId>::new(), "the owner's change stands");
        assert_eq!(tell(&again, &dee, &org, &[], &conn).await, ["Bo Rivera"]);
        assert!(FamilyLinkJoin::find(&join.membership_uuid, &conn).await.unwrap().completed_at.is_some());

        // Done: the owners give the old folder back read-only and make yet
        // another link; trying again changes nothing.
        crate::db::models::keykeeper_folder_permissions::save_user(
            &dee.uuid,
            &collection.uuid,
            &crate::db::models::keykeeper_folder_permissions::Grid::preset(true, false, false),
            &conn,
        )
        .await
        .unwrap();
        let rows = conn.every_row().await;
        assert!(matches!(
            join_family(&dee, &org, &replaced, FAMILIES, None, now(), &conn).await.unwrap(),
            Joined::Already
        ));
        assert!(matches!(join_family(&dee, &org, &link, FAMILIES, None, now(), &conn).await.unwrap(), Joined::Already));
        assert_eq!(conn.every_row().await, rows, "nothing changed");
        assert_eq!(Membership::people_counted(&org.uuid, &conn).await.unwrap(), 3);
    }

    /// A family's two owners' emails about Dee's join, as one try took them:
    /// Ana's, and Bo's.
    async fn emails_taken(
        join: &FamilyLinkJoin,
        dee: &User,
        org: &Organization,
        ana: &User,
        at: NaiveDateTime,
        conn: &DbConn,
    ) -> (NoticeClaim, NoticeClaim) {
        let owners = owners_to_tell(dee, org, conn).await;
        let mut claims = claim_notices(join, &owners, at, conn).await.unwrap();
        assert_eq!(claims.len(), 2, "both owners' emails");
        claims.sort_by_key(|claim| claim.owner != ana.uuid);
        let bos = claims.pop().unwrap();
        (claims.pop().unwrap(), bos)
    }

    /// Between Ana's email and Bo's, taken together, the owners change: Bo
    /// is made a member, and Cy an owner. Bo's email isn't sent, and is let
    /// go, and the join isn't done while Cy, whom that try never knew of,
    /// hasn't been told. The person's next try emails Cy alone, and it's
    /// done. Before, Bo was emailed as an owner, and the join was done with
    /// Cy never told.
    #[rocket::async_test]
    async fn an_owner_demoted_between_emails_gets_none_and_one_made_meanwhile_is_waited_for() {
        let conn = DbPool::for_test().await;
        let (org, [ana, bo], _, link) = two_owners_and_a_folder(&conn).await;
        let dee = person("Dee", &conn).await;
        let Joined::New(join) = join_family(&dee, &org, &link, FAMILIES, None, now(), &conn).await.unwrap() else {
            panic!("a new join")
        };
        let (to_ana, to_bo) = emails_taken(&join, &dee, &org, &ana, now(), &conn).await;
        assert_eq!(deliver(&to_ana, false, &conn).await, Some(ana.email.clone()));

        let mut demoted = Membership::find_by_user_and_org(&bo.uuid, &org.uuid, &conn).await.unwrap();
        demoted.atype = MembershipType::User as i32;
        demoted.save(&conn).await.unwrap();
        let cy = person("Cy Rivera", &conn).await;
        member(&cy, &org, MembershipType::Owner, MembershipStatus::Confirmed, &conn).await;

        assert_eq!(deliver(&to_bo, false, &conn).await, None, "no longer an owner");
        finish_if_told(&join, true, &conn).await.unwrap();
        assert!(!is_done(&join, &conn).await, "Cy hasn't been told");

        assert_eq!(tell(&join, &dee, &org, &[], &conn).await, ["Cy Rivera"]);
        assert!(is_done(&join, &conn).await);
    }

    /// Between Ana's email and Bo's, taken together, Bo changes his address:
    /// his email goes to the new one. Before, it went to the address read
    /// before the first was sent. Each email's Message-ID is the same every
    /// time it goes to that owner, whichever try sends it, differs between
    /// owners, and names neither the join nor the owner.
    #[rocket::async_test]
    async fn an_address_changed_between_emails_gets_the_email() {
        let conn = DbPool::for_test().await;
        let (org, [ana, bo], _, link) = two_owners_and_a_folder(&conn).await;
        let dee = person("Dee", &conn).await;
        let Joined::New(join) = join_family(&dee, &org, &link, FAMILIES, None, now(), &conn).await.unwrap() else {
            panic!("a new join")
        };
        let (to_ana, to_bo) = emails_taken(&join, &dee, &org, &ana, now(), &conn).await;
        assert_eq!(deliver(&to_ana, false, &conn).await, Some(ana.email.clone()));

        let mut moved = User::find_by_uuid(&bo.uuid, &conn).await.unwrap();
        let read = Credentials::of(&moved);
        moved.email = format!("bo-new-{}@example.test", crate::util::get_uuid());
        moved.save_from(&read, &conn).await.unwrap();
        assert_eq!(User::find_by_uuid(&bo.uuid, &conn).await.unwrap().email, moved.email);
        assert_eq!(deliver(&to_bo, false, &conn).await, Some(moved.email.clone()));
        finish_if_told(&join, true, &conn).await.unwrap();
        assert!(is_done(&join, &conn).await);

        let another_try = NoticeClaim {
            taken_at: now() + TimeDelta::hours(1),
            ..to_bo.clone()
        };
        assert_eq!(another_try.delivery_id(), to_bo.delivery_id());
        assert_ne!(to_ana.delivery_id(), to_bo.delivery_id());
        for named in [join.membership_uuid.to_string(), bo.uuid.to_string()] {
            assert!(!to_bo.delivery_id().contains(&named), "{named}");
        }
    }

    /// A try that took both owners' emails sends Ana's and stalls before
    /// Bo's. Within NOTICE_CLAIM_FOR the person's next try takes nothing;
    /// past it, it takes Bo's over. The first then comes back: it sends
    /// nothing, and neither letting Bo's go nor noting it sent touches the
    /// newer try's hold, and its finish doesn't make the join done while Bo
    /// hasn't heard. The newer try sends Bo's, with the same Message-ID, and
    /// the join is done. Before, the first sent Bo's too, and its letting go
    /// or noting removed or settled the newer try's hold.
    async fn a_stalled_try_taken_over_sends_nothing_and_leaves_the_newer_hold(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let (org, [ana, bo], _, link) = two_owners_and_a_folder(&conn).await;
        let dee = person("Dee", &conn).await;
        let Joined::New(join) = join_family(&dee, &org, &link, FAMILIES, None, now(), &conn).await.unwrap() else {
            panic!("a new join")
        };
        let (first, second) = (pool.get().await.unwrap(), pool.get().await.unwrap());
        let start = now();
        let (to_ana, stale) = emails_taken(&join, &dee, &org, &ana, start, &first).await;
        assert_eq!(deliver(&to_ana, false, &first).await, Some(ana.email.clone()));
        finish_if_told(&join, true, &first).await.unwrap();
        assert!(!is_done(&join, &first).await);

        let owners = owners_to_tell(&dee, &org, &second).await;
        assert!(claim_notices(&join, &owners, start + TimeDelta::minutes(9), &second).await.unwrap().is_empty());
        let later = claim_notices(&join, &owners, start + TimeDelta::minutes(11), &second).await.unwrap();
        assert_eq!(later.iter().map(|claim| &claim.owner).collect::<Vec<_>>(), [&bo.uuid]);
        let newer = &later[0];

        assert_eq!(stale.check(&first).await.unwrap(), BeforeSending::NotOurs);
        assert_eq!(deliver(&stale, false, &first).await, None, "not the first's any more");
        stale.release(&first).await.unwrap();
        stale.sent(now(), &first).await.unwrap();
        finish_if_told(&join, true, &first).await.unwrap();
        assert!(!is_done(&join, &first).await, "Bo hasn't heard");
        assert_eq!(newer.check(&second).await.unwrap(), BeforeSending::Send(bo.email.clone()));

        assert_eq!(deliver(newer, false, &second).await, Some(bo.email.clone()));
        assert_eq!(newer.delivery_id(), stale.delivery_id());
        finish_if_told(&join, true, &second).await.unwrap();
        assert!(is_done(&join, &second).await);
        assert!(claim_notices(&join, &owners, start + TimeDelta::hours(1), &second).await.unwrap().is_empty());
    }

    crate::on_each_database!(
        a_stalled_try_taken_over,
        3,
        a_stalled_try_taken_over_sends_nothing_and_leaves_the_newer_hold
    );

    /// A join that upstream's acceptance refuses (single organization, from
    /// another organization Fay is in) takes back its place, with its record
    /// and its folder: nothing of it is left.
    #[rocket::async_test]
    async fn a_refused_acceptance_takes_back_the_place_and_the_folder() {
        let conn = DbPool::for_test().await;
        let (org, _, _, link) = two_owners_and_a_folder(&conn).await;
        let acme = organization("Acme", &conn).await;
        OrgPolicy::new(acme.uuid.clone(), OrgPolicyType::SingleOrg, true, "{}".to_owned()).save(&conn).await.unwrap();
        let fay = person("Fay", &conn).await;
        member(&fay, &acme, MembershipType::User, MembershipStatus::Confirmed, &conn).await;
        let rows = conn.every_row().await;

        let e = join_family(&fay, &org, &link, FAMILIES, None, now(), &conn).await.unwrap_err();
        assert!(
            e.message().starts_with("Cannot join because another organization policy forbids it"),
            "{}",
            e.message()
        );
        let mut after = conn.every_row().await;
        // Only Fay's account's revision date moves.
        after.remove("users");
        let mut before = rows;
        before.remove("users");
        assert_eq!(after, before, "nothing of the join is left");
    }

    /// Two tries of one join at the same moment, after it stopped before its
    /// owners were told (two tabs, or a retry while the first still ran): the
    /// first takes both owners' emails, and hasn't committed when the second
    /// comes to tell them. The second waits, and emails nobody. One member,
    /// accepted, with the folder; each owner told once.
    async fn two_tries_of_one_join_at_once(pool: DbPool) {
        const FIRST_COMMITS: std::time::Duration = std::time::Duration::from_millis(300);
        let conn = pool.get().await.unwrap();
        let (org, _, collection, link) = two_owners_and_a_folder(&conn).await;
        let dee = person("Dee", &conn).await;
        stopped_before_telling(&dee, &org, &link, &conn).await;

        let first = pool.another_request().await;
        let Joined::New(join) = join_family(&dee, &org, &link, FAMILIES, None, now(), &first).await.unwrap() else {
            panic!("an unfinished join")
        };
        let owners = owners_to_tell(&dee, &org, &first).await;
        let first_claims = claim_notices(&join, &owners, now(), &first).await.unwrap();
        let mut first_emails = Vec::new();
        for claim in &first_claims {
            first_emails.push(name_of(&claim.owner, &first).await);
        }
        first_emails.sort();
        let committed = first.commit_after(FIRST_COMMITS);

        let second = join_family(&dee, &org, &link, FAMILIES, None, now(), &conn).await;
        committed.await.unwrap();
        assert!(matches!(second, Ok(Joined::New(_))), "{:?}", second.map_err(|e| e.message().to_owned()));
        let second_emails = tell(&join, &dee, &org, &[], &conn).await;

        assert_eq!(first_emails, ["Ana Rivera", "Bo Rivera"]);
        assert_eq!(second_emails, Vec::<String>::new(), "the first is emailing them");
        let in_family = Membership::find_by_user_and_org(&dee.uuid, &org.uuid, &conn).await.expect("still in");
        assert_eq!(in_family.status, MembershipStatus::Accepted as i32);
        assert_eq!(folders_of(&dee, &org, &conn).await, vec![collection.uuid.clone()]);
        assert_eq!(Membership::people_counted(&org.uuid, &conn).await.unwrap(), 3);

        // The first's emails went: the join is done, and a third try changes nothing.
        for claim in &first_claims {
            assert!(deliver(claim, false, &conn).await.is_some());
        }
        finish_if_told(&join, true, &conn).await.unwrap();
        assert!(matches!(join_family(&dee, &org, &link, FAMILIES, None, now(), &conn).await.unwrap(), Joined::Already));
    }

    crate::on_each_database!(two_tries_of_one_join, 3, two_tries_of_one_join_at_once);

    /// Joins from before this was kept are done: the migration marks them so.
    #[rocket::async_test]
    async fn joins_from_before_are_done() {
        let conn = DbPool::for_test().await;
        let (org, _, _, link) = two_owners_and_a_folder(&conn).await;
        let gil = person("Gil", &conn).await;
        let Joined::New(join) = join_family(&gil, &org, &link, FAMILIES, None, now(), &conn).await.unwrap() else {
            panic!("a new join")
        };
        conn.migrate_again_from("2026-12-21-234336").await;
        let record = FamilyLinkJoin::find(&join.membership_uuid, &conn).await.unwrap();
        assert_eq!(record.completed_at, Some(record.joined_at));
        assert!(matches!(join_family(&gil, &org, &link, FAMILIES, None, now(), &conn).await.unwrap(), Joined::Already));
    }

    #[rocket::async_test]
    async fn an_invitation_a_revoked_member_and_a_full_family_are_refused() {
        let conn = DbPool::for_test().await;
        let (org, _) = family(false, &conn).await;
        let link = FamilyLink::find(&org.uuid, &conn).await.unwrap();

        let invited = person("invited", &conn).await;
        member(&invited, &org, MembershipType::User, MembershipStatus::Invited, &conn).await;
        let e = join_family(&invited, &org, &link, FAMILIES, None, now(), &conn).await.unwrap_err();
        assert_eq!(e.message(), "You have an emailed invitation to Rivera family. Accept it from the email instead.");

        let revoked = person("revoked", &conn).await;
        member(&revoked, &org, MembershipType::User, MembershipStatus::Revoked, &conn).await;
        let e = join_family(&revoked, &org, &link, FAMILIES, None, now(), &conn).await.unwrap_err();
        assert_eq!(e.message(), "Your access to Rivera family was turned off. Ask its owners.");

        // The owner and the invitation count: four more fit in six.
        for n in 0..4 {
            let joiner = person(&format!("joiner{n}"), &conn).await;
            join_family(&joiner, &org, &link, FAMILIES, None, now(), &conn).await.unwrap();
        }
        let seventh = person("seventh", &conn).await;
        let e = join_family(&seventh, &org, &link, FAMILIES, None, now(), &conn).await.unwrap_err();
        assert_eq!(e.message(), "A Families plan covers 6 people, and this one has 6. Remove someone first.");
        assert!(Membership::find_by_user_and_org(&seventh.uuid, &org.uuid, &conn).await.is_none());
    }

    /// Eight people join at once for the one place left, each on its own
    /// connection to the same database: exactly one gets in, the rest get
    /// the plan's sentence, and the family ends with six.
    #[rocket::async_test]
    async fn joins_at_once_for_the_last_place_let_one_in() {
        const AT_ONCE: u32 = 8;
        let pool = std::sync::Arc::new(DbPool::for_test_pool_of(AT_ONCE));
        let conn = pool.get().await.unwrap();
        let (org, _) = family(false, &conn).await;
        for n in 1..=4 {
            let user = person(&format!("member{n}"), &conn).await;
            member(&user, &org, MembershipType::User, MembershipStatus::Confirmed, &conn).await;
        }
        let link = FamilyLink::find(&org.uuid, &conn).await.unwrap();
        let mut joiners = Vec::new();
        for n in 0..AT_ONCE {
            joiners.push(person(&format!("joiner{n}"), &conn).await);
        }
        drop(conn);

        let start = std::sync::Arc::new(tokio::sync::Barrier::new(joiners.len()));
        let mut tasks = Vec::new();
        for joiner in joiners {
            let (pool, start, org, link) =
                (std::sync::Arc::clone(&pool), std::sync::Arc::clone(&start), org.uuid.clone(), link.clone());
            tasks.push(tokio::spawn(async move {
                let conn = pool.get().await.unwrap();
                let org = Organization::find_by_uuid(&org, &conn).await.unwrap();
                start.wait().await;
                join_family(&joiner, &org, &link, FAMILIES, None, now(), &conn)
                    .await
                    .map_err(|e| e.message().to_owned())
            }));
        }
        let mut joined = 0;
        for task in tasks {
            match task.await.unwrap() {
                Ok(Joined::New(_)) => joined += 1,
                Ok(other) => panic!("{other:?}"),
                Err(e) => {
                    assert_eq!(e, "A Families plan covers 6 people, and this one has 6. Remove someone first.");
                }
            }
        }
        assert_eq!(joined, 1);
        let conn = pool.get().await.unwrap();
        assert_eq!(Membership::people_counted(&org.uuid, &conn).await.unwrap(), 6);
        assert_eq!(FamilyLinkJoin::for_org(&org.uuid, &conn).await.len(), 1);
    }

    #[rocket::async_test]
    async fn a_familys_owners_are_offered_a_legacy_contact_until_they_name_one_or_say_no_thanks() {
        let conn = DbPool::for_test().await;
        let (org, owner) = family(false, &conn).await;
        assert!(suggest_legacy_contact(&owner.uuid, true, &conn).await.unwrap());
        assert!(!suggest_legacy_contact(&owner.uuid, false, &conn).await.unwrap(), "no families without plans");

        // Not an admin, a member, or the owner of a Business organization.
        let admin = person("admin", &conn).await;
        member(&admin, &org, MembershipType::Admin, MembershipStatus::Confirmed, &conn).await;
        let business = organization("Acme", &conn).await;
        set_plan(&business, PlanName::Business, &conn).await;
        let business_owner = person("business-owner", &conn).await;
        member(&business_owner, &business, MembershipType::Owner, MembershipStatus::Confirmed, &conn).await;
        for user in [&admin, &business_owner] {
            assert!(!suggest_legacy_contact(&user.uuid, true, &conn).await.unwrap());
        }

        // No thanks keeps it away.
        LegacyContactSuggestion::dismiss(&owner.uuid, now(), &conn).await.unwrap();
        assert!(!suggest_legacy_contact(&owner.uuid, true, &conn).await.unwrap());

        // Naming a legacy contact ends it too.
        let other = person("Ana's sister", &conn).await;
        let (other_family, _) = family(false, &conn).await;
        member(&other, &other_family, MembershipType::Owner, MembershipStatus::Confirmed, &conn).await;
        assert!(suggest_legacy_contact(&other.uuid, true, &conn).await.unwrap());
        let mut contact = EmergencyAccess::new(other.uuid.clone(), "friend@example.test".to_owned(), 0, 0, 7);
        contact.save(&conn).await.unwrap();
        assert!(!suggest_legacy_contact(&other.uuid, true, &conn).await.unwrap());
    }

    /// Who the owner's apps are, for the list of who's waiting.
    async fn owner_headers(owner: &User, conn: &DbConn) -> Headers {
        Headers {
            host: "https://127.0.0.1".to_owned(),
            device: crate::db::models::Device::new(
                crate::db::models::DeviceId::from(format!("d-{}", owner.uuid)),
                owner.uuid.clone(),
                "test".to_owned(),
                9,
            ),
            user: User::find_by_uuid(&owner.uuid, conn).await.unwrap(),
            ip: ClientIp {
                ip: "127.0.0.1".parse().unwrap(),
            },
        }
    }

    /// Someone the family removed, back with an automatic link they kept,
    /// joins waiting for a tap, even once an owner turned automatic on again
    /// after the removal: their join is recorded as one tap, and the owner's
    /// apps are told not to let them in on their own. So is someone whose
    /// removal was recorded after they joined. Someone it never removed is
    /// let in automatically, as before.
    #[rocket::async_test]
    async fn someone_the_family_removed_waits_for_a_tap_when_they_come_back_with_a_kept_link() {
        let pool = DbPool::for_test_pool_of(2);
        let conn = pool.get().await.unwrap();
        let (org, owner) = family(true, &conn).await;
        made_as(&org, FAMILY_PRESET, &conn).await;
        let keyed = async |name: &str| {
            let mut user = User::new(&format!("{name}-{}@example.test", crate::util::get_uuid()), None);
            user.name = name.to_owned();
            user.public_key = Some(format!("{name}-pub"));
            user.save(&conn).await.unwrap();
            user
        };
        let (ex, newcomer, later) = (keyed("ex-member").await, keyed("newcomer").await, keyed("later-removed").await);
        member(&ex, &org, MembershipType::User, MembershipStatus::Confirmed, &conn).await;
        let removed = Membership::find_by_user_and_org(&ex.uuid, &org.uuid, &conn).await.unwrap();
        assert!(removed.remove(Some(crate::db::models::RemovalRecord::Removed(None)), &conn).await.unwrap());
        // The removal put the link on one tap; the owner turns automatic on again.
        let mut link = FamilyLink::find(&org.uuid, &conn).await.unwrap();
        assert!(!link.automatic);
        link.automatic = true;
        link.save(&conn).await.unwrap();

        for user in [&ex, &newcomer, &later] {
            let joined =
                join_family(user, &org, &link, UNENFORCED, Some(PROOF.to_owned()), now(), &conn).await.unwrap();
            assert!(matches!(joined, Joined::New(_)));
        }
        let ex_member = Membership::find_by_user_and_org(&ex.uuid, &org.uuid, &conn).await.unwrap();
        assert!(!FamilyLinkJoin::find(&ex_member.uuid, &conn).await.unwrap().automatic, "recorded as one tap");
        // A removal recorded once they're waiting counts too.
        RemovedMember::record(&org.uuid, &later.uuid, None, false, &conn).await.unwrap();

        let pending = super::super::keykeeper_joining::pending_for_caller(
            owner_headers(&owner, &conn).await,
            pool.get().await.unwrap(),
        )
        .await
        .unwrap()
        .into_inner();
        let entry = |user: &User| {
            pending["data"].as_array().unwrap().iter().find(|e| e["userId"] == json!(user.uuid)).unwrap().clone()
        };
        assert_eq!(entry(&ex)["autoConfirm"], json!(false), "removed, back with the link");
        assert_eq!(entry(&later)["autoConfirm"], json!(false), "removed after joining");
        assert_eq!(entry(&newcomer)["autoConfirm"], json!(true), "never removed");
        assert_eq!(entry(&ex)["familyLink"]["joinProof"], PROOF);
    }

    /// A sign-up of `email` with the family's link, as the web vault sends its
    /// second step.
    fn sign_up_with_link(
        email: &str,
        org: &OrganizationId,
        token: &str,
    ) -> Json<crate::api::core::accounts::RegisterData> {
        crate::auth::signing_key_for_tests();
        let verify =
            crate::auth::encode_jwt(&crate::auth::generate_register_verify_claims(email.to_owned(), None, false));
        let kdf = json!({"kdfType": 0, "iterations": 600_000});
        Json(
            serde_json::from_value(json!({
                "email": email,
                "emailVerificationToken": verify,
                "masterPasswordAuthentication": {"kdf": kdf, "salt": email, "masterPasswordAuthenticationHash": "hash"},
                "masterPasswordUnlock": {"kdf": kdf, "salt": email, "masterKeyWrappedUserKey": "2.key"},
                "keykeeperKemPublicKey": crate::keykeeper_hybrid::stand_in::public_key(email),
                "keykeeperKemPrivateKey": crate::keykeeper_hybrid::stand_in::private_form(email),
                "keykeeperFamilyLink": {"organizationId": org, "token": token},
            }))
            .unwrap(),
        )
    }

    /// A family made as one, where plans aren't enforced (as in these tests),
    /// with its owner, and a live link the owner made.
    async fn family_made_as_one(automatic: bool, conn: &DbConn) -> (Organization, User) {
        let org = organization("Silva family", conn).await;
        made_as(&org, FAMILY_PRESET, conn).await;
        let owner = person("Rosa Silva", conn).await;
        member(&owner, &org, MembershipType::Owner, MembershipStatus::Confirmed, conn).await;
        FamilyLink::new(org.uuid.clone(), TOKEN, SEALED.to_owned(), automatic, 7, owner.uuid.clone(), None, now())
            .save(conn)
            .await
            .unwrap();
        (org, owner)
    }

    /// Signing up with the family's link makes the account in the family: a
    /// member waiting for its key, with Can edit in the link's shared folder,
    /// the join recorded with no proof yet. The browser's next join brings
    /// the proof, once.
    #[rocket::async_test]
    async fn signing_up_with_the_link_makes_the_account_in_the_family() {
        let pool = DbPool::for_test_pool_of(2);
        let conn = pool.get().await.unwrap();
        let (org, _) = family_made_as_one(true, &conn).await;
        let collection = Collection::new(org.uuid.clone(), "2.family".to_owned(), None);
        collection.save(&conn).await.unwrap();
        let mut link = FamilyLink::find(&org.uuid, &conn).await.unwrap();
        link.collection_uuid = Some(collection.uuid.clone());
        link.save(&conn).await.unwrap();

        crate::api::core::accounts::register(
            sign_up_with_link("spouse@example.test", &org.uuid, TOKEN),
            pool.get().await.unwrap(),
        )
        .await
        .unwrap();
        let spouse = User::find_by_mail("spouse@example.test", &conn).await.unwrap();
        assert!(!spouse.password_hash.is_empty());
        let in_family = Membership::find_by_user_and_org(&spouse.uuid, &org.uuid, &conn).await.unwrap();
        assert_eq!(
            (in_family.status, in_family.atype, in_family.access_all),
            (MembershipStatus::Accepted as i32, MembershipType::User as i32, false)
        );
        assert!(in_family.akey.is_empty(), "no key from the server");
        let recorded = FamilyLinkJoin::find(&in_family.uuid, &conn).await.unwrap();
        assert_eq!((recorded.proof.as_deref(), recorded.automatic), (None, true));
        assert!(CollectionUser::find_by_collection_and_user(&collection.uuid, &spouse.uuid, &conn).await.is_some());
        assert_eq!(Membership::people_counted(&org.uuid, &conn).await.unwrap(), 2);

        const LATER: &str = "bGF0ZXItbGF0ZXItbGF0ZXItbGF0ZXItbGF0ZXItbGE=";
        for proof in [PROOF, LATER] {
            let joined =
                join_family(&spouse, &org, &link, UNENFORCED, Some(proof.to_owned()), now(), &conn).await.unwrap();
            assert!(matches!(joined, Joined::Already));
        }
        let recorded = FamilyLinkJoin::find(&in_family.uuid, &conn).await.unwrap();
        assert_eq!(recorded.proof.as_deref(), Some(PROOF), "the first proof, never replaced");
        let (entry, automatic) = link_join_entry_on(false, &in_family, now(), &conn).await.unwrap();
        assert!(automatic);
        assert_eq!(entry["joinProof"], PROOF);
    }

    /// No account is made with a link that doesn't work, for an address the
    /// family invited by email, or for a family that's full: not when the
    /// first look finds it full, and not when it filled after that look,
    /// when the sign-up's own count, under the lock, refuses and writes
    /// nothing.
    #[rocket::async_test]
    async fn a_sign_up_the_link_cant_take_makes_no_account() {
        let pool = DbPool::for_test_pool_of(2);
        let conn = pool.get().await.unwrap();
        let (org, _) = family_made_as_one(false, &conn).await;
        let register = async |email: &str, token: &str| {
            crate::api::core::accounts::register(sign_up_with_link(email, &org.uuid, token), pool.get().await.unwrap())
                .await
                .unwrap_err()
                .message()
                .to_owned()
        };
        assert_eq!(register("wrong@example.test", OTHER).await, LINK_DOESNT_WORK);
        assert!(User::find_by_mail("wrong@example.test", &conn).await.is_none());

        let mut invited = User::new("invited@example.test", None);
        invited.save(&conn).await.unwrap();
        member(&invited, &org, MembershipType::User, MembershipStatus::Invited, &conn).await;
        assert_eq!(
            register("invited@example.test", TOKEN).await,
            "You have an emailed invitation to Silva family. Accept it from the email instead."
        );
        assert!(User::find_by_mail("invited@example.test", &conn).await.unwrap().password_hash.is_empty());

        // Where plans are enforced, six on Families: the owner, the
        // invitation, and three more leave one place.
        set_plan(&org, PlanName::Families, &conn).await;
        for n in 0..3 {
            member(
                &person(&format!("member{n}"), &conn).await,
                &org,
                MembershipType::User,
                MembershipStatus::Confirmed,
                &conn,
            )
            .await;
        }
        let link = SignUpLink {
            organization_id: org.uuid.clone(),
            token: TOKEN.to_owned(),
        };
        let looked = sign_up_family_on(true, &link, now(), &conn).await.unwrap();
        assert_eq!(looked.org.uuid, org.uuid);
        // The last place goes before the sign-up is saved.
        member(&person("quicker", &conn).await, &org, MembershipType::User, MembershipStatus::Confirmed, &conn).await;
        let late = User::new("late@example.test", None);
        let writes = super::super::keykeeper_recovery::SignUpWrites::of(
            &late,
            super::super::keykeeper_recovery::SignUp::Neither,
        )
        .unwrap();
        let e = sign_up(&late, &Credentials::of(&late), looked, writes, &conn).await.unwrap_err();
        assert_eq!(e.message(), "A Families plan covers 6 people, and this one has 6. Remove someone first.");
        assert!(User::find_by_mail("late@example.test", &conn).await.is_none());
        // And a look at a full family refuses first.
        let e = sign_up_family_on(true, &link, now(), &conn).await.err().unwrap();
        assert_eq!(e.message(), "A Families plan covers 6 people, and this one has 6. Remove someone first.");
    }

    /// Once someone is removed from the family, leaves it, or is revoked, its
    /// link waits for a tap until an owner turns automatic on again: a kept
    /// link, with any address, only asks. And someone it removed who deletes
    /// their account and signs up again with the same address is still
    /// someone it removed, even with automatic on again.
    #[rocket::async_test]
    async fn after_a_removal_the_link_waits_for_a_tap_whatever_account_comes_back() {
        crate::auth::signing_key_for_tests();
        let pool = DbPool::for_test_pool_of(2);
        let conn = pool.get().await.unwrap();
        let (org, owner) = family_made_as_one(true, &conn).await;
        let automatic_again = async || {
            let mut link = FamilyLink::find(&org.uuid, &conn).await.unwrap();
            assert!(!link.automatic, "one tap after the change");
            link.automatic = true;
            link.save(&conn).await.unwrap();
        };

        // Removed, left, and revoked: each puts the link on one tap.
        for how in ["removed", "left", "revoked"] {
            let mut user = User::new(&format!("{how}@example.test"), None);
            user.save(&conn).await.unwrap();
            member(&user, &org, MembershipType::User, MembershipStatus::Confirmed, &conn).await;
            let in_family = Membership::find_by_user_and_org(&user.uuid, &org.uuid, &conn).await.unwrap();
            match how {
                "removed" => {
                    in_family.remove(Some(crate::db::models::RemovalRecord::Removed(None)), &conn).await.unwrap();
                }
                "left" => {
                    in_family.remove(Some(super::super::keykeeper_offboarding::LEAVING), &conn).await.unwrap();
                }
                _ => {
                    let mut revoked = in_family;
                    assert!(revoked.revoke());
                    revoked.save(&conn).await.unwrap();
                    super::super::keykeeper_offboarding::before_revoke(
                        &revoked,
                        super::super::keykeeper_offboarding::By::Member(&owner),
                        &conn,
                    )
                    .await
                    .unwrap();
                }
            }
            automatic_again().await;
        }

        // Someone removed signs up with another address and the kept link:
        // the link waits for a tap.
        let mut evan = User::new("evan@example.test", None);
        evan.save(&conn).await.unwrap();
        member(&evan, &org, MembershipType::User, MembershipStatus::Confirmed, &conn).await;
        let removed = Membership::find_by_user_and_org(&evan.uuid, &org.uuid, &conn).await.unwrap();
        removed.remove(Some(crate::db::models::RemovalRecord::Removed(None)), &conn).await.unwrap();
        crate::api::core::accounts::register(
            sign_up_with_link("evan-again@example.test", &org.uuid, TOKEN),
            pool.get().await.unwrap(),
        )
        .await
        .unwrap();
        let second = User::find_by_mail("evan-again@example.test", &conn).await.unwrap();
        let joined = Membership::find_by_user_and_org(&second.uuid, &org.uuid, &conn).await.unwrap();
        assert!(!FamilyLinkJoin::find(&joined.uuid, &conn).await.unwrap().automatic);
        automatic_again().await;

        // With automatic on again, Evan deletes his account and signs up with
        // the same address: still someone the family removed.
        evan.delete(&conn).await.unwrap();
        crate::api::core::accounts::register(
            sign_up_with_link("evan@example.test", &org.uuid, TOKEN),
            pool.get().await.unwrap(),
        )
        .await
        .unwrap();
        let reborn = User::find_by_mail("evan@example.test", &conn).await.unwrap();
        let back = Membership::find_by_user_and_org(&reborn.uuid, &org.uuid, &conn).await.unwrap();
        assert!(!FamilyLinkJoin::find(&back.uuid, &conn).await.unwrap().automatic, "recorded as one tap");
        assert!(!link_join_entry_on(false, &back, now(), &conn).await.unwrap().1, "never let in on its own");
    }

    /// A family's link kept in the browser never goes with an emailed
    /// invitation's sign-up: an owner invited by email to the same family
    /// signs up with the invitation, and someone invited to another
    /// organization isn't put in the family.
    #[rocket::async_test]
    async fn an_invitations_sign_up_never_takes_a_familys_link() {
        crate::auth::signing_key_for_tests();
        let pool = DbPool::for_test_pool_of(2);
        let conn = pool.get().await.unwrap();
        let (family, _) = family_made_as_one(false, &conn).await;
        let work = organization("Acme Corp", &conn).await;
        let kdf = json!({"kdfType": 0, "iterations": 600_000});
        for (email, org, atype) in [
            ("co-owner@example.test", &family, MembershipType::Owner),
            ("worker@acme.example.test", &work, MembershipType::User),
        ] {
            let mut invited = User::new(email, None);
            invited.save(&conn).await.unwrap();
            let mut place = Membership::new(invited.uuid.clone(), org.uuid.clone(), None);
            place.atype = atype as i32;
            place.status = MembershipStatus::Invited as i32;
            place.save(&conn).await.unwrap();
            let claims = crate::auth::generate_invite_claims(
                invited.uuid.clone(),
                invited.email.clone(),
                org.uuid.clone(),
                place.uuid.clone(),
                Some("rosa@example.test".to_owned()),
                120,
            )
            .unwrap();
            let signed_up = crate::api::core::accounts::register(
                Json(
                    serde_json::from_value(json!({
                        "email": email,
                        "organizationUserId": place.uuid,
                        "token": crate::auth::encode_jwt(&claims),
                        "masterPasswordAuthentication": {"kdf": kdf, "salt": email, "masterPasswordAuthenticationHash": "hash"},
                        "masterPasswordUnlock": {"kdf": kdf, "salt": email, "masterKeyWrappedUserKey": "2.key"},
                        "keykeeperKemPublicKey": crate::keykeeper_hybrid::stand_in::public_key(email),
                        "keykeeperKemPrivateKey": crate::keykeeper_hybrid::stand_in::private_form(email),
                        "keykeeperFamilyLink": {"organizationId": family.uuid, "token": TOKEN},
                    }))
                    .unwrap(),
                ),
                pool.get().await.unwrap(),
            )
            .await;
            assert!(signed_up.is_ok(), "{email}: {:?}", signed_up.err().map(|e| e.message().to_owned()));
        }
        let worker = User::find_by_mail("worker@acme.example.test", &conn).await.unwrap();
        assert!(Membership::find_by_user_and_org(&worker.uuid, &family.uuid, &conn).await.is_none());
        assert!(FamilyLinkJoin::for_org(&family.uuid, &conn).await.is_empty());
    }

    /// A sign-up with the link that's refused leaves an invitation waiting
    /// for the address as it was: the server's invitation, and the
    /// organization's place, still invited. One that's saved takes the
    /// server's invitation with it.
    #[rocket::async_test]
    async fn a_refused_sign_up_with_the_link_leaves_invitations_as_they_were() {
        let pool = DbPool::for_test_pool_of(2);
        let conn = pool.get().await.unwrap();
        let (org, _) = family_made_as_one(false, &conn).await;

        // As inviting by email leaves it on a server that sends no email.
        crate::db::models::Invitation::new("sofia-invited@example.test").save(&conn).await.unwrap();
        let mut invited = User::new("sofia-invited@example.test", None);
        invited.save(&conn).await.unwrap();
        member(&invited, &org, MembershipType::Owner, MembershipStatus::Invited, &conn).await;
        let refused = crate::api::core::accounts::register(
            sign_up_with_link("sofia-invited@example.test", &org.uuid, TOKEN),
            pool.get().await.unwrap(),
        )
        .await;
        assert!(refused.is_err());
        assert!(User::find_by_mail("sofia-invited@example.test", &conn).await.unwrap().password_hash.is_empty());
        let place = Membership::find_by_user_and_org(&invited.uuid, &org.uuid, &conn).await.unwrap();
        assert_eq!(place.status, MembershipStatus::Invited as i32);
        assert!(crate::db::models::Invitation::find_by_mail("sofia-invited@example.test", &conn).await.is_some());

        // The operator's invitation of an address, taken by a sign-up with
        // the link once it's saved.
        crate::db::models::Invitation::new("operator-invited@example.test").save(&conn).await.unwrap();
        let mut skeleton = User::new("operator-invited@example.test", None);
        skeleton.save(&conn).await.unwrap();
        crate::api::core::accounts::register(
            sign_up_with_link("operator-invited@example.test", &org.uuid, TOKEN),
            pool.get().await.unwrap(),
        )
        .await
        .unwrap();
        assert!(crate::db::models::Invitation::find_by_mail("operator-invited@example.test", &conn).await.is_none());
        assert!(Membership::find_by_user_and_org(&skeleton.uuid, &org.uuid, &conn).await.is_some());
    }

    /// A family made with New organization, where plans are enforced, starts
    /// its trial on Families: six people and no company features from its
    /// first day. A plan anyone paid for or the operator set is left as it
    /// is.
    #[rocket::async_test]
    async fn a_familys_trial_is_on_families_from_its_first_day() {
        let conn = DbPool::for_test().await;
        let new_family = organization("Okafor family", &conn).await;
        made_as(&new_family, FAMILY_PRESET, &conn).await;
        let whose = PlanOwner::Organization(new_family.uuid.clone());
        crate::db::models::start_trial_at(&whose, now(), 30, &conn).await.unwrap();
        let plan = plan_at(&whose, None, now(), &conn).await.unwrap();
        assert!(plan.is_family());
        assert_eq!((plan.people_limit(), plan.company_features()), (Some(6), false));

        let set_by_hand = organization("Set by the operator", &conn).await;
        set_plan(&set_by_hand, PlanName::Business, &conn).await;
        made_as(&set_by_hand, FAMILY_PRESET, &conn).await;
        let whose = PlanOwner::Organization(set_by_hand.uuid.clone());
        crate::db::models::start_trial_at(&whose, now(), 30, &conn).await.unwrap();
        assert!(!plan_at(&whose, None, now(), &conn).await.unwrap().is_family());
    }

    /// The join page's question and joining are limited by address, as the
    /// server's other questions asked without signing in are.
    #[rocket::async_test]
    async fn the_join_page_is_limited_by_address() {
        let pool = DbPool::for_test_pool_of(1);
        let (org, _) = family_made_as_one(false, &pool.get().await.unwrap()).await;
        let ip = ClientIp {
            ip: "198.51.100.77".parse().unwrap(),
        };
        let mut answers = Vec::new();
        for _ in 0..=CONFIG.unauthenticated_ratelimit_max_burst() {
            let data = Json(LinkData {
                organization_id: org.uuid.clone(),
                token: TOKEN.to_owned(),
            });
            let answer = link_info(
                data,
                ClientIp {
                    ip: ip.ip,
                },
                pool.get().await.unwrap(),
            )
            .await;
            answers.push(answer.map(|_| 200).unwrap_or_else(|e| e.status_code()));
        }
        assert_eq!(answers.first(), Some(&200));
        assert_eq!(answers.last(), Some(&429), "{answers:?}");
    }
}

/// One account joining, or people signing up, at the same moment, on each
/// database PassBundle builds.
#[cfg(test)]
mod at_once {
    use std::sync::Arc;

    use chrono::TimeDelta;

    use super::*;
    use crate::db::{
        DbPool,
        models::{Billed, Plan, PlanName, PlanWrite, SetBy, Standing},
    };

    const TOKEN: &str = "dGhpcnR5LXR3byBieXRlcyBvZiBhIHRlc3QgdG9rZW4";
    const SEALED: &str = "2.AAAAAAAAAAAAAAAAAAAAAA==|c2VhbGVk|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const FULL: &str = "A Families plan covers 6 people, and this one has 6. Remove someone first.";

    async fn person(name: &str, conn: &DbConn) -> User {
        let mut user = User::new(&format!("{name}-{}@example.test", crate::util::get_uuid()), None);
        user.save(conn).await.unwrap();
        user
    }

    async fn member(user: &User, org: &Organization, atype: MembershipType, conn: &DbConn) {
        let mut member = Membership::new(user.uuid.clone(), org.uuid.clone(), None);
        member.atype = atype as i32;
        member.status = MembershipStatus::Confirmed as i32;
        member.save(conn).await.unwrap();
    }

    /// A family on Families with its owner and `others`, and a live link.
    async fn family(others: usize, conn: &DbConn) -> (Organization, FamilyLink) {
        let org = Organization::new("Rivera family".to_owned(), "billing@example.test", None, None);
        org.save(conn).await.unwrap();
        let write = PlanWrite {
            plan: PlanName::Families,
            free_until: None,
            free_why: None,
            standing: Standing::Until,
            until: Some(Utc::now().naive_utc() + TimeDelta::days(30)),
            renews: false,
            billed: Billed::ByHand,
        };
        Plan::set(&PlanOwner::Organization(org.uuid.clone()), write, SetBy::Operator, conn).await.unwrap().unwrap();
        let owner = person("owner", conn).await;
        member(&owner, &org, MembershipType::Owner, conn).await;
        for n in 0..others {
            member(&person(&format!("member{n}"), conn).await, &org, MembershipType::User, conn).await;
        }
        let link = FamilyLink::new(
            org.uuid.clone(),
            TOKEN,
            SEALED.to_owned(),
            false,
            7,
            owner.uuid.clone(),
            None,
            Utc::now().naive_utc(),
        );
        link.save(conn).await.unwrap();
        (org, link)
    }

    /// One account joins with the link five times at once, each on its own
    /// connection: one join gets in, the others are told they're in already,
    /// never an error, and the account has one membership, one join record,
    /// and one place.
    async fn one_accounts_joins_at_once_take_one_place(pool: DbPool) {
        const AT_ONCE: usize = 5;
        let pool = Arc::new(pool);
        let conn = pool.get().await.unwrap();
        let (org, link) = family(0, &conn).await;
        let outsider = person("outsider", &conn).await;
        drop(conn);

        let start = Arc::new(tokio::sync::Barrier::new(AT_ONCE));
        let mut tasks = Vec::new();
        for _ in 0..AT_ONCE {
            let (pool, start, org_id, link, outsider_id) =
                (Arc::clone(&pool), Arc::clone(&start), org.uuid.clone(), link.clone(), outsider.uuid.clone());
            tasks.push(tokio::spawn(async move {
                let conn = pool.get().await.unwrap();
                let org = Organization::find_by_uuid(&org_id, &conn).await.unwrap();
                let outsider = User::find_by_uuid(&outsider_id, &conn).await.unwrap();
                start.wait().await;
                join_family(&outsider, &org, &link, FamilyLimit::of(6), None, Utc::now().naive_utc(), &conn)
                    .await
                    .map_err(|e| e.message().to_owned())
            }));
        }
        let mut answers = Vec::new();
        for task in tasks {
            answers.push(task.await.unwrap());
        }
        assert_eq!(answers.iter().filter(|a| matches!(a, Ok(Joined::New(_)))).count(), 1, "{answers:?}");
        assert!(answers.iter().all(|a| matches!(a, Ok(Joined::New(_) | Joined::Already))), "{answers:?}");
        let conn = pool.get().await.unwrap();
        assert_eq!(Membership::people_counted(&org.uuid, &conn).await.unwrap(), 2);
        let theirs: Vec<_> = Membership::find_by_org(&org.uuid, &conn)
            .await
            .into_iter()
            .filter(|m| m.user_uuid == outsider.uuid)
            .collect();
        assert_eq!(theirs.len(), 1);
        assert_eq!(theirs[0].status, MembershipStatus::Accepted as i32);
        assert_eq!(FamilyLinkJoin::for_org(&org.uuid, &conn).await.len(), 1);
    }

    crate::on_each_database!(one_accounts_joins, 6, one_accounts_joins_at_once_take_one_place);

    /// Six people sign up with the link at once for the family's last place,
    /// each on its own connection: exactly one account is made, in the
    /// family, and the others are refused with the plan's sentence and leave
    /// no account behind.
    async fn sign_ups_at_once_for_the_last_place_make_one_account(pool: DbPool) {
        const AT_ONCE: usize = 6;
        let pool = Arc::new(pool);
        let conn = pool.get().await.unwrap();
        let (org, _) = family(4, &conn).await;
        drop(conn);

        let start = Arc::new(tokio::sync::Barrier::new(AT_ONCE));
        let mut tasks = Vec::new();
        let emails: Vec<String> =
            (0..AT_ONCE).map(|n| format!("joiner{n}-{}@example.test", crate::util::get_uuid())).collect();
        for email in emails.clone() {
            let (pool, start, org_id) = (Arc::clone(&pool), Arc::clone(&start), org.uuid.clone());
            tasks.push(tokio::spawn(async move {
                let conn = pool.get().await.unwrap();
                let link = SignUpLink {
                    organization_id: org_id,
                    token: TOKEN.to_owned(),
                };
                let user = User::new(&email, None);
                start.wait().await;
                let family = sign_up_family_on(true, &link, Utc::now().naive_utc(), &conn).await;
                match family {
                    Ok(family) => {
                        let writes = super::super::keykeeper_recovery::SignUpWrites::of(
                            &user,
                            super::super::keykeeper_recovery::SignUp::Neither,
                        )
                        .unwrap();
                        sign_up(&user, &Credentials::of(&user), family, writes, &conn).await
                    }
                    Err(e) => Err(e),
                }
                .map_err(|e| e.message().to_owned())
            }));
        }
        let mut answers = Vec::new();
        for task in tasks {
            answers.push(task.await.unwrap());
        }
        assert_eq!(answers.iter().filter(|a| a.is_ok()).count(), 1, "{answers:?}");
        assert!(answers.iter().all(|a| a.as_ref().is_ok() || a == &Err(FULL.to_owned())), "{answers:?}");
        let conn = pool.get().await.unwrap();
        assert_eq!(Membership::people_counted(&org.uuid, &conn).await.unwrap(), 6);
        let mut made = 0;
        for email in &emails {
            if let Some(user) = User::find_by_mail(email, &conn).await {
                made += 1;
                assert!(Membership::find_by_user_and_org(&user.uuid, &org.uuid, &conn).await.is_some());
            }
        }
        assert_eq!(made, 1, "no account outside the family");
    }

    crate::on_each_database!(sign_ups_for_the_last_place, 6, sign_ups_at_once_for_the_last_place_make_one_account);
}
