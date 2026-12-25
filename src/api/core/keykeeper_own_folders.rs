// Keykeeper: each member's own folder (DESIGN.md, "Work and personal", "Each
// member's own folder", in the meta repo; the owner's D57.2). Where an
// organization keeps items out of Personal (upstream's "Remove individual
// vault", which the Business preset turns on), every member it binds gets a
// shared folder of the organization that's theirs: they can edit there, no
// grant goes to anyone else, and the organization's owners and admins see it
// as they see every folder. It stays with the organization when they leave.
//
// The folder's name is encrypted with the organization's key, which the
// server never has, so an app holding the key names it. Upstream's apps
// already send one with every confirm (`defaultUserCollectionName`, upstream's
// "My items"): the server makes the folder as it confirms the member
// (`make_at_confirm`). For anyone a confirm didn't give one (the policy
// turned on later, an MSP's default reaching existing members, someone moved
// from admin to member, a folder that couldn't be saved), the server lists
// them to the organization's owners and admins (`missing`), whose apps make
// each (`make_own_folder`) in the background, as they let people in.
//
// Upstream's apps see the folder as a "default user collection" (type 1),
// named by its member's email to everyone but them (Collection::to_json,
// hide_own_email).

use std::{collections::HashSet, net::IpAddr};

use rocket::{Route, http::Status, serde::json::Json};
use serde_json::{Value, json};

use super::{keykeeper_folder_looks::valid_look, log_event};
use crate::{
    api::{ApiResult, JsonResult},
    auth::{AdminHeaders, Headers},
    db::{
        DbConn,
        models::{
            Collection, CollectionId, EventType, Membership, MembershipId, MembershipStatus, MembershipType,
            OrgMemberHealth, OrganizationId, User, UserId, exempt_from_member_policies,
            keykeeper_folder_permissions::Grid, msp_name_of, removes_individual_vault,
        },
    },
};

pub fn routes() -> Vec<Route> {
    routes![own_folders_missing, make_own_folder]
}

/// What an organization's invitation says about it: whether its admins see
/// members' own passwords' numbers ("Members' own passwords"), and for a
/// work account (one with "Remove individual vault" on), that it is one and
/// which MSP, for an MSP's client (DESIGN.md, "Saying plainly what's the
/// company's"). Every sender of an organization's invitation asks this.
pub async fn invite_notes(org_id: &OrganizationId, conn: &DbConn) -> ApiResult<crate::mail::InviteNotes> {
    let work_account = removes_individual_vault(org_id, conn).await;
    Ok(crate::mail::InviteNotes {
        member_health: OrgMemberHealth::enabled(org_id, conn).await?,
        work_account,
        msp_name: if work_account {
            msp_name_of(org_id, conn).await
        } else {
            None
        },
    })
}

/// Whether a membership should have a folder of its own: confirmed, in an
/// organization with "Remove individual vault" on, which binds them (not an
/// owner, an admin, or an MSP's staff: exempt_from_member_policies).
pub async fn needs_own_folder(member: &Membership, conn: &DbConn) -> bool {
    member.status == MembershipStatus::Confirmed as i32
        && removes_individual_vault(&member.org_uuid, conn).await
        && !exempt_from_member_policies(member, conn).await
}

/// Who made a folder, for the organization's event log.
#[derive(Clone, Copy)]
struct Maker<'a> {
    user: &'a UserId,
    device_type: i32,
    ip: &'a IpAddr,
}

/// Makes a member's own folder with this name, unless they have one: the
/// folder, with the membership and its email; their grant, Can edit; the
/// organization's "collection created" event. Two apps making it at once make
/// one: the folder's membership is unique, so the second save is refused, and
/// the first one's folder is answered. Returns the folder and whether this
/// call made it. The caller checks that they need one (needs_own_folder) and
/// that the name is encrypted (valid_look).
async fn make(member: &Membership, name: &str, maker: Maker<'_>, conn: &DbConn) -> ApiResult<(CollectionId, bool)> {
    if let Some(existing) = Collection::find_own_by_member(&member.uuid, conn).await {
        return Ok((existing.uuid, false));
    }
    let Some(user) = User::find_by_uuid(&member.user_uuid, conn).await else {
        err!("The member's account wasn't found.")
    };
    let mut folder = Collection::new(member.org_uuid.clone(), name.to_owned(), None);
    folder.keykeeper_own_member = Some(member.uuid.clone());
    folder.keykeeper_own_email = Some(user.email);
    // Can edit, as a preset grant (keykeeper_folder_permissions.rs): see,
    // create, edit, delete, share, print, and view item history. Not manage,
    // so they can't add anyone to it. Saved with the folder, both or neither.
    if let Err(e) = folder.save_own_folder(&member.user_uuid, &Grid::preset(false, false, false), conn).await {
        if let Some(existing) = Collection::find_own_by_member(&member.uuid, conn).await {
            return Ok((existing.uuid, false));
        }
        return Err(e);
    }
    log_event(
        EventType::CollectionCreated,
        &folder.uuid,
        &member.org_uuid,
        maker.user,
        maker.device_type,
        maker.ip,
        conn,
    )
    .await;
    Ok((folder.uuid, true))
}

/// At a confirm: makes the member's own folder with the name the confirming
/// app sent, where they need one. Nothing without a name, or with one that
/// isn't encrypted. Never fails the confirm: a folder that couldn't be made
/// is logged, and an owner's or admin's app makes it later (`missing`).
pub async fn make_at_confirm(member: &Membership, name: Option<&str>, headers: &AdminHeaders, conn: &DbConn) {
    let Some(name) = name.filter(|n| valid_look(n)) else {
        return;
    };
    if !needs_own_folder(member, conn).await {
        return;
    }
    let maker = Maker {
        user: &headers.user.uuid,
        device_type: headers.device.atype,
        ip: &headers.ip.ip,
    };
    if let Err(e) = make(member, name, maker, conn).await {
        error!("Couldn't make the own folder of member {}: {e:?}", member.uuid);
    }
}

/// Whether someone is a confirmed owner or admin of the organization (an
/// MSP's staff included, where that's their role in it).
async fn owner_or_admin(org_id: &OrganizationId, user: &UserId, conn: &DbConn) -> bool {
    Membership::find_by_user_and_org(user, org_id, conn)
        .await
        .is_some_and(|m| m.status == MembershipStatus::Confirmed as i32 && m.atype >= MembershipType::Admin)
}

/// The members who should have a folder of their own and don't, in every
/// organization where the caller is a confirmed owner or admin, for their
/// apps to make (`make_own_folder`). Nobody else is listed to anyone.
async fn missing(user: &UserId, conn: &DbConn) -> Vec<Value> {
    let mut data = Vec::new();
    for mine in Membership::find_confirmed_by_user(user, conn).await {
        if mine.atype < MembershipType::Admin || !removes_individual_vault(&mine.org_uuid, conn).await {
            continue;
        }
        let have: HashSet<MembershipId> =
            Collection::own_members_of_org(&mine.org_uuid, conn).await.into_iter().collect();
        for member in Membership::find_confirmed_by_org(&mine.org_uuid, conn).await {
            if have.contains(&member.uuid) || exempt_from_member_policies(&member, conn).await {
                continue;
            }
            let email = User::find_by_uuid(&member.user_uuid, conn).await.map(|u| u.email).unwrap_or_default();
            data.push(json!({
                "organizationId": member.org_uuid,
                "memberId": member.uuid,
                "email": email,
            }));
        }
    }
    data
}

#[get("/keykeeper/own-folders/missing")]
async fn own_folders_missing(headers: Headers, conn: DbConn) -> JsonResult {
    let data = missing(&headers.user.uuid, &conn).await;
    Ok(Json(json!({ "object": "list", "data": data, "continuationToken": null })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OwnFolderData {
    /// The folder's name, encrypted with the organization's key (upstream's
    /// "My items", as the confirm sends it).
    name: String,
}

/// Makes a member's own folder, for the organization's owners and admins;
/// everyone else gets "not found", never 401 or 403, which sign the web vault
/// out. A member who doesn't need one, and a name that isn't encrypted, get
/// 400. A member who has one gets it back (`created: false`).
#[post("/keykeeper/organizations/<org_id>/users/<member_id>/own-folder", data = "<data>")]
async fn make_own_folder(
    org_id: OrganizationId,
    member_id: MembershipId,
    data: Json<OwnFolderData>,
    headers: Headers,
    conn: DbConn,
) -> JsonResult {
    if !owner_or_admin(&org_id, &headers.user.uuid, &conn).await {
        err_code!("Organization not found", Status::NotFound.code)
    }
    let Some(member) = Membership::find_by_uuid_and_org(&member_id, &org_id, &conn).await else {
        err_code!("Member not found", Status::NotFound.code)
    };
    if !needs_own_folder(&member, &conn).await {
        let email = User::find_by_uuid(&member.user_uuid, &conn).await.map(|u| u.email).unwrap_or_default();
        err!(format!("{email} doesn't need a folder of their own here."))
    }
    let name = data.into_inner().name;
    if !valid_look(&name) {
        err!("A folder's name must be encrypted with its organization's key.")
    }
    let maker = Maker {
        user: &headers.user.uuid,
        device_type: headers.device.atype,
        ip: &headers.ip.ip,
    };
    let (id, created) = make(&member, &name, maker, &conn).await?;
    Ok(Json(json!({ "id": id, "created": created })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        api::{WS_USERS, core::organizations::confirm_invite_named},
        auth::ClientIp,
        db::{
            DbPool,
            models::{
                CollectionUser, Device, DeviceId, Msp, MspClient, MspMembership, OrgPolicy, OrgPolicyType, Organization,
            },
        },
    };

    const NAME: &str = "2.aXY=|Y3Q=|bWFj";

    async fn person(name: &str, conn: &DbConn) -> User {
        let mut user = User::new(&format!("{name}@example.test"), None);
        // A hybrid key in the form the server takes, which organization keys
        // are wrapped to (keykeeper_hybrid).
        user.keykeeper_kem_public_key = Some(crate::keykeeper_hybrid::stand_in::public_key(name));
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

    async fn business(policy_on: bool, conn: &DbConn) -> Organization {
        let org = Organization::new("Harbor Dental".to_owned(), "billing@example.test", None, None);
        org.save(conn).await.unwrap();
        if policy_on {
            OrgPolicy::new(org.uuid.clone(), OrgPolicyType::PersonalOwnership, true, "{}".to_owned())
                .save(conn)
                .await
                .unwrap();
        }
        org
    }

    fn maker(user: &User) -> Maker<'_> {
        static IP: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        Maker {
            user: &user.uuid,
            device_type: 0,
            ip: &IP,
        }
    }

    async fn headers(user: &User, org: &Organization, conn: &DbConn) -> AdminHeaders {
        AdminHeaders {
            host: "https://127.0.0.1".to_owned(),
            device: Device::new(
                DeviceId::from(format!("device-{}", user.uuid)),
                user.uuid.clone(),
                "test".to_owned(),
                9,
            ),
            user: User::find_by_uuid(&user.uuid, conn).await.unwrap(),
            membership_type: MembershipType::Owner,
            ip: ClientIp {
                ip: "127.0.0.1".parse().unwrap(),
            },
            org_id: org.uuid.clone(),
            custom_permissions: None,
        }
    }

    /// Someone who accepted, confirmed by the owner's app with upstream's
    /// route's own code and the folder's name the app sent, or none.
    async fn confirmed(
        owner: &User,
        org: &Organization,
        name: &str,
        atype: MembershipType,
        folder_name: Option<&str>,
        conn: &DbConn,
    ) -> Membership {
        let user = person(name, conn).await;
        let mut member = Membership::new(user.uuid.clone(), org.uuid.clone(), None);
        member.atype = atype as i32;
        member.status = MembershipStatus::Accepted as i32;
        member.save(conn).await.unwrap();
        let nt: crate::api::Notify<'_> = (&*WS_USERS).into();
        let headers = headers(owner, org, conn).await;
        let key = crate::keykeeper_hybrid::stand_in::wrap(&user.keykeeper_kem_public_key.unwrap());
        confirm_invite_named(&org.uuid, &member.uuid, &key, folder_name, &headers, conn, &nt).await.unwrap();
        Membership::find_by_uuid(&member.uuid, conn).await.unwrap()
    }

    #[rocket::async_test]
    async fn a_confirm_makes_the_folder_with_the_name_the_app_sent() {
        let conn = DbPool::for_test().await;
        let org = business(true, &conn).await;
        let owner = person("owner", &conn).await;
        join(&owner, &org, MembershipType::Owner, &conn).await;

        let ana = confirmed(&owner, &org, "ana", MembershipType::User, Some(NAME), &conn).await;
        let folder = Collection::find_own_by_member(&ana.uuid, &conn).await.expect("her own folder");
        assert_eq!(folder.name, NAME);
        assert_eq!(folder.keykeeper_own_email.as_deref(), Some("ana@example.test"));

        // No name, or one that isn't encrypted: no folder, and the confirm
        // still goes through; she's listed as missing one instead.
        let bo = confirmed(&owner, &org, "bo", MembershipType::User, None, &conn).await;
        assert_eq!(bo.status, MembershipStatus::Confirmed as i32);
        assert!(Collection::find_own_by_member(&bo.uuid, &conn).await.is_none());
        let cy = confirmed(&owner, &org, "cy", MembershipType::User, Some("My items"), &conn).await;
        assert!(Collection::find_own_by_member(&cy.uuid, &conn).await.is_none());
        let ids: Vec<Value> = missing(&owner.uuid, &conn).await.into_iter().map(|r| r["memberId"].clone()).collect();
        assert!(ids.contains(&json!(bo.uuid)) && ids.contains(&json!(cy.uuid)) && !ids.contains(&json!(ana.uuid)));

        // An admin the owner confirms is exempt: none.
        let dee = confirmed(&owner, &org, "dee", MembershipType::Admin, Some(NAME), &conn).await;
        assert!(Collection::find_own_by_member(&dee.uuid, &conn).await.is_none());

        // An organization without the policy: none.
        let family = business(false, &conn).await;
        join(&owner, &family, MembershipType::Owner, &conn).await;
        let eve = confirmed(&owner, &family, "eve", MembershipType::User, Some(NAME), &conn).await;
        assert!(Collection::find_own_by_member(&eve.uuid, &conn).await.is_none());
    }

    // DESIGN.md, "Saying plainly what's the company's": every invitation
    // says when the account is a work account, and names an MSP's client's
    // MSP, only where "Remove individual vault" is on.
    #[rocket::async_test]
    async fn an_invitation_names_a_work_account_and_its_msp() {
        let conn = DbPool::for_test().await;
        let family = business(false, &conn).await;
        let notes = invite_notes(&family.uuid, &conn).await.unwrap();
        assert!(!notes.work_account && notes.msp_name.is_none());

        let own = business(true, &conn).await;
        let notes = invite_notes(&own.uuid, &conn).await.unwrap();
        assert!(notes.work_account && notes.msp_name.is_none());

        let msp = Msp::new("Northwind IT".to_owned());
        msp.insert(&conn).await.unwrap();
        let client_of = |org: &Organization| MspClient {
            org_uuid: org.uuid.clone(),
            msp_uuid: msp.uuid.clone(),
            created_at: chrono::Utc::now().naive_utc(),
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
        };
        let client = business(true, &conn).await;
        client_of(&client).insert(&conn).await.unwrap();
        let notes = invite_notes(&client.uuid, &conn).await.unwrap();
        assert!(notes.work_account);
        assert_eq!(notes.msp_name.as_deref(), Some("Northwind IT"));

        // An MSP's client without the policy: neither.
        let other_client = business(false, &conn).await;
        client_of(&other_client).insert(&conn).await.unwrap();
        let notes = invite_notes(&other_client.uuid, &conn).await.unwrap();
        assert!(!notes.work_account && notes.msp_name.is_none());
    }

    #[rocket::async_test]
    async fn only_members_the_policy_binds_need_one() {
        let conn = DbPool::for_test().await;
        let org = business(true, &conn).await;
        let ana = join(&person("ana", &conn).await, &org, MembershipType::User, &conn).await;
        let owner = join(&person("owner", &conn).await, &org, MembershipType::Owner, &conn).await;
        let admin = join(&person("admin", &conn).await, &org, MembershipType::Admin, &conn).await;
        let tech = join(&person("tech", &conn).await, &org, MembershipType::User, &conn).await;
        let msp = Msp::new("Northwind IT".to_owned());
        msp.insert(&conn).await.unwrap();
        MspMembership::new(tech.uuid.clone(), msp.uuid.clone()).insert(&conn).await.unwrap();
        assert!(needs_own_folder(&ana, &conn).await);
        assert!(!needs_own_folder(&owner, &conn).await);
        assert!(!needs_own_folder(&admin, &conn).await);
        assert!(!needs_own_folder(&tech, &conn).await);

        let mut invited = join(&person("bo", &conn).await, &org, MembershipType::User, &conn).await;
        invited.status = MembershipStatus::Accepted as i32;
        assert!(!needs_own_folder(&invited, &conn).await);

        let family = business(false, &conn).await;
        let cy = join(&person("cy", &conn).await, &family, MembershipType::User, &conn).await;
        assert!(!needs_own_folder(&cy, &conn).await);
    }

    #[rocket::async_test]
    async fn a_folder_is_made_once_and_only_its_member_gets_a_grant() {
        let conn = DbPool::for_test().await;
        let org = business(true, &conn).await;
        let owner_user = person("owner", &conn).await;
        join(&owner_user, &org, MembershipType::Owner, &conn).await;
        let ana_user = person("ana", &conn).await;
        let ana = join(&ana_user, &org, MembershipType::User, &conn).await;
        // A coworker, who gets nothing in it.
        join(&person("bo", &conn).await, &org, MembershipType::User, &conn).await;

        let (id, created) = make(&ana, NAME, maker(&owner_user), &conn).await.unwrap();
        assert!(created);
        // Again, as a second app would: the same folder, not another.
        let (again, created_again) = make(&ana, NAME, maker(&owner_user), &conn).await.unwrap();
        assert_eq!((again, created_again), (id.clone(), false));

        let folder = Collection::find_by_uuid(&id, &conn).await.unwrap();
        assert!(folder.is_own_folder_of(&ana.uuid));
        assert_eq!(folder.keykeeper_own_email.as_deref(), Some("ana@example.test"));
        assert_eq!(folder.name, NAME);
        let grants: Vec<UserId> =
            CollectionUser::find_by_collection(&id, &conn).await.into_iter().map(|g| g.user_uuid).collect();
        assert_eq!(grants, vec![ana_user.uuid.clone()]);
        let grant = CollectionUser::find_by_collection_and_user(&id, &ana_user.uuid, &conn).await.unwrap();
        assert!(!grant.read_only && !grant.hide_passwords && !grant.manage);

        // A second folder for the same membership is refused by the database.
        let mut second = Collection::new(org.uuid.clone(), NAME.to_owned(), None);
        second.keykeeper_own_member = Some(ana.uuid.clone());
        second.keykeeper_own_email = Some("ana@example.test".to_owned());
        assert!(second.save(&conn).await.is_err());
    }

    /// Everyone who reaches a new own folder hears of it: its member, and an
    /// admin with every folder, whose apps sync only when their revision
    /// moves on.
    #[rocket::async_test]
    async fn a_new_own_folder_moves_on_the_revision_of_everyone_who_reaches_it() {
        let conn = DbPool::for_test().await;
        let org = business(true, &conn).await;
        let owner_user = person("owner", &conn).await;
        join(&owner_user, &org, MembershipType::Owner, &conn).await;
        let admin_user = person("admin", &conn).await;
        let mut admin = join(&admin_user, &org, MembershipType::Admin, &conn).await;
        admin.access_all = true;
        admin.save(&conn).await.unwrap();
        let ana_user = person("ana", &conn).await;
        let ana = join(&ana_user, &org, MembershipType::User, &conn).await;
        let revision = async |user: &User| User::find_by_uuid(&user.uuid, &conn).await.unwrap().updated_at;
        let (admin_before, ana_before) = (revision(&admin_user).await, revision(&ana_user).await);
        std::thread::sleep(std::time::Duration::from_millis(5));
        make(&ana, NAME, maker(&owner_user), &conn).await.unwrap();
        assert!(revision(&admin_user).await > admin_before, "the admin with every folder");
        assert!(revision(&ana_user).await > ana_before, "its member");
    }

    #[rocket::async_test]
    async fn a_folder_whose_grant_cant_be_saved_isnt_made_at_all() {
        let conn = DbPool::for_test().await;
        let org = business(true, &conn).await;
        let ana = join(&person("ana", &conn).await, &org, MembershipType::User, &conn).await;
        let mut folder = Collection::new(org.uuid.clone(), NAME.to_owned(), None);
        folder.keykeeper_own_member = Some(ana.uuid.clone());
        folder.keykeeper_own_email = Some("ana@example.test".to_owned());
        // A grant to someone who isn't there, which the database refuses.
        let nobody = UserId::from("nobody".to_owned());
        let grid = Grid::preset(false, false, false);
        assert!(folder.save_own_folder(&nobody, &grid, &conn).await.is_err());
        // Nothing is left to count as her folder: the next app makes it.
        assert!(Collection::find_own_by_member(&ana.uuid, &conn).await.is_none());
        assert!(
            make(&ana, NAME, maker(&User::find_by_uuid(&ana.user_uuid, &conn).await.unwrap()), &conn).await.unwrap().1
        );
    }

    #[rocket::async_test]
    async fn the_list_of_who_is_missing_one_goes_to_owners_and_admins_only() {
        let conn = DbPool::for_test().await;
        let org = business(true, &conn).await;
        let owner_user = person("owner", &conn).await;
        join(&owner_user, &org, MembershipType::Owner, &conn).await;
        let admin_user = person("admin", &conn).await;
        join(&admin_user, &org, MembershipType::Admin, &conn).await;
        let ana_user = person("ana", &conn).await;
        let ana = join(&ana_user, &org, MembershipType::User, &conn).await;
        let bo_user = person("bo", &conn).await;
        let bo = join(&bo_user, &org, MembershipType::User, &conn).await;

        let listed = |rows: Vec<Value>| -> Vec<String> {
            let mut ids: Vec<String> = rows.iter().map(|r| r["memberId"].as_str().unwrap().to_owned()).collect();
            ids.sort();
            ids
        };
        let mut both = vec![ana.uuid.to_string(), bo.uuid.to_string()];
        both.sort();
        assert_eq!(listed(missing(&owner_user.uuid, &conn).await), both);
        assert_eq!(listed(missing(&admin_user.uuid, &conn).await), both);
        // A member sees nobody, themselves included.
        assert!(missing(&ana_user.uuid, &conn).await.is_empty());

        make(&ana, NAME, maker(&owner_user), &conn).await.unwrap();
        assert_eq!(listed(missing(&owner_user.uuid, &conn).await), vec![bo.uuid.to_string()]);
        let row = &missing(&owner_user.uuid, &conn).await[0];
        assert_eq!(row["email"], "bo@example.test");
        assert_eq!(row["organizationId"], org.uuid.to_string());

        // An organization without the policy lists nobody.
        let other = business(false, &conn).await;
        join(&owner_user, &other, MembershipType::Owner, &conn).await;
        join(&person("cy", &conn).await, &other, MembershipType::User, &conn).await;
        assert_eq!(listed(missing(&owner_user.uuid, &conn).await), vec![bo.uuid.to_string()]);
    }

    #[rocket::async_test]
    async fn the_folder_is_type_1_named_by_email_to_everyone_but_its_member() {
        let conn = DbPool::for_test().await;
        let org = business(true, &conn).await;
        let owner_user = person("owner", &conn).await;
        join(&owner_user, &org, MembershipType::Owner, &conn).await;
        let ana_user = person("ana", &conn).await;
        let ana = join(&ana_user, &org, MembershipType::User, &conn).await;
        let (id, _) = make(&ana, NAME, maker(&owner_user), &conn).await.unwrap();
        let folder = Collection::find_by_uuid(&id, &conn).await.unwrap();

        let to_owner = folder.to_json_details(&owner_user.uuid, None, &conn).await;
        assert_eq!(to_owner["type"], 1);
        assert_eq!(to_owner["defaultUserCollectionEmail"], "ana@example.test");
        let to_ana = folder.to_json_details(&ana_user.uuid, None, &conn).await;
        assert_eq!(to_ana["type"], 1);
        assert_eq!(to_ana["defaultUserCollectionEmail"], Value::Null);

        // Any other folder is upstream's shared collection.
        let plain = Collection::new(org.uuid.clone(), NAME.to_owned(), None);
        assert_eq!(plain.to_json()["type"], 0);
        assert_eq!(plain.to_json()["defaultUserCollectionEmail"], Value::Null);
    }
}
