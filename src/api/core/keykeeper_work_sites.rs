// Keykeeper: an organization's work sites (DESIGN.md, "Work and personal",
// "Work sites", in the meta repo). Its owners and admins keep a short list of
// domains, and a login for one of them counts as work for everyone in it,
// whatever its username: saving it offers Work, and imports put it in the
// person's own folder. Each member's sync carries the list on its
// organization (`keykeeperWorkSites`, Membership::to_json), and only the
// classifier on their own devices reads it: nothing about their logins is
// ever sent here.

use rocket::{Route, http::Status, serde::json::Json};
use serde_json::json;

use super::log_event;
use crate::{
    api::JsonResult,
    auth::Headers,
    db::{
        DbConn,
        models::{
            EventType, Membership, MembershipStatus, MembershipType, OrganizationId, UserId, WorkSites, work_sites,
        },
    },
};

pub fn routes() -> Vec<Route> {
    routes![get_work_sites, put_work_sites]
}

/// Whether someone is a confirmed owner or admin of the organization (an
/// MSP's staff included, where that's their role in it).
async fn owner_or_admin(org_id: &OrganizationId, user: &UserId, conn: &DbConn) -> bool {
    Membership::find_by_user_and_org(user, org_id, conn)
        .await
        .is_some_and(|m| m.status == MembershipStatus::Confirmed as i32 && m.atype >= MembershipType::Admin)
}

/// The organization's work sites, for its owners and admins; anyone else
/// gets "not found", never 401 or 403, which sign the web vault out, the same
/// whether the organization exists or not.
#[get("/keykeeper/organizations/<org_id>/work-sites")]
async fn get_work_sites(org_id: OrganizationId, headers: Headers, conn: DbConn) -> JsonResult {
    if !owner_or_admin(&org_id, &headers.user.uuid, &conn).await {
        err_code!("Organization not found", Status::NotFound.code)
    }
    Ok(Json(json!({ "sites": WorkSites::for_org(&org_id, &conn).await })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WorkSitesData {
    /// One domain per line, as typed.
    sites: Vec<String>,
}

/// Replaces the organization's work sites, checked (work_sites): each a
/// domain, the same one once, at most 50; none clears the list. Answers with
/// the list as kept. Logged as upstream's "organization updated".
#[put("/keykeeper/organizations/<org_id>/work-sites", data = "<data>")]
async fn put_work_sites(
    org_id: OrganizationId,
    data: Json<WorkSitesData>,
    headers: Headers,
    conn: DbConn,
) -> JsonResult {
    if !owner_or_admin(&org_id, &headers.user.uuid, &conn).await {
        err_code!("Organization not found", Status::NotFound.code)
    }
    let sites = match work_sites(&data.into_inner().sites) {
        Ok(sites) => sites,
        Err(message) => err!(message),
    };
    WorkSites::set(&org_id, &sites, &conn).await?;
    // Every member's apps sync again, for the list on their organization.
    for member in Membership::find_confirmed_by_org(&org_id, &conn).await {
        crate::db::models::User::update_uuid_revision(&member.user_uuid, &conn).await;
    }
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
    Ok(Json(json!({ "sites": sites })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{
        DbPool,
        models::{Organization, User},
    };

    async fn person(name: &str, conn: &DbConn) -> User {
        let mut user = User::new(&format!("{name}@example.test"), None);
        user.save(conn).await.unwrap();
        user
    }

    async fn join(user: &User, org: &Organization, atype: MembershipType, status: MembershipStatus, conn: &DbConn) {
        let mut member = Membership::new(user.uuid.clone(), org.uuid.clone(), None);
        member.atype = atype as i32;
        member.status = status as i32;
        member.save(conn).await.unwrap();
    }

    #[rocket::async_test]
    async fn only_confirmed_owners_and_admins_manage_them() {
        let conn = DbPool::for_test().await;
        let org = Organization::new("Harbor Dental".to_owned(), "billing@example.test", None, None);
        org.save(&conn).await.unwrap();
        let other = Organization::new("Contoso".to_owned(), "billing@example.test", None, None);
        other.save(&conn).await.unwrap();
        let owner = person("owner", &conn).await;
        join(&owner, &org, MembershipType::Owner, MembershipStatus::Confirmed, &conn).await;
        let admin = person("admin", &conn).await;
        join(&admin, &org, MembershipType::Admin, MembershipStatus::Confirmed, &conn).await;
        let member = person("member", &conn).await;
        join(&member, &org, MembershipType::User, MembershipStatus::Confirmed, &conn).await;
        let manager = person("manager", &conn).await;
        join(&manager, &org, MembershipType::Manager, MembershipStatus::Confirmed, &conn).await;
        let invited = person("invited", &conn).await;
        join(&invited, &org, MembershipType::Admin, MembershipStatus::Accepted, &conn).await;
        let outsider = person("outsider", &conn).await;
        join(&outsider, &other, MembershipType::Owner, MembershipStatus::Confirmed, &conn).await;

        assert!(owner_or_admin(&org.uuid, &owner.uuid, &conn).await);
        assert!(owner_or_admin(&org.uuid, &admin.uuid, &conn).await);
        for refused in [&member, &manager, &invited, &outsider] {
            assert!(!owner_or_admin(&org.uuid, &refused.uuid, &conn).await, "{}", refused.email);
        }
    }

    #[rocket::async_test]
    async fn a_list_is_kept_and_cleared() {
        let conn = DbPool::for_test().await;
        let org = Organization::new("Harbor Dental".to_owned(), "billing@example.test", None, None);
        org.save(&conn).await.unwrap();
        assert!(WorkSites::for_org(&org.uuid, &conn).await.is_empty());
        let sites = work_sites(&["Intuit.com".to_owned(), "dentalsupply.example".to_owned()]).unwrap();
        WorkSites::set(&org.uuid, &sites, &conn).await.unwrap();
        assert_eq!(WorkSites::for_org(&org.uuid, &conn).await, vec!["intuit.com", "dentalsupply.example"]);
        WorkSites::set(&org.uuid, &["payroll.example".to_owned()], &conn).await.unwrap();
        assert_eq!(WorkSites::for_org(&org.uuid, &conn).await, vec!["payroll.example"]);
        WorkSites::set(&org.uuid, &[], &conn).await.unwrap();
        assert!(WorkSites::for_org(&org.uuid, &conn).await.is_empty());
    }
}
