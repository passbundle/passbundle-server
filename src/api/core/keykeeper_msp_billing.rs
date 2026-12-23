// Keykeeper: who pays for an MSP's client (DESIGN.md, "MSP console", "Who
// pays for a client", in the meta repo; the owner's answer to decision 14).
// It's a setting per client in the MSP's own console: "Billed to our pool",
// the default for every client however it became one, or "The client pays
// directly". Only the MSP's admins set it, here. No organization route
// changes it, so nobody sets it by signing in as the client.
//
// Billed to the pool, the client's plan is the pool's (`covering_msp` in
// src/db/models/keykeeper_plans.rs), the MSP's admins manage it, and the
// pool's daily reading counts its seats. Paying directly, its own plan
// applies, its own owners manage it and pay for it, the pool's reading counts
// none of its seats, and its own Business reading counts them. A client set
// to pay directly with no plan of its own gets the trial from that moment,
// once. Nothing here touches a key or reads an item.
//
// Only where plans are enforced, and for the MSP's admins alone, each with
// their own confirmed place in the client, as every console action on one
// client needs ("Offboarding"). Anyone else, and any other server, gets "not
// found", never 403, which signs the web vault out.

use chrono::Utc;
use rocket::{Route, http::Status, serde::json::Json};

use super::{
    keykeeper_msp::{Audit, staff_member},
    keykeeper_offboarding::require_client_place,
    keykeeper_plans::plan_changed,
};
use crate::{
    CONFIG,
    api::{JsonResult, Notify},
    auth::Headers,
    db::{
        DbConn,
        models::{
            MspClient, MspId, MspOwnCompany, MspRole, Organization, OrganizationId, PlanOwner, UserId, begin_write,
            commit_write, rollback_write, start_trial_at,
        },
    },
    error::Error,
};

pub fn routes() -> Vec<Route> {
    routes![set_billing]
}

/// The MSP's Activity entries, and what event destinations get
/// (`msp_code`, 9118 and 9119). Each client's own owners and admins see the
/// ones about their organization (`CLIENT_KINDS`).
pub(super) const BILLED_TO_POOL: &str = "client_billed_to_pool";
pub(super) const PAYS_DIRECTLY: &str = "client_pays_directly";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BillingData {
    /// True for "The client pays directly", false for "Billed to our pool".
    client_pays: bool,
}

/// Sets who pays for one of the MSP's clients. Answers the setting as it is
/// now. Where it changed, the client's people are told to sync, so its Plan
/// page and banners change at once.
#[put("/keykeeper/msp/<msp_id>/clients/<org_id>/billing", data = "<data>")]
async fn set_billing(
    msp_id: MspId,
    org_id: OrganizationId,
    data: Json<BillingData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    let client_pays = data.into_inner().client_pays;
    if set_client_billing(&msp_id, &org_id, client_pays, CONFIG.plans_enforced(), &headers, &conn).await? {
        plan_changed(&PlanOwner::Organization(org_id.clone()), &conn, nt).await;
    }
    Ok(Json(json!({ "organizationId": org_id, "clientPays": client_pays })))
}

/// One of the MSP's admins, on a server that has this. `on` is whether it
/// does: plans are enforced.
async fn require(msp_id: &MspId, user_id: &UserId, on: bool, conn: &DbConn) -> Result<(), Error> {
    let role = staff_member(msp_id, user_id, conn).await?.role();
    if !on || role != Some(MspRole::Admin) {
        err_code!("MSP not found", Status::NotFound.code)
    }
    Ok(())
}

/// The MSP's client and its name. An organization that isn't this MSP's
/// client is "not found", whether or not it exists.
async fn client_of(msp_id: &MspId, org_id: &OrganizationId, conn: &DbConn) -> Result<(MspClient, String), Error> {
    let client = MspClient::find_by_org(org_id, conn).await.filter(|client| client.msp_uuid == *msp_id);
    let (Some(client), Some(org)) = (client, Organization::find_by_uuid(org_id, conn).await) else {
        err_code!("Client not found", Status::NotFound.code)
    };
    Ok((client, org.name))
}

/// Sets who pays for a client: `client_pays` true for the client itself,
/// false for the MSP's pool. Answers whether it changed. `on` is whether
/// plans are enforced.
async fn set_client_billing(
    msp_id: &MspId,
    org_id: &OrganizationId,
    client_pays: bool,
    on: bool,
    headers: &Headers,
    conn: &DbConn,
) -> Result<bool, Error> {
    require(msp_id, &headers.user.uuid, on, conn).await?;
    // Checked before its row is locked, and again after.
    client_of(msp_id, org_id, conn).await?;
    // Joining or moving with a code, and marking the MSP's own company, lock
    // the same row, so what's checked here is still so when it's saved.
    begin_write(org_id, conn).await?;
    finish(set_locked(msp_id, org_id, client_pays, headers, conn).await, conn).await
}

async fn set_locked(
    msp_id: &MspId,
    org_id: &OrganizationId,
    client_pays: bool,
    headers: &Headers,
    conn: &DbConn,
) -> Result<bool, Error> {
    let (client, name) = client_of(msp_id, org_id, conn).await?;
    require_client_place(org_id, &headers.user.uuid, true, conn).await?;
    if client.client_pays == client_pays {
        return Ok(false);
    }
    // The MSP's own company is free only in the pool, so it stays there
    // until another client, or none, is marked.
    if client_pays && MspOwnCompany::find(msp_id, conn).await?.as_ref() == Some(org_id) {
        err!(format!(
            "{name} is marked as your own company, so it's billed to your pool. Choose another own company, or none, under Seats first."
        ))
    }
    if !MspClient::set_client_pays(org_id, client_pays, conn).await? {
        return Ok(false);
    }
    if client_pays {
        // With no plan of its own, it gets the trial from now, once: a row it
        // already has stays as it is.
        let whose = PlanOwner::Organization(org_id.clone());
        start_trial_at(&whose, Utc::now().naive_utc(), CONFIG.plan_trial_days(), conn).await?;
    }
    let event = if client_pays {
        PAYS_DIRECTLY
    } else {
        BILLED_TO_POOL
    };
    Audit::by(event, headers).org(org_id, &name).record(msp_id, conn).await?;
    Ok(true)
}

/// Ends the transaction `begin_write` started: the setting, the trial, and
/// the entry are saved together, or none is.
async fn finish(done: Result<bool, Error>, conn: &DbConn) -> Result<bool, Error> {
    let saved = match done {
        Ok(changed) => commit_write(conn).await.map(|()| changed),
        Err(e) => Err(e),
    };
    if saved.is_err() {
        rollback_write(conn).await;
    }
    saved
}

#[cfg(test)]
mod tests {
    use chrono::{NaiveDateTime, TimeDelta};

    use super::*;
    use crate::{
        api::core::keykeeper_msp_activity::CLIENT_KINDS,
        auth::ClientIp,
        db::{
            DbPool,
            models::{
                Billed, Device, DeviceId, FreeWhy, Membership, MembershipStatus, MembershipType, Msp, MspEvent,
                MspMembership, MspStaff, Plan, PlanName, PlanNow, PlanState, PlanWrite, SetBy, Standing, User, plan_at,
            },
        },
    };

    async fn person(name: &str, conn: &DbConn) -> Headers {
        let mut user = User::new(&format!("{name}@example.test"), None);
        user.create(conn).await.unwrap();
        Headers {
            host: "https://127.0.0.1".to_owned(),
            device: Device::new(
                DeviceId::from(format!("device-{}", user.uuid)),
                user.uuid.clone(),
                "test".to_owned(),
                9,
            ),
            user,
            ip: ClientIp {
                ip: "127.0.0.1".parse().unwrap(),
            },
        }
    }

    async fn msp(name: &str, admin: &Headers, conn: &DbConn) -> MspId {
        let msp = Msp::new(name.to_owned());
        msp.insert(conn).await.unwrap();
        MspStaff::new(msp.uuid.clone(), admin.user.uuid.clone(), MspRole::Admin).insert(conn).await.unwrap();
        msp.uuid
    }

    async fn join(who: &Headers, org: &OrganizationId, atype: MembershipType, conn: &DbConn) -> Membership {
        let mut member = Membership::new(who.user.uuid.clone(), org.clone(), None);
        member.atype = atype as i32;
        member.status = MembershipStatus::Confirmed as i32;
        member.save(conn).await.unwrap();
        member
    }

    /// A client of `msp`, with `admin` there as the MSP's owner, as the
    /// console makes one (or as joining with a code does, with `joined`).
    async fn client(name: &str, msp: &MspId, admin: &Headers, joined: bool, conn: &DbConn) -> OrganizationId {
        let org = Organization::new(name.to_owned(), "billing@example.test", None, None);
        org.save(conn).await.unwrap();
        MspClient {
            org_uuid: org.uuid.clone(),
            msp_uuid: msp.clone(),
            created_at: Utc::now().naive_utc(),
            preset: None,
            enrollment_token: None,
            enrollment_token_created_at: None,
            everyone_collection: None,
            templates_collection: None,
            enrollment_secret: None,
            enrollment_token_hash: None,
            client_seal: None,
            joined_with_code: joined,
            client_pays: false,
        }
        .insert(conn)
        .await
        .unwrap();
        let place = join(admin, &org.uuid, MembershipType::Owner, conn).await;
        MspMembership::new(place.uuid, msp.clone()).insert(conn).await.unwrap();
        org.uuid
    }

    async fn pays(org: &OrganizationId, conn: &DbConn) -> bool {
        MspClient::find_by_org(org, conn).await.unwrap().client_pays
    }

    /// The client's plan as `asker` is told it.
    async fn plan_for(org: &OrganizationId, asker: &Headers, conn: &DbConn) -> PlanNow {
        plan_at(&PlanOwner::Organization(org.clone()), Some(&asker.user.uuid), Utc::now().naive_utc(), conn)
            .await
            .unwrap()
    }

    /// The MSP's Activity, oldest first: what happened, and to which client.
    async fn activity(msp: &MspId, conn: &DbConn) -> Vec<(String, String)> {
        let mut entries: Vec<(String, String)> = MspEvent::find_by_msp(msp, None, None, Vec::new(), 100, conn)
            .await
            .into_iter()
            .map(|e| (e.event, e.org_name.unwrap_or_default()))
            .collect();
        entries.reverse();
        entries
    }

    /// What a client's own owners see of it, oldest first.
    async fn client_sees(msp: &MspId, org: &OrganizationId, conn: &DbConn) -> Vec<String> {
        let mut entries: Vec<String> = MspEvent::find_by_client(msp, org, CLIENT_KINDS, None, 100, conn)
            .await
            .into_iter()
            .map(|e| e.event)
            .collect();
        entries.reverse();
        entries
    }

    fn entry(event: &str, client: &str) -> (String, String) {
        (event.to_owned(), client.to_owned())
    }

    fn not_found(answer: Result<bool, Error>, what: &str) {
        let refused = format!("{:?}", answer.expect_err(what));
        assert!(refused.contains("not found"), "{what}: {refused}");
    }

    fn about(free_until: Option<NaiveDateTime>, from: NaiveDateTime, to: NaiveDateTime) -> bool {
        let days = TimeDelta::try_days(CONFIG.plan_trial_days()).unwrap();
        free_until.is_some_and(|free_until| free_until >= from + days && free_until <= to + days)
    }

    #[rocket::async_test]
    async fn only_the_msps_admins_set_it_and_only_where_plans_are_enforced() {
        let conn = DbPool::for_test().await;
        let (admin, technician) = (person("admin", &conn).await, person("technician", &conn).await);
        let (owner, other_admin) = (person("owner", &conn).await, person("other-admin", &conn).await);
        let stranger = person("stranger", &conn).await;
        let northwind = msp("Northwind IT", &admin, &conn).await;
        let contoso = msp("Contoso IT", &other_admin, &conn).await;
        MspStaff::new(northwind.clone(), technician.user.uuid.clone(), MspRole::Technician)
            .insert(&conn)
            .await
            .unwrap();
        let acme = client("Acme", &northwind, &admin, false, &conn).await;
        join(&technician, &acme, MembershipType::Admin, &conn).await;
        join(&owner, &acme, MembershipType::Owner, &conn).await;
        let theirs = client("Cara", &contoso, &other_admin, false, &conn).await;

        for (who, name) in [
            (&technician, "a technician"),
            (&owner, "the client's own owner"),
            (&other_admin, "another MSP's admin"),
            (&stranger, "a stranger"),
        ] {
            for client_pays in [true, false] {
                not_found(set_client_billing(&northwind, &acme, client_pays, true, who, &conn).await, name);
            }
        }
        // Nor on a server that doesn't enforce plans, which bills nobody.
        not_found(set_client_billing(&northwind, &acme, true, false, &admin, &conn).await, "off");
        // Another MSP's client, and an organization that isn't anyone's.
        not_found(set_client_billing(&northwind, &theirs, true, true, &admin, &conn).await, "another MSP's client");
        let nowhere = OrganizationId::from("00000000-0000-0000-0000-000000000000".to_owned());
        not_found(set_client_billing(&northwind, &nowhere, true, true, &admin, &conn).await, "no organization");
        // The other MSP's admin, through their own MSP, at a client that isn't theirs.
        not_found(set_client_billing(&contoso, &acme, true, true, &other_admin, &conn).await, "not its client");
        assert!(!pays(&acme, &conn).await);
        assert_eq!(activity(&northwind, &conn).await, vec![]);

        // An admin the client revoked can't, inside the transaction, which undoes it all.
        let mut place = Membership::find_by_user_and_org(&admin.user.uuid, &acme, &conn).await.unwrap();
        place.revoke();
        place.save(&conn).await.unwrap();
        let refused =
            format!("{:?}", set_client_billing(&northwind, &acme, true, true, &admin, &conn).await.unwrap_err());
        assert!(refused.contains("You don't have access to Acme yourself"), "{refused}");
        assert!(!pays(&acme, &conn).await);
        assert_eq!(activity(&northwind, &conn).await, vec![]);
        assert_eq!(Plan::find(&PlanOwner::Organization(acme.clone()), &conn).await.unwrap(), None);
    }

    #[rocket::async_test]
    async fn every_client_starts_on_the_pool_and_switches_both_ways_with_one_trial() {
        let conn = DbPool::for_test().await;
        let (admin, owner) = (person("admin", &conn).await, person("owner", &conn).await);
        let northwind = msp("Northwind IT", &admin, &conn).await;
        // Made in the console, and joined with a code: both start on the pool.
        let acme = client("Acme", &northwind, &admin, false, &conn).await;
        let baker = client("Baker", &northwind, &admin, true, &conn).await;
        join(&owner, &acme, MembershipType::Owner, &conn).await;
        for org in [&acme, &baker] {
            assert!(!pays(org, &conn).await);
        }
        let covered = plan_for(&acme, &owner, &conn).await;
        assert_eq!(covered.covered_by.as_ref().map(|(id, _)| id), Some(&northwind));
        // The MSP's admins manage a covered client's plan, not its own owners.
        assert!(!covered.may_manage);
        assert!(plan_for(&acme, &admin, &conn).await.may_manage);
        assert_eq!(plan_for(&baker, &admin, &conn).await.covered_by.as_ref().map(|(id, _)| id), Some(&northwind));

        // The client pays directly: its own plan, which its own owners manage,
        // and with none of its own, the trial from now.
        let before = Utc::now().naive_utc();
        assert!(set_client_billing(&northwind, &acme, true, true, &admin, &conn).await.unwrap());
        let after = Utc::now().naive_utc();
        assert!(pays(&acme, &conn).await);
        let own = plan_for(&acme, &owner, &conn).await;
        assert_eq!(own.covered_by, None);
        assert!(own.may_manage);
        // The MSP's admins are owners of every client, so they still manage it.
        assert!(plan_for(&acme, &admin, &conn).await.may_manage);
        let trial = own.row.clone().expect("a trial of its own");
        assert_eq!(trial.name(), Some(PlanName::Business));
        assert_eq!(trial.free_why(), Some(FreeWhy::Trial));
        assert!(about(trial.free_until, before, after), "{:?}", trial.free_until);
        assert_eq!(own.state, Some(PlanState::Trial));

        // Saving what it has already changes and logs nothing.
        assert!(!set_client_billing(&northwind, &acme, true, true, &admin, &conn).await.unwrap());

        // Back on the pool: covered again, with its own row kept and ignored.
        assert!(set_client_billing(&northwind, &acme, false, true, &admin, &conn).await.unwrap());
        assert!(!pays(&acme, &conn).await);
        let covered = plan_for(&acme, &owner, &conn).await;
        assert_eq!(covered.covered_by.as_ref().map(|(id, _)| id), Some(&northwind));
        let whose = PlanOwner::Organization(acme.clone());
        assert_eq!(Plan::find(&whose, &conn).await.unwrap().as_ref(), Some(&trial));
        assert!(!set_client_billing(&northwind, &acme, false, true, &admin, &conn).await.unwrap());

        // Paying directly again gives no second trial: the row it has applies.
        assert!(set_client_billing(&northwind, &acme, true, true, &admin, &conn).await.unwrap());
        assert_eq!(plan_for(&acme, &owner, &conn).await.row.as_ref(), Some(&trial));

        // Each change is in the MSP's Activity, and the client's own view.
        assert_eq!(
            activity(&northwind, &conn).await,
            vec![entry(PAYS_DIRECTLY, "Acme"), entry(BILLED_TO_POOL, "Acme"), entry(PAYS_DIRECTLY, "Acme")]
        );
        assert_eq!(client_sees(&northwind, &acme, &conn).await, vec![PAYS_DIRECTLY, BILLED_TO_POOL, PAYS_DIRECTLY]);
        assert_eq!(client_sees(&northwind, &baker, &conn).await, Vec::<String>::new());
    }

    #[rocket::async_test]
    async fn a_client_with_a_plan_of_its_own_pays_on_that_plan() {
        let conn = DbPool::for_test().await;
        let (admin, owner) = (person("admin", &conn).await, person("owner", &conn).await);
        let northwind = msp("Northwind IT", &admin, &conn).await;
        let acme = client("Acme", &northwind, &admin, true, &conn).await;
        join(&owner, &acme, MembershipType::Owner, &conn).await;
        // It paid for itself before it joined, and the pool covers it now.
        let whose = PlanOwner::Organization(acme.clone());
        let write = PlanWrite {
            plan: PlanName::Business,
            free_until: None,
            free_why: None,
            standing: Standing::Open,
            until: None,
            renews: true,
            billed: Billed::ByTheDay,
        };
        let (_, own) = Plan::set(&whose, write, SetBy::Operator, &conn).await.unwrap().unwrap();
        assert!(plan_for(&acme, &owner, &conn).await.covered_by.is_some());

        assert!(set_client_billing(&northwind, &acme, true, true, &admin, &conn).await.unwrap());
        let plan = plan_for(&acme, &owner, &conn).await;
        assert_eq!(plan.row.as_ref(), Some(&own));
        assert_eq!(plan.state, Some(PlanState::Active));
        assert_eq!(plan.covered_by, None);
        assert!(plan.may_manage);
    }

    #[rocket::async_test]
    async fn the_msps_own_company_stays_in_the_pool() {
        let conn = DbPool::for_test().await;
        let admin = person("admin", &conn).await;
        let northwind = msp("Northwind IT", &admin, &conn).await;
        let acme = client("Acme", &northwind, &admin, false, &conn).await;
        let baker = client("Baker", &northwind, &admin, false, &conn).await;
        MspOwnCompany::set(&northwind, Some(&acme), &conn).await.unwrap();

        let refused =
            format!("{:?}", set_client_billing(&northwind, &acme, true, true, &admin, &conn).await.unwrap_err());
        assert!(refused.contains("Acme is marked as your own company, so it's billed to your pool"), "{refused}");
        assert!(!pays(&acme, &conn).await);
        assert_eq!(MspOwnCompany::find(&northwind, &conn).await.unwrap().as_ref(), Some(&acme));
        assert_eq!(activity(&northwind, &conn).await, vec![]);

        // Another client can pay directly, and then can't be marked: a mark
        // saved for it counts for nothing.
        assert!(set_client_billing(&northwind, &baker, true, true, &admin, &conn).await.unwrap());
        MspOwnCompany::set(&northwind, Some(&baker), &conn).await.unwrap();
        assert_eq!(MspOwnCompany::find(&northwind, &conn).await.unwrap(), None);
    }
}
