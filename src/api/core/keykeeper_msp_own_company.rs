// Keykeeper: an MSP marks one of its clients as its own company, whose seats
// are free in a month when its other clients bring enough (DESIGN.md, "Plans
// and billing", "An MSP's own company", in the meta repo). The mark changes
// the price of those seats and nothing else. What a month comes to is worked
// out from what each day's reading recorded (keykeeper_msp_seats.rs), never
// from this mark as it is when the month is billed.
//
// Only where plans are enforced and MSP_OWN_COMPANY_SEATS isn't 0, and for the
// MSP's admins alone. Anyone else, and any other server, gets "not found",
// never 403, which signs the web vault out.

use rocket::{Route, http::Status, serde::json::Json};

use super::{
    keykeeper_msp::{Audit, staff_member},
    keykeeper_msp_seats::OwnCompanyTerms,
    keykeeper_offboarding::require_client_place,
};
use crate::{
    api::EmptyResult,
    auth::Headers,
    db::{
        DbConn,
        models::{
            MspClient, MspId, MspOwnCompany, MspRole, Organization, OrganizationId, UserId, begin_write, commit_write,
            rollback_write,
        },
    },
    error::Error,
};

pub fn routes() -> Vec<Route> {
    routes![mark, clear]
}

/// One of the MSP's admins, on a server that has this. `on` is whether it
/// does: plans are enforced and MSP_OWN_COMPANY_SEATS isn't 0.
async fn require(msp_id: &MspId, user_id: &UserId, on: bool, conn: &DbConn) -> EmptyResult {
    let role = staff_member(msp_id, user_id, conn).await?.role();
    if !on || role != Some(MspRole::Admin) {
        err_code!("MSP not found", Status::NotFound.code)
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MarkData {
    organization_id: OrganizationId,
}

/// Marks a client as the MSP's own company, in place of any other.
#[put("/keykeeper/msp/<msp_id>/own-company", data = "<data>")]
async fn mark(msp_id: MspId, data: Json<MarkData>, headers: Headers, conn: DbConn) -> EmptyResult {
    let org_id = data.into_inner().organization_id;
    mark_client(&msp_id, &org_id, OwnCompanyTerms::from_config().is_some(), &headers, &conn).await
}

/// Clears the mark: the MSP has no own company.
#[delete("/keykeeper/msp/<msp_id>/own-company")]
async fn clear(msp_id: MspId, headers: Headers, conn: DbConn) -> EmptyResult {
    clear_mark(&msp_id, OwnCompanyTerms::from_config().is_some(), &headers, &conn).await
}

async fn mark_client(
    msp_id: &MspId,
    org_id: &OrganizationId,
    on: bool,
    headers: &Headers,
    conn: &DbConn,
) -> EmptyResult {
    require(msp_id, &headers.user.uuid, on, conn).await?;
    // An organization that isn't this MSP's client is "not found", whether or
    // not it exists. Checked before its row is locked, and again after.
    covered_client(msp_id, org_id, conn).await?;
    // Joining or moving with a code locks the same row, so what's checked
    // here is still so when the mark is saved.
    begin_write(org_id, conn).await?;
    finish(mark_locked(msp_id, org_id, headers, conn).await, conn).await
}

async fn mark_locked(msp_id: &MspId, org_id: &OrganizationId, headers: &Headers, conn: &DbConn) -> EmptyResult {
    let name = covered_client(msp_id, org_id, conn).await?;
    require_client_place(org_id, &headers.user.uuid, true, conn).await?;
    let before = MspOwnCompany::set(msp_id, Some(org_id), conn).await?;
    if before.as_ref() == Some(org_id) {
        return Ok(());
    }
    if let Some(before) = before {
        record_cleared(msp_id, &before, headers, conn).await?;
    }
    Audit::by("own_company_marked", headers).org(org_id, &name).record(msp_id, conn).await
}

async fn clear_mark(msp_id: &MspId, on: bool, headers: &Headers, conn: &DbConn) -> EmptyResult {
    require(msp_id, &headers.user.uuid, on, conn).await?;
    let Some(marked) = MspOwnCompany::find(msp_id, conn).await? else {
        return Ok(());
    };
    begin_write(&marked, conn).await?;
    let cleared = async {
        match MspOwnCompany::set(msp_id, None, conn).await? {
            Some(before) => record_cleared(msp_id, &before, headers, conn).await,
            None => Ok(()),
        }
    };
    finish(cleared.await, conn).await
}

/// The client's name, if it's a client the MSP's pool covers. One that pays
/// directly isn't in the pool, so the pool's price can't make its seats free
/// (DESIGN.md, "Who pays for a client").
async fn covered_client(msp_id: &MspId, org_id: &OrganizationId, conn: &DbConn) -> Result<String, Error> {
    let client = MspClient::find_by_org(org_id, conn).await.filter(|client| client.msp_uuid == *msp_id);
    let (Some(client), Some(org)) = (client, Organization::find_by_uuid(org_id, conn).await) else {
        err_code!("Client not found", Status::NotFound.code)
    };
    if client.client_pays {
        err!(format!(
            "{} pays for PassBundle directly, so it can't be your own company: your pool doesn't cover it.",
            org.name
        ))
    }
    Ok(org.name)
}

/// Records that a client isn't marked any more, for the MSP's Activity and
/// the client's own view.
async fn record_cleared(msp_id: &MspId, org_id: &OrganizationId, headers: &Headers, conn: &DbConn) -> EmptyResult {
    let name = Organization::find_by_uuid(org_id, conn).await.map(|org| org.name).unwrap_or_default();
    Audit::by("own_company_cleared", headers).org(org_id, &name).record(msp_id, conn).await
}

/// Ends the transaction `begin_write` started: the mark and its entries are
/// saved together, or neither is.
async fn finish(done: EmptyResult, conn: &DbConn) -> EmptyResult {
    let saved = match done {
        Ok(()) => commit_write(conn).await,
        Err(e) => Err(e),
    };
    if saved.is_err() {
        rollback_write(conn).await;
    }
    saved
}

#[cfg(test)]
mod tests {
    use chrono::Utc;

    use super::*;
    use crate::{
        api::core::keykeeper_msp_activity::CLIENT_KINDS,
        auth::ClientIp,
        db::{
            DbPool,
            models::{
                Device, DeviceId, Membership, MembershipStatus, MembershipType, Msp, MspEvent, MspMembership, MspStaff,
                User,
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

    /// A client the MSP made, with `admin` there as the MSP's owner, paying
    /// directly or billed to the pool.
    async fn client(name: &str, msp: &MspId, admin: &Headers, pays: bool, conn: &DbConn) -> OrganizationId {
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
            joined_with_code: false,
            client_pays: pays,
        }
        .insert(conn)
        .await
        .unwrap();
        let place = join(admin, &org.uuid, MembershipType::Owner, conn).await;
        MspMembership::new(place.uuid, msp.clone()).insert(conn).await.unwrap();
        org.uuid
    }

    async fn join(who: &Headers, org: &OrganizationId, atype: MembershipType, conn: &DbConn) -> Membership {
        let mut member = Membership::new(who.user.uuid.clone(), org.clone(), None);
        member.atype = atype as i32;
        member.status = MembershipStatus::Confirmed as i32;
        member.save(conn).await.unwrap();
        member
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

    fn not_found(answer: EmptyResult, what: &str) {
        let refused = format!("{:?}", answer.expect_err(what));
        assert!(refused.contains("not found"), "{what}: {refused}");
    }

    #[rocket::async_test]
    async fn only_the_msps_admins_mark_and_only_where_this_is_on() {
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

        for (who, name) in [
            (&technician, "a technician"),
            (&owner, "the client's owner"),
            (&other_admin, "another MSP's"),
            (&stranger, "a stranger"),
        ] {
            not_found(mark_client(&northwind, &acme, true, who, &conn).await, name);
        }
        // Nor on a server that doesn't have this.
        not_found(mark_client(&northwind, &acme, false, &admin, &conn).await, "off");
        // A server's defaults don't: plans aren't enforced.
        assert!(OwnCompanyTerms::from_config().is_none());
        assert_eq!(MspOwnCompany::find(&northwind, &conn).await.unwrap(), None);
        assert_eq!(activity(&northwind, &conn).await, vec![]);

        mark_client(&northwind, &acme, true, &admin, &conn).await.unwrap();
        assert_eq!(MspOwnCompany::find(&northwind, &conn).await.unwrap().as_ref(), Some(&acme));
        for (who, name) in [
            (&technician, "a technician"),
            (&owner, "the client's owner"),
            (&other_admin, "another MSP's"),
            (&stranger, "a stranger"),
        ] {
            not_found(clear_mark(&northwind, true, who, &conn).await, name);
        }
        not_found(clear_mark(&northwind, false, &admin, &conn).await, "off");
        // Another MSP's admin clears their own MSP's, which has none.
        clear_mark(&contoso, true, &other_admin, &conn).await.unwrap();
        assert_eq!(MspOwnCompany::find(&northwind, &conn).await.unwrap().as_ref(), Some(&acme));
        assert_eq!(activity(&northwind, &conn).await, vec![entry("own_company_marked", "Acme")]);
    }

    #[rocket::async_test]
    async fn a_client_of_another_msp_one_that_pays_directly_and_one_with_no_place_there_are_refused() {
        let conn = DbPool::for_test().await;
        let (admin, other_admin) = (person("admin", &conn).await, person("other-admin", &conn).await);
        let northwind = msp("Northwind IT", &admin, &conn).await;
        let contoso = msp("Contoso IT", &other_admin, &conn).await;
        let acme = client("Acme", &northwind, &admin, false, &conn).await;
        let paying = client("Baker", &northwind, &admin, true, &conn).await;
        let theirs = client("Cara", &contoso, &other_admin, false, &conn).await;
        let revoked = client("Dale", &northwind, &admin, false, &conn).await;
        let mut place = Membership::find_by_user_and_org(&admin.user.uuid, &revoked, &conn).await.unwrap();
        place.revoke();
        place.save(&conn).await.unwrap();
        mark_client(&northwind, &acme, true, &admin, &conn).await.unwrap();

        not_found(mark_client(&northwind, &theirs, true, &admin, &conn).await, "another MSP's client");
        let nowhere = OrganizationId::from("00000000-0000-0000-0000-000000000000".to_owned());
        not_found(mark_client(&northwind, &nowhere, true, &admin, &conn).await, "no organization");
        let refused = format!("{:?}", mark_client(&northwind, &paying, true, &admin, &conn).await.unwrap_err());
        assert!(refused.contains("Baker pays for PassBundle directly, so it can't be your own company"), "{refused}");
        // Refused inside the transaction, which undoes it all.
        let refused = format!("{:?}", mark_client(&northwind, &revoked, true, &admin, &conn).await.unwrap_err());
        assert!(refused.contains("You don't have access to Dale yourself"), "{refused}");
        assert_eq!(MspOwnCompany::find(&northwind, &conn).await.unwrap().as_ref(), Some(&acme));
        assert_eq!(activity(&northwind, &conn).await, vec![entry("own_company_marked", "Acme")]);
    }

    #[rocket::async_test]
    async fn each_change_is_in_the_msps_activity_and_each_client_sees_its_own() {
        let conn = DbPool::for_test().await;
        let admin = person("admin", &conn).await;
        let northwind = msp("Northwind IT", &admin, &conn).await;
        let acme = client("Acme", &northwind, &admin, false, &conn).await;
        let baker = client("Baker", &northwind, &admin, false, &conn).await;
        mark_client(&northwind, &acme, true, &admin, &conn).await.unwrap();
        // The one that's already marked: nothing changes.
        mark_client(&northwind, &acme, true, &admin, &conn).await.unwrap();
        mark_client(&northwind, &baker, true, &admin, &conn).await.unwrap();
        // Clearing needs no place in the client that loses the mark.
        Membership::find_by_user_and_org(&admin.user.uuid, &baker, &conn).await.unwrap().delete(&conn).await.unwrap();
        clear_mark(&northwind, true, &admin, &conn).await.unwrap();
        clear_mark(&northwind, true, &admin, &conn).await.unwrap();
        assert_eq!(MspOwnCompany::find(&northwind, &conn).await.unwrap(), None);

        assert_eq!(
            activity(&northwind, &conn).await,
            vec![
                entry("own_company_marked", "Acme"),
                entry("own_company_cleared", "Acme"),
                entry("own_company_marked", "Baker"),
                entry("own_company_cleared", "Baker"),
            ]
        );
        for org in [&acme, &baker] {
            assert_eq!(client_sees(&northwind, org, &conn).await, vec!["own_company_marked", "own_company_cleared"]);
        }
    }
}
