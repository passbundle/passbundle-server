// Keykeeper: asking again before a passkey sign-in (DESIGN.md, "Passkeys",
// "Asking again before a passkey sign-in (D38)", in the meta repo):
//
// - Off by default: an unlocked vault counts as verified, as before. On every
//   site, or on chosen sites, the apps ask the person again (the check
//   unlocking uses there) before signing in with a passkey whose relying
//   party ID the setting covers.
// - A person's own setting (`/keykeeper/accounts/passkey-ask-again`), whose
//   chosen sites are encrypted with their account's key, and an
//   organization's (`/keykeeper/organizations/<id>/passkey-ask-again`) for
//   every confirmed member, set by its owners, admins, and its MSP's admins
//   (not technicians), as for the browsers' card and address autofill. An
//   MSP can make it a default policy for its clients ("Ask again before a
//   passkey sign-in", keykeeper_msp_policies), following, own settings, Use
//   default, and required for every client included.
// - The apps learn both in sync (`keykeeperPasskeyAskAgain` on the profile
//   and on each organization) and ask where either says so: the stricter
//   wins.
// - Each change needs the master password or a one-time code (DESIGN.md,
//   "Confirming sensitive changes"): turning it off lowers the bar for
//   signing in to the sites it covered, so a session alone can't.

use std::net::IpAddr;

use rocket::{Route, http::Status, serde::json::Json};
use serde_json::Value;

use super::{
    keykeeper_msp::Audit,
    keykeeper_msp_policies::{PASSKEY_ASK_AGAIN, is_locked, refuse_if_required},
    keykeeper_script_access::is_token_admin,
    log_event,
};
use crate::{
    api::{ApiResult, JsonResult, PasswordOrOtpData},
    auth::Headers,
    db::{
        DbConn,
        models::{
            AskAgain, AskAgainMode, EventType, Membership, Msp, MspClient, OrgPasskeyAskAgain, Organization,
            OrganizationId, OwnAskAgain, User, UserId, UserPasskeyAskAgain,
        },
    },
};

pub fn routes() -> Vec<Route> {
    routes![get_own_setting, put_own_setting, get_org_setting, put_org_setting]
}

/// An organization's setting, as its members' sync carries it. Off when it
/// can't be read: a setting that can't be read never asks on sites nobody
/// chose.
pub async fn org_setting(org_id: &OrganizationId, conn: &DbConn) -> AskAgain {
    OrgPasskeyAskAgain::get(org_id, conn)
        .await
        .inspect_err(|e| error!("Taken as off, as an organization's passkey setting couldn't be read: {e}"))
        .unwrap_or_else(|_| AskAgain::off())
}

/// Someone's own setting, as their profile in sync carries it. Off when it
/// can't be read.
pub async fn own_setting(user_id: &UserId, conn: &DbConn) -> OwnAskAgain {
    UserPasskeyAskAgain::get(user_id, conn)
        .await
        .inspect_err(|e| error!("Taken as off, as someone's passkey setting couldn't be read: {e}"))
        .unwrap_or_else(|_| OwnAskAgain::off())
}

/// Sets the organization's setting, if that's a change: an event in its log,
/// and every member's account changes so their apps sync it (an app syncs at
/// unlock only when the account changed). Used by its Settings page and an
/// MSP's default policies. Answers whether it changed.
pub async fn set_org_setting(
    org_id: &OrganizationId,
    setting: &AskAgain,
    actor: &UserId,
    device_type: i32,
    ip: &IpAddr,
    conn: &DbConn,
) -> ApiResult<bool> {
    if OrgPasskeyAskAgain::get(org_id, conn).await? == *setting {
        return Ok(false);
    }
    OrgPasskeyAskAgain::set(org_id, setting, conn).await?;
    for member in Membership::find_by_org(org_id, conn).await {
        User::update_uuid_revision(&member.user_uuid, conn).await;
    }
    let event = match setting.mode {
        AskAgainMode::Off => EventType::KeykeeperPasskeyAskAgainOff,
        AskAgainMode::EverySite => EventType::KeykeeperPasskeyAskAgainEverySite,
        AskAgainMode::ChosenSites => EventType::KeykeeperPasskeyAskAgainChosenSites,
    };
    log_event(event, org_id, org_id, actor, device_type, ip, conn).await;
    Ok(true)
}

async fn org_view(org_id: &OrganizationId, conn: &DbConn) -> ApiResult<Value> {
    let msp = match MspClient::find_by_org(org_id, conn).await {
        Some(client) => {
            Msp::find_by_uuid(&client.msp_uuid, conn).await.map(|m| json!({ "id": m.uuid, "name": m.name }))
        }
        None => None,
    };
    let mut view = OrgPasskeyAskAgain::get(org_id, conn).await?.to_json();
    view["msp"] = json!(msp);
    // The MSP requires its setting for every client, so it can't be changed
    // here (DESIGN.md, "Required for every client").
    view["requiredByMsp"] = json!(is_locked(org_id, PASSKEY_ASK_AGAIN, conn).await);
    Ok(view)
}

/// Someone's own setting: `{mode, encryptedSites}`.
#[get("/keykeeper/accounts/passkey-ask-again")]
async fn get_own_setting(headers: Headers, conn: DbConn) -> JsonResult {
    Ok(Json(UserPasskeyAskAgain::get(&headers.user.uuid, &conn).await?.to_json()))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OwnSettingData {
    mode: String,
    /// Their chosen sites, encrypted with their account's key, only with
    /// `chosenSites`.
    encrypted_sites: Option<String>,
    /// Their master password or a one-time code (DESIGN.md, "Confirming
    /// sensitive changes").
    #[serde(flatten)]
    verification: PasswordOrOtpData,
}

/// Sets someone's own setting, confirmed with their master password or a
/// one-time code. Their account changes, so their apps sync it at the next
/// unlock.
#[put("/keykeeper/accounts/passkey-ask-again", data = "<data>")]
async fn put_own_setting(headers: Headers, data: Json<OwnSettingData>, conn: DbConn) -> JsonResult {
    let data = data.into_inner();
    let setting = match OwnAskAgain::from_request(&data.mode, data.encrypted_sites.as_deref()) {
        Ok(setting) => setting,
        Err(why) => err!(why),
    };
    data.verification.confirm_change(&headers.user, &conn).await?;
    let user_id = &headers.user.uuid;
    if UserPasskeyAskAgain::get(user_id, &conn).await? != setting {
        UserPasskeyAskAgain::set(user_id, &setting, &conn).await?;
        User::update_uuid_revision(user_id, &conn).await;
    }
    Ok(Json(UserPasskeyAskAgain::get(user_id, &conn).await?.to_json()))
}

/// The organization's setting, for its owners and admins (and its MSP's
/// admins, not technicians), as its Settings page shows it:
/// `{mode, sites, msp, requiredByMsp}`. Anyone else gets "not found":
/// upstream's web vault signs out on 403.
#[get("/keykeeper/organizations/<org_id>/passkey-ask-again")]
async fn get_org_setting(org_id: OrganizationId, headers: Headers, conn: DbConn) -> JsonResult {
    if !is_token_admin(&org_id, &headers.user.uuid, &conn).await {
        err_code!("Organization not found", Status::NotFound.code)
    }
    Ok(Json(org_view(&org_id, &conn).await?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OrgSettingData {
    mode: String,
    /// One site per entry, as typed, only with `chosenSites`.
    #[serde(default)]
    sites: Vec<String>,
    /// The caller's master password or a one-time code (DESIGN.md,
    /// "Confirming sensitive changes").
    #[serde(flatten)]
    verification: PasswordOrOtpData,
}

/// Turns asking again off, or on for every site or the sites given. Not
/// while its MSP requires its setting for every client. Confirmed with the
/// caller's master password or a one-time code. For an MSP's client, the
/// change is its own setting from then on, and goes in the MSP's activity
/// log.
#[put("/keykeeper/organizations/<org_id>/passkey-ask-again", data = "<data>")]
async fn put_org_setting(
    org_id: OrganizationId,
    headers: Headers,
    data: Json<OrgSettingData>,
    conn: DbConn,
) -> JsonResult {
    if !is_token_admin(&org_id, &headers.user.uuid, &conn).await {
        err_code!("Organization not found", Status::NotFound.code)
    }
    let data = data.into_inner();
    let setting = match AskAgain::from_request(&data.mode, &data.sites) {
        Ok(setting) => setting,
        Err(why) => err!(why),
    };
    refuse_if_required(&org_id, PASSKEY_ASK_AGAIN, setting.mode.is_on(), &conn).await?;
    data.verification.confirm_change(&headers.user, &conn).await?;
    let changed =
        set_org_setting(&org_id, &setting, &headers.user.uuid, headers.device.atype, &headers.ip.ip, &conn).await?;
    if changed && let Some(client) = MspClient::find_by_org(&org_id, &conn).await {
        let name = Organization::find_by_uuid(&org_id, &conn).await.map(|o| o.name).unwrap_or_default();
        Audit::by("client_passkey_ask_again_set", &headers)
            .org(&org_id, &name)
            .detail(setting.mode.as_str())
            .record(&client.msp_uuid, &conn)
            .await?;
    }
    Ok(Json(org_view(&org_id, &conn).await?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::DbPool;

    #[rocket::async_test]
    async fn an_organizations_setting_is_off_until_changed_and_each_change_counts_once() {
        let conn = DbPool::for_test().await;
        let org = Organization::new("Acme Dental".to_owned(), "billing@example.test", None, None);
        org.save(&conn).await.unwrap();
        assert_eq!(org_setting(&org.uuid, &conn).await, AskAgain::off());

        let actor = UserId::from("someone".to_owned());
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let every = AskAgain::from_request("everySite", &[]).unwrap();
        assert!(set_org_setting(&org.uuid, &every, &actor, 0, &ip, &conn).await.unwrap());
        assert_eq!(org_setting(&org.uuid, &conn).await, every);
        // The same again changes nothing.
        assert!(!set_org_setting(&org.uuid, &every, &actor, 0, &ip, &conn).await.unwrap());
        let chosen =
            AskAgain::from_request("chosenSites", &["Bank.test".to_owned(), "https://mail.test/x".to_owned()]).unwrap();
        assert!(set_org_setting(&org.uuid, &chosen, &actor, 0, &ip, &conn).await.unwrap());
        assert_eq!(org_setting(&org.uuid, &conn).await.sites, vec!["bank.test".to_owned(), "mail.test".to_owned()]);
        // Other sites are another setting.
        let other = AskAgain::from_request("chosenSites", &["bank.test".to_owned()]).unwrap();
        assert!(set_org_setting(&org.uuid, &other, &actor, 0, &ip, &conn).await.unwrap());
        assert!(set_org_setting(&org.uuid, &AskAgain::off(), &actor, 0, &ip, &conn).await.unwrap());
        assert_eq!(org_setting(&org.uuid, &conn).await, AskAgain::off());
    }

    #[rocket::async_test]
    async fn the_settings_go_with_their_organization_and_their_account() {
        let conn = DbPool::for_test().await;
        let org = Organization::new("Acme Dental".to_owned(), "billing@example.test", None, None);
        org.save(&conn).await.unwrap();
        let org_id = org.uuid.clone();
        OrgPasskeyAskAgain::set(&org_id, &AskAgain::from_request("everySite", &[]).unwrap(), &conn).await.unwrap();
        org.delete(&conn).await.unwrap();
        // Its row went with it: a new organization with the same id would be off.
        assert_eq!(OrgPasskeyAskAgain::get(&org_id, &conn).await.unwrap(), AskAgain::off());

        let mut user = User::new("ana@example.test", None);
        user.create(&conn).await.unwrap();
        let user_id = user.uuid.clone();
        assert_eq!(own_setting(&user_id, &conn).await, OwnAskAgain::off());
        let every = OwnAskAgain::from_request("everySite", None).unwrap();
        UserPasskeyAskAgain::set(&user_id, &every, &conn).await.unwrap();
        assert_eq!(own_setting(&user_id, &conn).await, every);
        user.delete(&conn).await.unwrap();
        assert_eq!(UserPasskeyAskAgain::get(&user_id, &conn).await.unwrap(), OwnAskAgain::off());
    }
}
