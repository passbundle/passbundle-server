// Keykeeper: when a login was last used (DESIGN.md, "When a login was last
// used"). Each account's apps keep a map of its items' ids to the day each was
// last used, encrypted with the account's key, and merge their copies here:
// the server keeps one ciphertext per account and never learns which item was
// used. Saving it changes nothing else: no item, not the account's revision
// date, and no other device is told to sync; each reads it at its own next
// sync.
//
// For an organization's owners and admins, its event log says when each of
// its items was last used and by whom (the fills, copies, and views the apps
// report), and where the log starts, so the admin console can say plainly
// when it doesn't reach back far enough to know.

use rocket::{Route, http::Status, serde::json::Json};
use serde_json::{Value, json};

use crate::{
    CONFIG,
    api::JsonResult,
    auth::Headers,
    db::{
        DbConn,
        models::{
            LastUsedDays, Membership, MembershipStatus, MembershipType, OrgLastUsed, OrganizationId, SignedIn, UserId,
            valid_last_used,
        },
    },
    util::format_date,
};

pub fn routes() -> Vec<Route> {
    routes![get_last_used, put_last_used, org_last_used]
}

fn view(days: Option<&LastUsedDays>) -> Value {
    json!({
        "object": "keykeeperLastUsed",
        "data": days.map(|d| d.data.clone()),
        "revisionDate": days.map(|d| format_date(&d.revision_date)),
    })
}

/// The caller's map, still encrypted, or none saved yet.
#[get("/keykeeper/last-used")]
async fn get_last_used(headers: Headers, conn: DbConn) -> JsonResult {
    Ok(Json(view(LastUsedDays::find(&headers.user.uuid, &conn).await?.as_ref())))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LastUsedData {
    data: String,
}

/// Saves the caller's map over the one saved. Unlike the settings document,
/// it tells no other device to sync, and the account's revision stays: the
/// map changes every day something is used, and nobody needs it sooner than
/// their next sync.
#[put("/keykeeper/last-used", data = "<data>")]
async fn put_last_used(data: Json<LastUsedData>, headers: Headers, conn: DbConn) -> JsonResult {
    if !valid_last_used(&data.data) {
        err!("When items were last used must be encrypted with your account's key, and at most 1 MB")
    }
    // Under the account's key, so saved only if this session hasn't ended
    // since it signed in (keykeeper_stale_saves).
    let signed_in = SignedIn::of(&headers.user);
    let saved = LastUsedDays::save(&headers.user.uuid, Some(&signed_in), &data.data, &conn).await?;
    Ok(Json(view(Some(&saved))))
}

/// Whether someone is a confirmed owner or admin of the organization.
async fn owner_or_admin(org_id: &OrganizationId, user: &UserId, conn: &DbConn) -> bool {
    Membership::find_by_user_and_org(user, org_id, conn).await.is_some_and(|m| {
        m.status == MembershipStatus::Confirmed as i32
            && (m.atype == MembershipType::Owner as i32 || m.atype == MembershipType::Admin as i32)
    })
}

/// For an organization's confirmed owners and admins (an MSP's staff among
/// them where that's their role in the client): each of its items with a use
/// in its event log, the latest, and whose (`actingUserId`, the account's id,
/// as the event log has it; the page names people from the member list it
/// loads), with where the log starts (`since`) and how many days this server
/// keeps events (`keptDays`, null for as long as it runs). Without an event
/// log (a family, or a server with org events off), `on` is false and there's
/// nothing to say. Anyone else gets "not found", whether the organization
/// exists or not, as for the members' own passwords: upstream's web vault
/// signs out on 403.
#[get("/keykeeper/organizations/<org_id>/last-used")]
async fn org_last_used(org_id: OrganizationId, headers: Headers, conn: DbConn) -> JsonResult {
    if !owner_or_admin(&org_id, &headers.user.uuid, &conn).await {
        err_code!("Organization not found", Status::NotFound.code)
    }
    let kept_days = CONFIG.events_days_retain().filter(|&days| days != 0);
    let on = CONFIG.org_events_enabled() && super::keykeeper_plan_limits::company_features_on(&org_id, &conn).await?;
    if !on {
        return Ok(Json(json!({
            "object": "keykeeperOrgLastUsed",
            "on": false,
            "since": null,
            "keptDays": kept_days,
            "data": [],
            "continuationToken": null,
        })));
    }
    let log = OrgLastUsed::of(&org_id, &conn).await?;
    let data: Vec<Value> = log
        .uses
        .iter()
        .map(|used| {
            json!({
                "cipherId": used.cipher,
                "date": format_date(&used.date),
                "actingUserId": used.user,
            })
        })
        .collect();
    Ok(Json(json!({
        "object": "keykeeperOrgLastUsed",
        "on": true,
        "since": log.since.as_ref().map(format_date),
        "keptDays": kept_days,
        "data": data,
        "continuationToken": null,
    })))
}
