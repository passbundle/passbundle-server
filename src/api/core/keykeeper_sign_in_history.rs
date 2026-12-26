// Keykeeper: the sign-in history and "This wasn't me" (DESIGN.md, "Sign-in
// history and 'This wasn't me'", in the meta repo). What the server keeps is
// src/db/models/keykeeper_recovery_sign_ins.rs.
//
// The history is the person's own: each route here reads it by the account of
// the session, or of an emailed link's token, and takes no other account's
// id. No organization, MSP, or admin page has a route to it.
//
// A "This wasn't me" link's token is after the `#` in the email's link, so
// opening it, as mail scanners do, sends the token nowhere. It's taken only
// in a POST's body, by the page once the person says yes, and once.

use std::net::IpAddr;

use chrono::{NaiveDateTime, TimeDelta, Utc};
use rocket::{Route, serde::json::Json};
use serde_json::Value;

use super::{
    keykeeper_new_device::describe_device,
    keykeeper_recovery::{notices, sign_device_out},
};
use crate::{
    CONFIG,
    api::{ApiResult, EmptyResult, JsonResult, WS_USERS},
    auth::{AuthMethod, ClientIp, Headers},
    db::{
        DbConn,
        models::{
            Device, DeviceId, User, UserId,
            keykeeper_recovery::{RequestKind, RequestSecondStep},
            keykeeper_recovery_sign_ins::{
                DeviceSession, KeptSignIn, NotMeLink, NotMeToken, RecoveredNotMe, SIGN_IN_HISTORY_DAYS, SessionProof,
                SignInHow, SignInRecord, not_me_for_recovery,
            },
            keykeeper_recovery_steps::Ended,
        },
    },
    keykeeper_location,
    mail::{self, CanceledBy, RecoveryNotice},
    ratelimit,
    util::format_date,
};

pub fn routes() -> Vec<Route> {
    routes![sign_ins, sign_out, not_me, not_me_about, recovered_not_me]
}

/// One answer for a link that never was, was used, or ran out, so it says
/// nothing of any account.
const LINK_DOESNT_WORK: &str = "This link doesn't work any more. It works once, for 7 days.";
const NOT_SIGNED_IN: &str = "That device isn't signed in to your account.";
/// One answer for any request but a recovery a signed-in device may answer
/// with "This wasn't me".
const NOT_ANSWERABLE: &str = "That recovery isn't one this can answer.";
/// A recovery the account's sessions ended after: its device was signed out
/// then, as every device was, and its email's link ended with them.
const SESSIONS_ENDED_SINCE: &str = "Every device was signed out after this recovery, that one too, so This wasn't me has nothing left to do here. If a device you don't know is signed in now, sign it out in Sign-in history.";

/// What a sign-in showed besides how it got in: the second step it passed,
/// where it's one that counts, and for one with another device's approval,
/// the device that approved it. And what its session is kept as proven by.
#[derive(Default)]
pub struct Shown {
    pub second_step: Option<RequestSecondStep>,
    pub approved_by: Option<DeviceId>,
    pub proof: Option<SessionProof>,
    /// Whether that second step is a method two-step login rules count
    /// (keykeeper_two_step, `counts`), just shown, not remembered.
    pub counted_method: bool,
}

impl Shown {
    #[cfg(test)]
    pub const fn second_step(second_step: Option<RequestSecondStep>) -> Self {
        Self {
            second_step,
            approved_by: None,
            proof: None,
            counted_method: false,
        }
    }

    pub const fn single_sign_on(second_step: Option<RequestSecondStep>, counted_method: bool) -> Self {
        Self {
            second_step,
            approved_by: None,
            proof: Some(SessionProof::SingleSignOn),
            counted_method,
        }
    }
}

/// What a sign-in on `device`, by `method`, from `ip`, leaves behind.
pub struct Told {
    /// What the history keeps of it, to be saved with its session
    /// (`Device::save_signed_in_with`). None for an organization's API key, which
    /// signs nobody in.
    pub kept: Option<KeptSignIn>,
    /// Whether the new-sign-in email went, so upstream's isn't sent as well.
    pub by_email: bool,
    /// Whether it's a new sign-in on that device, which the person hears of:
    /// the device has no session now. It never signed in, was signed out, or
    /// its account's sessions ended since (`DeviceSession`).
    pub fresh: bool,
}

/// A sign-in is about to get its session: what the history keeps of it, with
/// the second step it passed where that's one that counts; and for a device
/// without a session, the new-sign-in email (upstream's new-device email,
/// ours now), with its "This wasn't me" link. The email goes first, as
/// upstream's does: a server set to require it refuses the sign-in when
/// neither can be sent, and then nothing is kept and there's no session.
pub async fn signing_in(
    user: &User,
    device: &Device,
    method: &AuthMethod,
    shown: Shown,
    ip: &IpAddr,
    conn: &DbConn,
) -> Told {
    let now = Utc::now().naive_utc();
    let fresh = !DeviceSession::established(device, now, conn).await;
    let Some(how) = SignInHow::of(method) else {
        return Told {
            kept: None,
            by_email: false,
            fresh,
        };
    };
    let ip = ip.to_string();
    let sign_in = SignInRecord::new(&user.uuid, device, how, &ip, now).with_second_step(shown.second_step);
    let (mut not_me, mut by_email) = (None, false);
    if fresh && CONFIG.mail_enabled() {
        let (link, token) = NotMeToken::new(&sign_in, now);
        let notice = RecoveryNotice::NewSignIn {
            device: &describe_device(device.atype, &device.name),
            ip: &ip,
            at: &now,
            how,
            not_me_token: &token,
        };
        match mail::send_recovery_notice(&user.email, &notice).await {
            Ok(()) => (not_me, by_email) = (Some(link), true),
            Err(e) => error!("Error sending a new sign-in's email: {e:#?}"),
        }
    }
    Told {
        kept: Some(KeptSignIn {
            sign_in,
            not_me,
            approved_by: shown.approved_by,
        }),
        by_email,
        fresh,
    }
}

/// Deletes sign-ins older than 90 days, and links that ran out, everyone's:
/// part of the scheduled job (keykeeper_recovery/clock.rs).
pub async fn clean_up(now: NaiveDateTime, conn: &DbConn) -> EmptyResult {
    SignInRecord::delete_older_than(now - TimeDelta::days(SIGN_IN_HISTORY_DAYS), conn).await?;
    NotMeToken::delete_expired(now, conn).await
}

/// Settings, "Sign-in history": the session's own account's, newest first,
/// the last 90 days whether or not the job has run, at most 500; and above
/// it, every device signed in now, however long ago it signed in and however
/// many sign-ins came since, each with "Sign out this device". The place is
/// worked out here from the server's own location database, so no address
/// leaves it.
#[get("/keykeeper/sign-ins")]
async fn sign_ins(headers: Headers, conn: DbConn) -> JsonResult {
    let now = Utc::now().naive_utc();
    let kept_from = now - TimeDelta::days(SIGN_IN_HISTORY_DAYS);
    let live = DeviceSession::live(&headers.user.uuid, now, &conn).await?;
    let signed_in: Vec<Value> = live
        .iter()
        .map(|(device, started)| {
            json!({
                "deviceIdentifier": device.uuid,
                "device": describe_device(device.atype, &device.name),
                "deviceType": device.atype,
                "signedIn": format_date(started),
                "lastUsed": format_date(&device.updated_at),
                "thisDevice": device.uuid == headers.device.uuid,
                "canSignOut": true,
                "object": "keykeeperSignedInDevice",
            })
        })
        .collect();
    let data: Vec<Value> = SignInRecord::find_by_user(&headers.user.uuid, &conn)
        .await?
        .iter()
        .filter(|sign_in| sign_in.created_at > kept_from)
        .map(|sign_in| {
            json!({
                "id": sign_in.uuid,
                "date": format_date(&sign_in.created_at),
                "device": describe_device(sign_in.device_type, &sign_in.device_name),
                "deviceType": sign_in.device_type,
                "deviceIdentifier": sign_in.device_uuid,
                "thisDevice": sign_in.device_uuid == headers.device.uuid,
                // Whether "Sign out this device" has anything to sign out.
                "canSignOut": live.iter().any(|(device, _)| device.uuid == sign_in.device_uuid),
                "how": sign_in.how,
                "ipAddress": sign_in.ip,
                "location": keykeeper_location::describe(&sign_in.ip),
                "object": "keykeeperSignIn",
            })
        })
        .collect();
    Ok(Json(json!({
        "signedIn": signed_in,
        "data": data,
        "keptDays": SIGN_IN_HISTORY_DAYS,
        "locationSource": keykeeper_location::attribution(),
        "object": "list",
    })))
}

/// "Sign out this device", from the history, or a device signing itself out:
/// one of the session's own account's devices, and the same 404 for any other
/// id.
#[post("/keykeeper/sign-ins/<device_id>/sign-out")]
async fn sign_out(device_id: DeviceId, headers: Headers, conn: DbConn) -> JsonResult {
    let Some(device) = Device::find_by_uuid_and_user(&device_id, &headers.user.uuid, &conn).await else {
        err_code!(NOT_SIGNED_IN, 404)
    };
    sign_device_out(&headers.user, &device.uuid, &conn).await?;
    Ok(Json(json!({
        "signedOut": describe_device(device.atype, &device.name),
        "object": "keykeeperDeviceSignedOut",
    })))
}

#[derive(Deserialize)]
struct LinkData {
    token: String,
}

/// The link a token names, for both of its routes, limited by address alone:
/// 32 random bytes can't be guessed, and a limit by account would let whoever
/// knows the account's id use it up and hold the person's own link back.
async fn link_of(data: &LinkData, ip: &ClientIp, now: NaiveDateTime, conn: &DbConn) -> ApiResult<NotMeLink> {
    ratelimit::check_limit_recovery(&ip.ip)?;
    let Some(link) = NotMeLink::find(&data.token, now, conn).await? else {
        err_code!(LINK_DOESNT_WORK, 404)
    };
    Ok(link)
}

/// What the "This wasn't me" page says before it asks, "Sign out <device> and
/// change your master password?": what the email said already. It changes
/// nothing, and the link still works after.
#[post("/keykeeper/not-me/about", data = "<data>")]
async fn not_me_about(data: Json<LinkData>, ip: ClientIp, conn: DbConn) -> JsonResult {
    let link = link_of(&data, &ip, Utc::now().naive_utc(), &conn).await?;
    Ok(Json(json!({
        "device": describe_device(link.device_type, &link.device_name),
        "at": format_date(&link.at),
        "how": link.how.map(SignInHow::as_str),
        "ipAddress": link.ip,
        "location": keykeeper_location::describe(&link.ip),
        "locationSource": keykeeper_location::attribution(),
        "newPasswordSet": link.new_password_set(),
        "object": "keykeeperNotMeLink",
    })))
}

/// "This wasn't me", from an email's link, once the person says yes: signs
/// that device out, cancels every request to get back in, and has the next
/// unlock on any device ask for a new master password. The email and every
/// device hear of it. `newPasswordSet` says the device had set a new master
/// password (it finished getting back in, or a reset of its was saved), so
/// the person can't be asked for the current one: nothing asks, and the page
/// sends them to set their own from a device that still unlocks.
#[post("/keykeeper/not-me", data = "<data>")]
async fn not_me(data: Json<LinkData>, ip: ClientIp, conn: DbConn) -> JsonResult {
    let now = Utc::now().naive_utc();
    let link = link_of(&data, &ip, now, &conn).await?;
    let Some(ended) = link.sign_out(now, &conn).await? else {
        err_code!(LINK_DOESNT_WORK, 404)
    };
    let device = describe_device(link.device_type, &link.device_name);
    let must_change = told_not_me(&link.user, &device, &ended, link.new_password_set(), &conn).await;
    Ok(Json(json!({
        "signedOut": device,
        "mustChangePassword": must_change,
        "newPasswordSet": link.new_password_set(),
        "object": "keykeeperNotMe",
    })))
}

/// Whether "This wasn't me" about a device has the account's next unlock ask
/// for a new master password: where it has one, and that device didn't set it
/// (`new_password_set`), so the person knows the current one.
async fn asks_for_a_new_one(user: &UserId, new_password_set: bool, conn: &DbConn) -> bool {
    !new_password_set && User::find_by_uuid(user, conn).await.is_some_and(|user| !user.password_hash.is_empty())
}

/// "This wasn't me" was saved about `device`, and `ended` is what it ended:
/// the email and every device hear of it, and then the open connections of
/// the devices signed out close. Gives back whether the account's next unlock
/// asks for a new master password (`asks_for_a_new_one`).
async fn told_not_me(user: &UserId, device: &str, ended: &Ended, new_password_set: bool, conn: &DbConn) -> bool {
    crate::api::core::forget_reload_keys(user);
    let must_change = asks_for_a_new_one(user, new_password_set, conn).await;
    if let Some(user) = User::find_by_uuid(user, conn).await {
        notices::canceled(&user.email, &ended.canceled, CanceledBy::NotMe, None, conn).await;
        let notice = RecoveryNotice::NotMe {
            device,
        };
        notices::tell(&user, &notice, conn).await;
    }
    // Then the open connections of the devices signed out close, once they've
    // heard it: nothing more reaches them.
    WS_USERS.close_devices(user, &ended.devices);
    must_change
}

/// "This wasn't me" from a signed-in device, for the notice its sign-in
/// carried, "Your account was recovered on <device> at <time>."
/// (`KeykeeperRecovered`): it does what the email's link does about that
/// recovery's device, from any session of the account, and from no recovery
/// session, which the guard takes no token of. Only for one of the account's
/// recoveries that finished in the last 90 days on another device than the
/// session's; the same 404 for any other id, which changes nothing. Once the
/// account's sessions have ended since (a new master password, a key change,
/// another recovery, "Deauthorize sessions"), it's refused with what
/// happened, and changes nothing: that device was signed out then, as every
/// device was, and the recovery's email link ended with them. Answering again
/// would only ask for yet another new master password. It acts once for each
/// recovery: asked again, it answers as it did and does nothing more, so a
/// session can't send the email again and again or lock every tab again and
/// again (review RW2-3); and it's limited by address, as the email's links
/// are. `newPasswordSet` says whether the recovery set a new master password,
/// as every kind but a lost second step does: then the person can't be asked
/// for the current one, and nothing asks.
#[post("/keykeeper/recovered/<id>/not-me")]
async fn recovered_not_me(id: &str, headers: Headers, conn: DbConn) -> JsonResult {
    ratelimit::check_limit_recovery(&headers.ip.ip)?;
    let now = Utc::now().naive_utc();
    let user = &headers.user.uuid;
    let found = not_me_for_recovery(user, id, &headers.device.uuid, now, &conn).await?;
    let request = match &found {
        RecoveredNotMe::Answered(request, _) | RecoveredNotMe::AnsweredBefore(request) => request,
        RecoveredNotMe::SessionsEndedSince => err!(SESSIONS_ENDED_SINCE),
        RecoveredNotMe::NotAnswerable => err_code!(NOT_ANSWERABLE, 404),
    };
    let name = request.device_name.as_deref().unwrap_or_default();
    let device = describe_device(request.device_type.unwrap_or(-1), name);
    let new_password_set = request.kind() != Some(RequestKind::SecondStep);
    let must_change = match &found {
        RecoveredNotMe::Answered(_, ended) => told_not_me(user, &device, ended, new_password_set, &conn).await,
        _ => asks_for_a_new_one(user, new_password_set, &conn).await,
    };
    Ok(Json(json!({
        "signedOut": device,
        "mustChangePassword": must_change,
        "newPasswordSet": new_password_set,
        "object": "keykeeperNotMe",
    })))
}

#[cfg(test)]
mod tests;
