// Keykeeper: what tells a person that someone is getting back into their
// account, and Cancel (DESIGN.md, "Notices and Cancel", in the meta repo).
// The emails' words are src/mail.rs's. Their devices ask `waiting` while
// they're open, and hear of something new at once where they listen: an open
// app is told to sync, and a phone gets the push a waiting sign-in sends.
//
// A request's links in email carry a token after the `#`, kept only as its
// SHA-256, and need nothing else: canceling only stops something, and "sign
// that device out" refuses a device that has shown the master password since.

use chrono::{NaiveDateTime, TimeDelta, Utc};
use rocket::{Route, serde::json::Json};
use serde_json::Value;

use super::{
    EMAIL_STOPPED,
    deleting::put_only_owner_of,
    settings::{policy_org, wait_json},
};
use crate::{
    CONFIG,
    api::{ApiResult, EmptyResult, JsonResult, UpdateType, WS_USERS, core::keykeeper_new_device::describe_device},
    auth::{ClientIp, Headers},
    db::{
        DbConn,
        models::{
            Device, DeviceId, User,
            keykeeper_recovery::{
                AccountRecovery, CANCELED_BY_EMAIL_CHANGE, CANCELED_BY_EMAIL_LINK, CANCELED_BY_KEY_CHANGE,
                CANCELED_BY_NO_EMAIL, CANCELED_BY_NOT_ME, CANCELED_BY_PASSWORD_CHANGE, CANCELED_BY_POLICY,
                CANCELED_BY_SIGN_OUT, CANCELED_BY_TWO_STEP_RESET, ENDED_ONLY_OWNER, POLICY_CANCEL_REFUSED,
                RecoveryRequest, RequestKind, RequestState, StateChange, StateChanged, Waits, email_stopped_for,
            },
            keykeeper_recovery_steps::DeviceOut,
            sso_hash, sso_random,
        },
    },
    keykeeper_location, keykeeper_push,
    mail::{self, CanceledBy, RecoveryNotice},
    ratelimit,
    util::format_date,
};

pub fn routes() -> Vec<Route> {
    routes![waiting, cancel, cancel_by_email, cancel_by_email_about, sign_out_by_email]
}

/// How long the devices' list keeps what ended.
const RECENT_DAYS: i64 = 7;

const NO_SUCH_REQUEST: &str = "This request has ended.";
const LINK_DOESNT_WORK: &str = "This link doesn't work any more. The request may have ended already.";

/// Sends a notice to an address, if the server sends email. One that can't be
/// sent is logged, and stops nothing.
pub async fn send(address: &str, notice: &RecoveryNotice<'_>) {
    #[cfg(test)]
    super::tests::keep_sent(address, notice);
    if CONFIG.mail_enabled()
        && let Err(e) = deliver(address, notice).await
    {
        error!("Error sending a recovery notice: {e:#?}");
    }
}

/// Hands a notice to the mail service, and says whether it took it. A unit
/// test keeps what it would send (`tests::keep_sent`; a test's server sends
/// none through `send`), and says whether its mail works
/// (`tests::MAIL_WORKS`).
pub async fn deliver(address: &str, notice: &RecoveryNotice<'_>) -> EmptyResult {
    #[cfg(test)]
    {
        super::tests::keep_sent(address, notice);
        if let Ok(works) = super::tests::MAIL_WORKS.try_with(|works| *works) {
            return if works {
                Ok(())
            } else {
                err!("This test's mail doesn't work")
            };
        }
    }
    mail::send_recovery_notice(address, notice).await
}

/// Tells the account's open apps to sync, so they ask what's waiting, and
/// its phones that something is.
pub async fn tell_devices(user: &User, conn: &DbConn) {
    keykeeper_push::notify(&user.uuid, keykeeper_push::Kind::SignIn, None);
    WS_USERS.send_user_update(UpdateType::SyncSettings, user, None, conn).await;
}

/// Tells the person by email and on every device.
pub async fn tell(user: &User, notice: &RecoveryNotice<'_>, conn: &DbConn) {
    send(&user.email, notice).await;
    tell_devices(user, conn).await;
}

/// The device that started a request, in words.
pub fn device_of(request: &RecoveryRequest) -> Option<String> {
    let name = request.device_name.as_deref().unwrap_or_default();
    request.device_type.map(|atype| describe_device(atype, name))
}

/// A request's wait started: by email, with the link that cancels it, and on
/// every device.
pub async fn started(user: &User, request: &RecoveryRequest, cancel_token: &str, conn: &DbConn) {
    let (Some(kind), Some(at), Some(ends)) = (request.kind(), request.started_at, request.ends_at) else {
        return;
    };
    let device = device_of(request);
    let notice = RecoveryNotice::Started {
        kind,
        device: device.as_deref().unwrap_or("a device"),
        ip: &request.ip,
        at: &at,
        ends: &ends,
        cancel_token,
        ends_two_step: request.ends_two_step(),
    };
    tell(user, &notice, conn).await;
    super::owners::started(user, request, conn).await;
    #[cfg(test)]
    super::tests::while_starting(user, conn).await;
}

/// A recovery is about to be saved: the email and every device hear of it
/// while the person's sessions still exist. Only what's saved gets its
/// receipt, with the "This wasn't me" link, after (`finished`).
pub async fn finishing(user: &User, request: &RecoveryRequest, ip: &str, now: NaiveDateTime, conn: &DbConn) {
    let (Some(kind), device) = (request.kind(), device_of(request)) else {
        return;
    };
    let notice = RecoveryNotice::Finishing {
        kind,
        device: device.as_deref().unwrap_or("a device"),
        ip,
        at: &now,
    };
    tell(user, &notice, conn).await;
    #[cfg(test)]
    super::tests::while_finishing(&request.uuid, conn).await;
}

/// A recovery was saved: its receipt, with its "This wasn't me" link.
pub async fn finished(
    user: &User,
    request: &RecoveryRequest,
    ip: &str,
    now: NaiveDateTime,
    not_me_token: Option<&str>,
    conn: &DbConn,
) {
    let (Some(kind), device) = (request.kind(), device_of(request)) else {
        return;
    };
    let notice = RecoveryNotice::Finished {
        kind,
        device: device.as_deref().unwrap_or("a device"),
        ip,
        at: &now,
        not_me_token,
    };
    tell(user, &notice, conn).await;
}

/// Requests were canceled: an email to `address` for each whose notices had
/// gone out, and the event in the logs that keep it (`owners`).
pub async fn canceled(
    address: &str,
    requests: &[RecoveryRequest],
    by: CanceledBy<'_>,
    sign_out_token: Option<&str>,
    conn: &DbConn,
) {
    tell_canceled(address, requests, by, sign_out_token).await;
    for request in requests {
        super::owners::canceled(request, &request.user_uuid, conn).await;
    }
}

/// `canceled`'s emails alone: none for one that never started its wait, which
/// told nobody.
pub async fn tell_canceled(
    address: &str,
    requests: &[RecoveryRequest],
    by: CanceledBy<'_>,
    sign_out_token: Option<&str>,
) {
    for request in requests {
        let (Some(kind), Some(_)) = (request.kind(), request.started_at) else {
            continue;
        };
        let device = device_of(request);
        let notice = RecoveryNotice::Canceled {
            kind,
            device: device.as_deref(),
            by,
            after_release: request.released_at.is_some(),
            sign_out_token,
        };
        send(address, &notice).await;
    }
}

/// A request as the account's devices are shown it.
fn request_json(request: &RecoveryRequest, this_device: &DeviceId, policy: Option<&str>) -> Value {
    json!({
        "id": request.uuid,
        "kind": request.kind,
        "stage": request.state,
        "device": device_of(request),
        "deviceType": request.device_type,
        "thisDevice": request.device_uuid.as_ref() == Some(this_device),
        "ipAddress": (!request.ip.is_empty()).then_some(&request.ip),
        "location": keykeeper_location::describe(&request.ip),
        "startedAt": request.started_at.as_ref().map(format_date),
        "endsAt": request.ends_at.as_ref().map(format_date),
        "approved": request.approved_at.is_some(),
        "endsTwoStep": request.ends_two_step(),
        // Started by an organization's policy, which alone cancels it.
        "organization": request.started_by_policy.then_some(policy).flatten(),
        "mayCancel": !request.started_by_policy,
        "object": "keykeeperRecoveryRequest",
    })
}

/// Who or what canceled a request, for the account's devices.
pub(in crate::api::core) async fn canceled_by_json(request: &RecoveryRequest, conn: &DbConn) -> Value {
    if let Some(device) = request.canceling_device() {
        let device = Device::find_by_uuid_and_user(&device, &request.user_uuid, conn).await;
        return json!({ "by": "device", "device": device.map(|d| describe_device(d.atype, &d.name)) });
    }
    let Some(by) = request.canceled_by.as_deref() else {
        return Value::Null;
    };
    let cause = [
        crate::db::models::keykeeper_recovery_helpers::HELPERS_OFF,
        crate::db::models::keykeeper_recovery_helpers::CANCELED_BY_HELPER_CHANGE,
        crate::db::models::keykeeper_recovery_helpers::requests::DENIED,
        crate::db::models::keykeeper_recovery_helpers::SUPERSEDED,
        CANCELED_BY_EMAIL_LINK,
        CANCELED_BY_SIGN_OUT,
        CANCELED_BY_KEY_CHANGE,
        CANCELED_BY_PASSWORD_CHANGE,
        CANCELED_BY_EMAIL_CHANGE,
        CANCELED_BY_NOT_ME,
        CANCELED_BY_NO_EMAIL,
        CANCELED_BY_POLICY,
        CANCELED_BY_TWO_STEP_RESET,
    ]
    .contains(&by);
    if cause {
        return json!({ "by": by, "device": null });
    }
    json!({ "by": "device", "device": null })
}

/// What ended since `since`, or went wrong, as the devices are shown it. None
/// for what nobody was told of.
async fn recent_json(request: &RecoveryRequest, since: NaiveDateTime, conn: &DbConn) -> Option<Value> {
    let recent = |at: Option<NaiveDateTime>| at.filter(|at| *at > since);
    let (what, at) = match request.state()? {
        RequestState::Done if request.kind() != Some(RequestKind::Delete) => ("finished", recent(request.finished_at)?),
        RequestState::Canceled if request.started_at.is_some() => ("canceled", recent(request.canceled_at)?),
        RequestState::Expired if request.canceled_by.as_deref() == Some(ENDED_ONLY_OWNER) => {
            ("not-deleted", recent(request.canceled_at)?)
        }
        _ if request.second_step_misses > 0 => ("wrong-second-step", recent(Some(request.created_at))?),
        _ => return None,
    };
    let mut body = json!({
        "id": request.uuid,
        "kind": request.kind,
        "what": what,
        "at": format_date(&at),
        "device": device_of(request),
        "ipAddress": (!request.ip.is_empty()).then_some(&request.ip),
        "location": keykeeper_location::describe(&request.ip),
        "canceledBy": canceled_by_json(request, conn).await,
        "afterRelease": request.released_at.is_some(),
        // A finished recovery a signed-in device may still answer with "This
        // wasn't me": none the account's sessions ended after.
        "mayAnswer": what == "finished" && request.not_me_open,
        "object": "keykeeperRecoveryEnded",
    });
    if request.canceled_by.as_deref() == Some(crate::db::models::keykeeper_recovery_helpers::requests::DENIED) {
        body["message"] = json!(crate::api::core::keykeeper_recovery_helpers::requests::WARNING);
    }
    Some(body)
}

/// What's waiting on the account, for the prompt on every signed-in device
/// and Settings, "Getting back in"; what ended in the last week; and a wait
/// on its way down.
#[get("/keykeeper/recovery/waiting")]
async fn waiting(headers: Headers, conn: DbConn) -> JsonResult {
    let now = Utc::now().naive_utc();
    let user = &headers.user.uuid;
    let requests = RecoveryRequest::find_by_user(user, &conn).await?;
    let policy = if requests.iter().any(|r| r.started_by_policy) {
        policy_org(user, &conn).await?
    } else {
        None
    };
    let mut open = Vec::new();
    for row in requests.iter().filter(|r| matches!(r.state(), Some(RequestState::Waiting | RequestState::Released))) {
        let mut body = request_json(row, &headers.device.uuid, policy.as_deref());
        put_only_owner_of(&mut body, row, &conn).await;
        if matches!(row.kind(), Some(RequestKind::Helper | RequestKind::Code | RequestKind::SecondStep))
            && let Some(helper) =
                crate::db::models::keykeeper_recovery_helpers::HelperRequest::opener(&row.uuid, &conn).await?
            && let Some(helper) = User::find_by_uuid(&helper, &conn).await
        {
            body["message"] =
                json!(crate::api::core::keykeeper_recovery_helpers::requests::update(helper.display_name(), row));
        }
        open.push(body);
    }
    let mut recent = Vec::new();
    for request in &requests {
        recent.extend(recent_json(request, now - TimeDelta::days(RECENT_DAYS), &conn).await);
    }
    let waits = Waits::of(user, &conn).await?;
    let email_stopped = !super::sends_email()
        && AccountRecovery::find(user, &conn).await?.is_some_and(|a| a.server_sent_email == Some(true))
        && (email_stopped_for(&requests)
            || crate::db::models::keykeeper_recovery_helpers::Entry::has_any(user, &conn).await);
    Ok(Json(json!({
        "data": open,
        "recent": recent,
        "waits": {
            "code": wait_json(&waits.code, now),
            "secondStep": wait_json(&waits.second_step, now),
            "helper": wait_json(&waits.helper, now),
        },
        "notice": email_stopped.then_some(EMAIL_STOPPED),
        "locationSource": keykeeper_location::attribution(),
        "serverDate": format_date(&now),
        "object": "list",
    })))
}

/// What the person does after a Cancel that came once the vault's key was
/// given: the key change is offered, ticked.
fn after_cancel(request: &RecoveryRequest) -> Value {
    json!({
        "canceled": true,
        "id": request.uuid,
        "kind": request.kind,
        "device": device_of(request),
        "afterRelease": request.released_at.is_some(),
        "object": "keykeeperRecoveryCanceled",
    })
}

/// Cancel, from any signed-in session of the account. A recovery session
/// isn't one: its token isn't a login's, so the guard refuses it.
#[post("/keykeeper/recovery/requests/<id>/cancel")]
async fn cancel(id: &str, headers: Headers, conn: DbConn) -> JsonResult {
    let token = sso_random();
    let now = Utc::now().naive_utc();
    let user = &headers.user;
    let changed =
        RecoveryRequest::cancel_from(&user.uuid, id, &headers.device.uuid, sso_hash(&token), now, &conn).await?;
    let request = match changed {
        StateChanged::Changed(request) => request,
        StateChanged::ByPolicy(_) => err!(POLICY_CANCEL_REFUSED),
        StateChanged::Refused(_) | StateChanged::Strict(_) | StateChanged::Gone => err_code!(NO_SUCH_REQUEST, 404),
    };
    let device = describe_device(headers.device.atype, &headers.device.name);
    // The link that signs this device out, if the Cancel kept one.
    let sign_out = request.cancel_token_hash.is_some().then_some(token.as_str());
    canceled(&user.email, std::slice::from_ref(&request), CanceledBy::Device(&device), sign_out, &conn).await;
    tell_devices(user, &conn).await;
    Ok(Json(after_cancel(&request)))
}

#[derive(Deserialize)]
pub(super) struct LinkData {
    pub(super) token: String,
}

/// The open request a cancel email's link names, for both of the link's
/// routes, with their one limit by address and their one answer for a link
/// that never was and one whose request has ended.
async fn cancel_link_of(data: &LinkData, ip: &ClientIp, conn: &DbConn) -> ApiResult<RecoveryRequest> {
    ratelimit::check_limit_recovery(&ip.ip)?;
    let Some(found) = RecoveryRequest::find_by_cancel_link(&sso_hash(&data.token), conn).await? else {
        err_code!(LINK_DOESNT_WORK, 404)
    };
    Ok(found)
}

/// What the cancel email's page says before it asks: what the link would
/// cancel, a way back or a delete, the device that started it (none for a
/// delete), when its wait started and ends, and whether the link can cancel
/// it (`mayCancel`): not one an organization's policy started or took over,
/// which only the policy cancels, so the page says so instead of asking. It
/// changes nothing, and the link still works after.
#[post("/keykeeper/recovery/cancel-by-email/about", data = "<data>")]
pub(super) async fn cancel_by_email_about(data: Json<LinkData>, ip: ClientIp, conn: DbConn) -> JsonResult {
    let request = cancel_link_of(&data, &ip, &conn).await?;
    Ok(Json(json!({
        "kind": request.kind,
        "device": device_of(&request),
        "startedAt": request.started_at.as_ref().map(format_date),
        "endsAt": request.ends_at.as_ref().map(format_date),
        "mayCancel": !request.cancel_refused(CANCELED_BY_EMAIL_LINK),
        "object": "keykeeperCancelLink",
    })))
}

/// "This wasn't me: cancel it", from an email: the token alone. A link that
/// never was, and one whose request has ended, get the same answer.
#[post("/keykeeper/recovery/cancel-by-email", data = "<data>")]
pub(super) async fn cancel_by_email(data: Json<LinkData>, ip: ClientIp, conn: DbConn) -> JsonResult {
    let found = cancel_link_of(&data, &ip, &conn).await?;
    let cancel = StateChange::Cancel {
        by: CANCELED_BY_EMAIL_LINK.to_owned(),
    };
    let now = Utc::now().naive_utc();
    let request = match RecoveryRequest::change_state(&found.uuid, cancel, now, &conn).await? {
        StateChanged::Changed(request) => request,
        StateChanged::ByPolicy(_) => err!(POLICY_CANCEL_REFUSED),
        StateChanged::Refused(_) | StateChanged::Strict(_) | StateChanged::Gone => err_code!(LINK_DOESNT_WORK, 404),
    };
    if let Some(user) = User::find_by_uuid(&request.user_uuid, &conn).await {
        canceled(&user.email, std::slice::from_ref(&request), CanceledBy::EmailLink, None, &conn).await;
        tell_devices(&user, &conn).await;
    }
    Ok(Json(after_cancel(&request)))
}

/// What the cancel email's link says of a device that has proved itself since
/// the request it canceled started (M2).
pub const PROVED_ITSELF: &str = "That device has shown your master password or your second step since this started, so it can't be signed out from an email. If it isn't yours, change your master password.";
/// What it says while the account is set to Strict, which a mailbox alone
/// doesn't get past.
pub const STRICT_KEEPS_IT: &str = "Your account is set to Strict, so a device can't be signed out from an email. Sign it out from Settings, Sign-in history, on a device you're signed in to.";

/// "That wasn't me: sign that device out", from the cancel email: ends the
/// session of the device that canceled, forgets it, and cancels every request
/// it started, with the email's token alone, once. Not a device that has
/// shown the master password, or a second step that counts, since the request
/// started (M2), by the sign-in history, read under the same locks: whoever
/// holds the mailbox gets that email too.
#[post("/keykeeper/recovery/sign-out-by-email", data = "<data>")]
pub(super) async fn sign_out_by_email(data: Json<LinkData>, ip: ClientIp, conn: DbConn) -> JsonResult {
    ratelimit::check_limit_recovery(&ip.ip)?;
    let now = Utc::now().naive_utc();
    let Some(found) = RecoveryRequest::find_by_sign_out_link(&sso_hash(&data.token), now, &conn).await? else {
        err_code!(LINK_DOESNT_WORK, 404)
    };
    let Some(device) = found.canceling_device() else {
        err_code!(LINK_DOESNT_WORK, 404)
    };
    let (Some(user), Some(device)) = (
        User::find_by_uuid(&found.user_uuid, &conn).await,
        Device::find_by_uuid_and_user(&device, &found.user_uuid, &conn).await,
    ) else {
        err_code!(LINK_DOESNT_WORK, 404)
    };
    let ended = match RecoveryRequest::sign_device_out(&user.uuid, &device.uuid, Some(&found.uuid), now, &conn).await? {
        DeviceOut::SignedOut(ended) => ended,
        DeviceOut::ProvedItself => err!(PROVED_ITSELF),
        DeviceOut::Strict => err!(STRICT_KEEPS_IT),
        DeviceOut::LinkUsed => err_code!(LINK_DOESNT_WORK, 404),
    };
    crate::api::core::forget_reload_keys(&user.uuid);
    canceled(&user.email, &ended.canceled, CanceledBy::SignOut, None, &conn).await;
    tell_devices(&user, &conn).await;
    // Then the open connections of the devices signed out close, once
    // they've heard it: nothing more reaches them.
    WS_USERS.close_devices(&user.uuid, &ended.devices);
    Ok(Json(json!({
        "signedOut": describe_device(device.atype, &device.name),
        "object": "keykeeperDeviceSignedOut",
    })))
}
