// Helping devices use a signed-in session and the approval key. The asking
// device holds just its request token, including when it is a web vault.
use super::{INVALID, SignInMethod, notices, recovery, seal, setup, tell_person};
use crate::{
    api::{ApiResult, EmptyResult, JsonResult},
    auth::{ClientIp, Headers},
    db::{
        DbConn,
        models::{
            User,
            keykeeper_recovery::{RecoveryRequest, RequestSecondStep},
            keykeeper_recovery_helpers::{
                CheckInChallenge, Entry, HelperRequest,
                requests::{Ask, CheckIn, ENDED, Help, Proof, View},
            },
        },
    },
    keykeeper_location,
    mail::{self, RecoveryNotice},
    ratelimit::{self, RecoveryCall},
    util::format_date,
};
use chrono::Utc;
use rocket::serde::json::Json;
use serde_json::Value;
use std::fmt::Write as _;

pub const WARNING: &str = "A helper typed a number that didn't match (or said no), so the request ended. If you didn't ask, someone may be trying to get in: change your master password.";

fn passed(row: &RecoveryRequest) -> bool {
    matches!(row.second_step(), Some(RequestSecondStep::Authenticator | RequestSecondStep::SecurityKey))
}
fn invitation(name: &str, row: &RecoveryRequest) -> String {
    let mut message = format!(
        "{name} asked for your help getting back into PassBundle. Someone can fake {name}'s phone number on your screen, and even {name}'s voice. Only help if you're sure it's {name}: call {name} back on a number you already know, or do it together in person."
    );
    if !passed(row) {
        let _ = write!(
            message,
            " Where it comes from isn't shown, because whoever asked hasn't passed {name}'s second step."
        );
    }
    message
}
pub async fn prompt(person: &User, row: &RecoveryRequest, db: &DbConn) -> EmptyResult {
    let mut told = std::collections::HashSet::new();
    let message = invitation(person.display_name(), row);
    let device = notices::device_of(row).filter(|_| passed(row));
    let notice = RecoveryNotice::HelperAsked {
        message: &message,
        device: device.as_deref(),
        ip: if passed(row) {
            &row.ip
        } else {
            ""
        },
        at: &row.created_at,
    };
    for entry in Entry::for_person(&person.uuid, db).await?.into_iter().filter(Entry::ready) {
        if let Some(id) = entry.helper_uuid
            && told.insert(id.clone())
            && let Some(helper) = User::find_by_uuid(&id, db).await
        {
            notices::tell(&helper, &notice, db).await;
        }
    }
    Ok(())
}

fn view(v: &View, device: &str, entries: &[Entry]) -> Value {
    let row = &v.request;
    let over = v.round.is_over(Utc::now().naive_utc());
    let ours = entries
        .iter()
        .any(|e| Some(&e.uuid) == v.round.entry_uuid.as_ref() && e.device_uuid.as_deref() == Some(device));
    let holder = match (over, v.round.opened_at, ours) {
        (true, _, _) | (_, None, _) => None,
        (_, _, true) => Some("thisDevice"),
        (_, _, false) => Some("another"),
    };
    let mut body = json!({
        "id": row.uuid,
        "kind": row.kind,
        "entryId": v.entry,
        "round": v.round.round,
        "startedAt": row.started_at.as_ref().map(format_date),
        "endsAt": row.ends_at.as_ref().map(format_date),
        "openedAt": v.round.opened_at.as_ref().map(format_date),
        "roundEnded": over,
        "heldBy": holder,
    });
    if passed(row) {
        body["device"] = json!(notices::device_of(row));
        body["location"] = json!(keykeeper_location::describe(&row.ip));
        body["locationSource"] = keykeeper_location::attribution().unwrap_or_default();
    }
    body
}
pub async fn list(headers: &Headers, entries: &[Entry], conn: &DbConn) -> ApiResult<Vec<Value>> {
    let device = headers.device.uuid.to_string();
    let mut result = vec![];
    for v in HelperRequest::views(&headers.user.uuid, &device, None, conn).await? {
        let mut body = view(&v, &device, entries);
        if let Some(person) = User::find_by_uuid(&v.request.user_uuid, conn).await {
            body["message"] = json!(invitation(person.display_name(), &v.request));
            result.push(body);
        }
    }
    Ok(result)
}

#[get("/keykeeper/helping/requests/<id>")]
pub async fn details(id: &str, headers: Headers, method: SignInMethod, conn: DbConn) -> JsonResult {
    let actor = setup(&headers, &method)?;
    let device = headers.device.uuid.to_string();
    let Some(v) = HelperRequest::views(&actor.user, &device, Some(id), &conn).await?.into_iter().next() else {
        err!(ENDED)
    };
    let entries = Entry::helping(&actor.user, &headers.user.email, &conn).await?;
    let mut body = view(&v, &device, &entries);
    body["commitment"] = json!(v.round.commitment);
    body["requestKey"] = json!(v.relay.public_key);
    if v.round.entry_uuid.as_ref() == Some(&v.entry) && !v.round.is_over(Utc::now().naive_utc()) {
        body["askerNonce"] = json!(v.round.asker_nonce);
    }
    Ok(Json(body))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Opening {
    #[serde(flatten)]
    proof: Proof,
    helper_nonce: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Approval {
    #[serde(flatten)]
    proof: Proof,
    hand_off: Option<String>,
}
async fn respond(
    id: &str,
    headers: Headers,
    method: SignInMethod,
    proof: Proof,
    action: Help,
    conn: DbConn,
) -> EmptyResult {
    let actor = setup(&headers, &method)?;
    recovery::clock::catch_up(Utc::now().naive_utc(), &conn).await?;
    let row =
        HelperRequest::help(id, actor, &headers.device.uuid.to_string(), proof, action, seal::key()?, &conn).await?;
    let message = update(headers.user.display_name(), &row);
    tell_person(&row.user_uuid, &message, &conn).await;
    Ok(())
}

pub fn update(name: &str, row: &RecoveryRequest) -> String {
    if row.canceled_by.is_some() {
        WARNING.into()
    } else if let Some(end) = row.ends_at.filter(|_| row.approved_at.is_some()) {
        format!("{name} approved it. Your account opens on that device on {}.", mail::recovery_date(&end))
    } else {
        format!("{name} opened your request for help.")
    }
}

#[post("/keykeeper/helping/requests/<id>/open", data = "<data>")]
pub async fn open(id: &str, data: Json<Opening>, headers: Headers, method: SignInMethod, conn: DbConn) -> EmptyResult {
    let data = data.into_inner();
    respond(id, headers, method, data.proof, Help::Open(data.helper_nonce), conn).await
}

#[post("/keykeeper/helping/requests/<id>/approve", data = "<data>")]
pub async fn approve(
    id: &str,
    data: Json<Approval>,
    headers: Headers,
    method: SignInMethod,
    conn: DbConn,
) -> EmptyResult {
    let data = data.into_inner();
    respond(id, headers, method, data.proof, Help::Approve(data.hand_off), conn).await
}

#[post("/keykeeper/helping/requests/<id>/wrong-number", data = "<data>")]
pub async fn wrong(id: &str, data: Json<Proof>, headers: Headers, method: SignInMethod, conn: DbConn) -> EmptyResult {
    respond(id, headers, method, data.into_inner(), Help::Wrong, conn).await
}

#[post("/keykeeper/helping/requests/<id>/deny", data = "<data>")]
pub async fn deny(id: &str, data: Json<Proof>, headers: Headers, method: SignInMethod, conn: DbConn) -> EmptyResult {
    respond(id, headers, method, data.into_inner(), Help::Deny, conn).await
}

#[get("/keykeeper/helping/check-in")]
pub async fn challenges(headers: Headers, method: SignInMethod, conn: DbConn) -> JsonResult {
    let actor = setup(&headers, &method)?;
    let issued = CheckInChallenge::issue(actor, &headers.device.uuid.to_string(), &conn).await?;
    let challenges: Vec<_> = issued
        .iter()
        .map(|c| {
            json!({
                "entryId": c.entry_uuid,
                "challenge": c.challenge,
                "expiresAt": format_date(&c.expires_at),
            })
        })
        .collect();
    Ok(Json(json!({"challenges": challenges})))
}

#[derive(Deserialize)]
pub struct Checks {
    entries: Vec<CheckIn>,
}

#[post("/keykeeper/helping/check-in", data = "<data>")]
pub async fn check_in(data: Json<Checks>, headers: Headers, method: SignInMethod, conn: DbConn) -> EmptyResult {
    let actor = setup(&headers, &method)?;
    CheckInChallenge::take(actor, &headers.device.uuid.to_string(), data.into_inner().entries, seal::key()?, &conn)
        .await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Asking {
    token: String,
    request_key: Option<String>,
    commitment: Option<String>,
    round: Option<i32>,
    asker_nonce: Option<String>,
    handle: Option<String>,
}

async fn asking(id: &str, data: Asking, ip: ClientIp, conn: DbConn, step: &str) -> EmptyResult {
    ratelimit::check_limit_recovery(&ip.ip)?;
    if !recovery::sends_email() {
        err!(recovery::NO_EMAIL)
    }
    seal::key()?;
    if !RecoveryRequest::find(id, &conn).await?.is_some_and(|r| r.token_matches(&data.token)) {
        err_code!(ENDED, 404)
    }
    ratelimit::check_limit_recovery_call(RecoveryCall::Step, id)?;
    let action = match (step, data.request_key, data.commitment, data.round, data.asker_nonce, data.handle) {
        ("ask", Some(public_key), Some(commitment), None, None, None) => Ask::Attach {
            public_key,
            commitment,
        },
        ("commit", None, Some(commitment), Some(round), None, None) => Ask::Commit {
            round,
            commitment,
        },
        ("reveal", None, None, Some(round), Some(nonce), None) => Ask::Reveal {
            round,
            nonce,
        },
        ("drop", None, None, None, None, Some(handle)) => Ask::Drop(handle),
        _ => err!(INVALID),
    };
    recovery::clock::catch_up(Utc::now().naive_utc(), &conn).await?;
    let row = HelperRequest::ask(id, &data.token, action, &conn).await?;
    if step == "ask"
        && let Some(person) = User::find_by_uuid(&row.user_uuid, &conn).await
    {
        prompt(&person, &row, &conn).await?;
    }
    Ok(())
}

#[post("/keykeeper/recovery/requests/<id>/ask-helper", data = "<data>")]
pub async fn ask_request(id: &str, data: Json<Asking>, ip: ClientIp, conn: DbConn) -> EmptyResult {
    asking(id, data.into_inner(), ip, conn, "ask").await
}

#[post("/keykeeper/recovery/requests/<id>/commit", data = "<data>")]
pub async fn commit_request(id: &str, data: Json<Asking>, ip: ClientIp, conn: DbConn) -> EmptyResult {
    asking(id, data.into_inner(), ip, conn, "commit").await
}

#[post("/keykeeper/recovery/requests/<id>/reveal", data = "<data>")]
pub async fn reveal_request(id: &str, data: Json<Asking>, ip: ClientIp, conn: DbConn) -> EmptyResult {
    asking(id, data.into_inner(), ip, conn, "reveal").await
}

#[post("/keykeeper/recovery/requests/<id>/drop-helper", data = "<data>")]
pub async fn drop_request(id: &str, data: Json<Asking>, ip: ClientIp, conn: DbConn) -> EmptyResult {
    asking(id, data.into_inner(), ip, conn, "drop").await
}
