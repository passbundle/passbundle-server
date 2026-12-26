// Recovery helpers, under /api/keykeeper. JSON uses standard padded base64
// for keys, commitments and nonces. Writes return an empty success unless
// noted. Only password and SSO sessions, and only apps and extensions write.
//
// GET helping -> {entries,keys,requests}. Keys have deviceId, publicKey, createdAt.
// GET recovery/helpers -> {entries}. Both lists have one row per device
// or invitation: id, personId, personEmail, personKey, helperId, helperEmail,
// deviceId, helperKey, kind, organizationId, status (invited, accepted,
// checkAgain, confirmed), needsNewHalves, lastCheckIn, confirmedKeySha256,
// round, commitment, comparisonKey, personNonce, helperNonce, startedAt,
// ended and pinned. Poll these for the comparison. Keep comparisonKey from
// the commitment. Only helping includes pin and helperHalfWrap.
// PUT helping/keys/<device> {publicKey,masterPasswordHash} on that device.
// DELETE helping/keys/<device> stops helping from that device. While a
// request one of its entries approved is going on, send {masterPasswordHash}
// (the same goes for DELETE helping/<id>): stopping cancels that request.
// POST recovery/helpers {email} -> {message:"Invitation sent"}.
// POST helping/<id>/accept -> {id}. Accept an existing entry on another
// helping device to get a new entry id for that device.
// POST helping/<id>/compare {round,commitment,publicKey} then {round,helperNonce}.
// POST recovery/helpers/<id>/compare {round,personNonce} or {round,backOut:true}.
// PUT helping/<id>/pin {round,pin}.
// POST recovery/helpers/<id>/confirm {round,masterPasswordHash,helperList,
// helperListCounter,helperHalfWrap,serverHalf,approvalKey,keyWrap}.
// PUT recovery/helper-list {masterPasswordHash,helperList,helperListCounter,
// halves:[{entryId,helperHalfWrap,serverHalf,approvalKey,keyWrap}]}.
// GET recovery includes helperList and helperListCounter (initially null, 0).
// DELETE recovery/helpers/<id> removes all named devices of this helper.
// Include {helperList,helperListCounter,masterPasswordHash} if already on the
// list: every write of the list takes the master password typed then.
// DELETE helping/<id> stops helping this person on all devices.
// GET organizations/<id>/owner-helpers -> {optedOut,owners:[{id,email,name,keys}]}.
// POST recovery/helpers/family/<id> {helperId,deviceId} -> {id}.
// PUT recovery/helpers/family/<id> {on} (optional helperList,helperListCounter,
// with masterPasswordHash when the list is sent).

// GET helping requests have id, kind, entryId, round, startedAt, endsAt,
// openedAt, roundEnded, heldBy (thisDevice, another or null), message,
// and only after a second step, device, location and locationSource.
// GET helping/requests/<id> adds requestKey, commitment and, for the
// device that opened it, askerNonce. Poll this for the reveal.
// POST helping/requests/<id>/{open,approve,wrong-number,deny} takes
// {entryId,round,mac}, plus helperNonce for open, handOff for approval
// of a helper request only.
// GET helping/check-in -> {challenges:[{entryId,challenge,expiresAt}]}.
// POST helping/check-in {entries:[{entryId,mac}]}.
// POST recovery/requests/<id>/... takes token plus the fields below.
// ask-helper {requestKey,commitment}, commit {round,commitment},
// reveal {round,askerNonce}, drop-helper {handle}. Poll status for
// round, roundEnded, approved, then helperNonce, handle, entryId,
// personId, personKeySha256 and helperId.

pub(super) mod requests;
pub(crate) mod seal;
#[cfg(test)]
mod tests;

use super::{
    keykeeper_device_approval::SignInMethod,
    keykeeper_new_device::describe_device,
    keykeeper_recovery::{self as recovery, notices, settings},
};
use crate::{
    CONFIG, Error,
    api::{ApiResult, EmptyResult, JsonResult},
    auth::Headers,
    db::{
        DbConn,
        models::{
            Membership, MembershipStatus, MembershipType, Organization, OrganizationId, SignedIn, User, UserId,
            keykeeper_recovery::{thirty_two_bytes, wrap_form},
            keykeeper_recovery_helpers::{Entry, FamilyChoice, Halves, HelperKey, List, Message, Removed, SealCheck},
            keykeeper_recovery_sign_ins::DeviceProof,
        },
    },
    keykeeper_hybrid,
    mail::{CanceledBy, RecoveryNotice},
    util::{format_date, is_valid_email, period_after},
};
use data_encoding::BASE64;
use rocket::{Route, serde::json::Json};
use serde_json::Value;

pub fn routes() -> Vec<Route> {
    routes![
        helping,
        helpers,
        add_key,
        delete_key,
        name_helper,
        accept,
        helper_compare,
        person_compare,
        pin,
        confirm,
        put_list,
        remove,
        stop,
        owner_helpers,
        add_family_helper,
        put_family_choice,
        requests::details,
        requests::open,
        requests::approve,
        requests::wrong,
        requests::deny,
        requests::challenges,
        requests::check_in,
        requests::ask_request,
        requests::commit_request,
        requests::reveal_request,
        requests::drop_request
    ]
}

const APP: &str = "To add or check a helper, or to help someone, use the PassBundle app or the browser extension.";
pub(crate) const INVALID: &str = "Check the helper details and try again.";

fn session(method: &SignInMethod) -> EmptyResult {
    if !method.proved_who_they_are() {
        err!(settings::PROVE_IT)
    }
    Ok(())
}

fn writer(headers: &Headers, method: &SignInMethod) -> ApiResult<SignedIn> {
    session(method)?;
    if !matches!(headers.device.atype, 0..=8 | 15 | 16 | 19 | 20) {
        err!(APP)
    }
    Ok(SignedIn::of(&headers.user))
}

fn setup(headers: &Headers, method: &SignInMethod) -> ApiResult<SignedIn> {
    let actor = writer(headers, method)?;
    seal::key()?;
    if !recovery::sends_email() {
        err!(recovery::NO_EMAIL)
    }
    Ok(actor)
}

async fn password(headers: &Headers, method: &SignInMethod, hash: &str, db: &DbConn) -> EmptyResult {
    if hash.is_empty() || headers.user.password_hash.is_empty() {
        err!("Invalid password")
    }
    settings::confirm(&headers.user, method, hash)?;
    settings::shown(headers, DeviceProof::PASSWORD, db).await;
    Ok(())
}

fn key_json(key: &HelperKey) -> Value {
    json!({ "deviceId": key.device_uuid, "publicKey": key.public_key, "createdAt": format_date(&key.created_at) })
}

fn entry_json(row: &Entry, person: &User, helper: Option<&User>, keys: &[HelperKey], helping: bool) -> Value {
    let key = keys.iter().find(|k| Some(&k.device_uuid) == row.device_uuid.as_ref());
    let mut value = json!({
        "id": row.uuid,
        "personId": person.uuid,
        "personEmail": person.email,
        "personKey": person.keykeeper_kem_public_key,
        "helperId": row.helper_uuid,
        "helperEmail": row.invited_email.as_ref().or_else(|| helper.map(|h| &h.email)),
        "deviceId": row.device_uuid,
        "helperKey": key.map(|k| &k.public_key),
        "kind": row.kind,
        "organizationId": row.org_uuid,
        "status": row.status,
        "needsNewHalves": row.needs_new_halves,
        "lastCheckIn": row.last_check_in.as_ref().map(format_date),
        "confirmedKeySha256": row.confirmed_key_sha256,
        "pinned": row.pin.is_some(),
        "round": row.round,
        "commitment": row.commitment,
        "comparisonKey": row.comparison_key,
        "personNonce": row.person_nonce,
        "helperNonce": row.helper_nonce,
        "startedAt": row.started_at.as_ref().map(format_date),
        "ended": row.ended,
    });
    if helping {
        value["pin"] = json!(row.pin);
        value["helperHalfWrap"] = json!(row.helper_half_wrap);
    }
    value
}

#[get("/keykeeper/helping")]
async fn helping(headers: Headers, method: SignInMethod, conn: DbConn) -> JsonResult {
    session(&method)?;
    let helper = &headers.user;
    let keys = HelperKey::all(&helper.uuid, &conn).await?;
    let mut entries = Vec::new();
    let rows = Entry::helping(&helper.uuid, &helper.email, &conn).await?;
    let requests = requests::list(&headers, &rows, &conn).await?;
    for row in rows {
        if let Some(person) = User::find_by_uuid(&row.person_uuid, &conn).await {
            entries.push(entry_json(&row, &person, Some(helper), &keys, true));
        }
    }
    Ok(Json(json!({"entries":entries,"requests":requests,"keys":keys.iter().map(key_json).collect::<Vec<_>>()})))
}

#[get("/keykeeper/recovery/helpers")]
async fn helpers(headers: Headers, method: SignInMethod, conn: DbConn) -> JsonResult {
    session(&method)?;
    let mut entries = Vec::new();
    for row in Entry::for_person(&headers.user.uuid, &conn).await? {
        let (helper, keys) = if let Some(id) = &row.helper_uuid {
            (User::find_by_uuid(id, &conn).await, HelperKey::all(id, &conn).await?)
        } else {
            (None, vec![])
        };
        entries.push(entry_json(&row, &headers.user, helper.as_ref(), &keys, false));
    }
    Ok(Json(json!({"entries":entries})))
}

async fn tell(user: &User, message: &str, conn: &DbConn) {
    notices::tell(
        user,
        &RecoveryNotice::HelperChanged {
            message,
        },
        conn,
    )
    .await;
}

async fn tell_person(person: &UserId, message: &str, conn: &DbConn) {
    if let Some(user) = User::find_by_uuid(person, conn).await {
        tell(&user, message, conn).await;
    }
}

fn turned_off_words(member: &str, family: &str) -> String {
    format!("{member} turned off family helpers for {family}{}", period_after(family))
}

fn not_your_helper_words(helper: &str, family: &str) -> String {
    format!("{helper} is no longer your helper through {family}{}", period_after(family))
}

fn not_helping_words(person: &str, family: &str) -> String {
    format!("You no longer help {person} through {family}{}", period_after(family))
}

/// `why` is what the person did, or what happened to their account.
fn not_helping_since_words(why: &str, person: &str) -> String {
    format!("{why}, so you no longer help {person}{}", period_after(person))
}

pub(crate) async fn canceled(change: &Removed, conn: &DbConn) {
    for request in &change.canceled {
        if let Some(user) = User::find_by_uuid(&request.user_uuid, conn).await {
            notices::canceled(&user.email, std::slice::from_ref(request), CanceledBy::HelperChange, None, conn).await;
            notices::tell_devices(&user, conn).await;
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeyData {
    public_key: String,
    master_password_hash: Option<String>,
}

#[put("/keykeeper/helping/keys/<device>", data = "<data>")]
async fn add_key(
    device: &str,
    data: Json<KeyData>,
    headers: Headers,
    method: SignInMethod,
    conn: DbConn,
) -> EmptyResult {
    let actor = setup(&headers, &method)?;
    if device != headers.device.uuid.to_string() {
        err!(INVALID)
    }
    password(&headers, &method, data.master_password_hash.as_deref().unwrap_or_default(), &conn).await?;
    keykeeper_hybrid::public_key(&data.public_key).map_err(Error::new_msg)?;
    let changed = HelperKey::replace(actor, device, Some(data.into_inner().public_key), true, &conn).await?;
    let device = describe_device(headers.device.atype, &headers.device.name);
    notices::tell(
        &headers.user,
        &RecoveryNotice::HelperKeyAdded {
            device: &device,
        },
        &conn,
    )
    .await;
    canceled(&changed, &conn).await;
    for entry in changed.entries {
        tell_person(&entry.person_uuid, &format!("Check {}'s key again.", headers.user.display_name()), &conn).await;
    }
    Ok(())
}

/// The master password, which stopping helping takes while a request the
/// helper approved is going on (`APPROVED_GOING_ON`).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Stopping {
    master_password_hash: String,
}

/// Whether the master password came with a stop, checked if it did.
async fn stopping_proved(
    data: Option<Json<Stopping>>,
    headers: &Headers,
    method: &SignInMethod,
    conn: &DbConn,
) -> ApiResult<bool> {
    let Some(data) = data else {
        return Ok(false);
    };
    password(headers, method, &data.master_password_hash, conn).await?;
    Ok(true)
}

#[delete("/keykeeper/helping/keys/<device>", data = "<data>")]
async fn delete_key(
    device: &str,
    data: Option<Json<Stopping>>,
    headers: Headers,
    method: SignInMethod,
    conn: DbConn,
) -> EmptyResult {
    let actor = writer(&headers, &method)?;
    let proved = stopping_proved(data, &headers, &method, &conn).await?;
    let changed = HelperKey::replace(actor, device, None, proved, &conn).await?;
    canceled(&changed, &conn).await;
    for entry in changed.entries {
        tell_person(
            &entry.person_uuid,
            &format!("{} stopped helping you from one device.", headers.user.display_name()),
            &conn,
        )
        .await;
    }
    notices::tell_devices(&headers.user, &conn).await;
    Ok(())
}

#[derive(Deserialize)]
struct Invitation {
    email: String,
}

#[post("/keykeeper/recovery/helpers", data = "<data>")]
async fn name_helper(data: Json<Invitation>, headers: Headers, method: SignInMethod, conn: DbConn) -> JsonResult {
    let actor = setup(&headers, &method)?;
    let email = data.email.trim().to_lowercase();
    if !is_valid_email(&email) || email == headers.user.email {
        err!("Enter someone else's email.")
    }
    crate::ratelimit::check_limit_helper_invitation(&headers.user.uuid)?;
    let entry = Entry::invite(actor, email.clone(), &conn).await?;
    notices::send(
        &email,
        &RecoveryNotice::HelperInvitation {
            person: headers.user.display_name(),
            entry: &entry,
        },
    )
    .await;
    if let Some(recipient) = User::find_by_mail(&email, &conn).await {
        notices::tell_devices(&recipient, &conn).await;
    }
    tell(&headers.user, &format!("You invited {email} to be your helper."), &conn).await;
    Ok(Json(json!({"message":"Invitation sent"})))
}

#[post("/keykeeper/helping/<id>/accept")]
async fn accept(id: &str, headers: Headers, method: SignInMethod, conn: DbConn) -> JsonResult {
    let actor = setup(&headers, &method)?;
    let entry = Entry::join(actor, &headers.user.email, id, &headers.device.uuid.to_string(), &conn).await?;
    tell_person(
        &entry.person_uuid,
        &format!("{} accepted your invitation to be a helper.", headers.user.display_name()),
        &conn,
    )
    .await;
    notices::tell_devices(&headers.user, &conn).await;
    Ok(Json(json!({"id":entry.uuid})))
}

pub(super) fn check_32(text: String) -> ApiResult<String> {
    if thirty_two_bytes(&text).is_none() {
        err!(INVALID)
    }
    Ok(text)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HelperMessage {
    round: i32,
    commitment: Option<String>,
    public_key: Option<String>,
    helper_nonce: Option<String>,
}

#[post("/keykeeper/helping/<id>/compare", data = "<data>")]
async fn helper_compare(
    id: &str,
    data: Json<HelperMessage>,
    headers: Headers,
    method: SignInMethod,
    conn: DbConn,
) -> EmptyResult {
    let actor = setup(&headers, &method)?;
    let data = data.into_inner();
    let message = match (data.commitment, data.public_key, data.helper_nonce) {
        (Some(commitment), Some(public_key), None) => Message::Commit {
            commitment: check_32(commitment)?,
            public_key,
        },
        (None, None, Some(nonce)) => Message::Reveal(check_32(nonce)?),
        _ => err!(INVALID),
    };
    Entry::compare(actor, &headers.device.uuid.to_string(), id, data.round, message, &conn).await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PersonMessage {
    round: i32,
    person_nonce: Option<String>,
    #[serde(default)]
    back_out: bool,
}

#[post("/keykeeper/recovery/helpers/<id>/compare", data = "<data>")]
async fn person_compare(
    id: &str,
    data: Json<PersonMessage>,
    headers: Headers,
    method: SignInMethod,
    conn: DbConn,
) -> EmptyResult {
    let actor = setup(&headers, &method)?;
    let data = data.into_inner();
    let message = match (data.person_nonce, data.back_out) {
        (Some(nonce), false) => Message::Person(check_32(nonce)?),
        (None, true) => Message::BackOut,
        _ => err!(INVALID),
    };
    Entry::compare(actor, &headers.device.uuid.to_string(), id, data.round, message, &conn).await
}

pub(super) fn type_two(text: String) -> ApiResult<String> {
    let mut parts = text.strip_prefix("2.").unwrap_or_default().split('|');
    let mut next = || parts.next().and_then(|s| BASE64.decode(s.as_bytes()).ok()).map(|b| b.len());
    if next() != Some(16)
        || !next().is_some_and(|n| n > 0 && n % 16 == 0)
        || next() != Some(32)
        || parts.next().is_some()
    {
        err!(INVALID)
    }
    Ok(text)
}

#[derive(Deserialize)]
struct Pin {
    round: i32,
    pin: String,
}

// Ranked after `keys/<device>`, which a path of `keys/pin` would also match.
#[put("/keykeeper/helping/<id>/pin", data = "<data>", rank = 2)]
async fn pin(id: &str, data: Json<Pin>, headers: Headers, method: SignInMethod, conn: DbConn) -> EmptyResult {
    let actor = setup(&headers, &method)?;
    let data = data.into_inner();
    Entry::compare(actor, &headers.device.uuid.to_string(), id, data.round, Message::Pin(type_two(data.pin)?), &conn)
        .await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SealedList {
    helper_list: String,
    helper_list_counter: i64,
}
impl SealedList {
    fn checked(self) -> ApiResult<List> {
        Ok(List {
            sealed: type_two(self.helper_list)?,
            counter: self.helper_list_counter,
        })
    }
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Pair {
    helper_half_wrap: String,
    server_half: String,
    approval_key: String,
    key_wrap: String,
}
impl Pair {
    pub(super) fn values(&self) -> [&str; 4] {
        [&self.helper_half_wrap, &self.server_half, &self.approval_key, &self.key_wrap]
    }
    pub(super) fn seal(self, id: &str, user: &UserId) -> ApiResult<Halves> {
        if !wrap_form(&self.key_wrap) {
            err!(INVALID)
        }
        let key = seal::key()?;
        Ok(Halves {
            entry_id: id.to_owned(),
            helper_half_wrap: self.helper_half_wrap,
            server_half_sealed: key.seal(seal::ValueKind::Half, id, user, &self.server_half)?,
            approval_key_sealed: key.seal(seal::ValueKind::Approval, id, user, &self.approval_key)?,
            key_wrap: self.key_wrap,
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Confirmation {
    master_password_hash: String,
    round: i32,
    #[serde(flatten)]
    list: SealedList,
    #[serde(flatten)]
    pair: Pair,
}

#[post("/keykeeper/recovery/helpers/<id>/confirm", data = "<data>")]
async fn confirm(
    id: &str,
    data: Json<Confirmation>,
    headers: Headers,
    method: SignInMethod,
    conn: DbConn,
) -> EmptyResult {
    let actor = setup(&headers, &method)?;
    let data = data.into_inner();
    password(&headers, &method, &data.master_password_hash, &conn).await?;
    let pair = data.pair.seal(id, &actor.user)?;
    let saved = data.list.checked()?.save(actor, vec![pair], Some(data.round), &conn).await?;
    if let Some(id) = saved.first().and_then(|row| row.helper_uuid.as_ref())
        && let Some(helper) = User::find_by_uuid(id, &conn).await
    {
        tell(&headers.user, &format!("You confirmed {} as your helper.", helper.display_name()), &conn).await;
        tell(&helper, &format!("{} confirmed you as a helper.", headers.user.display_name()), &conn).await;
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NewHalves {
    entry_id: String,
    #[serde(flatten)]
    pair: Pair,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListUpdate {
    master_password_hash: String,
    #[serde(flatten)]
    list: SealedList,
    #[serde(default)]
    halves: Vec<NewHalves>,
}

#[put("/keykeeper/recovery/helper-list", data = "<data>")]
async fn put_list(data: Json<ListUpdate>, headers: Headers, method: SignInMethod, conn: DbConn) -> EmptyResult {
    let data = data.into_inner();
    // Every write of the list takes the master password typed then (Settled:
    // an unlock without it asks for it once). One that only drops entries
    // needs neither email nor the seal key.
    let actor = if data.halves.is_empty() {
        writer(&headers, &method)?
    } else {
        setup(&headers, &method)?
    };
    password(&headers, &method, &data.master_password_hash, &conn).await?;
    let pairs = data.halves.into_iter().map(|h| h.pair.seal(&h.entry_id, &actor.user)).collect::<ApiResult<_>>()?;
    data.list.checked()?.save(actor, pairs, None, &conn).await?;
    notices::tell_devices(&headers.user, &conn).await;
    Ok(())
}

/// A list written with a change other than `PUT helper-list`, which takes the
/// master password as every write of the list does.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListAndPassword {
    #[serde(flatten)]
    list: SealedList,
    master_password_hash: Option<String>,
}

#[delete("/keykeeper/recovery/helpers/<id>", data = "<data>")]
async fn remove(
    id: &str,
    data: Option<Json<ListAndPassword>>,
    headers: Headers,
    method: SignInMethod,
    conn: DbConn,
) -> EmptyResult {
    let actor = writer(&headers, &method)?;
    let list = match data.map(Json::into_inner) {
        Some(data) => {
            password(&headers, &method, data.master_password_hash.as_deref().unwrap_or_default(), &conn).await?;
            Some(data.list.checked()?)
        }
        None => None,
    };
    let changed = Entry::remove(actor, id, false, false, list, &conn).await?;
    canceled(&changed, &conn).await;
    let row = &changed.entries[0];
    let name = headers.user.display_name();
    let message = format!("{name} removed you as a helper.");
    if let Some(helper) = &row.helper_uuid {
        tell_person(helper, &message, &conn).await;
    } else if let Some(email) = &row.invited_email {
        notices::send(
            email,
            &RecoveryNotice::HelperChanged {
                message: &message,
            },
        )
        .await;
    }
    tell(&headers.user, "You removed a helper.", &conn).await;
    Ok(())
}

#[delete("/keykeeper/helping/<id>", data = "<data>")]
async fn stop(
    id: &str,
    data: Option<Json<Stopping>>,
    headers: Headers,
    method: SignInMethod,
    conn: DbConn,
) -> EmptyResult {
    let actor = writer(&headers, &method)?;
    let proved = stopping_proved(data, &headers, &method, &conn).await?;
    let changed = Entry::remove(actor, id, true, proved, None, &conn).await?;
    canceled(&changed, &conn).await;
    tell_person(
        &changed.entries[0].person_uuid,
        &format!("{} stopped helping you.", headers.user.display_name()),
        &conn,
    )
    .await;
    notices::tell_devices(&headers.user, &conn).await;
    Ok(())
}

#[get("/keykeeper/organizations/<org_id>/owner-helpers")]
async fn owner_helpers(org_id: OrganizationId, headers: Headers, method: SignInMethod, conn: DbConn) -> JsonResult {
    session(&method)?;
    let (opted_out, owners) = Entry::owner_helpers(&headers.user.uuid, &org_id, &conn).await?;
    let owners: Vec<Value> = owners
        .into_iter()
        .map(|owner| {
            json!({
                "id": owner.id,
                "email": owner.email,
                "name": owner.name,
                "keys": owner.keys.iter().map(key_json).collect::<Vec<_>>(),
            })
        })
        .collect();
    Ok(Json(json!({ "optedOut": opted_out, "owners": owners })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FamilyHelperData {
    #[serde(alias = "ownerId")]
    helper_id: UserId,
    device_id: String,
}

// Ranked after `<id>/compare` and `<id>/confirm`, which `family/compare` and
// `family/confirm` would also match (organization ids are UUIDs).
#[post("/keykeeper/recovery/helpers/family/<org_id>", data = "<data>", rank = 2)]
async fn add_family_helper(
    org_id: OrganizationId,
    data: Json<FamilyHelperData>,
    headers: Headers,
    method: SignInMethod,
    conn: DbConn,
) -> JsonResult {
    let actor = setup(&headers, &method)?;
    let data = data.into_inner();
    if data.device_id.trim().is_empty() {
        err!(INVALID)
    }
    let entry = Entry::add_family(actor, &org_id, &data.helper_id, &data.device_id, &conn).await?;
    if let Some(owner) = User::find_by_uuid(&data.helper_id, &conn).await {
        notices::tell_devices(&owner, &conn).await;
    }
    Ok(Json(json!({ "id": entry.uuid })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FamilyChoiceData {
    #[serde(alias = "enabled")]
    on: bool,
    helper_list: Option<String>,
    helper_list_counter: Option<i64>,
    master_password_hash: Option<String>,
}

#[put("/keykeeper/recovery/helpers/family/<org_id>", data = "<data>")]
async fn put_family_choice(
    org_id: OrganizationId,
    data: Json<FamilyChoiceData>,
    headers: Headers,
    method: SignInMethod,
    conn: DbConn,
) -> EmptyResult {
    let actor = writer(&headers, &method)?;
    let data = data.into_inner();
    let list = match (data.helper_list, data.helper_list_counter) {
        (None, None) => None,
        (Some(helper_list), Some(helper_list_counter)) if !data.on => {
            password(&headers, &method, data.master_password_hash.as_deref().unwrap_or_default(), &conn).await?;
            Some(
                SealedList {
                    helper_list,
                    helper_list_counter,
                }
                .checked()?,
            )
        }
        _ => err!(INVALID),
    };
    let (newly_off, changed) = FamilyChoice::set(actor, &org_id, data.on, list, &conn).await?;
    canceled(&changed, &conn).await;
    if newly_off {
        let family_name =
            Organization::find_by_uuid(&org_id, &conn).await.map_or_else(|| "your family".into(), |o| o.name);
        let member_name = headers.user.display_name();
        let message = turned_off_words(member_name, &family_name);
        for member in Membership::find_by_org(&org_id, &conn).await {
            if member.status == MembershipStatus::Confirmed as i32
                && member.atype == MembershipType::Owner as i32
                && member.user_uuid != headers.user.uuid
            {
                tell_person(&member.user_uuid, &message, &conn).await;
            }
        }
    }
    notices::tell_devices(&headers.user, &conn).await;
    Ok(())
}

async fn notify_both_sides(user_id: &UserId, to_helped: &str, to_helpers: &str, changed: &Removed, conn: &DbConn) {
    if changed.is_empty() {
        return;
    }
    canceled(changed, conn).await;
    let mut helped = std::collections::HashSet::new();
    let mut helpers = std::collections::HashSet::new();
    let mut invited = std::collections::HashSet::new();
    for row in &changed.entries {
        if row.helper_uuid.as_ref() == Some(user_id) && row.person_uuid != *user_id {
            helped.insert(row.person_uuid.clone());
        }
        if row.person_uuid == *user_id {
            if let Some(helper) = &row.helper_uuid {
                if helper != user_id {
                    helpers.insert(helper.clone());
                }
            } else if let Some(email) = &row.invited_email {
                invited.insert(email.clone());
            }
        }
    }
    for person in helped {
        tell_person(&person, to_helped, conn).await;
    }
    // An owner who stops being one has only the people they helped to tell.
    if to_helpers.is_empty() {
        return;
    }
    for helper in helpers {
        tell_person(&helper, to_helpers, conn).await;
    }
    for email in invited {
        notices::send(
            &email,
            &RecoveryNotice::HelperChanged {
                message: to_helpers,
            },
        )
        .await;
    }
}

pub(crate) async fn notify_family_ended(org: &OrganizationId, changed: &Removed, conn: &DbConn) {
    if changed.is_empty() {
        return;
    }
    canceled(changed, conn).await;
    let name = Organization::find_by_uuid(org, conn).await.map_or_else(|| "your family".into(), |o| o.name);
    let mut told = std::collections::HashSet::new();
    for entry in &changed.entries {
        if let Some(helper) = &entry.helper_uuid
            && told.insert((&entry.person_uuid, helper))
        {
            if let Some(owner) = User::find_by_uuid(helper, conn).await {
                tell_person(&entry.person_uuid, &not_your_helper_words(owner.display_name(), &name), conn).await;
            }
            if let Some(person) = User::find_by_uuid(&entry.person_uuid, conn).await {
                tell_person(helper, &not_helping_words(person.display_name(), &name), conn).await;
            }
        }
    }
}

pub(crate) async fn notify_family_owner_ended(
    owner_id: &UserId,
    org_id: &OrganizationId,
    changed: &Removed,
    conn: &DbConn,
) {
    if changed.is_empty() {
        return;
    }
    let owner_name =
        User::find_by_uuid(owner_id, conn).await.map_or_else(|| "An owner".into(), |u| u.display_name().to_owned());
    let org_name = Organization::find_by_uuid(org_id, conn).await.map_or_else(|| "your family".into(), |o| o.name);
    let to_helped =
        format!("{owner_name} is no longer an owner of {org_name}, so {owner_name} is no longer your helper.");
    notify_both_sides(owner_id, &to_helped, "", changed, conn).await;
    if let Some(owner) = User::find_by_uuid(owner_id, conn).await {
        notices::tell_devices(&owner, conn).await;
    }
}

pub(crate) async fn notify_family_membership_ended(
    user_id: &UserId,
    org_id: &OrganizationId,
    changed: &Removed,
    conn: &DbConn,
) {
    if changed.is_empty() {
        return;
    }
    let name =
        User::find_by_uuid(user_id, conn).await.map_or_else(|| "A member".into(), |u| u.display_name().to_owned());
    let org_name = Organization::find_by_uuid(org_id, conn).await.map_or_else(|| "your family".into(), |o| o.name);
    let to_helped = format!("{name} is no longer in {org_name}, so {name} is no longer your helper there.");
    let to_helpers = format!("{name} is no longer in {org_name}, so you no longer help {name} there.");
    notify_both_sides(user_id, &to_helped, &to_helpers, changed, conn).await;
}

/// At start, before anyone can call: a seal key that doesn't open what's
/// stored turns helpers off for this run and changes nothing, unless the
/// operator said they replaced it on purpose (`RECOVERY_SEAL_KEY_REPLACED`).
/// Its requests wait for the right file rather than being canceled.
pub async fn check_seal_key_at_start(conn: &DbConn) {
    let Some(key) = seal::loaded() else {
        return;
    };
    let replaced = CONFIG.recovery_seal_key_replaced();
    match Entry::check_seal_key(key, replaced, conn).await {
        Ok(SealCheck::Opens) if replaced => warn!(
            "RECOVERY_SEAL_KEY_REPLACED is set, but the seal key opens every helper value stored. Remove the setting, \
             so that a wrong RECOVERY_SEAL_KEY_FILE later can't clear anything."
        ),
        Ok(SealCheck::Opens) => {}
        Ok(SealCheck::WrongKey {
            unreadable,
            of,
        }) => {
            seal::turn_off_wrong_key();
            error!(
                "Recovery helpers are OFF: RECOVERY_SEAL_KEY_FILE doesn't open {unreadable} of the {of} helper entries \
                 stored, so it isn't the key they were sealed with. Nothing was changed. Put the right file back and \
                 start again. Only if the old file is lost for good, start once with RECOVERY_SEAL_KEY_REPLACED=true: \
                 that clears those helpers' halves, and each person makes new ones at their next unlock."
            );
        }
        Ok(SealCheck::Cleared {
            entries,
        }) => warn!(
            "RECOVERY_SEAL_KEY_REPLACED: cleared the halves of {entries} helper entries the new seal key can't open; \
             each person makes new ones at their next unlock. Remove the setting now."
        ),
        Err(e) => {
            seal::turn_off_wrong_key();
            error!("Recovery helpers are OFF: couldn't check their sealed values at start: {e:?}");
        }
    }
}

/// The clock's step for families that stopped being one by plan
/// (`end_lapsed_family_approvals`), with the people whose requests ended told.
pub(crate) async fn end_lapsed_family_approvals(conn: &DbConn) -> EmptyResult {
    let ended = crate::db::models::keykeeper_recovery_helpers::end_lapsed_family_approvals(conn).await?;
    canceled(&ended, conn).await;
    Ok(())
}

pub(crate) async fn before_account_deleted(user: &User, conn: &DbConn) -> EmptyResult {
    let changed = crate::db::models::keykeeper_recovery_helpers::remove_all_for_user(&user.uuid, true, conn).await?;
    let name = user.display_name();
    let to_helped = format!("{name}'s account was deleted, so {name} is no longer your helper.");
    let to_helpers = not_helping_since_words(&format!("{name}'s account was deleted"), name);
    notify_both_sides(&user.uuid, &to_helped, &to_helpers, &changed, conn).await;
    Ok(())
}

pub(crate) async fn notify_msp_staff_joined(user_id: &UserId, changed: &Removed, conn: &DbConn) {
    if changed.is_empty() {
        return;
    }
    let name =
        User::find_by_uuid(user_id, conn).await.map_or_else(|| "Someone".into(), |u| u.display_name().to_owned());
    let to_helped = format!("{name} joined an MSP's staff, so {name} is no longer your helper.");
    let to_helpers = not_helping_since_words(&format!("{name} joined an MSP's staff"), &name);
    notify_both_sides(user_id, &to_helped, &to_helpers, changed, conn).await;
}

pub(crate) async fn notify_strict_turned_on(user_id: &UserId, changed: &Removed, conn: &DbConn) {
    if changed.is_empty() {
        return;
    }
    let name =
        User::find_by_uuid(user_id, conn).await.map_or_else(|| "Someone".into(), |u| u.display_name().to_owned());
    let to_helped = format!("{name} turned on Strict, so {name} is no longer your helper.");
    let to_helpers = not_helping_since_words(&format!("{name} turned on Strict"), &name);
    notify_both_sides(user_id, &to_helped, &to_helpers, changed, conn).await;
}
