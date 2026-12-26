use chrono::Utc;
use rocket::{Route, serde::json::Json};
use serde_json::Value;

use crate::{
    CONFIG,
    api::{
        EmptyResult, JsonResult,
        core::{
            CipherSyncData, CipherSyncType,
            accounts::{AuthenticationData, UnlockData},
            keykeeper_device_approval::SignInMethod,
        },
    },
    auth::{Headers, decode_emergency_access_invite},
    db::{
        DbConn, DbPool,
        models::{
            AuthRequest, Cipher, ContactColumn, ContactRead, Credentials, Device, EMERGENCY_ACCESS_TIMEOUT_RANGE,
            EmergencyAccess, EmergencyAccessId, EmergencyAccessStatus, EmergencyAccessType, Invitation,
            KnownDeviceToken, Membership, MembershipType, MspStaff, OrgPolicy, SetupCause, SetupMark, SignedIn,
            TwoFactor, User, UserId,
        },
    },
    mail,
    util::NumberOrString,
};

/// Keykeeper: who may use emergency access, on either side: a grantor
/// inviting an emergency contact, changing a grant, confirming one, or
/// approving a takeover early, and a grantee starting one, taking over, or
/// setting the new master password. Only a session that signed in with the
/// master password or an organization's single sign-on, not one a device's
/// approval began (nor an API key's), so one mistaken approval can't set up,
/// or start, a takeover (DESIGN.md, "Approving a sign-in from another
/// device").
fn proved_session(signed_in: &SignInMethod) -> EmptyResult {
    if !signed_in.proved_who_they_are() {
        err!(
            "Use emergency access from a device where you signed in with your master password or single sign-on, not one another device approved"
        )
    }
    Ok(())
}

/// Keykeeper: an MSP's staff name legacy contacts for View only. Takeover
/// would hand someone an account that reaches every client it works in
/// (DESIGN.md, "Legacy contacts"). Checked when a contact is named or
/// changed, and again before a takeover, for staff who became staff after.
async fn refuse_takeover_of_msp_staff(grantor: &UserId, atype: i32, conn: &DbConn) -> EmptyResult {
    if atype == EmergencyAccessType::Takeover as i32 && MspStaff::is_staff_anywhere(grantor, conn).await {
        err!(
            "MSP staff can name legacy contacts for View only: Takeover would hand over an account that reaches your MSP's clients."
        )
    }
    Ok(())
}

/// Keykeeper: a legacy contact's key is the grantor's user key wrapped to the
/// contact's current quantum-safe key with purpose 3, never RSA: wherever one
/// is stored (confirming the contact, an update that carries a key, and the
/// grantor's key change), the server checks its form, its purpose, and that
/// it names that key. Only the contact's app can check what it's bound to,
/// when it opens it (DESIGN.md, "Legacy contacts", "On the hybrid wrap").
pub(super) fn contact_key(key: &str, grantee: Option<&User>) -> EmptyResult {
    let recipient = grantee.and_then(|user| user.keykeeper_kem_public_key.as_deref()).unwrap_or_default();
    if let Err(why) = crate::keykeeper_hybrid::wrap(key, crate::keykeeper_hybrid::Purpose::LegacyContact, recipient) {
        err!(why)
    }
    Ok(())
}

/// Keykeeper: each legacy contact's new key at a key change, on the rows the
/// change saves: `existing`, the grantor's contacts that hold a key, read with
/// the rest of what it saves. Each is the new user key wrapped to that
/// contact's current quantum-safe key, never RSA (`contact_key`), checked on
/// the row it's stored in, so a contact confirmed while the change was being
/// checked is checked too. Nothing is written until the change is saved. An
/// id that isn't one of them is refused.
pub(super) async fn new_contact_keys(
    existing: &mut [EmergencyAccess],
    keys: Vec<(EmergencyAccessId, String)>,
    conn: &DbConn,
) -> EmptyResult {
    for (id, key) in keys {
        let Some(saved) = existing.iter_mut().find(|ea| ea.uuid == id) else {
            err!("Emergency access doesn't exist or is not owned by the user")
        };
        let grantee = grantee_of(saved, conn).await;
        contact_key(&key, grantee.as_ref())?;
        saved.key_encrypted = Some(key);
    }
    Ok(())
}

/// Keykeeper: the contact `access` names, if it has one, for checking a key wrapped to them.
pub(super) async fn grantee_of(access: &EmergencyAccess, conn: &DbConn) -> Option<User> {
    match access.grantee_uuid.as_ref() {
        Some(grantee) => User::find_by_uuid(grantee, conn).await,
        None => None,
    }
}

/// Keykeeper: whether someone other than this member is one of its
/// organization's own owners, confirmed: never an owner's place an MSP's
/// staff have there (keykeeper_offboarding::is_own_owner), so a client keeps
/// an owner of its own.
async fn has_another_owner(member: &Membership, conn: &DbConn) -> bool {
    for other in Membership::find_by_org_and_type(&member.org_uuid, MembershipType::Owner, conn).await {
        if other.user_uuid != member.user_uuid && super::keykeeper_offboarding::is_own_owner(&other, conn).await {
            return true;
        }
    }
    false
}

pub fn routes() -> Vec<Route> {
    routes![
        get_contacts,
        get_grantees,
        get_emergency_access,
        put_emergency_access,
        post_emergency_access,
        delete_emergency_access,
        post_delete_emergency_access,
        send_invite,
        resend_invite,
        accept_invite,
        confirm_emergency_access,
        initiate_emergency_access,
        approve_emergency_access,
        reject_emergency_access,
        takeover_emergency_access,
        password_emergency_access,
        view_emergency_access,
        policies_emergency_access,
    ]
}

// region get

#[get("/emergency-access/trusted")]
async fn get_contacts(headers: Headers, conn: DbConn) -> Json<Value> {
    let emergency_access_list = if CONFIG.emergency_access_allowed() {
        EmergencyAccess::find_all_by_grantor_uuid(&headers.user.uuid, &conn).await
    } else {
        Vec::new()
    };
    let mut emergency_access_list_json = Vec::with_capacity(emergency_access_list.len());
    for ea in emergency_access_list {
        if let Some(grantee) = ea.to_json_grantee_details(&conn).await {
            emergency_access_list_json.push(grantee);
        }
    }

    Json(json!({
      "data": emergency_access_list_json,
      "object": "list",
      "continuationToken": null
    }))
}

#[get("/emergency-access/granted")]
async fn get_grantees(headers: Headers, conn: DbConn) -> Json<Value> {
    let emergency_access_list = if CONFIG.emergency_access_allowed() {
        EmergencyAccess::find_all_by_grantee_uuid(&headers.user.uuid, &conn).await
    } else {
        Vec::new()
    };
    let mut emergency_access_list_json = Vec::with_capacity(emergency_access_list.len());
    for ea in emergency_access_list {
        emergency_access_list_json.push(ea.to_json_grantor_details(&conn).await);
    }

    Json(json!({
      "data": emergency_access_list_json,
      "object": "list",
      "continuationToken": null
    }))
}

#[get("/emergency-access/<emer_id>")]
async fn get_emergency_access(emer_id: EmergencyAccessId, headers: Headers, conn: DbConn) -> JsonResult {
    check_emergency_access_enabled()?;

    if let Some(emergency_access) =
        EmergencyAccess::find_by_uuid_and_grantor_uuid(&emer_id, &headers.user.uuid, &conn).await
    {
        Ok(Json(
            emergency_access.to_json_grantee_details(&conn).await.expect("Grantee user should exist but does not!"),
        ))
    } else {
        err!("Emergency access not valid.")
    }
}

// endregion

// region put/post

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct EmergencyAccessUpdateData {
    r#type: NumberOrString,
    wait_time_days: i32,
    key_encrypted: Option<String>,
}

#[put("/emergency-access/<emer_id>", data = "<data>")]
async fn put_emergency_access(
    emer_id: EmergencyAccessId,
    data: Json<EmergencyAccessUpdateData>,
    headers: Headers,
    signed_in: SignInMethod,
    conn: DbConn,
) -> JsonResult {
    post_emergency_access(emer_id, data, headers, signed_in, conn).await
}

#[post("/emergency-access/<emer_id>", data = "<data>")]
pub(super) async fn post_emergency_access(
    emer_id: EmergencyAccessId,
    data: Json<EmergencyAccessUpdateData>,
    headers: Headers,
    signed_in: SignInMethod,
    conn: DbConn,
) -> JsonResult {
    check_emergency_access_enabled()?;
    proved_session(&signed_in)?;

    let data: EmergencyAccessUpdateData = data.into_inner();

    let Some(new_type) = EmergencyAccessType::from_str(&data.r#type.into_string()) else {
        err!("Invalid emergency access type.")
    };
    refuse_takeover_of_msp_staff(&headers.user.uuid, new_type as i32, &conn).await?;

    if !(EMERGENCY_ACCESS_TIMEOUT_RANGE).contains(&data.wait_time_days) {
        err!("Emergency access wait time is out-of-bounds!")
    }

    let Some(mut emergency_access) =
        EmergencyAccess::find_by_uuid_and_grantor_uuid(&emer_id, &headers.user.uuid, &conn).await
    else {
        err!("Emergency access not valid.")
    };
    // Keykeeper: as read, for its save (keykeeper_stale_memberships).
    let read = ContactRead::of(&emergency_access);

    emergency_access.atype = new_type as i32;
    emergency_access.wait_time_days = data.wait_time_days;
    // Keykeeper: the type and wait time, compared with what this read, so a
    // request for access made meanwhile stands (keykeeper_stale_memberships).
    // A new key is saved only if this session hasn't ended since it signed
    // in; without one, the stored key stays (keykeeper_stale_saves).
    let mut columns = vec![ContactColumn::Type, ContactColumn::WaitTime];
    let signed_in = data.key_encrypted.is_some().then(|| SignedIn::of(&headers.user));
    if let Some(key) = data.key_encrypted {
        // Keykeeper: only a quantum-safe wrap to the contact's current key.
        contact_key(&key, grantee_of(&emergency_access, &conn).await.as_ref())?;
        emergency_access.key_encrypted = Some(key);
        columns.push(ContactColumn::Key);
    }
    emergency_access.save_from(&read, &columns, signed_in.as_ref(), &conn).await?;
    Ok(Json(emergency_access.to_json()))
}

// endregion

// region delete

#[delete("/emergency-access/<emer_id>")]
async fn delete_emergency_access(emer_id: EmergencyAccessId, headers: Headers, conn: DbConn) -> EmptyResult {
    check_emergency_access_enabled()?;

    let emergency_access = match (
        EmergencyAccess::find_by_uuid_and_grantor_uuid(&emer_id, &headers.user.uuid, &conn).await,
        EmergencyAccess::find_by_uuid_and_grantee_uuid(&emer_id, &headers.user.uuid, &conn).await,
    ) {
        (Some(grantor_emer), None) => {
            info!("Grantor deleted emergency access {emer_id}");
            grantor_emer
        }
        (None, Some(grantee_emer)) => {
            info!("Grantee deleted emergency access {emer_id}");
            grantee_emer
        }
        _ => err!("Emergency access not valid."),
    };

    emergency_access.delete(&conn).await?;
    Ok(())
}

#[post("/emergency-access/<emer_id>/delete")]
async fn post_delete_emergency_access(emer_id: EmergencyAccessId, headers: Headers, conn: DbConn) -> EmptyResult {
    delete_emergency_access(emer_id, headers, conn).await
}

// endregion

// region invite

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EmergencyAccessInviteData {
    email: String,
    r#type: NumberOrString,
    wait_time_days: i32,
}

#[post("/emergency-access/invite", data = "<data>")]
async fn send_invite(
    data: Json<EmergencyAccessInviteData>,
    headers: Headers,
    signed_in: SignInMethod,
    conn: DbConn,
) -> EmptyResult {
    check_emergency_access_enabled()?;
    proved_session(&signed_in)?;

    let data: EmergencyAccessInviteData = data.into_inner();
    let email = data.email.to_lowercase();
    let wait_time_days = data.wait_time_days;

    if !(EMERGENCY_ACCESS_TIMEOUT_RANGE).contains(&wait_time_days) {
        err!("Emergency access wait time is out-of-bounds!")
    }

    let Some(new_type) = EmergencyAccessType::from_str(&data.r#type.into_string()) else {
        err!("Invalid emergency access type.")
    };

    let grantor_user = headers.user;
    refuse_takeover_of_msp_staff(&grantor_user.uuid, new_type as i32, &conn).await?;

    // avoid setting yourself as emergency contact
    if email == grantor_user.email {
        err!("You can not set yourself as an emergency contact.")
    }

    // Keykeeper: where the server isn't taking new accounts for the address,
    // a legacy contact's invitation reaches only someone who has an account
    // already: it never opens sign-up (DESIGN.md, "Legacy contacts").
    if !CONFIG.is_signup_allowed(&email)
        && User::find_by_mail(&email, &conn).await.is_none_or(|user| user.password_hash.is_empty())
    {
        err!(
            "Your legacy contact needs an account here first, and this server isn't taking new accounts. Name someone who has one."
        )
    }

    let (grantee_user, new_user) = match User::find_by_mail(&email, &conn).await {
        None => {
            if !CONFIG.invitations_allowed() {
                err!(format!("Grantee user does not exist: {}", email.escape_debug()))
            }

            if !CONFIG.is_email_domain_allowed(&email) {
                err!("Email domain not eligible for invitations")
            }

            if !CONFIG.mail_enabled() {
                let invitation = Invitation::new(&email);
                invitation.save(&conn).await?;
            }

            let mut user = User::new(&email, None);
            user.create(&conn).await?;
            (user, true)
        }
        Some(user) if user.password_hash.is_empty() => (user, true),
        Some(user) => (user, false),
    };

    if EmergencyAccess::find_by_grantor_uuid_and_grantee_uuid_or_email(
        &grantor_user.uuid,
        &grantee_user.uuid,
        &grantee_user.email,
        &conn,
    )
    .await
    .is_some()
    {
        err!(format!("Grantee user already invited: {}", &grantee_user.email))
    }

    let new_type = new_type as i32;
    let emergency_access_status = EmergencyAccessStatus::Invited as i32;
    let mut new_emergency_access =
        EmergencyAccess::new(grantor_user.uuid, grantee_user.email, emergency_access_status, new_type, wait_time_days);
    new_emergency_access.save(&conn).await?;

    if CONFIG.mail_enabled() {
        mail::send_emergency_access_invite(
            &new_emergency_access.email.expect("Grantee email does not exists"),
            grantee_user.uuid,
            new_emergency_access.uuid,
            &grantor_user.name,
            &grantor_user.email,
        )
        .await?;
    } else if !new_user {
        // if mail is not enabled immediately accept the invitation for existing users
        new_emergency_access.accept_invite(&grantee_user.uuid, &email, &conn).await?;
    }

    Ok(())
}

#[post("/emergency-access/<emer_id>/reinvite")]
async fn resend_invite(emer_id: EmergencyAccessId, headers: Headers, conn: DbConn) -> EmptyResult {
    check_emergency_access_enabled()?;

    let Some(mut emergency_access) =
        EmergencyAccess::find_by_uuid_and_grantor_uuid(&emer_id, &headers.user.uuid, &conn).await
    else {
        err!("Emergency access not valid.")
    };

    if emergency_access.status != EmergencyAccessStatus::Invited as i32 {
        err!("The grantee user is already accepted or confirmed for emergency access");
    }

    let Some(email) = emergency_access.email.clone() else {
        err!("Email not valid.")
    };

    let Some(grantee_user) = User::find_by_mail(&email, &conn).await else {
        err!("Grantee user not found.")
    };

    let grantor_user = headers.user;

    if CONFIG.mail_enabled() {
        mail::send_emergency_access_invite(
            &email,
            grantor_user.uuid,
            emergency_access.uuid,
            &grantor_user.name,
            &grantor_user.email,
        )
        .await?;
    } else if !grantee_user.password_hash.is_empty() {
        // accept the invitation for existing user
        emergency_access.accept_invite(&grantee_user.uuid, &email, &conn).await?;
    } else if CONFIG.invitations_allowed() && Invitation::find_by_mail(&email, &conn).await.is_none() {
        let invitation = Invitation::new(&email);
        invitation.save(&conn).await?;
    }

    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AcceptData {
    token: String,
}

#[post("/emergency-access/<emer_id>/accept", data = "<data>")]
async fn accept_invite(
    emer_id: EmergencyAccessId,
    data: Json<AcceptData>,
    headers: Headers,
    conn: DbConn,
) -> EmptyResult {
    check_emergency_access_enabled()?;

    let data: AcceptData = data.into_inner();
    let token = &data.token;
    let claims = decode_emergency_access_invite(token)?;

    // This can happen if the user who received the invite used a different email to signup.
    // Since we do not know if this is intended, we error out here and do nothing with the invite.
    if claims.email != headers.user.email {
        err!("Claim email does not match current users email")
    }

    let grantee_user = if let Some(user) = User::find_by_mail(&claims.email, &conn).await {
        Invitation::take(&claims.email, &conn).await;
        user
    } else {
        err!("Invited user not found")
    };

    // We need to search for the uuid in combination with the email, since we do not yet store the uuid of the grantee in the database.
    // The uuid of the grantee gets stored once accepted.
    let Some(mut emergency_access) =
        EmergencyAccess::find_by_uuid_and_grantee_email(&emer_id, &headers.user.email, &conn).await
    else {
        err!("Emergency access not valid.")
    };

    // get grantor user to send Accepted email
    let Some(grantor_user) = User::find_by_uuid(&emergency_access.grantor_uuid, &conn).await else {
        err!("Grantor user not found.")
    };

    if emer_id == claims.emer_id
        && grantor_user.name == claims.grantor_name
        && grantor_user.email == claims.grantor_email
    {
        emergency_access.accept_invite(&grantee_user.uuid, &grantee_user.email, &conn).await?;

        if CONFIG.mail_enabled() {
            mail::send_emergency_access_invite_accepted(&grantor_user.email, &grantee_user.email).await?;
        }

        Ok(())
    } else {
        err!("Emergency access invitation error.")
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ConfirmData {
    key: String,
}

#[post("/emergency-access/<emer_id>/confirm", data = "<data>")]
pub(super) async fn confirm_emergency_access(
    emer_id: EmergencyAccessId,
    data: Json<ConfirmData>,
    headers: Headers,
    signed_in: SignInMethod,
    conn: DbConn,
) -> JsonResult {
    check_emergency_access_enabled()?;
    proved_session(&signed_in)?;

    let confirming_user = headers.user;
    let data: ConfirmData = data.into_inner();
    let key = data.key;

    let Some(mut emergency_access) =
        EmergencyAccess::find_by_uuid_and_grantor_uuid(&emer_id, &confirming_user.uuid, &conn).await
    else {
        err!("Emergency access not valid.")
    };
    // Keykeeper: as read, for its save (keykeeper_stale_memberships).
    let read = ContactRead::of(&emergency_access);

    if emergency_access.status != EmergencyAccessStatus::Accepted as i32
        || emergency_access.grantor_uuid != confirming_user.uuid
    {
        err!("Emergency access not valid.")
    }

    let Some(grantor_user) = User::find_by_uuid(&confirming_user.uuid, &conn).await else {
        err!("Grantor user not found.")
    };

    if let Some(grantee_uuid) = emergency_access.grantee_uuid.as_ref() {
        let Some(grantee_user) = User::find_by_uuid(grantee_uuid, &conn).await else {
            err!("Grantee user not found.")
        };
        contact_key(&key, Some(&grantee_user))?;

        emergency_access.status = EmergencyAccessStatus::Confirmed as i32;
        emergency_access.key_encrypted = Some(key);
        emergency_access.email = None;

        // Keykeeper: the grantor's user key, saved only if this session hasn't
        // ended since it signed in (keykeeper_stale_saves), and only while the
        // contact is still the one it read: accepted, not removed
        // (keykeeper_stale_memberships).
        let columns = [ContactColumn::Status, ContactColumn::Key, ContactColumn::Email];
        emergency_access.save_from(&read, &columns, Some(&SignedIn::of(&confirming_user)), &conn).await?;

        if CONFIG.mail_enabled() {
            mail::send_emergency_access_invite_confirmed(&grantee_user.email, &grantor_user.name).await?;
        }
        Ok(Json(emergency_access.to_json()))
    } else {
        err!("Grantee user not found.")
    }
}

// endregion

// region access emergency access

#[post("/emergency-access/<emer_id>/initiate")]
pub(super) async fn initiate_emergency_access(
    emer_id: EmergencyAccessId,
    headers: Headers,
    signed_in: SignInMethod,
    conn: DbConn,
) -> JsonResult {
    check_emergency_access_enabled()?;
    proved_session(&signed_in)?;

    let initiating_user = headers.user;
    let Some(mut emergency_access) =
        EmergencyAccess::find_by_uuid_and_grantee_uuid(&emer_id, &initiating_user.uuid, &conn).await
    else {
        err!(
            "Emergency access not valid.",
            format!("Emergency access '{emer_id}', not found for user '{}'.", initiating_user.email)
        )
    };
    // Keykeeper: as read, for its save (keykeeper_stale_memberships).
    let read = ContactRead::of(&emergency_access);

    if emergency_access.status != EmergencyAccessStatus::Confirmed as i32 {
        err!(
            "Emergency access not valid.",
            format!("Emergency access '{emer_id}', not confirmed for user '{}'.", initiating_user.email)
        )
    }

    if !EMERGENCY_ACCESS_TIMEOUT_RANGE.contains(&emergency_access.wait_time_days) {
        err!(
            "Emergency access not valid.",
            format!("Emergency access '{emer_id}' timeout range '{}' is invalid", emergency_access.wait_time_days)
        )
    }
    refuse_takeover_of_msp_staff(&emergency_access.grantor_uuid, emergency_access.atype, &conn).await?;

    let Some(grantor_user) = User::find_by_uuid(&emergency_access.grantor_uuid, &conn).await else {
        err!("Grantor user not found.")
    };

    let now = Utc::now().naive_utc();
    emergency_access.status = EmergencyAccessStatus::RecoveryInitiated as i32;
    emergency_access.updated_at = now;
    emergency_access.recovery_initiated_at = Some(now);
    emergency_access.last_notification_at = Some(now);
    // Keykeeper: only what asking changes, and only while the contact is still
    // confirmed as this read it: never one the grantor removed meanwhile
    // (keykeeper_stale_memberships).
    let columns = [ContactColumn::Status, ContactColumn::AskedAt, ContactColumn::RemindedAt];
    emergency_access.save_from(&read, &columns, None, &conn).await?;

    if CONFIG.mail_enabled() {
        mail::send_emergency_access_recovery_initiated(
            &grantor_user.email,
            &initiating_user.name,
            emergency_access.get_type_as_str(),
            &emergency_access.wait_time_days,
        )
        .await?;
    }
    Ok(Json(emergency_access.to_json()))
}

#[post("/emergency-access/<emer_id>/approve")]
async fn approve_emergency_access(
    emer_id: EmergencyAccessId,
    headers: Headers,
    signed_in: SignInMethod,
    conn: DbConn,
) -> JsonResult {
    check_emergency_access_enabled()?;
    proved_session(&signed_in)?;

    let Some(mut emergency_access) =
        EmergencyAccess::find_by_uuid_and_grantor_uuid(&emer_id, &headers.user.uuid, &conn).await
    else {
        err!(
            "Emergency access not valid.",
            format!("Emergency access '{emer_id}', not found for user '{}'.", headers.user.email)
        )
    };
    // Keykeeper: as read, for its save (keykeeper_stale_memberships).
    let read = ContactRead::of(&emergency_access);

    if emergency_access.status != EmergencyAccessStatus::RecoveryInitiated as i32 {
        err!(
            "Emergency access not valid.",
            format!("Emergency access '{emer_id}', not initiated for user '{}'.", headers.user.email)
        )
    }

    let Some(grantor_user) = User::find_by_uuid(&headers.user.uuid, &conn).await else {
        err!("Grantor user not found.")
    };

    if let Some(grantee_uuid) = emergency_access.grantee_uuid.as_ref() {
        let Some(grantee_user) = User::find_by_uuid(grantee_uuid, &conn).await else {
            err!("Grantee user not found.")
        };

        emergency_access.status = EmergencyAccessStatus::RecoveryApproved as i32;
        // Keykeeper: only the status, compared with what this read
        // (keykeeper_stale_memberships).
        emergency_access.save_from(&read, &[ContactColumn::Status], None, &conn).await?;

        if CONFIG.mail_enabled() {
            mail::send_emergency_access_recovery_approved(&grantee_user.email, &grantor_user.name).await?;
        }
        Ok(Json(emergency_access.to_json()))
    } else {
        err!("Grantee user not found.")
    }
}

#[post("/emergency-access/<emer_id>/reject")]
async fn reject_emergency_access(emer_id: EmergencyAccessId, headers: Headers, conn: DbConn) -> JsonResult {
    check_emergency_access_enabled()?;

    let Some(mut emergency_access) =
        EmergencyAccess::find_by_uuid_and_grantor_uuid(&emer_id, &headers.user.uuid, &conn).await
    else {
        err!("Emergency access not valid.")
    };
    // Keykeeper: as read, for its save (keykeeper_stale_memberships).
    let read = ContactRead::of(&emergency_access);

    if emergency_access.status != EmergencyAccessStatus::RecoveryInitiated as i32
        && emergency_access.status != EmergencyAccessStatus::RecoveryApproved as i32
    {
        err!("Emergency access not valid.")
    }

    if let Some(grantee_uuid) = emergency_access.grantee_uuid.as_ref() {
        let Some(grantee_user) = User::find_by_uuid(grantee_uuid, &conn).await else {
            err!("Grantee user not found.")
        };

        emergency_access.status = EmergencyAccessStatus::Confirmed as i32;
        // Keykeeper: only the status, compared with what this read
        // (keykeeper_stale_memberships).
        emergency_access.save_from(&read, &[ContactColumn::Status], None, &conn).await?;

        if CONFIG.mail_enabled() {
            mail::send_emergency_access_recovery_rejected(&grantee_user.email, &headers.user.name).await?;
        }
        Ok(Json(emergency_access.to_json()))
    } else {
        err!("Grantee user not found.")
    }
}

// endregion

// region action

#[post("/emergency-access/<emer_id>/view")]
async fn view_emergency_access(emer_id: EmergencyAccessId, headers: Headers, conn: DbConn) -> JsonResult {
    check_emergency_access_enabled()?;

    let Some(emergency_access) =
        EmergencyAccess::find_by_uuid_and_grantee_uuid(&emer_id, &headers.user.uuid, &conn).await
    else {
        err!("Emergency access not valid.")
    };

    if !is_valid_request(&emergency_access, &headers.user.uuid, EmergencyAccessType::View) {
        err!("Emergency access not valid.")
    }

    let ciphers = Cipher::find_owned_by_user(&emergency_access.grantor_uuid, &conn).await;
    let cipher_sync_data = CipherSyncData::new(&emergency_access.grantor_uuid, CipherSyncType::User, &conn).await?;

    let mut ciphers_json = Vec::with_capacity(ciphers.len());
    for c in ciphers {
        ciphers_json.push(
            c.to_json(
                &headers.host,
                &emergency_access.grantor_uuid,
                Some(&cipher_sync_data),
                CipherSyncType::User,
                &conn,
            )
            .await?,
        );
    }

    Ok(Json(json!({
      "ciphers": ciphers_json,
      "keyEncrypted": &emergency_access.key_encrypted,
      "object": "emergencyAccessView",
    })))
}

#[post("/emergency-access/<emer_id>/takeover")]
async fn takeover_emergency_access(
    emer_id: EmergencyAccessId,
    headers: Headers,
    signed_in: SignInMethod,
    conn: DbConn,
) -> JsonResult {
    check_emergency_access_enabled()?;
    proved_session(&signed_in)?;

    let requesting_user = headers.user;
    let Some(emergency_access) =
        EmergencyAccess::find_by_uuid_and_grantee_uuid(&emer_id, &requesting_user.uuid, &conn).await
    else {
        err!("Emergency access not valid.")
    };

    if !is_valid_request(&emergency_access, &requesting_user.uuid, EmergencyAccessType::Takeover) {
        err!("Emergency access not valid.")
    }
    refuse_takeover_of_msp_staff(&emergency_access.grantor_uuid, emergency_access.atype, &conn).await?;

    let Some(grantor_user) = User::find_by_uuid(&emergency_access.grantor_uuid, &conn).await else {
        err!("Grantor user not found.")
    };

    let result = json!({
        "kdf": grantor_user.client_kdf_type,
        "kdfIterations": grantor_user.client_kdf_iter,
        "kdfMemory": grantor_user.client_kdf_memory,
        "kdfParallelism": grantor_user.client_kdf_parallelism,
        "keyEncrypted": &emergency_access.key_encrypted,
        "salt": grantor_user.master_password_salt(),
        "object": "emergencyAccessTakeover",
    });

    Ok(Json(result))
}

/// Keykeeper: what a legacy contact's takeover writes with the grantor's new
/// master password, in its transaction: two-step login off, as upstream
/// turns it off, since it would otherwise hold the contact's sign-in; and a
/// device token for the account, for `contact_device`, the device the
/// contact's own session is on, which the takeover's answer carries, so the
/// contact's sign-in to the account from there isn't a new device
/// (KnownDeviceToken::issue_for_takeover_in). In the same transaction, so
/// none of it is written without the new master password, and a refused save
/// leaves everything as it was.
pub(super) fn taken_over_in(
    grantor: &User,
    contact_device: &Device,
    conn: &mut crate::db::DbConnInner,
) -> diesel::QueryResult<String> {
    let now = Utc::now().naive_utc();
    TwoFactor::delete_all_by_user_in(&grantor.uuid, conn)?;
    // Where a rule covers the grantor, they have to set two-step login up
    // again (SetupMark).
    SetupMark::set_in(&grantor.uuid, SetupCause::Takeover, now, conn)?;
    KnownDeviceToken::issue_for_takeover_in(&grantor.uuid, contact_device, now, conn)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct EmergencyAccessPasswordData {
    // Legacy payload
    new_master_password_hash: Option<String>,
    key: Option<String>,

    // Current payload
    authentication_data: Option<AuthenticationData>,
    unlock_data: Option<UnlockData>,
}

#[post("/emergency-access/<emer_id>/password", data = "<data>")]
pub(super) async fn password_emergency_access(
    emer_id: EmergencyAccessId,
    data: Json<EmergencyAccessPasswordData>,
    headers: Headers,
    signed_in: SignInMethod,
    conn: DbConn,
) -> JsonResult {
    check_emergency_access_enabled()?;
    proved_session(&signed_in)?;

    let data: EmergencyAccessPasswordData = data.into_inner();

    let requesting_user = headers.user;
    let Some(emergency_access) =
        EmergencyAccess::find_by_uuid_and_grantee_uuid(&emer_id, &requesting_user.uuid, &conn).await
    else {
        err!("Emergency access not valid.")
    };

    if !is_valid_request(&emergency_access, &requesting_user.uuid, EmergencyAccessType::Takeover) {
        err!("Emergency access not valid.")
    }
    refuse_takeover_of_msp_staff(&emergency_access.grantor_uuid, emergency_access.atype, &conn).await?;

    let Some(mut grantor_user) = User::find_by_uuid(&emergency_access.grantor_uuid, &conn).await else {
        err!("Grantor user not found.")
    };
    // Keykeeper: saved only if the grantor's account is still as this read it
    // (keykeeper_stale_saves).
    let read = Credentials::of(&grantor_user);

    let (new_master_password_hash, new_key) =
        if let (Some(authentication_data), Some(unlock_data)) = (data.authentication_data, data.unlock_data) {
            authentication_data.check(&grantor_user, &unlock_data)?;

            if !authentication_data.kdf.matches_user(&grantor_user) {
                err!("KDF settings do not match the grantor account")
            }

            (authentication_data.master_password_authentication_hash, unlock_data.master_key_wrapped_user_key)
        } else if let (Some(new_master_password_hash), Some(new_key)) = (data.new_master_password_hash, data.key) {
            (new_master_password_hash, new_key)
        } else {
            err!("Invalid request!")
        };

    // change grantor_user password
    grantor_user.set_password(&new_master_password_hash, Some(new_key), true, None, &conn).await?;
    // Keykeeper: and a new API key, so nothing signs in with the old one.
    grantor_user.api_key = Some(crate::crypto::generate_api_key());
    // Keykeeper: saved in one transaction with every request to get back in
    // canceled (keykeeper_recovery::password_changed), every one of the
    // grantor's legacy contacts back to confirmed, this one included (no
    // approval outlives the takeover, and another needs its wait again), and
    // what `taken_over_in` writes: all of it, or nothing (DESIGN.md, "Legacy
    // contacts").
    let contact_device = headers.device;
    let (canceled, device_token) = grantor_user
        .save_new_master_key_with(
            &read,
            Some(super::keykeeper_recovery::CANCELED_BY_PASSWORD_CHANGE),
            &conn,
            |grantor, conn| taken_over_in(grantor, &contact_device, conn),
        )
        .await?;
    // Keykeeper: and no device's request to sign in, waiting or approved,
    // outlives it.
    AuthRequest::delete_all_by_user(&grantor_user.uuid, &conn).await?;
    super::keykeeper_recovery::password_changed(&grantor_user, &canceled, &conn).await;

    // Remove grantor from all organisations unless Owner
    //
    // Keykeeper: an owner's place goes too where someone else is a confirmed
    // owner, so the legacy contact gets the grantor's own vault and the
    // family stays with its other owner. The last owner's place passes, as
    // upstream's. Each is recorded as leaving is, so a family's link or an
    // install command the grantor kept only asks to join again.
    // An owner's place is counted again in its removal, under the
    // organization's lock, so two owners taken over at once never both go
    // (keykeeper_stale_memberships, `KeepOwner`).
    for member in Membership::find_any_state_by_user(&grantor_user.uuid, &conn).await {
        let owner = member.atype == MembershipType::Owner as i32;
        if owner && !has_another_owner(&member, &conn).await {
            continue;
        }
        let keep = owner.then_some(crate::db::models::KeepOwner::AnotherOwn);
        if member.remove_keeping(Some(super::keykeeper_offboarding::LEAVING), keep, &conn).await? == Ok(true) {
            member.after_removed(&conn).await?;
            super::keykeeper_offboarding::after_leaving(&member, &conn).await?;
        }
    }
    // Keykeeper: the contact's device keeps its token for the account, as
    // from a set-up answer, in upstream's `TwoFactorToken` field.
    Ok(Json(json!({ "TwoFactorToken": device_token, "object": "keykeeperTakeover" })))
}

// endregion

#[get("/emergency-access/<emer_id>/policies")]
async fn policies_emergency_access(emer_id: EmergencyAccessId, headers: Headers, conn: DbConn) -> JsonResult {
    let requesting_user = headers.user;
    let Some(emergency_access) =
        EmergencyAccess::find_by_uuid_and_grantee_uuid(&emer_id, &requesting_user.uuid, &conn).await
    else {
        err!("Emergency access not valid.")
    };

    if !is_valid_request(&emergency_access, &requesting_user.uuid, EmergencyAccessType::Takeover) {
        err!("Emergency access not valid.")
    }

    let Some(grantor_user) = User::find_by_uuid(&emergency_access.grantor_uuid, &conn).await else {
        err!("Grantor user not found.")
    };

    let policies = OrgPolicy::find_confirmed_by_user(&grantor_user.uuid, &conn).await?;
    let policies_json: Vec<Value> = policies.iter().map(OrgPolicy::to_json).collect();

    Ok(Json(json!({
        "data": policies_json,
        "object": "list",
        "continuationToken": null
    })))
}

fn is_valid_request(
    emergency_access: &EmergencyAccess,
    requesting_user_id: &UserId,
    requested_access_type: EmergencyAccessType,
) -> bool {
    emergency_access.grantee_uuid.is_some()
        && emergency_access.grantee_uuid.as_ref().unwrap() == requesting_user_id
        && emergency_access.status == EmergencyAccessStatus::RecoveryApproved as i32
        && emergency_access.atype == requested_access_type as i32
}

fn check_emergency_access_enabled() -> EmptyResult {
    if !CONFIG.emergency_access_allowed() {
        err!("Emergency access is not enabled.")
    }
    Ok(())
}

pub async fn emergency_request_timeout_job(pool: DbPool) {
    debug!("Start emergency_request_timeout_job");
    if !CONFIG.emergency_access_allowed() {
        return;
    }

    let Ok(conn) = pool.get().await else {
        error!("Failed to get DB connection for emergency time-outs!");
        return;
    };

    let emergency_access_list = EmergencyAccess::find_all_recoveries_initiated(&conn).await;

    if emergency_access_list.is_empty() {
        debug!("No emergency request timeout to approve");
        return;
    }

    let now = Utc::now().naive_utc();
    for mut emer in emergency_access_list {
        match emer.is_recovery_allowed(&now) {
            Ok(true) => {} // Recovery is allowed
            Ok(false) => continue,
            Err(e) => {
                error!("Failed to check if recovery is allowed for '{}': {e}", emer.uuid);
                continue;
            }
        }

        // Get grantor user to send Accepted email
        let Some(grantor_user) = User::find_by_uuid(&emer.grantor_uuid, &conn).await else {
            error!("Grantor user '{}' not found for emergency access '{}'", emer.grantor_uuid, emer.uuid);
            continue;
        };

        let Some(grantee_uuid) = emer.grantee_uuid.as_ref() else {
            error!("Missing grantee for emergency access '{}'", emer.uuid);
            continue;
        };

        // Get grantee user to send Accepted email
        let Some(grantee_user) = User::find_by_uuid(grantee_uuid, &conn).await else {
            error!("Grantee user '{grantee_uuid}' not found for emergency access '{}'", emer.uuid);
            continue;
        };

        // Only update the access status
        // Updating the whole record could cause issues when the emergency_notification_reminder_job is also active
        let status_initiated = EmergencyAccessStatus::RecoveryInitiated as i32;
        let status_approved = EmergencyAccessStatus::RecoveryApproved as i32;
        if let Err(e) = emer.update_access_status_and_save(status_initiated, status_approved, &now, &conn).await {
            error!("Unable to update emergency access status for '{}': {e}", emer.uuid);
            continue;
        }

        if CONFIG.mail_enabled() {
            if let Err(e) = mail::send_emergency_access_recovery_timed_out(
                &grantor_user.email,
                &grantee_user.name,
                emer.get_type_as_str(),
            )
            .await
            {
                error!("Failed to send emergency access recovery time-out email for '{}': {e}", emer.uuid);
            }

            if let Err(e) = mail::send_emergency_access_recovery_approved(&grantee_user.email, &grantor_user.name).await
            {
                error!("Failed to send emergency access recovery approved email for '{}': {e}", emer.uuid);
            }
        }
    }
}

pub async fn emergency_notification_reminder_job(pool: DbPool) {
    debug!("Start emergency_notification_reminder_job");
    if !CONFIG.emergency_access_allowed() {
        return;
    }

    let Ok(conn) = pool.get().await else {
        error!("Failed to get DB connection for emergency reminders!");
        return;
    };

    let emergency_access_list = EmergencyAccess::find_all_recoveries_initiated(&conn).await;

    if emergency_access_list.is_empty() {
        debug!("No emergency request reminder notification to send");
        return;
    }

    let now = Utc::now().naive_utc();
    for mut emer in emergency_access_list {
        let Ok(deadline_at) = emer.deadline_at() else {
            error!("Invalid deadline for emergency access '{}'", emer.uuid);
            continue;
        };

        let Some(final_reminder_at) = deadline_at.checked_sub_days(chrono::Days::new(1)) else {
            error!("Cannot calculate reminder date for emergency access '{}'", emer.uuid);
            continue;
        };

        // Only send reminders during the last 24 hours, else continue
        if now < final_reminder_at || now >= deadline_at {
            continue;
        }

        // Check if we did not sent a recovery mail in the past 24h already, else skip it.
        // In case something goes wrong with the date calculation or `last_notification_at` is None we use now.
        // This is to prevent possible missed reminders, this might cause an extra reminder,
        // but that is better then no reminder at all.
        let next_reminder_at = if let Some(last_notification_at) = emer.last_notification_at {
            last_notification_at.checked_add_days(chrono::Days::new(1)).unwrap_or(now)
        } else {
            now
        };

        // Only send a reminder if the `next_reminder_at` is less then or equal to `now`
        // Else we can skip the current emergency access this run.
        if next_reminder_at.gt(&now) {
            continue;
        }

        // Get grantor user to send Reminder email
        let Some(grantor_user) = User::find_by_uuid(&emer.grantor_uuid, &conn).await else {
            error!("Grantor user '{}' not found for emergency access '{}'", emer.grantor_uuid, emer.uuid);
            continue;
        };

        let Some(grantee_uuid) = emer.grantee_uuid.as_ref() else {
            error!("Missing grantee for emergency access '{}'", emer.uuid);
            continue;
        };

        // Get grantee user to send Reminder email
        let Some(grantee_user) = User::find_by_uuid(grantee_uuid, &conn).await else {
            error!("Grantee user '{grantee_uuid}' not found for emergency access '{}'", emer.uuid);
            continue;
        };

        // Only update the last notification date
        // Updating the whole record could cause issues when the emergency_request_timeout_job is also active
        if let Err(e) = emer.update_last_notification_date_and_save(&now, &conn).await {
            error!("Unable to update emergency access reminder date for '{}': {e}", emer.uuid);
            continue;
        }

        if CONFIG.mail_enabled()
            && let Err(e) = mail::send_emergency_access_recovery_reminder(
                &grantor_user.email,
                &grantee_user.name,
                emer.get_type_as_str(),
                "1", // This notification is only triggered one day before the activation
            )
            .await
        {
            error!("Failed to send emergency access reminder email for '{}': {e}", emer.uuid);
        }
    }
}

// Keykeeper: the KDF settings an account can have (DESIGN.md, "KDF settings
// an account can have").
#[cfg(test)]
mod keykeeper_tests {
    use super::*;
    use crate::{
        auth::ClientIp,
        db::models::{Device, DeviceId, MembershipStatus, keykeeper_recovery::AccountRecovery},
    };

    /// An account with this master password hash. The server's own rounds on
    /// the hash (not the KDF) are fewer than its default, to keep the test quick.
    async fn account(email: &str, hash: &str, conn: &DbConn) -> User {
        // PBKDF2, as an account made before new accounts moved to Argon2id: this test is of its bounds.
        let mut user = User::new(email, None).with_pbkdf2();
        user.password_iterations = 1_000;
        user.set_password(hash, Some("2.key".to_owned()), false, None, conn).await.unwrap();
        user.create(conn).await.unwrap();
        user
    }

    async fn headers(user_id: &UserId, conn: &DbConn) -> Headers {
        Headers {
            host: "https://127.0.0.1".to_owned(),
            device: Device::new(DeviceId::from(format!("device-{user_id}")), user_id.clone(), "test".to_owned(), 9),
            user: User::find_by_uuid(user_id, conn).await.unwrap(),
            ip: ClientIp {
                ip: "127.0.0.1".parse().unwrap(),
            },
        }
    }

    fn new_password(email: &str, iterations: i32) -> Json<EmergencyAccessPasswordData> {
        let kdf = json!({"kdfType": 0, "iterations": iterations});
        Json(
            serde_json::from_value(json!({
                "authenticationData": {"salt": email, "kdf": kdf, "masterPasswordAuthenticationHash": "new"},
                "unlockData": {"salt": email, "kdf": kdf, "masterKeyWrappedUserKey": "2.new-key"}
            }))
            .unwrap(),
        )
    }

    /// A takeover sets the grantor's new master password with their KDF
    /// settings: with 599,999 iterations it's refused with the shared check's
    /// message and their password stays; with their 600,000 it's set.
    #[rocket::async_test]
    async fn a_takeover_password_needs_600000_iterations() {
        let pool = DbPool::for_test_pool();
        let conn = pool.get().await.unwrap();
        let grantor = account("grantor@example.test", "hash", &conn).await;
        let grantee = account("grantee@example.test", "grantee-hash", &conn).await;
        let mut access = EmergencyAccess::new(
            grantor.uuid.clone(),
            grantee.email.clone(),
            EmergencyAccessStatus::RecoveryApproved as i32,
            EmergencyAccessType::Takeover as i32,
            1,
        );
        access.grantee_uuid = Some(grantee.uuid.clone());
        access.save(&conn).await.unwrap();

        let refused = password_emergency_access(
            access.uuid.clone(),
            new_password(&grantor.email, 599_999),
            headers(&grantee.uuid, &conn).await,
            SignInMethod::master_password(),
            conn,
        )
        .await;
        assert_eq!(refused.unwrap_err().message(), "PBKDF2 needs at least 600,000 iterations.");
        let conn = pool.get().await.unwrap();
        assert!(User::find_by_uuid(&grantor.uuid, &conn).await.unwrap().check_valid_password("hash"));

        password_emergency_access(
            access.uuid.clone(),
            new_password(&grantor.email, 600_000),
            headers(&grantee.uuid, &conn).await,
            SignInMethod::master_password(),
            conn,
        )
        .await
        .unwrap();
        let conn = pool.get().await.unwrap();
        assert!(User::find_by_uuid(&grantor.uuid, &conn).await.unwrap().check_valid_password("new"));
    }

    /// Keykeeper: docs/vectors/legacy-contacts-v1.json, whose server checks
    /// are what the server takes as Cleo's key (DESIGN.md, "Legacy
    /// contacts", "On the hybrid wrap").
    fn legacy_contact_vectors() -> Value {
        serde_json::from_str(include_str!("../../keykeeper_hybrid/vectors/legacy-contacts-v1.json")).unwrap()
    }

    /// The sentence the server refuses a vectors' server check with, or none when it takes it.
    fn refusal_of(check: &Value) -> Option<&'static str> {
        use crate::keykeeper_hybrid::{NOT_A_WRAP, OTHER_PURPOSE, OTHER_RECIPIENT, RSA_WRAP};
        match check["refusal"].as_str() {
            None => None,
            Some("rsa") => Some(RSA_WRAP),
            Some("form") => Some(NOT_A_WRAP),
            Some("purpose") => Some(OTHER_PURPOSE),
            Some("recipient") => Some(OTHER_RECIPIENT),
            Some(other) => panic!("a refusal the server doesn't know: {other}"),
        }
    }

    /// Ben, and Cleo with the vectors' hybrid key, his legacy contact in
    /// `status`, with `key` stored when it's made (a saved contact keeps its
    /// stored key, keykeeper_stale_saves).
    async fn ben_and_cleo(
        who: &str,
        status: EmergencyAccessStatus,
        key: Option<&str>,
        conn: &DbConn,
    ) -> (User, EmergencyAccess) {
        let v = legacy_contact_vectors();
        let ben = account(&format!("ben-{who}@example.test"), "hash", conn).await;
        let mut cleo = account(&format!("cleo-{who}@example.test"), "cleo-hash", conn).await;
        let read = Credentials::of(&cleo);
        cleo.keykeeper_kem_public_key = Some(v["contact"]["publicKey"].as_str().unwrap().to_owned());
        cleo.save_from(&read, conn).await.unwrap();
        let view = EmergencyAccessType::View as i32;
        let mut access = EmergencyAccess::new(ben.uuid.clone(), cleo.email.clone(), status as i32, view, 7);
        access.grantee_uuid = Some(cleo.uuid.clone());
        access.key_encrypted = key.map(str::to_owned);
        access.save(conn).await.unwrap();
        (ben, access)
    }

    /// Keykeeper: a contact is confirmed only with a quantum-safe wrap to
    /// their current key, never RSA: each of the vectors' server checks for
    /// Cleo, at confirm. A refused one leaves her accepted, with no key; a
    /// taken one is stored as it came.
    #[rocket::async_test]
    async fn a_contact_is_confirmed_only_with_a_quantum_safe_wrap_to_their_key() {
        let v = legacy_contact_vectors();
        let pool = DbPool::for_test_pool_of(2);
        let conn = pool.get().await.unwrap();
        let (mut taken, mut refused) = (0, 0);
        for (n, check) in v["serverChecks"].as_array().unwrap().iter().enumerate() {
            let name = check["name"].as_str().unwrap();
            let key = check["wrap"].as_str().unwrap().to_owned();
            let (ben, access) =
                ben_and_cleo(&format!("confirm-{n}"), EmergencyAccessStatus::Accepted, None, &conn).await;

            let data = Json(serde_json::from_value::<ConfirmData>(json!({ "key": key })).unwrap());
            let answer = confirm_emergency_access(
                access.uuid.clone(),
                data,
                headers(&ben.uuid, &conn).await,
                SignInMethod::master_password(),
                pool.get().await.unwrap(),
            )
            .await;
            let stored = EmergencyAccess::find_by_uuid_and_grantor_uuid(&access.uuid, &ben.uuid, &conn).await.unwrap();
            match refusal_of(check) {
                None => {
                    assert!(answer.is_ok(), "{name}");
                    assert_eq!(
                        (stored.status, stored.key_encrypted),
                        (EmergencyAccessStatus::Confirmed as i32, Some(key))
                    );
                    taken += 1;
                }
                Some(sentence) => {
                    assert_eq!(answer.err().map(|e| e.message().to_owned()).as_deref(), Some(sentence), "{name}");
                    assert_eq!(
                        (stored.status, stored.key_encrypted),
                        (EmergencyAccessStatus::Accepted as i32, None),
                        "{name}"
                    );
                    refused += 1;
                }
            }
        }
        assert_eq!((taken, refused), (2, 16));
    }

    /// Keykeeper: a key change checks each contact's new key on the row it
    /// saves, read with the rest of the change, so a contact confirmed while
    /// the change was being checked is checked too: each of the vectors'
    /// server checks, for a confirmed Cleo, as the change would store it. A
    /// refused one stores nothing, and an id that isn't one of hers is
    /// refused.
    #[rocket::async_test]
    async fn a_key_change_checks_each_contacts_key_on_the_row_it_saves() {
        let v = legacy_contact_vectors();
        let pool = DbPool::for_test_pool_of(2);
        let conn = pool.get().await.unwrap();
        let before = v["wraps"][0]["wrap"].as_str().unwrap();
        let (mut taken, mut refused) = (0, 0);
        for (n, check) in v["serverChecks"].as_array().unwrap().iter().enumerate() {
            let name = check["name"].as_str().unwrap();
            let key = check["wrap"].as_str().unwrap().to_owned();
            let (_, access) =
                ben_and_cleo(&format!("key-change-{n}"), EmergencyAccessStatus::Confirmed, Some(before), &conn).await;
            let id = access.uuid.clone();
            let mut saved = vec![access];
            let answer = new_contact_keys(&mut saved, vec![(id, key.clone())], &conn).await;
            match refusal_of(check) {
                None => {
                    assert!(answer.is_ok(), "{name}");
                    assert_eq!(saved[0].key_encrypted.as_deref(), Some(key.as_str()), "{name}");
                    taken += 1;
                }
                Some(sentence) => {
                    assert_eq!(answer.err().map(|e| e.message().to_owned()).as_deref(), Some(sentence), "{name}");
                    assert_eq!(saved[0].key_encrypted.as_deref(), Some(before), "{name}");
                    refused += 1;
                }
            }
        }
        assert_eq!((taken, refused), (2, 16));
        let (_, access) =
            ben_and_cleo("key-change-not-hers", EmergencyAccessStatus::Confirmed, Some(before), &conn).await;
        let mut saved = vec![access];
        let other = EmergencyAccessId::from(crate::util::get_uuid());
        let answer = new_contact_keys(&mut saved, vec![(other, before.to_owned())], &conn).await;
        assert_eq!(
            answer.err().map(|e| e.message().to_owned()).as_deref(),
            Some("Emergency access doesn't exist or is not owned by the user")
        );
    }

    /// Keykeeper: an update that carries a key takes the same keys as
    /// confirm, and a refused one changes nothing, its type and wait
    /// included. One without a key keeps the key there.
    #[rocket::async_test]
    async fn an_update_takes_only_a_quantum_safe_wrap_to_the_contacts_key() {
        let v = legacy_contact_vectors();
        let pool = DbPool::for_test_pool_of(2);
        let conn = pool.get().await.unwrap();
        let confirmed = v["wraps"][0]["wrap"].as_str().unwrap().to_owned();
        let (ben, access) = ben_and_cleo("update", EmergencyAccessStatus::Confirmed, Some(&confirmed), &conn).await;
        let update = async |data: Value| {
            post_emergency_access(
                access.uuid.clone(),
                Json(serde_json::from_value::<EmergencyAccessUpdateData>(data).unwrap()),
                headers(&ben.uuid, &conn).await,
                SignInMethod::master_password(),
                pool.get().await.unwrap(),
            )
            .await
        };
        let now = async || {
            let c = EmergencyAccess::find_by_uuid_and_grantor_uuid(&access.uuid, &ben.uuid, &conn).await.unwrap();
            (c.atype, c.wait_time_days, c.key_encrypted)
        };
        let view = EmergencyAccessType::View as i32;
        assert_eq!(now().await, (view, 7, Some(confirmed.clone())));

        for check in v["serverChecks"].as_array().unwrap() {
            let Some(sentence) = refusal_of(check) else {
                continue;
            };
            let name = check["name"].as_str().unwrap();
            let answer = update(json!({"type": 1, "waitTimeDays": 3, "keyEncrypted": check["wrap"]})).await;
            assert_eq!(answer.err().map(|e| e.message().to_owned()).as_deref(), Some(sentence), "{name}");
            assert_eq!(now().await, (view, 7, Some(confirmed.clone())), "{name}");
        }

        let after_key_change = v["wraps"][1]["wrap"].as_str().unwrap().to_owned();
        update(json!({"type": 0, "waitTimeDays": 7, "keyEncrypted": after_key_change})).await.unwrap();
        assert_eq!(now().await, (view, 7, Some(after_key_change.clone())));
        update(json!({"type": 0, "waitTimeDays": 5})).await.unwrap();
        assert_eq!(now().await, (view, 5, Some(after_key_change)));
    }

    /// Keykeeper: an update with a key for a contact who hasn't accepted, and
    /// so names nobody yet, is refused: there's no key to wrap it to.
    #[rocket::async_test]
    async fn no_key_for_a_contact_who_hasnt_accepted() {
        let v = legacy_contact_vectors();
        let pool = DbPool::for_test_pool_of(2);
        let conn = pool.get().await.unwrap();
        let ben = account("ben-invited@example.test", "hash", &conn).await;
        let invited = EmergencyAccessStatus::Invited as i32;
        let mut access = EmergencyAccess::new(ben.uuid.clone(), "nobody-yet@example.test".to_owned(), invited, 0, 7);
        access.save(&conn).await.unwrap();
        let data = json!({"type": 0, "waitTimeDays": 7, "keyEncrypted": v["wraps"][0]["wrap"]});
        let answer = post_emergency_access(
            access.uuid.clone(),
            Json(serde_json::from_value::<EmergencyAccessUpdateData>(data).unwrap()),
            headers(&ben.uuid, &conn).await,
            SignInMethod::master_password(),
            pool.get().await.unwrap(),
        )
        .await;
        assert_eq!(
            answer.err().map(|e| e.message().to_owned()).as_deref(),
            Some(crate::keykeeper_hybrid::OTHER_RECIPIENT)
        );
        let stored = EmergencyAccess::find_by_uuid_and_grantor_uuid(&access.uuid, &ben.uuid, &conn).await.unwrap();
        assert_eq!(stored.key_encrypted, None);
    }

    /// A legacy contact of `grantor` in `status`, of `atype`, who has an account.
    async fn contact(
        grantor: &User,
        grantee: &User,
        status: EmergencyAccessStatus,
        atype: EmergencyAccessType,
        conn: &DbConn,
    ) -> EmergencyAccess {
        let status = status as i32;
        let mut access = EmergencyAccess::new(grantor.uuid.clone(), grantee.email.clone(), status, atype as i32, 7);
        access.grantee_uuid = Some(grantee.uuid.clone());
        access.key_encrypted = Some("2.wrapped-grantor-key".to_owned());
        if status > EmergencyAccessStatus::Confirmed as i32 {
            access.recovery_initiated_at = Some(Utc::now().naive_utc());
            access.last_notification_at = access.recovery_initiated_at;
        }
        access.save(conn).await.unwrap();
        access
    }

    /// `user` in `org` as `atype`, confirmed or only invited.
    async fn member_of(
        user: &User,
        org: &crate::db::models::Organization,
        atype: MembershipType,
        status: MembershipStatus,
        conn: &DbConn,
    ) {
        let mut member = Membership::new(user.uuid.clone(), org.uuid.clone(), None);
        member.atype = atype as i32;
        member.status = status as i32;
        member.save(conn).await.unwrap();
    }

    async fn organization(name: &str, conn: &DbConn) -> crate::db::models::Organization {
        let org = crate::db::models::Organization::new(name.to_owned(), "billing@example.test", None, None);
        org.save(conn).await.unwrap();
        org
    }

    /// A takeover puts every one of the grantor's legacy contacts back to
    /// confirmed, the one that took over included: the approval is used up,
    /// so taking over again needs another request and its wait, even after
    /// the grantor sets a new password. Another contact's open request goes
    /// back too; contacts not asking stay as they were.
    #[rocket::async_test]
    async fn a_takeover_puts_every_legacy_contact_back_to_confirmed() {
        let pool = DbPool::for_test_pool_of(2);
        let conn = pool.get().await.unwrap();
        let grantor = account("family-owner@example.test", "hash", &conn).await;
        let executor = account("executor@example.test", "executor-hash", &conn).await;
        let sister = account("sister@example.test", "sister-hash", &conn).await;
        let friend = account("friend@example.test", "friend-hash", &conn).await;
        let approved =
            contact(&grantor, &executor, EmergencyAccessStatus::RecoveryApproved, EmergencyAccessType::Takeover, &conn)
                .await;
        let asking =
            contact(&grantor, &sister, EmergencyAccessStatus::RecoveryInitiated, EmergencyAccessType::View, &conn)
                .await;
        let quiet =
            contact(&grantor, &friend, EmergencyAccessStatus::Confirmed, EmergencyAccessType::View, &conn).await;

        // With a master password their organization gave the grantor: the
        // executor's own replaces it, so nobody is asked to choose another
        // (DESIGN.md, "Someone recovered chooses their own").
        let mut row = AccountRecovery::new(&grantor.uuid);
        (row.must_change_password, row.password_given) = (true, true);
        row.save(&conn).await.unwrap();

        password_emergency_access(
            approved.uuid.clone(),
            new_password(&grantor.email, 600_000),
            headers(&executor.uuid, &conn).await,
            SignInMethod::master_password(),
            pool.get().await.unwrap(),
        )
        .await
        .unwrap();

        let row = AccountRecovery::find(&grantor.uuid, &conn).await.unwrap().unwrap();
        assert_eq!((row.must_change_password, row.password_given), (false, false));
        for id in [&approved.uuid, &asking.uuid, &quiet.uuid] {
            let now = EmergencyAccess::find_by_uuid_and_grantor_uuid(id, &grantor.uuid, &conn).await.unwrap();
            assert_eq!(now.status, EmergencyAccessStatus::Confirmed as i32, "{id}");
            assert_eq!((now.recovery_initiated_at, now.last_notification_at), (None, None), "{id}");
        }

        // The grantor gets back in and sets a new password; the executor's
        // second takeover, with no new request, is refused.
        let mut recovered = User::find_by_uuid(&grantor.uuid, &conn).await.unwrap();
        let read = Credentials::of(&recovered);
        recovered.set_password("recovered-hash", Some("2.recovered-key".to_owned()), true, None, &conn).await.unwrap();
        recovered.save_from(&read, &conn).await.unwrap();
        let again = password_emergency_access(
            approved.uuid.clone(),
            new_password(&grantor.email, 600_000),
            headers(&executor.uuid, &conn).await,
            SignInMethod::master_password(),
            pool.get().await.unwrap(),
        )
        .await;
        assert_eq!(again.unwrap_err().message(), "Emergency access not valid.");
        assert!(User::find_by_uuid(&grantor.uuid, &conn).await.unwrap().check_valid_password("recovered-hash"));
    }

    /// A takeover gives the legacy contact the grantor's own vault. In a
    /// family with another confirmed owner, the grantor's place goes, so that
    /// owner keeps the family; where the grantor was the last confirmed
    /// owner, it passes, as upstream's. A member's place goes, as upstream's.
    /// Each place that goes is recorded as leaving is, so a family's link the
    /// grantor kept only asks to join again.
    #[rocket::async_test]
    async fn a_takeover_leaves_a_family_that_has_another_owner() {
        let pool = DbPool::for_test_pool_of(2);
        let conn = pool.get().await.unwrap();
        let grantor = account("one-parent@example.test", "hash", &conn).await;
        let spouse = account("spouse@example.test", "spouse-hash", &conn).await;
        let executor = account("brother@example.test", "brother-hash", &conn).await;

        let shared = organization("Rivera family", &conn).await;
        member_of(&grantor, &shared, MembershipType::Owner, MembershipStatus::Confirmed, &conn).await;
        member_of(&spouse, &shared, MembershipType::Owner, MembershipStatus::Confirmed, &conn).await;
        let alone = organization("Grantor's own family", &conn).await;
        member_of(&grantor, &alone, MembershipType::Owner, MembershipStatus::Confirmed, &conn).await;
        // An owner only invited isn't one who keeps the family.
        let invited_owner = organization("Okafor family", &conn).await;
        member_of(&grantor, &invited_owner, MembershipType::Owner, MembershipStatus::Confirmed, &conn).await;
        member_of(&spouse, &invited_owner, MembershipType::Owner, MembershipStatus::Invited, &conn).await;
        let member = organization("Book club", &conn).await;
        member_of(&grantor, &member, MembershipType::User, MembershipStatus::Confirmed, &conn).await;
        member_of(&spouse, &member, MembershipType::Owner, MembershipStatus::Confirmed, &conn).await;

        let access =
            contact(&grantor, &executor, EmergencyAccessStatus::RecoveryApproved, EmergencyAccessType::Takeover, &conn)
                .await;
        password_emergency_access(
            access.uuid.clone(),
            new_password(&grantor.email, 600_000),
            headers(&executor.uuid, &conn).await,
            SignInMethod::master_password(),
            pool.get().await.unwrap(),
        )
        .await
        .unwrap();

        for (org, kept) in [(&shared, false), (&alone, true), (&invited_owner, true), (&member, false)] {
            let place = Membership::find_by_user_and_org(&grantor.uuid, &org.uuid, &conn).await;
            assert_eq!(place.is_some(), kept, "{}", org.name);
            assert_eq!(
                crate::db::models::RemovedMember::exists(&org.uuid, &grantor.uuid, &conn).await,
                !kept,
                "{}",
                org.name
            );
        }
        // The spouse still owns the family.
        assert!(Membership::find_confirmed_by_user_and_org(&spouse.uuid, &shared.uuid, &conn).await.is_some());
    }

    /// A takeover also replaces the grantor's API key, so nothing signs in
    /// with the old one, and ends every device's request to sign in.
    #[rocket::async_test]
    async fn a_takeover_replaces_the_api_key_and_ends_sign_in_requests() {
        let pool = DbPool::for_test_pool_of(2);
        let conn = pool.get().await.unwrap();
        let mut grantor = account("api-key-owner@example.test", "hash", &conn).await;
        let read = Credentials::of(&grantor);
        grantor.api_key = Some("the-old-api-key".to_owned());
        grantor.save_from(&read, &conn).await.unwrap();
        let executor = account("api-key-executor@example.test", "executor-hash", &conn).await;
        let request = AuthRequest::new(
            grantor.uuid.clone(),
            "device-asking".to_owned().into(),
            9,
            "127.0.0.1".to_owned(),
            "access-code".to_owned(),
            "public-key".to_owned(),
        );
        request.save(&conn).await.unwrap();
        let access =
            contact(&grantor, &executor, EmergencyAccessStatus::RecoveryApproved, EmergencyAccessType::Takeover, &conn)
                .await;

        password_emergency_access(
            access.uuid.clone(),
            new_password(&grantor.email, 600_000),
            headers(&executor.uuid, &conn).await,
            SignInMethod::master_password(),
            pool.get().await.unwrap(),
        )
        .await
        .unwrap();

        let after = User::find_by_uuid(&grantor.uuid, &conn).await.unwrap();
        assert!(after.api_key.is_some_and(|key| key != "the-old-api-key"));
        assert!(AuthRequest::find_by_uuid(&request.uuid, &conn).await.is_none());
    }

    /// In an MSP's client, an owner's place the MSP's staff have there isn't
    /// another owner: the takeover of the client's only own owner leaves
    /// their place, as the last owner's.
    #[rocket::async_test]
    async fn a_takeover_keeps_an_msp_clients_last_own_owner() {
        let pool = DbPool::for_test_pool_of(2);
        let conn = pool.get().await.unwrap();
        let alice = account("alice-owner@bakery.example.test", "hash", &conn).await;
        let msp_admin = account("admin@northwind.example.test", "msp-hash", &conn).await;
        let spouse = account("spouse@bakery.example.test", "spouse-hash", &conn).await;
        let bakery = organization("Acme Bakery", &conn).await;
        let msp = crate::db::models::Msp::new("Northwind IT".to_owned());
        msp.insert(&conn).await.unwrap();
        member_of(&alice, &bakery, MembershipType::Owner, MembershipStatus::Confirmed, &conn).await;
        let mut synced = Membership::new(msp_admin.uuid.clone(), bakery.uuid.clone(), None);
        synced.atype = MembershipType::Owner as i32;
        synced.status = MembershipStatus::Confirmed as i32;
        synced.save(&conn).await.unwrap();
        crate::db::models::MspMembership::new(synced.uuid.clone(), msp.uuid.clone()).insert(&conn).await.unwrap();

        let access =
            contact(&alice, &spouse, EmergencyAccessStatus::RecoveryApproved, EmergencyAccessType::Takeover, &conn)
                .await;
        password_emergency_access(
            access.uuid.clone(),
            new_password(&alice.email, 600_000),
            headers(&spouse.uuid, &conn).await,
            SignInMethod::master_password(),
            pool.get().await.unwrap(),
        )
        .await
        .unwrap();

        assert!(Membership::find_confirmed_by_user_and_org(&alice.uuid, &bakery.uuid, &conn).await.is_some());
    }

    /// An MSP's staff name legacy contacts for View only: naming one for
    /// Takeover, or changing one to it, is refused, and a Takeover contact
    /// named before they became staff can't take over. View is as it was.
    #[rocket::async_test]
    async fn msp_staff_name_legacy_contacts_for_view_only() {
        let pool = DbPool::for_test_pool_of(2);
        let conn = pool.get().await.unwrap();
        let technician = account("technician@example.test", "hash", &conn).await;
        let partner = account("partner@example.test", "partner-hash", &conn).await;
        let colleague = account("colleague@example.test", "colleague-hash", &conn).await;
        // Named for Takeover before they were staff, and approved.
        let earlier = contact(
            &technician,
            &colleague,
            EmergencyAccessStatus::RecoveryApproved,
            EmergencyAccessType::Takeover,
            &conn,
        )
        .await;
        let msp = crate::db::models::Msp::new("Northwind IT".to_owned());
        msp.insert(&conn).await.unwrap();
        MspStaff::new(msp.uuid.clone(), technician.uuid.clone(), crate::db::models::MspRole::Technician)
            .insert(&conn)
            .await
            .unwrap();
        const VIEW_ONLY: &str = "MSP staff can name legacy contacts for View only: Takeover would hand over an account that reaches your MSP's clients.";

        let invite = |atype: EmergencyAccessType| {
            Json(
                serde_json::from_value::<EmergencyAccessInviteData>(json!({
                    "email": partner.email,
                    "type": atype as i32,
                    "waitTimeDays": 7,
                }))
                .unwrap(),
            )
        };
        let refused = send_invite(
            invite(EmergencyAccessType::Takeover),
            headers(&technician.uuid, &conn).await,
            SignInMethod::master_password(),
            pool.get().await.unwrap(),
        )
        .await;
        assert_eq!(refused.unwrap_err().message(), VIEW_ONLY);
        send_invite(
            invite(EmergencyAccessType::View),
            headers(&technician.uuid, &conn).await,
            SignInMethod::master_password(),
            pool.get().await.unwrap(),
        )
        .await
        .unwrap();
        let named = EmergencyAccess::find_all_by_grantor_uuid(&technician.uuid, &conn)
            .await
            .into_iter()
            .find(|c| c.grantee_uuid.as_ref() == Some(&partner.uuid))
            .unwrap();
        assert_eq!(named.atype, EmergencyAccessType::View as i32);

        let change =
            Json(serde_json::from_value::<EmergencyAccessUpdateData>(json!({"type": 1, "waitTimeDays": 7})).unwrap());
        let refused = post_emergency_access(
            named.uuid.clone(),
            change,
            headers(&technician.uuid, &conn).await,
            SignInMethod::master_password(),
            pool.get().await.unwrap(),
        )
        .await;
        assert_eq!(refused.unwrap_err().message(), VIEW_ONLY);

        let refused = password_emergency_access(
            earlier.uuid.clone(),
            new_password(&technician.email, 600_000),
            headers(&colleague.uuid, &conn).await,
            SignInMethod::master_password(),
            pool.get().await.unwrap(),
        )
        .await;
        assert_eq!(refused.unwrap_err().message(), VIEW_ONLY);
        assert!(User::find_by_uuid(&technician.uuid, &conn).await.unwrap().check_valid_password("hash"));
    }
}
