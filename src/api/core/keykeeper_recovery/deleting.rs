// Keykeeper: deleting an account by its emailed link, which waits 7 days with
// the notices and Cancel every wait has, instead of deleting at once
// (DESIGN.md, "Deleting an account", in the meta repo). Someone with the
// mailbox alone can't delete an account at once any more, and an account set
// to Strict has no such link. From a signed-in app it's immediate, but only
// with the master password typed for it.

use std::net::IpAddr;

use chrono::{DateTime, NaiveDateTime, Utc};
use rocket::serde::json::Json;
use serde_json::Value;

use super::notices;
use crate::{
    CONFIG,
    api::{ApiResult, EmptyResult, JsonResult, WS_USERS, push_logout_to_relay},
    auth::DeleteJwtClaims,
    db::{
        DbConn,
        models::{
            Device, Membership, MembershipType, Organization, User, UserId,
            keykeeper_recovery::{ENDED_ONLY_OWNER, RecoveryRequest, RequestKind, RequestState, Strict},
            keykeeper_recovery_steps::{DeleteLink, Started},
            sso_hash, sso_random,
        },
    },
    mail::{self, RecoveryNotice},
    ratelimit::{self, RecoveryCall},
    util::{format_date, get_uuid},
};

const NO_LINK_UNDER_STRICT: &str = "Your account is set to Strict, so it can't be deleted from an email link. Delete it in PassBundle's Settings, with your master password.";
pub const LINK_ENDED: &str = "This link doesn't work any more. Ask for a new one from the sign-in page.";
const TYPE_IT: &str = "Type your master password to delete your account. A code by email isn't enough.";

/// Deleting from a signed-in session takes the master password typed for it
/// (R6): not a session alone, and not an emailed one-time code. Whether it's
/// the right one, the route checks next.
pub fn deleting(master_password_hash: Option<&str>) -> EmptyResult {
    if master_password_hash.is_none_or(str::is_empty) {
        err!(TYPE_IT)
    }
    Ok(())
}

/// Someone asked for the link that deletes an account: at most 3 a day, and
/// for an account set to Strict an email that says it has none (D54). The
/// account is read the same way whether or not there's one, and the email
/// goes from a task of its own, so neither the answer nor how long it takes
/// says whether the address has an account.
pub async fn send_delete_link(email: &str, conn: &DbConn) -> EmptyResult {
    let user = User::find_by_mail(email, conn).await;
    let nobody = UserId::from(get_uuid());
    let strict = Strict::of(user.as_ref().map_or(&nobody, |u| &u.uuid), conn).await?;
    let Some(user) = user else {
        return Ok(());
    };
    if !ratelimit::delete_link_allowed(&user.uuid, &Utc::now().format("%Y-%m-%d").to_string()) {
        return Ok(());
    }
    tokio::spawn(async move {
        let sent = if strict.on {
            mail::send_recovery_notice(&user.email, &RecoveryNotice::DeleteLinkStrict).await
        } else {
            mail::send_delete_account(&user).await
        };
        if let Err(e) = sent {
            error!("Error sending delete account email: {e:#?}");
        }
    });
    Ok(())
}

/// The organizations the person is the only owner of, by name, which can't
/// lose them: upstream never leaves one without an owner. A membership read
/// that fails is an error, never "none"; the emails and answers that only
/// warn go without it then. The deletion counts again under the
/// organization's lock (`User::delete`).
pub(super) async fn only_owner_of(user: &UserId, conn: &DbConn) -> ApiResult<Vec<String>> {
    let mut names = Vec::new();
    for member in Membership::try_find_confirmed_by_user(user, conn).await? {
        if member.atype == MembershipType::Owner as i32
            && Membership::count_confirmed_by_org_and_type(&member.org_uuid, MembershipType::Owner, conn).await <= 1
        {
            names.push(Organization::find_by_uuid(&member.org_uuid, conn).await.map(|o| o.name).unwrap_or_default());
        }
    }
    names.sort_unstable();
    Ok(names)
}

/// Adds `onlyOwnerOf` to what's said of a delete that waits: the names of the
/// organizations that keep its person's account, when any does. Without it,
/// an answer that says when the wait ends would promise a deletion that isn't
/// coming.
pub(super) async fn put_only_owner_of(body: &mut Value, request: &RecoveryRequest, conn: &DbConn) {
    if request.kind() != Some(RequestKind::Delete) {
        return;
    }
    let names = only_owner_of(&request.user_uuid, conn).await.unwrap_or_default();
    if !names.is_empty() {
        body["onlyOwnerOf"] = json!(names);
    }
}

/// The emailed link `claims` came from was followed, from `ip`: its request
/// starts, and the account is deleted when its 7 days end, unless it's
/// canceled, or its person is an organization's only owner. Following it
/// again while one waits changes nothing. The link stops working when the
/// account's email or security stamp changes, and at a Cancel, so nobody
/// starts the same delete again with it. The answer says when the request
/// ends, so the page can: the one that waits already, when one does; and
/// which organizations keep the account.
pub async fn delete_link_followed(user: &User, claims: DeleteJwtClaims, ip: &IpAddr, conn: &DbConn) -> JsonResult {
    let made_at = DateTime::from_timestamp_millis(claims.keykeeper_made_at);
    let (true, Some(made_at)) = (claims.sub == user.uuid.to_string(), made_at) else {
        err!(LINK_ENDED)
    };
    let link = DeleteLink {
        made_at: made_at.naive_utc(),
        account: claims.keykeeper_account,
    };
    ratelimit::check_limit_recovery_call(RecoveryCall::DeleteLink, &user.uuid.to_string())?;
    let now = Utc::now().naive_utc();
    let token = sso_random();
    let request =
        RecoveryRequest::new(&user.uuid, RequestKind::Delete, RequestState::Email, None, &ip.to_string(), now);
    let request = match request.start_delete(link, sso_hash(&token), now, conn).await? {
        Started::Waiting(request) => {
            let ends = request.ends_at.unwrap_or(now);
            // Only the first email's warning: the request has started.
            let only_owner = only_owner_of(&user.uuid, conn).await.unwrap_or_default();
            let notice = RecoveryNotice::DeleteStarted {
                ip: &request.ip,
                at: &now,
                ends: &ends,
                cancel_token: &token,
                only_owner_of: &only_owner,
            };
            notices::tell(user, &notice, conn).await;
            request
        }
        // One waits already. If it ended since, a Cancel ended the link with
        // it, or the account is gone.
        Started::TooMany => {
            let requests = RecoveryRequest::find_by_user(&user.uuid, conn).await?;
            let waits = |r: &RecoveryRequest| {
                r.kind() == Some(RequestKind::Delete) && r.state().is_some_and(RequestState::is_open)
            };
            let Some(waiting) = requests.into_iter().find(waits) else {
                err!(LINK_ENDED)
            };
            waiting
        }
        Started::Strict => err!(NO_LINK_UNDER_STRICT),
        Started::Gone => err!(LINK_ENDED),
    };
    let mut body = json!({
        "endsAt": request.ends_at.as_ref().map(format_date),
        "object": "keykeeperDeleteRequest",
    });
    put_only_owner_of(&mut body, &request, conn).await;
    Ok(Json(body))
}

/// A delete's 7 days have passed: the account goes, through the same locked
/// state change a Cancel takes, so it's one or the other. An organization's
/// only owner is kept, and told (R6), one who became it only since the delete
/// was taken included. `request` may be one taken before whose deletion didn't
/// finish.
pub async fn finish_delete(request: &RecoveryRequest, now: NaiveDateTime, conn: &DbConn) -> EmptyResult {
    let Some(user) = User::find_by_uuid(&request.user_uuid, conn).await else {
        return Ok(());
    };
    if kept_as_only_owner(request, &user, now, conn).await? {
        return Ok(());
    }
    if request.state() == Some(RequestState::Waiting) && !RecoveryRequest::take_delete(&request.uuid, now, conn).await?
    {
        return Ok(());
    }
    // The devices are deleted together with the user, so check for push devices beforehand
    let has_push_device = CONFIG.push_enabled() && Device::check_user_has_push_device(&user.uuid, conn).await;
    if let Err(e) = user.delete(conn).await {
        // Another owner left at the same moment, which the deletion counts
        // under the organization's lock, before anything of theirs changed:
        // kept and told, as above.
        if kept_as_only_owner(request, &user, now, conn).await? {
            return Ok(());
        }
        return Err(e);
    }
    WS_USERS.send_logout(&user, None, conn).await;
    if has_push_device {
        push_logout_to_relay(&user, None);
    }
    let notice = RecoveryNotice::Finished {
        kind: RequestKind::Delete,
        device: "",
        ip: "",
        at: &now,
        not_me_token: None,
    };
    notices::send(&user.email, &notice).await;
    Ok(())
}

/// An organization's only owner isn't deleted: the request ends, and the
/// person is told why. Whether they're one.
async fn kept_as_only_owner(
    request: &RecoveryRequest,
    user: &User,
    now: NaiveDateTime,
    conn: &DbConn,
) -> ApiResult<bool> {
    let only_owner = only_owner_of(&user.uuid, conn).await?;
    if only_owner.is_empty() {
        return Ok(false);
    }
    if RecoveryRequest::end_delete(&request.uuid, ENDED_ONLY_OWNER, now, conn).await? {
        let notice = RecoveryNotice::NotDeleted {
            only_owner_of: &only_owner,
        };
        notices::tell(user, &notice, conn).await;
    }
    Ok(true)
}
