//! Keykeeper: someone whose organization recovered their account chooses their
//! own master password (DESIGN.md, "Someone recovered chooses their own").
//!
//! An organization's account recovery sets a master password somebody else
//! typed and knows. From then until the person has set their own, the account
//! is marked (`AccountRecovery::password_was_given`), and this server holds
//! the vault back, whatever app asks:
//!
//! - Every signed-in request passes `refuses` (auth.rs, `Headers`), which lets
//!   through only what choosing a master password needs (`LET_THROUGH`).
//!   Anything new is refused by itself. The live connection, which takes its
//!   token outside `Headers`, asks `AccountRecovery::password_is_given` itself.
//! - The sync carries the profile and the organizations' policies, and nothing
//!   of the vault (`sync`).
//! - A sign-in is let in only from an app that says it asks for a new master
//!   password (`check_sign_in`). Any other is told to use the web vault, which
//!   is served with this server and so always asks.
//! - The new one can't be the one they were given (`check_new`), and changing
//!   it takes the one they were given, as `POST /accounts/password` always has.
//!
//! The mark is cleared in the transaction that saves a master password the
//! person set (`AccountRecovery::password_was_changed`), and set again by
//! another recovery. A database that can't say is "try again" (503), never a
//! no.

use rocket::{
    Request,
    http::{Method, Status},
    serde::json::Json,
};
use serde_json::{Value, json};

use super::{accounts::KDFData, ciphers::user_decryption};
use crate::{
    CONFIG,
    api::{ApiResult, EmptyResult, identity::try_again},
    auth::Headers,
    db::{
        DbConn,
        models::{OrgPolicy, User, UserId, keykeeper_recovery::AccountRecovery},
    },
    mail::{self, RecoveryNotice, TwoStepAfter},
};

/// What a signed-in request may still do, under `/api`: read who's signed in
/// and the organizations' rules for a master password, and set one. Everything
/// else is refused, and so is anything added later, until it's named here.
const LET_THROUGH: &[(Method, &str)] = &[
    (Method::Get, "/accounts/profile"),
    (Method::Get, "/accounts/revision-date"),
    (Method::Get, "/sync"),
    (Method::Post, "/accounts/password"),
];

/// What a refused request is told. Its status (`REFUSED`) isn't one the apps
/// sign out for (401 and 403).
pub const CHOOSE_FIRST: &str = "Your organization gave you a new master password. Choose your own before you go on.";
pub const REFUSED: Status = Status::Locked;

/// Whether the route the request matched is one of `LET_THROUGH`: the route
/// Rocket matched, never the address as sent, which can be written many ways.
fn lets_through(request: &Request<'_>) -> bool {
    request.route().is_some_and(|route| {
        route.uri.base().ends_with("/api")
            && LET_THROUGH
                .iter()
                .any(|(method, path)| route.method == *method && route.uri.unmounted_origin.path() == *path)
    })
}

/// Whether to refuse a signed-in request: its person has a master password
/// they were given, and it isn't one of the few that choosing their own needs.
pub async fn refuses(request: &Request<'_>, user: &UserId, conn: &DbConn) -> ApiResult<bool> {
    Ok(AccountRecovery::password_is_given(user, conn).await? && !lets_through(request))
}

/// The body of `REFUSED`, in upstream's error shape, so an app shows the
/// words.
#[catch(423)]
pub fn choose_first() -> Json<Value> {
    Json(json!({
        "message": CHOOSE_FIRST,
        "validationErrors": { "": [CHOOSE_FIRST] },
        "errorModel": { "message": CHOOSE_FIRST, "object": "error" },
        "error": "",
        "error_description": "",
        "exceptionMessage": null,
        "exceptionStackTrace": null,
        "innerExceptionMessage": null,
        "object": "error",
    }))
}

/// Whether a sign-in may go on, once its password, approval, or single sign-on
/// checked out. An app says it asks for a new master password with
/// `keykeeperChoosesPassword=1` in the token request; the web vault and the
/// extension do. Any other app is told where to choose one, before a second
/// step is asked for: our apps say "wrong code" for any refusal that comes
/// after one.
pub async fn check_sign_in(user: &User, asks: Option<&str>, conn: &DbConn) -> EmptyResult {
    if asks == Some("1") || !AccountRecovery::password_is_given(&user.uuid, conn).await? {
        return Ok(());
    }
    let message = format!(
        "Your organization gave you a new master password, so choose your own first. Open {} in a browser, sign in with the one you were given, and choose your own there. Then sign in here with your own.",
        CONFIG.domain()
    );
    err_json!(
        json!({
            "error": "invalid_grant",
            "error_description": message,
            "KeykeeperChoosePassword": true,
            "ErrorModel": { "Message": message, "Object": "error" },
        }),
        format!("{} has a master password they were given, and this app doesn't ask for a new one.", user.email)
    )
}

/// An API key's sign-in proves no master password and never asks for one, so
/// it waits until the person has chosen theirs.
pub async fn check_api_key(user: &User, conn: &DbConn) -> EmptyResult {
    if !AccountRecovery::password_is_given(&user.uuid, conn).await? {
        return Ok(());
    }
    err!(format!(
        "Your organization gave you a new master password. An API key can't sign in until you've chosen your own: open {} in a browser and sign in with the one you were given.",
        CONFIG.domain()
    ))
}

/// The sync while the vault is held back: who's signed in and the
/// organizations' policies, which the new master password has to meet. None
/// when it isn't, and the sync goes on as always.
pub async fn sync(headers: &Headers, conn: &DbConn) -> ApiResult<Option<Json<Value>>> {
    let user = &headers.user;
    if !AccountRecovery::password_is_given(&user.uuid, conn).await.map_err(try_again)? {
        return Ok(None);
    }
    let policies = |found: Vec<OrgPolicy>| found.iter().map(OrgPolicy::to_json).collect::<Vec<Value>>();
    Ok(Some(Json(json!({
        "profile": user.to_json(conn).await.map_err(try_again)?,
        "folders": [],
        "collections": [],
        "policies": policies(OrgPolicy::find_confirmed_by_user(&user.uuid, conn).await.map_err(try_again)?),
        "policiesNew": policies(OrgPolicy::find_accepted_and_confirmed_by_user(&user.uuid, conn).await.map_err(try_again)?),
        "ciphers": [],
        "domains": null,
        "sends": [],
        "userDecryption": user_decryption(user),
        "object": "sync"
    }))))
}

/// Whether a new master password may replace one the person was given: not the
/// same one again. The server sees only hashes, which are the same for the
/// same password while the email and the KDF settings are, so those stay as
/// they are here (a KDF change is refused until they've chosen, as everything
/// else is). `user` is the account as the request read it, and the save holds
/// it to that.
pub async fn check_new(user: &User, new_hash: &str, kdf: Option<&KDFData>, conn: &DbConn) -> EmptyResult {
    if !AccountRecovery::password_is_given(&user.uuid, conn).await.map_err(try_again)? {
        return Ok(());
    }
    if kdf.is_some_and(|kdf| !kdf.matches_user(user)) {
        err!("Choose your own master password first. Then you can change how it's protected.")
    }
    if user.check_valid_password(new_hash) {
        err!("That's the master password you were given. Choose a different one.")
    }
    Ok(())
}

/// Tells someone their organization recovered their account: who did it, for
/// which organization, and, where a new master password was set, that this
/// person knows it and what to do now. Sent before anything is saved, so a
/// server whose email doesn't work recovers nobody.
pub async fn tell(
    member: &User,
    by: &User,
    org: &str,
    new_password: bool,
    two_step_reset: bool,
    next: mail::TwoStepNext,
    required_by: &[String],
) -> EmptyResult {
    if !new_password {
        if !two_step_reset {
            return Ok(());
        }
        // Keykeeper: who did it, and what to do now (DESIGN.md, "Recover
        // account, and what comes next").
        let notice = RecoveryNotice::TwoStepReset {
            by_name: &by.name,
            by_email: &by.email,
            org,
            next,
        };
        return mail::send_recovery_notice(&member.email, &notice).await;
    }
    // `next` says whether their codes come by email from now on
    // (`CodesByEmail`, only where no rule requires two-step login of them).
    let two_step = match (two_step_reset, next) {
        (false, _) => TwoStepAfter::Kept,
        // Set-up first, within an admin's reset's 24 hours, then their own
        // master password (keykeeper_hold).
        (true, mail::TwoStepNext::SetUpWithin24Hours) => TwoStepAfter::SetUpWithin24Hours,
        (true, mail::TwoStepNext::CodesByEmail) => TwoStepAfter::ByEmail,
        (true, mail::TwoStepNext::PasswordAlone) => TwoStepAfter::Off,
    };
    let notice = RecoveryNotice::PasswordGiven {
        by_name: &by.name,
        by_email: &by.email,
        org,
        two_step,
        required_by,
    };
    mail::send_recovery_notice(&member.email, &notice).await
}

#[cfg(test)]
mod tests;
