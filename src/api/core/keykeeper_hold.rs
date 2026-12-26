// Keykeeper: a signed-in session held back until its person does one thing
// first, whatever app asks. One check, with its reasons: today, a master
// password their organization gave them, which they choose their own in place
// of first (keykeeper_given_password; DESIGN.md, "Someone recovered chooses
// their own").
//
// - Every signed-in request passes `refuses` (auth.rs, `Headers`), which lets
//   through only what the reason's one thing needs (its `let_through`).
//   Anything new is refused by itself, with the reason's words and 423.
// - The live connection, which takes its token outside `Headers`, asks `of`
//   itself.
// - The sync carries the profile and the organizations' policies, and nothing
//   of the vault (`sync`).
//
// A database that can't say is "try again" (503), never a no.

use rocket::{
    Request,
    http::{Method, Status},
    serde::json::Json,
};
use serde_json::{Value, json};

use super::{ciphers::user_decryption, keykeeper_given_password};
use crate::{
    api::{ApiResult, identity::try_again},
    auth::Headers,
    db::{
        DbConn,
        models::{OrgPolicy, UserId, keykeeper_recovery::AccountRecovery},
    },
};

/// Why a session is held back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hold {
    /// Their organization gave them their master password: they choose their
    /// own first.
    PasswordGiven,
}

impl Hold {
    /// What a request may still do, under `/api`.
    fn let_through(self) -> &'static [(Method, &'static str)] {
        match self {
            Self::PasswordGiven => keykeeper_given_password::LET_THROUGH,
        }
    }

    /// What a refused request is told.
    pub fn words(self) -> &'static str {
        match self {
            Self::PasswordGiven => keykeeper_given_password::CHOOSE_FIRST,
        }
    }

    /// Whether the route the request matched is one the reason lets through:
    /// the route Rocket matched, never the address as sent, which can be
    /// written many ways.
    fn lets_through(self, request: &Request<'_>) -> bool {
        request.route().is_some_and(|route| {
            route.uri.base().ends_with("/api")
                && self
                    .let_through()
                    .iter()
                    .any(|(method, path)| route.method == *method && route.uri.unmounted_origin.path() == *path)
        })
    }
}

/// The status of a refused request, which isn't one the apps sign out for
/// (401 and 403).
pub const REFUSED: Status = Status::Locked;

/// Why the person's sessions are held back, if they are.
pub async fn of(user: &UserId, conn: &DbConn) -> ApiResult<Option<Hold>> {
    Ok(AccountRecovery::password_is_given(user, conn).await?.then_some(Hold::PasswordGiven))
}

/// Why to refuse a signed-in request, if it is: its person is held back, and it
/// isn't one of the few the reason's one thing needs.
pub async fn refuses(request: &Request<'_>, user: &UserId, conn: &DbConn) -> ApiResult<Option<Hold>> {
    Ok(of(user, conn).await?.filter(|hold| !hold.lets_through(request)))
}

/// The words a refused request carries to the catcher (`held`).
pub struct HeldWords(pub &'static str);

/// The body of `REFUSED`, in upstream's error shape, so an app shows the
/// words: the reason's, which `Headers` kept for the request.
#[catch(423)]
pub fn held(request: &Request<'_>) -> Json<Value> {
    let words = request.local_cache(|| HeldWords(keykeeper_given_password::CHOOSE_FIRST)).0;
    Json(json!({
        "message": words,
        "validationErrors": { "": [words] },
        "errorModel": { "message": words, "object": "error" },
        "error": "",
        "error_description": "",
        "exceptionMessage": null,
        "exceptionStackTrace": null,
        "innerExceptionMessage": null,
        "object": "error",
    }))
}

/// The sync while the vault is held back: who's signed in and the
/// organizations' policies. None when it isn't, and the sync goes on as
/// always.
pub async fn sync(headers: &Headers, conn: &DbConn) -> ApiResult<Option<Json<Value>>> {
    let user = &headers.user;
    if of(&user.uuid, conn).await.map_err(try_again)?.is_none() {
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
