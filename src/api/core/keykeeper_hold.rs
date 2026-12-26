// Keykeeper: a signed-in session held back until its person does one thing
// first, whatever app asks. One check, with its reasons, read at once: a two-step
// rule that came to cover them while they had no method that counts, which
// they set up first (keykeeper_two_step; DESIGN.md, "Straight to set-up"); and
// a master password their organization gave them, which they choose their own
// in place of (keykeeper_given_password; DESIGN.md, "Someone recovered chooses
// their own"). With both, set-up comes first, then the password.
//
// - Every signed-in request passes `refuses` (auth.rs, `Headers`), which lets
//   through only what the reason's one thing needs (its `let_through`).
//   Anything new is refused by itself, with the reason's words and 423.
// - The live connection, which takes its token outside `Headers`, asks `of`
//   itself.
// - The sync carries the profile and the organizations' policies, why it's
//   held back (`keykeeperHeld`), and nothing of the vault (`sync`).
//
// A database that can't say is "try again" (503), never a no.

use rocket::{
    Request,
    http::{Method, Status},
    serde::json::Json,
};
use serde_json::{Value, json};

use super::{ciphers::user_decryption, keykeeper_given_password, keykeeper_two_step};
use crate::{
    api::{ApiResult, identity::try_again},
    auth::Headers,
    db::{
        DbConn,
        models::{
            OrgPolicy, OrganizationId, UserId, keykeeper_recovery::AccountRecovery,
            keykeeper_recovery_sign_ins::end_two_step_hold,
        },
    },
};

/// Why a session is held back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Hold {
    /// A two-step rule of these organizations (or MSPs) came to cover them
    /// while they had no method that counts: they set one up first.
    SetUpTwoStep(Vec<String>),
    /// Their organization gave them their master password: they choose their
    /// own first.
    PasswordGiven,
}

/// What a refused request is told when nothing kept the reason's words: true
/// whatever the reason.
pub const NEUTRAL: &str = "Your account has one thing to finish first. Open the web vault to finish it.";

impl Hold {
    /// What a request may still do, under `/api`.
    fn let_through(&self) -> &'static [(Method, &'static str)] {
        match self {
            Self::SetUpTwoStep(_) => keykeeper_two_step::SET_UP_FIRST_LETS_THROUGH,
            Self::PasswordGiven => keykeeper_given_password::LET_THROUGH,
        }
    }

    /// What a refused request is told, naming who requires two-step login.
    pub fn words(&self) -> String {
        match self {
            Self::SetUpTwoStep(names) => keykeeper_two_step::set_up_first(names),
            Self::PasswordGiven => keykeeper_given_password::CHOOSE_FIRST.to_owned(),
        }
    }

    /// The reason's name in the held-back sync (`keykeeperHeld`).
    fn name(&self) -> &'static str {
        match self {
            Self::SetUpTwoStep(_) => "setUpTwoStep",
            Self::PasswordGiven => "passwordGiven",
        }
    }

    /// Whether the route the request matched is one the reason lets through:
    /// the route Rocket matched, never the address as sent, which can be
    /// written many ways.
    fn lets_through(&self, request: &Request<'_>) -> bool {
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

/// Why a session of the person's is held back, if it is: one read of both
/// marks. `sso_org` is the organization whose single sign-on started it, as its
/// token says: one that meets every rule that covers them isn't held back for
/// two-step login, as it isn't at a sign-in or a refresh. A two-step hold whose
/// rule no longer covers them (it was turned off, they left, the organization
/// was deleted) ends here, so it never becomes a dead end. One with a method
/// that counts doesn't: that ends every session it wasn't set up or shown in
/// too (`end_hold_with_method`), and until then this one waits.
pub async fn of(user: &UserId, sso_org: Option<&OrganizationId>, conn: &DbConn) -> ApiResult<Option<Hold>> {
    let (given, two_step) = AccountRecovery::holds(user, conn).await?;
    if two_step {
        match keykeeper_two_step::held_in_session(user, sso_org, conn).await? {
            None => end_two_step_hold(user, conn).await?,
            Some(names) if names.is_empty() => {}
            Some(names) => return Ok(Some(Hold::SetUpTwoStep(names))),
        }
    }
    Ok(given.then_some(Hold::PasswordGiven))
}

/// Why to refuse a signed-in request, if it is: its session is held back, and
/// it isn't one of the few the reason's one thing needs.
pub async fn refuses(
    request: &Request<'_>,
    user: &UserId,
    sso_org: Option<&OrganizationId>,
    conn: &DbConn,
) -> ApiResult<Option<Hold>> {
    Ok(of(user, sso_org, conn).await?.filter(|hold| !hold.lets_through(request)))
}

/// What a refused request carries to the catcher (`held`).
struct Refused(Option<Hold>);

/// Keeps why a request was refused for its answer (`held`), and gives the
/// guard its outcome's words.
pub fn refused(request: &Request<'_>, hold: Hold) -> (Status, &'static str) {
    request.local_cache(|| Refused(Some(hold)));
    (REFUSED, "Held back")
}

/// The body of `REFUSED`, in upstream's error shape, so an app shows the
/// words: the reason's, which `Headers` kept for the request. The reason's
/// name too, as the sync has it, so the web vault goes to what comes first.
#[catch(423)]
pub fn held(request: &Request<'_>) -> Json<Value> {
    let hold = request.local_cache(|| Refused(None)).0.as_ref();
    let words = hold.map_or_else(|| NEUTRAL.to_owned(), Hold::words);
    Json(json!({
        "keykeeperHeld": hold.map(Hold::name),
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

/// The sync while the vault is held back: who's signed in, with their own keys
/// and their organizations', each sealed to them as in any profile, and the
/// organizations' policies. No items, folders, collections, or Sends. None when
/// it isn't held back, and the sync goes on as always.
pub async fn sync(
    headers: &Headers,
    sso_org: Option<&OrganizationId>,
    conn: &DbConn,
) -> ApiResult<Option<Json<Value>>> {
    let user = &headers.user;
    let Some(hold) = of(&user.uuid, sso_org, conn).await.map_err(try_again)? else {
        return Ok(None);
    };
    let required_by = match &hold {
        Hold::SetUpTwoStep(names) => json!(names),
        Hold::PasswordGiven => Value::Null,
    };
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
        "keykeeperHeld": hold.name(),
        "keykeeperTwoStepRequiredBy": required_by,
        "object": "sync"
    }))))
}

#[cfg(test)]
mod tests;
