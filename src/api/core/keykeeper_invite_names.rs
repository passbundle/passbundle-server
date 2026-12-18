// Keykeeper: the name an invitation carries for the person it's for. An admin
// types it with the email in Invite ("Alice Kim, alice@acme.com"), an MSP
// admin with a client's own owner, and Entra sends it with the person. The
// server keeps it on the address's account-to-be (the account row upstream
// makes, with no password, for an invited address), and never on an account
// someone has made: their name is theirs. The invitation's link carries only
// upstream's token; the sign-up page asks the server, with that token, whom
// the invitation is for, and fills in the email (fixed) and the name
// (editable). See DESIGN.md, "Joining without typing or clicking (D60)".

use rocket::{Route, serde::json::Json};

use crate::{
    CONFIG,
    api::{EmptyResult, JsonResult},
    auth::{ClientIp, Headers},
    db::{
        DbConn,
        models::{Membership, MembershipId, MembershipStatus, OrgMemberHealth, OrgPolicy, Organization, User},
    },
    error::Error,
};

pub fn routes() -> Vec<Route> {
    routes![who, mine, join]
}

/// Upstream's limit for an account's name, which sign-up checks too.
pub const NAME_MAX: usize = 50;

/// An invitation's name, trimmed, or None when there isn't one. A name with a
/// control character, or longer than an account's name may be, is refused,
/// before anyone is invited.
pub fn checked(name: Option<&str>) -> Result<Option<String>, Error> {
    let Some(name) = name.map(str::trim).filter(|n| !n.is_empty()) else {
        return Ok(None);
    };
    if name.chars().any(char::is_control) {
        err!("A name can't have a line break or a tab in it. Put each person on a line of their own.")
    }
    if name.chars().count() > NAME_MAX {
        err!(format!("A name is at most {NAME_MAX} characters: {}", name.escape_debug()))
    }
    Ok(Some(name.to_owned()))
}

/// The name an invitation gives an address, from names keyed by email, in any
/// case.
pub fn for_email<'a>(names: &'a std::collections::HashMap<String, String>, email: &str) -> Option<&'a str> {
    names.iter().find(|(e, _)| e.trim().eq_ignore_ascii_case(email.trim())).map(|(_, name)| name.as_str())
}

/// Whether an account row is only an invited address's account-to-be: no one
/// has made the account yet.
pub fn unclaimed(user: &User) -> bool {
    user.password_hash.is_empty()
}

/// Names an invited address's account-to-be. Nothing changes for an account
/// someone has made, or without a name. The save is upstream's, which saves
/// only while nobody has set the account up meanwhile (keykeeper_stale_saves).
pub async fn name_unclaimed(user: &mut User, name: Option<&str>, conn: &DbConn) -> EmptyResult {
    let Some(name) = name else {
        return Ok(());
    };
    if !unclaimed(user) || user.name == name {
        return Ok(());
    }
    user.name = name.to_owned();
    user.save(conn).await
}

/// The name an invitation gives its person: the account-to-be's, while nobody
/// has made the account and an invitation named it (upstream names it with its
/// email otherwise).
pub fn invitation_name(user: &User) -> Option<&str> {
    let name = user.name.trim();
    (unclaimed(user) && !name.is_empty() && !name.eq_ignore_ascii_case(user.email.trim())).then_some(name)
}

const NOT_AN_INVITATION: &str = "This invitation isn't valid anymore. Ask whoever sent it for a new one.";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WhoData {
    organization_user_id: MembershipId,
    token: String,
}

/// Whom an emailed invitation is for, for the sign-up page its link opens:
/// the address, which the page shows fixed, and the name it gave them, which
/// the page fills in. It takes upstream's invitation token, so it answers
/// only someone with the invitation's link, and only while the invitation
/// waits; every other request gets the same refusal.
#[post("/keykeeper/invitations/who", data = "<data>")]
async fn who(data: Json<WhoData>, ip: ClientIp, conn: DbConn) -> JsonResult {
    crate::ratelimit::check_limit_unauthenticated(&ip.ip)?;
    let Ok(claims) = crate::auth::decode_invite(&data.token) else {
        err!(NOT_AN_INVITATION)
    };
    if claims.member_id != data.organization_user_id {
        err!(NOT_AN_INVITATION)
    }
    let Some(member) = Membership::find_by_uuid(&claims.member_id, &conn).await else {
        err!(NOT_AN_INVITATION)
    };
    if member.org_uuid != claims.org_id || member.status != MembershipStatus::Invited as i32 {
        err!(NOT_AN_INVITATION)
    }
    let Some(user) = User::find_by_uuid(&member.user_uuid, &conn).await else {
        err!(NOT_AN_INVITATION)
    };
    if !user.email.eq_ignore_ascii_case(&claims.email) {
        err!(NOT_AN_INVITATION)
    }
    Ok(Json(json!({
        "email": user.email,
        "name": invitation_name(&user),
    })))
}

/// The words for an account whose email isn't verified, which an invitation
/// needs before it can be taken without its emailed link: otherwise anyone
/// who made an account with someone else's address first would be offered
/// their invitation (D61, "No squatting").
const VERIFY_FIRST: &str =
    "Verify your email address first: Settings, then My account, sends the email. Then join from your vault.";

/// The invitations waiting for the signed-in account's email, for the vault's
/// "<organization> invited you" at every unlock (DESIGN.md, "An invitation
/// follows the email (D61)"): someone who ignored their invitation and made
/// their own account with that email still finds it. Each says what joining
/// means and gives the organization's public key, for account recovery
/// enrollment, as upstream's accept does. `verified` says whether the
/// account may take them here.
#[get("/keykeeper/invitations/mine")]
async fn mine(headers: Headers, conn: DbConn) -> JsonResult {
    let mut data = Vec::new();
    for member in Membership::find_invited_by_user(&headers.user.uuid, &conn).await {
        let Some(org) = Organization::find_by_uuid(&member.org_uuid, &conn).await else {
            continue;
        };
        data.push(json!({
            "memberId": member.uuid,
            "organizationId": org.uuid,
            "organizationName": org.name,
            "publicKey": org.public_key,
            "accountRecovery": OrgPolicy::org_is_reset_password_auto_enroll(&org.uuid, &conn).await,
            "memberHealth": OrgMemberHealth::enabled(&org.uuid, &conn).await?,
        }));
    }
    Ok(Json(json!({
        "data": data,
        "verified": verified_enough(&headers.user),
    })))
}

/// Whether an account's email is verified as taking an invitation without its
/// link needs: always on a server that sends no email, where upstream joins
/// accounts at once anyway and nothing can verify one.
fn verified_enough(user: &User) -> bool {
    !CONFIG.mail_enabled() || user.verified_at.is_some()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct JoinData {
    /// The person's user key encrypted to the organization's public key, when
    /// the organization enrolls members in account recovery automatically.
    reset_password_key: Option<String>,
}

/// Takes an invitation waiting for the signed-in account's own email, with
/// the account's one click, from the vault: upstream's acceptance, as the
/// emailed link's, with the same checks. Only for a verified email: the link
/// proves the address, and without it a verified email is what does.
#[post("/keykeeper/invitations/<member_id>/join", data = "<data>")]
async fn join(member_id: MembershipId, data: Json<JoinData>, headers: Headers, conn: DbConn) -> EmptyResult {
    let Some(member) = Membership::find_by_uuid(&member_id, &conn).await else {
        err_code!("Invitation not found", rocket::http::Status::NotFound.code)
    };
    // Someone else's invitation is "not found", whatever it is.
    if member.user_uuid != headers.user.uuid {
        err_code!("Invitation not found", rocket::http::Status::NotFound.code)
    }
    if member.status != MembershipStatus::Invited as i32 {
        err!("You've already joined, or the invitation was taken back.")
    }
    if !verified_enough(&headers.user) {
        err!(VERIFY_FIRST)
    }
    let reset_password_key = match OrgPolicy::org_is_reset_password_auto_enroll(&member.org_uuid, &conn).await {
        true if data.reset_password_key.as_deref().is_none_or(str::is_empty) => {
            err!("Reset password key is required, but not provided.")
        }
        true => data.into_inner().reset_password_key,
        false => None,
    };
    super::keykeeper_plan_limits::refuse_if_ended(&member.org_uuid, &conn).await?;
    super::keykeeper_plan_limits::refuse_if_family_full(&member.org_uuid, 0, &conn).await?;
    super::accept_org_invite(&headers.user, member, reset_password_key, true, &conn).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_account_needs_a_verified_email_to_take_an_invitation_without_its_link() {
        let mut user = User::new("alice@acme.example", None);
        if CONFIG.mail_enabled() {
            assert!(!verified_enough(&user));
        }
        user.verified_at = Some(chrono::Utc::now().naive_utc());
        assert!(verified_enough(&user));
    }

    #[test]
    fn a_name_is_trimmed_and_a_blank_one_is_none() {
        assert_eq!(checked(Some("  Alice Kim ")).unwrap().as_deref(), Some("Alice Kim"));
        assert_eq!(checked(Some("   ")).unwrap(), None);
        assert_eq!(checked(None).unwrap(), None);
    }

    #[test]
    fn a_name_with_a_control_character_or_over_50_characters_is_refused() {
        assert!(checked(Some("Alice\tKim")).is_err());
        assert!(checked(Some("Alice\nKim")).is_err());
        assert!(checked(Some(&"a".repeat(51))).is_err());
        // Counted in characters, not bytes.
        assert!(checked(Some(&"é".repeat(50))).is_ok());
    }

    #[test]
    fn names_are_found_by_email_in_any_case() {
        let names = std::collections::HashMap::from([("Alice@Acme.com".to_owned(), "Alice Kim".to_owned())]);
        assert_eq!(for_email(&names, "alice@acme.com"), Some("Alice Kim"));
        assert_eq!(for_email(&names, "bob@acme.com"), None);
    }

    #[test]
    fn an_invitation_gives_a_name_only_to_an_address_without_an_account() {
        let mut invited = User::new("alice@acme.example", Some("Alice Kim".into()));
        assert_eq!(invitation_name(&invited), Some("Alice Kim"));
        // Upstream names an invited address with its email: no name to give.
        let unnamed = User::new("bob@acme.example", None);
        assert_eq!(invitation_name(&unnamed), None);
        // Someone made the account: their name is theirs.
        invited.password_hash = vec![1, 2, 3];
        assert_eq!(invitation_name(&invited), None);
    }
}
