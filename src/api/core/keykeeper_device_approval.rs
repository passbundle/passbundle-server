// Keykeeper: approving a sign-in from another device, upstream's "log in with
// device" (accounts.rs, the auth-request endpoints). A device the account
// already knows asks to sign in; one of the account's devices that signed in
// with the master password or single sign-on sends it the user key, wrapped
// to the request's own public key, which the server stores and never opens.
// What's ours: the 15 minutes everything stops at, a device's new request
// replacing its last, at most a few waiting per account, the shapes the
// server stores (a quantum-safe key and wrap, never RSA), which sessions may
// approve, and no approval taken that its sign-in couldn't use. See
// DESIGN.md, "Approving a sign-in from another device", and its "Quantum-safe
// requests".

use rocket::{
    Request,
    request::{FromRequest, Outcome},
};
use serde_json::Value;

use crate::{
    api::{
        EmptyResult,
        core::{keykeeper_sso, keykeeper_two_step},
    },
    auth::{AuthMethod, decode_login},
    db::{
        DbConn,
        models::{AuthRequest, Device, DeviceId, User},
    },
    keykeeper_hybrid::{self, Purpose},
};

/// How the session making a call signed in, from its access token
/// (`LoginJwtClaims::keykeeper_signin`), and which of its device's sessions it
/// is (`keykeeper_session`). Use it after `Headers`, which checks the token: a
/// token that doesn't decode here says nothing.
pub struct SignInMethod(Option<AuthMethod>, Option<String>);

impl SignInMethod {
    /// Whether the session may approve a "Sign in with a device" request,
    /// sending the user key: one that signed in with the master password, or
    /// with an organization's single sign-on, which only proves who's signing
    /// in (the vault still opens with the master password, so such a session
    /// holds the same user key). Not a session a device's approval began, so
    /// one mistaken approval doesn't spread; not an API key's; and not one
    /// that doesn't say. The clients ask the person to confirm it's them
    /// before they send the key, as for a password session.
    pub fn may_approve_sign_in(&self) -> bool {
        matches!(self.0, Some(AuthMethod::Password | AuthMethod::Sso))
    }

    /// Whether the person proved who they are to start this session: with
    /// the master password, or with an organization's single sign-on. Not a
    /// session a device's approval began, an API key's, or one that doesn't
    /// say. Only such a session uses emergency access, on either side
    /// (emergency_access.rs), so one mistaken approval can't set up, or
    /// start, a takeover; members an organization requires to use single
    /// sign-on still can.
    pub fn proved_who_they_are(&self) -> bool {
        matches!(self.0, Some(AuthMethod::Password | AuthMethod::Sso))
    }

    /// Whether the session signed in with the master password itself: the
    /// only kind that changes Strict (DESIGN.md, "Strict: no way back").
    pub fn used_master_password(&self) -> bool {
        matches!(self.0, Some(AuthMethod::Password))
    }

    /// Whether the session may answer a new device's sign-in (DESIGN.md,
    /// "New-device check"): one that began with the master password, single
    /// sign-on, or a device's approval. Not an API key's, or one that doesn't
    /// say. No key moves, so a session from an approval may answer too.
    pub fn may_approve_new_device(&self) -> bool {
        matches!(self.0, Some(AuthMethod::Password | AuthMethod::Sso | AuthMethod::AuthRequest))
    }

    /// Which of its device's sessions the call comes from: the hash its
    /// access token names, which `Headers` found live.
    pub fn session(&self) -> Option<&str> {
        self.1.as_deref()
    }

    /// A session that signed in with the master password, for tests that
    /// call a route needing one.
    #[cfg(test)]
    pub fn master_password() -> Self {
        Self(Some(AuthMethod::Password), None)
    }

    /// A session that signed in this way, for the same tests.
    #[cfg(test)]
    pub fn by(method: AuthMethod) -> Self {
        Self(Some(method), None)
    }

    /// A session that signed in this way, as the device's sign-in session
    /// whose refresh token `device` has, for the same tests.
    #[cfg(test)]
    pub fn on(method: AuthMethod, device: &Device) -> Self {
        Self(Some(method), Some(crate::db::models::sso_hash(&device.refresh_token)))
    }
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for SignInMethod {
    type Error = &'static str;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let claims = request
            .headers()
            .get_one("Authorization")
            .and_then(|a| a.strip_prefix("Bearer "))
            .and_then(|token| decode_login(token).ok());
        Outcome::Success(match claims {
            Some(claims) => SignInMethod(claims.keykeeper_signin, claims.keykeeper_session),
            None => SignInMethod(None, None),
        })
    }
}

/// A request's public key as the server keeps it: a quantum-safe one, in a
/// hybrid public key's form (standard base64 of 1,668 bytes, format 1,
/// MLKEM1024-P384; keykeeper_hybrid::public_key). An RSA key, as upstream's
/// apps and earlier builds of ours send, is refused with the rest, with the
/// words to update. The apps check both halves of the key before they wrap
/// anything to it (DESIGN.md, "Quantum-safe requests").
pub fn request_public_key(public_key: &str) -> Result<(), &'static str> {
    keykeeper_hybrid::public_key(public_key).map(|_| ())
}

/// A request's access code: what the requesting device signs in with once
/// the request is approved. Upstream's apps make 25 characters.
pub fn valid_access_code(code: &str) -> bool {
    (8..=128).contains(&code.len()) && code.bytes().all(|b| b.is_ascii_graphic())
}

/// An approval's wrapped key: the user key in the quantum-safe wrap
/// (keykeeper_hybrid::wrap), purpose 4, naming the request's own public key,
/// which the requesting device opens and the server stores as it came. Types
/// 3 to 6 (RSA) are refused with the words to update; anything else with
/// piece 1's words. What the wrap's context names (the request's id and the
/// account's email) only the requesting device can check, when it opens it.
pub fn approval_key(key: &str, request_public_key: &str) -> Result<(), &'static str> {
    keykeeper_hybrid::wrap(key, Purpose::SignInApproval, request_public_key).map_err(|why| match why {
        keykeeper_hybrid::OTHER_RECIPIENT => ANOTHER_REQUESTS_KEY,
        why => why,
    })
}

/// An approval wrapped to another request's key (piece 1's words, "for this
/// person's current key", are about an account's key).
pub const ANOTHER_REQUESTS_KEY: &str =
    "That approval was made for another sign-in request, so nothing was kept. Approve this request again.";

/// A request's answer to the account's own devices, with where the request
/// comes from added for their prompts, in the new-device check's fields and
/// words: `location`, roughly where its address is ("Berlin, Germany", or
/// null for an address the database doesn't have, or a private one), and
/// `locationSource`, who to credit beside it. Both null without the
/// server's own location database (`keykeeper_location::shown`), the only
/// source: no other service is asked. A hint for the person, never a check:
/// nothing is refused because of it. Upstream's fields stay as they are.
pub fn with_location(mut answer: Value, (location, source): (Option<String>, Option<Value>)) -> Value {
    answer["location"] = json!(location);
    answer["locationSource"] = json!(source);
    answer
}

/// Whether a sign-in with an approved request comes from the device that
/// asked, as the type it asked as: the access code alone isn't enough.
pub fn is_requesting_device(request: &AuthRequest, device_identifier: Option<&DeviceId>, device_type: i32) -> bool {
    device_identifier == Some(&request.request_device_identifier) && device_type == request.device_type
}

/// The organizations' rules for a sign-in with a device's approval, once the
/// request, the device, and two-step login checked out (identity.rs,
/// password_login). Such a sign-in proves no password, so any rule that
/// must hold for every sign-in goes here as well as on the password's path:
/// - Requiring single sign-on: someone an organization requires to sign in
///   with its single sign-on does so, linked or not. The password grant
///   checks it for both kinds already (keykeeper_sso::password_requirement);
///   this holds it here too, so it can't come apart from this path.
/// - Two-step login for admins: someone it covers who has no method that
///   counts is refused, with no setup session, since that takes a password
///   (keykeeper_two_step::check_approved_sign_in). The password's path starts
///   one instead (keykeeper_two_step::check_sign_in).
pub async fn approved_sign_in_rules(user: &User, _device: &Device, conn: &DbConn) -> EmptyResult {
    if let Some(identifier) = keykeeper_sso::required_identifier(&user.uuid, conn).await? {
        let message = "Your organization requires you to sign in with single sign-on.";
        err_json!(
            json!({
                "error": "invalid_grant",
                "error_description": message,
                "SsoOrganizationIdentifier": identifier,
                "ErrorModel": { "Message": message, "Object": "error" },
            }),
            "Single sign-on required; a device's approval doesn't stand in for it."
        )
    }
    keykeeper_two_step::check_approved_sign_in(user, conn).await
}

/// What the person approving is told when the account must sign in with an
/// organization's single sign-on (`approval_can_sign_in`): why, and what to
/// do on the device that asked instead, whichever it is (a browser, our apps,
/// or the command-line tool).
pub const SSO_REQUIRED_APPROVAL: &str = "Your organization requires single sign-on, so an approval can't sign that device in. On that device, sign in with single sign-on instead.";

/// Whether an approval could sign the device that asked in, checked when it's
/// approved (accounts.rs, put_auth_request), before any key is taken. Someone
/// an organization requires to sign in with its single sign-on is sent there
/// at the sign-in, approval or not (`approved_sign_in_rules`), so an approval
/// for them would never be used: the person approving would see it approved,
/// the device that asked would be refused, and the user key, wrapped to that
/// device, would be handed to it for a sign-in the server refuses. So it's
/// refused here, with what to do instead, and nothing is kept; the request
/// waits as before, and denying it is open as always. The check at the sign-in stays, for a
/// requirement that starts after the approval. It's the same account on both
/// devices (a request is the account's own), so it says nothing the person
/// approving doesn't know.
///
/// The same goes for two-step login for admins: someone it covers who has no
/// method that counts is refused at the sign-in (check_approved_sign_in), so
/// their approval is refused here too, saying who requires it and to set it
/// up, then approve again (keykeeper_two_step::check_approval). Single
/// sign-on first, as at the sign-in.
pub async fn approval_can_sign_in(user: &User, conn: &DbConn) -> EmptyResult {
    if keykeeper_sso::required_identifier(&user.uuid, conn).await?.is_some() {
        err!(SSO_REQUIRED_APPROVAL)
    }
    keykeeper_two_step::check_approval(user, conn).await
}

/// For the server's request log: a request's answer is read with its access
/// code in the address (`?code=`), so that path is logged without it, with or
/// without a slash at the end.
pub fn redacts(path: &str) -> bool {
    let path = path.trim_end_matches('/');
    path.starts_with("/api/auth-requests/") && path.ends_with("/response")
}

/// A stand-in approval in the form the server takes (a purpose 4 wrap naming
/// the request's public key, base64), for tests whose approvals the server
/// never opens. Not a wrap: the bytes after its header are made up.
#[cfg(test)]
pub mod stand_in {
    use data_encoding::BASE64;
    use ring::digest;

    pub fn approval(request_public_key: &str) -> String {
        let recipient = BASE64.decode(request_public_key.as_bytes()).expect("a public key in base64");
        let mut raw = vec![1u8, 0x00, 0x51, 0x00, 0x02, 0x00, 0x02, 4];
        raw.extend_from_slice(digest::digest(&digest::SHA256, &recipient).as_ref());
        raw.resize(1785, 0x5a);
        format!("pq1.{}", BASE64.encode(&raw))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_requests_answer_is_logged_without_its_access_code() {
        for path in [
            "/api/auth-requests/0b1c/response",
            "/api/auth-requests/0b1c/response/",
            "/api/auth-requests/0b1c/response//",
        ] {
            assert!(redacts(path), "{path}");
        }
        assert!(!redacts("/api/auth-requests/0b1c"));
        assert!(!redacts("/api/accounts/profile"));
    }

    #[test]
    fn a_password_or_sso_session_uses_emergency_access() {
        for method in [AuthMethod::Password, AuthMethod::Sso] {
            assert!(SignInMethod(Some(method), None).proved_who_they_are());
        }
        for method in [AuthMethod::AuthRequest, AuthMethod::UserApiKey, AuthMethod::OrgApiKey] {
            assert!(!SignInMethod(Some(method), None).proved_who_they_are());
        }
        assert!(!SignInMethod(None, None).proved_who_they_are());
    }

    #[test]
    fn a_new_devices_sign_in_is_answered_by_a_signed_in_session_but_not_an_api_keys() {
        for method in [AuthMethod::Password, AuthMethod::Sso, AuthMethod::AuthRequest] {
            assert!(SignInMethod(Some(method), None).may_approve_new_device());
        }
        for method in [AuthMethod::UserApiKey, AuthMethod::OrgApiKey] {
            assert!(!SignInMethod(Some(method), None).may_approve_new_device());
        }
        assert!(!SignInMethod(None, None).may_approve_new_device());
    }

    #[test]
    fn a_password_or_sso_session_approves_a_sign_in() {
        for method in [AuthMethod::Password, AuthMethod::Sso] {
            assert!(SignInMethod(Some(method), None).may_approve_sign_in());
        }
        for method in [AuthMethod::AuthRequest, AuthMethod::UserApiKey, AuthMethod::OrgApiKey] {
            assert!(!SignInMethod(Some(method), None).may_approve_sign_in());
        }
        assert!(!SignInMethod(None, None).may_approve_sign_in());
    }

    #[test]
    fn the_session_an_approval_began_never_approves_whatever_else_it_may_do() {
        // It answers a new device's sign-in (no key moves), but never sends
        // the user key on, and never uses emergency access.
        let from_approval = SignInMethod(Some(AuthMethod::AuthRequest), None);
        assert!(from_approval.may_approve_new_device());
        assert!(!from_approval.may_approve_sign_in());
        assert!(!from_approval.proved_who_they_are());
    }

    #[test]
    fn the_access_tokens_words_for_how_a_session_signed_in() {
        // `keykeeper_signin` as the access token carries it: "sso" is what an
        // organization's single sign-on puts there (identity.rs).
        for (said, approves) in
            [("password", true), ("sso", true), ("authrequest", false), ("userapikey", false), ("orgapikey", false)]
        {
            let method: Option<AuthMethod> = serde_json::from_value(json!(said)).unwrap();
            assert_eq!(SignInMethod(method, None).may_approve_sign_in(), approves, "{said}");
        }
    }

    #[test]
    fn only_the_device_that_asked_signs_in_with_its_approval() {
        let request = AuthRequest::new(
            "user".to_owned().into(),
            "phone".to_owned().into(),
            9,
            "203.0.113.7".to_owned(),
            "code".to_owned(),
            "key".to_owned(),
        );
        let phone: DeviceId = "phone".to_owned().into();
        let other: DeviceId = "other".to_owned().into();
        assert!(is_requesting_device(&request, Some(&phone), 9));
        assert!(!is_requesting_device(&request, Some(&other), 9));
        assert!(!is_requesting_device(&request, Some(&phone), 10));
        assert!(!is_requesting_device(&request, None, 9));
    }

    #[test]
    fn a_requests_answer_says_where_it_comes_from_only_with_a_location_file() {
        use crate::keykeeper_location::{shown_from, tests::TestFile};
        let upstream = json!({
            "id": "6f1c2b0e-0000-4000-8000-000000000001",
            "requestDeviceType": "Chrome",
            "requestIpAddress": "203.0.113.7",
            "object": "auth-request",
        });
        let file = TestFile::new("device-approval");
        let credit = json!({ "name": "IP Geolocation by DB-IP", "url": "https://db-ip.com" });

        let located = with_location(upstream.clone(), shown_from(file.path(), "203.0.113.7"));
        assert_eq!(located["location"], json!("Berlin, Germany"));
        assert_eq!(located["locationSource"], credit);
        // Upstream's fields stay as they were, and upstream's own country
        // field isn't filled: its dialog would show it without the credit.
        for field in ["id", "requestDeviceType", "requestIpAddress", "object"] {
            assert_eq!(located[field], upstream[field], "{field}");
        }
        assert!(located.get("requestCountryName").is_none());

        // An address the database can't place: no location, still the credit.
        let private = with_location(upstream.clone(), shown_from(file.path(), "10.1.2.3"));
        assert_eq!(private["location"], Value::Null);
        assert_eq!(private["locationSource"], credit);

        // No location file: both null, and nothing else changes.
        let missing = file.path().with_file_name("missing.mmdb");
        let without = with_location(upstream.clone(), shown_from(&missing, "203.0.113.7"));
        assert_eq!(without["location"], Value::Null);
        assert_eq!(without["locationSource"], Value::Null);
        let mut rest = without.as_object().unwrap().clone();
        rest.remove("location");
        rest.remove("locationSource");
        assert_eq!(Value::Object(rest), upstream);
    }

    #[test]
    fn the_answer_with_its_access_code_isnt_logged() {
        assert!(redacts("/api/auth-requests/6f1c2b0e-0000-4000-8000-000000000001/response"));
        assert!(!redacts("/api/auth-requests/pending"));
        assert!(!redacts("/api/auth-requests/6f1c2b0e-0000-4000-8000-000000000001"));
    }

    /// Someone who has joined `org` as `atype`, with that status.
    async fn joined(
        name: &str,
        atype: crate::db::models::MembershipType,
        status: crate::db::models::MembershipStatus,
        org: &crate::db::models::OrganizationId,
        conn: &DbConn,
    ) -> User {
        let mut user = User::new(&format!("{name}@contoso.example.test"), None);
        user.create(conn).await.unwrap();
        let mut member = crate::db::models::Membership::new(user.uuid.clone(), org.clone(), None);
        member.atype = atype as i32;
        member.status = status as i32;
        member.save(conn).await.unwrap();
        user
    }

    #[rocket::async_test]
    async fn an_approval_for_someone_who_must_use_single_sign_on_is_refused_with_what_to_do_instead() {
        use crate::db::{
            DbPool,
            models::{MembershipStatus, MembershipType, OrgPolicy, OrgPolicyType, Organization, SsoConfig},
        };
        let conn = DbPool::for_test().await;
        let org = Organization::new("Contoso".to_owned(), "billing@contoso.example.test", None, None);
        org.save(&conn).await.unwrap();
        let member = joined("gus", MembershipType::User, MembershipStatus::Confirmed, &org.uuid, &conn).await;
        let accepted = joined("ana", MembershipType::Admin, MembershipStatus::Accepted, &org.uuid, &conn).await;
        let owner = joined("owner", MembershipType::Owner, MembershipStatus::Confirmed, &org.uuid, &conn).await;
        let invited = joined("lee", MembershipType::User, MembershipStatus::Invited, &org.uuid, &conn).await;
        let everyone = [&member, &accepted, &owner, &invited];

        // Single sign-on set up, not required: every approval is taken.
        let mut sso = SsoConfig::new(org.uuid.clone(), "owner@contoso.example.test");
        sso.enabled = true;
        sso.identifier = "contoso".to_owned();
        sso.tenant_id = "tenant".to_owned();
        sso.client_id = "client".to_owned();
        sso.client_secret = Some("sealed".to_owned());
        sso.save(&conn).await.unwrap();
        for user in everyone {
            assert!(approval_can_sign_in(user, &conn).await.is_ok(), "{}", user.email);
        }

        // Required: members who joined are refused, with what to do instead,
        // as a plain 400. The owner, whom it never binds, and someone only
        // invited, still approve.
        let mut required = OrgPolicy::new(org.uuid.clone(), OrgPolicyType::RequireSso, true, "null".to_owned());
        required.save(&conn).await.unwrap();
        for user in [&member, &accepted] {
            let refused = approval_can_sign_in(user, &conn).await.unwrap_err();
            assert_eq!(refused.message(), SSO_REQUIRED_APPROVAL, "{}", user.email);
            assert_eq!(refused.status_code(), 400);
        }
        for user in [&owner, &invited] {
            assert!(approval_can_sign_in(user, &conn).await.is_ok(), "{}", user.email);
        }

        // Single sign-on turned off, or the requirement off: taken again.
        sso.enabled = false;
        sso.save(&conn).await.unwrap();
        assert!(approval_can_sign_in(&member, &conn).await.is_ok());
        sso.enabled = true;
        sso.save(&conn).await.unwrap();
        assert!(approval_can_sign_in(&member, &conn).await.is_err());
        required.enabled = false;
        required.save(&conn).await.unwrap();
        for user in everyone {
            assert!(approval_can_sign_in(user, &conn).await.is_ok(), "{}", user.email);
        }
    }

    #[rocket::async_test]
    async fn an_approval_for_someone_two_step_login_for_admins_refuses_is_refused_with_what_to_do_instead() {
        use crate::{
            CONFIG,
            db::{
                DbPool,
                models::{
                    Credentials, MembershipStatus, MembershipType, OrgAdminTwoStep, Organization, TwoFactor,
                    TwoFactorType, TwoStepScope,
                },
            },
        };
        let conn = DbPool::for_test().await;
        let org = Organization::new("Contoso".to_owned(), "billing@contoso.example.test", None, None);
        org.save(&conn).await.unwrap();
        // People with a master password (a hash stands in for it).
        let with_password = async |name: &str, atype: MembershipType| {
            let mut user = joined(name, atype, MembershipStatus::Confirmed, &org.uuid, &conn).await;
            let read = Credentials::of(&user);
            user.password_hash = b"hash".to_vec();
            user.save_from(&read, &conn).await.unwrap();
            user
        };
        let admin = with_password("ana", MembershipType::Admin).await;
        let owner = with_password("owner", MembershipType::Owner).await;
        let set_up = with_password("ben", MembershipType::Admin).await;
        TwoFactor::new(set_up.uuid.clone(), TwoFactorType::Authenticator, String::new()).save(&conn).await.unwrap();
        // Email codes don't count.
        let by_email = with_password("cy", MembershipType::Admin).await;
        TwoFactor::new(by_email.uuid.clone(), TwoFactorType::Email, String::new()).save(&conn).await.unwrap();
        let member = with_password("gus", MembershipType::User).await;
        // An admin without a master password yet (an invitation's first
        // single sign-on, which goes on to set one).
        let no_password = joined("dee", MembershipType::Admin, MembershipStatus::Confirmed, &org.uuid, &conn).await;
        let everyone = [&admin, &owner, &set_up, &by_email, &member, &no_password];

        // The approval is refused exactly where the sign-in it's for would be.
        let agrees = async |user: &User| {
            assert_eq!(
                approval_can_sign_in(user, &conn).await.is_ok(),
                keykeeper_two_step::check_approved_sign_in(user, &conn).await.is_ok(),
                "{}",
                user.email
            );
        };

        // Not required: every approval is taken.
        for user in everyone {
            assert!(approval_can_sign_in(user, &conn).await.is_ok(), "{}", user.email);
            agrees(user).await;
        }

        // Required for admins: those it covers without a method that counts
        // are refused, with who requires it and what to do, as a plain 400.
        OrgAdminTwoStep::set(&org.uuid, TwoStepScope::Admins, &conn).await.unwrap();
        let said = format!(
            "Contoso requires two-step login for your role. Until you set it up, an approval can't sign that device in. Set up an authenticator app, a security key or passkey, or Duo in the web vault at {} (Settings, Security, Two-step login), then approve again.",
            CONFIG.domain()
        );
        for user in [&admin, &owner, &by_email] {
            let refused = approval_can_sign_in(user, &conn).await.unwrap_err();
            assert_eq!(refused.message(), said, "{}", user.email);
            assert_eq!(refused.status_code(), 400);
        }
        // Someone it covers with a method that counts, someone it doesn't
        // cover, and an account without a master password, whose sign-in
        // isn't held up: taken.
        for user in [&set_up, &member, &no_password] {
            assert!(approval_can_sign_in(user, &conn).await.is_ok(), "{}", user.email);
        }
        for user in everyone {
            agrees(user).await;
        }

        // Required of everyone: the member too.
        OrgAdminTwoStep::set(&org.uuid, TwoStepScope::Everyone, &conn).await.unwrap();
        assert_eq!(approval_can_sign_in(&member, &conn).await.unwrap_err().message(), said);
        agrees(&member).await;

        // Once the admin sets up a method that counts, theirs is taken.
        TwoFactor::new(admin.uuid.clone(), TwoFactorType::Authenticator, String::new()).save(&conn).await.unwrap();
        assert!(approval_can_sign_in(&admin, &conn).await.is_ok());
        agrees(&admin).await;
    }

    #[test]
    fn the_stand_in_approval_has_the_form_the_server_takes() {
        let key = keykeeper_hybrid::stand_in::public_key("request");
        assert_eq!(approval_key(&stand_in::approval(&key), &key), Ok(()));
        let other = keykeeper_hybrid::stand_in::public_key("other");
        assert_eq!(approval_key(&stand_in::approval(&key), &other), Err(ANOTHER_REQUESTS_KEY));
    }

    #[test]
    fn an_access_code_has_a_sensible_size() {
        assert!(valid_access_code("Zq3vXkP9wT2mLr8sYb4nHc6dJ"));
        assert!(!valid_access_code("short"));
        assert!(!valid_access_code("has a space in it"));
        assert!(!valid_access_code(&"x".repeat(129)));
    }

    /// docs/vectors/device-approval-v2.json and device-signin-v2.json in the
    /// meta repo (copies in keykeeper_hybrid/vectors), which Go's own HPKE
    /// checks: what a request and an approval may hold (DESIGN.md,
    /// "Quantum-safe requests").
    fn vectors(name: &str) -> Value {
        let text = match name {
            "approval" => include_str!("../../keykeeper_hybrid/vectors/device-approval-v2.json"),
            _ => include_str!("../../keykeeper_hybrid/vectors/device-signin-v2.json"),
        };
        serde_json::from_str(text).unwrap()
    }

    #[test]
    fn a_request_holds_only_a_quantum_safe_public_key() {
        let v = vectors("approval");
        for name in ["request", "otherRequest"] {
            assert_eq!(request_public_key(v[name]["publicKey"].as_str().unwrap()), Ok(()), "{name}");
        }
        let signin = vectors("signin");
        assert_eq!(request_public_key(signin["request"]["publicKey"].as_str().unwrap()), Ok(()));
        // The server checks a key's form; the apps also check both of its
        // halves, which the vectors say for each.
        let refused = v["refusedPublicKeys"].as_array().unwrap();
        assert!(refused.iter().any(|r| r["server"] == true) && refused.iter().any(|r| r["server"] == false));
        for r in refused {
            let checked = request_public_key(r["publicKey"].as_str().unwrap());
            if r["server"].as_bool().unwrap() {
                assert_eq!(checked, Err(keykeeper_hybrid::NOT_A_PUBLIC_KEY), "{}", r["why"]);
            } else {
                assert_eq!(checked, Ok(()), "{}", r["why"]);
            }
        }
        // An RSA key, what requests carried before, says to update.
        assert!(refused[0]["why"].as_str().unwrap().contains("RSA"));
        assert!(keykeeper_hybrid::NOT_A_PUBLIC_KEY.contains("Update the app"));
    }

    #[test]
    fn an_approval_holds_only_the_quantum_safe_wrap_to_its_requests_key() {
        let approving = vectors("approval");
        let asking = vectors("signin");
        let request = asking["request"]["publicKey"].as_str().unwrap();
        let other = approving["request"]["publicKey"].as_str().unwrap();
        let approval = asking["approval"]["key"].as_str().unwrap();
        assert_eq!(approval_key(approval, request), Ok(()));
        // Not to another request's key.
        assert_eq!(approval_key(approval, other), Err(ANOTHER_REQUESTS_KEY));
        assert_eq!(
            approval_key(approving["approval"]["key"].as_str().unwrap(), other),
            Ok(()),
            "the other request's own approval"
        );
        // Every refusal the asking device makes before opening, the server
        // makes too; what only opening finds (the context, a changed byte),
        // it can't.
        let mut seen = std::collections::BTreeSet::new();
        for r in asking["refused"].as_array().unwrap() {
            let why = r["why"].as_str().unwrap();
            let key = r["key"].as_str().unwrap();
            let stage = r["refusedAt"].as_str().unwrap();
            seen.insert(stage.to_owned());
            let checked = approval_key(key, request);
            match stage {
                "open" => assert_eq!(checked, Ok(()), "{why}"),
                "purpose" => assert_eq!(checked, Err(keykeeper_hybrid::OTHER_PURPOSE), "{why}"),
                "recipient" => assert_eq!(checked, Err(ANOTHER_REQUESTS_KEY), "{why}"),
                _ if keykeeper_hybrid::is_rsa_wrap(key) => {
                    assert_eq!(checked, Err(keykeeper_hybrid::RSA_WRAP), "{why}");
                }
                _ => assert_eq!(checked, Err(keykeeper_hybrid::NOT_A_WRAP), "{why}"),
            }
        }
        assert!(seen.len() >= 8, "{seen:?}");
        // The type 4 string approvals carried before says to update.
        let old = asking["refused"][0]["key"].as_str().unwrap();
        assert!(old.starts_with("4."));
        assert_eq!(approval_key(old, request), Err(keykeeper_hybrid::RSA_WRAP));
        // And for a request whose key isn't a quantum-safe one, nothing.
        let rsa_request = approving["refusedPublicKeys"][0]["publicKey"].as_str().unwrap();
        assert_eq!(approval_key(approval, rsa_request), Err(ANOTHER_REQUESTS_KEY));
    }
}
