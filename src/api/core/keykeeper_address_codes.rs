// Keykeeper: proving a work address on a computer the install command set up,
// before there's an account. The extension or the desktop app there reads who
// is at the computer (the browser profile's account, Windows' work account, a
// Mac's managed profile), and only an address at one of the command's email
// domains counts. The server emails that address a code and says nothing about
// it until the code comes back: then whether an invitation waits for it (with
// its name), whether an account uses it, and a token to make the account with,
// its address verified. The command's join then joins that new account with
// no "Join?" question, which is the device's to skip, not the server's. See
// DESIGN.md, "Joining without typing or clicking (D60)".
//
// The server keeps nothing for a code: its answer is a challenge, a token it
// signs holding the address, the organization, a nonce, and when it ends, and
// the code is the HMAC of those under a key from the server's secret, cut to 6
// digits.

use std::{
    net::IpAddr,
    num::NonZeroU32,
    sync::{
        LazyLock, OnceLock,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use chrono::{TimeDelta, Utc};
use governor::{Quota, RateLimiter, clock::DefaultClock, state::keyed::DashMapStateStore};
use ring::hmac;
use rocket::{Route, serde::json::Json};

use super::keykeeper_enrollment::{INVALID_TOKEN, Target, target_by_token};
use crate::{
    CONFIG,
    api::JsonResult,
    auth::{ClientIp, encode_jwt, generate_register_verify_claims},
    db::{
        DbConn,
        models::{
            EnrollmentDomains, Membership, MembershipStatus, MembershipType, Msp, MspClient, OrgMemberHealth,
            OrgPolicy, OrgPolicyType, Organization, User, email_in_domains,
        },
    },
    error::Error,
    mail,
};

pub fn routes() -> Vec<Route> {
    routes![start, send_code, verify]
}

/// What the code is the HMAC over, first, and the label its key is derived
/// from the server's secret with (DESIGN.md, "The server's secret").
const LABEL: &[u8] = b"passbundle address code v1";

/// How long a code works.
const CODE_MINUTES: i64 = 10;

static KEY: OnceLock<hmac::Key> = OnceLock::new();

/// The codes' key, from the server's secret, at start.
pub fn init_key(server_secret: &[u8]) {
    let key = crate::keykeeper_server_secret::derive(server_secret, LABEL);
    // A second call (tests) keeps the first key.
    drop(KEY.set(hmac::Key::new(hmac::HMAC_SHA256, key.as_slice())));
}

#[cfg(not(test))]
fn key() -> &'static hmac::Key {
    KEY.wait()
}

/// Unit tests have a key of their own, as they have a signing key of their own.
#[cfg(test)]
fn key() -> &'static hmac::Key {
    KEY.get_or_init(|| hmac::Key::new(hmac::HMAC_SHA256, b"passbundle address code test key"))
}

static ISSUER: LazyLock<String> = LazyLock::new(|| format!("{}|keykeeper_address", CONFIG.domain_origin()));

/// A code's challenge: what the server signed when it sent the code.
#[derive(Debug, Serialize, Deserialize)]
struct Challenge {
    nbf: i64,
    exp: i64,
    iss: String,
    /// The address, lowercased.
    sub: String,
    /// The organization the command joins.
    org: String,
    /// 16 random bytes, base64url, so two codes for one address differ.
    nonce: String,
}

impl Challenge {
    fn new(email: &str, org: &str, now: i64) -> Self {
        Self {
            nbf: now,
            exp: now + TimeDelta::try_minutes(CODE_MINUTES).expect("minutes").num_seconds(),
            iss: ISSUER.to_string(),
            sub: email.to_owned(),
            org: org.to_owned(),
            nonce: crate::crypto::encode_random_bytes::<16>(&data_encoding::BASE64URL_NOPAD),
        }
    }
}

/// The code for a challenge: HMAC-SHA256 over the label, the organization, the
/// address, the nonce, and the end, each followed by a zero byte, as a number
/// (the first 8 bytes, big-endian) modulo 1,000,000, in 6 digits.
fn code_with(key: &hmac::Key, challenge: &Challenge) -> String {
    let mut context = hmac::Context::with_key(key);
    let end = challenge.exp.to_string();
    for part in [LABEL, challenge.org.as_bytes(), challenge.sub.as_bytes(), challenge.nonce.as_bytes(), end.as_bytes()]
    {
        context.update(part);
        context.update(&[0]);
    }
    let tag = context.sign();
    let mut first = [0u8; 8];
    first.copy_from_slice(&tag.as_ref()[..8]);
    format!("{:06}", u64::from_be_bytes(first) % 1_000_000)
}

/// An address as every check takes it: trimmed and lowercased.
fn normalized(email: &str) -> String {
    email.trim().to_lowercase()
}

// Limits, in memory as the login limits are. For one address: 3 codes at
// once, then one every 10 minutes, and 5 tries at a code, then one every 2
// minutes. For one organization: 300 codes at once, then one every 12
// seconds. For one network address (IPv6 as its /64): 200 codes and 200 tries
// at once, then one every 6 seconds each, so a whole office can set up
// together.
type Limiter = RateLimiter<String, DashMapStateStore<String>, DefaultClock>;

fn limiter(burst: u32, every: Duration) -> Limiter {
    RateLimiter::keyed(
        Quota::with_period(every).expect("a non-zero period").allow_burst(NonZeroU32::new(burst).expect("non-zero")),
    )
}

static CODES_PER_ADDRESS: LazyLock<Limiter> = LazyLock::new(|| limiter(3, Duration::from_secs(600)));
static TRIES_PER_ADDRESS: LazyLock<Limiter> = LazyLock::new(|| limiter(5, Duration::from_secs(120)));
static CODES_PER_ORG: LazyLock<Limiter> = LazyLock::new(|| limiter(300, Duration::from_secs(12)));
static CODES_PER_NETWORK: LazyLock<Limiter> = LazyLock::new(|| limiter(200, Duration::from_secs(6)));
static TRIES_PER_NETWORK: LazyLock<Limiter> = LazyLock::new(|| limiter(200, Duration::from_secs(6)));
static CHECKS: AtomicU32 = AtomicU32::new(0);

const TOO_MANY_CODES: &str = "Too many codes for this address. Wait 10 minutes, then try again.";
const TOO_MANY_TRIES: &str = "Too many tries at the code for this address. Wait a few minutes, then try again.";

/// Every 1,024 checks, the limiters forget keys whose limits have filled back
/// up, so requests for many addresses can't grow them without bound.
fn tidy() {
    if CHECKS.fetch_add(1, Ordering::Relaxed) % 1024 == 1023 {
        for limiter in
            [&*CODES_PER_ADDRESS, &*TRIES_PER_ADDRESS, &*CODES_PER_ORG, &*CODES_PER_NETWORK, &*TRIES_PER_NETWORK]
        {
            limiter.retain_recent();
            limiter.shrink_to_fit();
        }
    }
}

fn network(ip: &IpAddr) -> String {
    crate::ratelimit::ip_key(ip).to_string()
}

fn check_code_limits(email: &str, org: &str, ip: &IpAddr) -> Result<(), Error> {
    tidy();
    if CODES_PER_NETWORK.check_key(&network(ip)).is_err()
        || CODES_PER_ORG.check_key(&org.to_owned()).is_err()
        || CODES_PER_ADDRESS.check_key(&email.to_owned()).is_err()
    {
        err_code!(TOO_MANY_CODES, 429)
    }
    Ok(())
}

fn check_try_limits(email: &str, ip: &IpAddr) -> Result<(), Error> {
    tidy();
    if TRIES_PER_NETWORK.check_key(&network(ip)).is_err() || TRIES_PER_ADDRESS.check_key(&email.to_owned()).is_err() {
        err_code!(TOO_MANY_TRIES, 429)
    }
    Ok(())
}

/// The organization a command's token joins, or the command's refusal.
async fn command(token: &str, conn: &DbConn) -> Result<(Target, Organization), Error> {
    let Some(target) = target_by_token(token, conn).await else {
        err_code!(INVALID_TOKEN, rocket::http::Status::NotFound.code)
    };
    let Some(org) = Organization::find_by_uuid(&target.org_uuid, conn).await else {
        err_code!(INVALID_TOKEN, rocket::http::Status::NotFound.code)
    };
    Ok((target, org))
}

/// The domains as a person reads them: "acme.com", "acme.com or acme.org".
fn listed(domains: &[String]) -> String {
    match domains {
        [] => String::new(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} or {last}", rest.join(", ")),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StartData {
    token: String,
}

/// What a computer with the command may offer: the organization's name, its
/// email domains, and whether codes can be sent (a server that sends email,
/// and a command limited to domains). Nothing about anyone.
#[post("/keykeeper/enrollment/address", data = "<data>")]
async fn start(data: Json<StartData>, ip: ClientIp, conn: DbConn) -> JsonResult {
    crate::ratelimit::check_limit_unauthenticated(&ip.ip)?;
    let (_, org) = command(&data.token, &conn).await?;
    let domains = EnrollmentDomains::for_org(&org.uuid, &conn).await;
    Ok(Json(json!({
        "organizationName": org.name,
        "domains": domains,
        "codes": CONFIG.mail_enabled() && !domains.is_empty(),
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CodeData {
    token: String,
    email: String,
}

/// Emails a code to an address at the command's domains, and answers its
/// challenge. The answer is the same whether the address is invited, has an
/// account, or neither: nothing is said about it until the code comes back.
#[post("/keykeeper/enrollment/address/code", data = "<data>")]
async fn send_code(data: Json<CodeData>, ip: ClientIp, conn: DbConn) -> JsonResult {
    let (_, org) = command(&data.token, &conn).await?;
    let email = normalized(&data.email);
    if !CONFIG.mail_enabled() {
        err!("This server can't send email, so it can't check your address. Create your account, then join from there.")
    }
    let domains = EnrollmentDomains::for_org(&org.uuid, &conn).await;
    if domains.is_empty() {
        err!(format!(
            "{}'s install command isn't limited to email domains, so it can't check your address. Create your account, then join from there.",
            org.name
        ))
    }
    if !crate::util::is_valid_email(&email) || !email_in_domains(&email, &domains) {
        err!(format!("{}'s install command is for {} addresses. Use your work email.", org.name, listed(&domains)))
    }
    check_code_limits(&email, &org.uuid, &ip.ip)?;
    let challenge = Challenge::new(&email, &org.uuid, Utc::now().timestamp());
    let code = code_with(key(), &challenge);
    if let Err(e) = mail::send_address_code(&email, &org.name, &code).await {
        error!("Couldn't send an address code for {}: {e:?}", org.name);
        err_code!("PassBundle couldn't send the email. Try again in a minute.", 500)
    }
    Ok(Json(json!({ "challenge": encode_jwt(&challenge) })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VerifyData {
    token: String,
    email: String,
    challenge: String,
    code: String,
}

const WRONG_CODE: &str =
    "That code isn't right, or it ended. Check the newest email from PassBundle, or send a new code.";

/// A challenge and a code, checked: the challenge is the server's, hasn't
/// ended, and names this address and organization, and the code is its code.
/// Every failure is the same answer.
fn check_code(challenge: &str, code: &str, email: &str, org: &str) -> Result<(), Error> {
    let Ok(challenge) = crate::auth::decode_jwt::<Challenge>(challenge, ISSUER.to_string()) else {
        err!(WRONG_CODE)
    };
    let typed: String = code.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
    if challenge.sub != email
        || challenge.org != org
        || !crate::crypto::ct_eq(code_with(key(), &challenge).as_bytes(), typed.as_bytes())
    {
        err!(WRONG_CODE)
    }
    Ok(())
}

/// Whether the command takes an invitation: a regular one, not an admin's,
/// an owner's, a custom role's, or one with access to every item
/// ("Invitations through the command").
async fn command_takes(member: &Membership, conn: &DbConn) -> bool {
    member.atype == MembershipType::User as i32
        && !member.access_all
        && crate::db::models::keykeeper_roles::find(&member.uuid, conn).await.is_none()
}

/// With the right code, what the server knows about the address: whether an
/// account uses it, whether an invitation in this organization waits for it
/// (and its name), and a token to make the account with, its address
/// verified. With it, what joining means, for the page to say before the
/// master password, and the organization's public key, which the device
/// checks against the command's fingerprint.
#[post("/keykeeper/enrollment/address/verify", data = "<data>")]
async fn verify(data: Json<VerifyData>, ip: ClientIp, conn: DbConn) -> JsonResult {
    let (target, org) = command(&data.token, &conn).await?;
    let email = normalized(&data.email);
    check_try_limits(&email, &ip.ip)?;
    check_code(&data.challenge, &data.code, &email, &org.uuid)?;

    let user = User::find_by_mail(&email, &conn).await;
    let account = user.as_ref().is_some_and(|u| !super::keykeeper_invite_names::unclaimed(u));
    let member = match &user {
        Some(user) => Membership::find_by_user_and_org(&user.uuid, &org.uuid, &conn).await,
        None => None,
    };
    let invitation = member.filter(|m| m.status == MembershipStatus::Invited as i32);
    let emailed_invitation = match &invitation {
        Some(member) => !command_takes(member, &conn).await,
        None => false,
    };
    // An invitation anywhere lets an address make its account on a server
    // closed to new accounts, as the invitation's link does.
    let invited_anywhere = match &user {
        Some(user) => !Membership::find_invited_by_user(&user.uuid, &conn).await.is_empty(),
        None => false,
    };
    let closed = !account && !invited_anywhere && !CONFIG.is_signup_allowed(&email);
    // Only people on the organization's list join (its invitations, and
    // everyone its Entra provisioning syncs): anyone else is told to ask IT,
    // gets no sign-up, and the owners and admins see the ask (D61).
    let listed = invitation.is_some();
    if !listed {
        super::keykeeper_join_asks::asked(&org.uuid, &email, &conn).await;
    }
    let name = if account {
        None
    } else {
        invitation
            .as_ref()
            .and(user.as_ref())
            .and_then(super::keykeeper_invite_names::invitation_name)
            .map(str::to_owned)
    };
    let sign_up = (listed && !account && !emailed_invitation && !closed)
        .then(|| encode_jwt(&generate_register_verify_claims(email.clone(), name.clone(), true)));
    let msp_name = match target.msp_uuid {
        Some(msp_id) => Msp::find_by_uuid(&msp_id, &conn).await.map(|m| m.name),
        None => match MspClient::find_by_org(&org.uuid, &conn).await {
            Some(client) => Msp::find_by_uuid(&client.msp_uuid, &conn).await.map(|m| m.name),
            None => None,
        },
    };
    let work_account = OrgPolicy::find_by_org_and_type(&org.uuid, OrgPolicyType::PersonalOwnership, &conn)
        .await
        .is_some_and(|p| p.enabled);
    Ok(Json(json!({
        "organizationId": org.uuid,
        "organizationName": org.name,
        "publicKey": org.public_key,
        "accountRecovery": OrgPolicy::org_is_reset_password_auto_enroll(&org.uuid, &conn).await,
        "memberHealth": OrgMemberHealth::enabled(&org.uuid, &conn).await?,
        "workAccount": work_account,
        "mspName": msp_name,
        "account": account,
        "invited": invitation.is_some(),
        "emailedInvitation": emailed_invitation,
        "name": name,
        "newAccounts": if closed { Some("closed") } else { None },
        "listed": listed,
        "signUp": sign_up,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn challenge(email: &str, org: &str, nonce: &str, exp: i64) -> Challenge {
        Challenge {
            nbf: exp - 600,
            exp,
            iss: "test".into(),
            sub: email.into(),
            org: org.into(),
            nonce: nonce.into(),
        }
    }

    #[test]
    fn a_code_is_six_digits_from_the_challenge_and_the_key() {
        let key = hmac::Key::new(hmac::HMAC_SHA256, b"one key");
        let c = challenge("alice@acme.example", "org-1", "nonce-1", 1_900_000_000);
        let code = code_with(&key, &c);
        assert_eq!(code.len(), 6);
        assert!(code.chars().all(|ch| ch.is_ascii_digit()));
        // The same challenge and key give the same code.
        assert_eq!(code, code_with(&key, &c));
    }

    #[test]
    fn another_address_organization_nonce_end_or_key_gives_another_code() {
        let key = hmac::Key::new(hmac::HMAC_SHA256, b"one key");
        let other_key = hmac::Key::new(hmac::HMAC_SHA256, b"another key");
        let base = challenge("alice@acme.example", "org-1", "nonce-1", 1_900_000_000);
        let code = code_with(&key, &base);
        // With a 1 in a million chance each of matching by accident, five
        // differences that all matched would mean the inputs aren't in it.
        let others = [
            code_with(&key, &challenge("bob@acme.example", "org-1", "nonce-1", 1_900_000_000)),
            code_with(&key, &challenge("alice@acme.example", "org-2", "nonce-1", 1_900_000_000)),
            code_with(&key, &challenge("alice@acme.example", "org-1", "nonce-2", 1_900_000_000)),
            code_with(&key, &challenge("alice@acme.example", "org-1", "nonce-1", 1_900_000_001)),
            code_with(&other_key, &base),
        ];
        assert!(others.iter().any(|o| *o != code), "{code} {others:?}");
        assert!(others.iter().filter(|o| **o == code).count() <= 1, "{code} {others:?}");
    }

    #[test]
    fn a_challenge_and_its_code_check_out_only_for_its_address_and_organization() {
        crate::auth::signing_key_for_tests();
        let c = Challenge::new("alice@acme.example", "org-1", Utc::now().timestamp());
        let code = code_with(key(), &c);
        let token = encode_jwt(&c);
        assert!(check_code(&token, &code, "alice@acme.example", "org-1").is_ok());
        // As people type it: spaces and a dash are fine.
        let spaced = format!("{} {}", &code[..3], &code[3..]);
        assert!(check_code(&token, &spaced, "alice@acme.example", "org-1").is_ok());
        assert!(check_code(&token, &code, "bob@acme.example", "org-1").is_err());
        assert!(check_code(&token, &code, "alice@acme.example", "org-2").is_err());
        let wrong = format!("{:06}", (code.parse::<u32>().unwrap() + 1) % 1_000_000);
        assert!(check_code(&token, &wrong, "alice@acme.example", "org-1").is_err());
        assert!(check_code("not.a.token", &code, "alice@acme.example", "org-1").is_err());
    }

    #[test]
    fn a_challenge_that_ended_is_refused() {
        crate::auth::signing_key_for_tests();
        let mut c = Challenge::new("alice@acme.example", "org-1", Utc::now().timestamp() - 3_600);
        c.exp = Utc::now().timestamp() - 600;
        let code = code_with(key(), &c);
        assert!(check_code(&encode_jwt(&c), &code, "alice@acme.example", "org-1").is_err());
    }

    #[test]
    fn a_challenge_from_another_kind_of_token_is_refused() {
        crate::auth::signing_key_for_tests();
        // A registration token is signed by the same server but isn't a challenge.
        let other = encode_jwt(&generate_register_verify_claims("alice@acme.example".into(), None, true));
        assert!(check_code(&other, "000000", "alice@acme.example", "org-1").is_err());
    }

    #[test]
    fn one_address_gets_three_codes_at_once_and_five_tries() {
        let codes = limiter(3, Duration::from_secs(600));
        let tries = limiter(5, Duration::from_secs(120));
        let alice = "alice@acme.example".to_owned();
        assert!((0..3).all(|_| codes.check_key(&alice).is_ok()));
        assert!(codes.check_key(&alice).is_err());
        // Another address has its own.
        assert!(codes.check_key(&"bob@acme.example".to_owned()).is_ok());
        assert!((0..5).all(|_| tries.check_key(&alice).is_ok()));
        assert!(tries.check_key(&alice).is_err());
    }

    #[test]
    fn domains_read_as_a_person_reads_them() {
        assert_eq!(listed(&["acme.com".into()]), "acme.com");
        assert_eq!(listed(&["acme.com".into(), "acme.org".into()]), "acme.com or acme.org");
        assert_eq!(listed(&["a.com".into(), "b.com".into(), "c.com".into()]), "a.com, b.com or c.com");
    }
}
