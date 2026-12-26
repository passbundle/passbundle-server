use std::{env::consts::EXE_SUFFIX, str::FromStr};

use chrono::NaiveDateTime;
use lettre::{
    Address, AsyncSendmailTransport, AsyncSmtpTransport, AsyncTransport, Tokio1Executor,
    message::{Attachment, Body, Mailbox, Message, MultiPart, SinglePart},
    transport::smtp::authentication::{Credentials, Mechanism as SmtpAuthMechanism},
    transport::smtp::client::{Tls, TlsParameters},
    transport::smtp::extension::ClientId,
};
use percent_encoding::{NON_ALPHANUMERIC, percent_encode};

use crate::{
    CONFIG,
    api::EmptyResult,
    auth::{
        encode_jwt, generate_delete_claims, generate_emergency_access_invite_claims, generate_invite_claims,
        generate_verify_email_claims,
    },
    db::models::{
        Device, DeviceType, EmergencyAccessId, MembershipId, OrganizationId, User, UserId,
        keykeeper_recovery::{RequestKind, WaitChange},
        keykeeper_recovery_sign_ins::SignInHow,
    },
    error::Error,
    util::{period_after, upcase_first},
};

fn sendmail_transport() -> AsyncSendmailTransport<Tokio1Executor> {
    if let Some(command) = CONFIG.sendmail_command() {
        AsyncSendmailTransport::new_with_command(command)
    } else {
        AsyncSendmailTransport::new_with_command(format!("sendmail{EXE_SUFFIX}"))
    }
}

fn smtp_transport() -> AsyncSmtpTransport<Tokio1Executor> {
    use std::time::Duration;
    let host = CONFIG.smtp_host().unwrap();

    let smtp_client = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host.as_str())
        .port(CONFIG.smtp_port())
        .timeout(Some(Duration::from_secs(u64::from(CONFIG.smtp_timeout()))));

    // Determine security
    let smtp_client = if CONFIG.smtp_security() == *"off" {
        smtp_client
    } else {
        let mut tls_parameters = TlsParameters::builder(host);
        if CONFIG.smtp_accept_invalid_hostnames() {
            tls_parameters = tls_parameters.dangerous_accept_invalid_hostnames(true);
        }
        if CONFIG.smtp_accept_invalid_certs() {
            tls_parameters = tls_parameters.dangerous_accept_invalid_certs(true);
        }
        let tls_parameters = tls_parameters.build().unwrap();

        if CONFIG.smtp_security() == *"force_tls" {
            smtp_client.tls(Tls::Wrapper(tls_parameters))
        } else {
            smtp_client.tls(Tls::Required(tls_parameters))
        }
    };

    let smtp_client = match (CONFIG.smtp_username(), CONFIG.smtp_password()) {
        (Some(user), Some(pass)) => smtp_client.credentials(Credentials::new(user, pass)),
        _ => smtp_client,
    };

    let smtp_client = match CONFIG.helo_name() {
        Some(helo_name) => smtp_client.hello_name(ClientId::Domain(helo_name)),
        None => smtp_client,
    };

    let smtp_client = match CONFIG.smtp_auth_mechanism() {
        Some(mechanism) => {
            let allowed_mechanisms = [SmtpAuthMechanism::Plain, SmtpAuthMechanism::Login, SmtpAuthMechanism::Xoauth2];
            let mut selected_mechanisms = vec![];
            for wanted_mechanism in mechanism.split(',') {
                for m in &allowed_mechanisms {
                    if m.to_string().to_lowercase()
                        == wanted_mechanism.trim_matches(|c| c == '"' || c == '\'' || c == ' ').to_lowercase()
                    {
                        selected_mechanisms.push(*m);
                    }
                }
            }

            if selected_mechanisms.is_empty() {
                // Only show a warning, and return without setting an actual authentication mechanism
                warn!("No valid SMTP Auth mechanism found for '{mechanism}', using default values");
                smtp_client
            } else {
                smtp_client.authentication(selected_mechanisms)
            }
        }
        _ => smtp_client,
    };

    smtp_client.build()
}

// This will sanitize the string values by stripping all the html tags to prevent XSS and HTML Injections
fn sanitize_data(data: &mut serde_json::Value) {
    use regex::Regex;
    use std::sync::LazyLock;
    static RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"<[^>]+>").unwrap());

    match data {
        serde_json::Value::String(s) => *s = RE.replace_all(s, "").to_string(),
        serde_json::Value::Object(obj) => {
            for d in obj.values_mut() {
                sanitize_data(d);
            }
        }
        serde_json::Value::Array(arr) => {
            for d in arr.iter_mut() {
                sanitize_data(d);
            }
        }
        _ => {}
    }
}

fn get_text(template_name: &'static str, data: serde_json::Value) -> Result<(String, String, String), Error> {
    let mut data = data;
    sanitize_data(&mut data);
    let (subject_html, body_html) = get_template(&format!("{template_name}.html"), &data)?;
    let (_subject_text, body_text) = get_template(template_name, &data)?;
    Ok((subject_html, body_html, body_text))
}

fn get_template(template_name: &str, data: &serde_json::Value) -> Result<(String, String), Error> {
    let text = CONFIG.render_template(template_name, data)?;
    let mut text_split = text.split("<!---------------->");

    let subject = if let Some(s) = text_split.next() {
        s.trim().to_owned()
    } else {
        err!("Template doesn't contain subject")
    };

    let body = if let Some(s) = text_split.next() {
        s.trim().to_owned()
    } else {
        err!("Template doesn't contain body")
    };

    if text_split.next().is_some() {
        err!("Template contains more than one body");
    }

    Ok((subject, body))
}

pub async fn send_delete_account(user: &User) -> EmptyResult {
    let claims = generate_delete_claims(user)?;
    let delete_token = encode_jwt(&claims);
    let (address, user_id) = (user.email.as_str(), &user.uuid);

    let (subject, body_html, body_text) = get_text(
        "email/delete_account",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "user_id": user_id,
            "email": percent_encode(address.as_bytes(), NON_ALPHANUMERIC).to_string(),
            "token": delete_token,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_verify_email(address: &str, user_id: &UserId) -> EmptyResult {
    let claims = generate_verify_email_claims(user_id)?;
    let verify_email_token = encode_jwt(&claims);

    let (subject, body_html, body_text) = get_text(
        "email/verify_email",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "user_id": user_id,
            "email": percent_encode(address.as_bytes(), NON_ALPHANUMERIC).to_string(),
            "token": verify_email_token,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_register_verify_email(email: &str, token: &str) -> EmptyResult {
    let mut query = url::Url::parse("https://query.builder").unwrap();
    query.query_pairs_mut().append_pair("email", email).append_pair("token", token).append_pair("fromEmail", "true");
    let Some(query_string) = query.query() else {
        err!("Failed to build verify URL query parameters")
    };

    let (subject, body_html, body_text) = get_text(
        "email/register_verify_email",
        json!({
            // `url.Url` would place the anchor `#` after the query parameters
            "url": format!("{}/#/finish-signup/?{query_string}", CONFIG.domain()),
            "img_src": CONFIG._smtp_img_src(),
            "email": email,
        }),
    )?;

    send_email(email, &subject, body_html, body_text).await
}

pub async fn send_welcome(address: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/welcome",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_welcome_must_verify(address: &str, user_id: &UserId) -> EmptyResult {
    let claims = generate_verify_email_claims(user_id)?;
    let verify_email_token = encode_jwt(&claims);

    let (subject, body_html, body_text) = get_text(
        "email/welcome_must_verify",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "user_id": user_id,
            "token": verify_email_token,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_2fa_removed_from_org(address: &str, org_name: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/send_2fa_removed_from_org",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "org_name": org_name,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_single_org_removed_from_org(address: &str, org_name: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/send_single_org_removed_from_org",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "org_name": org_name,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

/// Keykeeper: who an invitation comes from. Its email names a person, and
/// nobody else: an organization's directory or provisioning isn't one, and
/// its billing address didn't invite anyone.
pub enum InvitedBy {
    Person(String),
    /// The organization's own API key, with its billing address.
    Organization(String),
    Provisioning,
}

// Keykeeper: expire_hours is the organization's invitation lifetime, which the
// email states. See DESIGN.md, "Joining". With member_health (the
// organization has "Members' own passwords" on), it also says its admins will
// see how many of the person's own passwords are weak, reused, or exposed.
// See DESIGN.md, "Members' own passwords".
pub async fn send_invite(
    user: &User,
    org_id: OrganizationId,
    member_id: MembershipId,
    org_name: &str,
    invited_by: InvitedBy,
    expire_hours: i64,
    member_health: bool,
) -> EmptyResult {
    let (named, invited_by_email) = match invited_by {
        InvitedBy::Person(email) => (Some(email.clone()), Some(email)),
        InvitedBy::Organization(email) => (None, Some(email)),
        InvitedBy::Provisioning => (None, None),
    };
    let claims = generate_invite_claims(
        user.uuid.clone(),
        user.email.clone(),
        org_id.clone(),
        member_id.clone(),
        invited_by_email,
        expire_hours,
    )?;
    let invite_token = encode_jwt(&claims);
    let mut query = url::Url::parse("https://query.builder").unwrap();
    {
        let mut query_params = query.query_pairs_mut();
        query_params
            .append_pair("email", &user.email)
            .append_pair("organizationName", org_name)
            .append_pair("organizationId", &org_id)
            .append_pair("organizationUserId", &member_id)
            .append_pair("token", &invite_token);

        if CONFIG.sso_enabled() && CONFIG.sso_only() {
            query_params.append_pair("orgSsoIdentifier", &org_id);
        }

        // The web vault requires both of these parameters to be present.
        // If either is missing it rejects the invite client-side, before any
        // request reaches the server, showing only "Unable to accept invitation".
        query_params.append_pair("initOrganization", "false");

        let org_user_has_existing_user = if user.private_key.is_some() {
            "true"
        } else {
            "false"
        };
        query_params.append_pair("orgUserHasExistingUser", org_user_has_existing_user);
    }

    let Some(query_string) = query.query() else {
        err!("Failed to build invite URL query parameters")
    };

    // `url.Url` would place the anchor `#` after the query parameters
    let url = format!("{}/#/accept-organization/?{query_string}", CONFIG.domain());
    let (subject, body_html, body_text) =
        invite_text(&url, org_name, named.as_deref(), expire_hours, member_health, user.private_key.is_some())?;

    send_email(&user.email, &subject, body_html, body_text).await
}

/// Keykeeper: an invitation's subject and its HTML and plain text.
fn invite_text(
    url: &str,
    org_name: &str,
    invited_by: Option<&str>,
    expire_hours: i64,
    member_health: bool,
    has_account: bool,
) -> Result<(String, String, String), Error> {
    get_text(
        "email/send_org_invite",
        json!({
            "url": url,
            "img_src": CONFIG._smtp_img_src(),
            "org_name": org_name,
            "invited_by": invited_by,
            "expires_in": lifetime_words(expire_hours),
            "member_health": member_health,
            "has_account": has_account,
        }),
    )
}

/// Keykeeper: an invitation from whoever runs this server, sent from the admin
/// page: to make an account here, in no organization, so it has an email and a
/// link of its own (DESIGN.md, "An invitation from the server's operator"). The
/// link carries only the token: the page it opens asks this server what the
/// invitation is (keykeeper_invitations).
pub async fn send_operator_invite(user: &User) -> EmptyResult {
    let expire_hours = i64::from(CONFIG.invitation_expiration_hours());
    let org_id = if CONFIG.sso_enabled() {
        crate::sso::FAKE_SSO_IDENTIFIER
    } else {
        crate::api::FAKE_ADMIN_UUID
    };
    let claims = generate_invite_claims(
        user.uuid.clone(),
        user.email.clone(),
        org_id.to_owned().into(),
        crate::api::FAKE_ADMIN_UUID.to_owned().into(),
        None,
        expire_hours,
    )?;
    let url = format!("{}/#/accept-invitation?token={}", CONFIG.domain(), encode_jwt(&claims));
    let (subject, body_html, body_text) =
        operator_invite_text(&url, &CONFIG.invitation_org_name(), &CONFIG.domain(), expire_hours)?;

    send_email(&user.email, &subject, body_html, body_text).await
}

/// The operator's invitation's subject and its HTML and plain text: from
/// `server_name`, at the address people reach the server by.
fn operator_invite_text(
    url: &str,
    server_name: &str,
    domain: &str,
    expire_hours: i64,
) -> Result<(String, String, String), Error> {
    let host = url::Url::parse(domain).ok().and_then(|u| u.host_str().map(str::to_owned));
    get_text(
        "email/keykeeper_operator_invite",
        json!({
            "url": url,
            "img_src": CONFIG._smtp_img_src(),
            "server_name": server_name,
            "server_host": host.unwrap_or_else(|| domain.to_owned()),
            "expires_in": lifetime_words(expire_hours),
        }),
    )
}

/// Keykeeper: an invitation's lifetime in words: "2 hours", "1 day", "5 days".
pub fn lifetime_words(hours: i64) -> String {
    if hours % 24 == 0 {
        let days = hours / 24;
        format!(
            "{days} day{}",
            if days == 1 {
                ""
            } else {
                "s"
            }
        )
    } else {
        format!(
            "{hours} hour{}",
            if hours == 1 {
                ""
            } else {
                "s"
            }
        )
    }
}

/// Keykeeper: an invitation to join an MSP's staff, for someone who may not
/// have an account yet.
pub async fn send_msp_invite(address: &str, msp_name: &str, role: &str, invited_by: &str, url: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/keykeeper_msp_invite",
        json!({
            "url": url,
            "img_src": CONFIG._smtp_img_src(),
            "msp_name": msp_name,
            "role": role,
            "invited_by": invited_by,
        }),
    )?;
    send_email(address, &subject, body_html, body_text).await
}

/// Keykeeper: how someone joined an organization, for the email about it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JoinedWith {
    /// They accepted an emailed invitation.
    Invitation,
    /// With an install command: an MSP's (`provider`), or the company's own.
    InstallCommand {
        provider: bool,
    },
    /// With a family's invite link.
    InviteLink,
}

/// Keykeeper: someone joined an organization, by accepting an invitation,
/// with an install command, or with a family's invite link. Where joining is
/// automatic nobody confirms them, so this is how the inviter or the
/// organization's owners hear of it; where an owner or admin approves joiners
/// (`approve`), it says to.
pub async fn send_member_joined(
    address: &str,
    new_user_email: &str,
    org_name: &str,
    org_id: &OrganizationId,
    how: JoinedWith,
    approve: bool,
) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/keykeeper_member_joined",
        json!({
            "url": format!("{}/#/organizations/{org_id}/members", CONFIG.domain()),
            "img_src": CONFIG._smtp_img_src(),
            "email": new_user_email,
            "org_name": org_name,
            "install": matches!(how, JoinedWith::InstallCommand { .. }),
            "provider": matches!(how, JoinedWith::InstallCommand { provider: true }),
            "link": how == JoinedWith::InviteLink,
            "approve": approve,
        }),
    )?;
    send_email(address, &subject, body_html, body_text).await
}

/// Keykeeper: a place an organization's or MSP's events are sent kept
/// failing, or its secrets can't be read anymore, so the server stopped
/// sending there until someone fixes it and turns it back on.
pub async fn send_event_stream_paused(
    address: &str,
    scope_name: &str,
    destination_name: &str,
    reason: &str,
    url: &str,
) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/keykeeper_event_stream_paused",
        json!({
            "url": url,
            "img_src": CONFIG._smtp_img_src(),
            "scope_name": scope_name,
            "destination_name": destination_name,
            "reason": reason,
        }),
    )?;
    send_email(address, &subject, body_html, body_text).await
}

/// Keykeeper: a plan's reminder (DESIGN.md, "What happens when payment
/// stops"): a trial that's about to end, or a renewing plan whose grace is
/// about to end or has. The words are the job's (`keykeeper_plan_clock.rs`).
/// `delivery` is the same each time the same reminder goes to the same
/// person, and is its Message-ID's own part, so a mail app shows one sent
/// twice as the one message.
pub async fn send_plan_reminder(address: &str, subject: &str, paragraphs: &[String], delivery: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/keykeeper_plan_reminder",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "subject": subject,
            "paragraphs": paragraphs,
        }),
    )?;
    send_email_with_id(address, &subject, body_html, body_text, Some(delivery)).await
}

/// Keykeeper: an account was linked to an organization's single sign-on, so
/// a link nobody expected is seen (DESIGN.md, "Sign in with Microsoft Entra ID").
pub async fn send_sso_linked(address: &str, org_name: &str, microsoft_email: Option<&str>) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/keykeeper_sso_linked",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "org_name": org_name,
            "microsoft_email": microsoft_email,
        }),
    )?;
    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_emergency_access_invite(
    address: &str,
    user_id: UserId,
    emer_id: EmergencyAccessId,
    grantor_name: &str,
    grantor_email: &str,
) -> EmptyResult {
    let claims = generate_emergency_access_invite_claims(
        user_id,
        String::from(address),
        emer_id.clone(),
        String::from(grantor_name),
        String::from(grantor_email),
    )?;

    // Build the query here to ensure proper escaping
    let mut query = url::Url::parse("https://query.builder").unwrap();
    {
        let mut query_params = query.query_pairs_mut();
        query_params
            .append_pair("id", &emer_id.to_string())
            .append_pair("name", grantor_name)
            .append_pair("email", address)
            .append_pair("token", &encode_jwt(&claims));
    }

    let Some(query_string) = query.query() else {
        err!("Failed to build emergency invite URL query parameters")
    };

    let (subject, body_html, body_text) = get_text(
        "email/send_emergency_access_invite",
        json!({
            // `url.Url` would place the anchor `#` after the query parameters
            "url": format!("{}/#/accept-emergency/?{query_string}", CONFIG.domain()),
            "img_src": CONFIG._smtp_img_src(),
            "grantor_name": grantor_name,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_emergency_access_invite_accepted(address: &str, grantee_email: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/emergency_access_invite_accepted",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "grantee_email": grantee_email,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_emergency_access_invite_confirmed(address: &str, grantor_name: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/emergency_access_invite_confirmed",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "grantor_name": grantor_name,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_emergency_access_recovery_approved(address: &str, grantor_name: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/emergency_access_recovery_approved",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "grantor_name": grantor_name,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_emergency_access_recovery_initiated(
    address: &str,
    grantee_name: &str,
    atype: &str,
    wait_time_days: &i32,
) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/emergency_access_recovery_initiated",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "grantee_name": grantee_name,
            "atype": atype,
            "wait_time_days": wait_time_days,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_emergency_access_recovery_reminder(
    address: &str,
    grantee_name: &str,
    atype: &str,
    days_left: &str,
) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/emergency_access_recovery_reminder",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "grantee_name": grantee_name,
            "atype": atype,
            "days_left": days_left,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_emergency_access_recovery_rejected(address: &str, grantor_name: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/emergency_access_recovery_rejected",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "grantor_name": grantor_name,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_emergency_access_recovery_timed_out(address: &str, grantee_name: &str, atype: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/emergency_access_recovery_timed_out",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "grantee_name": grantee_name,
            "atype": atype,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_invite_accepted(new_user_email: &str, address: &str, org_name: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/invite_accepted",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "email": new_user_email,
            "org_name": org_name,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_invite_confirmed(address: &str, org_name: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/invite_confirmed",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "org_name": org_name,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_new_device_logged_in(address: &str, ip: &str, dt: &NaiveDateTime, device: &Device) -> EmptyResult {
    let fmt = "%A, %B %_d, %Y at %r %Z";
    // Keykeeper: roughly where it came from, from this server's own database
    // file, and who to credit for it (DESIGN.md, "New-device check").
    let place = location_fields(ip);
    let (subject, body_html, body_text) = get_text(
        "email/new_device_logged_in",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "ip": ip,
            "device_name": upcase_first(&device.name),
            "device_type": DeviceType::from_i32(device.atype).to_string(),
            "datetime": crate::util::format_naive_datetime_local(dt, fmt),
            "location": place.location,
            "location_source": place.source,
            "location_source_url": place.source_url,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

/// Keykeeper: where an address is, for the new-device emails, from the
/// server's own location database (crate::keykeeper_location; DESIGN.md,
/// "Where a sign-in comes from").
#[derive(Debug, PartialEq, Eq)]
struct MailLocation {
    /// "Berlin, Germany", or None for an address the database can't place.
    location: Option<String>,
    /// Whether the server has a location database. Without one, an email
    /// shows the address alone, with no "Where" line and no credit.
    database: bool,
    /// Who to credit, and their address: only beside a place.
    source: Option<String>,
    source_url: Option<String>,
}

fn location_fields(ip: &str) -> MailLocation {
    mail_location(crate::keykeeper_location::shown(ip))
}

/// What `keykeeper_location::shown` said (the place, and the credit, which
/// is there whenever the server has a database), for an email.
fn mail_location((location, source): (Option<String>, Option<serde_json::Value>)) -> MailLocation {
    let database = location.is_some() || source.is_some();
    let source = location.as_ref().and(source);
    MailLocation {
        source: source.as_ref().and_then(|s| s["name"].as_str().map(str::to_owned)),
        source_url: source.as_ref().and_then(|s| s["url"].as_str().map(str::to_owned)),
        location,
        database,
    }
}

/// Keykeeper: the new-device check's emails (DESIGN.md, "New-device check"):
/// a code to sign in with when no device can approve; that a sign-in was
/// denied; and that someone asked for a code by email instead of approving
/// it from a device. Each names the device, where it came from, and when.
#[derive(Clone, Copy)]
pub enum NewDeviceMail<'a> {
    Code(&'a str),
    Denied {
        wrong_number: bool,
    },
    Waiting {
        email_after: &'a NaiveDateTime,
    },
}

pub async fn send_new_device_check(
    address: &str,
    mail: NewDeviceMail<'_>,
    device: &str,
    ip: &str,
    dt: &NaiveDateTime,
) -> EmptyResult {
    let (subject, body_html, body_text) = new_device_check_text(mail, device, ip, dt, &location_fields(ip))?;
    send_email(address, &subject, body_html, body_text).await
}

fn new_device_check_text(
    mail: NewDeviceMail<'_>,
    device: &str,
    ip: &str,
    dt: &NaiveDateTime,
    place: &MailLocation,
) -> Result<(String, String, String), Error> {
    let fmt = "%A, %B %_d, %Y at %r %Z";
    let mut data = json!({
        "url": CONFIG.domain(),
        "img_src": CONFIG._smtp_img_src(),
        "ip": ip,
        "device": device,
        "datetime": crate::util::format_naive_datetime_local(dt, fmt),
        "location": place.location,
        "location_database": place.database,
        "location_source": place.source,
        "location_source_url": place.source_url,
    });
    let template = match mail {
        NewDeviceMail::Code(code) => {
            data["code"] = json!(code);
            "email/keykeeper_new_device_code"
        }
        NewDeviceMail::Denied {
            wrong_number,
        } => {
            data["wrong_number"] = json!(wrong_number);
            "email/keykeeper_new_device_denied"
        }
        NewDeviceMail::Waiting {
            email_after,
        } => {
            data["email_after"] = json!(crate::util::format_naive_datetime_local(email_after, fmt));
            "email/keykeeper_new_device_waiting"
        }
    };
    get_text(template, data)
}

/// What an organization's account recovery did to two-step login.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TwoStepAfter {
    Kept,
    Off,
    ByEmail,
    /// Reset where a rule requires it of them: they set it up again first,
    /// within 24 hours, then choose their own master password.
    SetUpWithin24Hours,
}

/// Keykeeper: how someone whose organization reset only their two-step login
/// gets back in (DESIGN.md, "Recover account, and what comes next").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TwoStepNext {
    /// A rule requires it of them: a code by email, then setting it up again,
    /// within the 24 hours that an admin's reset lets them in by email
    /// (`SetupCause::lasts`).
    SetUpWithin24Hours,
    /// No rule requires it: their master password, and their codes by email
    /// from now on.
    CodesByEmail,
    /// No rule requires it: their master password; a device they haven't
    /// used asks for a code by email.
    PasswordAlone,
}

/// Keykeeper: what the person does next after an organization reset only
/// their two-step login, as the admin who did it is told, about `name`.
pub fn two_step_reset_next(name: &str, next: TwoStepNext) -> String {
    match next {
        TwoStepNext::SetUpWithin24Hours => {
            format!(
                "{name} signs in with a code sent to their email, then sets up two-step login again. They have 24 hours."
            )
        }
        TwoStepNext::CodesByEmail => {
            format!("{name} signs in with their master password and a code sent to their email.")
        }
        TwoStepNext::PasswordAlone => format!(
            "{name} signs in with their master password. A device they haven't used asks for a code sent to their email."
        ),
    }
}

/// The notice of an organization's account recovery that reset only
/// two-step login.
fn two_step_reset_words(by_name: &str, by_email: &str, org: &str, next: TwoStepNext) -> NoticeWords {
    let who = plain_name(by_name).unwrap_or(by_email);
    let introduced = if who == by_email {
        who.to_owned()
    } else {
        format!("{who} ({by_email})")
    };
    let (org, sentence_start) = plain_name(org).map_or(("your organization", "Your organization"), |org| (org, org));
    let words = NoticeWords::new(format!("{sentence_start} reset your two-step login")).says(format!(
        "{introduced} reset the two-step login of your PassBundle account for {org}{} You're signed out on every device.",
        period_after(org)
    ));
    let words = match next {
        TwoStepNext::SetUpWithin24Hours => words.says(
            "Sign in to the web vault with your master password and a code sent to this address, then set up two-step login again. You have 24 hours.",
        ),
        TwoStepNext::CodesByEmail => {
            words.says("Sign in with your master password and a code sent to this address. Your codes come here from now on.")
        }
        TwoStepNext::PasswordAlone => words.says(
            "Sign in with your master password. A device you haven't used asks for a code sent to this address. You can set up two-step login again in Settings.",
        ),
    };
    let mut words = words
        .then(format!("If you didn't expect this, ask {who} or another admin of {org} about it before you sign in."));
    words.link = Some(NoticeLink {
        label: "Open the web vault".to_owned(),
        url: CONFIG.domain(),
    });
    words
}

/// Keykeeper: the notices of getting back into an account and of deleting it
/// by its emailed link, and a request's code by email (DESIGN.md, "Notices
/// and Cancel", in the meta repo). Each says what happened, from which device
/// and where, and what to do if it wasn't the person. The words are all here,
/// so a notice reads the same whichever route sends it (keykeeper_recovery,
/// keykeeper_sign_in_history, and keykeeper_unlocked_reset).
#[derive(Clone, Copy, Debug)]
pub enum RecoveryNotice<'a> {
    /// An organization's account recovery set a new master password
    /// (keykeeper_given_password): who did it, for which organization, and
    /// what to do now.
    PasswordGiven {
        by_name: &'a str,
        by_email: &'a str,
        org: &'a str,
        two_step: TwoStepAfter,
        /// Who requires two-step login of them, for `SetUpWithin24Hours`: not
        /// always the organization that recovered them.
        required_by: &'a [String],
    },
    /// An organization's account recovery reset only two-step login: who did
    /// it, for which organization, and what to do now (`two_step_reset_next`).
    TwoStepReset {
        by_name: &'a str,
        by_email: &'a str,
        org: &'a str,
        next: TwoStepNext,
    },
    HelperCode {
        code: &'a str,
        device: &'a str,
        ip: &'a str,
        at: &'a NaiveDateTime,
        no_helpers: bool,
    },
    HelperAsked {
        message: &'a str,
        device: Option<&'a str>,
        ip: &'a str,
        at: &'a NaiveDateTime,
    },
    HelperInvitation {
        person: &'a str,
        entry: &'a str,
    },
    HelperKeyAdded {
        device: &'a str,
    },
    /// To another owner of organizations that require two-step login of an
    /// owner (`name`, `email`) who's getting past a lost second step: from
    /// when that device can set it up again, and what this reader can do,
    /// by organization (keykeeper_recovery, `owners`).
    OwnerLostSecondStep {
        name: &'a str,
        email: &'a str,
        /// `Code`: with the recovery code. Otherwise with the master password.
        kind: RequestKind,
        device: &'a str,
        ip: &'a str,
        at: &'a NaiveDateTime,
        ends: &'a NaiveDateTime,
        /// The ones the reader owns too that require it of them.
        orgs: &'a [String],
        /// Where the reader can reset their two-step login now.
        reset_in: &'a [String],
        /// Where the reader can revoke their access.
        revoke_in: &'a [String],
    },
    HelperChanged {
        message: &'a str,
    },
    /// A request's code by email: 8 digits, good for 10 minutes.
    EmailCode {
        kind: RequestKind,
        code: &'a str,
        device: &'a str,
        ip: &'a str,
        at: &'a NaiveDateTime,
    },
    /// A request's wait started, with its link to cancel it. With
    /// `ends_two_step`, it turns two-step login off when it finishes.
    Started {
        kind: RequestKind,
        device: &'a str,
        ip: &'a str,
        at: &'a NaiveDateTime,
        ends: &'a NaiveDateTime,
        cancel_token: &'a str,
        ends_two_step: bool,
    },
    /// 24 hours before the end of a wait of 2 days or more.
    Reminder {
        kind: RequestKind,
        device: Option<&'a str>,
        ends: &'a NaiveDateTime,
        cancel_token: &'a str,
        ends_two_step: bool,
        /// Of a delete: the organizations its person is the only owner of,
        /// by name, which keep the account.
        only_owner_of: &'a [String],
    },
    /// Its device came back after the wait and was given what it recovers.
    Released {
        kind: RequestKind,
        device: &'a str,
        ip: &'a str,
        at: &'a NaiveDateTime,
        cancel_token: &'a str,
    },
    /// After a right recovery code, the request's first wrong second step
    /// (M3).
    WrongSecondStep {
        device: &'a str,
        ip: &'a str,
        at: &'a NaiveDateTime,
    },
    /// About to be saved: sent while the person's sessions still exist, before
    /// anything is saved, so it says only that it's finishing.
    Finishing {
        kind: RequestKind,
        device: &'a str,
        ip: &'a str,
        at: &'a NaiveDateTime,
    },
    /// Finished, once it's saved, with the "This wasn't me" link of the
    /// sign-in it ended in.
    Finished {
        kind: RequestKind,
        device: &'a str,
        ip: &'a str,
        at: &'a NaiveDateTime,
        not_me_token: Option<&'a str>,
    },
    /// Canceled, and why; from a device, with the link that signs that
    /// device out.
    Canceled {
        kind: RequestKind,
        /// The device that started it, if any.
        device: Option<&'a str>,
        by: CanceledBy<'a>,
        after_release: bool,
        sign_out_token: Option<&'a str>,
    },
    /// Someone followed the emailed delete link: the account is deleted when
    /// the wait ends, unless the person is an organization's only owner.
    DeleteStarted {
        ip: &'a str,
        at: &'a NaiveDateTime,
        ends: &'a NaiveDateTime,
        cancel_token: &'a str,
        only_owner_of: &'a [String],
    },
    /// The wait ended, and the account wasn't deleted: its person is the
    /// only owner of these organizations.
    NotDeleted {
        only_owner_of: &'a [String],
    },
    /// A recovery code was made, or a new one replaced it.
    CodeMade {
        device: &'a str,
    },
    CodeTurnedOff {
        device: &'a str,
    },
    /// A key change without a new code stopped the one there was.
    CodeStopped,
    /// The user key's signing key was replaced by another (L-b).
    SigningKeyReplaced {
        device: &'a str,
    },
    WaitChanged {
        wait: WaitName,
        change: WaitChange,
    },
    /// A sign-in on a device the account hasn't used (upstream's new-device
    /// email, ours now).
    NewSignIn {
        device: &'a str,
        ip: &'a str,
        at: &'a NaiveDateTime,
        how: SignInHow,
        not_me_token: &'a str,
    },
    /// "This wasn't me" signed a device out.
    NotMe {
        device: &'a str,
    },
    /// Strict was turned on (D54).
    StrictOn {
        device: &'a str,
    },
    /// Someone asked for the emailed delete link of an account set to
    /// Strict, which has none (D54).
    DeleteLinkStrict,
    /// An organization's policy turns Strict, or its passkey tick, off for
    /// a member on `ends` (D54): sent when it starts and as its reminder. The
    /// member can't cancel it, but can leave the organization before then.
    ByPolicy {
        kind: RequestKind,
        org: &'a str,
        ends: &'a NaiveDateTime,
    },
}

/// Why a request was canceled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CanceledBy<'a> {
    /// From a session on this device.
    Device(&'a str),
    EmailLink,
    HelpersOff,
    HelperChange,
    /// A new request for help, started from this device, took its place.
    Superseded(&'a str),
    KeyChange,
    /// The recovery code it used was replaced or turned off.
    NewCode,
    PasswordChange,
    EmailChange,
    NotMe,
    /// The device that started it was signed out.
    SignOut,
    /// An organization's policy.
    Policy,
    /// Someone with this name reset the account's two-step login for an
    /// organization ("Recover account").
    TwoStepReset(&'a str),
}

/// One of an account's waits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitName {
    Code,
    SecondStep,
    Helper,
}

/// Sends a recovery notice to `address`.
pub async fn send_recovery_notice(address: &str, notice: &RecoveryNotice<'_>) -> EmptyResult {
    let (subject, body_html, body_text) = recovery_notice_text(notice, &location_fields)?;
    send_email(address, &subject, body_html, body_text).await
}

const RECOVERY_DATE_FORMAT: &str = "%A, %B %_d, %Y at %r %Z";

pub(crate) fn recovery_date(dt: &NaiveDateTime) -> String {
    crate::util::format_naive_datetime_local(dt, RECOVERY_DATE_FORMAT)
}

/// A page of the web vault with a link's token after the `#`, so it never
/// reaches a server's log: `recovery-cancel`, `recovery-sign-out`, `not-me`.
fn web_vault_link(page: &str, token: &str) -> String {
    format!("{}/#/{page}?t={token}", CONFIG.domain())
}

/// A wait in words, as the settings offer them: "none", "1 hour", "24 hours",
/// "3 days".
fn wait_in_words(hours: i32) -> String {
    match hours {
        0 => "none".to_owned(),
        1 => "1 hour".to_owned(),
        hours if hours >= 48 && hours % 24 == 0 => format!("{} days", hours / 24),
        hours => format!("{hours} hours"),
    }
}

struct NoticeDetails {
    device: Option<String>,
    ip: String,
    at: NaiveDateTime,
}

struct NoticeLink {
    label: String,
    url: String,
}

/// What a notice says, before its template.
#[derive(Default)]
struct NoticeWords {
    subject: String,
    paragraphs: Vec<String>,
    code: Option<String>,
    details: Option<NoticeDetails>,
    link: Option<NoticeLink>,
    after: Vec<String>,
}

impl NoticeWords {
    fn new(subject: impl Into<String>) -> Self {
        Self {
            subject: subject.into(),
            ..Self::default()
        }
    }

    fn says(mut self, paragraph: impl Into<String>) -> Self {
        self.paragraphs.push(paragraph.into());
        self
    }

    fn then(mut self, paragraph: impl Into<String>) -> Self {
        self.after.push(paragraph.into());
        self
    }

    fn seen_from(mut self, device: Option<&str>, ip: &str, at: &NaiveDateTime) -> Self {
        self.details = Some(NoticeDetails {
            device: device.map(str::to_owned),
            ip: ip.to_owned(),
            at: *at,
        });
        self
    }

    fn link(mut self, label: &str, page: &str, token: &str) -> Self {
        self.link = Some(NoticeLink {
            label: label.to_owned(),
            url: web_vault_link(page, token),
        });
        self
    }
}

const CANCEL_IT: &str = "This wasn't me: cancel it";

/// What a request that ends with two-step login off adds to its notices.
fn two_step_off(words: NoticeWords, ends_two_step: bool) -> NoticeWords {
    if ends_two_step {
        words.says(
            "When it finishes, two-step login is turned off for your account, and your second step has to be set up again.",
        )
    } else {
        words
    }
}

/// Names, as a sentence lists them.
fn listed(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [one] => one.clone(),
        [one, other] => format!("{one} and {other}"),
        [most @ .., last] => format!("{}, and {last}", most.join(", ")),
    }
}

/// What an organization's only owner does so their account can be deleted.
fn hand_over(only_owner_of: &[String]) -> String {
    match only_owner_of {
        [one] => format!("make someone else an owner or delete {one}"),
        _ => "make someone else an owner of each or delete them".to_owned(),
    }
}

/// Who can help an only owner who can't sign in to do either: the link is on
/// the sign-in page, so that's likely.
fn cant_sign_in() -> String {
    let domain = CONFIG.domain();
    let host = url::Url::parse(&domain).ok().and_then(|u| u.host_str().map(str::to_owned)).unwrap_or(domain);
    format!("If you can't sign in to do that, ask the people who run {}, at {host}.", CONFIG.invitation_org_name())
}

const OTHER_DEVICES_CANCEL: &str = "Any of your signed-in devices can cancel it too.";
const IF_NOT_YOU_CHANGE_PASSWORD: &str = "If this wasn't you, change your master password in the web vault now.";

/// A name someone chose for themselves or their organization, where an email
/// says it: None for one an email app could turn into a link, or that reads as
/// an address, so it can't pass for ours. What it says instead is the caller's.
fn plain_name(name: &str) -> Option<&str> {
    let name = name.trim();
    let dotted = name.split_whitespace().any(|word| word.trim_matches('.').contains('.'));
    let odd =
        name.is_empty() || dotted || name.contains(['/', '\\', '@', ':', '<', '>']) || name.contains(char::is_control);
    (!odd).then_some(name)
}

/// The notice of an organization's account recovery that set a new master
/// password.
fn password_given_words(
    by_name: &str,
    by_email: &str,
    org: &str,
    two_step: TwoStepAfter,
    required_by: &[String],
) -> NoticeWords {
    let who = plain_name(by_name).unwrap_or(by_email);
    let introduced = if who == by_email {
        who.to_owned()
    } else {
        format!("{who} ({by_email})")
    };
    let (org, sentence_start) = plain_name(org).map_or(("your organization", "Your organization"), |org| (org, org));
    let mut words = NoticeWords::new(format!("{sentence_start} recovered your PassBundle account")).says(format!(
        "{introduced} recovered your PassBundle account for {org} and set a new master password for it. You're signed out on every device."
    ));
    match two_step {
        TwoStepAfter::Kept => {}
        TwoStepAfter::Off => words = words.says("Two-step login was turned off for your account too."),
        TwoStepAfter::ByEmail => {
            words = words.says("Two-step login was reset too: your codes come to this address from now on.");
        }
        TwoStepAfter::SetUpWithin24Hours => {
            // Who really requires it, which needn't be the organization that
            // recovered them; "Your organization" where a name can't be shown.
            let names: Option<Vec<String>> =
                required_by.iter().map(|name| plain_name(name).map(str::to_owned)).collect();
            let requires = match names.filter(|names| !names.is_empty()) {
                Some(names) if names.len() == 1 => format!("{} requires", listed(&names)),
                Some(names) => format!("{} require", listed(&names)),
                None => "Your organization requires".to_owned(),
            };
            words = words.says(format!("Two-step login was reset too. {requires} it, so you set it up again first."));
        }
    }
    let sign_in = if two_step == TwoStepAfter::SetUpWithin24Hours {
        "2. Within 24 hours, open the web vault in a browser, sign in with it and a code sent to this address, and set up two-step login again."
    } else {
        "2. Open the web vault in a browser and sign in with it."
    };
    let mut words = words
        .says(format!("{who} knows this master password, so it's only for getting back in:"))
        .says(format!("1. Get the new master password from {who}, in person or on the phone."))
        .says(sign_in)
        .says(format!(
            "3. Choose your own master password when you're asked. Until you do, your vault stays closed on every device. After that, {who} no longer knows your master password."
        ))
        .then(format!("If you didn't expect this, ask {who} or another admin of {org} about it before you sign in."));
    words.link = Some(NoticeLink {
        label: "Open the web vault".to_owned(),
        url: CONFIG.domain(),
    });
    words
}

fn recovery_notice_words(notice: &RecoveryNotice<'_>) -> NoticeWords {
    match *notice {
        RecoveryNotice::PasswordGiven {
            by_name,
            by_email,
            org,
            two_step,
            required_by,
        } => password_given_words(by_name, by_email, org, two_step, required_by),
        RecoveryNotice::TwoStepReset {
            by_name,
            by_email,
            org,
            next,
        } => two_step_reset_words(by_name, by_email, org, next),
        RecoveryNotice::HelperAsked { message, device, ip, at } => {
            let words = NoticeWords::new("Someone asked for your help getting back into PassBundle").says(message);
            if device.is_some() {
                words.seen_from(device, ip, at)
            } else {
                words
            }
        }
        RecoveryNotice::HelperCode { code, device, ip, at, no_helpers } => {
            let words = recovery_notice_words(&RecoveryNotice::EmailCode {
                kind: RequestKind::Helper,
                code,
                device,
                ip,
                at,
            });
            if no_helpers {
                words.then("Your account has no helpers. Use your recovery code instead, or add a helper once you're back in.")
            } else {
                words
            }
        }
        RecoveryNotice::HelperInvitation { person, entry } => NoticeWords::new("An invitation to help someone get back into PassBundle")
            .says(format!("{person} wants you as a helper. If {person} is ever locked out of PassBundle, you'd approve getting back in from your own device when {person} asks, and you'd never see {person}'s passwords. You'll need the PassBundle app or browser extension: helping happens only there, and PassBundle shows the number you read to {person} only there, never on a web page."))
            .link("Create a PassBundle account", "signup", entry)
            .then("When you're added as a helper, PassBundle shows the number you read out only in its app and extension."),
        RecoveryNotice::HelperKeyAdded { device } => NoticeWords::new("A helper key was added")
            .says(format!("A helper key was added for {device}. If that wasn't you, remove it.")),
        RecoveryNotice::HelperChanged { message } => NoticeWords::new("A change to your PassBundle helpers").says(message),
        RecoveryNotice::EmailCode {
            kind,
            code,
            device,
            ip,
            at,
        } => {
            let (subject, doing, if_not) = match kind {
                RequestKind::Code => (
                    "Your code to get back into PassBundle",
                    "Someone is getting back into your PassBundle account with your recovery code, and needs this code:",
                    "If this wasn't you, don't give this code to anyone: someone has your recovery code. Make a new one in Settings, Getting back in.",
                ),
                RequestKind::SecondStep => (
                    "Your code to recover your second step",
                    "Someone is signing in to your PassBundle account with your master password but without its second step, and needs this code:",
                    "If this wasn't you, don't give this code to anyone: someone knows your master password. Change it now in the web vault.",
                ),
                RequestKind::PinReset => (
                    "Your code to set a new master password",
                    "Someone is setting a new master password for your PassBundle account from an unlocked app, and needs this code:",
                    "If this wasn't you, don't give this code to anyone: someone has one of your devices unlocked. Change your master password now from another device.",
                ),
                RequestKind::Helper | RequestKind::Delete | RequestKind::StrictOff | RequestKind::PasskeyOnlyOff => (
                    "Your code to get back into PassBundle",
                    "Someone is getting back into your PassBundle account, and needs this code:",
                    "If this wasn't you, don't give this code to anyone.",
                ),
            };
            let mut words = NoticeWords::new(subject).says(doing).seen_from(Some(device), ip, at);
            words.code = Some(code.to_owned());
            words.then("The code works for 10 minutes, on that device only.").then(if_not)
        }
        RecoveryNotice::OwnerLostSecondStep {
            name,
            email,
            kind,
            device,
            ip,
            at,
            ends,
            orgs,
            reset_in,
            revoke_in,
        } => {
            // A name that could pass for a link or for ours isn't said.
            let named = |orgs: &[String]| {
                if orgs.iter().all(|org| plain_name(org).is_some()) {
                    listed(orgs)
                } else {
                    "your organization".to_owned()
                }
            };
            let orgs = named(orgs);
            let who = match plain_name(name) {
                Some(name) => format!("{name} ({email})"),
                None => email.to_owned(),
            };
            let with = if kind == RequestKind::Code {
                "recovery code"
            } else {
                "master password"
            };
            let words = NoticeWords::new(format!("An owner of {orgs} is getting past a lost second step"))
                .says(format!(
                    "Someone started signing in to the PassBundle account of {who} with its {with}, saying they lost their second step. This person is an owner of {orgs}, so you're getting this as another owner."
                ))
                .says(format!(
                    "On {}, that device can set up two-step login again, unless it's canceled. Nothing in the account opens before that's done.",
                    recovery_date(ends)
                ))
                .seen_from(Some(device), ip, at);
            let words = if reset_in.is_empty() {
                words
            } else {
                words.then(format!(
                    "If you've talked to them and it's really them, you can get them in sooner: in Members for {}, use Recover account to reset their two-step login.",
                    named(reset_in)
                ))
            };
            let words = words.then(
                "If it isn't them, tell them to cancel it, from the email they got or from a device where they're signed in.",
            );
            if revoke_in.is_empty() {
                words
            } else {
                words.then(format!(
                    "You can also revoke their access in Members for {} until you've reached them.",
                    named(revoke_in)
                ))
            }
        }
        RecoveryNotice::Started {
            kind,
            device,
            ip,
            at,
            ends,
            cancel_token,
            ends_two_step,
        } => {
            let end = recovery_date(ends);
            let (subject, what) = match kind {
                RequestKind::Code => (
                    "Someone is getting back into your PassBundle account".to_owned(),
                    format!(
                        "Someone started getting back into your PassBundle account with your recovery code. Your vault opens on that device on {end}, unless you cancel it."
                    ),
                ),
                RequestKind::Helper => (
                    "Someone is getting back into your PassBundle account".to_owned(),
                    "Someone started getting back into your PassBundle account with a helper. Unless you cancel it, your vault opens on that device once a helper approves it and the wait ends.".to_owned(),
                ),
                RequestKind::SecondStep => (
                    "Someone is getting past your second step".to_owned(),
                    format!(
                        "Someone started signing in to your PassBundle account with your master password after losing their second step. On {end}, two-step login will be turned off and that device signed in, unless you cancel it."
                    ),
                ),
                RequestKind::PinReset => (
                    format!("Your master password will be changed on {end}"),
                    format!(
                        "A new master password was set for your PassBundle account from an unlocked app on {device}, without the old one. It takes effect on {end}, unless you cancel it. Until then your old one still works."
                    ),
                ),
                RequestKind::Delete => (
                    "Someone asked to delete your PassBundle account".to_owned(),
                    format!("Someone asked to delete your PassBundle account. It will be deleted on {end}, unless you cancel it."),
                ),
                RequestKind::StrictOff => (
                    "Strict is turning off for your PassBundle account".to_owned(),
                    format!("Strict turns off on {end}. If that wasn't you, cancel it."),
                ),
                RequestKind::PasskeyOnlyOff => (
                    "Only a passkey or security key is turning off for your PassBundle account".to_owned(),
                    format!(
                        "Only a passkey or security key turns off on {end}: after that, your second step takes your other methods too. If that wasn't you, cancel it."
                    ),
                ),
            };
            let words =
                NoticeWords::new(subject).says(what).seen_from(Some(device), ip, at).link(CANCEL_IT, "recovery-cancel", cancel_token);
            let words = if ends <= at {
                words.then("With no wait set, it can finish at once.")
            } else {
                words
            };
            two_step_off(words, ends_two_step).then(OTHER_DEVICES_CANCEL)
        }
        RecoveryNotice::Reminder {
            kind,
            device,
            ends,
            cancel_token,
            ends_two_step,
            only_owner_of,
        } => {
            let end = recovery_date(ends);
            let (subject, what, label) = match kind {
                RequestKind::Code => (
                    "Someone is still getting back into your PassBundle account",
                    format!(
                        "Someone getting back into your PassBundle account with your recovery code gets in on {end}, unless you cancel it."
                    ),
                    CANCEL_IT,
                ),
                RequestKind::Helper => (
                    "Someone is still getting back into your PassBundle account",
                    format!(
                        "Someone getting back into your PassBundle account with a helper can get in from {end}, unless you cancel it."
                    ),
                    CANCEL_IT,
                ),
                RequestKind::SecondStep => (
                    "Someone is still getting past your second step",
                    format!(
                        "On {end}, two-step login will be turned off for your PassBundle account and the device that asked signed in, unless you cancel it."
                    ),
                    CANCEL_IT,
                ),
                RequestKind::PinReset => (
                    "Your master password changes tomorrow",
                    format!(
                        "A new master password, set without the old one, takes effect on {end}, unless you cancel it."
                    ),
                    CANCEL_IT,
                ),
                RequestKind::Delete if !only_owner_of.is_empty() => {
                    let first = hand_over(only_owner_of);
                    (
                        "Your PassBundle account won't be deleted tomorrow",
                        format!(
                            "Someone asked by email link to delete your PassBundle account. You're the only owner of {}, so it won't be deleted on {end} unless you first {first}{} {}",
                            listed(only_owner_of),
                            period_after(&first),
                            cant_sign_in()
                        ),
                        "Keep my account",
                    )
                }
                RequestKind::Delete => (
                    "Your PassBundle account will be deleted tomorrow",
                    format!(
                        "Your PassBundle account will be deleted on {end}, after a request by email link, unless you cancel it."
                    ),
                    "Keep my account",
                ),
                RequestKind::StrictOff => (
                    "Strict turns off tomorrow",
                    format!("Strict turns off on {end}. If that wasn't you, cancel it."),
                    CANCEL_IT,
                ),
                RequestKind::PasskeyOnlyOff => (
                    "Only a passkey or security key turns off tomorrow",
                    format!(
                        "Only a passkey or security key turns off on {end}: after that, your second step takes your other methods too. If that wasn't you, cancel it."
                    ),
                    CANCEL_IT,
                ),
            };
            let words = NoticeWords::new(subject).says(what);
            let words = if let Some(device) = device {
                words.says(format!("It was started on {device}."))
            } else {
                words
            };
            two_step_off(words, ends_two_step).link(label, "recovery-cancel", cancel_token).then(OTHER_DEVICES_CANCEL)
        }
        RecoveryNotice::Released {
            kind,
            device,
            ip,
            at,
            cancel_token,
        } => {
            let with = if kind == RequestKind::Helper {
                "with a helper's approval"
            } else {
                "with your recovery code"
            };
            NoticeWords::new("Your vault was opened on another device")
                .says(format!(
                    "The wait ended, and {device} opened your PassBundle vault {with}. It sets a new master password next."
                ))
                .seen_from(Some(device), ip, at)
                .link(CANCEL_IT, "recovery-cancel", cancel_token)
                .then(
                    "If this wasn't you, cancel it now so it can't change your master password, then change your encryption key in the web vault: that device has your vault's key.",
                )
        }
        RecoveryNotice::WrongSecondStep {
            device,
            ip,
            at,
        } => NoticeWords::new("Your recovery code was used, but the second step was wrong")
            .says(format!(
                "Your recovery code was used on {device}, but the second step after it was wrong. If that wasn't you, someone has your recovery code: make a new one."
            ))
            .seen_from(Some(device), ip, at)
            .then("Make a new recovery code in Settings, Getting back in."),
        RecoveryNotice::Finishing {
            kind,
            device,
            ip,
            at,
        } => {
            let what = match kind {
                RequestKind::SecondStep => format!(
                    "{device} is signing in to your PassBundle account with your master password after losing its second step: two-step login is being turned off, and your other devices will be signed out."
                ),
                RequestKind::PinReset => format!(
                    "A new master password set on {device} without the old one is being saved, and your other devices will be signed out."
                ),
                _ => format!(
                    "{device} is finishing getting back into your PassBundle account: it's setting a new master password, and your other devices will be signed out."
                ),
            };
            NoticeWords::new("Someone is finishing getting back into your PassBundle account")
                .says(what)
                .seen_from(Some(device), ip, at)
                .then(
                    "If this wasn't you, cancel it now from a signed-in device. We'll email you again once it's done, with a link if it wasn't you.",
                )
        }
        RecoveryNotice::Finished {
            kind,
            device,
            ip,
            at,
            not_me_token,
        } => {
            let (subject, what) = match kind {
                RequestKind::Code => (
                    "Your PassBundle account was recovered",
                    format!(
                        "Your PassBundle account was recovered on {device} with your recovery code. It has a new master password and a new recovery code, and your other devices were signed out."
                    ),
                ),
                RequestKind::Helper => (
                    "Your PassBundle account was recovered",
                    format!(
                        "Your PassBundle account was recovered on {device} with a helper's approval. It has a new master password, and your other devices were signed out."
                    ),
                ),
                RequestKind::SecondStep => (
                    "Two-step login was turned off for your PassBundle account",
                    format!(
                        "{device} signed in to your PassBundle account with your master password after losing its second step, so two-step login was turned off and your other devices were signed out. Set up two-step login again in Settings."
                    ),
                ),
                RequestKind::PinReset => (
                    "Your master password was changed",
                    format!(
                        "Your master password was changed on {device} without the old one. Your other devices were signed out."
                    ),
                ),
                RequestKind::Delete => {
                    return NoticeWords::new("Your PassBundle account was deleted")
                        .says("Your PassBundle account was deleted, as asked with the emailed link.");
                }
                RequestKind::StrictOff => (
                    "Strict is off for your PassBundle account",
                    "Strict is off for your PassBundle account. Nothing comes back by itself: your next unlock offers a new recovery code, and helpers can be named again.".to_owned(),
                ),
                RequestKind::PasskeyOnlyOff => (
                    "Only a passkey or security key is off for your PassBundle account",
                    "Your second step takes your other methods again. Strict stays on.".to_owned(),
                ),
            };
            let words = NoticeWords::new(subject).says(what).seen_from(Some(device), ip, at);
            if let Some(token) = not_me_token {
                words.link("This wasn't me", "not-me", token)
            } else {
                words
            }
        }
        RecoveryNotice::Canceled {
            kind,
            device,
            by,
            after_release,
            sign_out_token,
        } => {
            let (subject, what) = match kind {
                RequestKind::Delete => (
                    "Your PassBundle account won't be deleted",
                    "The request to delete your PassBundle account was canceled.",
                ),
                RequestKind::PinReset => (
                    "Your new master password was canceled",
                    "The new master password set without the old one was canceled, and your master password stays as it is.",
                ),
                RequestKind::Code | RequestKind::Helper | RequestKind::SecondStep => (
                    "Getting back into your PassBundle account was canceled",
                    "The request to get back into your PassBundle account was canceled.",
                ),
                RequestKind::StrictOff => (
                    "Strict stays on for your PassBundle account",
                    "Turning off Strict for your PassBundle account was canceled, so it stays on.",
                ),
                RequestKind::PasskeyOnlyOff => (
                    "Only a passkey or security key stays on for your PassBundle account",
                    "Turning off only a passkey or security key for your PassBundle account was canceled, so it stays on.",
                ),
            };
            let why = match by {
                CanceledBy::Device(device) => format!("It was canceled from {device}."),
                CanceledBy::EmailLink => "It was canceled with the link in our email.".to_owned(),
                CanceledBy::Superseded(device) => format!(
                    "It was canceled because a new request to get back in with a helper was started from {device}. \
                     If that wasn't you, someone may have your email: cancel the new request with the link in our \
                     email about it, then change your email's password."
                ),
                CanceledBy::HelpersOff => "It was canceled because helpers are off on this server.".to_owned(),
                CanceledBy::HelperChange => "It was canceled because the helper who approved it can no longer help.".to_owned(),
                CanceledBy::KeyChange => "It was canceled because your encryption key was changed.".to_owned(),
                CanceledBy::NewCode => {
                    "It was canceled because the recovery code it used was replaced or turned off.".to_owned()
                }
                CanceledBy::PasswordChange => "It was canceled because your master password was changed.".to_owned(),
                CanceledBy::EmailChange => "It was canceled because your account's email was changed.".to_owned(),
                CanceledBy::NotMe => "It was canceled because \"This wasn't me\" was used.".to_owned(),
                CanceledBy::SignOut => {
                    "It was canceled because the device that started it was signed out.".to_owned()
                }
                CanceledBy::Policy => "It was canceled by your organization's policy.".to_owned(),
                CanceledBy::TwoStepReset(name) => format!(
                    "It was canceled because {} reset your two-step login, so you don't need it any more.",
                    plain_name(name).unwrap_or("an admin of your organization")
                ),
            };
            let words = NoticeWords::new(subject).says(format!("{what} {why}"));
            let words = if after_release {
                words.says(
                    "It was canceled after that device received your vault's key. Change your encryption key to lock it out.",
                )
            } else {
                words
            };
            // After a Cancel, the fix for what it shows (M2), by its kind.
            let words = if matches!(by, CanceledBy::Device(_) | CanceledBy::EmailLink) {
                let fix = match kind {
                    RequestKind::Code => {
                        "Someone has your recovery code. Make a new one in Settings, Getting back in.".to_owned()
                    }
                    RequestKind::SecondStep | RequestKind::StrictOff | RequestKind::PasskeyOnlyOff => {
                        "Someone knows your master password. Change it.".to_owned()
                    }
                    RequestKind::PinReset => {
                        let device = device.unwrap_or("one of your devices");
                        format!("Someone has {device} unlocked. Sign it out.")
                    }
                    RequestKind::Helper | RequestKind::Delete => {
                        "Someone may have your email. Change its password and turn on its own two-step login."
                            .to_owned()
                    }
                };
                words.says(fix)
            } else {
                words
            };
            if let Some(token) = sign_out_token {
                words
                    .link("That wasn't me: sign that device out", "recovery-sign-out", token)
                    .then("If you didn't cancel it, sign that device out with the link above, then start again.")
            } else {
                words
            }
        }
        RecoveryNotice::DeleteStarted {
            ip,
            at,
            ends,
            cancel_token,
            only_owner_of,
        } => {
            let end = recovery_date(ends);
            let words = NoticeWords::new("Someone asked to delete your PassBundle account");
            let words = if only_owner_of.is_empty() {
                words.says(format!("Someone asked to delete your PassBundle account. It will be deleted on {end}."))
            } else {
                let first = hand_over(only_owner_of);
                words
                    .says(format!(
                        "Someone asked to delete your PassBundle account. You're the only owner of {}, so it won't be deleted on {end} unless you first {first}{}",
                        listed(only_owner_of),
                        period_after(&first)
                    ))
                    .says(cant_sign_in())
            };
            words
                .seen_from(None, ip, at)
                .link("Keep my account", "recovery-cancel", cancel_token)
                .then("If that wasn't you, cancel it with the link above, or from any of your signed-in devices.")
        }
        RecoveryNotice::NotDeleted {
            only_owner_of,
        } => {
            let owned = listed(only_owner_of);
            NoticeWords::new("Your PassBundle account wasn't deleted")
                .says(format!(
                    "Your account wasn't deleted, because you're the only owner of {owned}{} To delete it, first {}, then ask again.",
                    period_after(&owned),
                    hand_over(only_owner_of)
                ))
                .says(cant_sign_in())
        }
        RecoveryNotice::CodeMade {
            device,
        } => NoticeWords::new("You have a new recovery code")
            .says(format!(
                "A new recovery code was made for your PassBundle account on {device}. Your old sheet no longer works."
            ))
            .then(IF_NOT_YOU_CHANGE_PASSWORD),
        RecoveryNotice::CodeTurnedOff {
            device,
        } => NoticeWords::new("Your recovery code was turned off")
            .says(format!(
                "Your PassBundle account's recovery code was turned off on {device}. Without a recovery code, a forgotten master password can only be recovered from a device that still unlocks, or with a helper, or not at all."
            ))
            .then(IF_NOT_YOU_CHANGE_PASSWORD),
        RecoveryNotice::CodeStopped => NoticeWords::new("Your recovery code stopped working")
            .says("Your recovery code stopped working when your encryption key changed. Make a new one.")
            .then("Make a new recovery code in Settings, Getting back in."),
        RecoveryNotice::SigningKeyReplaced {
            device,
        } => NoticeWords::new("The key that confirms your account's recoveries was replaced").says(format!(
            "The key that confirms your account's recoveries was replaced on {device}. If you didn't just unlock PassBundle there, change your master password."
        )),
        RecoveryNotice::WaitChanged {
            wait,
            change,
        } => {
            let name = match wait {
                WaitName::Code => "recovery code wait",
                WaitName::SecondStep => "lost second step wait",
                WaitName::Helper => "helper wait",
            };
            let (subject, what) = match change {
                WaitChange::Unchanged => (format!("Your {name} wasn't changed"), format!("Your {name} wasn't changed.")),
                WaitChange::Raised {
                    from,
                    to,
                } => {
                    let (from, to) = (wait_in_words(from), wait_in_words(to));
                    (
                        format!("Your {name} was raised"),
                        format!("Your {name} was raised from {from} to {to}. It takes effect now."),
                    )
                }
                WaitChange::Lowered {
                    from,
                    to,
                    takes_effect,
                } => {
                    let (from, to, takes_effect) = (wait_in_words(from), wait_in_words(to), recovery_date(&takes_effect));
                    (
                        format!("Your {name} was lowered"),
                        format!("Your {name} was lowered from {from} to {to}. It takes effect on {takes_effect}."),
                    )
                }
                WaitChange::LoweringCalledOff {
                    lowered_to,
                    stays,
                } => {
                    let (lowered_to, stays) = (wait_in_words(lowered_to), wait_in_words(stays));
                    (
                        format!("Your {name} stays at {stays}"),
                        format!("Your {name} stays at {stays}: lowering it to {lowered_to} was called off."),
                    )
                }
            };
            NoticeWords::new(subject).says(what).then(
                "If this wasn't you, change your master password in the web vault now, and set the wait back in Settings, Getting back in.",
            )
        }
        RecoveryNotice::NewSignIn {
            device,
            ip,
            at,
            how,
            not_me_token,
        } => {
            let how = match how {
                SignInHow::Password => "with your master password",
                SignInHow::SingleSignOn => "with single sign-on",
                SignInHow::DeviceApproval => "with another device's approval",
                SignInHow::ApiKey => "with an API key",
                SignInHow::Recovery => "at the end of getting back in",
            };
            NoticeWords::new("New sign-in to your PassBundle account")
                .says(format!("Your PassBundle account was just signed in to on {device}, {how}."))
                .seen_from(Some(device), ip, at)
                .link("This wasn't me", "not-me", not_me_token)
                .then(
                    "If this wasn't you, the link signs that device out, and your devices will ask for a new master password at their next unlock.",
                )
                .then(
                    "If you just changed your master password and are signing back in on your own devices, you can ignore this email.",
                )
        }
        RecoveryNotice::NotMe {
            device,
        } => NoticeWords::new("A device was signed out of your PassBundle account").says(format!(
            "{device} was signed out of your PassBundle account with \"This wasn't me\", and every request to get back in was canceled. Your devices will ask for a new master password at their next unlock."
        )),
        RecoveryNotice::StrictOn {
            device,
        } => NoticeWords::new("Strict is on for your PassBundle account")
            .says("Strict is on. There's no way back into your account without your master password and your second step.")
            .says(format!("It was turned on from {device}."))
            .then(IF_NOT_YOU_CHANGE_PASSWORD),
        RecoveryNotice::ByPolicy {
            kind,
            org,
            ends,
        } => {
            let end = recovery_date(ends);
            let (subject, what) = if kind == RequestKind::PasskeyOnlyOff {
                (
                    format!("{org} turns off only a passkey or security key for your PassBundle account"),
                    format!(
                        "{org}'s policy turns off only a passkey or security key for your PassBundle account on {end}: after that, your second step takes your other methods too."
                    ),
                )
            } else {
                (
                    format!("{org} turns Strict off for your PassBundle account"),
                    format!("{org}'s policy turns Strict off for your PassBundle account on {end}."),
                )
            };
            NoticeWords::new(subject)
                .says(what)
                .then(format!("You can't cancel a policy, but you can leave {org} before then."))
        }
        RecoveryNotice::DeleteLinkStrict => NoticeWords::new("Your PassBundle account can't be deleted from an email link")
            .says(
                "Your account is set to Strict, so it can't be deleted from an email link. Delete it in PassBundle's Settings, with your master password.",
            ),
    }
}

/// A recovery notice's subject and bodies, with where its address is from
/// `place_of` (`location_fields`, or a test's).
fn recovery_notice_text(
    notice: &RecoveryNotice<'_>,
    place_of: &dyn Fn(&str) -> MailLocation,
) -> Result<(String, String, String), Error> {
    let words = recovery_notice_words(notice);
    let place = words.details.as_ref().map(|details| place_of(&details.ip));
    let details = words.details.as_ref();
    let link = words.link.as_ref();
    get_text(
        "email/keykeeper_recovery_notice",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "subject": words.subject,
            "paragraphs": words.paragraphs,
            "code": words.code,
            "details": details.is_some(),
            "device": details.and_then(|d| d.device.clone()),
            "ip": details.map(|d| d.ip.clone()),
            "datetime": details.map(|d| recovery_date(&d.at)),
            "location": place.as_ref().and_then(|p| p.location.clone()),
            "location_database": place.as_ref().is_some_and(|p| p.database),
            "location_source": place.as_ref().and_then(|p| p.source.clone()),
            "location_source_url": place.as_ref().and_then(|p| p.source_url.clone()),
            "link_url": link.map(|l| l.url.clone()),
            "link_label": link.map(|l| l.label.clone()),
            "after": words.after,
        }),
    )
}

pub async fn send_recover_twofactor(address: &str, ip: &str, dt: &NaiveDateTime) -> EmptyResult {
    let fmt = "%A, %B %_d, %Y at %r %Z";
    let (subject, body_html, body_text) = get_text(
        "email/recover_twofactor",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "ip": ip,
            "datetime": crate::util::format_naive_datetime_local(dt, fmt),
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

/// Keykeeper: someone signed in with the master password and the two-step
/// recovery code, and got a session to set up a new method, where a company
/// requires two-step login. Nothing has changed yet.
pub async fn send_two_step_recovery_started(address: &str, dt: &NaiveDateTime) -> EmptyResult {
    let fmt = "%A, %B %_d, %Y at %r %Z";
    let (subject, body_html, body_text) = get_text(
        "email/keykeeper_two_step_recovery_started",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "datetime": crate::util::format_naive_datetime_local(dt, fmt),
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_incomplete_2fa_login(
    address: &str,
    ip: &str,
    dt: &NaiveDateTime,
    device_name: &str,
    device_type: &str,
) -> EmptyResult {
    let fmt = "%A, %B %_d, %Y at %r %Z";
    let (subject, body_html, body_text) = get_text(
        "email/incomplete_2fa_login",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "ip": ip,
            "device_name": upcase_first(device_name),
            "device_type": device_type,
            "datetime": crate::util::format_naive_datetime_local(dt, fmt),
            "time_limit": CONFIG.incomplete_2fa_time_limit(),
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_token(address: &str, token: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/twofactor_email",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "token": token,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_change_email(address: &str, token: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/change_email",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "token": token,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_change_email_existing(address: &str, acting_address: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/change_email_existing",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "existing_address": address,
            "acting_address": acting_address,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_change_email_invited(address: &str, acting_address: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/change_email_invited",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "existing_address": address,
            "acting_address": acting_address,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_sso_change_email(address: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/sso_change_email",
        json!({
            "url": format!("{}/#/settings/account", CONFIG.domain()),
            "img_src": CONFIG._smtp_img_src(),
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_test(address: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/smtp_test",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_protected_action_token(address: &str, token: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/protected_action",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "token": token,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

async fn send_with_selected_transport(email: Message) -> EmptyResult {
    if CONFIG.use_sendmail() {
        match sendmail_transport().send(email).await {
            Ok(()) => Ok(()),
            // Match some common errors and make them more user friendly
            Err(e) => {
                if e.is_client() {
                    debug!("Sendmail client error: {e:?}");
                    err!(format!("Sendmail client error: {e}"));
                } else if e.is_response() {
                    debug!("Sendmail response error: {e:?}");
                    err!(format!("Sendmail response error: {e}"));
                }
                debug!("Sendmail error: {e:?}");
                err!(format!("Sendmail error: {e}"));
            }
        }
    } else {
        match smtp_transport().send(email).await {
            Ok(_) => Ok(()),
            // Match some common errors and make them more user friendly
            Err(e) => {
                if e.is_client() {
                    debug!("SMTP client error: {e:#?}");
                    err!(format!("SMTP client error: {e}"));
                } else if e.is_transient() {
                    debug!("SMTP 4xx error: {e:#?}");
                    err!(format!("SMTP 4xx error: {e}"));
                } else if e.is_permanent() {
                    debug!("SMTP 5xx error: {e:#?}");
                    let mut msg = e.to_string();
                    // Add a special check for 535 to add a more descriptive message
                    if msg.contains("(535)") {
                        msg = format!("{msg} - Authentication credentials invalid");
                    }
                    err!(format!("SMTP 5xx error: {msg}"));
                } else if e.is_timeout() {
                    debug!("SMTP timeout error: {e:#?}");
                    err!(format!("SMTP timeout error: {e}"));
                } else if e.is_tls() {
                    debug!("SMTP encryption error: {e:#?}");
                    err!(format!("SMTP encryption error: {e}"));
                }
                debug!("SMTP error: {e:#?}");
                err!(format!("SMTP error: {e}"));
            }
        }
    }
}

async fn send_email(address: &str, subject: &str, body_html: String, body_text: String) -> EmptyResult {
    send_email_with_id(address, subject, body_html, body_text, None).await
}

// Keykeeper: `send_email`, with `id` as the Message-ID's part before its `@`
// where it's given (the same each time the same email is sent), and a new
// one otherwise.
async fn send_email_with_id(
    address: &str,
    subject: &str,
    body_html: String,
    body_text: String,
    id: Option<&str>,
) -> EmptyResult {
    let smtp_from = Address::from_str(&CONFIG.smtp_from())?;

    let body = if CONFIG.smtp_embed_images() {
        let logo_gray_body = Body::new(crate::api::STATIC_FILES["logo-gray.png"].bytes.to_vec());
        let mail_github_body = Body::new(crate::api::STATIC_FILES["mail-github.png"].bytes.to_vec());
        MultiPart::alternative().singlepart(SinglePart::plain(body_text)).multipart(
            MultiPart::related()
                .singlepart(SinglePart::html(body_html))
                .singlepart(
                    Attachment::new_inline(String::from("logo-gray.png"))
                        .body(logo_gray_body, "image/png".parse().unwrap()),
                )
                .singlepart(
                    Attachment::new_inline(String::from("mail-github.png"))
                        .body(mail_github_body, "image/png".parse().unwrap()),
                ),
        )
    } else {
        MultiPart::alternative_plain_html(body_text, body_html)
    };

    let email = build_message(smtp_from, address, subject, body, id)?;

    send_with_selected_transport(email).await
}

// Keykeeper: apart from sending, so the tests can read who a message goes to and what's in it.
fn build_message(
    smtp_from: Address,
    address: &str,
    subject: &str,
    body: MultiPart,
    id: Option<&str>,
) -> Result<Message, Error> {
    let id = id.map_or_else(crate::util::get_uuid, str::to_owned);
    Ok(Message::builder()
        .message_id(Some(format!("<{id}@{}>", smtp_from.domain())))
        .to(Mailbox::new(None, Address::from_str(address)?))
        .from(Mailbox::new(Some(CONFIG.smtp_from_name()), smtp_from))
        .subject(subject)
        .multipart(body)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEEN: &str = "Admins at Harbor Dental will see how many of your own passwords are weak, reused, or exposed. Never which ones.";

    #[test]
    fn an_invitation_says_when_admins_will_see_how_many_of_the_persons_passwords_are_weak() {
        let url = "https://vault.example.test/#/accept-organization/?token=t";
        let (subject, html, text) = invite_text(url, "Harbor Dental", None, 120, true, false).unwrap();
        assert_eq!(subject, "Join Harbor Dental");
        assert!(text.contains(SEEN), "{text}");
        assert!(html.contains(SEEN), "{html}");
        // Once each, and nothing about which passwords.
        assert_eq!(text.matches("Never which ones").count(), 1, "{text}");
        assert_eq!(html.matches("Never which ones").count(), 1, "{html}");
        assert!(text.contains("This invitation works for 5 days."), "{text}");

        // With the setting off, the invitation says nothing of it.
        let (_, html, text) = invite_text(url, "Harbor Dental", None, 120, false, false).unwrap();
        for body in [&html, &text] {
            assert!(!body.contains("Admins at"), "{body}");
            assert!(!body.contains("weak, reused, or exposed"), "{body}");
        }
        assert!(text.contains("You have been invited to join the *Harbor Dental* organization."), "{text}");
        assert!(text.contains(&format!("Click here to join: {url}")), "{text}");
    }

    /// Someone who made their account and closed the tab before they had
    /// joined gets it again, and signs in (DESIGN.md, "Joining").
    #[test]
    fn an_invitation_to_someone_with_an_account_says_to_sign_in() {
        const SIGN_IN: &str = "You already have an account here, so sign in to join.";
        let url = "https://vault.example.test/#/accept-organization/?token=t";
        for has_account in [true, false] {
            let (_, html, text) = invite_text(url, "Harbor Dental", None, 120, false, has_account).unwrap();
            for body in [&html, &text] {
                assert_eq!(body.matches(SIGN_IN).count(), usize::from(has_account), "{body}");
            }
        }
    }

    /// Whoever invited them is named by their address. An invitation nobody in
    /// particular sent (provisioning, a directory) names nobody.
    #[test]
    fn an_invitation_says_who_sent_it() {
        let url = "https://vault.example.test/#/accept-organization/?token=t";
        let (_, html, text) = invite_text(url, "Harbor Dental", Some("maria@harbor.test"), 120, false, false).unwrap();
        assert!(text.contains("maria@harbor.test invited you to join the *Harbor Dental* organization."), "{text}");
        assert!(html.contains("maria@harbor.test invited you to join the <b"), "{html}");
        let (_, _, text) = invite_text(url, "Harbor Dental", None, 120, false, false).unwrap();
        assert!(!text.contains("invited you to join"), "{text}");
    }

    /// An organization's name is written as it is in the plain text, which
    /// isn't HTML.
    #[test]
    fn an_invitations_plain_text_has_the_organizations_name_as_it_is() {
        let url = "https://vault.example.test/#/accept-organization/?token=t";
        let (subject, html, text) = invite_text(url, "Harbor & Sons", None, 120, false, false).unwrap();
        assert_eq!(subject, "Join Harbor & Sons");
        assert!(text.contains("to join the *Harbor & Sons* organization."), "{text}");
        assert!(html.contains("Harbor &amp; Sons"), "{html}");
    }

    /// The operator's invitation: who it's from, what PassBundle is, what to
    /// do, and how long the link lasts, with no organization in it.
    #[test]
    fn the_operators_invitation_is_to_an_account_not_an_organization() {
        let url = "https://vault.example.test/#/accept-invitation?token=t";
        for name in ["PassBundle", "Rivera & Sons"] {
            let (subject, html, text) = operator_invite_text(url, name, "https://vault.example.test", 120).unwrap();
            assert_eq!(subject, format!("Your invitation to {name}"));
            assert!(text.contains(&format!("The people who run {name}, at vault.example.test, invited you")), "{text}");
            assert!(html.contains(&name.replace('&', "&amp;")), "{html}");
            assert!(text.contains(&format!("Make your account: {url}")), "{text}");
            for body in [&html, &text] {
                assert!(body.contains("PassBundle is a password manager"), "{body}");
                assert!(body.contains("The link works for 5 days"), "{body}");
                assert!(!body.to_lowercase().contains("organization"), "{body}");
                assert!(!body.contains("Join"), "{body}");
            }
            assert!(html.contains(&format!("href=\"{url}\"")), "{html}");
        }
    }

    fn message_to(address: &str, subject: &str, text: &str) -> Message {
        let body = MultiPart::alternative_plain_html(text.to_owned(), format!("<p>{text}</p>"));
        build_message("no-reply@example.test".parse().unwrap(), address, subject, body, None).unwrap()
    }

    /// The server takes an address with a quoted local part, to sign up with
    /// or to invite. Without its quotes it can be someone else's address, so
    /// the email must go to it exactly as written. lettre before 0.11.24 sent
    /// it to the address without them (RUSTSEC-2026-0563).
    #[test]
    fn email_to_a_quoted_address_goes_to_exactly_that_address() {
        for address in [r#""dana "@example.com"#, r#""dana"@example.com"#, r#""da\na"@example.com"#, "dana@example.com"]
        {
            assert!(crate::util::is_valid_email(address), "{address}");
            let message = message_to(address, "Verify your email", "Hello");
            let to: Vec<String> = message.envelope().to().iter().map(ToString::to_string).collect();
            assert_eq!(to, [address]);
        }
    }

    /// Keykeeper: a message given its own id has it as its Message-ID, the
    /// same each time it's built, so a plan's reminder sent twice to someone
    /// is the one message to their mail app. Without one, each is new.
    #[test]
    fn a_message_given_an_id_has_it_as_its_message_id() {
        let built = |id: Option<&str>| {
            let body = MultiPart::alternative_plain_html("Hello".to_owned(), "<p>Hello</p>".to_owned());
            let message = build_message("no-reply@example.test".parse().unwrap(), "dana@example.com", "Hi", body, id);
            let formatted = String::from_utf8(message.unwrap().formatted()).unwrap();
            formatted.lines().find_map(|line| line.strip_prefix("Message-ID: ").map(str::to_owned)).unwrap()
        };
        assert_eq!(built(Some("plan-reminder.abc")), "<plan-reminder.abc@example.test>");
        assert_eq!(built(Some("plan-reminder.abc")), built(Some("plan-reminder.abc")));
        assert_ne!(built(None), built(None));
    }

    /// A name or a password hint can have a bare carriage return in it, which
    /// some mail servers take as the end of a line. Sent as it is, a line
    /// with only a dot after one could end the message early, and what
    /// follows could be read as commands. email-encoding before 0.4.3, which
    /// lettre encodes messages with, left it as it was (RUSTSEC-2026-0561).
    #[test]
    fn a_bare_carriage_return_never_reaches_the_mail_server() {
        let name = "Harbor\r.\rMAIL FROM:<a@example.com>\r\nDental\n.\nNorth";
        let message = message_to("dana@example.com", &format!("Join {name}"), &format!("Join {name}")).formatted();
        for (i, byte) in message.iter().enumerate() {
            match byte {
                b'\r' => assert_eq!(message.get(i + 1), Some(&b'\n'), "a bare carriage return at {i}"),
                b'\n' => assert_eq!(i.checked_sub(1).map(|i| message[i]), Some(b'\r'), "a bare line feed at {i}"),
                _ => {}
            }
        }
    }

    #[test]
    fn waits_in_words() {
        for (hours, words) in [
            (0, "none"),
            (1, "1 hour"),
            (24, "24 hours"),
            (36, "36 hours"),
            (50, "50 hours"),
            (72, "3 days"),
            (168, "7 days"),
            (2160, "90 days"),
        ] {
            assert_eq!(wait_in_words(hours), words);
        }
    }

    #[test]
    fn keykeeper_recovery_helpers_mail() {
        let invite = RecoveryNotice::HelperInvitation {
            person: "Ana",
            entry: "entry",
        };
        let (_, html, text) = recovery_notice_text(&invite, &location_fields).unwrap();
        for body in [html, text] {
            assert!(body.contains("Ana wants you as a helper."));
            assert!(body.contains("never on a web page."));
            assert!(body.contains("/#/signup?t=entry"));
        }
        let added = RecoveryNotice::HelperKeyAdded {
            device: "Pixel",
        };
        let (_, html, text) = recovery_notice_text(&added, &location_fields).unwrap();
        assert!(html.contains("A helper key was added for Pixel."));
        assert!(text.contains("A helper key was added for Pixel. If that wasn't you, remove it."));
    }

    /// The notices of getting back in (DESIGN.md, "Notices and Cancel"):
    /// each renders, says what the design says where it gives the words,
    /// names the device and where it came from, and links to the web vault's
    /// page with its token after the `#`.
    #[test]
    fn the_notices_of_getting_back_in() {
        let at = chrono::NaiveDate::from_ymd_opt(2026, 12, 15).unwrap().and_hms_opt(10, 41, 0).unwrap();
        let ends = chrono::NaiveDate::from_ymd_opt(2026, 12, 18).unwrap().and_hms_opt(10, 41, 0).unwrap();
        let berlin = |_: &str| MailLocation {
            location: Some("Berlin, Germany".into()),
            database: true,
            source: Some("IP Geolocation by DB-IP".into()),
            source_url: Some("https://db-ip.com".into()),
        };
        let (device, ip) = ("Web vault in Firefox", "203.0.113.7");
        let kinds = [
            RequestKind::Code,
            RequestKind::SecondStep,
            RequestKind::Helper,
            RequestKind::PinReset,
            RequestKind::Delete,
            RequestKind::StrictOff,
            RequestKind::PasskeyOnlyOff,
        ];
        let mut notices = Vec::new();
        for kind in kinds {
            notices.push(RecoveryNotice::EmailCode {
                kind,
                code: "12345678",
                device,
                ip,
                at: &at,
            });
            notices.push(RecoveryNotice::Started {
                kind,
                device,
                ip,
                at: &at,
                ends: &ends,
                cancel_token: "cancel-token",
                ends_two_step: kind == RequestKind::Code,
            });
            notices.push(RecoveryNotice::Reminder {
                kind,
                device: Some(device),
                ends: &ends,
                cancel_token: "cancel-token",
                ends_two_step: kind == RequestKind::Code,
                only_owner_of: &[],
            });
            notices.push(RecoveryNotice::Finishing {
                kind,
                device,
                ip,
                at: &at,
            });
            notices.push(RecoveryNotice::Released {
                kind,
                device,
                ip,
                at: &at,
                cancel_token: "cancel-token",
            });
            notices.push(RecoveryNotice::Finished {
                kind,
                device,
                ip,
                at: &at,
                not_me_token: Some("not-me-token"),
            });
            for by in [
                CanceledBy::Device("Pixel 9"),
                CanceledBy::EmailLink,
                CanceledBy::KeyChange,
                CanceledBy::NewCode,
                CanceledBy::PasswordChange,
                CanceledBy::EmailChange,
                CanceledBy::NotMe,
                CanceledBy::SignOut,
                CanceledBy::Policy,
                CanceledBy::HelperChange,
                CanceledBy::Superseded("Chrome on Windows"),
                CanceledBy::TwoStepReset("Pat Lee"),
            ] {
                notices.push(RecoveryNotice::Canceled {
                    kind,
                    device: Some("Pixel 9"),
                    by,
                    after_release: kind == RequestKind::Code,
                    sign_out_token: Some("sign-out-token"),
                });
            }
        }
        let orgs = ["Acme Dental".to_owned(), "Acme Labs".to_owned()];
        for both in [true, false] {
            notices.push(RecoveryNotice::OwnerLostSecondStep {
                name: "Dana Reyes",
                email: "dana@example.com",
                kind: RequestKind::SecondStep,
                device,
                ip,
                at: &at,
                ends: &ends,
                orgs: &orgs,
                reset_in: if both {
                    &orgs
                } else {
                    &[]
                },
                revoke_in: if both {
                    &orgs[..1]
                } else {
                    &[]
                },
            });
        }
        notices.push(RecoveryNotice::DeleteStarted {
            ip,
            at: &at,
            ends: &ends,
            cancel_token: "cancel-token",
            only_owner_of: &[],
        });
        notices.push(RecoveryNotice::CodeMade {
            device,
        });
        notices.push(RecoveryNotice::CodeTurnedOff {
            device,
        });
        notices.push(RecoveryNotice::CodeStopped);
        notices.push(RecoveryNotice::SigningKeyReplaced {
            device,
        });
        for wait in [WaitName::Code, WaitName::SecondStep, WaitName::Helper] {
            for change in [
                WaitChange::Unchanged,
                WaitChange::Raised {
                    from: 72,
                    to: 168,
                },
                WaitChange::Lowered {
                    from: 72,
                    to: 0,
                    takes_effect: ends,
                },
                WaitChange::LoweringCalledOff {
                    lowered_to: 0,
                    stays: 72,
                },
            ] {
                notices.push(RecoveryNotice::WaitChanged {
                    wait,
                    change,
                });
            }
        }
        for how in [
            SignInHow::Password,
            SignInHow::SingleSignOn,
            SignInHow::DeviceApproval,
            SignInHow::ApiKey,
            SignInHow::Recovery,
        ] {
            notices.push(RecoveryNotice::NewSignIn {
                device,
                ip,
                at: &at,
                how,
                not_me_token: "not-me-token",
            });
        }
        notices.push(RecoveryNotice::NotMe {
            device,
        });
        notices.push(RecoveryNotice::WrongSecondStep {
            device,
            ip,
            at: &at,
        });
        notices.push(RecoveryNotice::StrictOn {
            device,
        });
        notices.push(RecoveryNotice::DeleteLinkStrict);
        for two_step in [TwoStepAfter::Kept, TwoStepAfter::Off, TwoStepAfter::ByEmail, TwoStepAfter::SetUpWithin24Hours]
        {
            notices.push(RecoveryNotice::PasswordGiven {
                by_name: "Olivia Hart",
                by_email: "olivia@acme.test",
                org: "Acme Dental",
                two_step,
                required_by: &[],
            });
        }
        for kind in [RequestKind::StrictOff, RequestKind::PasskeyOnlyOff] {
            notices.push(RecoveryNotice::ByPolicy {
                kind,
                org: "Acme Dental",
                ends: &ends,
            });
        }

        let mut texts = Vec::new();
        for notice in &notices {
            let (subject, html, text) =
                recovery_notice_text(notice, &berlin).unwrap_or_else(|e| panic!("{notice:?}: {e:?}"));
            assert!(!subject.is_empty(), "{notice:?}");
            for body in [&subject, &html, &text] {
                assert!(!body.contains('\u{2014}'), "an em dash: {body}");
                assert!(!body.contains("{{"), "{body}");
            }
            if html.contains("<b>Where:</b>") {
                assert!(html.contains("<b>Where:</b> Berlin, Germany (address 203.0.113.7)"), "{html}");
                assert!(text.contains("* Where: Berlin, Germany (address 203.0.113.7)"), "{text}");
                assert!(text.contains("IP Geolocation by DB-IP (https://db-ip.com)"), "{text}");
            }
            for (page, token) in [
                ("recovery-cancel", "cancel-token"),
                ("not-me", "not-me-token"),
                ("recovery-sign-out", "sign-out-token"),
            ] {
                if text.contains(token) {
                    let link = web_vault_link(page, token);
                    assert!(text.contains(&link) && html.contains(&link), "{notice:?}: {link}");
                }
            }
            texts.push(text);
        }
        let all = texts.join("\n");
        for said in [
            // The design's own words.
            "Your recovery code wait was lowered from 3 days to none. It takes effect on ",
            "Someone asked to delete your PassBundle account. It will be deleted on ",
            "Keep my account: ",
            "It was canceled after that device received your vault's key. Change your encryption key to lock it out.",
            "That wasn't me: sign that device out: ",
            "This wasn't me: cancel it: ",
            "Without a recovery code, a forgotten master password can only be recovered from a device that still unlocks, or with a helper, or not at all.",
            "Your master password was changed on Web vault in Firefox without the old one.",
            "* Device: Web vault in Firefox",
            "12345678",
            "It was canceled from Pixel 9.",
            "It was canceled by your organization's policy.",
            "It was canceled because Pat Lee reset your two-step login, so you don't need it any more.",
            "Your recovery code stopped working when your encryption key changed. Make a new one.",
            "The key that confirms your account's recoveries was replaced on Web vault in Firefox. If you didn't just unlock PassBundle there, change your master password.",
            "Your PassBundle account was just signed in to on Web vault in Firefox, with your master password.",
            "If you just changed your master password and are signing back in on your own devices, you can ignore this email.",
            "Your recovery code was used on Web vault in Firefox, but the second step after it was wrong. If that wasn't you, someone has your recovery code: make a new one.",
            "Someone has your recovery code. Make a new one",
            "Someone knows your master password. Change it.",
            "Someone has Pixel 9 unlocked. Sign it out.",
            "Someone may have your email. Change its password and turn on its own two-step login.",
            // Strict (D54).
            "Strict is on. There's no way back into your account without your master password and your second step.",
            "Strict turns off on ",
            ". If that wasn't you, cancel it.",
            "Turning off Strict for your PassBundle account was canceled, so it stays on.",
            "Only a passkey or security key turns off on ",
            "Turning off only a passkey or security key for your PassBundle account was canceled, so it stays on.",
            "Acme Dental's policy turns Strict off for your PassBundle account on ",
            "Acme Dental's policy turns off only a passkey or security key for your PassBundle account on ",
            "You can't cancel a policy, but you can leave Acme Dental before then.",
            "Your account is set to Strict, so it can't be deleted from an email link. Delete it in PassBundle's Settings, with your master password.",
            // An organization's account recovery (keykeeper_given_password).
            "Olivia Hart (olivia@acme.test) recovered your PassBundle account for Acme Dental and set a new master password for it. You're signed out on every device.",
            "Two-step login was turned off for your account too.",
            "Two-step login was reset too: your codes come to this address from now on.",
            "Olivia Hart knows this master password, so it's only for getting back in:",
            "1. Get the new master password from Olivia Hart, in person or on the phone.",
            "2. Open the web vault in a browser and sign in with it.",
            "3. Choose your own master password when you're asked. Until you do, your vault stays closed on every device.",
            "Open the web vault: ",
            "ask Olivia Hart or another admin of Acme Dental about it before you sign in.",
        ] {
            assert!(all.contains(said), "no notice says {said:?}");
        }
        let turned_off =
            &texts[notices.iter().position(|n| matches!(n, RecoveryNotice::CodeTurnedOff { .. })).unwrap()];
        assert!(turned_off.contains("or with a helper, or not at all."), "{turned_off}");
    }

    /// A name that would become a link, or pass for ours, isn't said: the
    /// address of who did it is, and "your organization".
    #[test]
    fn a_given_passwords_email_carries_no_link_in_a_name() {
        for (name, plain) in [
            ("Olivia Hart", true),
            (" Dr. Ana M. Ortiz ", true),
            ("Smith & Sons, Inc.", true),
            ("O'Neil Dental", true),
            ("", false),
            ("evil.example", false),
            ("Acme sign in at evil.example/a now", false),
            ("https://evil.example", false),
            ("security@passbundle.com", false),
            ("Acme\nSign in here", false),
            ("<a href=x>Acme</a>", false),
        ] {
            assert_eq!(plain_name(name), plain.then_some(name.trim()), "{name:?}");
        }
        let words =
            password_given_words("evil.example", "olivia@acme.test", "https://evil.example", TwoStepAfter::Kept, &[]);
        let said = format!("{} {} {}", words.subject, words.paragraphs.join(" "), words.after.join(" "));
        assert!(!said.contains("evil"), "{said}");
        assert!(
            said.starts_with(
                "Your organization recovered your PassBundle account olivia@acme.test recovered your PassBundle account for your organization and set"
            ),
            "{said}"
        );
    }

    /// After an organization reset only someone's two-step login: who did it,
    /// and what they do next, with the 24 hours only where a rule requires it of
    /// them; and the admin's words for it. A name that looks like a link is
    /// left out, as in every notice.
    #[test]
    fn a_two_step_reset_says_who_and_what_comes_next() {
        let said = |next| {
            let words = two_step_reset_words("Maria Lopez", "maria@harborprint.test", "Harbor Print Co.", next);
            format!("{} | {} {}", words.subject, words.paragraphs.join(" "), words.after.join(" "))
        };
        let covered = said(TwoStepNext::SetUpWithin24Hours);
        assert!(covered.starts_with("Harbor Print Co. reset your two-step login | Maria Lopez (maria@harborprint.test) reset the two-step login of your PassBundle account for Harbor Print Co. You're signed out on every device."), "{covered}");
        assert!(covered.contains("then set up two-step login again. You have 24 hours."), "{covered}");
        assert!(!said(TwoStepNext::PasswordAlone).contains(".."), "one period after the name");
        for next in [TwoStepNext::CodesByEmail, TwoStepNext::PasswordAlone] {
            assert!(!said(next).contains("24 hours"), "{}", said(next));
        }
        assert_eq!(
            two_step_reset_next("Theo", TwoStepNext::SetUpWithin24Hours),
            "Theo signs in with a code sent to their email, then sets up two-step login again. They have 24 hours."
        );
        let words = two_step_reset_words(
            "evil.example",
            "olivia@acme.test",
            "https://evil.example",
            TwoStepNext::PasswordAlone,
        );
        let said = format!("{} {} {}", words.subject, words.paragraphs.join(" "), words.after.join(" "));
        assert!(!said.contains("evil"), "{said}");
    }

    /// Another owner hears of a lost second step with only what they can do:
    /// reset it where account recovery works, revoke their access, and have it
    /// canceled, which is all an MSP's person can do. A name that looks like a
    /// link is left out.
    #[test]
    fn another_owner_hears_only_what_they_can_do() {
        let at = chrono::NaiveDate::from_ymd_opt(2026, 12, 24).unwrap().and_hms_opt(10, 41, 0).unwrap();
        let ends = at + chrono::TimeDelta::days(7);
        let nowhere = |_: &str| mail_location((None, None));
        let (acme, labs) = ("Acme Dental".to_owned(), "Acme Labs".to_owned());
        let both = [acme.clone(), labs.clone()];
        let said = |name: &str, kind: RequestKind, orgs: &[String], reset_in: &[String], revoke_in: &[String]| {
            let notice = RecoveryNotice::OwnerLostSecondStep {
                name,
                email: "dana@acme.test",
                kind,
                device: "Firefox on Linux",
                ip: "203.0.113.7",
                at: &at,
                ends: &ends,
                orgs,
                reset_in,
                revoke_in,
            };
            let (subject, _, text) = recovery_notice_text(&notice, &nowhere).unwrap();
            format!("{subject}\n{text}")
        };
        let reset = "use Recover account to reset their two-step login.";
        let cancel = "If it isn't them, tell them to cancel it, from the email they got or from a device where they're signed in.";

        let all = said("Dana Reyes", RequestKind::SecondStep, &both, &both[..1], &both);
        for expected in [
            "An owner of Acme Dental and Acme Labs is getting past a lost second step",
            "Someone started signing in to the PassBundle account of Dana Reyes (dana@acme.test) with its master password, saying they lost their second step.",
            &format!(
                "On {}, that device can set up two-step login again, unless it's canceled. Nothing in the account opens before that's done.",
                recovery_date(&ends)
            ),
            "Firefox on Linux",
            &format!(
                "If you've talked to them and it's really them, you can get them in sooner: in Members for Acme Dental, {reset}"
            ),
            cancel,
            "You can also revoke their access in Members for Acme Dental and Acme Labs until you've reached them.",
        ] {
            assert!(all.contains(expected), "{expected}: {all}");
        }
        let msp = said("", RequestKind::Code, &both[..1], &[], &[]);
        assert!(msp.contains("the PassBundle account of dana@acme.test with its recovery code,"), "{msp}");
        assert!(msp.contains(cancel) && !msp.contains("Recover account") && !msp.contains("revoke"), "{msp}");
        let link = ["https://evil.example".to_owned()];
        let hidden = said("evil.example", RequestKind::Code, &link, &link, &link);
        assert!(!hidden.contains("evil") && hidden.contains("An owner of your organization is"), "{hidden}");
    }

    /// With a new master password and a two-step reset together, where a rule
    /// requires two-step login of them: the email names who really requires
    /// it, which needn't be the organization that recovered them, and says
    /// "Your organization" where a name can't be shown.
    #[test]
    fn a_recovery_names_who_really_requires_two_step_login() {
        let said = |required_by: &[&str]| {
            let required_by: Vec<String> = required_by.iter().map(|n| (*n).to_owned()).collect();
            let words = password_given_words(
                "Olivia Hart",
                "olivia@acme.test",
                "Acme Dental",
                TwoStepAfter::SetUpWithin24Hours,
                &required_by,
            );
            words.paragraphs.join(" ")
        };
        let harbor = said(&["Harbor Print Co."]);
        assert!(
            harbor
                .contains("Two-step login was reset too. Harbor Print Co. requires it, so you set it up again first."),
            "{harbor}"
        );
        assert!(!harbor.contains("Acme Dental requires"), "{harbor}");
        assert!(harbor.contains("2. Within 24 hours, open the web vault"), "{harbor}");
        let both = said(&["Acme Dental", "Harbor Print Co."]);
        assert!(both.contains("Acme Dental and Harbor Print Co. require it, so you set it up again first."), "{both}");
        let link = said(&["https://evil.example"]);
        assert!(link.contains("Your organization requires it, so you set it up again first."), "{link}");
        assert!(!link.contains("evil"), "{link}");
    }

    /// A delete an organization's only owner asked for: every email about it
    /// says the account stays, which organizations keep it, what to do, and
    /// who to ask, and none says it will be deleted.
    #[test]
    fn an_only_owners_delete_never_promises_it() {
        let at = chrono::NaiveDate::from_ymd_opt(2026, 12, 24).unwrap().and_hms_opt(10, 41, 0).unwrap();
        let ends = at + chrono::TimeDelta::days(7);
        let nowhere = |_: &str| MailLocation {
            location: None,
            database: false,
            source: None,
            source_url: None,
        };
        let words = |notice: &RecoveryNotice<'_>| {
            let (subject, _, text) = recovery_notice_text(notice, &nowhere).unwrap();
            (subject, text)
        };
        let names = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
        for (orgs, whose, first) in [
            (names(&["Harbor Print Co"]), "Harbor Print Co", "make someone else an owner or delete Harbor Print Co"),
            (
                names(&["Harbor Print Co", "Lopez Family"]),
                "Harbor Print Co and Lopez Family",
                "make someone else an owner of each or delete them",
            ),
            (names(&["A", "B", "C"]), "A, B, and C", "make someone else an owner of each or delete them"),
        ] {
            let started = RecoveryNotice::DeleteStarted {
                ip: "203.0.113.7",
                at: &at,
                ends: &ends,
                cancel_token: "cancel-token",
                only_owner_of: &orgs,
            };
            let reminder = RecoveryNotice::Reminder {
                kind: RequestKind::Delete,
                device: None,
                ends: &ends,
                cancel_token: "cancel-token",
                ends_two_step: false,
                only_owner_of: &orgs,
            };
            for (notice, subject) in [
                (started, "Someone asked to delete your PassBundle account"),
                (reminder, "Your PassBundle account won't be deleted tomorrow"),
            ] {
                let (said, text) = words(&notice);
                assert_eq!(said, subject);
                let stays = format!("You're the only owner of {whose}, so it won't be deleted on ");
                assert!(text.contains(&stays) && text.contains(&format!(" unless you first {first}.")), "{text}");
                assert!(!text.contains("will be deleted"), "{text}");
                assert!(text.contains("Keep my account: "), "{text}");
            }
            let (_, text) = words(&RecoveryNotice::NotDeleted {
                only_owner_of: &orgs,
            });
            assert!(
                text.contains(&format!(
                    "Your account wasn't deleted, because you're the only owner of {whose}. To delete it, first {first}, then ask again."
                )),
                "{text}"
            );
            for notice in [
                &RecoveryNotice::NotDeleted {
                    only_owner_of: &orgs,
                },
                &RecoveryNotice::DeleteStarted {
                    ip: "203.0.113.7",
                    at: &at,
                    ends: &ends,
                    cancel_token: "cancel-token",
                    only_owner_of: &orgs,
                },
            ] {
                let (_, text) = words(notice);
                assert!(
                    text.contains("If you can't sign in to do that, ask the people who run PassBundle, at "),
                    "{text}"
                );
            }
        }
    }

    /// Where a new device's sign-in comes from, in its emails: the place
    /// with the database's credit; "Unknown location" for an address the
    /// database can't place; and without a location database, the address
    /// alone (DESIGN.md, "Where a sign-in comes from").
    /// A sentence that ends in a company's or a person's name has one period,
    /// also when the name ends in one ("Harbor Print Co.").
    #[test]
    fn a_sentence_that_ends_in_a_name_has_one_period() {
        let one_period = |body: &str, sentence: &str| {
            // As it's read: no tags, and none of the text's asterisks.
            let read = regex::Regex::new(r"<[^>]+>|\*").unwrap().replace_all(body, "").into_owned();
            assert!(read.contains(sentence), "no {sentence:?} in {read}");
            assert!(!read.contains(&format!("{sentence}.")), "two periods: {read}");
        };
        for (name, end) in [("Harbor Print Co.", "Harbor Print Co."), ("Acme Dental", "Acme Dental.")] {
            for (template, before) in [
                ("email/invite_accepted", "has accepted your invitation to join "),
                ("email/invite_confirmed", "you have been confirmed as a user of "),
                ("email/keykeeper_member_joined", "accepted your invitation and joined "),
                ("email/send_emergency_access_invite", "invited to become an emergency contact for "),
                ("email/emergency_access_invite_confirmed", "confirmed as an emergency access contact for "),
            ] {
                let data = json!({
                    "url": "https://vault.example.test",
                    "img_src": "",
                    "email": "ana@harbor.test",
                    "org_name": name,
                    "grantor_name": name,
                    "install": false,
                    "provider": false,
                    "link": false,
                    "approve": false,
                });
                let (_, html, text) = get_text(template, data).unwrap();
                for body in [&html, &text] {
                    one_period(body, &format!("{before}{end}"));
                }
            }

            let at = chrono::NaiveDate::from_ymd_opt(2026, 12, 24).unwrap().and_hms_opt(10, 41, 0).unwrap();
            let nowhere = |_: &str| MailLocation {
                location: None,
                database: false,
                source: None,
                source_url: None,
            };
            let orgs = [name.to_owned()];
            for (notice, before) in [
                (
                    RecoveryNotice::DeleteStarted {
                        ip: "203.0.113.7",
                        at: &at,
                        ends: &at,
                        cancel_token: "cancel-token",
                        only_owner_of: &orgs,
                    },
                    "make someone else an owner or delete ",
                ),
                (
                    RecoveryNotice::Reminder {
                        kind: RequestKind::Delete,
                        device: None,
                        ends: &at,
                        cancel_token: "cancel-token",
                        ends_two_step: false,
                        only_owner_of: &orgs,
                    },
                    "make someone else an owner or delete ",
                ),
                (
                    RecoveryNotice::NotDeleted {
                        only_owner_of: &orgs,
                    },
                    "because you're the only owner of ",
                ),
            ] {
                let (_, _, text) = recovery_notice_text(&notice, &nowhere).unwrap();
                one_period(&text, &format!("{before}{end}"));
            }
        }
    }

    #[test]
    fn a_new_device_email_shows_where_only_with_a_location_database() {
        use crate::keykeeper_location::{shown_from, tests::TestFile};
        let file = TestFile::new("mail");
        let missing = file.path().with_file_name("missing.mmdb");

        let placed = mail_location(shown_from(file.path(), "203.0.113.7"));
        assert_eq!(
            placed,
            MailLocation {
                location: Some("Berlin, Germany".into()),
                database: true,
                source: Some("IP Geolocation by DB-IP".into()),
                source_url: Some("https://db-ip.com".into()),
            }
        );
        let unplaced = mail_location(shown_from(file.path(), "10.1.2.3"));
        assert_eq!(
            unplaced,
            MailLocation {
                location: None,
                database: true,
                source: None,
                source_url: None,
            }
        );
        let without = mail_location(shown_from(&missing, "203.0.113.7"));
        assert_eq!(
            without,
            MailLocation {
                location: None,
                database: false,
                source: None,
                source_url: None,
            }
        );

        let dt = chrono::NaiveDate::from_ymd_opt(2026, 11, 19).unwrap().and_hms_opt(12, 0, 0).unwrap();
        let mails = || {
            [
                NewDeviceMail::Code("12345678"),
                NewDeviceMail::Denied {
                    wrong_number: true,
                },
                NewDeviceMail::Waiting {
                    email_after: &dt,
                },
            ]
        };
        for mail in mails() {
            let place = mail_location(shown_from(file.path(), "203.0.113.7"));
            let (_, html, text) =
                new_device_check_text(mail, "Web vault in Firefox", "203.0.113.7", &dt, &place).unwrap();
            assert!(text.contains("* Where: Berlin, Germany (address 203.0.113.7)"), "{text}");
            assert!(text.contains("IP Geolocation by DB-IP (https://db-ip.com)"), "{text}");
            assert!(html.contains("<b>Where:</b> Berlin, Germany (address 203.0.113.7)"), "{html}");
            assert!(html.contains(r#"<a href="https://db-ip.com">IP Geolocation by DB-IP</a>"#), "{html}");
            assert!(!text.contains("* Address:"), "{text}");
        }
        for mail in mails() {
            let place = mail_location(shown_from(file.path(), "10.1.2.3"));
            let (_, html, text) = new_device_check_text(mail, "Web vault in Firefox", "10.1.2.3", &dt, &place).unwrap();
            assert!(text.contains("* Where: Unknown location (address 10.1.2.3)"), "{text}");
            assert!(html.contains("<b>Where:</b> Unknown location (address 10.1.2.3)"), "{html}");
            for body in [&text, &html] {
                assert!(!body.contains("DB-IP"), "{body}");
            }
        }
        for mail in mails() {
            let place = mail_location(shown_from(&missing, "203.0.113.7"));
            let (_, html, text) =
                new_device_check_text(mail, "Web vault in Firefox", "203.0.113.7", &dt, &place).unwrap();
            assert!(text.contains("* Address: 203.0.113.7"), "{text}");
            assert!(html.contains("<b>Address:</b> 203.0.113.7"), "{html}");
            for body in [&text, &html] {
                assert!(!body.contains("Where:"), "{body}");
                assert!(!body.contains("Unknown location"), "{body}");
                assert!(!body.contains("DB-IP"), "{body}");
            }
        }
    }
}
