use std::{env, sync::LazyLock};

use reqwest::Method;
use rocket::{
    Catcher, Route,
    form::Form,
    http::{Cookie, CookieJar, MediaType, SameSite, Status},
    request::{FromRequest, Outcome, Request},
    response::{Redirect, Responder, content::RawHtml as Html},
    serde::json::Json,
};
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::{
    CONFIG, VERSION,
    api::{
        ApiResult, EmptyResult, JsonResult, Notify,
        core::{keykeeper_plans::plan_changed, log_event},
        push_logout_to_relay, unregister_push_device,
    },
    auth::{ClientIp, Secure, decode_admin, encode_jwt, generate_admin_claims},
    config::ConfigBuilder,
    db::{
        ACTIVE_DB_TYPE, DbConn, DbConnType, backup_sqlite, get_sql_server_version,
        models::{
            Attachment, Billed, Cipher, Collection, Device, Event, EventType, FreeWhy, Group, Invitation, Membership,
            MembershipId, MembershipType, OrgPolicy, Organization, OrganizationId, Perk, PerkCode, PerkKind, Plan,
            PlanName, PlanOwner, PlanState, PlanWrite, ReferralReport, SetBy, SsoUser, Standing, User, UserId,
            perks_overview, plan_at, set_referral_rate,
        },
    },
    error::{Error, MapResult},
    http_client::make_http_request,
    mail,
    sso::FAKE_SSO_IDENTIFIER,
    util::{
        FeatureFlagFilter, NumberOrString, container_base_image, format_naive_datetime_local, get_active_web_release,
        get_display_size, is_running_in_container, parse_experimental_client_feature_flags,
    },
};

pub fn routes() -> Vec<Route> {
    if !CONFIG.disable_admin_token() && !CONFIG.is_admin_token_set() {
        return routes![admin_disabled];
    }
    admin_routes()
}

/// Every route of the admin page, when it's on.
fn admin_routes() -> Vec<Route> {
    routes![
        get_users_json,
        get_user_json,
        get_user_by_mail_json,
        post_admin_login,
        admin_page,
        admin_page_login,
        invite_user,
        logout,
        delete_user,
        delete_sso_user,
        deauth_user,
        disable_user,
        enable_user,
        update_membership_type,
        update_revision_users,
        post_config,
        delete_config,
        backup_db,
        test_smtp,
        users_overview,
        organizations_overview,
        sites_overview,
        approve_site_fix,
        get_plan,
        post_plan,
        remove_plan,
        perks_page,
        get_perks,
        post_perk_code,
        switch_perk_code,
        grant_perk,
        remove_perk,
        set_referral_share,
        referral_tree,
        referral_report,
        referral_report_csv,
        delete_organization,
        diagnostics,
        get_diagnostics_config,
        resend_user_invite,
        get_diagnostics_http,
    ]
}

pub fn catchers() -> Vec<Catcher> {
    if !CONFIG.disable_admin_token() && !CONFIG.is_admin_token_set() {
        catchers![]
    } else {
        catchers![admin_login]
    }
}

static DB_TYPE: LazyLock<&str> = LazyLock::new(|| match ACTIVE_DB_TYPE.get() {
    #[cfg(mysql)]
    Some(DbConnType::Mysql) => "MySQL",
    #[cfg(postgresql)]
    Some(DbConnType::Postgresql) => "PostgreSQL",
    #[cfg(sqlite)]
    Some(DbConnType::Sqlite) => "SQLite",
    _ => "Unknown",
});

#[cfg(sqlite)]
static CAN_BACKUP: LazyLock<bool> = LazyLock::new(|| ACTIVE_DB_TYPE.get().is_some_and(|t| *t == DbConnType::Sqlite));
#[cfg(not(sqlite))]
static CAN_BACKUP: LazyLock<bool> = LazyLock::new(|| false);

#[get("/")]
fn admin_disabled() -> &'static str {
    "The admin panel is disabled, please configure the 'ADMIN_TOKEN' variable to enable it"
}

const COOKIE_NAME: &str = "VW_ADMIN";
const ADMIN_PATH: &str = "/admin";
const DT_FMT: &str = "%Y-%m-%d %H:%M:%S %Z";

const BASE_TEMPLATE: &str = "admin/base";

const ACTING_ADMIN_USER: &str = "vaultwarden-admin-00000-000000000000";
pub const FAKE_ADMIN_UUID: &str = "00000000-0000-0000-0000-000000000000";

fn admin_path() -> String {
    format!("{}{ADMIN_PATH}", CONFIG.domain_path())
}

#[derive(Debug)]
struct IpHeader(Option<String>);

#[rocket::async_trait]
impl<'r> FromRequest<'r> for IpHeader {
    type Error = ();

    async fn from_request(req: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        if req.headers().get_one(&CONFIG.ip_header()).is_some() {
            Outcome::Success(IpHeader(Some(CONFIG.ip_header())))
        } else if req.headers().get_one("X-Client-IP").is_some() {
            Outcome::Success(IpHeader(Some(String::from("X-Client-IP"))))
        } else if req.headers().get_one("X-Real-IP").is_some() {
            Outcome::Success(IpHeader(Some(String::from("X-Real-IP"))))
        } else if req.headers().get_one("X-Forwarded-For").is_some() {
            Outcome::Success(IpHeader(Some(String::from("X-Forwarded-For"))))
        } else {
            Outcome::Success(IpHeader(None))
        }
    }
}

fn admin_url() -> String {
    format!("{}{}", CONFIG.domain_origin(), admin_path())
}

#[derive(Responder)]
enum AdminResponse {
    #[response(status = 200)]
    Ok(ApiResult<Html<String>>),
    #[response(status = 401)]
    Unauthorized(ApiResult<Html<String>>),
    #[response(status = 429)]
    TooManyRequests(ApiResult<Html<String>>),
}

#[catch(401)]
fn admin_login(request: &Request<'_>) -> ApiResult<Html<String>> {
    if request.format() == Some(&MediaType::JSON) {
        err_code!("Authorization failed.", Status::Unauthorized.code);
    }
    let redirect = request.segments::<std::path::PathBuf>(0..).unwrap_or_default().display().to_string();
    render_admin_login(None, Some(&redirect))
}

fn render_admin_login(msg: Option<&str>, redirect: Option<&str>) -> ApiResult<Html<String>> {
    // If there is an error, show it
    let msg = msg.map(|msg| format!("Error: {msg}"));
    let json = json!({
        "page_content": "admin/login",
        "error": msg,
        "redirect": redirect,
        "urlpath": CONFIG.domain_path()
    });

    // Return the page
    let text = CONFIG.render_template(BASE_TEMPLATE, &json)?;
    Ok(Html(text))
}

#[derive(FromForm)]
struct LoginForm {
    token: String,
    redirect: Option<String>,
}

#[post("/", format = "application/x-www-form-urlencoded", data = "<data>")]
fn post_admin_login(
    data: Form<LoginForm>,
    cookies: &CookieJar<'_>,
    ip: ClientIp,
    secure: Secure,
) -> Result<Redirect, AdminResponse> {
    let data = data.into_inner();
    let redirect = data.redirect;

    if crate::ratelimit::check_limit_admin(&ip.ip).is_err() {
        return Err(AdminResponse::TooManyRequests(render_admin_login(
            Some("Too many requests, try again later."),
            redirect.as_deref(),
        )));
    }

    // If the token is invalid, redirect to login page
    if validate_token(&data.token) {
        // If the token received is valid, generate JWT and save it as a cookie
        let claims = match generate_admin_claims() {
            Ok(claims) => claims,
            Err(e) => return Err(AdminResponse::Ok(render_admin_login(Some(e.message()), redirect.as_deref()))),
        };
        let jwt = encode_jwt(&claims);

        let cookie = Cookie::build((COOKIE_NAME, jwt))
            .path(admin_path())
            .max_age(time::Duration::minutes(i64::from(CONFIG.admin_session_lifetime())))
            .same_site(SameSite::Strict)
            .http_only(true)
            .secure(secure.https);

        cookies.add(cookie);
        if let Some(redirect) = redirect {
            Ok(Redirect::to(format!("{}{redirect}", admin_path())))
        } else {
            Err(AdminResponse::Ok(render_admin_page()))
        }
    } else {
        error!("Invalid admin token. IP: {}", ip.ip);
        Err(AdminResponse::Unauthorized(render_admin_login(
            Some("Invalid admin token, please try again."),
            redirect.as_deref(),
        )))
    }
}

fn validate_token(token: &str) -> bool {
    match CONFIG.admin_token().as_ref() {
        None => false,
        Some(t) if t.starts_with("$argon2") => {
            use argon2::password_hash::PasswordVerifier;
            match argon2::password_hash::phc::PasswordHash::new(t) {
                Ok(h) => {
                    // NOTE: hash params from `ADMIN_TOKEN` are used instead of what is configured in the `Argon2` instance.
                    argon2::Argon2::default().verify_password(token.trim().as_ref(), &h).is_ok()
                }
                Err(e) => {
                    error!("The configured Argon2 PHC in `ADMIN_TOKEN` is invalid: {e}");
                    false
                }
            }
        }
        Some(t) => crate::crypto::ct_eq(t.trim(), token.trim()),
    }
}

#[derive(Serialize)]
struct AdminTemplateData {
    page_content: String,
    page_data: Option<Value>,
    logged_in: bool,
    urlpath: String,
    sso_enabled: bool,
    /// Keykeeper: what's off while email isn't set up, at the top of every
    /// page (DESIGN.md, "A server that sends no email").
    email_not_set_up: Option<&'static str>,
}

impl AdminTemplateData {
    fn new(page_content: &str, page_data: Value) -> Self {
        Self {
            page_content: String::from(page_content),
            page_data: Some(page_data),
            logged_in: true,
            urlpath: CONFIG.domain_path(),
            sso_enabled: CONFIG.sso_enabled(),
            email_not_set_up: (!CONFIG.mail_enabled())
                .then_some(crate::api::core::keykeeper_recovery::EMAIL_NOT_SET_UP),
        }
    }

    fn render(self) -> Result<String, Error> {
        CONFIG.render_template(BASE_TEMPLATE, &self)
    }
}

fn render_admin_page() -> ApiResult<Html<String>> {
    let settings_json = json!({
        "config": CONFIG.prepare_json(),
        "can_backup": *CAN_BACKUP,
    });
    let text = AdminTemplateData::new("admin/settings", settings_json).render()?;
    Ok(Html(text))
}

#[get("/")]
fn admin_page(_token: AdminToken) -> ApiResult<Html<String>> {
    render_admin_page()
}

#[get("/", rank = 2)]
fn admin_page_login() -> ApiResult<Html<String>> {
    render_admin_login(None, None)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InviteData {
    email: String,
}

async fn get_user_or_404(user_id: &UserId, conn: &DbConn) -> ApiResult<User> {
    if let Some(user) = User::find_by_uuid(user_id, conn).await {
        Ok(user)
    } else {
        err_code!("User doesn't exist", Status::NotFound.code);
    }
}

#[post("/invite", format = "application/json", data = "<data>")]
async fn invite_user(data: Json<InviteData>, _token: AdminToken, conn: DbConn) -> JsonResult {
    async fn generate_invite(user: &User, conn: &DbConn) -> EmptyResult {
        if CONFIG.mail_enabled() {
            let org_id: OrganizationId = if CONFIG.sso_enabled() {
                FAKE_SSO_IDENTIFIER.into()
            } else {
                FAKE_ADMIN_UUID.into()
            };
            let member_id: MembershipId = FAKE_ADMIN_UUID.to_owned().into();
            // Keykeeper: a server invitation, not an organization's: the server's lifetime.
            let hours = i64::from(CONFIG.invitation_expiration_hours());
            mail::send_invite(user, org_id, member_id, &CONFIG.invitation_org_name(), None, hours, false).await
        } else {
            let invitation = Invitation::new(&user.email);
            invitation.save(conn).await
        }
    }

    let data: InviteData = data.into_inner();
    if User::find_by_mail(&data.email, &conn).await.is_some() {
        err_code!("User already exists", Status::Conflict.code)
    }

    let mut user = User::new(&data.email, None);

    generate_invite(&user, &conn).await.map_err(|e| e.with_code(Status::InternalServerError.code))?;
    user.create(&conn).await.map_err(|e| e.with_code(Status::InternalServerError.code))?;

    Ok(Json(user.to_json(&conn).await))
}

#[post("/test/smtp", format = "application/json", data = "<data>")]
async fn test_smtp(data: Json<InviteData>, _token: AdminToken) -> EmptyResult {
    let data: InviteData = data.into_inner();

    if CONFIG.mail_enabled() {
        mail::send_test(&data.email).await
    } else {
        err!("Mail is not enabled")
    }
}

#[get("/logout")]
fn logout(cookies: &CookieJar<'_>) -> Redirect {
    cookies.remove(Cookie::build(COOKIE_NAME).path(admin_path()));
    Redirect::to(admin_path())
}

#[get("/users")]
async fn get_users_json(_token: AdminToken, conn: DbConn) -> Json<Value> {
    let users = User::get_all(&conn).await;
    let mut users_json = Vec::with_capacity(users.len());
    for (u, _) in users {
        let mut usr = u.to_json(&conn).await;
        usr["userEnabled"] = json!(u.enabled);
        usr["createdAt"] = json!(format_naive_datetime_local(&u.created_at, DT_FMT));
        usr["lastActive"] = match u.last_active(&conn).await {
            Some(dt) => json!(format_naive_datetime_local(&dt, DT_FMT)),
            None => json!(None::<String>),
        };
        users_json.push(usr);
    }

    Json(Value::Array(users_json))
}

#[get("/users/overview")]
async fn users_overview(_token: AdminToken, conn: DbConn) -> ApiResult<Html<String>> {
    let users = User::get_all(&conn).await;
    let mut users_json = Vec::with_capacity(users.len());
    for (u, sso_u) in users {
        let mut usr = u.to_json(&conn).await;
        usr["cipher_count"] = json!(Cipher::count_owned_by_user(&u.uuid, &conn).await);
        usr["attachment_count"] = json!(Attachment::count_by_user(&u.uuid, &conn).await);
        usr["attachment_size"] = json!(get_display_size(Attachment::size_by_user(&u.uuid, &conn).await));
        usr["user_enabled"] = json!(u.enabled);
        usr["created_at"] = json!(format_naive_datetime_local(&u.created_at, DT_FMT));
        usr["last_active"] = match u.last_active(&conn).await {
            Some(dt) => json!(format_naive_datetime_local(&dt, DT_FMT)),
            None => json!("Never"),
        };

        usr["sso_identifier"] = json!(sso_u.map_or(String::new(), |u| u.identifier.to_string()));

        users_json.push(usr);
    }

    let text = AdminTemplateData::new("admin/users", json!(users_json)).render()?;
    Ok(Html(text))
}

/// Keykeeper: the sites people reported problems with and the fixes they
/// shared, newest first: the private list of what needs work. See DESIGN.md,
/// "Site fixes (opt-in)".
#[get("/sites/overview")]
async fn sites_overview(_token: AdminToken, conn: DbConn) -> ApiResult<Html<String>> {
    use crate::db::models::{SiteFix, SiteProblem};
    let data = json!({
        "threshold": CONFIG.site_fix_reporters(),
        "need_approval": CONFIG.site_fixes_need_approval(),
        "problems": SiteProblem::recent(&conn).await,
        "fixes": SiteFix::all(&conn).await,
    });
    let text = AdminTemplateData::new("admin/sites", data).render()?;
    Ok(Html(text))
}

#[derive(Deserialize)]
struct SiteFixApproval {
    approved: bool,
}

/// Keykeeper: approves a shared fix, or takes the approval back. With
/// SITE_FIXES_NEED_APPROVAL on, a fix fills for everyone only once it's
/// approved here, as well as sent by enough people.
#[post("/sites/fixes/<fix_id>/approval", format = "application/json", data = "<data>")]
async fn approve_site_fix(fix_id: &str, data: Json<SiteFixApproval>, _token: AdminToken, conn: DbConn) -> EmptyResult {
    if !crate::db::models::SiteFix::set_approved(fix_id, data.approved, &conn).await? {
        err_code!("Site fix not found", Status::NotFound.code)
    }
    Ok(())
}

/// Keykeeper: what the operator sets on a plan (DESIGN.md, "Plans and
/// billing"). The rest of a row is the server's or a provider's.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PlanData {
    /// `premium` for a person, `families` or `business` for an organization,
    /// `msp` for an MSP.
    plan: String,
    /// Nothing has to be paid before then, and why: `trial` or `offer`.
    free_until: Option<String>,
    free_why: Option<String>,
    /// `none`, `until` (good through the moment in `until`), or `open`.
    standing: String,
    until: Option<String>,
    renews: bool,
    /// `prepaid`, `by_the_day`, or `by_hand`, which is what's meant when it's
    /// left out.
    billed: Option<String>,
}

impl PlanData {
    fn into_write(self) -> Result<PlanWrite, &'static str> {
        fn date(value: Option<String>, problem: &'static str) -> Result<Option<chrono::NaiveDateTime>, &'static str> {
            match value {
                Some(value) => crate::util::parse_date(&value).map(Some).ok_or(problem),
                None => Ok(None),
            }
        }
        Ok(PlanWrite {
            plan: PlanName::parse(&self.plan).ok_or("plan is premium, families, business, or msp")?,
            free_until: date(self.free_until, "freeUntil is a date and time, like 2027-01-31T00:00:00Z")?,
            free_why: match self.free_why.as_deref() {
                Some(why) => Some(FreeWhy::parse(why).ok_or("freeWhy is trial or offer")?),
                None => None,
            },
            standing: Standing::parse(&self.standing).ok_or("standing is none, until, or open")?,
            until: date(self.until, "until is a date and time, like 2027-01-31T00:00:00Z")?,
            renews: self.renews,
            billed: match self.billed.as_deref() {
                Some(billed) => Billed::parse(billed).ok_or("billed is prepaid, by_the_day, or by_hand")?,
                None => Billed::ByHand,
            },
        })
    }
}

/// Whose plan a path names: `users`, `organizations`, or `msps`, and an id.
fn plan_owner(kind: &str, id: &str) -> ApiResult<PlanOwner> {
    let Some(whose) = PlanOwner::parse(kind, id) else {
        err_code!("Plan not found", Status::NotFound.code)
    };
    Ok(whose)
}

/// A plan as the operator reads it: the owner's own row, and what applies to
/// it now, which for an MSP's client is the MSP's pool.
async fn plan_for_operator(whose: &PlanOwner, conn: &DbConn) -> JsonResult {
    let row = Plan::find(whose, conn).await?;
    let now = plan_at(whose, None, chrono::Utc::now().naive_utc(), conn).await?;
    Ok(Json(json!({
        "enforced": CONFIG.plans_enforced(),
        "plan": row.map(|row| row.to_json()),
        "state": now.state.map(PlanState::as_str),
        "coveredBy": now.covered_by.map(|(id, name)| json!({ "id": id, "name": name })),
    })))
}

/// Keykeeper: a person's, an organization's, or an MSP's plan, for the
/// operator. Like every route of the admin page, it exists only while the
/// page is on, and takes the page's sign-in (`AdminToken`).
#[get("/plans/<kind>/<id>")]
async fn get_plan(kind: &str, id: &str, _token: AdminToken, conn: DbConn) -> JsonResult {
    let whose = plan_owner(kind, id)?;
    if !Plan::owner_exists(&whose, &conn).await? {
        err_code!("Plan not found", Status::NotFound.code)
    }
    plan_for_operator(&whose, &conn).await
}

/// Keykeeper: the operator sets a plan by hand, for what no provider says:
/// the first-MSPs offer, a customer who pays by bank transfer, a goodwill
/// extension. This and `remove_plan` are the only routes that write a plan,
/// and only the admin page's sign-in (`AdminToken`) reaches them. Each change
/// is logged with the old and new values, and the people it reaches are told
/// to sync.
#[post("/plans/<kind>/<id>", format = "application/json", data = "<data>")]
async fn post_plan(
    kind: &str,
    id: &str,
    data: Json<PlanData>,
    token: AdminToken,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    let whose = plan_owner(kind, id)?;
    let write = match data.into_inner().into_write() {
        Ok(write) => write,
        Err(problem) => err!(problem),
    };
    if let Some(problem) = write.refusal(&whose) {
        err!(problem)
    }
    let Some((old, new)) = Plan::set(&whose, write, SetBy::Operator, &conn).await? else {
        err_code!("Plan not found", Status::NotFound.code)
    };
    info!(
        "The operator set the plan of {whose}. IP: {}. Before: {}. Now: {}.",
        token.ip.ip,
        old.map_or(Value::Null, |old| old.to_json()),
        new.to_json()
    );
    plan_changed(&whose, &conn, nt).await;
    plan_for_operator(&whose, &conn).await
}

/// Keykeeper: the operator removes a plan's row, such as one set by mistake.
/// A person is then on Free, and an organization or an MSP has no plan.
#[post("/plans/<kind>/<id>/remove", format = "application/json")]
async fn remove_plan(kind: &str, id: &str, token: AdminToken, conn: DbConn, nt: Notify<'_>) -> EmptyResult {
    let whose = plan_owner(kind, id)?;
    let Some(old) = Plan::remove(&whose, &conn).await? else {
        err_code!("Plan not found", Status::NotFound.code)
    };
    info!("The operator removed the plan of {whose}. IP: {}. Before: {}. Now: null.", token.ip.ip, old.to_json());
    plan_changed(&whose, &conn, nt).await;
    Ok(())
}

// Keykeeper: the owner's page for perks, perk codes, referral trees, and the
// month's referral report (DESIGN.md, "Perks, referral codes and the price
// lock"). Like every route of the admin page, each exists only while the page
// is on and takes its sign-in (`AdminToken`), and every change is logged with
// what changed.

/// The page.
#[get("/perks/overview")]
async fn perks_page(_token: AdminToken, conn: DbConn) -> ApiResult<Html<String>> {
    let mut data = perks_overview(&conn).await?;
    data["month"] = Value::from(chrono::Utc::now().format("%Y-%m").to_string());
    data["enforced"] = Value::from(CONFIG.plans_enforced());
    let text = AdminTemplateData::new("admin/perks", data).render()?;
    Ok(Html(text))
}

/// The codes, the perks, and the share new referrals get, as JSON.
#[get("/perks")]
async fn get_perks(_token: AdminToken, conn: DbConn) -> JsonResult {
    Ok(Json(perks_overview(&conn).await?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PerkCodeData {
    code: String,
    /// `premium`, `families`, or `priceLock`.
    perk: String,
    use_limit: i64,
    note: Option<String>,
}

/// Makes a perk code.
#[post("/perks/codes", format = "application/json", data = "<data>")]
async fn post_perk_code(data: Json<PerkCodeData>, token: AdminToken, conn: DbConn) -> JsonResult {
    let data = data.into_inner();
    let Some(kind) = PerkKind::parse(&data.perk) else {
        err!("perk is premium, families, or priceLock")
    };
    let made = match PerkCode::create(&data.code, kind, data.use_limit, data.note, &conn).await? {
        Ok(made) => made,
        Err(problem) => err!(problem),
    };
    info!("The operator made the perk code {}: {}. IP: {}.", made.code, made.to_json(), token.ip.ip);
    Ok(Json(made.to_json()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SwitchData {
    on: bool,
}

/// Switches a perk code off, or on again.
#[post("/perks/codes/<code>/switch", format = "application/json", data = "<data>")]
async fn switch_perk_code(code: &str, data: Json<SwitchData>, token: AdminToken, conn: DbConn) -> JsonResult {
    let Some((was_on, now)) = PerkCode::switch(code, data.on, &conn).await? else {
        err_code!("Code not found", Status::NotFound.code)
    };
    info!(
        "The operator switched the perk code {} {}. Before: {}. IP: {}.",
        now.code,
        if now.enabled {
            "on"
        } else {
            "off"
        },
        if was_on {
            "on"
        } else {
            "off"
        },
        token.ip.ip
    );
    Ok(Json(now.to_json()))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GrantData {
    /// Whose: an account by email, or an organization or an MSP by id.
    email: Option<String>,
    organization: Option<String>,
    msp: Option<String>,
    /// `premium`, `families`, or `priceLock`.
    perk: String,
    /// None: for life.
    ends_at: Option<String>,
    note: Option<String>,
}

/// Whose perk a request names: one of an account's email, an organization's
/// id, or an MSP's id. 404 for nobody.
async fn perk_holder(
    email: Option<String>,
    organization: Option<String>,
    msp: Option<String>,
    conn: &DbConn,
) -> ApiResult<PlanOwner> {
    match (email, organization, msp) {
        (Some(email), None, None) => {
            let Some(user) = User::find_by_mail(email.trim(), conn).await else {
                err_code!("No account has that email", Status::NotFound.code)
            };
            Ok(PlanOwner::User(user.uuid))
        }
        (None, Some(org), None) => Ok(PlanOwner::Organization(org.into())),
        (None, None, Some(msp)) => Ok(PlanOwner::Msp(msp.into())),
        _ => err!("Name one account by email, or one organization or MSP by id"),
    }
}

/// Gives an account, an organization, or an MSP a perk by hand.
#[post("/perks/grant", format = "application/json", data = "<data>")]
async fn grant_perk(data: Json<GrantData>, token: AdminToken, conn: DbConn, nt: Notify<'_>) -> JsonResult {
    let data = data.into_inner();
    let holder = perk_holder(data.email, data.organization, data.msp, &conn).await?;
    let Some(kind) = PerkKind::parse(&data.perk) else {
        err!("perk is premium, families, or priceLock")
    };
    let ends_at = match data.ends_at.as_deref() {
        Some(written) => {
            let Some(when) = crate::util::parse_date(written) else {
                err!("endsAt is a date and time, like 2028-03-01T00:00:00Z")
            };
            Some(when)
        }
        None => None,
    };
    let perk = match Perk::grant(&holder, kind, ends_at, data.note, &conn).await? {
        Some(Ok(perk)) => perk,
        Some(Err(problem)) => err!(problem),
        None => err_code!("Not found", Status::NotFound.code),
    };
    info!(
        "The operator gave {holder} the perk {} (ends {}, covers {}). IP: {}.",
        perk.perk,
        perk.ends_at.map_or_else(|| "never".to_owned(), |date| crate::util::format_date(&date)),
        perk.covers_org.as_ref().map_or_else(|| "no family".to_owned(), ToString::to_string),
        token.ip.ip
    );
    plan_changed(&holder, &conn, nt).await;
    if let Some(family) = &perk.covers_org {
        plan_changed(&PlanOwner::Organization(family.clone()), &conn, nt).await;
    }
    Ok(Json(json!({ "id": perk.uuid })))
}

/// Removes a perk. The plan it made paid goes back to its own row, with the
/// usual notices and grace.
#[post("/perks/<id>/remove", format = "application/json")]
async fn remove_perk(id: &str, token: AdminToken, conn: DbConn, nt: Notify<'_>) -> EmptyResult {
    let Some((perk, gave)) = Perk::remove(id, SetBy::Operator, &conn).await? else {
        err_code!("Perk not found", Status::NotFound.code)
    };
    let holder = perk.holder();
    info!(
        "The operator removed the perk {} of {} (from {}, given {}). IP: {}.",
        perk.perk,
        holder.as_ref().map_or_else(|| "nobody".to_owned(), ToString::to_string),
        perk.code.as_deref().unwrap_or(&perk.source),
        crate::util::format_date(&perk.granted_at),
        token.ip.ip
    );
    if let Some(holder) = &holder {
        plan_changed(holder, &conn, nt).await;
    }
    if let Some(gave) = gave.filter(|gave| Some(gave) != holder.as_ref()) {
        plan_changed(&gave, &conn, nt).await;
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ShareData {
    share_percent: i32,
}

/// Changes the share new referrals get. Referrals recorded before keep theirs.
#[post("/perks/referral-share", format = "application/json", data = "<data>")]
async fn set_referral_share(data: Json<ShareData>, token: AdminToken, conn: DbConn) -> JsonResult {
    let before = match set_referral_rate(data.share_percent, &conn).await? {
        Ok(before) => before,
        Err(problem) => err!(problem),
    };
    info!(
        "The operator changed the share new referrals get from {before}% to {}%. IP: {}.",
        data.share_percent, token.ip.ip
    );
    Ok(Json(json!({ "sharePercent": data.share_percent })))
}

/// Who an account (by email), an organization, or an MSP brought in, and who
/// those people brought in.
#[get("/perks/tree?<email>&<organization>&<msp>")]
async fn referral_tree(
    email: Option<String>,
    organization: Option<String>,
    msp: Option<String>,
    _token: AdminToken,
    conn: DbConn,
) -> JsonResult {
    let root = perk_holder(email, organization, msp, &conn).await?;
    Ok(Json(crate::db::models::referral_tree(&root, &conn).await?))
}

async fn report_for(month: &str, conn: &DbConn) -> ApiResult<ReferralReport> {
    let Some(report) = ReferralReport::for_month(month, conn).await? else {
        err!("The month is written like 2027-03")
    };
    Ok(report)
}

/// The month's referral report (`YYYY-MM`).
#[get("/perks/report/<month>")]
async fn referral_report(month: &str, _token: AdminToken, conn: DbConn) -> JsonResult {
    Ok(Json(report_for(month, &conn).await?.to_json()))
}

/// A CSV file to download.
struct CsvFile {
    body: String,
    filename: String,
}

impl<'r> Responder<'r, 'static> for CsvFile {
    fn respond_to(self, request: &'r Request<'_>) -> rocket::response::Result<'static> {
        let mut response = (rocket::http::ContentType::CSV, self.body).respond_to(request)?;
        response.set_header(rocket::http::Header::new(
            "Content-Disposition",
            format!("attachment; filename=\"{}\"", self.filename),
        ));
        response.set_header(rocket::http::Header::new("Cache-Control", "no-store"));
        Ok(response)
    }
}

/// The same, as a CSV file.
#[get("/perks/report/<month>/csv")]
async fn referral_report_csv(month: &str, _token: AdminToken, conn: DbConn) -> ApiResult<CsvFile> {
    let report = report_for(month, &conn).await?;
    Ok(CsvFile {
        body: report.to_csv(),
        filename: format!("referrals-{}.csv", report.month),
    })
}

#[get("/users/by-mail/<mail>")]
async fn get_user_by_mail_json(mail: &str, _token: AdminToken, conn: DbConn) -> JsonResult {
    if let Some(u) = User::find_by_mail(mail, &conn).await {
        let mut usr = u.to_json(&conn).await;
        usr["userEnabled"] = json!(u.enabled);
        usr["createdAt"] = json!(format_naive_datetime_local(&u.created_at, DT_FMT));
        Ok(Json(usr))
    } else {
        err_code!("User doesn't exist", Status::NotFound.code);
    }
}

#[get("/users/<user_id>")]
async fn get_user_json(user_id: UserId, _token: AdminToken, conn: DbConn) -> JsonResult {
    let u = get_user_or_404(&user_id, &conn).await?;
    let mut usr = u.to_json(&conn).await;
    usr["userEnabled"] = json!(u.enabled);
    usr["createdAt"] = json!(format_naive_datetime_local(&u.created_at, DT_FMT));
    Ok(Json(usr))
}

#[post("/users/<user_id>/delete", format = "application/json")]
async fn delete_user(user_id: UserId, token: AdminToken, conn: DbConn, nt: Notify<'_>) -> EmptyResult {
    let user = get_user_or_404(&user_id, &conn).await?;

    // Get the membership records and push devices before deleting the actual user
    let memberships = Membership::find_any_state_by_user(&user_id, &conn).await;
    let has_push_device = CONFIG.push_enabled() && Device::check_user_has_push_device(&user_id, &conn).await;
    let res = user.delete(&conn).await;

    if res.is_ok() {
        nt.send_logout(&user, None, &conn).await;
        if has_push_device {
            push_logout_to_relay(&user, None);
        }
    }

    for membership in memberships {
        log_event(
            EventType::OrganizationUserDeleted,
            &membership.uuid,
            &membership.org_uuid,
            &ACTING_ADMIN_USER.into(),
            14, // Use UnknownBrowser type
            &token.ip.ip,
            &conn,
        )
        .await;
    }

    res
}

#[delete("/users/<user_id>/sso", format = "application/json")]
async fn delete_sso_user(user_id: UserId, token: AdminToken, conn: DbConn) -> EmptyResult {
    let memberships = Membership::find_any_state_by_user(&user_id, &conn).await;
    let res = SsoUser::delete(&user_id, &conn).await;

    for membership in memberships {
        log_event(
            EventType::OrganizationUserUnlinkedSso,
            &membership.uuid,
            &membership.org_uuid,
            &ACTING_ADMIN_USER.into(),
            14, // Use UnknownBrowser type
            &token.ip.ip,
            &conn,
        )
        .await;
    }

    res
}

#[post("/users/<user_id>/deauth", format = "application/json")]
async fn deauth_user(user_id: UserId, _token: AdminToken, conn: DbConn, nt: Notify<'_>) -> EmptyResult {
    let mut user = get_user_or_404(&user_id, &conn).await?;

    nt.send_logout(&user, None, &conn).await;

    if CONFIG.push_enabled() {
        for device in Device::find_push_devices_by_user(&user.uuid, &conn).await {
            match unregister_push_device(device.push_uuid.as_ref()).await {
                Ok(r) => r,
                Err(e) => error!("Unable to unregister devices from Bitwarden server: {e}"),
            }
        }
    }

    Device::delete_all_by_user(&user.uuid, &conn).await?;
    // Keykeeper: the new stamp by itself, with every session's end
    // (keykeeper_stale_saves).
    user.end_sessions_now(&conn).await
}

#[post("/users/<user_id>/disable", format = "application/json")]
async fn disable_user(user_id: UserId, _token: AdminToken, conn: DbConn, nt: Notify<'_>) -> EmptyResult {
    let mut user = get_user_or_404(&user_id, &conn).await?;
    // Keykeeper: saved only if the account is still as this read it
    // (keykeeper_stale_saves).
    let read = crate::db::models::Credentials::of(&user);
    user.reset_security_stamp(&conn).await?;
    user.enabled = false;

    // Keykeeper: a refused change signs nobody out.
    user.save_from(&read, &conn).await?;

    nt.send_logout(&user, None, &conn).await;

    Device::delete_all_by_user(&user.uuid, &conn).await
}

#[post("/users/<user_id>/enable", format = "application/json")]
async fn enable_user(user_id: UserId, _token: AdminToken, conn: DbConn) -> EmptyResult {
    let mut user = get_user_or_404(&user_id, &conn).await?;
    user.enabled = true;

    user.save(&conn).await
}

// Keykeeper: no "Remove 2FA" (upstream's POST /users/<id>/remove-2fa). Nobody
// who runs the server turns someone's two-step login off: someone who lost
// their second step uses their two-step recovery code, or the lost second
// step's own path, which waits and tells them (DESIGN.md, "A lost second
// step", in the meta repo).

#[post("/users/<user_id>/invite/resend", format = "application/json")]
async fn resend_user_invite(user_id: UserId, _token: AdminToken, conn: DbConn) -> EmptyResult {
    if let Some(user) = User::find_by_uuid(&user_id, &conn).await {
        //TODO: replace this with user.status check when it will be available (PR#3397)
        if !user.password_hash.is_empty() {
            err_code!("User already accepted invitation", Status::BadRequest.code);
        }

        if CONFIG.mail_enabled() {
            let org_id: OrganizationId = if CONFIG.sso_enabled() {
                FAKE_SSO_IDENTIFIER.into()
            } else {
                FAKE_ADMIN_UUID.into()
            };
            let member_id: MembershipId = FAKE_ADMIN_UUID.to_owned().into();
            // Keykeeper: a server invitation, not an organization's: the server's lifetime.
            let hours = i64::from(CONFIG.invitation_expiration_hours());
            mail::send_invite(&user, org_id, member_id, &CONFIG.invitation_org_name(), None, hours, false).await
        } else {
            Ok(())
        }
    } else {
        err_code!("User doesn't exist", Status::NotFound.code);
    }
}

#[derive(Debug, Deserialize)]
struct MembershipTypeData {
    user_type: NumberOrString,
    user_uuid: UserId,
    org_uuid: OrganizationId,
}

#[post("/users/org_type", format = "application/json", data = "<data>")]
async fn update_membership_type(data: Json<MembershipTypeData>, token: AdminToken, conn: DbConn) -> EmptyResult {
    let data: MembershipTypeData = data.into_inner();

    let Some(mut member_to_edit) = Membership::find_by_user_and_org(&data.user_uuid, &data.org_uuid, &conn).await
    else {
        err!("The specified user isn't member of the organization")
    };
    // Keykeeper: as read, for its save (keykeeper_stale_memberships).
    let read = crate::db::models::MemberRead::of(&member_to_edit, &conn).await?;

    let new_type = if let Some(new_type) = MembershipType::from_str(&data.user_type.into_string()) {
        new_type as i32
    } else {
        err!("Invalid type")
    };

    if member_to_edit.atype == MembershipType::Owner && new_type != MembershipType::Owner {
        // Removing owner permission, check that there is at least one other confirmed owner
        if Membership::count_confirmed_by_org_and_type(&data.org_uuid, MembershipType::Owner, &conn).await <= 1 {
            err!("Can't change the type of the last owner")
        }
    }

    // Keykeeper: a new role may bring them under two-step login for admins.
    let watch = crate::api::core::keykeeper_two_step::Watch::user(&member_to_edit.user_uuid, &conn).await?;
    member_to_edit.atype = new_type;
    // This check is also done at api::organizations::{accept_invite, _confirm_invite, _activate_member, edit_member}, update_membership_type
    OrgPolicy::check_user_allowed(&member_to_edit, "modify", &conn).await?;

    // Keykeeper: a new type here ends any custom role, as an edit in the
    // admin console would: both in one save, compared with what this read
    // (keykeeper_stale_memberships), and logged once it's saved.
    let edit = crate::db::models::MemberEdit {
        role: crate::db::models::RoleChange::Set(None),
        ..Default::default()
    };
    member_to_edit.save_edit(&read, &[crate::db::models::MemberColumn::Type], &edit, &conn).await?;

    log_event(
        EventType::OrganizationUserUpdated,
        &member_to_edit.uuid,
        &data.org_uuid,
        &ACTING_ADMIN_USER.into(),
        14, // Use UnknownBrowser type
        &token.ip.ip,
        &conn,
    )
    .await;

    watch.settle(&conn).await
}

#[post("/users/update_revision", format = "application/json")]
async fn update_revision_users(_token: AdminToken, conn: DbConn) -> EmptyResult {
    User::update_all_revisions(&conn).await
}

#[get("/organizations/overview")]
async fn organizations_overview(_token: AdminToken, conn: DbConn) -> ApiResult<Html<String>> {
    let organizations = Organization::get_all(&conn).await;
    let mut organizations_json = Vec::with_capacity(organizations.len());
    for o in organizations {
        let mut org = o.to_json();
        org["user_count"] = json!(Membership::count_by_org(&o.uuid, &conn).await);
        org["cipher_count"] = json!(Cipher::count_by_org(&o.uuid, &conn).await);
        org["collection_count"] = json!(Collection::count_by_org(&o.uuid, &conn).await);
        org["group_count"] = json!(Group::count_by_org(&o.uuid, &conn).await);
        org["event_count"] = json!(Event::count_by_org(&o.uuid, &conn).await);
        org["attachment_count"] = json!(Attachment::count_by_org(&o.uuid, &conn).await);
        org["attachment_size"] = json!(get_display_size(Attachment::size_by_org(&o.uuid, &conn).await));
        organizations_json.push(org);
    }

    let text = AdminTemplateData::new("admin/organizations", json!(organizations_json)).render()?;
    Ok(Html(text))
}

#[post("/organizations/<org_id>/delete", format = "application/json")]
async fn delete_organization(org_id: OrganizationId, _token: AdminToken, conn: DbConn) -> EmptyResult {
    let org = Organization::find_by_uuid(&org_id, &conn).await.map_res("Organization doesn't exist")?;
    org.delete(&conn).await
}

#[derive(Deserialize)]
struct GitRelease {
    tag_name: String,
}

#[derive(Deserialize)]
struct GitCommit {
    sha: String,
}

async fn get_json_api<T: DeserializeOwned>(url: &str) -> Result<T, Error> {
    Ok(make_http_request(Method::GET, url)?.send().await?.error_for_status()?.json::<T>().await?)
}

async fn get_text_api(url: &str) -> Result<String, Error> {
    Ok(make_http_request(Method::GET, url)?.send().await?.error_for_status()?.text().await?)
}

async fn has_http_access() -> bool {
    let Ok(req) = make_http_request(Method::HEAD, "https://github.com/dani-garcia/vaultwarden") else {
        return false;
    };
    match req.send().await {
        Ok(r) => r.status().is_success(),
        _ => false,
    }
}

use cached::macros::cached;
/// Cache this function to prevent API call rate limit. Github only allows 60 requests per hour, and we use 3 here already
/// It will cache this function for 600 seconds (10 minutes) which should prevent the exhaustion of the rate limit
/// Any cache will be lost if Vaultwarden is restarted
#[cached(ttl_secs = 600, sync_writes = "default")]
async fn get_release_info(has_http_access: bool) -> (String, String, String) {
    // If the HTTP Check failed, do not even attempt to check for new versions since we were not able to connect with github.com anyway.
    if has_http_access {
        (
            match get_json_api::<GitRelease>("https://api.github.com/repos/dani-garcia/vaultwarden/releases/latest")
                .await
            {
                Ok(r) => r.tag_name,
                _ => "-".to_owned(),
            },
            match get_json_api::<GitCommit>("https://api.github.com/repos/dani-garcia/vaultwarden/commits/main").await {
                Ok(mut c) => {
                    c.sha.truncate(8);
                    c.sha
                }
                _ => "-".to_owned(),
            },
            // Do not fetch the web-vault version when running within a container
            // The web-vault version is embedded within the container it self, and should not be updated manually
            match get_json_api::<GitRelease>("https://api.github.com/repos/dani-garcia/bw_web_builds/releases/latest")
                .await
            {
                Ok(r) => r.tag_name.trim_start_matches('v').to_owned(),
                _ => "-".to_owned(),
            },
        )
    } else {
        ("-".to_owned(), "-".to_owned(), "-".to_owned())
    }
}

async fn get_ntp_time(has_http_access: bool) -> String {
    if has_http_access && let Ok(cf_trace) = get_text_api("https://cloudflare.com/cdn-cgi/trace").await {
        for line in cf_trace.lines() {
            if let Some((key, value)) = line.split_once('=')
                && key == "ts"
            {
                let ts = value.split_once('.').map_or(value, |(s, _)| s);
                if let Ok(dt) = chrono::DateTime::parse_from_str(ts, "%s") {
                    return dt.format("%Y-%m-%d %H:%M:%S UTC").to_string();
                }
                break;
            }
        }
    }
    String::from("Unable to fetch NTP time.")
}

fn web_vault_compare(active: &str, latest: &str) -> i8 {
    use semver::Version;
    use std::cmp::Ordering;

    let active_semver = Version::parse(active).unwrap_or_else(|e| {
        warn!("Unable to parse active web-vault version '{active}': {e}");
        Version::parse("2025.1.1").unwrap()
    });
    let latest_semver = Version::parse(latest).unwrap_or_else(|e| {
        warn!("Unable to parse latest web-vault version '{latest}': {e}");
        Version::parse("2025.1.1").unwrap()
    });

    match active_semver.cmp(&latest_semver) {
        Ordering::Less => -1,
        Ordering::Equal => 0,
        Ordering::Greater => 1,
    }
}

fn check_template_overrides() -> Vec<&'static str> {
    let template_folder = std::path::PathBuf::from(CONFIG.templates_folder());
    let mut overrides = Vec::new();
    for folder in ["admin", "email", "scss"] {
        if folder_has_hbs_files(&template_folder.join(folder)) {
            overrides.push(folder);
        }
    }

    if folder_has_hbs_files(&template_folder) {
        overrides.push("other");
    }

    overrides
}

fn folder_has_hbs_files(dir: &std::path::Path) -> bool {
    let Ok(files) = std::fs::read_dir(dir) else {
        // No files in this directory at all, so we can return false
        return false;
    };

    files.flatten().any(|f| {
        // Validate if it is a file and if it has the `.hbs` extension and starts with a-z or 0-9
        f.file_type().is_ok_and(|t| t.is_file())
            && f.path().extension().is_some_and(|e| e.eq_ignore_ascii_case("hbs"))
            && f.file_name().to_str().is_some_and(|n| n.starts_with(|c: char| c.is_ascii_alphanumeric()))
    })
}

#[get("/diagnostics")]
async fn diagnostics(_token: AdminToken, ip_header: IpHeader, conn: DbConn) -> ApiResult<Html<String>> {
    use chrono::prelude::*;
    use std::net::ToSocketAddrs;

    // Execute some environment checks
    let running_within_container = is_running_in_container();
    let has_http_access = has_http_access().await;
    let uses_proxy = env::var_os("HTTP_PROXY").is_some()
        || env::var_os("http_proxy").is_some()
        || env::var_os("HTTPS_PROXY").is_some()
        || env::var_os("https_proxy").is_some();

    // Check if we are able to resolve DNS entries
    let dns_resolved = match ("github.com", 0).to_socket_addrs().map(|mut i| i.next()) {
        Ok(Some(a)) => a.ip().to_string(),
        _ => "Unable to resolve domain name.".to_owned(),
    };

    let (latest_vw_release, latest_vw_commit, latest_web_release) = get_release_info(has_http_access).await;
    let active_web_release = get_active_web_release();
    let web_vault_compare = web_vault_compare(&active_web_release, &latest_web_release);

    let ip_header_name = &ip_header.0.unwrap_or_default();

    let invalid_feature_flags: Vec<String> = parse_experimental_client_feature_flags(
        &CONFIG.experimental_client_feature_flags(),
        &FeatureFlagFilter::InvalidOnly,
    )
    .into_keys()
    .collect();

    let invalid_env_vars = crate::util::INVALID_ENV_VARS.lock().unwrap().join(", ");

    let diagnostics_json = json!({
        "dns_resolved": dns_resolved,
        "current_release": VERSION,
        "latest_release": latest_vw_release,
        "latest_commit": latest_vw_commit,
        "web_vault_enabled": &CONFIG.web_vault_enabled(),
        "active_web_release": active_web_release,
        "latest_web_release": latest_web_release,
        "web_vault_compare": web_vault_compare,
        "running_within_container": running_within_container,
        "container_base_image": if running_within_container { container_base_image() } else { "Not applicable" },
        "has_http_access": has_http_access,
        "ip_header_exists": !ip_header_name.is_empty(),
        "ip_header_match": ip_header_name.eq(&CONFIG.ip_header()),
        "ip_header_name": ip_header_name,
        "ip_header_config": &CONFIG.ip_header(),
        "uses_proxy": uses_proxy,
        "enable_websocket": &CONFIG.enable_websocket(),
        "db_type": *DB_TYPE,
        "db_version": get_sql_server_version(&conn).await,
        "admin_url": format!("{}/diagnostics", admin_url()),
        "overrides": &CONFIG.get_overrides().join(", "),
        "config_file_status": &CONFIG.get_config_file_status(),
        "template_overrides": check_template_overrides().join(", "),
        "invalid_env_vars": invalid_env_vars,
        "invalid_feature_flags": invalid_feature_flags,
        "host_arch": env::consts::ARCH,
        "host_os":  env::consts::OS,
        "tz_env": env::var("TZ").unwrap_or_default(),
        "server_time_local": Local::now().format("%Y-%m-%d %H:%M:%S %Z").to_string(),
        "server_time": Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string(), // Run the server date/time check as late as possible to minimize the time difference
        "ntp_time": get_ntp_time(has_http_access).await, // Run the ntp check as late as possible to minimize the time difference
    });

    let text = AdminTemplateData::new("admin/diagnostics", diagnostics_json).render()?;
    Ok(Html(text))
}

#[get("/diagnostics/config", format = "application/json")]
fn get_diagnostics_config(_token: AdminToken) -> Json<Value> {
    let support_json = CONFIG.get_support_json();
    Json(support_json)
}

#[get("/diagnostics/http?<code>")]
fn get_diagnostics_http(code: u16, _token: AdminToken) -> EmptyResult {
    err_code!(format!("Testing error {code} response"), code);
}

#[post("/config", format = "application/json", data = "<data>")]
async fn post_config(data: Json<ConfigBuilder>, _token: AdminToken) -> EmptyResult {
    let data: ConfigBuilder = data.into_inner();
    if let Err(e) = CONFIG.update_config(data, true).await {
        err!(format!("Unable to save config: {e:?}"))
    }
    Ok(())
}

#[post("/config/delete", format = "application/json")]
async fn delete_config(_token: AdminToken) -> EmptyResult {
    if let Err(e) = CONFIG.delete_user_config().await {
        err!(format!("Unable to delete config: {e:?}"))
    }
    Ok(())
}

#[post("/config/backup_db", format = "application/json")]
fn backup_db(_token: AdminToken) -> ApiResult<String> {
    if *CAN_BACKUP {
        match backup_sqlite() {
            Ok(f) => Ok(format!("Backup to '{f}' was successful")),
            Err(e) => err!(format!("Backup was unsuccessful {e}")),
        }
    } else {
        err!("Can't back up current DB (Only SQLite supports this feature)");
    }
}

pub struct AdminToken {
    ip: ClientIp,
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for AdminToken {
    type Error = &'static str;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let Outcome::Success(ip) = ClientIp::from_request(request).await else {
            err_handler!("Error getting Client IP")
        };

        if !CONFIG.disable_admin_token() {
            let cookies = request.cookies();

            let access_token = if let Some(cookie) = cookies.get(COOKIE_NAME) {
                cookie.value()
            } else {
                let requested_page =
                    request.segments::<std::path::PathBuf>(0..).unwrap_or_default().display().to_string();
                // When the requested page is empty, it is `/admin`, in that case, Forward, so it will render the login page
                // Else, return a 401 failure, which will be caught
                if requested_page.is_empty() {
                    return Outcome::Forward(Status::Unauthorized);
                }
                return Outcome::Error((Status::Unauthorized, "Unauthorized"));
            };

            if decode_admin(access_token).is_err() {
                // Remove admin cookie
                cookies.remove(Cookie::build(COOKIE_NAME).path(admin_path()));
                error!("Invalid or expired admin JWT. IP: {}.", ip.ip);
                return Outcome::Error((Status::Unauthorized, "Session expired"));
            }
        }

        Outcome::Success(Self {
            ip,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Keykeeper: the admin page can't turn anyone's two-step login off
    // (DESIGN.md, "A lost second step"): no route for it, and no button or
    // script on the page that would call one.

    #[test]
    fn the_admin_page_has_no_route_to_remove_2fa() {
        let routes = admin_routes();
        assert!(routes.iter().any(|r| r.uri.path().ends_with("/deauth")), "the page's own routes");
        for route in &routes {
            let path = route.uri.path().to_lowercase();
            assert!(!path.contains("2fa") && !path.contains("two-factor"), "{} {path}", route.method);
            assert_ne!(route.name.as_deref(), Some("remove_2fa"));
        }
    }

    #[test]
    fn the_admin_page_has_no_button_to_remove_2fa() {
        let users_page = include_str!("../static/templates/admin/users.hbs");
        let users_script = include_str!("../static/scripts/admin_users.js");
        for page in [users_page, users_script] {
            let page = page.to_lowercase();
            for removed in ["remove-2fa", "remove2fa", "remove all 2fa"] {
                assert!(!page.contains(removed), "{removed}");
            }
        }
        assert!(users_script.contains("deauthUser"), "the users page's script");
    }

    #[test]
    fn validate_web_vault_compare() {
        // web_vault_compare(active, latest)
        // Test normal versions
        assert_eq!(web_vault_compare("2025.12.0", "2025.12.1"), -1);
        assert_eq!(web_vault_compare("2025.12.1", "2025.12.1"), 0);
        assert_eq!(web_vault_compare("2025.12.2", "2025.12.1"), 1);

        // Test patched/+build.n versions
        // Newer latest version
        assert_eq!(web_vault_compare("2025.12.0+build.1", "2025.12.1"), -1);
        assert_eq!(web_vault_compare("2025.12.1", "2025.12.1+build.1"), -1);
        assert_eq!(web_vault_compare("2025.12.0+build.1", "2025.12.1+build.1"), -1);
        assert_eq!(web_vault_compare("2025.12.1+build.1", "2025.12.1+build.2"), -1);
        // Equal versions
        assert_eq!(web_vault_compare("2025.12.1+build.1", "2025.12.1+build.1"), 0);
        assert_eq!(web_vault_compare("2025.12.2+build.2", "2025.12.2+build.2"), 0);
        // Newer active version
        assert_eq!(web_vault_compare("2025.12.1+build.1", "2025.12.1"), 1);
        assert_eq!(web_vault_compare("2025.12.2", "2025.12.1+build.1"), 1);
        assert_eq!(web_vault_compare("2025.12.2+build.1", "2025.12.1+build.1"), 1);
        assert_eq!(web_vault_compare("2025.12.1+build.3", "2025.12.1+build.2"), 1);
    }
}
