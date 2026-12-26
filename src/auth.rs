#[path = "auth/two_factor.rs"]
pub mod two_factor;

#[path = "auth/send.rs"]
pub mod send;
pub type SendTokens = send::SendTokens;
pub type SendHeaders = send::SendHeaders;

use std::{
    env,
    net::IpAddr,
    sync::{LazyLock, OnceLock},
};

use chrono::{DateTime, TimeDelta, Utc};
use ipnet::IpNet;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, errors::ErrorKind};
use num_traits::FromPrimitive;
use openssl::rsa::Rsa;
use ring::hmac;
use serde::{de::DeserializeOwned, ser::Serialize};

use rocket::{
    outcome::try_outcome,
    request::{FromRequest, Outcome, Request},
};

use crate::{
    CONFIG,
    api::{ApiResult, core::log_event},
    config::PathType,
    db::{
        DbConn,
        models::{
            AttachmentId, CipherId, Collection, CollectionId, Device, DeviceId, DeviceType, EmergencyAccessId,
            EventType, Membership, MembershipId, MembershipStatus, MembershipType, OrgApiKeyId, OrganizationId,
            SendFileId, SendId, User, UserId, UserStampException, keykeeper_recovery_sign_ins::DeviceSession,
            keykeeper_recovery_steps::DeleteLink,
        },
    },
    error::Error,
    sso,
};

// Keykeeper: every token the server makes is signed HS256 under a key derived
// from its secret (keykeeper_server_secret), never with its RSA key: only the
// server checks them, so no public key is needed, and none is ever shown. A
// token under any other algorithm (RS256, none) or key is refused (DESIGN.md,
// "The server's secret").
const JWT_ALGORITHM: Algorithm = Algorithm::HS256;

// Limit when BitWarden consider the token as expired
pub static BW_EXPIRATION: LazyLock<TimeDelta> = LazyLock::new(|| TimeDelta::try_minutes(5).unwrap());

pub static DEFAULT_REFRESH_VALIDITY: LazyLock<TimeDelta> = LazyLock::new(|| TimeDelta::try_days(30).unwrap());
pub static MOBILE_REFRESH_VALIDITY: LazyLock<TimeDelta> = LazyLock::new(|| TimeDelta::try_days(90).unwrap());
pub static DEFAULT_ACCESS_VALIDITY: LazyLock<TimeDelta> = LazyLock::new(|| TimeDelta::try_hours(2).unwrap());
static JWT_HEADER: LazyLock<Header> = LazyLock::new(|| Header::new(JWT_ALGORITHM));

pub static JWT_LOGIN_ISSUER: LazyLock<String> = LazyLock::new(|| format!("{}|login", CONFIG.domain_origin()));
static JWT_INVITE_ISSUER: LazyLock<String> = LazyLock::new(|| format!("{}|invite", CONFIG.domain_origin()));
static JWT_EMERGENCY_ACCESS_INVITE_ISSUER: LazyLock<String> =
    LazyLock::new(|| format!("{}|emergencyaccessinvite", CONFIG.domain_origin()));
static JWT_DELETE_ISSUER: LazyLock<String> = LazyLock::new(|| format!("{}|delete", CONFIG.domain_origin()));
static JWT_VERIFYEMAIL_ISSUER: LazyLock<String> = LazyLock::new(|| format!("{}|verifyemail", CONFIG.domain_origin()));
static JWT_ADMIN_ISSUER: LazyLock<String> = LazyLock::new(|| format!("{}|admin", CONFIG.domain_origin()));
static JWT_SEND_ISSUER: LazyLock<String> = LazyLock::new(|| format!("{}|send", CONFIG.domain_origin()));
static JWT_ORG_API_KEY_ISSUER: LazyLock<String> =
    LazyLock::new(|| format!("{}|api.organization", CONFIG.domain_origin()));
static JWT_FILE_DOWNLOAD_ISSUER: LazyLock<String> =
    LazyLock::new(|| format!("{}|file_download", CONFIG.domain_origin()));
static JWT_REGISTER_VERIFY_ISSUER: LazyLock<String> =
    LazyLock::new(|| format!("{}|register_verify", CONFIG.domain_origin()));
static JWT_2FA_REMEMBER_ISSUER: LazyLock<String> = LazyLock::new(|| format!("{}|2faremember", CONFIG.domain_origin()));

static JWT_ENCODING_KEY: OnceLock<EncodingKey> = OnceLock::new();
static JWT_DECODING_KEY: OnceLock<DecodingKey> = OnceLock::new();
static PRELOGIN_KDF_KEY: OnceLock<hmac::Key> = OnceLock::new();

/// Keykeeper: the tokens' key, HKDF-SHA256 of the server's secret over
/// `passbundle jwt v1`, to sign with and to check with.
fn jwt_keys(server_secret: &[u8]) -> (EncodingKey, DecodingKey) {
    use crate::keykeeper_server_secret::{JWT_LABEL, derive};
    let key = derive(server_secret, JWT_LABEL);
    (EncodingKey::from_secret(key.as_slice()), DecodingKey::from_secret(key.as_slice()))
}

pub async fn initialize_keys() -> Result<(), Error> {
    use std::io::Error as IoError;

    let rsa_key_filename = crate::storage::file_name(&CONFIG.private_rsa_key())
        .ok_or_else(|| IoError::other("Private RSA key path missing filename"))?;

    let operator = CONFIG.opendal_operator_for_path_type(&PathType::RsaKey).map_err(IoError::other)?;

    // Keykeeper: the RSA key is still made and kept, and checked as before,
    // though only upstream's prelogin key comes from it now (below): nothing
    // is signed with it, so nothing shows its public half.
    let priv_key_buffer = match operator.read(&rsa_key_filename).await {
        Ok(buffer) => {
            let pem = buffer.to_vec();
            Rsa::private_key_from_pem(&pem)?;
            pem
        }
        Err(e) if e.kind() == opendal::ErrorKind::NotFound => {
            let rsa_key = Rsa::generate(2048)?;
            let pem = rsa_key.private_key_to_pem()?;
            operator.write(&rsa_key_filename, pem.clone()).await?;
            info!("Private key '{}' created correctly", CONFIG.private_rsa_key());
            pem
        }
        Err(e) => return Err(e.into()),
    };

    // Keykeeper: the server's secret, made on the first start beside the RSA
    // key (SERVER_SECRET_FILENAME), and every key derived from it: the
    // tokens', and those for event destinations' secrets, single sign-on's
    // client secrets, site fix reporters, and install command tokens (DESIGN.md,
    // "The server's secret").
    let secret_path = CONFIG.server_secret_filename();
    let secret_file =
        crate::storage::file_name(&secret_path).ok_or_else(|| IoError::other("Server secret path missing filename"))?;
    let secret_operator = CONFIG.opendal_operator_for_path_type(&PathType::ServerSecret).map_err(IoError::other)?;
    let secret = crate::keykeeper_server_secret::load_or_create(&secret_operator, &secret_file, &secret_path).await?;
    crate::api::core::keykeeper_recovery_helpers::seal::init(secret.as_slice())?;
    let (enc, dec) = jwt_keys(secret.as_slice());
    if JWT_ENCODING_KEY.set(enc).is_err() {
        err!("JWT_ENCODING_KEY must only be initialized once")
    }
    if JWT_DECODING_KEY.set(dec).is_err() {
        err!("JWT_DECODING_KEY must only be initialized once")
    }
    crate::keykeeper_streaming::secrets::init(secret.as_slice());
    crate::api::core::keykeeper_sso::secret::init(secret.as_slice());
    crate::db::models::init_reporter_key(secret.as_slice());
    crate::db::models::init_install_token_key(secret.as_slice());
    // Keykeeper: push to phones' VAPID key, made on the first start and kept
    // beside the RSA key (DESIGN.md, "Push to phones").
    crate::keykeeper_push::init_vapid(&operator).await?;

    // Keykeeper: upstream's, unchanged: an HMAC key over the file's bytes,
    // symmetric, so quantum computers don't change it (DESIGN.md, "The
    // server's secret").
    // Derived from the RSA key, so it stays the same across restarts without storing another secret
    let prelogin_kdf_key = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &priv_key_buffer), b"prelogin-kdf");
    if PRELOGIN_KDF_KEY.set(hmac::Key::new(hmac::HMAC_SHA256, prelogin_kdf_key.as_ref())).is_err() {
        err!("PRELOGIN_KDF_KEY must only be initialized once")
    }
    Ok(())
}

/// Returns an index in `0..len` derived from the email, the same for every request
pub fn prelogin_kdf_index(email: &str, len: usize) -> usize {
    let tag = hmac::sign(PRELOGIN_KDF_KEY.wait(), email.as_bytes());
    let tag = tag.as_ref();
    usize::from(u16::from_be_bytes([tag[0], tag[1]])) % len
}

/// Keykeeper: a secret for unit tests that sign or read a token, as the
/// server's own is 32 bytes.
#[cfg(test)]
const TEST_SERVER_SECRET: &[u8; 32] = b"passbundle test server secret 32";

/// Keykeeper: the tokens' keys for unit tests that call a route whose answer
/// signs a link (an attachment's) or that reads a token (registration's),
/// derived from a fixed test secret as the server's own are from its secret
/// (`initialize_keys`), and a fixed prelogin key, so an unknown email gets the
/// same made-up settings on every run.
#[cfg(test)]
pub fn signing_key_for_tests() {
    let (enc, dec) = jwt_keys(TEST_SERVER_SECRET);
    JWT_ENCODING_KEY.get_or_init(|| enc);
    JWT_DECODING_KEY.get_or_init(|| dec);
    PRELOGIN_KDF_KEY.get_or_init(|| hmac::Key::new(hmac::HMAC_SHA256, b"passbundle prelogin key for tests"));
}

pub fn encode_jwt<T: Serialize>(claims: &T) -> String {
    match jsonwebtoken::encode(&JWT_HEADER, claims, JWT_ENCODING_KEY.wait()) {
        Ok(token) => token,
        Err(e) => panic!("Error encoding jwt {e}"),
    }
}

pub fn decode_jwt<T: DeserializeOwned>(token: &str, issuer: String) -> Result<T, Error> {
    decode_jwt_with(token, issuer, JWT_DECODING_KEY.wait())
}

/// `decode_jwt` under a given key: HS256 only, so a token that names any other
/// algorithm is refused whatever it's signed with.
fn decode_jwt_with<T: DeserializeOwned>(token: &str, issuer: String, key: &DecodingKey) -> Result<T, Error> {
    let mut validation = jsonwebtoken::Validation::new(JWT_ALGORITHM);
    validation.leeway = 30; // 30 seconds
    validation.validate_exp = true;
    validation.validate_nbf = true;
    validation.set_issuer(&[issuer]);

    let token = token.replace(char::is_whitespace, "");
    match jsonwebtoken::decode(&token, key, &validation) {
        Ok(d) => Ok(d.claims),
        Err(err) => match *err.kind() {
            ErrorKind::InvalidToken => err!("Token is invalid"),
            ErrorKind::InvalidIssuer => err!("Issuer is invalid"),
            ErrorKind::ExpiredSignature => err!("Token has expired"),
            _ => err!(format!("Error decoding JWT: {:?}", err)),
        },
    }
}

pub fn decode_refresh(token: &str) -> Result<RefreshJwtClaims, Error> {
    decode_jwt(token, JWT_LOGIN_ISSUER.to_string())
}

pub fn decode_login(token: &str) -> Result<LoginJwtClaims, Error> {
    decode_jwt(token, JWT_LOGIN_ISSUER.to_string())
}

pub fn decode_invite(token: &str) -> Result<InviteJwtClaims, Error> {
    decode_jwt(token, JWT_INVITE_ISSUER.to_string())
}

pub fn decode_emergency_access_invite(token: &str) -> Result<EmergencyAccessInviteJwtClaims, Error> {
    decode_jwt(token, JWT_EMERGENCY_ACCESS_INVITE_ISSUER.to_string())
}

pub fn decode_delete(token: &str) -> Result<DeleteJwtClaims, Error> {
    decode_jwt(token, JWT_DELETE_ISSUER.to_string())
}

pub fn decode_verify_email(token: &str) -> Result<BasicJwtClaims, Error> {
    decode_jwt(token, JWT_VERIFYEMAIL_ISSUER.to_string())
}

pub fn decode_admin(token: &str) -> Result<BasicJwtClaims, Error> {
    decode_jwt(token, JWT_ADMIN_ISSUER.to_string())
}

pub fn decode_send(token: &str) -> Result<BasicJwtClaims, Error> {
    decode_jwt(token, JWT_SEND_ISSUER.to_string())
}

pub fn decode_api_org(token: &str) -> Result<OrgApiKeyLoginJwtClaims, Error> {
    decode_jwt(token, JWT_ORG_API_KEY_ISSUER.to_string())
}

pub fn decode_file_download(token: &str) -> Result<FileDownloadClaims, Error> {
    decode_jwt(token, JWT_FILE_DOWNLOAD_ISSUER.to_string())
}

pub fn decode_register_verify(token: &str) -> Result<RegisterVerifyClaims, Error> {
    decode_jwt(token, JWT_REGISTER_VERIFY_ISSUER.to_string())
}

pub fn decode_2fa_remember(token: &str) -> Result<TwoFactorRememberClaims, Error> {
    decode_jwt(token, JWT_2FA_REMEMBER_ISSUER.to_string())
}

#[derive(Debug, Serialize, Deserialize)]
pub struct LoginJwtClaims {
    // Not before
    pub nbf: i64,
    // Expiration time
    pub exp: i64,
    // Issuer
    pub iss: String,
    // Subject
    pub sub: UserId,

    pub premium: bool,
    pub name: String,
    pub email: String,
    pub email_verified: bool,

    // ---
    // Disabled these keys to be added to the JWT since they could cause the JWT to get too large
    // Also These key/value pairs are not used anywhere by either Vaultwarden or Bitwarden Clients
    // Because these might get used in the future, and they are added by the Bitwarden Server, lets keep it, but then commented out
    // See: https://github.com/dani-garcia/vaultwarden/issues/4156
    // ---
    // pub orgowner: Vec<String>,
    // pub orgadmin: Vec<String>,
    // pub orguser: Vec<String>,
    // pub orgmanager: Vec<String>,

    // user security_stamp
    pub sstamp: String,
    // device uuid
    pub device: DeviceId,
    // what kind of device, like FirefoxBrowser or Android derived from DeviceType
    pub devicetype: String,
    // the type of client_id, like web, cli, desktop, browser or mobile
    pub client_id: String,

    // [ "api", "offline_access" ]
    pub scope: Vec<String>,
    // [ "Application" ]
    pub amr: Vec<String>,

    // Keykeeper: how this session signed in, as its refresh token keeps it
    // (the master password, a device's approval, SSO, or an API key). Only a
    // session that signed in with the master password or SSO approves another
    // device's sign-in (DESIGN.md, "Approving a sign-in from another
    // device"); one that doesn't say (None) can't.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keykeeper_signin: Option<AuthMethod>,

    // Keykeeper: the organization whose single sign-on started this session,
    // when it counts for two-step login for admins (keykeeper_two_step).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kk_sso_org: Option<OrganizationId>,

    // Keykeeper: the device session this token belongs to, by its hash
    // (keykeeper_device_sessions): a sign-in's, the SHA-256 of the refresh
    // token it gave the device, or an API key's random id. A token is taken
    // only while that session is the device's and live, so one from a session
    // that ended (the device signed out, or the account's sessions ended)
    // never works again, whatever comes after it on that device. See
    // DESIGN.md, "Sign-in history and 'This wasn't me'".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keykeeper_session: Option<String>,
}

impl LoginJwtClaims {
    pub fn new(
        device: &Device,
        user: &User,
        nbf: i64,
        exp: i64,
        scope: Vec<String>,
        client_id: Option<String>,
        now: DateTime<Utc>,
    ) -> Self {
        // ---
        // Disabled these keys to be added to the JWT since they could cause the JWT to get too large
        // Also These key/value pairs are not used anywhere by either Vaultwarden or Bitwarden Clients
        // Because these might get used in the future, and they are added by the Bitwarden Server, lets keep it, but then commented out
        // ---
        // fn arg: orgs: Vec<super::UserOrganization>,
        // ---
        // let orgowner: Vec<_> = orgs.iter().filter(|o| o.atype == 0).map(|o| o.org_uuid.clone()).collect();
        // let orgadmin: Vec<_> = orgs.iter().filter(|o| o.atype == 1).map(|o| o.org_uuid.clone()).collect();
        // let orguser: Vec<_> = orgs.iter().filter(|o| o.atype == 2).map(|o| o.org_uuid.clone()).collect();
        // let orgmanager: Vec<_> = orgs.iter().filter(|o| o.atype == 3).map(|o| o.org_uuid.clone()).collect();

        if exp <= (now + *BW_EXPIRATION).timestamp() {
            warn!("Raise access_token lifetime to more than 5min.");
        }

        // Create the JWT claims struct, to send to the client
        Self {
            nbf,
            exp,
            iss: JWT_LOGIN_ISSUER.to_string(),
            sub: user.uuid.clone(),
            premium: true,
            name: user.name.clone(),
            email: user.email.clone(),
            email_verified: user.verified(),

            // ---
            // Disabled these keys to be added to the JWT since they could cause the JWT to get too large
            // Also These key/value pairs are not used anywhere by either Vaultwarden or Bitwarden Clients
            // Because these might get used in the future, and they are added by the Bitwarden Server, lets keep it, but then commented out
            // See: https://github.com/dani-garcia/vaultwarden/issues/4156
            // ---
            // orgowner,
            // orgadmin,
            // orguser,
            // orgmanager,
            sstamp: user.security_stamp.clone(),
            device: device.uuid.clone(),
            devicetype: DeviceType::from_i32(device.atype).to_string(),
            client_id: client_id.unwrap_or("undefined".to_owned()),
            scope,
            amr: vec!["Application".into()],
            keykeeper_signin: None,
            kk_sso_org: None,
            keykeeper_session: Some(crate::db::models::sso_hash(&device.refresh_token)),
        }
    }

    pub fn default(device: &Device, user: &User, auth_method: &AuthMethod, client_id: Option<String>) -> Self {
        let time_now = Utc::now();
        Self {
            keykeeper_signin: Some(auth_method.clone()),
            ..Self::new(
                device,
                user,
                time_now.timestamp(),
                (time_now + *DEFAULT_ACCESS_VALIDITY).timestamp(),
                auth_method.scope_vec(),
                client_id,
                time_now,
            )
        }
    }

    pub fn token(&self) -> String {
        encode_jwt(&self)
    }

    pub fn expires_in(&self) -> i64 {
        self.exp - Utc::now().timestamp()
    }
}

fn calculate_invite_expire_hours(now: &DateTime<Utc>) -> Result<DateTime<Utc>, Error> {
    let expire_hours = i64::from(CONFIG.invitation_expiration_hours());
    let Some(hours_delta) = TimeDelta::try_hours(expire_hours) else {
        err!("Unable to calculate time delta for invite expire hours. Check `INVITATION_EXPIRATION_HOURS`.");
    };
    let Some(exp) = now.checked_add_signed(hours_delta) else {
        err!("Unable to calculate invitation expire date. Check `INVITATION_EXPIRATION_HOURS`.");
    };
    Ok(exp)
}

#[derive(Debug, Serialize, Deserialize)]
pub struct InviteJwtClaims {
    // Not before
    pub nbf: i64,
    // Expiration time
    pub exp: i64,
    // Issuer
    pub iss: String,
    // Subject
    pub sub: UserId,

    pub email: String,
    pub org_id: OrganizationId,
    pub member_id: MembershipId,
    pub invited_by_email: Option<String>,
}

impl InviteJwtClaims {
    /// Keykeeper: whether the person who runs this server sent it from the
    /// admin page. It names no organization's member, which this server signed,
    /// so a link can't be edited into one. The same for links sent before the
    /// operator's invitation had a page and an email of its own. See DESIGN.md,
    /// "An invitation from the server's operator", in the meta repo.
    pub fn is_the_operators(&self) -> bool {
        *self.member_id == crate::api::FAKE_ADMIN_UUID
    }
}

// Keykeeper: how long the invitation lasts is the organization's setting
// (keykeeper_joining::invite_hours), not only the server's.
pub fn generate_invite_claims(
    user_id: UserId,
    email: String,
    org_id: OrganizationId,
    member_id: MembershipId,
    invited_by_email: Option<String>,
    expire_hours: i64,
) -> Result<InviteJwtClaims, Error> {
    let time_now = Utc::now();
    let Some(exp) = TimeDelta::try_hours(expire_hours).and_then(|hours| time_now.checked_add_signed(hours)) else {
        err!("Unable to calculate invitation expire date.");
    };
    Ok(InviteJwtClaims {
        nbf: time_now.timestamp(),
        exp: exp.timestamp(),
        iss: JWT_INVITE_ISSUER.to_string(),
        sub: user_id,
        email,
        org_id,
        member_id,
        invited_by_email,
    })
}

#[derive(Debug, Serialize, Deserialize)]
pub struct EmergencyAccessInviteJwtClaims {
    // Not before
    pub nbf: i64,
    // Expiration time
    pub exp: i64,
    // Issuer
    pub iss: String,
    // Subject
    pub sub: UserId,

    pub email: String,
    pub emer_id: EmergencyAccessId,
    pub grantor_name: String,
    pub grantor_email: String,
}

pub fn generate_emergency_access_invite_claims(
    user_id: UserId,
    email: String,
    emer_id: EmergencyAccessId,
    grantor_name: String,
    grantor_email: String,
) -> Result<EmergencyAccessInviteJwtClaims, Error> {
    let time_now = Utc::now();
    let exp = calculate_invite_expire_hours(&time_now)?;
    Ok(EmergencyAccessInviteJwtClaims {
        nbf: time_now.timestamp(),
        exp: exp.timestamp(),
        iss: JWT_EMERGENCY_ACCESS_INVITE_ISSUER.to_string(),
        sub: user_id,
        email,
        emer_id,
        grantor_name,
        grantor_email,
    })
}

#[derive(Debug, Serialize, Deserialize)]
pub struct OrgApiKeyLoginJwtClaims {
    // Not before
    pub nbf: i64,
    // Expiration time
    pub exp: i64,
    // Issuer
    pub iss: String,
    // Subject
    pub sub: OrgApiKeyId,

    pub client_id: String,
    pub client_sub: OrganizationId,
    pub scope: Vec<String>,
}

pub fn generate_organization_api_key_login_claims(
    org_api_key_uuid: OrgApiKeyId,
    org_id: OrganizationId,
) -> OrgApiKeyLoginJwtClaims {
    let time_now = Utc::now();
    OrgApiKeyLoginJwtClaims {
        nbf: time_now.timestamp(),
        exp: (time_now + TimeDelta::try_hours(1).unwrap()).timestamp(),
        iss: JWT_ORG_API_KEY_ISSUER.to_string(),
        sub: org_api_key_uuid,
        client_id: format!("organization.{org_id}"),
        client_sub: org_id,
        scope: vec!["api.organization".into()],
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct FileDownloadClaims {
    // Not before
    pub nbf: i64,
    // Expiration time
    pub exp: i64,
    // Issuer
    pub iss: String,
    // Subject
    pub sub: CipherId,

    pub file_id: AttachmentId,
}

pub fn generate_file_download_claims(cipher_id: CipherId, file_id: AttachmentId) -> FileDownloadClaims {
    let time_now = Utc::now();
    FileDownloadClaims {
        nbf: time_now.timestamp(),
        exp: (time_now + TimeDelta::try_minutes(1).unwrap()).timestamp(),
        iss: JWT_FILE_DOWNLOAD_ISSUER.to_string(),
        sub: cipher_id,
        file_id,
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RegisterVerifyClaims {
    // Not before
    pub nbf: i64,
    // Expiration time
    pub exp: i64,
    // Issuer
    pub iss: String,
    // Subject
    pub sub: String,

    pub name: Option<String>,
    pub verified: bool,
}

pub fn generate_register_verify_claims(email: String, name: Option<String>, verified: bool) -> RegisterVerifyClaims {
    let time_now = Utc::now();
    RegisterVerifyClaims {
        nbf: time_now.timestamp(),
        exp: (time_now + TimeDelta::try_minutes(30).unwrap()).timestamp(),
        iss: JWT_REGISTER_VERIFY_ISSUER.to_string(),
        sub: email,
        name,
        verified,
    }
}

#[derive(Serialize, Deserialize)]
pub struct TwoFactorRememberClaims {
    // Not before
    pub nbf: i64,
    // Expiration time
    pub exp: i64,
    // Issuer
    pub iss: String,
    // Subject
    pub sub: DeviceId,
    // UserId
    pub user_uuid: UserId,
}

pub fn generate_2fa_remember_claims(device_uuid: DeviceId, user_uuid: UserId) -> TwoFactorRememberClaims {
    let time_now = Utc::now();
    TwoFactorRememberClaims {
        nbf: time_now.timestamp(),
        exp: two_factor_remember_expiration(time_now, CONFIG.two_factor_remember_days()),
        iss: JWT_2FA_REMEMBER_ISSUER.to_string(),
        sub: device_uuid,
        user_uuid,
    }
}

fn two_factor_remember_expiration(time_now: DateTime<Utc>, remember_days: i64) -> i64 {
    (time_now + TimeDelta::try_days(remember_days).expect("TWO_FACTOR_REMEMBER_DAYS is validated")).timestamp()
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BasicJwtClaims {
    // Not before
    pub nbf: i64,
    // Expiration time
    pub exp: i64,
    // Issuer
    pub iss: String,
    // Subject
    pub sub: String,
}

impl BasicJwtClaims {
    pub fn expires_in(&self) -> i64 {
        self.exp - Utc::now().timestamp()
    }

    pub fn token(&self) -> String {
        encode_jwt(&self)
    }
}

/// Keykeeper: the emailed link that starts deleting an account. It works only
/// while the account is as it was when the link was made, and until a delete
/// is canceled (keykeeper_recovery_steps, `DeleteLink`).
#[derive(Debug, Serialize, Deserialize)]
pub struct DeleteJwtClaims {
    // Not before
    pub nbf: i64,
    // Expiration time
    pub exp: i64,
    // Issuer
    pub iss: String,
    // Subject
    pub sub: String,
    /// When it was made, in milliseconds.
    pub keykeeper_made_at: i64,
    /// The account's email and security stamp then, hashed.
    pub keykeeper_account: String,
}

pub fn generate_delete_claims(user: &User) -> Result<DeleteJwtClaims, Error> {
    let time_now = Utc::now();
    let exp = calculate_invite_expire_hours(&time_now)?;
    Ok(DeleteJwtClaims {
        nbf: time_now.timestamp(),
        exp: exp.timestamp(),
        iss: JWT_DELETE_ISSUER.to_string(),
        sub: user.uuid.to_string(),
        keykeeper_made_at: time_now.timestamp_millis(),
        keykeeper_account: DeleteLink::account(&user.email, &user.security_stamp),
    })
}

pub fn generate_verify_email_claims(user_id: &UserId) -> Result<BasicJwtClaims, Error> {
    let time_now = Utc::now();
    let exp = calculate_invite_expire_hours(&time_now)?;
    Ok(BasicJwtClaims {
        nbf: time_now.timestamp(),
        exp: exp.timestamp(),
        iss: JWT_VERIFYEMAIL_ISSUER.to_string(),
        sub: user_id.to_string(),
    })
}

pub fn generate_admin_claims() -> Result<BasicJwtClaims, Error> {
    let time_now = Utc::now();
    let lifetime_minutes = i64::from(CONFIG.admin_session_lifetime());
    let Some(minutes_delta) = TimeDelta::try_minutes(lifetime_minutes) else {
        err!("Unable to calculate time delta for admin session lifetime. Check `ADMIN_SESSION_LIFETIME`.");
    };
    let Some(exp) = time_now.checked_add_signed(minutes_delta) else {
        err!("Unable to calculate admin session lifetime. Check `ADMIN_SESSION_LIFETIME`.");
    };
    Ok(BasicJwtClaims {
        nbf: time_now.timestamp(),
        exp: exp.timestamp(),
        iss: JWT_ADMIN_ISSUER.to_string(),
        sub: "admin_panel".to_owned(),
    })
}

pub fn generate_send_claims(send_id: &SendId, file_id: &SendFileId) -> BasicJwtClaims {
    let time_now = Utc::now();
    BasicJwtClaims {
        nbf: time_now.timestamp(),
        exp: (time_now + TimeDelta::try_minutes(2).unwrap()).timestamp(),
        iss: JWT_SEND_ISSUER.to_string(),
        sub: format!("{send_id}/{file_id}"),
    }
}

//
// Bearer token authentication
//
pub struct Host {
    pub host: String,
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for Host {
    type Error = &'static str;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let headers = request.headers();

        // Get host
        let host = if CONFIG.domain_set() {
            CONFIG.domain()
        } else if let Some(referer) = headers.get_one("Referer") {
            referer.to_owned()
        } else {
            // Try to guess from the headers
            let protocol = if let Some(proto) = headers.get_one("X-Forwarded-Proto") {
                proto
            } else if env::var("ROCKET_TLS").is_ok() {
                "https"
            } else {
                "http"
            };

            let host = if let Some(host) = headers.get_one("X-Forwarded-Host") {
                host
            } else {
                headers.get_one("Host").unwrap_or_default()
            };

            format!("{protocol}://{host}")
        };

        Outcome::Success(Host {
            host,
        })
    }
}

pub struct ClientHeaders {
    pub device_type: i32,
    pub ip: ClientIp,
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for ClientHeaders {
    type Error = &'static str;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let Outcome::Success(ip) = ClientIp::from_request(request).await else {
            err_handler!("Error getting Client IP")
        };
        // When unknown or unable to parse, return 'UnknownBrowser'
        let device_type: i32 = request
            .headers()
            .get_one("device-type")
            .and_then(|d| d.parse().ok())
            .unwrap_or(DeviceType::UnknownBrowser as i32);

        Outcome::Success(ClientHeaders {
            device_type,
            ip,
        })
    }
}

pub struct Headers {
    pub host: String,
    pub device: Device,
    pub user: User,
    pub ip: ClientIp,
}

/// Keykeeper: what the guards say when the database can't be asked.
pub const NOT_NOW: &str = "The server can't do this just now";

/// Keykeeper: what a guard answers when the database is the reason it can't
/// say who's asking or what they may do. The request is refused all the same,
/// but as "try again later" (503): the web vault and the extension sign the
/// person out on a 401, so an outage would sign everyone out.
pub fn not_now<S>(why: &impl std::fmt::Display) -> Outcome<S, &'static str> {
    error!(target: "auth", "Refused for now, the database couldn't say: {why}");
    Outcome::Error((rocket::http::Status::ServiceUnavailable, NOT_NOW))
}

/// Keykeeper: the database's own connection, or `not_now`.
macro_rules! conn_or_not_now {
    ($request:expr) => {
        match DbConn::from_request($request).await {
            Outcome::Success(conn) => conn,
            _ => return not_now(&"no connection"),
        }
    };
}

/// Keykeeper: whether an access token's session goes on, as `Headers` checks
/// it for a route with no stamp exception: its device is still the account's
/// and wasn't signed out since the token was made, and the account's sessions
/// haven't ended since (its security stamp). For the notifications hub, which
/// takes the token outside `Headers`. A database error is an error, not a no.
pub async fn session_goes_on(claims: &LoginJwtClaims, conn: &DbConn) -> ApiResult<bool> {
    let Some(device) = Device::try_find_by_uuid_and_user(&claims.device, &claims.sub, conn).await? else {
        return Ok(false);
    };
    if claims.nbf < device.created_at.and_utc().timestamp() {
        return Ok(false);
    }
    let now = Utc::now().naive_utc();
    let user = User::try_find_by_uuid(&claims.sub, conn).await?;
    Ok(user.is_some_and(|user| user.security_stamp == claims.sstamp)
        && DeviceSession::admits(&device, claims.keykeeper_session.as_deref(), now, conn).await?)
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for Headers {
    type Error = &'static str;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let headers = request.headers();

        let host = try_outcome!(Host::from_request(request).await).host;
        let Outcome::Success(ip) = ClientIp::from_request(request).await else {
            err_handler!("Error getting Client IP")
        };

        // Get access_token
        let access_token: &str = if let Some(a) = headers.get_one("Authorization") {
            if let Some(split) = a.rsplit("Bearer ").next() {
                split
            } else {
                err_handler!("No access token provided")
            }
        } else {
            err_handler!("No access token provided")
        };

        // Check JWT token is valid and get device and user from it
        let Ok(claims) = decode_login(access_token) else {
            err_handler!("Invalid claim")
        };

        let device_id = claims.device;
        let user_id = claims.sub;

        let conn = conn_or_not_now!(request);

        let device = match Device::try_find_by_uuid_and_user(&device_id, &user_id, &conn).await {
            Ok(Some(device)) => device,
            Ok(None) => err_handler!("Invalid device id"),
            Err(e) => return not_now(&e),
        };
        // Keykeeper: a device signed out from another one goes, and comes back
        // as a new one when it signs in again (keykeeper_recovery::
        // sign_device_out). A token from before that was for a session that
        // ended.
        if claims.nbf < device.created_at.and_utc().timestamp() {
            err_handler!("This device was signed out since")
        }

        let user = match User::try_find_by_uuid(&user_id, &conn).await {
            Ok(Some(user)) => user,
            Ok(None) => err_handler!("Device has no user associated"),
            Err(e) => return not_now(&e),
        };

        // Keykeeper: and only while the device session it names is the
        // device's and live (keykeeper_device_sessions): a token from a session
        // that ended never works again. A stamp exception's few routes, right
        // after the account's own change ended every session, go on as
        // upstream's do (below).
        if user.security_stamp == claims.sstamp {
            let now = Utc::now().naive_utc();
            match DeviceSession::admits(&device, claims.keykeeper_session.as_deref(), now, &conn).await {
                Ok(true) => {}
                Ok(false) => err_handler!("This device's session has ended"),
                Err(e) => return not_now(&e),
            }
        }

        if user.security_stamp != claims.sstamp {
            if let Some(stamp_exception) =
                user.stamp_exception.as_deref().and_then(|s| serde_json::from_str::<UserStampException>(s).ok())
            {
                let Some(current_route) = request.route().and_then(|r| r.name.as_deref()) else {
                    err_handler!("Error getting current route for stamp exception")
                };

                // Check if the stamp exception has expired first.
                // Then, check if the current route matches any of the allowed routes.
                // After that check the stamp in exception matches the one in the claims.
                if Utc::now().timestamp() > stamp_exception.expire {
                    // If the stamp exception has been expired remove it from the database.
                    // This prevents checking this stamp exception for new requests.
                    let mut user = user;
                    // Keykeeper: only while the account is as this read it, so a
                    // newer exception stays (keykeeper_stale_saves).
                    let read = crate::db::models::Credentials::of(&user);
                    user.reset_stamp_exception();
                    if let Err(e) = user.save_from(&read, &conn).await {
                        error!("Error updating user: {e:#?}");
                    }
                    err_handler!("Stamp exception is expired")
                } else if !stamp_exception.routes.contains(&current_route.to_owned()) {
                    err_handler!("Invalid security stamp: Current route and exception route do not match")
                } else if stamp_exception.security_stamp != claims.sstamp {
                    err_handler!("Invalid security stamp for matched stamp exception")
                }
            } else {
                err_handler!("Invalid security stamp")
            }
        }

        // Keykeeper: someone held back does the one thing first: someone a
        // two-step rule came to cover sets it up, and someone whose
        // organization gave them their master password chooses their own
        // (keykeeper_hold).
        match crate::api::core::keykeeper_hold::refuses(request, &user.uuid, &conn).await {
            Ok(None) => {}
            Ok(Some(hold)) => {
                request.local_cache(|| crate::api::core::keykeeper_hold::HeldWords(hold.words()));
                return Outcome::Error((crate::api::core::keykeeper_hold::REFUSED, "Held back"));
            }
            Err(e) => return not_now(&e),
        }

        // Keykeeper: an API key's token doesn't do admin work for someone
        // two-step login for admins covers (keykeeper_two_step::api_key_refused).
        if crate::api::core::keykeeper_two_step::admin_route(request) {
            match crate::api::core::keykeeper_two_step::api_key_refused(request, &user.uuid).await {
                Ok(false) => {}
                Ok(true) => err_handler!(crate::api::core::keykeeper_two_step::API_KEY_REFUSED),
                Err(e) => return not_now(&e),
            }
        }

        Outcome::Success(Headers {
            host,
            device,
            user,
            ip,
        })
    }
}

pub struct OrgHeaders {
    pub host: String,
    pub device: Device,
    pub user: User,
    pub membership_type: MembershipType,
    pub membership_status: MembershipStatus,
    pub membership: Membership,
    pub ip: ClientIp,
}

impl OrgHeaders {
    fn is_member(&self) -> bool {
        // Only allow not revoked members, we can not use the Confirmed status here
        // as some endpoints can be triggered by invited users during joining
        self.membership_status != MembershipStatus::Revoked && self.membership_type >= MembershipType::User
    }
    fn is_confirmed_and_admin(&self) -> bool {
        self.membership_status == MembershipStatus::Confirmed && self.membership_type >= MembershipType::Admin
    }
    fn is_confirmed_and_manager(&self) -> bool {
        self.membership_status == MembershipStatus::Confirmed && self.membership_type >= MembershipType::Manager
    }
    fn is_confirmed_and_owner(&self) -> bool {
        self.membership_status == MembershipStatus::Confirmed && self.membership_type == MembershipType::Owner
    }
}

// org_id is usually the second path param ("/organizations/<org_id>"),
// but there are cases where it is a query value.
// First check the path, if this is not a valid uuid, try the query values.
fn get_org_id(request: &Request<'_>) -> Option<OrganizationId> {
    if let Some(Ok(org_id)) = request.param::<OrganizationId>(1) {
        Some(org_id)
    } else if let Some(Ok(org_id)) = request.query_value::<OrganizationId>("organizationId") {
        Some(org_id)
    } else {
        None
    }
}

// Special Guard to ensure that there is an organization id present
// If there is no org id trigger the Outcome::Forward.
// This is useful for endpoints which work for both organization and personal vaults, like purge.
pub struct OrgIdGuard;

#[rocket::async_trait]
impl<'r> FromRequest<'r> for OrgIdGuard {
    type Error = &'static str;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        match get_org_id(request) {
            Some(_) => Outcome::Success(OrgIdGuard),
            None => Outcome::Forward(rocket::http::Status::NotFound),
        }
    }
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for OrgHeaders {
    type Error = &'static str;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let headers = try_outcome!(Headers::from_request(request).await);

        // Extract the org_id from the request
        let url_org_id = get_org_id(request);

        match url_org_id {
            Some(org_id) if uuid::Uuid::parse_str(&org_id).is_ok() => {
                let conn = conn_or_not_now!(request);

                let user = headers.user;
                let membership = match Membership::try_find_by_user_and_org(&user.uuid, &org_id, &conn).await {
                    Ok(Some(membership)) => membership,
                    Ok(None) => err_handler!("The current user isn't member of the organization"),
                    Err(e) => return not_now(&e),
                };

                Outcome::Success(Self {
                    host: headers.host,
                    device: headers.device,
                    user,
                    membership_type: {
                        if let Some(member_type) = MembershipType::from_i32(membership.atype) {
                            member_type
                        } else {
                            // This should only happen if the DB is corrupted
                            err_handler!("Unknown user type in the database")
                        }
                    },
                    membership_status: {
                        if let Some(member_status) = MembershipStatus::from_i32(membership.status) {
                            // NOTE: add additional check for revoked if from_i32 is ever changed
                            // to return Revoked status.
                            member_status
                        } else {
                            err_handler!("User status is either revoked or invalid.")
                        }
                    },
                    membership,
                    ip: headers.ip,
                })
            }
            _ => err_handler!("Error getting the organization id"),
        }
    }
}

/// Keykeeper: the custom role that admits a confirmed member to this request,
/// if one does (keykeeper_roles::admitted). A database error is an error.
async fn custom_role(
    request: &Request<'_>,
    headers: &OrgHeaders,
) -> ApiResult<Option<crate::db::models::keykeeper_roles::CustomPermissions>> {
    if headers.membership_status != MembershipStatus::Confirmed {
        return Ok(None);
    }
    crate::db::models::keykeeper_roles::admitted(request, &headers.membership).await
}

pub struct AdminHeaders {
    pub host: String,
    pub device: Device,
    pub user: User,
    pub membership_type: MembershipType,
    pub ip: ClientIp,
    pub org_id: OrganizationId,
    /// Keykeeper: set when a custom role, not an owner or admin, was admitted.
    /// It acts as an admin, but only on regular members.
    pub custom_permissions: Option<crate::db::models::keykeeper_roles::CustomPermissions>,
}

impl AdminHeaders {
    pub async fn log_event(&self, event_type: EventType, source_uuid: &str, org_id: &OrganizationId, conn: &DbConn) {
        log_event(event_type, source_uuid, org_id, &self.user.uuid, self.device.atype, &self.ip.ip, conn).await;
    }
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for AdminHeaders {
    type Error = &'static str;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let headers = try_outcome!(OrgHeaders::from_request(request).await);
        // Keykeeper: an API key's token doesn't do admin work for someone
        // two-step login for admins covers (keykeeper_two_step::api_key_refused).
        match crate::api::core::keykeeper_two_step::api_key_refused(request, &headers.user.uuid).await {
            Ok(false) => {}
            Ok(true) => err_handler!(crate::api::core::keykeeper_two_step::API_KEY_REFUSED),
            Err(e) => return not_now(&e),
        }
        let role = match custom_role(request, &headers).await {
            Ok(role) => role,
            Err(e) => return not_now(&e),
        };
        if headers.is_confirmed_and_admin() {
            Outcome::Success(Self {
                host: headers.host,
                device: headers.device,
                user: headers.user,
                membership_type: headers.membership_type,
                ip: headers.ip,
                org_id: headers.membership.org_uuid,
                custom_permissions: None,
            })
        } else if let Some(role) = role {
            // Keykeeper: a custom role whose permissions cover this endpoint.
            Outcome::Success(Self {
                host: headers.host,
                device: headers.device,
                user: headers.user,
                membership_type: MembershipType::Admin,
                ip: headers.ip,
                org_id: headers.membership.org_uuid,
                custom_permissions: Some(role),
            })
        } else if crate::db::models::keykeeper_roles::member_reachable(request) {
            // Keykeeper: a route a member's own app asks on its own (the
            // organization's export): 404 for any confirmed member, so
            // asking doesn't sign them out.
            crate::db::models::keykeeper_roles::refuse_on_manager_route(
                request,
                &headers.membership,
                "You need to be Admin or Owner to call this endpoint",
            )
            .await
        } else {
            // Keykeeper: 404 for a custom member, 401 for everyone else.
            crate::db::models::keykeeper_roles::refuse(
                request,
                &headers.membership,
                "You need to be Admin or Owner to call this endpoint",
            )
            .await
        }
    }
}

// col_id is usually the fourth path param ("/organizations/<org_id>/collections/<col_id>"),
// but there could be cases where it is a query value.
// First check the path, if this is not a valid uuid, try the query values.
fn get_col_id(request: &Request<'_>) -> Option<CollectionId> {
    if let Some(Ok(col_id)) = request.param::<String>(3)
        && uuid::Uuid::parse_str(&col_id).is_ok()
    {
        return Some(col_id.into());
    }

    if let Some(Ok(col_id)) = request.query_value::<String>("collectionId")
        && uuid::Uuid::parse_str(&col_id).is_ok()
    {
        return Some(col_id.into());
    }

    None
}

/// The ManagerHeaders are used to check if you are at least a Manager
/// and have access to the specific collection provided via the <col_id>/collections/collectionId.
/// This does strict checking on the collection_id, ManagerHeadersLoose does not.
pub struct ManagerHeaders {
    pub host: String,
    pub device: Device,
    pub user: User,
    pub ip: ClientIp,
    pub org_id: OrganizationId,
    /// Keykeeper: set when a custom role that manages shared folders was
    /// admitted, not a manager of this folder. Its limits apply
    /// (keykeeper_roles::check_folder_access).
    pub custom_permissions: Option<crate::db::models::keykeeper_roles::CustomPermissions>,
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for ManagerHeaders {
    type Error = &'static str;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let headers = try_outcome!(OrgHeaders::from_request(request).await);
        // Keykeeper: an API key's token doesn't do admin work for someone
        // two-step login for admins covers (keykeeper_two_step::api_key_refused).
        match crate::api::core::keykeeper_two_step::api_key_refused(request, &headers.user.uuid).await {
            Ok(false) => {}
            Ok(true) => err_handler!(crate::api::core::keykeeper_two_step::API_KEY_REFUSED),
            Err(e) => return not_now(&e),
        }
        if headers.is_confirmed_and_manager() {
            if let Some(col_id) = get_col_id(request) {
                let conn = conn_or_not_now!(request);

                // Keykeeper: 404, not 401, which signs the web vault out, and
                // 503 when the database can't say.
                match Collection::is_coll_manageable_by_user(&col_id, &headers.membership.user_uuid, &conn).await {
                    Ok(true) => {}
                    Ok(false) => {
                        error!(target: "auth", "Not found: the current user isn't a manager for this collection");
                        return Outcome::Error((
                            rocket::http::Status::NotFound,
                            "The current user isn't a manager for this collection",
                        ));
                    }
                    Err(e) => return not_now(&e),
                }
            } else {
                error!(target: "auth", "Not found: error getting the collection id");
                return Outcome::Error((rocket::http::Status::NotFound, "Error getting the collection id"));
            }

            Outcome::Success(Self {
                host: headers.host,
                device: headers.device,
                user: headers.user,
                ip: headers.ip,
                org_id: headers.membership.org_uuid,
                custom_permissions: None,
            })
        } else {
            let admitted = match get_col_id(request) {
                Some(col_id) => {
                    crate::db::models::keykeeper_folder_permissions::admits_folder_manager(
                        request,
                        &headers.membership,
                        Some(&col_id),
                    )
                    .await
                }
                None => Ok(false),
            };
            match admitted {
                // Keykeeper: a regular member who manages this folder, on what
                // its dialog loads and saves (DESIGN.md, "Folders and
                // permissions").
                Ok(true) => Outcome::Success(Self {
                    host: headers.host,
                    device: headers.device,
                    user: headers.user,
                    ip: headers.ip,
                    org_id: headers.membership.org_uuid,
                    custom_permissions: None,
                }),
                Ok(false) => {
                    // Keykeeper: a custom role that manages shared folders, on
                    // a folder's routes its permissions cover. The handler
                    // checks the folder is one they reach (keykeeper_roles::Reach).
                    let role = match custom_role(request, &headers).await {
                        Ok(role) => role.filter(|_| get_col_id(request).is_some()),
                        Err(e) => return not_now(&e),
                    };
                    if let Some(role) = role {
                        return Outcome::Success(Self {
                            host: headers.host,
                            device: headers.device,
                            user: headers.user,
                            ip: headers.ip,
                            org_id: headers.membership.org_uuid,
                            custom_permissions: Some(role),
                        });
                    }
                    // Keykeeper: 404 for a confirmed member, custom or not (401
                    // and 403 sign the web vault out), as refuse for everyone else.
                    crate::db::models::keykeeper_roles::refuse_on_manager_route(
                        request,
                        &headers.membership,
                        "You need to be a Manager, Admin or Owner to call this endpoint",
                    )
                    .await
                }
                Err(e) => not_now(&e),
            }
        }
    }
}

impl From<ManagerHeaders> for Headers {
    fn from(h: ManagerHeaders) -> Headers {
        Headers {
            host: h.host,
            device: h.device,
            user: h.user,
            ip: h.ip,
        }
    }
}

/// The ManagerHeadersLoose is used when you at least need to be a Manager,
/// but there is no collection_id sent with the request (either in the path or as form data).
pub struct ManagerHeadersLoose {
    /// Keykeeper: set when a custom role was admitted (see AdminHeaders).
    pub custom_permissions: Option<crate::db::models::keykeeper_roles::CustomPermissions>,
    /// Keykeeper: a regular member admitted because they manage at least one
    /// folder (keykeeper_folder_permissions.rs).
    pub folder_manager: bool,
    pub host: String,
    pub device: Device,
    pub user: User,
    pub membership: Membership,
    pub ip: ClientIp,
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for ManagerHeadersLoose {
    type Error = &'static str;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let headers = try_outcome!(OrgHeaders::from_request(request).await);
        // Keykeeper: an API key's token doesn't do admin work for someone
        // two-step login for admins covers (keykeeper_two_step::api_key_refused).
        match crate::api::core::keykeeper_two_step::api_key_refused(request, &headers.user.uuid).await {
            Ok(false) => {}
            Ok(true) => err_handler!(crate::api::core::keykeeper_two_step::API_KEY_REFUSED),
            Err(e) => return not_now(&e),
        }
        let role = match custom_role(request, &headers).await {
            Ok(role) => role,
            Err(e) => return not_now(&e),
        };
        if headers.is_confirmed_and_manager() {
            Outcome::Success(Self {
                custom_permissions: None,
                folder_manager: false,
                host: headers.host,
                device: headers.device,
                user: headers.user,
                membership: headers.membership,
                ip: headers.ip,
            })
        } else if let Some(role) = role {
            // Keykeeper: a custom role whose permissions cover this endpoint.
            Outcome::Success(Self {
                custom_permissions: Some(role),
                folder_manager: false,
                host: headers.host,
                device: headers.device,
                user: headers.user,
                membership: headers.membership,
                ip: headers.ip,
            })
        } else {
            match crate::db::models::keykeeper_folder_permissions::admits_folder_manager(
                request,
                &headers.membership,
                None,
            )
            .await
            {
                // Keykeeper: a regular member who manages a folder, on what
                // their folders' dialogs load (DESIGN.md, "Folders and
                // permissions").
                Ok(true) => Outcome::Success(Self {
                    custom_permissions: None,
                    folder_manager: true,
                    host: headers.host,
                    device: headers.device,
                    user: headers.user,
                    membership: headers.membership,
                    ip: headers.ip,
                }),
                // Keykeeper: 404 for a confirmed member, custom or not (401 and
                // 403 sign the web vault out), as refuse for everyone else.
                Ok(false) => {
                    crate::db::models::keykeeper_roles::refuse_on_manager_route(
                        request,
                        &headers.membership,
                        "You need to be a Manager, Admin or Owner to call this endpoint",
                    )
                    .await
                }
                Err(e) => not_now(&e),
            }
        }
    }
}

impl From<ManagerHeadersLoose> for Headers {
    fn from(h: ManagerHeadersLoose) -> Headers {
        Headers {
            host: h.host,
            device: h.device,
            user: h.user,
            ip: h.ip,
        }
    }
}

impl ManagerHeaders {
    pub async fn from_loose(
        h: ManagerHeadersLoose,
        collections: &Vec<CollectionId>,
        conn: &DbConn,
    ) -> Result<ManagerHeaders, Error> {
        for col_id in collections {
            if uuid::Uuid::parse_str(col_id.as_ref()).is_err() {
                err!("Collection Id is malformed!");
            }
            // Keykeeper: a custom role's folders are checked by what it does
            // with each (keykeeper_roles::Reach), not as a manager's.
            if h.custom_permissions.is_none()
                && !Collection::is_coll_manageable_by_user(col_id, &h.membership.user_uuid, conn).await?
            {
                err!("Collection not found", "The current user isn't a manager for this collection")
            }
        }

        Ok(ManagerHeaders {
            host: h.host,
            device: h.device,
            user: h.user,
            ip: h.ip,
            org_id: h.membership.org_uuid,
            custom_permissions: h.custom_permissions,
        })
    }
}

pub struct OwnerHeaders {
    pub device: Device,
    pub user: User,
    pub ip: ClientIp,
    pub org_id: OrganizationId,
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for OwnerHeaders {
    type Error = &'static str;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let headers = try_outcome!(OrgHeaders::from_request(request).await);
        // Keykeeper: an API key's token doesn't do admin work for someone
        // two-step login for admins covers (keykeeper_two_step::api_key_refused).
        match crate::api::core::keykeeper_two_step::api_key_refused(request, &headers.user.uuid).await {
            Ok(false) => {}
            Ok(true) => err_handler!(crate::api::core::keykeeper_two_step::API_KEY_REFUSED),
            Err(e) => return not_now(&e),
        }
        if headers.is_confirmed_and_owner() {
            Outcome::Success(Self {
                device: headers.device,
                user: headers.user,
                ip: headers.ip,
                org_id: headers.membership.org_uuid,
            })
        } else {
            // Keykeeper: 404 for a custom member, 401 for everyone else.
            crate::db::models::keykeeper_roles::refuse(
                request,
                &headers.membership,
                "You need to be Owner to call this endpoint",
            )
            .await
        }
    }
}

pub struct OrgMemberHeaders {
    pub host: String,
    pub device: Device,
    pub user: User,
    pub membership: Membership,
    pub ip: ClientIp,
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for OrgMemberHeaders {
    type Error = &'static str;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let headers = try_outcome!(OrgHeaders::from_request(request).await);
        if headers.is_member() {
            Outcome::Success(Self {
                host: headers.host,
                device: headers.device,
                user: headers.user,
                membership: headers.membership,
                ip: headers.ip,
            })
        } else {
            err_handler!("You need to be a Member of the Organization to call this endpoint")
        }
    }
}

impl From<OrgMemberHeaders> for Headers {
    fn from(h: OrgMemberHeaders) -> Headers {
        Headers {
            host: h.host,
            device: h.device,
            user: h.user,
            ip: h.ip,
        }
    }
}

//
// Client IP address detection
//
#[derive(Copy, Clone)]
pub struct ClientIp {
    pub ip: IpAddr,
}

/// Parses a single entry of `ip_header_trusted_proxies`, which can be a CIDR range or a plain IP.
pub fn parse_trusted_proxy(entry: &str) -> Option<IpNet> {
    let entry = entry.trim();
    match entry.parse::<IpNet>() {
        Ok(net) => Some(net),
        // Without a prefix length it is a single address, which is a valid way to write this.
        Err(_) => entry.parse::<IpAddr>().ok().map(IpNet::from),
    }
}

/// The client IP header can be set by anyone able to reach us, so only accept it from a proxy we trust.
fn ip_header_is_trusted(remote: Option<IpAddr>) -> bool {
    let trusted = CONFIG.ip_header_trusted_proxies();
    let trusted = trusted.trim();
    if trusted.eq_ignore_ascii_case("all") {
        return true;
    }

    let Some(remote) = remote else {
        return false;
    };
    // A dual stack listener reports IPv4 clients as IPv4-mapped IPv6, which `is_global()` reports as
    // non global. That is what we want when blocking outgoing requests, but here it would trust them.
    let remote = remote.to_canonical();
    if trusted.eq_ignore_ascii_case("local") {
        return !crate::util::is_global(remote);
    }
    trusted.split(',').filter_map(parse_trusted_proxy).any(|net| net.contains(&remote))
}

/// Each proxy appends the address it received the request from to a list header (`X-Forwarded-For: client, proxy1`).
/// Like ASP.NET's ForwardedHeaders, walk the entries of every occurrence of the header from the right and take the
/// first one that isn't a trusted proxy. If they all are, the leftmost one is the client.
fn client_ip_from_header(req: &Request<'_>, header: &str, is_trusted: impl Fn(IpAddr) -> bool) -> Option<IpAddr> {
    let values: Vec<&str> = req.headers().get(header).collect();
    client_ip_from_header_values(&values, header, is_trusted)
}

fn client_ip_from_header_values(values: &[&str], header: &str, is_trusted: impl Fn(IpAddr) -> bool) -> Option<IpAddr> {
    let entries: Vec<&str> = values.iter().flat_map(|value| value.split(',')).map(str::trim).collect();

    let mut client_ip = None;
    for entry in entries.into_iter().rev() {
        let Ok(ip) = entry.parse() else {
            warn!("'{header}' header is malformed: {entry}");
            break;
        };
        client_ip = Some(ip);
        if !is_trusted(ip) {
            break;
        }
    }
    client_ip
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for ClientIp {
    type Error = ();

    async fn from_request(req: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let remote = req.remote().map(|r| r.ip());

        let ip = if CONFIG._ip_header_enabled() && ip_header_is_trusted(remote) {
            client_ip_from_header(req, &CONFIG.ip_header(), |ip| ip_header_is_trusted(Some(ip)))
        } else {
            if CONFIG._ip_header_enabled() && req.headers().get_one(&CONFIG.ip_header()).is_some() {
                // Log the canonical IP, which is what the user filter will need to match against
                let remote = remote.map(|ip| ip.to_canonical());
                debug!("Ignoring the '{}' header, {remote:?} is not a trusted proxy", CONFIG.ip_header());
            }
            None
        };

        let ip = ip.or(remote).unwrap_or_else(|| "0.0.0.0".parse().unwrap());

        Outcome::Success(ClientIp {
            ip,
        })
    }
}

#[derive(Copy, Clone)]
pub struct Secure {
    pub https: bool,
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for Secure {
    type Error = ();

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let headers = request.headers();

        // Try to guess from the headers
        let protocol = match headers.get_one("X-Forwarded-Proto") {
            Some(proto) => proto,
            None => {
                if env::var("ROCKET_TLS").is_ok() {
                    "https"
                } else {
                    "http"
                }
            }
        };

        Outcome::Success(Secure {
            https: protocol == "https",
        })
    }
}

pub struct WsAccessTokenHeader {
    pub access_token: Option<String>,
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for WsAccessTokenHeader {
    type Error = ();

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let headers = request.headers();

        // Get access_token
        let access_token = match headers.get_one("Authorization") {
            Some(a) => a.rsplit("Bearer ").next().map(String::from),
            None => None,
        };

        Outcome::Success(Self {
            access_token,
        })
    }
}

pub struct ClientVersion(pub semver::Version);

#[rocket::async_trait]
impl<'r> FromRequest<'r> for ClientVersion {
    type Error = &'static str;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let headers = request.headers();

        let Some(version) = headers.get_one("Bitwarden-Client-Version") else {
            err_handler!("No Bitwarden-Client-Version header provided")
        };

        let Ok(version) = semver::Version::parse(version) else {
            err_handler!("Invalid Bitwarden-Client-Version header provided")
        };

        Outcome::Success(ClientVersion(version))
    }
}

#[derive(Clone, Debug, Ord, PartialOrd, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthMethod {
    OrgApiKey,
    Password,
    Sso,
    UserApiKey,
    /// Keykeeper: the password grant with an approved sign-in request (a
    /// device's approval) instead of the master password. It refreshes like
    /// a password session, and never approves another sign-in.
    AuthRequest,
}

impl AuthMethod {
    pub fn scope(&self) -> String {
        match self {
            AuthMethod::OrgApiKey => "api.organization".to_owned(),
            AuthMethod::UserApiKey => "api".to_owned(),
            AuthMethod::Password | AuthMethod::Sso | AuthMethod::AuthRequest => "api offline_access".to_owned(),
        }
    }

    pub fn scope_vec(&self) -> Vec<String> {
        self.scope().split_whitespace().map(str::to_owned).collect()
    }

    pub fn check_scope(&self, scope: Option<&String>) -> ApiResult<String> {
        let method_scope = self.scope();
        match scope {
            None => err!("Missing scope"),
            Some(scope) if scope == &method_scope => Ok(method_scope),
            Some(scope) => err!(format!("Scope ({}) not supported", scope.escape_debug())),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub enum TokenWrapper {
    Access(String),
    Refresh(String),
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RefreshJwtClaims {
    // Not before
    pub nbf: i64,
    // Expiration time
    pub exp: i64,
    // Issuer
    pub iss: String,
    // Subject
    pub sub: AuthMethod,

    pub device_token: String,

    pub token: Option<TokenWrapper>,

    // Keykeeper: as in LoginJwtClaims, carried from refresh to refresh.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kk_sso_org: Option<OrganizationId>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AuthTokens {
    pub refresh_claims: RefreshJwtClaims,
    pub access_claims: LoginJwtClaims,
}

impl AuthTokens {
    pub fn refresh_token(&self) -> String {
        encode_jwt(&self.refresh_claims)
    }

    pub fn access_token(&self) -> String {
        self.access_claims.token()
    }

    pub fn expires_in(&self) -> i64 {
        self.access_claims.expires_in()
    }

    pub fn scope(&self) -> String {
        self.refresh_claims.sub.scope()
    }

    // Create refresh_token and access_token with default validity
    pub fn new(device: &Device, user: &User, sub: AuthMethod, client_id: Option<String>) -> Self {
        let time_now = Utc::now();

        let access_claims = LoginJwtClaims::default(device, user, &sub, client_id);

        let validity = if device.is_mobile() {
            *MOBILE_REFRESH_VALIDITY
        } else {
            *DEFAULT_REFRESH_VALIDITY
        };

        let refresh_claims = RefreshJwtClaims {
            nbf: time_now.timestamp(),
            exp: (time_now + validity).timestamp(),
            iss: JWT_LOGIN_ISSUER.to_string(),
            sub,
            device_token: device.refresh_token.clone(),
            token: None,
            kk_sso_org: None,
        };

        Self {
            refresh_claims,
            access_claims,
        }
    }

    /// Keykeeper: records the organization whose single sign-on started the
    /// session, when it counts for two-step login for admins.
    #[must_use]
    pub fn with_sso_org(mut self, org: Option<OrganizationId>) -> Self {
        self.access_claims.kk_sso_org.clone_from(&org);
        self.refresh_claims.kk_sso_org = org;
        self
    }
}

pub async fn refresh_tokens(
    ip: &ClientIp,
    refresh_token: &str,
    client_id: Option<String>,
    conn: &DbConn,
) -> ApiResult<(Device, AuthTokens)> {
    let refresh_claims = match decode_refresh(refresh_token) {
        Err(err) => {
            error!("Failed to decode refresh_token from {}: {err:?}", ip.ip);
            err_silent!("Invalid refresh token")
        }
        Ok(claims) => claims,
    };

    // Get device by refresh token
    // Keykeeper: by the sign-in session the token is, of the several a device
    // may have (a second tab of the web vault signs in beside the first): the
    // tokens below go on with that session.
    // A database error here, and in each check below, is an error of its own,
    // never "no such session": the token endpoint answers 503 to it, not
    // `invalid_grant`, which signs the person out.
    let Some(mut device) = Device::find_by_session_token(&refresh_claims.device_token, conn).await? else {
        err!("Invalid refresh token")
    };

    // Save to update `updated_at`.
    // Keykeeper: only while the session is still the device's, so a refresh
    // that read the device just before it was signed out doesn't bring it
    // back (Device::session_used).
    if !device.session_used(conn).await? {
        err!("Invalid refresh token")
    }

    let Some(user) = User::try_find_by_uuid(&device.user_uuid, conn).await? else {
        err!("Impossible to find user")
    };

    let auth_tokens = match refresh_claims.sub {
        AuthMethod::Sso if CONFIG.sso_enabled() && CONFIG.sso_auth_only_not_session() => {
            AuthTokens::new(&device, &user, refresh_claims.sub, client_id)
        }
        AuthMethod::Sso if CONFIG.sso_enabled() => {
            sso::exchange_refresh_token(&device, &user, client_id, refresh_claims).await?
        }
        AuthMethod::Password | AuthMethod::AuthRequest if CONFIG.sso_enabled() && CONFIG.sso_only() => {
            err!("SSO is now required, Login again")
        }
        // Keykeeper: a session an organization's single sign-on started goes on
        // only while the account is still linked where single sign-on is on
        // (unlinking, a tenant change, and turning it off end it).
        AuthMethod::Sso if !crate::api::core::keykeeper_sso::sso_session_live(&user.uuid, conn).await? => {
            err!("Single sign-on no longer signs in this account. Sign in again.")
        }
        // Keykeeper: someone an organization now requires to sign in with its
        // single sign-on signs in again, there, whether their session started
        // with the master password or with a device's approval.
        AuthMethod::Password | AuthMethod::AuthRequest
            if crate::api::core::keykeeper_sso::required_identifier(&user.uuid, conn).await?.is_some() =>
        {
            err!("Your organization requires you to sign in with single sign-on. Sign in again.")
        }
        // Keykeeper: someone whose role now requires two-step login, which
        // they don't have (they turned it off, were promoted, or it was turned
        // on), signs in again and sets it up there, whether the session began
        // with a password, single sign-on, or a device's approval. A session
        // single sign-on started counts for that organization only.
        AuthMethod::Sso | AuthMethod::Password | AuthMethod::AuthRequest
            if !crate::api::core::keykeeper_two_step::may_refresh(
                &user,
                if matches!(refresh_claims.sub, AuthMethod::Sso) {
                    refresh_claims.kk_sso_org.as_ref()
                } else {
                    None
                },
                conn,
            )
            .await? =>
        {
            err!(crate::api::core::keykeeper_two_step::REFRESH_REFUSED)
        }
        // Keykeeper: an organization's own single sign-on proves who someone
        // is once; the session is PassBundle's own, as for a password. A
        // session from a device's approval refreshes as a password's does, and
        // keeps saying how it began.
        AuthMethod::Sso | AuthMethod::Password | AuthMethod::AuthRequest => {
            AuthTokens::new(&device, &user, refresh_claims.sub, client_id).with_sso_org(refresh_claims.kk_sso_org)
        }
        _ => err!("Invalid auth method, cannot refresh token"),
    };

    Ok((device, auth_tokens))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client_ip(values: &[&str]) -> Option<IpAddr> {
        let is_trusted = |ip: IpAddr| match ip {
            IpAddr::V4(v4) => v4.is_private() || v4.is_loopback(),
            IpAddr::V6(v6) => v6.is_loopback(),
        };
        client_ip_from_header_values(values, "X-Forwarded-For", is_trusted)
    }

    fn ip(s: &str) -> Option<IpAddr> {
        Some(s.parse().unwrap())
    }

    #[test]
    fn ip_header_single_value() {
        assert_eq!(client_ip(&["203.0.113.5"]), ip("203.0.113.5"));
        assert_eq!(client_ip(&["10.0.0.7"]), ip("10.0.0.7"));
        assert_eq!(client_ip(&["2001:db8::1"]), ip("2001:db8::1"));
    }

    #[test]
    fn ip_header_uses_rightmost_untrusted_entry() {
        // Entries already in the request come before the one the proxy appended
        assert_eq!(client_ip(&["198.51.100.1, 203.0.113.5"]), ip("203.0.113.5"));
        // Trusted proxies on the right are skipped
        assert_eq!(client_ip(&["198.51.100.1, 203.0.113.5, 10.0.0.2, 127.0.0.1"]), ip("203.0.113.5"));
        // All trusted, so the leftmost entry is the client
        assert_eq!(client_ip(&["192.168.1.10, 10.0.0.2"]), ip("192.168.1.10"));
    }

    #[test]
    fn ip_header_reads_every_occurrence() {
        assert_eq!(client_ip(&["198.51.100.1", "203.0.113.5"]), ip("203.0.113.5"));
        assert_eq!(client_ip(&["198.51.100.1", "203.0.113.5, 10.0.0.2"]), ip("203.0.113.5"));
    }

    #[test]
    fn ip_header_malformed_entries() {
        assert_eq!(client_ip(&[]), None);
        assert_eq!(client_ip(&[""]), None);
        assert_eq!(client_ip(&["203.0.113.5, not-an-ip"]), None);
        // Stops at the malformed entry and keeps the closest proxy
        assert_eq!(client_ip(&["not-an-ip, 10.0.0.2"]), ip("10.0.0.2"));
    }
}

// Keykeeper: tokens, HS256 under the key from the server's secret (DESIGN.md,
// "The server's secret").
#[cfg(test)]
mod keykeeper_token_tests {
    use super::*;
    use serde_json::{Value, json};

    fn vectors() -> Value {
        serde_json::from_str(include_str!("vectors/server-secrets-v2.json")).unwrap()
    }

    /// docs/vectors/server-secrets-v2.json, made with Node's crypto: the
    /// tokens' key from the server's secret over `passbundle jwt v1`, its
    /// token opens with its claims and is that key's HMAC-SHA256, and every
    /// token the vectors refuse is refused (RS256, none, another secret,
    /// another label's key, HS384 under the same key, expired, another
    /// issuer).
    #[test]
    fn tokens_are_hs256_under_the_secrets_key_as_the_vectors_say() {
        let v = vectors();
        let secret = data_encoding::BASE64.decode(v["secret"].as_str().unwrap().as_bytes()).unwrap();
        let key = crate::keykeeper_server_secret::derive(&secret, crate::keykeeper_server_secret::JWT_LABEL);
        assert_eq!(data_encoding::HEXLOWER.encode(key.as_slice()), v["keys"]["jwt"]["key"].as_str().unwrap());
        let (_, decoding) = jwt_keys(&secret);
        let t = &v["tokens"];
        let issuer = t["issuer"].as_str().unwrap().to_owned();
        let token = t["token"].as_str().unwrap();
        assert_eq!(jsonwebtoken::decode_header(token).unwrap().alg, Algorithm::HS256);
        let claims: Value = decode_jwt_with(token, issuer.clone(), &decoding).unwrap();
        assert_eq!(claims, t["claims"]);
        let (signed, signature) = token.rsplit_once('.').unwrap();
        let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key.as_slice()), signed.as_bytes());
        assert_eq!(data_encoding::BASE64URL_NOPAD.encode(tag.as_ref()), signature);
        let refused = t["refused"].as_array().unwrap();
        assert_eq!(refused.len(), 7);
        // Every token taken that must be refused, named at once.
        let taken: Vec<&str> = refused
            .iter()
            .filter(|r| decode_jwt_with::<Value>(r["token"].as_str().unwrap(), issuer.clone(), &decoding).is_ok())
            .map(|r| r["why"].as_str().unwrap())
            .collect();
        assert!(taken.is_empty(), "tokens taken that must be refused: {taken:?}");
    }

    /// Every issuer the server has signs HS256 under the tokens' key, and
    /// takes back only that: a token signed RS256, one with no signature
    /// (`none`), one under another server's secret, and an expired one are
    /// each refused, and so is another issuer's.
    #[test]
    fn every_issuer_signs_hs256_and_refuses_rs256_none_another_secret_and_expired() {
        signing_key_for_tests();
        let origin = CONFIG.domain_origin();
        let issuers = [
            JWT_LOGIN_ISSUER.to_string(),
            JWT_INVITE_ISSUER.to_string(),
            JWT_EMERGENCY_ACCESS_INVITE_ISSUER.to_string(),
            JWT_DELETE_ISSUER.to_string(),
            JWT_VERIFYEMAIL_ISSUER.to_string(),
            JWT_ADMIN_ISSUER.to_string(),
            JWT_SEND_ISSUER.to_string(),
            JWT_ORG_API_KEY_ISSUER.to_string(),
            JWT_FILE_DOWNLOAD_ISSUER.to_string(),
            JWT_REGISTER_VERIFY_ISSUER.to_string(),
            JWT_2FA_REMEMBER_ISSUER.to_string(),
            // Two-step login's settings (two_factor.rs) and single sign-on's (sso.rs).
            format!("{origin}|api.2fa"),
            format!("{origin}|sso"),
        ];
        let rsa = Rsa::generate(2048).unwrap();
        let rsa_key = EncodingKey::from_rsa_pem(&rsa.private_key_to_pem().unwrap()).unwrap();
        let (another_secret, _) = jwt_keys(b"another server's own secret.....");
        let now = Utc::now().timestamp();
        // Every token taken that must be refused, named at once.
        let mut taken = Vec::new();
        for issuer in &issuers {
            let claims = json!({"nbf": now - 60, "exp": now + 300, "iss": issuer, "sub": "someone"});
            let token = encode_jwt(&claims);
            assert_eq!(jsonwebtoken::decode_header(&token).unwrap().alg, Algorithm::HS256, "{issuer}");
            let opened: Value = decode_jwt(&token, issuer.clone()).unwrap();
            assert_eq!(opened["sub"], "someone", "{issuer}");

            let rs256 = jsonwebtoken::encode(&Header::new(Algorithm::RS256), &claims, &rsa_key).unwrap();
            let none = format!(
                "{}.{}.",
                data_encoding::BASE64URL_NOPAD.encode(br#"{"typ":"JWT","alg":"none"}"#),
                data_encoding::BASE64URL_NOPAD.encode(claims.to_string().as_bytes())
            );
            let forged = jsonwebtoken::encode(&Header::new(Algorithm::HS256), &claims, &another_secret).unwrap();
            let expired = encode_jwt(&json!({"nbf": now - 600, "exp": now - 120, "iss": issuer, "sub": "someone"}));
            let elsewhere =
                encode_jwt(&json!({"nbf": now - 60, "exp": now + 300, "iss": "elsewhere", "sub": "someone"}));
            for (why, refused) in [
                ("RS256", rs256),
                ("none", none),
                ("another secret", forged),
                ("expired", expired),
                ("another issuer", elsewhere),
            ] {
                if decode_jwt::<Value>(&refused, issuer.clone()).is_ok() {
                    taken.push(format!("{issuer}: {why}"));
                }
            }
        }
        assert!(taken.is_empty(), "tokens taken that must be refused: {taken:#?}");
    }

    /// The tokens the server hands out read back through their own issuer's
    /// check, and not through another's.
    #[test]
    fn each_kind_of_token_reads_back_only_as_itself() {
        signing_key_for_tests();
        let user: UserId = "6a1f0c2e-8b3d-4c5e-9f60-7a8b9c0d1e2f".to_owned().into();
        let verify = encode_jwt(&generate_register_verify_claims("ana@example.test".to_owned(), None, true));
        assert_eq!(decode_register_verify(&verify).unwrap().sub, "ana@example.test");
        let download = encode_jwt(&generate_file_download_claims(
            "1b2c3d4e-5f60-4718-89a0-b1c2d3e4f506".to_owned().into(),
            AttachmentId("a1b2c3d4e5f6a7b8c9d0".to_owned()),
        ));
        assert_eq!(decode_file_download(&download).unwrap().file_id.to_string(), "a1b2c3d4e5f6a7b8c9d0");
        let mut account = User::new("ana@example.test", None);
        account.uuid = user.clone();
        let delete = encode_jwt(&generate_delete_claims(&account).unwrap());
        assert_eq!(decode_delete(&delete).unwrap().sub, user.to_string());
        let remember = encode_jwt(&generate_2fa_remember_claims("device-1".to_owned().into(), user.clone()));
        assert_eq!(decode_2fa_remember(&remember).unwrap().user_uuid, user);
        for (token, others) in [
            (&verify, [decode_delete(&verify).is_err(), decode_send(&verify).is_err(), decode_admin(&verify).is_err()]),
            (
                &delete,
                [decode_verify_email(&delete).is_err(), decode_send(&delete).is_err(), decode_admin(&delete).is_err()],
            ),
        ] {
            assert!(others.iter().all(|refused| *refused), "{token}");
        }
    }
}
