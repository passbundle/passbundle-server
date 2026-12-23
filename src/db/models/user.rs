use chrono::{NaiveDateTime, TimeDelta, Utc};
use derive_more::{AsRef, Deref, Display, From};
use diesel::prelude::*;
use serde_json::Value;

use crate::{
    CONFIG,
    api::EmptyResult,
    crypto,
    db::{
        DbConn,
        models::DeviceId,
        schema::{emergency_access, invitations, sso_users, twofactor_incomplete, users, users_organizations},
    },
    error::MapResult,
    sso::OIDCIdentifier,
    util::{format_date, get_uuid, retry},
};
use macros::UuidFromParam;

use super::{
    AuthRequest, Cipher, Device, EmergencyAccess, Favorite, Folder, Membership, MembershipType, TwoFactor,
    TwoFactorIncomplete,
};

/// Keykeeper: the label and the stored form's prefix of a two-step recovery
/// code's hash (`User::two_step_recovery_hash`).
const TWO_STEP_RECOVERY_LABEL: &[u8] = b"passbundle two-step recovery code v1";
const TWO_STEP_RECOVERY_PREFIX: &str = "h1.";

#[derive(Identifiable, Queryable, Insertable, AsChangeset, Selectable)]
#[diesel(table_name = users)]
#[diesel(treat_none_as_null = true)]
#[diesel(primary_key(uuid))]
pub struct User {
    pub uuid: UserId,
    pub enabled: bool,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
    pub verified_at: Option<NaiveDateTime>,
    pub last_verifying_at: Option<NaiveDateTime>,
    pub login_verify_count: i32,

    pub email: String,
    pub email_new: Option<String>,
    pub email_new_token: Option<String>,
    pub name: String,

    pub password_hash: Vec<u8>,
    pub salt: Vec<u8>,
    pub password_iterations: i32,
    pub password_hint: Option<String>,

    pub akey: String,
    pub private_key: Option<String>,
    pub public_key: Option<String>,

    #[diesel(column_name = "totp_secret")] // Note, this is only added to the UserDb structs, not to User
    _totp_secret: Option<String>,
    pub totp_recover: Option<String>,

    pub security_stamp: String,
    pub stamp_exception: Option<String>,

    pub equivalent_domains: String,
    pub excluded_globals: String,

    pub client_kdf_type: i32,
    pub client_kdf_iter: i32,
    pub client_kdf_memory: Option<i32>,
    pub client_kdf_parallelism: Option<i32>,

    pub api_key: Option<String>,

    pub avatar_color: Option<String>,

    pub external_id: Option<String>, // Todo: Needs to be removed in the future, this is not used anymore.

    pub key_id: Option<KeyId>,

    /// Keykeeper: the account's hybrid key pair (DESIGN.md, "Quantum-safe
    /// encryption", "Keys"): its public key (base64, 1,668 bytes), which
    /// organization keys are wrapped to, and its private form, a type 2
    /// string under the user key that the server can't open.
    pub keykeeper_kem_public_key: Option<String>,
    pub keykeeper_kem_private_key: Option<String>,
}

#[derive(Identifiable, Queryable, Insertable)]
#[diesel(table_name = invitations)]
#[diesel(primary_key(email))]
pub struct Invitation {
    pub email: String,
}

#[derive(Identifiable, Queryable, Insertable, Selectable)]
#[diesel(table_name = sso_users)]
#[diesel(primary_key(user_uuid))]
pub struct SsoUser {
    pub user_uuid: UserId,
    pub identifier: OIDCIdentifier,
}

pub enum UserKdfType {
    Pbkdf2 = 0,
    Argon2id = 1,
}

enum UserStatus {
    Enabled = 0,
    Invited = 1,
    _Disabled = 2,
}

#[derive(Serialize, Deserialize)]
pub struct UserStampException {
    pub routes: Vec<String>,
    pub security_stamp: String,
    pub expire: i64,
}

/// Local methods
impl User {
    /// Keykeeper: an account's KDF settings until its first master password sets its own (someone invited, or
    /// joined with single sign-on), which is also what that first password is made with: a new account's,
    /// Argon2id at 64 MiB, 6 passes, 4 lanes, so such an email answers the prelogin as a new account does
    /// (DESIGN.md, "Password KDFs"). Upstream's are PBKDF2 at 600,000.
    pub const CLIENT_KDF_TYPE_DEFAULT: i32 = UserKdfType::Argon2id as i32;
    pub const CLIENT_KDF_ITER_DEFAULT: i32 = 6;
    pub const CLIENT_KDF_MEMORY_DEFAULT: Option<i32> = Some(64);
    pub const CLIENT_KDF_PARALLELISM_DEFAULT: Option<i32> = Some(4);

    pub fn new(email: &str, name: Option<String>) -> Self {
        let now = Utc::now().naive_utc();
        let email = email.to_lowercase();

        Self {
            uuid: UserId(get_uuid()),
            enabled: true,
            created_at: now,
            updated_at: now,
            verified_at: None,
            last_verifying_at: None,
            login_verify_count: 0,
            name: name.unwrap_or(email.clone()),
            email,
            akey: String::new(),
            email_new: None,
            email_new_token: None,

            password_hash: Vec::new(),
            salt: crypto::get_random_bytes::<64>().to_vec(),
            password_iterations: CONFIG.password_iterations(),

            security_stamp: get_uuid(),
            stamp_exception: None,

            password_hint: None,
            private_key: None,
            public_key: None,

            _totp_secret: None,
            totp_recover: None,

            equivalent_domains: "[]".to_owned(),
            excluded_globals: "[]".to_owned(),

            client_kdf_type: Self::CLIENT_KDF_TYPE_DEFAULT,
            client_kdf_iter: Self::CLIENT_KDF_ITER_DEFAULT,
            client_kdf_memory: Self::CLIENT_KDF_MEMORY_DEFAULT,
            client_kdf_parallelism: Self::CLIENT_KDF_PARALLELISM_DEFAULT,

            api_key: None,

            avatar_color: None,

            external_id: None, // Todo: Needs to be removed in the future, this is not used anymore.

            key_id: None,

            keykeeper_kem_public_key: None,
            keykeeper_kem_private_key: None,
        }
    }

    /// Keykeeper: the same account with the settings one made before new accounts defaulted to Argon2id has
    /// (PBKDF2 at 600,000), for tests of what such an account keeps.
    #[cfg(test)]
    #[must_use]
    pub fn with_pbkdf2(mut self) -> Self {
        self.client_kdf_type = UserKdfType::Pbkdf2 as i32;
        self.client_kdf_iter = 600_000;
        self.client_kdf_memory = None;
        self.client_kdf_parallelism = None;
        self
    }

    pub fn check_valid_password(&self, password: &str) -> bool {
        crypto::verify_password_hash(
            password.as_bytes(),
            &self.salt,
            &self.password_hash,
            self.password_iterations.cast_unsigned(),
        )
    }

    pub fn master_password_salt(&self) -> String {
        self.email.trim().to_lowercase()
    }

    // Keykeeper: the two-step recovery code is kept only as a hash (DESIGN.md,
    // "Two-step login at sign-up", in the meta repo; NIST SP 800-63B-4 asks
    // for saved recovery codes to be stored hashed), in upstream's column:
    // `h1.` and the base64 of SHA-256 of `passbundle two-step recovery code
    // v1`, a zero byte, and the code in its canonical form. The code itself is
    // shown once, by the request that makes it, and kept nowhere, so a copy of
    // the database can't be used to turn someone's two-step login off. The
    // meta repo's `docs/vectors/recovery-code-v1.json` (`twoStep`) pins it.

    /// A two-step recovery code as typed, in its canonical form: every space,
    /// tab, line feed, carriage return, and hyphen taken out and the letters
    /// lowercased, which must leave exactly 32 characters, each a to z or 2
    /// to 7 (upstream's code is 20 random bytes in base32). Anything else
    /// isn't one.
    pub fn two_step_recovery_canonical(typed: &str) -> Option<String> {
        let mut canonical: String = typed.chars().filter(|c| !matches!(c, ' ' | '\t' | '\n' | '\r' | '-')).collect();
        canonical.make_ascii_lowercase();
        let form = canonical.len() == 32 && canonical.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'));
        form.then_some(canonical)
    }

    /// What the server keeps of a two-step recovery code in its canonical form.
    pub fn two_step_recovery_hash(canonical: &str) -> String {
        let mut hashed = Vec::with_capacity(TWO_STEP_RECOVERY_LABEL.len() + 1 + canonical.len());
        hashed.extend_from_slice(TWO_STEP_RECOVERY_LABEL);
        hashed.push(0);
        hashed.extend_from_slice(canonical.as_bytes());
        let digest = ring::digest::digest(&ring::digest::SHA256, &hashed);
        format!("{TWO_STEP_RECOVERY_PREFIX}{}", data_encoding::BASE64.encode(digest.as_ref()))
    }

    /// Whether a typed two-step recovery code is the account's: its hash,
    /// compared in constant time with the one kept. A code kept in the clear
    /// from before matches nothing.
    pub fn check_valid_recovery_code(&self, recovery_code: &str) -> bool {
        let (Some(kept), Some(canonical)) =
            (self.totp_recover.as_deref(), Self::two_step_recovery_canonical(recovery_code))
        else {
            return false;
        };
        crypto::ct_eq(Self::two_step_recovery_hash(&canonical), kept)
    }

    pub fn check_valid_api_key(&self, key: &str) -> bool {
        matches!(self.api_key, Some(ref api_key) if crypto::ct_eq(api_key, key))
    }

    /// Set the password hash generated
    /// And resets the security_stamp. Based upon the allow_next_route the security_stamp will be different.
    ///
    /// # Arguments
    ///
    /// * `password` - A str which contains a hashed version of the users master password.
    /// * `new_key` - A String  which contains the new aKey value of the users master password.
    /// * `allow_next_route` - A Option<Vec<String>> with the function names of the next allowed (rocket) routes.
    ///   These routes are able to use the previous stamp id for the next 2 minutes.
    ///   After these 2 minutes this stamp will expire.
    ///
    pub async fn set_password(
        &mut self,
        password: &str,
        new_key: Option<String>,
        reset_security_stamp: bool,
        allow_next_route: Option<Vec<String>>,
        conn: &DbConn,
    ) -> EmptyResult {
        self.password_hash =
            crypto::hash_password(password.as_bytes(), &self.salt, self.password_iterations.cast_unsigned());

        if let Some(route) = allow_next_route {
            self.set_stamp_exception(route);
        }

        if let Some(new_key) = new_key {
            self.akey = new_key;
        }

        if reset_security_stamp {
            self.reset_security_stamp(conn).await?;
        }
        Ok(())
    }

    // Keykeeper: a new stamp, which ends every session when it's saved, in
    // the save's transaction (`save_from`; keykeeper_whole_saves,
    // `end_sessions`): each device's refresh token, its remembered two-step
    // login and its phones' push addresses, any setup session for two-step
    // login for admins, and every web vault tab's reload key once it's saved.
    // So a save that's refused ends no session. Its callers await it, as
    // upstream's.
    pub fn reset_security_stamp(&mut self, _conn: &DbConn) -> impl Future<Output = EmptyResult> + use<> {
        self.security_stamp = get_uuid();
        std::future::ready(Ok(()))
    }

    /// Set the stamp_exception to only allow a subsequent request matching a specific route using the current security-stamp.
    ///
    /// # Arguments
    /// * `route_exception` - A Vec<String> with the function names of the next allowed (rocket) routes.
    ///   These routes are able to use the previous stamp id for the next 2 minutes.
    ///   After these 2 minutes this stamp will expire.
    ///
    pub fn set_stamp_exception(&mut self, route_exception: Vec<String>) {
        let stamp_exception = UserStampException {
            routes: route_exception,
            security_stamp: self.security_stamp.clone(),
            expire: (Utc::now() + TimeDelta::try_minutes(2).unwrap()).timestamp(),
        };
        self.stamp_exception = Some(serde_json::to_string(&stamp_exception).unwrap_or_default());
    }

    /// Resets the stamp_exception to prevent re-use of the previous security-stamp
    pub fn reset_stamp_exception(&mut self) {
        self.stamp_exception = None;
    }

    pub fn display_name(&self) -> &str {
        // default to email if name is empty
        if self.name.is_empty() {
            &self.email
        } else {
            &self.name
        }
    }
}

/// Database methods
impl User {
    /// Keykeeper: deletes the account an invitation made, after that
    /// invitation couldn't go through, but only while it's still an unused
    /// placeholder: never registered, in no organization, and no one's
    /// emergency contact. Another invitation may have taken it meanwhile, and
    /// that one stays. Its invitation goes with it, so a server that's closed
    /// to sign-ups doesn't keep letting that address in. Answers whether it
    /// was deleted.
    pub async fn delete_if_unused_placeholder(uuid: &UserId, conn: &DbConn) -> crate::api::ApiResult<bool> {
        conn.run(move |conn| {
            conn.transaction::<_, diesel::result::Error, _>(|conn| {
                let Some(email) = users::table
                    .filter(users::uuid.eq(uuid))
                    .filter(users::password_hash.eq(Vec::<u8>::new()))
                    .select(users::email)
                    .first::<String>(conn)
                    .optional()?
                else {
                    return Ok(false);
                };
                let places = users_organizations::table.filter(users_organizations::user_uuid.eq(uuid));
                let contacts = emergency_access::table.filter(emergency_access::grantee_uuid.eq(uuid));
                let deleted = diesel::delete(
                    users::table
                        .filter(users::uuid.eq(uuid))
                        .filter(users::password_hash.eq(Vec::<u8>::new()))
                        .filter(diesel::dsl::not(diesel::dsl::exists(places)))
                        .filter(diesel::dsl::not(diesel::dsl::exists(contacts))),
                )
                .execute(conn)?;
                if deleted > 0 {
                    diesel::delete(invitations::table.filter(invitations::email.eq(email))).execute(conn)?;
                }
                Ok(deleted > 0)
            })
            .map_res("Error deleting an unused invited account")
        })
        .await
    }
}

impl User {
    pub fn verified(&self) -> bool {
        !CONFIG.mail_enabled() || self.verified_at.is_some()
    }

    /// The `accountKeys` object (upstream's `PrivateKeysResponseModel`), null without a key pair
    pub fn account_keys_json(&self) -> Value {
        if self.private_key.is_some() {
            json!({
                "publicKeyEncryptionKeyPair": {
                    "wrappedPrivateKey": self.private_key,
                    "publicKey": self.public_key,
                    "signedPublicKey": null,
                    "object": "publicKeyEncryptionKeyPair",
                },
                "securityState": null,
                "signatureKeyPair": null,
                "object": "privateKeys"
            })
        } else {
            Value::Null
        }
    }

    pub async fn to_json(&self, conn: &DbConn) -> Value {
        let mut orgs_json = Vec::new();
        for c in Membership::find_confirmed_by_user(&self.uuid, conn).await {
            orgs_json.push(c.to_json(conn).await);
        }

        let mut orgs_new_json = Vec::new();
        for c in Membership::find_accepted_and_confirmed_by_user(&self.uuid, conn).await {
            orgs_new_json.push(c.to_json(conn).await);
        }

        let twofactor_enabled = !TwoFactor::find_by_user(&self.uuid, conn).await.is_empty();

        // TODO: Might want to save the status field in the DB
        let status = if self.password_hash.is_empty() {
            UserStatus::Invited
        } else {
            UserStatus::Enabled
        };

        let account_keys = self.account_keys_json();

        let mut profile = json!({
            "_status": status as i32,
            "accountKeys": account_keys,
            "id": self.uuid,
            "name": self.name,
            "email": self.email,
            "emailVerified": self.verified(),
            "premium": true,
            "premiumFromOrganization": false,
            "culture": "en-US",
            "twoFactorEnabled": twofactor_enabled,
            "key": self.akey,
            "privateKey": self.private_key,
            // Keykeeper: the account's hybrid key pair (keykeeper_hybrid).
            "keykeeperKemPublicKey": self.keykeeper_kem_public_key,
            "keykeeperKemPrivateKey": self.keykeeper_kem_private_key,
            "securityStamp": self.security_stamp,
            "organizations": orgs_json,
            "organizationsNew": orgs_new_json,
            "providers": [],
            "providerOrganizations": [],
            "forcePasswordReset": false,
            "avatarColor": self.avatar_color,
            "usesKeyConnector": false,
            "creationDate": format_date(&self.created_at),
            "object": "profile",
        });
        // Keykeeper: what the person's plans give, where PLANS_ENFORCED is
        // set. With it off this adds `keykeeperPlan` and changes nothing
        // (DESIGN.md, "Plans and billing").
        super::put_in_profile(&mut profile, &self.uuid, conn).await;
        // Keykeeper: whether they ask again before a passkey sign-in,
        // `{"mode", "encryptedSites"}`, their chosen sites encrypted with
        // their account's key (keykeeper_passkey_ask_again). Upstream's apps
        // ignore it.
        profile["keykeeperPasskeyAskAgain"] =
            crate::api::core::keykeeper_passkey_ask_again::own_setting(&self.uuid, conn).await.to_json();
        profile
    }

    pub async fn save(&mut self, conn: &DbConn) -> EmptyResult {
        // Keykeeper: whole, only if what only the account's own saves change
        // (its keys, password, KDF settings, email, and sessions) is still as
        // this copy has it; otherwise nothing is saved. A save that means to
        // change them is `save_from` (keykeeper_stale_saves).
        let read = super::Credentials::of(self);
        self.save_from(&read, conn).await
    }

    pub async fn delete(&self, conn: &DbConn) -> EmptyResult {
        for member in Membership::find_confirmed_by_user(&self.uuid, conn).await {
            if member.atype == MembershipType::Owner
                && Membership::count_confirmed_by_org_and_type(&member.org_uuid, MembershipType::Owner, conn).await <= 1
            {
                err!("Can't delete last owner")
            }
        }

        // Keykeeper: what a payment provider bills this account for is canceled
        // there first, so nobody is charged for an account that's gone. A
        // provider that can't be reached is logged for the operator and never
        // stops the deletion (keykeeper_billing::cancel_at_provider).
        crate::keykeeper_billing::cancel_at_provider(&super::PlanOwner::User(self.uuid.clone()), conn).await?;

        super::Send::delete_all_by_user(&self.uuid, conn).await?;
        EmergencyAccess::delete_all_by_user(&self.uuid, conn).await?;
        EmergencyAccess::delete_all_by_grantee_email(&self.email, conn).await?;
        Membership::delete_all_by_user(&self.uuid, conn).await?;
        Cipher::delete_all_by_user(&self.uuid, conn).await?;
        Favorite::delete_all_by_user(&self.uuid, conn).await?;
        Folder::delete_all_by_user(&self.uuid, conn).await?;
        AuthRequest::delete_all_by_user(&self.uuid, conn).await?;
        Device::delete_all_by_user(&self.uuid, conn).await?;
        TwoFactor::delete_all_by_user(&self.uuid, conn).await?;
        TwoFactorIncomplete::delete_all_by_user(&self.uuid, conn).await?;
        Invitation::take(&self.email, conn).await; // Delete invitation if any

        conn.run(move |conn| {
            diesel::delete(users::table.filter(users::uuid.eq(&self.uuid))).execute(conn).map_res("Error deleting user")
        })
        .await
    }

    pub async fn update_uuid_revision(uuid: &UserId, conn: &DbConn) {
        if let Err(e) = Self::update_revision_impl(uuid, &Utc::now().naive_utc(), conn).await {
            warn!("Failed to update revision for {uuid}: {e:#?}");
        }
    }

    pub async fn update_all_revisions(conn: &DbConn) -> EmptyResult {
        let updated_at = Utc::now().naive_utc();

        conn.run(move |conn| {
            retry(|| diesel::update(users::table).set(users::updated_at.eq(updated_at)).execute(conn), 10)
                .map_res("Error updating revision date for all users")
        })
        .await
    }

    pub async fn update_revision(&mut self, conn: &DbConn) -> EmptyResult {
        self.updated_at = Utc::now().naive_utc();

        Self::update_revision_impl(&self.uuid, &self.updated_at, conn).await
    }

    async fn update_revision_impl(uuid: &UserId, date: &NaiveDateTime, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            retry(
                || {
                    diesel::update(users::table.filter(users::uuid.eq(uuid)))
                        .set(users::updated_at.eq(date))
                        .execute(conn)
                },
                10,
            )
            .map_res("Error updating user revision")
        })
        .await
    }

    pub async fn find_by_mail(mail: &str, conn: &DbConn) -> Option<Self> {
        let lower_mail = mail.to_lowercase();
        conn.run(move |conn| users::table.filter(users::email.eq(lower_mail)).first::<Self>(conn).ok()).await
    }

    pub async fn find_by_uuid(uuid: &UserId, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| users::table.filter(users::uuid.eq(uuid)).first::<Self>(conn).ok()).await
    }

    pub async fn find_by_device_for_email2fa(device_uuid: &DeviceId, conn: &DbConn) -> Option<Self> {
        if let Some(user_uuid) = conn
            .run(move |conn| {
                twofactor_incomplete::table
                    .filter(twofactor_incomplete::device_uuid.eq(device_uuid))
                    .order_by(twofactor_incomplete::login_time.desc())
                    .select(twofactor_incomplete::user_uuid)
                    .first::<UserId>(conn)
                    .ok()
            })
            .await
        {
            return Self::find_by_uuid(&user_uuid, conn).await;
        }
        None
    }

    pub async fn get_all(conn: &DbConn) -> Vec<(Self, Option<SsoUser>)> {
        conn.run(move |conn| {
            users::table
                .left_join(sso_users::table)
                .select(<(Self, Option<SsoUser>)>::as_select())
                .load(conn)
                .expect("Error loading groups for user")
                .into_iter()
                .collect()
        })
        .await
    }

    pub async fn last_active(&self, conn: &DbConn) -> Option<NaiveDateTime> {
        match Device::find_latest_active_by_user(&self.uuid, conn).await {
            Some(device) => Some(device.updated_at),
            None => None,
        }
    }
}

impl Invitation {
    pub fn new(email: &str) -> Self {
        let email = email.to_lowercase();
        Self {
            email,
        }
    }

    pub async fn save(&self, conn: &DbConn) -> EmptyResult {
        if !crate::util::is_valid_email(&self.email) {
            err!(format!("Invitation email {} is not a valid email address", self.email.escape_debug()))
        }

        db_run! { conn:
            // Not checking for ForeignKey Constraints here
            // Table invitations does not have any ForeignKey Constraints.
            mysql {
                diesel::insert_into(invitations::table)
                    .values(self)
                    .on_conflict(diesel::dsl::DuplicatedKeys)
                    .do_nothing()
                    .execute(conn)
                    .map_res("Error saving invitation")
            }
            postgresql, sqlite {
                diesel::insert_into(invitations::table)
                    .values(self)
                    .on_conflict(invitations::email)
                    .do_nothing()
                    .execute(conn)
                    .map_res("Error saving invitation")
            }
        }
    }

    pub async fn delete(self, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::delete(invitations::table.filter(invitations::email.eq(self.email)))
                .execute(conn)
                .map_res("Error deleting invitation")
        })
        .await
    }

    pub async fn find_by_mail(mail: &str, conn: &DbConn) -> Option<Self> {
        let lower_mail = mail.to_lowercase();
        conn.run(move |conn| invitations::table.filter(invitations::email.eq(lower_mail)).first::<Self>(conn).ok())
            .await
    }

    pub async fn take(mail: &str, conn: &DbConn) -> bool {
        match Self::find_by_mail(mail, conn).await {
            Some(invitation) => invitation.delete(conn).await.is_ok(),
            None => false,
        }
    }
}

#[derive(
    Clone,
    Debug,
    DieselNewType,
    FromForm,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    AsRef,
    Deref,
    Display,
    From,
    UuidFromParam,
)]
#[deref(forward)]
#[from(forward)]
pub struct UserId(String);

#[derive(
    Clone,
    Debug,
    DieselNewType,
    FromForm,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    AsRef,
    Deref,
    Display,
    From,
    UuidFromParam,
)]
#[deref(forward)]
#[from(forward)]
pub struct KeyId(String);

impl SsoUser {
    pub async fn save(&self, conn: &DbConn) -> EmptyResult {
        db_run! { conn:
            mysql {
                diesel::insert_into(sso_users::table)
                    .values(self)
                    .execute(conn)
                    .map_res("Error saving SSO user")
            }
            postgresql, sqlite {
                diesel::insert_into(sso_users::table)
                    .values(self)
                    .execute(conn)
                    .map_res("Error saving SSO user")
            }
        }
    }

    pub async fn find_by_identifier(identifier: &str, conn: &DbConn) -> Option<(User, Self)> {
        conn.run(move |conn| {
            users::table
                .inner_join(sso_users::table)
                .select(<(User, Self)>::as_select())
                .filter(sso_users::identifier.eq(identifier))
                .first::<(User, Self)>(conn)
                .ok()
        })
        .await
    }

    pub async fn find_by_mail(mail: &str, conn: &DbConn) -> Option<(User, Option<Self>)> {
        let lower_mail = mail.to_lowercase();

        conn.run(move |conn| {
            users::table
                .left_join(sso_users::table)
                .select(<(User, Option<Self>)>::as_select())
                .filter(users::email.eq(lower_mail))
                .first::<(User, Option<Self>)>(conn)
                .ok()
        })
        .await
    }

    pub async fn delete(user_uuid: &UserId, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::delete(sso_users::table.filter(sso_users::user_uuid.eq(user_uuid)))
                .execute(conn)
                .map_res("Error deleting sso user")
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::User;

    // Keykeeper: the meta repo's docs/vectors/recovery-code-v1.json, `twoStep`:
    // four typed forms of one two-step recovery code and the one hash kept for
    // all of them, another code and its hash, and typed forms that aren't a
    // code ("form": refused before anything is compared).
    const CANONICAL: &str = "jbswy3dpehpk3pxpkrsxg2lomvzxg43u";
    const KEPT: &str = "h1.Du3PKqgDM6lDqPI1Vh4qlnCPi35bDmc08fYwa0Eno5E=";
    const TYPED: [&str; 4] = [
        // As the server shows it.
        "JBSWY3DPEHPK3PXPKRSXG2LOMVZXG43U",
        // In fours with spaces.
        "JBSW Y3DP EHPK 3PXP KRSX G2LO MVZX G43U",
        // Lowercase with hyphens.
        "jbsw-y3dp-ehpk-3pxp-krsx-g2lo-mvzx-g43u",
        // With a line break.
        "JBSWY3DPEHPK3PXP\nKRSXG2LOMVZXG43U",
    ];
    const OTHER_TYPED: &str = "MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U";
    const OTHER_KEPT: &str = "h1.xT9NIKaHEjtjk9ImbJWnO9DSm+VmXPdc4Au0YQil9Y0=";
    const REFUSED: [&str; 4] = [
        // A non-breaking space in it.
        "JBSWY3DPEHPK3PXP\u{a0}KRSXG2LOMVZXG43U",
        // 31 characters.
        "JBSWY3DPEHPK3PXPKRSXG2LOMVZXG43",
        // A 1, which base32 doesn't have.
        "1BSWY3DPEHPK3PXPKRSXG2LOMVZXG43U",
        // A form feed between the halves.
        "JBSWY3DPEHPK3PXP\u{c}KRSXG2LOMVZXG43U",
    ];

    fn keeping(kept: Option<&str>) -> User {
        let mut user = User::new("two-step-recovery@example.test", None);
        user.totp_recover = kept.map(str::to_owned);
        user
    }

    #[test]
    fn every_typed_form_of_a_two_step_recovery_code_is_one_hash_as_the_vectors_have_it() {
        for typed in TYPED {
            let canonical = User::two_step_recovery_canonical(typed).expect(typed);
            assert_eq!(canonical, CANONICAL, "{typed:?}");
            assert_eq!(User::two_step_recovery_hash(&canonical), KEPT, "{typed:?}");
        }
        let other = User::two_step_recovery_canonical(OTHER_TYPED).unwrap();
        assert_eq!(User::two_step_recovery_hash(&other), OTHER_KEPT);
    }

    #[test]
    fn what_isnt_a_two_step_recovery_code_is_refused_before_any_hash() {
        for typed in REFUSED {
            assert_eq!(User::two_step_recovery_canonical(typed), None, "{typed:?}");
            assert!(!keeping(Some(KEPT)).check_valid_recovery_code(typed), "{typed:?}");
        }
    }

    #[test]
    fn a_two_step_recovery_code_matches_only_the_hash_kept_for_it() {
        let account = keeping(Some(KEPT));
        for typed in TYPED {
            assert!(account.check_valid_recovery_code(typed), "{typed:?}");
        }
        // Another code, the hash itself, and nothing typed.
        for wrong in [OTHER_TYPED, KEPT, "", "h1."] {
            assert!(!account.check_valid_recovery_code(wrong), "{wrong:?}");
        }
        // The code kept in the clear, as before: it matches nothing, in any
        // form, not even itself.
        for kept in [TYPED[0], CANONICAL] {
            let account = keeping(Some(kept));
            for typed in TYPED {
                assert!(!account.check_valid_recovery_code(typed), "kept {kept:?}, typed {typed:?}");
            }
        }
        // No code kept: nothing matches.
        assert!(!keeping(None).check_valid_recovery_code(TYPED[0]));
    }
}

// Keykeeper: an invitation that couldn't go through removes the account it
// made only while nothing else uses it.
#[cfg(all(test, sqlite))]
mod keykeeper_placeholder_tests {
    use super::*;
    use crate::db::{
        DbPool,
        models::{MembershipStatus, Organization},
    };

    async fn placeholder(conn: &DbConn) -> User {
        let mut user = User::new(&format!("{}@example.test", get_uuid()), None);
        user.save(conn).await.unwrap();
        Invitation::new(&user.email).save(conn).await.unwrap();
        user
    }

    #[rocket::async_test]
    async fn only_an_unused_invited_account_is_removed() {
        let conn = DbPool::for_test().await;

        // Unused: removed, with its invitation.
        let unused = placeholder(&conn).await;
        assert!(User::delete_if_unused_placeholder(&unused.uuid, &conn).await.unwrap());
        assert!(User::find_by_uuid(&unused.uuid, &conn).await.is_none());
        assert!(Invitation::find_by_mail(&unused.email, &conn).await.is_none());

        // Another organization invited it meanwhile: it stays, and so does
        // that invitation.
        let taken = placeholder(&conn).await;
        let other = Organization::new("Other family".to_owned(), "billing@example.test", None, None);
        other.save(&conn).await.unwrap();
        let mut place = Membership::new(taken.uuid.clone(), other.uuid.clone(), None);
        place.status = MembershipStatus::Invited as i32;
        place.save(&conn).await.unwrap();
        assert!(!User::delete_if_unused_placeholder(&taken.uuid, &conn).await.unwrap());
        assert!(User::find_by_uuid(&taken.uuid, &conn).await.is_some());
        assert!(Membership::find_by_user_and_org(&taken.uuid, &other.uuid, &conn).await.is_some());
        assert!(Invitation::find_by_mail(&taken.email, &conn).await.is_some());

        // Registered meanwhile: it stays.
        let mut registered = placeholder(&conn).await;
        let read = crate::db::models::Credentials::of(&registered);
        registered.password_hash = vec![1, 2, 3];
        registered.save_from(&read, &conn).await.unwrap();
        assert!(!User::delete_if_unused_placeholder(&registered.uuid, &conn).await.unwrap());
        assert!(User::find_by_uuid(&registered.uuid, &conn).await.is_some());
    }
}
