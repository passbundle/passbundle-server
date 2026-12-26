mod archive;
mod attachment;
mod auth_request;
mod cipher;
mod collection;
mod device;
mod emergency_access;
mod event;
mod favorite;
mod folder;
mod group;
// Keykeeper
mod keykeeper_attachment_uploads;
mod keykeeper_billing;
mod keykeeper_browser_autofill;
mod keykeeper_cipher_versions;
mod keykeeper_event_streaming;
mod keykeeper_family_link;
mod keykeeper_family_people;
pub mod keykeeper_folder_permissions;
mod keykeeper_install_tokens;
mod keykeeper_joining;
mod keykeeper_member_health;
mod keykeeper_msp;
mod keykeeper_msp_link;
mod keykeeper_msp_own_company;
pub mod keykeeper_msp_seats;
mod keykeeper_new_device;
mod keykeeper_offboarding;
mod keykeeper_orgs;
mod keykeeper_passkey_ask_again;
mod keykeeper_password_change;
mod keykeeper_plan_clock;
mod keykeeper_plan_invoices;
mod keykeeper_plans;
mod keykeeper_push;
// Keykeeper: getting back into a personal account (keykeeper_recovery.rs, and
// its steps that change several things at once, keykeeper_recovery_steps.rs),
// the sign-in history (keykeeper_recovery_sign_ins.rs), and resets from a
// device that still unlocks (keykeeper_recovery_resets.rs).
pub mod keykeeper_recovery;
pub mod keykeeper_recovery_helpers;
pub mod keykeeper_recovery_resets;
pub mod keykeeper_recovery_sign_ins;
pub mod keykeeper_recovery_steps;
pub mod keykeeper_roles;
mod keykeeper_scim;
mod keykeeper_script_access;
mod keykeeper_seals;
mod keykeeper_site_fixes;
mod keykeeper_sso;
mod keykeeper_stale_memberships;
mod keykeeper_stale_saves;
mod keykeeper_two_step;
mod keykeeper_user_settings;
mod keykeeper_way_back;
mod org_policy;
mod organization;
mod send;
mod sso_auth;
mod two_factor;
mod two_factor_duo_context;
mod two_factor_incomplete;
mod user;

pub use self::archive::Archive;
pub use self::attachment::{Attachment, AttachmentId};
#[cfg(test)]
pub use self::auth_request::AUTH_REQUEST_LIFETIME;
pub use self::auth_request::{AuthRequest, AuthRequestId, MAX_PENDING_AUTH_REQUESTS};
pub use self::cipher::{Cipher, CipherId, RepromptType};
pub use self::collection::{Collection, CollectionCipher, CollectionId, CollectionUser};
pub use self::device::{Device, DeviceId, DeviceType, DeviceWithAuthRequest, PushId};
pub use self::emergency_access::{
    EMERGENCY_ACCESS_TIMEOUT_RANGE, EmergencyAccess, EmergencyAccessId, EmergencyAccessStatus, EmergencyAccessType,
};
pub use self::event::{Event, EventType};
pub use self::favorite::Favorite;
pub use self::folder::{Folder, FolderCipher, FolderId};
pub use self::group::{CollectionGroup, Group, GroupId, GroupUser};
pub use self::keykeeper_billing::{
    BillingCustomer, BillingEvent, ProviderAnswer, plans_a_provider_set, write_provider_answer,
};
pub use self::keykeeper_browser_autofill::{BrowserAutofillMode, OrgBrowserAutofill};
#[cfg(test)]
pub use self::keykeeper_cipher_versions::KEY_CHANGE_ALLOWANCE;
pub use self::keykeeper_cipher_versions::{
    CipherVersion, History, ItemSave, MAX_ITEM_BYTES, MAX_PASSWORD_HISTORY, encrypted_size, lock_own_items,
};
pub use self::keykeeper_event_streaming::{
    Added as DestinationAdded, EVENT_EXTRAS, EventDelivery, EventDestination, Kind as EventKind, MAX_DESTINATIONS,
    MAX_SCOPES_PER_PERSON, Secrets as EventSecrets, Settings as EventSettings, WAKE, describe as describe_event,
    destination_target, member_as_target, save_with_extras,
};
// Keykeeper: a family's invite link (`src/api/core/keykeeper_family_link.rs`).
pub use self::keykeeper_family_link::{
    FAMILY_LINK_DAYS, FamilyLink, FamilyLinkJoin, LegacyContactSuggestion, families_from_the_first_day,
    valid_family_link_token, valid_sealed_settings,
};
// Keykeeper: a family's people limit, counted (`src/api/core/keykeeper_plan_limits.rs`).
pub use self::keykeeper_family_people::Within as FamilyWithin;
pub use self::keykeeper_install_tokens::{
    StoredToken, init_install_token_key, open_install_token, token_hash, upgrade_install_tokens,
};
pub use self::keykeeper_joining::{
    INVITE_HOURS, Joining, JoiningSource, MspJoining, OrgJoining, SignUpInvitation, confirms_automatically,
    effective_joining, invite_hours, msp_default,
};
pub use self::keykeeper_member_health::{MemberHealth, OrgMemberHealth, OwnCounts, msp_memberships_among};
pub use self::keykeeper_msp::{
    CustomRole, EnrollmentDomains, Msp, MspClient, MspEnrollmentJoin, MspEvent, MspId, MspInvite, MspMembership,
    MspPolicy, MspRequiredHadOwn, MspRole, MspStaff, MspTemplate, MspTemplateCopy, TechnicianAccess, email_in_domains,
    exempt_from_member_policies, exempt_from_two_step_policy, parse_enrollment_domains,
};
// Keykeeper: for tests that each client-only entry is one a client sees.
#[cfg(test)]
pub use self::keykeeper_msp::CLIENT_ONLY_EVENTS;
// Keykeeper: an organization that already uses PassBundle joins an MSP
// (`src/api/core/keykeeper_msp_link.rs`).
pub use self::keykeeper_msp_link::{
    MAX_OPEN_LINK_CODES, MspLinkCode, begin_write, begin_write_after, commit as commit_write, find_link_code,
    rollback as rollback_write, shown_link_code,
};
pub use self::keykeeper_msp_own_company::MspOwnCompany;
pub use self::keykeeper_msp_seats::ClientSeats;
pub use self::keykeeper_new_device::{KnownDeviceToken, NewDeviceCheck, SessionsEnded};
pub use self::keykeeper_offboarding::RemovedMember;
// Keykeeper: an item's files, never lost or left half made
// (`src/db/models/keykeeper_attachment_uploads.rs`).
pub use self::keykeeper_attachment_uploads::{UPLOAD_TIME, UnfinishedUpload};
pub use self::keykeeper_orgs::{FAMILY_PRESET, OrgSetup};
// Keykeeper: asking again before a passkey sign-in
// (`src/api/core/keykeeper_passkey_ask_again.rs`).
pub use self::keykeeper_passkey_ask_again::{
    AskAgain, AskAgainMode, OrgPasskeyAskAgain, OwnAskAgain, UserPasskeyAskAgain, chosen_sites as passkey_chosen_sites,
};
pub use self::keykeeper_password_change::OrgPasswordChange;
pub use self::keykeeper_plans::{
    Billed, FreeWhy, Plan, PlanName, PlanNow, PlanOwner, PlanState, PlanWrite, SetBy, Standing, Terms, may_manage_plan,
    not_enforced_json, people_a_plan_reaches, plan_at, put_on_organization, shared_items_closed_to,
};
// Keykeeper: no save puts back an older copy's key, password, or stamp
// (`src/db/models/keykeeper_stale_saves.rs`).
#[cfg(test)]
pub use self::keykeeper_stale_saves::{ACCOUNT_CHANGED, ACCOUNT_GONE, RECOVERY_CHANGED, SESSION_ENDED};
pub use self::keykeeper_stale_saves::{
    Credentials, RecoveryAllowed, SignedIn, TwoStepReset, answer, check_signed_in, save_deleted_at, write_signed_in,
};
// Keykeeper: no save of a membership or a legacy contact puts back an older
// copy's status, type, or row (`src/db/models/keykeeper_stale_memberships.rs`).
#[cfg(test)]
pub use self::keykeeper_stale_memberships::{CONTACT_CHANGED, MEMBERSHIP_CHANGED};
pub use self::keykeeper_stale_memberships::{
    ContactColumn, ContactRead, GrantsRemoved, KeepOwner, MemberColumn, MemberEdit, MemberRead, NoOwnerLeft,
    RemovalRecord, RoleChange,
};
// Keykeeper: the trial clock and the reminders (`src/api/core/keykeeper_plan_clock.rs`).
pub use self::keykeeper_plan_clock::{
    BeforeSending, DueReminder, Reminder, ReminderSend, after_leaving_msp, run_clock, start_trial_at, start_trial_now,
};
// The reminders' words are tested with a recipient of their own.
#[cfg(test)]
pub use self::keykeeper_plan_clock::Recipient;
// Keykeeper: invoices by the day (`src/keykeeper_billing/invoices.rs`).
pub use self::keykeeper_plan_invoices::{OrgSeats, PlanInvoice, business_orgs_of_their_own, plans_billed_by_the_day};
// Keykeeper: what the plan limits ask (`src/api/core/keykeeper_plan_limits.rs`).
pub use self::keykeeper_plans::{PersonGets, what_a_person_gets};
pub use self::keykeeper_push::{MAX_PUSH_ENDPOINTS_PER_ACCOUNT, PushEndpoint};
pub use self::keykeeper_scim::{
    ScimGroup, ScimPerson, ScimToken, ScimUser, looks_like_scim_token, managed_by_directory, remove_group_member,
};
pub use self::keykeeper_script_access::{
    GrantWrite, GrantWritten, ScriptGrant, ScriptRead, ScriptToken, parse_networks,
};
pub use self::keykeeper_seals::{
    JoinSeal, JoiningSeal, JoiningSealSource, SealKind, joining_seal_source, valid_enc_string, valid_encrypted_secret,
    valid_expiring_seal, valid_join_proof, valid_seal,
};
pub use self::keykeeper_site_fixes::{
    Fix, FixField, MspSiteFixReport, MspSiteRule, ProblemField, SiteFix, SiteProblem, init_reporter_key,
};
// Keykeeper: whether someone has a way back in (`src/api/core/keykeeper_way_back.rs`).
pub use self::keykeeper_sso::{
    CONSUMER_TENANT, SSO_AUTH_MINUTES, SSO_LINK_TICKET_MINUTES, SsoAuthRow, SsoConfig, SsoDomain, SsoLink,
    SsoLinkSession, SsoLinkTicket, email_domain, normalize_domain, normalize_guid, normalize_identifier,
    pkce_challenge, sso_hash, sso_random, txt_value,
};
pub use self::keykeeper_two_step::{
    MspStaffTwoStep, OrgAdminTwoStep, RecoverySetup, RevokedUntilAccepted, SetupCause, SetupMark,
    TwoStepNudgeDismissal, TwoStepScope, TwoStepSetupSession, UnacceptedMembership, qualifying_two_step,
};
pub use self::keykeeper_user_settings::{UserSettings, valid_settings};
pub use self::keykeeper_way_back::WayBackReminder;
pub use self::org_policy::{
    FillAssistPolicyData, OrgPolicy, OrgPolicyId, OrgPolicyType, ResetPasswordDataModel, StrictPolicyData, StrictRule,
};
#[cfg(test)]
pub use self::organization::ORGANIZATION_ID_TAKEN;
pub use self::organization::{
    Membership, MembershipId, MembershipStatus, MembershipType, OrgApiKeyId, Organization, OrganizationApiKey,
    OrganizationId,
};
pub use self::send::{Send, SendFileId, SendId, SendType};
pub use self::sso_auth::{OIDCAuthenticatedUser, OIDCCodeResponseError, SsoAuth};
pub use self::two_factor::{TwoFactor, TwoFactorType};
pub use self::two_factor_duo_context::TwoFactorDuoContext;
pub use self::two_factor_incomplete::TwoFactorIncomplete;
#[cfg(test)]
pub use self::user::LAST_OWNER_NOT_DELETED;
pub use self::user::{Invitation, KeyId, SsoUser, User, UserId, UserKdfType, UserStampException};

/// Keykeeper: what our own features put in an account's profile, which the
/// sync and `/accounts/profile` both carry (`User::to_json`): what its plans
/// give (keykeeper_plans), and what getting back in needs at each unlock
/// (keykeeper_recovery). An error where the database can't say the last.
pub async fn put_in_profile(
    profile: &mut serde_json::Value,
    user: &UserId,
    conn: &crate::db::DbConn,
) -> crate::api::EmptyResult {
    keykeeper_plans::put_in_profile(profile, user, conn).await;
    keykeeper_recovery::put_in_profile(profile, user, conn).await
}
