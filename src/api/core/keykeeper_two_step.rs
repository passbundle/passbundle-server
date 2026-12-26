// Keykeeper: two-step login for the people who run an organization or an
// MSP. "Client admins def need SSO or 2FA of some sort."
//
// Who: an organization's owners, admins, custom roles that manage members,
// policies, or account recovery, and everyone an MSP's membership brings in,
// where the organization requires it (its own setting: on with the Business
// preset and an MSP's default policies), or everyone who has joined it, where
// it requires it of everyone (the setting's third level, TwoStepScope; off by
// default); and everyone on an MSP's staff, where the MSP requires it (on by
// default).
//
// What counts: an authenticator app, a security key or passkey with at least
// one key, or Duo with this server's own Duo account. Email codes don't: a
// client's email admins could read them, the same reason a link to single
// sign-on never trusts an email. Nor does Duo with someone's own Duo
// application, whose policy (bypass, or "allow without two-step") they set
// themselves. A sign-in with an organization's own single sign-on meets that
// organization's requirement for its admins and custom roles, since the
// tenant's MFA covers them (unless the ID token says the sign-in had none);
// owners and MSP staff can always sign in with a password (Require single
// sign-on exempts them, and no client's single sign-on signs in MSP staff),
// so for them two-step login is the protection.
//
// How: a sign-in that checks out (the password and any email code, or single
// sign-on) by someone it covers who has no method that counts gets a setup
// session instead of a login (check_sign_in): an opaque token, kept as a hash,
// with no refresh token, for fifteen minutes, which only the endpoints that
// set up two-step login take (SetupHeaders), and which ends when a method that
// counts is set up. The web vault shows "Set up two-step login to continue";
// the other apps send the person there. A session goes on refreshing only
// while its person still meets the rule (may_refresh). When a change brings
// someone under the rule without a method that counts, or takes their last
// one, the web vaults they signed in to are held back to setting one up
// (keykeeper_hold), and every other session of theirs ends at once (Watch).
// An API key doesn't sign
// in someone who doesn't meet it (check_api_key), and for someone it covers,
// an API key's token isn't taken where admins act (api_key_refused).
//
// For everyone no rule covers who has no two-step login at all, the web vault,
// the extension, and the apps show a nudge to set it up (nudge), and for
// someone whose only second step is email codes, a nudge to add a stronger
// one. "Not now" on either hides both for 90 days on every device.
//
// See DESIGN.md, "Two-step login for admins" and "Two-step login for
// everyone", in the meta repo.

use std::net::IpAddr;

use chrono::Utc;
use num_traits::FromPrimitive;
use rocket::{
    Request, Route,
    http::{Method, Status},
    request::{FromRequest, Outcome},
    serde::json::Json,
};
use serde_json::Value;

use super::{
    keykeeper_msp::{Audit, require_admin, staff_member},
    keykeeper_script_access::is_token_admin,
    keykeeper_sso, log_event,
    two_factor::{has_global_duo_credentials, new_recovery_code},
};
use crate::{
    CONFIG,
    api::{ApiResult, EmptyResult, JsonResult, PasswordOrOtpData, WS_USERS},
    auth::{ClientIp, Headers, decode_login},
    db::{
        DbConn, DbConnInner,
        models::{
            Device, DeviceId, EventType, KnownDeviceToken, Membership, MembershipId, MembershipStatus, MembershipType,
            Msp, MspClient, MspId, MspMembership, MspRole, MspStaff, MspStaffTwoStep, OrgAdminTwoStep, OrgPolicy,
            OrgPolicyType, Organization, OrganizationId, RecoverySetup, RevokedUntilAccepted, SetupCause, SetupMark,
            TwoFactor, TwoFactorType, TwoStepNudgeDismissal, TwoStepScope, TwoStepSetupSession, UnacceptedMembership,
            User, UserId,
            keykeeper_recovery::AccountRecovery,
            keykeeper_recovery_sign_ins::{GoesOn, finish_two_step_hold, hold_for_two_step},
            keykeeper_roles, qualifying_two_step,
        },
    },
    error::MapResult,
};
use diesel::QueryResult;

pub fn routes() -> Vec<Route> {
    routes![
        setup_info,
        get_org_setting,
        put_org_setting,
        get_msp_setting,
        put_msp_setting,
        unaccepted_for_caller,
        accept_membership,
        get_nudge,
        dismiss_nudge
    ]
}

// ---------------------------------------------------------------------------
// The rule.

/// Why two-step login is required of someone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Requirement {
    /// An organization requires it of their role there.
    Organization {
        org: OrganizationId,
        name: String,
        owner: bool,
        /// They're confirmed there, not only accepted.
        confirmed: bool,
        /// The membership came through an MSP.
        through_msp: bool,
    },
    /// An MSP requires it of its staff.
    MspStaff {
        msp: MspId,
        name: String,
    },
}

impl Requirement {
    fn name(&self) -> &str {
        match self {
            Self::Organization {
                name,
                ..
            }
            | Self::MspStaff {
                name,
                ..
            } => name,
        }
    }

    /// Whether a sign-in with these organizations' single sign-on meets it:
    /// for an organization's admins and custom roles, a sign-in with that
    /// organization's own single sign-on, whose tenant's MFA covers them.
    /// Never for owners, who can always sign in with their password, nor for
    /// MSP staff, whom no client's single sign-on signs in.
    pub fn met_by_sso(&self, sso_orgs: &[OrganizationId]) -> bool {
        match self {
            Self::Organization {
                org,
                owner,
                through_msp,
                ..
            } => !owner && !through_msp && sso_orgs.contains(org),
            Self::MspStaff {
                ..
            } => false,
        }
    }
}

/// The custom role permissions that make a member one the rule covers: those
/// that change who reaches what (members, groups, shared folders), the
/// organization's policies, or someone's account.
fn elevated_permissions(p: &keykeeper_roles::CustomPermissions) -> bool {
    use keykeeper_roles::Permission::{
        ManageCollections, ManageGroups, ManagePolicies, ManageResetPassword, ManageUsers,
    };
    p.has(ManageUsers)
        || p.has(ManagePolicies)
        || p.has(ManageResetPassword)
        || p.has(ManageGroups)
        || p.has(ManageCollections)
}

/// Whether an organization's setting, at this level, covers this membership:
/// at the admin level, an owner, an admin, a custom role that manages members,
/// groups, shared folders, policies, or account recovery, or anyone an MSP's
/// membership brought in
/// (its admins and technicians, whatever their role there: a technician with
/// every vault item and export reaches as much as an admin); at the everyone
/// level, every role. Only once they've joined (accepted or confirmed):
/// invited and revoked memberships reach nothing, so they aren't covered; nor
/// is one the server accepted for its person, without email, until they
/// accept it themselves (UnacceptedMembership). A database error is an error,
/// here and below, not "not covered".
pub async fn covered_membership(member: &Membership, scope: TwoStepScope, conn: &DbConn) -> ApiResult<bool> {
    Ok(scope.required()
        && member.status >= MembershipStatus::Accepted as i32
        && !UnacceptedMembership::is(&member.uuid, conn).await?
        && covered_by(member, scope, conn).await?)
}

/// Whether a setting at this level covers a membership's role, whatever its
/// status: every role at the everyone level, the admin roles (covered_role)
/// at the admin level.
async fn covered_by(member: &Membership, scope: TwoStepScope, conn: &DbConn) -> ApiResult<bool> {
    match scope {
        TwoStepScope::Off => Ok(false),
        TwoStepScope::Admins => covered_role(member, conn).await,
        TwoStepScope::Everyone => Ok(true),
    }
}

/// Whether a membership's role is one the admin level covers, whatever its
/// status.
async fn covered_role(member: &Membership, conn: &DbConn) -> ApiResult<bool> {
    if member.atype == MembershipType::Owner as i32 || member.atype == MembershipType::Admin as i32 {
        return Ok(true);
    }
    if MspMembership::try_is_msp_membership(&member.uuid, conn).await? {
        return Ok(true);
    }
    Ok(member.atype == MembershipType::User as i32
        && keykeeper_roles::try_find(&member.uuid, conn).await?.is_some_and(|p| elevated_permissions(&p)))
}

/// Everything that requires two-step login of this person. A database error
/// is an error, so nothing is let through on one.
pub async fn requirements(user_id: &UserId, conn: &DbConn) -> ApiResult<Vec<Requirement>> {
    let user_id = user_id.clone();
    conn.run(move |conn| requirements_in(&user_id, conn)).await.map_res("Error reading two-step login's rules")
}

/// `requirements`, read in the caller's transaction, with the same rules:
/// what a recovery that ends without a second step checks again under its
/// locks as it's saved (keykeeper_recovery_steps, R2), and what every other
/// check of the rule reads. Each read that fails is an error.
pub fn requirements_in(user_id: &UserId, conn: &mut DbConnInner) -> QueryResult<Vec<Requirement>> {
    use crate::db::{
        keykeeper_schema::{
            msp_memberships, msp_staff, msp_staff_two_step, msps, org_admin_two_step, unaccepted_memberships,
        },
        schema::{organizations, users_organizations},
    };
    use diesel::prelude::*;

    let mut out = Vec::new();
    let staff: Vec<(MspId, i32)> = msp_staff::table
        .filter(msp_staff::user_uuid.eq(user_id))
        .select((msp_staff::msp_uuid, msp_staff::role))
        .load(conn)?;
    for (msp, role) in staff {
        // A place on the staff of an MSP that's gone counts for nothing.
        let Some(name) = msps::table.filter(msps::uuid.eq(&msp)).select(msps::name).first::<String>(conn).optional()?
        else {
            continue;
        };
        // Nor does a role that doesn't parse (`MspStaff::role`). Without its
        // row, an MSP requires it of its staff (`MspStaffTwoStep::required`).
        if MspRole::from_i32(role).is_none() {
            continue;
        }
        let required = msp_staff_two_step::table
            .filter(msp_staff_two_step::msp_uuid.eq(&msp))
            .select(msp_staff_two_step::required)
            .first::<bool>(conn)
            .optional()?
            .unwrap_or(true);
        if required {
            out.push(Requirement::MspStaff {
                msp,
                name,
            });
        }
    }
    let members: Vec<Membership> =
        users_organizations::table.filter(users_organizations::user_uuid.eq(user_id)).load(conn)?;
    for member in members {
        // Without its row, an organization requires it of nobody.
        let scope = org_admin_two_step::table
            .filter(org_admin_two_step::org_uuid.eq(&member.org_uuid))
            .select((org_admin_two_step::required, org_admin_two_step::everyone))
            .first::<(bool, bool)>(conn)
            .optional()?
            .map_or(TwoStepScope::Off, |(required, everyone)| TwoStepScope::of(required, everyone));
        if !scope.required() || member.status < MembershipStatus::Accepted as i32 {
            continue;
        }
        let unaccepted = unaccepted_memberships::table
            .filter(unaccepted_memberships::membership_uuid.eq(&member.uuid))
            .count()
            .get_result::<i64>(conn)?
            > 0;
        if unaccepted {
            continue;
        }
        let through_msp = msp_memberships::table
            .filter(msp_memberships::membership_uuid.eq(&member.uuid))
            .count()
            .get_result::<i64>(conn)?
            > 0;
        let covered = match scope {
            TwoStepScope::Off => false,
            TwoStepScope::Everyone => true,
            // `covered_role`.
            TwoStepScope::Admins => {
                member.atype == MembershipType::Owner as i32
                    || member.atype == MembershipType::Admin as i32
                    || through_msp
                    || (member.atype == MembershipType::User as i32
                        && keykeeper_roles::read(&member.uuid, conn)?.is_some_and(|p| elevated_permissions(&p)))
            }
        };
        if !covered {
            continue;
        }
        let name = organizations::table
            .filter(organizations::uuid.eq(&member.org_uuid))
            .select(organizations::name)
            .first::<String>(conn)
            .optional()?
            .unwrap_or_default();
        out.push(Requirement::Organization {
            owner: member.atype == MembershipType::Owner as i32,
            confirmed: member.status == MembershipStatus::Confirmed as i32,
            through_msp,
            org: member.org_uuid,
            name,
        });
    }
    Ok(out)
}

/// On PostgreSQL, locks what decides whether the rule covers this person,
/// `FOR SHARE`: the organizations they have a place in, in the order of their
/// ids, then the MSPs whose staff they are, then their memberships. Changing
/// an organization's or an MSP's rule holds its row `FOR NO KEY UPDATE`
/// (`OrgAdminTwoStep::set`, `MspStaffTwoStep::set`), and a role's change
/// holds the membership `FOR UPDATE`, so either is waited for and read, or
/// waits for the caller's transaction. Taken after the account's lock, as
/// every transaction that locks a person and an organization takes them, and
/// the organization before its MSP. A new membership made at that moment
/// isn't held, only read. On SQLite the transaction holds the write lock
/// already.
pub fn lock_rules_in(user_id: &UserId, conn: &mut DbConnInner) -> QueryResult<()> {
    match conn {
        #[cfg(postgresql)]
        DbConnInner::Postgresql(pg) => {
            use crate::db::{
                keykeeper_schema::{msp_staff, msps},
                schema::{organizations, users_organizations},
            };
            use diesel::prelude::*;
            let mut places: Vec<(MembershipId, OrganizationId)> = users_organizations::table
                .filter(users_organizations::user_uuid.eq(user_id))
                .select((users_organizations::uuid, users_organizations::org_uuid))
                .load(pg)?;
            let mut orgs: Vec<&OrganizationId> = places.iter().map(|(_, org)| org).collect();
            orgs.sort_by_cached_key(ToString::to_string);
            orgs.dedup();
            for org in orgs {
                organizations::table
                    .filter(organizations::uuid.eq(org))
                    .select(organizations::uuid)
                    .for_share()
                    .first::<OrganizationId>(pg)
                    .optional()?;
            }
            let mut staff: Vec<MspId> =
                msp_staff::table.filter(msp_staff::user_uuid.eq(user_id)).select(msp_staff::msp_uuid).load(pg)?;
            staff.sort_by_cached_key(ToString::to_string);
            for msp in staff {
                msps::table.filter(msps::uuid.eq(msp)).select(msps::uuid).for_share().first::<MspId>(pg).optional()?;
            }
            places.sort_by_cached_key(|(id, _)| id.to_string());
            for (id, _) in places {
                users_organizations::table
                    .filter(users_organizations::uuid.eq(id))
                    .select(users_organizations::uuid)
                    .for_share()
                    .first::<MembershipId>(pg)
                    .optional()?;
            }
        }
        #[cfg(sqlite)]
        DbConnInner::Sqlite(_) => {
            let _ = user_id;
        }
    }
    Ok(())
}

/// What two-step login's rules say of a way back that skips this person's
/// second step (R2; DESIGN.md, "People a two-step rule covers").
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Skipping {
    /// No rule covers them.
    NoRule,
    /// Only the rules of these organizations cover them, and they're an owner
    /// of each: the standard way back, with at least 7 days.
    OwnRules(Vec<(OrganizationId, String)>),
    /// Refused: who requires it, each named once.
    Refused(Vec<String>),
}

impl Skipping {
    /// Who requires two-step login of them, each named once.
    pub fn names(&self) -> Vec<String> {
        match self {
            Self::NoRule => Vec::new(),
            Self::OwnRules(orgs) => {
                let mut names: Vec<String> = Vec::new();
                for (_, name) in orgs {
                    if !names.contains(name) {
                        names.push(name.clone());
                    }
                }
                names
            }
            Self::Refused(names) => names.clone(),
        }
    }
}

/// `Skipping` for this person, read in the caller's transaction, from the
/// rules and roles as they are now. "Their own" is a confirmed owner's place
/// that didn't come through an MSP. Never for anyone on an MSP's staff, who
/// reach every client, whether or not the MSP requires it of them.
pub fn skipping_in(user_id: &UserId, conn: &mut DbConnInner) -> QueryResult<Skipping> {
    use crate::db::keykeeper_schema::msp_staff;
    use diesel::prelude::*;

    let requirements = requirements_in(user_id, conn)?;
    if requirements.is_empty() {
        return Ok(Skipping::NoRule);
    }
    let on_a_staff = msp_staff::table.filter(msp_staff::user_uuid.eq(user_id)).count().get_result::<i64>(conn)? > 0;
    let own: Option<Vec<(OrganizationId, String)>> = requirements
        .iter()
        .map(|requirement| match requirement {
            Requirement::Organization {
                org,
                name,
                owner: true,
                confirmed: true,
                through_msp: false,
            } => Some((org.clone(), name.clone())),
            _ => None,
        })
        .collect();
    Ok(match own {
        Some(orgs) if !on_a_staff => Skipping::OwnRules(orgs),
        _ => Skipping::Refused(requirer_names(&requirements)),
    })
}

/// `skipping_in`, on its own.
pub async fn skipping(user_id: &UserId, conn: &DbConn) -> ApiResult<Skipping> {
    let user_id = user_id.clone();
    conn.run(move |conn| skipping_in(&user_id, conn)).await.map_res("Error reading two-step login's rules")
}

/// Whether someone has set up a method that counts and this server can use.
pub async fn has_qualifying(user_id: &UserId, conn: &DbConn) -> bool {
    TwoFactor::find_by_user(user_id, conn).await.iter().any(counts)
}

/// Whether one method counts: an authenticator app; a security key or
/// passkey, with at least one key left; or Duo with this server's own Duo
/// account. Duo with someone's own Duo application doesn't, since they set its
/// policy, which can let a sign-in through without a second step.
pub(crate) fn counts(tf: &TwoFactor) -> bool {
    if !tf.enabled || !qualifying_two_step(tf.atype) {
        return false;
    }
    match TwoFactorType::from_i32(tf.atype) {
        Some(TwoFactorType::Authenticator) => true,
        Some(TwoFactorType::Webauthn) => CONFIG.is_webauthn_2fa_supported() && has_keys(&tf.data),
        Some(TwoFactorType::Duo) => duo_uses_server_keys(&tf.data) && has_global_duo_credentials(),
        _ => false,
    }
}

/// Whether a security key or passkey method has a key left: upstream leaves
/// the method on with none when the last one is removed.
fn has_keys(data: &str) -> bool {
    serde_json::from_str::<Vec<Value>>(data).is_ok_and(|keys| !keys.is_empty())
}

/// Whether a Duo method uses this server's Duo account: it was set up without
/// keys of its own (upstream keeps those as JSON, and uses them when they
/// parse).
fn duo_uses_server_keys(data: &str) -> bool {
    #[derive(Deserialize)]
    struct OwnKeys {
        #[allow(dead_code)]
        host: String,
        #[allow(dead_code)]
        ik: String,
        #[allow(dead_code)]
        sk: String,
    }
    serde_json::from_str::<OwnKeys>(data).is_err()
}

/// What requires two-step login of this person that they don't meet, for a
/// sign-in with these organizations' single sign-on (none for a password).
pub async fn unmet(user_id: &UserId, sso_orgs: &[OrganizationId], conn: &DbConn) -> ApiResult<Vec<Requirement>> {
    if has_qualifying(user_id, conn).await {
        return Ok(Vec::new());
    }
    Ok(not_met_by_sso(requirements(user_id, conn).await?, sso_orgs))
}

/// Of what requires two-step login of someone, what these organizations'
/// single sign-on doesn't meet.
fn not_met_by_sso(requirements: Vec<Requirement>, sso_orgs: &[OrganizationId]) -> Vec<Requirement> {
    requirements.into_iter().filter(|r| !r.met_by_sso(sso_orgs)).collect()
}

/// Whether a sign-in's second step can't be an email code: the person's role
/// requires two-step login and they have a method that counts, which they use
/// instead. (Without one, an email code still proves the mailbox, and the
/// sign-in then gets a setup session.) A database error counts as yes.
pub async fn email_codes_refused(user_id: &UserId, conn: &DbConn) -> bool {
    has_qualifying(user_id, conn).await && requirements(user_id, conn).await.map_or(true, |r| !r.is_empty())
}

/// The names in a sentence: "A", "A and B", "A, B, and C".
fn names_phrase(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [one] => one.clone(),
        [a, b] => format!("{a} and {b}"),
        [rest @ .., last] => format!("{}, and {last}", rest.join(", ")),
    }
}

/// Who requires it, each named once.
fn requirer_names(unmet: &[Requirement]) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for r in unmet {
        if !names.iter().any(|n| n == r.name()) {
            names.push(r.name().to_owned());
        }
    }
    names
}

/// Who requires two-step login of this person, each named once, for the
/// email about a reset.
pub async fn required_by(user_id: &UserId, conn: &DbConn) -> ApiResult<Vec<String>> {
    Ok(requirer_names(&requirements(user_id, conn).await?))
}

/// What someone a two-step rule covers is told where a way back would skip
/// their second step (R2): only that, which is true for anyone. Where it's
/// said before anything starts, `cannot_be_skipped_for` says what's left.
pub fn cannot_be_skipped(names: &[String]) -> String {
    let verb = if names.len() == 1 {
        "requires"
    } else {
        "require"
    };
    let names = names_phrase(names);
    format!("{names} {verb} two-step login, so it can't be skipped.")
}

/// `cannot_be_skipped`, said to this person before a way back starts, with
/// only what's true for them: their two-step recovery code where they've
/// proven their master password (`password_proven`: "I lost my second step"
/// from a sign-in), since it works to the end there where a rule requires
/// two-step login (DESIGN.md, "The two-step recovery code where a company
/// requires two-step login") but needs the master password, which the ways
/// back for a forgotten one don't have and whose second step it isn't; and
/// who could really get them in (`who_can_help`).
pub async fn cannot_be_skipped_for(
    user_id: &UserId,
    names: &[String],
    password_proven: bool,
    conn: &DbConn,
) -> ApiResult<String> {
    let start = cannot_be_skipped(names);
    let code = password_proven && User::find_by_uuid(user_id, conn).await.is_some_and(|u| u.totp_recover.is_some());
    Ok(match (code, who_can_help(user_id, conn).await?) {
        (true, Some(who)) => format!("{start} Use your two-step recovery code, or ask {who}."),
        (true, None) => format!("{start} Use your two-step recovery code."),
        (false, Some(who)) => format!("{start} Ask {who}."),
        (false, None) => start,
    })
}

/// "Acme Dental requires two-step login." and the like. Not "for your role":
/// the rule can be everyone's.
fn required_sentence(names: &[String]) -> String {
    let verb = if names.len() == 1 {
        "requires"
    } else {
        "require"
    };
    format!("{} {verb} two-step login.", names_phrase(names))
}

/// Whether the rule lets this sign-in through, once the password (or single
/// sign-on) and any email code checked out. Someone it covers who has no
/// method that counts gets a setup session instead (the answer carries
/// `KeykeeperTwoStepSetup`), which only the setup endpoints take. A sign-in
/// with a device's approval goes to check_approved_sign_in instead.
///
/// An account without a master password yet (an invitation's first single
/// sign-on, which goes on to set one) isn't held up: the rule applies from its
/// next sign-in, and its session stops refreshing once it has a password and
/// still no method that counts.
pub async fn check_sign_in(
    user: &User,
    sso_org: Option<&OrganizationId>,
    device_type: i32,
    by_recovery_code: bool,
    device_token: Option<&str>,
    conn: &DbConn,
) -> EmptyResult {
    // The two-step recovery code got someone a rule covers past two-step
    // login, and took nothing: a setup session, whatever methods they have,
    // whose save takes the old ones (`finish_recovery_setup`).
    if by_recovery_code {
        let names = requirer_names(&requirements(&user.uuid, conn).await?);
        let (token, row) = TwoStepSetupSession::generate_recovery(user, device_type, conn).await?;
        row.insert(conn).await?;
        recovery_setup_started(user, conn).await;
        return setup_answer(user, &names, &token, None);
    }
    if user.password_hash.is_empty() {
        return Ok(());
    }
    let sso_orgs: Vec<OrganizationId> = sso_org.cloned().into_iter().collect();
    let unmet = unmet(&user.uuid, &sso_orgs, conn).await?;
    if unmet.is_empty() {
        return Ok(());
    }
    let names = requirer_names(&unmet);
    let (token, row) = TwoStepSetupSession::generate(user.uuid.clone(), device_type);
    row.insert(conn).await?;
    // A device that passed the new-device check is told to set it up: until
    // they do, that check takes an emailed code from them, so a set-up given
    // up halfway, or one the apps send to the web vault, never leaves them
    // refused on every device (SetupMark).
    if device_token.is_some() {
        SetupMark::set(&user.uuid, SetupCause::SetUpAnswer, conn).await?;
    }
    setup_answer(user, &names, &token, device_token)
}

/// The last method that counts, which stays (`last_method_stays`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LastMethod {
    /// An authenticator app, whose window shows the code to scan with
    /// another phone.
    Authenticator,
    Duo,
    /// The last passkey or security key.
    Key,
}

/// What someone a rule covers is told, in the window where they pressed it,
/// when the last method that counts would go (keykeeper_recovery_steps,
/// `KeysRemoved::LastMethodStays`): to add another first, of a kind they can
/// add; and for an authenticator app, that a new phone scans the code the
/// window shows, or, with the old phone lost, that the two-step recovery code
/// sets up a new one so the old one stops working. Nobody with only a security
/// key reads about a phone
/// (DESIGN.md, "Your last method stays while a rule covers you").
pub async fn last_method_stays(user_id: &UserId, kept: LastMethod, conn: &DbConn) -> ApiResult<String> {
    let names = requirer_names(&requirements(user_id, conn).await?);
    let verb = if names.len() == 1 {
        "requires"
    } else {
        "require"
    };
    let then = match kept {
        LastMethod::Authenticator => {
            "Add a passkey or a security key first. New phone? Scan the code above with it. Lost the old one? Sign out, then use your two-step recovery code when you sign in, so the old one stops working."
        }
        LastMethod::Duo => "Add a passkey, a security key, or an authenticator app first.",
        LastMethod::Key => "Add another passkey or security key, or an authenticator app, first.",
    };
    Ok(format!("{} {verb} two-step login, so this can't be turned off yet. {then}", names_phrase(&names)))
}

/// Whether an organization's "Recover account" works for this member, given a
/// server that sends email: they're enrolled in account recovery there, it's
/// on, and they're on no MSP's staff.
pub async fn can_be_recovered(member: &Membership, conn: &DbConn) -> ApiResult<bool> {
    Ok(member.reset_password_key.is_some()
        && !MspStaff::is_staff_anywhere(&member.user_uuid, conn).await
        && super::keykeeper_plan_limits::company_features_on(&member.org_uuid, conn).await?
        && OrgPolicy::find_by_org_and_type(&member.org_uuid, OrgPolicyType::ResetPassword, conn)
            .await
            .is_some_and(|p| p.enabled))
}

/// Who can get someone a rule covers in, when the new-device check refuses
/// them (no device can approve, and no code by email for them): only people
/// who really can, for this person. Someone who can reset their two-step
/// login with "Recover account" (they're enrolled in account recovery there,
/// it's on and the server sends email, and the other is an owner, or an
/// admin for someone who isn't an owner); otherwise another owner of an
/// organization that requires it, or another admin of an MSP that does, who
/// can change their role or the rule. None when nobody can.
pub async fn who_can_help(user_id: &UserId, conn: &DbConn) -> ApiResult<Option<String>> {
    let mut help = None;
    for requirement in requirements(user_id, conn).await? {
        match requirement {
            Requirement::Organization {
                org,
                name,
                through_msp: false,
                ..
            } => {
                let Some(member) = Membership::find_by_user_and_org(user_id, &org, conn).await else {
                    continue;
                };
                let others: Vec<Membership> = Membership::find_by_org(&org, conn)
                    .await
                    .into_iter()
                    .filter(|m| m.user_uuid != *user_id && m.status == MembershipStatus::Confirmed as i32)
                    .collect();
                let owner = others.iter().any(|m| m.atype == MembershipType::Owner as i32);
                let admin = others.iter().any(|m| m.atype == MembershipType::Admin as i32);
                let they_run_it = member.atype == MembershipType::Owner as i32;
                let recovers = CONFIG.mail_enabled() && can_be_recovered(&member, conn).await?;
                if recovers && (owner || (admin && !they_run_it)) {
                    let who = if they_run_it || !admin {
                        "an owner"
                    } else if owner {
                        "an owner or admin"
                    } else {
                        "an admin"
                    };
                    return Ok(Some(format!("{who} of {name} to reset your two-step login")));
                }
                if owner && help.is_none() {
                    help = Some(format!("an owner of {name} for help"));
                }
            }
            Requirement::MspStaff {
                msp,
                name,
            } => {
                let admin = MspStaff::find_by_msp(&msp, conn)
                    .await
                    .iter()
                    .any(|s| s.user_uuid != *user_id && s.role() == Some(MspRole::Admin));
                if admin && help.is_none() {
                    help = Some(format!("an admin of {name} for help"));
                }
            }
            Requirement::Organization {
                ..
            } => {}
        }
    }
    Ok(help)
}

/// What the new-device check says when it refuses someone a rule covers on
/// `device`, saying only what's true for them: to sign in on a device
/// they've used before only while another device of theirs still has a token
/// that gets it past the check (a device they used with two-step login has
/// none), and whom to ask only when someone can really help (`who_can_help`).
pub async fn refused_sentence(user_id: &UserId, device: &DeviceId, conn: &DbConn) -> ApiResult<String> {
    let start = "Your organization requires two-step login, so this new device needs approval from a device where you're signed in, and none is.";
    let elsewhere = KnownDeviceToken::any_other_working(user_id, device, conn).await?;
    Ok(match (elsewhere, who_can_help(user_id, conn).await?) {
        (true, Some(who)) => format!("{start} Sign in on a device you've used before, or ask {who}."),
        (true, None) => format!("{start} Sign in on a device you've used before."),
        (false, Some(who)) => format!("{start} Ask {who}."),
        (false, None) => start.to_owned(),
    })
}

/// The answer that gives a sign-in a setup session instead of a login, with
/// the device's token when the sign-in passed the new-device check
/// (`device_token`), which the apps keep as from a finished sign-in, so the
/// next sign-in from this device isn't a new one.
fn setup_answer(user: &User, names: &[String], token: &str, device_token: Option<&str>) -> EmptyResult {
    let required = required_sentence(names);
    let message = format!(
        "{required} Set it up in the web vault at {} (an authenticator app, a security key or passkey, or Duo), then sign in again.",
        CONFIG.domain()
    );
    let mut body = json!({
        "error": "invalid_grant",
        "error_description": message,
        "KeykeeperTwoStepSetup": token,
        "KeykeeperTwoStepRequiredBy": names,
        "ErrorModel": { "Message": message, "Object": "error" },
    });
    if let Some(device_token) = device_token {
        body["TwoFactorToken"] = json!(device_token);
    }
    err_json!(body, format!("Two-step login required for {}; started a setup session.", user.email))
}

/// The rule for a sign-in with a device's approval
/// (keykeeper_device_approval::approved_sign_in_rules). It proves no
/// password, so it starts no setup session: someone the rule covers who has no
/// method that counts is refused, and signs in with their master password to
/// set one up. An account without a master password isn't held up, as in
/// check_sign_in.
pub async fn check_approved_sign_in(user: &User, conn: &DbConn) -> EmptyResult {
    if user.password_hash.is_empty() {
        return Ok(());
    }
    let unmet = unmet(&user.uuid, &[], conn).await?;
    if unmet.is_empty() {
        return Ok(());
    }
    err!(format!(
        "{} Sign in with your master password in the web vault at {} to set it up.",
        required_sentence(&requirer_names(&unmet)),
        CONFIG.domain()
    ))
}

/// The rule for an approval, when it's given (accounts.rs, put_auth_request,
/// through keykeeper_device_approval::approval_can_sign_in), before any key
/// is taken: the people check_approved_sign_in refuses at the sign-in the
/// approval is for. That sign-in proves no password and no single sign-on,
/// so no organization's single sign-on counts for it, and an account without
/// a master password isn't held up, as there. Without this, an approval for
/// someone the rule covers who has no method that counts would never be
/// used: the person approving would see it approved and the device that
/// asked would read the user key, then be refused. The person approving is
/// signed in (with single sign-on that counts for its own organization, say),
/// so they're told who requires it, where to set it up, and to approve again.
/// The sign-in's own check stays, for a rule that starts after the approval.
pub async fn check_approval(user: &User, conn: &DbConn) -> EmptyResult {
    if user.password_hash.is_empty() {
        return Ok(());
    }
    let unmet = unmet(&user.uuid, &[], conn).await?;
    if unmet.is_empty() {
        return Ok(());
    }
    err!(approval_refused(&requirer_names(&unmet)))
}

/// What check_approval tells the person approving: who requires it, as the
/// sign-in names them, and what to do.
fn approval_refused(names: &[String]) -> String {
    format!(
        "{} Until you set it up, an approval can't sign that device in. Set up an authenticator app, a security key or passkey, or Duo in the web vault at {} (Settings, Security, Two-step login), then approve again.",
        required_sentence(names),
        CONFIG.domain()
    )
}

/// The organization whose single sign-on started a session, as the rule counts
/// it: only while that single sign-on still signs this account in.
async fn counted_sso_orgs(
    user_id: &UserId,
    sso_org: Option<&OrganizationId>,
    conn: &DbConn,
) -> ApiResult<Vec<OrganizationId>> {
    Ok(match sso_org {
        Some(org) if keykeeper_sso::live_sso_orgs(user_id, conn).await?.contains(org) => vec![org.clone()],
        _ => Vec::new(),
    })
}

/// What requires two-step login of this person that this session doesn't meet
/// (`unmet`): one that `sso_org`'s single sign-on started, by its token
/// (`kk_sso_org`), counts for that organization while its single sign-on still
/// signs this account in (`counted_sso_orgs`, which the hold goes by too). What
/// a refresh goes by.
pub async fn unmet_in_session(
    user_id: &UserId,
    sso_org: Option<&OrganizationId>,
    conn: &DbConn,
) -> ApiResult<Vec<Requirement>> {
    let sso_orgs = counted_sso_orgs(user_id, sso_org, conn).await?;
    unmet(user_id, &sso_orgs, conn).await
}

/// Whether a session may refresh: its person still meets the rule (or has no
/// master password yet; see check_sign_in). A session single sign-on started
/// counts for that one organization (the session's `kk_sso_org`, set only when
/// the sign-in counts), while its single sign-on still signs this account in.
/// A database error is an error: neither a yes, nor a no, which would end the
/// session.
pub async fn may_refresh(user: &User, sso_org: Option<&OrganizationId>, conn: &DbConn) -> ApiResult<bool> {
    if user.password_hash.is_empty() {
        return Ok(true);
    }
    if unmet_in_session(&user.uuid, sso_org, conn).await?.is_empty() {
        return Ok(true);
    }
    // A web vault session held back to setting it up goes on, held back
    // (hold_sessions): every session that couldn't set it up ended then, and
    // its refresh token with it.
    Ok(AccountRecovery::holds(&user.uuid, conn).await?.1)
}

/// What a refresh says when the rule ends a session.
pub const REFRESH_REFUSED: &str = "Your role now requires two-step login. Sign in again to set it up.";

/// What the caller's access token says about how its session began.
pub struct SessionFacts {
    /// An API key's token (the CLI's client_credentials): its scope has no
    /// `offline_access`, since it never refreshes, and no second step was
    /// asked for.
    pub api_key: bool,
    /// The organization whose single sign-on started the session, when that
    /// counts for this rule.
    pub sso_org: Option<OrganizationId>,
}

impl SessionFacts {
    fn of(request: &Request<'_>) -> Option<Self> {
        // The token as the Headers guard reads it, so both see the same one.
        let token = request.headers().get_one("Authorization")?.rsplit("Bearer ").next()?;
        let claims = decode_login(token).ok()?;
        Some(Self {
            api_key: !claims.scope.iter().any(|s| s == "offline_access"),
            sso_org: claims.kk_sso_org,
        })
    }
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for SessionFacts {
    type Error = &'static str;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        match Self::of(request) {
            Some(facts) => Outcome::Success(facts),
            None => Outcome::Error((Status::Unauthorized, "Invalid claim")),
        }
    }
}

/// What an admin endpoint says to an API key's token the rule refuses.
pub const API_KEY_REFUSED: &str = "Your role requires two-step login, which an API key skips, so it can't do admin work. Sign in with two-step login instead.";

/// Whether to refuse this request: an API key's token, from someone the rule
/// covers, where admins act (upstream's endpoints for an organization's
/// owners, admins, and managers, and the MSP console's and organizations'
/// own endpoints, admin_path). An API key skips two-step login, so it reads
/// and edits its person's own vault, as the CLI and scripts do, but doesn't do
/// admin work for someone the rule covers. A database error is an error, and
/// refuses the request too, as 503.
pub async fn api_key_refused(request: &Request<'_>, user_id: &UserId) -> ApiResult<bool> {
    if !SessionFacts::of(request).is_some_and(|f| f.api_key) {
        return Ok(false);
    }
    let Outcome::Success(conn) = request.guard::<DbConn>().await else {
        err_code!("Error getting DB", Status::ServiceUnavailable.code)
    };
    Ok(!requirements(user_id, &conn).await?.is_empty())
}

/// Whether the request's matched route is one of Keykeeper's own endpoints
/// where admins act (admin_path). Decided on the route Rocket matched, never
/// the address as sent: Rocket skips empty segments and decodes the rest, so
/// `/api//keykeeper/msp/...` and `/api/keykeeper/%6Dsp/...` reach the same
/// handlers.
pub fn admin_route(request: &Request<'_>) -> bool {
    request.route().is_some_and(|route| admin_path(route.uri.path()))
}

/// Keykeeper's own endpoints where admins act, under `/api`: the MSP console's
/// (`/keykeeper/msp...`) and organizations' (`/keykeeper/organizations...`),
/// by a route's path (admin_route).
pub fn admin_path(path: &str) -> bool {
    path.split_once("/api/keykeeper/")
        .is_some_and(|(_, rest)| rest.starts_with("msp") || rest.starts_with("organizations"))
}

/// What turning the rule off says to someone who doesn't meet it.
const TURN_OFF_REFUSED: &str = "Set up two-step login for your own account before you turn this off.";

/// Only someone who meets the rule themselves turns it off (an organization's
/// setting, an MSP's for its staff, or its default for clients): otherwise a
/// session that never had a second step could turn it off for good.
pub async fn require_caller_meets(user: &User, session: &SessionFacts, conn: &DbConn) -> EmptyResult {
    if !unmet_in_session(&user.uuid, session.sso_org.as_ref(), conn).await?.is_empty() {
        err!(TURN_OFF_REFUSED)
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Ending sessions when someone comes under the rule.

/// What the rule asks of someone at one moment.
struct Standing {
    requirements: Vec<Requirement>,
    qualifying: bool,
}

impl Standing {
    async fn of(user_id: &UserId, conn: &DbConn) -> ApiResult<Self> {
        Ok(Self {
            requirements: requirements(user_id, conn).await?,
            qualifying: has_qualifying(user_id, conn).await,
        })
    }
}

/// People a change may bring under the rule, or leave without a method that
/// counts, watched from before the change (Watch::user, Watch::users) to after
/// it (Watch::settle). Their sessions began under the old standing, and an
/// access token is good for two hours, while only a refresh checks the rule.
pub struct Watch(Vec<(UserId, Standing)>);

impl Watch {
    pub async fn user(user_id: &UserId, conn: &DbConn) -> ApiResult<Self> {
        Self::users([user_id.clone()], conn).await
    }

    pub async fn users(user_ids: impl IntoIterator<Item = UserId>, conn: &DbConn) -> ApiResult<Self> {
        let mut watched: Vec<(UserId, Standing)> = Vec::new();
        for user_id in user_ids {
            if watched.iter().any(|(id, _)| id == &user_id) {
                continue;
            }
            let standing = Standing::of(&user_id, conn).await?;
            watched.push((user_id, standing));
        }
        Ok(Self(watched))
    }

    /// After the change. Someone the rule now covers where it didn't (a
    /// promotion, a new membership or staff role, a setting turned on) forgets
    /// every device remembered for two-step login, since one may have been
    /// remembered with an email code. Someone it covers who now has no method
    /// that counts is dealt with at once, by why. Where the rule came to cover
    /// them, they're held back to setting one up (hold_sessions): the web vault
    /// they have open goes straight to set-up, and every other session ends.
    /// Where their last one went, also at the same moment, they're signed out
    /// everywhere (end_sessions), and set one up at their next sign-in.
    pub async fn settle(self, conn: &DbConn) -> EmptyResult {
        self.settled(false, conn).await
    }

    /// `settle`, after an admin reset their two-step login: they're signed out
    /// everywhere, also where they had no method that counts yet and were held
    /// back to setting one up, and nothing is held back any more.
    pub async fn settle_reset(self, conn: &DbConn) -> EmptyResult {
        self.settled(true, conn).await
    }

    async fn settled(self, reset: bool, conn: &DbConn) -> EmptyResult {
        for (user_id, before) in self.0 {
            let now = Standing::of(&user_id, conn).await?;
            let newly = now.requirements.iter().any(|r| !before.requirements.contains(r));
            if newly {
                Device::clear_twofactor_remember_by_user(&user_id, conn).await?;
            }
            if now.qualifying || now.requirements.is_empty() {
                continue;
            }
            let required_by = requirer_names(&now.requirements);
            if before.qualifying || (reset && AccountRecovery::holds(&user_id, conn).await?.1) {
                end_sessions(&user_id, &required_by, conn).await?;
            } else if newly {
                hold_sessions(&user_id, &required_by, conn).await?;
            }
        }
        Ok(())
    }
}

/// Signs someone out everywhere now, whose last method that counts went
/// (`SetupCause::Removed`): a new security stamp ends every access token,
/// refresh token, and setup session (User::reset_security_stamp), the web
/// vault's too, held back or not, and the apps hear it at once where they
/// listen, with who requires two-step login (`required_by`) for the sign-in
/// page to say (DESIGN.md, "Signed out by the server"). An account without a
/// master password yet is left alone, as at sign-in (check_sign_in).
async fn end_sessions(user_id: &UserId, required_by: &[String], conn: &DbConn) -> EmptyResult {
    let Some(mut user) = User::find_by_uuid(user_id, conn).await else {
        return Ok(());
    };
    if user.password_hash.is_empty() {
        return Ok(());
    }
    // The new stamp by itself, which nothing refuses (keykeeper_stale_saves),
    // and the mark that they have to set it up (SetupMark).
    user.end_sessions_marked(Some(SetupCause::Removed), conn).await?;
    WS_USERS.send_logout_to_set_up_two_step(&user, required_by, conn).await;
    Ok(())
}

/// Holds someone a two-step rule came to cover (`SetupCause::Rule`) back to
/// setting one up, now (DESIGN.md, "Straight to set-up"): their web vault
/// sessions that signed in themselves stay, held back to set-up
/// (keykeeper_hold), and every other session ends at once, without a new
/// security stamp (DeviceSession, `hold_for_two_step`). The devices that went
/// hear why, with who requires it, for the sign-in page; the web vaults kept
/// sync and go to set-up; then every one of their open connections closes. An
/// account without a master password yet is left alone, as at sign-in
/// (check_sign_in).
async fn hold_sessions(user_id: &UserId, required_by: &[String], conn: &DbConn) -> EmptyResult {
    let Some(mut user) = User::find_by_uuid(user_id, conn).await else {
        return Ok(());
    };
    if user.password_hash.is_empty() {
        return Ok(());
    }
    user.updated_at = Utc::now().naive_utc();
    let held = hold_for_two_step(user_id, user.updated_at, conn).await?;
    super::forget_reload_keys(user_id);
    WS_USERS.send_two_step_hold(&user, &held, required_by);
    Ok(())
}

/// Who requires two-step login of a session of someone held back to setting it
/// up (keykeeper_hold, `of`): of those that cover them, the ones this session's
/// single sign-on doesn't meet, by the same test as a refresh
/// (`unmet_in_session`). A method that counts doesn't change it: the hold ends
/// with the sessions nobody showed it in (`end_hold_with_method`), and until
/// then they stay held back. No names when its single sign-on meets them all,
/// and None when no rule covers the person any more.
pub async fn held_in_session(
    user_id: &UserId,
    sso_org: Option<&OrganizationId>,
    conn: &DbConn,
) -> ApiResult<Option<Vec<String>>> {
    let required = requirements(user_id, conn).await?;
    if required.is_empty() {
        return Ok(None);
    }
    let sso_orgs = counted_sso_orgs(user_id, sso_org, conn).await?;
    Ok(Some(requirer_names(&not_met_by_sso(required, &sso_orgs))))
}

/// Someone held back to setting up two-step login has a method that counts:
/// only `goes_on`, where it was just set up or shown, goes on into the vault.
/// Every other session of theirs ends with the hold (`finish_two_step_hold`),
/// and its open connections close. For someone who isn't held back it's one
/// read, and nothing changes.
pub async fn end_hold_with_method(user: &User, goes_on: GoesOn, conn: &DbConn) -> EmptyResult {
    if !AccountRecovery::holds(&user.uuid, conn).await?.1 {
        return Ok(());
    }
    if let Some(ended) = finish_two_step_hold(&user.uuid, goes_on, conn).await? {
        super::forget_reload_keys(&user.uuid);
        WS_USERS.send_two_step_set_up(user, &ended);
    }
    Ok(())
}

/// What a request held back to setting up two-step login is told, naming who
/// requires it: "Harbor Print Co. requires two-step login. Set it up before
/// you go on."
pub fn set_up_first(names: &[String]) -> String {
    format!("{} Set it up before you go on.", required_sentence(names))
}

/// What a session held back to setting up two-step login may still do, under
/// `/api`: read who's signed in and the organizations' rules, and set up a
/// method, as the setup session does (SetupHeaders). Everything else is
/// refused, and so is anything added later, until it's named here.
pub const SET_UP_FIRST_LETS_THROUGH: &[(Method, &str)] = &[
    (Method::Get, "/accounts/profile"),
    (Method::Get, "/accounts/revision-date"),
    (Method::Get, "/sync"),
    (Method::Get, "/keykeeper/two-step-setup"),
    (Method::Post, "/two-factor/get-authenticator"),
    (Method::Post, "/two-factor/authenticator"),
    (Method::Put, "/two-factor/authenticator"),
    (Method::Post, "/two-factor/get-webauthn"),
    (Method::Post, "/two-factor/get-webauthn-challenge"),
    (Method::Post, "/two-factor/webauthn"),
    (Method::Put, "/two-factor/webauthn"),
    (Method::Post, "/two-factor/get-duo"),
    (Method::Post, "/two-factor/duo"),
    (Method::Put, "/two-factor/duo"),
];

/// An API key (the CLI's client_credentials) skips two-step login, so it
/// doesn't sign in someone the rule covers who has no method that counts. Once
/// they set one up in the web vault, their API key works again.
pub async fn check_api_key(user: &User, conn: &DbConn) -> EmptyResult {
    let unmet = unmet(&user.uuid, &[], conn).await?;
    if unmet.is_empty() {
        return Ok(());
    }
    let required = required_sentence(&requirer_names(&unmet));
    err!(format!("{required} An API key can't sign in until you set it up in the web vault at {}.", CONFIG.domain()))
}

// ---------------------------------------------------------------------------
// The setup session.

/// Who's setting up two-step login: a signed-in session (upstream's, as
/// before), or a setup session from a sign-in the rule held up. A setup
/// session's token isn't a login token, so no other request takes it.
/// Upstream's setup endpoints still check the master password (or a one-time
/// code for an account without one), for either.
pub struct SetupHeaders {
    pub user: User,
    pub device_type: i32,
    pub ip: ClientIp,
    /// The setup session, when it's one (None for a signed-in session).
    pub session: Option<TwoStepSetupSession>,
    /// The signed-in session, when it's one, or none, for a setup session:
    /// what goes on once it's set up (`finish_setup`).
    pub goes_on: GoesOn,
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for SetupHeaders {
    type Error = &'static str;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let Some(token) = request.headers().get_one("Authorization").and_then(|a| a.strip_prefix("Bearer ")) else {
            return Outcome::Error((Status::Unauthorized, "No access token provided"));
        };
        // A login token (a JWT) is a signed-in session, checked as upstream
        // checks it. A setup session's token is 43 base64url characters.
        if token.contains('.') {
            return match request.guard::<Headers>().await {
                Outcome::Success(h) => {
                    // The same token, which `Headers` checked: it names its
                    // session.
                    let named = decode_login(token).ok().and_then(|claims| claims.keykeeper_session);
                    let goes_on = named.map_or(GoesOn::Nothing, |hash| GoesOn::Session(h.device.uuid.clone(), hash));
                    Outcome::Success(Self {
                        user: h.user,
                        device_type: h.device.atype,
                        ip: h.ip,
                        session: None,
                        goes_on,
                    })
                }
                Outcome::Error(e) => Outcome::Error(e),
                Outcome::Forward(f) => Outcome::Forward(f),
            };
        }
        let Outcome::Success(conn) = request.guard::<DbConn>().await else {
            return Outcome::Error((Status::ServiceUnavailable, "Error getting DB"));
        };
        let Outcome::Success(ip) = request.guard::<ClientIp>().await else {
            return Outcome::Error((Status::BadRequest, "Error getting Client IP"));
        };
        let Some(session) = TwoStepSetupSession::find(token, &conn).await else {
            return Outcome::Error((Status::Unauthorized, "This setup session expired. Sign in again."));
        };
        match User::find_by_uuid(&session.user_uuid, &conn).await {
            Some(user) if user.enabled => Outcome::Success(Self {
                user,
                device_type: session.device_type,
                ip,
                session: Some(session),
                goes_on: GoesOn::Nothing,
            }),
            _ => Outcome::Error((Status::Unauthorized, "This setup session expired. Sign in again.")),
        }
    }
}

/// After a method was set up. For someone the rule covers, devices
/// remembered for two-step login are forgotten: they may have been remembered
/// with an email code, so each proves the new method once. For someone held
/// back to setting it up, the hold ends with every session of theirs but this
/// one (`end_hold_with_method`). A setup session ends here, once the method
/// counts, and the answer carries a new two-step recovery code (any earlier one
/// stops working). The server keeps only its hash, so this answer is the only
/// time it's shown: later, the person can only make another (two_factor,
/// `get_recover`).
pub async fn finish_setup(
    session: Option<&TwoStepSetupSession>,
    goes_on: GoesOn,
    user: &mut User,
    answer: &mut Value,
    conn: &DbConn,
) -> EmptyResult {
    if !requirements(&user.uuid, conn).await?.is_empty() {
        Device::clear_twofactor_remember_by_user(&user.uuid, conn).await?;
    }
    let counts = has_qualifying(&user.uuid, conn).await;
    if counts {
        end_hold_with_method(user, goes_on, conn).await?;
    }
    if session.is_none() {
        // A web vault held back to setting it up (hold_sessions) goes on into
        // the vault once a method counts. Its first method's answer carries
        // the new two-step recovery code, as upstream's does.
        if counts {
            SetupMark::end(&user.uuid, conn).await?;
        }
        return Ok(());
    }
    if !counts {
        err!("That doesn't count for the two-step login your organization requires. Choose another method.")
    }
    TwoStepSetupSession::end_for_user(&user.uuid, conn).await?;
    // They've set it up, so they don't have to any more.
    SetupMark::end(&user.uuid, conn).await?;
    // None with Strict's tick for only a passkey or security key.
    if super::keykeeper_recovery::passkey_only(&user.uuid, conn).await? {
        return Ok(());
    }
    // The code made here, never what's kept, which is its hash. Only that
    // column (keykeeper_stale_saves).
    let made = new_recovery_code();
    user.save_recovery_code(Some(made.hash), false, conn).await?;
    answer["keykeeperRecoveryCode"] = json!(made.code);
    Ok(())
}

/// The email that a setup session the two-step recovery code started has
/// begun, at most once an hour for an account: nothing has changed yet.
async fn recovery_setup_started(user: &User, conn: &DbConn) {
    let _ = conn;
    if !CONFIG.mail_enabled() || !crate::ratelimit::recovery_setup_email_due(&user.uuid) {
        return;
    }
    if let Err(e) = crate::mail::send_two_step_recovery_started(&user.email, &Utc::now().naive_utc()).await {
        error!("Error sending the email that the two-step recovery code was used: {e:#?}");
    }
}

/// What refuses the save of a setup session the recovery code started, when
/// something it began with changed.
pub const RECOVERY_SETUP_CHANGED: &str = "Your account's two-step login changed since you signed in with your recovery code, so nothing was saved. Sign in again.";

/// The save of a setup session the two-step recovery code started
/// (`check_sign_in`): `method`, a new method that counts, takes the place of
/// every old one, with a new two-step recovery code, all in one transaction
/// (TwoStepSetupSession::finish_recovery), which the answer carries. Then the
/// events, the email that two-step login was recovered, and the push that
/// signs the account's apps out. Refused with nothing saved when anything it
/// began with changed. True when the session is one of these, so the caller
/// saves nothing itself.
pub async fn finish_recovery_setup(
    session: Option<&TwoStepSetupSession>,
    user: &User,
    device_type: i32,
    ip: &ClientIp,
    method: TwoFactor,
    answer: &mut Value,
    conn: &DbConn,
) -> ApiResult<bool> {
    let Some(session) = session.filter(|s| s.is_recovery()) else {
        return Ok(false);
    };
    if !counts(&method) {
        err!("That doesn't count for the two-step login your organization requires. Choose another method.")
    }
    let made = new_recovery_code();
    if matches!(session.finish_recovery(method, made.hash, conn).await?, RecoverySetup::Changed) {
        err!(RECOVERY_SETUP_CHANGED)
    }
    super::forget_reload_keys(&user.uuid);
    super::keykeeper_recovery::second_step_set_up(&user.uuid, conn).await;
    for event in [EventType::UserRecovered2fa, EventType::UserUpdated2fa] {
        super::log_user_event(event, &user.uuid, device_type, &ip.ip, conn).await;
    }
    if CONFIG.mail_enabled()
        && let Err(e) =
            crate::mail::send_recover_twofactor(&user.email, &ip.ip.to_string(), &Utc::now().naive_utc()).await
    {
        error!("Error sending two-step login recovered email: {e:#?}");
    }
    WS_USERS.send_logout(user, None, conn).await;
    answer["keykeeperRecoveryCode"] = json!(made.code);
    Ok(true)
}

/// What the web vault's setup page shows: whose rule it is, the account, and
/// which methods this server can set up. And whether the person has a method
/// that counts, which the web vault also asks a signed-in session before
/// someone takes on a role that requires it (creating a Business organization
/// or an MSP).
#[get("/keykeeper/two-step-setup")]
async fn setup_info(headers: SetupHeaders, conn: DbConn) -> JsonResult {
    // A setup session the two-step recovery code started sets up a new method
    // whatever the old ones are: it names everyone who requires it, and the
    // old methods don't count for it. A session held back is told who requires
    // it also once there's a method that counts, until its hold ends
    // (`end_hold_with_method`).
    let recovery = headers.session.as_ref().is_some_and(TwoStepSetupSession::is_recovery);
    let held = headers.session.is_none() && AccountRecovery::holds(&headers.user.uuid, &conn).await?.1;
    let required = if recovery || held {
        requirements(&headers.user.uuid, &conn).await?
    } else {
        unmet(&headers.user.uuid, &[], &conn).await?
    };
    Ok(Json(json!({
        "email": headers.user.email,
        "requiredBy": requirer_names(&required),
        "qualifying": !recovery && has_qualifying(&headers.user.uuid, &conn).await,
        "hasMasterPassword": !headers.user.password_hash.is_empty(),
        "methods": {
            "authenticator": true,
            "webauthn": CONFIG.is_webauthn_2fa_supported(),
            // Only with this server's own Duo account (see counts).
            "duo": has_global_duo_credentials(),
        },
    })))
}

// ---------------------------------------------------------------------------
// The settings, and who hasn't set it up.

/// Someone the rule covers (or would) who has no method that counts.
async fn person_json(member: &Membership, conn: &DbConn) -> Option<Value> {
    let user = User::find_by_uuid(&member.user_uuid, conn).await?;
    let role = role_word(member, conn).await;
    let through_msp = MspMembership::find_by_membership(&member.uuid, conn).await.is_some();
    let sso = !through_msp
        && member.atype != MembershipType::Owner as i32
        && keykeeper_sso::live_sso_orgs(&user.uuid, conn).await.is_ok_and(|orgs| orgs.contains(&member.org_uuid));
    Some(json!({
        "id": member.uuid,
        "userId": user.uuid,
        "email": user.email,
        "name": user.name,
        "role": role,
        "fromMsp": through_msp,
        "singleSignOn": sso,
    }))
}

/// An organization's members its admin level covers (or would) who have no
/// method that counts. MSP staff come from the MSP, so `own_only` leaves them
/// out.
async fn not_set_up(org_id: &OrganizationId, own_only: bool, conn: &DbConn) -> Vec<Value> {
    let mut out = Vec::new();
    for member in Membership::find_by_org(org_id, conn).await {
        if !covered_membership(&member, TwoStepScope::Admins, conn).await.unwrap_or(false)
            || has_qualifying(&member.user_uuid, conn).await
        {
            continue;
        }
        if own_only && MspMembership::find_by_membership(&member.uuid, conn).await.is_some() {
            continue;
        }
        if let Some(person) = person_json(&member, conn).await {
            out.push(person);
        }
    }
    out
}

/// The organization's other members (its admin level doesn't cover them)
/// without a method that counts: who requiring it of everyone holds up, or
/// would. Joined ones only, as for admins.
async fn members_not_set_up(org_id: &OrganizationId, conn: &DbConn) -> Vec<Value> {
    let mut out = Vec::new();
    for member in Membership::find_by_org(org_id, conn).await {
        if !covered_membership(&member, TwoStepScope::Everyone, conn).await.unwrap_or(false)
            || covered_role(&member, conn).await.unwrap_or(false)
            || has_qualifying(&member.user_uuid, conn).await
        {
            continue;
        }
        if let Some(person) = person_json(&member, conn).await {
            out.push(person);
        }
    }
    out
}

/// The events a change of level logs, in order: the admin level on before
/// everyone, everyone off before the admin level.
fn scope_events(before: TwoStepScope, after: TwoStepScope) -> Vec<EventType> {
    let mut out = Vec::new();
    if !before.required() && after.required() {
        out.push(EventType::KeykeeperAdminTwoStepOn);
    }
    if !before.everyone() && after.everyone() {
        out.push(EventType::KeykeeperEveryoneTwoStepOn);
    }
    if before.everyone() && !after.everyone() {
        out.push(EventType::KeykeeperEveryoneTwoStepOff);
    }
    if before.required() && !after.required() {
        out.push(EventType::KeykeeperAdminTwoStepOff);
    }
    out
}

/// Sets whom an organization requires it of (off, its admins, or everyone),
/// if that's a change, with events in its log (high for security tools). Used
/// by the Settings page, the Business preset, and an MSP's default policies.
/// Widened, it ends the sessions of the people it now covers who have no
/// method that counts (Watch), and revokes, until they accept it, each role it
/// now covers that was confirmed before it while its person never accepted it
/// (`hold_unaccepted_roles`). Whoever lowers it must meet it
/// (require_caller_meets), which each endpoint checks first.
pub async fn set_org_scope(
    org_id: &OrganizationId,
    scope: TwoStepScope,
    actor: &UserId,
    device_type: i32,
    ip: &IpAddr,
    conn: &DbConn,
) -> ApiResult<bool> {
    let before = OrgAdminTwoStep::scope(org_id, conn).await?;
    if before == scope {
        return Ok(false);
    }
    let widened = scope > before;
    let watch = if widened {
        // The one changing it, too: they accept a role of theirs that the
        // server accepted for them by doing so (hold_unaccepted_roles).
        let mut covered = vec![actor.clone()];
        for member in Membership::find_by_org(org_id, conn).await {
            if covered_membership(&member, scope, conn).await? {
                covered.push(member.user_uuid);
            }
        }
        Watch::users(covered, conn).await?
    } else {
        Watch::users([], conn).await?
    };
    if widened {
        hold_unaccepted_roles(org_id, scope, actor, device_type, ip, conn).await?;
    }
    OrgAdminTwoStep::set(org_id, scope, conn).await?;
    for event in scope_events(before, scope) {
        log_event(event, org_id, org_id, actor, device_type, ip, conn).await;
    }
    watch.settle(conn).await?;
    Ok(true)
}

async fn org_view(org_id: &OrganizationId, conn: &DbConn) -> ApiResult<Value> {
    let msp = match MspClient::find_by_org(org_id, conn).await {
        Some(client) => {
            Msp::find_by_uuid(&client.msp_uuid, conn).await.map(|m| json!({ "id": m.uuid, "name": m.name }))
        }
        None => None,
    };
    let scope = OrgAdminTwoStep::scope(org_id, conn).await?;
    Ok(json!({
        "required": scope.required(),
        // Everyone else too (DESIGN.md, "Two-step login for everyone").
        "everyone": scope.everyone(),
        "msp": msp,
        // Keykeeper: the MSP requires it for every client, so it can't be
        // changed here (DESIGN.md, "Required for every client").
        "requiredByMsp": super::keykeeper_msp_policies::is_locked(
            org_id,
            super::keykeeper_msp_policies::ADMIN_TWO_STEP,
            conn,
        )
        .await,
        "notSetUp": not_set_up(org_id, false, conn).await,
        "membersNotSetUp": members_not_set_up(org_id, conn).await,
    }))
}

/// The organization's setting and who it covers without a method that counts,
/// for its owners and admins (and its MSP's admins, not technicians), as its
/// Settings page shows them. Anyone else gets "not found": upstream's web
/// vault signs out on 403.
#[get("/keykeeper/organizations/<org_id>/admin-two-step")]
async fn get_org_setting(org_id: OrganizationId, headers: Headers, conn: DbConn) -> JsonResult {
    if !is_token_admin(&org_id, &headers.user.uuid, &conn).await {
        err_code!("Organization not found", Status::NotFound.code)
    }
    Ok(Json(org_view(&org_id, &conn).await?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OrgSettingData {
    required: bool,
    /// Everyone else too; it needs `required`. Left out, it stays as it is
    /// (and goes with `required` off).
    everyone: Option<bool>,
    /// The caller's master password or a one-time code (DESIGN.md,
    /// "Confirming sensitive changes").
    #[serde(flatten)]
    verification: PasswordOrOtpData,
}

/// Sets whom the organization requires it of: its admins (`required`), and
/// everyone else too (`everyone`). For an MSP's client, the change is its own
/// setting from then on, and goes in the MSP's activity log. Only someone who
/// meets the rule lowers it.
#[put("/keykeeper/organizations/<org_id>/admin-two-step", data = "<data>")]
async fn put_org_setting(
    org_id: OrganizationId,
    headers: Headers,
    session: SessionFacts,
    data: Json<OrgSettingData>,
    conn: DbConn,
) -> JsonResult {
    if !is_token_admin(&org_id, &headers.user.uuid, &conn).await {
        err_code!("Organization not found", Status::NotFound.code)
    }
    let data = data.into_inner();
    let current = OrgAdminTwoStep::scope(&org_id, &conn).await?;
    let everyone = data.everyone.unwrap_or(data.required && current.everyone());
    if everyone && !data.required {
        err!("Requiring two-step login of everyone includes the admins, so turn that on too.")
    }
    let scope = TwoStepScope::of(data.required, everyone);
    // Keykeeper: not while the organization's MSP requires it for every
    // client (DESIGN.md, "Required for every client").
    super::keykeeper_msp_policies::refuse_if_required(
        &org_id,
        super::keykeeper_msp_policies::ADMIN_TWO_STEP,
        scope.required(),
        &conn,
    )
    .await?;
    if scope < current {
        require_caller_meets(&headers.user, &session, &conn).await?;
    }
    // Keykeeper: and the caller confirms it with their master password or a
    // one-time code (DESIGN.md, "Confirming sensitive changes").
    data.verification.confirm_change(&headers.user, &conn).await?;
    let changed =
        set_org_scope(&org_id, scope, &headers.user.uuid, headers.device.atype, &headers.ip.ip, &conn).await?;
    if changed && let Some(client) = MspClient::find_by_org(&org_id, &conn).await {
        let name = Organization::find_by_uuid(&org_id, &conn).await.map(|o| o.name).unwrap_or_default();
        let on_off = |on: bool| {
            if on {
                "on"
            } else {
                "off"
            }
        };
        if current.required() != scope.required() {
            Audit::by("client_admin_two_step_set", &headers)
                .org(&org_id, &name)
                .detail(on_off(scope.required()))
                .record(&client.msp_uuid, &conn)
                .await?;
        }
        if current.everyone() != scope.everyone() {
            Audit::by("client_everyone_two_step_set", &headers)
                .org(&org_id, &name)
                .detail(on_off(scope.everyone()))
                .record(&client.msp_uuid, &conn)
                .await?;
        }
    }
    Ok(Json(org_view(&org_id, &conn).await?))
}

/// The MSP's setting for its staff, who on its staff hasn't set up a method
/// that counts, and for each client the caller reaches, its setting and its
/// own people it covers without one. For any of the MSP's staff.
#[get("/keykeeper/msp/<msp_id>/two-step")]
async fn get_msp_setting(msp_id: MspId, headers: Headers, conn: DbConn) -> JsonResult {
    let caller = staff_member(&msp_id, &headers.user.uuid, &conn).await?;
    Ok(Json(msp_view(&msp_id, &caller, &conn).await?))
}

async fn msp_view(msp_id: &MspId, caller: &MspStaff, conn: &DbConn) -> ApiResult<Value> {
    let mut staff = Vec::new();
    for s in MspStaff::find_by_msp(msp_id, conn).await {
        if has_qualifying(&s.user_uuid, conn).await {
            continue;
        }
        if let Some(user) = User::find_by_uuid(&s.user_uuid, conn).await {
            staff.push(json!({
                "userId": user.uuid,
                "email": user.email,
                "name": user.name,
                "role": s.role().map(MspRole::as_str),
            }));
        }
    }
    let reach = caller.reach(conn).await;
    let mut clients = Vec::new();
    for client in MspClient::find_by_msp(msp_id, conn).await {
        if reach.as_ref().is_some_and(|r| !r.contains(&client.org_uuid)) {
            continue;
        }
        let Some(org) = Organization::find_by_uuid(&client.org_uuid, conn).await else {
            continue;
        };
        let scope = OrgAdminTwoStep::scope(&org.uuid, conn).await?;
        clients.push(json!({
            "id": org.uuid,
            "name": org.name,
            "required": scope.required(),
            "everyone": scope.everyone(),
            "notSetUp": not_set_up(&org.uuid, true, conn).await,
            // The client's other members without one, where it requires it
            // of everyone.
            "membersNotSetUp": if scope.everyone() {
                members_not_set_up(&org.uuid, conn).await
            } else {
                Vec::new()
            },
        }));
    }
    Ok(json!({
        "staffRequired": MspStaffTwoStep::required(msp_id, conn).await?,
        "staffNotSetUp": staff,
        "clients": clients,
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MspSettingData {
    staff_required: bool,
    /// The caller's master password or a one-time code (DESIGN.md,
    /// "Confirming sensitive changes").
    #[serde(flatten)]
    verification: PasswordOrOtpData,
}

/// Turns the MSP's requirement for its staff on or off. MSP admins only, and
/// only one who meets the rule turns it off; the change goes in the activity
/// log (high for security tools). Turned on, it ends the sessions of staff
/// with no method that counts (Watch).
#[put("/keykeeper/msp/<msp_id>/two-step", data = "<data>")]
async fn put_msp_setting(
    msp_id: MspId,
    headers: Headers,
    session: SessionFacts,
    data: Json<MspSettingData>,
    conn: DbConn,
) -> JsonResult {
    require_admin(&msp_id, &headers.user.uuid, &conn).await?;
    let caller = staff_member(&msp_id, &headers.user.uuid, &conn).await?;
    let data = data.into_inner();
    let required = data.staff_required;
    if MspStaffTwoStep::required(&msp_id, &conn).await? != required {
        if !required {
            require_caller_meets(&headers.user, &session, &conn).await?;
        }
        // Keykeeper: and the caller confirms it with their master password or
        // a one-time code (DESIGN.md, "Confirming sensitive changes").
        data.verification.confirm_change(&headers.user, &conn).await?;
        let staff = if required {
            MspStaff::find_by_msp(&msp_id, &conn).await.into_iter().map(|s| s.user_uuid).collect()
        } else {
            Vec::new()
        };
        let watch = Watch::users(staff, &conn).await?;
        MspStaffTwoStep::set(&msp_id, required, &conn).await?;
        watch.settle(&conn).await?;
        Audit::by("staff_two_step_set", &headers)
            .detail(if required {
                "on"
            } else {
                "off"
            })
            .record(&msp_id, &conn)
            .await?;
    }
    Ok(Json(msp_view(&msp_id, &caller, &conn).await?))
}

// ---------------------------------------------------------------------------
// Memberships the server accepted for their person.

/// Records the memberships the server accepted for their person, on a server
/// that sends no email (upstream's invitation of an existing account, a
/// resent one, directory provisioning, and an invited address's sign-up).
/// The rule doesn't count them until the person accepts (accept_membership).
/// And tells the apps of those who can let each person in to look.
pub async fn accepted_without_them(ids: Vec<MembershipId>, conn: &DbConn) -> EmptyResult {
    if !CONFIG.mail_enabled() {
        UnacceptedMembership::mark(ids.clone(), conn).await?;
    }
    for id in &ids {
        if let Some(member) = Membership::find_by_uuid(id, conn).await {
            super::keykeeper_joining::tell_who_lets_in(&member, conn).await;
        }
    }
    Ok(())
}

/// Whether someone waiting to be let in must first accept their role
/// themselves: the server accepted it for them (on a server that sends no
/// email), and their organization's setting covers their role (its admins, or
/// everyone). The rule doesn't count it until they accept it, so holding it
/// first would mean holding it without two-step login. The apps don't let
/// them in on their own, and confirming them is refused until they do. A
/// database error is an error, which refuses for now what asked.
pub async fn must_accept_first(member: &Membership, conn: &DbConn) -> ApiResult<bool> {
    if !UnacceptedMembership::is(&member.uuid, conn).await? {
        return Ok(false);
    }
    covered_by(member, OrgAdminTwoStep::scope(&member.org_uuid, conn).await?, conn).await
}

/// Refuses confirming someone whose role waits for them to accept it
/// (`must_accept_first`), saying so.
pub async fn require_accepted_to_confirm(member: &Membership, conn: &DbConn) -> EmptyResult {
    if must_accept_first(member, conn).await? {
        let email = User::find_by_uuid(&member.user_uuid, conn).await.map(|u| u.email);
        err!(format!(
            "{} hasn't accepted their role yet. This server sends no email, so PassBundle asks them first, on their vault page, since the role requires two-step login. Confirm them once they accept it.",
            email.unwrap_or_default().escape_debug()
        ))
    }
    Ok(())
}

/// Refuses giving someone whose membership the server accepted for them, and
/// who hasn't accepted it, a role the rule covers (`elevated`) where their
/// organization requires it: they'd hold it without two-step login. They can
/// be invited again in that role, and accept it on their vault page.
pub async fn require_accepted_to_promote(member: &Membership, elevated: bool, conn: &DbConn) -> EmptyResult {
    // Where it's required of everyone, they're covered already, whatever
    // their role: a promotion brings them under nothing new.
    let scope = OrgAdminTwoStep::scope(&member.org_uuid, conn).await?;
    if elevated
        && scope.required()
        && !covered_by(member, scope, conn).await?
        && UnacceptedMembership::is(&member.uuid, conn).await?
    {
        let email = User::find_by_uuid(&member.user_uuid, conn).await.map(|u| u.email);
        err!(format!(
            "{} hasn't accepted their place here yet (this server sends no email), so they can't take on a role that requires two-step login. Remove them and invite them in that role: they accept it on their vault page.",
            email.unwrap_or_default().escape_debug()
        ))
    }
    Ok(())
}

/// When the rule comes to cover an organization, or more of it (`scope`):
/// each confirmed member there in a role it now covers whose membership the
/// server accepted for them, and who never accepted it, would otherwise keep
/// that role without two-step login (the rule doesn't count it until they
/// accept). So each is revoked until they accept it (RevokedUntilAccepted),
/// in the event log as revoked by whoever turned the rule on; accepting
/// restores them (accept_membership). Revoked, not sent back to "Needs
/// confirmation", so they need nobody to confirm them again: an MSP's default
/// can't keep a client's own owner out. The one turning the rule on accepts
/// their own role by doing so. Never an organization's last confirmed owner,
/// which upstream never leaves it without; they keep the role until they
/// accept it.
async fn hold_unaccepted_roles(
    org_id: &OrganizationId,
    scope: TwoStepScope,
    actor: &UserId,
    device_type: i32,
    ip: &IpAddr,
    conn: &DbConn,
) -> EmptyResult {
    for mut member in Membership::find_by_org(org_id, conn).await {
        if member.status != MembershipStatus::Confirmed as i32
            || !UnacceptedMembership::is(&member.uuid, conn).await?
            || !covered_by(&member, scope, conn).await?
        {
            continue;
        }
        if &member.user_uuid == actor {
            UnacceptedMembership::accept(&member.uuid, conn).await?;
            continue;
        }
        if member.atype == MembershipType::Owner as i32
            && Membership::count_confirmed_by_org_and_type(org_id, MembershipType::Owner, conn).await <= 1
        {
            continue;
        }
        // Keykeeper: the status and the hold in one save, compared with what
        // this read (keykeeper_stale_memberships), and an owner's counted
        // again there, under the organization's lock: the last stays.
        let read = crate::db::models::MemberRead::of(&member, conn).await?;
        member.revoke();
        let id = member.uuid.clone();
        let columns = [crate::db::models::MemberColumn::Status];
        let keep = crate::db::models::KeepOwner::Another;
        let held = member
            .save_from_with_keeping(&read, &columns, keep, conn, |c| RevokedUntilAccepted::hold_in(&id, c))
            .await?;
        if held.is_err() {
            continue;
        }
        log_event(EventType::OrganizationUserRevoked, &member.uuid, org_id, actor, device_type, ip, conn).await;
    }
    Ok(())
}

/// Whether restoring this revoked member must wait for them to accept their
/// role: they'd come back confirmed, in a role the rule covers where their
/// organization requires it, which they never accepted (must_accept_first).
/// If so, they're held (RevokedUntilAccepted), and accepting restores them.
/// For an owner's or admin's restore and the directory's.
pub async fn restore_waits_for_them(member: &Membership, conn: &DbConn) -> ApiResult<bool> {
    if member.get_unrevoked_status() != MembershipStatus::Confirmed as i32 || !must_accept_first(member, conn).await? {
        return Ok(false);
    }
    RevokedUntilAccepted::hold(&member.uuid, conn).await?;
    Ok(true)
}

/// Refuses an owner's or admin's restore of someone whose role waits for them
/// to accept it (restore_waits_for_them), saying they come back when they do.
pub async fn require_accepted_to_restore(member: &Membership, conn: &DbConn) -> EmptyResult {
    if restore_waits_for_them(member, conn).await? {
        let email = User::find_by_uuid(&member.user_uuid, conn).await.map(|u| u.email);
        err!(format!(
            "{} hasn't accepted their role yet (this server sends no email), and it requires two-step login here. They come back as soon as they accept it on their vault page.",
            email.unwrap_or_default().escape_debug()
        ))
    }
    Ok(())
}

/// Whether a role is one the rule covers: an owner, an admin, or a custom
/// role that manages members, groups, shared folders, policies, or account
/// recovery.
pub fn elevated_role(atype: MembershipType, custom: Option<&keykeeper_roles::CustomPermissions>) -> bool {
    atype == MembershipType::Owner || atype == MembershipType::Admin || custom.is_some_and(elevated_permissions)
}

/// A membership's role in a word, as the apps name it: "owner", "admin",
/// "custom" (a custom role, or someone an MSP brought in, that the admin
/// level covers), or "member" (anyone else).
async fn role_word(member: &Membership, conn: &DbConn) -> &'static str {
    if member.atype == MembershipType::Owner as i32 {
        "owner"
    } else if member.atype == MembershipType::Admin as i32 {
        "admin"
    } else if covered_role(member, conn).await.unwrap_or(false) {
        "custom"
    } else {
        "member"
    }
}

/// The caller's memberships the server accepted for them, in a role the rule
/// covers where the organization requires it (of its admins, or of everyone):
/// the web vault asks them to accept each one. Those revoked until they
/// accept it (RevokedUntilAccepted) say so (`revoked`), and are listed even
/// once the organization no longer requires it, since accepting is what gives
/// them back.
#[get("/keykeeper/organizations/unaccepted")]
async fn unaccepted_for_caller(headers: Headers, conn: DbConn) -> JsonResult {
    let mut out = Vec::new();
    for member in Membership::find_by_user(&headers.user.uuid, &conn).await {
        if !UnacceptedMembership::is(&member.uuid, &conn).await? {
            continue;
        }
        let revoked = RevokedUntilAccepted::is(&member.uuid, &conn).await;
        if !revoked
            && (member.status < MembershipStatus::Accepted as i32
                || !covered_by(&member, OrgAdminTwoStep::scope(&member.org_uuid, &conn).await?, &conn).await?)
        {
            continue;
        }
        let name = Organization::find_by_uuid(&member.org_uuid, &conn).await.map(|o| o.name).unwrap_or_default();
        out.push(json!({
            "organizationId": member.org_uuid,
            "name": name,
            "role": role_word(&member, &conn).await,
            "revoked": revoked,
        }));
    }
    Ok(Json(json!({ "data": out })))
}

/// The person accepts a membership the server accepted for them. From then
/// on the rule counts it, which may end their sessions now (Watch), as for
/// anyone who takes on a role that requires two-step login. One revoked
/// until they accept it (RevokedUntilAccepted) is restored, with upstream's
/// checks for restoring someone; if those refuse, nothing changes.
#[post("/keykeeper/organizations/<org_id>/accept")]
pub(super) async fn accept_membership(org_id: OrganizationId, headers: Headers, conn: DbConn) -> JsonResult {
    let Some(mut member) = Membership::find_by_user_and_org(&headers.user.uuid, &org_id, &conn).await else {
        err_code!("Organization not found", Status::NotFound.code)
    };
    // Keykeeper: as read, for its save (keykeeper_stale_memberships).
    let read = crate::db::models::MemberRead::of(&member, &conn).await?;
    if UnacceptedMembership::is(&member.uuid, &conn).await? {
        let watch = Watch::user(&headers.user.uuid, &conn).await?;
        let held = RevokedUntilAccepted::is(&member.uuid, &conn).await;
        if held && member.restore() {
            OrgPolicy::check_user_allowed(&member, "restore", &conn).await?;
            // Keykeeper: the status and the end of the hold in one save,
            // only while it's still held as this read it: an owner's revoke
            // meanwhile isn't undone (keykeeper_stale_memberships).
            let id = member.uuid.clone();
            member
                .save_from_with(&read, &[crate::db::models::MemberColumn::Status], None, &conn, |c| {
                    RevokedUntilAccepted::end_in(&id, c)
                })
                .await?;
        }
        UnacceptedMembership::accept(&member.uuid, &conn).await?;
        if held {
            RevokedUntilAccepted::end(&member.uuid, &conn).await?;
            log_event(
                EventType::OrganizationUserRestored,
                &member.uuid,
                &org_id,
                &headers.user.uuid,
                headers.device.atype,
                &headers.ip.ip,
                &conn,
            )
            .await;
        }
        watch.settle(&conn).await?;
        super::keykeeper_joining::tell_who_lets_in(&member, &conn).await;
    }
    Ok(Json(json!({ "accepted": true })))
}

// ---------------------------------------------------------------------------
// A nudge for everyone else.

/// Whether a two-step method (upstream's type number, and its data) is one at
/// all, for the nudge: an authenticator app, email codes, a security key or
/// passkey with a key left, a YubiKey, or Duo. Not a recovery code or a
/// remembered device.
fn a_method(atype: i32, data: &str) -> bool {
    match TwoFactorType::from_i32(atype) {
        Some(TwoFactorType::Webauthn) => has_keys(data),
        Some(
            TwoFactorType::Authenticator
            | TwoFactorType::Email
            | TwoFactorType::Duo
            | TwoFactorType::YubiKey
            | TwoFactorType::U2f
            | TwoFactorType::OrganizationDuo,
        ) => true,
        _ => false,
    }
}

/// Which nudge the vault page shows. See DESIGN.md, "A nudge for everyone
/// else".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Nudge {
    /// No two-step login at all: set one up.
    SetUp,
    /// Email codes and nothing else: add an authenticator app, a security
    /// key, or a passkey.
    Stronger,
}

impl Nudge {
    /// The answer's `nudge`.
    fn word(self) -> &'static str {
        match self {
            Self::SetUp => "setUp",
            Self::Stronger => "stronger",
        }
    }
}

/// The nudge someone's own two-step methods call for (the enabled ones, by
/// upstream's type number and their data), whoever they are: none at all,
/// set one up; email codes alone, add a stronger one; anything else (an
/// authenticator app, a security key or passkey with a key, a YubiKey, or
/// Duo, with email codes or without), nothing.
fn nudge_for<'a>(methods: impl IntoIterator<Item = (i32, &'a str)>) -> Option<Nudge> {
    let mut email = false;
    for (atype, data) in methods {
        if !a_method(atype, data) {
            continue;
        }
        if atype != TwoFactorType::Email as i32 {
            return None;
        }
        email = true;
    }
    Some(if email {
        Nudge::Stronger
    } else {
        Nudge::SetUp
    })
}

/// Whether an organization is waiting for this person to turn on two-step
/// login before it confirms them (upstream's Require two-step login), which
/// has its own notice ("Joining").
async fn upstream_waits(user_id: &UserId, conn: &DbConn) -> ApiResult<bool> {
    for member in Membership::find_accepted_and_confirmed_by_user(user_id, conn).await {
        if member.status == MembershipStatus::Accepted as i32 && OrgPolicy::waits_for_two_step(&member, conn).await? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Which nudge this person sees, if any: to set up two-step login when they
/// have none at all, or to add a stronger method when email codes are all
/// they have; only when no rule covers them (they'd get a setup session
/// instead), no organization is waiting on it for upstream's policy (its own
/// notice says so), and they haven't said "Not now" to either in the last 90
/// days. See DESIGN.md, "A nudge for everyone else".
async fn nudge_of(user_id: &UserId, conn: &DbConn) -> ApiResult<Option<Nudge>> {
    let methods = TwoFactor::find_by_user(user_id, conn).await;
    let Some(nudge) = nudge_for(methods.iter().filter(|tf| tf.enabled).map(|tf| (tf.atype, tf.data.as_str()))) else {
        return Ok(None);
    };
    if !requirements(user_id, conn).await?.is_empty()
        || upstream_waits(user_id, conn).await?
        || TwoStepNudgeDismissal::hidden(user_id, conn).await
    {
        return Ok(None);
    }
    Ok(Some(nudge))
}

/// The answer: which nudge (`nudge`, `setUp` or `stronger`, or null), and
/// `show` as clients from before the second nudge read it: the first nudge
/// only, since their words would tell someone with email codes that their
/// password is all that protects them.
fn nudge_json(nudge: Option<Nudge>) -> Value {
    json!({
        "show": nudge == Some(Nudge::SetUp),
        "nudge": nudge.map(Nudge::word),
    })
}

/// Which nudge the web vault, the extension, and the apps show on the vault
/// page.
#[get("/keykeeper/two-step-nudge")]
async fn get_nudge(headers: Headers, conn: DbConn) -> JsonResult {
    Ok(Json(nudge_json(nudge_of(&headers.user.uuid, &conn).await?)))
}

/// "Not now", to either nudge: both hidden for 90 days, on every device.
#[post("/keykeeper/two-step-nudge/dismiss")]
async fn dismiss_nudge(headers: Headers, conn: DbConn) -> JsonResult {
    TwoStepNudgeDismissal::dismiss(&headers.user.uuid, &conn).await?;
    Ok(Json(nudge_json(None)))
}

#[cfg(test)]
pub(super) mod way_back_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn org(id: &str, owner: bool, through_msp: bool) -> Requirement {
        Requirement::Organization {
            org: OrganizationId::from(id.to_owned()),
            name: id.to_owned(),
            owner,
            confirmed: true,
            through_msp,
        }
    }

    #[test]
    fn single_sign_on_meets_only_its_own_organizations_rule_for_admins() {
        let a = OrganizationId::from("a".to_owned());
        let b = OrganizationId::from("b".to_owned());
        assert!(org("a", false, false).met_by_sso(std::slice::from_ref(&a)));
        assert!(!org("a", false, false).met_by_sso(std::slice::from_ref(&b)));
        assert!(!org("a", false, false).met_by_sso(&[]));
        // Owners can always sign in with their password.
        assert!(!org("a", true, false).met_by_sso(std::slice::from_ref(&a)));
        // No client's single sign-on signs in MSP staff.
        assert!(!org("a", false, true).met_by_sso(std::slice::from_ref(&a)));
        let staff = Requirement::MspStaff {
            msp: MspId::from("m".to_owned()),
            name: "m".to_owned(),
        };
        assert!(!staff.met_by_sso(&[a, b]));
    }

    #[test]
    fn any_two_step_method_ends_the_nudge() {
        for t in [
            TwoFactorType::Authenticator,
            TwoFactorType::Email,
            TwoFactorType::Duo,
            TwoFactorType::YubiKey,
            TwoFactorType::OrganizationDuo,
        ] {
            let n = t as i32;
            assert!(a_method(n, ""), "{n}");
        }
        assert!(a_method(TwoFactorType::Webauthn as i32, r#"[{"id":1,"name":"Key"}]"#));
        // Upstream leaves a security key method on with no key left.
        assert!(!a_method(TwoFactorType::Webauthn as i32, "[]"));
        for t in [
            TwoFactorType::RecoveryCode,
            TwoFactorType::Remember,
            TwoFactorType::EmailVerificationChallenge,
            TwoFactorType::WebauthnRegisterChallenge,
            TwoFactorType::ProtectedActions,
        ] {
            let n = t as i32;
            assert!(!a_method(n, ""), "{n}");
        }
    }

    #[test]
    fn email_codes_alone_call_for_a_stronger_method_and_anything_else_ends_both_nudges() {
        let email = (TwoFactorType::Email as i32, "");
        let app = (TwoFactorType::Authenticator as i32, "");
        let key = (TwoFactorType::Webauthn as i32, r#"[{"id":1,"name":"Key"}]"#);
        let no_key = (TwoFactorType::Webauthn as i32, "[]");
        let duo = (TwoFactorType::Duo as i32, "");
        let yubikey = (TwoFactorType::YubiKey as i32, "");
        let remembered = (TwoFactorType::Remember as i32, "");
        assert_eq!(nudge_for([]), Some(Nudge::SetUp));
        // A remembered device or a security key method without a key isn't
        // a second step.
        assert_eq!(nudge_for([remembered, no_key]), Some(Nudge::SetUp));
        assert_eq!(nudge_for([email]), Some(Nudge::Stronger));
        assert_eq!(nudge_for([email, no_key, remembered]), Some(Nudge::Stronger));
        for stronger in [app, key, duo, yubikey] {
            assert_eq!(nudge_for([email, stronger]), None, "{stronger:?}");
            assert_eq!(nudge_for([stronger, email]), None, "{stronger:?}");
            assert_eq!(nudge_for([stronger]), None, "{stronger:?}");
        }
    }

    #[test]
    fn show_stays_the_first_nudge_for_clients_from_before_the_second() {
        assert_eq!(nudge_json(Some(Nudge::SetUp)), json!({ "show": true, "nudge": "setUp" }));
        // Clients that read only `show` know only the first nudge's words, so
        // someone with email codes isn't told their password is all they have.
        assert_eq!(nudge_json(Some(Nudge::Stronger)), json!({ "show": false, "nudge": "stronger" }));
        assert_eq!(nudge_json(None), json!({ "show": false, "nudge": null }));
    }

    #[test]
    fn a_change_of_level_logs_the_admin_level_around_everyone() {
        use EventType::{
            KeykeeperAdminTwoStepOff as AdminsOff, KeykeeperAdminTwoStepOn as AdminsOn,
            KeykeeperEveryoneTwoStepOff as EveryoneOff, KeykeeperEveryoneTwoStepOn as EveryoneOn,
        };
        use TwoStepScope::{Admins, Everyone, Off};
        let codes = |before, after| scope_events(before, after).into_iter().map(|e| e as i32).collect::<Vec<_>>();
        assert_eq!(codes(Off, Admins), vec![AdminsOn as i32]);
        assert_eq!(codes(Admins, Off), vec![AdminsOff as i32]);
        assert_eq!(codes(Admins, Everyone), vec![EveryoneOn as i32]);
        assert_eq!(codes(Everyone, Admins), vec![EveryoneOff as i32]);
        assert_eq!(codes(Off, Everyone), vec![AdminsOn as i32, EveryoneOn as i32]);
        assert_eq!(codes(Everyone, Off), vec![EveryoneOff as i32, AdminsOff as i32]);
        assert_eq!(codes(Everyone, Everyone), Vec::<i32>::new());
    }

    #[test]
    fn a_security_key_method_counts_only_with_a_key() {
        assert!(has_keys(r#"[{"id":1,"name":"Key"}]"#));
        assert!(!has_keys("[]"));
        assert!(!has_keys(""));
        assert!(!has_keys("not json"));
    }

    #[test]
    fn duo_counts_only_with_this_servers_keys() {
        // Set up without keys of its own: upstream stores nothing, and uses
        // the server's.
        assert!(duo_uses_server_keys(""));
        // Someone's own Duo application, whose policy they set.
        assert!(!duo_uses_server_keys(r#"{"host":"api-1.duosecurity.com","ik":"DIXXX","sk":"secret"}"#));
    }

    #[test]
    fn admin_paths_are_the_msp_console_and_organizations_settings() {
        assert!(admin_path("/api/keykeeper/msp"));
        assert!(admin_path("/api/keykeeper/msp/5d7f/two-step"));
        assert!(admin_path("/api/keykeeper/organizations/5d7f/admin-two-step"));
        assert!(admin_path("/vault/api/keykeeper/organizations/5d7f/sso"));
        // Route paths, as admin_route reads them.
        assert!(admin_path("/api/keykeeper/msp/<msp_id>/two-step"));
        assert!(admin_path("/api/keykeeper/organizations/<org_id>/admin-two-step"));
        assert!(!admin_path("/api/keykeeper/ciphers/5d7f/history"));
        assert!(!admin_path("/api/keykeeper/settings"));
        assert!(!admin_path("/api/sync"));
        assert!(!admin_path("/api/organizations/5d7f/users"));
    }

    #[test]
    fn the_sentence_names_who_requires_it() {
        assert_eq!(required_sentence(&["Acme Dental".to_owned()]), "Acme Dental requires two-step login.");
        assert_eq!(
            required_sentence(&["Acme Dental".to_owned(), "Contoso IT".to_owned()]),
            "Acme Dental and Contoso IT require two-step login."
        );
        assert_eq!(
            required_sentence(&["A".to_owned(), "B".to_owned(), "C".to_owned()]),
            "A, B, and C require two-step login."
        );
    }

    #[test]
    fn the_person_approving_is_told_who_requires_it_and_what_to_do() {
        let domain = CONFIG.domain();
        assert_eq!(
            approval_refused(&["Acme Dental".to_owned()]),
            format!(
                "Acme Dental requires two-step login. Until you set it up, an approval can't sign that device in. Set up an authenticator app, a security key or passkey, or Duo in the web vault at {domain} (Settings, Security, Two-step login), then approve again."
            )
        );
        assert!(
            approval_refused(&["Acme Dental".to_owned(), "Contoso IT".to_owned()])
                .starts_with("Acme Dental and Contoso IT require two-step login. Until you set it up,")
        );
    }

    #[test]
    fn each_requirer_is_named_once() {
        let unmet = vec![
            org("Acme", true, false),
            Requirement::MspStaff {
                msp: MspId::from("m".to_owned()),
                name: "Contoso IT".to_owned(),
            },
            org("Acme", false, false),
        ];
        assert_eq!(requirer_names(&unmet), vec!["Acme".to_owned(), "Contoso IT".to_owned()]);
    }

    // With a database: who each level covers, and the nudge.

    async fn person(name: &str, conn: &DbConn) -> User {
        let mut user = User::new(&format!("{name}@example.test"), None);
        user.create(conn).await.unwrap();
        user
    }

    async fn organization(name: &str, conn: &DbConn) -> Organization {
        let org = Organization::new(name.to_owned(), "billing@example.test", None, None);
        org.save(conn).await.unwrap();
        org
    }

    async fn join(user: &User, org: &Organization, atype: MembershipType, status: MembershipStatus, conn: &DbConn) {
        let mut member = Membership::new(user.uuid.clone(), org.uuid.clone(), None);
        member.atype = atype as i32;
        member.status = status as i32;
        member.save(conn).await.unwrap();
    }

    async fn covered(user: &User, conn: &DbConn) -> bool {
        !requirements(&user.uuid, conn).await.unwrap().is_empty()
    }

    #[rocket::async_test]
    async fn everyone_covers_every_role_that_has_joined_and_admins_only_the_admin_roles() {
        let conn = crate::db::DbPool::for_test().await;
        let org = organization("Acme Dental", &conn).await;
        let owner = person("owner", &conn).await;
        join(&owner, &org, MembershipType::Owner, MembershipStatus::Confirmed, &conn).await;
        let member = person("member", &conn).await;
        join(&member, &org, MembershipType::User, MembershipStatus::Confirmed, &conn).await;
        let manager = person("manager", &conn).await;
        join(&manager, &org, MembershipType::Manager, MembershipStatus::Accepted, &conn).await;
        let invited = person("invited", &conn).await;
        join(&invited, &org, MembershipType::User, MembershipStatus::Invited, &conn).await;
        let revoked = person("revoked", &conn).await;
        join(&revoked, &org, MembershipType::User, MembershipStatus::Revoked, &conn).await;
        // Joined by the server on a server without email, never accepted.
        let unaccepted = person("unaccepted", &conn).await;
        join(&unaccepted, &org, MembershipType::User, MembershipStatus::Accepted, &conn).await;
        let id = Membership::find_by_user_and_org(&unaccepted.uuid, &org.uuid, &conn).await.unwrap().uuid;
        UnacceptedMembership::mark(vec![id], &conn).await.unwrap();

        for (scope, owner_covered, members_covered) in [
            (TwoStepScope::Off, false, false),
            (TwoStepScope::Admins, true, false),
            (TwoStepScope::Everyone, true, true),
        ] {
            OrgAdminTwoStep::set(&org.uuid, scope, &conn).await.unwrap();
            assert_eq!(covered(&owner, &conn).await, owner_covered, "{scope:?}");
            assert_eq!(covered(&member, &conn).await, members_covered, "{scope:?}");
            assert_eq!(covered(&manager, &conn).await, members_covered, "{scope:?}");
            for nobody in [&invited, &revoked, &unaccepted] {
                assert!(!covered(nobody, &conn).await, "{scope:?} {}", nobody.email);
            }
        }
        // Who isn't set up: the admins, and the other members apart.
        let admins: Vec<String> =
            not_set_up(&org.uuid, false, &conn).await.iter().map(|p| p["email"].as_str().unwrap().to_owned()).collect();
        assert_eq!(admins, vec![owner.email.clone()]);
        let mut members: Vec<String> = members_not_set_up(&org.uuid, &conn)
            .await
            .iter()
            .map(|p| p["email"].as_str().unwrap().to_owned())
            .collect();
        members.sort();
        assert_eq!(members, vec![manager.email.clone(), member.email.clone()]);
        assert!(members_not_set_up(&org.uuid, &conn).await.iter().all(|p| p["role"] == "member"));
    }

    #[rocket::async_test]
    async fn a_member_who_never_accepted_waits_to_accept_only_where_everyone_is_covered() {
        let conn = crate::db::DbPool::for_test().await;
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let org = organization("Contoso", &conn).await;
        let olivia = person("olivia", &conn).await;
        join(&olivia, &org, MembershipType::Owner, MembershipStatus::Confirmed, &conn).await;
        let ben = person("ben", &conn).await;
        join(&ben, &org, MembershipType::User, MembershipStatus::Confirmed, &conn).await;
        let ana = person("ana", &conn).await;
        join(&ana, &org, MembershipType::User, MembershipStatus::Accepted, &conn).await;
        let confirmed = Membership::find_by_user_and_org(&ben.uuid, &org.uuid, &conn).await.unwrap();
        let waiting = Membership::find_by_user_and_org(&ana.uuid, &org.uuid, &conn).await.unwrap();
        UnacceptedMembership::mark(vec![confirmed.uuid.clone(), waiting.uuid.clone()], &conn).await.unwrap();

        // For admins only, a member is let in, and stays.
        set_org_scope(&org.uuid, TwoStepScope::Admins, &olivia.uuid, 0, &ip, &conn).await.unwrap();
        assert!(!must_accept_first(&waiting, &conn).await.unwrap());
        assert!(require_accepted_to_promote(&waiting, true, &conn).await.is_err());
        let still = Membership::find_by_uuid(&confirmed.uuid, &conn).await.unwrap();
        assert_eq!(still.status, MembershipStatus::Confirmed as i32);

        // For everyone, the one waiting accepts first, and the confirmed one
        // is revoked until they accept; a promotion brings nothing new.
        assert!(set_org_scope(&org.uuid, TwoStepScope::Everyone, &olivia.uuid, 0, &ip, &conn).await.unwrap());
        assert!(must_accept_first(&waiting, &conn).await.unwrap());
        assert!(require_accepted_to_promote(&waiting, true, &conn).await.is_ok());
        let held = Membership::find_by_uuid(&confirmed.uuid, &conn).await.unwrap();
        assert!(held.status < MembershipStatus::Invited as i32);
        assert!(RevokedUntilAccepted::is(&held.uuid, &conn).await);
        assert_eq!(role_word(&held, &conn).await, "member");
        // Back to admins only, nobody is restored on its own.
        set_org_scope(&org.uuid, TwoStepScope::Admins, &olivia.uuid, 0, &ip, &conn).await.unwrap();
        assert!(RevokedUntilAccepted::is(&held.uuid, &conn).await);
    }

    async fn email_codes(user: &User, conn: &DbConn) {
        TwoFactor::new(user.uuid.clone(), TwoFactorType::Email, String::new()).save(conn).await.unwrap();
    }

    async fn authenticator(user: &User, conn: &DbConn) {
        TwoFactor::new(user.uuid.clone(), TwoFactorType::Authenticator, String::new()).save(conn).await.unwrap();
    }

    #[rocket::async_test]
    async fn the_nudge_is_for_someone_with_no_two_step_login_whom_no_rule_covers() {
        let conn = crate::db::DbPool::for_test().await;
        let ana = person("ana", &conn).await;
        assert_eq!(nudge_of(&ana.uuid, &conn).await.unwrap(), Some(Nudge::SetUp));
        // Not now hides it.
        TwoStepNudgeDismissal::dismiss(&ana.uuid, &conn).await.unwrap();
        assert!(TwoStepNudgeDismissal::hidden(&ana.uuid, &conn).await);
        assert_eq!(nudge_of(&ana.uuid, &conn).await.unwrap(), None);

        // Someone with an authenticator app isn't nudged.
        let ben = person("ben", &conn).await;
        authenticator(&ben, &conn).await;
        assert_eq!(nudge_of(&ben.uuid, &conn).await.unwrap(), None);

        // Someone a rule covers gets a setup session instead.
        let cy = person("cy", &conn).await;
        let org = organization("Acme Dental", &conn).await;
        join(&cy, &org, MembershipType::User, MembershipStatus::Confirmed, &conn).await;
        assert_eq!(nudge_of(&cy.uuid, &conn).await.unwrap(), Some(Nudge::SetUp));
        OrgAdminTwoStep::set(&org.uuid, TwoStepScope::Everyone, &conn).await.unwrap();
        assert_eq!(nudge_of(&cy.uuid, &conn).await.unwrap(), None);
    }

    #[rocket::async_test]
    async fn email_codes_alone_get_the_nudge_to_a_stronger_method_until_one_is_set_up() {
        let conn = crate::db::DbPool::for_test().await;
        let dee = person("dee", &conn).await;
        email_codes(&dee, &conn).await;
        assert_eq!(nudge_of(&dee.uuid, &conn).await.unwrap(), Some(Nudge::Stronger));
        // An authenticator app beside the email codes ends it.
        authenticator(&dee, &conn).await;
        assert_eq!(nudge_of(&dee.uuid, &conn).await.unwrap(), None);

        // So does a security key, but not a security key method left with
        // no key.
        let eli = person("eli", &conn).await;
        email_codes(&eli, &conn).await;
        TwoFactor::new(eli.uuid.clone(), TwoFactorType::Webauthn, "[]".to_owned()).save(&conn).await.unwrap();
        assert_eq!(nudge_of(&eli.uuid, &conn).await.unwrap(), Some(Nudge::Stronger));
        TwoFactor::new(eli.uuid.clone(), TwoFactorType::Webauthn, r#"[{"id":1,"name":"Key"}]"#.to_owned())
            .save(&conn)
            .await
            .unwrap();
        assert_eq!(nudge_of(&eli.uuid, &conn).await.unwrap(), None);

        // One dismissal for both: Not now to the first, then email codes,
        // and the second stays hidden for the rest of the 90 days.
        let fay = person("fay", &conn).await;
        assert_eq!(nudge_of(&fay.uuid, &conn).await.unwrap(), Some(Nudge::SetUp));
        TwoStepNudgeDismissal::dismiss(&fay.uuid, &conn).await.unwrap();
        email_codes(&fay, &conn).await;
        assert_eq!(nudge_of(&fay.uuid, &conn).await.unwrap(), None);
        // And Not now to the second hides it.
        let gus = person("gus", &conn).await;
        email_codes(&gus, &conn).await;
        TwoStepNudgeDismissal::dismiss(&gus.uuid, &conn).await.unwrap();
        assert_eq!(nudge_of(&gus.uuid, &conn).await.unwrap(), None);
    }

    #[rocket::async_test]
    async fn nobody_a_rule_covers_gets_the_nudge_to_a_stronger_method() {
        let conn = crate::db::DbPool::for_test().await;
        let org = organization("Acme Dental", &conn).await;
        let owner = person("owner", &conn).await;
        join(&owner, &org, MembershipType::Owner, MembershipStatus::Confirmed, &conn).await;
        let member = person("member", &conn).await;
        join(&member, &org, MembershipType::User, MembershipStatus::Confirmed, &conn).await;
        for user in [&owner, &member] {
            email_codes(user, &conn).await;
            assert_eq!(nudge_of(&user.uuid, &conn).await.unwrap(), Some(Nudge::Stronger), "{}", user.email);
        }
        // Two-step login for admins covers the owner, not the member.
        OrgAdminTwoStep::set(&org.uuid, TwoStepScope::Admins, &conn).await.unwrap();
        assert_eq!(nudge_of(&owner.uuid, &conn).await.unwrap(), None);
        assert_eq!(nudge_of(&member.uuid, &conn).await.unwrap(), Some(Nudge::Stronger));
        // For everyone, the member too.
        OrgAdminTwoStep::set(&org.uuid, TwoStepScope::Everyone, &conn).await.unwrap();
        assert_eq!(nudge_of(&member.uuid, &conn).await.unwrap(), None);

        // An MSP requires it of its staff, unless it turns that off.
        let tech = person("tech", &conn).await;
        email_codes(&tech, &conn).await;
        let msp = Msp::new("Northwind IT".to_owned());
        msp.insert(&conn).await.unwrap();
        MspStaff::new(msp.uuid.clone(), tech.uuid.clone(), MspRole::Technician).insert(&conn).await.unwrap();
        assert_eq!(nudge_of(&tech.uuid, &conn).await.unwrap(), None);
        MspStaffTwoStep::set(&msp.uuid, false, &conn).await.unwrap();
        assert_eq!(nudge_of(&tech.uuid, &conn).await.unwrap(), Some(Nudge::Stronger));
    }
}
