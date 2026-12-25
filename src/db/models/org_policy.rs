use chrono::{NaiveDateTime, Utc};
use derive_more::{AsRef, From};
use diesel::prelude::*;
use serde::Deserialize;
use serde_json::Value;

use crate::{
    CONFIG,
    api::{ApiResult, EmptyResult, core::two_factor},
    db::{
        DbConn,
        schema::{org_policies, users_organizations},
    },
    error::MapResult,
    util::format_date,
};

use super::{
    Membership, MembershipId, MembershipStatus, OrganizationId, TwoFactor, UserId, exempt_from_member_policies,
    exempt_from_two_step_policy,
};

#[derive(Identifiable, Queryable, Insertable, AsChangeset)]
#[diesel(table_name = org_policies)]
#[diesel(primary_key(uuid))]
pub struct OrgPolicy {
    pub uuid: OrgPolicyId,
    pub org_uuid: OrganizationId,
    pub atype: i32,
    pub enabled: bool,
    pub data: String,
    pub revision_date: NaiveDateTime,
}

// https://github.com/bitwarden/server/blob/9ebe16587175b1c0e9208f84397bb75d0d595510/src/Core/AdminConsole/Enums/PolicyType.cs
#[derive(Copy, Clone, Eq, PartialEq, num_derive::FromPrimitive)]
pub enum OrgPolicyType {
    TwoFactorAuthentication = 0,
    MasterPassword = 1,
    PasswordGenerator = 2,
    SingleOrg = 3,
    // Keykeeper: members sign in with the organization's single sign-on
    // (api/core/keykeeper_sso, required_identifier).
    RequireSso = 4,
    PersonalOwnership = 5,
    DisableSend = 6,
    SendOptions = 7,
    ResetPassword = 8,
    // Keykeeper: built here, as "Vault lock" (api/core/keykeeper_vault_lock.rs).
    MaximumVaultTimeout = 9,
    // DisablePersonalVaultExport = 10, // Not supported (Not AGPLv3 Licensed)
    // ActivateAutofill = 11,
    // AutomaticAppLogIn = 12,
    // FreeFamiliesSponsorshipPolicy = 13,
    RemoveUnlockWithPin = 14,
    RestrictedItemTypes = 15,
    UriMatchDefaults = 16,
    AutotypeDefaultSetting = 17,
    // AutoConfirm = 18, // Not supported (not implemented yet)
    // BlockClaimedDomainAccountCreation = 19, // Not supported (Not AGPLv3 Licensed)
    OrganizationUserNotification = 20,
    // SendControls = 21, // Not supported yet
    FillAssist = 22,
    // Keykeeper: whether members may be set to Strict, no way back into their
    // account (DESIGN.md, "Strict: no way back"). Its number is ours, after
    // the kinds keykeeper_msp_policies keeps elsewhere (1000 to 1004).
    Strict = 1005,
}

/// Keykeeper: what an organization's Strict policy says of its members'
/// accounts, `{"strict": "on"}` or `{"strict": "off"}` while it's enabled.
/// Without it, members choose.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StrictRule {
    On,
    Off,
}

#[derive(Deserialize)]
pub struct StrictPolicyData {
    pub strict: StrictRule,
}

// https://github.com/bitwarden/server/blob/9ebe16587175b1c0e9208f84397bb75d0d595510/src/Core/AdminConsole/Models/Data/Organizations/Policies/SendOptionsPolicyData.cs#L5
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendOptionsPolicyData {
    #[serde(rename = "disableHideEmail", alias = "DisableHideEmail")]
    pub disable_hide_email: bool,
}

// https://github.com/bitwarden/server/blob/9ebe16587175b1c0e9208f84397bb75d0d595510/src/Core/AdminConsole/Models/Data/Organizations/Policies/ResetPasswordDataModel.cs
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResetPasswordDataModel {
    #[serde(rename = "autoEnrollEnabled", alias = "AutoEnrollEnabled")]
    pub auto_enroll_enabled: bool,
}

// https://github.com/bitwarden/server/blob/13bc813de8e715a71d3410f1e584e87ccdf76025/src/Core/AdminConsole/Models/Data/Organizations/Policies/FillAssistPolicyData.cs
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FillAssistPolicyData {
    #[serde(alias = "RulesUrl")]
    pub rules_url: Option<String>,
}

/// Local methods
impl OrgPolicy {
    pub fn new(org_uuid: OrganizationId, atype: OrgPolicyType, enabled: bool, data: String) -> Self {
        Self {
            uuid: OrgPolicyId(crate::util::get_uuid()),
            org_uuid,
            atype: atype as i32,
            enabled,
            data,
            revision_date: Utc::now().naive_utc(),
        }
    }

    pub fn has_type(&self, policy_type: OrgPolicyType) -> bool {
        self.atype == policy_type as i32
    }

    pub fn to_json(&self) -> Value {
        let data_json: Value = serde_json::from_str(&self.data).unwrap_or(Value::Null);
        let mut policy = json!({
            "id": self.uuid,
            "organizationId": self.org_uuid,
            "type": self.atype,
            "data": data_json,
            "enabled": self.enabled,
            "revisionDate": format_date(&self.revision_date),
            "object": "policy",
        });

        // Upstream adds this key/value
        // Allow enabling Single Org policy when the organization has claimed domains.
        // See: (https://github.com/bitwarden/server/pull/5565)
        // We return the same to prevent possible issues
        if self.atype == 8i32 {
            policy["canToggleState"] = json!(true);
        }

        policy
    }
}

/// Database methods
impl OrgPolicy {
    pub async fn save(&mut self, conn: &DbConn) -> EmptyResult {
        self.revision_date = Utc::now().naive_utc();

        db_run! { conn:
            sqlite, mysql {
                match diesel::replace_into(org_policies::table)
                    .values(&*self)
                    .execute(conn)
                {
                    Ok(_) => Ok(()),
                    // Record already exists and causes a Foreign Key Violation because replace_into() wants to delete the record first.
                    Err(diesel::result::Error::DatabaseError(diesel::result::DatabaseErrorKind::ForeignKeyViolation, _)) => {
                        diesel::update(org_policies::table)
                            .filter(org_policies::uuid.eq(&self.uuid))
                            .set(&*self)
                            .execute(conn)
                            .map_res("Error saving org_policy")
                    }
                    Err(e) => Err(e.into()),
                }.map_res("Error saving org_policy")
            }
            postgresql {
                // We need to make sure we're not going to violate the unique constraint on org_uuid and atype.
                // This happens automatically on other DBMS backends due to replace_into(). PostgreSQL does
                // not support multiple constraints on ON CONFLICT clauses.
                let _: () = diesel::delete(
                    org_policies::table
                        .filter(org_policies::org_uuid.eq(&self.org_uuid))
                        .filter(org_policies::atype.eq(&self.atype)),
                )
                .execute(conn)
                .map_res("Error deleting org_policy for insert")?;

                diesel::insert_into(org_policies::table)
                    .values(&*self)
                    .on_conflict(org_policies::uuid)
                    .do_update()
                    .set(&*self)
                    .execute(conn)
                    .map_res("Error saving org_policy")
            }
        }
    }

    pub async fn delete(self, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::delete(org_policies::table.filter(org_policies::uuid.eq(self.uuid)))
                .execute(conn)
                .map_res("Error deleting org_policy")
        })
        .await
    }

    /// Keykeeper: of `policies`, those that hold. A policy holds only while
    /// its organization's plan gives the company features, which a family's
    /// doesn't (DESIGN.md, "Plans and billing"): one saved while the
    /// organization had them, as in a Business trial, stays stored, for its
    /// owners to read and turn off, but nothing applies it, on the server or
    /// in the apps, while the organization is on Families. Where plans aren't
    /// enforced, every policy holds. A plan that can't be read leaves the
    /// policy holding.
    async fn in_force(policies: Vec<Self>, conn: &DbConn) -> Vec<Self> {
        Self::in_force_on(CONFIG.plans_enforced(), policies, Utc::now().naive_utc(), conn).await
    }

    async fn in_force_on(enforced: bool, policies: Vec<Self>, at: NaiveDateTime, conn: &DbConn) -> Vec<Self> {
        if !enforced || policies.is_empty() {
            return policies;
        }
        let mut answers: std::collections::HashMap<OrganizationId, bool> = std::collections::HashMap::new();
        let mut holding = Vec::with_capacity(policies.len());
        for policy in policies {
            let holds = if let Some(holds) = answers.get(&policy.org_uuid) {
                *holds
            } else {
                let whose = super::PlanOwner::Organization(policy.org_uuid.clone());
                let holds = super::plan_at(&whose, None, at, conn).await.map_or(true, |plan| plan.company_features());
                answers.insert(policy.org_uuid.clone(), holds);
                holds
            };
            if holds {
                holding.push(policy);
            }
        }
        holding
    }

    /// Keykeeper: `in_force`, but a plan that can't be read is an error, for
    /// what applying a policy that doesn't hold would take for good.
    async fn try_in_force_on(
        enforced: bool,
        policies: Vec<Self>,
        at: NaiveDateTime,
        conn: &DbConn,
    ) -> ApiResult<Vec<Self>> {
        if !enforced {
            return Ok(policies);
        }
        let mut holding = Vec::with_capacity(policies.len());
        for policy in policies {
            let whose = super::PlanOwner::Organization(policy.org_uuid.clone());
            if super::plan_at(&whose, None, at, conn).await?.company_features() {
                holding.push(policy);
            }
        }
        Ok(holding)
    }

    /// Keykeeper: an organization's policies that hold (`in_force`), for the
    /// apps of someone joining it to apply.
    pub async fn find_in_force_by_org(org_uuid: &OrganizationId, conn: &DbConn) -> ApiResult<Vec<Self>> {
        Ok(Self::in_force(Self::find_by_org(org_uuid, conn).await?, conn).await)
    }

    /// Keykeeper: an organization's policy of this type, if it holds
    /// (`in_force`), for what applies it. Reading and changing policies use
    /// `find_by_org_and_type`.
    pub async fn find_in_force(org_uuid: &OrganizationId, policy_type: OrgPolicyType, conn: &DbConn) -> Option<Self> {
        let policy = Self::find_by_org_and_type(org_uuid, policy_type, conn).await?;
        Self::in_force(vec![policy], conn).await.pop()
    }

    /// Keykeeper: the same, but a database error is an error, neither "no
    /// policy" nor one that holds: for what a session goes on by, which either
    /// answer could end.
    pub async fn try_find_in_force(
        org_uuid: &OrganizationId,
        policy_type: OrgPolicyType,
        conn: &DbConn,
    ) -> ApiResult<Option<Self>> {
        Self::try_find_in_force_on(CONFIG.plans_enforced(), org_uuid, policy_type, Utc::now().naive_utc(), conn).await
    }

    async fn try_find_in_force_on(
        enforced: bool,
        org_uuid: &OrganizationId,
        policy_type: OrgPolicyType,
        at: NaiveDateTime,
        conn: &DbConn,
    ) -> ApiResult<Option<Self>> {
        let policy = conn
            .run(move |conn| {
                org_policies::table
                    .filter(org_policies::org_uuid.eq(org_uuid))
                    .filter(org_policies::atype.eq(policy_type as i32))
                    .first::<Self>(conn)
                    .optional()
                    .map_res("Error loading org_policy")
            })
            .await?;
        if policy.is_none() || !enforced {
            return Ok(policy);
        }
        let whose = super::PlanOwner::Organization(org_uuid.clone());
        let plan = super::plan_at(&whose, None, at, conn).await?;
        Ok(policy.filter(|_| plan.company_features()))
    }

    pub async fn find_by_org(org_uuid: &OrganizationId, conn: &DbConn) -> ApiResult<Vec<Self>> {
        conn.run(move |conn| {
            org_policies::table
                .filter(org_policies::org_uuid.eq(org_uuid))
                .load::<Self>(conn)
                .map_res("Error loading org_policy")
        })
        .await
    }

    pub async fn find_confirmed_by_user(user_uuid: &UserId, conn: &DbConn) -> ApiResult<Vec<Self>> {
        // Keykeeper: only those that hold (`in_force`).
        Ok(Self::in_force(Self::confirmed_by_user(user_uuid, conn).await?, conn).await)
    }

    async fn confirmed_by_user(user_uuid: &UserId, conn: &DbConn) -> ApiResult<Vec<Self>> {
        conn.run(move |conn| {
            org_policies::table
                .inner_join(
                    users_organizations::table.on(users_organizations::org_uuid
                        .eq(org_policies::org_uuid)
                        .and(users_organizations::user_uuid.eq(user_uuid))),
                )
                .filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
                .select(org_policies::all_columns)
                .load::<Self>(conn)
                .map_res("Error loading org_policy")
        })
        .await
    }

    pub async fn find_accepted_and_confirmed_by_user(user_uuid: &UserId, conn: &DbConn) -> ApiResult<Vec<Self>> {
        // Keykeeper: only those that hold (`in_force`).
        Ok(Self::in_force(Self::accepted_and_confirmed_by_user(user_uuid, conn).await?, conn).await)
    }

    async fn accepted_and_confirmed_by_user(user_uuid: &UserId, conn: &DbConn) -> ApiResult<Vec<Self>> {
        conn.run(move |conn| {
            org_policies::table
                .inner_join(
                    users_organizations::table.on(users_organizations::org_uuid
                        .eq(org_policies::org_uuid)
                        .and(users_organizations::user_uuid.eq(user_uuid))),
                )
                .filter(
                    users_organizations::status
                        .eq(MembershipStatus::Accepted as i32)
                        .or(users_organizations::status.eq(MembershipStatus::Confirmed as i32)),
                )
                .select(org_policies::all_columns)
                .load::<Self>(conn)
                .map_res("Error loading org_policy")
        })
        .await
    }

    pub async fn find_by_org_and_type(
        org_uuid: &OrganizationId,
        policy_type: OrgPolicyType,
        conn: &DbConn,
    ) -> Option<Self> {
        conn.run(move |conn| {
            org_policies::table
                .filter(org_policies::org_uuid.eq(org_uuid))
                .filter(org_policies::atype.eq(policy_type as i32))
                .first::<Self>(conn)
                .ok()
        })
        .await
    }

    /// Keykeeper: every organization's policy of this type that's on, for the
    /// job that applies Strict's to members who joined since.
    pub async fn find_active_by_type(policy_type: OrgPolicyType, conn: &DbConn) -> ApiResult<Vec<Self>> {
        conn.run(move |conn| {
            org_policies::table
                .filter(org_policies::atype.eq(policy_type as i32))
                .filter(org_policies::enabled.eq(true))
                .load::<Self>(conn)
                .map_res("Error loading org_policy")
        })
        .await
    }

    pub async fn delete_all_by_organization(org_uuid: &OrganizationId, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::delete(org_policies::table.filter(org_policies::org_uuid.eq(org_uuid)))
                .execute(conn)
                .map_res("Error deleting org_policy")
        })
        .await
    }

    pub async fn find_accepted_and_confirmed_by_user_and_active_policy(
        user_uuid: &UserId,
        policy_type: OrgPolicyType,
        conn: &DbConn,
    ) -> ApiResult<Vec<Self>> {
        // Keykeeper: only those that hold (`in_force`).
        Ok(Self::in_force(Self::accepted_and_confirmed_by_user_and_active(user_uuid, policy_type, conn).await?, conn)
            .await)
    }

    async fn accepted_and_confirmed_by_user_and_active(
        user_uuid: &UserId,
        policy_type: OrgPolicyType,
        conn: &DbConn,
    ) -> ApiResult<Vec<Self>> {
        conn.run(move |conn| {
            org_policies::table
                .inner_join(
                    users_organizations::table.on(users_organizations::org_uuid
                        .eq(org_policies::org_uuid)
                        .and(users_organizations::user_uuid.eq(user_uuid))),
                )
                .filter(users_organizations::status.eq(MembershipStatus::Accepted as i32))
                .or_filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
                .filter(org_policies::atype.eq(policy_type as i32))
                .filter(org_policies::enabled.eq(true))
                .select(org_policies::all_columns)
                .load::<Self>(conn)
                .map_res("Error loading org_policy")
        })
        .await
    }

    pub async fn find_confirmed_by_user_and_active_policy(
        user_uuid: &UserId,
        policy_type: OrgPolicyType,
        conn: &DbConn,
    ) -> ApiResult<Vec<Self>> {
        // Keykeeper: only those that hold (`in_force`), and a plan that can't
        // be read is an error: a family's Strict policy, which doesn't hold,
        // would take its members' recovery codes.
        let policies = Self::confirmed_by_user_and_active(user_uuid, policy_type, conn).await?;
        Self::try_in_force_on(CONFIG.plans_enforced(), policies, Utc::now().naive_utc(), conn).await
    }

    async fn confirmed_by_user_and_active(
        user_uuid: &UserId,
        policy_type: OrgPolicyType,
        conn: &DbConn,
    ) -> ApiResult<Vec<Self>> {
        conn.run(move |conn| {
            org_policies::table
                .inner_join(
                    users_organizations::table.on(users_organizations::org_uuid
                        .eq(org_policies::org_uuid)
                        .and(users_organizations::user_uuid.eq(user_uuid))),
                )
                .filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
                .filter(org_policies::atype.eq(policy_type as i32))
                .filter(org_policies::enabled.eq(true))
                .select(org_policies::all_columns)
                .load::<Self>(conn)
                .map_res("Error loading org_policy")
        })
        .await
    }

    /// Returns true if the user belongs to an org that has enabled the specified policy type,
    /// and the user is not an owner or admin of that org. This is only useful for checking
    /// applicability of policy types that have these particular semantics.
    pub async fn is_applicable_to_user(
        user_uuid: &UserId,
        policy_type: OrgPolicyType,
        exclude_org_uuid: Option<&OrganizationId>,
        conn: &DbConn,
    ) -> ApiResult<bool> {
        // Keykeeper: a policy that can't be read, or whether it covers this
        // member, is an error, so nothing it forbids goes through for want of
        // it, and nobody is told that it applies.
        let policies =
            OrgPolicy::find_accepted_and_confirmed_by_user_and_active_policy(user_uuid, policy_type, conn).await?;
        for policy in policies {
            // Check if we need to skip this organization.
            if exclude_org_uuid.is_some() && *exclude_org_uuid.unwrap() == policy.org_uuid {
                continue;
            }

            // Keykeeper: owners, admins, and MSP staff are exempt.
            if let Some(user) =
                Membership::try_find_confirmed_by_user_and_org(user_uuid, &policy.org_uuid, conn).await?
                && !exempt_from_member_policies(&user, conn).await?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Keykeeper: whether a member can't be confirmed until they turn on
    /// two-step login (the check below): their organization requires it, it
    /// applies to them, they have none, and the server won't turn on email
    /// codes for them. See DESIGN.md, "Joining".
    pub async fn waits_for_two_step(m: &Membership, conn: &DbConn) -> ApiResult<bool> {
        Ok(!CONFIG.email_2fa_auto_fallback()
            && !exempt_from_two_step_policy(m, conn).await?
            && Self::try_find_in_force(&m.org_uuid, OrgPolicyType::TwoFactorAuthentication, conn)
                .await?
                .is_some_and(|p| p.enabled)
            && TwoFactor::find_by_user(&m.user_uuid, conn).await.is_empty())
    }

    pub async fn check_user_allowed(m: &Membership, action: &str, conn: &DbConn) -> EmptyResult {
        // Keykeeper: owners and admins are exempt from two-step login, as
        // upstream, but an MSP's staff aren't (exempt_from_two_step_policy).
        // A rule that can't be read lets nobody past.
        if m.status > (MembershipStatus::Invited as i32)
            && !exempt_from_two_step_policy(m, conn).await?
            && let Some(p) = Self::try_find_in_force(&m.org_uuid, OrgPolicyType::TwoFactorAuthentication, conn).await?
            && p.enabled
            && TwoFactor::find_by_user(&m.user_uuid, conn).await.is_empty()
        {
            if CONFIG.email_2fa_auto_fallback() {
                two_factor::email::find_and_activate_email_2fa(&m.user_uuid, conn).await?;
            } else {
                err!(format!("Cannot {} because 2FA is required (membership {})", action, m.uuid));
            }
        }
        // Keykeeper: owners, admins, and MSP staff are exempt from the rest.
        if m.status > (MembershipStatus::Invited as i32) && !exempt_from_member_policies(m, conn).await? {
            // Check if the user is part of another Organization with SingleOrg activated
            if Self::is_applicable_to_user(&m.user_uuid, OrgPolicyType::SingleOrg, Some(&m.org_uuid), conn).await? {
                err!(format!(
                    "Cannot {} because another organization policy forbids it (membership {})",
                    action, m.uuid
                ));
            }

            if let Some(p) = Self::try_find_in_force(&m.org_uuid, OrgPolicyType::SingleOrg, conn).await?
                && p.enabled
                && Membership::count_accepted_and_confirmed_by_user(&m.user_uuid, &m.org_uuid, conn).await > 0
            {
                err!(format!(
                    "Cannot {} because the organization policy forbids being part of other organization (membership {})",
                    action, m.uuid
                ));
            }
        }

        Ok(())
    }

    pub async fn org_is_reset_password_auto_enroll(org_uuid: &OrganizationId, conn: &DbConn) -> bool {
        // Account recovery depends on outbound mail. When SMTP is disabled, treat the
        // auto-enroll policy as inactive so invites/registration are not forced to
        // supply a reset-password key (see check_reset_password_applicable).
        if !CONFIG.mail_enabled() {
            return false;
        }

        match OrgPolicy::find_in_force(org_uuid, OrgPolicyType::ResetPassword, conn).await {
            Some(policy) => match serde_json::from_str::<ResetPasswordDataModel>(&policy.data) {
                Ok(opts) => {
                    return policy.enabled && opts.auto_enroll_enabled;
                }
                _ => error!("Failed to deserialize ResetPasswordDataModel: {}", policy.data),
            },
            None => return false,
        }

        false
    }

    /// Returns true if the user belongs to an org that has enabled the `DisableHideEmail`
    /// option of the `Send Options` policy, and the user is not an owner or admin of that org.
    pub async fn is_hide_email_disabled(user_uuid: &UserId, conn: &DbConn) -> bool {
        // Keykeeper: one that can't be read applies.
        let policies = match OrgPolicy::find_confirmed_by_user_and_active_policy(
            user_uuid,
            OrgPolicyType::SendOptions,
            conn,
        )
        .await
        {
            Ok(policies) => policies,
            Err(e) => {
                error!("{e:#?}");
                return true;
            }
        };
        for policy in policies {
            // Keykeeper: owners, admins, and MSP staff are exempt.
            if let Some(user) = Membership::find_confirmed_by_user_and_org(user_uuid, &policy.org_uuid, conn).await
                && !exempt_from_member_policies(&user, conn).await.unwrap_or_else(|e| {
                    error!("{e:#?}");
                    false
                })
            {
                match serde_json::from_str::<SendOptionsPolicyData>(&policy.data) {
                    Ok(opts) => {
                        if opts.disable_hide_email {
                            return true;
                        }
                    }
                    _ => error!("Failed to deserialize SendOptionsPolicyData: {}", policy.data),
                }
            }
        }
        false
    }

    pub async fn is_enabled_for_member(member_uuid: &MembershipId, policy_type: OrgPolicyType, conn: &DbConn) -> bool {
        if let Some(member) = Membership::find_by_uuid(member_uuid, conn).await
            && let Some(policy) = OrgPolicy::find_in_force(&member.org_uuid, policy_type, conn).await
        {
            return policy.enabled;
        }
        false
    }
}

#[derive(Clone, Debug, AsRef, DieselNewType, From, FromForm, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OrgPolicyId(String);

#[cfg(all(test, sqlite))]
mod tests {
    use chrono::TimeDelta;

    use super::*;
    use crate::db::{
        DbPool,
        models::{Billed, Organization, Plan, PlanName, PlanOwner, PlanWrite, SetBy, Standing},
    };

    async fn on_plan(name: &str, plan: PlanName, conn: &DbConn) -> Organization {
        let org = Organization::new(name.to_owned(), "billing@example.test", None, None);
        org.save(conn).await.unwrap();
        let write = PlanWrite {
            plan,
            free_until: None,
            free_why: None,
            standing: Standing::Until,
            until: Some(Utc::now().naive_utc() + TimeDelta::days(30)),
            renews: false,
            billed: Billed::ByHand,
        };
        Plan::set(&PlanOwner::Organization(org.uuid.clone()), write, SetBy::Operator, conn).await.unwrap().unwrap();
        org
    }

    /// Where plans are enforced, a family's policies don't hold: one saved
    /// while it had the company features (a Business trial) stays stored for
    /// its owners, and nothing applies it. A business's hold, and so does
    /// every policy where plans aren't enforced.
    #[rocket::async_test]
    async fn a_familys_policies_dont_hold() {
        let conn = DbPool::for_test().await;
        let family = on_plan("Rivera family", PlanName::Families, &conn).await;
        let business = on_plan("Acme", PlanName::Business, &conn).await;
        let mut left_over =
            OrgPolicy::new(family.uuid.clone(), OrgPolicyType::PersonalOwnership, true, "null".to_owned());
        left_over.save(&conn).await.unwrap();
        let mut companys = OrgPolicy::new(business.uuid.clone(), OrgPolicyType::SingleOrg, true, "null".to_owned());
        companys.save(&conn).await.unwrap();
        let both = async || {
            let mut both = OrgPolicy::find_by_org(&family.uuid, &conn).await.unwrap();
            both.extend(OrgPolicy::find_by_org(&business.uuid, &conn).await.unwrap());
            both
        };
        let now = Utc::now().naive_utc();

        let holding = OrgPolicy::in_force_on(true, both().await, now, &conn).await;
        assert_eq!(holding.iter().map(|p| p.org_uuid.clone()).collect::<Vec<_>>(), vec![business.uuid.clone()]);
        assert_eq!(OrgPolicy::in_force_on(false, both().await, now, &conn).await.len(), 2);
        // Still stored, for its owners to read and turn off.
        assert_eq!(OrgPolicy::find_by_org(&family.uuid, &conn).await.unwrap().len(), 1);

        // The one a session goes on by says the same.
        let held = async |org: &Organization, policy, enforced| {
            OrgPolicy::try_find_in_force_on(enforced, &org.uuid, policy, now, &conn).await.map(|p| p.is_some())
        };
        assert!(!held(&family, OrgPolicyType::PersonalOwnership, true).await.unwrap());
        assert!(held(&family, OrgPolicyType::PersonalOwnership, false).await.unwrap());
        assert!(held(&business, OrgPolicyType::SingleOrg, true).await.unwrap());
        assert!(!held(&business, OrgPolicyType::PersonalOwnership, true).await.unwrap());
        // With the policies or the plans out of reach it says neither.
        for table in ["org_policies", "plans"] {
            let rename = async |from: &str, to: &str| {
                let sql = format!("ALTER TABLE {from} RENAME TO {to}");
                conn.run(move |conn| diesel::sql_query(sql).execute(conn)).await.unwrap();
            };
            rename(table, "away").await;
            let answers = [
                held(&family, OrgPolicyType::PersonalOwnership, true).await,
                held(&business, OrgPolicyType::SingleOrg, true).await,
            ];
            rename("away", table).await;
            for answer in answers {
                assert!(answer.is_err_and(|e| e.is_database()), "{table}");
            }
        }

        // And the one Strict goes by, which takes recovery codes for good.
        let holding = async |enforced| {
            let policies = both().await;
            let holding = OrgPolicy::try_in_force_on(enforced, policies, now, &conn).await;
            holding.map(|held| held.into_iter().map(|p| p.org_uuid).collect::<Vec<_>>())
        };
        assert_eq!(holding(true).await.unwrap(), vec![business.uuid.clone()]);
        assert_eq!(holding(false).await.unwrap().len(), 2);
        conn.run(|conn| diesel::sql_query("ALTER TABLE plans RENAME TO away").execute(conn)).await.unwrap();
        assert!(holding(true).await.is_err_and(|e| e.is_database()));
    }
}
