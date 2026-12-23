use std::collections::HashSet;

use chrono::Utc;
use rocket::{
    Request, Route,
    request::{FromRequest, Outcome},
    serde::json::Json,
};

use crate::{
    CONFIG,
    api::EmptyResult,
    auth,
    db::{
        DbConn,
        models::{
            Group, GroupUser, Invitation, MemberColumn, MemberRead, Membership, MembershipStatus, MembershipType,
            OrgPolicy, Organization, OrganizationApiKey, OrganizationId, User, invite_hours,
        },
    },
    mail,
};

// Keykeeper: removals and revokes from an import hold (DESIGN.md, "Offboarding").
use super::keykeeper_offboarding as offboarding;

pub fn routes() -> Vec<Route> {
    routes![ldap_import]
}

/// Keykeeper: the columns an import's save of a membership writes: its status
/// when it revokes or restores them, its external ID when that changed
/// (keykeeper_stale_memberships).
fn changed_columns(status: bool, external_id: bool) -> Vec<MemberColumn> {
    let mut columns = Vec::new();
    if status {
        columns.push(MemberColumn::Status);
    }
    if external_id {
        columns.push(MemberColumn::ExternalId);
    }
    columns
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OrgImportGroupData {
    name: String,
    external_id: String,
    member_external_ids: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OrgImportUserData {
    email: String,
    external_id: String,
    deleted: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OrgImportData {
    groups: Vec<OrgImportGroupData>,
    members: Vec<OrgImportUserData>,
    overwrite_existing: bool,
    // largeImport: bool, // For now this will not be used, upstream uses this to prevent syncs of more then 2000 users or groups without the flag set.
}

#[post("/public/organization/import", data = "<data>")]
async fn ldap_import(data: Json<OrgImportData>, token: PublicToken, conn: DbConn) -> EmptyResult {
    // Most of the logic for this function can be found here
    // https://github.com/bitwarden/server/blob/9ebe16587175b1c0e9208f84397bb75d0d595510/src/Core/AdminConsole/Services/Implementations/OrganizationService.cs#L1203

    let org_id = token.0;
    let data = data.into_inner();
    // Keykeeper: an organization whose plan has ended gets nobody new from its
    // directory: no one added, restored, or put in a new group. Everyone the
    // directory removes or turns off still goes, and the import then says
    // what it couldn't add (DESIGN.md, "What happens when payment stops").
    let ended = crate::api::core::keykeeper_plan_limits::organization_has_ended(&org_id, &conn).await?;
    // Keykeeper: nor does a family, whose plan has no directory import
    // (company features), for an API key made before it was one.
    let family = !ended && !crate::api::core::keykeeper_plan_limits::company_features_on(&org_id, &conn).await?;
    let ended = ended || family;
    let mut refused = false;
    // Keykeeper: the plan's own refusal of someone added or restored, counted
    // with the plan read under the organization's lock (a family's limit, or
    // six while a payment for Families is under way), as every other way in
    // is: the import does everything else, and then says why.
    let mut held_out: Option<crate::error::Error> = None;
    let counted = crate::api::core::keykeeper_plan_limits::Needs::CompanyFeatures;

    // Like upstream, the import never removes Owners, so it doesn't revoke or restore them either.
    for user_data in &data.members {
        let mut user_created: bool = false;
        if user_data.deleted {
            // If user is marked for deletion and it exists, revoke it
            if let Some(mut member) = Membership::find_by_email_and_org(&user_data.email, &org_id, &conn).await {
                // Keykeeper: only what changes, compared with what this read
                // (keykeeper_stale_memberships); the client's record of the
                // revoke once it's saved.
                let read = MemberRead::of(&member, &conn).await?;
                let revoked = member.atype != MembershipType::Owner && member.revoke();
                let ext_modified = member.set_external_id(Some(user_data.external_id.clone()));
                if revoked || ext_modified {
                    member.save_from(&read, &changed_columns(revoked, ext_modified), &conn).await?;
                }
                if revoked {
                    offboarding::before_revoke(&member, offboarding::By::Directory, &conn).await?;
                }
            }
        // If user is part of the organization, restore it
        } else if let Some(mut member) = Membership::find_by_email_and_org(&user_data.email, &org_id, &conn).await {
            // Keykeeper: as read, for its saves (keykeeper_stale_memberships).
            let read = MemberRead::of(&member, &conn).await?;
            // Keykeeper: nobody revoked comes back while the plan has ended.
            if ended && member.atype != MembershipType::Owner && member.status < MembershipStatus::Invited as i32 {
                refused = true;
                if member.set_external_id(Some(user_data.external_id.clone())) {
                    member.save_from(&read, &changed_columns(false, true), &conn).await?;
                }
                continue;
            }
            // Keykeeper: restored, they may come under two-step login for admins.
            let watch = crate::api::core::keykeeper_two_step::Watch::user(&member.user_uuid, &conn).await?;
            // Its external id first, on its own, then the restore, counted.
            let read = if member.set_external_id(Some(user_data.external_id.clone())) {
                member.save_from(&read, &changed_columns(false, true), &conn).await?;
                MemberRead::of(&member, &conn).await?
            } else {
                read
            };
            let mut restored = member.atype != MembershipType::Owner && member.restore();
            // Enforce org policies as every other restore path does.
            // If the user is not allowed, we revoke again and continue so the external_id is still updated.
            if restored && let Err(e) = OrgPolicy::check_user_allowed(&member, "restore", &conn).await {
                warn!("Not restoring {}: {e:?}", user_data.email);
                member.revoke();
                restored = false;
            }
            if restored {
                // Keykeeper: counted with the plan read under the
                // organization's lock, as every other restore is.
                if let Err(e) =
                    crate::api::core::keykeeper_plan_limits::save_counted_from(&member, &read, counted, &conn, |_| {
                        Ok(())
                    })
                    .await
                {
                    held_out.get_or_insert(e);
                    watch.settle(&conn).await?;
                    continue;
                }
                offboarding::after_restore(&member, offboarding::By::Directory, &conn).await?;
            }
            watch.settle(&conn).await?;
        } else {
            // Keykeeper: and nobody new joins.
            if ended {
                refused = true;
                continue;
            }
            // If user is not part of the organization
            let user = if let Some(user) = User::find_by_mail(&user_data.email, &conn).await {
                user
            } else {
                // User does not exist yet
                let mut new_user = User::new(&user_data.email, None);
                new_user.save(&conn).await?;

                if !CONFIG.mail_enabled() {
                    Invitation::new(&new_user.email).save(&conn).await?;
                }
                user_created = true;
                new_user
            };
            let member_status = if CONFIG.mail_enabled() || user.password_hash.is_empty() {
                MembershipStatus::Invited as i32
            } else {
                MembershipStatus::Accepted as i32 // Automatically mark user as accepted if no email invites
            };

            let (org_name, org_email) = if let Some(org) = Organization::find_by_uuid(&org_id, &conn).await {
                (org.name, org.billing_email)
            } else {
                err!("Error looking up organization")
            };

            let mut new_member = Membership::new(user.uuid.clone(), org_id.clone(), Some(org_email.clone()));
            new_member.set_external_id(Some(user_data.external_id.clone()));
            new_member.access_all = false;
            new_member.atype = MembershipType::User as i32;
            new_member.status = member_status;

            // Keykeeper: counted, as every other way in; refused, nothing of
            // this person is left (the account made for them goes too).
            if let Err(e) = crate::api::core::keykeeper_plan_limits::save_counted(&new_member, counted, &conn).await {
                if user_created {
                    user.delete(&conn).await?;
                }
                held_out.get_or_insert(e);
                continue;
            }
            // Keykeeper: joined at once without email, so not by them.
            if member_status == MembershipStatus::Accepted as i32 {
                crate::api::core::keykeeper_two_step::accepted_without_them(vec![new_member.uuid.clone()], &conn)
                    .await?;
            }

            // Keykeeper: the organization's invitation lifetime, and whether
            // its admins see members' own passwords' numbers.
            let hours = invite_hours(&org_id, &conn).await;
            let member_health = crate::db::models::OrgMemberHealth::enabled(&org_id, &conn).await?;
            if CONFIG.mail_enabled()
                && let Err(e) = mail::send_invite(
                    &user,
                    org_id.clone(),
                    new_member.uuid.clone(),
                    &org_name,
                    Some(org_email),
                    hours,
                    member_health,
                )
                .await
            {
                // Upon error delete the user, invite and org member records when needed
                if user_created {
                    user.delete(&conn).await?;
                } else {
                    new_member.delete(&conn).await?;
                }

                err!(format!("Error sending invite: {e:?} "));
            }
        }
    }

    if CONFIG.org_groups_enabled() {
        for group_data in &data.groups {
            let group_uuid = if let Some(mut group) =
                Group::find_by_external_id_and_org(&group_data.external_id, &org_id, &conn).await
            {
                if group.name != group_data.name {
                    group.name = group_data.name.clone();
                    group.save(&conn).await?;
                }
                group.uuid
            } else if ended {
                // Keykeeper: no new groups either.
                refused = true;
                continue;
            } else {
                let mut group =
                    Group::new(org_id.clone(), group_data.name.clone(), false, Some(group_data.external_id.clone()));
                group.save(&conn).await?;
                group.uuid
            };

            GroupUser::delete_all_by_group(&group_uuid, &org_id, &conn).await?;

            for ext_id in &group_data.member_external_ids {
                if let Some(member) = Membership::find_by_external_id_and_org(ext_id, &org_id, &conn).await {
                    let mut group_user = GroupUser::new(group_uuid.clone(), member.uuid.clone());
                    group_user.save(&conn).await?;
                }
            }
        }
    } else {
        warn!("Group support is disabled, groups will not be imported!");
    }

    // If this flag is enabled, any user that isn't provided in the Users list will be removed (by default they will be kept unless they have Deleted == true)
    if data.overwrite_existing {
        // Generate a HashSet to quickly verify if a member is listed or not.
        let sync_members: HashSet<String> = data.members.into_iter().map(|m| m.external_id).collect();
        for member in Membership::find_by_org(&org_id, &conn).await {
            if let Some(ref user_external_id) = member.external_id
                && !sync_members.contains(user_external_id)
                && member.atype != MembershipType::Owner
            {
                // Keykeeper: the organization's record of it saved with it, and
                // the rest once it's saved (keykeeper_offboarding.rs).
                let removal = offboarding::removal(&member, offboarding::By::Directory, &conn).await;
                if member.remove(removal.record(), &conn).await? {
                    member.after_removed(&conn).await?;
                    removal.after(&conn).await?;
                }
            }
        }
    }

    if let Some(e) = held_out {
        return Err(e);
    }
    if refused && family {
        err!(crate::api::core::keykeeper_plan_limits::BUSINESS_PLAN)
    }
    if refused {
        err!(crate::api::core::keykeeper_plan_limits::ORGANIZATION_ENDED)
    }
    Ok(())
}

pub struct PublicToken(OrganizationId);

#[rocket::async_trait]
impl<'r> FromRequest<'r> for PublicToken {
    type Error = &'static str;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let headers = request.headers();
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
        let Ok(claims) = auth::decode_api_org(access_token) else {
            err_handler!("Invalid claim")
        };
        // Check if time is between claims.nbf and claims.exp
        let time_now = Utc::now().timestamp();
        if time_now < claims.nbf {
            err_handler!("Token issued in the future");
        }
        if time_now > claims.exp {
            err_handler!("Token expired");
        }
        // Check if claims.iss is domain|claims.scope[0]
        let complete_host = format!("{}|{}", CONFIG.domain_origin(), claims.scope[0]);
        if complete_host != claims.iss {
            err_handler!("Token not issued by this server");
        }

        // Check if claims.sub is org_api_key.uuid
        // Check if claims.client_sub is org_api_key.org_uuid
        let Outcome::Success(conn) = DbConn::from_request(request).await else {
            err_handler!("Error getting DB")
        };
        let Some(org_id) = claims.client_id.strip_prefix("organization.") else {
            err_handler!("Malformed client_id")
        };
        let org_id: OrganizationId = org_id.to_owned().into();
        let Some(org_api_key) = OrganizationApiKey::find_by_org_uuid(&org_id, &conn).await else {
            err_handler!("Invalid client_id")
        };
        if org_api_key.org_uuid != claims.client_sub {
            err_handler!("Token not issued for this org");
        }
        if org_api_key.uuid != claims.sub {
            err_handler!("Token not issued for this client");
        }

        Outcome::Success(PublicToken(claims.client_sub))
    }
}
