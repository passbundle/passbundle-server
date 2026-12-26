// Keykeeper: what the other owners, and the event log, hear when one of an
// organization's own owners gets past a lost second step while its rule
// requires two-step login of them (DESIGN.md, "People a two-step rule covers",
// in the meta repo). The flow is everyone's (grants.rs, finishing.rs); this
// only tells.
//
// Only organizations that require it of them as their own owner: another they
// own that doesn't isn't named to anyone, and hears nothing. An email goes
// once, when the wait starts, and names only organizations its reader owns
// too, with only what that reader can do in each.

use super::notices;
use crate::{
    CONFIG,
    api::{
        ApiResult,
        core::{
            keykeeper_offboarding::is_own_owner,
            keykeeper_two_step::{Requirement, can_be_recovered, requirements},
        },
    },
    db::{
        DbConn,
        models::{
            Event, EventType, Membership, MembershipStatus, MembershipType, OrganizationId, User, UserId,
            keykeeper_recovery::RecoveryRequest,
        },
    },
    mail::RecoveryNotice,
};

/// The organizations that require two-step login of this person as their own
/// owner, with their names.
async fn own_organizations(user: &UserId, conn: &DbConn) -> ApiResult<Vec<(OrganizationId, String)>> {
    Ok(requirements(user, conn)
        .await?
        .into_iter()
        .filter_map(|requirement| match requirement {
            Requirement::Organization {
                org,
                name,
                owner: true,
                confirmed: true,
                through_msp: false,
            } => Some((org, name)),
            _ => None,
        })
        .collect())
}

/// Another owner, and what they can do about it.
struct Reader {
    user: User,
    orgs: Vec<String>,
    reset_in: Vec<String>,
    revoke_in: Vec<String>,
}

/// The other confirmed owners of these organizations, each once.
async fn readers(person: &User, orgs: &[(OrganizationId, String)], conn: &DbConn) -> ApiResult<Vec<Reader>> {
    let mut readers: Vec<Reader> = Vec::new();
    for (org, name) in orgs {
        let Some(member) = Membership::find_confirmed_by_user_and_org(&person.uuid, org, conn).await else {
            continue;
        };
        let recoverable = can_be_recovered(&member, conn).await?;
        for owner in Membership::find_by_org_and_type(org, MembershipType::Owner, conn).await {
            if owner.user_uuid == person.uuid || owner.status != MembershipStatus::Confirmed as i32 {
                continue;
            }
            // An MSP's people can't recover or revoke a client's own owner
            // (keykeeper_offboarding, `protect_own_owner`).
            let own = is_own_owner(&owner, conn).await;
            let at = if let Some(at) = readers.iter().position(|reader| reader.user.uuid == owner.user_uuid) {
                at
            } else {
                let Some(user) = User::find_by_uuid(&owner.user_uuid, conn).await.filter(|user| user.enabled) else {
                    continue;
                };
                readers.push(Reader {
                    user,
                    orgs: Vec::new(),
                    reset_in: Vec::new(),
                    revoke_in: Vec::new(),
                });
                readers.len() - 1
            };
            let reader = &mut readers[at];
            reader.orgs.push(name.clone());
            if own {
                reader.revoke_in.push(name.clone());
                if recoverable {
                    reader.reset_in.push(name.clone());
                }
            }
        }
    }
    Ok(readers)
}

/// The wait started: the other owners get one email each, and the event log
/// says so.
pub async fn started(user: &User, request: &RecoveryRequest, conn: &DbConn) {
    if !request.lost_second_step() {
        return;
    }
    let told = async {
        let orgs = own_organizations(&user.uuid, conn).await?;
        let readers = readers(user, &orgs, conn).await?;
        ApiResult::Ok((orgs, readers))
    };
    let (orgs, readers) = match told.await {
        Ok(told) => told,
        Err(e) => {
            error!("Error reading which owners to tell of a lost second step: {e:#?}");
            return;
        }
    };
    log(EventType::KeykeeperOwnerLostSecondStepStarted, request, &user.uuid, Some(&request.ip), &orgs, conn).await;
    let (Some(kind), Some(at), Some(ends)) = (request.kind(), request.started_at, request.ends_at) else {
        return;
    };
    let device = notices::device_of(request);
    for reader in readers {
        let notice = RecoveryNotice::OwnerLostSecondStep {
            name: user.display_name(),
            email: &user.email,
            kind,
            device: device.as_deref().unwrap_or("a device"),
            ip: &request.ip,
            at: &at,
            ends: &ends,
            orgs: &reader.orgs,
            reset_in: &reader.reset_in,
            revoke_in: &reader.revoke_in,
        };
        notices::send(&reader.user.email, &notice).await;
    }
}

/// It was canceled, by the person or by `actor`, or its part past the second
/// step was (another owner's reset). `request` as it was then. Nothing for one
/// that never started its wait, which was never in the log.
pub async fn canceled(request: &RecoveryRequest, actor: &UserId, conn: &DbConn) {
    if request.started_at.is_some() {
        tell_log(EventType::KeykeeperOwnerLostSecondStepCanceled, request, actor, None, conn).await;
    }
}

/// It finished, from the address `ip`.
pub async fn finished(request: &RecoveryRequest, ip: &str, conn: &DbConn) {
    tell_log(EventType::KeykeeperOwnerLostSecondStepFinished, request, &request.user_uuid, Some(ip), conn).await;
}

async fn tell_log(event: EventType, request: &RecoveryRequest, actor: &UserId, ip: Option<&str>, conn: &DbConn) {
    if !request.lost_second_step() {
        return;
    }
    match own_organizations(&request.user_uuid, conn).await {
        Ok(orgs) => log(event, request, actor, ip, &orgs, conn).await,
        Err(e) => error!("Error reading which organizations log a lost second step: {e:#?}"),
    }
}

/// An event about the person's place in each organization. The address and
/// the kind of device are the asking device's, so a cancel, which came from
/// elsewhere, has neither (`ip` None); the detail names that device in each.
async fn log(
    event_type: EventType,
    request: &RecoveryRequest,
    actor: &UserId,
    ip: Option<&str>,
    orgs: &[(OrganizationId, String)],
    conn: &DbConn,
) {
    // A unit test's server has no setting of its own for this.
    if !cfg!(test) && !CONFIG.org_events_enabled() {
        return;
    }
    let event_type = event_type as i32;
    for (org, _) in orgs {
        let Some(member) = Membership::find_confirmed_by_user_and_org(&request.user_uuid, org, conn).await else {
            continue;
        };
        let mut event = Event::new(event_type, None);
        event.org_uuid = Some(org.clone());
        event.org_user_uuid = Some(member.uuid);
        event.act_user_uuid = Some(actor.clone());
        event.device_type = ip.and(request.device_type);
        event.ip_address = ip.map(str::to_owned);
        event.keykeeper_detail = notices::device_of(request).map(|device| device.chars().take(300).collect());
        event.save(conn).await.unwrap_or(());
    }
}
