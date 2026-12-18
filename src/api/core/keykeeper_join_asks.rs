// Keykeeper: only people on an organization's list join it (its invitations,
// and everyone its Entra provisioning syncs). Someone else who tries with the
// install command is told to ask IT, and the try is kept as an ask, which the
// organization's owners and admins see on the Members page and turn into an
// invitation in one click, or dismiss. Inviting the address clears it. See
// DESIGN.md, "Only people on the list join (D61)", in the meta repo.

use std::{
    num::NonZeroU32,
    sync::{
        LazyLock,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use governor::{Quota, RateLimiter, clock::DefaultClock, state::keyed::DashMapStateStore};
use rocket::{Route, serde::json::Json};

use crate::{
    api::{EmptyResult, JsonResult},
    auth::Headers,
    db::{
        DbConn,
        models::{JoinAsk, Membership, MembershipType, OrganizationId},
    },
    error::Error,
};

pub fn routes() -> Vec<Route> {
    routes![list, dismiss]
}

/// What someone not on the list is told, by every path.
pub const NOT_ON_THE_LIST: &str = "Ask your IT team to invite you.";

type Limiter = RateLimiter<String, DashMapStateStore<String>, DefaultClock>;

fn limiter(burst: u32, every: Duration) -> Limiter {
    RateLimiter::keyed(
        Quota::with_period(every).expect("a non-zero period").allow_burst(NonZeroU32::new(burst).expect("non-zero")),
    )
}

// 5 asks an hour for one address, and 300 an hour for one organization.
static PER_ADDRESS: LazyLock<Limiter> = LazyLock::new(|| limiter(5, Duration::from_secs(720)));
static PER_ORG: LazyLock<Limiter> = LazyLock::new(|| limiter(300, Duration::from_secs(12)));
static CHECKS: AtomicU32 = AtomicU32::new(0);

/// Whether an ask may be kept now: within the limits for its address and its
/// organization. Past them, the try is refused as any is, but not kept.
fn within_limits(org_uuid: &OrganizationId, email: &str) -> bool {
    if CHECKS.fetch_add(1, Ordering::Relaxed) % 1024 == 1023 {
        for limiter in [&*PER_ADDRESS, &*PER_ORG] {
            limiter.retain_recent();
            limiter.shrink_to_fit();
        }
    }
    PER_ORG.check_key(&org_uuid.to_string()).is_ok() && PER_ADDRESS.check_key(&email.to_lowercase()).is_ok()
}

/// Keeps a try by someone not on the list, within the limits. A failure to
/// keep it is logged: the person is refused either way.
pub(super) async fn asked(org_uuid: &OrganizationId, email: &str, conn: &DbConn) {
    if !within_limits(org_uuid, email) {
        return;
    }
    if let Err(e) = JoinAsk::record(org_uuid, email, conn).await {
        warn!("An ask to join wasn't kept: {e:?}");
    }
}

/// The organization's owners and admins, confirmed. Anyone else is "not
/// found", never 403, which signs the web vault out.
async fn owner_or_admin(org_id: &OrganizationId, headers: &Headers, conn: &DbConn) -> Result<(), Error> {
    let caller = Membership::find_confirmed_by_user_and_org(&headers.user.uuid, org_id, conn).await;
    if !caller.is_some_and(|c| c.atype == MembershipType::Owner as i32 || c.atype == MembershipType::Admin as i32) {
        err_code!("Organization not found", rocket::http::Status::NotFound.code)
    }
    Ok(())
}

/// Who asked to join, newest first, for the Members page.
#[get("/keykeeper/organizations/<org_id>/join-asks")]
async fn list(org_id: OrganizationId, headers: Headers, conn: DbConn) -> JsonResult {
    owner_or_admin(&org_id, &headers, &conn).await?;
    let data: Vec<_> = JoinAsk::list(&org_id, &conn)
        .await?
        .into_iter()
        .map(|ask| json!({ "email": ask.email, "askedAt": crate::util::format_date(&ask.asked_at) }))
        .collect();
    Ok(Json(json!({ "data": data })))
}

/// Dismisses an ask.
#[delete("/keykeeper/organizations/<org_id>/join-asks/<email>")]
async fn dismiss(org_id: OrganizationId, email: String, headers: Headers, conn: DbConn) -> EmptyResult {
    owner_or_admin(&org_id, &headers, &conn).await?;
    JoinAsk::delete(&org_id, &email, &conn).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_address_is_kept_five_times_an_hour() {
        let per_address = limiter(5, Duration::from_secs(720));
        let bob = "bob@acme.example".to_owned();
        assert!((0..5).all(|_| per_address.check_key(&bob).is_ok()));
        assert!(per_address.check_key(&bob).is_err());
        assert!(per_address.check_key(&"eve@acme.example".to_owned()).is_ok());
    }
}
