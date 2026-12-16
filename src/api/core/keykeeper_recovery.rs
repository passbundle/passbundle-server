// Keykeeper: getting back into a personal account, its first part (DESIGN.md,
// "Getting back into a personal account", in the meta repo): the recovery
// code's grant and finishing it, a lost second step, the code and the waits
// in Settings, the notices and Cancel, and the emailed delete's wait. What
// the server keeps is src/db/models/keykeeper_recovery.rs.
//
// Its routes come in the next wave (DESIGN.md, "Build order", W2-1). Until
// then it registers none, and the hooks below, called where the design puts
// them (identity.rs, accounts.rs, keykeeper_whole_saves.rs), change nothing:
// every request is answered as it was. The one that acts already is
// `device_signed_out`, which the routes that sign a device out call.

use std::net::IpAddr;

use chrono::Utc;
use rocket::Route;
use serde_json::Value;

use crate::{
    api::{ApiResult, EmptyResult, JsonResult},
    db::{
        DbConn,
        models::{
            Device, DeviceId, User, UserId,
            keykeeper_recovery::{CANCELED_BY_SIGN_OUT, RecoveryRequest},
        },
    },
};

pub fn routes() -> Vec<Route> {
    Vec::new()
}

/// What the token endpoint takes for getting back in (DESIGN.md, "Using it",
/// "A lost second step"), as identity.rs reads its form.
#[allow(dead_code, reason = "Read once the grants are built (DESIGN.md, \"Build order\", W2-1)")]
pub struct GrantFields<'a> {
    pub username: Option<&'a str>,
    pub device_identifier: Option<&'a DeviceId>,
    pub device_type: Option<&'a str>,
    pub device_name: Option<&'a str>,
    pub two_factor_provider: Option<i32>,
    pub two_factor_token: Option<&'a str>,
    /// `keykeeperRecoveryProof`: the recovery code's proof, in standard
    /// base64.
    pub proof: Option<&'a str>,
    /// `keykeeperRecoveryId`, `keykeeperRecoveryToken`: the request, and the
    /// asking device's token for it.
    pub request_id: Option<&'a str>,
    pub request_token: Option<&'a str>,
    /// `keykeeperRecoveryEmailCode`: its code by email.
    pub email_code: Option<&'a str>,
    /// `keykeeperLostSecondStep`: "start" begins a lost second step's
    /// request.
    pub lost_second_step: Option<&'a str>,
}

/// `grant_type=keykeeper_recovery_code` (DESIGN.md, "Using it"). Not built
/// yet: answered as any grant the server doesn't know.
#[allow(clippy::unused_async, reason = "A hook the next wave fills in (W2-1)")]
pub async fn code_grant(_fields: &GrantFields<'_>, _ip: &IpAddr, _conn: &DbConn) -> JsonResult {
    err!("Invalid type", "keykeeper_recovery_code")
}

/// The password grant with a lost second step (DESIGN.md, "A lost second
/// step"), once the master password has checked out and before two-step
/// login is asked. True when the sign-in goes on without the second step: its
/// request was released after its wait. Not built yet: never, so two-step
/// login is asked as before.
#[allow(clippy::unused_async, reason = "A hook the next wave fills in (W2-1)")]
pub async fn lost_second_step(
    _fields: &GrantFields<'_>,
    _user: &User,
    _device: &Device,
    _ip: &IpAddr,
    _conn: &DbConn,
) -> ApiResult<bool> {
    Ok(false)
}

/// A second step worked at a sign-in, with `provider`: the check-up keeps
/// when it last did (DESIGN.md, "Two-step login at sign-up"). Not kept yet.
#[allow(clippy::unused_async, reason = "A hook the next wave fills in (W2-1)")]
pub async fn second_step_worked(_user: &UserId, _provider: i32, _conn: &DbConn) {}

/// What a sign-in's answer carries for getting back in: the account's
/// latest finished recovery, so a device whose session it ended can say so
/// at its next sign-in. Nothing yet.
#[allow(clippy::unused_async, reason = "A hook the next wave fills in (W2-1)")]
pub async fn put_in_sign_in(_answer: &mut Value, _user: &User, _conn: &DbConn) {}

/// A personal account was made: its recovery code, which sign-up carries
/// (DESIGN.md, "What the server stores and answers", Sign-up), or Strict
/// chosen instead (D54). Not kept yet.
#[allow(clippy::unused_async, reason = "A hook the next wave fills in (W2-1)")]
pub async fn signed_up(_user: &User, _conn: &DbConn) -> EmptyResult {
    Ok(())
}

/// The account's master password was changed: every request is canceled,
/// waiting or released, their recovery sessions end, and the person is told
/// (L3). Not yet.
#[allow(clippy::unused_async, reason = "A hook the next wave fills in (W2-1)")]
pub async fn password_changed(_user: &User, _conn: &DbConn) -> EmptyResult {
    Ok(())
}

/// The account's email was changed from `old_email`: every request is
/// canceled, their recovery sessions end, and both addresses are told. Not
/// yet.
#[allow(clippy::unused_async, reason = "A hook the next wave fills in (W2-1)")]
pub async fn email_changed(_user: &User, _old_email: &str, _conn: &DbConn) -> EmptyResult {
    Ok(())
}

/// The account is about to be deleted from a signed-in session, which typed
/// its master password for it or (`with_master_password` false) gave an
/// emailed one-time code (R6: only the master password will do). Its
/// recovery rows go with it. Nothing refused yet.
#[allow(clippy::unused_async, reason = "A hook the next wave fills in (W2-1)")]
pub async fn deleting(_user: &User, _with_master_password: bool, _conn: &DbConn) -> EmptyResult {
    Ok(())
}

/// Someone asked for the emailed delete link: false when the account has had
/// 3 today (R6), or is set to Strict, which gets an email saying it can't be
/// deleted from a link instead (D54), and no link is sent. The answer is the
/// same either way, so it never says whether an account exists. Not yet: the
/// link is sent, as before.
#[allow(clippy::unused_async, reason = "A hook the next wave fills in (W2-1)")]
pub async fn delete_link_may_send(_user: &User, _conn: &DbConn) -> bool {
    true
}

/// The emailed delete link was followed, from `ip` (R6): true when it starts
/// a request that waits 7 days instead of deleting now. Not yet: the account
/// is deleted at once, as before.
#[allow(clippy::unused_async, reason = "A hook the next wave fills in (W2-1)")]
pub async fn delete_link_followed(_user: &User, _ip: &IpAddr, _conn: &DbConn) -> ApiResult<bool> {
    Ok(false)
}

/// A device of the account was signed out: from the sign-in history's "Sign
/// out this device" (which a device uses to sign itself out too), or the
/// cancel email's "That wasn't me: sign that device out". Every request it
/// started that hasn't ended is canceled, under each one's row lock; a reset
/// from a device that still unlocks is saved at its end only while its
/// device's session is alive. Gives back the requests it canceled, for their
/// notices.
#[allow(dead_code, reason = "Called by the routes that sign a device out (DESIGN.md, \"Build order\", W2-1, W2-2)")]
pub async fn device_signed_out(user: &UserId, device: &DeviceId, conn: &DbConn) -> ApiResult<Vec<RecoveryRequest>> {
    RecoveryRequest::cancel_started_by(user, device, CANCELED_BY_SIGN_OUT, Utc::now().naive_utc(), conn).await
}
