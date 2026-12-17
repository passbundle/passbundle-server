// Keykeeper: the sign-in history and "This wasn't me" (DESIGN.md, "Sign-in
// history and 'This wasn't me'", in the meta repo). What the server keeps is
// src/db/models/keykeeper_recovery_sign_ins.rs.
//
// Its routes come in the next wave (DESIGN.md, "Build order", W2-2). Until
// then it registers none, and the hook below, called at each sign-in that
// gets a session (identity.rs), keeps nothing.

use std::net::IpAddr;

use rocket::Route;

use crate::{
    auth::AuthMethod,
    db::{
        DbConn,
        models::{Device, User},
    },
};

pub fn routes() -> Vec<Route> {
    Vec::new()
}

/// A sign-in got a session on `device`, by `method`, from `ip`: the history
/// keeps it, and for a device the account hasn't used, the new-sign-in email
/// (upstream's new-device email, ours now) says so with its "This wasn't me"
/// link. True when it told the person itself, so upstream's email isn't sent
/// as well. Not yet: nothing is kept, and upstream's email goes as before.
#[allow(clippy::unused_async, reason = "A hook the next wave fills in (W2-2)")]
pub async fn signed_in(_user: &User, _device: &Device, _method: &AuthMethod, _ip: &IpAddr, _conn: &DbConn) -> bool {
    false
}
