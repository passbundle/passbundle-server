// Keykeeper: a new master password from a device that still unlocks
// (DESIGN.md, "A device that still unlocks", in the meta repo), on the
// recovery code's wait: its request, with the new values, is
// src/db/models/keykeeper_recovery.rs's.
//
// Its routes come in the next wave (DESIGN.md, "Build order", W2-2). Until
// then it registers none.

use rocket::Route;

pub fn routes() -> Vec<Route> {
    Vec::new()
}
