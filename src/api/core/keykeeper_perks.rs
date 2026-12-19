// Keykeeper: invite and referral codes at sign-up, and a plan's referral code
// (DESIGN.md, "Plans and billing", "Perks, referral codes and the price lock",
// in the meta repo).
//
// - `POST /api/keykeeper/codes/check`: nobody is signed in yet. Says what a
//   code is, or why it isn't taken, and counts and writes nothing. Limited by
//   address, on its own and against the unauthenticated allowance.
// - Sign-up redeems the code it's sent (`code_at_sign_up`), after the account
//   is saved, and never fails for it.
// - `GET /api/keykeeper/referral-code`: the code of a plan its manager may
//   share, made the first time it's asked for. 404 for anyone else.
//
// The owner's side (codes, perks by hand, the referral tree, and the month's
// report) is the admin page's (`src/api/admin.rs`).

use chrono::Utc;
use rocket::{Route, http::Status, serde::json::Json};
use serde_json::Value;

use super::keykeeper_plans::whose_plan;
use crate::{
    CONFIG,
    api::JsonResult,
    auth::{ClientIp, Headers},
    db::{
        DbConn,
        models::{
            CodeChecked, CodeRedeemed, PlanState, UserId, may_manage_plan, plan_at, referral_code_for, referral_rate,
        },
    },
};

pub fn routes() -> Vec<Route> {
    routes![check_code, referral_code]
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CodeData {
    code: String,
}

/// What a code is: a perk code and its perk, or a referral code. A code the
/// server doesn't have, used up, or turned off is a 400 with one plain
/// sentence, and a code never made reads the same as text that can't be one.
#[post("/keykeeper/codes/check", data = "<data>")]
async fn check_code(data: Json<CodeData>, ip: ClientIp, conn: DbConn) -> JsonResult {
    crate::ratelimit::check_limit_unauthenticated(&ip.ip)?;
    crate::ratelimit::check_limit_codes(&ip.ip)?;
    match CodeChecked::check(&data.code, &conn).await? {
        Ok(checked) => Ok(Json(checked.to_json())),
        Err(refused) => err!(refused.message()),
    }
}

/// Redeems the code `user` signed up with, if any: a perk code gives its perk
/// at once, and a referral code records who referred them. Never stops the
/// sign-up: the answer's `keykeeperCode` says whether it was used, and why
/// not. None when no code was sent.
pub async fn code_at_sign_up(user: &UserId, code: Option<&str>, conn: &DbConn) -> Option<Value> {
    let code = code.map(str::trim).filter(|code| !code.is_empty())?;
    match CodeRedeemed::redeem(user, code, conn).await {
        Ok(Ok(redeemed)) => {
            info!("A new account used a {} code at sign-up.", redeemed.kind());
            Some(json!({ "applied": true, "kind": redeemed.kind() }))
        }
        Ok(Err(refused)) => Some(json!({ "applied": false, "message": refused.message() })),
        Err(e) => {
            error!("A code at sign-up couldn't be redeemed, so the account was made without it: {e:#?}");
            Some(json!({ "applied": false, "message": "The code couldn't be checked right now." }))
        }
    }
}

/// The referral code of a plan the caller manages: with no query, their own;
/// with `organization` or `msp`, that organization's or that MSP's pool, as
/// `GET /api/keykeeper/plan` takes them. Everyone else gets 404, never 403.
/// The code is null for a plan that isn't paying (a trial, or ended); where
/// plans aren't enforced everyone counts as paying. `sharePercent` is the
/// share new referrals get now.
#[get("/keykeeper/referral-code?<organization>&<msp>")]
async fn referral_code(
    organization: Option<String>,
    msp: Option<String>,
    headers: Headers,
    conn: DbConn,
) -> JsonResult {
    let asker = &headers.user.uuid;
    let whose = whose_plan(asker, organization, msp)?;
    if !may_manage_plan(asker, &whose, &conn).await? {
        err_code!("Plan not found", Status::NotFound.code)
    }
    let paying = if CONFIG.plans_enforced() {
        let plan = plan_at(&whose, Some(asker), Utc::now().naive_utc(), &conn).await?;
        plan.covered_by.is_none() && matches!(plan.state, Some(PlanState::Active | PlanState::PaymentDue))
    } else {
        true
    };
    let code = if paying {
        Some(referral_code_for(&whose, &conn).await?)
    } else {
        None
    };
    Ok(Json(json!({ "code": code, "sharePercent": referral_rate(&conn).await? })))
}
