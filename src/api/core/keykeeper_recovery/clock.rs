// Keykeeper: the scheduled job for requests to get back into an account
// (RECOVERY_SCHEDULE; DESIGN.md, "Getting back into a personal account", in
// the meta repo): the reminder a day before a wait ends; what finishes by
// itself when its wait does (a delete by the emailed link, and Strict or its
// passkey tick turned off, and a new master password from a device that still
// unlocks, keykeeper_unlocked_reset.rs); organizations' Strict policies, for
// members who joined since; requests that need email on a server that stopped
// sending it; what nobody went on with; and sign-ins older than the history
// keeps (keykeeper_sign_in_history.rs). A recovery code's request and a lost
// second step finish only when their device comes back.
//
// Each request changes under its own row's lock, so two servers on one
// database, or a Cancel at the same moment, never both win.

use chrono::{NaiveDateTime, Utc};

use super::{
    deleting::finish_delete,
    notices, second_steps,
    settings::{apply_strict_policies, cancel_for_policy, policy_org},
};
use crate::{
    CONFIG,
    api::{
        EmptyResult,
        core::{keykeeper_sign_in_history, keykeeper_unlocked_reset},
    },
    db::{
        DbConn, DbPool,
        models::{
            User,
            keykeeper_recovery::{
                CANCELED_BY_NO_EMAIL, RecoveryAttempts, RecoveryChallenge, RecoveryRequest, RecoverySession,
                RequestKind, RequestSecondStep, RequestState, StateChange, StateChanged,
            },
            keykeeper_recovery_steps::Finished,
            sso_hash, sso_random,
        },
    },
    mail::RecoveryNotice,
};

pub async fn recovery_job(pool: DbPool) {
    match pool.get().await {
        Ok(conn) => run(Utc::now().naive_utc(), &conn).await,
        Err(_) => error!("Failed to get a DB connection for requests to get back into an account"),
    }
}

/// One run, at `now`. What fails is logged, and the rest goes on.
pub async fn run(now: NaiveDateTime, conn: &DbConn) {
    if !CONFIG.mail_enabled() {
        logged("canceling what needs email", without_email(now, conn).await);
    }
    apply_strict_policies(conn).await;
    logged("sending reminders", remind(now, conn).await);
    logged("finishing what ended", finish_ended(now, conn).await);
    logged("saving new master passwords", keykeeper_unlocked_reset::save_ended(now, conn).await);
    logged("ending what nobody went on with", RecoveryRequest::end_stale(now, conn).await);
    logged("cleaning up recovery sessions", RecoverySession::delete_expired(now, conn).await);
    logged("cleaning up challenges", RecoveryChallenge::delete_expired(now, conn).await);
    logged("cleaning up wrong second steps", RecoveryAttempts::delete_older(now, conn).await);
    logged("cleaning up the sign-in history", keykeeper_sign_in_history::clean_up(now, conn).await);
}

fn logged(what: &str, done: EmptyResult) {
    if let Err(e) = done {
        error!("Requests to get back into an account: error {what}: {e:#?}");
    }
}

/// A reminder a day before the end of a wait of 2 days or more, once, with a
/// link of its own that cancels the request.
async fn remind(now: NaiveDateTime, conn: &DbConn) -> EmptyResult {
    if !CONFIG.mail_enabled() {
        return Ok(());
    }
    for due in RecoveryRequest::to_remind(now, conn).await? {
        let token = sso_random();
        let Some(request) = RecoveryRequest::mark_reminded(&due.uuid, sso_hash(&token), conn).await? else {
            continue;
        };
        let (Some(user), Some(kind), Some(ends)) =
            (User::find_by_uuid(&request.user_uuid, conn).await, request.kind(), request.ends_at)
        else {
            continue;
        };
        if request.started_by_policy {
            if let Some(org) = policy_org(&user.uuid, conn).await {
                let notice = RecoveryNotice::ByPolicy {
                    kind,
                    org: &org,
                    ends: &ends,
                };
                notices::send(&user.email, &notice).await;
            }
            continue;
        }
        let device = notices::device_of(&request);
        let notice = RecoveryNotice::Reminder {
            kind,
            device: device.as_deref(),
            ends: &ends,
            cancel_token: &token,
        };
        notices::send(&user.email, &notice).await;
    }
    Ok(())
}

async fn finish_ended(now: NaiveDateTime, conn: &DbConn) -> EmptyResult {
    for request in RecoveryRequest::ended_by_themselves(now, conn).await? {
        let finished = if request.kind() == Some(RequestKind::Delete) {
            finish_delete(&request, now, conn).await
        } else {
            finish_strict_off(&request, now, conn).await
        };
        logged("finishing a request", finished);
    }
    for request in RecoveryRequest::unfinished_deletes(now, conn).await? {
        logged("deleting an account", finish_delete(&request, now, conn).await);
    }
    Ok(())
}

/// Strict, or its passkey tick, turns off. A policy's request only while the
/// policy still covers its person.
async fn finish_strict_off(request: &RecoveryRequest, now: NaiveDateTime, conn: &DbConn) -> EmptyResult {
    let policy = policy_org(&request.user_uuid, conn).await;
    if request.started_by_policy && policy.is_none() {
        return cancel_for_policy(request, now, conn).await;
    }
    let finished = RecoveryRequest::finish_strict_off(&request.user_uuid, &request.uuid, now, conn).await?;
    if let Finished::Done {
        ..
    } = finished
        && let (Some(user), Some(kind)) = (User::find_by_uuid(&request.user_uuid, conn).await, request.kind())
    {
        let device = notices::device_of(request).or_else(|| policy.map(|org| format!("{org}'s policy")));
        let notice = RecoveryNotice::Finished {
            kind,
            device: device.as_deref().unwrap_or("a device"),
            ip: &request.ip,
            at: &now,
            not_me_token: None,
        };
        notices::tell(&user, &notice, conn).await;
    }
    Ok(())
}

/// The server stopped sending email: requests that need it are canceled (a
/// lost second step, a code by email nobody can send, and a recovery code's
/// "I lost my second step too"), and each account's devices say so at their
/// next unlock. A recovery code's request past its email goes on.
async fn without_email(now: NaiveDateTime, conn: &DbConn) -> EmptyResult {
    let needs_email = |r: &RecoveryRequest| match r.kind() {
        Some(RequestKind::SecondStep) => true,
        // Its second step isn't settled while it's still asked for.
        Some(RequestKind::Code) if r.state() == Some(RequestState::SecondStep) => false,
        Some(RequestKind::Code) => r.state() == Some(RequestState::Email) || r.ends_two_step(),
        _ => false,
    };
    for request in RecoveryRequest::open_where(needs_email, conn).await? {
        // With no method that counts on the account, its recovery code goes on
        // without email, as one started now would.
        let past_email = request.state() != Some(RequestState::Email);
        if past_email
            && request.kind() == Some(RequestKind::Code)
            && request.second_step() == Some(RequestSecondStep::NotCounted)
            && second_steps(&request.user_uuid, conn).await.counting.is_empty()
        {
            continue;
        }
        let cancel = StateChange::Cancel {
            by: CANCELED_BY_NO_EMAIL.to_owned(),
        };
        if let StateChanged::Changed(canceled) = RecoveryRequest::change_state(&request.uuid, cancel, now, conn).await?
            && canceled.started_at.is_some()
            && let Some(user) = User::find_by_uuid(&canceled.user_uuid, conn).await
        {
            notices::tell_devices(&user, conn).await;
        }
    }
    Ok(())
}
