// Keykeeper: two-step login for the people who run an organization or an
// MSP. An organization's setting requires it of its owners, admins, and custom
// roles that manage members, policies, or account recovery; an MSP's setting
// requires it of everyone on its staff. Someone it covers who signs in
// without a second step that counts gets a setup session, which can only set
// one up. See DESIGN.md, "Two-step login for admins", in the meta repo.

use chrono::{NaiveDateTime, TimeDelta, Utc};
use diesel::prelude::*;

use crate::{
    api::{
        ApiResult, EmptyResult,
        core::keykeeper_two_step::{Skipping, skipping_in},
    },
    db::{
        DbConn, DbConnInner,
        keykeeper_schema::{
            msp_staff_two_step, org_admin_two_step, revoked_until_accepted, two_step_nudge_dismissals,
            two_step_setup_marks, two_step_setup_sessions, unaccepted_memberships,
        },
        schema::{twofactor, users},
    },
    error::MapResult,
};

use super::{
    MembershipId, MspId, OrganizationId, TwoFactor, TwoFactorType, UserId,
    keykeeper_recovery::{AccountRecovery, RecoveryRequest, Strict},
    sso_hash, sso_random,
};

/// The second steps that count for a role two-step login is required of: an
/// authenticator app, a security key or passkey, and Duo. Email codes don't:
/// a client's email admins can read a member's mailbox, the same reason a
/// link to single sign-on never trusts an email. Upstream's YubiKey OTP isn't
/// counted either. See DESIGN.md, "Two-step login for admins".
pub const QUALIFYING_TWO_STEP: [i32; 3] =
    [TwoFactorType::Authenticator as i32, TwoFactorType::Webauthn as i32, TwoFactorType::Duo as i32];

/// Whether a two-step method (upstream's type number) counts for the roles
/// two-step login is required of.
pub fn qualifying_two_step(atype: i32) -> bool {
    QUALIFYING_TWO_STEP.contains(&atype)
}

/// Whom an organization requires two-step login of: nobody, its admins (its
/// owners, admins, custom roles that manage members, policies, or account
/// recovery, and everyone its MSP brings in), or everyone who has joined it,
/// which includes the admins. One setting with three levels, so it can't
/// require it of members but not admins. See DESIGN.md, "Two-step login for
/// everyone".
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TwoStepScope {
    Off,
    Admins,
    Everyone,
}

impl TwoStepScope {
    /// The level a row says: `everyone` counts only while `required` is on.
    pub fn of(required: bool, everyone: bool) -> Self {
        match (required, everyone) {
            (false, _) => Self::Off,
            (true, false) => Self::Admins,
            (true, true) => Self::Everyone,
        }
    }

    /// Whether it requires anything: the admin level, at least.
    pub fn required(self) -> bool {
        self != Self::Off
    }

    pub fn everyone(self) -> bool {
        self == Self::Everyone
    }
}

/// An organization's setting: whether its owners, admins, and the custom roles
/// that manage members, policies, or account recovery must use two-step login,
/// and whether everyone else must too (TwoStepScope).
#[derive(Identifiable, Queryable, Insertable, AsChangeset)]
#[diesel(table_name = org_admin_two_step)]
#[diesel(primary_key(org_uuid))]
pub struct OrgAdminTwoStep {
    pub org_uuid: OrganizationId,
    pub required: bool,
    /// Everyone else too. Counts only while `required` is on.
    pub everyone: bool,
}

impl OrgAdminTwoStep {
    /// Whether the organization requires it of its admins (or of everyone).
    /// Without a row it doesn't: the Business preset and an MSP's default
    /// policies write one.
    pub async fn required(org_uuid: &OrganizationId, conn: &DbConn) -> ApiResult<bool> {
        Ok(Self::scope(org_uuid, conn).await?.required())
    }

    /// Whom the organization requires it of. Without a row, nobody.
    pub async fn scope(org_uuid: &OrganizationId, conn: &DbConn) -> ApiResult<TwoStepScope> {
        let org_uuid = org_uuid.clone();
        conn.run(move |conn| {
            org_admin_two_step::table
                .filter(org_admin_two_step::org_uuid.eq(org_uuid))
                .select((org_admin_two_step::required, org_admin_two_step::everyone))
                .first::<(bool, bool)>(conn)
                .optional()
                .map(|r| r.map_or(TwoStepScope::Off, |(required, everyone)| TwoStepScope::of(required, everyone)))
                .map_res("Error reading an organization's two-step login setting")
        })
        .await
    }

    /// Keykeeper: in one transaction that holds the organization's row `FOR
    /// NO KEY UPDATE` on PostgreSQL, so a recovery that skips a second step
    /// and checks the rule as it's saved, holding the row `FOR SHARE`
    /// (keykeeper_two_step, `lock_rules_in`), sees this change or comes
    /// before it whole.
    pub async fn set(org_uuid: &OrganizationId, scope: TwoStepScope, conn: &DbConn) -> EmptyResult {
        let row = Self {
            org_uuid: org_uuid.clone(),
            required: scope.required(),
            everyone: scope.everyone(),
        };
        conn.run(move |conn| {
            crate::db::write_locked(
                conn,
                |conn| lock_organization_rule(conn, &row.org_uuid),
                |conn| {
                    diesel::delete(org_admin_two_step::table.filter(org_admin_two_step::org_uuid.eq(&row.org_uuid)))
                        .execute(conn)?;
                    diesel::insert_into(org_admin_two_step::table).values(&row).execute(conn).map(drop)
                },
            )
            .map_res("Error saving an organization's two-step login setting")
        })
        .await
    }
}

/// An MSP's setting: whether everyone on its staff must use two-step login.
#[derive(Identifiable, Queryable, Insertable, AsChangeset)]
#[diesel(table_name = msp_staff_two_step)]
#[diesel(primary_key(msp_uuid))]
pub struct MspStaffTwoStep {
    pub msp_uuid: MspId,
    pub required: bool,
}

impl MspStaffTwoStep {
    /// Whether the MSP requires it of its staff. Without a row it does.
    pub async fn required(msp_uuid: &MspId, conn: &DbConn) -> ApiResult<bool> {
        let msp_uuid = msp_uuid.clone();
        conn.run(move |conn| {
            msp_staff_two_step::table
                .filter(msp_staff_two_step::msp_uuid.eq(msp_uuid))
                .select(msp_staff_two_step::required)
                .first::<bool>(conn)
                .optional()
                .map(|r| r.unwrap_or(true))
                .map_res("Error reading an MSP's two-step login setting")
        })
        .await
    }

    /// Keykeeper: in one transaction that holds the MSP's row `FOR NO KEY
    /// UPDATE` on PostgreSQL, as `OrgAdminTwoStep::set` holds its
    /// organization's.
    pub async fn set(msp_uuid: &MspId, required: bool, conn: &DbConn) -> EmptyResult {
        let row = Self {
            msp_uuid: msp_uuid.clone(),
            required,
        };
        conn.run(move |conn| {
            crate::db::write_locked(
                conn,
                |conn| lock_msp_rule(conn, &row.msp_uuid),
                |conn| {
                    diesel::delete(msp_staff_two_step::table.filter(msp_staff_two_step::msp_uuid.eq(&row.msp_uuid)))
                        .execute(conn)?;
                    diesel::insert_into(msp_staff_two_step::table).values(&row).execute(conn).map(drop)
                },
            )
            .map_res("Error saving an MSP's two-step login setting")
        })
        .await
    }
}

/// The lock a change of an organization's two-step rule takes on
/// PostgreSQL: its row, `FOR NO KEY UPDATE`, which a recovery that checks the
/// rule as it's saved holds `FOR SHARE` (keykeeper_two_step,
/// `lock_rules_in`). On SQLite the transaction holds the write lock already.
fn lock_organization_rule(conn: &mut DbConnInner, org: &OrganizationId) -> QueryResult<()> {
    match conn {
        #[cfg(postgresql)]
        DbConnInner::Postgresql(pg) => {
            use crate::db::schema::organizations;
            organizations::table
                .filter(organizations::uuid.eq(org))
                .select(organizations::uuid)
                .for_no_key_update()
                .first::<OrganizationId>(pg)
                .optional()
                .map(drop)
        }
        #[cfg(sqlite)]
        DbConnInner::Sqlite(_) => {
            let _ = org;
            Ok(())
        }
    }
}

/// `lock_organization_rule`, for an MSP's rule: the MSP's row.
fn lock_msp_rule(conn: &mut DbConnInner, msp: &MspId) -> QueryResult<()> {
    match conn {
        #[cfg(postgresql)]
        DbConnInner::Postgresql(pg) => {
            use crate::db::keykeeper_schema::msps;
            msps::table
                .filter(msps::uuid.eq(msp))
                .select(msps::uuid)
                .for_no_key_update()
                .first::<MspId>(pg)
                .optional()
                .map(drop)
        }
        #[cfg(sqlite)]
        DbConnInner::Sqlite(_) => {
            let _ = msp;
            Ok(())
        }
    }
}

/// Memberships the server accepted for their person, on a server that sends
/// no email: upstream joins an existing account at once when it's invited, so
/// the person never accepted. Two-step login for admins doesn't count one
/// until they accept it in the web vault, so nobody can sign someone out, or
/// hold up their sign-in, by inviting them as an admin.
pub struct UnacceptedMembership;

impl UnacceptedMembership {
    /// Records that the server, not the person, accepted these memberships.
    pub async fn mark(ids: Vec<MembershipId>, conn: &DbConn) -> EmptyResult {
        if ids.is_empty() {
            return Ok(());
        }
        conn.run(move |conn| {
            for id in &ids {
                diesel::delete(unaccepted_memberships::table.filter(unaccepted_memberships::membership_uuid.eq(id)))
                    .execute(conn)
                    .map_res("Error recording a membership its person hasn't accepted")
                    .map(|_: usize| ())?;
                diesel::insert_into(unaccepted_memberships::table)
                    .values(unaccepted_memberships::membership_uuid.eq(id))
                    .execute(conn)
                    .map_res("Error recording a membership its person hasn't accepted")
                    .map(|_: usize| ())?;
            }
            Ok(())
        })
        .await
    }

    /// Whether the person hasn't accepted this membership. A database error
    /// is an error, not "they have".
    pub async fn is(id: &MembershipId, conn: &DbConn) -> ApiResult<bool> {
        let id = id.clone();
        conn.run(move |conn| {
            unaccepted_memberships::table
                .filter(unaccepted_memberships::membership_uuid.eq(id))
                .count()
                .first::<i64>(conn)
                .map(|n| n > 0)
                .map_res("Error loading a membership its person hasn't accepted")
        })
        .await
    }

    /// The person accepted it.
    pub async fn accept(id: &MembershipId, conn: &DbConn) -> EmptyResult {
        let id = id.clone();
        conn.run(move |conn| {
            diesel::delete(unaccepted_memberships::table.filter(unaccepted_memberships::membership_uuid.eq(id)))
                .execute(conn)
                .map_res("Error accepting a membership")
                .map(|_: usize| ())
        })
        .await
    }
}

/// Memberships revoked until their person accepts them: a role the server
/// accepted for its person (UnacceptedMembership), confirmed before its
/// organization required two-step login for it. Accepting restores it; a
/// revoke by the directory, or a restore once the organization no longer
/// requires it, ends the hold. Removing the membership removes the row.
pub struct RevokedUntilAccepted;

impl RevokedUntilAccepted {
    /// Records that this membership is revoked until its person accepts it.
    pub async fn hold(id: &MembershipId, conn: &DbConn) -> EmptyResult {
        let id = id.clone();
        conn.run(move |conn| Self::hold_in(&id, conn))
            .await
            .map_res("Error recording a membership revoked until it's accepted")
    }

    /// `hold`, in a transaction the caller holds (a save of the membership,
    /// keykeeper_stale_memberships).
    pub fn hold_in(id: &MembershipId, conn: &mut DbConnInner) -> QueryResult<()> {
        diesel::delete(revoked_until_accepted::table.filter(revoked_until_accepted::membership_uuid.eq(id)))
            .execute(conn)?;
        diesel::insert_into(revoked_until_accepted::table)
            .values(revoked_until_accepted::membership_uuid.eq(id))
            .execute(conn)
            .map(drop)
    }

    /// Whether this membership is revoked until its person accepts it.
    pub async fn is(id: &MembershipId, conn: &DbConn) -> bool {
        let id = id.clone();
        conn.run(move |conn| {
            revoked_until_accepted::table
                .filter(revoked_until_accepted::membership_uuid.eq(id))
                .count()
                .first::<i64>(conn)
                .is_ok_and(|n| n > 0)
        })
        .await
    }

    /// The hold is over: accepted, restored, or turned off by the directory.
    pub async fn end(id: &MembershipId, conn: &DbConn) -> EmptyResult {
        let id = id.clone();
        conn.run(move |conn| Self::end_in(&id, conn)).await.map_res("Error ending a membership's hold")
    }

    /// `end`, in a transaction the caller holds (a save of the membership,
    /// keykeeper_stale_memberships).
    pub fn end_in(id: &MembershipId, conn: &mut DbConnInner) -> QueryResult<()> {
        diesel::delete(revoked_until_accepted::table.filter(revoked_until_accepted::membership_uuid.eq(id)))
            .execute(conn)
            .map(drop)
    }
}

/// How long "Not now" hides the nudges about two-step login.
pub const TWO_STEP_NUDGE_DAYS: i64 = 90;

/// When an account last said "Not now" to a nudge about two-step login, to
/// set it up or to add a stronger method than email codes (DESIGN.md, "A
/// nudge for everyone else"): one row per account, for both, so it's the
/// same on every device. Nothing else is kept.
pub struct TwoStepNudgeDismissal;

impl TwoStepNudgeDismissal {
    /// Whether the account said "Not now" in the last 90 days.
    pub async fn hidden(user_uuid: &UserId, conn: &DbConn) -> bool {
        let user_uuid = user_uuid.clone();
        let since = Utc::now().naive_utc() - TimeDelta::days(TWO_STEP_NUDGE_DAYS);
        conn.run(move |conn| {
            two_step_nudge_dismissals::table
                .filter(two_step_nudge_dismissals::user_uuid.eq(user_uuid))
                .select(two_step_nudge_dismissals::dismissed_at)
                .first::<NaiveDateTime>(conn)
                .optional()
                .ok()
                .flatten()
                .is_some_and(|at| hides_since(at, since))
        })
        .await
    }

    /// The account said "Not now", just now.
    pub async fn dismiss(user_uuid: &UserId, conn: &DbConn) -> EmptyResult {
        let user_uuid = user_uuid.clone();
        let now = Utc::now().naive_utc();
        conn.run(move |conn| {
            diesel::delete(
                two_step_nudge_dismissals::table.filter(two_step_nudge_dismissals::user_uuid.eq(&user_uuid)),
            )
            .execute(conn)
            .map_res("Error saving a dismissed notice")
            .map(|_: usize| ())?;
            diesel::insert_into(two_step_nudge_dismissals::table)
                .values((
                    two_step_nudge_dismissals::user_uuid.eq(&user_uuid),
                    two_step_nudge_dismissals::dismissed_at.eq(now),
                ))
                .execute(conn)
                .map_res("Error saving a dismissed notice")
        })
        .await
    }
}

/// Whether a dismissal at `at` still hides the nudge: it came after `since`.
fn hides_since(at: NaiveDateTime, since: NaiveDateTime) -> bool {
    at > since
}

/// How long a setup session lasts.
pub const TWO_STEP_SETUP_MINUTES: i64 = 15;

/// Why someone has to set up two-step login (`SetupMark`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetupCause {
    /// An organization's admin reset their two-step login ("Recover account").
    Reset,
    /// The rule came to cover them without a method that counts: turned on,
    /// joining, or a role it covers.
    Rule,
    /// Their own last method that counts was removed.
    Removed,
    /// A recovery ended with two-step login off.
    Recovery,
    /// A legacy contact took over their account, which turns two-step login
    /// off.
    Takeover,
    /// A sign-in that passed the new-device check was answered with a session
    /// to set it up.
    SetUpAnswer,
}

impl SetupCause {
    fn word(self) -> &'static str {
        match self {
            Self::Reset => "reset",
            Self::Rule => "rule",
            Self::Removed => "removed",
            Self::Recovery => "recovery",
            Self::Takeover => "takeover",
            Self::SetUpAnswer => "set-up answer",
        }
    }

    /// The cause a kept mark names.
    fn of_word(word: &str) -> Option<Self> {
        [Self::Reset, Self::Rule, Self::Removed, Self::Recovery, Self::Takeover, Self::SetUpAnswer]
            .into_iter()
            .find(|cause| cause.word() == word)
    }

    /// How long a mark of this cause stands: an admin's reset, which just took
    /// away a working second step, 24 hours (NIST SP 800-63A-4's limit for a
    /// code sent to a validated email address, and what its email says); a
    /// finished recovery without an end (None) for an organization's own owner
    /// (`own_owner`), whom nobody might be left to reset; every other, and
    /// everyone else's recovery, 7 days.
    pub fn lasts(self, own_owner: bool) -> Option<TimeDelta> {
        match self {
            Self::Reset => Some(TimeDelta::hours(RESET_MARK_HOURS)),
            Self::Recovery if own_owner => None,
            _ => Some(TimeDelta::days(SETUP_MARK_DAYS)),
        }
    }

    /// Whether this person's mark of this cause, set at `at`, still stands at
    /// `now`. Whether they're an organization's own owner is read now, by the
    /// test that lets them get past a lost second step (`skipping_in`): one
    /// who has since become an admin, or joined an MSP's staff, has 7 days as
    /// anyone, since an owner can reset them.
    fn stands_in(
        self,
        user: &UserId,
        at: NaiveDateTime,
        now: NaiveDateTime,
        conn: &mut DbConnInner,
    ) -> QueryResult<bool> {
        let own_owner = self == Self::Recovery && matches!(skipping_in(user, conn)?, Skipping::OwnRules(_));
        Ok(self.lasts(own_owner).is_none_or(|lasts| at >= now - lasts))
    }
}

/// "Has to set up two-step login": the server left someone without a method
/// that counts, where a rule may cover them. For as long as its cause lasts
/// (`SetupCause::lasts`), or until they finish a sign-in or save a method that
/// counts in a setup session, the new-device check takes a code by email from
/// them at once, though a rule covers them (keykeeper_new_device). An admin's
/// reset always starts its 24 hours again, and while it stands no other cause
/// makes the mark last longer; a set-up answer never takes its place, even
/// after it. A finished recovery's has no end for an organization's own owner,
/// and there only an admin's reset or a legacy contact's takeover takes its
/// place. Otherwise a new cause sets it anew, and the same one again, while it
/// stands, doesn't move it. See DESIGN.md, "Has to set up two-step login".
pub struct SetupMark;

/// How long the mark stands, but for an admin's reset, and an own owner's
/// finished recovery.
pub const SETUP_MARK_DAYS: i64 = 7;

/// How long an admin's reset's mark stands.
pub const RESET_MARK_HOURS: i64 = 24;

impl SetupMark {
    /// Sets the mark, in the caller's transaction.
    pub fn set_in(user: &UserId, cause: SetupCause, now: NaiveDateTime, conn: &mut DbConnInner) -> QueryResult<()> {
        let kept: Option<(String, NaiveDateTime)> = two_step_setup_marks::table
            .filter(two_step_setup_marks::user_uuid.eq(user))
            .select((two_step_setup_marks::cause, two_step_setup_marks::set_at))
            .first(conn)
            .optional()?;
        let kept_cause = kept.as_ref().and_then(|(word, _)| SetupCause::of_word(word));
        let stands = match (kept_cause, &kept) {
            (Some(kept_cause), Some((_, at))) => kept_cause.stands_in(user, *at, now, conn)?,
            _ => false,
        };
        // An own owner's finished recovery has no end, so a set-up answer to a
        // sign-in given up halfway, or a rule that covers them again, mustn't
        // give it one. An admin's reset does: its email says 24 hours, and
        // whoever reset them can again. A takeover makes the account someone
        // else's.
        if kept_cause == Some(SetupCause::Recovery)
            && !matches!(cause, SetupCause::Reset | SetupCause::Takeover)
            && matches!(skipping_in(user, conn)?, Skipping::OwnRules(_))
        {
            return Ok(());
        }
        match kept {
            // Its email says 24 hours from now.
            Some(_) if cause == SetupCause::Reset => {
                diesel::update(two_step_setup_marks::table.filter(two_step_setup_marks::user_uuid.eq(user)))
                    .set((two_step_setup_marks::cause.eq(cause.word()), two_step_setup_marks::set_at.eq(now)))
                    .execute(conn)
                    .map(drop)
            }
            // A set-up answer never takes a reset's place, standing or over:
            // the row stays only while no sign-in has finished, so it's this
            // reset's, and a known device's sign-in with the master password
            // alone mustn't open the emailed code again. That device still
            // gets in to set it up; a new reset, or a rule that newly covers
            // them, sets the mark again.
            Some((kept, _)) if kept == SetupCause::Reset.word() && cause == SetupCause::SetUpAnswer => Ok(()),
            // Nothing makes a standing reset's mark last longer.
            Some((kept, _)) if kept == SetupCause::Reset.word() && stands => Ok(()),
            Some((kept, _)) if kept == cause.word() && stands => Ok(()),
            Some(_) => diesel::update(two_step_setup_marks::table.filter(two_step_setup_marks::user_uuid.eq(user)))
                .set((two_step_setup_marks::cause.eq(cause.word()), two_step_setup_marks::set_at.eq(now)))
                .execute(conn)
                .map(drop),
            None => diesel::insert_into(two_step_setup_marks::table)
                .values((
                    two_step_setup_marks::user_uuid.eq(user),
                    two_step_setup_marks::cause.eq(cause.word()),
                    two_step_setup_marks::set_at.eq(now),
                ))
                .execute(conn)
                .map(drop),
        }
    }

    /// Sets the mark, in a transaction of its own.
    pub async fn set(user: &UserId, cause: SetupCause, conn: &DbConn) -> EmptyResult {
        let user = user.clone();
        conn.run(move |conn| {
            conn.transaction(|conn| Self::set_in(&user, cause, Utc::now().naive_utc(), conn))
                .map_res("Error keeping that two-step login has to be set up")
        })
        .await
    }

    /// Whether the mark stands for this person now. A read that fails is an
    /// error, never "it doesn't".
    pub async fn stands(user: &UserId, conn: &DbConn) -> ApiResult<bool> {
        let (user, now) = (user.clone(), Utc::now().naive_utc());
        conn.run(move |conn| {
            let kept: Option<(String, NaiveDateTime)> = two_step_setup_marks::table
                .filter(two_step_setup_marks::user_uuid.eq(&user))
                .select((two_step_setup_marks::cause, two_step_setup_marks::set_at))
                .first(conn)
                .optional()?;
            match kept.and_then(|(word, at)| Some((SetupCause::of_word(&word)?, at))) {
                Some((cause, at)) => cause.stands_in(&user, at, now, conn),
                None => Ok(false),
            }
        })
        .await
        .map_res("Error reading whether two-step login has to be set up")
    }

    /// A sign-in finished: the mark ends.
    pub async fn end(user: &UserId, conn: &DbConn) -> EmptyResult {
        let user = user.clone();
        conn.run(move |conn| {
            diesel::delete(two_step_setup_marks::table.filter(two_step_setup_marks::user_uuid.eq(user)))
                .execute(conn)
                .map(drop)
                .map_res("Error ending that two-step login has to be set up")
        })
        .await
    }
}

/// A setup session: what a sign-in gets instead of a login when the person's
/// role requires two-step login and they haven't set up a method that counts.
/// It isn't a login token, so only the endpoints that set up two-step login
/// take it (keykeeper_two_step::SetupHeaders); it has no refresh token, lasts
/// fifteen minutes, and ends when a method that counts is set up. Kept only as
/// a hash, like a single sign-on linking session.
#[derive(Identifiable, Queryable, Insertable, Clone)]
#[diesel(table_name = two_step_setup_sessions)]
#[diesel(primary_key(session_hash))]
pub struct TwoStepSetupSession {
    pub session_hash: String,
    pub user_uuid: UserId,
    /// The device type the sign-in came from, for the events setup logs.
    pub device_type: i32,
    pub created_at: NaiveDateTime,
    /// For a session the two-step recovery code started, for someone a rule
    /// covers (`generate_recovery`): the account's security stamp, a hash of
    /// its two-step methods (`methods_hash_in`), and the code's hash, as they
    /// were then. Its save goes through only while all three still are
    /// (`finish_recovery`). None for any other setup session.
    pub recovery_stamp: Option<String>,
    pub recovery_methods: Option<String>,
    pub recovery_code: Option<String>,
}

/// What the account's two-step login is now, as one hash: each method's type,
/// whether it's on, and its data, in type order. Upstream's challenges, kept
/// beside them as rows of their own (types from 1000), aren't methods, and a
/// security key's setup writes one, so they're left out.
pub fn methods_hash_in(user: &UserId, conn: &mut DbConnInner) -> QueryResult<String> {
    let rows: Vec<(i32, bool, String)> = twofactor::table
        .filter(twofactor::user_uuid.eq(user))
        .filter(twofactor::atype.lt(1000))
        .select((twofactor::atype, twofactor::enabled, twofactor::data))
        .order(twofactor::atype)
        .load(conn)?;
    let mut all = String::new();
    for (atype, enabled, data) in rows {
        use std::fmt::Write as _;
        let _ = write!(all, "{atype}\0{enabled}\0{}\0", sso_hash(&data));
    }
    Ok(sso_hash(&all))
}

/// How a save from a setup session the recovery code started ended.
pub enum RecoverySetup {
    /// Saved: the new method and the new code are the account's.
    Saved,
    /// Nothing saved: the session ended, or the account's security stamp, its
    /// methods, or its code changed since it began, or Strict's tick for only
    /// a passkey or security key was turned on.
    Changed,
}

impl TwoStepSetupSession {
    /// A new setup session: its token, and its row.
    pub fn generate(user_uuid: UserId, device_type: i32) -> (String, Self) {
        let token = sso_random();
        let row = Self {
            session_hash: sso_hash(&token),
            user_uuid,
            device_type,
            created_at: Utc::now().naive_utc(),
            recovery_stamp: None,
            recovery_methods: None,
            recovery_code: None,
        };
        (token, row)
    }

    /// A setup session the two-step recovery code started for someone a rule
    /// covers: nothing is taken yet, and what decides its save is read now
    /// (`finish_recovery`), in one transaction. Only while the account's
    /// security stamp and code are still the ones the sign-in checked the
    /// code on (`checked`): a code made again meanwhile ties no session to
    /// itself.
    pub async fn generate_recovery(
        checked: &super::User,
        device_type: i32,
        conn: &DbConn,
    ) -> ApiResult<(String, Self)> {
        let (token, mut row) = Self::generate(checked.uuid.clone(), device_type);
        let user = checked.uuid.clone();
        let (stamp, code, methods) = conn
            .run(move |conn| {
                conn.transaction(|conn| {
                    let (stamp, code): (String, Option<String>) = users::table
                        .filter(users::uuid.eq(&user))
                        .select((users::security_stamp, users::totp_recover))
                        .first(conn)?;
                    Ok::<_, diesel::result::Error>((stamp, code, methods_hash_in(&user, conn)?))
                })
            })
            .await
            .map_res("Error starting two-step login setup")?;
        let still = stamp == checked.security_stamp && code.is_some() && code == checked.totp_recover;
        let Some(code) = code.filter(|_| still) else {
            err!("Two-step token is invalid. Try again.")
        };
        row.recovery_stamp = Some(stamp);
        row.recovery_methods = Some(methods);
        row.recovery_code = Some(code);
        Ok((token, row))
    }

    /// Whether the two-step recovery code started it (`generate_recovery`).
    pub fn is_recovery(&self) -> bool {
        self.recovery_code.is_some()
    }

    /// The save of a setup session the recovery code started, all in one
    /// transaction under the locks of the account's open requests and of the
    /// account: only while the session is live and the account's security
    /// stamp, methods, and code are as when it began, and Strict's tick for
    /// only a passkey or security key is off. Then every method goes and
    /// `method` takes their place, the code is replaced with `new_code_hash`,
    /// and the account's sessions end (a new stamp, its devices' refresh
    /// tokens and remembered two-step login, and every setup session, this
    /// one included).
    pub async fn finish_recovery(
        &self,
        method: TwoFactor,
        new_code_hash: String,
        conn: &DbConn,
    ) -> ApiResult<RecoverySetup> {
        let session = self.clone();
        let user = self.user_uuid.clone();
        let oldest = Self::oldest();
        RecoveryRequest::account_locked(&self.user_uuid, conn, move |conn| {
            let live = two_step_setup_sessions::table
                .filter(two_step_setup_sessions::session_hash.eq(&session.session_hash))
                .filter(two_step_setup_sessions::created_at.ge(oldest))
                .count()
                .get_result::<i64>(conn)?
                > 0;
            let (stamp, code): (String, Option<String>) = users::table
                .filter(users::uuid.eq(&user))
                .select((users::security_stamp, users::totp_recover))
                .first(conn)?;
            let unchanged = live
                && session.recovery_stamp.as_deref() == Some(stamp.as_str())
                && session.recovery_code.is_some()
                && session.recovery_code == code
                && session.recovery_methods.as_deref() == Some(methods_hash_in(&user, conn)?.as_str());
            if !unchanged || Strict::read(&user, conn)?.passkey_only {
                return Ok(RecoverySetup::Changed);
            }
            diesel::delete(twofactor::table.filter(twofactor::user_uuid.eq(&user))).execute(conn)?;
            diesel::insert_into(twofactor::table).values(&method).execute(conn)?;
            diesel::update(users::table.filter(users::uuid.eq(&user)))
                .set((
                    users::totp_recover.eq(Some(new_code_hash)),
                    users::security_stamp.eq(crate::util::get_uuid()),
                    users::updated_at.eq(Utc::now().naive_utc()),
                ))
                .execute(conn)?;
            crate::api::core::end_sessions(&user, conn)?;
            // No session is left to hold back to setting one up.
            AccountRecovery::two_step_hold_ends_in(&user, conn)?;
            Ok(RecoverySetup::Saved)
        })
        .await
    }

    fn oldest() -> NaiveDateTime {
        Utc::now().naive_utc() - TimeDelta::minutes(TWO_STEP_SETUP_MINUTES)
    }

    /// Keeps it, ending the account's earlier setup sessions (one at a time)
    /// and everyone's expired ones.
    pub async fn insert(&self, conn: &DbConn) -> EmptyResult {
        let oldest = Self::oldest();
        conn.run(move |conn| {
            diesel::delete(
                two_step_setup_sessions::table.filter(
                    two_step_setup_sessions::user_uuid
                        .eq(&self.user_uuid)
                        .or(two_step_setup_sessions::created_at.lt(oldest)),
                ),
            )
            .execute(conn)
            .map_res("Error starting two-step login setup")
            .map(|_: usize| ())?;
            diesel::insert_into(two_step_setup_sessions::table)
                .values(self)
                .execute(conn)
                .map_res("Error starting two-step login setup")
        })
        .await
    }

    /// A live setup session, by its token.
    pub async fn find(token: &str, conn: &DbConn) -> Option<Self> {
        let (hash, oldest) = (sso_hash(token), Self::oldest());
        conn.run(move |conn| {
            two_step_setup_sessions::table
                .filter(two_step_setup_sessions::session_hash.eq(hash))
                .filter(two_step_setup_sessions::created_at.ge(oldest))
                .first::<Self>(conn)
                .ok()
        })
        .await
    }

    /// Ends every setup session the account has: setup is done.
    pub async fn end_for_user(user_uuid: &UserId, conn: &DbConn) -> EmptyResult {
        let user_uuid = user_uuid.clone();
        conn.run(move |conn| {
            diesel::delete(two_step_setup_sessions::table.filter(two_step_setup_sessions::user_uuid.eq(user_uuid)))
                .execute(conn)
                .map_res("Error ending two-step login setup")
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_codes_and_yubikey_otp_dont_count() {
        assert!(qualifying_two_step(TwoFactorType::Authenticator as i32));
        assert!(qualifying_two_step(TwoFactorType::Webauthn as i32));
        assert!(qualifying_two_step(TwoFactorType::Duo as i32));
        for t in [
            TwoFactorType::Email,
            TwoFactorType::YubiKey,
            TwoFactorType::U2f,
            TwoFactorType::Remember,
            TwoFactorType::OrganizationDuo,
            TwoFactorType::RecoveryCode,
            TwoFactorType::EmailVerificationChallenge,
            TwoFactorType::WebauthnRegisterChallenge,
            TwoFactorType::WebauthnLoginChallenge,
            TwoFactorType::WebauthnCheckUpChallenge,
            TwoFactorType::WebauthnWithoutCurrentChallenge,
            TwoFactorType::U2fRegisterChallenge,
            TwoFactorType::U2fLoginChallenge,
            TwoFactorType::ProtectedActions,
        ] {
            assert!(!qualifying_two_step(t as i32));
        }
    }

    #[test]
    fn everyone_includes_the_admins_and_counts_only_with_them() {
        assert_eq!(TwoStepScope::of(false, false), TwoStepScope::Off);
        // Everyone without the admin level is off: turning off the admins
        // turns off both.
        assert_eq!(TwoStepScope::of(false, true), TwoStepScope::Off);
        assert_eq!(TwoStepScope::of(true, false), TwoStepScope::Admins);
        assert_eq!(TwoStepScope::of(true, true), TwoStepScope::Everyone);
        assert!(!TwoStepScope::Off.required());
        assert!(TwoStepScope::Admins.required() && !TwoStepScope::Admins.everyone());
        assert!(TwoStepScope::Everyone.required() && TwoStepScope::Everyone.everyone());
        assert!(TwoStepScope::Off < TwoStepScope::Admins && TwoStepScope::Admins < TwoStepScope::Everyone);
    }

    #[test]
    fn not_now_hides_the_nudge_for_ninety_days() {
        let now = Utc::now().naive_utc();
        let since = now - TimeDelta::days(TWO_STEP_NUDGE_DAYS);
        assert!(hides_since(now, since));
        assert!(hides_since(now - TimeDelta::days(89), since));
        assert!(!hides_since(now - TimeDelta::days(91), since));
    }

    #[test]
    fn a_setup_token_is_kept_only_as_its_hash() {
        let (token, row) = TwoStepSetupSession::generate(UserId::from("user".to_owned()), 9);
        assert_eq!(token.len(), 43);
        assert_ne!(row.session_hash, token);
        assert_eq!(row.session_hash, sso_hash(&token));
        let (other, _) = TwoStepSetupSession::generate(UserId::from("user".to_owned()), 9);
        assert_ne!(token, other);
    }
}
