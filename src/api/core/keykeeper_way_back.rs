// Keykeeper: whether someone who forgets their master password has a way back
// into their vault, for the reminder on the vault page and the pages that say
// who can reset whose. An organization's owners and admins count only when
// they really could: its policy is on, the server sends the email that takes,
// this person is confirmed and enrolled, and someone else there may do it. See
// DESIGN.md, "Nobody signs up without a way back in, or being told", in the
// meta repo.

use chrono::Utc;
use rocket::{Route, serde::json::Json};
use serde_json::Value;

use super::{
    check_recovery_key, keykeeper_device_approval::SignInMethod, keykeeper_msp::is_msp_membership,
    keykeeper_plan_limits::company_features_on, keykeeper_recovery::settings::PROVE_IT,
};
use crate::{
    CONFIG,
    api::{ApiResult, JsonResult},
    auth::Headers,
    db::{
        DbConn,
        models::{
            DeviceType, EmergencyAccess, EmergencyAccessType, Membership, MembershipStatus, MembershipType, MspStaff,
            OrgPolicy, OrgPolicyType, Organization, OrganizationId, ResetPasswordDataModel, StrictPolicyData,
            StrictRule, TwoFactor, User, UserId, WayBackReminder, exempt_from_member_policies,
            keykeeper_recovery::{AccountRecovery, RecoveryCode, Strict, Waits},
            keykeeper_recovery_helpers::Entry as Helper,
            keykeeper_recovery_sign_ins::DeviceSession,
        },
    },
};

pub fn routes() -> Vec<Route> {
    routes![get_way_back, dismiss_reminder, get_own_recovery]
}

/// Something that gets someone back in without their master password.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Way {
    Code,
    Helper,
    LegacyContact,
    Organization,
}

impl Way {
    fn word(self) -> &'static str {
        match self {
            Self::Code => "code",
            Self::Helper => "helper",
            Self::LegacyContact => "legacyContact",
            Self::Organization => "organization",
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct WaysBack {
    ways: Vec<Way>,
    /// They chose no way back ("Strict: no way back").
    strict: bool,
    /// The organization whose owners and admins can reset their master
    /// password once it lets them in.
    waiting_for: Option<String>,
    /// The businesses whose account recovery covers everyone but them, since
    /// they're the only owner.
    only_owner_of: Vec<(OrganizationId, String)>,
}

impl WaysBack {
    /// Whether nothing gets them back in, or will once they're let in.
    fn none(&self) -> bool {
        self.ways.is_empty() && !self.strict && self.waiting_for.is_none()
    }
}

/// Whether an organization's owners and admins can reset a master password at
/// all, as `recover_account` checks it: the policy is on, the server sends
/// email (`mail`), and its plan has company features, which a family's hasn't.
async fn account_recovery_on(org: &OrganizationId, mail: bool, conn: &DbConn) -> ApiResult<bool> {
    Ok(mail
        && OrgPolicy::find_by_org_and_type(org, OrgPolicyType::ResetPassword, conn).await.is_some_and(|p| p.enabled)
        && company_features_on(org, conn).await?)
}

/// Whether someone else in the organization may reset this member's master
/// password: any other confirmed owner, except that an MSP's people can't
/// reset an owner's. A member who isn't an owner always has one.
async fn another_can_reset(member: &Membership, conn: &DbConn) -> ApiResult<bool> {
    let owner = MembershipType::Owner as i32;
    for other in Membership::find_confirmed_by_org(&member.org_uuid, conn).await? {
        if other.atype == owner
            && other.user_uuid != member.user_uuid
            && (member.atype != owner || !is_msp_membership(&other.uuid, conn).await)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether accepting this invitation enrolls its person in account recovery
/// that someone there could use for them once they're confirmed.
pub(super) async fn invitation_gives_one(member: &Membership, conn: &DbConn) -> ApiResult<bool> {
    invitation_gives_one_where(CONFIG.mail_enabled(), member, conn).await
}

async fn invitation_gives_one_where(mail: bool, member: &Membership, conn: &DbConn) -> ApiResult<bool> {
    Ok(enrolls_everyone(&member.org_uuid, mail, conn).await?
        && !MspStaff::is_staff_anywhere(&member.user_uuid, conn).await
        && another_can_reset(member, conn).await?)
}

/// Whether the organization keeps Strict on for someone it invited, once
/// they're in (`keykeeper_recovery::settings::policy_of`): they can't make a
/// recovery code then. A database error is an error, not "no".
pub(super) async fn strict_for_invited(member: &Membership, conn: &DbConn) -> ApiResult<bool> {
    let Some(policy) = OrgPolicy::try_find_in_force(&member.org_uuid, OrgPolicyType::Strict, conn).await? else {
        return Ok(false);
    };
    Ok(policy.enabled
        && serde_json::from_str::<StrictPolicyData>(&policy.data).is_ok_and(|d| matches!(d.strict, StrictRule::On))
        && !exempt_from_member_policies(member, conn).await?)
}

/// Whether joining the organization enrolls everyone in its account recovery.
async fn enrolls_everyone(org: &OrganizationId, mail: bool, conn: &DbConn) -> ApiResult<bool> {
    if !account_recovery_on(org, mail, conn).await? {
        return Ok(false);
    }
    let policy = OrgPolicy::find_by_org_and_type(org, OrgPolicyType::ResetPassword, conn).await;
    Ok(policy
        .and_then(|p| serde_json::from_str::<ResetPasswordDataModel>(&p.data).ok())
        .is_some_and(|data| data.auto_enroll_enabled))
}

async fn ways_back(user: &UserId, mail: bool, conn: &DbConn) -> ApiResult<WaysBack> {
    let mut found = WaysBack {
        strict: Strict::of(user, conn).await?.on,
        ..WaysBack::default()
    };
    if RecoveryCode::find(user, conn).await?.is_some() {
        found.ways.push(Way::Code);
    }
    if mail && Helper::for_person(user, conn).await?.iter().any(Helper::ready) {
        found.ways.push(Way::Helper);
    }
    if CONFIG.emergency_access_allowed()
        && EmergencyAccess::find_all_confirmed_by_grantor_uuid(user, conn)
            .await
            .iter()
            .any(|contact| contact.atype == EmergencyAccessType::Takeover as i32)
    {
        found.ways.push(Way::LegacyContact);
    }

    // An MSP's staff are never recovered by an organization.
    let staff = MspStaff::is_staff_anywhere(user, conn).await;
    for member in Membership::find_accepted_and_confirmed_by_user(user, conn).await {
        if staff
            || is_msp_membership(&member.uuid, conn).await
            || !account_recovery_on(&member.org_uuid, mail, conn).await?
        {
            continue;
        }
        let name =
            async || Organization::find_by_uuid(&member.org_uuid, conn).await.map(|o| o.name).unwrap_or_default();
        if !another_can_reset(&member, conn).await? {
            if member.status == MembershipStatus::Confirmed as i32 {
                found.only_owner_of.push((member.org_uuid.clone(), name().await));
            }
            continue;
        }
        let enrolled = match &member.reset_password_key {
            Some(key) => check_recovery_key(&member.org_uuid, key, conn).await.is_ok(),
            None => false,
        };
        if !enrolled {
            continue;
        }
        if member.status == MembershipStatus::Confirmed as i32 {
            if !found.ways.contains(&Way::Organization) {
                found.ways.push(Way::Organization);
            }
        } else if found.waiting_for.is_none() {
            found.waiting_for = Some(name().await);
        }
    }
    Ok(found)
}

/// Whether the signed-in person has a way back in, and whether the vault page
/// reminds them they have none: until they have one or say "No thanks". As
/// Settings, "Getting back in", only for a session whose person proved who
/// they are (`SignInMethod::proved_who_they_are`): any other learns nothing
/// and is reminded of nothing.
#[get("/keykeeper/way-back")]
async fn get_way_back(headers: Headers, signed_in: SignInMethod, conn: DbConn) -> JsonResult {
    if !signed_in.proved_who_they_are() {
        return Ok(Json(json!({ "known": false, "none": false, "remind": false, "object": "keykeeperWayBack" })));
    }
    let user = &headers.user.uuid;
    let found = ways_back(user, CONFIG.mail_enabled(), &conn).await?;
    let remind = found.none() && !WayBackReminder::dismissed(user, &conn).await?;
    Ok(Json(way_back_json(&found, remind)))
}

fn way_back_json(found: &WaysBack, remind: bool) -> Value {
    json!({
        "known": true,
        "ways": found.ways.iter().map(|way| way.word()).collect::<Vec<_>>(),
        "strict": found.strict,
        "waitingFor": found.waiting_for,
        "onlyOwnerOf": found.only_owner_of.iter().map(|(id, name)| json!({ "id": id, "name": name })).collect::<Vec<_>>(),
        "none": found.none(),
        "remind": remind,
        "object": "keykeeperWayBack",
    })
}

/// What someone is told who uses "Recover account" on themselves, which
/// nobody may (organizations.rs, `recover_account`), and what their own row in
/// Members says: where to change a master password they know. Then, only to a
/// session whose person proved who they are (`proved`), the ways back in that
/// are really theirs if they forgot it, each only when it would work for them:
/// their recovery code or a recovery helper (not with Strict), someone else in
/// an organization who can recover them there, a legacy contact who can take
/// over, and a PassBundle app still signed in that can set a new one (not with
/// Strict), with how long the waits take. With two-step login on, its own
/// recovery code too. The one place both decide it. See DESIGN.md, "Nobody
/// recovers their own account".
pub(super) async fn own_recovery_refused(user: &User, proved: bool, conn: &DbConn) -> ApiResult<String> {
    let start =
        "You can't recover your own account. If you know your master password, change it in Settings, Security.";
    if !proved {
        return Ok(start.to_owned());
    }
    let mail = CONFIG.mail_enabled();
    let found = ways_back(&user.uuid, mail, conn).await?;
    // The recovery code's wait, which a new master password from an app that
    // still unlocks takes too (`path_hours`).
    let wait = waits_for(Waits::of(&user.uuid, conn).await?.taken(Utc::now().naive_utc()).code);
    let mut ways = Vec::new();
    if found.ways.contains(&Way::Code) && !found.strict {
        ways.push(format!("use your recovery code{wait}"));
    }
    if found.ways.contains(&Way::Helper) && !found.strict {
        ways.push("ask one of your recovery helpers".to_owned());
    }
    for (name, who) in others_who_recover(&user.uuid, mail, conn).await? {
        ways.push(format!("ask {who} of {name} to recover your account"));
    }
    if found.ways.contains(&Way::LegacyContact) {
        ways.push("ask your legacy contact to take over your account".to_owned());
    }
    if !found.strict && app_still_signed_in(user, conn).await? {
        ways.push(format!(
            "set a new one in a PassBundle app where you're still signed in, if it unlocks with your face, fingerprint, Windows Hello, or a PIN{wait}"
        ));
    }
    let forgot = match ways.as_slice() {
        [] => "nobody else can recover it for you".to_owned(),
        [one] => one.clone(),
        [rest @ .., last] => {
            let between = if ways.iter().any(|way| way.contains(',')) {
                "; "
            } else {
                ", "
            };
            format!("{}{between}or {last}", rest.join(between))
        }
    };
    let mut words = format!("{start} If you forgot it, {forgot}.");
    let two_step = TwoFactor::find_by_user(&user.uuid, conn).await.iter().any(|method| method.atype < 1000);
    if two_step && user.totp_recover.is_some() {
        words.push_str(
            " If you lost your two-step login method, sign out, then use your two-step recovery code when you sign in.",
        );
    }
    Ok(words)
}

/// ", which takes 3 days", for a wait of `hours`; nothing for none.
fn waits_for(hours: i32) -> String {
    match hours {
        ..=0 => String::new(),
        24 => ", which takes a day".to_owned(),
        hours if hours % 24 == 0 => format!(", which takes {} days", hours / 24),
        1 => ", which takes an hour".to_owned(),
        hours => format!(", which takes {hours} hours"),
    }
}

/// The organizations where someone else can recover this person's account
/// now, as `ways_back` counts them, with who can there, as
/// `check_reset_password_applicable_and_permissions` allows it: another owner
/// for an owner; for an admin, an owner, or another admin too; for anyone
/// else, an owner or an admin, where there is one.
async fn others_who_recover(user: &UserId, mail: bool, conn: &DbConn) -> ApiResult<Vec<(String, &'static str)>> {
    let mut found = Vec::new();
    if MspStaff::is_staff_anywhere(user, conn).await {
        return Ok(found);
    }
    for member in Membership::find_confirmed_by_user(user, conn).await {
        if is_msp_membership(&member.uuid, conn).await
            || !account_recovery_on(&member.org_uuid, mail, conn).await?
            || !another_can_reset(&member, conn).await?
        {
            continue;
        }
        let enrolled = match &member.reset_password_key {
            Some(key) => check_recovery_key(&member.org_uuid, key, conn).await.is_ok(),
            None => false,
        };
        if !enrolled {
            continue;
        }
        let mut admin = false;
        for other in Membership::find_confirmed_by_org(&member.org_uuid, conn).await? {
            if other.user_uuid != *user
                && other.atype == MembershipType::Admin as i32
                && !is_msp_membership(&other.uuid, conn).await
            {
                admin = true;
            }
        }
        let who = match (member.atype, admin) {
            (atype, _) if atype == MembershipType::Owner as i32 => "another owner",
            (atype, true) if atype == MembershipType::Admin as i32 => "an owner or another admin",
            (_, true) => "an owner or admin",
            (_, false) => "an owner",
        };
        let name = Organization::find_by_uuid(&member.org_uuid, conn).await.map(|o| o.name).unwrap_or_default();
        found.push((name, who));
    }
    Ok(found)
}

/// Whether one of PassBundle's apps (a phone's or a computer's, not a
/// browser's) still has a session of this person's and they have the signing
/// key a new master password from it needs (DESIGN.md, "A device that still
/// unlocks").
async fn app_still_signed_in(user: &User, conn: &DbConn) -> ApiResult<bool> {
    let signs = AccountRecovery::find(&user.uuid, conn).await?.is_some_and(|row| row.signing_key.is_some());
    if !signs {
        return Ok(false);
    }
    let apps = [
        DeviceType::Android as i32,
        DeviceType::Ios as i32,
        DeviceType::WindowsDesktop as i32,
        DeviceType::MacOsDesktop as i32,
        DeviceType::LinuxDesktop as i32,
    ];
    Ok(DeviceSession::signed_in(&user.uuid, Utc::now().naive_utc(), conn)
        .await?
        .iter()
        .any(|device| apps.contains(&device.atype)))
}

/// The words for someone's own row in Members, where "Recover account" is
/// off for them: the server's refusal of it, decided in the same place.
#[get("/keykeeper/own-recovery")]
async fn get_own_recovery(headers: Headers, signed_in: SignInMethod, conn: DbConn) -> JsonResult {
    let message = own_recovery_refused(&headers.user, signed_in.proved_who_they_are(), &conn).await?;
    Ok(Json(json!({ "message": message, "object": "keykeeperOwnRecovery" })))
}

/// "No thanks" to the reminder, on every device. Only from a session that is
/// shown it, so one another device approved can't quiet it for the person.
#[post("/keykeeper/way-back/dismiss")]
async fn dismiss_reminder(headers: Headers, signed_in: SignInMethod, conn: DbConn) -> JsonResult {
    if !signed_in.proved_who_they_are() {
        err!(PROVE_IT)
    }
    WayBackReminder::dismiss(&headers.user.uuid, Utc::now().naive_utc(), &conn).await?;
    Ok(Json(json!({ "remind": false })))
}

#[cfg(test)]
mod own_recovery_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        db::{
            DbPool,
            models::{EmergencyAccess, EmergencyAccessStatus, Msp, MspMembership, User},
        },
        keykeeper_hybrid::stand_in,
    };

    async fn person(name: &str, conn: &DbConn) -> User {
        let mut user = User::new(&format!("{name}-{}@example.test", crate::util::get_uuid()), None);
        user.create(conn).await.unwrap();
        user
    }

    /// A business whose policy enrolls everyone, or doesn't.
    async fn business(enrolls: bool, conn: &DbConn) -> Organization {
        let mut org = Organization::new("Harbor Dental".to_owned(), "ana@example.test", None, None);
        org.keykeeper_kem_public_key = Some(stand_in::public_key("harbor"));
        org.save(conn).await.unwrap();
        let mut policy = OrgPolicy::new(
            org.uuid.clone(),
            OrgPolicyType::ResetPassword,
            true,
            json!({ "autoEnrollEnabled": enrolls }).to_string(),
        );
        policy.save(conn).await.unwrap();
        org
    }

    async fn member(
        user: &User,
        org: &Organization,
        atype: MembershipType,
        status: MembershipStatus,
        enrolled: bool,
        conn: &DbConn,
    ) -> Membership {
        let mut member = Membership::new(user.uuid.clone(), org.uuid.clone(), None);
        member.atype = atype as i32;
        member.status = status as i32;
        member.reset_password_key =
            enrolled.then(|| stand_in::recovery_wrap(org.keykeeper_kem_public_key.as_ref().unwrap()));
        member.save(conn).await.unwrap();
        member
    }

    async fn of(user: &User, conn: &DbConn) -> WaysBack {
        ways_back(&user.uuid, true, conn).await.unwrap()
    }

    /// The only owner of a business with account recovery on has no way back,
    /// and hears which business; a second owner gives both of them one, once
    /// they're confirmed and not before.
    #[rocket::async_test]
    async fn a_lone_owner_has_none_until_a_second_owner_is_in() {
        use MembershipStatus::{Accepted, Confirmed};
        use MembershipType::Owner;
        let conn = DbPool::for_test().await;
        let (ana, ben) = (person("ana", &conn).await, person("ben", &conn).await);
        assert!(of(&ana, &conn).await.none());

        let org = business(true, &conn).await;
        member(&ana, &org, Owner, Confirmed, true, &conn).await;
        let found = of(&ana, &conn).await;
        assert!(found.none());
        assert_eq!(found.only_owner_of, [(org.uuid.clone(), "Harbor Dental".to_owned())]);

        let mut second = member(&ben, &org, Owner, Accepted, true, &conn).await;
        assert!(of(&ana, &conn).await.none());
        // He's waiting for Ana to let him in, so nothing reminds him.
        let waiting = of(&ben, &conn).await;
        assert_eq!((waiting.ways.len(), waiting.waiting_for.as_deref()), (0, Some("Harbor Dental")));
        assert!(!waiting.none());

        second.status = Confirmed as i32;
        second.save(&conn).await.unwrap();
        for owner in [&ana, &ben] {
            let found = of(owner, &conn).await;
            assert_eq!(found.ways, [Way::Organization]);
            assert!(found.only_owner_of.is_empty());
        }
    }

    /// An organization's owners and admins count only for someone they could
    /// really reset: enrolled, on a server that sends email, with the policy
    /// on.
    #[rocket::async_test]
    async fn account_recovery_counts_only_where_it_would_work() {
        use MembershipStatus::Confirmed;
        let conn = DbPool::for_test().await;
        let (ana, cy, dee) = (person("ana", &conn).await, person("cy", &conn).await, person("dee", &conn).await);
        let org = business(true, &conn).await;
        member(&ana, &org, MembershipType::Owner, Confirmed, true, &conn).await;
        member(&cy, &org, MembershipType::User, Confirmed, true, &conn).await;
        member(&dee, &org, MembershipType::User, Confirmed, false, &conn).await;
        assert_eq!(of(&cy, &conn).await.ways, [Way::Organization]);
        assert!(of(&dee, &conn).await.none());
        assert!(ways_back(&cy.uuid, false, &conn).await.unwrap().none());

        let mut policy = OrgPolicy::find_by_org_and_type(&org.uuid, OrgPolicyType::ResetPassword, &conn).await.unwrap();
        policy.enabled = false;
        policy.save(&conn).await.unwrap();
        let found = of(&cy, &conn).await;
        assert!(found.none());
        assert!(found.only_owner_of.is_empty());
        assert!(of(&ana, &conn).await.only_owner_of.is_empty());
    }

    /// An MSP's people can't reset a client's own owner, so they give the
    /// owner no way back; they give everyone else one.
    #[rocket::async_test]
    async fn an_msps_people_are_no_way_back_for_a_clients_owner() {
        use MembershipStatus::{Confirmed, Invited};
        let conn = DbPool::for_test().await;
        let (tech, ana, cy) = (person("tech", &conn).await, person("ana", &conn).await, person("cy", &conn).await);
        let org = business(true, &conn).await;
        let msp = Msp::new("Northwind IT".to_owned());
        msp.insert(&conn).await.unwrap();
        let theirs = member(&tech, &org, MembershipType::Owner, Confirmed, false, &conn).await;
        MspMembership::new(theirs.uuid.clone(), msp.uuid.clone()).insert(&conn).await.unwrap();

        let owner = member(&ana, &org, MembershipType::Owner, Invited, false, &conn).await;
        let regular = member(&cy, &org, MembershipType::User, Invited, false, &conn).await;
        assert!(!invitation_gives_one_where(true, &owner, &conn).await.unwrap());
        assert!(invitation_gives_one_where(true, &regular, &conn).await.unwrap());
        assert!(!invitation_gives_one_where(false, &regular, &conn).await.unwrap());
        // Their own place in the client is no way back for them either.
        assert!(of(&tech, &conn).await.only_owner_of.is_empty());
    }

    /// An invitation to a business that lets people enroll themselves gives
    /// none by itself.
    #[rocket::async_test]
    async fn an_invitation_gives_one_only_where_joining_enrolls() {
        use MembershipStatus::{Confirmed, Invited};
        let conn = DbPool::for_test().await;
        for enrolls in [true, false] {
            let (ana, cy) = (person("ana", &conn).await, person("cy", &conn).await);
            let org = business(enrolls, &conn).await;
            member(&ana, &org, MembershipType::Owner, Confirmed, true, &conn).await;
            // A second owner's invitation is as a regular member's.
            for atype in [MembershipType::User, MembershipType::Owner] {
                let place = member(&cy, &org, atype, Invited, false, &conn).await;
                assert_eq!(invitation_gives_one_where(true, &place, &conn).await.unwrap(), enrolls);
                place.delete(&conn).await.unwrap();
            }
        }
    }

    /// A recovery code or a legacy contact who can take over ends the
    /// reminder; so does "No thanks", for that person only.
    #[rocket::async_test]
    async fn the_reminder_ends_with_a_way_back_or_no_thanks() {
        let conn = DbPool::for_test().await;
        let (ana, ben, cy) = (person("ana", &conn).await, person("ben", &conn).await, person("cy", &conn).await);
        let now = Utc::now().naive_utc();

        let bytes = |n: usize| data_encoding::BASE64.encode(&vec![7u8; n]);
        let wrap = format!("2.{}|{}|{}", bytes(16), bytes(80), bytes(32));
        RecoveryCode::new(&ana.uuid, &bytes(32), &wrap, now).expect("a code").save(&conn).await.unwrap();
        assert_eq!(of(&ana, &conn).await.ways, [Way::Code]);

        let mut contact = EmergencyAccess::new(
            ben.uuid.clone(),
            ana.email.clone(),
            EmergencyAccessStatus::Confirmed as i32,
            EmergencyAccessType::View as i32,
            7,
        );
        contact.save(&conn).await.unwrap();
        assert!(of(&ben, &conn).await.none(), "one who can only look can't reset anything");
        contact.atype = EmergencyAccessType::Takeover as i32;
        contact.save(&conn).await.unwrap();
        assert_eq!(of(&ben, &conn).await.ways, [Way::LegacyContact]);

        assert!(!WayBackReminder::dismissed(&cy.uuid, &conn).await.unwrap());
        for _ in 0..2 {
            WayBackReminder::dismiss(&cy.uuid, now, &conn).await.unwrap();
        }
        assert!(WayBackReminder::dismissed(&cy.uuid, &conn).await.unwrap());
        assert!(!WayBackReminder::dismissed(&ben.uuid, &conn).await.unwrap());
    }
}
