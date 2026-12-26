// Keykeeper: what an emailed invitation is, for the page its link opens: from
// the server's operator, to make an account here and nothing more, or from an
// organization, to join it. The server reads its own signed token, so nothing
// else in the link, which anyone can edit, decides what the page says or
// whether the sign-up offers a recovery code. See DESIGN.md, "An invitation
// from the server's operator", in the meta repo.

use rocket::{Route, serde::json::Json};
use serde_json::Value;

use super::{
    accounts::live_invitation,
    keykeeper_family_link::is_family,
    keykeeper_way_back::{invitation_gives_one, strict_for_invited},
};
use crate::{
    CONFIG,
    api::{ApiResult, EmptyResult, JsonResult, identity::try_again},
    auth::{ClientIp, InviteJwtClaims, decode_invite},
    db::{
        DbConn,
        models::{Membership, MembershipType, Organization, User},
    },
};

pub fn routes() -> Vec<Route> {
    routes![about]
}

const NOT_WAITING: &str = "This invitation ended or was canceled. Ask whoever sent it for a new one.";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AboutData {
    token: String,
}

/// What this server signed the link's token for. Only for someone who has the
/// link, and only while its invitation waits: one that ended or was canceled
/// gets one refusal, whichever it was. While the database can't say, it's
/// "try again later" (503), which the page doesn't take for an invitation
/// that ended.
#[post("/keykeeper/invitations/about", data = "<data>")]
async fn about(data: Json<AboutData>, ip: ClientIp, conn: DbConn) -> JsonResult {
    crate::ratelimit::check_limit_unauthenticated(&ip.ip)?;
    let Ok(claims) = decode_invite(&data.token) else {
        err!(NOT_WAITING)
    };
    Ok(Json(what_it_is(&claims, &conn).await.map_err(try_again)?))
}

/// The same, for what else an invitation gives before anyone signs in: an
/// organization's policies (organizations.rs, `list_policies_token`).
pub async fn refuse_unless_waiting(claims: &InviteJwtClaims, conn: &DbConn) -> EmptyResult {
    what_it_is(claims, conn).await.map(drop).map_err(try_again)
}

async fn what_it_is(claims: &InviteJwtClaims, conn: &DbConn) -> ApiResult<Value> {
    let Some(user) = User::try_find_by_uuid(&claims.sub, conn).await?.filter(|user| user.email == claims.email) else {
        err!(NOT_WAITING)
    };
    let has_account = !user.password_hash.is_empty();
    if claims.is_the_operators() {
        // Used, it only says so: the account it made is there.
        return Ok(json!({
            "kind": "server",
            "from": CONFIG.invitation_org_name(),
            "email": claims.email,
            // What the sign-up sends with the token.
            "organizationId": claims.org_id,
            "memberId": claims.member_id,
            "hasAccount": has_account,
            // Where everyone signs in with single sign-on, there's no sign-up.
            "signInWith": (CONFIG.sso_enabled() && CONFIG.sso_only()).then(|| claims.org_id.to_string()),
            "recoverySteps": true,
            "resetBy": null,
            "strict": false,
            "object": "keykeeperInvitation",
        }));
    }
    if let Err(err) = live_invitation(claims, conn).await {
        if err.is_database() {
            return Err(err);
        }
        err!(NOT_WAITING)
    }
    let (Some(member), Some(org)) = (
        Membership::try_find_by_uuid_and_org(&claims.member_id, &claims.org_id, conn).await?,
        Organization::try_find_by_uuid(&claims.org_id, conn).await?,
    ) else {
        err!(NOT_WAITING)
    };
    Ok(json!({
        "kind": "organization",
        "from": org.name,
        "email": claims.email,
        "organizationId": claims.org_id,
        "memberId": claims.member_id,
        "hasAccount": has_account,
        "signInWith": (CONFIG.sso_enabled() && CONFIG.sso_only()).then(|| claims.org_id.to_string()),
        // A family's people have personal accounts.
        "recoverySteps": is_family(&org.uuid, conn).await?,
        // Who could reset their master password, once they're confirmed.
        "resetBy": invitation_gives_one(&member, conn).await?.then_some(if member.atype == MembershipType::Owner as i32 {
            "owners"
        } else {
            "ownersAndAdmins"
        }),
        "strict": strict_for_invited(&member, conn).await?,
        "object": "keykeeperInvitation",
    }))
}

#[cfg(test)]
mod tests {
    use super::{super::organizations::list_policies_token, *};
    use crate::{
        api::admin::FAKE_ADMIN_UUID,
        auth::{encode_jwt, generate_invite_claims, signing_key_for_tests},
        db::{
            DbPool,
            models::{
                Credentials, FAMILY_PRESET, MembershipId, MembershipStatus, OrgPolicy, OrgPolicyType, OrgSetup,
                OrganizationId, UserId,
            },
        },
    };

    async fn invited(email: &str, conn: &DbConn) -> User {
        let mut user = User::new(email, None);
        user.create(conn).await.unwrap();
        user
    }

    fn token(user: &User, org: &str, member: &str, hours: i64) -> String {
        let claims = generate_invite_claims(
            user.uuid.clone(),
            user.email.clone(),
            OrganizationId::from(org.to_owned()),
            MembershipId::from(member.to_owned()),
            None,
            hours,
        )
        .unwrap();
        encode_jwt(&claims)
    }

    async fn ask(token: String, pool: &DbPool) -> JsonResult {
        let ip = ClientIp {
            ip: "192.0.2.40".parse().unwrap(),
        };
        about(
            Json(AboutData {
                token,
            }),
            ip,
            pool.get().await.unwrap(),
        )
        .await
    }

    fn refusal(answer: JsonResult) -> String {
        answer.unwrap_err().message().to_owned()
    }

    /// The operator's invitation is one by the member id this server signed:
    /// whatever its organization id, as it is with single sign-on and without.
    #[rocket::async_test]
    async fn the_operators_invitation_is_told_from_an_organizations() {
        signing_key_for_tests();
        let pool = DbPool::for_test_pool_of(2);
        let conn = pool.get().await.unwrap();

        let dana = invited("dana-about@example.test", &conn).await;
        for org in [FAKE_ADMIN_UUID, crate::sso::FAKE_SSO_IDENTIFIER] {
            let said = ask(token(&dana, org, FAKE_ADMIN_UUID, 120), &pool).await.unwrap().0;
            assert_eq!(said["kind"], "server");
            assert_eq!(said["from"], "PassBundle");
            assert_eq!(said["email"], "dana-about@example.test");
            assert_eq!(said["recoverySteps"], true);
            assert_eq!(said["resetBy"], Value::Null);
            assert_eq!((&said["organizationId"], &said["memberId"]), (&json!(org), &json!(FAKE_ADMIN_UUID)));
            assert_eq!(said["hasAccount"], false);
            assert_eq!(said["signInWith"], Value::Null);
        }

        // An organization's, with no account recovery.
        let org = Organization::new("Harbor Dental".to_owned(), "ana@example.test", None, None);
        org.save(&conn).await.unwrap();
        let mut member = Membership::new(dana.uuid.clone(), org.uuid.clone(), None);
        member.status = MembershipStatus::Invited as i32;
        member.save(&conn).await.unwrap();
        let link = token(&dana, &org.uuid, &member.uuid, 120);
        let said = ask(link.clone(), &pool).await.unwrap().0;
        assert_eq!((&said["kind"], &said["from"]), (&json!("organization"), &json!("Harbor Dental")));
        assert_eq!((&said["recoverySteps"], &said["resetBy"]), (&json!(false), &Value::Null));
        assert_eq!((&said["organizationId"], &said["memberId"]), (&json!(org.uuid), &json!(member.uuid)));

        // A family's people have personal accounts, so theirs has the steps.
        let family = OrgSetup::new(org.uuid.clone(), Some(FAMILY_PRESET.to_owned()), None, false).unwrap();
        family.insert(&conn).await.unwrap();
        assert_eq!(ask(link.clone(), &pool).await.unwrap().0["recoverySteps"], true);

        // Canceled, it's nothing.
        member.delete(&conn).await.unwrap();
        assert_eq!(refusal(ask(link, &pool).await), NOT_WAITING);
    }

    /// An invitation the database can't look up hasn't ended: the page would
    /// tell someone to ask for a new one. It's "try again later", from the
    /// first read to the last, for the operator's too, and the same link works
    /// once the database can say.
    async fn an_invitation_that_cant_be_read_hasnt_ended(pool: DbPool) {
        signing_key_for_tests();
        let conn = pool.get().await.unwrap();
        let theo = invited("theo-about@example.test", &conn).await;
        let org = Organization::new("Harbor Print Co".to_owned(), "maria@example.test", None, None);
        org.save(&conn).await.unwrap();
        let mut member = Membership::new(theo.uuid.clone(), org.uuid.clone(), None);
        member.status = MembershipStatus::Invited as i32;
        member.save(&conn).await.unwrap();
        let link = token(&theo, &org.uuid, &member.uuid, 120);
        let operators = token(&theo, FAKE_ADMIN_UUID, FAKE_ADMIN_UUID, 120);
        assert_eq!(ask(link.clone(), &pool).await.unwrap().0["from"], "Harbor Print Co");

        for (table, link) in [
            ("users", &link),
            ("users", &operators),
            ("users_organizations", &link),
            ("organizations", &link),
            ("org_policies", &link),
        ] {
            let rename = async |from: &str, to: &str| {
                let sql = format!("ALTER TABLE {from} RENAME TO {to}");
                conn.run(move |conn| diesel::RunQueryDsl::execute(diesel::sql_query(sql), conn)).await.unwrap();
            };
            rename(table, "away").await;
            let answer = ask(link.clone(), &pool).await.unwrap_err();
            rename("away", table).await;
            assert_eq!(answer.status_code(), 503, "{table}: {}", answer.message());
            assert_ne!(answer.message(), NOT_WAITING, "{table}");
            assert_eq!(ask(link.clone(), &pool).await.unwrap().0["email"], "theo-about@example.test", "{table}");
        }
    }

    crate::on_each_database!(unreadable_invitation, 2, an_invitation_that_cant_be_read_hasnt_ended);

    /// An organization's policies go to someone with its invitation only while
    /// it waits: not once they've joined, are out again, or it was canceled,
    /// nor by a link for another address. While the database can't say, it's
    /// "try again later".
    async fn an_organizations_policies_go_with_an_invitation_that_waits(pool: DbPool) {
        signing_key_for_tests();
        let conn = pool.get().await.unwrap();
        let theo = invited("theo-policies@example.test", &conn).await;
        let org = Organization::new("Harbor Print Co".to_owned(), "maria@example.test", None, None);
        org.save(&conn).await.unwrap();
        let rule = r#"{"minLength":16}"#.to_owned();
        OrgPolicy::new(org.uuid.clone(), OrgPolicyType::MasterPassword, true, rule).save(&conn).await.unwrap();
        let mut member = Membership::new(theo.uuid.clone(), org.uuid.clone(), None);
        member.status = MembershipStatus::Invited as i32;
        member.save(&conn).await.unwrap();
        let link = token(&theo, &org.uuid, &member.uuid, 120);
        let policies = async |link: &str| list_policies_token(org.uuid.clone(), link, pool.get().await.unwrap()).await;

        let said = policies(&link).await.unwrap().0;
        assert_eq!((said["data"].as_array().unwrap().len(), &said["data"][0]["data"]["minLength"]), (1, &json!(16)));

        let rename = async |from: &str, to: &str| {
            let sql = format!("ALTER TABLE {from} RENAME TO {to}");
            conn.run(move |conn| diesel::RunQueryDsl::execute(diesel::sql_query(sql), conn)).await.unwrap();
        };
        for table in ["users", "users_organizations", "organizations"] {
            rename(table, "away").await;
            let answer = policies(&link).await.unwrap_err();
            rename("away", table).await;
            assert_eq!(answer.status_code(), 503, "{table}: {}", answer.message());
        }

        let mut elsewhere = User::find_by_uuid(&theo.uuid, &conn).await.unwrap();
        elsewhere.email = "theo-before@example.test".to_owned();
        assert_eq!(refusal(policies(&token(&elsewhere, &org.uuid, &member.uuid, 120)).await), NOT_WAITING);
        for status in [MembershipStatus::Accepted, MembershipStatus::Confirmed, MembershipStatus::Revoked] {
            member.status = status as i32;
            member.save(&conn).await.unwrap();
            assert_eq!(refusal(policies(&link).await), NOT_WAITING, "{}", member.status);
        }
        member.status = MembershipStatus::Invited as i32;
        member.save(&conn).await.unwrap();
        assert!(policies(&link).await.is_ok());
        member.delete(&conn).await.unwrap();
        assert_eq!(refusal(policies(&link).await), NOT_WAITING);
    }

    crate::on_each_database!(policies, 2, an_organizations_policies_go_with_an_invitation_that_waits);

    /// Used, the operator's invitation says the account is there; ended,
    /// canceled, edited, or for another account, it says only that.
    #[rocket::async_test]
    async fn an_invitation_that_isnt_waiting_says_only_that() {
        signing_key_for_tests();
        let pool = DbPool::for_test_pool_of(2);
        let conn = pool.get().await.unwrap();

        let ben = invited("ben-about@example.test", &conn).await;
        let link = token(&ben, FAKE_ADMIN_UUID, FAKE_ADMIN_UUID, 120);
        let mut ben = User::find_by_uuid(&ben.uuid, &conn).await.unwrap();
        let read = Credentials::of(&ben);
        ben.set_password("hash", Some("2.key".to_owned()), false, None, &conn).await.unwrap();
        ben.save_from(&read, &conn).await.unwrap();
        assert_eq!(ask(link.clone(), &pool).await.unwrap().0["hasAccount"], true);

        let ended = token(&ben, FAKE_ADMIN_UUID, FAKE_ADMIN_UUID, -2);
        assert_eq!(refusal(ask(ended, &pool).await), NOT_WAITING);
        let (head, rest) = link.split_once('.').unwrap();
        let (_, signature) = rest.split_once('.').unwrap();
        let other = token(&invited("cy-about@example.test", &conn).await, FAKE_ADMIN_UUID, FAKE_ADMIN_UUID, 120);
        let edited = format!("{head}.{}.{signature}", other.split('.').nth(1).unwrap());
        assert_eq!(refusal(ask(edited, &pool).await), NOT_WAITING);
        assert_eq!(refusal(ask("not-a-token".to_owned(), &pool).await), NOT_WAITING);

        let mut gone = User::new("gone-about@example.test", None);
        gone.uuid = UserId::from(crate::util::get_uuid());
        assert_eq!(refusal(ask(token(&gone, FAKE_ADMIN_UUID, FAKE_ADMIN_UUID, 120), &pool).await), NOT_WAITING);
    }
}
