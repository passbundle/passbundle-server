// Keykeeper: a device asks to be let in by another one's approval, and waits,
// while the person is held back to setting up two-step login (DESIGN.md,
// "Straight to set-up"). A request nobody has answered yet still waits once
// they have set it up, as it was, so they can approve it then; anything else
// that ends a device takes its requests along. Through the whole server, on
// both databases.

use super::{
    method_taken::reset,
    who_goes_on::{goes_on, is_over, next_code},
    *,
};
use crate::{
    api::core::keykeeper_device_approval::stand_in::approval, db::models::AUTH_REQUEST_LIFETIME, keykeeper_hybrid,
};

const ACCESS_CODE: &str = "the-access-code";

/// A sign-in one of Nora's devices asked for, from its own address.
struct Asked {
    path: String,
    device: &'static str,
    device_type: u8,
    from: std::net::SocketAddr,
    key: String,
}

impl Asked {
    async fn by(server: &Client, nora: &User, device: &'static str, device_type: u8) -> Self {
        let (from, key) = (address(), keykeeper_hybrid::stand_in::public_key(device));
        let body = json!({
            "accessCode": ACCESS_CODE,
            "deviceIdentifier": device,
            "email": nora.email,
            "publicKey": key,
            "type": 0,
        });
        let request = server
            .post("/api/auth-requests")
            .remote(from)
            .header(Header::new("Device-Type", device_type.to_string()))
            .json(&body);
        let answer = request.dispatch().await;
        let status = answer.status().code;
        let answer: Value = answer.into_json().await.unwrap_or_default();
        assert_eq!(status, 200, "{answer}");
        Self {
            path: format!("/api/auth-requests/{}", answer["id"].as_str().unwrap()),
            device,
            device_type,
            from,
            key,
        }
    }

    fn id(&self) -> String {
        self.path.rsplit('/').next().unwrap().to_owned()
    }

    /// Every column of its row.
    async fn row(&self, conn: &DbConn) -> Option<Value> {
        AuthRequest::find_by_uuid(&self.id().into(), conn).await.map(|row| json!(row))
    }

    /// `session`, on the device `by`, approves it.
    async fn approved(&self, server: &Client, session: &Session, by: &str) -> (u16, Value) {
        let body = json!({ "deviceIdentifier": by, "key": approval(&self.key), "requestApproved": true });
        asked(server, Method::Put, &self.path, &session.access, Some(body)).await
    }

    /// The device signs in with it, with `more`.
    async fn signs_in(&self, server: &Client, nora: &User, more: &str) -> (u16, Value) {
        self.signs_in_from(server, nora, ACCESS_CODE, self.from, more).await
    }

    async fn signs_in_from(
        &self,
        server: &Client,
        nora: &User,
        access_code: &str,
        from: std::net::SocketAddr,
        more: &str,
    ) -> (u16, Value) {
        let more = format!("&authRequest={}{more}", self.id());
        token_from(server, password_form(nora, access_code, self.device, self.device_type, &more), from).await
    }

    /// 15 minutes go by: it was made that much earlier.
    async fn ages(&self, conn: &DbConn) {
        let id = self.id();
        let made = AuthRequest::find_by_uuid(&id.clone().into(), conn).await.unwrap().creation_date;
        conn.run(move |conn| {
            diesel::update(auth_requests::table.filter(auth_requests::uuid.eq(id)))
                .set(auth_requests::creation_date.eq(made - AUTH_REQUEST_LIFETIME))
                .execute(conn)
        })
        .await
        .unwrap();
    }
}

fn with_code(code: &str) -> String {
    format!("&twoFactorProvider=0&twoFactorToken={code}")
}

/// Nora has her web vault open in two browsers when the rule comes on, both
/// held back, and the second asks to be let in by the first. Nobody can approve
/// that yet. She sets two-step login up in the first: the second one's session
/// is over, but what it asked for still waits, as it was. She approves it, and
/// it signs in only with the new method's code: not without one, not with a
/// token from when that browser was remembered, and with the code only from the
/// address that asked, with the access code it asked with.
async fn approved_once_it_is_set_up(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let harbor = Harbor::set_up(&conn).await;
    let server = server(&pool).await;
    let here = signed_in_on(&server, &harbor.nora, LAPTOP, 10, &conn).await;
    let second = signed_in_on(&server, &harbor.nora, PHONE, 10, &conn).await;
    harbor.requires_it(&conn).await;
    let remembered = remembered_on(&harbor.nora, PHONE, &conn).await;
    let request = Asked::by(&server, &harbor.nora, PHONE, 10).await;
    let waiting = request.row(&conn).await.unwrap();
    let (status, answer) = request.approved(&server, &here, LAPTOP).await;
    assert_eq!((status, answer["message"].as_str()), (REFUSED.code, Some(WORDS)));

    let (_, key) = sets_up(&server, &here.access).await;
    is_over(&server, &second, "the browser that asked").await;
    assert_eq!(request.row(&conn).await, Some(waiting.clone()), "it waits as it was");
    let (status, answer) = request.approved(&server, &here, LAPTOP).await;
    assert_eq!(status, 200, "{answer}");
    let approved = request.row(&conn).await.unwrap();
    for column in ["creation_date", "access_code", "public_key", "request_ip", "request_device_identifier"] {
        assert_eq!(approved[column], waiting[column], "{column}");
    }

    let skips = format!("&twoFactorProvider=5&twoFactorToken={remembered}");
    for (what, more) in [("without a code", ""), ("remembered from before", &skips)] {
        let (status, answer) = request.signs_in(&server, &harbor.nora, more).await;
        assert_eq!((status, &answer["TwoFactorProviders"]), (400, &json!(["0"])), "{what}: {answer}");
    }
    let more = with_code(&next_code(&key));
    for (what, access_code, from) in
        [("another address", ACCESS_CODE, address()), ("another access code", "another-access-code", request.from)]
    {
        let (status, answer) = request.signs_in_from(&server, &harbor.nora, access_code, from, &more).await;
        assert_eq!((status, &answer["access_token"]), (400, &Value::Null), "{what}: {answer}");
    }
    let signed_in = Session::of(&request.signs_in(&server, &harbor.nora, &more).await);
    goes_on(&server, &signed_in, "with the new method's code").await;
    goes_on(&server, &here, "where it was set up").await;
}

crate::on_each_database!(approved_after, 6, approved_once_it_is_set_up);

/// The second browser was approved before the rule came on, and hasn't signed
/// in with that yet when Nora finishes setting two-step login up: the approval
/// is gone, and her new code doesn't bring it back.
async fn approved_before_it_was_set_up(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let harbor = Harbor::set_up(&conn).await;
    let server = server(&pool).await;
    let here = signed_in_on(&server, &harbor.nora, LAPTOP, 10, &conn).await;
    signed_in_on(&server, &harbor.nora, PHONE, 10, &conn).await;
    let request = Asked::by(&server, &harbor.nora, PHONE, 10).await;
    let (status, answer) = request.approved(&server, &here, LAPTOP).await;
    assert_eq!(status, 200, "{answer}");
    harbor.requires_it(&conn).await;
    assert_eq!(request.row(&conn).await.unwrap()["approved"], true, "still there while she's held back");

    let (_, key) = sets_up(&server, &here.access).await;
    assert_eq!(request.row(&conn).await, None);
    let (status, answer) = request.signs_in(&server, &harbor.nora, &with_code(&next_code(&key))).await;
    assert_eq!((status, &answer["access_token"]), (400, &Value::Null), "{answer}");
}

crate::on_each_database!(approved_before, 6, approved_before_it_was_set_up);

/// A request that outlived set-up still ends 15 minutes after it was made:
/// it's too late to approve it, and to sign in with an approval given in time.
async fn past_its_15_minutes(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let harbor = Harbor::set_up(&conn).await;
    let server = server(&pool).await;
    let here = signed_in_on(&server, &harbor.nora, LAPTOP, 10, &conn).await;
    for device in [PHONE, NEW] {
        signed_in_on(&server, &harbor.nora, device, 10, &conn).await;
    }
    harbor.requires_it(&conn).await;
    let late = Asked::by(&server, &harbor.nora, PHONE, 10).await;
    let in_time = Asked::by(&server, &harbor.nora, NEW, 10).await;
    let (_, key) = sets_up(&server, &here.access).await;

    late.ages(&conn).await;
    let (status, answer) = late.approved(&server, &here, LAPTOP).await;
    assert_eq!(
        (status, answer["message"].as_str()),
        (404, Some("This sign-in request has expired or was answered")),
        "{answer}"
    );
    assert_eq!(late.row(&conn).await.unwrap()["approved"], Value::Null);

    let (status, answer) = in_time.approved(&server, &here, LAPTOP).await;
    assert_eq!(status, 200, "{answer}");
    in_time.ages(&conn).await;
    let (status, answer) = in_time.signs_in(&server, &harbor.nora, &with_code(&next_code(&key))).await;
    assert_eq!((status, &answer["access_token"]), (400, &Value::Null), "{answer}");
}

crate::on_each_database!(past_its_time, 6, past_its_15_minutes);

/// Anything else that ends a device takes along what it asked for, answered or
/// not: signing it out by hand, the rule coming on for a device that isn't held
/// back, and an owner's reset of someone who is.
async fn it_goes_with_its_device_otherwise(pool: DbPool) {
    let conn = pool.get().await.unwrap();
    let harbor = Harbor::set_up(&conn).await;
    let server = server(&pool).await;
    let here = signed_in_on(&server, &harbor.nora, LAPTOP, 10, &conn).await;
    signed_in_on(&server, &harbor.nora, PHONE, 10, &conn).await;
    let request = Asked::by(&server, &harbor.nora, PHONE, 10).await;
    let sign_out = format!("/api/keykeeper/sign-ins/{PHONE}/sign-out");
    let (status, answer) = asked(&server, Method::Post, &sign_out, &here.access, None).await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(request.row(&conn).await, None, "signed out by hand");

    signed_in_on(&server, &harbor.nora, PHONE, 10, &conn).await;
    signed_in_on(&server, &harbor.nora, EXTENSION, 2, &conn).await;
    let extension = Asked::by(&server, &harbor.nora, EXTENSION, 2).await;
    harbor.requires_it(&conn).await;
    assert_eq!(extension.row(&conn).await, None, "the rule came on");

    let held = Asked::by(&server, &harbor.nora, PHONE, 10).await;
    assert!(held.row(&conn).await.is_some());
    let watch = Watch::user(&harbor.nora.uuid, &conn).await.unwrap();
    reset(&harbor.nora, &conn).await;
    watch.settle_reset(&conn).await.unwrap();
    assert_eq!(held.row(&conn).await, None, "an owner's reset");
}

crate::on_each_database!(goes_otherwise, 6, it_goes_with_its_device_otherwise);
