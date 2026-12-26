use std::{
    net::IpAddr,
    sync::{Arc, LazyLock},
    time::{Duration, Instant},
};

use chrono::{NaiveDateTime, Utc};
use rmpv::Value;
use rocket::{Route, futures::StreamExt};
use rocket_ws::{Message, WebSocket};
use tokio::sync::mpsc::Sender;

use crate::{
    CONFIG, Error,
    auth::{ClientIp, WsAccessTokenHeader},
    db::{
        DbConn,
        models::{
            AuthRequestId, Cipher, CollectionId, Device, DeviceId, Folder, PushId, Send as DbSend, User, UserId,
            keykeeper_recovery_sign_ins::HeldSessions,
        },
    },
};

use super::{
    push::push_auth_request, push::push_auth_response, push_cipher_update, push_folder_update, push_logout,
    push_send_update, push_user_update,
};

pub static WS_USERS: LazyLock<Arc<WebSocketUsers>> = LazyLock::new(|| {
    Arc::new(WebSocketUsers {
        map: Arc::new(dashmap::DashMap::new()),
    })
});

pub static WS_ANONYMOUS_SUBSCRIPTIONS: LazyLock<Arc<AnonymousWebSocketSubscriptions>> = LazyLock::new(|| {
    Arc::new(AnonymousWebSocketSubscriptions {
        map: Arc::new(dashmap::DashMap::new()),
        connections: Arc::new(dashmap::DashMap::new()),
    })
});

/// Keykeeper: the accounts whose open apps are about to be told to look
/// (`tell_soon`).
static ABOUT_TO_BE_TOLD: LazyLock<dashmap::DashSet<UserId>> = LazyLock::new(dashmap::DashSet::new);

/// Keykeeper: how long `tell_soon` waits for more to say.
const TELL_SOON: Duration = Duration::from_secs(1);

/// The anonymous hub needs no authentication, so bound how much a single client can hold open.
/// One connection is needed per pending login request, several at once are only expected behind NAT.
const MAX_ANONYMOUS_CONNECTIONS_PER_IP: u32 = 25;

/// How often a Ping is sent to the client.
const WS_PING_INTERVAL: Duration = Duration::from_secs(15);

/// Close the connection if nothing, not even a Pong, was received from the client for this long.
/// Otherwise half-open connections (client gone without a FIN, e.g. behind a proxy or NAT) are kept forever.
/// Same as the default `ClientTimeoutInterval` of ASP.NET Core SignalR, which the official server uses.
const WS_CLIENT_TIMEOUT: Duration = Duration::from_secs(30);

static NOTIFICATIONS_DISABLED: LazyLock<bool> = LazyLock::new(|| !CONFIG.enable_websocket() && !CONFIG.push_enabled());

pub fn routes() -> Vec<Route> {
    if CONFIG.enable_websocket() {
        routes![websockets_hub, anonymous_websockets_hub]
    } else {
        info!("WebSocket are disabled, realtime sync functionality will not work!");
        routes![]
    }
}

#[derive(FromForm, Debug)]
struct WsAccessToken {
    access_token: Option<String>,
}

struct WSEntryMapGuard {
    users: Arc<WebSocketUsers>,
    user_uuid: UserId,
    entry_uuid: uuid::Uuid,
    addr: IpAddr,
}

impl WSEntryMapGuard {
    fn new(users: Arc<WebSocketUsers>, user_uuid: UserId, entry_uuid: uuid::Uuid, addr: IpAddr) -> Self {
        Self {
            users,
            user_uuid,
            entry_uuid,
            addr,
        }
    }
}

impl Drop for WSEntryMapGuard {
    fn drop(&mut self) {
        info!("Closing WS connection from {}", self.addr);
        if let Some(mut entry) = self.users.map.get_mut(self.user_uuid.as_ref()) {
            entry.retain(|(uuid, _, _)| uuid != &self.entry_uuid);
        }
    }
}

struct WSAnonymousEntryMapGuard {
    subscriptions: Arc<AnonymousWebSocketSubscriptions>,
    token: String,
    entry_uuid: uuid::Uuid,
    addr: IpAddr,
}

impl WSAnonymousEntryMapGuard {
    fn new(
        subscriptions: Arc<AnonymousWebSocketSubscriptions>,
        token: String,
        entry_uuid: uuid::Uuid,
        addr: IpAddr,
    ) -> Self {
        Self {
            subscriptions,
            token,
            entry_uuid,
            addr,
        }
    }
}

impl Drop for WSAnonymousEntryMapGuard {
    fn drop(&mut self) {
        info!("Closing WS connection from {}", self.addr);
        if let Some(mut entry) = self.subscriptions.map.get_mut(&self.token) {
            entry.retain(|(uuid, _)| uuid != &self.entry_uuid);
        }
        self.subscriptions.map.remove_if(&self.token, |_, senders| senders.is_empty());
        self.subscriptions.release(self.addr);
    }
}

#[expect(tail_expr_drop_order)]
#[get("/hub?<data..>")]
async fn websockets_hub<'r>(
    ws: WebSocket,
    data: WsAccessToken,
    ip: ClientIp,
    header_token: WsAccessTokenHeader,
    conn: DbConn,
) -> Result<rocket_ws::Stream!['r], Error> {
    info!("Accepting Rocket WS connection from {}", ip.ip);

    let token = if let Some(token) = data.access_token {
        token
    } else if let Some(token) = header_token.access_token {
        token
    } else {
        err_code!("Invalid claim", 401)
    };

    let Ok(claims) = crate::auth::decode_login(&token) else {
        err_code!("Invalid token", 401)
    };
    // Keykeeper: only a session that still is one, as every other route
    // takes it (auth.rs, `Headers`): its device not signed out since, and the
    // account's sessions not ended. 503 when the database can't say.
    match crate::auth::session_goes_on(&claims, &conn).await {
        Ok(true) => {}
        Ok(false) => err_code!("Invalid token", 401),
        Err(e) => return Err(e.with_msg(crate::auth::NOT_NOW).with_code(503)),
    }
    // Keykeeper: nor for someone held back, until they've done the one thing
    // first (keykeeper_hold).
    match crate::api::core::keykeeper_hold::of(&claims.sub, &conn).await {
        Ok(None) => {}
        Ok(Some(hold)) => err_code!(hold.words(), crate::api::core::keykeeper_hold::REFUSED.code),
        Err(e) => return Err(e.with_msg(crate::auth::NOT_NOW).with_code(503)),
    }

    let (mut rx, guard) = {
        let users = Arc::clone(&WS_USERS);

        // Add a channel to send messages to this client to the map
        let entry_uuid = uuid::Uuid::new_v4();
        let (tx, rx) = tokio::sync::mpsc::channel::<Message>(100);
        users.map.entry(claims.sub.to_string()).or_default().push((entry_uuid, claims.device.clone(), tx));

        // Once the guard goes out of scope, the connection will have been closed and the entry will be deleted from the map
        (rx, WSEntryMapGuard::new(users, claims.sub, entry_uuid, ip.ip))
    };

    Ok({
        rocket_ws::Stream! { ws => {
            let mut ws = ws;
            let _guard = guard;
            let mut interval = tokio::time::interval(WS_PING_INTERVAL);
            let mut last_received = Instant::now();
            loop {
                tokio::select! {
                    res = ws.next() =>  {
                        match res {
                            Some(Ok(message)) => {
                                // Any message, including a Pong, means the client is still there
                                last_received = Instant::now();

                                match message {
                                    // Respond to any pings
                                    Message::Ping(ping) => yield Message::Pong(ping),
                                    Message::Pong(_) => {/* Ignored */},

                                    // We should receive an initial message with the protocol and version, and we will reply to it
                                    Message::Text(ref message) => {
                                        let msg = message.strip_suffix(RECORD_SEPARATOR as char).unwrap_or(message);

                                        if serde_json::from_str(msg).ok() == Some(INITIAL_MESSAGE) {
                                            yield Message::binary(INITIAL_RESPONSE);
                                        }
                                    }

                                    // Prevent sending anything back when a `Close` Message is received.
                                    // Just break the loop
                                    Message::Close(_) => break,

                                    // Just echo anything else the client sends
                                    _ => yield message,
                                }
                            }
                            _ => break,
                        }
                    }

                    res = rx.recv() => {
                        match res {
                            Some(res) => yield res,
                            None => break,
                        }
                    }

                    _ = interval.tick() => {
                        // The client stopped responding without closing the connection, drop it
                        if last_received.elapsed() > WS_CLIENT_TIMEOUT {
                            break;
                        }
                        yield Message::Ping(PING.to_vec());
                    }
                }
            }
        }}
    })
}

#[expect(tail_expr_drop_order)]
#[get("/anonymous-hub?<token..>")]
fn anonymous_websockets_hub<'r>(ws: WebSocket, token: String, ip: ClientIp) -> Result<rocket_ws::Stream!['r], Error> {
    info!("Accepting Anonymous Rocket WS connection from {}", ip.ip);

    let (mut rx, guard) = {
        let subscriptions = Arc::clone(&WS_ANONYMOUS_SUBSCRIPTIONS);

        if !subscriptions.try_reserve(ip.ip) {
            err_code!("Too many connections", 429)
        }

        // Add a channel to send messages to this client to the map.
        // Clients reconnect with the same token while a login request is still pending, so keep
        // every subscriber instead of replacing, otherwise the older one takes the newer one down.
        let (tx, rx) = tokio::sync::mpsc::channel::<Message>(100);
        let entry_uuid = uuid::Uuid::new_v4();
        subscriptions.map.entry(token.clone()).or_default().push((entry_uuid, tx));

        // Once the guard goes out of scope, the connection will have been closed and the entry will be deleted from the map
        (rx, WSAnonymousEntryMapGuard::new(subscriptions, token, entry_uuid, ip.ip))
    };

    Ok({
        rocket_ws::Stream! { ws => {
            let mut ws = ws;
            let _guard = guard;
            let mut interval = tokio::time::interval(WS_PING_INTERVAL);
            let mut last_received = Instant::now();
            loop {
                tokio::select! {
                    res = ws.next() =>  {
                        match res {
                            Some(Ok(message)) => {
                                // Any message, including a Pong, means the client is still there
                                last_received = Instant::now();

                                match message {
                                    // Respond to any pings
                                    Message::Ping(ping) => yield Message::Pong(ping),
                                    Message::Pong(_) => {/* Ignored */},

                                    // We should receive an initial message with the protocol and version, and we will reply to it
                                    Message::Text(ref message) => {
                                        let msg = message.strip_suffix(RECORD_SEPARATOR as char).unwrap_or(message);

                                        if serde_json::from_str(msg).ok() == Some(INITIAL_MESSAGE) {
                                            yield Message::binary(INITIAL_RESPONSE);
                                        }
                                    }

                                    // Prevent sending anything back when a `Close` Message is received.
                                    // Just break the loop
                                    Message::Close(_) => break,

                                    // Just echo anything else the client sends
                                    _ => yield message,
                                }
                            }
                            _ => break,
                        }
                    }

                    res = rx.recv() => {
                        match res {
                            Some(res) => yield res,
                            None => break,
                        }
                    }

                    _ = interval.tick() => {
                        // The client stopped responding without closing the connection, drop it
                        if last_received.elapsed() > WS_CLIENT_TIMEOUT {
                            break;
                        }
                        yield Message::Ping(PING.to_vec());
                    }
                }
            }
        }}
    })
}

//
// Websockets server
//

fn serialize(val: &Value) -> Vec<u8> {
    use rmpv::encode::write_value;

    let mut buf = Vec::new();
    write_value(&mut buf, val).expect("Error encoding MsgPack");

    // Add size bytes at the start
    // Extracted from BinaryMessageFormat.js
    let mut size: usize = buf.len();
    let mut len_buf: Vec<u8> = Vec::new();

    loop {
        #[expect(clippy::cast_possible_truncation, reason = "masked to 7 bits, fits u8")]
        let mut size_part = (size & 0x7f) as u8;
        size >>= 7;

        if size > 0 {
            size_part |= 0x80;
        }

        len_buf.push(size_part);

        if size == 0 {
            break;
        }
    }

    len_buf.append(&mut buf);
    len_buf
}

fn serialize_date(date: NaiveDateTime) -> Value {
    let seconds: i64 = date.and_utc().timestamp();
    let nanos: i64 = date.and_utc().timestamp_subsec_nanos().into();
    let timestamp = (nanos << 34) | seconds;

    let bs = timestamp.to_be_bytes();

    // -1 is Timestamp
    // https://github.com/msgpack/msgpack/blob/master/spec.md#timestamp-extension-type
    Value::Ext(-1, bs.to_vec())
}

fn convert_option<T: Into<Value>>(option: Option<T>) -> Value {
    match option {
        Some(a) => a.into(),
        None => Value::Nil,
    }
}

const RECORD_SEPARATOR: u8 = 0x1e;
const INITIAL_RESPONSE: [u8; 3] = [0x7b, 0x7d, RECORD_SEPARATOR]; // {, }, <RS>
const PING: [u8; 3] = [0x02, 0x91, 0x06];

#[derive(Deserialize, Copy, Clone, Eq, PartialEq)]
struct InitialMessage<'a> {
    protocol: &'a str,
    version: i32,
}

static INITIAL_MESSAGE: InitialMessage<'static> = InitialMessage {
    protocol: "messagepack",
    version: 1,
};

// We attach the UUID to the sender so we can differentiate them when we need to remove them from the Vec
type UserSenders = (uuid::Uuid, Sender<Message>);
/// Keykeeper: each of an account's connections, with the device it's for.
type DeviceSenders = (uuid::Uuid, DeviceId, Sender<Message>);
#[derive(Clone)]
pub struct WebSocketUsers {
    map: Arc<dashmap::DashMap<String, Vec<DeviceSenders>>>,
}

impl WebSocketUsers {
    /// Keykeeper: closes the open connections of `devices`, signed out from
    /// another device or an email's link, so nothing more reaches them.
    /// Their senders go, which ends each one's stream.
    pub fn close_devices(&self, user_id: &UserId, devices: &[DeviceId]) {
        if let Some(mut entry) = self.map.get_mut(user_id.as_ref()) {
            entry.retain(|(_, device, _)| !devices.contains(device));
        }
    }

    /// Keykeeper: tells an account's open apps to ask what's waiting for them,
    /// a second from now, once however many things come up in that second. It
    /// only says to look: they sync only if something of theirs changed. Not
    /// to phones (push), and nothing to an account with no app open.
    pub fn tell_soon(&self, user_id: &UserId) {
        if !CONFIG.enable_websocket()
            || self.map.get(user_id.as_ref()).is_none_or(|open| open.is_empty())
            || !ABOUT_TO_BE_TOLD.insert(user_id.clone())
        {
            return;
        }
        let (users, user_id) = (self.clone(), user_id.clone());
        tokio::spawn(async move {
            tokio::time::sleep(TELL_SOON).await;
            // First, so whatever comes up from here on is told again.
            ABOUT_TO_BE_TOLD.remove(&user_id);
            let data = create_update(
                vec![
                    ("UserId".into(), user_id.to_string().into()),
                    ("Date".into(), serialize_date(Utc::now().naive_utc())),
                ],
                UpdateType::SyncSettings,
                None,
            );
            users.send_update(&user_id, &data).await;
        });
    }

    /// What one message that reached a connection says: its type and payload.
    #[cfg(test)]
    pub fn read_for_test(message: &Message) -> (i64, Value) {
        let data = message.clone().into_data();
        // The size bytes first (serialize).
        let start = data.iter().position(|b| b & 0x80 == 0).expect("a size") + 1;
        let frame = rmpv::decode::read_value(&mut &data[start..]).expect("MessagePack");
        let update = frame.as_array().and_then(|f| f.get(4)?.as_array()?.first()).expect("an update");
        let field = |name: &str| {
            update.as_map().and_then(|m| m.iter().find(|(k, _)| k.as_str() == Some(name))).map(|(_, v)| v.clone())
        };
        (field("Type").and_then(|t| t.as_i64()).expect("a type"), field("Payload").expect("a payload"))
    }

    /// Opens a connection for `user_id`, with what reaches it.
    #[cfg(test)]
    pub fn open_for_test(&self, user_id: &UserId) -> tokio::sync::mpsc::Receiver<Message> {
        let (sender, receiver) = tokio::sync::mpsc::channel::<Message>(64);
        let device = DeviceId::from(crate::util::get_uuid());
        self.map.entry(user_id.to_string()).or_default().push((uuid::Uuid::new_v4(), device, sender));
        receiver
    }

    async fn send_update(&self, user_id: &UserId, data: &[u8]) {
        if let Some(user) = self.map.get(user_id.as_ref()).map(|v| v.clone()) {
            for (_, _, sender) in &user {
                if let Err(e) = sender.send(Message::binary(data)).await {
                    error!("Error sending WS update {e}");
                }
            }
        }
    }

    // NOTE: The last modified date needs to be updated before calling these methods
    pub async fn send_user_update(&self, ut: UpdateType, user: &User, push_uuid: Option<&PushId>, conn: &DbConn) {
        // Skip any processing if both WebSockets and Push are not active
        if *NOTIFICATIONS_DISABLED {
            return;
        }
        let data = create_update(
            vec![("UserId".into(), user.uuid.to_string().into()), ("Date".into(), serialize_date(user.updated_at))],
            ut,
            None,
        );

        if CONFIG.enable_websocket() {
            self.send_update(&user.uuid, &data).await;
        }

        if CONFIG.push_enabled() {
            push_user_update(ut, user, push_uuid, conn).await;
        }
    }

    pub async fn send_logout(&self, user: &User, acting_device: Option<&Device>, conn: &DbConn) {
        self.send_logout_saying(user, acting_device, Vec::new(), conn).await;
    }

    /// Keykeeper: a two-step rule held the account back (keykeeper_two_step,
    /// `hold_sessions`). The devices that went hear why, with who requires it,
    /// for the sign-in page that the web vault and the extension show (DESIGN.md,
    /// "Signed out by the server"): fields of ours, not upstream's `Reason`,
    /// whose values make a client skip the sign-out; a client that doesn't know
    /// them signs out as for any other. The web vaults kept sync, which the
    /// server answers held back, and go to set-up. Then each one's open
    /// connection closes: a held session's isn't taken again until set-up is
    /// done.
    pub async fn send_two_step_hold(&self, user: &User, held: &HeldSessions, required_by: &[String], conn: &DbConn) {
        if *NOTIFICATIONS_DISABLED {
            return;
        }
        if CONFIG.enable_websocket() {
            let said = |why: Vec<(Value, Value)>, ut| {
                let mut payload = vec![
                    ("UserId".into(), user.uuid.to_string().into()),
                    ("Date".into(), serialize_date(Utc::now().naive_utc())),
                ];
                payload.extend(why);
                create_update(payload, ut, None)
            };
            let why = vec![
                ("KeykeeperReason".into(), "setUpTwoStep".into()),
                ("KeykeeperRequiredBy".into(), Value::Array(required_by.iter().map(|n| n.as_str().into()).collect())),
            ];
            self.send_update_to(&user.uuid, &held.ended, &said(why, UpdateType::LogOut)).await;
            self.send_update_to(&user.uuid, &held.kept, &said(Vec::new(), UpdateType::SyncVault)).await;
            self.close_devices(&user.uuid, &held.ended);
            self.close_devices(&user.uuid, &held.kept);
        }
        if CONFIG.push_enabled() {
            push_logout(user, None, conn).await;
        }
    }

    /// Sends `data` to these devices' open connections only.
    async fn send_update_to(&self, user_id: &UserId, devices: &[DeviceId], data: &[u8]) {
        if let Some(user) = self.map.get(user_id.as_ref()).map(|v| v.clone()) {
            for (_, device, sender) in &user {
                if devices.contains(device)
                    && let Err(e) = sender.send(Message::binary(data)).await
                {
                    error!("Error sending WS update {e}");
                }
            }
        }
    }

    async fn send_logout_saying(
        &self,
        user: &User,
        acting_device: Option<&Device>,
        why: Vec<(Value, Value)>,
        conn: &DbConn,
    ) {
        // Skip any processing if both WebSockets and Push are not active
        if *NOTIFICATIONS_DISABLED {
            return;
        }
        let acting_device_id = acting_device.map(|d| d.uuid.clone());
        let mut payload =
            vec![("UserId".into(), user.uuid.to_string().into()), ("Date".into(), serialize_date(user.updated_at))];
        payload.extend(why);
        let data = create_update(payload, UpdateType::LogOut, acting_device_id);

        if CONFIG.enable_websocket() {
            self.send_update(&user.uuid, &data).await;
            // Keykeeper: then every other device's open connection closes:
            // its session ended, so nothing more reaches it.
            if let Some(mut entry) = self.map.get_mut(user.uuid.as_ref()) {
                entry.retain(|(_, device, _)| acting_device.is_some_and(|acting| acting.uuid == *device));
            }
        }

        if CONFIG.push_enabled() {
            push_logout(user, acting_device, conn).await;
        }
    }

    pub async fn send_folder_update(&self, ut: UpdateType, folder: &Folder, device: &Device, conn: &DbConn) {
        // Skip any processing if both WebSockets and Push are not active
        if *NOTIFICATIONS_DISABLED {
            return;
        }
        let data = create_update(
            vec![
                ("Id".into(), folder.uuid.to_string().into()),
                ("UserId".into(), folder.user_uuid.to_string().into()),
                ("RevisionDate".into(), serialize_date(folder.updated_at)),
            ],
            ut,
            Some(device.uuid.clone()),
        );

        if CONFIG.enable_websocket() {
            self.send_update(&folder.user_uuid, &data).await;
        }

        if CONFIG.push_enabled() {
            push_folder_update(ut, folder, device, conn).await;
        }
    }

    pub async fn send_cipher_update(
        &self,
        ut: UpdateType,
        cipher: &Cipher,
        user_ids: &[UserId],
        device: &Device,
        collection_uuids: Option<Vec<CollectionId>>,
        conn: &DbConn,
    ) {
        // Skip any processing if both WebSockets and Push are not active
        if *NOTIFICATIONS_DISABLED {
            return;
        }
        let org_id = convert_option(cipher.organization_uuid.as_deref());
        // Depending if there are collections provided or not, we need to have different values for the following variables.
        // The user_uuid should be `null`, and the revision date should be set to now, else the clients won't sync the collection change.
        let (user_id, collection_uuids, revision_date) = if let Some(collection_uuids) = collection_uuids {
            (
                Value::Nil,
                Value::Array(collection_uuids.into_iter().map(|v| v.to_string().into()).collect::<Vec<Value>>()),
                serialize_date(Utc::now().naive_utc()),
            )
        } else {
            (convert_option(cipher.user_uuid.as_deref()), Value::Nil, serialize_date(cipher.updated_at))
        };

        let data = create_update(
            vec![
                ("Id".into(), cipher.uuid.to_string().into()),
                ("UserId".into(), user_id),
                ("OrganizationId".into(), org_id),
                ("CollectionIds".into(), collection_uuids),
                ("RevisionDate".into(), revision_date),
            ],
            ut,
            Some(device.uuid.clone()), // Acting device id (unique device/app uuid)
        );

        if CONFIG.enable_websocket() {
            for uuid in user_ids {
                self.send_update(uuid, &data).await;
            }
        }

        if CONFIG.push_enabled() && user_ids.len() == 1 {
            push_cipher_update(ut, cipher, device, conn).await;
        }
    }

    pub async fn send_send_update(
        &self,
        ut: UpdateType,
        send: &DbSend,
        user_ids: &[UserId],
        device: &Device,
        conn: &DbConn,
    ) {
        // Skip any processing if both WebSockets and Push are not active
        if *NOTIFICATIONS_DISABLED {
            return;
        }
        let user_id = convert_option(send.user_uuid.as_deref());

        let data = create_update(
            vec![
                ("Id".into(), send.uuid.to_string().into()),
                ("UserId".into(), user_id),
                ("RevisionDate".into(), serialize_date(send.revision_date)),
            ],
            ut,
            None,
        );

        if CONFIG.enable_websocket() {
            for uuid in user_ids {
                self.send_update(uuid, &data).await;
            }
        }
        if CONFIG.push_enabled() && user_ids.len() == 1 {
            push_send_update(ut, send, device, conn).await;
        }
    }

    pub async fn send_auth_request(&self, user_id: &UserId, auth_request_uuid: &str, device: &Device, conn: &DbConn) {
        // Skip any processing if both WebSockets and Push are not active
        if *NOTIFICATIONS_DISABLED {
            return;
        }
        let data = create_update(
            vec![("Id".into(), auth_request_uuid.to_owned().into()), ("UserId".into(), user_id.to_string().into())],
            UpdateType::AuthRequest,
            Some(device.uuid.clone()),
        );
        if CONFIG.enable_websocket() {
            self.send_update(user_id, &data).await;
        }

        if CONFIG.push_enabled() {
            push_auth_request(user_id, auth_request_uuid, device, conn).await;
        }
    }

    pub async fn send_auth_response(
        &self,
        user_id: &UserId,
        auth_request_id: &AuthRequestId,
        device: &Device,
        conn: &DbConn,
    ) {
        // Skip any processing if both WebSockets and Push are not active
        if *NOTIFICATIONS_DISABLED {
            return;
        }
        let data = create_update(
            vec![("Id".into(), auth_request_id.to_string().into()), ("UserId".into(), user_id.to_string().into())],
            UpdateType::AuthRequestResponse,
            Some(device.uuid.clone()),
        );
        if CONFIG.enable_websocket() {
            self.send_update(user_id, &data).await;
        }

        if CONFIG.push_enabled() {
            push_auth_response(user_id, auth_request_id, device, conn).await;
        }
    }
}

#[derive(Clone)]
pub struct AnonymousWebSocketSubscriptions {
    map: Arc<dashmap::DashMap<String, Vec<UserSenders>>>,
    connections: Arc<dashmap::DashMap<IpAddr, u32>>,
}

impl AnonymousWebSocketSubscriptions {
    /// Takes a connection slot for this address, returns false when it already reached the limit.
    fn try_reserve(&self, addr: IpAddr) -> bool {
        let mut count = self.connections.entry(addr).or_insert(0);
        if *count >= MAX_ANONYMOUS_CONNECTIONS_PER_IP {
            return false;
        }
        *count += 1;
        true
    }

    /// Releases a slot taken by `try_reserve`.
    fn release(&self, addr: IpAddr) {
        let empty = if let Some(mut count) = self.connections.get_mut(&addr) {
            *count = count.saturating_sub(1);
            *count == 0
        } else {
            false
        };
        // Only remove once the guard above is dropped, otherwise this deadlocks.
        if empty {
            self.connections.remove_if(&addr, |_, count| *count == 0);
        }
    }

    async fn send_update(&self, token: &str, data: &[u8]) {
        // Clone the senders so the map isn't kept locked while sending.
        let senders = self.map.get(token).map(|v| v.clone()).unwrap_or_default();
        for (_, sender) in senders {
            if let Err(e) = sender.send(Message::binary(data)).await {
                error!("Error sending WS update {e}");
            }
        }
    }

    pub async fn send_auth_response(&self, user_id: &UserId, auth_request_id: &AuthRequestId) {
        if !CONFIG.enable_websocket() {
            return;
        }
        let data = create_anonymous_update(
            vec![("Id".into(), auth_request_id.to_string().into()), ("UserId".into(), user_id.to_string().into())],
            UpdateType::AuthRequestResponse,
            user_id,
        );
        self.send_update(auth_request_id, &data).await;
    }
}

/* Message Structure
[
    1, // MessageType.Invocation
    {}, // Headers (map)
    null, // InvocationId
    "ReceiveMessage", // Target
    [ // Arguments
        {
            "ContextId": acting_device_id || Nil,
            "Type": ut as i32,
            "Payload": {}
        }
    ]
]
*/
fn create_update(payload: Vec<(Value, Value)>, ut: UpdateType, acting_device_id: Option<DeviceId>) -> Vec<u8> {
    use rmpv::Value as V;

    let value = V::Array(vec![
        1.into(),
        V::Map(vec![]),
        V::Nil,
        "ReceiveMessage".into(),
        V::Array(vec![V::Map(vec![
            ("ContextId".into(), acting_device_id.map_or(V::Nil, |v| v.to_string().into())),
            ("Type".into(), (ut as i32).into()),
            ("Payload".into(), payload.into()),
        ])]),
    ]);

    serialize(&value)
}

fn create_anonymous_update(payload: Vec<(Value, Value)>, ut: UpdateType, user_id: &UserId) -> Vec<u8> {
    use rmpv::Value as V;

    let value = V::Array(vec![
        1.into(),
        V::Map(vec![]),
        V::Nil,
        // This word is misspelled, but upstream has this too
        // https://github.com/bitwarden/server/blob/dff9f1cf538198819911cf2c20f8cda3307701c5/src/Notifications/HubHelpers.cs#L86
        // https://github.com/bitwarden/clients/blob/9612a4ac45063e372a6fbe87eb253c7cb3c588fb/libs/common/src/auth/services/anonymous-hub.service.ts#L45
        "AuthRequestResponseRecieved".into(),
        V::Array(vec![V::Map(vec![
            ("Type".into(), (ut as i32).into()),
            ("Payload".into(), payload.into()),
            ("UserId".into(), user_id.to_string().into()),
        ])]),
    ]);

    serialize(&value)
}

// https://github.com/bitwarden/server/blob/375af7c43b10d9da03525d41452f95de3f921541/src/Core/Enums/PushType.cs
#[derive(Copy, Clone, Eq, PartialEq)]
pub enum UpdateType {
    SyncCipherUpdate = 0,
    SyncCipherCreate = 1,
    SyncLoginDelete = 2,
    SyncFolderDelete = 3,
    SyncCiphers = 4,

    SyncVault = 5,
    SyncOrgKeys = 6,
    SyncFolderCreate = 7,
    SyncFolderUpdate = 8,
    // SyncCipherDelete = 9, // Redirects to `SyncLoginDelete` on upstream
    SyncSettings = 10,

    LogOut = 11,

    SyncSendCreate = 12,
    SyncSendUpdate = 13,
    SyncSendDelete = 14,

    AuthRequest = 15,
    AuthRequestResponse = 16,

    // SyncOrganizations = 17, // Not supported
    // SyncOrganizationStatusChanged = 18, // Not supported
    // SyncOrganizationCollectionSettingChanged = 19, // Not supported

    // Notification = 20, // Not supported
    // NotificationStatus = 21, // Not supported

    // RefreshSecurityTasks = 22, // Not supported
    None = 100,
}

pub type Notify<'a> = &'a rocket::State<Arc<WebSocketUsers>>;
pub type AnonymousNotify<'a> = &'a rocket::State<Arc<AnonymousWebSocketSubscriptions>>;

#[cfg(test)]
mod keykeeper_tests {
    use super::*;

    /// Signing a device out closes its open connections, and only its own:
    /// nothing more reaches it.
    #[rocket::async_test]
    async fn signing_a_device_out_closes_its_connections() {
        let users = WebSocketUsers {
            map: Arc::new(dashmap::DashMap::new()),
        };
        let ana = UserId::from("ana".to_owned());
        let (laptop, mut to_laptop) = tokio::sync::mpsc::channel::<Message>(4);
        let (phone, mut to_phone) = tokio::sync::mpsc::channel::<Message>(4);
        for (device, sender) in [("laptop", laptop), ("phone", phone)] {
            let device = DeviceId::from(device.to_owned());
            users.map.entry(ana.to_string()).or_default().push((uuid::Uuid::new_v4(), device, sender));
        }
        users.close_devices(&ana, &[DeviceId::from("phone".to_owned())]);
        assert!(to_phone.recv().await.is_none(), "its stream ends");
        users.send_update(&ana, b"an update").await;
        assert!(to_laptop.recv().await.is_some());
    }

    /// When the account's sessions end, every other device hears it, then its
    /// open connection closes; the device that ended them keeps its own.
    #[rocket::async_test]
    async fn a_logout_closes_the_other_devices_connections() {
        let conn = crate::db::DbPool::for_test().await;
        let users = WebSocketUsers {
            map: Arc::new(dashmap::DashMap::new()),
        };
        let ana = User::new("ana@example.test", None);
        let mut to = Vec::new();
        for device in ["laptop", "phone", "tablet"] {
            let (sender, receiver) = tokio::sync::mpsc::channel::<Message>(4);
            let device = DeviceId::from(device.to_owned());
            users.map.entry(ana.uuid.to_string()).or_default().push((uuid::Uuid::new_v4(), device, sender));
            to.push(receiver);
        }
        let laptop = Device::new(DeviceId::from("laptop".to_owned()), ana.uuid.clone(), "firefox".to_owned(), 10);
        users.send_logout(&ana, Some(&laptop), &conn).await;
        let [to_laptop, to_phone, to_tablet] = &mut to[..] else {
            unreachable!()
        };
        for other in [to_phone, to_tablet] {
            assert!(other.recv().await.is_some(), "told first");
            assert!(other.recv().await.is_none(), "then closed");
        }
        assert!(to_laptop.recv().await.is_some());
        users.send_update(&ana.uuid, b"an update").await;
        assert!(to_laptop.recv().await.is_some(), "still open");
    }
}
