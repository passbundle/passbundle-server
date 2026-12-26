use std::{
    net::IpAddr,
    sync::{Arc, LazyLock},
    time::{Duration, Instant},
};

use chrono::{NaiveDateTime, Utc};
use rmpv::Value;
use rocket::{
    Route,
    futures::{Sink, SinkExt, Stream, StreamExt},
};
use rocket_ws::{Channel, Message, WebSocket};
use tokio::sync::mpsc::{Receiver, Sender, error::TrySendError};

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
    push_logout_to_relay, push_send_update, push_user_update,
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

/// Keykeeper: close the connection if the client hasn't sent its opening message (`INITIAL_MESSAGE`) after this long.
/// Same as the default `HandshakeTimeout` of ASP.NET Core SignalR.
const WS_OPENING_TIMEOUT: Duration = Duration::from_secs(15);

/// Keykeeper: how many notices may wait for one connection. One that has this many waiting is closed (`give`).
const WS_WAITING_NOTICES: usize = 100;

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

#[get("/hub?<data..>")]
async fn websockets_hub(
    ws: WebSocket,
    data: WsAccessToken,
    ip: ClientIp,
    header_token: WsAccessTokenHeader,
    conn: DbConn,
) -> Result<Channel<'static>, Error> {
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
    match crate::api::core::keykeeper_hold::of(&claims.sub, claims.kk_sso_org.as_ref(), &conn).await {
        Ok(None) => {}
        Ok(Some(hold)) => err_code!(hold.words(), crate::api::core::keykeeper_hold::REFUSED.code),
        Err(e) => return Err(e.with_msg(crate::auth::NOT_NOW).with_code(503)),
    }

    let (rx, guard) = {
        let users = Arc::clone(&WS_USERS);

        // Add a channel to send messages to this client to the map
        let entry_uuid = uuid::Uuid::new_v4();
        let (tx, rx) = tokio::sync::mpsc::channel::<Message>(WS_WAITING_NOTICES);
        users.map.entry(claims.sub.to_string()).or_default().push((entry_uuid, claims.device.clone(), tx));

        // Once the guard goes out of scope, the connection will have been closed and the entry will be deleted from the map
        (rx, WSEntryMapGuard::new(users, claims.sub, entry_uuid, ip.ip))
    };

    Ok(ws.channel(move |ws| {
        Box::pin(async move {
            let _guard = guard;
            let (to_client, from_client) = ws.split();
            keep_open(from_client, to_client, rx, WS_OPENING_TIMEOUT, WS_CLIENT_TIMEOUT).await
        })
    }))
}

#[get("/anonymous-hub?<token..>")]
fn anonymous_websockets_hub(ws: WebSocket, token: String, ip: ClientIp) -> Result<Channel<'static>, Error> {
    info!("Accepting Anonymous Rocket WS connection from {}", ip.ip);

    let (rx, guard) = {
        let subscriptions = Arc::clone(&WS_ANONYMOUS_SUBSCRIPTIONS);

        if !subscriptions.try_reserve(ip.ip) {
            err_code!("Too many connections", 429)
        }

        // Add a channel to send messages to this client to the map.
        // Clients reconnect with the same token while a login request is still pending, so keep
        // every subscriber instead of replacing, otherwise the older one takes the newer one down.
        let (tx, rx) = tokio::sync::mpsc::channel::<Message>(WS_WAITING_NOTICES);
        let entry_uuid = uuid::Uuid::new_v4();
        subscriptions.map.entry(token.clone()).or_default().push((entry_uuid, tx));

        // Once the guard goes out of scope, the connection will have been closed and the entry will be deleted from the map
        (rx, WSAnonymousEntryMapGuard::new(subscriptions, token, entry_uuid, ip.ip))
    };

    Ok(ws.channel(move |ws| {
        Box::pin(async move {
            let _guard = guard;
            let (to_client, from_client) = ws.split();
            keep_open(from_client, to_client, rx, WS_OPENING_TIMEOUT, WS_CLIENT_TIMEOUT).await
        })
    }))
}

/// Keykeeper: one open connection, of either hub, for as long as it lasts: what the client sends, and the notices for it.
///
/// Notices wait until the client's opening message has been answered, then go out in the order they came. A client takes
/// whatever comes first as that answer: a notice in its place ends the connection, and it's minutes before the client
/// opens another.
///
/// The connection ends when the client closes it or stops answering, when it takes nothing in for `sending`, and once
/// its sender is gone (`close_devices`, `give`), after the notices sent by then. One whose opening message hasn't come
/// ends right away then, after `opening` at the latest, and when `WS_WAITING_NOTICES` are waiting and one more comes.
async fn keep_open<S, C, E>(
    mut from_client: S,
    mut to_client: C,
    mut notices: Receiver<Message>,
    opening: Duration,
    sending: Duration,
) -> Result<(), C::Error>
where
    S: Stream<Item = Result<Message, E>> + Unpin,
    C: Sink<Message> + Unpin,
{
    let mut interval = tokio::time::interval(WS_PING_INTERVAL);
    let opening_ends = tokio::time::Instant::now() + opening;
    let mut last_received = Instant::now();
    let mut opened = false;
    let mut waiting = Vec::new();
    loop {
        let messages = tokio::select! {
            res = from_client.next() => {
                let Some(Ok(message)) = res else {
                    return Ok(());
                };
                // Any message, including a Pong, means the client is still there
                last_received = Instant::now();

                match message {
                    // Respond to any pings
                    Message::Ping(ping) => vec![Message::Pong(ping)],
                    Message::Pong(_) => continue,

                    // We should receive an initial message with the protocol and version, and we will reply to it
                    Message::Text(ref message) => {
                        let msg = message.strip_suffix(RECORD_SEPARATOR as char).unwrap_or(message);
                        if serde_json::from_str(msg).ok() != Some(INITIAL_MESSAGE) {
                            continue;
                        }
                        opened = true;
                        let mut messages = vec![Message::binary(INITIAL_RESPONSE)];
                        messages.append(&mut waiting);
                        messages
                    }

                    // Prevent sending anything back when a `Close` Message is received.
                    Message::Close(_) => return Ok(()),

                    // Just echo anything else the client sends
                    _ => vec![message],
                }
            }

            notice = notices.recv() => {
                let Some(notice) = notice else {
                    return Ok(());
                };
                if !opened {
                    if waiting.len() == WS_WAITING_NOTICES {
                        return Ok(());
                    }
                    waiting.push(notice);
                    continue;
                }
                vec![notice]
            }

            () = tokio::time::sleep_until(opening_ends), if !opened => return Ok(()),

            _ = interval.tick() => {
                // The client stopped responding without closing the connection, drop it
                if last_received.elapsed() > WS_CLIENT_TIMEOUT {
                    return Ok(());
                }
                vec![Message::Ping(PING.to_vec())]
            }
        };
        for message in messages {
            match tokio::time::timeout(sending, to_client.send(message)).await {
                Ok(sent) => sent?,
                Err(_) => return Ok(()),
            }
        }
    }
}

/// Keykeeper: gives a connection a notice, and never waits for it. False when it's to be closed: it's gone, or it has
/// `WS_WAITING_NOTICES` waiting. A client that opens another connection syncs then.
fn give(connection: &Sender<Message>, notice: &[u8]) -> bool {
    match connection.try_send(Message::binary(notice)) {
        Ok(()) => true,
        Err(TrySendError::Full(_)) => {
            warn!("Closing a WS connection that has {WS_WAITING_NOTICES} notices waiting");
            false
        }
        Err(TrySendError::Closed(_)) => false,
    }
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
            users.send_update(&user_id, &data);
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
    pub fn open_for_test(&self, user_id: &UserId) -> Receiver<Message> {
        self.open_on_for_test(user_id, DeviceId::from(crate::util::get_uuid()))
    }

    /// The same, on `device`.
    #[cfg(test)]
    pub fn open_on_for_test(&self, user_id: &UserId, device: DeviceId) -> Receiver<Message> {
        let (sender, receiver) = tokio::sync::mpsc::channel::<Message>(64);
        self.map.entry(user_id.to_string()).or_default().push((uuid::Uuid::new_v4(), device, sender));
        receiver
    }

    fn send_update(&self, user_id: &UserId, data: &[u8]) {
        if let Some(mut open) = self.map.get_mut(user_id.as_ref()) {
            open.retain(|(_, _, sender)| give(sender, data));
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
            self.send_update(&user.uuid, &data);
        }

        if CONFIG.push_enabled() {
            push_user_update(ut, user, push_uuid, conn).await;
        }
    }

    pub async fn send_logout(&self, user: &User, acting_device: Option<&Device>, conn: &DbConn) {
        self.send_logout_saying(user, acting_device, Vec::new(), conn).await;
    }

    /// Keykeeper: a two-step rule held the account back (keykeeper_two_step,
    /// `hold_sessions`), and it's saved. The web vaults kept sync, which the
    /// server answers held back, and go to set-up. Every other connection hears
    /// it's signed out and why, with who requires it, for the sign-in page that
    /// the web vault and the extension show (DESIGN.md, "Signed out by the
    /// server"): fields of ours, not upstream's `Reason`, whose values make a
    /// client skip the sign-out; a client that doesn't know them signs out as
    /// for any other. Then every one of them closes: a held session's isn't
    /// taken again until set-up is done. The phones that went get the push any
    /// sign-out sends, by what the save found (`HeldSessions::phones`), since
    /// their devices are gone.
    pub fn send_two_step_hold(&self, user: &User, held: &HeldSessions, required_by: &[String]) {
        self.send_sessions_ended(user, held, Self::set_up_two_step(required_by));
    }

    /// Keykeeper: `send_logout` for someone a two-step rule covers whose last
    /// method that counts went, with why, as `send_two_step_hold` says it.
    pub async fn send_logout_to_set_up_two_step(&self, user: &User, required_by: &[String], conn: &DbConn) {
        self.send_logout_saying(user, None, Self::set_up_two_step(required_by), conn).await;
    }

    /// Why a two-step rule signed someone out, with who requires it.
    fn set_up_two_step(required_by: &[String]) -> Vec<(Value, Value)> {
        vec![
            ("KeykeeperReason".into(), "setUpTwoStep".into()),
            ("KeykeeperRequiredBy".into(), Value::Array(required_by.iter().map(|n| n.as_str().into()).collect())),
        ]
    }

    /// Keykeeper: someone held back set it up, and only the session they did it
    /// in goes on (keykeeper_two_step, `end_hold_with_method`). Every other
    /// connection hears it's signed out, as for any sign-out, and closes. The
    /// device that goes on is told to sync, and connects again.
    pub fn send_two_step_set_up(&self, user: &User, ended: &HeldSessions) {
        self.send_sessions_ended(user, ended, Vec::new());
    }

    /// The connections of the devices kept are told to sync, the others that
    /// they're signed out, with why, and every one closes.
    fn send_sessions_ended(&self, user: &User, held: &HeldSessions, why: Vec<(Value, Value)>) {
        if *NOTIFICATIONS_DISABLED {
            return;
        }
        if CONFIG.enable_websocket() {
            let said = |why: Vec<(Value, Value)>, ut| {
                let mut payload = vec![
                    ("UserId".into(), user.uuid.to_string().into()),
                    ("Date".into(), serialize_date(user.updated_at)),
                ];
                payload.extend(why);
                create_update(payload, ut, None)
            };
            let sync = said(Vec::new(), UpdateType::SyncVault);
            let sign_out = said(why, UpdateType::LogOut);
            // Out of the map, so each closes once it has been given its notice.
            for (_, device, sender) in self.map.remove(user.uuid.as_ref()).map(|(_, open)| open).unwrap_or_default() {
                give(
                    &sender,
                    if held.kept.contains(&device) {
                        &sync
                    } else {
                        &sign_out
                    },
                );
            }
        }
        if held.phones && CONFIG.push_enabled() {
            push_logout_to_relay(user, None);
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
            self.send_update(&user.uuid, &data);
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
            self.send_update(&folder.user_uuid, &data);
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
                self.send_update(uuid, &data);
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
                self.send_update(uuid, &data);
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
            self.send_update(user_id, &data);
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
            self.send_update(user_id, &data);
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

    fn send_update(&self, token: &str, data: &[u8]) {
        if let Some(mut open) = self.map.get_mut(token) {
            open.retain(|(_, sender)| give(sender, data));
        }
    }

    pub fn send_auth_response(&self, user_id: &UserId, auth_request_id: &AuthRequestId) {
        if !CONFIG.enable_websocket() {
            return;
        }
        let data = create_anonymous_update(
            vec![("Id".into(), auth_request_id.to_string().into()), ("UserId".into(), user_id.to_string().into())],
            UpdateType::AuthRequestResponse,
            user_id,
        );
        self.send_update(auth_request_id, &data);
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
    use std::{
        convert::Infallible,
        pin::Pin,
        task::{Context, Poll},
    };

    use rocket::futures::{channel::mpsc, poll};

    use super::*;

    const OPENING: &str = "{\"protocol\":\"messagepack\",\"version\":1}\u{1e}";

    fn no_one() -> WebSocketUsers {
        WebSocketUsers {
            map: Arc::new(dashmap::DashMap::new()),
        }
    }

    /// Longer than any test waits.
    const LONG: Duration = Duration::from_mins(10);

    /// A connection of `user_id`'s as the hub opens it, with this long for its opening message: its end, what the
    /// client sends, and what reaches the client.
    fn connect(
        users: &WebSocketUsers,
        user_id: &UserId,
        opening: Duration,
    ) -> (
        Pin<Box<impl Future<Output = Result<(), mpsc::SendError>> + use<>>>,
        mpsc::UnboundedSender<Result<Message, Infallible>>,
        mpsc::UnboundedReceiver<Message>,
    ) {
        let (tx, rx) = tokio::sync::mpsc::channel::<Message>(WS_WAITING_NOTICES);
        let device = DeviceId::from(crate::util::get_uuid());
        users.map.entry(user_id.to_string()).or_default().push((uuid::Uuid::new_v4(), device, tx));
        let (client, from_client) = mpsc::unbounded();
        let (to_client, reached) = mpsc::unbounded();
        (Box::pin(keep_open(from_client, to_client, rx, opening, LONG)), client, reached)
    }

    /// Lets a connection do everything there is to do now, however many looks came before (a task has only so many turns
    /// of its own).
    async fn look<F: Future + Unpin>(open: &mut F) -> Poll<F::Output> {
        poll!(tokio::task::unconstrained(open))
    }

    /// Everything that has reached the client since the last look, without the pings that only ask whether it's there.
    fn heard(reached: &mut mpsc::UnboundedReceiver<Message>) -> Vec<Vec<u8>> {
        let mut heard = Vec::new();
        while let Ok(message) = reached.try_recv() {
            if !message.is_ping() {
                heard.push(message.into_data());
            }
        }
        heard
    }

    /// A notice sent before the client's opening message waits: the answer to that comes first, then the notices, in
    /// the order they were sent. Nothing here depends on time: each look at the connection does all there is to do.
    #[rocket::async_test]
    async fn a_notice_waits_for_the_opening_message() {
        let (users, ana) = (no_one(), UserId::from("ana".to_owned()));
        let (mut open, client, mut reached) = connect(&users, &ana, LONG);
        assert!(look(&mut open).await.is_pending());
        users.send_update(&ana, b"first");
        users.send_update(&ana, b"second");
        assert!(look(&mut open).await.is_pending());
        assert!(heard(&mut reached).is_empty(), "nothing before the answer");

        client.unbounded_send(Ok(Message::text(OPENING))).unwrap();
        assert!(look(&mut open).await.is_pending());
        assert_eq!(heard(&mut reached), [INITIAL_RESPONSE.to_vec(), b"first".to_vec(), b"second".to_vec()]);

        users.send_update(&ana, b"third");
        assert!(look(&mut open).await.is_pending());
        assert_eq!(heard(&mut reached), [b"third".to_vec()], "and from then on right away");
    }

    /// Whoever sends never waits: not for a client that takes nothing in, and not for one that never sends its opening
    /// message. With as many notices waiting as may wait, each is closed, and the account's other connection gets
    /// every one right away.
    #[rocket::async_test]
    async fn a_full_connection_is_closed_and_no_one_waits_for_it() {
        let (users, ana) = (no_one(), UserId::from("ana".to_owned()));
        let (stuck, _stuck_client, _stuck_reached) = connect(&users, &ana, LONG);
        let (mut silent, _silent_client, mut silent_reached) = connect(&users, &ana, LONG);
        let (mut open, client, mut reached) = connect(&users, &ana, LONG);
        client.unbounded_send(Ok(Message::text(OPENING))).unwrap();
        for n in 0..WS_WAITING_NOTICES {
            users.send_update(&ana, n.to_string().as_bytes());
            assert!(look(&mut silent).await.is_pending());
            assert!(look(&mut open).await.is_pending());
            assert_eq!(heard(&mut reached).last(), Some(&n.to_string().into_bytes()));
        }
        assert_eq!(users.map.get("ana").unwrap().len(), 3);
        users.send_update(&ana, b"one more");
        assert!(look(&mut open).await.is_pending());
        assert_eq!(heard(&mut reached), [b"one more".to_vec()]);
        assert_eq!(users.map.get("ana").unwrap().len(), 2, "the one that takes nothing in gets no more");
        assert!(matches!(look(&mut silent).await, Poll::Ready(Ok(()))), "the one that never opened ends");
        assert!(heard(&mut silent_reached).is_empty());
        drop(stuck);
    }

    /// Signed out before its opening message came, a device's connection closes there and then, and hears nothing.
    #[rocket::async_test]
    async fn a_device_signed_out_before_it_opened_hears_nothing() {
        let (users, ana) = (no_one(), UserId::from("ana".to_owned()));
        let (mut open, _client, mut reached) = connect(&users, &ana, LONG);
        users.send_update(&ana, b"an update");
        let device = users.map.get("ana").unwrap()[0].1.clone();
        users.close_devices(&ana, &[device]);
        assert!(matches!(look(&mut open).await, Poll::Ready(Ok(()))));
        assert!(heard(&mut reached).is_empty());
    }

    /// The same for a sign-in that waits to be approved from another device.
    #[rocket::async_test]
    async fn a_full_connection_of_a_sign_in_is_closed() {
        let subscriptions = AnonymousWebSocketSubscriptions {
            map: Arc::new(dashmap::DashMap::new()),
            connections: Arc::new(dashmap::DashMap::new()),
        };
        let (full, _waiting) = tokio::sync::mpsc::channel::<Message>(1);
        let (other, mut to_other) = tokio::sync::mpsc::channel::<Message>(3);
        for sender in [full, other] {
            subscriptions.map.entry("request".to_owned()).or_default().push((uuid::Uuid::new_v4(), sender));
        }
        for _ in 0..3 {
            subscriptions.send_update("request", b"approved");
        }
        assert_eq!(subscriptions.map.get("request").unwrap().len(), 1);
        for _ in 0..3 {
            assert!(to_other.try_recv().is_ok());
        }
    }

    /// A client that never sends its opening message, or sends something else, is let go when its time is over. One
    /// that did stays.
    #[rocket::async_test]
    async fn a_client_that_never_opens_is_let_go() {
        let (users, ana, soon) = (no_one(), UserId::from("ana".to_owned()), Duration::from_millis(50));
        let (silent, _silent_client, mut silent_reached) = connect(&users, &ana, soon);
        let (other, other_client, mut other_reached) = connect(&users, &ana, soon);
        let (mut open, client, mut reached) = connect(&users, &ana, soon);
        other_client.unbounded_send(Ok(Message::text("{\"protocol\":\"json\",\"version\":1}\u{1e}"))).unwrap();
        client.unbounded_send(Ok(Message::text(OPENING))).unwrap();
        assert!(look(&mut open).await.is_pending());
        users.send_update(&ana, b"a notice");
        for ended in [silent, other] {
            assert!(tokio::time::timeout(LONG, ended).await.expect("it ends").is_ok());
        }
        assert!(look(&mut open).await.is_pending(), "it's as old as the others");
        assert_eq!(heard(&mut reached), [INITIAL_RESPONSE.to_vec(), b"a notice".to_vec()]);
        assert!(heard(&mut silent_reached).is_empty());
        assert!(heard(&mut other_reached).is_empty());
    }

    /// A client whose end takes nothing in.
    struct Stuck;

    impl Sink<Message> for Stuck {
        type Error = Infallible;

        fn poll_ready(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
            Poll::Pending
        }

        fn start_send(self: Pin<&mut Self>, _: Message) -> Result<(), Infallible> {
            Ok(())
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
            Poll::Pending
        }

        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
            Poll::Pending
        }
    }

    #[rocket::async_test]
    async fn a_client_that_takes_nothing_in_is_let_go() {
        let (_client, from_client) = mpsc::unbounded::<Result<Message, Infallible>>();
        let (_tx, rx) = tokio::sync::mpsc::channel::<Message>(1);
        let open = keep_open(from_client, Stuck, rx, LONG, Duration::from_millis(50));
        assert!(tokio::time::timeout(LONG, open).await.expect("it ends").is_ok());
    }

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
        users.send_update(&ana, b"an update");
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
        users.send_update(&ana.uuid, b"an update");
        assert!(to_laptop.recv().await.is_some(), "still open");
    }
}
