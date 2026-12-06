//! The community server engine ("dedicated servers", like a Discord guild).
//!
//! A server hosts named channels and relays messages between its members.
//! It is deliberately **zero-knowledge about content**: messages arrive as
//! [`SealedBox`]es encrypted with a key only members hold (it travels inside
//! the invite and is never sent to the server). The server stores and
//! forwards ciphertext, enforces membership and rate limits, and that's it.
//!
//! What the server *does* learn (metadata): member public keys and display
//! names, channel names, message sizes and timing.

use crate::crypto::SealedBox;
use crate::identity::{Identity, UserId};
use crate::net::{accept, SecureConn};
use crate::protocol::*;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch, Semaphore};

const IDENTITY_FILE: &str = "server_identity.bin";
const STATE_FILE: &str = "server_state.bin";
const HISTORY_PER_CHANNEL: usize = 500;
const HISTORY_ON_JOIN: usize = 200;
const MAX_CHANNELS: usize = 200;
const MAX_CONNECTIONS: usize = 1024;
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// Persistent server state.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServerState {
    pub name: String,
    pub token_hash: [u8; 32],
    pub owner: Option<UserId>,
    pub members: BTreeMap<UserId, String>,
    pub channels: Vec<ChannelInfo>,
    pub history: BTreeMap<u32, VecDeque<ChannelMessage>>,
    pub next_seq: u64,
    pub next_channel_id: u32,
}

fn token_hash(token: &[u8; 16]) -> [u8; 32] {
    crate::crypto::hash_labeled("groupchat/v1/join-token", token)
}

/// Normalize a channel name: lowercase, dashes, max 32 chars.
pub fn sanitize_channel_name(name: &str) -> Option<String> {
    let s: String = name
        .trim()
        .to_lowercase()
        .chars()
        .map(|c| if c.is_whitespace() { '-' } else { c })
        .filter(|c| c.is_alphanumeric() || *c == '-' || *c == '_')
        .take(32)
        .collect();
    (!s.is_empty()).then_some(s)
}

pub fn server_exists(dir: &Path) -> bool {
    dir.join(IDENTITY_FILE).exists() && dir.join(STATE_FILE).exists()
}

/// Initialise a new server in `dir`. Returns the server identity.
pub fn create_server(dir: &Path, name: &str, join_token: &[u8; 16]) -> Result<Identity> {
    if server_exists(dir) {
        bail!("a server already exists in {}", dir.display());
    }
    let identity = Identity::generate(name)?;
    let state = ServerState {
        name: crate::util::sanitize_name(name),
        token_hash: token_hash(join_token),
        owner: None,
        members: BTreeMap::new(),
        channels: vec![ChannelInfo { id: 1, name: "general".into() }],
        history: BTreeMap::new(),
        next_seq: 1,
        next_channel_id: 2,
    };
    crate::util::write_private_file(&dir.join(IDENTITY_FILE), &postcard::to_allocvec(&identity)?)?;
    crate::util::write_private_file(&dir.join(STATE_FILE), &postcard::to_allocvec(&state)?)?;
    Ok(identity)
}

pub fn load_server(dir: &Path) -> Result<(Identity, ServerState)> {
    let id = std::fs::read(dir.join(IDENTITY_FILE)).context("reading server identity")?;
    let st = std::fs::read(dir.join(STATE_FILE)).context("reading server state")?;
    Ok((postcard::from_bytes(&id)?, postcard::from_bytes(&st)?))
}

struct Client {
    tx: mpsc::Sender<ServerToClient>,
}

struct Hub {
    state: ServerState,
    online: HashMap<UserId, HashMap<u64, Client>>,
    dirty: bool,
    next_conn: u64,
}

impl Hub {
    fn member_info(&self, id: &UserId) -> MemberInfo {
        MemberInfo {
            user_id: *id,
            name: self.state.members.get(id).cloned().unwrap_or_default(),
            online: self.online.get(id).is_some_and(|c| !c.is_empty()),
            owner: self.state.owner == Some(*id),
        }
    }

    fn broadcast(&self, msg: &ServerToClient) {
        for conns in self.online.values() {
            for c in conns.values() {
                if c.tx.try_send(msg.clone()).is_err() {
                    tracing::warn!("dropping message for slow client");
                }
            }
        }
    }
}

/// A running server.
pub struct ServerHandle {
    pub server_id: UserId,
    pub local_addr: SocketAddr,
    shutdown: watch::Sender<bool>,
    done: tokio::sync::oneshot::Receiver<()>,
}

impl ServerHandle {
    /// Stop accepting connections, disconnect everyone and save state.
    pub async fn shutdown(self) {
        let _ = self.shutdown.send(true);
        let _ = self.done.await;
    }

    /// Wait until the server stops (it only stops when shut down).
    pub async fn wait(self) {
        let _ = self.done.await;
    }
}

fn save(dir: &Path, hub: &Mutex<Hub>) {
    let bytes = {
        let mut h = hub.lock().unwrap();
        if !h.dirty {
            return;
        }
        h.dirty = false;
        postcard::to_allocvec(&h.state)
    };
    match bytes {
        Ok(b) => {
            if let Err(e) = crate::util::write_private_file(&dir.join(STATE_FILE), &b) {
                tracing::error!("failed to save server state: {e}");
            }
        }
        Err(e) => tracing::error!("failed to encode server state: {e}"),
    }
}

/// Load the server in `dir` and start serving on `listen`.
pub async fn start_server(dir: PathBuf, listen: SocketAddr, suites: Vec<String>) -> Result<ServerHandle> {
    let (identity, state) = load_server(&dir)?;
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("cannot listen on {listen}"))?;
    let local_addr = listener.local_addr()?;
    let server_id = identity.user_id();
    let hub = Arc::new(Mutex::new(Hub { state, online: HashMap::new(), dirty: false, next_conn: 0 }));
    let identity = Arc::new(identity);
    let suites = Arc::new(suites);
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    let limit = Arc::new(Semaphore::new(MAX_CONNECTIONS));

    tracing::info!("server {} listening on {local_addr}", server_id.short());

    tokio::spawn(async move {
        let mut save_tick = tokio::time::interval(Duration::from_secs(3));
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                _ = save_tick.tick() => {
                    let (d, h) = (dir.clone(), hub.clone());
                    let _ = tokio::task::spawn_blocking(move || save(&d, &h)).await;
                }
                res = listener.accept() => {
                    let (stream, addr) = match res {
                        Ok(v) => v,
                        Err(e) => { tracing::warn!("accept: {e}"); continue; }
                    };
                    let Ok(permit) = limit.clone().try_acquire_owned() else {
                        tracing::warn!("connection limit reached, refusing {addr}");
                        continue;
                    };
                    let (hub, identity, suites) = (hub.clone(), identity.clone(), suites.clone());
                    let mut sd = shutdown_rx.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        tokio::select! {
                            r = handle_client(stream, hub, identity, suites) => {
                                if let Err(e) = r { tracing::debug!("client {addr}: {e:#}"); }
                            }
                            _ = sd.changed() => {}
                        }
                    });
                }
            }
        }
        let (d, h) = (dir.clone(), hub.clone());
        let _ = tokio::task::spawn_blocking(move || save(&d, &h)).await;
        let _ = done_tx.send(());
    });

    Ok(ServerHandle { server_id, local_addr, shutdown: shutdown_tx, done: done_rx })
}

/// Token bucket: `burst` messages, refilling `rate` per second.
struct RateLimit {
    tokens: f64,
    last: Instant,
}

impl RateLimit {
    const BURST: f64 = 20.0;
    const RATE: f64 = 5.0;
    fn new() -> Self {
        Self { tokens: Self::BURST, last: Instant::now() }
    }
    fn allow(&mut self) -> bool {
        let now = Instant::now();
        self.tokens = (self.tokens + now.duration_since(self.last).as_secs_f64() * Self::RATE).min(Self::BURST);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

fn valid_sealed(s: &SealedBox) -> bool {
    s.cipher.len() <= 32 && s.nonce.len() <= 32 && s.ciphertext.len() <= crate::MAX_TEXT_LEN + 1024
}

async fn handle_client(
    stream: tokio::net::TcpStream,
    hub: Arc<Mutex<Hub>>,
    identity: Arc<Identity>,
    suites: Arc<Vec<String>>,
) -> Result<()> {
    let SecureConn { peer, mut sender, mut receiver } = accept(stream, &identity, &suites).await?;
    let user = peer.user_id;

    // The first message must be a join request.
    let first: ClientToServer = tokio::time::timeout(Duration::from_secs(15), receiver.recv()).await??;
    let ClientToServer::Join { token } = first else { bail!("expected join") };

    let (tx, mut rx) = mpsc::channel::<ServerToClient>(1024);
    let allowed = {
        let h = hub.lock().unwrap();
        h.state.members.contains_key(&user) || token_hash(&token) == h.state.token_hash
    };
    if !allowed {
        sender.send(&ServerToClient::Denied { reason: "invalid invite".into() }).await?;
        bail!("{} denied: bad token", user.short());
    }
    let conn_id;
    {
        let mut h = hub.lock().unwrap();
        h.state.members.insert(user, peer.display_name.clone());
        if h.state.owner.is_none() {
            h.state.owner = Some(user);
        }
        h.dirty = true;
        conn_id = h.next_conn;
        h.next_conn += 1;
        h.online.entry(user).or_default().insert(conn_id, Client { tx: tx.clone() });

        let members = h.state.members.keys().map(|id| h.member_info(id)).collect();
        let _ = tx.try_send(ServerToClient::Welcome {
            server_name: h.state.name.clone(),
            channels: h.state.channels.clone(),
            members,
        });
        for q in h.state.history.values() {
            for m in q.iter().skip(q.len().saturating_sub(HISTORY_ON_JOIN)) {
                let _ = tx.try_send(ServerToClient::Message { msg: m.clone(), history: true });
            }
        }
        let info = h.member_info(&user);
        h.broadcast(&ServerToClient::MemberUpdate(info));
    }
    tracing::info!("{} ({}) joined", peer.display_name, user.short());

    let writer = tokio::spawn(async move {
        while let Some(m) = rx.recv().await {
            if sender.send(&m).await.is_err() {
                break;
            }
        }
        sender.shutdown().await;
    });

    let mut rl = RateLimit::new();
    let mut strikes = 0u32;
    let result: Result<()> = async {
        loop {
            let msg: ClientToServer = tokio::time::timeout(IDLE_TIMEOUT, receiver.recv())
                .await
                .context("idle timeout")??;
            if !rl.allow() {
                strikes += 1;
                if strikes > 50 {
                    bail!("rate limit abuse");
                }
                let _ = tx.try_send(ServerToClient::Error { message: "slow down".into() });
                continue;
            }
            match msg {
                ClientToServer::Ping => {
                    let _ = tx.try_send(ServerToClient::Pong);
                }
                ClientToServer::Join { .. } => {}
                ClientToServer::Send { channel, sealed } => {
                    let mut h = hub.lock().unwrap();
                    if !valid_sealed(&sealed) || !h.state.channels.iter().any(|c| c.id == channel) {
                        let _ = tx.try_send(ServerToClient::Error { message: "invalid message".into() });
                        continue;
                    }
                    let msg = ChannelMessage {
                        channel,
                        seq: h.state.next_seq,
                        from: user,
                        server_ts: crate::util::now_millis(),
                        sealed,
                    };
                    h.state.next_seq += 1;
                    let q = h.state.history.entry(channel).or_default();
                    q.push_back(msg.clone());
                    while q.len() > HISTORY_PER_CHANNEL {
                        q.pop_front();
                    }
                    h.dirty = true;
                    h.broadcast(&ServerToClient::Message { msg, history: false });
                }
                ClientToServer::CreateChannel { name } => {
                    let mut h = hub.lock().unwrap();
                    let err = if h.state.owner != Some(user) {
                        Some("only the server owner can create channels")
                    } else if h.state.channels.len() >= MAX_CHANNELS {
                        Some("too many channels")
                    } else {
                        None
                    };
                    match (err, sanitize_channel_name(&name)) {
                        (Some(e), _) => {
                            let _ = tx.try_send(ServerToClient::Error { message: e.into() });
                        }
                        (None, None) => {
                            let _ = tx.try_send(ServerToClient::Error { message: "invalid channel name".into() });
                        }
                        (None, Some(name)) => {
                            let info = ChannelInfo { id: h.state.next_channel_id, name };
                            h.state.next_channel_id += 1;
                            h.state.channels.push(info.clone());
                            h.dirty = true;
                            h.broadcast(&ServerToClient::ChannelCreated(info));
                        }
                    }
                }
            }
        }
    }
    .await;

    {
        let mut h = hub.lock().unwrap();
        if let Some(conns) = h.online.get_mut(&user) {
            conns.remove(&conn_id);
            if conns.is_empty() {
                h.online.remove(&user);
            }
        }
        let info = h.member_info(&user);
        h.broadcast(&ServerToClient::MemberUpdate(info));
    }
    drop(tx);
    let _ = writer.await;
    tracing::info!("{} left", user.short());
    result
}
