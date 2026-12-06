//! Background network service.
//!
//! Runs a Tokio runtime on its own thread. The UI sends [`Command`]s and
//! receives [`Event`]s; all sockets and cryptography live here.

use crate::profile::{ChatMessage, Delivery};
use anyhow::anyhow;
use eframe::egui;
use gc_core::codes::ServerInvite;
use gc_core::identity::{Identity, UserId};
use gc_core::net::{accept, connect, SecureConn};
use gc_core::protocol::*;
use gc_core::server::{start_server, ServerHandle};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

const PING_INTERVAL: Duration = Duration::from_secs(25);
const PEER_IDLE_TIMEOUT: Duration = Duration::from_secs(80);

pub enum Command {
    /// Send a message to a peer, connecting first if necessary.
    SendPeer { to: UserId, addr: Option<String>, msg: PeerMsg },
    /// Open a connection to a peer (no message).
    Connect { to: UserId, addr: String },
    JoinServer { invite: ServerInvite },
    LeaveServer { server: UserId },
    ServerSend { server: UserId, channel: u32, text: String, cipher: String },
    ServerCreateChannel { server: UserId, name: String },
    HostServer { dir: PathBuf, port: u16 },
    Shutdown(std::sync::mpsc::Sender<()>),
}

#[derive(Debug)]
pub enum ServerEvent {
    Connecting,
    Connected { suite: &'static str },
    Disconnected(String),
    Denied(String),
    Welcome { name: String, channels: Vec<ChannelInfo>, members: Vec<MemberInfo> },
    ChannelCreated(ChannelInfo),
    Message { channel: u32, msg: ChatMessage, history: bool },
    Member(MemberInfo),
    Error(String),
}

#[derive(Debug)]
pub enum Event {
    Listening(SocketAddr),
    ListenError(String),
    PeerUp { user: UserId, name: String, suite: &'static str },
    PeerAddr { user: UserId, addr: String },
    PeerDown { user: UserId },
    Peer { from: UserId, msg: PeerMsg },
    SendFailed { to: UserId, ids: Vec<MessageId>, error: String },
    Server { server: UserId, ev: ServerEvent },
    HostStarted { addr: SocketAddr },
    HostError(String),
}

#[derive(Clone)]
struct Emitter {
    tx: std::sync::mpsc::Sender<Event>,
    ctx: egui::Context,
}

impl Emitter {
    fn emit(&self, ev: Event) {
        let _ = self.tx.send(ev);
        self.ctx.request_repaint();
    }
    fn server(&self, server: UserId, ev: ServerEvent) {
        self.emit(Event::Server { server, ev });
    }
}

pub struct NetHandle {
    tx: mpsc::UnboundedSender<Input>,
    pub events: std::sync::mpsc::Receiver<Event>,
}

impl NetHandle {
    pub fn send(&self, cmd: Command) {
        let _ = self.tx.send(Input::Cmd(cmd));
    }

    /// Stop hosted servers cleanly (saves their state). Blocks briefly.
    pub fn shutdown(&self) {
        let (tx, rx) = std::sync::mpsc::channel();
        self.send(Command::Shutdown(tx));
        let _ = rx.recv_timeout(Duration::from_secs(3));
    }
}

pub struct NetConfig {
    pub identity: Identity,
    pub listen_port: u16,
    pub suites: Vec<String>,
}

pub fn spawn(cfg: NetConfig, ctx: egui::Context) -> NetHandle {
    let (tx, rx) = mpsc::unbounded_channel();
    let (etx, erx) = std::sync::mpsc::channel();
    let emit = Emitter { tx: etx, ctx };
    let inbox = tx.clone();
    std::thread::Builder::new()
        .name("network".into())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("tokio runtime");
            rt.block_on(async move {
                let actor = Actor {
                    identity: Arc::new(cfg.identity),
                    suites: Arc::new(cfg.suites),
                    listen_port: cfg.listen_port,
                    inbox,
                    emit,
                    peers: HashMap::new(),
                    pending: HashMap::new(),
                    servers: HashMap::new(),
                    hosted: Vec::new(),
                    next_conn: 0,
                };
                actor.run(rx).await;
            });
        })
        .expect("spawn network thread");
    NetHandle { tx, events: erx }
}

enum Input {
    Cmd(Command),
    PeerReady(Box<SecureConn>),
    PeerClosed { user: UserId, conn_id: u64 },
    ConnectFailed { user: UserId, error: String },
}

struct Actor {
    identity: Arc<Identity>,
    suites: Arc<Vec<String>>,
    listen_port: u16,
    inbox: mpsc::UnboundedSender<Input>,
    emit: Emitter,
    peers: HashMap<UserId, (u64, mpsc::Sender<PeerMsg>)>,
    /// Messages waiting for an outbound connection attempt to finish.
    pending: HashMap<UserId, Vec<PeerMsg>>,
    servers: HashMap<UserId, mpsc::UnboundedSender<ServerCmd>>,
    hosted: Vec<ServerHandle>,
    next_conn: u64,
}

fn message_id(m: &PeerMsg) -> Option<MessageId> {
    match m {
        PeerMsg::Direct { id, .. } | PeerMsg::GroupMessage { id, .. } => Some(*id),
        _ => None,
    }
}

impl Actor {
    async fn run(mut self, mut rx: mpsc::UnboundedReceiver<Input>) {
        self.start_listener().await;
        while let Some(input) = rx.recv().await {
            match input {
                Input::Cmd(Command::Shutdown(done)) => {
                    for h in self.hosted.drain(..) {
                        h.shutdown().await;
                    }
                    let _ = done.send(());
                    return;
                }
                Input::Cmd(cmd) => self.command(cmd).await,
                Input::PeerReady(conn) => self.peer_ready(*conn),
                Input::PeerClosed { user, conn_id } => {
                    if self.peers.get(&user).is_some_and(|(id, _)| *id == conn_id) {
                        self.peers.remove(&user);
                        self.emit.emit(Event::PeerDown { user });
                    }
                }
                Input::ConnectFailed { user, error } => {
                    let ids = self.pending.remove(&user).unwrap_or_default().iter().filter_map(message_id).collect();
                    self.emit.emit(Event::SendFailed { to: user, ids, error });
                }
            }
        }
    }

    async fn start_listener(&self) {
        let addr = SocketAddr::from(([0, 0, 0, 0], self.listen_port));
        let listener = match tokio::net::TcpListener::bind(addr).await {
            Ok(l) => l,
            Err(e) => {
                self.emit.emit(Event::ListenError(format!("cannot listen on port {}: {e}", self.listen_port)));
                return;
            }
        };
        self.emit.emit(Event::Listening(listener.local_addr().unwrap_or(addr)));
        let (identity, suites, inbox) = (self.identity.clone(), self.suites.clone(), self.inbox.clone());
        tokio::spawn(async move {
            loop {
                let Ok((stream, from)) = listener.accept().await else { continue };
                let (identity, suites, inbox) = (identity.clone(), suites.clone(), inbox.clone());
                tokio::spawn(async move {
                    match accept(stream, &identity, &suites).await {
                        Ok(conn) => {
                            let _ = inbox.send(Input::PeerReady(Box::new(conn)));
                        }
                        Err(e) => tracing::info!("inbound connection from {from} rejected: {e:#}"),
                    }
                });
            }
        });
    }

    fn connect_peer(&self, to: UserId, addr: String) {
        let (identity, suites, inbox) = (self.identity.clone(), self.suites.clone(), self.inbox.clone());
        tokio::spawn(async move {
            match connect(&addr, &identity, &suites, Some(to)).await {
                Ok(conn) => {
                    let _ = inbox.send(Input::PeerReady(Box::new(conn)));
                }
                Err(e) => {
                    let _ = inbox.send(Input::ConnectFailed { user: to, error: format!("{e:#}") });
                }
            }
        });
    }

    fn peer_ready(&mut self, conn: SecureConn) {
        let user = conn.peer.user_id;
        let conn_id = self.next_conn;
        self.next_conn += 1;
        let (tx, rx) = mpsc::channel(512);
        let _ = tx.try_send(PeerMsg::Announce { listen_port: Some(self.listen_port) });
        self.emit.emit(Event::PeerUp { user, name: conn.peer.display_name.clone(), suite: conn.peer.suite });
        tokio::spawn(peer_session(conn, rx, conn_id, self.inbox.clone(), self.emit.clone()));
        for m in self.pending.remove(&user).unwrap_or_default() {
            let _ = tx.try_send(m);
        }
        // Replacing the old sender closes the old session's writer.
        self.peers.insert(user, (conn_id, tx));
    }

    async fn command(&mut self, cmd: Command) {
        match cmd {
            Command::SendPeer { to, addr, msg } => {
                if let Some((_, tx)) = self.peers.get(&to) {
                    match tx.try_send(msg) {
                        Ok(()) => (),
                        Err(mpsc::error::TrySendError::Full(m)) => {
                            let ids = message_id(&m).into_iter().collect();
                            self.emit.emit(Event::SendFailed { to, ids, error: "peer is not keeping up".into() });
                        }
                        Err(mpsc::error::TrySendError::Closed(m)) => {
                            self.peers.remove(&to);
                            self.queue_and_connect(to, addr, m);
                        }
                    }
                } else {
                    self.queue_and_connect(to, addr, msg);
                }
            }
            Command::Connect { to, addr } => {
                if !self.peers.contains_key(&to) && !self.pending.contains_key(&to) {
                    self.pending.insert(to, Vec::new());
                    self.connect_peer(to, addr);
                }
            }
            Command::JoinServer { invite } => {
                let id = invite.server_id;
                if self.servers.contains_key(&id) {
                    return;
                }
                let (tx, rx) = mpsc::unbounded_channel();
                self.servers.insert(id, tx);
                tokio::spawn(server_client(invite, self.identity.clone(), self.suites.clone(), rx, self.emit.clone()));
            }
            Command::LeaveServer { server } => {
                if let Some(tx) = self.servers.remove(&server) {
                    let _ = tx.send(ServerCmd::Leave);
                }
            }
            Command::ServerSend { server, channel, text, cipher } => {
                if let Some(tx) = self.servers.get(&server) {
                    let _ = tx.send(ServerCmd::Send { channel, text, cipher });
                }
            }
            Command::ServerCreateChannel { server, name } => {
                if let Some(tx) = self.servers.get(&server) {
                    let _ = tx.send(ServerCmd::CreateChannel { name });
                }
            }
            Command::HostServer { dir, port } => {
                let listen = SocketAddr::from(([0, 0, 0, 0], port));
                match start_server(dir, listen, self.suites.to_vec()).await {
                    Ok(h) => {
                        self.emit.emit(Event::HostStarted { addr: h.local_addr });
                        self.hosted.push(h);
                    }
                    Err(e) => self.emit.emit(Event::HostError(format!("{e:#}"))),
                }
            }
            Command::Shutdown(_) => unreachable!(),
        }
    }

    fn queue_and_connect(&mut self, to: UserId, addr: Option<String>, msg: PeerMsg) {
        if let Some(q) = self.pending.get_mut(&to) {
            q.push(msg); // a connection attempt is already in flight
            return;
        }
        match addr {
            Some(addr) => {
                self.pending.insert(to, vec![msg]);
                self.connect_peer(to, addr);
            }
            None => {
                let ids = message_id(&msg).into_iter().collect();
                self.emit.emit(Event::SendFailed { to, ids, error: "no known address for this person".into() });
            }
        }
    }
}

async fn peer_session(
    conn: SecureConn,
    mut rx: mpsc::Receiver<PeerMsg>,
    conn_id: u64,
    inbox: mpsc::UnboundedSender<Input>,
    emit: Emitter,
) {
    let SecureConn { peer, mut sender, mut receiver } = conn;
    let user = peer.user_id;
    let writer = async {
        let mut ping = tokio::time::interval(PING_INTERVAL);
        loop {
            tokio::select! {
                m = rx.recv() => match m {
                    Some(m) => sender.send(&m).await?,
                    None => return Ok::<_, anyhow::Error>(()),
                },
                _ = ping.tick() => sender.send(&PeerMsg::Ping).await?,
            }
        }
    };
    let reader = async {
        loop {
            let msg: PeerMsg = tokio::time::timeout(PEER_IDLE_TIMEOUT, receiver.recv())
                .await
                .map_err(|_| anyhow!("peer timed out"))??;
            match msg {
                PeerMsg::Ping | PeerMsg::Pong => {}
                PeerMsg::Announce { listen_port: Some(port) } => {
                    let addr = SocketAddr::new(peer.remote_addr.ip(), port).to_string();
                    emit.emit(Event::PeerAddr { user, addr });
                }
                PeerMsg::Announce { listen_port: None } => {}
                PeerMsg::Direct { ref text, .. } | PeerMsg::GroupMessage { ref text, .. }
                    if text.len() > gc_core::MAX_TEXT_LEN => {}
                other => emit.emit(Event::Peer { from: user, msg: other }),
            }
        }
        #[allow(unreachable_code)]
        Ok::<_, anyhow::Error>(())
    };
    let res = tokio::select! { r = writer => r, r = reader => r };
    if let Err(e) = res {
        tracing::info!("session with {} ended: {e:#}", user.short());
    }
    let _ = inbox.send(Input::PeerClosed { user, conn_id });
}

enum ServerCmd {
    Send { channel: u32, text: String, cipher: String },
    CreateChannel { name: String },
    Leave,
}

enum SessionEnd {
    Leave,
    Denied(String),
    Error(anyhow::Error),
}

async fn server_client(
    invite: ServerInvite,
    identity: Arc<Identity>,
    suites: Arc<Vec<String>>,
    mut cmds: mpsc::UnboundedReceiver<ServerCmd>,
    emit: Emitter,
) {
    let sid = invite.server_id;
    let mut backoff = Duration::from_secs(1);
    loop {
        emit.server(sid, ServerEvent::Connecting);
        match connect(&invite.addr, &identity, &suites, Some(sid)).await {
            Ok(conn) => {
                backoff = Duration::from_secs(1);
                emit.server(sid, ServerEvent::Connected { suite: conn.peer.suite });
                match server_session(conn, &invite, &identity, &mut cmds, &emit).await {
                    SessionEnd::Leave => return,
                    SessionEnd::Denied(r) => {
                        emit.server(sid, ServerEvent::Denied(r));
                        return;
                    }
                    SessionEnd::Error(e) => emit.server(sid, ServerEvent::Disconnected(format!("{e:#}"))),
                }
            }
            Err(e) => emit.server(sid, ServerEvent::Disconnected(format!("{e:#}"))),
        }
        // Wait before reconnecting, still answering commands.
        let sleep = tokio::time::sleep(backoff);
        tokio::pin!(sleep);
        loop {
            tokio::select! {
                _ = &mut sleep => break,
                c = cmds.recv() => match c {
                    None | Some(ServerCmd::Leave) => return,
                    Some(_) => emit.server(sid, ServerEvent::Error("not connected – message not sent".into())),
                },
            }
        }
        backoff = (backoff * 2).min(Duration::from_secs(60));
    }
}

async fn server_session(
    conn: SecureConn,
    invite: &ServerInvite,
    identity: &Identity,
    cmds: &mut mpsc::UnboundedReceiver<ServerCmd>,
    emit: &Emitter,
) -> SessionEnd {
    let sid = invite.server_id;
    let SecureConn { mut sender, mut receiver, .. } = conn;
    if let Err(e) = sender.send(&ClientToServer::Join { token: invite.join_token }).await {
        return SessionEnd::Error(e);
    }
    let writer = async {
        let mut ping = tokio::time::interval(PING_INTERVAL);
        loop {
            let out = tokio::select! {
                c = cmds.recv() => match c {
                    None | Some(ServerCmd::Leave) => return SessionEnd::Leave,
                    Some(ServerCmd::CreateChannel { name }) => ClientToServer::CreateChannel { name },
                    Some(ServerCmd::Send { channel, text, cipher }) => {
                        match seal_channel_message(invite, identity, channel, &text, &cipher) {
                            Ok((_, sealed)) => ClientToServer::Send { channel, sealed },
                            Err(e) => {
                                emit.server(sid, ServerEvent::Error(format!("encryption failed: {e}")));
                                continue;
                            }
                        }
                    }
                },
                _ = ping.tick() => ClientToServer::Ping,
            };
            if let Err(e) = sender.send(&out).await {
                return SessionEnd::Error(e);
            }
        }
    };
    let reader = async {
        loop {
            let msg: ServerToClient = match tokio::time::timeout(PEER_IDLE_TIMEOUT, receiver.recv()).await {
                Ok(Ok(m)) => m,
                Ok(Err(e)) => return SessionEnd::Error(e),
                Err(_) => return SessionEnd::Error(anyhow!("server timed out")),
            };
            let ev = match msg {
                ServerToClient::Pong => continue,
                ServerToClient::Denied { reason } => return SessionEnd::Denied(reason),
                ServerToClient::Welcome { server_name, channels, members } => {
                    ServerEvent::Welcome { name: server_name, channels, members }
                }
                ServerToClient::ChannelCreated(c) => ServerEvent::ChannelCreated(c),
                ServerToClient::MemberUpdate(m) => ServerEvent::Member(m),
                ServerToClient::Error { message } => ServerEvent::Error(message),
                ServerToClient::Message { msg, history } => {
                    let chat = match open_channel_message(invite, &msg) {
                        Ok(p) => ChatMessage {
                            id: p.id,
                            author: msg.from,
                            ts: p.ts,
                            text: p.text,
                            status: Delivery::Received,
                        },
                        Err(e) => ChatMessage {
                            id: gc_core::util::new_message_id(),
                            author: msg.from,
                            ts: msg.server_ts,
                            text: format!("⚠ message could not be decrypted or verified ({e})"),
                            status: Delivery::Failed,
                        },
                    };
                    ServerEvent::Message { channel: msg.channel, msg: chat, history }
                }
            };
            emit.server(sid, ev);
        }
    };
    tokio::select! { r = writer => r, r = reader => r }
}
