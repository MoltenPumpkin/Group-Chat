//! The user interface.

use crate::net::{self, Command, Event, NetConfig, NetHandle, ServerEvent};
use crate::profile::*;
use crate::theme;
use crate::util::{format_time, user_color};
use eframe::egui::{self, Align, Align2, Color32, CornerRadius, FontId, Key, Layout, Margin, RichText, Sense, Stroke};
use gc_core::codes::{ContactCode, ServerInvite};
use gc_core::crypto::{message_ciphers, transport_suite, TRANSPORT_SUITES};
use gc_core::identity::UserId;
use gc_core::protocol::*;
use gc_core::util::{new_message_id, now_millis, random_bytes, sanitize_name};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::{Duration, Instant};

pub struct App {
    profile_name: String,
    port_override: Option<u16>,
    screen: Screen,
}

enum Screen {
    Login(Login),
    Main(Box<Main>),
}

impl App {
    pub fn new(profile_name: String, port_override: Option<u16>) -> Self {
        let screen = Screen::Login(Login::new(&profile_name));
        Self { profile_name, port_override, screen }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let next = match &mut self.screen {
            Screen::Login(l) => l.ui(ctx).map(|(store, mut profile)| {
                if let Some(p) = self.port_override {
                    profile.settings.listen_port = p;
                }
                Screen::Main(Box::new(Main::new(store, profile, ctx)))
            }),
            Screen::Main(m) => {
                m.update(ctx);
                m.lock_requested.then(|| {
                    m.save();
                    m.net.shutdown();
                    Screen::Login(Login::new(&self.profile_name))
                })
            }
        };
        if let Some(s) = next {
            self.screen = s;
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if let Screen::Main(m) = &mut self.screen {
            m.save();
            m.net.shutdown();
        }
    }
}

// ---------------------------------------------------------------------------
// Login / profile creation
// ---------------------------------------------------------------------------

struct Login {
    store: Option<ProfileStore>,
    profile_name: String,
    name: String,
    password: String,
    confirm: String,
    error: Option<String>,
}

impl Login {
    fn new(profile_name: &str) -> Self {
        let (store, error) = match ProfileStore::new(profile_name) {
            Ok(s) => (Some(s), None),
            Err(e) => (None, Some(e.to_string())),
        };
        Self {
            store,
            profile_name: profile_name.to_string(),
            name: String::new(),
            password: String::new(),
            confirm: String::new(),
            error,
        }
    }

    fn ui(&mut self, ctx: &egui::Context) -> Option<(ProfileStore, Profile)> {
        let mut result = None;
        let exists = self.store.as_ref().is_some_and(|s| s.exists());
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(theme::RAIL))
            .show(ctx, |ui| {
                ui.add_space((ui.available_height() / 2.0 - 230.0).max(20.0));
                ui.vertical_centered(|ui| {
                    egui::Frame::new()
                        .fill(theme::SIDEBAR)
                        .corner_radius(CornerRadius::same(14))
                        .inner_margin(Margin::same(32))
                        .stroke(Stroke::new(1.0f32, theme::SELECTED))
                        .show(ui, |ui| {
                            ui.set_width(380.0);
                            ui.vertical_centered(|ui| {
                                ui.label(RichText::new("🔐").size(40.0));
                                ui.label(RichText::new("GroupChat").size(28.0).strong());
                                ui.label(
                                    RichText::new("End-to-end encrypted · peer-to-peer · self-hosted")
                                        .color(theme::MUTED),
                                );
                                ui.add_space(4.0);
                                ui.label(RichText::new(format!("profile: {}", self.profile_name)).small().color(theme::MUTED));
                            });
                            ui.add_space(18.0);
                            let enter = if exists { self.unlock_form(ui) } else { self.create_form(ui) };
                            if let Some(err) = &self.error {
                                ui.add_space(8.0);
                                ui.colored_label(theme::DANGER, err);
                            }
                            if enter {
                                result = if exists { self.unlock() } else { self.create() };
                            }
                        });
                });
            });
        result
    }

    fn password_field(ui: &mut egui::Ui, value: &mut String, hint: &str) -> egui::Response {
        ui.add(
            egui::TextEdit::singleline(value)
                .password(true)
                .hint_text(hint)
                .desired_width(f32::INFINITY)
                .margin(egui::vec2(10.0, 8.0)),
        )
    }

    fn unlock_form(&mut self, ui: &mut egui::Ui) -> bool {
        ui.label("Password");
        let r = Self::password_field(ui, &mut self.password, "Unlock your profile");
        if !r.has_focus() && self.password.is_empty() {
            r.request_focus();
        }
        let submitted = r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
        ui.add_space(10.0);
        let clicked = ui
            .add_sized([ui.available_width(), 36.0], theme::primary_button("Unlock"))
            .clicked();
        submitted || clicked
    }

    fn create_form(&mut self, ui: &mut egui::Ui) -> bool {
        ui.label(RichText::new("Create your identity").strong());
        ui.label(
            RichText::new("A new cryptographic identity is generated on this computer. Nothing is sent to any server.")
                .small()
                .color(theme::MUTED),
        );
        ui.add_space(8.0);
        ui.label("Display name");
        ui.add(egui::TextEdit::singleline(&mut self.name).hint_text("How others see you").desired_width(f32::INFINITY).margin(egui::vec2(10.0, 8.0)));
        ui.label("Password");
        Self::password_field(ui, &mut self.password, "At least 8 characters");
        ui.label("Confirm password");
        let r = Self::password_field(ui, &mut self.confirm, "Repeat password");
        let submitted = r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
        ui.label(
            RichText::new("Your profile, keys and history are encrypted with this password (Argon2id + XChaCha20-Poly1305). It cannot be recovered.")
                .small()
                .color(theme::MUTED),
        );
        ui.add_space(10.0);
        let clicked = ui
            .add_sized([ui.available_width(), 36.0], theme::primary_button("Create identity"))
            .clicked();
        submitted || clicked
    }

    fn unlock(&mut self) -> Option<(ProfileStore, Profile)> {
        let mut store = self.store.take()?;
        match store.unlock(&self.password) {
            Ok(p) => {
                self.password.clear();
                Some((store, p))
            }
            Err(e) => {
                self.error = Some(e.to_string());
                self.password.clear();
                self.store = Some(store);
                None
            }
        }
    }

    fn create(&mut self) -> Option<(ProfileStore, Profile)> {
        if self.name.trim().is_empty() {
            self.error = Some("Please choose a display name".into());
            return None;
        }
        if self.password.chars().count() < 8 {
            self.error = Some("Password must be at least 8 characters".into());
            return None;
        }
        if self.password != self.confirm {
            self.error = Some("Passwords do not match".into());
            return None;
        }
        let mut store = self.store.take()?;
        let res = Profile::new(&self.name).and_then(|p| store.create(&self.password, &p).map(|_| p));
        self.password.clear();
        self.confirm.clear();
        match res {
            Ok(p) => Some((store, p)),
            Err(e) => {
                self.error = Some(format!("{e:#}"));
                self.store = Some(store);
                None
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Main window
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Conv {
    None,
    Direct(UserId),
    Group(GroupId),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum View {
    Home(Conv),
    Server(UserId, u32),
}

enum SrvStatus {
    Connecting,
    Online,
    Offline(String),
    Denied(String),
}

struct ServerRt {
    name: String,
    status: SrvStatus,
    suite: Option<&'static str>,
    channels: Vec<ChannelInfo>,
    members: BTreeMap<UserId, MemberInfo>,
    messages: HashMap<u32, Vec<ChatMessage>>,
    seen: HashSet<MessageId>,
    unread: HashMap<u32, usize>,
}

impl ServerRt {
    fn new(name: &str) -> Self {
        Self {
            name: name.to_string(),
            status: SrvStatus::Connecting,
            suite: None,
            channels: Vec::new(),
            members: BTreeMap::new(),
            messages: HashMap::new(),
            seen: HashSet::new(),
            unread: HashMap::new(),
        }
    }
}

enum Modal {
    AddContact { code: String, error: Option<String> },
    MyCode,
    NewGroup { name: String, selected: BTreeSet<UserId> },
    AddMembers { group: GroupId, selected: BTreeSet<UserId> },
    AddServer,
    JoinServer { code: String, error: Option<String> },
    HostServer { name: String, port: String, host: String, error: Option<String> },
    ShowInvite { title: String, code: String },
    CreateChannel { server: UserId, name: String },
    Settings { draft: Settings, name: String },
    Contact { user: UserId, name: String, addr: String },
}

struct Toast {
    text: String,
    error: bool,
    at: Instant,
}

struct Main {
    store: ProfileStore,
    p: Profile,
    net: NetHandle,
    me: UserId,
    dirty: bool,
    last_save: Instant,
    last_retry: Instant,
    view: View,
    online: HashMap<UserId, &'static str>,
    servers: HashMap<UserId, ServerRt>,
    composer: String,
    modal: Option<Modal>,
    toasts: Vec<Toast>,
    listen_status: String,
    lock_requested: bool,
}

impl Main {
    fn new(store: ProfileStore, p: Profile, ctx: &egui::Context) -> Self {
        let net = net::spawn(
            NetConfig {
                identity: p.identity.clone(),
                listen_port: p.settings.listen_port,
                suites: p.settings.transport_suites.clone(),
            },
            ctx.clone(),
        );
        for h in &p.hosted {
            net.send(Command::HostServer { dir: store.hosted_dir(&h.dir_name), port: h.port });
        }
        let mut servers = HashMap::new();
        for inv in &p.servers {
            servers.insert(inv.server_id, ServerRt::new(&inv.name));
            net.send(Command::JoinServer { invite: inv.clone() });
        }
        // Say hello to every contact we know how to reach (presence).
        for (id, c) in &p.contacts {
            if let Some(addr) = &c.addr {
                net.send(Command::Connect { to: *id, addr: addr.clone() });
            }
        }
        Self {
            me: p.identity.user_id(),
            store,
            p,
            net,
            dirty: false,
            last_save: Instant::now(),
            last_retry: Instant::now(),
            view: View::Home(Conv::None),
            online: HashMap::new(),
            servers,
            composer: String::new(),
            modal: None,
            toasts: Vec::new(),
            listen_status: "Starting…".into(),
            lock_requested: false,
        }
    }

    fn save(&mut self) {
        if let Err(e) = self.store.save(&self.p) {
            self.toast_err(format!("Saving failed: {e:#}"));
        }
        self.dirty = false;
        self.last_save = Instant::now();
    }

    fn toast(&mut self, text: impl Into<String>) {
        self.toasts.push(Toast { text: text.into(), error: false, at: Instant::now() });
    }

    fn toast_err(&mut self, text: impl Into<String>) {
        self.toasts.push(Toast { text: text.into(), error: true, at: Instant::now() });
    }

    fn name_of(&self, id: &UserId) -> String {
        if *id == self.me {
            return self.p.identity.display_name.clone();
        }
        if let Some(c) = self.p.contacts.get(id) {
            return c.name.clone();
        }
        for s in self.servers.values() {
            if let Some(m) = s.members.get(id) {
                return m.name.clone();
            }
        }
        for g in self.p.groups.values() {
            if let Some(m) = g.info.members.iter().find(|m| m.user_id == *id) {
                return m.name.clone();
            }
        }
        id.short()
    }

    fn addr_of(&self, id: &UserId) -> Option<String> {
        self.p.contacts.get(id).and_then(|c| c.addr.clone()).or_else(|| {
            self.p
                .groups
                .values()
                .flat_map(|g| g.info.members.iter())
                .find(|m| m.user_id == *id)
                .and_then(|m| m.addr.clone())
        })
    }

    // ---------------------------------------------------------------- events

    fn update(&mut self, ctx: &egui::Context) {
        while let Ok(ev) = self.net.events.try_recv() {
            self.handle_event(ev);
        }
        if self.last_retry.elapsed() > Duration::from_secs(45) {
            self.last_retry = Instant::now();
            self.retry_undelivered();
        }
        if self.dirty && self.last_save.elapsed() > Duration::from_millis(1500) {
            self.save();
        }

        self.rail(ctx);
        self.sidebar(ctx);
        self.right_panel(ctx);
        self.header(ctx);
        self.composer(ctx);
        self.messages(ctx);
        if let Some(mut m) = self.modal.take() {
            let keep = self.show_modal(ctx, &mut m);
            if keep && self.modal.is_none() {
                self.modal = Some(m);
            }
        }
        self.show_toasts(ctx);
        // Periodic repaint for timers (toasts, retries, autosave).
        ctx.request_repaint_after(Duration::from_secs(1));
    }

    fn handle_event(&mut self, ev: Event) {
        match ev {
            Event::Listening(a) => self.listen_status = format!("Accepting direct connections on port {}", a.port()),
            Event::ListenError(e) => {
                self.listen_status = e.clone();
                self.toast_err(e);
            }
            Event::PeerUp { user, name, suite } => {
                self.online.insert(user, suite);
                if let std::collections::btree_map::Entry::Vacant(e) = self.p.contacts.entry(user) {
                    e.insert(Contact { name: name.clone(), addr: None, verified: false, messages: Vec::new(), unread: 0 });
                    self.toast(format!("{name} connected to you (unverified — compare fingerprints)"));
                    self.dirty = true;
                }
                self.flush_outbox(user);
            }
            Event::PeerAddr { user, addr } => {
                if let Some(c) = self.p.contacts.get_mut(&user) {
                    if c.addr.as_deref() != Some(&addr) {
                        c.addr = Some(addr.clone());
                        self.dirty = true;
                    }
                }
                for g in self.p.groups.values_mut() {
                    for m in g.info.members.iter_mut().filter(|m| m.user_id == user) {
                        m.addr = Some(addr.clone());
                    }
                }
            }
            Event::PeerDown { user } => {
                self.online.remove(&user);
            }
            Event::Peer { from, msg } => self.on_peer_msg(from, msg),
            Event::SendFailed { to, ids, error } => {
                let mut dm_failed = false;
                for id in ids {
                    if let Some(m) = self
                        .p
                        .contacts
                        .get_mut(&to)
                        .and_then(|c| c.messages.iter_mut().rev().find(|m| m.id == id))
                    {
                        m.status = Delivery::Failed;
                        dm_failed = true;
                    } else if let Some(g) = self.p.groups.values_mut().find(|g| g.messages.iter().any(|m| m.id == id)) {
                        if !g.outbox.contains(&(to, id)) {
                            g.outbox.push((to, id));
                        }
                    }
                }
                self.dirty = true;
                if dm_failed {
                    let n = self.name_of(&to);
                    self.toast_err(format!("Couldn't reach {n}: {error}. Will retry when they're online."));
                }
            }
            Event::Server { server, ev } => self.on_server_event(server, ev),
            Event::HostStarted { addr, .. } => self.toast(format!("Hosting community server on port {}", addr.port())),
            Event::HostError(e) => self.toast_err(format!("Could not host server: {e}")),
        }
    }

    fn on_peer_msg(&mut self, from: UserId, msg: PeerMsg) {
        let viewing = self.view;
        match msg {
            PeerMsg::Direct { id, ts, text } => {
                if let Some(c) = self.p.contacts.get_mut(&from) {
                    if !c.messages.iter().any(|m| m.id == id) {
                        c.messages.push(ChatMessage { id, author: from, ts, text, status: Delivery::Received });
                        if viewing != View::Home(Conv::Direct(from)) {
                            c.unread += 1;
                        }
                        self.dirty = true;
                    }
                    let addr = c.addr.clone();
                    self.net.send(Command::SendPeer { to: from, addr, msg: PeerMsg::Ack { id } });
                }
            }
            PeerMsg::Ack { id } => {
                if let Some(m) = self.p.contacts.get_mut(&from).and_then(|c| c.messages.iter_mut().rev().find(|m| m.id == id)) {
                    m.status = Delivery::Delivered;
                    self.dirty = true;
                }
            }
            PeerMsg::GroupInfo(info) => self.on_group_info(from, info),
            PeerMsg::GroupMessage { group, id, ts, text } => {
                if let Some(g) = self.p.groups.get_mut(&group) {
                    if g.info.is_member(&from) && !g.messages.iter().any(|m| m.id == id) {
                        g.messages.push(ChatMessage { id, author: from, ts, text, status: Delivery::Received });
                        if viewing != View::Home(Conv::Group(group)) {
                            g.unread += 1;
                        }
                        self.dirty = true;
                    }
                }
            }
            PeerMsg::GroupLeave { group } => {
                let mut rebroadcast = None;
                if let Some(g) = self.p.groups.get_mut(&group) {
                    if g.info.is_member(&from) {
                        g.info.members.retain(|m| m.user_id != from);
                        if g.info.owner == self.me {
                            g.info.version += 1;
                            rebroadcast = Some(g.info.clone());
                        }
                        self.dirty = true;
                    }
                }
                if let Some(info) = rebroadcast {
                    self.broadcast_group_info(&info);
                }
            }
            PeerMsg::Ping | PeerMsg::Pong | PeerMsg::Announce { .. } => {}
        }
    }

    fn on_group_info(&mut self, from: UserId, mut info: GroupInfo) {
        if info.members.len() > 256 {
            return;
        }
        info.name = sanitize_name(&info.name);
        if let Some(g) = self.p.groups.get_mut(&info.id) {
            // Only the owner may change a group, and only forwards.
            if from == g.info.owner && info.owner == g.info.owner && info.version > g.info.version {
                if info.is_member(&self.me) {
                    g.info = info;
                } else {
                    let name = g.info.name.clone();
                    self.p.groups.remove(&info.id);
                    if self.view == View::Home(Conv::Group(info.id)) {
                        self.view = View::Home(Conv::None);
                    }
                    self.toast(format!("You were removed from {name}"));
                }
                self.dirty = true;
            }
        } else if info.owner == from
            && info.is_member(&self.me)
            && !self.p.group_invites.iter().any(|(_, i)| i.id == info.id)
        {
            let who = self.name_of(&from);
            self.toast(format!("{who} invited you to “{}”", info.name));
            self.p.group_invites.push((from, info));
            self.dirty = true;
        }
    }

    fn on_server_event(&mut self, server: UserId, ev: ServerEvent) {
        let viewing = self.view;
        let mut toast: Option<(String, bool)> = None;
        let Some(rt) = self.servers.get_mut(&server) else { return };
        match ev {
            ServerEvent::Connecting => {
                if !matches!(rt.status, SrvStatus::Offline(_)) {
                    rt.status = SrvStatus::Connecting;
                }
            }
            ServerEvent::Connected { suite } => {
                rt.status = SrvStatus::Online;
                rt.suite = Some(suite);
            }
            ServerEvent::Disconnected(e) => rt.status = SrvStatus::Offline(e),
            ServerEvent::Denied(r) => {
                toast = Some((format!("{} refused to let you in: {r}", rt.name), true));
                rt.status = SrvStatus::Denied(r);
            }
            ServerEvent::Welcome { name, channels, members } => {
                rt.name = name;
                rt.channels = channels;
                rt.members = members.into_iter().map(|m| (m.user_id, m)).collect();
                if let View::Server(s, 0) = viewing {
                    if s == server {
                        if let Some(c) = rt.channels.first() {
                            self.view = View::Server(s, c.id);
                        }
                    }
                }
            }
            ServerEvent::ChannelCreated(c) => {
                if !rt.channels.iter().any(|x| x.id == c.id) {
                    rt.channels.push(c);
                }
            }
            ServerEvent::Message { channel, msg, history } => {
                if rt.seen.insert(msg.id) {
                    let list = rt.messages.entry(channel).or_default();
                    list.push(msg);
                    if history {
                        list.sort_by_key(|m| m.ts);
                    } else if viewing != View::Server(server, channel) {
                        *rt.unread.entry(channel).or_default() += 1;
                    }
                }
            }
            ServerEvent::Member(m) => {
                rt.members.insert(m.user_id, m);
            }
            ServerEvent::Error(e) => toast = Some((format!("{}: {e}", rt.name), true)),
        }
        if let Some((t, err)) = toast {
            if err {
                self.toast_err(t)
            } else {
                self.toast(t)
            }
        }
    }

    // --------------------------------------------------------------- actions

    fn send_peer(&self, to: UserId, msg: PeerMsg) {
        self.net.send(Command::SendPeer { to, addr: self.addr_of(&to), msg });
    }

    fn broadcast_group_info(&self, info: &GroupInfo) {
        for m in info.members.iter().filter(|m| m.user_id != self.me) {
            self.send_peer(m.user_id, PeerMsg::GroupInfo(info.clone()));
        }
    }

    /// Resend anything that did not reach `user` now that they are online.
    fn flush_outbox(&mut self, user: UserId) {
        let mut to_send = Vec::new();
        if let Some(c) = self.p.contacts.get_mut(&user) {
            for m in c.messages.iter_mut().filter(|m| m.author == self.me && m.status == Delivery::Failed) {
                m.status = Delivery::Sending;
                to_send.push(PeerMsg::Direct { id: m.id, ts: m.ts, text: m.text.clone() });
            }
        }
        for (gid, g) in self.p.groups.iter_mut() {
            let (mine, rest): (Vec<_>, Vec<_>) = g.outbox.drain(..).partition(|(u, _)| *u == user);
            g.outbox = rest;
            for (_, id) in mine {
                if let Some(m) = g.messages.iter().find(|m| m.id == id) {
                    to_send.push(PeerMsg::GroupMessage { group: *gid, id, ts: m.ts, text: m.text.clone() });
                }
            }
        }
        for msg in to_send {
            self.send_peer(user, msg);
        }
    }

    /// Periodically try to reach people we still owe messages.
    fn retry_undelivered(&self) {
        let mut targets: BTreeSet<UserId> = self
            .p
            .contacts
            .iter()
            .filter(|(_, c)| c.messages.iter().any(|m| m.author == self.me && m.status == Delivery::Failed))
            .map(|(id, _)| *id)
            .collect();
        targets.extend(self.p.groups.values().flat_map(|g| g.outbox.iter().map(|(u, _)| *u)));
        for t in targets {
            if !self.online.contains_key(&t) {
                if let Some(addr) = self.addr_of(&t) {
                    self.net.send(Command::Connect { to: t, addr });
                }
            }
        }
    }

    fn send_composer(&mut self) {
        let text = self.composer.trim().to_string();
        if text.is_empty() {
            return;
        }
        if text.len() > gc_core::MAX_TEXT_LEN {
            self.toast_err(format!("Message too long (max {} bytes)", gc_core::MAX_TEXT_LEN));
            return;
        }
        let id = new_message_id();
        let ts = now_millis();
        match self.view {
            View::Home(Conv::Direct(u)) => {
                if let Some(c) = self.p.contacts.get_mut(&u) {
                    c.messages.push(ChatMessage { id, author: self.me, ts, text: text.clone(), status: Delivery::Sending });
                }
                self.send_peer(u, PeerMsg::Direct { id, ts, text });
            }
            View::Home(Conv::Group(gid)) => {
                let Some(g) = self.p.groups.get_mut(&gid) else { return };
                g.messages.push(ChatMessage { id, author: self.me, ts, text: text.clone(), status: Delivery::Delivered });
                let members: Vec<UserId> = g.info.members.iter().map(|m| m.user_id).filter(|u| *u != self.me).collect();
                for u in members {
                    self.send_peer(u, PeerMsg::GroupMessage { group: gid, id, ts, text: text.clone() });
                }
            }
            View::Server(s, ch) if ch != 0 => {
                if !matches!(self.servers.get(&s).map(|r| &r.status), Some(SrvStatus::Online)) {
                    self.toast_err("Not connected to this server");
                    return;
                }
                let cipher = self
                    .p
                    .servers
                    .iter()
                    .find(|i| i.server_id == s)
                    .map(|i| i.cipher.clone())
                    .unwrap_or_else(|| self.p.settings.message_cipher.clone());
                self.net.send(Command::ServerSend { server: s, channel: ch, text, cipher });
            }
            _ => return,
        }
        self.composer.clear();
        self.dirty = true;
    }

    fn join_server(&mut self, invite: ServerInvite) -> Result<(), String> {
        if self.p.servers.iter().any(|s| s.server_id == invite.server_id) {
            return Err("You are already a member of this server".into());
        }
        self.servers.insert(invite.server_id, ServerRt::new(&invite.name));
        self.view = View::Server(invite.server_id, 0);
        self.net.send(Command::JoinServer { invite: invite.clone() });
        self.p.servers.push(invite);
        self.dirty = true;
        Ok(())
    }

    fn host_server(&mut self, name: &str, port: u16, host: &str) -> anyhow::Result<ServerInvite> {
        let dir_name = hex::encode(random_bytes::<8>());
        let dir = self.store.hosted_dir(&dir_name);
        let token = random_bytes::<16>();
        let identity = gc_core::server::create_server(&dir, name, &token)?;
        let invite = ServerInvite {
            name: sanitize_name(name),
            addr: format!("{}:{port}", host.trim()),
            server_id: identity.user_id(),
            join_token: token,
            content_key: random_bytes::<32>(),
            cipher: self.p.settings.message_cipher.clone(),
        };
        self.p.hosted.push(HostedServer { dir_name, port, invite: invite.clone() });
        self.net.send(Command::HostServer { dir, port });
        // We connect to our own server over loopback.
        let mut local = invite.clone();
        local.addr = format!("127.0.0.1:{port}");
        self.join_server(local).map_err(|e| anyhow::anyhow!(e))?;
        self.save();
        Ok(invite)
    }

    fn leave_server(&mut self, server: UserId) {
        self.net.send(Command::LeaveServer { server });
        self.p.servers.retain(|s| s.server_id != server);
        self.servers.remove(&server);
        self.view = View::Home(Conv::None);
        self.dirty = true;
    }

    fn leave_group(&mut self, gid: GroupId) {
        if let Some(g) = self.p.groups.remove(&gid) {
            for m in g.info.members.iter().filter(|m| m.user_id != self.me) {
                self.send_peer(m.user_id, PeerMsg::GroupLeave { group: gid });
            }
        }
        self.view = View::Home(Conv::None);
        self.dirty = true;
    }

    fn me_as_member(&self) -> GroupMember {
        GroupMember { user_id: self.me, name: self.p.identity.display_name.clone(), addr: self.p.my_addr() }
    }

    fn member_for(&self, id: &UserId) -> GroupMember {
        GroupMember { user_id: *id, name: self.name_of(id), addr: self.addr_of(id) }
    }

    // -------------------------------------------------------------- widgets

    fn avatar(ui: &mut egui::Ui, id: &UserId, name: &str, size: f32, online: Option<bool>) -> egui::Response {
        let (rect, resp) = ui.allocate_exact_size(egui::vec2(size, size), Sense::click());
        let p = ui.painter();
        p.circle_filled(rect.center(), size / 2.0, user_color(id));
        let initial = name.chars().next().unwrap_or('?').to_uppercase().to_string();
        p.text(rect.center(), Align2::CENTER_CENTER, initial, FontId::proportional(size * 0.48), Color32::from_rgb(0x10, 0x14, 0x1a));
        if let Some(on) = online {
            let c = rect.right_bottom() - egui::vec2(size * 0.14, size * 0.14);
            p.circle_filled(c, size * 0.17, theme::SIDEBAR);
            p.circle_filled(c, size * 0.11, if on { theme::ONLINE } else { theme::OFFLINE });
        }
        resp
    }

    fn badge(ui: &mut egui::Ui, n: usize) {
        if n == 0 {
            return;
        }
        let text = if n > 99 { "99+".to_string() } else { n.to_string() };
        egui::Frame::new()
            .fill(theme::DANGER)
            .corner_radius(CornerRadius::same(9))
            .inner_margin(Margin::symmetric(6, 1))
            .show(ui, |ui| ui.label(RichText::new(text).small().strong().color(Color32::WHITE)));
    }

    /// A clickable full-width sidebar row.
    fn row(ui: &mut egui::Ui, selected: bool, add: impl FnOnce(&mut egui::Ui)) -> egui::Response {
        let fill = if selected { theme::SELECTED } else { Color32::TRANSPARENT };
        let inner = egui::Frame::new()
            .fill(fill)
            .corner_radius(CornerRadius::same(6))
            .inner_margin(Margin::symmetric(8, 5))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(add);
            });
        let resp = ui.interact(inner.response.rect, inner.response.id.with("row"), Sense::click());
        if resp.hovered() && !selected {
            ui.painter().rect_filled(inner.response.rect, CornerRadius::same(6), Color32::from_white_alpha(6));
        }
        resp.on_hover_cursor(egui::CursorIcon::PointingHand)
    }

    fn section_header(ui: &mut egui::Ui, title: &str, button: Option<&str>) -> bool {
        let mut clicked = false;
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new(title.to_uppercase()).small().strong().color(theme::MUTED));
            if let Some(b) = button {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    clicked = ui
                        .add(egui::Button::new(RichText::new("+").color(theme::MUTED)).frame(false))
                        .on_hover_text(b)
                        .clicked();
                });
            }
        });
        clicked
    }

    // ---------------------------------------------------------------- panels

    fn rail_button(ui: &mut egui::Ui, label: &str, selected: bool, color: Color32, unread: bool) -> egui::Response {
        let size = 48.0;
        let (rect, resp) = ui.allocate_exact_size(egui::vec2(72.0, size), Sense::click());
        let icon = egui::Rect::from_center_size(rect.center(), egui::vec2(size, size));
        let hovered = resp.hovered();
        let radius = if selected || hovered { 14 } else { 24 };
        let fill = if selected { color } else if hovered { theme::HOVER.gamma_multiply(1.4) } else { theme::SIDEBAR };
        let p = ui.painter();
        p.rect_filled(icon, CornerRadius::same(radius), fill);
        if selected {
            p.rect_filled(
                egui::Rect::from_min_size(egui::pos2(rect.left(), rect.center().y - 18.0), egui::vec2(4.0, 36.0)),
                CornerRadius::same(2),
                Color32::WHITE,
            );
        } else if unread {
            p.circle_filled(egui::pos2(rect.left() + 3.0, rect.center().y), 4.0, Color32::WHITE);
        }
        let text_color = if selected { Color32::WHITE } else { theme::TEXT };
        p.text(icon.center(), Align2::CENTER_CENTER, label, FontId::proportional(18.0), text_color);
        resp.on_hover_cursor(egui::CursorIcon::PointingHand)
    }

    fn rail(&mut self, ctx: &egui::Context) {
        egui::SidePanel::left("rail")
            .exact_width(72.0)
            .resizable(false)
            .show_separator_line(false)
            .frame(egui::Frame::new().fill(theme::RAIL).inner_margin(Margin::symmetric(0, 12)))
            .show(ctx, |ui| {
                ui.spacing_mut().item_spacing.y = 8.0;
                let home_unread = self.p.contacts.values().any(|c| c.unread > 0) || self.p.groups.values().any(|g| g.unread > 0);
                let home = matches!(self.view, View::Home(_));
                if Self::rail_button(ui, "💬", home, theme::ACCENT_DIM, home_unread)
                    .on_hover_text("Direct messages & groups")
                    .clicked()
                    && !home
                {
                    self.view = View::Home(Conv::None);
                }
                let (r, _) = ui.allocate_exact_size(egui::vec2(72.0, 2.0), Sense::hover());
                ui.painter().line_segment(
                    [egui::pos2(r.center().x - 16.0, r.center().y), egui::pos2(r.center().x + 16.0, r.center().y)],
                    Stroke::new(2.0f32, theme::SELECTED),
                );
                egui::ScrollArea::vertical().show(ui, |ui| {
                    let mut ids: Vec<(UserId, String)> = self
                        .p
                        .servers
                        .iter()
                        .map(|s| (s.server_id, self.servers.get(&s.server_id).map(|r| r.name.clone()).unwrap_or(s.name.clone())))
                        .collect();
                    ids.sort_by_key(|a| a.1.to_lowercase());
                    for (id, name) in ids {
                        let selected = matches!(self.view, View::Server(s, _) if s == id);
                        let unread = self.servers.get(&id).is_some_and(|r| r.unread.values().any(|n| *n > 0));
                        let initials: String = name.split_whitespace().filter_map(|w| w.chars().next()).take(2).collect::<String>().to_uppercase();
                        let resp = Self::rail_button(ui, &initials, selected, user_color(&id).gamma_multiply(0.8), unread).on_hover_text(&name);
                        if resp.clicked() && !selected {
                            let first = self.servers.get(&id).and_then(|r| r.channels.first().map(|c| c.id)).unwrap_or(0);
                            self.view = View::Server(id, first);
                        }
                    }
                    if Self::rail_button(ui, "+", false, theme::ACCENT_DIM, false)
                        .on_hover_text("Join or host a server")
                        .clicked()
                    {
                        self.modal = Some(Modal::AddServer);
                    }
                });
            });
    }

    fn sidebar(&mut self, ctx: &egui::Context) {
        egui::SidePanel::left("sidebar")
            .exact_width(260.0)
            .resizable(false)
            .show_separator_line(false)
            .frame(egui::Frame::new().fill(theme::SIDEBAR))
            .show(ctx, |ui| {
                egui::TopBottomPanel::bottom("me")
                    .frame(egui::Frame::new().fill(theme::RAIL.gamma_multiply(0.9)).inner_margin(Margin::symmetric(10, 8)))
                    .show_separator_line(false)
                    .show_inside(ui, |ui| self.user_panel(ui));
                egui::CentralPanel::default()
                    .frame(egui::Frame::new().inner_margin(Margin::symmetric(10, 10)))
                    .show_inside(ui, |ui| match self.view {
                        View::Home(conv) => self.home_sidebar(ui, conv),
                        View::Server(s, ch) => self.server_sidebar(ui, s, ch),
                    });
            });
    }

    fn user_panel(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let name = self.p.identity.display_name.clone();
            Self::avatar(ui, &self.me, &name, 34.0, Some(self.listen_status.starts_with("Accepting")))
                .on_hover_text(&self.listen_status);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                ui.label(RichText::new(&name).strong());
                ui.label(RichText::new(self.me.short()).small().monospace().color(theme::MUTED));
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                if ui.add(egui::Button::new("🔒").frame(false)).on_hover_text("Lock (requires password)").clicked() {
                    self.lock_requested = true;
                }
                if ui.add(egui::Button::new("⚙").frame(false)).on_hover_text("Settings").clicked() {
                    self.modal = Some(Modal::Settings { draft: self.p.settings.clone(), name: self.p.identity.display_name.clone() });
                }
                if ui.add(egui::Button::new("🔑").frame(false)).on_hover_text("Your contact code & fingerprint").clicked() {
                    self.modal = Some(Modal::MyCode);
                }
            });
        });
    }

    fn home_sidebar(&mut self, ui: &mut egui::Ui, conv: Conv) {
        ui.label(RichText::new("Messages").heading().strong());
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            // Invitations
            if !self.p.group_invites.is_empty() {
                Self::section_header(ui, "Invitations", None);
                let mut accept = None;
                let mut decline = None;
                for (i, (from, info)) in self.p.group_invites.iter().enumerate() {
                    egui::Frame::new()
                        .fill(theme::SELECTED)
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::same(8))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.label(RichText::new(&info.name).strong());
                            ui.label(
                                RichText::new(format!("from {} · {} members", self.name_of(from), info.members.len()))
                                    .small()
                                    .color(theme::MUTED),
                            );
                            ui.horizontal(|ui| {
                                if ui.add(theme::primary_button("Join")).clicked() {
                                    accept = Some(i);
                                }
                                if ui.button("Decline").clicked() {
                                    decline = Some(i);
                                }
                            });
                        });
                }
                if let Some(i) = accept {
                    let (_, info) = self.p.group_invites.remove(i);
                    let id = info.id;
                    self.p.groups.insert(id, Group { info, messages: Vec::new(), unread: 0, outbox: Vec::new() });
                    self.view = View::Home(Conv::Group(id));
                    self.dirty = true;
                } else if let Some(i) = decline {
                    self.p.group_invites.remove(i);
                    self.dirty = true;
                }
            }

            // Groups
            if Self::section_header(ui, "Groups", Some("New group")) {
                self.modal = Some(Modal::NewGroup { name: String::new(), selected: BTreeSet::new() });
            }
            if self.p.groups.is_empty() {
                ui.label(RichText::new("No groups yet").small().color(theme::MUTED));
            }
            let mut groups: Vec<(GroupId, String, usize, usize)> = self
                .p
                .groups
                .iter()
                .map(|(id, g)| (*id, g.info.name.clone(), g.info.members.len(), g.unread))
                .collect();
            groups.sort_by_key(|a| a.1.to_lowercase());
            for (id, name, n, unread) in groups {
                let resp = Self::row(ui, conv == Conv::Group(id), |ui| {
                    let (r, _) = ui.allocate_exact_size(egui::vec2(30.0, 30.0), Sense::hover());
                    ui.painter().rect_filled(r, CornerRadius::same(8), theme::ACCENT_DIM);
                    ui.painter().text(r.center(), Align2::CENTER_CENTER, "👥", FontId::proportional(14.0), Color32::WHITE);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        ui.label(RichText::new(&name).strong());
                        ui.label(RichText::new(format!("{n} members")).small().color(theme::MUTED));
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| Self::badge(ui, unread));
                });
                if resp.clicked() {
                    self.open_conv(Conv::Group(id));
                }
            }

            // Contacts
            if Self::section_header(ui, "Direct messages", Some("Add contact")) {
                self.modal = Some(Modal::AddContact { code: String::new(), error: None });
            }
            if self.p.contacts.is_empty() {
                ui.label(
                    RichText::new("Add someone with their contact code (+), or share yours (🔑 below).")
                        .small()
                        .color(theme::MUTED),
                );
            }
            let mut contacts: Vec<(UserId, String, bool, usize, bool)> = self
                .p
                .contacts
                .iter()
                .map(|(id, c)| (*id, c.name.clone(), self.online.contains_key(id), c.unread, c.verified))
                .collect();
            contacts.sort_by(|a, b| b.2.cmp(&a.2).then(a.1.to_lowercase().cmp(&b.1.to_lowercase())));
            for (id, name, online, unread, verified) in contacts {
                let resp = Self::row(ui, conv == Conv::Direct(id), |ui| {
                    Self::avatar(ui, &id, &name, 30.0, Some(online));
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        ui.label(RichText::new(&name).strong());
                        let (t, c) = if verified { ("✔ verified", theme::ACCENT) } else { ("⚠ unverified", theme::WARN) };
                        ui.label(RichText::new(t).small().color(c));
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| Self::badge(ui, unread));
                });
                if resp.clicked() {
                    self.open_conv(Conv::Direct(id));
                }
            }
        });
    }

    fn open_conv(&mut self, conv: Conv) {
        self.view = View::Home(conv);
        match conv {
            Conv::Direct(u) => {
                if let Some(c) = self.p.contacts.get_mut(&u) {
                    if c.unread > 0 {
                        c.unread = 0;
                        self.dirty = true;
                    }
                    if !self.online.contains_key(&u) {
                        if let Some(a) = c.addr.clone() {
                            self.net.send(Command::Connect { to: u, addr: a });
                        }
                    }
                }
            }
            Conv::Group(g) => {
                if let Some(g) = self.p.groups.get_mut(&g) {
                    if g.unread > 0 {
                        g.unread = 0;
                        self.dirty = true;
                    }
                }
            }
            Conv::None => {}
        }
    }

    fn server_sidebar(&mut self, ui: &mut egui::Ui, server: UserId, current: u32) {
        let Some(rt) = self.servers.get(&server) else {
            self.view = View::Home(Conv::None);
            return;
        };
        let is_owner = rt.members.get(&self.me).is_some_and(|m| m.owner);
        let name = rt.name.clone();
        let (status, color) = match &rt.status {
            SrvStatus::Connecting => ("Connecting…".to_string(), theme::WARN),
            SrvStatus::Online => ("Connected".to_string(), theme::ONLINE),
            SrvStatus::Offline(e) => (format!("Offline – {e}"), theme::DANGER),
            SrvStatus::Denied(e) => (format!("Access denied – {e}"), theme::DANGER),
        };
        let channels: Vec<(u32, String, usize)> = rt
            .channels
            .iter()
            .map(|c| (c.id, c.name.clone(), rt.unread.get(&c.id).copied().unwrap_or(0)))
            .collect();

        ui.horizontal(|ui| {
            ui.label(RichText::new(&name).heading().strong());
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.menu_button("☰", |ui| {
                    if ui.button("📨 Invite people").clicked() {
                        self.show_invite(server);
                        ui.close_menu();
                    }
                    if is_owner && ui.button("# Create channel").clicked() {
                        self.modal = Some(Modal::CreateChannel { server, name: String::new() });
                        ui.close_menu();
                    }
                    ui.separator();
                    if ui.button(RichText::new("Leave server").color(theme::DANGER)).clicked() {
                        self.leave_server(server);
                        ui.close_menu();
                    }
                });
            });
        });
        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(egui::vec2(8.0, 8.0), Sense::hover());
            ui.painter().circle_filled(r.center(), 4.0, color);
            ui.add(egui::Label::new(RichText::new(status).small().color(theme::MUTED)).truncate());
        });
        ui.add_space(4.0);
        if ui.add_sized([ui.available_width(), 28.0], egui::Button::new("📨 Invite people")).clicked() {
            self.show_invite(server);
        }
        let add = Self::section_header(ui, "Text channels", is_owner.then_some("Create channel"));
        if add {
            self.modal = Some(Modal::CreateChannel { server, name: String::new() });
        }
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            for (id, cname, unread) in channels {
                let selected = id == current;
                let resp = Self::row(ui, selected, |ui| {
                    ui.label(RichText::new("#").size(18.0).color(theme::MUTED));
                    let t = RichText::new(&cname);
                    ui.label(if selected || unread > 0 { t.strong().color(Color32::WHITE) } else { t.color(theme::MUTED) });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| Self::badge(ui, unread));
                });
                if resp.clicked() {
                    self.view = View::Server(server, id);
                    if let Some(rt) = self.servers.get_mut(&server) {
                        rt.unread.remove(&id);
                    }
                }
            }
        });
    }

    fn show_invite(&mut self, server: UserId) {
        let code = if let Some(h) = self.p.hosted.iter().find(|h| h.invite.server_id == server) {
            h.invite.encode()
        } else if let Some(i) = self.p.servers.iter().find(|i| i.server_id == server) {
            i.encode()
        } else {
            return;
        };
        let title = self.servers.get(&server).map(|r| r.name.clone()).unwrap_or_default();
        self.modal = Some(Modal::ShowInvite { title, code });
    }

    fn right_panel(&mut self, ctx: &egui::Context) {
        let show = matches!(self.view, View::Server(..) | View::Home(Conv::Group(_)));
        if !show {
            return;
        }
        egui::SidePanel::right("members")
            .exact_width(230.0)
            .resizable(false)
            .show_separator_line(false)
            .frame(egui::Frame::new().fill(theme::SIDEBAR).inner_margin(Margin::same(12)))
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| match self.view {
                    View::Server(s, _) => {
                        let Some(rt) = self.servers.get(&s) else { return };
                        let (on, off): (Vec<_>, Vec<_>) = rt.members.values().partition(|m| m.online);
                        for (title, list) in [("Online", on), ("Offline", off)] {
                            ui.label(RichText::new(format!("{} — {}", title.to_uppercase(), list.len())).small().strong().color(theme::MUTED));
                            for m in list {
                                ui.horizontal(|ui| {
                                    Self::avatar(ui, &m.user_id, &m.name, 28.0, Some(m.online));
                                    let t = RichText::new(&m.name);
                                    ui.label(if m.online { t } else { t.color(theme::MUTED) })
                                        .on_hover_text(format!("Fingerprint:\n{}", m.user_id.fingerprint()));
                                    if m.owner {
                                        ui.label(RichText::new("★").color(theme::WARN).small()).on_hover_text("Server owner");
                                    }
                                });
                            }
                            ui.add_space(10.0);
                        }
                    }
                    View::Home(Conv::Group(gid)) => {
                        let Some(g) = self.p.groups.get(&gid) else { return };
                        let owner = g.info.owner;
                        let members = g.info.members.clone();
                        ui.label(RichText::new(format!("MEMBERS — {}", members.len())).small().strong().color(theme::MUTED));
                        for m in &members {
                            let online = m.user_id == self.me || self.online.contains_key(&m.user_id);
                            ui.horizontal(|ui| {
                                Self::avatar(ui, &m.user_id, &m.name, 28.0, Some(online));
                                ui.label(&m.name).on_hover_text(format!("Fingerprint:\n{}", m.user_id.fingerprint()));
                                if m.user_id == owner {
                                    ui.label(RichText::new("★").color(theme::WARN).small()).on_hover_text("Group owner");
                                }
                            });
                        }
                        ui.add_space(10.0);
                        if owner == self.me && ui.button("+ Add people").clicked() {
                            self.modal = Some(Modal::AddMembers { group: gid, selected: BTreeSet::new() });
                        }
                        if ui.button(RichText::new("Leave group").color(theme::DANGER)).clicked() {
                            self.leave_group(gid);
                        }
                    }
                    _ => {}
                });
            });
    }

    fn header(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("header")
            .exact_height(52.0)
            .show_separator_line(false)
            .frame(
                egui::Frame::new()
                    .fill(theme::HEADER)
                    .inner_margin(Margin::symmetric(16, 8))
                    .stroke(Stroke::new(1.0f32, theme::RAIL)),
            )
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| match self.view {
                    View::Home(Conv::None) => {
                        ui.label(RichText::new("🔐 GroupChat").heading().strong());
                    }
                    View::Home(Conv::Direct(u)) => {
                        let Some(c) = self.p.contacts.get(&u) else { return };
                        let online = self.online.get(&u).copied();
                        Self::avatar(ui, &u, &c.name, 28.0, Some(online.is_some()));
                        ui.label(RichText::new(&c.name).heading().strong());
                        let (t, col) = if c.verified { ("✔ Verified", theme::ACCENT) } else { ("⚠ Unverified", theme::WARN) };
                        let addr = c.addr.clone().unwrap_or_default();
                        let name = c.name.clone();
                        if ui
                            .add(egui::Button::new(RichText::new(t).small().color(col)).frame(false))
                            .on_hover_text("Contact details & safety number")
                            .clicked()
                        {
                            self.modal = Some(Modal::Contact { user: u, name, addr });
                        }
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let text = match online {
                                Some(s) => format!("🔒 {} ", transport_suite(s).map(|s| s.description).unwrap_or(s)),
                                None => "offline · messages are queued".into(),
                            };
                            ui.label(RichText::new(text).small().color(theme::MUTED))
                                .on_hover_text("Direct, end-to-end encrypted connection with forward secrecy. No server involved.");
                        });
                    }
                    View::Home(Conv::Group(g)) => {
                        let Some(g) = self.p.groups.get(&g) else { return };
                        ui.label(RichText::new("👥").size(18.0));
                        ui.label(RichText::new(&g.info.name).heading().strong());
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(RichText::new("🔒 peer-to-peer · pairwise Noise sessions").small().color(theme::MUTED))
                                .on_hover_text("Each message is sent directly to every member over its own end-to-end encrypted session. No server stores anything.");
                        });
                    }
                    View::Server(s, ch) => {
                        let Some(rt) = self.servers.get(&s) else { return };
                        let cname = rt.channels.iter().find(|c| c.id == ch).map(|c| c.name.clone()).unwrap_or_default();
                        ui.label(RichText::new("#").size(22.0).color(theme::MUTED));
                        ui.label(RichText::new(cname).heading().strong());
                        let cipher = self.p.servers.iter().find(|i| i.server_id == s).map(|i| i.cipher.clone()).unwrap_or_default();
                        let desc = gc_core::crypto::message_cipher(&cipher).map(|c| c.description()).unwrap_or("unknown");
                        let transport = rt.suite.and_then(transport_suite).map(|s| s.description).unwrap_or("—");
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(RichText::new(format!("🔒 E2E {cipher}")).small().color(theme::MUTED)).on_hover_text(format!(
                                "Messages are encrypted with {desc} and signed with your identity key before they leave this computer.\n\
                                 The server only relays ciphertext and cannot read or forge messages.\n\nTransport: {transport}"
                            ));
                        });
                    }
                });
            });
    }

    fn composer(&mut self, ctx: &egui::Context) {
        let placeholder = match self.view {
            View::Home(Conv::None) => return,
            View::Home(Conv::Direct(u)) => format!("Message {}", self.name_of(&u)),
            View::Home(Conv::Group(g)) => format!("Message {}", self.p.groups.get(&g).map(|g| g.info.name.as_str()).unwrap_or("")),
            View::Server(s, ch) => {
                let name = self.servers.get(&s).and_then(|r| r.channels.iter().find(|c| c.id == ch)).map(|c| c.name.clone());
                match name {
                    Some(n) => format!("Message #{n}"),
                    None => return,
                }
            }
        };
        egui::TopBottomPanel::bottom("composer")
            .show_separator_line(false)
            .frame(egui::Frame::new().fill(theme::MAIN).inner_margin(Margin { left: 16, right: 16, top: 4, bottom: 16 }))
            .show(ctx, |ui| {
                let id = ui.make_persistent_id("composer");
                let focused = ctx.memory(|m| m.has_focus(id));
                let enter = focused && ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, Key::Enter));
                egui::Frame::new()
                    .fill(theme::INPUT)
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::symmetric(12, 8))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            let send_w = 70.0;
                            let resp = ui.add(
                                egui::TextEdit::multiline(&mut self.composer)
                                    .id(id)
                                    .hint_text(placeholder)
                                    .desired_rows(1)
                                    .frame(false)
                                    .desired_width(ui.available_width() - send_w),
                            );
                            let clicked = ui.add_sized([send_w - 8.0, 30.0], theme::primary_button("Send")).clicked();
                            if enter || clicked {
                                self.send_composer();
                                resp.request_focus();
                            }
                        });
                    });
                ui.label(RichText::new("Enter to send · Shift+Enter for a new line").small().color(theme::MUTED));
            });
    }

    fn messages(&mut self, ctx: &egui::Context) {
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(theme::MAIN).inner_margin(Margin::symmetric(16, 8)))
            .show(ctx, |ui| {
                let (msgs, empty_text): (Vec<ChatMessage>, String) = match self.view {
                    View::Home(Conv::None) => {
                        self.welcome(ui);
                        return;
                    }
                    View::Home(Conv::Direct(u)) => (
                        self.p.contacts.get(&u).map(|c| c.messages.clone()).unwrap_or_default(),
                        format!("This is the beginning of your encrypted conversation with {}.", self.name_of(&u)),
                    ),
                    View::Home(Conv::Group(g)) => (
                        self.p.groups.get(&g).map(|g| g.messages.clone()).unwrap_or_default(),
                        "This is the beginning of the group. Say hi!".into(),
                    ),
                    View::Server(s, ch) => {
                        let rt = self.servers.get(&s);
                        let name = rt.and_then(|r| r.channels.iter().find(|c| c.id == ch)).map(|c| c.name.clone());
                        (
                            rt.and_then(|r| r.messages.get(&ch).cloned()).unwrap_or_default(),
                            match name {
                                Some(n) => format!("Welcome to #{n}!"),
                                None => "Connecting to server…".into(),
                            },
                        )
                    }
                };
                let outbox: HashSet<MessageId> = match self.view {
                    View::Home(Conv::Group(g)) => {
                        self.p.groups.get(&g).map(|g| g.outbox.iter().map(|(_, id)| *id).collect()).unwrap_or_default()
                    }
                    _ => HashSet::new(),
                };
                egui::ScrollArea::vertical()
                    .stick_to_bottom(true)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.add_space(12.0);
                        ui.label(RichText::new(empty_text).color(theme::MUTED));
                        ui.add_space(12.0);
                        let mut prev: Option<&ChatMessage> = None;
                        for m in &msgs {
                            let grouped = prev.is_some_and(|p| p.author == m.author && (m.ts - p.ts).abs() < 5 * 60 * 1000);
                            self.message_row(ui, m, grouped, outbox.contains(&m.id));
                            prev = Some(m);
                        }
                        ui.add_space(8.0);
                    });
            });
    }

    fn message_row(&self, ui: &mut egui::Ui, m: &ChatMessage, grouped: bool, queued: bool) {
        let name = self.name_of(&m.author);
        if !grouped {
            ui.add_space(10.0);
        }
        ui.horizontal_top(|ui| {
            if grouped {
                ui.add_space(40.0 + ui.spacing().item_spacing.x);
            } else {
                Self::avatar(ui, &m.author, &name, 40.0, None);
            }
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                if !grouped {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&name).strong().color(user_color(&m.author)))
                            .on_hover_text(format!("Fingerprint:\n{}", m.author.fingerprint()));
                        ui.label(RichText::new(format_time(m.ts)).small().color(theme::MUTED));
                    });
                }
                let color = if m.status == Delivery::Failed && m.author != self.me { theme::WARN } else { theme::TEXT };
                ui.horizontal_wrapped(|ui| {
                    ui.add(egui::Label::new(RichText::new(&m.text).color(color)).wrap().selectable(true));
                    if m.author == self.me {
                        let (icon, tip, c) = match m.status {
                            Delivery::Sending if queued => ("⏳", "Queued", theme::MUTED),
                            Delivery::Sending => ("○", "Sending", theme::MUTED),
                            Delivery::Delivered if queued => ("⏳", "Queued for offline members", theme::MUTED),
                            Delivery::Delivered | Delivery::Received => ("✔", "Delivered", theme::ACCENT),
                            Delivery::Failed => ("⚠", "Not delivered yet — will retry when they're online", theme::WARN),
                        };
                        ui.label(RichText::new(icon).small().color(c)).on_hover_text(tip);
                    }
                });
            });
        });
    }

    fn welcome(&mut self, ui: &mut egui::Ui) {
        ui.add_space(40.0);
        ui.vertical_centered(|ui| {
            ui.label(RichText::new("🔐").size(56.0));
            ui.label(RichText::new(format!("Welcome, {}", self.p.identity.display_name)).size(26.0).strong());
            ui.add_space(4.0);
            ui.label(RichText::new("Everything you send is end-to-end encrypted. There is no central server.").color(theme::MUTED));
            ui.add_space(24.0);
            let w = 220.0;
            if ui.add_sized([w, 40.0], theme::primary_button("🔑  Share my contact code")).clicked() {
                self.modal = Some(Modal::MyCode);
            }
            if ui.add_sized([w, 40.0], egui::Button::new("+  Add a contact")).clicked() {
                self.modal = Some(Modal::AddContact { code: String::new(), error: None });
            }
            if ui.add_sized([w, 40.0], egui::Button::new("👥  Start a group")).clicked() {
                self.modal = Some(Modal::NewGroup { name: String::new(), selected: BTreeSet::new() });
            }
            if ui.add_sized([w, 40.0], egui::Button::new("🖧  Join or host a server")).clicked() {
                self.modal = Some(Modal::AddServer);
            }
            ui.add_space(24.0);
            ui.label(RichText::new("Your safety number").small().color(theme::MUTED));
            ui.label(RichText::new(self.me.fingerprint()).monospace());
            ui.add_space(6.0);
            ui.label(RichText::new(&self.listen_status).small().color(theme::MUTED));
        });
    }

    fn show_toasts(&mut self, ctx: &egui::Context) {
        self.toasts.retain(|t| t.at.elapsed() < Duration::from_secs(6));
        if self.toasts.is_empty() {
            return;
        }
        egui::Area::new(egui::Id::new("toasts"))
            .anchor(Align2::RIGHT_BOTTOM, egui::vec2(-16.0, -90.0))
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                for t in self.toasts.iter().rev().take(4) {
                    egui::Frame::new()
                        .fill(if t.error { Color32::from_rgb(0x4a, 0x22, 0x26) } else { theme::SELECTED })
                        .stroke(Stroke::new(1.0f32, if t.error { theme::DANGER } else { theme::ACCENT_DIM }))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::symmetric(12, 8))
                        .show(ui, |ui| {
                            ui.set_max_width(360.0);
                            ui.label(&t.text);
                        });
                    ui.add_space(6.0);
                }
            });
    }

    // ---------------------------------------------------------------- modals

    /// Returns `false` when the modal should close.
    fn show_modal(&mut self, ctx: &egui::Context, modal: &mut Modal) -> bool {
        let mut keep = true;
        let resp = egui::Modal::new(egui::Id::new("modal")).show(ctx, |ui| {
            ui.set_width(460.0);
            keep = self.modal_body(ui, modal);
        });
        if resp.should_close() {
            keep = false;
        }
        keep
    }

    fn code_box(ui: &mut egui::Ui, code: &str) {
        let mut c = code.to_string();
        ui.add(
            egui::TextEdit::multiline(&mut c)
                .font(egui::TextStyle::Monospace)
                .desired_rows(3)
                .desired_width(f32::INFINITY),
        );
    }

    fn modal_body(&mut self, ui: &mut egui::Ui, modal: &mut Modal) -> bool {
        let mut keep = true;
        match modal {
            Modal::AddServer => {
                ui.heading("Servers");
                ui.label(RichText::new("A server hosts channels for a community. Content stays end-to-end encrypted — the server only relays ciphertext.").color(theme::MUTED));
                ui.add_space(12.0);
                if ui.add_sized([ui.available_width(), 40.0], theme::primary_button("Join with an invite code")).clicked() {
                    self.modal = Some(Modal::JoinServer { code: String::new(), error: None });
                }
                if ui.add_sized([ui.available_width(), 40.0], egui::Button::new("Host a server on this computer")).clicked() {
                    self.modal = Some(Modal::HostServer {
                        name: format!("{}'s server", self.p.identity.display_name),
                        port: gc_core::DEFAULT_SERVER_PORT.to_string(),
                        host: self.p.settings.public_host.clone(),
                        error: None,
                    });
                }
                ui.add_space(6.0);
                ui.label(RichText::new("For an always-on server, run the headless `gc-server` program on a machine of your choice.").small().color(theme::MUTED));
                keep = !ui.button("Cancel").clicked();
            }
            Modal::JoinServer { code, error } => {
                ui.heading("Join a server");
                ui.label("Paste the invite code (starts with gcs1:)");
                ui.add(egui::TextEdit::multiline(code).desired_rows(3).desired_width(f32::INFINITY).font(egui::TextStyle::Monospace));
                if let Some(e) = error {
                    ui.colored_label(theme::DANGER, e.as_str());
                }
                ui.horizontal(|ui| {
                    if ui.add(theme::primary_button("Join")).clicked() {
                        match ServerInvite::decode(code) {
                            Ok(inv) => match self.join_server(inv) {
                                Ok(()) => keep = false,
                                Err(e) => *error = Some(e),
                            },
                            Err(e) => *error = Some(format!("Invalid invite: {e}")),
                        }
                    }
                    if ui.button("Cancel").clicked() {
                        keep = false;
                    }
                });
            }
            Modal::HostServer { name, port, host, error } => {
                ui.heading("Host a server");
                ui.label("Server name");
                ui.text_edit_singleline(name);
                ui.label("Port");
                ui.text_edit_singleline(port);
                ui.label("Public address others will use (IP or hostname)");
                ui.text_edit_singleline(host);
                ui.label(RichText::new("The server runs while GroupChat is open. People outside your network need this port forwarded on your router.").small().color(theme::MUTED));
                if let Some(e) = error {
                    ui.colored_label(theme::DANGER, e.as_str());
                }
                ui.horizontal(|ui| {
                    if ui.add(theme::primary_button("Create server")).clicked() {
                        match port.trim().parse::<u16>() {
                            Ok(p) if p > 0 && !name.trim().is_empty() && !host.trim().is_empty() => {
                                let (n, h) = (name.clone(), host.clone());
                                match self.host_server(&n, p, &h) {
                                    Ok(inv) => {
                                        let title = sanitize_name(&n);
                                        self.modal = Some(Modal::ShowInvite { title, code: inv.encode() });
                                    }
                                    Err(e) => *error = Some(format!("{e:#}")),
                                }
                            }
                            _ => *error = Some("Enter a name, a port (1-65535) and an address".into()),
                        }
                    }
                    if ui.button("Cancel").clicked() {
                        keep = false;
                    }
                });
            }
            Modal::ShowInvite { title, code } => {
                ui.heading(format!("Invite people to {title}"));
                ui.label("Share this code privately. Anyone holding it can join and read the server's messages.");
                Self::code_box(ui, code);
                ui.horizontal(|ui| {
                    if ui.add(theme::primary_button("📋 Copy")).clicked() {
                        ui.ctx().copy_text(code.clone());
                        self.toast("Invite copied");
                    }
                    if ui.button("Done").clicked() {
                        keep = false;
                    }
                });
            }
            Modal::CreateChannel { server, name } => {
                ui.heading("Create channel");
                let r = ui.add(egui::TextEdit::singleline(name).hint_text("new-channel").desired_width(f32::INFINITY));
                r.request_focus();
                let enter = r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                ui.horizontal(|ui| {
                    if (ui.add(theme::primary_button("Create")).clicked() || enter)
                        && gc_core::server::sanitize_channel_name(name).is_some() {
                            self.net.send(Command::ServerCreateChannel { server: *server, name: name.clone() });
                            keep = false;
                        }
                    if ui.button("Cancel").clicked() {
                        keep = false;
                    }
                });
            }
            Modal::MyCode => {
                ui.heading("Your contact code");
                ui.label("Give this to people so they can add you. It contains your public key and address — no secrets.");
                let code = self.p.contact_code().encode();
                Self::code_box(ui, &code);
                ui.horizontal(|ui| {
                    if ui.add(theme::primary_button("📋 Copy")).clicked() {
                        ui.ctx().copy_text(code.clone());
                        self.toast("Contact code copied");
                    }
                });
                ui.add_space(8.0);
                ui.label(RichText::new("Safety number").strong());
                ui.label(RichText::new(self.me.fingerprint()).monospace().size(16.0));
                ui.label(RichText::new("Compare this with your contact over a trusted channel (in person, a call) to rule out impersonation.").small().color(theme::MUTED));
                ui.add_space(6.0);
                match self.p.my_addr() {
                    Some(a) => ui.label(RichText::new(format!("Reachable at {a} (change in ⚙ Settings)")).small().color(theme::MUTED)),
                    None => ui.colored_label(theme::WARN, "No public address set — others can't connect to you first."),
                };
                if ui.button("Close").clicked() {
                    keep = false;
                }
            }
            Modal::AddContact { code, error } => {
                ui.heading("Add a contact");
                ui.label("Paste their contact code (starts with gcc1:)");
                ui.add(egui::TextEdit::multiline(code).desired_rows(3).desired_width(f32::INFINITY).font(egui::TextStyle::Monospace));
                if let Some(e) = error {
                    ui.colored_label(theme::DANGER, e.as_str());
                }
                ui.horizontal(|ui| {
                    if ui.add(theme::primary_button("Add")).clicked() {
                        match ContactCode::decode(code) {
                            Ok(c) if c.user_id == self.me => *error = Some("That's your own code".into()),
                            Ok(c) => {
                                let name = sanitize_name(&c.name);
                                let entry = self.p.contacts.entry(c.user_id).or_insert(Contact {
                                    name: name.clone(),
                                    addr: None,
                                    verified: true,
                                    messages: Vec::new(),
                                    unread: 0,
                                });
                                entry.verified = true;
                                if c.addr.is_some() {
                                    entry.addr = c.addr.clone();
                                }
                                if let Some(a) = c.addr {
                                    self.net.send(Command::Connect { to: c.user_id, addr: a });
                                }
                                self.dirty = true;
                                self.open_conv(Conv::Direct(c.user_id));
                                self.toast(format!("Added {name}"));
                                keep = false;
                            }
                            Err(e) => *error = Some(format!("Invalid code: {e}")),
                        }
                    }
                    if ui.button("Cancel").clicked() {
                        keep = false;
                    }
                });
            }
            Modal::Contact { user, name, addr } => {
                let user = *user;
                let verified = self.p.contacts.get(&user).is_some_and(|c| c.verified);
                ui.heading("Contact");
                ui.label("Name");
                ui.text_edit_singleline(name);
                ui.label("Address (host:port)");
                ui.text_edit_singleline(addr);
                ui.add_space(6.0);
                ui.label(RichText::new("Safety number").strong());
                ui.label(RichText::new(user.fingerprint()).monospace().size(16.0));
                ui.label(RichText::new("Ask them to read theirs out (🔑 in their app). If it matches, mark them verified.").small().color(theme::MUTED));
                ui.horizontal(|ui| {
                    if verified {
                        ui.colored_label(theme::ACCENT, "✔ Verified");
                        if ui.button("Unmark").clicked() {
                            if let Some(c) = self.p.contacts.get_mut(&user) {
                                c.verified = false;
                                self.dirty = true;
                            }
                        }
                    } else if ui.button("✔ Mark as verified").clicked() {
                        if let Some(c) = self.p.contacts.get_mut(&user) {
                            c.verified = true;
                            self.dirty = true;
                        }
                    }
                });
                ui.separator();
                ui.horizontal(|ui| {
                    if ui.add(theme::primary_button("Save")).clicked() {
                        if let Some(c) = self.p.contacts.get_mut(&user) {
                            c.name = sanitize_name(name);
                            let a = addr.trim();
                            c.addr = (!a.is_empty()).then(|| a.to_string());
                        }
                        self.dirty = true;
                        keep = false;
                    }
                    if ui.button("Close").clicked() {
                        keep = false;
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button(RichText::new("Delete contact & history").color(theme::DANGER)).clicked() {
                            self.p.contacts.remove(&user);
                            self.view = View::Home(Conv::None);
                            self.dirty = true;
                            keep = false;
                        }
                    });
                });
                self.dirty = true;
            }
            Modal::NewGroup { name, selected } => {
                ui.heading("New group");
                ui.label("Group name");
                ui.text_edit_singleline(name);
                ui.label("Members");
                self.contact_picker(ui, selected, &[]);
                ui.label(RichText::new("Messages go directly to each member over end-to-end encrypted sessions. Members connect to each other using the addresses they shared.").small().color(theme::MUTED));
                ui.horizontal(|ui| {
                    let ok = !name.trim().is_empty() && !selected.is_empty();
                    if ui.add_enabled(ok, theme::primary_button("Create group")).clicked() {
                        let mut members = vec![self.me_as_member()];
                        members.extend(selected.iter().map(|u| self.member_for(u)));
                        let info = GroupInfo { id: random_bytes::<16>(), name: sanitize_name(name), owner: self.me, members, version: 1 };
                        self.broadcast_group_info(&info);
                        let id = info.id;
                        self.p.groups.insert(id, Group { info, messages: Vec::new(), unread: 0, outbox: Vec::new() });
                        self.view = View::Home(Conv::Group(id));
                        self.dirty = true;
                        keep = false;
                    }
                    if ui.button("Cancel").clicked() {
                        keep = false;
                    }
                });
            }
            Modal::AddMembers { group, selected } => {
                let gid = *group;
                let existing: Vec<UserId> = self.p.groups.get(&gid).map(|g| g.info.members.iter().map(|m| m.user_id).collect()).unwrap_or_default();
                ui.heading("Add people");
                self.contact_picker(ui, selected, &existing);
                ui.horizontal(|ui| {
                    if ui.add_enabled(!selected.is_empty(), theme::primary_button("Add")).clicked() {
                        let new: Vec<GroupMember> = selected.iter().map(|u| self.member_for(u)).collect();
                        if let Some(g) = self.p.groups.get_mut(&gid) {
                            g.info.members.extend(new);
                            g.info.version += 1;
                            let info = g.info.clone();
                            self.broadcast_group_info(&info);
                            self.dirty = true;
                        }
                        keep = false;
                    }
                    if ui.button("Cancel").clicked() {
                        keep = false;
                    }
                });
            }
            Modal::Settings { draft, name } => {
                ui.heading("Settings");
                egui::ScrollArea::vertical().max_height(480.0).show(ui, |ui| {
                    ui.label(RichText::new("Profile").strong());
                    ui.horizontal(|ui| {
                        ui.label("Display name");
                        ui.text_edit_singleline(name);
                    });
                    ui.add_space(8.0);
                    ui.label(RichText::new("Network").strong());
                    let mut port = draft.listen_port.to_string();
                    ui.horizontal(|ui| {
                        ui.label("Listen port");
                        if ui.add(egui::TextEdit::singleline(&mut port).desired_width(80.0)).changed() {
                            if let Ok(p) = port.parse() {
                                draft.listen_port = p;
                            }
                        }
                    });
                    ui.horizontal(|ui| {
                        ui.label("Public address");
                        ui.text_edit_singleline(&mut draft.public_host);
                        if ui.button("Detect LAN IP").clicked() {
                            if let Some(ip) = crate::util::guess_lan_ip() {
                                draft.public_host = ip;
                            }
                        }
                    });
                    ui.add_space(8.0);
                    ui.label(RichText::new("Encryption").strong());
                    ui.label("Message cipher for servers you create:");
                    egui::ComboBox::from_id_salt("cipher")
                        .selected_text(draft.message_cipher.clone())
                        .width(300.0)
                        .show_ui(ui, |ui| {
                            for c in message_ciphers() {
                                ui.selectable_value(&mut draft.message_cipher, c.id().to_string(), c.description());
                            }
                        });
                    ui.add_space(4.0);
                    ui.label("Transport suites (in order of preference):");
                    let mut swap = None;
                    let enabled = draft.transport_suites.clone();
                    for (i, id) in enabled.iter().enumerate() {
                        ui.horizontal(|ui| {
                            let mut on = true;
                            if ui.add_enabled(enabled.len() > 1, egui::Checkbox::new(&mut on, "")).changed() && !on {
                                draft.transport_suites.retain(|s| s != id);
                            }
                            if ui.add_enabled(i > 0, egui::Button::new("⬆").small()).clicked() {
                                swap = Some(i);
                            }
                            ui.label(transport_suite(id).map(|s| s.description).unwrap_or(id));
                        });
                    }
                    if let Some(i) = swap {
                        draft.transport_suites.swap(i - 1, i);
                    }
                    let disabled: Vec<_> =
                        TRANSPORT_SUITES.iter().filter(|s| !draft.transport_suites.iter().any(|d| d == s.id)).collect();
                    for s in disabled {
                        ui.horizontal(|ui| {
                            let mut on = false;
                            if ui.checkbox(&mut on, "").changed() && on {
                                draft.transport_suites.push(s.id.to_string());
                            }
                            ui.label(RichText::new(s.description).color(theme::MUTED));
                        });
                    }
                });
                ui.label(RichText::new("Network and encryption changes apply after you lock and unlock.").small().color(theme::MUTED));
                ui.horizontal(|ui| {
                    if ui.add(theme::primary_button("Save")).clicked() {
                        self.p.identity.display_name = sanitize_name(name);
                        self.p.settings = draft.clone();
                        self.save();
                        keep = false;
                    }
                    if ui.button("Cancel").clicked() {
                        keep = false;
                    }
                });
            }
        }
        keep
    }

    fn contact_picker(&self, ui: &mut egui::Ui, selected: &mut BTreeSet<UserId>, exclude: &[UserId]) {
        let candidates: Vec<(UserId, String)> = self
            .p
            .contacts
            .iter()
            .filter(|(id, _)| !exclude.contains(id))
            .map(|(id, c)| (*id, c.name.clone()))
            .collect();
        if candidates.is_empty() {
            ui.label(RichText::new("No contacts to add. Add contacts first.").color(theme::MUTED));
            return;
        }
        egui::ScrollArea::vertical().max_height(220.0).show(ui, |ui| {
            for (id, name) in candidates {
                let mut on = selected.contains(&id);
                ui.horizontal(|ui| {
                    if ui.checkbox(&mut on, "").changed() {
                        if on {
                            selected.insert(id);
                        } else {
                            selected.remove(&id);
                        }
                    }
                    Self::avatar(ui, &id, &name, 24.0, Some(self.online.contains_key(&id)));
                    ui.label(name);
                });
            }
        });
    }
}
