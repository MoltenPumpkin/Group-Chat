//! The user's persistent profile, stored in an encrypted vault on disk.

use anyhow::{Context, Result};
use gc_core::codes::{ContactCode, ServerInvite};
use gc_core::crypto::{default_transport_suites, DEFAULT_MESSAGE_CIPHER};
use gc_core::identity::{Identity, UserId};
use gc_core::protocol::{GroupId, GroupInfo, MessageId};
use gc_core::vault::{KdfParams, VaultKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use zeroize::Zeroizing;

const PROFILE_FORMAT: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Delivery {
    /// Handed to the network layer.
    Sending,
    /// The recipient confirmed receipt.
    Delivered,
    /// Could not be delivered (will retry when the peer comes online).
    Failed,
    /// A message we received.
    Received,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChatMessage {
    pub id: MessageId,
    pub author: UserId,
    pub ts: i64,
    pub text: String,
    pub status: Delivery,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Contact {
    pub name: String,
    pub addr: Option<String>,
    /// Set by the user after comparing fingerprints out of band, or when the
    /// contact was added from a contact code (which pins the key).
    pub verified: bool,
    pub messages: Vec<ChatMessage>,
    pub unread: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Group {
    pub info: GroupInfo,
    pub messages: Vec<ChatMessage>,
    pub unread: usize,
    /// Messages not yet delivered to a particular member.
    pub outbox: Vec<(UserId, MessageId)>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HostedServer {
    pub dir_name: String,
    pub port: u16,
    /// The invite to share with others (public address).
    pub invite: ServerInvite,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Settings {
    pub listen_port: u16,
    /// Host/IP others use to reach you directly (put into your contact code).
    pub public_host: String,
    /// Enabled transport suites in preference order.
    pub transport_suites: Vec<String>,
    /// Cipher for content you send through community servers.
    pub message_cipher: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            listen_port: gc_core::DEFAULT_PEER_PORT,
            public_host: crate::util::guess_lan_ip().unwrap_or_else(|| "127.0.0.1".into()),
            transport_suites: default_transport_suites(),
            message_cipher: DEFAULT_MESSAGE_CIPHER.into(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Profile {
    pub format: u32,
    pub identity: Identity,
    pub settings: Settings,
    pub contacts: BTreeMap<UserId, Contact>,
    pub groups: BTreeMap<GroupId, Group>,
    pub group_invites: Vec<(UserId, GroupInfo)>,
    /// Servers we are a member of (invites with the address we connect to).
    pub servers: Vec<ServerInvite>,
    pub hosted: Vec<HostedServer>,
}

impl Profile {
    pub fn new(display_name: &str) -> Result<Self> {
        Ok(Self {
            format: PROFILE_FORMAT,
            identity: Identity::generate(display_name)?,
            settings: Settings::default(),
            contacts: BTreeMap::new(),
            groups: BTreeMap::new(),
            group_invites: Vec::new(),
            servers: Vec::new(),
            hosted: Vec::new(),
        })
    }

    pub fn my_addr(&self) -> Option<String> {
        let h = self.settings.public_host.trim();
        (!h.is_empty()).then(|| format!("{h}:{}", self.settings.listen_port))
    }

    pub fn contact_code(&self) -> ContactCode {
        ContactCode {
            user_id: self.identity.user_id(),
            name: self.identity.display_name.clone(),
            addr: self.my_addr(),
        }
    }
}

/// Where a profile lives on disk and the key that unlocks it.
pub struct ProfileStore {
    pub dir: PathBuf,
    key: Option<VaultKey>,
}

impl ProfileStore {
    pub fn new(profile_name: &str) -> Result<Self> {
        let base = directories::ProjectDirs::from("org", "groupchat", "groupchat")
            .context("cannot determine data directory")?
            .data_dir()
            .to_path_buf();
        Ok(Self { dir: base.join("profiles").join(profile_name), key: None })
    }

    pub fn vault_path(&self) -> PathBuf {
        self.dir.join("profile.vault")
    }

    pub fn hosted_dir(&self, name: &str) -> PathBuf {
        self.dir.join("hosted").join(name)
    }

    pub fn exists(&self) -> bool {
        self.vault_path().exists()
    }

    pub fn create(&mut self, password: &str, profile: &Profile) -> Result<()> {
        self.key = Some(VaultKey::create(password, KdfParams::default())?);
        self.save(profile)
    }

    pub fn unlock(&mut self, password: &str) -> Result<Profile> {
        let data = std::fs::read(self.vault_path())?;
        let (key, pt) = VaultKey::open(password, &data)?;
        let profile: Profile = postcard::from_bytes(&pt).context("profile data is corrupt or from an incompatible version")?;
        self.key = Some(key);
        Ok(profile)
    }

    pub fn save(&self, profile: &Profile) -> Result<()> {
        let key = self.key.as_ref().context("vault is locked")?;
        let pt = Zeroizing::new(postcard::to_allocvec(profile)?);
        let sealed = key.seal(&pt)?;
        gc_core::util::write_private_file(&self.vault_path(), &sealed)?;
        Ok(())
    }
}
