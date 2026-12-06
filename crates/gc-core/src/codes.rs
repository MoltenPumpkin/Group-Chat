//! Shareable codes: contact codes (`gcc1:...`) and server invites
//! (`gcs1:...`). Both are postcard-encoded structures in URL-safe base64.

use crate::identity::UserId;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{de::DeserializeOwned, Deserialize, Serialize};

const CONTACT_PREFIX: &str = "gcc1:";
const INVITE_PREFIX: &str = "gcs1:";

/// Everything needed to reach a person directly and verify it is them.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContactCode {
    pub user_id: UserId,
    pub name: String,
    /// `host:port` where the person accepts direct connections.
    pub addr: Option<String>,
}

/// An invitation to a community server.
///
/// The invite carries the server's identity (so the connection is pinned and
/// cannot be intercepted), a join token, and the community's **content key**.
/// The content key never leaves clients: the server only ever sees
/// ciphertext, so a compromised server cannot read messages.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServerInvite {
    pub name: String,
    pub addr: String,
    pub server_id: UserId,
    pub join_token: [u8; 16],
    pub content_key: [u8; 32],
    /// Message cipher members use for new messages.
    pub cipher: String,
}

impl std::fmt::Debug for ServerInvite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerInvite")
            .field("name", &self.name)
            .field("addr", &self.addr)
            .field("server_id", &self.server_id)
            .field("cipher", &self.cipher)
            .finish_non_exhaustive()
    }
}

fn encode<T: Serialize>(prefix: &str, v: &T) -> String {
    let bytes = postcard::to_allocvec(v).expect("serializable");
    format!("{prefix}{}", URL_SAFE_NO_PAD.encode(bytes))
}

fn decode<T: DeserializeOwned>(prefix: &str, s: &str) -> anyhow::Result<T> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    let body = s
        .strip_prefix(prefix)
        .ok_or_else(|| anyhow::anyhow!("code must start with `{prefix}`"))?;
    let bytes = URL_SAFE_NO_PAD.decode(body)?;
    Ok(postcard::from_bytes(&bytes)?)
}

impl ContactCode {
    pub fn encode(&self) -> String {
        encode(CONTACT_PREFIX, self)
    }
    pub fn decode(s: &str) -> anyhow::Result<Self> {
        decode(CONTACT_PREFIX, s)
    }
}

impl ServerInvite {
    pub fn encode(&self) -> String {
        encode(INVITE_PREFIX, self)
    }
    pub fn decode(s: &str) -> anyhow::Result<Self> {
        let inv: Self = decode(INVITE_PREFIX, s)?;
        crate::crypto::message_cipher(&inv.cipher)?;
        Ok(inv)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let c = ContactCode { user_id: UserId([1; 32]), name: "a".into(), addr: Some("1.2.3.4:7777".into()) };
        assert_eq!(ContactCode::decode(&c.encode()).unwrap(), c);
        let i = ServerInvite {
            name: "srv".into(),
            addr: "x:1".into(),
            server_id: UserId([2; 32]),
            join_token: [3; 16],
            content_key: [4; 32],
            cipher: "aes256gcm".into(),
        };
        assert_eq!(ServerInvite::decode(&i.encode()).unwrap(), i);
        assert!(ServerInvite::decode(&c.encode()).is_err());
    }
}
