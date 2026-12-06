//! Wire messages. Everything here travels *inside* an encrypted,
//! mutually-authenticated Noise session (see [`crate::net`]).

use crate::codes::ServerInvite;
use crate::crypto::{derive_key, SealedBox};
use crate::identity::{Identity, UserId};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub type MessageId = [u8; 16];
pub type GroupId = [u8; 16];

// ---------------------------------------------------------------------------
// Peer-to-peer
// ---------------------------------------------------------------------------

/// A member of a peer-to-peer group chat.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GroupMember {
    pub user_id: UserId,
    pub name: String,
    pub addr: Option<String>,
}

/// Description of a peer-to-peer group chat. Only `owner` may change it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GroupInfo {
    pub id: GroupId,
    pub name: String,
    pub owner: UserId,
    pub members: Vec<GroupMember>,
    /// Monotonic version; updates with a lower version are ignored.
    pub version: u64,
}

impl GroupInfo {
    pub fn is_member(&self, id: &UserId) -> bool {
        self.members.iter().any(|m| &m.user_id == id)
    }
}

/// Messages exchanged directly between two peers.
///
/// The sender is authenticated by the session itself, so no per-message
/// signatures are needed: a peer can only ever speak as itself.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum PeerMsg {
    Ping,
    Pong,
    /// Tells the other side which port we accept connections on, so they can
    /// reach us later.
    Announce { listen_port: Option<u16> },
    Direct { id: MessageId, ts: i64, text: String },
    /// Invitation to (or updated membership of) a group.
    GroupInfo(GroupInfo),
    GroupMessage { group: GroupId, id: MessageId, ts: i64, text: String },
    /// A member leaves a group.
    GroupLeave { group: GroupId },
    /// Delivery receipt.
    Ack { id: MessageId },
}

// ---------------------------------------------------------------------------
// Community servers
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChannelInfo {
    pub id: u32,
    pub name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MemberInfo {
    pub user_id: UserId,
    pub name: String,
    pub online: bool,
    pub owner: bool,
}

/// A message as stored and relayed by a server. The server sees only
/// `sealed`, which it cannot decrypt.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChannelMessage {
    pub channel: u32,
    pub seq: u64,
    pub from: UserId,
    pub server_ts: i64,
    pub sealed: SealedBox,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum ClientToServer {
    Join { token: [u8; 16] },
    Send { channel: u32, sealed: SealedBox },
    CreateChannel { name: String },
    Ping,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum ServerToClient {
    Welcome {
        server_name: String,
        channels: Vec<ChannelInfo>,
        members: Vec<MemberInfo>,
    },
    Denied { reason: String },
    ChannelCreated(ChannelInfo),
    Message { msg: ChannelMessage, history: bool },
    MemberUpdate(MemberInfo),
    Error { message: String },
    Pong,
}

/// Plaintext inside a channel message's [`SealedBox`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChannelPayload {
    pub id: MessageId,
    pub ts: i64,
    pub text: String,
    /// Ed25519 signature by the author over [`channel_signed_bytes`]. Prevents
    /// the server (which knows who is connected) from forging authorship.
    pub signature: Vec<u8>,
}

/// Per-channel content key, derived from the community content key.
pub fn channel_key(invite: &ServerInvite, channel: u32) -> Zeroizing<[u8; 32]> {
    let mut info = b"groupchat/v1/channel-key\0".to_vec();
    info.extend_from_slice(&channel.to_be_bytes());
    derive_key(&invite.content_key, &invite.server_id.0, &info)
}

fn channel_aad(server: &UserId, channel: u32, author: &UserId) -> Vec<u8> {
    let mut a = b"groupchat/v1/channel-aad\0".to_vec();
    a.extend_from_slice(&server.0);
    a.extend_from_slice(&channel.to_be_bytes());
    a.extend_from_slice(&author.0);
    a
}

fn channel_signed_bytes(server: &UserId, channel: u32, id: &MessageId, ts: i64, text: &str) -> Vec<u8> {
    let mut m = b"groupchat/v1/channel-msg\0".to_vec();
    m.extend_from_slice(&server.0);
    m.extend_from_slice(&channel.to_be_bytes());
    m.extend_from_slice(id);
    m.extend_from_slice(&ts.to_be_bytes());
    m.extend_from_slice(text.as_bytes());
    m
}

/// Encrypt and sign a channel message end-to-end.
pub fn seal_channel_message(
    invite: &ServerInvite,
    me: &Identity,
    channel: u32,
    text: &str,
    cipher: &str,
) -> anyhow::Result<(ChannelPayload, SealedBox)> {
    let id = crate::util::new_message_id();
    let ts = crate::util::now_millis();
    let signature = me
        .sign(&channel_signed_bytes(&invite.server_id, channel, &id, ts, text))
        .to_vec();
    let payload = ChannelPayload { id, ts, text: text.to_string(), signature };
    let pt = Zeroizing::new(postcard::to_allocvec(&payload)?);
    let key = channel_key(invite, channel);
    let sealed = SealedBox::seal(cipher, &key, &channel_aad(&invite.server_id, channel, &me.user_id()), &pt)?;
    Ok((payload, sealed))
}

/// Decrypt a channel message and verify its author's signature.
pub fn open_channel_message(invite: &ServerInvite, msg: &ChannelMessage) -> anyhow::Result<ChannelPayload> {
    let key = channel_key(invite, msg.channel);
    let pt = Zeroizing::new(msg.sealed.open(&key, &channel_aad(&invite.server_id, msg.channel, &msg.from))?);
    let payload: ChannelPayload = postcard::from_bytes(&pt)?;
    let signed = channel_signed_bytes(&invite.server_id, msg.channel, &payload.id, payload.ts, &payload.text);
    if !msg.from.verify(&signed, &payload.signature) {
        anyhow::bail!("invalid author signature");
    }
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn invite(server: UserId) -> ServerInvite {
        ServerInvite {
            name: "s".into(),
            addr: "127.0.0.1:1".into(),
            server_id: server,
            join_token: [0; 16],
            content_key: [9; 32],
            cipher: "xchacha20poly1305".into(),
        }
    }

    #[test]
    fn channel_message_roundtrip_and_forgery() {
        let alice = Identity::generate("alice").unwrap();
        let bob = Identity::generate("bob").unwrap();
        let inv = invite(UserId([5; 32]));
        let (_, sealed) = seal_channel_message(&inv, &alice, 1, "hi", "aes256gcm").unwrap();
        let mut m = ChannelMessage { channel: 1, seq: 0, from: alice.user_id(), server_ts: 0, sealed };
        assert_eq!(open_channel_message(&inv, &m).unwrap().text, "hi");

        // A server claiming the message came from Bob is detected.
        m.from = bob.user_id();
        assert!(open_channel_message(&inv, &m).is_err());
        // Moving it to another channel is detected.
        m.from = alice.user_id();
        m.channel = 2;
        assert!(open_channel_message(&inv, &m).is_err());
    }
}
