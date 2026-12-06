//! Authenticated, encrypted, framed connections.
//!
//! Connection setup:
//!
//! 1. **Negotiation (cleartext).** The initiator sends an [`Offer`] listing
//!    the transport suites it supports; the responder answers with a
//!    [`Choice`]. Both messages are fed into the Noise *prologue*, so if an
//!    attacker tampers with them the handshake fails (no downgrade attacks).
//! 2. **Noise XX handshake** with the selected suite: ephemeral-ephemeral
//!    Diffie-Hellman for forward secrecy, static keys transmitted encrypted.
//! 3. **Identity binding.** Each side sends an [`IdentityProof`] signed with
//!    its Ed25519 identity key over the peer role, its Noise static key and
//!    the handshake hash. If the caller expected a particular identity (a
//!    saved contact or a server pinned by an invite) any mismatch aborts.
//!
//! After that every frame is a Noise transport message. Nonces are implicit
//! per direction, so replayed, reordered or dropped frames are detected.

use crate::crypto::{negotiate_suite, transport_suite};
use crate::identity::{identity_binding, Identity, IdentityProof, UserId};
use anyhow::{anyhow, bail, Context, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

/// Maximum size of a single Noise message.
pub const MAX_FRAME: usize = 65535;
/// Maximum plaintext carried in one frame (Noise adds a 16 byte tag).
pub const MAX_PAYLOAD: usize = MAX_FRAME - 16;
const MAGIC: &str = "groupchat";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Serialize, Deserialize)]
struct Offer {
    magic: String,
    version: u16,
    suites: Vec<String>,
}

#[derive(Serialize, Deserialize)]
enum Choice {
    Accept { suite: String },
    Reject { reason: String },
}

/// Who is on the other end of an established connection.
#[derive(Clone, Debug)]
pub struct PeerInfo {
    pub user_id: UserId,
    pub display_name: String,
    pub suite: &'static str,
    pub remote_addr: SocketAddr,
}

async fn write_frame(w: &mut OwnedWriteHalf, data: &[u8]) -> Result<()> {
    if data.len() > MAX_FRAME {
        bail!("frame too large");
    }
    let mut buf = Vec::with_capacity(4 + data.len());
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
    w.write_all(&buf).await?;
    Ok(())
}

async fn read_frame(r: &mut OwnedReadHalf, buf: &mut Vec<u8>) -> Result<()> {
    let len = r.read_u32().await? as usize;
    if len > MAX_FRAME {
        bail!("peer sent oversized frame ({len} bytes)");
    }
    buf.resize(len, 0);
    r.read_exact(buf).await?;
    Ok(())
}

/// Sending half of a secure connection.
pub struct SecureSender {
    io: OwnedWriteHalf,
    noise: Arc<snow::StatelessTransportState>,
    nonce: u64,
    buf: Vec<u8>,
}

/// Receiving half of a secure connection.
pub struct SecureReceiver {
    io: OwnedReadHalf,
    noise: Arc<snow::StatelessTransportState>,
    nonce: u64,
    frame: Vec<u8>,
    buf: Zeroizing<Vec<u8>>,
}

impl SecureSender {
    pub async fn send<T: Serialize>(&mut self, msg: &T) -> Result<()> {
        let pt = Zeroizing::new(postcard::to_allocvec(msg)?);
        self.send_bytes(&pt).await
    }

    pub async fn send_bytes(&mut self, plaintext: &[u8]) -> Result<()> {
        if plaintext.len() > MAX_PAYLOAD {
            bail!("message too large");
        }
        self.buf.resize(MAX_FRAME, 0);
        let n = self
            .noise
            .write_message(self.nonce, plaintext, &mut self.buf)
            .map_err(|e| anyhow!("encrypt: {e:?}"))?;
        self.nonce += 1;
        write_frame(&mut self.io, &self.buf[..n]).await
    }

    pub async fn shutdown(mut self) {
        let _ = self.io.shutdown().await;
    }
}

impl SecureReceiver {
    pub async fn recv<T: DeserializeOwned>(&mut self) -> Result<T> {
        self.recv_bytes().await?;
        Ok(postcard::from_bytes(&self.buf)?)
    }

    async fn recv_bytes(&mut self) -> Result<()> {
        read_frame(&mut self.io, &mut self.frame).await?;
        self.buf.resize(MAX_FRAME, 0);
        let n = self
            .noise
            .read_message(self.nonce, &self.frame, &mut self.buf)
            .map_err(|_| anyhow!("decryption failed: connection tampered with"))?;
        self.nonce += 1;
        self.buf.truncate(n);
        Ok(())
    }
}

/// An established connection.
pub struct SecureConn {
    pub peer: PeerInfo,
    pub sender: SecureSender,
    pub receiver: SecureReceiver,
}

/// Connect to `addr` and authenticate. If `expected` is given, the remote
/// identity **must** match it.
pub async fn connect(
    addr: &str,
    identity: &Identity,
    suites: &[String],
    expected: Option<UserId>,
) -> Result<SecureConn> {
    let stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(addr))
        .await
        .context("connection timed out")?
        .with_context(|| format!("could not connect to {addr}"))?;
    let _ = stream.set_nodelay(true);
    tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake(stream, identity, suites, true, expected))
        .await
        .context("handshake timed out")?
}

/// Authenticate an inbound connection.
pub async fn accept(stream: TcpStream, identity: &Identity, suites: &[String]) -> Result<SecureConn> {
    let _ = stream.set_nodelay(true);
    tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake(stream, identity, suites, false, None))
        .await
        .context("handshake timed out")?
}

async fn handshake(
    stream: TcpStream,
    identity: &Identity,
    suites: &[String],
    initiator: bool,
    expected: Option<UserId>,
) -> Result<SecureConn> {
    let remote_addr = stream.peer_addr()?;
    let (mut rd, mut wr) = stream.into_split();
    let mut frame = Vec::new();

    // 1. Suite negotiation.
    let (offer_bytes, choice_bytes, suite) = if initiator {
        let offer = Offer { magic: MAGIC.into(), version: crate::PROTOCOL_VERSION, suites: suites.to_vec() };
        let ob = postcard::to_allocvec(&offer)?;
        write_frame(&mut wr, &ob).await?;
        read_frame(&mut rd, &mut frame).await?;
        let cb = frame.clone();
        match postcard::from_bytes::<Choice>(&cb)? {
            Choice::Accept { suite } => {
                if !suites.contains(&suite) {
                    bail!("peer selected a suite we did not offer");
                }
                let s = transport_suite(&suite).ok_or_else(|| anyhow!("unknown suite"))?;
                (ob, cb, s)
            }
            Choice::Reject { reason } => bail!("peer rejected connection: {reason}"),
        }
    } else {
        read_frame(&mut rd, &mut frame).await?;
        let ob = frame.clone();
        let offer: Offer = postcard::from_bytes(&ob).context("not a GroupChat client")?;
        if offer.magic != MAGIC {
            bail!("not a GroupChat client");
        }
        let reject = |reason: String| Choice::Reject { reason };
        let choice = if offer.version != crate::PROTOCOL_VERSION {
            Err(reject(format!("unsupported protocol version {}", offer.version)))
        } else if let Some(s) = negotiate_suite(suites, &offer.suites) {
            Ok(s)
        } else {
            Err(reject("no common encryption suite".into()))
        };
        match choice {
            Ok(s) => {
                let cb = postcard::to_allocvec(&Choice::Accept { suite: s.id.to_string() })?;
                write_frame(&mut wr, &cb).await?;
                (ob, cb, s)
            }
            Err(c) => {
                let cb = postcard::to_allocvec(&c)?;
                write_frame(&mut wr, &cb).await?;
                bail!("rejected peer: incompatible");
            }
        }
    };

    // 2. Noise XX handshake. The negotiation transcript is the prologue.
    let mut prologue = b"groupchat-prologue-v1".to_vec();
    prologue.extend_from_slice(&(offer_bytes.len() as u32).to_be_bytes());
    prologue.extend_from_slice(&offer_bytes);
    prologue.extend_from_slice(&choice_bytes);
    let params: snow::params::NoiseParams =
        suite.noise_params.parse().map_err(|e| anyhow!("noise params: {e:?}"))?;
    let builder = snow::Builder::new(params)
        .local_private_key(identity.noise_private())
        .prologue(&prologue);
    let mut hs = if initiator { builder.build_initiator() } else { builder.build_responder() }
        .map_err(|e| anyhow!("noise init: {e:?}"))?;
    let mut buf = vec![0u8; MAX_FRAME];
    let noise_err = |e: snow::Error| anyhow!("handshake failed: {e:?}");
    if initiator {
        let n = hs.write_message(&[], &mut buf).map_err(noise_err)?; // -> e
        write_frame(&mut wr, &buf[..n]).await?;
        read_frame(&mut rd, &mut frame).await?; // <- e, ee, s, es
        hs.read_message(&frame, &mut buf).map_err(noise_err)?;
        let n = hs.write_message(&[], &mut buf).map_err(noise_err)?; // -> s, se
        write_frame(&mut wr, &buf[..n]).await?;
    } else {
        read_frame(&mut rd, &mut frame).await?;
        hs.read_message(&frame, &mut buf).map_err(noise_err)?;
        let n = hs.write_message(&[], &mut buf).map_err(noise_err)?;
        write_frame(&mut wr, &buf[..n]).await?;
        read_frame(&mut rd, &mut frame).await?;
        hs.read_message(&frame, &mut buf).map_err(noise_err)?;
    }
    let remote_static = hs.get_remote_static().ok_or_else(|| anyhow!("no remote static key"))?.to_vec();
    let hh = hs.get_handshake_hash().to_vec();
    let noise = Arc::new(hs.into_stateless_transport_mode().map_err(noise_err)?);

    let mut sender = SecureSender { io: wr, noise: noise.clone(), nonce: 0, buf: Vec::new() };
    let mut receiver = SecureReceiver {
        io: rd,
        noise,
        nonce: 0,
        frame: Vec::new(),
        buf: Zeroizing::new(Vec::new()),
    };

    // 3. Identity binding.
    let (my_role, peer_role) = if initiator { ("initiator", "responder") } else { ("responder", "initiator") };
    let proof = IdentityProof {
        user_id: identity.user_id(),
        display_name: identity.display_name.clone(),
        signature: identity.sign(&identity_binding(my_role, identity.noise_public(), &hh)).to_vec(),
    };
    sender.send(&proof).await?;
    let theirs: IdentityProof = receiver.recv().await?;
    if !theirs.user_id.verify(&identity_binding(peer_role, &remote_static, &hh), &theirs.signature) {
        bail!("peer failed to prove its identity");
    }
    if let Some(exp) = expected {
        if theirs.user_id != exp {
            bail!(
                "SECURITY: identity mismatch (expected {}, got {}) – possible interception",
                exp.short(),
                theirs.user_id.short()
            );
        }
    }
    if theirs.user_id == identity.user_id() {
        bail!("connected to ourselves");
    }

    Ok(SecureConn {
        peer: PeerInfo {
            user_id: theirs.user_id,
            display_name: crate::util::sanitize_name(&theirs.display_name),
            suite: suite.id,
            remote_addr,
        },
        sender,
        receiver,
    })
}
