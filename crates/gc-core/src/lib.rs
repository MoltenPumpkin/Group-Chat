//! # gc-core
//!
//! Everything GroupChat needs that is not UI:
//!
//! * [`identity`] – long-term Ed25519 identities bound to Noise static keys.
//! * [`crypto`]   – the **modular** cryptography layer: pluggable transport
//!   suites (Noise handshake patterns) and pluggable message ciphers (AEADs).
//! * [`net`]      – authenticated, encrypted, framed TCP connections.
//! * [`protocol`] – wire messages for peer-to-peer chats and community servers.
//! * [`server`]   – the dedicated community server engine (used by the
//!   headless `gc-server` binary and by in-app hosting).
//! * [`vault`]    – password-protected encrypted storage at rest.
//! * [`codes`]    – shareable contact codes and server invites.

pub mod codes;
pub mod crypto;
pub mod identity;
pub mod net;
pub mod protocol;
pub mod server;
pub mod util;
pub mod vault;

/// Wire protocol version. Bumped on incompatible changes.
pub const PROTOCOL_VERSION: u16 = 1;

/// Maximum length (in bytes) of a single chat message's text.
pub const MAX_TEXT_LEN: usize = 8 * 1024;

/// Maximum length (in bytes) of a display name.
pub const MAX_NAME_LEN: usize = 64;

/// Default port the client listens on for direct (peer-to-peer) connections.
pub const DEFAULT_PEER_PORT: u16 = 7777;

/// Default port for community servers.
pub const DEFAULT_SERVER_PORT: u16 = 7800;
