//! The modular cryptography layer.
//!
//! GroupChat separates cryptography into two pluggable families:
//!
//! 1. **Transport suites** ([`TransportSuite`]) – how two endpoints
//!    authenticate each other and protect a connection. Every suite is a
//!    [Noise protocol](https://noiseprotocol.org) handshake pattern; the
//!    endpoints negotiate one at connect time and the negotiation itself is
//!    bound into the handshake (as the Noise prologue) so it cannot be
//!    downgraded by an attacker.
//! 2. **Message ciphers** ([`MessageCipher`]) – AEAD algorithms used for
//!    end-to-end encryption of content that travels *through* a server and
//!    for encryption at rest. Each sealed message records which cipher was
//!    used, so ciphers can be added or retired without breaking history.
//!
//! Adding an algorithm means implementing the trait (or adding a table entry)
//! and registering it in [`message_ciphers`] / [`TRANSPORT_SUITES`]. Nothing
//! else in the code base refers to concrete algorithms.

mod cipher;
mod transport;

pub use cipher::*;
pub use transport::*;

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

/// Errors from the crypto layer.
#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("unknown or disabled algorithm: {0}")]
    UnknownAlgorithm(String),
    #[error("encryption failed")]
    Encrypt,
    #[error("decryption failed (wrong key or tampered data)")]
    Decrypt,
    #[error("invalid input: {0}")]
    Invalid(&'static str),
}

/// HKDF-SHA256 key derivation producing a 256-bit key.
pub fn derive_key(ikm: &[u8], salt: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(info, out.as_mut())
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    out
}

/// SHA-256 with a domain-separation label.
pub fn hash_labeled(label: &str, data: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    let mut h = Sha256::new();
    h.update((label.len() as u32).to_be_bytes());
    h.update(label.as_bytes());
    h.update(data);
    h.finalize().into()
}
