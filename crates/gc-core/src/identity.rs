//! Long-term identities.
//!
//! A user's identity is an **Ed25519 signing key**; the public half is the
//! user's [`UserId`]. For transport, each identity also owns an X25519 Noise
//! static key. After every Noise handshake both parties sign
//! `(role, their Noise static key, handshake hash)` with their Ed25519 key,
//! which binds the long-term identity to *this specific session* and to the
//! key that was actually used in the handshake.

use crate::crypto::hash_labeled;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Public identifier of a user (or server): an Ed25519 public key.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct UserId(pub [u8; 32]);

impl UserId {
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn from_hex(s: &str) -> Option<Self> {
        let v = hex::decode(s.trim()).ok()?;
        Some(Self(v.try_into().ok()?))
    }

    /// A human-comparable safety number: 40 hex digits of a hash of the key,
    /// grouped in blocks of 4. Two people verifying each other compare this
    /// out of band (in person, phone call...).
    pub fn fingerprint(&self) -> String {
        let h = hash_labeled("groupchat/fingerprint/v1", &self.0);
        let hexed = hex::encode_upper(&h[..20]);
        hexed
            .as_bytes()
            .chunks(4)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// First 8 hex digits, for compact display.
    pub fn short(&self) -> String {
        hex::encode(&self.0[..4])
    }

    pub fn verifying_key(&self) -> Option<VerifyingKey> {
        VerifyingKey::from_bytes(&self.0).ok()
    }

    /// Verify an Ed25519 signature made by this identity (strict mode:
    /// rejects malleable and small-order encodings).
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        let Some(vk) = self.verifying_key() else {
            return false;
        };
        let Ok(sig) = Signature::from_slice(signature) else {
            return false;
        };
        vk.verify_strict(message, &sig).is_ok() && vk.verify(message, &sig).is_ok()
    }
}

impl fmt::Debug for UserId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UserId({})", self.short())
    }
}

impl fmt::Display for UserId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.short())
    }
}

/// A full private identity. Secret material is wiped from memory on drop.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Identity {
    signing_key: [u8; 32],
    noise_private: [u8; 32],
    noise_public: [u8; 32],
    pub display_name: String,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("user_id", &self.user_id())
            .field("display_name", &self.display_name)
            .finish_non_exhaustive()
    }
}

impl Identity {
    /// Generate a fresh identity from the OS CSPRNG.
    pub fn generate(display_name: &str) -> anyhow::Result<Self> {
        let signing_key = crate::util::random_bytes::<32>();
        let params: snow::params::NoiseParams = crate::crypto::TRANSPORT_SUITES[0]
            .noise_params
            .parse()
            .map_err(|e| anyhow::anyhow!("noise params: {e:?}"))?;
        let kp = snow::Builder::new(params)
            .generate_keypair()
            .map_err(|e| anyhow::anyhow!("noise keygen: {e:?}"))?;
        let noise_private: [u8; 32] = kp.private.as_slice().try_into()?;
        let noise_public: [u8; 32] = kp.public.as_slice().try_into()?;
        Ok(Self {
            signing_key,
            noise_private,
            noise_public,
            display_name: crate::util::sanitize_name(display_name),
        })
    }

    fn signer(&self) -> SigningKey {
        SigningKey::from_bytes(&self.signing_key)
    }

    pub fn user_id(&self) -> UserId {
        UserId(self.signer().verifying_key().to_bytes())
    }

    pub fn noise_private(&self) -> &[u8; 32] {
        &self.noise_private
    }

    pub fn noise_public(&self) -> &[u8; 32] {
        &self.noise_public
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signer().sign(message).to_bytes()
    }
}

/// Sent as the first encrypted message on every connection, proving which
/// long-term identity controls the Noise static key of this session.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IdentityProof {
    pub user_id: UserId,
    pub display_name: String,
    pub signature: Vec<u8>,
}

/// The message signed by [`IdentityProof`].
pub fn identity_binding(role: &str, noise_static: &[u8], handshake_hash: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(128);
    m.extend_from_slice(b"groupchat/v1/identity-binding\0");
    m.extend_from_slice(role.as_bytes());
    m.push(0);
    m.extend_from_slice(noise_static);
    m.extend_from_slice(handshake_hash);
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify() {
        let id = Identity::generate("alice").unwrap();
        let sig = id.sign(b"msg");
        assert!(id.user_id().verify(b"msg", &sig));
        assert!(!id.user_id().verify(b"other", &sig));
        let other = Identity::generate("bob").unwrap();
        assert!(!other.user_id().verify(b"msg", &sig));
    }

    #[test]
    fn fingerprint_is_stable_and_grouped() {
        let id = Identity::generate("alice").unwrap();
        let f = id.user_id().fingerprint();
        assert_eq!(f, id.user_id().fingerprint());
        assert_eq!(f.split(' ').count(), 10);
    }
}
