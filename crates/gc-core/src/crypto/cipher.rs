//! Pluggable AEAD message ciphers.

use super::CryptoError;
use aes_gcm::Aes256Gcm;
use chacha20poly1305::aead::{Aead, KeyInit, Nonce, Payload};
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
use serde::{Deserialize, Serialize};

/// An authenticated encryption algorithm with associated data.
///
/// Implementations must be stateless; the key is passed on every call.
pub trait MessageCipher: Send + Sync + 'static {
    /// Stable identifier written into every sealed message.
    fn id(&self) -> &'static str;
    /// Human-readable description for the UI.
    fn description(&self) -> &'static str;
    /// Nonce length in bytes.
    fn nonce_len(&self) -> usize;
    /// Encrypt and authenticate `plaintext` and `aad`.
    fn seal(
        &self,
        key: &[u8; 32],
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError>;
    /// Verify and decrypt.
    fn open(
        &self,
        key: &[u8; 32],
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CryptoError>;
}

macro_rules! rustcrypto_aead {
    ($name:ident, $alg:ty, $id:literal, $desc:literal, $nlen:literal) => {
        #[doc = $desc]
        pub struct $name;

        impl MessageCipher for $name {
            fn id(&self) -> &'static str {
                $id
            }
            fn description(&self) -> &'static str {
                $desc
            }
            fn nonce_len(&self) -> usize {
                $nlen
            }
            fn seal(
                &self,
                key: &[u8; 32],
                nonce: &[u8],
                aad: &[u8],
                plaintext: &[u8],
            ) -> Result<Vec<u8>, CryptoError> {
                if nonce.len() != $nlen {
                    return Err(CryptoError::Invalid("nonce length"));
                }
                let c = <$alg>::new_from_slice(key).map_err(|_| CryptoError::Invalid("key length"))?;
                c.encrypt(Nonce::<$alg>::from_slice(nonce), Payload { msg: plaintext, aad })
                    .map_err(|_| CryptoError::Encrypt)
            }
            fn open(
                &self,
                key: &[u8; 32],
                nonce: &[u8],
                aad: &[u8],
                ciphertext: &[u8],
            ) -> Result<Vec<u8>, CryptoError> {
                if nonce.len() != $nlen {
                    return Err(CryptoError::Invalid("nonce length"));
                }
                let c = <$alg>::new_from_slice(key).map_err(|_| CryptoError::Invalid("key length"))?;
                c.decrypt(Nonce::<$alg>::from_slice(nonce), Payload { msg: ciphertext, aad })
                    .map_err(|_| CryptoError::Decrypt)
            }
        }
    };
}

rustcrypto_aead!(
    XChaCha20Poly1305Cipher,
    XChaCha20Poly1305,
    "xchacha20poly1305",
    "XChaCha20-Poly1305 (192-bit random nonces, recommended)",
    24
);
rustcrypto_aead!(
    ChaCha20Poly1305Cipher,
    ChaCha20Poly1305,
    "chacha20poly1305",
    "ChaCha20-Poly1305 (RFC 8439)",
    12
);
rustcrypto_aead!(
    Aes256GcmCipher,
    Aes256Gcm,
    "aes256gcm",
    "AES-256-GCM (fast with AES-NI hardware)",
    12
);

static CIPHERS: &[&dyn MessageCipher] = &[
    &XChaCha20Poly1305Cipher,
    &ChaCha20Poly1305Cipher,
    &Aes256GcmCipher,
];

/// The cipher used for new content unless configured otherwise.
pub const DEFAULT_MESSAGE_CIPHER: &str = "xchacha20poly1305";

/// All registered message ciphers, most recommended first.
pub fn message_ciphers() -> &'static [&'static dyn MessageCipher] {
    CIPHERS
}

/// Look up a cipher by id.
pub fn message_cipher(id: &str) -> Result<&'static dyn MessageCipher, CryptoError> {
    CIPHERS
        .iter()
        .copied()
        .find(|c| c.id() == id)
        .ok_or_else(|| CryptoError::UnknownAlgorithm(id.to_string()))
}

/// A self-describing encrypted blob: records the cipher and nonce used.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SealedBox {
    pub cipher: String,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

impl SealedBox {
    /// Encrypt with a fresh random nonce.
    pub fn seal(
        cipher_id: &str,
        key: &[u8; 32],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Self, CryptoError> {
        use rand::RngCore;
        let cipher = message_cipher(cipher_id)?;
        let mut nonce = vec![0u8; cipher.nonce_len()];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let ciphertext = cipher.seal(key, &nonce, aad, plaintext)?;
        Ok(Self {
            cipher: cipher.id().to_string(),
            nonce,
            ciphertext,
        })
    }

    /// Decrypt, using whichever cipher the box was sealed with.
    pub fn open(&self, key: &[u8; 32], aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
        message_cipher(&self.cipher)?.open(key, &self.nonce, aad, &self.ciphertext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_cipher_roundtrips_and_detects_tampering() {
        let key = [7u8; 32];
        for c in message_ciphers() {
            let b = SealedBox::seal(c.id(), &key, b"aad", b"hello world").unwrap();
            assert_eq!(b.open(&key, b"aad").unwrap(), b"hello world");
            assert!(b.open(&key, b"other aad").is_err(), "{}", c.id());
            assert!(b.open(&[8u8; 32], b"aad").is_err(), "{}", c.id());
            let mut t = b.clone();
            t.ciphertext[0] ^= 1;
            assert!(t.open(&key, b"aad").is_err(), "{}", c.id());
        }
    }

    #[test]
    fn unknown_cipher_is_rejected() {
        assert!(SealedBox::seal("rot13", &[0; 32], b"", b"x").is_err());
    }
}
