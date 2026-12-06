//! Password-protected encrypted storage at rest.
//!
//! Layout of a vault file:
//!
//! ```text
//! magic "GCVAULT1" | m_cost u32 | t_cost u32 | p_cost u32 | salt[16] | nonce[24] | ciphertext
//! ```
//!
//! The key is derived from the password with **Argon2id**; the payload is
//! sealed with **XChaCha20-Poly1305** and the whole header is authenticated
//! as associated data, so the KDF parameters cannot be tampered with.

use crate::crypto::{message_cipher, CryptoError};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"GCVAULT1";
const HEADER_LEN: usize = 8 + 12 + 16 + 24;
const VAULT_CIPHER: &str = "xchacha20poly1305";

/// Argon2id cost parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory in KiB.
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for KdfParams {
    /// 64 MiB, 3 passes – above OWASP's minimum recommendation for Argon2id.
    fn default() -> Self {
        Self { m_cost: 64 * 1024, t_cost: 3, p_cost: 1 }
    }
}

impl KdfParams {
    /// Very cheap parameters – **only** for tests.
    pub fn insecure_for_tests() -> Self {
        Self { m_cost: 64, t_cost: 1, p_cost: 1 }
    }

    fn sane(&self) -> bool {
        (8..=4 * 1024 * 1024).contains(&self.m_cost)
            && (1..=64).contains(&self.t_cost)
            && (1..=16).contains(&self.p_cost)
    }
}

/// A key derived from a password, kept in memory while the vault is unlocked
/// so that saving does not require re-running Argon2.
pub struct VaultKey {
    key: Zeroizing<[u8; 32]>,
    salt: [u8; 16],
    params: KdfParams,
}

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("not a GroupChat vault file")]
    BadFormat,
    #[error("wrong password or corrupted vault")]
    WrongPassword,
    #[error("key derivation failed: {0}")]
    Kdf(String),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

fn derive(password: &str, salt: &[u8; 16], p: KdfParams) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    if !p.sane() {
        return Err(VaultError::BadFormat);
    }
    let params = argon2::Params::new(p.m_cost, p.t_cost, p.p_cost, Some(32))
        .map_err(|e| VaultError::Kdf(e.to_string()))?;
    let a2 = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    a2.hash_password_into(password.as_bytes(), salt, key.as_mut())
        .map_err(|e| VaultError::Kdf(e.to_string()))?;
    Ok(key)
}

impl VaultKey {
    /// Create a key for a brand-new vault (random salt).
    pub fn create(password: &str, params: KdfParams) -> Result<Self, VaultError> {
        let salt = crate::util::random_bytes::<16>();
        let key = derive(password, &salt, params)?;
        Ok(Self { key, salt, params })
    }

    /// Encrypt `plaintext` into a complete vault file.
    pub fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, VaultError> {
        let nonce = crate::util::random_bytes::<24>();
        let mut out = Vec::with_capacity(HEADER_LEN + plaintext.len() + 16);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&self.params.m_cost.to_be_bytes());
        out.extend_from_slice(&self.params.t_cost.to_be_bytes());
        out.extend_from_slice(&self.params.p_cost.to_be_bytes());
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&nonce);
        let ct = message_cipher(VAULT_CIPHER)?.seal(&self.key, &nonce, &out, plaintext)?;
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Unlock a vault file; returns the key (for later saves) and plaintext.
    pub fn open(password: &str, data: &[u8]) -> Result<(Self, Zeroizing<Vec<u8>>), VaultError> {
        if data.len() < HEADER_LEN + 16 || &data[..8] != MAGIC {
            return Err(VaultError::BadFormat);
        }
        let u32_at = |i: usize| u32::from_be_bytes(data[i..i + 4].try_into().unwrap());
        let params = KdfParams { m_cost: u32_at(8), t_cost: u32_at(12), p_cost: u32_at(16) };
        let salt: [u8; 16] = data[20..36].try_into().unwrap();
        let nonce = &data[36..60];
        let key = derive(password, &salt, params)?;
        let pt = message_cipher(VAULT_CIPHER)?
            .open(&key, nonce, &data[..HEADER_LEN], &data[HEADER_LEN..])
            .map_err(|_| VaultError::WrongPassword)?;
        Ok((Self { key, salt, params }, Zeroizing::new(pt)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_wrong_password() {
        let k = VaultKey::create("hunter2", KdfParams::insecure_for_tests()).unwrap();
        let file = k.seal(b"secret state").unwrap();
        let (_, pt) = VaultKey::open("hunter2", &file).unwrap();
        assert_eq!(pt.as_slice(), b"secret state");
        assert!(matches!(VaultKey::open("hunter3", &file), Err(VaultError::WrongPassword)));
    }

    #[test]
    fn header_tampering_is_detected() {
        let k = VaultKey::create("pw", KdfParams::insecure_for_tests()).unwrap();
        let mut file = k.seal(b"x").unwrap();
        file[40] ^= 0xff; // nonce byte
        assert!(VaultKey::open("pw", &file).is_err());
    }
}
