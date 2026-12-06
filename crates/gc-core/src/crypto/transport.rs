//! Pluggable transport (handshake + channel) suites.

/// A transport suite: a Noise handshake configuration.
///
/// All suites use the `XX` pattern, which gives mutual authentication,
/// forward secrecy and hides both parties' static keys from passive
/// observers. They differ in the symmetric cipher and hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportSuite {
    /// Stable identifier exchanged during negotiation.
    pub id: &'static str,
    /// Noise protocol name.
    pub noise_params: &'static str,
    /// Human-readable description.
    pub description: &'static str,
}

/// Registered transport suites, most preferred first.
pub static TRANSPORT_SUITES: &[TransportSuite] = &[
    TransportSuite {
        id: "noise-xx-25519-chachapoly-blake2b",
        noise_params: "Noise_XX_25519_ChaChaPoly_BLAKE2b",
        description: "Noise XX · X25519 · ChaCha20-Poly1305 · BLAKE2b",
    },
    TransportSuite {
        id: "noise-xx-25519-aesgcm-sha512",
        noise_params: "Noise_XX_25519_AESGCM_SHA512",
        description: "Noise XX · X25519 · AES-256-GCM · SHA-512",
    },
    TransportSuite {
        id: "noise-xx-25519-chachapoly-sha256",
        noise_params: "Noise_XX_25519_ChaChaPoly_SHA256",
        description: "Noise XX · X25519 · ChaCha20-Poly1305 · SHA-256",
    },
];

/// Look up a transport suite by id.
pub fn transport_suite(id: &str) -> Option<&'static TransportSuite> {
    TRANSPORT_SUITES.iter().find(|s| s.id == id)
}

/// Ids of all registered suites in default preference order.
pub fn default_transport_suites() -> Vec<String> {
    TRANSPORT_SUITES.iter().map(|s| s.id.to_string()).collect()
}

/// Responder-side negotiation: the first suite in *our* preference list that
/// the initiator also offered and that is actually registered.
pub fn negotiate_suite(ours: &[String], offered: &[String]) -> Option<&'static TransportSuite> {
    ours.iter()
        .filter(|id| offered.contains(id))
        .find_map(|id| transport_suite(id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_suites_parse_as_noise_params() {
        for s in TRANSPORT_SUITES {
            let _: snow::params::NoiseParams = s.noise_params.parse().unwrap();
        }
    }

    #[test]
    fn negotiation_follows_responder_preference() {
        let ours = vec![
            "noise-xx-25519-aesgcm-sha512".to_string(),
            "noise-xx-25519-chachapoly-blake2b".to_string(),
        ];
        let offered = default_transport_suites();
        assert_eq!(negotiate_suite(&ours, &offered).unwrap().id, "noise-xx-25519-aesgcm-sha512");
        assert!(negotiate_suite(&ours, &["bogus".to_string()]).is_none());
    }
}
