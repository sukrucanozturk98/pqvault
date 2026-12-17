use serde::{Deserialize, Serialize};
use std::fmt;

/// Crypto-agile suite identifier stored in every `.pqv` header.
///
/// New algorithms (such as `X25519 + ML-KEM-768` in v0.2 or future standards)
/// can be added here without breaking compatibility with existing vaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SuiteId {
    /// Password-based quantum-resistant symmetric suite:
    /// Argon2id (memory-hard KDF) + AES-256-GCM (256-bit AEAD).
    #[serde(rename = "argon2id-aes256gcm")]
    Argon2idAes256Gcm,

    /// Reserved for v0.2: Hybrid Post-Quantum public-key suite
    /// (X25519 + ML-KEM-768 + HKDF-SHA-256 + AES-256-GCM).
    #[serde(rename = "x25519-mlkem768-aes256gcm")]
    X25519MlKem768Aes256Gcm,
}

/// Security status of a cipher suite, used by `inspect` and future `migrate` warnings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuiteStatus {
    Recommended,
    Deprecated,
}

impl SuiteId {
    pub fn status(self) -> SuiteStatus {
        match self {
            SuiteId::Argon2idAes256Gcm => SuiteStatus::Recommended,
            SuiteId::X25519MlKem768Aes256Gcm => SuiteStatus::Recommended,
        }
    }

    pub fn human_description(self) -> &'static str {
        match self {
            SuiteId::Argon2idAes256Gcm => {
                "Argon2id (memory-hard KDF) + AES-256-GCM (256-bit quantum-resistant AEAD)"
            }
            SuiteId::X25519MlKem768Aes256Gcm => {
                "Hybrid X25519 + ML-KEM-768 (NIST FIPS 203) + HKDF-SHA-256 + AES-256-GCM"
            }
        }
    }
}

impl fmt::Display for SuiteId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SuiteId::Argon2idAes256Gcm => write!(f, "argon2id-aes256gcm"),
            SuiteId::X25519MlKem768Aes256Gcm => write!(f, "x25519-mlkem768-aes256gcm"),
        }
    }
}

impl fmt::Display for SuiteStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SuiteStatus::Recommended => write!(f, "RECOMMENDED (Current)"),
            SuiteStatus::Deprecated => write!(f, "DEPRECATED (Upgrade Recommended)"),
        }
    }
}
