use aes_gcm::{
    Aes256Gcm, Key, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use rand::RngCore;
use rand::rngs::OsRng;
use zeroize::Zeroizing;

use crate::error::{Result, VaultError};
use crate::format::{
    Argon2HeaderParams, FORMAT_VERSION, InnerMetadata, PayloadKind, VaultHeader, encode_header_aad,
    pack_inner_payload, parse_envelope, unpack_inner_payload,
};
use crate::suite::SuiteId;

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;

/// Upper bounds on Argon2id cost. A vault's cost settings are read before the password can
/// be checked, so without limits a forged file could exhaust memory or run for days.
pub const MAX_M_COST_KIB: u32 = 1024 * 1024; // 1 GiB
pub const MAX_T_COST: u32 = 10;
pub const MAX_P_COST: u32 = 4;

/// Argon2id strength profile for password-based encryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfProfile {
    /// 64 MiB memory, 3 iterations, 1 lane — strong everyday & archive default.
    Standard,
    /// 256 MiB memory, 4 iterations, 1 lane — maximum protection for cold-wallet backups.
    Paranoid,
    /// Custom parameters (useful for testing or constrained devices).
    Custom {
        m_cost_kib: u32,
        t_cost: u32,
        p_cost: u32,
    },
}

impl KdfProfile {
    pub fn params(self) -> (u32, u32, u32) {
        match self {
            KdfProfile::Standard => (65_536, 3, 1),
            KdfProfile::Paranoid => (262_144, 4, 1),
            KdfProfile::Custom {
                m_cost_kib,
                t_cost,
                p_cost,
            } => (m_cost_kib, t_cost, p_cost),
        }
    }
}

/// Decrypted result returned to the caller.
/// The raw payload is wrapped in `Zeroizing` so sensitive data (like seed phrases)
/// is automatically wiped from RAM when dropped.
pub struct DecryptedVault {
    pub header: VaultHeader,
    pub metadata: InnerMetadata,
    pub data: Zeroizing<Vec<u8>>,
}

fn derive_key_argon2id(
    password: &[u8],
    salt: &[u8],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    if m_cost_kib > MAX_M_COST_KIB || t_cost > MAX_T_COST || p_cost > MAX_P_COST {
        return Err(VaultError::KeyDerivation(format!(
            "Argon2id cost is above the safety limit \
             (memory {m_cost_kib}/{MAX_M_COST_KIB} KiB, iterations {t_cost}/{MAX_T_COST}, \
             lanes {p_cost}/{MAX_P_COST})"
        )));
    }

    let params = Params::new(m_cost_kib, t_cost, p_cost, Some(KEY_LEN))
        .map_err(|e| VaultError::KeyDerivation(format!("invalid Argon2id params: {e}")))?;

    // Allocated here, not by `argon2`, so the password-derived memory is wiped afterwards.
    let mut memory = Zeroizing::new(vec![Block::default(); params.block_count()]);
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into_with_memory(password, salt, &mut *key, memory.as_mut_slice())
        .map_err(|e| VaultError::KeyDerivation(format!("Argon2id derivation failed: {e}")))?;
    Ok(key)
}

/// Encrypts arbitrary bytes with a password using `Argon2id + AES-256-GCM`.
///
/// The original filename (`name`) is placed inside the encrypted payload so no
/// metadata leaks in the `.pqv` header.
pub fn encrypt_with_password(
    raw_data: &[u8],
    name: &str,
    kind: PayloadKind,
    password: &[u8],
    profile: KdfProfile,
) -> Result<Vec<u8>> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);

    let (m_cost_kib, t_cost, p_cost) = profile.params();
    let key = derive_key_argon2id(password, &salt, m_cost_kib, t_cost, p_cost)?;

    let header = VaultHeader {
        version: FORMAT_VERSION,
        suite: SuiteId::Argon2idAes256Gcm,
        payload_kind: kind,
        kdf: Some(Argon2HeaderParams {
            salt_b64: BASE64.encode(salt),
            m_cost_kib,
            t_cost,
            p_cost,
        }),
        hybrid: None,
        nonce_b64: BASE64.encode(nonce_bytes),
    };

    let aad = encode_header_aad(&header)?;
    let meta = InnerMetadata {
        name: name.to_string(),
    };
    let plaintext = Zeroizing::new(pack_inner_payload(&meta, raw_data)?);

    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&*key));
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext.as_slice(),
                aad: aad.as_slice(),
            },
        )
        .map_err(|e| VaultError::Encryption(format!("AES-256-GCM encrypt error: {e}")))?;

    let mut envelope = Vec::with_capacity(aad.len() + ciphertext.len());
    envelope.extend_from_slice(&aad);
    envelope.extend_from_slice(&ciphertext);
    Ok(envelope)
}

/// Decrypts a `.pqv` binary envelope encrypted with `Argon2id + AES-256-GCM`.
///
/// Any modification to the header or ciphertext (even a single bit flip), or any
/// incorrect password, fails authentication immediately.
pub fn decrypt_with_password(envelope: &[u8], password: &[u8]) -> Result<DecryptedVault> {
    let (header, aad, ciphertext) = parse_envelope(envelope)?;

    if header.suite != SuiteId::Argon2idAes256Gcm {
        return Err(VaultError::UnsupportedSuite(header.suite.to_string()));
    }

    let kdf = header
        .kdf
        .as_ref()
        .ok_or_else(|| VaultError::InvalidFormat("missing Argon2id KDF parameters".into()))?;

    let salt = BASE64
        .decode(kdf.salt_b64.as_bytes())
        .map_err(|e| VaultError::InvalidFormat(format!("invalid salt base64: {e}")))?;
    let nonce_bytes = BASE64
        .decode(header.nonce_b64.as_bytes())
        .map_err(|e| VaultError::InvalidFormat(format!("invalid nonce base64: {e}")))?;

    if nonce_bytes.len() != NONCE_LEN {
        return Err(VaultError::InvalidFormat(format!(
            "invalid nonce length: expected {NONCE_LEN}, got {}",
            nonce_bytes.len()
        )));
    }

    let key = derive_key_argon2id(password, &salt, kdf.m_cost_kib, kdf.t_cost, kdf.p_cost)?;

    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&*key));
    let nonce = Nonce::from_slice(&nonce_bytes);
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| VaultError::AuthenticationFailed)?,
    );

    let (metadata, data) = unpack_inner_payload(&plaintext)?;
    Ok(DecryptedVault {
        header,
        metadata,
        data: Zeroizing::new(data),
    })
}
