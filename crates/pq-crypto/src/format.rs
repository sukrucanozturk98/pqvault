use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Result, VaultError};
use crate::suite::SuiteId;

/// 5-byte file magic prefix identifying a PQVault v1 envelope.
pub const MAGIC: &[u8; 5] = b"PQV1\0";
pub const FORMAT_VERSION: u16 = 1;
/// Hard cap on header JSON size (64 KiB) to prevent memory abuse on malformed inputs.
pub const MAX_HEADER_LEN: usize = 64 * 1024;

pub const ARMOR_BEGIN: &str = "-----BEGIN PQVAULT ENCRYPTED DATA-----";
pub const ARMOR_END: &str = "-----END PQVAULT ENCRYPTED DATA-----";

/// Describes what kind of data is encrypted inside the vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PayloadKind {
    File,
    Directory,
    SecretText,
}

/// Argon2id parameters stored in the authenticated header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Argon2HeaderParams {
    pub salt_b64: String,
    /// Memory cost in KiB (e.g., 65536 = 64 MiB).
    pub m_cost_kib: u32,
    /// Time cost (iterations).
    pub t_cost: u32,
    /// Parallelism (lanes).
    pub p_cost: u32,
}

/// Hybrid X25519 + ML-KEM-768 encapsulation parameters stored in the authenticated header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridHeaderParams {
    /// Fingerprint of the intended recipient's public key. Vaults from v0.4 carry only its
    /// first three groups. Informational: decryption does not rely on it.
    pub recipient_fingerprint: String,
    /// Ephemeral X25519 public key (32 bytes, Base64).
    pub eph_x25519_pk_b64: String,
    /// ML-KEM-768 encapsulated ciphertext (1088 bytes, Base64).
    pub mlkem768_ct_b64: String,
}

/// Unencrypted (but AEAD-authenticated) envelope header.
///
/// NOTE: Original filenames and secret content are NEVER stored here;
/// they live inside the encrypted inner payload to prevent metadata leaks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultHeader {
    pub version: u16,
    pub suite: SuiteId,
    pub payload_kind: PayloadKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf: Option<Argon2HeaderParams>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hybrid: Option<HybridHeaderParams>,
    pub nonce_b64: String,
}

/// Encrypted inner metadata (stored inside the AES-256-GCM ciphertext).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InnerMetadata {
    /// Original file or directory name (empty for raw secret text).
    pub name: String,
}

/// Summary returned by `inspect()` without requiring any password or key.
#[derive(Debug, Clone)]
pub struct InspectReport {
    pub header: VaultHeader,
    pub total_bytes: usize,
    pub ciphertext_bytes: usize,
    pub envelope_sha256: String,
}

/// Serializes `MAGIC || HEADER_LEN (u32 BE) || HEADER_JSON` which serves as the
/// exact prefix of the `.pqv` file AND as the AEAD Additional Authenticated Data (AAD).
pub fn encode_header_aad(header: &VaultHeader) -> Result<Vec<u8>> {
    let header_json = serde_json::to_vec(header)
        .map_err(|e| VaultError::InvalidFormat(format!("failed to serialize header: {e}")))?;

    if header_json.len() > MAX_HEADER_LEN {
        return Err(VaultError::InvalidFormat(
            "header exceeds maximum allowed size".into(),
        ));
    }

    let mut out = Vec::with_capacity(MAGIC.len() + 4 + header_json.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&(header_json.len() as u32).to_be_bytes());
    out.extend_from_slice(&header_json);
    Ok(out)
}

/// Parses a `.pqv` binary envelope into `(header, aad_bytes, ciphertext_bytes)`.
pub fn parse_envelope(data: &[u8]) -> Result<(VaultHeader, &[u8], &[u8])> {
    if data.len() < MAGIC.len() + 4 {
        return Err(VaultError::InvalidFormat("file too short".into()));
    }
    if &data[..MAGIC.len()] != MAGIC {
        return Err(VaultError::InvalidFormat(
            "missing PQV1 magic header (not a valid .pqv file)".into(),
        ));
    }

    let len_start = MAGIC.len();
    let header_len = u32::from_be_bytes([
        data[len_start],
        data[len_start + 1],
        data[len_start + 2],
        data[len_start + 3],
    ]) as usize;

    if header_len == 0 || header_len > MAX_HEADER_LEN {
        return Err(VaultError::InvalidFormat(format!(
            "invalid header length: {header_len}"
        )));
    }

    let header_start = len_start + 4;
    let header_end = header_start
        .checked_add(header_len)
        .ok_or_else(|| VaultError::InvalidFormat("header length overflow".into()))?;

    if data.len() <= header_end {
        return Err(VaultError::InvalidFormat(
            "truncated envelope: missing ciphertext".into(),
        ));
    }

    let header: VaultHeader = serde_json::from_slice(&data[header_start..header_end])
        .map_err(|e| VaultError::InvalidFormat(format!("corrupted header JSON: {e}")))?;

    if header.version != FORMAT_VERSION {
        return Err(VaultError::UnsupportedVersion(header.version));
    }

    // Shown to users before anything is authenticated, so keep control characters out.
    if let Some(hybrid) = &header.hybrid
        && !hybrid
            .recipient_fingerprint
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'-')
    {
        return Err(VaultError::InvalidFormat(
            "malformed recipient fingerprint".into(),
        ));
    }

    let aad = &data[..header_end];
    let ciphertext = &data[header_end..];
    Ok((header, aad, ciphertext))
}

/// Packs `(InnerMetadata, raw_payload)` into the plaintext buffer that gets encrypted.
pub fn pack_inner_payload(meta: &InnerMetadata, raw_data: &[u8]) -> Result<Vec<u8>> {
    let meta_json = serde_json::to_vec(meta).map_err(|e| {
        VaultError::InvalidFormat(format!("failed to serialize inner metadata: {e}"))
    })?;

    let mut out = Vec::with_capacity(4 + meta_json.len() + raw_data.len());
    out.extend_from_slice(&(meta_json.len() as u32).to_be_bytes());
    out.extend_from_slice(&meta_json);
    out.extend_from_slice(raw_data);
    Ok(out)
}

/// Unpacks decrypted plaintext into `(InnerMetadata, raw_payload)`.
pub fn unpack_inner_payload(plaintext: &[u8]) -> Result<(InnerMetadata, Vec<u8>)> {
    if plaintext.len() < 4 {
        return Err(VaultError::InvalidFormat(
            "decrypted payload too short".into(),
        ));
    }
    let meta_len =
        u32::from_be_bytes([plaintext[0], plaintext[1], plaintext[2], plaintext[3]]) as usize;
    let meta_end = 4usize
        .checked_add(meta_len)
        .ok_or_else(|| VaultError::InvalidFormat("inner metadata length overflow".into()))?;

    if plaintext.len() < meta_end {
        return Err(VaultError::InvalidFormat("truncated inner metadata".into()));
    }

    let meta: InnerMetadata = serde_json::from_slice(&plaintext[4..meta_end])
        .map_err(|e| VaultError::InvalidFormat(format!("invalid inner metadata JSON: {e}")))?;

    Ok((meta, plaintext[meta_end..].to_vec()))
}

/// Inspects a `.pqv` binary envelope without decrypting it.
pub fn inspect_bytes(data: &[u8]) -> Result<InspectReport> {
    let (header, _aad, ciphertext) = parse_envelope(data)?;
    let digest = Sha256::digest(data);
    Ok(InspectReport {
        header,
        total_bytes: data.len(),
        ciphertext_bytes: ciphertext.len(),
        envelope_sha256: hex::encode(digest),
    })
}

/// Encodes binary `.pqv` bytes into printable 64-column ASCII Armor
/// (ideal for cold-wallet seed phrase backups and text channels).
pub fn encode_armor(raw_pqv: &[u8]) -> String {
    let b64 = BASE64.encode(raw_pqv);
    let mut out = String::with_capacity(ARMOR_BEGIN.len() + ARMOR_END.len() + b64.len() + 64);
    out.push_str(ARMOR_BEGIN);
    out.push('\n');
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is valid ASCII"));
        out.push('\n');
    }
    out.push_str(ARMOR_END);
    out.push('\n');
    out
}

/// Decodes an ASCII-armored PQVault block back into raw `.pqv` bytes.
pub fn decode_armor(armored: &str) -> Result<Vec<u8>> {
    let mut inside = false;
    let mut b64_clean = String::new();

    for line in armored.lines() {
        let trimmed = line.trim();
        if trimmed == ARMOR_BEGIN {
            inside = true;
            continue;
        }
        if trimmed == ARMOR_END {
            if !inside {
                return Err(VaultError::InvalidArmor("END marker before BEGIN".into()));
            }
            return BASE64
                .decode(b64_clean.as_bytes())
                .map_err(|e| VaultError::InvalidArmor(format!("invalid base64: {e}")));
        }
        if inside && !trimmed.is_empty() {
            b64_clean.push_str(trimmed);
        }
    }

    Err(VaultError::InvalidArmor(
        "missing BEGIN/END PQVAULT markers".into(),
    ))
}

/// Automatically accepts either raw `.pqv` bytes or ASCII-armored UTF-8 text.
pub fn decode_auto(input: &[u8]) -> Result<Vec<u8>> {
    if input.starts_with(MAGIC) {
        return Ok(input.to_vec());
    }
    if let Ok(as_str) = std::str::from_utf8(input)
        && as_str.contains(ARMOR_BEGIN)
    {
        return decode_armor(as_str);
    }
    Err(VaultError::InvalidFormat(
        "input is neither a binary .pqv file nor ASCII-armored PQVault text".into(),
    ))
}
