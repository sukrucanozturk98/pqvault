//! `pq-crypto` — Core cryptographic vault engine for PQVault.
//!
//! v0.2 implements:
//! - Self-describing, versioned, crypto-agile `.pqv` binary envelopes
//! - Printable ASCII Armor for cold-wallet seed phrases & secret notes
//! - Password-based quantum-resistant encryption (`Argon2id` + `AES-256-GCM`)
//! - Hybrid Post-Quantum public-key encryption (`X25519` + `ML-KEM-768` NIST FIPS 203 + `HKDF-SHA-256` + `AES-256-GCM`)
//! - In-RAM crypto-agile vault migration (`migrate_bytes` / `migrate_file`)
//! - Safe recursive directory archiving with path-traversal protection
//! - Automatic RAM wiping via `zeroize`

pub mod archive;
pub mod error;
pub mod format;
mod fsutil;
pub mod hybrid;
pub mod migrate;
pub mod password;
pub mod suite;
pub mod wipe;

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

pub use error::{Result, VaultError};
pub use format::{
    HybridHeaderParams, InspectReport, PayloadKind, VaultHeader, decode_armor, decode_auto,
    encode_armor, inspect_bytes,
};
pub use fsutil::{ensure_path_is_free, write_output_file};
pub use hybrid::{
    HybridPublicKey, HybridSecretKey, decrypt_with_secret_key, encrypt_with_public_key,
    generate_hybrid_keypair, save_keypair,
};
pub use migrate::{
    MigrateReport, TargetCredential, UnlockCredential, migrate_bytes, migrate_file,
    migrate_file_with,
};
pub use password::{DecryptedVault, KdfProfile, decrypt_with_password, encrypt_with_password};
pub use suite::{SuiteId, SuiteStatus};

/// Encrypts a secret UTF-8 string (such as a cold-wallet seed phrase) with a password
/// and returns printable ASCII Armor text.
pub fn encrypt_secret_text_armor(
    secret: &str,
    password: &[u8],
    profile: KdfProfile,
) -> Result<String> {
    let raw = encrypt_with_password(
        secret.as_bytes(),
        "",
        PayloadKind::SecretText,
        password,
        profile,
    )?;
    Ok(encode_armor(&raw))
}

/// Encrypts a secret UTF-8 string to a recipient's hybrid Post-Quantum public key
/// (`X25519 + ML-KEM-768`) and returns printable ASCII Armor text.
pub fn encrypt_secret_text_hybrid_armor(
    secret: &str,
    recipient_pk: &HybridPublicKey,
) -> Result<String> {
    let raw =
        encrypt_with_public_key(secret.as_bytes(), "", PayloadKind::SecretText, recipient_pk)?;
    Ok(encode_armor(&raw))
}

/// Decrypts either ASCII-armored text or raw `.pqv` bytes containing a `SecretText` payload
/// using a password.
pub fn decrypt_secret_text(input: &[u8], password: &[u8]) -> Result<Zeroizing<String>> {
    let raw = decode_auto(input)?;
    let vault = decrypt_with_password(&raw, password)?;
    secret_utf8(&vault.data)
}

/// Decrypts either ASCII-armored text or raw `.pqv` bytes containing a `SecretText` payload
/// using a hybrid Post-Quantum secret key.
pub fn decrypt_secret_text_hybrid(
    input: &[u8],
    secret_key: &HybridSecretKey,
) -> Result<Zeroizing<String>> {
    let raw = decode_auto(input)?;
    let vault = decrypt_with_secret_key(&raw, secret_key)?;
    secret_utf8(&vault.data)
}

fn secret_utf8(data: &[u8]) -> Result<Zeroizing<String>> {
    // Validate before copying, so a failure does not leave an unwiped copy behind.
    let text = std::str::from_utf8(data)
        .map_err(|_| VaultError::InvalidFormat("decrypted secret is not valid UTF-8".into()))?;
    Ok(Zeroizing::new(text.to_owned()))
}

/// Controls how a file or directory is encrypted to disk. Both default to `false`.
#[derive(Debug, Clone, Copy, Default)]
pub struct EncryptOptions {
    /// Replace an existing output file.
    pub overwrite: bool,
    /// Pack what symbolic links inside a directory point to, instead of failing.
    pub follow_symlinks: bool,
}

fn read_input_path(
    input_path: &Path,
    follow_symlinks: bool,
) -> Result<(String, PayloadKind, Zeroizing<Vec<u8>>)> {
    let name = input_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault_item")
        .to_string();

    if input_path.is_dir() {
        Ok((
            name,
            PayloadKind::Directory,
            archive::pack_directory_with(input_path, follow_symlinks)?,
        ))
    } else if input_path.is_file() {
        Ok((
            name,
            PayloadKind::File,
            Zeroizing::new(fs::read(input_path)?),
        ))
    } else {
        Err(VaultError::InvalidFormat(format!(
            "path does not exist or is not a file/directory: {}",
            input_path.display()
        )))
    }
}

/// Controls what restoring a vault to disk may do.
///
/// Anyone holding a public key can create a vault with an arbitrary name inside, so the
/// default refuses to replace existing paths or to create hidden top-level items.
#[derive(Debug, Clone, Copy, Default)]
pub struct RestoreOptions {
    /// Replace an existing regular file. Existing directories are never replaced or merged.
    pub overwrite: bool,
    /// Allow a restored top-level name starting with `.` (such as `.env`).
    pub allow_hidden: bool,
    /// Unpack folders beyond the default [`archive::UnpackLimits`].
    pub allow_large: bool,
}

fn write_restored_vault(
    vault: DecryptedVault,
    output_dir: &Path,
    options: RestoreOptions,
) -> Result<(PayloadKind, PathBuf)> {
    let safe_name = Path::new(&vault.metadata.name)
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty() && *n != "." && *n != "..")
        .unwrap_or("restored_item");

    if safe_name.starts_with('.') && !options.allow_hidden {
        return Err(VaultError::HiddenName(safe_name.escape_debug().to_string()));
    }

    if cfg!(windows) && fsutil::is_unsafe_windows_name(safe_name) {
        return Err(VaultError::InvalidFormat(format!(
            "'{}' is not a valid file name on Windows",
            safe_name.escape_debug()
        )));
    }

    fs::create_dir_all(output_dir)?;
    let restored_path = output_dir.join(safe_name);

    match vault.header.payload_kind {
        PayloadKind::File | PayloadKind::SecretText => {
            if options.overwrite {
                fsutil::replace_file(&restored_path, &vault.data, 0o600)?;
            } else {
                fsutil::write_new_file(&restored_path, &vault.data, 0o600)?;
            }
        }
        PayloadKind::Directory => {
            // `create_dir` fails on any existing entry, so nothing can be merged into.
            fs::create_dir(&restored_path).map_err(|e| match e.kind() {
                ErrorKind::AlreadyExists => {
                    VaultError::AlreadyExists(restored_path.display().to_string())
                }
                _ => e.into(),
            })?;
            let limits = if options.allow_large {
                archive::UnpackLimits::UNLIMITED
            } else {
                archive::UnpackLimits::default()
            };
            if let Err(e) = archive::unpack_directory_with(&vault.data, &restored_path, limits) {
                // Only removes the directory created just above.
                let _ = fs::remove_dir_all(&restored_path);
                return Err(e);
            }
        }
    }

    Ok((vault.header.payload_kind, restored_path))
}

/// Encrypts a file or directory using password-based `Argon2id + AES-256-GCM`.
pub fn encrypt_path_to_file(
    input_path: &Path,
    output_path: &Path,
    password: &[u8],
    profile: KdfProfile,
) -> Result<PayloadKind> {
    encrypt_path_to_file_with(
        input_path,
        output_path,
        password,
        profile,
        EncryptOptions::default(),
    )
}

/// Like [`encrypt_path_to_file`], with explicit [`EncryptOptions`].
pub fn encrypt_path_to_file_with(
    input_path: &Path,
    output_path: &Path,
    password: &[u8],
    profile: KdfProfile,
    options: EncryptOptions,
) -> Result<PayloadKind> {
    if !options.overwrite {
        ensure_path_is_free(output_path)?;
    }
    let (name, kind, raw_payload) = read_input_path(input_path, options.follow_symlinks)?;
    let envelope = encrypt_with_password(&raw_payload, &name, kind, password, profile)?;
    write_output_file(output_path, &envelope, options.overwrite)?;
    Ok(kind)
}

/// Encrypts a file or directory using hybrid Post-Quantum `X25519 + ML-KEM-768 + AES-256-GCM`.
pub fn encrypt_path_hybrid_to_file(
    input_path: &Path,
    output_path: &Path,
    recipient_pk: &HybridPublicKey,
) -> Result<PayloadKind> {
    encrypt_path_hybrid_to_file_with(
        input_path,
        output_path,
        recipient_pk,
        EncryptOptions::default(),
    )
}

/// Like [`encrypt_path_hybrid_to_file`], with explicit [`EncryptOptions`].
pub fn encrypt_path_hybrid_to_file_with(
    input_path: &Path,
    output_path: &Path,
    recipient_pk: &HybridPublicKey,
    options: EncryptOptions,
) -> Result<PayloadKind> {
    if !options.overwrite {
        ensure_path_is_free(output_path)?;
    }
    let (name, kind, raw_payload) = read_input_path(input_path, options.follow_symlinks)?;
    let envelope = encrypt_with_public_key(&raw_payload, &name, kind, recipient_pk)?;
    write_output_file(output_path, &envelope, options.overwrite)?;
    Ok(kind)
}

/// Decrypts a password-encrypted `.pqv` file into `output_dir`.
pub fn decrypt_file_to_dir(
    input_path: &Path,
    output_dir: &Path,
    password: &[u8],
) -> Result<(PayloadKind, PathBuf)> {
    decrypt_file_to_dir_with(input_path, output_dir, password, RestoreOptions::default())
}

/// Like [`decrypt_file_to_dir`], with explicit [`RestoreOptions`].
pub fn decrypt_file_to_dir_with(
    input_path: &Path,
    output_dir: &Path,
    password: &[u8],
    options: RestoreOptions,
) -> Result<(PayloadKind, PathBuf)> {
    let raw_input = fs::read(input_path)?;
    let envelope = decode_auto(&raw_input)?;
    let vault = decrypt_with_password(&envelope, password)?;
    write_restored_vault(vault, output_dir, options)
}

/// Decrypts a hybrid Post-Quantum `.pqv` file using the recipient's `.pqkey` secret key.
pub fn decrypt_file_hybrid_to_dir(
    input_path: &Path,
    output_dir: &Path,
    secret_key: &HybridSecretKey,
) -> Result<(PayloadKind, PathBuf)> {
    decrypt_file_hybrid_to_dir_with(
        input_path,
        output_dir,
        secret_key,
        RestoreOptions::default(),
    )
}

/// Like [`decrypt_file_hybrid_to_dir`], with explicit [`RestoreOptions`].
pub fn decrypt_file_hybrid_to_dir_with(
    input_path: &Path,
    output_dir: &Path,
    secret_key: &HybridSecretKey,
    options: RestoreOptions,
) -> Result<(PayloadKind, PathBuf)> {
    let raw_input = fs::read(input_path)?;
    let envelope = decode_auto(&raw_input)?;
    let vault = decrypt_with_secret_key(&envelope, secret_key)?;
    write_restored_vault(vault, output_dir, options)
}

/// Inspects a `.pqv` or ASCII-armored file on disk without requiring a password or key.
pub fn inspect_file(path: &Path) -> Result<InspectReport> {
    let raw = fs::read(path)?;
    let envelope = decode_auto(&raw)?;
    inspect_bytes(&envelope)
}
