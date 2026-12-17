use std::fs;
use std::path::Path;

use crate::error::Result;
use crate::format::{decode_auto, encode_armor};
use crate::hybrid::{
    HybridPublicKey, HybridSecretKey, decrypt_with_secret_key, encrypt_with_public_key,
};
use crate::password::{KdfProfile, decrypt_with_password, encrypt_with_password};
use crate::suite::SuiteId;

/// Source credential used to unlock an existing `.pqv` vault during migration.
pub enum UnlockCredential<'a> {
    Password(&'a [u8]),
    HybridSecretKey(&'a HybridSecretKey),
}

/// Target suite & credential used to re-encrypt the vault during migration.
pub enum TargetCredential<'a> {
    Password {
        password: &'a [u8],
        profile: KdfProfile,
    },
    HybridPublicKey(&'a HybridPublicKey),
}

/// Summary returned after a successful crypto-agile migration.
#[derive(Debug, Clone)]
pub struct MigrateReport {
    pub from_suite: SuiteId,
    pub to_suite: SuiteId,
    pub armored: bool,
}

/// Re-encrypts a `.pqv` (or ASCII-armored) vault purely in RAM from any supported
/// source suite to any target suite — never writing plaintext to disk.
///
/// Preserves the exact `PayloadKind` and encrypted `InnerMetadata` (original filename).
pub fn migrate_bytes(
    input: &[u8],
    unlock: UnlockCredential<'_>,
    target: TargetCredential<'_>,
    output_armor: bool,
) -> Result<(Vec<u8>, MigrateReport)> {
    let raw_envelope = decode_auto(input)?;

    let decrypted = match unlock {
        UnlockCredential::Password(pass) => decrypt_with_password(&raw_envelope, pass)?,
        UnlockCredential::HybridSecretKey(sk) => decrypt_with_secret_key(&raw_envelope, sk)?,
    };

    let from_suite = decrypted.header.suite;

    let (new_envelope, to_suite) = match target {
        TargetCredential::Password { password, profile } => {
            let env = encrypt_with_password(
                &decrypted.data,
                &decrypted.metadata.name,
                decrypted.header.payload_kind,
                password,
                profile,
            )?;
            (env, SuiteId::Argon2idAes256Gcm)
        }
        TargetCredential::HybridPublicKey(pk) => {
            let env = encrypt_with_public_key(
                &decrypted.data,
                &decrypted.metadata.name,
                decrypted.header.payload_kind,
                pk,
            )?;
            (env, SuiteId::X25519MlKem768Aes256Gcm)
        }
    };

    let final_bytes = if output_armor {
        encode_armor(&new_envelope).into_bytes()
    } else {
        new_envelope
    };

    Ok((
        final_bytes,
        MigrateReport {
            from_suite,
            to_suite,
            armored: output_armor,
        },
    ))
}

/// Migrates a `.pqv` (or armored) file on disk to a new suite/credential and writes
/// the upgraded vault to `output_path`.
pub fn migrate_file(
    input_path: &Path,
    output_path: &Path,
    unlock: UnlockCredential<'_>,
    target: TargetCredential<'_>,
    output_armor: bool,
) -> Result<MigrateReport> {
    let input_bytes = fs::read(input_path)?;
    let (migrated_bytes, report) = migrate_bytes(&input_bytes, unlock, target, output_armor)?;
    fs::write(output_path, migrated_bytes)?;
    Ok(report)
}
