use std::fs;

use pq_crypto::{
    KdfProfile, PayloadKind, SuiteId, SuiteStatus, VaultError, decrypt_file_to_dir,
    decrypt_secret_text, decrypt_with_password, encrypt_path_to_file, encrypt_secret_text_armor,
    encrypt_with_password, inspect_bytes,
};
use sha2::{Digest, Sha256};
use tempfile::tempdir;

/// Fast Argon2id parameters for rapid unit test execution.
const TEST_FAST: KdfProfile = KdfProfile::Custom {
    m_cost_kib: 1024,
    t_cost: 1,
    p_cost: 1,
};

#[test]
fn test_file_roundtrip_and_metadata_hidden() {
    let dir = tempdir().unwrap();
    let src_file = dir.path().join("gizli_rapor_2026.txt");
    let secret_content = "Türkçe karakterler: şğüöçıİ — çok gizli soğuk cüzdan notu!";
    fs::write(&src_file, secret_content).unwrap();

    let vault_file = dir.path().join("archive.pqv");
    let password = b"correct-horse-battery-staple-2026";

    let kind = encrypt_path_to_file(&src_file, &vault_file, password, TEST_FAST).unwrap();
    assert_eq!(kind, PayloadKind::File);

    // Verify neither the original filename nor plaintext appears in the encrypted `.pqv` bytes.
    let encrypted_bytes = fs::read(&vault_file).unwrap();
    let lossy = String::from_utf8_lossy(&encrypted_bytes);
    assert!(
        !lossy.contains("gizli_rapor_2026"),
        "original filename must NOT leak in header"
    );
    assert!(
        !lossy.contains("soğuk cüzdan"),
        "plaintext must NOT appear in ciphertext"
    );

    // Inspect without password
    let report = inspect_bytes(&encrypted_bytes).unwrap();
    assert_eq!(report.header.suite, SuiteId::Argon2idAes256Gcm);
    assert_eq!(report.header.suite.status(), SuiteStatus::Recommended);
    assert_eq!(report.header.payload_kind, PayloadKind::File);

    // Decrypt to a fresh output directory and verify bit-for-bit equality (SHA-256)
    let out_dir = dir.path().join("restored");
    let (restored_kind, restored_path) =
        decrypt_file_to_dir(&vault_file, &out_dir, password).unwrap();
    assert_eq!(restored_kind, PayloadKind::File);
    assert_eq!(
        restored_path.file_name().unwrap().to_str().unwrap(),
        "gizli_rapor_2026.txt"
    );

    let orig_hash = Sha256::digest(fs::read(&src_file).unwrap());
    let restored_hash = Sha256::digest(fs::read(&restored_path).unwrap());
    assert_eq!(orig_hash, restored_hash);
}

#[test]
fn test_directory_project_roundtrip() {
    let dir = tempdir().unwrap();
    let proj_dir = dir.path().join("my_secret_project");
    fs::create_dir_all(proj_dir.join("src/nested")).unwrap();
    fs::write(proj_dir.join("README.md"), b"# Top Secret Project").unwrap();
    fs::write(
        proj_dir.join("src/nested/wallet.json"),
        b"{\"seed\":\"demo\"}",
    )
    .unwrap();

    let vault_file = dir.path().join("project_backup.pqv");
    let password = b"project-vault-pass-99";

    let kind = encrypt_path_to_file(&proj_dir, &vault_file, password, TEST_FAST).unwrap();
    assert_eq!(kind, PayloadKind::Directory);

    let out_dir = dir.path().join("unpacked");
    let (restored_kind, restored_root) =
        decrypt_file_to_dir(&vault_file, &out_dir, password).unwrap();
    assert_eq!(restored_kind, PayloadKind::Directory);
    assert_eq!(
        restored_root.file_name().unwrap().to_str().unwrap(),
        "my_secret_project"
    );

    assert_eq!(
        fs::read(restored_root.join("README.md")).unwrap(),
        b"# Top Secret Project"
    );
    assert_eq!(
        fs::read(restored_root.join("src/nested/wallet.json")).unwrap(),
        b"{\"seed\":\"demo\"}"
    );
}

#[test]
fn test_cold_wallet_ascii_armor_roundtrip() {
    let seed_phrase =
        "abandon ability able about above absent absorb abstract absurd abuse access accident";
    let password = b"ultra-strong-cold-wallet-passphrase";

    let armored = encrypt_secret_text_armor(seed_phrase, password, TEST_FAST).unwrap();
    assert!(armored.contains("-----BEGIN PQVAULT ENCRYPTED DATA-----"));
    assert!(armored.contains("-----END PQVAULT ENCRYPTED DATA-----"));
    assert!(!armored.contains("abandon"));

    let decrypted = decrypt_secret_text(armored.as_bytes(), password).unwrap();
    assert_eq!(&*decrypted, seed_phrase);
}

#[test]
fn test_wrong_password_is_rejected() {
    let envelope = encrypt_with_password(
        b"sensitive payload",
        "secret.bin",
        PayloadKind::File,
        b"right-password",
        TEST_FAST,
    )
    .unwrap();

    let err = decrypt_with_password(&envelope, b"right-passworD")
        .err()
        .expect("wrong password must fail");
    assert!(matches!(err, VaultError::AuthenticationFailed));
}

#[test]
fn test_tampered_ciphertext_single_bit_flip_rejected() {
    let mut envelope = encrypt_with_password(
        b"important cold wallet data",
        "wallet.txt",
        PayloadKind::File,
        b"my-pass",
        TEST_FAST,
    )
    .unwrap();

    // Flip a single bit in the last byte (inside the AES-256-GCM ciphertext/tag).
    let last_idx = envelope.len() - 1;
    envelope[last_idx] ^= 0x01;

    let err = decrypt_with_password(&envelope, b"my-pass")
        .err()
        .expect("tampered ciphertext must fail authentication");
    assert!(matches!(err, VaultError::AuthenticationFailed));
}

#[test]
fn test_tampered_header_aad_rejected() {
    let envelope = encrypt_with_password(
        b"header integrity check",
        "doc.pdf",
        PayloadKind::File,
        b"my-pass",
        TEST_FAST,
    )
    .unwrap();

    let header_json_start = 5 + 4;
    let header_len =
        u32::from_be_bytes([envelope[5], envelope[6], envelope[7], envelope[8]]) as usize;
    let header_bytes = &envelope[header_json_start..header_json_start + header_len];

    let header_str = std::str::from_utf8(header_bytes).unwrap();
    let tampered_header = header_str.replace("\"file\"", "\"secret_text\"");
    assert_ne!(header_str, tampered_header);

    let ciphertext = &envelope[header_json_start + header_len..];
    let mut rebuilt = Vec::new();
    rebuilt.extend_from_slice(b"PQV1\0");
    rebuilt.extend_from_slice(&(tampered_header.len() as u32).to_be_bytes());
    rebuilt.extend_from_slice(tampered_header.as_bytes());
    rebuilt.extend_from_slice(ciphertext);

    let err = decrypt_with_password(&rebuilt, b"my-pass")
        .err()
        .expect("tampered header AAD must be rejected by AES-GCM");
    assert!(matches!(err, VaultError::AuthenticationFailed));
}

#[test]
fn test_standard_kdf_profile_works() {
    let envelope = encrypt_with_password(
        b"standard 64 MiB Argon2id verification",
        "standard.txt",
        PayloadKind::File,
        b"strong-passphrase",
        KdfProfile::Standard,
    )
    .unwrap();

    let decrypted = decrypt_with_password(&envelope, b"strong-passphrase").unwrap();
    assert_eq!(&*decrypted.data, b"standard 64 MiB Argon2id verification");
    assert_eq!(decrypted.metadata.name, "standard.txt");
}
