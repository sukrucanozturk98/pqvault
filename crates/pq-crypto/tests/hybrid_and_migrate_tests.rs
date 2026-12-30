use std::fs;

use pq_crypto::{
    HybridPublicKey, HybridSecretKey, KdfProfile, PayloadKind, SuiteId, TargetCredential,
    UnlockCredential, VaultError, decrypt_file_hybrid_to_dir, decrypt_secret_text_hybrid,
    decrypt_with_password, decrypt_with_secret_key, encrypt_path_hybrid_to_file,
    encrypt_path_to_file, encrypt_secret_text_hybrid_armor, encrypt_with_public_key,
    generate_hybrid_keypair, inspect_bytes, migrate_bytes, migrate_file,
};
use sha2::{Digest, Sha256};
use tempfile::tempdir;

const TEST_FAST: KdfProfile = KdfProfile::Custom {
    m_cost_kib: 1024,
    t_cost: 1,
    p_cost: 1,
};

#[test]
fn test_hybrid_keygen_save_load_and_fingerprint() {
    let dir = tempdir().unwrap();
    let (sk, pk) = generate_hybrid_keypair();
    let fp = pk.fingerprint().unwrap();
    assert_eq!(fp.len(), 39); // eight groups: XXXX-XXXX-...-XXXX
    assert_eq!(fp, sk.fingerprint().unwrap());

    let sk_path = dir.path().join("alice.pqkey");
    let pk_path = dir.path().join("alice.pqpub");
    sk.save_to_file(&sk_path).unwrap();
    pk.save_to_file(&pk_path).unwrap();

    let loaded_sk = HybridSecretKey::load_from_file(&sk_path).unwrap();
    let loaded_pk = HybridPublicKey::load_from_file(&pk_path).unwrap();
    assert_eq!(loaded_pk, pk);
    assert_eq!(loaded_sk.fingerprint().unwrap(), fp);
}

#[test]
fn test_hybrid_file_roundtrip_and_inspect() {
    let dir = tempdir().unwrap();
    let (sk, pk) = generate_hybrid_keypair();

    let src = dir.path().join("contract_2026.pdf");
    let data = b"%PDF-1.7 hybrid post-quantum test payload";
    fs::write(&src, data).unwrap();

    let vault = dir.path().join("contract.pqv");
    let kind = encrypt_path_hybrid_to_file(&src, &vault, &pk).unwrap();
    assert_eq!(kind, PayloadKind::File);

    let enc_bytes = fs::read(&vault).unwrap();
    let report = inspect_bytes(&enc_bytes).unwrap();
    assert_eq!(report.header.suite, SuiteId::X25519MlKem768Aes256Gcm);
    assert_eq!(
        report.header.hybrid.as_ref().unwrap().recipient_fingerprint,
        pk.fingerprint().unwrap()
    );
    assert!(!String::from_utf8_lossy(&enc_bytes).contains("contract_2026"));

    let out_dir = dir.path().join("restored");
    let (restored_kind, restored_path) = decrypt_file_hybrid_to_dir(&vault, &out_dir, &sk).unwrap();
    assert_eq!(restored_kind, PayloadKind::File);
    assert_eq!(
        Sha256::digest(fs::read(&restored_path).unwrap()),
        Sha256::digest(data)
    );
}

#[test]
fn test_hybrid_wrong_secret_key_rejected() {
    let (_alice_sk, alice_pk) = generate_hybrid_keypair();
    let (bob_sk, _bob_pk) = generate_hybrid_keypair();

    let envelope = encrypt_with_public_key(
        b"for alice only",
        "secret.txt",
        PayloadKind::File,
        &alice_pk,
    )
    .unwrap();

    let err = decrypt_with_secret_key(&envelope, &bob_sk)
        .err()
        .expect("wrong hybrid secret key must fail");
    assert!(matches!(err, VaultError::AuthenticationFailed));
}

#[test]
fn test_hybrid_tampered_ciphertext_rejected() {
    let (sk, pk) = generate_hybrid_keypair();
    let mut envelope =
        encrypt_with_public_key(b"quantum safe", "note.txt", PayloadKind::File, &pk).unwrap();

    let last = envelope.len() - 1;
    envelope[last] ^= 0x80;

    let err = decrypt_with_secret_key(&envelope, &sk)
        .err()
        .expect("tampered hybrid ciphertext must fail");
    assert!(matches!(err, VaultError::AuthenticationFailed));
}

#[test]
fn test_hybrid_cold_wallet_armor_roundtrip() {
    let (sk, pk) = generate_hybrid_keypair();
    let seed = "witch collapse practice feed shame open despair creek road again ice least";

    let armor = encrypt_secret_text_hybrid_armor(seed, &pk).unwrap();
    assert!(armor.contains("-----BEGIN PQVAULT ENCRYPTED DATA-----"));
    assert!(!armor.contains("witch"));

    let recovered = decrypt_secret_text_hybrid(armor.as_bytes(), &sk).unwrap();
    assert_eq!(&*recovered, seed);
}

#[test]
fn test_crypto_agile_migrate_password_to_hybrid_and_back() {
    let dir = tempdir().unwrap();
    let src = dir.path().join("legacy_wallet_backup.txt");
    fs::write(&src, b"2018-backup-seed-words").unwrap();

    // 1. Start with a password-encrypted vault
    let v1_path = dir.path().join("v1.pqv");
    encrypt_path_to_file(&src, &v1_path, b"old-password-123", TEST_FAST).unwrap();

    // 2. Migrate in RAM from Password -> Hybrid PQC (X25519 + ML-KEM-768)
    let (sk, pk) = generate_hybrid_keypair();
    let v2_path = dir.path().join("v2_hybrid.pqv");
    let report = migrate_file(
        &v1_path,
        &v2_path,
        UnlockCredential::Password(b"old-password-123"),
        TargetCredential::HybridPublicKey(&pk),
        false,
    )
    .unwrap();
    assert_eq!(report.from_suite, SuiteId::Argon2idAes256Gcm);
    assert_eq!(report.to_suite, SuiteId::X25519MlKem768Aes256Gcm);

    // 3. Decrypt v2 with hybrid secret key and verify filename + bytes preserved
    let out_dir = dir.path().join("out");
    let (_, restored) = decrypt_file_hybrid_to_dir(&v2_path, &out_dir, &sk).unwrap();
    assert_eq!(
        restored.file_name().unwrap().to_str().unwrap(),
        "legacy_wallet_backup.txt"
    );
    assert_eq!(fs::read(&restored).unwrap(), b"2018-backup-seed-words");

    // 4. Also test migrating Hybrid PQC -> new Password suite in RAM
    let v2_bytes = fs::read(&v2_path).unwrap();
    let (v3_bytes, rep2) = migrate_bytes(
        &v2_bytes,
        UnlockCredential::HybridSecretKey(&sk),
        TargetCredential::Password {
            password: b"brand-new-passphrase",
            profile: TEST_FAST,
        },
        false,
    )
    .unwrap();
    assert_eq!(rep2.from_suite, SuiteId::X25519MlKem768Aes256Gcm);
    assert_eq!(rep2.to_suite, SuiteId::Argon2idAes256Gcm);

    let dec = decrypt_with_password(&v3_bytes, b"brand-new-passphrase").unwrap();
    assert_eq!(dec.metadata.name, "legacy_wallet_backup.txt");
    assert_eq!(&*dec.data, b"2018-backup-seed-words");
}
