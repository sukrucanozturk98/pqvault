//! Malformed, weak, or mismatched keys, and compatibility with v0.4 files.

use std::fs;
use std::path::{Path, PathBuf};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use pq_crypto::format::{encode_header_aad, parse_envelope};
use pq_crypto::{
    HybridPublicKey, HybridSecretKey, PayloadKind, VaultError, decrypt_file_hybrid_to_dir,
    decrypt_file_to_dir, decrypt_with_secret_key, encrypt_with_public_key, generate_hybrid_keypair,
    inspect_bytes, inspect_file,
};
use tempfile::tempdir;

fn assert_rejected(pk: &HybridPublicKey, what: &str) {
    assert!(pk.validate().is_err(), "{what}: validate");
    let encrypted = encrypt_with_public_key(b"x", "", PayloadKind::File, pk);
    assert!(encrypted.is_err(), "{what}: encrypt");

    let dir = tempdir().unwrap();
    let path = dir.path().join("k.pqpub");
    pk.save_to_file(&path).unwrap();
    assert!(
        HybridPublicKey::load_from_file(&path).is_err(),
        "{what}: load"
    );
}

#[test]
fn test_weak_x25519_public_keys_are_rejected() {
    let (_, good) = generate_hybrid_keypair();
    let mut one = [0u8; 32];
    one[0] = 1;
    // An order-8 point, from the curve25519 list of low-order points.
    let order_8 =
        hex::decode("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800").unwrap();
    for bytes in [vec![0u8; 32], one.to_vec(), order_8, vec![9u8; 31]] {
        let mut pk = good.clone();
        pk.x25519_pk_b64 = BASE64.encode(&bytes);
        assert_rejected(&pk, &format!("x25519 {bytes:02x?}"));
    }
}

#[test]
fn test_malformed_mlkem_public_keys_are_rejected() {
    let (_, good) = generate_hybrid_keypair();
    let ek = BASE64.decode(&good.mlkem768_ek_b64).unwrap();
    let with_ek = |ek: &[u8]| HybridPublicKey {
        mlkem768_ek_b64: BASE64.encode(ek),
        ..good.clone()
    };

    // 3329 = 0xD01 is the first invalid coefficient, 3328 = 0xD00 the last valid one.
    // Low coefficient of a pair, then high coefficient, at both ends of the key.
    for at in [0, 1149] {
        for (bytes, valid) in [
            ([0x00, 0x0D, 0x00], true),
            ([0x01, 0x0D, 0x00], false),
            ([0x00, 0x00, 0xD0], true),
            ([0x00, 0x10, 0xD0], false),
        ] {
            let mut changed = ek.clone();
            changed[at..at + 3].copy_from_slice(&bytes);
            if valid {
                with_ek(&changed).validate().unwrap();
            } else {
                assert_rejected(
                    &with_ek(&changed),
                    &format!("coefficient {bytes:02x?} at {at}"),
                );
            }
        }
    }
    assert_rejected(&with_ek(&ek[..1183]), "short ek");
    assert_rejected(&with_ek(&[&ek[..], &[0]].concat()), "long ek");
}

#[test]
fn test_wrong_key_version_is_rejected() {
    let (mut sk, mut pk) = generate_hybrid_keypair();
    pk.version = 2;
    assert_rejected(&pk, "version");
    sk.version = 2;
    assert!(matches!(
        sk.validate(),
        Err(VaultError::UnsupportedVersion(2))
    ));
}

#[test]
fn test_secret_key_must_match_its_public_key() {
    let (sk, pk) = generate_hybrid_keypair();
    let (_, other) = generate_hybrid_keypair();
    let vault = encrypt_with_public_key(b"x", "", PayloadKind::File, &pk).unwrap();
    sk.validate().unwrap();

    let mut swapped_x = sk.clone();
    swapped_x.public_key.x25519_pk_b64 = other.x25519_pk_b64.clone();
    let mut swapped_ml = sk.clone();
    swapped_ml.public_key.mlkem768_ek_b64 = other.mlkem768_ek_b64.clone();
    for bad in [swapped_x, swapped_ml] {
        assert!(matches!(bad.validate(), Err(VaultError::InvalidKey(_))));
        assert!(matches!(
            decrypt_with_secret_key(&vault, &bad),
            Err(VaultError::InvalidKey(_))
        ));
    }
}

/// Rebuilds a vault with an edited header, as an attacker without the key could.
fn with_header(vault: &[u8], edit: impl FnOnce(&mut pq_crypto::HybridHeaderParams)) -> Vec<u8> {
    let (mut header, _, ciphertext) = parse_envelope(vault).unwrap();
    edit(header.hybrid.as_mut().unwrap());
    let mut out = encode_header_aad(&header).unwrap();
    out.extend_from_slice(ciphertext);
    out
}

#[test]
fn test_hostile_vault_headers_are_rejected() {
    let (sk, pk) = generate_hybrid_keypair();
    let vault = encrypt_with_public_key(b"x", "", PayloadKind::File, &pk).unwrap();

    let escapes = with_header(&vault, |h| {
        h.recipient_fingerprint = "\u{1b}[2J\u{1b}[31mFAKE".into();
    });
    assert!(inspect_bytes(&escapes).is_err());

    let weak = with_header(&vault, |h| h.eph_x25519_pk_b64 = BASE64.encode([0u8; 32]));
    assert!(matches!(
        decrypt_with_secret_key(&weak, &sk),
        Err(VaultError::InvalidFormat(_))
    ));
}

/// Files written by the v0.4 code. The key is a throwaway made for this test.
#[test]
fn test_v0_4_keys_and_vaults_still_open() {
    let fixtures: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v0.4");
    let old_fingerprint = fs::read_to_string(fixtures.join("fingerprint.txt")).unwrap();
    let sk = HybridSecretKey::load_from_file(&fixtures.join("test_only.pqkey")).unwrap();
    let pk = HybridPublicKey::load_from_file(&fixtures.join("test_only.pqpub")).unwrap();

    let fingerprint = pk.fingerprint().unwrap();
    assert_eq!(fingerprint, sk.fingerprint().unwrap());
    assert_eq!(old_fingerprint.len(), 14);
    assert!(fingerprint.starts_with(&old_fingerprint));

    let vault = fixtures.join("file_hybrid.pqv");
    let shown = inspect_file(&vault).unwrap().header.hybrid.unwrap();
    assert_eq!(shown.recipient_fingerprint, old_fingerprint);

    let out = tempdir().unwrap();
    let (_, file) = decrypt_file_hybrid_to_dir(&vault, out.path(), &sk).unwrap();
    assert_eq!(fs::read_to_string(file).unwrap(), "v0.4 file\n");
    let folder = fixtures.join("folder_hybrid.pqv");
    let (_, dir) = decrypt_file_hybrid_to_dir(&folder, out.path(), &sk).unwrap();
    assert_eq!(
        fs::read_to_string(dir.join("sub/a.txt")).unwrap(),
        "v0.4 folder\n"
    );
    let out = tempdir().unwrap();
    let vault = fixtures.join("file_password.pqv");
    let (_, file) = decrypt_file_to_dir(&vault, out.path(), b"test-only-password").unwrap();
    assert_eq!(fs::read_to_string(file).unwrap(), "v0.4 file\n");
}
