//! Restoring a vault or saving a key must never destroy or hijack existing files.
//! Anyone with a public key can craft these vaults.

use std::fs;
use std::path::Path;

use pq_crypto::{
    HybridSecretKey, PayloadKind, RestoreOptions, Result, VaultError, archive,
    decrypt_file_hybrid_to_dir, decrypt_file_hybrid_to_dir_with, encrypt_with_public_key,
    generate_hybrid_keypair, save_keypair,
};
use tempfile::tempdir;

fn restore(
    dir: &Path,
    name: &str,
    kind: PayloadKind,
    data: &[u8],
    options: Option<RestoreOptions>,
) -> Result<()> {
    let (sk, pk) = generate_hybrid_keypair();
    let vault = dir.join("in.pqv");
    fs::write(&vault, encrypt_with_public_key(data, name, kind, &pk)?).unwrap();
    let out = dir.join("out");
    match options {
        None => decrypt_file_hybrid_to_dir(&vault, &out, &sk),
        Some(o) => decrypt_file_hybrid_to_dir_with(&vault, &out, &sk, o),
    }
    .map(|_| ())
}

const FORCE: Option<RestoreOptions> = Some(RestoreOptions {
    overwrite: true,
    allow_hidden: false,
});

#[test]
fn test_existing_file_is_kept_unless_forced() {
    let dir = tempdir().unwrap();
    let target = dir.path().join("out/report.pdf");
    fs::create_dir(dir.path().join("out")).unwrap();
    fs::write(&target, "mine").unwrap();

    let err = restore(dir.path(), "report.pdf", PayloadKind::File, b"new", None).unwrap_err();
    assert!(matches!(err, VaultError::AlreadyExists(_)));
    assert_eq!(fs::read_to_string(&target).unwrap(), "mine");

    restore(dir.path(), "report.pdf", PayloadKind::File, b"new", FORCE).unwrap();
    assert_eq!(fs::read_to_string(&target).unwrap(), "new");
    assert_eq!(fs::read_dir(dir.path().join("out")).unwrap().count(), 1);
}

#[test]
fn test_hidden_names_need_opt_in() {
    let dir = tempdir().unwrap();
    for name in [".zshrc", "../../.ssh"] {
        let err = restore(dir.path(), name, PayloadKind::File, b"x", FORCE).unwrap_err();
        assert!(matches!(err, VaultError::HiddenName(_)));
    }
    let allow = Some(RestoreOptions {
        overwrite: false,
        allow_hidden: true,
    });
    restore(dir.path(), ".env", PayloadKind::File, b"x", allow).unwrap();
    assert!(dir.path().join("out/.env").exists());
}

#[test]
fn test_existing_directory_is_never_merged_even_when_forced() {
    let dir = tempdir().unwrap();
    let src = dir.path().join("src");
    fs::create_dir(&src).unwrap();
    fs::write(src.join("planted"), "x").unwrap();
    let tar = archive::pack_directory(&src).unwrap();
    let target = dir.path().join("out/project");
    fs::create_dir_all(&target).unwrap();
    fs::write(target.join("mine"), "mine").unwrap();

    for options in [None, FORCE] {
        let err =
            restore(dir.path(), "project", PayloadKind::Directory, &tar, options).unwrap_err();
        assert!(matches!(err, VaultError::AlreadyExists(_)));
    }
    assert!(target.join("mine").exists());
    assert!(!target.join("planted").exists());
}

#[test]
fn test_failed_directory_restore_leaves_nothing_behind() {
    let dir = tempdir().unwrap();
    assert!(restore(dir.path(), "project", PayloadKind::Directory, b"junk", None).is_err());
    assert!(!dir.path().join("out/project").exists());
}

#[cfg(unix)]
#[test]
fn test_symlink_target_is_never_written() {
    let dir = tempdir().unwrap();
    let victim = dir.path().join("victim");
    let link = dir.path().join("out/report.pdf");
    fs::create_dir(dir.path().join("out")).unwrap();
    fs::write(&victim, "mine").unwrap();
    std::os::unix::fs::symlink(&victim, &link).unwrap();

    assert!(restore(dir.path(), "report.pdf", PayloadKind::File, b"new", None).is_err());
    restore(dir.path(), "report.pdf", PayloadKind::File, b"new", FORCE).unwrap();
    assert_eq!(fs::read_to_string(&victim).unwrap(), "mine");
    assert_eq!(fs::read_to_string(&link).unwrap(), "new");
}

#[cfg(unix)]
#[test]
fn test_restored_file_and_secret_key_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    let dir = tempdir().unwrap();
    restore(dir.path(), "a.txt", PayloadKind::File, b"x", None).unwrap();
    assert_eq!(mode(&dir.path().join("out/a.txt")), 0o600);

    let (sk, _) = generate_hybrid_keypair();
    let path = dir.path().join("k.pqkey");
    sk.save_to_file(&path).unwrap();
    assert_eq!(mode(&path), 0o600);
}

#[test]
fn test_keygen_never_replaces_or_orphans_keys() {
    let dir = tempdir().unwrap();
    let (sk_path, pk_path) = (dir.path().join("a.pqkey"), dir.path().join("a.pqpub"));
    let (sk1, pk1) = generate_hybrid_keypair();
    save_keypair(&sk1, &pk1, &sk_path, &pk_path).unwrap();

    let (sk2, pk2) = generate_hybrid_keypair();
    let err = save_keypair(&sk2, &pk2, &sk_path, &pk_path).unwrap_err();
    assert!(matches!(err, VaultError::AlreadyExists(_)));
    let kept = HybridSecretKey::load_from_file(&sk_path).unwrap();
    assert_eq!(kept.fingerprint().unwrap(), sk1.fingerprint().unwrap());

    // Only the public half exists: no stray secret key may be left behind.
    let other = dir.path().join("b.pqkey");
    assert!(save_keypair(&sk2, &pk2, &other, &pk_path).is_err());
    assert!(!other.exists());
}
