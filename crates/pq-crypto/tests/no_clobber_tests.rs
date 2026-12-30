//! Restoring a vault or saving a key must never destroy or hijack existing files.
//! Anyone with a public key can craft these vaults.

use std::fs;
use std::path::Path;

use pq_crypto::{
    EncryptOptions, HybridSecretKey, KdfProfile, PayloadKind, RestoreOptions, Result,
    TargetCredential, UnlockCredential, VaultError, archive, decrypt_file_hybrid_to_dir,
    decrypt_file_hybrid_to_dir_with, encrypt_path_hybrid_to_file, encrypt_path_hybrid_to_file_with,
    encrypt_path_to_file, encrypt_path_to_file_with, encrypt_with_public_key,
    generate_hybrid_keypair, migrate_file, migrate_file_with, save_keypair, write_output_file,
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
    allow_large: false,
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
        allow_large: false,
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

#[test]
fn test_encrypt_and_migrate_keep_existing_output_unless_forced() {
    const FAST: KdfProfile = KdfProfile::Custom {
        m_cost_kib: 64,
        t_cost: 1,
        p_cost: 1,
    };
    let dir = tempdir().unwrap();
    let (sk, pk) = generate_hybrid_keypair();
    let src = dir.path().join("a.txt");
    let vault = dir.path().join("a.pqv");
    let out = dir.path().join("precious");
    fs::write(&src, "data").unwrap();
    encrypt_path_hybrid_to_file(&src, &vault, &pk).unwrap();
    fs::write(&out, "mine").unwrap();

    let force = EncryptOptions {
        overwrite: true,
        ..Default::default()
    };
    let unlock = || UnlockCredential::HybridSecretKey(&sk);
    let target = || TargetCredential::HybridPublicKey(&pk);

    let refused = [
        encrypt_path_hybrid_to_file(&src, &out, &pk).map(|_| ()),
        encrypt_path_to_file(&src, &out, b"password", FAST).map(|_| ()),
        migrate_file(&vault, &out, unlock(), target(), false).map(|_| ()),
        write_output_file(&out, b"new", false),
    ];
    for result in refused {
        assert!(matches!(result, Err(VaultError::AlreadyExists(_))));
    }
    assert_eq!(fs::read_to_string(&out).unwrap(), "mine");

    let magic = |p: &Path| fs::read(p).unwrap().starts_with(b"PQV1");
    encrypt_path_hybrid_to_file_with(&src, &out, &pk, force).unwrap();
    assert!(magic(&out));
    encrypt_path_to_file_with(&src, &out, b"password", FAST, force).unwrap();
    assert!(magic(&out));
    // Migrating a vault onto itself is safe because the replacement is atomic.
    migrate_file_with(&vault, &vault, unlock(), target(), false, true).unwrap();
    decrypt_file_hybrid_to_dir(&vault, &dir.path().join("out"), &sk).unwrap();
}

#[cfg(windows)]
#[test]
fn test_windows_secret_key_is_private_and_special_names_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (sk, pk) = pq_crypto::generate_hybrid_keypair();
    let key = dir.path().join("k.pqkey");
    pq_crypto::save_keypair(&sk, &pk, &key, &dir.path().join("k.pqpub")).unwrap();
    pq_crypto::HybridSecretKey::load_from_file(&key).unwrap();

    let output = std::process::Command::new("icacls")
        .arg(&key)
        .output()
        .unwrap();
    let access = String::from_utf8_lossy(&output.stdout).into_owned();
    assert_eq!(access.matches(":(").count(), 1, "{access}");
    assert!(access.contains(":(F)"), "{access}");

    for name in ["NUL", "note.txt:hidden", "CON.txt"] {
        let vault =
            pq_crypto::encrypt_with_public_key(b"x", name, pq_crypto::PayloadKind::File, &pk);
        let path = dir.path().join("in.pqv");
        fs::write(&path, vault.unwrap()).unwrap();
        let out = dir.path().join("out");
        assert!(
            pq_crypto::decrypt_file_hybrid_to_dir(&path, &out, &sk).is_err(),
            "{name}"
        );
        assert!(!out.exists(), "{name}");
    }
}
