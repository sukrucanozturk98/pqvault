//! Hostile vault headers and folder contents.

use std::fs;

use pq_crypto::archive::UnpackLimits;
use pq_crypto::format::parse_envelope;
#[cfg(unix)]
use pq_crypto::{
    EncryptOptions, encrypt_path_hybrid_to_file, encrypt_path_hybrid_to_file_with,
    generate_hybrid_keypair,
};
use pq_crypto::{
    KdfProfile, PayloadKind, VaultError, archive, decrypt_with_password, encrypt_with_password,
    format::encode_header_aad,
};
use tempfile::tempdir;

const FAST: KdfProfile = KdfProfile::Custom {
    m_cost_kib: 64,
    t_cost: 1,
    p_cost: 1,
};

#[test]
fn test_forged_argon2_cost_is_rejected_before_any_work() {
    let vault = encrypt_with_password(b"x", "", PayloadKind::File, b"password", FAST).unwrap();
    // (memory KiB, iterations, lanes): just above each limit, then the extremes.
    for (m, t, p) in [
        (1024 * 1024 + 1, 1, 1),
        (64, 11, 1),
        (64, 1, 5),
        (u32::MAX, 1, 1),
        (64, u32::MAX, 1),
    ] {
        let (mut header, _, ciphertext) = parse_envelope(&vault).unwrap();
        let kdf = header.kdf.as_mut().unwrap();
        (kdf.m_cost_kib, kdf.t_cost, kdf.p_cost) = (m, t, p);
        let mut forged = encode_header_aad(&header).unwrap();
        forged.extend_from_slice(ciphertext);

        let result = decrypt_with_password(&forged, b"password");
        assert!(matches!(result, Err(VaultError::KeyDerivation(_))));

        // Never create a vault that could not be opened again.
        let profile = KdfProfile::Custom {
            m_cost_kib: m,
            t_cost: t,
            p_cost: p,
        };
        assert!(encrypt_with_password(b"x", "", PayloadKind::File, b"password", profile).is_err());
    }
}

#[test]
fn test_paranoid_profile_is_within_limits() {
    let vault = encrypt_with_password(
        b"x",
        "",
        PayloadKind::File,
        b"password",
        KdfProfile::Paranoid,
    )
    .unwrap();
    assert_eq!(
        *decrypt_with_password(&vault, b"password").unwrap().data,
        b"x"
    );
}

#[cfg(unix)]
#[test]
fn test_symlinks_in_folder_need_opt_in() {
    let dir = tempdir().unwrap();
    let (_, pk) = generate_hybrid_keypair();
    let project = dir.path().join("project");
    fs::create_dir_all(project.join("sub")).unwrap();
    fs::write(dir.path().join("outside"), "outside").unwrap();
    std::os::unix::fs::symlink(dir.path().join("outside"), project.join("sub/link")).unwrap();
    let out = dir.path().join("p.pqv");

    let err = encrypt_path_hybrid_to_file(&project, &out, &pk).unwrap_err();
    assert!(matches!(err, VaultError::SymlinkInSource(p) if p.ends_with("sub/link")));
    assert!(!out.exists());

    let follow = EncryptOptions {
        follow_symlinks: true,
        ..Default::default()
    };
    encrypt_path_hybrid_to_file_with(&project, &out, &pk, follow).unwrap();

    let restored = dir.path().join("restored");
    archive::unpack_directory(
        &archive::pack_directory_with(&project, true).unwrap(),
        &restored,
    )
    .unwrap();
    assert_eq!(
        fs::read_to_string(restored.join("sub/link")).unwrap(),
        "outside"
    );

    // A folder that is itself reached through a link was named on purpose.
    let alias = dir.path().join("alias");
    fs::remove_file(project.join("sub/link")).unwrap();
    fs::write(project.join("file"), "x").unwrap();
    std::os::unix::fs::symlink(&project, &alias).unwrap();
    let restored = dir.path().join("restored2");
    archive::unpack_directory(&archive::pack_directory(&alias).unwrap(), &restored).unwrap();
    assert!(restored.join("file").exists());
}

/// Builds a one-entry archive. Sparse maps are only written by `tar` itself on Linux.
fn archive_with(entry_type: tar::EntryType) -> Vec<u8> {
    archive_with_hole(entry_type, 4)
}

fn archive_with_hole(entry_type: tar::EntryType, hole: u64) -> Vec<u8> {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(entry_type);
    header.set_path("disk.img").unwrap();
    header.set_mode(0o644);
    header.set_size(4);
    if entry_type.is_gnu_sparse() {
        // A hole, then "DATA".
        let gnu = header.as_gnu_mut().unwrap();
        gnu.set_real_size(hole + 4);
        gnu.sparse[0].set_offset(hole);
        gnu.sparse[0].set_length(4);
    }
    header.set_cksum();
    let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let mut builder = tar::Builder::new(gz);
    builder.append(&header, &b"DATA"[..]).unwrap();
    builder.into_inner().unwrap().finish().unwrap()
}

#[test]
fn test_sparse_entries_are_restored() {
    let dir = tempdir().unwrap();
    archive::unpack_directory(&archive_with(tar::EntryType::GNUSparse), dir.path()).unwrap();
    assert_eq!(
        fs::read(dir.path().join("disk.img")).unwrap(),
        b"\0\0\0\0DATA"
    );
}

#[test]
fn test_unknown_entries_are_an_error_not_silent_loss() {
    let dir = tempdir().unwrap();
    let unknown = archive_with(tar::EntryType::new(b'Z'));
    assert!(archive::unpack_directory(&unknown, dir.path()).is_err());
}

#[test]
fn test_file_with_holes_round_trips_as_regular_entry() {
    let dir = tempdir().unwrap();
    let src = dir.path().join("src");
    fs::create_dir(&src).unwrap();
    let file = fs::File::create(src.join("disk.img")).unwrap();
    file.set_len(1 << 20).unwrap();
    drop(file);

    let packed = archive::pack_directory(&src).unwrap();
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(&packed[..]));
    assert!(tar.entries().unwrap().all(|e| {
        let kind = e.unwrap().header().entry_type();
        kind.is_file() || kind.is_dir()
    }));

    let out = dir.path().join("out");
    archive::unpack_directory(&packed, &out).unwrap();
    assert_eq!(fs::metadata(out.join("disk.img")).unwrap().len(), 1 << 20);
}

#[test]
fn test_decompression_bomb_is_stopped() {
    let dir = tempdir().unwrap();
    let src = dir.path().join("src");
    fs::create_dir(&src).unwrap();
    fs::write(src.join("zeros"), vec![0u8; 4 << 20]).unwrap();
    let packed = archive::pack_directory(&src).unwrap();
    assert!(packed.len() < 64 * 1024);

    let limit = |max_bytes, max_entries| UnpackLimits {
        max_bytes,
        max_entries,
    };
    let unpack = |name: &str, limits| {
        archive::unpack_directory_with(&packed, &dir.path().join(name), limits)
    };
    for limits in [limit(1 << 20, 100), limit(1 << 30, 1)] {
        let result = unpack("bomb", limits);
        assert!(matches!(result, Err(VaultError::ArchiveTooLarge(_))));
    }
    unpack("ok", limit(5 << 20, 2)).unwrap();
}

#[test]
fn test_many_small_headers_count_towards_the_size_limit() {
    // Skipped entry types write nothing, but still cost decompression work.
    let dir = tempdir().unwrap();
    let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
        Vec::new(),
        flate2::Compression::default(),
    ));
    for _ in 0..1000 {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Fifo);
        header.set_path("f").unwrap();
        header.set_size(0);
        header.set_cksum();
        builder.append(&header, &b""[..]).unwrap();
    }
    let packed = builder.into_inner().unwrap().finish().unwrap();
    let limits = UnpackLimits {
        max_bytes: 100 * 512,
        max_entries: u64::MAX,
    };
    let result = archive::unpack_directory_with(&packed, dir.path(), limits);
    assert!(matches!(result, Err(VaultError::ArchiveTooLarge(_))));
}

#[test]
fn test_sparse_entry_cannot_claim_huge_size() {
    let dir = tempdir().unwrap();
    let huge = archive_with_hole(tar::EntryType::GNUSparse, 1 << 40);
    let result = archive::unpack_directory(&huge, dir.path());
    assert!(matches!(result, Err(VaultError::ArchiveTooLarge(_))));
    assert!(!dir.path().join("disk.img").exists());
}

/// Junctions are links to folders that any Windows user can create.
#[cfg(windows)]
#[test]
fn test_junctions_in_folder_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (outside, project) = (dir.path().join("outside"), dir.path().join("project"));
    std::fs::create_dir(&outside).unwrap();
    std::fs::write(outside.join("secret.txt"), b"secret").unwrap();
    std::fs::create_dir(&project).unwrap();
    let made = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .args([project.join("link"), outside])
        .output()
        .unwrap();
    assert!(made.status.success());

    let result = archive::pack_directory(&project);
    assert!(matches!(result, Err(VaultError::SymlinkInSource(_))));
}
