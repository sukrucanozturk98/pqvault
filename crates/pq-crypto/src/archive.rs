use std::fs;
use std::io::Cursor;
use std::path::{Component, Path};

use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use tar::{Archive, Builder, EntryType};

use crate::error::{Result, VaultError};

/// Packs a directory recursively into a compressed `.tar.gz` byte buffer.
pub fn pack_directory(dir_path: &Path) -> Result<Vec<u8>> {
    let encoder = GzEncoder::new(Vec::new(), Compression::default());
    let mut tar_builder = Builder::new(encoder);
    tar_builder.append_dir_all(".", dir_path)?;
    let encoder = tar_builder.into_inner()?;
    let compressed = encoder.finish()?;
    Ok(compressed)
}

/// Safely unpacks a compressed `.tar.gz` byte buffer into `dest_dir`.
///
/// Rejects path traversal (`..`, absolute paths, Windows prefixes) and symlinks/hardlinks
/// so maliciously modified archives can never write outside `dest_dir`.
pub fn unpack_directory(tar_gz_bytes: &[u8], dest_dir: &Path) -> Result<()> {
    fs::create_dir_all(dest_dir)?;

    let decoder = GzDecoder::new(Cursor::new(tar_gz_bytes));
    let mut archive = Archive::new(decoder);

    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let entry_type = entry.header().entry_type();

        // Disallow symlinks and hardlinks to prevent symlink-escape attacks.
        if entry_type == EntryType::Symlink || entry_type == EntryType::Link {
            let path_display = entry
                .path()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| "<unknown>".into());
            return Err(VaultError::UnsafeArchivePath(format!(
                "link entries are not allowed: {path_display}"
            )));
        }

        let rel_path = entry.path()?.into_owned();
        for comp in rel_path.components() {
            match comp {
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(VaultError::UnsafeArchivePath(
                        rel_path.display().to_string(),
                    ));
                }
                Component::CurDir | Component::Normal(_) => {}
            }
        }

        let target_path = dest_dir.join(&rel_path);
        if entry_type.is_dir() {
            fs::create_dir_all(&target_path)?;
        } else if entry_type.is_file() {
            if let Some(parent) = target_path.parent() {
                fs::create_dir_all(parent)?;
            }
            entry.unpack(&target_path)?;
        }
    }

    Ok(())
}
