use std::fs;
use std::io::Cursor;
use std::path::{Component, Path};

use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use tar::{Archive, Builder, EntryType};
use zeroize::Zeroizing;

use crate::error::{Result, VaultError};
use crate::wipe::WipingBuffer;

/// Packs a directory recursively into a compressed `.tar.gz` byte buffer.
///
/// Fails if the folder contains a symbolic link: following it would silently pull in data
/// from outside the folder, and links are rejected when unpacking.
pub fn pack_directory(dir_path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    pack_directory_with(dir_path, false)
}

/// Like [`pack_directory`]. With `follow_symlinks`, links are replaced by what they point to.
pub fn pack_directory_with(dir_path: &Path, follow_symlinks: bool) -> Result<Zeroizing<Vec<u8>>> {
    if !follow_symlinks {
        reject_symlinks(dir_path)?;
    }

    let encoder = GzEncoder::new(WipingBuffer::new(), Compression::default());
    let mut tar_builder = Builder::new(encoder);
    tar_builder.follow_symlinks(follow_symlinks);
    // Store sparse files (common for VM disks) as ordinary files any tar reader restores.
    tar_builder.sparse(false);
    tar_builder.append_dir_all(".", dir_path)?;
    let encoder = tar_builder.into_inner()?;
    let compressed = encoder.finish()?;
    Ok(compressed.into_inner())
}

fn reject_symlinks(dir: &Path) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let file_type = entry.file_type()?; // does not follow links
        if file_type.is_symlink() {
            return Err(VaultError::SymlinkInSource(
                entry.path().display().to_string(),
            ));
        }
        if file_type.is_dir() {
            reject_symlinks(&entry.path())?;
        }
    }
    Ok(())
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
        } else if entry_type.is_file() || entry_type.is_gnu_sparse() || entry_type.is_contiguous() {
            if let Some(parent) = target_path.parent() {
                fs::create_dir_all(parent)?;
            }
            entry.unpack(&target_path)?;
        } else if !(entry_type.is_pax_global_extensions()
            || entry_type.is_fifo()
            || entry_type.is_character_special()
            || entry_type.is_block_special())
        {
            // The types above hold no file data. Anything else might, so do not drop it
            // silently.
            return Err(VaultError::InvalidFormat(format!(
                "unsupported archive entry type {entry_type:?}: {}",
                rel_path.display()
            )));
        }
    }

    Ok(())
}
