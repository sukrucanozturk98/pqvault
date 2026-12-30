use std::cell::Cell;
use std::fs;
use std::io::{self, Cursor, Read};
use std::path::{Component, Path};

use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use tar::{Archive, Builder, EntryType};
use zeroize::Zeroizing;

use crate::error::{Result, VaultError};
use crate::fsutil::is_unsafe_windows_name;
use crate::wipe::WipingBuffer;

/// Caps on what unpacking may produce, so a small vault cannot fill the disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnpackLimits {
    /// Total size of all files, and of the decompressed archive stream.
    pub max_bytes: u64,
    /// Number of files and folders.
    pub max_entries: u64,
}

impl UnpackLimits {
    pub const UNLIMITED: Self = Self {
        max_bytes: u64::MAX,
        max_entries: u64::MAX,
    };
}

impl Default for UnpackLimits {
    /// 4 GiB and 500,000 entries.
    fn default() -> Self {
        Self {
            max_bytes: 4 << 30,
            max_entries: 500_000,
        }
    }
}

/// Fails once more than `remaining` bytes have been produced, and records that it did.
struct LimitedReader<'a, R> {
    inner: R,
    remaining: u64,
    exceeded: &'a Cell<bool>,
}

impl<R: Read> Read for LimitedReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        match self.remaining.checked_sub(n as u64) {
            Some(rest) => {
                self.remaining = rest;
                Ok(n)
            }
            None => {
                self.exceeded.set(true);
                Err(io::Error::other("archive size limit exceeded"))
            }
        }
    }
}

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
/// so maliciously modified archives can never write outside `dest_dir`. On Windows, also
/// rejects names with a special meaning there, such as `CON` or `a.txt:stream`.
/// Applies the default [`UnpackLimits`].
pub fn unpack_directory(tar_gz_bytes: &[u8], dest_dir: &Path) -> Result<()> {
    unpack_directory_with(tar_gz_bytes, dest_dir, UnpackLimits::default())
}

/// Like [`unpack_directory`], with explicit limits.
pub fn unpack_directory_with(
    tar_gz_bytes: &[u8],
    dest_dir: &Path,
    limits: UnpackLimits,
) -> Result<()> {
    let exceeded = Cell::new(false);
    let result = unpack_entries(tar_gz_bytes, dest_dir, limits, &exceeded);
    if exceeded.get() {
        return Err(too_many_bytes(limits));
    }
    result
}

fn too_many_bytes(limits: UnpackLimits) -> VaultError {
    VaultError::ArchiveTooLarge(format!("{} MiB", limits.max_bytes >> 20))
}

fn unpack_entries(
    tar_gz_bytes: &[u8],
    dest_dir: &Path,
    limits: UnpackLimits,
    exceeded: &Cell<bool>,
) -> Result<()> {
    fs::create_dir_all(dest_dir)?;

    let decoder = LimitedReader {
        inner: GzDecoder::new(Cursor::new(tar_gz_bytes)),
        remaining: limits.max_bytes,
        exceeded,
    };
    // Counted separately from the stream: a sparse entry can claim a huge size while
    // carrying almost no data.
    let mut file_bytes = 0u64;
    let mut entries = 0u64;
    let mut archive = Archive::new(decoder);

    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let entry_type = entry.header().entry_type();

        entries += 1;
        if entries > limits.max_entries {
            return Err(VaultError::ArchiveTooLarge(format!(
                "{} entries",
                limits.max_entries
            )));
        }
        file_bytes = file_bytes.saturating_add(entry.size());
        if file_bytes > limits.max_bytes {
            return Err(too_many_bytes(limits));
        }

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
                Component::Normal(name)
                    if cfg!(windows) && is_unsafe_windows_name(&name.to_string_lossy()) =>
                {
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
