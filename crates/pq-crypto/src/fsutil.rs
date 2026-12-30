use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::Path;

use crate::error::{Result, VaultError};

/// Creates `path`, failing if anything (including a symlink) is already there.
/// On Unix the file is born with `mode`, so there is no window with wider permissions.
fn create_new(path: &Path, mode: u32) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;

    opts.open(path).map_err(|e| match e.kind() {
        ErrorKind::AlreadyExists => VaultError::AlreadyExists(path.display().to_string()),
        _ => e.into(),
    })
}

/// Writes a brand-new file and never touches an existing one.
pub(crate) fn write_new_file(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let mut file = create_new(path, mode)?;
    let written = file.write_all(data).and_then(|()| file.sync_all());
    drop(file);
    if let Err(e) = written {
        // Only reached for a file this call created.
        let _ = fs::remove_file(path);
        return Err(e.into());
    }
    Ok(())
}

/// Replaces `path` atomically. A symlink at `path` is replaced, not followed.
pub(crate) fn replace_file(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    use rand::RngCore;

    let mut suffix = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut suffix);
    let tmp = path.with_file_name(format!(".pqvault-{}.tmp", hex::encode(suffix)));

    write_new_file(&tmp, data, mode)?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}
