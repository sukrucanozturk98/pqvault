use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::Path;

use crate::error::{Result, VaultError};

/// Creates `path`, failing if anything (including a symlink) is already there.
/// On Unix the file is born with `mode`, so there is no window with wider permissions.
/// On Windows a private file is restricted while it is still empty.
fn create_new(path: &Path, mode: u32) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }

    let file = opts.open(path).map_err(|e| match e.kind() {
        ErrorKind::AlreadyExists => VaultError::AlreadyExists(path.display().to_string()),
        _ => VaultError::from(e),
    })?;
    #[cfg(windows)]
    if mode & 0o077 == 0 {
        restrict_to_current_user(path);
    }
    #[cfg(not(any(unix, windows)))]
    let _ = mode;
    Ok(file)
}

/// Removes inherited access and leaves the current user as the only one listed.
///
/// Best effort: drives formatted as FAT or exFAT have no permissions, as on Unix.
#[cfg(windows)]
fn restrict_to_current_user(path: &Path) {
    use std::process::{Command, Stdio};
    use std::sync::OnceLock;

    // Full paths, so a program of the same name in the current folder is never run.
    let Some(root) = std::env::var_os("SystemRoot") else {
        return;
    };
    let system32 = Path::new(&root).join("System32");

    static USER_SID: OnceLock<Option<String>> = OnceLock::new();
    let sid = USER_SID.get_or_init(|| {
        let output = Command::new(system32.join("whoami.exe"))
            .args(["/user", "/fo", "csv", "/nh"])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&output.stdout);
        let sid = text.trim().rsplit('"').nth(1)?;
        sid.starts_with("S-1-").then(|| sid.to_owned())
    });
    if let Some(sid) = sid {
        let icacls = |args: &[&str]| {
            let _ = Command::new(system32.join("icacls.exe"))
                .arg(path)
                .args(args)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        };
        // The file can start with entries of its own, which `/inheritance:r` would keep.
        icacls(&["/reset"]);
        icacls(&["/inheritance:r", "/grant:r", &format!("*{sid}:F")]);
    }
}

/// Whether Windows would treat `name` as something other than an ordinary file name:
/// a device (`CON`), a hidden stream (`a.txt:b`), or a different name (`a.` means `a`).
pub(crate) fn is_unsafe_windows_name(name: &str) -> bool {
    if name.ends_with(['.', ' '])
        || name.contains(['<', '>', ':', '"', '/', '\\', '|', '?', '*'])
        || name.chars().any(|c| c < ' ')
    {
        return true;
    }
    let stem = name.split('.').next().unwrap_or("").trim_end();
    let stem = stem.to_ascii_uppercase();
    let numbered = |prefix: &str| {
        stem.strip_prefix(prefix)
            .is_some_and(|n| n.chars().count() == 1 && n.contains(|c| "0123456789¹²³".contains(c)))
    };
    ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"].contains(&stem.as_str())
        || numbered("COM")
        || numbered("LPT")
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

/// Fails with `AlreadyExists` if anything (including a dangling symlink) is at `path`.
///
/// Lets callers stop before asking for a password. The write itself checks again.
pub fn ensure_path_is_free(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(VaultError::AlreadyExists(path.display().to_string())),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Writes an encrypted output file, replacing an existing one only if `overwrite` is set.
pub fn write_output_file(path: &Path, data: &[u8], overwrite: bool) -> Result<()> {
    if overwrite {
        replace_file(path, data, 0o644)
    } else {
        write_new_file(path, data, 0o644)
    }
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

#[cfg(test)]
mod tests {
    use super::is_unsafe_windows_name;

    #[test]
    fn test_names_windows_treats_specially() {
        for name in [
            "CON",
            "nul.txt",
            "aux .txt",
            "Com1",
            "LPT9.log",
            "COM¹",
            "a.txt:hidden",
            "C:",
            "a.",
            "a ",
            "...",
            "what?.txt",
            "a\\b",
            "tab\t",
        ] {
            assert!(is_unsafe_windows_name(name), "{name:?}");
        }
        for name in [
            "report.pdf",
            "console.log",
            "COM10",
            "COM",
            "common",
            "null",
            ".env",
            "maaş bordrosu.pdf",
        ] {
            assert!(!is_unsafe_windows_name(name), "{name:?}");
        }
    }
}
