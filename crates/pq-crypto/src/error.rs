use thiserror::Error;

/// Unified error type for all `pq-crypto` operations.
#[derive(Debug, Error)]
pub enum VaultError {
    #[error("invalid pqvault file format: {0}")]
    InvalidFormat(String),

    #[error("unsupported format version: {0}")]
    UnsupportedVersion(u16),

    #[error("unsupported cipher suite: {0}")]
    UnsupportedSuite(String),

    #[error("authentication failed: wrong password/key or data was tampered with")]
    AuthenticationFailed,

    #[error("key derivation failed: {0}")]
    KeyDerivation(String),

    #[error("encryption failed: {0}")]
    Encryption(String),

    #[error("invalid ASCII armor: {0}")]
    InvalidArmor(String),

    #[error("unsafe archive entry path rejected: {0}")]
    UnsafeArchivePath(String),

    #[error("refusing to overwrite existing path: {0}")]
    AlreadyExists(String),

    #[error("refusing to restore hidden item '{0}' (it could replace shell or SSH configuration)")]
    HiddenName(String),

    #[error("folder contains a symbolic link, which would pull in data from elsewhere: {0}")]
    SymlinkInSource(String),

    #[error("invalid key: {0}")]
    InvalidKey(String),

    #[error("folder is unusually large or a decompression bomb: more than {0}")]
    ArchiveTooLarge(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, VaultError>;
