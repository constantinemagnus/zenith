//! Shared `.zenith` packaging, manifest schema v1, `.zsig` signing/TOFU,
//! hardened `.tar.zst` archive handling, XDG path layout, `.cwasm.meta` v2
//! HMAC authentication, and OS desktop integration.

pub mod archive;
pub mod cwasm_meta;
pub mod manifest;
pub mod os_integration;
pub mod paths;
pub mod signing;
pub mod simd_lint;
pub mod state;
pub mod zsig;

use std::fmt;
use std::io;

#[derive(Debug)]
pub enum PkgError {
    Io(io::Error),
    InvalidManifest(String),
    InvalidArchive(String),
    InvalidPath(String),
    LimitExceeded(String),
    Signing(String),
    EncryptedKey,
    Unsigned,
    KeyMismatch { expected: String, got: String },
    /// An app state or transaction journal that still pins a minisign key.
    LegacyMinisignState(String),
    MetaVerify(String),
    Keystore(zenith_keystore::KeystoreError),
    UnsupportedPlatform(String),
    /// Writing OS glue failed and undoing the part already written failed too,
    /// so the files on disk are mixed. Whoever journals must keep the journal.
    GlueRollbackFailed { cause: Box<PkgError>, rollback_errors: Vec<String> },
}

impl fmt::Display for PkgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PkgError::Io(e) => write!(f, "I/O error: {e}"),
            PkgError::InvalidManifest(msg) => write!(f, "invalid manifest: {msg}"),
            PkgError::InvalidArchive(msg) => write!(f, "invalid archive: {msg}"),
            PkgError::InvalidPath(msg) => write!(f, "invalid path: {msg}"),
            PkgError::LimitExceeded(msg) => write!(f, "limit exceeded: {msg}"),
            PkgError::Signing(msg) => write!(f, "signing error: {msg}"),
            PkgError::EncryptedKey => write!(f, "secret key is encrypted and requires a passphrase"),
            PkgError::Unsigned => write!(f, "package is unsigned (pass --unsigned to allow)"),
            PkgError::KeyMismatch { expected, got } => write!(
                f,
                "publisher key mismatch: expected {expected}, got {got}"
            ),
            PkgError::LegacyMinisignState(msg) => write!(f, "unsupported minisign signer: {msg}"),
            PkgError::MetaVerify(msg) => write!(f, "cwasm metadata verification failed: {msg}"),
            PkgError::Keystore(e) => write!(f, "{e}"),
            PkgError::GlueRollbackFailed { cause, rollback_errors } => write!(
                f,
                "{cause}; rollback errors: {}",
                rollback_errors.join("; ")
            ),
            PkgError::UnsupportedPlatform(msg) => write!(f, "unsupported platform: {msg}"),
        }
    }
}

impl std::error::Error for PkgError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            PkgError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for PkgError {
    fn from(e: io::Error) -> Self {
        PkgError::Io(e)
    }
}

impl From<zenith_keystore::KeystoreError> for PkgError {
    fn from(e: zenith_keystore::KeystoreError) -> Self {
        PkgError::Keystore(e)
    }
}

pub type Result<T> = std::result::Result<T, PkgError>;
