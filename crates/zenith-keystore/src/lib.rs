//! Storage of the 32-byte per-user HMAC key that authenticates `.cwasm.meta`.
//!
//! The key lives in the OS keyring (Linux Secret Service) when one is usable
//! and in `<data_dir>/keys/cache.hmac` (mode `0600`) otherwise. `zenith-host`
//! and `zenith` only read it ([`load`], [`Prefetch`]); `zenith-compile` is the
//! single writer ([`load_or_create`]).
//!
//! Two failure classes shape the rules:
//! * **Downgrade**: once the keyring holds an entry it is authoritative. A key
//!   file is ignored, and an entry that exists but cannot be read (locked,
//!   refused, timed out) is an error, so planting a file never replaces the key.
//! * **Split brain**: `<data_dir>/keys/cache.hmac.keyring` (no secret inside)
//!   records that the key went to the keyring. While it exists, a writer that
//!   cannot reach the keyring fails instead of minting a second key.
//!
//! `ZENITH_KEYRING=off` uses the file only. Platforms without a backend always do.

pub mod fsutil;
#[cfg(target_os = "macos")]
mod keychain;
#[cfg(target_os = "linux")]
mod secret_service;
#[cfg(target_os = "windows")]
mod win_cred;

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::thread::JoinHandle;

use fsutil::{FileLock, ensure_dir_mode, publish_file_if_absent};

pub const KEY_LEN: usize = 32;
pub type Key = [u8; KEY_LEN];

pub const ENV_VAR: &str = "ZENITH_KEYRING";

const MARKER_TEXT: &[u8] = b"Zenith's cache HMAC key is stored in the OS keyring, not in this directory.\n\
If that keyring is gone for good, delete this file and reinstall your Zenith apps.\n";

#[derive(Debug)]
pub enum KeystoreError {
    /// `ZENITH_KEYRING` is neither `auto` nor `off`.
    BadMode(String),
    /// The keyring entry (or the keyring that holds it) needs unlocking.
    Locked,
    /// The key is in a keyring that cannot be reached now.
    Unreachable(String),
    /// The keyring entry exists but cannot be used.
    Corrupt(String),
    /// The keyring entry exists but the service failed to hand it over.
    Unreadable(String),
    /// No key exists yet. `keyring` says why the keyring was not consulted.
    Missing { path: PathBuf, keyring: Option<String> },
    /// The key file exists but is unusable (type, permissions, length).
    File(String),
    Io(io::Error),
}

impl fmt::Display for KeystoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadMode(v) => write!(f, "{ENV_VAR}=`{v}` is not supported (expected `auto` or `off`)"),
            Self::Locked => write!(
                f,
                "the cache HMAC key is in the OS keyring, which is locked: unlock your login keyring and try again"
            ),
            Self::Unreachable(why) => write!(
                f,
                "the cache HMAC key is in the OS keyring, which cannot be reached ({why}): \
                 run inside your desktop session, or set {ENV_VAR}=off and reinstall your apps to use a key file"
            ),
            Self::Corrupt(why) => write!(
                f,
                "the cache HMAC key entry in the OS keyring is unusable ({why}): \
                 delete the entries with application=dev.zenith and reinstall your apps"
            ),
            Self::Unreadable(why) => write!(
                f,
                "the cache HMAC key is in the OS keyring, which did not return it ({why}): \
                 check your keyring service and try again"
            ),
            Self::Missing { path, keyring } => {
                write!(f, "no cache HMAC key found (run zenith-compile to create it): ")?;
                if let Some(why) = keyring {
                    write!(f, "OS keyring unavailable ({why}), and ")?;
                }
                write!(f, "`{}` does not exist", path.display())
            }
            Self::File(msg) => f.write_str(msg),
            Self::Io(e) => write!(f, "cache HMAC key I/O error: {e}"),
        }
    }
}

impl std::error::Error for KeystoreError {}

impl From<io::Error> for KeystoreError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, KeystoreError>;

/// Attributes identifying the entry; matched exactly by the keyring.
pub(crate) type Attributes = HashMap<String, String>;

/// Outcome of a keyring lookup. No `Debug`: it can carry the key.
pub(crate) enum Lookup {
    Found(Key),
    /// An entry exists, but reading it needs user interaction.
    // Constructed by the Unix backends only.
    #[cfg_attr(windows, allow(dead_code))]
    Locked,
    Corrupt(String),
    /// An entry exists, but the service failed after reporting it.
    Unreadable(String),
    /// `collection_locked`: the entry might only be hidden until unlock.
    NotFound { collection_locked: bool },
    /// The service failed before saying whether an entry exists.
    Unreachable(String),
}

pub(crate) enum StoreError {
    // `Locked` and `NoCollection` are constructed by the Unix backends only.
    #[cfg_attr(windows, allow(dead_code))]
    Locked,
    #[cfg_attr(windows, allow(dead_code))]
    NoCollection,
    Unreachable(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Locked => f.write_str("the default keyring is locked"),
            Self::NoCollection => f.write_str("there is no default keyring"),
            Self::Unreachable(why) => f.write_str(why),
        }
    }
}

/// Every call must return within a bounded time.
pub(crate) trait SecretBackend {
    fn lookup(&self, attrs: &Attributes) -> Lookup;
    fn store(&self, attrs: &Attributes, key: &Key) -> std::result::Result<(), StoreError>;
}

struct Paths {
    file: PathBuf,
    marker: PathBuf,
    lock: PathBuf,
    attrs: Attributes,
}

impl Paths {
    fn new(data_dir: &Path) -> Self {
        let dir = data_dir.join("keys");
        // Two spellings of one directory (symlink, trailing slash) must find one entry.
        let canonical = fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
        Self {
            file: key_file_path(data_dir),
            marker: dir.join("cache.hmac.keyring"),
            lock: dir.join("cache.hmac.lock"),
            attrs: HashMap::from([
                ("application".into(), "dev.zenith".into()),
                ("purpose".into(), "cwasm-hmac".into()),
                ("data-dir".into(), path_attribute(&canonical)),
            ]),
        }
    }

    /// Fails closed: anything but a definite "not found" counts as present.
    fn has_marker(&self) -> bool {
        !matches!(fs::symlink_metadata(&self.marker), Err(e) if e.kind() == io::ErrorKind::NotFound)
    }
}

/// Attributes are UTF-8 strings; other paths are hex-encoded so they stay distinct.
fn path_attribute(path: &Path) -> String {
    match path.to_str() {
        Some(s) => s.to_string(),
        None => {
            let bytes = path.as_os_str().as_encoded_bytes();
            bytes.iter().fold("hex:".to_string(), |mut s, b| {
                s.push_str(&format!("{b:02x}"));
                s
            })
        }
    }
}

/// `<data_dir>/keys/cache.hmac`.
pub fn key_file_path(data_dir: &Path) -> PathBuf {
    data_dir.join("keys").join("cache.hmac")
}

/// Whether the environment allows the keyring.
fn keyring_enabled(value: Option<&OsStr>) -> Result<bool> {
    match value.map(OsStr::to_str) {
        None | Some(Some("auto")) => Ok(true),
        Some(Some("off")) => Ok(false),
        _ => Err(KeystoreError::BadMode(
            value.unwrap_or_default().to_string_lossy().into_owned(),
        )),
    }
}

fn system_backend() -> Result<Option<Box<dyn SecretBackend>>> {
    let enabled = keyring_enabled(std::env::var_os(ENV_VAR).as_deref())?;
    if !enabled {
        return Ok(None);
    }
    #[cfg(target_os = "linux")]
    {
        Ok(Some(Box::new(secret_service::SecretService)))
    }
    #[cfg(target_os = "macos")]
    {
        Ok(Some(Box::new(keychain::MacOsKeychain)))
    }
    #[cfg(target_os = "windows")]
    {
        Ok(Some(Box::new(win_cred::WindowsCredManager)))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Ok(None)
    }
}

/// Load the existing key. Never creates, moves or deletes anything.
pub fn load(data_dir: &Path) -> Result<Key> {
    load_with(system_backend()?.as_deref(), data_dir)
}

/// Load the key, importing an existing key file into the keyring or creating a
/// new key if there is none. Prints one warning when it has to use the file
/// although the keyring was allowed.
pub fn load_or_create(data_dir: &Path) -> Result<Key> {
    let (key, warning) = load_or_create_with(system_backend()?.as_deref(), data_dir)?;
    if let Some(why) = warning {
        eprintln!(
            "zenith: warning: OS keyring not used ({why}); the cache HMAC key is kept in `{}` (mode 0600). \
             Set {ENV_VAR}=off to silence this.",
            key_file_path(data_dir).display()
        );
    }
    Ok(key)
}

/// A [`load`] running on a background thread, so its D-Bus round trips overlap
/// with other startup work.
pub struct Prefetch(io::Result<JoinHandle<Result<Key>>>);

impl Prefetch {
    pub fn spawn(data_dir: PathBuf) -> Self {
        Self(
            std::thread::Builder::new()
                .name("zenith-key-prefetch".into())
                .spawn(move || load(&data_dir)),
        )
    }

    pub fn join(self) -> Result<Key> {
        self.0?
            .join()
            .unwrap_or_else(|_| Err(KeystoreError::Io(io::Error::other("key prefetch thread panicked"))))
    }
}

fn load_with(backend: Option<&dyn SecretBackend>, data_dir: &Path) -> Result<Key> {
    let paths = Paths::new(data_dir);
    let missing = |keyring| KeystoreError::Missing {
        path: paths.file.clone(),
        keyring,
    };
    let Some(backend) = backend else {
        return read_key_file(&paths.file)?.ok_or_else(|| missing(None));
    };

    // Two rounds: a concurrent import stores the entry and then removes the
    // file, so "no entry" followed by "no file" can be stale once.
    for _ in 0..2 {
        match backend.lookup(&paths.attrs) {
            Lookup::Found(key) => return Ok(key),
            Lookup::Locked => return Err(KeystoreError::Locked),
            Lookup::Corrupt(why) => return Err(KeystoreError::Corrupt(why)),
            Lookup::Unreadable(why) => return Err(KeystoreError::Unreadable(why)),
            Lookup::NotFound { collection_locked: true } if paths.has_marker() => {
                return Err(KeystoreError::Locked);
            }
            Lookup::NotFound { .. } => {
                if let Some(key) = read_key_file(&paths.file)? {
                    return Ok(key);
                }
            }
            Lookup::Unreachable(why) => {
                return match read_key_file(&paths.file)? {
                    Some(key) => Ok(key),
                    None if paths.has_marker() => Err(KeystoreError::Unreachable(why)),
                    None => Err(missing(Some(why))),
                };
            }
        }
    }
    Err(missing(None))
}

/// Returns the key and, if the file had to be used although a backend was
/// given, the reason.
fn load_or_create_with(
    backend: Option<&dyn SecretBackend>,
    data_dir: &Path,
) -> Result<(Key, Option<String>)> {
    ensure_dir_mode(&data_dir.join("keys"), 0o700)?;
    // After the directory exists, so its canonical path is the one readers see.
    let paths = Paths::new(data_dir);
    let _lock = FileLock::acquire(&paths.lock)?;
    let Some(backend) = backend else {
        return Ok((file_key_or_create(&paths, None)?, None));
    };

    let collection_locked = match backend.lookup(&paths.attrs) {
        Lookup::Found(key) => {
            finish_import(&paths, &key)?;
            return Ok((key, None));
        }
        // A key exists. Using any other one would invalidate it on next unlock.
        Lookup::Locked => return Err(KeystoreError::Locked),
        Lookup::Corrupt(why) => return Err(KeystoreError::Corrupt(why)),
        Lookup::Unreadable(why) => return Err(KeystoreError::Unreadable(why)),
        Lookup::Unreachable(why) if paths.has_marker() => {
            return Err(KeystoreError::Unreachable(why));
        }
        Lookup::Unreachable(why) => return Ok((file_key_or_create(&paths, None)?, Some(why))),
        Lookup::NotFound { collection_locked } => collection_locked,
    };
    if collection_locked && paths.has_marker() {
        return Err(KeystoreError::Locked);
    }

    let key = match read_key_file(&paths.file)? {
        Some(key) => key,
        None => random_key()?,
    };
    // Marker first: once the entry may exist, no later writer may mint another key,
    // even if this one dies or fails right after the store.
    let had_marker = paths.has_marker();
    publish_file_if_absent(&paths.marker, MARKER_TEXT, Some(0o600))?;
    let failure = match backend.store(&paths.attrs, &key) {
        Ok(()) => match backend.lookup(&paths.attrs) {
            Lookup::Found(stored) if stored == key => {
                finish_import(&paths, &key)?;
                return Ok((key, None));
            }
            Lookup::Found(_) => {
                return Err(KeystoreError::Corrupt("it does not hold the key just stored".into()));
            }
            Lookup::Locked | Lookup::NotFound { collection_locked: true } => {
                return Err(KeystoreError::Locked);
            }
            Lookup::Corrupt(why) => return Err(KeystoreError::Corrupt(why)),
            Lookup::Unreadable(why) => return Err(KeystoreError::Unreadable(why)),
            Lookup::NotFound { .. } | Lookup::Unreachable(_) => StoreError::Unreachable("the stored key could not be read back".into()),
        },
        Err(e) => e,
    };
    if had_marker {
        return Err(match failure {
            StoreError::Locked => KeystoreError::Locked,
            other => KeystoreError::Unreachable(other.to_string()),
        });
    }
    // The store may still have taken effect (timeout), so fall back to the very
    // same key: whichever copy a reader finds later, it matches.
    let key = file_key_or_create(&paths, Some(key))?;
    fs::remove_file(&paths.marker)?;
    Ok((key, Some(failure.to_string())))
}

/// The keyring is confirmed to hold `key`: leave the marker, then drop a file
/// holding the same key. A different file is ignored by readers and left alone.
fn finish_import(paths: &Paths, key: &Key) -> Result<()> {
    publish_file_if_absent(&paths.marker, MARKER_TEXT, Some(0o600))?;
    if let Ok(Some(old)) = read_key_file(&paths.file)
        && old == *key
    {
        fs::remove_file(&paths.file)?;
    }
    Ok(())
}

fn file_key_or_create(paths: &Paths, key: Option<Key>) -> Result<Key> {
    if let Some(existing) = read_key_file(&paths.file)? {
        return Ok(existing);
    }
    let key = key.map_or_else(random_key, Ok)?;
    if publish_file_if_absent(&paths.file, &key, Some(0o600))? {
        return Ok(key);
    }
    read_key_file(&paths.file)?.ok_or_else(|| {
        KeystoreError::File(format!("HMAC key `{}` vanished", paths.file.display()))
    })
}

fn random_key() -> Result<Key> {
    let mut key = [0u8; KEY_LEN];
    getrandom::fill(&mut key).map_err(|e| io::Error::other(format!("getrandom failed: {e}")))?;
    Ok(key)
}

/// Read a key file. `Ok(None)` only if nothing exists at `path`; symlinks,
/// non-regular files, group/other permission bits and wrong lengths are errors.
pub fn read_key_file(path: &Path) -> Result<Option<Key>> {
    let bad = |what: String| KeystoreError::File(format!("HMAC key `{}` {what}", path.display()));
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(bad(format!("cannot be opened: {e}"))),
    };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(bad("is not a regular file".into()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(bad(format!(
                "has insecure permissions {mode:04o} (must be 0600 or stricter)"
            )));
        }
    }
    let mut bytes = Vec::with_capacity(KEY_LEN + 1);
    file.take(KEY_LEN as u64 + 1).read_to_end(&mut bytes)?;
    match Key::try_from(bytes.as_slice()) {
        Ok(key) => Ok(Some(key)),
        Err(_) => Err(bad(format!("must be exactly {KEY_LEN} bytes"))),
    }
}

#[cfg(test)]
mod tests;
