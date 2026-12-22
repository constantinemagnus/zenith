//! Small filesystem primitives shared by the keystore and `zenith-pkg`.

use std::collections::hash_map::RandomState;
use std::ffi::OsStr;
use std::fs::{self, OpenOptions, TryLockError};
use std::hash::{BuildHasher, Hasher};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Suffix unique across threads, live processes, and PID reuse.
pub fn next_tmp_suffix() -> String {
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let rand = RandomState::new().build_hasher().finish();
    format!("{}-{rand:016x}-{n}", std::process::id())
}

/// Return `var` as a `PathBuf` only if it is set, non-empty, and absolute.
pub fn non_empty_abs_env(var: &str) -> Option<PathBuf> {
    let val = std::env::var_os(var)?;
    if val.is_empty() {
        return None;
    }
    let path = PathBuf::from(val);
    if path.is_absolute() {
        Some(path)
    } else {
        None
    }
}

/// Zenith data directory (single canonical definition shared by `zenith-host` and `zenith-pkg`):
/// - Linux/BSD: `$XDG_DATA_HOME/zenith` (if non-empty & absolute) else `$HOME/.local/share/zenith`
/// - macOS: `$XDG_DATA_HOME/zenith` (if set) else `~/Library/Application Support/zenith`
/// - Windows: `%LOCALAPPDATA%\zenith`
pub fn zenith_data_dir() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        if let Some(xdg) = non_empty_abs_env("XDG_DATA_HOME") {
            return Some(xdg.join("zenith"));
        }
        non_empty_abs_env("HOME")
            .map(|h| h.join("Library").join("Application Support").join("zenith"))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = non_empty_abs_env("XDG_DATA_HOME") {
            return Some(xdg.join("zenith"));
        }
        non_empty_abs_env("HOME").map(|h| h.join(".local").join("share").join("zenith"))
    }
    #[cfg(windows)]
    {
        non_empty_abs_env("LOCALAPPDATA").map(|d| d.join("zenith"))
    }
}

/// Zenith cache directory (single canonical definition shared by `zenith-host` and `zenith-pkg`):
/// - Linux/BSD: `$XDG_CACHE_HOME/zenith` (if non-empty & absolute) else `$HOME/.cache/zenith`
/// - macOS: `$XDG_CACHE_HOME/zenith` (if set) else `~/Library/Caches/zenith`
/// - Windows: `%LOCALAPPDATA%\zenith\cache`
pub fn zenith_cache_dir() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        if let Some(xdg) = non_empty_abs_env("XDG_CACHE_HOME") {
            return Some(xdg.join("zenith"));
        }
        non_empty_abs_env("HOME").map(|h| h.join("Library").join("Caches").join("zenith"))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = non_empty_abs_env("XDG_CACHE_HOME") {
            return Some(xdg.join("zenith"));
        }
        non_empty_abs_env("HOME").map(|h| h.join(".cache").join("zenith"))
    }
    #[cfg(windows)]
    {
        non_empty_abs_env("LOCALAPPDATA").map(|d| d.join("zenith").join("cache"))
    }
}

/// Zenith user binary directory for launchers:
/// - Unix: `$XDG_BIN_HOME` (if non-empty & absolute) else `$HOME/.local/bin`
/// - Windows: `%LOCALAPPDATA%\zenith\bin`
pub fn zenith_bin_dir() -> Option<PathBuf> {
    #[cfg(unix)]
    {
        if let Some(xdg) = non_empty_abs_env("XDG_BIN_HOME") {
            return Some(xdg);
        }
        non_empty_abs_env("HOME").map(|h| h.join(".local").join("bin"))
    }
    #[cfg(windows)]
    {
        non_empty_abs_env("LOCALAPPDATA").map(|d| d.join("zenith").join("bin"))
    }
}

/// Whether Windows maps `name` to a reserved DOS device (`NUL`, `com1`, `NUL.txt`,
/// `Aux.`, `CON .log`, `COM¹`, etc.). Single canonical definition shared by
/// `zenith-host` (`host_fs_windows`) and `zenith-pkg` (`os_integration::windows`).
pub fn is_windows_reserved_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    let port = upper
        .strip_prefix("COM")
        .or_else(|| upper.strip_prefix("LPT"));
    let mut digits = port.unwrap_or_default().chars();
    // Windows also reserves the superscript digits of Latin-1.
    matches!(
        (digits.next(), digits.next()),
        (Some('1'..='9' | '\u{b9}' | '\u{b2}' | '\u{b3}'), None)
    )
}

/// Build a unique sibling temp path in `target`'s parent directory.
pub fn sibling_temp_path(target: &Path, tag: &str) -> PathBuf {
    let parent = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let name = target
        .file_name()
        .unwrap_or_else(|| OsStr::new("artifact"));
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(format!(".zenith-{tag}-{}", next_tmp_suffix()));
    parent.join(tmp_name)
}

/// Ensure a directory exists and (on Unix) has the requested permission bits.
pub fn ensure_dir_mode(path: &Path, mode: u32) -> io::Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

/// Atomically publish a new file without overwriting an existing one using `hard_link`.
/// Returns `Ok(true)` if this call published the file, `Ok(false)` if `target` already existed.
pub fn publish_file_if_absent(target: &Path, bytes: &[u8], mode: Option<u32>) -> io::Result<bool> {
    let tmp = sibling_temp_path(target, "new");
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    if let Some(m) = mode {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(m);
    }
    #[cfg(not(unix))]
    let _ = mode;

    let mut f = opts.open(&tmp)?;
    let write_res = f.write_all(bytes).and_then(|()| f.sync_all());
    drop(f);
    let res = write_res.and_then(|()| match fs::hard_link(&tmp, target) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(e),
    });
    let _ = fs::remove_file(&tmp);
    res
}

/// Cross-platform RAII advisory exclusive file lock backed by `std::fs::File::lock`
/// (`flock(2)` on Unix, `LockFileEx` on Windows).
pub struct FileLock {
    file: fs::File,
}

impl FileLock {
    /// Acquire an exclusive lock on `path`, blocking until available.
    pub fn acquire(path: &Path) -> io::Result<Self> {
        Self::open_and_lock(path, true).map(|opt| opt.expect("blocking lock always returns Some"))
    }

    /// Try to acquire an exclusive lock on `path` without blocking.
    /// Returns `Ok(None)` if another lock holder currently owns it.
    pub fn try_acquire(path: &Path) -> io::Result<Option<Self>> {
        Self::open_and_lock(path, false)
    }

    fn open_and_lock(path: &Path, blocking: bool) -> io::Result<Option<Self>> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        let file = opts.open(path)?;

        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Err(io::Error::other(format!(
                "lock path `{}` is not a regular file",
                path.display()
            )));
        }

        if blocking {
            file.lock()?;
            Ok(Some(Self { file }))
        } else {
            match file.try_lock() {
                Ok(()) => Ok(Some(Self { file })),
                Err(TryLockError::WouldBlock) => Ok(None),
                Err(TryLockError::Error(e)) => Err(e),
            }
        }
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}
