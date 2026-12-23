//! Small filesystem primitives shared by the keystore and `zenith-pkg`.

use std::collections::hash_map::RandomState;
use std::ffi::OsStr;
use std::fs::{self, OpenOptions, TryLockError};
use std::hash::{BuildHasher, Hasher};
use std::io::{self, Read, Write};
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
/// `zenith-host` (`host_fs_windows`) and `zenith-pkg` (`archive`, `manifest`,
/// `os_integration::windows`).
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

/// Upper size cap for `.cwasm.meta` sidecar files (canonical 12-line ASCII format).
pub const MAX_CWASM_META_BYTES: u64 = 16 * 1024;
/// Upper size cap for `.cwasm` files, which are read into memory.
pub const MAX_CWASM_BYTES: u64 = 512 * 1024 * 1024;

/// Read a `.cwasm` or `.cwasm.meta` of at most `max_bytes`. Refuses links and anything
/// else that is not a regular file, and never blocks on a FIFO. Single definition
/// shared by `zenith-host` (`meta`) and `zenith-pkg` (`cwasm_meta`).
///
/// Not for users' files: on Windows this refuses every reparse point, including those
/// of filter drivers (OneDrive, deduplication).
pub fn read_cache_file(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    let regular = meta.is_file();
    // The flag opens a link itself instead of failing, and `is_file` is true for
    // reparse points that are not links.
    #[cfg(windows)]
    let regular = {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        regular && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
    };
    if !regular {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a regular file"));
    }
    let cap = usize::try_from(meta.len().min(max_bytes).saturating_add(1)).unwrap_or(0);
    let mut bytes = Vec::with_capacity(cap);
    file.take(max_bytes.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("larger than {max_bytes} bytes"),
        ));
    }
    Ok(bytes)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_reader_refuses_links_non_files_and_oversized_files() {
        let dir = std::env::temp_dir().join(format!("zenith-fsutil-{}", next_tmp_suffix()));
        fs::create_dir(&dir).unwrap();
        let (real, link) = (dir.join("real"), dir.join("link"));
        fs::write(&real, b"12345678").unwrap();

        assert_eq!(read_cache_file(&real, 8).unwrap(), b"12345678");
        // Verify pre-allocation avoids reallocations for larger files.
        let big = dir.join("big");
        let payload = vec![0x5au8; 64 * 1024];
        fs::write(&big, &payload).unwrap();
        let got = read_cache_file(&big, 128 * 1024).unwrap();
        assert_eq!(got, payload);
        assert_eq!(got.capacity(), payload.len() + 1);
        assert_eq!(read_cache_file(&real, 7).unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(read_cache_file(&dir.join("none"), 8).unwrap_err().kind(), io::ErrorKind::NotFound);
        assert!(read_cache_file(&dir, 8).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            std::os::unix::fs::symlink(&real, &link).unwrap();
            assert!(read_cache_file(&link, 8).is_err());

            let fifo = dir.join("fifo");
            let c_fifo = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
            // SAFETY: valid NUL-terminated path.
            assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
            assert_eq!(read_cache_file(&fifo, 8).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        }
        // Needs Developer Mode or elevation; skip the check without it.
        #[cfg(windows)]
        if std::os::windows::fs::symlink_file(&real, &link).is_ok() {
            assert_eq!(read_cache_file(&link, 8).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        }

        fs::remove_dir_all(&dir).unwrap();
    }
}
