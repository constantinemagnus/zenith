use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};

pub use zenith_keystore::fsutil::{
    FileLock, ensure_dir_mode, publish_file_if_absent, sibling_temp_path,
};
use zenith_keystore::fsutil::{
    non_empty_abs_env, zenith_bin_dir, zenith_cache_dir, zenith_data_dir,
};

use crate::{PkgError, Result};

#[cfg(unix)]
fn home_dir() -> Result<PathBuf> {
    non_empty_abs_env("HOME")
        .ok_or_else(|| PkgError::InvalidPath("HOME is not set to an absolute path".into()))
}

#[cfg(windows)]
fn roaming_app_data_dir() -> Result<PathBuf> {
    non_empty_abs_env("APPDATA")
        .ok_or_else(|| PkgError::InvalidPath("APPDATA is not set to an absolute path".into()))
}

fn no_user_dir(what: &str) -> PkgError {
    let vars = if cfg!(windows) { "LOCALAPPDATA" } else { "HOME" };
    PkgError::InvalidPath(format!(
        "cannot determine Zenith's {what} directory: {vars} is not set to an absolute path"
    ))
}

/// Zenith data directory:
/// - Linux/BSD: `$XDG_DATA_HOME/zenith` (if non-empty & absolute) else `$HOME/.local/share/zenith`
/// - macOS: `$XDG_DATA_HOME/zenith` (if set, e.g. tests/overrides) else `~/Library/Application Support/zenith`
/// - Windows: `%LOCALAPPDATA%\zenith`
pub fn data_dir() -> Result<PathBuf> {
    zenith_data_dir().ok_or_else(|| no_user_dir("data"))
}

/// Zenith cache directory:
/// - Linux/BSD: `$XDG_CACHE_HOME/zenith` (if non-empty & absolute) else `$HOME/.cache/zenith`
/// - macOS: `$XDG_CACHE_HOME/zenith` (if set) else `~/Library/Caches/zenith`
/// - Windows: `%LOCALAPPDATA%\zenith\cache`
pub fn cache_dir() -> Result<PathBuf> {
    zenith_cache_dir().ok_or_else(|| no_user_dir("cache"))
}

/// User binary directory for launcher scripts/hardlinks:
/// - Unix (Linux & macOS): `$XDG_BIN_HOME` (if non-empty & absolute) else `$HOME/.local/bin`
/// - Windows: `%LOCALAPPDATA%\zenith\bin`
pub fn bin_dir() -> Result<PathBuf> {
    zenith_bin_dir().ok_or_else(|| no_user_dir("launcher"))
}

/// `<command>.args` files, from which a hard-linked Windows launcher takes its arguments.
pub fn launchers_dir() -> Result<PathBuf> {
    Ok(data_dir()?.join("launchers"))
}

/// Desktop applications / Start Menu directory:
/// - Linux/BSD: `$XDG_DATA_HOME/applications` (if non-empty & absolute) else `$HOME/.local/share/applications`
/// - macOS: `$ZENITH_APPLICATIONS_DIR` (if non-empty & absolute) else `~/Applications`
/// - Windows: `$ZENITH_START_MENU_DIR` (if non-empty & absolute) else `%APPDATA%\Microsoft\Windows\Start Menu\Programs`
pub fn applications_dir() -> Result<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        if let Some(dir) = non_empty_abs_env("ZENITH_APPLICATIONS_DIR") {
            return Ok(dir);
        }
        Ok(home_dir()?.join("Applications"))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = non_empty_abs_env("XDG_DATA_HOME") {
            return Ok(xdg.join("applications"));
        }
        Ok(home_dir()?.join(".local").join("share").join("applications"))
    }
    #[cfg(windows)]
    {
        if let Some(dir) = non_empty_abs_env("ZENITH_START_MENU_DIR") {
            return Ok(dir);
        }
        Ok(roaming_app_data_dir()?
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs"))
    }
}

/// Icon root directory:
/// - Linux/BSD: `$XDG_DATA_HOME/icons/hicolor` else `$HOME/.local/share/icons/hicolor`
/// - macOS: `<data_dir>/icons`
/// - Windows: `%LOCALAPPDATA%\zenith\icons`
pub fn icons_dir() -> Result<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        Ok(data_dir()?.join("icons"))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = non_empty_abs_env("XDG_DATA_HOME") {
            return Ok(xdg.join("icons").join("hicolor"));
        }
        Ok(home_dir()?
            .join(".local")
            .join("share")
            .join("icons")
            .join("hicolor"))
    }
    #[cfg(windows)]
    {
        Ok(data_dir()?.join("icons"))
    }
}

pub fn keys_dir() -> Result<PathBuf> {
    Ok(data_dir()?.join("keys"))
}

pub fn aot_cache_dir() -> Result<PathBuf> {
    Ok(cache_dir()?.join("aot"))
}

pub fn apps_dir() -> Result<PathBuf> {
    Ok(data_dir()?.join("apps"))
}

pub fn app_dir(app_id: &str) -> Result<PathBuf> {
    validate_single_component(app_id)?;
    Ok(apps_dir()?.join(app_id))
}

pub fn app_version_dir(app_id: &str, version: &str) -> Result<PathBuf> {
    validate_single_component(version)?;
    Ok(app_dir(app_id)?.join(version))
}

pub fn app_current_link(app_id: &str) -> Result<PathBuf> {
    Ok(app_dir(app_id)?.join("current"))
}

pub fn app_state_path(app_id: &str) -> Result<PathBuf> {
    Ok(app_dir(app_id)?.join("state.toml"))
}

pub fn locks_dir() -> Result<PathBuf> {
    Ok(data_dir()?.join("locks"))
}

pub fn app_lock_path(app_id: &str) -> Result<PathBuf> {
    validate_single_component(app_id)?;
    Ok(locks_dir()?.join(format!("{app_id}.lock")))
}

pub fn tx_journal_path(app_id: &str) -> Result<PathBuf> {
    validate_single_component(app_id)?;
    Ok(locks_dir()?.join(format!("{app_id}.tx.toml")))
}

pub fn aot_lock_path() -> Result<PathBuf> {
    Ok(aot_cache_dir()?.join(".lock"))
}

fn validate_single_component(name: &str) -> Result<()> {
    if name.is_empty() || name == "." || name == ".." {
        return Err(PkgError::InvalidPath(format!(
            "invalid path component `{name}`"
        )));
    }
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) if !name.contains('/') && !name.contains('\\') && !name.contains('\0') => {
            Ok(())
        }
        _ => Err(PkgError::InvalidPath(format!(
            "invalid path component `{name}`"
        ))),
    }
}

/// Atomically write bytes to `target` via sibling temp file + `sync_all` + `rename`.
/// On Unix, applies `mode` at file creation time so sensitive files are never world-readable.
pub fn write_file_atomic(target: &Path, bytes: &[u8], mode: Option<u32>) -> Result<()> {
    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let tmp = sibling_temp_path(target, "tmp");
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
    let res = (|| -> io::Result<()> {
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, target)?;
        Ok(())
    })();
    if let Err(e) = res {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

/// Write a new file only if `target` does not already exist (never overwrites).
pub fn write_file_new(target: &Path, bytes: &[u8], mode: Option<u32>) -> Result<()> {
    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    if let Some(m) = mode {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(m);
    }
    #[cfg(not(unix))]
    let _ = mode;

    let mut f = opts.open(target)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

/// Atomically create or replace the `current` version pointer at `link_path`.
/// - Unix: atomic symlink swap (`symlink` + `rename`).
/// - Windows: atomic regular pointer file (`write_file_atomic`) so unprivileged
///   users without `SeCreateSymbolicLinkPrivilege` / Developer Mode succeed and
///   existing targets can be atomically replaced.
pub fn swap_symlink_atomic(link_path: &Path, target: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        if let Some(parent) = link_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        let tmp = sibling_temp_path(link_path, "link");
        std::os::unix::fs::symlink(target, &tmp)?;

        if let Err(e) = fs::rename(&tmp, link_path) {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        let text = target.to_string_lossy();
        write_file_atomic(link_path, text.as_bytes(), None)
    }
}

/// Create the `current` version pointer at `link_path`, failing with `AlreadyExists`
/// rather than replacing anything.
pub fn create_current_link(link_path: &Path, target: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link_path)
    }
    #[cfg(windows)]
    {
        if publish_file_if_absent(link_path, target.to_string_lossy().as_bytes(), None)? {
            Ok(())
        } else {
            Err(io::ErrorKind::AlreadyExists.into())
        }
    }
}

/// Read back the target written by [`swap_symlink_atomic`]. On Windows this is the exact
/// text of the file: anything added to it, even a line break, was not written by Zenith.
pub fn read_current_target(link_path: &Path) -> io::Result<PathBuf> {
    #[cfg(unix)]
    {
        fs::read_link(link_path)
    }
    #[cfg(windows)]
    {
        fs::read_to_string(link_path).map(PathBuf::from)
    }
}

/// Whether `meta` is the kind of file [`swap_symlink_atomic`] creates.
fn is_current_pointer(meta: &fs::Metadata) -> bool {
    if cfg!(windows) {
        meta.file_type().is_file()
    } else {
        meta.file_type().is_symlink()
    }
}

/// Remove the `current` pointer created by [`swap_symlink_atomic`] if present. Any
/// other kind of file (on Unix, everything but a symlink) is left alone.
pub fn remove_current_link(link_path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(link_path) {
        Ok(meta) if is_current_pointer(&meta) => fs::remove_file(link_path),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Like [`remove_current_link`], but only if the pointer leads to `expected_target`,
/// so that a transaction never deletes one it did not create.
pub fn remove_current_link_if_target(link_path: &Path, expected_target: &Path) -> io::Result<()> {
    match fs::symlink_metadata(link_path) {
        Ok(meta) if is_current_pointer(&meta) => {}
        Ok(_) => return Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    }
    match read_current_target(link_path) {
        Ok(target) if target == expected_target => remove_current_link(link_path),
        Ok(_) => Ok(()),
        // Gone, or not text and so not a pointer file.
        Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::InvalidData) => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zenith_keystore::fsutil::next_tmp_suffix;

    #[test]
    fn write_atomic_and_symlink_swap() {
        let dir = std::env::temp_dir().join(format!("zenith-paths-test-{}", next_tmp_suffix()));
        fs::create_dir_all(&dir).unwrap();

        let file = dir.join("test.bin");
        write_file_atomic(&file, b"first", Some(0o600)).unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"first");
        write_file_atomic(&file, b"second", Some(0o600)).unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"second");

        let target_a = dir.join("v1");
        let target_b = dir.join("v2");
        fs::create_dir_all(&target_a).unwrap();
        fs::create_dir_all(&target_b).unwrap();

        let link = dir.join("current");
        swap_symlink_atomic(&link, Path::new("v1")).unwrap();
        assert_eq!(read_current_target(&link).unwrap(), Path::new("v1"));
        swap_symlink_atomic(&link, Path::new("v2")).unwrap();
        assert_eq!(read_current_target(&link).unwrap(), Path::new("v2"));

        let created = publish_file_if_absent(&dir.join("once"), b"abc", Some(0o600)).unwrap();
        assert!(created);
        let created2 = publish_file_if_absent(&dir.join("once"), b"def", Some(0o600)).unwrap();
        assert!(!created2);
        assert_eq!(fs::read(dir.join("once")).unwrap(), b"abc");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn removing_current_only_touches_what_zenith_creates() {
        let dir = std::env::temp_dir().join(format!("zenith-current-test-{}", next_tmp_suffix()));
        fs::create_dir_all(&dir).unwrap();
        let link = dir.join("current");
        let v1 = Path::new("1.0.0");
        let present = || fs::symlink_metadata(&link).is_ok();

        // Absent.
        remove_current_link(&link).unwrap();
        remove_current_link_if_target(&link, v1).unwrap();

        // Leads elsewhere, then to the expected version.
        swap_symlink_atomic(&link, Path::new("2.0.0")).unwrap();
        remove_current_link_if_target(&link, v1).unwrap();
        assert!(present());
        swap_symlink_atomic(&link, v1).unwrap();
        remove_current_link_if_target(&link, v1).unwrap();
        assert!(!present());
        swap_symlink_atomic(&link, v1).unwrap();
        remove_current_link(&link).unwrap();
        assert!(!present());

        // An ordinary file, even one that names the version.
        fs::write(&link, "1.0.0").unwrap();
        #[cfg(unix)]
        {
            remove_current_link(&link).unwrap();
            remove_current_link_if_target(&link, v1).unwrap();
            assert_eq!(fs::read(&link).unwrap(), b"1.0.0");
        }
        for other in [&b"notes"[..], b"\xff\xfe", b" 1.0.0", b"1.0.0\n", b"1.0.0\r\n"] {
            fs::write(&link, other).unwrap();
            remove_current_link_if_target(&link, v1).unwrap();
            assert_eq!(fs::read(&link).unwrap(), other);
        }

        // Creating never replaces.
        let err = create_current_link(&link, v1).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        fs::remove_file(&link).unwrap();
        create_current_link(&link, v1).unwrap();
        assert_eq!(read_current_target(&link).unwrap(), v1);
        assert!(create_current_link(&link, Path::new("2.0.0")).is_err());
        assert_eq!(read_current_target(&link).unwrap(), v1);

        // A directory.
        fs::remove_file(&link).unwrap();
        fs::create_dir(&link).unwrap();
        remove_current_link(&link).unwrap();
        remove_current_link_if_target(&link, v1).unwrap();
        assert!(link.is_dir());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reject_bad_app_id_components() {
        assert!(app_dir("../evil").is_err());
        assert!(app_dir("a/b").is_err());
        assert!(app_dir("").is_err());
        assert!(app_dir(".").is_err());
        assert!(app_dir("..").is_err());
        assert!(app_dir("com.example.app").is_ok());
        assert!(app_lock_path("../evil").is_err());
        assert!(app_lock_path("a/b").is_err());
        assert!(tx_journal_path("../evil").is_err());
    }

    #[test]
    fn app_lock_path_is_outside_app_dir_and_survives_removal() {
        let dir = std::env::temp_dir().join(format!("zenith-lock-loc-{}", next_tmp_suffix()));
        let _ = fs::remove_dir_all(&dir);
        let locks = dir.join("locks");
        let apps = dir.join("apps");
        let app_root = apps.join("com.example.demo");
        let lock_file = locks.join("com.example.demo.lock");
        ensure_dir_mode(&locks, 0o700).unwrap();
        ensure_dir_mode(&app_root, 0o700).unwrap();

        assert!(!lock_file.starts_with(&app_root));

        let _lock = FileLock::acquire(&lock_file).unwrap();
        #[cfg(unix)]
        let ino_before = {
            use std::os::unix::fs::MetadataExt;
            fs::metadata(&lock_file).unwrap().ino()
        };

        fs::remove_dir_all(&app_root).unwrap();
        assert!(!app_root.exists());
        assert!(lock_file.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let ino_after = fs::metadata(&lock_file).unwrap().ino();
            assert_eq!(ino_before, ino_after);
        }

        // A second acquirer MUST block on the exact same live inode.
        assert!(FileLock::try_acquire(&lock_file).unwrap().is_none());

        drop(_lock);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn app_lock_path_does_not_live_under_app_dir() {
        // Only run path comparison if HOME or XDG_DATA_HOME is configured (always true on Linux CI/dev).
        if let (Ok(app), Ok(lock), Ok(locks)) = (
            app_dir("com.example.lockcheck"),
            app_lock_path("com.example.lockcheck"),
            locks_dir(),
        ) {
            assert!(!lock.starts_with(&app));
            assert!(lock.starts_with(&locks));
            assert_eq!(
                lock.file_name().and_then(|n| n.to_str()),
                Some("com.example.lockcheck.lock")
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn file_lock_serializes_concurrent_holders() {
        use std::sync::{Arc, Mutex};
        use std::time::{Duration, Instant};

        let dir = std::env::temp_dir().join(format!("zenith-lock-test-{}", next_tmp_suffix()));
        fs::create_dir_all(&dir).unwrap();
        let lock_path = dir.join(".lock");

        let lock1 = FileLock::acquire(&lock_path).unwrap();
        assert!(FileLock::try_acquire(&lock_path).unwrap().is_none());

        let events = Arc::new(Mutex::new(Vec::<(&'static str, Instant)>::new()));
        let events_t = Arc::clone(&events);
        let lock_path_t = lock_path.clone();
        let handle = std::thread::spawn(move || {
            let _lock2 = FileLock::acquire(&lock_path_t).unwrap();
            events_t.lock().unwrap().push(("acquired", Instant::now()));
        });

        std::thread::sleep(Duration::from_millis(60));
        events.lock().unwrap().push(("releasing", Instant::now()));
        drop(lock1);

        handle.join().unwrap();

        let recorded = events.lock().unwrap();
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0].0, "releasing");
        assert_eq!(recorded[1].0, "acquired");
        assert!(recorded[1].1 >= recorded[0].1);

        let _lock3 = FileLock::try_acquire(&lock_path).unwrap();
        assert!(_lock3.is_some());

        let _ = fs::remove_dir_all(&dir);
    }
}
