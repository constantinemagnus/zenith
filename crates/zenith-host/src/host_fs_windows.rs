//! Windows host-fs validation, case-insensitive self-protection, and Win32
//! descriptor operations (owned by `opus-m6a-windows`).
//!
//! Pure validation and path-normalization helpers are compiled unconditionally
//! so Linux unit tests exercise them directly.
//!
//! Self-protection compares path strings, so it fails closed: a handle whose path
//! cannot be queried, and a path that cannot be parsed (`\\.\`, `\\?\Volume{..}`,
//! alternate data streams, `C:foo`), both count as protected.
#![cfg_attr(not(windows), allow(dead_code))]

use std::ffi::OsString;
use std::io;
use std::sync::Arc;

use wasmtime_wasi::p3::bindings::filesystem::types::ErrorCode;
use zenith_keystore::fsutil::is_windows_reserved_device_name;

use crate::state::{ReadBudget, ReadReservation};

/// Validate a single-component child filename against Windows rules
/// (rejects separators, `:`, wildcards, trailing dots/spaces, control chars,
/// and reserved DOS device names including with extensions like `NUL.txt`).
pub fn validate_windows_child(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("name is empty".into());
    }
    if name.contains('\0') || name.contains('/') || name.contains('\\') {
        return Err("name must not contain NUL or path separators".into());
    }
    if name.contains(':') {
        return Err("name must not contain `:` (drive prefix or alternate data stream)".into());
    }
    if name.chars().any(|c| c < ' ') {
        return Err("name must not contain control characters".into());
    }
    if name.contains(['*', '?', '"', '<', '>', '|']) {
        return Err("name must not contain any of * ? \" < > |".into());
    }
    // Also covers `.` and `..`.
    if name.ends_with(['.', ' ']) {
        return Err("name must not end with a dot or a space".into());
    }
    if is_windows_reserved_device_name(name) {
        return Err("name is a reserved Windows device name".into());
    }
    Ok(())
}

/// Split a guest path or the target of a link into its segments, including `.` and
/// `..`, and say whether it can only name a directory (`a/`, `a/.`, `..`). Both `/` and
/// `\` separate. Refuses paths that are not relative and segments that are not plain
/// names; whether `..` leaves the sandbox is only known while walking.
pub(crate) fn split_relative_path(path: &str) -> Result<(Vec<String>, bool), ErrorCode> {
    const SEPARATORS: [char; 2] = ['/', '\\'];
    if path.is_empty() {
        return Err(ErrorCode::NoEntry);
    }
    if path.contains('\0') {
        return Err(ErrorCode::Invalid);
    }
    let has_drive = matches!(path.as_bytes(), [letter, b':', ..] if letter.is_ascii_alphabetic());
    if has_drive || path.starts_with(SEPARATORS) {
        return Err(ErrorCode::NotPermitted);
    }
    let is_dots = |s: &str| matches!(s, "." | "..");
    let segments: Vec<String> =
        path.split(SEPARATORS).filter(|s| !s.is_empty()).map(str::to_string).collect();
    if segments.iter().any(|s| !is_dots(s) && validate_windows_child(s).is_err()) {
        return Err(ErrorCode::Invalid);
    }
    let implies_dir =
        path.ends_with(SEPARATORS) || segments.last().is_some_and(|last| is_dots(last));
    Ok((segments, implies_dir))
}

/// Canonical form of an absolute Windows path for comparison: `c:\dir\file` or
/// `\\server\share\dir\file`, lowercase, without a trailing `\` except for a drive
/// root (`c:\`). `None` for anything that is not a plain drive or UNC path.
///
/// Trailing dots and spaces of components are dropped because Win32 drops them
/// too (`zenith.` opens `zenith`). Lowercasing covers all of Unicode, as NTFS
/// ignores case beyond ASCII. Both can only make more paths compare equal.
pub fn normalize_windows_path(raw: &str) -> Option<String> {
    if raw.contains('\0') {
        return None;
    }
    let path = raw.replace('/', "\\").to_lowercase();
    let (mut out, rest) = match path.strip_prefix(r"\\?\") {
        Some(verbatim) => match verbatim.strip_prefix(r"unc\") {
            Some(unc) => split_unc(unc)?,
            None => split_drive(verbatim)?,
        },
        None => match path.strip_prefix(r"\\") {
            Some(unc) => split_unc(unc)?,
            None => split_drive(&path)?,
        },
    };

    let mut components: Vec<&str> = Vec::new();
    for comp in rest.split('\\') {
        if comp == ".." {
            components.pop(); // at the root, `..` stays at the root
            continue;
        }
        if comp.contains(':') {
            return None;
        }
        let comp = comp.trim_end_matches(['.', ' ']);
        if !comp.is_empty() {
            components.push(comp);
        }
    }
    for comp in &components {
        if !out.ends_with('\\') {
            out.push('\\');
        }
        out.push_str(comp);
    }
    Some(out)
}

/// `c:\rest` into (`c:\`, `rest`). `c:` and `c:rest` depend on the current
/// directory of the drive and are refused.
fn split_drive(path: &str) -> Option<(String, &str)> {
    let &[letter @ b'a'..=b'z', b':', b'\\', ..] = path.as_bytes() else {
        return None;
    };
    Some((format!("{}:\\", char::from(letter)), &path[3..]))
}

/// `server\share\rest` into (`\\server\share`, `rest`).
fn split_unc(path: &str) -> Option<(String, &str)> {
    let mut parts = path.splitn(3, '\\');
    let server = parts.next()?;
    let share = parts.next()?;
    let bad = |s: &str| matches!(s, "" | "." | ".." | "?") || s.contains(':');
    if bad(server) || bad(share) {
        return None;
    }
    Some((format!(r"\\{server}\{share}"), parts.next().unwrap_or("")))
}

/// `\\server\c$\rest` into `c:\rest`: the administrative share of a drive, which
/// is this machine's drive if the server is this machine.
fn admin_share_as_drive(normalized: &str) -> Option<String> {
    let (_, share_and_rest) = normalized.strip_prefix(r"\\")?.split_once('\\')?;
    let (share, rest) = share_and_rest.split_once('\\').unwrap_or((share_and_rest, ""));
    match share.as_bytes() {
        [letter @ b'a'..=b'z', b'$'] => Some(format!("{}:\\{rest}", char::from(*letter))),
        _ => None,
    }
}

/// Whether `path` is `base` or below it. Both must be normalized.
fn is_same_or_below(path: &str, base: &str) -> bool {
    path.strip_prefix(base)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('\\') || base.ends_with('\\'))
}

/// `\\?\C:` of `\\?\C:\...`. Win32 lists the hard links of files on local drives only,
/// so `None` for network paths.
fn local_volume(final_path: &str) -> Option<&str> {
    let volume = final_path.get(..6)?;
    let letter = volume.strip_prefix(r"\\?\")?.strip_suffix(':')?;
    letter.bytes().all(|b| b.is_ascii_alphabetic()).then_some(volume)
}

fn matches_protected(
    candidate: &str,
    protected_dirs: &[&str],
    matches: impl Fn(&str, &str) -> bool,
) -> bool {
    if protected_dirs.is_empty() {
        return false;
    }
    let Some(path) = normalize_windows_path(candidate) else {
        // Only plain relative paths are harmless: the caller checks those again in
        // resolved form.
        return candidate.contains(':')
            || candidate.contains('\0')
            || candidate.starts_with(['\\', '/']);
    };
    let as_drive = admin_share_as_drive(&path);
    protected_dirs.iter().any(|dir| {
        let Some(dir) = normalize_windows_path(dir) else {
            return true;
        };
        matches(&path, &dir) || as_drive.as_deref().is_some_and(|p| matches(p, &dir))
    })
}

/// Case-insensitive Windows prefix/self-protection check (handles drive letters,
/// `\\?\` verbatim prefixes, UNC paths, `/` vs `\`). Absolute paths that cannot be
/// parsed count as protected.
pub fn is_windows_path_under_protected(candidate: &str, protected_dirs: &[&str]) -> bool {
    matches_protected(candidate, protected_dirs, is_same_or_below)
}

/// Case-insensitive Windows ancestor/self-protection check: `candidate` is equal
/// to, inside, or an ancestor of a protected directory.
pub fn is_windows_path_protected_or_ancestor(candidate: &str, protected_dirs: &[&str]) -> bool {
    matches_protected(candidate, protected_dirs, |path, dir| {
        is_same_or_below(path, dir) || is_same_or_below(dir, path)
    })
}

/// Collect directory entry names under the same limits and accounting as the Unix
/// `list_dir_blocking_capped`: names that are not Unicode are skipped, and a read
/// error ends the listing with the entries read so far.
fn collect_entry_names(
    entries: impl Iterator<Item = io::Result<OsString>>,
    max_entries: usize,
    max_bytes: usize,
    budget: &Arc<ReadBudget>,
    agg_cap: u64,
) -> Result<(Vec<String>, ReadReservation), String> {
    let mut reservation = budget
        .try_reserve_capped(0, agg_cap)
        .ok_or_else(|| format!("aggregate read budget of {agg_cap} bytes exceeded"))?;
    let mut names: Vec<String> = Vec::new();
    let mut total_bytes: usize = 0;
    for entry in entries {
        let name = match entry {
            Ok(name) => name,
            Err(e) => {
                eprintln!("zenith-host: list-dir: stopped early: {e}");
                break;
            }
        };
        let Ok(name) = name.into_string() else {
            continue;
        };
        if names.len() >= max_entries {
            return Err(format!("directory exceeds entry limit ({max_entries})"));
        }
        let entry_bytes = name.len().saturating_add(size_of::<String>());
        let next_bytes = total_bytes.saturating_add(entry_bytes);
        if next_bytes > max_bytes {
            return Err(format!("directory listing exceeds byte limit ({max_bytes})"));
        }
        if !reservation.try_grow_capped(entry_bytes as u64, agg_cap) {
            return Err(format!(
                "aggregate read budget of {agg_cap} bytes exceeded while listing directory"
            ));
        }
        names
            .try_reserve(1)
            .map_err(|e| format!("directory listing allocation failed: {e}"))?;
        names.push(name);
        total_bytes = next_bytes;
    }
    names.sort_unstable();
    Ok((names, reservation))
}

#[cfg(windows)]
pub(crate) use win32::*;

#[cfg(windows)]
mod win32 {
    use std::collections::VecDeque;
    use std::ffi::c_void;
    use std::fs::{File, FileType, Metadata, OpenOptions};
    use std::io::Write as _;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::AsRawHandle;
    use std::path::{Path, PathBuf};

    use wasmtime_wasi::p3::bindings::filesystem::types::{
        Descriptor, DescriptorFlags, OpenFlags, PathFlags,
    };
    use wasmtime_wasi::{FsPerms, OpenMode};
    use windows_sys::Win32::Foundation::{
        ERROR_CANT_ACCESS_FILE, ERROR_CANT_RESOLVE_FILENAME, ERROR_DISK_FULL,
        ERROR_FILENAME_EXCED_RANGE, ERROR_HANDLE_EOF, ERROR_INVALID_FUNCTION,
        ERROR_INVALID_PARAMETER, ERROR_MORE_DATA, ERROR_NOT_SUPPORTED, ERROR_USER_MAPPED_FILE,
        ERROR_WRITE_PROTECT, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_INFO,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_WRITE,
        FILE_INFO_BY_HANDLE_CLASS, FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_RENAME_INFO,
        FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK, FileDispositionInfo, FileRenameInfo,
        FileRenameInfoEx, FindClose, FindFirstFileNameW, FindNextFileNameW,
        GetFileInformationByHandle, GetFileType, GetFinalPathNameByHandleW,
        SetFileInformationByHandle, VOLUME_NAME_DOS,
    };

    use super::*;
    use crate::state::{dir_descriptor, file_descriptor};

    /// Longest path Win32 can return, in UTF-16 units including the NUL.
    const MAX_WIDE_PATH: usize = 32_768;

    /// The real path of an open file or directory, always `\\?\C:\...` or
    /// `\\?\UNC\...`, with links resolved and short names expanded.
    pub(crate) fn final_path_by_handle(file: &File) -> Result<String, String> {
        let mut buf = vec![0u16; 512];
        loop {
            // SAFETY: the handle is live and `buf` is writable for the length given.
            let n = unsafe {
                GetFinalPathNameByHandleW(
                    file.as_raw_handle(),
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
                )
            } as usize;
            if n == 0 {
                return Err(format!(
                    "GetFinalPathNameByHandleW: {}",
                    io::Error::last_os_error()
                ));
            }
            // On success `n` excludes the NUL; if `buf` is too small it is the size needed.
            if n < buf.len() {
                return String::from_utf16(&buf[..n])
                    .map_err(|_| "path is not valid Unicode".to_string());
            }
            if n > MAX_WIDE_PATH {
                return Err("path is too long".into());
            }
            buf.resize(n + 1, 0);
        }
    }

    struct FindHandle(HANDLE);

    impl Drop for FindHandle {
        fn drop(&mut self) {
            // SAFETY: a valid search handle, closed exactly once.
            unsafe { FindClose(self.0) };
        }
    }

    /// What identifies an open file, and how many names it has.
    #[derive(Clone, Copy, PartialEq, Eq)]
    struct FileId {
        volume: u32,
        index: (u32, u32),
        links: u32,
    }

    fn file_id(file: &File) -> Result<FileId, String> {
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: the handle is live and `info` is a live out-pointer.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Err(format!(
                "GetFileInformationByHandle: {}",
                io::Error::last_os_error()
            ));
        }
        Ok(FileId {
            volume: info.dwVolumeSerialNumber,
            index: (info.nFileIndexHigh, info.nFileIndexLow),
            links: info.nNumberOfLinks,
        })
    }

    /// Open whatever `path` names, links included, for a look at its attributes. That
    /// also works for files the user cannot read or that are open elsewhere.
    fn open_for_attributes(path: &str) -> io::Result<File> {
        OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
    }

    /// All names of `file`, which has the real path `final_path` and more than one
    /// hard link, so that a link outside the protected directories does not expose a
    /// file inside them. An error if the list may be incomplete.
    fn hard_link_paths(file: &File, id: FileId, final_path: &str) -> Result<Vec<String>, String> {
        let volume = local_volume(final_path)
            .ok_or("it has several hard links, which cannot be listed on a network share")?;
        let paths = list_hard_links(volume, final_path)?;

        // Win32 lists links by path, not by handle, and the path may have named another
        // file for a moment. The list is complete if it has as many names as the file
        // and each of them is this file.
        if paths.len() < id.links as usize {
            return Err(format!("only {} of {} hard links were listed", paths.len(), id.links));
        }
        for path in &paths {
            let link = open_for_attributes(path).map_err(|e| format!("hard link {path}: {e}"))?;
            if file_id(&link)? != id {
                return Err("its hard links changed during the check".into());
            }
        }
        if file_id(file)? != id || final_path_by_handle(file)? != final_path {
            return Err("it was moved or linked during the check".into());
        }
        Ok(paths)
    }

    fn list_hard_links(volume: &str, final_path: &str) -> Result<Vec<String>, String> {
        let wide: Vec<u16> = final_path.encode_utf16().chain(Some(0)).collect();
        let mut buf = vec![0u16; MAX_WIDE_PATH];
        let mut len = buf.len() as u32;
        // SAFETY: `wide` is NUL-terminated and `buf` is writable for `len` units.
        let raw = unsafe { FindFirstFileNameW(wide.as_ptr(), 0, &mut len, buf.as_mut_ptr()) };
        if raw == INVALID_HANDLE_VALUE {
            return Err(format!("FindFirstFileNameW: {}", io::Error::last_os_error()));
        }
        let search = FindHandle(raw);
        let mut paths = Vec::new();
        loop {
            let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            let link = String::from_utf16(&buf[..end])
                .map_err(|_| "a hard link name is not valid Unicode".to_string())?;
            // Names come back relative to the volume, with a leading `\`.
            paths.push(format!("{volume}{link}"));

            len = buf.len() as u32;
            // SAFETY: the search handle is open and `buf` is writable for `len` units.
            if unsafe { FindNextFileNameW(search.0, &mut len, buf.as_mut_ptr()) } == 0 {
                let e = io::Error::last_os_error();
                return match e.raw_os_error().map(|c| c as u32) {
                    Some(ERROR_HANDLE_EOF) => Ok(paths),
                    Some(ERROR_MORE_DATA) => Err("a hard link name is too long".into()),
                    _ => Err(format!("FindNextFileNameW: {e}")),
                };
            }
        }
    }

    /// Protected directories as configured and with links resolved. A directory
    /// that does not exist yet is resolved through its closest existing ancestor.
    fn protected_strings(protected_dirs: &[PathBuf]) -> Result<Vec<String>, String> {
        let to_string = |p: &Path| {
            p.to_str()
                .map(str::to_string)
                .ok_or_else(|| "a protected Zenith directory is not valid Unicode".to_string())
        };
        let mut out = Vec::with_capacity(protected_dirs.len() * 2);
        for dir in protected_dirs {
            out.push(to_string(dir)?);
            let resolved = dir.ancestors().find_map(|anc| {
                let real = std::fs::canonicalize(anc).ok()?;
                Some(real.join(dir.strip_prefix(anc).ok()?))
            });
            if let Some(resolved) = resolved {
                out.push(to_string(&resolved)?);
            }
        }
        Ok(out)
    }

    fn verify_handle(
        file: &File,
        protected_dirs: &[PathBuf],
        what: &str,
        is_denied: fn(&str, &[&str]) -> bool,
        check_links: bool,
    ) -> Result<(), String> {
        if protected_dirs.is_empty() {
            return Ok(());
        }
        let unverifiable = |e: String| {
            format!("access denied: cannot verify {what} is outside protected Zenith storage ({e})")
        };
        let dirs = protected_strings(protected_dirs).map_err(unverifiable)?;
        let dirs: Vec<&str> = dirs.iter().map(String::as_str).collect();
        let id = file_id(file).map_err(unverifiable)?;
        let path = final_path_by_handle(file).map_err(unverifiable)?;
        let mut denied = is_denied(&path, &dirs);
        if !denied && check_links && id.links > 1 {
            denied = hard_link_paths(file, id, &path)
                .map_err(unverifiable)?
                .iter()
                .any(|link| is_denied(link, &dirs));
        }
        if denied {
            return Err(format!("access denied: {what} belongs to protected Zenith storage"));
        }
        Ok(())
    }

    /// Check an open handle before a guest gets it. Any query that fails counts as
    /// protected.
    ///
    /// * File (`is_dir` false): neither its real path nor any other hard link to it
    ///   may be in protected storage.
    /// * Directory: it may neither be in protected storage nor contain it, since a
    ///   guest can open everything below.
    pub(crate) fn verify_handle_not_protected(
        handle: &File,
        is_dir: bool,
        protected_dirs: &[PathBuf],
    ) -> Result<(), String> {
        if is_dir {
            let what = "directory (or one below it)";
            verify_handle(handle, protected_dirs, what, is_windows_path_protected_or_ancestor, false)
        } else {
            verify_handle(handle, protected_dirs, "file", is_windows_path_under_protected, true)
        }
    }

    /// Like [`verify_handle_not_protected`], but allows directories that contain
    /// protected storage, such as the home directory. Only for directories the host
    /// itself works in, never for one that a guest gets.
    pub(crate) fn verify_dir_handle_not_protected_windows(
        dir: &File,
        protected_dirs: &[PathBuf],
    ) -> Result<(), String> {
        verify_handle(dir, protected_dirs, "directory", is_windows_path_under_protected, false)
    }

    fn open_dir_with(options: &mut OpenOptions, path: &Path) -> io::Result<File> {
        // Win32 opens directories only with this flag, and files as well.
        let dir = options.read(true).custom_flags(FILE_FLAG_BACKUP_SEMANTICS).open(path)?;
        if !dir.metadata()?.is_dir() {
            return Err(io::Error::new(io::ErrorKind::NotADirectory, "not a directory"));
        }
        Ok(dir)
    }

    pub(crate) fn open_dir_windows(path: &Path) -> io::Result<File> {
        open_dir_with(&mut OpenOptions::new(), path)
    }

    /// Open a directory so that nobody can move or delete it while the handle is open.
    pub(crate) fn pin_dir(path: &Path) -> io::Result<File> {
        open_dir_with(OpenOptions::new().share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE), path)
    }

    fn set_info(
        file: &File,
        class: FILE_INFO_BY_HANDLE_CLASS,
        info: *const c_void,
        len: usize,
    ) -> io::Result<()> {
        // SAFETY: the handle is live, and callers pass `len` readable bytes laid out as
        // `class` requires.
        if unsafe { SetFileInformationByHandle(file.as_raw_handle(), class, info, len as u32) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Rename the open `file` to the absolute path `target`, replacing what is there.
    fn rename_by_handle(file: &File, target: &str) -> io::Result<()> {
        // Not in windows-sys without another feature.
        const REPLACE_IF_EXISTS: u32 = 1;
        const POSIX_SEMANTICS: u32 = 2;

        let name: Vec<u16> = target.encode_utf16().collect();
        let name_bytes = size_of_val(name.as_slice());
        // The name follows the header in place; the struct has room for a final NUL.
        let len = size_of::<FILE_RENAME_INFO>() + name_bytes;
        let mut buf = vec![0u64; len.div_ceil(size_of::<u64>())];
        let info = buf.as_mut_ptr().cast::<FILE_RENAME_INFO>();
        let rename = |class, flags| {
            // SAFETY: `buf` is zeroed, aligned for the struct and holds `len` bytes: the
            // struct and, from `FileName` on, the whole name and a NUL.
            unsafe {
                (&raw mut (*info).Anonymous.Flags).write(flags);
                (&raw mut (*info).FileNameLength).write(name_bytes as u32);
                let dst = (&raw mut (*info).FileName).cast::<u16>();
                std::ptr::copy_nonoverlapping(name.as_ptr(), dst, name.len());
            }
            set_info(file, class, info.cast(), len)
        };

        // POSIX semantics, like `std::fs::rename`: an app can save over a file that it
        // still has open. Not all file systems and Windows versions have them. In the
        // older class, the same bytes mean `ReplaceIfExists`.
        match rename(FileRenameInfoEx, REPLACE_IF_EXISTS | POSIX_SEMANTICS) {
            Err(e)
                if matches!(
                    e.raw_os_error().map(|c| c as u32),
                    Some(ERROR_INVALID_FUNCTION | ERROR_INVALID_PARAMETER | ERROR_NOT_SUPPORTED)
                ) =>
            {
                rename(FileRenameInfo, REPLACE_IF_EXISTS)
            }
            done => done,
        }
    }

    /// Have the open `file` deleted once it is closed.
    fn delete_by_handle(file: &File) -> io::Result<()> {
        let info = FILE_DISPOSITION_INFO { DeleteFile: true };
        set_info(file, FileDispositionInfo, (&raw const info).cast(), size_of_val(&info))
    }

    /// Write `name` in `parent` through a temporary file and a rename.
    ///
    /// Win32 has no `openat` or `renameat`, so paths are used, but only below the real
    /// path of the verified directory, which stays pinned until the rename is done. The
    /// temporary file is open exclusively from its creation until then, and is renamed
    /// or deleted through that handle, so nobody can change or replace it meanwhile.
    /// `name` must be a valid child name.
    pub(crate) fn write_atomic_windows(
        parent: &Path,
        name: &str,
        data: &[u8],
        protected_dirs: &[PathBuf],
    ) -> Result<(), String> {
        let pinned = pin_dir(parent).map_err(|e| e.to_string())?;
        verify_dir_handle_not_protected_windows(&pinned, protected_dirs)?;
        let dir = final_path_by_handle(&pinned)?;

        let target = child_path(&dir, name);
        let suffix = zenith_keystore::fsutil::next_tmp_suffix();
        let tmp = child_path(&dir, &format!(".{name}.zenith-tmp-{suffix}"));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .access_mode(FILE_GENERIC_WRITE | DELETE)
            .share_mode(0)
            .open(&tmp)
            .map_err(|e| e.to_string())?;
        let result = write_and_publish(&mut file, &target, &dir, data, protected_dirs).map_err(|e| {
            match delete_by_handle(&file) {
                Ok(()) => e,
                Err(del) => format!("{e} (and cannot delete temporary file {tmp}: {del})"),
            }
        });
        drop(file);
        drop(pinned);
        result
    }

    fn write_and_publish(
        file: &mut File,
        target: &str,
        dir: &str,
        data: &[u8],
        protected_dirs: &[PathBuf],
    ) -> Result<(), String> {
        check_parent(file, dir).map_err(|e| e.to_string())?;
        verify_handle_not_protected(file, false, protected_dirs)?;
        file.write_all(data)
            .and_then(|()| file.sync_all())
            .map_err(|e| e.to_string())?;
        check_replaceable(target, dir, protected_dirs)?;
        rename_by_handle(file, target).map_err(|e| e.to_string())
    }

    /// Whether `target` is absent, or a file that may be replaced: not a link, and not
    /// (a hard link to) a protected file.
    fn check_replaceable(target: &str, dir: &str, protected_dirs: &[PathBuf]) -> Result<(), String> {
        let file = match open_for_attributes(target) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(format!("cannot check the existing file: {e}")),
        };
        // Symlinks and junctions are neither. Files that a filter driver provides
        // (OneDrive, deduplication) are reparse points too, but count as files.
        if !file.metadata().map_err(|e| e.to_string())?.is_file() {
            return Err("the target exists and is not a regular file".into());
        }
        check_parent(&file, dir).map_err(|e| e.to_string())?;
        verify_handle_not_protected(&file, false, protected_dirs)
    }

    /// The path of `name` in the directory with real path `dir`, which ends in `\` only for
    /// the root of a volume.
    fn child_path(dir: &str, name: &str) -> String {
        format!("{}\\{name}", dir.trim_end_matches('\\'))
    }

    /// Fail unless `file` is directly inside the directory with real path `dir`.
    fn check_parent(file: &File, dir: &str) -> io::Result<()> {
        let path = final_path_by_handle(file).map_err(io::Error::other)?;
        let parent = path.rsplit_once('\\').map(|(parent, _)| format!("{parent}\\"));
        let parent = parent.as_deref().and_then(normalize_windows_path);
        if parent.is_some() && parent == normalize_windows_path(dir) {
            return Ok(());
        }
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "file is not directly inside the directory",
        ))
    }

    /// Open `name` inside `dir` read-only, refusing symlinks and junctions; regular
    /// files only. Win32 has no `openat`, so the path is rebuilt from the directory
    /// handle and the opened file is checked to be in that directory.
    pub(crate) fn open_child_file_windows(dir: &File, name: &str) -> io::Result<File> {
        validate_windows_child(name)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let dir = final_path_by_handle(dir).map_err(io::Error::other)?;
        let path = child_path(&dir, name);

        // BACKUP_SEMANTICS lets directories open too, for the clearer error below.
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(&path)?;
        let meta = file.metadata()?;
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "is a symbolic link (refused)",
            ));
        }
        if !meta.is_file() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a regular file"));
        }
        check_parent(&file, &dir)?;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
            return Ok(file);
        }

        // Not a link, but a file whose contents a filter driver supplies (OneDrive,
        // deduplication). Its data is only readable through a normal open. That one
        // would follow a link swapped in meanwhile, hence the second check.
        let file = OpenOptions::new().read(true).open(&path)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a regular file"));
        }
        check_parent(&file, &dir)?;
        Ok(file)
    }

    /// The WASI error for a failed open: Wasmtime's own mapping, plus what that would
    /// report as a plain I/O error.
    fn error_code(e: io::Error) -> ErrorCode {
        match e.raw_os_error().map(|c| c as u32) {
            // A reparse point that no driver handles, such as a socket.
            Some(ERROR_CANT_ACCESS_FILE) => ErrorCode::Invalid,
            Some(ERROR_CANT_RESOLVE_FILENAME) => ErrorCode::Loop,
            Some(ERROR_FILENAME_EXCED_RANGE) => ErrorCode::NameTooLong,
            Some(ERROR_WRITE_PROTECT) => ErrorCode::ReadOnly,
            Some(ERROR_DISK_FULL) => ErrorCode::InsufficientSpace,
            Some(ERROR_USER_MAPPED_FILE) => ErrorCode::Busy,
            _ if e.kind() == io::ErrorKind::NotADirectory => ErrorCode::NotDirectory,
            _ => ErrorCode::from(e),
        }
    }

    /// Whether `file` is on a disk or network share, not a device, pipe or socket.
    fn is_on_disk(file: &File) -> bool {
        // SAFETY: the handle is live.
        unsafe { GetFileType(file.as_raw_handle()) == FILE_TYPE_DISK }
    }

    /// A directory on the way of [`open_at_sandboxed_windows`]. While this exists, nobody
    /// can move, delete or replace the directory, so `path` keeps naming it.
    struct PinnedDir {
        dir: File,
        /// The real path.
        path: String,
    }

    impl PinnedDir {
        /// Pin the directory that `base_dir` has open.
        fn base(base_dir: &File) -> Result<Self, ErrorCode> {
            let path = final_path_by_handle(base_dir).map_err(|_| ErrorCode::Access)?;
            let dir = pin_dir(Path::new(&path)).map_err(error_code)?;
            // Something else may have been at `path` by the time it was opened. If both
            // handles have that path now that it is pinned, they are one directory.
            let is_there = |file| final_path_by_handle(file).is_ok_and(|p| p == path);
            if !is_there(&dir) || !is_there(base_dir) {
                return Err(ErrorCode::Access);
            }
            Ok(Self { dir, path })
        }

        /// Pin the directory `name` in this one.
        fn enter(&self, name: &str) -> Result<Self, ErrorCode> {
            // This would follow a link swapped in since the caller looked, hence the check.
            let dir = pin_dir(Path::new(&child_path(&self.path, name))).map_err(error_code)?;
            check_parent(&dir, &self.path).map_err(|_| ErrorCode::Access)?;
            let path = final_path_by_handle(&dir).map_err(|_| ErrorCode::Access)?;
            Ok(Self { dir, path })
        }

        /// Open this directory for a guest, with a handle that does not pin it.
        fn open_for_guest(&self, protected_dirs: &[PathBuf]) -> Result<File, ErrorCode> {
            let dir = open_dir_windows(Path::new(&self.path)).map_err(error_code)?;
            let is_this = final_path_by_handle(&dir).is_ok_and(|p| p == self.path);
            if !is_this || !is_on_disk(&dir) {
                return Err(ErrorCode::Access);
            }
            verify_handle_not_protected(&dir, true, protected_dirs)
                .map_err(|_| ErrorCode::Access)?;
            Ok(dir)
        }

        /// Open the regular file `name` in this directory for a guest, never through a link
        /// and never truncating it. `options` say whether to read and write.
        fn open_file_for_guest(
            &self,
            name: &str,
            options: &OpenOptions,
            create: bool,
            exclusive: bool,
            protected_dirs: &[PathBuf],
        ) -> Result<File, ErrorCode> {
            if create {
                // Checking the file alone would be too late: it would exist by then.
                verify_dir_handle_not_protected_windows(&self.dir, protected_dirs)
                    .map_err(|_| ErrorCode::Access)?;
            }
            let path = child_path(&self.path, name);
            let mut file = options
                .clone()
                .create(create && !exclusive)
                .create_new(create && exclusive)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&path)
                .map_err(error_code)?;
            let meta = self.check_regular_file(&file)?;
            if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                // Contents from a filter driver, as in `open_child_file_windows`.
                file = options.open(&path).map_err(error_code)?;
                self.check_regular_file(&file)?;
            }
            verify_handle_not_protected(&file, false, protected_dirs)
                .map_err(|_| ErrorCode::Access)?;
            Ok(file)
        }

        /// Fail unless `file` is a regular file directly in this directory.
        fn check_regular_file(&self, file: &File) -> Result<Metadata, ErrorCode> {
            if !is_on_disk(file) {
                return Err(ErrorCode::Invalid);
            }
            let meta = file.metadata().map_err(error_code)?;
            if meta.file_type().is_symlink() {
                return Err(ErrorCode::Loop);
            }
            if meta.is_dir() {
                return Err(ErrorCode::IsDirectory);
            }
            if !meta.is_file() {
                return Err(ErrorCode::Invalid);
            }
            check_parent(file, &self.path).map_err(|_| ErrorCode::Access)?;
            Ok(meta)
        }
    }

    /// What `path` names, links not followed, or `None` if there is nothing.
    fn entry_type(path: &str) -> Result<Option<FileType>, ErrorCode> {
        match open_for_attributes(path).and_then(|entry| entry.metadata()) {
            Ok(meta) => Ok(Some(meta.file_type())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(error_code(e)),
        }
    }

    /// The target of the symlink or junction `name` in `dir`, or `None` if that is not a
    /// link or absent. `name` must be a valid child name.
    pub(crate) fn read_child_link_windows(
        dir: &File,
        name: &str,
    ) -> Result<Option<String>, ErrorCode> {
        let child = child_path(&final_path_by_handle(dir).map_err(|_| ErrorCode::Access)?, name);
        if !entry_type(&child)?.is_some_and(|t| t.is_symlink()) {
            return Ok(None);
        }
        let target = std::fs::read_link(&child).map_err(error_code)?;
        target.to_str().map(|t| Some(t.to_string())).ok_or(ErrorCode::IllegalByteSequence)
    }

    /// `open_at_sandboxed` on Windows, with the same results as `open_at_sandboxed_unix`.
    ///
    /// Win32 has no `openat`, so this walks `path` one segment at a time, by the real path
    /// of a directory that stays pinned meanwhile. Win32 itself never follows a link here:
    /// relative targets are walked like the rest of the path, others are refused, and that
    /// includes every junction. What a guest gets is checked through its open handle, and
    /// only then truncated.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open_at_sandboxed_windows(
        base_dir: &File,
        path: &str,
        path_flags: PathFlags,
        open_flags: OpenFlags,
        flags: DescriptorFlags,
        perms: FsPerms,
        open_mode: OpenMode,
        allow_subdirs: bool,
        protected_dirs: &[PathBuf],
    ) -> Result<Descriptor, ErrorCode> {
        const MAX_LINKS: usize = 40;

        let (segments, mut implies_dir) = split_relative_path(path)?;
        let mut segments = VecDeque::from(segments);
        implies_dir |= open_flags.contains(OpenFlags::DIRECTORY);

        let create = open_flags.contains(OpenFlags::CREATE);
        let exclusive = open_flags.contains(OpenFlags::EXCLUSIVE);
        let truncate = open_flags.contains(OpenFlags::TRUNCATE);
        let write = flags.contains(DescriptorFlags::WRITE);
        let read = flags.contains(DescriptorFlags::READ) || !write;
        let modifies = create || truncate || write;

        let mut cur = PinnedDir::base(base_dir)?;
        let mut above: Vec<PinnedDir> = Vec::new();
        let mut links = 0usize;

        while let Some(segment) = segments.pop_front() {
            let is_last = segments.is_empty();
            if segment == "." || segment == ".." {
                if segment == ".." {
                    cur = above.pop().ok_or(ErrorCode::NotPermitted)?;
                }
                if !is_last {
                    continue;
                }
                if modifies || exclusive {
                    return Err(ErrorCode::IsDirectory);
                }
                let dir = cur.open_for_guest(protected_dirs)?;
                return Ok(dir_descriptor(dir, perms, open_mode));
            }
            // A name that something follows, or that must be a directory, is a way into a
            // subdirectory. Refused before looking, so the error does not tell if it
            // exists. Links get here again with their target's segments.
            if !allow_subdirs && (!is_last || implies_dir) {
                return Err(ErrorCode::NotPermitted);
            }
            if is_last && implies_dir && (modifies || exclusive) {
                return Err(ErrorCode::NotDirectory);
            }

            let child = child_path(&cur.path, &segment);
            let entry = entry_type(&child)?;
            if is_last && create && exclusive && entry.is_some() {
                return Err(ErrorCode::Exist);
            }
            if entry.is_some_and(|t| t.is_symlink()) {
                if is_last && !path_flags.contains(PathFlags::SYMLINK_FOLLOW) {
                    return Err(if implies_dir { ErrorCode::NotDirectory } else { ErrorCode::Loop });
                }
                links += 1;
                if links > MAX_LINKS {
                    return Err(ErrorCode::Loop);
                }
                let target = std::fs::read_link(&child).map_err(error_code)?;
                let target = target.to_str().ok_or(ErrorCode::IllegalByteSequence)?;
                let (target, target_implies_dir) = split_relative_path(target)?;
                implies_dir |= is_last && target_implies_dir;
                for s in target.into_iter().rev() {
                    segments.push_front(s);
                }
                continue;
            }

            let is_dir = entry.is_some_and(|t| t.is_dir());
            if !is_last {
                match entry {
                    None => return Err(ErrorCode::NoEntry),
                    Some(_) if !is_dir => return Err(ErrorCode::NotDirectory),
                    Some(_) => {}
                }
                let next = cur.enter(&segment)?;
                above.push(std::mem::replace(&mut cur, next));
                continue;
            }
            if is_dir {
                if modifies {
                    return Err(ErrorCode::IsDirectory);
                }
                if !allow_subdirs {
                    return Err(ErrorCode::NotPermitted);
                }
                let dir = cur.enter(&segment)?.open_for_guest(protected_dirs)?;
                return Ok(dir_descriptor(dir, perms, open_mode));
            }
            if entry.is_none() && !create {
                return Err(ErrorCode::NoEntry);
            }
            if implies_dir {
                return Err(ErrorCode::NotDirectory);
            }
            let mut options = OpenOptions::new();
            options.read(read).write(modifies);
            let file =
                cur.open_file_for_guest(&segment, &options, create, exclusive, protected_dirs)?;
            if truncate {
                file.set_len(0).map_err(error_code)?;
            }
            return Ok(file_descriptor(file, perms, open_mode));
        }
        Err(ErrorCode::NoEntry)
    }

    pub(crate) fn list_dir_windows(
        dir: &File,
        max_entries: usize,
        max_bytes: usize,
        budget: &Arc<ReadBudget>,
        agg_cap: u64,
    ) -> Result<(Vec<String>, ReadReservation), String> {
        let path = final_path_by_handle(dir)?;
        let entries = std::fs::read_dir(&path).map_err(|e| format!("open: {e}"))?;
        collect_entry_names(
            entries.map(|entry| entry.map(|e| e.file_name())),
            max_entries,
            max_bytes,
            budget,
            agg_cap,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DATA: &str = r"C:\Users\me\AppData\Local\zenith";

    fn under(path: &str) -> bool {
        is_windows_path_under_protected(path, &[DATA])
    }

    fn under_or_ancestor(path: &str) -> bool {
        is_windows_path_protected_or_ancestor(path, &[DATA])
    }

    #[test]
    fn child_names_that_are_plain_files_are_accepted() {
        for ok in [
            "a", "photo.png", "my photo (1).jpeg", ".hidden", "a.b.c", "日本語.txt", "CONSOLE",
            "com", "com0", "com10", "COM1x.txt", "null", "auxiliary.txt", "lpt", "x.con", "a..b",
            "caf\u{e9}", "\u{b9}",
        ] {
            assert_eq!(validate_windows_child(ok), Ok(()), "{ok:?}");
        }
    }

    #[test]
    fn child_names_with_special_meaning_are_rejected() {
        for bad in [
            "", ".", "..", "...", "a\0b", "a/b", r"a\b", "/a", r"\a", "C:", "C:a", "a:stream",
            "a::$DATA", "a*", "a?", "a\"b", "<a", "a>", "a|b", "a\nb", "a\tb", "\u{1}", "\u{1f}",
            "a.", "a ", "a. .", "photo.png.", " ",
        ] {
            assert!(validate_windows_child(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn child_names_that_are_devices_are_rejected() {
        let mut devices: Vec<String> =
            ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"].map(String::from).into();
        for port in ["COM", "LPT"] {
            devices.extend("123456789\u{b9}\u{b2}\u{b3}".chars().map(|d| format!("{port}{d}")));
        }
        for dev in &devices {
            for name in [
                dev.clone(),
                dev.to_ascii_lowercase(),
                format!("{dev}.txt"),
                format!("{dev}.tar.gz"),
                format!("{dev}."),
                format!("{dev} .txt"),
            ] {
                assert!(validate_windows_child(&name).is_err(), "{name:?}");
            }
        }
        assert!(validate_windows_child("Aux.").is_err());
        assert!(validate_windows_child("com1.tar.gz").is_err());
    }

    #[test]
    fn relative_paths_split_into_segments() {
        for (path, segments, implies_dir) in [
            ("a", &["a"][..], false),
            (r"a/b\c.txt", &["a", "b", "c.txt"], false),
            ("a//b", &["a", "b"], false),
            ("./a/../b", &[".", "a", "..", "b"], false),
            ("a/", &["a"], true),
            (r"a\", &["a"], true),
            ("a/.", &["a", "."], true),
            (r"a\..", &["a", ".."], true),
            (".", &["."], true),
            ("..", &[".."], true),
            ("..a", &["..a"], false),
        ] {
            let (got, got_implies_dir) = split_relative_path(path).unwrap();
            assert_eq!(got, segments, "{path}");
            assert_eq!(got_implies_dir, implies_dir, "{path}");
        }
    }

    #[test]
    fn paths_that_are_not_relative_names_do_not_split() {
        assert!(matches!(split_relative_path(""), Err(ErrorCode::NoEntry)));
        for path in [
            "/", "/a", r"\", r"\a", r"\\server\share\a", r"\\?\C:\a", r"\\.\pipe\x", r"\??\C:\a", "C:",
            r"C:\a", "c:/a", "C:a", "a:stream",
        ] {
            assert!(matches!(split_relative_path(path), Err(ErrorCode::NotPermitted)), "{path}");
        }
        for path in [
            "a\0", "/a\0", "ab:stream", "file.txt:stream", "file.txt::$DATA", "::$DATA",
            "sub/file.txt:stream", "sub/C:/a", "NUL", "sub/con.txt", "a.", "a /b", ".../a", "a*",
            "a?b/..",
        ] {
            assert!(matches!(split_relative_path(path), Err(ErrorCode::Invalid)), "{path:?}");
        }
    }

    /// How a `scoped` app may name something, in Windows spelling.
    #[test]
    fn only_direct_entries_can_be_named_without_subdirectory_access() {
        let entry = |path: &str| {
            let (segments, implies_dir) = split_relative_path(path)?;
            crate::host_fs::direct_entry(segments, implies_dir)
        };
        for (path, name) in [
            ("a.txt", "a.txt"), (r".\a.txt", "a.txt"), ("././a.txt", "a.txt"), ("sub", "sub"),
            (".", "."), (r".\", "."), ("./.", "."), ("..a", "..a"),
        ] {
            assert_eq!(entry(path).ok().as_deref(), Some(name), "{path}");
        }
        for path in [
            r"sub\a.txt", "sub/a.txt", r"sub\", r".\sub\", r"sub\.", r"sub\..", r"sub\..\a.txt", "..",
            r"..\a.txt", r".\..", r"C:\a.txt", r"\a.txt", r"\\server\share\a.txt",
        ] {
            assert!(matches!(entry(path), Err(ErrorCode::NotPermitted)), "{path}");
        }
    }

    #[test]
    fn normalizes_drive_verbatim_and_unc_paths() {
        for (raw, want) in [
            (r"C:\", r"c:\"),
            (r"C:\Foo\Bar", r"c:\foo\bar"),
            (r"c:/Foo//bar/", r"c:\foo\bar"),
            (r"C:\a\.\b\..\c\", r"c:\a\c"),
            (r"C:\..\..\a", r"c:\a"),
            (r"C:\a\..", r"c:\"),
            (r"\\?\C:\Foo", r"c:\foo"),
            ("//?/C:/Foo", r"c:\foo"),
            (r"\\Server\Share", r"\\server\share"),
            (r"\\Server\Share\", r"\\server\share"),
            (r"\\server\share\a\..\..\..\b", r"\\server\share\b"),
            ("//server/share/A", r"\\server\share\a"),
            (r"\\?\UNC\Server\Share\A", r"\\server\share\a"),
            (r"\\?\unc\server\share", r"\\server\share"),
            // Win32 opens `zenith` for both of these.
            (r"C:\zenith.\keys", r"c:\zenith\keys"),
            (r"C:\zenith \keys. .", r"c:\zenith\keys"),
            (r"C:\JÜRGEN", r"c:\jürgen"),
        ] {
            assert_eq!(normalize_windows_path(raw).as_deref(), Some(want), "{raw}");
        }
    }

    #[test]
    fn refuses_to_normalize_anything_else() {
        for raw in [
            "", "foo", r"foo\bar", r"\foo", "C:", "C:foo", r"\\.\C:\foo", r"\\.\PhysicalDrive0",
            "//./pipe/x", r"\??\C:\foo", r"\\?\C:", r"\\?\C:foo", r"\\?\GLOBALROOT\Device\x",
            r"\\?\Volume{00000000-0000-0000-0000-000000000000}\a", r"\\", r"\\server",
            r"\\server\", r"\\?\UNC\server", r"\\?\UNC\", r"1:\a", r"CC:\a", "C:\\a\0b",
            r"C:\a:stream", r"C:\zenith::$INDEX_ALLOCATION\keys", "/home/me",
        ] {
            assert_eq!(normalize_windows_path(raw), None, "{raw:?}");
        }
    }

    #[test]
    fn paths_inside_protected_dirs_match_in_every_spelling() {
        for path in [
            DATA,
            r"C:\Users\me\AppData\Local\zenith\",
            r"C:\Users\me\AppData\Local\ZENITH\keys\cache.hmac",
            r"\\?\c:\users\me\appdata\local\zenith\apps",
            "c:/users/ME/appdata/local/zenith/apps",
            r"C:\Users\me\AppData\Local\other\..\zenith\keys",
            r"C:\Users\me\AppData\Local\zenith.\keys",
            r"C:\Users\me\AppData\Local\zenith \keys",
            r"\\localhost\C$\Users\me\AppData\Local\zenith\keys",
            r"\\?\UNC\127.0.0.1\c$\users\me\appdata\local\zenith",
        ] {
            assert!(under(path), "{path}");
            assert!(under_or_ancestor(path), "{path}");
        }
    }

    #[test]
    fn neighbours_and_unrelated_paths_do_not_match() {
        for path in [
            r"C:\Users\me\AppData\Local\zenith-other",
            r"C:\Users\me\AppData\Local\zenith-other\keys",
            r"C:\Users\me\AppData\Local\photo",
            r"C:\Users\me\AppData\Local\zenith\..\x",
            r"D:\Users\me\AppData\Local\zenith",
            r"C:\Users\me\Pictures\a.png",
            r"\\server\share\zenith",
            r"\\server\d$\Users\me\AppData\Local\zenith",
        ] {
            assert!(!under(path), "{path}");
            assert!(!under_or_ancestor(path), "{path}");
        }
    }

    #[test]
    fn ancestors_match_only_the_ancestor_check() {
        for path in [
            r"C:\",
            "c:/",
            r"C:\Users",
            r"C:\Users\me",
            r"\\?\C:\USERS\ME\AppData",
            r"C:\Users\me\AppData\Local",
            r"C:\Users\me\AppData\Local\",
            r"\\localhost\c$",
        ] {
            assert!(!under(path), "{path}");
            assert!(under_or_ancestor(path), "{path}");
        }
        assert!(!under_or_ancestor(r"C:\Users\m"));
        assert!(!under_or_ancestor(r"D:\"));
    }

    #[test]
    fn unc_and_multiple_protected_dirs() {
        let dirs = [r"D:\cache", r"\\nas\home\zenith"];
        assert!(is_windows_path_under_protected(r"\\?\UNC\NAS\Home\Zenith\keys", &dirs));
        assert!(is_windows_path_under_protected(r"d:\CACHE\aot", &dirs));
        assert!(!is_windows_path_under_protected(r"\\nas\home\zenith2", &dirs));
        assert!(is_windows_path_protected_or_ancestor(r"\\nas\home", &dirs));
        assert!(!is_windows_path_protected_or_ancestor(r"\\nas\homes", &dirs));
        // A drive root protects the whole drive.
        assert!(is_windows_path_under_protected(r"E:\x", &[r"E:\"]));
    }

    #[test]
    fn unparsable_absolute_paths_fail_closed() {
        for path in [
            r"\\.\C:\Users\me\AppData\Local\zenith",
            r"\\?\Volume{00000000-0000-0000-0000-000000000000}\Users",
            r"\??\C:\Users",
            r"C:\Users\me\AppData\Local\zenith::$INDEX_ALLOCATION\keys",
            "C:zenith",
        ] {
            assert!(under(path), "{path}");
            assert!(under_or_ancestor(path), "{path}");
            assert!(!is_windows_path_under_protected(path, &[]), "{path}");
        }
        // Plain relative paths are checked by the caller once resolved.
        assert!(!under(r"zenith\keys"));
        // Nothing can be verified against a protected dir that cannot be parsed.
        assert!(is_windows_path_under_protected(r"C:\x", &[r"\\.\C:\zenith"]));
    }

    #[test]
    fn only_local_drives_have_a_volume_to_list_links_on() {
        assert_eq!(local_volume(r"\\?\C:\a\b"), Some(r"\\?\C:"));
        for path in [
            r"\\?\UNC\server\share\a", r"\\server\share\a", r"C:\a", r"\\?\", "",
            r"\\?\Volume{00000000-0000-0000-0000-000000000000}\a", r"\\?\é:\a",
        ] {
            assert_eq!(local_volume(path), None, "{path}");
        }
    }

    #[test]
    fn listing_is_sorted_and_accounted() {
        let budget = Arc::new(ReadBudget::with_cap(1 << 20));
        let entries = |names: &[&str]| {
            names.iter().map(|n| Ok(OsString::from(n))).collect::<Vec<io::Result<OsString>>>()
        };
        let each = size_of::<String>() + 1;

        let (names, reservation) =
            collect_entry_names(entries(&["b", "a", "C"]).into_iter(), 3, 3 * each, &budget, 1 << 20)
                .unwrap();
        assert_eq!(names, ["C", "a", "b"]);
        assert_eq!(reservation.bytes(), 3 * each as u64);
        drop(reservation);
        assert_eq!(budget.reserved(), 0);

        let run = |max_entries, max_bytes, agg_cap| {
            collect_entry_names(
                entries(&["a", "b", "c"]).into_iter(),
                max_entries,
                max_bytes,
                &budget,
                agg_cap,
            )
            .map(|(names, _)| names.len())
        };
        assert!(run(2, 1 << 20, 1 << 20).unwrap_err().contains("entry limit"));
        assert!(run(3, 3 * each - 1, 1 << 20).unwrap_err().contains("byte limit"));
        assert!(run(3, 1 << 20, 3 * each as u64 - 1).unwrap_err().contains("aggregate"));
        assert_eq!(budget.reserved(), 0);

        // A read error keeps what was read so far.
        let broken = vec![Ok(OsString::from("a")), Err(io::Error::other("disk")), Ok("b".into())];
        let (names, _r) =
            collect_entry_names(broken.into_iter(), 9, 1 << 20, &budget, 1 << 20).unwrap();
        assert_eq!(names, ["a"]);
    }

    #[cfg(windows)]
    mod on_windows {
        use std::fs::{self, File};
        use std::path::{Path, PathBuf};

        use wasmtime_wasi::p3::bindings::filesystem::types::{
            Descriptor, DescriptorFlags, OpenFlags, PathFlags,
        };
        use wasmtime_wasi::{FsPerms, OpenMode};

        use super::*;

        struct Tmp(PathBuf);

        impl Tmp {
            fn new(name: &str) -> Self {
                let dir = std::env::temp_dir()
                    .join(format!("zenith-hostfs-win-{name}-{}", std::process::id()));
                let _ = fs::remove_dir_all(&dir);
                fs::create_dir_all(&dir).unwrap();
                Self(dir)
            }
        }

        impl Drop for Tmp {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        fn open_dir(path: &Path) -> File {
            open_dir_windows(path).unwrap()
        }

        fn names(dir: &Path) -> Vec<String> {
            let mut names: Vec<String> = fs::read_dir(dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        }

        #[test]
        fn only_directories_open_as_directories() {
            let t = Tmp::new("opendir");
            fs::write(t.0.join("a"), b"a").unwrap();
            open_dir_windows(&t.0).unwrap();
            assert!(open_dir_windows(&t.0.join("a")).is_err());
            assert!(open_dir_windows(&t.0.join("missing")).is_err());
        }

        #[test]
        fn atomic_write_creates_and_replaces_but_spares_protected_files() {
            let t = Tmp::new("atomic");
            let data = t.0.join("zenith");
            fs::create_dir(&data).unwrap();
            fs::write(data.join("key"), b"k").unwrap();
            let dirs = [data.clone()];
            let write = |dir: &Path, name: &str, bytes| write_atomic_windows(dir, name, bytes, &dirs);

            // `t` contains protected storage, but is not in it.
            write(&t.0, "a.txt", b"one").unwrap();
            write(&t.0, "a.txt", b"two").unwrap();
            assert_eq!(fs::read(t.0.join("a.txt")).unwrap(), b"two");

            assert!(write(&data, "new", b"x").is_err());
            assert!(write(&t.0.join("missing"), "a", b"x").is_err());
            assert!(write(&t.0.join("a.txt"), "a", b"x").is_err(), "not a directory");
            assert!(write(&t.0, "zenith", b"x").is_err(), "the target is a directory");
            fs::hard_link(data.join("key"), t.0.join("link")).unwrap();
            assert!(write(&t.0, "link", b"x").is_err());

            assert_eq!(fs::read(data.join("key")).unwrap(), b"k");
            assert_eq!(names(&data), ["key"]);
            assert_eq!(names(&t.0), ["a.txt", "link", "zenith"], "no temporary files left");
        }

        /// Fails under Wine, which cannot list hard links.
        #[test]
        fn hard_links_are_allowed_unless_one_is_protected_or_they_cannot_be_listed() {
            let t = Tmp::new("links");
            let data = t.0.join("zenith");
            fs::create_dir(&data).unwrap();
            let (a, b) = (t.0.join("a"), t.0.join("b"));
            fs::write(&a, b"a").unwrap();
            fs::hard_link(&a, &b).unwrap();
            let dirs = [data.clone()];
            let check = |path: &Path| {
                verify_handle_not_protected(&File::open(path).unwrap(), false, &dirs)
            };
            check(&a).unwrap();
            check(&b).unwrap();

            // The same file through the drive's administrative share, if there is one.
            let real = fs::canonicalize(&a).unwrap().to_str().unwrap().replacen(r"\\?\", "", 1);
            let share = PathBuf::from(format!(r"\\localhost\{}", real.replacen(':', "$", 1)));
            if share.exists() {
                assert!(check(&share).unwrap_err().contains("network share"));
            }

            fs::hard_link(&a, data.join("c")).unwrap();
            assert!(check(&a).unwrap_err().contains("belongs to protected"));
        }

        /// Fails under Wine, which does not replace open files (nor with `fs::rename`).
        #[test]
        fn atomic_write_replaces_a_file_that_is_open() {
            let t = Tmp::new("open");
            let path = t.0.join("a.txt");
            fs::write(&path, b"old").unwrap();
            let open = File::open(&path).unwrap();
            write_atomic_windows(&t.0, "a.txt", b"new", &[]).unwrap();
            assert_eq!(fs::read(&path).unwrap(), b"new");
            assert_eq!(io::read_to_string(open).unwrap(), "old");
            assert_eq!(names(&t.0), ["a.txt"]);
        }

        #[test]
        fn a_pinned_directory_cannot_be_moved() {
            let t = Tmp::new("pin");
            let (dir, moved) = (t.0.join("d"), t.0.join("moved"));
            fs::create_dir(&dir).unwrap();
            let pinned = pin_dir(&dir).unwrap();
            assert!(fs::rename(&dir, &moved).is_err());
            fs::write(dir.join("a"), b"a").unwrap();
            fs::rename(dir.join("a"), dir.join("b")).unwrap();
            drop(pinned);
            fs::rename(&dir, &moved).unwrap();
        }

        #[test]
        fn handles_are_checked_against_protected_dirs() {
            let t = Tmp::new("verify");
            let data = t.0.join("zenith");
            let other = t.0.join("zenith-other");
            fs::create_dir_all(data.join("keys")).unwrap();
            fs::create_dir_all(&other).unwrap();
            fs::write(data.join("keys/cache.hmac"), b"k").unwrap();
            fs::write(other.join("a.txt"), b"a").unwrap();
            let dirs = [data.clone()];

            let key = File::open(data.join("KEYS/Cache.hmac")).unwrap();
            assert!(verify_handle_not_protected(&key, false, &dirs).is_err());
            assert!(verify_handle_not_protected(&key, false, &[]).is_ok());
            let plain = File::open(other.join("a.txt")).unwrap();
            verify_handle_not_protected(&plain, false, &dirs).unwrap();

            let keys = open_dir(&data.join("keys"));
            assert!(verify_dir_handle_not_protected_windows(&keys, &dirs).is_err());
            let parent = open_dir(&t.0);
            verify_dir_handle_not_protected_windows(&parent, &dirs).unwrap();
            assert!(verify_handle_not_protected(&parent, true, &dirs).is_err());
            let sibling = open_dir(&other);
            verify_handle_not_protected(&sibling, true, &dirs).unwrap();

            // A hard link outside must not expose the key.
            let link = other.join("link");
            fs::hard_link(data.join("keys/cache.hmac"), &link).unwrap();
            let linked = File::open(&link).unwrap();
            assert!(verify_handle_not_protected(&linked, false, &dirs).is_err());
        }

        fn open_at(
            base: &File,
            path: &str,
            path_flags: PathFlags,
            open_flags: OpenFlags,
            flags: DescriptorFlags,
            protected_dirs: &[PathBuf],
        ) -> Result<Descriptor, ErrorCode> {
            let mode = OpenMode::READ | OpenMode::WRITE;
            let perms = FsPerms::ReadWrite;
            open_at_sandboxed_windows(
                base, path, path_flags, open_flags, flags, perms, mode, true, protected_dirs,
            )
        }

        /// Read `path` as an app with the `scoped` profile does.
        fn scoped_read_at(base: &File, path: &str) -> Result<String, ErrorCode> {
            let (follow, none) = (PathFlags::SYMLINK_FOLLOW, OpenFlags::empty());
            let (read, mode) = (DescriptorFlags::READ, OpenMode::READ);
            let perms = FsPerms::ReadOnly;
            match open_at_sandboxed_windows(
                base, path, follow, none, read, perms, mode, false, &[],
            )? {
                Descriptor::File(f) => Ok(io::read_to_string(&*f.file).unwrap()),
                Descriptor::Dir(_) => Ok("<dir>".into()),
            }
        }

        fn read_at(base: &File, path: &str) -> Result<String, ErrorCode> {
            let (follow, none) = (PathFlags::SYMLINK_FOLLOW, OpenFlags::empty());
            match open_at(base, path, follow, none, DescriptorFlags::READ, &[])? {
                Descriptor::File(f) => Ok(io::read_to_string(&*f.file).unwrap()),
                Descriptor::Dir(_) => Ok("<dir>".into()),
            }
        }

        /// Whether links can be made here. That needs Developer Mode or elevation, which CI
        /// has: a test must not pass there without testing anything.
        fn made(link: io::Result<()>) -> bool {
            if let Err(e) = &link {
                assert!(std::env::var_os("CI").is_none(), "cannot create a link: {e}");
                eprintln!("skipped: cannot create a link: {e}");
            }
            link.is_ok()
        }

        #[test]
        fn open_at_takes_windows_paths_but_only_relative_ones() {
            let t = Tmp::new("at-paths");
            fs::create_dir(t.0.join("sub")).unwrap();
            fs::write(t.0.join("sub/a.txt"), b"a").unwrap();
            let base = open_dir(&t.0);
            for path in [r"sub\a.txt", r"sub/..\SUB\A.TXT", r".\sub\.\a.txt"] {
                assert_eq!(read_at(&base, path).unwrap(), "a", "{path}");
            }
            for path in ["sub\\", r"sub\.", r"sub\.."] {
                assert_eq!(read_at(&base, path).unwrap(), "<dir>", "{path}");
            }
            assert!(matches!(read_at(&base, r"sub\a.txt\"), Err(ErrorCode::NotDirectory)));

            let absolute = t.0.join(r"sub\a.txt");
            let real = fs::canonicalize(&absolute).unwrap();
            for path in [
                absolute.to_str().unwrap(), real.to_str().unwrap(), "C:", "C:sub", r"\sub\a.txt",
                r"\\localhost\C$", r"\\.\pipe\x", r"..\x", r"sub\..\..\x",
            ] {
                assert!(matches!(read_at(&base, path), Err(ErrorCode::NotPermitted)), "{path}");
            }
            for path in ["NUL", r"sub\con.txt", r"sub\a.txt:s", r"sub\a.txt::$DATA", r"sub.\a.txt"] {
                assert!(matches!(read_at(&base, path), Err(ErrorCode::Invalid)), "{path}");
                let (follow, create) = (PathFlags::SYMLINK_FOLLOW, OpenFlags::CREATE);
                let made = open_at(&base, path, follow, create, DescriptorFlags::WRITE, &[]);
                assert!(matches!(made, Err(ErrorCode::Invalid)), "create {path}");
            }
            assert_eq!(names(&t.0.join("sub")), ["a.txt"]);
        }

        #[test]
        fn scoped_open_at_opens_only_direct_siblings() {
            use std::os::windows::fs::{symlink_dir, symlink_file};

            let t = Tmp::new("at-scoped");
            fs::create_dir(t.0.join("sub")).unwrap();
            fs::write(t.0.join("sub/note.txt"), b"note").unwrap();
            fs::write(t.0.join("ok.txt"), b"ok").unwrap();
            let base = open_dir(&t.0);
            for path in ["ok.txt", r".\ok.txt", "./OK.TXT"] {
                assert_eq!(scoped_read_at(&base, path).unwrap(), "ok", "{path}");
            }
            for path in [".", r".\"] {
                assert_eq!(scoped_read_at(&base, path).unwrap(), "<dir>", "{path}");
            }
            for path in [
                "sub", r".\sub", "SUB", r"sub\", "sub/.", r"sub\note.txt", r"sub\..\ok.txt", r"sub\..",
                "..", r"missing\a", r"ok.txt\",
            ] {
                let opened = scoped_read_at(&base, path);
                assert!(matches!(opened, Err(ErrorCode::NotPermitted)), "{path}");
            }

            assert_eq!(read_child_link_windows(&base, "ok.txt").ok(), Some(None));
            assert_eq!(read_child_link_windows(&base, "missing").ok(), Some(None));
            if !made(symlink_file("ok.txt", t.0.join("to-sibling"))) {
                return;
            }
            symlink_file(r"sub\note.txt", t.0.join("to-nested")).unwrap();
            symlink_dir("sub", t.0.join("to-sub")).unwrap();
            assert_eq!(scoped_read_at(&base, "to-sibling").unwrap(), "ok");
            for path in ["to-nested", "to-sub", r"to-sub\note.txt"] {
                let opened = scoped_read_at(&base, path);
                assert!(matches!(opened, Err(ErrorCode::NotPermitted)), "{path}");
            }
            let target = read_child_link_windows(&base, "to-nested").ok().flatten();
            assert_eq!(target.as_deref(), Some(r"sub\note.txt"));
        }

        #[test]
        fn open_at_does_not_keep_directories_pinned() {
            let t = Tmp::new("at-unpinned");
            fs::create_dir_all(t.0.join("a/b")).unwrap();
            let base = open_dir(&t.0);
            let (follow, none) = (PathFlags::SYMLINK_FOLLOW, OpenFlags::empty());
            let dir = open_at(&base, "a/b", follow, none, DescriptorFlags::READ, &[]).unwrap();
            fs::rename(t.0.join("a/b"), t.0.join("a/c")).unwrap();
            drop(dir);
            assert!(matches!(read_at(&base, "a/b"), Err(ErrorCode::NoEntry)));
        }

        #[test]
        fn open_at_resolves_symlinks_only_below_the_base() {
            use std::os::windows::fs::{symlink_dir, symlink_file};

            let t = Tmp::new("at-links");
            let base_path = t.0.join("base");
            fs::create_dir_all(base_path.join("sub")).unwrap();
            fs::write(t.0.join("outside.txt"), b"outside").unwrap();
            fs::write(base_path.join("ok.txt"), b"ok").unwrap();
            fs::write(base_path.join("sub/note.txt"), b"note").unwrap();
            let file_link = |target: &str, name: &str| symlink_file(target, base_path.join(name));
            let dir_link = |target: &str, name: &str| symlink_dir(target, base_path.join(name));
            if !made(file_link(r"sub\note.txt", "file")) {
                return;
            }
            dir_link("sub", "dir").unwrap();
            file_link(r"..\ok.txt", r"sub\up").unwrap();
            file_link(r"..\outside.txt", "escape").unwrap();
            dir_link("..", "escape-dir").unwrap();
            file_link(t.0.join("outside.txt").to_str().unwrap(), "absolute").unwrap();
            file_link(base_path.join("ok.txt").to_str().unwrap(), "absolute-inside").unwrap();
            file_link("loop-b", "loop-a").unwrap();
            file_link("loop-a", "loop-b").unwrap();
            file_link("created.txt", "dangling").unwrap();
            file_link(r"..\created.txt", "dangling-escape").unwrap();
            let base = open_dir(&base_path);

            assert_eq!(read_at(&base, "file").unwrap(), "note");
            assert_eq!(read_at(&base, "dir").unwrap(), "<dir>");
            assert_eq!(read_at(&base, "dir/").unwrap(), "<dir>");
            assert_eq!(read_at(&base, "dir/note.txt").unwrap(), "note");
            assert_eq!(read_at(&base, "dir/up").unwrap(), "ok");
            for path in [
                "escape", "escape-dir", "escape-dir/outside.txt", "absolute", "absolute-inside",
                "dangling-escape",
            ] {
                assert!(matches!(read_at(&base, path), Err(ErrorCode::NotPermitted)), "{path}");
            }
            assert!(matches!(read_at(&base, "loop-a"), Err(ErrorCode::Loop)));
            assert!(matches!(read_at(&base, "loop-a/x"), Err(ErrorCode::Loop)));
            assert!(matches!(read_at(&base, "file/"), Err(ErrorCode::NotDirectory)));

            let rw = DescriptorFlags::READ | DescriptorFlags::WRITE;
            let (follow, stay) = (PathFlags::SYMLINK_FOLLOW, PathFlags::empty());
            let (create, truncate) = (OpenFlags::CREATE, OpenFlags::TRUNCATE);
            for (path, open_flags) in [("file", OpenFlags::empty()), ("file", truncate), ("dangling", create)] {
                let opened = open_at(&base, path, stay, open_flags, rw, &[]);
                assert!(matches!(opened, Err(ErrorCode::Loop)), "unfollowed {path}");
            }
            let opened = open_at(&base, "dir/up", stay, OpenFlags::empty(), rw, &[]);
            assert!(matches!(opened, Err(ErrorCode::Loop)));
            assert!(open_at(&base, "dir/note.txt", stay, OpenFlags::empty(), rw, &[]).is_ok());

            let exclusive = create | OpenFlags::EXCLUSIVE;
            let opened = open_at(&base, "dangling", follow, exclusive, rw, &[]);
            assert!(matches!(opened, Err(ErrorCode::Exist)));
            assert!(open_at(&base, "dangling-escape", follow, create, rw, &[]).is_err());
            assert!(!t.0.join("created.txt").exists() && !base_path.join("created.txt").exists());
            assert!(open_at(&base, "dangling", follow, create, rw, &[]).is_ok());
            assert!(base_path.join("created.txt").exists());

            // Truncates the target; the link stays a link.
            assert!(open_at(&base, "file", follow, truncate, rw, &[]).is_ok());
            assert_eq!(fs::read(base_path.join("sub/note.txt")).unwrap(), b"");
            assert!(fs::symlink_metadata(base_path.join("file")).unwrap().is_symlink());
            assert_eq!(fs::read(t.0.join("outside.txt")).unwrap(), b"outside");
        }

        /// The targets of junctions are always absolute.
        #[test]
        fn open_at_refuses_junctions() {
            let t = Tmp::new("at-junction");
            let base_path = t.0.join("base");
            fs::create_dir_all(base_path.join("sub")).unwrap();
            fs::write(base_path.join("sub/a.txt"), b"a").unwrap();
            let junction = base_path.join("junction");
            // Creating one needs no privilege, but std cannot do it yet.
            let mklink = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .args([&junction, &base_path.join("sub")])
                .output();
            let link = mklink.and_then(|out| match fs::symlink_metadata(&junction) {
                Ok(meta) if meta.is_symlink() => Ok(()),
                _ => Err(io::Error::other(String::from_utf8_lossy(&out.stderr).into_owned())),
            });
            if !made(link) {
                return;
            }
            let base = open_dir(&base_path);
            for path in ["junction", "junction/", "junction/a.txt", "junction/new/a.txt"] {
                assert!(matches!(read_at(&base, path), Err(ErrorCode::NotPermitted)), "{path}");
            }
            let (follow, create) = (PathFlags::SYMLINK_FOLLOW, OpenFlags::CREATE);
            let new = open_at(&base, "junction/new", follow, create, DescriptorFlags::WRITE, &[]);
            assert!(matches!(new, Err(ErrorCode::NotPermitted)));
            assert_eq!(names(&base_path.join("sub")), ["a.txt"]);
        }

        #[test]
        fn children_open_and_list() {
            let t = Tmp::new("child");
            fs::write(t.0.join("b.txt"), b"hello").unwrap();
            fs::create_dir(t.0.join("a")).unwrap();
            let dir = open_dir(&t.0);

            let file = open_child_file_windows(&dir, "b.txt").unwrap();
            assert_eq!(io::read_to_string(file).unwrap(), "hello");
            for bad in ["a", "missing", "..", r"a\b", "NUL", "b.txt:s", "b.txt."] {
                assert!(open_child_file_windows(&dir, bad).is_err(), "{bad}");
            }
            // Needs Developer Mode or elevation; skip the check without it.
            if std::os::windows::fs::symlink_file(t.0.join("b.txt"), t.0.join("ln")).is_ok() {
                assert!(open_child_file_windows(&dir, "ln").is_err());
                fs::remove_file(t.0.join("ln")).unwrap();
            }

            let budget = Arc::new(ReadBudget::with_cap(1 << 20));
            let (names, _r) = list_dir_windows(&dir, 10, 1 << 20, &budget, 1 << 20).unwrap();
            assert_eq!(names, ["a", "b.txt"]);
            assert!(list_dir_windows(&dir, 1, 1 << 20, &budget, 1 << 20).is_err());
        }
    }
}
