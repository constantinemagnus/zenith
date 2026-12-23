//! `zenith:desktop/host-fs`: opaque `host-path`, `open-host-path` producing real
//! WASI 0.3 descriptors in the shared `ResourceTable`, and Option-A
//! `write-atomic` (temp file in the target's parent dir -> write -> fsync ->
//! atomic rename, entirely on the Tokio blocking pool).
//!
//! The imports are implemented once on [`FsCtx`], a borrowed view of a store's
//! table + profile + services, and registered for any store data implementing
//! [`FsView`] (UI `HostState` and worker `WorkerState`), so `--profile`
//! (`scoped` / `strict` / `host`) applies identically on the UI thread and on
//! workers. Under `host`, Zenith's own data/cache/key directories remain
//! unconditionally protected (canonical path + symlink/dangling-symlink +
//! parent-ancestor check + post-open `fstat` `(dev, ino)` check). A worker's
//! `write-atomic` completion is delivered to the UI's next `update` like any
//! other Option-A request (request IDs are process-wide).
//!
//! M4a adds descriptor-relative helpers that never touch guest linear memory
//! for bulk data: Option-A `read-descriptor-to-blob` and `list-dir` (Tokio
//! blocking pool, offset-independent so the guest's descriptor cursor is
//! undisturbed) and sync `open-child` (single-component `openat` with
//! `O_NOFOLLOW | O_NONBLOCK`). [`open_user_file`] is the one opener shared by
//! the native picker, drag-and-drop, and CLI `--open` / positional files.

#[cfg(unix)]
use std::collections::{HashSet, VecDeque};
use std::fs::OpenOptions;
#[cfg(unix)]
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use wasmtime::component::{Accessor, HasData, Linker, Resource, ResourceTable};
use wasmtime_wasi::filesystem::{WasiFilesystem, WasiFilesystemView};
use wasmtime_wasi::p3::bindings::filesystem::types::{
    self as wasi_fs_types, HostDescriptorWithStore,
};
use wasmtime_wasi::p3::filesystem::FilesystemResult;
use wasmtime_wasi::{FsPerms, OpenMode, WasiView};

use crate::bindings::zenith::desktop::host_fs::{
    self, Descriptor, DescriptorFlags, Host, HostHostPath, OpenFlags,
};
use crate::blob::{HostBlob, MAX_BLOB_BYTES};
use crate::state::{
    Completion, HostProfile, PickedFile, ReadBudget, ReadReservation, Services, dir_descriptor,
    file_descriptor,
};

/// Maximum direct entries returned by a single `list-dir` call.
pub const MAX_DIR_ENTRIES: usize = 100_000;
/// Maximum total UTF-8 name bytes returned by a single `list-dir` call.
pub const MAX_DIR_BYTES: usize = 16 << 20;
/// Links followed for one path before it counts as a loop.
const MAX_SYMLINK_HOPS: usize = 40;

/// Opaque host path (keeps non-UTF-8 / UNC / drive paths intact).
#[derive(Clone, Debug)]
pub struct HostPath {
    pub path: PathBuf,
}

/// Borrowed view of one store's data that `host-fs` needs.
pub struct FsCtx<'a> {
    pub table: &'a mut ResourceTable,
    pub profile: &'a HostProfile,
    pub services: &'a Arc<Services>,
}

/// Store data that can lend an [`FsCtx`].
pub trait FsView: Send + 'static {
    fn fs(&mut self) -> FsCtx<'_>;
}

struct HasFs;
impl HasData for HasFs {
    type Data<'a> = FsCtx<'a>;
}

pub fn add_to_linker<T: FsView>(linker: &mut Linker<T>) -> wasmtime::Result<()> {
    host_fs::add_to_linker::<T, HasFs>(linker, T::fs)
}

/// Register WASI 0.3 with `wasi:filesystem/types@0.3.0#[method]descriptor.open-at`
/// shadowed by Zenith's self-protecting, sandboxed opener so standard WASI
/// relative opens enforce the exact same hardlink, ancestor, directory-suffix,
/// and delayed-truncation invariants as `host-fs`.
///
/// `stat-at`, `metadata-hash-at` and `readlink-at` are shadowed too: under a profile
/// without [`CapabilityProfile::allows_subdir_traversal`] they answer only for the
/// directory itself and its direct entries. The other `*-at` functions all modify
/// something, which Wasmtime refuses on the read-only descriptors of those profiles.
///
/// [`CapabilityProfile::allows_subdir_traversal`]: crate::state::CapabilityProfile::allows_subdir_traversal
pub fn add_wasi_p3_to_linker<T: WasiView + FsView>(linker: &mut Linker<T>) -> wasmtime::Result<()> {
    wasmtime_wasi::p3::add_to_linker(linker)?;
    linker.allow_shadowing(true);
    let res = (|| -> wasmtime::Result<()> {
        let mut inst = linker.instance("wasi:filesystem/types@0.3.0")?;
        inst.func_wrap_concurrent(
            "[method]descriptor.open-at",
            |accessor: &Accessor<T>,
             (fd, path_flags, path, open_flags, flags): (
                Resource<Descriptor>,
                wasi_fs_types::PathFlags,
                String,
                wasi_fs_types::OpenFlags,
                wasi_fs_types::DescriptorFlags,
            )| {
                Box::pin(async move {
                    protected_wasi_open_at(accessor, fd, path_flags, path, open_flags, flags).await
                })
            },
        )?;
        inst.func_wrap_concurrent(
            "[method]descriptor.stat-at",
            |accessor: &Accessor<T>,
             (fd, path_flags, path): (Resource<Descriptor>, wasi_fs_types::PathFlags, String)| {
                Box::pin(async move { confined_stat_at(accessor, fd, path_flags, path).await })
            },
        )?;
        inst.func_wrap_concurrent(
            "[method]descriptor.metadata-hash-at",
            |accessor: &Accessor<T>,
             (fd, path_flags, path): (Resource<Descriptor>, wasi_fs_types::PathFlags, String)| {
                Box::pin(
                    async move { confined_metadata_hash_at(accessor, fd, path_flags, path).await },
                )
            },
        )?;
        inst.func_wrap_concurrent(
            "[method]descriptor.readlink-at",
            |accessor: &Accessor<T>, (fd, path): (Resource<Descriptor>, String)| {
                Box::pin(async move { confined_readlink_at(accessor, fd, path).await })
            },
        )?;
        Ok(())
    })();
    linker.allow_shadowing(false);
    res
}

/// What a WASI function with a `result<T, error-code>` returns to the guest.
type WasiResult<T> = wasmtime::Result<(Result<T, wasi_fs_types::ErrorCode>,)>;

fn wasi_result<T>(result: FilesystemResult<T>) -> WasiResult<T> {
    match result {
        Ok(value) => Ok((Ok(value),)),
        Err(e) => Ok((Err(e.downcast()?),)), // traps unless it is an `ErrorCode`
    }
}

async fn confined_stat_at<T: WasiView + FsView>(
    accessor: &Accessor<T>,
    fd: Resource<Descriptor>,
    path_flags: wasi_fs_types::PathFlags,
    path: String,
) -> WasiResult<wasi_fs_types::DescriptorStat> {
    match confine_at(accessor, &fd, path_flags, path)? {
        Ok((path_flags, path)) => {
            let fs = accessor.with_getter::<WasiFilesystem>(T::filesystem);
            wasi_result(WasiFilesystem::stat_at(&fs, fd, path_flags, path).await)
        }
        Err(code) => Ok((Err(code),)),
    }
}

async fn confined_metadata_hash_at<T: WasiView + FsView>(
    accessor: &Accessor<T>,
    fd: Resource<Descriptor>,
    path_flags: wasi_fs_types::PathFlags,
    path: String,
) -> WasiResult<wasi_fs_types::MetadataHashValue> {
    match confine_at(accessor, &fd, path_flags, path)? {
        Ok((path_flags, path)) => {
            let fs = accessor.with_getter::<WasiFilesystem>(T::filesystem);
            wasi_result(WasiFilesystem::metadata_hash_at(&fs, fd, path_flags, path).await)
        }
        Err(code) => Ok((Err(code),)),
    }
}

async fn confined_readlink_at<T: WasiView + FsView>(
    accessor: &Accessor<T>,
    fd: Resource<Descriptor>,
    path: String,
) -> WasiResult<String> {
    // `readlink-at` looks at the last segment itself, so there is no link to follow.
    match confine_at(accessor, &fd, wasi_fs_types::PathFlags::empty(), path)? {
        Ok((_, path)) => {
            let fs = accessor.with_getter::<WasiFilesystem>(T::filesystem);
            wasi_result(WasiFilesystem::readlink_at(&fs, fd, path).await)
        }
        Err(code) => Ok((Err(code),)),
    }
}

/// The flags and path to hand to Wasmtime's own `*-at` function: unchanged if the
/// profile lets guests into subdirectories, else those of [`resolve_direct_entry`]
/// without following links any further.
fn confine_at<T: FsView>(
    accessor: &Accessor<T>,
    fd: &Resource<Descriptor>,
    path_flags: wasi_fs_types::PathFlags,
    path: String,
) -> wasmtime::Result<Result<(wasi_fs_types::PathFlags, String), wasi_fs_types::ErrorCode>> {
    use wasi_fs_types::{ErrorCode, PathFlags};
    accessor.with(|mut a| {
        let fs = a.data_mut().fs();
        if fs.profile.profile.allows_subdir_traversal() {
            return Ok(Ok((path_flags, path)));
        }
        let dir = match fs.table.get(fd)? {
            Descriptor::Dir(d) => Arc::clone(&d.dir),
            Descriptor::File(_) => return Ok(Err(ErrorCode::NotDirectory)),
        };
        let follow = path_flags.contains(PathFlags::SYMLINK_FOLLOW);
        Ok(resolve_direct_entry(&dir, &path, follow).map(|name| (PathFlags::empty(), name)))
    })
}

/// The entry of `dir` that `path` names: a file name, or `.` for `dir` itself. Refuses
/// every path that leads through or out of a directory. With `follow`, links are
/// resolved here under the same rule, so that the caller never has to follow one: if a
/// link is swapped in meanwhile, the caller sees that link and not its target.
fn resolve_direct_entry(
    dir: &std::fs::File,
    path: &str,
    follow: bool,
) -> Result<String, wasi_fs_types::ErrorCode> {
    let mut name = direct_entry_name(path)?;
    for _ in 0..=MAX_SYMLINK_HOPS {
        if !follow || name == "." {
            return Ok(name);
        }
        match read_child_link(dir, &name)? {
            Some(target) => name = direct_entry_name(&target)?,
            None => return Ok(name),
        }
    }
    Err(wasi_fs_types::ErrorCode::Loop)
}

fn direct_entry_name(path: &str) -> Result<String, wasi_fs_types::ErrorCode> {
    let (segments, implies_dir) = split_guest_path(path)?;
    direct_entry(segments, implies_dir)
}

/// Reduce a split path to the one name in it, or to `.` if it has none. Everything
/// else is refused without a look at the disk, so the answer says nothing about what
/// exists: `sub/..` and `sub/` are refused just like `sub/file`.
pub(crate) fn direct_entry(
    segments: Vec<String>,
    implies_dir: bool,
) -> Result<String, wasi_fs_types::ErrorCode> {
    let mut names = segments.into_iter().filter(|s| s != ".");
    match (names.next(), names.next()) {
        (None, _) => Ok(".".into()),
        (Some(name), None) if name != ".." && !implies_dir => Ok(name),
        _ => Err(wasi_fs_types::ErrorCode::NotPermitted),
    }
}

/// Split a relative guest path or link target into its segments, including `.` and
/// `..`, and say whether it can only name a directory.
#[cfg(not(windows))]
fn split_guest_path(path: &str) -> Result<(Vec<String>, bool), wasi_fs_types::ErrorCode> {
    use wasi_fs_types::ErrorCode;
    if path.is_empty() {
        return Err(ErrorCode::NoEntry);
    }
    if path.contains('\0') {
        return Err(ErrorCode::Invalid);
    }
    if path.starts_with('/') {
        return Err(ErrorCode::NotPermitted);
    }
    let segments: Vec<String> =
        path.split('/').filter(|s| !s.is_empty()).map(str::to_string).collect();
    let implies_dir =
        path.ends_with('/') || segments.last().is_some_and(|s| matches!(s.as_str(), "." | ".."));
    Ok((segments, implies_dir))
}

#[cfg(windows)]
fn split_guest_path(path: &str) -> Result<(Vec<String>, bool), wasi_fs_types::ErrorCode> {
    crate::host_fs_windows::split_relative_path(path)
}

/// The target of the link `name` in `dir`, or `None` if that is not a link or absent.
#[cfg(unix)]
fn read_child_link(
    dir: &std::fs::File,
    name: &str,
) -> Result<Option<String>, wasi_fs_types::ErrorCode> {
    use wasi_fs_types::ErrorCode;
    let c_name = std::ffi::CString::new(name).map_err(|_| ErrorCode::Invalid)?;
    match readlink_at_parent(dir, &c_name) {
        Ok(target) => match target.into_os_string().into_string() {
            Ok(target) => Ok(Some(target)),
            Err(_) => Err(ErrorCode::IllegalByteSequence),
        },
        Err(e) if matches!(e.raw_os_error(), Some(libc::EINVAL | libc::ENOENT)) => Ok(None),
        Err(e) => Err(ErrorCode::from(e)),
    }
}

#[cfg(windows)]
fn read_child_link(
    dir: &std::fs::File,
    name: &str,
) -> Result<Option<String>, wasi_fs_types::ErrorCode> {
    crate::host_fs_windows::read_child_link_windows(dir, name)
}

#[cfg(not(any(unix, windows)))]
fn read_child_link(
    _dir: &std::fs::File,
    _name: &str,
) -> Result<Option<String>, wasi_fs_types::ErrorCode> {
    Err(wasi_fs_types::ErrorCode::Unsupported)
}

async fn protected_wasi_open_at<T: FsView>(
    accessor: &Accessor<T>,
    fd: Resource<Descriptor>,
    path_flags: wasi_fs_types::PathFlags,
    path: String,
    open_flags: wasi_fs_types::OpenFlags,
    flags: wasi_fs_types::DescriptorFlags,
) -> wasmtime::Result<(Result<Resource<Descriptor>, wasi_fs_types::ErrorCode>,)> {
    let outcome = accessor.with(|mut a| -> wasmtime::Result<Result<Resource<Descriptor>, wasi_fs_types::ErrorCode>> {
        let fs = a.data_mut().fs();
        let (base_dir, perms) = match fs.table.get(&fd)? {
            Descriptor::Dir(d) => (Arc::clone(&d.dir), d.perms),
            Descriptor::File(_) => return Ok(Err(wasi_fs_types::ErrorCode::NotDirectory)),
        };
        let protected = Arc::clone(&fs.profile.protected_dirs);
        let subdirs = fs.profile.profile.allows_subdir_traversal();
        match open_at_sandboxed(&base_dir, &path, path_flags, open_flags, flags, perms, subdirs, &protected) {
            Ok(desc) => Ok(Ok(fs.table.push(desc)?)),
            Err(code) => Ok(Err(code)),
        }
    })?;
    Ok((outcome,))
}

/// Core implementation of the shadowed `wasi:filesystem/types@0.3.0#open-at`
/// boundary. Runs inline (matching `allow_blocking_current_thread = true` so
/// sync UI/worker exports never trip `CannotBlockSyncTask`).
///
/// Without `allow_subdirs`, only `base_dir` itself (`.`) and the files directly in it
/// open. Links are followed under the same rule.
#[allow(clippy::too_many_arguments)]
fn open_at_sandboxed(
    base_dir: &std::fs::File,
    path: &str,
    path_flags: wasi_fs_types::PathFlags,
    open_flags: wasi_fs_types::OpenFlags,
    flags: wasi_fs_types::DescriptorFlags,
    perms: FsPerms,
    allow_subdirs: bool,
    protected_dirs: &[PathBuf],
) -> Result<Descriptor, wasi_fs_types::ErrorCode> {
    use wasi_fs_types::{DescriptorFlags as Wdf, ErrorCode, OpenFlags as Wof};

    if flags.contains(Wdf::FILE_INTEGRITY_SYNC)
        || flags.contains(Wdf::DATA_INTEGRITY_SYNC)
        || flags.contains(Wdf::REQUESTED_WRITE_SYNC)
    {
        return Err(ErrorCode::Unsupported);
    }
    if open_flags.contains(Wof::DIRECTORY)
        && (open_flags.contains(Wof::CREATE)
            || open_flags.contains(Wof::EXCLUSIVE)
            || open_flags.contains(Wof::TRUNCATE))
    {
        return Err(ErrorCode::Invalid);
    }

    let create = open_flags.contains(Wof::CREATE);
    let mut open_mode = OpenMode::empty();
    if create || open_flags.contains(Wof::TRUNCATE) {
        open_mode |= OpenMode::WRITE;
    }
    if flags.contains(Wdf::READ) {
        open_mode |= OpenMode::READ;
    }
    if flags.contains(Wdf::WRITE) {
        open_mode |= OpenMode::WRITE;
    } else {
        open_mode |= OpenMode::READ;
    }

    let mutate_dir = flags.contains(Wdf::MUTATE_DIRECTORY);
    if perms.write_not_permitted() && (mutate_dir || open_mode.contains(OpenMode::WRITE)) {
        return Err(ErrorCode::ReadOnly);
    }

    #[cfg(unix)]
    let opened = open_at_sandboxed_unix(
        base_dir,
        path,
        path_flags,
        open_flags,
        flags,
        perms,
        open_mode,
        allow_subdirs,
        protected_dirs,
    );
    #[cfg(windows)]
    let opened = crate::host_fs_windows::open_at_sandboxed_windows(
        base_dir,
        path,
        path_flags,
        open_flags,
        flags,
        perms,
        open_mode,
        allow_subdirs,
        protected_dirs,
    );
    #[cfg(not(any(unix, windows)))]
    let opened = {
        let _ = (base_dir, path, path_flags, perms, allow_subdirs);
        Err(if protected_dirs.is_empty() { ErrorCode::Unsupported } else { ErrorCode::Access })
    };

    let mut opened = opened?;
    // `get-flags` reports this bit of a directory as `mutate-directory`; what the guest may
    // do is up to `perms`. On a file it would claim write access that the handle lacks.
    if let Descriptor::Dir(dir) = &mut opened
        && mutate_dir
    {
        dir.open_mode |= OpenMode::WRITE;
    }
    Ok(opened)
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn open_at_sandboxed_unix(
    base_dir: &std::fs::File,
    path: &str,
    path_flags: wasi_fs_types::PathFlags,
    open_flags: wasi_fs_types::OpenFlags,
    flags: wasi_fs_types::DescriptorFlags,
    perms: FsPerms,
    open_mode: OpenMode,
    allow_subdirs: bool,
    protected_dirs: &[PathBuf],
) -> Result<Descriptor, wasi_fs_types::ErrorCode> {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use wasi_fs_types::{DescriptorFlags as Wdf, ErrorCode, OpenFlags as Wof, PathFlags as Wpf};

    let bytes = path.as_bytes();
    if bytes.is_empty() {
        return Err(ErrorCode::NoEntry);
    }
    if bytes.contains(&0) {
        return Err(ErrorCode::Invalid);
    }
    if bytes.starts_with(b"/") {
        return Err(ErrorCode::NotPermitted);
    }

    let mut trailing_slash = path_implies_dir_unix(Path::new(path));
    let mut segments: VecDeque<Vec<u8>> = bytes
        .split(|&b| b == b'/')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_vec())
        .collect();
    if segments.is_empty() {
        return Err(ErrorCode::NotPermitted);
    }

    let follow_final = path_flags.contains(Wpf::SYMLINK_FOLLOW);
    let create = open_flags.contains(Wof::CREATE);
    let exclusive = open_flags.contains(Wof::EXCLUSIVE);
    let truncate = open_flags.contains(Wof::TRUNCATE);
    let want_dir_flag = open_flags.contains(Wof::DIRECTORY);
    let write_flag = flags.contains(Wdf::WRITE);
    let read_flag = flags.contains(Wdf::READ);

    let open_current_dir = |cur: &std::fs::File| -> Result<Descriptor, ErrorCode> {
        if create || exclusive || truncate || write_flag {
            return Err(ErrorCode::IsDirectory);
        }
        // SAFETY: `cur` is a live directory fd; `c"."` is NUL-terminated.
        let raw_fd = unsafe {
            libc::openat(
                cur.as_raw_fd(),
                c".".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOCTTY,
            )
        };
        if raw_fd < 0 {
            return Err(ErrorCode::from(std::io::Error::last_os_error()));
        }
        // SAFETY: `raw_fd` is newly opened and exclusively owned here.
        let dir_file = unsafe { std::fs::File::from_raw_fd(raw_fd) };
        if verify_dir_fd_not_protected_or_ancestor(&dir_file, protected_dirs).is_err() {
            return Err(ErrorCode::Access);
        }
        Ok(dir_descriptor(dir_file, perms, open_mode))
    };

    let push_symlink_target = |target: &Path, segments: &mut VecDeque<Vec<u8>>| -> Result<(), ErrorCode> {
        let tb = target.as_os_str().as_bytes();
        if tb.is_empty() {
            return Err(ErrorCode::NoEntry);
        }
        if tb.starts_with(b"/") {
            return Err(ErrorCode::NotPermitted);
        }
        let parts: Vec<Vec<u8>> = tb
            .split(|&b| b == b'/')
            .filter(|s| !s.is_empty())
            .map(|s| s.to_vec())
            .collect();
        if parts.is_empty() {
            return Err(ErrorCode::NoEntry);
        }
        for p in parts.into_iter().rev() {
            segments.push_front(p);
        }
        Ok(())
    };

    let mut dir_stack: Vec<std::fs::File> = Vec::new();
    let mut hops = 0usize;

    while let Some(seg) = segments.pop_front() {
        let is_last = segments.is_empty();
        let cur_fd = dir_stack.last().unwrap_or(base_dir);
        if seg == b"." {
            if is_last {
                return open_current_dir(cur_fd);
            }
            continue;
        }
        if seg == b".." {
            if dir_stack.is_empty() {
                return Err(ErrorCode::NotPermitted);
            }
            dir_stack.pop();
            if is_last {
                let cur_fd = dir_stack.last().unwrap_or(base_dir);
                return open_current_dir(cur_fd);
            }
            continue;
        }

        let implies_dir = trailing_slash || want_dir_flag;
        // A name that something follows, or that must be a directory, is a way into a
        // subdirectory. Refused before looking, so the error does not tell if it exists.
        // Links get here again with their target's segments.
        if !allow_subdirs && (!is_last || implies_dir) {
            return Err(ErrorCode::NotPermitted);
        }

        let c_seg = std::ffi::CString::new(seg).map_err(|_| ErrorCode::Invalid)?;

        if !is_last {
            // SAFETY: `cur_fd` is a live directory fd; `c_seg` is NUL-terminated.
            let raw_fd = unsafe {
                libc::openat(
                    cur_fd.as_raw_fd(),
                    c_seg.as_ptr(),
                    libc::O_RDONLY
                        | libc::O_DIRECTORY
                        | libc::O_NOFOLLOW
                        | libc::O_NONBLOCK
                        | libc::O_CLOEXEC
                        | libc::O_NOCTTY,
                )
            };
            if raw_fd >= 0 {
                // SAFETY: `raw_fd` is newly opened and exclusively owned here.
                dir_stack.push(unsafe { std::fs::File::from_raw_fd(raw_fd) });
                continue;
            }
            let e = std::io::Error::last_os_error();
            if matches!(e.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR))
                && let Ok(target) = readlink_at_parent(cur_fd, &c_seg)
            {
                hops += 1;
                if hops > MAX_SYMLINK_HOPS {
                    return Err(ErrorCode::Loop);
                }
                push_symlink_target(&target, &mut segments)?;
                continue;
            }
            return Err(ErrorCode::from(e));
        }

        if implies_dir {
            if create || exclusive || truncate || write_flag {
                return Err(ErrorCode::NotDirectory);
            }
            // SAFETY: `cur_fd` is a live directory fd; `c_seg` is NUL-terminated.
            let raw_fd = unsafe {
                libc::openat(
                    cur_fd.as_raw_fd(),
                    c_seg.as_ptr(),
                    libc::O_RDONLY
                        | libc::O_DIRECTORY
                        | libc::O_NOFOLLOW
                        | libc::O_NONBLOCK
                        | libc::O_CLOEXEC
                        | libc::O_NOCTTY,
                )
            };
            if raw_fd < 0 {
                let e = std::io::Error::last_os_error();
                if matches!(e.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR))
                    && follow_final
                    && let Ok(target) = readlink_at_parent(cur_fd, &c_seg)
                {
                    hops += 1;
                    if hops > MAX_SYMLINK_HOPS {
                        return Err(ErrorCode::Loop);
                    }
                    trailing_slash = true;
                    push_symlink_target(&target, &mut segments)?;
                    continue;
                }
                return Err(ErrorCode::from(e));
            }
            // SAFETY: `raw_fd` is newly opened and exclusively owned here.
            let dir_file = unsafe { std::fs::File::from_raw_fd(raw_fd) };
            if verify_dir_fd_not_protected_or_ancestor(&dir_file, protected_dirs).is_err() {
                return Err(ErrorCode::Access);
            }
            return Ok(dir_descriptor(dir_file, perms, open_mode));
        }

        // Regular/final open: NEVER pass O_TRUNC before self-protection verification!
        let want_write = write_flag || create || truncate;
        let want_read = read_flag || !write_flag;
        let mut oflags = match (want_read, want_write) {
            (true, true) => libc::O_RDWR,
            (false, true) => libc::O_WRONLY,
            _ => libc::O_RDONLY,
        };
        oflags |= libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOCTTY;
        if create {
            oflags |= libc::O_CREAT;
            if exclusive {
                oflags |= libc::O_EXCL;
            }
        }
        // SAFETY: `cur_fd` is a live directory fd; `c_seg` is NUL-terminated.
        let raw_fd = unsafe { libc::openat(cur_fd.as_raw_fd(), c_seg.as_ptr(), oflags, 0o666) };
        if raw_fd < 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ELOOP) && follow_final && !(create && exclusive) {
                let target = readlink_at_parent(cur_fd, &c_seg).map_err(ErrorCode::from)?;
                hops += 1;
                if hops > MAX_SYMLINK_HOPS {
                    return Err(ErrorCode::Loop);
                }
                trailing_slash = path_implies_dir_unix(&target);
                push_symlink_target(&target, &mut segments)?;
                continue;
            }
            return Err(ErrorCode::from(e));
        }
        // SAFETY: `raw_fd` is newly opened and exclusively owned here.
        let file = unsafe { std::fs::File::from_raw_fd(raw_fd) };
        let meta = file.metadata().map_err(ErrorCode::from)?;
        if meta.file_type().is_dir() {
            if !allow_subdirs {
                return Err(ErrorCode::NotPermitted);
            }
            if verify_dir_fd_not_protected_or_ancestor(&file, protected_dirs).is_err() {
                return Err(ErrorCode::Access);
            }
            return Ok(dir_descriptor(file, perms, open_mode));
        }
        if !meta.file_type().is_file() {
            return Err(ErrorCode::Invalid);
        }
        if verify_file_fd_not_protected(&file, protected_dirs).is_err() {
            return Err(ErrorCode::Access);
        }
        // Truncate ONLY after inode-based protection verification succeeded.
        if truncate {
            file.set_len(0).map_err(ErrorCode::from)?;
        }
        return Ok(file_descriptor(file, perms, open_mode));
    }

    Err(ErrorCode::NoEntry)
}

impl HostHostPath for FsCtx<'_> {
    fn from_utf8(&mut self, path: String) -> wasmtime::Result<Resource<HostPath>> {
        Ok(self.table.push(HostPath { path: PathBuf::from(path) })?)
    }

    fn display_lossy(&mut self, self_: Resource<HostPath>) -> wasmtime::Result<String> {
        Ok(self.table.get(&self_)?.path.to_string_lossy().into_owned())
    }

    fn join(
        &mut self,
        self_: Resource<HostPath>,
        segment: String,
    ) -> wasmtime::Result<Resource<HostPath>> {
        let joined = self.table.get(&self_)?.path.join(segment);
        Ok(self.table.push(HostPath { path: joined })?)
    }

    fn parent(&mut self, self_: Resource<HostPath>) -> wasmtime::Result<Option<Resource<HostPath>>> {
        let Some(parent) = self.table.get(&self_)?.path.parent().map(Path::to_path_buf) else {
            return Ok(None);
        };
        Ok(Some(self.table.push(HostPath { path: parent })?))
    }

    fn drop(&mut self, rep: Resource<HostPath>) -> wasmtime::Result<()> {
        self.table.delete(rep)?;
        Ok(())
    }
}

/// Normalize `.` and `..` lexically without touching the filesystem.
fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    // Preserve leading `..` only for relative paths.
                    if !path.is_absolute() {
                        out.push(comp.as_os_str());
                    }
                }
            }
            c => out.push(c.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

/// Resolve `path` for self-protection checks even when the target (or multiple
/// trailing segments) does not exist yet or is a dangling symlink.
fn resolve_for_protection(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let mut cur = abs;
    let mut hops = 0usize;
    loop {
        if let Ok(canon) = std::fs::canonicalize(&cur) {
            return canon;
        }
        // Walk upward to the deepest existing prefix OR symlink.
        let mut suffix: Vec<std::ffi::OsString> = Vec::new();
        let mut prefix = cur.clone();
        let mut followed_symlink = false;
        while let Some(name) = prefix.file_name().map(|n| n.to_os_string()) {
            // Stop at symlinks (including dangling ones) so we follow their target!
            if let Ok(meta) = std::fs::symlink_metadata(&prefix) {
                if meta.file_type().is_symlink() {
                    if hops >= 40 {
                        // Symlink loop: fall back to normalized path (callers reject loops/errors).
                        return normalize_lexical(&prefix);
                    }
                    if let Ok(target) = std::fs::read_link(&prefix) {
                        let base = prefix.parent().unwrap_or_else(|| Path::new("/"));
                        let mut next = if target.is_absolute() {
                            target
                        } else {
                            base.join(target)
                        };
                        for s in suffix.drain(..).rev() {
                            next.push(s);
                        }
                        cur = next;
                        hops += 1;
                        followed_symlink = true;
                        break;
                    }
                }
                // Exists and is not a symlink: canonicalize it and re-attach suffix.
                if let Ok(mut canon) = std::fs::canonicalize(&prefix) {
                    for s in suffix.into_iter().rev() {
                        canon.push(s);
                    }
                    return normalize_lexical(&canon);
                }
                break;
            }
            // Does not exist: remember component and keep walking up.
            if name == ".." {
                // Keep `..` in suffix so lexical normalization folds it against parent.
                suffix.push(name);
            } else if name != "." {
                suffix.push(name);
            }
            match prefix.parent() {
                Some(p) if p != prefix => prefix = p.to_path_buf(),
                _ => break,
            }
        }
        if followed_symlink {
            continue;
        }
        // Deepest existing ancestor (possibly root) with suffix re-attached.
        let mut base = std::fs::canonicalize(&prefix).unwrap_or_else(|_| normalize_lexical(&prefix));
        for s in suffix.into_iter().rev() {
            base.push(s);
        }
        return normalize_lexical(&base);
    }
}

/// Component-wise Unicode case-folded prefix check for case-insensitive filesystems
/// (macOS APFS and Windows).
fn path_starts_with_case_insensitive(candidate: &Path, prefix: &Path) -> bool {
    let mut cand_it = candidate.components();
    for p_comp in prefix.components() {
        let Some(c_comp) = cand_it.next() else {
            return false;
        };
        match (c_comp, p_comp) {
            (Component::Normal(c), Component::Normal(p)) => {
                if c.to_string_lossy().to_lowercase() != p.to_string_lossy().to_lowercase() {
                    return false;
                }
            }
            (a, b) if a == b => {}
            _ => return false,
        }
    }
    true
}

fn path_has_prefix(candidate: &Path, prefix: &Path, case_insensitive: bool) -> bool {
    candidate.starts_with(prefix)
        || (case_insensitive && path_starts_with_case_insensitive(candidate, prefix))
}

/// Also resolve every symlink prefix along `path` (handles `/tmp/link_to_zenith/nonexistent/new`).
fn is_path_under_protected(path: &Path, protected_dirs: &[PathBuf]) -> bool {
    is_path_under_protected_with_case(path, protected_dirs, cfg!(any(windows, target_os = "macos")))
}

fn is_path_under_protected_with_case(
    path: &Path,
    protected_dirs: &[PathBuf],
    case_insensitive: bool,
) -> bool {
    if protected_dirs.is_empty() {
        return false;
    }
    let resolved_protected: Vec<PathBuf> = protected_dirs
        .iter()
        .map(|d| resolve_for_protection(d))
        .collect();
    let lex_protected: Vec<PathBuf> = protected_dirs
        .iter()
        .map(|d| normalize_lexical(d))
        .collect();

    let matches_any = |candidate: &Path| {
        resolved_protected
            .iter()
            .any(|p| path_has_prefix(candidate, p, case_insensitive))
            || lex_protected
                .iter()
                .any(|p| path_has_prefix(candidate, p, case_insensitive))
    };

    let resolved = resolve_for_protection(path);
    #[cfg(windows)]
    {
        let p_strs: Vec<String> = protected_dirs
            .iter()
            .flat_map(|d| [d.to_string_lossy().into_owned(), resolve_for_protection(d).to_string_lossy().into_owned()])
            .collect();
        let p_refs: Vec<&str> = p_strs.iter().map(String::as_str).collect();
        let cand_raw = path.to_string_lossy();
        let cand_res = resolved.to_string_lossy();
        if crate::host_fs_windows::is_windows_path_under_protected(&cand_raw, &p_refs)
            || crate::host_fs_windows::is_windows_path_under_protected(&cand_res, &p_refs)
        {
            return true;
        }
    }
    if matches_any(&resolved) {
        return true;
    }
    // Also check lexical normalized absolute path in case a symlink couldn't be read.
    let abs = if path.is_absolute() {
        normalize_lexical(path)
    } else {
        std::env::current_dir()
            .map(|c| normalize_lexical(&c.join(path)))
            .unwrap_or_else(|_| normalize_lexical(path))
    };
    if matches_any(&abs) {
        return true;
    }
    // Check if any existing `..`-free prefix resolves inside a protected dir
    // (defends against `zenith/nonexistent/../outside` or similar tricks).
    let mut prefix = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => continue,
            Component::ParentDir => {
                // Before popping, check whether the prefix we were inside was protected.
                if !prefix.as_os_str().is_empty() && matches_any(&resolve_for_protection(&prefix)) {
                    return true;
                }
                prefix.pop();
            }
            c => {
                prefix.push(c.as_os_str());
                if matches_any(&resolve_for_protection(&prefix)) {
                    return true;
                }
            }
        }
    }
    false
}

/// Return true if `path` is equal to, inside, or an ancestor of any protected
/// Zenith directory (checked against both resolved and lexical paths).
fn is_path_protected_or_ancestor(path: &Path, protected_dirs: &[PathBuf]) -> bool {
    is_path_protected_or_ancestor_with_case(
        path,
        protected_dirs,
        cfg!(any(windows, target_os = "macos")),
    )
}

fn is_path_protected_or_ancestor_with_case(
    path: &Path,
    protected_dirs: &[PathBuf],
    case_insensitive: bool,
) -> bool {
    if protected_dirs.is_empty() {
        return false;
    }
    if is_path_under_protected_with_case(path, protected_dirs, case_insensitive) {
        return true;
    }
    let resolved = resolve_for_protection(path);
    #[cfg(windows)]
    {
        let p_strs: Vec<String> = protected_dirs
            .iter()
            .flat_map(|d| [d.to_string_lossy().into_owned(), resolve_for_protection(d).to_string_lossy().into_owned()])
            .collect();
        let p_refs: Vec<&str> = p_strs.iter().map(String::as_str).collect();
        let cand_raw = path.to_string_lossy();
        let cand_res = resolved.to_string_lossy();
        if crate::host_fs_windows::is_windows_path_protected_or_ancestor(&cand_raw, &p_refs)
            || crate::host_fs_windows::is_windows_path_protected_or_ancestor(&cand_res, &p_refs)
        {
            return true;
        }
    }
    let lex = if path.is_absolute() {
        normalize_lexical(path)
    } else {
        std::env::current_dir()
            .map(|c| normalize_lexical(&c.join(path)))
            .unwrap_or_else(|_| normalize_lexical(path))
    };
    protected_dirs.iter().any(|d| {
        let rd = resolve_for_protection(d);
        let ld = normalize_lexical(d);
        path_has_prefix(&rd, &resolved, case_insensitive)
            || path_has_prefix(&ld, &resolved, case_insensitive)
            || path_has_prefix(&rd, &lex, case_insensitive)
            || path_has_prefix(&ld, &lex, case_insensitive)
    })
}

/// Pre-open check rejecting any path inside Zenith's own protected directories.
pub fn check_not_protected(path: &Path, protected_dirs: &[PathBuf]) -> Result<(), String> {
    if is_path_under_protected(path, protected_dirs) {
        return Err(format!(
            "access denied: {} is inside a protected Zenith directory",
            path.display()
        ));
    }
    Ok(())
}

#[cfg(unix)]
const MAX_PROTECTED_WALK_DEPTH: usize = 64;
#[cfg(unix)]
const MAX_PROTECTED_WALK_ENTRIES_PER_ROOT: usize = 100_000;

#[cfg(unix)]
fn stat_dev_ino(meta: &std::fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino())
}

#[cfg(unix)]
struct ProtectedIds {
    /// `(dev, ino)` of protected Zenith directories themselves (used for ancestor
    /// walks so any directory inside a protected dir is rejected).
    dir_ids: HashSet<(u64, u64)>,
    /// `(dev, ino)` of protected dirs AND every existing ancestor up to `/`.
    ancestor_ids: HashSet<(u64, u64)>,
    /// `(dev, ino)` of regular files across protected Zenith directories
    /// (`keys/`, `apps/`, `aot/`, `state.toml`, etc.) to block external hardlinks.
    file_ids: HashSet<(u64, u64)>,
    /// False if any protected root encountered a non-`NotFound` error or hit the
    /// per-root depth/entry cap. Callers MUST fail closed when false.
    complete: bool,
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn walk_protected_dir(
    dir: &Path,
    depth: usize,
    entries_seen: &mut usize,
    max_depth: usize,
    max_entries: usize,
    dir_ids: &mut HashSet<(u64, u64)>,
    file_ids: &mut HashSet<(u64, u64)>,
    complete: &mut bool,
) {
    if depth > max_depth || *entries_seen >= max_entries {
        *complete = false;
        return;
    }
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => {
            *complete = false;
            return;
        }
    };
    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(_) => {
                *complete = false;
                continue;
            }
        };
        if *entries_seen >= max_entries {
            *complete = false;
            break;
        }
        *entries_seen += 1;
        let path = entry.path();
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                *complete = false;
                continue;
            }
        };
        let ft = meta.file_type();
        if ft.is_file() {
            file_ids.insert(stat_dev_ino(&meta));
        } else if ft.is_dir() {
            dir_ids.insert(stat_dev_ino(&meta));
            walk_protected_dir(
                &path,
                depth + 1,
                entries_seen,
                max_depth,
                max_entries,
                dir_ids,
                file_ids,
                complete,
            );
        }
    }
}

#[cfg(unix)]
fn collect_protected_ids_with_limits(
    protected_dirs: &[PathBuf],
    max_depth: usize,
    max_entries_per_root: usize,
) -> ProtectedIds {
    let mut dir_ids = HashSet::new();
    let mut ancestor_ids = HashSet::new();
    let mut file_ids = HashSet::new();
    let mut complete = true;

    for dir in protected_dirs {
        // Record the protected dir and all existing ancestors via both lexical/resolved
        // paths and the real directory hierarchy (handles non-existent protected dirs too).
        let resolved = resolve_for_protection(dir);
        for candidate in [dir.as_path(), resolved.as_path()] {
            for anc in candidate.ancestors() {
                match std::fs::metadata(anc) {
                    Ok(meta) => {
                        if meta.file_type().is_dir() {
                            ancestor_ids.insert(stat_dev_ino(&meta));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => complete = false,
                }
            }
        }
        match std::fs::metadata(dir) {
            Ok(meta) => {
                let id = stat_dev_ino(&meta);
                dir_ids.insert(id);
                ancestor_ids.insert(id);
                if meta.file_type().is_dir() {
                    // Also walk `openat("..")` from the real dir to catch bind-mounts / symlinked ancestors.
                    match open_parent_dir_nonblock(dir) {
                        Ok(df) => collect_fd_ancestors(&df, &mut ancestor_ids),
                        Err(_) => complete = false,
                    }
                    // Independent counter per root so a large data_dir cannot starve cache_dir.
                    let mut root_entries_seen = 0usize;
                    walk_protected_dir(
                        dir,
                        0,
                        &mut root_entries_seen,
                        max_depth,
                        max_entries_per_root,
                        &mut dir_ids,
                        &mut file_ids,
                        &mut complete,
                    );
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Protected root does not exist yet on disk: walk `openat("..")` from
                // the deepest existing ancestor so symlinked/bind-mounted parents are
                // still captured in `ancestor_ids`.
                for anc in resolved.ancestors().skip(1) {
                    if let Ok(df) = open_parent_dir_nonblock(anc) {
                        collect_fd_ancestors(&df, &mut ancestor_ids);
                        break;
                    }
                }
            }
            Err(_) => {
                complete = false;
            }
        }
    }

    ProtectedIds {
        dir_ids,
        ancestor_ids,
        file_ids,
        complete,
    }
}

#[cfg(unix)]
fn collect_protected_ids(protected_dirs: &[PathBuf]) -> ProtectedIds {
    collect_protected_ids_with_limits(
        protected_dirs,
        MAX_PROTECTED_WALK_DEPTH,
        MAX_PROTECTED_WALK_ENTRIES_PER_ROOT,
    )
}

#[cfg(unix)]
fn collect_fd_ancestors(start: &std::fs::File, out: &mut HashSet<(u64, u64)>) {
    use std::os::fd::{AsRawFd, FromRawFd};
    let Ok(start_meta) = start.metadata() else {
        return;
    };
    let mut cur_id = stat_dev_ino(&start_meta);
    out.insert(cur_id);
    let mut cur_fd: Option<std::fs::File> = None;
    for _ in 0..256 {
        let base_fd = cur_fd.as_ref().unwrap_or(start).as_raw_fd();
        // SAFETY: `base_fd` is a live directory fd; `c".."` is NUL-terminated.
        let parent_raw = unsafe {
            libc::openat(
                base_fd,
                c"..".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if parent_raw < 0 {
            break;
        }
        // SAFETY: `parent_raw` is a fresh fd owned exclusively here.
        let parent = unsafe { std::fs::File::from_raw_fd(parent_raw) };
        let Ok(pmeta) = parent.metadata() else {
            break;
        };
        let pid = stat_dev_ino(&pmeta);
        out.insert(pid);
        if pid == cur_id {
            break;
        }
        cur_id = pid;
        cur_fd = Some(parent);
    }
}

#[cfg(unix)]
fn open_parent_dir_nonblock(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
}

#[cfg(windows)]
fn open_parent_dir_nonblock(path: &Path) -> std::io::Result<std::fs::File> {
    crate::host_fs_windows::open_dir_windows(path)
}

#[cfg(not(any(unix, windows)))]
fn open_parent_dir_nonblock(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::File::open(path)
}

#[cfg(all(unix, target_os = "linux"))]
fn proc_fd_path(file: &std::fs::File) -> Option<PathBuf> {
    use std::os::fd::AsRawFd;
    std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).ok()
}

#[cfg(target_os = "macos")]
fn proc_fd_path(file: &std::fs::File) -> Option<PathBuf> {
    crate::host_fs_macos::fd_path_macos(file)
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn proc_fd_path(_file: &std::fs::File) -> Option<PathBuf> {
    None
}

/// Post-open `fstat` + ancestor `(dev, ino)` walk (and `/proc/self/fd` on Linux)
/// for an internal directory fd, defending against TOCTOU symlink swaps.
/// Allows ancestors of protected dirs so internal `openat`/`renameat` on
/// e.g. `~/notes.txt` still work; use [`verify_dir_fd_not_protected_or_ancestor`]
/// before ever exposing a `Descriptor::Dir` to a guest!
#[cfg(unix)]
pub fn verify_dir_fd_not_protected(
    dir: &std::fs::File,
    protected_dirs: &[PathBuf],
) -> Result<(), String> {
    use std::os::fd::{AsRawFd, FromRawFd};
    if protected_dirs.is_empty() {
        return Ok(());
    }
    if let Some(actual) = proc_fd_path(dir) {
        check_not_protected(&actual, protected_dirs)?;
    }
    let ids = collect_protected_ids(protected_dirs);
    if !ids.complete {
        return Err(
            "access denied: cannot verify directory is outside protected Zenith storage (protected directory inventory incomplete)"
                .into(),
        );
    }
    if ids.dir_ids.is_empty() {
        return Ok(());
    }
    let start_meta = dir.metadata().map_err(|e| format!("fstat: {e}"))?;
    let mut cur_id = stat_dev_ino(&start_meta);
    if ids.dir_ids.contains(&cur_id) {
        return Err("access denied: directory is a protected Zenith directory".into());
    }
    // Walk `openat(fd, "..")` up to root checking every ancestor (dev, ino).
    let mut cur_fd: Option<std::fs::File> = None;
    for _ in 0..256 {
        let base_fd = cur_fd.as_ref().unwrap_or(dir).as_raw_fd();
        // SAFETY: `base_fd` is a live directory fd; `c".."` is NUL-terminated.
        let parent_raw = unsafe {
            libc::openat(
                base_fd,
                c"..".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if parent_raw < 0 {
            break;
        }
        // SAFETY: `parent_raw` is a fresh fd owned exclusively here.
        let parent = unsafe { std::fs::File::from_raw_fd(parent_raw) };
        let Ok(pmeta) = parent.metadata() else {
            break;
        };
        let pid = stat_dev_ino(&pmeta);
        if ids.dir_ids.contains(&pid) {
            return Err("access denied: directory is inside a protected Zenith directory".into());
        }
        if pid == cur_id {
            break; // reached filesystem root
        }
        cur_id = pid;
        cur_fd = Some(parent);
    }
    Ok(())
}

/// Reject a directory fd before handing it to a guest as a WASI `Descriptor::Dir`
/// if it is inside, equal to, OR an **ancestor** of any protected Zenith directory
/// (e.g. `$HOME`, `~/.local`, `/`), preventing directory-relative traversal into
/// Zenith's own data, cache, or key directories.
#[cfg(unix)]
pub fn verify_dir_fd_not_protected_or_ancestor(
    dir: &std::fs::File,
    protected_dirs: &[PathBuf],
) -> Result<(), String> {
    if protected_dirs.is_empty() {
        return Ok(());
    }
    verify_dir_fd_not_protected(dir, protected_dirs)?;
    if let Some(actual) = proc_fd_path(dir)
        && is_path_protected_or_ancestor(&actual, protected_dirs)
    {
        return Err(format!(
            "access denied: directory {} is an ancestor of a protected Zenith directory",
            actual.display()
        ));
    }
    let ids = collect_protected_ids(protected_dirs);
    if !ids.complete {
        return Err(
            "access denied: cannot verify directory is not a protected Zenith ancestor (protected directory inventory incomplete)"
                .into(),
        );
    }
    let meta = dir.metadata().map_err(|e| format!("fstat: {e}"))?;
    let id = stat_dev_ino(&meta);
    if ids.ancestor_ids.contains(&id) {
        return Err(
            "access denied: directory is a protected Zenith directory or one of its ancestors"
                .into(),
        );
    }
    Ok(())
}

#[cfg(windows)]
pub fn verify_dir_fd_not_protected_or_ancestor(
    dir: &std::fs::File,
    protected_dirs: &[PathBuf],
) -> Result<(), String> {
    crate::host_fs_windows::verify_handle_not_protected(dir, true, protected_dirs)
}

#[cfg(not(any(unix, windows)))]
pub fn verify_dir_fd_not_protected_or_ancestor(
    _dir: &std::fs::File,
    protected_dirs: &[PathBuf],
) -> Result<(), String> {
    if protected_dirs.is_empty() {
        return Ok(());
    }
    Err("access denied: post-open protected directory verification is unavailable on this platform".into())
}

#[cfg(unix)]
fn verify_file_fd_against_ids(file: &std::fs::File, ids: &ProtectedIds) -> Result<(), String> {
    let meta = file.metadata().map_err(|e| format!("fstat: {e}"))?;
    let id = stat_dev_ino(&meta);
    if ids.dir_ids.contains(&id) || ids.file_ids.contains(&id) {
        return Err("access denied: file belongs to a protected Zenith directory".into());
    }
    if !ids.complete {
        return Err(
            "access denied: cannot verify file is not a hardlink to protected Zenith storage (protected directory inventory incomplete)"
                .into(),
        );
    }
    Ok(())
}

/// Post-open `fstat` `(dev, ino)` check (and `/proc/self/fd` on Linux) for an
/// opened regular file fd, catching hardlinks to any file inside protected
/// Zenith directories (`keys/`, `apps/`, `aot/`, `state.toml`, etc.) and TOCTOU swaps.
/// Fails closed if protected directory enumeration is incomplete.
#[cfg(unix)]
pub fn verify_file_fd_not_protected(
    file: &std::fs::File,
    protected_dirs: &[PathBuf],
) -> Result<(), String> {
    if protected_dirs.is_empty() {
        return Ok(());
    }
    if let Some(actual) = proc_fd_path(file) {
        check_not_protected(&actual, protected_dirs)?;
    }
    let ids = collect_protected_ids(protected_dirs);
    verify_file_fd_against_ids(file, &ids)
}

#[cfg(windows)]
pub fn verify_file_fd_not_protected(
    file: &std::fs::File,
    protected_dirs: &[PathBuf],
) -> Result<(), String> {
    crate::host_fs_windows::verify_handle_not_protected(file, false, protected_dirs)
}

#[cfg(not(any(unix, windows)))]
pub fn verify_file_fd_not_protected(
    _file: &std::fs::File,
    protected_dirs: &[PathBuf],
) -> Result<(), String> {
    if protected_dirs.is_empty() {
        return Ok(());
    }
    Err("access denied: post-open protected file verification is unavailable on this platform".into())
}

/// Return true if a raw Unix pathname carries a directory-implying suffix
/// (trailing `/`, `/.`, `/..`, or equals `.` / `..`), before `Path::file_name`
/// or `Path::parent` can strip it away.
#[cfg(unix)]
fn path_implies_dir_unix(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let b = path.as_os_str().as_bytes();
    b.ends_with(b"/") || b.ends_with(b"/.") || b == b"." || b == b".." || b.ends_with(b"/..")
}

#[cfg(unix)]
fn readlink_at_parent(parent_fd: &std::fs::File, c_name: &std::ffi::CStr) -> std::io::Result<PathBuf> {
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStringExt;
    let mut buf = vec![0u8; 4096];
    loop {
        // SAFETY: `parent_fd` is live, `c_name` is NUL-terminated, `buf` is writable.
        let n = unsafe {
            libc::readlinkat(
                parent_fd.as_raw_fd(),
                c_name.as_ptr(),
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
            )
        };
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let n = n as usize;
        if n < buf.len() {
            buf.truncate(n);
            return Ok(PathBuf::from(std::ffi::OsString::from_vec(buf)));
        }
        if buf.len() >= 65536 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "symlink target too long",
            ));
        }
        buf.resize(buf.len() * 2, 0);
    }
}

#[cfg(unix)]
fn open_path_unix(
    path: &Path,
    open_flags: OpenFlags,
    flags: DescriptorFlags,
    protected_dirs: &[PathBuf],
    depth: usize,
) -> std::io::Result<Descriptor> {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;

    if depth > 40 {
        return Err(std::io::Error::from_raw_os_error(libc::ELOOP));
    }
    if let Err(msg) = check_not_protected(path, protected_dirs) {
        return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, msg));
    }

    let read = flags.contains(DescriptorFlags::READ);
    let write = flags.contains(DescriptorFlags::WRITE);
    let mut mode = OpenMode::empty();
    if read {
        mode |= OpenMode::READ;
    }
    if write {
        mode |= OpenMode::WRITE;
    }
    let dir_perms = if flags.contains(DescriptorFlags::MUTATE_DIRECTORY) {
        FsPerms::ReadWrite
    } else {
        FsPerms::ReadOnly
    };

    let implies_dir = path_implies_dir_unix(path);
    if implies_dir
        && (open_flags.contains(OpenFlags::CREATE)
            || open_flags.contains(OpenFlags::EXCLUSIVE)
            || open_flags.contains(OpenFlags::TRUNCATE)
            || flags.contains(DescriptorFlags::WRITE))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotADirectory,
            "path implies a directory",
        ));
    }

    let want_dir = open_flags.contains(OpenFlags::DIRECTORY)
        || implies_dir
        || (!open_flags.contains(OpenFlags::CREATE) && path.file_name().is_none());
    if want_dir {
        let dir = open_parent_dir_nonblock(path)?;
        if let Err(msg) = verify_dir_fd_not_protected_or_ancestor(&dir, protected_dirs) {
            return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, msg));
        }
        return Ok(dir_descriptor(dir, dir_perms, mode | OpenMode::READ));
    }

    let Some(name) = path.file_name() else {
        let dir = open_parent_dir_nonblock(path)?;
        if let Err(msg) = verify_dir_fd_not_protected_or_ancestor(&dir, protected_dirs) {
            return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, msg));
        }
        return Ok(dir_descriptor(dir, dir_perms, mode | OpenMode::READ));
    };
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    // Open parent dir first (non-blocking) and verify it is not inside a protected dir.
    // Ancestors of protected dirs (like `$HOME`) stay allowed here because only the
    // child file is opened; directory descriptors are gated by `*_or_ancestor`.
    let parent_fd = open_parent_dir_nonblock(parent)?;
    if let Err(msg) = verify_dir_fd_not_protected(&parent_fd, protected_dirs) {
        return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, msg));
    }

    let c_name = std::ffi::CString::new(name.as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path"))?;
    let mut oflags = match (read || !write, write) {
        (true, true) => libc::O_RDWR,
        (false, true) => libc::O_WRONLY,
        _ => libc::O_RDONLY,
    };
    // Never follow symlinks on openat and never pass O_TRUNC before verification!
    oflags |= libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOCTTY;
    let create = open_flags.contains(OpenFlags::CREATE);
    if create {
        oflags |= libc::O_CREAT;
        if open_flags.contains(OpenFlags::EXCLUSIVE) {
            oflags |= libc::O_EXCL;
        }
    }
    // SAFETY: `parent_fd` is a live directory fd and `c_name` is NUL-terminated.
    let raw_fd = unsafe { libc::openat(parent_fd.as_raw_fd(), c_name.as_ptr(), oflags, 0o666) };
    if raw_fd < 0 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::ELOOP)
            && !create
            && !open_flags.contains(OpenFlags::EXCLUSIVE)
        {
            // Symlink encountered without CREATE/EXCLUSIVE: resolve and re-verify target parent.
            let target = readlink_at_parent(&parent_fd, &c_name)?;
            let next = if target.is_absolute() {
                target
            } else {
                parent.join(target)
            };
            return open_path_unix(&next, open_flags, flags, protected_dirs, depth + 1);
        }
        return Err(e);
    }
    // SAFETY: `raw_fd` was just returned by `openat` and is owned solely here.
    let file = unsafe { std::fs::File::from_raw_fd(raw_fd) };
    let meta = file.metadata()?;
    if meta.file_type().is_dir() {
        if let Err(msg) = verify_dir_fd_not_protected_or_ancestor(&file, protected_dirs) {
            return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, msg));
        }
        return Ok(dir_descriptor(file, dir_perms, mode | OpenMode::READ));
    }
    if let Err(msg) = verify_file_fd_not_protected(&file, protected_dirs) {
        return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, msg));
    }
    if !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "unsupported non-regular file type",
        ));
    }
    // Truncate ONLY after self-protection inode verification succeeded.
    if open_flags.contains(OpenFlags::TRUNCATE) {
        file.set_len(0)?;
    }
    let perms = if write { FsPerms::ReadWrite } else { FsPerms::ReadOnly };
    if mode.is_empty() {
        mode = OpenMode::READ;
    }
    Ok(file_descriptor(file, perms, mode))
}

fn open_path(
    path: &Path,
    open_flags: OpenFlags,
    flags: DescriptorFlags,
    protected_dirs: &[PathBuf],
) -> std::io::Result<Descriptor> {
    #[cfg(unix)]
    {
        open_path_unix(path, open_flags, flags, protected_dirs, 0)
    }
    #[cfg(not(unix))]
    {
        if let Err(msg) = check_not_protected(path, protected_dirs) {
            return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, msg));
        }
        let read = flags.contains(DescriptorFlags::READ);
        let write = flags.contains(DescriptorFlags::WRITE);
        let mut mode = OpenMode::empty();
        if read {
            mode |= OpenMode::READ;
        }
        if write {
            mode |= OpenMode::WRITE;
        }
        let want_dir = open_flags.contains(OpenFlags::DIRECTORY)
            || (!open_flags.contains(OpenFlags::CREATE) && path.is_dir());
        if want_dir {
            if is_path_protected_or_ancestor(path, protected_dirs) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "access denied: directory is a protected Zenith directory or one of its ancestors",
                ));
            }
            let dir = open_parent_dir_nonblock(path)?;
            if let Err(msg) = verify_dir_fd_not_protected_or_ancestor(&dir, protected_dirs) {
                return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, msg));
            }
            let perms = if flags.contains(DescriptorFlags::MUTATE_DIRECTORY) {
                FsPerms::ReadWrite
            } else {
                FsPerms::ReadOnly
            };
            return Ok(dir_descriptor(dir, perms, mode | OpenMode::READ));
        }
        let mut oo = OpenOptions::new();
        oo.read(read || !write).write(write);
        if open_flags.contains(OpenFlags::CREATE) {
            if open_flags.contains(OpenFlags::EXCLUSIVE) {
                oo.create_new(true);
            } else {
                oo.create(true);
            }
        }
        let file = oo.open(path)?;
        // Check the opened file itself, whatever `path` names by now, before truncating it.
        if let Err(msg) = verify_file_fd_not_protected(&file, protected_dirs) {
            return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, msg));
        }
        if !file.metadata()?.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "unsupported non-regular file type",
            ));
        }
        if open_flags.contains(OpenFlags::TRUNCATE) {
            file.set_len(0)?;
        }
        let perms = if write { FsPerms::ReadWrite } else { FsPerms::ReadOnly };
        if mode.is_empty() {
            mode = OpenMode::READ;
        }
        Ok(file_descriptor(file, perms, mode))
    }
}

/// temp-file -> write -> sync_all -> rename -> (unix) fsync parent dir.
/// On Unix, verifies the opened parent dir fd and performs `openat`/`renameat`
/// relative to that verified fd to eliminate TOCTOU symlink swaps. Windows has no
/// such calls; see `write_atomic_windows` for how it pins the directory instead.
pub fn write_atomic_blocking(
    target: &Path,
    data: &[u8],
    request_id: u64,
    protected_dirs: &[PathBuf],
) -> Result<(), String> {
    #[cfg(unix)]
    if path_implies_dir_unix(target) {
        return Err(format!(
            "write-atomic {}: path implies a directory",
            target.display()
        ));
    }
    check_not_protected(target, protected_dirs)?;
    let name = target
        .file_name()
        .ok_or_else(|| format!("{}: path has no file name", target.display()))?;
    let name_str = name
        .to_str()
        .ok_or_else(|| format!("{}: non-UTF-8 file name", target.display()))?;
    validate_child_name(name_str)
        .map_err(|e| format!("write-atomic {}: {e}", target.display()))?;

    let parent = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };

    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        use std::os::fd::{AsRawFd, FromRawFd};
        let mut tmp_name = std::ffi::OsString::from(".");
        tmp_name.push(name);
        tmp_name.push(format!(".zenith-tmp-{}-{request_id}", std::process::id()));
        let parent_dir = open_parent_dir_nonblock(&parent)
            .map_err(|e| format!("write-atomic {}: {e}", target.display()))?;
        verify_dir_fd_not_protected(&parent_dir, protected_dirs)?;
        let c_tmp = std::ffi::CString::new(tmp_name.as_os_str().as_bytes())
            .map_err(|_| format!("write-atomic {}: NUL in temp name", target.display()))?;
        let c_name = std::ffi::CString::new(name.as_bytes())
            .map_err(|_| format!("write-atomic {}: NUL in file name", target.display()))?;
        // Only create if absent and never follow a symlink.
        // SAFETY: `parent_dir` is a live directory fd and `c_tmp` is NUL-terminated.
        let fd = unsafe {
            libc::openat(
                parent_dir.as_raw_fd(),
                c_tmp.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                // Variadic, and `mode_t` is `u16` on macOS: pass the promoted type.
                0o600 as libc::c_uint,
            )
        };
        if fd < 0 {
            let e = std::io::Error::last_os_error();
            return Err(format!("write-atomic {}: {e}", target.display()));
        }
        // SAFETY: `fd` was just returned by `openat` and is owned solely here.
        let mut f = unsafe { std::fs::File::from_raw_fd(fd) };
        let result = (|| -> std::io::Result<()> {
            f.write_all(data)?;
            f.sync_all()?;
            drop(f);
            // SAFETY: `parent_dir` is live and both CStrings are NUL-terminated.
            let rc = unsafe {
                libc::renameat(
                    parent_dir.as_raw_fd(),
                    c_tmp.as_ptr(),
                    parent_dir.as_raw_fd(),
                    c_name.as_ptr(),
                )
            };
            if rc != 0 {
                return Err(std::io::Error::last_os_error());
            }
            let _ = parent_dir.sync_all();
            Ok(())
        })();
        if let Err(e) = result {
            // SAFETY: remove only the temp file we created inside `parent_dir`.
            unsafe { libc::unlinkat(parent_dir.as_raw_fd(), c_tmp.as_ptr(), 0) };
            return Err(format!("write-atomic {}: {e}", target.display()));
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        let _ = request_id;
        crate::host_fs_windows::write_atomic_windows(&parent, name_str, data, protected_dirs)
            .map_err(|e| format!("write-atomic {}: {e}", target.display()))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (parent, data, request_id);
        Err("write-atomic is not supported on this platform".into())
    }
}

/// Open a user-chosen file (picker, drag-and-drop, CLI) read-only, rejecting
/// anything but a regular file and failing closed if the file resides inside a
/// protected Zenith directory (or is hardlinked/symlinked to one). `O_NONBLOCK`
/// keeps a FIFO from hanging the opening thread. `with_parent` is false under
/// the `strict` profile, so the parent directory is never even opened. When
/// `with_parent` is true, parent access is still refused if the parent is a
/// protected Zenith directory OR an ancestor of one (e.g. `$HOME`).
pub fn open_user_file(
    path: &Path,
    with_parent: bool,
    protected_dirs: &[PathBuf],
) -> std::io::Result<PickedFile> {
    if let Err(msg) = check_not_protected(path, protected_dirs) {
        return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, msg));
    }
    let mut oo = OpenOptions::new();
    oo.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        oo.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let file = oo.open(path)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    // Fail closed if the file belongs to a protected dir or verification fails.
    if let Err(msg) = verify_file_fd_not_protected(&file, protected_dirs) {
        return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, msg));
    }
    let parent = if with_parent {
        let dir = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        if is_path_protected_or_ancestor(dir, protected_dirs) {
            None
        } else {
            open_parent_dir_nonblock(dir)
                .ok()
                .filter(|d| verify_dir_fd_not_protected_or_ancestor(d, protected_dirs).is_ok())
        }
    } else {
        None
    };
    let display_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string_lossy().into_owned());
    Ok(PickedFile {
        display_name,
        path: path.to_path_buf(),
        file,
        parent,
    })
}

/// Open a dropped file on the Tokio blocking pool (never on the winit main
/// thread) and deliver it as an unsolicited `file-opened`. Counted as in flight
/// until done so idle detection waits for it; unopenable paths are skipped.
pub fn open_user_file_async(
    services: &Arc<Services>,
    path: PathBuf,
    with_parent: bool,
    protected_dirs: Arc<Vec<PathBuf>>,
) {
    if !services.try_begin_unsolicited() {
        eprintln!(
            "zenith-host: dropped file {}: skipped (too many in-flight requests)",
            path.display()
        );
        return;
    }
    let worker = Arc::clone(services);
    services.tokio.spawn_blocking(move || {
        let c = match open_user_file(&path, with_parent, &protected_dirs) {
            Ok(p) => Some(Completion::FileOpened(p)),
            Err(e) => {
                eprintln!("zenith-host: dropped file {}: skipped: {e}", path.display());
                None
            }
        };
        worker.finish(c);
    });
}

/// Compute aggregate read byte ceiling from an optional host headroom reading:
/// `None` (unknown/non-Linux) falls back to [`MAX_BLOB_BYTES`]; `Some(0)`
/// (exhausted cgroup headroom) stays `0` rather than granting 4 GiB.
pub fn compute_read_budget(headroom: Option<u64>) -> u64 {
    match headroom {
        None => MAX_BLOB_BYTES,
        Some(b) => (b / 2).min(MAX_BLOB_BYTES),
    }
}

/// Byte ceiling for aggregate in-flight/queued `read-descriptor-to-blob` and
/// `list-dir` buffers: half of host remaining memory budget
/// (`system::read_memory_budget_opt`), capped by [`MAX_BLOB_BYTES`].
pub fn read_budget_bytes() -> u64 {
    compute_read_budget(crate::system::read_memory_budget_opt())
}

/// Positional read that never moves the descriptor's cursor.
#[cfg(unix)]
fn read_at(f: &std::fs::File, buf: &mut [u8], offset: u64) -> std::io::Result<usize> {
    std::os::unix::fs::FileExt::read_at(f, buf, offset)
}

/// Windows has no cursor-free positional read; `seek_read` moves the handle's
/// file pointer (documented M4a limitation on that platform).
#[cfg(windows)]
fn read_at(f: &std::fs::File, buf: &mut [u8], offset: u64) -> std::io::Result<usize> {
    std::os::windows::fs::FileExt::seek_read(f, buf, offset)
}

/// Read a whole regular file from offset 0 into a fresh buffer while charging
/// `budget` up to `cap`. Checked against the metadata size up front and again
/// while reading, so a growing (or lying) file and concurrent requests cannot
/// exceed `cap`; allocation uses `try_reserve*` so OOM is an `Err`, never an
/// abort. Never `mmap`s (DEC-007).
pub fn read_file_to_vec(
    file: &std::fs::File,
    cap: u64,
    budget: &Arc<ReadBudget>,
) -> Result<(Vec<u8>, ReadReservation), String> {
    let meta = file.metadata().map_err(|e| format!("stat: {e}"))?;
    if !meta.file_type().is_file() {
        return Err("not a regular file".into());
    }
    read_loop(file, meta.len(), cap, budget)
}

fn read_loop(
    file: &std::fs::File,
    expected: u64,
    cap: u64,
    budget: &Arc<ReadBudget>,
) -> Result<(Vec<u8>, ReadReservation), String> {
    use std::io::ErrorKind::Interrupted;
    let over = |n: u64| format!("file size {n} bytes exceeds the read budget of {cap} bytes");
    if expected > cap {
        return Err(over(expected));
    }
    let expected_usize = usize::try_from(expected).map_err(|_| over(expected))?;
    let mut reservation = budget.try_reserve_capped(expected, cap).ok_or_else(|| {
        format!(
            "aggregate read budget of {cap} bytes exceeded (requested {expected} bytes, {} reserved)",
            budget.reserved()
        )
    })?;
    let mut buf: Vec<u8> = Vec::new();
    buf.try_reserve_exact(expected_usize)
        .map_err(|e| format!("allocating {expected_usize} bytes failed: {e}"))?;
    buf.resize(expected_usize, 0);
    let mut filled = 0usize;
    let mut probe = [0u8; 16 * 1024];
    loop {
        if filled < buf.len() {
            match read_at(file, &mut buf[filled..], filled as u64) {
                Ok(0) => {
                    buf.truncate(filled); // file shrank since stat
                    buf.shrink_to_fit();
                    reservation.shrink_to(buf.capacity() as u64);
                    break;
                }
                Ok(n) => filled += n,
                Err(e) if e.kind() == Interrupted => {}
                Err(e) => return Err(format!("read: {e}")),
            }
            continue;
        }
        // At the expected end: probe for data appended since stat.
        let n = match read_at(file, &mut probe, filled as u64) {
            Ok(n) => n,
            Err(e) if e.kind() == Interrupted => continue,
            Err(e) => return Err(format!("read: {e}")),
        };
        if n == 0 {
            break;
        }
        let new_len = filled as u64 + n as u64;
        if new_len > cap {
            return Err(over(new_len));
        }
        if buf.capacity() - buf.len() < n {
            // Amortized growth, never reserving past `cap`, and charge the full
            // capacity delta to the aggregate budget BEFORE allocating so the
            // reservation always covers retained `Vec` capacity.
            let target = buf.capacity().saturating_mul(2).min(cap as usize).max(filled + n);
            let cap_delta = target.saturating_sub(buf.capacity()) as u64;
            if !reservation.try_grow_capped(cap_delta, cap) {
                return Err(format!(
                    "aggregate read budget of {cap} bytes exceeded while growing ({} reserved)",
                    budget.reserved()
                ));
            }
            buf.try_reserve_exact(target - buf.len())
                .map_err(|e| format!("allocating {target} bytes failed: {e}"))?;
        }
        buf.extend_from_slice(&probe[..n]);
        filled += n;
    }
    // Trim any unused slack so queued completions never retain uncharged capacity.
    buf.shrink_to_fit();
    reservation.shrink_to(buf.capacity() as u64);
    Ok((buf, reservation))
}

/// `open-child` name rule: exactly one normal path component.
pub fn validate_child_name(name: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        crate::host_fs_windows::validate_windows_child(name)?;
    }
    if name.is_empty() {
        return Err("name is empty".into());
    }
    if name.contains('\0') {
        return Err("name contains NUL".into());
    }
    if name.contains('/') || name.contains('\\') {
        return Err("name must not contain path separators".into());
    }
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err("name must be a single normal path component".into()),
    }
}

/// Open `name` (already validated) inside `dir`, read-only, refusing symlinks
/// (`O_NOFOLLOW`) and never blocking on FIFOs (`O_NONBLOCK`); regular files only.
#[cfg(unix)]
pub fn open_child_file(dir: &std::fs::File, name: &str) -> std::io::Result<std::fs::File> {
    use std::os::fd::{AsRawFd, FromRawFd};
    let cname = std::ffi::CString::new(name)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "name contains NUL"))?;
    // SAFETY: `dir` is a live fd for the duration of the call and `cname` is NUL-terminated.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            cname.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOCTTY,
        )
    };
    if fd < 0 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::ELOOP) {
            return Err(std::io::Error::new(e.kind(), "is a symbolic link (refused)"));
        }
        return Err(e);
    }
    // SAFETY: `fd` was just returned by `openat` and is owned by nobody else.
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    if !file.metadata()?.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok(file)
}

#[cfg(windows)]
pub fn open_child_file(dir: &std::fs::File, name: &str) -> std::io::Result<std::fs::File> {
    crate::host_fs_windows::open_child_file_windows(dir, name)
}

#[cfg(not(any(unix, windows)))]
pub fn open_child_file(_dir: &std::fs::File, _name: &str) -> std::io::Result<std::fs::File> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "open-child is not supported on this platform yet",
    ))
}

/// Owned `DIR*` stream, closed on drop.
#[cfg(unix)]
struct DirStream(std::ptr::NonNull<libc::DIR>);

#[cfg(unix)]
impl Drop for DirStream {
    fn drop(&mut self) {
        // SAFETY: the stream came from `fdopendir` and is closed exactly once.
        unsafe { libc::closedir(self.0.as_ptr()) };
    }
}

#[cfg(unix)]
fn clear_errno() {
    #[cfg(target_os = "linux")]
    // SAFETY: the errno location is thread-local and always valid to write.
    unsafe {
        *libc::__errno_location() = 0;
    }
    #[cfg(target_os = "android")]
    // SAFETY: the errno location is thread-local and always valid to write.
    unsafe {
        *libc::__errno() = 0;
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    // SAFETY: the errno location is thread-local and always valid to write.
    unsafe {
        *libc::__error() = 0;
    }
}

/// Sorted names of `dir`'s direct entries (no `.`/`..`), read through an
/// independent stream (`openat(dir, ".")` + `fdopendir`) so the original
/// descriptor's position is untouched. Non-UTF-8 names are skipped; a read
/// error mid-stream ends the listing with the entries read so far. Bounded by
/// `max_entries`, `max_bytes`, and the process-wide `budget` (`agg_cap`).
#[cfg(unix)]
pub fn list_dir_blocking_capped(
    dir: &std::fs::File,
    max_entries: usize,
    max_bytes: usize,
    budget: &Arc<ReadBudget>,
    agg_cap: u64,
) -> Result<(Vec<String>, ReadReservation), String> {
    use std::os::fd::AsRawFd;
    // SAFETY: `dir` is a live fd; the path is a NUL-terminated literal.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c".".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!("open: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: `fd` is freshly opened and owned here; on success the stream owns it.
    let Some(dp) = std::ptr::NonNull::new(unsafe { libc::fdopendir(fd) }) else {
        let e = std::io::Error::last_os_error();
        // SAFETY: `fdopendir` failed, so `fd` is still ours to close.
        unsafe { libc::close(fd) };
        return Err(format!("fdopendir: {e}"));
    };
    let stream = DirStream(dp);
    let mut reservation = budget
        .try_reserve_capped(0, agg_cap)
        .ok_or_else(|| format!("aggregate read budget of {agg_cap} bytes exceeded"))?;
    let mut names: Vec<String> = Vec::new();
    let mut total_bytes: usize = 0;
    loop {
        clear_errno(); // `readdir` reports end-of-stream vs error only via errno
        // SAFETY: `stream` is an open DIR*.
        let ent = unsafe { libc::readdir(stream.0.as_ptr()) };
        if ent.is_null() {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error().is_some_and(|c| c != 0) {
                eprintln!("zenith-host: list-dir: stopped early: {e}");
            }
            break;
        }
        // SAFETY: `ent` is a live entry. `&raw const` takes the address of `d_name`
        // without forming an intermediate `&[c_char; 256]` reference (glibc's
        // `dirent` buffer can be shorter than 256 bytes past `d_name`; matches Rust
        // stdlib's `library/std/src/sys/fs/unix.rs`).
        let name_ptr = unsafe { (&raw const (*ent).d_name).cast::<libc::c_char>() };
        // SAFETY: `d_name` is NUL-terminated and valid until the next `readdir`, and
        // `name` is not used after that.
        let name = unsafe { std::ffi::CStr::from_ptr(name_ptr) };
        let bytes = name.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        if let Ok(s) = std::str::from_utf8(bytes) {
            if names.len() >= max_entries {
                return Err(format!("directory exceeds entry limit ({max_entries})"));
            }
            let entry_bytes = s.len().saturating_add(size_of::<String>());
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
            let mut owned = String::new();
            owned
                .try_reserve_exact(s.len())
                .map_err(|e| format!("directory entry allocation failed: {e}"))?;
            owned.push_str(s);
            names.push(owned);
            total_bytes = next_bytes;
        }
    }
    drop(stream);
    names.sort_unstable();
    Ok((names, reservation))
}

#[cfg(windows)]
pub fn list_dir_blocking_capped(
    dir: &std::fs::File,
    max_entries: usize,
    max_bytes: usize,
    budget: &Arc<ReadBudget>,
    agg_cap: u64,
) -> Result<(Vec<String>, ReadReservation), String> {
    crate::host_fs_windows::list_dir_windows(dir, max_entries, max_bytes, budget, agg_cap)
}

#[cfg(not(any(unix, windows)))]
pub fn list_dir_blocking_capped(
    _dir: &std::fs::File,
    _max_entries: usize,
    _max_bytes: usize,
    _budget: &Arc<ReadBudget>,
    _agg_cap: u64,
) -> Result<(Vec<String>, ReadReservation), String> {
    Err("list-dir is not supported on this platform yet".into())
}

/// The readable OS directory behind `d`, or why it is not usable.
fn readable_dir(d: &Descriptor) -> Result<Arc<std::fs::File>, &'static str> {
    match d {
        Descriptor::Dir(d) if d.open_mode.contains(OpenMode::READ) => Ok(Arc::clone(&d.dir)),
        Descriptor::Dir(_) => Err("directory descriptor is not readable"),
        Descriptor::File(_) => Err("descriptor is not a directory"),
    }
}

impl Host for FsCtx<'_> {
    fn open_host_path(
        &mut self,
        path: Resource<HostPath>,
        open_flags: OpenFlags,
        flags: DescriptorFlags,
    ) -> wasmtime::Result<Result<Resource<Descriptor>, String>> {
        if !self.profile.profile.allows_host_fs() {
            return Ok(Err(format!(
                "open-host-path is unavailable under the `{}` profile",
                self.profile.profile.as_env()
            )));
        }
        let p = self.table.get(&path)?.path.clone();
        match open_path(&p, open_flags, flags, &self.profile.protected_dirs) {
            Ok(desc) => Ok(Ok(self.table.push(desc)?)),
            Err(e) => Ok(Err(format!("open-host-path {}: {e}", p.display()))),
        }
    }

    fn write_atomic(
        &mut self,
        path: Resource<HostPath>,
        data: Resource<HostBlob>,
    ) -> wasmtime::Result<u64> {
        let target = self.table.get(&path)?.path.clone();
        // Zero-copy hand-off: the worker shares the blob's `Arc<BlobData>`
        // (keeping its BlobBudget reservation alive until the write finishes).
        let bytes = Arc::clone(&self.table.get(&data)?.data);
        let services = Arc::clone(self.services);
        if !self.profile.profile.allows_host_fs() {
            let msg = format!(
                "write-atomic is unavailable under the `{}` profile",
                self.profile.profile.as_env()
            );
            return services.reject_option_a(|id| Completion::WriteDone(id, Err(msg)));
        }
        services.try_reserve_completion_slot()?;
        let Some(id) = services.try_next_request_id() else {
            return services.reject_option_a(|id| {
                Completion::WriteDone(id, Err("too many in-flight requests".into()))
            });
        };
        let protected = Arc::clone(&self.profile.protected_dirs);
        let worker = Arc::clone(&services);
        services.tokio.spawn_blocking(move || {
            let r = write_atomic_blocking(&target, &bytes, id, &protected);
            worker.complete(Completion::WriteDone(id, r));
        });
        Ok(id)
    }

    fn read_descriptor_to_blob(&mut self, file: Resource<Descriptor>) -> wasmtime::Result<u64> {
        // Sharing the `Arc` keeps the OS handle alive even if the guest drops
        // its descriptor while the read is in flight.
        let src = match self.table.get(&file)? {
            Descriptor::File(f) if f.open_mode.contains(OpenMode::READ) => Ok(Arc::clone(&f.file)),
            Descriptor::File(_) => Err("descriptor is not open for reading"),
            Descriptor::Dir(_) => Err("descriptor is a directory, not a file"),
        };
        let services = Arc::clone(self.services);
        let f = match src {
            Err(e) => {
                return services.reject_option_a(|id| {
                    Completion::ReadDone(id, Err(format!("read-descriptor-to-blob: {e}")))
                });
            }
            Ok(f) => f,
        };
        services.try_reserve_completion_slot()?;
        let Some(id) = services.try_next_request_id() else {
            return services.reject_option_a(|id| {
                Completion::ReadDone(
                    id,
                    Err("read-descriptor-to-blob: too many in-flight requests".into()),
                )
            });
        };
        let worker = Arc::clone(&services);
        services.tokio.spawn_blocking(move || {
            let cap = read_budget_bytes().min(worker.blob_budget.cap());
            let r = read_file_to_vec(&f, cap, &worker.blob_budget)
                // Seamless transfer: zero double-charging.
                .map(|(bytes, res)| HostBlob::from_reserved(bytes, res))
                .map_err(|e| format!("read-descriptor-to-blob: {e}"));
            worker.complete(Completion::ReadDone(id, r));
        });
        Ok(id)
    }

    fn list_dir(&mut self, dir: Resource<Descriptor>) -> wasmtime::Result<u64> {
        let src = readable_dir(self.table.get(&dir)?);
        let services = Arc::clone(self.services);
        let d = match src {
            Err(e) => {
                return services.reject_option_a(|id| {
                    Completion::DirListed(id, Err(format!("list-dir: {e}")))
                });
            }
            Ok(d) => d,
        };
        services.try_reserve_completion_slot()?;
        let Some(id) = services.try_next_request_id() else {
            return services.reject_option_a(|id| {
                Completion::DirListed(id, Err("list-dir: too many in-flight requests".into()))
            });
        };
        let worker = Arc::clone(&services);
        services.tokio.spawn_blocking(move || {
            let agg_cap = read_budget_bytes().min(worker.blob_budget.cap());
            let r = list_dir_blocking_capped(
                &d,
                MAX_DIR_ENTRIES,
                MAX_DIR_BYTES,
                &worker.blob_budget,
                agg_cap,
            )
            .map_err(|e| format!("list-dir: {e}"));
            worker.complete(Completion::DirListed(id, r));
        });
        Ok(id)
    }

    fn open_child(
        &mut self,
        dir: Resource<Descriptor>,
        name: String,
    ) -> wasmtime::Result<Result<Resource<Descriptor>, String>> {
        let d = match readable_dir(self.table.get(&dir)?) {
            Ok(d) => d,
            Err(e) => return Ok(Err(format!("open-child: {e}"))),
        };
        if let Err(e) = validate_child_name(&name) {
            return Ok(Err(format!("open-child {name:?}: {e}")));
        }
        match open_child_file(&d, &name) {
            Ok(f) => {
                if let Err(msg) = verify_file_fd_not_protected(&f, &self.profile.protected_dirs) {
                    return Ok(Err(format!("open-child {name:?}: {msg}")));
                }
                Ok(Ok(self
                    .table
                    .push(file_descriptor(f, FsPerms::ReadOnly, OpenMode::READ))?))
            }
            Err(e) => Ok(Err(format!("open-child {name:?}: {e}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Seek, SeekFrom};
    #[cfg(unix)]
    use std::os::unix::ffi::OsStrExt;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    use crate::clipboard::{ClipboardHandle, ClipboardMode};
    use crate::runner::WakeSignal;

    static SEQ: AtomicU64 = AtomicU64::new(0);

    /// Exclusively created temp dir; removes itself on drop and restores
    /// permissions ONLY on paths explicitly registered via [`Tmp::chmod`].
    struct Tmp {
        root: PathBuf,
        #[cfg(unix)]
        chmod_restore: Vec<PathBuf>,
    }
    impl Tmp {
        fn new(tag: &str) -> Self {
            let pid = std::process::id();
            for _ in 0..1024 {
                let seq = SEQ.fetch_add(1, Ordering::Relaxed);
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos());
                let p = std::env::temp_dir()
                    .join(format!("zenith-hostfs-{tag}-{pid}-{nanos}-{seq}"));
                match std::fs::create_dir(&p) {
                    Ok(()) => {
                        return Self {
                            root: p,
                            #[cfg(unix)]
                            chmod_restore: Vec::new(),
                        };
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("failed to create temp dir {}: {e}", p.display()),
                }
            }
            panic!("exhausted attempts to create unique temp dir for {tag}");
        }
        fn file(&self, name: &str, data: &[u8]) -> PathBuf {
            let p = self.root.join(name);
            std::fs::write(&p, data).unwrap();
            p
        }
        #[cfg(unix)]
        fn chmod(&mut self, path: PathBuf, mode: u32) {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            self.chmod_restore.push(path);
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            #[cfg(unix)]
            for p in &self.chmod_restore {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755));
            }
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    /// `File::open` cannot open directories on Windows.
    fn open_dir(p: &Path) -> std::fs::File {
        open_parent_dir_nonblock(p).unwrap()
    }

    struct Env {
        table: ResourceTable,
        services: Arc<Services>,
        profile: HostProfile,
        _rt: tokio::runtime::Runtime,
    }

    fn env() -> Env {
        env_with_profile(HostProfile::default())
    }

    fn env_with_profile(profile: HostProfile) -> Env {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let services = Arc::new(Services::new(
            WakeSignal::new(),
            rt.handle().clone(),
            ClipboardHandle::spawn(ClipboardMode::Mock),
        ));
        Env {
            table: ResourceTable::new(),
            services,
            profile,
            _rt: rt,
        }
    }

    impl Env {
        fn cx(&mut self) -> FsCtx<'_> {
            FsCtx {
                table: &mut self.table,
                profile: &self.profile,
                services: &self.services,
            }
        }
        fn push_dir(&mut self, p: &Path) -> Resource<Descriptor> {
            let d = open_dir(p);
            self.table.push(dir_descriptor(d, FsPerms::ReadOnly, OpenMode::READ)).unwrap()
        }
        fn push_file(&mut self, f: std::fs::File) -> Resource<Descriptor> {
            self.table.push(file_descriptor(f, FsPerms::ReadOnly, OpenMode::READ)).unwrap()
        }
        fn wait(&self) -> Completion {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let mut v = self.services.take_completions();
                if !v.is_empty() {
                    assert_eq!(v.len(), 1);
                    assert_eq!(self.services.in_flight(), 0);
                    return v.remove(0);
                }
                assert!(Instant::now() < deadline, "completion timed out");
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        fn open_child(&mut self, dir: &Resource<Descriptor>, name: &str) -> Result<Resource<Descriptor>, String> {
            Host::open_child(&mut self.cx(), borrow(dir), name.to_string()).unwrap()
        }
    }

    fn borrow<T: 'static>(r: &Resource<T>) -> Resource<T> {
        Resource::new_borrow(r.rep())
    }

    fn os_file(env: &Env, r: &Resource<Descriptor>) -> Arc<std::fs::File> {
        match env.table.get(r).unwrap() {
            Descriptor::File(f) => Arc::clone(&f.file),
            Descriptor::Dir(_) => panic!("expected file"),
        }
    }

    #[test]
    fn child_names_are_strictly_validated() {
        assert!(validate_child_name("photo.png").is_ok());
        assert!(validate_child_name(".hidden").is_ok());
        assert!(validate_child_name("..x").is_ok());
        for bad in ["", ".", "..", "../x", "a/b", "a\\b", "/", "/etc", "a\0b", "x/", "./x"] {
            assert!(validate_child_name(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn open_child_opens_regular_file_read_only() {
        let t = Tmp::new("child-ok");
        t.file("a.txt", b"abc");
        let mut e = env();
        let d = e.push_dir(&t.root);
        let f = e.open_child(&d, "a.txt").expect("open-child a.txt");
        match e.table.get(&f).unwrap() {
            Descriptor::File(file) => {
                assert_eq!(file.perms, FsPerms::ReadOnly);
                assert_eq!(file.open_mode, OpenMode::READ);
            }
            Descriptor::Dir(_) => panic!("expected file"),
        }
        let mut s = String::new();
        std::io::Read::read_to_string(&mut &*os_file(&e, &f), &mut s).unwrap();
        assert_eq!(s, "abc");
    }

    #[test]
    fn open_child_rejects_traversal_symlinks_subdirs_and_bad_descriptors() {
        let t = Tmp::new("child-bad");
        let target = t.file("real.txt", b"x");
        std::fs::create_dir(t.root.join("sub")).unwrap();
        t.file("sub/inner.txt", b"y");
        let mut e = env();
        let d = e.push_dir(&t.root);
        for bad in ["..", ".", "../x", "a/b", "sub/inner.txt", "a\\b", "", "a\0b"] {
            assert!(e.open_child(&d, bad).is_err(), "accepted {bad:?}");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&target, t.root.join("link")).unwrap();
            let err = e.open_child(&d, "link").unwrap_err();
            assert!(err.contains("symbolic link"), "{err}");
            // FIFO: O_NONBLOCK means no hang, then rejected as non-regular.
            let fifo = std::ffi::CString::new(t.root.join("fifo").as_os_str().as_bytes()).unwrap();
            // SAFETY: valid NUL-terminated path.
            assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
            assert!(e.open_child(&d, "fifo").is_err());
        }
        let err = e.open_child(&d, "sub").unwrap_err();
        assert!(err.contains("not a regular file"), "{err}");
        assert!(e.open_child(&d, "missing").is_err());
        // A file descriptor is not a directory.
        let f = e.push_file(std::fs::File::open(&target).unwrap());
        let err = e.open_child(&f, "real.txt").unwrap_err();
        assert!(err.contains("not a directory"), "{err}");
        // A directory descriptor without read access is refused.
        let wd = e
            .table
            .push(dir_descriptor(
                open_dir(&t.root),
                FsPerms::ReadOnly,
                OpenMode::WRITE,
            ))
            .unwrap();
        assert!(e.open_child(&wd, "real.txt").is_err());
        assert_eq!(e.services.in_flight(), 0);
    }

    #[test]
    fn read_to_blob_reads_from_offset_zero_without_moving_cursor() {
        // Windows moves the cursor, see `read_at`.
        let cursor_after = if cfg!(windows) { 13 } else { 7 };
        let t = Tmp::new("read-ok");
        let p = t.file("data.bin", b"hello, zenith");
        let mut f = std::fs::File::open(&p).unwrap();
        f.seek(SeekFrom::Start(7)).unwrap();
        let probe = f.try_clone().unwrap(); // dup shares the open file description's offset
        let mut e = env();
        let r = e.push_file(f);
        let id = Host::read_descriptor_to_blob(&mut e.cx(), borrow(&r)).unwrap();
        // Guest drops its descriptor while the read may still be in flight.
        e.table.delete(r).unwrap();
        match e.wait() {
            Completion::ReadDone(got, Ok(blob)) => {
                assert_eq!(got, id);
                assert_eq!(&blob.data[..], b"hello, zenith");
                assert_eq!(e.services.blob_budget.reserved(), 13);
                drop(blob);
                assert_eq!(e.services.blob_budget.reserved(), 0);
            }
            _ => panic!("expected ReadDone(Ok)"),
        }
        assert_eq!((&probe).stream_position().unwrap(), cursor_after);
    }

    #[test]
    fn read_to_blob_rejects_directory_and_unreadable_descriptors() {
        let t = Tmp::new("read-bad");
        let p = t.file("w.bin", b"zz");
        let mut e = env();
        let d = e.push_dir(&t.root);
        let id = Host::read_descriptor_to_blob(&mut e.cx(), borrow(&d)).unwrap();
        match e.wait() {
            Completion::ReadDone(got, Err(msg)) => {
                assert_eq!(got, id);
                assert!(msg.contains("directory"), "{msg}");
            }
            _ => panic!("expected ReadDone(Err)"),
        }
        let wf = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
        let w = e.table.push(file_descriptor(wf, FsPerms::ReadWrite, OpenMode::WRITE)).unwrap();
        Host::read_descriptor_to_blob(&mut e.cx(), borrow(&w)).unwrap();
        assert!(matches!(e.wait(), Completion::ReadDone(_, Err(_))));
    }

    #[test]
    fn read_enforces_byte_budget_upfront_and_while_growing() {
        let t = Tmp::new("read-cap");
        let p = t.file("ten.bin", b"0123456789");
        let f = std::fs::File::open(&p).unwrap();
        let b = Arc::new(ReadBudget::with_cap(100));
        let (v, r1) = read_file_to_vec(&f, 10, &b).unwrap();
        assert_eq!(v, b"0123456789");
        assert_eq!(b.reserved(), 10);
        // Aggregate budget: a second read while r1 is held must fail against cap=15.
        let err = read_file_to_vec(&f, 15, &b).unwrap_err();
        assert!(err.contains("aggregate read budget"), "{err}");
        drop(r1);
        assert_eq!(b.reserved(), 0);

        let err = read_file_to_vec(&f, 9, &b).unwrap_err();
        assert!(err.contains("exceeds the read budget"), "{err}");
        // Metadata said 2 bytes but the file holds 10 (grew / lied).
        assert!(read_loop(&f, 2, 5, &b).is_err());
        assert_eq!(b.reserved(), 0);
        assert_eq!(read_loop(&f, 2, 10, &b).unwrap().0, b"0123456789");
        // Metadata said 20 bytes but the file shrank to 10; buf shrinks and reservation >= capacity.
        let (v, r_shrank) = read_loop(&f, 20, 100, &b).unwrap();
        assert_eq!(v, b"0123456789");
        assert_eq!(v.capacity(), 10);
        assert_eq!(b.reserved(), v.capacity() as u64);
        drop(r_shrank);
        assert_eq!(b.reserved(), 0);
        // Zero headroom (exhausted cgroup) must NOT fall back to 4 GiB.
        assert_eq!(compute_read_budget(Some(0)), 0);
        assert_eq!(compute_read_budget(Some(100)), 50);
        assert_eq!(compute_read_budget(None), MAX_BLOB_BYTES);
        // Empty file.
        let empty = std::fs::File::open(t.file("empty", b"")).unwrap();
        assert!(read_file_to_vec(&empty, 0, &b).unwrap().0.is_empty());
        assert!(read_budget_bytes() > 0 && read_budget_bytes() <= MAX_BLOB_BYTES);
    }

    #[test]
    fn list_dir_returns_sorted_utf8_names_and_keeps_cursor() {
        #[cfg_attr(windows, expect(unused_mut, reason = "only `chmod` needs it"))]
        let mut t = Tmp::new("list-ok");
        for n in ["b.txt", "a.png", "C", ".dot"] {
            t.file(n, b"");
        }
        std::fs::create_dir(t.root.join("zdir")).unwrap();
        // Unreadable subdirectory: still a listed name (listing reads names only).
        let locked = t.root.join("locked");
        std::fs::create_dir(&locked).unwrap();
        #[cfg(unix)]
        t.chmod(locked, 0o000);
        // Non-UTF-8 name: skipped without failing the listing. Linux only: APFS refuses
        // to create such a name (EILSEQ).
        #[cfg(target_os = "linux")]
        {
            let bad = std::ffi::OsStr::from_bytes(b"bad\xff\xfe");
            std::fs::write(t.root.join(bad), b"").unwrap();
        }

        let mut e = env();
        let d = e.push_dir(&t.root);
        let expect: Vec<String> =
            [".dot", "C", "a.png", "b.txt", "locked", "zdir"].map(String::from).to_vec();
        for _ in 0..2 {
            let id = Host::list_dir(&mut e.cx(), borrow(&d)).unwrap();
            match e.wait() {
                Completion::DirListed(got, Ok((names, res))) => {
                    assert_eq!(got, id);
                    assert_eq!(names, expect);
                    assert!(e.services.blob_budget.reserved() > 0);
                    drop(res);
                    assert_eq!(e.services.blob_budget.reserved(), 0);
                }
                _ => panic!("expected DirListed(Ok)"),
            }
        }
        // Entry and byte limits are enforced cleanly without aborting.
        let dir_file = open_dir(&t.root);
        let b = Arc::new(ReadBudget::with_cap(100));
        assert!(list_dir_blocking_capped(&dir_file, 3, MAX_DIR_BYTES, &b, u64::MAX).is_err());
        assert_eq!(b.reserved(), 0);
        assert!(list_dir_blocking_capped(&dir_file, MAX_DIR_ENTRIES, 16, &b, u64::MAX).is_err());
        assert_eq!(b.reserved(), 0);
        assert!(list_dir_blocking_capped(&dir_file, MAX_DIR_ENTRIES, MAX_DIR_BYTES, &b, 16).is_err());
        assert_eq!(b.reserved(), 0);

        // Repeated listings agree: each uses its own `openat(dir, ".")` stream and
        // never reads (or seeks) the guest's descriptor itself.
        let empty = Tmp::new("list-empty");
        let ed = e.push_dir(&empty.root);
        Host::list_dir(&mut e.cx(), borrow(&ed)).unwrap();
        assert!(matches!(e.wait(), Completion::DirListed(_, Ok((v, _))) if v.is_empty()));
    }

    #[test]
    fn list_dir_rejects_file_and_unreadable_descriptors() {
        let t = Tmp::new("list-bad");
        let p = t.file("f", b"");
        let mut e = env();
        let f = e.push_file(std::fs::File::open(&p).unwrap());
        let id = Host::list_dir(&mut e.cx(), borrow(&f)).unwrap();
        match e.wait() {
            Completion::DirListed(got, Err(msg)) => {
                assert_eq!(got, id);
                assert!(msg.contains("not a directory"), "{msg}");
            }
            _ => panic!("expected DirListed(Err)"),
        }
        let wd = e
            .table
            .push(dir_descriptor(
                open_dir(&t.root),
                FsPerms::ReadOnly,
                OpenMode::WRITE,
            ))
            .unwrap();
        Host::list_dir(&mut e.cx(), borrow(&wd)).unwrap();
        assert!(matches!(e.wait(), Completion::DirListed(_, Err(_))));
    }

    #[test]
    fn user_file_opener_rejects_non_regular_and_honors_parent_flag() {
        let t = Tmp::new("user-open");
        let p = t.file("pic.png", b"png");
        let got = open_user_file(&p, true, &[]).unwrap();
        assert_eq!(got.display_name, "pic.png");
        assert!(got.parent.is_some());
        assert!(open_user_file(&p, false, &[]).unwrap().parent.is_none());
        assert!(open_user_file(&t.root, true, &[]).is_err());
        assert!(open_user_file(&t.root.join("missing"), true, &[]).is_err());
    }

    #[test]
    fn dropped_file_open_is_tracked_then_delivered_or_skipped() {
        let t = Tmp::new("drop");
        let p = t.file("d.txt", b"d");
        let e = env();
        open_user_file_async(&e.services, p, false, Arc::new(vec![]));
        match e.wait() {
            Completion::FileOpened(pf) => {
                assert_eq!(pf.display_name, "d.txt");
                assert!(pf.parent.is_none());
            }
            _ => panic!("expected FileOpened"),
        }
        open_user_file_async(&e.services, t.root.clone(), false, Arc::new(vec![])); // a directory: skipped
        let deadline = Instant::now() + Duration::from_secs(10);
        while e.services.in_flight() != 0 {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(!e.services.has_completions());
    }

    /// Links and inode checks throughout; `windows_tests` has the Windows counterparts.
    #[cfg(unix)]
    #[test]
    fn capability_profiles_scoped_strict_and_host_self_protection() {
        use crate::state::{CapabilityProfile, HostState};
        let t = Tmp::new("profiles");
        let normal = t.root.join("normal");
        let protected = t.root.join("zenith-data");
        std::fs::create_dir_all(&normal).unwrap();
        std::fs::create_dir_all(protected.join("keys")).unwrap();
        std::fs::create_dir_all(protected.join("apps")).unwrap();
        let ok_file = t.file("normal/doc.txt", b"ok");
        let key_file = t.file("zenith-data/keys/cache.hmac", b"secret");
        let state_file = t.file("zenith-data/state.toml", b"state-secret");
        let app_file = t.file("zenith-data/apps/app.wasm", b"wasm-secret");
        let ancestor_file = t.file("direct-in-parent.txt", b"hello-home");
        // Symlink inside normal pointing to protected dir and key file.
        let link_to_dir = normal.join("link-dir");
        std::os::unix::fs::symlink(&protected, &link_to_dir).unwrap();
        let link_to_key = normal.join("link-key");
        std::os::unix::fs::symlink(&key_file, &link_to_key).unwrap();
        // Dangling symlink pointing to non-existent file inside protected dir.
        let dangling_link = normal.join("dangling");
        std::os::unix::fs::symlink(protected.join("keys/new.tmp"), &dangling_link).unwrap();
        // Hardlinks outside protected dir pointing to key file and non-key protected files.
        let hardlink_key = normal.join("hardlink-key");
        std::fs::hard_link(&key_file, &hardlink_key).unwrap();
        let hardlink_state = normal.join("hardlink-state");
        std::fs::hard_link(&state_file, &hardlink_state).unwrap();
        let hardlink_app = normal.join("hardlink-app");
        std::fs::hard_link(&app_file, &hardlink_app).unwrap();

        // 1. `scoped`: denies open-host-path & write-atomic, keeps read-only parent_dir.
        let mut e = env_with_profile(HostProfile::with_protected_dirs(
            CapabilityProfile::Scoped,
            vec![protected.clone()],
        ));
        let hp = HostHostPath::from_utf8(&mut e.cx(), ok_file.to_string_lossy().into_owned()).unwrap();
        let r = Host::open_host_path(&mut e.cx(), borrow(&hp), OpenFlags::empty(), DescriptorFlags::READ).unwrap();
        assert!(r.unwrap_err().contains("`scoped`"));
        let blob = e.table.push(HostBlob::new(b"x".to_vec())).unwrap();
        Host::write_atomic(&mut e.cx(), borrow(&hp), borrow(&blob)).unwrap();
        assert!(matches!(e.wait(), Completion::WriteDone(_, Err(m)) if m.contains("`scoped`")));
        let pf = open_user_file(&ok_file, true, &e.profile.protected_dirs).unwrap();
        assert!(pf.parent.is_some());
        // Verify HostState::push_opened grants ReadOnly parent_dir under scoped.
        let gpu = crate::gpu::Gpu::new_headless(16, 16).unwrap();
        let (notifier, _poll) = crate::gpu::PollThread::spawn(Arc::clone(&gpu.global)).unwrap();
        let mut hs = HostState {
            wasi: wasmtime_wasi::WasiCtx::builder().build(),
            table: ResourceTable::new(),
            services: Arc::clone(&e.services),
            profile: e.profile.clone(),
            shell: crate::shell::ShellState::new(None, gpu.surface_config()),
            system: crate::system::SystemState::new(false),
            gpu: gpu.shared(notifier),
            canceller: crate::worker::EpochCanceller::new(crate::runner::build_engine().unwrap()),
            limiter: crate::worker::MemLimiter::new(crate::runner::POOL_MAX_MEMORY_BYTES as u64),
            workers: None,
            workers_disabled: false,
        };
        let opened = hs.push_opened(pf).unwrap();
        let parent_res = opened.parent_dir.expect("scoped must keep parent_dir");
        match hs.table.get(&parent_res).unwrap() {
            Descriptor::Dir(d) => {
                assert_eq!(d.perms, FsPerms::ReadOnly);
                assert_eq!(d.open_mode, OpenMode::READ);
            }
            Descriptor::File(_) => panic!("expected dir descriptor"),
        }
        // M03: open_user_file MUST fail closed for protected files (key, state, app).
        for prot in [&key_file, &state_file, &app_file] {
            let err = open_user_file(prot, true, &e.profile.protected_dirs)
                .err()
                .expect("open_user_file must reject protected file");
            assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        }
        // Hardlink/symlink to protected files must also fail closed in open_user_file.
        for alias in [&hardlink_key, &hardlink_state, &hardlink_app, &link_to_key] {
            let err = open_user_file(alias, true, &e.profile.protected_dirs)
                .err()
                .expect("open_user_file must reject alias to protected file");
            assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        }
        // M02: file directly in an ancestor of protected dir opens safely with parent = None!
        let pf_anc = open_user_file(&ancestor_file, true, &e.profile.protected_dirs).unwrap();
        assert!(pf_anc.parent.is_none(), "must NOT grant ancestor directory descriptor");

        // M05: open-child rejects external hardlinks to protected key & non-key files.
        let normal_dir = e.push_dir(&normal);
        assert!(e.open_child(&normal_dir, "doc.txt").is_ok());
        for bad_child in ["hardlink-key", "hardlink-state", "hardlink-app"] {
            assert!(
                e.open_child(&normal_dir, bad_child).is_err(),
                "open-child must reject hardlink {bad_child}"
            );
        }

        // 2. `strict`: denies both AND omits parent_dir.
        let mut e = env_with_profile(HostProfile::with_protected_dirs(
            CapabilityProfile::Strict,
            vec![protected.clone()],
        ));
        let hp = HostHostPath::from_utf8(&mut e.cx(), ok_file.to_string_lossy().into_owned()).unwrap();
        let r = Host::open_host_path(&mut e.cx(), borrow(&hp), OpenFlags::empty(), DescriptorFlags::READ).unwrap();
        assert!(r.unwrap_err().contains("`strict`"));
        let pf = open_user_file(&ok_file, e.profile.profile.grants_parent_dir(), &e.profile.protected_dirs).unwrap();
        assert!(pf.parent.is_none());

        // 3. `host`: allows normal dir, denies protected dir and ancestors via all vectors.
        let mut e = env_with_profile(HostProfile::with_protected_dirs(
            CapabilityProfile::Host,
            vec![protected.clone()],
        ));
        let hp = HostHostPath::from_utf8(&mut e.cx(), ok_file.to_string_lossy().into_owned()).unwrap();
        assert!(Host::open_host_path(&mut e.cx(), borrow(&hp), OpenFlags::empty(), DescriptorFlags::READ).unwrap().is_ok());
        // M02: opening an ancestor directory (parent of protected, or `/`) is denied.
        for anc in [t.root.clone(), PathBuf::from("/")] {
            let hp_anc = HostHostPath::from_utf8(&mut e.cx(), anc.to_string_lossy().into_owned()).unwrap();
            assert!(
                Host::open_host_path(&mut e.cx(), borrow(&hp_anc), OpenFlags::DIRECTORY, DescriptorFlags::READ)
                    .unwrap()
                    .is_err(),
                "host profile must reject ancestor dir {}",
                anc.display()
            );
        }
        // Opening a regular file directly inside an ancestor dir still succeeds.
        let hp_anc_file = HostHostPath::from_utf8(&mut e.cx(), ancestor_file.to_string_lossy().into_owned()).unwrap();
        assert!(
            Host::open_host_path(&mut e.cx(), borrow(&hp_anc_file), OpenFlags::empty(), DescriptorFlags::READ)
                .unwrap()
                .is_ok()
        );
        // Direct protected path, nested non-existent child, `..` traversal, symlinks, dangling symlink.
        let traversal = normal.join("..").join("zenith-data").join("keys").join("cache.hmac");
        let nested_missing = protected.join("deep").join("missing").join("file.bin");
        let link_nested = link_to_dir.join("new-sub").join("evil.bin");
        for bad in [
            protected.clone(),
            key_file.clone(),
            nested_missing,
            traversal,
            link_to_dir.clone(),
            link_to_key.clone(),
            dangling_link,
            link_nested,
        ] {
            let hp = HostHostPath::from_utf8(&mut e.cx(), bad.to_string_lossy().into_owned()).unwrap();
            let r = Host::open_host_path(&mut e.cx(), borrow(&hp), OpenFlags::CREATE, DescriptorFlags::READ | DescriptorFlags::WRITE).unwrap();
            assert!(r.is_err(), "host profile must reject {}", bad.display());
            let blob = e.table.push(HostBlob::new(b"x".to_vec())).unwrap();
            Host::write_atomic(&mut e.cx(), borrow(&hp), borrow(&blob)).unwrap();
            assert!(
                matches!(e.wait(), Completion::WriteDone(_, Err(_))),
                "write-atomic must reject {}",
                bad.display()
            );
        }
        // M04: hardlinks to key AND non-key protected files rejected WITH TRUNCATE, leaving targets intact!
        for (hard, orig, expected) in [
            (&hardlink_key, &key_file, b"secret".as_slice()),
            (&hardlink_state, &state_file, b"state-secret".as_slice()),
            (&hardlink_app, &app_file, b"wasm-secret".as_slice()),
        ] {
            let f_hard = std::fs::File::open(hard).unwrap();
            assert!(verify_file_fd_not_protected(&f_hard, &e.profile.protected_dirs).is_err());
            let hp_hard = HostHostPath::from_utf8(&mut e.cx(), hard.to_string_lossy().into_owned()).unwrap();
            assert!(
                Host::open_host_path(
                    &mut e.cx(),
                    borrow(&hp_hard),
                    OpenFlags::CREATE | OpenFlags::TRUNCATE,
                    DescriptorFlags::READ | DescriptorFlags::WRITE,
                )
                .unwrap()
                .is_err(),
                "must reject TRUNCATE on hardlink {}",
                hard.display()
            );
            assert_eq!(std::fs::read(orig).unwrap(), expected, "protected file was truncated!");
        }
        // Dir fd post-open check catches protected dir, its subdir, and ancestors.
        let sub_dir = protected.join("keys");
        let d_sub = std::fs::File::open(&sub_dir).unwrap();
        assert!(verify_dir_fd_not_protected(&d_sub, &e.profile.protected_dirs).is_err());
        let d_anc = std::fs::File::open(&t.root).unwrap();
        assert!(verify_dir_fd_not_protected(&d_anc, &e.profile.protected_dirs).is_ok());
        assert!(verify_dir_fd_not_protected_or_ancestor(&d_anc, &e.profile.protected_dirs).is_err());
        let d_ok = std::fs::File::open(&normal).unwrap();
        assert!(verify_dir_fd_not_protected_or_ancestor(&d_ok, &e.profile.protected_dirs).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn incomplete_protected_inventory_fails_closed() {
        use crate::state::CapabilityProfile;
        let mut t = Tmp::new("inv-incomplete");
        let root_a = t.root.join("prot-a");
        let root_b = t.root.join("prot-b");
        let normal = t.root.join("normal");
        std::fs::create_dir_all(root_a.join("d1/d2")).unwrap();
        std::fs::create_dir_all(&root_b).unwrap();
        std::fs::create_dir_all(&normal).unwrap();
        t.file("prot-a/f1", b"a1");
        t.file("prot-a/f2", b"a2");
        t.file("prot-a/f3", b"a3");
        t.file("prot-a/d1/d2/deep", b"deep");
        let b_file = t.file("prot-b/secret", b"b-secret");
        let ok_file = t.file("normal/ok.txt", b"untouched");

        let ok_fd = std::fs::File::open(&ok_file).unwrap();
        let b_fd = std::fs::File::open(&b_file).unwrap();
        let b_id = stat_dev_ino(&b_fd.metadata().unwrap());

        // 1. Entry cap hit on root_a marks inventory incomplete (fails closed on
        //    unrelated ok_file) AND does not starve root_b's independent inventory.
        let ids_cap = collect_protected_ids_with_limits(
            &[root_a.clone(), root_b.clone()],
            64,
            2,
        );
        assert!(!ids_cap.complete, "entry cap must mark inventory incomplete");
        assert!(
            ids_cap.file_ids.contains(&b_id),
            "root_b must not be starved by root_a's entry cap"
        );
        assert!(verify_file_fd_against_ids(&ok_fd, &ids_cap).is_err());

        // 2. Depth cap hit marks inventory incomplete and fails closed.
        let ids_depth = collect_protected_ids_with_limits(std::slice::from_ref(&root_a), 0, 1000);
        assert!(!ids_depth.complete, "depth cap must mark inventory incomplete");
        assert!(verify_file_fd_against_ids(&ok_fd, &ids_depth).is_err());

        // 3. Unreadable subdirectory inside protected root fails closed across
        //    verify_file_fd_not_protected, open_user_file, open_child, open_host_path.
        // SAFETY: `geteuid` has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            let locked = root_a.join("locked");
            std::fs::create_dir(&locked).unwrap();
            t.chmod(locked, 0o000);
            let protected = vec![root_a];
            let err = verify_file_fd_not_protected(&ok_fd, &protected).unwrap_err();
            assert!(err.contains("incomplete"), "{err}");

            let uerr = open_user_file(&ok_file, true, &protected).err().unwrap();
            assert_eq!(uerr.kind(), std::io::ErrorKind::PermissionDenied);

            let mut e = env_with_profile(HostProfile::with_protected_dirs(
                CapabilityProfile::Host,
                protected,
            ));
            let d = e.push_dir(&normal);
            assert!(e.open_child(&d, "ok.txt").is_err());
            let hp = HostHostPath::from_utf8(&mut e.cx(), ok_file.to_string_lossy().into_owned()).unwrap();
            assert!(
                Host::open_host_path(
                    &mut e.cx(),
                    borrow(&hp),
                    OpenFlags::CREATE | OpenFlags::TRUNCATE,
                    DescriptorFlags::READ | DescriptorFlags::WRITE,
                )
                .unwrap()
                .is_err()
            );
            assert_eq!(std::fs::read(&ok_file).unwrap(), b"untouched");
        }
    }

    #[test]
    fn case_insensitive_protected_paths_catch_existing_and_nonexistent_roots() {
        let t = Tmp::new("case-prot");
        let existing_root = t.root.join("zenith-existing");
        let nonexistent_root = t.root.join("zenith-future");
        std::fs::create_dir_all(existing_root.join("keys")).unwrap();
        let prot = vec![existing_root.clone(), nonexistent_root.clone()];

        // Existing protected root accessed with uppercase / mixed case.
        assert!(is_path_under_protected_with_case(
            &t.root.join("ZENITH-EXISTING/KEYS/cache.hmac"),
            &prot,
            true,
        ));
        assert!(is_path_under_protected_with_case(
            &t.root.join("Zenith-Existing"),
            &prot,
            true,
        ));

        // Non-existent protected root (e.g. before first compile) accessed with different casing.
        assert!(is_path_under_protected_with_case(
            &t.root.join("ZENITH-FUTURE/keys/cache.hmac"),
            &prot,
            true,
        ));
        assert!(is_path_under_protected_with_case(
            &t.root.join("Zenith-Future"),
            &prot,
            true,
        ));

        // Ancestor check with existing parent of a non-existent protected root.
        assert!(is_path_protected_or_ancestor_with_case(&t.root, &prot, true));
        let non_prot = t.root.join("zenith-other/file.txt");
        assert!(!is_path_under_protected_with_case(&non_prot, &prot, true));
        assert!(!is_path_protected_or_ancestor_with_case(&non_prot, &prot, true));

        // Even when the protected root does not exist yet on disk, its existing parent
        // directory is recorded in `ancestor_ids` so directory opens on the parent fail.
        let parent_fd = open_dir(&t.root);
        assert!(verify_dir_fd_not_protected_or_ancestor(&parent_fd, &[nonexistent_root]).is_err());

        #[cfg(target_os = "macos")]
        {
            assert!(is_path_under_protected(
                &t.root.join("ZENITH-FUTURE/keys/cache.hmac"),
                &prot,
            ));
            assert!(is_path_under_protected(
                &t.root.join("ZENITH-EXISTING/Keys/cache.hmac"),
                &prot,
            ));
        }
    }

    /// First run on macOS: `~/Library/Application Support` exists, `zenith` in it does not.
    #[test]
    fn missing_protected_root_keeps_siblings_accessible() {
        use crate::state::CapabilityProfile;
        let t = Tmp::new("missing-root");
        let support = t.root.join("Application Support");
        let sibling = support.join("OtherApp");
        // Shares a name prefix with the protected directory, but is not below it.
        let similar = support.join("zenith-notes");
        std::fs::create_dir_all(sibling.join("nested")).unwrap();
        std::fs::create_dir(&similar).unwrap();
        let in_sibling = t.file("Application Support/OtherApp/doc.txt", b"doc");
        let in_parent = t.file("Application Support/loose.txt", b"loose");
        let missing = support.join("zenith");
        // The second root also lacks its parent, so the walk starts further up.
        let prot = vec![missing.clone(), support.join("absent/zenith")];

        // The existing parent is an ancestor, never a protected directory itself.
        #[cfg(unix)]
        {
            let ids = collect_protected_ids(&prot);
            assert!(ids.complete && ids.dir_ids.is_empty() && ids.file_ids.is_empty());
            let id = |p: &Path| stat_dev_ino(&std::fs::metadata(p).unwrap());
            assert!(ids.ancestor_ids.contains(&id(&support)));
            assert!(!ids.ancestor_ids.contains(&id(&sibling)));
        }

        let mut e = env_with_profile(HostProfile::with_protected_dirs(CapabilityProfile::Host, prot.clone()));
        let mut open = |p: &Path, open_flags, flags| {
            let hp = HostHostPath::from_utf8(&mut e.cx(), p.to_string_lossy().into_owned()).unwrap();
            Host::open_host_path(&mut e.cx(), borrow(&hp), open_flags, flags).unwrap()
        };
        let (read, rw) = (DescriptorFlags::READ, DescriptorFlags::READ | DescriptorFlags::WRITE);
        for dir in [&sibling, &sibling.join("nested"), &similar] {
            open(dir, OpenFlags::DIRECTORY, read).unwrap_or_else(|m| panic!("{}: {m}", dir.display()));
        }
        for file in [&in_sibling, &in_parent] {
            open(file, OpenFlags::empty(), rw).unwrap_or_else(|m| panic!("{}: {m}", file.display()));
        }
        for new in [sibling.join("new.txt"), support.join("new.txt")] {
            open(&new, OpenFlags::CREATE, rw).unwrap_or_else(|m| panic!("{}: {m}", new.display()));
        }
        assert!(open(&support, OpenFlags::DIRECTORY, read).is_err(), "leads to the protected root");
        assert!(open(&missing.join("keys"), OpenFlags::CREATE, rw).is_err());

        assert!(open_user_file(&in_sibling, true, &prot).unwrap().parent.is_some());
        write_atomic_blocking(&sibling.join("saved.txt"), b"x", 1, &prot).unwrap();
        // The same on case-insensitive file systems.
        for (path, protected) in [(&sibling, false), (&similar, false), (&support.join("ZENITH/keys"), true)] {
            assert_eq!(is_path_protected_or_ancestor_with_case(path, &prot, true), protected);
        }
    }

    use wasi_fs_types::{
        DescriptorFlags as Wdf, ErrorCode, OpenFlags as Wof, PathFlags as Wpf,
    };

    fn rw() -> Wdf {
        Wdf::READ | Wdf::WRITE
    }

    /// `normal/{ok.txt,sub/note.txt}` next to the protected `zenith-data/keys/cache.hmac`.
    struct OpenAt {
        t: Tmp,
        dir: std::fs::File,
        perms: FsPerms,
        subdirs: bool,
        prot: Vec<PathBuf>,
    }

    impl OpenAt {
        fn new(tag: &str) -> Self {
            let t = Tmp::new(tag);
            std::fs::create_dir_all(t.root.join("normal/sub")).unwrap();
            std::fs::create_dir_all(t.root.join("zenith-data/keys")).unwrap();
            t.file("zenith-data/keys/cache.hmac", b"key-bytes");
            t.file("normal/ok.txt", b"original");
            t.file("normal/sub/note.txt", b"in-sub");
            Self {
                dir: open_dir(&t.root.join("normal")),
                perms: FsPerms::ReadWrite,
                subdirs: true,
                prot: vec![t.root.join("zenith-data")],
                t,
            }
        }
        /// As an app with the `scoped` profile.
        fn scoped(tag: &str) -> Self {
            Self { perms: FsPerms::ReadOnly, subdirs: false, ..Self::new(tag) }
        }
        fn open(&self, path: &str, open_flags: Wof, flags: Wdf) -> Result<Descriptor, ErrorCode> {
            let follow = Wpf::SYMLINK_FOLLOW;
            open_at_sandboxed(
                &self.dir, path, follow, open_flags, flags, self.perms, self.subdirs, &self.prot,
            )
        }
        /// Open for reading.
        fn read(&self, path: &str) -> Result<Descriptor, ErrorCode> {
            self.open(path, Wof::empty(), Wdf::READ)
        }
        /// What `path` below the temp dir holds.
        fn on_disk(&self, path: &str) -> Vec<u8> {
            std::fs::read(self.t.root.join(path)).unwrap()
        }
    }

    fn contents(d: Descriptor) -> String {
        match d {
            Descriptor::File(f) => std::io::read_to_string(&*f.file).unwrap(),
            Descriptor::Dir(_) => panic!("expected file"),
        }
    }

    macro_rules! assert_code {
        ($result:expr, $code:pat, $($what:tt)+) => {
            match $result {
                Err($code) => {}
                Err(e) => panic!("{}: {e:?}", format_args!($($what)+)),
                Ok(_) => panic!("{}: opened", format_args!($($what)+)),
            }
        };
    }

    #[test]
    fn wasi_linker_builds_with_the_shadowed_open_at() {
        let engine = crate::runner::build_engine().unwrap();
        assert!(crate::runner::build_linker(&engine).is_ok());
    }

    #[test]
    fn wasi_open_at_opens_files_and_directories_below_the_descriptor() {
        let o = OpenAt::new("at-read");
        for path in ["ok.txt", "./ok.txt", "sub/../ok.txt", "sub/.././sub/..//ok.txt"] {
            assert_eq!(contents(o.read(path).unwrap()), "original", "{path}");
        }
        assert_eq!(contents(o.read("sub/note.txt").unwrap()), "in-sub");
        for path in ["sub", "sub/", "sub/.", ".", "./", "sub/..", "sub/../sub"] {
            for open_flags in [Wof::empty(), Wof::DIRECTORY] {
                match o.open(path, open_flags, Wdf::READ) {
                    Ok(Descriptor::Dir(d)) => assert_eq!(d.perms, FsPerms::ReadWrite),
                    Ok(Descriptor::File(_)) => panic!("{path}: a file"),
                    Err(e) => panic!("{path}: {e:?}"),
                }
            }
        }
        // A returned directory works as the base of the next open.
        let Ok(Descriptor::Dir(sub)) = o.read("sub") else { panic!("expected dir") };
        let open_in_sub = |path| {
            let (follow, none) = (Wpf::SYMLINK_FOLLOW, Wof::empty());
            open_at_sandboxed(&sub.dir, path, follow, none, Wdf::READ, sub.perms, true, &o.prot)
        };
        assert_eq!(contents(open_in_sub("note.txt").unwrap()), "in-sub");
        assert_code!(open_in_sub("../ok.txt"), ErrorCode::NotPermitted, "above sub");

        assert_code!(o.read("missing"), ErrorCode::NoEntry, "missing");
        assert_code!(o.read("missing/a"), ErrorCode::NoEntry, "missing/a");
        assert_code!(o.read("ok.txt/a"), ErrorCode::NotDirectory, "ok.txt/a");
        assert_code!(o.open("ok.txt", Wof::DIRECTORY, Wdf::READ), ErrorCode::NotDirectory, "a file");
        for path in ["sub", ".", "sub/.."] {
            assert_code!(o.open(path, Wof::empty(), rw()), ErrorCode::IsDirectory, "write {path}");
            assert_code!(o.open(path, Wof::CREATE, rw()), ErrorCode::IsDirectory, "create {path}");
            assert_code!(o.open(path, Wof::TRUNCATE, rw()), ErrorCode::IsDirectory, "truncate {path}");
        }
    }

    #[test]
    fn wasi_open_at_creates_and_truncates_only_when_asked() {
        let o = OpenAt::new("at-create");
        let write = |path: &str, open_flags, data: &[u8]| match o.open(path, open_flags, rw()) {
            Ok(Descriptor::File(f)) => std::io::Write::write_all(&mut &*f.file, data).unwrap(),
            Ok(Descriptor::Dir(_)) => panic!("{path}: a directory"),
            Err(e) => panic!("{path}: {e:?}"),
        };
        write("sub/new.txt", Wof::CREATE, b"new");
        assert_eq!(o.on_disk("normal/sub/new.txt"), b"new");
        write("sub/only.txt", Wof::CREATE | Wof::EXCLUSIVE, b"only");
        assert_eq!(o.on_disk("normal/sub/only.txt"), b"only");

        // Without TRUNCATE, an existing file keeps its contents.
        write("ok.txt", Wof::empty(), b"");
        write("ok.txt", Wof::CREATE, b"O");
        assert_eq!(o.on_disk("normal/ok.txt"), b"Original");
        for open_flags in [Wof::empty(), Wof::TRUNCATE] {
            for path in ["ok.txt", "sub"] {
                let flags = Wof::CREATE | Wof::EXCLUSIVE | open_flags;
                assert_code!(o.open(path, flags, rw()), ErrorCode::Exist, "exclusive {path}");
            }
        }
        assert_eq!(o.on_disk("normal/ok.txt"), b"Original");
        write("ok.txt", Wof::TRUNCATE, b"T");
        assert_eq!(o.on_disk("normal/ok.txt"), b"T");
        write("ok.txt", Wof::CREATE | Wof::TRUNCATE, b"");
        assert_eq!(o.on_disk("normal/ok.txt"), b"");

        assert_code!(o.open("no", Wof::TRUNCATE, rw()), ErrorCode::NoEntry, "truncate missing");
        assert_code!(o.open("no/a", Wof::CREATE, rw()), ErrorCode::NoEntry, "missing parent");
        assert!(!o.t.root.join("normal/no").exists());
        let both = Wof::DIRECTORY | Wof::CREATE;
        assert_code!(o.open("sub", both, Wdf::READ), ErrorCode::Invalid, "create a directory");
    }

    #[test]
    fn wasi_open_at_stays_below_the_descriptor() {
        let o = OpenAt::new("at-escape");
        for path in [
            "..",
            "../",
            "../normal/ok.txt",
            "../zenith-data/keys/cache.hmac",
            "sub/../..",
            "sub/../../normal/ok.txt",
            "./../normal",
            "/",
            "/etc/passwd",
        ] {
            assert_code!(o.read(path), ErrorCode::NotPermitted, "{path}");
            assert_code!(o.open(path, Wof::CREATE, rw()), ErrorCode::NotPermitted, "create {path}");
        }
        // Leaving through a directory that does not exist is no way out either.
        assert_code!(o.read("missing/../../x"), ErrorCode::NoEntry, "missing/../../x");
        assert_code!(o.read(""), ErrorCode::NoEntry, "empty");
        assert_code!(o.read("ok.txt\0"), ErrorCode::Invalid, "NUL");
    }

    #[test]
    fn wasi_open_at_refuses_protected_storage_but_not_its_neighbours() {
        let mut o = OpenAt::new("at-protected");
        let key = "zenith-data/keys/cache.hmac";
        std::fs::hard_link(o.t.root.join(key), o.t.root.join("normal/hardlink-key")).unwrap();
        let ways = [
            (Wof::empty(), Wdf::READ),
            (Wof::empty(), rw()),
            (Wof::TRUNCATE, rw()),
            (Wof::CREATE | Wof::TRUNCATE, rw()),
        ];
        for (open_flags, flags) in ways {
            assert_code!(o.open("hardlink-key", open_flags, flags), ErrorCode::Access, "hard link");
        }

        // Guests never get this descriptor, but should one contain protected storage:
        o.dir = open_dir(&o.t.root);
        for (open_flags, flags) in ways {
            assert_code!(o.open(key, open_flags, flags), ErrorCode::Access, "{open_flags:?}");
        }
        for path in [".", "zenith-data", "zenith-data/keys", "normal/.."] {
            assert_code!(o.read(path), ErrorCode::Access, "{path}");
        }
        assert_code!(o.open("zenith-data/new", Wof::CREATE, rw()), ErrorCode::Access, "create");
        // Unix leaves an empty file behind.
        #[cfg(windows)]
        assert!(!o.t.root.join("zenith-data/new").exists());
        assert_eq!(o.on_disk(key), b"key-bytes");

        assert!(matches!(o.read("normal"), Ok(Descriptor::Dir(_))));
        assert_eq!(contents(o.read("normal/ok.txt").unwrap()), "original");
        assert!(o.open("normal/new.txt", Wof::CREATE, rw()).is_ok());
    }

    #[test]
    fn wasi_open_at_only_reads_below_a_read_only_descriptor() {
        let mut o = OpenAt::new("at-readonly");
        o.perms = FsPerms::ReadOnly;
        for (path, open_flags, flags) in [
            ("ok.txt", Wof::empty(), Wdf::WRITE),
            ("ok.txt", Wof::empty(), rw()),
            ("ok.txt", Wof::TRUNCATE, Wdf::READ),
            ("new.txt", Wof::CREATE, Wdf::READ),
            ("new.txt", Wof::CREATE | Wof::EXCLUSIVE, Wdf::READ),
            ("ok.txt", Wof::CREATE | Wof::EXCLUSIVE, Wdf::READ),
            ("sub", Wof::empty(), Wdf::MUTATE_DIRECTORY),
            ("sub", Wof::DIRECTORY, Wdf::READ | Wdf::MUTATE_DIRECTORY),
            (".", Wof::empty(), Wdf::READ | Wdf::MUTATE_DIRECTORY),
            ("sub/..", Wof::empty(), Wdf::READ | Wdf::MUTATE_DIRECTORY),
        ] {
            let opened = o.open(path, open_flags, flags);
            assert_code!(opened, ErrorCode::ReadOnly, "{path} {open_flags:?} {flags:?}");
        }
        assert_eq!(o.on_disk("normal/ok.txt"), b"original");
        assert!(!o.t.root.join("normal/new.txt").exists());
        match o.read("ok.txt") {
            Ok(Descriptor::File(f)) => assert_eq!(f.perms, FsPerms::ReadOnly),
            _ => panic!("expected file"),
        }
        match o.open("sub", Wof::DIRECTORY, Wdf::READ) {
            Ok(Descriptor::Dir(d)) => {
                assert_eq!(d.perms, FsPerms::ReadOnly);
                assert_eq!(guest_flags(Descriptor::Dir(d)), Wdf::READ);
            }
            _ => panic!("expected dir"),
        }
    }

    /// What a guest gets from `descriptor.get-flags`.
    fn guest_flags(descriptor: Descriptor) -> Wdf {
        use wasi_fs_types::HostDescriptorWithStore;
        use wasmtime_wasi::filesystem::{WasiFilesystem, WasiFilesystemCtx, WasiFilesystemCtxView};

        type State = (WasiFilesystemCtx, ResourceTable);
        let mut table = ResourceTable::new();
        let fd = table.push(descriptor).unwrap();
        let engine = crate::runner::build_engine().unwrap();
        let mut store = wasmtime::Store::<State>::new(&engine, (Default::default(), table));
        store.set_epoch_deadline(1);
        let flags = store.run_concurrent(async move |accessor| {
            let fs = accessor.with_getter::<WasiFilesystem>(|(ctx, table): &mut State| {
                WasiFilesystemCtxView { ctx, table }
            });
            WasiFilesystem::get_flags(&fs, fd).await
        });
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        match rt.block_on(flags).unwrap() {
            Ok(flags) => flags,
            Err(e) => panic!("get-flags: {e:?}"),
        }
    }

    #[test]
    fn wasi_open_at_reports_mutate_directory_only_where_requested() {
        let o = OpenAt::new("at-mutate");
        let mutate = Wdf::READ | Wdf::MUTATE_DIRECTORY;
        for path in ["sub", "sub/", "sub/.", ".", "sub/..", "sub/../sub"] {
            for open_flags in [Wof::empty(), Wof::DIRECTORY] {
                for flags in [Wdf::READ, mutate] {
                    let dir = o.open(path, open_flags, flags).unwrap_or_else(|e| panic!("{path}: {e:?}"));
                    assert!(matches!(dir, Descriptor::Dir(_)), "{path}");
                    assert_eq!(guest_flags(dir), flags, "{path}");
                }
            }
            // It is not a way to open a directory for writing.
            let write = o.open(path, Wof::empty(), mutate | Wdf::WRITE);
            assert!(matches!(write, Err(ErrorCode::IsDirectory | ErrorCode::NotDirectory)), "{path}");
        }
        // On a file it means nothing, least of all write access.
        assert_eq!(guest_flags(o.open("ok.txt", Wof::empty(), mutate).unwrap()), Wdf::READ);
        assert_eq!(guest_flags(o.open("ok.txt", Wof::empty(), rw()).unwrap()), rw());
    }

    #[test]
    fn wasi_open_at_directory_suffix_never_opens_or_truncates_a_file() {
        let o = OpenAt::new("at-suffix");
        for path in ["ok.txt/", "ok.txt//", "ok.txt/.", "ok.txt/./", "ok.txt/.."] {
            assert_code!(o.read(path), ErrorCode::NotDirectory, "{path}");
            for open_flags in [Wof::TRUNCATE, Wof::CREATE, Wof::CREATE | Wof::TRUNCATE] {
                assert_code!(o.open(path, open_flags, rw()), ErrorCode::NotDirectory, "{path}");
            }
        }
        assert_code!(o.open("new/", Wof::CREATE, rw()), ErrorCode::NotDirectory, "new/");
        assert!(!o.t.root.join("normal/new").exists());
        assert_eq!(o.on_disk("normal/ok.txt"), b"original");
    }

    #[cfg(unix)]
    #[test]
    fn wasi_open_at_confines_unix_symlinks_and_rejects_fifos() {
        let o = OpenAt::new("at-unix");
        let normal = o.t.root.join("normal");
        let link = |target: &str, name: &str| {
            std::os::unix::fs::symlink(target, normal.join(name)).unwrap();
        };
        let key = o.t.root.join("zenith-data/keys/cache.hmac");
        link("sub/note.txt", "rel-ok");
        link(key.to_str().unwrap(), "abs-escape");
        link("../zenith-data/keys/cache.hmac", "rel-escape");
        link("ok.txt/", "link-slash");
        link("ok.txt/.", "link-dot");

        for bad in ["link-slash", "link-dot"] {
            assert!(o.open(bad, Wof::CREATE | Wof::TRUNCATE, rw()).is_err(), "{bad}");
        }
        assert_eq!(o.on_disk("normal/ok.txt"), b"original");
        for bad in ["abs-escape", "rel-escape"] {
            assert_code!(o.read(bad), ErrorCode::NotPermitted, "{bad}");
        }
        assert_eq!(contents(o.read("rel-ok").unwrap()), "in-sub");
        let (stay, none) = (Wpf::empty(), Wof::empty());
        let unfollowed =
            open_at_sandboxed(&o.dir, "rel-ok", stay, none, Wdf::READ, o.perms, true, &o.prot);
        assert_code!(unfollowed, ErrorCode::Loop, "rel-ok");

        // Non-regular special file (FIFO): O_NONBLOCK prevents hang, rejected with ErrorCode::Invalid.
        let fifo = std::ffi::CString::new(normal.join("pipe.fifo").as_os_str().as_bytes()).unwrap();
        // SAFETY: valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert_code!(o.read("pipe.fifo"), ErrorCode::Invalid, "fifo");
    }

    /// Paths that lead into, through or out of a directory, whether or not it exists.
    const NOT_DIRECT: [&str; 14] = [
        "sub/",
        "./sub/",
        "sub/.",
        "sub/..",
        "sub/note.txt",
        "./sub/note.txt",
        "sub/../ok.txt",
        "sub/../sub",
        "missing/a",
        "missing/",
        "ok.txt/",
        "ok.txt/.",
        "..",
        "../normal/ok.txt",
    ];

    #[test]
    fn scoped_open_at_opens_only_direct_siblings() {
        let o = OpenAt::scoped("at-scoped");
        for path in ["ok.txt", "./ok.txt", ".//./ok.txt"] {
            assert_eq!(contents(o.read(path).unwrap()), "original", "{path}");
        }
        for path in [".", "./", "./."] {
            for open_flags in [Wof::empty(), Wof::DIRECTORY] {
                match o.open(path, open_flags, Wdf::READ) {
                    Ok(Descriptor::Dir(d)) => assert_eq!(d.perms, FsPerms::ReadOnly),
                    Ok(Descriptor::File(_)) => panic!("{path}: a file"),
                    Err(e) => panic!("{path}: {e:?}"),
                }
            }
        }
        for path in ["sub", "./sub"].into_iter().chain(NOT_DIRECT) {
            for open_flags in [Wof::empty(), Wof::DIRECTORY] {
                assert_code!(o.open(path, open_flags, Wdf::READ), ErrorCode::NotPermitted, "{path}");
            }
        }
        assert_code!(o.read("missing"), ErrorCode::NoEntry, "missing");
        assert_code!(o.read(""), ErrorCode::NoEntry, "empty");
    }

    #[cfg(unix)]
    #[test]
    fn scoped_open_at_follows_symlinks_only_to_direct_siblings() {
        let o = OpenAt::scoped("at-scoped-links");
        let normal = o.t.root.join("normal");
        let link = |target: &str, name: &str| {
            std::os::unix::fs::symlink(target, normal.join(name)).unwrap();
        };
        std::fs::write(o.t.root.join("outside.txt"), b"outside").unwrap();
        link("ok.txt", "to-sibling");
        link("./to-sibling", "to-link");
        link(".", "to-self");
        for path in ["to-sibling", "to-link"] {
            assert_eq!(contents(o.read(path).unwrap()), "original", "{path}");
        }
        assert!(matches!(o.read("to-self"), Ok(Descriptor::Dir(_))));

        link("sub/note.txt", "to-nested");
        link("to-nested", "to-link-to-nested");
        link("sub", "to-sub");
        link("sub/", "to-sub-slash");
        link("sub/../ok.txt", "through-sub");
        link("../outside.txt", "to-outside");
        link("..", "to-parent");
        link(normal.join("ok.txt").to_str().unwrap(), "absolute");
        for path in [
            "to-nested", "to-link-to-nested", "to-sub", "to-sub/", "to-sub/note.txt", "to-sub-slash",
            "through-sub", "to-outside", "to-parent", "absolute", "to-self/ok.txt",
        ] {
            assert_code!(o.read(path), ErrorCode::NotPermitted, "{path}");
        }
        link("loop-b", "loop-a");
        link("loop-a", "loop-b");
        assert_code!(o.read("loop-a"), ErrorCode::Loop, "loop");
    }

    /// Store data with everything the shadowed WASI functions use.
    struct GuestState {
        wasi: wasmtime_wasi::WasiCtx,
        env: Env,
    }

    impl WasiView for GuestState {
        fn ctx(&mut self) -> wasmtime_wasi::WasiCtxView<'_> {
            wasmtime_wasi::WasiCtxView { ctx: &mut self.wasi, table: &mut self.env.table }
        }
    }

    impl FsView for GuestState {
        fn fs(&mut self) -> FsCtx<'_> {
            self.env.cx()
        }
    }

    /// Calls the shadowed WASI functions like a guest that was given `dir`.
    struct Guest {
        store: wasmtime::Store<GuestState>,
        dir: Resource<Descriptor>,
    }

    impl Guest {
        /// Opens `file` like the picker does and keeps its `parent-dir`.
        fn with_parent_of(file: &Path, profile: crate::state::CapabilityProfile) -> Self {
            let mut env = env_with_profile(HostProfile::with_protected_dirs(profile, vec![]));
            let picked = open_user_file(file, profile.grants_parent_dir(), &[]).unwrap();
            let parent = picked.parent.expect("the profile grants the parent directory");
            let dir = dir_descriptor(parent, FsPerms::ReadOnly, OpenMode::READ);
            let dir = env.table.push(dir).unwrap();
            let engine = crate::runner::build_engine().unwrap();
            let wasi = wasmtime_wasi::WasiCtx::builder().build();
            let mut store = wasmtime::Store::new(&engine, GuestState { wasi, env });
            store.set_epoch_deadline(1);
            Self { store, dir }
        }

        fn call<R>(
            &mut self,
            f: impl AsyncFnOnce(&Accessor<GuestState>, Resource<Descriptor>) -> WasiResult<R>,
        ) -> Result<R, ErrorCode> {
            let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
            let dir = borrow(&self.dir);
            let done = self.store.run_concurrent(async move |accessor| f(accessor, dir).await);
            rt.block_on(done).unwrap().unwrap().0
        }

        fn open(&mut self, path: &str) -> Result<Resource<Descriptor>, ErrorCode> {
            let (follow, none, path) = (Wpf::SYMLINK_FOLLOW, Wof::empty(), path.to_string());
            self.call(async move |a, fd| {
                protected_wasi_open_at(a, fd, follow, path, none, Wdf::READ).await
            })
        }

        fn stat(&mut self, flags: Wpf, path: &str) -> Result<wasi_fs_types::DescriptorStat, ErrorCode> {
            let path = path.to_string();
            self.call(async move |a, fd| confined_stat_at(a, fd, flags, path).await)
        }

        fn hash(&mut self, flags: Wpf, path: &str) -> Result<(u64, u64), ErrorCode> {
            let path = path.to_string();
            self.call(async move |a, fd| confined_metadata_hash_at(a, fd, flags, path).await)
                .map(|h| (h.lower, h.upper))
        }

        fn readlink(&mut self, path: &str) -> Result<String, ErrorCode> {
            let path = path.to_string();
            self.call(async move |a, fd| confined_readlink_at(a, fd, path).await)
        }
    }

    #[test]
    fn scoped_parent_dir_gives_direct_siblings_and_host_gives_subdirectories() {
        use crate::state::CapabilityProfile::{Host as HostFs, Scoped, Strict};
        assert!(HostFs.allows_subdir_traversal());
        assert!(!Scoped.allows_subdir_traversal() && !Strict.allows_subdir_traversal());

        let o = OpenAt::new("scoped-parent");
        o.t.file("normal/sibling.txt", b"sibling");
        let opened = o.t.root.join("normal/ok.txt");

        let picked = open_user_file(&opened, true, &[]).unwrap();
        assert_eq!(std::io::read_to_string(&picked.file).unwrap(), "original");

        let mut scoped = Guest::with_parent_of(&opened, Scoped);
        for (name, text) in [("ok.txt", "original"), ("sibling.txt", "sibling")] {
            let file = scoped.open(name).unwrap();
            let env = &mut scoped.store.data_mut().env;
            assert_eq!(std::io::read_to_string(&*os_file(env, &file)).unwrap(), text);
            let child = env.open_child(&scoped.dir, name).unwrap();
            assert_eq!(std::io::read_to_string(&*os_file(env, &child)).unwrap(), text);
        }

        // The listing names the subdirectory, but no function returns a descriptor for it
        // that could be listed or opened in turn.
        let env = &mut scoped.store.data_mut().env;
        Host::list_dir(&mut env.cx(), borrow(&scoped.dir)).unwrap();
        match env.wait() {
            Completion::DirListed(_, Ok((names, _))) => {
                assert_eq!(names, ["ok.txt", "sibling.txt", "sub"]);
            }
            _ => panic!("expected DirListed(Ok)"),
        }
        for path in ["sub", "./sub", "sub/", "sub/.", "sub/note.txt"] {
            assert!(scoped.store.data_mut().env.open_child(&scoped.dir, path).is_err(), "{path}");
            assert_code!(scoped.open(path), ErrorCode::NotPermitted, "{path}");
        }
        // `.` is the same directory under the same rule, not a way around it.
        scoped.dir = scoped.open(".").unwrap();
        assert!(scoped.open("ok.txt").is_ok());
        assert_code!(scoped.open("sub/note.txt"), ErrorCode::NotPermitted, "through `.`");

        let mut host = Guest::with_parent_of(&opened, HostFs);
        assert!(host.open("sub/note.txt").is_ok());
        host.dir = host.open("sub").unwrap();
        let env = &mut host.store.data_mut().env;
        assert!(env.open_child(&host.dir, "note.txt").is_ok());
        Host::list_dir(&mut env.cx(), borrow(&host.dir)).unwrap();
        assert!(matches!(env.wait(), Completion::DirListed(_, Ok((names, _))) if names == ["note.txt"]));
    }

    #[test]
    fn scoped_stat_and_readlink_do_not_reach_into_subdirectories() {
        use crate::state::CapabilityProfile::{Host as HostFs, Scoped};
        use wasi_fs_types::DescriptorType;

        let o = OpenAt::new("scoped-stat");
        let opened = o.t.root.join("normal/ok.txt");
        let mut scoped = Guest::with_parent_of(&opened, Scoped);
        let mut host = Guest::with_parent_of(&opened, HostFs);
        for flags in [Wpf::empty(), Wpf::SYMLINK_FOLLOW] {
            for path in ["ok.txt", "./ok.txt"] {
                assert_eq!(scoped.stat(flags, path).unwrap().size, 8, "{path}");
                assert_eq!(scoped.hash(flags, path).unwrap(), host.hash(flags, path).unwrap());
            }
            // What a listing with types shows as well: the entry, not what is in it.
            for path in [".", "sub", "./sub"] {
                let stat = scoped.stat(flags, path).unwrap();
                assert!(matches!(stat.type_, DescriptorType::Directory), "{path}");
            }
            for path in NOT_DIRECT {
                assert_code!(scoped.stat(flags, path), ErrorCode::NotPermitted, "stat {path}");
                assert_code!(scoped.hash(flags, path), ErrorCode::NotPermitted, "hash {path}");
            }
            assert_code!(scoped.stat(flags, "missing"), ErrorCode::NoEntry, "missing");
            assert_code!(scoped.stat(flags, ""), ErrorCode::NoEntry, "empty");
            assert_code!(scoped.stat(flags, "ok.txt\0"), ErrorCode::Invalid, "NUL");
            assert_eq!(host.stat(flags, "sub/note.txt").unwrap().size, 6);
            assert!(host.hash(flags, "sub/../sub/note.txt").is_ok());
        }
        for path in NOT_DIRECT {
            assert_code!(scoped.readlink(path), ErrorCode::NotPermitted, "readlink {path}");
        }
        assert!(scoped.readlink("ok.txt").is_err(), "not a link");

        // A file descriptor has no entries.
        scoped.dir = scoped.open("ok.txt").unwrap();
        assert_code!(scoped.stat(Wpf::empty(), "x"), ErrorCode::NotDirectory, "a file");
    }

    #[cfg(unix)]
    #[test]
    fn scoped_stat_and_readlink_resolve_links_only_to_direct_entries() {
        use crate::state::CapabilityProfile::{Host as HostFs, Scoped};
        use wasi_fs_types::DescriptorType;

        let o = OpenAt::new("scoped-links");
        let normal = o.t.root.join("normal");
        let link = |target: &str, name: &str| {
            std::os::unix::fs::symlink(target, normal.join(name)).unwrap();
        };
        link("./ok.txt", "to-sibling");
        link("to-sibling", "to-link");
        link("sub/note.txt", "to-nested");
        link("../zenith-data", "to-outside");
        link("loop", "loop");
        link("../ok.txt", "sub/up");
        link("gone", "dangling");

        // The user may open a link to anywhere. Its target is what they chose, but the
        // descriptor of the folder does not lead there.
        let picked = open_user_file(&normal.join("to-nested"), true, &[]).unwrap();
        assert_eq!(std::io::read_to_string(&picked.file).unwrap(), "in-sub");
        let mut scoped = Guest::with_parent_of(&normal.join("to-nested"), Scoped);
        assert_code!(scoped.open("to-nested"), ErrorCode::NotPermitted, "to-nested");

        let (stay, follow) = (Wpf::empty(), Wpf::SYMLINK_FOLLOW);
        for path in ["to-sibling", "to-link"] {
            assert_eq!(scoped.stat(follow, path).unwrap().size, 8, "{path}");
            assert_eq!(scoped.hash(follow, path).unwrap(), scoped.hash(stay, "ok.txt").unwrap());
        }
        for path in ["to-nested", "to-outside"] {
            assert_code!(scoped.stat(follow, path), ErrorCode::NotPermitted, "stat {path}");
            assert_code!(scoped.hash(follow, path), ErrorCode::NotPermitted, "hash {path}");
            let stat = scoped.stat(stay, path).unwrap();
            assert!(matches!(stat.type_, DescriptorType::SymbolicLink), "{path}");
        }
        assert_code!(scoped.stat(follow, "loop"), ErrorCode::Loop, "loop");
        assert_code!(scoped.stat(follow, "dangling"), ErrorCode::NoEntry, "dangling");

        assert_eq!(scoped.readlink("to-sibling").unwrap(), "./ok.txt");
        assert_eq!(scoped.readlink("./to-nested").unwrap(), "sub/note.txt");
        assert_code!(scoped.readlink("sub/up"), ErrorCode::NotPermitted, "sub/up");

        let mut host = Guest::with_parent_of(&normal.join("ok.txt"), HostFs);
        assert_eq!(host.stat(follow, "to-nested").unwrap().size, 6);
        assert_eq!(host.readlink("sub/up").unwrap(), "../ok.txt");
    }

    #[cfg(unix)]
    #[test]
    fn unix_directory_suffix_cannot_truncate_regular_file() {
        use crate::state::CapabilityProfile;
        let t = Tmp::new("dir-suffix");
        let sub = t.root.join("sub");
        std::fs::create_dir(&sub).unwrap();
        let doc = t.file("document.txt", b"important-data");
        let link_slash = t.root.join("link-slash");
        let link_dot = t.root.join("link-dot");
        std::os::unix::fs::symlink(format!("{}/", doc.display()), &link_slash).unwrap();
        std::os::unix::fs::symlink(format!("{}/.", doc.display()), &link_dot).unwrap();

        let mut e = env_with_profile(HostProfile::with_protected_dirs(
            CapabilityProfile::Host,
            vec![],
        ));
        for (bad, expect_write_atomic_err) in [
            (PathBuf::from(format!("{}/", doc.display())), true),
            (PathBuf::from(format!("{}/.", doc.display())), true),
            (link_slash, false),
            (link_dot, false),
        ] {
            let hp = HostHostPath::from_utf8(&mut e.cx(), bad.to_string_lossy().into_owned()).unwrap();
            let res = Host::open_host_path(
                &mut e.cx(),
                borrow(&hp),
                OpenFlags::CREATE | OpenFlags::TRUNCATE,
                DescriptorFlags::READ | DescriptorFlags::WRITE,
            )
            .unwrap();
            assert!(res.is_err(), "must reject destructive open on {}", bad.display());
            if expect_write_atomic_err {
                let blob = e.table.push(HostBlob::new(b"overwrite".to_vec())).unwrap();
                Host::write_atomic(&mut e.cx(), borrow(&hp), borrow(&blob)).unwrap();
                assert!(
                    matches!(e.wait(), Completion::WriteDone(_, Err(_))),
                    "write-atomic must reject {}",
                    bad.display()
                );
            } else {
                // `write-atomic` uses `renameat` on the symlink entry itself, never
                // following it into `document.txt`.
                let blob = e.table.push(HostBlob::new(b"overwrite".to_vec())).unwrap();
                Host::write_atomic(&mut e.cx(), borrow(&hp), borrow(&blob)).unwrap();
                assert!(matches!(e.wait(), Completion::WriteDone(_, Ok(()))));
            }
            assert_eq!(
                std::fs::read(&doc).unwrap(),
                b"important-data",
                "document.txt was corrupted via {}",
                bad.display()
            );
        }

        // Read-only open on an actual directory with trailing `/` or `/.` still works.
        for ok_dir in [format!("{}/", sub.display()), format!("{}/.", sub.display())] {
            let hp = HostHostPath::from_utf8(&mut e.cx(), ok_dir.clone()).unwrap();
            let desc = Host::open_host_path(
                &mut e.cx(),
                borrow(&hp),
                OpenFlags::empty(),
                DescriptorFlags::READ,
            )
            .unwrap()
            .unwrap_or_else(|err| panic!("expected dir open for {ok_dir}: {err}"));
            assert!(matches!(e.table.get(&desc).unwrap(), Descriptor::Dir(_)));
        }
    }
}

/// The production entry points on Windows; `host_fs_windows` tests the helpers.
#[cfg(all(test, windows))]
mod windows_tests {
    use std::fs;

    use super::*;

    struct Tmp(PathBuf);

    impl Tmp {
        fn new(tag: &str) -> Self {
            let suffix = zenith_keystore::fsutil::next_tmp_suffix();
            let dir = std::env::temp_dir().join(format!("zenith-hostfs-{tag}-{suffix}"));
            fs::create_dir(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn hard_links_to_protected_files_are_refused_and_never_truncated() {
        let t = Tmp::new("link");
        let (data, other) = (t.0.join("zenith"), t.0.join("other"));
        fs::create_dir(&data).unwrap();
        fs::create_dir(&other).unwrap();
        let (key, link, plain) = (data.join("cache.hmac"), other.join("link"), other.join("a.txt"));
        fs::write(&key, b"secret").unwrap();
        fs::hard_link(&key, &link).unwrap();
        fs::write(&plain, b"plain").unwrap();
        let dirs = [data];

        let rw = DescriptorFlags::READ | DescriptorFlags::WRITE;
        for (flags, access) in [
            (OpenFlags::empty(), DescriptorFlags::READ),
            (OpenFlags::empty(), rw),
            (OpenFlags::TRUNCATE, rw),
            (OpenFlags::CREATE | OpenFlags::TRUNCATE, rw),
        ] {
            assert!(open_path(&link, flags, access, &dirs).is_err());
            assert_eq!(fs::read(&key).unwrap(), b"secret");
        }
        assert!(open_user_file(&link, true, &dirs).is_err());
        assert!(write_atomic_blocking(&link, b"x", 1, &dirs).is_err());
        assert_eq!(fs::read(&link).unwrap(), b"secret");

        assert!(open_path(&plain, OpenFlags::TRUNCATE, rw, &dirs).is_ok());
        assert_eq!(fs::read(&plain).unwrap(), b"");
    }

    #[test]
    fn directories_open_unless_they_lead_to_protected_storage() {
        let t = Tmp::new("dir");
        let (data, pictures) = (t.0.join("zenith"), t.0.join("pictures"));
        fs::create_dir(&data).unwrap();
        fs::create_dir(&pictures).unwrap();
        fs::write(pictures.join("a.png"), b"a").unwrap();
        fs::write(t.0.join("b.png"), b"b").unwrap();
        let dirs = [data.clone()];

        let open = |p: &Path, flags| open_path(p, flags, DescriptorFlags::READ, &dirs);
        for flags in [OpenFlags::empty(), OpenFlags::DIRECTORY] {
            assert!(matches!(open(&pictures, flags), Ok(Descriptor::Dir(_))));
            assert!(open(&data, flags).is_err());
            assert!(open(&t.0, flags).is_err(), "an ancestor");
        }
        assert!(open(&pictures.join("a.png"), OpenFlags::DIRECTORY).is_err());

        assert!(open_user_file(&pictures.join("a.png"), true, &dirs).unwrap().parent.is_some());
        assert!(open_user_file(&t.0.join("b.png"), true, &dirs).unwrap().parent.is_none());
    }
}
