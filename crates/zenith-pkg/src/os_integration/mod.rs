pub mod linux;
pub mod macos;
pub mod windows;

pub use linux::{LinuxIntegration, format_desktop_entry};
pub use macos::MacOsIntegration;
pub use windows::WindowsIntegration;

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use crate::archive::MAX_SINGLE_FILE_BYTES;
use crate::cwasm_meta::{open_regular_nofollow_read, sha256_reader};
use crate::paths::write_file_atomic;
use crate::{PkgError, Result};

const MAX_MARKER_READ_BYTES: u64 = 64 * 1024;

pub fn ownership_marker(app_id: &str) -> String {
    format!("# Managed by zenith ({app_id})")
}

#[derive(Debug, Clone)]
pub struct AppIntegrationSpec {
    pub app_id: String,
    pub name: String,
    pub summary: Option<String>,
    pub version: String,
    pub command: Option<String>,
    pub categories: Vec<String>,
    pub mime_types: Vec<String>,
    pub extensions: Vec<String>,
    pub icon_src_path: Option<PathBuf>,
    pub zenith_host_bin: PathBuf,
    pub cwasm_path: PathBuf,
    pub wasm_blake3: String,
    pub world: String,
    pub profile: String,
    pub worker_memory_mib: u32,
    pub clipboard: bool,
    pub workers: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InstalledGlue {
    pub command: Option<String>,
    pub launcher_path: Option<PathBuf>,
    pub launcher_sha256: Option<String>,
    pub desktop_file: Option<PathBuf>,
    pub desktop_sha256: Option<String>,
    pub icon_path: Option<PathBuf>,
    pub icon_sha256: Option<String>,
    /// Platform bundle root (e.g. `~/Applications/<SafeName>.app` on macOS).
    pub bundle_path: Option<PathBuf>,
    /// SHA-256 of the bundle's managed-ownership marker file (macOS).
    pub bundle_marker_sha256: Option<String>,
    /// Arguments file read by a hard-linked launcher (Windows). It names the app, which
    /// the launcher itself, a copy of `zenith-host`, does not.
    pub launcher_config_path: Option<PathBuf>,
    pub launcher_config_sha256: Option<String>,
}

#[derive(Debug, Clone)]
enum PriorState {
    Absent,
    RegularFile { bytes: Vec<u8>, mode: Option<u32> },
}

/// Identity of a file system entry, which stays the same when it is renamed and differs
/// for anything put in its place: device and inode, or volume and file index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileId {
    volume: u64,
    index: u64,
}

/// Identity of the entry at `path` itself; links are not followed.
pub(crate) fn file_id(path: &Path) -> io::Result<FileId> {
    #[cfg(unix)]
    {
        Ok(metadata_id(&fs::symlink_metadata(path)?))
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use ::windows::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        };
        // No access rights are needed; BACKUP_SEMANTICS allows directories.
        let file = fs::OpenOptions::new()
            .access_mode(0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(path)?;
        file_id_of(&file)
    }
}

#[cfg(unix)]
fn metadata_id(meta: &fs::Metadata) -> FileId {
    use std::os::unix::fs::MetadataExt;
    FileId { volume: meta.dev(), index: meta.ino() }
}

/// Identity of an open file.
pub(crate) fn file_id_of(file: &fs::File) -> io::Result<FileId> {
    #[cfg(unix)]
    {
        Ok(metadata_id(&file.metadata()?))
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use ::windows::Win32::Foundation::HANDLE;
        use ::windows::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
        };
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: the handle is live for the call and the out-pointer is valid.
        unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }
            .map_err(io::Error::other)?;
        Ok(FileId {
            volume: info.dwVolumeSerialNumber.into(),
            index: u64::from(info.nFileIndexHigh) << 32 | u64::from(info.nFileIndexLow),
        })
    }
}

/// Delete the file or directory tree at `path`, but only if it is still the entry `id`.
/// Absent is fine; anything else in its place is left alone and an error.
pub(crate) fn remove_entry(path: &Path, id: FileId) -> io::Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if meta.file_type().is_symlink() || file_id(path)? != id {
        return Err(io::Error::other("it was replaced by something else, which is left alone"));
    }
    if meta.is_dir() { fs::remove_dir_all(path) } else { fs::remove_file(path) }
}

pub(crate) fn is_present(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// What a transaction put at a destination, to recognize it again.
#[derive(Debug, Clone)]
pub(crate) enum Published {
    /// Windows launcher.
    File { id: FileId, sha256: String },
    /// macOS app bundle, with the ownership marker file inside it.
    Bundle { id: FileId, marker: PathBuf, app_id: String },
}

impl Published {
    fn is_at(&self, target: &Path) -> Result<bool> {
        let meta = fs::symlink_metadata(target)?;
        Ok(match self {
            Self::File { id, sha256 } => {
                meta.is_file() && file_id(target)? == *id && matches_sha_if_regular(target, sha256)?
            }
            Self::Bundle { id, marker, app_id } => {
                let marker = target.join(marker);
                meta.is_dir()
                    && file_id(target)? == *id
                    && fs::symlink_metadata(&marker).is_ok_and(|m| m.is_file())
                    && file_has_ownership_marker(&marker, app_id)?
            }
        })
    }

    fn id(&self) -> FileId {
        match self {
            Self::File { id, .. } | Self::Bundle { id, .. } => *id,
        }
    }
}

/// A destination replaced by renaming: a macOS `.app` bundle or a Windows `.exe`.
#[derive(Debug, Clone)]
pub(crate) struct ExtraRollback {
    target: PathBuf,
    /// Where the previous entry went, if there was one.
    backup: Option<(PathBuf, FileId)>,
    /// `None` until something was put at `target`.
    published: Option<Published>,
}

impl ExtraRollback {
    /// Deletes only what was published, and never overwrites what somebody else put at
    /// the destination.
    fn undo(&self) -> Result<()> {
        if self.backup.is_none() && self.published.is_none() {
            return Ok(());
        }
        if is_present(&self.target)? {
            match &self.published {
                Some(published) if published.is_at(&self.target)? => {
                    remove_entry(&self.target, published.id())?;
                }
                _ => {
                    return Err(PkgError::InvalidPath(format!(
                        "refusing to remove `{}`: this transaction did not put it there{}",
                        self.target.display(),
                        match &self.backup {
                            Some((backup, _)) => format!(" (the previous one is at `{}`)", backup.display()),
                            None => String::new(),
                        }
                    )));
                }
            }
        }
        if let Some((backup, id)) = &self.backup {
            if file_id(backup)? != *id {
                return Err(PkgError::InvalidPath(format!(
                    "refusing to restore `{}` from `{}`, which was replaced",
                    self.target.display(),
                    backup.display()
                )));
            }
            fs::rename(backup, &self.target)?;
        }
        Ok(())
    }
}

/// Signature of [`write_file_atomic`]; tests substitute a failing one.
pub(crate) type WriteFn = fn(&Path, &[u8], Option<u32>) -> Result<()>;

/// Tracks pre-existing state of VALIDATED destinations and records which paths
/// were actually written by this transaction so rollback never deletes or alters
/// rejected, pre-existing symlinks, or untouched files.
#[derive(Debug)]
pub struct GlueRollback {
    pub(crate) write: WriteFn,
    priors: Vec<(PathBuf, PriorState)>,
    /// With the digest of what was written, unless it could not be read back.
    written: Vec<(PathBuf, Option<String>)>,
    extras: Vec<ExtraRollback>,
}

impl GlueRollback {
    /// Capture current state of `paths` that have ALREADY passed ownership validation.
    /// Rejects symlinks and non-regular files instead of treating them as absent.
    pub fn capture_validated(paths: impl IntoIterator<Item = PathBuf>) -> Result<Self> {
        let mut priors = Vec::new();
        for path in paths {
            match fs::symlink_metadata(&path) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    priors.push((path, PriorState::Absent));
                }
                Err(e) => return Err(e.into()),
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(PkgError::InvalidPath(format!(
                        "refusing to snapshot symlink `{}`",
                        path.display()
                    )));
                }
                Ok(meta) if !meta.file_type().is_file() => {
                    return Err(PkgError::InvalidPath(format!(
                        "refusing to snapshot non-regular file `{}`",
                        path.display()
                    )));
                }
                Ok(_) => {
                    let file = open_regular_nofollow_read(&path)?;
                    let file_meta = file.metadata()?;
                    #[cfg(unix)]
                    let mode = {
                        use std::os::unix::fs::PermissionsExt;
                        Some(file_meta.permissions().mode() & 0o777)
                    };
                    #[cfg(not(unix))]
                    let mode = None;
                    let cap = usize::try_from(
                        file_meta.len().min(MAX_SINGLE_FILE_BYTES).saturating_add(1),
                    )
                    .unwrap_or(0);
                    let mut bytes = Vec::with_capacity(cap);
                    file.take(MAX_SINGLE_FILE_BYTES + 1).read_to_end(&mut bytes)?;
                    if bytes.len() as u64 > MAX_SINGLE_FILE_BYTES {
                        return Err(PkgError::LimitExceeded(format!(
                            "existing integration file `{}` exceeds snapshot limit",
                            path.display()
                        )));
                    }
                    priors.push((path, PriorState::RegularFile { bytes, mode }));
                }
            }
        }
        Ok(Self {
            write: write_file_atomic,
            priors,
            written: Vec::new(),
            extras: Vec::new(),
        })
    }

    /// Call directly after writing `path`.
    pub fn record_written(&mut self, path: PathBuf) {
        let sha = open_regular_nofollow_read(&path).and_then(sha256_reader).ok();
        self.written.push((path, sha));
    }

    /// The entry `id` was renamed from `target` to `backup`, to make room for a new one.
    /// Rollback puts it back, commit deletes it.
    pub(crate) fn moved_aside(&mut self, target: PathBuf, backup: PathBuf, id: FileId) {
        self.extras.push(ExtraRollback { target, backup: Some((backup, id)), published: None });
    }

    /// `target`, which was absent or [moved aside](Self::moved_aside), is now `published`.
    pub(crate) fn published(&mut self, target: PathBuf, published: Published) {
        match self.extras.last_mut() {
            Some(last) if last.target == target && last.published.is_none() => {
                last.published = Some(published);
            }
            _ => self.extras.push(ExtraRollback { target, backup: None, published: Some(published) }),
        }
    }

    /// Clean up temporary backup artifacts after the transaction has committed.
    /// Failures are non-fatal and reported via stderr warning.
    pub fn commit(self) {
        for (backup, id) in self.extras.into_iter().filter_map(|e| e.backup) {
            if let Err(e) = remove_entry(&backup, id) {
                eprintln!(
                    "zenith: warning: failed to remove glue backup `{}`: {e}",
                    backup.display()
                );
            }
        }
    }

    /// Restore ONLY paths actually written by this transaction.
    /// Never removes or modifies any path that was not written by this transaction.
    pub fn rollback(&self) -> std::result::Result<(), Vec<String>> {
        let mut errors = Vec::new();
        for op in self.extras.iter().rev() {
            if let Err(e) = op.undo() {
                errors.push(format!("failed to restore `{}`: {e}", op.target.display()));
            }
        }
        for (path, written_sha) in self.written.iter().rev() {
            let Some((_, prior)) = self.priors.iter().find(|(p, _)| p == path) else {
                errors.push(format!(
                    "missing prior snapshot entry for written path `{}`",
                    path.display()
                ));
                continue;
            };
            let unchanged = is_present(path).map_err(PkgError::from).and_then(|present| {
                Ok(!present
                    || match written_sha {
                        Some(sha) => matches_sha_if_regular(path, sha)?,
                        None => false,
                    })
            });
            let res: Result<()> = match prior {
                _ if !matches!(unchanged, Ok(true)) => Err(match unchanged {
                    Err(e) => e,
                    Ok(_) => PkgError::InvalidPath("it was changed since this transaction wrote it".into()),
                }),
                PriorState::RegularFile { bytes, mode } => (self.write)(path, bytes, *mode),
                PriorState::Absent => match fs::remove_file(path) {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(e.into()),
                },
            };
            if let Err(e) = res {
                errors.push(format!("failed to restore `{}`: {e}", path.display()));
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }
}

pub trait OsIntegration {
    fn install(&self, spec: &AppIntegrationSpec) -> Result<InstalledGlue> {
        self.install_with_existing(spec, None)
    }

    fn install_with_existing(
        &self,
        spec: &AppIntegrationSpec,
        existing: Option<&InstalledGlue>,
    ) -> Result<InstalledGlue>;

    fn remove(&self, app_id: &str, glue: &InstalledGlue) -> Result<()>;
}

/// Platform-dispatched desktop integration used by `zenith-cli`.
pub enum PlatformIntegration {
    Linux(LinuxIntegration),
    MacOs(MacOsIntegration),
    Windows(WindowsIntegration),
}

impl PlatformIntegration {
    pub fn current() -> Result<Self> {
        #[cfg(target_os = "macos")]
        {
            Ok(Self::MacOs(MacOsIntegration::from_env()?))
        }
        #[cfg(target_os = "windows")]
        {
            Ok(Self::Windows(WindowsIntegration::from_env()?))
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            Ok(Self::Linux(LinuxIntegration::from_xdg()?))
        }
    }

    pub fn plan_glue(
        &self,
        spec: &AppIntegrationSpec,
        existing: Option<&InstalledGlue>,
    ) -> Result<InstalledGlue> {
        match self {
            Self::Linux(i) => i.plan_glue(spec, existing),
            Self::MacOs(i) => i.plan_glue(spec, existing),
            Self::Windows(i) => i.plan_glue(spec, existing),
        }
    }

    pub fn install_with_rollback(
        &self,
        spec: &AppIntegrationSpec,
        existing: Option<&InstalledGlue>,
    ) -> Result<(InstalledGlue, GlueRollback)> {
        match self {
            Self::Linux(i) => i.install_with_rollback(spec, existing),
            Self::MacOs(i) => i.install_with_rollback(spec, existing),
            Self::Windows(i) => i.install_with_rollback(spec, existing),
        }
    }

    pub fn reconcile_for_recovery(
        &self,
        spec: &AppIntegrationSpec,
        expected_target: &InstalledGlue,
        alt_prior: Option<&InstalledGlue>,
    ) -> Result<InstalledGlue> {
        match self {
            Self::Linux(i) => i.reconcile_for_recovery(spec, expected_target, alt_prior),
            Self::MacOs(i) => i.reconcile_for_recovery(spec, expected_target, alt_prior),
            Self::Windows(i) => i.reconcile_for_recovery(spec, expected_target, alt_prior),
        }
    }

    pub fn remove(&self, app_id: &str, glue: &InstalledGlue) -> Result<()> {
        match self {
            Self::Linux(i) => i.remove(app_id, glue),
            Self::MacOs(i) => i.remove(app_id, glue),
            Self::Windows(i) => i.remove(app_id, glue),
        }
    }
}

impl OsIntegration for PlatformIntegration {
    fn install_with_existing(
        &self,
        spec: &AppIntegrationSpec,
        existing: Option<&InstalledGlue>,
    ) -> Result<InstalledGlue> {
        match self {
            Self::Linux(i) => i.install_with_existing(spec, existing),
            Self::MacOs(i) => i.install_with_existing(spec, existing),
            Self::Windows(i) => i.install_with_existing(spec, existing),
        }
    }

    fn remove(&self, app_id: &str, glue: &InstalledGlue) -> Result<()> {
        PlatformIntegration::remove(self, app_id, glue)
    }
}

/// Safely quote an argument for POSIX `sh` using single quotes.
pub fn sh_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Format the POSIX launcher script written to `~/.local/bin/<command>`.
pub fn format_launcher_script(spec: &AppIntegrationSpec) -> String {
    let mut cmd = format!(
        "exec {} --app-id {} --profile {} --worker-hard-cap-mib {} --expect-world {} --expect-wasm-blake3 {}",
        sh_quote(&spec.zenith_host_bin.to_string_lossy()),
        sh_quote(&spec.app_id),
        sh_quote(&spec.profile),
        sh_quote(&spec.worker_memory_mib.to_string()),
        sh_quote(&spec.world),
        sh_quote(&spec.wasm_blake3),
    );
    if !spec.clipboard {
        cmd.push_str(" --no-clipboard");
    }
    if !spec.workers {
        cmd.push_str(" --no-workers");
    }
    cmd.push(' ');
    cmd.push_str(&sh_quote(&spec.cwasm_path.to_string_lossy()));
    cmd.push_str(" -- \"$@\"\n");

    format!(
        "#!/bin/sh\n{}\n{cmd}",
        ownership_marker(&spec.app_id),
    )
}

pub(crate) fn file_has_ownership_marker(path: &Path, app_id: &str) -> Result<bool> {
    let file = open_regular_nofollow_read(path)?;
    let cap = file
        .metadata()
        .map(|m| usize::try_from(m.len().min(MAX_MARKER_READ_BYTES).saturating_add(1)).unwrap_or(0))
        .unwrap_or(0);
    let mut buf = Vec::with_capacity(cap);
    file.take(MAX_MARKER_READ_BYTES).read_to_end(&mut buf)?;
    let Ok(text) = std::str::from_utf8(&buf) else {
        return Ok(false);
    };
    let marker = ownership_marker(app_id);
    Ok(text.lines().any(|line| line == marker))
}

pub(crate) fn read_regular_bounded(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let file = open_regular_nofollow_read(path)?;
    let cap = file
        .metadata()
        .map(|m| usize::try_from(m.len().min(limit).saturating_add(1)).unwrap_or(0))
        .unwrap_or(0);
    let mut buf = Vec::with_capacity(cap);
    file.take(limit.saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() as u64 > limit {
        return Err(PkgError::LimitExceeded(format!(
            "file `{}` exceeds limit of {limit} bytes",
            path.display()
        )));
    }
    Ok(buf)
}

pub(crate) fn matches_sha_if_regular(path: &Path, expected_sha: &str) -> Result<bool> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    if !meta.file_type().is_file() {
        return Ok(false);
    }
    let file = open_regular_nofollow_read(path)?;
    Ok(sha256_reader(file)? == expected_sha)
}

pub(crate) fn check_dest_writable(
    dest: &Path,
    app_id: &str,
    kind: &str,
    prior_recorded: Option<(&Path, &str)>,
) -> Result<()> {
    check_dest_writable_with_alt(dest, app_id, kind, prior_recorded, None)
}

/// Authoritative destination check:
/// - Absent (`NotFound`): allowed.
/// - Symlink or non-regular file: always refused.
/// - Tracked destination (matching `prior_recorded` path or `alt_prior` path):
///   REQUIRES SHA-256 match! Even if `# Managed by zenith (<app-id>)` is still present,
///   a digest mismatch is refused so user edits are NEVER overwritten.
/// - Untracked pre-existing file: always refused unconditionally, even if it contains
///   a matching ownership marker comment.
pub(crate) fn check_dest_writable_with_alt(
    dest: &Path,
    app_id: &str,
    kind: &str,
    prior_recorded: Option<(&Path, &str)>,
    alt_prior: Option<(&Path, &str)>,
) -> Result<()> {
    let meta = match fs::symlink_metadata(dest) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };

    if meta.file_type().is_symlink() {
        return Err(PkgError::InvalidPath(format!(
            "refusing to overwrite symlink {kind} `{}`",
            dest.display()
        )));
    }
    if !meta.file_type().is_file() {
        return Err(PkgError::InvalidPath(format!(
            "refusing to overwrite non-regular {kind} `{}`",
            dest.display()
        )));
    }

    let tracked_primary = prior_recorded.filter(|(p, _)| *p == dest);
    let tracked_alt = alt_prior.filter(|(p, _)| *p == dest);

    if tracked_primary.is_some() || tracked_alt.is_some() {
        let file = open_regular_nofollow_read(dest)?;
        let actual_sha = sha256_reader(file)?;
        if let Some((_, sha)) = tracked_primary
            && actual_sha == sha
        {
            return Ok(());
        }
        if let Some((_, sha)) = tracked_alt
            && actual_sha == sha
        {
            return Ok(());
        }
        return Err(PkgError::InvalidPath(format!(
            "refusing to overwrite user-modified {kind} `{}` (SHA-256 mismatch for `{app_id}`)",
            dest.display()
        )));
    }

    Err(PkgError::InvalidPath(format!(
        "refusing to overwrite existing {kind} `{}` not owned by `{app_id}`",
        dest.display()
    )))
}

/// A directory created by this invocation.
#[derive(Debug)]
pub(crate) struct ExclusiveDir {
    pub path: PathBuf,
    /// To check before cleaning up that `path` is still this directory.
    pub id: FileId,
}

/// Create a directory that did not exist before, trying further candidates if a name
/// is taken.
pub(crate) fn create_exclusive_dir(mut candidate: impl FnMut() -> PathBuf) -> io::Result<ExclusiveDir> {
    const ATTEMPTS: usize = 16;
    let mut tries = 0;
    loop {
        let path = candidate();
        match fs::create_dir(&path) {
            Ok(()) => return Ok(ExclusiveDir { id: file_id(&path)?, path }),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && tries + 1 < ATTEMPTS => tries += 1,
            Err(e) => {
                return Err(io::Error::new(e.kind(), format!("cannot create `{}`: {e}", path.display())));
            }
        }
    }
}

/// Whether `path` is a file that Zenith wrote for `app_id` and nobody changed since.
/// `false` if it is absent, or (with a warning) if it is not ours. An error means that
/// this could not be found out, so the file must be left alone.
pub(crate) fn verify_owned(
    path: &Path,
    app_id: &str,
    kind: &str,
    check_marker: bool,
    recorded_sha256: Option<&str>,
) -> Result<bool> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };

    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        eprintln!(
            "zenith: warning: leaving modified {kind} `{}` untouched (no longer a regular file owned by `{app_id}`)",
            path.display()
        );
        return Ok(false);
    }

    let owned = if let Some(expected_sha) = recorded_sha256 {
        let file = open_regular_nofollow_read(path)?;
        let actual_sha = sha256_reader(file)?;
        actual_sha == expected_sha
    } else if check_marker {
        file_has_ownership_marker(path, app_id)?
    } else {
        false
    };

    if !owned {
        eprintln!(
            "zenith: warning: leaving modified/replaced {kind} `{}` untouched (not matching `{app_id}` ownership)",
            path.display()
        );
    }
    Ok(owned)
}

pub(crate) fn remove_if_owned(
    path: &Path,
    app_id: &str,
    kind: &str,
    check_marker: bool,
    recorded_sha256: Option<&str>,
) -> Result<()> {
    if !verify_owned(path, app_id, kind, check_marker, recorded_sha256)? {
        return Ok(());
    }
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use zenith_keystore::fsutil::next_tmp_suffix;

    use super::*;
    use crate::cwasm_meta::sha256_hex;

    #[test]
    fn exclusive_dir_never_hands_out_an_existing_one() {
        let root = std::env::temp_dir().join(format!("zenith-excl-{}", next_tmp_suffix()));
        let taken = root.join("taken");
        fs::create_dir_all(&taken).unwrap();
        fs::write(taken.join("theirs"), b"x").unwrap();

        let mut names = ["taken", "taken", "free"].into_iter();
        let got = create_exclusive_dir(|| root.join(names.next().unwrap())).unwrap();
        assert_eq!(got.path, root.join("free"));
        assert_eq!(got.id, file_id(&got.path).unwrap());

        let err = create_exclusive_dir(|| taken.clone()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert!(taken.join("theirs").exists());
        let err = create_exclusive_dir(|| root.join("no/parent")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        let _ = fs::remove_dir_all(&root);
    }

    fn temp_root(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("zenith-{tag}-{}", next_tmp_suffix()));
        fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn a_replaced_entry_is_not_removed() {
        let root = temp_root("entry");
        for is_dir in [false, true] {
            let (path, away) = (root.join("entry"), root.join("away"));
            let make = |content: &str| {
                if is_dir {
                    fs::create_dir(&path).unwrap();
                    fs::write(path.join("f"), content).unwrap();
                } else {
                    fs::write(&path, content).unwrap();
                }
            };
            make("ours");
            let id = file_id(&path).unwrap();
            fs::rename(&path, &away).unwrap();
            assert_eq!(file_id(&away).unwrap(), id, "renaming keeps the identity");
            remove_entry(&path, id).unwrap(); // absent
            make("theirs");
            assert!(remove_entry(&path, id).is_err());
            assert!(is_present(&path).unwrap());
            remove_entry(&path, file_id(&path).unwrap()).unwrap();

            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(&away, &path).unwrap();
                assert!(remove_entry(&path, id).is_err());
                assert!(remove_entry(&path, file_id(&path).unwrap()).is_err());
                fs::remove_file(&path).unwrap();
            }
            remove_entry(&away, id).unwrap();
            assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
        }
        let _ = fs::remove_dir_all(&root);
    }

    /// Undoing a replacement, for a file and for a bundle, with every kind of
    /// interference at the destination.
    #[test]
    fn rollback_never_removes_what_it_did_not_publish() {
        const APP: &str = "com.example.a";
        let make = |path: &Path, bundle: bool, content: &str| {
            if bundle {
                fs::create_dir(path).unwrap();
                fs::write(path.join("marker"), format!("{}\n", ownership_marker(APP))).unwrap();
                fs::write(path.join("f"), content).unwrap();
            } else {
                fs::write(path, content).unwrap();
            }
        };
        let read = |path: &Path, bundle: bool| {
            fs::read_to_string(if bundle { path.join("f") } else { path.to_path_buf() }).unwrap()
        };
        for bundle in [false, true] {
            for had_previous in [false, true] {
                for published in [false, true] {
                    for foreign in [false, true] {
                        let what = format!("{bundle} {had_previous} {published} {foreign}");
                        let root = temp_root("undo");
                        let (target, backup) = (root.join("target"), root.join("backup"));
                        let mut rb = GlueRollback::capture_validated([]).unwrap();
                        if had_previous {
                            make(&target, bundle, "old");
                            let id = file_id(&target).unwrap();
                            fs::rename(&target, &backup).unwrap();
                            rb.moved_aside(target.clone(), backup.clone(), id);
                        }
                        if published {
                            make(&target, bundle, "new");
                            let id = file_id(&target).unwrap();
                            rb.published(
                                target.clone(),
                                if bundle {
                                    Published::Bundle { id, marker: "marker".into(), app_id: APP.into() }
                                } else {
                                    Published::File { id, sha256: sha256_hex(b"new") }
                                },
                            );
                        }
                        if foreign {
                            if published {
                                fs::rename(&target, root.join("away")).unwrap();
                            }
                            // Even with the same contents.
                            make(&target, bundle, "new");
                        }
                        let res = rb.rollback();
                        if foreign {
                            // With nothing done there is nothing to undo, hence no error.
                            assert_eq!(res.is_err(), had_previous || published, "{what}");
                            assert_eq!(read(&target, bundle), "new", "{what}");
                            assert_eq!(backup.exists(), had_previous, "{what}");
                        } else {
                            res.unwrap();
                            assert_eq!(target.exists(), had_previous, "{what}");
                            if had_previous {
                                assert_eq!(read(&target, bundle), "old", "{what}");
                            }
                            assert!(!backup.exists());
                        }
                        let _ = fs::remove_dir_all(&root);
                    }
                }
            }
        }
    }

    #[test]
    fn rollback_and_commit_leave_changed_entries_alone() {
        let root = temp_root("changed");
        // Published, then edited in place, or a bundle that lost its marker.
        let file = root.join("file");
        fs::write(&file, "new").unwrap();
        let mut rb = GlueRollback::capture_validated([]).unwrap();
        rb.published(
            file.clone(),
            Published::File { id: file_id(&file).unwrap(), sha256: sha256_hex(b"new") },
        );
        fs::write(&file, "edited").unwrap();
        assert!(rb.rollback().is_err());
        let dir = root.join("dir");
        fs::create_dir(&dir).unwrap();
        let mut rb = GlueRollback::capture_validated([]).unwrap();
        rb.published(
            dir.clone(),
            Published::Bundle {
                id: file_id(&dir).unwrap(),
                marker: "marker".into(),
                app_id: "com.example.a".into(),
            },
        );
        assert!(rb.rollback().is_err());
        assert!(file.exists() && dir.exists());

        // A replaced backup is neither restored nor deleted.
        let (target, backup) = (root.join("target"), root.join("backup"));
        fs::write(&backup, "ours").unwrap();
        let id = file_id(&backup).unwrap();
        fs::rename(&backup, root.join("away")).unwrap();
        fs::write(&backup, "theirs").unwrap();
        let mut rb = GlueRollback::capture_validated([]).unwrap();
        rb.moved_aside(target.clone(), backup.clone(), id);
        assert!(rb.rollback().is_err() && !target.exists());
        rb.commit();
        assert_eq!(fs::read(&backup).unwrap(), b"theirs");

        // An ordinary written file that somebody changed before the rollback.
        let written = root.join("written");
        for prior in [None, Some("old")] {
            let _ = fs::remove_file(&written);
            if let Some(prior) = prior {
                fs::write(&written, prior).unwrap();
            }
            let mut rb = GlueRollback::capture_validated([written.clone()]).unwrap();
            fs::write(&written, "new").unwrap();
            rb.record_written(written.clone());
            fs::write(&written, "edited").unwrap();
            assert!(rb.rollback().is_err());
            assert_eq!(fs::read(&written).unwrap(), b"edited");
            fs::write(&written, "new").unwrap();
            rb.rollback().unwrap();
            assert_eq!(fs::read_to_string(&written).ok().as_deref(), prior);
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ownership_is_verified_without_removing() {
        let root = std::env::temp_dir().join(format!("zenith-owned-{}", next_tmp_suffix()));
        fs::create_dir_all(&root).unwrap();
        let file = root.join("f");
        let sha = sha256_hex(b"ours");
        let verify = || verify_owned(&file, "com.example.a", "file", false, Some(&sha));
        assert!(!verify().unwrap(), "absent");
        fs::write(&file, b"theirs").unwrap();
        assert!(!verify().unwrap());
        remove_if_owned(&file, "com.example.a", "file", false, Some(&sha)).unwrap();
        assert!(file.exists());
        fs::write(&file, b"ours").unwrap();
        assert!(verify().unwrap() && file.exists());
        remove_if_owned(&file, "com.example.a", "file", false, Some(&sha)).unwrap();
        assert!(!file.exists());
        let _ = fs::remove_dir_all(&root);
    }
}
