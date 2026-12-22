//! Windows user-space app glue + Start Menu shortcut integration (implemented by `opus-m6a-windows`).
//!
//! Up to four files per app, none of which needs elevation:
//! * launcher: `<bin_dir>\<command>.exe`, a hard link to `zenith-host`, or
//!   `<command>.cmd` if `<bin_dir>` is on another volume or its file system has no
//!   hard links;
//! * launcher configuration, for a hard link only: `<launchers_dir>\<command>.args`.
//!   A hard link carries no arguments, so `zenith-host` reads them from there. The
//!   link is the same for every app, so this file is also what tells whose it is: it
//!   is written before the link and removed after it, and a link without the matching
//!   configuration is never touched;
//! * icon: `<icons_dir>\<app-id>.<ext>`;
//! * shortcut: `<start_menu_dir>\<name>.lnk`, which starts `zenith-host` itself.
//!
//! `plan_glue` and `install_with_rollback` both go through
//! [`WindowsIntegration::resolve`], so they agree on paths and digests. The shell's
//! `.lnk` bytes are not reproducible (they embed access times and folder times, and
//! linking the launcher changes the latter), so each [`WindowsIntegration`] builds a
//! distinct shortcut once and reuses it. Plan and install with the same instance.
//!
//! Everything except the two Win32 functions at the end is compiled and tested on
//! every platform.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::archive::MAX_SINGLE_FILE_BYTES;
use crate::cwasm_meta::{open_regular_nofollow_read, sha256_hex, sha256_reader};
use crate::manifest::{validate_app_id, validate_command};
use crate::paths::{applications_dir, bin_dir, icons_dir, launchers_dir, write_file_atomic};
use crate::{PkgError, Result};
use zenith_keystore::fsutil::is_windows_reserved_device_name;

use super::{
    AppIntegrationSpec, ExclusiveDir, FileId, GlueRollback, InstalledGlue, OsIntegration,
    Published, WriteFn, check_dest_writable_with_alt, file_has_ownership_marker, file_id,
    is_present, matches_sha_if_regular, ownership_marker, read_regular_bounded, remove_if_owned,
    verify_owned,
};

/// Real shortcuts are a few KiB.
const MAX_SHORTCUT_BYTES: u64 = 1024 * 1024;

/// Longest shortcut name without `.lnk`, in UTF-16 units (a component holds 255).
const MAX_SHORTCUT_NAME_UNITS: usize = 200;

/// `IShellLinkW::SetDescription` text beyond this is not shown.
const MAX_DESCRIPTION_CHARS: usize = 259;

/// How many `<command>.exe.old*` names to try. More than one is only in use while
/// several replaced versions of an app are still running.
const MAX_BACKUPS: usize = 16;

/// File name (without `.lnk`) for the shortcut of an app called `name`. Characters
/// Windows does not allow are dropped; `app_id` is used if nothing usable is left.
pub fn sanitize_shortcut_name(name: &str, app_id: &str) -> String {
    let mut units = 0;
    let kept: String = name
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*'))
        .take_while(|c| {
            units += c.len_utf16();
            units <= MAX_SHORTCUT_NAME_UNITS
        })
        .collect();
    let trimmed = kept.trim_start().trim_end_matches(|c: char| c == '.' || c.is_whitespace());
    if trimmed.is_empty() || is_windows_reserved_device_name(trimmed) {
        app_id.to_string()
    } else {
        trimmed.to_string()
    }
}

/// Quote one argument the way `CommandLineToArgvW` and the C runtime parse it:
/// backslashes are literal unless they precede a `"`, so only those are doubled.
pub fn format_win32_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '\n', '\u{b}', '"']) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0;
    for c in arg.chars() {
        if c == '\\' {
            backslashes += 1;
            continue;
        }
        let n = if c == '"' { backslashes * 2 + 1 } else { backslashes };
        out.extend(std::iter::repeat_n('\\', n));
        backslashes = 0;
        out.push(c);
    }
    // The closing quote follows, so these need doubling too.
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}

/// Quote one argument for a program started from a batch file. It passes two
/// parsers: `cmd.exe`, then the program's own (see [`format_win32_arg`]).
///
/// Inside quotes `cmd.exe` only interprets `%` (and `!`, which
/// [`format_cmd_launcher`] turns off). An embedded `"` would end that protection,
/// so then every special character is escaped with `^` instead, the quotes included.
pub fn cmd_quote_arg(arg: &str) -> Result<String> {
    if arg.contains(['\0', '\r', '\n']) {
        return Err(PkgError::InvalidPath(format!(
            "`{}` cannot be written to a .cmd launcher (NUL or line break)",
            arg.escape_debug()
        )));
    }
    if !arg.contains('"') {
        let trailing = arg.len() - arg.trim_end_matches('\\').len();
        return Ok(format!("\"{}{}\"", arg.replace('%', "%%"), "\\".repeat(trailing)));
    }
    let mut out = String::with_capacity(arg.len() * 2);
    for c in format_win32_arg(arg).chars() {
        match c {
            '%' => out.push('%'),
            '&' | '|' | '<' | '>' | '^' | '"' | '!' | '(' | ')' => out.push('^'),
            _ => {}
        }
        out.push(c);
    }
    Ok(out)
}

/// `path` without the `\\?\` prefix that `fs::canonicalize` adds. `cmd.exe` and the
/// shell do not accept it. Paths too long to go without it are left alone.
fn plain_path(path: &Path) -> String {
    let text = path.to_string_lossy();
    let plain = match text.strip_prefix(r"\\?\") {
        Some(rest) if rest.get(..4).is_some_and(|p| p.eq_ignore_ascii_case(r"UNC\")) => {
            format!(r"\\{}", &rest[4..])
        }
        Some(rest) if rest.as_bytes().get(1..3) == Some(br":\") => rest.to_string(),
        _ => return text.into_owned(),
    };
    if plain.encode_utf16().count() < 260 { plain } else { text.into_owned() }
}

/// Arguments that make `zenith-host` run the app, up to and including the `.cwasm`.
fn host_args(spec: &AppIntegrationSpec) -> Vec<String> {
    let mut args: Vec<String> = [
        "--app-id",
        &spec.app_id,
        "--profile",
        &spec.profile,
        "--worker-hard-cap-mib",
        &spec.worker_memory_mib.to_string(),
        "--expect-world",
        &spec.world,
        "--expect-wasm-blake3",
        &spec.wasm_blake3,
    ]
    .map(String::from)
    .into();
    if !spec.clipboard {
        args.push("--no-clipboard".into());
    }
    if !spec.workers {
        args.push("--no-workers".into());
    }
    args.push(plain_path(&spec.cwasm_path));
    args
}

/// Argument string of the Start Menu shortcut. The shell parses nothing in it. It
/// appends files dropped on the shortcut, which `--` turns into app arguments.
pub fn format_shortcut_arguments(spec: &AppIntegrationSpec) -> String {
    let mut out = String::new();
    for arg in host_args(spec) {
        out.push_str(&format_win32_arg(&arg));
        out.push(' ');
    }
    out.push_str("--");
    out
}

/// Text of the `<command>.cmd` launcher.
pub fn format_cmd_launcher(spec: &AppIntegrationSpec) -> Result<String> {
    let host = plain_path(&spec.zenith_host_bin);
    if host.contains('"') {
        // Not possible in a Windows file name, and `cmd.exe` cannot run it.
        return Err(PkgError::InvalidPath(format!("zenith-host path `{host}` contains a quote")));
    }
    let mut line = cmd_quote_arg(&host)?;
    for arg in host_args(spec) {
        line.push(' ');
        if arg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') && !arg.is_empty() {
            line.push_str(&arg);
        } else {
            line.push_str(&cmd_quote_arg(&arg)?);
        }
    }
    line.push_str(" -- %*");

    validate_app_id(&spec.app_id)?; // goes into the REM line unquoted
    // `cmd.exe` reads batch files in the console code page.
    let utf8 = if line.is_ascii() { "" } else { "chcp 65001 >nul\r\n" };
    Ok(format!(
        "@echo off\r\nREM Managed by zenith ({})\r\nsetlocal DisableDelayedExpansion\r\n{utf8}{line}\r\n",
        spec.app_id
    ))
}

/// Whether `zenith-host` recognizes a hard link of this name as a launcher and looks for
/// its configuration. If not, only a `.cmd` launcher can start the app.
fn can_be_hard_link(command: &str) -> bool {
    !command.contains('.') && command != "zenith-host"
}

/// Text of `<command>.args`, which `zenith-host` reads when it is started through the
/// hard link `<command>.exe`: the ownership marker, then one argument per line. It adds
/// `--` and the user's arguments itself.
pub fn format_launcher_config(spec: &AppIntegrationSpec) -> Result<String> {
    validate_app_id(&spec.app_id)?;
    let mut args: Vec<String> = vec![
        plain_path(&spec.cwasm_path),
        "--profile".into(),
        spec.profile.clone(),
        "--expect-world".into(),
        spec.world.clone(),
        "--app-id".into(),
        spec.app_id.clone(),
        "--expect-wasm-blake3".into(),
        spec.wasm_blake3.clone(),
        "--worker-hard-cap-mib".into(),
        spec.worker_memory_mib.to_string(),
    ];
    if !spec.clipboard {
        args.push("--no-clipboard".into());
    }
    if !spec.workers {
        args.push("--no-workers".into());
    }
    let mut out = format!("{}\n", ownership_marker(&spec.app_id));
    for arg in args {
        if arg.is_empty() || arg == "--" || arg.contains(['\0', '\r', '\n']) {
            return Err(PkgError::InvalidPath(format!(
                "`{}` cannot be written to a launcher configuration",
                arg.escape_debug()
            )));
        }
        out.push_str(&arg);
        out.push('\n');
    }
    Ok(out)
}

/// Everything that determines the contents of a shortcut.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ShortcutRequest {
    /// Directory the shortcut goes to.
    link_dir: PathBuf,
    target: String,
    arguments: String,
    description: String,
    icon: String,
    app_user_model_id: String,
}

type ShortcutFn = fn(&ShortcutRequest) -> Result<Vec<u8>>;

/// An item ID list ([MS-SHLLINK] 2.2.2) without what [`clear_volatile`] clears. Everything
/// that identifies the target stays, and items of a kind not known here are kept as they
/// are. `None` unless `list` is exactly one valid list.
fn canonical_id_list(list: &[u8]) -> Option<Vec<u8>> {
    let mut out = list.to_vec();
    let mut at = 0;
    loop {
        let len = usize::from(u16::from_le_bytes(list.get(at..at + 2)?.try_into().ok()?));
        if len == 0 {
            // The terminator, which has to be the end.
            return (at + 2 == list.len()).then_some(out);
        }
        if len < 3 {
            return None;
        }
        clear_volatile(out.get_mut(at..at + len)?);
        at += len;
    }
}

/// Zero the attributes, sizes and times in one item of an ID list, and two fields of unknown
/// meaning that change from one build to the next. [MS-SHLLINK] does not specify items; the layouts are those of
/// libfwsi's "Windows Shell Item format".
fn clear_volatile(item: &mut [u8]) {
    let len = item.len();
    // A file or directory: size at 4, modification time at 8, attributes at 12, then the name.
    const FILE_FIELDS: std::ops::Range<usize> = 4..14;
    // An item of the user's profile folder wraps such an item, with its length at 10.
    const WRAPPED_AT: usize = 10;
    match item[2] {
        0x30..=0x3f | 0xb0..=0xbf if len >= FILE_FIELDS.end => item[FILE_FIELDS].fill(0),
        0x74 if len >= WRAPPED_AT + FILE_FIELDS.end
            && item[6..10] == *b"CFSF"
            && item[WRAPPED_AT + 2] & 0x70 == 0x30 =>
        {
            item[WRAPPED_AT..][FILE_FIELDS].fill(0);
        }
        // A drive: 20 bytes for its name at 3, then two bytes of leftover memory.
        kind @ 0x20..=0x2f if kind & 1 != 0 && len >= 25 => item[23..25].fill(0),
        _ => {}
    }

    // Extension blocks up to the end of the item, whose last two bytes locate the first one.
    // Each starts with its length, a version and a signature.
    let mut at = usize::from(u16::from_le_bytes([item[len - 2], item[len - 1]]));
    if at < 4 {
        return;
    }
    while let Some(&[l0, l1, _, _, s0, s1, s2, s3]) = item.get(at..at + 8) {
        let block_len = usize::from(u16::from_le_bytes([l0, l1]));
        let Some(block) = item.get_mut(at..at + block_len) else { return };
        let times = match (u32::from_le_bytes([s0, s1, s2, s3]), block_len) {
            // Creation and access time, then the offset of the long name. Since version 8,
            // the four bytes before that name differ between builds on real Windows.
            (0xbeef_0004, 18..) => {
                let name = usize::from(u16::from_le_bytes([block[16], block[17]]));
                if block[2] >= 8 && name >= 0x2a && name <= block_len {
                    block[name - 4..name].fill(0);
                }
                8..16
            }
            // Two or three `FILETIME`s. A longer 0026 is a property store instead.
            (0xbeef_0025, 30..=32) => 12..28,
            (0xbeef_0026, 38..=40) => 12..36,
            (0xbeef_0000..=0xbeef_ffff, 8..) => 0..0,
            _ => return,
        };
        block[times].fill(0);
        at += block_len;
    }
}

/// Whether a `LinkInfo` structure names a target on a local volume.
fn has_local_target(info: &[u8]) -> bool {
    const MIN_HEADER_LEN: usize = 0x1c;
    const VOLUME_ID_AND_LOCAL_BASE_PATH: u32 = 1;
    let u32_at = |at: usize| {
        let bytes = info.get(at..at + 4)?;
        Some(u32::from_le_bytes(bytes.try_into().ok()?))
    };
    let path = || {
        let header_len = u32_at(4)? as usize;
        if header_len < MIN_HEADER_LEN || u32_at(8)? & VOLUME_ID_AND_LOCAL_BASE_PATH == 0 {
            return None;
        }
        let at = u32_at(16)? as usize;
        let path = info.get(at..).filter(|_| at >= header_len)?;
        path.iter().position(|&b| b == 0)
    };
    path().is_some_and(|len| len > 0)
}

/// A shell link ([MS-SHLLINK]) with the parts zeroed that differ between two builds of
/// the same shortcut: attributes, times and size of the target, and what [`clear_volatile`]
/// clears in item ID lists. Everything else counts, including the link tracker's object IDs, by which
/// the shell finds a target that was moved. `None` if `bytes` is not a well-formed link to
/// a local file, or has anything after its end.
fn canonical_shortcut(bytes: &[u8]) -> Option<Vec<u8>> {
    const HEADER_LEN: usize = 0x4c;
    const HAS_ID_LIST: u32 = 1;
    const HAS_LINK_INFO: u32 = 1 << 1;
    const IS_UNICODE: u32 = 1 << 7;
    const ID_LIST_BLOCK: u32 = 0xa000_000c;

    let u16_at = |at: usize| Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?));
    let u32_at = |at: usize| Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?));

    if u32_at(0)? as usize != HEADER_LEN {
        return None;
    }
    let flags = u32_at(20)?;
    let mut out = bytes.get(..HEADER_LEN)?.to_vec();
    out[24..56].fill(0); // attributes, three times, size
    let mut at = HEADER_LEN;

    if flags & HAS_ID_LIST != 0 {
        let len = usize::from(u16_at(at)?);
        out.extend_from_slice(bytes.get(at..at + 2)?);
        at += 2;
        out.extend(canonical_id_list(bytes.get(at..at + len)?)?);
        at += len;
    }
    if flags & HAS_LINK_INFO == 0 {
        return None;
    }
    let len = u32_at(at)? as usize;
    let info = bytes.get(at..at.checked_add(len)?)?;
    if !has_local_target(info) {
        return None;
    }
    out.extend_from_slice(info);
    at += len;

    // Name, relative path, working directory, arguments, icon location.
    let unit = if flags & IS_UNICODE != 0 { 2 } else { 1 };
    for bit in 2..=6 {
        if flags & (1 << bit) != 0 {
            let len = 2 + usize::from(u16_at(at)?) * unit;
            out.extend_from_slice(bytes.get(at..at + len)?);
            at += len;
        }
    }

    // Extra data blocks, ended by a length below 4 that also ends the file.
    loop {
        let len = u32_at(at)? as usize;
        if len < 4 {
            return (at + 4 == bytes.len()).then_some(out);
        }
        let block = bytes.get(at..at.checked_add(len)?)?;
        let (header, data) = block.split_at_checked(8)?;
        out.extend_from_slice(header);
        match u32_at(at + 4)? {
            ID_LIST_BLOCK => out.extend(canonical_id_list(data)?),
            _ => out.extend_from_slice(data),
        }
        at += len;
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LauncherKind {
    HardLink,
    Cmd,
}

/// The files to install for a spec, and the glue record that describes them.
struct Resolved {
    glue: InstalledGlue,
    launcher: LauncherContent,
    icon: Option<Vec<u8>>,
    shortcut: Vec<u8>,
}

enum LauncherContent {
    None,
    HardLink {
        /// Real path of `zenith-host`.
        host: PathBuf,
        config: String,
    },
    Cmd(String),
}

/// Which of the files have to be written.
struct Pending {
    config: bool,
    launcher: bool,
    icon: bool,
    shortcut: bool,
}

type Recorded<'a> = Option<(&'a Path, &'a str)>;

fn recorded_launcher(glue: Option<&InstalledGlue>) -> Recorded<'_> {
    let g = glue?;
    Some((g.launcher_path.as_deref()?, g.launcher_sha256.as_deref()?))
}

fn recorded_config(glue: Option<&InstalledGlue>) -> Recorded<'_> {
    let g = glue?;
    Some((g.launcher_config_path.as_deref()?, g.launcher_config_sha256.as_deref()?))
}

fn recorded_icon(glue: Option<&InstalledGlue>) -> Recorded<'_> {
    let g = glue?;
    Some((g.icon_path.as_deref()?, g.icon_sha256.as_deref()?))
}

fn recorded_shortcut(glue: Option<&InstalledGlue>) -> Recorded<'_> {
    let g = glue?;
    Some((g.desktop_file.as_deref()?, g.desktop_sha256.as_deref()?))
}

/// Existing glue that may be overwritten.
#[derive(Clone, Copy)]
struct Priors<'a> {
    existing: Option<&'a InstalledGlue>,
    alt: Option<&'a InstalledGlue>,
    /// Crash recovery: a file that already has the target contents is ours even if
    /// it was not recorded.
    recovering: bool,
}

impl Priors<'_> {
    /// Whether `dest` has to be written. Refuses files that are not ours.
    fn needs_write(
        &self,
        dest: &Path,
        sha: &str,
        app_id: &str,
        kind: &str,
        recorded: for<'g> fn(Option<&'g InstalledGlue>) -> Recorded<'g>,
    ) -> Result<bool> {
        let (prior, alt) = (recorded(self.existing), recorded(self.alt));
        let tracked = [prior, alt].into_iter().flatten().any(|(p, _)| p == dest);
        // A tracked hard link also gets here if zenith-host was updated in place:
        // its contents changed, but to exactly what is about to be installed.
        if (tracked || self.recovering) && matches_sha_if_regular(dest, sha)? {
            return Ok(false);
        }
        check_dest_writable_with_alt(dest, app_id, kind, prior, alt)?;
        Ok(true)
    }
}

/// `<command>.exe.old`, then `<command>.exe.old.1`, and so on.
fn backup_paths(launcher: &Path) -> impl Iterator<Item = PathBuf> + '_ {
    (0..MAX_BACKUPS).map(move |i| {
        let mut name = launcher.as_os_str().to_owned();
        name.push(if i == 0 { ".old".to_string() } else { format!(".old.{i}") });
        PathBuf::from(name)
    })
}

/// Rename `launcher`, already verified to be ours, out of the way. Windows allows that
/// while it is running, unlike deleting or overwriting it.
fn move_aside(launcher: &Path) -> Result<PathBuf> {
    for backup in backup_paths(launcher) {
        match fs::symlink_metadata(&backup) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::rename(launcher, &backup)?;
                return Ok(backup);
            }
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
    }
    Err(PkgError::LimitExceeded(format!(
        "too many old copies next to `{}`: close the app and delete its `.old` files",
        launcher.display()
    )))
}

/// Whether a failed hard link means that the volumes do not allow one, as opposed to
/// a problem that a `.cmd` launcher would only hide.
fn is_link_unsupported(e: &io::Error) -> bool {
    if matches!(e.kind(), io::ErrorKind::CrossesDevices | io::ErrorKind::Unsupported) {
        return true;
    }
    // ERROR_INVALID_FUNCTION, ERROR_NOT_SAME_DEVICE, ERROR_NOT_SUPPORTED
    cfg!(windows) && matches!(e.raw_os_error(), Some(1 | 17 | 50))
}

/// Undo `rollback` because of `cause`, and return the error to report.
fn undo(rollback: &GlueRollback, cause: PkgError) -> PkgError {
    match rollback.rollback() {
        Ok(()) => cause,
        Err(rollback_errors) => PkgError::GlueRollbackFailed {
            cause: Box::new(cause),
            rollback_errors,
        },
    }
}

fn validate_spec(spec: &AppIntegrationSpec) -> Result<()> {
    validate_app_id(&spec.app_id)?;
    if is_windows_reserved_device_name(&spec.app_id) {
        return Err(PkgError::InvalidPath(format!(
            "app.id `{}` starts with a reserved Windows device name",
            spec.app_id
        )));
    }
    if let Some(cmd) = &spec.command {
        validate_command(cmd)?;
        if is_windows_reserved_device_name(cmd) {
            return Err(PkgError::InvalidPath(format!(
                "integration.command `{cmd}` is a reserved Windows device name"
            )));
        }
    }
    for path in [&spec.zenith_host_bin, &spec.cwasm_path] {
        if path.to_str().is_none_or(|p| p.chars().any(char::is_control)) {
            return Err(PkgError::InvalidPath(format!(
                "`{}` is not valid Unicode or contains control characters",
                path.display()
            )));
        }
    }
    Ok(())
}

pub struct WindowsIntegration {
    pub(crate) bin_dir: PathBuf,
    pub(crate) start_menu_dir: PathBuf,
    pub(crate) icons_dir: PathBuf,
    pub(crate) launchers_dir: PathBuf,
    /// Shortcuts built so far.
    built_shortcuts: Mutex<Vec<(ShortcutRequest, Vec<u8>)>>,
    // Replaced by tests.
    write: WriteFn,
    /// Whether files of the first path can be hard-linked into the second.
    can_link: fn(&Path, &Path) -> Result<bool>,
    link: fn(&Path, &Path) -> io::Result<()>,
    remove_file: fn(&Path) -> io::Result<()>,
    build_shortcut: ShortcutFn,
}

impl WindowsIntegration {
    pub fn from_env() -> Result<Self> {
        Ok(Self::with_dirs(bin_dir()?, applications_dir()?, icons_dir()?, launchers_dir()?))
    }

    pub fn with_dirs(
        bin_dir: PathBuf,
        start_menu_dir: PathBuf,
        icons_dir: PathBuf,
        launchers_dir: PathBuf,
    ) -> Self {
        Self {
            bin_dir,
            start_menu_dir,
            icons_dir,
            launchers_dir,
            built_shortcuts: Mutex::new(Vec::new()),
            write: write_file_atomic,
            can_link: same_linkable_volume,
            // `CreateHardLinkW` on Windows.
            link: |original, link| fs::hard_link(original, link),
            remove_file: |path| fs::remove_file(path),
            build_shortcut,
        }
    }

    /// Bytes of the shortcut for `req`, built at most once: the caller records the
    /// digest from `plan_glue` before installing, and a second build would have
    /// another one.
    fn shortcut_bytes(&self, req: &ShortcutRequest) -> Result<Vec<u8>> {
        let mut built = self.built_shortcuts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, bytes)) = built.iter().find(|(r, _)| r == req) {
            return Ok(bytes.clone());
        }
        let bytes = (self.build_shortcut)(req)?;
        built.push((req.clone(), bytes.clone()));
        Ok(bytes)
    }

    pub fn plan_glue(
        &self,
        spec: &AppIntegrationSpec,
        existing: Option<&InstalledGlue>,
    ) -> Result<InstalledGlue> {
        let priors = Priors { existing, alt: None, recovering: false };
        let mut resolved = self.resolve(spec, priors, None)?;
        self.check(spec, &mut resolved, priors)?;
        Ok(resolved.glue)
    }

    /// Matches `plan_glue` of the same instance for the same arguments, unless
    /// hard-linking fails although the volumes looked suitable. Then a `.cmd` launcher
    /// is installed instead, and a caller that recorded the plan has to roll back.
    pub fn install_with_rollback(
        &self,
        spec: &AppIntegrationSpec,
        existing: Option<&InstalledGlue>,
    ) -> Result<(InstalledGlue, GlueRollback)> {
        self.install_resolved(spec, Priors { existing, alt: None, recovering: false }, None)
    }

    /// Reconcile OS glue during crash recovery. Allows overwriting destinations
    /// matching either `expected_target` or `alt_prior`, and keeps files that already
    /// are what would be written.
    pub fn reconcile_for_recovery(
        &self,
        spec: &AppIntegrationSpec,
        expected_target: &InstalledGlue,
        alt_prior: Option<&InstalledGlue>,
    ) -> Result<InstalledGlue> {
        let priors = Priors {
            existing: Some(expected_target),
            alt: alt_prior,
            recovering: true,
        };
        let (glue, rollback) = self.install_resolved(spec, priors, None)?;
        rollback.commit();
        Ok(glue)
    }

    /// Work out contents, paths and digests without touching any destination.
    fn resolve(
        &self,
        spec: &AppIntegrationSpec,
        priors: Priors,
        kind: Option<LauncherKind>,
    ) -> Result<Resolved> {
        validate_spec(spec)?;
        let mut glue = InstalledGlue {
            command: spec.command.clone(),
            ..Default::default()
        };

        let mut launcher = LauncherContent::None;
        if let Some(cmd) = &spec.command {
            let host = fs::canonicalize(&spec.zenith_host_bin).map_err(|e| {
                io::Error::new(e.kind(), format!("zenith-host `{}`: {e}", spec.zenith_host_bin.display()))
            })?;
            let kind = match kind {
                Some(kind) => kind,
                None if can_be_hard_link(cmd) && (self.can_link)(&host, &self.bin_dir)? => LauncherKind::HardLink,
                None => LauncherKind::Cmd,
            };
            let (ext, sha);
            (ext, sha, launcher) = match kind {
                LauncherKind::HardLink => {
                    let sha = sha256_reader(open_regular_nofollow_read(&host)?)?;
                    let config = format_launcher_config(spec)?;
                    let name = format!("{}.args", cmd.to_ascii_lowercase());
                    glue.launcher_config_path = Some(self.launchers_dir.join(name));
                    glue.launcher_config_sha256 = Some(sha256_hex(config.as_bytes()));
                    ("exe", sha, LauncherContent::HardLink { host, config })
                }
                LauncherKind::Cmd => {
                    let text = format_cmd_launcher(spec)?;
                    ("cmd", sha256_hex(text.as_bytes()), LauncherContent::Cmd(text))
                }
            };
            glue.launcher_path = Some(self.bin_dir.join(format!("{cmd}.{ext}")));
            glue.launcher_sha256 = Some(sha);
        }

        // Shortcuts show icons from `.ico`, `.exe` and `.dll` files only.
        let mut shortcut_icon = plain_path(&spec.zenith_host_bin);
        let mut icon = None;
        if let Some(src) = &spec.icon_src_path {
            let bytes = read_regular_bounded(src, MAX_SINGLE_FILE_BYTES)?;
            let ext = src
                .extension()
                .and_then(|e| e.to_str())
                .filter(|e| e.bytes().all(|b| b.is_ascii_alphanumeric()))
                .map_or_else(|| "png".to_string(), str::to_ascii_lowercase);
            let dest = self.icons_dir.join(format!("{}.{ext}", spec.app_id));
            if ext == "ico" {
                shortcut_icon = plain_path(&dest);
            }
            glue.icon_sha256 = Some(sha256_hex(&bytes));
            glue.icon_path = Some(dest);
            icon = Some(bytes);
        }

        let name = sanitize_shortcut_name(&spec.name, &spec.app_id);
        let dest = self.start_menu_dir.join(format!("{name}.lnk"));
        // File names ignore case: after a rename from `Viewer` to `viewer` this is
        // still the recorded file, so keep the recorded spelling.
        let same_file = |p: &Path| p.to_string_lossy().to_lowercase() == dest.to_string_lossy().to_lowercase();
        let dest = [priors.existing, priors.alt]
            .into_iter()
            .filter_map(|g| recorded_shortcut(g).map(|(p, _)| p))
            .find(|p| same_file(p))
            .map_or_else(|| dest.clone(), Path::to_path_buf);

        let summary = spec.summary.as_deref().filter(|s| !s.is_empty()).unwrap_or(&spec.name);
        let request = ShortcutRequest {
            link_dir: self.start_menu_dir.clone(),
            // Not the launcher: it may not exist yet, and the shell records
            // properties of the target.
            target: plain_path(&spec.zenith_host_bin),
            arguments: format_shortcut_arguments(spec),
            description: summary
                .chars()
                .filter(|c| !c.is_control())
                .take(MAX_DESCRIPTION_CHARS)
                .collect(),
            icon: shortcut_icon,
            // What `zenith-host` sets for its process: a valid app ID needs no change.
            app_user_model_id: spec.app_id.clone(),
        };
        let shortcut = self.shortcut_bytes(&request)?;
        glue.desktop_sha256 = Some(sha256_hex(&shortcut));
        glue.desktop_file = Some(dest);

        Ok(Resolved { glue, launcher, icon, shortcut })
    }

    /// Check ALL destinations for collisions, symlinks and user modifications, and
    /// return which of them to write.
    fn check(
        &self,
        spec: &AppIntegrationSpec,
        resolved: &mut Resolved,
        priors: Priors,
    ) -> Result<Pending> {
        let glue = &mut resolved.glue;
        let id = &spec.app_id;
        let mut pending = Pending { config: false, launcher: false, icon: false, shortcut: false };
        if let Some((path, sha)) = recorded_config(Some(glue)) {
            pending.config =
                priors.needs_write(path, sha, id, "launcher configuration", recorded_config)?;
            // The configuration is written before the link and removed after it, so a link
            // of ours always has one. The link's contents alone prove nothing.
            if let Some(link) = &glue.launcher_path
                && !is_present(path)?
                && is_present(link)?
            {
                return Err(PkgError::InvalidPath(format!(
                    "refusing to touch launcher `{}`: `{}`, which would show that it belongs to `{id}`, is missing \
                     (delete the launcher to have it created again)",
                    link.display(),
                    path.display()
                )));
            }
        }
        if let Some((path, sha)) = recorded_launcher(Some(glue)) {
            pending.launcher = priors.needs_write(path, sha, id, "launcher", recorded_launcher)?;
            // The interrupted transaction may have stopped before creating the link, so one
            // that is there already has to be a link to zenith-host, not a copy of it.
            if priors.recovering
                && !pending.launcher
                && let LauncherContent::HardLink { host, .. } = &resolved.launcher
                && file_id(path)? != file_id(host)?
            {
                return Err(PkgError::InvalidPath(format!(
                    "refusing to adopt launcher `{}`: it is a copy of `{}`, not a link to it \
                     (delete the launcher to have it created again)",
                    path.display(),
                    host.display()
                )));
            }
        }
        if let Some((path, sha)) = recorded_icon(Some(glue)) {
            pending.icon = priors.needs_write(path, sha, id, "icon", recorded_icon)?;
        }
        if let Some((path, sha)) = recorded_shortcut(Some(glue)) {
            // An interrupted recovery may have written a build of this very shortcut
            // that nobody recorded.
            if priors.recovering
                && let Some(found) = self.equivalent_shortcut(path, &resolved.shortcut, priors)?
            {
                glue.desktop_sha256 = Some(found);
            } else {
                pending.shortcut =
                    priors.needs_write(path, sha, id, "Start Menu shortcut", recorded_shortcut)?;
            }
        }
        Ok(pending)
    }

    /// SHA-256 of the shortcut at the tracked path `dest` if it differs from
    /// `target` only in what the shell adds on its own.
    fn equivalent_shortcut(
        &self,
        dest: &Path,
        target: &[u8],
        priors: Priors,
    ) -> Result<Option<String>> {
        let tracked = [priors.existing, priors.alt]
            .into_iter()
            .filter_map(recorded_shortcut)
            .any(|(p, _)| p == dest);
        if !tracked || !fs::symlink_metadata(dest).is_ok_and(|m| m.file_type().is_file()) {
            return Ok(None);
        }
        let Ok(found) = read_regular_bounded(dest, MAX_SHORTCUT_BYTES) else {
            return Ok(None); // the ordinary check reports what is wrong
        };
        let canonical = canonical_shortcut(target);
        let same = canonical.is_some() && canonical == canonical_shortcut(&found);
        Ok(same.then(|| sha256_hex(&found)))
    }

    fn install_resolved(
        &self,
        spec: &AppIntegrationSpec,
        priors: Priors,
        kind: Option<LauncherKind>,
    ) -> Result<(InstalledGlue, GlueRollback)> {
        let mut resolved = self.resolve(spec, priors, kind)?;
        let pending = self.check(spec, &mut resolved, priors)?;
        let Resolved { glue, launcher, icon, shortcut } = resolved;

        let is_cmd = matches!(launcher, LauncherContent::Cmd(_));
        // A hard link is undone by renaming, without a copy of zenith-host in memory.
        let capture = [
            glue.launcher_config_path.clone().filter(|_| pending.config),
            glue.launcher_path.clone().filter(|_| pending.launcher && is_cmd),
            glue.icon_path.clone().filter(|_| pending.icon),
            glue.desktop_file.clone().filter(|_| pending.shortcut),
        ];
        let mut rollback = GlueRollback::capture_validated(capture.into_iter().flatten())?;
        rollback.write = self.write;

        if let (Some(path), LauncherContent::HardLink { host, config }) = (&glue.launcher_path, &launcher) {
            if pending.config
                && let Some(config_path) = &glue.launcher_config_path
            {
                if let Err(e) = (self.write)(config_path, config.as_bytes(), Some(0o644)) {
                    return Err(undo(&rollback, e));
                }
                rollback.record_written(config_path.clone());
            }
            if pending.launcher
                && let Err(e) = self.replace_with_link(host, path, glue.launcher_sha256.as_deref().unwrap_or_default(), &mut rollback)
            {
                let unsupported = matches!(&e, PkgError::Io(io) if is_link_unsupported(io));
                let e = undo(&rollback, e);
                if unsupported && !matches!(e, PkgError::GlueRollbackFailed { .. }) {
                    return self.install_resolved(spec, priors, Some(LauncherKind::Cmd));
                }
                return Err(e);
            }
        }

        let written = (|| -> Result<()> {
            if pending.launcher
                && let (Some(path), LauncherContent::Cmd(text)) = (&glue.launcher_path, &launcher)
            {
                (self.write)(path, text.as_bytes(), Some(0o755))?;
                rollback.record_written(path.clone());
            }
            if pending.icon
                && let (Some(path), Some(bytes)) = (&glue.icon_path, &icon)
            {
                (self.write)(path, bytes, Some(0o644))?;
                rollback.record_written(path.clone());
            }
            if pending.shortcut
                && let Some(path) = &glue.desktop_file
            {
                (self.write)(path, &shortcut, Some(0o644))?;
                rollback.record_written(path.clone());
            }
            Ok(())
        })();
        match written {
            Ok(()) => Ok((glue, rollback)),
            Err(e) => Err(undo(&rollback, e)),
        }
    }

    /// Make `launcher` a hard link to `host`. An existing launcher, already checked
    /// to be ours, is renamed to `.old` and deleted on commit.
    fn replace_with_link(
        &self,
        host: &Path,
        launcher: &Path,
        sha256: &str,
        rollback: &mut GlueRollback,
    ) -> Result<()> {
        fs::create_dir_all(&self.bin_dir)?;
        // A hard link is the same file, so this is also what the launcher will be.
        let host_id = file_id(host)?;
        if is_present(launcher)? {
            let id = file_id(launcher)?;
            let backup = move_aside(launcher)?;
            rollback.moved_aside(launcher.to_path_buf(), backup, id);
        }
        (self.link)(host, launcher).map_err(|e| {
            if is_link_unsupported(&e) {
                return PkgError::Io(e);
            }
            PkgError::Io(io::Error::new(
                e.kind(),
                format!(
                    "cannot hard-link `{}` to `{}`: {e} (linking needs write access to zenith-host's attributes)",
                    launcher.display(),
                    host.display()
                ),
            ))
        })?;
        rollback.published(
            launcher.to_path_buf(),
            Published::File { id: host_id, sha256: sha256.to_string() },
        );
        Ok(())
    }
}

impl WindowsIntegration {
    fn remove_launcher(&self, app_id: &str, glue: &InstalledGlue) -> Result<()> {
        let config = match recorded_config(Some(glue)) {
            Some((path, sha))
                if verify_owned(path, app_id, "launcher configuration", false, Some(sha))?
                    && file_has_ownership_marker(path, app_id)? =>
            {
                Some(path)
            }
            _ => None,
        };
        if let Some(path) = &glue.launcher_path {
            let is_link = path.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe"));
            if is_link && config.is_none() {
                // Every app's link has the same contents, so this may be another app's.
                if is_present(path)? {
                    eprintln!(
                        "zenith: warning: leaving launcher `{}` untouched (no launcher configuration shows that it belongs to `{app_id}`)",
                        path.display()
                    );
                }
            } else if verify_owned(path, app_id, "launcher", false, glue.launcher_sha256.as_deref())? {
                self.remove_verified_launcher(path)?;
            }
        }
        // Last, so that an interrupted removal can be repeated.
        if let Some(path) = config {
            fs::remove_file(path)?;
        }
        Ok(())
    }

    /// Delete a launcher that was verified to be ours, or rename it if it is running.
    fn remove_verified_launcher(&self, path: &Path) -> Result<()> {
        match (self.remove_file)(path) {
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                let backup = move_aside(path).map_err(|_| e)?;
                eprintln!(
                    "zenith: warning: launcher `{}` is in use; renamed to `{}`, delete it once the app has exited",
                    path.display(),
                    backup.display()
                );
                Ok(())
            }
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }
}

impl OsIntegration for WindowsIntegration {
    fn install_with_existing(
        &self,
        spec: &AppIntegrationSpec,
        existing: Option<&InstalledGlue>,
    ) -> Result<InstalledGlue> {
        let (glue, rb) = self.install_with_rollback(spec, existing)?;
        rb.commit();
        Ok(glue)
    }

    fn remove(&self, app_id: &str, glue: &InstalledGlue) -> Result<()> {
        self.remove_launcher(app_id, glue)?;
        if let Some(path) = &glue.desktop_file {
            let sha = glue.desktop_sha256.as_deref();
            remove_if_owned(path, app_id, "Start Menu shortcut", false, sha)?;
        }
        if let Some(path) = &glue.icon_path {
            remove_if_owned(path, app_id, "icon", false, glue.icon_sha256.as_deref())?;
        }
        Ok(())
    }
}

/// `dir` or its closest ancestor that exists.
fn existing_ancestor(dir: &Path) -> Result<PathBuf> {
    dir.ancestors()
        .find_map(|a| fs::canonicalize(a).ok())
        .ok_or_else(|| PkgError::InvalidPath(format!("no part of `{}` exists", dir.display())))
}

/// Whether `file` can be hard-linked into `dir` (which may not exist yet): both on
/// one volume, with a file system that has hard links.
#[cfg(target_os = "windows")]
fn same_linkable_volume(file: &Path, dir: &Path) -> Result<bool> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, GetVolumeInformationByHandleW,
    };
    // In `Win32::System::SystemServices`, which is not an enabled feature.
    const FILE_SUPPORTS_HARD_LINKS: u32 = 0x0040_0000;

    let volume = |path: &Path| -> Result<(u32, u32)> {
        // No access rights are needed; BACKUP_SEMANTICS allows directories.
        let handle = fs::OpenOptions::new()
            .access_mode(0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
            .open(path)?;
        let (mut serial, mut flags) = (0u32, 0u32);
        // SAFETY: the handle is live for the call and both out-pointers are valid.
        unsafe {
            GetVolumeInformationByHandleW(
                HANDLE(handle.as_raw_handle()),
                None,
                Some(&mut serial),
                None,
                Some(&mut flags),
                None,
            )
        }
        .map_err(|e| win32_error("GetVolumeInformationByHandleW", &e))?;
        Ok((serial, flags))
    };
    let (serial, flags) = volume(file)?;
    let (dir_serial, _) = volume(&existing_ancestor(dir)?)?;
    Ok(serial == dir_serial && flags & FILE_SUPPORTS_HARD_LINKS != 0)
}

#[cfg(unix)]
fn same_linkable_volume(file: &Path, dir: &Path) -> Result<bool> {
    use std::os::unix::fs::MetadataExt;
    Ok(fs::metadata(file)?.dev() == fs::metadata(existing_ancestor(dir)?)?.dev())
}

#[cfg(target_os = "windows")]
fn win32_error(what: &str, e: &windows::core::Error) -> PkgError {
    PkgError::Io(io::Error::other(format!("{what}: {e}")))
}

/// Name of the shortcut in its temporary directory.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
const TEMP_SHORTCUT: &str = "shortcut.lnk";

/// Delete the temporary directory of [`build_shortcut`] with the shortcut in it, `saved`.
/// Nothing else is deleted: a replaced directory or file, and one with other contents,
/// stay.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn remove_shortcut_dir(dir: &ExclusiveDir, saved: Option<FileId>) -> io::Result<()> {
    if file_id(&dir.path)? != dir.id {
        return Err(io::Error::other("it was replaced by something else, which is left alone"));
    }
    let tmp = dir.path.join(TEMP_SHORTCUT);
    if let Some(saved) = saved
        && fs::symlink_metadata(&tmp)?.is_file()
        && file_id(&tmp)? == saved
    {
        fs::remove_file(&tmp)?;
    }
    fs::remove_dir(&dir.path)
}

/// Have the shell write the shortcut to a temporary directory next to its destination
/// and return the contents. The shell would overwrite an existing file, so the directory
/// has to be a new one.
#[cfg(target_os = "windows")]
fn build_shortcut(req: &ShortcutRequest) -> Result<Vec<u8>> {
    use zenith_keystore::fsutil::next_tmp_suffix;

    fs::create_dir_all(&req.link_dir)?;
    let dir = super::create_exclusive_dir(|| req.link_dir.join(format!(".zenith-{}", next_tmp_suffix())))?;
    let tmp = dir.path.join(TEMP_SHORTCUT);
    let built = save_shell_link(req, &tmp)
        .map_err(|e| win32_error("cannot create the Start Menu shortcut", &e));
    let saved = file_id(&tmp).ok();
    let bytes = built.and_then(|()| read_regular_bounded(&tmp, MAX_SHORTCUT_BYTES));
    if let Err(e) = remove_shortcut_dir(&dir, saved) {
        eprintln!("zenith: warning: failed to remove `{}`: {e}", dir.path.display());
    }
    bytes
}

#[cfg(target_os = "windows")]
fn save_shell_link(req: &ShortcutRequest, path: &Path) -> windows::core::Result<()> {
    use windows::Win32::Foundation::RPC_E_CHANGED_MODE;
    use windows::Win32::Storage::EnhancedStorage::PKEY_AppUserModel_ID;
    use windows::Win32::System::Com::StructuredStorage::PROPVARIANT;
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
        CoUninitialize, IPersistFile,
    };
    use windows::Win32::System::Variant::VT_LPWSTR;
    use windows::Win32::UI::Shell::PropertiesSystem::IPropertyStore;
    use windows::Win32::UI::Shell::{IShellLinkW, SHStrDupW, ShellLink};
    use windows::core::{HSTRING, Interface};

    struct Apartment;
    impl Drop for Apartment {
        fn drop(&mut self) {
            // SAFETY: balances the successful `CoInitializeEx` on this thread.
            unsafe { CoUninitialize() };
        }
    }

    // SAFETY: COM is initialized on this thread for as long as the interfaces live
    // (they are declared after `_com`, so they are released first), and every string
    // is a NUL-terminated HSTRING that outlives its call.
    unsafe {
        let hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        // CHANGED_MODE: already initialized as multithreaded, which works as well.
        let _com = if hr == RPC_E_CHANGED_MODE {
            None
        } else {
            hr.ok()?;
            Some(Apartment)
        };

        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
        link.SetPath(&HSTRING::from(req.target.as_str()))?;
        link.SetArguments(&HSTRING::from(req.arguments.as_str()))?;
        link.SetDescription(&HSTRING::from(req.description.as_str()))?;
        link.SetIconLocation(&HSTRING::from(req.icon.as_str()), 0)?;

        // `PROPVARIANT::from(&str)` would make a BSTR; this property is an LPWSTR.
        // Dropping the variant frees the string.
        let mut id = PROPVARIANT::default();
        let value = &mut *id.Anonymous.Anonymous;
        value.Anonymous.pwszVal = SHStrDupW(&HSTRING::from(req.app_user_model_id.as_str()))?;
        value.vt = VT_LPWSTR;
        let store: IPropertyStore = link.cast()?;
        store.SetValue(&PKEY_AppUserModel_ID, &id)?;
        store.Commit()?;

        let file: IPersistFile = link.cast()?;
        file.Save(&HSTRING::from(path), false)
    }
}

#[cfg(not(target_os = "windows"))]
fn build_shortcut(_: &ShortcutRequest) -> Result<Vec<u8>> {
    Err(PkgError::UnsupportedPlatform(
        "Start Menu shortcuts can only be created on Windows".into(),
    ))
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    const APP: &str = "com.example.viewer";

    /// Item for a file or directory called `name`, with `time` in every volatile field.
    fn fake_file_item(name: &str, time: u64) -> Vec<u8> {
        let mut item = vec![0, 0, 0x32, 0];
        item.extend((time as u32).to_le_bytes()); // size
        item.extend((time as u32).to_le_bytes()); // modified
        item.extend((time as u16).to_le_bytes()); // attributes
        item.extend(name.bytes().chain([0]));
        if item.len() % 2 == 1 {
            item.push(0);
        }
        let ext = item.len() as u16;
        let unicode: Vec<u8> = name.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
        item.extend((0x30 + unicode.len() as u16).to_le_bytes());
        item.extend(9u16.to_le_bytes());
        item.extend(0xbeef_0004u32.to_le_bytes());
        item.extend(time.to_le_bytes()); // created, accessed
        item.extend(0x2eu16.to_le_bytes()); // offset of the name
        item.extend([0; 2]);
        item.extend([6; 8]); // file reference
        item.extend([0; 8 + 2 + 4]);
        item.extend((time as u32).to_le_bytes()); // unknown, not constant
        item.extend(unicode);
        item.extend(ext.to_le_bytes());
        let len = item.len() as u16;
        item[..2].copy_from_slice(&len.to_le_bytes());
        item
    }

    /// Extension block of `fields` 64-bit times, for an item in which it starts at `at`.
    fn fake_times_block(signature: u32, fields: u16, at: u16, time: u64) -> Vec<u8> {
        let mut block = (14 + 8 * fields).to_le_bytes().to_vec();
        block.extend(1u16.to_le_bytes());
        block.extend(signature.to_le_bytes());
        block.extend(0x11u32.to_le_bytes());
        for _ in 0..fields {
            block.extend(time.to_le_bytes());
        }
        block.extend(at.to_le_bytes());
        block
    }

    /// Root folder with the times Windows adds to it.
    fn fake_root_item(time: u64) -> Vec<u8> {
        let mut item = vec![20 + 38, 0, 0x1f, 0x44];
        item.extend([7; 16]);
        item.extend(fake_times_block(0xbeef_0026, 3, 20, time));
        item
    }

    /// Drive C:, with leftover memory at the end.
    fn fake_drive_item(time: u64) -> Vec<u8> {
        let mut item = vec![25, 0, 0x2f, b'C', b':', b'\\'];
        item.resize(23, 0);
        item.extend((time as u16).to_le_bytes());
        item
    }

    /// Item of the user's profile folder: a file item inside another item, whose extension
    /// block follows two class IDs.
    fn fake_profile_item(name: &str, time: u64) -> Vec<u8> {
        let file = fake_file_item(name, time);
        let ext = usize::from(u16::from_le_bytes(*file.last_chunk().unwrap()));
        let (inner, block) = file.split_at(ext);
        let mut item = vec![0, 0, 0x74, 0];
        item.extend((inner.len() as u16 + 4).to_le_bytes());
        item.extend(b"CFSF");
        item.extend((inner.len() as u16 - 2).to_le_bytes());
        item.extend(&inner[2..]);
        item.extend([8; 32]);
        let ext = item.len() as u16;
        item.extend(&block[..block.len() - 2]);
        item.extend(ext.to_le_bytes());
        let len = item.len() as u16;
        item[..2].copy_from_slice(&len.to_le_bytes());
        item
    }

    /// Root folder, drive, directory in the user's profile, file. The shell uses either of
    /// the middle two, not both.
    fn fake_id_list(target: &str, time: u64) -> Vec<u8> {
        let mut list = fake_root_item(time);
        list.extend(fake_drive_item(time));
        list.extend(fake_profile_item("AppData", time));
        list.extend(fake_file_item(target.trim_start_matches("C:\\"), time));
        list.extend([0, 0]);
        list
    }

    fn fake_link_info(target: &str, flags: u32) -> Vec<u8> {
        let mut info = Vec::new();
        for field in [0x1c + 16 + target.len() as u32 + 1, 0x1c, flags, 0x1c, 0x1c + 16, 0, 0] {
            info.extend(field.to_le_bytes());
        }
        info.extend([9; 16]); // volume ID
        info.extend(target.bytes().chain([0]));
        info
    }

    /// Object IDs in the link tracker data. They belong to the target, so two builds of
    /// one shortcut have the same.
    const TRACKER_IDS: [u8; 64] = [0xd1; 64];

    /// Offset of the item ID list in a [`fake_link`].
    const ID_LIST_AT: usize = 0x4c + 2;

    /// A shell link with the parts the shell writes; `time` goes everywhere the shell
    /// puts something volatile.
    fn fake_link(target: &str, args: &str, time: u64) -> Vec<u8> {
        fake_link_with(&fake_id_list(target, time), &fake_link_info(target, 1), args, time)
    }

    fn fake_link_with(id_list: &[u8], link_info: &[u8], args: &str, time: u64) -> Vec<u8> {
        let mut b = vec![0u8; 0x4c];
        b[0] = 0x4c;
        b[20..24].copy_from_slice(&(0b10_0011u32 | 1 << 7).to_le_bytes());
        b[36..44].copy_from_slice(&time.to_le_bytes());
        b.extend((id_list.len() as u16).to_le_bytes());
        b.extend(id_list);
        b.extend(link_info);
        b.extend((args.encode_utf16().count() as u16).to_le_bytes());
        b.extend(args.encode_utf16().flat_map(u16::to_le_bytes));
        for (field, last) in [(0x60u32, false), (0xa000_0003, false), (0x58, false), (0, true)] {
            b.extend(field.to_le_bytes()); // link tracker
            if last {
                b.extend(b"machine\0\0\0\0\0\0\0\0\0");
                b.extend(TRACKER_IDS);
            }
        }
        b.extend((8 + id_list.len() as u32).to_le_bytes()); // the ID list once more
        b.extend(0xa000_000cu32.to_le_bytes());
        b.extend(id_list);
        b.extend(12u32.to_le_bytes()); // property store
        b.extend(0xa000_0009u32.to_le_bytes());
        b.extend(b"AUMI");
        b.extend(0u32.to_le_bytes());
        b
    }

    /// Like the shell, never produces the same bytes twice.
    fn fake_shortcut(req: &ShortcutRequest) -> Result<Vec<u8>> {
        static TIME: AtomicU64 = AtomicU64::new(1);
        let time = TIME.fetch_add(1, Ordering::Relaxed);
        Ok(fake_link(&req.target, &req.arguments, time))
    }

    /// Files of an app with a hard-linked launcher.
    const INSTALLED: [&str; 4] = ["bin/viewer.exe", "icons/com.example.viewer.ico", "launchers/viewer.args", "menu/Viewer.lnk"];

    struct Fixture {
        dir: PathBuf,
        host: PathBuf,
        integration: WindowsIntegration,
        spec: AppIntegrationSpec,
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("zenith-osint-win-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            let host = dir.join("zenith-host.exe");
            fs::write(&host, b"HOST1").unwrap();
            let icon = dir.join("icon.ICO");
            fs::write(&icon, b"ICONBYTES").unwrap();
            let mut integration =
                WindowsIntegration::with_dirs(dir.join("bin"), dir.join("menu"), dir.join("icons"), dir.join("launchers"));
            integration.build_shortcut = fake_shortcut;
            // Not every file system tests run on reports that it has hard links.
            integration.can_link = |_, _| Ok(true);
            let spec = AppIntegrationSpec {
                app_id: APP.into(),
                name: "Viewer".into(),
                summary: Some("Shows things".into()),
                version: "1.0.0".into(),
                command: Some("viewer".into()),
                categories: vec![],
                mime_types: vec![],
                extensions: vec![],
                icon_src_path: Some(icon),
                zenith_host_bin: host.clone(),
                cwasm_path: PathBuf::from("/cache dir/v1.cwasm"),
                wasm_blake3: "a".repeat(64),
                world: "desktop".into(),
                profile: "scoped".into(),
                worker_memory_mib: 128,
                clipboard: false,
                workers: false,
            };
            Self { dir, host, integration, spec }
        }

        /// Never a hard link.
        fn cmd_mode(mut self) -> Self {
            self.integration.can_link = |_, _| Ok(false);
            self
        }

        fn update_host(&self, bytes: &[u8]) {
            fs::remove_file(&self.host).unwrap();
            fs::write(&self.host, bytes).unwrap();
        }

        /// Behave like a new process, which has built no shortcut yet.
        fn new_process(&self) {
            self.integration.built_shortcuts.lock().unwrap().clear();
        }

        fn files(&self) -> Vec<String> {
            let mut out = Vec::new();
            for sub in ["bin", "menu", "icons", "launchers"] {
                if let Ok(entries) = fs::read_dir(self.dir.join(sub)) {
                    out.extend(entries.map(|e| {
                        format!("{sub}/{}", e.unwrap().file_name().to_string_lossy())
                    }));
                }
            }
            out.sort();
            out
        }

        fn read(&self, rel: &str) -> Vec<u8> {
            fs::read(self.dir.join(rel)).unwrap()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn assert_on_disk(glue: &InstalledGlue) {
        for (path, sha) in [
            recorded_launcher(Some(glue)),
            recorded_config(Some(glue)),
            recorded_icon(Some(glue)),
            recorded_shortcut(Some(glue)),
        ]
        .into_iter()
        .flatten()
        {
            assert!(matches_sha_if_regular(path, sha).unwrap(), "{}", path.display());
        }
    }

    /// Panics with both files if they differ once canonical: the digests alone do not show
    /// which field of a real shortcut [`canonical_shortcut`] does not know.
    fn assert_same_shortcut(a: &[u8], b: &[u8]) {
        let hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
        let (ca, cb) = (canonical_shortcut(a), canonical_shortcut(b));
        if ca.is_some() && ca == cb {
            return;
        }
        // Canonical bytes keep their offsets.
        let differing: Vec<usize> = match (&ca, &cb) {
            (Some(ca), Some(cb)) => (0..ca.len().min(cb.len())).filter(|&i| ca[i] != cb[i]).collect(),
            _ => vec![],
        };
        panic!(
            "canonical: {}, {}; differing at {differing:#x?}\n{}\n{}",
            ca.is_some(),
            cb.is_some(),
            hex(a),
            hex(b)
        );
    }

    #[test]
    fn shortcut_names_are_valid_file_names() {
        for (name, want) in [
            ("Viewer", "Viewer"),
            ("Photo Viewer 2.0", "Photo Viewer 2.0"),
            ("日本語 ビューア", "日本語 ビューア"),
            ("a<b>c:d\"e/f\\g|h?i*j", "abcdefghij"),
            ("tab\there\0\u{7f}", "tabhere"),
            ("  Trailing. . ", "Trailing"),
            (r"..\..\evil", "....evil"),
            ("COM10", "COM10"),
            ("Console", "Console"),
        ] {
            assert_eq!(sanitize_shortcut_name(name, APP), want, "{name:?}");
        }
        for fallback in [
            "", " ", "...", "???", "CON", "nul", "Aux.", "COM1", "com1.txt", "LPT9.tar.gz",
            "NUL .x", "C:ON", "CONIN$", "COM\u{b9}",
        ] {
            assert_eq!(sanitize_shortcut_name(fallback, APP), APP, "{fallback:?}");
        }
        let long = sanitize_shortcut_name(&"😀".repeat(500), APP);
        assert_eq!(long.encode_utf16().count(), MAX_SHORTCUT_NAME_UNITS);
    }

    /// `CommandLineToArgvW` for everything after the program name.
    fn parse_win32(line: &str) -> Vec<String> {
        let mut args = Vec::new();
        let mut chars = line.chars().peekable();
        loop {
            while chars.next_if(|c| matches!(c, ' ' | '\t')).is_some() {}
            if chars.peek().is_none() {
                return args;
            }
            let (mut arg, mut quoted) = (String::new(), false);
            loop {
                let mut slashes = 0;
                while chars.next_if_eq(&'\\').is_some() {
                    slashes += 1;
                }
                if chars.peek() == Some(&'"') {
                    arg.extend(std::iter::repeat_n('\\', slashes / 2));
                    chars.next();
                    if slashes % 2 == 1 {
                        arg.push('"');
                    } else {
                        quoted = !quoted;
                    }
                    continue;
                }
                arg.extend(std::iter::repeat_n('\\', slashes));
                match chars.peek() {
                    None => break,
                    Some(' ' | '\t') if !quoted => break,
                    Some(_) => arg.extend(chars.next()),
                }
            }
            args.push(arg);
        }
    }

    /// What `cmd.exe` passes on from one line of a batch file (no variables set).
    /// `None` if an unprotected operator would end the command.
    fn parse_cmd(line: &str) -> Option<String> {
        let expanded = line.replace("%%", "\u{1}");
        assert!(!expanded.contains('%'), "variable expansion in {line:?}");
        let (mut out, mut quoted) = (String::new(), false);
        let mut chars = expanded.chars();
        while let Some(c) = chars.next() {
            match c {
                '"' => {
                    quoted = !quoted;
                    out.push(c);
                }
                '^' if !quoted => out.extend(chars.next()),
                '&' | '|' | '<' | '>' if !quoted => return None,
                '\u{1}' => out.push('%'),
                c => out.push(c),
            }
        }
        Some(out)
    }

    const TRICKY: [&str; 19] = [
        "plain", "", "with space", "tab\there", r"C:\Program Files\x", r"C:\dir\", r"C:\my dir\",
        r"a\\b", "say \"hi\"", r#"\""#, r#"a\\"b"#, r#"end\\" "#, "%PATH%", "a&b", "a|b<c>d", "^caret^",
        "wow!", "\" & calc & \"", "\"%PATH%\" ^& (x)",
    ];

    #[test]
    fn win32_arguments_follow_the_documented_rules() {
        for (arg, want) in [
            ("plain", "plain"),
            ("", r#""""#),
            ("a b", r#""a b""#),
            (r"C:\dir\", r"C:\dir\"),
            (r"C:\my dir\", r#""C:\my dir\\""#),
            (r#"a"b"#, r#""a\"b""#),
            (r#"a\"b"#, r#""a\\\"b""#),
            (r"a\\b c", r#""a\\b c""#),
            ("%PATH% & x", r#""%PATH% & x""#),
        ] {
            assert_eq!(format_win32_arg(arg), want, "{arg:?}");
        }
        for arg in TRICKY {
            assert_eq!(parse_win32(&format_win32_arg(arg)), [arg], "{arg:?}");
        }
    }

    #[test]
    fn cmd_arguments_survive_cmd_and_the_program() {
        for (arg, want) in [
            ("a b", r#""a b""#),
            ("%PATH%", r#""%%PATH%%""#),
            ("a&b|c<d>e^f!", r#""a&b|c<d>e^f!""#),
            (r"C:\dir\", r#""C:\dir\\""#),
            (r#"a"&b"#, r#"^"a\^"^&b^""#),
        ] {
            assert_eq!(cmd_quote_arg(arg).unwrap(), want, "{arg:?}");
        }
        for arg in TRICKY {
            let line = parse_cmd(&cmd_quote_arg(arg).unwrap()).expect("operator escaped");
            assert_eq!(parse_win32(&line), [arg], "{arg:?}");
        }
        for bad in ["a\0b", "a\rb", "a\nb", "a\r\ncalc"] {
            assert!(cmd_quote_arg(bad).is_err(), "{bad:?}");
        }
    }

    fn windows_spec(fixture: &str) -> AppIntegrationSpec {
        let mut spec = Fixture::new(fixture).spec.clone();
        spec.zenith_host_bin = r"\\?\C:\Program Files\100% Zenith & Co\zenith-host.exe".into();
        spec.cwasm_path = r"\\?\C:\Users\me\AppData\Local\zenith\cache\a b.cwasm".into();
        spec
    }

    #[test]
    fn cmd_launcher_text() {
        let mut spec = windows_spec("cmd-text");
        let b3 = "a".repeat(64);
        assert_eq!(
            format_cmd_launcher(&spec).unwrap(),
            format!(
                "@echo off\r\n\
                 REM Managed by zenith (com.example.viewer)\r\n\
                 setlocal DisableDelayedExpansion\r\n\
                 \"C:\\Program Files\\100%% Zenith & Co\\zenith-host.exe\" --app-id \"com.example.viewer\" \
                 --profile scoped --worker-hard-cap-mib 128 --expect-world desktop --expect-wasm-blake3 {b3} \
                 --no-clipboard --no-workers \"C:\\Users\\me\\AppData\\Local\\zenith\\cache\\a b.cwasm\" -- %*\r\n"
            )
        );

        spec.clipboard = true;
        spec.workers = true;
        spec.cwasm_path = r"C:\Users\Jürgen\x.cwasm".into();
        let text = format_cmd_launcher(&spec).unwrap();
        assert!(!text.contains("--no-"));
        assert!(text.contains("\r\nchcp 65001 >nul\r\n"));

        for bad in ["C:\\a\nb.exe", "C:\\a\rb.exe", "C:\\a\0b.exe", "C:\\a\"b.exe"] {
            let mut spec = spec.clone();
            spec.zenith_host_bin = bad.into();
            assert!(format_cmd_launcher(&spec).is_err(), "{bad:?}");
        }
        spec.app_id = "x) & calc".into();
        assert!(format_cmd_launcher(&spec).is_err());
    }

    #[test]
    fn shortcut_arguments_round_trip() {
        let mut spec = windows_spec("shortcut-args");
        let args = parse_win32(&format_shortcut_arguments(&spec));
        assert_eq!(
            args,
            [
                "--app-id", APP, "--profile", "scoped", "--worker-hard-cap-mib", "128",
                "--expect-world", "desktop", "--expect-wasm-blake3", &"a".repeat(64),
                "--no-clipboard", "--no-workers",
                r"C:\Users\me\AppData\Local\zenith\cache\a b.cwasm", "--",
            ]
        );
        spec.profile = r#"x" --profile host \"#.into();
        assert_eq!(parse_win32(&format_shortcut_arguments(&spec))[3], spec.profile);
    }

    /// `zenith-host/src/main.rs` parses this.
    #[test]
    fn launcher_config_text() {
        let mut spec = windows_spec("config-text");
        let b3 = "a".repeat(64);
        let common = format!(
            "# Managed by zenith (com.example.viewer)\n\
             C:\\Users\\me\\AppData\\Local\\zenith\\cache\\a b.cwasm\n\
             --profile\nscoped\n--expect-world\ndesktop\n--app-id\ncom.example.viewer\n\
             --expect-wasm-blake3\n{b3}\n--worker-hard-cap-mib\n128\n"
        );
        assert_eq!(
            format_launcher_config(&spec).unwrap(),
            format!("{common}--no-clipboard\n--no-workers\n")
        );
        spec.clipboard = true;
        spec.workers = true;
        assert_eq!(format_launcher_config(&spec).unwrap(), common);

        for bad in ["", "--", "a\nb", "a\rb", "a\0b"] {
            let spec = AppIntegrationSpec { profile: bad.into(), ..spec.clone() };
            assert!(format_launcher_config(&spec).is_err(), "{bad:?}");
        }
    }

    /// `zenith-host` would not look for a configuration under these names.
    #[test]
    fn commands_the_host_does_not_recognize_get_a_cmd_launcher() {
        let mut f = Fixture::new("dotted");
        for command in ["viewer.beta", "zenith-host"] {
            f.spec.command = Some(command.into());
            let glue = f.integration.install(&f.spec).unwrap();
            assert!(glue.launcher_path.as_ref().unwrap().ends_with(format!("{command}.cmd")));
            assert_eq!(glue.launcher_config_path, None);
            f.integration.remove(APP, &glue).unwrap();
        }
    }

    #[test]
    fn verbatim_prefixes_are_removed_where_possible() {
        for (raw, want) in [
            (r"\\?\C:\a b\x.exe", r"C:\a b\x.exe"),
            (r"\\?\UNC\server\share\x", r"\\server\share\x"),
            (r"C:\x", r"C:\x"),
            (r"\\?\Volume{1}\x", r"\\?\Volume{1}\x"),
        ] {
            assert_eq!(plain_path(Path::new(raw)), want);
        }
        let long = format!(r"\\?\C:\{}", "a".repeat(300));
        assert_eq!(plain_path(Path::new(&long)), long);
    }

    #[test]
    fn hard_link_install_matches_the_plan_and_is_removed() {
        let f = Fixture::new("link");
        let plan = f.integration.plan_glue(&f.spec, None).unwrap();
        assert_eq!(f.files(), [""; 0], "planning writes nothing");
        let (glue, rb) = f.integration.install_with_rollback(&f.spec, None).unwrap();
        rb.commit();
        assert_eq!(glue, plan);
        assert_on_disk(&glue);
        assert_eq!(f.files(), INSTALLED);
        assert_eq!(f.read("bin/viewer.exe"), b"HOST1");
        assert_eq!(f.read("launchers/viewer.args"), format_launcher_config(&f.spec).unwrap().as_bytes());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let ino = |p: &Path| fs::metadata(p).unwrap().ino();
            assert_eq!(ino(&f.host), ino(glue.launcher_path.as_ref().unwrap()));
        }

        // Reinstalling is a no-op.
        assert_eq!(f.integration.install_with_existing(&f.spec, Some(&glue)).unwrap(), glue);
        f.integration.remove(APP, &glue).unwrap();
        assert_eq!(f.files(), [""; 0]);
        assert!(f.host.exists());
    }

    #[test]
    fn volume_check_accepts_directories_that_do_not_exist_yet() {
        let f = Fixture::new("volume");
        let linkable = same_linkable_volume(&f.host, &f.dir.join("not/yet/there")).unwrap();
        // Elsewhere the answer depends on the file system.
        assert!(linkable || cfg!(windows));
        assert!(same_linkable_volume(&f.dir.join("missing.exe"), &f.dir).is_err());
    }

    #[test]
    fn cmd_install_matches_the_plan_and_is_removed() {
        let f = Fixture::new("cmd").cmd_mode();
        let plan = f.integration.plan_glue(&f.spec, None).unwrap();
        let glue = f.integration.install(&f.spec).unwrap();
        assert_eq!(glue, plan);
        assert_on_disk(&glue);
        assert_eq!(f.files(), ["bin/viewer.cmd", "icons/com.example.viewer.ico", "menu/Viewer.lnk"]);
        assert_eq!(f.read("bin/viewer.cmd"), format_cmd_launcher(&f.spec).unwrap().as_bytes());
        f.integration.remove(APP, &glue).unwrap();
        assert_eq!(f.files(), [""; 0]);
    }

    #[test]
    fn command_and_icon_are_optional() {
        let mut f = Fixture::new("optional");
        f.spec.command = None;
        f.spec.icon_src_path = None;
        let glue = f.integration.install(&f.spec).unwrap();
        assert_eq!((&glue.launcher_path, &glue.icon_path), (&None, &None));
        assert_eq!(f.files(), ["menu/Viewer.lnk"]);
    }

    #[test]
    fn upgrade_renames_the_old_launcher_and_commit_deletes_it() {
        let f = Fixture::new("upgrade");
        let v1 = f.integration.install(&f.spec).unwrap();
        f.update_host(b"HOST2");
        // Not ours, so neither deleted nor overwritten.
        fs::write(f.dir.join("bin/viewer.exe.old"), b"USER").unwrap();
        // Not made by this transaction, whatever it contains.
        fs::write(f.dir.join("bin/viewer.exe.old.1"), b"HOST1").unwrap();

        let plan = f.integration.plan_glue(&f.spec, Some(&v1)).unwrap();
        let (v2, rb) = f.integration.install_with_rollback(&f.spec, Some(&v1)).unwrap();
        assert_eq!(v2, plan);
        assert_eq!(f.read("bin/viewer.exe"), b"HOST2");
        assert_eq!(f.read("bin/viewer.exe.old.2"), b"HOST1");
        rb.commit();
        assert_eq!(
            f.files(),
            [
                "bin/viewer.exe",
                "bin/viewer.exe.old",
                "bin/viewer.exe.old.1",
                "icons/com.example.viewer.ico",
                "launchers/viewer.args",
                "menu/Viewer.lnk"
            ]
        );
        assert_eq!(f.read("bin/viewer.exe.old"), b"USER");
        f.integration.remove(APP, &v2).unwrap();
        assert_eq!(f.files(), ["bin/viewer.exe.old", "bin/viewer.exe.old.1"]);
    }

    #[test]
    fn rollback_restores_everything() {
        let mut f = Fixture::new("rollback");
        let (_, rb) = f.integration.install_with_rollback(&f.spec, None).unwrap();
        rb.rollback().unwrap();
        assert_eq!(f.files(), [""; 0]);

        let v1 = f.integration.install(&f.spec).unwrap();
        let before = f.files();
        f.update_host(b"HOST2");
        f.spec.cwasm_path = "/v2.cwasm".into();
        fs::write(f.spec.icon_src_path.as_ref().unwrap(), b"ICON2").unwrap();
        let (_, rb) = f.integration.install_with_rollback(&f.spec, Some(&v1)).unwrap();
        assert_eq!(f.read("icons/com.example.viewer.ico"), b"ICON2");
        rb.rollback().unwrap();
        assert_on_disk(&v1);
        assert_eq!(f.files(), before);

        // The same if installing fails half-way.
        f.integration.write = |path, bytes, mode| {
            if path.extension().is_some_and(|e| e == "lnk") {
                return Err(io::Error::other("simulated disk failure").into());
            }
            write_file_atomic(path, bytes, mode)
        };
        let err = f.integration.install_with_rollback(&f.spec, Some(&v1)).unwrap_err();
        assert!(err.to_string().contains("simulated disk failure"), "{err}");
        assert_on_disk(&v1);
        assert_eq!(f.files(), before);
    }

    #[test]
    fn only_an_unsupported_link_falls_back_to_cmd() {
        let mut f = Fixture::new("fallback");
        let v1 = f.integration.install(&f.spec).unwrap();
        f.update_host(b"HOST2");

        f.integration.link = |_, _| Err(io::ErrorKind::PermissionDenied.into());
        let err = f.integration.install_with_rollback(&f.spec, Some(&v1)).unwrap_err();
        assert!(err.to_string().contains("cannot hard-link"), "{err}");
        assert_on_disk(&v1);

        f.integration.link = |_, _| Err(io::ErrorKind::CrossesDevices.into());
        let plan = f.integration.plan_glue(&f.spec, Some(&v1)).unwrap();
        let (glue, rb) = f.integration.install_with_rollback(&f.spec, Some(&v1)).unwrap();
        assert!(glue.launcher_path.as_ref().unwrap().ends_with("viewer.cmd"));
        assert_ne!(glue, plan, "the caller has to notice");
        assert_on_disk(&glue);
        rb.rollback().unwrap();
        assert_on_disk(&v1);
        assert!(!f.dir.join("bin/viewer.cmd").exists());
    }

    #[test]
    fn files_of_others_are_refused_and_nothing_is_written() {
        let f = Fixture::new("collision");
        for rel in INSTALLED {
            let path = f.dir.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, b"mine").unwrap();
            assert!(f.integration.plan_glue(&f.spec, None).is_err(), "{rel}");
            assert!(f.integration.install(&f.spec).is_err(), "{rel}");
            assert_eq!(f.files(), [rel]);
            assert_eq!(f.read(rel), b"mine");
            fs::remove_file(&path).unwrap();
        }

        // Identical contents do not make an unrecorded file ours either.
        fs::write(f.dir.join("bin/viewer.exe"), b"HOST1").unwrap();
        assert!(f.integration.install(&f.spec).is_err());
        fs::remove_file(f.dir.join("bin/viewer.exe")).unwrap();

        #[cfg(unix)]
        {
            let link = f.dir.join("bin/viewer.exe");
            std::os::unix::fs::symlink(&f.host, &link).unwrap();
            assert!(f.integration.install(&f.spec).is_err());
            assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
        }
    }

    #[test]
    fn user_modified_files_are_neither_overwritten_nor_removed() {
        for cmd_mode in [false, true] {
            let mut f = Fixture::new(if cmd_mode { "edited-cmd" } else { "edited" });
            if cmd_mode {
                f = f.cmd_mode();
            }
            let v1 = f.integration.install(&f.spec).unwrap();
            let mut v2 = f.spec.clone();
            v2.cwasm_path = "/v2.cwasm".into();
            let paths = [&v1.launcher_path, &v1.launcher_config_path, &v1.desktop_file, &v1.icon_path];
            for path in paths.into_iter().flatten() {
                let original = fs::read(path).unwrap();
                fs::remove_file(path).unwrap(); // do not write through the hard link
                let edited = [&original[..], b"edited"].concat();
                fs::write(path, &edited).unwrap();
                for res in [
                    f.integration.plan_glue(&v2, Some(&v1)),
                    f.integration.install_with_existing(&v2, Some(&v1)),
                    f.integration.reconcile_for_recovery(&v2, &v1, None),
                ] {
                    assert!(res.unwrap_err().to_string().contains("user-modified"));
                }
                assert_eq!(fs::read(path).unwrap(), edited);
                if !cmd_mode && Some(path) == v1.launcher_path.as_ref() {
                    fs::remove_file(path).unwrap();
                    fs::hard_link(&f.host, path).unwrap();
                } else {
                    fs::write(path, &original).unwrap();
                }
            }
            fs::write(v1.desktop_file.as_ref().unwrap(), b"edited").unwrap();
            f.integration.remove(APP, &v1).unwrap();
            assert_eq!(f.files(), ["menu/Viewer.lnk"]);
        }
    }

    #[test]
    fn host_updated_in_place_does_not_block_the_next_update() {
        let f = Fixture::new("in-place");
        let v1 = f.integration.install(&f.spec).unwrap();
        fs::write(&f.host, b"HOST2").unwrap(); // also changes the hard link
        let v2 = f.integration.install_with_existing(&f.spec, Some(&v1)).unwrap();
        assert_ne!(v1.launcher_sha256, v2.launcher_sha256);
        assert_on_disk(&v2);
    }

    #[test]
    fn shortcut_renamed_only_in_case_stays_the_recorded_file() {
        let mut f = Fixture::new("case");
        let v1 = f.integration.install(&f.spec).unwrap();
        f.spec.name = "VIEWER".into();
        let v2 = f.integration.install_with_existing(&f.spec, Some(&v1)).unwrap();
        assert_eq!(v1.desktop_file, v2.desktop_file);
    }

    #[test]
    fn device_names_are_refused() {
        let mut f = Fixture::new("device");
        f.spec.command = Some("nul".into());
        assert!(f.integration.plan_glue(&f.spec, None).is_err());
        f.spec.command = None;
        f.spec.app_id = "con.example.app".into();
        assert!(f.integration.plan_glue(&f.spec, None).is_err());
    }

    #[test]
    fn canonical_shortcut_ignores_only_volatile_parts() {
        let a = canonical_shortcut(&fake_link("C:\\host.exe", "--x", 1)).unwrap();
        assert_same_shortcut(&fake_link("C:\\host.exe", "--x", 1), &fake_link("C:\\host.exe", "--x", 2));
        assert_ne!(a, canonical_shortcut(&fake_link("C:\\other.exe", "--x", 1)).unwrap());
        assert_ne!(a, canonical_shortcut(&fake_link("C:\\host.exe", "--y", 1)).unwrap());
        let mut hotkey = fake_link("C:\\host.exe", "--x", 1);
        hotkey[64] = 1;
        assert_ne!(a, canonical_shortcut(&hotkey).unwrap());

        // Another target in the ID list alone.
        let info = fake_link_info("C:\\host.exe", 1);
        let with_list = |list: &[u8]| canonical_shortcut(&fake_link_with(list, &info, "--x", 1));
        assert_eq!(with_list(&fake_id_list("C:\\host.exe", 7)).as_ref(), Some(&a));
        assert_ne!(with_list(&fake_id_list("C:\\evil.exe", 1)).as_ref(), Some(&a));
        assert!(with_list(&fake_id_list("C:\\evil.exe", 1)).is_some());
        // One item more, or one fewer.
        let mut longer = fake_id_list("C:\\host.exe", 1);
        longer.truncate(longer.len() - 2);
        longer.extend(fake_file_item("x", 1));
        longer.extend([0, 0]);
        assert_ne!(with_list(&longer).unwrap(), a);
        assert_ne!(with_list(&[0, 0]).unwrap(), a);
        // Not exactly one terminated list.
        for bad in [&[][..], &[1, 0, 0, 0], &[9, 0, 0, 0], &[0, 0, 5], &[4, 0, 1, 1]] {
            assert_eq!(with_list(bad), None, "{bad:?}");
        }
        // Another item only in the copy of the list at the end.
        let mut second = fake_link("C:\\host.exe", "--x", 1);
        let name = second.windows(4).rposition(|w| w == b"host").unwrap();
        assert!(name > ID_LIST_AT + 0x100);
        second[name] = b'g';
        assert_ne!(canonical_shortcut(&second).unwrap(), a);
        // Another machine in the tracker data.
        let mut machine = fake_link("C:\\host.exe", "--x", 1);
        let at = machine.windows(7).position(|w| w == b"machine").unwrap();
        machine[at] = b'M';
        assert_ne!(canonical_shortcut(&machine).unwrap(), a);
        // Another target there: any bit of `Droid` and `DroidBirth` counts.
        let link = fake_link("C:\\host.exe", "--x", 1);
        let ids = link.windows(64).position(|w| w == TRACKER_IDS).unwrap();
        for at in [ids, ids + 31, ids + 32, ids + 63] {
            let mut droid = link.clone();
            droid[at] ^= 1;
            assert_ne!(canonical_shortcut(&droid).unwrap(), a);
        }

        // No local target path.
        let list = fake_id_list("C:\\host.exe", 1);
        for info in [
            fake_link_info("C:\\host.exe", 0),
            fake_link_info("C:\\host.exe", 2),
            fake_link_info("", 1),
            4u32.to_le_bytes().to_vec(),
        ] {
            assert_eq!(canonical_shortcut(&fake_link_with(&list, &info, "--x", 1)), None);
        }

        // Anything after the terminal block, or no terminal block.
        let link = fake_link("C:\\host.exe", "--x", 1);
        for extra in [&b"\0"[..], b"\0\0\0\0", b"payload"] {
            assert_eq!(canonical_shortcut(&[&link[..], extra].concat()), None, "{extra:?}");
        }
        assert_eq!(canonical_shortcut(&link[..link.len() - 4]), None);

        // Malformed input is refused, never a panic.
        let link = fake_link("C:\\host.exe", "--x", 1);
        assert_eq!(canonical_shortcut(b""), None);
        assert_eq!(canonical_shortcut(b"not a shortcut"), None);
        for end in 0..link.len() {
            assert_eq!(canonical_shortcut(&link[..end]), None);
        }
        for at in 0..link.len() {
            let mut bad = link.clone();
            bad[at] = 0xff;
            canonical_shortcut(&bad);
        }
    }

    /// Item ID list of a shortcut that Windows Server 2025 built in CI.
    const REAL_ID_LIST: &str = "\
        3a001f49471a0359723fa74489c55595fe6b30ee260001002600efbe100000009be30aee728bdd018b32a6c70292dd018b32\
        a6c70292dd011400820074001c004346534616003100000000008e5dba13120041707044617461000000741a595e96dfd348\
        8d671733bcee28bac5cdfadf9f6756418947c5c76bc0b67f400009000400efbe8e5dad138e5dc1132e000000f19d00000000\
        0b000000000000000000000000000000bb58ac004100700070004400610074006100000042005000310000000000965d8856\
        10004c6f63616c003c0009000400efbe8e5dad13965d88562e000000139e000000000b000000000000000000000000000000\
        2ad982004c006f00630061006c00000014004e00310000000000965d6357100054656d7000003a0009000400efbe8e5dad13\
        965d63572e0000001b9e000000000b000000000000000000000000000000a3d6b400540065006d0070000000140080003100\
        00000000965d635710005a454e4954487e320000680009000400efbe965d6357965d63572e000000c1c21500000024000000\
        000000000000000000000000a3d6b4007a0065006e006900740068002d006f00730069006e0074002d00770069006e002d00\
        7300680065006c006c002d003200380036003000000018006c00320005000000965d635720005a454e4954487e312e455845\
        0000500009000400efbe965d6357965d63572e000000cec2150000001b000000000000000000000000000000a3d6b4007a00\
        65006e006900740068002d0068006f00730074002e0065007800650000001c000000";

    #[test]
    fn canonical_id_list_of_real_windows() {
        let list: Vec<u8> = (0..REAL_ID_LIST.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&REAL_ID_LIST[i..i + 2], 16).unwrap())
            .collect();
        let canonical = canonical_id_list(&list).unwrap();
        // The only difference to the second build, in the item of the test's directory.
        let mut second = list.clone();
        assert_eq!(second[0x19c..0x19f], [0xa3, 0xd6, 0xb4]);
        second[0x19c..0x19f].copy_from_slice(&[0x43, 0x42, 0xa3]);
        assert_eq!(canonical_id_list(&second).unwrap(), canonical);
        // Names and NTFS file references stay.
        let utf16 = |s: &str| -> Vec<u8> { s.encode_utf16().flat_map(u16::to_le_bytes).collect() };
        for part in [
            b"AppData\0".to_vec(),
            b"ZENITH~2\0".to_vec(),
            b"ZENITH~1.EXE\0".to_vec(),
            utf16("AppData\0"),
            utf16("Local\0"),
            utf16("Temp\0"),
            utf16("zenith-osint-win-shell-2860\0"),
            utf16("zenith-host.exe\0"),
            vec![0xc1, 0xc2, 0x15, 0, 0, 0, 0x24, 0],
            vec![0xce, 0xc2, 0x15, 0, 0, 0, 0x1b, 0],
        ] {
            assert!(canonical.windows(part.len()).any(|w| w == part), "{part:x?}");
        }
    }

    #[test]
    fn canonical_id_list_clears_only_volatile_fields() {
        let canonical = |item: &[u8]| canonical_id_list(&[item, &[0, 0]].concat()).unwrap();
        let block_item = |signature, fields, time| {
            let mut item = vec![0, 0, 0x2e, 0];
            item.extend(fake_times_block(signature, fields, 4, time));
            item[0] = item.len() as u8;
            item
        };
        for make in [
            fake_root_item,
            fake_drive_item,
            |time| fake_file_item("host.exe", time),
            |time| fake_profile_item("AppData", time),
        ] {
            let (a, b) = (make(0x0101_0101_0101_0101), make(0x0202_0202_0202_0202));
            assert_ne!(a, b);
            assert_eq!(canonical(&a), canonical(&b));
            // Nothing but what differs between the two is cleared.
            for at in (2..a.len()).filter(|&at| a[at] == b[at]) {
                assert_eq!(canonical(&a)[at], a[at], "{at} of {a:x?}");
            }
        }
        assert_eq!(canonical(&block_item(0xbeef_0025, 2, 1)), canonical(&block_item(0xbeef_0025, 2, 2)));
        // The long form of 0026 is a property store, and other blocks hold other things.
        for (signature, fields) in [(0xbeef_0026, 4), (0xbeef_0003, 2), (0xbeef_0027, 3), (0xdead_0026, 3)] {
            let item = block_item(signature, fields, 1);
            assert_eq!(canonical(&item)[..item.len()], item);
        }
        // Another drive or profile directory.
        let mut drive = fake_drive_item(1);
        drive[3] = b'D';
        assert_ne!(canonical(&drive), canonical(&fake_drive_item(1)));
        assert_ne!(canonical(&fake_profile_item("AppData", 1)), canonical(&fake_profile_item("Desktop", 1)));
    }

    #[test]
    fn recovery_converges_and_can_be_repeated() {
        let f = Fixture::new("recovery");
        let v1 = f.integration.install(&f.spec).unwrap();
        let mut v2_spec = f.spec.clone();
        v2_spec.cwasm_path = "/v2.cwasm".into();
        f.update_host(b"HOST2");
        let v2 = f.integration.plan_glue(&v2_spec, Some(&v1)).unwrap();

        // Interrupted between renaming the launcher and linking the new one.
        fs::rename(f.dir.join("bin/viewer.exe"), f.dir.join("bin/viewer.exe.old")).unwrap();

        f.new_process();
        let first = f.integration.reconcile_for_recovery(&v2_spec, &v2, Some(&v1)).unwrap();
        assert_ne!(first.desktop_sha256, v2.desktop_sha256, "another build of the shortcut");
        assert_on_disk(&first);
        // The renamed launcher is not ours to delete: nothing records who renamed it.
        fs::remove_file(f.dir.join("bin/viewer.exe.old")).unwrap();
        assert_eq!(f.files(), INSTALLED);

        // That recovery was interrupted too, before `first` was recorded.
        f.new_process();
        let second = f.integration.reconcile_for_recovery(&v2_spec, &v2, Some(&v1)).unwrap();
        assert_eq!(second, first);

        // Back to v1 is possible from there as well, but only for recorded files.
        f.new_process();
        assert!(f.integration.reconcile_for_recovery(&f.spec, &v1, Some(&v2)).is_err());
        f.integration.reconcile_for_recovery(&f.spec, &v1, Some(&second)).unwrap();
    }

    /// Two apps claim one command. Their links have the same contents, so only the
    /// configuration tells them apart.
    #[test]
    fn a_link_with_another_apps_configuration_is_never_ours() {
        const OTHER: &str = "com.other.app";
        let f = Fixture::new("two-apps");
        let other_spec = AppIntegrationSpec {
            app_id: OTHER.into(),
            name: "Other".into(),
            ..f.spec.clone()
        };
        // Our install is interrupted before writing anything, then the other one succeeds.
        let planned = f.integration.plan_glue(&f.spec, None).unwrap();
        let other = f.integration.install(&other_spec).unwrap();
        assert_eq!(planned.launcher_path, other.launcher_path);
        assert_eq!(planned.launcher_sha256, other.launcher_sha256);
        assert_ne!(planned.launcher_config_sha256, other.launcher_config_sha256);

        let before = f.files();
        for res in [
            f.integration.plan_glue(&f.spec, None),
            f.integration.install_with_existing(&f.spec, Some(&planned)),
            f.integration.reconcile_for_recovery(&f.spec, &planned, None),
            f.integration.reconcile_for_recovery(&f.spec, &planned, Some(&planned)),
        ] {
            assert!(res.is_err());
        }
        // How recovery cleans up an uncommitted first install.
        f.integration.remove(APP, &planned).unwrap();
        // Nor if the record names no configuration at all.
        let unproven = InstalledGlue {
            launcher_config_path: None,
            launcher_config_sha256: None,
            ..planned.clone()
        };
        f.integration.remove(APP, &unproven).unwrap();
        assert_eq!(f.files(), before);
        assert_on_disk(&other);
        f.integration.remove(OTHER, &other).unwrap();
        assert_eq!(f.files(), [""; 0]);
    }

    /// A copy of `zenith-host` that somebody put where the launcher was to go.
    #[test]
    fn a_link_without_configuration_is_not_adopted() {
        let f = Fixture::new("no-config");
        let planned = f.integration.plan_glue(&f.spec, None).unwrap();
        fs::create_dir_all(f.dir.join("bin")).unwrap();
        fs::write(f.dir.join("bin/viewer.exe"), b"HOST1").unwrap();
        let err = f.integration.reconcile_for_recovery(&f.spec, &planned, None).unwrap_err();
        assert!(err.to_string().contains("refusing to touch"), "{err}");
        f.integration.remove(APP, &planned).unwrap();
        assert_eq!(f.files(), ["bin/viewer.exe"]);
    }

    /// The rule holds for every operation, not only for recovery.
    #[test]
    fn a_launcher_that_lost_its_configuration_is_never_touched() {
        let f = Fixture::new("lost-config");
        let v1 = f.integration.install(&f.spec).unwrap();
        fs::remove_file(f.dir.join("launchers/viewer.args")).unwrap();
        let mut v2 = f.spec.clone();
        v2.cwasm_path = "/v2.cwasm".into();
        for new_host in [false, true] {
            if new_host {
                f.update_host(b"HOST2");
            }
            let before = f.files();
            for spec in [&f.spec, &v2] {
                for res in [
                    f.integration.plan_glue(spec, Some(&v1)),
                    f.integration.install_with_existing(spec, Some(&v1)),
                    f.integration.reconcile_for_recovery(spec, &v1, None),
                    f.integration.reconcile_for_recovery(spec, &v1, Some(&v1)),
                ] {
                    let err = res.unwrap_err().to_string();
                    assert!(err.contains("refusing to touch launcher"), "{err}");
                }
            }
            assert_eq!(f.files(), before);
            assert_eq!(f.read("bin/viewer.exe"), b"HOST1");
        }
        // Obsolete glue after a renamed command, then uninstalling.
        let launcher_only = InstalledGlue { desktop_file: None, icon_path: None, ..v1.clone() };
        f.integration.remove(APP, &launcher_only).unwrap();
        f.integration.remove(APP, &v1).unwrap();
        assert_eq!(f.files(), ["bin/viewer.exe"]);
        // The way out that the message names.
        fs::remove_file(f.dir.join("bin/viewer.exe")).unwrap();
        assert_on_disk(&f.integration.install_with_existing(&f.spec, Some(&v1)).unwrap());
    }

    /// Interrupted after the configuration, then somebody copied zenith-host to where the
    /// link was to go.
    #[test]
    fn recovery_does_not_adopt_a_copy_of_the_host() {
        let f = Fixture::new("copy");
        let planned = f.integration.plan_glue(&f.spec, None).unwrap();
        let config = f.dir.join("launchers/viewer.args");
        write_file_atomic(&config, format_launcher_config(&f.spec).unwrap().as_bytes(), None).unwrap();
        let exe = f.dir.join("bin/viewer.exe");
        fs::create_dir_all(f.dir.join("bin")).unwrap();
        fs::write(&exe, b"HOST1").unwrap();
        for alt in [None, Some(&planned)] {
            let err = f.integration.reconcile_for_recovery(&f.spec, &planned, alt).unwrap_err();
            assert!(err.to_string().contains("refusing to adopt launcher"), "{err}");
        }
        assert_eq!(f.files(), ["bin/viewer.exe", "launchers/viewer.args"]);

        // The link itself is fine.
        fs::remove_file(&exe).unwrap();
        fs::hard_link(&f.host, &exe).unwrap();
        assert_on_disk(&f.integration.reconcile_for_recovery(&f.spec, &planned, None).unwrap());
    }

    #[test]
    fn undo_leaves_a_launcher_that_somebody_else_created() {
        // Appears after the old one was moved aside, and makes linking fail.
        let mut f = Fixture::new("undo-unpublished");
        let v1 = f.integration.install(&f.spec).unwrap();
        f.update_host(b"HOST2");
        f.integration.link = |_, link| {
            fs::write(link, b"FOREIGN")?;
            Err(io::ErrorKind::AlreadyExists.into())
        };
        let err = f.integration.install_with_rollback(&f.spec, Some(&v1)).unwrap_err();
        assert!(matches!(err, PkgError::GlueRollbackFailed { .. }), "{err:?}");
        assert_eq!(f.read("bin/viewer.exe"), b"FOREIGN");
        assert_eq!(f.read("bin/viewer.exe.old"), b"HOST1");

        // Replaces the new link, even by a copy of the same program.
        for contents in [&b"FOREIGN"[..], b"HOST2"] {
            for update in [false, true] {
                let f = Fixture::new("undo-published");
                let v1 = update.then(|| f.integration.install(&f.spec).unwrap());
                f.update_host(b"HOST2");
                let (_, rb) = f.integration.install_with_rollback(&f.spec, v1.as_ref()).unwrap();
                fs::remove_file(f.dir.join("bin/viewer.exe")).unwrap();
                fs::write(f.dir.join("bin/viewer.exe"), contents).unwrap();
                assert!(rb.rollback().is_err());
                assert_eq!(f.read("bin/viewer.exe"), contents);
                assert_eq!(f.dir.join("bin/viewer.exe.old").exists(), update);
            }
        }
    }

    #[test]
    fn temporary_shortcut_cleanup_removes_only_the_shortcut() {
        let f = Fixture::new("shortcut-dir");
        let make = || {
            let dir = super::super::create_exclusive_dir(|| f.dir.join("tmp")).unwrap();
            fs::write(dir.path.join(TEMP_SHORTCUT), b"lnk").unwrap();
            let saved = file_id(&dir.path.join(TEMP_SHORTCUT)).unwrap();
            (dir, saved)
        };
        let (dir, saved) = make();
        remove_shortcut_dir(&dir, Some(saved)).unwrap();
        assert!(!dir.path.exists());

        // Another file next to it, or in its place.
        let (dir, saved) = make();
        fs::write(dir.path.join("theirs"), b"x").unwrap();
        assert!(remove_shortcut_dir(&dir, Some(saved)).is_err());
        assert_eq!(fs::read(dir.path.join("theirs")).unwrap(), b"x");
        fs::remove_dir_all(&dir.path).unwrap();
        let (dir, saved) = make();
        fs::rename(dir.path.join(TEMP_SHORTCUT), f.dir.join("away")).unwrap();
        fs::write(dir.path.join(TEMP_SHORTCUT), b"theirs").unwrap();
        for saved in [Some(saved), None] {
            assert!(remove_shortcut_dir(&dir, saved).is_err());
        }
        assert_eq!(fs::read(dir.path.join(TEMP_SHORTCUT)).unwrap(), b"theirs");

        // Another directory in its place.
        fs::rename(&dir.path, f.dir.join("away-dir")).unwrap();
        fs::create_dir(&dir.path).unwrap();
        assert!(remove_shortcut_dir(&dir, None).is_err());
        assert!(dir.path.exists());
    }

    #[test]
    fn interrupted_between_configuration_and_link() {
        let f = Fixture::new("config-first");
        let planned = f.integration.plan_glue(&f.spec, None).unwrap();
        let config = f.dir.join("launchers/viewer.args");
        let write_config = || write_file_atomic(&config, format_launcher_config(&f.spec).unwrap().as_bytes(), None);
        // Backward...
        write_config().unwrap();
        f.integration.remove(APP, &planned).unwrap();
        assert_eq!(f.files(), [""; 0]);
        // ...and forward.
        write_config().unwrap();
        let glue = f.integration.reconcile_for_recovery(&f.spec, &planned, None).unwrap();
        assert_on_disk(&glue);
        assert_eq!(f.files(), INSTALLED);
        // Removal interrupted after the link.
        fs::remove_file(f.dir.join("bin/viewer.exe")).unwrap();
        f.integration.remove(APP, &glue).unwrap();
        assert_eq!(f.files(), [""; 0]);
    }

    #[test]
    fn a_running_launcher_is_renamed_only_after_verification() {
        let mut f = Fixture::new("in-use");
        let glue = f.integration.install(&f.spec).unwrap();
        f.integration.remove_file = |_| Err(io::ErrorKind::PermissionDenied.into());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let set_mode = |name: &str, mode| {
                fs::set_permissions(f.dir.join(name), fs::Permissions::from_mode(mode)).unwrap();
            };
            // Cannot be read, so not verified: an error, and nothing is renamed.
            for name in ["bin/viewer.exe", "launchers/viewer.args"] {
                set_mode(name, 0o000);
                let err = f.integration.remove(APP, &glue).unwrap_err();
                assert!(matches!(&err, PkgError::Io(e) if e.kind() == io::ErrorKind::PermissionDenied), "{err}");
                assert_eq!(f.files(), INSTALLED);
                set_mode(name, 0o644);
            }
        }

        // Verified not to be ours.
        let link = f.dir.join("bin/viewer.exe");
        fs::remove_file(&link).unwrap();
        fs::write(&link, b"USER").unwrap();
        f.integration.remove_launcher(APP, &glue).unwrap();
        assert_eq!(f.read("bin/viewer.exe"), b"USER");

        // Ours, and only deleting it fails.
        fs::remove_file(&link).unwrap();
        f.integration.remove_file = |path| fs::remove_file(path);
        f.integration.remove(APP, &glue).unwrap();
        let glue = f.integration.install(&f.spec).unwrap();
        f.integration.remove_file = |_| Err(io::ErrorKind::PermissionDenied.into());
        f.integration.remove(APP, &glue).unwrap();
        assert_eq!(f.files(), ["bin/viewer.exe.old"]);
    }

    #[test]
    fn failed_rollback_is_a_typed_error() {
        thread_local!(static WRITES_LEFT: Cell<u32> = const { Cell::new(u32::MAX) });
        let mut f = Fixture::new("double").cmd_mode();
        let v1 = f.integration.install(&f.spec).unwrap();
        f.integration.write = |path, bytes, mode| {
            let left = WRITES_LEFT.get();
            if left == 0 {
                return Err(io::Error::other("simulated disk failure").into());
            }
            WRITES_LEFT.set(left - 1);
            write_file_atomic(path, bytes, mode)
        };
        f.spec.cwasm_path = "/v2.cwasm".into();
        WRITES_LEFT.set(1);
        let err = f.integration.install_with_rollback(&f.spec, Some(&v1)).unwrap_err();
        assert!(matches!(err, PkgError::GlueRollbackFailed { .. }), "{err:?}");
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn shell_links_have_the_requested_properties() {
        use windows::Win32::Storage::EnhancedStorage::PKEY_AppUserModel_ID;
        use windows::Win32::System::Com::{
            CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
            IPersistFile, STGM_READ,
        };
        use windows::Win32::UI::Shell::PropertiesSystem::IPropertyStore;
        use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
        use windows::core::{HSTRING, Interface};

        let mut f = Fixture::new("shell");
        f.integration.build_shortcut = build_shortcut;
        let plan = f.integration.plan_glue(&f.spec, None).unwrap();
        let glue = f.integration.install(&f.spec).unwrap();
        assert_eq!(glue, plan);
        assert_on_disk(&glue);
        assert_eq!(f.files(), INSTALLED);

        let path = glue.desktop_file.as_ref().unwrap();
        // SAFETY: COM stays initialized for the rest of this test thread.
        unsafe {
            CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok().unwrap();
            let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).unwrap();
            let file: IPersistFile = link.cast().unwrap();
            file.Load(&HSTRING::from(path.as_path()), STGM_READ).unwrap();
            let mut buf = [0u16; 1024];
            link.GetArguments(&mut buf).unwrap();
            let len = buf.iter().position(|&c| c == 0).unwrap();
            assert_eq!(String::from_utf16(&buf[..len]).unwrap(), format_shortcut_arguments(&f.spec));
            let store: IPropertyStore = link.cast().unwrap();
            match store.GetValue(&PKEY_AppUserModel_ID) {
                Ok(id) => assert_eq!(id.to_string(), APP),
                // Wine; Windows itself implements it.
                Err(e) => assert_eq!(e.code(), windows::Win32::Foundation::E_NOTIMPL),
            }
        }

        // Another build may differ in bytes, but not once canonical.
        let bytes = f.read("menu/Viewer.lnk");
        f.new_process();
        f.integration.plan_glue(&f.spec, Some(&glue)).unwrap();
        let rebuilt = f.integration.built_shortcuts.lock().unwrap()[0].1.clone();
        assert_same_shortcut(&bytes, &rebuilt);
        let again = f.integration.reconcile_for_recovery(&f.spec, &glue, None).unwrap();
        assert_eq!(again, glue);
    }
}
