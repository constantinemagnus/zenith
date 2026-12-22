//! macOS integration: a generated `.app` bundle plus an optional CLI launcher.
//!
//! ```text
//! <applications_dir>/<SafeName>.app/Contents/
//!   .zenith-managed         ownership marker, InstalledGlue::bundle_marker_sha256
//!   Info.plist              InstalledGlue::desktop_file
//!   MacOS/zenith-launch     CFBundleExecutable: a script that execs the clone
//!   MacOS/<SafeName>        copy-on-write clone of zenith-host
//!   Resources/<app-id>.<ext>  InstalledGlue::icon_path
//! ```
//!
//! Finder starts `CFBundleExecutable` without arguments, but zenith-host needs the
//! `.cwasm` path and the capability flags, hence the script. Its SHA-256 and that of
//! the clone are in `Info.plist`, whose own SHA-256 is in `state.toml`, so all three
//! are tracked. Signing the bundle (`codesign`) legitimately changes the clone, so
//! another digest is accepted if, and only if, `codesign` verifies the whole bundle.
//!
//! `Info.plist` declares no document types: `zenith-host` does not handle the Apple
//! Event (`application:openURLs:`) with which Finder and the Dock deliver files yet.
//!
//! A bundle is staged next to its destination and renamed into place, so it is
//! always either the complete old one, the complete new one or (between two
//! renames) absent.

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use crate::archive::MAX_SINGLE_FILE_BYTES;
use crate::cwasm_meta::{open_regular_nofollow_read, sha256_hex, sha256_reader};
use crate::paths::{applications_dir, bin_dir, sibling_temp_path, write_file_atomic};
use crate::{PkgError, Result};

use super::{
    AppIntegrationSpec, FileId, GlueRollback, InstalledGlue, OsIntegration, Published, WriteFn,
    check_dest_writable_with_alt, create_exclusive_dir, file_has_ownership_marker, file_id,
    file_id_of, format_launcher_script, is_present, matches_sha_if_regular, ownership_marker,
    read_regular_bounded, remove_entry, remove_if_owned, sh_quote,
};

const MARKER_FILE: &str = ".zenith-managed";
const BUNDLE_LAUNCHER: &str = "zenith-launch";
const LAUNCHER_SHA_KEY: &str = "ZenithLauncherSHA256";
const HOST_CLONE_SHA_KEY: &str = "ZenithHostCloneSha256";
/// What `codesign` puts into `Contents/_CodeSignature`. The files besides
/// `CodeResources` appear because the main executable is a script, which cannot hold
/// its own signature.
const SIGNATURE_FILES: [&str; 6] = [
    "CodeResources",
    "CodeDirectory",
    "CodeRequirements",
    "CodeSignature",
    "CodeEntitlements",
    "CodeEntitlementsDER",
];
/// Start of every `.DS_Store` file.
const DS_STORE_MAGIC: &[u8] = b"\0\0\0\x01Bud1";
const MAX_INFO_PLIST_BYTES: u64 = 1024 * 1024;
/// Leaves room for `.app` and temp suffixes within the 255-byte file name limit.
const MAX_BUNDLE_NAME_BYTES: usize = 200;

/// Escape text for XML element content. Characters XML 1.0 cannot represent are dropped.
pub fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t' | '\n' | '\r' => out.push(ch),
            '\u{fffe}' | '\u{ffff}' => {}
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// Turn a display name into a single safe file name (without `.app`).
/// Falls back to `app_id` if nothing usable is left.
pub fn sanitize_bundle_name(name: &str, app_id: &str) -> String {
    fn is_unsafe(c: char) -> bool {
        matches!(c, '/' | '\\' | ':')
            || c.is_control()
            || c.is_whitespace()
            // Invisible and text-direction characters can disguise the name in Finder.
            || matches!(c, '\u{200b}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{2069}' | '\u{feff}')
    }
    fn clean(s: &str) -> String {
        let words: Vec<&str> = s.split(is_unsafe).filter(|w| !w.is_empty()).collect();
        let joined = words.join(" ");
        let edge = |c: char| c == '.' || c == ' ';
        let mut out = joined.trim_matches(edge);
        // "Foo.app" must not become "Foo.app.app".
        while let Some(split) = out.len().checked_sub(4)
            && out.is_char_boundary(split)
            && out[split..].eq_ignore_ascii_case(".app")
        {
            out = out[..split].trim_end_matches(edge);
        }
        let mut end = out.len().min(MAX_BUNDLE_NAME_BYTES);
        while !out.is_char_boundary(end) {
            end -= 1;
        }
        out[..end].trim_end_matches(edge).to_string()
    }
    [name, app_id]
        .into_iter()
        .map(clean)
        .find(|s| !s.is_empty())
        .unwrap_or_else(|| "Zenith App".to_string())
}

/// `Info.plist` for the bundle. `executable_name` is a file name in `Contents/MacOS`,
/// `icon_file` one in `Contents/Resources`.
pub fn format_info_plist(
    spec: &AppIntegrationSpec,
    executable_name: &str,
    icon_file: Option<&str>,
) -> String {
    format_info_plist_with(spec, executable_name, icon_file, None)
}

/// Digests of the files that `Info.plist` vouches for.
struct Digests {
    launcher: String,
    host_clone: String,
}

fn format_info_plist_with(
    spec: &AppIntegrationSpec,
    executable_name: &str,
    icon_file: Option<&str>,
    digests: Option<&Digests>,
) -> String {
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n<dict>\n",
    );
    let mut string = |key: &str, value: &str| {
        out.push_str(&format!("\t<key>{key}</key>\n\t<string>{}</string>\n", xml_escape(value)));
    };
    string("CFBundleInfoDictionaryVersion", "6.0");
    string("CFBundleIdentifier", &spec.app_id);
    string("CFBundleName", &spec.name);
    string("CFBundleDisplayName", &spec.name);
    string("CFBundleExecutable", executable_name);
    string("CFBundleVersion", &spec.version);
    string("CFBundleShortVersionString", &spec.version);
    string("CFBundlePackageType", "APPL");
    if let Some(icon) = icon_file {
        string("CFBundleIconFile", icon);
    }
    if let Some(digests) = digests {
        string(LAUNCHER_SHA_KEY, &digests.launcher);
        string(HOST_CLONE_SHA_KEY, &digests.host_clone);
    }
    out.push_str("\t<key>NSHighResolutionCapable</key>\n\t<true/>\n");
    // The main executable is a script, so Launch Services cannot read an architecture
    // from it and would otherwise ask Apple silicon users to install Rosetta.
    out.push_str(
        "\t<key>LSArchitecturePriority</key>\n\t<array>\n\
         \t\t<string>arm64</string>\n\t\t<string>x86_64</string>\n\t</array>\n",
    );
    out.push_str("</dict>\n</plist>\n");
    out
}

/// A digest recorded in an `Info.plist` that we generated.
fn digest_in_plist<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let (_, rest) = text.split_once(&format!("<key>{key}</key>"))?;
    let (value, _) = rest.trim_start().strip_prefix("<string>")?.split_once("</string>")?;
    Some(value)
}

/// File name of the zenith-host clone. APFS usually ignores case, so it must not
/// differ from the launcher script's name by case alone.
fn host_clone_name(safe_name: &str) -> String {
    if safe_name.eq_ignore_ascii_case(BUNDLE_LAUNCHER) {
        format!("{safe_name}-host")
    } else {
        safe_name.to_string()
    }
}

fn info_plist_path(bundle: &Path) -> PathBuf {
    bundle.join("Contents").join("Info.plist")
}

fn marker_path(bundle: &Path) -> PathBuf {
    bundle.join("Contents").join(MARKER_FILE)
}

fn launcher_script_path(bundle: &Path) -> PathBuf {
    bundle.join("Contents").join("MacOS").join(BUNDLE_LAUNCHER)
}

fn host_clone_path(bundle: &Path) -> PathBuf {
    let stem = bundle.file_stem().unwrap_or_default().to_string_lossy();
    bundle.join("Contents").join("MacOS").join(host_clone_name(&stem))
}

/// Everything to be written, generated in one place so that planning and
/// installing cannot disagree.
struct Plan {
    bundle: PathBuf,
    /// The real file behind `zenith_host_bin`, and its digest.
    host_src: PathBuf,
    host_sha: String,
    marker: String,
    info_plist: String,
    bundle_launcher: String,
    icon: Option<(String, Vec<u8>)>,
    cli_launcher: Option<(PathBuf, String)>,
    glue: InstalledGlue,
}

pub struct MacOsIntegration {
    pub(crate) applications_dir: PathBuf,
    pub(crate) bin_dir: PathBuf,
    write: WriteFn,
    /// Whether the code signature of a bundle is valid.
    verify_signature: VerifyFn,
}

type VerifyFn = fn(&Path) -> bool;

/// Checks the signature, and that the bundle is what was signed.
#[cfg(target_os = "macos")]
fn codesign_verifies(bundle: &Path) -> bool {
    use std::process::{Command, Stdio};
    Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict"])
        .arg(bundle)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// Signatures cannot be checked here, so none counts as valid.
#[cfg(not(target_os = "macos"))]
fn codesign_verifies(_: &Path) -> bool {
    false
}

impl MacOsIntegration {
    pub fn from_env() -> Result<Self> {
        Ok(Self::with_dirs(applications_dir()?, bin_dir()?))
    }

    pub fn with_dirs(applications_dir: PathBuf, bin_dir: PathBuf) -> Self {
        Self {
            applications_dir,
            bin_dir,
            write: write_file_atomic,
            verify_signature: codesign_verifies,
        }
    }

    fn plan(&self, spec: &AppIntegrationSpec) -> Result<Plan> {
        let safe_name = sanitize_bundle_name(&spec.name, &spec.app_id);
        let bundle = self.applications_dir.join(format!("{safe_name}.app"));

        // Both launchers run the clone, so the process belongs to the bundle (name,
        // icon) however it is started.
        let host = host_clone_path(&bundle);
        let cli_script = format_launcher_script(&AppIntegrationSpec {
            zenith_host_bin: host.clone(),
            ..spec.clone()
        });
        // Relative to the script, so moving the bundle does not break it.
        let bundle_launcher = cli_script.replacen(
            &sh_quote(&host.to_string_lossy()),
            &format!("\"${{0%/*}}\"/{}", sh_quote(&host_clone_name(&safe_name))),
            1,
        );

        let icon = match &spec.icon_src_path {
            Some(src) => {
                let ext = src
                    .extension()
                    .and_then(|e| e.to_str())
                    .map_or_else(|| "png".to_string(), str::to_ascii_lowercase);
                let bytes = read_regular_bounded(src, MAX_SINGLE_FILE_BYTES)?;
                Some((format!("{}.{ext}", spec.app_id), bytes))
            }
            None => None,
        };

        let host_src = resolve_host(&spec.zenith_host_bin)?;
        let digests = Digests {
            launcher: sha256_hex(bundle_launcher.as_bytes()),
            host_clone: sha256_reader(open_regular_nofollow_read(&host_src)?)?,
        };
        let marker = format!("{}\n", ownership_marker(&spec.app_id));
        let info_plist = format_info_plist_with(
            spec,
            BUNDLE_LAUNCHER,
            icon.as_ref().map(|(name, _)| name.as_str()),
            Some(&digests),
        );
        let cli_launcher = spec
            .command
            .as_ref()
            .map(|cmd| (self.bin_dir.join(cmd), cli_script));

        let glue = InstalledGlue {
            command: spec.command.clone(),
            launcher_path: cli_launcher.as_ref().map(|(p, _)| p.clone()),
            launcher_sha256: cli_launcher.as_ref().map(|(_, s)| sha256_hex(s.as_bytes())),
            desktop_file: Some(info_plist_path(&bundle)),
            desktop_sha256: Some(sha256_hex(info_plist.as_bytes())),
            icon_path: icon
                .as_ref()
                .map(|(name, _)| bundle.join("Contents").join("Resources").join(name)),
            icon_sha256: icon.as_ref().map(|(_, bytes)| sha256_hex(bytes)),
            bundle_path: Some(bundle.clone()),
            bundle_marker_sha256: Some(sha256_hex(marker.as_bytes())),
            ..Default::default()
        };
        Ok(Plan {
            bundle,
            host_src,
            host_sha: digests.host_clone,
            marker,
            info_plist,
            bundle_launcher,
            icon,
            cli_launcher,
            glue,
        })
    }

    pub fn plan_glue(
        &self,
        spec: &AppIntegrationSpec,
        existing: Option<&InstalledGlue>,
    ) -> Result<InstalledGlue> {
        let plan = self.plan(spec)?;
        check_destinations(&plan, spec, existing, None, self.verify_signature)?;
        Ok(plan.glue)
    }

    pub fn install_with_rollback(
        &self,
        spec: &AppIntegrationSpec,
        existing: Option<&InstalledGlue>,
    ) -> Result<(InstalledGlue, GlueRollback)> {
        self.install_with_allowed_priors(spec, existing, None)
    }

    /// Bring the glue to `spec` after a crash. Accepts files matching the target, the
    /// other state of the interrupted transaction, or an earlier interrupted recovery.
    pub fn reconcile_for_recovery(
        &self,
        spec: &AppIntegrationSpec,
        expected_target: &InstalledGlue,
        alt_prior: Option<&InstalledGlue>,
    ) -> Result<InstalledGlue> {
        let (glue, rollback) =
            self.install_with_allowed_priors(spec, Some(expected_target), alt_prior)?;
        // Nothing can undo a recovery, so drop the backup of the replaced bundle.
        rollback.commit();
        Ok(glue)
    }

    fn install_with_allowed_priors(
        &self,
        spec: &AppIntegrationSpec,
        existing: Option<&InstalledGlue>,
        alt_prior: Option<&InstalledGlue>,
    ) -> Result<(InstalledGlue, GlueRollback)> {
        let plan = self.plan(spec)?;
        let dest = check_destinations(&plan, spec, existing, alt_prior, self.verify_signature)?;

        let cli_launcher = plan.cli_launcher.as_ref().filter(|_| dest.write_cli_launcher);
        let mut rollback =
            GlueRollback::capture_validated(cli_launcher.iter().map(|(p, _)| p.clone()))?;
        rollback.write = self.write;

        fs::create_dir_all(&self.applications_dir)?;
        let staging = create_exclusive_dir(|| sibling_temp_path(&plan.bundle, "staging"))?;
        // Its identity stays the same when it is renamed into place.
        let bundle = Published::Bundle {
            id: staging.id,
            marker: Path::new("Contents").join(MARKER_FILE),
            app_id: spec.app_id.clone(),
        };
        let mut staged = true;
        let result = (|| -> Result<()> {
            self.write_bundle(&staging.path, &plan)?;
            if dest.bundle_exists {
                let backup = sibling_temp_path(&plan.bundle, "backup");
                let id = file_id(&plan.bundle)?;
                fs::rename(&plan.bundle, &backup)?;
                rollback.moved_aside(plan.bundle.clone(), backup, id);
            }
            fs::rename(&staging.path, &plan.bundle)?;
            staged = false;
            rollback.published(plan.bundle.clone(), bundle);
            // Last: recovery compares it to tell whether the bundle still has to be written.
            if let Some((path, script)) = cli_launcher {
                (self.write)(path, script.as_bytes(), Some(0o755))?;
                rollback.record_written(path.clone());
            }
            Ok(())
        })();

        if let Err(e) = result {
            if staged
                && let Err(clean) = remove_entry(&staging.path, staging.id)
            {
                eprintln!(
                    "zenith: warning: failed to remove staging bundle `{}`: {clean}",
                    staging.path.display()
                );
            }
            return Err(match rollback.rollback() {
                Ok(()) => e,
                Err(rollback_errors) => PkgError::GlueRollbackFailed {
                    cause: Box::new(e),
                    rollback_errors,
                },
            });
        }

        if let Some((name, _)) = &plan.icon
            && !name.ends_with(".icns")
        {
            eprintln!(
                "zenith: warning: `{name}` was installed, but Finder and the Dock only show `.icns` icons; \
                 `{}` will have a generic icon",
                plan.bundle.display()
            );
        }
        Ok((plan.glue, rollback))
    }

    /// Fill `root`, an empty directory.
    fn write_bundle(&self, root: &Path, plan: &Plan) -> Result<()> {
        let contents = root.join("Contents");
        let macos = contents.join("MacOS");
        fs::create_dir_all(&macos)?;

        (self.write)(&contents.join(MARKER_FILE), plan.marker.as_bytes(), Some(0o644))?;
        let host = host_clone_path(&plan.bundle);
        let clone = macos.join(host.file_name().unwrap_or_default());
        clone_executable(&plan.host_src, &clone)?;
        if !matches_sha_if_regular(&clone, &plan.host_sha)? {
            return Err(PkgError::InvalidPath(format!(
                "zenith-host `{}` changed while it was being copied",
                plan.host_src.display()
            )));
        }
        (self.write)(&macos.join(BUNDLE_LAUNCHER), plan.bundle_launcher.as_bytes(), Some(0o755))?;
        if let Some((name, bytes)) = &plan.icon {
            (self.write)(&contents.join("Resources").join(name), bytes, Some(0o644))?;
        }
        (self.write)(&contents.join("Info.plist"), plan.info_plist.as_bytes(), Some(0o644))
    }
}

struct Destinations {
    bundle_exists: bool,
    write_cli_launcher: bool,
}

/// Refuse any destination that is not absent or exactly as Zenith left it.
/// `alt_prior` is only given during recovery.
fn check_destinations(
    plan: &Plan,
    spec: &AppIntegrationSpec,
    existing: Option<&InstalledGlue>,
    alt_prior: Option<&InstalledGlue>,
    verify_signature: VerifyFn,
) -> Result<Destinations> {
    fn launcher(glue: Option<&InstalledGlue>) -> Option<(&Path, &str)> {
        let g = glue?;
        Some((g.launcher_path.as_deref()?, g.launcher_sha256.as_deref()?))
    }
    let mut write_cli_launcher = false;
    if let (Some((path, _)), Some(sha)) = (&plan.cli_launcher, &plan.glue.launcher_sha256) {
        let converged = alt_prior.is_some() && matches_sha_if_regular(path, sha)?;
        if !converged {
            check_dest_writable_with_alt(
                path,
                &spec.app_id,
                "launcher",
                launcher(existing),
                launcher(alt_prior),
            )?;
            write_cli_launcher = true;
        }
    }

    let mut priors: Vec<&InstalledGlue> = existing.into_iter().chain(alt_prior).collect();
    if alt_prior.is_some() {
        priors.push(&plan.glue);
    }
    Ok(Destinations {
        bundle_exists: check_bundle_replaceable(&plan.bundle, &spec.app_id, &priors, verify_signature)?,
        write_cli_launcher,
    })
}

/// Whether a bundle exists at `bundle`; an error if it must not be replaced.
fn check_bundle_replaceable(
    bundle: &Path,
    app_id: &str,
    priors: &[&InstalledGlue],
    verify_signature: VerifyFn,
) -> Result<bool> {
    let refuse = |why: &str| {
        Err(PkgError::InvalidPath(format!(
            "refusing to overwrite app bundle `{}`: {why}",
            bundle.display()
        )))
    };
    let meta = match fs::symlink_metadata(bundle) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    if meta.file_type().is_symlink() {
        return refuse("it is a symlink");
    }
    if !meta.is_dir() {
        return refuse("it is not a directory");
    }

    let mut problem = None;
    for prior in priors {
        if prior.bundle_path.as_deref() != Some(bundle) {
            continue;
        }
        match bundle_modification(bundle, app_id, prior, verify_signature)? {
            None => return Ok(true),
            Some(p) => problem = problem.or(Some(p)),
        }
    }
    match problem {
        Some(p) => refuse(&format!("user-modified ({p})")),
        None => refuse(&format!("not owned by `{app_id}`")),
    }
}

/// How `bundle` differs from what Zenith wrote for `glue`; `None` if it does not.
/// Missing files do not count, except for the marker: replacing them loses nothing.
fn bundle_modification(
    bundle: &Path,
    app_id: &str,
    glue: &InstalledGlue,
    verify_signature: VerifyFn,
) -> Result<Option<String>> {
    if let Some(p) = irregular_dir(bundle)? {
        return Ok(Some(p));
    }
    if !marker_is_ours(bundle, app_id, glue)? {
        return Ok(Some(format!("`{MARKER_FILE}` does not match")));
    }
    let differs = |path: &Path, sha: Option<&str>| -> Result<bool> {
        Ok(is_present(path)? && !matches_sha_if_regular(path, sha.unwrap_or_default())?)
    };
    let plist = info_plist_path(bundle);
    if differs(&plist, glue.desktop_sha256.as_deref())? {
        return Ok(Some("`Info.plist` was changed".into()));
    }
    let launcher_sha = recorded_digest(&plist, LAUNCHER_SHA_KEY)?;
    if differs(&launcher_script_path(bundle), launcher_sha.as_deref())? {
        return Ok(Some(format!("`{BUNDLE_LAUNCHER}` was changed")));
    }
    if let Some(icon) = &glue.icon_path
        && differs(icon, glue.icon_sha256.as_deref())?
    {
        return Ok(Some("the icon was changed".into()));
    }
    if let Some(p) = unexpected_entry(bundle, glue)? {
        return Ok(Some(format!("`{}` was not installed by zenith", p.display())));
    }
    // Everything else is as we wrote it, so a valid signature was made over that.
    let signed = is_present(&signature_dir(bundle))?;
    if signed && !(has_signature_files(bundle)? && verify_signature(bundle)) {
        return Ok(Some("its code signature is not valid".into()));
    }
    let host = host_clone_path(bundle);
    let host_sha = recorded_digest(&plist, HOST_CLONE_SHA_KEY)?;
    if differs(&host, host_sha.as_deref())? && !(signed && is_regular(&host)?) {
        return Ok(Some("the zenith-host copy was replaced".into()));
    }
    Ok(None)
}

/// The bundle's directories must be real ones, or paths below them lead elsewhere.
fn irregular_dir(bundle: &Path) -> Result<Option<String>> {
    let contents = bundle.join("Contents");
    for dir in [contents.clone(), contents.join("MacOS"), contents.join("Resources")] {
        if is_present(&dir)? && !fs::symlink_metadata(&dir)?.is_dir() {
            return Ok(Some(format!("`{}` is not a directory", dir.display())));
        }
    }
    Ok(None)
}

fn marker_is_ours(bundle: &Path, app_id: &str, glue: &InstalledGlue) -> Result<bool> {
    let marker = marker_path(bundle);
    if !is_present(&marker)? || !fs::symlink_metadata(&marker)?.is_file() {
        return Ok(false);
    }
    if let Some(sha) = &glue.bundle_marker_sha256
        && !matches_sha_if_regular(&marker, sha)?
    {
        return Ok(false);
    }
    file_has_ownership_marker(&marker, app_id)
}

fn recorded_digest(plist: &Path, key: &str) -> Result<Option<String>> {
    if !is_present(plist)? {
        return Ok(None);
    }
    let bytes = read_regular_bounded(plist, MAX_INFO_PLIST_BYTES)?;
    Ok(std::str::from_utf8(&bytes)
        .ok()
        .and_then(|text| digest_in_plist(text, key))
        .map(str::to_string))
}

fn is_regular(path: &Path) -> Result<bool> {
    Ok(is_present(path)? && fs::symlink_metadata(path)?.is_file())
}

fn signature_dir(bundle: &Path) -> PathBuf {
    bundle.join("Contents").join("_CodeSignature")
}

/// Whether the bundle's signature directory holds a seal, and nothing but the files of a
/// code signature. Says nothing about whether the signature is valid.
fn has_signature_files(bundle: &Path) -> Result<bool> {
    let dir = signature_dir(bundle);
    if !fs::symlink_metadata(&dir)?.is_dir() {
        return Ok(false);
    }
    for path in dir_entries(&dir)? {
        let known = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| SIGNATURE_FILES.contains(&n));
        if !known || !is_regular(&path)? {
            return Ok(false);
        }
    }
    is_present(&dir.join("CodeResources")).map_err(Into::into)
}

/// Finder metadata appears in a bundle without anyone editing it.
fn is_ds_store(path: &Path) -> Result<bool> {
    if path.file_name().is_none_or(|n| n != ".DS_Store") || !is_regular(path)? {
        return Ok(false);
    }
    let mut head = Vec::new();
    open_regular_nofollow_read(path)?
        .take(DS_STORE_MAGIC.len() as u64)
        .read_to_end(&mut head)?;
    Ok(head == DS_STORE_MAGIC)
}

fn dir_entries(dir: &Path) -> Result<Vec<PathBuf>> {
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let mut paths = entries
        .map(|e| Ok(e?.path()))
        .collect::<Result<Vec<PathBuf>>>()?;
    paths.sort();
    Ok(paths)
}

/// The first file that neither Zenith nor macOS put into the bundle. The signature
/// directory needs a check of its own.
fn unexpected_entry(bundle: &Path, glue: &InstalledGlue) -> Result<Option<PathBuf>> {
    let contents = bundle.join("Contents");
    let (macos, resources) = (contents.join("MacOS"), contents.join("Resources"));
    let mut known = vec![
        contents.clone(),
        macos.clone(),
        resources.clone(),
        marker_path(bundle),
        info_plist_path(bundle),
        launcher_script_path(bundle),
        host_clone_path(bundle),
        signature_dir(bundle),
    ];
    known.extend(glue.icon_path.clone());
    for dir in [bundle, &contents, &macos, &resources] {
        for path in dir_entries(dir)? {
            if !known.contains(&path) && !is_ds_store(&path)? {
                return Ok(Some(path));
            }
        }
    }
    Ok(None)
}

/// The regular file behind a `zenith-host` path. Homebrew installs symlinks, which
/// `CLONE_NOFOLLOW` would clone as symlinks.
fn resolve_host(src: &Path) -> Result<PathBuf> {
    let src = fs::canonicalize(src).map_err(|e| {
        io::Error::new(e.kind(), format!("cannot find zenith-host `{}`: {e}", src.display()))
    })?;
    if !fs::metadata(&src)?.is_file() {
        return Err(PkgError::InvalidPath(format!(
            "zenith-host `{}` is not a regular file",
            src.display()
        )));
    }
    Ok(src)
}

/// Copy the host binary `src` (see [`resolve_host`]) to `dst` (atomically, mode 0755),
/// sharing its disk blocks if the file system can. It must be a real file: Apple TN2206
/// forbids symlinks that leave the bundle.
fn clone_executable(src: &Path, dst: &Path) -> Result<()> {
    let tmp = sibling_temp_path(dst, "clone");
    let mut created = None;
    let res = clone_or_copy(src, &tmp, &mut created).and_then(|()| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))?;
        }
        fs::rename(&tmp, dst)
    });
    if let Err(e) = res {
        if let Some(id) = created
            && let Err(clean) = remove_entry(&tmp, id)
        {
            eprintln!("zenith: warning: failed to remove `{}`: {clean}", tmp.display());
        }
        return Err(e.into());
    }
    Ok(())
}

/// Create `dst`, which must not exist, as a copy of `src`. `created` is set as soon as
/// `dst` is there, even if copying then fails.
#[cfg(target_os = "macos")]
fn clone_or_copy(src: &Path, dst: &Path, created: &mut Option<FileId>) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    /// `<sys/clonefile.h>`; not in the `libc` crate.
    const CLONE_NOFOLLOW: u32 = 0x0001;

    let c_src = CString::new(src.as_os_str().as_bytes())?;
    let c_dst = CString::new(dst.as_os_str().as_bytes())?;
    // SAFETY: both arguments are NUL-terminated strings that outlive the call.
    if unsafe { libc::clonefile(c_src.as_ptr(), c_dst.as_ptr(), CLONE_NOFOLLOW) } == 0 {
        *created = Some(file_id(dst)?);
        return Ok(());
    }
    let err = io::Error::last_os_error();
    match err.raw_os_error() {
        // Another volume, or a file system without clones.
        Some(libc::EXDEV | libc::ENOTSUP | libc::EOPNOTSUPP) => copy_synced(src, dst, created),
        _ => Err(err),
    }
}

#[cfg(not(target_os = "macos"))]
fn clone_or_copy(src: &Path, dst: &Path, created: &mut Option<FileId>) -> io::Result<()> {
    copy_synced(src, dst, created)
}

fn copy_synced(src: &Path, dst: &Path, created: &mut Option<FileId>) -> io::Result<()> {
    let mut from = fs::File::open(src)?;
    let mut to = fs::OpenOptions::new().write(true).create_new(true).open(dst)?;
    *created = Some(file_id_of(&to)?);
    io::copy(&mut from, &mut to)?;
    to.sync_all()
}

impl OsIntegration for MacOsIntegration {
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
        if let Some(path) = &glue.launcher_path {
            remove_if_owned(path, app_id, "launcher", true, glue.launcher_sha256.as_deref())?;
        }
        if let Some(bundle) = &glue.bundle_path {
            return remove_bundle(bundle, app_id, glue, self.verify_signature);
        }
        // Without a bundle path, these are leftovers in a bundle that stays installed.
        if let Some(path) = &glue.icon_path {
            remove_if_owned(path, app_id, "icon", false, glue.icon_sha256.as_deref())?;
        }
        if let Some(path) = &glue.desktop_file {
            remove_if_owned(path, app_id, "Info.plist", false, glue.desktop_sha256.as_deref())?;
        }
        Ok(())
    }
}

/// Remove what Zenith wrote, then the directories if that emptied them. The marker
/// goes last, so an interrupted removal can be repeated.
fn remove_bundle(
    bundle: &Path,
    app_id: &str,
    glue: &InstalledGlue,
    verify_signature: VerifyFn,
) -> Result<()> {
    let leave = |why: &str| {
        eprintln!(
            "zenith: warning: leaving app bundle `{}` untouched ({why})",
            bundle.display()
        );
        Ok(())
    };
    match fs::symlink_metadata(bundle) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
        Ok(m) if !m.is_dir() => return leave("no longer a directory"),
        Ok(_) => {}
    }
    if let Some(why) = irregular_dir(bundle)? {
        return leave(&why);
    }
    if !marker_is_ours(bundle, app_id, glue)? {
        return leave(&format!("not matching `{app_id}` ownership"));
    }

    // Removing a signed bundle piece by piece would invalidate the signature, and with it
    // the only proof that the clone is ours. So it goes in one step if nothing in it is
    // foreign. Otherwise the signature, and a clone changed by it, are left.
    if is_present(&signature_dir(bundle))?
        && bundle_modification(bundle, app_id, glue, verify_signature)?.is_none()
    {
        let id = file_id(bundle)?;
        let aside = sibling_temp_path(bundle, "removed");
        fs::rename(bundle, &aside)?;
        return remove_entry(&aside, id).map_err(|e| {
            io::Error::new(e.kind(), format!("failed to remove `{}`: {e}", aside.display())).into()
        });
    }

    let plist = info_plist_path(bundle);
    let plist_sha = glue.desktop_sha256.as_deref();
    // Recorded digests can only be trusted if the plist that records them is ours.
    let (launcher_sha, host_sha) = match plist_sha {
        Some(sha) if matches_sha_if_regular(&plist, sha)? => (
            recorded_digest(&plist, LAUNCHER_SHA_KEY)?,
            recorded_digest(&plist, HOST_CLONE_SHA_KEY)?,
        ),
        _ => (None, None),
    };
    // Before the plist, without which it is not recognized.
    remove_if_owned(&host_clone_path(bundle), app_id, "zenith-host copy", false, host_sha.as_deref())?;
    remove_if_owned(&launcher_script_path(bundle), app_id, "app launcher", false, launcher_sha.as_deref())?;
    if let Some(icon) = &glue.icon_path {
        remove_if_owned(icon, app_id, "icon", false, glue.icon_sha256.as_deref())?;
    }
    remove_if_owned(&plist, app_id, "Info.plist", false, plist_sha)?;

    let contents = bundle.join("Contents");
    for dir in [contents.join("MacOS"), contents.join("Resources"), contents.clone(), bundle.into()] {
        for path in dir_entries(&dir)? {
            if is_ds_store(&path)? {
                fs::remove_file(&path)?;
            }
        }
        // `Contents` still holds the marker and the root still holds `Contents`.
        if dir != contents && dir != bundle && dir_entries(&dir)?.is_empty() && is_present(&dir)? {
            fs::remove_dir(&dir)?;
        }
    }
    let marker = marker_path(bundle);
    if dir_entries(&contents)? != [marker.clone()] || dir_entries(bundle)? != [contents.clone()] {
        return leave("it contains files that zenith did not install or that were changed");
    }
    fs::remove_file(&marker)?;
    fs::remove_dir(&contents)?;
    fs::remove_dir(bundle)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const APP: &str = "com.example.viewer";
    fn spec() -> AppIntegrationSpec {
        AppIntegrationSpec {
            app_id: APP.into(),
            name: "Viewer".into(),
            summary: None,
            version: "1.2.3".into(),
            command: Some("viewer".into()),
            categories: vec![],
            mime_types: vec![],
            extensions: vec![],
            icon_src_path: None,
            zenith_host_bin: PathBuf::from("/nonexistent/zenith-host"),
            cwasm_path: PathBuf::from("/tmp/cache/it's v1.cwasm"),
            wasm_blake3: "a".repeat(64),
            world: "desktop".into(),
            profile: "scoped".into(),
            worker_memory_mib: 128,
            clipboard: false,
            workers: false,
        }
    }

    /// Integration in a private directory with a fake zenith-host and an icon.
    struct Fixture {
        dir: PathBuf,
        integration: MacOsIntegration,
        v1: AppIntegrationSpec,
        v2: AppIntegrationSpec,
    }

    impl Fixture {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("zenith-macos-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            let host = dir.join("zenith-host");
            fs::write(&host, "#!/bin/sh\nprintf '%s\\n' \"$@\"\n").unwrap();
            let icon = dir.join("icon.icns");
            fs::write(&icon, b"icon-v1").unwrap();
            let v1 = AppIntegrationSpec {
                zenith_host_bin: host,
                icon_src_path: Some(icon),
                ..spec()
            };
            let icon2 = dir.join("icon2.icns");
            fs::write(&icon2, b"icon-v2").unwrap();
            let v2 = AppIntegrationSpec {
                version: "2.0.0".into(),
                cwasm_path: PathBuf::from("/tmp/cache/v2.cwasm"),
                wasm_blake3: "b".repeat(64),
                icon_src_path: Some(icon2),
                ..v1.clone()
            };
            // Neither directory exists yet, as on a fresh account.
            let mut integration = MacOsIntegration::with_dirs(dir.join("Applications"), dir.join("bin"));
            integration.verify_signature = |_| false;
            Self { dir, integration, v1, v2 }
        }

        fn bundle(&self) -> PathBuf {
            self.dir.join("Applications/Viewer.app")
        }

        fn contents(&self, name: &str) -> PathBuf {
            self.bundle().join("Contents").join(name)
        }

        /// Every path below the integration directories, with file contents.
        fn snapshot(&self) -> Vec<(PathBuf, Option<Vec<u8>>)> {
            fn walk(dir: &Path, out: &mut Vec<(PathBuf, Option<Vec<u8>>)>) {
                for path in dir_entries(dir).unwrap() {
                    let meta = fs::symlink_metadata(&path).unwrap();
                    out.push((path.clone(), meta.is_file().then(|| fs::read(&path).unwrap())));
                    if meta.is_dir() {
                        walk(&path, out);
                    }
                }
            }
            let mut out = Vec::new();
            walk(&self.dir.join("Applications"), &mut out);
            walk(&self.dir.join("bin"), &mut out);
            out
        }

        /// Both planning and installing must refuse, and change nothing.
        fn assert_refused(&self, existing: Option<&InstalledGlue>, expect: &str) {
            let before = self.snapshot();
            let plan_err = self.integration.plan_glue(&self.v2, existing).unwrap_err().to_string();
            let err = self
                .integration
                .install_with_rollback(&self.v2, existing)
                .unwrap_err()
                .to_string();
            assert!(err.contains(expect), "expected `{expect}` in: {err}");
            assert_eq!(plan_err, err);
            assert_eq!(self.snapshot(), before);
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn xml_escaping() {
        assert_eq!(xml_escape(r#"a & <b> "c" 'd'"#), "a &amp; &lt;b&gt; &quot;c&quot; &apos;d&apos;");
        assert_eq!(xml_escape("a\0b\u{1b}c\u{ffff}d\te"), "abcd\te");
        assert_eq!(xml_escape("Größe 写真"), "Größe 写真");
    }

    #[test]
    fn info_plist_keys_and_escaping() {
        let mut s = spec();
        s.name = r#"Tom & "Jerry's" <App>"#.into();
        let text = format_info_plist(&s, "exe & co", None);
        let has = |key: &str, value: &str| {
            text.contains(&format!("\t<key>{key}</key>\n\t<string>{value}</string>\n"))
        };
        let name = "Tom &amp; &quot;Jerry&apos;s&quot; &lt;App&gt;";
        assert!(has("CFBundleIdentifier", APP));
        assert!(has("CFBundleName", name));
        assert!(has("CFBundleDisplayName", name));
        assert!(has("CFBundleExecutable", "exe &amp; co"));
        assert!(has("CFBundleVersion", "1.2.3"));
        assert!(has("CFBundleShortVersionString", "1.2.3"));
        assert!(has("CFBundlePackageType", "APPL"));
        assert!(!text.contains("CFBundleDocumentTypes"));
        assert!(!text.contains("CFBundleIconFile"));
        assert!(text.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist"));
        assert!(text.ends_with("</dict>\n</plist>\n"));
    }

    /// Finder would offer the app for documents that it could not deliver.
    #[test]
    fn info_plist_declares_no_document_types() {
        let mut s = spec();
        s.extensions = vec!["png".into()];
        s.mime_types = vec!["image/png".into()];
        let text = format_info_plist(&s, "x", None);
        assert_eq!(text, format_info_plist(&spec(), "x", None));
        assert!(!text.contains("CFBundleDocumentTypes") && !text.contains("png"));
    }

    #[test]
    fn bundle_name_sanitizing() {
        let name = |s: &str| sanitize_bundle_name(s, APP);
        assert_eq!(name("Viewer"), "Viewer");
        assert_eq!(name("AC/DC: Live\\2"), "AC DC Live 2");
        assert_eq!(name("../../etc/passwd"), "etc passwd");
        assert_eq!(name("  ..hidden. "), "hidden");
        assert_eq!(name("a\0b\n\tc"), "a b c");
        assert_eq!(name("v1.2 beta"), "v1.2 beta");
        assert_eq!(name("写真ビューア 📷"), "写真ビューア 📷");
        assert_eq!(name("evil\u{202e}gpj"), "evil gpj");
        assert_eq!(name("Foo.app"), "Foo");
        assert_eq!(name("Foo.APP.app"), "Foo");
        for empty in ["", "   ", "...", "/:\\", "\0\u{7}", ".app"] {
            let got = name(empty);
            assert!(got == APP || got == "app", "{empty:?} -> {got}");
        }
        assert_eq!(sanitize_bundle_name("", "/"), "Zenith App");

        let long = name(&"写".repeat(300));
        assert!(long.len() <= MAX_BUNDLE_NAME_BYTES && long.chars().all(|c| c == '写'));
    }

    #[test]
    fn clone_name_never_collides_with_the_launcher() {
        assert_eq!(host_clone_name("Viewer"), "Viewer");
        assert_eq!(host_clone_name("Zenith-Launch"), "Zenith-Launch-host");
    }

    #[test]
    fn install_update_rollback_remove() {
        let f = Fixture::new("lifecycle");
        let planned = f.integration.plan_glue(&f.v1, None).unwrap();
        assert!(!f.dir.join("Applications").exists(), "planning must not write");
        let (glue1, rb) = f.integration.install_with_rollback(&f.v1, None).unwrap();
        assert_eq!(glue1, planned);
        rb.commit();

        assert_eq!(glue1.bundle_path.as_deref(), Some(f.bundle().as_path()));
        assert_eq!(
            fs::read_to_string(f.contents(".zenith-managed")).unwrap(),
            "# Managed by zenith (com.example.viewer)\n"
        );
        for (path, sha) in [
            (glue1.launcher_path.clone(), &glue1.launcher_sha256),
            (glue1.desktop_file.clone(), &glue1.desktop_sha256),
            (glue1.icon_path.clone(), &glue1.icon_sha256),
            (Some(f.contents(".zenith-managed")), &glue1.bundle_marker_sha256),
        ] {
            assert!(matches_sha_if_regular(&path.unwrap(), sha.as_ref().unwrap()).unwrap());
        }
        let plist = fs::read_to_string(f.contents("Info.plist")).unwrap();
        assert!(plist.contains("<key>CFBundleExecutable</key>\n\t<string>zenith-launch</string>"));
        assert!(plist.contains("<key>CFBundleIconFile</key>\n\t<string>com.example.viewer.icns</string>"));

        assert_eq!(
            digest_in_plist(&plist, HOST_CLONE_SHA_KEY),
            Some(sha256_hex(&fs::read(&f.v1.zenith_host_bin).unwrap()).as_str())
        );

        let clone = f.contents("MacOS/Viewer");
        assert!(fs::symlink_metadata(&clone).unwrap().is_file());
        assert_eq!(fs::read(&clone).unwrap(), fs::read(&f.v1.zenith_host_bin).unwrap());
        #[cfg(unix)]
        for exe in [&clone, &f.contents("MacOS/zenith-launch"), glue1.launcher_path.as_ref().unwrap()] {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(exe).unwrap().permissions().mode() & 0o777, 0o755);
        }

        // Same spec again: same glue, no leftovers.
        let v1_files = f.snapshot();
        assert_eq!(f.integration.install_with_existing(&f.v1, Some(&glue1)).unwrap(), glue1);
        assert_eq!(f.snapshot(), v1_files);

        // Update, then roll back: v1 is restored byte for byte.
        let planned2 = f.integration.plan_glue(&f.v2, Some(&glue1)).unwrap();
        let (glue2, rb) = f.integration.install_with_rollback(&f.v2, Some(&glue1)).unwrap();
        assert_eq!(glue2, planned2);
        assert_ne!(f.snapshot(), v1_files);
        rb.rollback().unwrap();
        assert_eq!(f.snapshot(), v1_files);

        // Update for real, to a version without an icon.
        let no_icon = AppIntegrationSpec { icon_src_path: None, ..f.v2.clone() };
        let glue3 = f.integration.install_with_existing(&no_icon, Some(&glue1)).unwrap();
        assert_eq!((glue3.icon_path.as_ref(), glue3.icon_sha256.as_ref()), (None, None));
        assert!(!f.contents("Resources").exists());
        assert_eq!(dir_entries(&f.dir.join("Applications")).unwrap(), [f.bundle()]);

        // The caller removes the obsolete icon by path; it is already gone.
        let obsolete = InstalledGlue {
            icon_path: glue1.icon_path.clone(),
            icon_sha256: glue1.icon_sha256.clone(),
            ..Default::default()
        };
        f.integration.remove(APP, &obsolete).unwrap();
        assert!(f.contents("Info.plist").exists());

        f.integration.remove(APP, &glue3).unwrap();
        assert_eq!(f.snapshot(), []);
        f.integration.remove(APP, &glue3).unwrap();
    }

    /// A first install that is rolled back leaves nothing.
    #[test]
    fn rollback_of_first_install() {
        let f = Fixture::new("first");
        let (_, rb) = f.integration.install_with_rollback(&f.v1, None).unwrap();
        rb.rollback().unwrap();
        assert_eq!(f.snapshot(), []);
    }

    #[cfg(unix)]
    #[test]
    fn launchers_run_the_clone_with_all_flags() {
        let f = Fixture::new("exec");
        f.integration.install(&f.v1).unwrap();
        // Launchers must not depend on the original binary.
        fs::remove_file(&f.v1.zenith_host_bin).unwrap();
        let run = |script: &Path| {
            let out = std::process::Command::new("sh").arg(script).args(["a b.png", "--x"]).output().unwrap();
            assert!(out.status.success(), "{out:?}");
            String::from_utf8(out.stdout).unwrap()
        };
        let expected = format!(
            "--app-id\n{APP}\n--profile\nscoped\n--worker-hard-cap-mib\n128\n--expect-world\ndesktop\n\
             --expect-wasm-blake3\n{}\n--no-clipboard\n--no-workers\n/tmp/cache/it's v1.cwasm\n--\na b.png\n--x\n",
            "a".repeat(64)
        );
        assert_eq!(run(&f.dir.join("bin/viewer")), expected);
        assert_eq!(run(&f.contents("MacOS/zenith-launch")), expected);

        // The bundle's own launcher survives moving the bundle.
        let moved = f.dir.join("Moved It's.app");
        fs::rename(f.bundle(), &moved).unwrap();
        assert_eq!(run(&moved.join("Contents/MacOS/zenith-launch")), expected);
    }

    #[test]
    fn png_icon_is_copied_under_its_own_extension() {
        let mut f = Fixture::new("png");
        let png = f.dir.join("Icon.PNG");
        fs::write(&png, b"png").unwrap();
        f.v1.icon_src_path = Some(png);
        let glue = f.integration.install(&f.v1).unwrap();
        assert_eq!(glue.icon_path, Some(f.contents("Resources/com.example.viewer.png")));
        let plist = fs::read_to_string(f.contents("Info.plist")).unwrap();
        assert!(plist.contains("<string>com.example.viewer.png</string>"));
    }

    #[test]
    fn renamed_app_moves_to_a_new_bundle() {
        let f = Fixture::new("rename");
        let glue1 = f.integration.install(&f.v1).unwrap();
        let renamed = AppIntegrationSpec { name: "Viewer Pro".into(), ..f.v2.clone() };
        let glue2 = f.integration.install_with_existing(&renamed, Some(&glue1)).unwrap();
        assert!(f.bundle().exists());

        // What the caller does with glue whose paths changed.
        let obsolete = InstalledGlue { launcher_path: None, launcher_sha256: None, ..glue1 };
        f.integration.remove(APP, &obsolete).unwrap();
        assert_eq!(
            dir_entries(&f.dir.join("Applications")).unwrap(),
            [glue2.bundle_path.unwrap()]
        );
        assert!(glue2.launcher_path.unwrap().exists());
    }

    #[test]
    fn refuses_bundles_it_does_not_own() {
        let f = Fixture::new("foreign");
        let (bundle, marker) = (f.bundle(), f.contents(".zenith-managed"));

        fs::create_dir_all(f.contents("MacOS")).unwrap();
        fs::write(f.contents("Info.plist"), "theirs").unwrap();
        f.assert_refused(None, "not owned");

        // Another app's bundle, and one with our marker but no record of it.
        for owner in ["com.other.app", APP] {
            fs::write(&marker, format!("{}\n", ownership_marker(owner))).unwrap();
            f.assert_refused(None, "not owned");
        }
        fs::remove_dir_all(&bundle).unwrap();

        fs::write(&bundle, "a file").unwrap();
        f.assert_refused(None, "not a directory");
        fs::remove_file(&bundle).unwrap();

        // Two apps with the same display name.
        let other = AppIntegrationSpec {
            app_id: "com.other.app".into(),
            command: None,
            ..f.v1.clone()
        };
        let other_glue = f.integration.install(&other).unwrap();
        f.assert_refused(None, "not owned");
        // Even if our state claims that path, neither update nor remove touches it.
        let claimed = InstalledGlue {
            launcher_path: None,
            ..f.integration.plan(&f.v1).unwrap().glue
        };
        f.assert_refused(Some(&claimed), "user-modified");
        let before = f.snapshot();
        f.integration.remove(APP, &claimed).unwrap();
        assert_eq!(f.snapshot(), before);
        f.integration.remove("com.other.app", &other_glue).unwrap();
        assert_eq!(f.snapshot(), []);
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinks() {
        use std::os::unix::fs::symlink;
        let f = Fixture::new("symlink");
        let glue = f.integration.install(&f.v1).unwrap();
        let real = f.dir.join("real.app");
        fs::rename(f.bundle(), &real).unwrap();
        symlink(&real, f.bundle()).unwrap();
        for existing in [None, Some(&glue)] {
            f.assert_refused(existing, "symlink");
        }
        let bundle_only = InstalledGlue { launcher_path: None, ..glue.clone() };
        f.integration.remove(APP, &bundle_only).unwrap();
        assert!(real.join("Contents/Info.plist").exists());

        // A symlinked directory inside the bundle.
        fs::remove_file(f.bundle()).unwrap();
        fs::create_dir(f.bundle()).unwrap();
        symlink(real.join("Contents"), f.bundle().join("Contents")).unwrap();
        f.assert_refused(Some(&glue), "not a directory");
        f.integration.remove(APP, &bundle_only).unwrap();
        assert!(real.join("Contents/Info.plist").exists());
    }

    /// Homebrew-style: zenith-host is a symlink; the bundle must get a real file.
    #[cfg(unix)]
    #[test]
    fn symlinked_host_is_resolved() {
        let mut f = Fixture::new("brew");
        let link = f.dir.join("host-link");
        std::os::unix::fs::symlink(&f.v1.zenith_host_bin, &link).unwrap();
        f.v1.zenith_host_bin = link;
        f.integration.install(&f.v1).unwrap();
        assert!(fs::symlink_metadata(f.contents("MacOS/Viewer")).unwrap().is_file());
    }

    #[test]
    fn refuses_and_keeps_user_modified_files() {
        let f = Fixture::new("modified");
        let launcher = f.dir.join("bin/viewer");
        for (path, expect) in [
            (f.contents(".zenith-managed"), ".zenith-managed"),
            (f.contents("Info.plist"), "Info.plist"),
            (f.contents("MacOS/zenith-launch"), "zenith-launch"),
            (f.contents("Resources/com.example.viewer.icns"), "icon"),
            (f.contents("MacOS/Viewer"), "zenith-host copy"),
            (launcher.clone(), "launcher"),
        ] {
            let glue = f.integration.install(&f.v1).unwrap();
            // An edit that keeps the ownership line.
            let mut edited = fs::read(&path).unwrap();
            edited.extend_from_slice(b"# my edit\n");
            fs::write(&path, &edited).unwrap();
            f.assert_refused(Some(&glue), expect);

            f.integration.remove(APP, &glue).unwrap();
            assert_eq!(fs::read(&path).unwrap(), edited, "{}", path.display());
            let _ = fs::remove_dir_all(f.bundle());
            let _ = fs::remove_file(&launcher);
        }

        // A file the user added.
        let glue = f.integration.install(&f.v1).unwrap();
        let notes = f.contents("Resources/notes.txt");
        fs::write(&notes, "mine").unwrap();
        f.assert_refused(Some(&glue), "notes.txt");
        f.integration.remove(APP, &glue).unwrap();
        assert!(notes.exists() && !f.contents("MacOS").exists() && !f.contents("Info.plist").exists());
        // The marker stayed, so removing again after the user cleaned up finishes the job.
        fs::remove_file(&notes).unwrap();
        f.integration.remove(APP, &glue).unwrap();
        assert!(!f.bundle().exists());
    }

    const DS_STORE: &[u8] = b"\0\0\0\x01Bud1\0\0";

    fn write_in(path: &Path, bytes: &[u8]) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    impl Fixture {
        /// What `codesign` and Finder leave behind.
        fn sign(&self) {
            write_in(&self.contents("_CodeSignature/CodeResources"), b"seal");
            write_in(&self.contents("_CodeSignature/CodeDirectory"), b"cd");
            write_in(&self.contents("MacOS/Viewer"), b"re-signed");
            write_in(&self.contents(".DS_Store"), DS_STORE);
        }

        /// After `change`, nothing may replace the bundle, and removing the app must
        /// leave `kept` as it is.
        fn assert_protected(&self, change: &dyn Fn(), expect: &str, kept: &Path) {
            let glue = self.integration.install(&self.v1).unwrap();
            change();
            self.assert_refused(Some(&glue), expect);
            let recovered = self.integration.reconcile_for_recovery(&self.v2, &glue, Some(&glue));
            assert!(recovered.is_err(), "{expect}");
            let before = fs::read(kept).unwrap();
            self.integration.remove(APP, &glue).unwrap();
            assert_eq!(fs::read(kept).unwrap(), before, "{}", kept.display());
            fs::remove_dir_all(self.bundle()).unwrap();
        }
    }

    #[test]
    fn bundle_with_a_valid_signature_can_be_updated_and_removed() {
        let mut f = Fixture::new("signed");
        // Verified as a whole, where it is.
        f.integration.verify_signature = |bundle| bundle.join("Contents/_CodeSignature/CodeResources").exists();
        let glue1 = f.integration.install(&f.v1).unwrap();
        f.sign();
        let glue2 = f.integration.install_with_existing(&f.v2, Some(&glue1)).unwrap();
        assert!(!f.contents("_CodeSignature").exists());
        f.sign();
        f.integration.remove(APP, &glue2).unwrap();
        assert_eq!(f.snapshot(), []);
    }

    /// `codesign` says no, or there is none to ask.
    #[test]
    fn invalid_signature_excuses_nothing() {
        let f = Fixture::new("bad-signature");
        let (clone, seal) = (f.contents("MacOS/Viewer"), f.contents("_CodeSignature/CodeResources"));
        f.assert_protected(&|| f.sign(), "code signature is not valid", &clone);
        f.assert_protected(&|| f.sign(), "code signature is not valid", &seal);
        // Even if the clone is still the original.
        f.assert_protected(&|| write_in(&seal, b"mine"), "code signature is not valid", &seal);
    }

    #[test]
    fn valid_signature_excuses_only_the_clone() {
        let mut f = Fixture::new("signed-edits");
        f.integration.verify_signature = |_| true;
        let clone = f.contents("MacOS/Viewer");
        for (name, expect) in [
            (".zenith-managed", ".zenith-managed"),
            ("Info.plist", "Info.plist"),
            ("MacOS/zenith-launch", "zenith-launch"),
            ("Resources/com.example.viewer.icns", "icon"),
            ("Resources/notes.txt", "notes.txt"),
        ] {
            let edited = f.contents(name);
            let change = || {
                write_in(&edited, format!("{}\n# mine\n", ownership_marker(APP)).as_bytes());
                f.sign();
            };
            f.assert_protected(&change, expect, &edited);
            // Not known to be ours, now that the signature proves nothing.
            f.assert_protected(&change, expect, &clone);
        }
        // Not signed at all, or without a seal.
        f.assert_protected(&|| write_in(&clone, b"other"), "zenith-host copy was replaced", &clone);
        let directory = f.contents("_CodeSignature/CodeDirectory");
        f.assert_protected(&|| write_in(&directory, b"cd"), "code signature is not valid", &directory);
        // Foreign contents in the signature directory.
        for name in ["notes.txt", "CodeRequirements/x", ".DS_Store"] {
            let file = f.contents("_CodeSignature").join(name);
            let change = || {
                f.sign();
                write_in(&file, DS_STORE);
            };
            f.assert_protected(&change, "code signature is not valid", &file);
        }
        let file = f.contents("_CodeSignature");
        f.assert_protected(&|| write_in(&file, b"a file"), "code signature is not valid", &file);
        // Signature names in other places.
        for name in ["MacOS/_CodeSignature/CodeResources", "CodeResources", "Resources/CodeResources"] {
            let file = f.contents(name);
            f.assert_protected(&|| write_in(&file, b"mine"), "not installed by zenith", &file);
        }
    }

    #[test]
    fn only_real_finder_metadata_is_ignored() {
        let f = Fixture::new("ds-store");
        for name in [".DS_Store", "MacOS/.DS_Store", "Resources/.DS_Store", "../.DS_Store"] {
            let file = f.contents(name);
            let glue = f.integration.install(&f.v1).unwrap();
            write_in(&file, DS_STORE);
            f.integration.plan_glue(&f.v2, Some(&glue)).unwrap();
            f.integration.remove(APP, &glue).unwrap();
            assert_eq!(f.snapshot(), [], "{name}");
            for bytes in [&b"my notes"[..], b"", b"\0\0\0\x01Bud", b"\0\0\0\x01Bud2"] {
                f.assert_protected(&|| write_in(&file, bytes), ".DS_Store", &file);
            }
        }
        let inside = f.contents(".DS_Store/mine");
        f.assert_protected(&|| write_in(&inside, DS_STORE), ".DS_Store", &inside);
    }

    #[test]
    fn rollback_leaves_a_bundle_that_replaced_ours() {
        let f = Fixture::new("replaced");
        let foreign = f.contents("theirs");
        for update in [false, true] {
            let old = update.then(|| f.integration.install(&f.v1).unwrap());
            let (_, rb) = f.integration.install_with_rollback(&f.v2, old.as_ref()).unwrap();
            fs::rename(f.bundle(), f.dir.join("away.app")).unwrap();
            write_in(&foreign, b"x");
            write_in(&f.contents(MARKER_FILE), format!("{}\n", ownership_marker(APP)).as_bytes());
            let errors = rb.rollback().unwrap_err();
            assert!(errors[0].contains("did not put it there"), "{errors:?}");
            assert_eq!(fs::read(&foreign).unwrap(), b"x");
            for dir in ["Applications", "bin", "away.app"] {
                let _ = fs::remove_dir_all(f.dir.join(dir));
            }
        }
    }

    #[test]
    fn a_failed_copy_removes_only_its_own_file() {
        let f = Fixture::new("copy");
        // The destination directory does not exist, so nothing was created.
        assert!(clone_executable(&f.v1.zenith_host_bin, &f.dir.join("no/dst")).is_err());
        // A directory at the destination: copied, but not published.
        let dst = f.dir.join("dst");
        write_in(&dst.join("theirs"), b"x");
        let before = dir_entries(&f.dir).unwrap();
        assert!(clone_executable(&f.v1.zenith_host_bin, &dst).is_err());
        assert_eq!(dir_entries(&f.dir).unwrap(), before);
    }

    #[test]
    fn recovery_converges_from_either_state_and_can_repeat() {
        let f = Fixture::new("recover");
        let glue1 = f.integration.install(&f.v1).unwrap();
        let v1_files = f.snapshot();
        let glue2 = f.integration.plan_glue(&f.v2, Some(&glue1)).unwrap();

        // Crash before any glue was written: forward to v2, twice.
        for _ in 0..2 {
            let got = f.integration.reconcile_for_recovery(&f.v2, &glue2, Some(&glue1)).unwrap();
            assert_eq!(got, glue2);
        }
        let v2_files = f.snapshot();

        // Crash after everything was written, transaction not committed: back to v1.
        f.integration.reconcile_for_recovery(&f.v1, &glue1, Some(&glue2)).unwrap();
        assert_eq!(f.snapshot(), v1_files);

        // Crash between the bundle and the CLI launcher.
        let launcher = f.dir.join("bin/viewer");
        let v1_launcher = fs::read(&launcher).unwrap();
        f.integration.install_with_existing(&f.v2, Some(&glue1)).unwrap();
        fs::write(&launcher, &v1_launcher).unwrap();
        f.integration.reconcile_for_recovery(&f.v2, &glue2, Some(&glue1)).unwrap();
        assert_eq!(f.snapshot(), v2_files);

        // Crash between the two renames: no bundle at all.
        fs::remove_dir_all(f.bundle()).unwrap();
        f.integration.reconcile_for_recovery(&f.v2, &glue2, Some(&glue1)).unwrap();
        assert_eq!(f.snapshot(), v2_files);

        // User edits stay protected during recovery.
        fs::write(f.contents("Info.plist"), "mine").unwrap();
        assert!(f.integration.reconcile_for_recovery(&f.v1, &glue1, Some(&glue2)).is_err());
        assert_eq!(fs::read_to_string(f.contents("Info.plist")).unwrap(), "mine");
    }

    #[test]
    fn failed_writes_restore_the_previous_bundle() {
        use std::cell::Cell;
        thread_local!(static WRITES_LEFT: Cell<u32> = const { Cell::new(u32::MAX) });
        fn limited(path: &Path, bytes: &[u8], mode: Option<u32>) -> Result<()> {
            let left = WRITES_LEFT.get();
            if left == 0 {
                return Err(io::Error::other("simulated disk failure").into());
            }
            WRITES_LEFT.set(left - 1);
            write_file_atomic(path, bytes, mode)
        }

        // Marker, launcher script, icon, Info.plist, CLI launcher.
        const WRITES: u32 = 5;
        let mut f = Fixture::new("faults");
        f.integration.write = limited;
        for n in 0..WRITES {
            WRITES_LEFT.set(n);
            f.integration.install_with_rollback(&f.v1, None).unwrap_err();
            assert_eq!(f.snapshot(), [], "first install, failing write {n}");
        }
        WRITES_LEFT.set(WRITES);
        let glue1 = f.integration.install(&f.v1).unwrap();
        assert_eq!(WRITES_LEFT.get(), 0);

        let v1_files = f.snapshot();
        for n in 0..WRITES {
            WRITES_LEFT.set(n);
            let err = f.integration.install_with_rollback(&f.v2, Some(&glue1)).unwrap_err();
            assert!(err.to_string().contains("simulated disk failure"), "{err}");
            assert_eq!(f.snapshot(), v1_files, "update, failing write {n}");
        }

        // A missing zenith-host fails before the old bundle is touched.
        WRITES_LEFT.set(u32::MAX);
        f.v2.zenith_host_bin = f.dir.join("gone");
        let err = f.integration.install_with_rollback(&f.v2, Some(&glue1)).unwrap_err();
        assert!(err.to_string().contains("cannot find zenith-host"), "{err}");
        assert_eq!(f.snapshot(), v1_files);
    }
}
