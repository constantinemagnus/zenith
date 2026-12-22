use std::path::{Path, PathBuf};

use crate::archive::MAX_SINGLE_FILE_BYTES;
use crate::cwasm_meta::sha256_hex;
use crate::paths::{applications_dir, bin_dir, icons_dir, write_file_atomic};
use crate::{PkgError, Result};

use super::{
    AppIntegrationSpec, GlueRollback, InstalledGlue, OsIntegration, WriteFn,
    check_dest_writable, check_dest_writable_with_alt, format_launcher_script,
    matches_sha_if_regular, ownership_marker, read_regular_bounded, remove_if_owned,
};

/// Escape a string value for a freedesktop `.desktop` entry field.
fn desktop_escape_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// Escape a single argument for the `Exec=` key per freedesktop Desktop Entry specification.
fn desktop_exec_quote(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    for ch in arg.chars() {
        match ch {
            // Field codes start with `%`; double it to pass a literal `%`.
            '%' => out.push_str("%%"),
            '"' | '`' | '$' | '\\' => {
                out.push('\\');
                out.push(ch);
            }
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn format_desktop_entry(
    spec: &AppIntegrationSpec,
    icon_value: Option<&str>,
    launcher_path: Option<&Path>,
) -> String {
    let exec_line = if let Some(launcher) = launcher_path {
        format!("{} %U", desktop_exec_quote(&launcher.to_string_lossy()))
    } else {
        let mut line = format!(
            "{} --app-id {} --profile {} --worker-hard-cap-mib {} --expect-world {} --expect-wasm-blake3 {}",
            desktop_exec_quote(&spec.zenith_host_bin.to_string_lossy()),
            desktop_exec_quote(&spec.app_id),
            desktop_exec_quote(&spec.profile),
            desktop_exec_quote(&spec.worker_memory_mib.to_string()),
            desktop_exec_quote(&spec.world),
            desktop_exec_quote(&spec.wasm_blake3),
        );
        if !spec.clipboard {
            line.push_str(" --no-clipboard");
        }
        if !spec.workers {
            line.push_str(" --no-workers");
        }
        line.push(' ');
        line.push_str(&desktop_exec_quote(&spec.cwasm_path.to_string_lossy()));
        line.push_str(" -- %U");
        line
    };

    let mut out = String::new();
    out.push_str(&format!("{}\n", ownership_marker(&spec.app_id)));
    out.push_str("[Desktop Entry]\n");
    out.push_str("Type=Application\n");
    out.push_str("Version=1.0\n");
    out.push_str(&format!("Name={}\n", desktop_escape_value(&spec.name)));
    if let Some(summary) = &spec.summary
        && !summary.is_empty()
    {
        out.push_str(&format!("Comment={}\n", desktop_escape_value(summary)));
    }
    out.push_str(&format!("Exec={exec_line}\n"));
    if let Some(icon) = icon_value {
        out.push_str(&format!("Icon={}\n", desktop_escape_value(icon)));
    }
    if !spec.categories.is_empty() {
        out.push_str(&format!("Categories={};\n", spec.categories.join(";")));
    }
    if !spec.mime_types.is_empty() {
        out.push_str(&format!("MimeType={};\n", spec.mime_types.join(";")));
    }
    out.push_str(&format!(
        "StartupWMClass={}\n",
        desktop_escape_value(&spec.app_id)
    ));
    out.push_str("Terminal=false\n");
    out
}

pub struct LinuxIntegration {
    bin_dir: PathBuf,
    applications_dir: PathBuf,
    icons_dir: PathBuf,
    write: WriteFn,
}

impl LinuxIntegration {
    pub fn from_xdg() -> Result<Self> {
        Ok(Self::with_dirs(bin_dir()?, applications_dir()?, icons_dir()?))
    }

    pub fn with_dirs(bin_dir: PathBuf, applications_dir: PathBuf, icons_dir: PathBuf) -> Self {
        Self {
            bin_dir,
            applications_dir,
            icons_dir,
            write: write_file_atomic,
        }
    }

    pub fn planned_paths(&self, spec: &AppIntegrationSpec) -> (Option<PathBuf>, Option<PathBuf>, PathBuf) {
        let launcher = spec.command.as_ref().map(|cmd| self.bin_dir.join(cmd));
        let icon = spec.icon_src_path.as_ref().map(|icon_src| {
            let ext = icon_src
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.to_ascii_lowercase())
                .unwrap_or_else(|| "png".to_string());
            let size_dir = if ext == "svg" { "scalable" } else { "256x256" };
            self.icons_dir
                .join(size_dir)
                .join("apps")
                .join(format!("{}.{ext}", spec.app_id))
        });
        let desktop = self.applications_dir.join(format!("{}.desktop", spec.app_id));
        (launcher, icon, desktop)
    }

    pub fn plan_glue(
        &self,
        spec: &AppIntegrationSpec,
        existing: Option<&InstalledGlue>,
    ) -> Result<InstalledGlue> {
        let (launcher_dest, icon_dest, desktop_dest) = self.planned_paths(spec);
        let prior_launcher = existing.and_then(|g| {
            Some((
                g.launcher_path.as_deref()?,
                g.launcher_sha256.as_deref()?,
            ))
        });
        let prior_icon = existing.and_then(|g| {
            Some((g.icon_path.as_deref()?, g.icon_sha256.as_deref()?))
        });
        let prior_desktop = existing.and_then(|g| {
            Some((
                g.desktop_file.as_deref()?,
                g.desktop_sha256.as_deref()?,
            ))
        });

        // Validate ALL destination paths BEFORE planning/capturing/writing anything.
        if let Some(p) = &launcher_dest {
            check_dest_writable(p, &spec.app_id, "launcher", prior_launcher)?;
        }
        if let Some(p) = &icon_dest {
            check_dest_writable(p, &spec.app_id, "icon", prior_icon)?;
        }
        check_dest_writable(&desktop_dest, &spec.app_id, "desktop entry", prior_desktop)?;

        let mut glue = InstalledGlue {
            command: spec.command.clone(),
            ..Default::default()
        };

        if let Some(launcher_path) = launcher_dest {
            let script = format_launcher_script(spec);
            glue.launcher_sha256 = Some(sha256_hex(script.as_bytes()));
            glue.launcher_path = Some(launcher_path);
        }

        let mut icon_value: Option<String> = None;
        if let (Some(icon_src), Some(dest)) = (&spec.icon_src_path, icon_dest) {
            let icon_bytes = read_regular_bounded(icon_src, MAX_SINGLE_FILE_BYTES)?;
            icon_value = Some(dest.to_string_lossy().into_owned());
            glue.icon_sha256 = Some(sha256_hex(&icon_bytes));
            glue.icon_path = Some(dest);
        }

        let desktop_text = format_desktop_entry(
            spec,
            icon_value.as_deref(),
            glue.launcher_path.as_deref(),
        );
        glue.desktop_sha256 = Some(sha256_hex(desktop_text.as_bytes()));
        glue.desktop_file = Some(desktop_dest);

        Ok(glue)
    }

    pub fn install_with_rollback(
        &self,
        spec: &AppIntegrationSpec,
        existing: Option<&InstalledGlue>,
    ) -> Result<(InstalledGlue, GlueRollback)> {
        self.install_with_allowed_priors(spec, existing, None)
    }

    /// Reconcile OS glue during crash recovery. Allows overwriting destinations
    /// matching either `existing` (target/committed state) or `alt_prior`
    /// (previous/uncommitted state), and skips rewriting files that already have
    /// the exact target SHA-256.
    pub fn reconcile_for_recovery(
        &self,
        spec: &AppIntegrationSpec,
        expected_target: &InstalledGlue,
        alt_prior: Option<&InstalledGlue>,
    ) -> Result<InstalledGlue> {
        let (glue, _rb) =
            self.install_with_allowed_priors(spec, Some(expected_target), alt_prior)?;
        Ok(glue)
    }

    fn install_with_allowed_priors(
        &self,
        spec: &AppIntegrationSpec,
        existing: Option<&InstalledGlue>,
        alt_prior: Option<&InstalledGlue>,
    ) -> Result<(InstalledGlue, GlueRollback)> {
        let (launcher_dest, icon_dest, desktop_dest) = self.planned_paths(spec);

        let launcher_script = launcher_dest.as_ref().map(|_| format_launcher_script(spec));
        let launcher_sha = launcher_script.as_deref().map(|s| sha256_hex(s.as_bytes()));

        let icon_bytes = if let (Some(icon_src), Some(_)) = (&spec.icon_src_path, &icon_dest) {
            Some(read_regular_bounded(icon_src, MAX_SINGLE_FILE_BYTES)?)
        } else {
            None
        };
        let icon_sha = icon_bytes.as_deref().map(sha256_hex);
        let icon_value = icon_dest
            .as_ref()
            .filter(|_| icon_bytes.is_some())
            .map(|p| p.to_string_lossy().into_owned());

        let desktop_text = format_desktop_entry(
            spec,
            icon_value.as_deref(),
            launcher_dest.as_deref(),
        );
        let desktop_sha = sha256_hex(desktop_text.as_bytes());

        let prior_launcher = existing.and_then(|g| {
            Some((
                g.launcher_path.as_deref()?,
                g.launcher_sha256.as_deref()?,
            ))
        });
        let alt_launcher = alt_prior.and_then(|g| {
            Some((
                g.launcher_path.as_deref()?,
                g.launcher_sha256.as_deref()?,
            ))
        });
        let prior_icon = existing.and_then(|g| {
            Some((g.icon_path.as_deref()?, g.icon_sha256.as_deref()?))
        });
        let alt_icon = alt_prior.and_then(|g| {
            Some((g.icon_path.as_deref()?, g.icon_sha256.as_deref()?))
        });
        let prior_desktop = existing.and_then(|g| {
            Some((
                g.desktop_file.as_deref()?,
                g.desktop_sha256.as_deref()?,
            ))
        });
        let alt_desktop = alt_prior.and_then(|g| {
            Some((
                g.desktop_file.as_deref()?,
                g.desktop_sha256.as_deref()?,
            ))
        });

        let mut need_write_launcher = false;
        let mut need_write_icon = false;
        let mut need_write_desktop = false;
        let mut paths_to_capture = Vec::new();

        // Validate ALL destination paths for collisions, symlinks, and user modifications BEFORE writing ANY byte.
        if let (Some(p), Some(target_sha)) = (&launcher_dest, &launcher_sha) {
            if alt_prior.is_some() && matches_sha_if_regular(p, target_sha)? {
                // Already converged for recovery.
            } else {
                check_dest_writable_with_alt(p, &spec.app_id, "launcher", prior_launcher, alt_launcher)?;
                need_write_launcher = true;
                paths_to_capture.push(p.clone());
            }
        }
        if let (Some(p), Some(target_sha)) = (&icon_dest, &icon_sha) {
            if alt_prior.is_some() && matches_sha_if_regular(p, target_sha)? {
                // Already converged for recovery.
            } else {
                check_dest_writable_with_alt(p, &spec.app_id, "icon", prior_icon, alt_icon)?;
                need_write_icon = true;
                paths_to_capture.push(p.clone());
            }
        }
        if alt_prior.is_some() && matches_sha_if_regular(&desktop_dest, &desktop_sha)? {
            // Already converged for recovery.
        } else {
            check_dest_writable_with_alt(
                &desktop_dest,
                &spec.app_id,
                "desktop entry",
                prior_desktop,
                alt_desktop,
            )?;
            need_write_desktop = true;
            paths_to_capture.push(desktop_dest.clone());
        }

        let mut rollback = GlueRollback::capture_validated(paths_to_capture)?;
        rollback.write = self.write;

        let mut glue = InstalledGlue {
            command: spec.command.clone(),
            launcher_path: launcher_dest.clone(),
            launcher_sha256: launcher_sha,
            desktop_file: Some(desktop_dest.clone()),
            desktop_sha256: Some(desktop_sha),
            icon_path: icon_dest.clone(),
            icon_sha256: icon_sha,
            bundle_path: None,
            bundle_marker_sha256: None,
            launcher_config_path: None,
            launcher_config_sha256: None,
        };

        let write_res = (|| -> Result<()> {
            if need_write_launcher
                && let (Some(launcher_path), Some(script)) = (&launcher_dest, &launcher_script)
            {
                (self.write)(launcher_path, script.as_bytes(), Some(0o755))?;
                rollback.record_written(launcher_path.clone());
            }
            if need_write_icon
                && let (Some(dest), Some(bytes)) = (&icon_dest, &icon_bytes)
            {
                (self.write)(dest, bytes, Some(0o644))?;
                rollback.record_written(dest.clone());
            }
            if need_write_desktop {
                (self.write)(&desktop_dest, desktop_text.as_bytes(), Some(0o644))?;
                rollback.record_written(desktop_dest.clone());
            }
            Ok(())
        })();

        if let Err(e) = write_res {
            return Err(match rollback.rollback() {
                Ok(()) => e,
                Err(rollback_errors) => PkgError::GlueRollbackFailed {
                    cause: Box::new(e),
                    rollback_errors,
                },
            });
        }

        if glue.icon_sha256.is_none() {
            glue.icon_path = None;
        }
        Ok((glue, rollback))
    }
}

impl OsIntegration for LinuxIntegration {
    fn install_with_existing(
        &self,
        spec: &AppIntegrationSpec,
        existing: Option<&InstalledGlue>,
    ) -> Result<InstalledGlue> {
        let (glue, rollback) = self.install_with_rollback(spec, existing)?;
        rollback.commit();
        Ok(glue)
    }

    fn remove(&self, app_id: &str, glue: &InstalledGlue) -> Result<()> {
        if let Some(path) = &glue.launcher_path {
            remove_if_owned(
                path,
                app_id,
                "launcher",
                true,
                glue.launcher_sha256.as_deref(),
            )?;
        }
        if let Some(path) = &glue.desktop_file {
            remove_if_owned(
                path,
                app_id,
                "desktop entry",
                true,
                glue.desktop_sha256.as_deref(),
            )?;
        }
        if let Some(path) = &glue.icon_path {
            remove_if_owned(
                path,
                app_id,
                "icon",
                false,
                glue.icon_sha256.as_deref(),
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io;

    use super::*;
    use crate::os_integration::sh_quote;

    #[test]
    fn sh_quoting_escapes_single_quotes_and_spaces() {
        assert_eq!(sh_quote("/opt/my app/bin"), "'/opt/my app/bin'");
        assert_eq!(sh_quote("it's$(whoami)"), "'it'\\''s$(whoami)'");
    }

    #[test]
    fn linux_desktop_and_launcher_roundtrip_and_removal() {
        let dir = std::env::temp_dir().join(format!("zenith-osint-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let bin = dir.join("bin");
        let apps = dir.join("applications");
        let icons = dir.join("icons/hicolor");
        let src_icon = dir.join("icon.png");
        fs::create_dir_all(&dir).unwrap();
        fs::write(&src_icon, b"ICONBYTES").unwrap();

        let wasm_blake3 = "a".repeat(64);
        let spec = AppIntegrationSpec {
            app_id: "com.example.viewer".into(),
            name: "Viewer 100%".into(),
            summary: Some("Line1\nLine2".into()),
            version: "1.2.3".into(),
            command: Some("viewer".into()),
            categories: vec!["Graphics".into(), "Utility".into()],
            mime_types: vec!["image/png".into()],
            extensions: vec!["png".into()],
            icon_src_path: Some(src_icon),
            zenith_host_bin: PathBuf::from("/tmp/dir'with space/zenith-host"),
            cwasm_path: PathBuf::from("/tmp/cache/abc.cwasm"),
            wasm_blake3: wasm_blake3.clone(),
            world: "desktop".into(),
            profile: "scoped".into(),
            worker_memory_mib: 128,
            clipboard: false,
            workers: false,
        };

        let integration = LinuxIntegration::with_dirs(bin.clone(), apps.clone(), icons.clone());
        let glue = integration.install(&spec).unwrap();

        let launcher = glue.launcher_path.as_ref().unwrap();
        let launcher_text = fs::read_to_string(launcher).unwrap();
        assert!(launcher_text.starts_with("#!/bin/sh\n"));
        assert!(launcher_text.contains("# Managed by zenith (com.example.viewer)\n"));
        assert!(launcher_text.contains("'/tmp/dir'\\''with space/zenith-host'"));
        assert!(launcher_text.contains("--app-id 'com.example.viewer'"));
        assert!(launcher_text.contains("--profile 'scoped'"));
        assert!(launcher_text.contains("--worker-hard-cap-mib '128'"));
        assert!(launcher_text.contains("--expect-world 'desktop'"));
        assert!(launcher_text.contains(&format!("--expect-wasm-blake3 '{wasm_blake3}'")));
        assert!(launcher_text.contains("--no-clipboard"));
        assert!(launcher_text.contains("--no-workers"));
        assert!(launcher_text.contains("-- \"$@\""));
        assert_eq!(glue.launcher_sha256.as_deref(), Some(sha256_hex(launcher_text.as_bytes()).as_str()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(launcher).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755);
        }

        let desktop = glue.desktop_file.as_ref().unwrap();
        let desktop_text = fs::read_to_string(desktop).unwrap();
        assert!(desktop_text.starts_with("# Managed by zenith (com.example.viewer)\n[Desktop Entry]\n"));
        assert!(desktop_text.contains("Name=Viewer 100%\n"));
        assert!(desktop_text.contains("Comment=Line1\\nLine2\n"));
        assert!(desktop_text.contains("Categories=Graphics;Utility;\n"));
        assert!(desktop_text.contains("MimeType=image/png;\n"));
        assert!(desktop_text.contains("StartupWMClass=com.example.viewer\n"));
        assert!(desktop_text.contains("Icon="));
        assert!(glue.icon_path.as_ref().unwrap().exists());
        assert_eq!(glue.desktop_sha256.as_deref(), Some(sha256_hex(desktop_text.as_bytes()).as_str()));
        assert_eq!(glue.icon_sha256.as_deref(), Some(sha256_hex(b"ICONBYTES").as_str()));

        // Re-install by same app with existing glue succeeds
        let glue2 = integration.install_with_existing(&spec, Some(&glue)).unwrap();
        assert_eq!(glue2, glue);

        integration.remove(&spec.app_id, &glue).unwrap();
        assert!(!launcher.exists());
        assert!(!desktop.exists());
        assert!(!glue.icon_path.as_ref().unwrap().exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ownership_collision_refusal_and_user_modified_preservation() {
        let dir = std::env::temp_dir().join(format!("zenith-osint-own-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let bin = dir.join("bin");
        let apps = dir.join("applications");
        let icons = dir.join("icons/hicolor");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(&apps).unwrap();
        fs::create_dir_all(&icons).unwrap();
        let src_icon = dir.join("icon.png");
        fs::write(&src_icon, b"NEWICON").unwrap();

        let integration = LinuxIntegration::with_dirs(bin.clone(), apps.clone(), icons.clone());
        let base_spec = AppIntegrationSpec {
            app_id: "com.example.app1".into(),
            name: "App 1".into(),
            summary: None,
            version: "1.0.0".into(),
            command: Some("shared-cmd".into()),
            categories: vec![],
            mime_types: vec![],
            extensions: vec![],
            icon_src_path: Some(src_icon),
            zenith_host_bin: PathBuf::from("/usr/bin/zenith-host"),
            cwasm_path: PathBuf::from("/tmp/app1.cwasm"),
            wasm_blake3: "b".repeat(64),
            world: "desktop-with-workers".into(),
            profile: "scoped".into(),
            worker_memory_mib: 128,
            clipboard: true,
            workers: true,
        };

        // 1. Refuse overwriting unrelated user launcher script
        let user_launcher = bin.join("shared-cmd");
        fs::write(&user_launcher, b"#!/bin/sh\necho user script\n").unwrap();
        assert!(integration.install(&base_spec).is_err());
        assert_eq!(fs::read_to_string(&user_launcher).unwrap(), "#!/bin/sh\necho user script\n");

        // 2. Refuse overwriting another Zenith app's launcher
        fs::write(
            &user_launcher,
            "#!/bin/sh\n# Managed by zenith (com.other.app)\nexec /bin/true\n",
        )
        .unwrap();
        assert!(integration.install(&base_spec).is_err());
        assert!(fs::read_to_string(&user_launcher).unwrap().contains("com.other.app"));

        // 3. Refuse symlink at launcher destination
        fs::remove_file(&user_launcher).unwrap();
        #[cfg(unix)]
        {
            let target = dir.join("target-script");
            fs::write(&target, b"#!/bin/sh\n# Managed by zenith (com.example.app1)\n").unwrap();
            std::os::unix::fs::symlink(&target, &user_launcher).unwrap();
            assert!(integration.install(&base_spec).is_err());
            fs::remove_file(&user_launcher).unwrap();
        }

        // 4. Clean install succeeds
        let glue = integration.install(&base_spec).unwrap();
        assert!(user_launcher.exists());

        // 5. Refuse overwriting existing icon without matching recorded sha256
        let mut spec_no_existing = base_spec.clone();
        spec_no_existing.name = "App 1 v2".into();
        assert!(integration.install_with_existing(&spec_no_existing, None).is_err());

        // 6. User modifies launcher (even keeping marker) and replaces icon -> remove leaves both untouched!
        let modified_launcher = format!("{}\n# user edit\n", fs::read_to_string(&user_launcher).unwrap());
        fs::write(&user_launcher, &modified_launcher).unwrap();
        let icon_path = glue.icon_path.as_ref().unwrap();
        fs::write(icon_path, b"USERICON").unwrap();

        integration.remove(&base_spec.app_id, &glue).unwrap();
        assert_eq!(fs::read_to_string(&user_launcher).unwrap(), modified_launcher);
        assert_eq!(fs::read(icon_path).unwrap(), b"USERICON");
        // Unmodified desktop entry WAS removed
        assert!(!glue.desktop_file.as_ref().unwrap().exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn update_refuses_user_edited_launcher_and_desktop_even_with_marker() {
        let dir = std::env::temp_dir().join(format!("zenith-osint-f04-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let bin = dir.join("bin");
        let apps = dir.join("applications");
        let icons = dir.join("icons/hicolor");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(&apps).unwrap();
        fs::create_dir_all(&icons).unwrap();

        let integration = LinuxIntegration::with_dirs(bin.clone(), apps.clone(), icons.clone());
        let spec = AppIntegrationSpec {
            app_id: "com.example.f04".into(),
            name: "F04 App".into(),
            summary: None,
            version: "1.0.0".into(),
            command: Some("f04-cmd".into()),
            categories: vec![],
            mime_types: vec![],
            extensions: vec![],
            icon_src_path: None,
            zenith_host_bin: PathBuf::from("/usr/bin/zenith-host"),
            cwasm_path: PathBuf::from("/tmp/f04.cwasm"),
            wasm_blake3: "d".repeat(64),
            world: "desktop".into(),
            profile: "strict".into(),
            worker_memory_mib: 64,
            clipboard: false,
            workers: false,
        };

        // Untracked pre-existing launcher containing matching marker MUST be refused.
        let launcher_path = bin.join("f04-cmd");
        let pre_existing = "#!/bin/sh\n# Managed by zenith (com.example.f04)\necho mine\n";
        fs::write(&launcher_path, pre_existing).unwrap();
        assert!(integration.install(&spec).is_err());
        assert_eq!(fs::read_to_string(&launcher_path).unwrap(), pre_existing);
        fs::remove_file(&launcher_path).unwrap();

        // Clean initial install succeeds.
        let glue = integration.install(&spec).unwrap();
        let desktop_path = glue.desktop_file.as_ref().unwrap().clone();

        // Edit tracked launcher while keeping `# Managed by zenith (com.example.f04)` intact.
        let orig_launcher = fs::read_to_string(&launcher_path).unwrap();
        let edited_launcher = format!("{orig_launcher}# user custom env\n");
        fs::write(&launcher_path, &edited_launcher).unwrap();

        let mut v2 = spec.clone();
        v2.version = "2.0.0".into();
        let err = integration.install_with_existing(&v2, Some(&glue)).unwrap_err();
        assert!(
            err.to_string().contains("user-modified"),
            "expected user-modified error, got: {err}"
        );
        assert_eq!(fs::read_to_string(&launcher_path).unwrap(), edited_launcher);

        // Restore launcher, now edit tracked `.desktop` while keeping marker intact.
        fs::write(&launcher_path, &orig_launcher).unwrap();
        let orig_desktop = fs::read_to_string(&desktop_path).unwrap();
        let edited_desktop = format!("{orig_desktop}# user desktop note\n");
        fs::write(&desktop_path, &edited_desktop).unwrap();

        let err2 = integration.install_with_existing(&v2, Some(&glue)).unwrap_err();
        assert!(
            err2.to_string().contains("user-modified"),
            "expected user-modified error, got: {err2}"
        );
        assert_eq!(fs::read_to_string(&desktop_path).unwrap(), edited_desktop);
        // Launcher must also NOT have been modified since validation runs before any write.
        assert_eq!(fs::read_to_string(&launcher_path).unwrap(), orig_launcher);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_glue_rollback_is_a_typed_error() {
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

        let dir = std::env::temp_dir().join(format!("zenith-osint-dbl-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut integration =
            LinuxIntegration::with_dirs(dir.join("bin"), dir.join("applications"), dir.join("icons"));
        let v1 = AppIntegrationSpec {
            app_id: "com.example.dbl".into(),
            name: "Double".into(),
            summary: None,
            version: "1.0.0".into(),
            command: Some("dbl".into()),
            categories: vec![],
            mime_types: vec![],
            extensions: vec![],
            icon_src_path: None,
            zenith_host_bin: PathBuf::from("/usr/bin/zenith-host"),
            cwasm_path: PathBuf::from("/tmp/v1.cwasm"),
            wasm_blake3: "e".repeat(64),
            world: "desktop".into(),
            profile: "strict".into(),
            worker_memory_mib: 64,
            clipboard: false,
            workers: false,
        };
        let glue1 = integration.install(&v1).unwrap();
        let mut v2 = v1.clone();
        v2.name = "Double 2".into();
        v2.cwasm_path = PathBuf::from("/tmp/v2.cwasm");
        let glue2 = integration.plan_glue(&v2, Some(&glue1)).unwrap();
        integration.write = limited;

        // The launcher is written, the desktop entry is not, and neither is the
        // restored launcher.
        WRITES_LEFT.set(1);
        let err = integration.install_with_rollback(&v2, Some(&glue1)).unwrap_err();
        assert!(
            matches!(&err, PkgError::GlueRollbackFailed { rollback_errors, .. } if rollback_errors.len() == 1),
            "{err:?}"
        );
        assert!(err.to_string().contains("simulated disk failure"));

        // Recovery from exactly that state converges back to v1.
        WRITES_LEFT.set(u32::MAX);
        integration.reconcile_for_recovery(&v1, &glue1, Some(&glue2)).unwrap();
        for (path, sha) in [
            (&glue1.launcher_path, &glue1.launcher_sha256),
            (&glue1.desktop_file, &glue1.desktop_sha256),
        ] {
            assert!(matches_sha_if_regular(path.as_ref().unwrap(), sha.as_ref().unwrap()).unwrap());
        }

        // A successful internal rollback stays an ordinary error.
        fs::remove_file(glue1.launcher_path.as_ref().unwrap()).unwrap();
        WRITES_LEFT.set(1);
        let err = integration.install_with_rollback(&v2, Some(&glue1)).unwrap_err();
        assert!(!matches!(err, PkgError::GlueRollbackFailed { .. }), "{err:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn glue_rollback_never_removes_rejected_symlink_or_unwritten_path() {
        let dir = std::env::temp_dir().join(format!("zenith-osint-f05-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let bin = dir.join("bin");
        let apps = dir.join("applications");
        let icons = dir.join("icons/hicolor");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(&apps).unwrap();
        fs::create_dir_all(&icons).unwrap();

        let target = dir.join("real-script");
        fs::write(&target, b"keep-me").unwrap();
        let symlink_path = bin.join("f05-cmd");
        std::os::unix::fs::symlink(&target, &symlink_path).unwrap();

        // capture_validated MUST reject symlink rather than treating it as Absent.
        assert!(GlueRollback::capture_validated(vec![symlink_path.clone()]).is_err());

        let integration = LinuxIntegration::with_dirs(bin.clone(), apps.clone(), icons.clone());
        let spec = AppIntegrationSpec {
            app_id: "com.example.f05".into(),
            name: "F05 App".into(),
            summary: None,
            version: "1.0.0".into(),
            command: Some("f05-cmd".into()),
            categories: vec![],
            mime_types: vec![],
            extensions: vec![],
            icon_src_path: None,
            zenith_host_bin: PathBuf::from("/usr/bin/zenith-host"),
            cwasm_path: PathBuf::from("/tmp/f05.cwasm"),
            wasm_blake3: "e".repeat(64),
            world: "desktop".into(),
            profile: "strict".into(),
            worker_memory_mib: 64,
            clipboard: false,
            workers: false,
        };
        assert!(integration.install_with_rollback(&spec, None).is_err());
        assert!(fs::symlink_metadata(&symlink_path).unwrap().file_type().is_symlink());
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep-me");
        assert!(!apps.join("com.example.f05.desktop").exists());

        // Rollback on an unwritten absent path does nothing.
        let absent = dir.join("untouched");
        let rb = GlueRollback::capture_validated(vec![absent.clone()]).unwrap();
        assert!(rb.rollback().is_ok());

        let _ = fs::remove_dir_all(&dir);
    }
}
