use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use zenith_keystore::fsutil::is_windows_reserved_device_name;

use crate::{PkgError, Result};

pub const MANIFEST_SCHEMA_V1: u32 = 1;
pub const HOST_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MIN_WORKER_MEMORY_MIB: u32 = 16;
pub const MAX_WORKER_MEMORY_MIB: u32 = 512;
pub const DEFAULT_WORKER_MEMORY_MIB: u32 = 128;

fn default_world() -> String {
    "desktop-with-workers".to_string()
}

fn default_worker_memory_mib() -> u32 {
    DEFAULT_WORKER_MEMORY_MIB
}

fn default_profile() -> String {
    "scoped".to_string()
}

fn default_true() -> bool {
    true
}

fn default_network() -> String {
    "none".to_string()
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema: u32,
    pub app: AppSection,
    #[serde(default)]
    pub runtime: RuntimeSection,
    #[serde(default)]
    pub integration: IntegrationSection,
    #[serde(default)]
    pub capabilities: CapabilitiesSection,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AppSection {
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub icon: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RuntimeSection {
    #[serde(default = "default_world")]
    pub world: String,
    #[serde(default)]
    pub min_host: Option<String>,
    #[serde(default = "default_worker_memory_mib")]
    pub worker_memory_mib: u32,
}

impl Default for RuntimeSection {
    fn default() -> Self {
        Self {
            world: default_world(),
            min_host: None,
            worker_memory_mib: default_worker_memory_mib(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IntegrationSection {
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub categories: Vec<String>,
    #[serde(default)]
    pub mime_types: Vec<String>,
    #[serde(default)]
    pub extensions: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CapabilitiesSection {
    #[serde(default = "default_profile")]
    pub profile: String,
    #[serde(default = "default_true")]
    pub gpu: bool,
    #[serde(default = "default_network")]
    pub network: String,
    #[serde(default = "default_true")]
    pub clipboard: bool,
    #[serde(default = "default_true")]
    pub workers: bool,
}

impl Default for CapabilitiesSection {
    fn default() -> Self {
        Self {
            profile: default_profile(),
            gpu: true,
            network: default_network(),
            clipboard: true,
            workers: true,
        }
    }
}

impl Manifest {
    pub fn from_toml_str(src: &str) -> Result<Self> {
        let manifest: Self =
            toml::from_str(src).map_err(|e| PkgError::InvalidManifest(format!("TOML parse error: {e}")))?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema != MANIFEST_SCHEMA_V1 {
            return Err(PkgError::InvalidManifest(format!(
                "unsupported manifest schema `{}` (expected {MANIFEST_SCHEMA_V1})",
                self.schema
            )));
        }

        validate_app_id(&self.app.id)?;
        validate_display_text("app.name", &self.app.name, 128, false)?;
        validate_version(&self.app.version)?;

        if let Some(summary) = &self.app.summary {
            validate_display_text("app.summary", summary, 512, true)?;
        }
        if let Some(icon) = &self.app.icon {
            validate_icon_path(icon)?;
        }

        match self.runtime.world.as_str() {
            "desktop" | "desktop-with-workers" => {}
            other => {
                return Err(PkgError::InvalidManifest(format!(
                    "invalid runtime.world `{other}` (expected `desktop` or `desktop-with-workers`)"
                )));
            }
        }

        if let Some(min_host) = &self.runtime.min_host {
            let req = parse_semver(min_host)?;
            let host = parse_semver(HOST_VERSION)?;
            if host < req {
                return Err(PkgError::InvalidManifest(format!(
                    "app requires host >= {min_host}, but this host is {HOST_VERSION}"
                )));
            }
        }

        if !(MIN_WORKER_MEMORY_MIB..=MAX_WORKER_MEMORY_MIB).contains(&self.runtime.worker_memory_mib)
        {
            return Err(PkgError::InvalidManifest(format!(
                "runtime.worker_memory_mib `{}` out of range ({MIN_WORKER_MEMORY_MIB}..={MAX_WORKER_MEMORY_MIB})",
                self.runtime.worker_memory_mib
            )));
        }

        if let Some(command) = &self.integration.command {
            validate_command(command)?;
        }
        for cat in &self.integration.categories {
            validate_category(cat)?;
        }
        for mime in &self.integration.mime_types {
            validate_mime_type(mime)?;
        }
        for ext in &self.integration.extensions {
            validate_extension(ext)?;
        }

        match self.capabilities.profile.as_str() {
            "scoped" | "strict" | "host" => {}
            other => {
                return Err(PkgError::InvalidManifest(format!(
                    "invalid capabilities.profile `{other}` (expected `scoped`, `strict`, or `host`)"
                )));
            }
        }

        if !self.capabilities.gpu {
            return Err(PkgError::InvalidManifest(
                "capabilities.gpu = false is not supported in zenith:desktop@0.1.0 (desktop apps require GPU presentation)"
                    .into(),
            ));
        }

        if self.capabilities.network != "none" {
            return Err(PkgError::InvalidManifest(format!(
                "invalid capabilities.network `{}` (only `none` is allowed in v1)",
                self.capabilities.network
            )));
        }

        Ok(())
    }

    /// Rules on top of [`Self::validate`] for a bundle that is packed or installed now.
    /// Kept apart from it because rollback and recovery parse the manifests of installed
    /// versions again, and those may be older than these rules.
    pub fn validate_new_bundle(&self) -> Result<()> {
        let Some(command) = &self.integration.command else {
            return Ok(());
        };
        if command.ends_with('.') {
            return Err(PkgError::InvalidManifest(format!(
                "integration.command `{command}` must not end with `.`"
            )));
        }
        if is_windows_reserved_device_name(command) {
            return Err(PkgError::InvalidManifest(format!(
                "integration.command `{command}` is a Windows reserved device name"
            )));
        }
        Ok(())
    }

    pub fn validate_against_assets(&self, archive_paths: &BTreeSet<String>) -> Result<()> {
        if let Some(icon) = &self.app.icon
            && !archive_paths.contains(icon)
        {
            return Err(PkgError::InvalidManifest(format!(
                "app.icon `{icon}` does not exist in archive"
            )));
        }
        Ok(())
    }
}

pub fn validate_app_id(id: &str) -> Result<()> {
    if id.is_empty() || id.len() > 128 {
        return Err(PkgError::InvalidManifest(
            "app.id must be 1..=128 characters".into(),
        ));
    }
    let segments: Vec<&str> = id.split('.').collect();
    if segments.len() < 2 {
        return Err(PkgError::InvalidManifest(format!(
            "app.id `{id}` must be reverse-DNS with at least 2 dot-separated segments"
        )));
    }
    for seg in segments {
        let mut chars = seg.chars();
        match chars.next() {
            Some(c) if c.is_ascii_alphanumeric() => {}
            _ => {
                return Err(PkgError::InvalidManifest(format!(
                    "app.id segment `{seg}` must start with an ASCII letter or digit"
                )));
            }
        }
        if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
            return Err(PkgError::InvalidManifest(format!(
                "app.id segment `{seg}` contains invalid characters"
            )));
        }
    }
    Ok(())
}

pub fn validate_version(version: &str) -> Result<()> {
    if version.is_empty() || version.len() > 64 {
        return Err(PkgError::InvalidManifest(
            "app.version must be 1..=64 characters".into(),
        ));
    }
    // Ignoring case, because the file systems of macOS and Windows usually do.
    if ["current", "previous", "state.toml", "tx.toml", ".lock"]
        .iter()
        .any(|name| version.eq_ignore_ascii_case(name))
    {
        return Err(PkgError::InvalidManifest(format!(
            "app.version `{version}` is a reserved internal name"
        )));
    }
    // Windows drops trailing periods, so `1.0.` would share a directory with `1.0`.
    if version.starts_with('.') || version.ends_with('.') || version.contains("..") {
        return Err(PkgError::InvalidManifest(format!(
            "app.version `{version}` cannot start or end with `.` or contain `..`"
        )));
    }
    if !version
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
    {
        return Err(PkgError::InvalidManifest(format!(
            "app.version `{version}` contains invalid characters"
        )));
    }
    Ok(())
}

fn validate_display_text(field: &str, value: &str, max_len: usize, allow_empty: bool) -> Result<()> {
    if !allow_empty && value.trim().is_empty() {
        return Err(PkgError::InvalidManifest(format!(
            "{field} must not be empty"
        )));
    }
    if value.len() > max_len {
        return Err(PkgError::InvalidManifest(format!(
            "{field} exceeds {max_len} bytes"
        )));
    }
    if value.chars().any(|c| c.is_control()) {
        return Err(PkgError::InvalidManifest(format!(
            "{field} must not contain control characters or newlines"
        )));
    }
    Ok(())
}

pub fn validate_icon_path(icon: &str) -> Result<()> {
    if icon.is_empty()
        || !icon.starts_with("assets/")
        || icon.ends_with('/')
        || icon.contains('\\')
        || icon.contains('\0')
        || icon.chars().any(|c| c.is_control())
    {
        return Err(PkgError::InvalidManifest(format!(
            "app.icon `{icon}` must be a normalized relative path strictly inside `assets/`"
        )));
    }
    let rest = &icon["assets/".len()..];
    if rest.is_empty() {
        return Err(PkgError::InvalidManifest(format!(
            "app.icon `{icon}` must reference a file inside `assets/`"
        )));
    }
    for seg in icon.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.contains(':') {
            return Err(PkgError::InvalidManifest(format!(
                "app.icon `{icon}` contains forbidden path component `{seg}`"
            )));
        }
    }
    let lower = icon.to_ascii_lowercase();
    if lower.ends_with(".cwasm") || lower.ends_with(".cwasm.meta") {
        return Err(PkgError::InvalidManifest(format!(
            "app.icon `{icon}` must not reference a .cwasm artifact"
        )));
    }
    Ok(())
}

pub fn validate_command(command: &str) -> Result<()> {
    if command.is_empty() || command.len() > 64 {
        return Err(PkgError::InvalidManifest(
            "integration.command must be 1..=64 characters".into(),
        ));
    }
    if command.contains("..") {
        return Err(PkgError::InvalidManifest(format!(
            "integration.command `{command}` must not contain `..`"
        )));
    }
    let mut bytes = command.bytes();
    match bytes.next() {
        Some(b) if b.is_ascii_lowercase() || b.is_ascii_digit() => {}
        _ => {
            return Err(PkgError::InvalidManifest(format!(
                "integration.command `{command}` must start with [a-z0-9]"
            )));
        }
    }
    if !bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(PkgError::InvalidManifest(format!(
            "integration.command `{command}` contains invalid characters"
        )));
    }
    Ok(())
}

fn validate_category(cat: &str) -> Result<()> {
    if cat.is_empty() || cat.len() > 64 {
        return Err(PkgError::InvalidManifest(format!(
            "invalid desktop category `{cat}`"
        )));
    }
    let mut bytes = cat.bytes();
    match bytes.next() {
        Some(b) if b.is_ascii_alphanumeric() => {}
        _ => {
            return Err(PkgError::InvalidManifest(format!(
                "invalid desktop category `{cat}`"
            )));
        }
    }
    if !bytes.all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err(PkgError::InvalidManifest(format!(
            "invalid desktop category `{cat}`"
        )));
    }
    Ok(())
}

fn validate_mime_type(mime: &str) -> Result<()> {
    let (ty, sub) = mime.split_once('/').ok_or_else(|| {
        PkgError::InvalidManifest(format!("invalid MIME type `{mime}` (expected type/subtype)"))
    })?;
    if ty.is_empty() || sub.is_empty() || sub.contains('/') {
        return Err(PkgError::InvalidManifest(format!(
            "invalid MIME type `{mime}` (expected type/subtype)"
        )));
    }
    let ok_byte = |b: u8| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#' | b'$' | b'&' | b'^' | b'_' | b'.' | b'+' | b'-'
            )
    };
    if !ty.bytes().all(ok_byte) || !sub.bytes().all(ok_byte) {
        return Err(PkgError::InvalidManifest(format!(
            "invalid MIME type `{mime}`"
        )));
    }
    Ok(())
}

fn validate_extension(ext: &str) -> Result<()> {
    if ext.is_empty() || ext.len() > 32 || ext.starts_with('.') || ext.contains("..") {
        return Err(PkgError::InvalidManifest(format!(
            "invalid file extension `{ext}` (must be bare extension without leading dot)"
        )));
    }
    let mut bytes = ext.bytes();
    match bytes.next() {
        Some(b) if b.is_ascii_alphanumeric() => {}
        _ => {
            return Err(PkgError::InvalidManifest(format!(
                "invalid file extension `{ext}`"
            )));
        }
    }
    if !bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-')) {
        return Err(PkgError::InvalidManifest(format!(
            "invalid file extension `{ext}`"
        )));
    }
    Ok(())
}

fn parse_semver(s: &str) -> Result<(u64, u64, u64)> {
    let mut parts = s.split('.');
    let major = parts
        .next()
        .ok_or_else(|| PkgError::InvalidManifest(format!("invalid semver `{s}`")))?;
    let minor = parts
        .next()
        .ok_or_else(|| PkgError::InvalidManifest(format!("invalid semver `{s}`")))?;
    let patch = parts
        .next()
        .ok_or_else(|| PkgError::InvalidManifest(format!("invalid semver `{s}`")))?;
    if parts.next().is_some() {
        return Err(PkgError::InvalidManifest(format!("invalid semver `{s}`")));
    }
    let parse_num = |p: &str| -> Result<u64> {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return Err(PkgError::InvalidManifest(format!("invalid semver `{s}`")));
        }
        p.parse::<u64>()
            .map_err(|_| PkgError::InvalidManifest(format!("invalid semver `{s}`")))
    };
    Ok((parse_num(major)?, parse_num(minor)?, parse_num(patch)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_toml() -> &'static str {
        r#"
schema = 1

[app]
id = "com.example.demo"
name = "Demo App"
version = "1.0.0"
summary = "A sample Zenith app"
icon = "assets/icon.png"

[runtime]
world = "desktop-with-workers"
min_host = "0.1.0"
worker_memory_mib = 128

[integration]
command = "demo-app"
categories = ["Utility", "Graphics"]
mime_types = ["application/x-demo"]
extensions = ["demo"]

[capabilities]
profile = "scoped"
gpu = true
network = "none"
clipboard = true
workers = true
"#
    }

    #[test]
    fn valid_manifest_parses() {
        let m = Manifest::from_toml_str(valid_toml()).unwrap();
        assert_eq!(m.app.id, "com.example.demo");
        assert_eq!(m.runtime.worker_memory_mib, 128);
        assert_eq!(m.capabilities.profile, "scoped");

        let mut assets = BTreeSet::new();
        assets.insert("assets/icon.png".to_string());
        m.validate_against_assets(&assets).unwrap();

        assets.clear();
        assert!(m.validate_against_assets(&assets).is_err());
    }

    #[test]
    fn minimal_manifest_defaults() {
        let src = r#"
schema = 1
[app]
id = "org.zenith.min"
name = "Minimal"
version = "0.1.0"
"#;
        let m = Manifest::from_toml_str(src).unwrap();
        assert_eq!(m.runtime.world, "desktop-with-workers");
        assert_eq!(m.runtime.worker_memory_mib, 128);
        assert_eq!(m.capabilities.profile, "scoped");
        assert!(m.capabilities.gpu);
        assert_eq!(m.capabilities.network, "none");
        assert!(m.capabilities.clipboard);
        assert!(m.capabilities.workers);
    }

    #[test]
    fn reject_invalid_fields() {
        // Unknown field
        assert!(Manifest::from_toml_str(&format!("{}\nextra = 1\n", valid_toml())).is_err());
        // Bad schema
        assert!(Manifest::from_toml_str(&valid_toml().replace("schema = 1", "schema = 2")).is_err());
        // Bad id (single segment, leading dash, space)
        assert!(Manifest::from_toml_str(&valid_toml().replace("com.example.demo", "demo")).is_err());
        assert!(Manifest::from_toml_str(&valid_toml().replace("com.example.demo", "-a.b")).is_err());
        assert!(Manifest::from_toml_str(&valid_toml().replace("com.example.demo", "a.b c")).is_err());
        // Bad version (including reserved internal names)
        assert!(Manifest::from_toml_str(&valid_toml().replace("1.0.0", ".hidden")).is_err());
        assert!(Manifest::from_toml_str(&valid_toml().replace("1.0.0", ".lock")).is_err());
        assert!(Manifest::from_toml_str(&valid_toml().replace("1.0.0", "current")).is_err());
        assert!(Manifest::from_toml_str(&valid_toml().replace("1.0.0", "previous")).is_err());
        assert!(Manifest::from_toml_str(&valid_toml().replace("1.0.0", "state.toml")).is_err());
        for reserved in ["tx.toml", "CURRENT", "Previous", "STATE.TOML", "Tx.Toml", ".LOCK"] {
            let err = validate_version(reserved).unwrap_err().to_string();
            assert!(err.contains("reserved internal name"), "{err}");
        }
        validate_version("currently").unwrap();
        for bad in ["1.0.", "current.", "."] {
            let err = validate_version(bad).unwrap_err().to_string();
            assert!(err.contains("cannot start or end with"), "{err}");
        }
        assert!(Manifest::from_toml_str(&valid_toml().replace("1.0.0", "1..0")).is_err());
        assert!(Manifest::from_toml_str(&valid_toml().replace("1.0.0", "1/0")).is_err());
        // Bad name control char
        assert!(Manifest::from_toml_str(&valid_toml().replace("Demo App", r"Demo\nApp")).is_err());
        // Bad icon escaping assets/
        assert!(Manifest::from_toml_str(&valid_toml().replace("assets/icon.png", "icon.png")).is_err());
        assert!(Manifest::from_toml_str(&valid_toml().replace("assets/icon.png", "assets/../app.wasm")).is_err());
        assert!(Manifest::from_toml_str(&valid_toml().replace("assets/icon.png", "assets/a\\b.png")).is_err());
        // Bad worker_memory_mib
        assert!(Manifest::from_toml_str(&valid_toml().replace("worker_memory_mib = 128", "worker_memory_mib = 15")).is_err());
        assert!(Manifest::from_toml_str(&valid_toml().replace("worker_memory_mib = 128", "worker_memory_mib = 513")).is_err());
        // Bad min_host
        assert!(Manifest::from_toml_str(&valid_toml().replace("min_host = \"0.1.0\"", "min_host = \"0.2.0\"")).is_err());
        // Bad command
        assert!(Manifest::from_toml_str(&valid_toml().replace("command = \"demo-app\"", "command = \"Demo\"")).is_err());
        assert!(Manifest::from_toml_str(&valid_toml().replace("command = \"demo-app\"", "command = \"../bin\"")).is_err());
        assert!(validate_command("foo ").is_err());
        // Refused in new bundles, but installed versions that have them must still parse.
        let with_command = |cmd: &str| {
            Manifest::from_toml_str(&valid_toml().replace("command = \"demo-app\"", &format!("command = \"{cmd}\""))).unwrap()
        };
        for bad_cmd in ["foo.", "con", "nul", "aux", "prn", "com1", "lpt9", "con.app", "com3.tool"] {
            assert!(with_command(bad_cmd).validate_new_bundle().is_err(), "command `{bad_cmd}` must be rejected");
        }
        for ok_cmd in ["console", "null", "com0", "com10", "my.con"] {
            assert!(with_command(ok_cmd).validate_new_bundle().is_ok(), "command `{ok_cmd}` should be allowed");
        }
        // Bad profile
        assert!(Manifest::from_toml_str(&valid_toml().replace("profile = \"scoped\"", "profile = \"root\"")).is_err());
        // Unsupported gpu = false
        assert!(Manifest::from_toml_str(&valid_toml().replace("gpu = true", "gpu = false")).is_err());
        // Bad network
        assert!(Manifest::from_toml_str(&valid_toml().replace("network = \"none\"", "network = \"full\"")).is_err());
        // Bad mime type & extension
        assert!(Manifest::from_toml_str(&valid_toml().replace("application/x-demo", "notamime")).is_err());
        assert!(Manifest::from_toml_str(&valid_toml().replace("extensions = [\"demo\"]", "extensions = [\".demo\"]")).is_err());
    }
}
