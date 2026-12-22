use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::paths::{app_state_path, tx_journal_path, write_file_atomic};
use crate::{PkgError, Result};

/// Per-version provenance record so rollback preserves each artifact's actual
/// signer identity, hashes, and capabilities.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VersionRecord {
    pub version: String,
    pub manifest_sha256: String,
    pub wasm_blake3: String,
    pub cwasm_path: String,
    #[serde(default)]
    pub publisher_pubkey: Option<String>,
    #[serde(default)]
    pub publisher_fingerprint: Option<String>,
    #[serde(default)]
    pub unsigned: bool,
    #[serde(default)]
    pub profile: String,
    #[serde(default)]
    pub worker_memory_mib: u32,
    #[serde(default)]
    pub world: String,
    #[serde(default)]
    pub network: String,
    #[serde(default)]
    pub gpu: bool,
    #[serde(default)]
    pub clipboard: bool,
    #[serde(default)]
    pub workers: bool,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub icon: Option<String>,
}

/// Persisted per-app state stored at `data_dir()/apps/<app-id>/state.toml`.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AppState {
    pub app_id: String,
    /// Unique ID of the transaction that wrote this state. Recovery compares it with
    /// the journal to tell whether that transaction reached its commit point.
    #[serde(default)]
    pub tx_id: Option<String>,
    #[serde(default)]
    pub trusted_publisher_pubkey: Option<String>,
    #[serde(default)]
    pub trusted_publisher_fingerprint: Option<String>,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub launcher_path: Option<String>,
    #[serde(default)]
    pub launcher_sha256: Option<String>,
    #[serde(default)]
    pub desktop_file: Option<String>,
    #[serde(default)]
    pub desktop_sha256: Option<String>,
    #[serde(default)]
    pub icon_path: Option<String>,
    #[serde(default)]
    pub icon_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_marker_sha256: Option<String>,
    /// Arguments file of a hard-linked Windows launcher.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launcher_config_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launcher_config_sha256: Option<String>,
    pub current: VersionRecord,
    #[serde(default)]
    pub previous: Option<VersionRecord>,
}

impl AppState {
    pub fn load(app_id: &str) -> Result<Self> {
        Self::load_checked(&app_state_path(app_id)?, app_id)
    }

    /// Load the state of `app_id`. A file system that ignores case also finds the one of
    /// an app whose ID is spelled differently, which is an error.
    pub fn load_checked(path: &Path, app_id: &str) -> Result<Self> {
        let state = Self::load_from_path(path)?;
        if state.app_id != app_id {
            return Err(PkgError::InvalidManifest(format!(
                "`{}` belongs to `{}`, not `{app_id}`",
                path.display(),
                state.app_id
            )));
        }
        Ok(state)
    }

    pub fn load_from_path(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)?;
        toml::from_str(&text)
            .map_err(|e| PkgError::InvalidManifest(format!("invalid state.toml `{}`: {e}", path.display())))
    }

    pub fn save(&self) -> Result<PathBuf> {
        let path = app_state_path(&self.app_id)?;
        self.save_to_path(&path)?;
        Ok(path)
    }

    pub fn save_to_path(&self, path: &Path) -> Result<()> {
        let text = toml::to_string_pretty(self)
            .map_err(|e| PkgError::InvalidManifest(format!("failed to encode state.toml: {e}")))?;
        write_file_atomic(path, text.as_bytes(), Some(0o644))
    }
}

/// Crash-recovery transaction journal stored at `data_dir()/locks/<app-id>.tx.toml`.
///
/// Commit protocol:
/// 1. Write `TxJournal` atomically BEFORE mutating live state.
/// 2. Publish version dir (backing up same-version dir to `backup_dir_name` if needed).
/// 3. Atomically swap `current` symlink -> `target_state.current.version`.
/// 4. Atomically write `state.toml` (`target_state`) — single authoritative commit point.
/// 5. Reconcile OS integration glue (launcher, icon, desktop).
/// 6. Remove `.tx.toml`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TxJournal {
    pub app_id: String,
    pub op: String,
    pub target_version: String,
    /// `prepared`, or `recovering` once recovery has fixed `zenith_host_bin`.
    pub phase: String,
    #[serde(default)]
    pub zenith_host_bin: Option<String>,
    #[serde(default)]
    pub backup_dir_name: Option<String>,
    /// First install only: there was no `current` when this journal was written, so one
    /// that leads to `target_version` was created by this transaction.
    #[serde(default)]
    pub current_was_absent: bool,
    #[serde(default)]
    pub previous_state: Option<AppState>,
    pub target_state: AppState,
}

impl TxJournal {
    pub fn load(app_id: &str) -> Result<Option<Self>> {
        let path = tx_journal_path(app_id)?;
        Self::load_from_path(&path)
    }

    pub fn load_from_path(path: &Path) -> Result<Option<Self>> {
        match fs::read_to_string(path) {
            Ok(text) => {
                let tx = toml::from_str(&text).map_err(|e| {
                    PkgError::InvalidManifest(format!("invalid tx journal `{}`: {e}", path.display()))
                })?;
                Ok(Some(tx))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub fn save(&self) -> Result<PathBuf> {
        let path = tx_journal_path(&self.app_id)?;
        self.save_to_path(&path)?;
        Ok(path)
    }

    pub fn save_to_path(&self, path: &Path) -> Result<()> {
        let text = toml::to_string_pretty(self)
            .map_err(|e| PkgError::InvalidManifest(format!("failed to encode tx journal: {e}")))?;
        write_file_atomic(path, text.as_bytes(), Some(0o600))
    }

    pub fn remove(app_id: &str) -> Result<()> {
        let path = tx_journal_path(app_id)?;
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_state_roundtrip() {
        let dir = std::env::temp_dir().join(format!("zenith-state-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("state.toml");

        let st = AppState {
            app_id: "com.example.demo".into(),
            tx_id: Some("1-2-3".into()),
            trusted_publisher_pubkey: Some("untrusted comment: test\nRWQ...".into()),
            trusted_publisher_fingerprint: Some("abcdef".into()),
            command: Some("demo".into()),
            launcher_path: Some("/tmp/bin/demo".into()),
            launcher_sha256: Some("1111".into()),
            desktop_file: Some("/tmp/apps/com.example.demo.desktop".into()),
            desktop_sha256: Some("2222".into()),
            icon_path: Some("/tmp/icons/com.example.demo.png".into()),
            icon_sha256: Some("3333".into()),
            bundle_path: None,
            bundle_marker_sha256: None,
            launcher_config_path: Some("/tmp/launchers/demo.args".into()),
            launcher_config_sha256: Some("4444".into()),
            current: VersionRecord {
                version: "1.2.0".into(),
                manifest_sha256: "aaaa".into(),
                wasm_blake3: "bbbb".into(),
                cwasm_path: "/tmp/cache/abc.cwasm".into(),
                publisher_pubkey: Some("untrusted comment: test\nRWQ...".into()),
                publisher_fingerprint: Some("abcdef".into()),
                unsigned: false,
                profile: "scoped".into(),
                worker_memory_mib: 128,
                world: "desktop-with-workers".into(),
                network: "none".into(),
                gpu: true,
                clipboard: true,
                workers: true,
                command: Some("demo".into()),
                icon: Some("assets/icon.png".into()),
            },
            previous: Some(VersionRecord {
                version: "1.1.0".into(),
                manifest_sha256: "cccc".into(),
                wasm_blake3: "dddd".into(),
                cwasm_path: "/tmp/cache/old.cwasm".into(),
                publisher_pubkey: Some("untrusted comment: old\nRWQ...".into()),
                publisher_fingerprint: Some("012345".into()),
                unsigned: false,
                profile: "strict".into(),
                worker_memory_mib: 64,
                world: "desktop".into(),
                network: "none".into(),
                gpu: true,
                clipboard: false,
                workers: false,
                command: None,
                icon: None,
            }),
        };
        st.save_to_path(&path).unwrap();
        let loaded = AppState::load_from_path(&path).unwrap();
        assert_eq!(st, loaded);
        assert_eq!(AppState::load_checked(&path, "com.example.demo").unwrap(), st);
        let err = AppState::load_checked(&path, "com.Example.demo").unwrap_err().to_string();
        assert!(err.contains("belongs to `com.example.demo`"), "{err}");

        // Files written before the launcher configuration existed still load.
        let old: String = fs::read_to_string(&path)
            .unwrap()
            .lines()
            .filter(|l| !l.starts_with("launcher_config_"))
            .map(|l| format!("{l}\n"))
            .collect();
        fs::write(&path, old).unwrap();
        let loaded = AppState::load_from_path(&path).unwrap();
        assert_eq!((loaded.launcher_config_path, loaded.launcher_config_sha256), (None, None));

        let tx_path = dir.join("com.example.demo.tx.toml");
        let tx = TxJournal {
            app_id: "com.example.demo".into(),
            op: "update".into(),
            target_version: "1.2.0".into(),
            phase: "prepared".into(),
            zenith_host_bin: Some("/usr/bin/zenith-host".into()),
            backup_dir_name: Some(".backup-123".into()),
            current_was_absent: true,
            previous_state: Some(st.clone()),
            target_state: st,
        };
        tx.save_to_path(&tx_path).unwrap();
        assert_eq!(TxJournal::load_from_path(&tx_path).unwrap(), Some(tx));
        assert_eq!(TxJournal::load_from_path(&dir.join("missing.tx.toml")).unwrap(), None);

        let _ = fs::remove_dir_all(&dir);
    }
}
