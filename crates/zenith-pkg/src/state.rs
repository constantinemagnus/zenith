use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::paths::{app_state_path, tx_journal_path, write_file_atomic};
use crate::zsig::{PinnedSigner, validate_pinned_signers};
use crate::{PkgError, Result};

/// Fields that pinned a minisign key: in an app state, and in each of its version records.
const LEGACY_STATE_KEYS: [&str; 2] = ["trusted_publisher_pubkey", "trusted_publisher_fingerprint"];
const LEGACY_RECORD_KEYS: [&str; 2] = ["publisher_pubkey", "publisher_fingerprint"];
/// The app states inside a transaction journal.
const JOURNAL_STATES: [&str; 2] = ["previous_state", "target_state"];

/// Per-version provenance record so rollback preserves each artifact's actual
/// signer identity, hashes, and capabilities.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VersionRecord {
    pub version: String,
    pub manifest_sha256: String,
    pub wasm_blake3: String,
    pub cwasm_path: String,
    /// The verified signers of this version, whatever is pinned now.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signers: Vec<PinnedSigner>,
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

impl VersionRecord {
    fn validate(&self) -> Result<()> {
        validate_pinned_signers(&self.signers)?;
        if self.unsigned && !self.signers.is_empty() {
            return Err(PkgError::InvalidManifest(format!(
                "version `{}` is recorded as unsigned, but has signers",
                self.version
            )));
        }
        Ok(())
    }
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
    /// The pin that updates must satisfy. Empty for an unsigned app. After a rollback it can
    /// differ from the signers of `current`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_signers: Vec<PinnedSigner>,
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
        let invalid = |e: &dyn fmt::Display| invalid_file("state.toml", path, e);
        let table: toml::Table = toml::from_str(&text).map_err(|e| invalid(&e))?;
        if has_legacy_pin(&table) {
            return Err(legacy_pin_error(path, &table));
        }
        // From the text again: these errors show the line.
        let state: Self = toml::from_str(&text).map_err(|e| invalid(&e))?;
        state.validate().map_err(|e| invalid(&e))?;
        Ok(state)
    }

    /// Like [`Self::load_from_path`], but drops the pins of an app installed with a minisign
    /// signature, so that it can still be uninstalled. Never use the result to install or
    /// update: it looks as if the app had no pinned signer.
    pub fn load_for_uninstall_from_path(path: &Path) -> Result<Self> {
        match Self::load_from_path(path) {
            Err(PkgError::LegacyMinisignState(_)) => {}
            result => return result,
        }
        let invalid = |e: &dyn fmt::Display| invalid_file("state.toml", path, e);
        let mut table: toml::Table =
            toml::from_str(&fs::read_to_string(path)?).map_err(|e| invalid(&e))?;
        strip_legacy_pin_keys(&mut table);
        let state: Self = table.try_into().map_err(|e: toml::de::Error| invalid(&e))?;
        state.validate().map_err(|e| invalid(&e))?;
        Ok(state)
    }

    /// Each signer list on its own. They need not be equal: a rollback keeps the pin.
    fn validate(&self) -> Result<()> {
        validate_pinned_signers(&self.trusted_signers)?;
        self.current.validate()?;
        self.previous.as_ref().map_or(Ok(()), VersionRecord::validate)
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

fn invalid_file(what: &str, path: &Path, e: &dyn fmt::Display) -> PkgError {
    PkgError::InvalidManifest(format!("invalid {what} `{}`: {e}", path.display()))
}

/// Whether an app state still has any field that pinned a minisign key.
fn has_legacy_pin(state: &toml::Table) -> bool {
    LEGACY_STATE_KEYS.iter().any(|key| state.contains_key(*key))
        || ["current", "previous"]
            .iter()
            .filter_map(|record| state.get(*record)?.as_table())
            .any(|record| LEGACY_RECORD_KEYS.iter().any(|key| record.contains_key(*key)))
}

/// Remove exactly the fields that [`has_legacy_pin`] finds from an app state.
fn strip_legacy_pin_keys(state: &mut toml::Table) {
    for key in LEGACY_STATE_KEYS {
        state.remove(key);
    }
    for record in ["current", "previous"] {
        if let Some(record) = state.get_mut(record).and_then(toml::Value::as_table_mut) {
            for key in LEGACY_RECORD_KEYS {
                record.remove(key);
            }
        }
    }
}

/// `table` is the file at `path`, which names the app.
fn legacy_pin_error(path: &Path, table: &toml::Table) -> PkgError {
    let app_id = table.get("app_id").and_then(toml::Value::as_str).unwrap_or("<app-id>");
    PkgError::LegacyMinisignState(format!(
        "`{}` was written by an older Zenith that used minisign keys; run `zenith uninstall {app_id}`, \
         then install a bundle signed with a new key",
        path.display()
    ))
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
                let invalid = |e: &dyn fmt::Display| invalid_file("tx journal", path, e);
                let table: toml::Table = toml::from_str(&text).map_err(|e| invalid(&e))?;
                if JOURNAL_STATES.iter().filter_map(|key| table.get(*key)?.as_table()).any(has_legacy_pin) {
                    return Err(legacy_pin_error(path, &table));
                }
                let tx: Self = toml::from_str(&text).map_err(|e| invalid(&e))?;
                tx.validate().map_err(|e| invalid(&e))?;
                Ok(Some(tx))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Like [`Self::load_from_path`], but drops minisign pins from both states, as
    /// [`AppState::load_for_uninstall_from_path`] does. Never use the result for recovery.
    pub fn load_for_uninstall_from_path(path: &Path) -> Result<Option<Self>> {
        match Self::load_from_path(path) {
            Err(PkgError::LegacyMinisignState(_)) => {}
            result => return result,
        }
        let invalid = |e: &dyn fmt::Display| invalid_file("tx journal", path, e);
        let mut table: toml::Table =
            toml::from_str(&fs::read_to_string(path)?).map_err(|e| invalid(&e))?;
        for key in JOURNAL_STATES {
            if let Some(state) = table.get_mut(key).and_then(toml::Value::as_table_mut) {
                strip_legacy_pin_keys(state);
            }
        }
        let tx: Self = table.try_into().map_err(|e: toml::de::Error| invalid(&e))?;
        tx.validate().map_err(|e| invalid(&e))?;
        Ok(Some(tx))
    }

    fn validate(&self) -> Result<()> {
        self.previous_state.as_ref().map_or(Ok(()), AppState::validate)?;
        self.target_state.validate()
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

    fn pin(suite: &str, digit: &str) -> PinnedSigner {
        PinnedSigner { suite: suite.into(), key_id: digit.repeat(64) }
    }

    #[test]
    fn app_state_roundtrip() {
        let dir = std::env::temp_dir().join(format!("zenith-state-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("state.toml");

        let st = AppState {
            app_id: "com.example.demo".into(),
            tx_id: Some("1-2-3".into()),
            trusted_signers: vec![pin("ed25519", "a"), pin("future-suite", "b")],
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
                signers: vec![pin("ed25519", "a"), pin("future-suite", "b")],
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
                signers: vec![pin("ed25519", "a")],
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

    /// What Zenith wrote for a signed app while it used minisign.
    const LEGACY_SIGNED: &str = r#"
app_id = "com.example.demo"
tx_id = "1-2-3"
trusted_publisher_pubkey = "untrusted comment: test\nRWQ..."
trusted_publisher_fingerprint = "abcdef"
command = "demo"
launcher_path = "/tmp/bin/demo"
launcher_sha256 = "1111"

[current]
version = "1.2.0"
manifest_sha256 = "aaaa"
wasm_blake3 = "bbbb"
cwasm_path = "/tmp/cache/abc.cwasm"
publisher_pubkey = "untrusted comment: test\nRWQ..."
publisher_fingerprint = "abcdef"
unsigned = false
profile = "scoped"

[previous]
version = "1.1.0"
manifest_sha256 = "cccc"
wasm_blake3 = "dddd"
cwasm_path = "/tmp/cache/old.cwasm"
publisher_pubkey = "untrusted comment: test\nRWQ..."
publisher_fingerprint = "abcdef"
unsigned = false
"#;

    /// An unsigned app of that time: the same file without any pin.
    fn legacy_unsigned() -> String {
        let lines: Vec<_> = LEGACY_SIGNED.lines().filter(|l| !l.contains("publisher_")).collect();
        lines.join("\n").replace("unsigned = false", "unsigned = true")
    }

    struct TempFile(PathBuf);

    impl TempFile {
        fn new(tag: &str) -> Self {
            Self(std::env::temp_dir().join(format!("zenith-state-{tag}-{}.toml", std::process::id())))
        }

        fn load(&self, text: &str) -> Result<AppState> {
            fs::write(&self.0, text).unwrap();
            AppState::load_from_path(&self.0)
        }

        fn load_for_uninstall(&self, text: &str) -> Result<AppState> {
            fs::write(&self.0, text).unwrap();
            AppState::load_for_uninstall_from_path(&self.0)
        }

        fn load_journal(&self, text: &str) -> Result<Option<TxJournal>> {
            fs::write(&self.0, text).unwrap();
            TxJournal::load_from_path(&self.0)
        }

        fn load_journal_for_uninstall(&self, text: &str) -> Result<Option<TxJournal>> {
            fs::write(&self.0, text).unwrap();
            TxJournal::load_for_uninstall_from_path(&self.0)
        }
    }

    /// An interrupted update of an unsigned app.
    fn unsigned_journal() -> TxJournal {
        let unsigned: AppState = toml::from_str(&legacy_unsigned()).unwrap();
        TxJournal {
            app_id: "com.example.demo".into(),
            op: "update".into(),
            target_version: "1.2.0".into(),
            phase: "prepared".into(),
            zenith_host_bin: None,
            backup_dir_name: None,
            current_was_absent: false,
            previous_state: Some(unsigned.clone()),
            target_state: unsigned,
        }
    }

    #[track_caller]
    fn insert_after(text: &str, after: &str, extra: &str) -> String {
        assert!(text.contains(after), "{after}");
        text.replacen(after, &format!("{after}{extra}"), 1)
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    #[test]
    fn legacy_minisign_pins_ask_for_a_reinstall() {
        let file = TempFile::new("legacy");
        let err = file.load(LEGACY_SIGNED).unwrap_err();
        assert!(matches!(err, PkgError::LegacyMinisignState(_)), "{err}");
        assert!(err.to_string().contains("zenith uninstall com.example.demo"), "{err}");

        // Each of the removed fields is enough, wherever it is.
        let base = legacy_unsigned();
        for (after, key) in [
            ("tx_id = \"1-2-3\"\n", "trusted_publisher_pubkey"),
            ("tx_id = \"1-2-3\"\n", "trusted_publisher_fingerprint"),
            ("[current]\n", "publisher_pubkey"),
            ("[current]\n", "publisher_fingerprint"),
            ("[previous]\n", "publisher_pubkey"),
            ("[previous]\n", "publisher_fingerprint"),
        ] {
            assert!(base.contains(after));
            let text = base.replacen(after, &format!("{after}{key} = \"x\"\n"), 1);
            let err = file.load(&text).unwrap_err();
            assert!(matches!(err, PkgError::LegacyMinisignState(_)), "{after}{key}: {err}");
        }
    }

    #[test]
    fn legacy_unsigned_state_still_loads() {
        let file = TempFile::new("unsigned");
        let state = file.load(&legacy_unsigned()).unwrap();
        assert!(state.current.unsigned && state.previous.as_ref().unwrap().unsigned);
        assert!(state.trusted_signers.is_empty() && state.current.signers.is_empty());
        assert_eq!(file.load_for_uninstall(&legacy_unsigned()).unwrap(), state);
    }

    #[test]
    fn uninstall_reads_a_legacy_state_without_its_pins() {
        let file = TempFile::new("uninstall");
        let state = file.load_for_uninstall(LEGACY_SIGNED).unwrap();
        assert_eq!(state.app_id, "com.example.demo");
        assert_eq!(state.launcher_path.as_deref(), Some("/tmp/bin/demo"));
        assert_eq!(state.launcher_sha256.as_deref(), Some("1111"));
        assert_eq!(state.current.version, "1.2.0");
        assert_eq!(state.previous.as_ref().unwrap().cwasm_path, "/tmp/cache/old.cwasm");
        assert!(state.trusted_signers.is_empty() && state.current.signers.is_empty());

        // Only the removed fields are forgiven, and only where they were.
        for (after, extra) in [
            ("tx_id = \"1-2-3\"\n", "surprise = 1\n"),
            ("tx_id = \"1-2-3\"\n", "publisher_pubkey = \"x\"\n"),
            ("[current]\n", "surprise = 1\n"),
            ("[previous]\n", "trusted_publisher_pubkey = \"x\"\n"),
        ] {
            let text = LEGACY_SIGNED.replacen(after, &format!("{after}{extra}"), 1);
            let err = file.load_for_uninstall(&text).unwrap_err().to_string();
            assert!(err.contains("unknown field"), "{after}{extra}: {err}");
        }
        assert!(file.load_for_uninstall("app_id = ").is_err());
    }

    #[test]
    fn a_legacy_journal_is_reported_as_such() {
        let file = TempFile::new("journal");
        let tx = unsigned_journal();
        let text = toml::to_string_pretty(&tx).unwrap();
        assert_eq!(file.load_journal(&text).unwrap(), Some(tx.clone()));
        for table in ["[previous_state]\n", "[target_state.current]\n"] {
            let key = if table.contains("current") { "publisher_pubkey" } else { "trusted_publisher_pubkey" };
            let text = insert_after(&text, table, &format!("{key} = \"x\"\n"));
            let err = file.load_journal(&text).unwrap_err();
            assert!(matches!(err, PkgError::LegacyMinisignState(_)), "{table}: {err}");
            assert!(err.to_string().contains("com.example.demo"), "{err}");
        }

        let mut bad = tx;
        bad.target_state.trusted_signers = vec![pin("ed25519", "A")];
        assert!(file.load_journal(&toml::to_string_pretty(&bad).unwrap()).is_err());
    }

    #[test]
    fn uninstall_reads_a_legacy_journal_strictly() {
        let file = TempFile::new("journal-uninstall");
        let tx = unsigned_journal();
        let mut text = toml::to_string_pretty(&tx).unwrap();
        // Nothing to drop, and nothing there.
        assert_eq!(file.load_journal_for_uninstall(&text).unwrap(), Some(tx.clone()));
        let missing = file.0.with_extension("missing");
        assert_eq!(TxJournal::load_for_uninstall_from_path(&missing).unwrap(), None);

        for state in JOURNAL_STATES {
            for key in LEGACY_STATE_KEYS {
                text = insert_after(&text, &format!("[{state}]\n"), &format!("{key} = \"x\"\n"));
            }
            for record in ["current", "previous"] {
                for key in LEGACY_RECORD_KEYS {
                    let table = format!("[{state}.{record}]\n");
                    text = insert_after(&text, &table, &format!("{key} = \"x\"\n"));
                }
            }
        }
        assert!(matches!(file.load_journal(&text), Err(PkgError::LegacyMinisignState(_))));
        assert_eq!(file.load_journal_for_uninstall(&text).unwrap(), Some(tx.clone()));

        // Nothing else is forgiven, nor the same fields anywhere else.
        for (after, extra) in [
            ("phase = \"prepared\"\n", "surprise = 1\n"),
            ("phase = \"prepared\"\n", "trusted_publisher_pubkey = \"x\"\n"),
            ("[previous_state]\n", "surprise = 1\n"),
            ("[target_state]\n", "publisher_pubkey = \"x\"\n"),
            ("[target_state.current]\n", "surprise = 1\n"),
        ] {
            let err = file.load_journal_for_uninstall(&insert_after(&text, after, extra)).unwrap_err();
            assert!(err.to_string().contains("unknown field"), "{after}{extra}: {err}");
        }
        for (from, to, why) in [
            ("phase = \"prepared\"\n", "", "missing field `phase`"),
            ("op = \"update\"\n", "op = 1\n", "invalid type"),
            ("unsigned = true\n", "unsigned = \"yes\"\n", "invalid type"),
        ] {
            assert!(text.contains(from), "{from}");
            let err = file.load_journal_for_uninstall(&text.replacen(from, to, 1)).unwrap_err();
            assert!(err.to_string().contains(why), "{why}: {err}");
        }
        assert!(file.load_journal_for_uninstall(&text[..text.len() / 2 + 1]).is_err());
        let signers = "signers = [{ suite = \"ed25519\", key_id = \"2ad4\" }]\n";
        for state in JOURNAL_STATES {
            let bad = insert_after(&text, &format!("[{state}]\n"), &format!("trusted_{signers}"));
            let err = file.load_journal_for_uninstall(&bad).unwrap_err().to_string();
            assert!(err.contains("64 lowercase hex"), "{err}");
        }
    }

    #[test]
    fn signer_lists_are_validated_independently() {
        let file = TempFile::new("signers");
        let mut good: AppState = toml::from_str(&legacy_unsigned()).unwrap();
        // After a rollback, the pin is newer than the running version.
        good.trusted_signers = vec![pin("ed25519", "b"), pin("future-suite", "c")];
        good.current.unsigned = false;
        good.current.signers = vec![pin("ed25519", "a")];
        let load = |state: &AppState| file.load(&toml::to_string_pretty(state).unwrap());
        assert_eq!(load(&good).unwrap(), good);

        type Break = fn(&mut AppState);
        let cases: [(&str, Break); 5] = [
            ("duplicate signature suite", |s| {
                let first = s.trusted_signers[0].clone();
                s.trusted_signers.push(first);
            }),
            ("64 lowercase hex", |s| s.trusted_signers[0].key_id.truncate(12)),
            ("64 lowercase hex", |s| s.current.signers[0].key_id = "A".repeat(64)),
            ("recorded as unsigned", |s| s.current.unsigned = true),
            ("recorded as unsigned", |s| {
                s.previous.as_mut().unwrap().signers = s.current.signers.clone();
            }),
        ];
        for (why, break_it) in cases {
            let mut bad = good.clone();
            break_it(&mut bad);
            let err = load(&bad).unwrap_err().to_string();
            assert!(err.contains(why), "`{err}` does not contain `{why}`");
        }
    }
}
