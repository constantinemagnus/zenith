#![cfg(unix)]

use std::fs;
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use zenith_pkg::archive::{PackInput, pack_bundle};
use zenith_pkg::cwasm_meta::{blake3_hex, compute_aot_cache_key, sign_and_write_meta};
use zenith_pkg::paths::{ensure_dir_mode, publish_file_if_absent};
use zenith_pkg::state::{AppState, TxJournal};

const HMAC_KEY: [u8; 32] = [0x5a; 32];

/// A private home directory with fake `zenith-compile` and `zenith-host` binaries.
struct Home {
    dir: PathBuf,
    app_id: &'static str,
    fake_compile: PathBuf,
    fake_host: PathBuf,
}

impl Home {
    fn new(tag: &str, app_id: &'static str) -> Self {
        let dir = std::env::temp_dir().join(format!("zenith-cli-int-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        for sub in ["data", "cache", "bin", "src"] {
            fs::create_dir_all(dir.join(sub)).unwrap();
        }

        let arch = std::env::consts::ARCH;
        let os = std::env::consts::OS;
        let script = |name: &str, text: String| {
            let path = dir.join(name);
            fs::write(&path, text).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
            path
        };
        let fake_compile = script(
            "fake-compile",
            format!(
                "#!/bin/sh\nif [ \"$1\" = \"--print-target-key\" ]; then\n  printf 'wasmtime_version=51.0.2\\nruntime_build=test\\narch={arch}\\nos={os}\\ncompat_hash=0123456789abcdef\\ncpu_features=none\\ncompile_flags=none\\n'\n  exit 0\nfi\nexit 1\n"
            ),
        );
        let fake_host = script("fake-host", "#!/bin/sh\nexit 0\n".into());

        let keys = dir.join("data/zenith/keys");
        ensure_dir_mode(&keys, 0o700).unwrap();
        publish_file_if_absent(&keys.join("cache.hmac"), &HMAC_KEY, Some(0o600)).unwrap();
        Self { dir, app_id, fake_compile, fake_host }
    }

    fn zenith(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_zenith"));
        // Never touch the developer's keyring or home.
        cmd.env("ZENITH_KEYRING", "off")
            .env("HOME", &self.dir)
            .env("XDG_DATA_HOME", self.dir.join("data"))
            .env("XDG_CACHE_HOME", self.dir.join("cache"))
            .env("XDG_BIN_HOME", self.dir.join("bin"))
            .env("ZENITH_COMPILE_BIN", &self.fake_compile)
            .env("ZENITH_HOST_BIN", &self.fake_host);
        cmd
    }

    /// Run `zenith` with these arguments and paths, answering prompts with `input`.
    fn run_with_input(&self, args: &[&dyn AsRef<std::ffi::OsStr>], input: &str) -> Output {
        let mut child = self
            .zenith()
            .args(args.iter().map(|a| a.as_ref()))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // Ignored, because a command that prompts for nothing may already have exited.
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        child.wait_with_output().unwrap()
    }

    #[track_caller]
    fn ok(&self, args: &[&dyn AsRef<std::ffi::OsStr>]) -> String {
        self.ok_with_input(args, "")
    }

    #[track_caller]
    fn ok_with_input(&self, args: &[&dyn AsRef<std::ffi::OsStr>], input: &str) -> String {
        let out = self.run_with_input(args, input);
        assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }

    /// The error output of a command that must fail.
    #[track_caller]
    fn err(&self, args: &[&dyn AsRef<std::ffi::OsStr>]) -> String {
        let out = self.run_with_input(args, "");
        assert!(!out.status.success(), "stdout: {}", String::from_utf8_lossy(&out.stdout));
        String::from_utf8(out.stderr).unwrap()
    }

    fn app_root(&self) -> PathBuf {
        self.dir.join("data/zenith/apps").join(self.app_id)
    }

    fn state(&self) -> String {
        fs::read_to_string(self.app_root().join("state.toml")).unwrap()
    }

    fn journal(&self) -> PathBuf {
        self.dir.join("data/zenith/locks").join(format!("{}.tx.toml", self.app_id))
    }

    /// Write the sources of a version, and put its "compiled" module into the cache.
    fn make_source(&self, ver: &str, cmd: &str, wasm_bytes: &[u8]) -> PathBuf {
        let src = self.dir.join("src").join(ver);
        fs::create_dir_all(&src).unwrap();
        let app_id = self.app_id;
        let manifest = format!(
            "schema = 1\n[app]\nid = \"{app_id}\"\nname = \"F05 CLI\"\nversion = \"{ver}\"\n[runtime]\nworld = \"desktop\"\nworker_memory_mib = 64\n[capabilities]\nprofile = \"strict\"\nclipboard = false\nworkers = false\n[integration]\ncommand = \"{cmd}\"\n"
        );
        fs::write(src.join("manifest.toml"), manifest).unwrap();
        fs::write(src.join("app.wasm"), wasm_bytes).unwrap();

        let b3 = blake3_hex(wasm_bytes);
        let compat_hash = "0123456789abcdef";
        let (arch, os) = (std::env::consts::ARCH, std::env::consts::OS);
        let cache_key = compute_aot_cache_key(&b3, "test", compat_hash, arch, os, "none", "none");
        let aot_dir = self.dir.join("cache/zenith/aot");
        fs::create_dir_all(&aot_dir).unwrap();
        let cwasm_path = aot_dir.join(format!("{cache_key}.cwasm"));
        let payload = b"dummy-cwasm-payload";
        fs::write(&cwasm_path, payload).unwrap();
        sign_and_write_meta(&cwasm_path, payload, &HMAC_KEY, true, true, false, compat_hash, &b3).unwrap();
        src
    }

    fn make_unsigned_bundle(&self, ver: &str, cmd: &str, wasm_bytes: &[u8]) -> PathBuf {
        let src = self.make_source(ver, cmd, wasm_bytes);
        let bundle = self.dir.join(format!("{ver}.zenith"));
        pack_bundle(&PackInput {
            manifest_path: &src.join("manifest.toml"),
            wasm_path: &src.join("app.wasm"),
            assets_dir: None,
            output_path: &bundle,
            sign_keys: &[],
            expected_pubkeys: &[],
        })
        .unwrap();
        bundle
    }

    /// `zenith keygen --no-password`. Returns both paths and the printed key ID.
    fn keygen(&self, name: &str) -> (PathBuf, PathBuf, String) {
        let (sk, pk) = (self.dir.join(format!("{name}.zkey")), self.dir.join(format!("{name}.zpub")));
        let out = self.ok(&[&"keygen", &"--no-password", &"--secret", &sk, &"--pub", &pk]);
        (sk, pk, printed_key_id(&out))
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn printed_key_id(keygen_output: &str) -> String {
    assert!(keygen_output.contains("suite:  ed25519"), "{keygen_output}");
    let id = keygen_output.lines().find_map(|l| l.trim().strip_prefix("key_id: ")).unwrap();
    assert_eq!(id.len(), 64, "{id}");
    id.to_string()
}

#[test]
fn cli_install_update_rollback_preserve_symlink_and_user_edits() {
    let home = Home::new("f05", "com.example.f05cli");
    let bin_home = home.dir.join("bin");
    let b1 = home.make_unsigned_bundle("1.0.0", "mycmd", b"\0asm\x01\x00\x00\x00v1");
    let b2_sym = home.make_unsigned_bundle("2.0.0", "symcmd", b"\0asm\x01\x00\x00\x00v2");

    // 1. Pre-existing symlink at launcher destination on `install`.
    let target = home.dir.join("user-tool");
    fs::write(&target, b"#!/bin/sh\necho user-tool\n").unwrap();
    let sym = bin_home.join("mycmd");
    symlink(&target, &sym).unwrap();

    // Named explicitly here, instead of through the environment.
    let binaries: [&dyn AsRef<std::ffi::OsStr>; 4] =
        [&"--zenith-compile", &home.fake_compile, &"--zenith-host", &home.fake_host];
    let with_binaries = |args: &[&'static str], bundle: &Path| {
        let mut cmd = home.zenith();
        cmd.env_remove("ZENITH_COMPILE_BIN").env_remove("ZENITH_HOST_BIN");
        cmd.args(args).args(binaries.map(|a| a.as_ref())).arg(bundle).output().unwrap()
    };

    let out = with_binaries(&["install", "--yes", "--unsigned"], &b1);
    assert!(!out.status.success(), "install should fail on symlink collision");
    assert!(String::from_utf8_lossy(&out.stderr).contains("symlink"));
    assert!(fs::symlink_metadata(&sym).unwrap().file_type().is_symlink());
    assert_eq!(fs::read_link(&sym).unwrap(), target);
    assert_eq!(fs::read_to_string(&target).unwrap(), "#!/bin/sh\necho user-tool\n");
    assert!(!home.dir.join("data/applications/com.example.f05cli.desktop").exists());
    assert!(!home.app_root().join("state.toml").exists());
    assert!(!home.journal().exists());

    // 2. Clean install succeeds after removing symlink.
    fs::remove_file(&sym).unwrap();
    let ok = with_binaries(&["install", "--yes", "--unsigned"], &b1);
    assert!(ok.status.success(), "stderr: {}", String::from_utf8_lossy(&ok.stderr));

    // 3. Pre-existing symlink at new command destination on `update` leaves symlink AND v1 intact.
    let sym2 = bin_home.join("symcmd");
    symlink(&target, &sym2).unwrap();
    let upd_fail = with_binaries(&["update", "--yes", "--unsigned"], &b2_sym);
    assert!(!upd_fail.status.success());
    assert!(String::from_utf8_lossy(&upd_fail.stderr).contains("symlink"));
    assert!(fs::symlink_metadata(&sym2).unwrap().file_type().is_symlink());
    assert_eq!(fs::read_link(&sym2).unwrap(), target);
    assert!(home.state().contains("version = \"1.0.0\""));
    assert!(!home.journal().exists());

    // 4. Uninstall leaves stable lock file inode intact outside app_dir.
    let lock_file = home.dir.join("data/zenith/locks/com.example.f05cli.lock");
    assert!(lock_file.exists());
    home.ok(&[&"uninstall", &home.app_id]);
    assert!(!home.app_root().exists());
    assert!(lock_file.exists());
}

#[test]
fn cli_signed_bundles_are_pinned_on_first_use() {
    let home = Home::new("tofu", "com.example.tofu");
    let (sk1, pk1, id1) = home.keygen("one");
    let (sk2, pk2, id2) = home.keygen("two");
    let pack = |ver: &str, sk: &Path| {
        let src = home.make_source(ver, "tofucmd", format!("\0asm\x01\0\0\0{ver}").as_bytes());
        let bundle = home.dir.join(format!("{ver}.zenith"));
        let out = home.ok(&[&"pack", &src, &"-o", &bundle, &"--sign-key", &sk]);
        (bundle, out)
    };
    let (v1, out) = pack("1.0.0", &sk1);
    assert!(out.contains(&format!("signer:      ed25519:{id1}")), "{out}");

    let out = home.ok(&[&"inspect", &v1, &"--pubkey", &pk1]);
    assert!(out.contains("VALID (Embedded)") && out.contains(&format!("ed25519:{id1}")), "{out}");
    assert!(home.err(&[&"inspect", &v1, &"--pubkey", &pk2]).contains("publisher key mismatch"));
    // Repeated options add up instead of replacing each other.
    let err = home.err(&[&"inspect", &v1, &"--pubkey", &pk2, &"--pubkey", &pk1]);
    assert!(err.contains("duplicate signature suite"), "{err}");
    let src = home.dir.join("src/1.0.0");
    let refused = home.dir.join("refused.zenith");
    let err = home.err(&[
        &"pack", &src, &"-o", &refused, &"--sign-key", &sk1, &"--sign-key", &sk2,
    ]);
    assert!(err.contains("duplicate signature suite"), "{err}");
    let err = home.err(&[&"pack", &src, &"-o", &refused, &"--sign-key", &sk1, &"--pub-key", &pk2]);
    assert!(err.contains("does not match any --sign-key"), "{err}");
    let err = home.err(&[&"pack", &src, &"-o", &refused, &"--pub-key", &pk1]);
    assert!(err.contains("requires --sign-key"), "{err}");
    assert!(!refused.exists());

    let out = home.ok(&[&"install", &"--yes", &"--pubkey", &pk1, &v1]);
    assert!(out.contains(&format!("Signer:        ed25519:{id1}")), "{out}");
    let pinned = |id: &str| format!("[[trusted_signers]]\nsuite = \"ed25519\"\nkey_id = \"{id}\"\n");
    assert!(home.state().contains(&pinned(&id1)), "{}", home.state());
    let list = home.ok(&[&"list"]);
    assert!(list.contains(&format!("ed25519:{} ", &id1[..12])) && !list.contains(&id1), "{list}");

    // The same signer needs no confirmation.
    let (v2, _) = pack("2.0.0", &sk1);
    let out = home.ok(&[&"update", &v2]);
    assert!(!out.contains("WARNING"), "{out}");

    // Another one, or none, needs --trust-new-key and a confirmation.
    let (v3, _) = pack("3.0.0", &sk2);
    let unsigned = home.make_unsigned_bundle("4.0.0", "tofucmd", b"\0asm\x01\0\0\0four");
    let before = home.state();
    for args in [&[&"update" as &dyn AsRef<_>, &"--yes", &v3][..], &[&"update", &"--yes", &"--unsigned", &unsigned]] {
        let err = home.err(args);
        assert!(err.contains(&id1) && err.contains("--trust-new-key"), "{err}");
    }
    assert!(home.ok(&[&"update", &"--trust-new-key", &v3]).contains("Cancelled"));
    assert_eq!(home.state(), before);
    let out = home.ok_with_input(&[&"update", &"--trust-new-key", &v3], "y\n");
    assert!(out.contains("WARNING") && out.contains(&id1) && out.contains(&id2), "{out}");
    assert!(home.state().contains(&pinned(&id2)));

    // Rolling back restores the old signer's version, but keeps the new pin.
    home.ok(&[&"rollback", &home.app_id]);
    let state = home.state();
    assert!(state.contains("version = \"2.0.0\"") && state.contains(&pinned(&id2)), "{state}");
    assert!(state.contains(&format!("[[current.signers]]\nsuite = \"ed25519\"\nkey_id = \"{id1}\"\n")), "{state}");
    assert!(home.err(&[&"update", &"--yes", &v2]).contains("--trust-new-key"));

    // --pubkey is not satisfied by an unsigned bundle.
    let err = home.err(&[&"inspect", &unsigned, &"--pubkey", &pk1]);
    assert!(err.contains("bundle is unsigned"), "{err}");
    // An unsigned app gets its pin with the first signed update.
    let args: [&dyn AsRef<_>; 5] = [&"update", &"--yes", &"--unsigned", &"--trust-new-key", &unsigned];
    assert!(home.ok(&args).contains("new: UNSIGNED"));
    assert!(!home.state().contains("[[trusted_signers]]"));
    let out = home.ok(&[&"update", &"--yes", &v3]);
    assert!(out.contains("was unsigned") && home.state().contains(&pinned(&id2)), "{out}");
}

#[test]
fn cli_prompts_for_passphrases_only_when_needed() {
    let home = Home::new("passphrase", "com.example.pass");
    let src = home.make_source("1.0.0", "passcmd", b"\0asm\x01\0\0\0v1");
    let (sk, pk) = (home.dir.join("k.zkey"), home.dir.join("k.zpub"));
    let keygen: [&dyn AsRef<_>; 5] = [&"keygen", &"--secret", &sk, &"--pub", &pk];
    let bundle = home.dir.join("out.zenith");
    let pack: [&dyn AsRef<_>; 6] = [&"pack", &src, &"-o", &bundle, &"--sign-key", &sk];

    let out = home.run_with_input(&keygen, "one\ntwo\n");
    assert!(String::from_utf8_lossy(&out.stderr).contains("do not match"));
    assert!(!sk.exists() && !pk.exists());

    // An empty passphrase leaves the key unencrypted, and `pack` does not ask for one.
    printed_key_id(&home.ok_with_input(&keygen, "\n"));
    assert!(fs::read_to_string(&sk).unwrap().contains("kdf = \"none\""));
    let out = home.run_with_input(&pack, "");
    assert!(out.status.success() && !String::from_utf8_lossy(&out.stderr).contains("passphrase"));
    assert!(home.err(&keygen).contains("already exists"));
    fs::remove_file(&sk).unwrap();
    fs::remove_file(&pk).unwrap();

    let id = printed_key_id(&home.ok_with_input(&keygen, "s3cret \r\ns3cret \n"));
    assert!(fs::read_to_string(&sk).unwrap().contains("kdf = \"scrypt\""));
    assert!(home.ok_with_input(&pack, "s3cret \n").contains(&id));
}

/// An app installed while Zenith signed with minisign can only be uninstalled.
#[test]
fn cli_uninstalls_apps_with_a_minisign_pin() {
    let home = Home::new("legacy", "com.example.legacy");
    let bundle = home.make_unsigned_bundle("1.0.0", "legacycmd", b"\0asm\x01\0\0\0v1");
    let launcher = home.dir.join("bin/legacycmd");
    let install = || {
        home.ok(&[&"install", &"--yes", &"--unsigned", &bundle]);
        assert!(launcher.exists());
        let state_path = home.app_root().join("state.toml");
        let state = home.state().replacen("app_id =", "trusted_publisher_pubkey = \"RWQ\"\napp_id =", 1);
        fs::write(&state_path, &state).unwrap();
        state
    };

    install();
    for args in [
        &[&"update" as &dyn AsRef<_>, &"--yes", &"--unsigned", &bundle][..],
        &[&"rollback", &home.app_id],
        &[&"run", &home.app_id],
        &[&"list"],
    ] {
        let err = home.err(args);
        assert!(err.contains("minisign") && err.contains("zenith uninstall com.example.legacy"), "{err}");
    }
    home.ok(&[&"uninstall", &home.app_id, &"--purge"]);
    assert!(!home.app_root().exists() && !launcher.exists());
    assert_eq!(fs::read_dir(home.dir.join("cache/zenith/aot")).unwrap().flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".cwasm")).count(), 0);
}

/// An app whose update from 1.0.0 to 2.0.0 was interrupted while Zenith signed with minisign.
/// The glue of both versions is on disk, and `state.toml` still names the old one.
struct InterruptedLegacyUpdate {
    home: Home,
    v2_bundle: PathBuf,
    launchers: [PathBuf; 2],
    tx: TxJournal,
}

impl InterruptedLegacyUpdate {
    fn new(tag: &str) -> Self {
        let home = Home::new(tag, "com.example.legacytx");
        let v1_bundle = home.make_unsigned_bundle("1.0.0", "legacyone", b"\0asm\x01\0\0\0v1");
        let v2_bundle = home.make_unsigned_bundle("2.0.0", "legacytwo", b"\0asm\x01\0\0\0v2");
        let launchers = ["legacyone", "legacytwo"].map(|name| home.dir.join("bin").join(name));
        let state_path = home.app_root().join("state.toml");

        home.ok(&[&"install", &"--yes", &"--unsigned", &v1_bundle]);
        let v1 = AppState::load_from_path(&state_path).unwrap();
        let v1_launcher = fs::read(&launchers[0]).unwrap();
        home.ok(&[&"update", &"--yes", &"--unsigned", &v2_bundle]);
        let v2 = AppState::load_from_path(&state_path).unwrap();
        assert!(!launchers[0].exists());
        fs::write(&launchers[0], v1_launcher).unwrap();

        let tx = TxJournal {
            app_id: home.app_id.into(),
            op: "update".into(),
            target_version: "2.0.0".into(),
            phase: "prepared".into(),
            zenith_host_bin: None,
            backup_dir_name: None,
            current_was_absent: false,
            previous_state: Some(v1),
            target_state: v2,
        };
        let this = Self { home, v2_bundle, launchers, tx };
        this.write_state(this.tx.previous_state.as_ref().unwrap());
        this.write_journal(&this.legacy_text(&this.tx));
        this
    }

    fn write_state(&self, state: &AppState) {
        state.save_to_path(&self.home.app_root().join("state.toml")).unwrap();
    }

    fn write_journal(&self, text: &str) {
        fs::write(self.home.journal(), text).unwrap();
    }

    /// `tx` as it was written with minisign pins.
    fn legacy_text(&self, tx: &TxJournal) -> String {
        let path = self.home.dir.join("tx.toml");
        tx.save_to_path(&path).unwrap();
        let mut text = fs::read_to_string(&path).unwrap();
        for (table, key) in [
            ("[previous_state]\n", "trusted_publisher_pubkey"),
            ("[target_state.current]\n", "publisher_fingerprint"),
        ] {
            assert!(text.contains(table), "{text}");
            text = text.replacen(table, &format!("{table}{key} = \"x\"\n"), 1);
        }
        text
    }

    fn cached_modules(&self) -> usize {
        fs::read_dir(self.home.dir.join("cache/zenith/aot"))
            .unwrap()
            .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().ends_with(".cwasm"))
            .count()
    }
}

#[test]
fn cli_uninstall_cleans_up_after_an_interrupted_legacy_update() {
    // `state.toml` before and after the commit point, gone, and unreadable.
    for (case, purge) in [("previous", false), ("target", true), ("missing", true), ("garbage", false)] {
        let f = InterruptedLegacyUpdate::new(&format!("legacytx-{case}"));
        let state_path = f.home.app_root().join("state.toml");
        match case {
            "target" => f.write_state(&f.tx.target_state),
            "missing" => fs::remove_file(&state_path).unwrap(),
            "garbage" => fs::write(&state_path, "garbage").unwrap(),
            _ => {}
        }
        // Everything else sends the user to `zenith uninstall`.
        let err = f.home.err(&[&"update", &"--yes", &"--unsigned", &f.v2_bundle]);
        assert!(err.contains("zenith uninstall com.example.legacytx"), "{case}: {err}");
        assert_eq!(f.cached_modules(), 2);

        let mut args: Vec<&dyn AsRef<std::ffi::OsStr>> = vec![&"uninstall", &f.home.app_id];
        if purge {
            args.push(&"--purge");
        }
        let out = f.home.run_with_input(&args, "");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{case}: {stderr}");
        assert!(!stderr.contains("untouched"), "{case}: {stderr}");
        assert_eq!(stderr.contains("could not read state.toml"), case == "garbage", "{case}: {stderr}");

        for launcher in &f.launchers {
            assert!(!launcher.exists(), "{case}: {}", launcher.display());
        }
        for st in f.tx.previous_state.iter().chain([&f.tx.target_state]) {
            assert!(!Path::new(st.desktop_file.as_ref().unwrap()).exists(), "{case}");
        }
        assert!(!f.home.app_root().exists() && !f.home.journal().exists(), "{case}");
        assert_eq!(f.cached_modules(), if purge { 0 } else { 2 }, "{case}");

        // Nothing is left that blocks a new install.
        if !purge {
            f.home.ok(&[&"install", &"--yes", &"--unsigned", &f.v2_bundle]);
        }
    }
}

#[test]
fn cli_uninstall_refuses_foreign_or_corrupt_legacy_journals() {
    let f = InterruptedLegacyUpdate::new("legacytx-refused");
    let good = f.legacy_text(&f.tx);
    let foreign = |change: &dyn Fn(&mut TxJournal)| {
        let mut tx = f.tx.clone();
        change(&mut tx);
        f.legacy_text(&tx)
    };
    let other = || "com.example.other".to_string();
    let refused = |why: &str| {
        let before = [f.home.journal(), f.home.app_root().join("state.toml")].map(|p| fs::read(p).unwrap());
        let err = f.home.err(&[&"uninstall", &f.home.app_id, &"--purge"]);
        assert!(err.contains(why), "`{err}` does not contain `{why}`");
        let after = [f.home.journal(), f.home.app_root().join("state.toml")].map(|p| fs::read(p).unwrap());
        assert_eq!(before, after);
        assert!(f.launchers.iter().all(|l| l.exists()));
        assert!(fs::symlink_metadata(f.home.app_root().join("current")).is_ok());
        assert!(f.home.app_root().join("2.0.0/app.wasm").exists());
        assert_eq!(f.cached_modules(), 2);
    };
    for (text, why) in [
        (foreign(&|tx| tx.app_id = other()), "belongs to `com.example.other`"),
        (foreign(&|tx| tx.target_state.app_id = other()), "belongs to `com.example.other`"),
        (foreign(&|tx| tx.previous_state.as_mut().unwrap().app_id = other()), "belongs to `com.example.other`"),
        (format!("surprise = 1\n{good}"), "unknown field `surprise`"),
        (good.replacen("phase = \"prepared\"\n", "", 1), "missing field `phase`"),
        (format!("{good}\ngarbage"), "invalid tx journal"),
    ] {
        f.write_journal(&text);
        refused(why);
    }

    // A good journal does not excuse another app's state.
    f.write_journal(&good);
    f.write_state(&AppState { app_id: other(), ..f.tx.target_state.clone() });
    refused("is not installed, but `com.example.other` is");

    f.write_state(&f.tx.target_state);
    f.home.ok(&[&"uninstall", &f.home.app_id]);
}
