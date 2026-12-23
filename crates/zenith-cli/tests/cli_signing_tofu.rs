//! Signatures and trust on first use, end to end through the real `zenith` binary.
#![cfg(unix)]

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use zenith_pkg::archive::build_canonical_content_digest;
use zenith_pkg::cwasm_meta::{
    blake3_hex, compute_aot_cache_key, decode_hex, hex_lower, sign_and_write_meta,
};
use zenith_pkg::paths::{ensure_dir_mode, publish_file_if_absent};
use zenith_pkg::state::AppState;
use zenith_pkg::zsig::{
    PinnedSigner, PublicKey, SignatureEntry, SigningKey, Suite, ZsigDocument,
    build_signing_transcript, encode_zkey_unencrypted, encode_zpub, encode_zsig,
    sign_bundle_transcript, verify_zsig_document,
};

const APP: &str = "com.example.signed";
const HMAC_KEY: [u8; 32] = [0x5a; 32];
/// A suite that this Zenith does not know.
const ML_DSA: &str = "ml-dsa-65";

/// Ed25519 signatures of the key with seed `00 01 .. 1f` over the signer list
/// `[ed25519, ml-dsa-65]`, per version. Zenith itself never signs for a suite it does not know,
/// so these were made with Python's `cryptography`. They cover the contents that
/// [`Home::source`] writes: if those change, [`Home::dual_doc`] prints what to sign instead.
const DUAL_SIGS: [(&str, &str); 3] = [
    ("1.0.0", "3aa4fa245074e2b038e4772f200e5f4ed025f9f02a9b86e9a3b79053ff11e7523854cd8194aef2cc923fb7b4d7681f6c47cddd7d1315e08f1e6e747935917b06"),
    ("2.0.0", "020c87dcb2350f33b9b257e8095ff8eecee1ed57d82bde6186b8f0637c44dc3d88abba101b68dbc6cbab46ffb034cec0e14aab8bc4be38fcfca09177e592a508"),
    ("3.0.0", "fbd115d5a80ba5a4fc4b448354b5f5c3f7c1e0f6f9b889d7e05caf32ab3a752947d39830c3f983c10b7d4db20a815d2b571a8899ac5de4b0d26331c1e6b4d80c"),
];

type Args<'a> = &'a [&'a dyn AsRef<OsStr>];

/// The files of a publisher key.
struct Publisher {
    sk: PathBuf,
    pk: PathBuf,
    id: String,
}

impl Publisher {
    fn pin(&self) -> PinnedSigner {
        PinnedSigner { suite: "ed25519".into(), key_id: self.id.clone() }
    }

    fn label(&self) -> String {
        format!("ed25519:{}", self.id)
    }
}

fn key1() -> SigningKey {
    SigningKey::from_secret_bytes(Suite::Ed25519, &std::array::from_fn::<u8, 32, _>(|i| i as u8)).unwrap()
}

fn ml_dsa_key() -> PublicKey {
    PublicKey::new(ML_DSA, &[7; 1952]).unwrap()
}

fn ml_dsa_pin() -> PinnedSigner {
    PinnedSigner { suite: ML_DSA.into(), key_id: ml_dsa_key().key_id_hex() }
}

fn ml_dsa_entry() -> SignatureEntry {
    let key = ml_dsa_key();
    SignatureEntry {
        suite: ML_DSA.into(),
        key_id: *key.key_id(),
        pubkey: key.as_bytes().to_vec(),
        sig: vec![9; 3309],
    }
}

/// `<bundle>.zsig`, where Zenith looks for a detached signature.
fn detached_path(bundle: &Path) -> PathBuf {
    let mut path = bundle.as_os_str().to_os_string();
    path.push(".zsig");
    path.into()
}

/// A `.tar.zst` with exactly these files. `zenith pack` cannot write a bad `app.zsig`, and no
/// tar or zstd crate is available here, so the zstd frame holds uncompressed blocks.
fn tar_zst(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut tar = Vec::new();
    for (path, bytes) in files {
        let mut header = [0u8; 512];
        let mut put = |at: usize, field: &[u8]| header[at..at + field.len()].copy_from_slice(field);
        put(0, path.as_bytes());
        put(100, b"0000644\0");
        put(108, b"0000000\0");
        put(116, b"0000000\0");
        put(124, format!("{:011o}\0", bytes.len()).as_bytes());
        put(136, b"00000000000\0");
        put(148, b"        ");
        put(156, b"0");
        put(257, b"ustar\x0000");
        let checksum: u32 = header.iter().map(|b| u32::from(*b)).sum();
        header[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
        tar.extend(header);
        tar.extend(*bytes);
        tar.resize(tar.len().next_multiple_of(512), 0);
    }
    tar.resize(tar.len() + 1024, 0);

    // Magic number, no optional header fields, and a window of 128 KiB.
    let mut out = vec![0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x38];
    let mut blocks = tar.chunks(128 * 1024).peekable();
    while let Some(block) = blocks.next() {
        let last = u32::from(blocks.peek().is_none());
        out.extend(&(last | (block.len() as u32) << 3).to_le_bytes()[..3]);
        out.extend(block);
    }
    out
}

/// A private home directory with fake `zenith-compile` and `zenith-host` binaries.
struct Home {
    dir: PathBuf,
}

impl Home {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("zenith-cli-tofu-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        for sub in ["data", "cache/zenith/aot", "bin", "src", "Applications"] {
            fs::create_dir_all(dir.join(sub)).unwrap();
        }
        let (arch, os) = (std::env::consts::ARCH, std::env::consts::OS);
        for (name, body) in [
            (
                "fake-compile",
                format!("[ \"$1\" = --print-target-key ] || exit 1\nprintf 'runtime_build=test\\narch={arch}\\nos={os}\\ncompat_hash=0123456789abcdef\\ncpu_features=none\\ncompile_flags=none\\n'\n"),
            ),
            ("fake-host", "exit 0\n".into()),
        ] {
            fs::write(dir.join(name), format!("#!/bin/sh\n{body}")).unwrap();
            fs::set_permissions(dir.join(name), fs::Permissions::from_mode(0o755)).unwrap();
        }
        let keys = dir.join("data/zenith/keys");
        ensure_dir_mode(&keys, 0o700).unwrap();
        publish_file_if_absent(&keys.join("cache.hmac"), &HMAC_KEY, Some(0o600)).unwrap();
        Self { dir }
    }

    fn run(&self, args: Args, input: &str) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_zenith"))
            // Never touch the developer's keyring or home.
            .env("ZENITH_KEYRING", "off")
            .env("HOME", &self.dir)
            .env("XDG_DATA_HOME", self.dir.join("data"))
            .env("XDG_CACHE_HOME", self.dir.join("cache"))
            .env("XDG_BIN_HOME", self.dir.join("bin"))
            // Only macOS uses this one.
            .env("ZENITH_APPLICATIONS_DIR", self.dir.join("Applications"))
            .env("ZENITH_COMPILE_BIN", self.dir.join("fake-compile"))
            .env("ZENITH_HOST_BIN", self.dir.join("fake-host"))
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

    /// Run a command that must succeed. Returns its output and whether it asked a question.
    #[track_caller]
    fn asked(&self, args: Args, input: &str) -> (String, bool) {
        let out = self.run(args, input);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "stderr: {stderr}");
        (String::from_utf8(out.stdout).unwrap(), stderr.contains("[y/N]"))
    }

    /// Run a command that must succeed without asking anything.
    #[track_caller]
    fn ok(&self, args: Args) -> String {
        let (out, asked) = self.asked(args, "");
        assert!(!asked, "unexpected prompt: {out}");
        out
    }

    /// Run a command that must fail with this message, and without changing what is installed.
    #[track_caller]
    fn refused(&self, args: Args, why: &str) {
        let before = self.state_text();
        let out = self.run(args, "");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "stdout: {}", String::from_utf8_lossy(&out.stdout));
        assert!(stderr.contains(why), "`{stderr}` does not contain `{why}`");
        assert_eq!(self.state_text(), before);
        if before.is_none() {
            self.assert_nothing_installed();
        }
    }

    fn state_path(&self) -> PathBuf {
        self.dir.join("data/zenith/apps").join(APP).join("state.toml")
    }

    fn state_text(&self) -> Option<String> {
        fs::read_to_string(self.state_path()).ok()
    }

    fn state(&self) -> AppState {
        AppState::load_from_path(&self.state_path()).unwrap()
    }

    fn edit_state(&self, edit: impl FnOnce(&mut AppState)) {
        let mut state = self.state();
        edit(&mut state);
        state.save_to_path(&self.state_path()).unwrap();
    }

    #[track_caller]
    fn assert_installed(&self, version: &str, pinned: &[PinnedSigner]) {
        let state = self.state();
        assert_eq!((state.current.version.as_str(), &*state.trusted_signers), (version, pinned));
    }

    #[track_caller]
    fn assert_nothing_installed(&self) {
        let apps = fs::read_dir(self.dir.join("data/zenith/apps"));
        assert_eq!(apps.map_or(0, |entries| entries.count()), 0);
        assert!(self.glue().iter().all(|path| !path.exists()));
    }

    /// What installing the app adds outside `data/zenith`.
    #[cfg(target_os = "macos")]
    fn glue(&self) -> Vec<PathBuf> {
        let bundle = self.dir.join("Applications/Signed.app");
        vec![self.dir.join("bin/signedcmd"), bundle.join("Contents/Info.plist"), bundle]
    }

    /// What installing the app adds outside `data/zenith`.
    #[cfg(not(target_os = "macos"))]
    fn glue(&self) -> Vec<PathBuf> {
        vec![self.dir.join("bin/signedcmd"), self.dir.join(format!("data/applications/{APP}.desktop"))]
    }

    /// `zenith keygen --no-password`.
    fn keygen(&self, name: &str) -> Publisher {
        let (sk, pk) = (self.dir.join(format!("{name}.zkey")), self.dir.join(format!("{name}.zpub")));
        let out = self.ok(&[&"keygen", &"--no-password", &"--secret", &sk, &"--pub", &pk]);
        let id = out.lines().find_map(|l| l.trim().strip_prefix("key_id: ")).unwrap().to_string();
        Publisher { sk, pk, id }
    }

    /// The fixed key that made [`DUAL_SIGS`].
    fn publisher1(&self) -> Publisher {
        let key = key1();
        let (sk, pk) = (self.dir.join("fixed.zkey"), self.dir.join("fixed.zpub"));
        fs::write(&sk, encode_zkey_unencrypted(&key).as_bytes()).unwrap();
        fs::write(&pk, encode_zpub(key.public_key())).unwrap();
        Publisher { sk, pk, id: key.public_key().key_id_hex() }
    }

    fn ml_dsa_zpub(&self) -> PathBuf {
        let path = self.dir.join("ml-dsa.zpub");
        fs::write(&path, encode_zpub(&ml_dsa_key())).unwrap();
        path
    }

    /// Write the sources of a version, and put its "compiled" module into the cache. Returns
    /// the directory, the manifest and the module.
    fn source(&self, ver: &str) -> (PathBuf, String, String) {
        let src = self.dir.join("src").join(ver);
        let manifest = format!(
            "schema = 1\n[app]\nid = \"{APP}\"\nname = \"Signed\"\nversion = \"{ver}\"\n[integration]\ncommand = \"signedcmd\"\n"
        );
        let wasm = format!("\0asm\x01\0\0\0{ver}");
        if src.exists() {
            return (src, manifest, wasm);
        }
        fs::create_dir(&src).unwrap();
        fs::write(src.join("manifest.toml"), &manifest).unwrap();
        fs::write(src.join("app.wasm"), &wasm).unwrap();

        let b3 = blake3_hex(wasm.as_bytes());
        let compat_hash = "0123456789abcdef";
        let (arch, os) = (std::env::consts::ARCH, std::env::consts::OS);
        let cache_key = compute_aot_cache_key(&b3, "test", compat_hash, arch, os, "none", "none");
        let cwasm = self.dir.join(format!("cache/zenith/aot/{cache_key}.cwasm"));
        fs::write(&cwasm, b"dummy").unwrap();
        sign_and_write_meta(&cwasm, b"dummy", &HMAC_KEY, true, true, false, compat_hash, &b3).unwrap();
        (src, manifest, wasm)
    }

    /// `zenith pack`, signed unless `key` is `None`.
    fn pack(&self, name: &str, ver: &str, key: Option<&Publisher>) -> PathBuf {
        let (src, ..) = self.source(ver);
        let bundle = self.dir.join(format!("{name}.zenith"));
        let mut args: Vec<&dyn AsRef<OsStr>> = vec![&"pack", &src, &"-o", &bundle];
        if let Some(key) = key {
            args.extend([&"--sign-key" as &dyn AsRef<OsStr>, &key.sk]);
        }
        self.ok(&args);
        bundle
    }

    /// The contents of a version with any `app.zsig`, or with none.
    fn raw_bundle(&self, name: &str, ver: &str, zsig: Option<&str>) -> PathBuf {
        let (_, manifest, wasm) = self.source(ver);
        let mut files = vec![("app.wasm", wasm.as_bytes()), ("manifest.toml", manifest.as_bytes())];
        files.extend(zsig.map(|zsig| ("app.zsig", zsig.as_bytes())));
        let bundle = self.dir.join(format!("{name}.zenith"));
        fs::write(&bundle, tar_zst(&files)).unwrap();
        bundle
    }

    fn content(&self, ver: &str) -> [u8; 32] {
        let (_, manifest, wasm) = self.source(ver);
        let entries = [("app.wasm", wasm), ("manifest.toml", manifest)]
            .map(|(path, text)| (path.to_string(), (text.len() as u64, blake3_hex(text.as_bytes()))));
        build_canonical_content_digest(&BTreeMap::from(entries))
    }

    /// A valid signature by [`key1`] alone.
    fn single_doc(&self, ver: &str) -> ZsigDocument {
        sign_bundle_transcript(&[key1()], APP, ver, &self.content(ver)).unwrap()
    }

    /// A valid signature by [`key1`] next to an entry of an unknown suite, which it covers.
    fn dual_doc(&self, ver: &str) -> ZsigDocument {
        let content = self.content(ver);
        let mut doc = self.single_doc(ver);
        doc.signatures.push(ml_dsa_entry());
        let sig = DUAL_SIGS.iter().find(|(v, _)| *v == ver).unwrap().1;
        doc.signatures[0].sig = decode_hex(sig).unwrap_or_default();
        if let Err(e) = verify_zsig_document(&doc, APP, ver, &content, &[]) {
            let signers: Vec<_> = doc.signatures.iter().map(|e| (e.suite.as_str(), e.key_id)).collect();
            let transcript = build_signing_transcript(APP, ver, &content, &signers).unwrap();
            panic!(
                "{e}\nDUAL_SIGS is outdated for {ver}. Sign again with Python:\n\
                 Ed25519PrivateKey.from_private_bytes(bytes(range(32))).sign(bytes.fromhex(\"{}\")).hex()",
                hex_lower(&transcript)
            );
        }
        doc
    }

    fn dual_bundle(&self, name: &str, ver: &str) -> PathBuf {
        self.raw_bundle(name, ver, Some(&encode_zsig(&self.dual_doc(ver)).unwrap()))
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn unknown_suites_are_shown_but_never_pinned() {
    let home = Home::new("unknown");
    let one = home.publisher1();
    let v1 = home.dual_bundle("v1", "1.0.0");
    let v2 = home.pack("v2", "2.0.0", Some(&one));
    let v3 = home.dual_bundle("v3", "3.0.0");

    let out = home.ok(&[&"inspect", &v1]);
    assert!(out.contains("VALID (Embedded)") && out.contains(&one.label()), "{out}");
    let unverified = out.lines().find(|l| l.contains(ML_DSA)).unwrap();
    assert!(unverified.contains("unverified") && unverified.contains("unknown"), "{out}");

    home.ok(&[&"install", &"--yes", &v1]);
    home.assert_installed("1.0.0", &[one.pin()]);
    assert_eq!(home.state().current.signers, [one.pin()]);

    // Losing or gaining the unknown suite is no change of signer.
    for (bundle, ver) in [(&v2, "2.0.0"), (&v3, "3.0.0")] {
        let out = home.ok(&[&"update", bundle]);
        assert!(!out.contains("WARNING") && !out.contains("NOTE"), "{out}");
        home.assert_installed(ver, &[one.pin()]);
        assert!(!home.state_text().unwrap().contains(ML_DSA));
    }
}

#[test]
fn stripping_a_signature_of_an_unknown_suite_is_detected() {
    let home = Home::new("stripped");
    let one = home.publisher1();
    let strip = |name: &str, ver: &str| {
        let full = encode_zsig(&home.dual_doc(ver)).unwrap();
        // Cut the text, so that not a byte of the Ed25519 entry changes.
        let at = full.rfind("\n[[signatures]]").unwrap();
        assert!(full[at..].contains(ML_DSA) && !full[..at].contains(ML_DSA));
        home.raw_bundle(name, ver, Some(&full[..at]))
    };
    let v1 = strip("v1", "1.0.0");
    let why = "`ed25519` signature verification failed";
    home.refused(&[&"inspect", &v1], why);
    home.refused(&[&"install", &"--yes", &v1], why);
    home.refused(&[&"install", &"--yes", &"--unsigned", &v1], why);

    // Also for the key that is pinned.
    home.ok(&[&"install", &"--yes", &home.pack("good", "1.0.0", Some(&one))]);
    let v2 = strip("v2", "2.0.0");
    home.refused(&[&"update", &"--yes", &v2], why);
    home.refused(&[&"update", &"--yes", &"--unsigned", &v2], why);
    home.refused(&[&"update", &"--yes", &"--unsigned", &"--trust-new-key", &v2], why);
}

#[test]
fn a_signed_app_does_not_become_unsigned_by_itself() {
    let home = Home::new("to-unsigned");
    let one = home.publisher1();
    home.ok(&[&"install", &"--yes", &home.pack("v1", "1.0.0", Some(&one))]);
    let v2 = home.pack("v2", "2.0.0", None);

    home.refused(&[&"update", &"--yes", &v2], "package is unsigned");
    home.refused(&[&"update", &"--yes", &"--trust-new-key", &v2], "package is unsigned");
    home.refused(&[&"update", &"--yes", &"--unsigned", &v2], "--trust-new-key");
    home.assert_installed("1.0.0", &[one.pin()]);

    let out = home.ok(&[&"update", &"--yes", &"--unsigned", &"--trust-new-key", &v2]);
    assert!(out.contains(&format!("old: {}\n  new: UNSIGNED", one.label())), "{out}");
    home.assert_installed("2.0.0", &[]);
    assert!(home.state().current.unsigned);
}

#[test]
fn every_pinned_suite_must_sign_an_update() {
    let home = Home::new("two-suites");
    let one = home.publisher1();
    home.ok(&[&"install", &"--yes", &home.pack("v1", "1.0.0", Some(&one))]);
    // As if a newer Zenith, which knows the suite, had pinned it.
    let both = [one.pin(), ml_dsa_pin()];
    home.edit_state(|state| state.trusted_signers = both.to_vec());

    let v2 = home.pack("v2", "2.0.0", Some(&one));
    home.refused(&[&"update", &v2], "--trust-new-key");
    home.refused(&[&"update", &"--yes", &v2], "no verified `ml-dsa-65` signature");
    // The entry is there, but this Zenith cannot verify it.
    home.refused(&[&"update", &"--yes", &home.dual_bundle("v2-dual", "2.0.0")], "no verified `ml-dsa-65` signature");
    home.assert_installed("1.0.0", &both);

    home.ok(&[&"update", &"--yes", &"--trust-new-key", &v2]);
    home.assert_installed("2.0.0", &[one.pin()]);
}

#[test]
fn a_rotated_key_needs_trust_new_key() {
    let home = Home::new("rotated");
    let (one, two) = (home.publisher1(), home.keygen("two"));
    home.ok(&[&"install", &"--yes", &home.pack("v1", "1.0.0", Some(&one))]);
    let v2 = home.pack("v2", "2.0.0", Some(&two));

    home.refused(&[&"update", &"--yes", &v2], "--trust-new-key");
    // Knowing the new key is not the same as accepting it for this app.
    home.refused(&[&"update", &"--yes", &"--pubkey", &two.pk, &v2], "--trust-new-key");
    home.assert_installed("1.0.0", &[one.pin()]);

    let out = home.ok(&[&"update", &"--yes", &"--trust-new-key", &v2]);
    assert!(out.contains(&format!("old: {}\n  new: {}", one.label(), two.label())), "{out}");
    home.assert_installed("2.0.0", &[two.pin()]);
    home.refused(&[&"update", &"--yes", &home.pack("v3", "3.0.0", Some(&one))], "--trust-new-key");
}

#[test]
fn explicit_pubkeys_are_enforced_by_every_command() {
    let home = Home::new("pubkey");
    let (one, two) = (home.publisher1(), home.keygen("two"));
    let ml_dsa = home.ml_dsa_zpub();
    // First a fresh install, then an update.
    for (ver, command) in [("1.0.0", "install"), ("2.0.0", "update")] {
        let dual = home.dual_bundle(&format!("dual-{ver}"), ver);
        let single = home.pack(&format!("single-{ver}"), ver, Some(&one));
        let unsigned = home.pack(&format!("unsigned-{ver}"), ver, None);
        for command in ["inspect", command] {
            // `inspect` has none of these flags, because it never refuses unsigned bundles.
            let flags: &[&str] = match command {
                "inspect" => &[],
                "install" => &["--yes", "--unsigned"],
                _ => &["--yes", "--unsigned", "--trust-new-key"],
            };
            let refused = |bundle: &PathBuf, keys: &[&PathBuf], why: &str| {
                let mut args: Vec<&dyn AsRef<OsStr>> = vec![&command, bundle];
                args.extend(flags.iter().map(|f| f as &dyn AsRef<OsStr>));
                for key in keys {
                    args.extend([&"--pubkey" as &dyn AsRef<OsStr>, *key]);
                }
                home.refused(&args, why);
            };
            for signed in [&dual, &single] {
                refused(signed, &[&two.pk], "publisher key mismatch");
                refused(signed, &[&ml_dsa], "unsupported suite `ml-dsa-65`");
                refused(signed, &[&one.pk, &ml_dsa], "unsupported suite `ml-dsa-65`");
                refused(signed, &[&one.pk, &one.pk], "duplicate signature suite");
                refused(signed, &[&one.pk, &two.pk], "duplicate signature suite");
            }
            refused(&unsigned, &[&one.pk], "bundle is unsigned");
        }
        home.ok(&[&"inspect", &"--pubkey", &one.pk, &dual]);
        home.ok(&[&"inspect", &"--pubkey", &one.pk, &single]);
        if command == "install" {
            home.ok(&[&"install", &"--yes", &"--pubkey", &one.pk, &single]);
            home.assert_installed("1.0.0", &[one.pin()]);
            home.ok(&[&"uninstall", &APP]);
            home.ok(&[&"install", &"--yes", &"--pubkey", &one.pk, &dual]);
            home.assert_installed("1.0.0", &[one.pin()]);
        } else {
            for bundle in [&dual, &single] {
                home.ok(&[&"update", &"--pubkey", &one.pk, bundle]);
                home.assert_installed("2.0.0", &[one.pin()]);
            }
        }
    }
}

/// Signature files that must never count as no signature at all, and why they are refused.
fn bad_signatures(home: &Home, ver: &str) -> Vec<(String, &'static str)> {
    let good = encode_zsig(&home.single_doc(ver)).unwrap();
    let mut invalid = home.single_doc(ver);
    invalid.signatures[0].sig[5] ^= 1;
    let mut unknown_only = home.dual_doc(ver);
    unknown_only.signatures.remove(0);
    let future = format!("future_field = 1\n{}", good.replacen("zenith-zsig-v1", "zenith-zsig-v2", 1));
    assert!(future.contains("format = \"zenith-zsig-v2\""));
    vec![
        (good[..good.len() - 2].to_string(), "invalid signature file"),
        (encode_zsig(&invalid).unwrap(), "`ed25519` signature verification failed"),
        (encode_zsig(&unknown_only).unwrap(), "no supported signature suite (found only: ml-dsa-65)"),
        (future.clone(), "unsupported format version `zenith-zsig-v2`"),
        (future, "upgrade Zenith"),
    ]
}

#[test]
fn unsigned_does_not_excuse_a_bad_signature() {
    let home = Home::new("bad");
    for (ver, command) in [("1.0.0", "install"), ("2.0.0", "update")] {
        for (i, (zsig, why)) in bad_signatures(&home, ver).iter().enumerate() {
            let embedded = home.raw_bundle(&format!("embedded-{ver}-{i}"), ver, Some(zsig));
            let detached = home.raw_bundle(&format!("detached-{ver}-{i}"), ver, None);
            fs::write(detached_path(&detached), zsig).unwrap();
            for bundle in [&embedded, &detached] {
                home.refused(&[&"inspect", bundle], why);
                home.refused(&[&command, &"--yes", bundle], why);
                home.refused(&[&command, &"--yes", &"--unsigned", bundle], why);
            }
        }
        // The same contents without any signature are fine.
        home.ok(&[&command, &"--yes", &"--unsigned", &home.raw_bundle("unsigned", ver, None)]);
        home.assert_installed(ver, &[]);
    }
}

#[test]
fn detached_signatures_are_used_and_must_agree() {
    let home = Home::new("detached");
    let one = home.publisher1();
    let good = encode_zsig(&home.dual_doc("1.0.0")).unwrap();

    // Next to an unsigned bundle.
    let bundle = home.raw_bundle("detached", "1.0.0", None);
    fs::write(detached_path(&bundle), &good).unwrap();
    assert!(home.ok(&[&"inspect", &bundle]).contains("VALID (Detached)"));
    home.ok(&[&"install", &"--yes", &bundle]);
    home.assert_installed("1.0.0", &[one.pin()]);
    home.ok(&[&"uninstall", &APP]);

    // Next to a signed one. A valid signature of its own does not help.
    let bundle = home.raw_bundle("both", "1.0.0", Some(&good));
    let detached = detached_path(&bundle);
    let single = encode_zsig(&home.single_doc("1.0.0")).unwrap();
    let mut others = vec![(single, "signature files disagree")];
    others.extend(bad_signatures(&home, "1.0.0").into_iter().map(|(zsig, why)| {
        // Those that parse already differ from the embedded one.
        let parses = why.contains("verification failed") || why.contains("no supported");
        (zsig, if parses { "signature files disagree" } else { why })
    }));
    for (other, why) in &others {
        fs::write(&detached, other).unwrap();
        home.refused(&[&"inspect", &bundle], why);
        home.refused(&[&"install", &"--yes", &bundle], why);
        home.refused(&[&"install", &"--yes", &"--unsigned", &bundle], why);
    }

    // The same signatures in another order and layout.
    let parts: Vec<&str> = good.split("[[signatures]]").collect();
    let [head, first, second] = parts[..] else { panic!("{good}") };
    let reformatted = format!("# by hand\n{head}\n[[signatures]]{second}\n\n  [[ signatures ]]{first}");
    fs::write(&detached, reformatted).unwrap();
    assert!(home.ok(&[&"inspect", &bundle]).contains("VALID (Embedded)"));
    home.ok(&[&"install", &"--yes", &bundle]);
    home.assert_installed("1.0.0", &[one.pin()]);
}

#[test]
fn install_asks_unless_yes_is_given() {
    let home = Home::new("ask-install");
    let one = home.publisher1();
    let v1 = home.pack("v1", "1.0.0", Some(&one));
    for input in ["n\n", ""] {
        let (out, asked) = home.asked(&[&"install", &v1], input);
        assert!(asked && out.contains("Cancelled") && out.contains(&one.label()), "{out}");
        home.assert_nothing_installed();
    }
    let (_, asked) = home.asked(&[&"install", &v1], "y\n");
    assert!(asked);
    home.assert_installed("1.0.0", &[one.pin()]);

    home.ok(&[&"uninstall", &APP]);
    home.ok(&[&"install", &"--yes", &v1]);
    home.assert_installed("1.0.0", &[one.pin()]);
}

/// Install `from`, then check that updating to `to` asks once, that `n` changes nothing, and
/// that `y` and `--yes` both lead to the pin `after`.
#[track_caller]
fn check_update_asks(home: &Home, from: Args, to: &Path, flags: &[&str], note: &str, after: &[PinnedSigner]) {
    let mut args: Vec<&dyn AsRef<OsStr>> = vec![&"update", &to];
    args.extend(flags.iter().map(|f| f as &dyn AsRef<OsStr>));
    home.ok(from);
    let before = home.state_text();
    let (out, asked) = home.asked(&args, "n\n");
    assert!(asked && out.contains(note) && out.contains("Cancelled"), "{out}");
    assert_eq!(home.state_text(), before);

    let (_, asked) = home.asked(&args, "y\n");
    assert!(asked);
    home.assert_installed("2.0.0", after);

    home.ok(&[&"uninstall", &APP]);
    home.ok(from);
    args.push(&"--yes");
    assert!(home.ok(&args).contains(note));
    home.assert_installed("2.0.0", after);
}

#[test]
fn update_asks_before_it_changes_the_pin() {
    let home = Home::new("ask-signed");
    let one = home.publisher1();
    let unsigned = home.pack("unsigned", "1.0.0", None);
    let v2 = home.pack("v2", "2.0.0", Some(&one));
    let from: Args = &[&"install", &"--yes", &"--unsigned", &unsigned];
    // No --trust-new-key: there was no key to replace.
    check_update_asks(&home, from, &v2, &[], "was unsigned", &[one.pin()]);

    // The same signer and capabilities: nothing to ask.
    home.ok(&[&"update", &home.pack("v3", "3.0.0", Some(&one))]);
    home.assert_installed("3.0.0", &[one.pin()]);

    let home = Home::new("ask-rotated");
    let (one, two) = (home.publisher1(), home.keygen("two"));
    let v1 = home.pack("v1", "1.0.0", Some(&one));
    let v2 = home.pack("v2", "2.0.0", Some(&two));
    let from: Args = &[&"install", &"--yes", &v1];
    check_update_asks(&home, from, &v2, &["--trust-new-key"], "WARNING", &[two.pin()]);
}

#[test]
fn apps_with_a_minisign_pin_must_be_reinstalled() {
    let home = Home::new("minisign");
    let one = home.publisher1();
    let v1 = home.pack("v1", "1.0.0", None);
    let v2 = home.pack("v2", "2.0.0", Some(&one));
    home.ok(&[&"install", &"--yes", &"--unsigned", &v1]);

    // What the last Zenith with minisign wrote for a signed app.
    let key = "\"untrusted comment: minisign public key\\nRWQ\"";
    let text = home.state_text().unwrap();
    let legacy = text.replacen("unsigned = true\n", &format!("publisher_pubkey = {key}\npublisher_fingerprint = \"ab\"\nunsigned = false\n"), 1);
    assert_ne!(legacy, text);
    let legacy = format!("trusted_publisher_pubkey = {key}\ntrusted_publisher_fingerprint = \"ab\"\n{legacy}");
    fs::write(home.state_path(), legacy).unwrap();

    let instruction = format!("run `zenith uninstall {APP}`, then install a bundle signed with a new key");
    for args in [
        &[&"update" as &dyn AsRef<OsStr>, &"--yes", &v2][..],
        &[&"update", &"--yes", &"--unsigned", &"--trust-new-key", &v1],
        &[&"list"],
        &[&"rollback", &APP],
        &[&"run", &APP],
    ] {
        home.refused(args, &instruction);
        home.refused(args, "minisign");
    }

    assert!(home.glue().iter().all(|path| path.exists()));
    home.ok(&[&"uninstall", &APP]);
    home.assert_nothing_installed();
    home.ok(&[&"install", &"--yes", &v2]);
    home.assert_installed("2.0.0", &[one.pin()]);
}

#[test]
fn unsigned_apps_from_the_time_of_minisign_keep_working() {
    let home = Home::new("old-unsigned");
    let one = home.publisher1();
    home.ok(&[&"install", &"--yes", &"--unsigned", &home.pack("v1", "1.0.0", None)]);
    // An unsigned state has none of the fields that changed, so it is also what an older
    // Zenith wrote.
    let text = home.state_text().unwrap();
    assert!(text.contains("unsigned = true"), "{text}");
    assert!(!text.contains("signers") && !text.contains("publisher"), "{text}");

    let list = home.ok(&[&"list"]);
    assert!(list.contains(APP) && list.contains("UNSIGNED"), "{list}");
    home.ok(&[&"run", &APP]);
    home.ok(&[&"update", &"--yes", &"--unsigned", &home.pack("v2", "2.0.0", None)]);
    home.assert_installed("2.0.0", &[]);
    home.ok(&[&"update", &"--yes", &home.pack("v3", "3.0.0", Some(&one))]);
    home.assert_installed("3.0.0", &[one.pin()]);
    let list = home.ok(&[&"list"]);
    assert!(list.contains(&format!("ed25519:{}", &one.id[..12])), "{list}");
}

#[test]
fn uninstalling_forgets_the_pin() {
    let home = Home::new("forget");
    let (one, two) = (home.publisher1(), home.keygen("two"));
    home.ok(&[&"install", &"--yes", &home.pack("one", "1.0.0", Some(&one))]);
    let other = home.pack("two", "1.0.0", Some(&two));
    home.refused(&[&"update", &"--yes", &other], "--trust-new-key");

    home.ok(&[&"uninstall", &APP]);
    assert!(!home.state_path().exists());
    home.assert_nothing_installed();
    home.ok(&[&"install", &"--yes", &other]);
    home.assert_installed("1.0.0", &[two.pin()]);
}

/// Zenith does not compare versions, as `docs/threat-model.md` says.
#[test]
fn an_older_version_by_the_same_signer_is_an_update() {
    let home = Home::new("older");
    let one = home.publisher1();
    home.ok(&[&"install", &"--yes", &home.pack("v2", "2.0.0", Some(&one))]);
    home.ok(&[&"update", &home.pack("v1", "1.0.0", Some(&one))]);
    home.assert_installed("1.0.0", &[one.pin()]);
}

#[test]
fn rollback_restores_the_provenance_but_keeps_the_pin() {
    let home = Home::new("rollback");
    let one = home.publisher1();
    let v2 = home.pack("v2", "2.0.0", Some(&one));
    let both = [one.pin(), ml_dsa_pin()];
    for signed in [true, false] {
        let v1 = home.pack("v1", "1.0.0", signed.then_some(&one));
        home.ok(&[&"install", &"--yes", &"--unsigned", &v1]);
        home.ok(&[&"update", &"--yes", &v2]);
        home.assert_installed("2.0.0", &[one.pin()]);
        // As if a newer Zenith had installed 2.0.0 and pinned a second suite.
        home.edit_state(|state| {
            state.trusted_signers = both.to_vec();
            state.current.signers = both.to_vec();
        });

        home.ok(&[&"rollback", &APP]);
        home.assert_installed("1.0.0", &both);
        let state = home.state();
        let provenance = if signed { vec![one.pin()] } else { vec![] };
        assert_eq!((state.current.signers, state.current.unsigned), (provenance, !signed));
        assert_eq!(state.previous.unwrap().signers, both);
        // The version that runs again does not satisfy the pin any more.
        home.refused(&[&"update", &"--yes", &"--unsigned", &v1], "--trust-new-key");

        home.ok(&[&"rollback", &APP]);
        home.assert_installed("2.0.0", &both);
        assert_eq!(home.state().current.signers, both);
        home.ok(&[&"uninstall", &APP]);
    }
}
