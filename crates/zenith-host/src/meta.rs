//! Validation and HMAC-SHA256 authentication of `<path>.cwasm.meta` sidecars
//! written by `zenith-compile`, plus XDG path helpers for Zenith's own dirs.
//!
//! `zenith-host` is compiler-free, and `Engine::precompile_compatibility_hash()`
//! only exists when wasmtime is built with `cranelift`/`winch`. So the host:
//!   1. verifies the sidecar's HMAC-SHA256 (`meta_hmac`) using the 32-byte key
//!      from `zenith-keystore` (constant-time `verify_slice`);
//!   2. checks the static engine contract (`wasmtime_version`, `arch`, `os`,
//!      `epoch_interruption=true`, `component_model_async=true`, `debug_symbols`);
//!   3. optionally pins `compat_hash` to `--expect-compat-hash` and
//!      `wasm_blake3` to `--expect-wasm-blake3`;
//!   4. checks the raw `.cwasm` length and SHA-256 (`cwasm_sha256`) over a single
//!      in-memory byte snapshot so deserialization never reopens the path (no TOCTOU);
//!   5. then relies on Wasmtime's own built-in engine compatibility check inside
//!      `Component::deserialize` (target triple, ISA flags, tunables, features).
//!
//! The key comes from the OS keyring or a `0600` file; see `zenith-keystore` for
//! the rules. [`prefetch_hmac_key`] starts that lookup on a background thread.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use hmac::{Hmac, Mac};
use zenith_keystore::{Key, Prefetch};
use sha2::{Digest, Sha256};
use wasmtime::component::Component;
use wasmtime::{Engine, Result, bail, format_err};

type HmacSha256 = Hmac<Sha256>;

pub const META_FORMAT: &str = "zenith-cwasm-meta-v2";
pub const WASMTIME_VERSION: &str = "51.0.2";

/// Canonical fixed line order for `.cwasm.meta` v2 (exact 12 LF-terminated lines;
/// first 11 lines are HMAC-SHA256 signed).
const EXPECTED_KEYS: [&str; 12] = [
    "format",
    "wasmtime_version",
    "arch",
    "os",
    "epoch_interruption",
    "component_model_async",
    "debug_symbols",
    "compat_hash",
    "wasm_blake3",
    "cwasm_len",
    "cwasm_sha256",
    "meta_hmac",
];

use zenith_keystore::fsutil::{
    MAX_CWASM_BYTES, MAX_CWASM_META_BYTES, non_empty_abs_env, read_cache_file,
};
pub use zenith_keystore::fsutil::{zenith_cache_dir, zenith_data_dir};

/// All directories Zenith treats as self-protected under `--profile host` and
/// for refusing `parent_dir` grants on user-opened files:
/// `zenith_data_dir()`, `zenith_cache_dir()`, plus platform default locations
/// even when env vars (`XDG_*`, `LOCALAPPDATA`) are overridden.
pub fn protected_zenith_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    };
    if let Some(d) = zenith_data_dir() {
        push_unique(d);
    }
    if let Some(c) = zenith_cache_dir() {
        push_unique(c);
    }
    #[cfg(target_os = "macos")]
    if let Some(h) = non_empty_abs_env("HOME") {
        push_unique(h.join("Library").join("Application Support").join("zenith"));
        push_unique(h.join("Library").join("Caches").join("zenith"));
        push_unique(h.join(".local").join("share").join("zenith"));
        push_unique(h.join(".cache").join("zenith"));
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    if let Some(h) = non_empty_abs_env("HOME") {
        push_unique(h.join(".local").join("share").join("zenith"));
        push_unique(h.join(".cache").join("zenith"));
    }
    #[cfg(windows)]
    {
        if let Some(xdg) = non_empty_abs_env("XDG_DATA_HOME") {
            push_unique(xdg.join("zenith"));
        }
        if let Some(xdg) = non_empty_abs_env("XDG_CACHE_HOME") {
            push_unique(xdg.join("zenith"));
        }
        if let Some(profile) = non_empty_abs_env("USERPROFILE") {
            let local = profile.join("AppData").join("Local").join("zenith");
            push_unique(local.join("cache"));
            push_unique(local);
        }
    }
    dirs
}

static KEY_PREFETCH: Mutex<Option<Prefetch>> = Mutex::new(None);

/// Start loading the HMAC key in the background. Call once, early in `main`;
/// [`verify`] picks up the result.
pub fn prefetch_hmac_key() {
    if let Some(dir) = zenith_data_dir() {
        *KEY_PREFETCH.lock().unwrap() = Some(Prefetch::spawn(dir));
    }
}

/// The prefetched key, or a synchronous load if nothing was prefetched.
/// Read-only: the host never creates or moves a key.
fn hmac_key() -> Result<Key> {
    let prefetch = KEY_PREFETCH.lock().unwrap().take();
    let key = match prefetch {
        Some(p) => p.join(),
        None => {
            let dir = zenith_data_dir().ok_or_else(|| {
                format_err!("cannot determine Zenith data directory (set XDG_DATA_HOME or HOME)")
            })?;
            zenith_keystore::load(&dir)
        }
    };
    key.map_err(|e| format_err!("{e}"))
}

pub fn sidecar_path(cwasm: &Path) -> PathBuf {
    let mut os = cwasm.as_os_str().to_os_string();
    os.push(".meta");
    PathBuf::from(os)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedMeta {
    pub compat_hash: String,
    pub wasm_blake3: String,
    pub cwasm_len: usize,
    pub epoch_interruption: bool,
    pub debug_symbols: bool,
}

/// Authenticated sidecar metadata paired with the exact `.cwasm` byte snapshot
/// that was length-checked and SHA-256 verified against the HMAC-signed sidecar.
#[derive(Debug)]
pub struct VerifiedArtifact {
    pub meta: VerifiedMeta,
    pub cwasm_bytes: Vec<u8>,
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn parse_hex_lower<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N * 2 {
        return None;
    }
    let bytes = s.as_bytes();
    let nibble = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            _ => None,
        }
    };
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = nibble(bytes[i * 2])?;
        let lo = nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn is_hex16_lower(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_hex64_lower(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Strictly parse and verify `.cwasm.meta` v2, returning both the verified
/// metadata and the exact `.cwasm` byte snapshot. `key` is called only after the
/// `.cwasm` was read and hashed, so a prefetch overlaps with that work.
pub fn verify_with_key(
    cwasm: &Path,
    expect_compat_hash: Option<&str>,
    expect_wasm_blake3: Option<&str>,
    key: impl FnOnce() -> Result<Key>,
) -> Result<VerifiedArtifact> {
    let meta_path = sidecar_path(cwasm);
    let meta_bytes = read_cache_file(&meta_path, MAX_CWASM_META_BYTES)
        .map_err(|e| format_err!("cannot read sidecar {}: {e}", meta_path.display()))?;
    let text = String::from_utf8(meta_bytes)
        .map_err(|_| format_err!("meta: {} is not valid UTF-8", meta_path.display()))?;

    if text.contains('\r') {
        bail!("meta: CR / CRLF line endings are not allowed in {}", meta_path.display());
    }
    let Some(body_no_trailing) = text.strip_suffix('\n') else {
        bail!("meta: {} must end with a single LF newline", meta_path.display());
    };
    let lines: Vec<&str> = body_no_trailing.split('\n').collect();
    if lines.len() != EXPECTED_KEYS.len() {
        bail!(
            "meta: expected exactly {} lines in {}, found {}",
            EXPECTED_KEYS.len(),
            meta_path.display(),
            lines.len()
        );
    }

    let mut values: [&str; 12] = [""; 12];
    for (idx, (line, &expected_key)) in lines.iter().zip(EXPECTED_KEYS.iter()).enumerate() {
        if line.is_empty() {
            bail!("meta line {}: blank lines are not allowed", idx + 1);
        }
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| format_err!("meta line {}: expected key=value", idx + 1))?;
        if k != expected_key {
            bail!(
                "meta line {}: expected key `{expected_key}`, found `{k}`",
                idx + 1
            );
        }
        values[idx] = v;
    }

    let cwasm_bytes = read_cache_file(cwasm, MAX_CWASM_BYTES)
        .map_err(|e| format_err!("cannot read {}: {e}", cwasm.display()))?;
    let actual_sha = Sha256::digest(&cwasm_bytes);

    // Constant-time HMAC-SHA256 verification over the exact UTF-8 bytes of the
    // first 11 lines (each terminated with '\n', up through `cwasm_sha256=<hex>\n`).
    let provided_hmac = parse_hex_lower::<32>(values[11])
        .ok_or_else(|| format_err!("meta: meta_hmac is not 64 lowercase hex digits"))?;
    let payload_end = text
        .find("\nmeta_hmac=")
        .map(|pos| pos + 1)
        .ok_or_else(|| format_err!("meta: missing meta_hmac line"))?;
    let unsigned_payload = &text[..payload_end];
    let mut mac = HmacSha256::new_from_slice(&key()?)
        .map_err(|e| format_err!("HMAC initialization failed: {e}"))?;
    mac.update(unsigned_payload.as_bytes());
    mac.verify_slice(&provided_hmac).map_err(|_| {
        format_err!(
            "meta: meta_hmac mismatch for {}: sidecar forged, corrupted, or signed with a different key",
            meta_path.display()
        )
    })?;

    let expect = |idx: usize, want: &str| -> Result<()> {
        let k = EXPECTED_KEYS[idx];
        if values[idx] != want {
            bail!("meta: {k}={} but this host requires {k}={want}", values[idx]);
        }
        Ok(())
    };
    expect(0, META_FORMAT)?;
    expect(1, WASMTIME_VERSION)?;
    expect(2, std::env::consts::ARCH)?;
    expect(3, std::env::consts::OS)?;
    // DEC-002: epoch interruption is unconditionally required.
    expect(4, "true")?;
    expect(5, "true")?;

    let debug_symbols = match values[6] {
        "true" => true,
        "false" => false,
        other => bail!("meta: invalid debug_symbols `{other}` (expected true or false)"),
    };

    let compat_hash = values[7];
    if !is_hex16_lower(compat_hash) {
        bail!("meta: compat_hash `{compat_hash}` is not 16 lowercase hex digits");
    }
    if let Some(want) = expect_compat_hash {
        let want = want.trim().to_ascii_lowercase();
        if compat_hash != want {
            bail!("meta: compat_hash={compat_hash} does not match --expect-compat-hash {want}");
        }
    }

    let wasm_blake3 = values[8];
    if !is_hex64_lower(wasm_blake3) {
        bail!("meta: wasm_blake3 `{wasm_blake3}` is not 64 lowercase hex digits");
    }
    if let Some(want) = expect_wasm_blake3 {
        let want = want.trim().to_ascii_lowercase();
        if wasm_blake3 != want {
            bail!("meta: wasm_blake3={wasm_blake3} does not match --expect-wasm-blake3 {want}");
        }
    }

    let cwasm_len_str = values[9];
    if cwasm_len_str.is_empty() || !cwasm_len_str.bytes().all(|b| b.is_ascii_digit()) {
        bail!("meta: cwasm_len `{cwasm_len_str}` is not a decimal integer");
    }
    let cwasm_len: usize = cwasm_len_str
        .parse()
        .map_err(|_| format_err!("meta: cwasm_len `{cwasm_len_str}` overflows usize"))?;
    if cwasm_len.to_string() != cwasm_len_str {
        bail!("meta: cwasm_len `{cwasm_len_str}` is not canonical decimal");
    }
    let expected_sha = parse_hex_lower::<32>(values[10])
        .ok_or_else(|| format_err!("meta: cwasm_sha256 is not 64 lowercase hex digits"))?;

    if cwasm_bytes.len() != cwasm_len {
        bail!(
            "meta: cwasm_len={cwasm_len} but file has {} bytes",
            cwasm_bytes.len()
        );
    }
    if actual_sha.as_slice() != expected_sha.as_slice() {
        bail!(
            "meta: cwasm_sha256 mismatch (sidecar {}, file {}): .cwasm corrupted or replaced",
            values[10],
            hex_lower(actual_sha.as_slice())
        );
    }

    Ok(VerifiedArtifact {
        meta: VerifiedMeta {
            compat_hash: compat_hash.to_string(),
            wasm_blake3: wasm_blake3.to_string(),
            cwasm_len,
            epoch_interruption: true,
            debug_symbols,
        },
        cwasm_bytes,
    })
}

/// Validates the sidecar and snapshots the `.cwasm` using the per-user cache HMAC key.
pub fn verify(
    cwasm: &Path,
    expect_compat_hash: Option<&str>,
    expect_wasm_blake3: Option<&str>,
) -> Result<VerifiedArtifact> {
    verify_with_key(cwasm, expect_compat_hash, expect_wasm_blake3, hmac_key)
}

/// Pre-engine verification step so `build_engine_with` can match `debug_symbols`
/// and deserialization uses the exact authenticated byte snapshot (no TOCTOU).
/// Returns `Ok(None)` when `--skip-meta-check` (test-only) is passed.
pub fn verify_for_host(
    cwasm: &Path,
    expect_compat_hash: Option<&str>,
    expect_wasm_blake3: Option<&str>,
    skip_meta_check: bool,
) -> Result<Option<VerifiedArtifact>> {
    if skip_meta_check {
        #[cfg(debug_assertions)]
        {
            eprintln!(
                "zenith-host: WARNING --skip-meta-check: sidecar NOT verified (test-only; Wasmtime's built-in check still applies)"
            );
            return Ok(None);
        }
        #[cfg(not(debug_assertions))]
        bail!("--skip-meta-check is disabled in release builds");
    }
    let artifact = verify(cwasm, expect_compat_hash, expect_wasm_blake3)?;
    eprintln!(
        "zenith-host: meta OK (compat_hash={}, wasm_blake3={}, cwasm_len={}, debug_symbols={}, epoch_interruption={})",
        artifact.meta.compat_hash,
        &artifact.meta.wasm_blake3[..16],
        artifact.meta.cwasm_len,
        artifact.meta.debug_symbols,
        artifact.meta.epoch_interruption
    );
    Ok(Some(artifact))
}

/// Deserialize a `.cwasm` component directly from the authenticated in-memory
/// snapshot returned by [`verify_for_host`], eliminating path reopen TOCTOU.
pub fn deserialize_verified(
    engine: &Engine,
    artifact: &VerifiedArtifact,
    cwasm: &Path,
) -> Result<Component> {
    // SAFETY: `Component::deserialize` trusts that the bytes are a genuine
    // Wasmtime artifact. `verify_for_host` authenticated the sidecar
    // (HMAC-SHA256) and tied it (length + SHA-256) to this exact byte slice
    // in memory, so no post-verify filesystem swap or truncation can occur.
    let component = unsafe { Component::deserialize(engine, &artifact.cwasm_bytes) }
        .map_err(|e| format_err!("wasmtime rejected {}: {e:#}", cwasm.display()))?;
    Ok(component)
}

/// TEST-ONLY: load an unverified `.cwasm` into memory when `--skip-meta-check`
/// is explicitly passed (debug builds only).
#[cfg(debug_assertions)]
pub fn load_unverified_test_only(engine: &Engine, cwasm: &Path) -> Result<Component> {
    let bytes = read_cache_file(cwasm, MAX_CWASM_BYTES)
        .map_err(|e| format_err!("cannot read {}: {e}", cwasm.display()))?;
    // SAFETY: Test-only `--skip-meta-check` path explicitly opted out of
    // sidecar authentication. Reading once into memory still avoids a reopen
    // TOCTOU race and Wasmtime validates its embedded engine header.
    let component = unsafe { Component::deserialize(engine, &bytes) }
        .map_err(|e| format_err!("wasmtime rejected {}: {e:#}", cwasm.display()))?;
    Ok(component)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    struct Tmp(PathBuf);
    impl Tmp {
        fn new(tag: &str) -> Self {
            let pid = std::process::id();
            for _ in 0..1024 {
                let seq = SEQ.fetch_add(1, Ordering::Relaxed);
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos());
                let p = std::env::temp_dir().join(format!("zenith-meta-{tag}-{pid}-{nanos}-{seq}"));
                match fs::create_dir(&p) {
                    Ok(()) => return Self(p),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("failed to create temp dir: {e}"),
                }
            }
            panic!("exhausted temp dir attempts");
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const SAMPLE_BLAKE3: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn sign_meta_raw(body: &str, key: &[u8; 32]) -> String {
        let mut mac = HmacSha256::new_from_slice(key).unwrap();
        mac.update(body.as_bytes());
        let tag = hex_lower(&mac.finalize().into_bytes());
        format!("{body}meta_hmac={tag}\n")
    }

    fn sign_meta(
        cwasm_bytes: &[u8],
        key: &[u8; 32],
        epoch: bool,
        debug: bool,
        wasm_blake3: &str,
    ) -> String {
        let sha = hex_lower(Sha256::digest(cwasm_bytes).as_slice());
        let body = format!(
            "format={META_FORMAT}\n\
             wasmtime_version={WASMTIME_VERSION}\n\
             arch={}\n\
             os={}\n\
             epoch_interruption={epoch}\n\
             component_model_async=true\n\
             debug_symbols={debug}\n\
             compat_hash=0123456789abcdef\n\
             wasm_blake3={wasm_blake3}\n\
             cwasm_len={}\n\
             cwasm_sha256={sha}\n",
            std::env::consts::ARCH,
            std::env::consts::OS,
            cwasm_bytes.len(),
        );
        sign_meta_raw(&body, key)
    }

    #[test]
    fn valid_meta_v2_passes_and_returns_authenticated_bytes() {
        let t = Tmp::new("ok");
        let key = [0x42u8; 32];
        let cwasm = t.0.join("app.cwasm");
        let payload = b"fake-cwasm-payload";
        fs::write(&cwasm, payload).unwrap();

        for debug in [false, true] {
            fs::write(
                sidecar_path(&cwasm),
                sign_meta(payload, &key, true, debug, SAMPLE_BLAKE3),
            )
            .unwrap();
            let v = verify_with_key(
                &cwasm,
                Some("  0123456789ABCDEF "),
                Some(&SAMPLE_BLAKE3.to_ascii_uppercase()),
                || Ok(key),
            )
            .unwrap();
            assert_eq!(v.meta.compat_hash, "0123456789abcdef");
            assert_eq!(v.meta.wasm_blake3, SAMPLE_BLAKE3);
            assert_eq!(v.meta.cwasm_len, payload.len());
            assert!(v.meta.epoch_interruption);
            assert_eq!(v.meta.debug_symbols, debug);
            assert_eq!(v.cwasm_bytes, payload);
        }
    }

    #[test]
    fn tampered_cwasm_or_meta_or_wrong_key_or_pins_rejected() {
        let t = Tmp::new("tamper");
        let key = [0x11u8; 32];
        let wrong_key = [0x22u8; 32];
        let cwasm = t.0.join("app.cwasm");
        let payload = b"original-bytes";
        fs::write(&cwasm, payload).unwrap();
        let meta = sign_meta(payload, &key, true, false, SAMPLE_BLAKE3);
        fs::write(sidecar_path(&cwasm), &meta).unwrap();

        // Missing key.
        assert!(verify_with_key(&cwasm, None, None, || bail!("no key")).is_err());
        // Wrong key.
        assert!(verify_with_key(&cwasm, None, None, || Ok(wrong_key)).is_err());
        // Tampered sidecar field.
        let tampered_meta = meta.replace("debug_symbols=false", "debug_symbols=true");
        fs::write(sidecar_path(&cwasm), &tampered_meta).unwrap();
        assert!(verify_with_key(&cwasm, None, None, || Ok(key)).is_err());
        // Restore sidecar, tamper .cwasm byte.
        fs::write(sidecar_path(&cwasm), &meta).unwrap();
        fs::write(&cwasm, b"corrupt!-bytes").unwrap();
        assert!(verify_with_key(&cwasm, None, None, || Ok(key)).is_err());
        // Wrong compat_hash pin and wrong wasm_blake3 pin.
        fs::write(&cwasm, payload).unwrap();
        assert!(verify_with_key(&cwasm, Some("fedcba9876543210"), None, || Ok(key)).is_err());
        let bad_b3 = "f".repeat(64);
        assert!(verify_with_key(&cwasm, None, Some(&bad_b3), || Ok(key)).is_err());
        // Extra unknown key rejected.
        fs::write(sidecar_path(&cwasm), format!("{meta}extra=1\n")).unwrap();
        assert!(verify_with_key(&cwasm, None, None, || Ok(key)).is_err());
        // Invalid wasm_blake3 format (even if HMAC-signed).
        fs::write(
            sidecar_path(&cwasm),
            sign_meta(payload, &key, true, false, "not-a-blake3-hash"),
        )
        .unwrap();
        assert!(verify_with_key(&cwasm, None, None, || Ok(key)).is_err());
        fs::write(
            sidecar_path(&cwasm),
            sign_meta(payload, &key, true, false, &SAMPLE_BLAKE3.to_ascii_uppercase()),
        )
        .unwrap();
        assert!(verify_with_key(&cwasm, None, None, || Ok(key)).is_err());
    }

    #[test]
    fn strict_canonical_lf_only_12_line_format_enforced() {
        let t = Tmp::new("strict");
        let key = [0x66u8; 32];
        let cwasm = t.0.join("app.cwasm");
        let payload = b"cwasm";
        fs::write(&cwasm, payload).unwrap();
        let meta = sign_meta(payload, &key, true, false, SAMPLE_BLAKE3);

        // CRLF rejected.
        fs::write(sidecar_path(&cwasm), meta.replace('\n', "\r\n")).unwrap();
        assert!(verify_with_key(&cwasm, None, None, || Ok(key)).is_err());

        // Missing trailing newline rejected.
        fs::write(sidecar_path(&cwasm), meta.trim_end_matches('\n')).unwrap();
        assert!(verify_with_key(&cwasm, None, None, || Ok(key)).is_err());

        // Blank line rejected.
        fs::write(sidecar_path(&cwasm), format!("\n{meta}")).unwrap();
        assert!(verify_with_key(&cwasm, None, None, || Ok(key)).is_err());

        // Reordered lines (even with valid HMAC over reordered body!) rejected.
        let sha = hex_lower(Sha256::digest(payload).as_slice());
        let reordered = format!(
            "wasmtime_version={WASMTIME_VERSION}\n\
             format={META_FORMAT}\n\
             arch={}\n\
             os={}\n\
             epoch_interruption=true\n\
             component_model_async=true\n\
             debug_symbols=false\n\
             compat_hash=0123456789abcdef\n\
             wasm_blake3={SAMPLE_BLAKE3}\n\
             cwasm_len={}\n\
             cwasm_sha256={sha}\n",
            std::env::consts::ARCH,
            std::env::consts::OS,
            payload.len(),
        );
        fs::write(sidecar_path(&cwasm), sign_meta_raw(&reordered, &key)).unwrap();
        assert!(verify_with_key(&cwasm, None, None, || Ok(key)).is_err());

        // Non-canonical cwasm_len (`+5`, `00042`, `00`) rejected even with valid HMAC.
        let plus_len = format!(
            "format={META_FORMAT}\n\
             wasmtime_version={WASMTIME_VERSION}\n\
             arch={}\n\
             os={}\n\
             epoch_interruption=true\n\
             component_model_async=true\n\
             debug_symbols=false\n\
             compat_hash=0123456789abcdef\n\
             wasm_blake3={SAMPLE_BLAKE3}\n\
             cwasm_len=+{}\n\
             cwasm_sha256={sha}\n",
            std::env::consts::ARCH,
            std::env::consts::OS,
            payload.len(),
        );
        fs::write(sidecar_path(&cwasm), sign_meta_raw(&plus_len, &key)).unwrap();
        assert!(verify_with_key(&cwasm, None, None, || Ok(key)).is_err());

        let zero_padded_len = format!(
            "format={META_FORMAT}\n\
             wasmtime_version={WASMTIME_VERSION}\n\
             arch={}\n\
             os={}\n\
             epoch_interruption=true\n\
             component_model_async=true\n\
             debug_symbols=false\n\
             compat_hash=0123456789abcdef\n\
             wasm_blake3={SAMPLE_BLAKE3}\n\
             cwasm_len={:05}\n\
             cwasm_sha256={sha}\n",
            std::env::consts::ARCH,
            std::env::consts::OS,
            payload.len(),
        );
        fs::write(sidecar_path(&cwasm), sign_meta_raw(&zero_padded_len, &key)).unwrap();
        let err = verify_with_key(&cwasm, None, None, || Ok(key)).unwrap_err();
        assert!(err.to_string().contains("not canonical decimal"), "{err}");

        // Legacy 11-line (missing wasm_blake3) rejected.
        let legacy = format!(
            "format={META_FORMAT}\n\
             wasmtime_version={WASMTIME_VERSION}\n\
             arch={}\n\
             os={}\n\
             epoch_interruption=true\n\
             component_model_async=true\n\
             debug_symbols=false\n\
             compat_hash=0123456789abcdef\n\
             cwasm_len={}\n\
             cwasm_sha256={sha}\n",
            std::env::consts::ARCH,
            std::env::consts::OS,
            payload.len(),
        );
        fs::write(sidecar_path(&cwasm), sign_meta_raw(&legacy, &key)).unwrap();
        assert!(verify_with_key(&cwasm, None, None, || Ok(key)).is_err());
    }

    #[test]
    fn epoch_interruption_false_is_unconditionally_rejected() {
        let t = Tmp::new("epoch");
        let key = [0x33u8; 32];
        let cwasm = t.0.join("app.cwasm");
        let payload = b"cwasm";
        fs::write(&cwasm, payload).unwrap();
        fs::write(
            sidecar_path(&cwasm),
            sign_meta(payload, &key, false, false, SAMPLE_BLAKE3),
        )
        .unwrap();

        let err = verify_with_key(&cwasm, None, None, || Ok(key)).unwrap_err();
        assert!(err.to_string().contains("epoch_interruption=true"), "{err}");
    }
}
