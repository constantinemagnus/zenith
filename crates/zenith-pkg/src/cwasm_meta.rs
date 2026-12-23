use std::fs::{File, OpenOptions};
use std::hash::Hasher;
use std::io::Read;
use std::path::{Path, PathBuf};

use hmac::{Hmac, Mac};
use zenith_keystore::Key;
use zenith_keystore::fsutil::{MAX_CWASM_BYTES, MAX_CWASM_META_BYTES, read_cache_file};
use sha2::{Digest, Sha256};

use crate::paths::write_file_atomic;
use crate::{PkgError, Result};

type HmacSha256 = Hmac<Sha256>;

pub const META_FORMAT: &str = "zenith-cwasm-meta-v2";
pub const WASMTIME_VERSION: &str = "51.0.2";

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

/// Deterministic 64-bit FNV-1a hasher used for `engine.precompile_compatibility_hash()`
/// so both `zenith-compile` and `zenith-host` produce identical 16-hex `compat_hash` strings.
pub struct Fnv1a64(u64);

impl Default for Fnv1a64 {
    fn default() -> Self {
        Self::new()
    }
}

impl Fnv1a64 {
    pub fn new() -> Self {
        Self(0xcbf29ce484222325)
    }

    pub fn update(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 ^= u64::from(b);
            self.0 = self.0.wrapping_mul(0x100000001b3);
        }
    }
}

impl Hasher for Fnv1a64 {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        self.update(bytes);
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex_lower(&digest)
}

pub fn sha256_reader(mut reader: impl Read) -> Result<String> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_lower(&hasher.finalize()))
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let file = open_regular_nofollow_read(path)?;
    sha256_reader(file)
}

pub fn blake3_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

/// Open an existing regular file for reading without following symlinks or blocking on FIFOs.
pub fn open_regular_nofollow_read(path: &Path) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(PkgError::MetaVerify(format!(
            "path `{}` is not a regular file",
            path.display()
        )));
    }
    Ok(file)
}

pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn decode_hex(s: &str) -> Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err(PkgError::MetaVerify(format!("invalid lowercase hex string `{s}`")));
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for &[hi, lo] in bytes.as_chunks::<2>().0 {
        let hi = hex_val(hi)?;
        let lo = hex_val(lo)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_val(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(PkgError::MetaVerify("invalid lowercase hex digit".into())),
    }
}

pub fn sidecar_path(cwasm_path: &Path) -> PathBuf {
    let mut os = cwasm_path.as_os_str().to_os_string();
    os.push(".meta");
    PathBuf::from(os)
}

#[derive(Debug, Clone)]
pub struct CwasmMetaParams<'a> {
    pub arch: &'a str,
    pub os: &'a str,
    pub epoch_interruption: bool,
    pub component_model_async: bool,
    pub debug_symbols: bool,
    pub compat_hash: &'a str,
    pub wasm_blake3: &'a str,
    pub cwasm_len: usize,
    pub cwasm_sha256: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCwasmMeta {
    pub arch: String,
    pub os: String,
    pub epoch_interruption: bool,
    pub component_model_async: bool,
    pub debug_symbols: bool,
    pub compat_hash: String,
    pub wasm_blake3: String,
    pub cwasm_len: usize,
    pub cwasm_sha256: String,
}

/// Exact UTF-8 concatenation of the first 11 `key=value\n` lines in canonical order.
pub fn format_unsigned_payload(params: &CwasmMetaParams<'_>) -> String {
    format!(
        "format={META_FORMAT}\n\
         wasmtime_version={WASMTIME_VERSION}\n\
         arch={}\n\
         os={}\n\
         epoch_interruption={}\n\
         component_model_async={}\n\
         debug_symbols={}\n\
         compat_hash={}\n\
         wasm_blake3={}\n\
         cwasm_len={}\n\
         cwasm_sha256={}\n",
        params.arch,
        params.os,
        params.epoch_interruption,
        params.component_model_async,
        params.debug_symbols,
        params.compat_hash,
        params.wasm_blake3,
        params.cwasm_len,
        params.cwasm_sha256,
    )
}

pub fn compute_meta_hmac(key: &Key, unsigned_payload: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts 32-byte key");
    mac.update(unsigned_payload.as_bytes());
    hex_lower(&mac.finalize().into_bytes())
}

pub fn build_signed_meta(key: &Key, params: &CwasmMetaParams<'_>) -> String {
    let payload = format_unsigned_payload(params);
    let mac_hex = compute_meta_hmac(key, &payload);
    format!("{payload}meta_hmac={mac_hex}\n")
}

#[allow(clippy::too_many_arguments)]
pub fn sign_and_write_meta(
    cwasm_path: &Path,
    cwasm_bytes: &[u8],
    key: &Key,
    epoch_interruption: bool,
    component_model_async: bool,
    debug_symbols: bool,
    compat_hash: &str,
    wasm_blake3: &str,
) -> Result<PathBuf> {
    if !is_lower_hex_len(compat_hash, 16) {
        return Err(PkgError::MetaVerify(format!(
            "compat_hash `{compat_hash}` must be 16 lowercase hex digits"
        )));
    }
    if !is_lower_hex_len(wasm_blake3, 64) {
        return Err(PkgError::MetaVerify(format!(
            "wasm_blake3 `{wasm_blake3}` must be 64 lowercase hex digits"
        )));
    }
    let cwasm_sha256 = sha256_hex(cwasm_bytes);
    let params = CwasmMetaParams {
        arch: std::env::consts::ARCH,
        os: std::env::consts::OS,
        epoch_interruption,
        component_model_async,
        debug_symbols,
        compat_hash,
        wasm_blake3,
        cwasm_len: cwasm_bytes.len(),
        cwasm_sha256: &cwasm_sha256,
    };
    let meta_contents = build_signed_meta(key, &params);
    let meta_path = sidecar_path(cwasm_path);
    write_file_atomic(&meta_path, meta_contents.as_bytes(), Some(0o644))?;
    Ok(meta_path)
}

pub fn verify_cwasm_meta(
    cwasm_path: &Path,
    key: &Key,
    expect_compat_hash: Option<&str>,
    expect_wasm_blake3: Option<&str>,
) -> Result<VerifiedCwasmMeta> {
    let meta_path = sidecar_path(cwasm_path);
    let meta_bytes = read_cache_file(&meta_path, MAX_CWASM_META_BYTES).map_err(|e| {
        PkgError::MetaVerify(format!(
            "cannot read sidecar `{}`: {e}",
            meta_path.display()
        ))
    })?;
    let meta_text = String::from_utf8(meta_bytes).map_err(|_| {
        PkgError::MetaVerify(format!(
            "sidecar `{}` is not valid UTF-8",
            meta_path.display()
        ))
    })?;

    if meta_text.contains('\r') {
        return Err(PkgError::MetaVerify("CR not allowed in `.cwasm.meta`".into()));
    }
    if !meta_text.ends_with('\n') {
        return Err(PkgError::MetaVerify("meta file must end with trailing LF".into()));
    }
    let lines: Vec<&str> = meta_text
        .strip_suffix('\n')
        .unwrap_or(&meta_text)
        .split('\n')
        .collect();
    if lines.len() != EXPECTED_KEYS.len() {
        return Err(PkgError::MetaVerify(format!(
            "expected {} lines in `.cwasm.meta`, found {}",
            EXPECTED_KEYS.len(),
            lines.len()
        )));
    }

    let mut values: [&str; 12] = [""; 12];
    for (idx, (line, expected_key)) in lines.iter().zip(EXPECTED_KEYS.iter()).enumerate() {
        if line.is_empty() {
            return Err(PkgError::MetaVerify(format!(
                "blank line not allowed at line {}",
                idx + 1
            )));
        }
        let (k, v) = line.split_once('=').ok_or_else(|| {
            PkgError::MetaVerify(format!("malformed line {}: missing `=`", idx + 1))
        })?;
        if k != *expected_key {
            return Err(PkgError::MetaVerify(format!(
                "unexpected key `{k}` on line {} (expected `{expected_key}`)",
                idx + 1
            )));
        }
        values[idx] = v;
    }

    if values[0] != META_FORMAT {
        return Err(PkgError::MetaVerify(format!(
            "unsupported format `{}` (expected `{META_FORMAT}`)",
            values[0]
        )));
    }
    if values[1] != WASMTIME_VERSION {
        return Err(PkgError::MetaVerify(format!(
            "wasmtime_version `{}` != `{WASMTIME_VERSION}`",
            values[1]
        )));
    }
    if values[2] != std::env::consts::ARCH || values[3] != std::env::consts::OS {
        return Err(PkgError::MetaVerify(format!(
            "target mismatch `{}/{}` != `{}/{}`",
            values[2],
            values[3],
            std::env::consts::ARCH,
            std::env::consts::OS
        )));
    }

    let epoch_interruption = parse_bool("epoch_interruption", values[4])?;
    if !epoch_interruption {
        return Err(PkgError::MetaVerify(
            "epoch_interruption must be true".into(),
        ));
    }
    let component_model_async = parse_bool("component_model_async", values[5])?;
    if !component_model_async {
        return Err(PkgError::MetaVerify(
            "component_model_async must be true".into(),
        ));
    }
    let debug_symbols = parse_bool("debug_symbols", values[6])?;
    let compat_hash = values[7];
    if !is_lower_hex_len(compat_hash, 16) {
        return Err(PkgError::MetaVerify(format!(
            "compat_hash `{compat_hash}` is not 16 lowercase hex digits"
        )));
    }
    if let Some(want) = expect_compat_hash {
        let want_norm = want.trim().to_ascii_lowercase();
        if compat_hash != want_norm {
            return Err(PkgError::MetaVerify(format!(
                "compat_hash `{compat_hash}` does not match expected `{want_norm}`"
            )));
        }
    }

    let wasm_blake3 = values[8];
    if !is_lower_hex_len(wasm_blake3, 64) {
        return Err(PkgError::MetaVerify(format!(
            "wasm_blake3 `{wasm_blake3}` is not 64 lowercase hex digits"
        )));
    }
    if let Some(want) = expect_wasm_blake3 {
        let want_norm = want.trim().to_ascii_lowercase();
        if wasm_blake3 != want_norm {
            return Err(PkgError::MetaVerify(format!(
                "wasm_blake3 `{wasm_blake3}` does not match expected `{want_norm}`"
            )));
        }
    }

    let cwasm_len: usize = values[9]
        .parse()
        .map_err(|_| PkgError::MetaVerify(format!("invalid cwasm_len `{}`", values[9])))?;
    if cwasm_len.to_string() != values[9] {
        return Err(PkgError::MetaVerify(format!(
            "non-canonical cwasm_len `{}`",
            values[9]
        )));
    }
    let cwasm_sha256 = values[10];
    if !is_lower_hex_len(cwasm_sha256, 64) {
        return Err(PkgError::MetaVerify(
            "cwasm_sha256 must be 64 lowercase hex digits".into(),
        ));
    }
    let meta_hmac_hex = values[11];
    let meta_hmac_bytes = decode_hex(meta_hmac_hex)?;
    if meta_hmac_bytes.len() != 32 {
        return Err(PkgError::MetaVerify(
            "meta_hmac must be 64 lowercase hex digits".into(),
        ));
    }

    // Reconstruct exact unsigned payload (first 11 lines including trailing '\n').
    let payload_end = meta_text
        .find("\nmeta_hmac=")
        .map(|pos| pos + 1)
        .ok_or_else(|| PkgError::MetaVerify("missing meta_hmac line".into()))?;
    let unsigned_payload = &meta_text[..payload_end];

    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts 32-byte key");
    mac.update(unsigned_payload.as_bytes());
    mac.verify_slice(&meta_hmac_bytes)
        .map_err(|_| PkgError::MetaVerify("meta_hmac verification failed".into()))?;

    let cwasm_bytes = read_cache_file(cwasm_path, MAX_CWASM_BYTES).map_err(|e| {
        PkgError::MetaVerify(format!("cannot read `{}`: {e}", cwasm_path.display()))
    })?;
    if cwasm_bytes.len() != cwasm_len {
        return Err(PkgError::MetaVerify(format!(
            "cwasm_len mismatch: meta={cwasm_len}, actual={}",
            cwasm_bytes.len()
        )));
    }
    let actual_sha256 = sha256_hex(&cwasm_bytes);
    if actual_sha256 != cwasm_sha256 {
        return Err(PkgError::MetaVerify(
            "cwasm_sha256 mismatch".into(),
        ));
    }

    Ok(VerifiedCwasmMeta {
        arch: values[2].to_string(),
        os: values[3].to_string(),
        epoch_interruption,
        component_model_async,
        debug_symbols,
        compat_hash: compat_hash.to_string(),
        wasm_blake3: wasm_blake3.to_string(),
        cwasm_len,
        cwasm_sha256: cwasm_sha256.to_string(),
    })
}

fn parse_bool(field: &str, v: &str) -> Result<bool> {
    match v {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(PkgError::MetaVerify(format!(
            "invalid boolean for {field}: `{v}`"
        ))),
    }
}

fn is_lower_hex_len(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Deterministic AOT cache key covering:
/// `(blake3(wasm), runtime_build, compat_hash, target, cpu_features, compile_flags)`.
pub fn compute_aot_cache_key(
    wasm_blake3_hex: &str,
    runtime_build: &str,
    compat_hash: &str,
    arch: &str,
    os: &str,
    cpu_features: &str,
    compile_flags: &str,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"zenith-aot-cache-v1\n");
    for field in [
        wasm_blake3_hex,
        runtime_build,
        compat_hash,
        arch,
        os,
        cpu_features,
        compile_flags,
    ] {
        hasher.update(&(field.len() as u64).to_le_bytes());
        hasher.update(field.as_bytes());
        hasher.update(b"\0");
    }
    hasher.finalize().to_hex().to_string()
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn sign_verify_and_tamper_detection() {
        let dir = std::env::temp_dir().join(format!("zenith-meta-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let key: Key = [0x24; 32];
        let cwasm = dir.join("app.cwasm");
        let payload = b"fake-cwasm-payload";
        let wasm_blake3 = blake3_hex(b"fake-wasm-input");
        let other_wasm_blake3 = blake3_hex(b"different-wasm-input");
        fs::write(&cwasm, payload).unwrap();

        let meta_path = sign_and_write_meta(
            &cwasm,
            payload,
            &key,
            true,
            true,
            false,
            "0123456789abcdef",
            &wasm_blake3,
        )
        .unwrap();

        // Check exact 12-line canonical format
        let text = fs::read_to_string(&meta_path).unwrap();
        assert!(text.ends_with('\n'));
        assert!(!text.contains('\r'));
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 12);
        assert_eq!(lines[0], "format=zenith-cwasm-meta-v2");
        assert_eq!(lines[1], "wasmtime_version=51.0.2");
        assert_eq!(lines[8], format!("wasm_blake3={wasm_blake3}"));
        assert!(lines[11].starts_with("meta_hmac="));

        // Verify passes (including uppercase/trimmed normalization)
        let v = verify_cwasm_meta(
            &cwasm,
            &key,
            Some("  0123456789ABCDEF "),
            Some(&format!(" {} ", wasm_blake3.to_ascii_uppercase())),
        )
        .unwrap();
        assert!(v.epoch_interruption);
        assert!(!v.debug_symbols);
        assert_eq!(v.wasm_blake3, wasm_blake3);

        // Wrong compat_hash fails
        assert!(verify_cwasm_meta(&cwasm, &key, Some("fedcba9876543210"), None).is_err());

        // Cache-swap: wrong wasm_blake3 fails
        assert!(verify_cwasm_meta(&cwasm, &key, None, Some(&other_wasm_blake3)).is_err());

        // CRLF rejected
        let crlf_meta = text.replace('\n', "\r\n");
        fs::write(&meta_path, &crlf_meta).unwrap();
        assert!(verify_cwasm_meta(&cwasm, &key, None, None).is_err());

        // Reordered lines rejected
        let mut reordered = lines.clone();
        reordered.swap(7, 8);
        fs::write(&meta_path, format!("{}\n", reordered.join("\n"))).unwrap();
        assert!(verify_cwasm_meta(&cwasm, &key, None, None).is_err());

        // Missing trailing LF rejected
        fs::write(&meta_path, text.trim_end_matches('\n')).unwrap();
        assert!(verify_cwasm_meta(&cwasm, &key, None, None).is_err());

        // epoch_interruption=false rejected even if validly HMAC-signed
        let no_epoch_meta = sign_and_write_meta(
            &cwasm,
            payload,
            &key,
            false,
            true,
            false,
            "0123456789abcdef",
            &wasm_blake3,
        )
        .unwrap();
        assert!(verify_cwasm_meta(&cwasm, &key, None, None).is_err());
        let _ = no_epoch_meta;

        // Tamper HMAC fails
        let bad_meta = text.replace("debug_symbols=false", "debug_symbols=true");
        fs::write(&meta_path, bad_meta).unwrap();
        assert!(verify_cwasm_meta(&cwasm, &key, None, None).is_err());

        // Restore meta, tamper cwasm fails
        fs::write(&meta_path, &text).unwrap();
        fs::write(&cwasm, b"tampered-cwasm-pay").unwrap();
        assert!(verify_cwasm_meta(&cwasm, &key, None, None).is_err());

        // Wrong key fails
        let wrong_key = [0x42u8; 32];
        fs::write(&cwasm, payload).unwrap();
        assert!(verify_cwasm_meta(&cwasm, &wrong_key, None, None).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_zero_padded_cwasm_len_even_when_hmac_valid() {
        let dir = std::env::temp_dir().join(format!("zenith-meta-pad-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let key = [0x11u8; 32];
        let payload = [0x42u8; 42];
        let cwasm = dir.join("padded.cwasm");
        fs::write(&cwasm, payload).unwrap();
        let meta_path = sidecar_path(&cwasm);
        let wasm_blake3 = blake3_hex(b"wasm-42");
        let cwasm_sha256 = sha256_hex(&payload);

        let build_meta = |len_str: &str| {
            let unsigned = format!(
                "format={META_FORMAT}\n\
                 wasmtime_version={WASMTIME_VERSION}\n\
                 arch={}\n\
                 os={}\n\
                 epoch_interruption=true\n\
                 component_model_async=true\n\
                 debug_symbols=false\n\
                 compat_hash=0123456789abcdef\n\
                 wasm_blake3={wasm_blake3}\n\
                 cwasm_len={len_str}\n\
                 cwasm_sha256={cwasm_sha256}\n",
                std::env::consts::ARCH,
                std::env::consts::OS,
            );
            let mac = compute_meta_hmac(&key, &unsigned);
            format!("{unsigned}meta_hmac={mac}\n")
        };

        // Positive fixture: canonical decimal "42" passes.
        fs::write(&meta_path, build_meta("42")).unwrap();
        let verified =
            verify_cwasm_meta(&cwasm, &key, Some("0123456789abcdef"), Some(&wasm_blake3))
                .unwrap();
        assert_eq!(verified.cwasm_len, 42);

        // Negative fixture: zero-padded decimal "00042" MUST be rejected.
        fs::write(&meta_path, build_meta("00042")).unwrap();
        let err = verify_cwasm_meta(
            &cwasm,
            &key,
            Some("0123456789abcdef"),
            Some(&wasm_blake3),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("non-canonical cwasm_len"),
            "unexpected error: {err}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn aot_cache_key_changes_on_every_input() {
        let base = compute_aot_cache_key("aaa", "0.1.0", "0123456789abcdef", "x86_64", "linux", "sse4.2", "opt=speed");
        assert_ne!(base, compute_aot_cache_key("aab", "0.1.0", "0123456789abcdef", "x86_64", "linux", "sse4.2", "opt=speed"));
        assert_ne!(base, compute_aot_cache_key("aaa", "0.1.1", "0123456789abcdef", "x86_64", "linux", "sse4.2", "opt=speed"));
        assert_ne!(base, compute_aot_cache_key("aaa", "0.1.0", "0123456789abcde0", "x86_64", "linux", "sse4.2", "opt=speed"));
        assert_ne!(base, compute_aot_cache_key("aaa", "0.1.0", "0123456789abcdef", "aarch64", "linux", "sse4.2", "opt=speed"));
        assert_ne!(base, compute_aot_cache_key("aaa", "0.1.0", "0123456789abcdef", "x86_64", "macos", "sse4.2", "opt=speed"));
        assert_ne!(base, compute_aot_cache_key("aaa", "0.1.0", "0123456789abcdef", "x86_64", "linux", "avx2", "opt=speed"));
        assert_ne!(base, compute_aot_cache_key("aaa", "0.1.0", "0123456789abcdef", "x86_64", "linux", "sse4.2", "opt=speed,debug=true"));
    }
}
