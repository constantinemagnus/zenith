use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use tar::{Archive, Builder, EntryType, Header};
use zenith_keystore::fsutil::is_windows_reserved_device_name;

use crate::cwasm_meta::{hex_lower, open_regular_nofollow_read};
use crate::manifest::Manifest;
use crate::paths::sibling_temp_path;
use crate::signing::read_small_file;
use crate::zsig::{
    MAX_ZSIG_FILE_BYTES, PinnedSigner, PublicKey, SigningKey, VerifiedSignatureSet, encode_zsig,
    evaluate_tofu_update, sign_bundle_transcript, verify_embedded_and_detached_zsig,
};
use crate::{PkgError, Result};

pub const MAX_COMPRESSED_BYTES: u64 = 128 * 1024 * 1024;
pub const MAX_DECOMPRESSED_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_SINGLE_FILE_BYTES: u64 = 128 * 1024 * 1024;
pub const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
pub const MAX_ENTRY_COUNT: usize = 2048;

const ZSTD_WINDOW_LOG_MAX: u32 = 27; // 128 MiB max back-reference window
const CONTENT_DIGEST_PREFIX: &str = "zenith-pkg-v1\n";
const SIGNATURE_ENTRY: &str = "app.zsig";

/// A reader that hard-caps total bytes yielded BEFORE the consumer allocates or parses them.
pub struct CappedReader<R> {
    inner: R,
    read_so_far: u64,
    limit: u64,
    label: &'static str,
}

impl<R> CappedReader<R> {
    pub fn new(inner: R, limit: u64, label: &'static str) -> Self {
        Self {
            inner,
            read_so_far: 0,
            limit,
            label,
        }
    }

    pub fn bytes_read(&self) -> u64 {
        self.read_so_far
    }
}

impl<R: Read> Read for CappedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = self.limit.saturating_sub(self.read_so_far);
        // Read up to remaining + 1 so we immediately detect overflow without hanging.
        let max_req = remaining.saturating_add(1).min(buf.len() as u64) as usize;
        if max_req == 0 && !buf.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{} exceeded limit of {} bytes", self.label, self.limit),
            ));
        }
        let n = self.inner.read(&mut buf[..max_req])?;
        self.read_so_far = self.read_so_far.saturating_add(n as u64);
        if self.read_so_far > self.limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{} exceeded limit of {} bytes", self.label, self.limit),
            ));
        }
        Ok(n)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureSource {
    Embedded,
    Detached,
}

#[derive(Debug, Clone)]
pub struct SignatureInfo {
    pub verified: VerifiedSignatureSet,
    /// `Embedded` also if an equal detached signature exists.
    pub source: SignatureSource,
}

impl SignatureInfo {
    pub fn to_pinned_signers(&self) -> Vec<PinnedSigner> {
        self.verified.to_pinned_signers()
    }
}

#[derive(Debug, Clone)]
pub struct VerifiedBundle {
    pub manifest: Manifest,
    pub content_blake3: String,
    /// All regular files verified in Pass 1: normalized path -> (byte_len, blake3_hex).
    pub entries: BTreeMap<String, (u64, String)>,
    pub signature: Option<SignatureInfo>,
    pub compressed_bytes: u64,
    pub decompressed_bytes: u64,
}

#[derive(Debug, Clone, Default)]
pub struct VerifyOptions {
    /// Accept a bundle that has no signature. One that does not verify is always an error.
    pub allow_unsigned: bool,
    /// Keys that must all have signed the bundle, even if `allow_unsigned` is set.
    pub explicit_pubkeys: Vec<PublicKey>,
    /// Defaults to `<bundle>.zsig`, if that exists.
    pub detached_sig_path: Option<PathBuf>,
    /// Pinned signers of the installed app that the bundle must satisfy (TOFU).
    pub pinned_signers: Vec<PinnedSigner>,
}

#[derive(Debug, Clone)]
pub struct PackInput<'a> {
    pub manifest_path: &'a Path,
    pub wasm_path: &'a Path,
    pub assets_dir: Option<&'a Path>,
    pub output_path: &'a Path,
    /// At most one key per suite. Empty packs an unsigned bundle.
    pub sign_keys: &'a [SigningKey],
    /// Public keys that must belong to `sign_keys`, in any order.
    pub expected_pubkeys: &'a [PublicKey],
}

#[derive(Debug, Clone)]
pub struct PackSummary {
    pub app_id: String,
    pub version: String,
    pub content_blake3: String,
    pub file_count: usize,
    pub compressed_bytes: u64,
    /// Sorted by suite. Empty if the bundle is unsigned.
    pub signers: Vec<PinnedSigner>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathRole {
    Manifest,
    Wasm,
    Signature,
    AssetFile,
    AssetDir,
}

fn validate_and_classify_path(raw: &[u8], is_dir: bool) -> Result<(String, PathRole)> {
    if raw.contains(&0) {
        return Err(PkgError::InvalidArchive("archive path contains NUL byte".into()));
    }
    let s = std::str::from_utf8(raw)
        .map_err(|_| PkgError::InvalidArchive("archive path is not valid UTF-8".into()))?;
    if s.is_empty() {
        return Err(PkgError::InvalidArchive("archive path is empty".into()));
    }
    if s.contains('\\') {
        return Err(PkgError::InvalidArchive(format!(
            "archive path `{s}` contains forbidden backslash"
        )));
    }
    if s.starts_with('/') {
        return Err(PkgError::InvalidArchive(format!(
            "archive path `{s}` must not be absolute"
        )));
    }
    if s.chars().any(|c| c.is_control()) {
        return Err(PkgError::InvalidArchive(format!(
            "archive path `{s}` contains control characters"
        )));
    }

    let trimmed = if is_dir {
        s.strip_suffix('/').unwrap_or(s)
    } else {
        if s.ends_with('/') {
            return Err(PkgError::InvalidArchive(format!(
                "regular file path `{s}` must not end with `/`"
            )));
        }
        s
    };

    if trimmed.is_empty() {
        return Err(PkgError::InvalidArchive(format!("invalid archive path `{s}`")));
    }

    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.contains(':') {
            return Err(PkgError::InvalidArchive(format!(
                "archive path `{s}` contains forbidden component `{seg}`"
            )));
        }
        if seg.ends_with('.') || seg.ends_with(' ') {
            return Err(PkgError::InvalidArchive(format!(
                "archive path `{s}` contains component `{seg}` with trailing dot or space"
            )));
        }
        if is_windows_reserved_device_name(seg) {
            return Err(PkgError::InvalidArchive(format!(
                "archive path `{s}` contains Windows reserved device name `{seg}`"
            )));
        }
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.ends_with(".cwasm") || lower.ends_with(".cwasm.meta") {
        return Err(PkgError::InvalidArchive(format!(
            "archive must not contain precompiled artifact `{trimmed}`"
        )));
    }

    if is_dir {
        if trimmed == "assets" || trimmed.starts_with("assets/") {
            return Ok((trimmed.to_string(), PathRole::AssetDir));
        }
        return Err(PkgError::InvalidArchive(format!(
            "unexpected directory entry `{trimmed}` in archive"
        )));
    }

    let role = match trimmed {
        "manifest.toml" => PathRole::Manifest,
        "app.wasm" => PathRole::Wasm,
        SIGNATURE_ENTRY => PathRole::Signature,
        p if p.starts_with("assets/") => PathRole::AssetFile,
        other => {
            return Err(PkgError::InvalidArchive(format!(
                "unexpected entry `{other}` in archive"
            )));
        }
    };

    Ok((trimmed.to_string(), role))
}

fn check_prefix_collisions(files: &BTreeSet<String>, dirs: &BTreeSet<String>) -> Result<()> {
    // No directory may equal a file path.
    for d in dirs {
        if files.contains(d) {
            return Err(PkgError::InvalidArchive(format!(
                "archive path `{d}` appears as both file and directory"
            )));
        }
        // No file path may be a parent directory of a declared directory.
        let mut idx = 0;
        while let Some(slash) = d[idx..].find('/') {
            let parent = &d[..idx + slash];
            if files.contains(parent) {
                return Err(PkgError::InvalidArchive(format!(
                    "archive path collision: `{parent}` is both a file and parent directory of directory `{d}`"
                )));
            }
            idx += slash + 1;
        }
    }
    // No file path may be a parent directory of another file path.
    for f in files {
        let mut idx = 0;
        while let Some(slash) = f[idx..].find('/') {
            let parent = &f[..idx + slash];
            if files.contains(parent) {
                return Err(PkgError::InvalidArchive(format!(
                    "archive path collision: `{parent}` is both a file and parent directory of `{f}`"
                )));
            }
            idx += slash + 1;
        }
    }
    Ok(())
}

/// Reject paths that only case tells apart: they name one file on the usual macOS and
/// Windows file systems. Shared by `pack_bundle` and `verify_bundle`, so that every
/// bundle that packs also installs.
fn check_case_collisions(files: &BTreeSet<String>, dirs: &BTreeSet<String>) -> Result<()> {
    let fold = |paths: &BTreeSet<String>| -> Result<BTreeSet<String>> {
        let mut folded = BTreeSet::new();
        for path in paths {
            if !folded.insert(path.to_lowercase()) {
                return Err(PkgError::InvalidArchive(format!(
                    "archive path `{path}` differs from another one only in case"
                )));
            }
        }
        Ok(folded)
    };
    check_prefix_collisions(&fold(files)?, &fold(dirs)?)
}

/// Digest over the paths, sizes and hashes of `manifest.toml`, `app.wasm` and `assets/**`:
/// everything except the signature itself.
pub fn build_canonical_content_digest(entries: &BTreeMap<String, (u64, String)>) -> [u8; 32] {
    let mut out = String::from(CONTENT_DIGEST_PREFIX);
    for (path, (len, hash_hex)) in entries {
        if path == SIGNATURE_ENTRY {
            continue;
        }
        out.push_str(path);
        out.push('\0');
        out.push_str(&len.to_string());
        out.push('\0');
        out.push_str(hash_hex);
        out.push('\n');
    }
    *blake3::hash(out.as_bytes()).as_bytes()
}

pub fn hash_file_blake3(path: &Path, limit: u64) -> Result<(u64, String)> {
    hash_file(path, limit)
}

fn hash_file(path: &Path, limit: u64) -> Result<(u64, String)> {
    let f = open_regular_nofollow_read(path).map_err(|e| match e {
        PkgError::MetaVerify(msg) => PkgError::InvalidArchive(msg),
        other => other,
    })?;
    let meta = f.metadata()?;
    if meta.len() > limit {
        return Err(PkgError::LimitExceeded(format!(
            "file `{}` ({} bytes) exceeds limit of {limit} bytes",
            path.display(),
            meta.len()
        )));
    }
    let mut reader = CappedReader::new(f, limit, "source file");
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, hasher.finalize().to_hex().to_string()))
}

fn collect_assets(
    root: &Path,
    cur: &Path,
    out: &mut BTreeMap<String, PathBuf>,
    entry_count: &mut usize,
) -> Result<()> {
    let mut items: Vec<(std::ffi::OsString, PathBuf)> = Vec::new();
    for dent in fs::read_dir(cur)? {
        let dent = dent?;
        items.push((dent.file_name(), dent.path()));
    }
    items.sort_by(|a, b| a.0.cmp(&b.0));

    for (_name, path) in items {
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(PkgError::InvalidArchive(format!(
                "symlinks are forbidden in assets: `{}`",
                path.display()
            )));
        }
        if meta.file_type().is_dir() {
            collect_assets(root, &path, out, entry_count)?;
        } else if meta.file_type().is_file() {
            *entry_count += 1;
            if *entry_count > MAX_ENTRY_COUNT {
                return Err(PkgError::LimitExceeded(format!(
                    "archive exceeds maximum entry count ({MAX_ENTRY_COUNT})"
                )));
            }
            let rel = path.strip_prefix(root).map_err(|_| {
                PkgError::InvalidArchive("asset path escaped assets directory".into())
            })?;
            // Archive paths use `/` on every OS.
            let mut normalized = String::from("assets");
            for comp in rel {
                let comp = comp
                    .to_str()
                    .ok_or_else(|| PkgError::InvalidArchive("asset path is not valid UTF-8".into()))?;
                normalized.push('/');
                normalized.push_str(comp);
            }
            validate_and_classify_path(normalized.as_bytes(), false)?;
            out.insert(normalized, path);
        } else {
            return Err(PkgError::InvalidArchive(format!(
                "non-regular file forbidden in assets: `{}`",
                path.display()
            )));
        }
    }
    Ok(())
}

fn append_tar_bytes<W: Write>(builder: &mut Builder<W>, path: &str, bytes: &[u8]) -> Result<()> {
    let mut header = Header::new_gnu();
    header.set_entry_type(EntryType::Regular);
    header.set_size(bytes.len() as u64);
    header.set_mode(0o644);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    header.set_cksum();
    builder.append_data(&mut header, path, bytes)?;
    Ok(())
}

fn append_tar_file<W: Write>(builder: &mut Builder<W>, archive_path: &str, src: &Path, expected_len: u64) -> Result<()> {
    let mut f = File::open(src)?;
    let mut header = Header::new_gnu();
    header.set_entry_type(EntryType::Regular);
    header.set_size(expected_len);
    header.set_mode(0o644);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    header.set_cksum();
    let mut capped = CappedReader::new(&mut f, expected_len, "packed file");
    builder.append_data(&mut header, archive_path, &mut capped)?;
    Ok(())
}

/// Check that every expected public key belongs to one of the signing keys. Their order does
/// not matter.
fn check_expected_pubkeys(sign_keys: &[SigningKey], expected: &[PublicKey]) -> Result<()> {
    if sign_keys.is_empty() && !expected.is_empty() {
        return Err(PkgError::Signing("--pub-key requires --sign-key".into()));
    }
    let mut suites = BTreeSet::new();
    for pk in expected {
        if !suites.insert(pk.suite()) {
            return Err(PkgError::Signing(format!(
                "more than one --pub-key of suite `{}`",
                pk.suite()
            )));
        }
        // Compares the suite, the key ID and the key itself.
        if !sign_keys.iter().any(|sk| sk.public_key() == pk) {
            return Err(PkgError::Signing(format!(
                "--pub-key {}:{} does not match any --sign-key",
                pk.suite(),
                pk.key_id_hex()
            )));
        }
    }
    Ok(())
}

/// Pack `manifest.toml`, `app.wasm`, optional `assets/**`, and an optional signature (`app.zsig`)
/// into a deterministic `.zenith` (`.tar.zst`) bundle atomically.
pub fn pack_bundle(input: &PackInput<'_>) -> Result<PackSummary> {
    check_expected_pubkeys(input.sign_keys, input.expected_pubkeys)?;

    let manifest_bytes = fs::read(input.manifest_path)?;
    if manifest_bytes.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(PkgError::LimitExceeded(format!(
            "manifest.toml exceeds {MAX_MANIFEST_BYTES} bytes"
        )));
    }
    let manifest_str = std::str::from_utf8(&manifest_bytes)
        .map_err(|_| PkgError::InvalidManifest("manifest.toml is not valid UTF-8".into()))?;
    let manifest = Manifest::from_toml_str(manifest_str)?;
    manifest.validate_new_bundle()?;

    let mut files: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut entry_count = 2usize; // manifest.toml + app.wasm
    files.insert("manifest.toml".to_string(), input.manifest_path.to_path_buf());
    files.insert("app.wasm".to_string(), input.wasm_path.to_path_buf());

    if let Some(assets_dir) = input.assets_dir {
        let meta = fs::symlink_metadata(assets_dir)?;
        if !meta.file_type().is_dir() {
            return Err(PkgError::InvalidArchive(format!(
                "assets path `{}` is not a directory",
                assets_dir.display()
            )));
        }
        collect_assets(assets_dir, assets_dir, &mut files, &mut entry_count)?;
    }

    let asset_keys: BTreeSet<String> = files
        .keys()
        .filter(|k| k.starts_with("assets/"))
        .cloned()
        .collect();
    manifest.validate_against_assets(&asset_keys)?;
    // Bundles get no directory entries, only files.
    check_case_collisions(&asset_keys, &BTreeSet::new())?;

    // Compute hashes & canonical digest.
    let mut digest_entries: BTreeMap<String, (u64, String)> = BTreeMap::new();
    let mut total_uncompressed = 0u64;
    for (archive_path, src_path) in &files {
        let cap = if archive_path == "manifest.toml" {
            MAX_MANIFEST_BYTES
        } else {
            MAX_SINGLE_FILE_BYTES
        };
        let (len, hash_hex) = hash_file(src_path, cap)?;
        total_uncompressed = total_uncompressed.saturating_add(len);
        if total_uncompressed > MAX_DECOMPRESSED_BYTES {
            return Err(PkgError::LimitExceeded(format!(
                "uncompressed bundle contents exceed {MAX_DECOMPRESSED_BYTES} bytes"
            )));
        }
        digest_entries.insert(archive_path.clone(), (len, hash_hex));
    }

    let content_blake3 = build_canonical_content_digest(&digest_entries);

    let mut file_count = files.len();
    let mut signature: Option<String> = None;
    let mut signers = Vec::new();
    if !input.sign_keys.is_empty() {
        let doc = sign_bundle_transcript(
            input.sign_keys,
            &manifest.app.id,
            &manifest.app.version,
            &content_blake3,
        )?;
        signature = Some(encode_zsig(&doc)?);
        signers = doc
            .signatures
            .iter()
            .map(|sig| PinnedSigner { suite: sig.suite.clone(), key_id: hex_lower(&sig.key_id) })
            .collect();
        file_count += 1;
    }
    if file_count > MAX_ENTRY_COUNT {
        return Err(PkgError::LimitExceeded(format!(
            "archive exceeds maximum entry count ({MAX_ENTRY_COUNT})"
        )));
    }

    if let Some(parent) = input.output_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let tmp_path = sibling_temp_path(input.output_path, "pack");
    let pack_res = (|| -> Result<u64> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o644);
        }
        let out_file = opts.open(&tmp_path)?;
        let encoder = zstd::stream::Encoder::new(out_file, 3)?;
        let mut builder = Builder::new(encoder);
        builder.mode(tar::HeaderMode::Deterministic);

        // Write entries in deterministic sorted order.
        for (archive_path, src_path) in &files {
            let (len, _) = digest_entries[archive_path];
            append_tar_file(&mut builder, archive_path, src_path, len)?;
        }
        if let Some(signature) = &signature {
            append_tar_bytes(&mut builder, SIGNATURE_ENTRY, signature.as_bytes())?;
        }

        let encoder = builder.into_inner()?;
        let out_file = encoder.finish()?;
        out_file.sync_all()?;
        let compressed_bytes = out_file.metadata()?.len();
        drop(out_file);

        if compressed_bytes > MAX_COMPRESSED_BYTES {
            return Err(PkgError::LimitExceeded(format!(
                "compressed bundle ({compressed_bytes} bytes) exceeds limit of {MAX_COMPRESSED_BYTES} bytes"
            )));
        }

        fs::rename(&tmp_path, input.output_path)?;
        Ok(compressed_bytes)
    })();

    match pack_res {
        Ok(compressed_bytes) => Ok(PackSummary {
            app_id: manifest.app.id,
            version: manifest.app.version,
            content_blake3: hex_lower(&content_blake3),
            file_count,
            compressed_bytes,
            signers,
        }),
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            Err(e)
        }
    }
}

/// Tar reader over zstd, capped on both the compressed and the decompressed side.
type CappedArchive =
    Archive<CappedReader<zstd::stream::Decoder<'static, io::BufReader<CappedReader<File>>>>>;

fn open_capped_zstd_tar(bundle_path: &Path) -> Result<(u64, CappedArchive)> {
    let meta = fs::metadata(bundle_path)?;
    if !meta.file_type().is_file() {
        return Err(PkgError::InvalidArchive(format!(
            "bundle `{}` is not a regular file",
            bundle_path.display()
        )));
    }
    let compressed_len = meta.len();
    if compressed_len > MAX_COMPRESSED_BYTES {
        return Err(PkgError::LimitExceeded(format!(
            "compressed bundle ({compressed_len} bytes) exceeds limit of {MAX_COMPRESSED_BYTES} bytes"
        )));
    }

    let file = File::open(bundle_path)?;
    let capped_file = CappedReader::new(file, MAX_COMPRESSED_BYTES, "compressed bundle");
    let mut decoder = zstd::stream::Decoder::new(capped_file)?;
    decoder.window_log_max(ZSTD_WINDOW_LOG_MAX)?;
    let capped_stream = CappedReader::new(decoder, MAX_DECOMPRESSED_BYTES, "decompressed archive");
    Ok((compressed_len, Archive::new(capped_stream)))
}

fn read_bounded_entry<R: Read>(entry: &mut R, limit: u64, label: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = entry.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if out.len() as u64 + n as u64 > limit {
            return Err(PkgError::LimitExceeded(format!(
                "{label} exceeds limit of {limit} bytes"
            )));
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

fn default_detached_sig_path(bundle_path: &Path) -> PathBuf {
    let mut os = bundle_path.as_os_str().to_os_string();
    os.push(".zsig");
    PathBuf::from(os)
}

/// Pass 1 verification: validates every tar header, size/count cap, path safety, manifest schema,
/// icon existence, signatures, and optional TOFU pinned signers — with ZERO disk writes.
pub fn verify_bundle(bundle_path: &Path, opts: &VerifyOptions) -> Result<VerifiedBundle> {
    let (compressed_bytes, mut archive) = open_capped_zstd_tar(bundle_path)?;

    let mut entries: BTreeMap<String, (u64, String)> = BTreeMap::new();
    let mut file_paths: BTreeSet<String> = BTreeSet::new();
    let mut dir_paths: BTreeSet<String> = BTreeSet::new();
    let mut entry_count = 0usize;

    let mut manifest_bytes: Option<Vec<u8>> = None;
    let mut embedded_sig_bytes: Option<Vec<u8>> = None;

    for raw_entry in archive.entries()? {
        entry_count += 1;
        if entry_count > MAX_ENTRY_COUNT {
            return Err(PkgError::LimitExceeded(format!(
                "archive exceeds maximum entry count ({MAX_ENTRY_COUNT})"
            )));
        }

        let mut entry = raw_entry?;
        let entry_type = entry.header().entry_type();
        let raw_path = entry.path_bytes().into_owned();
        let entry_size = entry.header().size()?;

        let is_dir = match entry_type {
            EntryType::Regular => false,
            EntryType::Directory => true,
            other => {
                return Err(PkgError::InvalidArchive(format!(
                    "forbidden tar entry type `{other:?}`"
                )));
            }
        };

        let (norm_path, role) = validate_and_classify_path(&raw_path, is_dir)?;
        if is_dir {
            if !dir_paths.insert(norm_path.clone()) {
                return Err(PkgError::InvalidArchive(format!(
                    "duplicate directory entry `{norm_path}`"
                )));
            }
            continue;
        }

        if !file_paths.insert(norm_path.clone()) {
            return Err(PkgError::InvalidArchive(format!(
                "duplicate file entry `{norm_path}`"
            )));
        }

        let file_limit = match role {
            PathRole::Manifest => MAX_MANIFEST_BYTES,
            PathRole::Signature => MAX_ZSIG_FILE_BYTES,
            PathRole::Wasm | PathRole::AssetFile => MAX_SINGLE_FILE_BYTES,
            PathRole::AssetDir => unreachable!(),
        };
        if entry_size > file_limit {
            return Err(PkgError::LimitExceeded(format!(
                "entry `{norm_path}` ({entry_size} bytes) exceeds limit of {file_limit} bytes"
            )));
        }

        let (actual_len, hash_hex) = match role {
            PathRole::Manifest => {
                let bytes = read_bounded_entry(&mut entry, file_limit, "manifest.toml")?;
                let hash = blake3::hash(&bytes).to_hex().to_string();
                let len = bytes.len() as u64;
                manifest_bytes = Some(bytes);
                (len, hash)
            }
            PathRole::Signature => {
                let bytes = read_bounded_entry(&mut entry, file_limit, SIGNATURE_ENTRY)?;
                let hash = blake3::hash(&bytes).to_hex().to_string();
                let len = bytes.len() as u64;
                embedded_sig_bytes = Some(bytes);
                (len, hash)
            }
            PathRole::Wasm | PathRole::AssetFile => {
                let mut hasher = blake3::Hasher::new();
                let mut buf = [0u8; 64 * 1024];
                let mut len = 0u64;
                loop {
                    let n = entry.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    len = len.saturating_add(n as u64);
                    if len > file_limit {
                        return Err(PkgError::LimitExceeded(format!(
                            "entry `{norm_path}` exceeded limit of {file_limit} bytes"
                        )));
                    }
                    hasher.update(&buf[..n]);
                }
                (len, hasher.finalize().to_hex().to_string())
            }
            PathRole::AssetDir => unreachable!(),
        };

        if actual_len != entry_size {
            return Err(PkgError::InvalidArchive(format!(
                "entry `{norm_path}` size mismatch: header={entry_size}, read={actual_len}"
            )));
        }

        entries.insert(norm_path, (actual_len, hash_hex));
    }

    // Drain any trailing zstd bytes inside the capped reader to catch trailing bombs/corruption.
    let mut capped_stream = archive.into_inner();
    let mut drain = [0u8; 8192];
    while capped_stream.read(&mut drain)? != 0 {}
    let decompressed_bytes = capped_stream.bytes_read();

    check_prefix_collisions(&file_paths, &dir_paths)?;
    check_case_collisions(&file_paths, &dir_paths)?;

    let manifest_bytes = manifest_bytes
        .ok_or_else(|| PkgError::InvalidArchive("archive is missing `manifest.toml`".into()))?;
    if !entries.contains_key("app.wasm") {
        return Err(PkgError::InvalidArchive("archive is missing `app.wasm`".into()));
    }

    let manifest_str = std::str::from_utf8(&manifest_bytes)
        .map_err(|_| PkgError::InvalidManifest("manifest.toml is not valid UTF-8".into()))?;
    let manifest = Manifest::from_toml_str(manifest_str)?;
    manifest.validate_new_bundle()?;
    manifest.validate_against_assets(&file_paths)?;

    let content_blake3 = build_canonical_content_digest(&entries);

    // Looked for even if there is an embedded signature, because the two must agree. Anything
    // at the default path counts, so that a link or a device there is an error.
    let detached_path = opts.detached_sig_path.clone().or_else(|| {
        let p = default_detached_sig_path(bundle_path);
        p.symlink_metadata().is_ok().then_some(p)
    });
    let detached_sig_bytes = detached_path
        .map(|p| read_small_file(&p, "detached signature", MAX_ZSIG_FILE_BYTES))
        .transpose()?;

    let signature = verify_embedded_and_detached_zsig(
        embedded_sig_bytes.as_deref(),
        detached_sig_bytes.as_ref().map(|bytes| bytes.as_slice()),
        &manifest.app.id,
        &manifest.app.version,
        &content_blake3,
        &opts.explicit_pubkeys,
    )?
    .map(|(verified, is_embedded)| SignatureInfo {
        verified,
        source: if is_embedded { SignatureSource::Embedded } else { SignatureSource::Detached },
    });
    if signature.is_none() {
        if !opts.explicit_pubkeys.is_empty() {
            return Err(PkgError::Signing(
                "the bundle is unsigned, so it cannot match the given --pubkey".into(),
            ));
        }
        if !opts.allow_unsigned {
            return Err(PkgError::Unsigned);
        }
    }
    if !opts.pinned_signers.is_empty() {
        let verified = signature.as_ref().map(|s| &s.verified);
        evaluate_tofu_update(&manifest.app.id, &opts.pinned_signers, verified, false)?;
    }

    Ok(VerifiedBundle {
        manifest,
        content_blake3: hex_lower(&content_blake3),
        entries,
        signature,
        compressed_bytes,
        decompressed_bytes,
    })
}

fn ensure_safe_subdir(staging_root: &Path, rel_dir: &str) -> Result<PathBuf> {
    let mut cur = staging_root.to_path_buf();
    for seg in rel_dir.split('/') {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(PkgError::InvalidArchive(format!(
                        "unsafe existing path inside staging dir: `{}`",
                        cur.display()
                    )));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&cur)?;
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(cur)
}

/// Pass 2 extraction: re-reads `bundle_path`, verifies every entry strictly matches Pass 1's
/// `(path, len, blake3_hex)` map, and writes only regular files into `staging_dir`.
pub fn extract_verified_to_dir(
    bundle_path: &Path,
    verified: &VerifiedBundle,
    staging_dir: &Path,
) -> Result<()> {
    let (_compressed_bytes, mut archive) = open_capped_zstd_tar(bundle_path)?;
    let mut seen_files: BTreeSet<String> = BTreeSet::new();
    let mut seen_dirs: BTreeSet<String> = BTreeSet::new();
    let mut entry_count = 0usize;

    for raw_entry in archive.entries()? {
        entry_count += 1;
        if entry_count > MAX_ENTRY_COUNT {
            return Err(PkgError::LimitExceeded(format!(
                "archive exceeds maximum entry count ({MAX_ENTRY_COUNT})"
            )));
        }
        let mut entry = raw_entry?;
        let entry_type = entry.header().entry_type();
        let raw_path = entry.path_bytes().into_owned();
        let is_dir = match entry_type {
            EntryType::Regular => false,
            EntryType::Directory => true,
            other => {
                return Err(PkgError::InvalidArchive(format!(
                    "forbidden tar entry type `{other:?}` during extract"
                )));
            }
        };

        let (norm_path, _role) = validate_and_classify_path(&raw_path, is_dir)?;
        if is_dir {
            if !seen_dirs.insert(norm_path.clone()) {
                return Err(PkgError::InvalidArchive(format!(
                    "duplicate directory `{norm_path}` during pass 2 extraction"
                )));
            }
            ensure_safe_subdir(staging_dir, &norm_path)?;
            continue;
        }

        let (expected_len, expected_hash) = verified.entries.get(&norm_path).ok_or_else(|| {
            PkgError::InvalidArchive(format!(
                "unexpected file `{norm_path}` appeared during pass 2 extraction"
            ))
        })?;
        if !seen_files.insert(norm_path.clone()) {
            return Err(PkgError::InvalidArchive(format!(
                "duplicate file `{norm_path}` during pass 2 extraction"
            )));
        }

        let dest = if let Some((parent_rel, file_name)) = norm_path.rsplit_once('/') {
            let parent_abs = ensure_safe_subdir(staging_dir, parent_rel)?;
            parent_abs.join(file_name)
        } else {
            staging_dir.join(&norm_path)
        };

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o644);
        }
        let mut out = opts.open(&dest)?;
        let mut hasher = blake3::Hasher::new();
        let mut buf = [0u8; 64 * 1024];
        let mut written = 0u64;
        loop {
            let n = entry.read(&mut buf)?;
            if n == 0 {
                break;
            }
            written = written.saturating_add(n as u64);
            if written > *expected_len {
                return Err(PkgError::InvalidArchive(format!(
                    "entry `{norm_path}` grew beyond pass 1 length ({expected_len})"
                )));
            }
            hasher.update(&buf[..n]);
            out.write_all(&buf[..n])?;
        }
        out.sync_all()?;

        let actual_hash = hasher.finalize().to_hex().to_string();
        if written != *expected_len || &actual_hash != expected_hash {
            return Err(PkgError::InvalidArchive(format!(
                "entry `{norm_path}` digest mismatch between pass 1 and pass 2"
            )));
        }
    }

    if seen_files.len() != verified.entries.len() {
        return Err(PkgError::InvalidArchive(
            "archive file set changed between pass 1 and pass 2".into(),
        ));
    }

    Ok(())
}

/// Convenience wrapper performing Pass 1 + Pass 2 extraction into `staging_dir`.
pub fn verify_and_extract(
    bundle_path: &Path,
    opts: &VerifyOptions,
    staging_dir: &Path,
) -> Result<VerifiedBundle> {
    let verified = verify_bundle(bundle_path, opts)?;
    extract_verified_to_dir(bundle_path, &verified, staging_dir)?;
    Ok(verified)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::slice::from_ref;

    use crate::zsig::{
        SignatureEntry, Suite, TofuChange, TofuOutcome, ZsigDocument, build_signing_transcript,
        derive_key_id, parse_zsig_bytes,
    };

    fn make_temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("zenith-arch-test-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Files to pack, in a directory that is removed again.
    struct PackFixture {
        dir: PathBuf,
    }

    impl PackFixture {
        fn new(tag: &str) -> Self {
            let dir = make_temp_dir(tag);
            fs::create_dir_all(dir.join("assets")).unwrap();
            fs::write(dir.join("manifest.toml"), valid_manifest()).unwrap();
            fs::write(dir.join("app.wasm"), b"wasm").unwrap();
            fs::write(dir.join("assets/icon.png"), b"PNG").unwrap();
            Self { dir }
        }

        fn pack(&self, name: &str, keys: &[SigningKey], expected: &[PublicKey]) -> Result<(PathBuf, PackSummary)> {
            let bundle = self.dir.join(name);
            let summary = pack_bundle(&PackInput {
                manifest_path: &self.dir.join("manifest.toml"),
                wasm_path: &self.dir.join("app.wasm"),
                assets_dir: Some(&self.dir.join("assets")),
                output_path: &bundle,
                sign_keys: keys,
                expected_pubkeys: expected,
            })?;
            Ok((bundle, summary))
        }

        /// The bundle that `pack` would write, plus the given entries.
        fn raw(&self, name: &str, extra: &[(&str, &[u8])]) -> PathBuf {
            let bundle = self.dir.join(name);
            build_raw_bundle(&bundle, |b| {
                append_tar_bytes(b, "app.wasm", b"wasm").unwrap();
                append_tar_bytes(b, "assets/icon.png", b"PNG").unwrap();
                append_tar_bytes(b, "manifest.toml", &fs::read(self.dir.join("manifest.toml")).unwrap()).unwrap();
                for (path, bytes) in extra {
                    append_tar_bytes(b, path, bytes).unwrap();
                }
            });
            bundle
        }

        /// A valid `.zsig` for these files.
        fn zsig(&self, keys: &[SigningKey]) -> String {
            let unsigned = self.raw("content.zenith", &[]);
            let content = build_canonical_content_digest(&verify_bundle(&unsigned, &unsigned_ok()).unwrap().entries);
            encode_zsig(&sign_bundle_transcript(keys, APP, "1.0.0", &content).unwrap()).unwrap()
        }
    }

    impl Drop for PackFixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    const APP: &str = "com.example.pkgtest";

    fn key(suite: Suite) -> SigningKey {
        SigningKey::generate(suite).unwrap()
    }

    fn unsigned_ok() -> VerifyOptions {
        VerifyOptions { allow_unsigned: true, ..Default::default() }
    }

    #[track_caller]
    fn assert_err<T>(result: Result<T>, needle: &str) {
        let msg = result.err().expect("must be rejected").to_string();
        assert!(msg.contains(needle), "`{msg}` does not contain `{needle}`");
    }

    fn valid_manifest() -> &'static str {
        r#"
schema = 1
[app]
id = "com.example.pkgtest"
name = "Pkg Test"
version = "1.0.0"
icon = "assets/icon.png"
"#
    }

    fn build_raw_bundle(path: &Path, build: impl FnOnce(&mut Builder<zstd::stream::Encoder<'static, File>>)) {
        let file = File::create(path).unwrap();
        let encoder = zstd::stream::Encoder::new(file, 3).unwrap();
        let mut builder = Builder::new(encoder);
        build(&mut builder);
        let encoder = builder.into_inner().unwrap();
        encoder.finish().unwrap();
    }

    fn append_custom_header(
        builder: &mut Builder<zstd::stream::Encoder<'static, File>>,
        name: &str,
        entry_type: EntryType,
        data: &[u8],
        link_name: Option<&str>,
    ) {
        let mut header = Header::new_gnu();
        header.set_entry_type(entry_type);
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        if let Some(target) = link_name {
            builder.append_link(&mut header, name, target).unwrap();
        } else {
            header.set_cksum();
            builder.append_data(&mut header, name, data).unwrap();
        }
    }

    #[test]
    fn pack_verify_extract_signed_and_unsigned() {
        let dir = make_temp_dir("roundtrip");
        let manifest_path = dir.join("manifest.toml");
        let wasm_path = dir.join("app.wasm");
        let assets = dir.join("assets");
        fs::create_dir_all(&assets).unwrap();
        fs::write(&manifest_path, valid_manifest()).unwrap();
        fs::write(&wasm_path, b"\0asm\x01\x00\x00\x00dummy").unwrap();
        fs::write(assets.join("icon.png"), b"PNGDATA").unwrap();

        let keys = [key(Suite::Ed25519)];
        let signed_bundle = dir.join("signed.zenith");
        let summary = pack_bundle(&PackInput {
            manifest_path: &manifest_path,
            wasm_path: &wasm_path,
            assets_dir: Some(&assets),
            output_path: &signed_bundle,
            sign_keys: &keys,
            expected_pubkeys: from_ref(keys[0].public_key()),
        })
        .unwrap();
        let signer = PinnedSigner { suite: "ed25519".into(), key_id: keys[0].public_key().key_id_hex() };
        assert_eq!(summary.signers, from_ref(&signer));
        assert_eq!(summary.file_count, 4);

        let extract_dir = dir.join("out_signed");
        fs::create_dir_all(&extract_dir).unwrap();
        let verified = verify_and_extract(&signed_bundle, &VerifyOptions::default(), &extract_dir).unwrap();
        assert_eq!(verified.manifest.app.id, "com.example.pkgtest");
        assert_eq!(verified.content_blake3, summary.content_blake3);
        let sig = verified.signature.as_ref().unwrap();
        assert_eq!(sig.source, SignatureSource::Embedded);
        assert_eq!(sig.to_pinned_signers(), from_ref(&signer));
        let files: Vec<_> = verified.entries.keys().map(String::as_str).collect();
        assert_eq!(files, ["app.wasm", "app.zsig", "assets/icon.png", "manifest.toml"]);
        assert_eq!(fs::read(extract_dir.join("assets/icon.png")).unwrap(), b"PNGDATA");

        // The right pin passes, any other fails with KeyMismatch.
        let pinned = |pin: &PinnedSigner| VerifyOptions {
            allow_unsigned: true,
            pinned_signers: vec![pin.clone()],
            ..Default::default()
        };
        let other = PinnedSigner {
            key_id: key(Suite::Ed25519).public_key().key_id_hex(),
            ..signer.clone()
        };
        verify_bundle(&signed_bundle, &pinned(&signer)).unwrap();
        let err = verify_bundle(&signed_bundle, &pinned(&other)).unwrap_err();
        assert!(matches!(err, PkgError::KeyMismatch { .. }));

        // Unsigned rejected by default, accepted with allow_unsigned
        let unsigned_bundle = dir.join("unsigned.zenith");
        pack_bundle(&PackInput {
            manifest_path: &manifest_path,
            wasm_path: &wasm_path,
            assets_dir: Some(&assets),
            output_path: &unsigned_bundle,
            sign_keys: &[],
            expected_pubkeys: &[],
        })
        .unwrap();
        assert!(matches!(
            verify_bundle(&unsigned_bundle, &VerifyOptions::default()),
            Err(PkgError::Unsigned)
        ));
        assert!(matches!(
            verify_bundle(&unsigned_bundle, &pinned(&signer)),
            Err(PkgError::KeyMismatch { .. })
        ));
        let v_u = verify_bundle(
            &unsigned_bundle,
            &VerifyOptions {
                allow_unsigned: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(v_u.signature.is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reject_tampered_signed_bundle() {
        let dir = make_temp_dir("tamper");
        let manifest_path = dir.join("manifest.toml");
        let wasm_path = dir.join("app.wasm");
        let assets = dir.join("assets");
        fs::create_dir_all(&assets).unwrap();
        fs::write(&manifest_path, valid_manifest()).unwrap();
        fs::write(&wasm_path, b"original-wasm").unwrap();
        fs::write(assets.join("icon.png"), b"PNG").unwrap();

        let bundle = dir.join("signed.zenith");
        pack_bundle(&PackInput {
            manifest_path: &manifest_path,
            wasm_path: &wasm_path,
            assets_dir: Some(&assets),
            output_path: &bundle,
            sign_keys: &[key(Suite::Ed25519)],
            expected_pubkeys: &[],
        })
        .unwrap();

        // Extract app.zsig, rebuild with tampered app.wasm
        let ext = dir.join("ext");
        fs::create_dir_all(&ext).unwrap();
        verify_and_extract(&bundle, &VerifyOptions::default(), &ext).unwrap();
        let sig = fs::read(ext.join("app.zsig")).unwrap();

        let tampered = dir.join("tampered.zenith");
        build_raw_bundle(&tampered, |b| {
            append_tar_bytes(b, "manifest.toml", valid_manifest().as_bytes()).unwrap();
            append_tar_bytes(b, "app.wasm", b"TAMPERED-wasm").unwrap();
            append_tar_bytes(b, "assets/icon.png", b"PNG").unwrap();
            append_tar_bytes(b, "app.zsig", &sig).unwrap();
        });

        assert_err(verify_bundle(&tampered, &unsigned_ok()), "different bundle contents");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reject_path_traversal_and_special_entries() {
        assert!(validate_and_classify_path(b"../evil", false).is_err());
        assert!(validate_and_classify_path(b"/abs/path", false).is_err());
        assert!(validate_and_classify_path(b"assets/a\\b", false).is_err());
        assert!(validate_and_classify_path(b"assets/foo\0bar", false).is_err());
        assert!(validate_and_classify_path(b"assets/./icon.png", false).is_err());
        assert!(validate_and_classify_path(b"app.cwasm", false).is_err());
        assert!(validate_and_classify_path(b"assets/foo.CWASM.meta", false).is_err());
        assert!(validate_and_classify_path(b"evil.txt", false).is_err());
        assert!(validate_and_classify_path(b"assets/icon.png", false).is_ok());

        let dir = make_temp_dir("adversarial");
        let opts = VerifyOptions {
            allow_unsigned: true,
            ..Default::default()
        };

        // Symlink
        let p_sym = dir.join("symlink.zenith");
        build_raw_bundle(&p_sym, |b| {
            append_tar_bytes(b, "manifest.toml", valid_manifest().as_bytes()).unwrap();
            append_tar_bytes(b, "app.wasm", b"wasm").unwrap();
            append_custom_header(b, "assets/icon.png", EntryType::Symlink, &[], Some("/etc/passwd"));
        });
        assert!(verify_bundle(&p_sym, &opts).is_err());

        // Hardlink
        let p_hard = dir.join("hardlink.zenith");
        build_raw_bundle(&p_hard, |b| {
            append_tar_bytes(b, "manifest.toml", valid_manifest().as_bytes()).unwrap();
            append_tar_bytes(b, "app.wasm", b"wasm").unwrap();
            append_custom_header(b, "assets/icon.png", EntryType::Link, &[], Some("app.wasm"));
        });
        assert!(verify_bundle(&p_hard, &opts).is_err());

        // FIFO
        let p_fifo = dir.join("fifo.zenith");
        build_raw_bundle(&p_fifo, |b| {
            append_tar_bytes(b, "manifest.toml", valid_manifest().as_bytes()).unwrap();
            append_tar_bytes(b, "app.wasm", b"wasm").unwrap();
            append_custom_header(b, "assets/icon.png", EntryType::Fifo, &[], None);
        });
        assert!(verify_bundle(&p_fifo, &opts).is_err());

        // Duplicate entries
        let p_dup = dir.join("dup.zenith");
        build_raw_bundle(&p_dup, |b| {
            append_tar_bytes(b, "manifest.toml", valid_manifest().as_bytes()).unwrap();
            append_tar_bytes(b, "app.wasm", b"wasm1").unwrap();
            append_tar_bytes(b, "app.wasm", b"wasm2").unwrap();
            append_tar_bytes(b, "assets/icon.png", b"PNG").unwrap();
        });
        assert!(verify_bundle(&p_dup, &opts).is_err());

        // Unexpected top-level file
        let p_extra = dir.join("extra.zenith");
        build_raw_bundle(&p_extra, |b| {
            append_tar_bytes(b, "manifest.toml", valid_manifest().as_bytes()).unwrap();
            append_tar_bytes(b, "app.wasm", b"wasm").unwrap();
            append_tar_bytes(b, "assets/icon.png", b"PNG").unwrap();
            append_tar_bytes(b, "surprise.sh", b"#!/bin/sh").unwrap();
        });
        assert!(verify_bundle(&p_extra, &opts).is_err());

        // .cwasm inside archive
        let p_cwasm = dir.join("cwasm.zenith");
        build_raw_bundle(&p_cwasm, |b| {
            append_tar_bytes(b, "manifest.toml", valid_manifest().as_bytes()).unwrap();
            append_tar_bytes(b, "app.wasm", b"wasm").unwrap();
            append_tar_bytes(b, "assets/icon.png", b"PNG").unwrap();
            append_tar_bytes(b, "assets/evil.cwasm", b"bad").unwrap();
        });
        assert!(verify_bundle(&p_cwasm, &opts).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn capped_reader_blocks_zip_bomb() {
        // Compress a 1 MiB all-zero stream with zstd (tiny compressed size),
        // then wrap decoder with a 1024-byte CappedReader.
        let zeros = vec![0u8; 1024 * 1024];
        let compressed = zstd::stream::encode_all(zeros.as_slice(), 3).unwrap();
        assert!(compressed.len() < 4096);

        let dec = zstd::stream::Decoder::new(compressed.as_slice()).unwrap();
        let mut capped = CappedReader::new(dec, 1024, "test bomb");
        let mut out = Vec::new();
        let err = capped.read_to_end(&mut out).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(out.len() <= 1024);
    }

    #[test]
    fn detached_signature_must_be_a_small_regular_file() {
        let f = PackFixture::new("dsig-file");
        let (bundle, _) = f.pack("app.zenith", &[], &[]).unwrap();
        let explicit = f.dir.join("other.zsig");
        let auto = default_detached_sig_path(&bundle);
        assert_eq!(auto, f.dir.join("app.zenith.zsig"));
        let zsig = f.zsig(&[key(Suite::Ed25519)]);
        let pad = |len: u64| format!("{zsig}#{}", "x".repeat(len as usize - zsig.len() - 1));

        for path in [&explicit, &auto] {
            let opts = VerifyOptions {
                detached_sig_path: (path == &explicit).then(|| explicit.clone()),
                ..unsigned_ok()
            };
            fs::write(path, pad(MAX_ZSIG_FILE_BYTES)).unwrap();
            let sig = verify_bundle(&bundle, &opts).unwrap().signature.unwrap();
            assert_eq!(sig.source, SignatureSource::Detached);
            fs::write(path, pad(MAX_ZSIG_FILE_BYTES + 1)).unwrap();
            assert!(matches!(verify_bundle(&bundle, &opts), Err(PkgError::LimitExceeded(_))));
            fs::remove_file(path).unwrap();

            #[cfg(unix)]
            {
                // Even one that leads to a valid signature, or nowhere.
                let target = f.dir.join("target");
                for contents in [Some(&zsig), None] {
                    if let Some(contents) = contents {
                        fs::write(&target, contents).unwrap();
                    }
                    std::os::unix::fs::symlink(&target, path).unwrap();
                    assert_err(verify_bundle(&bundle, &opts), "cannot read detached signature");
                    fs::remove_file(path).unwrap();
                    let _ = fs::remove_file(&target);
                }
            }
            fs::create_dir(path).unwrap();
            assert_err(verify_bundle(&bundle, &opts), "cannot read detached signature");
            fs::remove_dir(path).unwrap();
        }

        // One that was asked for must exist.
        let opts = VerifyOptions { detached_sig_path: Some(explicit), ..unsigned_ok() };
        assert_err(verify_bundle(&bundle, &opts), "cannot read detached signature");
    }

    #[test]
    fn retired_signature_entries_are_rejected() {
        let f = PackFixture::new("retired");
        let zsig = f.zsig(&[key(Suite::Ed25519)]);
        for name in ["app.minisig", "publisher.pub", "publisher.zpub"] {
            for signed in [false, true] {
                let mut extra: Vec<(&str, &[u8])> = vec![(name, b"x")];
                if signed {
                    extra.push(("app.zsig", zsig.as_bytes()));
                }
                let bundle = f.raw("retired.zenith", &extra);
                assert_err(verify_bundle(&bundle, &unsigned_ok()), &format!("unexpected entry `{name}`"));
            }
        }
    }

    #[test]
    fn a_bad_signature_is_never_treated_as_unsigned() {
        let f = PackFixture::new("bad-sig");
        let valid = f.zsig(&[key(Suite::Ed25519)]);
        verify_bundle(&f.raw("ok.zenith", &[("app.zsig", valid.as_bytes())]), &unsigned_ok()).unwrap();

        let doc = parse_zsig_bytes(valid.as_bytes()).unwrap();
        let encode = |change: &dyn Fn(&mut ZsigDocument)| {
            let mut doc = doc.clone();
            change(&mut doc);
            encode_zsig(&doc).unwrap()
        };
        let corrupted = encode(&|doc| doc.signatures[0].sig[5] ^= 1);
        let other_app = encode(&|doc| doc.app_id = "com.example.other".into());
        let unknown_only = encode(&|doc| {
            let pubkey = vec![7; 1952];
            let suite = "ml-dsa-65".to_string();
            let key_id = derive_key_id(&suite, &pubkey);
            doc.signatures = vec![SignatureEntry { suite, key_id, pubkey, sig: vec![9; 3309] }];
        });
        let v2 = valid.replacen("zenith-zsig-v1", "zenith-zsig-v2", 1);
        for (zsig, why) in [
            ("", "missing `format`"),
            ("garbage", "invalid signature file"),
            (&corrupted, "verification failed"),
            (&other_app, "is for app"),
            (&unknown_only, "no supported signature suite"),
            (&v2, "unsupported format version `zenith-zsig-v2`"),
        ] {
            let embedded = f.raw("embedded.zenith", &[("app.zsig", zsig.as_bytes())]);
            assert_err(verify_bundle(&embedded, &unsigned_ok()), why);

            let detached = f.raw("detached.zenith", &[]);
            fs::write(default_detached_sig_path(&detached), zsig).unwrap();
            assert_err(verify_bundle(&detached, &unsigned_ok()), why);
        }

        let big = vec![b'#'; MAX_ZSIG_FILE_BYTES as usize + 1];
        let bundle = f.raw("big.zenith", &[("app.zsig", &big)]);
        assert!(matches!(verify_bundle(&bundle, &unsigned_ok()), Err(PkgError::LimitExceeded(_))));
    }

    #[test]
    fn explicit_pubkeys_must_have_signed() {
        let f = PackFixture::new("explicit");
        let keys = [key(Suite::Ed25519), key(Suite::TestSuite2)];
        let [pk1, pk2] = keys.each_ref().map(|k| k.public_key().clone());
        let opts = |allow_unsigned, keys: &[&PublicKey]| VerifyOptions {
            allow_unsigned,
            explicit_pubkeys: keys.iter().copied().cloned().collect(),
            ..Default::default()
        };

        let (unsigned, _) = f.pack("unsigned.zenith", &[], &[]).unwrap();
        for allow_unsigned in [false, true] {
            assert_err(verify_bundle(&unsigned, &opts(allow_unsigned, &[&pk1])), "bundle is unsigned");
        }

        let (dual, _) = f.pack("dual.zenith", &keys, &[]).unwrap();
        for good in [&[&pk1][..], &[&pk2], &[&pk2, &pk1]] {
            verify_bundle(&dual, &opts(false, good)).unwrap();
        }
        let (single, _) = f.pack("single.zenith", &keys[..1], &[]).unwrap();
        let other = key(Suite::Ed25519).public_key().clone();
        for (bundle, bad) in [(&single, &[&pk1, &pk2][..]), (&single, &[&other]), (&dual, &[&pk2, &other])] {
            let result = verify_bundle(bundle, &opts(true, bad));
            assert!(matches!(result, Err(PkgError::KeyMismatch { .. })));
        }
    }

    #[test]
    fn embedded_and_detached_signatures_must_agree() {
        let f = PackFixture::new("agree");
        let keys = [key(Suite::Ed25519), key(Suite::TestSuite2)];
        let dual = f.zsig(&keys);
        // Valid on its own.
        let single = f.zsig(&keys[..1]);

        let bundle = f.raw("app.zenith", &[("app.zsig", dual.as_bytes())]);
        let detached = default_detached_sig_path(&bundle);
        // The same document in another layout.
        for same in [dual.clone(), format!("# comment\n{dual}")] {
            fs::write(&detached, same).unwrap();
            let sig = verify_bundle(&bundle, &VerifyOptions::default()).unwrap().signature.unwrap();
            assert_eq!(sig.source, SignatureSource::Embedded);
            assert_eq!(sig.to_pinned_signers().len(), 2);
        }
        fs::write(&detached, &single).unwrap();
        assert_err(verify_bundle(&bundle, &unsigned_ok()), "disagree");
        fs::write(&detached, "garbage").unwrap();
        assert_err(verify_bundle(&bundle, &unsigned_ok()), "invalid signature file");
    }

    #[test]
    fn expected_pubkeys_match_signing_keys_in_any_order() {
        let f = PackFixture::new("expected");
        let keys = [key(Suite::Ed25519), key(Suite::TestSuite2)];
        let [pk1, pk2] = keys.each_ref().map(|k| k.public_key().clone());
        for expected in [&[][..], from_ref(&pk1), from_ref(&pk2), &[pk2.clone(), pk1.clone()]] {
            let (bundle, summary) = f.pack("app.zenith", &keys, expected).unwrap();
            let signers: Vec<_> = summary.signers.iter().map(|s| (&*s.suite, s.key_id.clone())).collect();
            assert_eq!(signers, [("ed25519", pk1.key_id_hex()), ("test-suite-2", pk2.key_id_hex())]);
            let sig = verify_bundle(&bundle, &VerifyOptions::default()).unwrap().signature.unwrap();
            assert_eq!(sig.to_pinned_signers(), summary.signers);
        }

        let other = key(Suite::Ed25519).public_key().clone();
        // The same key bytes under another suite are another key.
        let relabelled = PublicKey::new("test-suite-2", pk1.as_bytes()).unwrap();
        let bundle = f.dir.join("refused.zenith");
        for (sign_keys, expected, why) in [
            (&keys[..0], &[pk1.clone()][..], "requires --sign-key"),
            (&keys, &[pk1.clone(), pk1.clone()], "more than one --pub-key of suite `ed25519`"),
            (&keys, &[pk2.clone(), other], "does not match any --sign-key"),
            (&keys, &[relabelled], "does not match any --sign-key"),
            (&keys[..1], &[pk1, pk2], "does not match any --sign-key"),
        ] {
            assert_err(f.pack("refused.zenith", sign_keys, expected), why);
        }
        let same_suite = [key(Suite::Ed25519), key(Suite::Ed25519)];
        assert_err(f.pack("refused.zenith", &same_suite, &[]), "duplicate signature suite");
        assert!(!bundle.exists());
    }

    /// The life of one app: every release is packed, verified and held against the pin that
    /// the releases before it left behind.
    #[test]
    fn pins_ratchet_over_the_releases_of_an_app() {
        let f = PackFixture::new("ratchet");
        let set_version = |ver: &str| {
            let manifest = valid_manifest().replace("1.0.0", ver);
            assert!(manifest.contains(&format!("version = \"{ver}\"")));
            fs::write(f.dir.join("manifest.toml"), manifest).unwrap();
        };
        let seed = [0x21; 32];
        let ed = || SigningKey::from_secret_bytes(Suite::Ed25519, &seed).unwrap();
        let second = || SigningKey::from_secret_bytes(Suite::TestSuite2, &[0x22; 32]).unwrap();
        let rotated = || SigningKey::from_secret_bytes(Suite::TestSuite2, &[0x23; 32]).unwrap();
        let pin = |key: &SigningKey| PinnedSigner {
            suite: key.public_key().suite().into(),
            key_id: key.public_key().key_id_hex(),
        };
        // What `zenith update` does: verify, then compare the signers with the pin.
        let release = |ver: &str, keys: &[SigningKey]| {
            set_version(ver);
            let (bundle, _) = f.pack(&format!("{ver}.zenith"), keys, &[]).unwrap();
            let verified = verify_bundle(&bundle, &VerifyOptions::default()).unwrap();
            assert_eq!(verified.manifest.app.version, ver);
            (bundle, verified.signature.unwrap().verified)
        };
        let update = |pinned: &[PinnedSigner], set: &VerifiedSignatureSet, trust| {
            evaluate_tofu_update(APP, pinned, Some(set), trust)
        };
        let verify_pinned = |bundle: &Path, pinned: &[PinnedSigner]| {
            let opts = VerifyOptions { pinned_signers: pinned.to_vec(), ..unsigned_ok() };
            verify_bundle(bundle, &opts)
        };
        let (pin_ed, pin_both) = (vec![pin(&ed())], vec![pin(&ed()), pin(&second())]);

        // v1: the first signed release is pinned.
        let (_, set) = release("1.0.0", &[ed()]);
        let first = update(&[], &set, false).unwrap();
        assert_eq!(first, TofuOutcome { change: TofuChange::UnsignedToSigned, pinned: pin_ed.clone() });

        // v2: an unknown suite joins. Ed25519 covers it, but nobody verified it.
        set_version("2.0.0");
        let unsigned = verify_bundle(&f.raw("2.0.0-unsigned.zenith", &[]), &unsigned_ok()).unwrap();
        let content = build_canonical_content_digest(&unsigned.entries);
        let mut doc = sign_bundle_transcript(&[ed()], APP, "2.0.0", &content).unwrap();
        let (suite, pubkey) = ("ml-dsa-65".to_string(), vec![7; 1952]);
        let key_id = derive_key_id(&suite, &pubkey);
        doc.signatures.push(SignatureEntry { suite, key_id, pubkey, sig: vec![9; 3309] });
        let signers: Vec<_> = doc.signatures.iter().map(|e| (e.suite.as_str(), e.key_id)).collect();
        let transcript = build_signing_transcript(APP, "2.0.0", &content, &signers).unwrap();
        let raw_key = ed25519_compact::KeyPair::from_seed(ed25519_compact::Seed::new(seed));
        doc.signatures[0].sig = raw_key.sk.sign(&transcript, None).to_vec();
        let v2 = f.raw("2.0.0.zenith", &[("app.zsig", encode_zsig(&doc).unwrap().as_bytes())]);
        let set = verify_pinned(&v2, &pin_ed).unwrap().signature.unwrap().verified;
        assert_eq!(set.ignored_unknown_suites(), ["ml-dsa-65"]);
        assert_eq!(set.to_pinned_signers(), pin_ed);
        let unchanged = update(&pin_ed, &set, false).unwrap();
        assert_eq!(unchanged, TofuOutcome { change: TofuChange::Unchanged, pinned: pin_ed.clone() });

        // v3: a known suite joins, and the pin grows without --trust-new-key.
        let (v3, set) = release("3.0.0", &[ed(), second()]);
        verify_pinned(&v3, &pin_ed).unwrap();
        let grown = update(&pin_ed, &set, false).unwrap();
        assert_eq!(grown.change, TofuChange::SuitesAdded { added: vec![pin(&second())] });
        assert_eq!(grown.pinned, pin_both);

        // v4 drops the new suite, v5 rotates its key. Ed25519 stays, but that is not enough.
        for (ver, keys) in [("4.0.0", vec![ed()]), ("5.0.0", vec![ed(), rotated()])] {
            let (bundle, set) = release(ver, &keys);
            let refused = verify_pinned(&bundle, &pin_both);
            assert!(matches!(refused, Err(PkgError::KeyMismatch { .. })), "{ver}");
            let refused = update(&pin_both, &set, false);
            assert!(matches!(refused, Err(PkgError::KeyMismatch { .. })), "{ver}");
            let replaced = update(&pin_both, &set, true).unwrap();
            assert_eq!(replaced.change, TofuChange::PinReplaced, "{ver}");
            // The whole pin, not only the suite that changed.
            assert_eq!(replaced.pinned, keys.iter().map(pin).collect::<Vec<_>>(), "{ver}");
            verify_pinned(&bundle, &replaced.pinned).unwrap();
        }
    }

    #[test]
    fn dual_signed_bundles_need_both_signatures() {
        let f = PackFixture::new("dual");
        let keys = [key(Suite::Ed25519), key(Suite::TestSuite2)];
        let reversed = [keys[1].public_key().clone(), keys[0].public_key().clone()];
        let (bundle, summary) = f.pack("app.zenith", &keys, &reversed).unwrap();
        let opts = VerifyOptions { explicit_pubkeys: reversed.to_vec(), ..Default::default() };
        let verified = verify_bundle(&bundle, &opts).unwrap();
        assert_eq!(verified.signature.as_ref().unwrap().to_pinned_signers(), summary.signers);

        // The signature file of that very bundle, with one signature stripped or corrupted.
        let out = f.dir.join("out");
        fs::create_dir(&out).unwrap();
        extract_verified_to_dir(&bundle, &verified, &out).unwrap();
        let doc = parse_zsig_bytes(&fs::read(out.join("app.zsig")).unwrap()).unwrap();
        let suites: Vec<_> = doc.signatures.iter().map(|e| e.suite.as_str()).collect();
        assert_eq!(suites, ["ed25519", "test-suite-2"]);
        let rebuilt = |doc: &ZsigDocument| {
            f.raw("rebuilt.zenith", &[("app.zsig", encode_zsig(doc).unwrap().as_bytes())])
        };
        verify_bundle(&rebuilt(&doc), &VerifyOptions::default()).unwrap();
        for i in 0..2 {
            let mut stripped = doc.clone();
            stripped.signatures.remove(i);
            let left = &suites[1 - i];
            assert_err(
                verify_bundle(&rebuilt(&stripped), &unsigned_ok()),
                &format!("`{left}` signature verification failed"),
            );

            let mut corrupted = doc.clone();
            corrupted.signatures[i].sig[5] ^= 1;
            assert_err(
                verify_bundle(&rebuilt(&corrupted), &unsigned_ok()),
                &format!("`{}` signature verification failed", suites[i]),
            );
        }
    }

    #[test]
    fn reject_file_ancestor_of_directory_and_duplicate_dir() {
        let mut files = BTreeSet::new();
        let mut dirs = BTreeSet::new();
        files.insert("assets/sub".to_string());
        dirs.insert("assets/sub/nested".to_string());
        assert!(check_prefix_collisions(&files, &dirs).is_err());

        let dir = make_temp_dir("dir-collision");
        let opts = VerifyOptions {
            allow_unsigned: true,
            ..Default::default()
        };

        // File `assets/sub` collides with directory `assets/sub/nested/`
        let p_col = dir.join("col.zenith");
        build_raw_bundle(&p_col, |b| {
            append_tar_bytes(b, "manifest.toml", valid_manifest().as_bytes()).unwrap();
            append_tar_bytes(b, "app.wasm", b"wasm").unwrap();
            append_tar_bytes(b, "assets/icon.png", b"PNG").unwrap();
            append_tar_bytes(b, "assets/sub", b"file").unwrap();
            append_custom_header(b, "assets/sub/nested/", EntryType::Directory, &[], None);
        });
        assert!(verify_bundle(&p_col, &opts).is_err());

        // Duplicate directory entry
        let p_dup_dir = dir.join("dupdir.zenith");
        build_raw_bundle(&p_dup_dir, |b| {
            append_tar_bytes(b, "manifest.toml", valid_manifest().as_bytes()).unwrap();
            append_tar_bytes(b, "app.wasm", b"wasm").unwrap();
            append_tar_bytes(b, "assets/icon.png", b"PNG").unwrap();
            append_custom_header(b, "assets/sub/", EntryType::Directory, &[], None);
            append_custom_header(b, "assets/sub/", EntryType::Directory, &[], None);
        });
        assert!(verify_bundle(&p_dup_dir, &opts).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reject_case_collisions_and_windows_invalid_asset_names() {
        for bad in [
            "assets/CON",
            "assets/con.png",
            "assets/NUL.tar.gz",
            "assets/aux/icon.png",
            "assets/COM1.txt",
            "assets/lpt9",
            "assets/PRN .png",
            "assets/CONIN$",
            "assets/COM\u{b9}.txt",
            "assets/trailing.",
            "assets/trailing ",
            "assets/sub./icon.png",
            "assets/sub /icon.png",
        ] {
            assert!(
                validate_and_classify_path(bad.as_bytes(), false).is_err(),
                "archive path `{bad}` must be rejected"
            );
        }
        assert!(validate_and_classify_path(b"assets/console.png", false).is_ok());
        assert!(validate_and_classify_path(b"assets/com10.txt", false).is_ok());

        let dir = make_temp_dir("case-collision");
        let opts = VerifyOptions {
            allow_unsigned: true,
            ..Default::default()
        };

        // File-file case collision: assets/Icon.png vs assets/icon.png
        let p_files = dir.join("case-files.zenith");
        build_raw_bundle(&p_files, |b| {
            append_tar_bytes(b, "manifest.toml", valid_manifest().as_bytes()).unwrap();
            append_tar_bytes(b, "app.wasm", b"wasm").unwrap();
            append_tar_bytes(b, "assets/icon.png", b"PNG").unwrap();
            append_tar_bytes(b, "assets/Icon.png", b"PNG2").unwrap();
        });
        assert!(verify_bundle(&p_files, &opts).is_err());

        // Dir-file case collision: assets/Foo/ vs assets/foo
        let p_dir_file = dir.join("case-dir-file.zenith");
        build_raw_bundle(&p_dir_file, |b| {
            append_tar_bytes(b, "manifest.toml", valid_manifest().as_bytes()).unwrap();
            append_tar_bytes(b, "app.wasm", b"wasm").unwrap();
            append_tar_bytes(b, "assets/icon.png", b"PNG").unwrap();
            append_custom_header(b, "assets/Foo/", EntryType::Directory, &[], None);
            append_tar_bytes(b, "assets/foo", b"file").unwrap();
        });
        assert!(verify_bundle(&p_dir_file, &opts).is_err());

        // Dir-dir case collision: assets/Sub/ vs assets/sub/
        let p_dirs = dir.join("case-dirs.zenith");
        build_raw_bundle(&p_dirs, |b| {
            append_tar_bytes(b, "manifest.toml", valid_manifest().as_bytes()).unwrap();
            append_tar_bytes(b, "app.wasm", b"wasm").unwrap();
            append_tar_bytes(b, "assets/icon.png", b"PNG").unwrap();
            append_custom_header(b, "assets/Sub/", EntryType::Directory, &[], None);
            append_custom_header(b, "assets/sub/", EntryType::Directory, &[], None);
        });
        assert!(verify_bundle(&p_dirs, &opts).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn device_name_commands_are_refused_in_new_bundles() {
        let dir = make_temp_dir("command");
        let manifest = |cmd: &str| format!("{}[integration]\ncommand = \"{cmd}\"\n", valid_manifest());
        let (manifest_path, wasm_path) = (dir.join("manifest.toml"), dir.join("app.wasm"));
        let assets = dir.join("assets");
        fs::create_dir(&assets).unwrap();
        fs::write(&wasm_path, b"wasm").unwrap();
        fs::write(assets.join("icon.png"), b"PNG").unwrap();
        for (cmd, ok) in [("con.app", false), ("viewer.", false), ("viewer", true)] {
            fs::write(&manifest_path, manifest(cmd)).unwrap();
            let packed = pack_bundle(&PackInput {
                manifest_path: &manifest_path,
                wasm_path: &wasm_path,
                assets_dir: Some(&assets),
                output_path: &dir.join("packed.zenith"),
                sign_keys: &[],
                expected_pubkeys: &[],
            });
            assert_eq!(packed.is_ok(), ok, "pack {cmd}");

            let raw = dir.join("raw.zenith");
            build_raw_bundle(&raw, |b| {
                append_tar_bytes(b, "manifest.toml", manifest(cmd).as_bytes()).unwrap();
                append_tar_bytes(b, "app.wasm", b"wasm").unwrap();
                append_tar_bytes(b, "assets/icon.png", b"PNG").unwrap();
            });
            let opts = VerifyOptions { allow_unsigned: true, ..Default::default() };
            assert_eq!(verify_bundle(&raw, &opts).is_ok(), ok, "verify {cmd}");
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn pack_rejects_case_colliding_assets() {
        // The rule itself, on every OS.
        let set = |paths: &[&str]| -> BTreeSet<String> { paths.iter().map(|p| p.to_string()).collect() };
        let none = BTreeSet::new();
        for files in [
            &["assets/Icon.png", "assets/icon.png"][..],
            &["assets/\u{c4}.png", "assets/\u{e4}.png"],
            &["assets/Foo/a.txt", "assets/foo"],
            &["assets/Foo", "assets/foo/sub/a.txt"],
        ] {
            assert!(check_case_collisions(&set(files), &none).is_err(), "{files:?}");
        }
        assert!(check_case_collisions(&set(&["assets/foo"]), &set(&["assets/Foo"])).is_err());
        // One directory in two spellings merges without losing a file.
        assert!(check_case_collisions(&set(&["assets/Foo/a.txt", "assets/foo/b.txt"]), &none).is_ok());

        // `pack_bundle` applies it, before it writes anything.
        for (tag, first, second, collides) in [
            ("files", "Logo.png", "logo.png", true),
            ("file-dir", "Foo/a.txt", "foo", true),
            ("distinct", "Foo/a.txt", "bar", false),
        ] {
            let dir = make_temp_dir(&format!("pack-case-{tag}"));
            let (manifest_path, wasm_path) = (dir.join("manifest.toml"), dir.join("app.wasm"));
            let assets = dir.join("assets");
            fs::create_dir_all(assets.join("Foo")).unwrap();
            fs::write(&manifest_path, valid_manifest()).unwrap();
            fs::write(&wasm_path, b"wasm").unwrap();
            fs::write(assets.join("icon.png"), b"PNG").unwrap();
            fs::write(assets.join(first), b"1").unwrap();
            if collides && assets.join(second).exists() || fs::write(assets.join(second), b"2").is_err() {
                // A case-insensitive file system cannot hold both.
                fs::remove_dir_all(&dir).unwrap();
                continue;
            }

            let bundle = dir.join("app.zenith");
            let packed = pack_bundle(&PackInput {
                manifest_path: &manifest_path,
                wasm_path: &wasm_path,
                assets_dir: Some(&assets),
                output_path: &bundle,
                sign_keys: &[],
                expected_pubkeys: &[],
            });
            if collides {
                assert!(matches!(packed, Err(PkgError::InvalidArchive(_))), "{tag}");
                assert!(!bundle.exists(), "{tag}");
            } else {
                packed.unwrap();
                let opts = VerifyOptions { allow_unsigned: true, ..Default::default() };
                verify_bundle(&bundle, &opts).unwrap();
            }
            fs::remove_dir_all(&dir).unwrap();
        }
    }
}
