use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use minisign::{PublicKey, SecretKey, SignatureBox};
use tar::{Archive, Builder, EntryType, Header};
use zenith_keystore::fsutil::is_windows_reserved_device_name;

use crate::cwasm_meta::open_regular_nofollow_read;
use crate::manifest::Manifest;
use crate::paths::{sibling_temp_path};
use crate::signing::{
    load_public_key_str, public_key_box_string, publisher_fingerprint, sign_content_digest,
    verify_content_digest,
};
use crate::{PkgError, Result};

pub const MAX_COMPRESSED_BYTES: u64 = 128 * 1024 * 1024;
pub const MAX_DECOMPRESSED_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_SINGLE_FILE_BYTES: u64 = 128 * 1024 * 1024;
pub const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
pub const MAX_SIG_BYTES: u64 = 64 * 1024;
pub const MAX_PUBKEY_BYTES: u64 = 16 * 1024;
pub const MAX_ENTRY_COUNT: usize = 2048;

const ZSTD_WINDOW_LOG_MAX: u32 = 27; // 128 MiB max back-reference window
const CONTENT_DIGEST_PREFIX: &str = "zenith-pkg-v1\n";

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
    pub publisher_pubkey_box: String,
    pub publisher_fingerprint: String,
    pub trusted_comment: String,
    pub source: SignatureSource,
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
    pub allow_unsigned: bool,
    pub explicit_pubkey: Option<PublicKey>,
    pub detached_sig_path: Option<PathBuf>,
    /// Existing pinned publisher key for TOFU update verification.
    pub pinned_pubkey: Option<PublicKey>,
}

#[derive(Debug, Clone)]
pub struct PackInput<'a> {
    pub manifest_path: &'a Path,
    pub wasm_path: &'a Path,
    pub assets_dir: Option<&'a Path>,
    pub output_path: &'a Path,
    pub sign_key: Option<&'a SecretKey>,
    pub pub_key: Option<&'a PublicKey>,
}

#[derive(Debug, Clone)]
pub struct PackSummary {
    pub app_id: String,
    pub version: String,
    pub content_blake3: String,
    pub file_count: usize,
    pub compressed_bytes: u64,
    pub publisher_fingerprint: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathRole {
    Manifest,
    Wasm,
    Signature,
    PublisherPub,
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
        "app.minisig" => PathRole::Signature,
        "publisher.pub" => PathRole::PublisherPub,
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

fn read_detached_signature(path: &Path) -> Result<SignatureBox> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let file = opts.open(path).map_err(|e| {
        PkgError::Signing(format!(
            "cannot open detached signature `{}`: {e}",
            path.display()
        ))
    })?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(PkgError::Signing(format!(
            "detached signature `{}` is not a regular file",
            path.display()
        )));
    }
    if meta.len() > MAX_SIG_BYTES {
        return Err(PkgError::LimitExceeded(format!(
            "detached signature `{}` exceeds limit of {MAX_SIG_BYTES} bytes",
            path.display()
        )));
    }
    let cap = usize::try_from(meta.len().min(MAX_SIG_BYTES).saturating_add(1)).unwrap_or(0);
    let mut bytes = Vec::with_capacity(cap);
    file.take(MAX_SIG_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_SIG_BYTES {
        return Err(PkgError::LimitExceeded(format!(
            "detached signature `{}` exceeds limit of {MAX_SIG_BYTES} bytes",
            path.display()
        )));
    }
    let s = std::str::from_utf8(&bytes).map_err(|_| {
        PkgError::Signing(format!(
            "detached signature `{}` is not valid UTF-8",
            path.display()
        ))
    })?;
    SignatureBox::from_string(s).map_err(|e| {
        PkgError::Signing(format!(
            "invalid detached signature `{}`: {e}",
            path.display()
        ))
    })
}

/// Deterministic canonical content digest over `manifest.toml`, `app.wasm`, and `assets/**`
/// (excluding `app.minisig` and `publisher.pub`).
pub fn build_canonical_content_digest(entries: &BTreeMap<String, (u64, String)>) -> (Vec<u8>, String) {
    let mut out = String::from(CONTENT_DIGEST_PREFIX);
    for (path, (len, hash_hex)) in entries {
        if path == "app.minisig" || path == "publisher.pub" {
            continue;
        }
        out.push_str(path);
        out.push('\0');
        out.push_str(&len.to_string());
        out.push('\0');
        out.push_str(hash_hex);
        out.push('\n');
    }
    let bytes = out.into_bytes();
    let blake3_hex = blake3::hash(&bytes).to_hex().to_string();
    (bytes, blake3_hex)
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

/// Pack `manifest.toml`, `app.wasm`, optional `assets/**`, and optional Ed25519 signature
/// into a deterministic `.zenith` (`.tar.zst`) bundle atomically.
pub fn pack_bundle(input: &PackInput<'_>) -> Result<PackSummary> {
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

    let (canonical_digest, content_blake3) = build_canonical_content_digest(&digest_entries);

    let (sig_bytes, pub_bytes, pub_fp) = if let Some(sk) = input.sign_key {
        let derived_pk = PublicKey::from_secret_key(sk)
            .map_err(|e| PkgError::Signing(format!("failed to derive public key: {e}")))?;
        if let Some(explicit_pk) = input.pub_key
            && explicit_pk != &derived_pk
        {
            return Err(PkgError::Signing(
                "provided --pub-key does not match --sign-key".into(),
            ));
        }
        let sig_box = sign_content_digest(
            sk,
            Some(&derived_pk),
            &canonical_digest,
            &manifest.app.id,
            &manifest.app.version,
            &content_blake3,
        )?;
        let sig_str = sig_box.into_string();
        let pk_str = public_key_box_string(&derived_pk)?;
        let fp = publisher_fingerprint(&derived_pk);
        (
            Some(sig_str.into_bytes()),
            Some(pk_str.into_bytes()),
            Some(fp),
        )
    } else {
        (None, None, None)
    };

    let mut file_count = files.len();
    if sig_bytes.is_some() {
        file_count += 2;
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
        if let (Some(sig), Some(pk)) = (&sig_bytes, &pub_bytes) {
            append_tar_bytes(&mut builder, "app.minisig", sig)?;
            append_tar_bytes(&mut builder, "publisher.pub", pk)?;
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
            content_blake3,
            file_count,
            compressed_bytes,
            publisher_fingerprint: pub_fp,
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
    os.push(".minisig");
    PathBuf::from(os)
}

/// Pass 1 verification: validates every tar header, size/count cap, path safety, manifest schema,
/// icon existence, Ed25519 signature, and optional TOFU pinned key — with ZERO disk writes.
pub fn verify_bundle(bundle_path: &Path, opts: &VerifyOptions) -> Result<VerifiedBundle> {
    let (compressed_bytes, mut archive) = open_capped_zstd_tar(bundle_path)?;

    let mut entries: BTreeMap<String, (u64, String)> = BTreeMap::new();
    let mut file_paths: BTreeSet<String> = BTreeSet::new();
    let mut dir_paths: BTreeSet<String> = BTreeSet::new();
    let mut entry_count = 0usize;

    let mut manifest_bytes: Option<Vec<u8>> = None;
    let mut embedded_sig_bytes: Option<Vec<u8>> = None;
    let mut embedded_pub_bytes: Option<Vec<u8>> = None;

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
            PathRole::Signature => MAX_SIG_BYTES,
            PathRole::PublisherPub => MAX_PUBKEY_BYTES,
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
                let bytes = read_bounded_entry(&mut entry, file_limit, "app.minisig")?;
                let hash = blake3::hash(&bytes).to_hex().to_string();
                let len = bytes.len() as u64;
                embedded_sig_bytes = Some(bytes);
                (len, hash)
            }
            PathRole::PublisherPub => {
                let bytes = read_bounded_entry(&mut entry, file_limit, "publisher.pub")?;
                let hash = blake3::hash(&bytes).to_hex().to_string();
                let len = bytes.len() as u64;
                embedded_pub_bytes = Some(bytes);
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

    let (canonical_digest, content_blake3) = build_canonical_content_digest(&entries);

    // Resolve signature source (embedded first, then explicit/auto detached).
    let detached_candidate = opts
        .detached_sig_path
        .clone()
        .or_else(|| {
            let p = default_detached_sig_path(bundle_path);
            p.is_file().then_some(p)
        });

    let sig_and_source: Option<(SignatureBox, SignatureSource)> = match (
        embedded_sig_bytes,
        detached_candidate,
    ) {
        (Some(bytes), _) => {
            let s = std::str::from_utf8(&bytes)
                .map_err(|_| PkgError::Signing("app.minisig is not valid UTF-8".into()))?;
            let sig_box = SignatureBox::from_string(s)
                .map_err(|e| PkgError::Signing(format!("invalid app.minisig: {e}")))?;
            Some((sig_box, SignatureSource::Embedded))
        }
        (None, Some(path)) => {
            let sig_box = read_detached_signature(&path)?;
            Some((sig_box, SignatureSource::Detached))
        }
        (None, None) => None,
    };

    let signature = match sig_and_source {
        None => {
            if !opts.allow_unsigned {
                return Err(PkgError::Unsigned);
            }
            None
        }
        Some((sig_box, source)) => {
            let embedded_pk = match embedded_pub_bytes {
                Some(bytes) => {
                    let s = std::str::from_utf8(&bytes)
                        .map_err(|_| PkgError::Signing("publisher.pub is not valid UTF-8".into()))?;
                    Some(load_public_key_str(s)?)
                }
                None => None,
            };

            let pk = match (&opts.explicit_pubkey, &embedded_pk) {
                (Some(explicit), Some(embedded)) => {
                    if explicit != embedded {
                        return Err(PkgError::KeyMismatch {
                            expected: publisher_fingerprint(explicit),
                            got: publisher_fingerprint(embedded),
                        });
                    }
                    explicit.clone()
                }
                (Some(explicit), None) => explicit.clone(),
                (None, Some(embedded)) => embedded.clone(),
                (None, None) => {
                    return Err(PkgError::Signing(
                        "bundle is signed but missing `publisher.pub` (supply --pubkey)".into(),
                    ));
                }
            };

            if let Some(pinned) = &opts.pinned_pubkey
                && pinned != &pk
            {
                return Err(PkgError::KeyMismatch {
                    expected: publisher_fingerprint(pinned),
                    got: publisher_fingerprint(&pk),
                });
            }

            let comment = verify_content_digest(
                &pk,
                &sig_box,
                &canonical_digest,
                &manifest.app.id,
                &manifest.app.version,
                &content_blake3,
            )?;

            Some(SignatureInfo {
                publisher_pubkey_box: public_key_box_string(&pk)?,
                publisher_fingerprint: publisher_fingerprint(&pk),
                trusted_comment: comment,
                source,
            })
        }
    };

    Ok(VerifiedBundle {
        manifest,
        content_blake3,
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
    use minisign::{KeyAlgorithm, KeyPair};

    fn make_temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("zenith-arch-test-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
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

        let kp = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).unwrap();
        let signed_bundle = dir.join("signed.zenith");
        let summary = pack_bundle(&PackInput {
            manifest_path: &manifest_path,
            wasm_path: &wasm_path,
            assets_dir: Some(&assets),
            output_path: &signed_bundle,
            sign_key: Some(&kp.sk),
            pub_key: Some(&kp.pk),
        })
        .unwrap();
        assert!(summary.publisher_fingerprint.is_some());

        let extract_dir = dir.join("out_signed");
        fs::create_dir_all(&extract_dir).unwrap();
        let verified = verify_and_extract(&signed_bundle, &VerifyOptions::default(), &extract_dir).unwrap();
        assert_eq!(verified.manifest.app.id, "com.example.pkgtest");
        assert!(verified.signature.is_some());
        assert_eq!(fs::read(extract_dir.join("assets/icon.png")).unwrap(), b"PNGDATA");

        // Wrong pinned key fails with KeyMismatch
        let other_kp = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).unwrap();
        let err = verify_bundle(
            &signed_bundle,
            &VerifyOptions {
                pinned_pubkey: Some(other_kp.pk.clone()),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(matches!(err, PkgError::KeyMismatch { .. }));

        // Unsigned rejected by default, accepted with allow_unsigned
        let unsigned_bundle = dir.join("unsigned.zenith");
        pack_bundle(&PackInput {
            manifest_path: &manifest_path,
            wasm_path: &wasm_path,
            assets_dir: Some(&assets),
            output_path: &unsigned_bundle,
            sign_key: None,
            pub_key: None,
        })
        .unwrap();
        assert!(matches!(
            verify_bundle(&unsigned_bundle, &VerifyOptions::default()),
            Err(PkgError::Unsigned)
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

        let kp = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).unwrap();
        let bundle = dir.join("signed.zenith");
        pack_bundle(&PackInput {
            manifest_path: &manifest_path,
            wasm_path: &wasm_path,
            assets_dir: Some(&assets),
            output_path: &bundle,
            sign_key: Some(&kp.sk),
            pub_key: None,
        })
        .unwrap();

        // Extract app.minisig + publisher.pub, rebuild with tampered app.wasm
        let ext = dir.join("ext");
        fs::create_dir_all(&ext).unwrap();
        verify_and_extract(&bundle, &VerifyOptions::default(), &ext).unwrap();
        let sig = fs::read(ext.join("app.minisig")).unwrap();
        let pk = fs::read(ext.join("publisher.pub")).unwrap();

        let tampered = dir.join("tampered.zenith");
        build_raw_bundle(&tampered, |b| {
            append_tar_bytes(b, "manifest.toml", valid_manifest().as_bytes()).unwrap();
            append_tar_bytes(b, "app.wasm", b"TAMPERED-wasm").unwrap();
            append_tar_bytes(b, "assets/icon.png", b"PNG").unwrap();
            append_tar_bytes(b, "app.minisig", &sig).unwrap();
            append_tar_bytes(b, "publisher.pub", &pk).unwrap();
        });

        assert!(verify_bundle(&tampered, &VerifyOptions::default()).is_err());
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
    fn detached_signature_size_cap_enforced() {
        let dir = make_temp_dir("dsig-cap");
        let manifest_path = dir.join("manifest.toml");
        let wasm_path = dir.join("app.wasm");
        let assets = dir.join("assets");
        fs::create_dir_all(&assets).unwrap();
        fs::write(&manifest_path, valid_manifest()).unwrap();
        fs::write(&wasm_path, b"wasm-bytes").unwrap();
        fs::write(assets.join("icon.png"), b"PNG").unwrap();

        let bundle = dir.join("app.zenith");
        pack_bundle(&PackInput {
            manifest_path: &manifest_path,
            wasm_path: &wasm_path,
            assets_dir: Some(&assets),
            output_path: &bundle,
            sign_key: None,
            pub_key: None,
        })
        .unwrap();

        let big_sig = dir.join("big.minisig");
        fs::write(&big_sig, vec![b'A'; (MAX_SIG_BYTES + 1) as usize]).unwrap();
        let err = verify_bundle(
            &bundle,
            &VerifyOptions {
                detached_sig_path: Some(big_sig),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(matches!(err, PkgError::LimitExceeded(_)));

        let _ = fs::remove_dir_all(&dir);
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
                sign_key: None,
                pub_key: None,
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
                sign_key: None,
                pub_key: None,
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
