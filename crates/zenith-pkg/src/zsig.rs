//! Crypto-agile publisher keys and bundle signatures: `publisher.zpub`, `publisher.zkey`
//! and `app.zsig`, plus the pure verification and TOFU pinning rules built on them.
//!
//! Every signature covers the bundle identity and the full sorted list of `(suite, key_id)`
//! signers, so adding or removing an entry invalidates the others. That is what makes it safe
//! to skip suites this build does not know, as long as one known suite verifies.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt;

use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, Nonce};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::cwasm_meta::{decode_hex, hex_lower};
use crate::manifest::{validate_app_id, validate_version};
use crate::{PkgError, Result};

pub const ZPUB_FORMAT: &str = "zenith-zpub-v1";
pub const ZKEY_FORMAT: &str = "zenith-zkey-v1";
pub const ZSIG_FORMAT: &str = "zenith-zsig-v1";

pub const SUITE_ED25519: &str = "ed25519";
/// Second suite for multi-suite tests. Never behind a Cargo feature: it must not ship.
#[cfg(test)]
pub const SUITE_TEST_2: &str = "test-suite-2";

pub const DEFAULT_SCRYPT_LOG_N: u8 = 17;
pub const DEFAULT_SCRYPT_R: u32 = 8;
pub const DEFAULT_SCRYPT_P: u32 = 1;
pub const SCRYPT_SALT_LEN: usize = 32;
pub const CHACHA_NONCE_LEN: usize = 12;
pub const CHACHA_TAG_LEN: usize = 16;

pub const MIN_SCRYPT_LOG_N: u8 = 1;
pub const MAX_SCRYPT_LOG_N: u8 = 20;
pub const MAX_SCRYPT_MEM_BYTES: u64 = 512 * 1024 * 1024;
/// Bounds the buffers scrypt allocates next to its main one: `128 * r * p` bytes and a
/// small multiple of `128 * r`. [`MAX_SCRYPT_MEM_BYTES`] counts only the main buffer.
pub const MAX_SCRYPT_R: u32 = 1024;
pub const MAX_SCRYPT_P: u32 = 16;
pub const MAX_SCRYPT_WORK: u64 = 8 * 1024 * 1024;

pub const MAX_SIGNERS: usize = 8;
pub const MAX_SUITE_NAME_LEN: usize = 64;
pub const MAX_PUBKEY_BYTES: usize = 4 * 1024;
pub const MAX_SIG_BYTES: usize = 64 * 1024;
pub const MAX_SECRET_KEY_BYTES: usize = 16 * 1024;
pub const MAX_ZPUB_FILE_BYTES: u64 = 16 * 1024;
pub const MAX_ZKEY_FILE_BYTES: u64 = 32 * 1024;
pub const MAX_ZSIG_FILE_BYTES: u64 = 256 * 1024;

const KEY_ID_DOMAIN: &[u8] = b"zenith-key-id-v1\0";
const TRANSCRIPT_DOMAIN: &[u8] = b"zenith-bundle-sig-v1\0";
const ZKEY_AAD_DOMAIN: &[u8] = b"zenith-zkey-aad-v1\0";
#[cfg(test)]
const TEST_SUITE_2_DOMAIN: &[u8] = b"zenith-test-suite-2\0";
const BINARY_FORMAT_VERSION: u32 = 1;

const KDF_SCRYPT: &str = "scrypt";
const KDF_NONE: &str = "none";
const CIPHER_CHACHA20POLY1305: &str = "chacha20poly1305";

fn signing_err(msg: impl Into<String>) -> PkgError {
    PkgError::Signing(msg.into())
}

/// Bound and defang text from an untrusted file before it reaches an error message.
fn printable(s: &str) -> String {
    s.chars()
        .take(200)
        .map(|c| if c.is_control() { char::REPLACEMENT_CHARACTER } else { c })
        .collect()
}

// ---------------------------------------------------------------------------
// Signature suites
// ---------------------------------------------------------------------------

/// A signature algorithm this build can sign with and verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Suite {
    Ed25519,
    /// Ed25519 over a domain-separated transcript.
    #[cfg(test)]
    TestSuite2,
}

impl Suite {
    /// `None` means a suite this build does not know, not necessarily an invalid name.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            SUITE_ED25519 => Some(Suite::Ed25519),
            #[cfg(test)]
            SUITE_TEST_2 => Some(Suite::TestSuite2),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Suite::Ed25519 => SUITE_ED25519,
            #[cfg(test)]
            Suite::TestSuite2 => SUITE_TEST_2,
        }
    }

    pub fn public_key_len(self) -> usize {
        ed25519_compact::PublicKey::BYTES
    }

    pub fn signature_len(self) -> usize {
        ed25519_compact::Signature::BYTES
    }

    /// Length of the secret stored in `.zkey`: for Ed25519, the 32-byte RFC 8032 seed.
    pub fn secret_key_len(self) -> usize {
        ed25519_compact::Seed::BYTES
    }

    /// Rejects wrong lengths, non-canonical encodings, points off the curve and
    /// small-order points.
    pub fn validate_public_key(self, pubkey: &[u8]) -> Result<()> {
        ed25519_compact::PublicKey::from_slice(pubkey)
            .and_then(|pk| pk.validate())
            .map_err(|e| signing_err(format!("invalid `{}` public key: {e}", self.name())))
    }

    fn message(self, transcript: &[u8]) -> Cow<'_, [u8]> {
        match self {
            Suite::Ed25519 => Cow::Borrowed(transcript),
            #[cfg(test)]
            Suite::TestSuite2 => Cow::Owned([TEST_SUITE_2_DOMAIN, transcript].concat()),
        }
    }

    /// The library rejects weak keys, small-order `R` and non-canonical `S >= L`.
    fn verify(self, pubkey: &[u8], transcript: &[u8], sig: &[u8]) -> Result<()> {
        let check = || {
            let pk = ed25519_compact::PublicKey::from_slice(pubkey)?;
            let sig = ed25519_compact::Signature::from_slice(sig)?;
            pk.verify(self.message(transcript), &sig)
        };
        check().map_err(|e: ed25519_compact::Error| {
            signing_err(format!("`{}` signature verification failed: {e}", self.name()))
        })
    }
}

/// A suite name matches `^[a-z][a-z0-9_-]{0,63}$`.
pub fn validate_suite_name(suite: &str) -> Result<()> {
    let bytes = suite.as_bytes();
    let valid = bytes.len() <= MAX_SUITE_NAME_LEN
        && bytes.first().is_some_and(u8::is_ascii_lowercase)
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'));
    if !valid {
        return Err(signing_err(format!(
            "invalid signature suite name `{}` (expected 1..={MAX_SUITE_NAME_LEN} characters matching [a-z][a-z0-9_-]*)",
            printable(suite)
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Binary layouts
// ---------------------------------------------------------------------------

/// Append `u32_be(x.len()) || x`. Every caller's input is far below 4 GiB.
fn put_lp32(out: &mut Vec<u8>, x: &[u8]) {
    let len = u32::try_from(x.len()).expect("length-prefixed field fits in u32");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(x);
}

/// Full BLAKE3-256 fingerprint of a public key, bound to its suite name.
pub fn derive_key_id(suite: &str, pubkey: &[u8]) -> [u8; 32] {
    let mut input = KEY_ID_DOMAIN.to_vec();
    put_lp32(&mut input, suite.as_bytes());
    put_lp32(&mut input, pubkey);
    *blake3::hash(&input).as_bytes()
}

/// The exact bytes every signer signs. `signers` may be in any order.
pub fn build_signing_transcript(
    app_id: &str,
    version: &str,
    content_blake3: &[u8; 32],
    signers: &[(&str, [u8; 32])],
) -> Result<Vec<u8>> {
    validate_app_id(app_id)?;
    validate_version(version)?;
    check_signer_count(signers.len())?;
    let mut sorted = signers.to_vec();
    sorted.sort_unstable();
    for (suite, _) in &sorted {
        validate_suite_name(suite)?;
    }
    check_unique_suites(sorted.iter().map(|(suite, _)| *suite))?;

    let mut out = TRANSCRIPT_DOMAIN.to_vec();
    out.extend_from_slice(&BINARY_FORMAT_VERSION.to_be_bytes());
    put_lp32(&mut out, app_id.as_bytes());
    put_lp32(&mut out, version.as_bytes());
    put_lp32(&mut out, content_blake3);
    out.extend_from_slice(&(sorted.len() as u32).to_be_bytes());
    for (suite, key_id) in &sorted {
        put_lp32(&mut out, suite.as_bytes());
        put_lp32(&mut out, key_id);
    }
    Ok(out)
}

/// Associated data that binds every plaintext `.zkey` field to the encrypted secret.
pub fn build_zkey_aad(
    suite: &str,
    key_id: &[u8; 32],
    pubkey: &[u8],
    params: ScryptParams,
    salt: &[u8; SCRYPT_SALT_LEN],
    nonce: &[u8; CHACHA_NONCE_LEN],
) -> Vec<u8> {
    let mut out = ZKEY_AAD_DOMAIN.to_vec();
    out.extend_from_slice(&BINARY_FORMAT_VERSION.to_be_bytes());
    put_lp32(&mut out, ZKEY_FORMAT.as_bytes());
    put_lp32(&mut out, suite.as_bytes());
    put_lp32(&mut out, key_id);
    put_lp32(&mut out, pubkey);
    put_lp32(&mut out, KDF_SCRYPT.as_bytes());
    put_lp32(&mut out, CIPHER_CHACHA20POLY1305.as_bytes());
    out.push(params.log_n);
    out.extend_from_slice(&params.r.to_be_bytes());
    out.extend_from_slice(&params.p.to_be_bytes());
    put_lp32(&mut out, salt);
    put_lp32(&mut out, nonce);
    out
}

fn check_signer_count(count: usize) -> Result<()> {
    if count == 0 {
        return Err(signing_err("at least one signer is required"));
    }
    if count > MAX_SIGNERS {
        return Err(PkgError::LimitExceeded(format!(
            "{count} signers (at most {MAX_SIGNERS} are allowed)"
        )));
    }
    Ok(())
}

fn check_unique_suites<'a>(suites: impl IntoIterator<Item = &'a str>) -> Result<()> {
    let mut seen = BTreeSet::new();
    for suite in suites {
        if !seen.insert(suite) {
            return Err(signing_err(format!(
                "duplicate signature suite `{}`",
                printable(suite)
            )));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Strict text encodings
// ---------------------------------------------------------------------------

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn push_base64(out: &mut String, bytes: &[u8]) {
    for chunk in bytes.chunks(3) {
        let mut group = [0u8; 4];
        group[1..=chunk.len()].copy_from_slice(chunk);
        let bits = u32::from_be_bytes(group);
        for i in 0..4 {
            if i <= chunk.len() {
                let index = (bits >> (18 - 6 * i)) & 0x3f;
                out.push(BASE64_ALPHABET[index as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
}

fn base64_len(bytes: usize) -> usize {
    bytes.div_ceil(3) * 4
}

fn encode_base64(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(base64_len(bytes.len()));
    push_base64(&mut out, bytes);
    out
}

/// Decode canonical padded RFC 4648 Base64 holding `1..=max` bytes. Exactly one text is
/// accepted per byte string.
fn decode_base64(field: &str, text: &str, max: usize) -> Result<Vec<u8>> {
    decode_base64_secret(field, text, max).map(|mut bytes| std::mem::take(&mut *bytes))
}

/// [`decode_base64`] for secrets: the bytes are wiped on drop, also when decoding fails
/// halfway. Errors never quote the input.
fn decode_base64_secret(field: &str, text: &str, max: usize) -> Result<Zeroizing<Vec<u8>>> {
    let invalid = |why: &str| signing_err(format!("`{field}` is not canonical Base64: {why}"));
    let too_long = || PkgError::LimitExceeded(format!("`{field}` exceeds {max} bytes"));
    if text.is_empty() {
        return Err(signing_err(format!("`{field}` must not be empty")));
    }
    if text.len() > base64_len(max) {
        return Err(too_long());
    }
    let (chunks, rest) = text.as_bytes().as_chunks::<4>();
    if !rest.is_empty() {
        return Err(invalid("length is not a multiple of 4"));
    }

    // Exact capacity, so that a decoded secret is never left behind by a reallocation.
    let mut out = Zeroizing::new(Vec::with_capacity(chunks.len() * 3));
    for (i, chunk) in chunks.iter().enumerate() {
        let padding = match chunk {
            [_, _, b'=', b'='] if i + 1 == chunks.len() => 2,
            [_, _, _, b'='] if i + 1 == chunks.len() => 1,
            _ => 0,
        };
        let mut bits = 0u32;
        for &c in &chunk[..4 - padding] {
            let value = match c {
                b'A'..=b'Z' => c - b'A',
                b'a'..=b'z' => c - b'a' + 26,
                b'0'..=b'9' => c - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                b'=' => return Err(invalid("misplaced padding")),
                _ => return Err(invalid("invalid character")),
            };
            bits = (bits << 6) | u32::from(value);
        }
        let group = (bits << (6 * padding)).to_be_bytes();
        let (data, unused) = group[1..].split_at(3 - padding);
        if unused.iter().any(|&b| b != 0) {
            return Err(invalid("unused trailing bits are not zero"));
        }
        out.extend_from_slice(data);
    }
    if out.len() > max {
        return Err(too_long());
    }
    Ok(out)
}

fn decode_base64_array<const N: usize>(field: &str, text: &str) -> Result<[u8; N]> {
    decode_base64(field, text, N)?
        .try_into()
        .map_err(|_| signing_err(format!("`{field}` must be exactly {N} bytes")))
}

fn decode_hex32(field: &str, text: &str) -> Result<[u8; 32]> {
    Some(text)
        .filter(|t| t.len() == 64)
        .and_then(|t| decode_hex(t).ok())
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| signing_err(format!("`{field}` must be 64 lowercase hex digits")))
}

/// A parsed file without its `format` key. Wipes a top-level `secret` string on drop.
struct ParsedTable {
    table: toml::Table,
    what: &'static str,
}

impl ParsedTable {
    /// Move `secret` out, still wiped on drop. Do this before [`Self::deserialize`]: serde
    /// drops the fields it has already read without wiping them when a later one is invalid.
    fn take_secret(&mut self) -> Result<Zeroizing<Option<String>>> {
        match self.table.remove("secret") {
            Some(toml::Value::String(secret)) => Ok(Zeroizing::new(Some(secret))),
            Some(_) => {
                Err(signing_err(format!("invalid {}: `secret` must be a string", self.what)))
            }
            None => Ok(Zeroizing::new(None)),
        }
    }

    fn deserialize<T: DeserializeOwned>(mut self) -> Result<T> {
        std::mem::take(&mut self.table).try_into().map_err(|e: toml::de::Error| {
            signing_err(format!("invalid {}: {}", self.what, printable(e.message())))
        })
    }

    fn wipe_secret(&mut self) {
        if let Some(toml::Value::String(secret)) = self.table.get_mut("secret") {
            secret.zeroize();
        }
    }
}

impl Drop for ParsedTable {
    fn drop(&mut self) {
        self.wipe_secret();
    }
}

/// Parse one of the three TOML formats. The version is checked before the fields, so a file
/// from a newer Zenith is reported as such and not as an unknown field.
fn parse_table(
    bytes: &[u8],
    what: &'static str,
    expected_format: &str,
    max_bytes: u64,
) -> Result<ParsedTable> {
    if bytes.len() as u64 > max_bytes {
        return Err(PkgError::LimitExceeded(format!("{what} exceeds {max_bytes} bytes")));
    }
    let src = std::str::from_utf8(bytes)
        .map_err(|_| signing_err(format!("{what} is not valid UTF-8")))?;
    // Only `message()`: the `Display` form quotes the source line, which may hold a secret.
    let toml_err = |e: toml::de::Error| {
        let line = e.span().map_or(String::new(), |span| {
            let before = &src.as_bytes()[..span.start.min(src.len())];
            format!(" at line {}", before.iter().filter(|&&b| b == b'\n').count() + 1)
        });
        signing_err(format!("invalid {what}{line}: {}", printable(e.message())))
    };

    let table = toml::from_str::<toml::Table>(src).map_err(toml_err)?;
    let mut parsed = ParsedTable { table, what };
    match parsed.table.remove("format") {
        Some(toml::Value::String(got)) if got == expected_format => {}
        Some(toml::Value::String(got)) => {
            return Err(signing_err(format!(
                "unsupported format version `{}` (expected `{expected_format}`); upgrade Zenith",
                printable(&got)
            )));
        }
        Some(_) => return Err(signing_err(format!("invalid {what}: `format` must be a string"))),
        None => return Err(signing_err(format!("invalid {what}: missing `format`"))),
    }
    Ok(parsed)
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

/// Check a public key against its suite and key ID. Returns `None` for a suite this build
/// does not know, whose key can only be checked for size and key ID.
fn check_public_key(suite: &str, key_id: &[u8; 32], pubkey: &[u8]) -> Result<Option<Suite>> {
    validate_suite_name(suite)?;
    if pubkey.is_empty() {
        return Err(signing_err(format!("`{suite}` public key is empty")));
    }
    if pubkey.len() > MAX_PUBKEY_BYTES {
        return Err(PkgError::LimitExceeded(format!(
            "`{suite}` public key exceeds {MAX_PUBKEY_BYTES} bytes"
        )));
    }
    let known = Suite::from_name(suite);
    if let Some(known) = known {
        known.validate_public_key(pubkey)?;
    }
    if derive_key_id(suite, pubkey) != *key_id {
        return Err(signing_err(format!("key_id does not match the `{suite}` public key")));
    }
    Ok(known)
}

/// A validated public key. Its suite may be one this build does not know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    suite: String,
    key_id: [u8; 32],
    pubkey: Vec<u8>,
}

impl PublicKey {
    pub fn new(suite: &str, pubkey: &[u8]) -> Result<Self> {
        Self::with_key_id(suite, derive_key_id(suite, pubkey), pubkey.to_vec())
    }

    fn with_key_id(suite: &str, key_id: [u8; 32], pubkey: Vec<u8>) -> Result<Self> {
        check_public_key(suite, &key_id, &pubkey)?;
        Ok(Self { suite: suite.to_string(), key_id, pubkey })
    }

    fn from_text(suite: &str, key_id: &str, pubkey: &str) -> Result<Self> {
        validate_suite_name(suite)?;
        Self::with_key_id(
            suite,
            decode_hex32("key_id", key_id)?,
            decode_base64("pubkey", pubkey, MAX_PUBKEY_BYTES)?,
        )
    }

    pub fn suite(&self) -> &str {
        &self.suite
    }

    pub fn key_id(&self) -> &[u8; 32] {
        &self.key_id
    }

    pub fn key_id_hex(&self) -> String {
        hex_lower(&self.key_id)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.pubkey
    }
}

/// A secret key of a known suite. The secret is wiped on drop and never printed.
pub struct SigningKey {
    suite: Suite,
    secret: Zeroizing<Vec<u8>>,
    public: PublicKey,
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey").field("public", &self.public).finish_non_exhaustive()
    }
}

impl SigningKey {
    pub fn generate(suite: Suite) -> Result<Self> {
        let mut seed = Zeroizing::new([0u8; 32]);
        fill_random(&mut seed[..])?;
        Self::from_secret_bytes(suite, &seed[..])
    }

    /// Rebuild a key from the secret stored in `.zkey` (see [`Suite::secret_key_len`]).
    pub fn from_secret_bytes(suite: Suite, secret: &[u8]) -> Result<Self> {
        let public = PublicKey::new(suite.name(), &ed25519_keypair(secret)?.pk[..])?;
        Ok(Self { suite, secret: Zeroizing::new(secret.to_vec()), public })
    }

    pub fn suite(&self) -> Suite {
        self.suite
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    fn sign(&self, transcript: &[u8]) -> Result<Vec<u8>> {
        // The key pair wipes its secret half on drop.
        let kp = ed25519_keypair(&self.secret)?;
        Ok(kp.sk.sign(self.suite.message(transcript), None).to_vec())
    }
}

fn ed25519_keypair(seed: &[u8]) -> Result<ed25519_compact::KeyPair> {
    let invalid = |e| signing_err(format!("invalid Ed25519 secret key: {e}"));
    let mut seed = ed25519_compact::Seed::from_slice(seed).map_err(invalid)?;
    let kp = ed25519_compact::KeyPair::try_from_seed(seed);
    seed.wipe_mut(); // `Seed` is `Copy` and does not wipe itself.
    kp.map_err(invalid)
}

fn fill_random(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|e| signing_err(format!("system random generator failed: {e}")))
}

// ---------------------------------------------------------------------------
// `publisher.zpub`
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawZpub {
    suite: String,
    key_id: String,
    pubkey: String,
}

fn key_header(format: &str, public: &PublicKey) -> String {
    format!(
        "format = \"{format}\"\nsuite = \"{}\"\nkey_id = \"{}\"\npubkey = \"{}\"\n",
        public.suite,
        public.key_id_hex(),
        encode_base64(&public.pubkey)
    )
}

pub fn encode_zpub(public: &PublicKey) -> String {
    key_header(ZPUB_FORMAT, public)
}

pub fn parse_zpub_bytes(bytes: &[u8]) -> Result<PublicKey> {
    let raw: RawZpub =
        parse_table(bytes, "public key file", ZPUB_FORMAT, MAX_ZPUB_FILE_BYTES)?.deserialize()?;
    PublicKey::from_text(&raw.suite, &raw.key_id, &raw.pubkey)
}

// ---------------------------------------------------------------------------
// `publisher.zkey`
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScryptParams {
    pub log_n: u8,
    pub r: u32,
    pub p: u32,
}

impl Default for ScryptParams {
    fn default() -> Self {
        Self { log_n: DEFAULT_SCRYPT_LOG_N, r: DEFAULT_SCRYPT_R, p: DEFAULT_SCRYPT_P }
    }
}

impl ScryptParams {
    /// Bound memory and time before running scrypt on parameters from a file. This also keeps
    /// `scrypt::Params::new`, which multiplies `r * p` in `u32`, from overflowing.
    fn check(self) -> Result<()> {
        let Self { log_n, r, p } = self;
        if r < 1 || p < 1 {
            return Err(signing_err("scrypt r and p must be at least 1"));
        }
        if r > MAX_SCRYPT_R {
            return Err(PkgError::LimitExceeded(format!("scrypt r {r} exceeds {MAX_SCRYPT_R}")));
        }
        if !(MIN_SCRYPT_LOG_N..=MAX_SCRYPT_LOG_N).contains(&log_n) {
            return Err(PkgError::LimitExceeded(format!(
                "scrypt log_n {log_n} out of range ({MIN_SCRYPT_LOG_N}..={MAX_SCRYPT_LOG_N})"
            )));
        }
        if p > MAX_SCRYPT_P {
            return Err(PkgError::LimitExceeded(format!("scrypt p {p} exceeds {MAX_SCRYPT_P}")));
        }
        let (n, r, p) = (1u128 << log_n, u128::from(r), u128::from(p));
        // scrypt's own limit. The caps on r and p already imply it.
        if r * p >= 1u128 << 30 {
            return Err(PkgError::LimitExceeded("scrypt r * p must be below 2^30".into()));
        }
        if 128 * r * n > u128::from(MAX_SCRYPT_MEM_BYTES) {
            return Err(PkgError::LimitExceeded(format!(
                "scrypt memory exceeds {MAX_SCRYPT_MEM_BYTES} bytes"
            )));
        }
        if p * r * n > u128::from(MAX_SCRYPT_WORK) {
            return Err(PkgError::LimitExceeded(format!(
                "scrypt work p * r * 2^log_n exceeds {MAX_SCRYPT_WORK}"
            )));
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawZkey {
    suite: String,
    key_id: String,
    pubkey: String,
    kdf: String,
    cipher: Option<String>,
    scrypt: Option<RawScrypt>,
    encrypted: Option<RawEncrypted>,
    /// Filled in from [`ParsedTable::take_secret`], never by serde.
    #[serde(skip)]
    secret: Option<String>,
}

impl Drop for RawZkey {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawScrypt {
    log_n: u8,
    r: u32,
    p: u32,
    salt: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEncrypted {
    nonce: String,
    ciphertext: String,
}

fn zkey_cipher(
    password: &str,
    params: ScryptParams,
    salt: &[u8; SCRYPT_SALT_LEN],
) -> Result<ChaCha20Poly1305> {
    params.check()?;
    let scrypt_params = scrypt::Params::new(params.log_n, params.r, params.p)
        .map_err(|e| signing_err(format!("invalid scrypt parameters: {e}")))?;
    let mut key = Zeroizing::new([0u8; 32]);
    scrypt::scrypt(password.as_bytes(), salt, &scrypt_params, &mut key[..])
        .map_err(|e| signing_err(format!("scrypt failed: {e}")))?;
    ChaCha20Poly1305::new_from_slice(&key[..])
        .map_err(|e| signing_err(format!("cannot set up the key cipher: {e}")))
}

/// Encrypt a secret key under a passphrase, with a fresh salt and nonce.
pub fn encode_zkey_encrypted(key: &SigningKey, password: &str) -> Result<String> {
    let mut salt = [0u8; SCRYPT_SALT_LEN];
    let mut nonce = [0u8; CHACHA_NONCE_LEN];
    fill_random(&mut salt)?;
    fill_random(&mut nonce)?;
    encode_zkey_encrypted_with(key, password, ScryptParams::default(), &salt, &nonce)
}

/// Deterministic core of [`encode_zkey_encrypted`]. Never reuse a salt and nonce.
fn encode_zkey_encrypted_with(
    key: &SigningKey,
    password: &str,
    params: ScryptParams,
    salt: &[u8; SCRYPT_SALT_LEN],
    nonce: &[u8; CHACHA_NONCE_LEN],
) -> Result<String> {
    if password.is_empty() {
        return Err(signing_err("refusing to encrypt a secret key with an empty passphrase"));
    }
    let public = &key.public;
    let aad = build_zkey_aad(&public.suite, &public.key_id, &public.pubkey, params, salt, nonce);
    // Room for the tag up front, so that encrypting in place never moves the plaintext.
    let mut buf = Zeroizing::new(Vec::with_capacity(key.secret.len() + CHACHA_TAG_LEN));
    buf.extend_from_slice(&key.secret);
    zkey_cipher(password, params, salt)?
        .encrypt_in_place(&Nonce::from(*nonce), &aad, &mut *buf)
        .map_err(|_| signing_err("cannot encrypt the secret key"))?;

    Ok(format!(
        "{}kdf = \"{KDF_SCRYPT}\"\ncipher = \"{CIPHER_CHACHA20POLY1305}\"\n\n\
         [scrypt]\nlog_n = {}\nr = {}\np = {}\nsalt = \"{}\"\n\n\
         [encrypted]\nnonce = \"{}\"\nciphertext = \"{}\"\n",
        key_header(ZKEY_FORMAT, public),
        params.log_n,
        params.r,
        params.p,
        encode_base64(salt),
        encode_base64(nonce),
        encode_base64(&buf),
    ))
}

/// Encode a secret key without protection. The text is wiped on drop.
pub fn encode_zkey_unencrypted(key: &SigningKey) -> Zeroizing<String> {
    let header = key_header(ZKEY_FORMAT, &key.public);
    let mid = format!("kdf = \"{KDF_NONE}\"\nsecret = \"");
    let end = "\"\n";
    // Exact capacity, so that no reallocation leaves a copy of the secret behind.
    let capacity = header.len() + mid.len() + base64_len(key.secret.len()) + end.len();
    let mut out = Zeroizing::new(String::with_capacity(capacity));
    out.push_str(&header);
    out.push_str(&mid);
    push_base64(&mut out, &key.secret);
    out.push_str(end);
    out
}

/// Load a secret key. Returns [`PkgError::EncryptedKey`] when a passphrase is needed but
/// missing, which callers use to decide whether to prompt.
pub fn parse_zkey_bytes(bytes: &[u8], password: Option<&str>) -> Result<SigningKey> {
    let mut table = parse_table(bytes, "secret key file", ZKEY_FORMAT, MAX_ZKEY_FILE_BYTES)?;
    let mut secret = table.take_secret()?;
    let mut raw: RawZkey = table.deserialize()?;
    raw.secret = secret.take();
    let public = PublicKey::from_text(&raw.suite, &raw.key_id, &raw.pubkey)?;
    let suite = Suite::from_name(&public.suite).ok_or_else(|| {
        signing_err(format!("unsupported secret key suite `{}`; upgrade Zenith", public.suite))
    })?;

    let secret = match raw.kdf.as_str() {
        KDF_NONE => {
            if raw.cipher.is_some() || raw.scrypt.is_some() || raw.encrypted.is_some() {
                return Err(signing_err(
                    "secret key with kdf `none` must not have `cipher`, `[scrypt]` or `[encrypted]`",
                ));
            }
            let text = raw
                .secret
                .as_deref()
                .ok_or_else(|| signing_err("secret key with kdf `none` is missing `secret`"))?;
            if password.is_some() {
                return Err(signing_err("a passphrase was given, but the secret key is not encrypted"));
            }
            decode_base64_secret("secret", text, MAX_SECRET_KEY_BYTES)?
        }
        KDF_SCRYPT => {
            if raw.secret.is_some() {
                return Err(signing_err("secret key with kdf `scrypt` must not have `secret`"));
            }
            decrypt_zkey(suite, &public, &raw, password)?
        }
        other => {
            return Err(signing_err(format!("unsupported secret key kdf `{}`", printable(other))));
        }
    };

    let key = SigningKey::from_secret_bytes(suite, &secret)?;
    if key.public != public {
        return Err(signing_err("the secret key does not match the public key in its file"));
    }
    Ok(key)
}

/// Everything that can be checked without scrypt is checked first, so that a bad file is
/// reported before the user is asked for a passphrase.
fn decrypt_zkey(
    suite: Suite,
    public: &PublicKey,
    raw: &RawZkey,
    password: Option<&str>,
) -> Result<Zeroizing<Vec<u8>>> {
    match raw.cipher.as_deref() {
        Some(CIPHER_CHACHA20POLY1305) => {}
        Some(other) => {
            return Err(signing_err(format!(
                "unsupported secret key cipher `{}`",
                printable(other)
            )));
        }
        None => return Err(signing_err("encrypted secret key is missing `cipher`")),
    }
    let kdf = raw
        .scrypt
        .as_ref()
        .ok_or_else(|| signing_err("encrypted secret key is missing `[scrypt]`"))?;
    let encrypted = raw
        .encrypted
        .as_ref()
        .ok_or_else(|| signing_err("encrypted secret key is missing `[encrypted]`"))?;

    let params = ScryptParams { log_n: kdf.log_n, r: kdf.r, p: kdf.p };
    params.check()?;
    let salt = decode_base64_array::<SCRYPT_SALT_LEN>("scrypt.salt", &kdf.salt)?;
    let nonce = decode_base64_array::<CHACHA_NONCE_LEN>("encrypted.nonce", &encrypted.nonce)?;
    // Decrypted in place, so this buffer ends up holding the secret.
    let mut buf = decode_base64_secret(
        "encrypted.ciphertext",
        &encrypted.ciphertext,
        MAX_SECRET_KEY_BYTES + CHACHA_TAG_LEN,
    )?;
    let expected_len = suite.secret_key_len() + CHACHA_TAG_LEN;
    if buf.len() != expected_len {
        return Err(signing_err(format!(
            "`encrypted.ciphertext` must be {expected_len} bytes for suite `{}`",
            suite.name()
        )));
    }

    let password = password.ok_or(PkgError::EncryptedKey)?;
    let aad = build_zkey_aad(&public.suite, &public.key_id, &public.pubkey, params, &salt, &nonce);
    let decrypted = zkey_cipher(password, params, &salt)?.decrypt_in_place(
        &Nonce::from(nonce),
        &aad,
        &mut *buf,
    );
    if decrypted.is_err() {
        buf.zeroize();
        return Err(signing_err("wrong passphrase, or the secret key file was modified"));
    }
    Ok(buf)
}

// ---------------------------------------------------------------------------
// `app.zsig`
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureEntry {
    pub suite: String,
    pub key_id: [u8; 32],
    pub pubkey: Vec<u8>,
    pub sig: Vec<u8>,
}

/// A parsed `app.zsig`. Parsing and signing sort `signatures` by suite, so equality does not
/// depend on how the file was laid out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZsigDocument {
    pub app_id: String,
    pub version: String,
    pub content_blake3: [u8; 32],
    pub signatures: Vec<SignatureEntry>,
}

impl ZsigDocument {
    /// Check everything except the signatures themselves, and return the entries sorted by
    /// suite. `None` marks a suite this build does not know.
    fn checked_entries(&self) -> Result<Vec<(&SignatureEntry, Option<Suite>)>> {
        validate_app_id(&self.app_id)?;
        validate_version(&self.version)?;
        check_signer_count(self.signatures.len())?;
        let mut entries = Vec::with_capacity(self.signatures.len());
        for entry in &self.signatures {
            let suite = check_public_key(&entry.suite, &entry.key_id, &entry.pubkey)?;
            if entry.sig.is_empty() {
                return Err(signing_err(format!("`{}` signature is empty", entry.suite)));
            }
            if entry.sig.len() > MAX_SIG_BYTES {
                return Err(PkgError::LimitExceeded(format!(
                    "`{}` signature exceeds {MAX_SIG_BYTES} bytes",
                    entry.suite
                )));
            }
            if let Some(suite) = suite
                && entry.sig.len() != suite.signature_len()
            {
                return Err(signing_err(format!(
                    "`{}` signature must be {} bytes",
                    entry.suite,
                    suite.signature_len()
                )));
            }
            entries.push((entry, suite));
        }
        check_unique_suites(entries.iter().map(|(entry, _)| entry.suite.as_str()))?;
        entries.sort_unstable_by(|(a, _), (b, _)| a.suite.cmp(&b.suite));
        Ok(entries)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawZsig {
    app_id: String,
    version: String,
    content_blake3: String,
    signatures: Vec<RawSignature>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSignature {
    suite: String,
    key_id: String,
    pubkey: String,
    sig: String,
}

pub fn encode_zsig(doc: &ZsigDocument) -> Result<String> {
    let entries = doc.checked_entries()?;
    // Checked above: none of these strings can contain characters that TOML must escape.
    let mut out = format!(
        "format = \"{ZSIG_FORMAT}\"\napp_id = \"{}\"\nversion = \"{}\"\ncontent_blake3 = \"{}\"\n",
        doc.app_id,
        doc.version,
        hex_lower(&doc.content_blake3)
    );
    for (entry, _) in entries {
        out.push_str(&format!(
            "\n[[signatures]]\nsuite = \"{}\"\nkey_id = \"{}\"\npubkey = \"{}\"\nsig = \"{}\"\n",
            entry.suite,
            hex_lower(&entry.key_id),
            encode_base64(&entry.pubkey),
            encode_base64(&entry.sig)
        ));
    }
    if out.len() as u64 > MAX_ZSIG_FILE_BYTES {
        return Err(PkgError::LimitExceeded(format!(
            "signature file exceeds {MAX_ZSIG_FILE_BYTES} bytes"
        )));
    }
    Ok(out)
}

pub fn parse_zsig_bytes(bytes: &[u8]) -> Result<ZsigDocument> {
    let raw: RawZsig =
        parse_table(bytes, "signature file", ZSIG_FORMAT, MAX_ZSIG_FILE_BYTES)?.deserialize()?;
    check_signer_count(raw.signatures.len())?;
    let signatures = raw
        .signatures
        .into_iter()
        .map(|entry| {
            validate_suite_name(&entry.suite)?;
            Ok(SignatureEntry {
                key_id: decode_hex32("key_id", &entry.key_id)?,
                pubkey: decode_base64("pubkey", &entry.pubkey, MAX_PUBKEY_BYTES)?,
                sig: decode_base64("sig", &entry.sig, MAX_SIG_BYTES)?,
                suite: entry.suite,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let mut doc = ZsigDocument {
        app_id: raw.app_id,
        version: raw.version,
        content_blake3: decode_hex32("content_blake3", &raw.content_blake3)?,
        signatures,
    };
    doc.checked_entries()?;
    doc.signatures.sort_unstable_by(|a, b| a.suite.cmp(&b.suite));
    Ok(doc)
}

/// Sign one bundle with one key per suite. Every signature covers the whole signer list.
pub fn sign_bundle_transcript(
    keys: &[SigningKey],
    app_id: &str,
    version: &str,
    content_blake3: &[u8; 32],
) -> Result<ZsigDocument> {
    let signers: Vec<_> =
        keys.iter().map(|key| (key.public.suite.as_str(), key.public.key_id)).collect();
    // Rejects an empty or oversized key list and duplicate suites.
    let transcript = build_signing_transcript(app_id, version, content_blake3, &signers)?;
    let mut signatures = keys
        .iter()
        .map(|key| {
            Ok(SignatureEntry {
                suite: key.public.suite.clone(),
                key_id: key.public.key_id,
                pubkey: key.public.pubkey.clone(),
                sig: key.sign(&transcript)?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    signatures.sort_unstable_by(|a, b| a.suite.cmp(&b.suite));
    Ok(ZsigDocument {
        app_id: app_id.to_string(),
        version: version.to_string(),
        content_blake3: *content_blake3,
        signatures,
    })
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

/// A signer whose signature was verified. Only verification can create one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSigner {
    suite: String,
    key_id: [u8; 32],
    pubkey: Vec<u8>,
}

impl VerifiedSigner {
    pub fn suite(&self) -> &str {
        &self.suite
    }

    pub fn key_id(&self) -> &[u8; 32] {
        &self.key_id
    }

    pub fn key_id_hex(&self) -> String {
        hex_lower(&self.key_id)
    }

    pub fn pubkey(&self) -> &[u8] {
        &self.pubkey
    }

    pub fn to_pinned(&self) -> PinnedSigner {
        PinnedSigner { suite: self.suite.clone(), key_id: self.key_id_hex() }
    }
}

/// Result of a successful verification. Only verification can create one. Both lists are
/// sorted by suite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSignatureSet {
    verified_signers: Vec<VerifiedSigner>,
    ignored_unknown_suites: Vec<String>,
}

impl VerifiedSignatureSet {
    pub fn verified_signers(&self) -> &[VerifiedSigner] {
        &self.verified_signers
    }

    /// Suites this build cannot check. Never treat them as verified.
    pub fn ignored_unknown_suites(&self) -> &[String] {
        &self.ignored_unknown_suites
    }

    /// The pin for exactly the verified signers.
    pub fn to_pinned_signers(&self) -> Vec<PinnedSigner> {
        self.verified_signers.iter().map(VerifiedSigner::to_pinned).collect()
    }
}

/// Verify that `doc` signs exactly the expected bundle. Every known suite must verify, at
/// least one must be present, and every key in `explicit_pubkeys` must be among the signers.
pub fn verify_zsig_document(
    doc: &ZsigDocument,
    expected_app_id: &str,
    expected_version: &str,
    expected_content_blake3: &[u8; 32],
    explicit_pubkeys: &[PublicKey],
) -> Result<VerifiedSignatureSet> {
    let entries = doc.checked_entries()?;
    if doc.app_id != expected_app_id {
        return Err(signing_err(format!(
            "signature is for app `{}`, not `{}`",
            doc.app_id,
            printable(expected_app_id)
        )));
    }
    if doc.version != expected_version {
        return Err(signing_err(format!(
            "signature is for version `{}`, not `{}`",
            doc.version,
            printable(expected_version)
        )));
    }
    if doc.content_blake3 != *expected_content_blake3 {
        return Err(signing_err("signature is for different bundle contents"));
    }
    check_unique_suites(explicit_pubkeys.iter().map(PublicKey::suite))?;
    for pk in explicit_pubkeys {
        if Suite::from_name(&pk.suite).is_none() {
            return Err(signing_err(format!(
                "cannot verify against a public key of unsupported suite `{}`; upgrade Zenith",
                pk.suite
            )));
        }
    }

    let signers: Vec<_> = entries.iter().map(|(e, _)| (e.suite.as_str(), e.key_id)).collect();
    let transcript =
        build_signing_transcript(&doc.app_id, &doc.version, &doc.content_blake3, &signers)?;
    let mut verified_signers = Vec::new();
    let mut ignored_unknown_suites = Vec::new();
    for (entry, suite) in entries {
        let Some(suite) = suite else {
            ignored_unknown_suites.push(entry.suite.clone());
            continue;
        };
        suite.verify(&entry.pubkey, &transcript, &entry.sig)?;
        verified_signers.push(VerifiedSigner {
            suite: entry.suite.clone(),
            key_id: entry.key_id,
            pubkey: entry.pubkey.clone(),
        });
    }
    if verified_signers.is_empty() {
        return Err(signing_err(format!(
            "no supported signature suite (found only: {}); upgrade Zenith",
            ignored_unknown_suites.join(", ")
        )));
    }

    for pk in explicit_pubkeys {
        let signer = verified_signers.iter().find(|s| s.suite == pk.suite);
        if !signer.is_some_and(|s| s.key_id == pk.key_id && s.pubkey == pk.pubkey) {
            return Err(PkgError::KeyMismatch {
                expected: format!("{}:{}", pk.suite, pk.key_id_hex()),
                got: describe_signer(&pk.suite, signer.map(VerifiedSigner::key_id_hex)),
            });
        }
    }
    Ok(VerifiedSignatureSet { verified_signers, ignored_unknown_suites })
}

fn describe_signer(suite: &str, key_id: Option<String>) -> String {
    match key_id {
        Some(key_id) => format!("{suite}:{key_id}"),
        None => format!("no verified `{suite}` signature"),
    }
}

/// Verify the signature inside a bundle, the one next to it, or both. If both exist they must
/// be well-formed and equal. The flag is `true` when the signature is embedded.
///
/// `Ok(None)` means there is no signature at all, whatever `explicit_pubkeys` asks for. The
/// caller decides whether an unsigned bundle is acceptable.
pub fn verify_embedded_and_detached_zsig(
    embedded: Option<&[u8]>,
    detached: Option<&[u8]>,
    expected_app_id: &str,
    expected_version: &str,
    expected_content_blake3: &[u8; 32],
    explicit_pubkeys: &[PublicKey],
) -> Result<Option<(VerifiedSignatureSet, bool)>> {
    let embedded = embedded.map(parse_zsig_bytes).transpose()?;
    let detached = detached.map(parse_zsig_bytes).transpose()?;
    let (doc, is_embedded) = match (embedded, detached) {
        (Some(embedded), Some(detached)) if embedded != detached => {
            return Err(signing_err("the embedded and detached signature files disagree"));
        }
        (Some(doc), _) => (doc, true),
        (None, Some(doc)) => (doc, false),
        (None, None) => return Ok(None),
    };
    let set = verify_zsig_document(
        &doc,
        expected_app_id,
        expected_version,
        expected_content_blake3,
        explicit_pubkeys,
    )?;
    Ok(Some((set, is_embedded)))
}

// ---------------------------------------------------------------------------
// TOFU pinning
// ---------------------------------------------------------------------------

/// One pinned publisher key, as stored in the app state.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct PinnedSigner {
    pub suite: String,
    /// 64 lowercase hex digits.
    pub key_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TofuChange {
    Unchanged,
    UnsignedToSigned,
    /// All pinned signers are still there and new suites joined them.
    SuitesAdded { added: Vec<PinnedSigner> },
    /// The user accepted a rotated key, a dropped suite or an unsigned bundle.
    PinReplaced,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TofuOutcome {
    pub change: TofuChange,
    /// The pin to store after the update, sorted by suite. Empty means unsigned.
    pub pinned: Vec<PinnedSigner>,
}

/// An empty pin is valid and means the installed app is unsigned. Suites this build does not
/// know are accepted here: a newer Zenith may have pinned them.
pub fn validate_pinned_signers(pinned: &[PinnedSigner]) -> Result<()> {
    if !pinned.is_empty() {
        check_signer_count(pinned.len())?;
    }
    for pin in pinned {
        validate_suite_name(&pin.suite)?;
        decode_hex32("key_id", &pin.key_id)?;
    }
    check_unique_suites(pinned.iter().map(|pin| pin.suite.as_str()))
}

/// Decide whether an update may replace the installed app, and what to pin afterwards.
/// `verified` is `None` for an unsigned bundle.
pub fn evaluate_tofu_update(
    app_id: &str,
    pinned: &[PinnedSigner],
    verified: Option<&VerifiedSignatureSet>,
    trust_new_key: bool,
) -> Result<TofuOutcome> {
    validate_app_id(app_id)?;
    validate_pinned_signers(pinned)?;
    let mut signers: Vec<PinnedSigner> = Vec::new();
    if let Some(set) = verified {
        signers = set.to_pinned_signers();
        check_signer_count(signers.len())?;
        validate_pinned_signers(&signers)?;
        if let Some(unknown) = signers.iter().find(|s| Suite::from_name(&s.suite).is_none()) {
            return Err(signing_err(format!(
                "suite `{}` cannot have been verified by this Zenith",
                unknown.suite
            )));
        }
    }
    signers.sort_unstable();

    if let Some(lost) = pinned.iter().find(|pin| !signers.contains(pin)) {
        if !trust_new_key {
            let got = if signers.is_empty() {
                format!("an unsigned bundle for `{app_id}`")
            } else {
                let same_suite = signers.iter().find(|s| s.suite == lost.suite);
                describe_signer(&lost.suite, same_suite.map(|s| s.key_id.clone()))
            };
            return Err(PkgError::KeyMismatch {
                expected: format!("{}:{} (pinned for `{app_id}`)", lost.suite, lost.key_id),
                got,
            });
        }
        return Ok(TofuOutcome { change: TofuChange::PinReplaced, pinned: signers });
    }

    let added: Vec<_> = signers.iter().filter(|s| !pinned.contains(s)).cloned().collect();
    let change = if added.is_empty() {
        TofuChange::Unchanged
    } else if pinned.is_empty() {
        TofuChange::UnsignedToSigned
    } else {
        TofuChange::SuitesAdded { added }
    };
    Ok(TofuOutcome { change, pinned: signers })
}

#[cfg(test)]
mod tests {
    use super::*;

    const APP: &str = "com.example.demo";
    const VERSION: &str = "1.0.0";
    const CONTENT: [u8; 32] = [0xab; 32];
    const PASSWORD: &str = "correct horse battery staple";
    const ML_DSA: &str = "ml-dsa-65";
    const FAST: ScryptParams = ScryptParams { log_n: 2, r: 8, p: 1 };

    // Golden vectors, computed outside this crate with Python `hashlib.scrypt`, the
    // `cryptography` package and a separate BLAKE3 implementation.
    const PK1_HEX: &str = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8";
    const KEY_ID1_HEX: &str = "2ad43751fd0fa7340e9a19415d60f3d74d7b10a0fbc3a3300c9afbf8bb3d453b";
    const PK2_HEX: &str = "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12";
    const KEY_ID2_HEX: &str = "4f91eb904b6fbc08e2da346d16f8410d979a6a6ab0389776e619ca71cd025be8";
    const TRANSCRIPT1_HEX: &str = "7a656e6974682d62756e646c652d7369672d7631000000000100000010636f6d2e6578616d706c652e64656d6f00000005312e302e3000000020abababababababababababababababababababababababababababababababab000000010000000765643235353139000000202ad43751fd0fa7340e9a19415d60f3d74d7b10a0fbc3a3300c9afbf8bb3d453b";
    const TRANSCRIPT2_HEX: &str = "7a656e6974682d62756e646c652d7369672d7631000000000100000010636f6d2e6578616d706c652e64656d6f00000005312e302e3000000020abababababababababababababababababababababababababababababababab000000020000000765643235353139000000202ad43751fd0fa7340e9a19415d60f3d74d7b10a0fbc3a3300c9afbf8bb3d453b0000000c746573742d73756974652d32000000204f91eb904b6fbc08e2da346d16f8410d979a6a6ab0389776e619ca71cd025be8";
    const SIG1_HEX: &str = "c3f461ba9c9aa843acea8c4f9af981ce70af1e819f6a0e29efbc11297f1da87141f94d1d2a701baf6885aae091bf1f7543f6cbad22b35bf41a1c44e260774c0a";
    const DUAL_SIG1_HEX: &str = "b3b631a2ff8c40b5c49839186a664b2e74e07a55314f0e021283efdc0ab4e1e1ed9d80843a6aa982eb2a9ff8a62c95a52a5890775164377e3b5f95ca9ceb1a05";
    const DUAL_SIG2_HEX: &str = "6e40fe3a18f2c2e814756dc094700f1928aa6efdd0b59ebc13b7cc5eb2bd03f5e5c1969e266dc706cf2b3d64e550079b5b085cfe2845125b32c499bf3ddd6d01";
    const AAD_HEX: &str = "7a656e6974682d7a6b65792d6161642d763100000000010000000e7a656e6974682d7a6b65792d76310000000765643235353139000000202ad43751fd0fa7340e9a19415d60f3d74d7b10a0fbc3a3300c9afbf8bb3d453b0000002003a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b800000006736372797074000000106368616368613230706f6c79313330350a000000080000000100000020202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f0000000c404142434445464748494a4b";
    const GOLDEN_PARAMS: ScryptParams = ScryptParams { log_n: 10, r: 8, p: 1 };
    const GOLDEN_ZKEY: &str = r#"format = "zenith-zkey-v1"
suite = "ed25519"
key_id = "2ad43751fd0fa7340e9a19415d60f3d74d7b10a0fbc3a3300c9afbf8bb3d453b"
pubkey = "A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg="
kdf = "scrypt"
cipher = "chacha20poly1305"

[scrypt]
log_n = 10
r = 8
p = 1
salt = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8="

[encrypted]
nonce = "QEFCQ0RFRkdISUpL"
ciphertext = "yPyDMDKKab9+s26U0JKB62WjQc264fPTh4Cezo2VS33VMDbp+wUhgeD36DIa+6H5"
"#;
    const GOLDEN_ZKEY_UNENCRYPTED: &str = r#"format = "zenith-zkey-v1"
suite = "ed25519"
key_id = "2ad43751fd0fa7340e9a19415d60f3d74d7b10a0fbc3a3300c9afbf8bb3d453b"
pubkey = "A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg="
kdf = "none"
secret = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
"#;

    fn unhex(s: &str) -> Vec<u8> {
        decode_hex(s).unwrap()
    }

    fn unhex32(s: &str) -> [u8; 32] {
        unhex(s).try_into().unwrap()
    }

    fn seed1() -> [u8; 32] {
        std::array::from_fn(|i| i as u8)
    }

    fn golden_salt() -> [u8; 32] {
        std::array::from_fn(|i| 32 + i as u8)
    }

    fn golden_nonce() -> [u8; 12] {
        std::array::from_fn(|i| 64 + i as u8)
    }

    fn key1() -> SigningKey {
        SigningKey::from_secret_bytes(Suite::Ed25519, &seed1()).unwrap()
    }

    fn key2() -> SigningKey {
        SigningKey::from_secret_bytes(Suite::TestSuite2, &[0x42; 32]).unwrap()
    }

    fn other_key(suite: Suite) -> SigningKey {
        SigningKey::from_secret_bytes(suite, &[0x99; 32]).unwrap()
    }

    fn sign(keys: &[SigningKey]) -> ZsigDocument {
        sign_bundle_transcript(keys, APP, VERSION, &CONTENT).unwrap()
    }

    fn verify(doc: &ZsigDocument, explicit: &[PublicKey]) -> Result<VerifiedSignatureSet> {
        verify_zsig_document(doc, APP, VERSION, &CONTENT, explicit)
    }

    fn unknown_entry(suite: &str) -> SignatureEntry {
        let pubkey = vec![7u8; 1952];
        SignatureEntry {
            suite: suite.to_string(),
            key_id: derive_key_id(suite, &pubkey),
            pubkey,
            sig: vec![9u8; 3309],
        }
    }

    /// `ed25519` plus an entry of an unknown suite, with the known signature covering both.
    fn doc_with_unknown() -> ZsigDocument {
        let mut doc = sign(&[key1()]);
        doc.signatures.push(unknown_entry(ML_DSA));
        let signers: Vec<_> =
            doc.signatures.iter().map(|e| (e.suite.as_str(), e.key_id)).collect();
        let transcript = build_signing_transcript(APP, VERSION, &CONTENT, &signers).unwrap();
        doc.signatures[0].sig = key1().sign(&transcript).unwrap();
        doc
    }

    fn fast_zkey(key: &SigningKey) -> String {
        encode_zkey_encrypted_with(key, PASSWORD, FAST, &golden_salt(), &golden_nonce()).unwrap()
    }

    #[track_caller]
    fn err<T>(result: Result<T>) -> String {
        result.err().expect("must be rejected").to_string()
    }

    #[track_caller]
    fn assert_err<T>(result: Result<T>, needle: &str) {
        let msg = err(result);
        assert!(msg.contains(needle), "`{msg}` does not contain `{needle}`");
    }

    /// Replace text that must occur, so that a tamper test cannot silently test nothing.
    #[track_caller]
    fn swap(text: &str, from: &str, to: &str) -> String {
        assert!(text.contains(from), "`{from}` not found");
        text.replacen(from, to, 1)
    }

    // --- Golden vectors ---

    #[test]
    fn golden_key_ids_and_transcripts() {
        assert_eq!(hex_lower(key1().public_key().as_bytes()), PK1_HEX);
        assert_eq!(hex_lower(key2().public_key().as_bytes()), PK2_HEX);
        assert_eq!(hex_lower(&derive_key_id(SUITE_ED25519, &unhex(PK1_HEX))), KEY_ID1_HEX);
        assert_eq!(hex_lower(&derive_key_id(SUITE_TEST_2, &unhex(PK2_HEX))), KEY_ID2_HEX);

        let first = (SUITE_ED25519, unhex32(KEY_ID1_HEX));
        let second = (SUITE_TEST_2, unhex32(KEY_ID2_HEX));
        let transcript =
            |signers: &[_]| build_signing_transcript(APP, VERSION, &CONTENT, signers).unwrap();
        assert_eq!(hex_lower(&transcript(&[first])), TRANSCRIPT1_HEX);
        assert_eq!(hex_lower(&transcript(&[first, second])), TRANSCRIPT2_HEX);
        assert_eq!(hex_lower(&transcript(&[second, first])), TRANSCRIPT2_HEX);

        let rejected = |signers: &[_]| build_signing_transcript(APP, VERSION, &CONTENT, signers);
        assert_err(rejected(&[]), "at least one signer");
        assert_err(rejected(&[first, first]), "duplicate signature suite");
        assert_err(rejected(&[("Bad", [0; 32])]), "invalid signature suite name");
    }

    #[test]
    fn golden_signatures_and_zsig_text() {
        let doc = sign(&[key1()]);
        assert_eq!(hex_lower(&doc.signatures[0].sig), SIG1_HEX);
        assert_eq!(
            encode_zsig(&doc).unwrap(),
            format!(
                "format = \"zenith-zsig-v1\"\napp_id = \"{APP}\"\nversion = \"{VERSION}\"\n\
                 content_blake3 = \"{}\"\n\n[[signatures]]\nsuite = \"ed25519\"\n\
                 key_id = \"{KEY_ID1_HEX}\"\npubkey = \"{}\"\nsig = \"{}\"\n",
                "ab".repeat(32),
                encode_base64(&unhex(PK1_HEX)),
                encode_base64(&unhex(SIG1_HEX)),
            )
        );

        // The order of the keys changes nothing.
        let dual = sign(&[key2(), key1()]);
        assert_eq!(dual, sign(&[key1(), key2()]));
        assert_eq!(dual.signatures[0].suite, SUITE_ED25519);
        assert_eq!(hex_lower(&dual.signatures[0].sig), DUAL_SIG1_HEX);
        assert_eq!(hex_lower(&dual.signatures[1].sig), DUAL_SIG2_HEX);
        assert_eq!(parse_zsig_bytes(encode_zsig(&dual).unwrap().as_bytes()).unwrap(), dual);
    }

    #[test]
    fn golden_zkey_aad_and_ciphertext() {
        let aad = build_zkey_aad(
            SUITE_ED25519,
            &unhex32(KEY_ID1_HEX),
            &unhex(PK1_HEX),
            GOLDEN_PARAMS,
            &golden_salt(),
            &golden_nonce(),
        );
        assert_eq!(hex_lower(&aad), AAD_HEX);

        let text = encode_zkey_encrypted_with(
            &key1(),
            PASSWORD,
            GOLDEN_PARAMS,
            &golden_salt(),
            &golden_nonce(),
        )
        .unwrap();
        assert_eq!(text, GOLDEN_ZKEY);
        let key = parse_zkey_bytes(GOLDEN_ZKEY.as_bytes(), Some(PASSWORD)).unwrap();
        assert_eq!(key.secret[..], seed1());

        assert_eq!(*encode_zkey_unencrypted(&key1()), GOLDEN_ZKEY_UNENCRYPTED);
        let key = parse_zkey_bytes(GOLDEN_ZKEY_UNENCRYPTED.as_bytes(), None).unwrap();
        assert_eq!(key.secret[..], seed1());
    }

    // --- Formats ---

    #[test]
    fn future_formats_ask_for_an_upgrade_before_field_checks() {
        let zpub = encode_zpub(key1().public_key());
        let zsig = encode_zsig(&sign(&[key1()])).unwrap();
        type Parse = fn(&[u8]) -> Result<()>;
        let cases: [(&str, &str, Parse); 3] = [
            (&zpub, "zenith-zpub-v", |b| parse_zpub_bytes(b).map(drop)),
            (GOLDEN_ZKEY, "zenith-zkey-v", |b| parse_zkey_bytes(b, None).map(drop)),
            (&zsig, "zenith-zsig-v", |b| parse_zsig_bytes(b).map(drop)),
        ];
        for (text, prefix, parse) in cases {
            let (v1, v2) = (format!("{prefix}1"), format!("{prefix}2"));
            let future = format!("future_field = 1\n{}", swap(text, &v1, &v2));
            assert_eq!(
                err(parse(future.as_bytes())),
                format!(
                    "signing error: unsupported format version `{v2}` (expected `{v1}`); upgrade Zenith"
                )
            );
            // The same extra field in a v1 file is an unknown field.
            assert_err(parse(format!("future_field = 1\n{text}").as_bytes()), "unknown field");

            let format_line = format!("format = \"{v1}\"\n");
            assert_err(parse(swap(text, &format_line, "").as_bytes()), "missing `format`");
            assert_err(
                parse(swap(text, &format_line, "format = 1\n").as_bytes()),
                "`format` must be a string",
            );
            assert_err(parse(format!("{format_line}{text}").as_bytes()), "duplicate key");
            assert_err(parse(b"\xff"), "UTF-8");
        }
    }

    #[test]
    fn equivalent_toml_layouts_are_accepted() {
        let public = key1().public_key().clone();
        let zpub = format!(
            "# my key\r\npubkey='{}'\r\n\r\n  suite   =   \"ed25519\" # comment\r\nkey_id = \"{KEY_ID1_HEX}\"\r\nformat = \"zenith-zpub-v1\"",
            encode_base64(&unhex(PK1_HEX))
        );
        assert_eq!(parse_zpub_bytes(zpub.as_bytes()).unwrap(), public);
        assert_eq!(parse_zpub_bytes(encode_zpub(&public).as_bytes()).unwrap(), public);

        let (head, encrypted) = GOLDEN_ZKEY.split_once("[encrypted]").unwrap();
        let (header, kdf) = head.split_once("[scrypt]").unwrap();
        let reordered = format!("{header}\n[encrypted]{encrypted}\n# kdf\n[scrypt]{kdf}");
        parse_zkey_bytes(reordered.as_bytes(), Some(PASSWORD)).unwrap();

        let dual = sign(&[key1(), key2()]);
        assert_eq!(parse_zsig_bytes(reorder_signatures(&dual).as_bytes()).unwrap(), dual);
    }

    /// The same document with its two signatures swapped and different whitespace.
    fn reorder_signatures(doc: &ZsigDocument) -> String {
        let text = encode_zsig(doc).unwrap();
        let parts: Vec<&str> = text.split("[[signatures]]").collect();
        assert_eq!(parts.len(), 3);
        format!("# note\n{}\n\n[[signatures]]{}\n  [[ signatures ]]{}", parts[0], parts[2], parts[1])
    }

    #[test]
    fn malformed_zpub_is_rejected() {
        let zpub = encode_zpub(key1().public_key());
        let pubkey = encode_base64(&unhex(PK1_HEX));
        let parse = |text: String| parse_zpub_bytes(text.as_bytes());

        assert_err(parse(format!("{zpub}extra = 1\n")), "unknown field");
        assert_err(parse(format!("{zpub}suite = \"ed25519\"\n")), "duplicate key");
        assert_err(parse(format!("{zpub}suite")), "line 5");
        assert_err(parse(swap(&zpub, "suite = \"ed25519\"\n", "")), "missing field");
        assert_err(
            parse(swap(&zpub, KEY_ID1_HEX, &KEY_ID1_HEX.to_uppercase())),
            "64 lowercase hex",
        );
        assert_err(parse(swap(&zpub, KEY_ID1_HEX, &KEY_ID1_HEX[2..])), "64 lowercase hex");
        assert_err(parse(swap(&zpub, KEY_ID1_HEX, KEY_ID2_HEX)), "key_id does not match");
        assert_err(parse(swap(&zpub, &pubkey, &encode_base64(&[1; 31]))), "invalid `ed25519`");
        assert_err(parse(swap(&zpub, &pubkey, "")), "must not be empty");
        assert_err(parse(swap(&zpub, &pubkey, &pubkey.replace('=', ""))), "multiple of 4");

        for suite in ["", "Ed25519", "1ed", "-ed", "ed 25519", "ed.25519", "é", &"a".repeat(65)] {
            assert_err(
                parse(swap(&zpub, "\"ed25519\"", &format!("\"{suite}\""))),
                "invalid signature suite name",
            );
        }
        validate_suite_name(&"a".repeat(64)).unwrap();
        validate_suite_name("a_1-b").unwrap();

        // A key of an unknown suite still needs a matching key_id.
        let unknown = PublicKey::new(ML_DSA, &[7; 1952]).unwrap();
        let text = encode_zpub(&unknown);
        assert_eq!(parse(text.clone()).unwrap(), unknown);
        assert_err(parse(swap(&text, &unknown.key_id_hex(), KEY_ID1_HEX)), "key_id does not match");
    }

    #[test]
    fn oversized_input_is_rejected() {
        let limit = |result: Result<()>| {
            assert!(matches!(result, Err(PkgError::LimitExceeded(_))), "{result:?}");
        };
        // Valid files padded with a comment, exactly at the limit and one byte over it.
        let pad = |text: &str, len: u64| format!("{text}#{}", "x".repeat(len as usize - text.len() - 1));
        let zpub = encode_zpub(key1().public_key());
        let zkey = encode_zkey_unencrypted(&key1());
        let zsig = encode_zsig(&sign(&[key1()])).unwrap();
        parse_zpub_bytes(pad(&zpub, MAX_ZPUB_FILE_BYTES).as_bytes()).unwrap();
        parse_zkey_bytes(pad(&zkey, MAX_ZKEY_FILE_BYTES).as_bytes(), None).unwrap();
        parse_zsig_bytes(pad(&zsig, MAX_ZSIG_FILE_BYTES).as_bytes()).unwrap();
        limit(parse_zpub_bytes(pad(&zpub, MAX_ZPUB_FILE_BYTES + 1).as_bytes()).map(drop));
        limit(parse_zkey_bytes(pad(&zkey, MAX_ZKEY_FILE_BYTES + 1).as_bytes(), None).map(drop));
        limit(parse_zsig_bytes(pad(&zsig, MAX_ZSIG_FILE_BYTES + 1).as_bytes()).map(drop));

        PublicKey::new(ML_DSA, &[1; MAX_PUBKEY_BYTES]).unwrap();
        limit(PublicKey::new(ML_DSA, &[1; MAX_PUBKEY_BYTES + 1]).map(drop));
        let oversized = vec![1u8; MAX_PUBKEY_BYTES + 1];
        let text = swap(&zpub, &encode_base64(&unhex(PK1_HEX)), &encode_base64(&oversized));
        limit(parse_zpub_bytes(text.as_bytes()).map(drop));

        let mut doc = sign(&[key1()]);
        doc.signatures.push(unknown_entry(ML_DSA));
        doc.signatures[1].sig = vec![1; MAX_SIG_BYTES];
        let text = encode_zsig(&doc).unwrap();
        assert_eq!(parse_zsig_bytes(text.as_bytes()).unwrap(), doc);
        let over = encode_base64(&[1; MAX_SIG_BYTES + 1]);
        let text = swap(&text, &encode_base64(&doc.signatures[1].sig), &over);
        limit(parse_zsig_bytes(text.as_bytes()).map(drop));
        doc.signatures[1].sig.push(1);
        limit(encode_zsig(&doc).map(drop));
    }

    #[test]
    fn base64_is_strict_and_canonical() {
        for (bytes, text) in [
            (&b"f"[..], "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
            (b"\xfb\xff\xfe", "+//+"),
        ] {
            assert_eq!(encode_base64(bytes), text);
            assert_eq!(decode_base64("x", text, 6).unwrap(), bytes);
        }
        for (text, why) in [
            ("", "must not be empty"),
            ("Zg", "multiple of 4"),
            ("Zg=", "multiple of 4"),
            ("Zm9vYg", "multiple of 4"),
            ("Zg==\n", "multiple of 4"),
            (" Zg=", "invalid character"),
            ("Zm9v\nZm9", "invalid character"),
            ("Zm-_", "invalid character"),
            ("Zg==Zm9v", "misplaced padding"),
            ("Z===", "misplaced padding"),
            ("====", "misplaced padding"),
            ("Z=g=", "misplaced padding"),
            ("Zh==", "trailing bits"),
            ("Zm9=", "trailing bits"),
        ] {
            assert_err(decode_base64("x", text, 100), why);
        }
        assert_err(decode_base64("x", "Zm8=", 1), "exceeds 1 bytes");
        assert_err(decode_base64("x", "Zm9vZm9v", 1), "exceeds 1 bytes");
    }

    #[test]
    fn malformed_zsig_is_rejected() {
        let doc = sign(&[key1()]);
        let text = encode_zsig(&doc).unwrap();
        let parse = |text: String| parse_zsig_bytes(text.as_bytes());
        let sig = encode_base64(&doc.signatures[0].sig);

        assert_err(parse(format!("{text}extra = 1\n")), "unknown field");
        assert_err(parse(swap(&text, APP, "demo")), "reverse-DNS");
        assert_err(parse(swap(&text, VERSION, "1/0")), "invalid characters");
        assert_err(parse(swap(&text, &"ab".repeat(32), &"AB".repeat(32))), "`content_blake3`");
        assert_err(parse(swap(&text, &sig, &encode_base64(&[1; 63]))), "must be 64 bytes");
        assert_err(parse(swap(&text, &sig, &format!("{} {}", &sig[..4], &sig[4..]))), "Base64");
        assert_err(parse(swap(&text, KEY_ID1_HEX, KEY_ID2_HEX)), "key_id does not match");

        let head = text.split("\n[[signatures]]").next().unwrap();
        assert_err(parse(format!("{head}signatures = []\n")), "at least one signer");
        assert_err(parse(head.to_string()), "missing field");

        let mut many = doc.clone();
        many.signatures.extend((1..MAX_SIGNERS).map(|i| unknown_entry(&format!("future-{i}"))));
        parse(encode_zsig(&many).unwrap()).unwrap();
        let ninth = text.replace(SUITE_ED25519, "future-9");
        let ninth = &ninth[ninth.find("[[signatures]]").unwrap()..];
        assert_err(parse(format!("{}{ninth}", encode_zsig(&many).unwrap())), "9 signers");
        many.signatures.push(unknown_entry("future-9"));
        assert_err(encode_zsig(&many), "9 signers");
    }

    // --- Ed25519 ---

    #[test]
    fn non_canonical_s_is_rejected() {
        let l = unhex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
        let doc = sign(&[key1()]);
        verify(&doc, &[]).unwrap();

        // S + L satisfies the same equation, so only a range check can reject it.
        let mut malleable = doc.clone();
        let mut carry = 0u16;
        for (byte, add) in malleable.signatures[0].sig[32..].iter_mut().zip(&l) {
            let sum = u16::from(*byte) + u16::from(*add) + carry;
            *byte = sum as u8;
            carry = sum >> 8;
        }
        assert_eq!(carry, 0);
        let canonical = |e: ed25519_compact::Error| format!("verification failed: {e}");
        assert_err(verify(&malleable, &[]), &canonical(ed25519_compact::Error::NonCanonical));

        let mut exact = doc.clone();
        exact.signatures[0].sig[32..].copy_from_slice(&l);
        assert_err(verify(&exact, &[]), &canonical(ed25519_compact::Error::NonCanonical));
    }

    #[test]
    fn weak_public_keys_are_rejected() {
        let p = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
        let zeros = "00".repeat(30);
        let weak = [
            // The 8 points of small order: identity, order 2, order 4 (twice), order 8 (4 times).
            format!("01{zeros}00"),
            format!("ec{p}7f"),
            format!("00{zeros}00"),
            format!("00{zeros}80"),
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05".into(),
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85".into(),
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a".into(),
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa".into(),
            // Non-canonical encodings of the same points.
            format!("01{zeros}80"),
            format!("ec{p}ff"),
            format!("ed{p}7f"),
            format!("ed{p}ff"),
            format!("ee{p}7f"),
            format!("ee{p}ff"),
        ];
        // R = identity and S = 0 verifies any message under the identity key if unchecked.
        let mut forged = [0u8; 64];
        forged[0] = 1;
        for hex in weak {
            let pk = unhex(&hex);
            assert_eq!(pk.len(), 32, "{hex}");
            assert_err(PublicKey::new(SUITE_ED25519, &pk), "invalid `ed25519` public key");
            assert_err(Suite::Ed25519.verify(&pk, b"any", &forged), "verification failed");

            let mut doc = sign(&[key1()]);
            doc.signatures[0] = SignatureEntry {
                suite: SUITE_ED25519.into(),
                key_id: derive_key_id(SUITE_ED25519, &pk),
                pubkey: pk.clone(),
                sig: forged.to_vec(),
            };
            assert_err(verify(&doc, &[]), "invalid `ed25519` public key");
            let zpub = format!(
                "format = \"{ZPUB_FORMAT}\"\nsuite = \"ed25519\"\nkey_id = \"{}\"\npubkey = \"{}\"\n",
                hex_lower(&derive_key_id(SUITE_ED25519, &pk)),
                encode_base64(&pk)
            );
            assert_err(parse_zpub_bytes(zpub.as_bytes()), "invalid `ed25519` public key");
        }
    }

    // --- `.zkey` ---

    #[test]
    fn scrypt_caps_are_checked_before_the_kdf() {
        let text = fast_zkey(&key1());
        for (log_n, r, p, why) in [
            (0u32, 8u32, 1u32, "log_n 0 out of range"),
            (21, 8, 1, "log_n 21 out of range"),
            (10, 0, 1, "at least 1"),
            (10, 8, 0, "at least 1"),
            (20, 8, 1, "scrypt memory exceeds"),
            (1, 1, 17, "p 17 exceeds 16"),
            // This one passes the memory and work caps, but scrypt would allocate 768 MiB on
            // top of its main 512 MiB.
            (1, 2_097_152, 2, "r 2097152 exceeds 1024"),
            (1, 1025, 1, "r 1025 exceeds 1024"),
            (1, u32::MAX, 16, "r 4294967295 exceeds 1024"),
            (19, 8, 4, "scrypt work"),
            (19, 8, 3, "scrypt work"),
        ] {
            let bad = swap(
                &text,
                "log_n = 2\nr = 8\np = 1\n",
                &format!("log_n = {log_n}\nr = {r}\np = {p}\n"),
            );
            assert_err(parse_zkey_bytes(bad.as_bytes(), Some(PASSWORD)), why);
            // Without a passphrase scrypt cannot run, so the check comes before it.
            assert_err(parse_zkey_bytes(bad.as_bytes(), None), why);
        }
        for bad in ["log_n = 300", "log_n = -1", "log_n = 2.0", "log_n = \"2\""] {
            let bad = swap(&text, "log_n = 2", bad);
            assert_err(parse_zkey_bytes(bad.as_bytes(), Some(PASSWORD)), "invalid secret key file");
        }
        // Exactly at the memory and work limits.
        ScryptParams { log_n: 19, r: 8, p: 2 }.check().unwrap();
        ScryptParams { log_n: 20, r: 4, p: 1 }.check().unwrap();
        ScryptParams { log_n: 12, r: 1024, p: 1 }.check().unwrap();
        ScryptParams { log_n: 1, r: 1, p: 16 }.check().unwrap();
        ScryptParams { log_n: 1, r: 1024, p: 16 }.check().unwrap();

        // The largest r also works end to end.
        let params = ScryptParams { log_n: 1, r: 1024, p: 1 };
        let text =
            encode_zkey_encrypted_with(&key1(), PASSWORD, params, &golden_salt(), &golden_nonce())
                .unwrap();
        let key = parse_zkey_bytes(text.as_bytes(), Some(PASSWORD)).unwrap();
        assert_eq!(key.secret[..], seed1());
    }

    #[test]
    fn default_encryption_roundtrips_with_fresh_salt_and_nonce() {
        let key = SigningKey::generate(Suite::Ed25519).unwrap();
        // Two threads, because scrypt at the default cost is slow in debug builds.
        let (text, again) = std::thread::scope(|scope| {
            let again = scope.spawn(|| encode_zkey_encrypted(&key, PASSWORD).unwrap());
            (encode_zkey_encrypted(&key, PASSWORD).unwrap(), again.join().unwrap())
        });
        assert!(text.contains("log_n = 17\nr = 8\np = 1\n"));
        let loaded = parse_zkey_bytes(text.as_bytes(), Some(PASSWORD)).unwrap();
        assert_eq!(loaded.public_key(), key.public_key());
        assert_eq!(loaded.secret, key.secret);

        for field in ["salt = ", "nonce = ", "ciphertext = "] {
            let line = |text: &str| text.lines().find(|l| l.starts_with(field)).unwrap().to_string();
            assert_ne!(line(&text), line(&again), "{field}");
        }

        let other = SigningKey::generate(Suite::Ed25519).unwrap();
        assert_ne!(other.public_key(), key.public_key());
        assert_err(encode_zkey_encrypted(&key, ""), "empty passphrase");
    }

    #[test]
    fn tampered_encrypted_zkey_is_rejected() {
        let text = fast_zkey(&key1());
        parse_zkey_bytes(text.as_bytes(), Some(PASSWORD)).unwrap();
        assert!(matches!(parse_zkey_bytes(text.as_bytes(), None), Err(PkgError::EncryptedKey)));
        assert_err(parse_zkey_bytes(text.as_bytes(), Some("wrong")), "wrong passphrase");
        assert_err(parse_zkey_bytes(text.as_bytes(), Some("")), "wrong passphrase");

        // One bit in each plain field.
        for (from, to) in [
            ("zenith-zkey-v1", "zenith-zkey-v0"),
            ("\"ed25519\"", "\"ed25518\""),
            ("key_id = \"2a", "key_id = \"2b"),
            ("\"scrypt\"", "\"scrypu\""),
            ("\"chacha20poly1305\"", "\"chacha20poly1304\""),
            ("log_n = 2", "log_n = 3"),
            ("r = 8", "r = 9"),
            ("p = 1", "p = 3"),
        ] {
            let bad = swap(&text, from, to);
            err(parse_zkey_bytes(bad.as_bytes(), Some(PASSWORD)));
        }
        // Every bit of the binary fields.
        let ciphertext = text.split("ciphertext = \"").nth(1).unwrap().trim_end();
        let ciphertext =
            decode_base64("ciphertext", ciphertext.trim_end_matches('"'), 48).unwrap();
        for field in [unhex(PK1_HEX), golden_salt().into(), golden_nonce().into(), ciphertext] {
            for bit in 0..field.len() * 8 {
                let mut flipped = field.clone();
                flipped[bit / 8] ^= 1 << (bit % 8);
                let bad = swap(&text, &encode_base64(&field), &encode_base64(&flipped));
                err(parse_zkey_bytes(bad.as_bytes(), Some(PASSWORD)));
            }
        }

        // A consistent header of another key passes validation; only the AAD catches it.
        let other = other_key(Suite::Ed25519);
        let bad = swap(&text, KEY_ID1_HEX, &other.public_key().key_id_hex());
        let bad = swap(
            &bad,
            &encode_base64(&unhex(PK1_HEX)),
            &encode_base64(other.public_key().as_bytes()),
        );
        assert_err(parse_zkey_bytes(bad.as_bytes(), Some(PASSWORD)), "wrong passphrase");

        // Wrong lengths.
        let salt = encode_base64(&golden_salt());
        let bad = swap(&text, &salt, &encode_base64(&[1; 31]));
        assert_err(parse_zkey_bytes(bad.as_bytes(), None), "exactly 32 bytes");
        let nonce = encode_base64(&golden_nonce());
        let bad = swap(&text, &nonce, &encode_base64(&[1; 24]));
        assert_err(parse_zkey_bytes(bad.as_bytes(), None), "exceeds 12 bytes");
        let bad = swap(&text, "ciphertext = \"", "ciphertext = \"AAAA");
        assert_err(parse_zkey_bytes(bad.as_bytes(), None), "must be 48 bytes");
    }

    #[test]
    fn zkey_modes_do_not_mix() {
        let plain = GOLDEN_ZKEY_UNENCRYPTED;
        let encrypted = fast_zkey(&key1());
        let secret_line = plain.lines().last().unwrap();
        let parse = |text: &str| parse_zkey_bytes(text.as_bytes(), None);

        assert_err(
            parse_zkey_bytes(plain.as_bytes(), Some(PASSWORD)),
            "the secret key is not encrypted",
        );
        let (_, tables) = encrypted.split_once("\n\n").unwrap();
        let (scrypt, encrypted_table) = tables.split_once("\n\n").unwrap();
        for extra in ["cipher = \"chacha20poly1305\"\n", scrypt, encrypted_table] {
            assert_err(parse(&format!("{plain}{extra}")), "must not have `cipher`");
        }
        assert_err(parse(&swap(plain, secret_line, "")), "missing `secret`");
        assert_err(parse(&swap(plain, secret_line, "secret = 5")), "`secret` must be a string");
        assert_err(
            parse(&swap(&encrypted, "kdf = ", &format!("{secret_line}\nkdf = "))),
            "must not have `secret`",
        );
        assert_err(parse(&swap(&encrypted, "cipher = \"chacha20poly1305\"\n", "")), "`cipher`");
        assert_err(parse(&swap(&encrypted, scrypt, "")), "missing `[scrypt]`");
        assert_err(parse(&swap(&encrypted, encrypted_table, "")), "missing `[encrypted]`");
        assert_err(parse(&swap(plain, "\"none\"", "\"argon2id\"")), "unsupported secret key kdf");

        // The secret must belong to the public key.
        let secret = encode_base64(&seed1());
        assert_err(parse(&swap(plain, &secret, &encode_base64(&[9; 32]))), "does not match");
        err(parse(&swap(plain, &secret, &encode_base64(&[0; 32]))));
        err(parse(&swap(plain, &secret, &encode_base64(&[9; 31]))));

        let unknown = encode_zpub(&PublicKey::new(ML_DSA, &[7; 1952]).unwrap());
        let unknown = swap(&unknown, ZPUB_FORMAT, ZKEY_FORMAT);
        assert_err(
            parse(&format!("{unknown}kdf = \"none\"\n{secret_line}\n")),
            "unsupported secret key suite",
        );
    }

    #[test]
    fn secrets_do_not_leak_into_errors_or_debug_output() {
        let secret = encode_base64(&seed1());
        let plain = GOLDEN_ZKEY_UNENCRYPTED;
        for bad in [
            swap(plain, &format!("{secret}\""), &secret),
            swap(plain, &secret, &format!("{secret}!")),
            format!("{plain}secret = \"{secret}\"\n"),
        ] {
            let msg = err(parse_zkey_bytes(bad.as_bytes(), None));
            assert!(!msg.contains(&secret[..8]), "{msg}");
        }
        let debug = format!("{:?}", key1());
        assert!(debug.contains("SigningKey") && !debug.contains("secret"), "{debug}");
    }

    #[test]
    fn parsed_secrets_are_wiped() {
        let parse = || {
            let bytes = GOLDEN_ZKEY_UNENCRYPTED.as_bytes();
            parse_table(bytes, "secret key file", ZKEY_FORMAT, MAX_ZKEY_FILE_BYTES).unwrap()
        };
        // What dropping the table does.
        let mut table = parse();
        table.wipe_secret();
        assert_eq!(table.table["secret"].as_str(), Some(""));

        // The secret has left the table before serde sees it, and serde never accepts one.
        let mut table = parse();
        assert_eq!(table.take_secret().unwrap().as_deref(), Some(&*encode_base64(&seed1())));
        assert!(!table.table.contains_key("secret"));
        assert!(table.deserialize::<RawZkey>().unwrap().secret.is_none());
        assert_err(parse().deserialize::<RawZkey>(), "unknown field `secret`");
    }

    // --- Signature sets ---

    #[test]
    fn verification_binds_the_expected_bundle() {
        let doc = sign(&[key1()]);
        let set = verify(&doc, &[]).unwrap();
        let [signer] = set.verified_signers() else { panic!("{set:?}") };
        assert_eq!(signer.suite(), SUITE_ED25519);
        assert_eq!(*signer.key_id(), unhex32(KEY_ID1_HEX));
        assert_eq!(signer.key_id_hex(), KEY_ID1_HEX);
        assert_eq!(signer.pubkey(), unhex(PK1_HEX));
        assert_eq!(set.to_pinned_signers(), [signer.to_pinned()]);
        assert!(set.ignored_unknown_suites().is_empty());

        let check = |doc: &ZsigDocument, app: &str, version: &str, content: &[u8; 32]| {
            verify_zsig_document(doc, app, version, content, &[]).map(drop)
        };
        assert_err(check(&doc, "com.example.other", VERSION, &CONTENT), "is for app");
        assert_err(check(&doc, APP, "2.0.0", &CONTENT), "is for version");
        assert_err(check(&doc, APP, VERSION, &[0; 32]), "different bundle contents");

        // Relabelling the document to match does not help: the transcript changes.
        let mut moved = doc.clone();
        moved.version = "2.0.0".into();
        assert_err(check(&moved, APP, "2.0.0", &CONTENT), "verification failed");
        let mut moved = doc.clone();
        moved.app_id = "com.example.other".into();
        assert_err(check(&moved, "com.example.other", VERSION, &CONTENT), "verification failed");
        let mut moved = doc;
        moved.content_blake3 = [0; 32];
        assert_err(check(&moved, APP, VERSION, &[0; 32]), "verification failed");

        assert_err(sign_bundle_transcript(&[], APP, VERSION, &CONTENT), "at least one signer");
        let same_suite = [key1(), other_key(Suite::Ed25519)];
        assert_err(sign_bundle_transcript(&same_suite, APP, VERSION, &CONTENT), "duplicate");
        let too_many: Vec<_> = (0..=MAX_SIGNERS).map(|_| key1()).collect();
        assert_err(sign_bundle_transcript(&too_many, APP, VERSION, &CONTENT), "9 signers");
    }

    #[test]
    fn dual_signatures_stand_and_fall_together() {
        let dual = sign(&[key1(), key2()]);
        let set = verify(&dual, &[]).unwrap();
        let suites: Vec<_> = set.verified_signers().iter().map(VerifiedSigner::suite).collect();
        assert_eq!(suites, [SUITE_ED25519, SUITE_TEST_2]);

        for stripped in 0..2 {
            let mut doc = dual.clone();
            doc.signatures.remove(stripped);
            assert_err(verify(&doc, &[]), "verification failed");
        }
        for corrupted in 0..2 {
            let mut doc = dual.clone();
            doc.signatures[corrupted].sig[5] ^= 1;
            assert_err(verify(&doc, &[]), "verification failed");
        }
        for injected in [dual.signatures[1].clone(), unknown_entry(ML_DSA)] {
            let mut doc = sign(&[key1()]);
            doc.signatures.push(injected);
            assert_err(verify(&doc, &[]), "`ed25519` signature verification failed");
        }

        // The suites are domain-separated: one's signature is no use to the other.
        let transcript = unhex(TRANSCRIPT1_HEX);
        let key = other_key(Suite::Ed25519);
        let sig = key.sign(&transcript).unwrap();
        Suite::Ed25519.verify(key.public_key().as_bytes(), &transcript, &sig).unwrap();
        err(Suite::TestSuite2.verify(key.public_key().as_bytes(), &transcript, &sig));
    }

    #[test]
    fn unknown_suites_are_ignored_but_never_trusted() {
        let doc = doc_with_unknown();
        let set = verify(&doc, &[]).unwrap();
        assert_eq!(set.verified_signers().len(), 1);
        assert_eq!(set.verified_signers()[0].suite(), SUITE_ED25519);
        assert_eq!(set.ignored_unknown_suites(), [ML_DSA]);
        assert_eq!(parse_zsig_bytes(encode_zsig(&doc).unwrap().as_bytes()).unwrap(), doc);

        let mut bad = doc.clone();
        bad.signatures[1].key_id[0] ^= 1;
        assert_err(verify(&bad, &[]), "key_id does not match");
        assert_err(encode_zsig(&bad), "key_id does not match");

        let mut bad = doc.clone();
        bad.signatures.push(unknown_entry(ML_DSA));
        assert_err(verify(&bad, &[]), "duplicate signature suite");
        let text = encode_zsig(&doc).unwrap();
        let entry = &text[text.rfind("[[signatures]]").unwrap()..];
        assert_err(
            parse_zsig_bytes(format!("{text}{entry}").as_bytes()),
            "duplicate signature suite",
        );

        let mut only_unknown = doc;
        only_unknown.signatures.remove(0);
        assert_err(verify(&only_unknown, &[]), "no supported signature suite");
    }

    #[test]
    fn explicit_pubkeys_must_all_match() {
        let (pk1, pk2) = (key1().public_key().clone(), key2().public_key().clone());
        let dual = sign(&[key1(), key2()]);
        verify(&dual, std::slice::from_ref(&pk1)).unwrap();
        verify(&dual, std::slice::from_ref(&pk2)).unwrap();
        verify(&dual, &[pk2.clone(), pk1.clone()]).unwrap();

        assert_err(verify(&dual, &[pk1.clone(), pk1.clone()]), "duplicate signature suite");
        let wrong = other_key(Suite::Ed25519).public_key().clone();
        assert!(matches!(
            verify(&dual, &[pk2.clone(), wrong]),
            Err(PkgError::KeyMismatch { expected, got })
                if expected.starts_with("ed25519:") && got == format!("ed25519:{KEY_ID1_HEX}")
        ));
        // A valid key whose suite did not sign.
        assert!(matches!(
            verify(&sign(&[key1()]), &[pk1, pk2]),
            Err(PkgError::KeyMismatch { .. })
        ));
        // Even when the document has that very entry, it was not verified.
        let doc = doc_with_unknown();
        let unknown = PublicKey::new(ML_DSA, &doc.signatures[1].pubkey).unwrap();
        assert_err(verify(&doc, &[unknown]), "unsupported suite");
    }

    fn verify_files(
        embedded: Option<&str>,
        detached: Option<&str>,
        explicit: &[PublicKey],
    ) -> Result<Option<(VerifiedSignatureSet, bool)>> {
        verify_embedded_and_detached_zsig(
            embedded.map(str::as_bytes),
            detached.map(str::as_bytes),
            APP,
            VERSION,
            &CONTENT,
            explicit,
        )
    }

    /// The three ways to supply one signature file.
    fn placements(text: &str) -> [(Option<&str>, Option<&str>); 3] {
        [(Some(text), None), (None, Some(text)), (Some(text), Some(text))]
    }

    #[test]
    fn embedded_and_detached_signatures_are_verified() {
        let dual = sign(&[key1(), key2()]);
        let set = verify(&dual, &[]).unwrap();
        let text = encode_zsig(&dual).unwrap();
        let reordered = reorder_signatures(&dual);
        assert_ne!(text, reordered);

        assert_eq!(verify_files(None, None, &[]).unwrap(), None);
        for (embedded, detached) in [
            (Some(&text), None),
            (None, Some(&text)),
            (Some(&text), Some(&text)),
            (Some(&text), Some(&reordered)),
            (Some(&reordered), Some(&text)),
        ] {
            let got = verify_files(embedded.map(|t| &**t), detached.map(|t| &**t), &[]).unwrap();
            assert_eq!(got, Some((set.clone(), embedded.is_some())));
        }

        // Explicit keys are enforced as well.
        let wrong = other_key(Suite::Ed25519).public_key().clone();
        for (embedded, detached) in placements(&text) {
            verify_files(embedded, detached, &[key1().public_key().clone()]).unwrap();
            assert!(matches!(
                verify_files(embedded, detached, std::slice::from_ref(&wrong)),
                Err(PkgError::KeyMismatch { .. })
            ));
        }
    }

    #[test]
    fn agreeing_signature_files_must_still_verify() {
        let mut corrupted = sign(&[key1(), key2()]);
        corrupted.signatures[1].sig[5] ^= 1;
        let mut only_unknown = doc_with_unknown();
        only_unknown.signatures.remove(0);
        for (doc, why) in [
            (corrupted, "`test-suite-2` signature verification failed"),
            (only_unknown, "no supported signature suite"),
        ] {
            let text = encode_zsig(&doc).unwrap();
            for (embedded, detached) in placements(&text) {
                assert_err(verify_files(embedded, detached, &[]), why);
            }
        }

        // Validly signed, but for another bundle.
        let other = "com.example.other";
        for (doc, why) in [
            (sign_bundle_transcript(&[key1()], other, VERSION, &CONTENT), "is for app"),
            (sign_bundle_transcript(&[key1()], APP, "2.0.0", &CONTENT), "is for version"),
            (sign_bundle_transcript(&[key1()], APP, VERSION, &[0; 32]), "different bundle"),
        ] {
            let text = encode_zsig(&doc.unwrap()).unwrap();
            for (embedded, detached) in placements(&text) {
                assert_err(verify_files(embedded, detached, &[]), why);
            }
        }
    }

    #[test]
    fn disagreeing_or_malformed_signature_files_are_rejected() {
        // Both are valid on their own.
        let dual = encode_zsig(&sign(&[key1(), key2()])).unwrap();
        let single = encode_zsig(&sign(&[key1()])).unwrap();
        assert_err(verify_files(Some(&dual), Some(&single), &[]), "disagree");
        assert_err(verify_files(Some(&single), Some(&dual), &[]), "disagree");

        for (embedded, detached) in [
            (Some("bad"), Some(&*dual)),
            (Some(&*dual), Some("bad")),
            (Some("bad"), Some("bad")),
            (Some("bad"), None),
            (None, Some("bad")),
        ] {
            assert_err(verify_files(embedded, detached, &[]), "invalid signature file");
        }
    }

    // --- TOFU ---

    fn pins(keys: &[SigningKey]) -> Vec<PinnedSigner> {
        verify(&sign(keys), &[]).unwrap().to_pinned_signers()
    }

    #[test]
    fn tofu_accepts_what_keeps_the_pin() {
        let single = verify(&sign(&[key1()]), &[]).unwrap();
        let dual = verify(&sign(&[key1(), key2()]), &[]).unwrap();
        let with_unknown = verify(&doc_with_unknown(), &[]).unwrap();
        let (pin1, pin_both) = (pins(&[key1()]), pins(&[key1(), key2()]));
        let reversed: Vec<_> = pin_both.iter().rev().cloned().collect();
        assert_eq!(pin1[0].key_id, KEY_ID1_HEX);

        for trust in [false, true] {
            let eval = |pinned: &[PinnedSigner], set: Option<&VerifiedSignatureSet>| {
                let outcome = evaluate_tofu_update(APP, pinned, set, trust).unwrap();
                (outcome.change, outcome.pinned)
            };
            assert_eq!(eval(&[], None), (TofuChange::Unchanged, vec![]));
            assert_eq!(eval(&pin1, Some(&single)), (TofuChange::Unchanged, pin1.clone()));
            assert_eq!(eval(&reversed, Some(&dual)), (TofuChange::Unchanged, pin_both.clone()));
            // An unknown suite is neither a change nor pinned.
            assert_eq!(eval(&pin1, Some(&with_unknown)), (TofuChange::Unchanged, pin1.clone()));
            assert_eq!(
                eval(&[], Some(&with_unknown)),
                (TofuChange::UnsignedToSigned, pin1.clone())
            );
            assert_eq!(eval(&[], Some(&dual)), (TofuChange::UnsignedToSigned, pin_both.clone()));
            assert_eq!(
                eval(&pin1, Some(&dual)),
                (TofuChange::SuitesAdded { added: vec![pin_both[1].clone()] }, pin_both.clone())
            );
        }
    }

    #[test]
    fn tofu_needs_consent_to_break_the_pin() {
        let set = |keys: &[SigningKey]| verify(&sign(keys), &[]).unwrap();
        let rotated = set(&[other_key(Suite::Ed25519)]);
        let rotated_and_added = set(&[other_key(Suite::Ed25519), key2()]);
        let only_first = set(&[key1()]);
        let (pin1, pin_both) = (pins(&[key1()]), pins(&[key1(), key2()]));

        for (pinned, verified, got) in [
            (&pin1, Some(&rotated), "got ed25519:"),
            (&pin1, Some(&rotated_and_added), "got ed25519:"),
            (&pin_both, Some(&only_first), "no verified `test-suite-2` signature"),
            (&pin_both, Some(&rotated_and_added), "got ed25519:"),
            (&pin1, None, "an unsigned bundle"),
        ] {
            let refused = evaluate_tofu_update(APP, pinned, verified, false);
            assert!(matches!(refused, Err(PkgError::KeyMismatch { .. })));
            assert_err(refused, got);

            let outcome = evaluate_tofu_update(APP, pinned, verified, true).unwrap();
            assert_eq!(outcome.change, TofuChange::PinReplaced);
            let expected = verified.map_or(vec![], VerifiedSignatureSet::to_pinned_signers);
            assert_eq!(outcome.pinned, expected);
        }
    }

    #[test]
    fn tofu_rejects_invalid_pins_and_sets() {
        let pin = pins(&[key1()])[0].clone();
        let eval = |pinned: &[PinnedSigner]| evaluate_tofu_update(APP, pinned, None, true);
        let with = |suite: &str, key_id: &str| {
            [PinnedSigner { suite: suite.into(), key_id: key_id.into() }]
        };
        assert_err(eval(&[pin.clone(), pin.clone()]), "duplicate signature suite");
        assert_err(eval(&with("Bad", KEY_ID1_HEX)), "invalid signature suite name");
        assert_err(eval(&with("ed25519", "2ad4")), "64 lowercase hex");
        assert_err(evaluate_tofu_update("demo", &[], None, true), "reverse-DNS");

        // A pin from a newer Zenith loads, but this build cannot satisfy it.
        let future = with(ML_DSA, KEY_ID2_HEX);
        validate_pinned_signers(&future).unwrap();
        let single = verify(&sign(&[key1()]), &[]).unwrap();
        assert_err(
            evaluate_tofu_update(APP, &future, Some(&single), false),
            "no verified `ml-dsa-65` signature",
        );

        // Sets that verification can never return must not become pins.
        let empty = VerifiedSignatureSet { verified_signers: vec![], ignored_unknown_suites: vec![] };
        assert_err(evaluate_tofu_update(APP, &[], Some(&empty), true), "at least one signer");
        let mut unknown = single;
        unknown.verified_signers[0].suite = ML_DSA.into();
        assert_err(evaluate_tofu_update(APP, &[], Some(&unknown), true), "cannot have been verified");
    }

    #[test]
    fn pinned_signer_serde_is_strict() {
        let pin = pins(&[key1()]).remove(0);
        let text = toml::to_string(&pin).unwrap();
        assert_eq!(text, format!("suite = \"ed25519\"\nkey_id = \"{KEY_ID1_HEX}\"\n"));
        assert_eq!(toml::from_str::<PinnedSigner>(&text).unwrap(), pin);
        assert!(toml::from_str::<PinnedSigner>(&format!("{text}extra = 1\n")).is_err());
    }
}
