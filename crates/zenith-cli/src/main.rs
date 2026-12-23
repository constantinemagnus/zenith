use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use zenith_keystore::fsutil::next_tmp_suffix;
use zenith_pkg::archive::{
    MAX_MANIFEST_BYTES, MAX_SINGLE_FILE_BYTES, PackInput, SignatureInfo, VerifiedBundle,
    VerifyOptions, extract_verified_to_dir, hash_file_blake3 as pkg_hash_file_blake3, pack_bundle,
    verify_bundle,
};
use zenith_pkg::cwasm_meta::{
    compute_aot_cache_key, open_regular_nofollow_read, sha256_hex, sha256_reader, sidecar_path,
    verify_cwasm_meta,
};
use zenith_pkg::manifest::{Manifest, validate_app_id};
use zenith_pkg::os_integration::{
    AppIntegrationSpec, GlueRollback, InstalledGlue, OsIntegration, PlatformIntegration,
};
#[cfg(all(test, unix))]
use zenith_pkg::os_integration::LinuxIntegration;
use zenith_pkg::paths::{
    FileLock, aot_cache_dir, aot_lock_path, app_dir, app_lock_path,
    app_state_path, app_version_dir, apps_dir, create_current_link, data_dir, ensure_dir_mode, keys_dir,
    locks_dir, remove_current_link_if_target, swap_symlink_atomic, tx_journal_path,
};
use zenith_pkg::simd_lint::missing_simd_warning;
use zenith_pkg::signing::{
    PublicKey, SigningKey, Suite, generate_keypair_files, load_public_key_file, load_secret_key,
    prompt_password,
};
use zenith_pkg::state::{AppState, TxJournal, VersionRecord};
use zenith_pkg::zsig::{PinnedSigner, TofuChange, TofuOutcome, evaluate_tofu_update};
use zenith_pkg::PkgError;

fn cli_err(msg: impl Into<String>) -> Box<dyn std::error::Error> {
    msg.into().into()
}

type CliResult<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("zenith: error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn usage() -> &'static str {
    "\
Usage:
  zenith keygen [--secret <path>] [--pub <path>] [--force] [--no-password]
  zenith pack [<dir>] [--manifest <path>] [--wasm <path>] [--assets <dir>] -o <out.zenith> [--sign-key <secret.zkey>]... [--pub-key <pub.zpub>]...
  zenith inspect <bundle.zenith> [--pubkey <pub.zpub>]...
  zenith install <bundle.zenith> [--yes] [--unsigned] [--pubkey <pub.zpub>]... [--zenith-compile <bin>] [--zenith-host <bin>]
  zenith update <bundle.zenith> [--yes] [--unsigned] [--trust-new-key] [--pubkey <pub.zpub>]... [--zenith-compile <bin>] [--zenith-host <bin>]
  zenith list
  zenith run <app-id> [--zenith-host <bin>] [-- <args>...]
  zenith rollback <app-id> [--zenith-compile <bin>] [--zenith-host <bin>]
  zenith uninstall <app-id> [--purge]"
}

fn run() -> CliResult<()> {
    let mut args = std::env::args().skip(1);
    let Some(sub) = args.next() else {
        eprintln!("{}", usage());
        return Err(cli_err("missing subcommand"));
    };

    match sub.as_str() {
        "keygen" => cmd_keygen(args.collect()),
        "pack" => cmd_pack(args.collect()),
        "inspect" => cmd_inspect(args.collect()),
        "install" => cmd_install(args.collect()),
        "update" => cmd_update(args.collect()),
        "list" => cmd_list(args.collect()),
        "run" => cmd_run(args.collect()),
        "rollback" => cmd_rollback(args.collect()),
        "uninstall" => cmd_uninstall(args.collect()),
        "-h" | "--help" | "help" => {
            println!("{}", usage());
            Ok(())
        }
        other => {
            eprintln!("{}", usage());
            Err(cli_err(format!("unknown subcommand `{other}`")))
        }
    }
}

fn take_opt_value(args: &[String], idx: &mut usize, flag: &str) -> CliResult<String> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| cli_err(format!("missing value after `{flag}`")))
}

fn load_public_keys(paths: &[PathBuf]) -> CliResult<Vec<PublicKey>> {
    Ok(paths.iter().map(|p| load_public_key_file(p)).collect::<Result<_, _>>()?)
}

/// Load a secret key, asking for its passphrase only if it has one.
fn load_signing_key(path: &Path) -> CliResult<SigningKey> {
    match load_secret_key(path, None) {
        Err(PkgError::EncryptedKey) => {
            let prompt = format!("Enter passphrase for signing key `{}`: ", path.display());
            Ok(load_secret_key(path, Some(&prompt_password(&prompt)?))?)
        }
        result => Ok(result?),
    }
}

/// `<suite>:<key_id>` with the full key ID, for the user to compare.
fn signer_label(signer: &PinnedSigner) -> String {
    format!("{}:{}", signer.suite, signer.key_id)
}

fn signer_labels(signers: &[PinnedSigner]) -> String {
    if signers.is_empty() {
        return "UNSIGNED".into();
    }
    signers.iter().map(signer_label).collect::<Vec<_>>().join(", ")
}

/// Signer column of `zenith list`: the first signer, shortened, and how many more there are.
fn compact_signer(record: &VersionRecord) -> String {
    let Some(first) = record.signers.first() else {
        return if record.unsigned { "UNSIGNED" } else { "UNKNOWN" }.into();
    };
    let mut out = format!("{}:{}", first.suite, first.key_id.chars().take(12).collect::<String>());
    if record.signers.len() > 1 {
        out.push_str(&format!(" (+{})", record.signers.len() - 1));
    }
    out
}

fn cmd_keygen(args: Vec<String>) -> CliResult<()> {
    let mut secret_path: Option<PathBuf> = None;
    let mut pub_path: Option<PathBuf> = None;
    let mut force = false;
    let mut no_password = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--secret" => secret_path = Some(PathBuf::from(take_opt_value(&args, &mut i, "--secret")?)),
            "--pub" => pub_path = Some(PathBuf::from(take_opt_value(&args, &mut i, "--pub")?)),
            "--force" => force = true,
            "--no-password" => no_password = true,
            "-h" | "--help" => {
                println!("Usage: zenith keygen [--secret <path>] [--pub <path>] [--force] [--no-password]");
                return Ok(());
            }
            other => return Err(cli_err(format!("unexpected argument `{other}`"))),
        }
        i += 1;
    }

    let default_dir = keys_dir()?;
    let secret = secret_path.unwrap_or_else(|| default_dir.join("publisher.zkey"));
    let pubk = pub_path.unwrap_or_else(|| default_dir.join("publisher.zpub"));

    if secret.parent() == Some(default_dir.as_path()) || pubk.parent() == Some(default_dir.as_path())
    {
        ensure_dir_mode(&default_dir, 0o700)?;
    }

    let password = if no_password {
        None
    } else {
        let p1 = prompt_password("Enter passphrase for new key (empty for unencrypted): ")?;
        if p1.is_empty() {
            None
        } else {
            let p2 = prompt_password("Confirm passphrase: ")?;
            if *p1 != *p2 {
                return Err(PkgError::Signing("passphrases do not match".into()).into());
            }
            Some(p1)
        }
    };

    let public = generate_keypair_files(&secret, &pubk, Suite::Ed25519, password.as_ref(), force)?;
    println!("Generated key pair:");
    println!("  secret: {}", secret.display());
    println!("  public: {}", pubk.display());
    println!("  suite:  {}", public.suite());
    println!("  key_id: {}", public.key_id_hex());
    Ok(())
}

fn cmd_pack(args: Vec<String>) -> CliResult<()> {
    let mut dir: Option<PathBuf> = None;
    let mut manifest_path: Option<PathBuf> = None;
    let mut wasm_path: Option<PathBuf> = None;
    let mut assets_dir: Option<PathBuf> = None;
    let mut output_path: Option<PathBuf> = None;
    let mut sign_key_paths: Vec<PathBuf> = Vec::new();
    let mut pub_key_paths: Vec<PathBuf> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--manifest" => manifest_path = Some(PathBuf::from(take_opt_value(&args, &mut i, "--manifest")?)),
            "--wasm" => wasm_path = Some(PathBuf::from(take_opt_value(&args, &mut i, "--wasm")?)),
            "--assets" => assets_dir = Some(PathBuf::from(take_opt_value(&args, &mut i, "--assets")?)),
            "-o" | "--output" => output_path = Some(PathBuf::from(take_opt_value(&args, &mut i, "-o")?)),
            "--sign-key" => sign_key_paths.push(PathBuf::from(take_opt_value(&args, &mut i, "--sign-key")?)),
            "--pub-key" => pub_key_paths.push(PathBuf::from(take_opt_value(&args, &mut i, "--pub-key")?)),
            "-h" | "--help" => {
                println!(
                    "Usage: zenith pack [<dir>] [--manifest <path>] [--wasm <path>] [--assets <dir>] -o <out.zenith> [--sign-key <secret.zkey>]... [--pub-key <pub.zpub>]..."
                );
                return Ok(());
            }
            other if !other.starts_with('-') && dir.is_none() => {
                dir = Some(PathBuf::from(other));
            }
            other => return Err(cli_err(format!("unexpected argument `{other}`"))),
        }
        i += 1;
    }

    let base_dir = dir.unwrap_or_else(|| PathBuf::from("."));
    let manifest_p = manifest_path.unwrap_or_else(|| base_dir.join("manifest.toml"));
    let wasm_p = wasm_path.unwrap_or_else(|| base_dir.join("app.wasm"));
    let assets_p = assets_dir.or_else(|| {
        let candidate = base_dir.join("assets");
        candidate.is_dir().then_some(candidate)
    });
    let output_p = output_path.ok_or_else(|| cli_err("missing required `-o <out.zenith>`"))?;

    // First, so that a bad public key is reported before any passphrase prompt.
    let expected_pubkeys = load_public_keys(&pub_key_paths)?;
    let sign_keys =
        sign_key_paths.iter().map(|p| load_signing_key(p)).collect::<CliResult<Vec<_>>>()?;

    let summary = pack_bundle(&PackInput {
        manifest_path: &manifest_p,
        wasm_path: &wasm_p,
        assets_dir: assets_p.as_deref(),
        output_path: &output_p,
        sign_keys: &sign_keys,
        expected_pubkeys: &expected_pubkeys,
    })?;

    println!("Packed {} {}", summary.app_id, summary.version);
    println!("  output:      {}", output_p.display());
    println!("  files:       {}", summary.file_count);
    println!("  compressed:  {} bytes", summary.compressed_bytes);
    println!("  blake3:      {}", summary.content_blake3);
    if summary.signers.is_empty() {
        println!("  signer:      UNSIGNED");
    }
    for signer in &summary.signers {
        println!("  signer:      {}", signer_label(signer));
    }
    match read_regular_bounded(&wasm_p, MAX_SINGLE_FILE_BYTES)
        .map_err(|e| e.to_string())
        .and_then(|wasm| missing_simd_warning(&wasm))
    {
        Ok(None) => {}
        Ok(Some(warning)) => eprintln!("{warning}"),
        Err(e) => eprintln!("zenith: note: SIMD check skipped: {e}"),
    }
    Ok(())
}

fn cmd_inspect(args: Vec<String>) -> CliResult<()> {
    let mut bundle_path: Option<PathBuf> = None;
    let mut pubkey_paths: Vec<PathBuf> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--pubkey" => pubkey_paths.push(PathBuf::from(take_opt_value(&args, &mut i, "--pubkey")?)),
            "-h" | "--help" => {
                println!("Usage: zenith inspect <bundle.zenith> [--pubkey <pub.zpub>]...");
                return Ok(());
            }
            other if !other.starts_with('-') && bundle_path.is_none() => {
                bundle_path = Some(PathBuf::from(other));
            }
            other => return Err(cli_err(format!("unexpected argument `{other}`"))),
        }
        i += 1;
    }

    let bundle_path = bundle_path.ok_or_else(|| cli_err("missing <bundle.zenith>"))?;
    let explicit_pubkeys = load_public_keys(&pubkey_paths)?;

    let verified = verify_bundle(
        &bundle_path,
        &VerifyOptions {
            allow_unsigned: true,
            explicit_pubkeys,
            ..Default::default()
        },
    )?;

    let m = &verified.manifest;
    println!("Bundle: {}", bundle_path.display());
    println!("  app.id:            {}", m.app.id);
    println!("  app.name:          {}", m.app.name);
    println!("  app.version:       {}", m.app.version);
    if let Some(s) = &m.app.summary {
        println!("  app.summary:       {s}");
    }
    if let Some(icon) = &m.app.icon {
        println!("  app.icon:          {icon}");
    }
    println!("  runtime.world:     {}", m.runtime.world);
    if let Some(mh) = &m.runtime.min_host {
        println!("  runtime.min_host:  {mh}");
    }
    println!("  worker_memory_mib: {}", m.runtime.worker_memory_mib);
    if let Some(cmd) = &m.integration.command {
        println!("  command:           {cmd}");
    }
    if !m.integration.categories.is_empty() {
        println!("  categories:        {}", m.integration.categories.join(", "));
    }
    if !m.integration.mime_types.is_empty() {
        println!("  mime_types:        {}", m.integration.mime_types.join(", "));
    }
    if !m.integration.extensions.is_empty() {
        println!("  extensions:        {}", m.integration.extensions.join(", "));
    }
    println!("  profile:           {}", m.capabilities.profile);
    println!("  gpu:               {}", m.capabilities.gpu);
    println!("  network:           {}", m.capabilities.network);
    println!("  clipboard:         {}", m.capabilities.clipboard);
    println!("  workers:           {}", m.capabilities.workers);
    println!("  files:             {}", verified.entries.len());
    println!("  compressed:        {} bytes", verified.compressed_bytes);
    println!("  decompressed:      {} bytes", verified.decompressed_bytes);
    println!("  content_blake3:    {}", verified.content_blake3);
    match &verified.signature {
        Some(sig) => {
            println!("  signature:         VALID ({:?})", sig.source);
            for signer in sig.to_pinned_signers() {
                println!("  signer:            {}", signer_label(&signer));
            }
            for suite in sig.verified.ignored_unknown_suites() {
                println!("  unverified:        {suite} (unknown to this Zenith; never pinned)");
            }
        }
        None => println!("  signature:         UNSIGNED"),
    }
    Ok(())
}

fn print_capability_summary(m: &Manifest, sig: Option<&SignatureInfo>) {
    let fs_mode = match m.capabilities.profile.as_str() {
        "strict" => "strict (no preopens; dialog/explicit only)",
        "scoped" => "scoped (user-granted/app data)",
        "host" => "host (full host filesystem access)",
        other => other,
    };
    println!("Application: {} ({})", m.app.name, m.app.id);
    println!("  Version:       {}", m.app.version);
    match sig {
        Some(s) => {
            for signer in s.to_pinned_signers() {
                println!("  Signer:        {}", signer_label(&signer));
            }
        }
        None => println!("  Signer:        UNSIGNED"),
    }
    println!("  Profile:       {}", m.capabilities.profile);
    println!("  Filesystem:    {fs_mode}");
    println!("  Network:       {}", m.capabilities.network);
    println!("  GPU:           {}", m.capabilities.gpu);
    println!("  Clipboard:     {}", m.capabilities.clipboard);
    println!("  Workers:       {} (hard cap {} MiB)", m.capabilities.workers, m.runtime.worker_memory_mib);
    if let Some(cmd) = &m.integration.command {
        println!("  Command:       {cmd}");
    }
}

fn prompt_yes_no(question: &str) -> CliResult<bool> {
    eprint!("{question} [y/N] ");
    let _ = io::stderr().flush();
    let stdin = io::stdin();
    let mut line = String::new();
    stdin.lock().read_line(&mut line)?;
    let answer = line.trim().to_ascii_lowercase();
    Ok(answer == "y" || answer == "yes")
}

fn discover_binary(explicit: Option<&Path>, env_var: &str, name: &str) -> CliResult<PathBuf> {
    if let Some(p) = explicit {
        return if p.is_file() {
            Ok(fs::canonicalize(p)?)
        } else {
            Err(cli_err(format!("binary not found: `{}`", p.display())))
        };
    }

    if let Some(val) = std::env::var_os(env_var)
        && !val.is_empty()
    {
        let p = PathBuf::from(val);
        if p.is_file() {
            return Ok(fs::canonicalize(&p)?);
        }
        return Err(cli_err(format!(
            "{env_var} points to missing binary `{}`",
            p.display()
        )));
    }

    let exe_name = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_string()
    };

    if let Ok(cur) = std::env::current_exe()
        && let Some(parent) = cur.parent()
    {
        let sibling = parent.join(&exe_name);
        if sibling.is_file() {
            return Ok(fs::canonicalize(&sibling)?);
        }
    }

    if let Some(path_os) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_os) {
            let candidate = dir.join(&exe_name);
            if candidate.is_file() {
                return Ok(fs::canonicalize(&candidate)?);
            }
        }
    }

    Err(cli_err(format!(
        "could not locate `{name}` (checked flag, {env_var}, sibling dir, and PATH)"
    )))
}

fn query_target_key(zenith_compile_bin: &Path) -> CliResult<BTreeMap<String, String>> {
    let output = Command::new(zenith_compile_bin)
        .arg("--print-target-key")
        .output()?;
    if !output.status.success() {
        return Err(cli_err(format!(
            "zenith-compile --print-target-key failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let text = String::from_utf8(output.stdout)
        .map_err(|_| cli_err("zenith-compile --print-target-key emitted non-UTF-8 output"))?;
    let mut map = BTreeMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.to_string(), v.to_string());
        }
    }
    for req in [
        "runtime_build",
        "compat_hash",
        "arch",
        "os",
        "cpu_features",
        "compile_flags",
    ] {
        if !map.contains_key(req) {
            return Err(cli_err(format!(
                "zenith-compile --print-target-key missing `{req}`"
            )));
        }
    }
    Ok(map)
}

fn read_regular_bounded(path: &Path, limit: u64) -> CliResult<Vec<u8>> {
    let file = open_regular_nofollow_read(path)?;
    let cap = file
        .metadata()
        .map(|m| usize::try_from(m.len().min(limit).saturating_add(1)).unwrap_or(0))
        .unwrap_or(0);
    let mut buf = Vec::with_capacity(cap);
    file.take(limit.saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() as u64 > limit {
        return Err(PkgError::LimitExceeded(format!(
            "file `{}` exceeds limit of {limit} bytes",
            path.display()
        ))
        .into());
    }
    Ok(buf)
}

fn hash_file_blake3(path: &Path) -> CliResult<String> {
    let (_len, hex) = pkg_hash_file_blake3(path, MAX_SINGLE_FILE_BYTES)?;
    Ok(hex)
}

fn acquire_app_lock(app_id: &str) -> CliResult<FileLock> {
    let dir = locks_dir()?;
    ensure_dir_mode(&dir, 0o700)?;
    Ok(FileLock::acquire(&app_lock_path(app_id)?)?)
}

fn acquire_aot_lock() -> CliResult<FileLock> {
    let dir = aot_cache_dir()?;
    ensure_dir_mode(&dir, 0o700)?;
    Ok(FileLock::acquire(&aot_lock_path()?)?)
}

/// Compile `wasm_path` into the AOT cache if absent or invalid.
/// Caller MUST hold the AOT cache lock (`acquire_aot_lock()`).
fn ensure_compiled_locked(
    wasm_path: &Path,
    wasm_blake3: &str,
    zenith_compile_bin: &Path,
) -> CliResult<PathBuf> {
    let target = query_target_key(zenith_compile_bin)?;
    let cache_key = compute_aot_cache_key(
        wasm_blake3,
        &target["runtime_build"],
        &target["compat_hash"],
        &target["arch"],
        &target["os"],
        &target["cpu_features"],
        &target["compile_flags"],
    );
    let cache_dir = aot_cache_dir()?;
    ensure_dir_mode(&cache_dir, 0o700)?;
    let cwasm_path = cache_dir.join(format!("{cache_key}.cwasm"));
    let compat_hash = &target["compat_hash"];
    let verify = || -> CliResult<()> {
        let key = zenith_keystore::load(&data_dir()?)?;
        verify_cwasm_meta(&cwasm_path, &key, Some(compat_hash), Some(wasm_blake3))?;
        Ok(())
    };

    // Any failure means recompiling. If the key itself is unusable (for example
    // a locked keyring), zenith-compile fails with the same actionable error.
    if cwasm_path.is_file() && verify().is_ok() {
        return Ok(cwasm_path);
    }

    let status = Command::new(zenith_compile_bin)
        .arg(wasm_path)
        .arg("-o")
        .arg(&cwasm_path)
        .status()?;
    if !status.success() {
        return Err(cli_err(format!(
            "zenith-compile failed with status {status}"
        )));
    }

    verify()?;
    Ok(cwasm_path)
}

#[allow(clippy::too_many_arguments)]
fn apply_capability_flags(
    cmd: &mut Command,
    profile: &str,
    worker_memory_mib: u32,
    world: &str,
    wasm_blake3: &str,
    clipboard: bool,
    workers: bool,
) {
    cmd.arg("--profile")
        .arg(profile)
        .arg("--worker-hard-cap-mib")
        .arg(worker_memory_mib.to_string())
        .arg("--expect-world")
        .arg(world)
        .arg("--expect-wasm-blake3")
        .arg(wasm_blake3);
    if !clipboard {
        cmd.arg("--no-clipboard");
    }
    if !workers {
        cmd.arg("--no-workers");
    }
}

fn check_cwasm_with_host(
    zenith_host_bin: &Path,
    manifest: &Manifest,
    wasm_blake3: &str,
    cwasm_path: &Path,
) -> CliResult<()> {
    let mut cmd = Command::new(zenith_host_bin);
    cmd.arg("--check-only");
    apply_capability_flags(
        &mut cmd,
        &manifest.capabilities.profile,
        manifest.runtime.worker_memory_mib,
        &manifest.runtime.world,
        wasm_blake3,
        manifest.capabilities.clipboard,
        manifest.capabilities.workers,
    );
    cmd.arg(cwasm_path);
    let status = cmd.status()?;
    if !status.success() {
        return Err(cli_err(format!(
            "zenith-host --check-only failed with status {status}"
        )));
    }
    Ok(())
}

fn build_integration_spec(
    manifest: &Manifest,
    version_dir: &Path,
    zenith_host_bin: &Path,
    cwasm_path: &Path,
    wasm_blake3: &str,
) -> AppIntegrationSpec {
    let icon_src_path = manifest.app.icon.as_ref().map(|rel| version_dir.join(rel));
    AppIntegrationSpec {
        app_id: manifest.app.id.clone(),
        name: manifest.app.name.clone(),
        summary: manifest.app.summary.clone(),
        version: manifest.app.version.clone(),
        command: manifest.integration.command.clone(),
        categories: manifest.integration.categories.clone(),
        mime_types: manifest.integration.mime_types.clone(),
        extensions: manifest.integration.extensions.clone(),
        icon_src_path,
        zenith_host_bin: zenith_host_bin.to_path_buf(),
        cwasm_path: cwasm_path.to_path_buf(),
        wasm_blake3: wasm_blake3.to_string(),
        world: manifest.runtime.world.clone(),
        profile: manifest.capabilities.profile.clone(),
        worker_memory_mib: manifest.runtime.worker_memory_mib,
        clipboard: manifest.capabilities.clipboard,
        workers: manifest.capabilities.workers,
    }
}

fn remove_obsolete_glue_with(
    integration: &impl OsIntegration,
    app_id: &str,
    old: &InstalledGlue,
    new: &InstalledGlue,
) -> CliResult<()> {
    let mut to_remove = InstalledGlue::default();
    if old.launcher_path != new.launcher_path {
        to_remove.launcher_path = old.launcher_path.clone();
        to_remove.launcher_sha256 = old.launcher_sha256.clone();
    }
    if old.desktop_file != new.desktop_file {
        to_remove.desktop_file = old.desktop_file.clone();
        to_remove.desktop_sha256 = old.desktop_sha256.clone();
    }
    if old.icon_path != new.icon_path {
        to_remove.icon_path = old.icon_path.clone();
        to_remove.icon_sha256 = old.icon_sha256.clone();
    }
    if old.bundle_path != new.bundle_path {
        to_remove.bundle_path = old.bundle_path.clone();
        to_remove.bundle_marker_sha256 = old.bundle_marker_sha256.clone();
    }
    // Also needed to remove a launcher: it shows whose that is.
    if old.launcher_config_path != new.launcher_config_path {
        to_remove.launcher_config_path = old.launcher_config_path.clone();
        to_remove.launcher_config_sha256 = old.launcher_config_sha256.clone();
    }
    integration.remove(app_id, &to_remove)?;
    Ok(())
}

fn remove_obsolete_glue(app_id: &str, old: &InstalledGlue, new: &InstalledGlue) {
    if let Ok(integration) = PlatformIntegration::current() {
        warn_obsolete_glue(app_id, remove_obsolete_glue_with(&integration, app_id, old, new));
    }
}

fn warn_obsolete_glue(app_id: &str, res: CliResult<()>) {
    if let Err(e) = res {
        eprintln!("zenith: warning: failed to remove obsolete glue for `{app_id}`: {e}");
    }
}

fn glue_from_state(state: &AppState) -> InstalledGlue {
    InstalledGlue {
        command: state.command.clone(),
        launcher_path: state.launcher_path.as_ref().map(PathBuf::from),
        launcher_sha256: state.launcher_sha256.clone(),
        desktop_file: state.desktop_file.as_ref().map(PathBuf::from),
        desktop_sha256: state.desktop_sha256.clone(),
        icon_path: state.icon_path.as_ref().map(PathBuf::from),
        icon_sha256: state.icon_sha256.clone(),
        bundle_path: state.bundle_path.as_ref().map(PathBuf::from),
        bundle_marker_sha256: state.bundle_marker_sha256.clone(),
        launcher_config_path: state.launcher_config_path.as_ref().map(PathBuf::from),
        launcher_config_sha256: state.launcher_config_sha256.clone(),
    }
}

fn apply_glue_to_state(state: &mut AppState, glue: &InstalledGlue) {
    state.command = glue.command.clone();
    state.launcher_path = glue.launcher_path.as_ref().map(|p| p.to_string_lossy().into_owned());
    state.launcher_sha256 = glue.launcher_sha256.clone();
    state.desktop_file = glue.desktop_file.as_ref().map(|p| p.to_string_lossy().into_owned());
    state.desktop_sha256 = glue.desktop_sha256.clone();
    state.icon_path = glue.icon_path.as_ref().map(|p| p.to_string_lossy().into_owned());
    state.icon_sha256 = glue.icon_sha256.clone();
    state.bundle_path = glue.bundle_path.as_ref().map(|p| p.to_string_lossy().into_owned());
    state.bundle_marker_sha256 = glue.bundle_marker_sha256.clone();
    state.launcher_config_path =
        glue.launcher_config_path.as_ref().map(|p| p.to_string_lossy().into_owned());
    state.launcher_config_sha256 = glue.launcher_config_sha256.clone();
}

fn version_record_from_manifest(
    manifest: &Manifest,
    manifest_sha256: String,
    wasm_blake3: String,
    cwasm_path: String,
    signature: Option<&SignatureInfo>,
) -> VersionRecord {
    VersionRecord {
        version: manifest.app.version.clone(),
        manifest_sha256,
        wasm_blake3,
        cwasm_path,
        signers: signature.map(SignatureInfo::to_pinned_signers).unwrap_or_default(),
        unsigned: signature.is_none(),
        profile: manifest.capabilities.profile.clone(),
        worker_memory_mib: manifest.runtime.worker_memory_mib,
        world: manifest.runtime.world.clone(),
        network: manifest.capabilities.network.clone(),
        gpu: manifest.capabilities.gpu,
        clipboard: manifest.capabilities.clipboard,
        workers: manifest.capabilities.workers,
        command: manifest.integration.command.clone(),
        icon: manifest.app.icon.clone(),
    }
}

/// Whether two versions may share a directory: the file systems of macOS and Windows
/// usually ignore case, and Windows drops trailing periods. New versions cannot end in
/// one, but recorded ones may.
fn versions_alias(a: &str, b: &str) -> bool {
    a.trim_end_matches('.').eq_ignore_ascii_case(b.trim_end_matches('.'))
}

/// Refuse `app_id` if the directory in `apps_root` that it leads to, or would lead to on a
/// file system that ignores case, is spelled differently. State, ownership markers and
/// retained versions all name the app by its exact ID.
fn check_app_id_spelling_in(apps_root: &Path, app_id: &str, installing: bool) -> CliResult<()> {
    let entries = match fs::read_dir(apps_root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    let mut variant = None;
    let mut exact = false;
    for entry in entries {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if name == app_id {
            exact = true;
        } else if name.eq_ignore_ascii_case(app_id) {
            variant = Some(name);
        }
    }
    match variant {
        // Where both exist, the file system tells them apart, and an app that is already
        // installed has to stay manageable.
        Some(name) if installing || !exact => Err(cli_err(format!(
            "`{app_id}` differs only by case from `{name}`, which is already installed (`{}`); \
             use that spelling, or uninstall `{name}` first",
            apps_root.join(&name).display()
        ))),
        _ => Ok(()),
    }
}

fn check_app_id_spelling(app_id: &str, installing: bool) -> CliResult<()> {
    check_app_id_spelling_in(&apps_dir()?, app_id, installing)
}

/// Nothing is installed, so a `current` that exists anyway is not ours to replace. Also
/// what allows recovery to delete it: afterwards, only the new transaction can have made
/// it.
fn refuse_stray_current(app_root: &Path) -> CliResult<()> {
    let current = app_root.join("current");
    match fs::symlink_metadata(&current) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
        Ok(_) => Err(cli_err(format!(
            "`{}` exists, although the app is not installed; delete it or move it away, then try again",
            current.display()
        ))),
    }
}

/// What `zenith rollback` returns to after installing `version` over `old`. Never a
/// version whose directory the new one replaces, not even if only the case differs.
fn retained_version(old: Option<&AppState>, version: &str) -> Option<VersionRecord> {
    let old = old?;
    [Some(&old.current), old.previous.as_ref()]
        .into_iter()
        .flatten()
        .find(|v| !versions_alias(&v.version, version))
        .cloned()
}

fn swap_version_dirs<F>(
    staging_dir: &Path,
    version_dir: &Path,
    backup_dir: Option<&Path>,
    rename_fn: F,
    backed_up_existing: &mut bool,
    moved_staging: &mut bool,
) -> CliResult<()>
where
    F: Fn(&Path, &Path) -> io::Result<()>,
{
    if let Some(backup_dir) = backup_dir {
        rename_fn(version_dir, backup_dir)?;
        *backed_up_existing = true;
    }
    rename_fn(staging_dir, version_dir)?;
    *moved_staging = true;
    Ok(())
}

/// Undo glue written by a failed transaction. A non-empty result means glue on
/// disk may be mixed, so the caller must keep the tx journal for recovery.
fn glue_rollback_errors(
    cause: &(dyn std::error::Error + 'static),
    rb: Option<&GlueRollback>,
) -> Vec<String> {
    // If installing the glue failed, it already tried to undo itself and there
    // is no `rb`; the error says whether that worked.
    if let Some(PkgError::GlueRollbackFailed { rollback_errors, .. }) = cause.downcast_ref() {
        return rollback_errors.clone();
    }
    rb.and_then(|rb| rb.rollback().err()).unwrap_or_default()
}

/// Put the original version dir back. The published one is renamed aside, never
/// deleted in place, so a dir at `version_dir` is complete at every moment.
fn restore_version_dirs(
    staging_dir: &Path,
    version_dir: &Path,
    backup_dir: Option<&Path>,
    moved_staging: bool,
) -> Vec<String> {
    let mut errors = Vec::new();
    let mut run = |what: &str, res: io::Result<()>| {
        if let Err(e) = &res {
            errors.push(format!("failed to {what}: {e}"));
        }
        res.is_ok()
    };
    if moved_staging
        && !run(
            &format!("move aside new version dir `{}`", version_dir.display()),
            fs::rename(version_dir, staging_dir),
        )
    {
        return errors;
    }
    if let Some(backup_dir) = backup_dir {
        run(
            &format!(
                "restore backup dir `{}` -> `{}`",
                backup_dir.display(),
                version_dir.display()
            ),
            fs::rename(backup_dir, version_dir),
        );
    }
    run(
        &format!("remove staging dir `{}`", staging_dir.display()),
        remove_dir_if_exists(staging_dir),
    );
    errors
}

fn remove_file_if_exists(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

fn remove_dir_if_exists(path: &Path) -> io::Result<()> {
    match fs::remove_dir_all(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Last step once state and glue have converged: drop the backup, then the
/// journal. Nothing here may undo the transaction, since the backup may already
/// be gone. If either stays, the journal does too and the next recovery retries.
fn clean_up_committed(backup_dir: Option<&Path>, tx_path: &Path) {
    let res = match backup_dir {
        Some(bd) => remove_dir_if_exists(bd)
            .map_err(|e| format!("failed to remove backup dir `{}`: {e}", bd.display())),
        None => Ok(()),
    }
    .and_then(|()| {
        remove_file_if_exists(tx_path)
            .map_err(|e| format!("failed to remove tx journal `{}`: {e}", tx_path.display()))
    });
    if let Err(e) = res {
        eprintln!("zenith: warning: {e} (will retry on the next zenith command)");
    }
}

/// How far [`run_transaction`] got.
#[derive(Default)]
struct TxProgress {
    backed_up_existing: bool,
    moved_staging: bool,
    swapped_symlink: bool,
    saved_state: bool,
    glue_rollback: Option<GlueRollback>,
}

/// Save `tx` and carry it out: publish `staging_dir` (if any) as the target
/// version, switch `current`, commit `state.toml`, write OS glue. On failure
/// everything is undone; if that is not possible the journal stays for recovery.
fn run_transaction(
    app_root: &Path,
    tx_path: &Path,
    tx: &TxJournal,
    staging_dir: Option<&Path>,
    planned_glue: &InstalledGlue,
    install_glue: impl FnOnce(Option<&InstalledGlue>) -> CliResult<(InstalledGlue, GlueRollback)>,
) -> CliResult<()> {
    let version_dir = app_root.join(&tx.target_version);
    let backup_dir = tx.backup_dir_name.as_ref().map(|n| app_root.join(n));
    let current_link = app_root.join("current");
    let old_glue = tx.previous_state.as_ref().map(glue_from_state);

    if let Err(e) = tx.save_to_path(tx_path) {
        if let Some(sd) = staging_dir {
            let _ = fs::remove_dir_all(sd);
        }
        return Err(e.into());
    }

    let mut done = TxProgress::default();
    let result = (|| -> CliResult<()> {
        // 1. Publish version directory (with backup if replacing an existing one).
        if let Some(staging_dir) = staging_dir {
            swap_version_dirs(
                staging_dir,
                &version_dir,
                backup_dir.as_deref(),
                |from, to| fs::rename(from, to),
                &mut done.backed_up_existing,
                &mut done.moved_staging,
            )?;
        }

        // 2. Atomically swap `current` symlink -> <target_version>. A first install found
        // none, and must not replace one that appeared since.
        let target = Path::new(&tx.target_version);
        if tx.previous_state.is_some() {
            swap_symlink_atomic(&current_link, target)?;
        } else {
            create_current_link(&current_link, target)
                .map_err(|e| cli_err(format!("cannot create `{}`: {e}", current_link.display())))?;
        }
        done.swapped_symlink = true;

        // 3. Atomically write `state.toml` (single authoritative commit point).
        tx.target_state.save_to_path(&app_root.join("state.toml"))?;
        done.saved_state = true;

        // 4. Reconcile OS glue (launcher, icon, desktop).
        let (glue, rb) = install_glue(old_glue.as_ref())?;
        done.glue_rollback = Some(rb);
        if glue != *planned_glue {
            return Err(cli_err(
                "OS integration output diverged from planned transaction state",
            ));
        }
        Ok(())
    })();

    if let Err(e) = result {
        let mut errs = undo_transaction(app_root, tx, staging_dir, e.as_ref(), &done);
        if errs.is_empty()
            && let Err(err) = remove_file_if_exists(tx_path)
        {
            errs.push(format!("failed to remove tx journal: {err}"));
        }
        if errs.is_empty() {
            return Err(e);
        }
        return Err(cli_err(format!(
            "{e}\nrestoration errors (tx journal retained for recovery):\n  - {}",
            errs.join("\n  - ")
        )));
    }

    if let Some(rb) = done.glue_rollback.take() {
        rb.commit();
    }
    if let Some(old_g) = &old_glue {
        remove_obsolete_glue(&tx.app_id, old_g, planned_glue);
    }
    clean_up_committed(backup_dir.as_deref(), tx_path);
    Ok(())
}

/// Return to `tx.previous_state`. A non-empty result means the journal must stay.
fn undo_transaction(
    app_root: &Path,
    tx: &TxJournal,
    staging_dir: Option<&Path>,
    cause: &(dyn std::error::Error + 'static),
    done: &TxProgress,
) -> Vec<String> {
    let previous = tx.previous_state.as_ref();
    let mut errs = glue_rollback_errors(cause, done.glue_rollback.as_ref());

    if done.saved_state {
        let state_path = app_root.join("state.toml");
        let restored = match previous {
            Some(old) => old.save_to_path(&state_path).map_err(|e| e.to_string()),
            None => remove_file_if_exists(&state_path).map_err(|e| e.to_string()),
        };
        if let Err(e) = restored {
            // The target is still committed, so recovery will complete it. That
            // needs the target's files: leave the link and version dirs alone.
            errs.push(format!(
                "failed to restore state.toml: {e}; version {} stays in place and the next zenith command completes it",
                tx.target_version
            ));
            return errs;
        }
    }
    if done.swapped_symlink {
        let current_link = app_root.join("current");
        let restored = match previous {
            Some(old) => swap_symlink_atomic(&current_link, Path::new(&old.current.version))
                .map_err(|e| e.to_string()),
            None => remove_current_link_if_target(&current_link, Path::new(&tx.target_version))
                .map_err(|e| e.to_string()),
        };
        if let Err(e) = restored {
            errs.push(format!("failed to restore current symlink: {e}"));
        }
    }
    if let Some(staging_dir) = staging_dir {
        let backup_dir = tx
            .backup_dir_name
            .as_ref()
            .filter(|_| done.backed_up_existing)
            .map(|n| app_root.join(n));
        errs.extend(restore_version_dirs(
            staging_dir,
            &app_root.join(&tx.target_version),
            backup_dir.as_deref(),
            done.moved_staging,
        ));
    }
    errs
}

fn glue_file_matches(path: Option<&str>, expected_sha: Option<&str>) -> bool {
    let (Some(p), Some(sha)) = (path, expected_sha) else {
        return path.is_none();
    };
    let path = Path::new(p);
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.file_type().is_file() {
        return false;
    }
    let Ok(file) = open_regular_nofollow_read(path) else {
        return false;
    };
    sha256_reader(file).is_ok_and(|actual| actual == sha)
}

fn state_glue_all_converged(state: &AppState) -> bool {
    let bundle_ok = match (&state.bundle_path, &state.bundle_marker_sha256) {
        (Some(bp), Some(sha)) => {
            let marker = Path::new(bp).join("Contents").join(".zenith-managed");
            glue_file_matches(marker.to_str(), Some(sha.as_str()))
        }
        (None, _) => true,
        (Some(_), None) => false,
    };
    glue_file_matches(state.launcher_path.as_deref(), state.launcher_sha256.as_deref())
        && glue_file_matches(
            state.launcher_config_path.as_deref(),
            state.launcher_config_sha256.as_deref(),
        )
        && glue_file_matches(state.icon_path.as_deref(), state.icon_sha256.as_deref())
        && glue_file_matches(state.desktop_file.as_deref(), state.desktop_sha256.as_deref())
        && bundle_ok
}

fn validate_backup_dir_name(app_root: &Path, name: &str) -> CliResult<PathBuf> {
    if !name.starts_with(".backup-")
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(cli_err(format!("invalid backup_dir_name `{name}` in tx journal")));
    }
    Ok(app_root.join(name))
}

/// Whether the transaction with this target state wrote `state.toml`. Contents can't
/// tell: an update may leave every other field unchanged.
fn is_committed(disk: Option<&AppState>, target: &AppState) -> bool {
    target.tx_id.is_some() && disk.is_some_and(|s| s.tx_id == target.tx_id)
}

/// Undo the version-dir part of an uncommitted transaction: only a dir it created
/// may go. Can be repeated, in case recovery itself is interrupted.
fn restore_uncommitted_dirs(
    target_ver_dir: &Path,
    backup_dir: Option<&Path>,
    target_is_new: bool,
) -> io::Result<()> {
    match backup_dir {
        Some(bd) if bd.try_exists()? => {
            remove_dir_if_exists(target_ver_dir)?;
            fs::rename(bd, target_ver_dir)
        }
        // Not renamed yet, or already restored: the target is the original.
        Some(_) => Ok(()),
        None if target_is_new => remove_dir_if_exists(target_ver_dir),
        None => Ok(()),
    }
}

/// Bring OS glue in line with `desired`. Returns `desired` with the glue that is
/// now on disk, which differs from the recorded glue if, for example, only another
/// zenith-host path is known. The caller must save it.
fn reconcile_state_glue(
    desired: &AppState,
    alt_prior: Option<&AppState>,
    app_root: &Path,
    host_bin: Option<&Path>,
    integration: &PlatformIntegration,
) -> CliResult<AppState> {
    let mut actual = desired.clone();
    if state_glue_all_converged(desired) {
        return Ok(actual);
    }
    let host_bin = host_bin.ok_or_else(|| {
        cli_err(format!(
            "cannot reconcile OS integration for `{}` during recovery without zenith-host path",
            desired.app_id
        ))
    })?;
    let ver_dir = app_root.join(&desired.current.version);
    let manifest = verify_manifest_snapshot(&desired.app_id, &ver_dir, &desired.current)?;
    let spec = build_integration_spec(
        &manifest,
        &ver_dir,
        host_bin,
        Path::new(&desired.current.cwasm_path),
        &desired.current.wasm_blake3,
    );
    let target_glue = glue_from_state(desired);
    let alt_glue = alt_prior.map(glue_from_state);
    let glue = integration.reconcile_for_recovery(&spec, &target_glue, alt_glue.as_ref())?;
    apply_glue_to_state(&mut actual, &glue);
    Ok(actual)
}

/// Recover an incomplete transaction journal (`<locks_dir>/<app-id>.tx.toml`).
/// Caller MUST hold `acquire_app_lock(app_id)`.
fn recover_incomplete_tx_at(
    app_id: &str,
    app_root: &Path,
    tx_path: &Path,
    explicit_host_bin: Option<&Path>,
    integration: &PlatformIntegration,
) -> CliResult<()> {
    let Some(mut tx) = TxJournal::load_from_path(tx_path)? else {
        return Ok(());
    };
    if tx.app_id != app_id {
        return Err(cli_err(format!(
            "tx journal app_id mismatch: expected `{app_id}`, found `{}`",
            tx.app_id
        )));
    }
    if tx.target_version.is_empty()
        || tx.target_version == "."
        || tx.target_version == ".."
        || tx.target_version.contains('/')
        || tx.target_version.contains('\\')
        || tx.target_version.contains('\0')
    {
        return Err(cli_err(format!(
            "invalid target_version `{}` in tx journal",
            tx.target_version
        )));
    }

    if tx.target_state.tx_id.is_none() {
        // Guessing whether it committed could delete a version or undo a trust decision.
        return Err(cli_err(format!(
            "`{}` was written by an older Zenith and cannot be recovered safely; nothing was changed. \
             Move that file and `{}` away, then reinstall `{app_id}`",
            tx_path.display(),
            app_root.display()
        )));
    }

    let state_path = app_root.join("state.toml");
    let disk_state = match AppState::load_from_path(&state_path) {
        Ok(s) => Some(s),
        Err(PkgError::Io(e)) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    if let Some(state) = &disk_state
        && state.app_id != app_id
    {
        return Err(cli_err(format!(
            "`{}` belongs to `{}`, not `{app_id}`",
            state_path.display(),
            state.app_id
        )));
    }

    let current_link = app_root.join("current");
    let target_ver_dir = app_root.join(&tx.target_version);
    let backup_dir = tx
        .backup_dir_name
        .as_deref()
        .map(|n| validate_backup_dir_name(app_root, n))
        .transpose()?;
    // The launcher names zenith-host. Settle on one path and record it before writing
    // any glue: if recovery is interrupted too, the next one must generate the same
    // files, or it would take its own for user-modified ones.
    let committed = is_committed(disk_state.as_ref(), &tx.target_state);
    let desired = if committed { Some(&tx.target_state) } else { tx.previous_state.as_ref() };
    if tx.phase != "recovering" && desired.is_some_and(|d| !state_glue_all_converged(d)) {
        if let Some(explicit) = explicit_host_bin
            && !tx.zenith_host_bin.as_ref().is_some_and(|p| Path::new(p).is_file())
        {
            tx.zenith_host_bin = Some(explicit.to_string_lossy().into_owned());
        }
        tx.phase = "recovering".into();
        tx.save_to_path(tx_path)?;
    }
    let host_bin = tx.zenith_host_bin.as_ref().map(PathBuf::from);

    if committed {
        // Crash happened AFTER state.toml commit -> converge forward to target_state.
        swap_symlink_atomic(&current_link, Path::new(&tx.target_state.current.version))?;
        let actual = reconcile_state_glue(
            &tx.target_state,
            tx.previous_state.as_ref().or(Some(&tx.target_state)),
            app_root,
            host_bin.as_deref(),
            integration,
        )?;
        if disk_state.as_ref() != Some(&actual) {
            actual.save_to_path(&state_path)?;
        }
        if let Some(prev) = &tx.previous_state {
            let old_g = glue_from_state(prev);
            let new_g = glue_from_state(&actual);
            warn_obsolete_glue(app_id, remove_obsolete_glue_with(integration, app_id, &old_g, &new_g));
        }
        clean_up_committed(backup_dir.as_deref(), tx_path);
        return Ok(());
    } else if let Some(prev) = &tx.previous_state {
        // Crash happened BEFORE state.toml commit on update/rollback -> restore previous_state.
        // Rollback only switches to a version dir that was already there.
        let target_is_new = tx.op != "rollback"
            && !versions_alias(&tx.target_version, &prev.current.version);
        restore_uncommitted_dirs(&target_ver_dir, backup_dir.as_deref(), target_is_new)?;

        swap_symlink_atomic(&current_link, Path::new(&prev.current.version))?;
        if disk_state.as_ref() != Some(prev) {
            prev.save_to_path(&state_path)?;
        }
        let actual = reconcile_state_glue(
            prev,
            Some(&tx.target_state),
            app_root,
            host_bin.as_deref(),
            integration,
        )?;
        if actual != *prev {
            actual.save_to_path(&state_path)?;
        }
        let prev_g = glue_from_state(&actual);
        let tgt_g = glue_from_state(&tx.target_state);
        warn_obsolete_glue(app_id, remove_obsolete_glue_with(integration, app_id, &tgt_g, &prev_g));
    } else {
        // Crash happened BEFORE state.toml commit on first install -> clean up partial install.
        let tgt_g = glue_from_state(&tx.target_state);
        integration.remove(app_id, &tgt_g)?;

        // Installing may have stopped before it created the link.
        if tx.current_was_absent {
            remove_current_link_if_target(&current_link, Path::new(&tx.target_version))?;
        }
        if disk_state.is_none() {
            restore_uncommitted_dirs(&target_ver_dir, backup_dir.as_deref(), true)?;
            if app_root.is_dir() && fs::read_dir(app_root)?.next().is_none() {
                let _ = fs::remove_dir(app_root);
            }
        }
    }

    clean_up_committed(None, tx_path);
    Ok(())
}

fn recover_incomplete_tx(app_id: &str, explicit_host_bin: Option<&Path>) -> CliResult<()> {
    let tx_path = tx_journal_path(app_id)?;
    if !tx_path.try_exists()? {
        return Ok(());
    }
    let app_root = app_dir(app_id)?;
    let integration = PlatformIntegration::current()?;
    recover_incomplete_tx_at(app_id, &app_root, &tx_path, explicit_host_bin, &integration)
}

struct TransactionalInstallOpts {
    bundle_path: PathBuf,
    verified: VerifiedBundle,
    previous_state: Option<AppState>,
    /// The pin to store. Empty for an unsigned app.
    trusted_signers: Vec<PinnedSigner>,
    zenith_compile_bin: PathBuf,
    zenith_host_bin: PathBuf,
}

/// Perform a transactional install/update. Caller MUST hold `acquire_app_lock(app_id)`.
/// Acquires `aot_lock` strictly after `app_lock` and holds it through journal cleanup
/// to prevent races with concurrent `uninstall --purge`.
fn perform_transactional_install(opts: TransactionalInstallOpts) -> CliResult<AppState> {
    let app_root = app_dir(&opts.verified.manifest.app.id)?;
    let first = opts.previous_state.is_none();
    let res = transactional_install(opts);
    if res.is_err() && first {
        // Leave no empty directory: it would reserve this spelling of the app ID.
        let _ = fs::remove_dir(&app_root);
    }
    res
}

fn transactional_install(opts: TransactionalInstallOpts) -> CliResult<AppState> {
    let manifest = &opts.verified.manifest;
    let app_id = &manifest.app.id;
    let version = &manifest.app.version;

    let _aot_lock = acquire_aot_lock()?;

    let app_root = app_dir(app_id)?;
    if opts.previous_state.is_none() {
        refuse_stray_current(&app_root)?;
    }
    ensure_dir_mode(&app_root, 0o700)?;

    let staging_dir = app_root.join(format!(".staging-{}", next_tmp_suffix()));
    ensure_dir_mode(&staging_dir, 0o700)?;

    let version_dir = app_version_dir(app_id, version)?;
    let tx_path = tx_journal_path(app_id)?;
    let old_glue = opts.previous_state.as_ref().map(glue_from_state);
    // One instance for planning and installing: it keeps the Windows shortcut it built,
    // which cannot be reproduced byte for byte.
    let integration = PlatformIntegration::current()?;

    // Everything here leaves live state alone, so failing only drops the staging dir.
    let prepared = (|| -> CliResult<(TxJournal, InstalledGlue)> {
        // Pass 2 extract with strict BLAKE3 verification against Pass 1.
        extract_verified_to_dir(&opts.bundle_path, &opts.verified, &staging_dir)?;

        let manifest_bytes = read_regular_bounded(&staging_dir.join("manifest.toml"), MAX_MANIFEST_BYTES)?;
        let manifest_sha256 = sha256_hex(&manifest_bytes);
        let wasm_path = staging_dir.join("app.wasm");
        let wasm_blake3 = opts.verified.entries["app.wasm"].1.clone();
        let cwasm_path = ensure_compiled_locked(&wasm_path, &wasm_blake3, &opts.zenith_compile_bin)?;

        // Static & host-side check before publishing.
        check_cwasm_with_host(&opts.zenith_host_bin, manifest, &wasm_blake3, &cwasm_path)?;

        // Validate ALL OS glue destinations and compute final target hashes BEFORE mutating live state.
        let plan_spec = build_integration_spec(
            manifest,
            &staging_dir,
            &opts.zenith_host_bin,
            &cwasm_path,
            &wasm_blake3,
        );
        let planned_glue = integration.plan_glue(&plan_spec, old_glue.as_ref())?;

        let previous = retained_version(opts.previous_state.as_ref(), version);

        let current = version_record_from_manifest(
            manifest,
            manifest_sha256,
            wasm_blake3.clone(),
            cwasm_path.to_string_lossy().into_owned(),
            opts.verified.signature.as_ref(),
        );

        let mut new_state = AppState {
            app_id: app_id.clone(),
            tx_id: Some(next_tmp_suffix()),
            trusted_signers: opts.trusted_signers.clone(),
            current,
            previous,
            ..Default::default()
        };
        apply_glue_to_state(&mut new_state, &planned_glue);

        let tx = TxJournal {
            app_id: app_id.clone(),
            op: if opts.previous_state.is_some() {
                "update".into()
            } else {
                "install".into()
            },
            target_version: version.clone(),
            phase: "prepared".into(),
            zenith_host_bin: Some(opts.zenith_host_bin.to_string_lossy().into_owned()),
            // Asks the file system, so on one that ignores case this also finds the
            // directory of a version that differs from `version` only by case.
            backup_dir_name: version_dir.try_exists()?.then(|| format!(".backup-{}", next_tmp_suffix())),
            current_was_absent: opts.previous_state.is_none(),
            previous_state: opts.previous_state.clone(),
            target_state: new_state,
        };
        Ok((tx, planned_glue))
    })();
    let (tx, planned_glue) = match prepared {
        Ok(p) => p,
        Err(e) => {
            return Err(match fs::remove_dir_all(&staging_dir) {
                Ok(()) => e,
                Err(err) => cli_err(format!(
                    "{e}\nfailed to remove staging dir `{}`: {err}",
                    staging_dir.display()
                )),
            });
        }
    };

    let final_spec = build_integration_spec(
        manifest,
        &version_dir,
        &opts.zenith_host_bin,
        Path::new(&tx.target_state.current.cwasm_path),
        &tx.target_state.current.wasm_blake3,
    );
    run_transaction(&app_root, &tx_path, &tx, Some(&staging_dir), &planned_glue, |old| {
        Ok(integration.install_with_rollback(&final_spec, old)?)
    })?;
    Ok(tx.target_state)
}

fn cmd_install(args: Vec<String>) -> CliResult<()> {
    let mut bundle_path: Option<PathBuf> = None;
    let mut yes = false;
    let mut allow_unsigned = false;
    let mut pubkey_paths: Vec<PathBuf> = Vec::new();
    let mut compile_bin: Option<PathBuf> = None;
    let mut host_bin: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--yes" | "-y" => yes = true,
            "--unsigned" => allow_unsigned = true,
            "--pubkey" => pubkey_paths.push(PathBuf::from(take_opt_value(&args, &mut i, "--pubkey")?)),
            "--zenith-compile" => compile_bin = Some(PathBuf::from(take_opt_value(&args, &mut i, "--zenith-compile")?)),
            "--zenith-host" => host_bin = Some(PathBuf::from(take_opt_value(&args, &mut i, "--zenith-host")?)),
            "-h" | "--help" => {
                println!(
                    "Usage: zenith install <bundle.zenith> [--yes] [--unsigned] [--pubkey <pub.zpub>]... [--zenith-compile <bin>] [--zenith-host <bin>]"
                );
                return Ok(());
            }
            other if !other.starts_with('-') && bundle_path.is_none() => {
                bundle_path = Some(PathBuf::from(other));
            }
            other => return Err(cli_err(format!("unexpected argument `{other}`"))),
        }
        i += 1;
    }

    let bundle_path = bundle_path.ok_or_else(|| cli_err("missing <bundle.zenith>"))?;
    let explicit_pubkeys = load_public_keys(&pubkey_paths)?;

    let verified = verify_bundle(
        &bundle_path,
        &VerifyOptions {
            allow_unsigned,
            explicit_pubkeys,
            ..Default::default()
        },
    )?;

    let app_id = &verified.manifest.app.id;
    let host_bin_opt = host_bin.as_deref();
    let mut app_lock = acquire_app_lock(app_id)?;
    check_app_id_spelling(app_id, true)?;
    recover_incomplete_tx(app_id, host_bin_opt)?;
    if app_state_path(app_id)?.try_exists()? {
        return Err(cli_err(format!(
            "`{app_id}` is already installed; run `zenith update {}` instead",
            bundle_path.display()
        )));
    }

    print_capability_summary(&verified.manifest, verified.signature.as_ref());
    if !yes {
        // Release lock while waiting on interactive stdin, then re-acquire and re-validate.
        drop(app_lock);
        if !prompt_yes_no("Install this application?")? {
            println!("Cancelled.");
            return Ok(());
        }
        app_lock = acquire_app_lock(app_id)?;
        check_app_id_spelling(app_id, true)?;
        recover_incomplete_tx(app_id, host_bin_opt)?;
        if app_state_path(app_id)?.try_exists()? {
            return Err(cli_err(format!(
                "`{app_id}` was installed concurrently; run `zenith update {}` instead",
                bundle_path.display()
            )));
        }
    }

    let zenith_compile_bin =
        discover_binary(compile_bin.as_deref(), "ZENITH_COMPILE_BIN", "zenith-compile")?;
    let zenith_host_bin =
        discover_binary(host_bin.as_deref(), "ZENITH_HOST_BIN", "zenith-host")?;

    let trusted_signers =
        verified.signature.as_ref().map(SignatureInfo::to_pinned_signers).unwrap_or_default();
    let state = perform_transactional_install(TransactionalInstallOpts {
        bundle_path,
        verified,
        previous_state: None,
        trusted_signers,
        zenith_compile_bin,
        zenith_host_bin,
    })?;
    drop(app_lock);

    println!("Installed {} {}", state.app_id, state.current.version);
    if let Some(launcher) = &state.launcher_path {
        println!("  launcher: {launcher}");
    }
    if let Some(desktop) = &state.desktop_file {
        println!("  desktop:  {desktop}");
    }
    Ok(())
}

fn capabilities_changed(old: &AppState, new_m: &Manifest) -> bool {
    let cur = &old.current;
    cur.profile != new_m.capabilities.profile
        || cur.worker_memory_mib != new_m.runtime.worker_memory_mib
        || cur.network != new_m.capabilities.network
        || cur.gpu != new_m.capabilities.gpu
        || cur.clipboard != new_m.capabilities.clipboard
        || cur.workers != new_m.capabilities.workers
        || cur.world != new_m.runtime.world
        || cur.command != new_m.integration.command
}

fn check_tofu_pin(
    old_state: &AppState,
    verified: &VerifiedBundle,
    trust_new_key: bool,
) -> CliResult<TofuOutcome> {
    evaluate_tofu_update(
        &old_state.app_id,
        &old_state.trusted_signers,
        verified.signature.as_ref().map(|s| &s.verified),
        trust_new_key,
    )
    .map_err(|e| match e {
        PkgError::KeyMismatch { .. } => {
            cli_err(format!("{e} (pass --trust-new-key to accept the new signer set)"))
        }
        e => e.into(),
    })
}

/// What an update does to the pin, for the user to approve. `None` if it stays the same.
fn describe_tofu_change(old: &[PinnedSigner], tofu: &TofuOutcome) -> Option<String> {
    match &tofu.change {
        TofuChange::Unchanged => None,
        TofuChange::UnsignedToSigned => Some(format!(
            "NOTE: this app was unsigned so far. Updates will require its new signer:\n  {}",
            signer_labels(&tofu.pinned)
        )),
        TofuChange::SuitesAdded { added } => Some(format!(
            "NOTE: all pinned signers are unchanged. Updates will also require:\n  {}",
            signer_labels(added)
        )),
        TofuChange::PinReplaced => Some(format!(
            "WARNING: the publisher's signers changed! The pin will be replaced:\n  old: {}\n  new: {}",
            signer_labels(old),
            signer_labels(&tofu.pinned)
        )),
    }
}

fn cmd_update(args: Vec<String>) -> CliResult<()> {
    let mut bundle_path: Option<PathBuf> = None;
    let mut yes = false;
    let mut allow_unsigned = false;
    let mut trust_new_key = false;
    let mut pubkey_paths: Vec<PathBuf> = Vec::new();
    let mut compile_bin: Option<PathBuf> = None;
    let mut host_bin: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--yes" | "-y" => yes = true,
            "--unsigned" => allow_unsigned = true,
            "--trust-new-key" => trust_new_key = true,
            "--pubkey" => pubkey_paths.push(PathBuf::from(take_opt_value(&args, &mut i, "--pubkey")?)),
            "--zenith-compile" => compile_bin = Some(PathBuf::from(take_opt_value(&args, &mut i, "--zenith-compile")?)),
            "--zenith-host" => host_bin = Some(PathBuf::from(take_opt_value(&args, &mut i, "--zenith-host")?)),
            "-h" | "--help" => {
                println!(
                    "Usage: zenith update <bundle.zenith> [--yes] [--unsigned] [--trust-new-key] [--pubkey <pub.zpub>]... [--zenith-compile <bin>] [--zenith-host <bin>]"
                );
                return Ok(());
            }
            other if !other.starts_with('-') && bundle_path.is_none() => {
                bundle_path = Some(PathBuf::from(other));
            }
            other => return Err(cli_err(format!("unexpected argument `{other}`"))),
        }
        i += 1;
    }

    let bundle_path = bundle_path.ok_or_else(|| cli_err("missing <bundle.zenith>"))?;
    let explicit_pubkeys = load_public_keys(&pubkey_paths)?;

    // First verify bundle without TOFU pin so we can locate app.id and load existing state.
    let verified = verify_bundle(
        &bundle_path,
        &VerifyOptions {
            allow_unsigned,
            explicit_pubkeys,
            ..Default::default()
        },
    )?;

    let app_id = &verified.manifest.app.id;
    let host_bin_opt = host_bin.as_deref();
    let mut app_lock = acquire_app_lock(app_id)?;
    check_app_id_spelling(app_id, false)?;
    recover_incomplete_tx(app_id, host_bin_opt)?;
    let state_path = app_state_path(app_id)?;
    if !state_path.exists() {
        return Err(cli_err(format!(
            "`{app_id}` is not installed; run `zenith install {}` first",
            bundle_path.display()
        )));
    }
    let mut old_state = AppState::load(app_id)?;

    // Enforce TOFU pinning of the publisher's signers.
    let mut tofu = check_tofu_pin(&old_state, &verified, trust_new_key)?;
    let caps_changed = capabilities_changed(&old_state, &verified.manifest);
    let needs_prompt = !matches!(tofu.change, TofuChange::Unchanged)
        || caps_changed
        || verified.signature.is_none();

    if needs_prompt {
        if let Some(change) = describe_tofu_change(&old_state.trusted_signers, &tofu) {
            println!("{change}");
        }
        if caps_changed {
            println!("WARNING: application capabilities changed!");
        }
        print_capability_summary(&verified.manifest, verified.signature.as_ref());
        if !yes {
            let snapshot = old_state.clone();
            // Drop lock while waiting on interactive stdin, then re-acquire and re-validate.
            drop(app_lock);
            if !prompt_yes_no("Proceed with update?")? {
                println!("Cancelled.");
                return Ok(());
            }
            app_lock = acquire_app_lock(app_id)?;
            check_app_id_spelling(app_id, false)?;
            recover_incomplete_tx(app_id, host_bin_opt)?;
            if !app_state_path(app_id)?.exists() {
                return Err(cli_err(format!(
                    "`{app_id}` was uninstalled while waiting for confirmation"
                )));
            }
            let reloaded = AppState::load(app_id)?;
            if reloaded != snapshot {
                return Err(cli_err(format!(
                    "`{app_id}` state changed concurrently; please re-run `zenith update`"
                )));
            }
            tofu = check_tofu_pin(&reloaded, &verified, trust_new_key)?;
            old_state = reloaded;
        }
    }

    let zenith_compile_bin =
        discover_binary(compile_bin.as_deref(), "ZENITH_COMPILE_BIN", "zenith-compile")?;
    let zenith_host_bin =
        discover_binary(host_bin.as_deref(), "ZENITH_HOST_BIN", "zenith-host")?;

    let state = perform_transactional_install(TransactionalInstallOpts {
        bundle_path,
        verified,
        previous_state: Some(old_state),
        trusted_signers: tofu.pinned,
        zenith_compile_bin,
        zenith_host_bin,
    })?;
    drop(app_lock);

    println!("Updated {} -> {}", state.app_id, state.current.version);
    Ok(())
}

fn cmd_list(args: Vec<String>) -> CliResult<()> {
    if !args.is_empty() {
        return Err(cli_err(format!("unexpected argument `{}`", args[0])));
    }
    let root = apps_dir()?;
    if !root.is_dir() {
        println!("No applications installed.");
        return Ok(());
    }

    let mut states: Vec<AppState> = Vec::new();
    for entry in fs::read_dir(&root)? {
        let entry = entry?;
        let state_path = entry.path().join("state.toml");
        if state_path.is_file() {
            states.push(AppState::load_from_path(&state_path)?);
        }
    }
    states.sort_by(|a, b| a.app_id.cmp(&b.app_id));

    if states.is_empty() {
        println!("No applications installed.");
        return Ok(());
    }

    println!("{:<32} {:<12} {:<8} {:<26} COMMAND", "APP ID", "VERSION", "PROFILE", "SIGNER");
    for st in states {
        let cur = &st.current;
        let signer = compact_signer(cur);
        let cmd = st.command.as_deref().unwrap_or("-");
        println!(
            "{:<32} {:<12} {:<8} {:<26} {}",
            st.app_id, cur.version, cur.profile, signer, cmd
        );
    }
    Ok(())
}

fn cmd_run(args: Vec<String>) -> CliResult<()> {
    let mut app_id: Option<String> = None;
    let mut host_bin: Option<PathBuf> = None;
    let mut passthrough: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--" => {
                passthrough.extend_from_slice(&args[i + 1..]);
                break;
            }
            "--zenith-host" => host_bin = Some(PathBuf::from(take_opt_value(&args, &mut i, "--zenith-host")?)),
            "-h" | "--help" => {
                println!("Usage: zenith run <app-id> [--zenith-host <bin>] [-- <args>...]");
                return Ok(());
            }
            other if !other.starts_with('-') && app_id.is_none() => {
                app_id = Some(other.to_string());
            }
            other => return Err(cli_err(format!("unexpected argument `{other}`"))),
        }
        i += 1;
    }

    let app_id = app_id.ok_or_else(|| cli_err("missing <app-id>"))?;
    validate_app_id(&app_id)?;
    let zenith_host_bin =
        discover_binary(host_bin.as_deref(), "ZENITH_HOST_BIN", "zenith-host")?;
    if tx_journal_path(&app_id)?.try_exists()? {
        let _app_lock = acquire_app_lock(&app_id)?;
        recover_incomplete_tx(&app_id, Some(&zenith_host_bin))?;
    }
    let state = AppState::load(&app_id)?;
    let cur = &state.current;
    let cwasm_path = PathBuf::from(&cur.cwasm_path);
    if !cwasm_path.is_file() {
        return Err(cli_err(format!(
            "cached module missing at `{}` (reinstall or rollback `{app_id}`)",
            cwasm_path.display()
        )));
    }

    let mut cmd = Command::new(&zenith_host_bin);
    cmd.arg("--app-id").arg(&state.app_id);
    apply_capability_flags(
        &mut cmd,
        &cur.profile,
        cur.worker_memory_mib,
        &cur.world,
        &cur.wasm_blake3,
        cur.clipboard,
        cur.workers,
    );
    cmd.arg(&cwasm_path);
    if !passthrough.is_empty() {
        cmd.arg("--");
        cmd.args(&passthrough);
    }

    let status = cmd.status()?;
    if !status.success() {
        return Err(cli_err(format!("app exited with status {status}")));
    }
    Ok(())
}

/// Read `manifest.toml` ONCE with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` and a strict cap,
/// authenticate its SHA-256 against `record.manifest_sha256`, parse those exact bytes,
/// and confirm identity, capabilities, runtime, command, and icon match `record`.
fn verify_manifest_snapshot(app_id: &str, ver_dir: &Path, record: &VersionRecord) -> CliResult<Manifest> {
    let manifest_path = ver_dir.join("manifest.toml");
    let manifest_bytes = read_regular_bounded(&manifest_path, MAX_MANIFEST_BYTES)?;
    let actual_manifest_sha = sha256_hex(&manifest_bytes);
    if actual_manifest_sha != record.manifest_sha256 {
        return Err(cli_err(format!(
            "retained manifest.toml for `{app_id}` {} failed SHA-256 verification (expected {}, got {actual_manifest_sha})",
            record.version, record.manifest_sha256
        )));
    }

    let manifest_text = String::from_utf8(manifest_bytes).map_err(|_| {
        cli_err(format!(
            "retained manifest.toml for `{app_id}` {} is not valid UTF-8",
            record.version
        ))
    })?;
    let manifest = Manifest::from_toml_str(&manifest_text)?;
    if manifest.app.id != app_id
        || manifest.app.version != record.version
        || manifest.capabilities.profile != record.profile
        || manifest.capabilities.network != record.network
        || manifest.capabilities.gpu != record.gpu
        || manifest.capabilities.clipboard != record.clipboard
        || manifest.capabilities.workers != record.workers
        || manifest.runtime.world != record.world
        || manifest.runtime.worker_memory_mib != record.worker_memory_mib
        || manifest.integration.command != record.command
        || manifest.app.icon != record.icon
    {
        return Err(cli_err(format!(
            "retained manifest policy/identity mismatch for `{app_id}` {}",
            record.version
        )));
    }
    Ok(manifest)
}

/// Verify retained `manifest.toml` (single authenticated read) and `app.wasm` BLAKE3
/// against the recorded `VersionRecord`.
fn verify_retained_version(app_id: &str, prev_dir: &Path, prev: &VersionRecord) -> CliResult<Manifest> {
    let manifest = verify_manifest_snapshot(app_id, prev_dir, prev)?;

    let wasm_path = prev_dir.join("app.wasm");
    let actual_wasm_blake3 = hash_file_blake3(&wasm_path)?;
    if actual_wasm_blake3 != prev.wasm_blake3 {
        return Err(cli_err(format!(
            "retained app.wasm for `{app_id}` {} failed BLAKE3 verification (expected {}, got {actual_wasm_blake3})",
            prev.version, prev.wasm_blake3
        )));
    }
    Ok(manifest)
}

/// Build the post-rollback `AppState`, preserving `prev`'s actual signer identity & provenance
/// while keeping the app's existing TOFU trust policy intact.
fn build_rollback_state(
    old_state: &AppState,
    prev: &VersionRecord,
    new_cwasm_path: String,
    glue: &InstalledGlue,
) -> AppState {
    let mut rolled_current = prev.clone();
    rolled_current.cwasm_path = new_cwasm_path;
    let mut state = AppState {
        app_id: old_state.app_id.clone(),
        tx_id: Some(next_tmp_suffix()),
        trusted_signers: old_state.trusted_signers.clone(),
        current: rolled_current,
        previous: Some(old_state.current.clone()),
        ..Default::default()
    };
    apply_glue_to_state(&mut state, glue);
    state
}

fn cmd_rollback(args: Vec<String>) -> CliResult<()> {
    let mut app_id: Option<String> = None;
    let mut compile_bin: Option<PathBuf> = None;
    let mut host_bin: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--zenith-compile" => compile_bin = Some(PathBuf::from(take_opt_value(&args, &mut i, "--zenith-compile")?)),
            "--zenith-host" => host_bin = Some(PathBuf::from(take_opt_value(&args, &mut i, "--zenith-host")?)),
            "-h" | "--help" => {
                println!("Usage: zenith rollback <app-id> [--zenith-compile <bin>] [--zenith-host <bin>]");
                return Ok(());
            }
            other if !other.starts_with('-') && app_id.is_none() => {
                app_id = Some(other.to_string());
            }
            other => return Err(cli_err(format!("unexpected argument `{other}`"))),
        }
        i += 1;
    }

    let app_id = app_id.ok_or_else(|| cli_err("missing <app-id>"))?;
    validate_app_id(&app_id)?;
    let _app_lock = acquire_app_lock(&app_id)?;
    check_app_id_spelling(&app_id, false)?;
    recover_incomplete_tx(&app_id, host_bin.as_deref())?;
    let _aot_lock = acquire_aot_lock()?;

    let old_state = AppState::load(&app_id)?;
    let prev = old_state
        .previous
        .clone()
        .ok_or_else(|| cli_err(format!("no previous version recorded for `{app_id}`")))?;

    let prev_dir = app_version_dir(&app_id, &prev.version)?;
    if !prev_dir.is_dir() {
        return Err(cli_err(format!(
            "previous version directory `{}` does not exist",
            prev_dir.display()
        )));
    }

    // Authenticate retained artifacts ONCE before trusting or recompiling.
    let manifest = verify_retained_version(&app_id, &prev_dir, &prev)?;
    let wasm_path = prev_dir.join("app.wasm");

    let zenith_compile_bin =
        discover_binary(compile_bin.as_deref(), "ZENITH_COMPILE_BIN", "zenith-compile")?;
    let zenith_host_bin =
        discover_binary(host_bin.as_deref(), "ZENITH_HOST_BIN", "zenith-host")?;

    let cwasm_path = ensure_compiled_locked(&wasm_path, &prev.wasm_blake3, &zenith_compile_bin)?;
    check_cwasm_with_host(&zenith_host_bin, &manifest, &prev.wasm_blake3, &cwasm_path)?;

    let old_glue = glue_from_state(&old_state);
    let spec = build_integration_spec(
        &manifest,
        &prev_dir,
        &zenith_host_bin,
        &cwasm_path,
        &prev.wasm_blake3,
    );
    // One instance for planning and installing, as in `perform_transactional_install`.
    let integration = PlatformIntegration::current()?;
    let planned_glue = integration.plan_glue(&spec, Some(&old_glue))?;
    let new_state = build_rollback_state(
        &old_state,
        &prev,
        cwasm_path.to_string_lossy().into_owned(),
        &planned_glue,
    );

    let tx = TxJournal {
        app_id: app_id.clone(),
        op: "rollback".into(),
        target_version: prev.version.clone(),
        phase: "prepared".into(),
        zenith_host_bin: Some(zenith_host_bin.to_string_lossy().into_owned()),
        backup_dir_name: None,
        current_was_absent: false,
        previous_state: Some(old_state.clone()),
        target_state: new_state,
    };
    // The version dir is already there, so there is nothing to publish.
    run_transaction(
        &app_dir(&app_id)?,
        &tx_journal_path(&app_id)?,
        &tx,
        None,
        &planned_glue,
        |old| Ok(integration.install_with_rollback(&spec, old)?),
    )?;

    println!(
        "Rolled back {app_id}: {} -> {}",
        old_state.current.version, prev.version
    );
    Ok(())
}

fn cwasm_is_shared_by_other_app(cwasm_path: &str, exclude_app_id: &str) -> bool {
    let Ok(root) = apps_dir() else {
        return false;
    };
    let Ok(entries) = fs::read_dir(root) else {
        return false;
    };
    for entry in entries.flatten() {
        let state_path = entry.path().join("state.toml");
        // An app with a minisign pin cannot be updated any more, but its launcher still works.
        if let Ok(st) = AppState::load_for_uninstall_from_path(&state_path)
            && st.app_id != exclude_app_id
            && (st.current.cwasm_path == cwasm_path
                || st
                    .previous
                    .as_ref()
                    .is_some_and(|p| p.cwasm_path == cwasm_path))
        {
            return true;
        }
    }
    false
}

/// Refuse a journal that names another app anywhere: its files are not ours to remove.
fn check_journal_owner(tx: &TxJournal, tx_path: &Path, app_id: &str) -> CliResult<()> {
    let states = tx.previous_state.iter().chain([&tx.target_state]);
    match [&tx.app_id].into_iter().chain(states.map(|st| &st.app_id)).find(|id| *id != app_id) {
        Some(other) => Err(cli_err(format!(
            "`{}` belongs to `{other}`, not `{app_id}`; nothing was changed",
            tx_path.display()
        ))),
        None => Ok(()),
    }
}

fn cmd_uninstall(args: Vec<String>) -> CliResult<()> {
    let mut app_id: Option<String> = None;
    let mut purge = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--purge" => purge = true,
            "-h" | "--help" => {
                println!("Usage: zenith uninstall <app-id> [--purge]");
                return Ok(());
            }
            other if !other.starts_with('-') && app_id.is_none() => {
                app_id = Some(other.to_string());
            }
            other => return Err(cli_err(format!("unexpected argument `{other}`"))),
        }
        i += 1;
    }

    let app_id = app_id.ok_or_else(|| cli_err("missing <app-id>"))?;
    validate_app_id(&app_id)?;
    let root = app_dir(&app_id)?;
    let _app_lock = acquire_app_lock(&app_id)?;
    check_app_id_spelling(&app_id, false)?;
    // A journal from the time of minisign cannot be recovered, and its error message sends
    // the user here. Instead, remove what either of its states may have left behind.
    let legacy_tx = match recover_incomplete_tx(&app_id, None) {
        Ok(()) => None,
        Err(e) if matches!(e.downcast_ref(), Some(PkgError::LegacyMinisignState(_))) => {
            let tx_path = tx_journal_path(&app_id)?;
            let tx = TxJournal::load_for_uninstall_from_path(&tx_path)?;
            if let Some(tx) = &tx {
                check_journal_owner(tx, &tx_path, &app_id)?;
            }
            tx
        }
        Err(e) => return Err(e),
    };
    let state_path = app_state_path(&app_id)?;
    if legacy_tx.is_none() && !state_path.exists() {
        return Err(cli_err(format!("`{app_id}` is not installed")));
    }
    // An unreadable state must not prevent uninstalling, but another app's does.
    let state = match AppState::load_for_uninstall_from_path(&state_path) {
        Ok(st) if st.app_id != app_id => {
            return Err(cli_err(format!("`{app_id}` is not installed, but `{}` is", st.app_id)));
        }
        Ok(st) => Some(st),
        Err(e) => {
            if state_path.exists() {
                eprintln!(
                    "zenith: warning: could not read state.toml ({e}); skipping OS integration removal"
                );
            }
            None
        }
    };

    // Nothing is deleted before this point. The states can name the same files with different
    // contents, so start with one that matches the disk: the others then find nothing left,
    // instead of taking the files for modified ones.
    let mut states: Vec<&AppState> = state.iter().collect();
    if let Some(tx) = &legacy_tx {
        states.extend(tx.previous_state.iter().chain([&tx.target_state]));
    }
    states.sort_by_cached_key(|st| !state_glue_all_converged(st));
    for st in &states {
        PlatformIntegration::current()?.remove(&app_id, &glue_from_state(st))?;
    }

    // Collect candidate cwasm paths before removing state.toml.
    let mut cwasm_candidates: Vec<String> = Vec::new();
    if purge {
        for record in states.iter().flat_map(|st| [Some(&st.current), st.previous.as_ref()]).flatten() {
            if !cwasm_candidates.contains(&record.cwasm_path) {
                cwasm_candidates.push(record.cwasm_path.clone());
            }
        }
    }

    // First, so that an interrupted removal does not leave one that blocks reinstalling.
    for st in &states {
        remove_current_link_if_target(&root.join("current"), Path::new(&st.current.version))?;
    }
    // Recovery may have converged without managing to drop the journal. Left
    // behind, it would bring the app back.
    TxJournal::remove(&app_id)?;
    remove_dir_if_exists(&root)?;

    if purge && !cwasm_candidates.is_empty() {
        let _aot_lock = acquire_aot_lock()?;
        for path_str in cwasm_candidates {
            if !cwasm_is_shared_by_other_app(&path_str, &app_id) {
                let cwasm = PathBuf::from(&path_str);
                let meta = sidecar_path(&cwasm);
                let _ = fs::remove_file(&cwasm);
                let _ = fs::remove_file(&meta);
            }
        }
    }

    println!("Uninstalled {app_id}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use zenith_pkg::cwasm_meta::blake3_hex;

    fn pin(digit: &str) -> PinnedSigner {
        PinnedSigner { suite: "ed25519".into(), key_id: digit.repeat(64) }
    }

    #[test]
    fn signers_are_shortened_only_in_the_list() {
        let record = |signers: &[PinnedSigner], unsigned| VersionRecord {
            signers: signers.to_vec(),
            unsigned,
            ..Default::default()
        };
        assert_eq!(compact_signer(&record(&[], true)), "UNSIGNED");
        assert_eq!(compact_signer(&record(&[], false)), "UNKNOWN");
        assert_eq!(compact_signer(&record(&[pin("a")], false)), "ed25519:aaaaaaaaaaaa");
        assert_eq!(compact_signer(&record(&[pin("a"), pin("b"), pin("c")], false)), "ed25519:aaaaaaaaaaaa (+2)");
        assert_eq!(signer_label(&pin("a")), format!("ed25519:{}", "a".repeat(64)));
    }

    #[test]
    fn each_pin_change_is_described_differently() {
        let describe = |change, old: &[PinnedSigner], new: &[PinnedSigner]| {
            describe_tofu_change(old, &TofuOutcome { change, pinned: new.to_vec() })
        };
        assert_eq!(describe(TofuChange::Unchanged, &[pin("a")], &[pin("a")]), None);
        let first = describe(TofuChange::UnsignedToSigned, &[], &[pin("a")]).unwrap();
        assert!(first.contains("was unsigned") && first.contains(&signer_label(&pin("a"))), "{first}");
        let added = TofuChange::SuitesAdded { added: vec![pin("b")] };
        let added = describe(added, &[pin("a")], &[pin("a"), pin("b")]).unwrap();
        assert!(added.contains("also require") && added.contains(&signer_label(&pin("b"))), "{added}");
        assert!(!added.contains(&signer_label(&pin("a"))), "{added}");
        let replaced = describe(TofuChange::PinReplaced, &[pin("a")], &[pin("b")]).unwrap();
        assert!(replaced.starts_with("WARNING") && replaced.contains(&signer_label(&pin("a"))), "{replaced}");
        let dropped = describe(TofuChange::PinReplaced, &[pin("a")], &[]).unwrap();
        assert!(dropped.contains("new: UNSIGNED"), "{dropped}");
    }

    /// This build knows only Ed25519, so `future-suite` stands for one that a newer Zenith pinned.
    #[test]
    fn check_tofu_pin_holds_updates_against_every_pinned_suite() {
        let dir = std::env::temp_dir().join(format!("zenith-cli-pin-{}", next_tmp_suffix()));
        fs::create_dir_all(&dir).unwrap();
        let (manifest_path, wasm_path) = (dir.join("manifest.toml"), dir.join("app.wasm"));
        fs::write(&manifest_path, "schema = 1\n[app]\nid = \"com.example.pin\"\nname = \"Pin\"\nversion = \"2.0.0\"\n")
            .unwrap();
        fs::write(&wasm_path, b"wasm").unwrap();
        let bundle = |name: &str, sign_keys: &[SigningKey]| {
            let output_path = dir.join(name);
            pack_bundle(&PackInput {
                manifest_path: &manifest_path,
                wasm_path: &wasm_path,
                assets_dir: None,
                output_path: &output_path,
                sign_keys,
                expected_pubkeys: &[],
            })
            .unwrap();
            verify_bundle(&output_path, &VerifyOptions { allow_unsigned: true, ..Default::default() }).unwrap()
        };
        let key = SigningKey::generate(Suite::Ed25519).unwrap();
        let ed = PinnedSigner { suite: "ed25519".into(), key_id: key.public_key().key_id_hex() };
        let future = PinnedSigner { suite: "future-suite".into(), key_id: "f".repeat(64) };
        let signed = bundle("signed.zenith", &[key]);
        let unsigned = bundle("unsigned.zenith", &[]);
        let state = |trusted_signers: &[PinnedSigner]| AppState {
            app_id: "com.example.pin".into(),
            trusted_signers: trusted_signers.to_vec(),
            ..Default::default()
        };

        for (pinned, change) in [
            (&[ed.clone()][..], TofuChange::Unchanged),
            (&[], TofuChange::UnsignedToSigned),
        ] {
            let tofu = check_tofu_pin(&state(pinned), &signed, false).unwrap();
            assert_eq!(tofu, TofuOutcome { change, pinned: vec![ed.clone()] });
        }

        let both = state(&[ed.clone(), future.clone()]);
        for (update, missing, new_pin) in [
            // The Ed25519 key still matches, but the other pinned suite is gone.
            (&signed, &future, vec![ed.clone()]),
            (&unsigned, &ed, vec![]),
        ] {
            let err = check_tofu_pin(&both, update, false).unwrap_err().to_string();
            assert!(err.contains("--trust-new-key") && err.contains(&signer_label(missing)), "{err}");
            let tofu = check_tofu_pin(&both, update, true).unwrap();
            assert_eq!(tofu, TofuOutcome { change: TofuChange::PinReplaced, pinned: new_pin });
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rollback_keeps_every_pinned_suite() {
        let both = vec![pin("a"), PinnedSigner { suite: "future-suite".into(), key_id: "f".repeat(64) }];
        let path = std::env::temp_dir().join(format!("zenith-cli-rbpin-{}.toml", next_tmp_suffix()));
        for prev_signers in [vec![pin("a")], vec![]] {
            let prev = VersionRecord {
                version: "1.0.0".into(),
                unsigned: prev_signers.is_empty(),
                signers: prev_signers,
                ..Default::default()
            };
            let old_state = AppState {
                app_id: "com.example.rbpin".into(),
                trusted_signers: both.clone(),
                current: VersionRecord {
                    version: "2.0.0".into(),
                    signers: both.clone(),
                    ..Default::default()
                },
                previous: Some(prev.clone()),
                ..Default::default()
            };
            let rolled =
                build_rollback_state(&old_state, &prev, "/tmp/old.cwasm".into(), &InstalledGlue::default());
            assert_eq!(rolled.trusted_signers, both);
            assert_eq!((&rolled.current.signers, rolled.current.unsigned), (&prev.signers, prev.unsigned));
            assert_eq!(rolled.previous.as_ref(), Some(&old_state.current));
            rolled.save_to_path(&path).unwrap();
            assert_eq!(AppState::load_from_path(&path).unwrap(), rolled);
        }
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn discover_binary_flag_canonicalizes_and_errors_on_missing() {
        let dir = std::env::temp_dir().join(format!("zenith-cli-disc-{}", next_tmp_suffix()));
        fs::create_dir_all(&dir).unwrap();
        let fake = dir.join("fake-bin");
        fs::write(&fake, b"#!/bin/sh\n").unwrap();

        let found = discover_binary(Some(&fake), "ZENITH_UNUSED_TEST_ENV", "nope").unwrap();
        assert_eq!(found, fs::canonicalize(&fake).unwrap());
        assert!(found.is_absolute());
        assert!(discover_binary(Some(&dir.join("missing")), "ZENITH_UNUSED_TEST_ENV", "nope").is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn capabilities_changed_detects_profile_memory_and_command() {
        let st = AppState {
            app_id: "com.example.a".into(),
            current: VersionRecord {
                version: "1.0.0".into(),
                manifest_sha256: "0".repeat(64),
                wasm_blake3: "1".repeat(64),
                cwasm_path: "/tmp/x.cwasm".into(),
                profile: "scoped".into(),
                worker_memory_mib: 128,
                world: "desktop-with-workers".into(),
                network: "none".into(),
                gpu: true,
                clipboard: true,
                workers: true,
                command: None,
                ..Default::default()
            },
            ..Default::default()
        };
        let same = Manifest::from_toml_str(
            r#"
schema = 1
[app]
id = "com.example.a"
name = "A"
version = "1.0.1"
"#,
        )
        .unwrap();
        assert!(!capabilities_changed(&st, &same));

        let escalated = Manifest::from_toml_str(
            r#"
schema = 1
[app]
id = "com.example.a"
name = "A"
version = "2.0.0"
[capabilities]
profile = "host"
"#,
        )
        .unwrap();
        assert!(capabilities_changed(&st, &escalated));

        let more_mem = Manifest::from_toml_str(
            r#"
schema = 1
[app]
id = "com.example.a"
name = "A"
version = "2.0.0"
[runtime]
worker_memory_mib = 256
"#,
        )
        .unwrap();
        assert!(capabilities_changed(&st, &more_mem));

        let added_cmd = Manifest::from_toml_str(
            r#"
schema = 1
[app]
id = "com.example.a"
name = "A"
version = "2.0.0"
[integration]
command = "my-app"
"#,
        )
        .unwrap();
        assert!(capabilities_changed(&st, &added_cmd));
    }

    #[test]
    fn versions_that_differ_only_by_case_are_the_same_version() {
        let rec = |v: &str| VersionRecord { version: v.into(), ..Default::default() };
        let state = |cur: &str, prev: Option<&str>| AppState {
            current: rec(cur),
            previous: prev.map(rec),
            ..Default::default()
        };
        for (current, previous, target, want) in [
            ("1.0", None, "2.0", Some("1.0")),
            ("1.0", Some("0.9"), "1.0", Some("0.9")),
            ("1.0-RC", Some("0.9"), "1.0-rc", Some("0.9")),
            ("1.0-RC", None, "1.0-rc", None),
            // Replaces the retained version.
            ("2.0", Some("1.0-RC"), "1.0-rc", Some("2.0")),
            // Recorded before case was ignored.
            ("1.0-RC", Some("1.0-rc"), "1.0-Rc", None),
            // Recorded before trailing periods were refused.
            ("1.0.", Some("0.9"), "1.0", Some("0.9")),
            ("2.0", Some("1.0-RC."), "1.0-rc", Some("2.0")),
        ] {
            let got = retained_version(Some(&state(current, previous)), target);
            assert_eq!(got.map(|v| v.version).as_deref(), want, "{current} -> {target}");
        }
        assert_eq!(retained_version(None, "1.0"), None);
    }

    #[test]
    fn app_ids_that_differ_only_by_case_are_refused() {
        let root = std::env::temp_dir().join(format!("zenith-cli-spelling-{}", next_tmp_suffix()));
        let check = |id: &str, installing| check_app_id_spelling_in(&root, id, installing);
        check("com.example.app", true).unwrap();
        fs::create_dir_all(root.join("com.Example.App")).unwrap();
        for installing in [false, true] {
            check("com.Example.App", installing).unwrap();
            check("com.example.apps", installing).unwrap();
            let err = check("com.example.app", installing).unwrap_err().to_string();
            assert!(err.contains("`com.Example.App`"), "{err}");
        }
        // Both, where the file system allows it: installed apps stay manageable.
        fs::create_dir_all(root.join("com.example.app")).unwrap();
        if fs::read_dir(&root).unwrap().count() == 2 {
            for id in ["com.Example.App", "com.example.app"] {
                check(id, false).unwrap();
                assert!(check(id, true).is_err());
            }
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_stray_current_blocks_a_first_install() {
        let root = std::env::temp_dir().join(format!("zenith-cli-stray-{}", next_tmp_suffix()));
        refuse_stray_current(&root).unwrap();
        fs::create_dir_all(&root).unwrap();
        refuse_stray_current(&root).unwrap();
        fs::write(root.join("current"), b"mine").unwrap();
        assert!(refuse_stray_current(&root).is_err());
        fs::remove_file(root.join("current")).unwrap();
        swap_symlink_atomic(&root.join("current"), Path::new("1.0.0")).unwrap(); // dangling
        assert!(refuse_stray_current(&root).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    /// Undoing a first install removes `current` only if this transaction created it.
    #[test]
    fn failed_first_install_touches_only_its_own_current() {
        for foreign in [false, true] {
            let root = std::env::temp_dir().join(format!("zenith-cli-first-{}", next_tmp_suffix()));
            let staging = root.join(".staging-1");
            fs::create_dir_all(&staging).unwrap();
            let current = root.join("current");
            if foreign {
                // Appeared after the check, and even leads to the same version.
                swap_symlink_atomic(&current, Path::new("1.0.0")).unwrap();
            }
            let tx_path = root.join("tx.toml");
            let tx = TxJournal {
                app_id: "com.example.first".into(),
                op: "install".into(),
                target_version: "1.0.0".into(),
                phase: "prepared".into(),
                zenith_host_bin: None,
                backup_dir_name: None,
                current_was_absent: true,
                previous_state: None,
                target_state: AppState { tx_id: Some("tx".into()), ..Default::default() },
            };
            let mut reached_glue = false;
            let err = run_transaction(&root, &tx_path, &tx, Some(&staging), &InstalledGlue::default(), |_| {
                reached_glue = true;
                Err(cli_err("late failure"))
            })
            .unwrap_err()
            .to_string();
            assert_eq!(reached_glue, !foreign, "{err}");
            assert_eq!(fs::symlink_metadata(&current).is_ok(), foreign);
            assert!(!tx_path.exists() && !root.join("1.0.0").exists() && !root.join("state.toml").exists());
            let _ = fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn launcher_configuration_is_recorded_and_checked() {
        let dir = std::env::temp_dir().join(format!("zenith-cli-config-{}", next_tmp_suffix()));
        fs::create_dir_all(&dir).unwrap();
        let config = dir.join("viewer.args");
        fs::write(&config, b"args").unwrap();
        let glue = InstalledGlue {
            launcher_config_path: Some(config.clone()),
            launcher_config_sha256: Some(sha256_hex(b"args")),
            ..Default::default()
        };
        let mut state = AppState::default();
        apply_glue_to_state(&mut state, &glue);
        assert_eq!(glue_from_state(&state), glue);
        assert!(state_glue_all_converged(&state));
        fs::write(&config, b"another app's").unwrap();
        assert!(!state_glue_all_converged(&state));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rollback_tamper_detection_and_signer_preservation() {
        let dir = std::env::temp_dir().join(format!("zenith-cli-rb-{}", next_tmp_suffix()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let manifest_src = r#"
schema = 1
[app]
id = "com.example.rb"
name = "Rollback Test"
version = "1.0.0"
[runtime]
world = "desktop"
worker_memory_mib = 64
[capabilities]
profile = "strict"
clipboard = false
workers = false
"#;
        let wasm_bytes = b"\0asm\x01\x00\x00\x00v1";
        let manifest_path = dir.join("manifest.toml");
        let wasm_path = dir.join("app.wasm");
        fs::write(&manifest_path, manifest_src).unwrap();
        fs::write(&wasm_path, wasm_bytes).unwrap();

        let prev = VersionRecord {
            version: "1.0.0".into(),
            manifest_sha256: zenith_pkg::cwasm_meta::sha256_file(&manifest_path).unwrap(),
            wasm_blake3: hash_file_blake3(&wasm_path).unwrap(),
            cwasm_path: "/tmp/old.cwasm".into(),
            signers: vec![pin("a")],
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
        };

        // Valid retained version passes
        let parsed = verify_retained_version("com.example.rb", &dir, &prev).unwrap();
        assert_eq!(parsed.app.version, "1.0.0");

        // Signer identity preserved on rollback (never overwritten by newer current version)
        let old_state = AppState {
            app_id: "com.example.rb".into(),
            trusted_signers: vec![pin("b")],
            current: VersionRecord {
                version: "2.0.0".into(),
                signers: vec![pin("b")],
                unsigned: false,
                ..Default::default()
            },
            previous: Some(prev.clone()),
            ..Default::default()
        };
        let rolled = build_rollback_state(
            &old_state,
            &prev,
            "/tmp/recompiled-old.cwasm".into(),
            &InstalledGlue::default(),
        );
        assert_eq!(rolled.current.version, "1.0.0");
        assert_eq!(rolled.current.signers, [pin("a")]);
        assert_eq!(rolled.previous.as_ref().unwrap().version, "2.0.0");
        assert_eq!(rolled.previous.as_ref().unwrap().signers, [pin("b")]);
        // The pin stays, and the state still loads although the signers differ.
        assert_eq!(rolled.trusted_signers, [pin("b")]);
        let state_path = dir.join("state.toml");
        rolled.save_to_path(&state_path).unwrap();
        assert_eq!(AppState::load_from_path(&state_path).unwrap(), rolled);

        // Tampered app.wasm fails verification
        fs::write(&wasm_path, b"\0asm\x01\x00\x00\x00TAMPERED").unwrap();
        assert!(verify_retained_version("com.example.rb", &dir, &prev).is_err());
        fs::write(&wasm_path, wasm_bytes).unwrap();

        // Tampered manifest.toml fails verification
        fs::write(&manifest_path, manifest_src.replace("strict", "host")).unwrap();
        assert!(verify_retained_version("com.example.rb", &dir, &prev).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn transactional_swap_restores_backup_when_staging_rename_fails() {
        let dir = std::env::temp_dir().join(format!("zenith-cli-swap-{}", next_tmp_suffix()));
        let _ = fs::remove_dir_all(&dir);
        let staging = dir.join(".staging");
        let version = dir.join("1.0.0");
        let backup = dir.join(".backup");
        fs::create_dir_all(&staging).unwrap();
        fs::create_dir_all(&version).unwrap();
        fs::write(version.join("marker"), b"original").unwrap();

        let mut backed_up = false;
        let mut moved = false;
        let err = swap_version_dirs(
            &staging,
            &version,
            Some(&backup),
            |from, to| {
                if from == staging {
                    Err(io::Error::other("simulated rename failure"))
                } else {
                    fs::rename(from, to)
                }
            },
            &mut backed_up,
            &mut moved,
        );
        assert!(err.is_err());
        assert!(backed_up);
        assert!(!moved);
        assert!(backup.exists());

        assert!(restore_version_dirs(&staging, &version, Some(&backup), moved).is_empty());
        assert_eq!(fs::read(version.join("marker")).unwrap(), b"original");
        assert!(!backup.exists());
        assert!(!staging.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn verify_retained_version_rejects_symlinks_and_policy_mismatch() {
        let dir = std::env::temp_dir().join(format!("zenith-cli-f08-{}", next_tmp_suffix()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let manifest_src = r#"
schema = 1
[app]
id = "com.example.f08"
name = "F08"
version = "1.0.0"
[runtime]
world = "desktop"
worker_memory_mib = 64
[capabilities]
profile = "strict"
clipboard = false
workers = false
[integration]
command = "f08"
"#;
        let wasm_bytes = b"\0asm\x01\x00\x00\x00f08";
        let real_manifest = dir.join("real-manifest.toml");
        let real_wasm = dir.join("real.wasm");
        fs::write(&real_manifest, manifest_src).unwrap();
        fs::write(&real_wasm, wasm_bytes).unwrap();

        let ver_dir = dir.join("ver");
        fs::create_dir_all(&ver_dir).unwrap();
        let manifest_path = ver_dir.join("manifest.toml");
        let wasm_path = ver_dir.join("app.wasm");
        fs::copy(&real_manifest, &manifest_path).unwrap();
        fs::copy(&real_wasm, &wasm_path).unwrap();

        let prev = VersionRecord {
            version: "1.0.0".into(),
            manifest_sha256: zenith_pkg::cwasm_meta::sha256_file(&manifest_path).unwrap(),
            wasm_blake3: hash_file_blake3(&wasm_path).unwrap(),
            cwasm_path: "/tmp/f08.cwasm".into(),
            profile: "strict".into(),
            worker_memory_mib: 64,
            world: "desktop".into(),
            network: "none".into(),
            gpu: true,
            clipboard: false,
            workers: false,
            command: Some("f08".into()),
            icon: None,
            ..Default::default()
        };

        // Valid regular files pass and return parsed manifest directly.
        let m = verify_retained_version("com.example.f08", &ver_dir, &prev).unwrap();
        assert_eq!(m.integration.command.as_deref(), Some("f08"));

        // Mismatched capability/command vs VersionRecord MUST fail even if sha256 matches!
        let mut tampered_prev = prev.clone();
        tampered_prev.profile = "host".into();
        assert!(verify_retained_version("com.example.f08", &ver_dir, &tampered_prev).is_err());

        let mut tampered_cmd = prev.clone();
        tampered_cmd.command = Some("other".into());
        assert!(verify_retained_version("com.example.f08", &ver_dir, &tampered_cmd).is_err());

        // Symlink manifest.toml rejected.
        fs::remove_file(&manifest_path).unwrap();
        std::os::unix::fs::symlink(&real_manifest, &manifest_path).unwrap();
        assert!(verify_retained_version("com.example.f08", &ver_dir, &prev).is_err());
        fs::remove_file(&manifest_path).unwrap();
        fs::copy(&real_manifest, &manifest_path).unwrap();

        // Symlink app.wasm rejected.
        fs::remove_file(&wasm_path).unwrap();
        std::os::unix::fs::symlink(&real_wasm, &wasm_path).unwrap();
        assert!(verify_retained_version("com.example.f08", &ver_dir, &prev).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn tx_recovery_converges_both_before_and_after_commit() {
        let dir = std::env::temp_dir().join(format!("zenith-cli-txrec-{}", next_tmp_suffix()));
        let _ = fs::remove_dir_all(&dir);
        let app_id = "com.example.txrec";
        let app_root = dir.join("apps").join(app_id);
        let locks = dir.join("locks");
        let bin = dir.join("bin");
        let apps = dir.join("applications");
        let icons = dir.join("icons/hicolor");
        fs::create_dir_all(&locks).unwrap();
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(&apps).unwrap();
        fs::create_dir_all(&icons).unwrap();

        let integration =
            PlatformIntegration::Linux(LinuxIntegration::with_dirs(bin.clone(), apps.clone(), icons.clone()));
        let host_bin = PathBuf::from("/usr/bin/zenith-host");
        let tx_path = locks.join(format!("{app_id}.tx.toml"));
        let state_path = app_root.join("state.toml");
        let current_link = app_root.join("current");

        let make_ver = |ver: &str, cmd: &str, profile: &str| {
            let vdir = app_root.join(ver);
            fs::create_dir_all(&vdir).unwrap();
            let manifest_src = format!(
                "schema = 1\n[app]\nid = \"{app_id}\"\nname = \"TxRec {ver}\"\nversion = \"{ver}\"\n[runtime]\nworld = \"desktop\"\nworker_memory_mib = 64\n[capabilities]\nprofile = \"{profile}\"\nclipboard = false\nworkers = false\n[integration]\ncommand = \"{cmd}\"\n"
            );
            let mpath = vdir.join("manifest.toml");
            fs::write(&mpath, &manifest_src).unwrap();
            let msha = zenith_pkg::cwasm_meta::sha256_file(&mpath).unwrap();
            let m = Manifest::from_toml_str(&manifest_src).unwrap();
            let b3 = blake3_hex(ver.as_bytes());
            let cwasm = format!("/tmp/{ver}.cwasm");
            let spec = build_integration_spec(&m, &vdir, &host_bin, Path::new(&cwasm), &b3);
            let rec = version_record_from_manifest(&m, msha, b3, cwasm, None);
            (vdir, spec, rec)
        };

        let (_v1_dir, v1_spec, v1_rec) = make_ver("1.0.0", "txrec", "strict");
        let (v2_dir, v2_spec, v2_rec) = make_ver("2.0.0", "txrec", "scoped");

        let v1_glue = integration.install_with_rollback(&v1_spec, None).unwrap().0;
        let mut v1_state = AppState {
            app_id: app_id.into(),
            tx_id: Some("tx-1".into()),
            current: v1_rec,
            ..Default::default()
        };
        apply_glue_to_state(&mut v1_state, &v1_glue);
        v1_state.save_to_path(&state_path).unwrap();
        swap_symlink_atomic(&current_link, Path::new("1.0.0")).unwrap();

        let v2_planned = integration.plan_glue(&v2_spec, Some(&v1_glue)).unwrap();
        let mut v2_state = AppState {
            app_id: app_id.into(),
            tx_id: Some("tx-2".into()),
            current: v2_rec,
            previous: Some(v1_state.current.clone()),
            ..Default::default()
        };
        apply_glue_to_state(&mut v2_state, &v2_planned);

        // Case 1: Crash BEFORE state.toml commit (current already points to 2.0.0, state.toml is still v1).
        swap_symlink_atomic(&current_link, Path::new("2.0.0")).unwrap();
        let tx_uncommitted = TxJournal {
            app_id: app_id.into(),
            op: "update".into(),
            target_version: "2.0.0".into(),
            phase: "prepared".into(),
            zenith_host_bin: Some(host_bin.to_string_lossy().into_owned()),
            backup_dir_name: None,
            current_was_absent: false,
            previous_state: Some(v1_state.clone()),
            target_state: v2_state.clone(),
        };
        tx_uncommitted.save_to_path(&tx_path).unwrap();

        recover_incomplete_tx_at(app_id, &app_root, &tx_path, Some(&host_bin), &integration).unwrap();
        assert!(!tx_path.exists());
        assert!(!v2_dir.exists());
        assert_eq!(fs::read_link(&current_link).unwrap(), Path::new("1.0.0"));
        assert_eq!(AppState::load_from_path(&state_path).unwrap(), v1_state);
        assert!(state_glue_all_converged(&v1_state));

        // Case 2: Crash AFTER state.toml commit (state.toml is v2, current still 1.0.0, OS glue still v1).
        let (v2_dir, v2_spec, _) = make_ver("2.0.0", "txrec", "scoped");
        let _ = v2_spec;
        v2_state.save_to_path(&state_path).unwrap();
        swap_symlink_atomic(&current_link, Path::new("1.0.0")).unwrap();
        tx_uncommitted.save_to_path(&tx_path).unwrap();

        recover_incomplete_tx_at(app_id, &app_root, &tx_path, Some(&host_bin), &integration).unwrap();
        assert!(!tx_path.exists());
        assert!(v2_dir.exists());
        assert_eq!(fs::read_link(&current_link).unwrap(), Path::new("2.0.0"));
        assert_eq!(AppState::load_from_path(&state_path).unwrap(), v2_state);
        assert!(state_glue_all_converged(&v2_state));

        // Case 3: Interrupted first install BEFORE state.toml commit cleans up partial state & glue.
        let app3 = "com.example.txrec3";
        let app3_root = dir.join("apps").join(app3);
        let tx3_path = locks.join(format!("{app3}.tx.toml"));
        let v3_dir = app3_root.join("1.0.0");
        fs::create_dir_all(&v3_dir).unwrap();
        let m3_src = format!(
            "schema = 1\n[app]\nid = \"{app3}\"\nname = \"TxRec3\"\nversion = \"1.0.0\"\n[runtime]\nworld = \"desktop\"\nworker_memory_mib = 64\n[capabilities]\nprofile = \"strict\"\nclipboard = false\nworkers = false\n[integration]\ncommand = \"txrec3\"\n"
        );
        let m3_path = v3_dir.join("manifest.toml");
        fs::write(&m3_path, &m3_src).unwrap();
        let m3 = Manifest::from_toml_str(&m3_src).unwrap();
        let m3_sha = zenith_pkg::cwasm_meta::sha256_file(&m3_path).unwrap();
        let b3_3 = blake3_hex(b"txrec3");
        let spec3 = build_integration_spec(&m3, &v3_dir, &host_bin, Path::new("/tmp/3.cwasm"), &b3_3);
        let glue3 = integration.install_with_rollback(&spec3, None).unwrap().0;
        let mut st3 = AppState {
            app_id: app3.into(),
            tx_id: Some("tx-3".into()),
            current: version_record_from_manifest(&m3, m3_sha, b3_3, "/tmp/3.cwasm".into(), None),
            ..Default::default()
        };
        apply_glue_to_state(&mut st3, &glue3);
        swap_symlink_atomic(&app3_root.join("current"), Path::new("1.0.0")).unwrap();
        let tx3 = TxJournal {
            app_id: app3.into(),
            op: "install".into(),
            target_version: "1.0.0".into(),
            phase: "prepared".into(),
            zenith_host_bin: Some(host_bin.to_string_lossy().into_owned()),
            backup_dir_name: None,
            current_was_absent: true,
            previous_state: None,
            target_state: st3,
        };
        tx3.save_to_path(&tx3_path).unwrap();

        recover_incomplete_tx_at(app3, &app3_root, &tx3_path, Some(&host_bin), &integration).unwrap();
        assert!(!tx3_path.exists());
        assert!(!app3_root.exists());
        assert!(!bin.join("txrec3").exists());
        assert!(!apps.join(format!("{app3}.desktop")).exists());

        let _ = fs::remove_dir_all(&dir);
    }

    /// An app at v2 (current) with v1 retained, both with real version dirs,
    /// `state.toml`, `current` link and OS glue.
    #[cfg(target_os = "linux")]
    struct RecoveryFixture {
        dir: PathBuf,
        app_root: PathBuf,
        tx_path: PathBuf,
        integration: PlatformIntegration,
        v1: AppState,
        v2: AppState,
    }

    #[cfg(target_os = "linux")]
    impl RecoveryFixture {
        const APP: &str = "com.example.crash";
        const HOST: &str = "/usr/bin/zenith-host";

        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("zenith-cli-crash-{}", next_tmp_suffix()));
            let _ = fs::remove_dir_all(&dir);
            let app_root = dir.join("apps").join(Self::APP);
            fs::create_dir_all(dir.join("locks")).unwrap();
            let integration = PlatformIntegration::Linux(LinuxIntegration::with_dirs(
                dir.join("bin"),
                dir.join("applications"),
                dir.join("icons"),
            ));
            let mut f = Self {
                tx_path: dir.join("locks/crash.tx.toml"),
                dir,
                app_root,
                integration,
                v1: AppState::default(),
                v2: AppState::default(),
            };
            f.v1 = f.make_version("1.0.0", None);
            f.v2 = f.make_version("2.0.0", Some(&f.v1));
            f.v1.previous = Some(f.v2.current.clone());
            f.v2.previous = Some(f.v1.current.clone());
            f.v2.save_to_path(&f.app_root.join("state.toml")).unwrap();
            swap_symlink_atomic(&f.app_root.join("current"), Path::new("2.0.0")).unwrap();
            f
        }

        /// Create the version dir and install its glue over `old`.
        fn make_version(&self, ver: &str, old: Option<&AppState>) -> AppState {
            let vdir = self.app_root.join(ver);
            fs::create_dir_all(&vdir).unwrap();
            let src = format!(
                "schema = 1\n[app]\nid = \"{}\"\nname = \"Crash {ver}\"\nversion = \"{ver}\"\n[integration]\ncommand = \"crash\"\n",
                Self::APP
            );
            fs::write(vdir.join("manifest.toml"), &src).unwrap();
            let m = Manifest::from_toml_str(&src).unwrap();
            let b3 = blake3_hex(ver.as_bytes());
            let cwasm = format!("/tmp/{ver}.cwasm");
            let spec = build_integration_spec(&m, &vdir, Path::new(Self::HOST), Path::new(&cwasm), &b3);
            let old_glue = old.map(glue_from_state);
            let glue = self.integration.install_with_rollback(&spec, old_glue.as_ref()).unwrap().0;
            let mut state = AppState {
                app_id: Self::APP.into(),
                tx_id: Some(format!("tx-{ver}")),
                current: version_record_from_manifest(&m, sha256_hex(src.as_bytes()), b3, cwasm, None),
                ..Default::default()
            };
            apply_glue_to_state(&mut state, &glue);
            state
        }

        fn journal(&self, op: &str, target: &AppState, backup: Option<&str>) {
            TxJournal {
                app_id: Self::APP.into(),
                op: op.into(),
                target_version: target.current.version.clone(),
                phase: "prepared".into(),
                zenith_host_bin: Some(Self::HOST.into()),
                backup_dir_name: backup.map(String::from),
                current_was_absent: op == "install",
                previous_state: Some(self.v2.clone()),
                target_state: target.clone(),
            }
            .save_to_path(&self.tx_path)
            .unwrap();
        }

        /// Recover, then check that v2 is live again and v1 is what it was.
        fn recover_and_check(&self) {
            recover_incomplete_tx_at(Self::APP, &self.app_root, &self.tx_path, None, &self.integration).unwrap();
            assert!(!self.tx_path.exists());
            assert_eq!(AppState::load_from_path(&self.app_root.join("state.toml")).unwrap(), self.v2);
            assert_eq!(fs::read_link(self.app_root.join("current")).unwrap(), Path::new("2.0.0"));
            assert!(state_glue_all_converged(&self.v2));
            for st in [&self.v1, &self.v2] {
                let vdir = self.app_root.join(&st.current.version);
                verify_manifest_snapshot(Self::APP, &vdir, &st.current).unwrap();
            }
            let leftovers = fs::read_dir(&self.app_root)
                .unwrap()
                .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().starts_with(".backup"))
                .count();
            assert_eq!(leftovers, 0);
        }
    }

    #[cfg(target_os = "linux")]
    impl Drop for RecoveryFixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn crashed_rollback_keeps_the_retained_version() {
        let f = RecoveryFixture::new();
        f.journal("rollback", &f.v1, None);
        swap_symlink_atomic(&f.app_root.join("current"), Path::new("1.0.0")).unwrap();
        f.recover_and_check();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn crashed_update_onto_an_existing_version_dir_keeps_the_original() {
        // Crash after the journal, before the backup rename.
        let f = RecoveryFixture::new();
        f.journal("update", &f.v1, Some(".backup-1"));
        f.recover_and_check();

        // Crash after the backup rename, with and without the new dir in place;
        // the latter is also what an interrupted recovery leaves behind.
        for new_dir_published in [true, false] {
            let f = RecoveryFixture::new();
            f.journal("update", &f.v1, Some(".backup-1"));
            let target = f.app_root.join("1.0.0");
            fs::rename(&target, f.app_root.join(".backup-1")).unwrap();
            if new_dir_published {
                fs::create_dir(&target).unwrap();
                fs::write(target.join("manifest.toml"), b"new contents").unwrap();
            }
            f.recover_and_check();
        }
    }

    /// `state.toml` is gone (say, an interrupted uninstall) but a version dir remains,
    /// and a first install of that version crashes.
    #[cfg(target_os = "linux")]
    #[test]
    fn crashed_first_install_keeps_a_version_dir_that_was_already_there() {
        for (backed_up, published) in [(false, false), (true, false), (true, true)] {
            let f = RecoveryFixture::new();
            fs::remove_file(f.app_root.join("state.toml")).unwrap();
            f.journal("install", &f.v1, Some(".backup-1"));
            let mut tx = TxJournal::load_from_path(&f.tx_path).unwrap().unwrap();
            tx.previous_state = None;
            tx.save_to_path(&f.tx_path).unwrap();
            let target = f.app_root.join("1.0.0");
            if backed_up {
                fs::rename(&target, f.app_root.join(".backup-1")).unwrap();
            }
            if published {
                fs::create_dir(&target).unwrap();
                fs::write(target.join("manifest.toml"), b"new contents").unwrap();
            }
            f.recover();
            verify_manifest_snapshot(RecoveryFixture::APP, &target, &f.v1.current).unwrap();
            assert!(!f.app_root.join(".backup-1").exists() && !f.tx_path.exists());
        }
    }

    /// A first install that crashed before it created `current` must not delete one
    /// that somebody else put there.
    #[cfg(target_os = "linux")]
    #[test]
    fn crashed_first_install_keeps_a_foreign_current() {
        let run = |was_absent: bool, put: &dyn Fn(&Path)| {
            let f = RecoveryFixture::new();
            fs::remove_file(f.app_root.join("state.toml")).unwrap();
            f.journal("install", &f.v1, None);
            let mut tx = TxJournal::load_from_path(&f.tx_path).unwrap().unwrap();
            tx.previous_state = None;
            tx.current_was_absent = was_absent;
            tx.save_to_path(&f.tx_path).unwrap();
            let current = f.app_root.join("current");
            fs::remove_file(&current).unwrap();
            put(&current);
            f.recover();
            assert!(!f.tx_path.exists());
            (current, f)
        };
        let (current, _f) = run(true, &|c| fs::write(c, "1.0.0").unwrap());
        assert_eq!(fs::read(&current).unwrap(), b"1.0.0");
        let (current, _f) = run(true, &|c| swap_symlink_atomic(c, Path::new("2.0.0")).unwrap());
        assert_eq!(fs::read_link(&current).unwrap(), Path::new("2.0.0"));
        // Not known to be absent before.
        let (current, _f) = run(false, &|c| swap_symlink_atomic(c, Path::new("1.0.0")).unwrap());
        assert_eq!(fs::read_link(&current).unwrap(), Path::new("1.0.0"));
        // Its own.
        let (current, _f) = run(true, &|c| swap_symlink_atomic(c, Path::new("1.0.0")).unwrap());
        assert!(fs::symlink_metadata(&current).is_err());
    }

    /// The launcher names zenith-host. If recovery has to rewrite it for another
    /// host path, `state.toml` must record what was really written.
    #[cfg(target_os = "linux")]
    #[test]
    fn recovery_with_another_host_binary_records_the_glue_it_wrote() {
        for committed in [false, true] {
            let f = RecoveryFixture::new();
            f.journal("rollback", &f.v1, None);
            if committed {
                f.v1.save_to_path(&f.app_root.join("state.toml")).unwrap();
            }
            for name in ["bin/crash", &format!("applications/{}.desktop", RecoveryFixture::APP)] {
                fs::remove_file(f.dir.join(name)).unwrap();
            }
            let other = Path::new("/opt/other/zenith-host");
            recover_incomplete_tx_at(RecoveryFixture::APP, &f.app_root, &f.tx_path, Some(other), &f.integration)
                .unwrap();
            let state = AppState::load_from_path(&f.app_root.join("state.toml")).unwrap();
            let want = if committed { &f.v1 } else { &f.v2 };
            assert_eq!(state.current, want.current);
            assert!(state_glue_all_converged(&state), "committed={committed}");
            assert!(!f.tx_path.exists());
        }
    }

    /// Same bundle, but the user approved another publisher key: only the pin differs.
    #[cfg(target_os = "linux")]
    #[test]
    fn crashed_update_never_commits_a_changed_publisher_pin() {
        let f = RecoveryFixture::new();
        let repinned = AppState {
            tx_id: Some("tx-again".into()),
            trusted_signers: vec![pin("c")],
            ..f.v2.clone()
        };
        f.journal("update", &repinned, Some(".backup-1"));
        f.recover_and_check();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn interrupted_recovery_accepts_the_glue_it_wrote_itself() {
        let other = Path::new("/opt/other/zenith-host");
        for first_install in [false, true] {
            let f = RecoveryFixture::new();
            f.journal("update", &f.v1, None);
            let mut tx = TxJournal::load_from_path(&f.tx_path).unwrap().unwrap();
            if first_install {
                tx.previous_state = None;
                tx.save_to_path(&f.tx_path).unwrap();
            }
            f.v1.save_to_path(&f.app_root.join("state.toml")).unwrap();
            let glue = ["bin/crash".to_string(), format!("applications/{}.desktop", RecoveryFixture::APP)];
            for name in &glue {
                fs::remove_file(f.dir.join(name)).unwrap();
            }
            let recover = |host| {
                recover_incomplete_tx_at(RecoveryFixture::APP, &f.app_root, &f.tx_path, host, &f.integration)
            };

            // Fails while writing glue: the host path is already settled.
            set_writable(&f.dir.join("applications"), false);
            assert!(recover(Some(other)).is_err());
            set_writable(&f.dir.join("applications"), true);
            let pinned = TxJournal::load_from_path(&f.tx_path).unwrap().unwrap();
            assert_eq!(pinned.zenith_host_bin.as_deref(), other.to_str());

            // Completes, then "crashes" before the journal is gone. The next recovery is
            // given yet another host and must still accept what is on disk.
            recover(None).unwrap();
            pinned.save_to_path(&f.tx_path).unwrap();
            recover(Some(Path::new("/opt/third/zenith-host"))).unwrap();
            let state = AppState::load_from_path(&f.app_root.join("state.toml")).unwrap();
            assert!(state_glue_all_converged(&state));
            assert!(fs::read_to_string(f.dir.join(&glue[0])).unwrap().contains("/opt/other/"));
            assert!(!f.tx_path.exists());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn recovery_refuses_a_journal_without_a_transaction_id() {
        let f = RecoveryFixture::new();
        f.journal("update", &AppState { tx_id: None, ..f.v2.clone() }, Some(".backup-1"));
        let target = f.app_root.join("2.0.0");
        fs::rename(&target, f.app_root.join(".backup-1")).unwrap();
        assert!(recover_incomplete_tx_at(RecoveryFixture::APP, &f.app_root, &f.tx_path, None, &f.integration).is_err());
        assert!(f.tx_path.exists() && f.app_root.join(".backup-1/manifest.toml").exists());
    }

    /// Nothing is left to do except dropping a journal that cannot be dropped.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_stuck_journal_does_not_block_a_converged_app() {
        let f = RecoveryFixture::new();
        f.journal("update", &f.v2, None);
        let locks = f.tx_path.parent().unwrap().to_path_buf();
        set_writable(&locks, false);
        let res = recover_incomplete_tx_at(RecoveryFixture::APP, &f.app_root, &f.tx_path, None, &f.integration);
        set_writable(&locks, true);
        res.unwrap();
        assert!(f.tx_path.exists());
    }

    #[cfg(target_os = "linux")]
    fn set_writable(dir: &Path, writable: bool) {
        use std::os::unix::fs::PermissionsExt;
        let mode = if writable { 0o700 } else { 0o500 };
        fs::set_permissions(dir, fs::Permissions::from_mode(mode)).unwrap();
    }

    /// Updating to the bundle that is already installed: both states are equal.
    #[cfg(target_os = "linux")]
    #[test]
    fn crashed_update_to_an_identical_bundle_keeps_a_version_dir() {
        for published in [false, true] {
            let f = RecoveryFixture::new();
            let same = AppState { tx_id: Some("tx-again".into()), ..f.v2.clone() };
            f.journal("update", &same, Some(".backup-1"));
            let target = f.app_root.join("2.0.0");
            let backup = f.app_root.join(".backup-1");
            fs::rename(&target, &backup).unwrap();
            if published {
                fs::create_dir(&target).unwrap();
                fs::copy(backup.join("manifest.toml"), target.join("manifest.toml")).unwrap();
            }
            f.recover_and_check();
        }
    }

    #[cfg(target_os = "linux")]
    impl RecoveryFixture {
        /// Run an update from v2 back onto the existing v1 dir. `fault` runs once
        /// the glue is written.
        fn update_to_v1(&self, fault: impl FnOnce() -> CliResult<()>) -> CliResult<()> {
            let v1_dir = self.app_root.join("1.0.0");
            let staging = self.app_root.join(".staging-1");
            fs::create_dir(&staging).unwrap();
            fs::copy(v1_dir.join("manifest.toml"), staging.join("manifest.toml")).unwrap();
            self.journal("update", &self.v1, Some(".backup-1"));
            let tx = TxJournal::load_from_path(&self.tx_path).unwrap().unwrap();
            let cur = &self.v1.current;
            let m = verify_manifest_snapshot(Self::APP, &v1_dir, cur).unwrap();
            let spec = build_integration_spec(
                &m,
                &v1_dir,
                Path::new(Self::HOST),
                Path::new(&cur.cwasm_path),
                &cur.wasm_blake3,
            );
            let planned = glue_from_state(&self.v1);
            run_transaction(&self.app_root, &self.tx_path, &tx, Some(&staging), &planned, |old| {
                let done = self.integration.install_with_rollback(&spec, old)?;
                fault()?;
                Ok(done)
            })
        }

        fn assert_v1_live(&self) {
            assert_eq!(AppState::load_from_path(&self.app_root.join("state.toml")).unwrap(), self.v1);
            assert_eq!(fs::read_link(self.app_root.join("current")).unwrap(), Path::new("1.0.0"));
            assert!(state_glue_all_converged(&self.v1));
            for st in [&self.v1, &self.v2] {
                let vdir = self.app_root.join(&st.current.version);
                verify_manifest_snapshot(Self::APP, &vdir, &st.current).unwrap();
            }
        }

        fn recover(&self) {
            recover_incomplete_tx_at(Self::APP, &self.app_root, &self.tx_path, None, &self.integration).unwrap();
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn failed_cleanup_after_convergence_does_not_undo_the_update() {
        // The journal cannot be unlinked.
        let f = RecoveryFixture::new();
        let locks = f.tx_path.parent().unwrap().to_path_buf();
        let res = f.update_to_v1(|| {
            set_writable(&locks, false);
            Ok(())
        });
        set_writable(&locks, true);
        res.unwrap();
        f.assert_v1_live();
        assert!(f.tx_path.exists());
        f.recover();
        f.assert_v1_live();
        assert!(!f.tx_path.exists());

        // The backup cannot be deleted. The journal still names it, and recovery
        // neither fails nor forgets it until it can.
        let f = RecoveryFixture::new();
        let kept = f.app_root.join("1.0.0/assets");
        fs::create_dir(&kept).unwrap();
        fs::write(kept.join("a"), b"a").unwrap();
        set_writable(&kept, false);
        f.update_to_v1(|| Ok(())).unwrap();
        let backup = f.app_root.join(".backup-1");
        for _ in 0..2 {
            f.assert_v1_live();
            assert!(f.tx_path.exists() && backup.exists());
            f.recover();
        }
        set_writable(&backup.join("assets"), true);
        f.recover();
        f.assert_v1_live();
        assert!(!f.tx_path.exists() && !backup.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn failing_to_restore_state_leaves_the_target_for_forward_recovery() {
        let f = RecoveryFixture::new();
        let res = f.update_to_v1(|| {
            set_writable(&f.app_root, false);
            Err(cli_err("late failure"))
        });
        set_writable(&f.app_root, true);
        let err = res.unwrap_err().to_string();
        assert!(err.contains("late failure") && err.contains("state.toml"), "{err}");
        assert!(f.tx_path.exists());
        f.recover();
        f.assert_v1_live();
        assert!(!f.tx_path.exists() && !f.app_root.join(".backup-1").exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ordinary_failure_after_commit_is_undone_completely() {
        let f = RecoveryFixture::new();
        // The glue written so far is undone by its installer in real failures.
        let err = f.update_to_v1(|| Err(cli_err("late failure"))).unwrap_err().to_string();
        assert_eq!(err, "late failure");
        assert!(!f.tx_path.exists() && !f.app_root.join(".staging-1").exists());
        f.journal("rollback", &f.v1, None);
        f.recover_and_check();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn double_fault_in_glue_install_keeps_the_journal_and_recovery_converges() {
        let double_fault: Box<dyn std::error::Error> = PkgError::GlueRollbackFailed {
            cause: Box::new(io::Error::other("write failed").into()),
            rollback_errors: vec!["restore failed".into()],
        }
        .into();
        assert_eq!(glue_rollback_errors(double_fault.as_ref(), None), ["restore failed"]);
        assert!(glue_rollback_errors(cli_err("write failed").as_ref(), None).is_empty());

        // State and link were restored by the caller, the journal was kept, and
        // the launcher is still the one of the failed target version.
        let f = RecoveryFixture::new();
        f.journal("rollback", &f.v1, None);
        let v1_dir = f.app_root.join("1.0.0");
        let m = verify_manifest_snapshot(RecoveryFixture::APP, &v1_dir, &f.v1.current).unwrap();
        let cur = &f.v1.current;
        let spec = build_integration_spec(
            &m,
            &v1_dir,
            Path::new(RecoveryFixture::HOST),
            Path::new(&cur.cwasm_path),
            &cur.wasm_blake3,
        );
        let launcher = zenith_pkg::os_integration::format_launcher_script(&spec);
        fs::write(f.v1.launcher_path.as_ref().unwrap(), launcher).unwrap();
        assert!(!state_glue_all_converged(&f.v2));
        f.recover_and_check();
    }

    #[test]
    fn query_target_key_parses_script() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = std::env::temp_dir().join(format!("zenith-cli-tk-{}", next_tmp_suffix()));
            fs::create_dir_all(&dir).unwrap();
            let fake_compile = dir.join("zenith-compile");
            fs::write(
                &fake_compile,
                "#!/bin/sh\nprintf 'wasmtime_version=51.0.2\\nruntime_build=test\\narch=x86_64\\nos=linux\\ncompat_hash=0123456789abcdef\\ncpu_features=sse4.2\\ncompile_flags=opt=speed\\n'\n",
            )
            .unwrap();
            fs::set_permissions(&fake_compile, fs::Permissions::from_mode(0o755)).unwrap();

            let map = query_target_key(&fake_compile).unwrap();
            assert_eq!(map["compat_hash"], "0123456789abcdef");
            assert_eq!(map["runtime_build"], "test");

            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn apply_capability_flags_propagates_all_enforced_flags() {
        let mut cmd = Command::new("zenith-host");
        let b3 = "c".repeat(64);
        apply_capability_flags(&mut cmd, "strict", 64, "desktop", &b3, false, false);
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            vec![
                "--profile",
                "strict",
                "--worker-hard-cap-mib",
                "64",
                "--expect-world",
                "desktop",
                "--expect-wasm-blake3",
                &b3,
                "--no-clipboard",
                "--no-workers",
            ]
        );

        let mut cmd2 = Command::new("zenith-host");
        apply_capability_flags(&mut cmd2, "scoped", 128, "desktop-with-workers", &b3, true, true);
        let args2: Vec<String> = cmd2
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(!args2.iter().any(|a| a == "--no-clipboard" || a == "--no-workers"));
    }
}
