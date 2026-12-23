//! `zenith-host`: compiler-free runtime for `zenith:desktop@0.1.0` apps.
//!
//! Loads an AOT `.cwasm` produced by `zenith-compile` (no Cranelift in this
//! binary), authenticates its `.cwasm.meta` v2 sidecar (HMAC-SHA256), and runs
//! it either in a winit window (wgpu-core/Vulkan swapchain) or headless
//! (wgpu-core noop backend).

mod app;
mod bindings;
mod blob;
mod clipboard;
mod driver;
mod gpu;
mod headless;
mod host_fs;
mod host_fs_macos;
mod host_fs_windows;
mod meta;
mod runner;
mod shell;
mod startup;
mod state;
mod system;
mod win_platform;
mod worker;

use std::path::PathBuf;
use std::process::ExitCode;

use wasmtime::{Result, bail, format_err};

use driver::Opts;
use state::CapabilityProfile;

const USAGE: &str = "\
Usage: zenith-host <app.cwasm> [options] [-- <guest args>...]

Options:
  --headless                 run without a window (wgpu-core noop backend)
  --max-frames N             stop after N presented frames (alias: --frames N)
  --idle-test-ms N           once the guest returns `wait` with nothing in flight,
                             measure process CPU for N ms (fails if >= 0.5%), then exit
  --inject-smoke-events      queue synthetic key/pointer/scroll/IME/focus input at start
  --mock-clipboard           in-process clipboard (no display server needed)
  --profile PROFILE          filesystem capability profile: scoped (default), strict, host
  --restrict-host-fs         backwards-compatible alias for --profile strict
  --no-clipboard             disable clipboard-read and clipboard-write by capability policy
  --no-workers               disable worker pool startup and worker::spawn by capability policy
  --expect-world WORLD       require component world: desktop or desktop-with-workers
  --app-id ID                Wayland/X11 window app_id/class (reverse-DNS; default: dev.zenith.app)
  --expect-compat-hash HEX   require the sidecar's compat_hash to equal HEX
  --expect-wasm-blake3 HEX   require the sidecar's wasm_blake3 to equal HEX
  --check-only               validate + deserialize + link (UI, and workers if exported), then exit
  --workers N                worker threads for `desktop-with-workers` components
                             (default: (cores - 1) clamped to 1..=4; allowed 1..=16)
  --worker-hard-cap-mib N    per-worker linear-memory hard cap in MiB (default 128; allowed 1..=512)
  --worker-watermark-mib N   recycle a warm worker store whose peak linear memory
                             exceeded N MiB (default min(32, hard cap); max = hard cap)
  --open PATH                deliver PATH as `file-opened` before the first update
                             (repeatable; must be an existing regular file)
  --skip-meta-check          TEST ONLY, refused by release builds: skip sidecar validation
                             (Wasmtime's own check still runs)

Guest args after `--` are passed through as WASI argv; any of them that is not a
flag or a number and names an existing regular file is also delivered as
`file-opened` (after the `--open` files, de-duplicated).
";

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Opts> {
    let mut opts = Opts::default();
    let mut cwasm: Option<PathBuf> = None;
    let mut saw_profile = false;
    let mut saw_restrict_alias = false;
    let mut it = args.into_iter();
    let num = |flag: &str, v: Option<String>| -> Result<u64> {
        v.ok_or_else(|| format_err!("{flag} needs a value"))?
            .parse()
            .map_err(|_| format_err!("{flag}: expected an integer"))
    };
    while let Some(a) = it.next() {
        match a.as_str() {
            "--headless" => opts.headless = true,
            "--max-frames" | "--frames" => opts.max_frames = Some(num(&a, it.next())?),
            "--idle-test-ms" => opts.idle_test_ms = Some(num(&a, it.next())?),
            "--mock-clipboard" => opts.mock_clipboard = true,
            "--profile" => {
                if saw_restrict_alias {
                    bail!("--profile and --restrict-host-fs cannot both be specified");
                }
                let raw = it.next().ok_or_else(|| format_err!("{a} needs a value"))?;
                opts.profile = parse_profile(&raw)?;
                saw_profile = true;
            }
            "--restrict-host-fs" => {
                if saw_profile {
                    bail!("--profile and --restrict-host-fs cannot both be specified");
                }
                opts.profile = CapabilityProfile::Strict;
                saw_restrict_alias = true;
            }
            "--no-clipboard" => opts.no_clipboard = true,
            "--no-workers" => opts.no_workers = true,
            "--expect-world" => {
                let raw = it.next().ok_or_else(|| format_err!("{a} needs a value"))?;
                opts.expect_world = Some(parse_expected_world(&raw)?);
            }
            "--app-id" => {
                let raw = it.next().ok_or_else(|| format_err!("{a} needs a value"))?;
                opts.app_id = Some(parse_app_id(&raw)?);
            }
            "--expect-compat-hash" => {
                opts.expect_compat_hash =
                    Some(it.next().ok_or_else(|| format_err!("{a} needs a value"))?)
            }
            "--expect-wasm-blake3" => {
                opts.expect_wasm_blake3 =
                    Some(it.next().ok_or_else(|| format_err!("{a} needs a value"))?)
            }
            "--inject-smoke-events" => opts.inject_smoke_events = true,
            "--open" => opts.open.push(PathBuf::from(
                it.next().ok_or_else(|| format_err!("{a} needs a value"))?,
            )),
            #[cfg(debug_assertions)]
            "--skip-meta-check" => opts.skip_meta_check = true,
            #[cfg(not(debug_assertions))]
            "--skip-meta-check" => bail!("--skip-meta-check is only available in debug builds"),
            "--check-only" => opts.check_only = true,
            "--workers" => opts.workers = Some(parse_workers(num(&a, it.next())?)?),
            "--worker-hard-cap-mib" => {
                opts.worker_hard_cap_mib = Some(parse_hard_cap_mib(num(&a, it.next())?)?)
            }
            "--worker-watermark-mib" => opts.worker_watermark_mib = Some(num(&a, it.next())?),
            "-h" | "--help" => {
                print!("{USAGE}");
                std::process::exit(0);
            }
            "--" => {
                opts.guest_args = it.by_ref().collect();
            }
            s if !s.starts_with('-') && cwasm.is_none() => cwasm = Some(PathBuf::from(s)),
            s => bail!("unknown argument `{s}`\n{USAGE}"),
        }
    }
    let hard_cap_mib = opts
        .worker_hard_cap_mib
        .unwrap_or(worker::WORKER_HARD_CAP >> 20);
    if let Some(wm) = opts.worker_watermark_mib {
        opts.worker_watermark_mib = Some(parse_watermark_mib(wm, hard_cap_mib)?);
    }
    opts.cwasm = cwasm.ok_or_else(|| format_err!("missing <app.cwasm>\n{USAGE}"))?;
    Ok(opts)
}

fn parse_profile(s: &str) -> Result<CapabilityProfile> {
    match s {
        "scoped" => Ok(CapabilityProfile::Scoped),
        "strict" => Ok(CapabilityProfile::Strict),
        "host" => Ok(CapabilityProfile::Host),
        other => bail!("--profile: expected scoped, strict, or host, got `{other}`"),
    }
}

fn parse_expected_world(s: &str) -> Result<runner::ExpectedWorld> {
    match s {
        "desktop" => Ok(runner::ExpectedWorld::Desktop),
        "desktop-with-workers" => Ok(runner::ExpectedWorld::DesktopWithWorkers),
        other => bail!("--expect-world: expected desktop or desktop-with-workers, got `{other}`"),
    }
}

fn parse_app_id(s: &str) -> Result<String> {
    if s.is_empty() {
        bail!("--app-id must not be empty");
    }
    if s.len() > 128 {
        bail!("--app-id must be at most 128 characters, got {}", s.len());
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        bail!("--app-id `{s}` must contain only ASCII [A-Za-z0-9._-]");
    }
    Ok(s.to_string())
}

fn parse_workers(n: u64) -> Result<usize> {
    match usize::try_from(n) {
        Ok(n @ 1..=runner::MAX_WORKERS) => Ok(n),
        _ => bail!("--workers: expected 1..={}, got {n}", runner::MAX_WORKERS),
    }
}

fn parse_hard_cap_mib(n: u64) -> Result<u64> {
    if !(1..=worker::MAX_WORKER_HARD_CAP_MIB).contains(&n) {
        bail!(
            "--worker-hard-cap-mib: expected 1..={}, got {n}",
            worker::MAX_WORKER_HARD_CAP_MIB
        );
    }
    Ok(n)
}

fn parse_watermark_mib(n: u64, hard_cap_mib: u64) -> Result<u64> {
    if !(1..=hard_cap_mib).contains(&n) {
        bail!("--worker-watermark-mib: expected 1..={hard_cap_mib}, got {n}");
    }
    Ok(n)
}

/// Statically verify every exported function signature, sync calling
/// convention, and resource borrow/own polarity of `zenith:desktop/app@0.1.0`
/// against this host's WIT types without instantiating or running guest code.
fn typecheck_app_exports(pre: &wasmtime::component::InstancePre<state::HostState>) -> Result<()> {
    use wasmtime::component::Resource;
    use wasmtime::component::types::{ComponentItem, Type};

    const APP_EXPORT: &str = "zenith:desktop/app@0.1.0";
    let engine = pre.engine();
    let ty = pre.component().component_type();
    let it = pre.instance_type();
    let Some(ComponentItem::ComponentInstance(inst)) =
        ty.get_export(engine, APP_EXPORT).map(|e| e.ty)
    else {
        bail!("missing exported instance `{APP_EXPORT}`");
    };
    let get_sync_fn = |name: &str| -> Result<wasmtime::component::types::ComponentFunc> {
        let func = match inst.get_export(engine, name).map(|e| e.ty) {
            Some(ComponentItem::ComponentFunc(f)) => f,
            _ => bail!("instance `{APP_EXPORT}` missing function `{name}`"),
        };
        if func.async_() {
            bail!("`{APP_EXPORT}#{name}` must be synchronous, found async");
        }
        Ok(func)
    };
    let require_borrow = |func: &wasmtime::component::types::ComponentFunc, name: &str, idx: usize, param: &str| -> Result<()> {
        let ty = func.params().nth(idx).map(|(_, t)| t);
        if !matches!(ty, Some(Type::Borrow(_))) {
            bail!("`{APP_EXPORT}#{name}` param {idx} (`{param}`) must be a borrowed handle");
        }
        Ok(())
    };

    let init = get_sync_fn("init")?;
    init.typecheck::<(Resource<shell::HostWindow>,), ()>(&it)?;
    require_borrow(&init, "init", 0, "win")?;

    let update = get_sync_fn("update")?;
    update.typecheck::<
        (Resource<shell::HostWindow>, Vec<bindings::zenith::desktop::shell::Sample>),
        (bindings::exports::zenith::desktop::app::Action,),
    >(&it)?;
    require_borrow(&update, "update", 0, "win")?;

    let draw = get_sync_fn("draw")?;
    draw.typecheck::<
        (Resource<shell::HostWindow>, u64, Resource<zenith_webgpu::TextureView>),
        (),
    >(&it)?;
    require_borrow(&draw, "draw", 0, "win")?;
    require_borrow(&draw, "draw", 2, "target")?;

    let shutdown = get_sync_fn("shutdown")?;
    shutdown.typecheck::<(), ()>(&it)?;
    Ok(())
}

fn check_only(opts: &Opts) -> Result<()> {
    #[cfg(debug_assertions)]
    let skip_meta_check = opts.skip_meta_check;
    #[cfg(not(debug_assertions))]
    let skip_meta_check = false;
    let verified = meta::verify_for_host(
        &opts.cwasm,
        opts.expect_compat_hash.as_deref(),
        opts.expect_wasm_blake3.as_deref(),
        skip_meta_check,
    )?;
    let engine = runner::build_engine_with(runner::EngineOpts {
        debug_symbols: verified.as_ref().is_some_and(|a| a.meta.debug_symbols),
        worker_hard_cap_bytes: opts.worker_hard_cap_bytes(),
    })?;
    let component = match &verified {
        Some(artifact) => meta::deserialize_verified(&engine, artifact, &opts.cwasm)?,
        #[cfg(debug_assertions)]
        None => meta::load_unverified_test_only(&engine, &opts.cwasm)?,
        #[cfg(not(debug_assertions))]
        None => unreachable!("verify_for_host never skips verification in release builds"),
    };
    runner::validate_expected_world(opts.expect_world, worker::exports_worker_entry(&component))?;
    let linker = runner::build_linker(&engine)?;
    let pre = linker.instantiate_pre(&component)?;
    bindings::exports::zenith::desktop::app::GuestIndices::new(&pre)?;
    typecheck_app_exports(&pre)?;
    let world = match worker::prelink(&engine, &component)? {
        Some(worker_pre) => {
            worker_pre.typecheck_exports()?;
            "desktop-with-workers (app + worker-entry pre-linked)"
        }
        None => "desktop (app)",
    };
    eprintln!(
        "zenith-host: --check-only: {} deserialized, linked, exports typed OK: world {world}",
        opts.cwasm.display()
    );
    Ok(())
}

/// Windows launchers. `zenith install` creates `<bin_dir>\<command>.exe` as a hard link
/// to `zenith-host.exe`. A hard link cannot carry arguments, so they are in
/// `<data_dir>/launchers/<command>.args`, written by `zenith-pkg`: the line
/// `# Managed by zenith (<app-id>)`, then one `zenith-host` argument per line.
///
/// Compiled everywhere so that the tests run everywhere.
#[cfg_attr(not(windows), allow(dead_code))]
mod launcher {
    use std::io::Read;
    use std::path::Path;

    use super::*;

    const MAX_ARGS_BYTES: u64 = 64 * 1024;

    /// The lowercase command name if `exe` is a launcher, that is, a file directly in
    /// `bin_dir` that is not `zenith-host` itself. Both are Windows paths.
    pub fn command_of(exe: &str, bin_dir: &str) -> Option<String> {
        let exe = host_fs_windows::normalize_windows_path(exe)?;
        let (dir, file) = exe.rsplit_once('\\')?;
        if dir != host_fs_windows::normalize_windows_path(bin_dir)?.trim_end_matches('\\') {
            return None;
        }
        let stem = file.strip_suffix(".exe").unwrap_or(file);
        let valid = (1..=64).contains(&stem.len())
            && stem.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
        (valid && stem != "zenith-host").then(|| stem.to_string())
    }

    /// The `zenith-host` arguments for launcher `command` started with `user_args`,
    /// all of which go to the app.
    pub fn host_args(data_dir: &Path, command: &str, user_args: Vec<String>) -> Result<Vec<String>> {
        let path = data_dir.join("launchers").join(format!("{command}.args"));
        let mut args = read(&path).and_then(|text| parse(&text)).map_err(|e| {
            format_err!("launcher `{command}`: {}: {e} (reinstall the app)", path.display())
        })?;
        args.push("--".into());
        args.extend(user_args);
        Ok(args)
    }

    fn read(path: &Path) -> Result<String> {
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        // Open a link itself instead of its target, to refuse it below.
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let file = options.open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            bail!("not a regular file");
        }
        let cap = usize::try_from(meta.len().min(MAX_ARGS_BYTES).saturating_add(1)).unwrap_or(0);
        let mut bytes = Vec::with_capacity(cap);
        file.take(MAX_ARGS_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_ARGS_BYTES {
            bail!("larger than {MAX_ARGS_BYTES} bytes");
        }
        String::from_utf8(bytes).map_err(|_| format_err!("not valid UTF-8"))
    }

    fn parse(text: &str) -> Result<Vec<String>> {
        if text.contains(['\0', '\r']) {
            bail!("contains NUL or CR");
        }
        let mut lines = text.split('\n');
        let app_id = lines
            .next()
            .and_then(|l| l.strip_prefix("# Managed by zenith ("))
            .and_then(|l| l.strip_suffix(')'))
            .ok_or_else(|| format_err!("the first line is not `# Managed by zenith (<app-id>)`"))?;
        parse_app_id(app_id)?;
        let args: Vec<String> = lines.filter(|l| !l.is_empty()).map(String::from).collect();
        if args.iter().any(|a| a == "--") {
            bail!("contains a `--` line");
        }
        // The arguments must be complete by themselves. Otherwise a flag without its
        // value would take the `--` that follows, and the user's arguments would be
        // read as host options.
        parse_args(args.iter().cloned())?;
        Ok(args)
    }
}

/// The command line without the program name. For a launcher, see [`launcher`].
fn host_args() -> Result<Vec<String>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    #[cfg(windows)]
    if let (Ok(exe), Some(bin_dir), Some(data_dir)) = (
        std::env::current_exe(),
        zenith_keystore::fsutil::zenith_bin_dir(),
        meta::zenith_data_dir(),
    ) && let (Some(exe), Some(bin_dir)) = (exe.to_str(), bin_dir.to_str())
        && let Some(command) = launcher::command_of(exe, bin_dir)
    {
        return launcher::host_args(&data_dir, &command, args);
    }
    Ok(args)
}

fn main() -> ExitCode {
    startup::init();
    let result = host_args().and_then(parse_args).and_then(|mut opts| {
        #[cfg(debug_assertions)]
        let prefetch = !opts.skip_meta_check;
        #[cfg(not(debug_assertions))]
        let prefetch = true;
        if prefetch {
            meta::prefetch_hmac_key();
        }
        opts.resolve_startup_files()?;
        if opts.check_only {
            check_only(&opts)
        } else if opts.headless {
            headless::run(&opts)
        } else {
            #[cfg(target_os = "windows")]
            win_platform::set_process_app_user_model_id(opts.app_id());
            app::run(opts)
        }
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("zenith-host: error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn worker_flags_are_validated() {
        assert!(parse_workers(0).is_err());
        assert_eq!(parse_workers(1).unwrap(), 1);
        assert_eq!(parse_workers(runner::MAX_WORKERS as u64).unwrap(), runner::MAX_WORKERS);
        assert!(parse_workers(runner::MAX_WORKERS as u64 + 1).is_err());

        assert!(parse_hard_cap_mib(0).is_err());
        assert_eq!(parse_hard_cap_mib(1).unwrap(), 1);
        assert_eq!(parse_hard_cap_mib(128).unwrap(), 128);
        assert_eq!(parse_hard_cap_mib(512).unwrap(), 512);
        assert!(parse_hard_cap_mib(513).is_err());

        assert!(parse_watermark_mib(0, 128).is_err());
        assert_eq!(parse_watermark_mib(32, 128).unwrap(), 32);
        assert_eq!(parse_watermark_mib(128, 128).unwrap(), 128);
        assert!(parse_watermark_mib(129, 128).is_err());
        assert_eq!(parse_watermark_mib(256, 512).unwrap(), 256);

        // Order-independent hard-cap + watermark parsing and default clamping.
        let opts = parse_args(args(&[
            "app.cwasm",
            "--worker-watermark-mib",
            "200",
            "--worker-hard-cap-mib",
            "256",
        ]))
        .unwrap();
        assert_eq!(opts.worker_config().hard_cap_bytes, 256 << 20);
        assert_eq!(opts.worker_config().watermark_bytes, 200 << 20);

        let small = parse_args(args(&["app.cwasm", "--worker-hard-cap-mib", "16"])).unwrap();
        assert_eq!(small.worker_config().hard_cap_bytes, 16 << 20);
        assert_eq!(small.worker_config().watermark_bytes, 16 << 20);

        assert!(parse_args(args(&["app.cwasm", "--worker-hard-cap-mib", "0"])).is_err());
        assert!(parse_args(args(&["app.cwasm", "--worker-hard-cap-mib", "513"])).is_err());
    }

    #[test]
    fn profile_and_restrict_alias_and_conflict() {
        let default = parse_args(args(&["app.cwasm"])).unwrap();
        assert_eq!(default.profile, CapabilityProfile::Scoped);
        assert_eq!(default.profile.as_env(), "scoped");

        let strict = parse_args(args(&["app.cwasm", "--profile", "strict"])).unwrap();
        assert_eq!(strict.profile, CapabilityProfile::Strict);

        let host = parse_args(args(&["app.cwasm", "--profile", "host"])).unwrap();
        assert_eq!(host.profile, CapabilityProfile::Host);

        let alias = parse_args(args(&["app.cwasm", "--restrict-host-fs"])).unwrap();
        assert_eq!(alias.profile, CapabilityProfile::Strict);

        assert!(parse_args(args(&["app.cwasm", "--profile", "bogus"])).is_err());
        assert!(
            parse_args(args(&["app.cwasm", "--profile", "scoped", "--restrict-host-fs"])).is_err()
        );
        assert!(
            parse_args(args(&["app.cwasm", "--restrict-host-fs", "--profile", "host"])).is_err()
        );
    }

    #[test]
    fn app_id_validation_and_default() {
        let d = parse_args(args(&["app.cwasm"])).unwrap();
        assert_eq!(d.app_id(), driver::DEFAULT_APP_ID);

        let ok = parse_args(args(&["app.cwasm", "--app-id", "io.example.my_app-1"])).unwrap();
        assert_eq!(ok.app_id(), "io.example.my_app-1");

        assert!(parse_app_id("").is_err());
        assert!(parse_app_id(&"a".repeat(129)).is_err());
        assert!(parse_app_id("bad id").is_err());
        assert!(parse_app_id("bad/id").is_err());
        assert!(parse_app_id("bad:id").is_err());
        assert!(parse_app_id(&"a".repeat(128)).is_ok());
    }

    #[test]
    fn no_epoch_is_removed_and_policy_flags_parse() {
        assert!(parse_args(args(&["app.cwasm", "--no-epoch"])).is_err());

        let d = parse_args(args(&["app.cwasm"])).unwrap();
        assert!(!d.no_clipboard);
        assert!(!d.no_workers);
        assert_eq!(d.expect_world, None);
        assert_eq!(d.expect_wasm_blake3, None);

        let b3 = "a".repeat(64);
        let opts = parse_args(args(&[
            "app.cwasm",
            "--no-clipboard",
            "--no-workers",
            "--expect-world",
            "desktop-with-workers",
            "--expect-wasm-blake3",
            &b3,
        ]))
        .unwrap();
        assert!(opts.no_clipboard);
        assert!(opts.no_workers);
        assert_eq!(opts.expect_world, Some(runner::ExpectedWorld::DesktopWithWorkers));
        assert_eq!(opts.expect_wasm_blake3.as_deref(), Some(b3.as_str()));

        let desk = parse_args(args(&["app.cwasm", "--expect-world", "desktop"])).unwrap();
        assert_eq!(desk.expect_world, Some(runner::ExpectedWorld::Desktop));
        assert!(parse_args(args(&["app.cwasm", "--expect-world", "bogus"])).is_err());
    }

    #[test]
    fn open_flag_is_repeatable_and_guest_args_pass_through() {
        let opts = parse_args(args(&[
            "app.cwasm", "--open", "a.png", "--headless", "--open", "b c.png", "--", "--dir",
            "/tmp", "--bench-frames", "600", "img.png",
        ]))
        .unwrap();
        assert_eq!(opts.cwasm, PathBuf::from("app.cwasm"));
        assert_eq!(opts.open, vec![PathBuf::from("a.png"), PathBuf::from("b c.png")]);
        assert!(opts.headless);
        assert_eq!(
            opts.guest_args,
            args(&["--dir", "/tmp", "--bench-frames", "600", "img.png"])
        );
        assert_eq!(opts.guest_argv()[0], "zenith-app");
        assert_eq!(opts.guest_argv().len(), 6);
        assert!(parse_args(args(&["app.cwasm", "--open"])).is_err());
    }

    const BIN: &str = r"C:\Users\me\AppData\Local\zenith\bin";

    #[test]
    fn launchers_are_recognized_by_directory_and_name() {
        let command = |exe: &str| launcher::command_of(exe, BIN);
        for exe in [
            r"C:\Users\me\AppData\Local\zenith\bin\viewer.exe",
            r"c:\users\ME\appdata\local\ZENITH\Bin\Viewer.EXE",
            r"\\?\C:\Users\me\AppData\Local\zenith\bin\viewer.exe",
            "C:/Users/me/AppData/Local/zenith/bin/viewer",
        ] {
            assert_eq!(command(exe).as_deref(), Some("viewer"), "{exe}");
        }
        let in_bin = |name: &str| command(&format!(r"{BIN}\{name}"));
        assert_eq!(in_bin("my-app_2.exe").as_deref(), Some("my-app_2"));
        assert!(in_bin(&format!("{}.exe", "a".repeat(64))).is_some());

        // Not launchers: started normally.
        for name in ["zenith-host.exe", "Zenith-Host.EXE", ".exe", "a b.exe", "viewer.exe.old", "é.exe"] {
            assert_eq!(in_bin(name), None, "{name}");
        }
        assert_eq!(in_bin(&format!("{}.exe", "a".repeat(65))), None);
        for exe in [
            r"C:\Program Files\zenith\viewer.exe",
            r"C:\Users\me\AppData\Local\zenith\bin\sub\viewer.exe",
            r"C:\Users\me\AppData\Local\zenith\viewer.exe",
            r"D:\Users\me\AppData\Local\zenith\bin\viewer.exe",
            r"C:\Users\me\AppData\Local\zenith\bin-2\viewer.exe",
            "viewer.exe",
        ] {
            assert_eq!(command(exe), None, "{exe}");
        }
    }

    /// A data directory with `launchers/viewer.args`.
    struct Launchers(PathBuf);

    impl Launchers {
        fn new(content: &[u8]) -> Self {
            let suffix = zenith_keystore::fsutil::next_tmp_suffix();
            let dir = std::env::temp_dir().join(format!("zenith-launcher-{suffix}"));
            std::fs::create_dir_all(dir.join("launchers")).unwrap();
            std::fs::write(dir.join("launchers/viewer.args"), content).unwrap();
            Self(dir)
        }

        fn run(&self, user_args: &[&str]) -> Result<Opts> {
            launcher::host_args(&self.0, "viewer", args(user_args)).and_then(parse_args)
        }
    }

    impl Drop for Launchers {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const ARGS_FILE: &str = "# Managed by zenith (dev.example.viewer)\n\
        C:\\Users\\me\\a b.cwasm\n--profile\nstrict\n--expect-world\ndesktop\n\
        --app-id\ndev.example.viewer\n--worker-hard-cap-mib\n64\n--no-clipboard\n--no-workers\n";

    #[test]
    fn launcher_applies_its_config_and_forwards_user_args() {
        let l = Launchers::new(ARGS_FILE.as_bytes());
        // Even arguments that are host options belong to the app.
        let user = ["img 1.png", "--profile", "host", "--", "--skip-meta-check"];
        let opts = l.run(&user).unwrap();
        assert_eq!(opts.cwasm, PathBuf::from(r"C:\Users\me\a b.cwasm"));
        assert_eq!(opts.profile, CapabilityProfile::Strict);
        assert_eq!(opts.app_id(), "dev.example.viewer");
        assert_eq!(opts.worker_hard_cap_mib, Some(64));
        assert!(opts.no_clipboard && opts.no_workers);
        #[cfg(debug_assertions)]
        assert!(!opts.skip_meta_check);
        assert_eq!(opts.guest_args, args(&user));

        assert!(l.run(&[]).unwrap().guest_args.is_empty());
        assert!(launcher::host_args(&l.0, "other", Vec::new()).is_err(), "no such file");
    }

    #[test]
    fn malformed_launcher_configs_are_rejected() {
        let body = ARGS_FILE.split_once('\n').unwrap().1;
        let header = "# Managed by zenith (dev.example.viewer)\n";
        for bad in [
            String::new(),
            body.to_string(),
            format!("# Managed by zenith\n{body}"),
            format!("# Managed by zenith ()\n{body}"),
            format!("# Managed by zenith (a b)\n{body}"),
            format!("\n{ARGS_FILE}"),
            header.to_string(),
            ARGS_FILE.replace('\n', "\r\n"),
            format!("{ARGS_FILE}--no-workers\0\n"),
            format!("{ARGS_FILE}--\n--skip-meta-check\n"),
            // Would swallow the `--` before the user's arguments.
            format!("{ARGS_FILE}--open\n"),
            format!("{ARGS_FILE}--bogus\n"),
            format!("{ARGS_FILE}{}", "\n".repeat(64 * 1024)),
        ] {
            let l = Launchers::new(bad.as_bytes());
            assert!(l.run(&["a.png"]).is_err(), "{:?}", &bad[..bad.len().min(120)]);
        }
        assert!(Launchers::new(b"# Managed by zenith (a)\nx\xff.cwasm\n").run(&[]).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn launcher_config_must_be_a_regular_file() {
        let l = Launchers::new(ARGS_FILE.as_bytes());
        let path = l.0.join("launchers/viewer.args");
        std::fs::rename(&path, l.0.join("real")).unwrap();
        std::os::unix::fs::symlink(l.0.join("real"), &path).unwrap();
        assert!(l.run(&[]).is_err());
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(l.run(&[]).is_err());
    }
}
