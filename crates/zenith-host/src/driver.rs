//! Shared setup for the windowed (winit) and headless drivers.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use wasmtime::component::Component;
use wasmtime::{Engine, Result, bail};
use wasmtime_wasi::WasiCtx;
use winit::window::Window;

use crate::bindings::zenith::desktop::shell::{ImeEvent, InputEvent, KeyEvent, Modifiers};
use crate::clipboard::{ClipboardHandle, ClipboardMode};
use crate::gpu::{Gpu, PollThread};
use crate::host_fs::open_user_file;
use crate::runner::{
    EngineOpts, ExpectedWorld, POOL_MAX_MEMORY_BYTES, Runner, WakeSignal, build_engine_with,
};
use crate::shell::{InputQueue, ShellState};
use crate::startup::{self, Phase};
use crate::state::{CapabilityProfile, Completion, HostProfile, HostState, Services};
use crate::system::SystemState;
use crate::worker::{
    DEFAULT_WATERMARK, EpochCanceller, MemLimiter, WORKER_HARD_CAP, WorkerConfig, default_workers,
};

pub const DEFAULT_APP_ID: &str = "dev.zenith.app";

#[derive(Debug, Clone, Default)]
pub struct Opts {
    pub cwasm: PathBuf,
    pub headless: bool,
    pub max_frames: Option<u64>,
    pub idle_test_ms: Option<u64>,
    pub mock_clipboard: bool,
    /// `--profile scoped|strict|host` (default: `scoped`).
    pub profile: CapabilityProfile,
    /// `--app-id <reverse-dns>` (default: `"dev.zenith.app"`).
    pub app_id: Option<String>,
    pub expect_compat_hash: Option<String>,
    pub expect_wasm_blake3: Option<String>,
    pub expect_world: Option<ExpectedWorld>,
    pub no_clipboard: bool,
    pub no_workers: bool,
    pub inject_smoke_events: bool,
    #[cfg(debug_assertions)]
    pub skip_meta_check: bool,
    pub check_only: bool,
    /// `--workers N` (validated 1..=MAX_WORKERS); `None` -> `default_workers()`.
    pub workers: Option<usize>,
    /// `--worker-hard-cap-mib N` (validated 1..=512); `None` -> 128 MiB.
    pub worker_hard_cap_mib: Option<u64>,
    /// `--worker-watermark-mib N` (validated 1..=worker_hard_cap_mib); `None` -> min(32, hard_cap) MiB.
    pub worker_watermark_mib: Option<u64>,
    /// `--open PATH` (repeatable), in command-line order.
    pub open: Vec<PathBuf>,
    pub guest_args: Vec<String>,
    /// Filled by [`Opts::resolve_startup_files`]: delivered as `file-opened`
    /// before the first `update` in both headless and windowed modes.
    pub startup_files: Vec<StartupFile>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupFile {
    pub path: PathBuf,
    /// From `--open` (failure to open is fatal) vs. a positional guest arg
    /// (failure is reported and skipped: it may not have been meant as a file).
    pub explicit: bool,
}

/// Guest args that name files to open: not a flag, not a number (so values
/// such as `--bench-frames 600` stay plain argv), and `is_file` (existing
/// regular file, so `--dir /tmp` is skipped).
pub fn positional_file_args(guest_args: &[String], is_file: impl Fn(&Path) -> bool) -> Vec<PathBuf> {
    guest_args
        .iter()
        .filter(|a| !a.is_empty() && !a.starts_with('-') && a.parse::<f64>().is_err())
        .map(PathBuf::from)
        .filter(|p| is_file(p))
        .collect()
}

/// `--open` files (validated) followed by positional files, de-duplicated by
/// canonical path.
pub fn resolve_startup_files(
    open: &[PathBuf],
    guest_args: &[String],
) -> Result<Vec<StartupFile>> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    let mut add = |path: &Path, explicit: bool| {
        let key = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if seen.insert(key) {
            out.push(StartupFile {
                path: path.to_path_buf(),
                explicit,
            });
        }
    };
    for p in open {
        match std::fs::metadata(p) {
            Ok(m) if m.is_file() => add(p, true),
            Ok(_) => bail!("--open {}: not a regular file", p.display()),
            Err(e) => bail!("--open {}: {e}", p.display()),
        }
    }
    for p in positional_file_args(guest_args, |p| p.is_file()) {
        add(&p, false);
    }
    Ok(out)
}

impl Opts {
    /// Validate `--open` paths (clear startup error if missing / not a regular
    /// file) and detect positional file args after `--`.
    pub fn resolve_startup_files(&mut self) -> Result<()> {
        self.startup_files = resolve_startup_files(&self.open, &self.guest_args)?;
        Ok(())
    }

    /// Guest argv (UI and workers): `zenith-app` + everything after `--`.
    pub fn guest_argv(&self) -> Vec<String> {
        let mut args = vec!["zenith-app".to_string()];
        args.extend(self.guest_args.iter().cloned());
        args
    }

    // Used for the Linux window class and the Windows AppUserModelID; macOS takes the ID
    // from the app bundle. This also covers `DEFAULT_APP_ID`, which is only used here.
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    pub fn app_id(&self) -> &str {
        self.app_id.as_deref().unwrap_or(DEFAULT_APP_ID)
    }

    pub fn worker_hard_cap_bytes(&self) -> u64 {
        self.worker_hard_cap_mib
            .map_or(WORKER_HARD_CAP, |m| m << 20)
    }

    pub fn worker_config(&self) -> WorkerConfig {
        let hard_cap_bytes = self.worker_hard_cap_bytes();
        let watermark_bytes = self
            .worker_watermark_mib
            .map_or_else(|| DEFAULT_WATERMARK.min(hard_cap_bytes), |m| m << 20);
        WorkerConfig {
            threads: self.workers.unwrap_or_else(default_workers),
            watermark_bytes,
            hard_cap_bytes,
            args: self.guest_argv(),
        }
    }
}

pub struct Session {
    // Field order is drop order: the runner (store, which holds the only poll
    // notifier) must go before the poll thread is joined.
    pub runner: Runner,
    pub services: Arc<Services>,
    pub profile: HostProfile,
    pub redraw_flag: Arc<std::sync::atomic::AtomicBool>,
    /// Shared with `SystemState::focused`: the windowed driver stores every
    /// `WindowEvent::Focused` here, and clipboard requests are refused while false.
    pub focus_flag: Arc<std::sync::atomic::AtomicBool>,
    _poll_thread: PollThread,
}

/// Authenticated Wasmtime [`Engine`] and deserialized [`Component`], ready for
/// [`start_session_with`]. Independent of any window or GPU, so the windowed
/// driver builds this on a background thread while creating the window and
/// initializing wgpu.
pub struct LoadedComponent {
    pub engine: Engine,
    pub component: Component,
}

/// Authenticate `.cwasm.meta` (unless debug `--skip-meta-check`), create the
/// shared Wasmtime [`Engine`], and deserialize the `.cwasm` component from the
/// authenticated in-memory snapshot.
pub fn load_component(opts: &Opts) -> Result<LoadedComponent> {
    startup::mark(Phase::LoadStart);
    // Verify `.cwasm.meta` v2 and snapshot `.cwasm` bytes BEFORE creating the Engine
    // so `debug_symbols` matches the artifact and deserialization has zero TOCTOU.
    #[cfg(debug_assertions)]
    let skip_meta_check = opts.skip_meta_check;
    #[cfg(not(debug_assertions))]
    let skip_meta_check = false;
    let verified = crate::meta::verify_for_host(
        &opts.cwasm,
        opts.expect_compat_hash.as_deref(),
        opts.expect_wasm_blake3.as_deref(),
        skip_meta_check,
    )?;
    startup::mark(Phase::MetaVerified);
    let debug_symbols = verified.as_ref().is_some_and(|a| a.meta.debug_symbols);

    // The single shared engine: UI store, worker stores, and every cancel token.
    let engine = build_engine_with(EngineOpts {
        debug_symbols,
        worker_hard_cap_bytes: opts.worker_hard_cap_bytes(),
    })?;
    startup::mark(Phase::EngineBuilt);
    let component = match &verified {
        Some(artifact) => crate::meta::deserialize_verified(&engine, artifact, &opts.cwasm)?,
        #[cfg(debug_assertions)]
        None => crate::meta::load_unverified_test_only(&engine, &opts.cwasm)?,
        #[cfg(not(debug_assertions))]
        None => unreachable!("verify_for_host never skips verification in release builds"),
    };
    startup::mark(Phase::ComponentDeserialized);
    Ok(LoadedComponent { engine, component })
}

/// Background handle for [`load_component`] used by the windowed driver to
/// overlap `.cwasm` verification and deserialization with window + GPU setup.
/// Joins cleanly on drop if window/GPU creation fails before [`Self::join`].
pub struct ComponentPreload(Option<std::thread::JoinHandle<Result<LoadedComponent>>>);

impl ComponentPreload {
    pub fn spawn(opts: &Opts) -> Self {
        let opts = opts.clone();
        let handle = std::thread::Builder::new()
            .name("zenith-load".into())
            .spawn(move || load_component(&opts))
            .ok();
        Self(handle)
    }

    pub fn join(mut self, opts: &Opts) -> Result<LoadedComponent> {
        match self.0.take() {
            Some(handle) => join_loader_handle(handle),
            None => load_component(opts),
        }
    }
}

impl Drop for ComponentPreload {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            let _ = handle.join();
        }
    }
}

fn join_loader_handle<T>(handle: std::thread::JoinHandle<Result<T>>) -> Result<T> {
    match handle.join() {
        Ok(res) => res,
        Err(payload) => {
            let msg = payload
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                .unwrap_or("unknown panic");
            bail!("component loader thread panicked: {msg}")
        }
    }
}

/// Engine + store + instance, wired to `gpu` and (optionally) a real window.
/// Loads the component synchronously on the caller's thread (used by headless).
pub fn start_session(
    opts: &Opts,
    signal: Arc<WakeSignal>,
    window: Option<Arc<Window>>,
    gpu: &Gpu,
) -> Result<Session> {
    let loaded = load_component(opts)?;
    start_session_with(opts, loaded, signal, window, gpu)
}

/// Store + instance wired to `gpu` and (optionally) a real window, using a
/// preloaded [`LoadedComponent`].
pub fn start_session_with(
    opts: &Opts,
    loaded: LoadedComponent,
    signal: Arc<WakeSignal>,
    window: Option<Arc<Window>>,
    gpu: &Gpu,
) -> Result<Session> {
    let LoadedComponent { engine, component } = loaded;

    let tokio_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(16)
        .thread_name("zenith-tokio")
        .enable_time()
        .build()?;
    let clipboard = ClipboardHandle::spawn(if opts.mock_clipboard || opts.no_clipboard {
        ClipboardMode::Mock
    } else {
        ClipboardMode::Os
    });
    let services = Arc::new(Services::new(signal, tokio_rt.handle().clone(), clipboard));

    let args = opts.guest_argv();
    let wasi = WasiCtx::builder()
        .inherit_stdio()
        .allow_blocking_current_thread(true)
        .args(&args)
        .env("ZENITH_MODE", if opts.headless { "headless" } else { "windowed" })
        .env("ZENITH_PROFILE", opts.profile.as_env())
        .env(
            "ZENITH_WORKER_HARD_CAP_MIB",
            (opts.worker_hard_cap_bytes() >> 20).to_string(),
        )
        .build();

    let (poll_notifier, poll_thread) = PollThread::spawn(Arc::clone(&gpu.global))?;
    let shell = ShellState::new(window.clone(), gpu.surface_config());
    let redraw_flag = Arc::clone(&shell.redraw_requested);
    // Without a window there is no focus, so headless runs get the mock clipboard only.
    let focused = window.as_ref().map_or(opts.mock_clipboard, |w| w.has_focus());
    let system = SystemState::with_policy(!opts.headless, !opts.no_clipboard, focused);
    let focus_flag = Arc::clone(&system.focused);
    let profile = HostProfile::new(opts.profile);
    let state = HostState {
        wasi,
        table: Default::default(),
        services: Arc::clone(&services),
        profile: profile.clone(),
        shell,
        system,
        gpu: gpu.shared(poll_notifier),
        canceller: EpochCanceller::with_tokio(engine.clone(), tokio_rt.handle().clone()),
        limiter: MemLimiter::new(POOL_MAX_MEMORY_BYTES as u64),
        workers: None,
        workers_disabled: opts.no_workers,
    };
    // CLI files: queued (not counted as in flight) so the first `update` drains them.
    let with_parent = profile.profile.grants_parent_dir();
    for f in &opts.startup_files {
        match open_user_file(&f.path, with_parent, &profile.protected_dirs) {
            Ok(p) => services.push_unsolicited(Completion::FileOpened(p)),
            Err(e) if f.explicit => bail!("--open {}: {e}", f.path.display()),
            Err(e) => eprintln!("zenith-host: guest arg {}: not opened: {e}", f.path.display()),
        }
    }
    let runner = Runner::new(
        engine,
        component,
        state,
        tokio_rt,
        opts.worker_config(),
        opts.no_workers,
        opts.expect_world,
    )?;
    Ok(Session {
        runner,
        services,
        profile,
        redraw_flag,
        focus_flag,
        _poll_thread: poll_thread,
    })
}

/// Synthetic input exercising every discrete kind plus pointer coalescing.
pub fn inject_smoke_events(q: &mut InputQueue, services: &Services) {
    let mut push = |e: InputEvent| q.push(services.now_ns(), e);
    push(InputEvent::Focused(true));
    push(InputEvent::PointerMoved((10.0, 10.0)));
    push(InputEvent::PointerMoved((20.0, 20.0)));
    push(InputEvent::PointerMoved((30.0, 30.0))); // -> coalesced into one sample
    push(InputEvent::PointerButton((0, true, Modifiers::empty())));
    push(InputEvent::PointerButton((0, false, Modifiers::empty())));
    push(InputEvent::Scroll((0.0, -1.0, false)));
    push(InputEvent::Scroll((0.0, -12.5, true)));
    for pressed in [true, false] {
        push(InputEvent::Key(KeyEvent {
            physical_code: 0x04, // HID 'A'
            logical_text: pressed.then(|| "A".to_string()),
            pressed,
            repeat: false,
            mods: Modifiers::SHIFT,
        }));
    }
    push(InputEvent::Ime(ImeEvent::Enabled));
    push(InputEvent::Ime(ImeEvent::Preedit(("にほん".into(), Some((0, 9))))));
    push(InputEvent::Ime(ImeEvent::Commit("日本".into())));
    push(InputEvent::Ime(ImeEvent::Disabled));
    push(InputEvent::PointerMoved((40.0, 40.0)));
}

/// Whole-process CPU time (all threads), nanosecond resolution.
pub fn process_cpu_ns() -> u64 {
    #[cfg(unix)]
    {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: valid out-pointer; CLOCK_PROCESS_CPUTIME_ID is supported on Linux and macOS 10.12+.
        unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut ts) };
        ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
    }
    #[cfg(target_os = "windows")]
    {
        crate::win_platform::process_cpu_ns_windows()
    }
}

pub fn peak_rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    status
        .lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))
        .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
}

#[derive(Default)]
pub struct FrameTimes {
    samples: Vec<Duration>,
}

impl FrameTimes {
    pub fn push(&mut self, d: Duration) {
        self.samples.push(d);
    }
    pub fn summary(&self) -> String {
        if self.samples.is_empty() {
            return "n/a".into();
        }
        let mut v: Vec<f64> = self.samples.iter().map(|d| d.as_secs_f64() * 1e3).collect();
        v.sort_by(|a, b| a.total_cmp(b));
        let p = |q: f64| v[((v.len() - 1) as f64 * q).round() as usize];
        format!(
            "n={} p50={:.3}ms p95={:.3}ms p99={:.3}ms max={:.3}ms",
            v.len(),
            p(0.50),
            p(0.95),
            p(0.99),
            v[v.len() - 1]
        )
    }
}

/// Idle-CPU measurement window (process CPU / wall time).
pub struct IdleProbe {
    cpu0: u64,
    t0: std::time::Instant,
}

impl IdleProbe {
    pub fn start() -> Self {
        Self {
            cpu0: process_cpu_ns(),
            t0: std::time::Instant::now(),
        }
    }
    pub fn elapsed(&self) -> Duration {
        self.t0.elapsed()
    }
    /// (wall ms, cpu ms, cpu % of one core)
    pub fn finish(self) -> (f64, f64, f64) {
        let wall = self.t0.elapsed().as_secs_f64() * 1e3;
        let cpu = (process_cpu_ns() - self.cpu0) as f64 / 1e6;
        (wall, cpu, if wall > 0.0 { cpu / wall * 100.0 } else { 0.0 })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    struct UniqueDir(PathBuf);
    impl UniqueDir {
        fn new(tag: &str) -> Self {
            let pid = std::process::id();
            for seq in 0u64..1024 {
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos());
                let p = std::env::temp_dir().join(format!("zenith-{tag}-{pid}-{nanos}-{seq}"));
                match std::fs::create_dir(&p) {
                    Ok(()) => return Self(p),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("failed to create temp dir {}: {e}", p.display()),
                }
            }
            panic!("exhausted attempts to create unique temp dir for {tag}");
        }
    }
    impl Drop for UniqueDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn positional_detection_skips_flags_flag_values_dirs_and_numbers() {
        let ga = args(&["--dir", "/tmp", "--bench-frames", "600", "img.png", "-v", "1e3", ""]);
        // Even if every path "exists as a file", flags and numbers are never opened.
        let all = positional_file_args(&ga, |_| true);
        assert_eq!(all, vec![PathBuf::from("/tmp"), PathBuf::from("img.png")]);
        // Real filesystem: `/tmp` is a directory, not a regular file.
        let dir = UniqueDir::new("cli");
        let img = dir.0.join("img.png");
        std::fs::write(&img, b"x").unwrap();
        let ga = args(&["--dir", "/tmp", "--bench-frames", "600", img.to_str().unwrap()]);
        assert_eq!(positional_file_args(&ga, |p| p.is_file()), vec![img.clone()]);

        // --open + positional of the same file (different spelling) => delivered once, explicit.
        let alias = dir.0.join(".").join("img.png");
        let ga = args(&["--dir", "/tmp", alias.to_str().unwrap()]);
        let r = resolve_startup_files(std::slice::from_ref(&img), &ga).unwrap();
        assert_eq!(r, vec![StartupFile { path: img.clone(), explicit: true }]);
        let r = resolve_startup_files(&[], &ga).unwrap();
        assert_eq!(r, vec![StartupFile { path: alias, explicit: false }]);

        // Explicit --open must exist and be a regular file.
        let e = resolve_startup_files(&[dir.0.join("missing")], &[]).unwrap_err();
        assert!(e.to_string().contains("--open"), "{e}");
        let e = resolve_startup_files(std::slice::from_ref(&dir.0), &[]).unwrap_err();
        assert!(e.to_string().contains("not a regular file"), "{e}");
    }

    #[test]
    fn loader_handle_propagates_ok_err_and_panics() {
        let ok = std::thread::spawn(|| Ok::<u32, wasmtime::Error>(42));
        assert_eq!(join_loader_handle(ok).unwrap(), 42);

        let err = std::thread::spawn(|| -> Result<u32> { bail!("meta mismatch") });
        let e = join_loader_handle(err).unwrap_err();
        assert!(e.to_string().contains("meta mismatch"), "{e}");

        let panicked = std::thread::spawn(|| -> Result<u32> { panic!("boom") });
        let e = join_loader_handle(panicked).unwrap_err();
        assert!(e.to_string().contains("component loader thread panicked: boom"), "{e}");
    }
}
