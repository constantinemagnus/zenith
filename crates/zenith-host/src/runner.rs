//! The proven M1 main-thread runner.
//!
//! The `Store<HostState>` lives inside ONE long-lived `Pin<Box<dyn Future>>`
//! that runs `store.run_concurrent(...)`. The host loop (winit or headless)
//! hands it one `HostMsg` at a time through a mailbox and polls it on the main
//! thread with a coalesced waker until the matching reply appears:
//!
//! * waker -> `WakeSignal::notify` -> (a) zero-spin `Condvar` wakeup for the
//!   bounded synchronous wait in [`Runner::call`], (b) at most one in-flight
//!   `EventLoopProxy<HostWake>` event for the winit loop.
//! * `let _guard = self.tokio_rt.enter();` at the top of every poll, so
//!   wasmtime-wasi p3 host futures can reach the Tokio reactor/blocking pool.

use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use wasmtime::component::{Accessor, Component, HasSelf, Linker, Resource};
use wasmtime::{
    Config, Engine, InstanceAllocationStrategy, PoolingAllocationConfig, Result, Store,
    UpdateDeadline, bail, format_err,
};
use winit::event_loop::EventLoopProxy;

use zenith_webgpu::TextureView;

use crate::bindings::exports::zenith::desktop::app::{Action, GuestIndices as AppIndices};
use crate::bindings::zenith::desktop as pd;
use crate::bindings::zenith::desktop::shell::{InputEvent, Sample};
use crate::shell::HostWindow;
use crate::startup::{self, Phase};
use crate::state::HostState;
use crate::worker::{EpochCanceller, WorkerConfig, WorkerPool};

/// Bounded wait for one synchronous export call (guards against a wedged host future).
const CALL_TIMEOUT: Duration = Duration::from_secs(30);

/// winit user event: "the runner or a worker has something for you".
#[derive(Debug, Clone, Copy)]
pub struct HostWake;

/// Coalesced wake signal shared by the runner waker and all Option-A workers.
pub struct WakeSignal {
    flag: Mutex<bool>,
    cv: Condvar,
    proxy: Mutex<Option<EventLoopProxy<HostWake>>>,
    proxy_pending: AtomicBool,
    pub notifies: AtomicU64,
    pub proxy_sends: AtomicU64,
}

impl WakeSignal {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            flag: Mutex::new(false),
            cv: Condvar::new(),
            proxy: Mutex::new(None),
            proxy_pending: AtomicBool::new(false),
            notifies: AtomicU64::new(0),
            proxy_sends: AtomicU64::new(0),
        })
    }

    pub fn set_proxy(&self, proxy: EventLoopProxy<HostWake>) {
        *self.proxy.lock().unwrap() = Some(proxy);
    }

    pub fn notify(&self) {
        self.notifies.fetch_add(1, Ordering::Relaxed);
        *self.flag.lock().unwrap() = true;
        self.cv.notify_all();
        // Coalesce: at most one HostWake in flight until the loop acknowledges it.
        if !self.proxy_pending.swap(true, Ordering::AcqRel) {
            if let Some(p) = self.proxy.lock().unwrap().as_ref() {
                self.proxy_sends.fetch_add(1, Ordering::Relaxed);
                let _ = p.send_event(HostWake);
            } else {
                self.proxy_pending.store(false, Ordering::Release);
            }
        }
    }

    /// Called by the winit loop when it handles a `HostWake`.
    pub fn ack_proxy(&self) {
        self.proxy_pending.store(false, Ordering::Release);
    }

    fn clear(&self) {
        *self.flag.lock().unwrap() = false;
    }

    /// Block (no spinning) until notified or `timeout` passes. Consumes the flag.
    pub fn wait_timeout(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut g = self.flag.lock().unwrap();
        while !*g {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            g = self.cv.wait_timeout(g, deadline - now).unwrap().0;
        }
        std::mem::replace(&mut *g, false)
    }
}

impl std::task::Wake for WakeSignal {
    fn wake(self: Arc<Self>) {
        self.notify();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.notify();
    }
}

pub enum HostMsg {
    Init,
    Update(Vec<Sample>),
    /// `view`: the wgpu-core swapchain view id, lent to the guest for this one call.
    Draw {
        generation: u64,
        view: wgpu_core::id::TextureViewId,
    },
    Shutdown,
}

#[derive(Debug)]
pub enum HostReply {
    Done,
    Action(Action),
}

#[derive(Default)]
struct Mailbox {
    inbox: Option<HostMsg>,
    reply: Option<Result<HostReply>>,
    waker: Option<Waker>,
}

#[derive(Default, Debug, Clone)]
pub struct RunnerStats {
    pub calls: u64,
    pub polls: u64,
    pub waits: u64,
    pub table_len_min: usize,
    pub table_len_max: usize,
    pub table_len_last: usize,
    pub views_lent: u64,
    pub views_revoked: u64,
    /// Passes / encoders / command buffers on the swapchain view that a `draw`
    /// left behind and the host released (0 for a well-behaved guest).
    pub swapchain_leaks: u64,
}

pub struct Runner {
    fut: Option<Pin<Box<dyn Future<Output = Result<()>>>>>,
    mailbox: Arc<Mutex<Mailbox>>,
    signal: Arc<WakeSignal>,
    waker: Waker,
    /// `Option` only so `Drop` can shut it down with a bound (see below).
    tokio_rt: Option<tokio::runtime::Runtime>,
    /// `None` for a plain `desktop` component or when `--no-workers` is set.
    workers: Option<WorkerPool>,
    workers_disabled: bool,
    canceller: Arc<EpochCanceller>,
    pub epoch_callbacks: Arc<AtomicU64>,
    stats: Arc<Mutex<RunnerStats>>,
}

/// Expected component world for `--expect-world`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpectedWorld {
    Desktop,
    DesktopWithWorkers,
}

/// Validate a deserialized component's `worker-entry` export against `--expect-world`.
pub fn validate_expected_world(
    expected: Option<ExpectedWorld>,
    exports_worker: bool,
) -> Result<()> {
    match (expected, exports_worker) {
        (Some(ExpectedWorld::Desktop), true) => bail!(
            "--expect-world desktop rejected component: it exports `{}`",
            crate::worker::WORKER_ENTRY_EXPORT
        ),
        (Some(ExpectedWorld::DesktopWithWorkers), false) => bail!(
            "--expect-world desktop-with-workers rejected component: missing export `{}`",
            crate::worker::WORKER_ENTRY_EXPORT
        ),
        _ => Ok(()),
    }
}

/// Largest `--workers` value the instance pool is sized for.
pub const MAX_WORKERS: usize = 16;
/// Component instances the pool can hold at once: 1 UI store + every worker
/// store + headroom. Recycling drops a worker's store before re-instantiating,
/// so a recycle never holds two slots.
const POOL_STORES: u32 = 1 + MAX_WORKERS as u32 + 3;
/// Per-memory ceiling for the UI store (256 MiB, DEC-011) and default floor for
/// the pooling allocator. Workers may be configured up to 512 MiB via
/// `--worker-hard-cap-mib`, while the UI store's [`MemLimiter`] remains pinned
/// at `POOL_MAX_MEMORY_BYTES`.
pub const POOL_MAX_MEMORY_BYTES: usize = 256 << 20;
/// Per-table element ceiling (a `wasm32-wasip3` egui guest uses ~1.2k).
const POOL_TABLE_ELEMENTS: usize = 64 * 1024;

/// Options controlling shared [`Engine`] creation so it matches the verified
/// `.cwasm.meta` sidecar and configured worker hard cap.
#[derive(Debug, Clone, Copy)]
pub struct EngineOpts {
    pub debug_symbols: bool,
    pub worker_hard_cap_bytes: u64,
}

impl Default for EngineOpts {
    fn default() -> Self {
        Self {
            debug_symbols: false,
            worker_hard_cap_bytes: crate::worker::WORKER_HARD_CAP,
        }
    }
}

/// One `wasm32-wasip3` component is 3 core instances (main + shim + fixups),
/// 1 memory and 2 tables; the per-component limits leave ~4x headroom for other
/// toolchains, and the totals cap the whole pool.
fn pooling_config(worker_hard_cap_bytes: u64) -> PoolingAllocationConfig {
    let max_mem = POOL_MAX_MEMORY_BYTES.max(
        usize::try_from(worker_hard_cap_bytes).unwrap_or(POOL_MAX_MEMORY_BYTES),
    );
    let mut p = PoolingAllocationConfig::new();
    p.total_component_instances(POOL_STORES)
        .max_core_instances_per_component(16)
        .total_core_instances(POOL_STORES * 8)
        .max_memories_per_component(4)
        .max_memories_per_module(1)
        .total_memories(POOL_STORES * 2)
        .max_memory_size(max_mem)
        .max_tables_per_component(8)
        .max_tables_per_module(2)
        .total_tables(POOL_STORES * 4)
        .table_elements(POOL_TABLE_ELEMENTS)
        // Fibers for `run_concurrent` tasks (UI) and `call_async` (workers).
        .total_stacks(POOL_STORES * 4);
    p
}

/// Engine contract shared with `zenith-compile` (must match the `.cwasm`).
///
/// DEC-002: `epoch_interruption(true)` is unconditionally enabled.
/// The pooling allocator changes only how instances are allocated, not the
/// compiled-code tunables, so artifacts from `zenith-compile` stay compatible
/// (Wasmtime's own check in `Component::deserialize` enforces this).
pub fn build_engine_with(opts: EngineOpts) -> Result<Engine> {
    let mut config = Config::new();
    config.wasm_component_model(true);
    config.wasm_component_model_async(true);
    config.concurrency_support(true);
    config.epoch_interruption(true);
    config.debug_symbols(opts.debug_symbols);
    config.allocation_strategy(InstanceAllocationStrategy::Pooling(pooling_config(
        opts.worker_hard_cap_bytes,
    )));
    Engine::new(&config)
}

#[cfg(test)]
pub fn build_engine() -> Result<Engine> {
    build_engine_with(EngineOpts::default())
}

/// UI linker: covers both `desktop` and `desktop-with-workers` imports.
pub fn build_linker(engine: &Engine) -> Result<Linker<HostState>> {
    let mut linker = Linker::<HostState>::new(engine);
    crate::host_fs::add_wasi_p3_to_linker(&mut linker)?;
    zenith_webgpu::add_to_linker(&mut linker)?;
    crate::blob::add_to_linker(&mut linker)?;
    crate::host_fs::add_to_linker(&mut linker)?;
    crate::worker::add_to_linker(&mut linker)?;
    pd::gpu_bridge::add_to_linker::<HostState, HasSelf<HostState>>(&mut linker, |s| s)?;
    pd::shell::add_to_linker::<HostState, HasSelf<HostState>>(&mut linker, |s| s)?;
    pd::system::add_to_linker::<HostState, HasSelf<HostState>>(&mut linker, |s| s)?;
    Ok(linker)
}

fn next_msg(mailbox: &Arc<Mutex<Mailbox>>) -> impl Future<Output = HostMsg> + '_ {
    poll_fn(move |cx| {
        let mut m = mailbox.lock().unwrap();
        match m.inbox.take() {
            Some(msg) => Poll::Ready(msg),
            None => {
                m.waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    })
}

fn record_table(stats: &Mutex<RunnerStats>, len: usize) {
    let mut s = stats.lock().unwrap();
    if s.calls == 0 || len < s.table_len_min {
        s.table_len_min = len;
    }
    s.table_len_max = s.table_len_max.max(len);
    s.table_len_last = len;
    s.calls += 1;
}

impl Runner {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        engine: Engine,
        component: Component,
        mut state: HostState,
        tokio_rt: tokio::runtime::Runtime,
        worker_cfg: WorkerConfig,
        no_workers: bool,
        expect_world: Option<ExpectedWorld>,
    ) -> Result<Self> {
        let signal = Arc::clone(&state.services.signal);
        let canceller = Arc::clone(&state.canceller);
        validate_expected_world(expect_world, crate::worker::exports_worker_entry(&component))?;
        let linker = build_linker(&engine)?;
        let pre = linker.instantiate_pre(&component)?;
        let app_indices = AppIndices::new(&pre)?;
        // `desktop-with-workers`: one pre-linked worker instance, same component + engine.
        // Suppressed when `--no-workers` is set.
        state.workers_disabled = no_workers;
        let workers = if no_workers {
            None
        } else {
            match crate::worker::prelink(&engine, &component)? {
                Some(prelinked) => {
                    let pool = WorkerPool::start(
                        worker_cfg,
                        engine.clone(),
                        prelinked,
                        Arc::clone(&state.services),
                        state.profile.clone(),
                        Arc::clone(&canceller),
                    )?;
                    state.workers = Some(pool.handle());
                    Some(pool)
                }
                None => None,
            }
        };

        startup::mark(Phase::Linked);

        let mut store = Store::new(&engine, state);
        // M14 (DEC-011): keep the UI store strictly capped at 256 MiB even when
        // `--worker-hard-cap-mib` expands the pooling ceiling for workers.
        store.limiter(|s| &mut s.limiter);
        let epoch_callbacks = Arc::new(AtomicU64::new(0));
        // DEC-002: M3 selective-preemption contract (UI store never preempted).
        store.set_epoch_deadline(1);
        let cb = Arc::clone(&epoch_callbacks);
        store.epoch_deadline_callback(move |_| {
            cb.fetch_add(1, Ordering::Relaxed);
            Ok(UpdateDeadline::Continue(1))
        });
        let window = store.data_mut().table.push(HostWindow { id: 1 })?;
        let win_rep = window.rep();

        let mailbox = Arc::new(Mutex::new(Mailbox::default()));
        let stats = Arc::new(Mutex::new(RunnerStats::default()));
        let (mb, st) = (Arc::clone(&mailbox), Arc::clone(&stats));
        let fut = async move {
            let instance = pre.instantiate_async(&mut store).await?;
            let app = app_indices.load(&mut store, &instance)?;
            startup::mark(Phase::Instantiated);
            store
                .run_concurrent(async move |accessor: &Accessor<HostState>| -> Result<()> {
                    let win = || Resource::<HostWindow>::new_borrow(win_rep);
                    loop {
                        let msg = next_msg(&mb).await;
                        let shutdown = matches!(msg, HostMsg::Shutdown);
                        let reply: Result<HostReply> = match msg {
                            HostMsg::Init => app.call_init(accessor, win()).await.map(|()| HostReply::Done),
                            HostMsg::Update(mut samples) => {
                                match accessor.with(|mut a| {
                                    let st = a.data_mut();
                                    // `window.surface-config` tracks the last delivered `resized`.
                                    if let Some(cfg) = samples.iter().rev().find_map(|s| match &s.event {
                                        InputEvent::Resized(c) => Some(*c),
                                        _ => None,
                                    }) {
                                        st.shell.surface = cfg;
                                    }
                                    st.drain_completions_into(&mut samples)
                                }) {
                                    Ok(()) => {
                                        if startup::enabled()
                                            && samples.iter().any(|s| {
                                                matches!(&s.event, InputEvent::WorkerDone((_, Ok(_))))
                                            })
                                        {
                                            startup::mark(Phase::WorkerResultDelivered);
                                        }
                                        app.call_update(accessor, win(), samples)
                                            .await
                                            .map(HostReply::Action)
                                    }
                                    Err(e) => Err(e),
                                }
                            }
                            HostMsg::Draw { generation, view } => {
                                // Track objects that reference the view, then lend it as a fresh
                                // borrowed handle (dropping it never releases the host's view)
                                // for exactly one call...
                                let lent = accessor.with(|mut a| {
                                    let st = a.data_mut();
                                    let stale = st.gpu.swapchain.begin_frame(view);
                                    debug_assert_eq!(stale.total(), 0, "end_frame was skipped");
                                    zenith_webgpu::host::push_borrowed_texture_view(
                                        &mut st.table,
                                        &st.gpu.global,
                                        view,
                                    )
                                });
                                let r = match &lent {
                                    Ok(lent) => {
                                        st.lock().unwrap().views_lent += 1;
                                        app.call_draw(
                                            accessor,
                                            win(),
                                            generation,
                                            Resource::<TextureView>::new_borrow(lent.rep()),
                                        )
                                        .await
                                    }
                                    Err(_) => Ok(()),
                                };
                                // ...then, returned or trapped: release leaked passes, unfinished
                                // encoders and unsubmitted command buffers on the view, and only
                                // then revoke the handle (before `Gpu::frame` drops the view and
                                // presents/discards). Any later use of that handle index fails
                                // table lookup.
                                let revoked = accessor.with(|mut a| {
                                    let st = a.data_mut();
                                    let leaks = st.gpu.swapchain.end_frame();
                                    lent.and_then(|lent| Ok(st.table.delete(lent)?)).map(|_| leaks)
                                });
                                match revoked {
                                    Ok(leaks) => {
                                        let mut s = st.lock().unwrap();
                                        s.views_revoked += 1;
                                        if leaks.total() > 0 {
                                            if s.swapchain_leaks == 0 {
                                                eprintln!(
                                                    "zenith-host: draw left {} pass(es), {} encoder(s), {} command buffer(s) on the swapchain view; released them",
                                                    leaks.passes, leaks.encoders, leaks.command_buffers
                                                );
                                            }
                                            s.swapchain_leaks += leaks.total() as u64;
                                        }
                                        r.map(|()| HostReply::Done)
                                    }
                                    Err(e) => r.and(Err(e)),
                                }
                            }
                            HostMsg::Shutdown => app.call_shutdown(accessor).await.map(|()| HostReply::Done),
                        };
                        let len = accessor.with(|mut a| a.data_mut().table.len());
                        record_table(&st, len);
                        let failed = reply.is_err();
                        mb.lock().unwrap().reply = Some(reply);
                        if shutdown || failed {
                            return Ok(());
                        }
                    }
                })
                .await?
        };

        let waker = Waker::from(Arc::clone(&signal));
        Ok(Self {
            fut: Some(Box::pin(fut)),
            mailbox,
            signal,
            waker,
            tokio_rt: Some(tokio_rt),
            workers,
            workers_disabled: no_workers,
            canceller,
            epoch_callbacks,
            stats,
        })
    }

    pub fn is_finished(&self) -> bool {
        self.fut.is_none()
    }

    pub fn stats(&self) -> RunnerStats {
        self.stats.lock().unwrap().clone()
    }

    /// One-line worker-pool summary for the shutdown report.
    pub fn worker_report(&self) -> String {
        let bumps = self.canceller.bumps();
        match &self.workers {
            Some(pool) => format!("{} epoch_bumps={bumps}", pool.snapshot()),
            None if self.workers_disabled => {
                format!("workers: disabled (--no-workers) epoch_bumps={bumps}")
            }
            None => format!("workers: none (component has no worker-entry export) epoch_bumps={bumps}"),
        }
    }

    /// Poll the long-lived store future once on the current (main) thread.
    pub fn poll_runner(&mut self) -> Result<()> {
        let _guard = self.tokio_rt.as_ref().expect("runtime alive").enter();
        let Some(fut) = self.fut.as_mut() else {
            return Ok(());
        };
        self.stats.lock().unwrap().polls += 1;
        let mut cx = Context::from_waker(&self.waker);
        if let Poll::Ready(r) = fut.as_mut().poll(&mut cx) {
            self.fut = None;
            r?;
        }
        Ok(())
    }

    /// Deliver one message and drive the store until its reply is ready.
    pub fn call(&mut self, msg: HostMsg) -> Result<HostReply> {
        if self.fut.is_none() {
            bail!("guest runner has already exited");
        }
        {
            let mut m = self.mailbox.lock().unwrap();
            m.inbox = Some(msg);
            if let Some(w) = m.waker.take() {
                w.wake();
            }
        }
        let deadline = Instant::now() + CALL_TIMEOUT;
        loop {
            self.signal.clear();
            self.poll_runner()?;
            if let Some(reply) = self.mailbox.lock().unwrap().reply.take() {
                return reply;
            }
            if self.fut.is_none() {
                bail!("guest runner exited without replying");
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(format_err!("guest call did not complete within {CALL_TIMEOUT:?}"));
            }
            self.stats.lock().unwrap().waits += 1;
            self.signal.wait_timeout(deadline - now);
        }
    }

    pub fn update(&mut self, samples: Vec<Sample>) -> Result<Action> {
        match self.call(HostMsg::Update(samples))? {
            HostReply::Action(a) => Ok(a),
            r => bail!("unexpected reply to update: {r:?}"),
        }
    }
}

impl Drop for Runner {
    fn drop(&mut self) {
        // Drop the store (and every resource it owns) before the runtime.
        self.fut = None;
        // Then the worker pool: bounded shutdown (preempts running tasks via the
        // epoch, detaches threads stuck in blocking host calls). Its threads use
        // the Tokio handle, so this precedes the runtime shutdown below.
        self.workers = None;
        // A plain `Runtime` drop waits forever for blocking-pool jobs, e.g. a
        // native file dialog the user never closed. Bound it instead.
        if let Some(rt) = self.tokio_rt.take() {
            rt.shutdown_timeout(Duration::from_millis(250));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasmtime::ResourceLimiter;

    #[test]
    fn ui_limiter_stays_at_256_mib_when_worker_cap_is_512_mib() {
        // Engine builds cleanly with 512 MiB worker cap (expanding pooling max_memory_size).
        let _engine = build_engine_with(EngineOpts {
            debug_symbols: false,
            worker_hard_cap_bytes: 512 << 20,
        })
        .unwrap();

        // UI store's MemLimiter stays pinned at 256 MiB (POOL_MAX_MEMORY_BYTES, DEC-011).
        let mut ui_limiter = crate::worker::MemLimiter::new(POOL_MAX_MEMORY_BYTES as u64);
        assert!(ui_limiter.memory_growing(0, POOL_MAX_MEMORY_BYTES, None).unwrap());
        assert!(!ui_limiter.memory_growing(POOL_MAX_MEMORY_BYTES, POOL_MAX_MEMORY_BYTES + (1 << 20), None).unwrap());
        assert_eq!(ui_limiter.denied, 1);

        // Worker limiter honors the raised 512 MiB cap.
        let mut worker_limiter = crate::worker::MemLimiter::new(512 << 20);
        assert!(worker_limiter.memory_growing(0, 512 << 20, None).unwrap());
        assert!(!worker_limiter.memory_growing(512 << 20, (512 << 20) + (1 << 20), None).unwrap());
    }

    #[test]
    fn expected_world_validation() {
        assert!(validate_expected_world(None, false).is_ok());
        assert!(validate_expected_world(None, true).is_ok());
        assert!(validate_expected_world(Some(ExpectedWorld::Desktop), false).is_ok());
        assert!(validate_expected_world(Some(ExpectedWorld::Desktop), true).is_err());
        assert!(validate_expected_world(Some(ExpectedWorld::DesktopWithWorkers), true).is_ok());
        assert!(validate_expected_world(Some(ExpectedWorld::DesktopWithWorkers), false).is_err());
    }
}
