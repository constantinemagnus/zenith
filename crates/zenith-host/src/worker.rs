//! M3 isolated worker pool (`zenith:desktop/worker` + `worker-entry`).
//!
//! * N dedicated OS threads, each owning at most one warm `Store<WorkerState>`
//!   instantiated from ONE pre-linked `InstancePre<WorkerState>` that shares
//!   the UI's deserialized `Component` and the single shared `Engine`.
//! * Bounded FIFO job queue ([`QUEUE_CAP`]); a full queue fails the request
//!   immediately with `worker-done(id, err("worker queue full"))`.
//! * Selective epoch preemption with zero background ticker: `cancel-token.cancel`
//!   sets an `Arc<AtomicBool>` and bumps the shared engine epoch once. Every
//!   running store then reaches its deadline check exactly once; only a worker
//!   whose *active* token is set traps (`Err("cancelled")`), everyone else
//!   (UI store, other workers) continues with `UpdateDeadline::Continue(1)`.
//! * A `ResourceLimiter` hard-caps each worker store's linear memory at
//!   [`WORKER_HARD_CAP`] (growth is refused, so the guest traps cleanly) and
//!   tracks its peak; the store is dropped and re-instantiated after any trap,
//!   cancellation, or a peak above the recycle watermark, and reused warm otherwise.
//! * Results travel back as `Completion::WorkerDone` through `Services::complete`
//!   (-> `WakeSignal` -> `EventLoopProxy<HostWake>`), handing the guest's blob
//!   `Arc<Vec<u8>>` over without copying.

use std::collections::VecDeque;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use wasmtime::component::{Component, HasData, InstancePre, Linker, Resource, ResourceTable};
use wasmtime::{Engine, ResourceLimiter, Result, Store, UpdateDeadline, format_err};
use wasmtime_wasi::{WasiCtx, WasiCtxView, WasiView};

use crate::bindings::exports::zenith::desktop::worker_entry;
use crate::bindings::zenith::desktop::worker::{self as worker_iface, Host, HostCancelToken};
use crate::blob::{BlobBudget, BlobView, HostBlob};
use crate::host_fs::{FsCtx, FsView};
use crate::state::{Completion, HostProfile, Services};

/// Queued (not yet running) jobs beyond which `spawn` fails immediately.
pub const QUEUE_CAP: usize = 64;
/// Default hard ceiling on one worker store's total linear memory (128 MiB).
pub const WORKER_HARD_CAP: u64 = 128 << 20;
/// Maximum configurable `--worker-hard-cap-mib` (512 MiB).
pub const MAX_WORKER_HARD_CAP_MIB: u64 = 512;
/// Default peak-memory watermark above which a warm worker store is recycled.
pub const DEFAULT_WATERMARK: u64 = 32 << 20;
/// A warm store whose table still holds more guest-retained handles than this
/// after a task is recycled, so a leaking guest cannot grow it without bound.
const TABLE_RECYCLE_LEN: usize = 256;
/// How long pool shutdown waits for worker threads before detaching them.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(500);
/// Export that marks a `desktop-with-workers` component.
pub const WORKER_ENTRY_EXPORT: &str = "zenith:desktop/worker-entry@0.1.0";

/// `(available_parallelism - 1).clamp(1, 4)`: leave a core for the UI thread.
pub fn default_workers() -> usize {
    std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .saturating_sub(1)
        .clamp(1, 4)
}

// ------------------------------------------------------------ cancel token

/// The shared engine plus a count of epoch bumps (diagnostics). Every cancel
/// token, on the UI store and on workers, points at the same one.
///
/// Zero background ticker (DEC-002): normally `cancel()` bumps the epoch once
/// synchronously. If a worker is currently executing a cancelled job when
/// `cancel()` runs, a single coalesced on-demand Tokio task nudges the epoch
/// until that worker exits its job (protecting against the rare Wasmtime race
/// where a sibling `UpdateDeadline::Continue(1)` callback re-arms right after a
/// concurrent bump and absorbs it). When no running job is cancelled, zero
/// tasks and zero timers exist.
pub struct EpochCanceller {
    engine: Engine,
    bumps: AtomicU64,
    tokio: Option<tokio::runtime::Handle>,
    active_pool: Mutex<Option<Weak<PoolShared>>>,
    nudger_running: AtomicBool,
}

impl EpochCanceller {
    #[cfg(test)]
    pub fn new(engine: Engine) -> Arc<Self> {
        Arc::new(Self {
            engine,
            bumps: AtomicU64::new(0),
            tokio: None,
            active_pool: Mutex::new(None),
            nudger_running: AtomicBool::new(false),
        })
    }

    pub fn with_tokio(engine: Engine, tokio: tokio::runtime::Handle) -> Arc<Self> {
        Arc::new(Self {
            engine,
            bumps: AtomicU64::new(0),
            tokio: Some(tokio),
            active_pool: Mutex::new(None),
            nudger_running: AtomicBool::new(false),
        })
    }

    pub fn attach_pool(&self, pool: &Arc<PoolShared>) {
        *self.active_pool.lock().unwrap() = Some(Arc::downgrade(pool));
    }

    fn any_running_cancelled(&self) -> bool {
        let pool = self
            .active_pool
            .lock()
            .unwrap()
            .as_ref()
            .and_then(Weak::upgrade);
        pool.is_some_and(|p| p.any_running_cancelled())
    }

    /// Sets `flag`; on the first transition bumps the shared epoch so a worker
    /// running with this token reaches its deadline check promptly. Returns
    /// whether this call did the cancelling.
    ///
    /// Ordering: the flag is published (SeqCst) *before* the bump and the
    /// active-slot check, and a worker registers its active slot + arms its
    /// deadline *before* reading the flag. Thus a cancel is either observed by
    /// the worker's read (fast-fail), caught by the immediate bump, or observed
    /// by `ensure_cancel_delivery` and re-bumped if absorbed by a concurrent
    /// `Continue(1)` re-arm.
    pub fn cancel(self: &Arc<Self>, flag: &AtomicBool) -> bool {
        if flag.swap(true, Ordering::SeqCst) {
            return false;
        }
        self.bump();
        self.ensure_cancel_delivery();
        true
    }

    fn ensure_cancel_delivery(self: &Arc<Self>) {
        let Some(rt) = &self.tokio else {
            return;
        };
        if !self.any_running_cancelled() {
            return;
        }
        if self.nudger_running.swap(true, Ordering::AcqRel) {
            return;
        }
        let canceller = Arc::clone(self);
        rt.spawn(async move {
            let mut delay = Duration::from_millis(2);
            loop {
                tokio::time::sleep(delay).await;
                if !canceller.any_running_cancelled() {
                    canceller.nudger_running.store(false, Ordering::Release);
                    if !canceller.any_running_cancelled()
                        || canceller.nudger_running.swap(true, Ordering::AcqRel)
                    {
                        break;
                    }
                }
                canceller.bump();
                delay = (delay * 2).min(Duration::from_millis(50));
            }
        });
    }

    fn bump(&self) {
        self.engine.increment_epoch();
        self.bumps.fetch_add(1, Ordering::Relaxed);
    }

    pub fn bumps(&self) -> u64 {
        self.bumps.load(Ordering::Relaxed)
    }
}

/// Host side of `worker.cancel-token`.
pub struct CancelToken {
    pub flag: Arc<AtomicBool>,
    canceller: Arc<EpochCanceller>,
}

/// Borrowed view of one store's data that `zenith:desktop/worker` needs.
pub struct WorkerCtx<'a> {
    pub table: &'a mut ResourceTable,
    pub canceller: &'a Arc<EpochCanceller>,
    /// `Some` on the UI store; `None` on worker stores, where `spawn` traps.
    pub spawner: Option<Spawner<'a>>,
}

pub struct Spawner<'a> {
    /// `None` when the component has no `worker-entry` export or `--no-workers` is set.
    pub pool: Option<&'a Arc<PoolShared>>,
    /// True when `--no-workers` disabled worker pool creation by policy.
    pub workers_disabled: bool,
    pub services: &'a Arc<Services>,
}

/// Store data that can lend a [`WorkerCtx`].
pub trait WorkerView: Send + 'static {
    fn worker(&mut self) -> WorkerCtx<'_>;
}

struct HasWorker;
impl HasData for HasWorker {
    type Data<'a> = WorkerCtx<'a>;
}

pub fn add_to_linker<T: WorkerView>(linker: &mut Linker<T>) -> Result<()> {
    worker_iface::add_to_linker::<T, HasWorker>(linker, T::worker)
}

impl HostCancelToken for WorkerCtx<'_> {
    fn new(&mut self) -> Result<Resource<CancelToken>> {
        Ok(self.table.push(CancelToken {
            flag: Arc::new(AtomicBool::new(false)),
            canceller: Arc::clone(self.canceller),
        })?)
    }

    fn cancel(&mut self, self_: Resource<CancelToken>) -> Result<()> {
        let t = self.table.get(&self_)?;
        t.canceller.cancel(&t.flag);
        Ok(())
    }

    fn is_cancelled(&mut self, self_: Resource<CancelToken>) -> Result<bool> {
        Ok(self.table.get(&self_)?.flag.load(Ordering::SeqCst))
    }

    fn drop(&mut self, rep: Resource<CancelToken>) -> Result<()> {
        self.table.delete(rep)?;
        Ok(())
    }
}

impl Host for WorkerCtx<'_> {
    fn spawn(
        &mut self,
        task_name: String,
        payload: Resource<HostBlob>,
        cancel: Resource<CancelToken>,
    ) -> Result<u64> {
        let Some(sp) = &self.spawner else {
            return Err(format_err!("worker::spawn is UI-only (called from a worker)"));
        };
        // `payload` is an owned handle: consume it unconditionally so nothing is
        // left behind in the host table (or holding BlobBudget) on rejection paths.
        let payload = self.table.delete(payload)?;
        if sp.workers_disabled {
            drop(payload);
            return sp.services.reject_option_a(|id| {
                Completion::WorkerDone(id, Err("workers disabled by capability policy".into()))
            });
        }
        sp.services.try_reserve_completion_slot()?;
        let flag = Arc::clone(&self.table.get(&cancel)?.flag);
        let Some(id) = sp.services.try_next_request_id() else {
            drop(payload);
            return sp.services.reject_option_a(|id| {
                Completion::WorkerDone(id, Err("too many in-flight requests".into()))
            });
        };
        let rejected = match sp.pool {
            Some(pool) => pool
                .submit(Job {
                    id,
                    task_name,
                    payload,
                    cancel: flag,
                })
                .err(),
            None => Some("this component has no worker-entry export".to_string()),
        };
        if let Some(e) = rejected {
            sp.services.complete(Completion::WorkerDone(id, Err(e)));
        }
        Ok(id)
    }
}

// ------------------------------------------------------------ memory limiter

/// Tracks a worker store's total linear memory (all memories) and its peak.
#[derive(Debug)]
pub struct MemLimiter {
    total: usize,
    pub peak: usize,
    hard_cap: usize,
    pub denied: u64,
}

impl MemLimiter {
    pub fn new(hard_cap: u64) -> Self {
        Self {
            total: 0,
            peak: 0,
            hard_cap: usize::try_from(hard_cap).unwrap_or(usize::MAX),
            denied: 0,
        }
    }
}

impl ResourceLimiter for MemLimiter {
    fn memory_growing(&mut self, current: usize, desired: usize, _max: Option<usize>) -> Result<bool> {
        let next = self.total.saturating_sub(current).saturating_add(desired);
        if next > self.hard_cap {
            // Refuse: `memory.grow` returns -1 and the guest's allocator traps.
            self.denied += 1;
            return Ok(false);
        }
        self.total = next;
        self.peak = self.peak.max(next);
        Ok(true)
    }

    fn table_growing(&mut self, _current: usize, _desired: usize, _max: Option<usize>) -> Result<bool> {
        // Bounded by the pooling allocator's `table_elements`.
        Ok(true)
    }
}

// ------------------------------------------------------------ worker store

pub struct WorkerState {
    wasi: WasiCtx,
    table: ResourceTable,
    services: Arc<Services>,
    profile: HostProfile,
    canceller: Arc<EpochCanceller>,
    limiter: MemLimiter,
    /// Token of the task currently running on this store, if any.
    active_cancel: Option<Arc<AtomicBool>>,
    shutdown: Arc<AtomicBool>,
    /// Set by the epoch callback when it preempted the running task.
    preempted: bool,
}

impl WasiView for WorkerState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

impl BlobView for WorkerState {
    fn blob_budget(&self) -> &Arc<BlobBudget> {
        &self.services.blob_budget
    }
}

impl FsView for WorkerState {
    fn fs(&mut self) -> FsCtx<'_> {
        FsCtx {
            table: &mut self.table,
            profile: &self.profile,
            services: &self.services,
        }
    }
}

impl WorkerView for WorkerState {
    fn worker(&mut self) -> WorkerCtx<'_> {
        WorkerCtx {
            table: &mut self.table,
            canceller: &self.canceller,
            spawner: None,
        }
    }
}

/// Epoch-deadline decision for a worker store: trap only when this store's
/// active token is cancelled (or the pool is shutting down).
fn epoch_decision(
    active: Option<&AtomicBool>,
    shutdown: &AtomicBool,
    preempted: &mut bool,
) -> Result<UpdateDeadline> {
    if active.is_some_and(|f| f.load(Ordering::SeqCst)) || shutdown.load(Ordering::SeqCst) {
        *preempted = true;
        return Err(format_err!("cancelled"));
    }
    Ok(UpdateDeadline::Continue(1))
}

/// Worker linker: real WASI 0.3, `blob-io`, `host-fs` and `worker` (cancel
/// tokens real, `spawn` traps); every other import of the component (the
/// UI-only `wasi:webgpu`, `gpu-bridge`, `shell`, `system`) traps when called.
fn build_worker_linker(engine: &Engine, component: &Component) -> Result<Linker<WorkerState>> {
    let mut linker = Linker::<WorkerState>::new(engine);
    crate::host_fs::add_wasi_p3_to_linker(&mut linker)?;
    crate::blob::add_to_linker(&mut linker)?;
    crate::host_fs::add_to_linker(&mut linker)?;
    add_to_linker(&mut linker)?;
    linker.define_unknown_imports_as_traps(component)?;
    Ok(linker)
}

pub fn exports_worker_entry(component: &Component) -> bool {
    component.get_export_index(None, WORKER_ENTRY_EXPORT).is_some()
}

/// The one pre-linked worker instance shared by every worker thread.
pub struct Prelinked {
    pre: InstancePre<WorkerState>,
    indices: worker_entry::GuestIndices,
}

impl Prelinked {
    /// Statically verify `zenith:desktop/worker-entry@0.1.0#run-task`'s exact
    /// WIT parameter/return signature, sync calling convention, and resource
    /// ownership (`payload: own<blob>`, `cancel: borrow<cancel-token>`,
    /// `result<own<blob>, string>`) without instantiating guest code.
    pub fn typecheck_exports(&self) -> Result<()> {
        use wasmtime::component::types::{ComponentItem, Type};

        let ty = self.pre.component().component_type();
        let it = self.pre.instance_type();
        let Some(ComponentItem::ComponentInstance(inst)) =
            ty.get_export(self.pre.engine(), WORKER_ENTRY_EXPORT).map(|e| e.ty)
        else {
            return Err(format_err!("missing exported instance `{WORKER_ENTRY_EXPORT}`"));
        };
        let Some(ComponentItem::ComponentFunc(func)) =
            inst.get_export(self.pre.engine(), "run-task").map(|e| e.ty)
        else {
            return Err(format_err!(
                "instance `{WORKER_ENTRY_EXPORT}` missing function `run-task`"
            ));
        };
        if func.async_() {
            return Err(format_err!(
                "`{WORKER_ENTRY_EXPORT}#run-task` must be synchronous, found async"
            ));
        }
        func.typecheck::<(String, Resource<HostBlob>, Resource<CancelToken>), (Result<Resource<HostBlob>, String>,)>(&it)?;
        let params: Vec<Type> = func.params().map(|(_, t)| t).collect();
        if !matches!(params.get(1), Some(Type::Own(_))) {
            return Err(format_err!(
                "`{WORKER_ENTRY_EXPORT}#run-task` param 1 (`payload`) must be owned `blob`"
            ));
        }
        if !matches!(params.get(2), Some(Type::Borrow(_))) {
            return Err(format_err!(
                "`{WORKER_ENTRY_EXPORT}#run-task` param 2 (`cancel`) must be `borrow<cancel-token>`"
            ));
        }
        let results: Vec<Type> = func.results().collect();
        let ok_is_own = matches!(
            results.first(),
            Some(Type::Result(r)) if matches!(r.ok(), Some(Type::Own(_)))
        );
        if !ok_is_own {
            return Err(format_err!(
                "`{WORKER_ENTRY_EXPORT}#run-task` result ok-type must be owned `blob`"
            ));
        }
        Ok(())
    }
}

/// `Ok(None)` for a plain `desktop` component (no `worker-entry` export).
pub fn prelink(engine: &Engine, component: &Component) -> Result<Option<Prelinked>> {
    if !exports_worker_entry(component) {
        return Ok(None);
    }
    let linker = build_worker_linker(engine, component)?;
    let pre = linker.instantiate_pre(component)?;
    let indices = worker_entry::GuestIndices::new(&pre)?;
    Ok(Some(Prelinked { pre, indices }))
}

// ------------------------------------------------------------ queue + stats

pub struct Job {
    pub id: u64,
    pub task_name: String,
    pub payload: HostBlob,
    pub cancel: Arc<AtomicBool>,
}

#[derive(Default)]
struct Queue {
    jobs: VecDeque<Job>,
    closed: bool,
}

#[derive(Default)]
pub struct PoolStats {
    pub submitted: AtomicU64,
    /// `run-task` returned (Ok or guest Err) without trapping.
    pub completed: AtomicU64,
    /// Returned while its token was cancelled (guest noticed `is-cancelled`).
    pub coop_cancels: AtomicU64,
    /// Trapped by the epoch callback because its token was cancelled.
    pub epoch_preempts: AtomicU64,
    /// Cancelled before guest code ran (fast-fail).
    pub cancelled_queued: AtomicU64,
    /// Guest traps (not cancellation) recovered by recycling the store.
    pub traps: AtomicU64,
    pub queue_full: AtomicU64,
    pub instantiations: AtomicU64,
    pub instantiate_failures: AtomicU64,
    pub warm_reuses: AtomicU64,
    pub watermark_recycles: AtomicU64,
    pub table_recycles: AtomicU64,
    pub peak_memory_max: AtomicU64,
    pub memory_denials: AtomicU64,
}

/// State shared between the UI's `spawn` and the worker threads.
pub struct PoolShared {
    queue: Mutex<Queue>,
    cv: Condvar,
    shutdown: Arc<AtomicBool>,
    pub stats: PoolStats,
    /// Each worker's `ResourceTable` length after its last task (0 = no store).
    table_lens: Vec<AtomicUsize>,
    /// Active cancel token currently executing on each worker thread (including
    /// cold instantiation), used to detect absorbed epoch bumps on `cancel()`.
    active_cancels: Vec<Mutex<Option<Arc<AtomicBool>>>>,
}

impl PoolShared {
    fn new(threads: usize) -> Self {
        Self {
            queue: Mutex::new(Queue::default()),
            cv: Condvar::new(),
            shutdown: Arc::new(AtomicBool::new(false)),
            stats: PoolStats::default(),
            table_lens: (0..threads).map(|_| AtomicUsize::new(0)).collect(),
            active_cancels: (0..threads).map(|_| Mutex::new(None)).collect(),
        }
    }

    fn any_running_cancelled(&self) -> bool {
        let shutting_down = self.shutdown.load(Ordering::SeqCst);
        self.active_cancels.iter().any(|slot| {
            let guard = slot.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .as_ref()
                .is_some_and(|flag| shutting_down || flag.load(Ordering::SeqCst))
        })
    }

    /// Enqueue without blocking; `Err` (job dropped) if full or shut down.
    pub fn submit(&self, job: Job) -> Result<(), String> {
        let mut q = self.queue.lock().unwrap();
        if q.closed {
            return Err("worker pool is shut down".into());
        }
        if q.jobs.len() >= QUEUE_CAP {
            self.stats.queue_full.fetch_add(1, Ordering::Relaxed);
            return Err("worker queue full".into());
        }
        q.jobs.push_back(job);
        self.stats.submitted.fetch_add(1, Ordering::Relaxed);
        drop(q);
        self.cv.notify_one();
        Ok(())
    }

    /// Blocks until a job is available; `None` once the pool is closed.
    fn next_job(&self) -> Option<Job> {
        let mut q = self.queue.lock().unwrap();
        loop {
            if q.closed {
                return None;
            }
            if let Some(job) = q.jobs.pop_front() {
                return Some(job);
            }
            q = self.cv.wait(q).unwrap();
        }
    }

    /// Close the queue and hand back whatever never started.
    fn close(&self) -> Vec<Job> {
        let mut q = self.queue.lock().unwrap();
        q.closed = true;
        let left = std::mem::take(&mut q.jobs).into();
        drop(q);
        self.cv.notify_all();
        left
    }

    fn queued(&self) -> usize {
        self.queue.lock().unwrap().jobs.len()
    }
}

#[derive(Debug, Clone, Default)]
pub struct PoolSnapshot {
    pub threads: usize,
    pub queued: usize,
    pub submitted: u64,
    pub completed: u64,
    pub coop_cancels: u64,
    pub epoch_preempts: u64,
    pub cancelled_queued: u64,
    pub traps: u64,
    pub queue_full: u64,
    pub instantiations: u64,
    pub instantiate_failures: u64,
    pub warm_reuses: u64,
    pub watermark_recycles: u64,
    pub table_recycles: u64,
    pub peak_memory_max: u64,
    pub memory_denials: u64,
    pub table_lens: Vec<usize>,
    pub watermark: u64,
}

impl fmt::Display for PoolSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mib = |b: u64| b as f64 / (1 << 20) as f64;
        write!(
            f,
            "workers: threads={} submitted={} completed={} coop_cancels={} epoch_preempts={} \
             cancelled_queued={} traps_recovered={} queue_full={} queued={} | stores: instantiated={} \
             failed={} warm_reuses={} watermark_recycles={} (>{:.0}MiB) table_recycles={} \
             peak_mem={:.2}MiB mem_denials={} worker_tables={:?}",
            self.threads,
            self.submitted,
            self.completed,
            self.coop_cancels,
            self.epoch_preempts,
            self.cancelled_queued,
            self.traps,
            self.queue_full,
            self.queued,
            self.instantiations,
            self.instantiate_failures,
            self.warm_reuses,
            self.watermark_recycles,
            mib(self.watermark),
            self.table_recycles,
            mib(self.peak_memory_max),
            self.memory_denials,
            self.table_lens,
        )
    }
}

// ------------------------------------------------------------ pool

#[derive(Debug, Clone)]
pub struct WorkerConfig {
    pub threads: usize,
    pub watermark_bytes: u64,
    pub hard_cap_bytes: u64,
    /// argv for each worker's WASI context.
    pub args: Vec<String>,
}

/// Everything a worker thread needs to (re)instantiate its store.
struct WorkerRuntime {
    engine: Engine,
    prelinked: Prelinked,
    services: Arc<Services>,
    profile: HostProfile,
    canceller: Arc<EpochCanceller>,
    args: Vec<String>,
    watermark: u64,
    hard_cap: u64,
}

struct WarmStore {
    store: Store<WorkerState>,
    entry: worker_entry::Guest,
}

/// Fixed-size pool of worker threads. Dropping it shuts the pool down with a
/// bounded wait (threads that do not stop in time are detached, never joined).
pub struct WorkerPool {
    shared: Arc<PoolShared>,
    rt: Arc<WorkerRuntime>,
    threads: Vec<JoinHandle<()>>,
    alive: Arc<(Mutex<usize>, Condvar)>,
}

/// Decrements the live-thread count when a worker thread exits (even by panic).
struct AliveGuard(Arc<(Mutex<usize>, Condvar)>);
impl Drop for AliveGuard {
    fn drop(&mut self) {
        let (count, cv) = &*self.0;
        if let Ok(mut n) = count.lock() {
            *n = n.saturating_sub(1);
        }
        cv.notify_all();
    }
}

impl WorkerPool {
    pub fn start(
        cfg: WorkerConfig,
        engine: Engine,
        prelinked: Prelinked,
        services: Arc<Services>,
        profile: HostProfile,
        canceller: Arc<EpochCanceller>,
    ) -> Result<Self> {
        let shared = Arc::new(PoolShared::new(cfg.threads));
        canceller.attach_pool(&shared);
        let rt = Arc::new(WorkerRuntime {
            engine,
            prelinked,
            services,
            profile,
            canceller,
            args: cfg.args,
            watermark: cfg.watermark_bytes,
            hard_cap: cfg.hard_cap_bytes,
        });
        let alive = Arc::new((Mutex::new(0usize), Condvar::new()));
        let mut pool = Self {
            shared,
            rt,
            threads: Vec::with_capacity(cfg.threads),
            alive,
        };
        for index in 0..cfg.threads {
            let (shared, rt) = (Arc::clone(&pool.shared), Arc::clone(&pool.rt));
            *pool.alive.0.lock().unwrap() += 1;
            let guard = AliveGuard(Arc::clone(&pool.alive));
            let spawned = std::thread::Builder::new()
                .name(format!("zenith-worker-{index}"))
                .spawn(move || {
                    let _guard = guard;
                    worker_main(index, &shared, &rt);
                });
            match spawned {
                Ok(h) => pool.threads.push(h),
                // `pool` drops here and shuts down the threads already started.
                Err(e) => return Err(format_err!("cannot spawn worker thread {index}: {e}")),
            }
        }
        Ok(pool)
    }

    pub fn handle(&self) -> Arc<PoolShared> {
        Arc::clone(&self.shared)
    }

    pub fn snapshot(&self) -> PoolSnapshot {
        let s = &self.shared.stats;
        let ld = |a: &AtomicU64| a.load(Ordering::Relaxed);
        PoolSnapshot {
            threads: self.threads.len(),
            queued: self.shared.queued(),
            submitted: ld(&s.submitted),
            completed: ld(&s.completed),
            coop_cancels: ld(&s.coop_cancels),
            epoch_preempts: ld(&s.epoch_preempts),
            cancelled_queued: ld(&s.cancelled_queued),
            traps: ld(&s.traps),
            queue_full: ld(&s.queue_full),
            instantiations: ld(&s.instantiations),
            instantiate_failures: ld(&s.instantiate_failures),
            warm_reuses: ld(&s.warm_reuses),
            watermark_recycles: ld(&s.watermark_recycles),
            table_recycles: ld(&s.table_recycles),
            peak_memory_max: ld(&s.peak_memory_max),
            memory_denials: ld(&s.memory_denials),
            table_lens: self
                .shared
                .table_lens
                .iter()
                .map(|n| n.load(Ordering::Relaxed))
                .collect(),
            watermark: self.rt.watermark,
        }
    }
}

impl Drop for WorkerPool {
    fn drop(&mut self) {
        // 1. Stop taking jobs; fail what never started (keeps request accounting exact).
        for job in self.shared.close() {
            self.rt
                .services
                .complete(Completion::WorkerDone(job.id, Err("worker pool shut down".into())));
        }
        // 2. Preempt running guest code: every worker's epoch callback sees `shutdown`.
        self.shared.shutdown.store(true, Ordering::SeqCst);
        self.rt.canceller.bump();
        // 3. Bounded wait, re-bumping every 5 ms while threads remain alive so a
        //    concurrent `Continue(1)` callback cannot swallow the shutdown bump.
        let deadline = Instant::now() + SHUTDOWN_TIMEOUT;
        let (count, cv) = &*self.alive;
        let mut n = count.lock().unwrap_or_else(|e| e.into_inner());
        while *n > 0 {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let slice = (deadline - now).min(Duration::from_millis(5));
            n = match cv.wait_timeout(n, slice) {
                Ok((g, _)) => g,
                Err(e) => e.into_inner().0,
            };
            if *n > 0 {
                self.rt.canceller.bump();
            }
        }
        let stuck = *n;
        drop(n);
        if stuck == 0 {
            for h in self.threads.drain(..) {
                let _ = h.join();
            }
        } else {
            eprintln!(
                "zenith-host: {stuck} worker thread(s) still busy after {SHUTDOWN_TIMEOUT:?}; detaching"
            );
            self.threads.clear();
        }
    }
}

fn worker_main(index: usize, shared: &PoolShared, rt: &WorkerRuntime) {
    let mut warm: Option<WarmStore> = None;
    while let Some(job) = shared.next_job() {
        let id = job.id;
        let result = rt.run_job(index, shared, &mut warm, job);
        rt.services.complete(Completion::WorkerDone(id, result));
    }
}

/// Clears a worker's active-cancel slot on exit (including panic or early return).
struct ActiveSlotGuard<'a>(&'a Mutex<Option<Arc<AtomicBool>>>);

impl<'a> ActiveSlotGuard<'a> {
    fn enter(slot: &'a Mutex<Option<Arc<AtomicBool>>>, flag: Arc<AtomicBool>) -> Self {
        *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(flag);
        Self(slot)
    }
}

impl Drop for ActiveSlotGuard<'_> {
    fn drop(&mut self) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

enum InstantiateErr {
    CancelledQueued,
    Preempted,
    Failed(wasmtime::Error),
}

impl WorkerRuntime {
    fn instantiate(
        &self,
        shutdown: &Arc<AtomicBool>,
        cancel: Arc<AtomicBool>,
    ) -> std::result::Result<WarmStore, InstantiateErr> {
        let wasi = WasiCtx::builder()
            .inherit_stdio()
            // `run-task` is a sync export: WASI imports must complete on first poll.
            .allow_blocking_current_thread(true)
            .args(&self.args)
            .env("ZENITH_MODE", "worker")
            .env("ZENITH_PROFILE", self.profile.profile.as_env())
            .env("ZENITH_WORKER_HARD_CAP_MIB", (self.hard_cap >> 20).to_string())
            .build();
        let state = WorkerState {
            wasi,
            table: ResourceTable::new(),
            services: Arc::clone(&self.services),
            profile: self.profile.clone(),
            canceller: Arc::clone(&self.canceller),
            limiter: MemLimiter::new(self.hard_cap),
            // Associate the job's cancel token BEFORE guest start functions run.
            active_cancel: Some(Arc::clone(&cancel)),
            shutdown: Arc::clone(shutdown),
            preempted: false,
        };
        let mut store = Store::new(&self.engine, state);
        store.limiter(|s| &mut s.limiter);
        store.set_epoch_deadline(1);
        store.epoch_deadline_callback(|mut cx| {
            let d = cx.data_mut();
            epoch_decision(d.active_cancel.as_deref(), &d.shutdown, &mut d.preempted)
        });
        if cancel.load(Ordering::SeqCst) || shutdown.load(Ordering::SeqCst) {
            return Err(InstantiateErr::CancelledQueued);
        }
        let instance = match self
            .services
            .tokio
            .block_on(self.prelinked.pre.instantiate_async(&mut store))
        {
            Ok(inst) => inst,
            Err(e) => {
                if store.data().preempted
                    || cancel.load(Ordering::SeqCst)
                    || shutdown.load(Ordering::SeqCst)
                {
                    return Err(InstantiateErr::Preempted);
                }
                return Err(InstantiateErr::Failed(e));
            }
        };
        let entry = match self.prelinked.indices.load(&mut store, &instance) {
            Ok(entry) => entry,
            Err(e) => {
                if store.data().preempted
                    || cancel.load(Ordering::SeqCst)
                    || shutdown.load(Ordering::SeqCst)
                {
                    return Err(InstantiateErr::Preempted);
                }
                return Err(InstantiateErr::Failed(e));
            }
        };
        Ok(WarmStore { store, entry })
    }

    fn run_job(
        &self,
        index: usize,
        shared: &PoolShared,
        warm: &mut Option<WarmStore>,
        job: Job,
    ) -> Result<HostBlob, String> {
        let stats = &shared.stats;
        let cancelled = || job.cancel.load(Ordering::SeqCst) || shared.shutdown.load(Ordering::SeqCst);
        if cancelled() {
            stats.cancelled_queued.fetch_add(1, Ordering::Relaxed);
            return Err("cancelled".into());
        }
        // Publish active slot before instantiation/deadline arming so `cancel()`
        // always sees this worker if it enters guest code (start fn or run-task).
        let _active = ActiveSlotGuard::enter(&shared.active_cancels[index], Arc::clone(&job.cancel));
        let ws = match warm {
            Some(ws) => {
                stats.warm_reuses.fetch_add(1, Ordering::Relaxed);
                let data = ws.store.data_mut();
                data.active_cancel = Some(Arc::clone(&job.cancel));
                data.preempted = false;
                ws.store.set_epoch_deadline(1);
                ws
            }
            None => match self.instantiate(&shared.shutdown, Arc::clone(&job.cancel)) {
                Ok(ws) => {
                    stats.instantiations.fetch_add(1, Ordering::Relaxed);
                    warm.insert(ws)
                }
                Err(InstantiateErr::CancelledQueued) => {
                    stats.cancelled_queued.fetch_add(1, Ordering::Relaxed);
                    return Err("cancelled".into());
                }
                Err(InstantiateErr::Preempted) => {
                    stats.epoch_preempts.fetch_add(1, Ordering::Relaxed);
                    return Err("cancelled (preempted)".into());
                }
                Err(InstantiateErr::Failed(e)) => {
                    stats.instantiate_failures.fetch_add(1, Ordering::Relaxed);
                    return Err(format!("worker instantiation failed: {e:#}"));
                }
            },
        };

        // Re-check after arming deadline (and after any cold instantiation).
        if cancelled() {
            let data = ws.store.data_mut();
            data.active_cancel = None;
            let peak = data.limiter.peak as u64;
            let denied = std::mem::take(&mut data.limiter.denied);
            stats.peak_memory_max.fetch_max(peak, Ordering::Relaxed);
            stats.memory_denials.fetch_add(denied, Ordering::Relaxed);
            if peak > self.watermark {
                stats.watermark_recycles.fetch_add(1, Ordering::Relaxed);
            }
            // Drop any cancelled store cleanly rather than retaining it warm.
            *warm = None;
            shared.table_lens[index].store(0, Ordering::Relaxed);
            stats.cancelled_queued.fetch_add(1, Ordering::Relaxed);
            return Err("cancelled".into());
        }

        let (outcome, recycle) = self.call(ws, stats, &job);

        let data = ws.store.data_mut();
        let peak = data.limiter.peak as u64;
        let denied = std::mem::take(&mut data.limiter.denied);
        let len = data.table.len();
        stats.peak_memory_max.fetch_max(peak, Ordering::Relaxed);
        stats.memory_denials.fetch_add(denied, Ordering::Relaxed);
        let recycle = recycle
            || if peak > self.watermark {
                stats.watermark_recycles.fetch_add(1, Ordering::Relaxed);
                true
            } else if len > TABLE_RECYCLE_LEN {
                stats.table_recycles.fetch_add(1, Ordering::Relaxed);
                true
            } else {
                false
            };
        if recycle {
            *warm = None; // drops the store; its pool slots are released here
            shared.table_lens[index].store(0, Ordering::Relaxed);
        } else {
            shared.table_lens[index].store(len, Ordering::Relaxed);
        }
        outcome
    }

    /// One `run-task` call plus per-task handle cleanup. Returns the result and
    /// whether the store must be recycled (trap or cancellation).
    fn call(&self, ws: &mut WarmStore, stats: &PoolStats, job: &Job) -> (Result<HostBlob, String>, bool) {
        let table = &mut ws.store.data_mut().table;
        let pushed = table.push(job.payload.clone()).and_then(|payload| {
            let token = table.push(CancelToken {
                flag: Arc::clone(&job.cancel),
                canceller: Arc::clone(&self.canceller),
            })?;
            Ok((payload, token))
        });
        let (payload, token) = match pushed {
            Ok(p) => p,
            Err(e) => return (Err(format!("worker table: {e}")), true),
        };
        let token_borrow = Resource::<CancelToken>::new_borrow(token.rep());
        let r = self.services.tokio.block_on(ws.entry.call_run_task(
            &mut ws.store,
            &job.task_name,
            payload,
            token_borrow,
        ));

        let data = ws.store.data_mut();
        data.active_cancel = None;
        let preempted = std::mem::take(&mut data.preempted);
        // The guest's borrow ended with the call; the token handle is ours to remove.
        let _ = data.table.delete(token);
        let was_cancelled = job.cancel.load(Ordering::SeqCst);
        match r {
            Ok(guest_result) => {
                stats.completed.fetch_add(1, Ordering::Relaxed);
                if was_cancelled {
                    stats.coop_cancels.fetch_add(1, Ordering::Relaxed);
                }
                let out = match guest_result {
                    // Owned result handle: take it out of the worker table (zero-copy Arc move).
                    Ok(blob) => data
                        .table
                        .delete(blob)
                        .map_err(|e| format!("worker result blob: {e}")),
                    Err(msg) => Err(msg),
                };
                (out, was_cancelled)
            }
            Err(_) if preempted => {
                stats.epoch_preempts.fetch_add(1, Ordering::Relaxed);
                (Err("cancelled (preempted)".into()), true)
            }
            Err(trap) => {
                stats.traps.fetch_add(1, Ordering::Relaxed);
                // Root cause first (e.g. "wasm `unreachable` instruction executed",
                // "worker::spawn is UI-only ..."); the wasm backtrace is noise here.
                (Err(format!("worker trapped: {}", trap.root_cause())), true)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job(id: u64) -> Job {
        Job {
            id,
            task_name: "t".into(),
            payload: HostBlob::new(vec![id as u8]),
            cancel: Arc::new(AtomicBool::new(false)),
        }
    }

    #[test]
    fn queue_is_bounded_and_fails_fast_when_full() {
        let p = PoolShared::new(2);
        for id in 0..QUEUE_CAP as u64 {
            p.submit(job(id)).unwrap();
        }
        assert_eq!(p.submit(job(999)).unwrap_err(), "worker queue full");
        assert_eq!(p.stats.queue_full.load(Ordering::Relaxed), 1);
        assert_eq!(p.stats.submitted.load(Ordering::Relaxed), QUEUE_CAP as u64);
        assert_eq!(p.queued(), QUEUE_CAP);
        // Draining one slot makes room again, FIFO order preserved.
        assert_eq!(p.next_job().unwrap().id, 0);
        p.submit(job(1000)).unwrap();
        assert_eq!(p.queued(), QUEUE_CAP);
    }

    #[test]
    fn closed_queue_rejects_and_returns_leftovers() {
        let p = PoolShared::new(1);
        p.submit(job(1)).unwrap();
        p.submit(job(2)).unwrap();
        let left: Vec<u64> = p.close().into_iter().map(|j| j.id).collect();
        assert_eq!(left, [1, 2]);
        assert!(p.next_job().is_none());
        assert_eq!(p.submit(job(3)).unwrap_err(), "worker pool is shut down");
    }

    #[test]
    fn close_wakes_blocked_workers() {
        let p = Arc::new(PoolShared::new(1));
        let p2 = Arc::clone(&p);
        let t = std::thread::spawn(move || p2.next_job().map(|j| j.id));
        std::thread::sleep(Duration::from_millis(20));
        p.close();
        assert_eq!(t.join().unwrap(), None);
    }

    #[test]
    fn limiter_hard_cap_refuses_growth_without_error() {
        let mib = 1usize << 20;
        let mut l = MemLimiter::new(WORKER_HARD_CAP);
        // Initial memory (current = 0) and growth within the cap.
        assert!(l.memory_growing(0, 2 * mib, None).unwrap());
        assert!(l.memory_growing(2 * mib, 100 * mib, None).unwrap());
        assert_eq!(l.peak, 100 * mib);
        // Crossing 128 MiB is refused with Ok(false) (guest traps, host does not).
        assert!(!l.memory_growing(100 * mib, 129 * mib, None).unwrap());
        assert_eq!(l.denied, 1);
        assert_eq!(l.peak, 100 * mib);
        // Exactly at the cap is allowed.
        assert!(l.memory_growing(100 * mib, 128 * mib, None).unwrap());
        assert_eq!(l.peak, WORKER_HARD_CAP as usize);
    }

    #[test]
    fn limiter_counts_all_memories_toward_cap_and_watermark() {
        let mib = 1usize << 20;
        let mut l = MemLimiter::new(WORKER_HARD_CAP);
        assert!(l.memory_growing(0, 20 * mib, None).unwrap()); // memory A
        assert!((l.peak as u64) < DEFAULT_WATERMARK);
        assert!(l.memory_growing(0, 20 * mib, None).unwrap()); // memory B
        assert_eq!(l.peak, 40 * mib);
        assert!(l.peak as u64 > DEFAULT_WATERMARK); // -> store would be recycled
        assert!(!l.memory_growing(20 * mib, 110 * mib, None).unwrap()); // 20 + 110 > 128
    }

    #[test]
    fn cancel_sets_flag_and_bumps_shared_epoch_once() {
        let engine = crate::runner::build_engine().expect("pooled engine");
        let c = EpochCanceller::new(engine);
        let flag = AtomicBool::new(false);
        assert!(c.cancel(&flag));
        assert!(flag.load(Ordering::SeqCst));
        assert_eq!(c.bumps(), 1);
        // Idempotent: a second cancel does not bump again.
        assert!(!c.cancel(&flag));
        assert_eq!(c.bumps(), 1);
        let other = AtomicBool::new(false);
        assert!(c.cancel(&other));
        assert_eq!(c.bumps(), 2);
    }

    #[test]
    fn epoch_callback_preempts_only_the_cancelled_worker() {
        let shutdown = AtomicBool::new(false);
        let (idle, live) = (None, AtomicBool::new(false));
        let mut pre = false;
        // No task / live task: continue (also what the UI store and other workers do).
        assert!(matches!(epoch_decision(idle, &shutdown, &mut pre), Ok(UpdateDeadline::Continue(1))));
        assert!(matches!(epoch_decision(Some(&live), &shutdown, &mut pre), Ok(UpdateDeadline::Continue(1))));
        assert!(!pre);
        // This worker's token cancelled: trap.
        live.store(true, Ordering::SeqCst);
        match epoch_decision(Some(&live), &shutdown, &mut pre) {
            Err(e) => assert_eq!(e.to_string(), "cancelled"),
            Ok(_) => panic!("cancelled worker must trap"),
        }
        assert!(pre);
        // Pool shutdown preempts regardless of token.
        let mut pre = false;
        shutdown.store(true, Ordering::SeqCst);
        assert!(epoch_decision(None, &shutdown, &mut pre).is_err());
        assert!(pre);
    }

    struct Ui {
        table: ResourceTable,
        canceller: Arc<EpochCanceller>,
        services: Arc<Services>,
        _rt: tokio::runtime::Runtime,
    }

    fn ui() -> Ui {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let services = Arc::new(Services::new(
            crate::runner::WakeSignal::new(),
            rt.handle().clone(),
            crate::clipboard::ClipboardHandle::spawn(crate::clipboard::ClipboardMode::Mock),
        ));
        Ui {
            table: ResourceTable::new(),
            canceller: EpochCanceller::new(crate::runner::build_engine().unwrap()),
            services,
            _rt: rt,
        }
    }

    impl Ui {
        fn ctx<'a>(&'a mut self, pool: Option<&'a Arc<PoolShared>>) -> WorkerCtx<'a> {
            self.ctx_with_policy(pool, false)
        }
        fn ctx_with_policy<'a>(
            &'a mut self,
            pool: Option<&'a Arc<PoolShared>>,
            workers_disabled: bool,
        ) -> WorkerCtx<'a> {
            WorkerCtx {
                table: &mut self.table,
                canceller: &self.canceller,
                spawner: Some(Spawner {
                    pool,
                    workers_disabled,
                    services: &self.services,
                }),
            }
        }
        fn done(&self) -> Vec<(u64, Result<HostBlob, String>)> {
            self.services
                .take_completions()
                .into_iter()
                .map(|c| match c {
                    Completion::WorkerDone(id, r) => (id, r),
                    _ => panic!("unexpected completion"),
                })
                .collect()
        }
    }

    fn own<T: 'static>(r: &Resource<T>) -> Resource<T> {
        Resource::new_own(r.rep())
    }
    fn borrow<T: 'static>(r: &Resource<T>) -> Resource<T> {
        Resource::new_borrow(r.rep())
    }

    #[test]
    fn ui_cancel_token_lifecycle_bumps_epoch() {
        let mut u = ui();
        let mut cx = u.ctx(None);
        let t = HostCancelToken::new(&mut cx).unwrap();
        assert!(!HostCancelToken::is_cancelled(&mut cx, borrow(&t)).unwrap());
        HostCancelToken::cancel(&mut cx, borrow(&t)).unwrap();
        HostCancelToken::cancel(&mut cx, borrow(&t)).unwrap();
        assert!(HostCancelToken::is_cancelled(&mut cx, borrow(&t)).unwrap());
        HostCancelToken::drop(&mut cx, own(&t)).unwrap();
        assert_eq!(u.canceller.bumps(), 1);
        assert_eq!(u.table.len(), 0);
    }

    #[test]
    fn ui_spawn_moves_payload_out_of_table_zero_copy() {
        let mut u = ui();
        let pool = Arc::new(PoolShared::new(1));
        let blob = HostBlob::new(vec![7; 4096]);
        let ptr = Arc::as_ptr(&blob.data);
        let payload = u.table.push(blob).unwrap();
        let mut cx = u.ctx(Some(&pool));
        let t = HostCancelToken::new(&mut cx).unwrap();
        let id = Host::spawn(&mut cx, "task".into(), own(&payload), borrow(&t)).unwrap();
        // Only the guest's token remains; the payload handle is gone.
        assert_eq!(u.table.len(), 1);
        let job = pool.next_job().unwrap();
        assert_eq!((job.id, job.task_name.as_str()), (id, "task"));
        assert_eq!(Arc::as_ptr(&job.payload.data), ptr);
        // The job shares the guest token's flag.
        let mut cx = u.ctx(Some(&pool));
        HostCancelToken::cancel(&mut cx, borrow(&t)).unwrap();
        assert!(job.cancel.load(Ordering::SeqCst));
        assert!(u.done().is_empty());
        assert_eq!(u.services.in_flight(), 1);
    }

    #[test]
    fn ui_spawn_fails_fast_when_queue_full_or_no_entry() {
        let mut u = ui();
        let pool = Arc::new(PoolShared::new(1));
        for i in 0..QUEUE_CAP as u64 {
            pool.submit(job(i)).unwrap();
        }
        let payload = u.table.push(HostBlob::new(vec![1])).unwrap();
        let mut cx = u.ctx(Some(&pool));
        let t = HostCancelToken::new(&mut cx).unwrap();
        let id = Host::spawn(&mut cx, "x".into(), own(&payload), borrow(&t)).unwrap();
        let done = u.done();
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].0, id);
        assert_eq!(done[0].1.as_ref().unwrap_err(), "worker queue full");
        assert_eq!(u.table.len(), 1);

        // No worker-entry export: immediate error completion, still no leak.
        let payload = u.table.push(HostBlob::new(vec![2])).unwrap();
        let mut cx = u.ctx(None);
        Host::spawn(&mut cx, "x".into(), own(&payload), borrow(&t)).unwrap();
        let done = u.done();
        assert!(done[0].1.as_ref().unwrap_err().contains("no worker-entry"));
        assert_eq!(u.table.len(), 1);
        assert_eq!(u.services.in_flight(), 0);

        // Disabled by --no-workers policy: immediate error completion, no table or budget leak.
        let res = u.services.blob_budget.try_reserve(16).unwrap();
        let payload = u
            .table
            .push(HostBlob::from_reserved(vec![3; 16], res))
            .unwrap();
        assert_eq!(u.services.blob_budget.reserved(), 16);
        let mut cx = u.ctx_with_policy(Some(&pool), true);
        Host::spawn(&mut cx, "x".into(), own(&payload), borrow(&t)).unwrap();
        let done = u.done();
        assert_eq!(
            done[0].1.as_ref().unwrap_err(),
            "workers disabled by capability policy"
        );
        assert_eq!(u.table.len(), 1);
        assert_eq!(u.services.blob_budget.reserved(), 0);
        assert_eq!(u.services.in_flight(), 0);
    }

    #[test]
    fn spawn_from_a_worker_traps_instead_of_panicking() {
        let mut u = ui();
        let payload = u.table.push(HostBlob::new(vec![1])).unwrap();
        let mut cx = WorkerCtx {
            table: &mut u.table,
            canceller: &u.canceller,
            spawner: None,
        };
        let t = HostCancelToken::new(&mut cx).unwrap();
        let e = Host::spawn(&mut cx, "x".into(), own(&payload), borrow(&t)).unwrap_err();
        assert!(e.to_string().contains("UI-only"));
    }

    #[test]
    fn default_worker_count_is_clamped() {
        let n = default_workers();
        assert!((1..=4).contains(&n));
        assert!(n <= crate::runner::MAX_WORKERS);
    }

    #[test]
    fn nudger_rebumps_only_while_a_running_slot_is_cancelled() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_time()
            .build()
            .unwrap();
        let engine = crate::runner::build_engine().expect("pooled engine");
        let pool = Arc::new(PoolShared::new(2));
        let canceller = EpochCanceller::with_tokio(engine, rt.handle().clone());
        canceller.attach_pool(&pool);

        // Cancelling a non-running (queued) token bumps once and spawns no nudger.
        let queued_flag = Arc::new(AtomicBool::new(false));
        assert!(canceller.cancel(&queued_flag));
        std::thread::sleep(Duration::from_millis(15));
        assert_eq!(canceller.bumps(), 1);
        assert!(!canceller.nudger_running.load(Ordering::Acquire));

        // Cancelling a token held by an active slot re-bumps until the slot clears.
        let running_flag = Arc::new(AtomicBool::new(false));
        let guard = ActiveSlotGuard::enter(&pool.active_cancels[0], Arc::clone(&running_flag));
        assert!(canceller.cancel(&running_flag));
        let deadline = Instant::now() + Duration::from_millis(200);
        while canceller.bumps() < 3 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(
            canceller.bumps() >= 3,
            "nudger should re-bump while active cancelled slot remains live"
        );
        // Once the worker exits, the nudger stops and issues zero further bumps.
        drop(guard);
        let stop_deadline = Instant::now() + Duration::from_millis(200);
        while canceller.nudger_running.load(Ordering::Acquire) && Instant::now() < stop_deadline {
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(!canceller.nudger_running.load(Ordering::Acquire));
        let settled = canceller.bumps();
        std::thread::sleep(Duration::from_millis(25));
        assert_eq!(canceller.bumps(), settled);
    }
}
