//! Store data (`HostState`) and the Option-A completion plumbing shared with
//! off-main-thread workers (Tokio blocking pool, clipboard thread, rfd).

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use wasmtime::{Result, format_err};
use wasmtime::component::ResourceTable;
use wasmtime_wasi::filesystem::{Descriptor, Dir, File};
use wasmtime_wasi::{FsPerms, OpenMode, WasiCtx, WasiCtxView, WasiView};

use crate::bindings::zenith::desktop::shell::{InputEvent, OpenedFile, Sample};
use crate::blob::{BlobBudget, BlobReservation, BlobView, HostBlob};
use crate::clipboard::ClipboardHandle;
use crate::gpu::GpuShared;
use crate::host_fs::{FsCtx, FsView};
use crate::runner::WakeSignal;
use crate::shell::ShellState;
use crate::system::SystemState;
use crate::worker::{EpochCanceller, MemLimiter, PoolShared, Spawner, WorkerCtx, WorkerView};

/// Maximum concurrent in-flight Option-A requests (prevents guest spam from
/// exhausting Tokio blocking threads or host memory).
pub const MAX_IN_FLIGHT: u64 = 256;

/// Maximum pending completions queued for the UI store before new guest-issued
/// Option-A requests (including immediate rejections) trap with an error.
/// Total queue size is strictly bounded by `MAX_PENDING_COMPLETIONS + MAX_IN_FLIGHT`.
pub const MAX_PENDING_COMPLETIONS: usize = 512;

/// Shared type aliases so `host_fs` reuses the single [`BlobBudget`] accounting.
pub type ReadBudget = BlobBudget;
pub type ReadReservation = BlobReservation;

/// Explicit filesystem capability profile exposed as `ZENITH_PROFILE`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CapabilityProfile {
    /// Default: denies `open-host-path` / `write-atomic`, keeps read-only
    /// `parent_dir` on user-opened files for descriptor-only folder scrubbing
    /// of the file's direct siblings (never of subdirectories).
    #[default]
    Scoped,
    /// Denies `open-host-path` / `write-atomic` AND omits `parent_dir`.
    Strict,
    /// Allows `open-host-path` / `write-atomic` outside Zenith's own protected
    /// data/cache/key directories.
    Host,
}

impl CapabilityProfile {
    pub fn as_env(self) -> &'static str {
        match self {
            Self::Scoped => "scoped",
            Self::Strict => "strict",
            Self::Host => "host",
        }
    }

    pub fn allows_host_fs(self) -> bool {
        matches!(self, Self::Host)
    }

    pub fn grants_parent_dir(self) -> bool {
        !matches!(self, Self::Strict)
    }

    pub fn parent_dir_writable(self) -> bool {
        matches!(self, Self::Host)
    }

    /// Whether a directory descriptor also gives access to what is in its
    /// subdirectories, or only to its direct entries.
    pub fn allows_subdir_traversal(self) -> bool {
        matches!(self, Self::Host)
    }
}

#[derive(Clone, Debug)]
pub struct HostProfile {
    pub profile: CapabilityProfile,
    /// Directories unconditionally protected from guest access (Zenith's own
    /// data, cache, and key dirs plus defaults under `$HOME`).
    pub protected_dirs: Arc<Vec<PathBuf>>,
}

impl Default for HostProfile {
    fn default() -> Self {
        Self {
            profile: CapabilityProfile::Scoped,
            protected_dirs: Arc::new(crate::meta::protected_zenith_dirs()),
        }
    }
}

impl HostProfile {
    pub fn new(profile: CapabilityProfile) -> Self {
        Self {
            profile,
            protected_dirs: Arc::new(crate::meta::protected_zenith_dirs()),
        }
    }

    /// Only the `host_fs` tests use it.
    #[cfg(test)]
    pub fn with_protected_dirs(profile: CapabilityProfile, dirs: Vec<PathBuf>) -> Self {
        Self {
            profile,
            protected_dirs: Arc::new(dirs),
        }
    }
}

/// A user-chosen file (native picker, drag-and-drop, or CLI `--open`), opened
/// off the main thread by [`crate::host_fs::open_user_file`].
pub struct PickedFile {
    pub display_name: String,
    #[allow(dead_code)]
    pub path: PathBuf,
    pub file: std::fs::File,
    pub parent: Option<std::fs::File>,
}

/// Off-thread results, turned into `input-event`s (with resources pushed into
/// the store's `ResourceTable`) at the start of the next `update` batch.
pub enum Completion {
    FilePicked(u64, Option<PickedFile>),
    WriteDone(u64, Result<(), String>),
    ClipboardReadDone(u64, Result<Option<HostBlob>, String>),
    ClipboardWriteDone(u64, Result<(), String>),
    BufferReadDone(u64, Result<HostBlob, String>),
    /// `worker::spawn` result; the blob's `Arc<BlobData>` moves over without a copy.
    WorkerDone(u64, Result<HostBlob, String>),
    /// `host-fs::read-descriptor-to-blob` result (bytes never touch guest memory).
    /// Its reservation lives inside the `HostBlob` until the last `Arc` drops.
    ReadDone(u64, Result<HostBlob, String>),
    /// `host-fs::list-dir` result: sorted direct entry names plus budget reservation.
    DirListed(u64, Result<(Vec<String>, ReadReservation), String>),
    /// Unsolicited `file-opened` (drag-and-drop or CLI). Has no request ID: queue
    /// it with [`Services::push_unsolicited`] or, for background opens, bracket
    /// the work with [`Services::try_begin_unsolicited`] / [`Services::finish`].
    FileOpened(PickedFile),
}

/// Thread-safe services reachable from host imports and from worker threads.
pub struct Services {
    next_request_id: AtomicU64,
    /// Coherent outstanding-request count (incremented in `try_next_request_id`
    /// before an ID is returned, decremented in `complete` after the result is
    /// queued). Avoids cross-thread underflow when workers issue `host-fs` IDs.
    in_flight: AtomicU64,
    max_in_flight: u64,
    max_pending_completions: usize,
    completions: Mutex<Vec<Completion>>,
    /// Single aggregate live-byte budget shared by `HostBlob`, `HostBlobWriter`,
    /// `read-descriptor-to-blob`, `buffer-read`, `clipboard-read`, and `list-dir`.
    pub blob_budget: Arc<BlobBudget>,
    pub signal: Arc<WakeSignal>,
    pub tokio: tokio::runtime::Handle,
    pub clipboard: ClipboardHandle,
    pub start: Instant,
}

impl Services {
    pub fn new(
        signal: Arc<WakeSignal>,
        tokio: tokio::runtime::Handle,
        clipboard: ClipboardHandle,
    ) -> Self {
        Self::with_limits(
            signal,
            tokio,
            clipboard,
            Arc::new(BlobBudget::from_host_headroom()),
            MAX_IN_FLIGHT,
            MAX_PENDING_COMPLETIONS,
        )
    }

    pub fn with_limits(
        signal: Arc<WakeSignal>,
        tokio: tokio::runtime::Handle,
        clipboard: ClipboardHandle,
        blob_budget: Arc<BlobBudget>,
        max_in_flight: u64,
        max_pending_completions: usize,
    ) -> Self {
        Self {
            next_request_id: AtomicU64::new(1),
            in_flight: AtomicU64::new(0),
            max_in_flight,
            max_pending_completions,
            completions: Mutex::new(Vec::new()),
            blob_budget,
            signal,
            tokio,
            clipboard,
            start: Instant::now(),
        }
    }

    /// Check that the pending completion queue has headroom before accepting a
    /// new guest Option-A request. Returns a trap error once full so a guest
    /// that never drains `update` cannot grow host memory unboundedly.
    pub fn try_reserve_completion_slot(&self) -> Result<()> {
        let len = self.completions.lock().unwrap().len();
        if len >= self.max_pending_completions {
            return Err(format_err!(
                "pending completion queue full ({len}/{})",
                self.max_pending_completions
            ));
        }
        Ok(())
    }

    /// Atomically check the pending completion cap, allocate a request ID, and
    /// queue an immediate Option-A rejection event. Returns a trap error if the
    /// completion queue is already at `max_pending_completions`.
    pub fn reject_option_a(&self, build: impl FnOnce(u64) -> Completion) -> Result<u64> {
        let mut q = self.completions.lock().unwrap();
        if q.len() >= self.max_pending_completions {
            return Err(format_err!(
                "pending completion queue full ({}/{})",
                q.len(),
                self.max_pending_completions
            ));
        }
        let id = self.alloc_rejected_id();
        q.push(build(id));
        drop(q);
        self.signal.notify();
        Ok(id)
    }

    /// Try to acquire one in-flight slot and return a fresh request ID.
    /// Returns `None` if `in_flight` is already at `max_in_flight`.
    pub fn try_next_request_id(&self) -> Option<u64> {
        let mut cur = self.in_flight.load(Ordering::Acquire);
        loop {
            if cur >= self.max_in_flight {
                return None;
            }
            match self.in_flight.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(self.next_request_id.fetch_add(1, Ordering::Relaxed)),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Allocate a unique request ID for an immediate error completion that
    /// never entered the in-flight pool (e.g. cap reached or profile denied).
    pub fn alloc_rejected_id(&self) -> u64 {
        self.next_request_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Requests issued but not yet completed by their worker.
    pub fn in_flight(&self) -> u64 {
        self.in_flight.load(Ordering::Acquire)
    }

    /// Queue a completion and wake the host loop (coalesced).
    pub fn complete(&self, c: Completion) {
        self.finish(Some(c));
    }

    /// Try to count host-initiated background work (e.g. opening a dropped file
    /// on the Tokio pool) as in flight without allocating a request ID, respecting
    /// `max_in_flight`. Pair a `true` return with exactly one [`Services::finish`].
    pub fn try_begin_unsolicited(&self) -> bool {
        let mut cur = self.in_flight.load(Ordering::Acquire);
        loop {
            if cur >= self.max_in_flight {
                return false;
            }
            match self.in_flight.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    /// End one in-flight unit (from `try_next_request_id` or
    /// `try_begin_unsolicited`), queuing `c` if the work produced an event, and
    /// wake the host loop.
    pub fn finish(&self, c: Option<Completion>) {
        if let Some(c) = c {
            self.completions.lock().unwrap().push(c);
        }
        let prev = self.in_flight.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(prev > 0, "Services::finish called without matching in-flight start");
        self.signal.notify();
    }

    /// Queue an event that was never counted as in flight (e.g. CLI-opened
    /// files or immediate cap-rejection errors) and wake the host loop.
    pub fn push_unsolicited(&self, c: Completion) {
        self.completions.lock().unwrap().push(c);
        self.signal.notify();
    }

    pub fn has_completions(&self) -> bool {
        !self.completions.lock().unwrap().is_empty()
    }

    pub fn take_completions(&self) -> Vec<Completion> {
        std::mem::take(&mut *self.completions.lock().unwrap())
    }

    pub fn now_ns(&self) -> u64 {
        self.start.elapsed().as_nanos() as u64
    }
}

pub struct HostState {
    pub wasi: WasiCtx,
    pub table: ResourceTable,
    pub services: Arc<Services>,
    pub profile: HostProfile,
    pub shell: ShellState,
    pub system: SystemState,
    pub gpu: GpuShared,
    /// Shared engine handle behind every `cancel-token` (UI and workers).
    pub canceller: Arc<EpochCanceller>,
    /// UI linear-memory hard cap (DEC-011: stays at `POOL_MAX_MEMORY_BYTES` = 256 MiB
    /// even if `--worker-hard-cap-mib` raises the pooling ceiling for workers).
    pub limiter: MemLimiter,
    /// Submission side of the worker pool; `None` until the runner starts one
    /// (and for components without a `worker-entry` export or with `--no-workers`).
    pub workers: Option<Arc<PoolShared>>,
    /// True when `--no-workers` disabled worker pool creation by policy.
    pub workers_disabled: bool,
}

impl BlobView for HostState {
    fn blob_budget(&self) -> &Arc<BlobBudget> {
        &self.services.blob_budget
    }
}

impl FsView for HostState {
    fn fs(&mut self) -> FsCtx<'_> {
        FsCtx {
            table: &mut self.table,
            profile: &self.profile,
            services: &self.services,
        }
    }
}

impl WorkerView for HostState {
    fn worker(&mut self) -> WorkerCtx<'_> {
        WorkerCtx {
            table: &mut self.table,
            canceller: &self.canceller,
            spawner: Some(Spawner {
                pool: self.workers.as_ref(),
                workers_disabled: self.workers_disabled,
                services: &self.services,
            }),
        }
    }
}

impl zenith_webgpu::WasiWebGpuCtxView for HostState {
    fn webgpu_ctx(&mut self) -> zenith_webgpu::WasiWebGpuCtx<'_> {
        zenith_webgpu::WasiWebGpuCtx {
            instance: &self.gpu.global,
            poll_notifier: &self.gpu.poll_notifier,
            table: &mut self.table,
            options: &self.gpu.webgpu_options,
            swapchain: &self.gpu.swapchain,
        }
    }
}

impl WasiView for HostState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

/// Wrap an opened host file as a WASI 0.3 descriptor in *blocking* mode.
///
/// `allow_blocking_current_thread = true` makes wasmtime-wasi run file I/O
/// inline so the futures complete on first poll. That is required: Option-A
/// `app` exports are sync-typed, and Wasmtime 51 traps with
/// `CannotBlockSyncTask` if a sync task's import does not complete immediately.
pub fn file_descriptor(file: std::fs::File, perms: FsPerms, mode: OpenMode) -> Descriptor {
    Descriptor::File(File::new(file, perms, mode, true))
}

pub fn dir_descriptor(dir: std::fs::File, perms: FsPerms, mode: OpenMode) -> Descriptor {
    Descriptor::Dir(Dir::new(dir, perms, mode, true))
}

impl HostState {
    pub(crate) fn push_opened(&mut self, p: PickedFile) -> Result<OpenedFile> {
        let file = self
            .table
            .push(file_descriptor(p.file, FsPerms::ReadOnly, OpenMode::READ))?;
        let parent_dir = match p.parent {
            Some(dir) if self.profile.profile.grants_parent_dir() => {
                let (perms, mode) = if self.profile.profile.parent_dir_writable() {
                    (FsPerms::ReadWrite, OpenMode::READ | OpenMode::WRITE)
                } else {
                    (FsPerms::ReadOnly, OpenMode::READ)
                };
                Some(self.table.push(dir_descriptor(dir, perms, mode))?)
            }
            _ => None,
        };
        Ok(OpenedFile {
            display_name: p.display_name,
            file,
            parent_dir,
        })
    }

    /// Convert queued completions into samples appended after the input events.
    pub fn drain_completions_into(&mut self, samples: &mut Vec<Sample>) -> Result<()> {
        for c in self.services.take_completions() {
            let event = match c {
                Completion::FilePicked(id, picked) => {
                    let opened = match picked {
                        Some(p) => Some(self.push_opened(p)?),
                        None => None,
                    };
                    InputEvent::FilePicked((id, opened))
                }
                Completion::WriteDone(id, r) => InputEvent::WriteDone((id, r)),
                Completion::ClipboardReadDone(id, r) => {
                    let r = match r {
                        Ok(Some(blob)) => Ok(Some(self.table.push(blob)?)),
                        Ok(None) => Ok(None),
                        Err(e) => Err(e),
                    };
                    InputEvent::ClipboardReadDone((id, r))
                }
                Completion::ClipboardWriteDone(id, r) => InputEvent::ClipboardWriteDone((id, r)),
                Completion::BufferReadDone(id, r) => {
                    let r = match r {
                        Ok(blob) => Ok(self.table.push(blob)?),
                        Err(e) => Err(e),
                    };
                    InputEvent::BufferReadDone((id, r))
                }
                Completion::WorkerDone(id, r) => {
                    let r = match r {
                        Ok(blob) => Ok(self.table.push(blob)?),
                        Err(e) => Err(e),
                    };
                    InputEvent::WorkerDone((id, r))
                }
                Completion::ReadDone(id, r) => {
                    let r = match r {
                        Ok(blob) => Ok(self.table.push(blob)?),
                        Err(e) => Err(e),
                    };
                    InputEvent::ReadDone((id, r))
                }
                Completion::DirListed(id, r) => {
                    let r = r.map(|(names, _reservation)| names);
                    InputEvent::DirListed((id, r))
                }
                Completion::FileOpened(p) => InputEvent::FileOpened(self.push_opened(p)?),
            };
            samples.push(Sample {
                timestamp_ns: self.services.now_ns(),
                event,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clipboard::{ClipboardHandle, ClipboardMode};
    use crate::runner::WakeSignal;

    #[test]
    fn in_flight_never_underflows_under_concurrent_workers() {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let services = Arc::new(Services::new(
            WakeSignal::new(),
            rt.handle().clone(),
            ClipboardHandle::spawn(ClipboardMode::Mock),
        ));
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let drained = Arc::new(AtomicU64::new(0));
        let mut threads = Vec::new();
        for _ in 0..4 {
            let s = Arc::clone(&services);
            threads.push(std::thread::spawn(move || {
                for _ in 0..2_000 {
                    let id = s.try_next_request_id().unwrap();
                    s.complete(Completion::WriteDone(id, Ok(())));
                }
            }));
        }
        let s = Arc::clone(&services);
        let d = Arc::clone(&done);
        let dr = Arc::clone(&drained);
        let reader = std::thread::spawn(move || {
            while !d.load(Ordering::Relaxed) {
                let n = s.in_flight();
                assert!(n <= 4, "in_flight wrapped or exceeded worker count: {n}");
                let batch = s.take_completions();
                if !batch.is_empty() {
                    dr.fetch_add(batch.len() as u64, Ordering::Relaxed);
                }
            }
        });
        for t in threads {
            t.join().unwrap();
        }
        done.store(true, Ordering::Relaxed);
        reader.join().unwrap();
        let rest = services.take_completions().len() as u64;
        assert_eq!(services.in_flight(), 0);
        assert_eq!(drained.load(Ordering::Relaxed) + rest, 8_000);
    }

    #[test]
    fn rejected_option_a_completions_are_strictly_bounded() {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let services = Services::with_limits(
            WakeSignal::new(),
            rt.handle().clone(),
            ClipboardHandle::spawn(ClipboardMode::Mock),
            Arc::new(BlobBudget::with_cap(1024)),
            4,
            5,
        );
        for _ in 0..5 {
            services
                .reject_option_a(|id| Completion::WriteDone(id, Err("denied".into())))
                .unwrap();
        }
        assert!(services.try_reserve_completion_slot().is_err());
        assert!(
            services
                .reject_option_a(|id| Completion::WriteDone(id, Err("spam".into())))
                .is_err()
        );
        // Draining re-opens slots.
        assert_eq!(services.take_completions().len(), 5);
        assert!(services.try_reserve_completion_slot().is_ok());
        services
            .reject_option_a(|id| Completion::WriteDone(id, Err("ok-again".into())))
            .unwrap();
        assert_eq!(services.take_completions().len(), 1);
        assert_eq!(services.in_flight(), 0);
    }

    #[test]
    fn in_flight_cap_rejects_cleanly_and_frees_on_completion() {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let services = Services::with_limits(
            WakeSignal::new(),
            rt.handle().clone(),
            ClipboardHandle::spawn(ClipboardMode::Mock),
            Arc::new(BlobBudget::with_cap(1024)),
            3,
            MAX_PENDING_COMPLETIONS,
        );
        let id1 = services.try_next_request_id().unwrap();
        let id2 = services.try_next_request_id().unwrap();
        let id3 = services.try_next_request_id().unwrap();
        assert_eq!(services.in_flight(), 3);
        assert!(services.try_next_request_id().is_none());
        assert!(!services.try_begin_unsolicited());
        assert_eq!(services.in_flight(), 3);
        // Completing one frees a slot.
        services.complete(Completion::WriteDone(id1, Ok(())));
        assert_eq!(services.in_flight(), 2);
        let id4 = services.try_next_request_id().unwrap();
        assert_eq!(services.in_flight(), 3);
        // Draining all restores in_flight to 0.
        services.complete(Completion::WriteDone(id2, Ok(())));
        services.complete(Completion::WriteDone(id3, Ok(())));
        services.complete(Completion::WriteDone(id4, Ok(())));
        assert_eq!(services.in_flight(), 0);
    }

    #[test]
    fn unsolicited_events_do_not_disturb_in_flight() {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let services = Services::new(
            WakeSignal::new(),
            rt.handle().clone(),
            ClipboardHandle::spawn(ClipboardMode::Mock),
        );
        let id = services.try_next_request_id().unwrap();
        let res = services.blob_budget.try_reserve_capped(0, 1).unwrap();
        services.push_unsolicited(Completion::DirListed(0, Ok((vec![], res))));
        assert_eq!(services.in_flight(), 1, "push_unsolicited must not decrement");
        assert!(services.try_begin_unsolicited());
        assert_eq!(services.in_flight(), 2);
        services.finish(None); // background open failed: no event, slot released
        assert_eq!(services.in_flight(), 1);
        services.complete(Completion::WriteDone(id, Ok(())));
        assert_eq!(services.in_flight(), 0);
        assert_eq!(services.take_completions().len(), 2);
    }
}
