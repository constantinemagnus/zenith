//! `zenith:desktop/blob-io@0.1.0`, registered manually.
//!
//! The bindgen-generated `blob_io::add_to_linker` would lift every `list<u8>`
//! argument into a fresh host `Vec<u8>`. Here `blob-writer.append`,
//! `blob-writer.write-at` and `blob.from-bytes` take a [`WasmList<u8>`] and
//! copy straight from guest linear memory into the final destination buffer.
//!
//! Borrowing: `WasmList::as_le_slice` needs a shared borrow of the store
//! (guest memory) while the destination buffer lives in the store's
//! `ResourceTable` (which needs a mutable borrow). Rather than aliasing through
//! raw pointers, the writer's buffer is moved out with `mem::take`, filled from
//! the guest slice, and moved back. No `unsafe` and no temporary `Vec`.
//!
//! Every [`HostBlob`] and in-flight [`HostBlobWriter`] buffer charges its live
//! bytes against a shared [`BlobBudget`]. Reservations are RAII values released
//! automatically when the writer or the last `Arc<BlobData>` clone drops.
//!
//! Registered once, generically over [`BlobView`], for both the UI `HostState`
//! and the worker `WorkerState`.

use std::io::{self, Read, Write};
use std::mem;
use std::ops::Deref;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use wasmtime::component::{Linker, Resource, ResourceType, WasmList};
use wasmtime::{Result, StoreContextMut, format_err};
use wasmtime_wasi::WasiView;

/// Hard ceiling for a single blob (guards against guest-triggered host OOM aborts).
pub const MAX_BLOB_BYTES: u64 = 4 << 30;
/// Fallback aggregate live-blob ceiling when host headroom is unavailable (non-Linux).
pub const DEFAULT_FALLBACK_BLOB_BUDGET: u64 = 1 << 30;
/// Ceiling for the advisory `reserve-bytes` constructor hint.
const MAX_RESERVE_HINT: u64 = 256 << 20;

/// Compute aggregate live-blob byte ceiling from optional host memory headroom:
/// `None` (unknown/non-Linux) falls back to [`DEFAULT_FALLBACK_BLOB_BUDGET`] (1 GiB);
/// `Some(0)` (exhausted cgroup headroom) stays `0`.
pub fn compute_blob_budget(headroom: Option<u64>) -> u64 {
    match headroom {
        None => DEFAULT_FALLBACK_BLOB_BUDGET,
        Some(b) => (b / 2).min(MAX_BLOB_BYTES),
    }
}

/// Process-wide byte budget shared across all live [`HostBlob`]s, in-flight
/// [`HostBlobWriter`] buffers, and queued `read-descriptor-to-blob` /
/// `buffer-read` / `list-dir` buffers so concurrent guest allocations cannot
/// exhaust host memory outside the worker linear-memory cap.
#[derive(Debug)]
pub struct BlobBudget {
    reserved: AtomicU64,
    cap: u64,
}

impl Default for BlobBudget {
    fn default() -> Self {
        Self::with_cap(DEFAULT_FALLBACK_BLOB_BUDGET)
    }
}

impl BlobBudget {
    pub fn with_cap(cap: u64) -> Self {
        Self {
            reserved: AtomicU64::new(0),
            cap,
        }
    }

    pub fn from_host_headroom() -> Self {
        Self::with_cap(compute_blob_budget(crate::system::read_memory_budget_opt()))
    }

    pub fn cap(&self) -> u64 {
        self.cap
    }

    pub fn reserved(&self) -> u64 {
        self.reserved.load(Ordering::Acquire)
    }

    /// Reserve `bytes` against this budget's configured ceiling.
    pub fn try_reserve(self: &Arc<Self>, bytes: u64) -> Option<BlobReservation> {
        self.try_reserve_capped(bytes, self.cap)
    }

    /// Reserve `bytes` against `min(self.cap, extra_cap)`.
    pub fn try_reserve_capped(
        self: &Arc<Self>,
        bytes: u64,
        extra_cap: u64,
    ) -> Option<BlobReservation> {
        let mut r = BlobReservation {
            budget: Arc::clone(self),
            bytes: 0,
        };
        if r.try_grow_capped(bytes, extra_cap) {
            Some(r)
        } else {
            None
        }
    }
}

/// RAII byte reservation against [`BlobBudget`]; released automatically on drop
/// (error, cancellation, writer drop, or when the last `Arc<BlobData>` drops).
#[derive(Debug)]
pub struct BlobReservation {
    budget: Arc<BlobBudget>,
    bytes: u64,
}

impl BlobReservation {
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    pub fn try_grow(&mut self, additional: u64) -> bool {
        self.try_grow_capped(additional, self.budget.cap)
    }

    pub fn try_grow_capped(&mut self, additional: u64, extra_cap: u64) -> bool {
        if additional == 0 {
            return true;
        }
        let limit = self.budget.cap.min(extra_cap);
        let mut cur = self.budget.reserved.load(Ordering::Acquire);
        loop {
            let Some(next) = cur.checked_add(additional) else {
                return false;
            };
            if next > limit {
                return false;
            }
            match self.budget.reserved.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.bytes += additional;
                    return true;
                }
                Err(actual) => cur = actual,
            }
        }
    }

    /// Shrink the reservation down to `exact` bytes (e.g. after `shrink_to_fit`).
    pub fn shrink_to(&mut self, exact: u64) {
        if exact < self.bytes {
            let release = self.bytes - exact;
            self.bytes = exact;
            self.budget.reserved.fetch_sub(release, Ordering::AcqRel);
        }
    }

    /// Ensure the reservation covers at least `target` bytes, respecting the budget cap.
    fn sync_to(&mut self, target: u64) -> bool {
        if target > self.bytes {
            self.try_grow(target - self.bytes)
        } else {
            self.shrink_to(target);
            true
        }
    }
}

impl Drop for BlobReservation {
    fn drop(&mut self) {
        if self.bytes > 0 {
            self.budget.reserved.fetch_sub(self.bytes, Ordering::AcqRel);
        }
    }
}

/// Backing storage of a [`HostBlob`], keeping its [`BlobReservation`] alive
/// for exactly as long as any `Arc<BlobData>` clone exists (including off-thread
/// `write-atomic` and `clipboard-write` jobs).
#[derive(Debug, Default)]
pub struct BlobData {
    bytes: Vec<u8>,
    _reservation: Option<BlobReservation>,
}

impl BlobData {
    pub fn len(&self) -> usize {
        self.bytes.len()
    }
}

impl Deref for BlobData {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}

impl AsRef<[u8]> for BlobData {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// Immutable, cheaply-shareable byte blob. Cloning the `Arc` lets off-thread
/// Option-A jobs (`write-atomic`, `clipboard-write`) read it with zero copies
/// while keeping its budget reservation alive until the job completes.
#[derive(Clone, Debug, Default)]
pub struct HostBlob {
    pub data: Arc<BlobData>,
}

impl HostBlob {
    /// Uncharged constructor reserved for unit tests and empty blobs.
    #[cfg(test)]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self {
            data: Arc::new(BlobData {
                bytes,
                _reservation: None,
            }),
        }
    }

    /// Construct a blob charging `bytes.capacity()` (or `bytes.len()` after
    /// shrinking) against `budget`; returns `Err` without panicking if exceeded.
    pub fn try_new(budget: &Arc<BlobBudget>, mut bytes: Vec<u8>) -> std::result::Result<Self, String> {
        bytes.shrink_to_fit();
        let charge = bytes.capacity() as u64;
        if charge > MAX_BLOB_BYTES {
            return Err(format!("blob exceeds maximum size ({MAX_BLOB_BYTES} bytes)"));
        }
        let res = budget.try_reserve(charge).ok_or_else(|| {
            format!(
                "aggregate blob budget of {} bytes exceeded (requested {charge}, {} reserved)",
                budget.cap(),
                budget.reserved()
            )
        })?;
        Ok(Self::from_reserved(bytes, res))
    }

    /// Copy `src` into a newly allocated, budget-charged [`HostBlob`], checking
    /// the budget BEFORE allocating so an over-budget call never even copies.
    pub fn try_from_slice(budget: &Arc<BlobBudget>, src: &[u8]) -> std::result::Result<Self, String> {
        let len = src.len() as u64;
        if len > MAX_BLOB_BYTES {
            return Err(format!("blob exceeds maximum size ({MAX_BLOB_BYTES} bytes)"));
        }
        let mut res = budget.try_reserve(len).ok_or_else(|| {
            format!(
                "aggregate blob budget of {} bytes exceeded (requested {len}, {} reserved)",
                budget.cap(),
                budget.reserved()
            )
        })?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(src.len())
            .map_err(|e| format!("blob allocation failed: {e}"))?;
        bytes.extend_from_slice(src);
        let cap = bytes.capacity() as u64;
        if cap > len && !res.try_grow(cap - len) {
            return Err(format!(
                "aggregate blob budget of {} bytes exceeded (capacity {cap}, {} reserved)",
                budget.cap(),
                budget.reserved()
            ));
        }
        Ok(Self::from_reserved(bytes, res))
    }

    /// Read `src` to its end into a budget-charged [`HostBlob`]. The size of the
    /// stream is unknown up front, so every growth step is charged before it is
    /// allocated and a stream that outgrows the budget is abandoned there.
    // Outside tests, only the Wayland clipboard reads from a stream.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn try_from_reader(budget: &Arc<BlobBudget>, mut src: impl Read) -> std::result::Result<Self, String> {
        let mut out = BudgetedBuf::new(budget);
        let mut chunk = [0u8; 16 * 1024];
        loop {
            match src.read(&mut chunk) {
                Ok(0) => return Ok(out.into_blob()),
                Ok(n) => out.push(&chunk[..n])?,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e.to_string()),
            }
        }
    }

    /// Wrap an already-reserved buffer without double-charging `BlobBudget`.
    pub fn from_reserved(bytes: Vec<u8>, reservation: BlobReservation) -> Self {
        Self {
            data: Arc::new(BlobData {
                bytes,
                _reservation: Some(reservation),
            }),
        }
    }
}

/// Append-only buffer whose capacity is charged to a [`BlobBudget`] before it is
/// allocated. For host-side producers of unknown output size.
pub struct BudgetedBuf {
    buf: Vec<u8>,
    reservation: BlobReservation,
}

impl BudgetedBuf {
    pub fn new(budget: &Arc<BlobBudget>) -> Self {
        Self {
            buf: Vec::new(),
            reservation: BlobReservation {
                budget: Arc::clone(budget),
                bytes: 0,
            },
        }
    }

    fn push(&mut self, src: &[u8]) -> std::result::Result<(), String> {
        let end = self.buf.len() as u64;
        write_into_budgeted(&mut self.buf, end, src, &mut self.reservation)
    }

    pub fn into_blob(mut self) -> HostBlob {
        self.buf.shrink_to_fit();
        self.reservation.shrink_to(self.buf.capacity() as u64);
        HostBlob::from_reserved(self.buf, self.reservation)
    }
}

impl Write for BudgetedBuf {
    fn write(&mut self, src: &[u8]) -> io::Result<usize> {
        self.push(src).map_err(io::Error::other)?;
        Ok(src.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Growable writer. `finish` moves both the buffer and its budget reservation
/// into a [`HostBlob`] and leaves the writer empty (zero double-charging).
#[derive(Debug, Default)]
pub struct HostBlobWriter {
    pub buf: Vec<u8>,
    pub reservation: Option<BlobReservation>,
}

/// Store data that exposes the shared [`BlobBudget`] alongside `WasiView`.
pub trait BlobView: WasiView + 'static {
    fn blob_budget(&self) -> &Arc<BlobBudget>;
}

const INSTANCE: &str = "zenith:desktop/blob-io@0.1.0";

/// Copies `src` into `buf` at `offset`, zero-filling any gap and extending as
/// needed, charging any capacity growth against `reservation` BEFORE allocating.
fn write_into_budgeted(
    buf: &mut Vec<u8>,
    offset: u64,
    src: &[u8],
    reservation: &mut BlobReservation,
) -> std::result::Result<(), String> {
    let end = offset
        .checked_add(src.len() as u64)
        .filter(|&end| end <= MAX_BLOB_BYTES)
        .ok_or_else(|| format!("blob would exceed {MAX_BLOB_BYTES} bytes"))?;
    let (offset, end) = (offset as usize, end as usize);
    if end > buf.len() {
        let need = end - buf.len();
        if end > buf.capacity() {
            // Predict amortized growth bounded by MAX_BLOB_BYTES and charge the
            // full capacity delta BEFORE allocating so retained memory is covered.
            let target = buf
                .capacity()
                .saturating_mul(2)
                .max(end)
                .min(MAX_BLOB_BYTES as usize);
            let delta = target.saturating_sub(buf.capacity()) as u64;
            if !reservation.try_grow(delta) {
                // Fall back to exact reserve if doubling would cross the cap.
                let exact_delta = end.saturating_sub(buf.capacity()) as u64;
                if !reservation.try_grow(exact_delta) {
                    return Err(format!(
                        "aggregate blob budget of {} bytes exceeded (need {exact_delta} more bytes, {} reserved)",
                        reservation.budget.cap(),
                        reservation.budget.reserved()
                    ));
                }
                if let Err(e) = buf.try_reserve_exact(need) {
                    reservation.shrink_to(buf.capacity() as u64);
                    return Err(format!("blob-writer allocation failed: {e}"));
                }
            } else if let Err(e) = buf.try_reserve_exact(target - buf.len()) {
                reservation.shrink_to(buf.capacity() as u64);
                return Err(format!("blob-writer allocation failed: {e}"));
            }
            // If allocator rounded capacity beyond our reservation, cover or fail cleanly.
            let actual_cap = buf.capacity() as u64;
            if actual_cap > reservation.bytes() && !reservation.try_grow(actual_cap - reservation.bytes())
            {
                return Err(format!(
                    "aggregate blob budget of {} bytes exceeded",
                    reservation.budget.cap()
                ));
            }
        }
        if offset > buf.len() {
            buf.resize(offset, 0);
        }
        // Overwrite the overlapping head, then append the tail directly from guest memory.
        let overlap = buf.len() - offset;
        buf[offset..].copy_from_slice(&src[..overlap]);
        buf.extend_from_slice(&src[overlap..]);
    } else {
        buf[offset..end].copy_from_slice(src);
    }
    Ok(())
}

/// Copy `data[offset..offset + len]` (clamped) for `blob.read-range`.
///
/// Not fully accounted: the charge ends when this returns, but the `Vec` lives
/// on until Wasmtime has lowered it into guest memory, which can run the guest's
/// allocator first. Other stores can reserve the released bytes meanwhile. The
/// charge does bound the size of each such buffer, and a store has at most one.
fn read_range(
    budget: &Arc<BlobBudget>,
    data: &[u8],
    offset: u64,
    len: u32,
) -> std::result::Result<Vec<u8>, String> {
    let start = usize::try_from(offset).unwrap_or(usize::MAX).min(data.len());
    let end = start.saturating_add(len as usize).min(data.len());
    let src = &data[start..end];
    let _charge = budget.try_reserve(src.len() as u64).ok_or_else(|| {
        format!(
            "aggregate blob budget of {} bytes exceeded (range of {} bytes, {} reserved); read in smaller ranges",
            budget.cap(),
            src.len(),
            budget.reserved()
        )
    })?;
    let mut out = Vec::new();
    out.try_reserve_exact(src.len())
        .map_err(|e| format!("range allocation failed: {e}"))?;
    out.extend_from_slice(src);
    Ok(out)
}

/// Shared body of `append` / `write-at`: split-borrow via `mem::take`.
fn writer_write<T: BlobView>(
    mut store: StoreContextMut<'_, T>,
    this: &Resource<HostBlobWriter>,
    offset: Option<u64>,
    chunk: &WasmList<u8>,
) -> Result<std::result::Result<(), String>> {
    let budget = Arc::clone(store.data().blob_budget());
    let (mut buf, mut reservation) = {
        let w = store.data_mut().ctx().table.get_mut(this)?;
        (mem::take(&mut w.buf), w.reservation.take())
    };
    let res_opt = reservation.take();
    let result = match res_opt.or_else(|| budget.try_reserve(buf.capacity() as u64)) {
        None => Err(format!(
            "aggregate blob budget of {} bytes exceeded",
            budget.cap()
        )),
        Some(mut res) => {
            let r = {
                let src: &[u8] = chunk.as_le_slice(&store);
                let offset = offset.unwrap_or(buf.len() as u64);
                write_into_budgeted(&mut buf, offset, src, &mut res)
            };
            reservation = Some(res);
            r
        }
    };
    let w = store.data_mut().ctx().table.get_mut(this)?;
    w.buf = buf;
    w.reservation = reservation;
    Ok(result)
}

pub fn add_to_linker<T: BlobView>(linker: &mut Linker<T>) -> Result<()> {
    let mut inst = linker.instance(INSTANCE)?;

    inst.resource("blob", ResourceType::host::<HostBlob>(), |mut store, rep| {
        store
            .data_mut()
            .ctx()
            .table
            .delete(Resource::<HostBlob>::new_own(rep))?;
        Ok(())
    })?;
    inst.resource(
        "blob-writer",
        ResourceType::host::<HostBlobWriter>(),
        |mut store, rep| {
            store
                .data_mut()
                .ctx()
                .table
                .delete(Resource::<HostBlobWriter>::new_own(rep))?;
            Ok(())
        },
    )?;

    inst.func_wrap(
        "[method]blob.size",
        |mut store: StoreContextMut<'_, T>, (this,): (Resource<HostBlob>,)| {
            let blob = store.data_mut().ctx().table.get(&this)?;
            Ok((blob.data.len() as u64,))
        },
    )?;

    inst.func_wrap(
        "[method]blob.read-range",
        |mut store: StoreContextMut<'_, T>,
         (this, offset, len): (Resource<HostBlob>, u64, u32)| {
            let budget = Arc::clone(store.data().blob_budget());
            let data = &store.data_mut().ctx().table.get(&this)?.data;
            // No `result` in the WIT signature, so over budget traps the guest
            // (as in `from-bytes`).
            let bytes = read_range(&budget, data, offset, len)
                .map_err(|e| format_err!("blob.read-range: {e}"))?;
            Ok((bytes,))
        },
    )?;

    inst.func_wrap(
        "[static]blob.from-bytes",
        |mut store: StoreContextMut<'_, T>, (data,): (WasmList<u8>,)| {
            let budget = Arc::clone(store.data().blob_budget());
            // Charge BEFORE copying out of guest linear memory. Because WIT
            // `from-bytes` has no `result`, exceeding the budget traps the guest
            // cleanly rather than panicking or OOM-aborting the host.
            let blob = HostBlob::try_from_slice(&budget, data.as_le_slice(&store))
                .map_err(|e| format_err!("blob.from-bytes: {e}"))?;
            let res = store.data_mut().ctx().table.push(blob)?;
            Ok((res,))
        },
    )?;

    inst.func_wrap(
        "[constructor]blob-writer",
        |mut store: StoreContextMut<'_, T>, (reserve,): (u64,)| {
            let budget = Arc::clone(store.data().blob_budget());
            let mut buf = Vec::new();
            let mut reservation = None;
            // Advisory hint only: clamp to MAX_RESERVE_HINT and remaining budget.
            let hint = reserve.min(MAX_RESERVE_HINT);
            if hint > 0
                && let Some(mut res) = budget.try_reserve(hint)
                && buf.try_reserve_exact(hint as usize).is_ok()
            {
                if res.sync_to(buf.capacity() as u64) {
                    reservation = Some(res);
                } else {
                    buf = Vec::new();
                }
            }
            let res = store
                .data_mut()
                .ctx()
                .table
                .push(HostBlobWriter { buf, reservation })?;
            Ok((res,))
        },
    )?;

    inst.func_wrap(
        "[method]blob-writer.append",
        |store: StoreContextMut<'_, T>,
         (this, chunk): (Resource<HostBlobWriter>, WasmList<u8>)| {
            Ok((writer_write(store, &this, None, &chunk)?,))
        },
    )?;

    inst.func_wrap(
        "[method]blob-writer.write-at",
        |store: StoreContextMut<'_, T>,
         (this, offset, chunk): (Resource<HostBlobWriter>, u64, WasmList<u8>)| {
            Ok((writer_write(store, &this, Some(offset), &chunk)?,))
        },
    )?;

    inst.func_wrap(
        "[method]blob-writer.finish",
        |mut store: StoreContextMut<'_, T>, (this,): (Resource<HostBlobWriter>,)| {
            let budget = Arc::clone(store.data().blob_budget());
            let table = store.data_mut().ctx().table;
            let w = table.get_mut(&this)?;
            let mut buf = mem::take(&mut w.buf);
            let mut reservation = w.reservation.take();
            buf.shrink_to_fit();
            let res = match reservation.take() {
                Some(mut r) => {
                    r.shrink_to(buf.capacity() as u64);
                    r
                }
                None => budget
                    .try_reserve(buf.capacity() as u64)
                    .ok_or_else(|| format_err!("blob-writer.finish: aggregate blob budget exceeded"))?,
            };
            let blob = HostBlob::from_reserved(buf, res);
            let out = table.push(blob)?;
            Ok((out,))
        },
    )?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_at_overwrite_extend_and_gap() {
        let budget = Arc::new(BlobBudget::with_cap(1024));
        let mut res = budget.try_reserve(5).unwrap();
        let mut b = b"hello".to_vec();
        b.shrink_to_fit();
        res.sync_to(b.capacity() as u64);
        write_into_budgeted(&mut b, 1, b"EL", &mut res).unwrap();
        assert_eq!(b, b"hELlo");
        write_into_budgeted(&mut b, 3, b"LO!!", &mut res).unwrap();
        assert_eq!(b, b"hELLO!!");
        write_into_budgeted(&mut b, 9, b"x", &mut res).unwrap();
        assert_eq!(b, b"hELLO!!\0\0x");
        let len = b.len() as u64;
        write_into_budgeted(&mut b, len, b"yz", &mut res).unwrap();
        assert_eq!(b, b"hELLO!!\0\0xyz");
        assert!(budget.reserved() >= b.len() as u64);
        drop(res);
        assert_eq!(budget.reserved(), 0);
    }

    #[test]
    fn blob_budget_enforces_cap_and_releases_on_last_arc_drop() {
        let budget = Arc::new(BlobBudget::with_cap(16));
        let b1 = HostBlob::try_from_slice(&budget, b"0123456789").unwrap();
        assert_eq!(budget.reserved(), 10);
        // Cloning the Arc does not double-charge.
        let b1_clone = b1.clone();
        assert_eq!(budget.reserved(), 10);
        // Exceeding the aggregate cap fails cleanly without panicking.
        assert!(HostBlob::try_from_slice(&budget, b"0123456").is_err());
        assert_eq!(budget.reserved(), 10);
        // Exactly at the cap succeeds.
        let b2 = HostBlob::try_from_slice(&budget, b"abcdef").unwrap();
        assert_eq!(budget.reserved(), 16);
        // Dropping one clone keeps the reservation alive until the last clone drops.
        drop(b1);
        assert_eq!(budget.reserved(), 16);
        drop(b1_clone);
        assert_eq!(budget.reserved(), 6);
        drop(b2);
        assert_eq!(budget.reserved(), 0);
    }

    #[test]
    fn writer_budget_prevents_over_allocation_and_transfers_without_double_charge() {
        let budget = Arc::new(BlobBudget::with_cap(10));
        let mut res = budget.try_reserve(0).unwrap();
        let mut buf = Vec::new();
        assert!(write_into_budgeted(&mut buf, 0, b"123456", &mut res).is_ok());
        assert_eq!(budget.reserved(), buf.capacity() as u64);
        // Writing beyond the cap returns Err cleanly and keeps existing data intact.
        assert!(write_into_budgeted(&mut buf, 6, b"789012", &mut res).is_err());
        assert_eq!(buf, b"123456");
        // Transferring reservation into HostBlob does not double-charge.
        buf.shrink_to_fit();
        res.shrink_to(buf.capacity() as u64);
        let blob = HostBlob::from_reserved(buf, res);
        assert_eq!(budget.reserved(), 6);
        drop(blob);
        assert_eq!(budget.reserved(), 0);
    }

    #[test]
    fn read_range_clamps_and_respects_the_budget() {
        let budget = Arc::new(BlobBudget::with_cap(16));
        let blob = HostBlob::try_from_slice(&budget, b"0123456789").unwrap();
        let get = |off, len| read_range(&budget, &blob.data, off, len);
        assert_eq!(get(2, 3).unwrap(), b"234");
        assert_eq!(get(8, 100).unwrap(), b"89");
        assert!(get(u64::MAX, u32::MAX).unwrap().is_empty());
        // 10 of 16 bytes are held by the blob itself.
        assert_eq!(get(0, 6).unwrap().len(), 6);
        assert!(get(0, 7).is_err());
        assert_eq!(budget.reserved(), 10);
    }

    /// An endless stream that records how much was taken from it.
    struct Endless(usize);
    impl Read for Endless {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            buf.fill(7);
            self.0 += buf.len();
            Ok(buf.len())
        }
    }

    #[test]
    fn stream_reads_stop_at_the_budget_and_release_it() {
        let budget = Arc::new(BlobBudget::with_cap(100_000));
        let mut src = Endless(0);
        assert!(HostBlob::try_from_reader(&budget, &mut src).is_err());
        assert!(src.0 <= 100_000 + 16 * 1024, "read {} bytes", src.0);
        assert_eq!(budget.reserved(), 0);

        let blob = HostBlob::try_from_reader(&budget, Endless(0).take(50_000)).unwrap();
        assert_eq!(blob.data.len(), 50_000);
        assert_eq!(budget.reserved(), blob.data.bytes.capacity() as u64);
        drop(blob);
        assert_eq!(budget.reserved(), 0);
    }

    #[test]
    fn compute_blob_budget_handles_none_zero_and_headroom() {
        assert_eq!(compute_blob_budget(None), DEFAULT_FALLBACK_BLOB_BUDGET);
        assert_eq!(compute_blob_budget(Some(0)), 0);
        assert_eq!(compute_blob_budget(Some(100)), 50);
        assert_eq!(compute_blob_budget(Some(100 << 30)), MAX_BLOB_BYTES);
    }
}
