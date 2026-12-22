//! `worker-entry.run-task`: runs on host worker threads, each task in a worker
//! instance with its own linear memory (no UI state, no `AppCell`).

use core::hint::black_box;

use zenith_sdk::{Blob, BlobWriter, CancelToken, ZenithWorker};

use crate::decode::{self, STRIP_BYTES, STRIP_ROWS, TILE_BYTES, TILE_COUNT, TILE_SIZE};

pub const TASK_DECODE: &str = "decode-tile";
pub const TASK_SPIN: &str = "uncooperative-spin";
pub const TASK_SPIKE: &str = "spike-memory";
pub const TASK_PANIC: &str = "panic-task";
pub const TASK_DECODE_BLOB: &str = "decode-blob";

/// `decode-tile` payload: tile index + seed (both u32 LE).
pub const DECODE_PAYLOAD_BYTES: u32 = 8;

pub fn decode_payload(tile: u32, seed: u32) -> [u8; 8] {
    let mut p = [0; 8];
    p[..4].copy_from_slice(&tile.to_le_bytes());
    p[4..].copy_from_slice(&seed.to_le_bytes());
    p
}

/// `decode-blob` reads its input in chunks of this size (checking `cancel` before each).
const READ_CHUNK: u32 = 64 << 10;

/// Dependent `black_box` steps in `uncooperative-spin`: roughly 30-60 s of CPU,
/// far past every smoke timeout, so a missed preemption shows up as a FAIL
/// (an `Ok` result or a timeout) rather than hanging the run forever.
const SPIN_ITERS: u64 = 1 << 35;

/// `spike-memory`: 48 MiB, past the host's 32 MiB worker-recycle watermark and
/// well under its 128 MiB hard cap.
pub const SPIKE_BYTES: usize = 48 << 20;
pub const SPIKE_PAGE: usize = 4096;
/// `spike-memory` result: checksum (u64 LE) + peak worker linear memory bytes (u64 LE).
pub const SPIKE_RESULT_BYTES: u32 = 16;

/// The checksum `spike-memory` must return (UI-side check, no 48 MiB allocation).
pub fn spike_expected_checksum() -> u64 {
    (0..SPIKE_BYTES / SPIKE_PAGE).map(|p| u64::from(spike_byte(p))).sum()
}

fn spike_byte(page: usize) -> u8 {
    (page as u8) ^ 0xa5
}

pub struct Tasks;

impl ZenithWorker for Tasks {
    fn run_task(task_name: String, payload: Blob, cancel: &CancelToken) -> Result<Blob, String> {
        match task_name.as_str() {
            TASK_DECODE => decode_tile(&payload, cancel),
            TASK_SPIN => Ok(uncooperative_spin()),
            TASK_SPIKE => Ok(spike_memory()),
            TASK_PANIC => panic!("worker-demo: intentional panic-task"),
            TASK_DECODE_BLOB => decode_blob(&payload, cancel),
            other => Err(format!("worker-demo: unknown task {other:?}")),
        }
    }
}

/// Decode one 512×512 Rgba16Float tile, streaming 64 KiB strips (16 rows) into
/// a host `BlobWriter`; checks `cancel` before every strip.
fn decode_tile(payload: &Blob, cancel: &CancelToken) -> Result<Blob, String> {
    let raw = payload.read_range(0, DECODE_PAYLOAD_BYTES);
    let raw: [u8; 8] = raw
        .as_slice()
        .try_into()
        .map_err(|_| format!("decode-tile: payload is {} bytes, want {DECODE_PAYLOAD_BYTES}", raw.len()))?;
    let tile = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let seed = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    if tile >= TILE_COUNT {
        return Err(format!("decode-tile: tile {tile} out of range 0..{TILE_COUNT}"));
    }
    stream_tile(tile, seed, cancel)
}

/// Stream `tile` of the `seed`-ed image into a host `BlobWriter` in 64 KiB
/// strips (16 rows), checking `cancel` before every strip.
fn stream_tile(tile: u32, seed: u32, cancel: &CancelToken) -> Result<Blob, String> {
    let writer = BlobWriter::new(TILE_BYTES);
    let mut strip = Vec::with_capacity(STRIP_BYTES);
    for y0 in (0..TILE_SIZE).step_by(STRIP_ROWS as usize) {
        if cancel.is_cancelled() {
            return Err("cancelled".to_owned());
        }
        strip.clear();
        decode::decode_rows(tile, seed, y0, y0 + STRIP_ROWS, &mut strip);
        writer.append(&strip)?;
    }
    Ok(writer.finish())
}

/// "Decode" an arbitrary input blob (e.g. a user file from `read-descriptor-to-blob`)
/// into one 512×512 Rgba16Float tile: read it in 64 KiB `read-range` chunks
/// into an FNV-1a digest (checking `cancel` before each), then stream tile 0
/// of the image seeded by that digest. The file's bytes enter only this
/// worker's linear memory, one chunk at a time.
fn decode_blob(input: &Blob, cancel: &CancelToken) -> Result<Blob, String> {
    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
    let size = input.size();
    let mut digest = FNV_OFFSET;
    let mut offset = 0;
    while offset < size {
        if cancel.is_cancelled() {
            return Err("cancelled".to_owned());
        }
        let chunk = input.read_range(offset, READ_CHUNK);
        if chunk.is_empty() {
            return Err(format!("decode-blob: read-range ended at {offset} of {size} bytes"));
        }
        for &b in &chunk {
            digest = (digest ^ u64::from(b)).wrapping_mul(FNV_PRIME);
        }
        offset += chunk.len() as u64;
    }
    stream_tile(0, (digest ^ (digest >> 32)) as u32, cancel)
}

/// Never calls `cancel.is_cancelled()`: only the host's epoch preemption can
/// stop this before it finishes.
fn uncooperative_spin() -> Blob {
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    for i in 0..SPIN_ITERS {
        x = black_box(x.rotate_left(5) ^ i);
    }
    Blob::from_bytes(&x.to_le_bytes())
}

/// Commit 48 MiB of worker linear memory (one write per 4 KiB page), drop it,
/// and return checksum + peak linear memory size.
fn spike_memory() -> Blob {
    let mut buf = vec![0u8; SPIKE_BYTES];
    for (page, chunk) in buf.chunks_mut(SPIKE_PAGE).enumerate() {
        chunk[0] = black_box(spike_byte(page));
    }
    let checksum: u64 = buf.chunks(SPIKE_PAGE).map(|c| u64::from(black_box(c[0]))).sum();
    let peak = linear_memory_bytes();
    drop(black_box(buf));
    let mut out = [0u8; SPIKE_RESULT_BYTES as usize];
    out[..8].copy_from_slice(&checksum.to_le_bytes());
    out[8..].copy_from_slice(&peak.to_le_bytes());
    Blob::from_bytes(&out)
}

pub fn linear_memory_bytes() -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        core::arch::wasm32::memory_size(0) as u64 * 65536
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        0
    }
}
