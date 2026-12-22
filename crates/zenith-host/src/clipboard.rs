//! Persistent background clipboard worker (one long-lived `std::thread`).
//!
//! Backends, chosen once on the worker thread:
//! * **wayland** (`wl-clipboard-rs`, data-control protocol): raw MIME blobs.
//!   Each write's `PreparedCopy` is moved to a dedicated serve thread and
//!   `serve()`d until another client takes ownership. It is never dropped right
//!   after writing (that would drop ownership immediately).
//! * **arboard** (X11/XWayland fallback): one long-lived `arboard::Clipboard`
//!   owned by the worker thread for the whole process lifetime, mapping
//!   `text/plain` <-> text and `image/png` <-> `ImageData` (via `png`).
//! * **mock** (`--mock-clipboard`): in-process MIME item for headless CI.
//!
//! Buffers this module allocates are charged to the caller's [`BlobBudget`]
//! before they are allocated. Not covered, because the libraries offer no size
//! query, limit or hook:
//! * **arboard reads**: `get_text` and `get_image` return an owned `String` / RGBA
//!   buffer already received in full (X11 INCR transfers included). Its size is
//!   chosen by the client owning the selection; it is charged once returned.
//! * **PNG encoding**: the `png` encoder builds the compressed image in buffers of
//!   its own before writing it out, both in [`encode_png`] (only its output is
//!   charged) and inside arboard's `set_image`.

use std::io::Cursor;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::Arc;
use std::thread;

use crate::blob::{BlobBudget, BlobData, BlobReservation, BudgetedBuf, HostBlob};

pub type Reply<T> = Box<dyn FnOnce(Result<T, String>) + Send>;

enum Job {
    Read {
        mime: String,
        budget: Arc<BlobBudget>,
        reply: Reply<Option<HostBlob>>,
    },
    Write {
        mime: String,
        data: Arc<BlobData>,
        budget: Arc<BlobBudget>,
        reply: Reply<()>,
    },
}

#[derive(Clone)]
pub struct ClipboardHandle {
    tx: Sender<Job>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClipboardMode {
    /// Real OS clipboard (Wayland data-control first, then arboard/X11).
    Os,
    Mock,
}

impl ClipboardHandle {
    pub fn spawn(mode: ClipboardMode) -> Self {
        let (tx, rx) = channel();
        thread::Builder::new()
            .name("zenith-clipboard".into())
            .spawn(move || worker(mode, rx))
            .expect("spawn clipboard worker");
        Self { tx }
    }

    /// The result is charged to `budget`.
    pub fn read(&self, mime: String, budget: Arc<BlobBudget>, reply: Reply<Option<HostBlob>>) {
        if let Err(e) = self.tx.send(Job::Read { mime, budget, reply })
            && let Job::Read { reply, .. } = e.0 {
                reply(Err("clipboard worker is gone".into()));
            }
    }

    /// Copies the backend makes of `data` are charged to `budget` (see the
    /// module docs for the exceptions).
    pub fn write(&self, mime: String, data: Arc<BlobData>, budget: Arc<BlobBudget>, reply: Reply<()>) {
        if let Err(e) = self.tx.send(Job::Write { mime, data, budget, reply })
            && let Job::Write { reply, .. } = e.0 {
                reply(Err("clipboard worker is gone".into()));
            }
    }
}

trait Backend {
    fn read(&mut self, mime: &str, budget: &Arc<BlobBudget>) -> Result<Option<HostBlob>, String>;
    fn write(&mut self, mime: &str, data: &Arc<BlobData>, budget: &Arc<BlobBudget>) -> Result<(), String>;
}

fn reserve(budget: &Arc<BlobBudget>, bytes: u64) -> Result<BlobReservation, String> {
    budget.try_reserve(bytes).ok_or_else(|| {
        format!(
            "clipboard: aggregate blob budget of {} bytes exceeded (requested {bytes}, {} reserved)",
            budget.cap(),
            budget.reserved()
        )
    })
}

fn worker(mode: ClipboardMode, rx: Receiver<Job>) {
    let (label, mut backend) = select_backend(mode);
    eprintln!("zenith-host: clipboard backend = {label}");
    for job in rx {
        // A panicking backend must still complete the request (Option-A
        // completions are the guest's only signal) and must not kill the worker.
        match job {
            Job::Read { mime, budget, reply } => {
                let r = catch_unwind(AssertUnwindSafe(|| backend.read(&mime, &budget)));
                reply(r.unwrap_or_else(|p| Err(panic_msg(p))));
            }
            Job::Write { mime, data, budget, reply } => {
                let r = catch_unwind(AssertUnwindSafe(|| backend.write(&mime, &data, &budget)));
                reply(r.unwrap_or_else(|p| Err(panic_msg(p))));
            }
        }
    }
}

fn panic_msg(p: Box<dyn std::any::Any + Send>) -> String {
    let msg = p
        .downcast_ref::<&str>()
        .map(|s| s.to_string())
        .or_else(|| p.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "unknown panic".into());
    format!("clipboard backend panicked: {msg}")
}

fn select_backend(mode: ClipboardMode) -> (&'static str, Box<dyn Backend>) {
    if mode == ClipboardMode::Mock {
        return ("mock", Box::new(MockBackend::default()));
    }
    #[cfg(target_os = "linux")]
    if std::env::var_os("WAYLAND_DISPLAY").is_some() {
        match wayland::probe() {
            Ok(()) => return ("wayland(wl-clipboard-rs)", Box::new(wayland::WaylandBackend)),
            Err(e) => eprintln!("zenith-host: wayland clipboard unavailable ({e}); trying arboard"),
        }
    }
    match arboard::Clipboard::new() {
        Ok(cb) => ("arboard", Box::new(ArboardBackend { cb, held: None })),
        Err(e) => {
            eprintln!("zenith-host: arboard clipboard unavailable ({e})");
            ("unavailable", Box::new(Unavailable(e.to_string())))
        }
    }
}

// ---------------------------------------------------------------- mock

/// Holds one logical item. It shares the written blob (and so its reservation)
/// instead of copying it.
#[derive(Default)]
struct MockBackend {
    item: Option<(String, Arc<BlobData>)>,
}

impl Backend for MockBackend {
    fn read(&mut self, mime: &str, _: &Arc<BlobBudget>) -> Result<Option<HostBlob>, String> {
        let hit = self.item.as_ref().filter(|(m, _)| m == mime);
        Ok(hit.map(|(_, data)| HostBlob { data: Arc::clone(data) }))
    }
    fn write(&mut self, mime: &str, data: &Arc<BlobData>, _: &Arc<BlobBudget>) -> Result<(), String> {
        self.item = Some((mime.to_string(), Arc::clone(data)));
        Ok(())
    }
}

struct Unavailable(String);

impl Backend for Unavailable {
    fn read(&mut self, _: &str, _: &Arc<BlobBudget>) -> Result<Option<HostBlob>, String> {
        Err(format!("no clipboard available: {}", self.0))
    }
    fn write(&mut self, _: &str, _: &Arc<BlobData>, _: &Arc<BlobBudget>) -> Result<(), String> {
        Err(format!("no clipboard available: {}", self.0))
    }
}

// ---------------------------------------------------------------- wayland

#[cfg(target_os = "linux")]
mod wayland {
    use super::*;
    use wl_clipboard_rs::{copy, paste};

    pub struct WaylandBackend;

    pub fn probe() -> Result<(), String> {
        match paste::get_mime_types(paste::ClipboardType::Regular, paste::Seat::Unspecified) {
            Ok(_) | Err(paste::Error::ClipboardEmpty) | Err(paste::Error::NoMimeType) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }

    fn is_text(mime: &str) -> bool {
        mime == "text/plain" || mime.starts_with("text/plain;")
    }

    /// Peak size of the copies made while preparing `len` bytes: the owned
    /// `Source::Bytes`, plus the `Arc<[u8]>` that wl-clipboard-rs 0.9.5 copies it
    /// into (`make_source`) before freeing the former.
    pub(super) fn prepare_copy_bytes(len: usize) -> u64 {
        (len as u64).saturating_mul(2)
    }

    impl Backend for WaylandBackend {
        fn read(&mut self, mime: &str, budget: &Arc<BlobBudget>) -> Result<Option<HostBlob>, String> {
            let want = if is_text(mime) {
                paste::MimeType::Text
            } else {
                paste::MimeType::Specific(mime)
            };
            match paste::get_contents(
                paste::ClipboardType::Regular,
                paste::Seat::Unspecified,
                want,
            ) {
                Ok((pipe, got)) => {
                    // `Specific` silently falls back to text; that is "not available" for us.
                    if !is_text(mime) && got != mime {
                        return Ok(None);
                    }
                    HostBlob::try_from_reader(budget, pipe).map(Some)
                }
                Err(paste::Error::ClipboardEmpty) | Err(paste::Error::NoMimeType) => Ok(None),
                Err(e) => Err(e.to_string()),
            }
        }

        fn write(&mut self, mime: &str, data: &Arc<BlobData>, budget: &Arc<BlobBudget>) -> Result<(), String> {
            use std::sync::atomic::{AtomicU64, Ordering};
            use std::time::{Duration, Instant};

            static WRITE_SEQ: AtomicU64 = AtomicU64::new(1);

            let mime_type = if is_text(mime) {
                copy::MimeType::Text
            } else {
                copy::MimeType::Specific(mime.to_string())
            };
            let mut charge = reserve(budget, prepare_copy_bytes(data.len()))?;
            let seq = WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
            let sentinel = format!("application/x-zenith-seq-{}-{seq}", std::process::id());
            let mut opts = copy::Options::new();
            // Foreground = no internal fork/thread; we run `serve()` on our own thread.
            opts.clipboard(copy::ClipboardType::Regular).foreground(true);
            let prepared = opts
                .prepare_copy_multi(vec![
                    copy::MimeSource {
                        source: copy::Source::Bytes(data[..].into()),
                        mime_type,
                    },
                    copy::MimeSource {
                        source: copy::Source::Bytes(Vec::new().into()),
                        mime_type: copy::MimeType::Specific(sentinel.clone()),
                    },
                ])
                .map_err(|e| e.to_string())?;
            // Only the copy being served is left. Its charge lives on the serve
            // thread until the selection is replaced.
            charge.shrink_to(data.len() as u64);
            // Ownership is now prepared. Keep serving paste requests until another
            // client replaces the selection (then `serve` returns and the thread exits).
            thread::Builder::new()
                .name("zenith-clipboard-serve".into())
                .spawn(move || {
                    let _charge = charge;
                    if let Err(e) = prepared.serve() {
                        eprintln!("zenith-host: clipboard serve ended: {e}");
                    }
                })
                .map_err(|e| e.to_string())?;

            // `prepare_copy_multi` buffers `set_selection` until `serve()` flushes it.
            // Wait briefly for the compositor to advertise our unique sentinel MIME so
            // an immediate `clipboard-read` cannot race against stale clipboard data.
            let deadline = Instant::now() + Duration::from_millis(150);
            while Instant::now() < deadline {
                if let Ok(mimes) = paste::get_mime_types(
                    paste::ClipboardType::Regular,
                    paste::Seat::Unspecified,
                ) && mimes.contains(&sentinel)
                {
                    break;
                }
                thread::sleep(Duration::from_millis(1));
            }
            Ok(())
        }
    }
}

// ---------------------------------------------------------------- arboard

struct ArboardBackend {
    /// Long-lived: on X11 arboard keeps selection ownership only while alive.
    cb: arboard::Clipboard,
    /// Charge for the copy arboard keeps of the last thing written.
    held: Option<BlobReservation>,
}

impl Backend for ArboardBackend {
    fn read(&mut self, mime: &str, budget: &Arc<BlobBudget>) -> Result<Option<HostBlob>, String> {
        match mime {
            "text/plain" | "text/plain;charset=utf-8" => match self.cb.get_text() {
                Ok(t) => HostBlob::try_new(budget, t.into_bytes()).map(Some),
                Err(arboard::Error::ContentNotAvailable) => Ok(None),
                Err(e) => Err(e.to_string()),
            },
            "image/png" => match self.cb.get_image() {
                Ok(img) => {
                    let _charge = reserve(budget, img.bytes.len() as u64)?;
                    encode_png(img.width, img.height, &img.bytes, budget).map(Some)
                }
                Err(arboard::Error::ContentNotAvailable) => Ok(None),
                Err(e) => Err(e.to_string()),
            },
            other => Err(format!("arboard backend does not support MIME `{other}`")),
        }
    }

    fn write(&mut self, mime: &str, data: &Arc<BlobData>, budget: &Arc<BlobBudget>) -> Result<(), String> {
        match mime {
            "text/plain" | "text/plain;charset=utf-8" => {
                let text = std::str::from_utf8(data).map_err(|e| format!("text/plain: {e}"))?;
                let charge = reserve(budget, data.len() as u64)?;
                self.cb.set_text(text).map_err(|e| e.to_string())?;
                self.held = Some(charge);
                Ok(())
            }
            "image/png" => {
                let (width, height, rgba, charge) = decode_png_rgba8(data, budget)?;
                self.cb
                    .set_image(arboard::ImageData {
                        width,
                        height,
                        bytes: rgba.into(),
                    })
                    .map_err(|e| e.to_string())?;
                self.held = Some(charge);
                Ok(())
            }
            other => Err(format!("arboard backend does not support MIME `{other}`")),
        }
    }
}

/// Decode to RGBA8. The returned reservation covers the pixels.
fn decode_png_rgba8(
    data: &[u8],
    budget: &Arc<BlobBudget>,
) -> Result<(usize, usize, Vec<u8>, BlobReservation), String> {
    let mut dec = png::Decoder::new(Cursor::new(data));
    dec.set_transformations(png::Transformations::normalize_to_color8() | png::Transformations::ALPHA);
    let mut reader = dec.read_info().map_err(|e| format!("png: {e}"))?;
    let size = reader.output_buffer_size().ok_or("png: image too large")?;
    // The header alone decides these sizes, so a tiny file can claim gigabytes:
    // charge the decoded and the expanded buffer before allocating them.
    let decoded_charge = reserve(budget, size as u64)?;
    let mut buf = Vec::new();
    buf.try_reserve_exact(size).map_err(|e| format!("png: {e}"))?;
    buf.resize(size, 0);
    let info = reader.next_frame(&mut buf).map_err(|e| format!("png: {e}"))?;
    buf.truncate(info.buffer_size());
    let (w, h) = (info.width as usize, info.height as usize);
    if info.color_type == png::ColorType::Rgba {
        return Ok((w, h, buf, decoded_charge));
    }
    let rgba_len = w.checked_mul(h).and_then(|n| n.checked_mul(4)).ok_or("png: image too large")?;
    let charge = reserve(budget, rgba_len as u64)?;
    let mut rgba = Vec::new();
    rgba.try_reserve_exact(rgba_len)
        .map_err(|e| format!("png: {e}"))?;
    match info.color_type {
        png::ColorType::Rgb => rgba.extend(buf.as_chunks::<3>().0.iter().flat_map(|p| [p[0], p[1], p[2], 255])),
        png::ColorType::GrayscaleAlpha => {
            rgba.extend(buf.as_chunks::<2>().0.iter().flat_map(|p| [p[0], p[0], p[0], p[1]]));
        }
        png::ColorType::Grayscale => rgba.extend(buf.iter().flat_map(|&g| [g, g, g, 255])),
        png::ColorType::Rgba | png::ColorType::Indexed => return Err("png: unexpanded palette".into()),
    }
    Ok((w, h, rgba, charge))
}

fn encode_png(width: usize, height: usize, rgba: &[u8], budget: &Arc<BlobBudget>) -> Result<HostBlob, String> {
    let mut out = BudgetedBuf::new(budget);
    let mut enc = png::Encoder::new(&mut out, width as u32, height as u32);
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    let mut w = enc.write_header().map_err(|e| e.to_string())?;
    w.write_image_data(rgba).map_err(|e| e.to_string())?;
    w.finish().map_err(|e| e.to_string())?;
    Ok(out.into_blob())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn budget(cap: u64) -> Arc<BlobBudget> {
        Arc::new(BlobBudget::with_cap(cap))
    }

    #[test]
    fn mock_shares_the_blob_instead_of_copying_it() {
        let b = budget(100);
        let blob = HostBlob::try_from_slice(&b, &[1; 80]).unwrap();
        let mut mock = MockBackend::default();
        mock.write("text/plain", &blob.data, &b).unwrap();
        // A copy would need 160 of 100 bytes.
        let got = mock.read("text/plain", &b).unwrap().unwrap();
        assert!(Arc::ptr_eq(&got.data, &blob.data));
        assert!(mock.read("image/png", &b).unwrap().is_none());
        drop((blob, got));
        assert_eq!(b.reserved(), 80, "the clipboard still holds it");
        drop(mock);
        assert_eq!(b.reserved(), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn wayland_write_charges_both_copies_then_only_the_served_one() {
        let b = budget(250);
        let blob = HostBlob::try_from_slice(&b, &[1; 100]).unwrap();
        // 100 for the blob and 200 for the copies do not fit in 250.
        assert!(reserve(&b, wayland::prepare_copy_bytes(blob.data.len())).is_err());
        let b = budget(300);
        let blob = HostBlob::try_from_slice(&b, &[1; 100]).unwrap();
        let mut charge = reserve(&b, wayland::prepare_copy_bytes(blob.data.len())).unwrap();
        assert_eq!(b.reserved(), 300);
        charge.shrink_to(blob.data.len() as u64);
        assert_eq!(b.reserved(), 200);
    }

    #[test]
    fn png_conversion_is_charged_and_round_trips() {
        let b = budget(1 << 20);
        let rgba: Vec<u8> = (0..32 * 16 * 4).map(|i| i as u8).collect();
        let png = encode_png(32, 16, &rgba, &b).unwrap();
        assert_eq!(b.reserved(), png.data.len() as u64);
        let (w, h, out, charge) = decode_png_rgba8(&png.data, &b).unwrap();
        assert_eq!((w, h), (32, 16));
        assert_eq!(out, rgba);
        assert_eq!(charge.bytes(), rgba.len() as u64);
        drop((png, charge));
        assert_eq!(b.reserved(), 0);
        assert!(encode_png(32, 16, &rgba, &budget(16)).is_err());
    }

    #[test]
    fn rgb_and_grayscale_expand_to_rgba() {
        for (color, src, want) in [
            (png::ColorType::Rgb, vec![1, 2, 3], vec![1, 2, 3, 255]),
            (png::ColorType::Grayscale, vec![9], vec![9, 9, 9, 255]),
            (png::ColorType::GrayscaleAlpha, vec![9, 4], vec![9, 9, 9, 4]),
        ] {
            let mut file = Vec::new();
            let mut enc = png::Encoder::new(&mut file, 1, 1);
            enc.set_color(color);
            enc.set_depth(png::BitDepth::Eight);
            enc.write_header().unwrap().write_image_data(&src).unwrap();
            assert_eq!(decode_png_rgba8(&file, &budget(1024)).unwrap().2, want);
        }
    }

    /// A file of about 100 bytes whose header claims 60000x60000 pixels.
    #[test]
    fn png_bomb_is_refused_before_allocating() {
        let mut file = Vec::new();
        let mut enc = png::Encoder::new(&mut file, 60_000, 60_000);
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        let mut w = enc.write_header().unwrap();
        // Enough for `read_info`, which stops at the first image data chunk.
        w.write_chunk(png::chunk::IDAT, &[0x78, 0x9c, 0x03, 0x00]).unwrap();
        drop(w);
        let b = budget(64 << 20);
        let err = decode_png_rgba8(&file, &b).unwrap_err();
        assert!(err.contains("budget"), "{err}");
        assert_eq!(b.reserved(), 0);
    }
}
