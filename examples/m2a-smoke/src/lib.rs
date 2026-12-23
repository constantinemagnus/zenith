//! M2a smoke test guest (`wasm32-wasip3`).
//!
//! Prints `[m2a-smoke] PASS|FAIL|INFO <check>: <detail>` lines and a final
//! `SUMMARY`. Guest args (after `--` on the zenith-host command line):
//!   --dir <path>   scratch directory for host-fs checks (default /tmp)
//!   --auto-wait    return `action::wait` once automated checks finish
//!                  (implied in headless mode)
//!   --auto-pick    (windowed) open the native file picker on the first update,
//!                  to show frames keep rendering while the dialog is open
//!
//! Keys (windowed): O = non-blocking file picker, W = toggle wait/animate,
//! Q / Esc = quit.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::time::Instant;

use zenith_sdk::host_fs::{self, HostPath};
use zenith_sdk::wasi::filesystem::types::{DescriptorFlags, OpenFlags, PathFlags};
use zenith_sdk::{
    Action, Blob, BlobWriter, GpuTextureView, ImeEvent, InputEvent, ZenithApp, Sample, Window,
    export_app, gpu_bridge, system,
};

thread_local! { // ALLOW-TLS: intentional M2a per-task TLS probe
    /// Diagnostic only: does `thread_local!` survive across sequential sync export calls?
    static TLS_PROBE: Cell<u32> = const { Cell::new(0) };
}

fn tls_bump() -> u32 {
    TLS_PROBE.with(|c| {
        c.set(c.get() + 1);
        c.get()
    })
}

// USB HID usage IDs (zenith `physical-code`).
const HID_O: u32 = 0x12;
const HID_Q: u32 = 0x14;
const HID_W: u32 = 0x1A;
const HID_ESC: u32 = 0x29;

const ATOMIC_FILE: &str = "m2a-smoke-atomic.bin";
const ATOMIC_BYTES: usize = 8 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    Pass,
    Fail,
}

#[derive(Debug, PartialEq, Eq)]
enum Clip {
    Idle,
    WritingText(u64),
    ReadingText(u64),
    WritingPng(u64),
    ReadingPng(u64),
    Done,
}

#[derive(Default, Debug)]
struct InputSeen {
    resized: u32,
    focused: u32,
    pointer_moved: u32,
    pointer_button: u32,
    scroll: u32,
    key_down: u32,
    key_up: u32,
    key_text: String,
    ime_enabled: u32,
    ime_preedit: u32,
    ime_commit: String,
    ime_disabled: u32,
}

struct Smoke {
    headless: bool,
    restricted: bool,
    auto_wait: bool,
    auto_pick: bool,
    dir: String,
    results: BTreeMap<&'static str, (Status, String)>,
    /// (export, call #, TLS value observed)
    tls: Vec<(&'static str, u32, u32)>,
    calls: u32,
    tls_reported: bool,
    draws: u64,
    last_generation: u64,
    animate: bool,
    quit: bool,
    summary_printed: bool,
    input: InputSeen,
    write_req: Option<(u64, Instant)>,
    payload_digest: u64,
    clip: Clip,
    clip_text: String,
    png: Vec<u8>,
    pick: Option<(u64, u64)>,
}

fn log(kind: &str, name: &str, detail: &str) {
    println!("[m2a-smoke] {kind} {name}: {detail}");
}

impl Smoke {
    fn record(&mut self, name: &'static str, ok: bool, detail: impl Into<String>) {
        let detail = detail.into();
        log(if ok { "PASS" } else { "FAIL" }, name, &detail);
        self.results
            .insert(name, (if ok { Status::Pass } else { Status::Fail }, detail));
    }

    fn tls_probe(&mut self, export: &'static str) {
        self.calls += 1;
        let v = tls_bump();
        if self.tls.len() < 12 {
            self.tls.push((export, self.calls, v));
        }
        if !self.tls_reported && self.tls.len() >= 6 {
            self.tls_reported = true;
            let all_one = self.tls.iter().all(|&(_, _, v)| v == 1);
            let shared = self.tls.iter().all(|&(_, n, v)| v == n);
            let verdict = if all_one {
                "RE-INITIALIZED per export call (each sync export runs as a fresh task; TLS does not persist)"
            } else if shared {
                "SHARED across export calls (TLS persists)"
            } else {
                "MIXED (see trace)"
            };
            let trace: Vec<String> = self
                .tls
                .iter()
                .map(|(e, n, v)| format!("{e}#{n}={v}"))
                .collect();
            log("INFO", "thread_local-probe", &format!("{verdict}; trace [{}]", trace.join(", ")));
            log(
                "INFO",
                "app-state",
                &format!("module-level AppCell static persisted across {} calls", self.calls),
            );
        }
    }

    // ------------------------------------------------------------ sync checks

    fn check_blob_writer(&mut self) {
        let r = (|| -> Result<String, String> {
            let w = BlobWriter::new(16);
            w.append(b"hello ")?;
            w.append(b"world")?;
            w.write_at(0, b"J")?; // overwrite
            w.write_at(11, b"!!")?; // extend at end
            w.write_at(15, b"x")?; // gap -> zero-filled
            let blob = w.finish();
            let want: &[u8] = b"Jello world!!\0\0x";
            if blob.size() != want.len() as u64 {
                return Err(format!("size {} != {}", blob.size(), want.len()));
            }
            if blob.read_range(0, 5) != b"Jello" {
                return Err("read-range(0,5)".into());
            }
            if blob.read_range(6, 100) != want[6..] {
                return Err("read-range(6,100) clamp".into());
            }
            if !blob.read_range(1000, 4).is_empty() {
                return Err("read-range past end not empty".into());
            }
            // finish() leaves the writer reusable and empty.
            if w.finish().size() != 0 {
                return Err("writer not reset by finish".into());
            }
            // Large append path: 4 MiB in 64 KiB chunks.
            let chunk: Vec<u8> = (0..65536u32).map(|i| (i % 251) as u8).collect();
            let big = BlobWriter::new(4 << 20);
            for _ in 0..64 {
                big.append(&chunk)?;
            }
            let big = big.finish();
            if big.size() != 4 << 20 || big.read_range((4 << 20) - 3, 3) != chunk[65533..] {
                return Err("4 MiB append mismatch".into());
            }
            let fb = Blob::from_bytes(b"zenith");
            if fb.size() != 6 || fb.read_range(0, 6) != b"zenith" {
                return Err("blob.from-bytes mismatch".into());
            }
            Ok("append + write-at(overwrite/extend/gap) + finish + read-range + from-bytes + 4 MiB append".into())
        })();
        match r {
            Ok(d) => self.record("blob-writer", true, d),
            Err(e) => self.record("blob-writer", false, e),
        }
    }

    fn check_fonts_and_memory(&mut self) {
        let mut found = Vec::new();
        let mut missing = Vec::new();
        for (fam, weight, italic) in [("sans-serif", 400, false), ("monospace", 400, false), ("serif", 700, true)] {
            let t = Instant::now();
            match system::load_system_font(fam, weight, italic) {
                Some(blob) => {
                    let head = blob.read_range(0, 4);
                    let magic_ok = matches!(
                        head.as_slice(),
                        [0, 1, 0, 0] | b"OTTO" | b"true" | b"ttcf" | b"wOFF" | b"wOF2"
                    );
                    found.push(format!(
                        "{fam}/{weight}{}={}KiB{} in {:.1}ms",
                        if italic { "i" } else { "" },
                        blob.size() / 1024,
                        if magic_ok { "" } else { "(bad magic!)" },
                        t.elapsed().as_secs_f64() * 1e3
                    ));
                    if !magic_ok {
                        missing.push(fam);
                    }
                }
                None => missing.push(fam),
            }
        }
        let ok = !found.is_empty() && !missing.contains(&"sans-serif") && !missing.contains(&"monospace");
        self.record(
            "load-system-font",
            ok,
            format!("{} missing={missing:?}", found.join(", ")),
        );
        let budget = system::memory_budget_bytes();
        self.record(
            "memory-budget-bytes",
            budget > 0,
            format!("{budget} bytes ({:.2} GiB)", budget as f64 / (1u64 << 30) as f64),
        );
    }

    fn check_gpu_bridge_handles(&mut self) {
        // Owned handles from the shared Global (dropped immediately -> host dtor).
        let dev = gpu_bridge::host_device();
        let q = gpu_bridge::host_queue();
        drop((dev, q));
        log("INFO", "gpu-bridge", "host-device/host-queue owned handles OK (write-*/read-buffer-to-blob are M2b)");
    }

    fn start_host_fs(&mut self) {
        let dir = HostPath::from_utf8(&self.dir);
        let file = dir.join(ATOMIC_FILE);
        let shown = file.display_lossy();
        let parent_ok = file
            .parent()
            .map(|p| p.display_lossy() == dir.display_lossy())
            .unwrap_or(false);
        if !shown.ends_with(ATOMIC_FILE) || !parent_ok {
            self.record("host-path", false, format!("join/parent/display-lossy wrong: {shown}"));
        } else {
            self.record("host-path", true, format!("from-utf8/join/parent/display-lossy -> {shown}"));
        }

        // 8 MiB payload built with blob-writer appends, then handed off zero-copy.
        let w = BlobWriter::new(ATOMIC_BYTES as u64);
        let mut digest: u64 = 0xcbf29ce484222325;
        let mut chunk = vec![0u8; 1 << 16];
        let mut written = 0usize;
        while written < ATOMIC_BYTES {
            for (i, b) in chunk.iter_mut().enumerate() {
                *b = ((written + i) as u32).wrapping_mul(2654435761).rotate_right(13) as u8;
            }
            for &b in &chunk {
                digest = (digest ^ b as u64).wrapping_mul(0x100000001b3);
            }
            w.append(&chunk).expect("append");
            written += chunk.len();
        }
        self.payload_digest = digest;
        let blob = w.finish();
        let t = Instant::now();
        let id = host_fs::write_atomic(&file, &blob);
        let us = t.elapsed().as_secs_f64() * 1e6;
        log(
            "INFO",
            "write-atomic",
            &format!("request {id} for {} MiB returned in {us:.0} us (non-blocking)", ATOMIC_BYTES >> 20),
        );
        self.write_req = Some((id, Instant::now()));
    }

    fn finish_host_fs(&mut self, result: Result<(), String>, issued: Instant) {
        let ms = issued.elapsed().as_secs_f64() * 1e3;
        if self.restricted {
            let dir = HostPath::from_utf8(&self.dir);
            let open = host_fs::open_host_path(&dir, OpenFlags::DIRECTORY, DescriptorFlags::READ);
            let ok = result.is_err() && open.is_err();
            self.record(
                "host-fs-restricted",
                ok,
                format!("write-done={result:?}, open-host-path={:?}", open.err()),
            );
            return;
        }
        if let Err(e) = result {
            return self.record("write-atomic", false, e);
        }
        self.record("write-atomic", true, format!("write-done after {ms:.1} ms (temp->fsync->rename)"));

        let r = (|| -> Result<String, String> {
            let dir = HostPath::from_utf8(&self.dir);
            let file = dir.join(ATOMIC_FILE);
            let desc = host_fs::open_host_path(&file, OpenFlags::empty(), DescriptorFlags::READ)?;
            let st = desc.stat().map_err(|e| format!("stat: {e:?}"))?;
            if st.size != ATOMIC_BYTES as u64 {
                return Err(format!("stat size {} != {ATOMIC_BYTES}", st.size));
            }
            let t = Instant::now();
            let bytes = zenith_sdk::read_to_end(&desc)?;
            let read_ms = t.elapsed().as_secs_f64() * 1e3;
            let mut d: u64 = 0xcbf29ce484222325;
            for &b in &bytes {
                d = (d ^ b as u64).wrapping_mul(0x100000001b3);
            }
            if bytes.len() != ATOMIC_BYTES || d != self.payload_digest {
                return Err(format!("content mismatch ({} bytes)", bytes.len()));
            }
            // Directory descriptor path too.
            let dd = host_fs::open_host_path(&dir, OpenFlags::DIRECTORY, DescriptorFlags::READ)?;
            let st2 = dd
                .stat_at(PathFlags::empty(), ATOMIC_FILE)
                .map_err(|e| format!("stat-at: {e:?}"))?;
            if st2.size != ATOMIC_BYTES as u64 {
                return Err("dir stat-at size mismatch".into());
            }
            Ok(format!(
                "open-host-path(file+dir) -> descriptor.stat size={} + read-via-stream {} MiB in {read_ms:.1} ms, digest match",
                st.size,
                bytes.len() >> 20
            ))
        })();
        match r {
            Ok(d) => self.record("open-host-path-readback", true, d),
            Err(e) => self.record("open-host-path-readback", false, e),
        }
    }

    // -------------------------------------------------------------- clipboard

    fn clip_start(&mut self) {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x5eed);
        self.clip_text = format!("zenith m2a-smoke ✓ {nonce:x}");
        let blob = Blob::from_bytes(self.clip_text.as_bytes());
        self.clip = Clip::WritingText(system::clipboard_write("text/plain", &blob));
    }

    fn clip_event(&mut self, ev: &InputEvent) -> bool {
        match (&self.clip, ev) {
            (Clip::WritingText(id), InputEvent::ClipboardWriteDone((rid, r))) if id == rid => {
                match r {
                    Ok(()) => self.clip = Clip::ReadingText(system::clipboard_read("text/plain")),
                    Err(e) => {
                        self.record("clipboard-text", false, format!("write: {e}"));
                        self.clip_png_start();
                    }
                }
                true
            }
            (Clip::ReadingText(id), InputEvent::ClipboardReadDone((rid, r))) if id == rid => {
                match r {
                    Ok(Some(blob)) => {
                        let got = zenith_sdk::blob_to_vec(blob, 4096);
                        let ok = got == self.clip_text.as_bytes();
                        self.record(
                            "clipboard-text",
                            ok,
                            format!("text/plain round-trip {:?}", String::from_utf8_lossy(&got)),
                        );
                    }
                    Ok(None) => self.record("clipboard-text", false, "read: clipboard empty"),
                    Err(e) => self.record("clipboard-text", false, format!("read: {e}")),
                }
                self.clip_png_start();
                true
            }
            (Clip::WritingPng(id), InputEvent::ClipboardWriteDone((rid, r))) if id == rid => {
                match r {
                    Ok(()) => self.clip = Clip::ReadingPng(system::clipboard_read("image/png")),
                    Err(e) => {
                        self.record("clipboard-png", false, format!("write: {e}"));
                        self.clip = Clip::Done;
                    }
                }
                true
            }
            (Clip::ReadingPng(id), InputEvent::ClipboardReadDone((rid, r))) if id == rid => {
                match r {
                    Ok(Some(blob)) => {
                        let got = zenith_sdk::blob_to_vec(blob, 4096);
                        let (ok, how) = if got == self.png {
                            (true, "byte-exact")
                        } else if png_dims(&got) == png_dims(&self.png) && png_dims(&got).is_some() {
                            (true, "re-encoded by backend, IHDR dims match")
                        } else {
                            (false, "mismatch")
                        };
                        self.record(
                            "clipboard-png",
                            ok,
                            format!("image/png round-trip {} bytes ({how})", got.len()),
                        );
                    }
                    Ok(None) => self.record("clipboard-png", false, "read: no image/png on clipboard"),
                    Err(e) => self.record("clipboard-png", false, format!("read: {e}")),
                }
                self.clip = Clip::Done;
                true
            }
            _ => false,
        }
    }

    fn clip_png_start(&mut self) {
        self.png = make_png_2x2();
        let blob = Blob::from_bytes(&self.png);
        self.clip = Clip::WritingPng(system::clipboard_write("image/png", &blob));
    }

    // ------------------------------------------------------------------ input

    fn on_input(&mut self, s: &Sample) {
        let i = &mut self.input;
        match &s.event {
            InputEvent::Resized(_) => i.resized += 1,
            InputEvent::Focused(focused) => {
                i.focused += 1;
                // The host refuses the clipboard until the window has focus.
                if *focused && !self.headless && self.clip == Clip::Idle {
                    self.clip_start();
                }
            }
            InputEvent::CloseRequested => self.quit = true,
            InputEvent::PointerMoved(_) => i.pointer_moved += 1,
            InputEvent::PointerButton(_) => i.pointer_button += 1,
            InputEvent::Scroll(_) => i.scroll += 1,
            InputEvent::Key(k) => {
                if k.pressed {
                    i.key_down += 1;
                    if let Some(t) = &k.logical_text {
                        i.key_text.push_str(t);
                    }
                    match k.physical_code {
                        HID_Q | HID_ESC => self.quit = true,
                        HID_W if !self.headless => {
                            self.animate = !self.animate;
                            log("INFO", "action", if self.animate { "animate (action::redraw)" } else { "wait (action::wait)" });
                        }
                        HID_O if !self.headless && self.pick.is_none() => self.open_picker(),
                        _ => {}
                    }
                } else {
                    i.key_up += 1;
                }
            }
            InputEvent::Ime(ev) => match ev {
                ImeEvent::Enabled => i.ime_enabled += 1,
                ImeEvent::Preedit(_) => i.ime_preedit += 1,
                ImeEvent::Commit(t) => i.ime_commit.push_str(t),
                ImeEvent::Disabled => i.ime_disabled += 1,
            },
            InputEvent::FilePicked((id, file)) => {
                if self.pick.is_some_and(|(p, _)| p == *id) {
                    let (_, draws0) = self.pick.take().unwrap();
                    let during = self.draws - draws0;
                    match file {
                        Some(of) => {
                            let size = of.file.stat().map(|s| s.size).unwrap_or(0);
                            self.record(
                                "pick-open-file",
                                during > 0,
                                format!(
                                    "'{}' ({size} bytes, parent-dir={}) | {during} frames rendered while dialog was open",
                                    of.display_name,
                                    of.parent_dir.is_some()
                                ),
                            );
                        }
                        None => {
                            let ok = during > 0 || self.headless;
                            self.record(
                                "pick-open-file",
                                ok,
                                format!("cancelled | {during} frames rendered while dialog was open"),
                            );
                        }
                    }
                }
            }
            InputEvent::WriteDone((id, r)) => {
                if let Some((wid, t)) = self.write_req
                    && wid == *id {
                        self.write_req = None;
                        self.finish_host_fs(r.clone(), t);
                    }
            }
            InputEvent::BufferReadDone((id, r)) => {
                log("INFO", "read-buffer-to-blob", &format!("request {id} -> {:?}", r.as_ref().err()));
            }
            ev @ (InputEvent::ClipboardReadDone(_) | InputEvent::ClipboardWriteDone(_)) => {
                if !self.clip_event(ev) {
                    log("INFO", "clipboard", "unmatched completion");
                }
            }
            InputEvent::FileOpened(of) => log("INFO", "file-opened", &of.display_name),
            // m2a-smoke issues no worker / read-descriptor-to-blob / list-dir requests.
            InputEvent::WorkerDone(_) => {}
            InputEvent::ReadDone((id, r)) => {
                log("INFO", "read-descriptor-to-blob", &format!("unmatched request {id} -> {:?}", r.as_ref().map(|b| b.size())));
            }
            InputEvent::DirListed((id, r)) => {
                log("INFO", "list-dir", &format!("unmatched request {id} -> {:?}", r.as_ref().map(Vec::len)));
            }
        }
    }

    fn open_picker(&mut self) {
        let t = Instant::now();
        let id = system::pick_open_file("zenith m2a-smoke: pick any file", &[]);
        log(
            "INFO",
            "pick-open-file",
            &format!(
                "request {id} returned in {:.0} us; redraws continue while the dialog is open",
                t.elapsed().as_secs_f64() * 1e6
            ),
        );
        self.pick = Some((id, self.draws));
    }

    fn check_input_done(&mut self) {
        if self.results.contains_key("input-delivery") {
            return;
        }
        let i = &self.input;
        let ok = i.key_down > 0
            && i.key_up > 0
            && i.pointer_moved > 0
            && i.pointer_button > 0
            && i.scroll > 0
            && !i.ime_commit.is_empty();
        if ok {
            let d = format!(
                "keys down/up={}/{} text={:?} pointer moved={} buttons={} scroll={} ime enabled/preedit/commit/disabled={}/{}/{:?}/{} focus={} resized={}",
                i.key_down, i.key_up, i.key_text, i.pointer_moved, i.pointer_button, i.scroll,
                i.ime_enabled, i.ime_preedit, i.ime_commit, i.ime_disabled, i.focused, i.resized
            );
            self.record("input-delivery", true, d);
        }
    }

    fn automated_done(&self) -> bool {
        let need: &[&str] = if self.restricted {
            &["blob-writer", "load-system-font", "memory-budget-bytes", "host-fs-restricted", "clipboard-text", "clipboard-png", "draw"]
        } else {
            &["blob-writer", "load-system-font", "memory-budget-bytes", "write-atomic", "open-host-path-readback", "clipboard-text", "clipboard-png", "draw"]
        };
        need.iter().all(|k| self.results.contains_key(k)) && self.clip == Clip::Done && self.write_req.is_none()
    }

    fn print_summary(&mut self, why: &str) {
        let pass = self.results.values().filter(|(s, _)| *s == Status::Pass).count();
        let fail: Vec<&str> = self
            .results
            .iter()
            .filter(|(_, (s, _))| *s == Status::Fail)
            .map(|(k, _)| *k)
            .collect();
        println!(
            "[m2a-smoke] SUMMARY ({why}): pass={pass} fail={} {:?} draws={} calls={}",
            fail.len(),
            fail,
            self.draws,
            self.calls
        );
        self.summary_printed = true;
    }
}

/// Minimal valid 2x2 RGBA8 PNG (zlib stored block, real CRC32/Adler-32).
fn make_png_2x2() -> Vec<u8> {
    fn crc32(data: &[u8]) -> u32 {
        let mut c = 0xffff_ffffu32;
        for &b in data {
            c ^= b as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 { 0xedb8_8320 ^ (c >> 1) } else { c >> 1 };
            }
        }
        !c
    }
    fn chunk(out: &mut Vec<u8>, ty: &[u8; 4], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        let mut td = ty.to_vec();
        td.extend_from_slice(data);
        out.extend_from_slice(&td);
        out.extend_from_slice(&crc32(&td).to_be_bytes());
    }
    let (w, h) = (2u32, 2u32);
    let px: [[u8; 4]; 4] = [[255, 0, 0, 255], [0, 255, 0, 255], [0, 0, 255, 255], [255, 255, 255, 128]];
    let mut raw = Vec::new();
    for y in 0..h as usize {
        raw.push(0); // filter: none
        for x in 0..w as usize {
            raw.extend_from_slice(&px[y * 2 + x]);
        }
    }
    let (mut a, mut b) = (1u32, 0u32);
    for &x in &raw {
        a = (a + x as u32) % 65521;
        b = (b + a) % 65521;
    }
    let mut z = vec![0x78, 0x01, 0x01];
    z.extend_from_slice(&(raw.len() as u16).to_le_bytes());
    z.extend_from_slice(&(!(raw.len() as u16)).to_le_bytes());
    z.extend_from_slice(&raw);
    z.extend_from_slice(&((b << 16) | a).to_be_bytes());

    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    chunk(&mut out, b"IHDR", &ihdr);
    chunk(&mut out, b"IDAT", &z);
    chunk(&mut out, b"IEND", &[]);
    out
}

fn png_dims(p: &[u8]) -> Option<(u32, u32)> {
    if p.len() < 24 || &p[..8] != b"\x89PNG\r\n\x1a\n" || &p[12..16] != b"IHDR" {
        return None;
    }
    let w = u32::from_be_bytes(p[16..20].try_into().ok()?);
    let h = u32::from_be_bytes(p[20..24].try_into().ok()?);
    Some((w, h))
}

impl ZenithApp for Smoke {
    fn init(win: &Window) -> Self {
        let tls0 = tls_bump();
        let args: Vec<String> = std::env::args().collect();
        let mut dir = "/tmp".to_string();
        let mut auto_wait = false;
        let mut auto_pick = false;
        let mut it = args.iter().skip(1);
        while let Some(a) = it.next() {
            match a.as_str() {
                "--dir" => dir = it.next().cloned().unwrap_or(dir),
                "--auto-wait" => auto_wait = true,
                "--auto-pick" => auto_pick = true,
                _ => {}
            }
        }
        let headless = std::env::var("ZENITH_MODE").as_deref() == Ok("headless");
        let restricted = matches!(
            std::env::var("ZENITH_PROFILE").as_deref(),
            Ok("scoped" | "strict" | "restricted")
        );
        win.set_title("zenith m2a-smoke");
        win.set_ime_allowed(true);
        log(
            "INFO",
            "init",
            &format!("window id={} headless={headless} restricted={restricted} dir={dir}", win.id()),
        );
        let mut s = Smoke {
            headless,
            restricted,
            auto_wait: auto_wait || headless,
            auto_pick: auto_pick && !headless,
            dir,
            results: BTreeMap::new(),
            tls: vec![("init", 1, tls0)],
            calls: 1,
            tls_reported: false,
            draws: 0,
            last_generation: 0,
            animate: !headless,
            quit: false,
            summary_printed: false,
            input: InputSeen::default(),
            write_req: None,
            payload_digest: 0,
            clip: Clip::Idle,
            clip_text: String::new(),
            png: Vec::new(),
            pick: None,
        };
        s.check_blob_writer();
        s.check_fonts_and_memory();
        s.check_gpu_bridge_handles();
        s.start_host_fs();
        // With a window, `on_input` starts this once the window has focus.
        if s.headless {
            s.clip_start();
        }
        s
    }

    fn update(&mut self, win: &Window, events: Vec<Sample>) -> Action {
        self.tls_probe("update");
        if self.auto_pick {
            self.auto_pick = false;
            self.open_picker();
        }
        for s in &events {
            self.on_input(s);
        }
        // `window.surface-config` must match the latest `resized` delivered in this batch.
        if let Some(cfg) = events.iter().rev().find_map(|s| match &s.event {
            InputEvent::Resized(c) => Some(c),
            _ => None,
        }) {
            let now = win.surface_config();
            let ok = now.generation == cfg.generation && now.width == cfg.width && now.height == cfg.height;
            if !ok || !self.results.contains_key("surface-config") {
                self.record(
                    "surface-config",
                    ok,
                    format!("window.surface-config matches latest resized (gen {} {}x{})", now.generation, now.width, now.height),
                );
            }
        }
        self.check_input_done();
        if self.quit {
            if !self.summary_printed {
                self.print_summary("quit");
            }
            return Action::Quit;
        }
        let automated = self.automated_done();
        if automated && !self.summary_printed {
            self.print_summary("automated checks complete");
            if !self.headless {
                log("INFO", "keys", "O = file picker, W = toggle wait/animate, Q/Esc = quit");
            }
        }
        // Keep animating while a dialog is open so the redraw counter visibly advances.
        if self.pick.is_some() {
            return Action::Redraw;
        }
        // Make sure at least a few frames are drawn before going idle.
        if self.draws < 3 {
            return Action::Redraw;
        }
        if automated && self.auto_wait {
            return Action::Wait;
        }
        if self.animate { Action::Redraw } else { Action::Wait }
    }

    fn draw(&mut self, win: &Window, generation: u64, _target: &GpuTextureView) {
        self.tls_probe("draw");
        self.draws += 1;
        if generation < self.last_generation {
            self.record("draw", false, "surface generation went backwards");
        }
        self.last_generation = generation;
        if self.draws == 3 {
            let cfg = win.surface_config();
            self.record(
                "draw",
                cfg.generation == generation,
                format!(
                    "3 frames with borrowed swapchain gpu-texture-view; generation={generation} {}x{} {:?}",
                    cfg.width, cfg.height, cfg.format
                ),
            );
        }
        if !self.headless && self.draws.is_multiple_of(30) {
            win.set_title(&format!("zenith m2a-smoke — frame {}", self.draws));
        }
    }

    fn shutdown(&mut self) {
        self.tls_probe("shutdown");
        if let Some((id, draws0)) = self.pick {
            let during = self.draws - draws0;
            self.record(
                "pick-open-file",
                during > 0,
                format!("request {id}: dialog still open at shutdown; {during} frames rendered while it was open (non-blocking)"),
            );
        }
        self.print_summary("final");
        let pending: Vec<&str> = [
            ("write-atomic", self.write_req.is_some()),
            ("clipboard", self.clip != Clip::Done),
            ("pick-open-file", self.pick.is_some()),
        ]
        .into_iter()
        .filter(|(_, p)| *p)
        .map(|(n, _)| n)
        .collect();
        log("INFO", "shutdown", &format!("pending={pending:?} draws={} calls={}", self.draws, self.calls));
    }
}

export_app!(Smoke);
