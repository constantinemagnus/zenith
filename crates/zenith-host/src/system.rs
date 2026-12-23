//! `zenith:desktop/system`: Option-A clipboard + file picker (request IDs,
//! completions delivered in the next `update`), sync `load-system-font`, and
//! `memory-budget-bytes`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use wasmtime::component::Resource;

use crate::bindings::zenith::desktop::system::{FileFilter, Host};
use crate::blob::HostBlob;
use crate::host_fs::open_user_file;
use crate::state::{Completion, HostState};

#[derive(Default)]
pub struct SystemState {
    /// Lazily built on the first `load-system-font` call, then cached.
    fonts: Option<fontdb::Database>,
    /// Whether `pick-open-file` may show a native dialog (false in headless mode).
    pub dialogs_enabled: bool,
    /// Whether `clipboard-read`/`clipboard-write` are allowed (false under `--no-clipboard`).
    pub clipboard_enabled: bool,
    /// Whether the window has keyboard focus; the clipboard is refused without it.
    /// Written by the host loop (`WindowEvent::Focused`), never by the guest.
    pub focused: Arc<AtomicBool>,
}

impl SystemState {
    pub fn with_policy(dialogs_enabled: bool, clipboard_enabled: bool, focused: bool) -> Self {
        Self {
            fonts: None,
            dialogs_enabled,
            clipboard_enabled,
            focused: Arc::new(AtomicBool::new(focused)),
        }
    }

    #[cfg(test)]
    pub fn new(dialogs_enabled: bool) -> Self {
        Self::with_policy(dialogs_enabled, true, false)
    }

    /// Why a clipboard request made right now must be refused, if it must.
    fn clipboard_denied(&self) -> Option<&'static str> {
        if !self.clipboard_enabled {
            Some("clipboard disabled by capability policy")
        } else if !self.focused.load(Ordering::Acquire) {
            Some("clipboard access denied: window is not focused")
        } else {
            None
        }
    }

    fn fonts(&mut self) -> &fontdb::Database {
        self.fonts.get_or_insert_with(|| {
            let t = std::time::Instant::now();
            let mut db = fontdb::Database::new();
            db.load_system_fonts();
            eprintln!(
                "zenith-host: fontdb loaded {} faces in {:.1} ms",
                db.len(),
                t.elapsed().as_secs_f64() * 1e3
            );
            db
        })
    }
}

/// Families tried in order for the CSS generic names (fontdb's built-in
/// defaults are Windows names such as "Arial" and usually miss on Linux).
fn generic_candidates(generic: &str) -> Option<&'static [&'static str]> {
    Some(match generic {
        "sans-serif" | "sans" | "system-ui" | "ui-sans-serif" => &[
            "Inter", "Noto Sans", "DejaVu Sans", "Cantarell", "Liberation Sans", "Ubuntu",
            "Roboto", "Arial", "Helvetica", "Segoe UI",
        ],
        "serif" | "ui-serif" => &[
            "Noto Serif", "DejaVu Serif", "Liberation Serif", "Times New Roman", "Georgia",
        ],
        "monospace" | "ui-monospace" => &[
            "JetBrains Mono", "Noto Sans Mono", "DejaVu Sans Mono", "Liberation Mono",
            "Fira Code", "Fira Mono", "Source Code Pro", "Cascadia Code", "Consolas",
            "Courier New",
        ],
        _ => return None,
    })
}

fn query_face(
    db: &fontdb::Database,
    family: &str,
    weight: u16,
    italic: bool,
) -> Option<fontdb::ID> {
    let style = if italic { fontdb::Style::Italic } else { fontdb::Style::Normal };
    let q = |families: &[fontdb::Family<'_>]| {
        db.query(&fontdb::Query {
            families,
            weight: fontdb::Weight(weight),
            stretch: fontdb::Stretch::Normal,
            style,
        })
    };
    let generic = family.trim().to_ascii_lowercase();
    if let Some(cands) = generic_candidates(&generic) {
        for name in cands {
            if let Some(id) = q(&[fontdb::Family::Name(name)]) {
                return Some(id);
            }
        }
        // Last resort for generics: any face with a matching monospace-ness.
        let want_mono = generic.contains("mono");
        return db
            .faces()
            .find(|f| f.monospaced == want_mono)
            .or_else(|| db.faces().next())
            .map(|f| f.id);
    }
    q(&[fontdb::Family::Name(family)])
}

/// Remaining host memory headroom in bytes, or `None` when unknown (non-Linux
/// or unavailable `/proc/meminfo` + cgroup). `Some(0)` means truly exhausted
/// headroom (distinct from unknown).
pub(crate) fn read_memory_budget_opt() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let mut available = None;
        if let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo") {
            for line in meminfo.lines() {
                if let Some(rest) = line.strip_prefix("MemAvailable:") {
                    available = rest
                        .trim()
                        .trim_end_matches("kB")
                        .trim()
                        .parse::<u64>()
                        .ok()
                        .map(|kb| kb * 1024);
                }
            }
        }
        // Respect a cgroup v2 limit when one is set (containers, systemd scopes),
        // subtracting current usage so the budget reflects remaining headroom.
        let cgroup = std::fs::read_to_string("/sys/fs/cgroup/memory.max")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .map(|max| {
                let current = std::fs::read_to_string("/sys/fs/cgroup/memory.current")
                    .ok()
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .unwrap_or(0);
                max.saturating_sub(current)
            });
        match (available, cgroup) {
            (Some(a), Some(c)) => Some(a.min(c)),
            (Some(a), None) => Some(a),
            (None, Some(c)) => Some(c),
            (None, None) => None,
        }
    }
    #[cfg(target_os = "macos")]
    {
        crate::host_fs_macos::read_memory_budget_macos()
    }
    #[cfg(target_os = "windows")]
    {
        crate::win_platform::read_memory_budget_windows()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        None
    }
}

pub(crate) fn read_memory_budget() -> u64 {
    read_memory_budget_opt().unwrap_or(0)
}

impl Host for HostState {
    fn clipboard_read(&mut self, mime: String) -> wasmtime::Result<u64> {
        let services = Arc::clone(&self.services);
        if let Some(why) = self.system.clipboard_denied() {
            return services
                .reject_option_a(|id| Completion::ClipboardReadDone(id, Err(why.into())));
        }
        services.try_reserve_completion_slot()?;
        let Some(id) = services.try_next_request_id() else {
            return services.reject_option_a(|id| {
                Completion::ClipboardReadDone(id, Err("too many in-flight requests".into()))
            });
        };
        let worker = Arc::clone(&services);
        services.clipboard.read(
            mime,
            Arc::clone(&services.blob_budget),
            Box::new(move |r| worker.complete(Completion::ClipboardReadDone(id, r))),
        );
        Ok(id)
    }

    fn clipboard_write(&mut self, mime: String, data: Resource<HostBlob>) -> wasmtime::Result<u64> {
        let bytes = Arc::clone(&self.table.get(&data)?.data);
        let services = Arc::clone(&self.services);
        if let Some(why) = self.system.clipboard_denied() {
            return services
                .reject_option_a(|id| Completion::ClipboardWriteDone(id, Err(why.into())));
        }
        services.try_reserve_completion_slot()?;
        let Some(id) = services.try_next_request_id() else {
            return services.reject_option_a(|id| {
                Completion::ClipboardWriteDone(id, Err("too many in-flight requests".into()))
            });
        };
        let worker = Arc::clone(&services);
        services.clipboard.write(
            mime,
            bytes,
            Arc::clone(&services.blob_budget),
            Box::new(move |r| worker.complete(Completion::ClipboardWriteDone(id, r))),
        );
        Ok(id)
    }

    fn pick_open_file(&mut self, title: String, filters: Vec<FileFilter>) -> wasmtime::Result<u64> {
        let services = Arc::clone(&self.services);
        if !self.system.dialogs_enabled {
            // Headless: there is no user to answer; report "cancelled".
            return services.reject_option_a(|id| Completion::FilePicked(id, None));
        }
        services.try_reserve_completion_slot()?;
        let Some(id) = services.try_next_request_id() else {
            return services.reject_option_a(|id| Completion::FilePicked(id, None));
        };
        let mut dialog = rfd::AsyncFileDialog::new().set_title(title);
        for f in &filters {
            let exts: Vec<&str> = f.extensions.iter().map(String::as_str).collect();
            dialog = dialog.add_filter(f.name.as_str(), &exts);
        }
        if let Some(window) = self.shell.window.as_deref() {
            dialog = dialog.set_parent(window);
        }
        let with_parent = self.profile.profile.grants_parent_dir();
        let protected = Arc::clone(&self.profile.protected_dirs);
        let worker = Arc::clone(&services);
        // The dialog future is driven on a Tokio blocking-pool thread, never on
        // the winit main thread, so rendering and input continue while it is
        // open. (`block_on` there also avoids requiring the portal future to be `Send`.)
        let rt = services.tokio.clone();
        services.tokio.spawn_blocking(move || {
            let picked = rt.block_on(dialog.pick_file()).map(|h| h.path().to_path_buf());
            let opened = picked.and_then(|path| match open_user_file(&path, with_parent, &protected) {
                Ok(p) => Some(p),
                Err(e) => {
                    eprintln!("zenith-host: picker: cannot open {}: {e}", path.display());
                    None
                }
            });
            worker.complete(Completion::FilePicked(id, opened));
        });
        Ok(id)
    }

    fn load_system_font(
        &mut self,
        family: String,
        weight: u16,
        italic: bool,
    ) -> wasmtime::Result<Option<Resource<HostBlob>>> {
        let budget = Arc::clone(&self.services.blob_budget);
        let db = self.system.fonts();
        let Some(id) = query_face(db, &family, weight, italic) else {
            return Ok(None);
        };
        // Whole font file (TTC collections included); charge BlobBudget before copying.
        let Some(result) = db.with_face_data(id, |data, _index| HostBlob::try_from_slice(&budget, data)) else {
            return Ok(None);
        };
        match result {
            Ok(blob) => Ok(Some(self.table.push(blob)?)),
            Err(e) => {
                eprintln!("zenith-host: load-system-font: {e}");
                Ok(None)
            }
        }
    }

    fn memory_budget_bytes(&mut self) -> wasmtime::Result<u64> {
        Ok(read_memory_budget())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clipboard::{ClipboardHandle, ClipboardMode};
    use crate::runner::{POOL_MAX_MEMORY_BYTES, WakeSignal};
    use crate::shell::ShellState;
    use crate::state::{HostProfile, Services};
    use crate::worker::{EpochCanceller, MemLimiter};
    use std::time::{Duration, Instant};
    use wasmtime::component::ResourceTable;
    use wasmtime_wasi::WasiCtx;

    /// A guest's view of the mock clipboard under the given policy.
    struct Clip {
        // Field order is drop order: the state holds the only poll notifier, so it
        // must go before the poll thread is joined.
        hs: HostState,
        _poll: crate::gpu::PollThread,
        _rt: tokio::runtime::Runtime,
    }

    impl Clip {
        fn new(system: SystemState) -> Self {
            let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
            let gpu = crate::gpu::Gpu::new_headless(16, 16).unwrap();
            let (notifier, poll) = crate::gpu::PollThread::spawn(Arc::clone(&gpu.global)).unwrap();
            let services = Arc::new(Services::new(
                WakeSignal::new(),
                rt.handle().clone(),
                ClipboardHandle::spawn(ClipboardMode::Mock),
            ));
            let hs = HostState {
                wasi: WasiCtx::builder().build(),
                table: ResourceTable::new(),
                services,
                profile: HostProfile::default(),
                shell: ShellState::new(None, gpu.surface_config()),
                system,
                gpu: gpu.shared(notifier),
                canceller: EpochCanceller::new(crate::runner::build_engine().unwrap()),
                limiter: MemLimiter::new(POOL_MAX_MEMORY_BYTES as u64),
                workers: None,
                workers_disabled: false,
            };
            Self { hs, _poll: poll, _rt: rt }
        }

        /// The completion of the only request in flight.
        fn wait(&self) -> Completion {
            let deadline = Instant::now() + Duration::from_secs(10);
            // The result is queued before the request stops counting as in flight.
            while self.hs.services.in_flight() != 0 {
                assert!(Instant::now() < deadline, "completion timed out");
                std::thread::sleep(Duration::from_millis(2));
            }
            let mut done = self.hs.services.take_completions();
            assert_eq!(done.len(), 1);
            done.remove(0)
        }

        fn write(&mut self, text: &str) -> Result<(), String> {
            let blob = self.hs.table.push(HostBlob::new(text.into())).unwrap();
            let data = Resource::new_borrow(blob.rep());
            let id = Host::clipboard_write(&mut self.hs, "text/plain".into(), data).unwrap();
            match self.wait() {
                Completion::ClipboardWriteDone(got, r) if got == id => r,
                _ => panic!("expected the completion of write {id}"),
            }
        }

        fn read(&mut self) -> Result<Option<Vec<u8>>, String> {
            let id = Host::clipboard_read(&mut self.hs, "text/plain".into()).unwrap();
            match self.wait() {
                Completion::ClipboardReadDone(got, r) if got == id => {
                    r.map(|blob| blob.map(|b| b.data.to_vec()))
                }
                _ => panic!("expected the completion of read {id}"),
            }
        }

        /// Both requests are refused at once, without ever being in flight.
        fn assert_refused(&mut self, why: &str) {
            let blob = self.hs.table.push(HostBlob::new(b"secret".to_vec())).unwrap();
            let data = Resource::new_borrow(blob.rep());
            let rid = Host::clipboard_read(&mut self.hs, "text/plain".into()).unwrap();
            assert_eq!(self.hs.services.in_flight(), 0);
            let wid = Host::clipboard_write(&mut self.hs, "text/plain".into(), data).unwrap();
            assert_eq!(self.hs.services.in_flight(), 0);
            let done = self.hs.services.take_completions();
            assert_eq!(done.len(), 2);
            assert!(matches!(
                &done[0],
                Completion::ClipboardReadDone(id, Err(m)) if *id == rid && m.contains(why)
            ));
            assert!(matches!(
                &done[1],
                Completion::ClipboardWriteDone(id, Err(m)) if *id == wid && m.contains(why)
            ));
        }
    }

    #[test]
    fn no_clipboard_policy_rejects_read_and_write() {
        // The policy is checked first, so focus changes neither the outcome nor the reason.
        for focused in [true, false] {
            Clip::new(SystemState::with_policy(false, false, focused))
                .assert_refused("clipboard disabled");
        }
    }

    #[test]
    fn clipboard_follows_window_focus() {
        let mut clip = Clip::new(SystemState::with_policy(false, true, false));
        let focused = Arc::clone(&clip.hs.system.focused);
        clip.assert_refused("not focused");

        focused.store(true, Ordering::Release);
        assert_eq!(clip.read(), Ok(None), "a refused write must not reach the clipboard");
        assert_eq!(clip.write("copied"), Ok(()));
        assert_eq!(clip.read(), Ok(Some(b"copied".to_vec())));

        focused.store(false, Ordering::Release);
        clip.assert_refused("not focused");

        focused.store(true, Ordering::Release);
        assert_eq!(clip.read(), Ok(Some(b"copied".to_vec())));
    }
}
