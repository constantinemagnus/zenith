//! Windowed driver: winit 0.30 `ApplicationHandler<HostWake>` on the main thread.
//!
//! * Input is translated + coalesced into an `InputQueue`; `about_to_wait`
//!   hands the batch (plus Option-A completions) to `app::update`.
//! * `action::redraw` -> `request_redraw` (Fifo present paces the loop);
//!   `action::wait` -> nothing scheduled, `ControlFlow::Wait`, ~0% CPU.
//! * `Occluded(true)` stops redraw requests (no spinning while hidden);
//!   zero-area (minimized) frames are skipped by `Gpu::frame`.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use wasmtime::Result;
use winit::application::ApplicationHandler;
use winit::event::{StartCause, WindowEvent};
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop};
use winit::window::{Window, WindowId};

use crate::bindings::exports::zenith::desktop::app::Action;
use crate::bindings::zenith::desktop::shell::InputEvent;
use crate::driver::{
    ComponentPreload, FrameTimes, IdleProbe, Opts, Session, inject_smoke_events, peak_rss_kib,
    start_session_with,
};
use crate::gpu::{FrameOutcome, Gpu};
use crate::host_fs::open_user_file_async;
use crate::runner::{HostMsg, HostWake, WakeSignal};
use crate::shell::{InputQueue, InputTranslator};
use crate::startup::{self, Phase};

struct Live {
    // Field order is drop order: the session (store + guest GPU objects + poll
    // thread) goes before the GPU device and surface it uses.
    s: Session,
    window: Arc<Window>,
    gpu: Gpu,
    queue: InputQueue,
    tr: InputTranslator,
    occluded: bool,
    action: Action,
    need_update: bool,
    quitting: bool,
    last_reported_gen: u64,
    frames: u64,
    updates: u64,
    frame_times: FrameTimes,
    /// Host CPU spent in `update` calls since the last presented frame.
    update_time: Duration,
    idle_announced: bool,
    idle_probe: Option<IdleProbe>,
    /// `epoch_callbacks` when the idle probe started (expect no change while idle).
    idle_epoch0: u64,
    idle_deadline: Option<Instant>,
    idle_results: Vec<(f64, f64, f64)>,
    max_idle_pct: f64,
}

pub struct App {
    opts: Opts,
    signal: Arc<WakeSignal>,
    live: Option<Live>,
    pub error: Option<wasmtime::Error>,
}

pub fn run(opts: Opts) -> Result<()> {
    let event_loop = EventLoop::<HostWake>::with_user_event().build()?;
    let signal = WakeSignal::new();
    signal.set_proxy(event_loop.create_proxy());
    event_loop.set_control_flow(ControlFlow::Wait);
    let mut app = App {
        opts,
        signal,
        live: None,
        error: None,
    };
    event_loop.run_app(&mut app)?;
    match app.error.take() {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

impl App {
    fn fail(&mut self, el: &ActiveEventLoop, e: wasmtime::Error) {
        eprintln!("zenith-host: fatal: {e:#}");
        if self.error.is_none() {
            self.error = Some(e);
        }
        if let Some(live) = &mut self.live {
            live.quitting = true;
        }
        el.exit();
    }

    fn start(&mut self, el: &ActiveEventLoop) -> Result<()> {
        // Overlap `.cwasm` load/verify/deserialize with window creation and
        // GPU/swapchain initialization; neither side depends on the other.
        let preload = ComponentPreload::spawn(&self.opts);
        let attrs = Window::default_attributes()
            .with_title("zenith")
            .with_inner_size(winit::dpi::LogicalSize::new(1280.0, 800.0));
        #[cfg(target_os = "linux")]
        let attrs = {
            use winit::platform::wayland::WindowAttributesExtWayland;
            use winit::platform::x11::WindowAttributesExtX11;
            let app_id = self.opts.app_id();
            let attrs = WindowAttributesExtWayland::with_name(attrs, app_id, app_id);
            WindowAttributesExtX11::with_name(attrs, app_id, app_id)
        };
        let window = Arc::new(el.create_window(attrs)?);
        startup::mark(Phase::WindowCreated);
        let gpu = Gpu::new_windowed(Arc::clone(&window), el.owned_display_handle())?;
        startup::mark(Phase::GpuReady);
        eprintln!(
            "zenith-host: GPU: {} ({:?}), surface {:?} {}x{} @{}",
            gpu.adapter_info.name,
            gpu.adapter_info.backend,
            gpu.format,
            gpu.width,
            gpu.height,
            gpu.scale_factor
        );
        let loaded = preload.join(&self.opts)?;
        let mut s = start_session_with(
            &self.opts,
            loaded,
            Arc::clone(&self.signal),
            Some(Arc::clone(&window)),
            &gpu,
        )?;
        s.runner.call(HostMsg::Init)?;
        startup::mark(Phase::InitDone);
        let mut queue = InputQueue::default();
        let initial_gen = gpu.generation;
        queue.push(s.services.now_ns(), InputEvent::Resized(gpu.surface_config()));
        if self.opts.inject_smoke_events {
            inject_smoke_events(&mut queue, &s.services);
        }
        window.request_redraw();
        self.live = Some(Live {
            s,
            window,
            gpu,
            queue,
            tr: InputTranslator::default(),
            occluded: false,
            action: Action::Wait,
            need_update: true,
            quitting: false,
            last_reported_gen: initial_gen,
            frames: 0,
            updates: 0,
            frame_times: FrameTimes::default(),
            update_time: Duration::ZERO,
            idle_announced: false,
            idle_probe: None,
            idle_epoch0: 0,
            idle_deadline: None,
            idle_results: Vec::new(),
            max_idle_pct: 0.0,
        });
        Ok(())
    }

    fn shutdown(&mut self, el: &ActiveEventLoop) {
        let Some(live) = &mut self.live else {
            el.exit();
            return;
        };
        if live.quitting && live.s.runner.is_finished() {
            el.exit();
            return;
        }
        live.quitting = true;
        end_idle(live, "shutdown");
        if !live.s.runner.is_finished()
            && let Err(e) = live.s.runner.call(HostMsg::Shutdown) {
                eprintln!("zenith-host: shutdown error: {e:#}");
            }
        report(live, &self.signal);
        el.exit();
    }
}

fn end_idle(live: &mut Live, why: &str) {
    live.idle_deadline = None;
    if let Some(p) = live.idle_probe.take() {
        let r = p.finish();
        let epoch_ticks = live.s.runner.epoch_callbacks.load(Ordering::Relaxed) - live.idle_epoch0;
        if r.0 >= 500.0 {
            eprintln!(
                "zenith-host: IDLE ({why}) wall={:.1}ms cpu={:.3}ms cpu%={:.4} epoch_ticks={epoch_ticks} -> {}",
                r.0,
                r.1,
                r.2,
                if r.2 < 0.5 { "PASS (<0.5%)" } else { "FAIL (>=0.5%)" }
            );
            live.max_idle_pct = live.max_idle_pct.max(r.2);
            live.idle_results.push(r);
        }
    }
}

fn report(live: &Live, signal: &WakeSignal) {
    let st = live.s.runner.stats();
    eprintln!(
        "zenith-host: windowed done: updates={} frames={} frame_cpu[{}]",
        live.updates,
        live.frames,
        live.frame_times.summary()
    );
    eprintln!(
        "zenith-host: gpu: presented={} skipped={} reconfigures={} suboptimal={} views created={} dropped={} | lent={} revoked={} swapchain_leaks={}",
        live.gpu.stats.frames_presented,
        live.gpu.stats.frames_skipped,
        live.gpu.stats.reconfigures,
        live.gpu.stats.suboptimal,
        live.gpu.stats.views_created,
        live.gpu.stats.views_dropped,
        st.views_lent,
        st.views_revoked,
        st.swapchain_leaks
    );
    eprintln!(
        "zenith-host: runner: calls={} polls={} waits={} table_len min={} max={} last={} epoch_callbacks={} wake notifies={} proxy sends={} | input pushed={} coalesced={}",
        st.calls,
        st.polls,
        st.waits,
        st.table_len_min,
        st.table_len_max,
        st.table_len_last,
        live.s.runner.epoch_callbacks.load(Ordering::Relaxed),
        signal.notifies.load(Ordering::Relaxed),
        signal.proxy_sends.load(Ordering::Relaxed),
        live.queue.pushed,
        live.queue.coalesced,
    );
    eprintln!("zenith-host: {}", live.s.runner.worker_report());
    if let Some(kib) = peak_rss_kib() {
        eprintln!("zenith-host: peak RSS = {:.1} MiB", kib as f64 / 1024.0);
    }
}

impl ApplicationHandler<HostWake> for App {
    fn new_events(&mut self, el: &ActiveEventLoop, cause: StartCause) {
        let Some(live) = &mut self.live else { return };
        if let StartCause::ResumeTimeReached { .. } = cause
            && live.idle_deadline.is_some_and(|d| Instant::now() >= d) {
                end_idle(live, "--idle-test-ms");
                el.set_control_flow(ControlFlow::Wait);
                if self.opts.idle_test_ms.is_some() {
                    // Automated windowed run: the idle test is the last step.
                    self.shutdown(el);
                }
            }
    }

    fn resumed(&mut self, el: &ActiveEventLoop) {
        if self.live.is_none()
            && let Err(e) = self.start(el) {
                self.fail(el, e);
            }
    }

    fn user_event(&mut self, el: &ActiveEventLoop, _: HostWake) {
        self.signal.ack_proxy();
        let Some(live) = &mut self.live else { return };
        if live.quitting {
            return;
        }
        // Retire finished GPU work / fire map callbacks on the host device; the
        // poll thread covers the rest while async GPU work is pending.
        live.gpu.poll();
        if let Err(e) = live.s.runner.poll_runner() {
            self.fail(el, e);
        }
    }

    fn window_event(&mut self, el: &ActiveEventLoop, _id: WindowId, event: WindowEvent) {
        let Some(live) = &mut self.live else { return };
        if live.quitting {
            return;
        }
        // At once, not with the batched `InputEvent::Focused` that the guest gets below.
        if let WindowEvent::Focused(focused) = &event {
            live.s.focus_flag.store(*focused, Ordering::Release);
        }
        match &event {
            WindowEvent::Resized(size) => {
                let scale = live.window.scale_factor();
                if let Err(e) = live.gpu.configure(size.width, size.height, scale) {
                    return self.fail(el, e);
                }
                live.last_reported_gen = live.gpu.generation;
                let now = live.s.services.now_ns();
                live.queue.push(now, InputEvent::Resized(live.gpu.surface_config()));
                if !live.occluded && !live.gpu.is_zero_area() {
                    if live.action == Action::Redraw {
                        live.need_update = true;
                    }
                    live.window.request_redraw();
                }
            }
            WindowEvent::ScaleFactorChanged { scale_factor, .. } => {
                let size = live.window.inner_size();
                if let Err(e) = live.gpu.configure(size.width, size.height, *scale_factor) {
                    return self.fail(el, e);
                }
                live.last_reported_gen = live.gpu.generation;
                let now = live.s.services.now_ns();
                live.queue.push(now, InputEvent::Resized(live.gpu.surface_config()));
                if !live.occluded && !live.gpu.is_zero_area() {
                    live.window.request_redraw();
                }
            }
            WindowEvent::Occluded(occluded) => {
                live.occluded = *occluded;
                if !occluded && !live.gpu.is_zero_area() {
                    if live.action == Action::Redraw {
                        live.need_update = true;
                    }
                    live.window.request_redraw();
                }
            }
            WindowEvent::RedrawRequested => {
                live.s.redraw_flag.store(false, Ordering::Release);
                if live.occluded || live.gpu.is_zero_area() {
                    return;
                }
                end_idle(live, "redraw");
                let t0 = Instant::now();
                let f = live.frames as f64;
                let clear = wgpu_types::Color {
                    r: 0.06 + 0.04 * (f / 45.0).sin().abs(),
                    g: 0.07,
                    b: 0.11,
                    a: 1.0,
                };
                let runner = &mut live.s.runner;
                let window = Arc::clone(&live.window);
                let r = live.gpu.frame(clear, Some(&window), |generation, view| {
                    runner
                        .call(HostMsg::Draw {
                            generation,
                            view,
                        })
                        .map(|_| ())
                });
                // Propagate internal swapchain reconfigures (Outdated/Lost/Suboptimal)
                // so `window.surface-config` stays consistent with `draw(generation)`.
                if live.gpu.generation != live.last_reported_gen {
                    live.last_reported_gen = live.gpu.generation;
                    let now = live.s.services.now_ns();
                    live.queue.push(now, InputEvent::Resized(live.gpu.surface_config()));
                }
                match r {
                    Ok(FrameOutcome::Presented) => {
                        startup::mark_present();
                        live.frames += 1;
                        // update(s) since last frame + acquire/clear/draw/present
                        live.frame_times.push(std::mem::take(&mut live.update_time) + t0.elapsed());
                        if live.action == Action::Redraw && !live.occluded && !live.gpu.is_zero_area() {
                            live.need_update = true; // continuous mode: one update per presented frame
                        }
                    }
                    Ok(FrameOutcome::Skipped(why)) => {
                        if live.gpu.stats.frames_skipped == 1 {
                            eprintln!("zenith-host: first skipped frame: {why}");
                        }
                    }
                    Err(e) => return self.fail(el, e),
                }
                if self.opts.max_frames.is_some_and(|m| live.frames >= m) {
                    eprintln!("zenith-host: reached --max-frames {}", live.frames);
                    self.shutdown(el);
                }
            }
            // Note: pinned `winit 0.30.13` emits `DroppedFile` on X11/XWayland,
            // Windows, and macOS only (no native Wayland DnD producer yet; see
            // KNOWN_ISSUES.md). Native Wayland uses `--open`, CLI positional
            // args, or the native portal file picker.
            WindowEvent::DroppedFile(path) => {
                end_idle(live, "drop");
                open_user_file_async(
                    &live.s.services,
                    path.clone(),
                    live.s.profile.profile.grants_parent_dir(),
                    Arc::clone(&live.s.profile.protected_dirs),
                );
            }
            other => {
                if let Some(ev) = live.tr.translate(other) {
                    end_idle(live, "input");
                    let now = live.s.services.now_ns();
                    live.queue.push(now, ev);
                }
            }
        }
    }

    fn about_to_wait(&mut self, el: &ActiveEventLoop) {
        let Some(live) = &mut self.live else { return };
        if live.quitting {
            return;
        }
        let pending = live.need_update || !live.queue.is_empty() || live.s.services.has_completions();
        if pending {
            end_idle(live, "update");
            let t0 = Instant::now();
            let batch = live.queue.take();
            match live.s.runner.update(batch) {
                Ok(a) => {
                    live.action = a;
                    live.need_update = false;
                    live.updates += 1;
                    live.update_time += t0.elapsed();
                }
                Err(e) => return self.fail(el, e),
            }
            match live.action {
                Action::Quit => return self.shutdown(el),
                Action::Redraw if !live.occluded && !live.gpu.is_zero_area() => {
                    live.window.request_redraw()
                }
                _ => {}
            }
        }

        let idle = live.action == Action::Wait
            && !live.need_update
            && live.queue.is_empty()
            && !live.s.services.has_completions()
            && live.s.services.in_flight() == 0
            && !live.s.redraw_flag.load(Ordering::Acquire);
        if idle && live.idle_probe.is_none() {
            live.idle_probe = Some(IdleProbe::start());
            live.idle_epoch0 = live.s.runner.epoch_callbacks.load(Ordering::Relaxed);
            if let Some(ms) = self.opts.idle_test_ms {
                let d = Instant::now() + Duration::from_millis(ms);
                live.idle_deadline = Some(d);
                if !live.idle_announced {
                    live.idle_announced = true;
                    eprintln!(
                        "zenith-host: idle test: guest returned `wait`; measuring until {ms} ms pass with no activity ..."
                    );
                }
                el.set_control_flow(ControlFlow::WaitUntil(d));
                return;
            }
        }
        if live.idle_deadline.is_none() {
            el.set_control_flow(ControlFlow::Wait);
        }
    }

    fn exiting(&mut self, _el: &ActiveEventLoop) {
        if let Some(live) = &mut self.live {
            if !live.s.runner.is_finished() {
                let _ = live.s.runner.call(HostMsg::Shutdown);
                report(live, &self.signal);
            }
            if live.max_idle_pct >= 0.5 && self.error.is_none() {
                self.error = Some(wasmtime::format_err!(
                    "idle CPU {:.3}% exceeds 0.5% budget",
                    live.max_idle_pct
                ));
            }
        }
        self.live = None;
    }
}
