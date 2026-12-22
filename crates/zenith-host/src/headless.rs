//! Headless driver: no winit. Same runner/GPU (noop backend) / services; the
//! loop blocks on the coalesced `WakeSignal` instead of an event loop.
//!
//! Ends when the guest returns `quit`, after `--max-frames` frames, or once the
//! guest is idle (returned `wait`, no queued input, no in-flight requests) and
//! the optional `--idle-test-ms` measurement is done.

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use wasmtime::Result;

use crate::bindings::exports::zenith::desktop::app::Action;
use crate::bindings::zenith::desktop::shell::InputEvent;
use crate::driver::{FrameTimes, IdleProbe, Opts, inject_smoke_events, peak_rss_kib, start_session};
use crate::gpu::{FrameOutcome, Gpu};
use crate::runner::{HostMsg, WakeSignal};
use crate::shell::InputQueue;
use crate::startup::{self, Phase};

/// How long an idle guest with nothing in flight may sit before we stop.
const IDLE_GRACE: Duration = Duration::from_millis(250);
/// Safety net for a guest that waits on work that never arrives.
const STALL_LIMIT: Duration = Duration::from_secs(20);

pub fn run(opts: &Opts) -> Result<()> {
    let signal = WakeSignal::new();
    let mut gpu = Gpu::new_headless(1280, 720)?;
    startup::mark(Phase::GpuReady);
    eprintln!(
        "zenith-host: headless GPU: {} ({:?})",
        gpu.adapter_info.name, gpu.adapter_info.backend
    );
    let mut s = start_session(opts, signal.clone(), None, &gpu)?;

    let mut queue = InputQueue::default();
    s.runner.call(HostMsg::Init)?;
    startup::mark(Phase::InitDone);
    queue.push(s.services.now_ns(), InputEvent::Resized(gpu.surface_config()));
    if opts.inject_smoke_events {
        inject_smoke_events(&mut queue, &s.services);
    }

    let mut frames: u64 = 0;
    let mut updates: u64 = 0;
    let mut frame_times = FrameTimes::default();
    let mut idle_result: Option<(f64, f64, f64)> = None;
    let mut last_progress = Instant::now();
    let mut quit = false;

    // Only call `update` when there is something to deliver (input, completions)
    // or the guest asked for continuous redraw; wakes from the runner's own
    // waker just re-poll the store.
    let mut need_update = true;
    loop {
        if opts.max_frames.is_some_and(|m| frames >= m) {
            eprintln!("zenith-host: reached --max-frames {frames}");
            break;
        }
        if need_update || !queue.is_empty() || s.services.has_completions() {
            need_update = false;
            let t0 = Instant::now();
            let action = s.runner.update(queue.take())?;
            updates += 1;
            last_progress = Instant::now();
            if action == Action::Quit {
                quit = true;
                break;
            }
            let wants_frame =
                action == Action::Redraw || s.redraw_flag.swap(false, Ordering::AcqRel);
            if wants_frame {
                let clear = wgpu_types::Color {
                    r: 0.02,
                    g: 0.02,
                    b: 0.04 + 0.02 * (frames % 2) as f64,
                    a: 1.0,
                };
                let runner = &mut s.runner;
                let outcome = gpu.frame(clear, None, |generation, view| {
                    runner
                        .call(HostMsg::Draw {
                            generation,
                            view,
                        })
                        .map(|_| ())
                })?;
                if let FrameOutcome::Presented = outcome {
                    startup::mark_present();
                    frames += 1;
                    frame_times.push(t0.elapsed());
                }
            }
            if action == Action::Redraw {
                need_update = true; // continuous mode: next update right after the frame
                continue;
            }
            if s.services.has_completions() {
                continue;
            }
        }

        // Guest is waiting: block (no spinning) until a worker or the runner wakes us.
        if s.services.in_flight() == 0 && !s.services.has_completions() {
            if let (Some(ms), None) = (opts.idle_test_ms, idle_result) {
                eprintln!("zenith-host: idle test: guest returned `wait`, measuring {ms} ms ...");
                let epoch0 = s.runner.epoch_callbacks.load(Ordering::Relaxed);
                let probe = IdleProbe::start();
                let deadline = Duration::from_millis(ms);
                let mut woke = 0u32;
                while probe.elapsed() < deadline {
                    if signal.wait_timeout(deadline.saturating_sub(probe.elapsed())) {
                        woke += 1;
                        gpu.poll();
                        s.runner.poll_runner()?;
                    }
                }
                let r = probe.finish();
                let epoch_ticks = s.runner.epoch_callbacks.load(Ordering::Relaxed) - epoch0;
                eprintln!(
                    "zenith-host: IDLE wall={:.1}ms cpu={:.3}ms cpu%={:.4} wakeups={woke} epoch_ticks={epoch_ticks} -> {}",
                    r.0,
                    r.1,
                    r.2,
                    if r.2 < 0.5 { "PASS (<0.5%)" } else { "FAIL (>=0.5%)" }
                );
                idle_result = Some(r);
                continue;
            }
            if !signal.wait_timeout(IDLE_GRACE)
                && s.services.in_flight() == 0
                && !s.services.has_completions()
                && queue.is_empty()
            {
                eprintln!("zenith-host: guest idle with no pending work; stopping");
                break;
            }
        } else if !signal.wait_timeout(Duration::from_millis(500))
            && last_progress.elapsed() > STALL_LIMIT
        {
            eprintln!(
                "zenith-host: stalled: {} request(s) still in flight after {STALL_LIMIT:?}",
                s.services.in_flight()
            );
            break;
        }
        gpu.poll();
        s.runner.poll_runner()?;
    }

    if !s.runner.is_finished() {
        s.runner.call(HostMsg::Shutdown)?;
    }
    let st = s.runner.stats();
    eprintln!(
        "zenith-host: headless done: quit={quit} updates={updates} frames={frames} frame_cpu[{}]",
        frame_times.summary()
    );
    eprintln!(
        "zenith-host: gpu: presented={} skipped={} views created={} dropped={} | lent={} revoked={} swapchain_leaks={}",
        gpu.stats.frames_presented,
        gpu.stats.frames_skipped,
        gpu.stats.views_created,
        gpu.stats.views_dropped,
        st.views_lent,
        st.views_revoked,
        st.swapchain_leaks
    );
    eprintln!(
        "zenith-host: runner: calls={} polls={} waits={} table_len min={} max={} last={} epoch_callbacks={} wake notifies={}",
        st.calls,
        st.polls,
        st.waits,
        st.table_len_min,
        st.table_len_max,
        st.table_len_last,
        s.runner.epoch_callbacks.load(Ordering::Relaxed),
        signal.notifies.load(Ordering::Relaxed),
    );
    eprintln!("zenith-host: {}", s.runner.worker_report());
    if let Some(kib) = peak_rss_kib() {
        eprintln!("zenith-host: peak RSS = {:.1} MiB", kib as f64 / 1024.0);
    }
    if let Some((_, _, pct)) = idle_result
        && pct >= 0.5 {
            wasmtime::bail!("idle CPU {pct:.3}% exceeds 0.5% budget");
        }
    Ok(())
}
