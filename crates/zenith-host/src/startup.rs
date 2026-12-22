//! `ZENITH_STARTUP_TRACE=1`: `CLOCK_MONOTONIC`-stamped startup phases on stderr.
//!
//! An environment variable rather than a flag because installed launchers pass
//! all their arguments to the guest. Each phase prints once, as one write:
//!
//! ```text
//! zenith-startup: <monotonic ns> <phase>
//! ```
//!
//! When unset, [`mark`] is one relaxed atomic load. `scripts/bench-startup.py`
//! parses these lines, so keep its phase names in step with [`Phase::name`].

use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

const ENV: &str = "ZENITH_STARTUP_TRACE";

static ENABLED: AtomicBool = AtomicBool::new(false);
/// Bit per [`Phase`] already printed.
static SEEN: AtomicU32 = AtomicU32::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Phase {
    MainEntry,
    WindowCreated,
    /// Adapter, device and swapchain (windowed) or noop device (headless) ready.
    GpuReady,
    /// About to authenticate the `.cwasm`: start of "component load".
    LoadStart,
    MetaVerified,
    EngineBuilt,
    ComponentDeserialized,
    /// Linked and pre-instantiated; worker pool started if there is one.
    Linked,
    Instantiated,
    InitDone,
    FirstPresent,
    /// First successful worker result handed to the guest's `update`.
    WorkerResultDelivered,
    /// First present after [`Phase::WorkerResultDelivered`]. For an app that
    /// decodes its opened file in one worker job, this frame shows the file.
    WorkerResultPresented,
}

impl Phase {
    const fn name(self) -> &'static str {
        match self {
            Self::MainEntry => "main-entry",
            Self::WindowCreated => "window-created",
            Self::GpuReady => "gpu-ready",
            Self::LoadStart => "load-start",
            Self::MetaVerified => "meta-verified",
            Self::EngineBuilt => "engine-built",
            Self::ComponentDeserialized => "component-deserialized",
            Self::Linked => "linked",
            Self::Instantiated => "instantiated",
            Self::InitDone => "init-done",
            Self::FirstPresent => "first-present",
            Self::WorkerResultDelivered => "worker-result-delivered",
            Self::WorkerResultPresented => "worker-result-presented",
        }
    }

    const fn bit(self) -> u32 {
        1 << self as u32
    }
}

fn monotonic_ns() -> u64 {
    #[cfg(unix)]
    {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: valid out-pointer; CLOCK_MONOTONIC always exists on Unix.
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
        ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
    }
    #[cfg(not(unix))]
    {
        use std::sync::OnceLock;
        use std::time::Instant;
        static ORIGIN: OnceLock<Instant> = OnceLock::new();
        let origin = ORIGIN.get_or_init(Instant::now);
        origin.elapsed().as_nanos().min(u64::MAX as u128) as u64
    }
}

/// First statement of `main`: reads the variable and marks [`Phase::MainEntry`].
pub fn init() {
    if std::env::var_os(ENV).is_some_and(|v| v == "1") {
        ENABLED.store(true, Ordering::Relaxed);
        mark(Phase::MainEntry);
    }
}

pub fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

/// Print `phase` the first time it is reached.
pub fn mark(phase: Phase) {
    if !enabled() {
        return;
    }
    let now = monotonic_ns();
    if SEEN.fetch_or(phase.bit(), Ordering::Relaxed) & phase.bit() != 0 {
        return;
    }
    // One write per line, so it cannot interleave with a driver's own stderr output.
    let line = format!("zenith-startup: {now} {}\n", phase.name());
    let _ = std::io::stderr().write_all(line.as_bytes());
}

/// A frame was presented.
pub fn mark_present() {
    if !enabled() {
        return;
    }
    mark(Phase::FirstPresent);
    if SEEN.load(Ordering::Relaxed) & Phase::WorkerResultDelivered.bit() != 0 {
        mark(Phase::WorkerResultPresented);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phases_have_distinct_bits_and_names() {
        let all = [
            Phase::MainEntry,
            Phase::WindowCreated,
            Phase::GpuReady,
            Phase::LoadStart,
            Phase::MetaVerified,
            Phase::EngineBuilt,
            Phase::ComponentDeserialized,
            Phase::Linked,
            Phase::Instantiated,
            Phase::InitDone,
            Phase::FirstPresent,
            Phase::WorkerResultDelivered,
            Phase::WorkerResultPresented,
        ];
        let bits = all.iter().fold(0, |acc, p| acc | p.bit());
        assert_eq!(bits.count_ones() as usize, all.len());
        let names: std::collections::HashSet<_> = all.iter().map(|p| p.name()).collect();
        assert_eq!(names.len(), all.len());
    }

    #[test]
    fn disabled_marks_record_nothing() {
        // Nothing in the test binary calls `init`.
        mark(Phase::InitDone);
        mark_present();
        assert_eq!(SEEN.load(Ordering::Relaxed), 0);
    }
}
