//! Guest SDK for `zenith:desktop@0.1.0` (`wasm32-wasip3`).
//!
//! * [`bindings`]: `wit-bindgen 0.64.1` bindings for world `desktop`. WIT
//!   `async func` imports (e.g. `descriptor.stat`) are generated as *sync*
//!   calls (`sync: true`) because Option-A `app` exports are sync-typed; the
//!   host completes those imports on first poll.
//! * [`AppCell`]: module-level single-threaded static for app state. Never
//!   `thread_local!`: on `wasm32-wasip3` TLS is set up per component-model task.
//! * [`ZenithApp`] + [`export_app!`]: ergonomic export of the `app` interface.
//! * [`ZenithWorker`] + [`export_app_with_workers!`] + [`worker`]: world
//!   `desktop-with-workers` (adds the `worker` import and the `worker-entry`
//!   export), sharing every Rust type of [`bindings`] (see [`worker_bindings`]).

pub mod bindings {
    wit_bindgen::generate!({
        path: "../../wit",
        world: "desktop",
        generate_all,
        sync: true,
        pub_export_macro: true,
        export_macro_name: "__zenith_export",
        default_bindings_module: "zenith_sdk::bindings",
    });
}

/// `wit-bindgen` bindings for what world `desktop-with-workers` adds to world
/// `desktop`: the `worker` import and the `worker-entry` export.
///
/// Generated from an SDK-internal world (not part of the public ABI) because
/// one crate cannot hold `pub_export_macro` bindings for two worlds that both
/// export `app` (wit-bindgen's `#[macro_export]` cabi macro for `app` has a
/// fixed name). [`export_app_with_workers!`] invokes both export macros, and
/// wit-component unions the two embedded worlds into exactly
/// `zenith:desktop/desktop-with-workers`. `blob-io` is remapped onto
/// [`bindings`] (`with:`), so [`Blob`], [`GpuTextureView`], [`gpu_bridge`],
/// [`Action`] and zenith-wgpu are the same Rust types in both worlds.
///
/// Linking this into a plain [`export_app!`] component is harmless:
/// wit-component drops the unused `worker` import, and the `worker-entry`
/// export is declared only by [`export_app_with_workers!`].
pub mod worker_bindings {
    wit_bindgen::generate!({
        path: "../../wit",
        inline: "
            package zenith:sdk;

            world workers {
                import zenith:desktop/worker@0.1.0;
                export zenith:desktop/worker-entry@0.1.0;
            }
        ",
        world: "zenith:sdk/workers",
        sync: true,
        pub_export_macro: true,
        export_macro_name: "__zenith_export_workers",
        default_bindings_module: "zenith_sdk::worker_bindings",
        with: {
            "zenith:desktop/blob-io@0.1.0": crate::bindings::zenith::desktop::blob_io,
            "zenith:desktop/worker@0.1.0": generate,
        },
    });
}

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

pub use bindings::exports::zenith::desktop::app::Action;
pub use bindings::zenith::desktop::blob_io::{Blob, BlobWriter};
pub use bindings::zenith::desktop::host_fs::{self, HostPath};
pub use bindings::zenith::desktop::shell::{
    self, ImeEvent, InputEvent, KeyEvent, Modifiers, OpenedFile, Sample, Window,
};
pub use bindings::zenith::desktop::{gpu_bridge, system};
pub use bindings::wasi;
pub use bindings::wasi::webgpu::webgpu::GpuTextureView;
/// `zenith:desktop/worker` (only for [`export_app_with_workers!`] components):
/// [`worker::spawn`] returns a request id completed by `InputEvent::WorkerDone`.
pub use worker_bindings::zenith::desktop::worker::{self, CancelToken};

pub use wit_bindgen;

// ------------------------------------------------------------------ AppCell

#[cfg(all(target_family = "wasm", target_feature = "atomics"))]
compile_error!("zenith-sdk's AppCell assumes a single-threaded (non-atomics) wasm target");

/// A module-level, single-threaded cell for the app's state.
///
/// Lives in linear-memory data (so it persists across export calls, unlike
/// `thread_local!` which `wasm32-wasip3` initializes per component-model task).
/// Access is through [`AppCell::with`], which takes a runtime "borrowed" flag:
/// a re-entrant access panics (trap) instead of aliasing `&mut`.
pub struct AppCell<T> {
    value: UnsafeCell<Option<T>>,
    busy: AtomicBool,
}

// SAFETY: Every access acquires `busy` via atomic `swap(true, Acquire)` and
// releases it on guard drop, so at most one `&mut Option<T>` exists at any time.
// On single-threaded wasm (without atomics) values never cross OS threads so `T`
// need not be `Send`. On native / multi-threaded targets we require `T: Send`.
#[cfg(all(target_family = "wasm", not(target_feature = "atomics")))]
unsafe impl<T> Sync for AppCell<T> {}
#[cfg(not(all(target_family = "wasm", not(target_feature = "atomics"))))]
unsafe impl<T: Send> Sync for AppCell<T> {}

impl<T> AppCell<T> {
    pub const fn new() -> Self {
        Self {
            value: UnsafeCell::new(None),
            busy: AtomicBool::new(false),
        }
    }

    fn enter(&self) -> BusyGuard<'_> {
        assert!(
            !self.busy.swap(true, Ordering::Acquire),
            "zenith-sdk: re-entrant AppCell access"
        );
        BusyGuard(&self.busy)
    }

    pub fn set(&self, value: T) {
        let _g = self.enter();
        // SAFETY: exclusive access guaranteed by `busy` + single thread.
        unsafe { *self.value.get() = Some(value) };
    }

    pub fn take(&self) -> Option<T> {
        let _g = self.enter();
        // SAFETY: as above.
        unsafe { (*self.value.get()).take() }
    }

    pub fn is_set(&self) -> bool {
        let _g = self.enter();
        // SAFETY: as above.
        unsafe { (*self.value.get()).is_some() }
    }

    /// Run `f` with exclusive access. Panics if uninitialized or re-entered.
    pub fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        let _g = self.enter();
        // SAFETY: as above; the `&mut T` cannot escape `f`.
        let v = unsafe { (*self.value.get()).as_mut() }.expect("zenith-sdk: app not initialized");
        f(v)
    }
}

impl<T> Default for AppCell<T> {
    fn default() -> Self {
        Self::new()
    }
}

struct BusyGuard<'a>(&'a AtomicBool);

impl Drop for BusyGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

// --------------------------------------------------------------- ZenithApp

/// Implement this and call [`export_app!`].
pub trait ZenithApp: Sized + 'static {
    fn init(win: &Window) -> Self;
    fn update(&mut self, win: &Window, events: Vec<Sample>) -> Action;
    /// `target` is valid only for the duration of this call (the host revokes it on return).
    fn draw(&mut self, _win: &Window, _generation: u64, _target: &GpuTextureView) {}
    fn shutdown(&mut self) {}
}

/// Exports `zenith:desktop/app` for a [`ZenithApp`] type, storing it in a
/// module-level [`AppCell`].
#[macro_export]
macro_rules! export_app {
    ($app:ty) => {
        static __ZENITH_APP: $crate::AppCell<$app> = $crate::AppCell::new();

        struct __ZenithAppExport;

        impl $crate::bindings::exports::zenith::desktop::app::Guest for __ZenithAppExport {
            fn init(win: &$crate::Window) {
                let app = <$app as $crate::ZenithApp>::init(win);
                __ZENITH_APP.set(app);
            }
            fn update(win: &$crate::Window, events: ::std::vec::Vec<$crate::Sample>) -> $crate::Action {
                __ZENITH_APP.with(|app| $crate::ZenithApp::update(app, win, events))
            }
            fn draw(win: &$crate::Window, generation: u64, target: &$crate::GpuTextureView) {
                __ZENITH_APP.with(|app| $crate::ZenithApp::draw(app, win, generation, target))
            }
            fn shutdown() {
                if let Some(mut app) = __ZENITH_APP.take() {
                    $crate::ZenithApp::shutdown(&mut app);
                }
            }
        }

        $crate::bindings::__zenith_export!(__ZenithAppExport with_types_in $crate::bindings);
    };
}

// ------------------------------------------------------------ ZenithWorker

/// Implement this for the type that runs worker tasks and call
/// [`export_app_with_workers!`].
///
/// Each task runs on a host worker thread in a separate instance (own linear
/// memory, no [`ZenithApp`] state). Check `cancel.is_cancelled()` periodically
/// and return early; a task that never does is preempted (trapped) by the host
/// when cancelled, and a panic traps too: both reach the UI as
/// `InputEvent::WorkerDone((id, Err(..)))`.
pub trait ZenithWorker: 'static {
    fn run_task(task_name: String, payload: Blob, cancel: &CancelToken) -> Result<Blob, String>;
}

/// Exports world `desktop-with-workers`: `zenith:desktop/app` for a
/// [`ZenithApp`] (exactly as [`export_app!`]) plus `zenith:desktop/worker-entry`
/// for a [`ZenithWorker`].
///
/// `export_app_with_workers!(MyApp, MyWorker)`, or `export_app_with_workers!(MyApp)`
/// when one type implements both traits.
#[macro_export]
macro_rules! export_app_with_workers {
    ($app:ty, $worker:ty $(,)?) => {
        $crate::export_app!($app);

        struct __ZenithWorkerExport;

        impl $crate::worker_bindings::exports::zenith::desktop::worker_entry::Guest for __ZenithWorkerExport {
            fn run_task(
                task_name: ::std::string::String,
                payload: $crate::Blob,
                cancel: &$crate::CancelToken,
            ) -> ::std::result::Result<$crate::Blob, ::std::string::String> {
                <$worker as $crate::ZenithWorker>::run_task(task_name, payload, cancel)
            }
        }

        $crate::worker_bindings::__zenith_export_workers!(
            __ZenithWorkerExport with_types_in $crate::worker_bindings
        );
    };
    ($app:ty) => {
        $crate::export_app_with_workers!($app, $app);
    };
}

// ----------------------------------------------------------------- helpers

/// Read a WASI 0.3 file descriptor from offset 0 to EOF via `read-via-stream`.
///
/// Works inside sync exports because zenith-host opens host files in blocking
/// mode, so every `stream.read` completes inline. The companion result
/// `future` is *not* awaited: on wasmtime 51 its host producer is not ready on
/// the first poll, and blocking on it from a sync-typed export traps
/// (`cannot block a synchronous task before returning`). Completeness is
/// checked against `descriptor.stat` instead (a failed read ends the stream early).
pub fn read_to_end(desc: &wasi::filesystem::types::Descriptor) -> Result<Vec<u8>, String> {
    let size = desc.stat().map_err(|e| format!("stat: {e:?}"))?.size;
    let (stream, done) = desc.read_via_stream(0);
    drop(done);
    let bytes = wit_bindgen::block_on(stream.collect());
    if (bytes.len() as u64) < size {
        return Err(format!("read-via-stream ended after {} of {size} bytes", bytes.len()));
    }
    Ok(bytes)
}

/// Copy a blob into a `Vec` in `chunk`-sized `read-range` calls.
pub fn blob_to_vec(blob: &Blob, chunk: u32) -> Vec<u8> {
    let size = blob.size();
    let mut out = Vec::with_capacity(size as usize);
    while (out.len() as u64) < size {
        let part = blob.read_range(out.len() as u64, chunk);
        if part.is_empty() {
            break;
        }
        out.extend_from_slice(&part);
    }
    out
}
