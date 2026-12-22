//! Host bindings for `zenith:desktop@0.1.0` world `desktop-with-workers`.
//!
//! That world is a superset of `desktop` (adds the `worker` import and the
//! `worker-entry` export), so one set of bindings serves both kinds of
//! component: the runner loads the `app` export via its per-interface
//! `GuestIndices` (a plain `desktop` component has no `worker-entry`), and the
//! linkers' extra `worker` definitions are simply unused by `desktop` components.
//!
//! * `exports: async | store` -> `app` `call_*` take an `&Accessor` and run via
//!   `call_concurrent` inside the long-lived `Store::run_concurrent` future.
//! * `worker-entry.run-task: async` -> `call_run_task` takes the worker's own
//!   store and runs with `call_async` on the worker thread.
//! * `imports: trappable` -> host imports return `wasmtime::Result<T>`, so an
//!   invalid handle or a full `ResourceTable` traps the guest instead of
//!   panicking the host.
//! * `blob-io` is *not* added through the generated `add_to_linker`; see
//!   [`crate::blob`] for the manual `WasmList<u8>` registration.
wasmtime::component::bindgen!({
    path: "../../wit",
    world: "desktop-with-workers",
    require_store_data_send: true,
    imports: { default: trappable },
    exports: {
        "zenith:desktop/worker-entry.run-task": async,
        default: async | store,
    },
    with: {
        "wasi": wasmtime_wasi::p3::bindings,
        "wasi:webgpu/webgpu": zenith_webgpu::wasi::webgpu::webgpu,
        "zenith:desktop/blob-io.blob": crate::blob::HostBlob,
        "zenith:desktop/blob-io.blob-writer": crate::blob::HostBlobWriter,
        "zenith:desktop/host-fs.host-path": crate::host_fs::HostPath,
        "zenith:desktop/shell.window": crate::shell::HostWindow,
        "zenith:desktop/worker.cancel-token": crate::worker::CancelToken,
    },
});
