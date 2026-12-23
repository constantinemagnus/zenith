# Writing a Zenith app

A Zenith app is one `wasm32-wasip3` component that exports `init`, `update`, `draw` and
`shutdown` (`wit/desktop.wit`). It can also export `run-task` to run work on isolated worker
instances. Larger examples: `examples/m2a-smoke`, `examples/hud-demo` (egui, HDR texture,
readback) and `examples/worker-demo`.

## 1. Crate setup

```sh
rustup target add wasm32-wasip3
```

The guest crates are not on crates.io, so use path (or git) dependencies.

`Cargo.toml`:

```toml
[package]
name = "my-app"
version = "0.1.0"
edition = "2024"

[workspace]                  # standalone: not a member of a surrounding workspace

[lib]
crate-type = ["cdylib"]

[dependencies]
zenith-sdk = { path = "../zenith/guest/zenith-sdk" }
zenith-wgpu = { path = "../zenith/guest/zenith-wgpu" }
wgpu = { version = "30.0.2", default-features = false, features = ["custom", "wgsl", "fragile-send-sync-non-atomic-wasm"] }

[profile.release]
opt-level = 3
lto = true
codegen-units = 1
strip = true
```

`.cargo/config.toml`:

```toml
[target.wasm32-wasip3]
rustflags = ["-C", "target-feature=+simd128"]
```

For an egui UI, add `zenith-egui = { path = "../zenith/guest/zenith-egui" }`. If your crate
depends on `zenith-wgpu` too, give it `features = ["web"]` when anything else in the build enables
`wgpu/web`. `egui-wgpu` does, and `zenith-egui` already sets the feature.

## 2. Build from the crate directory

```sh
cd my-app
cargo build --release --target wasm32-wasip3
```

Cargo looks for `.cargo/config.toml` in the **working directory** and its parents. It does not look
next to the file named by `--manifest-path`. `cargo build --manifest-path my-app/Cargo.toml` from
elsewhere therefore succeeds without SIMD. In candela this roughly doubled JPEG XL decode time.

Make that mistake a build error, at the top of `src/lib.rs`:

```rust
#[cfg(all(target_arch = "wasm32", not(target_feature = "simd128")))]
compile_error!("build from this crate's directory so .cargo/config.toml enables +simd128");
```

`zenith pack` also prints a warning when a component larger than 256 KiB contains no `v128`
instruction. It still writes the bundle.

## 3. A complete app

It opens a file, averages its bytes on a worker, and shows the result as a shade of grey.

```rust
#[cfg(all(target_arch = "wasm32", not(target_feature = "simd128")))]
compile_error!("build from this crate's directory so .cargo/config.toml enables +simd128");

use zenith_sdk::{
    Action, Blob, BlobWriter, CancelToken, GpuTextureView, InputEvent, ZenithApp, ZenithWorker,
    Sample, Window, export_app_with_workers, host_fs, worker,
};

struct App {
    device: wgpu::Device,
    queue: wgpu::Queue,
    read: Option<u64>,               // request id of the read in flight
    job: Option<(u64, CancelToken)>, // keep the token: cancel() needs it
    shade: f64,
    dirty: bool,
}

impl ZenithApp for App {
    fn init(win: &Window) -> Self {
        win.set_title("My App");
        let (device, queue) = zenith_wgpu::host_device_and_queue();
        Self { device, queue, read: None, job: None, shade: 0.1, dirty: true }
    }

    fn update(&mut self, _win: &Window, events: Vec<Sample>) -> Action {
        for sample in events {
            match sample.event {
                InputEvent::CloseRequested => return Action::Quit,
                InputEvent::Resized(_) => self.dirty = true,
                InputEvent::FileOpened(f) => {
                    if let Some((_, token)) = self.job.take() {
                        token.cancel(); // its worker-done no longer matches and is ignored
                    }
                    self.read = Some(host_fs::read_descriptor_to_blob(&f.file));
                }
                InputEvent::ReadDone((id, result)) if self.read == Some(id) => {
                    self.read = None;
                    match result {
                        Ok(blob) => {
                            let token = CancelToken::new();
                            let id = worker::spawn("average", blob, &token);
                            self.job = Some((id, token));
                        }
                        Err(e) => eprintln!("read failed: {e}"),
                    }
                }
                InputEvent::WorkerDone((id, result))
                    if self.job.as_ref().is_some_and(|(job, _)| *job == id) =>
                {
                    self.job = None;
                    match result {
                        Ok(blob) => {
                            self.shade = f64::from(blob.read_range(0, 1)[0]) / 255.0;
                            println!("average byte: {:.0}", self.shade * 255.0);
                            self.dirty = true;
                        }
                        Err(e) => eprintln!("worker failed: {e}"),
                    }
                }
                _ => {}
            }
        }
        if self.dirty { Action::Redraw } else { Action::Wait }
    }

    fn draw(&mut self, _win: &Window, _generation: u64, target: &GpuTextureView) {
        self.dirty = false;
        let color = wgpu::Color { r: self.shade, g: self.shade, b: self.shade, a: 1.0 };
        zenith_wgpu::with_borrowed_texture_view(target, |view| {
            let mut encoder = self.device.create_command_encoder(&Default::default());
            encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                    view,
                    depth_slice: None,
                    resolve_target: None,
                    ops: wgpu::Operations {
                        load: wgpu::LoadOp::Clear(color),
                        store: wgpu::StoreOp::Store,
                    },
                })],
                ..Default::default()
            });
            self.queue.submit([encoder.finish()]);
        });
    }
}

struct Worker;

impl ZenithWorker for Worker {
    fn run_task(name: String, payload: Blob, cancel: &CancelToken) -> Result<Blob, String> {
        if name != "average" {
            return Err(format!("unknown task {name}"));
        }
        let (size, mut offset, mut sum) = (payload.size(), 0, 0_u64);
        while offset < size {
            if cancel.is_cancelled() {
                return Err("cancelled".into());
            }
            let chunk = payload.read_range(offset, 64 << 10);
            sum += chunk.iter().map(|&b| u64::from(b)).sum::<u64>();
            offset += chunk.len() as u64;
        }
        let out = BlobWriter::new(1);
        out.append(&[(sum / size.max(1)) as u8])?;
        Ok(out.finish())
    }
}

export_app_with_workers!(App, Worker);
```

Without workers, drop the `ZenithWorker` type, end with `export_app!(App);`, and set
`world = "desktop"` in the manifest.

## 4. State: `AppCell`, never `thread_local!`

`export_app!` keeps your `ZenithApp` value in a `zenith_sdk::AppCell`, so ordinary fields persist
between calls. If you need another module-level value, use `static X: AppCell<T> = AppCell::new();`.

`thread_local!` does not work for state: on `wasm32-wasip3`, thread-local storage is initialized
again for every export call. It compiles, and then silently forgets. Dependencies that keep caches
in `thread_local!` still work, but their caches are lost on every call.

`AppCell::with` panics on re-entry, so do not call it from inside its own closure.

## 5. The event loop

The exports are synchronous and run on the host's main thread.

- `update` receives all input and completions since the last call and returns an `Action`:
  - `Wait`: sleep until the next event or completion. An idle app should return this.
  - `Redraw`: draw a frame. Presentation is vsynced, and `update` runs again after each frame,
    so returning `Redraw` every time animates.
  - `Quit`: call `shutdown` and exit.
- `draw` gets the swapchain view. It is valid only during that call. If `generation` changed, read
  `win.surface_config()` again.

**Never block.** An operation that takes time returns a request ID at once and completes as an
`InputEvent` in a later `update`:

| Call | Completion |
|---|---|
| `host_fs::read_descriptor_to_blob` | `ReadDone` |
| `host_fs::list_dir` | `DirListed` |
| `host_fs::write_atomic` (`host` profile only) | `WriteDone` |
| `system::pick_open_file` | `FilePicked` |
| `system::clipboard_read` / `clipboard_write` | `ClipboardReadDone` / `ClipboardWriteDone` |
| `zenith_wgpu::read_buffer_to_blob` | `BufferReadDone` |
| `worker::spawn` | `WorkerDone` |

Keep the ID and ignore completions you no longer want. At most 256 requests can be in flight; more
complete with an error. Those errors queue up too, so an app that keeps issuing requests without
returning from `update` is eventually trapped.

Blocking on an async import inside an export traps the app with Wasmtime's `CannotBlockSyncTask`
("cannot block a synchronous task before returning"). That includes the async functions of
`wasi:webgpu`: `request-adapter`, `request-device`, `map-async`, `create-*-pipeline-async`,
`on-submitted-work-done`, `get-compilation-info`, `pop-error-scope`. `zenith-wgpu` never calls
them: use `host_device_and_queue()` for the device, and `read_buffer_to_blob` instead of
`map_async`, which always fails.

A UI export that loops forever hangs its window. The host does not preempt it.

## 6. Files

Files arrive as an `OpenedFile`, from the command line, the picker or drag and drop: a read-only
descriptor, plus a descriptor of the parent directory unless the profile is `strict` or the
directory contains Zenith's own data (`$HOME`, for example). Use `host_fs::list_dir` and
`host_fs::open_child` to step through a folder.

A command-line argument that names an existing regular file is delivered as `FileOpened`, once per
file. Arguments that start with `-` or parse as a number are not treated as files, and a file that cannot
be opened is skipped with a message. Your app also sees these arguments in `std::env::args()`.
`zenith-host --open <path>` delivers a file whatever its name, fails if it cannot be opened, and is not
passed to the app.

Keep bulk bytes out of UI memory: `read_descriptor_to_blob` -> `worker::spawn` ->
`zenith_wgpu::write_texture_from_blob` moves handles, not data.

Files under `assets/` in the bundle are **not** readable by the app. Embed resources with
`include_bytes!`.

The environment contains only `ZENITH_MODE` (`windowed`, `headless`, or `worker`),
`ZENITH_PROFILE` and `ZENITH_WORKER_HARD_CAP_MIB`.

## 7. Workers and memory

- Each worker is a separate instance of your component on its own thread, with its own linear
  memory. It shares nothing with the UI: pass data as the task name and one payload blob.
- The pool has `cores - 1` threads, between 1 and 4. Up to 64 jobs queue; more fail at once.
- A worker can use blobs, `host-fs`, WASI and cancel tokens. Calls to the GPU, `shell`, `system` or
  `worker::spawn` trap.
- An instance is reused for later tasks, so do not rely on fresh statics. It is discarded after a
  trap, a cancellation, or a task that used more than 32 MiB (or the cap, if lower).
- Check `cancel.is_cancelled()` in long loops. A cancelled task that does not return is trapped.
  A trap reaches the UI as `WorkerDone((id, Err(..)))`.

`runtime.worker_memory_mib` caps each worker's linear memory. Growth beyond it fails, which normally
aborts the task. Read the cap instead of assuming 128, and leave headroom for the allocator:

```rust
let cap_mib: usize = std::env::var("ZENITH_WORKER_HARD_CAP_MIB")
    .ok()
    .and_then(|v| v.parse().ok())
    .unwrap_or(128);
```

The UI instance is limited to 256 MiB, whatever the worker cap.

## 8. No `naga`, no `wgpu-core`

The host compiles and validates WGSL, so the guest needs neither. Keep wgpu's `default-features =
false` and the `custom` backend, and check after adding a dependency. Neither of these should find
a package (`naga-types` is a small enum crate and is fine):

```sh
cargo tree --target wasm32-wasip3 -i naga
cargo tree --target wasm32-wasip3 -i wgpu-core
```

## 9. `manifest.toml` (schema 1)

Only `schema` and `[app]` `id`, `name`, `version` are required. Unknown keys are errors.

```toml
schema = 1

[app]
id = "com.example.my-app"
name = "My App"
version = "0.1.0"

[integration]
command = "my-app"
```

| Key | Default | Rules |
|---|---|---|
| `schema` | required | `1` |
| `app.id` | required | Reverse-DNS, at least 2 segments, at most 128 characters. Each segment starts with an ASCII letter or digit, then letters, digits, `_`, `-` |
| `app.name` | required | Not blank, at most 128 bytes, no control characters |
| `app.version` | required | At most 64 of `A-Z a-z 0-9 . _ + -`; no leading `.`, no `..`; not `current`, `previous` or `state.toml`. Not required to be semver |
| `app.summary` | none | At most 512 bytes, no control characters |
| `app.icon` | none | Path under `assets/` that exists in the bundle |
| `runtime.world` | `"desktop-with-workers"` | Or `"desktop"`. Must match what the component exports |
| `runtime.min_host` | none | `MAJOR.MINOR.PATCH`, not newer than the host (`0.1.0`) |
| `runtime.worker_memory_mib` | `128` | `16` to `512` |
| `integration.command` | none | Launcher name in `~/.local/bin`: at most 64 of `a-z 0-9 . _ -`, starting with a letter or digit, no `..`, no trailing `.`, not a Windows device name (`con`, `com1.tool`) |
| `integration.categories` | `[]` | Desktop menu categories: ASCII letters, digits, `-`; at most 64 characters |
| `integration.mime_types` | `[]` | `type/subtype`; written to the `.desktop` file |
| `integration.extensions` | `[]` | No leading dot, at most 32 characters. Validated, but not used on Linux: file associations come from `mime_types` |
| `capabilities.profile` | `"scoped"` | `"scoped"`, `"strict"` or `"host"`; see the README's threat model |
| `capabilities.gpu` | `true` | `false` is rejected |
| `capabilities.network` | `"none"` | The only accepted value |
| `capabilities.clipboard` | `true` | `false` makes clipboard requests fail |
| `capabilities.workers` | `true` | `false` makes `worker::spawn` fail |

Request the least you need: the user sees these before installing, and changing them prompts again
on update.

Bundle limits: 128 MiB compressed, 256 MiB unpacked, 128 MiB per file, 1 MiB manifest, 2048
entries. Only `manifest.toml`, `app.wasm`, `assets/**` and `app.zsig` (the signature, written by
`zenith pack`) are allowed. Links, device nodes and precompiled `.cwasm` files are rejected.

## 10. Sign, publish, update

Create a key once:

```sh
zenith keygen --secret ~/keys/my-app.zkey --pub ~/keys/my-app.zpub
```

It asks for a passphrase; an empty one leaves the key unencrypted (`--no-password` skips the
question, for CI). Without paths, the files go to `~/.local/share/zenith/keys/publisher.{zkey,zpub}`.

**Back up the secret key.** Installed copies are pinned to it. If you lose it, or someone else gets
it, every user must accept a new key with `--trust-new-key`. There is no revocation.

```sh
zenith pack . --wasm target/wasm32-wasip3/release/my_app.wasm \
    -o my-app-0.1.0.zenith --sign-key ~/keys/my-app.zkey
zenith inspect my-app-0.1.0.zenith
```

`pack` takes `manifest.toml` and, if present, `assets/` from the given directory. The signature and
your public key go into the bundle as `app.zsig`.

To publish, host the `.zenith` file anywhere; there is no registry. Publish `my-app.zpub` somewhere
independent of the download, so that a first install can check it with
`zenith install my-app-0.1.0.zenith --pubkey my-app.zpub`. You can also publish the key ID, for users
to compare with the one Zenith shows: the key's full BLAKE3 fingerprint, 64 hex digits.

To release an update, raise `app.version`, pack with the same key, and have users run
`zenith update <bundle>`. Zenith does not look for updates and does not compare versions: an older
bundle signed with the same key also installs. `zenith rollback <app-id>` returns to the previously
installed version.

## 11. Test

`ZENITH_KEYRING=off` keeps these runs out of your OS keyring. It uses a separate key file, so
rebuild a `.cwasm` if you switch modes.

```sh
export ZENITH_KEYRING=off
zenith-compile target/wasm32-wasip3/release/my_app.wasm -o my-app.cwasm
zenith-host --check-only my-app.cwasm            # links, exports have the right types
zenith-host --headless my-app.cwasm              # no window; GPU calls go to a no-op backend
zenith-host my-app.cwasm -- some-file.bin        # window; arguments after -- go to the app
zenith-host my-app.cwasm --idle-test-ms 3000     # fails if the idle app uses 0.5% CPU or more
```

`ZENITH_STARTUP_TRACE=1` prints a monotonic timestamp for each startup phase to stderr.
