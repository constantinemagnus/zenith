# Zenith

Shipping a desktop app shouldn't mean maintaining a `.deb`, `.rpm`, AppImage, `.dmg`, and `.exe` just to run the same program on three operating systems.

Every option we have right now sucks in its own way:

- Native packaging means fighting CI runners, glibc floors, signing hoops, and a pile of distro formats forever.
- Electron bundles an entire browser, so even a basic utility turns into a 100+ MB download eating RAM for no good reason. Tauri skips bundling Chromium, but you still get stuck dealing with three different OS WebViews and per-OS builds.
- Flatpak drags in hundreds of megabytes of runtimes and locks apps behind portals that break basic stuff like opening a file from your terminal. AppImage avoids some of that on Linux, then you still have to rebuild everything for macOS and Windows anyway.

Zenith tries a simpler route. You compile an app once into a single `.zenith` file. The user installs Zenith once on their machine. When they install an app, Zenith compiles it into native code for their CPU on the spot.

- **One file, actually small.** My [candela](https://github.com/constantinemagnus/candela) image viewer port ships as a **3.1 MiB** `.zenith` file instead of a 24 MiB native binary, runs straight on the GPU at your display's native refresh rate (`~0.2 ms` draw CPU per frame), and sits near zero CPU when idle.
- **No browser inside.** Apps draw directly with Vulkan, Metal, or DirectX 12, use your system fonts, clipboard, and file dialogs, and work normally from both your launcher and your terminal.
- **Sane defaults without the portal circus.** By default, an app can only read files you actually open (plus the other files directly in that folder, not its subfolders), has **no network access**, and is checked with Ed25519 signatures. No endless permission prompts.

## How it compares

| | Native installers | Electron | Flatpak | Zenith |
| :--- | :--- | :--- | :--- | :--- |
| **Build once, run everywhere?** | No (per OS/distro) | No (per OS/arch) | Linux only | **Yes (one `.zenith` file)** |
| **App download** | ~10–30 MiB | ~80–200 MiB | App + huge runtimes | **~1–5 MiB** |
| **Overhead** | Low | High (browser per app) | Low–Medium | **Low (no browser, ~17 MiB shared host)** |
| **Terminal and file paths** | Normal | Normal | Portal friction | **Normal** |
| **File and network access** | Wide open | Wide open | Heavy sandbox | **Opened files only, offline** |

Under the hood, apps are WebAssembly components (`wasm32-wasip3`, world `zenith:desktop@0.1.0`) compiled locally to native machine code at install time with Wasmtime + Cranelift and rendered through WebGPU/`wgpu`. At run time, `zenith-host` runs one app per process with no compiler linked in.

## Status and limits

Zenith is pre-1.0. The `zenith:desktop@0.1.0` interface will change before it stabilizes.

| Platform | Implemented | Tested on real hardware |
| :--- | :--- | :--- |
| **Linux x86-64** | Yes | **Yes** (Wayland + Vulkan) |
| **macOS arm64** | Yes (`.app` bundles, Keychain) | **No** (no Finder open-file yet) |
| **Windows x86-64** | Yes (Start Menu, Credential Manager) | **No** |

CI builds all three targets and runs a Linux-packed bundle headlessly on each. See [docs/platform-packaging.md](docs/platform-packaging.md) for OS paths and signing details, and [KNOWN_ISSUES.md](KNOWN_ISSUES.md) for current bugs (notably, drag-and-drop does not work on native Wayland yet).

A few things Zenith is **not**:

- **Not a browser.** No HTML, CSS, JavaScript, or DOM. Apps render their own pixels via WebGPU.
- **Not a 0-day sandbox.** `zenith-host` runs as an ordinary user process with no seccomp, Landlock, or OS namespace layer behind Wasmtime. An escape bug in Wasmtime, `wgpu`, or your GPU driver gets your user's permissions.
- **Not magic around Linux glibc.** Like any native Linux binary, `zenith-host` requires the glibc version of the machine that built it (at most 2.39 on CI's `ubuntu-24.04` runner, 2.34 on Ubuntu 22.04, 2.44 on Arch). Build on the oldest distro you want to support.

## Quickstart

Requires Rust via `rustup` (tested with 1.100.1), a Vulkan driver, and `~/.local/bin` in `PATH`.

```sh
# Build Zenith and an example app
rustup target add wasm32-wasip3
./scripts/build-release.sh
export PATH="$PWD/target/release:$PATH"
(cd examples/hud-demo &&
    RUSTFLAGS="-C target-feature=+simd128" cargo build --release --target wasm32-wasip3)

# Describe it
mkdir -p /tmp/hud-demo && cd /tmp/hud-demo
cp "$OLDPWD/examples/hud-demo/target/wasm32-wasip3/release/hud_demo.wasm" app.wasm
cat > manifest.toml <<'EOF'
schema = 1

[app]
id = "dev.zenith.hud-demo"
name = "HUD demo"
version = "0.1.0"

[runtime]
world = "desktop"

[integration]
command = "hud-demo"
EOF

# Sign, pack, install, run
zenith keygen --secret demo.zkey --pub demo.zpub
zenith pack . -o hud-demo.zenith --sign-key demo.zkey
zenith install hud-demo.zenith --pubkey demo.zpub
zenith run dev.zenith.hud-demo      # or: hud-demo
zenith uninstall dev.zenith.hud-demo --purge
```

Use `./scripts/build-release.sh` instead of a plain workspace build—building all crates at once unifies Cargo features and pulls Cranelift into `zenith-host` (~27 MiB stripped instead of ~17 MiB).

On Linux, `zenith install` writes to `~/.local/share/zenith`, `~/.cache/zenith`, and `~/.local/bin`, plus desktop entries and icons. Other commands: `zenith inspect`, `update`, `list`, and `rollback`.

## Permissions and security

Every bundle declares a filesystem profile in its manifest, shown before install:

| Capability | `scoped` (default) | `strict` | `host` |
| :--- | :--- | :--- | :--- |
| Read files you open (CLI, picker, drop) | Yes | Yes | Yes |
| Read other files directly in that file's folder | Yes | No | Yes |
| Read files in its subfolders | No | No | Yes |
| Write into that folder | No | No | Yes |
| Open or replace arbitrary paths | No | No | Yes (your user's rights) |

Across all profiles:

- **Offline and isolated from your shell.** No network sockets, no DNS, no spawning processes, and no environment variables. Apps can never touch Zenith's own data or cache directories (so opening a file directly inside `$HOME` does not grant access to `$HOME`). The clipboard works only while the app's window has keyboard focus, and not at all if the manifest sets `clipboard = false`. Memory is capped (256 MiB UI, 128–512 MiB per worker), though CPU and GPU time are not.
- **Signed bundles.** Packages carry an Ed25519 signature in Zenith's own `.zsig` format, which leaves room for other algorithms later. Trust is on first use: `zenith install` rejects unsigned bundles unless `--unsigned` is passed and pins the signer, and `zenith update` rejects any other signer unless `--trust-new-key` is passed.
- **Authenticated native cache.** Locally compiled `.cwasm` files are verified with HMAC-SHA256 before loading, using a per-user key stored in your OS keyring (with a `0600` file fallback if no keyring is available).

This stops nosy apps and catches tampered bundles or caches, but it is not a boundary against another process already running as your user. See [docs/threat-model.md](docs/threat-model.md) for full details on keyring fallbacks, TOFU edge cases, and threat boundaries.

## Real-world numbers: Candela port

To test Zenith on something real, I ported my image viewer [candela](https://github.com/constantinemagnus/candela) (frozen `v0.2.0` Wasm port at the [`zenith-v0.1.0-alpha` tag](https://github.com/constantinemagnus/candela/tree/zenith-v0.1.0-alpha)). The Zenith port shares the same decoders, though it currently has a simpler UI/renderer, decodes single-threaded in Wasm, outputs SDR only, and skips AVIF/HEIC/animation—so these numbers compare the port against native Candela, not an identical binary.

Measured on a Ryzen 5 5600X + RTX 3070 at 2560x1440 / 120 Hz on Wayland:

| Metric | Native Candela | `candela.zenith` |
| :--- | :--- | :--- |
| **Download size** | 24.0 MiB (plus shared codecs) | **3.1 MiB** (+ 17.34 MiB shared host) |
| **Warm startup, first frame (p50)** | 216 ms | **204.3 ms**[^warm] |
| **Frame pacing on 120 Hz display (p50 / p99)** | — | **8.33 / 8.58 ms** (~0.20 ms in `draw`) |
| **Prefetched next-image step (p50 / p95)** | — | **0.46 / 0.54 ms** |
| **Idle CPU (image open)** | 0.007% | **0.004%** |
| **Memory, resident / peak** | 280 / 280 MiB | **189 / 323 MiB** |

[^warm]: Measured in [#5](https://github.com/constantinemagnus/zenith/pull/5), which loads the compiled app while the window and GPU are set up (it was 220 ms at the original measurement). Native Candela took 218.6 ms in the same run; the 216 ms is from the original one, like the pacing, idle and memory numbers.

Where Zenith is currently slower is **CPU-bound image decoding**, because native Candela decodes across multiple threads while the Wasm guest decodes on one thread per image:

| Synthetic test image | Native (multi-threaded) | Zenith (single-threaded Wasm) | Ratio |
| :--- | :--- | :--- | :--- |
| `photo_4k.png` | 131.8 ms | 214.0 ms | 1.6x |
| `photo_4k.jpg` | 113.6 ms | 208.6 ms | 1.8x |
| `photo_2k.jxl` | 52.0 ms | 198.1 ms | 3.8x |
| `photo_4k.jxl` | 118.3 ms | 647.2 ms | 5.5x |
| `hdr_2k.exr` | 47.0 ms | 78.5 ms | 1.7x |
| `hdr_4k.exr` | 121.9 ms | 272.1 ms | 2.2x |

Full methodology, cold-cache startup breakdowns, `.cwasm` load timings, commit hashes, and reproduction commands live in [docs/benchmarks.md](docs/benchmarks.md).

## Findings & Limitations

Zenith `v0.1.0-alpha` is a completed systems engineering study testing how far a compiler-free WASI 0.3 + WebGPU desktop runtime can be pushed before hitting fundamental platform ceilings.

### What Worked

* **Native-speed GPU launch and frame pacing:** Overlapping authenticated `.cwasm` loading with window and GPU initialization achieves a `204.3 ms` warm first frame (matching native controls) with `~0.2 ms` draw CPU per frame—scaling cleanly to native display refresh rates—from a `3.1 MiB` portable bundle (`candela`) on a `17.34 MiB` stripped host.
* **Zero-copy host data pipelines:** Passing opaque `HostBlob` handles across `host-fs`, `worker`, and `wasi:webgpu` avoids redundant copies through Wasm linear memory without `mmap`-ing mutable user files (`SIGBUS`).
* **Strict execution/trust separation:** Isolating Cranelift, algorithm-agile signing (`app.zsig`), `scrypt`, TOML parsing, and ratcheting TOFU state completely outside `zenith-host`—enforced by CI dependency checks—keeps the execution binary small and auditable.
* **Intent-scoped capabilities:** CLI arguments and drag-and-drop mint non-recursive `scoped` sibling access with zero portal overhead (alongside native OS file pickers) and focus-gated clipboard access, avoiding broad filesystem grants.

### Structural Limitations & Honest Conclusions

* **CPU compute and threading ceiling:** Fixed 128-bit Wasm SIMD, Cranelift codegen, and single-threaded Component Model execution remain `1.6–5.5×` slower on CPU-bound workloads (such as cold 4K JXL/EXR decoding) than native multi-core Rust (`rayon` + AVX2/AVX-512).
* **Not an OS kernel sandbox:** Wasmtime isolation and `ResourceLimiter` enforce deterministic capability and memory boundaries, not kernel containment. `wgpu-core`, `naga`, Vulkan/Metal/DX12 drivers, and AOT code run in a normal user process; defending against runtime or driver 0-days requires OS containment (Landlock/seccomp, Seatbelt, AppContainer) behind `zenith-host`.
* **Narrow desktop surface:** Zenith omits AccessKit accessibility trees, audio/video/camera APIs, native menu bars, system trays, and Wayland native drag-and-drop (`winit 0.30`). Wrapping the full 3-OS desktop surface would recreate the exact complexity and bloat Zenith set out to avoid.
* **Upstream RC instability:** `wasi:webgpu` is an upstream Phase 2 release candidate (`0.3.0-rc.2`) and is not ABI-stable across releases.
* **Why user-installed runtimes lose in practice:** Native Rust GUI toolkits already eliminate Electron's memory and startup bloat without forcing end users to install a third-party runtime or cutting developers off from OS threads and C/C++ libraries—while browsers own zero-install cross-OS sandboxing (and iOS blocks local `mmap(PROT_EXEC)` AOT outright). As a result, this architecture makes far more sense as an **embeddable GPU/compute plugin engine** inside native applications than as a user-installed universal app platform.

## Development

```sh
cargo test --workspace
./scripts/check-invariants.sh
```

Design decisions are in [docs/decisions.md](docs/decisions.md).

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in Zenith by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.
