# Zenith Benchmarks: Native Candela vs. candela.zenith

[candela](https://github.com/constantinemagnus/candela) is an image viewer. Its Zenith port shares
the decoders but has a simpler interface and renderer, decodes on one thread per image, shows only
SDR output, and lacks AVIF, HEIC and animation. These tables compare two apps, not only two runtimes.

The numbers come from two builds of the Zenith port:

| Candela guest | Sections | How measured |
|---|---|---|
| `e180693` (M6b) | [Startup](#startup), [Frame pacing and idle](#frame-pacing-and-idle) | `scripts/bench-startup.py`, as described below |
| `b9ef6bd` (M4.6, newer) | [Size](#size), [Prefetched scrubbing](#prefetched-scrubbing), [Decode](#decode) | results of the M4.6 candela work; raw samples are not in this repository |

`b9ef6bd` decodes PNG much faster, so the *image on screen* startup times below, which open a PNG, do
not apply to it. The startup table has not been measured again in full, but the warm first frame has:
see [the note below it](#startup).

**M6b setup:** Ryzen 5 5600X, RTX 3070 (driver 620.85.02), 2560x1440 at 120 Hz, Wayland. Native is the
packaged `/usr/bin/candela` 0.2.0 (`74aea7a`). Measured on 2026-12-22 with
the M6b tree (on top of `efd3047`) and the candela guest at `e180693`. The machine was a desktop in
use, with a load average of 2.6 to 3.4, above the 2 that the script asks for; no launch failed.

## Startup

Measured with the candela guest at `e180693` (M6b).

Milliseconds from process spawn, opening a 4K PNG. n = 50 warm, 30 evicted, 100 for
`m2a-smoke`.

| | Native p50 / p95 / p99 | Zenith p50 / p95 / p99 | Zenith target |
|---|---|---|---|
| Warm, first frame | 216 / 229 / 232 | 220 / 234 / 238 | |
| Warm, image on screen | 243 / 258 / 258 | 783 / 802 / 815 | < 100, **missed** |
| Files evicted, first frame | 345 / 367 / 372 | 306 / 324 / 324 | |
| Files evicted, image on screen | 381 / 402 / 404 | 915 / 932 / 935 | < 300, **missed** |
| Component load + instantiation, warm | – | 28.3 / 36.3 / 39.2 | < 5, **missed** |
| `m2a-smoke` headless, spawn to exit | – | 47.5 / 50.8 / 51.7 | < 20, **missed** |

**Since then:** [#5](https://github.com/constantinemagnus/zenith/pull/5) loads the `.cwasm` while the
window and GPU are set up. On the same machine, the warm first frame p50 is now **204.3 ms**, against
227 ms for `main` just before it and 218.6 ms for native in the same run (n = 15 warm launches). The
table above and the breakdown below are still the M6b measurements.

Zenith misses all four targets. Where the time goes (p50):

- *Image on screen*: 543 ms is the wait for the worker that decodes the PNG. Creating the window and
  GPU device takes about 152 ms, more than the 100 ms target by itself.
- *Component load*: 17.5 ms authenticates and hashes the 19.5 MiB `.cwasm`, and 7.5 ms deserializes it.
- `m2a-smoke`: the component is running 4.9 ms after spawn. The other 41 ms is the app's own `init`.

How to read the table:

- *First frame* is the first buffer committed to the compositor, and may not show the image yet.
  *Image on screen* is the first commit after the decoded image is on the GPU. Both are read from
  the app's own libwayland log, which itself adds about 20 ms to both apps. Compositor and display
  latency are not included.
- *Files evicted* means that the app's own files were dropped from the page cache and the GPU shader
  cache was deleted. Shared libraries and the GPU driver stayed in memory, so this is **not** a
  start after a reboot.
- *Component load* includes authenticating and hashing the `.cwasm`.
- These runs use `ZENITH_KEYRING=off`, so they exclude the keyring lookup. That was measured
  separately at 0.9 ms p50 and 1.1 ms p95, and it overlaps reading and hashing the `.cwasm`.

## Frame pacing and idle

Measured with the candela guest at `e180693` (M6b).

| | Native | Zenith |
|---|---|---|
| Frame interval during animated pan and zoom, p50 / p95 / p99 (ms) | not measured | 8.33 / 8.45 / 8.58 |
| Time spent in the app's `draw`, p50 / p95 / p99 (ms) | not measured | 0.20 / 0.29 / 0.33 |
| Idle CPU with an image open (% of one core) | 0.007 | 0.004 |
| Memory with an image open, resident / peak (MiB) | 280 / 280 | 189 / 323 |

Medians of 3 runs (1200 frames each for pacing). At 120 Hz a frame is 8.33 ms. Native candela has no scripted animation to measure.

## Size

| | MiB | Measured at |
|---|---|---|
| `candela.zenith`, the download | 3.11 | `b9ef6bd` (M4.6) |
| Cached `.cwasm`, trimmed (no debug metadata) | 19.74 | `b9ef6bd` (M4.6) |
| UI guest memory, flat | 7.06 | `b9ef6bd` (M4.6) |
| Native binary (its shared codec libraries are not counted) | 24.0 | M6b |
| `zenith-host`, stripped, shared by all apps | 17.34 | `v0.1.0-alpha` (17.3 at M6b) |

## Prefetched scrubbing

Measured with the candela guest at `b9ef6bd` (M4.6), which decodes the neighbors of the current image
in advance. This is the time from a step to the next image being in place, once prefetching has
settled.

| | Zenith |
|---|---|
| Step to a prefetched image, p50 / p95 (ms) | 0.46 / 0.54 |
| Idle CPU (%) | 0.13 |

The idle figure is higher than the 0.004% measured at `e180693`. It comes from a different build and a
separate measurement, so the two should not be compared directly.

## Decode

Milliseconds, with the candela guest at `b9ef6bd` (M4.6). Native decodes on multiple threads.

| | Native, multi-threaded | Zenith | Zenith / native |
|---|---|---|---|
| `photo_4k.png` | 131.8 | 214.0 | 1.6x |
| `photo_4k.jpg` | 113.6 | 208.6 | 1.8x |
| `photo_2k.jxl` | 52.0 | 198.1 | 3.8x |
| `photo_4k.jxl` | 118.3 | 647.2 | 5.5x |
| `hdr_2k.exr` | 47.0[^exr] | 78.5 | 1.7x |
| `hdr_4k.exr` | 121.9[^exr] | 272.1 | 2.2x |

[^exr]: Native EXR numbers are from Candela's direct-HALF EXR optimization (`perf/direct-half-exr`,
    12 cores, 7-iteration `decode_file` median; down from `83.3 ms` / `283.2 ms` on `main` `7f90ac0`,
    and `15.6 ms` / `88.6 ms` for `decode_memory` without file I/O). The spans still differ slightly:
    Zenith's fast path uploads half-float pixels directly and runs `pipeline::finalize` on the GPU,
    while native `decode_file` also builds the CPU coarse preview, histogram, and peak metadata.

All images are synthetic test patterns.

## Reproduce

```sh
scripts/bench-startup.py startup     # startup and glibc
scripts/bench-startup.py compare     # size, frame pacing, idle, decode
```

These measure whichever candela guest you have built, and do not cover prefetched scrubbing or
`photo_2k.jxl`. Both need a Wayland session and an idle machine, and open many windows. `--help` has
the exact definitions.
