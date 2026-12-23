#!/usr/bin/env python3
"""Startup and native-vs-Zenith benchmarks for candela on a live Wayland session.

  scripts/bench-startup.py startup     every startup number (sections A-E below)
  scripts/bench-startup.py compare     sizes, frame pacing, idle CPU, decode by format

Linux only; needs a Wayland session, a release build of Zenith, the candela guest
component and a native candela. `--quick` runs a few samples to check the harness.
Windows open on the live desktop. Only processes started here are signalled.

ISOLATION
  Everything runs under a work directory on a disk filesystem (default: a temporary
  directory in /var/tmp, `--work` to choose). Binaries and images are copied there. HOME points
  into it and XDG_{CONFIG,CACHE,DATA,STATE,BIN}_HOME are unset, so both apps share one private
  shader cache, and the launcher is <work>/home/.local/bin/candela, made by the real
  `zenith keygen/pack/install`. WAYLAND_DISPLAY and XDG_RUNTIME_DIR stay live.
  Every child runs with ZENITH_KEYRING=off, so these numbers exclude the OS keyring lookup.
  `--keyring private` includes it: the script re-runs itself under dbus-run-session with its own
  gnome-keyring-daemon, and refuses to continue on the bus it was started from. The user's real
  keyring is never used: an isolated HOME alone would not prevent that.

DEFINITIONS (t0 = clock read immediately before spawn)
  first frame     first wl_surface.commit that carries a buffer on the toplevel surface.
                  Either app may still show no image in it.
  image frame     "first useful frame": first such commit after the app has set its window
                  title to the opened image, which both apps do when the decoded image is on the
                  GPU. A run counts only if the app also logged that it loaded the image.
  Both come from the client's own libwayland log (WAYLAND_DEBUG=1), stamped inside the client
  by libwayland, identically for the two apps. A commit is when the frame is handed to the
  compositor. Compositing, scan-out and any compositor animation come later and are not
  included.

  A  component load + instantiation: ZENITH_STARTUP_TRACE load-start -> instantiated (sidecar and
     HMAC check, .cwasm read and SHA-256, engine, deserialize, link, worker pool, instantiate).
     Deserialize + instantiate alone are listed as phases.
  B  warm: files in the page cache, GPU shader cache populated, new process each time.
  C  "app files evicted, shader cache cleared": before each run the app's own files are synced and
     dropped with posix_fadvise(DONTNEED), checked with fincore, and the private HOME's GPU
     shader cache is deleted. Shared libraries, the GPU driver, fonts and the kernel's metadata
     caches stay warm. This is NOT a post-reboot cold start.
  D  m2a-smoke headless, one frame: spawn -> process exit.
  E  highest GLIBC_* version zenith-host needs vs the installed glibc.
"""

import argparse
import datetime
import hashlib
import json
import os
import platform
import re
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
CANDELA = Path.home() / "projects/candela"
FIXTURES = Path("/tmp/candela-bench-fixtures")
APP_ID = "dev.candela.viewer"
FORMATS = ["photo_4k.png", "photo_4k.jpg", "photo_4k.jxl", "hdr_2k.exr", "hdr_4k.exr"]
XDG_HOMES = [f"XDG_{k}_HOME" for k in ("CONFIG", "CACHE", "DATA", "STATE", "BIN")]

MANIFEST = f"""schema = 1

[app]
id = "{APP_ID}"
name = "Candela"
version = "0.1.0"

[runtime]
world = "desktop-with-workers"
worker_memory_mib = 384

[integration]
command = "candela"

[capabilities]
profile = "scoped"
"""

TARGET_MS = {"A": 5, "B": 100, "C": 300, "D": 20}


def die(msg):
    sys.exit(f"bench-startup: {msg}")


def sh(cmd, **kw):
    r = subprocess.run([str(c) for c in cmd], capture_output=True, text=True, **kw)
    if r.returncode != 0:
        die(f"`{' '.join(map(str, cmd))}` failed ({r.returncode}):\n{r.stdout}{r.stderr}")
    return r.stdout


class LaunchFailed(Exception):
    pass


def try_sh(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True).stdout.strip()
    except OSError:
        return ""


def tail(text):
    lines = [x for x in text.splitlines() if not WL_STAMP.match(x)]
    return "\n".join(f"    {x}" for x in lines[-12:])


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def mono_ns():
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC)


def real_ns():
    return time.clock_gettime_ns(time.CLOCK_REALTIME)


# ---------------------------------------------------------------- statistics


def pct(values, q):
    """Nearest-rank percentile."""
    v = sorted(values)
    return v[min(len(v) - 1, max(0, -(-len(v) * q // 100) - 1))]


def summary(values):
    v = [x for x in values if x is not None]
    if not v:
        return None
    return {
        "n": len(v),
        "p50": pct(v, 50),
        "p95": pct(v, 95),
        "p99": pct(v, 99),
        "min": min(v),
        "max": max(v),
        "mean": statistics.fmean(v),
    }


def verdict(s, target):
    return ", ".join(f"{q} {'met' if s[q] < target else 'MISSED'}" for q in ("p50", "p95", "p99"))


def fmt(s, unit="ms"):
    if s is None:
        return "no samples"
    return (
        f"p50={s['p50']:8.2f}  p95={s['p95']:8.2f}  p99={s['p99']:8.2f}  "
        f"max={s['max']:8.2f} {unit}  (n={s['n']})"
    )


# --------------------------------------------------------------- environment


class Bench:
    def __init__(self, args):
        self.args = args
        if args.work:
            # Always a new subdirectory: files are overwritten and deleted below, so never
            # work directly in a directory that may hold someone else's files.
            parent = Path(args.work).resolve()
            parent.mkdir(parents=True, exist_ok=True)
            self.work = Path(tempfile.mkdtemp(prefix="zenith-bench-", dir=parent))
            print(f"work directory: {self.work}")
            self.owned = False
        else:
            # /var/tmp, not $TMPDIR: pages of a tmpfs cannot be evicted.
            self.work = Path(tempfile.mkdtemp(prefix="zenith-bench-", dir="/var/tmp"))
            self.owned = True
        self.home = self.work / "home"
        self.log_dir = self.work / "logs"
        self.bin = self.work / "bin"
        self.img = self.work / "images"
        for d in (self.home, self.log_dir, self.bin, self.img):
            d.mkdir(parents=True, exist_ok=True)
        fstype = try_sh(["stat", "-f", "-c", "%T", str(self.work)])
        if fstype in ("tmpfs", "ramfs"):
            die(f"work directory {self.work} is on {fstype}; its pages cannot be evicted")
        self.fstype = fstype

        self.env = dict(os.environ)
        for k in XDG_HOMES + ["RUST_LOG", "WAYLAND_DEBUG", "ZENITH_STARTUP_TRACE",
                              "ZENITH_HOST_BIN", "ZENITH_COMPILE_BIN"]:
            self.env.pop(k, None)
        # Both would move the driver's shader cache out of the private HOME.
        for k in ("__GL_SHADER_DISK_CACHE_PATH", "MESA_SHADER_CACHE_DIR"):
            self.env.pop(k, None)
        self.env["HOME"] = str(self.home)
        self.env["ZENITH_KEYRING"] = "off"
        self.keyring_daemon = None

        self.result = {"argv": sys.argv, "samples": {}, "summary": {}}

    def start_private_keyring(self):
        """Point children at a throwaway Secret Service. Only called on a private bus."""
        assert_private_bus()
        home = self.work / "keyring-home"
        run = self.work / "keyring-run"
        for d in (home, run):
            d.mkdir(mode=0o700)
        # Its control socket would otherwise land in the live XDG_RUNTIME_DIR.
        env = dict(self.env, HOME=str(home), XDG_RUNTIME_DIR=str(run))
        self.keyring_daemon = subprocess.Popen(
            ["gnome-keyring-daemon", "--foreground", "--unlock", "--components=secrets"],
            env=env, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.keyring_daemon.stdin.write(b"bench")
        self.keyring_daemon.stdin.close()
        for _ in range(100):
            owned = try_sh(["dbus-send", "--session", "--print-reply", "--dest=org.freedesktop.DBus", "/",
                            "org.freedesktop.DBus.NameHasOwner", "string:org.freedesktop.secrets"])
            if "boolean true" in owned:
                self.env["ZENITH_KEYRING"] = "auto"
                return
            time.sleep(0.05)
        die("the private gnome-keyring-daemon did not start")

    def close(self):
        if self.keyring_daemon:
            self.keyring_daemon.terminate()
            self.keyring_daemon.wait()
        if self.owned:
            shutil.rmtree(self.work, ignore_errors=True)

    def install(self):
        a = self.args
        src = Path(a.zenith_bin_dir)
        for name in ("zenith", "zenith-host", "zenith-compile"):
            if not (src / name).is_file():
                die(f"missing {src / name}; run `cargo build --release -p {'zenith-cli' if name == 'zenith' else name}` first")
            shutil.copy2(src / name, self.bin / name)
        for p in (a.native, a.guest_wasm, a.smoke_wasm):
            if not Path(p).is_file():
                die(f"missing {p}")
        # A copy: fincore cannot report on files the user cannot write.
        shutil.copy2(a.native, self.bin / "native-candela")
        shutil.copy2(a.guest_wasm, self.work / "candela.wasm")
        (self.work / "manifest.toml").write_text(MANIFEST)

        if a.keyring == "private":
            self.start_private_keyring()
        zenith = self.bin / "zenith"
        key, pub = self.work / "bench.zkey", self.work / "bench.zpub"
        bundle = self.work / "candela.zenith"
        sh([zenith, "keygen", "--no-password", "--force", "--secret", key, "--pub", pub], env=self.env)
        self.pack_log = sh(
            [zenith, "pack", "--manifest", self.work / "manifest.toml", "--wasm",
             self.work / "candela.wasm", "-o", bundle, "--sign-key", key, "--pub-key", pub],
            env=self.env,
        )
        sh([zenith, "install", bundle, "--yes", "--pubkey", pub], env=self.env)
        self.bundle = bundle
        self.launcher = self.home / ".local/bin/candela"
        if not self.launcher.is_file():
            die(f"zenith install did not create {self.launcher}")
        aot = self.home / ".cache/zenith/aot"
        cwasms = list(aot.glob("*.cwasm"))
        if len(cwasms) != 1:
            die(f"expected one .cwasm in {aot}, found {len(cwasms)}")
        self.cwasm = cwasms[0]
        in_file = (self.home / ".local/share/zenith/keys/cache.hmac").exists()
        if in_file != (a.keyring == "off"):
            die(f"--keyring {a.keyring}, but the HMAC key is {'' if in_file else 'not '}in a file")

    def image(self, name_or_path):
        src = Path(name_or_path)
        if not src.is_absolute():
            src = FIXTURES / src
        if not src.is_file():
            die(f"missing image {src}")
        # One directory per image, so neither app has neighbours to list or prefetch.
        dst = self.img / src.name.replace(".", "_") / src.name
        dst.parent.mkdir(exist_ok=True)
        shutil.copy2(src, dst)
        return dst

    def command(self, app, image):
        return [str(self.bin / "native-candela" if app == "native" else self.launcher), str(image)]

    # ------------------------------------------------------------ cold state

    def own_files(self, app, image):
        if app == "native":
            return [self.bin / "native-candela", image]
        files = [self.launcher, self.bin / "zenith-host", self.cwasm,
                 Path(f"{self.cwasm}.meta"), image]
        key = self.home / ".local/share/zenith/keys/cache.hmac"
        return files + ([key] if key.is_file() else [])

    def evict(self, files):
        """Drop `files` from the page cache; returns KiB still resident."""
        for f in files:
            fd = os.open(f, os.O_RDONLY)
            try:
                os.fsync(fd)
                os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
            finally:
                os.close(fd)
        out = sh(["fincore", "--bytes", "--noheadings", "--raw", "--output", "RES", *files])
        return sum(int(x) for x in out.split()) // 1024

    def shader_cache_dirs(self):
        cache = self.home / ".cache"
        dirs = [d for d in cache.iterdir() if d.name != "zenith"] if cache.is_dir() else []
        return dirs + [d for d in (self.home / ".nv",) if d.exists()]

    def shader_cache_kib(self):
        total = 0
        for d in self.shader_cache_dirs():
            for f in d.rglob("*") if d.is_dir() else [d]:
                if f.is_file():
                    total += f.stat().st_size
        return total // 1024

    def clear_shader_cache(self):
        for d in self.shader_cache_dirs():
            shutil.rmtree(d) if d.is_dir() else d.unlink()

    # -------------------------------------------------------- one GUI launch

    def launch(self, app, image, *, wayland_debug=True, trace=True, dwell=0.15, extra=(),
               until=None, timeout=20.0):
        """Start `app`, wait until its image frame (or `until(text)`), then SIGTERM it.

        Returns milliseconds from spawn, plus `text`, the merged stdout/stderr."""
        env = dict(self.env)
        if wayland_debug:
            env["WAYLAND_DEBUG"] = "1"
        if trace and app == "zenith":
            env["ZENITH_STARTUP_TRACE"] = "1"
        log = self.log_dir / f"{app}.log"
        cmd = self.command(app, image) + list(extra)
        with open(log, "wb") as out:
            t_real, t_mono = real_ns(), mono_ns()
            proc = subprocess.Popen(cmd, env=env, cwd=self.work, stdin=subprocess.DEVNULL,
                                    stdout=out, stderr=subprocess.STDOUT)
        parsed, text = {}, ""
        try:
            deadline = time.monotonic() + timeout
            while True:
                time.sleep(0.02)
                text = log.read_text(errors="replace")
                parsed = parse_log(app, text, image.name, t_real, t_mono)
                if until(text) if until else (
                    parsed["loaded"] and (parsed["image_frame"] or not wayland_debug)
                    and (app == "native" or not trace or "worker-result-presented" in parsed["phases"])
                ):
                    break
                if proc.poll() is not None:
                    raise LaunchFailed(f"{app} exited early ({proc.returncode})\n{tail(text)}")
                if time.monotonic() > deadline:
                    raise LaunchFailed(f"{app} did not finish within {timeout:g} s\n{tail(text)}")
            time.sleep(dwell)
            parsed["pid_stats"] = self.on_settled(proc.pid) if self.on_settled else None
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
                try:
                    proc.wait(3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
        parsed["text"] = log.read_text(errors="replace")
        return parsed

    on_settled = None

    # ------------------------------------------------------------- metadata

    def metadata(self):
        a = self.args

        def rev(path):
            r = try_sh(["git", "-C", str(path), "rev-parse", "--short=12", "HEAD"])
            dirty = try_sh(["git", "-C", str(path), "status", "--porcelain"])
            return f"{r}{'+dirty' if dirty else ''}"

        cpu = re.search(r"model name\s*:\s*(.+)", Path("/proc/cpuinfo").read_text())
        governor = Path("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
        files = {
            "zenith-host": self.bin / "zenith-host",
            "zenith": self.bin / "zenith",
            "zenith-compile": self.bin / "zenith-compile",
            "native-candela": self.bin / "native-candela",
            "guest component": self.work / "candela.wasm",
        }
        origin = {
            "native-candela": a.native,
            "guest component": a.guest_wasm,
        }
        return {
            "date": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
            "loadavg_start": os.getloadavg(),
            "kernel": platform.release(),
            "cpu": cpu.group(1) if cpu else "?",
            "governor": governor.read_text().strip() if governor.is_file() else "?",
            "gpu": try_sh(["nvidia-smi", "--query-gpu=name,driver_version", "--format=csv,noheader"]),
            "desktop": os.environ.get("XDG_CURRENT_DESKTOP", "?"),
            "output": wayland_outputs(),
            "glibc": platform.libc_ver()[1],
            "native_package": try_sh(["pacman", "-Qo", str(a.native)]),
            "git": {"zenith": rev(REPO), "candela": rev(CANDELA)},
            "work": f"{self.work} ({self.fstype})",
            "keyring": a.keyring,
            "files": {
                k: {"from": str(origin.get(k, Path(a.zenith_bin_dir) / p.name)),
                    "bytes": p.stat().st_size, "sha256": sha256(p)}
                for k, p in files.items()
            },
        }


OUTER_BUS = "ZENITH_BENCH_OUTER_BUS"


def assert_private_bus():
    outer, bus = os.environ.get(OUTER_BUS), os.environ.get("DBUS_SESSION_BUS_ADDRESS")
    if outer is None or not bus or bus == outer:
        die("refusing to enable the keyring on the session bus this was started from")


def enter_private_bus():
    if OUTER_BUS in os.environ:
        return
    for tool in ("dbus-run-session", "gnome-keyring-daemon", "dbus-send"):
        if not shutil.which(tool):
            die(f"--keyring private needs {tool}")
    os.environ[OUTER_BUS] = os.environ.get("DBUS_SESSION_BUS_ADDRESS", "")
    os.execvp("dbus-run-session",
              ["dbus-run-session", "--", sys.executable, os.path.abspath(__file__), *sys.argv[1:]])


def wayland_outputs():
    """Current mode of each output, from wayland-info."""
    out, modes = try_sh(["wayland-info"]), []
    for block in re.split(r"(?=interface: ')", out):
        if block.startswith("interface: 'wl_output'"):
            name = re.search(r"^\s+name: (\S+)\s*$", block, re.M)
            mode = re.search(r"width: (\d+) px, height: (\d+) px, refresh: ([\d.]+) Hz,\s*\n\s*flags:.*current",
                             block)
            if mode:
                modes.append(f"{name.group(1) if name else '?'} {mode[1]}x{mode[2]}@{mode[3]}")
    return modes


# ------------------------------------------------------------- log parsing

# libwayland >= 1.25 stamps local wall-clock time of day in UTC; older versions print
# CLOCK_REALTIME microseconds modulo 2^32 as `[ms.us]`.
WL_STAMP = re.compile(r"^\[(?:(\d\d):(\d\d):(\d\d)\.(\d{6})|\s*(\d+)\.(\d{3}))\]\s+(?:\{[^}]*\}\s+)?(.*)$")
DAY_US = 86_400_000_000


def wl_since(match, t_real_ns):
    """Milliseconds between the spawn time and a libwayland stamp."""
    t0_us = t_real_ns / 1000
    if match[1]:
        us = (int(match[1]) * 3600 + int(match[2]) * 60 + int(match[3])) * 1_000_000 + int(match[4])
        wrap = DAY_US
    else:
        us, wrap = int(match[5]) * 1000 + int(match[6]), 1 << 32
    delta = (us - t0_us) % wrap
    return (delta - wrap if delta > wrap / 2 else delta) / 1000


MARKER = re.compile(r"zenith-startup: (\d+) ([a-z-]+)\n")


def parse_log(app, text, image_name, t_real, t_mono):
    r = {"first_frame": None, "image_frame": None, "loaded": None, "phases": {}}
    surface, attached, titled = None, False, False
    # zenith-host marks some phases from a background thread, so with WAYLAND_DEBUG=1 a marker can
    # land inside a Wayland message. Take the markers out first; that also restores the message.
    for ns, phase in MARKER.findall(text):
        r["phases"][phase] = (int(ns) - t_mono) / 1e6
    text = MARKER.sub("", text)
    for line in text.splitlines():
        m = WL_STAMP.match(line)
        if m:
            msg = m[7]
            if not msg.startswith("->"):
                continue
            if surface is None:
                g = re.search(r"\.get_xdg_surface\(new id xdg_surface#\d+, (wl_surface#\d+)\)", msg)
                surface = g[1] if g else None
            elif f" {surface}.attach(" in msg:
                attached = "attach(nil" not in msg
            elif f" {surface}.commit()" in msg and attached:
                attached = False
                t = wl_since(m, t_real)
                r["first_frame"] = r["first_frame"] or t
                if titled:
                    r["image_frame"] = r["image_frame"] or t
            elif ".set_title(" in msg:
                # native: "Candela - Opening x.png…" while loading, "Candela - x.png - WxH" after.
                titled = image_name in msg and "Opening" not in msg
        elif app == "native" and "image opening completed" in line:
            stamp = datetime.datetime.fromisoformat(line.split()[0].replace("Z", "+00:00"))
            r["loaded"] = stamp.timestamp() * 1e3 - t_real / 1e6
        elif app == "zenith" and f"[candela-zenith] LOADED {image_name}:" in line:
            r["loaded"] = True
    return r


# ---------------------------------------------------------------- sections

PHASE_ORDER = [
    "main-entry", "window-created", "gpu-ready", "load-start", "meta-verified", "engine-built",
    "component-deserialized", "linked", "instantiated", "init-done", "first-present",
    "worker-result-delivered", "worker-result-presented",
]


def keep(sample):
    return {k: v for k, v in sample.items() if k in ("first_frame", "image_frame", "loaded", "phases")}


def gui_series(b, label, runs, image, cold):
    """Interleaved native/zenith launches; returns {app: [sample]}."""
    out = {"native": [], "zenith": []}
    apps = ["native", "zenith"]
    failures = b.result.setdefault("failed_launches", [])
    for i in range(runs):
        for app in apps if i % 2 == 0 else reversed(apps):
            resident = None
            if cold:
                b.clear_shader_cache()
                resident = b.evict(b.own_files(app, image))
            try:
                s = keep(b.launch(app, image))
            except LaunchFailed as e:
                # Reported, never silently retried. A window the compositor does not show stalls.
                failures.append(f"{label} {i + 1} {e}")
                print(f"\n  FAILED LAUNCH, no sample: {e}", file=sys.stderr)
                if len(failures) > 3:
                    raise
                continue
            if resident is not None:
                s["resident_kib_before"] = resident
            out[app].append(s)
        print(f"\r  {label}: {i + 1}/{runs}", end="", file=sys.stderr, flush=True)
        time.sleep(b.args.pause)
    print(file=sys.stderr)
    return out


def warm_up(b, image):
    # The longer dwell lets the driver finish writing its shader cache.
    for app in ("native", "zenith"):
        for _ in range(b.args.warmups):
            b.launch(app, image, dwell=1.0)
    kib = b.shader_cache_kib()
    if kib == 0:
        print("  WARNING: the private shader cache is empty after warm-up", file=sys.stderr)
    return kib


def report_gui(b, key, title, data, target):
    print(f"\n{key}. {title}")
    for metric, name in (("first_frame", "first frame"), ("image_frame", "image frame")):
        for app in ("native", "zenith"):
            s = summary([x[metric] for x in data[app]])
            b.result["summary"][f"{key}.{app}.{metric}"] = s
            print(f"  {name:12} {app:7} {fmt(s)}")
    s = b.result["summary"][f"{key}.zenith.image_frame"]
    print(f"  target <{target} ms, zenith image frame: {verdict(s, target)}")


def section_component(b, data):
    phases = [s["phases"] for s in data["zenith"]]
    load = summary([p["instantiated"] - p["load-start"] for p in phases])
    b.result["summary"]["A.load_to_instantiated"] = load
    print("\nA. Cached component load + instantiation (load-start -> instantiated, warm runs)")
    print("  " + ("excludes the OS keyring lookup" if b.args.keyring == "off" else
                  "includes only what is left of the OS keyring lookup, which starts before load-start"))
    print(f"  total                                {fmt(load)}")
    print(f"  target <{TARGET_MS['A']} ms: {verdict(load, TARGET_MS['A'])}")
    print("  each phase, from the one before it (zenith, warm):")
    prev = None
    for name in PHASE_ORDER:
        vals = [p[name] - (p[prev] if prev else 0.0) for p in phases if name in p]
        s = summary(vals)
        b.result["summary"][f"phase.{name}"] = s
        print(f"    {name:34} {fmt(s)}")
        prev = name


def section_perturbation(b, image, runs):
    """How much WAYLAND_DEBUG itself costs, from each app's own end marker."""
    data = {}
    for i in range(runs):
        for debug in (True, False) if i % 2 == 0 else (False, True):
            for app in ("native", "zenith"):
                s = b.launch(app, image, wayland_debug=debug)
                end = s["loaded"] if app == "native" else s["phases"]["worker-result-presented"]
                data.setdefault(f"{app}.{'debug' if debug else 'plain'}", []).append(end)
    b.result["samples"]["perturbation"] = data
    print("\nCost of WAYLAND_DEBUG=1 (spawn -> the app's own image-presented marker, warm)")
    for app in ("native", "zenith"):
        on, off = summary(data[f"{app}.debug"]), summary(data[f"{app}.plain"])
        b.result["summary"][f"perturbation.{app}"] = {"debug": on, "plain": off}
        print(f"  {app:7} p50 with={on['p50']:.2f} without={off['p50']:.2f} "
              f"difference={on['p50'] - off['p50']:+.2f} ms (n={on['n']} each)")


def section_smoke(b, runs):
    wasm, cwasm = b.work / "m2a_smoke.wasm", b.work / "m2a_smoke.cwasm"
    shutil.copy2(b.args.smoke_wasm, wasm)
    sh([b.bin / "zenith-compile", wasm, "-o", cwasm], env=b.env)
    env = dict(b.env, ZENITH_STARTUP_TRACE="1")
    cmd = [str(b.bin / "zenith-host"), "--headless", "--mock-clipboard", "--max-frames", "1", str(cwasm)]
    exits, frames, phases = [], [], []
    for i in range(runs + 3):
        t0 = mono_ns()
        r = subprocess.run(cmd, env=env, cwd=b.work, capture_output=True, text=True)
        t1 = mono_ns()
        if r.returncode != 0:
            die(f"m2a-smoke failed ({r.returncode}):\n{r.stdout}{r.stderr}")
        m = re.search(r"zenith-startup: (\d+) first-present", r.stderr)
        if not m:
            die("m2a-smoke presented no frame")
        if i >= 3:
            exits.append((t1 - t0) / 1e6)
            frames.append((int(m[1]) - t0) / 1e6)
            phases.append(parse_log("zenith", r.stderr, "", 0, t0)["phases"])
    b.result["samples"]["D"] = {"exit": exits, "first_present": frames, "phases": phases}
    s, f = summary(exits), summary(frames)
    b.result["summary"]["D.exit"], b.result["summary"]["D.first_present"] = s, f
    print("\nD. m2a-smoke --headless --max-frames 1 (warm)")
    print(f"  spawn -> first (noop) present  {fmt(f)}")
    print(f"  spawn -> process exit          {fmt(s)}")
    print("  p50 since spawn: " + ", ".join(
        f"{n} {summary([p[n] for p in phases])['p50']:.1f}" for n in PHASE_ORDER if n in phases[0]))
    print(f"  target <{TARGET_MS['D']} ms, exit: {verdict(s, TARGET_MS['D'])}")


def glibc_floor(path):
    versions = re.findall(r"GLIBC_(\d+(?:\.\d+)+)", sh(["objdump", "-T", path]))
    return max(versions, key=lambda v: tuple(map(int, v.split("."))), default="none")


def section_glibc(b):
    installed = sh(["ldd", "--version"]).splitlines()[0]
    floors = {n: glibc_floor(b.bin / n)
              for n in ("zenith-host", "zenith", "zenith-compile", "native-candela")}
    b.result["summary"]["E"] = {"installed": installed, "floors": floors}
    print("\nE. glibc: highest GLIBC_* symbol version required")
    for n, v in floors.items():
        print(f"  {n:16} {v}")
    print(f"  installed: {installed}")


def cmd_startup(b):
    a = b.args
    image = b.image(a.image)
    print(f"image: {image.name}, {image.stat().st_size} bytes")
    b.result["shader_cache_kib_after_warmup"] = warm_up(b, image)
    warm = gui_series(b, "warm", a.warm, image, cold=False)
    b.result["samples"]["warm"] = warm
    section_perturbation(b, image, a.perturb)
    section_smoke(b, a.smoke)
    cold = gui_series(b, "cold", a.cold, image, cold=True)
    b.result["samples"]["cold"] = cold
    section_component(b, warm)
    report_gui(b, "B", "Warm GUI start (page cache and shader cache warm, new process)", warm,
               TARGET_MS["B"])
    report_gui(b, "C", "App files evicted, shader cache cleared (not post-reboot cold)", cold,
               TARGET_MS["C"])
    residents = [s["resident_kib_before"] for app in cold.values() for s in app]
    print(f"  still resident after eviction: max {max(residents)} KiB over {len(residents)} runs")
    section_glibc(b)
    print(f"\nfailed launches (no sample recorded): {len(b.result['failed_launches'])}")


# ----------------------------------------------------------------- compare


def cpu_ns(pid):
    """Whole-process CPU time of another process, ns (see clock_getcpuclockid)."""
    return time.clock_gettime_ns((~pid << 3) | 2)


def status_kib(pid, field):
    m = re.search(rf"^{field}:\s+(\d+)", Path(f"/proc/{pid}/status").read_text(), re.M)
    return int(m[1])


def section_sizes(b):
    def stripped(name):
        out = b.work / f"{name}.stripped"
        sh(["strip", "-o", out, b.bin / name])
        return out.stat().st_size

    rows = {
        "native binary": (b.bin / "native-candela").stat().st_size,
        "native binary, stripped": stripped("native-candela"),
        ".zenith bundle (download)": b.bundle.stat().st_size,
        "guest .wasm": (b.work / "candela.wasm").stat().st_size,
        "cached .cwasm": b.cwasm.stat().st_size,
        "zenith-host (shared by all apps)": (b.bin / "zenith-host").stat().st_size,
        "zenith-host, stripped": stripped("zenith-host"),
        "zenith CLI": (b.bin / "zenith").stat().st_size,
        "zenith-compile (install time only)": (b.bin / "zenith-compile").stat().st_size,
    }
    b.result["summary"]["sizes"] = rows
    print("\nSizes")
    for k, v in rows.items():
        print(f"  {k:36} {v:>11} bytes  {v / 2**20:7.2f} MiB")


def section_pacing(b, image, frames, runs):
    pat = re.compile(r"BENCH frames: draws=(\d+) p50=([\d.]+)ms p95=([\d.]+)ms p99=([\d.]+)ms "
                     r"cpu_p50=([\d.]+)ms cpu_p95=([\d.]+)ms cpu_p99=([\d.]+)ms")
    rows = []
    for _ in range(runs):
        s = b.launch("zenith", image, wayland_debug=False, trace=False,
                     extra=["--auto-wait", "--bench-frames", str(frames)],
                     until=pat.search, timeout=20 + frames / 30)
        m = pat.search(s["text"])
        rows.append(dict(zip(("draws", "p50", "p95", "p99", "cpu_p50", "cpu_p95", "cpu_p99"),
                             map(float, m.groups()))))
    b.result["summary"]["pacing"] = rows
    print(f"\nFrame pacing, zenith, animated pan/zoom, {frames} frames per run "
          f"(display: {', '.join(b.result['meta']['output']) or 'unknown'})")
    for r in rows:
        print(f"  interval p50={r['p50']:.3f} p95={r['p95']:.3f} p99={r['p99']:.3f} ms | "
              f"guest draw elapsed p50={r['cpu_p50']:.3f} p95={r['cpu_p95']:.3f} p99={r['cpu_p99']:.3f} ms")
    print("  native: not measured (candela has no frame benchmark or scripted animation)")


def section_idle(b, image, runs, settle, window):
    data = {"native": [], "zenith": []}

    def probe(pid):
        c0, t0 = cpu_ns(pid), mono_ns()
        time.sleep(window)
        c1, t1 = cpu_ns(pid), mono_ns()
        return {"cpu_pct": (c1 - c0) / (t1 - t0) * 100, "peak_rss_mib": status_kib(pid, "VmHWM") / 1024,
                "rss_mib": status_kib(pid, "VmRSS") / 1024}

    b.on_settled = probe
    for _ in range(runs):
        for app in data:
            s = b.launch(app, image, wayland_debug=False, trace=False, dwell=settle)
            data[app].append(s["pid_stats"])
    b.on_settled = None
    b.result["summary"]["idle"] = data
    print(f"\nIdle with {image.name} on screen: {settle:g} s to settle, then a {window:g} s window, "
          "process CPU clock, % of one core")
    for app, rows in data.items():
        print(f"  {app:7} cpu% = {', '.join(f'{r['cpu_pct']:.4f}' for r in rows)} | "
              f"RSS {statistics.median(r['rss_mib'] for r in rows):.0f} MiB, "
              f"peak {statistics.median(r['peak_rss_mib'] for r in rows):.0f} MiB (medians)")


def section_decode(b, runs):
    print("\nDecode by format, first image of a new process (ms)")
    print("  native = decode_ms from its log: read + decode + colour conversion, on its decode thread(s)")
    print("  zenith = LOADED line: worker spawn -> result delivered to the UI; includes first use of the")
    print("           worker instance and the result copy. File read is listed separately.")
    results = {}
    for name in b.args.formats:
        image = b.image(name)
        rows = {"native": [], "zenith.decode": [], "zenith.read": []}
        for app in ("native", "zenith"):
            b.launch(app, image, wayland_debug=False, trace=False)
        for i in range(runs):
            for app in ("native", "zenith") if i % 2 == 0 else ("zenith", "native"):
                text = b.launch(app, image, wayland_debug=False, trace=False)["text"]
                if app == "native":
                    m = re.search(r"image decode completed.* decode_ms=([\d.]+)", text)
                    rows["native"].append(float(m[1]))
                else:
                    m = re.search(r"LOADED .* read=([\d.]+)ms decode=([\d.]+)ms", text)
                    rows["zenith.read"].append(float(m[1]))
                    rows["zenith.decode"].append(float(m[2]))
        results[name] = {k: {"samples": v, **summary(v)} for k, v in rows.items()}
        for k, v in rows.items():
            print(f"  {name:14} {k:14} {fmt(summary(v))}")
    b.result["summary"]["decode"] = results


def cmd_compare(b):
    a = b.args
    section_sizes(b)
    image = b.image(a.image)
    warm_up(b, image)
    section_pacing(b, image, a.frames, a.pacing_runs)
    section_idle(b, image, a.idle_runs, a.settle, a.idle_window)
    section_decode(b, a.decode_runs)


# -------------------------------------------------------------------- main


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("mode", choices=["startup", "compare"])
    p.add_argument("--quick", action="store_true", help="few samples: checks the harness, not a result")
    p.add_argument("--image", default="photo_4k.png", help=f"path, or a name in {FIXTURES}")
    p.add_argument("--native", default="/usr/bin/candela")
    p.add_argument("--zenith-bin-dir", default=str(REPO / "target/release"))
    p.add_argument("--guest-wasm", default=str(
        CANDELA / "crates/candela-zenith/target/wasm32-wasip3/release/candela_zenith.wasm"))
    p.add_argument("--smoke-wasm", default=str(
        REPO / "examples/m2a-smoke/target/wasm32-wasip3/release/m2a_smoke.wasm"))
    p.add_argument("--keyring", choices=["off", "private"], default="off",
                   help="private: include the keyring lookup, against a throwaway keyring on a private bus")
    p.add_argument("--work", help="create the work directory in here and keep it (default: temporary, deleted)")
    p.add_argument("--json", help="output file (default: bench-<mode>-<time>.json in the current directory)")
    p.add_argument("--pause", type=float, default=0.3, help="seconds between rounds")
    p.add_argument("--warmups", type=int, default=3, help="discarded launches per app")
    for name, full, quick, text in (
        ("warm", 50, 4, "warm launches per app"),
        ("cold", 30, 3, "cold launches per app"),
        ("perturb", 15, 3, "launches per app with and without WAYLAND_DEBUG"),
        ("smoke", 100, 10, "m2a-smoke runs"),
        ("frames", 1200, 240, "frames per pacing run"),
        ("pacing-runs", 3, 1, "pacing runs"),
        ("idle-runs", 3, 1, "idle runs per app"),
        ("decode-runs", 15, 2, "decode launches per app and format"),
    ):
        p.add_argument(f"--{name}", type=int, help=f"{text} (default {full}, quick {quick})")
        p.set_defaults(**{f"_{name.replace('-', '_')}": (full, quick)})
    p.add_argument("--settle", type=float, default=5.0, help="seconds before the idle window")
    p.add_argument("--idle-window", type=float, default=10.0)
    p.add_argument("--formats", nargs="+", default=FORMATS)
    args = p.parse_args()
    for key in [k for k in vars(args) if k.startswith("_")]:
        full, quick = getattr(args, key)
        if getattr(args, key[1:]) is None:
            setattr(args, key[1:], quick if args.quick else full)
        if getattr(args, key[1:]) < 1:
            p.error(f"--{key[1:].replace('_', '-')} must be at least 1")
    if args.quick:
        args.idle_window = min(args.idle_window, 3.0)
    if not os.environ.get("WAYLAND_DISPLAY") or not os.environ.get("XDG_RUNTIME_DIR"):
        die("needs a live Wayland session (WAYLAND_DISPLAY, XDG_RUNTIME_DIR)")

    if args.keyring == "private":
        enter_private_bus()
    started = time.time()
    b = Bench(args)
    try:
        b.install()
        b.result["meta"] = b.metadata()
        m = b.result["meta"]
        print(f"{m['date']}  load {m['loadavg_start'][0]:.2f}  {m['cpu']} ({m['governor']})  {m['gpu']}")
        print(f"zenith {m['git']['zenith']}  candela guest {m['git']['candela']}  "
              f"keyring={args.keyring}{' (startup excludes the keyring lookup)' if args.keyring == 'off' else ''}")
        print(f"native: {args.native}  [{m['native_package'] or 'not from a package'}]  "
              f"sha256 {m['files']['native-candela']['sha256'][:16]}")
        if m["loadavg_start"][0] > 2:
            print("WARNING: load average above 2; do not publish these numbers")
        (cmd_startup if args.mode == "startup" else cmd_compare)(b)
        b.result["meta"]["loadavg_end"] = os.getloadavg()
        b.result["meta"]["seconds"] = time.time() - started
        out = Path(args.json or f"bench-{args.mode}-{datetime.datetime.now():%Y%m%d-%H%M%S}.json")
        out.write_text(json.dumps(b.result, indent=1, default=str))
        print(f"\nload at end {os.getloadavg()[0]:.2f}; {time.time() - started:.0f} s; raw samples: {out}")
    except LaunchFailed as e:
        die(str(e))
    finally:
        b.close()


if __name__ == "__main__":
    main()
