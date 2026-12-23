# Platform packaging and OS integration

How Zenith is built, installed and signed on Linux, macOS and Windows. For the threat model, see
[threat-model.md](threat-model.md); for the quickstart and overview, see [README.md](../README.md);
for the reasons behind the design, see [decisions.md](decisions.md).

- [Verification status](#verification-status)
- [Release builds](#release-builds)
- [What `zenith install` does](#what-zenith-install-does)
- [Linux](#linux)
- [macOS](#macos)
- [Windows](#windows)

## Verification status

**Zenith has run on physical hardware on Linux x86_64 only. It has not run on a physical Mac or
Windows machine.**

| | Linux x86_64 | macOS arm64 | Windows x86_64 |
|---|---|---|---|
| Physical hardware, windowed, real GPU | **Verified** (Arch, Wayland, Vulkan) | **Not verified** | **Not verified** |
| Code type-checks, tests included | Yes | Yes, from Linux; not linked or run | Yes, from Linux (MSVC target); not linked or run |
| Integration logic (names, quoting, ownership, rollback) | Unit tests | Unit tests, run on Linux | Unit tests, run on Linux; the Win32 modules also under Wine 11.23 |
| `ci.yml`: tests, release build, install and headless run of one shared bundle | Steps replayed in an `ubuntu:22.04` container: pass | No result yet | No result yet |

[`.github/workflows/ci.yml`](../.github/workflows/ci.yml) runs for pull requests, pushes to `main`,
and manual starts (`workflow_dispatch`). Pushing another branch does not start it. It uses
`ubuntu-24.04`, `macos-15` and `windows-latest`. Linux packs `examples/m2a-smoke` once; all three then install those exact bytes
(compared by SHA-256), run `zenith-host --check-only`, and run three frames with `--headless`.

A green run will still not cover windows, real GPU drivers, clipboard, file dialogs, Finder, the Dock,
the Start Menu, the Keychain, Credential Manager (CI sets `ZENITH_KEYRING=off`), signing or
notarization. Intel Macs, Linux on arm64 and Windows on arm64 are not tested anywhere.

Known gap, explained below: on macOS, apps cannot be used to open files from Finder.

## Release builds

```sh
./scripts/build-release.sh          # --locked is always on; other cargo flags are passed through
```

The script builds `zenith-host`, `zenith-cli` and `zenith-compile` in three separate `cargo build`
commands. Never build them together: Cargo would unify their features and link the Cranelift compiler
into `zenith-host` (DEC-001). The script then checks the dependency trees and the built `zenith-host`
and `zenith` for Cranelift, and prints sizes and, on Linux, the glibc version each binary needs.

Ship the three binaries in one directory. `zenith` looks for the other two in `ZENITH_HOST_BIN` and
`ZENITH_COMPILE_BIN`, then next to itself, then in `PATH`.

## What `zenith install` does

A `.zenith` bundle holds portable WebAssembly and is the same file on every OS. Installing it verifies
the bundle, compiles it to a `.cwasm` for this machine, and creates a launcher, a menu entry and an
icon.

The same rules hold on every OS:

- Nothing needs administrator rights.
- `state.toml` records each integration file with its SHA-256. A file that Zenith did not write, or
  that was changed since, is neither overwritten nor deleted.
- Launchers and menu entries contain the absolute paths of `zenith-host` and the `.cwasm`. Reinstall
  apps after moving Zenith.
- An interrupted install or update is completed or undone by the next `zenith` command for that app
  (DEC-015, DEC-020). Undoing deletes a file or directory only if it is still the one that was created.
  If something else took its place, Zenith reports an error and keeps the journal and the backup.
- A first install is refused if the app's directory already contains a `current` link or file.
- Commands that change the same app wait for each other. The locks (`std::fs::File::lock`) work on all
  three systems.
- Versions that differ only by case (`1.0-RC`, `1.0-rc`) count as the same version, because they share
  a directory on most macOS and Windows volumes. A version cannot end in a period, which Windows drops.
- An app ID that differs only by case from one already installed is refused.

## Linux

### glibc

A binary needs a glibc at least as new as the newest symbol version it was linked against, which
depends on the build machine:

| Built on | `zenith-host` needs |
|---|---|
| Ubuntu 22.04 (glibc 2.35) | `GLIBC_2.34` |
| Ubuntu 24.04 (glibc 2.39, CI runner) | `<= GLIBC_2.39` |
| Arch (glibc 2.44) | `GLIBC_2.44` |

So build releases on the oldest distribution you support. CI pins `ubuntu-24.04` (glibc 2.39 floor)—never
`ubuntu-latest` (which maps to Ubuntu 26.04 and silently raises the glibc floor) and not deprecated
`ubuntu-22.04` (brownouts Mar 23, 2027; retired Apr 17, 2027). If you need a glibc 2.35 floor for
older distributions, build inside an `ubuntu:22.04` container. `build-release.sh` prints the version
for each binary.

### Dependencies

- **Build:** Rust and a C toolchain (`build-essential`). No X11, Wayland, xkbcommon or fontconfig
  `-dev` packages are needed.
- **Run:** the binaries link only to glibc and `libgcc_s`. These are opened at run time: the Vulkan
  loader and a driver, `libwayland-client` and `libxkbcommon` on Wayland, `libX11` and related
  libraries on X11. The file picker uses the XDG desktop portal. Packages should list them as
  dependencies, since `ldd` does not show them.

### Files

| Purpose | Default path | With the XDG variable set |
|---|---|---|
| Installed apps, locks, keys | `~/.local/share/zenith` | `$XDG_DATA_HOME/zenith` |
| Compiled `.cwasm` files | `~/.cache/zenith/aot` | `$XDG_CACHE_HOME/zenith/aot` |
| Launcher | `~/.local/bin/<command>` | `$XDG_BIN_HOME/<command>` |
| Menu entry | `~/.local/share/applications/<app-id>.desktop` | `$XDG_DATA_HOME/applications/…` |
| Icon | `~/.local/share/icons/hicolor/…/apps/<app-id>.<ext>` | `$XDG_DATA_HOME/icons/hicolor/…` |

Variables that are empty or not absolute are ignored.

- **Launcher:** a `/bin/sh` script (mode `0755`) that runs `zenith-host` with the app's capability
  flags. It is created only if the manifest sets `command`, and `~/.local/bin` must be in `PATH`.
- **Menu entry:** starts the launcher, or `zenith-host` directly if there is none. `StartupWMClass` is
  the app ID, which `zenith-host` also sets as the Wayland `app_id` and X11 class, so the desktop
  matches the window to the entry. MIME types come from the manifest. Zenith does not run
  `update-desktop-database`, so some desktops show new file associations only later.
- **Icon:** SVG goes to `scalable/apps`, everything else to `256x256/apps`. Images are not resized.

### Cache key

The key that authenticates `.cwasm` files is stored in the Secret Service (GNOME Keyring, KWallet and
others) over D-Bus. If none can be reached, it goes to `~/.local/share/zenith/keys/cache.hmac` with
mode `0600`, and compiling prints a warning. An entry that exists but is locked is an error, never a
reason to use the file. `ZENITH_KEYRING=off` forces the file; use it in CI and in tests. See DEC-018.

Drag and drop does not work on native Wayland; see [KNOWN_ISSUES.md](../KNOWN_ISSUES.md).

## macOS

**Not verified on a physical Mac.** Statements about Keychain internals come from Apple's published
`Security` source.

### Files

| Purpose | Default path | Override |
|---|---|---|
| Installed apps, locks, keys | `~/Library/Application Support/zenith` | `$XDG_DATA_HOME/zenith` |
| Compiled `.cwasm` files | `~/Library/Caches/zenith/aot` | `$XDG_CACHE_HOME/zenith/aot` |
| App bundles | `~/Applications/<Name>.app` | `ZENITH_APPLICATIONS_DIR` |
| Command line launchers | `~/.local/bin/<command>` | `XDG_BIN_HOME` |

`zenith-host` never lets an app open Zenith's own directories, whether at the default or the
overridden location. Checks use `O_NOFOLLOW`, a walk over the parent directories by device and inode,
and `fcntl(F_GETPATH)`.

### App bundle and `clonefile`

```text
<Name>.app/Contents/
  .zenith-managed      ownership marker
  Info.plist
  MacOS/zenith-launch  CFBundleExecutable: a script that runs the clone with the app's flags
  MacOS/<Name>         clone of zenith-host
  Resources/<app-id>.<ext>
```

- **Why a script:** Finder starts the executable without arguments, but `zenith-host` needs the
  `.cwasm` path and the capability flags. `LSArchitecturePriority` is set because macOS cannot read an
  architecture from a script and might offer to install Rosetta.
- **Why a clone:** a bundle must not contain a symlink that leads out of it (Apple TN2206).
  `clonefile(2)` makes a copy-on-write copy that takes no extra space on APFS. On another volume, or a
  file system without clones (`EXDEV`, `ENOTSUP`, `EOPNOTSUPP`), Zenith makes a regular copy.
- **Updates** stage the new bundle next to the old one and swap them by renaming. A crash between the
  two renames leaves no bundle until recovery writes it again. It can also leave a hidden
  `.<Name>.app.zenith-backup-*`, `-staging-*` or (when uninstalling a signed bundle) `-removed-*`
  directory, which is safe to delete.
- **Ownership:** Zenith refuses to replace or delete a bundle that is a symlink, has no matching
  marker or record, has a modified `Info.plist`, `zenith-launch`, icon or clone, or contains files that
  Zenith did not add. Genuine `.DS_Store` files are ignored. `Info.plist` records the clone's SHA-256
  (`ZenithHostCloneSha256`).
- **Signed bundles:** signing changes the clone and adds `Contents/_CodeSignature`. Zenith accepts that
  only if `codesign --verify --deep --strict` succeeds for the bundle and all other files still have
  their recorded SHA-256. If the signature is broken, or only the clone was signed, updates are refused
  and uninstalling leaves the signature and the changed clone behind.
- **Names:** two apps with the same display name cannot both be installed; the second is refused. So
  is an update that changes only the case of the name on a case-insensitive volume.
- **Icons:** ship an `.icns`. PNG and SVG icons are copied with a warning, but Finder and the Dock do
  not show them.

### Entitlement

[`entitlements.plist`](../crates/zenith-host/entitlements.plist) contains
`com.apple.security.cs.allow-unsigned-executable-memory`. `zenith-host` needs it under Hardened
Runtime, which notarization requires.

`allow-jit` is not enough. It covers only memory mapped with `MAP_JIT`, and Wasmtime 51.0.2 does not
use that flag: it maps private memory, fills it from the `.cwasm`, then calls
`mprotect(PROT_READ | PROT_EXEC)`. `zenith-host` never compiles code, but to the kernel this is still
unsigned code. Only `zenith-host` and its clones need the entitlement.

### Signing and notarization

For local development, an ad-hoc signature is enough:

```sh
codesign --force --sign - \
  --entitlements crates/zenith-host/entitlements.plist target/release/zenith-host
```

For distribution, sign all three binaries with the **same team**, or they cannot share the Keychain
entry:

```sh
ID="Developer ID Application: <Your Name> (<TEAMID>)"

# 1. Sign, with Hardened Runtime and a secure timestamp
codesign --force --options runtime --timestamp --sign "$ID" \
  --entitlements crates/zenith-host/entitlements.plist target/release/zenith-host
codesign --force --options runtime --timestamp --sign "$ID" \
  target/release/zenith target/release/zenith-compile

# 2. Check
codesign --verify --strict --verbose=2 target/release/zenith-host
codesign -d --entitlements - target/release/zenith-host

# 3. Notarize (once: xcrun notarytool store-credentials zenith-notary)
mkdir dist && cp target/release/{zenith-host,zenith,zenith-compile} dist/
ditto -c -k --keepParent dist zenith.zip
xcrun notarytool submit zenith.zip --keychain-profile zenith-notary --wait
```

`stapler` cannot attach a ticket to a bare binary or a `.zip`, so Gatekeeper looks it up online. For
offline use, ship a `.dmg` or `.pkg`: sign it, submit it, then `xcrun stapler staple zenith.dmg`.

`zenith install` does not sign the bundles it creates. You can sign one yourself, from the inside out:

```sh
APP="$HOME/Applications/<Name>.app"
codesign --force --options runtime --timestamp --sign "$ID" \
  --entitlements crates/zenith-host/entitlements.plist "$APP/Contents/MacOS/<Name>"
codesign --force --options runtime --timestamp --sign "$ID" "$APP"
codesign --verify --deep --strict --verbose=2 "$APP"
```

Updating the app writes a new, unsigned bundle. A generated bundle also refers to a `.cwasm` in the
installing user's cache, so it does not run on another Mac. Distribute the `.zenith` file instead.

### Keychain and the team rule

The cache key is stored in the login keychain (`SecKeychain*`). The newer data protection keychain
needs a provisioning profile, which command line tools cannot have.

- **All three programs need the same signing team.** The entry's access list admits any application,
  but `securityd` also checks a partition list. Programs signed by one Apple Developer team share a
  partition; ad-hoc signed and unsigned programs do not. An entry created by such a `zenith-compile`
  could not be read by `zenith-host`, so it **does not store one** and uses the key file.
- **Key file:** `~/Library/Application Support/zenith/keys/cache.hmac`, mode `0600`, with a warning
  when compiling. It is used without team signing or without a usable keychain. `ZENITH_KEYRING=off`
  selects it and silences the warning.
- **An existing entry is binding.** If it is locked or refused, that is an error (DEC-018). Re-signing
  Zenith ad hoc or with another team therefore stops it from reading an existing entry.
- **No dialogs:** user interaction is turned off, and each operation has a 2 s limit.

### Open problem: opening files from Finder

"Open With", double-clicking a document and dropping one on the Dock icon arrive as an Apple Event
(`application:openURLs:`), which the pinned winit 0.30.13 does not pass on. The app would start without
the file. `Info.plist` therefore has no `CFBundleDocumentTypes`, and the manifest's `mime_types` and
`extensions` have no effect on macOS. They can be added once `zenith-host` handles the event and that is
verified on a physical Mac.

winit's documentation (`src/platform/macos.rs`) suggests registering your own
`NSApplicationDelegate`. Do not: `EventLoop::new` installs winit's own delegate
(`platform_impl/macos/event_loop.rs:240`), and `ApplicationDelegate::get` panics if it finds another
class (`app_state.rs:174-184`). Options to try on real hardware are adding the method to winit's
delegate class at run time, handling the event through `NSAppleEventManager`, or a winit version
without its own delegate. The first two need `objc2` as a direct dependency.

Files can still be passed with `--open` or as arguments. Dropping a file on the window and the file
picker are implemented, but not verified.

## Windows

**Not verified on any real Windows installation.** The Win32 modules pass their tests under Wine, but
Wine does not report hard-link support and cannot read an `AppUserModelID` back from a shortcut, so
those two points are untested.

### Files

| Purpose | Path |
|---|---|
| Installed apps, locks, keys | `%LOCALAPPDATA%\zenith\{apps,locks,keys}` |
| Compiled `.cwasm` files | `%LOCALAPPDATA%\zenith\cache\aot` |
| Launcher | `%LOCALAPPDATA%\zenith\bin\<command>.exe` or `.cmd` |
| Arguments for an `.exe` launcher | `%LOCALAPPDATA%\zenith\launchers\<command>.args` |
| Icon | `%LOCALAPPDATA%\zenith\icons\<app-id>.<ext>` |
| Start Menu shortcut | `%APPDATA%\Microsoft\Windows\Start Menu\Programs\<name>.lnk` |

`ZENITH_START_MENU_DIR` overrides the shortcut's folder. `bin` is not added to `PATH`. Two apps with
the same display name collide on the `.lnk`, and the second install is refused.

### Launcher: hard link or `.cmd`

`<command>.exe` is an NTFS hard link to `zenith-host.exe`, if both are on one volume that supports hard
links.

A hard link carries no arguments. When `zenith-host` is started as `bin\<command>.exe`, it reads them
from `launchers\<command>.args`, then passes everything on the command line to the app. The first line
of that file is `# Managed by zenith (<app-id>)`; each further line is one argument, such as the path of
the `.cwasm` or `--profile`.

The link has the same contents for every app, so the `.args` file also shows which app owns it. Zenith
writes it before the link and deletes it after. No command replaces or deletes a link unless the `.args`
file is there and has the app's recorded SHA-256. If the file is lost, updates are refused until you
delete the `.exe`; uninstalling leaves the `.exe` behind. Crash recovery also refuses a copy of
`zenith-host.exe` in place of the link.

`zenith-host` does not look for an `.args` file if the command contains a dot or is `zenith-host`. Such
commands get a `.cmd` launcher.

**Updating a running app:** Windows cannot delete or overwrite a running `.exe`, but can rename it. The
old launcher becomes `<command>.exe.old` (or `.old.1` and so on), then the new link is created. The old
file is deleted when the update commits. If it is still running then, or the update is interrupted, it
stays: later commands do not delete `.old` files, because they cannot tell whose they are. Delete them by
hand; after 16 of them, updates that replace the launcher fail.

**The `.cmd` fallback** is otherwise used only on another volume or a file system without hard links. Any
other error is reported. In particular, creating a hard link needs the right to change the target's
attributes, so it is expected to fail for a standard user if `zenith-host.exe` is in `Program Files`.
Install Zenith per user.

Arguments in the `.cmd` are escaped for both `cmd.exe` and the program's own parser; NUL, CR and LF are
refused. With non-ASCII paths the script runs `chcp 65001`, which stays in effect in that console.

### Start Menu shortcut and `AppUserModelID`

- The shortcut is built through COM (`IShellLinkW`, `IPropertyStore`, `IPersistFile`), without
  PowerShell. It starts `zenith-host.exe` directly. Its arguments end in `--`, so files dropped on the
  shortcut reach the app.
- `PKEY_AppUserModel_ID` is the app ID. `zenith-host` sets the same ID for its process before it opens
  a window, so the taskbar groups the window with the shortcut.
- Shortcuts can show only `.ico`, `.exe` and `.dll` icons. Ship an `.ico`; apps with a PNG or SVG get
  the icon of `zenith-host.exe`.
- `zenith-host.exe` is a console program, so the shortcut also opens a console window. Avoiding that
  needs the `windows` subsystem in `zenith-host`.
- The bytes of a `.lnk` are not reproducible, because it embeds file and folder times. Zenith therefore
  builds each shortcut once per command. When crash recovery compares two, it ignores only the times, size
  and attributes of files and folders, and two fields of unknown meaning that the shell fills
  differently each time: two bytes after a drive's name, and four before a file's long name. Any other difference counts as a user edit, including one in the
  target's item ID list or in the link tracker data (`TrackerDataBlock`), or data after the end.

### Compiler: `native_unwind_info(true)`

The Win64 ABI requires unwind data for every function that is not a leaf. Without it, structured
exception handling cannot walk through compiled code, and Wasmtime's trap handling depends on that.
`zenith-compile` always enables it on Windows; on Linux and macOS it comes only with `--debug`. A
compile-time assertion guards the rule.

### File access (`host_fs`)

- **Child names** (`open-child`): separators, `:`, wildcards, control characters, trailing dots and
  spaces, and device names (`NUL`, `com1.tar.gz`, `Aux.`, `COM¹`) are refused.
- **Paths** are compared after normalizing drive, `\\?\` and UNC forms, `/`, `.`, `..`, case, and
  trailing dots and spaces.
- **When in doubt, refuse:** device paths, volume GUID paths, data streams and `C:foo` count as
  protected. So does a handle whose real path cannot be queried.
- **After opening,** the real path is read with `GetFinalPathNameByHandleW`. For a file with several
  hard links, every name is checked.
- **`open-child`** refuses symlinks and junctions, and checks that the opened file is in the directory.
  Files backed by a filter driver (OneDrive, deduplication) are allowed.
- **WASI `open-at`** walks the path one directory at a time and keeps each from being moved until the
  open is done. Relative symlinks that stay below the starting directory are followed. Absolute ones are
  refused, and so are all junctions, whose targets are always absolute.

Limits: `\\server\C$\...` is recognized as a local path, but another network share that exposes the
profile folder is not. Windows cannot list the hard links of a file on a network share, so a file there
that has more than one is refused.

### Credential Manager and the cache key

The cache key is a generic credential for the current user on this machine
(`CRED_PERSIST_LOCAL_MACHINE`). Some services, SSH sessions and CI logons have no credential store.
Zenith then uses `%LOCALAPPDATA%\zenith\keys\cache.hmac`, as it does with `ZENITH_KEYRING=off`. That
file has no access list of its own; it inherits the folder's, normally the user, SYSTEM and
Administrators. The `0600` check exists on Unix only.

### Authenticode and SmartScreen

```powershell
signtool sign /fd SHA256 /tr <timestamp-url> /td SHA256 zenith-host.exe zenith.exe zenith-compile.exe
```

- Sign all three programs and the installer. A hard link is the same file, so launchers carry the
  signature of `zenith-host.exe`.
- Always timestamp (`/tr`), or the signatures become invalid when the certificate expires.
- **OV certificates** name the publisher, but SmartScreen keeps warning until the certificate and files
  have built up reputation through downloads. **EV certificates** used to skip that; Microsoft has
  since dropped it, so check its current policy before paying for one.
- Both kinds need their private key in hardware (a token or cloud HSM), which release automation has to
  plan for. Keep the publisher identity stable, because reputation belongs to it.
- `.cmd` files and shortcuts cannot carry an Authenticode signature. They are created locally without a
  mark of the web, so SmartScreen should not check them.
- `.zenith` bundles are signed in Zenith's own `.zsig` format, which Windows does not evaluate.
