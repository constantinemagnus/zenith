# Zenith Threat Model

Zenith limits what a buggy or nosy app can reach through its documented interface, and detects
tampering with bundles and with cached native code.

## What an app can do

The profile is set in the bundle's manifest and shown before you install.

| | `scoped` (default) | `strict` | `host` |
|---|---|---|---|
| Read a file you open (command line, picker, drop) | yes | yes | yes |
| Read the other files directly in that file's folder | yes | no | yes |
| Read files in its subfolders | no | no | yes |
| Write into that folder | no | no | yes |
| Open or atomically replace a file by path | no | no | yes, with your user's rights |

In every profile, an app:

- **can** read and write the clipboard without a prompt, but only while its window has keyboard focus,
  and never if its manifest sets `clipboard = false`. Focus is checked when a request is accepted, so one
  started while focused may still finish after focus is lost. Without a window (`--headless`), requests
  fail unless `--mock-clipboard` replaces the system clipboard with a fake one for tests. A focused app
  can still read whatever you copied elsewhere;
- **can** use the GPU, read installed fonts, see its command line, and use clocks, random numbers,
  standard input and output;
- **cannot** use the network: sockets and name lookup are refused. An app can still pass data to
  you, or to another app through the clipboard;
- **cannot** start processes, and is not given your environment variables. A `host` app can still read
  any file you can, which on Linux includes `/proc/<pid>/environ`;
- **cannot** open Zenith's own data and cache directories, including through symlinks, hard links or
  a parent directory. For that reason, opening a file directly in `$HOME` does not grant its folder.

`scoped` is broader than one file: opening `~/Pictures/a.jpg` lets the app list `~/Pictures` and read
every file directly in it. It sees the names and metadata of subfolders such as `~/Pictures/2024`, but
cannot open or list them or look up anything inside. Symlinks in the folder work only if they lead to
another file directly in it. The file you open yourself may be a symlink to anywhere.

Memory is capped (UI 256 MiB, each worker 128 MiB by default and at most 512 MiB), as are pending
requests and host buffers. CPU and GPU time are not: an app can hang its own window, and heavy GPU
work can slow the whole desktop.

## Signatures: trust on first use

Bundles are signed in Zenith's own `.zsig` format. The signature file is `app.zsig` inside the bundle or
`<bundle>.zsig` next to it; if both exist, both must be valid and agree. It can hold signatures from
several algorithms, called suites, but at most one per suite, including suites that this version of
Zenith does not know. Ed25519 is the only suite so far.

### What is checked

Each signature covers the app ID, the version, a BLAKE3 hash of the bundle's contents, and the sorted list
of all signers. A signer is a suite plus a key ID, the BLAKE3 fingerprint of the public key. Adding or
removing a signer therefore invalidates the other signatures.

- Every signature of a known suite must be valid. One bad signature rejects the bundle.
- Signatures of unknown suites are ignored, but only if at least one known suite verifies. They are never
  pinned.
- `zenith install` and `zenith update` refuse unsigned bundles unless you pass `--unsigned`. That flag only
  admits bundles without any signature file. A signature file that is invalid, has an unsupported format,
  disagrees with its counterpart, or contains only unknown suites is refused anyway.
- `--pubkey` can be repeated. Every key given must belong to a known suite and match a verified signature,
  so an unsigned bundle is refused even with `--unsigned`.

### What is pinned

Installing an app pins its verified signers, at most one per suite, as `trusted_signers` in the app's
`state.toml`. Every pinned signer must then be among the verified signers of each update. The pin can gain
suites without `--trust-new-key`, but never lose or change one:

| Update | Needs `--trust-new-key` | Pin afterwards |
|---|---|---|
| Same signers | no | unchanged |
| All pinned signers, plus a new suite | no | gains the new suite |
| Signed, and nothing is pinned | no | the bundle's verified signers |
| A pinned key is replaced, or a pinned suite is missing | yes | replaced by the bundle's verified signers |
| Unsigned, and a signer is pinned | yes, and `--unsigned` | cleared |

Every change to the pin asks for confirmation. `--yes` skips the question, but does not replace
`--trust-new-key`.

`zenith rollback` restores the previous version's files and its record of who signed it, but keeps the
current pin. Later updates must still match that pin.

### What signatures do not do

- **The first install is not authenticated.** The bundle carries its own public keys, so a valid
  signature proves only that the holder of *some* key made it. Pass `--pubkey` with a key obtained
  from somewhere else, or compare the key ID that Zenith prints.
- **No protection against older versions.** Zenith does not compare versions, and bundles carry no release
  counter or timestamp that it checks. An older bundle signed by all currently pinned signers installs as
  an update.
- **No key revocation.** There is no revocation list and no online check. If a publisher's key is lost or
  stolen, each user has to accept a new one with `--trust-new-key`. Until then, whoever has a stolen key
  can sign updates that match a pin on that key alone.
- **Uninstalling clears the pin.** `zenith uninstall` deletes the app's `state.toml`, including
  `trusted_signers`. Installing the same app ID later is trust on first use again, unless you pass
  `--pubkey`.
- A signature says who built the app, not that it is safe.

## Cached native code

`.cwasm` files are native code, so loading a forged one means running arbitrary code. Bundles cannot
contain them. `zenith-compile` creates them locally, with a sidecar authenticated by HMAC-SHA256 under
a per-user random key. Before running anything, the host checks the HMAC, then the hash of the exact
bytes it loads.

The key is stored in the OS keyring by default: the Secret Service on Linux, the Keychain on macOS
(only if Zenith is signed by an Apple Developer team), and the Credential Manager on Windows. If no
keyring is reachable, Zenith falls back to the file `keys/cache.hmac` in its data directory, which on
Linux is `~/.local/share/zenith`. On Linux and macOS the file has mode `0600`; on Windows it inherits the
access rights of its folder. Compiling an app then prints a warning; running one does not. If the key is already in a keyring that cannot be
reached, compiling fails instead of creating a second key.
A key found in the keyring always wins over the file, and a locked entry is an error. If the keyring
cannot be reached at all, the host does accept a key file, so something that can write to Zenith's key
directory at that moment can substitute its own key. `ZENITH_KEYRING=off` forces the file.

## Not protected against

- **Another process running as you.** It can ask an unlocked keyring for the HMAC key, or read the
  key file, and then forge a `.cwasm`. More simply, it can replace a launcher or `zenith-host`. The
  HMAC catches corruption, and stops something that can write to the cache but cannot get the key. It
  is not a boundary between your own processes.
- Root, a compromised kernel, or a compromised build or signing machine.
- Side channels between apps, such as timing and GPU memory pressure.
