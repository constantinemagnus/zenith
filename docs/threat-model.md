# Zenith Threat Model

Zenith limits what a buggy or nosy app can reach through its documented interface, and detects
tampering with bundles and with cached native code.

## What an app can do

The profile is set in the bundle's manifest and shown before you install.

| | `scoped` (default) | `strict` | `host` |
|---|---|---|---|
| Read a file you open (command line, picker, drop) | yes | yes | yes |
| Read that file's folder and its subfolders | yes | no | yes |
| Write into that folder | no | no | yes |
| Open or atomically replace a file by path | no | no | yes, with your user's rights |

In every profile, an app:

- **can** read and write the clipboard at any time, without a prompt, unless its manifest sets
  `clipboard = false`;
- **can** use the GPU, read installed fonts, see its command line, and use clocks, random numbers,
  standard input and output;
- **cannot** use the network: sockets and name lookup are refused. An app can still pass data to
  you, or to another app through the clipboard;
- **cannot** start processes, and is not given your environment variables. A `host` app can still read
  any file you can, which on Linux includes `/proc/<pid>/environ`;
- **cannot** open Zenith's own data and cache directories, including through symlinks, hard links or
  a parent directory. For that reason, opening a file directly in `$HOME` does not grant its folder.

`scoped` is broader than one file: opening `~/Pictures/a.jpg` lets the app read all of
`~/Pictures`.

Memory is capped (UI 256 MiB, each worker 128 MiB by default and at most 512 MiB), as are pending
requests and host buffers. CPU and GPU time are not: an app can hang its own window, and heavy GPU
work can slow the whole desktop.

## Signatures: trust on first use

Bundles are signed with Ed25519 in Zenith's own `.zsig` format. The signature is `app.zsig` inside the
bundle or a `<bundle>.zsig` file next to it; if both exist, both must be valid and agree. It covers the
app's ID and version, a hash of the bundle's contents and the list of signers, and it contains each
signer's public key.

`zenith install` checks that a bundle matches its signature and refuses unsigned ones unless you pass
`--unsigned`. That flag only admits bundles that have no signature. An invalid one is always refused,
and so is one that uses only algorithms this version of Zenith does not know.

`zenith update` refuses a different or missing signer unless you pass `--trust-new-key`. An app first
installed unsigned has no pinned key: `--unsigned` updates keep working, and its first signed update
pins whichever key signed it (after a prompt, unless you pass `--yes`). `rollback` keeps the current
pin.

- **The first install is not authenticated.** The bundle carries its own public key, so a valid
  signature proves only that the holder of *some* key made it. Pass `--pubkey` with a key obtained
  from somewhere else, or compare the key ID that Zenith prints. `--pubkey` can be repeated: every key
  given must have signed the bundle, and an unsigned bundle is refused even with `--unsigned`.
- There is no revocation and no protection against rollback: an older bundle signed with the same
  key installs as an update.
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
