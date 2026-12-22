#!/usr/bin/env bash
# Build the three release binaries one package at a time, then check and measure them.
#
#   ./scripts/build-release.sh [cargo build flags...]
#
# `--locked` is always on. Other flags (`--target`, `--target-dir`, `--offline`, `-j`, ...) go to
# every `cargo build`. Package selection is refused: building the packages together unifies Cargo
# features and links Cranelift into zenith-host (DEC-001).
#
# Works with bash 3.2 (macOS) and Git Bash / MSYS2 (Windows).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

die() { echo "build-release: error: $1" >&2; exit 1; }

FLAGS=(--locked)
for arg in "$@"; do
    case "$arg" in
        --locked) ;; # already there; cargo refuses it twice
        --workspace | --all | --exclude | --exclude=* | -p* | --package | --package=*)
            die "\`$arg\` is not allowed: each package has to be built on its own" ;;
        --release | -r) ;; # already there
        --message-format*) die "\`$arg\` is not allowed: this script reads cargo's JSON output" ;;
        *) FLAGS+=("$arg") ;;
    esac
done

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# --- Build -------------------------------------------------------------------

# Build package $1 and set BUILT to its executable. Cargo reports the path, so this holds for any
# --target, --target-dir or --profile, and for `.exe`.
build() {
    local json="$TMP/$1.json"
    echo "==> cargo build --release -p $1 ${FLAGS[*]}"
    cargo build --release -p "$1" "${FLAGS[@]}" --message-format=json-render-diagnostics > "$json"
    BUILT="$(grep -oE '"executable":"[^"]+"' "$json" | tail -n 1 | cut -d'"' -f4 || true)"
    BUILT="${BUILT//\\\\//}" # JSON-escaped `D:\\a\\b` -> `D:/a/b`
    [ -f "$BUILT" ] || die "cargo reported no executable for $1"
}

build zenith-host
HOST_BIN="$BUILT"
build zenith-cli
CLI_BIN="$BUILT"
build zenith-compile
COMPILE_BIN="$BUILT"

# --- No Cranelift in zenith-host and zenith ----------------------------------

echo
echo "==> Cranelift check"
# The data crates cranelift-entity, -bitset and -bforest are expected (see check-invariants.sh).
COMPILER_CRATES='cranelift-codegen|cranelift-frontend|cranelift-native|wasmtime-internal-cranelift'
for pkg in zenith-host zenith-cli; do
    # `--target all`: also covers the dependencies of other platforms.
    cargo tree --locked -p "$pkg" --target all > "$TMP/tree" || die "cargo tree -p $pkg failed"
    if grep -E "$COMPILER_CRATES" "$TMP/tree" >&2; then
        die "$pkg depends on Cranelift compiler crates"
    fi
    echo "OK:   $pkg: no Cranelift compiler crates in the dependency tree (all platforms)"
done

# Exit status 0: found, 1: not found, anything else is an error.
has_cranelift() {
    local rc=0
    LC_ALL=C grep -aqE 'cranelift[_-]codegen' "$1" || rc=$?
    [ "$rc" -le 1 ] || die "cannot scan $1 (grep exit $rc)"
    return "$rc"
}

# zenith-compile does contain Cranelift. If the scan misses it there, it proves nothing.
has_cranelift "$COMPILE_BIN" || die "the scan does not find Cranelift in $COMPILE_BIN, so it cannot be trusted"
for bin in "$HOST_BIN" "$CLI_BIN"; do
    if has_cranelift "$bin"; then
        die "$bin contains Cranelift"
    fi
    echo "OK:   $bin: no Cranelift code"
done

# --- Sizes and glibc ---------------------------------------------------------

file_size() { wc -c < "$1" | tr -d '[:space:]'; }
mib() { awk -v b="$1" 'BEGIN { printf "%.2f MiB", b / 1048576 }'; }

# Size after stripping a copy; the built binary stays as it is.
stripped_size() {
    local copy="$TMP/stripped"
    cp "$1" "$copy"
    if command -v strip > /dev/null 2>&1 && strip "$copy" 2> /dev/null; then
        mib "$(file_size "$copy")"
    else
        echo "n/a" # e.g. MSVC, which keeps symbols in a separate .pdb anyway
    fi
}

# Highest GLIBC_x.y symbol version that $1 needs.
glibc_floor() {
    local syms
    if command -v objdump > /dev/null 2>&1; then
        syms="$(objdump -T "$1")"
    elif command -v readelf > /dev/null 2>&1; then
        syms="$(readelf -W --version-info "$1")"
    else
        echo "n/a (needs objdump or readelf)"
        return
    fi
    syms="$(grep -oE 'GLIBC_[0-9]+(\.[0-9]+)+' <<< "$syms" | sort -uV | tail -n 1 || true)"
    echo "${syms:-none}"
}

echo
echo "==> Sizes"
printf '%-16s %14s %14s\n' binary unstripped stripped
for bin in "$HOST_BIN" "$CLI_BIN" "$COMPILE_BIN"; do
    printf '%-16s %14s %14s\n' "$(basename "$bin")" "$(mib "$(file_size "$bin")")" "$(stripped_size "$bin")"
done

if [ "$(uname -s)" = Linux ]; then
    echo
    echo "==> Highest glibc symbol version required"
    for bin in "$HOST_BIN" "$CLI_BIN" "$COMPILE_BIN"; do
        printf '%-16s %s\n' "$(basename "$bin")" "$(glibc_floor "$bin")"
    done
fi
