#!/usr/bin/env bash
set -euo pipefail

ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
cd "$ROOT"

FAIL=0
fail() { echo "FAIL: $1" >&2; FAIL=1; }
pass() { echo "OK:   $1"; }

# Search the working tree for an extended regex: search <regex> <path>...
# CI runners have no ripgrep. Fail closed on tool/repo errors (exit >= 2 or missing tool)
# so broken searches can never silently pass an invariant check.
search() {
    local rc=0
    if command -v rg >/dev/null 2>&1; then
        rg -n "$@" || rc=$?
    elif command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
        git grep --untracked -nE "$@" || rc=$?
    else
        echo "search failed: neither rg nor a git working tree is available" >&2
        return 2
    fi
    # 0 = matches found, 1 = no matches, >=2 = real error
    if [ "$rc" -ge 2 ]; then
        return "$rc"
    fi
    return 0
}

# 1. No Cranelift compiler crates in zenith-host or zenith-cli
# (wasmtime-environ legitimately pulls tiny data crates: cranelift-entity/bitset/bforest)
for pkg in zenith-host zenith-cli; do
    if ! PKG_TREE="$(cargo tree -p "$pkg" 2>&1)"; then
        fail "cargo tree -p $pkg failed"
        echo "$PKG_TREE" >&2
    elif echo "$PKG_TREE" | grep -E 'cranelift-codegen|cranelift-frontend|cranelift-native|wasmtime-internal-cranelift' >/dev/null; then
        fail "$pkg links Cranelift compiler crates!"
        echo "$PKG_TREE" | grep -E 'cranelift-codegen|cranelift-frontend|cranelift-native|wasmtime-internal-cranelift' >&2
    else
        pass "$pkg has zero Cranelift compiler crates"
    fi
done

# 1b. A workspace-wide `cargo build --release` unifies features and links Cranelift into
# zenith-host, which the per-package tree check above cannot see. Check the built binary too.
TARGET_DIR="$(cargo metadata --no-deps --format-version 1 2>/dev/null \
    | grep -oE '"target_directory":"[^"]*"' | cut -d'"' -f4 || true)"
TARGET_DIR="${TARGET_DIR//\\\\//}" # Windows: JSON-escaped `D:\\a\\b` -> `D:/a/b`
FOUND_HOST=0
for HOST_BIN in "${TARGET_DIR:-target}"/release/zenith-host{,.exe} "${TARGET_DIR:-target}"/*/release/zenith-host{,.exe}; do
    [ -f "$HOST_BIN" ] || continue
    FOUND_HOST=1
    RC=0
    LC_ALL=C grep -aqE 'cranelift[_-]codegen' "$HOST_BIN" || RC=$?
    case "$RC" in
        0) fail "$HOST_BIN contains Cranelift (workspace-wide build). Rebuild: cargo build --release -p zenith-host" ;;
        1) pass "$HOST_BIN has zero Cranelift code" ;;
        *) fail "could not scan $HOST_BIN for Cranelift (grep exit $RC)" ;;
    esac
done
if [ "$FOUND_HOST" -eq 0 ]; then
    echo "NOTE: no release zenith-host built; built-binary Cranelift check skipped"
fi

# 1c. No signing, key-derivation or TOML crates in zenith-host (DEC-025): bundles are verified by
# zenith-cli. Exact crate names, because the host may use e.g. chacha20 through other crates.
HOST_BANNED='(^|[[:space:]])(zenith-pkg|minisign|ed25519-compact|ed25519|ed25519-dalek|chacha20poly1305|poly1305|aead|scrypt|salsa20|pbkdf2|toml|toml_parser|toml_writer|toml_edit|rpassword|rtoolbox)[[:space:]]v'
if ! HOST_TREE="$(cargo tree -p zenith-host 2>&1)"; then
    fail "cargo tree -p zenith-host failed"
    echo "$HOST_TREE" >&2
elif echo "$HOST_TREE" | grep -E "$HOST_BANNED" >/dev/null; then
    fail "zenith-host links signing or TOML crates!"
    echo "$HOST_TREE" | grep -E "$HOST_BANNED" >&2
else
    pass "zenith-host has zero signing/TOML crates"
fi

# 2. No naga or wgpu-core in any guest/ or examples/ wasm32-wasip3 crate
# (wgpu-types 30.0 unconditionally pulls tiny 642-line enum crate naga-types; match exact crate names)
for manifest in guest/*/Cargo.toml examples/*/Cargo.toml; do
    [ -f "$manifest" ] || continue
    if ! GUEST_TREE="$(cargo tree --manifest-path "$manifest" --target wasm32-wasip3 2>&1)"; then
        fail "cargo tree failed for $manifest"
        echo "$GUEST_TREE" >&2
    elif echo "$GUEST_TREE" | grep -E '(^|[[:space:]])(naga|wgpu-core)[[:space:]]v' >/dev/null; then
        fail "$manifest pulls in naga or wgpu-core on wasm32-wasip3!"
        echo "$GUEST_TREE" | grep -E '(^|[[:space:]])(naga|wgpu-core)[[:space:]]v' >&2
    else
        pass "$manifest has zero naga/wgpu-core"
    fi
done

# Filter stdin with grep -Ev, failing closed on exit >= 2 (0 = matches, 1 = none).
filter_out() {
    local rc=0
    grep -Ev "$@" || rc=$?
    if [ "$rc" -ge 2 ]; then
        return "$rc"
    fi
    return 0
}

# 3. No thread_local! in guest/ or examples/ unless explicitly marked ALLOW-TLS
if ! RAW_TLS="$(search 'thread_local!' guest/ examples/)"; then
    fail "thread_local! search failed (cannot verify invariant)"
elif ! TLS_NO_COMMENTS="$(printf '%s\n' "$RAW_TLS" | filter_out '^[^:]+:[0-9]+:[[:space:]]*//')" \
    || ! TLS_HITS="$(printf '%s\n' "$TLS_NO_COMMENTS" | filter_out 'ALLOW-TLS')"; then
    fail "thread_local! filter failed (cannot verify invariant)"
else
    if [ -n "$TLS_HITS" ]; then
        fail "Unannotated thread_local! in wasm32-wasip3 guest code (per-task TLS resets every export):"
        echo "$TLS_HITS" >&2
    else
        pass "no unannotated thread_local! in guest/ or examples/"
    fi
fi

# 4. WIT validity
if command -v wasm-tools >/dev/null 2>&1; then
    if wasm-tools component wit wit/ >/dev/null 2>&1; then
        pass "wit/ validates cleanly with wasm-tools"
    else
        fail "wasm-tools component wit wit/ failed"
        wasm-tools component wit wit/ >&2 || true
    fi
else
    echo "WARN: wasm-tools not installed; skipping WIT check" >&2
fi

# 5. Doc cap: AGENTS.md <= 150 lines
if [ -f AGENTS.md ]; then
    LINES="$(wc -l < AGENTS.md)"
    if [ "$LINES" -gt 150 ]; then
        fail "AGENTS.md is $LINES lines (cap: 150)"
    else
        pass "AGENTS.md length OK ($LINES/150 lines)"
    fi
fi

# 6. Past-due EXPIRES: YYYY-MM-DD tags
TODAY="$(date -u +%Y-%m-%d)"
EXPIRED=""
if ! RAW_EXPIRES="$(search 'EXPIRES: [0-9]{4}-[0-9]{2}-[0-9]{2}' .)"; then
    fail "EXPIRES tag search failed (cannot verify invariant)"
elif ! FILTERED_EXPIRES="$(printf '%s\n' "$RAW_EXPIRES" | filter_out '^(\./)?scripts[/\\]check-invariants\.sh:')"; then
    fail "EXPIRES tag filter failed (cannot verify invariant)"
else
    while IFS= read -r hit; do
        [ -n "$hit" ] || continue
        tag_date="$(echo "$hit" | grep -oE 'EXPIRES: [0-9]{4}-[0-9]{2}-[0-9]{2}' | awk '{print $2}' | head -n1)"
        if [ -n "$tag_date" ] && [[ "$tag_date" < "$TODAY" ]]; then
            EXPIRED+="$hit"$'\n'
        fi
    done <<< "$FILTERED_EXPIRES"

    if [ -n "$EXPIRED" ]; then
        fail "Past-due EXPIRES tags found (today=$TODAY):"
        printf '%s' "$EXPIRED" >&2
    else
        pass "no past-due EXPIRES tags"
    fi
fi

# 7. Advisory churn warning (Rule #6: 3+ fix commits touching same area in 30d)
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    CHURN="$(git log --since='30 days ago' --grep='^fix' --name-only --pretty=format: 2>/dev/null \
        | awk -F/ 'NF>=2 {print $1"/"$2}' | sort | uniq -c | awk '$1>=3' || true)"
    if [ -n "$CHURN" ]; then
        echo "WARN: Churn threshold (3+ fix commits in 30d):" >&2
        echo "$CHURN" >&2
    fi
fi

exit "$FAIL"
