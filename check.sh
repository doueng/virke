#!/usr/bin/env bash
# virke's checks: formatting, then every module's tests in Debug and in
# ReleaseSafe (the mode the Guix builds use), with and without libc.
# --fast (Tier 1): fmt + Debug tests (-Dsim=false, -Dsim=true) only.
# Zig 0.17.1: ZIG=path, else cached from zig.scm via guix shell, else zig.
set -euo pipefail
cd "$(dirname "$0")"

export ZIG_GLOBAL_CACHE_DIR="${ZIG_GLOBAL_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/zig}"
VARV_CACHE="${VARV_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/varv}"

FAST_MODE=0
FRESH="${FRESH:-0}"
for arg in "$@"; do
  case "$arg" in
    --fast) FAST_MODE=1 ;;
    --fresh) FRESH=1 ;;
    *) echo "usage: ./check.sh [--fast] [--fresh]"; exit 2 ;;
  esac
done

echo '== snabb only (snabb-only: no Python, no bb)'
# snabb-only comes from ~/guix (desktop/bin); elsewhere this step is skipped.
if command -v snabb-only >/dev/null; then snabb-only; else echo 'SKIPPED: no snabb-only on PATH'; fi

resolve_zig() {
  if [ -n "${ZIG:-}" ]; then
    ZIG_BIN="$ZIG"
    return
  fi
  local zig_scm="${1:-}"
  if [ -n "$zig_scm" ] && [ -e "$zig_scm" ] && command -v guix >/dev/null; then
    local scm_real hash cache_file cached
    scm_real=$(realpath "$zig_scm")
    hash=$(sha256sum "$scm_real" | cut -d' ' -f1)
    cache_file="$VARV_CACHE/tools/zig-$hash"
    if [ "$FRESH" != 1 ] && [ -f "$cache_file" ]; then
      cached=$(cat "$cache_file")
      if [ -x "$cached" ]; then
        ZIG_BIN="$cached"
        return
      fi
    fi
    cached=$(guix shell -e "(load \"$scm_real\")" -- sh -c 'command -v zig')
    if [ -x "$cached" ]; then
      mkdir -p "$(dirname "$cache_file")"
      local tmp="$cache_file.tmp.$$"
      printf '%s\n' "$cached" > "$tmp" && mv -f "$tmp" "$cache_file"
      ZIG_BIN="$cached"
      return
    fi
  fi
  ZIG_BIN=$(command -v zig)
}
resolve_zig "$PWD/zig.scm"
zig() { "$ZIG_BIN" "$@"; }

echo '== fmt'
zig fmt --check build.zig src test
if [ "$FAST_MODE" = 1 ]; then
  echo '== tests (Debug, -Dfast=true, -Dsim=false)'
  zig build test -Dfast=true --summary new
  echo '== tests (Debug, -Dfast=true, -Dsim=true)'
  zig build test -Dfast=true -Dsim=true --summary new
  echo 'fast checks pass'
  exit 0
fi
echo '== tests (Debug, -Dsim=false)'
zig build test --summary new
echo '== tests (Debug, -Dsim=true)'
zig build test -Dsim=true --summary new
echo '== tests (ReleaseSafe, -Dsim=false)'
zig build test -Doptimize=ReleaseSafe --summary new
echo '== tests (ReleaseSafe, -Dsim=true)'
zig build test -Doptimize=ReleaseSafe -Dsim=true --summary new
echo '== benchmarks (test/bench_demo.zig): allocations, then the perf gate'
zig build check-allocations
zig build perf -- --no-record
echo 'all checks pass'
