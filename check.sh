#!/usr/bin/env bash
# virke's checks: formatting, then every module's tests in Debug and in
# ReleaseSafe (the mode the Guix builds use), with and without libc.
# Zig 0.17.1: ZIG=path, else through guix shell with guix.scm's zig, else zig.
set -euo pipefail
cd "$(dirname "$0")"
echo '== snabb only (snabb-only: no Python, no bb)'
# snabb-only comes from ~/guix (desktop/bin); elsewhere this step is skipped.
if command -v snabb-only >/dev/null; then snabb-only; else echo 'SKIPPED: no snabb-only on PATH'; fi
if [ -n "${ZIG:-}" ]; then zig() { "$ZIG" "$@"; }
elif command -v guix >/dev/null; then
  zig() { guix shell -e '(load "zig.scm")' -- zig "$@"; }
fi
echo '== fmt'
zig fmt --check build.zig src test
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
