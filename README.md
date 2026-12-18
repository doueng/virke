# virke

The Zig code the boatyard's projects share: snabb, Tern, segel, skal and
roder. *Virke* is Swedish for timber, what every boat in the yard is
built from.

One Zig package, one module per body of code. A module joins only when two
or more projects use it.

| Module | What | Used by |
|---|---|---|
| `sys` | The `std.posix` wrappers Zig 0.16 removed (errno to named errors, EINTR retried), clocks, sleep, a process-wide `Io`, `Mutex` and `Condition` | snabb, Tern, segel, skal |
| `alloc` | `Tracking`, an allocator wrapper: allocations, frees, live and peak bytes, a size histogram, a byte budget, and `freeze(.fail \| .panic)` so a hot path proves it allocates nothing | the benchmarks of all five |
| `perf` | Hardware counters (cycles, instructions, branches, branch misses) on the PMU of the core the thread runs on, and `pinFast`, which pins to a P-core (the M1's 4-7) | through `bench` |
| `bench` | Microbenchmarks: calibrated samples on a P-core, counters and allocations per op, a JSON baseline and a gate (instructions, allocations, Mann-Whitney on time) | snabb, Tern, segel, skal, roder |
| `trace` | Tracy zones, frames and plots; empty inline functions unless built with `-Dtracy=true`, which fetches ztracy (a lazy dependency) | snabb, Tern, segel |
| `sim` | Deterministic simulation substrate (`SimClock`, `RngTree`, `FaultProfile`, `Scheduler`, `SimTransport`, `.vsim` trace, `SimAllocator`, double-run determinism gate, `ddmin` shrinker); routes `sys` when built with `-Dsim=true` | roder, segel, snabb, varv |

`virke-guard` (tools/guard.zig) fails a project that reaches into another
project's source: a build.zig.zon `.path` dependency (except ones a
project still allows while it moves to pinned packages), a `file://` URL,
an `@import` or `@embedFile` outside the project, a build.zig string naming
another checkout (`../x`, `.../projects/...`), or a file that repeats most of
a virke module.

## Using it

Pin a commit:

    zig fetch --save git+https://github.com/doueng/virke#<commit>

then in build.zig:

    const virke = b.dependency("virke", .{ .target = target, .optimize = optimize });
    mod.addImport("sys", virke.module("sys"));
    test_step.dependOn(@import("virke").guard(b, virke, &.{}));

In Guix, build the package from `guix.scm` (or a `git-fetch` origin at the
same commit) and put it in the consumer's `native-inputs`. zig-build-system
then points build.zig.zon at the store copy, so the build needs no network
and no local path.

## Performance steps

A project with a `bench/main.zig` (see `test/bench_demo.zig`) calls, in build.zig:

    @import("virke").benchSteps(b, virke, .{
        .project = "snabb", .root_source_file = b.path("bench/main.zig"),
        .target = target, .optimize = .ReleaseSafe,   // the mode it ships
        .imports = &.{...}, .sizes = &.{.{ .name = "snabb", .artifact = exe }},
    });

and gets:

    zig build bench [-- --filter S --long --save-baseline]   the table, vs the baseline
    zig build perf [-- --long]       exit 1 on a regression (check.sh runs the fast one, ~1-2 s)
    zig build check-allocations      exit 1 when a case allocates past its max_allocs
    zig build profile [-- --filter S]  perf record; zig-out/profile/report.txt and perf.script

`profileOption(b)` adds `-Dprofile` (symbols and frame pointers in the
shipped binaries). The baselines are `bench/baseline.json` (fast) and
`bench/baseline-long.json` (`--long`), in the project; each run is also
written to `$XDG_STATE_HOME/virke/bench/<project>/latest.json` and
`runs/`, schema `virke-bench/1`. How to read it all on the M1:
docs/zig-perf-tooling.html in the guix repository.

## Versions

Semver tags (`v0.1.0`). Consumers pin a commit and its hash, so a change here
reaches a project only when that project moves its pin.

## Checks

    ./check.sh     zig fmt, the tests in Debug and ReleaseSafe, with and without libc,
                   and the demo benchmarks' allocation check and perf gate
    guix build -f guix.scm
