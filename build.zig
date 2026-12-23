const std = @import("std");

// virke: the Zig code the boatyard's projects share (snabb, tern, segel,
// skal, roder). One package, one module per body of code:
//
//   sys    the std.posix wrappers Zig 0.16 removed, clocks, sleep and Io
//   alloc  an allocator wrapper: counts, live and peak bytes, sizes, a
//          budget, and a freeze that fails or panics on any allocation
//   perf   hardware counters on the P-core's PMU, and pinning to a P-core
//   bench  microbenchmarks against a stored baseline (benchSteps below)
//   trace  Tracy zones and frames, empty unless -Dtracy=true
//   sim    deterministic simulation substrate (clock, PRNG, transport, trace,
//          double-run determinism gate, ddmin shrinker); routes sys with -Dsim=true
//
//   runtime_ctx   live vs sandboxed system paths (/run, BPF fs, user runtime dir)
//   j313_handoff  non-blocking SCM_RIGHTS BPF map handoff client & server
//   malm_rt       the shared Malm runtime (malm emit-rt), for --rt malm_rt
//
// and virke-guard, which fails a project that reaches into another
// project's source or spells out a live system path (tools/guard.zig).
// A consumer adds virke to build.zig.zon (zig fetch --save
// git+https://...#<commit>), imports a module and runs the guard with its
// tests (guardWith for --allow-live files):
//
//   const virke = b.dependency("virke", .{ .target = target, .optimize = optimize });
//   mod.addImport("sys", virke.module("sys"));
//   test_step.dependOn(@import("virke").guard(b, virke, &.{}));
//
//   zig build test     every module's tests, with and without libc, and the guard's
//
// A project with benchmarks adds the standard steps (bench, perf,
// check-allocations, profile) with benchSteps, and honours -Dprofile with
// profileOption; both are below.
pub fn build(b: *std.Build) void {
    // Static musl, as snabb, Tern and roder ship: the tests run anywhere,
    // in a Guix build container too.
    const target = b.standardTargetOptions(.{ .default_target = .{ .abi = .musl } });
    // A plain -Doptimize, so a consumer's b.dependency passes its own.
    const optimize = b.standardOptimizeOption(.{});

    // Tracy, for the trace module: off unless the consumer passes .tracy = true,
    // and then ztracy is fetched (a lazy dependency) and linked.
    const tracy = b.option(bool, "tracy", "Tracy zones in the trace module (default false)") orelse false;
    const trace_options = b.addOptions();
    trace_options.addOption(bool, "tracy", tracy);

    // Deterministic simulation hooks for sys + sim: off unless -Dsim=true,
    // keeping production builds free of branches and thread-local state.
    const sim = b.option(bool, "sim", "Deterministic simulation hooks in sys and sim (default false)") orelse false;
    const sim_options = b.addOptions();
    sim_options.addOption(bool, "sim", sim);
    // Tier 1 (--fast) skips the multi-minute 5-year unoptimized Debug DST soak
    // (test/facts_dst_test.zig); default `zig build test` and full `./check.sh` keep it.
    const fast = b.option(bool, "fast", "Skip multi-minute 5-year Debug DST soak (used by check.sh --fast)") orelse false;

    // A module joins only when two or more projects use it.
    // `tests` are the test files beyond test/<name>_test.zig, and
    // `test_deps` what tests import that the module itself does not.
    const modules = [_]struct {
        name: []const u8,
        root: []const u8,
        deps: []const []const u8 = &.{},
        tests: []const []const u8 = &.{},
        test_deps: []const []const u8 = &.{},
    }{
        .{ .name = "sys", .root = "src/sys.zig" },
        .{ .name = "alloc", .root = "src/alloc.zig" },
        .{ .name = "perf", .root = "src/perf.zig" },
        .{ .name = "bench", .root = "src/bench.zig", .deps = &.{ "alloc", "perf" } },
        .{ .name = "trace", .root = "src/trace.zig" },
        .{ .name = "sgtg2", .root = "src/sgtg2.zig" },
        .{ .name = "sim", .root = "src/sim.zig", .deps = &.{ "sys", "alloc" } },
        .{ .name = "facts", .root = "src/facts.zig", .deps = &.{"sys"}, .tests = &.{ "test/facts_dst_test.zig", "test/facts_memfd_test.zig" }, .test_deps = &.{"sim"} },
        // Explicit live vs sandboxed system paths (/run, BPF fs, the user runtime dir).
        .{ .name = "runtime_ctx", .root = "src/runtime_ctx.zig", .deps = &.{"sys"} },
        // Non-blocking j313-schedd SCM_RIGHTS map handoff (Client and Server separated).
        .{ .name = "j313_handoff", .root = "src/j313_handoff.zig", .deps = &.{"runtime_ctx"} },
        // malm emit-rt's output: the helpers Malm modules import with --rt malm_rt.
        .{ .name = "malm_rt", .root = "src/malm_rt.zig", .test_deps = &.{"sys"} },
    };

    const test_step = b.step("test", "every module's tests and the guard's");
    for (modules) |m| {
        const mod = b.addModule(m.name, .{
            .root_source_file = b.path(m.root),
            .target = target,
            .optimize = optimize,
        });
        for (m.deps) |d| mod.addImport(d, b.modules.get(d).?);
        if (std.mem.eql(u8, m.name, "sys")) {
            mod.addOptions("virke_sim_options", sim_options);
        }
        if (std.mem.eql(u8, m.name, "trace")) {
            mod.addOptions("virke_trace_options", trace_options);
            if (tracy) if (b.lazyDependency("ztracy", .{ .target = target, .optimize = optimize, .enable_ztracy = true })) |zt| {
                mod.addImport("ztracy", zt.module("root"));
                mod.linkLibrary(zt.artifact("tracy"));
            };
        }
        // Each module's tests, as a consumer links it: with libc (segel,
        // tern, snabb) and without (a static musl tool like roder). Tracy
        // needs libc and C++, so its tests link libc only.
        for ([_]bool{ true, false }) |libc| {
            if (tracy and !libc and std.mem.eql(u8, m.name, "trace")) continue;
            const main_test = b.fmt("test/{s}_test.zig", .{m.name});
            for ([_][]const []const u8{ &.{main_test}, m.tests }) |files| for (files) |file| {
                if (fast and std.mem.eql(u8, file, "test/facts_dst_test.zig")) continue;
                const test_mod = b.createModule(.{
                    .root_source_file = b.path(file),
                    .target = target,
                    .optimize = optimize,
                    .link_libc = libc,
                    .imports = &.{.{ .name = m.name, .module = mod }},
                });
                for (m.deps) |d| test_mod.addImport(d, b.modules.get(d).?);
                for (m.test_deps) |d| if (test_mod.import_table.get(d) == null) test_mod.addImport(d, b.modules.get(d).?);
                const t = b.addTest(.{ .root_module = test_mod });
                t.linkage = .static;
                test_step.dependOn(&b.addRunArtifact(t).step);
            };
        }
    }

    // The harness on itself: test/bench_demo.zig through benchSteps, as a
    // project would wire it, so `zig build bench` here shows the output.
    benchStepsWith(b, .{
        .src = b.path("src"),
        .project = "virke",
        .root_source_file = b.path("test/bench_demo.zig"),
        .target = target,
    });

    // The guard runs on the build machine, whatever the consumer targets.
    const guard_mod = b.createModule(.{
        .root_source_file = b.path("tools/guard.zig"),
        .target = b.graph.host,
        .optimize = .ReleaseSafe,
    });
    const guard_exe = b.addExecutable(.{ .name = "virke-guard", .root_module = guard_mod });
    b.installArtifact(guard_exe);
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = guard_mod })).step);
    // test/guard/clean passes; test/guard/reaching breaks each rule once.
    const clean = b.addRunArtifact(guard_exe);
    clean.addDirectoryArg(b.path("test/guard/clean"));
    clean.addDirectoryArg(b.path("src"));
    clean.addArgs(&.{ "--allow-path", "deps/allowed" });
    clean.expectExitCode(0);
    test_step.dependOn(&clean.step);
    const reaching = b.addRunArtifact(guard_exe);
    reaching.addDirectoryArg(b.path("test/guard/reaching"));
    reaching.addDirectoryArg(b.path("src"));
    reaching.expectExitCode(1);
    for ([_][]const u8{
        "zon: build.zig.zon: dependency by path \"../other\"",
        "zon: build.zig.zon: dependency by file:// URL",
        "import: src/main.zig: \"../../other/src/x.zig\" is outside the project",
        "import: src/main.zig: \"../../other/clj/core.clj\" is outside the project",
        "build: build.zig: \"../snabb/runtime/main.zig\" names another checkout",
        "copy: src/sys.zig: repeats virke's sys.zig",
        "live: src/main.zig: \"/run/user/1000/virke-facts/factd.sock\" is a live system path",
    }) |want| reaching.expectStdErrMatch(want);
    test_step.dependOn(&reaching.step);
}

/// The step that runs virke-guard over the calling project: add it to the
/// project's test step. `allow_paths` lists build.zig.zon path dependencies
/// still allowed while a project moves to pinned packages.
pub fn guard(b: *std.Build, virke: *std.Build.Dependency, allow_paths: []const []const u8) *std.Build.Step {
    return guardWith(b, virke, .{ .allow_paths = allow_paths });
}

pub const GuardOptions = struct {
    /// build.zig.zon path dependencies still allowed (see guard).
    allow_paths: []const []const u8 = &.{},
    /// Files, from the project root, that may spell out live system paths
    /// (/run, /sys/fs/bpf) besides runtime_ctx.zig and paths.zig, while a
    /// project moves them onto virke's runtime_ctx.
    allow_live: []const []const u8 = &.{},
};

/// guard with every option.
pub fn guardWith(b: *std.Build, virke: *std.Build.Dependency, o: GuardOptions) *std.Build.Step {
    const run = b.addRunArtifact(virke.artifact("virke-guard"));
    run.setName("virke-guard");
    run.addDirectoryArg(b.path("."));
    run.addDirectoryArg(virke.path("src"));
    for (o.allow_paths) |p| run.addArgs(&.{ "--allow-path", p });
    for (o.allow_live) |p| run.addArgs(&.{ "--allow-live", p });
    // Its input is the whole tree, so it runs every time; it takes milliseconds.
    run.has_side_effects = true;
    return &run.step;
}

/// What the bench executable and a -Dprofile build add to a release build:
/// symbols and frame pointers, so perf, samply and Tracy unwind whole call
/// stacks. The optimize mode stays the one the project ships.
pub const Profile = struct {
    strip: bool = false,
    omit_frame_pointer: bool = false,
};
pub const profile: Profile = .{};

/// -Dprofile=true: a project builds its binaries as `profile` says, to
/// profile the whole program (zig build -Dprofile --release=safe, then
/// perf record or samply on it). Null without it. Declare it once, in the
/// project's build function.
pub fn profileOption(b: *std.Build) ?Profile {
    const on = b.option(bool, "profile", "keep symbols and frame pointers, for perf, samply and Tracy") orelse false;
    return if (on) profile else null;
}

pub const BenchOptions = struct {
    /// Names the results directory, $XDG_STATE_HOME/virke/bench/<project>.
    project: []const u8,
    /// bench/main.zig: `pub fn main(init: std.process.Init) !u8` that runs
    /// virke's bench.Harness.
    root_source_file: std.Build.LazyPath,
    target: std.Build.ResolvedTarget,
    /// The mode the project ships, which the benchmarks measure.
    optimize: std.builtin.OptimizeMode = .ReleaseFast,
    /// The project modules the benchmarks import, created in `optimize`
    /// with `profile`'s strip and omit_frame_pointer.
    imports: []const std.Build.Module.Import = &.{},
    link_libc: ?bool = null,
    /// The baseline, from the project root.
    baseline: []const u8 = "bench/baseline.json",
    /// Binaries whose size bench records as metric size/<name>, so the
    /// perf gate catches a binary that grew.
    sizes: []const Size = &.{},
    /// The alloc module the harness counts with, when an import already
    /// uses one (sim imports alloc): a file belongs to one module, so the
    /// harness shares it. Null builds one in `optimize`.
    alloc: ?*std.Build.Module = null,

    pub const Size = struct { name: []const u8, artifact: *std.Build.Step.Compile };
};

/// The standard performance steps, around the project's bench/main.zig:
///
///   zig build bench               run every case, compare with the baseline, report
///   zig build perf                the same, exit 1 on a regression (check.sh)
///   zig build check-allocations   exit 1 when a case allocates past its max_allocs
///   zig build profile             perf record the cases; zig-out/profile/report.txt
///                                 and perf.script (Firefox Profiler)
///
/// Arguments after -- go to the harness: --filter S, --long, --save-baseline.
pub fn benchSteps(b: *std.Build, virke: *std.Build.Dependency, o: BenchOptions) void {
    benchStepsWith(b, .{
        .src = virke.path("src"),
        .project = o.project,
        .root_source_file = o.root_source_file,
        .target = o.target,
        .optimize = o.optimize,
        .imports = o.imports,
        .link_libc = o.link_libc,
        .baseline = o.baseline,
        .sizes = o.sizes,
        .alloc = o.alloc,
    });
}

const BenchWith = struct {
    /// virke's src, to build the harness in the bench's own mode.
    src: std.Build.LazyPath,
    project: []const u8,
    root_source_file: std.Build.LazyPath,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode = .ReleaseFast,
    imports: []const std.Build.Module.Import = &.{},
    link_libc: ?bool = null,
    baseline: []const u8 = "bench/baseline.json",
    sizes: []const BenchOptions.Size = &.{},
    alloc: ?*std.Build.Module = null,
};

fn benchStepsWith(b: *std.Build, o: BenchWith) void {
    // The harness's timing loop and the tracking allocator are compiled in
    // the bench's mode too, not the project's (Debug would time the loop).
    const opts: std.Build.Module.CreateOptions = .{
        .target = o.target,
        .optimize = o.optimize,
        .strip = profile.strip,
        .omit_frame_pointer = profile.omit_frame_pointer,
        .link_libc = o.link_libc,
    };
    var mo = opts;
    const alloc_mod = o.alloc orelse blk: {
        mo.root_source_file = o.src.path(b, "alloc.zig");
        break :blk b.createModule(mo);
    };
    mo.root_source_file = o.src.path(b, "perf.zig");
    const perf_mod = b.createModule(mo);
    mo.root_source_file = o.src.path(b, "bench.zig");
    const bench_mod = b.createModule(mo);
    bench_mod.addImport("alloc", alloc_mod);
    bench_mod.addImport("perf", perf_mod);
    mo.root_source_file = o.root_source_file;
    const mod = b.createModule(mo);
    mod.addImport("bench", bench_mod);
    mod.addImport("alloc", alloc_mod);
    mod.addImport("perf", perf_mod);
    for (o.imports) |i| mod.addImport(i.name, i.module);
    const exe = b.addExecutable(.{ .name = b.fmt("{s}-bench", .{o.project}), .root_module = mod });
    // Relative to the project root, the runs' working directory: the
    // baseline need not exist yet (--save-baseline writes it).
    const baseline = o.baseline;

    const Step = struct { name: []const u8, desc: []const u8, flags: []const []const u8, sizes: bool };
    for ([_]Step{
        .{ .name = "bench", .desc = "run the benchmarks and compare with bench/baseline.json (-- --filter S --long --save-baseline)", .flags = &.{}, .sizes = true },
        .{ .name = "perf", .desc = "the benchmarks as a gate: exit 1 on a regression against bench/baseline.json (-- --long)", .flags = &.{"--check"}, .sizes = true },
        .{ .name = "check-allocations", .desc = "exit 1 when a benchmark allocates past its max_allocs", .flags = &.{"--allocations"}, .sizes = false },
    }) |s| {
        const run = b.addRunArtifact(exe);
        run.setName(b.fmt("{s}-{s}", .{ o.project, s.name }));
        run.addArgs(&.{ "--project", o.project, "--baseline", baseline });
        run.addArgs(s.flags);
        if (s.sizes) for (o.sizes) |sz| {
            run.addArg("--size");
            run.addPrefixedArtifactArg(b.fmt("{s}=", .{sz.name}), sz.artifact);
        };
        run.addPassthruArgs();
        run.setCwd(b.path("."));
        run.has_side_effects = true;
        run.stdio = .inherit;
        b.step(s.name, s.desc).dependOn(&run.step);
    }

    // profile: perf record over a --long run, then a report of the hot
    // symbols and perf script's text, which profiler.firefox.com opens.
    const out = "zig-out/profile";
    const rec = b.addSystemCommand(&.{
        "sh", "-c",
        \\set -e
        \\out=$1; exe=$2; shift 2
        \\mkdir -p "$out"
        \\# A hybrid machine samples only on a named PMU, and paranoid 2 only user callchains.
        \\ev=$("$exe" --pmu-event 2>&1)
        \\perf record -q -e "$ev" -F 4000 --call-graph fp --user-callchains -o "$out/perf.data" -- "$exe" --long --no-record "$@"
        \\perf report -i "$out/perf.data" --stdio --no-children -g none --percent-limit 0.5 --sort dso,symbol 2>/dev/null > "$out/report.txt"
        \\perf script -i "$out/perf.data" 2>/dev/null > "$out/perf.script"
        \\echo "profile: $out/report.txt (hot symbols), $out/perf.script (profiler.firefox.com), $out/perf.data (perf report)"
        \\grep -v '^#' "$out/report.txt" | grep -v '^$' | head -25
        ,
        "_",  out,
    });
    rec.addArtifactArg(exe);
    rec.addArgs(&.{ "--project", o.project });
    rec.addPassthruArgs();
    rec.setCwd(b.path("."));
    rec.has_side_effects = true;
    rec.stdio = .inherit;
    b.step("profile", "perf record the benchmarks: zig-out/profile/report.txt and perf.script (-- --filter S)").dependOn(&rec.step);
}
