//! Microbenchmarks with counters, allocation counts and a baseline gate.
//!
//! A project's bench/main.zig:
//!
//!   pub fn main(init: std.process.Init) !void {
//!       var h = try bench.Harness.init(init);
//!       defer h.deinit();
//!       var p: Parser = .init(h.allocator());     // the tracked allocator
//!       try h.run("reader/small", .{ .max_allocs = 0, .bytes = src.len }, &p, Parser.parseOnce);
//!       h.metric("binary-bytes", size, .{ .unit = "bytes" });
//!       return h.finish();
//!   }
//!
//! virke's build helper (`benchSteps`) gives it the standard steps:
//!
//!   zig build bench [-- --filter reader --long --save-baseline]
//!   zig build perf  [-- --long]       compare with bench/baseline.json, fail on a regression
//!   zig build check-allocations       fail a case that allocates more than its max_allocs
//!   zig build profile [-- --filter x] perf record, report and a Firefox Profiler file
//!
//! Each case runs on one P-core (perf.pinFast) in samples of a calibrated
//! iteration count, and records per op: the median time and its spread, the
//! user-space instructions, cycles, branches and branch misses (perf.zig),
//! and the allocations and bytes through `allocator()`.
//!
//! The gate (`--check`), per case against the baseline:
//!   - allocations per op up at all (beyond 1%): regression;
//!   - instructions per op up by more than 2% and three spreads: regression.
//!     Instructions barely move with load, so the fast run gates on them;
//!   - speed: Mann-Whitney U over the samples' cycles per op (time where
//!     there are no counters: the P-core's clock moves with load and heat,
//!     cycles do not), p < 0.01 and the median up by more than 5% (--long)
//!     or 10% (fast; 25% for time): a regression in --long or where there
//!     are no counters, else a warning. Only on the machine and PMU the
//!     baseline came from;
//!   - a metric up by more than its tolerance: regression.
//! Each run is written as JSON (schema virke-bench/1) to
//! $XDG_STATE_HOME/virke/bench/<project>/latest.json and runs/<time>.json,
//! and the baseline is the same format, so tools read one shape. A fast run
//! compares with bench/baseline.json, a long one with bench/baseline-long.json.
const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const alloc = @import("alloc");
const perf = @import("perf");

pub const schema = "virke-bench/1";

/// Hide a value from the optimizer, so the work that made it stays.
pub inline fn keep(v: anytype) void {
    std.mem.doNotOptimizeAway(v);
}

pub const Case = struct {
    /// Most allocations per op check-allocations allows (0 on a hot path);
    /// null leaves the case out of that check.
    max_allocs: ?f64 = null,
    /// Bytes one op processes, for a throughput column.
    bytes: ?u64 = null,
};

pub const MetricOptions = struct {
    unit: []const u8 = "",
    /// How far above the baseline still passes, as a fraction.
    tolerance: f64 = 0.02,
};

pub const Mode = enum { fast, long };

/// Allocations outside Zig's allocators, such as a runtime's own GC heap:
/// a project sets Harness.probe to a function returning its running totals,
/// and allocs/op and alloc_bytes/op add their growth to the tracked
/// allocator's.
pub const Probe = struct { allocs: u64 = 0, bytes: u64 = 0 };

/// One case or metric of a run; the JSON shape of results[].
pub const Result = struct {
    name: []const u8,
    kind: enum { bench, metric } = .bench,
    /// ns for a bench (per op), the metric's unit else.
    unit: []const u8 = "ns",
    iters: u64 = 0,
    /// Per-op time of each sample, or the metric's value.
    samples: []const f64 = &.{},
    /// Per-op cycles of each sample, when counted.
    cycle_samples: []const f64 = &.{},
    median: f64 = 0,
    /// Median absolute deviation of the samples.
    mad: f64 = 0,
    instructions: ?f64 = null,
    instructions_mad: ?f64 = null,
    cycles: ?f64 = null,
    cycles_mad: ?f64 = null,
    branches: ?f64 = null,
    branch_misses: ?f64 = null,
    allocs: ?f64 = null,
    alloc_bytes: ?f64 = null,
    peak_bytes: ?u64 = null,
    bytes: ?u64 = null,
    max_allocs: ?f64 = null,
    tolerance: ?f64 = null,
};

/// A run; the JSON document.
pub const Report = struct {
    schema: []const u8 = schema,
    project: []const u8 = "",
    mode: Mode = .fast,
    unix_time: i64 = 0,
    host: []const u8 = "",
    /// The core the run was pinned to, null when it could not pin.
    cpu: ?u32 = null,
    /// The PMU of that core (apple_firestorm_pmu), "cpu" on a machine with one.
    pmu: []const u8 = "",
    counters: bool = false,
    zig: []const u8 = builtin.zig_version_string,
    optimize: []const u8 = @tagName(builtin.mode),
    results: []const Result = &.{},
};

pub const Verdict = enum { ok, new, faster, slower, regression };

pub const Comparison = struct {
    verdict: Verdict = .ok,
    /// Why, for a regression or a warning: "instructions +4.1%".
    reason_buf: [96]u8 = undefined,
    reason_len: usize = 0,
    time_delta: ?f64 = null,
    /// Cycles per op where both runs have them, else time: what the speed gate compares.
    speed_delta: ?f64 = null,
    by_cycles: bool = false,
    insn_delta: ?f64 = null,
    p: ?f64 = null,

    pub fn reason(c: *const Comparison) []const u8 {
        return c.reason_buf[0..c.reason_len];
    }
    fn set(c: *Comparison, v: Verdict, comptime fmt: []const u8, args: anytype) void {
        // A regression outranks a warning, which outranks the rest.
        if (@backingInt(v) < @backingInt(c.verdict)) return;
        c.verdict = v;
        const s: []const u8 = std.fmt.bufPrint(&c.reason_buf, fmt, args) catch "";
        c.reason_len = s.len;
    }
};

pub const Thresholds = struct {
    insn: f64 = 0.02,
    time_fast: f64 = 0.25,
    cycles_fast: f64 = 0.10,
    time_long: f64 = 0.05,
    alpha: f64 = 0.01,
};

/// Compares a result with its baseline. `same_machine` allows comparing time.
pub fn compare(cur: Result, base: ?Result, mode: Mode, same_machine: bool, th: Thresholds) Comparison {
    var c: Comparison = .{};
    const b = base orelse {
        c.verdict = .new;
        return c;
    };
    if (cur.kind == .metric) {
        const tol = cur.tolerance orelse th.insn;
        if (b.median > 0) c.time_delta = cur.median / b.median - 1;
        if (cur.median > b.median * (1 + tol) + 1e-9)
            c.set(.regression, "{s} {d} over {d} (+{d:.1}%)", .{ cur.name, cur.median, b.median, (c.time_delta orelse 0) * 100 });
        return c;
    }
    if (cur.allocs) |ca| if (b.allocs) |ba| {
        if (ca > ba * 1.01 + 0.01) c.set(.regression, "allocs/op {d:.2} over {d:.2}", .{ ca, ba });
    };
    var insn_gate = false;
    if (cur.instructions) |ci| if (b.instructions) |bi| if (bi > 0) {
        insn_gate = true;
        c.insn_delta = ci / bi - 1;
        const spread = 3 * ((b.instructions_mad orelse 0) / bi + (cur.instructions_mad orelse 0) / @max(ci, 1));
        if (c.insn_delta.? > @max(th.insn, spread))
            c.set(.regression, "instructions/op +{d:.1}%", .{c.insn_delta.? * 100});
    };
    if (b.median > 0) c.time_delta = cur.median / b.median - 1;
    // Speed: cycles per op where both runs counted them, since the M1's
    // P-core clock moves between 0.6 and 3.2 GHz with load and heat and
    // time moves with it while cycles do not; time where there are no
    // counters. Either only on the machine and PMU of the baseline.
    const by_cycles = cur.cycle_samples.len >= 3 and b.cycle_samples.len >= 3 and (b.cycles orelse 0) > 0;
    const xs = if (by_cycles) cur.cycle_samples else cur.samples;
    const ys = if (by_cycles) b.cycle_samples else b.samples;
    if (same_machine and xs.len > 0 and ys.len > 0 and b.median > 0) {
        const delta = if (by_cycles) cur.cycles.? / b.cycles.? - 1 else c.time_delta.?;
        c.speed_delta = delta;
        c.by_cycles = by_cycles;
        const p = mannWhitneyP(xs, ys);
        c.p = p;
        // As for instructions: past the case's own spread too, three MADs each side.
        const spread = if (by_cycles)
            3 * ((b.cycles_mad orelse 0) / b.cycles.? + (cur.cycles_mad orelse 0) / @max(cur.cycles.?, 1))
        else
            3 * (b.mad / b.median + cur.mad / @max(cur.median, 1e-9));
        const tol = @max(spread, if (mode == .long) th.time_long else if (by_cycles) th.cycles_fast else th.time_fast);
        const what = if (by_cycles) "cycles" else "time";
        if (p < th.alpha and delta > tol) {
            const v: Verdict = if (mode == .long or !insn_gate) .regression else .slower;
            c.set(v, "{s} +{d:.1}% (p={d:.3})", .{ what, delta * 100, p });
        } else if (p < th.alpha and delta < -tol) {
            c.set(.faster, "{s} {d:.1}%", .{ what, delta * 100 });
        }
    }
    return c;
}

pub const Harness = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    arena: std.heap.ArenaAllocator,
    tracking: alloc.Tracking,
    counters: ?perf.Counters = null,
    report: Report = .{},
    results: std.ArrayList(Result) = .empty,
    environ: *std.process.Environ.Map,
    /// Running allocation totals of a heap the tracked allocator does not see.
    probe: ?*const fn () Probe = null,
    /// Runs before each sample, untimed: a runtime with a collector sets it
    /// to a full collection, so garbage from one case or sample does not
    /// slow the next.
    before_sample: ?*const fn () void = null,
    /// The baseline, loaded at init: a case runs the iterations its baseline
    /// ran, so both do the same work (and a collector the same collections).
    baseline: ?Report = null,
    /// Run each case in a forked child (runIsolated): for a runtime whose
    /// heap only grows, so one case's garbage does not slow the next.
    isolate: bool = false,

    // Options from the command line.
    filter: ?[]const u8 = null,
    check: bool = false,
    allocations: bool = false,
    save_baseline: bool = false,
    baseline_path: ?[]const u8 = null,
    json_path: ?[]const u8 = null,
    record: bool = true,
    /// NAME=PATH pairs: binaries whose size finish records.
    sizes: std.ArrayList([]const u8) = .empty,
    thresholds: Thresholds = .{},

    pub const usage =
        \\usage: bench [--filter S] [--long] [--check] [--allocations]
        \\             [--baseline PATH] [--save-baseline] [--json PATH] [--project NAME] [--no-record]
        \\  --filter S       only cases whose name contains S
        \\  --long           more and longer samples; the time gate tightens to 5%
        \\  --check          compare with the baseline; exit 1 on a regression
        \\  --allocations    only check each case's max_allocs; exit 1 past it
        \\  --save-baseline  write this run as the baseline
        \\  --json PATH      also write the run here
        \\  --no-record      keep it out of $XDG_STATE_HOME/virke/bench
        \\
    ;

    pub fn init(init_: std.process.Init) !Harness {
        var h: Harness = .{
            .gpa = init_.gpa,
            .io = init_.io,
            .arena = .init(init_.gpa),
            .tracking = .init(init_.gpa),
            .environ = init_.environ_map,
        };
        const a = h.arena.allocator();
        h.report.project = "bench";
        const args = try init_.minimal.args.toSlice(a);
        var i: usize = 1;
        while (i < args.len) : (i += 1) {
            const arg: []const u8 = args[i];
            const val = struct {
                fn next(xs: []const [:0]const u8, j: *usize) ![]const u8 {
                    j.* += 1;
                    if (j.* >= xs.len) return error.MissingArgument;
                    return xs[j.*];
                }
            }.next;
            if (eql(arg, "--filter")) h.filter = try val(args, &i) else if (eql(arg, "--long")) h.report.mode = .long else if (eql(arg, "--check")) h.check = true else if (eql(arg, "--allocations")) h.allocations = true else if (eql(arg, "--save-baseline")) h.save_baseline = true else if (eql(arg, "--baseline")) h.baseline_path = try val(args, &i) else if (eql(arg, "--json")) h.json_path = try val(args, &i) else if (eql(arg, "--project")) h.report.project = try val(args, &i) else if (eql(arg, "--no-record")) h.record = false else if (eql(arg, "--pmu-event")) {
                // For perf record: the cycles event of the PMU the run will use.
                _ = perf.pinFast();
                const p = perf.Pmu.forCurrentCpu();
                if (p.type == 0) std.debug.print("cycles:u\n", .{}) else std.debug.print("{s}/cycles/u\n", .{p.name()});
                std.process.exit(0);
            } else if (eql(arg, "--size")) try h.sizes.append(h.gpa, try val(args, &i)) else {
                std.debug.print("bench: unknown argument {s}\n{s}", .{ arg, usage });
                return error.InvalidArgument;
            }
        }
        // A long run has its own baseline (bench/baseline-long.json): runs
        // of a different length amortize collections and caches differently.
        if (h.report.mode == .long) if (h.baseline_path) |p| {
            const stem = if (std.mem.endsWith(u8, p, ".json")) p[0 .. p.len - 5] else p;
            h.baseline_path = try std.fmt.allocPrint(a, "{s}-long.json", .{stem});
        };
        if (!h.save_baseline) if (h.baseline_path) |p| {
            h.baseline = loadReport(h.io, a, p);
        };
        h.report.cpu = perf.pinFast();
        const pmu = perf.Pmu.forCurrentCpu();
        h.report.pmu = try a.dupe(u8, pmu.name());
        h.counters = perf.Counters.open(&perf.all_events) catch null;
        h.report.counters = h.counters != null;
        h.report.unix_time = @intCast(@divFloor(nowNs(.REALTIME), std.time.ns_per_s));
        var host_buf: [256]u8 = undefined;
        h.report.host = try a.dupe(u8, std.mem.trim(u8, readSmall("/proc/sys/kernel/hostname", &host_buf), " \n"));
        return h;
    }

    pub fn deinit(h: *Harness) void {
        if (h.counters) |*c| c.close();
        h.results.deinit(h.gpa);
        h.sizes.deinit(h.gpa);
        h.arena.deinit();
    }

    /// The allocator benchmarks should use: allocations through it count per op.
    pub fn allocator(h: *Harness) std.mem.Allocator {
        return h.tracking.allocator();
    }

    fn probed(h: *Harness) Probe {
        return if (h.probe) |f| f() else .{};
    }

    pub fn selected(h: *Harness, name: []const u8) bool {
        return if (h.filter) |f| std.mem.indexOf(u8, name, f) != null else true;
    }

    /// Runs `op(context)` as one operation of case `name`. op returns void
    /// or an error union of void.
    pub fn run(h: *Harness, name: []const u8, case: Case, context: anytype, comptime op: anytype) !void {
        if (!h.selected(name)) return;
        if (h.allocations) return h.runAllocations(name, case, context, op);
        if (h.isolate) return h.runIsolated(name, case, context, op);
        try h.results.append(h.gpa, try h.measure(name, case, context, op));
    }

    /// Measures a case in a forked child, so what it leaves behind (a grown
    /// heap, warm caches, garbage) cannot change the cases after it, and
    /// what earlier cases left is the same in every run.
    fn runIsolated(h: *Harness, name: []const u8, case: Case, context: anytype, comptime op: anytype) !void {
        var fds: [2]i32 = undefined;
        if (linux.errno(linux.pipe2(&fds, .{ .CLOEXEC = true })) != .SUCCESS) return error.Unexpected;
        const rc = linux.fork();
        if (linux.errno(rc) != .SUCCESS) return error.Unexpected;
        if (rc == 0) {
            _ = linux.close(fds[0]);
            // The parent's counters count the parent: open the child's own.
            if (h.counters) |*c| c.close();
            h.counters = perf.Counters.open(&perf.all_events) catch null;
            const r = h.measure(name, case, context, op) catch linux.exit_group(2);
            const json = std.json.Stringify.valueAlloc(h.arena.allocator(), r, .{}) catch linux.exit_group(3);
            var off: usize = 0;
            while (off < json.len) {
                const n = linux.write(fds[1], json[off..].ptr, json.len - off);
                if (linux.errno(n) != .SUCCESS) linux.exit_group(4);
                off += n;
            }
            linux.exit_group(0);
        }
        _ = linux.close(fds[1]);
        defer _ = linux.close(fds[0]);
        const a = h.arena.allocator();
        var text: std.ArrayList(u8) = .empty;
        var buf: [4096]u8 = undefined;
        while (true) {
            const n = linux.read(fds[0], &buf, buf.len);
            if (linux.errno(n) == .INTR) continue;
            if (linux.errno(n) != .SUCCESS or n == 0) break;
            try text.appendSlice(a, buf[0..n]);
        }
        var status: i32 = 0;
        _ = linux.waitpid(@intCast(rc), &status, 0);
        const r = std.json.parseFromSliceLeaky(Result, a, text.items, .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch {
            std.debug.print("bench: {s} failed in its child (status {d})\n", .{ name, status });
            return error.CaseFailed;
        };
        try h.results.append(h.gpa, r);
    }

    fn measure(h: *Harness, name: []const u8, case: Case, context: anytype, comptime op: anytype) !Result {
        const long = h.report.mode == .long;
        const sample_ns: u64 = if (long) 10 * std.time.ns_per_ms else 2 * std.time.ns_per_ms;
        const n_samples: usize = if (long) 31 else 11;

        // The baseline's iterations, else calibrate: double until a batch
        // takes a tenth of a sample, then scale.
        var iters: u64 = 1;
        const base_iters: u64 = if (h.baseline) |b| if (findResult(b, name)) |r| r.iters else 0 else 0;
        if (base_iters > 0) iters = base_iters else while (true) {
            const t0 = nowNs(.MONOTONIC);
            for (0..iters) |_| try call(op, context);
            const dt: u64 = @intCast(nowNs(.MONOTONIC) - t0);
            if (dt >= sample_ns / 10 or iters >= 1 << 30) {
                iters = @max(1, iters * sample_ns / @max(dt, 1));
                break;
            }
            iters *= 2;
        }
        // One sample untimed: caches, branch predictors and the core's clock settle.
        for (0..iters) |_| try call(op, context);

        const a = h.arena.allocator();
        const times = try a.alloc(f64, n_samples);
        var counts: [perf.all_events.len][]f64 = undefined;
        for (&counts) |*c| c.* = try a.alloc(f64, n_samples);
        h.tracking.resetPeak();
        const before = h.tracking.snapshot();
        const p0 = h.probed();
        for (0..n_samples) |s| {
            if (h.before_sample) |f| f();
            if (h.counters) |*c| c.start();
            const t0 = nowNs(.MONOTONIC);
            for (0..iters) |_| try call(op, context);
            const t1 = nowNs(.MONOTONIC);
            const v: perf.Values = if (h.counters) |*c| c.stop() else .{};
            const fi: f64 = @floatFromInt(iters);
            times[s] = @as(f64, @floatFromInt(t1 - t0)) / fi;
            for (perf.all_events, 0..) |e, k| counts[k][s] = if (v.get(e)) |n| @as(f64, @floatFromInt(n)) / fi else std.math.nan(f64);
        }
        const d = h.tracking.snapshot().since(before);
        const p1 = h.probed();
        const total: f64 = @floatFromInt(iters * n_samples);
        var r: Result = .{
            .name = try a.dupe(u8, name),
            .iters = iters,
            .samples = times,
            .median = median(a, times),
            .mad = mad(a, times),
            .allocs = @as(f64, @floatFromInt(d.allocs + p1.allocs - p0.allocs)) / total,
            .alloc_bytes = @as(f64, @floatFromInt(d.bytes + p1.bytes - p0.bytes)) / total,
            .peak_bytes = d.peak,
            .bytes = case.bytes,
            .max_allocs = case.max_allocs,
        };
        inline for (perf.all_events, 0..) |e, k| {
            if (!std.math.isNan(counts[k][0])) {
                @field(r, @tagName(e)) = median(a, counts[k]);
                if (e == .instructions) r.instructions_mad = mad(a, counts[k]);
                if (e == .cycles) {
                    r.cycle_samples = counts[k];
                    r.cycles_mad = mad(a, counts[k]);
                }
            }
        }
        return r;
    }

    fn runAllocations(h: *Harness, name: []const u8, case: Case, context: anytype, comptime op: anytype) !void {
        const max = case.max_allocs orelse return;
        // The first calls may fill caches and pools; count the ones after.
        for (0..4) |_| try call(op, context);
        const n = 32;
        const before = h.tracking.snapshot();
        const p0 = h.probed();
        for (0..n) |_| try call(op, context);
        const d = h.tracking.snapshot().since(before);
        const p1 = h.probed();
        try h.results.append(h.gpa, .{
            .name = try h.arena.allocator().dupe(u8, name),
            .iters = n,
            .allocs = @as(f64, @floatFromInt(d.allocs + p1.allocs - p0.allocs)) / n,
            .alloc_bytes = @as(f64, @floatFromInt(d.bytes + p1.bytes - p0.bytes)) / n,
            .max_allocs = max,
        });
    }

    /// Records a value measured outside run: a binary's size, a peak RSS.
    pub fn metric(h: *Harness, name: []const u8, value: f64, opts: MetricOptions) !void {
        if (!h.selected(name) or h.allocations) return;
        const a = h.arena.allocator();
        const samples = try a.alloc(f64, 1);
        samples[0] = value;
        try h.results.append(h.gpa, .{
            .name = try a.dupe(u8, name),
            .kind = .metric,
            .unit = try a.dupe(u8, opts.unit),
            .samples = samples,
            .median = value,
            .tolerance = opts.tolerance,
        });
    }

    /// Prints the table, writes the JSON, and returns the exit code: 1 on a
    /// regression with --check or an allocation past its max with
    /// --allocations, else 0.
    pub fn finish(h: *Harness) !u8 {
        for (h.sizes.items) |kv| {
            const eq = std.mem.indexOfScalar(u8, kv, '=') orelse continue;
            const size = fileSize(h.arena.allocator(), kv[eq + 1 ..]) orelse continue;
            try h.metric(try std.fmt.allocPrint(h.arena.allocator(), "size/{s}", .{kv[0..eq]}), @floatFromInt(size), .{ .unit = "bytes" });
        }
        h.report.results = h.results.items;
        var buf: [4096]u8 = undefined;
        var fw = std.Io.File.stdout().writer(h.io, &buf);
        const w = &fw.interface;
        defer w.flush() catch {};
        if (h.allocations) return h.finishAllocations(w);

        const a = h.arena.allocator();
        const baseline = h.baseline;
        try w.print("{s}: {s} run, {s}, {s}", .{ h.report.project, @tagName(h.report.mode), h.report.host, @tagName(builtin.mode) });
        if (h.report.cpu) |c| try w.print(", pinned to cpu{d} ({s})", .{ c, h.report.pmu }) else try w.writeAll(", not pinned");
        if (!h.report.counters) try w.writeAll(", no counters");
        try w.writeAll("\n");
        if (baseline) |b| try w.print("baseline {s} ({s} run, {s}, {s})\n", .{ h.baseline_path.?, @tagName(b.mode), b.host, b.pmu }) else if (h.baseline_path) |p| try w.print("no baseline at {s}: zig build bench -- {s}--save-baseline\n", .{ p, if (h.report.mode == .long) "--long " else "" });
        const same_machine = if (baseline) |b| eql(b.host, h.report.host) and eql(b.pmu, h.report.pmu) else false;
        if (baseline != null and !same_machine) try w.writeAll("baseline from another machine or core: time not compared\n");

        try w.print("{s:<36} {s:>11} {s:>8} {s:>12} {s:>7} {s:>5} {s:>9} {s:>8}  {s}\n", .{ "case", "time/op", "±mad", "insn/op", "IPC", "br%", "allocs/op", "Δspeed", "verdict" });
        var regressions: usize = 0;
        for (h.results.items) |r| {
            const base = if (baseline) |b| findResult(b, r.name) else null;
            const c = compare(r, base, h.report.mode, same_machine, h.thresholds);
            if (c.verdict == .regression) regressions += 1;
            if (r.kind == .metric) {
                try w.print("{s:<36} {d:>11.0} {s:>8} {s:>12} {s:>7} {s:>5} {s:>9} ", .{ r.name, r.median, r.unit, "", "", "", "" });
            } else {
                var tb: [16]u8 = undefined;
                var mb: [16]u8 = undefined;
                var ib: [16]u8 = undefined;
                var pb: [8]u8 = undefined;
                var bb: [8]u8 = undefined;
                var ab: [12]u8 = undefined;
                try w.print("{s:<36} {s:>11} {s:>8} {s:>12} {s:>7} {s:>5} {s:>9} ", .{
                    r.name,
                    fmtNs(&tb, r.median),
                    fmtNs(&mb, r.mad),
                    if (r.instructions) |n| std.fmt.bufPrint(&ib, "{d:.0}", .{n}) catch "" else "-",
                    if (r.instructions != null and r.cycles != null and r.cycles.? > 0) std.fmt.bufPrint(&pb, "{d:.2}", .{r.instructions.? / r.cycles.?}) catch "" else "-",
                    if (r.branch_misses != null and r.branches != null and r.branches.? > 0) std.fmt.bufPrint(&bb, "{d:.1}", .{100 * r.branch_misses.? / r.branches.?}) catch "" else "-",
                    std.fmt.bufPrint(&ab, "{d:.2}", .{r.allocs orelse 0}) catch "",
                });
            }
            if (c.speed_delta orelse c.time_delta) |d| try w.print("{d:>7.1}%  ", .{d * 100}) else try w.print("{s:>8}  ", .{""});
            try w.print("{s}", .{@tagName(c.verdict)});
            if (c.reason_len > 0) try w.print(": {s}", .{c.reason()});
            if (r.bytes) |n| if (r.median > 0) try w.print("  ({d:.0} MB/s)", .{@as(f64, @floatFromInt(n)) / r.median * 1e3});
            try w.writeAll("\n");
        }
        if (baseline) |b| for (b.results) |br| {
            if (h.selected(br.name) and findResultIn(h.results.items, br.name) == null)
                try w.print("{s:<36} gone from this run\n", .{br.name});
        };

        const json = try std.json.Stringify.valueAlloc(a, h.report, .{ .whitespace = .indent_1 });
        if (h.record) if (h.stateDir(a)) |dir| {
            h.writeFile(a, dir, "latest.json", json);
            h.writeFile(a, try std.fmt.allocPrint(a, "{s}/runs", .{dir}), try std.fmt.allocPrint(a, "{d}-{s}.json", .{ h.report.unix_time, @tagName(h.report.mode) }), json);
            try w.print("results: {s}/latest.json\n", .{dir});
        };
        if (h.json_path) |p| h.writeFile(a, null, p, json);
        if (h.save_baseline) if (h.baseline_path) |p| {
            h.writeFile(a, null, p, json);
            try w.print("saved the baseline to {s}\n", .{p});
        };
        if (h.check and baseline == null) {
            try w.writeAll("perf: no baseline to check against\n");
            return 1;
        }
        if (h.check and regressions > 0) {
            try w.print("perf: {d} regression{s} against the baseline\n", .{ regressions, if (regressions == 1) "" else "s" });
            return 1;
        }
        if (h.check) try w.writeAll("perf: no regressions\n");
        return 0;
    }

    fn finishAllocations(h: *Harness, w: *std.Io.Writer) !u8 {
        var over: usize = 0;
        for (h.results.items) |r| {
            const bad = r.allocs.? > r.max_allocs.?;
            if (bad) over += 1;
            try w.print("{s:<36} {d:>8.2} allocs/op (max {d})  {s}\n", .{ r.name, r.allocs.?, r.max_allocs.?, if (bad) "OVER" else "ok" });
        }
        if (over > 0) {
            try w.print("check-allocations: {d} {s} past {s} max\n", .{ over, if (over == 1) "case allocates" else "cases allocate", if (over == 1) "its" else "their" });
            return 1;
        }
        try w.print("check-allocations: {d} cases within their max\n", .{h.results.items.len});
        return 0;
    }

    fn stateDir(h: *Harness, a: std.mem.Allocator) ?[]const u8 {
        const base = if (h.environ.get("XDG_STATE_HOME")) |s| a.dupe(u8, s) catch return null else if (h.environ.get("HOME")) |home| std.fmt.allocPrint(a, "{s}/.local/state", .{home}) catch return null else return null;
        return std.fmt.allocPrint(a, "{s}/virke/bench/{s}", .{ base, h.report.project }) catch null;
    }

    fn writeFile(h: *Harness, a: std.mem.Allocator, dir: ?[]const u8, name: []const u8, data: []const u8) void {
        const cwd = std.Io.Dir.cwd();
        const path = if (dir) |d| std.fmt.allocPrint(a, "{s}/{s}", .{ d, name }) catch return else name;
        if (std.fs.path.dirname(path)) |parent| cwd.createDirPath(h.io, parent) catch |e| {
            std.debug.print("bench: cannot create {s}: {t}\n", .{ parent, e });
            return;
        };
        cwd.writeFile(h.io, .{ .sub_path = path, .data = data }) catch |e|
            std.debug.print("bench: cannot write {s}: {t}\n", .{ path, e });
    }
};

/// Reads a run or baseline; null when it is missing or not one.
pub fn loadReport(io: std.Io, a: std.mem.Allocator, path: []const u8) ?Report {
    const text = std.Io.Dir.cwd().readFileAlloc(io, path, a, .limited(64 << 20)) catch return null;
    return parseReport(a, text);
}

pub fn parseReport(a: std.mem.Allocator, text: []const u8) ?Report {
    const r = std.json.parseFromSliceLeaky(Report, a, text, .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch return null;
    if (!eql(r.schema, schema)) return null;
    return r;
}

fn findResult(r: Report, name: []const u8) ?Result {
    return findResultIn(r.results, name);
}

fn findResultIn(rs: []const Result, name: []const u8) ?Result {
    for (rs) |r| if (eql(r.name, name)) return r;
    return null;
}

fn call(comptime op: anytype, context: anytype) !void {
    const R = @typeInfo(@TypeOf(op)).@"fn".return_type.?;
    if (@typeInfo(R) == .error_union) try op(context) else op(context);
}

fn nowNs(clock: linux.CLOCK) i128 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(clock, &ts);
    return @as(i128, ts.sec) * std.time.ns_per_s + ts.nsec;
}

fn fileSize(a: std.mem.Allocator, path: []const u8) ?u64 {
    const z = a.dupeSentinel(u8, path, 0) catch return null;
    const rc = linux.open(z, .{ .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return null;
    defer _ = linux.close(@intCast(rc));
    const end = linux.lseek(@intCast(rc), 0, linux.SEEK.END);
    if (linux.errno(end) != .SUCCESS) return null;
    return end;
}

fn eql(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

fn readSmall(path: [*:0]const u8, buf: []u8) []const u8 {
    const rc = linux.open(path, .{ .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return "";
    defer _ = linux.close(@intCast(rc));
    const n = linux.read(@intCast(rc), buf.ptr, buf.len);
    if (linux.errno(n) != .SUCCESS) return "";
    return buf[0..n];
}

fn fmtNs(buf: []u8, ns: f64) []const u8 {
    return (if (ns >= 1e9)
        std.fmt.bufPrint(buf, "{d:.2} s", .{ns / 1e9})
    else if (ns >= 1e6)
        std.fmt.bufPrint(buf, "{d:.2} ms", .{ns / 1e6})
    else if (ns >= 1e3)
        std.fmt.bufPrint(buf, "{d:.2} us", .{ns / 1e3})
    else
        std.fmt.bufPrint(buf, "{d:.1} ns", .{ns})) catch "";
}

/// The median; sorts a copy.
pub fn median(a: std.mem.Allocator, xs: []const f64) f64 {
    if (xs.len == 0) return 0;
    const s = a.dupe(f64, xs) catch return xs[0];
    std.mem.sort(f64, s, {}, std.sort.asc(f64));
    const m = s.len / 2;
    return if (s.len % 2 == 1) s[m] else (s[m - 1] + s[m]) / 2;
}

/// The median absolute deviation from the median.
pub fn mad(a: std.mem.Allocator, xs: []const f64) f64 {
    const m = median(a, xs);
    const d = a.alloc(f64, xs.len) catch return 0;
    for (d, xs) |*o, x| o.* = @abs(x - m);
    return median(a, d);
}

/// Two-sided p-value of the Mann-Whitney U test that xs and ys come from
/// the same distribution, by the normal approximation with a tie correction
/// (benchstat's test). 1 when there are too few samples to tell.
pub fn mannWhitneyP(xs: []const f64, ys: []const f64) f64 {
    const n1 = xs.len;
    const n2 = ys.len;
    if (n1 < 3 or n2 < 3 or n1 + n2 > 4096) return 1;
    // Rank the pooled samples, ties sharing their average rank.
    var pooled: [4096]struct { v: f64, x: bool } = undefined;
    for (xs, 0..) |v, i| pooled[i] = .{ .v = v, .x = true };
    for (ys, 0..) |v, i| pooled[n1 + i] = .{ .v = v, .x = false };
    const n = n1 + n2;
    const P = @TypeOf(pooled[0]);
    std.mem.sort(P, pooled[0..n], {}, struct {
        fn lt(_: void, a: P, b: P) bool {
            return a.v < b.v;
        }
    }.lt);
    var r1: f64 = 0;
    var tie_sum: f64 = 0;
    var i: usize = 0;
    while (i < n) {
        var j = i;
        while (j + 1 < n and pooled[j + 1].v == pooled[i].v) j += 1;
        const rank = (@as(f64, @floatFromInt(i + j)) / 2) + 1;
        for (pooled[i .. j + 1]) |p| if (p.x) {
            r1 += rank;
        };
        const t: f64 = @floatFromInt(j - i + 1);
        tie_sum += t * t * t - t;
        i = j + 1;
    }
    const f1: f64 = @floatFromInt(n1);
    const f2: f64 = @floatFromInt(n2);
    const fnn: f64 = @floatFromInt(n);
    const u = r1 - f1 * (f1 + 1) / 2;
    const mu = f1 * f2 / 2;
    const sigma2 = f1 * f2 / 12 * ((fnn + 1) - tie_sum / (fnn * (fnn - 1)));
    if (sigma2 <= 0) return 1;
    const z = @max(0, @abs(u - mu) - 0.5) / @sqrt(sigma2);
    return erfc(z / std.math.sqrt2);
}

/// erfc by Abramowitz and Stegun 7.1.26 (error under 1.5e-7).
fn erfc(x: f64) f64 {
    const t = 1 / (1 + 0.3275911 * x);
    const poly = t * (0.254829592 + t * (-0.284496736 + t * (1.421413741 + t * (-1.453152027 + t * 1.061405429))));
    return poly * @exp(-x * x);
}
