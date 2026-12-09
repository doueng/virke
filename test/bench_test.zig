const std = @import("std");
const bench = @import("bench");
const testing = std.testing;

test "median and mad" {
    const a = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const xs = [_]f64{ 5, 1, 3, 2, 4 };
    try testing.expectEqual(3, bench.median(arena.allocator(), &xs));
    try testing.expectEqual(1, bench.mad(arena.allocator(), &xs));
    try testing.expectEqual(2.5, bench.median(arena.allocator(), &[_]f64{ 1, 2, 3, 4 }));
}

test "Mann-Whitney tells shifted samples apart and not same ones" {
    const xs = [_]f64{ 10, 11, 10.5, 10.2, 10.8, 10.1, 10.9, 10.4, 10.6, 10.3 };
    var ys: [10]f64 = undefined;
    for (&ys, xs) |*y, x| y.* = x + 2;
    try testing.expect(bench.mannWhitneyP(&xs, &ys) < 0.001);
    try testing.expect(bench.mannWhitneyP(&xs, &xs) > 0.9);
    // Too few to tell.
    try testing.expectEqual(1, bench.mannWhitneyP(xs[0..2], ys[0..2]));
}

fn result(median: f64, insn: ?f64, allocs: ?f64, samples: []const f64) bench.Result {
    return .{ .name = "x", .median = median, .samples = samples, .instructions = insn, .instructions_mad = 0, .allocs = allocs };
}

fn withCycles(r: bench.Result, cycles: []const f64) bench.Result {
    var x = r;
    x.cycle_samples = cycles;
    x.cycles = cycles[cycles.len / 2];
    return x;
}

const base_t = [_]f64{ 100, 101, 99, 100, 102, 98, 100, 101, 99, 100, 100 };
const slow_t = [_]f64{ 130, 131, 129, 130, 132, 128, 130, 131, 129, 130, 130 };
const tad_t = [_]f64{ 110, 111, 109, 110, 112, 108, 110, 111, 109, 110, 110 };

test "the gate: more instructions fail, the same pass" {
    const base = result(100, 1000, 0, &base_t);
    try testing.expectEqual(.ok, bench.compare(result(100, 1010, 0, &base_t), base, .fast, true, .{}).verdict);
    try testing.expectEqual(.regression, bench.compare(result(100, 1100, 0, &base_t), base, .fast, true, .{}).verdict);
}

test "the gate: any more allocations per op fail" {
    const base = result(100, 1000, 0, &base_t);
    try testing.expectEqual(.regression, bench.compare(result(100, 1000, 1, &base_t), base, .fast, true, .{}).verdict);
    const amortized = result(100, 1000, 0.5, &base_t);
    try testing.expectEqual(.ok, bench.compare(result(100, 1000, 0.502, &base_t), amortized, .fast, true, .{}).verdict);
}

test "the gate: time warns in a fast run with counters, fails in a long one" {
    const base = result(100, 1000, 0, &base_t);
    try testing.expectEqual(.slower, bench.compare(result(130, 1000, 0, &slow_t), base, .fast, true, .{}).verdict);
    try testing.expectEqual(.regression, bench.compare(result(130, 1000, 0, &slow_t), base, .long, true, .{}).verdict);
    // 10% slower: within the fast run's 25%, past the long run's 5%.
    try testing.expectEqual(.ok, bench.compare(result(110, 1000, 0, &tad_t), base, .fast, true, .{}).verdict);
    try testing.expectEqual(.regression, bench.compare(result(110, 1000, 0, &tad_t), base, .long, true, .{}).verdict);
    // Without counters the fast run gates on time.
    try testing.expectEqual(.regression, bench.compare(result(130, null, 0, &slow_t), result(100, null, 0, &base_t), .fast, true, .{}).verdict);
    // On another machine time is not compared.
    try testing.expectEqual(.ok, bench.compare(result(130, 1000, 0, &slow_t), base, .long, false, .{}).verdict);
    try testing.expectEqual(.faster, bench.compare(result(100, 1000, 0, &base_t), result(130, 1000, 0, &slow_t), .long, true, .{}).verdict);
}

test "the gate: with cycles, a slower clock is not a regression and more cycles are" {
    const base = withCycles(result(100, 1000, 0, &base_t), &base_t);
    // Time 30% up at the same cycles: the core ran slower; ok.
    try testing.expectEqual(.ok, bench.compare(withCycles(result(130, 1000, 0, &slow_t), &base_t), base, .long, true, .{}).verdict);
    // Cycles 30% up: a regression in a long run, a warning in a fast one.
    try testing.expectEqual(.regression, bench.compare(withCycles(result(100, 1000, 0, &base_t), &slow_t), base, .long, true, .{}).verdict);
    try testing.expectEqual(.slower, bench.compare(withCycles(result(100, 1000, 0, &base_t), &slow_t), base, .fast, true, .{}).verdict);
}

test "the gate: a metric past its tolerance fails; a new case is new" {
    const m = bench.Result{ .name = "size/x", .kind = .metric, .median = 1000, .tolerance = 0.02 };
    var bigger = m;
    bigger.median = 1030;
    var same = m;
    same.median = 1015;
    try testing.expectEqual(.regression, bench.compare(bigger, m, .fast, true, .{}).verdict);
    try testing.expectEqual(.ok, bench.compare(same, m, .fast, true, .{}).verdict);
    try testing.expectEqual(.new, bench.compare(m, null, .fast, true, .{}).verdict);
}

test "a report survives JSON" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const r: bench.Report = .{ .project = "p", .mode = .long, .host = "h", .cpu = 7, .pmu = "apple_firestorm_pmu", .counters = true, .results = &.{result(1, 2, 0, &base_t)} };
    const text = try std.json.Stringify.valueAlloc(a, r, .{});
    const back = bench.parseReport(a, text).?;
    try testing.expectEqualStrings("p", back.project);
    try testing.expectEqual(.long, back.mode);
    try testing.expectEqual(7, back.cpu.?);
    try testing.expectEqual(2, back.results[0].instructions.?);
    try testing.expectEqual(base_t.len, back.results[0].samples.len);
    try testing.expect(bench.parseReport(a, "{\"schema\":\"other\"}") == null);
}
