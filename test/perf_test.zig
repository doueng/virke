const std = @import("std");
const perf = @import("perf");
const testing = std.testing;

test "cpu lists" {
    try testing.expect(perf.cpuListHas("0-3", 2));
    try testing.expect(!perf.cpuListHas("0-3", 4));
    try testing.expect(perf.cpuListHas("0-3,6\n", 6));
    try testing.expect(perf.cpuListHas("4-7", 7));
    try testing.expect(!perf.cpuListHas("", 0));
}

test "fast cores are a non-empty set of online cores" {
    const s = perf.fastCores();
    try testing.expect(s.count() >= 1);
}

test "pinFast pins to a fast core" {
    const cpu = perf.pinFast() orelse return error.SkipZigTest;
    try testing.expect(perf.fastCores().has(cpu));
    try testing.expectEqual(cpu, perf.currentCpu().?);
}

test "counters count instructions of a loop, roughly in proportion" {
    _ = perf.pinFast();
    var c = perf.Counters.open(&perf.all_events) catch return error.SkipZigTest;
    defer c.close();
    var sums: [2]u64 = undefined;
    for ([_]u64{ 100_000, 1_000_000 }, 0..) |n, i| {
        c.start();
        for (0..n) |k| std.mem.doNotOptimizeAway(k);
        const v = c.stop();
        sums[i] = v.instructions orelse return error.SkipZigTest;
        try testing.expect((v.cycles orelse 1) > 0);
    }
    // Ten times the loop is about ten times the instructions.
    const ratio = @as(f64, @floatFromInt(sums[1])) / @as(f64, @floatFromInt(sums[0]));
    try testing.expect(ratio > 8 and ratio < 12);
}
