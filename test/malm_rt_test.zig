//! Properties of the shared Malm runtime against i128 arithmetic: what the
//! modules that import it compute must not depend on whether they carry a
//! copy of the helpers or import this one.
const std = @import("std");
const rt = @import("malm_rt");
const sys = @import("sys");
const linux = std.os.linux;

fn seed() u64 {
    if (sys.getenv("VIRKE_PBT_SEED")) |s| return std.fmt.parseInt(u64, s, 0) catch 0;
    var rnd: [8]u8 = undefined;
    _ = linux.getrandom(&rnd, rnd.len, 0);
    return std.mem.readInt(u64, &rnd, .little);
}

/// Edges first: MIN, -1 and 0 are where Zig's @rem and Malm's rem differ.
fn draw(r: std.Random, comptime T: type) T {
    const edges = [_]T{ std.math.minInt(T), std.math.maxInt(T), 0, 1, if (@typeInfo(T).int.signedness == .signed) -1 else 2 };
    return if (r.uintLessThan(u8, 4) == 0) edges[r.uintLessThan(usize, edges.len)] else r.int(T);
}

fn checkRem(r: std.Random, comptime T: type, reach_min_neg1: *usize) !void {
    const a = draw(r, T);
    const b = draw(r, T);
    if (b == 0) return;
    const want: i128 = if (@typeInfo(T).int.signedness == .signed and b == -1) 0 else @rem(@as(i128, a), @as(i128, b));
    if (@typeInfo(T).int.signedness == .signed and a == std.math.minInt(T) and b == -1) reach_min_neg1.* += 1;
    try std.testing.expectEqual(want, @as(i128, rt.mrem(a, b)));
}

fn checkShift(r: std.Random, comptime T: type) !void {
    const a = draw(r, T);
    const n: T = @intCast(r.uintLessThan(u8, @bitSizeOf(T)));
    const U = @Int(.unsigned, @bitSizeOf(T));
    const want_shl: T = @bitCast(@as(U, @truncate(@as(u256, @as(U, @bitCast(a))) << @intCast(n))));
    try std.testing.expectEqual(want_shl, rt.mshl(a, n));
    try std.testing.expectEqual(a >> @intCast(n), rt.mshr(a, n));
}

test "PBT: mrem matches truncated remainder and gives 0 for a -1 divisor; shifts in range match their bit patterns" {
    const s = seed();
    errdefer std.debug.print("malm_rt PBT seed: VIRKE_PBT_SEED={d}\n", .{s});
    var prng = std.Random.DefaultPrng.init(s);
    const r = prng.random();
    var reach_min_neg1: usize = 0;
    for (0..4000) |_| {
        try checkRem(r, i8, &reach_min_neg1);
        try checkRem(r, i64, &reach_min_neg1);
        try checkRem(r, u32, &reach_min_neg1);
        try checkShift(r, i16);
        try checkShift(r, u64);
    }
    // The case that once hung (MIN rem -1) must be drawn, or the property says nothing about it.
    try std.testing.expect(reach_min_neg1 > 0);
}

test "PBT: element access and sub-slices in bounds read what Zig indexing reads" {
    const s = seed();
    errdefer std.debug.print("malm_rt PBT seed: VIRKE_PBT_SEED={d}\n", .{s});
    var prng = std.Random.DefaultPrng.init(s);
    const r = prng.random();
    var arr: [17]i32 = undefined;
    for (&arr) |*x| x.* = r.int(i32);
    for (0..2000) |_| {
        const i: i64 = @intCast(r.uintLessThan(usize, arr.len));
        try std.testing.expectEqual(arr[@intCast(i)], rt.maget(&arr, i));
        try std.testing.expectEqual(&arr[@intCast(i)], rt.magetp(&arr, i));
        const sl: []const i32 = arr[0..];
        try std.testing.expectEqual(arr[@intCast(i)], rt.msget(sl, i));
        const lo = r.uintLessThan(usize, arr.len + 1);
        const hi = lo + r.uintLessThan(usize, arr.len + 1 - lo);
        try std.testing.expectEqualSlices(i32, arr[lo..hi], rt.msub(i32, sl, lo, hi));
        const v = r.int(i32);
        const out = rt.maset(arr, i, v);
        for (out, 0..) |x, k| try std.testing.expectEqual(if (k == i) v else arr[k], x);
    }
}
