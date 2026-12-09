//! virke's own benchmarks: the harness on small known work, so
//! `zig build bench` here shows what a project's output looks like and
//! `zig build check-allocations` passes on a case that allocates nothing.
const std = @import("std");
const bench = @import("bench");

const Sum = struct {
    xs: []const u64,
    fn op(s: *Sum) void {
        var t: u64 = 0;
        for (s.xs) |x| t +%= x;
        bench.keep(t);
    }
};

const Grow = struct {
    a: std.mem.Allocator,
    fn op(g: *Grow) !void {
        var list: std.ArrayList(u64) = .empty;
        defer list.deinit(g.a);
        for (0..100) |i| try list.append(g.a, i);
        bench.keep(list.items.ptr);
    }
};

pub fn main(init: std.process.Init) !u8 {
    var h = try bench.Harness.init(init);
    defer h.deinit();
    const xs = try init.gpa.alloc(u64, 4096);
    defer init.gpa.free(xs);
    for (xs, 0..) |*x, i| x.* = i;
    var sum: Sum = .{ .xs = xs };
    try h.run("sum/4096", .{ .max_allocs = 0, .bytes = 4096 * 8 }, &sum, Sum.op);
    var grow: Grow = .{ .a = h.allocator() };
    try h.run("arraylist/append-100", .{}, &grow, Grow.op);
    return h.finish();
}
