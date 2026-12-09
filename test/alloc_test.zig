const std = @import("std");
const alloc = @import("alloc");
const testing = std.testing;

test "counts allocations, frees, live and peak bytes, and sizes" {
    var t = alloc.Tracking.init(testing.allocator);
    const a = t.allocator();
    const x = try a.alloc(u8, 100);
    const y = try a.alloc(u8, 1000);
    a.free(x);
    const s = t.snapshot();
    try testing.expectEqual(2, s.allocs);
    try testing.expectEqual(1, s.frees);
    try testing.expectEqual(1100, s.bytes);
    try testing.expectEqual(1000, s.live);
    try testing.expectEqual(1100, s.peak);
    try testing.expectEqual(1, s.histogram[alloc.bucket(100)]);
    try testing.expectEqual(1, s.histogram[alloc.bucket(1000)]);
    a.free(y);
    try testing.expectEqual(0, t.snapshot().live);
}

test "since gives what a region did" {
    var t = alloc.Tracking.init(testing.allocator);
    const a = t.allocator();
    var list: std.ArrayList(u32) = .empty;
    defer list.deinit(a);
    try list.ensureTotalCapacity(a, 64);
    const before = t.snapshot();
    for (0..list.capacity) |i| list.appendAssumeCapacity(@intCast(i));
    try testing.expectEqual(0, t.snapshot().since(before).allocs);
    try list.append(a, 1);
    const d = t.snapshot().since(before);
    try testing.expect(d.allocs + d.resizes >= 1);
}

test "a budget refuses what would pass it" {
    var t = alloc.Tracking.init(testing.allocator);
    t.budget = 256;
    const a = t.allocator();
    const x = try a.alloc(u8, 200);
    defer a.free(x);
    try testing.expectError(error.OutOfMemory, a.alloc(u8, 100));
    try testing.expectEqual(1, t.snapshot().failed);
    const y = try a.alloc(u8, 56);
    a.free(y);
}

test "freeze(.fail) turns allocations into OutOfMemory and frees still work" {
    var t = alloc.Tracking.init(testing.allocator);
    const a = t.allocator();
    const x = try a.alloc(u8, 10);
    t.freeze(.fail);
    try testing.expectError(error.OutOfMemory, a.alloc(u8, 1));
    a.free(x);
    t.freeze(.open);
    const y = try a.alloc(u8, 1);
    a.free(y);
    const s = t.snapshot();
    try testing.expectEqual(1, s.failed);
    try testing.expectEqual(0, s.live);
}

test "growth in place counts as a resize, a move as an allocation" {
    var t = alloc.Tracking.init(testing.allocator);
    const a = t.allocator();
    var buf = try a.alloc(u8, 16);
    buf = try a.realloc(buf, 4096);
    const s = t.snapshot();
    // In place: alloc and resize. Moved: two allocs (and a free if copied).
    try testing.expectEqual(2, s.allocs + s.resizes);
    try testing.expectEqual(4096, s.live);
    a.free(buf);
}
