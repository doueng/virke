const std = @import("std");
const trace = @import("trace");

test "zones, frames and plots compile and run, on or off" {
    const z = trace.zone(@src(), "test zone");
    z.value(42);
    z.text("text");
    z.end();
    trace.frame();
    trace.frameNamed("second");
    trace.plot("floats", 1.5);
    trace.plot("ints", @as(i64, -3));
    trace.plot("uints", @as(u64, 3));
    trace.message("hello");
    var ta = trace.Allocator.init(std.testing.allocator);
    const a = ta.allocator();
    const x = try a.alloc(u8, 8);
    a.free(x);
}

test "off, a zone is empty" {
    if (trace.enabled) return error.SkipZigTest;
    try std.testing.expectEqual(0, @sizeOf(trace.Zone));
}
