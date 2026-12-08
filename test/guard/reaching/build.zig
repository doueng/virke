const std = @import("std");
pub fn build(b: *std.Build) void {
    _ = b.path("x");
    const dir = "../snabb/runtime/main.zig";
    _ = dir;
}
