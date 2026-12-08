const std = @import("std");
pub fn build(b: *std.Build) void {
    _ = b.path("src/main.zig");
}
