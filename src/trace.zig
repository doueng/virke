//! Tracy zones, frames and plots that cost nothing unless the build turns
//! them on: with virke's `tracy` option off (the default) every call is an
//! empty inline function and ztracy is not even fetched.
//!
//!   const trace = @import("trace");
//!   fn macroexpand(...) !Value {
//!       const z = trace.zone(@src(), "macroexpand");
//!       defer z.end();
//!       ...
//!   }
//!   trace.frame();                       // once per frame (Tern, segel)
//!   trace.plot("gc live bytes", live);
//!
//! Build with -Dtracy=true (the project passes it on to virke), run, and
//! capture with tracy-capture -o run.tracy; tracy-csvexport run.tracy
//! prints every zone's count, total, mean and spread (docs/zig-perf-tooling.html
//! in ~/guix). The client is Tracy 0.15 (ztracy's), so the viewer must be
//! 0.15 too.
const std = @import("std");
const options = @import("virke_trace_options");

pub const enabled = options.tracy;
const z = if (enabled) @import("ztracy") else struct {};

pub const Zone = struct {
    ctx: if (enabled) z.ZoneCtx else void,

    pub inline fn end(self: Zone) void {
        if (enabled) self.ctx.End();
    }
    /// A number shown with this zone instance (a size, a count).
    pub inline fn value(self: Zone, v: u64) void {
        if (enabled) self.ctx.Value(v);
    }
    /// Text shown with this zone instance (a file name, a command).
    pub inline fn text(self: Zone, t: []const u8) void {
        if (enabled) self.ctx.Text(t);
    }
};

/// Opens a zone named `name` at `src`; end it with `defer z.end()`.
pub inline fn zone(comptime src: std.builtin.SourceLocation, comptime name: [:0]const u8) Zone {
    return .{ .ctx = if (enabled) z.ZoneN(src, name) else {} };
}

/// Marks the end of a frame on the main frame timeline.
pub inline fn frame() void {
    if (enabled) z.FrameMark();
}

/// Marks the end of a frame on a named timeline (a second output).
pub inline fn frameNamed(comptime name: [:0]const u8) void {
    if (enabled) z.FrameMarkNamed(name);
}

/// Adds a point to a plot: memory, queue depth, a GC's pause.
pub inline fn plot(comptime name: [:0]const u8, v: anytype) void {
    if (!enabled) return;
    switch (@typeInfo(@TypeOf(v))) {
        .float, .comptime_float => z.PlotF(name, @floatCast(v)),
        .int, .comptime_int => if (v < 0) z.PlotI(name, @intCast(v)) else z.PlotU(name, @intCast(v)),
        else => @compileError("plot takes a number"),
    }
}

pub inline fn message(t: []const u8) void {
    if (enabled) z.Message(t);
}

pub inline fn threadName(comptime name: [:0]const u8) void {
    if (enabled) z.SetThreadName(name);
}

/// Wraps an allocator so Tracy's memory view sees its allocations; with
/// Tracy off it is the allocator itself.
pub const Allocator = if (enabled) z.TracyAllocator else struct {
    parent: std.mem.Allocator,
    pub fn init(parent: std.mem.Allocator) @This() {
        return .{ .parent = parent };
    }
    pub fn allocator(self: *@This()) std.mem.Allocator {
        return self.parent;
    }
};
