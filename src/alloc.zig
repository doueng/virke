//! An allocator wrapper that measures and enforces: allocation counts, live
//! and peak bytes, a size histogram, a byte budget, and a freeze that turns
//! any allocation after it into a failure or a panic, so a hot path proves
//! it allocates nothing once set up.
//!
//!   var t = alloc.Tracking.init(gpa);
//!   const a = t.allocator();
//!   ... set up with a ...
//!   const before = t.snapshot();
//!   hotPath(a);
//!   try std.testing.expectEqual(0, t.snapshot().since(before).allocs);
//!
//!   t.freeze(.panic);   // from here an allocation panics with its stack
//!
//! Thread-safe: a spin lock guards the counters, held for a few adds.
const std = @import("std");
const Allocator = std.mem.Allocator;
const Alignment = std.mem.Alignment;

/// Buckets of the size histogram: bucket i counts sizes in [2^i, 2^(i+1)),
/// the last everything from 2^(buckets-1) up.
pub const buckets = 32;

pub const Stats = struct {
    /// Successful alloc calls, and remaps that moved (a new block).
    allocs: u64 = 0,
    frees: u64 = 0,
    /// Successful resizes and remaps that kept their address.
    resizes: u64 = 0,
    /// Requests refused: over the budget, frozen, or the parent out of memory.
    failed: u64 = 0,
    /// Bytes requested by allocs and by growth.
    bytes: u64 = 0,
    live: u64 = 0,
    peak: u64 = 0,
    histogram: [buckets]u64 = @splat(0),

    /// What happened between `earlier` and this snapshot. live and peak are
    /// this snapshot's.
    pub fn since(s: Stats, earlier: Stats) Stats {
        std.debug.assert(s.allocs >= earlier.allocs);
        std.debug.assert(s.frees >= earlier.frees);
        std.debug.assert(s.resizes >= earlier.resizes);
        std.debug.assert(s.failed >= earlier.failed);
        std.debug.assert(s.bytes >= earlier.bytes);
        var d = s;
        d.allocs -= earlier.allocs;
        d.frees -= earlier.frees;
        d.resizes -= earlier.resizes;
        d.failed -= earlier.failed;
        d.bytes -= earlier.bytes;
        for (&d.histogram, earlier.histogram) |*h, e| {
            std.debug.assert(h.* >= e);
            h.* -= e;
        }
        return d;
    }

    pub fn format(s: Stats, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.print("{d} allocs, {d} frees, {d} resizes, {d} failed, {d} bytes, {d} live, {d} peak", .{ s.allocs, s.frees, s.resizes, s.failed, s.bytes, s.live, s.peak });
    }
};

pub const Freeze = enum {
    /// Allocations go through.
    open,
    /// An allocation or growth returns error.OutOfMemory and counts as failed.
    fail,
    /// An allocation or growth panics, so Debug and ReleaseSafe show where.
    panic,
};

pub const Tracking = struct {
    parent: Allocator,
    /// Most live bytes allowed; a request past it fails as out of memory.
    budget: ?u64 = null,
    stats: Stats = .{},
    frozen: Freeze = .open,
    lock: std.atomic.Value(bool) = .init(false),

    pub fn init(parent: Allocator) Tracking {
        return .{ .parent = parent };
    }

    pub fn allocator(t: *Tracking) Allocator {
        return .{ .ptr = t, .vtable = &vtable };
    }

    pub fn snapshot(t: *Tracking) Stats {
        t.acquire();
        defer t.release();
        return t.stats;
    }

    pub fn freeze(t: *Tracking, how: Freeze) void {
        t.acquire();
        defer t.release();
        t.frozen = how;
    }

    /// Starts a new peak at the live bytes now.
    pub fn resetPeak(t: *Tracking) void {
        t.acquire();
        defer t.release();
        t.stats.peak = t.stats.live;
    }

    const vtable: Allocator.VTable = .{ .alloc = alloc, .resize = resize, .remap = remap, .free = free };

    fn acquire(t: *Tracking) void {
        while (t.lock.cmpxchgWeak(false, true, .acquire, .monotonic) != null) std.atomic.spinLoopHint();
    }
    fn release(t: *Tracking) void {
        t.lock.store(false, .release);
    }

    /// Whether `grow` more bytes may be taken; counts a refusal.
    fn admit(t: *Tracking, grow: usize) bool {
        t.acquire();
        defer t.release();
        switch (t.frozen) {
            .open => {},
            .fail => {
                t.stats.failed += 1;
                return false;
            },
            .panic => std.debug.panic("allocation of {d} bytes after freeze", .{grow}),
        }
        if (t.budget) |b| if (t.stats.live + grow > b) {
            t.stats.failed += 1;
            return false;
        };
        return true;
    }

    fn counted(t: *Tracking, new_block: bool, old_len: usize, new_len: usize) void {
        t.acquire();
        defer t.release();
        const s = &t.stats;
        if (new_block) {
            s.allocs += 1;
            s.histogram[bucket(new_len)] += 1;
        } else s.resizes += 1;
        if (new_len > old_len) {
            s.bytes += new_len - old_len;
        } else {
            std.debug.assert(s.live >= old_len - new_len);
        }
        s.live = s.live + new_len - old_len;
        s.peak = @max(s.peak, s.live);
        std.debug.assert(s.peak >= s.live);
    }

    fn alloc(ctx: *anyopaque, len: usize, a: Alignment, ra: usize) ?[*]u8 {
        const t: *Tracking = @ptrCast(@alignCast(ctx));
        if (!t.admit(len)) return null;
        const p = t.parent.rawAlloc(len, a, ra) orelse return t.refused();
        t.counted(true, 0, len);
        return p;
    }

    fn resize(ctx: *anyopaque, mem: []u8, a: Alignment, new_len: usize, ra: usize) bool {
        const t: *Tracking = @ptrCast(@alignCast(ctx));
        if (new_len > mem.len and !t.admit(new_len - mem.len)) return false;
        if (!t.parent.rawResize(mem, a, new_len, ra)) return false;
        t.counted(false, mem.len, new_len);
        return true;
    }

    fn remap(ctx: *anyopaque, mem: []u8, a: Alignment, new_len: usize, ra: usize) ?[*]u8 {
        const t: *Tracking = @ptrCast(@alignCast(ctx));
        if (new_len > mem.len and !t.admit(new_len - mem.len)) return null;
        const p = t.parent.rawRemap(mem, a, new_len, ra) orelse return null;
        t.counted(p != mem.ptr, mem.len, new_len);
        return p;
    }

    fn free(ctx: *anyopaque, mem: []u8, a: Alignment, ra: usize) void {
        const t: *Tracking = @ptrCast(@alignCast(ctx));
        t.parent.rawFree(mem, a, ra);
        t.acquire();
        defer t.release();
        t.stats.frees += 1;
        std.debug.assert(t.stats.live >= mem.len);
        t.stats.live -= mem.len;
    }

    fn refused(t: *Tracking) ?[*]u8 {
        t.acquire();
        defer t.release();
        t.stats.failed += 1;
        return null;
    }
};

/// The histogram bucket of a size: floor(log2), capped.
pub fn bucket(len: usize) usize {
    if (len == 0) return 0;
    const b = @min(buckets - 1, std.math.log2_int(usize, len));
    std.debug.assert(b < buckets);
    return b;
}
