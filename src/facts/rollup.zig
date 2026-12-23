//! Which datoms of a warm segment (older than `warm_after_ns`) survive its
//! roll-up. High-frequency telemetry keeps, for every entity, attribute and
//! UTC hour, the datoms holding the lowest, the highest and the newest value;
//! every other fact is kept as it is.
//!
//! The survivors are datoms the producers wrote, not computed summaries, so
//! types, tx_seq order and every reader stay as they were. Lowest, highest and
//! newest also compose: rolling up parts and then the merged parts gives what
//! rolling up everything at once gives. A percentile would not, and an hour can
//! be split between two segments that merge later.
const std = @import("std");
const fmt = @import("format.zig");

pub const warm_after_ns: i64 = 48 * std.time.ns_per_hour;

/// Attributes sampled so often that an hour of them says little more than its
/// extremes. Dropping datoms cannot be undone, so an attribute missing here is
/// kept whole; a null name takes the whole namespace, a trailing `*` a prefix.
const telemetry = [_]struct { ns: []const u8, name: ?[]const u8 }{
    .{ .ns = "proc", .name = null },
    .{ .ns = "segel", .name = "frame-*" },
    .{ .ns = "segel", .name = "checkpoint" },
};

pub fn isTelemetry(ns: []const u8, name: []const u8) bool {
    for (telemetry) |t| {
        if (!std.mem.eql(u8, ns, t.ns)) continue;
        const want = t.name orelse return true;
        if (std.mem.endsWith(u8, want, "*")) {
            if (std.mem.startsWith(u8, name, want[0 .. want.len - 1])) return true;
        } else if (std.mem.eql(u8, name, want)) return true;
    }
    return false;
}

pub fn isWarm(max_tx_ns: i64, now_ns: i64) bool {
    return max_tx_ns < now_ns -| warm_after_ns;
}

/// Val keys order values only within one of these.
const ValClass = enum(u8) {
    int,
    float,
    nan,
    immediate,
    unordered,

    /// Whether lowest and highest mean anything here.
    fn ordered(c: ValClass) bool {
        return c != .nan and c != .unordered;
    }
};

fn valClass(d: fmt.Datom, arena: []const u8) ValClass {
    return switch (d.val_kind) {
        .snabb_imm => if (fmt.snabbIsFix(d.val_raw)) .int else .immediate,
        .f64_inline => floatClass(@bitCast(d.val_raw)),
        .snabb_leaf => blk: {
            const off: usize = @intCast(d.val_raw);
            if (off + @sizeOf(fmt.SnabbObj) > arena.len) break :blk .unordered;
            const obj: *const fmt.SnabbObj = @ptrCast(@alignCast(arena.ptr + off));
            break :blk switch (obj.tag) {
                fmt.SNABB_TAG_LONG => .int,
                fmt.SNABB_TAG_DOUBLE => if (off + @sizeOf(fmt.SnabbDouble) <= arena.len)
                    floatClass(@as(*const fmt.SnabbDouble, @ptrCast(@alignCast(arena.ptr + off))).v)
                else
                    .unordered,
                else => .unordered,
            };
        },
        .kw_id, .flat_blob, .entity_ref => .unordered,
    };
}

/// A NaN's key lies beyond every number's, so among them it would take the
/// place of the hour's real extreme.
fn floatClass(v: f64) ValClass {
    return if (std.math.isNan(v)) .nan else .float;
}

const Bucket = struct { entity: u64, hour: i64, attr_id: u32, class: ValClass };

const Survivors = struct { low: usize, high: usize, newest: usize };

/// Sets `keep[i]` for every datom of `tlog` that a roll-up leaves on disk.
pub fn select(
    gpa: std.mem.Allocator,
    tlog: []const fmt.Datom,
    arena: []const u8,
    dict: []const fmt.DictSlot,
    keep: []bool,
) error{OutOfMemory}!void {
    std.debug.assert(keep.len == tlog.len);
    const rolls = try gpa.alloc(bool, dict.len);
    defer gpa.free(rolls);
    for (dict, rolls) |ds, *r| {
        const s = arena[ds.str_off..][0 .. @as(usize, ds.ns_len) + ds.name_len];
        r.* = isTelemetry(s[0..ds.ns_len], s[ds.ns_len..]);
    }

    var buckets: std.AutoHashMapUnmanaged(Bucket, Survivors) = .{};
    defer buckets.deinit(gpa);
    for (tlog, keep, 0..) |d, *k, i| {
        k.* = !(d.attr_id < rolls.len and rolls[d.attr_id]) or
            // A retraction or tombstone changes what an as-of query answers.
            (d.op != .assert and d.op != .keyframe) or
            // Someone waited for this one to reach the disk (segel's
            // checkpoint before a restart); rings never set the flag.
            d.flags & fmt.FLAG_DURABLE_SYNC != 0;
        if (k.*) continue;
        const slot = try buckets.getOrPut(gpa, .{
            .entity = d.entity,
            .hour = @divFloor(d.tx_ns, std.time.ns_per_hour),
            .attr_id = d.attr_id,
            .class = valClass(d, arena),
        });
        if (!slot.found_existing) {
            slot.value_ptr.* = .{ .low = i, .high = i, .newest = i };
            continue;
        }
        const s = slot.value_ptr;
        if (d.tx_seq > tlog[s.newest].tx_seq) s.newest = i;
        if (!slot.key_ptr.class.ordered()) continue;
        // Equal values go to the newer datom, so an hour of one steady value
        // keeps a single datom.
        const vk = fmt.datomValKey(d, arena);
        if (beats(vk, d.tx_seq, tlog[s.low], arena, .lt)) s.low = i;
        if (beats(vk, d.tx_seq, tlog[s.high], arena, .gt)) s.high = i;
    }
    var it = buckets.iterator();
    while (it.next()) |e| {
        const s = e.value_ptr;
        keep[s.newest] = true;
        if (!e.key_ptr.class.ordered()) continue;
        keep[s.low] = true;
        keep[s.high] = true;
    }
}

fn beats(vk: u64, tx_seq: u64, held: fmt.Datom, arena: []const u8, want: std.math.Order) bool {
    const order = std.math.order(vk, fmt.datomValKey(held, arena));
    return order == want or (order == .eq and tx_seq > held.tx_seq);
}
