//! Deterministic simulation of factd's store over five years of hourly
//! seals on SimFs: several producers stamp records with their own clocks
//! (CLOCK_MONOTONIC, wall, none, far future) into SPSC rings, a factd loop
//! drains them into batches, seals every hour and rolls days and months up,
//! forgets an entity now and then (retried until it succeeds, sometimes with
//! a segment that cannot be mapped), while the disk fills, the wall clock steps back, the process is killed
//! (also right after a sealed file is installed and before the manifest
//! names it) and power is cut with pages torn.
//!
//! After every restart the store must hold exactly the records the oracle
//! says it may: every record a durable append or seal acknowledged (and,
//! after a mere process kill, every acknowledged record), nothing that
//! failed with a disk error, survivors of uncertain batches only as a
//! prefix, each with the tx_ns the server clock gave it and the producer's
//! own stamp beside it. A forget, done or failed, takes no record but the
//! forgotten entity's, and a done one leaves nothing of that. A time-range scan over random ranges must return
//! exactly what a linear filter over the oracle returns, and no segment
//! file may exist that the manifest does not name.
//!
//! Bursts of telemetry run beside the ring producers. Once warm (48 h) a
//! sample may go, but only while its hour still holds a sample at least as
//! low, one at least as high and a newer one; user state, retractions and
//! durable commits never go. The bytes of warm segments must stay within a
//! budget counted in hours of telemetry, not in samples.
//!
//! Seeds: VIRKE_PBT_SEED=<n> replays one; the seed in use is printed on failure.
const std = @import("std");
const facts = @import("facts");
const sim = @import("sim");
const sys = @import("sys");

const fmt = facts.format;
const store = facts.store;
const reader = facts.reader;
const ring = facts.ring;
const linux = std.os.linux;

const dir = "/dst/facts";
const hour: u64 = 3600 * std.time.ns_per_s;
const max_producers = 4;
const attr_names = [_][]const u8{ "p0", "p1", "p2", "p3" };

const Shape = enum { int, float, boolean, blob };

/// What bursts write; `rolls` is the promise of which attributes may be thinned.
const burst_attrs = [_]struct { ns: []const u8, name: []const u8, shape: Shape, rolls: bool }{
    .{ .ns = "proc", .name = "pss-kb", .shape = .int, .rolls = true },
    .{ .ns = "segel", .name = "frame-draw-us", .shape = .float, .rolls = true },
    .{ .ns = "segel", .name = "frame-miss?", .shape = .boolean, .rolls = true },
    .{ .ns = "segel", .name = "checkpoint", .shape = .blob, .rolls = true },
    .{ .ns = "segel", .name = "focus", .shape = .blob, .rolls = false },
    .{ .ns = "obs", .name = "alert", .shape = .int, .rolls = false },
};
const burst_producer = 100;
const max_blob = 64;

/// What a burst wrote beside its entity and times.
const Sample = struct {
    attr: u8,
    op: fmt.OpKind,
    val: i64,
    durable: bool = false,

    fn mayRoll(t: Sample) bool {
        return burst_attrs[t.attr].rolls and t.op != .retract and !t.durable;
    }

    /// Bytes only `val` decides, so a blob mixed up in a rewrite shows.
    fn blob(t: Sample, buf: *[max_blob]u8) []u8 {
        const n: usize = @intCast(@mod(t.val, max_blob + 1));
        for (buf[0..n], 0..) |*c, i| c.* = @truncate(@as(u64, @bitCast(t.val)) +% i *% 31);
        return buf[0..n];
    }
};

fn hourOf(ns: i64) i64 {
    return @divFloor(ns, @as(i64, hour));
}

fn dstSeed() u64 {
    if (sys.getenv("VIRKE_PBT_SEED")) |s| return std.fmt.parseInt(u64, s, 0) catch 0;
    var rnd: [8]u8 = undefined;
    _ = linux.getrandom(&rnd, rnd.len, 0);
    return std.mem.readInt(u64, &rnd, .little);
}

/// How a producer stamps tx_ns: the clocks producers were found using in the wild.
const Stamp = enum { monotonic, wall, none, future };

const Status = enum {
    /// On disk: a durable append or a seal returned, or a power cut kept it.
    durable,
    /// Appended into the page cache; a power cut may take it (and what follows).
    acked,
    /// Its append failed by a crash; the restart decides.
    maybe,
};

const Rec = struct {
    entity: u64,
    producer: u16,
    producer_ns: i64,
    tx_ns: i64,
    status: Status,
    /// Null for a ring producer's record.
    sample: ?Sample = null,
    /// A forget of its entity succeeded; it must be gone.
    forgotten: bool = false,
};

const Model = struct {
    gpa: std.mem.Allocator,
    recs: std.ArrayListUnmanaged(Rec) = .empty,
    /// The server clock never repeats a tx_ns, so it names a record.
    by_tx: std.AutoHashMapUnmanaged(i64, usize) = .{},
    last_tx_ns: i64 = 0,

    fn deinit(m: *Model) void {
        m.recs.deinit(m.gpa);
        m.by_tx.deinit(m.gpa);
    }

    fn markAllDurable(m: *Model) void {
        for (m.recs.items) |*r| r.status = .durable;
    }
};

const Stats = struct {
    hours: u64 = 0,
    seals: u64 = 0,
    records: u64 = 0,
    restarts: u64 = 0,
    power_losses: u64 = 0,
    lost_unsynced: u64 = 0,
    uncertain_kept: u64 = 0,
    enospc_errors: u64 = 0,
    wall_steps_back: u64 = 0,
    monotonic_stamps: u64 = 0,
    month_rollups: u64 = 0,
    queries: u64 = 0,
    max_segs: u32 = 0,
    torn_pages: u64 = 0,
    crashes_after_install: u64 = 0,
    sync_errors: u64 = 0,
    /// Seals whose manifest (or sealed file) sync failed and the writer went on.
    seal_sync_errors: u64 = 0,
    batch_limit_changes: u64 = 0,
    rollups_after_sync_error: u64 = 0,
    power_cuts_after_unsynced: u64 = 0,
    /// Restarts on a disk too full for the hot segment the manifest names.
    opens_without_hot: u64 = 0,
    forgets: u64 = 0,
    forget_map_errors: u64 = 0,
    /// Forgets that succeeded after a mapping fault failed them.
    forgets_after_map_error: u64 = 0,
    samples: u64 = 0,
    /// Samples a roll-up dropped, each with its hour's lowest, highest and newest still there.
    rolled_up: u64 = 0,
    /// Samples left in warm segments, and those segments' bytes, at the last budget check.
    warm_samples: u64 = 0,
    warm_bytes: u64 = 0,
    warm_months: u64 = 0,
    budget_checks: u64 = 0,
    as_of_reads: u64 = 0,
    value_scans: u64 = 0,
    sample_forgets: u64 = 0,
};

const Sim = struct {
    gpa: std.mem.Allocator,
    rng: sim.RngTree,
    clock: *sim.SimClock,
    fsim: *sim.SimFs,
    cfg: store.StoreConfig,
    w: ?store.StoreWriter = null,
    model: Model,
    stats: Stats = .{},
    rings: [max_producers]ring.SpscRing = undefined,
    ring_bufs: [max_producers][]align(fmt.PAGE_SIZE) u8 = undefined,
    stamps: [max_producers]Stamp = undefined,
    pseq: [max_producers]u64 = @splat(0),
    boot_ns: [max_producers]i64 = @splat(0),
    n_producers: usize,
    pending: std.ArrayListUnmanaged(store.InputDatom) = .empty,
    last_failure_power: bool = false,
    /// A seal's sync failed and the process died before the retry.
    died_unsynced: bool = false,
    /// The next crash takes the power with it.
    power_next: bool = false,
    /// The entity of a forget not yet done; a failure or crash part way may
    /// leave its record and tombstones or not.
    forgetting: ?u64 = null,
    forget_map_failed: bool = false,
    /// No compaction so far may have rolled up anything stamped at or after this.
    warm_before: i64 = 0,

    fn wall(s: *Sim) i64 {
        return @intCast(s.clock.nanoTimestamp());
    }

    fn writer(s: *Sim) *store.StoreWriter {
        return &s.w.?;
    }

    /// Producers push what they observed since the last tick.
    fn produce(s: *Sim) void {
        for (0..s.n_producers) |p| {
            const n = s.rng.range(0, 4);
            for (0..n) |_| {
                s.pseq[p] += 1;
                const now = s.wall();
                const stamp: i64 = switch (s.stamps[p]) {
                    .monotonic => s.boot_ns[p] + @as(i64, @intCast(s.clock.monotonicNs())),
                    .wall => now,
                    .none => 0,
                    .future => now + 400 * 24 * @as(i64, hour),
                };
                if (s.stamps[p] == .monotonic) s.stats.monotonic_stamps += 1;
                const ok = s.rings[p].tryPush(.{
                    .tx_ns = stamp,
                    .entity = (@as(u64, p + 1) << 40) | s.pseq[p],
                    .val_raw = fmt.snabbMakeFix(@intCast(s.pseq[p] & 0xffffff)),
                    .val_kind = .snabb_imm,
                    .op = .assert,
                    .producer = @intCast(p + 1),
                    .flags = fmt.FLAG_REDACTION_EXEMPT,
                    .attr_ns = "dst",
                    .attr_name = attr_names[p],
                    .payload = &.{},
                });
                std.debug.assert(ok);
            }
        }
    }

    fn onRecord(s: *Sim, r: ring.RingRecord) void {
        const p = r.producer - 1;
        s.pending.append(s.gpa, .{
            .tx_ns = r.tx_ns,
            .entity = r.entity,
            .attr_ns = "dst",
            .attr_name = attr_names[p],
            .val_kind = r.val_kind,
            .val_raw = r.val_raw,
            .op = r.op,
            .producer = r.producer,
            .flags = r.flags,
        }) catch @panic("oom");
    }

    /// factd's loop: drain the rings in a random order into one batch.
    fn drainAndAppend(s: *Sim) !void {
        s.pending.clearRetainingCapacity();
        const start = s.rng.range(0, s.n_producers);
        for (0..s.n_producers) |k| {
            const p = (start + k) % s.n_producers;
            _ = s.rings[p].drain(s.rng.range(1, 64), s, onRecord);
        }
        if (s.pending.items.len == 0) return;
        const durable = s.rng.chance(250_000);
        try s.append(s.pending.items, null, durable);
    }

    /// Telemetry in bursts with user state, alerts and retractions among it.
    fn burst(s: *Sim) !void {
        if (!s.rng.chance(40_000)) return;
        const len_menu = [_]usize{ 1, 2, 24, 120 };
        var left = len_menu[@intCast(s.rng.range(0, len_menu.len))];
        // A new set of entities every 20 days, so forgetting one leaves the rest of the history.
        const era = s.stats.hours / (20 * 24);
        const n_entities = s.rng.range(1, 4);
        const spread_menu = [_]i64{ 1, 1000, fmt.SNABB_FIX_MAX };
        const spread = spread_menu[@intCast(s.rng.range(0, spread_menu.len))];
        while (left > 0) {
            var items: [16]store.InputDatom = undefined;
            var samples: [16]Sample = undefined;
            var bufs: [16][max_blob]u8 = undefined;
            const n = @min(left, items.len);
            left -= n;
            for (items[0..n], samples[0..n], bufs[0..n]) |*it, *t, *buf| {
                const attr: u8 = @intCast(s.rng.range(0, burst_attrs.len));
                const a = burst_attrs[attr];
                t.* = .{
                    .attr = attr,
                    .op = if (s.rng.chance(30_000)) .retract else if (a.shape == .blob) .keyframe else .assert,
                    .val = @as(i64, @intCast(s.rng.range(0, @intCast(2 * spread + 1)))) - spread,
                };
                it.* = .{
                    .tx_ns = s.wall(),
                    .entity = (1 << 50) | (era << 8) | s.rng.range(0, n_entities),
                    .attr_ns = a.ns,
                    .attr_name = a.name,
                    .val_kind = .snabb_imm,
                    .op = t.op,
                    .producer = burst_producer,
                };
                switch (a.shape) {
                    // Some as leaves, as integers too wide for a fixnum are.
                    .int => if (s.rng.chance(300_000)) {
                        it.val_kind = .snabb_leaf;
                        it.val_raw = fmt.SNABB_TAG_LONG;
                        std.mem.writeInt(i64, buf[0..8], t.val, .little);
                        it.payload = buf[0..8];
                    } else {
                        it.val_raw = fmt.snabbMakeFix(t.val);
                    },
                    .float => {
                        it.val_kind = .f64_inline;
                        it.val_raw = @bitCast(@as(f64, @floatFromInt(t.val)));
                    },
                    .boolean => {
                        t.val = @mod(t.val, 2);
                        it.val_raw = fmt.snabbMakeBool(t.val == 1);
                    },
                    .blob => {
                        it.val_kind = .flat_blob;
                        it.payload = t.blob(buf);
                    },
                }
            }
            s.stats.samples += n;
            try s.append(items[0..n], samples[0..n], s.rng.chance(50_000));
        }
    }

    fn append(s: *Sim, items: []const store.InputDatom, samples: ?[]const Sample, durable: bool) !void {
        const w = s.writer();
        const hot_before = w.manifest.hot_seg_id;
        // The server clock the oracle expects: strictly increasing wall time.
        const now = s.wall();
        const first = s.model.recs.items.len;
        var last = s.model.last_tx_ns;
        for (items, 0..) |it, i| {
            last = @max(now, last + 1);
            var sample = if (samples) |t| t[i] else null;
            if (sample) |*t| t.durable = durable;
            try s.model.by_tx.put(s.gpa, last, s.model.recs.items.len);
            try s.model.recs.append(s.gpa, .{
                .entity = it.entity,
                .producer = it.producer,
                .producer_ns = it.tx_ns,
                .tx_ns = last,
                .status = .maybe,
                .sample = sample,
            });
        }
        const result = w.appendBatch(items, durable);
        // A seal inside appendBatch made everything before this batch durable,
        // unless its manifest never synced: that sync failed or a crash cut it off.
        if (w.manifest.hot_seg_id != hot_before and !w.manifest_sync_pending) {
            for (s.model.recs.items[0..first]) |*r| r.status = .durable;
        }
        if (result) |_| {
            s.model.last_tx_ns = last;
            s.stats.records += items.len;
            if (durable) {
                s.model.markAllDurable();
            } else {
                for (s.model.recs.items[first..]) |*r| r.status = .acked;
            }
        } else |e| {
            switch (e) {
                error.Crashed => return e,
                // Strict: a disk error must leave none of the batch behind.
                error.NoSpaceLeft => {
                    s.stats.enospc_errors += 1;
                    s.forgetFrom(first);
                },
                // A durable write that failed to sync may or may not be on
                // disk; factd treats that as fatal and restarts.
                error.SyncFailed => {
                    s.stats.sync_errors += 1;
                    s.fsim.crash();
                    return error.Crashed;
                },
                else => return e,
            }
        }
    }

    fn forgetFrom(s: *Sim, first: usize) void {
        for (s.model.recs.items[first..]) |r| _ = s.model.by_tx.remove(r.tx_ns);
        s.model.recs.shrinkRetainingCapacity(first);
    }

    fn seal(s: *Sim) !void {
        // A seal syncs the sealed file, then the manifest: either may fail.
        if (s.rng.chance(20_000)) s.fsim.sync_fail_in = s.rng.range(1, 3);
        // Room for the sealed file but not for the next hot segment.
        if (s.rng.chance(1_000)) s.fsim.full_after_rename_to = ".sealed";
        defer s.fsim.full_after_rename_to = null;
        s.writer().sealCurrentHot() catch |e| switch (e) {
            error.NoSpaceLeft => {
                s.stats.enospc_errors += 1;
                // Die with the disk still full and no hot segment; the store
                // must open all the same.
                if (s.writer().hot_hdr == null and s.rng.chance(500_000)) {
                    s.fsim.crash();
                    return error.Crashed;
                }
                return;
            },
            // Nothing is acknowledged by a seal, so the writer goes on; what
            // it held must stay readable and later appends must not vanish.
            error.SyncFailed => {
                s.stats.sync_errors += 1;
                s.stats.seal_sync_errors += 1;
                // A roll-up next, perhaps cut short, must not write over the
                // one slot that is durable while this one's sync is pending.
                // Or the process dies with the slot in the page cache only.
                if (s.rng.chance(100_000)) {
                    s.died_unsynced = true;
                    s.fsim.crash();
                    return error.Crashed;
                }
                if (s.rng.chance(300_000)) {
                    s.stats.rollups_after_sync_error += 1;
                    if (s.rng.chance(500_000)) s.fsim.crash_in = s.rng.range(1, 40);
                    _ = s.compactAt(s.wall() + 48 * @as(i64, hour)) catch |ce| switch (ce) {
                        error.Crashed => return ce,
                        else => {},
                    };
                }
                return;
            },
            else => return e,
        };
        s.stats.seals += 1;
        s.model.markAllDurable();
    }

    fn compactAt(s: *Sim, now: i64) store.StoreError!usize {
        // Set before the call: one that fails part way has rolled some up.
        s.warm_before = @max(s.warm_before, now - 48 * @as(i64, hour));
        return s.writer().compactFinishedDays(now);
    }

    fn compact(s: *Sim) !void {
        const w = s.writer();
        const before = w.manifest.seg_count;
        const now = s.wall();
        const freed = s.compactAt(now) catch |e| switch (e) {
            error.NoSpaceLeft => {
                s.stats.enospc_errors += 1;
                return;
            },
            error.SyncFailed => {
                s.stats.sync_errors += 1;
                return;
            },
            else => return e,
        };
        try std.testing.expectEqual(before - freed, w.manifest.seg_count);
        if (s.rng.chance(30_000)) try s.checkBudget(now);
    }

    /// After a compaction at `now` that succeeded: no warm segment holds more
    /// than an hour's lowest, highest and newest sample of an entity and
    /// attribute, and all of them together fit a budget that grows with the
    /// hours that had telemetry and the facts that must stay, however many
    /// samples were taken.
    fn checkBudget(s: *Sim, now: i64) !void {
        const gpa = s.gpa;
        const Bucket = struct { entity: u64, attr: u8, hour: i64 };
        var rd = try reader.StoreReader.openFs(gpa, dir, s.fsim.as(facts.fs));
        defer rd.close();
        var counts: std.AutoHashMapUnmanaged(Bucket, u32) = .{};
        defer counts.deinit(gpa);
        var bytes: u64 = 0;
        var warm_segs: u64 = 0;
        var warm_samples: u64 = 0;
        var newest: i64 = 0;
        s.stats.warm_months = 0;
        for (rd.sealed.items) |*sg| {
            if (sg.hdr.max_tx_ns >= now - 48 * @as(i64, hour)) continue;
            warm_segs += 1;
            bytes += sg.len;
            newest = @max(newest, sg.hdr.max_tx_ns);
            if (sg.hdr.max_tx_ns - sg.hdr.min_tx_ns > 21 * 24 * @as(i64, hour)) s.stats.warm_months += 1;
            counts.clearRetainingCapacity();
            for (sg.tlogSlice(sg.hdr.datom_count)) |d| {
                const t = sampleOf(sg, d) orelse continue;
                if (!t.mayRoll()) continue;
                warm_samples += 1;
                const slot = try counts.getOrPutValue(gpa, .{ .entity = d.entity, .attr = t.attr, .hour = hourOf(d.tx_ns) }, 0);
                slot.value_ptr.* += 1;
                if (slot.value_ptr.* > 3) return error.WarmHourNotRolledUp;
            }
        }

        counts.clearRetainingCapacity();
        var must_stay: u64 = 0;
        for (s.model.recs.items) |r| {
            if (r.tx_ns > newest) break;
            if (r.sample) |t| if (t.mayRoll()) {
                try counts.put(gpa, .{ .entity = r.entity, .attr = t.attr, .hour = hourOf(r.tx_ns) }, 1);
                continue;
            };
            must_stay += 1;
        }
        // An hour cut by a segment's end is thinned on both sides of it; an
        // hour of telemetry has at most 3 entities.
        const cut_hours = warm_segs * 3 * burst_attrs.len;
        const datoms = must_stay + 3 * (counts.count() + cut_hours);
        // Datom, two index entries, producer time, fences, and the value's
        // bytes; per segment the header, seven sections rounded up to a page,
        // and the attribute names.
        const budget = datoms * (48 + 24 + 24 + 8 + 1 + max_blob) + warm_segs * 9 * fmt.PAGE_SIZE;
        if (bytes > budget) {
            std.debug.print("warm segments take {d} bytes, budget {d}\n", .{ bytes, budget });
            return error.OverBudget;
        }
        s.stats.warm_samples = warm_samples;
        s.stats.warm_bytes = bytes;
        s.stats.budget_checks += 1;
    }

    /// Reads a burst's datom back as what the burst wrote; null for a ring producer's.
    fn sampleOf(sg: *const reader.MappedSegment, d: fmt.Datom) ?Sample {
        const an = sg.attrName(d.attr_id) orelse return null;
        const attr: u8 = for (burst_attrs, 0..) |a, i| {
            if (std.mem.eql(u8, a.ns, an.ns) and std.mem.eql(u8, a.name, an.name)) break @intCast(i);
        } else return null;
        return .{
            .attr = attr,
            .op = d.op,
            .durable = d.flags & fmt.FLAG_DURABLE_SYNC != 0,
            .val = switch (d.val_kind) {
                .snabb_imm => if (fmt.snabbIsFix(d.val_raw)) fmt.snabbGetFix(d.val_raw) else @intFromBool(d.val_raw == fmt.SNABB_TRUE),
                .f64_inline => @intFromFloat(@as(f64, @bitCast(d.val_raw))),
                .snabb_leaf => @as(*const fmt.SnabbLong, @ptrCast(@alignCast(sg.arenaSlice(@intCast(d.val_raw), d.val_len).?))).v,
                else => 0,
            },
        };
    }

    fn expectSample(want: Sample, sg: *const reader.MappedSegment, d: fmt.Datom) !void {
        var got = sampleOf(sg, d) orelse return error.SampleAttrLost;
        switch (burst_attrs[want.attr].shape) {
            .blob => {
                var buf: [max_blob]u8 = undefined;
                try std.testing.expectEqualSlices(u8, want.blob(&buf), sg.arenaSlice(@intCast(d.val_raw), d.val_len).?[0..d.val_len]);
                got.val = want.val;
            },
            // The largest values round on their way through a double.
            .float => {
                try std.testing.expectEqual(@as(f64, @floatFromInt(want.val)), @as(f64, @bitCast(d.val_raw)));
                got.val = want.val;
            },
            .int, .boolean => {},
        }
        try std.testing.expectEqual(want, got);
    }

    /// Whether what is on disk still answers for the missing sample
    /// `recs[i]`: its hour holds one at least as low, one at least as high
    /// (blobs have no order) and a newer one.
    fn answeredFor(recs: []const Rec, present: []const bool, i: usize) bool {
        const r = recs[i];
        const t = r.sample.?;
        const ordered = burst_attrs[t.attr].shape != .blob;
        var low = !ordered;
        var high = !ordered;
        var newer = false;
        var from = i;
        while (from > 0 and hourOf(recs[from - 1].tx_ns) == hourOf(r.tx_ns)) from -= 1;
        for (recs[from..], present[from..]) |o, here| {
            if (hourOf(o.tx_ns) != hourOf(r.tx_ns)) break;
            const ot = o.sample orelse continue;
            if (!here or o.entity != r.entity or ot.attr != t.attr or !ot.mayRoll()) continue;
            low = low or ot.val <= t.val;
            high = high or ot.val >= t.val;
            newer = newer or o.tx_ns > r.tx_ns;
        }
        return low and high and newer;
    }

    /// `facts forget`: starts one now and then, or retries the unfinished one.
    fn forget(s: *Sim) !void {
        const recs = s.model.recs.items;
        const entity = s.forgetting orelse blk: {
            if (recs.len == 0 or !s.rng.chance(2_000)) return;
            break :blk switch (s.rng.range(0, 5)) {
                0 => recs[recs.len - 1].entity, // most likely in the hot segment
                1 => std.math.maxInt(u64), // never recorded
                2 => for (0..recs.len) |k| { // many samples, some rolled up
                    const r = recs[recs.len - 1 - k];
                    if (r.sample != null) break r.entity;
                } else return,
                else => recs[s.rng.range(0, recs.len)].entity,
            };
        };
        s.forgetting = entity;
        const f = s.fsim;
        const w = s.writer();
        const last = s.model.last_tx_ns;
        const tomb_ns = @max(s.wall(), last + 1);
        const map_errors = f.stats.map_errors;
        // Any one map call: the fresh hot segment's or a sealed segment's.
        if (s.rng.chance(500_000)) f.map_fail_in = s.rng.range(1, w.manifest.seg_count + 3);
        const result = w.forgetEntity(entity);
        f.map_fail_in = null;
        if (f.stats.map_errors > map_errors) {
            s.stats.forget_map_errors += 1;
            s.forget_map_failed = true;
        }
        if (result) |_| {
            s.model.last_tx_ns = tomb_ns;
            s.model.markAllDurable();
            for (recs) |*r| {
                if (r.entity != entity) continue;
                r.forgotten = true;
                _ = s.model.by_tx.remove(r.tx_ns);
            }
            if (entity >> 50 == 1) s.stats.sample_forgets += 1;
            s.forgetting = null;
            s.stats.forgets += 1;
            if (s.forget_map_failed) s.stats.forgets_after_map_error += 1;
            s.forget_map_failed = false;
        } else |e| {
            switch (e) {
                error.NoSpaceLeft => s.stats.enospc_errors += 1,
                error.MmapFailed => {},
                // As for a durable append: fatal to factd.
                error.SyncFailed => {
                    s.stats.sync_errors += 1;
                    f.crash();
                },
                else => return e,
            }
            // The tombstone was stamped or it was not.
            if (w.last_tx_ns != last) try std.testing.expectEqual(tomb_ns, w.last_tx_ns);
            s.model.last_tx_ns = w.last_tx_ns;
        }
        // The unlinks after a forget swallow a crash.
        if (f.crashed) return error.Crashed;
        const crash_in = f.crash_in;
        f.crash_in = null;
        defer f.crash_in = crash_in;
        try s.verify(false);
    }

    /// The process died (and maybe the power): restart until open succeeds,
    /// then hold the store to the oracle.
    fn restart(s: *Sim, power: bool) !void {
        if (s.w) |*w| w.close();
        s.w = null;
        s.fsim.sync_fail_in = null;
        if (power) {
            s.fsim.powerLoss();
            s.stats.power_losses += 1;
        } else s.fsim.crash();
        s.last_failure_power = power;
        // factd dies with its rings: what producers had not handed over is gone
        // (memfd rings die with the connection; producers reconnect).
        for (0..s.n_producers) |p| s.rings[p] = ring.SpscRing.initInMemory(s.ring_bufs[p], @fromBackingInt(@intCast(p + 1)));
        var limit_changed = false;
        // An upgrade may come back with another batch limit than the hot
        // segment on disk was made with; around the dict log's page size.
        if (s.rng.chance(150_000)) {
            const menu = [_]u32{ 8, 64, 4096, 4097, 16384 };
            const next = menu[@intCast(s.rng.range(0, menu.len))];
            if (next != s.cfg.hot_max_batches) {
                s.stats.batch_limit_changes += 1;
                limit_changed = true;
            }
            s.cfg.hot_max_batches = next;
        }
        while (true) {
            s.fsim.reboot();
            s.stats.restarts += 1;
            // Sometimes die again during recovery.
            if (s.rng.chance(100_000)) s.fsim.crash_in = s.rng.range(1, 12);
            if (store.StoreWriter.open(s.gpa, dir, s.cfg)) |w| {
                s.w = w;
                s.fsim.crash_in = null;
                if (!s.fsim.crashed) break;
                // open swallowed the crash (an unlink it may skip); still dead.
                s.w.?.close();
                s.w = null;
            } else |e| switch (e) {
                error.Crashed => {},
                else => return e,
            }
        }
        if (s.w.?.hot_hdr == null) s.stats.opens_without_hot += 1;
        try s.verify(true);
        // Die again soon, while appends still go to the hot segment made
        // under the old limit, so recovery reads what the new one wrote.
        if (limit_changed) s.fsim.crash_in = s.rng.range(30, 400);
    }

    const Seen = struct {
        sim: *Sim,
        got: std.ArrayListUnmanaged(i64) = .empty,
        fail: ?anyerror = null,
        fn cb(self: *Seen, d: reader.ResolvedDatom) bool {
            // Hidden by its tombstone or not, depending on how far the forget got.
            if (self.sim.forgetting == d.datom.entity) return true;
            self.got.append(self.sim.gpa, d.datom.tx_ns) catch {
                self.fail = error.OutOfMemory;
                return false;
            };
            return true;
        }
    };

    fn verify(s: *Sim, after_restart: bool) !void {
        const gpa = s.gpa;
        var rd = try reader.StoreReader.openFs(gpa, dir, s.fsim.as(facts.fs));
        defer rd.close();
        const w = s.writer();
        try std.testing.expectEqual(@as(usize, w.manifest.seg_count), rd.sealed.items.len);
        s.stats.max_segs = @max(s.stats.max_segs, w.manifest.seg_count);

        // Walk every T-log once: which records survived, with what stamps.
        const present = try gpa.alloc(bool, s.model.recs.items.len);
        defer gpa.free(present);
        @memset(present, false);
        var last_seq: u64 = 0;
        var segs: std.ArrayListUnmanaged(*const reader.MappedSegment) = .empty;
        defer segs.deinit(gpa);
        for (rd.sealed.items) |*sg| try segs.append(gpa, sg);
        if (rd.hot) |*h| try segs.append(gpa, h);
        for (segs.items) |sg| {
            const tl = sg.tlogSlice(sg.watermark().datom_count);
            for (tl, 0..) |d, i| {
                if (s.forgetting == d.entity and d.op == .tombstone) continue;
                const idx = s.model.by_tx.get(d.tx_ns) orelse {
                    // Left by a forget not yet done.
                    if (s.forgetting == d.entity) continue;
                    return error.PhantomRecord;
                };
                if (present[idx]) return error.DuplicateRecord;
                present[idx] = true;
                const r = s.model.recs.items[idx];
                try std.testing.expectEqual(r.entity, d.entity);
                if (r.sample) |t| try expectSample(t, sg, d);
                try std.testing.expectEqual(r.producer_ns, sg.producerNs(i));
                try std.testing.expectEqual(r.producer, d.producer);
                // Segments are in tx order and each T-log is sorted by
                // (tx_ns, tx_seq), which the server clock makes arrival order.
                if (d.tx_seq <= last_seq) return error.TxSeqOrder;
                last_seq = d.tx_seq;
            }
        }
        // Survivors of what was not durable form a prefix of it, and what the
        // failure could not take is there.
        var kept: usize = 0;
        var gone = false;
        const rolled = try gpa.alloc(bool, present.len);
        defer gpa.free(rolled);
        for (s.model.recs.items, present, rolled, 0..) |r, here, *rolled_up, i| {
            rolled_up.* = false;
            if (r.forgotten or s.forgetting == r.entity) continue;
            if (!here and r.tx_ns < s.warm_before) if (r.sample) |t| {
                rolled_up.* = t.mayRoll() and answeredFor(s.model.recs.items, present, i);
                if (rolled_up.*) continue;
            };
            if (r.status == .durable or (r.status == .acked and !s.last_failure_power) or !after_restart) {
                if (!here) {
                    std.debug.print("lost {s} record entity={x} tx_ns={d} after_restart={} h={d}\n", .{ @tagName(r.status), r.entity, r.tx_ns, after_restart, s.stats.hours });
                    for (s.writer().manifest.segments[0..s.writer().manifest.seg_count]) |e| std.debug.print("  seg {d} ns {d}..{d} seq {d}..{d}\n", .{ e.seg_id, e.min_tx_ns, e.max_tx_ns, e.min_tx_seq, e.max_tx_seq });
                    return error.DataLoss;
                }
            }
            if (r.status == .durable) continue;
            if (here and gone) return error.SurvivorsNotAPrefix;
            if (!here) gone = true;
        }
        // Settle the oracle on what the disk now holds.
        var out: usize = 0;
        for (s.model.recs.items, present, rolled) |r, here, rolled_up| {
            if (!here) {
                _ = s.model.by_tx.remove(r.tx_ns);
                if (rolled_up) {
                    s.stats.rolled_up += 1;
                } else if (r.status != .maybe and !r.forgotten and s.forgetting != r.entity) s.stats.lost_unsynced += 1;
                continue;
            }
            var rr = r;
            if (r.status == .maybe) {
                kept += 1;
                rr.status = .acked;
            }
            if (s.last_failure_power and after_restart) rr.status = .durable;
            s.model.recs.items[out] = rr;
            s.model.by_tx.putAssumeCapacity(rr.tx_ns, out);
            out += 1;
        }
        s.model.recs.shrinkRetainingCapacity(out);
        s.stats.uncertain_kept += kept;
        s.model.last_tx_ns = @max(w.last_tx_ns, if (out > 0) s.model.recs.items[out - 1].tx_ns else 0);
        try std.testing.expectEqual(s.model.last_tx_ns, w.last_tx_ns);

        try s.checkTimeScans(&rd);
        try s.checkSampleReads(&rd);
        try s.checkNoOrphans();
    }

    fn checkNoOrphans(s: *Sim) !void {
        const w = s.writer();
        const C = struct {
            w: *store.StoreWriter,
            bad: usize = 0,
            fn each(ctx: *anyopaque, name: []const u8) void {
                const c: *@This() = @ptrCast(@alignCast(ctx));
                if (std.mem.eql(u8, name, "manifest.bin")) return;
                const dot = std.mem.indexOfScalar(u8, name, '.') orelse return;
                const id = std.fmt.parseInt(u64, name["seg-".len..dot], 10) catch {
                    c.bad += 1;
                    return;
                };
                const ext = name[dot + 1 ..];
                if (std.mem.eql(u8, ext, "hot") and id == c.w.manifest.hot_seg_id) return;
                if (std.mem.eql(u8, ext, "sealed")) {
                    for (c.w.manifest.segments[0..c.w.manifest.seg_count]) |sg| if (sg.seg_id == id) return;
                }
                std.debug.print("orphan {s}\n", .{name});
                c.bad += 1;
            }
        };
        var c: C = .{ .w = w };
        try s.fsim.list(dir, &c, C.each);
        try std.testing.expectEqual(@as(usize, 0), c.bad);
    }

    /// Random ranges, many cut at a stored tx_ns or beside one, against a
    /// linear filter over the oracle.
    fn checkTimeScans(s: *Sim, rd: *const reader.StoreReader) !void {
        const recs = s.model.recs.items;
        if (recs.len == 0) return;
        for (0..6) |q| {
            const a = recs[s.rng.range(0, recs.len)].tx_ns + @as(i64, @intCast(s.rng.range(0, 3))) - 1;
            const span: i64 = switch (q % 3) {
                0 => @intCast(s.rng.range(0, hour)),
                1 => @intCast(s.rng.range(0, 40 * 24 * hour)),
                else => @intCast(s.rng.range(0, 3)),
            };
            const since = a;
            const until = a + span;
            const attr: ?usize = if (s.rng.chance(300_000)) s.rng.range(0, s.n_producers) else null;
            const burst_attr: ?usize = if (attr == null and s.rng.chance(300_000)) s.rng.range(0, burst_attrs.len) else null;
            var seen: Seen = .{ .sim = s };
            defer seen.got.deinit(s.gpa);
            if (attr) |p| {
                rd.scanTimeRange(since, until, "dst", attr_names[p], &seen, Seen.cb);
            } else if (burst_attr) |b| {
                rd.scanTimeRange(since, until, burst_attrs[b].ns, burst_attrs[b].name, &seen, Seen.cb);
            } else rd.scanTimeRange(since, until, null, null, &seen, Seen.cb);
            if (seen.fail) |e| return e;
            var want: std.ArrayListUnmanaged(i64) = .empty;
            defer want.deinit(s.gpa);
            for (recs) |r| {
                if (r.tx_ns < since or r.tx_ns > until) continue;
                if (attr) |p| if (r.producer != p + 1) continue;
                if (burst_attr) |b| if ((r.sample orelse continue).attr != b) continue;
                if (s.forgetting == r.entity) continue;
                try want.append(s.gpa, r.tx_ns);
            }
            std.mem.sort(i64, seen.got.items, {}, std.sort.asc(i64));
            std.mem.sort(i64, want.items, {}, std.sort.asc(i64));
            try std.testing.expectEqualSlices(i64, want.items, seen.got.items);
            s.stats.queries += 1;
        }
    }

    /// Point-in-time and value-range reads of burst attributes. As of the end
    /// of an hour a rolled-up segment must answer what the raw one did.
    fn checkSampleReads(s: *Sim, rd: *const reader.StoreReader) !void {
        const recs = s.model.recs.items;
        if (recs.len == 0) return;
        for (0..8) |_| {
            const at = s.rng.range(0, recs.len);
            const i = for (recs[at..], at..) |r, k| {
                if (r.sample != null and s.forgetting != r.entity) break k;
            } else continue;
            const e = recs[i].entity;
            const a = recs[i].sample.?.attr;
            const start = hourOf(recs[i].tx_ns) * @as(i64, hour);
            const end = start + @as(i64, hour) - 1;

            var newest = recs[i];
            for (recs[i..]) |r| {
                if (r.tx_ns > end) break;
                if (r.entity == e and r.sample.?.attr == a) newest = r;
            }
            const got = rd.latestAttrAsOf(e, burst_attrs[a].ns, burst_attrs[a].name, end);
            if (newest.sample.?.op == .retract) {
                try std.testing.expect(got == null);
            } else {
                try std.testing.expectEqual(newest.tx_ns, (got orelse return error.AsOfLost).datom.tx_ns);
            }
            s.stats.as_of_reads += 1;

            if (burst_attrs[a].shape != .int) continue;
            const v = recs[i].sample.?.val;
            const least = if (s.rng.chance(500_000)) v else std.math.minInt(i64);
            var seen: Seen = .{ .sim = s };
            defer seen.got.deinit(s.gpa);
            rd.scanAvet(burst_attrs[a].ns, burst_attrs[a].name, fmt.valKeySigned(least), fmt.valKeySigned(v), start, end, &seen, Seen.cb);
            if (seen.fail) |err| return err;
            var want: std.ArrayListUnmanaged(i64) = .empty;
            defer want.deinit(s.gpa);
            var from = i;
            while (from > 0 and recs[from - 1].tx_ns >= start) from -= 1;
            for (recs[from..]) |r| {
                if (r.tx_ns > end) break;
                const t = r.sample orelse continue;
                if (t.attr != a or t.val < least or t.val > v or s.forgetting == r.entity) continue;
                try want.append(s.gpa, r.tx_ns);
            }
            std.mem.sort(i64, seen.got.items, {}, std.sort.asc(i64));
            try std.testing.expectEqualSlices(i64, want.items, seen.got.items);
            s.stats.value_scans += 1;
        }
    }

    /// One simulated hour: ticks of ingest, faults, then the hourly seal and,
    /// at midnight, the roll-ups factd runs.
    fn runHour(s: *Sim) !void {
        const ticks = s.rng.range(1, 5);
        for (0..ticks) |_| {
            s.clock.advanceBy(s.rng.range(1, hour / ticks));
            s.produce();
            try s.drainAndAppend();
            try s.burst();
        }
        try s.forget();
        const to_boundary = hour - s.clock.monotonicNs() % hour;
        s.clock.advanceBy(to_boundary);
        try s.seal();
        if (s.stats.hours % 24 == 0) try s.compact();
    }

    /// Faults armed for the coming hour.
    fn armFaults(s: *Sim) void {
        const f = s.fsim;
        if (f.capacity != std.math.maxInt(u64) and s.rng.chance(300_000)) f.capacity = std.math.maxInt(u64);
        if (s.rng.chance(2_000)) f.capacity = f.used + s.rng.range(0, 256 * 1024);
        if (s.rng.chance(1_500)) {
            s.clock.applyWallJump(-@as(i64, @intCast(s.rng.range(1, 2 * hour))));
            s.stats.wall_steps_back += 1;
        }
        if (s.rng.chance(3_000)) f.crash_in = s.rng.range(1, 60);
        if (s.rng.chance(2_000)) f.sync_fail_in = s.rng.range(1, 40);
        f.crash_after_rename_to = if (s.rng.chance(1_500)) ".sealed" else null;
    }
};

fn runDst(gpa: std.mem.Allocator, seed: u64, hours: u64) !Stats {
    const root = sim.RngTree.init(seed);
    var fs_rng = root.fork("fs");
    var clock: sim.SimClock = .{};
    var fsim = sim.SimFs.init(gpa, fs_rng.nextU64(), &clock);
    defer fsim.deinit();
    var s: Sim = .{
        .gpa = gpa,
        .rng = root.fork("world"),
        .clock = &clock,
        .fsim = &fsim,
        .cfg = .{
            // Small hot segments so five years stay in memory and the
            // SegmentFull seal path inside appendBatch is reached too.
            .hot_max_datoms = 48,
            .hot_max_arena = 16 * 1024,
            .hot_max_dict = 16,
            .hot_max_batches = 64,
            .hot_max_age_ns = 2 * @as(i64, hour),
            .fs = fsim.as(facts.fs),
        },
        .model = .{ .gpa = gpa },
        .n_producers = 0,
    };
    defer {
        if (s.w) |*w| w.close();
        s.model.deinit();
        s.pending.deinit(gpa);
    }
    s.n_producers = s.rng.range(2, max_producers + 1);
    for (0..s.n_producers) |p| {
        s.ring_bufs[p] = try gpa.alignedAlloc(u8, .fromByteUnits(fmt.PAGE_SIZE), ring.RING_TOTAL_SIZE);
        s.rings[p] = ring.SpscRing.initInMemory(s.ring_bufs[p], @fromBackingInt(@intCast(p + 1)));
        // Producer 0 always stamps CLOCK_MONOTONIC, the clock that poisoned scans.
        s.stamps[p] = if (p == 0) .monotonic else @fromBackingInt(@intCast(s.rng.range(0, 4)));
        s.boot_ns[p] = @intCast(s.rng.range(0, 1 << 40));
    }
    defer for (0..s.n_producers) |p| gpa.free(s.ring_bufs[p]);

    s.w = try store.StoreWriter.open(gpa, dir, s.cfg);
    var h: u64 = 0;
    while (h < hours) : (h += 1) {
        // Counted before the hour runs: a crash cuts the hour short, not the clock.
        s.stats.hours += 1;
        s.armFaults();
        s.runHour() catch |e| switch (e) {
            error.Crashed => {},
            else => return e,
        };
        if (s.died_unsynced) {
            // The next process reads a slot the disk may not hold; the power
            // goes soon after, so what it did on that slot's word is tested.
            s.died_unsynced = false;
            try s.restart(false);
            fsim.crash_in = s.rng.range(2, 40);
            s.power_next = true;
        } else if (fsim.crashed) {
            if (s.power_next) s.stats.power_cuts_after_unsynced += 1;
            const power = s.power_next or s.rng.chance(400_000);
            s.power_next = false;
            try s.restart(power);
        } else if (s.rng.chance(1_000)) {
            // Killed between calls, or the power cut while idle.
            try s.restart(s.rng.chance(500_000));
        }
    }
    fsim.capacity = std.math.maxInt(u64);
    fsim.crash_in = null;
    fsim.sync_fail_in = null;
    fsim.crash_after_rename_to = null;
    // Not s.seal(), which arms faults of its own: one it left pending would
    // fail the roll-up below.
    try s.writer().sealCurrentHot();
    s.stats.seals += 1;
    s.model.markAllDurable();
    try s.verify(false);
    const all_warm = s.wall() + 49 * @as(i64, hour);
    _ = try s.compactAt(all_warm);
    try s.checkBudget(all_warm);
    try s.restart(true);
    // Entries spanning more than three weeks are month roll-ups.
    for (s.writer().manifest.segments[0..s.writer().manifest.seg_count]) |sg| {
        if (sg.max_tx_ns - sg.min_tx_ns > 21 * 24 * @as(i64, hour)) s.stats.month_rollups += 1;
    }
    var out = s.stats;
    out.records = s.model.recs.items.len;
    out.torn_pages = fsim.stats.torn_pages;
    out.crashes_after_install = fsim.stats.crashes_after_install;
    std.debug.print(
        "facts DST seed={d}: {d}h, {d} seals, {d} records kept, {d} restarts ({d} power cuts, {d} after a sealed install), {d} torn pages, {d} ENOSPC errors, {d} sync errors ({d} in seals), {d} batch-limit changes, {d} unsynced lost, {d} uncertain kept, {d} wall steps back, {d} month roll-ups, {d} opens without a hot segment, {d} forgets ({d} mapping faults, {d} done after one), {d} scans, max {d} manifest entries; {d} samples taken, {d} rolled up, {d} left in {d} KB of warm segments ({d} months), {d} budget checks, {d} as-of reads, {d} value scans, {d} sample entities forgotten\n",
        .{ seed, out.hours, out.seals, out.records, out.restarts, out.power_losses, out.crashes_after_install, out.torn_pages, out.enospc_errors, out.sync_errors, out.seal_sync_errors, out.batch_limit_changes, out.lost_unsynced, out.uncertain_kept, out.wall_steps_back, out.month_rollups, out.opens_without_hot, out.forgets, out.forget_map_errors, out.forgets_after_map_error, out.queries, out.max_segs, out.samples, out.rolled_up, out.warm_samples, out.warm_bytes / 1024, out.warm_months, out.budget_checks, out.as_of_reads, out.value_scans, out.sample_forgets },
    );
    return out;
}

test "DST: five years of hourly seals from concurrent producers survive crashes, torn writes and a full disk with exact time scans" {
    const seed = dstSeed();
    errdefer std.debug.print("facts DST seed: VIRKE_PBT_SEED={d}\n", .{seed});
    const st = try runDst(std.testing.allocator, seed, 5 * 365 * 24);
    // Reach: the run met what it claims to cover.
    try std.testing.expect(st.hours == 5 * 365 * 24);
    try std.testing.expect(st.restarts >= 20);
    try std.testing.expect(st.power_losses >= 5);
    try std.testing.expect(st.enospc_errors > 0);
    try std.testing.expect(st.torn_pages > 0);
    try std.testing.expect(st.crashes_after_install > 0);
    try std.testing.expect(st.seal_sync_errors > 0);
    try std.testing.expect(st.batch_limit_changes > 0);
    try std.testing.expect(st.rollups_after_sync_error > 0);
    try std.testing.expect(st.power_cuts_after_unsynced > 0);
    try std.testing.expect(st.wall_steps_back > 0);
    try std.testing.expect(st.monotonic_stamps > 0);
    try std.testing.expect(st.opens_without_hot > 0);
    try std.testing.expect(st.forgets > 0);
    try std.testing.expect(st.forget_map_errors > 0);
    try std.testing.expect(st.forgets_after_map_error > 0);
    try std.testing.expect(st.month_rollups >= 50);
    try std.testing.expect(st.warm_months >= 50);
    try std.testing.expect(st.budget_checks >= 10);
    try std.testing.expect(st.as_of_reads > 0);
    try std.testing.expect(st.value_scans > 0);
    try std.testing.expect(st.sample_forgets > 0);
    // Most samples were surplus, so keeping them would have broken the budget.
    try std.testing.expect(st.samples > 4 * st.warm_samples);
    // Months roll up, so five years never come near the 384-entry slot.
    try std.testing.expect(st.max_segs < 150);
}

test "DST: one seed replays the same run" {
    const seed = dstSeed();
    errdefer std.debug.print("facts DST seed: VIRKE_PBT_SEED={d}\n", .{seed});
    const a = try runDst(std.testing.allocator, seed, 60 * 24);
    const b = try runDst(std.testing.allocator, seed, 60 * 24);
    try std.testing.expectEqual(a, b);
}
