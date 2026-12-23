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
    /// A forget of its entity succeeded; it must be gone.
    forgotten: bool = false,
};

const Model = struct {
    gpa: std.mem.Allocator,
    recs: std.ArrayListUnmanaged(Rec) = .empty,
    by_entity: std.AutoHashMapUnmanaged(u64, usize) = .{},
    last_tx_ns: i64 = 0,

    fn deinit(m: *Model) void {
        m.recs.deinit(m.gpa);
        m.by_entity.deinit(m.gpa);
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
    /// A failed forget may leave replacement segments until the next open.
    strays: bool = false,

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
        try s.append(s.pending.items, durable);
    }

    fn append(s: *Sim, items: []const store.InputDatom, durable: bool) !void {
        const w = s.writer();
        const hot_before = w.manifest.hot_seg_id;
        // The server clock the oracle expects: strictly increasing wall time.
        const now = s.wall();
        const first = s.model.recs.items.len;
        var last = s.model.last_tx_ns;
        for (items) |it| {
            last = @max(now, last + 1);
            try s.model.by_entity.put(s.gpa, it.entity, s.model.recs.items.len);
            try s.model.recs.append(s.gpa, .{
                .entity = it.entity,
                .producer = it.producer,
                .producer_ns = it.tx_ns,
                .tx_ns = last,
                .status = .maybe,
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
        for (s.model.recs.items[first..]) |r| _ = s.model.by_entity.remove(r.entity);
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
                    _ = s.writer().compactFinishedDays(s.wall() + 48 * @as(i64, hour)) catch |ce| switch (ce) {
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

    fn compact(s: *Sim) !void {
        const w = s.writer();
        const before = w.manifest.seg_count;
        const freed = w.compactFinishedDays(s.wall() + 48 * @as(i64, hour)) catch |e| switch (e) {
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
    }

    /// `facts forget`: starts one now and then, or retries the unfinished one.
    fn forget(s: *Sim) !void {
        const recs = s.model.recs.items;
        const entity = s.forgetting orelse blk: {
            if (recs.len == 0 or !s.rng.chance(2_000)) return;
            break :blk switch (s.rng.range(0, 4)) {
                0 => recs[recs.len - 1].entity, // most likely in the hot segment
                1 => std.math.maxInt(u64), // never recorded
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
            if (s.model.by_entity.fetchRemove(entity)) |kv| recs[kv.value].forgotten = true;
            s.forgetting = null;
            s.stats.forgets += 1;
            if (s.forget_map_failed) s.stats.forgets_after_map_error += 1;
            s.forget_map_failed = false;
        } else |e| {
            s.strays = true;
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
        s.strays = false;
        if (s.w.?.hot_hdr == null) s.stats.opens_without_hot += 1;
        try s.verify(true);
        try s.checkNoOrphans();
        // Die again soon, while appends still go to the hot segment made
        // under the old limit, so recovery reads what the new one wrote.
        if (limit_changed) s.fsim.crash_in = s.rng.range(30, 400);
    }

    const Seen = struct {
        sim: *Sim,
        got: std.ArrayListUnmanaged(u64) = .empty,
        fail: ?anyerror = null,
        fn cb(self: *Seen, d: reader.ResolvedDatom) bool {
            // Hidden by its tombstone or not, depending on how far the forget got.
            if (self.sim.forgetting == d.datom.entity) return true;
            self.got.append(self.sim.gpa, d.datom.entity) catch {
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
                const idx = s.model.by_entity.get(d.entity) orelse return error.PhantomRecord;
                if (present[idx]) return error.DuplicateRecord;
                present[idx] = true;
                const r = s.model.recs.items[idx];
                try std.testing.expectEqual(r.tx_ns, d.tx_ns);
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
        for (s.model.recs.items, present) |r, here| {
            if (r.forgotten or s.forgetting == r.entity) continue;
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
        for (s.model.recs.items, present) |r, here| {
            if (!here) {
                _ = s.model.by_entity.remove(r.entity);
                if (r.status != .maybe and !r.forgotten and s.forgetting != r.entity) s.stats.lost_unsynced += 1;
                continue;
            }
            var rr = r;
            if (r.status == .maybe) {
                kept += 1;
                rr.status = .acked;
            }
            if (s.last_failure_power and after_restart) rr.status = .durable;
            s.model.recs.items[out] = rr;
            s.model.by_entity.putAssumeCapacity(rr.entity, out);
            out += 1;
        }
        s.model.recs.shrinkRetainingCapacity(out);
        s.stats.uncertain_kept += kept;
        s.model.last_tx_ns = @max(w.last_tx_ns, if (out > 0) s.model.recs.items[out - 1].tx_ns else 0);
        try std.testing.expectEqual(s.model.last_tx_ns, w.last_tx_ns);

        try s.checkTimeScans(&rd);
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
            var seen: Seen = .{ .sim = s };
            defer seen.got.deinit(s.gpa);
            if (attr) |p| {
                rd.scanTimeRange(since, until, "dst", attr_names[p], &seen, Seen.cb);
            } else rd.scanTimeRange(since, until, null, null, &seen, Seen.cb);
            if (seen.fail) |e| return e;
            var want: std.ArrayListUnmanaged(u64) = .empty;
            defer want.deinit(s.gpa);
            for (recs) |r| {
                if (r.tx_ns < since or r.tx_ns > until) continue;
                if (attr) |p| if (r.producer != p + 1) continue;
                if (s.forgetting == r.entity) continue;
                try want.append(s.gpa, r.entity);
            }
            std.mem.sort(u64, seen.got.items, {}, std.sort.asc(u64));
            std.mem.sort(u64, want.items, {}, std.sort.asc(u64));
            try std.testing.expectEqualSlices(u64, want.items, seen.got.items);
            s.stats.queries += 1;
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
    try s.seal();
    try s.verify(false);
    if (!s.strays) try s.checkNoOrphans();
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
        "facts DST seed={d}: {d}h, {d} seals, {d} records kept, {d} restarts ({d} power cuts, {d} after a sealed install), {d} torn pages, {d} ENOSPC errors, {d} sync errors ({d} in seals), {d} batch-limit changes, {d} unsynced lost, {d} uncertain kept, {d} wall steps back, {d} month roll-ups, {d} opens without a hot segment, {d} forgets ({d} mapping faults, {d} done after one), {d} scans, max {d} manifest entries\n",
        .{ seed, out.hours, out.seals, out.records, out.restarts, out.power_losses, out.crashes_after_install, out.torn_pages, out.enospc_errors, out.sync_errors, out.seal_sync_errors, out.batch_limit_changes, out.lost_unsynced, out.uncertain_kept, out.wall_steps_back, out.month_rollups, out.opens_without_hot, out.forgets, out.forget_map_errors, out.forgets_after_map_error, out.queries, out.max_segs },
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
