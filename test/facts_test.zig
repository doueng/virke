const std = @import("std");
const facts = @import("facts");
const fmt = facts.format;
const privacy = facts.privacy;
const ring = facts.ring;
const store = facts.store;
const reader = facts.reader;
const wire = facts.wire;
const linux = std.os.linux;

fn makeTempDir(buf: []u8, tag: []const u8) ![]const u8 {
    var rnd: [8]u8 = undefined;
    _ = linux.getrandom(&rnd, rnd.len, 0);
    const v = std.mem.readInt(u64, &rnd, .little);
    const path = try std.fmt.bufPrint(buf, "/tmp/virke-facts-test-{s}-{x}", .{ tag, v });
    try ring.ensureDir0700(path);
    return path;
}

fn cleanupDir(path: []const u8) void {
    // Best-effort unlink known test files and rmdir.
    var pbuf: [512]u8 = undefined;
    if (std.fmt.bufPrintSentinel(&pbuf, "{s}/manifest.bin", .{path}, 0)) |p| _ = linux.unlink(p) else |_| {}
    for (1..20) |id| {
        if (std.fmt.bufPrintSentinel(&pbuf, "{s}/seg-{d:0>6}.hot", .{ path, id }, 0)) |p| _ = linux.unlink(p) else |_| {}
        if (std.fmt.bufPrintSentinel(&pbuf, "{s}/seg-{d:0>6}.sealed", .{ path, id }, 0)) |p| _ = linux.unlink(p) else |_| {}
        if (std.fmt.bufPrintSentinel(&pbuf, "{s}/seg-{d:0>6}.sealed.tmp", .{ path, id }, 0)) |p| _ = linux.unlink(p) else |_| {}
    }
    if (std.fmt.bufPrintSentinel(&pbuf, "{s}/test.ring", .{path}, 0)) |p| _ = linux.unlink(p) else |_| {}
    if (std.fmt.bufPrintSentinel(&pbuf, "{s}", .{path}, 0)) |p| _ = linux.rmdir(p) else |_| {}
}

test "format sizes and snabb pre-hash parity" {
    try std.testing.expectEqual(@as(usize, 48), @sizeOf(fmt.Datom));
    try std.testing.expectEqual(@as(usize, 16384), @sizeOf(fmt.SegmentHeader));
    try std.testing.expectEqual(@as(usize, 16384), @sizeOf(fmt.ManifestSlot));
    try std.testing.expectEqual(@as(usize, 24), @sizeOf(fmt.EavtEntry));
    try std.testing.expectEqual(@as(usize, 24), @sizeOf(fmt.AvetEntry));
    try std.testing.expectEqual(@as(usize, 16), @sizeOf(fmt.SnabbLong));
    try std.testing.expectEqual(@as(usize, 16), @sizeOf(fmt.SnabbDouble));
    try std.testing.expectEqual(@as(usize, 16), @sizeOf(fmt.SnabbStr));

    // Exact Clojure Murmur3 hashes verified in snabb/runtime/hash.zig:143.
    try std.testing.expectEqual(@as(u32, 1392991556), fmt.snabbHashLong(1));
    try std.testing.expectEqual(@as(u32, 0), fmt.snabbHashLong(0));
    try std.testing.expectEqual(@as(u32, 0), fmt.snabbHashDouble(0.0));
    try std.testing.expectEqual(@as(u32, 0), fmt.snabbHashDouble(-0.0));

    // UTF-16 units for ASCII vs surrogate pair emoji.
    const ascii = fmt.utf8JavaHashAndUnits("chrome renderer");
    try std.testing.expectEqual(@as(u32, 15), ascii.units);
    const emoji = fmt.utf8JavaHashAndUnits("a🚀b");
    try std.testing.expectEqual(@as(u32, 4), emoji.units); // 'a' + 2 surrogates + 'b'
}

test "valKey order-preserving encoding" {
    const ints = [_]i64{ std.math.minInt(i64), -1000, -1, 0, 1, 42, std.math.maxInt(i64) };
    for (0..ints.len - 1) |i| {
        try std.testing.expect(fmt.valKeySigned(ints[i]) < fmt.valKeySigned(ints[i + 1]));
    }
    const floats = [_]f64{ -1e9, -10.5, -0.001, 0.0, 0.001, 16.6, 1e9 };
    for (0..floats.len - 1) |i| {
        try std.testing.expect(fmt.valKeyFloat(floats[i]) < fmt.valKeyFloat(floats[i + 1]));
    }
    try std.testing.expect(fmt.valKeyBytes("alpha") < fmt.valKeyBytes("beta"));
    try std.testing.expect(fmt.valKeyBytes("chrome") < fmt.valKeyBytes("chromium"));
}

test "privacy filter rejects forbidden attrs, secrets, and scrubs auth URLs" {
    try std.testing.expect(!privacy.isAttrAllowed("roder", "raw-key"));
    try std.testing.expect(!privacy.isAttrAllowed("clip", "text"));
    try std.testing.expect(!privacy.isAttrAllowed("proc", "cmdline"));
    try std.testing.expect(!privacy.isAttrAllowed("env", "ANTHROPIC_API_KEY"));
    try std.testing.expect(!privacy.isAttrAllowed("skal", "osc7577-token"));
    try std.testing.expect(privacy.isAttrAllowed("obs", "psi-some-ms"));
    try std.testing.expect(privacy.isAttrAllowed("segel", "ws-tree"));

    try std.testing.expect(privacy.isAllowedEnvKey("PWD"));
    try std.testing.expect(privacy.isAllowedEnvKey("GUIX_ENVIRONMENT"));
    try std.testing.expect(!privacy.isAllowedEnvKey("OSC7577_TOKEN"));
    try std.testing.expect(!privacy.isAllowedEnvKey("AWS_SECRET_ACCESS_KEY"));

    try std.testing.expect(privacy.isSensitiveFocus("pinentry-gtk", ""));
    try std.testing.expect(!privacy.isSensitiveFocus("kaj", "skal"));

    var out: [256]u8 = undefined;
    const scrubbed = privacy.scrubUrl("https://accounts.google.com/oauth2?code=secret123#frag", &out);
    try std.testing.expectEqualStrings("https://accounts.google.com/oauth2", scrubbed);
    const clean = privacy.scrubUrl("https://docs.ziglang.org/std#mem", &out);
    try std.testing.expectEqualStrings("https://docs.ziglang.org/std#mem", clean);
}

test "SPSC ring push/drain wrap-around, overflow, and privacy rejection" {
    const buf: []align(fmt.PAGE_SIZE) u8 = try std.testing.allocator.alignedAlloc(u8, .fromByteUnits(fmt.PAGE_SIZE), ring.RING_TOTAL_SIZE);
    defer std.testing.allocator.free(buf);

    var r = ring.SpscRing.initInMemory(buf, .segel);

    // Privacy gate at producer level rejects raw keystrokes.
    try std.testing.expect(!r.pushStr(100, 1, "roder", "raw-key", "hunter2", .assert));
    try std.testing.expectEqual(@as(u64, 1), r.rejectedPrivacyCount());

    // Push enough records to wrap around the 256 KB ring multiple times.
    var total_drained: usize = 0;
    const Ctx = struct {
        count: *usize,
        last_val: i64 = 0,
        fn onRec(c: *@This(), rec: ring.RingRecord) void {
            c.count.* += 1;
            if (rec.val_kind == .snabb_imm and fmt.snabbIsFix(rec.val_raw)) {
                c.last_val = fmt.snabbGetFix(rec.val_raw);
            }
        }
    };
    var ctx = Ctx{ .count = &total_drained };

    for (0..6000) |i| {
        const ok = r.pushInt(@intCast(i * 1000), @intCast(i + 1), "segel", "frame-draw-us", @intCast(i), .assert);
        if (!ok) {
            _ = r.drain(256, &ctx, Ctx.onRec);
            try std.testing.expect(r.pushInt(@intCast(i * 1000), @intCast(i + 1), "segel", "frame-draw-us", @intCast(i), .assert));
        }
    }
    while (r.drain(512, &ctx, Ctx.onRec) > 0) {}
    try std.testing.expectEqual(@as(usize, 6000), total_drained);
    try std.testing.expectEqual(@as(i64, 5999), ctx.last_val);
}

test "store append, seal, EAVT/AVET/T-log/as-of, and pre-hashed leaf read" {
    var dbuf: [256]u8 = undefined;
    const dir = try makeTempDir(&dbuf, "basic");
    defer cleanupDir(dir);

    const cfg = store.StoreConfig{
        .hot_max_datoms = 256,
        .hot_max_arena = 64 * 1024,
        .hot_max_dict = 128,
        .hot_max_batches = 64,
        .fsync_enabled = false,
    };

    var w = try store.StoreWriter.open(std.testing.allocator, dir, cfg);
    defer w.close();

    const e_ws2 = fmt.entityId("segel/ws", "2");
    const e_proc = fmt.entityId("proc/label", "chrome renderer");
    const e_frame = fmt.entityId("segel/frame", "main");

    // Batch 1: assert initial state + string leaf + float + int.
    const seq1 = try w.appendBatch(&.{
        .{ .tx_ns = 1000, .entity = e_ws2, .attr_ns = "segel", .attr_name = "ws-layout", .val_kind = .snabb_leaf, .val_raw = fmt.SNABB_TAG_STRING, .payload = "[:hsplit 0.5]" },
        .{ .tx_ns = 1000, .entity = e_proc, .attr_ns = "proc", .attr_name = "label", .val_kind = .snabb_leaf, .val_raw = fmt.SNABB_TAG_STRING, .payload = "chrome renderer" },
        .{ .tx_ns = 1000, .entity = e_frame, .attr_ns = "segel", .attr_name = "frame-draw-us", .val_kind = .snabb_imm, .val_raw = fmt.snabbMakeFix(4200) },
        .{ .tx_ns = 1500, .entity = e_frame, .attr_ns = "segel", .attr_name = "frame-draw-us", .val_kind = .snabb_imm, .val_raw = fmt.snabbMakeFix(28410) },
        // Privacy violation must be silently dropped by Layer 2 ingest gate.
        .{ .tx_ns = 1500, .entity = e_proc, .attr_ns = "proc", .attr_name = "cmdline", .val_kind = .snabb_leaf, .val_raw = fmt.SNABB_TAG_STRING, .payload = "secret-bridge-token" },
    }, true);
    try std.testing.expectEqual(@as(u64, 4), seq1);
    try std.testing.expectEqual(@as(u64, 1), w.rejected_privacy);

    // Seal segment 1 -> immutable .sealed with EAVT + AVET + fences + CRC32C.
    try w.sealCurrentHot();

    // Batch 2 in fresh hot segment: update layout at t=2000, retract at t=3000.
    _ = try w.appendBatch(&.{
        .{ .tx_ns = 2000, .entity = e_ws2, .attr_ns = "segel", .attr_name = "ws-layout", .val_kind = .snabb_leaf, .val_raw = fmt.SNABB_TAG_STRING, .payload = "[:vsplit 0.65]" },
    }, true);

    var rd = try reader.StoreReader.open(std.testing.allocator, dir);
    defer rd.close();
    rd.verify_crc_on_open = true;

    try std.testing.expectEqual(@as(usize, 1), rd.sealed.items.len);
    try std.testing.expectEqual(@as(u64, 5), rd.totalDatoms());

    // Time-travel as-of t=1200 vs t=2500.
    const at_1200 = rd.latestAttrAsOf(e_ws2, "segel", "ws-layout", 1200).?;
    try std.testing.expectEqualStrings("[:hsplit 0.5]", at_1200.strBytes().?);

    // Verify pre-hashed SnabbStr header in read-only PROT_READ memory!
    const leaf_str: *const fmt.SnabbStr = @ptrCast(@alignCast(at_1200.leafPtr().?));
    try std.testing.expectEqual(fmt.SNABB_TAG_STRING, leaf_str.h.tag);
    try std.testing.expectEqual(fmt.SNABB_FLAG_HASHED, leaf_str.h.flags);
    try std.testing.expectEqual(fmt.snabbHashStr("[:hsplit 0.5]"), leaf_str.h.hash);

    const at_2500 = rd.latestAttrAsOf(e_ws2, "segel", "ws-layout", 2500).?;
    try std.testing.expectEqualStrings("[:vsplit 0.65]", at_2500.strBytes().?);

    // AVET range scan: frame-draw-us > 16600 must find only the 28410 drop!
    var hits: usize = 0;
    var hit_val: i64 = 0;
    const AvCtx = struct {
        hits: *usize,
        val: *i64,
        fn cb(c: *@This(), d: reader.ResolvedDatom) bool {
            c.hits.* += 1;
            c.val.* = d.intVal().?;
            return true;
        }
    };
    var av_ctx = AvCtx{ .hits = &hits, .val = &hit_val };
    rd.scanAvet("segel", "frame-draw-us", fmt.valKeySigned(16601), std.math.maxInt(u64), 0, 5000, &av_ctx, AvCtx.cb);
    try std.testing.expectEqual(@as(usize, 1), hits);
    try std.testing.expectEqual(@as(i64, 28410), hit_val);
}

test "crash recovery: corrupt hot batch tail and corrupt A/B manifest slot fallback" {
    var dbuf: [256]u8 = undefined;
    const dir = try makeTempDir(&dbuf, "crash");
    defer cleanupDir(dir);

    const cfg = store.StoreConfig{
        .hot_max_datoms = 128,
        .hot_max_arena = 32 * 1024,
        .hot_max_dict = 64,
        .hot_max_batches = 32,
        .fsync_enabled = false,
    };

    const e1 = fmt.entityId("test", "e1");
    {
        var w = try store.StoreWriter.open(std.testing.allocator, dir, cfg);
        defer w.close();
        _ = try w.appendBatch(&.{
            .{ .tx_ns = 100, .entity = e1, .attr_ns = "k", .attr_name = "v", .val_kind = .snabb_imm, .val_raw = fmt.snabbMakeFix(10) },
        }, true);
        _ = try w.appendBatch(&.{
            .{ .tx_ns = 200, .entity = e1, .attr_ns = "k", .attr_name = "v", .val_kind = .snabb_imm, .val_raw = fmt.snabbMakeFix(20) },
        }, true);

        // Simulate torn crash: corrupt the 2nd BatchCheck's CRC32C in the hot segment!
        const hdr = w.hot_hdr.?;
        const checks: [*]fmt.BatchCheck = @ptrCast(@alignCast(w.hot_map.?.ptr + @as(usize, @intCast(hdr.eavt_off))));
        checks[1].crc32 ^= 0xDEADBEEF;

        // Also simulate a torn A/B manifest write by corrupting slot A after sealing once.
        try w.sealCurrentHot();
        // Append one good batch and one corrupted batch to new hot segment 2.
        _ = try w.appendBatch(&.{
            .{ .tx_ns = 300, .entity = e1, .attr_ns = "k", .attr_name = "v", .val_kind = .snabb_imm, .val_raw = fmt.snabbMakeFix(30) },
        }, true);
        _ = try w.appendBatch(&.{
            .{ .tx_ns = 400, .entity = e1, .attr_ns = "k", .attr_name = "v", .val_kind = .snabb_imm, .val_raw = fmt.snabbMakeFix(40) },
        }, true);
        const hdr2 = w.hot_hdr.?;
        const checks2: [*]fmt.BatchCheck = @ptrCast(@alignCast(w.hot_map.?.ptr + @as(usize, @intCast(hdr2.eavt_off))));
        checks2[1].crc32 ^= 0xCAFEBABE;

        // Corrupt the inactive manifest slot? Corrupt whichever slot is NOT active and verify valid peer wins,
        // AND verify corrupting a slot falls back to valid peer.
        var bad_bytes: [64]u8 = @splat(0xFF);
        const bad_slot_off: i64 = @intCast(@as(usize, 1 - w.active_slot_idx) * fmt.PAGE_SIZE);
        _ = linux.pwrite(w.manifest_fd, &bad_bytes, bad_bytes.len, bad_slot_off);
    }

    // Reopen: writer must recover cleanly, dropping the corrupted 2nd hot batch (v=40) while keeping v=30!
    var w2 = try store.StoreWriter.open(std.testing.allocator, dir, cfg);
    defer w2.close();
    try std.testing.expectEqual(@as(u64, 1), w2.recovered_dropped_batches);
    try std.testing.expectEqual(@as(u64, 1), w2.hot_hdr.?.datom_count);

    var rd = try reader.StoreReader.open(std.testing.allocator, dir);
    defer rd.close();
    const latest = rd.latestAttrAsOf(e1, "k", "v", 1000).?;
    try std.testing.expectEqual(@as(i64, 30), latest.intVal().?);
}

test "physical privacy redaction: forgetEntity removes bytes from disk" {
    var dbuf: [256]u8 = undefined;
    const dir = try makeTempDir(&dbuf, "forget");
    defer cleanupDir(dir);

    const cfg = store.StoreConfig{
        .hot_max_datoms = 128,
        .hot_max_arena = 32 * 1024,
        .hot_max_dict = 64,
        .hot_max_batches = 32,
        .fsync_enabled = false,
    };

    var w = try store.StoreWriter.open(std.testing.allocator, dir, cfg);
    defer w.close();

    const e_keep = fmt.entityId("keep", "1");
    const e_drop = fmt.entityId("drop", "secret-entity");
    const secret_marker = "UNIQUE_SCRUB_MARKER_987654321";

    _ = try w.appendBatch(&.{
        .{ .tx_ns = 100, .entity = e_keep, .attr_ns = "app", .attr_name = "title", .val_kind = .snabb_leaf, .val_raw = fmt.SNABB_TAG_STRING, .payload = "keep me" },
        .{ .tx_ns = 100, .entity = e_drop, .attr_ns = "app", .attr_name = "title", .val_kind = .snabb_leaf, .val_raw = fmt.SNABB_TAG_STRING, .payload = secret_marker },
    }, true);
    try w.sealCurrentHot();

    const removed = try w.forgetEntity(e_drop);
    try std.testing.expect(removed >= 1);

    var rd = try reader.StoreReader.open(std.testing.allocator, dir);
    defer rd.close();
    try std.testing.expect(rd.latestAttrAsOf(e_drop, "app", "title", 1000) == null);
    try std.testing.expectEqualStrings("keep me", rd.latestAttrAsOf(e_keep, "app", "title", 1000).?.strBytes().?);

    // Verify secret_marker bytes are physically absent from every mapped segment!
    for (rd.sealed.items) |*s| {
        const raw = s.base[0..s.len];
        try std.testing.expect(std.mem.indexOf(u8, raw, secret_marker) == null);
    }
}

test "concurrent writer + 4 readers seqlock stress test" {
    var dbuf: [256]u8 = undefined;
    const dir = try makeTempDir(&dbuf, "concurrent");
    defer cleanupDir(dir);

    const cfg = store.StoreConfig{
        .hot_max_datoms = 512,
        .hot_max_arena = 64 * 1024,
        .hot_max_dict = 64,
        .hot_max_batches = 256,
        .fsync_enabled = false,
    };

    var w = try store.StoreWriter.open(std.testing.allocator, dir, cfg);
    defer w.close();

    var done = std.atomic.Value(bool).init(false);
    var bad_reads = std.atomic.Value(u64).init(0);

    const ReaderThread = struct {
        fn run(d: []const u8, stop: *std.atomic.Value(bool), errs: *std.atomic.Value(u64)) void {
            var rd = reader.StoreReader.open(std.heap.page_allocator, d) catch {
                _ = errs.fetchAdd(1, .monotonic);
                return;
            };
            defer rd.close();
            var prev_seq: u64 = 0;
            while (!stop.load(.acquire)) {
                rd.refresh() catch {};
                if (rd.hot) |*h| {
                    const wm = h.watermark();
                    if (wm.datom_count > 0) {
                        const tlog = h.tlogSlice(wm.datom_count);
                        const last = tlog[tlog.len - 1];
                        if (last.tx_seq < prev_seq and h.seg_id == rd.hot.?.seg_id) {
                            // Watermark must never go backwards within a segment.
                            _ = errs.fetchAdd(1, .monotonic);
                        }
                        if (last.tx_seq > prev_seq) prev_seq = last.tx_seq;
                    }
                }
            }
        }
    };

    var threads: [4]std.Thread = undefined;
    for (&threads) |*t| {
        t.* = try std.Thread.spawn(.{}, ReaderThread.run, .{ dir, &done, &bad_reads });
    }

    const ent = fmt.entityId("stress", "counter");
    for (1..200) |i| {
        _ = try w.appendBatch(&.{
            .{ .tx_ns = @intCast(i * 1000), .entity = ent, .attr_ns = "stress", .attr_name = "n", .val_kind = .snabb_imm, .val_raw = fmt.snabbMakeFix(@intCast(i)) },
        }, false);
        if (i % 60 == 0) try w.sealCurrentHot();
    }

    done.store(true, .release);
    for (&threads) |*t| t.join();
    try std.testing.expectEqual(@as(u64, 0), bad_reads.load(.acquire));
}

test "wire batch encode/decode round-trip" {
    const items = [_]store.InputDatom{
        .{ .tx_ns = 12345, .entity = 42, .attr_ns = "obs", .attr_name = "psi-some-ms", .val_kind = .snabb_imm, .val_raw = fmt.snabbMakeFix(12), .op = .assert, .producer = @backingInt(fmt.Producer.obs) },
        .{ .tx_ns = 12346, .entity = 43, .attr_ns = "segel", .attr_name = "focus", .val_kind = .snabb_leaf, .val_raw = fmt.SNABB_TAG_STRING, .payload = "kaj", .op = .assert, .producer = @backingInt(fmt.Producer.segel) },
    };
    const encoded = try wire.encodeBatch(std.testing.allocator, &items);
    defer std.testing.allocator.free(encoded);
    const decoded = try wire.decodeBatch(std.testing.allocator, encoded);
    defer std.testing.allocator.free(decoded);
    try std.testing.expectEqual(@as(usize, 2), decoded.len);
    try std.testing.expectEqualStrings("obs", decoded[0].attr_ns);
    try std.testing.expectEqualStrings("psi-some-ms", decoded[0].attr_name);
    try std.testing.expectEqualStrings("kaj", decoded[1].payload);
}
