const std = @import("std");
const linux = std.os.linux;
const sgtg2 = @import("sgtg2");

test "sgtg2 ABI sizes and cache-line alignment" {
    try std.testing.expectEqual(@as(usize, 256), @sizeOf(sgtg2.Sgtg2SlabHeader));
    try std.testing.expectEqual(@as(usize, 256), @sizeOf(sgtg2.FrameMeta));
    try std.testing.expectEqual(@as(usize, 40), @sizeOf(sgtg2.TextSpan));
    try std.testing.expectEqual(@as(usize, 56), @sizeOf(sgtg2.ImagePlacement));
    try std.testing.expectEqual(@as(usize, 40), @sizeOf(sgtg2.LayerRect));
    try std.testing.expectEqual(@as(usize, 192), @sizeOf(sgtg2.TableDesc));
    try std.testing.expectEqual(@as(usize, 65536), @sizeOf(sgtg2.InputRing));
    try std.testing.expectEqual(@as(usize, 22), @sizeOf(sgtg2.PhoneDeltaHeader));
    try std.testing.expectEqual(@as(usize, 128), @offsetOf(sgtg2.Sgtg2SlabHeader, "surface_id"));
}

test "sgtg2 sealed memfd creation, rejection of unsealed fds, and triple-buffer seqlock" {
    const fd = try sgtg2.createSealedMemfd("sgtg2-test", @sizeOf(sgtg2.Sgtg2Slab));
    defer _ = linux.close(fd);

    const sz = try sgtg2.verifySealedMemfd(fd, @sizeOf(sgtg2.Sgtg2Slab));
    try std.testing.expectEqual(@sizeOf(sgtg2.Sgtg2Slab), sz);

    // Unsealed memfd must be rejected with UnsealedMemfd (zero SIGBUS surface)
    const raw_rc = linux.syscall2(.memfd_create, @intFromPtr("unsealed"), sgtg2.MFD_CLOEXEC | sgtg2.MFD_ALLOW_SEALING);
    try std.testing.expect(@as(isize, @bitCast(raw_rc)) >= 0);
    const raw_fd: i32 = @intCast(raw_rc);
    defer _ = linux.close(raw_fd);
    _ = linux.syscall2(.ftruncate, @bitCast(@as(isize, raw_fd)), @sizeOf(sgtg2.Sgtg2Slab));
    try std.testing.expectError(error.UnsealedMemfd, sgtg2.verifySealedMemfd(raw_fd, @sizeOf(sgtg2.Sgtg2Slab)));

    const w_slab = try sgtg2.mmapSlabReadWrite(fd);
    defer sgtg2.munmapSlab(w_slab);
    const r_slab = try sgtg2.mmapSlabReadOnly(fd);
    defer sgtg2.munmapSlab(r_slab);

    var writer = sgtg2.SlabWriter.init(w_slab, 42);
    // Before first publish, beginRead returns null
    try std.testing.expect(sgtg2.beginRead(r_slab) == null);

    // Frame 1
    {
        const slot = writer.beginFrame();
        slot.meta.flags = sgtg2.FLAG_READY | sgtg2.FLAG_FOCUSED;
        slot.meta.cols = 80;
        slot.meta.rows = 24;
        slot.meta.cell_count = 1;
        slot.cells[0] = .{ .cp = 'A', .fg_rgba = 0xFFFFFFFF, .bg_rgba = 0, .attrs = 0 };
        slot.meta.markRowDirty(0);

        const text = "Hello SGTG v2";
        @memcpy(slot.utf8_arena[0..text.len], text);
        slot.meta.utf8_len = text.len;
        slot.meta.span_count = 1;
        slot.spans[0] = .{
            .x_px = 16.5,
            .y_px = 40.0,
            .utf8_off = 0,
            .utf8_len = text.len,
            .font_px = 24,
            .face_id = @backingInt(sgtg2.FontFaceId.prose_bold),
            .fg_rgba = 0xFF112233,
        };
        const gen = writer.commitFrame();
        try std.testing.expectEqual(@as(u64, 1), gen);
    }

    const snap = sgtg2.beginRead(r_slab) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u64, 1), snap.meta.frame_gen);
    try std.testing.expect(snap.meta.isRowDirty(0));
    try std.testing.expect(!snap.meta.isRowDirty(1));
    try std.testing.expectEqual(@as(u32, 'A'), snap.slot.cells[0].cp);
    const txt = sgtg2.spanText(snap.slot, &snap.meta, &snap.slot.spans[0]) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("Hello SGTG v2", txt);
    try std.testing.expect(sgtg2.validateSeq(r_slab, snap.slot_idx, snap.seq));

    // Begin frame 2 without committing (leaves a second slot odd); reader must STILL read frame 1 cleanly!
    const slot2 = writer.beginFrame();
    slot2.meta.flags = sgtg2.FLAG_READY;
    const snap_during_write = sgtg2.beginRead(r_slab) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u64, 1), snap_during_write.meta.frame_gen);
    try std.testing.expect(sgtg2.validateSeq(r_slab, snap.slot_idx, snap.seq));

    _ = writer.commitFrame();
    const snap2 = sgtg2.beginRead(r_slab) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u64, 2), snap2.meta.frame_gen);
}

test "sgtg2 bounds validation rejects out-of-range spans and counts" {
    var slot: sgtg2.FrameSlot = .{};
    slot.meta.flags = sgtg2.FLAG_READY;
    slot.meta.utf8_len = 5;
    var bad_span: sgtg2.TextSpan = .{ .utf8_off = 3, .utf8_len = 4 };
    try std.testing.expect(sgtg2.spanText(&slot, &slot.meta, &bad_span) == null);

    var bad_meta: sgtg2.FrameMeta = .{ .flags = sgtg2.FLAG_READY, .span_count = sgtg2.MAX_SPANS + 1 };
    try std.testing.expect(!sgtg2.validateMeta(&bad_meta));
}

test "sgtg2 table hitTest O(1)" {
    var tbl: sgtg2.TableDesc = .{
        .table_id = 7,
        .x_px = 10,
        .y_px = 20,
        .w_px = 300,
        .h_px = 128,
        .row_h_px = 25,
        .header_h_px = 28,
        .col_count = 3,
        .vis_rows = 4,
        .total_rows = 10,
        .scroll_row = 2,
    };
    tbl.col_x_px[0] = 80;
    tbl.col_x_px[1] = 200;
    tbl.col_x_px[2] = 300;

    // Header col 1
    const h = tbl.hitTest(120, 30) orelse return error.TestUnexpectedResult;
    try std.testing.expect(h.in_header);
    try std.testing.expectEqual(@as(u16, 1), h.col);

    // Row 1 visible -> logical row 2 + 1 = 3, col 2
    const r = tbl.hitTest(250, 20 + 28 + 30) orelse return error.TestUnexpectedResult;
    try std.testing.expect(!r.in_header);
    try std.testing.expectEqual(@as(u16, 2), r.col);
    try std.testing.expectEqual(@as(u32, 3), r.row);

    // Outside table
    try std.testing.expect(tbl.hitTest(5, 30) == null);
}

test "sgtg2 SPSC InputRing push/pop and wraparound" {
    var ring: sgtg2.InputRing = .{};
    try std.testing.expect(ring.pop() == null);
    for (0..10) |i| {
        try std.testing.expect(ring.push(.{
            .kind = @backingInt(sgtg2.InputKind.key),
            .keysym = @intCast(65 + i),
        }));
    }
    for (0..10) |i| {
        const ev = ring.pop() orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(u32, @intCast(65 + i)), ev.keysym);
    }
    try std.testing.expect(ring.pop() == null);
}

test "sgtg2 InputRing reports full at capacity - 1 and keeps every queued event" {
    var ring: sgtg2.InputRing = .{};
    for (0..3) |lap| {
        for (0..sgtg2.INPUT_RING_CAP - 1) |i| try std.testing.expect(ring.push(tagged(@intCast(lap), @intCast(i))));
        try std.testing.expect(!ring.push(tagged(9, 9)));
        for (0..sgtg2.INPUT_RING_CAP - 1) |i| {
            const ev = ring.pop() orelse return error.TestUnexpectedResult;
            try std.testing.expectEqualSlices(u8, std.mem.asBytes(&tagged(@intCast(lap), @intCast(i))), std.mem.asBytes(&ev));
        }
        try std.testing.expect(ring.pop() == null);
    }
}

/// An event whose every field is derived from (producer, seq), so the
/// consumer can rebuild it and compare all 64 bytes: a torn or mixed slot
/// differs somewhere.
fn tagged(producer: u32, seq: u32) sgtg2.InputEvent {
    const h = (producer +% 1) *% 0x9E3779B1 ^ seq *% 0x85EBCA77;
    var ev: sgtg2.InputEvent = .{
        .kind = @truncate(h),
        .mods = @truncate(h >> 8),
        .state = @truncate(h >> 16),
        .utf8_len = @truncate(h >> 24),
        .keysym = seq,
        .keycode = h,
        .button = ~h,
        .x_px = @floatFromInt(seq),
        .y_px = @floatFromInt(producer),
        .dx_px = @floatFromInt(h >> 8),
        .dy_px = @floatFromInt(h >> 16),
        .width = h ^ 0xAAAAAAAA,
        .height = h ^ 0x55555555,
        .scale_num = @truncate(h),
        .scale_den = @truncate(h >> 16),
        .table_id = producer,
    };
    for (&ev.utf8, 0..) |*b, i| b.* = @truncate(h >> @intCast(i % 4 * 8) ^ i);
    return ev;
}

const mpsc_producers = 4;
const mpsc_per_producer = 25_000;

/// go: 0 = wait, 1 = run, 2 = stop (the consumer failed; quit so join returns).
fn mpscProduce(ring: *sgtg2.InputRing, producer: u32, go: *const std.atomic.Value(u8)) void {
    while (go.load(.acquire) == 0) std.atomic.spinLoopHint();
    for (0..mpsc_per_producer) |seq| {
        const ev = tagged(producer, @intCast(seq));
        while (!ring.push(ev)) {
            if (go.load(.monotonic) == 2) return;
            std.atomic.spinLoopHint();
        }
    }
}

test "sgtg2 MPSC InputRing: concurrent producers lose, tear, duplicate or reorder nothing" {
    // 64 KiB on the heap, not the test stack, so it is shared like the memfd.
    const ring = try std.testing.allocator.create(sgtg2.InputRing);
    defer std.testing.allocator.destroy(ring);
    ring.* = .{};
    var go = std.atomic.Value(u8).init(0);
    var threads: [mpsc_producers]std.Thread = undefined;
    var spawned: usize = 0;
    // On any failure, stop and join the producers before the ring is freed.
    defer {
        go.store(2, .release);
        for (threads[0..spawned]) |t| t.join();
    }
    for (&threads, 0..) |*t, p| {
        t.* = try std.Thread.spawn(.{ .stack_size = 256 * 1024 }, mpscProduce, .{ ring, @as(u32, @intCast(p)), &go });
        spawned += 1;
    }
    go.store(1, .release);

    // This thread is the single consumer. Per producer, sequence numbers
    // must arrive exactly 0, 1, 2, ...: a loss, duplicate or reorder breaks
    // that, and a torn slot breaks the byte comparison.
    var next_seq: [mpsc_producers]u32 = @splat(0);
    var received: usize = 0;
    while (received < mpsc_producers * mpsc_per_producer) {
        const ev = ring.pop() orelse {
            std.atomic.spinLoopHint();
            continue;
        };
        const p = ev.table_id;
        try std.testing.expect(p < mpsc_producers);
        try std.testing.expectEqual(next_seq[p], ev.keysym);
        try std.testing.expectEqualSlices(u8, std.mem.asBytes(&tagged(p, next_seq[p])), std.mem.asBytes(&ev));
        next_seq[p] += 1;
        received += 1;
    }
    // Every event arrived, so every producer has returned; the deferred
    // join cannot block, and nothing is left behind them.
    try std.testing.expect(ring.pop() == null);
    for (next_seq) |n| try std.testing.expectEqual(@as(u32, mpsc_per_producer), n);
}

test "sgtg2 SCM_RIGHTS send/recv with sealed memfd + wake eventfd + peercred" {
    var sv: [2]i32 = .{ -1, -1 };
    const rc = linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &sv);
    try std.testing.expect(@as(isize, @bitCast(rc)) == 0);
    defer _ = linux.close(sv[0]);
    defer _ = linux.close(sv[1]);

    try sgtg2.verifyPeerUid(sv[0]);

    const slab_fd = try sgtg2.createSealedMemfd("sgtg2-scm", @sizeOf(sgtg2.Sgtg2Slab));
    defer _ = linux.close(slab_fd);
    const wake_fd = try sgtg2.createWakeEventfd();
    defer _ = linux.close(wake_fd);

    var payload: sgtg2.AttachSurfacePayload = .{ .surface_id = 99, .wl_surface_id = 12, .flags = 0 };
    @memcpy(payload.tag[0..10], "kaj-pane-1");
    try sgtg2.sendMsgWithFds(
        sv[0],
        .{ .opcode = @backingInt(sgtg2.KajOp.attach_surface), .req_id = 7 },
        std.mem.asBytes(&payload),
        &.{ slab_fd, wake_fd },
    );

    var recv_buf: [256]u8 = undefined;
    var fds: [sgtg2.MAX_CTRL_FDS]i32 = undefined;
    const res = try sgtg2.recvMsgWithFds(sv[1], &recv_buf, &fds);
    defer {
        for (0..res.fd_count) |k| _ = linux.close(fds[k]);
    }

    try std.testing.expectEqual(@backingInt(sgtg2.KajOp.attach_surface), res.hdr.opcode);
    try std.testing.expectEqual(@as(u64, 7), res.hdr.req_id);
    try std.testing.expectEqual(@as(usize, 2), res.fd_count);
    try std.testing.expectEqual(@sizeOf(sgtg2.AttachSurfacePayload), res.payload_len);

    _ = try sgtg2.verifySealedMemfd(fds[0], @sizeOf(sgtg2.Sgtg2Slab));
    sgtg2.signalWake(wake_fd);
    try std.testing.expectEqual(@as(u64, 1), sgtg2.drainWake(fds[1]));
}

test "sgtg2 phone binary delta roundtrip" {
    const cells = [_]sgtg2.TermCell{
        .{ .cp = 'H', .fg_rgba = 0xFF00FF00, .bg_rgba = 0xFF000000, .attrs = sgtg2.ATTR_BOLD },
        .{ .cp = 'i', .fg_rgba = 0xFF00FF00, .bg_rgba = 0xFF000000, .attrs = sgtg2.ATTR_BOLD },
        .{ .cp = '!', .fg_rgba = 0xFFFFFFFF, .bg_rgba = 0xFF000000, .attrs = 0 },
    };
    var buf: [256]u8 = undefined;
    const hlen = try sgtg2.writePhoneHeader(&buf, .{
        .pane_id = 3,
        .gen = 42,
        .cols = 80,
        .rows = 320,
        .cursor_x = 3,
        .cursor_y = 0,
        .flags = sgtg2.PHONE_FLAG_KEYFRAME | sgtg2.PHONE_FLAG_CURSOR_VIS,
        .changed_rows = 300,
    });
    try std.testing.expectEqual(sgtg2.PHONE_HEADER_LEN, hlen);
    const rlen = try sgtg2.encodePhoneRow(buf[hlen..], 0, &cells);
    try std.testing.expect(rlen > 4);
    const hdr = try sgtg2.readPhoneHeader(buf[0..hlen]);
    try std.testing.expectEqual(@as(u16, 3), hdr.pane_id);
    try std.testing.expectEqual(@as(u64, 42), hdr.gen);
    try std.testing.expectEqual(@as(u16, 300), hdr.changed_rows);
    const run_count = std.mem.readInt(u16, buf[hlen + 2 ..][0..2], .little);
    try std.testing.expectEqual(@as(u16, 2), run_count);
}

test "sgtg2 FrameMeta per-frame metrics and legacy header fallback" {
    const slab = try std.testing.allocator.create(sgtg2.Sgtg2Slab);
    defer std.testing.allocator.destroy(slab);
    slab.* = .{};

    var writer = sgtg2.SlabWriter.init(slab, 7);
    slab.hdr.cell_w = 12;
    slab.hdr.cell_h = 24;
    slab.hdr.base_font_px = 20;
    slab.hdr.asc = 19;

    // Frame 1 without setMetrics: resolveMetrics falls back to slab.hdr
    {
        const slot = writer.beginFrame();
        slot.meta.flags = sgtg2.FLAG_READY;
        _ = writer.commitFrame();
    }
    const snap1 = sgtg2.beginRead(slab) orelse return error.TestUnexpectedResult;
    const m1 = snap1.meta.resolveMetrics(&slab.hdr);
    try std.testing.expectEqual(@as(u16, 12), m1.cell_w);
    try std.testing.expectEqual(@as(u16, 24), m1.cell_h);

    // Frame 2 with setMetrics: resolveMetrics reads seqlock-protected meta fields
    writer.setMetrics(.{
        .phys_w = 2560,
        .phys_h = 1600,
        .scale_num = 8,
        .scale_den = 5,
        .base_font_px = 28,
        .cell_w = 17,
        .cell_h = 36,
        .asc = 29,
        .ul_pos = 32,
        .ul_th = 2,
        .st_pos = 18,
        .st_th = 2,
    });
    {
        const slot = writer.beginFrame();
        slot.meta.flags = sgtg2.FLAG_READY;
        _ = writer.commitFrame();
    }
    const snap2 = sgtg2.beginRead(slab) orelse return error.TestUnexpectedResult;
    const m2 = snap2.meta.resolveMetrics(&slab.hdr);
    try std.testing.expectEqual(@as(u32, 2560), m2.phys_w);
    try std.testing.expectEqual(@as(u16, 17), m2.cell_w);
    try std.testing.expectEqual(@as(u16, 36), m2.cell_h);
    try std.testing.expectEqual(@as(u16, 28), m2.base_font_px);
    // Header remained untouched (no unsynchronized header mutation)
    try std.testing.expectEqual(@as(u16, 12), slab.hdr.cell_w);
}

fn seqlockWriterThread(slab: *sgtg2.Sgtg2Slab, stop: *std.atomic.Value(u8)) void {
    var writer = sgtg2.SlabWriter.init(slab, 99);
    var gen: u32 = 1;
    while (stop.load(.acquire) == 0) : (gen +%= 1) {
        const cw: u16 = 10 + @as(u16, @intCast(gen % 20));
        const ch: u16 = cw * 2;
        writer.setMetrics(.{
            .phys_w = @as(u32, cw) * 80,
            .phys_h = @as(u32, ch) * 24,
            .scale_num = 8,
            .scale_den = 5,
            .base_font_px = cw + 4,
            .cell_w = cw,
            .cell_h = ch,
            .asc = ch - 4,
            .ul_pos = ch - 2,
            .ul_th = 2,
            .st_pos = ch / 2,
            .st_th = 2,
        });
        const slot = writer.beginFrame();
        slot.meta.flags = sgtg2.FLAG_READY;
        slot.meta.cols = 64;
        slot.meta.rows = 1;
        slot.meta.cell_count = 64;
        for (0..64) |i| {
            slot.cells[i] = .{
                .cp = gen,
                .fg_rgba = gen ^ 0x5A5A5A5A,
                .bg_rgba = cw,
                .attrs = ch,
            };
        }
        _ = writer.commitFrame();
        if (gen >= 40_000) break;
    }
    stop.store(1, .release);
}

test "sgtg2 concurrent seqlock reader never observes a torn frame or metric mismatch" {
    const slab = try std.testing.allocator.create(sgtg2.Sgtg2Slab);
    defer std.testing.allocator.destroy(slab);
    slab.* = .{};

    var stop = std.atomic.Value(u8).init(0);
    const t = try std.Thread.spawn(.{ .stack_size = 256 * 1024 }, seqlockWriterThread, .{ slab, &stop });
    defer {
        stop.store(1, .release);
        t.join();
    }

    var validated: usize = 0;
    while (stop.load(.acquire) == 0 or validated == 0) {
        const snap = sgtg2.beginRead(slab) orelse {
            std.atomic.spinLoopHint();
            continue;
        };
        const m = snap.meta.resolveMetrics(&slab.hdr);
        var copy: [64]sgtg2.TermCell = undefined;
        @memcpy(&copy, snap.slot.cells[0..64]);
        if (!sgtg2.validateSeq(slab, snap.slot_idx, snap.seq)) continue;

        // Every validated read MUST be 100% consistent across all 64 cells and metrics
        const expected_gen = copy[0].cp;
        try std.testing.expectEqual(m.cell_w * 2, m.cell_h);
        try std.testing.expectEqual(@as(u32, m.cell_w) * 80, m.phys_w);
        for (copy) |c| {
            try std.testing.expectEqual(expected_gen, c.cp);
            try std.testing.expectEqual(expected_gen ^ 0x5A5A5A5A, c.fg_rgba);
            try std.testing.expectEqual(@as(u32, m.cell_w), c.bg_rgba);
            try std.testing.expectEqual(@as(u32, m.cell_h), c.attrs);
        }
        validated += 1;
        if (validated >= 20_000) break;
    }
    try std.testing.expect(validated > 0);
}
