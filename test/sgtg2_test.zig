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
        .rows = 24,
        .cursor_x = 3,
        .cursor_y = 0,
        .flags = sgtg2.PHONE_FLAG_KEYFRAME | sgtg2.PHONE_FLAG_CURSOR_VIS,
        .changed_rows = 1,
    });
    const rlen = try sgtg2.encodePhoneRow(buf[hlen..], 0, &cells);
    try std.testing.expect(rlen > 4);
    const hdr = try sgtg2.readPhoneHeader(buf[0..hlen]);
    try std.testing.expectEqual(@as(u16, 3), hdr.pane_id);
    try std.testing.expectEqual(@as(u64, 42), hdr.gen);
    try std.testing.expectEqual(@as(u8, 1), hdr.changed_rows);
    const run_count = std.mem.readInt(u16, buf[hlen + 2 ..][0..2], .little);
    try std.testing.expectEqual(@as(u16, 2), run_count);
}
