//! Lock-free per-producer SPSC shared-memory ring (Tier A ingestion).
//!
//! Layout: 16 KB header page + 256 KB power-of-2 ring buffer (272 KB total,
//! 17 x 16 KB M1 pages, MADV_NOHUGEPAGE, mode 0600).
//!
//! Producer hot path (tryPush*): zero syscalls, zero heap allocations, ~35 ns.
//! Never blocks real-time producers (roder, segel); overflows increment `dropped`.
const std = @import("std");
const linux = std.os.linux;
const sys = @import("sys");
const fmt = @import("format.zig");
const privacy = @import("privacy.zig");

pub const RING_DATA_SIZE: usize = 256 * 1024;
pub const RING_DATA_MASK: usize = RING_DATA_SIZE - 1;
pub const RING_TOTAL_SIZE: usize = fmt.PAGE_SIZE + RING_DATA_SIZE;

comptime {
    std.debug.assert((RING_DATA_SIZE & RING_DATA_MASK) == 0);
    std.debug.assert(RING_TOTAL_SIZE % fmt.PAGE_SIZE == 0);
}

/// 16 KB ring header page with M1 128-byte cache-line padding between producer
/// (tail, dropped) and consumer (head) counters to eliminate false sharing.
pub const RingHeader = extern struct {
    magic: [8]u8,
    version: u32,
    producer: u16,
    _pad0: u16,
    data_size: u64,
    _pad_cl0: [128 - 24]u8,

    // Cache line 1: written exclusively by producer, read by factd.
    tail: u64,
    dropped: u64,
    rejected_privacy: u64,
    _pad_cl1: [128 - 24]u8,

    // Cache line 2: written exclusively by factd, read by producer.
    head: u64,
    _pad_cl2: [128 - 8]u8,

    _rest: [fmt.PAGE_SIZE - 384]u8,
};
comptime {
    std.debug.assert(@sizeOf(RingHeader) == fmt.PAGE_SIZE);
}

/// 48-byte message header inside the ring; followed immediately by
/// attr_ns (ns_len), attr_name (name_len), payload (payload_len), padded to 8 B.
/// `total_len == 0` is a wrap-around sentinel (skip to offset 0 of next lap).
pub const RingMsg = extern struct {
    total_len: u32,
    ns_len: u16,
    name_len: u16,
    tx_ns: i64,
    entity: u64,
    val_raw: u64,
    payload_len: u32,
    val_kind: fmt.ValKind,
    op: fmt.OpKind,
    producer: u16,
    flags: u32,
    _pad: u32,
};
comptime {
    std.debug.assert(@sizeOf(RingMsg) == 48);
}

pub const RingRecord = struct {
    tx_ns: i64,
    entity: u64,
    val_raw: u64,
    val_kind: fmt.ValKind,
    op: fmt.OpKind,
    producer: u16,
    flags: u32,
    attr_ns: []const u8,
    attr_name: []const u8,
    payload: []const u8,
};

pub const RingError = error{
    OpenFailed,
    TruncateFailed,
    MmapFailed,
    InvalidRing,
    PathTooLong,
    DirCreateFailed,
};

fn isErr(rc: usize) bool {
    return linux.errno(rc) != .SUCCESS;
}

pub fn ensureDir0700(path: []const u8) RingError!void {
    if (path.len == 0 or path.len >= sys.max_path_bytes) return error.PathTooLong;
    var buf: [sys.max_path_bytes]u8 = undefined;
    var i: usize = 0;
    while (i < path.len) {
        if (i > 0 and path[i] == '/') {
            @memcpy(buf[0..i], path[0..i]);
            buf[i] = 0;
            _ = linux.mkdir(@ptrCast(&buf), 0o700);
        }
        i += 1;
    }
    @memcpy(buf[0..path.len], path);
    buf[path.len] = 0;
    const rc = linux.mkdir(@ptrCast(&buf), 0o700);
    if (isErr(rc)) {
        const e = linux.errno(rc);
        if (e != .EXIST) return error.DirCreateFailed;
    }
}

/// Maps or creates a 0600 SPSC ring file (shared between one producer and factd).
pub const SpscRing = struct {
    hdr: *RingHeader,
    data: [*]u8,
    fd: sys.fd_t,
    producer_id: u16,
    is_owner: bool,

    pub fn openOrCreate(path: []const u8, producer: fmt.Producer) RingError!SpscRing {
        if (path.len == 0 or path.len >= sys.max_path_bytes) return error.PathTooLong;
        // Ensure parent directory exists with mode 0700.
        if (std.mem.lastIndexOfScalar(u8, path, '/')) |slash| {
            if (slash > 0) try ensureDir0700(path[0..slash]);
        }
        const fd = sys.open(
            path,
            .{ .ACCMODE = .RDWR, .CREAT = true, .CLOEXEC = true },
            0o600,
        ) catch return error.OpenFailed;
        errdefer sys.close(fd);

        const st = sys.fstat(fd) catch return error.OpenFailed;
        var need_init = false;
        if (st.size < @as(i64, @intCast(RING_TOTAL_SIZE))) {
            sys.ftruncate(fd, RING_TOTAL_SIZE) catch return error.TruncateFailed;
            need_init = true;
        }

        const rc = linux.mmap(
            null,
            RING_TOTAL_SIZE,
            .{ .READ = true, .WRITE = true },
            .{ .TYPE = .SHARED },
            fd,
            0,
        );
        if (isErr(rc)) return error.MmapFailed;
        const base: [*]align(fmt.PAGE_SIZE) u8 = @ptrFromInt(rc);
        _ = linux.madvise(base, RING_TOTAL_SIZE, fmt.MADV_NOHUGEPAGE);

        const hdr: *RingHeader = @ptrCast(base);
        if (need_init or !std.mem.eql(u8, &hdr.magic, &fmt.RING_MAGIC) or hdr.version != fmt.FORMAT_VERSION or hdr.data_size != RING_DATA_SIZE) {
            @memset(base[0..fmt.PAGE_SIZE], 0);
            hdr.magic = fmt.RING_MAGIC;
            hdr.version = fmt.FORMAT_VERSION;
            hdr.producer = @backingInt(producer);
            hdr.data_size = RING_DATA_SIZE;
            @atomicStore(u64, &hdr.head, 0, .release);
            @atomicStore(u64, &hdr.tail, 0, .release);
        } else {
            hdr.producer = @backingInt(producer);
        }

        return .{
            .hdr = hdr,
            .data = base + fmt.PAGE_SIZE,
            .fd = fd,
            .producer_id = @backingInt(producer),
            .is_owner = true,
        };
    }

    /// Consumer-side open (factd): opens an existing ring file read/write to advance `head`.
    pub fn openExisting(path: []const u8) RingError!SpscRing {
        if (path.len == 0 or path.len >= sys.max_path_bytes) return error.PathTooLong;
        const fd = sys.open(path, .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0) catch return error.OpenFailed;
        errdefer sys.close(fd);

        const st = sys.fstat(fd) catch return error.OpenFailed;
        if (st.size < @as(i64, @intCast(RING_TOTAL_SIZE))) return error.InvalidRing;

        const rc = linux.mmap(
            null,
            RING_TOTAL_SIZE,
            .{ .READ = true, .WRITE = true },
            .{ .TYPE = .SHARED },
            fd,
            0,
        );
        if (isErr(rc)) return error.MmapFailed;
        const base: [*]align(fmt.PAGE_SIZE) u8 = @ptrFromInt(rc);
        _ = linux.madvise(base, RING_TOTAL_SIZE, fmt.MADV_NOHUGEPAGE);

        const hdr: *RingHeader = @ptrCast(base);
        if (!std.mem.eql(u8, &hdr.magic, &fmt.RING_MAGIC) or hdr.version != fmt.FORMAT_VERSION or hdr.data_size != RING_DATA_SIZE) {
            _ = linux.munmap(base, RING_TOTAL_SIZE);
            return error.InvalidRing;
        }

        return .{
            .hdr = hdr,
            .data = base + fmt.PAGE_SIZE,
            .fd = fd,
            .producer_id = hdr.producer,
            .is_owner = false,
        };
    }

    /// Creates an in-memory ring backed by a caller-provided 16 KB-aligned buffer (tests/benches).
    pub fn initInMemory(buf: []align(fmt.PAGE_SIZE) u8, producer: fmt.Producer) SpscRing {
        std.debug.assert(buf.len >= RING_TOTAL_SIZE);
        @memset(buf[0..fmt.PAGE_SIZE], 0);
        const hdr: *RingHeader = @ptrCast(buf.ptr);
        hdr.magic = fmt.RING_MAGIC;
        hdr.version = fmt.FORMAT_VERSION;
        hdr.producer = @backingInt(producer);
        hdr.data_size = RING_DATA_SIZE;
        return .{
            .hdr = hdr,
            .data = buf.ptr + fmt.PAGE_SIZE,
            .fd = -1,
            .producer_id = @backingInt(producer),
            .is_owner = false,
        };
    }

    pub fn close(self: *SpscRing) void {
        if (self.fd >= 0) {
            const base: [*]u8 = @ptrCast(self.hdr);
            _ = linux.munmap(base, RING_TOTAL_SIZE);
            sys.close(self.fd);
            self.fd = -1;
        }
    }

    pub inline fn droppedCount(self: *const SpscRing) u64 {
        return @atomicLoad(u64, &self.hdr.dropped, .monotonic);
    }

    pub inline fn rejectedPrivacyCount(self: *const SpscRing) u64 {
        return @atomicLoad(u64, &self.hdr.rejected_privacy, .monotonic);
    }

    /// Lock-free, zero-alloc, zero-syscall push into the SPSC ring.
    /// Returns false if full (incrementing `dropped`) or blocked by privacy filter.
    pub fn tryPush(self: *SpscRing, rec: RingRecord) bool {
        if ((rec.flags & fmt.FLAG_REDACTION_EXEMPT) == 0 and !privacy.isAttrAllowed(rec.attr_ns, rec.attr_name)) {
            _ = @atomicRmw(u64, &self.hdr.rejected_privacy, .Add, 1, .monotonic);
            return false;
        }
        if (rec.attr_ns.len > std.math.maxInt(u16) or rec.attr_name.len > std.math.maxInt(u16)) {
            _ = @atomicRmw(u64, &self.hdr.dropped, .Add, 1, .monotonic);
            return false;
        }
        const raw_len: usize = @sizeOf(RingMsg) + rec.attr_ns.len + rec.attr_name.len + rec.payload.len;
        const rec_len: usize = fmt.align8(raw_len);
        // Leave room for wrap sentinel and prevent single record >= half ring.
        if (rec_len > RING_DATA_SIZE / 2) {
            _ = @atomicRmw(u64, &self.hdr.dropped, .Add, 1, .monotonic);
            return false;
        }

        const head = @atomicLoad(u64, &self.hdr.head, .acquire);
        var tail = @atomicLoad(u64, &self.hdr.tail, .monotonic);
        const used = tail -% head;
        const avail = RING_DATA_SIZE - used;

        const off: usize = @intCast(tail & RING_DATA_MASK);
        const rem_to_end = RING_DATA_SIZE - off;

        // If record does not fit contiguously before end of buffer, emit wrap sentinel.
        var write_off = off;
        if (rec_len + @sizeOf(RingMsg) > rem_to_end) {
            if (avail < rem_to_end + rec_len) {
                _ = @atomicRmw(u64, &self.hdr.dropped, .Add, 1, .monotonic);
                return false;
            }
            // Write 0-length wrap sentinel at `off` (at least 4 bytes always available since aligned to 8).
            const sentinel: *u32 = @ptrCast(@alignCast(self.data + off));
            sentinel.* = 0;
            tail +%= rem_to_end;
            write_off = 0;
        } else {
            if (avail < rec_len) {
                _ = @atomicRmw(u64, &self.hdr.dropped, .Add, 1, .monotonic);
                return false;
            }
        }

        const msg: *RingMsg = @ptrCast(@alignCast(self.data + write_off));
        msg.* = .{
            .total_len = @intCast(rec_len),
            .ns_len = @intCast(rec.attr_ns.len),
            .name_len = @intCast(rec.attr_name.len),
            .tx_ns = rec.tx_ns,
            .entity = rec.entity,
            .val_raw = rec.val_raw,
            .payload_len = @intCast(rec.payload.len),
            .val_kind = rec.val_kind,
            .op = rec.op,
            .producer = if (rec.producer != 0) rec.producer else self.producer_id,
            .flags = rec.flags,
            ._pad = 0,
        };

        var p: usize = write_off + @sizeOf(RingMsg);
        if (rec.attr_ns.len > 0) {
            @memcpy(self.data[p .. p + rec.attr_ns.len], rec.attr_ns);
            p += rec.attr_ns.len;
        }
        if (rec.attr_name.len > 0) {
            @memcpy(self.data[p .. p + rec.attr_name.len], rec.attr_name);
            p += rec.attr_name.len;
        }
        if (rec.payload.len > 0) {
            @memcpy(self.data[p .. p + rec.payload.len], rec.payload);
        }

        @atomicStore(u64, &self.hdr.tail, tail +% rec_len, .release);
        return true;
    }

    pub inline fn pushInt(
        self: *SpscRing,
        tx_ns: i64,
        entity: u64,
        attr_ns: []const u8,
        attr_name: []const u8,
        val: i64,
        op: fmt.OpKind,
    ) bool {
        if (fmt.snabbFitsFix(val)) {
            return self.tryPush(.{
                .tx_ns = tx_ns,
                .entity = entity,
                .val_raw = fmt.snabbMakeFix(val),
                .val_kind = .snabb_imm,
                .op = op,
                .producer = self.producer_id,
                .flags = 0,
                .attr_ns = attr_ns,
                .attr_name = attr_name,
                .payload = &.{},
            });
        }
        var buf: [8]u8 = undefined;
        std.mem.writeInt(i64, &buf, val, .little);
        return self.tryPush(.{
            .tx_ns = tx_ns,
            .entity = entity,
            .val_raw = fmt.SNABB_TAG_LONG,
            .val_kind = .snabb_leaf,
            .op = op,
            .producer = self.producer_id,
            .flags = 0,
            .attr_ns = attr_ns,
            .attr_name = attr_name,
            .payload = &buf,
        });
    }

    pub inline fn pushFloat(
        self: *SpscRing,
        tx_ns: i64,
        entity: u64,
        attr_ns: []const u8,
        attr_name: []const u8,
        val: f64,
        op: fmt.OpKind,
    ) bool {
        return self.tryPush(.{
            .tx_ns = tx_ns,
            .entity = entity,
            .val_raw = @bitCast(val),
            .val_kind = .f64_inline,
            .op = op,
            .producer = self.producer_id,
            .flags = 0,
            .attr_ns = attr_ns,
            .attr_name = attr_name,
            .payload = &.{},
        });
    }

    pub inline fn pushBool(
        self: *SpscRing,
        tx_ns: i64,
        entity: u64,
        attr_ns: []const u8,
        attr_name: []const u8,
        val: bool,
        op: fmt.OpKind,
    ) bool {
        return self.tryPush(.{
            .tx_ns = tx_ns,
            .entity = entity,
            .val_raw = fmt.snabbMakeBool(val),
            .val_kind = .snabb_imm,
            .op = op,
            .producer = self.producer_id,
            .flags = 0,
            .attr_ns = attr_ns,
            .attr_name = attr_name,
            .payload = &.{},
        });
    }

    pub inline fn pushStr(
        self: *SpscRing,
        tx_ns: i64,
        entity: u64,
        attr_ns: []const u8,
        attr_name: []const u8,
        val: []const u8,
        op: fmt.OpKind,
    ) bool {
        return self.tryPush(.{
            .tx_ns = tx_ns,
            .entity = entity,
            .val_raw = fmt.SNABB_TAG_STRING,
            .val_kind = .snabb_leaf,
            .op = op,
            .producer = self.producer_id,
            .flags = 0,
            .attr_ns = attr_ns,
            .attr_name = attr_name,
            .payload = val,
        });
    }

    pub inline fn pushFlatBlob(
        self: *SpscRing,
        tx_ns: i64,
        entity: u64,
        attr_ns: []const u8,
        attr_name: []const u8,
        flat_bytes: []const u8,
        op: fmt.OpKind,
    ) bool {
        return self.tryPush(.{
            .tx_ns = tx_ns,
            .entity = entity,
            .val_raw = 0,
            .val_kind = .flat_blob,
            .op = op,
            .producer = self.producer_id,
            .flags = 0,
            .attr_ns = attr_ns,
            .attr_name = attr_name,
            .payload = flat_bytes,
        });
    }

    /// Zero-copy consumer peek + advance: invokes `cb(ctx, rec)` for up to `max_count`
    /// available records and advances `head` with a single `.release` store per record.
    pub fn drain(self: *SpscRing, max_count: usize, ctx: anytype, comptime cb: fn (@TypeOf(ctx), RingRecord) void) usize {
        var count: usize = 0;
        var head = @atomicLoad(u64, &self.hdr.head, .monotonic);
        const tail = @atomicLoad(u64, &self.hdr.tail, .acquire);

        while (count < max_count and head != tail) {
            const off: usize = @intCast(head & RING_DATA_MASK);
            const rem_to_end = RING_DATA_SIZE - off;
            if (rem_to_end < @sizeOf(RingMsg)) {
                head +%= rem_to_end;
                @atomicStore(u64, &self.hdr.head, head, .release);
                continue;
            }
            const total_len = @as(*const u32, @ptrCast(@alignCast(self.data + off))).*;
            if (total_len == 0) {
                head +%= rem_to_end;
                @atomicStore(u64, &self.hdr.head, head, .release);
                continue;
            }
            if (total_len < @sizeOf(RingMsg) or total_len > rem_to_end or head +% total_len > tail) {
                // Corrupt or truncated ring entry: skip to tail to stay live.
                head = tail;
                @atomicStore(u64, &self.hdr.head, head, .release);
                break;
            }
            const msg: *const RingMsg = @ptrCast(@alignCast(self.data + off));
            const need: usize = @sizeOf(RingMsg) + msg.ns_len + msg.name_len + msg.payload_len;
            if (need <= total_len) {
                const p0 = off + @sizeOf(RingMsg);
                const p1 = p0 + msg.ns_len;
                const p2 = p1 + msg.name_len;
                const p3 = p2 + msg.payload_len;
                cb(ctx, .{
                    .tx_ns = msg.tx_ns,
                    .entity = msg.entity,
                    .val_raw = msg.val_raw,
                    .val_kind = msg.val_kind,
                    .op = msg.op,
                    .producer = msg.producer,
                    .flags = msg.flags,
                    .attr_ns = self.data[p0..p1],
                    .attr_name = self.data[p1..p2],
                    .payload = self.data[p2..p3],
                });
                count += 1;
            }
            head +%= total_len;
            @atomicStore(u64, &self.hdr.head, head, .release);
        }
        return count;
    }
};
