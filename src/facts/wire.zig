//! Tier B synchronous durable commit & control wire protocol over Unix domain socket
//! ($XDG_RUNTIME_DIR/virke-facts/factd.sock).
//!
//! Used for checkpoints that must survive an immediate reboot or crash (pre-reboot
//! Desktop Time Machine keyframe, varv event mirror, tern flush on shutdown) and
//! control operations (status, seal, compact, forget, subscribe).
const std = @import("std");
const linux = std.os.linux;
const posix = std.posix;
const sys = @import("sys");
const fmt = @import("format.zig");
const store = @import("store.zig");

pub const WIRE_MAGIC: u32 = 0x57464246; // "FBFW"
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

pub const WireOp = enum(u16) {
    ping = 1,
    commit_batch = 2, // synchronous durable append + fdatasync -> returns tx_seq
    status = 3, // returns WireStatusReply
    seal = 4, // force seal current hot segment
    forget_entity = 5, // payload: u64 entity_id -> returns removed_count
    prune_older = 6, // payload: i64 cutoff_ns -> returns pruned_segments
    subscribe = 7, // keep socket open; server pushes WireNotify on new commits
};

pub const WireHeader = extern struct {
    magic: u32,
    op: WireOp,
    flags: u16,
    body_len: u32,
    body_crc32: u32,
};
comptime {
    std.debug.assert(@sizeOf(WireHeader) == 16);
}

pub const WireReply = extern struct {
    magic: u32,
    status: u32, // 0 = ok, non-zero = error code
    val0: u64, // e.g. assigned tx_seq or count
    val1: u64, // secondary metric
};
comptime {
    std.debug.assert(@sizeOf(WireReply) == 24);
}

pub const WireStatusReply = extern struct {
    magic: u32,
    status: u32,
    manifest_gen: u64,
    sealed_count: u64,
    hot_datoms: u64,
    total_tx_seq: u64,
    rejected_privacy: u64,
    recovered_dropped_batches: u64,
    /// Ring batches factd drained but could not store: the ring head has
    /// already moved past them, so they are lost, and this is where it shows.
    failed_ring_batches: u64,
};
comptime {
    std.debug.assert(@sizeOf(WireStatusReply) == 64);
}

pub const WireNotify = extern struct {
    magic: u32,
    _pad: u32,
    tx_seq: u64,
    tx_ns: i64,
};
comptime {
    std.debug.assert(@sizeOf(WireNotify) == 24);
}

/// Binary encoding for one InputDatom inside a commit_batch body.
pub const WireDatomHdr = extern struct {
    tx_ns: i64,
    entity: u64,
    val_raw: u64,
    ns_len: u16,
    name_len: u16,
    payload_len: u32,
    val_kind: fmt.ValKind,
    op: fmt.OpKind,
    producer: u16,
    flags: u32,
};
comptime {
    std.debug.assert(@sizeOf(WireDatomHdr) == 40);
}

pub const WireError = error{
    PathTooLong,
    ConnectFailed,
    IoFailed,
    FrameTooLarge,
    BadMagic,
    BadChecksum,
    ServerError,
    OutOfMemory,
};

pub fn makeUnixAddr(path: []const u8) WireError!posix.sockaddr.un {
    if (path.len == 0 or path.len >= 108) return error.PathTooLong;
    var addr: posix.sockaddr.un = std.mem.zeroes(posix.sockaddr.un);
    addr.family = posix.AF.UNIX;
    @memcpy(addr.path[0..path.len], path);
    addr.path[path.len] = 0;
    return addr;
}

pub fn connectUnix(path: []const u8) WireError!sys.socket_t {
    const addr = try makeUnixAddr(path);
    const fd = sys.socket(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, 0) catch return error.ConnectFailed;
    errdefer sys.close(fd);
    sys.connect(fd, @ptrCast(&addr), @sizeOf(posix.sockaddr.un)) catch return error.ConnectFailed;
    return fd;
}

pub fn writeAllSock(fd: sys.fd_t, bytes: []const u8) WireError!void {
    var done: usize = 0;
    while (done < bytes.len) {
        const n = sys.send(fd, bytes[done..]) catch return error.IoFailed;
        if (n == 0) return error.IoFailed;
        done += n;
    }
}

pub fn readExactSock(fd: sys.fd_t, out: []u8) WireError!void {
    var done: usize = 0;
    while (done < out.len) {
        const rc = linux.read(fd, out[done..].ptr, out.len - done);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) return error.IoFailed;
                done += rc;
            },
            .INTR => continue,
            else => return error.IoFailed,
        }
    }
}

/// Like readExactSock, but EOF after `min` bytes ends the read early.
fn readAtLeastSock(fd: sys.fd_t, out: []u8, min: usize) WireError!void {
    var done: usize = 0;
    while (done < out.len) {
        const rc = linux.read(fd, out[done..].ptr, out.len - done);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) {
                    if (done >= min) return;
                    return error.IoFailed;
                }
                done += rc;
            },
            .INTR => continue,
            else => return error.IoFailed,
        }
    }
}

pub fn encodeBatch(gpa: std.mem.Allocator, items: []const store.InputDatom) WireError![]u8 {
    var total: usize = 4; // u32 count
    for (items) |it| {
        total += @sizeOf(WireDatomHdr) + it.attr_ns.len + it.attr_name.len + it.payload.len;
    }
    if (total > MAX_FRAME_BYTES) return error.FrameTooLarge;

    const buf = gpa.alloc(u8, total) catch return error.OutOfMemory;
    std.mem.writeInt(u32, buf[0..4], @intCast(items.len), .little);
    var p: usize = 4;
    for (items) |it| {
        const hdr = WireDatomHdr{
            .tx_ns = it.tx_ns,
            .entity = it.entity,
            .val_raw = it.val_raw,
            .ns_len = @intCast(it.attr_ns.len),
            .name_len = @intCast(it.attr_name.len),
            .payload_len = @intCast(it.payload.len),
            .val_kind = it.val_kind,
            .op = it.op,
            .producer = it.producer,
            .flags = it.flags,
        };
        @memcpy(buf[p .. p + @sizeOf(WireDatomHdr)], std.mem.asBytes(&hdr));
        p += @sizeOf(WireDatomHdr);
        if (it.attr_ns.len > 0) {
            @memcpy(buf[p .. p + it.attr_ns.len], it.attr_ns);
            p += it.attr_ns.len;
        }
        if (it.attr_name.len > 0) {
            @memcpy(buf[p .. p + it.attr_name.len], it.attr_name);
            p += it.attr_name.len;
        }
        if (it.payload.len > 0) {
            @memcpy(buf[p .. p + it.payload.len], it.payload);
            p += it.payload.len;
        }
    }
    return buf;
}

pub fn decodeBatch(gpa: std.mem.Allocator, body: []const u8) WireError![]store.InputDatom {
    if (body.len < 4) return error.BadChecksum;
    const count = std.mem.readInt(u32, body[0..4], .little);
    const items = gpa.alloc(store.InputDatom, count) catch return error.OutOfMemory;
    errdefer gpa.free(items);

    var p: usize = 4;
    for (0..count) |i| {
        if (p + @sizeOf(WireDatomHdr) > body.len) return error.BadChecksum;
        var hdr: WireDatomHdr = undefined;
        @memcpy(std.mem.asBytes(&hdr), body[p .. p + @sizeOf(WireDatomHdr)]);
        p += @sizeOf(WireDatomHdr);
        const need = @as(usize, hdr.ns_len) + @as(usize, hdr.name_len) + @as(usize, hdr.payload_len);
        if (p + need > body.len) return error.BadChecksum;
        const ns = body[p .. p + hdr.ns_len];
        p += hdr.ns_len;
        const name = body[p .. p + hdr.name_len];
        p += hdr.name_len;
        const payload = body[p .. p + hdr.payload_len];
        p += hdr.payload_len;
        items[i] = .{
            .tx_ns = hdr.tx_ns,
            .entity = hdr.entity,
            .attr_ns = ns,
            .attr_name = name,
            .val_kind = hdr.val_kind,
            .val_raw = hdr.val_raw,
            .payload = payload,
            .op = hdr.op,
            .producer = hdr.producer,
            .flags = hdr.flags,
        };
    }
    return items;
}

pub fn sendFrame(fd: sys.fd_t, op: WireOp, flags: u16, body: []const u8) WireError!void {
    if (body.len > MAX_FRAME_BYTES) return error.FrameTooLarge;
    const hdr = WireHeader{
        .magic = WIRE_MAGIC,
        .op = op,
        .flags = flags,
        .body_len = @intCast(body.len),
        .body_crc32 = fmt.crc32c(body),
    };
    try writeAllSock(fd, std.mem.asBytes(&hdr));
    if (body.len > 0) try writeAllSock(fd, body);
}

pub fn recvFrame(fd: sys.fd_t, gpa: std.mem.Allocator) WireError!struct { hdr: WireHeader, body: []u8 } {
    var hdr: WireHeader = undefined;
    try readExactSock(fd, std.mem.asBytes(&hdr));
    if (hdr.magic != WIRE_MAGIC) return error.BadMagic;
    if (hdr.body_len > MAX_FRAME_BYTES) return error.FrameTooLarge;
    const body = gpa.alloc(u8, hdr.body_len) catch return error.OutOfMemory;
    errdefer gpa.free(body);
    if (hdr.body_len > 0) try readExactSock(fd, body);
    if (fmt.crc32c(body) != hdr.body_crc32) return error.BadChecksum;
    return .{ .hdr = hdr, .body = body };
}

/// Client helper: synchronously commits a batch to factd (fdatasync) and returns assigned tx_seq.
pub fn clientCommitSync(gpa: std.mem.Allocator, sock_path: []const u8, items: []const store.InputDatom) WireError!u64 {
    const fd = try connectUnix(sock_path);
    defer sys.close(fd);
    const body = try encodeBatch(gpa, items);
    defer gpa.free(body);
    try sendFrame(fd, .commit_batch, 1, body);
    var rep: WireReply = undefined;
    try readExactSock(fd, std.mem.asBytes(&rep));
    if (rep.magic != WIRE_MAGIC) return error.BadMagic;
    if (rep.status != 0) return error.ServerError;
    return rep.val0;
}

/// Client helper: triggers immediate physical forget of an entity via factd.
pub fn clientForgetEntity(sock_path: []const u8, entity: u64) WireError!u64 {
    const fd = try connectUnix(sock_path);
    defer sys.close(fd);
    var buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &buf, entity, .little);
    try sendFrame(fd, .forget_entity, 0, &buf);
    var rep: WireReply = undefined;
    try readExactSock(fd, std.mem.asBytes(&rep));
    if (rep.magic != WIRE_MAGIC) return error.BadMagic;
    if (rep.status != 0) return error.ServerError;
    return rep.val0;
}

/// Client helper: requests status snapshot from factd.
pub fn clientStatus(sock_path: []const u8) WireError!WireStatusReply {
    const fd = try connectUnix(sock_path);
    defer sys.close(fd);
    try sendFrame(fd, .status, 0, &.{});
    // A daemon built before failed_ring_batches sends the shorter reply and
    // closes; until it restarts, a rebuilt client reads that field as 0.
    var rep = std.mem.zeroes(WireStatusReply);
    try readAtLeastSock(fd, std.mem.asBytes(&rep), @offsetOf(WireStatusReply, "failed_ring_batches"));
    if (rep.magic != WIRE_MAGIC) return error.BadMagic;
    if (rep.status != 0) return error.ServerError;
    return rep;
}

/// Client helper: requests immediate segment seal from factd.
pub fn clientSeal(sock_path: []const u8) WireError!void {
    const fd = try connectUnix(sock_path);
    defer sys.close(fd);
    try sendFrame(fd, .seal, 0, &.{});
    var rep: WireReply = undefined;
    try readExactSock(fd, std.mem.asBytes(&rep));
    if (rep.magic != WIRE_MAGIC) return error.BadMagic;
    if (rep.status != 0) return error.ServerError;
}

/// Resolves default paths for virke.facts state & runtime directories.
pub fn defaultStateDir(buf: []u8) WireError![]const u8 {
    if (sys.getenv("VIRKE_FACTS_DIR")) |p| {
        if (p.len >= buf.len) return error.PathTooLong;
        @memcpy(buf[0..p.len], p);
        return buf[0..p.len];
    }
    if (sys.getenv("XDG_STATE_HOME")) |s| {
        return std.fmt.bufPrint(buf, "{s}/virke-facts", .{s}) catch return error.PathTooLong;
    }
    const home = sys.getenv("HOME") orelse "/tmp";
    return std.fmt.bufPrint(buf, "{s}/.local/state/virke-facts", .{home}) catch return error.PathTooLong;
}

pub fn defaultRuntimeDir(buf: []u8) WireError![]const u8 {
    if (sys.getenv("VIRKE_FACTS_RUNTIME_DIR")) |p| {
        if (p.len >= buf.len) return error.PathTooLong;
        @memcpy(buf[0..p.len], p);
        return buf[0..p.len];
    }
    const rt = sys.getenv("XDG_RUNTIME_DIR") orelse "/tmp";
    return std.fmt.bufPrint(buf, "{s}/virke-facts", .{rt}) catch return error.PathTooLong;
}

pub fn defaultSockPath(buf: []u8) WireError![]const u8 {
    var rbuf: [sys.max_path_bytes]u8 = undefined;
    const rt = try defaultRuntimeDir(&rbuf);
    return std.fmt.bufPrint(buf, "{s}/factd.sock", .{rt}) catch return error.PathTooLong;
}

pub fn defaultRingPath(buf: []u8, producer_name: []const u8) WireError![]const u8 {
    var rbuf: [sys.max_path_bytes]u8 = undefined;
    const rt = try defaultRuntimeDir(&rbuf);
    return std.fmt.bufPrint(buf, "{s}/rings/{s}.ring", .{ rt, producer_name }) catch return error.PathTooLong;
}
