//! The file operations virke.facts makes, behind one interface. `real` is
//! Linux; a simulation (virke.sim's SimFs) stands in to model crashes, torn
//! writes, a full disk and power loss deterministically and in memory, so a
//! test can run years of seals in seconds and cut power between any two of
//! them.
//!
//! Every call is whole: pwrite writes all of `bytes` or fails, so a torn
//! write is only ever a crash part way through one.
const std = @import("std");
const linux = std.os.linux;
const sys = @import("sys");

pub const PAGE_SIZE: usize = 16 * 1024;

pub const Error = error{
    FileNotFound,
    NoSpaceLeft,
    /// Any other failure of the call.
    Io,
    /// The simulated process died during or before this call; nothing it
    /// does from here reaches the files.
    Crashed,
};

pub const Handle = i32;

pub const OpenMode = enum { read, read_write, create, create_trunc };

pub const Fs = struct {
    ctx: ?*anyopaque,
    vt: *const VTable,

    pub const VTable = struct {
        open: *const fn (?*anyopaque, []const u8, OpenMode) Error!Handle,
        close: *const fn (?*anyopaque, Handle) void,
        size: *const fn (?*anyopaque, Handle) Error!u64,
        pread: *const fn (?*anyopaque, Handle, []u8, u64) Error!usize,
        pwrite: *const fn (?*anyopaque, Handle, []const u8, u64) Error!void,
        truncate: *const fn (?*anyopaque, Handle, u64) Error!void,
        /// fdatasync: what was written to the file survives power loss.
        sync: *const fn (?*anyopaque, Handle) Error!void,
        /// MAP_SHARED of the file's first `len` bytes; `writable` maps it
        /// read/write. The file must not change size while mapped.
        map: *const fn (?*anyopaque, Handle, usize, bool) Error![]align(PAGE_SIZE) u8,
        unmap: *const fn (?*anyopaque, []align(PAGE_SIZE) u8) void,
        rename: *const fn (?*anyopaque, []const u8, []const u8) Error!void,
        unlink: *const fn (?*anyopaque, []const u8) Error!void,
        /// The directory and its parents, mode 0700.
        mkdirp: *const fn (?*anyopaque, []const u8) Error!void,
        /// Makes the directory's entries (creates, renames, unlinks) durable.
        sync_dir: *const fn (?*anyopaque, []const u8) Error!void,
        /// Calls `cb(cb_ctx, name)` for each entry of `dir` but . and ..
        list: *const fn (?*anyopaque, []const u8, *anyopaque, *const fn (*anyopaque, []const u8) void) Error!void,
        /// Wall-clock nanoseconds, what the store stamps datoms with.
        now_ns: *const fn (?*anyopaque) i64,
    };

    pub inline fn open(self: Fs, path: []const u8, mode: OpenMode) Error!Handle {
        return self.vt.open(self.ctx, path, mode);
    }
    pub inline fn close(self: Fs, h: Handle) void {
        self.vt.close(self.ctx, h);
    }
    pub inline fn size(self: Fs, h: Handle) Error!u64 {
        return self.vt.size(self.ctx, h);
    }
    pub inline fn pread(self: Fs, h: Handle, buf: []u8, off: u64) Error!usize {
        return self.vt.pread(self.ctx, h, buf, off);
    }
    pub inline fn pwrite(self: Fs, h: Handle, bytes: []const u8, off: u64) Error!void {
        return self.vt.pwrite(self.ctx, h, bytes, off);
    }
    pub inline fn truncate(self: Fs, h: Handle, len: u64) Error!void {
        return self.vt.truncate(self.ctx, h, len);
    }
    pub inline fn sync(self: Fs, h: Handle) Error!void {
        return self.vt.sync(self.ctx, h);
    }
    pub inline fn map(self: Fs, h: Handle, len: usize, writable: bool) Error![]align(PAGE_SIZE) u8 {
        return self.vt.map(self.ctx, h, len, writable);
    }
    pub inline fn unmap(self: Fs, m: []align(PAGE_SIZE) u8) void {
        self.vt.unmap(self.ctx, m);
    }
    pub inline fn rename(self: Fs, old: []const u8, new: []const u8) Error!void {
        return self.vt.rename(self.ctx, old, new);
    }
    pub inline fn unlink(self: Fs, path: []const u8) Error!void {
        return self.vt.unlink(self.ctx, path);
    }
    pub inline fn mkdirp(self: Fs, dir: []const u8) Error!void {
        return self.vt.mkdirp(self.ctx, dir);
    }
    pub inline fn syncDir(self: Fs, dir: []const u8) Error!void {
        return self.vt.sync_dir(self.ctx, dir);
    }
    pub inline fn list(self: Fs, dir: []const u8, ctx: *anyopaque, cb: *const fn (*anyopaque, []const u8) void) Error!void {
        return self.vt.list(self.ctx, dir, ctx, cb);
    }
    pub inline fn nowNs(self: Fs) i64 {
        return self.vt.now_ns(self.ctx);
    }
};

pub const real: Fs = .{ .ctx = null, .vt = &real_vt };

const real_vt: Fs.VTable = .{
    .open = realOpen,
    .close = realClose,
    .size = realSize,
    .pread = realPread,
    .pwrite = realPwrite,
    .truncate = realTruncate,
    .sync = realSync,
    .map = realMap,
    .unmap = realUnmap,
    .rename = realRename,
    .unlink = realUnlink,
    .mkdirp = realMkdirp,
    .sync_dir = realSyncDir,
    .list = realList,
    .now_ns = realNow,
};

fn mapErr(e: sys.Error) Error {
    return switch (e) {
        error.FileNotFound => error.FileNotFound,
        error.NoSpaceLeft, error.DiskQuota => error.NoSpaceLeft,
        else => error.Io,
    };
}

fn errnoErr(rc: usize) ?Error {
    return switch (linux.errno(rc)) {
        .SUCCESS => null,
        .NOENT => error.FileNotFound,
        .NOSPC, .DQUOT => error.NoSpaceLeft,
        else => error.Io,
    };
}

fn realOpen(_: ?*anyopaque, path: []const u8, mode: OpenMode) Error!Handle {
    const flags: sys.O = switch (mode) {
        .read => .{ .ACCMODE = .RDONLY, .CLOEXEC = true },
        .read_write => .{ .ACCMODE = .RDWR, .CLOEXEC = true },
        .create => .{ .ACCMODE = .RDWR, .CREAT = true, .CLOEXEC = true },
        .create_trunc => .{ .ACCMODE = .RDWR, .CREAT = true, .TRUNC = true, .CLOEXEC = true },
    };
    return sys.open(path, flags, 0o600) catch |e| mapErr(e);
}

fn realClose(_: ?*anyopaque, h: Handle) void {
    sys.close(h);
}

fn realSize(_: ?*anyopaque, h: Handle) Error!u64 {
    const st = sys.fstat(h) catch |e| return mapErr(e);
    return @intCast(st.size);
}

fn realPread(_: ?*anyopaque, h: Handle, buf: []u8, off: u64) Error!usize {
    return sys.pread(h, buf, off) catch |e| mapErr(e);
}

fn realPwrite(_: ?*anyopaque, h: Handle, bytes: []const u8, off: u64) Error!void {
    var done: usize = 0;
    while (done < bytes.len) {
        const rc = linux.pwrite(h, bytes[done..].ptr, bytes.len - done, @intCast(off + done));
        if (linux.errno(rc) == .INTR) continue;
        if (errnoErr(rc)) |e| return e;
        if (rc == 0) return error.Io;
        done += rc;
    }
}

fn realTruncate(_: ?*anyopaque, h: Handle, len: u64) Error!void {
    sys.ftruncate(h, len) catch |e| return mapErr(e);
}

fn realSync(_: ?*anyopaque, h: Handle) Error!void {
    while (true) {
        const rc = linux.fdatasync(h);
        if (linux.errno(rc) == .INTR) continue;
        if (errnoErr(rc)) |e| return e;
        return;
    }
}

fn realMap(_: ?*anyopaque, h: Handle, len: usize, writable: bool) Error![]align(PAGE_SIZE) u8 {
    const rc = linux.mmap(null, len, .{ .READ = true, .WRITE = writable }, .{ .TYPE = .SHARED }, h, 0);
    if (linux.errno(rc) != .SUCCESS) return error.Io;
    const base: [*]align(PAGE_SIZE) u8 = @ptrFromInt(rc);
    // 16 KB pages: transparent huge pages would turn each small segment into 32 MB.
    _ = linux.madvise(base, len, 15);
    return base[0..len];
}

fn realUnmap(_: ?*anyopaque, m: []align(PAGE_SIZE) u8) void {
    _ = linux.munmap(m.ptr, m.len);
}

fn toZ(buf: *[sys.max_path_bytes]u8, path: []const u8) Error![*:0]const u8 {
    if (path.len >= buf.len) return error.Io;
    @memcpy(buf[0..path.len], path);
    buf[path.len] = 0;
    return @ptrCast(buf);
}

fn realRename(_: ?*anyopaque, old: []const u8, new: []const u8) Error!void {
    var a: [sys.max_path_bytes]u8 = undefined;
    var b: [sys.max_path_bytes]u8 = undefined;
    sys.renameZ(try toZ(&a, old), try toZ(&b, new)) catch |e| return mapErr(e);
}

fn realUnlink(_: ?*anyopaque, path: []const u8) Error!void {
    sys.unlink(path) catch |e| return mapErr(e);
}

fn realMkdirp(_: ?*anyopaque, path: []const u8) Error!void {
    if (path.len == 0 or path.len >= sys.max_path_bytes) return error.Io;
    var buf: [sys.max_path_bytes]u8 = undefined;
    for (1..path.len + 1) |i| {
        if (i < path.len and path[i] != '/') continue;
        @memcpy(buf[0..i], path[0..i]);
        buf[i] = 0;
        const rc = linux.mkdir(@ptrCast(&buf), 0o700);
        if (i == path.len and linux.errno(rc) != .SUCCESS and linux.errno(rc) != .EXIST) return error.Io;
    }
}

fn realSyncDir(_: ?*anyopaque, dir: []const u8) Error!void {
    var zb: [sys.max_path_bytes]u8 = undefined;
    const fd = sys.openZ(try toZ(&zb, dir), .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0) catch |e| return mapErr(e);
    defer sys.close(fd);
    return realSync(null, fd);
}

fn realList(_: ?*anyopaque, dir: []const u8, ctx: *anyopaque, cb: *const fn (*anyopaque, []const u8) void) Error!void {
    var zb: [sys.max_path_bytes]u8 = undefined;
    const fd = sys.openZ(try toZ(&zb, dir), .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0) catch |e| return mapErr(e);
    defer sys.close(fd);
    var buf: [8192]u8 align(8) = undefined;
    while (true) {
        const rc = linux.getdents64(fd, &buf, buf.len);
        if (errnoErr(rc)) |e| return e;
        if (rc == 0) return;
        var off: usize = 0;
        while (off < rc) {
            const d: *const linux.dirent64 = @ptrCast(@alignCast(&buf[off]));
            const name_ptr: [*:0]const u8 = @ptrCast(&buf[off + @offsetOf(linux.dirent64, "name")]);
            const name = std.mem.span(name_ptr);
            if (!std.mem.eql(u8, name, ".") and !std.mem.eql(u8, name, "..")) cb(ctx, name);
            off += d.reclen;
        }
    }
}

fn realNow(_: ?*anyopaque) i64 {
    return @intCast(sys.nanoTimestamp());
}
