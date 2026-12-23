//! SimFs: an in-memory filesystem with the failures a disk has, for
//! deterministic simulation of file-backed stores (virke.facts).
//!
//! Each file keeps two copies: what the page cache holds (every write, and
//! MAP_SHARED mappings, which alias it) and what reached the disk (copied on
//! sync). Directory entries likewise have a live set and the set as of the
//! last syncDir. Three failures follow from that:
//!
//! - crash(): the process dies. The page cache survives, so nothing written
//!   is lost; what stops is the rest of the operation the crash cut short.
//! - powerLoss(): the machine dies. Each page written since its last sync
//!   comes back old or new at random (a torn write), and the directory
//!   comes back as last synced or as it was, at random.
//! - a full disk: writes and truncates that would grow past `capacity`
//!   fail with NoSpaceLeft and change nothing.
//!
//! `crash_in` counts down calls that can change state; the one that reaches
//! zero crashes part way (a pwrite lands a random prefix, a rename lands or
//! not) and every later call fails with Crashed until reboot().
//! `crash_after_rename_to` crashes the call after a rename onto a name with
//! that suffix, the window between installing a file and pointing at it.
//! `full_after_rename_to` instead leaves no room from then on, as when another
//! program fills the disk; raise `capacity` to end it.
//! `sync_fail_in` counts down sync calls; the one that reaches zero fails
//! with Io and copies nothing to disk, as an fdatasync hitting a bad sector
//! does, and the process lives on. `map_fail_in` does the same for map calls,
//! as a process out of address space or memory sees.
const std = @import("std");
const sim = @import("sim.zig");

pub const PAGE: usize = 16 * 1024;

pub const Error = error{ FileNotFound, NoSpaceLeft, Io, Crashed };

pub const OpenMode = enum { read, read_write, create, create_trunc };

const File = struct {
    buf: []align(PAGE) u8,
    len: usize = 0,
    disk: []u8,
    disk_len: usize = 0,
    live_names: u32 = 0,
    disk_names: u32 = 0,
    opens: u32 = 0,
    maps: u32 = 0,

    fn unreferenced(f: *const File) bool {
        return f.live_names == 0 and f.disk_names == 0 and f.opens == 0 and f.maps == 0;
    }
};

const Names = std.StringHashMapUnmanaged(*File);

pub const Stats = struct {
    crashes: u64 = 0,
    power_losses: u64 = 0,
    torn_pages: u64 = 0,
    torn_pwrites: u64 = 0,
    enospc: u64 = 0,
    crashes_after_install: u64 = 0,
    dir_rollbacks: u64 = 0,
    sync_errors: u64 = 0,
    map_errors: u64 = 0,
};

pub const SimFs = struct {
    gpa: std.mem.Allocator,
    rng: sim.RngTree,
    clock: *const sim.SimClock,
    live: Names = .{},
    disk: Names = .{},
    handles: std.AutoHashMapUnmanaged(i32, *File) = .{},
    /// Mapped address -> its file; File.maps counts the mappings.
    mappings: std.AutoHashMapUnmanaged(usize, *File) = .{},
    next_handle: i32 = 3,
    /// Bytes all live files may hold.
    capacity: u64 = std.math.maxInt(u64),
    used: u64 = 0,
    crashed: bool = false,
    crash_in: ?u64 = null,
    crash_after_rename_to: ?[]const u8 = null,
    full_after_rename_to: ?[]const u8 = null,
    sync_fail_in: ?u64 = null,
    map_fail_in: ?u64 = null,
    stats: Stats = .{},

    pub fn init(gpa: std.mem.Allocator, seed: u64, clock: *const sim.SimClock) SimFs {
        return .{ .gpa = gpa, .rng = sim.RngTree.init(seed).fork("simfs"), .clock = clock };
    }

    pub fn deinit(self: *SimFs) void {
        var files: std.AutoHashMapUnmanaged(*File, void) = .{};
        defer files.deinit(self.gpa);
        for ([_]*Names{ &self.live, &self.disk }) |names| {
            var it = names.iterator();
            while (it.next()) |e| {
                self.gpa.free(e.key_ptr.*);
                files.put(self.gpa, e.value_ptr.*, {}) catch {};
            }
            names.deinit(self.gpa);
        }
        var hit = self.handles.valueIterator();
        while (hit.next()) |f| files.put(self.gpa, f.*, {}) catch {};
        var mit = self.mappings.valueIterator();
        while (mit.next()) |f| files.put(self.gpa, f.*, {}) catch {};
        self.handles.deinit(self.gpa);
        self.mappings.deinit(self.gpa);
        var fit = files.keyIterator();
        while (fit.next()) |f| self.destroy(f.*);
    }

    fn destroy(self: *SimFs, f: *File) void {
        self.gpa.free(f.buf);
        self.gpa.free(f.disk);
        self.gpa.destroy(f);
    }

    fn release(self: *SimFs, f: *File) void {
        if (!f.unreferenced()) return;
        self.used -= f.len;
        self.destroy(f);
    }

    /// Every call that can change state passes here first.
    fn step(self: *SimFs) Error!bool {
        if (self.crashed) return error.Crashed;
        const n = self.crash_in orelse return false;
        if (n > 1) {
            self.crash_in = n - 1;
            return false;
        }
        self.crash_in = null;
        self.crashed = true;
        self.stats.crashes += 1;
        return true;
    }

    fn file(self: *SimFs, h: i32) Error!*File {
        if (self.crashed) return error.Crashed;
        return self.handles.get(h) orelse error.Io;
    }

    fn setName(self: *SimFs, names: *Names, path: []const u8, f: *File, live: bool) Error!void {
        const gop = names.getOrPut(self.gpa, path) catch return error.Io;
        if (gop.found_existing) {
            const old = gop.value_ptr.*;
            if (live) old.live_names -= 1 else old.disk_names -= 1;
            gop.value_ptr.* = f;
            self.release(old);
        } else {
            gop.key_ptr.* = self.gpa.dupe(u8, path) catch {
                _ = names.remove(path);
                return error.Io;
            };
            gop.value_ptr.* = f;
        }
        if (live) f.live_names += 1 else f.disk_names += 1;
    }

    fn dropName(self: *SimFs, names: *Names, path: []const u8, live: bool) bool {
        const kv = names.fetchRemove(path) orelse return false;
        self.gpa.free(kv.key);
        if (live) kv.value.live_names -= 1 else kv.value.disk_names -= 1;
        self.release(kv.value);
        return true;
    }

    /// Grows or shrinks a file's live length, within capacity.
    fn resize(self: *SimFs, f: *File, new_len: usize) Error!void {
        if (new_len > f.len) {
            if (self.used + (new_len - f.len) > self.capacity) {
                self.stats.enospc += 1;
                return error.NoSpaceLeft;
            }
            if (new_len > f.buf.len) {
                // A mapping aliases buf; moving it would leave the mapper
                // writing to freed memory, which no real file allows.
                if (f.maps > 0) return error.Io;
                const cap = std.mem.alignForward(usize, @max(new_len, f.buf.len * 2), PAGE);
                const nb = self.gpa.alignedAlloc(u8, .fromByteUnits(PAGE), cap) catch return error.Io;
                @memcpy(nb[0..f.len], f.buf[0..f.len]);
                self.gpa.free(f.buf);
                f.buf = nb;
            }
            @memset(f.buf[f.len..new_len], 0);
            self.used += new_len - f.len;
        } else {
            self.used -= f.len - new_len;
        }
        f.len = new_len;
    }

    pub fn open(self: *SimFs, path: []const u8, mode: OpenMode) Error!i32 {
        if (try self.step()) return error.Crashed;
        const f = self.live.get(path) orelse blk: {
            if (mode == .read or mode == .read_write) return error.FileNotFound;
            const nf = self.gpa.create(File) catch return error.Io;
            nf.* = .{ .buf = &.{}, .disk = &.{} };
            self.setName(&self.live, path, nf, true) catch |e| {
                self.gpa.destroy(nf);
                return e;
            };
            break :blk nf;
        };
        if (mode == .create_trunc) try self.resize(f, 0);
        const h = self.next_handle;
        self.next_handle += 1;
        self.handles.put(self.gpa, h, f) catch return error.Io;
        f.opens += 1;
        return h;
    }

    /// Works after a crash too: the kernel closes a dead process's files.
    pub fn close(self: *SimFs, h: i32) void {
        // A real fd closed twice may by then be another file's.
        const kv = self.handles.fetchRemove(h) orelse std.debug.panic("SimFs: handle {d} closed twice", .{h});
        kv.value.opens -= 1;
        self.release(kv.value);
    }

    pub fn size(self: *SimFs, h: i32) Error!u64 {
        return (try self.file(h)).len;
    }

    pub fn pread(self: *SimFs, h: i32, out: []u8, off: u64) Error!usize {
        const f = try self.file(h);
        if (off >= f.len) return 0;
        const n = @min(out.len, f.len - off);
        @memcpy(out[0..n], f.buf[off..][0..n]);
        return n;
    }

    pub fn pwrite(self: *SimFs, h: i32, bytes: []const u8, off: u64) Error!void {
        const f = try self.file(h);
        const dies = try self.step();
        const n = if (dies) self.rng.range(0, bytes.len + 1) else bytes.len;
        if (dies) self.stats.torn_pwrites += 1;
        if (off + n > f.len) self.resize(f, @intCast(off + n)) catch |e| return if (dies) error.Crashed else e;
        @memcpy(f.buf[@intCast(off)..][0..n], bytes[0..n]);
        if (dies) return error.Crashed;
    }

    pub fn truncate(self: *SimFs, h: i32, len: u64) Error!void {
        const f = try self.file(h);
        if (try self.step()) return error.Crashed;
        try self.resize(f, @intCast(len));
    }

    pub fn sync(self: *SimFs, h: i32) Error!void {
        const f = try self.file(h);
        if (try self.step()) return error.Crashed;
        if (self.sync_fail_in) |n| {
            self.sync_fail_in = if (n <= 1) null else n - 1;
            if (n <= 1) {
                self.stats.sync_errors += 1;
                return error.Io;
            }
        }
        if (f.disk.len < f.len) {
            const nd = self.gpa.alloc(u8, f.buf.len) catch return error.Io;
            self.gpa.free(f.disk);
            f.disk = nd;
        }
        @memcpy(f.disk[0..f.len], f.buf[0..f.len]);
        f.disk_len = f.len;
    }

    pub fn map(self: *SimFs, h: i32, len: usize, writable: bool) Error![]align(PAGE) u8 {
        _ = writable;
        const f = try self.file(h);
        if (len > f.len or len == 0) return error.Io;
        if (self.map_fail_in) |n| {
            self.map_fail_in = if (n <= 1) null else n - 1;
            if (n <= 1) {
                self.stats.map_errors += 1;
                return error.Io;
            }
        }
        // Every mapping of a file starts at buf, so the address finds it.
        self.mappings.put(self.gpa, @intFromPtr(f.buf.ptr), f) catch return error.Io;
        f.maps += 1;
        return f.buf[0..len];
    }

    pub fn unmap(self: *SimFs, m: []align(PAGE) u8) void {
        const f = self.mappings.get(@intFromPtr(m.ptr)) orelse return;
        f.maps -= 1;
        if (f.maps == 0) _ = self.mappings.remove(@intFromPtr(m.ptr));
        self.release(f);
    }

    pub fn rename(self: *SimFs, old: []const u8, new: []const u8) Error!void {
        const dies = try self.step();
        if (dies and self.rng.chance(500_000)) return error.Crashed;
        const f = self.live.get(old) orelse return if (dies) error.Crashed else error.FileNotFound;
        f.live_names += 1; // held across dropName so it survives
        _ = self.dropName(&self.live, old, true);
        f.live_names -= 1;
        try self.setName(&self.live, new, f, true);
        if (dies) return error.Crashed;
        if (self.full_after_rename_to) |suffix| {
            if (std.mem.endsWith(u8, new, suffix)) self.capacity = 0;
        }
        if (self.crash_after_rename_to) |suffix| {
            if (std.mem.endsWith(u8, new, suffix) and self.crash_in == null) {
                self.crash_in = 1;
                self.stats.crashes_after_install += 1;
            }
        }
    }

    pub fn unlink(self: *SimFs, path: []const u8) Error!void {
        if (try self.step()) return error.Crashed;
        if (!self.dropName(&self.live, path, true)) return error.FileNotFound;
    }

    pub fn mkdirp(self: *SimFs, dir: []const u8) Error!void {
        _ = dir;
        if (try self.step()) return error.Crashed;
    }

    fn inDir(dir: []const u8, path: []const u8) bool {
        return path.len > dir.len + 1 and std.mem.startsWith(u8, path, dir) and path[dir.len] == '/' and
            std.mem.indexOfScalar(u8, path[dir.len + 1 ..], '/') == null;
    }

    pub fn syncDir(self: *SimFs, dir: []const u8) Error!void {
        if (try self.step()) return error.Crashed;
        var stale: std.ArrayListUnmanaged([]const u8) = .empty;
        defer stale.deinit(self.gpa);
        var dit = self.disk.iterator();
        while (dit.next()) |e| if (inDir(dir, e.key_ptr.*) and !self.live.contains(e.key_ptr.*)) {
            stale.append(self.gpa, e.key_ptr.*) catch return error.Io;
        };
        for (stale.items) |p| _ = self.dropName(&self.disk, p, false);
        var lit = self.live.iterator();
        while (lit.next()) |e| if (inDir(dir, e.key_ptr.*)) try self.setName(&self.disk, e.key_ptr.*, e.value_ptr.*, false);
    }

    pub fn list(self: *SimFs, dir: []const u8, ctx: *anyopaque, cb: *const fn (*anyopaque, []const u8) void) Error!void {
        if (self.crashed) return error.Crashed;
        var it = self.live.iterator();
        while (it.next()) |e| if (inDir(dir, e.key_ptr.*)) cb(ctx, e.key_ptr.*[dir.len + 1 ..]);
    }

    pub fn nowNs(self: *SimFs) i64 {
        return @intCast(self.clock.nanoTimestamp());
    }

    /// Kills the process now, between calls.
    pub fn crash(self: *SimFs) void {
        if (!self.crashed) self.stats.crashes += 1;
        self.crashed = true;
    }

    /// Cuts power: what was never synced comes back torn.
    pub fn powerLoss(self: *SimFs) void {
        self.crash();
        self.stats.power_losses += 1;
        // Tear in name order, not address order, so a seed replays exactly.
        var seen: std.AutoHashMapUnmanaged(*File, void) = .{};
        defer seen.deinit(self.gpa);
        for ([_]*Names{ &self.live, &self.disk }) |names| {
            var it = names.valueIterator();
            while (it.next()) |f| {
                const gop = seen.getOrPut(self.gpa, f.*) catch @panic("SimFs: out of memory");
                if (!gop.found_existing) self.tear(f.*);
            }
        }
        if (self.rng.chance(500_000)) {
            self.stats.dir_rollbacks += 1;
            var paths: std.ArrayListUnmanaged([]const u8) = .empty;
            defer paths.deinit(self.gpa);
            var lit = self.live.keyIterator();
            while (lit.next()) |k| paths.append(self.gpa, k.*) catch @panic("SimFs: out of memory");
            for (paths.items) |p| if (!self.disk.contains(p)) {
                _ = self.dropName(&self.live, p, true);
            };
            var dit = self.disk.iterator();
            while (dit.next()) |e| self.setName(&self.live, e.key_ptr.*, e.value_ptr.*, true) catch @panic("SimFs: out of memory");
        }
    }

    /// Each page that differs from disk comes back as either version, and
    /// the length as either length; the result is what is now on disk.
    fn tear(self: *SimFs, f: *File) void {
        const new_len = if (f.len == f.disk_len or self.rng.chance(500_000)) f.len else f.disk_len;
        if (new_len > f.len) {
            // The file shrank after its last sync and the old length won; buf
            // was at least that long when it synced, so it has the room.
            const old = f.len;
            @memcpy(f.buf[old..new_len], f.disk[old..new_len]);
            self.used += new_len - old;
        } else {
            self.used -= f.len - new_len;
        }
        f.len = new_len;
        var off: usize = 0;
        while (off < new_len) : (off += PAGE) {
            const end = @min(off + PAGE, new_len);
            const on_disk = if (off < f.disk_len) f.disk[off..@min(end, f.disk_len)] else &[_]u8{};
            const same = on_disk.len == end - off and std.mem.eql(u8, on_disk, f.buf[off..end]);
            if (same or self.rng.chance(500_000)) continue;
            self.stats.torn_pages += 1;
            @memset(f.buf[off..end], 0);
            @memcpy(f.buf[off..][0..on_disk.len], on_disk);
        }
        if (f.disk.len < f.len) {
            const nd = self.gpa.alloc(u8, f.buf.len) catch @panic("SimFs: out of memory");
            self.gpa.free(f.disk);
            f.disk = nd;
        }
        @memcpy(f.disk[0..f.len], f.buf[0..f.len]);
        f.disk_len = f.len;
    }

    /// Starts the next process: open files and mappings are gone, faults
    /// armed for the dead one are cleared.
    pub fn reboot(self: *SimFs) void {
        var hs: std.ArrayListUnmanaged(i32) = .empty;
        defer hs.deinit(self.gpa);
        var hit = self.handles.keyIterator();
        while (hit.next()) |h| hs.append(self.gpa, h.*) catch @panic("SimFs: out of memory");
        for (hs.items) |h| self.close(h);
        var ms: std.ArrayListUnmanaged(usize) = .empty;
        defer ms.deinit(self.gpa);
        var mit = self.mappings.keyIterator();
        while (mit.next()) |m| ms.append(self.gpa, m.*) catch @panic("SimFs: out of memory");
        for (ms.items) |m| {
            const f = self.mappings.fetchRemove(m).?.value;
            f.maps = 0;
            self.release(f);
        }
        self.crashed = false;
        self.crash_in = null;
    }

    pub fn fileCount(self: *const SimFs) usize {
        return self.live.count();
    }

    /// This SimFs behind the interface of a module shaped like virke.facts'
    /// fs (its Fs, Fs.VTable, OpenMode and Error), as `sim_fs.as(facts.fs)`.
    pub fn as(self: *SimFs, comptime M: type) M.Fs {
        return .{ .ctx = self, .vt = &Adapter(M).vt };
    }
};

fn Adapter(comptime M: type) type {
    return struct {
        fn me(ctx: ?*anyopaque) *SimFs {
            return @ptrCast(@alignCast(ctx.?));
        }
        fn open(ctx: ?*anyopaque, path: []const u8, mode: M.OpenMode) M.Error!i32 {
            return me(ctx).open(path, std.meta.stringToEnum(OpenMode, @tagName(mode)).?);
        }
        fn close(ctx: ?*anyopaque, h: i32) void {
            me(ctx).close(h);
        }
        fn size(ctx: ?*anyopaque, h: i32) M.Error!u64 {
            return me(ctx).size(h);
        }
        fn pread(ctx: ?*anyopaque, h: i32, out: []u8, off: u64) M.Error!usize {
            return me(ctx).pread(h, out, off);
        }
        fn pwrite(ctx: ?*anyopaque, h: i32, bytes: []const u8, off: u64) M.Error!void {
            return me(ctx).pwrite(h, bytes, off);
        }
        fn truncate(ctx: ?*anyopaque, h: i32, len: u64) M.Error!void {
            return me(ctx).truncate(h, len);
        }
        fn sync(ctx: ?*anyopaque, h: i32) M.Error!void {
            return me(ctx).sync(h);
        }
        fn map(ctx: ?*anyopaque, h: i32, len: usize, writable: bool) M.Error![]align(PAGE) u8 {
            return me(ctx).map(h, len, writable);
        }
        fn unmap(ctx: ?*anyopaque, m: []align(PAGE) u8) void {
            me(ctx).unmap(m);
        }
        fn rename(ctx: ?*anyopaque, old: []const u8, new: []const u8) M.Error!void {
            return me(ctx).rename(old, new);
        }
        fn unlink(ctx: ?*anyopaque, path: []const u8) M.Error!void {
            return me(ctx).unlink(path);
        }
        fn mkdirp(ctx: ?*anyopaque, dir: []const u8) M.Error!void {
            return me(ctx).mkdirp(dir);
        }
        fn syncDir(ctx: ?*anyopaque, dir: []const u8) M.Error!void {
            return me(ctx).syncDir(dir);
        }
        fn list(ctx: ?*anyopaque, dir: []const u8, cb_ctx: *anyopaque, cb: *const fn (*anyopaque, []const u8) void) M.Error!void {
            return me(ctx).list(dir, cb_ctx, cb);
        }
        fn nowNs(ctx: ?*anyopaque) i64 {
            return me(ctx).nowNs();
        }
        const vt: M.Fs.VTable = .{
            .open = open,
            .close = close,
            .size = size,
            .pread = pread,
            .pwrite = pwrite,
            .truncate = truncate,
            .sync = sync,
            .map = map,
            .unmap = unmap,
            .rename = rename,
            .unlink = unlink,
            .mkdirp = mkdirp,
            .sync_dir = syncDir,
            .list = list,
            .now_ns = nowNs,
        };
    };
}
