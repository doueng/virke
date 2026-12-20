//! Single-writer storage engine (factd): hot append-only segment, pre-hashed
//! snabb leaf arena, batch CRC32C crash recovery, seqlock watermark publishing,
//! sorted EAVT/AVET segment sealing, A/B double-buffered manifest, and physical
//! tombstone compaction.
const std = @import("std");
const linux = std.os.linux;
const sys = @import("sys");
const fmt = @import("format.zig");
const privacy = @import("privacy.zig");
const ring = @import("ring.zig");

pub const StoreError = error{
    DirCreateFailed,
    OpenFailed,
    WriteFailed,
    TruncateFailed,
    MmapFailed,
    SyncFailed,
    RenameFailed,
    CorruptManifest,
    CorruptSegment,
    SegmentFull,
    DictFull,
    PrivacyViolation,
    TooManySegments,
    PathTooLong,
    OutOfMemory,
};

pub const StoreConfig = struct {
    /// Maximum datoms in a hot segment before sealing (~16 MB default total).
    hot_max_datoms: u32 = 131072, // 131072 * 48 B = 6 MB
    /// Maximum leaf/blob arena bytes in a hot segment.
    hot_max_arena: u64 = 8 * 1024 * 1024, // 8 MB
    /// Maximum interned attributes per segment.
    hot_max_dict: u32 = 4096,
    /// Maximum batch check entries in a hot segment.
    hot_max_batches: u32 = 16384,
    /// Maximum age of a hot segment in nanoseconds before auto-seal (default 1 hour).
    hot_max_age_ns: i64 = 3600 * std.time.ns_per_s,
    /// Whether to fsync manifest/sealed files (true in prod, can be disabled in fast fuzz loops).
    fsync_enabled: bool = true,
    /// false seals as older stores did (arrival order, no flag), so
    /// tests can prove readers still answer from segments already on disk.
    sort_tlog_at_seal: bool = true,
};

pub const InputDatom = struct {
    tx_ns: i64,
    entity: u64,
    attr_ns: []const u8,
    attr_name: []const u8,
    val_kind: fmt.ValKind,
    val_raw: u64 = 0,
    /// For snabb_leaf: raw UTF-8 string bytes (when val_raw == SNABB_TAG_STRING),
    /// 8-byte little-endian i64 (when val_raw == SNABB_TAG_LONG),
    /// 8-byte little-endian f64 (when val_raw == SNABB_TAG_DOUBLE).
    /// For flat_blob: raw FBBFLAT1 frame bytes.
    /// For kw_id: "ns\x00name" or raw kw bytes (val_raw ignored if payload non-empty).
    payload: []const u8 = &.{},
    op: fmt.OpKind = .assert,
    producer: u16 = 0,
    flags: u32 = 0,
};

fn isErr(rc: usize) bool {
    return linux.errno(rc) != .SUCCESS;
}

fn fdatasyncFd(fd: sys.fd_t) StoreError!void {
    while (true) {
        const rc = linux.fdatasync(fd);
        switch (linux.errno(rc)) {
            .SUCCESS => return,
            .INTR => continue,
            else => return error.SyncFailed,
        }
    }
}

fn pwriteAll(fd: sys.fd_t, bytes: []const u8, offset: u64) StoreError!void {
    var done: usize = 0;
    while (done < bytes.len) {
        const rc = linux.pwrite(fd, bytes[done..].ptr, bytes.len - done, @intCast(offset + done));
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) return error.WriteFailed;
                done += rc;
            },
            .INTR => continue,
            else => return error.WriteFailed,
        }
    }
}

fn writeAllFd(fd: sys.fd_t, bytes: []const u8) StoreError!void {
    var done: usize = 0;
    while (done < bytes.len) {
        const n = sys.write(fd, bytes[done..]) catch return error.WriteFailed;
        if (n == 0) return error.WriteFailed;
        done += n;
    }
}

pub fn formatSegPath(buf: []u8, dir: []const u8, seg_id: u64, ext: []const u8) StoreError![]const u8 {
    return std.fmt.bufPrint(buf, "{s}/seg-{d:0>6}.{s}", .{ dir, seg_id, ext }) catch return error.PathTooLong;
}

pub fn formatManifestPath(buf: []u8, dir: []const u8) StoreError![]const u8 {
    return std.fmt.bufPrint(buf, "{s}/manifest.bin", .{dir}) catch return error.PathTooLong;
}

pub fn loadManifestSlot(dir: []const u8) StoreError!?struct { slot: fmt.ManifestSlot, active_idx: u1 } {
    var path_buf: [sys.max_path_bytes]u8 = undefined;
    const mpath = try formatManifestPath(&path_buf, dir);
    const fd = sys.open(mpath, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0) catch |e| switch (e) {
        error.FileNotFound => return null,
        else => return error.OpenFailed,
    };
    defer sys.close(fd);

    var raw: [2 * fmt.PAGE_SIZE]u8 align(fmt.PAGE_SIZE) = undefined;
    var read_total: usize = 0;
    while (read_total < raw.len) {
        const n = sys.pread(fd, raw[read_total..], read_total) catch return error.OpenFailed;
        if (n == 0) break;
        read_total += n;
    }
    if (read_total < fmt.PAGE_SIZE) return null;

    var best_idx: ?u1 = null;
    var best_slot: fmt.ManifestSlot = undefined;
    for ([_]u1{ 0, 1 }) |idx| {
        const off = @as(usize, idx) * fmt.PAGE_SIZE;
        if (off + fmt.PAGE_SIZE > read_total) continue;
        const slot: *const fmt.ManifestSlot = @ptrCast(@alignCast(&raw[off]));
        if (!std.mem.eql(u8, &slot.magic, &fmt.MANIFEST_MAGIC)) continue;
        if (slot.version != fmt.FORMAT_VERSION) continue;
        if (slot.seg_count > fmt.MAX_MANIFEST_SEGS) continue;
        if (slot.crc32 != fmt.manifestSlotCrc(slot)) continue;
        if (best_idx == null or slot.gen > best_slot.gen) {
            best_idx = idx;
            best_slot = slot.*;
        }
    }
    if (best_idx) |idx| {
        return .{ .slot = best_slot, .active_idx = idx };
    }
    return error.CorruptManifest;
}

pub const StoreWriter = struct {
    gpa: std.mem.Allocator,
    dir: []u8,
    cfg: StoreConfig,
    manifest_fd: sys.fd_t,
    manifest: fmt.ManifestSlot,
    active_slot_idx: u1,

    // Currently mapped hot segment
    hot_fd: sys.fd_t = -1,
    hot_map: ?[]align(fmt.PAGE_SIZE) u8 = null,
    hot_hdr: ?*fmt.SegmentHeader = null,
    hot_created_ns: i64 = 0,

    // In-memory attr lookup for the current hot segment: "ns\x00name" -> attr_id
    attr_map: std.StringHashMapUnmanaged(u32) = .{},
    attr_keys: std.ArrayListUnmanaged([]u8) = .empty,

    // Stats
    rejected_privacy: u64 = 0,
    recovered_dropped_batches: u64 = 0,

    pub fn open(gpa: std.mem.Allocator, dir: []const u8, cfg: StoreConfig) StoreError!StoreWriter {
        ring.ensureDir0700(dir) catch return error.DirCreateFailed;
        const dir_copy = gpa.dupe(u8, dir) catch return error.OutOfMemory;
        errdefer gpa.free(dir_copy);

        var mpath_buf: [sys.max_path_bytes]u8 = undefined;
        const mpath = try formatManifestPath(&mpath_buf, dir);
        const mfd = sys.open(mpath, .{ .ACCMODE = .RDWR, .CREAT = true, .CLOEXEC = true }, 0o600) catch return error.OpenFailed;
        errdefer sys.close(mfd);

        var self = StoreWriter{
            .gpa = gpa,
            .dir = dir_copy,
            .cfg = cfg,
            .manifest_fd = mfd,
            .manifest = std.mem.zeroes(fmt.ManifestSlot),
            .active_slot_idx = 0,
        };

        const loaded = loadManifestSlot(dir) catch |e| switch (e) {
            error.CorruptManifest => return error.CorruptManifest,
            else => return e,
        };

        if (loaded) |l| {
            self.manifest = l.slot;
            self.active_slot_idx = l.active_idx;
            try self.openOrRecoverHotSegment(self.manifest.hot_seg_id);
        } else {
            sys.ftruncate(mfd, 2 * fmt.PAGE_SIZE) catch return error.TruncateFailed;
            self.manifest.magic = fmt.MANIFEST_MAGIC;
            self.manifest.version = fmt.FORMAT_VERSION;
            self.manifest.gen = 1;
            self.manifest.next_seg_id = 2;
            self.manifest.next_tx_seq = 1;
            self.manifest.hot_seg_id = 1;
            self.manifest.hot_min_tx_seq = 1;
            try self.createFreshHotSegment(1);
            try self.persistManifest();
        }

        return self;
    }

    pub fn close(self: *StoreWriter) void {
        self.unmapHot();
        self.clearAttrMap();
        self.attr_map.deinit(self.gpa);
        self.attr_keys.deinit(self.gpa);
        if (self.manifest_fd >= 0) {
            sys.close(self.manifest_fd);
            self.manifest_fd = -1;
        }
        self.gpa.free(self.dir);
    }

    fn clearAttrMap(self: *StoreWriter) void {
        for (self.attr_keys.items) |k| self.gpa.free(k);
        self.attr_keys.clearRetainingCapacity();
        self.attr_map.clearRetainingCapacity();
    }

    fn unmapHot(self: *StoreWriter) void {
        if (self.hot_map) |m| {
            _ = linux.munmap(m.ptr, m.len);
            self.hot_map = null;
            self.hot_hdr = null;
        }
        if (self.hot_fd >= 0) {
            sys.close(self.hot_fd);
            self.hot_fd = -1;
        }
    }

    fn hotTotalBytes(cfg: StoreConfig) struct {
        tlog_off: u64,
        arena_off: u64,
        dict_off: u64,
        checks_off: u64,
        total_len: usize,
    } {
        const tlog_off: usize = fmt.PAGE_SIZE;
        const tlog_bytes = fmt.alignPage(@as(usize, cfg.hot_max_datoms) * @sizeOf(fmt.Datom));
        const arena_off = tlog_off + tlog_bytes;
        const arena_bytes = fmt.alignPage(@intCast(cfg.hot_max_arena));
        const dict_off = arena_off + arena_bytes;
        const dict_bytes = fmt.alignPage(@as(usize, cfg.hot_max_dict) * @sizeOf(fmt.DictSlot));
        const checks_off = dict_off + dict_bytes;
        const checks_bytes = fmt.alignPage(@as(usize, cfg.hot_max_batches) * @sizeOf(fmt.BatchCheck));
        return .{
            .tlog_off = tlog_off,
            .arena_off = arena_off,
            .dict_off = dict_off,
            .checks_off = checks_off,
            .total_len = checks_off + checks_bytes,
        };
    }

    fn createFreshHotSegment(self: *StoreWriter, seg_id: u64) StoreError!void {
        self.unmapHot();
        self.clearAttrMap();

        var pbuf: [sys.max_path_bytes]u8 = undefined;
        const path = try formatSegPath(&pbuf, self.dir, seg_id, "hot");
        const fd = sys.open(path, .{ .ACCMODE = .RDWR, .CREAT = true, .TRUNC = true, .CLOEXEC = true }, 0o600) catch return error.OpenFailed;
        errdefer sys.close(fd);

        const layout = hotTotalBytes(self.cfg);
        sys.ftruncate(fd, layout.total_len) catch return error.TruncateFailed;

        const rc = linux.mmap(null, layout.total_len, .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED }, fd, 0);
        if (isErr(rc)) return error.MmapFailed;
        const base: [*]align(fmt.PAGE_SIZE) u8 = @ptrFromInt(rc);
        _ = linux.madvise(base, layout.total_len, fmt.MADV_NOHUGEPAGE);

        const hdr: *fmt.SegmentHeader = @ptrCast(base);
        @memset(base[0..fmt.PAGE_SIZE], 0);
        hdr.magic = fmt.SEG_MAGIC;
        hdr.version = fmt.FORMAT_VERSION;
        hdr.state = fmt.SEG_STATE_HOT;
        hdr.seg_id = seg_id;
        hdr.commit_seq = 0;
        hdr.tlog_off = layout.tlog_off;
        hdr.arena_off = layout.arena_off;
        hdr.dict_off = layout.dict_off;
        hdr.eavt_off = layout.checks_off; // BatchCheck log while hot
        hdr.max_datoms = self.cfg.hot_max_datoms;
        hdr.max_arena = self.cfg.hot_max_arena;
        hdr.max_dict = self.cfg.hot_max_dict;
        hdr.min_tx_ns = std.math.maxInt(i64);
        hdr.max_tx_ns = std.math.minInt(i64);
        hdr.min_tx_seq = std.math.maxInt(u64);
        hdr.max_tx_seq = 0;

        self.hot_fd = fd;
        self.hot_map = base[0..layout.total_len];
        self.hot_hdr = hdr;
        self.hot_created_ns = @intCast(sys.nanoTimestamp());
    }

    /// Re-opens an existing hot segment after restart or crash, verifying the
    /// BatchCheck CRC32C chain and truncating any torn/corrupted trailing batch.
    fn openOrRecoverHotSegment(self: *StoreWriter, seg_id: u64) StoreError!void {
        var pbuf: [sys.max_path_bytes]u8 = undefined;
        const path = try formatSegPath(&pbuf, self.dir, seg_id, "hot");
        const fd = sys.open(path, .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0) catch |e| switch (e) {
            error.FileNotFound => return self.createFreshHotSegment(seg_id),
            else => return error.OpenFailed,
        };
        errdefer sys.close(fd);

        const st = sys.fstat(fd) catch return error.OpenFailed;
        if (st.size < @as(i64, @intCast(fmt.PAGE_SIZE))) {
            sys.close(fd);
            return self.createFreshHotSegment(seg_id);
        }
        const total_len: usize = @intCast(st.size);
        const rc = linux.mmap(null, total_len, .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED }, fd, 0);
        if (isErr(rc)) return error.MmapFailed;
        const base: [*]align(fmt.PAGE_SIZE) u8 = @ptrFromInt(rc);
        _ = linux.madvise(base, total_len, fmt.MADV_NOHUGEPAGE);

        const hdr: *fmt.SegmentHeader = @ptrCast(base);
        if (!std.mem.eql(u8, &hdr.magic, &fmt.SEG_MAGIC) or hdr.version != fmt.FORMAT_VERSION or hdr.state != fmt.SEG_STATE_HOT) {
            _ = linux.munmap(base, total_len);
            sys.close(fd);
            return self.createFreshHotSegment(seg_id);
        }

        // Walk BatchCheck chain from batch 0 to recover exact last valid batch boundary.
        const tlog_base: [*]const fmt.Datom = @ptrCast(@alignCast(base + @as(usize, @intCast(hdr.tlog_off))));
        const arena_base: [*]const u8 = base + @as(usize, @intCast(hdr.arena_off));
        const checks_off: usize = @intCast(hdr.eavt_off);
        const max_checks = if (checks_off < total_len) (total_len - checks_off) / @sizeOf(fmt.BatchCheck) else 0;
        const checks: [*]const fmt.BatchCheck = @ptrCast(@alignCast(base + checks_off));

        var valid_datoms: u64 = 0;
        var valid_arena: u64 = 0;
        var valid_batches: u32 = 0;
        var min_ns: i64 = std.math.maxInt(i64);
        var max_ns: i64 = std.math.minInt(i64);
        var min_seq: u64 = std.math.maxInt(u64);
        var max_seq: u64 = 0;
        var max_attr_plus_1: u32 = 0;

        var bi: usize = 0;
        while (bi < max_checks) : (bi += 1) {
            const bc = checks[bi];
            if (bc.magic != fmt.BATCH_MAGIC) break;
            if (bc.datom_count == 0) break;
            if (valid_datoms + bc.datom_count > hdr.max_datoms) break;
            if (valid_arena + bc.arena_bytes > hdr.max_arena) break;

            var crc_state = fmt.Crc32c.init();
            const d_slice = tlog_base[@intCast(valid_datoms)..@intCast(valid_datoms + bc.datom_count)];
            crc_state.update(std.mem.sliceAsBytes(d_slice));
            crc_state.update(arena_base[@intCast(valid_arena)..@intCast(valid_arena + bc.arena_bytes)]);
            if (crc_state.final() != bc.crc32) {
                self.recovered_dropped_batches += 1;
                break;
            }

            for (d_slice) |d| {
                if (d.tx_ns < min_ns) min_ns = d.tx_ns;
                if (d.tx_ns > max_ns) max_ns = d.tx_ns;
                if (d.tx_seq < min_seq) min_seq = d.tx_seq;
                if (d.tx_seq > max_seq) max_seq = d.tx_seq;
                if (d.attr_id + 1 > max_attr_plus_1) max_attr_plus_1 = d.attr_id + 1;
            }
            valid_datoms += bc.datom_count;
            valid_arena += bc.arena_bytes;
            valid_batches += 1;
        }

        // Zero any trailing invalid batch slot so future recovery stops cleanly.
        if (bi < max_checks) {
            const bad_check: *fmt.BatchCheck = @ptrCast(@alignCast(base + checks_off + bi * @sizeOf(fmt.BatchCheck)));
            bad_check.* = std.mem.zeroes(fmt.BatchCheck);
        }

        // Reconcile header atomically (ensure commit_seq is even).
        var seq = @atomicLoad(u64, &hdr.commit_seq, .monotonic);
        if ((seq & 1) != 0) seq += 1;
        @atomicStore(u64, &hdr.commit_seq, seq + 1, .release);
        hdr.datom_count = valid_datoms;
        hdr.arena_used = valid_arena;
        hdr.batch_count = valid_batches;
        if (hdr.dict_count > hdr.max_dict) hdr.dict_count = max_attr_plus_1;
        // Validate dict_count bounds against valid_arena.
        const dict_slots: [*]const fmt.DictSlot = @ptrCast(@alignCast(base + @as(usize, @intCast(hdr.dict_off))));
        var valid_dict: u32 = 0;
        while (valid_dict < hdr.dict_count and valid_dict < hdr.max_dict) : (valid_dict += 1) {
            const ds = dict_slots[valid_dict];
            if (@as(u64, ds.str_off) + ds.ns_len + ds.name_len > valid_arena) break;
        }
        hdr.dict_count = valid_dict;
        hdr.min_tx_ns = min_ns;
        hdr.max_tx_ns = max_ns;
        hdr.min_tx_seq = min_seq;
        hdr.max_tx_seq = max_seq;
        @atomicStore(u64, &hdr.commit_seq, seq + 2, .release);

        if (max_seq >= self.manifest.next_tx_seq) {
            self.manifest.next_tx_seq = max_seq + 1;
        }

        self.hot_fd = fd;
        self.hot_map = base[0..total_len];
        self.hot_hdr = hdr;
        self.hot_created_ns = if (valid_datoms > 0) min_ns else @intCast(sys.nanoTimestamp());

        // Rebuild in-memory attr_map from recovered dict slots.
        self.clearAttrMap();
        var ai: u32 = 0;
        while (ai < valid_dict) : (ai += 1) {
            const ds = dict_slots[ai];
            const ns = arena_base[ds.str_off .. ds.str_off + ds.ns_len];
            const name = arena_base[ds.str_off + ds.ns_len .. ds.str_off + ds.ns_len + ds.name_len];
            try self.rememberAttrKey(ns, name, ai);
        }
    }

    fn rememberAttrKey(self: *StoreWriter, ns: []const u8, name: []const u8, id: u32) StoreError!void {
        const key = self.gpa.alloc(u8, ns.len + 1 + name.len) catch return error.OutOfMemory;
        errdefer self.gpa.free(key);
        @memcpy(key[0..ns.len], ns);
        key[ns.len] = 0;
        @memcpy(key[ns.len + 1 ..], name);
        // Reserve both first: a put that failed after the append would leave
        // attr_keys owning a key the errdefer already freed.
        self.attr_keys.ensureUnusedCapacity(self.gpa, 1) catch return error.OutOfMemory;
        self.attr_map.ensureUnusedCapacity(self.gpa, 1) catch return error.OutOfMemory;
        self.attr_keys.appendAssumeCapacity(key);
        self.attr_map.putAssumeCapacity(key, id);
    }

    /// Drops the attr ids at or past `committed`: a batch that failed half way
    /// interned them, but the header never published them, so the next batch
    /// would hand the same id to a different attribute.
    fn forgetAttrsFrom(self: *StoreWriter, committed: u32) void {
        while (self.attr_keys.items.len > committed) {
            const key = self.attr_keys.pop().?;
            _ = self.attr_map.remove(key);
            self.gpa.free(key);
        }
    }

    fn internAttr(
        self: *StoreWriter,
        ns: []const u8,
        name: []const u8,
        arena_base: [*]u8,
        arena_cursor: *u64,
        max_arena: u64,
        dict_slots: [*]fmt.DictSlot,
        dict_cursor: *u32,
        max_dict: u32,
    ) StoreError!u32 {
        var stack_key: [256]u8 = undefined;
        const need_key = ns.len + 1 + name.len;
        if (need_key <= stack_key.len) {
            @memcpy(stack_key[0..ns.len], ns);
            stack_key[ns.len] = 0;
            @memcpy(stack_key[ns.len + 1 .. need_key], name);
            if (self.attr_map.get(stack_key[0..need_key])) |id| return id;
        } else {
            const tmp = self.gpa.alloc(u8, need_key) catch return error.OutOfMemory;
            defer self.gpa.free(tmp);
            @memcpy(tmp[0..ns.len], ns);
            tmp[ns.len] = 0;
            @memcpy(tmp[ns.len + 1 ..], name);
            if (self.attr_map.get(tmp)) |id| return id;
        }

        if (dict_cursor.* >= max_dict) return error.DictFull;
        const off = fmt.align8(@intCast(arena_cursor.*));
        const total_str = ns.len + name.len;
        if (off + total_str > max_arena) return error.SegmentFull;

        @memcpy(arena_base[off .. off + ns.len], ns);
        @memcpy(arena_base[off + ns.len .. off + total_str], name);
        arena_cursor.* = @intCast(fmt.align8(off + total_str));

        const id = dict_cursor.*;
        dict_slots[id] = .{
            .str_off = @intCast(off),
            .ns_len = @intCast(ns.len),
            .name_len = @intCast(name.len),
        };
        dict_cursor.* = id + 1;
        try self.rememberAttrKey(ns, name, id);
        return id;
    }

    fn writePreHashedLeaf(
        arena_base: [*]u8,
        arena_cursor: *u64,
        max_arena: u64,
        tag_hint: u64,
        payload: []const u8,
    ) StoreError!struct { off: u64, len: u32 } {
        const off = fmt.align8(@intCast(arena_cursor.*));
        switch (tag_hint) {
            fmt.SNABB_TAG_STRING => {
                const need = @sizeOf(fmt.SnabbStr) + payload.len;
                if (off + need > max_arena) return error.SegmentFull;
                const hu = fmt.utf8JavaHashAndUnits(payload);
                const s: *fmt.SnabbStr = @ptrCast(@alignCast(arena_base + off));
                s.* = .{
                    .h = .{
                        .tag = fmt.SNABB_TAG_STRING,
                        .flags = fmt.SNABB_FLAG_HASHED,
                        .aux = 0,
                        .hash = hu.hash,
                    },
                    .len = @intCast(payload.len),
                    .units = hu.units,
                };
                if (payload.len > 0) {
                    @memcpy(arena_base[off + @sizeOf(fmt.SnabbStr) .. off + need], payload);
                }
                arena_cursor.* = @intCast(fmt.align8(off + need));
                return .{ .off = @intCast(off), .len = @intCast(need) };
            },
            fmt.SNABB_TAG_DOUBLE => {
                if (payload.len < 8) return error.CorruptSegment;
                const need = @sizeOf(fmt.SnabbDouble);
                if (off + need > max_arena) return error.SegmentFull;
                const d_bits = std.mem.readInt(u64, payload[0..8], .little);
                const d_val: f64 = @bitCast(d_bits);
                const obj: *fmt.SnabbDouble = @ptrCast(@alignCast(arena_base + off));
                obj.* = .{
                    .h = .{
                        .tag = fmt.SNABB_TAG_DOUBLE,
                        .flags = fmt.SNABB_FLAG_HASHED,
                        .aux = 0,
                        .hash = fmt.snabbHashDouble(d_val),
                    },
                    .v = d_val,
                };
                arena_cursor.* = @intCast(fmt.align8(off + need));
                return .{ .off = @intCast(off), .len = @intCast(need) };
            },
            fmt.SNABB_TAG_LONG => {
                if (payload.len < 8) return error.CorruptSegment;
                const need = @sizeOf(fmt.SnabbLong);
                if (off + need > max_arena) return error.SegmentFull;
                const l_val = std.mem.readInt(i64, payload[0..8], .little);
                const obj: *fmt.SnabbLong = @ptrCast(@alignCast(arena_base + off));
                obj.* = .{
                    .h = .{
                        .tag = fmt.SNABB_TAG_LONG,
                        .flags = fmt.SNABB_FLAG_HASHED,
                        .aux = 0,
                        .hash = fmt.snabbHashLong(l_val),
                    },
                    .v = l_val,
                };
                arena_cursor.* = @intCast(fmt.align8(off + need));
                return .{ .off = @intCast(off), .len = @intCast(need) };
            },
            else => return error.CorruptSegment,
        }
    }

    /// Appends a batch of datoms atomically to the hot segment, sealing first if needed.
    /// Returns the highest assigned `tx_seq` (or 0 if all items were privacy-filtered).
    pub fn appendBatch(self: *StoreWriter, items: []const InputDatom, durable_sync: bool) StoreError!u64 {
        if (items.len == 0) return 0;

        // Estimate needed space; seal current hot segment if it wouldn't fit or aged out.
        const hdr_check = self.hot_hdr.?;
        var est_arena: u64 = 0;
        for (items) |it| {
            est_arena += fmt.align8(it.attr_ns.len + it.attr_name.len) + fmt.align8(it.payload.len + 32);
        }
        const now_ns: i64 = @intCast(sys.nanoTimestamp());
        const age_exceeded = hdr_check.datom_count > 0 and (now_ns - self.hot_created_ns >= self.cfg.hot_max_age_ns);
        const space_exceeded =
            hdr_check.datom_count + items.len > hdr_check.max_datoms or
            hdr_check.arena_used + est_arena > hdr_check.max_arena or
            hdr_check.batch_count + 1 >= self.cfg.hot_max_batches;

        if (age_exceeded or space_exceeded) {
            if (hdr_check.datom_count > 0) {
                try self.sealCurrentHot();
            }
        }

        const hdr = self.hot_hdr.?;
        const map = self.hot_map.?;
        const committed_dict = hdr.dict_count;
        const committed_next_tx_seq = self.manifest.next_tx_seq;
        errdefer {
            self.forgetAttrsFrom(committed_dict);
            self.manifest.next_tx_seq = committed_next_tx_seq;
        }
        const tlog_base: [*]fmt.Datom = @ptrCast(@alignCast(map.ptr + @as(usize, @intCast(hdr.tlog_off))));
        const arena_base: [*]u8 = map.ptr + @as(usize, @intCast(hdr.arena_off));
        const dict_slots: [*]fmt.DictSlot = @ptrCast(@alignCast(map.ptr + @as(usize, @intCast(hdr.dict_off))));
        const checks: [*]fmt.BatchCheck = @ptrCast(@alignCast(map.ptr + @as(usize, @intCast(hdr.eavt_off))));

        const start_datom: usize = @intCast(hdr.datom_count);
        const start_arena: u64 = hdr.arena_used;
        var datom_cursor: usize = start_datom;
        var arena_cursor: u64 = start_arena;
        var dict_cursor: u32 = hdr.dict_count;

        var min_ns: i64 = hdr.min_tx_ns;
        var max_ns: i64 = hdr.max_tx_ns;
        var min_seq: u64 = hdr.min_tx_seq;
        var max_seq: u64 = hdr.max_tx_seq;
        var last_tx_seq: u64 = 0;

        for (items) |it| {
            // Layer 2 privacy gate (factd ingest validator).
            if ((it.flags & fmt.FLAG_REDACTION_EXEMPT) == 0 and !privacy.isAttrAllowed(it.attr_ns, it.attr_name)) {
                self.rejected_privacy += 1;
                continue;
            }
            const attr_id = try self.internAttr(
                it.attr_ns,
                it.attr_name,
                arena_base,
                &arena_cursor,
                hdr.max_arena,
                dict_slots,
                &dict_cursor,
                hdr.max_dict,
            );

            var val_raw = it.val_raw;
            var val_len: u32 = 0;
            var val_kind = it.val_kind;

            switch (it.val_kind) {
                .snabb_imm, .entity_ref => {},
                .f64_inline => {
                    // Store as pre-hashed SnabbDouble leaf when reader wants zero-alloc Value,
                    // OR keep inline f64 (we support both; inline f64 is 0 arena bytes!).
                    // Keep .f64_inline as requested so scalar scans stay tiny.
                },
                .kw_id => {
                    if (it.payload.len > 0) {
                        // payload is "ns\x00name"
                        if (std.mem.indexOfScalar(u8, it.payload, 0)) |z| {
                            val_raw = try self.internAttr(
                                it.payload[0..z],
                                it.payload[z + 1 ..],
                                arena_base,
                                &arena_cursor,
                                hdr.max_arena,
                                dict_slots,
                                &dict_cursor,
                                hdr.max_dict,
                            );
                        } else {
                            val_raw = try self.internAttr(
                                "",
                                it.payload,
                                arena_base,
                                &arena_cursor,
                                hdr.max_arena,
                                dict_slots,
                                &dict_cursor,
                                hdr.max_dict,
                            );
                        }
                    }
                },
                .snabb_leaf => {
                    const res = try writePreHashedLeaf(arena_base, &arena_cursor, hdr.max_arena, it.val_raw, it.payload);
                    val_raw = res.off;
                    val_len = res.len;
                },
                .flat_blob => {
                    const off = fmt.align8(@intCast(arena_cursor));
                    if (off + it.payload.len > hdr.max_arena) return error.SegmentFull;
                    @memcpy(arena_base[off .. off + it.payload.len], it.payload);
                    arena_cursor = @intCast(fmt.align8(off + it.payload.len));
                    val_raw = @intCast(off);
                    val_len = @intCast(it.payload.len);
                    val_kind = .flat_blob;
                },
            }

            const tx_seq = self.manifest.next_tx_seq;
            self.manifest.next_tx_seq += 1;
            last_tx_seq = tx_seq;

            const tx_ns = if (it.tx_ns != 0) it.tx_ns else now_ns;
            if (tx_ns < min_ns) min_ns = tx_ns;
            if (tx_ns > max_ns) max_ns = tx_ns;
            if (tx_seq < min_seq) min_seq = tx_seq;
            if (tx_seq > max_seq) max_seq = tx_seq;

            tlog_base[datom_cursor] = .{
                .tx_ns = tx_ns,
                .tx_seq = tx_seq,
                .entity = it.entity,
                .val_raw = val_raw,
                .attr_id = attr_id,
                .val_len = val_len,
                .val_kind = val_kind,
                .op = it.op,
                .producer = it.producer,
                .flags = it.flags | (if (durable_sync) fmt.FLAG_DURABLE_SYNC else 0),
            };
            fmt.bloomAdd(&hdr.bloom, it.entity);
            datom_cursor += 1;
        }

        const written = datom_cursor - start_datom;
        if (written == 0) return 0;

        // Write BatchCheck CRC32C record before advancing commit_seq.
        const arena_delta: u32 = @intCast(arena_cursor - start_arena);
        var crc_state = fmt.Crc32c.init();
        crc_state.update(std.mem.sliceAsBytes(tlog_base[start_datom..datom_cursor]));
        crc_state.update(arena_base[@intCast(start_arena)..@intCast(arena_cursor)]);
        const batch_idx = hdr.batch_count;
        checks[batch_idx] = .{
            .magic = fmt.BATCH_MAGIC,
            .datom_count = @intCast(written),
            .arena_bytes = arena_delta,
            .crc32 = crc_state.final(),
        };

        if (durable_sync and self.cfg.fsync_enabled) {
            try fdatasyncFd(self.hot_fd);
        }

        // Release fence + seqlock bump on SegmentHeader.
        const seq = @atomicLoad(u64, &hdr.commit_seq, .monotonic);
        @atomicStore(u64, &hdr.commit_seq, seq + 1, .release); // odd: updating
        hdr.arena_used = arena_cursor;
        hdr.dict_count = dict_cursor;
        hdr.datom_count = @intCast(datom_cursor);
        hdr.batch_count = batch_idx + 1;
        hdr.min_tx_ns = min_ns;
        hdr.max_tx_ns = max_ns;
        hdr.min_tx_seq = min_seq;
        hdr.max_tx_seq = max_seq;
        @atomicStore(u64, &hdr.commit_seq, seq + 2, .release); // even: stable

        return last_tx_seq;
    }

    /// Appends a single RingRecord from a Tier A SPSC ring.
    pub fn appendRingRecord(self: *StoreWriter, r: ring.RingRecord) StoreError!u64 {
        const it = InputDatom{
            .tx_ns = r.tx_ns,
            .entity = r.entity,
            .attr_ns = r.attr_ns,
            .attr_name = r.attr_name,
            .val_kind = r.val_kind,
            .val_raw = r.val_raw,
            .payload = r.payload,
            .op = r.op,
            .producer = r.producer,
            .flags = r.flags,
        };
        return self.appendBatch(&.{it}, false);
    }

    /// Seals the current hot segment into an immutable 16 KB page-aligned `.sealed` file
    /// with sorted EAVT, AVET, 16 KB fence pointers, zone maps, Bloom filter, and CRC32C,
    /// then swaps the A/B manifest slot atomically and opens a fresh hot segment.
    pub fn sealCurrentHot(self: *StoreWriter) StoreError!void {
        const hdr = self.hot_hdr.?;
        if (hdr.datom_count == 0) return;
        if (self.manifest.seg_count >= fmt.MAX_MANIFEST_SEGS) try self.makeRoomInManifest();

        const map = self.hot_map.?;
        const n: usize = @intCast(hdr.datom_count);
        const tlog: []const fmt.Datom = @as([*]const fmt.Datom, @ptrCast(@alignCast(map.ptr + @as(usize, @intCast(hdr.tlog_off)))))[0..n];
        const arena: []const u8 = (map.ptr + @as(usize, @intCast(hdr.arena_off)))[0..@intCast(hdr.arena_used)];
        const dict: []const fmt.DictSlot = @as([*]const fmt.DictSlot, @ptrCast(@alignCast(map.ptr + @as(usize, @intCast(hdr.dict_off)))))[0..hdr.dict_count];

        const sealed_id = hdr.seg_id;
        try self.writeSealedFile(sealed_id, tlog, arena, dict, hdr.min_tx_ns, hdr.max_tx_ns, hdr.min_tx_seq, hdr.max_tx_seq);

        // Update manifest with sealed segment and allocate next hot segment.
        const new_hot_id = self.manifest.next_seg_id;
        self.manifest.next_seg_id += 1;
        const idx = self.manifest.seg_count;
        self.manifest.segments[idx] = .{
            .seg_id = sealed_id,
            .min_tx_ns = hdr.min_tx_ns,
            .max_tx_ns = hdr.max_tx_ns,
            .min_tx_seq = hdr.min_tx_seq,
            .max_tx_seq = hdr.max_tx_seq,
        };
        self.manifest.seg_count = idx + 1;
        self.manifest.hot_seg_id = new_hot_id;
        self.manifest.hot_min_tx_seq = self.manifest.next_tx_seq;

        try self.createFreshHotSegment(new_hot_id);
        try self.persistManifest();

        // Remove superseded .hot file now that manifest points to .sealed + new .hot.
        var old_hot_buf: [sys.max_path_bytes]u8 = undefined;
        const old_hot = try formatSegPath(&old_hot_buf, self.dir, sealed_id, "hot");
        sys.unlink(old_hot) catch {};
    }

    fn writeSealedFile(
        self: *StoreWriter,
        seg_id: u64,
        tlog_in: []const fmt.Datom,
        arena: []const u8,
        dict: []const fmt.DictSlot,
        min_tx_ns: i64,
        max_tx_ns: i64,
        min_tx_seq: u64,
        max_tx_seq: u64,
    ) StoreError!void {
        const n = tlog_in.len;
        const tlog = self.gpa.dupe(fmt.Datom, tlog_in) catch return error.OutOfMemory;
        defer self.gpa.free(tlog);
        if (self.cfg.sort_tlog_at_seal) std.mem.sort(fmt.Datom, tlog, {}, tlogLess);
        // Build sorted EAVT and AVET index arrays.
        const eavt = self.gpa.alloc(fmt.EavtEntry, n) catch return error.OutOfMemory;
        defer self.gpa.free(eavt);
        const avet = self.gpa.alloc(fmt.AvetEntry, n) catch return error.OutOfMemory;
        defer self.gpa.free(avet);

        var bloom: [fmt.BLOOM_BYTES]u8 = @splat(0);
        var zones: [fmt.MAX_ZONES]fmt.ZoneEntry = std.mem.zeroes([fmt.MAX_ZONES]fmt.ZoneEntry);
        var zone_count: u32 = 0;

        for (tlog, 0..) |d, i| {
            const vk = fmt.datomValKey(d, arena);
            eavt[i] = .{ .entity = d.entity, .tx_ns = d.tx_ns, .attr_id = d.attr_id, .datom_idx = @intCast(i) };
            avet[i] = .{ .val_key = vk, .tx_ns = d.tx_ns, .attr_id = d.attr_id, .datom_idx = @intCast(i) };
            fmt.bloomAdd(&bloom, d.entity);

            // Update per-attribute zone map.
            var found_zone = false;
            for (zones[0..zone_count]) |*z| {
                if (z.attr_id == d.attr_id) {
                    if (vk < z.min_val_key) z.min_val_key = vk;
                    if (vk > z.max_val_key) z.max_val_key = vk;
                    z.count += 1;
                    found_zone = true;
                    break;
                }
            }
            if (!found_zone and zone_count < fmt.MAX_ZONES) {
                zones[zone_count] = .{
                    .min_val_key = vk,
                    .max_val_key = vk,
                    .attr_id = d.attr_id,
                    .count = 1,
                };
                zone_count += 1;
            }
        }

        std.mem.sort(fmt.EavtEntry, eavt, {}, eavtLess);
        std.mem.sort(fmt.AvetEntry, avet, {}, avetLess);

        // Build 16 KB fence pointer tables.
        const eavt_fence_count: usize = if (n == 0) 0 else (n + fmt.FENCE_STRIDE - 1) / fmt.FENCE_STRIDE;
        const avet_fence_count: usize = if (n == 0) 0 else (n + fmt.FENCE_STRIDE - 1) / fmt.FENCE_STRIDE;
        const fences = self.gpa.alloc(fmt.FenceEntry, eavt_fence_count + avet_fence_count) catch return error.OutOfMemory;
        defer self.gpa.free(fences);

        for (0..eavt_fence_count) |fi| {
            const ei = fi * fmt.FENCE_STRIDE;
            fences[fi] = .{
                .key_a = eavt[ei].entity,
                .key_b = eavt[ei].attr_id,
                .entry_idx = @intCast(ei),
            };
        }
        for (0..avet_fence_count) |fi| {
            const ai = fi * fmt.FENCE_STRIDE;
            fences[eavt_fence_count + fi] = .{
                .key_a = avet[ai].attr_id,
                .key_b = avet[ai].val_key,
                .entry_idx = @intCast(ai),
            };
        }

        // Compute 16 KB page-aligned offsets.
        const tlog_off: usize = fmt.PAGE_SIZE;
        const tlog_raw = std.mem.sliceAsBytes(tlog);
        const arena_off = tlog_off + fmt.alignPage(tlog_raw.len);
        const dict_off = arena_off + fmt.alignPage(arena.len);
        const dict_raw = std.mem.sliceAsBytes(dict);
        const eavt_off = dict_off + fmt.alignPage(dict_raw.len);
        const eavt_raw = std.mem.sliceAsBytes(eavt);
        const avet_off = eavt_off + fmt.alignPage(eavt_raw.len);
        const avet_raw = std.mem.sliceAsBytes(avet);
        const fence_off = avet_off + fmt.alignPage(avet_raw.len);
        const fence_raw = std.mem.sliceAsBytes(fences);
        const total_len = fence_off + fmt.alignPage(fence_raw.len);

        // Compute whole-file payload CRC32C over sections (zero-padded to page boundaries).
        var file_crc = fmt.Crc32c.init();
        var zero_page: [fmt.PAGE_SIZE]u8 = @splat(0);
        const sections = [_][]const u8{ tlog_raw, arena, dict_raw, eavt_raw, avet_raw, fence_raw };
        for (sections) |sec| {
            file_crc.update(sec);
            const pad = fmt.alignPage(sec.len) - sec.len;
            if (pad > 0) file_crc.update(zero_page[0..pad]);
        }

        var hdr: fmt.SegmentHeader = std.mem.zeroes(fmt.SegmentHeader);
        hdr.magic = fmt.SEG_MAGIC;
        hdr.version = fmt.FORMAT_VERSION;
        hdr.state = fmt.SEG_STATE_SEALED;
        hdr.seg_id = seg_id;
        hdr.commit_seq = 2; // even, immutable
        hdr.datom_count = n;
        hdr.arena_used = arena.len;
        hdr.dict_count = @intCast(dict.len);
        hdr.min_tx_ns = min_tx_ns;
        hdr.max_tx_ns = max_tx_ns;
        hdr.min_tx_seq = min_tx_seq;
        hdr.max_tx_seq = max_tx_seq;
        hdr.tlog_off = tlog_off;
        hdr.arena_off = arena_off;
        hdr.dict_off = dict_off;
        hdr.eavt_off = eavt_off;
        hdr.avet_off = avet_off;
        hdr.fence_off = fence_off;
        hdr.eavt_count = @intCast(n);
        hdr.avet_count = @intCast(n);
        hdr.eavt_fence_count = @intCast(eavt_fence_count);
        hdr.avet_fence_count = @intCast(avet_fence_count);
        hdr.zone_count = zone_count;
        hdr.flags = if (self.cfg.sort_tlog_at_seal) fmt.SEG_FLAG_TLOG_TIME_SORTED else 0;
        hdr.file_crc32 = file_crc.final();
        hdr.bloom = bloom;
        hdr.zones = zones;
        hdr.header_crc32 = 0;
        hdr.header_crc32 = fmt.crc32c(std.mem.asBytes(&hdr));

        // Write tmp file -> fdatasync -> atomic rename.
        var tmp_buf: [sys.max_path_bytes]u8 = undefined;
        var final_buf: [sys.max_path_bytes]u8 = undefined;
        const tmp_path = try formatSegPath(&tmp_buf, self.dir, seg_id, "sealed.tmp");
        const final_path = try formatSegPath(&final_buf, self.dir, seg_id, "sealed");

        const fd = sys.open(tmp_path, .{ .ACCMODE = .RDWR, .CREAT = true, .TRUNC = true, .CLOEXEC = true }, 0o600) catch return error.OpenFailed;
        errdefer {
            sys.close(fd);
            sys.unlink(tmp_path) catch {};
        }

        try writeAllFd(fd, std.mem.asBytes(&hdr));
        for (sections) |sec| {
            try writeAllFd(fd, sec);
            const pad = fmt.alignPage(sec.len) - sec.len;
            if (pad > 0) try writeAllFd(fd, zero_page[0..pad]);
        }
        const st = sys.fstat(fd) catch return error.WriteFailed;
        std.debug.assert(@as(usize, @intCast(st.size)) == total_len);

        if (self.cfg.fsync_enabled) {
            try fdatasyncFd(fd);
        }
        sys.close(fd);

        var tmp_z: [sys.max_path_bytes]u8 = undefined;
        var final_z: [sys.max_path_bytes]u8 = undefined;
        @memcpy(tmp_z[0..tmp_path.len], tmp_path);
        tmp_z[tmp_path.len] = 0;
        @memcpy(final_z[0..final_path.len], final_path);
        final_z[final_path.len] = 0;
        sys.renameZ(@ptrCast(&tmp_z), @ptrCast(&final_z)) catch return error.RenameFailed;
    }

    fn persistManifest(self: *StoreWriter) StoreError!void {
        const next_idx: u1 = 1 - self.active_slot_idx;
        self.manifest.gen += 1;
        self.manifest.crc32 = fmt.manifestSlotCrc(&self.manifest);
        const off: u64 = @as(u64, next_idx) * fmt.PAGE_SIZE;
        try pwriteAll(self.manifest_fd, std.mem.asBytes(&self.manifest), off);
        if (self.cfg.fsync_enabled) {
            try fdatasyncFd(self.manifest_fd);
        }
        self.active_slot_idx = next_idx;
    }

    /// Physical privacy redaction (`facts forget --entity E`):
    /// 1. Appends a `.tombstone` datom so readers immediately hide `entity`.
    /// 2. Seals current hot segment if it contains `entity`.
    /// 3. Rewrites every sealed segment whose Bloom filter matches `entity`, physically
    ///    removing all datoms for `entity` from disk, atomically swaps manifest, and unlinks old files.
    pub fn forgetEntity(self: *StoreWriter, entity: u64) StoreError!usize {
        // 1. Emit immediate tombstone for live readers.
        _ = try self.appendBatch(&.{.{
            .tx_ns = @intCast(sys.nanoTimestamp()),
            .entity = entity,
            .attr_ns = "facts",
            .attr_name = "tombstone",
            .val_kind = .snabb_imm,
            .val_raw = fmt.SNABB_TRUE,
            .op = .tombstone,
            .producer = @backingInt(fmt.Producer.factd),
            .flags = fmt.FLAG_REDACTION_EXEMPT,
        }}, true);

        // 2. Seal current hot segment so all traces of `entity` live in sealed segments.
        try self.sealCurrentHot();

        // 3. Rewrite sealed segments containing `entity`, filtering its datoms out completely.
        var removed_total: usize = 0;
        var old_to_unlink: std.ArrayListUnmanaged(u64) = .empty;
        defer old_to_unlink.deinit(self.gpa);

        var new_segs: [fmt.MAX_MANIFEST_SEGS]fmt.ManifestSegEntry = std.mem.zeroes([fmt.MAX_MANIFEST_SEGS]fmt.ManifestSegEntry);
        var new_seg_count: u32 = 0;

        for (self.manifest.segments[0..self.manifest.seg_count]) |seg_entry| {
            var pbuf: [sys.max_path_bytes]u8 = undefined;
            const path = try formatSegPath(&pbuf, self.dir, seg_entry.seg_id, "sealed");
            const fd = sys.open(path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0) catch continue;
            const st = sys.fstat(fd) catch {
                sys.close(fd);
                continue;
            };
            const len: usize = @intCast(st.size);
            const rc = linux.mmap(null, len, .{ .READ = true }, .{ .TYPE = .SHARED }, fd, 0);
            sys.close(fd);
            if (isErr(rc)) continue;
            const base: [*]align(fmt.PAGE_SIZE) u8 = @ptrFromInt(rc);
            defer _ = linux.munmap(base, len);

            const shdr: *const fmt.SegmentHeader = @ptrCast(base);
            if (!fmt.bloomMayContain(&shdr.bloom, entity)) {
                new_segs[new_seg_count] = seg_entry;
                new_seg_count += 1;
                continue;
            }

            const tlog: []const fmt.Datom = @as([*]const fmt.Datom, @ptrCast(@alignCast(base + @as(usize, @intCast(shdr.tlog_off)))))[0..@intCast(shdr.datom_count)];
            const arena: []const u8 = (base + @as(usize, @intCast(shdr.arena_off)))[0..@intCast(shdr.arena_used)];
            const dict: []const fmt.DictSlot = @as([*]const fmt.DictSlot, @ptrCast(@alignCast(base + @as(usize, @intCast(shdr.dict_off)))))[0..shdr.dict_count];

            var kept: std.ArrayListUnmanaged(fmt.Datom) = .empty;
            defer kept.deinit(self.gpa);
            var seg_removed: usize = 0;
            for (tlog) |d| {
                if (d.entity == entity) {
                    seg_removed += 1;
                } else {
                    kept.append(self.gpa, d) catch return error.OutOfMemory;
                }
            }

            if (seg_removed == 0) {
                new_segs[new_seg_count] = seg_entry;
                new_seg_count += 1;
                continue;
            }

            removed_total += seg_removed;
            old_to_unlink.append(self.gpa, seg_entry.seg_id) catch return error.OutOfMemory;

            if (kept.items.len > 0) {
                // Rebuild arena cleanly with only referenced dict + leaf/blob bytes so scrubbed strings vanish physically!
                var new_arena: std.ArrayListUnmanaged(u8) = .empty;
                defer new_arena.deinit(self.gpa);
                const new_dict = self.gpa.alloc(fmt.DictSlot, dict.len) catch return error.OutOfMemory;
                defer self.gpa.free(new_dict);

                for (dict, 0..) |ds, di| {
                    const off = fmt.align8(new_arena.items.len);
                    new_arena.resize(self.gpa, off) catch return error.OutOfMemory;
                    const s_len = @as(usize, ds.ns_len) + @as(usize, ds.name_len);
                    new_arena.appendSlice(self.gpa, arena[ds.str_off .. ds.str_off + s_len]) catch return error.OutOfMemory;
                    new_dict[di] = .{ .str_off = @intCast(off), .ns_len = ds.ns_len, .name_len = ds.name_len };
                }

                var min_ns: i64 = std.math.maxInt(i64);
                var max_ns: i64 = std.math.minInt(i64);
                var min_seq: u64 = std.math.maxInt(u64);
                var max_seq: u64 = 0;
                for (kept.items) |*d| {
                    if (d.tx_ns < min_ns) min_ns = d.tx_ns;
                    if (d.tx_ns > max_ns) max_ns = d.tx_ns;
                    if (d.tx_seq < min_seq) min_seq = d.tx_seq;
                    if (d.tx_seq > max_seq) max_seq = d.tx_seq;
                    if (d.val_kind == .snabb_leaf or d.val_kind == .flat_blob) {
                        const old_off: usize = @intCast(d.val_raw);
                        const vlen: usize = @intCast(d.val_len);
                        if (old_off + vlen <= arena.len) {
                            const new_off = fmt.align8(new_arena.items.len);
                            new_arena.resize(self.gpa, new_off) catch return error.OutOfMemory;
                            new_arena.appendSlice(self.gpa, arena[old_off .. old_off + vlen]) catch return error.OutOfMemory;
                            d.val_raw = @intCast(new_off);
                        }
                    }
                }

                const new_id = self.manifest.next_seg_id;
                self.manifest.next_seg_id += 1;
                try self.writeSealedFile(new_id, kept.items, new_arena.items, new_dict, min_ns, max_ns, min_seq, max_seq);
                new_segs[new_seg_count] = .{
                    .seg_id = new_id,
                    .min_tx_ns = min_ns,
                    .max_tx_ns = max_ns,
                    .min_tx_seq = min_seq,
                    .max_tx_seq = max_seq,
                };
                new_seg_count += 1;
            }
        }

        if (old_to_unlink.items.len > 0) {
            self.manifest.segments = new_segs;
            self.manifest.seg_count = new_seg_count;
            try self.persistManifest();

            for (old_to_unlink.items) |old_id| {
                var ubuf: [sys.max_path_bytes]u8 = undefined;
                const upath = formatSegPath(&ubuf, self.dir, old_id, "sealed") catch continue;
                sys.unlink(upath) catch {};
            }
        }
        return removed_total;
    }

    /// Drops sealed segments older than `cutoff_ns` (retention enforcement).
    pub fn pruneOlderThan(self: *StoreWriter, cutoff_ns: i64) StoreError!usize {
        var new_segs: [fmt.MAX_MANIFEST_SEGS]fmt.ManifestSegEntry = std.mem.zeroes([fmt.MAX_MANIFEST_SEGS]fmt.ManifestSegEntry);
        var new_count: u32 = 0;
        var pruned: usize = 0;
        var to_unlink: std.ArrayListUnmanaged(u64) = .empty;
        defer to_unlink.deinit(self.gpa);

        for (self.manifest.segments[0..self.manifest.seg_count]) |seg| {
            if (seg.max_tx_ns < cutoff_ns) {
                pruned += 1;
                to_unlink.append(self.gpa, seg.seg_id) catch return error.OutOfMemory;
            } else {
                new_segs[new_count] = seg;
                new_count += 1;
            }
        }
        if (pruned > 0) {
            self.manifest.segments = new_segs;
            self.manifest.seg_count = new_count;
            try self.persistManifest();
            for (to_unlink.items) |sid| {
                var ubuf: [sys.max_path_bytes]u8 = undefined;
                const upath = formatSegPath(&ubuf, self.dir, sid, "sealed") catch continue;
                sys.unlink(upath) catch {};
            }
        }
        return pruned;
    }

    /// Rolls the sealed segments of each finished UTC day (by `max_tx_ns`) up
    /// into one segment. The writer seals hourly and keeps 90 days, about 2160
    /// segments, while a manifest slot is one page that holds MAX_MANIFEST_SEGS;
    /// a day per segment keeps that near 90 plus today's. Returns how many
    /// manifest entries it freed.
    pub fn compactFinishedDays(self: *StoreWriter, now_ns: i64) StoreError!usize {
        const today = @divFloor(now_ns, ns_per_day);
        var freed: usize = 0;
        var start: usize = 0;
        while (start < self.manifest.seg_count) {
            const day = @divFloor(self.manifest.segments[start].max_tx_ns, ns_per_day);
            var end = start + 1;
            while (end < self.manifest.seg_count and
                @divFloor(self.manifest.segments[end].max_tx_ns, ns_per_day) == day) : (end += 1)
            {}
            if (day < today and end - start >= 2) {
                try self.mergeSegments(start, end);
                freed += end - start - 1;
                start += 1;
            } else {
                start = end;
            }
        }
        return freed;
    }

    /// Frees at least one manifest entry so a seal never fails on a full
    /// manifest. Day roll-ups come first; when every segment belongs to one
    /// day (forced seals, bursts that fill hot segments), it merges the
    /// adjacent pair spanning the fewest tx_seqs, so repeated calls stay
    /// balanced instead of rewriting one ever-growing segment.
    fn makeRoomInManifest(self: *StoreWriter) StoreError!void {
        if (try self.compactFinishedDays(@intCast(sys.nanoTimestamp())) > 0) return;
        const segs = self.manifest.segments[0..self.manifest.seg_count];
        if (segs.len < 2) return error.TooManySegments;
        var best: usize = 0;
        var best_span: u64 = std.math.maxInt(u64);
        for (0..segs.len - 1) |i| {
            const span = segs[i + 1].max_tx_seq -| segs[i].min_tx_seq;
            if (span < best_span) {
                best_span = span;
                best = i;
            }
        }
        try self.mergeSegments(best, best + 2);
    }

    /// Replaces manifest entries [start, end) with one sealed segment holding
    /// all their datoms. Dict ids are per segment, so attr ids and interned
    /// keyword values are remapped onto a merged dict, and leaf/blob bytes are
    /// copied into a fresh arena. writeSealedFile puts the T-log in time
    /// order, so merging also upgrades segments sealed before the time flag.
    fn mergeSegments(self: *StoreWriter, start: usize, end: usize) StoreError!void {
        std.debug.assert(end > start + 1 and end <= self.manifest.seg_count);
        const gpa = self.gpa;

        var tlog: std.ArrayListUnmanaged(fmt.Datom) = .empty;
        defer tlog.deinit(gpa);
        var arena: std.ArrayListUnmanaged(u8) = .empty;
        defer arena.deinit(gpa);
        var dict: std.ArrayListUnmanaged(fmt.DictSlot) = .empty;
        defer dict.deinit(gpa);
        var ids: std.StringHashMapUnmanaged(u32) = .{};
        defer ids.deinit(gpa);
        var id_keys: std.ArrayListUnmanaged([]u8) = .empty;
        defer {
            for (id_keys.items) |k| gpa.free(k);
            id_keys.deinit(gpa);
        }
        var remap: std.ArrayListUnmanaged(u32) = .empty;
        defer remap.deinit(gpa);

        var min_ns: i64 = std.math.maxInt(i64);
        var max_ns: i64 = std.math.minInt(i64);
        var min_seq: u64 = std.math.maxInt(u64);
        var max_seq: u64 = 0;

        for (self.manifest.segments[start..end]) |entry| {
            var pbuf: [sys.max_path_bytes]u8 = undefined;
            const path = try formatSegPath(&pbuf, self.dir, entry.seg_id, "sealed");
            const fd = sys.open(path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0) catch return error.OpenFailed;
            const st = sys.fstat(fd) catch {
                sys.close(fd);
                return error.OpenFailed;
            };
            const len: usize = @intCast(st.size);
            const rc = linux.mmap(null, len, .{ .READ = true }, .{ .TYPE = .SHARED }, fd, 0);
            sys.close(fd);
            if (isErr(rc)) return error.MmapFailed;
            const base: [*]align(fmt.PAGE_SIZE) u8 = @ptrFromInt(rc);
            defer _ = linux.munmap(base, len);

            const shdr: *const fmt.SegmentHeader = @ptrCast(base);
            if (len < fmt.PAGE_SIZE or shdr.state != fmt.SEG_STATE_SEALED) return error.CorruptSegment;
            const s_tlog: []const fmt.Datom = @as([*]const fmt.Datom, @ptrCast(@alignCast(base + @as(usize, @intCast(shdr.tlog_off)))))[0..@intCast(shdr.datom_count)];
            const s_arena: []const u8 = (base + @as(usize, @intCast(shdr.arena_off)))[0..@intCast(shdr.arena_used)];
            const s_dict: []const fmt.DictSlot = @as([*]const fmt.DictSlot, @ptrCast(@alignCast(base + @as(usize, @intCast(shdr.dict_off)))))[0..shdr.dict_count];

            remap.clearRetainingCapacity();
            for (s_dict) |ds| {
                const s_len = @as(usize, ds.ns_len) + ds.name_len;
                if (@as(usize, ds.str_off) + s_len > s_arena.len) return error.CorruptSegment;
                const bytes = s_arena[ds.str_off .. ds.str_off + s_len];
                // Key on ns + NUL + name: ns "a" name "bc" and ns "ab" name "c" share bytes.
                const key = gpa.alloc(u8, s_len + 1) catch return error.OutOfMemory;
                @memcpy(key[0..ds.ns_len], bytes[0..ds.ns_len]);
                key[ds.ns_len] = 0;
                @memcpy(key[ds.ns_len + 1 ..], bytes[ds.ns_len..]);
                if (ids.get(key)) |id| {
                    gpa.free(key);
                    remap.append(gpa, id) catch return error.OutOfMemory;
                    continue;
                }
                id_keys.append(gpa, key) catch {
                    gpa.free(key);
                    return error.OutOfMemory;
                };
                const id: u32 = @intCast(dict.items.len);
                ids.put(gpa, key, id) catch return error.OutOfMemory;
                const off = try appendAligned(gpa, &arena, bytes);
                dict.append(gpa, .{ .str_off = @intCast(off), .ns_len = ds.ns_len, .name_len = ds.name_len }) catch return error.OutOfMemory;
                remap.append(gpa, id) catch return error.OutOfMemory;
            }

            for (s_tlog) |d0| {
                var d = d0;
                d.attr_id = if (d.attr_id < remap.items.len) remap.items[d.attr_id] else std.math.maxInt(u32);
                switch (d.val_kind) {
                    // Readers resolve a keyword value through the segment dict;
                    // an id past this segment's dict already read as nil, so keep it nil.
                    .kw_id => d.val_raw = if (d.val_raw < remap.items.len) remap.items[@intCast(d.val_raw)] else std.math.maxInt(u32),
                    .snabb_leaf, .flat_blob => {
                        const off: usize = @intCast(d.val_raw);
                        const vlen: usize = d.val_len;
                        if (off + vlen > s_arena.len) return error.CorruptSegment;
                        d.val_raw = try appendAligned(gpa, &arena, s_arena[off .. off + vlen]);
                    },
                    .snabb_imm, .f64_inline, .entity_ref => {},
                }
                tlog.append(gpa, d) catch return error.OutOfMemory;
            }
            min_ns = @min(min_ns, shdr.min_tx_ns);
            max_ns = @max(max_ns, shdr.max_tx_ns);
            min_seq = @min(min_seq, shdr.min_tx_seq);
            max_seq = @max(max_seq, shdr.max_tx_seq);
        }

        const new_id = self.manifest.next_seg_id;
        self.manifest.next_seg_id += 1;
        try self.writeSealedFile(new_id, tlog.items, arena.items, dict.items, min_ns, max_ns, min_seq, max_seq);

        var old_ids: [fmt.MAX_MANIFEST_SEGS]u64 = undefined;
        const removed = end - start;
        for (self.manifest.segments[start..end], 0..) |e, i| old_ids[i] = e.seg_id;
        self.manifest.segments[start] = .{
            .seg_id = new_id,
            .min_tx_ns = min_ns,
            .max_tx_ns = max_ns,
            .min_tx_seq = min_seq,
            .max_tx_seq = max_seq,
        };
        const count = self.manifest.seg_count;
        std.mem.copyForwards(fmt.ManifestSegEntry, self.manifest.segments[start + 1 .. count - removed + 1], self.manifest.segments[end..count]);
        @memset(self.manifest.segments[count - removed + 1 .. count], std.mem.zeroes(fmt.ManifestSegEntry));
        self.manifest.seg_count = @intCast(count - removed + 1);
        try self.persistManifest();

        for (old_ids[0..removed]) |sid| {
            var ubuf: [sys.max_path_bytes]u8 = undefined;
            const upath = formatSegPath(&ubuf, self.dir, sid, "sealed") catch continue;
            sys.unlink(upath) catch {};
        }
    }
};

const ns_per_day: i64 = 86400 * std.time.ns_per_s;

/// Appends `bytes` at the next 8-aligned offset (leaf headers are read through
/// aligned pointers) and returns that offset.
fn appendAligned(gpa: std.mem.Allocator, arena: *std.ArrayListUnmanaged(u8), bytes: []const u8) StoreError!u64 {
    const old_len = arena.items.len;
    const off = fmt.align8(old_len);
    arena.resize(gpa, off) catch return error.OutOfMemory;
    @memset(arena.items[old_len..off], 0);
    arena.appendSlice(gpa, bytes) catch return error.OutOfMemory;
    return off;
}

fn tlogLess(_: void, a: fmt.Datom, b: fmt.Datom) bool {
    if (a.tx_ns != b.tx_ns) return a.tx_ns < b.tx_ns;
    return a.tx_seq < b.tx_seq;
}

fn eavtLess(_: void, a: fmt.EavtEntry, b: fmt.EavtEntry) bool {
    if (a.entity != b.entity) return a.entity < b.entity;
    if (a.attr_id != b.attr_id) return a.attr_id < b.attr_id;
    if (a.tx_ns != b.tx_ns) return a.tx_ns < b.tx_ns;
    return a.datom_idx < b.datom_idx;
}

fn avetLess(_: void, a: fmt.AvetEntry, b: fmt.AvetEntry) bool {
    if (a.attr_id != b.attr_id) return a.attr_id < b.attr_id;
    if (a.val_key != b.val_key) return a.val_key < b.val_key;
    if (a.tx_ns != b.tx_ns) return a.tx_ns < b.tx_ns;
    return a.datom_idx < b.datom_idx;
}
