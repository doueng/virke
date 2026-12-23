//! Zero-copy PROT_READ | MAP_SHARED reader for virke.facts.
//!
//! Readers never take locks, never write to segment files, and never stall writers.
//! Supports zone-map & Bloom segment pruning, 16 KB fence-accelerated EAVT/AVET
//! binary search, T-log time-range scans, hot-tail reverse scans via lock-free
//! seqlock watermarks, and point-in-time `as-of` reconstruction.
const std = @import("std");
const linux = std.os.linux;
const sys = @import("sys");
const fmt = @import("format.zig");
const store = @import("store.zig");
const fsmod = @import("fs.zig");

pub const ReaderError = error{
    OpenFailed,
    MmapFailed,
    CorruptManifest,
    CorruptSegment,
    PathTooLong,
    OutOfMemory,
};

fn isErr(rc: usize) bool {
    return linux.errno(rc) != .SUCCESS;
}

pub const AttrName = struct {
    ns: []const u8,
    name: []const u8,
};

pub const ResolvedDatom = struct {
    seg: *const MappedSegment,
    datom: fmt.Datom,

    pub inline fn attrName(self: ResolvedDatom) ?AttrName {
        return self.seg.attrName(self.datom.attr_id);
    }

    pub inline fn leafPtr(self: ResolvedDatom) ?[*]const u8 {
        if (self.datom.val_kind != .snabb_leaf) return null;
        return self.seg.arenaSlice(@intCast(self.datom.val_raw), self.datom.val_len);
    }

    pub inline fn flatBlob(self: ResolvedDatom) ?[]const u8 {
        if (self.datom.val_kind != .flat_blob) return null;
        const p = self.seg.arenaSlice(@intCast(self.datom.val_raw), self.datom.val_len) orelse return null;
        return p[0..self.datom.val_len];
    }

    pub inline fn strBytes(self: ResolvedDatom) ?[]const u8 {
        const p = self.leafPtr() orelse return null;
        const obj: *const fmt.SnabbObj = @ptrCast(@alignCast(p));
        if (obj.tag != fmt.SNABB_TAG_STRING) return null;
        const s: *const fmt.SnabbStr = @ptrCast(@alignCast(p));
        return s.bytes();
    }

    pub inline fn intVal(self: ResolvedDatom) ?i64 {
        if (self.datom.val_kind == .snabb_imm and fmt.snabbIsFix(self.datom.val_raw)) {
            return fmt.snabbGetFix(self.datom.val_raw);
        }
        if (self.datom.val_kind == .snabb_leaf) {
            const p = self.leafPtr() orelse return null;
            const obj: *const fmt.SnabbObj = @ptrCast(@alignCast(p));
            if (obj.tag == fmt.SNABB_TAG_LONG) {
                return @as(*const fmt.SnabbLong, @ptrCast(@alignCast(p))).v;
            }
        }
        return null;
    }

    pub inline fn floatVal(self: ResolvedDatom) ?f64 {
        if (self.datom.val_kind == .f64_inline) {
            return @bitCast(self.datom.val_raw);
        }
        if (self.datom.val_kind == .snabb_leaf) {
            const p = self.leafPtr() orelse return null;
            const obj: *const fmt.SnabbObj = @ptrCast(@alignCast(p));
            if (obj.tag == fmt.SNABB_TAG_DOUBLE) {
                return @as(*const fmt.SnabbDouble, @ptrCast(@alignCast(p))).v;
            }
        }
        return null;
    }
};

pub const MappedSegment = struct {
    seg_id: u64,
    is_hot: bool,
    base: [*]align(fmt.PAGE_SIZE) const u8,
    len: usize,
    hdr: *const fmt.SegmentHeader,
    /// Optional opaque pointer for consumer-attached LUT (e.g. snabb's kw_lut).
    user_ctx: usize = 0,
    fs: fsmod.Fs = fsmod.real,

    pub fn mapFile(path: []const u8, seg_id: u64, is_hot: bool, verify_crc: bool) ReaderError!MappedSegment {
        return mapFileFs(fsmod.real, path, seg_id, is_hot, verify_crc);
    }

    pub fn mapFileFs(fs: fsmod.Fs, path: []const u8, seg_id: u64, is_hot: bool, verify_crc: bool) ReaderError!MappedSegment {
        const fd = fs.open(path, .read) catch return error.OpenFailed;
        defer fs.close(fd);
        const size = fs.size(fd) catch return error.OpenFailed;
        if (size < fmt.PAGE_SIZE) return error.CorruptSegment;
        const len: usize = @intCast(size);

        const mapped = fs.map(fd, len, false) catch return error.MmapFailed;
        const base: [*]align(fmt.PAGE_SIZE) const u8 = mapped.ptr;

        const hdr: *const fmt.SegmentHeader = @ptrCast(base);
        if (!std.mem.eql(u8, &hdr.magic, &fmt.SEG_MAGIC) or hdr.version != fmt.FORMAT_VERSION) {
            fs.unmap(mapped);
            return error.CorruptSegment;
        }
        if (!is_hot) {
            if (hdr.state != fmt.SEG_STATE_SEALED) {
                fs.unmap(mapped);
                return error.CorruptSegment;
            }
            if (verify_crc) {
                var hdr_copy = hdr.*;
                hdr_copy.header_crc32 = 0;
                if (fmt.crc32c(std.mem.asBytes(&hdr_copy)) != hdr.header_crc32) {
                    fs.unmap(mapped);
                    return error.CorruptSegment;
                }
                if (fmt.crc32c(base[fmt.PAGE_SIZE..len]) != hdr.file_crc32) {
                    fs.unmap(mapped);
                    return error.CorruptSegment;
                }
            }
        }

        return .{
            .seg_id = seg_id,
            .is_hot = is_hot,
            .base = base,
            .len = len,
            .hdr = hdr,
            .fs = fs,
        };
    }

    /// What the producer stamped on T-log datom `i` (0 where it stamped
    /// nothing, or when the segment predates the column); tx_ns is the
    /// store's own clock when the segment has SEG_FLAG_SERVER_TX_NS.
    pub fn producerNs(self: *const MappedSegment, i: usize) i64 {
        const src_off = fmt.segmentSrcOff(self.hdr);
        if (src_off < fmt.PAGE_SIZE) return 0;
        const off: usize = @intCast(src_off);
        const n: usize = @intCast(self.hdr.max_datoms);
        const cap = if (self.is_hot) n else @as(usize, @intCast(self.hdr.datom_count));
        if (off % 8 != 0 or i >= cap or off > self.len or (i + 1) * @sizeOf(i64) > self.len - off) return 0;
        return @as([*]const i64, @ptrCast(@alignCast(self.base + off)))[i];
    }

    pub fn unmap(self: *MappedSegment) void {
        if (self.len > 0) {
            self.fs.unmap(@constCast(self.base)[0..self.len]);
            self.len = 0;
        }
    }

    pub inline fn vaStart(self: *const MappedSegment) usize {
        return @intFromPtr(self.base);
    }

    pub inline fn vaEnd(self: *const MappedSegment) usize {
        return @intFromPtr(self.base) + self.len;
    }

    pub inline fn watermark(self: *const MappedSegment) fmt.Watermark {
        if (!self.is_hot) {
            return .{
                .datom_count = self.hdr.datom_count,
                .arena_used = self.hdr.arena_used,
                .dict_count = self.hdr.dict_count,
                .max_tx_seq = self.hdr.max_tx_seq,
                .max_tx_ns = self.hdr.max_tx_ns,
            };
        }
        return fmt.readWatermark(self.hdr);
    }

    pub inline fn tlogSlice(self: *const MappedSegment, count: u64) []const fmt.Datom {
        const off: usize = @intCast(self.hdr.tlog_off);
        const ptr: [*]const fmt.Datom = @ptrCast(@alignCast(self.base + off));
        return ptr[0..@intCast(count)];
    }

    pub inline fn arenaBytes(self: *const MappedSegment, used: u64) []const u8 {
        const off: usize = @intCast(self.hdr.arena_off);
        return (self.base + off)[0..@intCast(used)];
    }

    pub inline fn arenaSlice(self: *const MappedSegment, off: usize, len: usize) ?[*]const u8 {
        const base_off: usize = @intCast(self.hdr.arena_off);
        if (base_off + off + len > self.len) return null;
        return self.base + base_off + off;
    }

    pub inline fn dictSlice(self: *const MappedSegment, count: u32) []const fmt.DictSlot {
        const off: usize = @intCast(self.hdr.dict_off);
        const ptr: [*]const fmt.DictSlot = @ptrCast(@alignCast(self.base + off));
        return ptr[0..count];
    }

    pub fn attrName(self: *const MappedSegment, attr_id: u32) ?AttrName {
        const wm = self.watermark();
        if (attr_id >= wm.dict_count) return null;
        const ds = self.dictSlice(wm.dict_count)[attr_id];
        const arena = self.arenaBytes(wm.arena_used);
        const start: usize = ds.str_off;
        const end = start + ds.ns_len + ds.name_len;
        if (end > arena.len) return null;
        return .{
            .ns = arena[start .. start + ds.ns_len],
            .name = arena[start + ds.ns_len .. end],
        };
    }

    /// Resolves (ns, name) -> attr_id within this segment (linear scan over compact dict, zero-alloc).
    pub fn findAttrId(self: *const MappedSegment, ns: []const u8, name: []const u8) ?u32 {
        const wm = self.watermark();
        const dict = self.dictSlice(wm.dict_count);
        const arena = self.arenaBytes(wm.arena_used);
        for (dict, 0..) |ds, i| {
            if (ds.ns_len != ns.len or ds.name_len != name.len) continue;
            const start: usize = ds.str_off;
            if (start + ds.ns_len + ds.name_len > arena.len) continue;
            if (std.mem.eql(u8, arena[start .. start + ds.ns_len], ns) and
                std.mem.eql(u8, arena[start + ds.ns_len .. start + ds.ns_len + ds.name_len], name))
            {
                return @intCast(i);
            }
        }
        return null;
    }

    pub inline fn eavtSlice(self: *const MappedSegment) []const fmt.EavtEntry {
        if (self.is_hot or self.hdr.eavt_count == 0) return &.{};
        const ptr: [*]const fmt.EavtEntry = @ptrCast(@alignCast(self.base + @as(usize, @intCast(self.hdr.eavt_off))));
        return ptr[0..self.hdr.eavt_count];
    }

    pub inline fn avetSlice(self: *const MappedSegment) []const fmt.AvetEntry {
        if (self.is_hot or self.hdr.avet_count == 0) return &.{};
        const ptr: [*]const fmt.AvetEntry = @ptrCast(@alignCast(self.base + @as(usize, @intCast(self.hdr.avet_off))));
        return ptr[0..self.hdr.avet_count];
    }

    pub inline fn eavtFences(self: *const MappedSegment) []const fmt.FenceEntry {
        if (self.is_hot or self.hdr.eavt_fence_count == 0) return &.{};
        const ptr: [*]const fmt.FenceEntry = @ptrCast(@alignCast(self.base + @as(usize, @intCast(self.hdr.fence_off))));
        return ptr[0..self.hdr.eavt_fence_count];
    }

    pub inline fn avetFences(self: *const MappedSegment) []const fmt.FenceEntry {
        if (self.is_hot or self.hdr.avet_fence_count == 0) return &.{};
        const ptr: [*]const fmt.FenceEntry = @ptrCast(@alignCast(self.base + @as(usize, @intCast(self.hdr.fence_off))));
        return ptr[self.hdr.eavt_fence_count .. self.hdr.eavt_fence_count + self.hdr.avet_fence_count];
    }

    pub fn zoneForAttr(self: *const MappedSegment, attr_id: u32) ?fmt.ZoneEntry {
        if (self.is_hot) return null;
        for (fmt.segmentZones(self.hdr)) |z| {
            if (z.attr_id == attr_id) return z;
        }
        return null;
    }

    /// Fence-accelerated lower_bound on sorted EAVT for (entity, optional attr_id).
    pub fn eavtLowerBound(self: *const MappedSegment, entity: u64, attr_id: ?u32) usize {
        const entries = self.eavtSlice();
        if (entries.len == 0) return 0;
        const fences = self.eavtFences();

        var lo: usize = 0;
        var hi: usize = entries.len;
        if (fences.len > 1) {
            var flo: usize = 0;
            var fhi: usize = fences.len;
            while (flo < fhi) {
                const mid = flo + (fhi - flo) / 2;
                const f = fences[mid];
                const less = if (f.key_a != entity) f.key_a < entity else if (attr_id) |aid| f.key_b < aid else false;
                if (less) {
                    flo = mid + 1;
                } else {
                    fhi = mid;
                }
            }
            const block = if (flo > 0) flo - 1 else 0;
            lo = fences[block].entry_idx;
            hi = if (flo < fences.len) fences[flo].entry_idx else entries.len;
        }

        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            const e = entries[mid];
            const less = if (e.entity != entity) e.entity < entity else if (attr_id) |aid| e.attr_id < aid else false;
            if (less) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        return lo;
    }

    /// Fence-accelerated lower_bound on sorted AVET for (attr_id, min_val_key).
    pub fn avetLowerBound(self: *const MappedSegment, attr_id: u32, min_val_key: u64) usize {
        const entries = self.avetSlice();
        if (entries.len == 0) return 0;
        const fences = self.avetFences();

        var lo: usize = 0;
        var hi: usize = entries.len;
        if (fences.len > 1) {
            var flo: usize = 0;
            var fhi: usize = fences.len;
            while (flo < fhi) {
                const mid = flo + (fhi - flo) / 2;
                const f = fences[mid];
                const less = if (f.key_a != attr_id) f.key_a < attr_id else f.key_b < min_val_key;
                if (less) {
                    flo = mid + 1;
                } else {
                    fhi = mid;
                }
            }
            const block = if (flo > 0) flo - 1 else 0;
            lo = fences[block].entry_idx;
            hi = if (flo < fences.len) fences[flo].entry_idx else entries.len;
        }

        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            const e = entries[mid];
            const less = if (e.attr_id != attr_id) e.attr_id < attr_id else e.val_key < min_val_key;
            if (less) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        return lo;
    }
};

pub const StoreReader = struct {
    gpa: std.mem.Allocator,
    dir: []u8,
    manifest_gen: u64 = 0,
    sealed: std.ArrayListUnmanaged(MappedSegment) = .empty,
    hot: ?MappedSegment = null,
    verify_crc_on_open: bool = false,
    fs: fsmod.Fs = fsmod.real,

    pub fn open(gpa: std.mem.Allocator, dir: []const u8) ReaderError!StoreReader {
        return openFs(gpa, dir, fsmod.real);
    }

    pub fn openFs(gpa: std.mem.Allocator, dir: []const u8, fs: fsmod.Fs) ReaderError!StoreReader {
        const dir_copy = gpa.dupe(u8, dir) catch return error.OutOfMemory;
        errdefer gpa.free(dir_copy);
        var self = StoreReader{
            .gpa = gpa,
            .dir = dir_copy,
            .fs = fs,
        };
        try self.refresh();
        return self;
    }

    pub fn close(self: *StoreReader) void {
        self.unmapAll();
        self.sealed.deinit(self.gpa);
        self.gpa.free(self.dir);
    }

    fn unmapAll(self: *StoreReader) void {
        for (self.sealed.items) |*s| s.unmap();
        self.sealed.clearRetainingCapacity();
        if (self.hot) |*h| {
            h.unmap();
            self.hot = null;
        }
    }

    /// Reloads manifest.bin if its generation advanced; maps newly sealed segments
    /// and the current hot segment while preserving already-mapped segments.
    pub fn refresh(self: *StoreReader) ReaderError!void {
        const loaded = (store.loadManifestSlotFs(self.fs, self.dir) catch |e| switch (e) {
            error.CorruptManifest => return error.CorruptManifest,
            error.PathTooLong => return error.PathTooLong,
            else => return error.OpenFailed,
        }) orelse return;

        if (loaded.slot.gen == self.manifest_gen and self.hot != null) return;

        // Rebuild segment list cleanly, reusing existing mappings by seg_id.
        var next_sealed: std.ArrayListUnmanaged(MappedSegment) = .empty;
        errdefer {
            for (next_sealed.items) |*s| s.unmap();
            next_sealed.deinit(self.gpa);
        }

        for (loaded.slot.segments[0..loaded.slot.seg_count]) |me| {
            var reused: ?MappedSegment = null;
            for (self.sealed.items) |*old| {
                if (old.seg_id == me.seg_id and old.len > 0) {
                    reused = old.*;
                    old.len = 0; // ownership transferred
                    break;
                }
            }
            if (reused) |seg| {
                next_sealed.append(self.gpa, seg) catch return error.OutOfMemory;
            } else {
                var pbuf: [sys.max_path_bytes]u8 = undefined;
                const path = store.formatSegPath(&pbuf, self.dir, me.seg_id, "sealed") catch return error.PathTooLong;
                const seg = MappedSegment.mapFileFs(self.fs, path, me.seg_id, false, self.verify_crc_on_open) catch continue;
                next_sealed.append(self.gpa, seg) catch return error.OutOfMemory;
            }
        }

        // Unmap any sealed segments no longer in the manifest (compacted/pruned).
        for (self.sealed.items) |*old| old.unmap();
        self.sealed.deinit(self.gpa);
        self.sealed = next_sealed;

        // Map hot segment if seg_id changed or not yet mapped.
        if (self.hot == null or self.hot.?.seg_id != loaded.slot.hot_seg_id) {
            if (self.hot) |*h| {
                h.unmap();
                self.hot = null;
            }
            var hbuf: [sys.max_path_bytes]u8 = undefined;
            const hpath = store.formatSegPath(&hbuf, self.dir, loaded.slot.hot_seg_id, "hot") catch return error.PathTooLong;
            self.hot = MappedSegment.mapFileFs(self.fs, hpath, loaded.slot.hot_seg_id, true, false) catch null;
        }

        self.manifest_gen = loaded.slot.gen;
    }

    pub fn totalDatoms(self: *const StoreReader) u64 {
        var total: u64 = 0;
        for (self.sealed.items) |*s| total += s.hdr.datom_count;
        if (self.hot) |*h| total += h.watermark().datom_count;
        return total;
    }

    pub fn totalMappedBytes(self: *const StoreReader) usize {
        var total: usize = 0;
        for (self.sealed.items) |*s| total += s.len;
        if (self.hot) |*h| total += h.len;
        return total;
    }

    /// Returns true if a tombstone for `entity` exists at or before `as_of_ns`.
    pub fn isTombstoned(self: *const StoreReader, entity: u64, as_of_ns: i64) bool {
        // Check hot segment first (reverse scan).
        if (self.hot) |*h| {
            const wm = h.watermark();
            if (wm.datom_count > 0 and fmt.bloomMayContain(fmt.segmentBloom(h.hdr), entity)) {
                const tlog = h.tlogSlice(wm.datom_count);
                var i = tlog.len;
                while (i > 0) {
                    i -= 1;
                    const d = tlog[i];
                    if (d.entity == entity and d.op == .tombstone and d.tx_ns <= as_of_ns) return true;
                }
            }
        }
        // Check sealed segments in reverse order.
        var si = self.sealed.items.len;
        while (si > 0) {
            si -= 1;
            const s = &self.sealed.items[si];
            if (s.hdr.min_tx_ns > as_of_ns) continue;
            if (!fmt.bloomMayContain(fmt.segmentBloom(s.hdr), entity)) continue;
            const eavt = s.eavtSlice();
            const tlog = s.tlogSlice(s.hdr.datom_count);
            var idx = s.eavtLowerBound(entity, null);
            while (idx < eavt.len and eavt[idx].entity == entity) : (idx += 1) {
                const d = tlog[eavt[idx].datom_idx];
                if (d.op == .tombstone and d.tx_ns <= as_of_ns) return true;
            }
        }
        return false;
    }

    /// Zero-alloc EAVT lookup for `entity` (optional attribute filter & optional `as_of_ns`).
    /// Calls `cb(ctx, ResolvedDatom) bool`; returning false stops iteration early.
    pub fn scanEntity(
        self: *const StoreReader,
        entity: u64,
        attr_ns: ?[]const u8,
        attr_name: ?[]const u8,
        as_of_ns: ?i64,
        ctx: anytype,
        comptime cb: fn (@TypeOf(ctx), ResolvedDatom) bool,
    ) void {
        const limit_ns = as_of_ns orelse std.math.maxInt(i64);
        if (self.isTombstoned(entity, limit_ns)) return;

        // 1. Sealed segments (in chronological order).
        for (self.sealed.items) |*s| {
            if (s.hdr.min_tx_ns > limit_ns) continue;
            if (!fmt.bloomMayContain(fmt.segmentBloom(s.hdr), entity)) continue;

            const wanted_attr: ?u32 = if (attr_ns != null and attr_name != null)
                s.findAttrId(attr_ns.?, attr_name.?) orelse continue
            else
                null;

            const eavt = s.eavtSlice();
            const tlog = s.tlogSlice(s.hdr.datom_count);
            var idx = s.eavtLowerBound(entity, wanted_attr);
            while (idx < eavt.len and eavt[idx].entity == entity) : (idx += 1) {
                if (wanted_attr) |aid| {
                    if (eavt[idx].attr_id != aid) break;
                }
                const d = tlog[eavt[idx].datom_idx];
                if (d.tx_ns > limit_ns) continue;
                if (!cb(ctx, .{ .seg = s, .datom = d })) return;
            }
        }

        // 2. Active hot segment.
        if (self.hot) |*h| {
            const wm = h.watermark();
            if (wm.datom_count == 0) return;
            if (!fmt.bloomMayContain(fmt.segmentBloom(h.hdr), entity)) return;
            const wanted_attr: ?u32 = if (attr_ns != null and attr_name != null)
                h.findAttrId(attr_ns.?, attr_name.?) orelse return
            else
                null;
            const tlog = h.tlogSlice(wm.datom_count);
            for (tlog) |d| {
                if (d.entity != entity) continue;
                if (wanted_attr) |aid| {
                    if (d.attr_id != aid) continue;
                }
                if (d.tx_ns > limit_ns) continue;
                if (!cb(ctx, .{ .seg = h, .datom = d })) return;
            }
        }
    }

    /// Zero-alloc point-in-time `as-of` lookup returning the latest asserted value
    /// for (entity, attr_ns/attr_name) at or before `as_of_ns` (returns null if retracted/tombstoned).
    pub fn latestAttrAsOf(
        self: *const StoreReader,
        entity: u64,
        attr_ns: []const u8,
        attr_name: []const u8,
        as_of_ns: i64,
    ) ?ResolvedDatom {
        if (self.isTombstoned(entity, as_of_ns)) return null;

        var best: ?ResolvedDatom = null;

        // Search hot segment backwards first for fast recent hits.
        if (self.hot) |*h| {
            const wm = h.watermark();
            if (wm.datom_count > 0 and fmt.bloomMayContain(fmt.segmentBloom(h.hdr), entity)) {
                if (h.findAttrId(attr_ns, attr_name)) |aid| {
                    const tlog = h.tlogSlice(wm.datom_count);
                    var i = tlog.len;
                    while (i > 0) {
                        i -= 1;
                        const d = tlog[i];
                        if (d.entity == entity and d.attr_id == aid and d.tx_ns <= as_of_ns) {
                            if (d.op == .retract or d.op == .tombstone) return null;
                            return .{ .seg = h, .datom = d };
                        }
                    }
                }
            }
        }

        // Search sealed segments backwards.
        var si = self.sealed.items.len;
        while (si > 0) {
            si -= 1;
            const s = &self.sealed.items[si];
            if (s.hdr.min_tx_ns > as_of_ns) continue;
            if (!fmt.bloomMayContain(fmt.segmentBloom(s.hdr), entity)) continue;
            const aid = s.findAttrId(attr_ns, attr_name) orelse continue;

            const eavt = s.eavtSlice();
            const tlog = s.tlogSlice(s.hdr.datom_count);
            var idx = s.eavtLowerBound(entity, aid);
            while (idx < eavt.len and eavt[idx].entity == entity and eavt[idx].attr_id == aid) : (idx += 1) {
                const d = tlog[eavt[idx].datom_idx];
                if (d.tx_ns > as_of_ns) break;
                if (best == null or d.tx_seq > best.?.datom.tx_seq) {
                    best = .{ .seg = s, .datom = d };
                }
            }
            if (best != null) break; // sealed segments are chronological; newer segment wins
        }

        if (best) |b| {
            if (b.datom.op == .retract or b.datom.op == .tombstone) return null;
            return b;
        }
        return null;
    }

    /// Zero-alloc AVET range scan for `attr_ns/attr_name` with val_key in [min_vk, max_vk]
    /// and tx_ns in [since_ns, until_ns]. Prunes cold segments via Zone Maps.
    pub fn scanAvet(
        self: *const StoreReader,
        attr_ns: []const u8,
        attr_name: []const u8,
        min_vk: u64,
        max_vk: u64,
        since_ns: i64,
        until_ns: i64,
        ctx: anytype,
        comptime cb: fn (@TypeOf(ctx), ResolvedDatom) bool,
    ) void {
        // 1. Sealed segments (zone-map pruned + fence binary search).
        for (self.sealed.items) |*s| {
            if (s.hdr.max_tx_ns < since_ns or s.hdr.min_tx_ns > until_ns) continue;
            const aid = s.findAttrId(attr_ns, attr_name) orelse continue;
            if (s.zoneForAttr(aid)) |z| {
                if (z.max_val_key < min_vk or z.min_val_key > max_vk) continue;
            }
            const avet = s.avetSlice();
            const tlog = s.tlogSlice(s.hdr.datom_count);
            var idx = s.avetLowerBound(aid, min_vk);
            while (idx < avet.len and avet[idx].attr_id == aid and avet[idx].val_key <= max_vk) : (idx += 1) {
                const d = tlog[avet[idx].datom_idx];
                if (d.tx_ns < since_ns or d.tx_ns > until_ns) continue;
                if (d.op == .tombstone) continue;
                if (!cb(ctx, .{ .seg = s, .datom = d })) return;
            }
        }

        // 2. Active hot segment.
        if (self.hot) |*h| {
            const wm = h.watermark();
            if (wm.datom_count == 0) return;
            if (wm.max_tx_ns < since_ns or h.hdr.min_tx_ns > until_ns) return;
            const aid = h.findAttrId(attr_ns, attr_name) orelse return;
            const tlog = h.tlogSlice(wm.datom_count);
            const arena = h.arenaBytes(wm.arena_used);
            for (tlog) |d| {
                if (d.attr_id != aid) continue;
                if (d.tx_ns < since_ns or d.tx_ns > until_ns) continue;
                if (d.op == .tombstone) continue;
                const vk = fmt.datomValKey(d, arena);
                if (vk < min_vk or vk > max_vk) continue;
                if (!cb(ctx, .{ .seg = h, .datom = d })) return;
            }
        }
    }

    /// Zero-alloc T-log time-range scan in [since_ns, until_ns] (optional
    /// attribute filter). Binary search only where the segment says its
    /// T-log is time-sorted; elsewhere every datom is tested.
    pub fn scanTimeRange(
        self: *const StoreReader,
        since_ns: i64,
        until_ns: i64,
        attr_ns: ?[]const u8,
        attr_name: ?[]const u8,
        ctx: anytype,
        comptime cb: fn (@TypeOf(ctx), ResolvedDatom) bool,
    ) void {
        for (self.sealed.items) |*s| {
            if (s.hdr.max_tx_ns < since_ns or s.hdr.min_tx_ns > until_ns) continue;
            const wanted_attr: ?u32 = if (attr_ns != null and attr_name != null)
                s.findAttrId(attr_ns.?, attr_name.?) orelse continue
            else
                null;
            const tlog = s.tlogSlice(s.hdr.datom_count);
            const sorted = (s.hdr.flags & fmt.SEG_FLAG_TLOG_TIME_SORTED) != 0;
            var i = if (sorted) tlogLowerBound(tlog, since_ns) else 0;
            while (i < tlog.len) : (i += 1) {
                const d = tlog[i];
                if (d.tx_ns > until_ns) {
                    if (sorted) break;
                    continue;
                }
                if (d.tx_ns < since_ns) continue;
                if (wanted_attr) |aid| {
                    if (d.attr_id != aid) continue;
                }
                if (d.op == .tombstone) continue;
                if (!cb(ctx, .{ .seg = s, .datom = d })) return;
            }
        }

        if (self.hot) |*h| {
            const wm = h.watermark();
            if (wm.datom_count == 0) return;
            if (wm.max_tx_ns < since_ns or h.hdr.min_tx_ns > until_ns) return;
            const wanted_attr: ?u32 = if (attr_ns != null and attr_name != null)
                h.findAttrId(attr_ns.?, attr_name.?) orelse return
            else
                null;
            // Hot T-logs are in arrival order, which producers' clocks do not
            // follow, so the whole log is tested.
            for (h.tlogSlice(wm.datom_count)) |d| {
                if (d.tx_ns < since_ns or d.tx_ns > until_ns) continue;
                if (wanted_attr) |aid| {
                    if (d.attr_id != aid) continue;
                }
                if (d.op == .tombstone) continue;
                if (!cb(ctx, .{ .seg = h, .datom = d })) return;
            }
        }
    }
};

fn tlogLowerBound(tlog: []const fmt.Datom, since_ns: i64) usize {
    var lo: usize = 0;
    var hi: usize = tlog.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        if (tlog[mid].tx_ns < since_ns) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return lo;
}
