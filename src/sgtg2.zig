//! SGTG v2: Typed Shared-Memory Scene/Grid Surface Protocol & Kaj Wire ABI.
//!
//! Shared between segel, kaj, tern, and skal. All wire/SHM types are `extern struct`
//! with compile-time size/alignment assertions, cache-line-aligned atomics (128 B on
//! Apple M1), triple-buffered seqlock synchronization, sealed-memfd capability helpers,
//! SCM_RIGHTS FD framing, SPSC input ring, and phone binary grid delta encoding.
const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;

/// Store-store barrier for seqlock writers: prevents payload writes from
/// hoisting above the odd `slot_seq` store on weakly ordered CPUs (AArch64/M1).
inline fn smpWriteBarrier() void {
    switch (builtin.cpu.arch) {
        .aarch64, .aarch64_be => asm volatile ("dmb ishst" ::: .{ .memory = true }),
        else => asm volatile ("" ::: .{ .memory = true }),
    }
}

/// Load-load barrier for seqlock readers: prevents prior non-atomic reads of
/// slot metadata/payload from sinking below the closing `slot_seq` load on
/// weakly ordered CPUs (AArch64/M1).
inline fn smpReadBarrier() void {
    switch (builtin.cpu.arch) {
        .aarch64, .aarch64_be => asm volatile ("dmb ishld" ::: .{ .memory = true }),
        else => asm volatile ("" ::: .{ .memory = true }),
    }
}

// ---------------------------------------------------------------------------
// Constants & TigerStyle static bounds
// ---------------------------------------------------------------------------

pub const MAGIC: u32 = 0x32544753; // "SGT2" little-endian
pub const VERSION: u32 = 2;
pub const SLOTS: usize = 3;
pub const MAX_CELLS: usize = 32768; // up to 256x128 or 320x102 cells
pub const MAX_ROWS: usize = 512; // 512 bits = [8]u64 row-dirty bitset
pub const MAX_SPANS: usize = 4096; // proportional/styled text spans per frame
pub const MAX_UTF8_BYTES: usize = 131072; // 128 KiB UTF-8 arena for prose/table text
pub const MAX_IMAGES: usize = 64; // direct GPU image placements per frame
pub const MAX_RECTS: usize = 128; // SDF panels, borders, dividers, table headers
pub const MAX_TABLES: usize = 16; // interactive structured tables per frame
pub const MAX_TABLE_COLS: usize = 32;
pub const MAX_DAMAGE_RECTS: usize = 8;
pub const MAX_SURFACES: usize = 64;
pub const MAX_GLOBAL_IMAGES: usize = 256;
pub const MAX_MSG_PAYLOAD: usize = 4 * 1024 * 1024; // 4 MiB TigerStyle bound
pub const MAX_CTRL_FDS: usize = 4;

// Capability bits in Sgtg2SlabHeader.caps
pub const CAP_GRID: u32 = 1 << 0;
pub const CAP_PROSE_SPANS: u32 = 1 << 1;
pub const CAP_GPU_IMAGES: u32 = 1 << 2;
pub const CAP_TABLES: u32 = 1 << 3;

// FrameMeta.flags
pub const FLAG_READY: u32 = 1 << 0;
pub const FLAG_FOCUSED: u32 = 1 << 1;
pub const FLAG_OPAQUE: u32 = 1 << 2;
pub const FLAG_CURSOR_VIS: u32 = 1 << 3;
pub const FLAG_FULL_DAMAGE: u32 = 1 << 4;

// TermCell.attrs (100% compatible with SGTG v1)
pub const ATTR_BOLD: u32 = 1 << 0;
pub const ATTR_ITALIC: u32 = 1 << 1;
pub const ATTR_WIDE: u32 = 1 << 2;
pub const ATTR_SPACER: u32 = 1 << 3;
pub const ATTR_BG_CUSTOM: u32 = 1 << 4;
pub const ATTR_STRIKETHROUGH: u32 = 1 << 5;
pub const ATTR_OVERLINE: u32 = 1 << 6;
pub const ATTR_UNDERLINE_SHIFT: u5 = 8;
pub const ATTR_UNDERLINE_MASK: u32 = 0x7 << 8;

// Cursor styles
pub const CURSOR_BLOCK: u8 = 0;
pub const CURSOR_BAR: u8 = 1;
pub const CURSOR_UNDERLINE: u8 = 2;
pub const CURSOR_BLOCK_HOLLOW: u8 = 3;

// TextSpan.decor bits
pub const DECOR_UNDERLINE: u8 = 1 << 0;
pub const DECOR_CURLY: u8 = 1 << 1;
pub const DECOR_STRIKE: u8 = 1 << 2;
pub const DECOR_OVERLINE: u8 = 1 << 3;

// TextSpan.flags bits
pub const SPAN_APPLY_SCROLL: u8 = 1 << 0;
pub const SPAN_HARFBUZZ_SHAPE: u8 = 1 << 1;
pub const SPAN_ELLIPSIS_CLIP: u8 = 1 << 2;

// ImagePlacement.flags bits
pub const IMG_APPLY_SCROLL: u8 = 1 << 0;
pub const IMG_ROUNDED_CLIP: u8 = 1 << 1;
pub const IMG_NEAREST: u8 = 1 << 2;

// TableDesc.flags bits
pub const TABLE_STICKY_HEADER: u8 = 1 << 0;
pub const TABLE_ZEBRA: u8 = 1 << 1;
pub const TABLE_BORDERED: u8 = 1 << 2;

// LayerRect.flags bits
pub const RECT_APPLY_SCROLL: u8 = 1 << 0;

// ---------------------------------------------------------------------------
// Core SHM ABI structs
// ---------------------------------------------------------------------------

pub const FontFaceId = enum(u8) {
    mono_regular = 0,
    mono_bold = 1,
    mono_italic = 2,
    mono_bold_italic = 3,
    prose_regular = 4,
    prose_bold = 5,
    prose_italic = 6,
    prose_bold_italic = 7,
    emoji_color = 8,
};

pub const TermCell = extern struct {
    cp: u32 = 0,
    fg_rgba: u32 = 0,
    bg_rgba: u32 = 0,
    attrs: u32 = 0,
};

pub const Sgtg2SlabHeader = extern struct {
    // --- Cache line 0 (0..127): atomics ---
    magic: u32 = MAGIC,
    version: u32 = VERSION,
    caps: u32 = CAP_GRID | CAP_PROSE_SPANS | CAP_GPU_IMAGES | CAP_TABLES,
    published_slot: u32 = 0, // atomic u32 in {0, 1, 2}
    pub_gen: u64 = 0, // monotonic global frame counter (atomic u64)
    slot_seq: [SLOTS]u64 = .{ 0, 0, 0 }, // seqlock per slot: odd = writing, even = stable
    _pad_cl0: [80]u8 = @splat(0),

    // --- Cache line 1 (128..255): immutable geometry & layout ---
    surface_id: u64 = 0,
    slot_stride: u32 = @sizeOf(FrameSlot),
    phys_w: u32 = 0,
    phys_h: u32 = 0,
    scale_num: u16 = 8,
    scale_den: u16 = 5,
    base_font_px: u16 = 20,
    cell_w: u16 = 12,
    cell_h: u16 = 24,
    asc: u16 = 19,
    ul_pos: u16 = 21,
    ul_th: u16 = 2,
    st_pos: u16 = 12,
    st_th: u16 = 2,
    _pad_cl1: [88]u8 = @splat(0),
};

pub const FrameMetrics = struct {
    phys_w: u32 = 0,
    phys_h: u32 = 0,
    scale_num: u16 = 8,
    scale_den: u16 = 5,
    base_font_px: u16 = 20,
    cell_w: u16 = 12,
    cell_h: u16 = 24,
    asc: u16 = 19,
    ul_pos: u16 = 21,
    ul_th: u16 = 2,
    st_pos: u16 = 12,
    st_th: u16 = 2,
};

pub const FrameMeta = extern struct {
    frame_gen: u64 = 0,
    flags: u32 = 0,
    cols: u16 = 0,
    rows: u16 = 0,
    pad_x: u16 = 0,
    pad_y: u16 = 0,
    cursor_x_px: f32 = 0,
    cursor_y_px: f32 = 0,
    cursor_w_px: f32 = 0,
    cursor_h_px: f32 = 0,
    cursor_style: u8 = CURSOR_BLOCK,
    _pad0: [3]u8 = @splat(0),
    scroll_y_px: f32 = 0,
    scroll_x_px: f32 = 0,
    bg_rgba: u32 = 0xFF141820,
    fg_rgba: u32 = 0xFFE5E9F0,
    cursor_rgba: u32 = 0xFFE5E9F0,
    cursor_text_rgba: u32 = 0xFF141820,
    cell_count: u32 = 0,
    span_count: u32 = 0,
    utf8_len: u32 = 0,
    image_count: u32 = 0,
    rect_count: u32 = 0,
    table_count: u32 = 0,
    row_dirty: [8]u64 = @splat(0),
    damage_rect_count: u32 = 0,
    damage_rects: [MAX_DAMAGE_RECTS][4]i16 = @splat(.{ 0, 0, 0, 0 }),
    // Per-frame seqlock-protected geometry & font metrics (replaces unsynchronized
    // in-place mutations to Sgtg2SlabHeader on resize / output scale / font zoom).
    phys_w: u32 = 0,
    phys_h: u32 = 0,
    scale_num: u16 = 0,
    scale_den: u16 = 0,
    base_font_px: u16 = 0,
    cell_w: u16 = 0,
    cell_h: u16 = 0,
    asc: u16 = 0,
    ul_pos: u16 = 0,
    ul_th: u16 = 0,
    st_pos: u16 = 0,
    st_th: u16 = 0,
    _pad1: [8]u8 = @splat(0),

    pub fn setMetrics(self: *FrameMeta, m: FrameMetrics) void {
        self.phys_w = m.phys_w;
        self.phys_h = m.phys_h;
        self.scale_num = m.scale_num;
        self.scale_den = m.scale_den;
        self.base_font_px = m.base_font_px;
        self.cell_w = m.cell_w;
        self.cell_h = m.cell_h;
        self.asc = m.asc;
        self.ul_pos = m.ul_pos;
        self.ul_th = m.ul_th;
        self.st_pos = m.st_pos;
        self.st_th = m.st_th;
    }

    /// Resolve effective metrics for this frame, preferring the seqlock-protected
    /// per-frame fields and falling back to `hdr` for legacy producers that leave
    /// them zero.
    pub fn resolveMetrics(self: *const FrameMeta, hdr: *const Sgtg2SlabHeader) FrameMetrics {
        return .{
            .phys_w = if (self.phys_w != 0) self.phys_w else hdr.phys_w,
            .phys_h = if (self.phys_h != 0) self.phys_h else hdr.phys_h,
            .scale_num = if (self.scale_num != 0) self.scale_num else hdr.scale_num,
            .scale_den = if (self.scale_den != 0) self.scale_den else hdr.scale_den,
            .base_font_px = if (self.base_font_px != 0) self.base_font_px else hdr.base_font_px,
            .cell_w = if (self.cell_w != 0) self.cell_w else hdr.cell_w,
            .cell_h = if (self.cell_h != 0) self.cell_h else hdr.cell_h,
            .asc = if (self.asc != 0) self.asc else hdr.asc,
            .ul_pos = if (self.ul_pos != 0) self.ul_pos else hdr.ul_pos,
            .ul_th = if (self.ul_th != 0) self.ul_th else hdr.ul_th,
            .st_pos = if (self.st_pos != 0) self.st_pos else hdr.st_pos,
            .st_th = if (self.st_th != 0) self.st_th else hdr.st_th,
        };
    }

    pub fn markRowDirty(self: *FrameMeta, row: usize) void {
        if (row >= MAX_ROWS) return;
        self.row_dirty[row >> 6] |= (@as(u64, 1) << @intCast(row & 63));
    }

    pub fn isRowDirty(self: *const FrameMeta, row: usize) bool {
        if (row >= MAX_ROWS) return false;
        return (self.row_dirty[row >> 6] & (@as(u64, 1) << @intCast(row & 63))) != 0;
    }

    pub fn markAllRowsDirty(self: *FrameMeta) void {
        self.row_dirty = @splat(std.math.maxInt(u64));
        self.flags |= FLAG_FULL_DAMAGE;
    }
};

pub const TextSpan = extern struct {
    x_px: f32 = 0,
    y_px: f32 = 0,
    clip_x: i16 = 0,
    clip_y: i16 = 0,
    clip_w: u16 = 0, // 0 = unclipped (full surface)
    clip_h: u16 = 0,
    utf8_off: u32 = 0,
    utf8_len: u16 = 0,
    font_px: u16 = 20,
    face_id: u8 = @backingInt(FontFaceId.mono_regular),
    decor: u8 = 0,
    flags: u8 = SPAN_APPLY_SCROLL,
    layer: u8 = 0,
    fg_rgba: u32 = 0xFFE5E9F0,
    bg_rgba: u32 = 0,
    decor_rgba: u32 = 0,
};

pub const ImagePlacement = extern struct {
    image_id: u32 = 0,
    layer: u8 = 1, // 0=below_bg, 1=below_text, 2=above_text
    flags: u8 = IMG_APPLY_SCROLL,
    _pad0: u16 = 0,
    z_index: i32 = 0,
    dst_x: f32 = 0,
    dst_y: f32 = 0,
    dst_w: f32 = 0,
    dst_h: f32 = 0,
    src_u0: f32 = 0,
    src_v0: f32 = 0,
    src_u1: f32 = 1,
    src_v1: f32 = 1,
    radius_px: f32 = 0,
    opacity: f32 = 1.0,
    tint_rgba: u32 = 0xFFFFFFFF,
};

pub const LayerRect = extern struct {
    x_px: f32 = 0,
    y_px: f32 = 0,
    w_px: f32 = 0,
    h_px: f32 = 0,
    radius_px: f32 = 0,
    border_w_px: f32 = 0,
    fill_rgba: u32 = 0,
    border_rgba: u32 = 0,
    layer: u8 = 0,
    flags: u8 = RECT_APPLY_SCROLL,
    _pad0: u16 = 0,
    z_index: i32 = 0,
};

pub const TableHit = struct {
    in_header: bool,
    col: u16,
    row: u32, // logical row index (scroll_row + vis_row) if !in_header
};

pub const TableDesc = extern struct {
    table_id: u32 = 0,
    x_px: f32 = 0,
    y_px: f32 = 0,
    w_px: f32 = 0,
    h_px: f32 = 0,
    row_h_px: f32 = 24,
    header_h_px: f32 = 28,
    col_count: u16 = 0,
    vis_rows: u16 = 0,
    selected_row: i32 = -1,
    selected_col: i16 = -1,
    sort_col: i16 = -1,
    sort_desc: u8 = 0,
    flags: u8 = TABLE_STICKY_HEADER | TABLE_ZEBRA | TABLE_BORDERED,
    _pad0: u16 = 0,
    total_rows: u32 = 0,
    scroll_row: u32 = 0,
    col_x_px: [MAX_TABLE_COLS]f32 = @splat(0),
    _pad1: [3]u32 = @splat(0),

    /// O(1) pointer hit-test against table header and visible rows.
    pub fn hitTest(self: *const TableDesc, px: f32, py: f32) ?TableHit {
        if (self.col_count == 0 or self.w_px <= 0 or self.h_px <= 0) return null;
        if (px < self.x_px or px >= self.x_px + self.w_px) return null;
        if (py < self.y_px or py >= self.y_px + self.h_px) return null;
        const n_cols: usize = @min(self.col_count, MAX_TABLE_COLS);
        const rel_x = px - self.x_px;
        var col: u16 = @intCast(n_cols - 1);
        for (0..n_cols) |i| {
            if (rel_x < self.col_x_px[i]) {
                col = @intCast(i);
                break;
            }
        }
        const rel_y = py - self.y_px;
        if (rel_y < self.header_h_px) {
            return .{ .in_header = true, .col = col, .row = 0 };
        }
        if (self.row_h_px <= 0) return null;
        const vis_row: u32 = @intFromFloat(@floor((rel_y - self.header_h_px) / self.row_h_px));
        if (vis_row >= self.vis_rows) return null;
        const logical_row = self.scroll_row + vis_row;
        if (self.total_rows > 0 and logical_row >= self.total_rows) return null;
        return .{ .in_header = false, .col = col, .row = logical_row };
    }
};

// FrameSlot raw size before 128-byte alignment padding:
// 256 + 524288 + 163840 + 131072 + 3584 + 5120 + 3072 = 831232 (already divisible by 128: 831232 / 128 = 6494)
pub const FrameSlot = extern struct {
    meta: FrameMeta = .{},
    cells: [MAX_CELLS]TermCell = @splat(TermCell{}),
    spans: [MAX_SPANS]TextSpan = @splat(TextSpan{}),
    utf8_arena: [MAX_UTF8_BYTES]u8 = @splat(0),
    images: [MAX_IMAGES]ImagePlacement = @splat(ImagePlacement{}),
    rects: [MAX_RECTS]LayerRect = @splat(LayerRect{}),
    tables: [MAX_TABLES]TableDesc = @splat(TableDesc{}),
};

pub const Sgtg2Slab = extern struct {
    hdr: Sgtg2SlabHeader = .{},
    slots: [SLOTS]FrameSlot = .{ FrameSlot{}, FrameSlot{}, FrameSlot{} },
};

// ---------------------------------------------------------------------------
// MPSC Input Ring (optional 64 KiB sealed memfd for native SGTG v2 clients)
//
// Several producers (segel for keyboard/pointer, kaj for scroll/ctl) push;
// one consumer pops. A producer claims a slot by advancing `reserve`, a
// 64-bit ticket that never wraps (so a compare-and-swap cannot succeed on a
// stale value), writes the slot, then waits for every earlier ticket to
// commit and publishes its own by storing `tail`. `head`, `tail` and the
// slots keep their SPSC layout, so pop() is unchanged: every slot below
// `tail` is fully written. A producer that dies between reserving and
// committing stalls later producers; the ring is per-session shared memory,
// so this is the same failure as losing that producer's socket.
// ---------------------------------------------------------------------------

pub const INPUT_MAGIC: u32 = 0x32494753; // "SGI2"
pub const INPUT_RING_CAP: usize = 1022;

pub const InputKind = enum(u8) {
    none = 0,
    key = 1,
    pointer_button = 2,
    pointer_scroll = 3,
    pointer_motion = 4,
    resize = 5,
    focus = 6,
    table_action = 7,
};

pub const InputEvent = extern struct {
    kind: u8 = 0,
    mods: u8 = 0, // bit0=shift, bit1=ctrl, bit2=alt, bit3=super
    state: u8 = 0, // 0=release/unfocus, 1=press/focus, 2=repeat
    utf8_len: u8 = 0,
    keysym: u32 = 0,
    keycode: u32 = 0,
    button: u32 = 0,
    x_px: f32 = 0,
    y_px: f32 = 0,
    dx_px: f32 = 0,
    dy_px: f32 = 0,
    width: u32 = 0,
    height: u32 = 0,
    scale_num: u16 = 8,
    scale_den: u16 = 5,
    table_id: u32 = 0,
    utf8: [16]u8 = @splat(0),
};

pub const InputRing = extern struct {
    magic: u32 = INPUT_MAGIC,
    version: u32 = VERSION,
    head: u32 = 0, // atomic consumer index (slot)
    tail: u32 = 0, // atomic committed index (slot)
    capacity: u32 = INPUT_RING_CAP,
    _pad0: u32 = 0,
    reserve: u64 = 0, // atomic producer ticket; slot = reserve % capacity
    _pad: [96]u8 = @splat(0),
    events: [INPUT_RING_CAP]InputEvent = @splat(InputEvent{}),

    /// Push from any number of threads or processes. Returns false when
    /// the ring is full (the event is not queued).
    pub fn push(self: *InputRing, ev: InputEvent) bool {
        // Tickets are acquired and the CAS is acq_rel so each producer
        // reads a head at least as new as the one the previous ticket's
        // owner checked. With a monotonic ticket a head more than a lap
        // stale could pass the modular full check and overwrite unread
        // slots (the MPSC test catches this in ReleaseSafe).
        var ticket = @atomicLoad(u64, &self.reserve, .acquire);
        const slot: u32, const next: u32 = while (true) {
            const s: u32 = @intCast(ticket % INPUT_RING_CAP);
            const n: u32 = @intCast((@as(usize, s) + 1) % INPUT_RING_CAP);
            // The ticket CAS rules out a lap of reserve between here and
            // the claim; head only moves toward tail, so a newer head only
            // frees space. A
            // stale ticket can look full against a newer head, so report
            // full only when the ticket was current when head was read.
            if (n == @atomicLoad(u32, &self.head, .acquire)) {
                const cur = @atomicLoad(u64, &self.reserve, .acquire);
                if (cur == ticket) return false;
                ticket = cur;
                continue;
            }
            ticket = @cmpxchgWeak(u64, &self.reserve, ticket, ticket + 1, .acq_rel, .acquire) orelse
                break .{ s, n };
        };
        self.events[slot] = ev;
        // Commit in ticket order. Acquire chains earlier producers' slot
        // writes into our release, so the consumer sees all of them.
        var spins: u32 = 0;
        while (@atomicLoad(u32, &self.tail, .acquire) != slot) {
            spins +%= 1;
            if (spins % 64 == 0) _ = linux.sched_yield() else std.atomic.spinLoopHint();
        }
        @atomicStore(u32, &self.tail, next, .release);
        return true;
    }

    pub fn pop(self: *InputRing) ?InputEvent {
        const head = @atomicLoad(u32, &self.head, .monotonic);
        const tail = @atomicLoad(u32, &self.tail, .acquire);
        if (head == tail) return null;
        const ev = self.events[head];
        const next: u32 = @intCast((@as(usize, head) + 1) % INPUT_RING_CAP);
        @atomicStore(u32, &self.head, next, .release);
        return ev;
    }
};

// ---------------------------------------------------------------------------
// Local Control & Binary Wire Framing (Kaj <-> Segel, Native <-> Kaj)
// ---------------------------------------------------------------------------

pub const MSG_MAGIC: u16 = 0x4B4A; // "KJ"

pub const MsgHeader = extern struct {
    magic: u16 = MSG_MAGIC,
    opcode: u16 = 0,
    payload_len: u32 = 0,
    req_id: u64 = 0,
};

pub const KajOp = enum(u16) {
    // Segel <-> Kaj SGTG v2 handoff (with SCM_RIGHTS fds)
    attach_surface = 0x0101,
    detach_surface = 0x0102,
    attach_image = 0x0103,
    drop_image = 0x0104,
    // Native app (tern/skal) <-> Kaj
    native_bind = 0x0201,
    native_resume = 0x0202,
    native_value_put = 0x0203,
    // Phone PWA <-> varv.web <-> Kaj
    phone_sub = 0x0301,
    phone_delta = 0x0302,
    phone_input = 0x0303,
    // Multiplexer control (replacing rex -C brygga do)
    cmd_exec = 0x0401,
    hints_query = 0x0402,
    cmd_reply = 0x0403,
};

pub const ImagePixelFmt = enum(u8) {
    rgba8888 = 0,
    xrgb8888 = 1,
    nv12 = 2,
};

pub const ImageFdKind = enum(u8) {
    memfd = 0,
    dmabuf = 1,
};

pub const AttachSurfacePayload = extern struct {
    surface_id: u64 = 0, // pane_id or standalone surface id
    wl_surface_id: u32 = 0, // optional Wayland object id (0 if matched by app_id/tag)
    flags: u32 = 0, // bit0 = has_input_fd
    tag: [32]u8 = @splat(0), // e.g. "kaj-pane-1" or "sgtg2-tern-1234"
};

pub const DetachSurfacePayload = extern struct {
    surface_id: u64 = 0,
};

pub const AttachImagePayload = extern struct {
    surface_id: u64 = 0,
    image_id: u32 = 0,
    width: u32 = 0,
    height: u32 = 0,
    stride: u32 = 0,
    fmt: u8 = @backingInt(ImagePixelFmt.rgba8888),
    kind: u8 = @backingInt(ImageFdKind.memfd),
    _pad: u16 = 0,
};

pub const DropImagePayload = extern struct {
    surface_id: u64 = 0,
    image_id: u32 = 0,
    _pad: u32 = 0,
};

// ---------------------------------------------------------------------------
// Phone Binary Cell-Grid Delta Wire Format (Section 5.2)
// ---------------------------------------------------------------------------

pub const PHONE_FLAG_KEYFRAME: u8 = 1 << 0;
pub const PHONE_FLAG_CURSOR_VIS: u8 = 1 << 1;
pub const PHONE_FLAG_DEFLATE: u8 = 1 << 2;
pub const PHONE_FLAG_HAS_STRUCTURED_VAL: u8 = 1 << 3;

pub const PHONE_HEADER_LEN: usize = 22;

pub const PhoneDeltaHeader = extern struct {
    pane_id: u16 = 0,
    gen: u64 align(1) = 0,
    cols: u16 = 0,
    rows: u16 = 0,
    cursor_x: i16 = 0,
    cursor_y: i16 = 0,
    flags: u8 = 0,
    _pad: u8 = 0,
    changed_rows: u16 = 0,
};

pub const PhoneRowRun = struct {
    fg_rgba: u32,
    bg_rgba: u32,
    attrs: u16,
    text: []const u8,
};

/// Encode a single terminal row of TermCells into run-length-encoded style runs.
/// Writes: u16 row_idx, u16 run_count, then [u32 fg, u32 bg, u16 attrs, u16 len, utf8...]
/// Returns total bytes written into `out`, or error.NoSpaceLeft.
pub fn encodePhoneRow(out: []u8, row_idx: u16, cells: []const TermCell) error{NoSpaceLeft}!usize {
    if (out.len < 4) return error.NoSpaceLeft;
    std.mem.writeInt(u16, out[0..2], row_idx, .little);
    var pos: usize = 4;
    var run_count: u16 = 0;

    var i: usize = 0;
    while (i < cells.len) {
        const c0 = cells[i];
        if ((c0.attrs & ATTR_SPACER) != 0) {
            i += 1;
            continue;
        }
        const fg = c0.fg_rgba;
        const bg = c0.bg_rgba;
        const attrs: u16 = @truncate(c0.attrs);

        // Reserve run header: 12 bytes
        if (pos + 12 > out.len) return error.NoSpaceLeft;
        const run_hdr_pos = pos;
        pos += 12;
        const text_start = pos;

        while (i < cells.len) {
            const c = cells[i];
            if ((c.attrs & ATTR_SPACER) != 0) {
                i += 1;
                continue;
            }
            if (c.fg_rgba != fg or c.bg_rgba != bg or @as(u16, @truncate(c.attrs)) != attrs) break;
            var cp: u21 = if (c.cp == 0) ' ' else @intCast(@min(c.cp, 0x10FFFF));
            if (cp >= 0xD800 and cp <= 0xDFFF) cp = ' ';
            var utf8_buf: [4]u8 = undefined;
            const n = std.unicode.utf8Encode(cp, &utf8_buf) catch blk: {
                utf8_buf[0] = ' ';
                break :blk @as(u3, 1);
            };
            if (pos + n > out.len) return error.NoSpaceLeft;
            @memcpy(out[pos .. pos + n], utf8_buf[0..n]);
            pos += n;
            i += 1;
            if (pos - text_start >= 4096) break;
        }
        const text_len: u16 = @intCast(pos - text_start);
        std.mem.writeInt(u32, out[run_hdr_pos..][0..4], fg, .little);
        std.mem.writeInt(u32, out[run_hdr_pos + 4 ..][0..4], bg, .little);
        std.mem.writeInt(u16, out[run_hdr_pos + 8 ..][0..2], attrs, .little);
        std.mem.writeInt(u16, out[run_hdr_pos + 10 ..][0..2], text_len, .little);
        run_count += 1;
    }

    std.mem.writeInt(u16, out[2..4], run_count, .little);
    return pos;
}

/// Encode a full PhoneDeltaHeader into the first 22 bytes of `out`.
pub fn writePhoneHeader(out: []u8, hdr: PhoneDeltaHeader) error{NoSpaceLeft}!usize {
    if (out.len < PHONE_HEADER_LEN) return error.NoSpaceLeft;
    std.mem.writeInt(u16, out[0..2], hdr.pane_id, .little);
    std.mem.writeInt(u64, out[2..10], hdr.gen, .little);
    std.mem.writeInt(u16, out[10..12], hdr.cols, .little);
    std.mem.writeInt(u16, out[12..14], hdr.rows, .little);
    std.mem.writeInt(i16, out[14..16], hdr.cursor_x, .little);
    std.mem.writeInt(i16, out[16..18], hdr.cursor_y, .little);
    out[18] = hdr.flags;
    out[19] = 0;
    std.mem.writeInt(u16, out[20..22], hdr.changed_rows, .little);
    return PHONE_HEADER_LEN;
}

pub fn readPhoneHeader(in: []const u8) error{Truncated}!PhoneDeltaHeader {
    if (in.len < PHONE_HEADER_LEN) return error.Truncated;
    return .{
        .pane_id = std.mem.readInt(u16, in[0..2], .little),
        .gen = std.mem.readInt(u64, in[2..10], .little),
        .cols = std.mem.readInt(u16, in[10..12], .little),
        .rows = std.mem.readInt(u16, in[12..14], .little),
        .cursor_x = std.mem.readInt(i16, in[14..16], .little),
        .cursor_y = std.mem.readInt(i16, in[16..18], .little),
        .flags = in[18],
        ._pad = in[19],
        .changed_rows = std.mem.readInt(u16, in[20..22], .little),
    };
}

// ---------------------------------------------------------------------------
// Triple-Buffer Writer & Optimistic Seqlock Reader
// ---------------------------------------------------------------------------

pub const SlabWriter = struct {
    slab: *Sgtg2Slab,
    next_slot: u32 = 0,
    writing_slot: ?u32 = null,
    gen: u64 = 0,
    metrics: FrameMetrics = .{},
    has_metrics: bool = false,

    pub fn init(slab: *Sgtg2Slab, surface_id: u64) SlabWriter {
        slab.hdr = .{ .surface_id = surface_id };
        for (&slab.hdr.slot_seq) |*s| @atomicStore(u64, s, 0, .release);
        @atomicStore(u32, &slab.hdr.published_slot, 0, .release);
        @atomicStore(u64, &slab.hdr.pub_gen, 0, .release);
        return .{ .slab = slab, .next_slot = 1, .writing_slot = null, .gen = 0 };
    }

    /// Update per-frame geometry and font metrics. Written atomically into each
    /// published `FrameSlot.meta` inside the seqlock window (never racing on
    /// `Sgtg2SlabHeader`).
    pub fn setMetrics(self: *SlabWriter, m: FrameMetrics) void {
        self.metrics = m;
        self.has_metrics = true;
    }

    /// Acquire a non-published slot and mark its seqlock odd (writing).
    /// Cycles through 0 -> 1 -> 2 -> 0 so the previously published slot and spare
    /// slot are never overwritten concurrently with a single-frame compositor read.
    pub fn beginFrame(self: *SlabWriter) *FrameSlot {
        std.debug.assert(self.writing_slot == null);
        const pub_slot: u32 = @intCast(@as(usize, @atomicLoad(u32, &self.slab.hdr.published_slot, .monotonic)) % SLOTS);
        var w: u32 = @intCast(@as(usize, self.next_slot) % SLOTS);
        if (w == pub_slot) w = @intCast((@as(usize, w) + 1) % SLOTS);
        self.next_slot = @intCast((@as(usize, w) + 1) % SLOTS);

        const seq = @atomicLoad(u64, &self.slab.hdr.slot_seq[w], .monotonic);
        const odd_seq = (seq & ~@as(u64, 1)) + 1;
        @atomicStore(u64, &self.slab.hdr.slot_seq[w], odd_seq, .release);
        // Order odd `slot_seq` visibly before any subsequent payload stores on AArch64.
        smpWriteBarrier();
        self.writing_slot = w;
        const slot = &self.slab.slots[w];
        slot.meta = .{ .frame_gen = self.gen + 1 };
        if (self.has_metrics) slot.meta.setMetrics(self.metrics);
        return slot;
    }

    /// Finalize the frame: mark seqlock even (release) and publish slot + global gen.
    pub fn commitFrame(self: *SlabWriter) u64 {
        const w = self.writing_slot orelse unreachable;
        self.gen += 1;
        self.slab.slots[w].meta.frame_gen = self.gen;
        const odd_seq = @atomicLoad(u64, &self.slab.hdr.slot_seq[w], .monotonic);
        @atomicStore(u64, &self.slab.hdr.slot_seq[w], odd_seq + 1, .release);
        @atomicStore(u32, &self.slab.hdr.published_slot, w, .release);
        @atomicStore(u64, &self.slab.hdr.pub_gen, self.gen, .release);
        self.writing_slot = null;
        return self.gen;
    }
};

pub const ReadResult = struct {
    slot_idx: u32,
    seq: u64,
    meta: FrameMeta,
    slot: *const FrameSlot,
};

/// Bounds-validated optimistic seqlock snapshot acquisition on a read-only mapped slab.
/// Caller MUST re-check `validateSeq(slab, res.slot_idx, res.seq)` after reading
/// variable payload slices (cells/spans/utf8/images/rects/tables) from `res.slot`.
pub fn beginRead(slab: *const Sgtg2Slab) ?ReadResult {
    if (@atomicLoad(u32, &slab.hdr.magic, .acquire) != MAGIC) return null;
    if (@atomicLoad(u32, &slab.hdr.version, .acquire) != VERSION) return null;
    if (slab.hdr.slot_stride != @sizeOf(FrameSlot)) return null;

    const pub_slot: u32 = @intCast(@as(usize, @atomicLoad(u32, &slab.hdr.published_slot, .acquire)) % SLOTS);
    // Try published slot first; if mid-write (odd seq), try previous slot once.
    const prev_slot: u32 = @intCast((@as(usize, pub_slot) + SLOTS - 1) % SLOTS);
    const candidates = [2]u32{ pub_slot, prev_slot };
    for (candidates) |idx| {
        const seq0 = @atomicLoad(u64, &slab.hdr.slot_seq[idx], .acquire);
        if ((seq0 & 1) != 0 or seq0 == 0) continue;
        const slot = &slab.slots[idx];
        const meta = slot.meta;
        // Order `slot.meta` reads before the closing `slot_seq` load on AArch64.
        smpReadBarrier();
        const seq1 = @atomicLoad(u64, &slab.hdr.slot_seq[idx], .acquire);
        if (seq1 != seq0) continue;
        if (!validateMeta(&meta)) continue;
        return .{
            .slot_idx = idx,
            .seq = seq0,
            .meta = meta,
            .slot = slot,
        };
    }
    return null;
}

pub fn validateSeq(slab: *const Sgtg2Slab, slot_idx: u32, seq0: u64) bool {
    if (slot_idx >= SLOTS) return false;
    // Order all prior payload reads before the closing `slot_seq` load on AArch64.
    smpReadBarrier();
    const seq1 = @atomicLoad(u64, &slab.hdr.slot_seq[slot_idx], .acquire);
    return seq1 == seq0 and (seq1 & 1) == 0;
}

/// Strict TigerStyle validation of FrameMeta counts before any array indexing.
pub fn validateMeta(meta: *const FrameMeta) bool {
    if ((meta.flags & FLAG_READY) == 0) return false;
    if (meta.cell_count > MAX_CELLS) return false;
    if (@as(usize, meta.cols) * @as(usize, meta.rows) > MAX_CELLS) return false;
    if (meta.rows > MAX_ROWS) return false;
    if (meta.span_count > MAX_SPANS) return false;
    if (meta.utf8_len > MAX_UTF8_BYTES) return false;
    if (meta.image_count > MAX_IMAGES) return false;
    if (meta.rect_count > MAX_RECTS) return false;
    if (meta.table_count > MAX_TABLES) return false;
    if (meta.damage_rect_count > MAX_DAMAGE_RECTS) return false;
    return true;
}

/// Safely extract a TextSpan's UTF-8 slice, returning null on out-of-bounds.
pub fn spanText(slot: *const FrameSlot, meta: *const FrameMeta, span: *const TextSpan) ?[]const u8 {
    const end = @as(u64, span.utf8_off) + @as(u64, span.utf8_len);
    if (end > meta.utf8_len or end > MAX_UTF8_BYTES) return null;
    return slot.utf8_arena[span.utf8_off..@intCast(end)];
}

// ---------------------------------------------------------------------------
// Linux Sealed memfd, eventfd, and SCM_RIGHTS Capability Helpers
// ---------------------------------------------------------------------------

pub const F_ADD_SEALS: u32 = 1033;
pub const F_GET_SEALS: u32 = 1034;
pub const F_SEAL_SEAL: usize = 0x0001;
pub const F_SEAL_SHRINK: usize = 0x0002;
pub const F_SEAL_GROW: usize = 0x0004;
pub const MFD_CLOEXEC: u32 = 0x0001;
pub const MFD_ALLOW_SEALING: u32 = 0x0002;
pub const EFD_CLOEXEC: u32 = 0o2000000;
pub const EFD_NONBLOCK: u32 = 0o0004000;
pub const REQUIRED_SEALS: usize = F_SEAL_SHRINK | F_SEAL_GROW;

pub const SyscallError = error{
    MemfdFailed,
    TruncateFailed,
    SealFailed,
    UnsealedMemfd,
    TooSmall,
    MmapFailed,
    EventfdFailed,
    PeerCredFailed,
    UidMismatch,
    SendMsgFailed,
    RecvMsgFailed,
    InvalidMagic,
    PayloadTooLarge,
    Eof,
    WouldBlock,
};

fn isErr(rc: usize) bool {
    return @as(isize, @bitCast(rc)) < 0;
}

fn errnoOf(rc: usize) linux.E {
    return linux.errno(rc);
}

/// Create a fixed-size memfd sealed with F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL.
pub fn createSealedMemfd(name: [*:0]const u8, size: usize) SyscallError!i32 {
    const fd_rc = linux.syscall2(.memfd_create, @intFromPtr(name), MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (isErr(fd_rc)) return error.MemfdFailed;
    const fd: i32 = @intCast(fd_rc);
    errdefer _ = linux.close(fd);

    const tr_rc = linux.syscall2(.ftruncate, @bitCast(@as(isize, fd)), size);
    if (isErr(tr_rc)) return error.TruncateFailed;

    const seal_rc = linux.syscall3(.fcntl, @bitCast(@as(isize, fd)), F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL);
    if (isErr(seal_rc)) return error.SealFailed;

    return fd;
}

/// Verify an incoming memfd is sealed against shrink & grow and has at least `min_size` bytes.
pub fn verifySealedMemfd(fd: i32, min_size: usize) SyscallError!usize {
    const seals_rc = linux.syscall3(.fcntl, @bitCast(@as(isize, fd)), F_GET_SEALS, 0);
    if (isErr(seals_rc)) return error.UnsealedMemfd;
    if ((seals_rc & REQUIRED_SEALS) != REQUIRED_SEALS) return error.UnsealedMemfd;

    var stx: linux.Statx = undefined;
    const st_rc = linux.statx(fd, "", linux.AT.EMPTY_PATH, linux.STATX.BASIC_STATS, &stx);
    if (isErr(st_rc)) return error.TooSmall;
    if (stx.size < min_size) return error.TooSmall;
    return @intCast(stx.size);
}

pub fn mmapSlabReadOnly(fd: i32) SyscallError!*const Sgtg2Slab {
    _ = try verifySealedMemfd(fd, @sizeOf(Sgtg2Slab));
    const rc = linux.mmap(null, @sizeOf(Sgtg2Slab), .{ .READ = true }, .{ .TYPE = .SHARED }, fd, 0);
    if (isErr(rc)) return error.MmapFailed;
    return @ptrFromInt(rc);
}

pub fn mmapSlabReadWrite(fd: i32) SyscallError!*Sgtg2Slab {
    _ = try verifySealedMemfd(fd, @sizeOf(Sgtg2Slab));
    const rc = linux.mmap(null, @sizeOf(Sgtg2Slab), .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED }, fd, 0);
    if (isErr(rc)) return error.MmapFailed;
    return @ptrFromInt(rc);
}

pub fn munmapSlab(slab: *const Sgtg2Slab) void {
    _ = linux.munmap(@ptrCast(@constCast(slab)), @sizeOf(Sgtg2Slab));
}

pub fn mmapInputRing(fd: i32, write: bool) SyscallError!*InputRing {
    _ = try verifySealedMemfd(fd, @sizeOf(InputRing));
    const prot: linux.PROT = if (write) .{ .READ = true, .WRITE = true } else .{ .READ = true };
    const rc = linux.mmap(null, @sizeOf(InputRing), prot, .{ .TYPE = .SHARED }, fd, 0);
    if (isErr(rc)) return error.MmapFailed;
    return @ptrFromInt(rc);
}

pub fn munmapInputRing(ring: *const InputRing) void {
    _ = linux.munmap(@ptrCast(@constCast(ring)), @sizeOf(InputRing));
}

pub fn createWakeEventfd() SyscallError!i32 {
    const rc = linux.eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (isErr(rc)) return error.EventfdFailed;
    return @intCast(rc);
}

pub fn signalWake(efd: i32) void {
    const val: u64 = 1;
    _ = linux.write(efd, std.mem.asBytes(&val), 8);
}

pub fn drainWake(efd: i32) u64 {
    var val: u64 = 0;
    const rc = linux.read(efd, std.mem.asBytes(&val), 8);
    if (isErr(rc)) return 0;
    return val;
}

/// Verify Unix socket peer UID matches current process UID via SO_PEERCRED.
pub fn verifyPeerUid(sock_fd: i32) SyscallError!void {
    const Ucred = extern struct { pid: i32, uid: u32, gid: u32 };
    var cred: Ucred = .{ .pid = 0, .uid = 0, .gid = 0 };
    var len: linux.socklen_t = @sizeOf(Ucred);
    const rc = linux.getsockopt(sock_fd, linux.SOL.SOCKET, linux.SO.PEERCRED, std.mem.asBytes(&cred), &len);
    if (isErr(rc)) return error.PeerCredFailed;
    if (cred.uid != linux.getuid()) return error.UidMismatch;
}

// SCM_RIGHTS framing over AF_UNIX SOCK_STREAM / SOCK_SEQPACKET

const SCM_RIGHTS: i32 = 1;
const CmsgHdr = extern struct {
    len: usize,
    level: i32,
    type: i32,
};

fn cmsgAlign(n: usize) usize {
    const a: usize = @sizeOf(usize);
    return (n + a - 1) & ~(a - 1);
}

pub fn sendMsgWithFds(sock_fd: i32, hdr: MsgHeader, payload: []const u8, fds: []const i32) SyscallError!void {
    if (payload.len > MAX_MSG_PAYLOAD) return error.PayloadTooLarge;
    var h = hdr;
    h.magic = MSG_MAGIC;
    h.payload_len = @intCast(payload.len);

    var iov = [2]std.posix.iovec_const{
        .{ .base = std.mem.asBytes(&h).ptr, .len = @sizeOf(MsgHeader) },
        .{ .base = payload.ptr, .len = payload.len },
    };
    const iovlen: usize = if (payload.len > 0) 2 else 1;

    var cbuf: [64]u8 align(@alignOf(CmsgHdr)) = @splat(0);
    var msg: linux.msghdr_const = .{
        .name = null,
        .namelen = 0,
        .iov = &iov,
        .iovlen = iovlen,
        .control = null,
        .controllen = 0,
        .flags = 0,
    };

    if (fds.len > 0) {
        const data_len = fds.len * @sizeOf(i32);
        const hdr_len = cmsgAlign(@sizeOf(CmsgHdr));
        if (hdr_len + data_len > cbuf.len) return error.SendMsgFailed;
        const ch: *CmsgHdr = @ptrCast(@alignCast(&cbuf[0]));
        ch.* = .{
            .len = hdr_len + data_len,
            .level = linux.SOL.SOCKET,
            .type = SCM_RIGHTS,
        };
        @memcpy(cbuf[hdr_len .. hdr_len + data_len], std.mem.sliceAsBytes(fds));
        msg.control = &cbuf;
        msg.controllen = cmsgAlign(hdr_len + data_len);
    }

    const total = @sizeOf(MsgHeader) + payload.len;
    const rc = linux.sendmsg(sock_fd, &msg, linux.MSG.NOSIGNAL);
    if (isErr(rc)) {
        if (errnoOf(rc) == .AGAIN) return error.WouldBlock;
        return error.SendMsgFailed;
    }
    if (rc < total) {
        // Send remaining bytes without ancillary data
        var sent: usize = rc;
        while (sent < total) {
            const rem_slice = if (sent < @sizeOf(MsgHeader))
                std.mem.asBytes(&h)[sent..]
            else
                payload[sent - @sizeOf(MsgHeader) ..];
            const wrc = linux.sendto(sock_fd, rem_slice.ptr, rem_slice.len, linux.MSG.NOSIGNAL, null, 0);
            if (isErr(wrc)) {
                if (errnoOf(wrc) == .INTR) continue;
                return error.SendMsgFailed;
            }
            if (wrc == 0) return error.SendMsgFailed;
            sent += wrc;
        }
    }
}

fn waitFdReady(sock_fd: i32, events: i16, timeout_ms: i32) bool {
    var pfd = [1]linux.pollfd{.{ .fd = sock_fd, .events = events, .revents = 0 }};
    while (true) {
        const rc = linux.poll(&pfd, 1, timeout_ms);
        if (isErr(rc)) {
            if (errnoOf(rc) == .INTR) continue;
            return false;
        }
        return rc > 0 and (pfd[0].revents & (events | linux.POLL.HUP | linux.POLL.ERR)) != 0;
    }
}

fn recvExact(sock_fd: i32, out: []u8) SyscallError!void {
    var got: usize = 0;
    while (got < out.len) {
        const rrc = linux.recvfrom(sock_fd, out[got..].ptr, out.len - got, 0, null, null);
        if (isErr(rrc)) {
            const e = errnoOf(rrc);
            if (e == .INTR) continue;
            if (e == .AGAIN) {
                if (!waitFdReady(sock_fd, linux.POLL.IN, 2000)) return error.RecvMsgFailed;
                continue;
            }
            return error.RecvMsgFailed;
        }
        if (rrc == 0) return error.Eof;
        got += rrc;
    }
}

pub const RecvMsgResult = struct {
    hdr: MsgHeader,
    payload_len: usize,
    fd_count: usize,
};

pub const RecvMsgAllocResult = struct {
    hdr: MsgHeader,
    payload: []u8,
    fd_count: usize,
};

fn recvHeaderAndFds(sock_fd: i32, fds_out: *[MAX_CTRL_FDS]i32) SyscallError!struct { hdr: MsgHeader, fd_count: usize } {
    var hdr: MsgHeader = undefined;
    var iov = [1]std.posix.iovec{
        .{ .base = std.mem.asBytes(&hdr).ptr, .len = @sizeOf(MsgHeader) },
    };
    var cbuf: [64]u8 align(@alignOf(CmsgHdr)) = @splat(0);
    var msg: linux.msghdr = .{
        .name = null,
        .namelen = 0,
        .iov = &iov,
        .iovlen = 1,
        .control = &cbuf,
        .controllen = cbuf.len,
        .flags = 0,
    };

    const rc = linux.recvmsg(sock_fd, &msg, linux.MSG.CMSG_CLOEXEC);
    if (isErr(rc)) {
        if (errnoOf(rc) == .AGAIN) return error.WouldBlock;
        return error.RecvMsgFailed;
    }
    if (rc == 0) return error.Eof;

    var fd_count: usize = 0;
    if (msg.controllen >= @sizeOf(CmsgHdr)) {
        var off: usize = 0;
        while (off + @sizeOf(CmsgHdr) <= msg.controllen) {
            const ch: *const CmsgHdr = @ptrCast(@alignCast(&cbuf[off]));
            if (ch.len < @sizeOf(CmsgHdr) or off + ch.len > msg.controllen) break;
            if (ch.level == linux.SOL.SOCKET and ch.type == SCM_RIGHTS) {
                const hdr_len = cmsgAlign(@sizeOf(CmsgHdr));
                if (ch.len > hdr_len) {
                    const data = cbuf[off + hdr_len .. off + ch.len];
                    const n_fds = data.len / @sizeOf(i32);
                    for (0..n_fds) |k| {
                        const fd = std.mem.readInt(i32, data[k * 4 ..][0..4], .little);
                        if (fd_count < MAX_CTRL_FDS) {
                            fds_out[fd_count] = fd;
                            fd_count += 1;
                        } else {
                            _ = linux.close(fd);
                        }
                    }
                }
            }
            off += cmsgAlign(ch.len);
        }
    }

    if (rc < @sizeOf(MsgHeader)) {
        recvExact(sock_fd, std.mem.asBytes(&hdr)[rc..]) catch |err| {
            for (0..fd_count) |k| _ = linux.close(fds_out[k]);
            return err;
        };
    }

    if (hdr.magic != MSG_MAGIC) {
        for (0..fd_count) |k| _ = linux.close(fds_out[k]);
        return error.InvalidMagic;
    }

    return .{ .hdr = hdr, .fd_count = fd_count };
}

pub fn recvMsgWithFds(sock_fd: i32, payload_buf: []u8, fds_out: *[MAX_CTRL_FDS]i32) SyscallError!RecvMsgResult {
    const head = try recvHeaderAndFds(sock_fd, fds_out);
    const hdr = head.hdr;
    const fd_count = head.fd_count;

    if (hdr.payload_len > MAX_MSG_PAYLOAD or hdr.payload_len > payload_buf.len) {
        for (0..fd_count) |k| _ = linux.close(fds_out[k]);
        return error.PayloadTooLarge;
    }

    recvExact(sock_fd, payload_buf[0..hdr.payload_len]) catch |err| {
        for (0..fd_count) |k| _ = linux.close(fds_out[k]);
        return err;
    };

    return .{
        .hdr = hdr,
        .payload_len = hdr.payload_len,
        .fd_count = fd_count,
    };
}

/// Receive a message + SCM_RIGHTS fds, heap-allocating the payload slice
/// (bounded by `max_len <= MAX_MSG_PAYLOAD`) so callers can handle large
/// `native_value_put` blobs without a 4 MiB stack buffer.
pub fn recvMsgWithFdsAlloc(
    sock_fd: i32,
    gpa: std.mem.Allocator,
    max_len: usize,
    fds_out: *[MAX_CTRL_FDS]i32,
) (SyscallError || std.mem.Allocator.Error)!RecvMsgAllocResult {
    const head = try recvHeaderAndFds(sock_fd, fds_out);
    const hdr = head.hdr;
    const fd_count = head.fd_count;
    const limit = @min(max_len, MAX_MSG_PAYLOAD);

    if (hdr.payload_len > limit) {
        for (0..fd_count) |k| _ = linux.close(fds_out[k]);
        return error.PayloadTooLarge;
    }

    const buf = gpa.alloc(u8, hdr.payload_len) catch |err| {
        for (0..fd_count) |k| _ = linux.close(fds_out[k]);
        return err;
    };
    errdefer gpa.free(buf);

    recvExact(sock_fd, buf) catch |err| {
        for (0..fd_count) |k| _ = linux.close(fds_out[k]);
        return err;
    };

    return .{
        .hdr = hdr,
        .payload = buf,
        .fd_count = fd_count,
    };
}

// ---------------------------------------------------------------------------
// Compile-time ABI assertions
// ---------------------------------------------------------------------------

comptime {
    if (@sizeOf(TermCell) != 16) @compileError("TermCell != 16");
    if (@sizeOf(Sgtg2SlabHeader) != 256) @compileError("Sgtg2SlabHeader != 256");
    if (@sizeOf(FrameMeta) != 256) @compileError("FrameMeta != 256");
    if (@sizeOf(TextSpan) != 40) @compileError("TextSpan != 40");
    if (@sizeOf(ImagePlacement) != 56) @compileError("ImagePlacement != 56");
    if (@sizeOf(LayerRect) != 40) @compileError("LayerRect != 40");
    if (@sizeOf(TableDesc) != 192) @compileError("TableDesc != 192");
    if (@sizeOf(FrameSlot) % 128 != 0) @compileError("FrameSlot not 128-byte aligned");
    if (@sizeOf(InputEvent) != 64) @compileError("InputEvent != 64");
    if (@sizeOf(InputRing) != 65536) @compileError("InputRing != 65536");
    if (@sizeOf(MsgHeader) != 16) @compileError("MsgHeader != 16");
    if (@sizeOf(PhoneDeltaHeader) != PHONE_HEADER_LEN) @compileError("PhoneDeltaHeader != 22");
    if (@offsetOf(Sgtg2SlabHeader, "surface_id") != 128) @compileError("Sgtg2SlabHeader CL1 offset != 128");
}
