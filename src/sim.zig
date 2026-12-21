//! Deterministic simulation testing (DST) substrate for the boatyard:
//! virtual monotonic + wall clock, domain-separated SplitMix64 PRNG tree,
//! Swarm FaultProfile, discrete-event scheduler, simulated transport bus
//! (AF_UNIX / pipes / sockets), deterministic poisoning + address-perturbing
//! allocator wrapper, binary .vsim trace ring, rolling xxHash64 state digest,
//! reach ("sometimes") tracker, double-run determinism gate with divergence
//! bisection, and Zeller's ddmin delta-debugging shrinker.
//!
//! Under -Dsim=true, SimKernel.bind() attaches this kernel to virke.sys so
//! clocks, sleep, and socket/pipe I/O route through virtual time and
//! SimTransport with zero OS syscalls or sleeps.
const std = @import("std");
const sys = @import("sys");
const alloc = @import("alloc");

pub const enabled = sys.sim_enabled;

const sim_fs = @import("sim_fs.zig");
pub const SimFs = sim_fs.SimFs;
pub const SimFsStats = sim_fs.Stats;

/// Virtual monotonic + wall clock. Zero clock_gettime / nanosleep syscalls in sim mode.
/// Wall clock tracks monotonic + fixed epoch offset, with optional NTP step/slew faults.
pub const SimClock = struct {
    now_ns: u64 = 0,
    wall_epoch_ns: i128 = 1_765_843_200_000_000_000, // 2025-12-16T00:00:00Z
    wall_skew_ns: i64 = 0, // injected backward/forward clock jump to test timer safety

    pub fn monotonicNs(self: *const SimClock) u64 {
        return self.now_ns;
    }

    pub fn nanoTimestamp(self: *const SimClock) i128 {
        return self.wall_epoch_ns + @as(i128, self.now_ns) + @as(i128, self.wall_skew_ns);
    }

    pub fn milliTimestamp(self: *const SimClock) i64 {
        return @intCast(@divFloor(self.nanoTimestamp(), std.time.ns_per_ms));
    }

    pub fn timestamp(self: *const SimClock) i64 {
        return @intCast(@divFloor(self.nanoTimestamp(), std.time.ns_per_s));
    }

    pub fn advanceTo(self: *SimClock, target_ns: u64) void {
        std.debug.assert(target_ns >= self.now_ns);
        self.now_ns = target_ns;
    }

    pub fn advanceBy(self: *SimClock, delta_ns: u64) void {
        const res = @addWithOverflow(self.now_ns, delta_ns);
        std.debug.assert(res[1] == 0);
        self.now_ns = res[0];
    }

    /// Injects a positive or negative wall-clock jump (NTP step) without
    /// perturbing monotonic time.
    pub fn applyWallJump(self: *SimClock, delta_ns: i64) void {
        const res = @addWithOverflow(self.wall_skew_ns, delta_ns);
        std.debug.assert(res[1] == 0);
        self.wall_skew_ns = res[0];
    }
};

/// Domain-separated SplitMix64 PRNG tree. Each actor/subsystem forks its own
/// stream by stable name so adding a random draw in roder never shifts varv's draws.
pub const RngTree = struct {
    state: u64,

    pub fn init(seed: u64) RngTree {
        return .{ .state = seed };
    }

    pub fn nextU64(self: *RngTree) u64 {
        self.state +%= 0x9e3779b97f4a7c15;
        var z = self.state;
        z = (z ^ (z >> 30)) *% 0xbf58476d1ce4e5b9;
        z = (z ^ (z >> 27)) *% 0x94d049bb133111eb;
        return z ^ (z >> 31);
    }

    pub fn nextU32(self: *RngTree) u32 {
        return @truncate(self.nextU64() >> 32);
    }

    pub fn fork(self: *const RngTree, domain: []const u8) RngTree {
        std.debug.assert(domain.len > 0);
        var h = std.hash.Wyhash.init(self.state);
        h.update(domain);
        return .{ .state = h.final() };
    }

    pub fn chance(self: *RngTree, ppm: u32) bool {
        std.debug.assert(ppm <= 1_000_000);
        if (ppm == 0) return false;
        if (ppm == 1_000_000) return true;
        return (self.nextU64() % 1_000_000) < ppm;
    }

    pub fn range(self: *RngTree, lo: u64, hi_excl: u64) u64 {
        std.debug.assert(lo < hi_excl);
        const span = hi_excl - lo;
        const v = lo + (self.nextU64() % span);
        std.debug.assert(v >= lo and v < hi_excl);
        return v;
    }

    pub fn bytes(self: *RngTree, out: []u8) void {
        var i: usize = 0;
        while (i < out.len) {
            var v = self.nextU64();
            const take = @min(8, out.len - i);
            for (0..take) |b| {
                out[i + b] = @truncate(v);
                v >>= 8;
            }
            i += take;
        }
    }

    /// Samples an IPC/network delivery delay in microseconds: jittered around
    /// `mean_us`, with a 50ms..2000ms tail stall injected at `spike_ppm`.
    pub fn sampleDelayUs(self: *RngTree, mean_us: u32, spike_ppm: u32) u64 {
        std.debug.assert(spike_ppm <= 1_000_000);
        if (self.chance(spike_ppm)) {
            return self.range(50_000, 2_000_000);
        }
        if (mean_us == 0) return 0;
        const hi: u64 = @as(u64, mean_us) * 2 + 1;
        return self.range(0, hi);
    }
};

/// Swarm-drawn per-seed fault profile (probabilities in parts-per-million).
/// Half of seeds draw an extreme sparse profile (e.g. only partial writes + slow readers);
/// half draw a combined chaos profile.
pub const FaultProfile = struct {
    name: [24]u8 = @splat(0),
    // I/O & transport
    ipc_delay_us_mean: u32 = 200,
    ipc_spike_ppm: u32 = 5_000, // 0.5% chance of 50ms-2000ms tail stall
    partial_write_ppm: u32 = 40_000, // 4% short write (1..len-1 bytes)
    would_block_ppm: u32 = 30_000, // EAGAIN on non-blocking sockets
    broken_pipe_ppm: u32 = 2_000, // EPIPE / ECONNRESET mid-stream
    // Storage & crash
    sqlite_enospc_ppm: u32 = 1_000, // SQLITE_FULL on WAL write
    sqlite_busy_ppm: u32 = 15_000, // transient lock contention
    crash_before_fsync_ppm: u32 = 1_500, // SIGKILL discarding unsynced WAL frames
    actor_sigkill_ppm: u32 = 2_000, // kill controller / host / worker process
    oom_budget_bytes: ?u64 = null, // passed to virke.alloc.Tracking.budget
    // Clock & external APIs
    wall_clock_jump_ppm: u32 = 500, // +/- 60s NTP step (tests monotonic vs wall)
    llm_429_529_ppm: u32 = 25_000, // transient overload/rate-limit
    llm_5h_limit_ppm: u32 = 4_000, // Claude 5-hour/Opus window exhaustion
    jj_conflict_ppm: u32 = 80_000, // concurrent edit on shared file at land

    pub fn clean() FaultProfile {
        var p: FaultProfile = .{
            .ipc_delay_us_mean = 10,
            .ipc_spike_ppm = 0,
            .partial_write_ppm = 0,
            .would_block_ppm = 0,
            .broken_pipe_ppm = 0,
            .sqlite_enospc_ppm = 0,
            .sqlite_busy_ppm = 0,
            .crash_before_fsync_ppm = 0,
            .actor_sigkill_ppm = 0,
            .oom_budget_bytes = null,
            .wall_clock_jump_ppm = 0,
            .llm_429_529_ppm = 0,
            .llm_5h_limit_ppm = 0,
            .jj_conflict_ppm = 0,
        };
        p.setName("clean");
        return p;
    }

    pub fn defaultProfile() FaultProfile {
        var p: FaultProfile = .{};
        p.setName("default");
        return p;
    }

    pub fn chaos() FaultProfile {
        var p: FaultProfile = .{
            .ipc_delay_us_mean = 1_500,
            .ipc_spike_ppm = 30_000,
            .partial_write_ppm = 200_000,
            .would_block_ppm = 150_000,
            .broken_pipe_ppm = 20_000,
            .sqlite_enospc_ppm = 15_000,
            .sqlite_busy_ppm = 80_000,
            .crash_before_fsync_ppm = 25_000,
            .actor_sigkill_ppm = 20_000,
            .oom_budget_bytes = null,
            .wall_clock_jump_ppm = 10_000,
            .llm_429_529_ppm = 120_000,
            .llm_5h_limit_ppm = 30_000,
            .jj_conflict_ppm = 250_000,
        };
        p.setName("chaos");
        return p;
    }

    /// Swarm testing: 50% extreme sparse profiles (isolating 1-2 fault classes
    /// at high intensity), 50% randomized combined chaos profiles.
    pub fn swarmDraw(rng: *RngTree) FaultProfile {
        var p = FaultProfile.clean();
        if (rng.range(0, 2) == 0) {
            // Sparse high-intensity profile
            switch (rng.range(0, 4)) {
                0 => {
                    p.setName("sparse-io");
                    p.ipc_delay_us_mean = @intCast(rng.range(100, 5_000));
                    p.ipc_spike_ppm = @intCast(rng.range(20_000, 120_000));
                    p.partial_write_ppm = @intCast(rng.range(150_000, 500_000));
                    p.would_block_ppm = @intCast(rng.range(100_000, 350_000));
                },
                1 => {
                    p.setName("sparse-crash");
                    p.sqlite_enospc_ppm = @intCast(rng.range(10_000, 60_000));
                    p.sqlite_busy_ppm = @intCast(rng.range(40_000, 200_000));
                    p.crash_before_fsync_ppm = @intCast(rng.range(20_000, 100_000));
                    p.actor_sigkill_ppm = @intCast(rng.range(15_000, 80_000));
                },
                2 => {
                    p.setName("sparse-pipe-clk");
                    p.broken_pipe_ppm = @intCast(rng.range(15_000, 90_000));
                    p.wall_clock_jump_ppm = @intCast(rng.range(10_000, 80_000));
                },
                else => {
                    p.setName("sparse-llm-jj");
                    p.llm_429_529_ppm = @intCast(rng.range(80_000, 300_000));
                    p.llm_5h_limit_ppm = @intCast(rng.range(20_000, 120_000));
                    p.jj_conflict_ppm = @intCast(rng.range(150_000, 500_000));
                },
            }
        } else {
            // Combined randomized chaos profile
            p.setName("swarm-chaos");
            p.ipc_delay_us_mean = @intCast(rng.range(50, 2_000));
            p.ipc_spike_ppm = @intCast(rng.range(0, 40_000));
            p.partial_write_ppm = @intCast(rng.range(0, 250_000));
            p.would_block_ppm = @intCast(rng.range(0, 200_000));
            p.broken_pipe_ppm = @intCast(rng.range(0, 25_000));
            p.sqlite_enospc_ppm = @intCast(rng.range(0, 15_000));
            p.sqlite_busy_ppm = @intCast(rng.range(0, 100_000));
            p.crash_before_fsync_ppm = @intCast(rng.range(0, 25_000));
            p.actor_sigkill_ppm = @intCast(rng.range(0, 20_000));
            p.wall_clock_jump_ppm = @intCast(rng.range(0, 15_000));
            p.llm_429_529_ppm = @intCast(rng.range(0, 150_000));
            p.llm_5h_limit_ppm = @intCast(rng.range(0, 40_000));
            p.jj_conflict_ppm = @intCast(rng.range(0, 300_000));
        }
        p.validate();
        return p;
    }

    pub fn setName(self: *FaultProfile, s: []const u8) void {
        self.name = @splat(0);
        const n = @min(s.len, self.name.len);
        @memcpy(self.name[0..n], s[0..n]);
    }

    pub fn nameSlice(self: *const FaultProfile) []const u8 {
        const end = std.mem.indexOfScalar(u8, &self.name, 0) orelse self.name.len;
        return self.name[0..end];
    }

    pub fn validate(self: *const FaultProfile) void {
        std.debug.assert(self.ipc_spike_ppm <= 1_000_000);
        std.debug.assert(self.partial_write_ppm <= 1_000_000);
        std.debug.assert(self.would_block_ppm <= 1_000_000);
        std.debug.assert(self.broken_pipe_ppm <= 1_000_000);
        std.debug.assert(self.sqlite_enospc_ppm <= 1_000_000);
        std.debug.assert(self.sqlite_busy_ppm <= 1_000_000);
        std.debug.assert(self.crash_before_fsync_ppm <= 1_000_000);
        std.debug.assert(self.actor_sigkill_ppm <= 1_000_000);
        std.debug.assert(self.wall_clock_jump_ppm <= 1_000_000);
        std.debug.assert(self.llm_429_529_ppm <= 1_000_000);
        std.debug.assert(self.llm_5h_limit_ppm <= 1_000_000);
        std.debug.assert(self.jj_conflict_ppm <= 1_000_000);
    }
};

/// Bitset mask controlling which external stimuli or fault injections are active.
/// Used by ddmin delta-debugging to shrink failing simulations to minimal traces.
pub const FaultMask = struct {
    bits: []u64,
    bit_count: usize,

    pub fn initAllEnabled(gpa: std.mem.Allocator, bit_count: usize) !FaultMask {
        const words = (bit_count + 63) / 64;
        const bits = try gpa.alloc(u64, words);
        @memset(bits, std.math.maxInt(u64));
        if (bit_count % 64 != 0) {
            const rem: u6 = @intCast(bit_count % 64);
            bits[words - 1] = (@as(u64, 1) << rem) - 1;
        }
        return .{ .bits = bits, .bit_count = bit_count };
    }

    pub fn initAllDisabled(gpa: std.mem.Allocator, bit_count: usize) !FaultMask {
        const words = (bit_count + 63) / 64;
        const bits = try gpa.alloc(u64, words);
        @memset(bits, 0);
        return .{ .bits = bits, .bit_count = bit_count };
    }

    pub fn clone(self: *const FaultMask, gpa: std.mem.Allocator) !FaultMask {
        const copy = try gpa.dupe(u64, self.bits);
        return .{ .bits = copy, .bit_count = self.bit_count };
    }

    pub fn deinit(self: *FaultMask, gpa: std.mem.Allocator) void {
        gpa.free(self.bits);
        self.bits = &.{};
        self.bit_count = 0;
    }

    pub fn isEnabled(self: *const FaultMask, idx: usize) bool {
        if (idx >= self.bit_count) return true;
        return (self.bits[idx / 64] & (@as(u64, 1) << @intCast(idx % 64))) != 0;
    }

    pub fn set(self: *FaultMask, idx: usize, on: bool) void {
        std.debug.assert(idx < self.bit_count);
        const mask = @as(u64, 1) << @intCast(idx % 64);
        if (on) {
            self.bits[idx / 64] |= mask;
        } else {
            self.bits[idx / 64] &= ~mask;
        }
    }

    pub fn enabledCount(self: *const FaultMask) usize {
        var total: usize = 0;
        for (self.bits) |w| total += @popCount(w);
        std.debug.assert(total <= self.bit_count);
        return total;
    }
};

/// Generic binary min-heap keyed deterministically without stdlib API churn.
fn MinHeap(comptime T: type, comptime lessThanFn: fn (a: T, b: T) bool) type {
    return struct {
        const Self = @This();
        items: std.ArrayList(T) = .empty,

        pub fn deinit(self: *Self, gpa: std.mem.Allocator) void {
            self.items.deinit(gpa);
        }

        pub fn len(self: *const Self) usize {
            return self.items.items.len;
        }

        pub fn peek(self: *const Self) ?T {
            if (self.items.items.len == 0) return null;
            return self.items.items[0];
        }

        pub fn push(self: *Self, gpa: std.mem.Allocator, item: T) !void {
            try self.items.append(gpa, item);
            self.siftUp(self.items.items.len - 1);
        }

        pub fn pop(self: *Self) ?T {
            const slice = self.items.items;
            if (slice.len == 0) return null;
            const top = slice[0];
            const last = self.items.pop().?;
            if (self.items.items.len > 0) {
                self.items.items[0] = last;
                self.siftDown(0);
            }
            return top;
        }

        pub fn clear(self: *Self) void {
            self.items.clearRetainingCapacity();
        }

        pub fn rebuild(self: *Self) void {
            const n = self.items.items.len;
            if (n <= 1) return;
            var i: usize = n / 2;
            while (i > 0) {
                i -= 1;
                self.siftDown(i);
            }
        }

        fn siftUp(self: *Self, start: usize) void {
            const slice = self.items.items;
            var idx = start;
            while (idx > 0) {
                const parent = (idx - 1) / 2;
                if (!lessThanFn(slice[idx], slice[parent])) break;
                std.mem.swap(T, &slice[idx], &slice[parent]);
                idx = parent;
            }
        }

        fn siftDown(self: *Self, start: usize) void {
            const slice = self.items.items;
            const n = slice.len;
            var idx = start;
            while (true) {
                const left = idx * 2 + 1;
                if (left >= n) break;
                const right = left + 1;
                var best = left;
                if (right < n and lessThanFn(slice[right], slice[left])) {
                    best = right;
                }
                if (!lessThanFn(slice[best], slice[idx])) break;
                std.mem.swap(T, &slice[idx], &slice[best]);
                idx = best;
            }
        }
    };
}

/// Event scheduled on the deterministic discrete-event priority queue.
pub const ScheduledEvent = struct {
    due_ns: u64,
    seq_id: u64,
    actor_id: u16,
    kind: u8,
    arg0: u16 = 0,
    arg1: u16 = 0,
    payload: u64 = 0,
    callback: ?*const fn (ctx: *anyopaque, ev: ScheduledEvent) anyerror!void = null,
    ctx: ?*anyopaque = null,

    fn lessThan(a: ScheduledEvent, b: ScheduledEvent) bool {
        if (a.due_ns != b.due_ns) return a.due_ns < b.due_ns;
        std.debug.assert(a.seq_id != b.seq_id);
        return a.seq_id < b.seq_id;
    }
};

/// Single-threaded discrete-event scheduler keyed by (due_ns, seq_id).
/// Never breaks ties by pointer address.
pub const Scheduler = struct {
    heap: MinHeap(ScheduledEvent, ScheduledEvent.lessThan) = .{},
    next_seq: u64 = 1,
    last_popped_ns: u64 = 0,

    pub fn deinit(self: *Scheduler, gpa: std.mem.Allocator) void {
        self.heap.deinit(gpa);
    }

    pub fn len(self: *const Scheduler) usize {
        return self.heap.len();
    }

    pub fn peekDueNs(self: *const Scheduler) ?u64 {
        return if (self.heap.peek()) |ev| ev.due_ns else null;
    }

    pub fn scheduleAt(
        self: *Scheduler,
        gpa: std.mem.Allocator,
        now_ns: u64,
        due_ns: u64,
        actor_id: u16,
        kind: u8,
        arg0: u16,
        arg1: u16,
        payload: u64,
        callback: ?*const fn (ctx: *anyopaque, ev: ScheduledEvent) anyerror!void,
        ctx: ?*anyopaque,
    ) !u64 {
        std.debug.assert(due_ns >= now_ns);
        const seq = self.next_seq;
        self.next_seq += 1;
        try self.heap.push(gpa, .{
            .due_ns = due_ns,
            .seq_id = seq,
            .actor_id = actor_id,
            .kind = kind,
            .arg0 = arg0,
            .arg1 = arg1,
            .payload = payload,
            .callback = callback,
            .ctx = ctx,
        });
        return seq;
    }

    pub fn pop(self: *Scheduler) ?ScheduledEvent {
        const ev = self.heap.pop() orelse return null;
        std.debug.assert(ev.due_ns >= self.last_popped_ns);
        self.last_popped_ns = ev.due_ns;
        return ev;
    }

    /// Removes all pending events belonging to `actor_id` (e.g. after simulated SIGKILL).
    pub fn cancelActor(self: *Scheduler, actor_id: u16) usize {
        var removed: usize = 0;
        var i: usize = 0;
        while (i < self.heap.items.items.len) {
            if (self.heap.items.items[i].actor_id == actor_id) {
                _ = self.heap.items.swapRemove(i);
                removed += 1;
            } else {
                i += 1;
            }
        }
        if (removed > 0) self.heap.rebuild();
        return removed;
    }
};

/// Simulated transport endpoint & fd table backing virke.sys in -Dsim=true mode.
pub const SimTransport = struct {
    pub const EndpointId = u16;
    pub const sim_fd_base: sys.fd_t = 10_000;
    pub const max_path_len: usize = 128;
    pub const default_recv_cap: usize = 64 * 1024;

    pub const DeliveryKind = enum(u8) { bytes, eof, reset };

    pub const Delivery = struct {
        due_ns: u64,
        seq: u64,
        dst_fd: sys.fd_t,
        len: u32,
        offset: u32, // offset into payload slab
        kind: DeliveryKind,

        fn lessThan(a: Delivery, b: Delivery) bool {
            if (a.due_ns != b.due_ns) return a.due_ns < b.due_ns;
            std.debug.assert(a.seq != b.seq);
            return a.seq < b.seq;
        }
    };

    const EndpointState = enum(u8) { unbound, bound, listening, connected, closed };

    const Endpoint = struct {
        fd: sys.fd_t,
        actor: u16,
        domain: u32,
        stype: u32,
        nonblocking: bool,
        state: EndpointState = .unbound,
        bound_path: [max_path_len]u8 = @splat(0),
        bound_path_len: usize = 0,
        peer_fd: ?sys.fd_t = null,
        accept_queue: std.ArrayList(sys.fd_t) = .empty,
        recv_buf: std.ArrayList(u8) = .empty,
        recv_eof: bool = false,
        recv_reset: bool = false,
        send_shutdown: bool = false,
        recv_shutdown: bool = false,
        max_recv_buf: usize = default_recv_cap,
        inflight_bytes: usize = 0,
        last_delivery_ns: u64 = 0,

        fn pathSlice(self: *const Endpoint) []const u8 {
            return self.bound_path[0..self.bound_path_len];
        }
    };

    gpa: std.mem.Allocator,
    clock: *SimClock,
    rng: RngTree,
    profile: *const FaultProfile,
    fault_mask: ?*const FaultMask = null,
    fault_seq: *u64,
    endpoints: std.ArrayList(Endpoint) = .empty,
    deliveries: MinHeap(Delivery, Delivery.lessThan) = .{},
    slab: std.ArrayList(u8) = .empty,
    next_seq: u64 = 1,
    active_actor: u16 = 0,

    pub fn init(
        gpa: std.mem.Allocator,
        clock: *SimClock,
        rng: RngTree,
        profile: *const FaultProfile,
        fault_seq: *u64,
    ) SimTransport {
        return .{
            .gpa = gpa,
            .clock = clock,
            .rng = rng,
            .profile = profile,
            .fault_seq = fault_seq,
        };
    }

    pub fn deinit(self: *SimTransport) void {
        for (self.endpoints.items) |*ep| {
            ep.accept_queue.deinit(self.gpa);
            ep.recv_buf.deinit(self.gpa);
        }
        self.endpoints.deinit(self.gpa);
        self.deliveries.deinit(self.gpa);
        self.slab.deinit(self.gpa);
    }

    pub fn isSimFd(fd: sys.fd_t) bool {
        return fd >= sim_fd_base;
    }

    fn endpointPtr(self: *SimTransport, fd: sys.fd_t) ?*Endpoint {
        if (fd < sim_fd_base) return null;
        const idx: usize = @intCast(fd - sim_fd_base);
        if (idx >= self.endpoints.items.len) return null;
        const ep = &self.endpoints.items[idx];
        std.debug.assert(ep.fd == fd);
        return ep;
    }

    fn allocEndpoint(self: *SimTransport, actor: u16, domain: u32, stype: u32, nonblocking: bool) sys.Error!*Endpoint {
        const fd: sys.fd_t = sim_fd_base + @as(sys.fd_t, @intCast(self.endpoints.items.len));
        self.endpoints.append(self.gpa, .{
            .fd = fd,
            .actor = actor,
            .domain = domain,
            .stype = stype,
            .nonblocking = nonblocking,
        }) catch return error.SystemResources;
        return &self.endpoints.items[self.endpoints.items.len - 1];
    }

    fn rollFault(self: *SimTransport, ppm: u32) bool {
        const idx = self.fault_seq.*;
        self.fault_seq.* += 1;
        if (self.fault_mask) |m| {
            if (!m.isEnabled(@intCast(idx))) return false;
        }
        return self.rng.chance(ppm);
    }

    pub fn socket(self: *SimTransport, actor: u16, domain: u32, stype: u32) sys.Error!sys.fd_t {
        const nonblocking = (stype & std.os.linux.SOCK.NONBLOCK) != 0;
        const ep = try self.allocEndpoint(actor, domain, stype, nonblocking);
        return ep.fd;
    }

    pub fn pipe(self: *SimTransport, actor: u16, nonblocking: bool) sys.Error![2]sys.fd_t {
        const r_fd = (try self.allocEndpoint(actor, 0, 0, nonblocking)).fd;
        const w_fd = (try self.allocEndpoint(actor, 0, 0, nonblocking)).fd;
        const r = self.endpointPtr(r_fd).?;
        const w = self.endpointPtr(w_fd).?;
        r.state = .connected;
        r.peer_fd = w_fd;
        r.send_shutdown = true;
        w.state = .connected;
        w.peer_fd = r_fd;
        w.recv_shutdown = true;
        return .{ r_fd, w_fd };
    }

    pub fn socketPair(self: *SimTransport, actor: u16, domain: u32, stype: u32) sys.Error![2]sys.fd_t {
        const nonblocking = (stype & std.os.linux.SOCK.NONBLOCK) != 0;
        const a_fd = (try self.allocEndpoint(actor, domain, stype, nonblocking)).fd;
        const b_fd = (try self.allocEndpoint(actor, domain, stype, nonblocking)).fd;
        const a = self.endpointPtr(a_fd).?;
        const b = self.endpointPtr(b_fd).?;
        a.state = .connected;
        a.peer_fd = b_fd;
        b.state = .connected;
        b.peer_fd = a_fd;
        return .{ a_fd, b_fd };
    }

    pub fn bindPath(self: *SimTransport, fd: sys.fd_t, path: []const u8) sys.Error!void {
        if (path.len == 0 or path.len > max_path_len) return error.NameTooLong;
        // Check address collision among active bound/listening sockets.
        for (self.endpoints.items) |*other| {
            if ((other.state == .bound or other.state == .listening) and
                std.mem.eql(u8, other.pathSlice(), path))
            {
                return error.AddressInUse;
            }
        }
        const ep = self.endpointPtr(fd) orelse return error.InvalidArgument;
        if (ep.state != .unbound) return error.InvalidArgument;
        @memcpy(ep.bound_path[0..path.len], path);
        ep.bound_path_len = path.len;
        ep.state = .bound;
    }

    pub fn listen(self: *SimTransport, fd: sys.fd_t, backlog: u31) sys.Error!void {
        _ = backlog;
        const ep = self.endpointPtr(fd) orelse return error.InvalidArgument;
        if (ep.state != .bound and ep.state != .listening) return error.InvalidArgument;
        ep.state = .listening;
    }

    pub fn connectPath(self: *SimTransport, fd: sys.fd_t, path: []const u8) sys.Error!void {
        if (path.len == 0 or path.len > max_path_len) return error.NameTooLong;
        var listener_fd: ?sys.fd_t = null;
        var listener_actor: u16 = 0;
        var listener_domain: u32 = 0;
        var listener_stype: u32 = 0;
        for (self.endpoints.items) |*other| {
            if (other.state == .listening and std.mem.eql(u8, other.pathSlice(), path)) {
                listener_fd = other.fd;
                listener_actor = other.actor;
                listener_domain = other.domain;
                listener_stype = other.stype;
                break;
            }
        }
        const lfd = listener_fd orelse return error.ConnectionRefused;
        const client_check = self.endpointPtr(fd) orelse return error.InvalidArgument;
        if (client_check.state == .closed or client_check.state == .connected) return error.InvalidArgument;

        const server_fd = (try self.allocEndpoint(listener_actor, listener_domain, listener_stype, false)).fd;
        // Re-fetch pointers after potential ArrayList growth.
        const client = self.endpointPtr(fd).?;
        const server = self.endpointPtr(server_fd).?;
        const listener = self.endpointPtr(lfd).?;

        client.state = .connected;
        client.peer_fd = server_fd;
        server.state = .connected;
        server.peer_fd = fd;
        listener.accept_queue.append(self.gpa, server_fd) catch return error.SystemResources;
    }

    pub fn accept(self: *SimTransport, fd: sys.fd_t, nonblocking: bool) sys.Error!sys.fd_t {
        const ep = self.endpointPtr(fd) orelse return error.InvalidArgument;
        if (ep.state != .listening) return error.InvalidArgument;
        if (ep.accept_queue.items.len == 0) return error.WouldBlock;
        const accepted_fd = ep.accept_queue.orderedRemove(0);
        const accepted = self.endpointPtr(accepted_fd).?;
        accepted.nonblocking = nonblocking;
        return accepted_fd;
    }

    pub fn setRecvCapacity(self: *SimTransport, fd: sys.fd_t, cap: usize) void {
        std.debug.assert(cap > 0);
        if (self.endpointPtr(fd)) |ep| ep.max_recv_buf = cap;
    }

    /// Enqueues bytes into peer's receive queue at clock.now_ns + sampled_delay_ns;
    /// may return short count (partial_write_ppm), error.WouldBlock, or error.BrokenPipe.
    pub fn send(self: *SimTransport, fd: sys.fd_t, bytes: []const u8) sys.Error!usize {
        if (bytes.len == 0) return 0;
        const ep = self.endpointPtr(fd) orelse return error.InvalidArgument;
        if (ep.state != .connected) return error.SocketNotConnected;
        if (ep.send_shutdown) return error.BrokenPipe;
        const peer_fd = ep.peer_fd orelse return error.BrokenPipe;
        const peer = self.endpointPtr(peer_fd) orelse return error.BrokenPipe;
        if (peer.state == .closed or peer.recv_shutdown) return error.BrokenPipe;

        // Fault injection: transient WouldBlock on nonblocking endpoints.
        if (ep.nonblocking and self.rollFault(self.profile.would_block_ppm)) {
            return error.WouldBlock;
        }
        // Fault injection: mid-stream BrokenPipe / peer reset.
        if (self.rollFault(self.profile.broken_pipe_ppm)) {
            ep.send_shutdown = true;
            try self.enqueueDelivery(peer_fd, &.{}, .reset);
            return error.BrokenPipe;
        }

        // Backpressure against peer receive buffer cap.
        const used = peer.recv_buf.items.len + peer.inflight_bytes;
        if (used >= peer.max_recv_buf) {
            return error.WouldBlock;
        }
        var to_send = @min(bytes.len, peer.max_recv_buf - used);

        // Fault injection: partial write (1..to_send-1 bytes).
        if (to_send > 1 and self.rollFault(self.profile.partial_write_ppm)) {
            to_send = @intCast(self.rng.range(1, to_send));
            std.debug.assert(to_send >= 1 and to_send < bytes.len);
        }

        try self.enqueueDelivery(peer_fd, bytes[0..to_send], .bytes);
        peer.inflight_bytes += to_send;
        return to_send;
    }

    pub fn recv(self: *SimTransport, fd: sys.fd_t, out: []u8) sys.Error!usize {
        try self.deliverDue(self.clock.now_ns);
        const ep = self.endpointPtr(fd) orelse return error.InvalidArgument;
        if (ep.state != .connected) return error.SocketNotConnected;
        if (ep.recv_buf.items.len > 0) {
            const n = @min(out.len, ep.recv_buf.items.len);
            @memcpy(out[0..n], ep.recv_buf.items[0..n]);
            const remaining = ep.recv_buf.items.len - n;
            if (remaining > 0) {
                std.mem.copyForwards(u8, ep.recv_buf.items[0..remaining], ep.recv_buf.items[n..]);
            }
            ep.recv_buf.items.len = remaining;
            return n;
        }
        if (ep.recv_reset) return error.ConnectionResetByPeer;
        if (ep.recv_eof) return 0;
        return error.WouldBlock;
    }

    /// poll(2) revents for one simulated fd: IN when accept or recv would not
    /// block, OUT when the peer has room, HUP after EOF or reset, NVAL when closed.
    pub fn pollEvents(self: *SimTransport, fd: sys.fd_t, events: i16) i16 {
        const P = std.posix.POLL;
        const ep = self.endpointPtr(fd) orelse return P.NVAL;
        var rev: i16 = 0;
        switch (ep.state) {
            .closed => return P.NVAL,
            .listening => if (ep.accept_queue.items.len > 0) {
                rev |= P.IN;
            },
            .connected => {
                if (ep.recv_buf.items.len > 0 or ep.recv_eof or ep.recv_reset) rev |= P.IN;
                if (ep.recv_eof or ep.recv_reset) rev |= P.HUP;
                if (ep.peer_fd) |pfd| if (self.endpointPtr(pfd)) |peer| {
                    if (peer.recv_buf.items.len + peer.inflight_bytes < peer.max_recv_buf) rev |= P.OUT;
                };
            },
            .unbound, .bound => {},
        }
        return rev & (events | P.HUP | P.ERR | P.NVAL);
    }

    pub fn shutdown(self: *SimTransport, fd: sys.fd_t, how: sys.ShutdownHow) sys.Error!void {
        const ep = self.endpointPtr(fd) orelse return error.InvalidArgument;
        if (ep.state != .connected) return error.SocketNotConnected;
        switch (how) {
            .recv => ep.recv_shutdown = true,
            .send => {
                if (!ep.send_shutdown) {
                    ep.send_shutdown = true;
                    if (ep.peer_fd) |pfd| try self.enqueueDelivery(pfd, &.{}, .eof);
                }
            },
            .both => {
                ep.recv_shutdown = true;
                if (!ep.send_shutdown) {
                    ep.send_shutdown = true;
                    if (ep.peer_fd) |pfd| try self.enqueueDelivery(pfd, &.{}, .eof);
                }
            },
        }
    }

    pub fn close(self: *SimTransport, fd: sys.fd_t) void {
        const ep = self.endpointPtr(fd) orelse return;
        if (ep.state == .closed) return;
        const peer_fd = ep.peer_fd;
        ep.state = .closed;
        ep.peer_fd = null;
        ep.recv_buf.clearRetainingCapacity();
        ep.accept_queue.clearRetainingCapacity();
        if (peer_fd) |pfd| {
            self.enqueueDelivery(pfd, &.{}, .eof) catch {};
        }
    }

    /// Simulated process crash: drops all open fds owned by `actor`, emits reset/EOF to peers.
    pub fn killActor(self: *SimTransport, actor: u16) void {
        for (self.endpoints.items) |*ep| {
            if (ep.actor == actor and ep.state != .closed) {
                const peer_fd = ep.peer_fd;
                ep.state = .closed;
                ep.peer_fd = null;
                ep.recv_buf.clearRetainingCapacity();
                ep.accept_queue.clearRetainingCapacity();
                if (peer_fd) |pfd| {
                    self.enqueueDelivery(pfd, &.{}, .reset) catch {};
                }
            }
        }
    }

    pub fn openFdCount(self: *const SimTransport, actor: ?u16) usize {
        var n: usize = 0;
        for (self.endpoints.items) |*ep| {
            if (ep.state != .closed) {
                if (actor == null or ep.actor == actor.?) n += 1;
            }
        }
        return n;
    }

    pub fn nextDeliveryNs(self: *const SimTransport) ?u64 {
        return if (self.deliveries.peek()) |d| d.due_ns else null;
    }

    pub fn deliverDue(self: *SimTransport, now_ns: u64) sys.Error!void {
        while (self.deliveries.peek()) |top| {
            if (top.due_ns > now_ns) break;
            const d = self.deliveries.pop().?;
            const dst = self.endpointPtr(d.dst_fd) orelse continue;
            if (dst.state == .closed) continue;
            switch (d.kind) {
                .bytes => {
                    std.debug.assert(dst.inflight_bytes >= d.len);
                    dst.inflight_bytes -= d.len;
                    const start: usize = d.offset;
                    const end: usize = start + d.len;
                    std.debug.assert(end <= self.slab.items.len);
                    dst.recv_buf.appendSlice(self.gpa, self.slab.items[start..end]) catch return error.SystemResources;
                },
                .eof => dst.recv_eof = true,
                .reset => dst.recv_reset = true,
            }
        }
        if (self.deliveries.len() == 0) {
            self.slab.clearRetainingCapacity();
        }
    }

    fn enqueueDelivery(self: *SimTransport, dst_fd: sys.fd_t, payload: []const u8, kind: DeliveryKind) sys.Error!void {
        const delay_us = self.rng.sampleDelayUs(self.profile.ipc_delay_us_mean, self.profile.ipc_spike_ppm);
        var due_ns = self.clock.now_ns + delay_us * std.time.ns_per_us;
        if (self.endpointPtr(dst_fd)) |dst| {
            // Preserve strict FIFO ordering on stream sockets/pipes.
            if (due_ns < dst.last_delivery_ns) due_ns = dst.last_delivery_ns;
            dst.last_delivery_ns = due_ns;
        }
        const offset: u32 = @intCast(self.slab.items.len);
        if (payload.len > 0) {
            self.slab.appendSlice(self.gpa, payload) catch return error.SystemResources;
        }
        const seq = self.next_seq;
        self.next_seq += 1;
        self.deliveries.push(self.gpa, .{
            .due_ns = due_ns,
            .seq = seq,
            .dst_fd = dst_fd,
            .len = @intCast(payload.len),
            .offset = offset,
            .kind = kind,
        }) catch return error.SystemResources;
    }

    /// Extracts an AF_UNIX sun_path from a POSIX sockaddr for virke.sys hook routing.
    pub fn unixPathFromSockaddr(addr: *const sys.sockaddr, len: sys.socklen_t) sys.Error![]const u8 {
        if (len < 3) return error.InvalidArgument;
        const raw: [*]const u8 = @ptrCast(addr);
        const family: u16 = std.mem.readInt(u16, raw[0..2], .little);
        if (family != std.os.linux.AF.UNIX) return error.AddressFamilyNotSupported;
        const path_bytes = raw[2..@intCast(len)];
        const end = std.mem.indexOfScalar(u8, path_bytes, 0) orelse path_bytes.len;
        if (end == 0) return error.InvalidArgument;
        return path_bytes[0..end];
    }
};

// Binary .vsim format (little-endian, zero-copy mmap-able)

pub const trace_flag_shrunk: u16 = 1 << 0;
pub const trace_flag_determinism_verified: u16 = 1 << 1;

pub const event_flag_fault_injected: u8 = 1 << 0;
pub const event_flag_reach_hit: u8 = 1 << 1;
pub const event_flag_invariant_fail: u8 = 1 << 2;

/// Header: 32 bytes
pub const TraceHeader = extern struct {
    magic: [4]u8 = "VSIM".*,
    version: u16 = 1,
    flags: u16 = 0, // bit 0: shrunk, bit 1: determinism_verified
    root_seed: u64 = 0,
    git_rev_prefix: [8]u8 = @splat(0), // first 8 raw bytes of checkouts.lock super-rev
    final_state_hash: u64 = 0, // rolling xxHash64 across all ticks

    comptime {
        std.debug.assert(@sizeOf(TraceHeader) == 32);
    }
};

/// Event record: 16 bytes fixed
pub const TraceEvent = extern struct {
    delta_us: u32, // microseconds since previous event (caps at ~71m; 0xFFFFFFFF = ext)
    seq: u32, // monotonic event index
    actor_id: u16, // 0=kernel, 1=roder, 2=segel, 3=varv, 4=host, 5=sqlite, 6=llm, ...
    kind: u8, // key_in, wl_commit, ipc_send, fault_eagain, sigkill, fsync_drop, ...
    flags: u8, // bit 0: fault_injected, bit 1: reach_hit, bit 2: invariant_fail
    arg0: u16, // fd / keycode / worker_id / http_status
    arg1: u16, // byte_len / payload_idx / errno

    comptime {
        std.debug.assert(@sizeOf(TraceEvent) == 16);
    }
};

/// Fixed-capacity ring buffer of 16-byte TraceEvent records, flushed only on failure.
pub const TraceRing = struct {
    pub const default_capacity: usize = 65_536; // 1 MB ring

    buf: []TraceEvent,
    head: usize = 0,
    count: usize = 0,
    total_recorded: u64 = 0,
    last_ns: u64 = 0,

    pub fn init(gpa: std.mem.Allocator, capacity: usize) !TraceRing {
        std.debug.assert(capacity > 0);
        return .{ .buf = try gpa.alloc(TraceEvent, capacity) };
    }

    pub fn deinit(self: *TraceRing, gpa: std.mem.Allocator) void {
        gpa.free(self.buf);
        self.buf = &.{};
        self.head = 0;
        self.count = 0;
    }

    pub fn record(self: *TraceRing, now_ns: u64, actor_id: u16, kind: u8, flags: u8, arg0: u16, arg1: u16) TraceEvent {
        std.debug.assert(self.buf.len > 0);
        std.debug.assert(now_ns >= self.last_ns);
        const delta_ns = now_ns - self.last_ns;
        self.last_ns = now_ns;
        const delta_us_u64 = delta_ns / std.time.ns_per_us;
        const delta_us: u32 = if (delta_us_u64 >= std.math.maxInt(u32)) std.math.maxInt(u32) else @intCast(delta_us_u64);
        const ev: TraceEvent = .{
            .delta_us = delta_us,
            .seq = @truncate(self.total_recorded),
            .actor_id = actor_id,
            .kind = kind,
            .flags = flags,
            .arg0 = arg0,
            .arg1 = arg1,
        };
        const slot = (self.head + self.count) % self.buf.len;
        self.buf[slot] = ev;
        if (self.count < self.buf.len) {
            self.count += 1;
        } else {
            self.head = (self.head + 1) % self.buf.len;
        }
        self.total_recorded += 1;
        return ev;
    }

    pub fn get(self: *const TraceRing, i: usize) TraceEvent {
        std.debug.assert(i < self.count);
        return self.buf[(self.head + i) % self.buf.len];
    }

    /// Serializes header + ordered events into a contiguous little-endian .vsim buffer.
    pub fn serialize(self: *const TraceRing, gpa: std.mem.Allocator, header: TraceHeader) ![]u8 {
        std.debug.assert(std.mem.eql(u8, &header.magic, "VSIM"));
        const total = @sizeOf(TraceHeader) + self.count * @sizeOf(TraceEvent);
        const out = try gpa.alloc(u8, total);
        @memcpy(out[0..@sizeOf(TraceHeader)], std.mem.asBytes(&header));
        var off: usize = @sizeOf(TraceHeader);
        for (0..self.count) |i| {
            const ev = self.get(i);
            @memcpy(out[off .. off + @sizeOf(TraceEvent)], std.mem.asBytes(&ev));
            off += @sizeOf(TraceEvent);
        }
        std.debug.assert(off == total);
        return out;
    }

    pub const ParsedTrace = struct {
        header: TraceHeader,
        events: []const TraceEvent,
    };

    pub const ParseError = error{ TooShort, BadMagic, UnsupportedVersion, MisalignedLength };

    pub fn deserialize(bytes: []const u8) ParseError!ParsedTrace {
        if (bytes.len < @sizeOf(TraceHeader)) return error.TooShort;
        const header = std.mem.bytesToValue(TraceHeader, bytes[0..@sizeOf(TraceHeader)]);
        if (!std.mem.eql(u8, &header.magic, "VSIM")) return error.BadMagic;
        if (header.version != 1) return error.UnsupportedVersion;
        const body = bytes[@sizeOf(TraceHeader)..];
        if (body.len % @sizeOf(TraceEvent) != 0) return error.MisalignedLength;
        const aligned_body: []align(@alignOf(TraceEvent)) const u8 = @alignCast(body);
        return .{
            .header = header,
            .events = std.mem.bytesAsSlice(TraceEvent, aligned_body),
        };
    }

    pub fn formatHuman(self: *const TraceRing, w: *std.Io.Writer) std.Io.Writer.Error!void {
        var t_us: u64 = 0;
        for (0..self.count) |i| {
            const ev = self.get(i);
            t_us += ev.delta_us;
            try w.print("#{d} +{d}us (t={d}us) actor={d} kind={d} flags=0x{x:0>2} arg0={d} arg1={d}\n", .{
                ev.seq, ev.delta_us, t_us, ev.actor_id, ev.kind, ev.flags, ev.arg0, ev.arg1,
            });
        }
    }
};

/// Rolling xxHash64 digest + periodic checkpoints for double-run divergence bisection.
pub const Checkpoint = struct {
    seq: u64,
    hash: u64,
};

pub const StateHasher = struct {
    hasher: std.hash.XxHash64,
    ticks: u64 = 0,
    checkpoints: std.ArrayList(Checkpoint) = .empty,

    pub fn init(seed: u64) StateHasher {
        return .{ .hasher = std.hash.XxHash64.init(seed) };
    }

    pub fn deinit(self: *StateHasher, gpa: std.mem.Allocator) void {
        self.checkpoints.deinit(gpa);
    }

    pub fn updateBytes(self: *StateHasher, bytes: []const u8) void {
        self.hasher.update(bytes);
    }

    pub fn updateU64(self: *StateHasher, v: u64) void {
        var le: [8]u8 = undefined;
        std.mem.writeInt(u64, &le, v, .little);
        self.hasher.update(&le);
    }

    pub fn updateEvent(self: *StateHasher, now_ns: u64, ev: TraceEvent) void {
        self.updateU64(now_ns);
        self.hasher.update(std.mem.asBytes(&ev));
        self.ticks += 1;
    }

    pub fn digest(self: *const StateHasher) u64 {
        var copy = self.hasher;
        return copy.final();
    }

    pub fn recordCheckpoint(self: *StateHasher, gpa: std.mem.Allocator, seq: u64) !void {
        try self.checkpoints.append(gpa, .{ .seq = seq, .hash = self.digest() });
    }
};

/// Mandatory "sometimes" reach coverage tracker.
pub const ReachTracker = struct {
    counts: std.StringHashMapUnmanaged(u64) = .empty,

    pub fn deinit(self: *ReachTracker, gpa: std.mem.Allocator) void {
        self.counts.deinit(gpa);
    }

    pub fn hit(self: *ReachTracker, gpa: std.mem.Allocator, tag: []const u8) !void {
        std.debug.assert(tag.len > 0);
        const gop = try self.counts.getOrPut(gpa, tag);
        if (!gop.found_existing) {
            gop.value_ptr.* = 1;
        } else {
            gop.value_ptr.* += 1;
        }
    }

    pub fn count(self: *const ReachTracker, tag: []const u8) u64 {
        return self.counts.get(tag) orelse 0;
    }

    pub fn assertAllReached(self: *const ReachTracker, required: []const []const u8) error{ReachAssertionFailed}!void {
        for (required) |tag| {
            if (self.count(tag) == 0) return error.ReachAssertionFailed;
        }
    }
};

/// Deterministic allocator wrapper for DST:
/// - Wraps virke.alloc.Tracking for budget OOM injection and freeze(.panic/.fail)
/// - Poisons newly allocated slabs with 0xAA and freed slabs with 0x55
/// - When `pad_allocs` is true (Run B of verifyDeterminism), perturbs every
///   allocation's address with a deterministic 16..240B prefix offset from an
///   isolated PRNG stream without distorting user-visible budget/live accounting.
pub const SimAllocator = struct {
    const Backing = struct {
        base: [*]u8,
        total_len: usize,
        pad: usize,
        alignment: std.mem.Alignment,
    };

    backing: std.mem.Allocator,
    tracking: alloc.Tracking,
    poison: bool = true,
    pad_allocs: bool = false,
    pad_rng: RngTree,
    padded: std.AutoHashMapUnmanaged(usize, Backing) = .empty,

    pub const alloc_poison_byte: u8 = 0xAA;
    pub const free_poison_byte: u8 = 0x55;

    pub fn init(backing: std.mem.Allocator, seed: u64, opts: struct {
        poison: bool = true,
        pad_allocs: bool = false,
        budget: ?u64 = null,
    }) SimAllocator {
        var tracking = alloc.Tracking.init(backing);
        tracking.budget = opts.budget;
        return .{
            .backing = backing,
            .tracking = tracking,
            .poison = opts.poison,
            .pad_allocs = opts.pad_allocs,
            .pad_rng = RngTree.init(seed).fork("sim-alloc-pad"),
        };
    }

    pub fn deinit(self: *SimAllocator) void {
        // Every padded allocation must have been freed before deinit.
        std.debug.assert(self.padded.count() == 0);
        self.padded.deinit(self.backing);
    }

    pub fn allocator(self: *SimAllocator) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &vtable };
    }

    pub fn snapshot(self: *SimAllocator) alloc.Stats {
        return self.tracking.snapshot();
    }

    const vtable: std.mem.Allocator.VTable = .{
        .alloc = simAlloc,
        .resize = simResize,
        .remap = simRemap,
        .free = simFree,
    };

    fn alignedPad(self: *SimAllocator, alignment: std.mem.Alignment) usize {
        const align_bytes = alignment.toByteUnits();
        const raw: usize = @intCast(self.pad_rng.range(16, 241));
        const padded = std.mem.alignForward(usize, raw, align_bytes);
        std.debug.assert(padded >= 16 and padded % align_bytes == 0);
        return padded;
    }

    fn simAlloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self: *SimAllocator = @ptrCast(@alignCast(ctx));
        if (!self.pad_allocs) {
            const p = self.tracking.allocator().rawAlloc(len, alignment, ra) orelse return null;
            if (self.poison and len > 0) @memset(p[0..len], alloc_poison_byte);
            return p;
        }
        // Check user-visible budget/freeze via tracking on a 0-overhead gate:
        // allocate user len through tracking? No: check budget/freeze identically
        // without double-allocating by reserving in tracking stats via a small check.
        const snap = self.tracking.snapshot();
        switch (self.tracking.frozen) {
            .open => {},
            .fail => {
                self.tracking.stats.failed += 1;
                return null;
            },
            .panic => std.debug.panic("allocation of {d} bytes after freeze", .{len}),
        }
        if (self.tracking.budget) |b| if (snap.live + len > b) {
            self.tracking.stats.failed += 1;
            return null;
        };

        const pad = self.alignedPad(alignment);
        const total = pad + len;
        const base = self.backing.rawAlloc(total, alignment, ra) orelse {
            self.tracking.stats.failed += 1;
            return null;
        };
        const user_ptr = base + pad;
        self.padded.put(self.backing, @intFromPtr(user_ptr), .{
            .base = base,
            .total_len = total,
            .pad = pad,
            .alignment = alignment,
        }) catch {
            self.backing.rawFree(base[0..total], alignment, ra);
            self.tracking.stats.failed += 1;
            return null;
        };
        self.tracking.stats.allocs += 1;
        self.tracking.stats.bytes += len;
        self.tracking.stats.live += len;
        self.tracking.stats.peak = @max(self.tracking.stats.peak, self.tracking.stats.live);
        self.tracking.stats.histogram[alloc.bucket(len)] += 1;
        if (self.poison) {
            @memset(base[0..total], alloc_poison_byte);
        }
        return user_ptr;
    }

    fn simResize(ctx: *anyopaque, mem: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) bool {
        const self: *SimAllocator = @ptrCast(@alignCast(ctx));
        if (self.pad_allocs) {
            // Returning false forces callers to remap/move, maximizing address perturbation.
            return false;
        }
        const old_len = mem.len;
        if (!self.tracking.allocator().rawResize(mem, alignment, new_len, ra)) return false;
        if (self.poison and new_len > old_len) {
            @memset(mem.ptr[old_len..new_len], alloc_poison_byte);
        }
        return true;
    }

    fn simRemap(ctx: *anyopaque, mem: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) ?[*]u8 {
        const self: *SimAllocator = @ptrCast(@alignCast(ctx));
        if (!self.pad_allocs) {
            const old_len = mem.len;
            const p = self.tracking.allocator().rawRemap(mem, alignment, new_len, ra) orelse return null;
            if (self.poison and new_len > old_len) {
                @memset(p[old_len..new_len], alloc_poison_byte);
            }
            return p;
        }
        const new_ptr = simAlloc(ctx, new_len, alignment, ra) orelse return null;
        const copy_len = @min(mem.len, new_len);
        if (copy_len > 0) @memcpy(new_ptr[0..copy_len], mem[0..copy_len]);
        simFree(ctx, mem, alignment, ra);
        return new_ptr;
    }

    fn simFree(ctx: *anyopaque, mem: []u8, alignment: std.mem.Alignment, ra: usize) void {
        const self: *SimAllocator = @ptrCast(@alignCast(ctx));
        if (!self.pad_allocs) {
            if (self.poison and mem.len > 0) @memset(mem, free_poison_byte);
            self.tracking.allocator().rawFree(mem, alignment, ra);
            return;
        }
        const kv = self.padded.fetchRemove(@intFromPtr(mem.ptr)) orelse unreachable;
        const b = kv.value;
        std.debug.assert(b.total_len == b.pad + mem.len);
        if (self.poison and b.total_len > 0) @memset(b.base[0..b.total_len], free_poison_byte);
        self.backing.rawFree(b.base[0..b.total_len], b.alignment, ra);
        self.tracking.stats.frees += 1;
        std.debug.assert(self.tracking.stats.live >= mem.len);
        self.tracking.stats.live -= mem.len;
    }
};

/// Unified single-process deterministic simulation kernel.
pub const KernelOptions = struct {
    root_seed: u64,
    profile: FaultProfile = FaultProfile.defaultProfile(),
    trace_capacity: usize = TraceRing.default_capacity,
    pad_allocs: bool = false,
    poison_allocs: bool = true,
    fault_mask: ?*const FaultMask = null,
};

pub const SimKernel = struct {
    backing_gpa: std.mem.Allocator,
    root_seed: u64,
    clock: SimClock = .{},
    rng: RngTree,
    profile: FaultProfile,
    scheduler: Scheduler = .{},
    transport: SimTransport = undefined,
    trace: TraceRing,
    hasher: StateHasher,
    reach: ReachTracker = .{},
    sim_alloc: SimAllocator,
    fault_mask: ?*const FaultMask = null,
    fault_seq: u64 = 0,
    prev_hooks: if (enabled) ?*const sys.SimHooks else void = if (enabled) null else {},
    hooks: if (enabled) sys.SimHooks else void = undefined,
    bound: bool = false,

    pub fn init(backing_gpa: std.mem.Allocator, opts: KernelOptions) !*SimKernel {
        opts.profile.validate();
        const self = try backing_gpa.create(SimKernel);
        errdefer backing_gpa.destroy(self);

        const root_rng = RngTree.init(opts.root_seed);
        self.* = .{
            .backing_gpa = backing_gpa,
            .root_seed = opts.root_seed,
            .clock = .{},
            .rng = root_rng,
            .profile = opts.profile,
            .scheduler = .{},
            .trace = try TraceRing.init(backing_gpa, opts.trace_capacity),
            .hasher = StateHasher.init(opts.root_seed),
            .reach = .{},
            .sim_alloc = SimAllocator.init(backing_gpa, opts.root_seed, .{
                .poison = opts.poison_allocs,
                .pad_allocs = opts.pad_allocs,
                .budget = opts.profile.oom_budget_bytes,
            }),
            .fault_mask = opts.fault_mask,
            .fault_seq = 0,
        };
        self.transport = SimTransport.init(
            backing_gpa,
            &self.clock,
            root_rng.fork("transport"),
            &self.profile,
            &self.fault_seq,
        );
        self.transport.fault_mask = opts.fault_mask;
        return self;
    }

    pub fn deinit(self: *SimKernel) void {
        if (self.bound) self.unbind();
        self.transport.deinit();
        self.scheduler.deinit(self.backing_gpa);
        self.trace.deinit(self.backing_gpa);
        self.hasher.deinit(self.backing_gpa);
        self.reach.deinit(self.backing_gpa);
        self.sim_alloc.deinit();
        self.backing_gpa.destroy(self);
    }

    pub fn allocator(self: *SimKernel) std.mem.Allocator {
        return self.sim_alloc.allocator();
    }

    pub fn forkRng(self: *const SimKernel, domain: []const u8) RngTree {
        return self.rng.fork(domain);
    }

    pub fn shouldInjectFault(self: *SimKernel, ppm: u32, domain_rng: *RngTree) bool {
        const idx = self.fault_seq;
        self.fault_seq += 1;
        if (self.fault_mask) |m| {
            if (!m.isEnabled(@intCast(idx))) return false;
        }
        return domain_rng.chance(ppm);
    }

    pub fn recordEvent(self: *SimKernel, actor_id: u16, kind: u8, flags: u8, arg0: u16, arg1: u16) TraceEvent {
        const ev = self.trace.record(self.clock.now_ns, actor_id, kind, flags, arg0, arg1);
        self.hasher.updateEvent(self.clock.now_ns, ev);
        return ev;
    }

    pub fn updateHash(self: *SimKernel, bytes: []const u8) void {
        self.hasher.updateBytes(bytes);
    }

    pub fn checkpoint(self: *SimKernel, seq: u64) !void {
        try self.hasher.recordCheckpoint(self.backing_gpa, seq);
    }

    pub fn stateHash(self: *const SimKernel) u64 {
        return self.hasher.digest();
    }

    pub fn hitReach(self: *SimKernel, tag: []const u8) !void {
        try self.reach.hit(self.backing_gpa, tag);
    }

    /// Advances virtual time to the earliest pending scheduler event or transport
    /// delivery, delivering due transport packets and popping/dispatching one event.
    /// Returns false when both queues are empty.
    pub fn step(self: *SimKernel) !bool {
        const next_sched = self.scheduler.peekDueNs();
        const next_net = self.transport.nextDeliveryNs();
        const target_ns = switch (next_sched != null) {
            true => if (next_net) |n| @min(next_sched.?, n) else next_sched.?,
            false => next_net orelse return false,
        };
        if (target_ns > self.clock.now_ns) {
            self.clock.advanceTo(target_ns);
        }
        try self.transport.deliverDue(self.clock.now_ns);
        if (self.scheduler.peekDueNs()) |due| {
            if (due <= self.clock.now_ns) {
                const ev = self.scheduler.pop().?;
                _ = self.recordEvent(ev.actor_id, ev.kind, 0, ev.arg0, ev.arg1);
                if (ev.callback) |cb| {
                    try cb(ev.ctx.?, ev);
                }
            }
        }
        return true;
    }

    /// Binds this SimKernel as the active thread-local virke.sys backend when
    /// compiled with -Dsim=true. No-op when -Dsim=false.
    pub fn bind(self: *SimKernel) void {
        if (comptime !enabled) return;
        std.debug.assert(!self.bound);
        self.hooks = .{
            .ctx = self,
            .monotonicNs = hookMonotonicNs,
            .nanoTimestamp = hookNanoTimestamp,
            .sleep = hookSleep,
            .close = hookClose,
            .read = hookRead,
            .write = hookWrite,
            .send = hookSend,
            .socket = hookSocket,
            .connect = hookConnect,
            .bind = hookBind,
            .listen = hookListen,
            .accept = hookAccept,
            .shutdown = hookShutdown,
            .pipe2 = hookPipe2,
            .poll = hookPoll,
        };
        self.prev_hooks = sys.bindSimHooks(&self.hooks);
        self.bound = true;
    }

    pub fn unbind(self: *SimKernel) void {
        if (comptime !enabled) return;
        std.debug.assert(self.bound);
        _ = sys.bindSimHooks(self.prev_hooks);
        self.prev_hooks = null;
        self.bound = false;
    }

    fn fromCtx(ctx: *anyopaque) *SimKernel {
        return @ptrCast(@alignCast(ctx));
    }

    fn hookMonotonicNs(ctx: *anyopaque) u64 {
        return fromCtx(ctx).clock.monotonicNs();
    }

    fn hookNanoTimestamp(ctx: *anyopaque) i128 {
        return fromCtx(ctx).clock.nanoTimestamp();
    }

    fn hookSleep(ctx: *anyopaque, ns: u64) void {
        const self = fromCtx(ctx);
        self.clock.advanceBy(ns);
        self.transport.deliverDue(self.clock.now_ns) catch {};
    }

    fn hookClose(ctx: *anyopaque, fd: sys.fd_t) bool {
        if (!SimTransport.isSimFd(fd)) return false;
        fromCtx(ctx).transport.close(fd);
        return true;
    }

    fn hookRead(ctx: *anyopaque, fd: sys.fd_t, out: []u8) ?(sys.Error!usize) {
        if (!SimTransport.isSimFd(fd)) return null;
        return fromCtx(ctx).transport.recv(fd, out);
    }

    /// Simulated fds only (a mixed set goes to the real poll); never waits,
    /// since virtual time moves only when the harness steps it.
    fn hookPoll(ctx: *anyopaque, fds: []std.posix.pollfd, timeout_ms: i32) ?(sys.Error!usize) {
        _ = timeout_ms;
        for (fds) |f| if (!SimTransport.isSimFd(f.fd)) return null;
        const self = fromCtx(ctx);
        self.transport.deliverDue(self.clock.now_ns) catch |e| return e;
        var n: usize = 0;
        for (fds) |*f| {
            f.revents = self.transport.pollEvents(f.fd, f.events);
            if (f.revents != 0) n += 1;
        }
        return n;
    }

    fn hookWrite(ctx: *anyopaque, fd: sys.fd_t, bytes: []const u8) ?(sys.Error!usize) {
        if (!SimTransport.isSimFd(fd)) return null;
        return fromCtx(ctx).transport.send(fd, bytes);
    }

    fn hookSend(ctx: *anyopaque, fd: sys.fd_t, bytes: []const u8) ?(sys.Error!usize) {
        if (!SimTransport.isSimFd(fd)) return null;
        return fromCtx(ctx).transport.send(fd, bytes);
    }

    fn hookSocket(ctx: *anyopaque, domain: u32, stype: u32, protocol: u32) sys.Error!sys.socket_t {
        _ = protocol;
        const self = fromCtx(ctx);
        return self.transport.socket(self.transport.active_actor, domain, stype);
    }

    fn hookConnect(ctx: *anyopaque, sock: sys.socket_t, addr: *const sys.sockaddr, len: sys.socklen_t) ?(sys.Error!void) {
        if (!SimTransport.isSimFd(sock)) return null;
        const path = SimTransport.unixPathFromSockaddr(addr, len) catch |e| return e;
        return fromCtx(ctx).transport.connectPath(sock, path);
    }

    fn hookBind(ctx: *anyopaque, sock: sys.socket_t, addr: *const sys.sockaddr, len: sys.socklen_t) ?(sys.Error!void) {
        if (!SimTransport.isSimFd(sock)) return null;
        const path = SimTransport.unixPathFromSockaddr(addr, len) catch |e| return e;
        return fromCtx(ctx).transport.bindPath(sock, path);
    }

    fn hookListen(ctx: *anyopaque, sock: sys.socket_t, backlog: u31) ?(sys.Error!void) {
        if (!SimTransport.isSimFd(sock)) return null;
        return fromCtx(ctx).transport.listen(sock, backlog);
    }

    fn hookAccept(ctx: *anyopaque, sock: sys.socket_t, addr: ?*sys.sockaddr, addr_size: ?*sys.socklen_t, flags: u32) ?(sys.Error!sys.socket_t) {
        _ = addr;
        _ = addr_size;
        if (!SimTransport.isSimFd(sock)) return null;
        const nonblocking = (flags & std.os.linux.SOCK.NONBLOCK) != 0;
        return fromCtx(ctx).transport.accept(sock, nonblocking);
    }

    fn hookShutdown(ctx: *anyopaque, sock: sys.socket_t, how: sys.ShutdownHow) ?(sys.Error!void) {
        if (!SimTransport.isSimFd(sock)) return null;
        return fromCtx(ctx).transport.shutdown(sock, how);
    }

    fn hookPipe2(ctx: *anyopaque, flags: sys.O) sys.Error![2]sys.fd_t {
        const self = fromCtx(ctx);
        return self.transport.pipe(self.transport.active_actor, flags.NONBLOCK);
    }
};

// Double-run determinism verification & divergence bisection

pub const RunOptions = struct {
    pad_allocs: bool = false,
    fault_mask: ?*const FaultMask = null,
    record_checkpoints: bool = true,
};

pub const RunSummary = struct {
    final_state_hash: u64,
    event_count: u64,
    checkpoints: []Checkpoint = &.{},

    pub fn deinit(self: *RunSummary, gpa: std.mem.Allocator) void {
        if (self.checkpoints.len > 0) gpa.free(self.checkpoints);
        self.checkpoints = &.{};
    }
};

pub const DeterminismReport = struct {
    divergent_seq: u64,
    hash_a: u64,
    hash_b: u64,
    events_a: u64,
    events_b: u64,
};

/// Finds the first checkpoint sequence number where two runs diverged.
pub fn bisectFirstDivergentTick(a: []const Checkpoint, b: []const Checkpoint) u64 {
    const shared = @min(a.len, b.len);
    if (shared == 0) return 0;
    // Binary search for the earliest index where seq or hash differs.
    var lo: usize = 0;
    var hi: usize = shared;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        if (a[mid].seq == b[mid].seq and a[mid].hash == b[mid].hash) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if (lo < shared) return @min(a[lo].seq, b[lo].seq);
    if (a.len > shared) return a[shared].seq;
    if (b.len > shared) return b[shared].seq;
    return a[shared - 1].seq;
}

/// Runs a simulation twice with the same seed and FaultProfile:
/// - Run A: normal allocator layout
/// - Run B: pad_allocs=true (random 16..240B offsets per allocation)
/// Returns error.DeterminismViolation if final hash or event count differs,
/// populating `report` with the first divergent checkpoint sequence.
pub fn verifyDeterminism(
    gpa: std.mem.Allocator,
    seed: u64,
    profile: FaultProfile,
    max_steps: u32,
    run_once: *const fn (std.mem.Allocator, u64, FaultProfile, u32, RunOptions) anyerror!RunSummary,
    report: ?*DeterminismReport,
) !void {
    var a = try run_once(gpa, seed, profile, max_steps, .{ .pad_allocs = false, .record_checkpoints = true });
    defer a.deinit(gpa);
    var b = try run_once(gpa, seed, profile, max_steps, .{ .pad_allocs = true, .record_checkpoints = true });
    defer b.deinit(gpa);

    if (a.final_state_hash != b.final_state_hash or a.event_count != b.event_count) {
        if (report) |r| {
            r.* = .{
                .divergent_seq = bisectFirstDivergentTick(a.checkpoints, b.checkpoints),
                .hash_a = a.final_state_hash,
                .hash_b = b.final_state_hash,
                .events_a = a.event_count,
                .events_b = b.event_count,
            };
        }
        return error.DeterminismViolation;
    }
}

/// Zeller's ddmin delta-debugging shrinker over a FaultMask bitset.
/// Given `bit_count` active stimulus/fault indices where all-enabled reproduces
/// the target failure, returns a minimized FaultMask that still reproduces it.
pub fn ddminShrink(
    gpa: std.mem.Allocator,
    bit_count: usize,
    max_attempts: usize,
    ctx: *anyopaque,
    reproduces: *const fn (*anyopaque, *const FaultMask) anyerror!bool,
) !FaultMask {
    std.debug.assert(max_attempts > 0);
    var active: std.ArrayList(usize) = .empty;
    defer active.deinit(gpa);
    try active.ensureTotalCapacity(gpa, bit_count);
    for (0..bit_count) |i| active.appendAssumeCapacity(i);

    var mask = try FaultMask.initAllEnabled(gpa, bit_count);
    errdefer mask.deinit(gpa);

    if (bit_count <= 1) return mask;

    var chunk_size: usize = bit_count / 2;
    var attempts: usize = 0;

    while (active.items.len >= 2 and chunk_size >= 1 and attempts < max_attempts) {
        var drops: usize = 0;
        var zoomed = false;

        // Fast binary zoom-in when splitting into 2 halves.
        if (chunk_size * 2 >= active.items.len) {
            const cur_len = active.items.len;
            const mid = cur_len / 2;
            // Try first half.
            @memset(mask.bits, 0);
            for (active.items[0..mid]) |idx| mask.set(idx, true);
            attempts += 1;
            if (try reproduces(ctx, &mask)) {
                active.items.len = mid;
                chunk_size = active.items.len / 2;
                zoomed = true;
            } else if (attempts < max_attempts) {
                // Try second half.
                @memset(mask.bits, 0);
                for (active.items[mid..cur_len]) |idx| mask.set(idx, true);
                attempts += 1;
                if (try reproduces(ctx, &mask)) {
                    const tail = cur_len - mid;
                    std.mem.copyForwards(usize, active.items[0..tail], active.items[mid..cur_len]);
                    active.items.len = tail;
                    chunk_size = active.items.len / 2;
                    zoomed = true;
                }
            }
            if (zoomed) continue;
            chunk_size /= 2;
            continue;
        }

        // Batch complement sweep: test dropping each chunk of size `chunk_size`.
        var start: usize = 0;
        while (start < active.items.len and active.items.len >= 2 and attempts < max_attempts) {
            const len_now = active.items.len;
            const end = @min(len_now, start + chunk_size);
            @memset(mask.bits, 0);
            for (active.items[0..start]) |idx| mask.set(idx, true);
            for (active.items[end..len_now]) |idx| mask.set(idx, true);
            attempts += 1;
            if (try reproduces(ctx, &mask)) {
                const tail = len_now - end;
                std.mem.copyForwards(usize, active.items[start .. start + tail], active.items[end..len_now]);
                active.items.len = start + tail;
                drops += 1;
            } else {
                start = end;
            }
        }

        if (chunk_size == 1) {
            if (drops == 0) break;
        } else {
            chunk_size /= 2;
        }
    }

    // Reconstruct final minimal mask from `active`.
    @memset(mask.bits, 0);
    for (active.items) |idx| mask.set(idx, true);
    return mask;
}
