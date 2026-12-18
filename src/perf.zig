//! Hardware counters and core pinning for measurements on Linux.
//!
//! On a big.LITTLE machine such as the M1 (Icestorm E-cores 0-3, Firestorm
//! P-cores 4-7) each cluster has its own PMU, and a counter opened on one
//! counts only while the task runs on that cluster's cores. `pinFast` moves
//! the calling thread onto the fastest cores (highest cpu_capacity) and
//! `Counters.open` opens the events on the PMU those cores share, so cycles
//! and instructions are the P-core's. On a machine with one PMU both fall
//! back to the generic hardware events.
//!
//! Counts are user space only (exclude_kernel), which a perf_event_paranoid
//! of 2, the default, allows without root.
const std = @import("std");
const linux = std.os.linux;

pub const Event = enum {
    cycles,
    instructions,
    branches,
    branch_misses,

    fn hw(e: Event) u64 {
        const HW = linux.PERF.COUNT.HW;
        return @backingInt(switch (e) {
            .cycles => HW.CPU_CYCLES,
            .instructions => HW.INSTRUCTIONS,
            .branches => HW.BRANCH_INSTRUCTIONS,
            .branch_misses => HW.BRANCH_MISSES,
        });
    }
};

pub const all_events = [_]Event{ .cycles, .instructions, .branches, .branch_misses };

/// One reading: a count per event, null where the event could not be opened.
pub const Values = struct {
    cycles: ?u64 = null,
    instructions: ?u64 = null,
    branches: ?u64 = null,
    branch_misses: ?u64 = null,

    pub fn get(v: Values, e: Event) ?u64 {
        return switch (e) {
            inline else => |t| @field(v, @tagName(t)),
        };
    }
    fn set(v: *Values, e: Event, n: u64) void {
        switch (e) {
            inline else => |t| @field(v, @tagName(t)) = n,
        }
    }
};

/// A group of counters on the calling thread. The leader is the first event
/// that opened; the others count in its group so they start and stop together.
pub const Counters = struct {
    fds: [all_events.len]linux.fd_t = @splat(-1),
    events: [all_events.len]Event = undefined,
    len: usize = 0,
    /// The PMU's name when the machine has several (apple_firestorm_pmu), else "cpu".
    pmu: Pmu = .{},

    /// Opens the events that this kernel and PMU support, skipping the rest.
    /// error.Unavailable when none opens (perf_event_paranoid 3, a container
    /// without perf_event_open, no PMU).
    pub fn open(events: []const Event) error{Unavailable}!Counters {
        var c: Counters = .{ .pmu = Pmu.forCurrentCpu() };
        for (events) |e| {
            var attr: linux.perf_event_attr = .{
                .type = .HARDWARE,
                // With several PMUs, the extended type picks one: the PMU's
                // type in the high 32 bits (PERF_PMU_TYPE_SHIFT).
                .config = (@as(u64, c.pmu.type) << 32) | e.hw(),
                .read_format = read_format,
                .flags = .{ .disabled = c.len == 0, .exclude_kernel = true, .exclude_hv = true },
            };
            const leader: linux.fd_t = if (c.len == 0) -1 else c.fds[0];
            const rc = linux.perf_event_open(&attr, 0, -1, leader, linux.PERF.FLAG.FD_CLOEXEC);
            if (linux.errno(rc) != .SUCCESS) continue;
            c.fds[c.len] = @intCast(rc);
            c.events[c.len] = e;
            c.len += 1;
        }
        if (c.len == 0) return error.Unavailable;
        return c;
    }

    pub fn close(c: *Counters) void {
        for (c.fds[0..c.len]) |fd| _ = linux.close(fd);
        c.len = 0;
    }

    pub fn start(c: *Counters) void {
        std.debug.assert(c.len > 0 and c.len <= all_events.len);
        std.debug.assert(c.fds[0] >= 0);
        _ = linux.ioctl(c.fds[0], linux.PERF.EVENT_IOC.RESET, linux.PERF.IOC_FLAG_GROUP);
        _ = linux.ioctl(c.fds[0], linux.PERF.EVENT_IOC.ENABLE, linux.PERF.IOC_FLAG_GROUP);
    }

    /// Stops the group and reads it, scaled up when the kernel multiplexed
    /// it (ran it for part of the time it was enabled).
    pub fn stop(c: *Counters) Values {
        std.debug.assert(c.len > 0 and c.fds[0] >= 0);
        _ = linux.ioctl(c.fds[0], linux.PERF.EVENT_IOC.DISABLE, linux.PERF.IOC_FLAG_GROUP);
        return c.read();
    }

    pub fn read(c: *Counters) Values {
        std.debug.assert(c.len > 0 and c.len <= all_events.len);
        // nr, time_enabled, time_running, then one value per event.
        var buf: [3 + all_events.len]u64 = undefined;
        const want = (3 + c.len) * @sizeOf(u64);
        const n = linux.read(c.fds[0], @ptrCast(&buf), want);
        var v: Values = .{};
        if (linux.errno(n) != .SUCCESS or n != want or buf[2] == 0) return v;
        const enabled = buf[1];
        const running = buf[2];
        for (c.events[0..c.len], buf[3..][0..c.len]) |e, raw| {
            const scaled = if (running >= enabled) raw else @as(u64, @intFromFloat(@as(f64, @floatFromInt(raw)) * @as(f64, @floatFromInt(enabled)) / @as(f64, @floatFromInt(running))));
            v.set(e, scaled);
        }
        return v;
    }

    // PERF_FORMAT_TOTAL_TIME_ENABLED, _RUNNING and _GROUP (linux/perf_event.h).
    const read_format: u64 = 1 | 2 | 8;
};

/// The PMU that counts on a core: on a machine with one, type 0 (the
/// generic hardware events) and name "cpu".
pub const Pmu = struct {
    type: u32 = 0,
    name_buf: [64]u8 = undefined,
    name_len: usize = 0,

    pub fn name(p: *const Pmu) []const u8 {
        return if (p.name_len == 0) "cpu" else p.name_buf[0..p.name_len];
    }

    /// The PMU whose `cpus` list holds the core this thread runs on.
    pub fn forCurrentCpu() Pmu {
        return forCpu(currentCpu() orelse return .{});
    }

    pub fn forCpu(cpu: u32) Pmu {
        var p: Pmu = .{};
        const dir_fd = openDir("/sys/bus/event_source/devices") orelse return p;
        defer _ = linux.close(dir_fd);
        var buf: [4096]u8 align(8) = undefined;
        var path: [256]u8 = undefined;
        var file: [256]u8 = undefined;
        while (true) {
            const n = linux.getdents64(dir_fd, &buf, buf.len);
            if (linux.errno(n) != .SUCCESS or n == 0) break;
            var off: usize = 0;
            while (off < n) {
                const d: *align(1) linux.dirent64 = @ptrCast(&buf[off]);
                off += d.reclen;
                const entry = std.mem.sliceTo(@as([*:0]u8, @ptrCast(&d.name)), 0);
                if (entry[0] == '.') continue;
                const cpus_path = std.fmt.bufPrint(&path, "/sys/bus/event_source/devices/{s}/cpus", .{entry}) catch continue;
                const cpus = readFile(cpus_path, &file) orelse continue;
                if (!cpuListHas(cpus, cpu)) continue;
                const type_path = std.fmt.bufPrint(&path, "/sys/bus/event_source/devices/{s}/type", .{entry}) catch continue;
                const t = readFile(type_path, &file) orelse continue;
                p.type = std.fmt.parseInt(u32, std.mem.trim(u8, t, " \n"), 10) catch continue;
                p.name_len = @min(entry.len, p.name_buf.len);
                @memcpy(p.name_buf[0..p.name_len], entry[0..p.name_len]);
                return p;
            }
        }
        return p;
    }
};

/// The core the calling thread runs on now.
pub fn currentCpu() ?u32 {
    var cpu: u32 = 0;
    const rc = linux.syscall3(.getcpu, @intFromPtr(&cpu), 0, 0);
    if (linux.errno(rc) != .SUCCESS) return null;
    return cpu;
}

/// The cores with the highest cpu_capacity: the P-cores on an M1 (4-7).
/// Every online core where the kernel reports no capacity (one kind of core).
pub fn fastCores() CpuSet {
    var set: CpuSet = .{};
    var best: u32 = 0;
    var path: [96]u8 = undefined;
    var file: [32]u8 = undefined;
    const possible = readFile("/sys/devices/system/cpu/online", &file) orelse "0";
    var last: u32 = 0;
    var it = std.mem.tokenizeAny(u8, std.mem.trim(u8, possible, " \n"), ",");
    while (it.next()) |r| {
        const dash = std.mem.indexOfScalar(u8, r, '-');
        last = @max(last, std.fmt.parseInt(u32, if (dash) |i| r[i + 1 ..] else r, 10) catch 0);
    }
    var cpu: u32 = 0;
    while (cpu <= last and cpu < CpuSet.max) : (cpu += 1) {
        const p = std.fmt.bufPrint(&path, "/sys/devices/system/cpu/cpu{d}/cpu_capacity", .{cpu}) catch continue;
        const cap = if (readFile(p, &file)) |s| std.fmt.parseInt(u32, std.mem.trim(u8, s, " \n"), 10) catch 0 else 0;
        if (cap > best) {
            best = cap;
            set = .{};
        }
        if (cap == best) set.add(cpu);
    }
    return set;
}

pub const CpuSet = struct {
    pub const max = 1024;
    bits: linux.cpu_set_t = @splat(0),

    pub fn add(s: *CpuSet, cpu: u32) void {
        std.debug.assert(cpu < max);
        const w = @bitSizeOf(usize);
        s.bits[cpu / w] |= @as(usize, 1) << @intCast(cpu % w);
    }
    pub fn has(s: CpuSet, cpu: u32) bool {
        std.debug.assert(cpu < max);
        const w = @bitSizeOf(usize);
        return s.bits[cpu / w] & (@as(usize, 1) << @intCast(cpu % w)) != 0;
    }
    pub fn first(s: CpuSet) ?u32 {
        var cpu: u32 = 0;
        while (cpu < max) : (cpu += 1) if (s.has(cpu)) return cpu;
        return null;
    }
    pub fn count(s: CpuSet) usize {
        var n: usize = 0;
        for (s.bits) |w| n += @popCount(w);
        return n;
    }
};

/// Pins the calling thread to one fast core and returns it: one core, not
/// the cluster, so the scheduler cannot move a measurement mid-run. Choose
/// it with VIRKE_PERF_CPU, else the last fast core (the one least likely to
/// hold interrupts). Null when pinning failed.
pub fn pinFast() ?u32 {
    var cpu: ?u32 = null;
    if (getenv("VIRKE_PERF_CPU")) |s| cpu = std.fmt.parseInt(u32, s, 10) catch null;
    if (cpu == null) {
        const fast = fastCores();
        var c: u32 = CpuSet.max;
        while (c > 0) {
            c -= 1;
            if (fast.has(c)) {
                cpu = c;
                break;
            }
        }
    }
    const want = cpu orelse return null;
    if (want >= CpuSet.max) return null;
    var one: CpuSet = .{};
    one.add(want);
    linux.sched_setaffinity(0, &one.bits) catch return null;
    // The move happens at the next schedule; yield so it has.
    _ = linux.sched_yield();
    return want;
}

fn getenv(key: []const u8) ?[]const u8 {
    // std.c.getenv needs libc; read /proc/self/environ instead.
    var buf: [32 * 1024]u8 = undefined;
    const env = readFile("/proc/self/environ", &buf) orelse return null;
    var it = std.mem.splitScalar(u8, env, 0);
    while (it.next()) |kv| {
        if (kv.len > key.len and std.mem.startsWith(u8, kv, key) and kv[key.len] == '=') return kv[key.len + 1 ..];
    }
    return null;
}

/// "0-3,6" holds 2 and 6, not 4.
pub fn cpuListHas(list: []const u8, cpu: u32) bool {
    var it = std.mem.tokenizeAny(u8, std.mem.trim(u8, list, " \n"), ",");
    while (it.next()) |r| {
        if (std.mem.indexOfScalar(u8, r, '-')) |i| {
            const lo = std.fmt.parseInt(u32, r[0..i], 10) catch continue;
            const hi = std.fmt.parseInt(u32, r[i + 1 ..], 10) catch continue;
            if (cpu >= lo and cpu <= hi) return true;
        } else if ((std.fmt.parseInt(u32, r, 10) catch continue) == cpu) return true;
    }
    return false;
}

fn openDir(path: [*:0]const u8) ?linux.fd_t {
    const rc = linux.open(path, .{ .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return null;
    return @intCast(rc);
}

fn readFile(path: []const u8, buf: []u8) ?[]u8 {
    var z: [256]u8 = undefined;
    if (path.len >= z.len) return null;
    @memcpy(z[0..path.len], path);
    z[path.len] = 0;
    const rc = linux.open(@ptrCast(&z), .{ .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return null;
    const fd: linux.fd_t = @intCast(rc);
    defer _ = linux.close(fd);
    var len: usize = 0;
    while (len < buf.len) {
        const n = linux.read(fd, buf[len..].ptr, buf.len - len);
        if (linux.errno(n) != .SUCCESS or n == 0) break;
        len += n;
    }
    return buf[0..len];
}
