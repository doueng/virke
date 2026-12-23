//! Tests for virke's non-blocking j313_handoff module:
//! - runtime_ctx sandbox path resolution (Client.initCtx / Server.initCtx)
//! - SOCK_NONBLOCK + default wait_ms == 0 + epoll_fd zero-syscall steady state
//! - Seeded DST over real AF_UNIX SOCK_SEQPACKET sockets, SCM_RIGHTS, and files
const std = @import("std");
const linux = std.os.linux;
const handoff = @import("j313_handoff");
const runtime_ctx = @import("runtime_ctx");

const Slot = handoff.Slot;
const Client = handoff.Client;
const Server = handoff.Server;

const page_size: usize = 16384;
const marker_off: u64 = 8192;

const FakeDaemon = struct {
    dir: [96:0]u8 = @splat(0),
    sock: [108:0]u8 = @splat(0),
    paths: [handoff.slot_count][128:0]u8 = @splat(@splat(0)),
    fds: [handoff.slot_count]i32 = @splat(-1),
    server: ?Server = null,
    generation: u64 = 0,
    grant: u32 = handoff.all_slots,
    inode_reused: usize = 0,

    fn init(self: *FakeDaemon, tag: []const u8, seed: u64) !void {
        const d = try std.fmt.bufPrintSentinel(&self.dir, "/tmp/{s}-{d}-{d}", .{ tag, linux.getpid(), seed }, 0);
        _ = linux.mkdir(d, 0o700);
        _ = try std.fmt.bufPrintSentinel(&self.sock, "{s}/maps.sock", .{d}, 0);
        for (&self.paths, 0..) |*p, i| _ = try std.fmt.bufPrintSentinel(p, "{s}/map{d}", .{ d, i }, 0);
    }

    fn up(self: *const FakeDaemon) bool {
        return self.server != null;
    }

    fn ino(path: [*:0]const u8) ?u64 {
        var st: linux.Statx = undefined;
        if (!handoff.ok(linux.statx(linux.AT.FDCWD, path, 0, .{ .INO = true }, &st))) return null;
        return st.ino;
    }

    fn startFresh(self: *FakeDaemon) void {
        for (&self.paths) |*p| {
            const old = ino(p);
            _ = linux.unlink(p);
            const rc = linux.open(p, .{ .ACCMODE = .RDWR, .CREAT = true, .EXCL = true, .CLOEXEC = true }, 0o600);
            if (!handoff.ok(rc)) @panic("create stand-in map");
            _ = linux.ftruncate(@intCast(rc), page_size);
            handoff.closeFd(@intCast(rc));
            if (old != null and old == ino(p)) self.inode_reused += 1;
        }
        self.launch();
    }

    fn startSameIdentity(self: *FakeDaemon) void {
        if (ino(&self.paths[0]) == null) return self.startFresh();
        self.launch();
    }

    fn launch(self: *FakeDaemon) void {
        self.generation += 1;
        for (&self.paths, &self.fds) |*p, *f| {
            const rc = linux.open(p, .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0);
            if (!handoff.ok(rc)) @panic("open stand-in map");
            f.* = @intCast(rc);
            const g = self.generation;
            _ = linux.pwrite(f.*, std.mem.asBytes(&g), 8, marker_off);
        }
        self.server = .{
            .generation = self.generation,
            .fds = self.fds,
            .user_uid = linux.getuid(),
            .user_grant = self.grant,
            .path = &self.sock,
        };
        self.server.?.start() catch @panic("fake daemon listen");
    }

    fn stop(self: *FakeDaemon, crash: bool) void {
        if (self.server) |*s| {
            if (crash) {
                for (&s.conns) |c| handoff.closeFd(c);
                handoff.closeFd(s.listen_fd);
            } else s.stop();
        }
        self.server = null;
        for (&self.fds) |*f| {
            handoff.closeFd(f.*);
            f.* = -1;
        }
    }

    fn pump(self: *FakeDaemon) void {
        if (self.server) |*s| s.pump();
    }

    fn markerOf(fd_: i32) u64 {
        var g: u64 = 0;
        if (linux.pread(fd_, std.mem.asBytes(&g), 8, marker_off) != 8) return 0;
        return g;
    }

    fn deinit(self: *FakeDaemon) void {
        self.stop(false);
        for (&self.paths) |*p| _ = linux.unlink(p);
        _ = linux.unlink(&self.sock);
        _ = linux.rmdir(&self.dir);
    }
};

test "runtime_ctx path resolution and non-blocking epoll steady state" {
    const t = std.testing;
    var rnd: [8]u8 = undefined;
    _ = linux.getrandom(&rnd, rnd.len, 0);
    const tag = std.mem.readInt(u64, &rnd, .little);

    var sbx_buf: [64:0]u8 = @splat(0);
    const sbx = try std.fmt.bufPrintSentinel(&sbx_buf, "/tmp/j313-sbx-{d}-{x}", .{ linux.getpid(), tag & 0xffff_ffff }, 0);
    var run_buf: [80:0]u8 = @splat(0);
    const run_dir = try std.fmt.bufPrintSentinel(&run_buf, "{s}/run", .{sbx}, 0);
    var j313_buf: [96:0]u8 = @splat(0);
    const j313_dir = try std.fmt.bufPrintSentinel(&j313_buf, "{s}/j313-sched", .{run_dir}, 0);
    var map_buf: [108:0]u8 = @splat(0);
    const map_path = try std.fmt.bufPrintSentinel(&map_buf, "{s}/map0", .{j313_dir}, 0);

    _ = linux.mkdir(sbx, 0o700);
    _ = linux.mkdir(run_dir, 0o700);
    _ = linux.mkdir(j313_dir, 0o700);
    defer {
        _ = linux.unlink(map_path);
        _ = linux.rmdir(j313_dir);
        _ = linux.rmdir(run_dir);
        _ = linux.rmdir(sbx);
    }

    const ctx = runtime_ctx.Ctx.isolatedAt(sbx);
    var pbuf: [handoff.max_socket_path]u8 = undefined;
    const sock_path = try handoff.socketPath(ctx, &pbuf);
    try t.expect(std.mem.startsWith(u8, sock_path, sbx));
    try t.expect(std.mem.endsWith(u8, sock_path, "/run/j313-sched/maps.sock"));

    const mrc = linux.open(map_path, .{ .ACCMODE = .RDWR, .CREAT = true, .TRUNC = true, .CLOEXEC = true }, 0o600);
    try t.expect(handoff.ok(mrc));
    const mfd: i32 = @intCast(mrc);
    defer handoff.closeFd(mfd);

    var sfds: [handoff.slot_count]i32 = @splat(-1);
    sfds[@backingInt(Slot.focus_map)] = mfd;
    sfds[@backingInt(Slot.policy_map)] = mfd;

    const gen = handoff.bootGeneration();
    try t.expect(gen > 0);
    var srv = try Server.initCtx(ctx, gen, sfds, linux.getuid());
    try srv.start();
    defer srv.stop();
    try t.expect(srv.fd() >= 0);

    var cli = try Client.initCtx(ctx, handoff.user_slots);
    defer cli.reset();
    // Non-blocking by default.
    try t.expectEqual(@as(i32, 0), cli.wait_ms);
    try t.expectEqual(@as(i32, -1), cli.fd());

    // First refresh connects non-blocking; server has not pumped yet, so pending.
    try t.expectEqual(Client.Event.none, cli.refresh(1_000_000_000));
    try t.expect(cli.fd() >= 0);
    try t.expect(cli.isPending());
    try t.expect(!cli.held());

    // Register cli.fd() on a real epoll_fd.
    const ep_rc = linux.epoll_create1(linux.EPOLL.CLOEXEC);
    try t.expect(handoff.ok(ep_rc));
    const ep_fd: i32 = @intCast(ep_rc);
    defer handoff.closeFd(ep_fd);

    var ev = linux.epoll_event{ .events = linux.EPOLL.IN, .data = .{ .fd = cli.fd() } };
    try t.expect(handoff.ok(linux.epoll_ctl(ep_fd, linux.EPOLL.CTL_ADD, cli.fd(), &ev)));

    // Before pump: epoll_wait(0) sees no event.
    var out_ev: [1]linux.epoll_event = undefined;
    try t.expectEqual(@as(usize, 0), linux.epoll_wait(ep_fd, &out_ev, 1, 0));

    // Server pumps -> sends Hello -> epoll_wait wakes immediately!
    srv.pump();
    try t.expectEqual(@as(usize, 1), linux.epoll_wait(ep_fd, &out_ev, 1, 100));
    try t.expectEqual(Client.Event.new_generation, cli.refresh(1_000_000_000));
    try t.expect(cli.held());
    try t.expect(!cli.isPending());
    try t.expect(cli.mapFd(.focus_map) >= 0);
    try t.expect(cli.mapFd(.policy_map) >= 0);
    try t.expectEqual(@as(i32, -1), cli.mapFd(.class_map));

    // Steady state: zero epoll wakeups while daemon stays alive.
    try t.expectEqual(@as(usize, 0), linux.epoll_wait(ep_fd, &out_ev, 1, 0));

    // Daemon stops -> epoll_wait wakes with HUP/IN -> refresh reports .lost!
    srv.stop();
    try t.expectEqual(@as(usize, 1), linux.epoll_wait(ep_fd, &out_ev, 1, 100));
    try t.expectEqual(Client.Event.lost, cli.refresh(2_000_000_000));
    try t.expect(!cli.held());
    try t.expectEqual(@as(i32, -1), cli.fd());
}

// Handoff DST over a real socket, real SCM_RIGHTS and real files.
// Promise: after every refresh a holder's fds are exactly the live daemon
// run's (never a dead run's, never half of one), a run it has not seen is
// reported once as new_generation even when the new maps reuse the old
// identity, a daemon exit is noticed at the next refresh, and a live daemon
// is reattached within one probe interval.
test "DST: non-blocking holders follow daemon respawns by generation, not by inode" {
    const t = std.testing;
    const want = Slot.focus_map.bit() | Slot.policy_map.bit();
    const root = linux.getuid() == 0;
    var reach_respawn_followed: usize = 0;
    var reach_same_identity_followed: usize = 0;
    var reach_exit_noticed: usize = 0;
    var reach_partial_refused: usize = 0;
    var reach_reattached: usize = 0;
    var seed: u64 = 0;
    while (seed < 128) : (seed += 1) {
        var prng = std.Random.DefaultPrng.init(seed);
        errdefer std.debug.print("failing seed {d}\n", .{seed});
        const r = prng.random();
        var d: FakeDaemon = .{};
        try d.init("virke-j313", seed);
        defer d.deinit();
        if (r.boolean()) d.startFresh();
        // Default wait_ms == 0 (non-blocking).
        var c = Client{ .path = &d.sock, .want = want };
        defer c.reset();
        var w: [9]u32 = undefined;
        for (&w) |*x| x.* = r.uintLessThan(u32, 6);
        w[5] += 1;
        w[7] += 1;
        if (seed % 4 == 0) {
            if (!d.up()) d.startFresh();
            for ([_]usize{ 0, 1, 2, 3, 4 }) |k| w[k] = 0;
        }
        const steps = ([_]u32{ 4, 40, 300 })[r.uintLessThan(usize, 3)];
        var now: u64 = 1_000_000_000;
        var seen_gen: u64 = 0;
        var restarted_since: enum { no, fresh, same } = .no;
        var stopped_while_held = false;
        var step: u32 = 0;
        while (step < steps) : (step += 1) {
            var pick = r.uintLessThan(u32, blk: {
                var s: u32 = 0;
                for (w) |x| s += x;
                break :blk s;
            });
            var op: usize = 0;
            while (pick >= w[op]) : (op += 1) pick -= w[op];
            switch (op) {
                0, 1, 4 => {
                    if (c.held()) stopped_while_held = true;
                    d.stop(r.boolean());
                    d.grant = if (op == 4) want & ~Slot.policy_map.bit() else handoff.all_slots;
                    if (op == 1) d.startSameIdentity() else d.startFresh();
                    restarted_since = if (op == 1) .same else .fresh;
                },
                2, 3 => {
                    if (c.held()) stopped_while_held = true;
                    d.stop(op == 2);
                },
                5 => d.pump(),
                8 => if (c.held()) {
                    c.reset();
                    c.last_probe_ns = null;
                },
                6 => now += ([_]u64{ 0, 1_000_000_000, 4_999_999_999, 5_000_000_000, 10_000_000_000 })[r.uintLessThan(usize, 5)],
                else => {
                    const ev = c.refresh(now);
                    if (c.held()) {
                        try t.expect(d.up());
                        try t.expect(c.fd() >= 0);
                        try t.expectEqual(d.generation, c.generation);
                        try t.expect(d.grant & want == want or root);
                        inline for (.{ Slot.focus_map, Slot.policy_map }) |s|
                            try t.expectEqual(d.generation, FakeDaemon.markerOf(c.mapFd(s)));
                        try t.expectEqual(@as(i32, -1), c.mapFd(.class_map));
                    } else {
                        for (c.fds) |f| try t.expectEqual(@as(i32, -1), f);
                        if (d.up()) try t.expect(c.pending or (c.last_probe_ns != null and now - c.last_probe_ns.? < c.probe_ns));
                        if (d.up() and !root and d.grant & want != want and !c.pending) reach_partial_refused += 1;
                    }
                    if (ev == .new_generation) {
                        try t.expect(c.generation > seen_gen);
                        seen_gen = c.generation;
                        switch (restarted_since) {
                            .fresh => reach_respawn_followed += 1,
                            .same => reach_same_identity_followed += 1,
                            .no => {},
                        }
                        restarted_since = .no;
                    } else if (ev == .attached) {
                        try t.expectEqual(seen_gen, c.generation);
                        reach_reattached += 1;
                    }
                    if (ev == .lost and stopped_while_held) reach_exit_noticed += 1;
                    if (ev == .lost) stopped_while_held = false;
                },
            }
        }
    }
    try t.expect(reach_respawn_followed > 0);
    try t.expect(reach_same_identity_followed > 0);
    try t.expect(reach_exit_noticed > 0);
    try t.expect(reach_reattached > 0);
    if (!root) try t.expect(reach_partial_refused > 0);
}
