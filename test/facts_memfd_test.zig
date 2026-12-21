//! The connect-time memfd ring handoff, end to end between processes:
//! forked producers attach over a real Unix socket, all under one producer
//! name (the case that lost 4691 of 12000 records to a shared ring
//! file), push past the ring's capacity while factd drains, and then close
//! or simply die. factd must see each one's records exactly once, in order,
//! on a ring no other producer touched, and nothing may outlive them: no
//! ring file in the runtime dir, no fd and no mapping left in factd.
//!
//! Seeds: VIRKE_PBT_SEED=<n> replays one; the seed in use is printed on failure.
const std = @import("std");
const facts = @import("facts");
const sys = @import("sys");
const fmt = facts.format;
const ring = facts.ring;
const wire = facts.wire;
const linux = std.os.linux;
const posix = std.posix;

fn pbtSeed() u64 {
    if (sys.getenv("VIRKE_PBT_SEED")) |s| return std.fmt.parseInt(u64, s, 0) catch 0;
    var rnd: [8]u8 = undefined;
    _ = linux.getrandom(&rnd, rnd.len, 0);
    return std.mem.readInt(u64, &rnd, .little);
}

fn pick(r: std.Random, comptime T: type, menu: []const T) T {
    return menu[r.uintLessThan(usize, menu.len)];
}

fn nowNs() i64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(i64, ts.sec) * std.time.ns_per_s + ts.nsec;
}

const MAX_PRODUCERS = 16;
/// About 3600 records fill the 256 KB ring, so the largest counts only fit
/// because factd drains while they push.
const MAX_RECS = 20_000;
const deadline_ns: i64 = 60 * std.time.ns_per_s;

const Exit = enum { close, die };

/// A forked producer. It never returns into the test runner.
fn produce(sock_path: []const u8, id: u64, n: usize, exit: Exit) noreturn {
    var a = wire.clientAttachRing(sock_path, .segel) catch linux.exit_group(2);
    const until = nowNs() + deadline_ns;
    for (0..n) |i| {
        while (!a.ring.pushInt(@intCast(i), id, "segel", "frame-draw-us", @intCast(i), .assert)) {
            if (nowNs() > until) linux.exit_group(3);
            _ = linux.sched_yield();
        }
    }
    // Dying hands the kernel the teardown factd must notice on its own.
    if (exit == .close) a.close();
    linux.exit_group(0);
}

const Peer = struct {
    p: wire.RingPeer,
    entity: u64 = 0,
    next: u64 = 0,
    mixed: usize = 0,
    out_of_order: usize = 0,

    fn onRec(self: *Peer, rec: ring.RingRecord) void {
        if (self.entity == 0) self.entity = rec.entity;
        if (rec.entity != self.entity) self.mixed += 1;
        const v: i64 = if (fmt.snabbIsFix(rec.val_raw)) fmt.snabbGetFix(rec.val_raw) else -1;
        if (v != @as(i64, @intCast(self.next))) self.out_of_order += 1;
        self.next += 1;
    }
};

fn countFds() !usize {
    var d = try std.Io.Dir.cwd().openDir(std.testing.io, "/proc/self/fd", .{ .iterate = true });
    defer d.close(std.testing.io);
    var it = d.iterate();
    var n: usize = 0;
    while (try it.next(std.testing.io)) |_| n += 1;
    return n;
}

fn countRingMaps(gpa: std.mem.Allocator) !usize {
    const maps = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, "/proc/self/maps", gpa, .limited(16 << 20));
    defer gpa.free(maps);
    return std.mem.count(u8, maps, "memfd:virke-facts-ring");
}

fn listDir(dir: []const u8, out: *[8][64]u8, lens: *[8]usize) !usize {
    var d = try std.Io.Dir.cwd().openDir(std.testing.io, dir, .{ .iterate = true });
    defer d.close(std.testing.io);
    var it = d.iterate();
    var n: usize = 0;
    while (try it.next(std.testing.io)) |e| {
        if (n == out.len) return error.TooManyFiles;
        @memcpy(out[n][0..e.name.len], e.name);
        lens[n] = e.name.len;
        n += 1;
    }
    return n;
}

test "PBT: producers of one name attached over SCM_RIGHTS each get their own memfd ring; every record drains once, in order; a closed or dead producer leaves no file, fd or mapping" {
    const seed = pbtSeed();
    errdefer std.debug.print("memfd ring PBT seed: VIRKE_PBT_SEED={d}\n", .{seed});
    var prng = std.Random.DefaultPrng.init(seed);
    const r = prng.random();
    const gpa = std.testing.allocator;

    var reach_shared_name: usize = 0;
    var reach_died: usize = 0;
    var reach_wrapped: usize = 0;

    for (0..10) |_| {
        var rnd: [8]u8 = undefined;
        _ = linux.getrandom(&rnd, rnd.len, 0);
        var dbuf: [128]u8 = undefined;
        const dir = try std.fmt.bufPrint(&dbuf, "/tmp/virke-facts-memfd-{x}", .{std.mem.readInt(u64, &rnd, .little)});
        try ring.ensureDir0700(dir);
        var sbuf: [160]u8 = undefined;
        const sock_path = try std.fmt.bufPrint(&sbuf, "{s}/factd.sock", .{dir});
        defer {
            sys.unlink(sock_path) catch {};
            var z: [129]u8 = undefined;
            @memcpy(z[0..dir.len], dir);
            z[dir.len] = 0;
            _ = linux.rmdir(@ptrCast(&z));
        }

        const fds_before = try countFds();
        const maps_before = try countRingMaps(gpa);

        const addr = try wire.makeUnixAddr(sock_path);
        const lfd = try sys.socket(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, 0);
        var lfd_open = true;
        defer if (lfd_open) sys.close(lfd);
        try sys.bind(lfd, @ptrCast(&addr), @sizeOf(posix.sockaddr.un));
        try sys.listen(lfd, MAX_PRODUCERS);

        const n_prod = pick(r, usize, &.{ 1, 2, 3, 8, MAX_PRODUCERS });
        var counts: [MAX_PRODUCERS]usize = undefined;
        var pids: [MAX_PRODUCERS]sys.pid_t = undefined;
        // Every producer forks before factd holds any ring, so none inherits
        // another's fd and keeps it alive past its own producer's exit.
        for (0..n_prod) |i| {
            counts[i] = pick(r, usize, &.{ 0, 1, 100, 3000, MAX_RECS, MAX_RECS });
            const exit: Exit = if (r.boolean()) .close else .die;
            if (exit == .die) reach_died += 1;
            if (counts[i] > 4000) reach_wrapped += 1;
            const pid = try sys.fork();
            if (pid == 0) produce(sock_path, i + 1, counts[i], exit);
            pids[i] = pid;
        }
        if (n_prod > 1) reach_shared_name += 1;

        var peers: [MAX_PRODUCERS]Peer = undefined;
        var done: [MAX_PRODUCERS]Peer = undefined;
        var n_live: usize = 0;
        var n_done: usize = 0;
        var accepted: usize = 0;
        const until = nowNs() + deadline_ns;
        while (n_done < n_prod) {
            if (nowNs() > until) return error.Timeout;
            if (accepted < n_prod) {
                var pfd = [1]linux.pollfd{.{ .fd = lfd, .events = linux.POLL.IN }};
                if (linux.poll(&pfd, 1, 0) == 1) {
                    const conn = try sys.accept(lfd, null, null, posix.SOCK.CLOEXEC);
                    const f = try wire.recvFrame(conn, gpa);
                    defer gpa.free(f.body);
                    try std.testing.expectEqual(wire.WireOp.ring_attach, f.hdr.op);
                    peers[n_live] = .{ .p = try wire.serveRingAttach(conn, f.body) };
                    n_live += 1;
                    accepted += 1;
                }
            }
            var k: usize = 0;
            while (k < n_live) {
                const pe = &peers[k];
                // Gone is read before the drain, so the drain that follows
                // sees every byte the producer wrote before it went.
                const gone = pe.p.peerGone();
                while (pe.p.ring.drain(4096, pe, Peer.onRec) > 0) {}
                if (gone) {
                    try std.testing.expectEqual(@as(u64, 0), pe.p.ring.tornBytes());
                    pe.p.close();
                    done[n_done] = pe.*;
                    n_done += 1;
                    n_live -= 1;
                    peers[k] = peers[n_live];
                } else k += 1;
            }
        }

        for (pids[0..n_prod]) |pid| {
            const w = sys.waitpid(pid, 0);
            try std.testing.expectEqual(@as(u32, 0), w.status);
        }

        // Each producer's records came on a ring of its own, whole and in order.
        var seen: [MAX_PRODUCERS + 1]bool = @splat(false);
        for (done[0..n_done]) |pe| {
            try std.testing.expectEqual(@as(usize, 0), pe.mixed);
            try std.testing.expectEqual(@as(usize, 0), pe.out_of_order);
            if (pe.entity == 0) {
                try std.testing.expectEqual(@as(u64, 0), pe.next);
                continue;
            }
            try std.testing.expect(pe.entity <= n_prod and !seen[pe.entity]);
            seen[pe.entity] = true;
            try std.testing.expectEqual(@as(u64, counts[pe.entity - 1]), pe.next);
        }
        for (0..n_prod) |i| try std.testing.expect(seen[i + 1] or counts[i] == 0);

        // Nothing outlives the producers: the socket is the only file, and
        // factd holds no ring fd or mapping once the listener closes.
        var names: [8][64]u8 = undefined;
        var lens: [8]usize = undefined;
        const n_files = try listDir(dir, &names, &lens);
        try std.testing.expectEqual(@as(usize, 1), n_files);
        try std.testing.expectEqualStrings("factd.sock", names[0][0..lens[0]]);
        sys.close(lfd);
        lfd_open = false;
        try std.testing.expectEqual(fds_before, try countFds());
        try std.testing.expectEqual(maps_before, try countRingMaps(gpa));
    }
    // Reach: the cases met what the test claims to cover.
    try std.testing.expect(reach_shared_name > 0);
    try std.testing.expect(reach_died > 0);
    try std.testing.expect(reach_wrapped > 0);
}

test "PBT: a ring handed over without its seals is refused, so neither side can be truncated under" {
    const seed = pbtSeed();
    errdefer std.debug.print("memfd seal PBT seed: VIRKE_PBT_SEED={d}\n", .{seed});
    var prng = std.Random.DefaultPrng.init(seed);
    const r = prng.random();
    for (0..16) |_| {
        // Every subset of the three seals but the full one must be refused.
        const seals: usize = r.uintLessThan(usize, 8);
        const want_ok = seals == 7;
        const rc = linux.memfd_create("virke-facts-ring", linux.MFD.CLOEXEC | linux.MFD.ALLOW_SEALING);
        try std.testing.expect(linux.errno(rc) == .SUCCESS);
        const fd: sys.fd_t = @intCast(rc);
        var ok_ring = try ring.SpscRing.createMemfd(.segel);
        defer ok_ring.close();
        // A copy of a good ring's bytes in a file carrying only `seals`.
        try sys.ftruncate(fd, ring.RING_TOTAL_SIZE);
        const hdr_bytes: [*]const u8 = @ptrCast(ok_ring.hdr);
        _ = linux.pwrite(fd, hdr_bytes, fmt.PAGE_SIZE, 0);
        var want: usize = 0;
        if (seals & 1 != 0) want |= linux.F.SEAL_SHRINK;
        if (seals & 2 != 0) want |= linux.F.SEAL_GROW;
        if (seals & 4 != 0) want |= linux.F.SEAL_SEAL;
        _ = linux.fcntl(fd, linux.F.ADD_SEALS, want);
        if (ring.SpscRing.fromMemfd(fd)) |got| {
            var g = got;
            try std.testing.expect(want_ok);
            g.close();
        } else |e| {
            sys.close(fd);
            try std.testing.expect(!want_ok);
            try std.testing.expectEqual(error.InvalidRing, e);
        }
    }
}
