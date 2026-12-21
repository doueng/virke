//! Tests for virke.sim: virtual clock, domain-separated PRNG tree, Swarm fault
//! profiles, discrete-event scheduler, SimTransport, .vsim binary traces,
//! SimAllocator poisoning + padding, ddmin shrinking, double-run determinism
//! verification (including an intentional pointer-order bug), and -Dsim=true
//! virke.sys hook interception.
const std = @import("std");
const sim = @import("sim");
const sys = @import("sys");
const alloc = @import("alloc");
const testing = std.testing;

test "SimClock advances monotonically and isolates NTP wall jumps" {
    var clk: sim.SimClock = .{};
    const w0 = clk.nanoTimestamp();
    try testing.expectEqual(@as(u64, 0), clk.monotonicNs());
    try testing.expect(clk.milliTimestamp() > 1_700_000_000_000);

    clk.advanceTo(5 * std.time.ns_per_s);
    try testing.expectEqual(@as(u64, 5 * std.time.ns_per_s), clk.monotonicNs());
    try testing.expectEqual(w0 + 5 * std.time.ns_per_s, clk.nanoTimestamp());

    // Inject backward 60s NTP jump: wall clock moves backward, monotonic does not.
    clk.applyWallJump(-60 * std.time.ns_per_s);
    try testing.expectEqual(@as(u64, 5 * std.time.ns_per_s), clk.monotonicNs());
    try testing.expectEqual(w0 - 55 * std.time.ns_per_s, clk.nanoTimestamp());

    clk.advanceBy(1_500 * std.time.ns_per_ms);
    try testing.expectEqual(@as(u64, 6_500 * std.time.ns_per_ms), clk.monotonicNs());
}

test "RngTree domain forks are deterministic and mutually independent" {
    const root_a = sim.RngTree.init(0xdead_beef_cafe_babe);
    const root_b = sim.RngTree.init(0xdead_beef_cafe_babe);

    var roder_a = root_a.fork("roder");
    var varv_a = root_a.fork("varv");
    var varv_b = root_b.fork("varv");

    // Burn 100 draws in roder_a; varv_a must remain identical to varv_b.
    for (0..100) |_| _ = roder_a.nextU64();
    for (0..32) |_| {
        try testing.expectEqual(varv_a.nextU64(), varv_b.nextU64());
    }

    // Distinct domains produce distinct streams.
    var segel = root_a.fork("segel");
    var varv_c = root_a.fork("varv");
    try testing.expect(segel.nextU64() != varv_c.nextU64());

    // Range and chance bounds.
    for (0..256) |_| {
        const v = segel.range(10, 20);
        try testing.expect(v >= 10 and v < 20);
    }
    try testing.expect(!segel.chance(0));
    try testing.expect(segel.chance(1_000_000));
}

test "FaultProfile swarmDraw produces diverse valid profiles deterministically" {
    var r1 = sim.RngTree.init(42);
    var r2 = sim.RngTree.init(42);
    var saw_sparse = false;
    var saw_chaos = false;
    for (0..32) |_| {
        const p1 = sim.FaultProfile.swarmDraw(&r1);
        const p2 = sim.FaultProfile.swarmDraw(&r2);
        try testing.expectEqual(p1, p2);
        p1.validate();
        if (std.mem.startsWith(u8, p1.nameSlice(), "sparse-")) saw_sparse = true;
        if (std.mem.eql(u8, p1.nameSlice(), "swarm-chaos")) saw_chaos = true;
    }
    try testing.expect(saw_sparse);
    try testing.expect(saw_chaos);
}

test "Scheduler pops in (due_ns, seq_id) order and cancels killed actors" {
    var sched: sim.Scheduler = .{};
    defer sched.deinit(testing.allocator);

    _ = try sched.scheduleAt(testing.allocator, 0, 500, 1, 1, 0, 0, 0, null, null);
    const s2 = try sched.scheduleAt(testing.allocator, 0, 100, 2, 2, 0, 0, 0, null, null);
    const s3 = try sched.scheduleAt(testing.allocator, 0, 100, 1, 3, 0, 0, 0, null, null);
    _ = try sched.scheduleAt(testing.allocator, 0, 300, 2, 4, 0, 0, 0, null, null);
    _ = try sched.scheduleAt(testing.allocator, 0, 200, 3, 5, 0, 0, 0, null, null);

    // Same timestamp (100ns) must tie-break strictly by seq_id.
    const e1 = sched.pop().?;
    try testing.expectEqual(@as(u64, 100), e1.due_ns);
    try testing.expectEqual(s2, e1.seq_id);
    const e2 = sched.pop().?;
    try testing.expectEqual(@as(u64, 100), e2.due_ns);
    try testing.expectEqual(s3, e2.seq_id);

    // Cancel actor 2 (removes the 300ns event).
    try testing.expectEqual(@as(usize, 1), sched.cancelActor(2));
    try testing.expectEqual(@as(usize, 2), sched.len());

    const e3 = sched.pop().?;
    try testing.expectEqual(@as(u64, 200), e3.due_ns);
    const e4 = sched.pop().?;
    try testing.expectEqual(@as(u64, 500), e4.due_ns);
    try testing.expect(sched.pop() == null);
}

test "SimTransport round-trips AF_UNIX streams, injects partial/EAGAIN/EPIPE, and kills actors" {
    var clk: sim.SimClock = .{};
    var fault_seq: u64 = 0;
    var prof = sim.FaultProfile.clean();
    prof.ipc_delay_us_mean = 100;

    var tr = sim.SimTransport.init(testing.allocator, &clk, sim.RngTree.init(7), &prof, &fault_seq);
    defer tr.deinit();

    const srv = try tr.socket(1, std.os.linux.AF.UNIX, std.os.linux.SOCK.STREAM | std.os.linux.SOCK.NONBLOCK);
    try tr.bindPath(srv, "/run/roder.sock");
    try testing.expectError(error.AddressInUse, tr.bindPath(try tr.socket(1, std.os.linux.AF.UNIX, std.os.linux.SOCK.STREAM), "/run/roder.sock"));
    try tr.listen(srv, 8);

    const cli = try tr.socket(2, std.os.linux.AF.UNIX, std.os.linux.SOCK.STREAM | std.os.linux.SOCK.NONBLOCK);
    try tr.connectPath(cli, "/run/roder.sock");
    const peer = try tr.accept(srv, true);

    // Send with clean profile -> delivers after virtual clock reaches nextDeliveryNs.
    try testing.expectEqual(@as(usize, 11), try tr.send(cli, "focus kitty"));
    var buf: [32]u8 = undefined;
    if (tr.nextDeliveryNs()) |due| {
        if (due > clk.now_ns) {
            try testing.expectError(error.WouldBlock, tr.recv(peer, &buf));
            clk.advanceTo(due);
        }
    }
    const n = try tr.recv(peer, &buf);
    try testing.expectEqualStrings("focus kitty", buf[0..n]);

    // Inject guaranteed partial writes.
    prof.partial_write_ppm = 1_000_000;
    const part = try tr.send(cli, "abcdefghij");
    try testing.expect(part >= 1 and part < 10);

    // Inject guaranteed WouldBlock on non-blocking socket.
    prof.partial_write_ppm = 0;
    prof.would_block_ppm = 1_000_000;
    try testing.expectError(error.WouldBlock, tr.send(cli, "blocked"));

    // Kill actor 2 -> closes cli and emits reset to peer.
    prof.would_block_ppm = 0;
    tr.killActor(2);
    try testing.expectEqual(@as(usize, 0), tr.openFdCount(2));
    while (tr.nextDeliveryNs()) |due| {
        if (due > clk.now_ns) clk.advanceTo(due);
        try tr.deliverDue(clk.now_ns);
    }
    // Drain the earlier partial write first, then observe ConnectionResetByPeer.
    const drained = try tr.recv(peer, &buf);
    try testing.expectEqual(part, drained);
    try testing.expectError(error.ConnectionResetByPeer, tr.recv(peer, &buf));
}

test "TraceRing wraps cleanly and round-trips binary .vsim format" {
    var ring = try sim.TraceRing.init(testing.allocator, 4);
    defer ring.deinit(testing.allocator);

    for (0..6) |i| {
        _ = ring.record(@as(u64, i) * 1_000 * std.time.ns_per_us, @intCast(i % 3), @intCast(i), 0, @intCast(i * 10), @intCast(i));
    }
    try testing.expectEqual(@as(usize, 4), ring.count);
    try testing.expectEqual(@as(u64, 6), ring.total_recorded);
    try testing.expectEqual(@as(u32, 2), ring.get(0).seq);
    try testing.expectEqual(@as(u32, 5), ring.get(3).seq);

    const hdr: sim.TraceHeader = .{
        .flags = sim.trace_flag_determinism_verified,
        .root_seed = 0x1234_5678_9abc_def0,
        .final_state_hash = 0xfedc_ba98_7654_3210,
    };
    const bytes = try ring.serialize(testing.allocator, hdr);
    defer testing.allocator.free(bytes);

    try testing.expectEqual(@as(usize, 32 + 4 * 16), bytes.len);
    const parsed = try sim.TraceRing.deserialize(bytes);
    try testing.expectEqual(hdr.root_seed, parsed.header.root_seed);
    try testing.expectEqual(hdr.final_state_hash, parsed.header.final_state_hash);
    try testing.expectEqual(@as(usize, 4), parsed.events.len);
    try testing.expectEqual(@as(u32, 2), parsed.events[0].seq);
    try testing.expectEqual(@as(u32, 5), parsed.events[3].seq);

    // Bad magic rejected.
    var bad = try testing.allocator.dupe(u8, bytes);
    defer testing.allocator.free(bad);
    bad[0] = 'X';
    try testing.expectError(error.BadMagic, sim.TraceRing.deserialize(bad));
}

test "SimAllocator poisons memory, perturbs addresses under pad_allocs, and preserves budget" {
    var a_norm = sim.SimAllocator.init(testing.allocator, 99, .{ .poison = true, .pad_allocs = false, .budget = 128 });
    defer a_norm.deinit();
    var a_pad = sim.SimAllocator.init(testing.allocator, 99, .{ .poison = true, .pad_allocs = true, .budget = 128 });
    defer a_pad.deinit();

    const p1 = try a_norm.allocator().alloc(u8, 64);
    const p2 = try a_pad.allocator().alloc(u8, 64);
    try testing.expectEqual(sim.SimAllocator.alloc_poison_byte, p1[0]);
    try testing.expectEqual(sim.SimAllocator.alloc_poison_byte, p2[63]);

    // Both hit the exact same 128-byte budget despite pad_allocs prefix padding.
    try testing.expectError(error.OutOfMemory, a_norm.allocator().alloc(u8, 65));
    try testing.expectError(error.OutOfMemory, a_pad.allocator().alloc(u8, 65));
    const q1 = try a_norm.allocator().alloc(u8, 64);
    const q2 = try a_pad.allocator().alloc(u8, 64);

    // Relative pointer stride differs when pad_allocs is active.
    const diff_norm = @abs(@as(isize, @intCast(@intFromPtr(q1.ptr))) - @as(isize, @intCast(@intFromPtr(p1.ptr))));
    const diff_pad = @abs(@as(isize, @intCast(@intFromPtr(q2.ptr))) - @as(isize, @intCast(@intFromPtr(p2.ptr))));
    try testing.expect(diff_norm != diff_pad or @intFromPtr(p1.ptr) != @intFromPtr(p2.ptr));

    a_norm.allocator().free(p1);
    a_norm.allocator().free(q1);
    a_pad.allocator().free(p2);
    a_pad.allocator().free(q2);
    try testing.expectEqual(@as(u64, 0), a_norm.snapshot().live);
    try testing.expectEqual(@as(u64, 0), a_pad.snapshot().live);
}

test "ReachTracker enforces mandatory sometimes coverage" {
    var reach: sim.ReachTracker = .{};
    defer reach.deinit(testing.allocator);

    try reach.hit(testing.allocator, "partial-write");
    try reach.hit(testing.allocator, "partial-write");
    try reach.hit(testing.allocator, "sigkill-recovery");
    try testing.expectEqual(@as(u64, 2), reach.count("partial-write"));

    try reach.assertAllReached(&.{ "partial-write", "sigkill-recovery" });
    try testing.expectError(error.ReachAssertionFailed, reach.assertAllReached(&.{ "partial-write", "never-hit" }));
}

// Synthetic simulations for the Stage 0 double-run determinism gate:
// 1. Clean ID-ordered simulation: must pass verifyDeterminism across seeds.
// 2. Buggy pointer-ordered simulation: sorts heap nodes by @intFromPtr(ptr)
//    at tick 25 -> must fail verifyDeterminism with DeterminismViolation and
//    bisectFirstDivergentTick must pinpoint tick 25.

const SimNode = struct {
    id: u32,
    value: u64,
};

fn runSyntheticSim(
    gpa: std.mem.Allocator,
    seed: u64,
    profile: sim.FaultProfile,
    max_steps: u32,
    opts: sim.RunOptions,
    comptime inject_ptr_bug: bool,
) !sim.RunSummary {
    const k = try sim.SimKernel.init(gpa, .{
        .root_seed = seed,
        .profile = profile,
        .trace_capacity = 256,
        .pad_allocs = opts.pad_allocs,
        .fault_mask = opts.fault_mask,
    });
    defer k.deinit();

    var actor_rng = k.forkRng("actors");
    const a = k.allocator();

    // Allocate 8 heap nodes (addresses shift under pad_allocs=true).
    var nodes: [8]*SimNode = undefined;
    for (&nodes, 0..) |*slot, i| {
        const n = try a.create(SimNode);
        n.* = .{ .id = @intCast(i), .value = actor_rng.nextU64() };
        slot.* = n;
    }
    defer for (nodes) |n| a.destroy(n);

    var step_i: u32 = 0;
    while (step_i < max_steps) : (step_i += 1) {
        const delta_ns = actor_rng.range(100, 10_000) * std.time.ns_per_us;
        k.clock.advanceBy(delta_ns);

        if (comptime inject_ptr_bug) {
            if (step_i == 25) {
                // Intentional nondeterminism bug: sort nodes by heap pointer address!
                std.mem.sort(*SimNode, &nodes, {}, struct {
                    fn lt(_: void, lhs: *SimNode, rhs: *SimNode) bool {
                        return @intFromPtr(lhs) < @intFromPtr(rhs);
                    }
                }.lt);
                // Fold pointer-dependent order into state hash.
                for (nodes) |n| {
                    var buf: [8]u8 = undefined;
                    std.mem.writeInt(u64, &buf, n.value ^ @as(u64, @intFromPtr(n)), .little);
                    k.updateHash(&buf);
                }
            }
        }

        // Canonical ID-ordered update.
        const pick: usize = @intCast(actor_rng.range(0, nodes.len));
        nodes[pick].value +%= actor_rng.nextU64();
        _ = k.recordEvent(@intCast(nodes[pick].id), 1, 0, @intCast(step_i), @truncate(nodes[pick].value));
        if (opts.record_checkpoints) {
            try k.checkpoint(step_i);
        }
    }

    const cps: []sim.Checkpoint = if (opts.record_checkpoints)
        try gpa.dupe(sim.Checkpoint, k.hasher.checkpoints.items)
    else
        &.{};
    return .{
        .final_state_hash = k.stateHash(),
        .event_count = k.trace.total_recorded,
        .checkpoints = cps,
    };
}

fn runCleanSim(gpa: std.mem.Allocator, seed: u64, profile: sim.FaultProfile, max_steps: u32, opts: sim.RunOptions) !sim.RunSummary {
    return runSyntheticSim(gpa, seed, profile, max_steps, opts, false);
}

fn runPointerBugSim(gpa: std.mem.Allocator, seed: u64, profile: sim.FaultProfile, max_steps: u32, opts: sim.RunOptions) !sim.RunSummary {
    return runSyntheticSim(gpa, seed, profile, max_steps, opts, true);
}

test "verifyDeterminism passes for clean simulations across Swarm seeds" {
    var rng = sim.RngTree.init(0x5eed);
    for (0..16) |i| {
        const seed: u64 = 1000 + i;
        const prof = sim.FaultProfile.swarmDraw(&rng);
        var report: sim.DeterminismReport = undefined;
        try sim.verifyDeterminism(testing.allocator, seed, prof, 64, runCleanSim, &report);
    }
}

test "verifyDeterminism catches intentional pointer-order bug and bisects exact tick" {
    var report: sim.DeterminismReport = undefined;
    const res = sim.verifyDeterminism(testing.allocator, 0xabcd_1234, sim.FaultProfile.defaultProfile(), 64, runPointerBugSim, &report);
    try testing.expectError(error.DeterminismViolation, res);
    try testing.expectEqual(@as(u64, 25), report.divergent_seq);
    try testing.expect(report.hash_a != report.hash_b);
}

test "ddminShrink reduces 128-event stimulus tape to exact 3-event minimal trigger" {
    const Target = struct {
        required: [3]usize = .{ 17, 63, 104 },
        calls: usize = 0,
        fn check(ctx: *anyopaque, mask: *const sim.FaultMask) !bool {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.calls += 1;
            for (self.required) |idx| {
                if (!mask.isEnabled(idx)) return false;
            }
            return true;
        }
    };
    var target: Target = .{};
    var minimal = try sim.ddminShrink(testing.allocator, 128, 500, &target, Target.check);
    defer minimal.deinit(testing.allocator);

    try testing.expectEqual(@as(usize, 3), minimal.enabledCount());
    try testing.expect(minimal.isEnabled(17));
    try testing.expect(minimal.isEnabled(63));
    try testing.expect(minimal.isEnabled(104));
    try testing.expect(target.calls < 100);
}

test "virke.sys routes clocks, sleep, and AF_UNIX IPC through SimKernel under -Dsim=true" {
    if (comptime !sim.enabled) return;

    const k = try sim.SimKernel.init(testing.allocator, .{
        .root_seed = 777,
        .profile = sim.FaultProfile.clean(),
        .trace_capacity = 64,
    });
    defer k.deinit();

    k.bind();
    defer k.unbind();
    try testing.expect(sys.simHooksBound());

    // Virtual 10-hour sleep finishes in zero wall time.
    const t0 = sys.monotonicNs();
    const ten_hours_ns: u64 = 10 * 3600 * std.time.ns_per_s;
    sys.sleep(ten_hours_ns);
    try testing.expectEqual(t0 + ten_hours_ns, sys.monotonicNs());

    // AF_UNIX bind / listen / connect / poll / accept / send / read routed through SimTransport.
    var addr: std.os.linux.sockaddr.un = .{ .path = @splat(0) };
    const path = "/run/sim-test.sock";
    @memcpy(addr.path[0..path.len], path);
    const addr_len: sys.socklen_t = @intCast(@offsetOf(std.os.linux.sockaddr.un, "path") + path.len + 1);

    const srv = try sys.socket(std.os.linux.AF.UNIX, std.os.linux.SOCK.STREAM | std.os.linux.SOCK.NONBLOCK, 0);
    defer sys.close(srv);
    try sys.bind(srv, @ptrCast(&addr), addr_len);
    try sys.listen(srv, 4);

    const cli = try sys.socket(std.os.linux.AF.UNIX, std.os.linux.SOCK.STREAM | std.os.linux.SOCK.NONBLOCK, 0);
    defer sys.close(cli);
    try sys.connect(cli, @ptrCast(&addr), addr_len);

    var pfd = [_]std.posix.pollfd{.{ .fd = srv, .events = std.posix.POLL.IN, .revents = 0 }};
    try testing.expectEqual(@as(usize, 1), try sys.poll(&pfd, 0));
    const acc = try sys.accept(srv, null, null, std.os.linux.SOCK.NONBLOCK);
    defer sys.close(acc);

    var iov = [_]std.posix.iovec_const{
        .{ .base = "hello ", .len = 6 },
        .{ .base = "sim", .len = 3 },
    };
    try sys.writevAll(cli, &iov);

    // Advance virtual clock via sys.sleep so delayed packet arrives.
    sys.sleep(5 * std.time.ns_per_ms);
    var out: [32]u8 = undefined;
    const n = try sys.read(acc, &out);
    try testing.expectEqualStrings("hello sim", out[0..n]);

    // Pipe via sys.pipe2 routes through SimTransport too.
    const pfds = try sys.pipe2(.{ .NONBLOCK = true });
    defer sys.close(pfds[0]);
    defer sys.close(pfds[1]);
    try testing.expectEqual(@as(usize, 4), try sys.write(pfds[1], "pipe"));
    sys.sleep(5 * std.time.ns_per_ms);
    const pn = try sys.read(pfds[0], &out);
    try testing.expectEqualStrings("pipe", out[0..pn]);
}
