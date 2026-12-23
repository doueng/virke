//! Properties of runtime_ctx: an isolated Ctx never resolves outside its
//! sandbox, and a live one resolves under the system root it names.
const std = @import("std");
const runtime_ctx = @import("runtime_ctx");
const sys = @import("sys");
const linux = std.os.linux;
const Ctx = runtime_ctx.Ctx;

fn seed() u64 {
    if (sys.getenv("VIRKE_PBT_SEED")) |s| return std.fmt.parseInt(u64, s, 0) catch 0;
    var rnd: [8]u8 = undefined;
    _ = linux.getrandom(&rnd, rnd.len, 0);
    return std.mem.readInt(u64, &rnd, .little);
}

/// Lexical normalization (. and .. folded, repeated / collapsed), the
/// oracle's view of where a path points, written without runtime_ctx's code.
fn normalize(buf: []u8, p: []const u8) []const u8 {
    var parts: [64][]const u8 = undefined;
    var n: usize = 0;
    var it = std.mem.splitScalar(u8, p, '/');
    while (it.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, ".")) continue;
        if (std.mem.eql(u8, part, "..")) {
            if (n > 0) n -= 1;
            continue;
        }
        parts[n] = part;
        n += 1;
    }
    var len: usize = 0;
    if (p.len > 0 and p[0] == '/') {
        buf[0] = '/';
        len = 1;
    }
    for (parts[0..n], 0..) |part, i| {
        if (i > 0) {
            buf[len] = '/';
            len += 1;
        }
        @memcpy(buf[len .. len + part.len], part);
        len += part.len;
    }
    return buf[0..len];
}

fn under(child: []const u8, parent: []const u8) bool {
    if (parent.len == 0 or std.mem.eql(u8, parent, "/")) return child.len > 0 and child[0] == '/';
    return std.mem.startsWith(u8, child, parent) and child.len > parent.len and child[parent.len] == '/';
}

fn drawRel(r: std.Random, buf: []u8) []const u8 {
    const parts = [_][]const u8{ "a", "facts", "factd.sock", ".", "..", "", "x..y", "..." };
    var len: usize = 0;
    if (r.uintLessThan(u8, 6) == 0) {
        buf[0] = '/';
        len = 1;
    }
    const k = r.uintLessThan(usize, 5);
    for (0..k) |i| {
        if (i > 0) {
            buf[len] = '/';
            len += 1;
        }
        const p = parts[r.uintLessThan(usize, parts.len)];
        @memcpy(buf[len .. len + p.len], p);
        len += p.len;
    }
    return buf[0..len];
}

test "PBT: isolated paths stay inside the sandbox, live paths under their system root, and escapes are refused" {
    const s = seed();
    errdefer std.debug.print("runtime_ctx PBT seed: VIRKE_PBT_SEED={d}\n", .{s});
    var prng = std.Random.DefaultPrng.init(s);
    const r = prng.random();
    // "/tmp/..", "/." and "." name "/" or the working directory to the kernel.
    const sandboxes = [_][]const u8{ "/tmp/sbx", "/tmp/sbx/", "rel/sbx", "", "/", "//", "/tmp/a/../b", "/tmp/..", "/tmp/../", "/.", ".", "./", "/tmp/./sbx", "/a/../.." };
    const xdgs = [_]?[]const u8{ null, "/run/user/1000", "/run/user/1000/", "/home/u/rt" };
    var reach: [5]usize = @splat(0); // ok isolated mutable, ok live, escape refused, no sandbox, ok isolated system_profile
    for (0..5000) |_| {
        var rb: [128]u8 = undefined;
        const rel = drawRel(r, &rb);
        const root = r.enumValue(runtime_ctx.Root);
        const escapes = (rel.len > 0 and rel[0] == '/') or blk: {
            var it = std.mem.splitScalar(u8, rel, '/');
            while (it.next()) |p| if (std.mem.eql(u8, p, "..")) break :blk true;
            break :blk false;
        };
        var out: [256]u8 = undefined;
        var nb: [256]u8 = undefined;
        var pb: [256]u8 = undefined;

        const sbx = sandboxes[r.uintLessThan(usize, sandboxes.len)];
        const iso = Ctx.isolatedAt(sbx);
        // Refused: what normalizes to the root or nothing, and any dotted part.
        const no_sbx = blk: {
            const n = normalize(&nb, sbx);
            if (n.len == 0 or std.mem.eql(u8, n, "/")) break :blk true;
            var it = std.mem.splitScalar(u8, sbx, '/');
            while (it.next()) |p| if (std.mem.eql(u8, p, ".") or std.mem.eql(u8, p, "..")) break :blk true;
            break :blk false;
        };
        if (iso.path(&out, root, rel)) |p| {
            try std.testing.expect(!escapes and !no_sbx);
            try std.testing.expect(!iso.isLive());
            const np = normalize(&nb, p);
            const ns = normalize(&pb, sbx);
            try std.testing.expect(ns.len > 0 and !std.mem.eql(u8, ns, "/"));
            if (root == .system_profile) {
                try std.testing.expect(std.mem.eql(u8, np, "/run/current-system/profile") or under(np, "/run/current-system/profile"));
                reach[4] += 1;
            } else {
                try std.testing.expect(under(np, ns));
                reach[0] += 1;
            }
            // pathZ is path plus a NUL, and a buffer too small is an error,
            // never a cut path a daemon would then open.
            var zb: [256]u8 = undefined;
            const cap = r.uintLessThan(usize, p.len + 3);
            if (iso.pathZ(zb[0..cap], root, rel)) |z| {
                try std.testing.expect(cap >= p.len + 1);
                try std.testing.expectEqualStrings(p, z);
                try std.testing.expectEqual(@as(u8, 0), zb[z.len]);
            } else |e| {
                try std.testing.expectEqual(error.PathTooLong, e);
                try std.testing.expect(cap < p.len + 1);
            }
        } else |e| switch (e) {
            error.EscapesRoot => {
                try std.testing.expect(escapes);
                reach[2] += 1;
            },
            error.NoSandbox => {
                try std.testing.expect(no_sbx and !escapes);
                reach[3] += 1;
            },
            error.PathTooLong => return e,
        }

        const xdg = xdgs[r.uintLessThan(usize, xdgs.len)];
        // Whatever the environment holds, a set sandbox variable wins, so a
        // test that sets it never gets a live Ctx.
        const env_sbx: ?[]const u8 = if (r.boolean()) null else sbx;
        const picked = Ctx.select(env_sbx, xdg, 1000);
        try std.testing.expectEqual(env_sbx == null or env_sbx.?.len == 0, picked.isLive());
        const live = Ctx.select(null, xdg, 1000);
        const want_root: []const u8 = switch (root) {
            .run => "/run",
            .bpf => "/sys/fs/bpf",
            .user_runtime => std.mem.trimEnd(u8, xdg orelse "/run/user/1000", "/"),
            .system_profile => "/run/current-system/profile",
        };
        if (live.path(&out, root, rel)) |p| {
            try std.testing.expect(!escapes and live.isLive());
            try std.testing.expect(std.mem.eql(u8, normalize(&nb, p), normalize(&pb, want_root)) or under(normalize(&nb, p), want_root));
            reach[1] += 1;
        } else |e| {
            try std.testing.expectEqual(error.EscapesRoot, e);
            try std.testing.expect(escapes);
        }
    }
    for (reach) |n| try std.testing.expect(n > 0);
}
