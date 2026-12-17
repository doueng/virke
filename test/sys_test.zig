//! sys through its public calls: errno becomes the named error, files and
//! sockets round-trip bytes, and the clocks move forward.
const std = @import("std");
const builtin = @import("builtin");
const sys = @import("sys");
const linux = std.os.linux;

fn tmpPath(buf: []u8, tag: []const u8) [:0]const u8 {
    return std.fmt.bufPrintSentinel(buf, "/tmp/virke-{s}-{d}", .{ tag, linux.getpid() }, 0) catch unreachable;
}

test "a missing file is error.FileNotFound" {
    try std.testing.expectError(error.FileNotFound, sys.open("/nonexistent/virke/none", .{}, 0));
}

test "bytes written to a file read back; truncate and unlink take effect" {
    var buf: [64]u8 = undefined;
    const path = tmpPath(&buf, "file");
    const fd = try sys.open(path, .{ .ACCMODE = .RDWR, .CREAT = true, .TRUNC = true }, 0o600);
    defer sys.close(fd);
    try std.testing.expectEqual(@as(usize, 5), try sys.write(fd, "hello"));
    var out: [16]u8 = undefined;
    try std.testing.expectEqualStrings("ello", out[0..try sys.pread(fd, &out, 1)]);
    try std.testing.expectEqual(5, (try sys.fstat(fd)).size);
    try sys.ftruncate(fd, 2);
    try std.testing.expectEqual(2, (try sys.fstat(fd)).size);
    try sys.unlink(path);
    try std.testing.expectError(error.FileNotFound, sys.unlink(path));
}

test "writevAll writes every buffer in order" {
    const fds = try sys.pipe2(.{});
    defer sys.close(fds[0]);
    defer sys.close(fds[1]);
    var iov = [_]std.posix.iovec_const{
        .{ .base = "ab", .len = 2 },
        .{ .base = "", .len = 0 },
        .{ .base = "cde", .len = 3 },
    };
    try sys.writevAll(fds[1], &iov);
    var out: [8]u8 = undefined;
    const n = linux.read(fds[0], &out, out.len);
    try std.testing.expectEqualStrings("abcde", out[0..n]);
}

test "send to a closed peer is error.BrokenPipe, not SIGPIPE" {
    var sv: [2]i32 = undefined;
    try std.testing.expectEqual(@as(usize, 0), linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM, 0, &sv));
    defer sys.close(sv[0]);
    sys.close(sv[1]);
    try std.testing.expectError(error.BrokenPipe, sys.send(sv[0], "x"));
}

test "sleep waits at least as long as asked, on the monotonic clock" {
    const t0 = sys.monotonicNs();
    sys.sleep(2 * std.time.ns_per_ms);
    try std.testing.expect(sys.monotonicNs() - t0 >= 2 * std.time.ns_per_ms);
    try std.testing.expect(sys.milliTimestamp() > 1_700_000_000_000);
}

test "getenv and realpathZ work with and without libc" {
    try std.testing.expect(sys.getenv("PATH") != null);
    try std.testing.expect(sys.getenv("VIRKE_SURELY_UNSET_VARIABLE") == null);
    try std.testing.expect(sys.environ().len > 0);
    var out: [sys.max_path_bytes]u8 = undefined;
    const resolved = try sys.realpathZ("/tmp/.", &out);
    try std.testing.expectEqualStrings("/tmp", resolved);
}
