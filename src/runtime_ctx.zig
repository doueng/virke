//! Where a daemon's system paths live: the running system's (/run, the BPF
//! filesystem, $XDG_RUNTIME_DIR) or a sandbox directory that stands in for
//! all of them. A daemon resolves every such path through one Ctx, so a test
//! or a headless build that hands it an isolated Ctx cannot reach a live
//! socket or pinned map, however the daemon's code paths go.
//!
//! This file and paths.zig are where virke-guard allows the literals; any
//! other file that spells them out is flagged (tools/guard.zig, rule `live`).
const std = @import("std");
const linux = std.os.linux;
const sys = @import("sys");

/// The system directories a daemon may need.
pub const Root = enum {
    /// System-wide mutable runtime state (/run).
    run,
    /// The pinned BPF filesystem (/sys/fs/bpf).
    bpf,
    /// The user's mutable runtime directory ($XDG_RUNTIME_DIR, else /run/user/<uid>).
    user_runtime,
    /// Immutable Guix system profile (/run/current-system/profile): fonts,
    /// icons, binaries, and other read-only OS assets. Never sandbox-prefixed.
    system_profile,
};

pub const Error = error{
    /// The relative path is absolute or climbs above its root with "..".
    EscapesRoot,
    /// An isolated Ctx whose sandbox is empty, "/", or has a "." or ".."
    /// part: "/tmp/.." or "/." is "/" to the kernel, which would make its
    /// roots the live ones.
    NoSandbox,
    PathTooLong,
};

/// The environment variable that turns fromEnv() isolated: its value is the
/// sandbox directory.
pub const sandbox_env = "VIRKE_SANDBOX";

pub const Ctx = union(enum) {
    /// The running system's paths. `user_runtime` is $XDG_RUNTIME_DIR when set.
    live: struct { user_runtime: ?[]const u8 = null, uid: u32 },
    /// Every root is a directory under `sandbox`; nothing resolves outside it.
    isolated: struct { sandbox: []const u8 },

    pub fn isolatedAt(sandbox: []const u8) Ctx {
        return .{ .isolated = .{ .sandbox = sandbox } };
    }

    /// The Ctx the variables pick: isolated under `sandbox` ($VIRKE_SANDBOX)
    /// when it is set and not empty, live otherwise, with `xdg_runtime_dir`
    /// as the user runtime dir when it is set and not empty.
    pub fn select(sandbox: ?[]const u8, xdg_runtime_dir: ?[]const u8, uid: u32) Ctx {
        if (sandbox) |s| if (s.len > 0) return isolatedAt(s);
        const xdg = if (xdg_runtime_dir) |x| (if (x.len > 0) x else null) else null;
        return .{ .live = .{ .user_runtime = xdg, .uid = uid } };
    }

    /// select() on this process's environment (needs libc, as sys.getenv does).
    pub fn fromEnv() Ctx {
        return select(sys.getenv(sandbox_env), sys.getenv("XDG_RUNTIME_DIR"), linux.getuid());
    }

    pub fn isLive(self: Ctx) bool {
        return self == .live;
    }

    /// `rel` (may be empty) under `root`, written into `buf`.
    pub fn path(self: Ctx, buf: []u8, root: Root, rel: []const u8) Error![]const u8 {
        try checkRelative(rel);
        if (self == .isolated and !sandboxUsable(self.isolated.sandbox)) return error.NoSandbox;
        var w: std.Io.Writer = .fixed(buf);
        self.writeRoot(&w, root) catch return error.PathTooLong;
        if (rel.len > 0) w.print("/{s}", .{rel}) catch return error.PathTooLong;
        return w.buffered();
    }

    /// Like path, NUL-terminated for syscalls.
    pub fn pathZ(self: Ctx, buf: []u8, root: Root, rel: []const u8) Error![:0]const u8 {
        if (buf.len == 0) return error.PathTooLong;
        const p = try self.path(buf[0 .. buf.len - 1], root, rel);
        buf[p.len] = 0;
        return buf[0..p.len :0];
    }

    fn writeRoot(self: Ctx, w: *std.Io.Writer, root: Root) std.Io.Writer.Error!void {
        if (root == .system_profile) return w.writeAll("/run/current-system/profile");
        switch (self) {
            .live => |l| switch (root) {
                .run => try w.writeAll("/run"),
                .bpf => try w.writeAll("/sys/fs/bpf"),
                .user_runtime => if (l.user_runtime) |x|
                    try w.writeAll(std.mem.trimEnd(u8, x, "/"))
                else
                    try w.print("/run/user/{d}", .{l.uid}),
                .system_profile => unreachable,
            },
            .isolated => |i| {
                try w.writeAll(trimmedSandbox(i.sandbox));
                try w.writeAll(switch (root) {
                    .run => "/run",
                    .bpf => "/sys/fs/bpf",
                    .user_runtime => "/user-runtime",
                    .system_profile => unreachable,
                });
            },
        }
    }
};

fn trimmedSandbox(s: []const u8) []const u8 {
    return std.mem.trimEnd(u8, s, "/");
}

/// Judged on the text alone, since the sandbox need not exist yet; dot parts
/// are refused outright because they are what lets a non-empty text name "/".
fn sandboxUsable(s: []const u8) bool {
    const t = trimmedSandbox(s);
    if (t.len == 0) return false;
    var it = std.mem.splitScalar(u8, t, '/');
    while (it.next()) |part| if (std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, "..")) return false;
    return true;
}

/// Rejects what could leave the root: an absolute path or a ".." part.
fn checkRelative(rel: []const u8) Error!void {
    if (rel.len > 0 and rel[0] == '/') return error.EscapesRoot;
    var it = std.mem.splitScalar(u8, rel, '/');
    while (it.next()) |part| if (std.mem.eql(u8, part, "..")) return error.EscapesRoot;
}
