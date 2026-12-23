//! Non-blocking j313-schedd map handoff client.
//!
//! Connects with SOCK_NONBLOCK and defaults `wait_ms = 0`, so event-loop
//! callers (such as segel) never block a frame and can register `client.fd()`
//! on their `epoll_fd` for zero-syscall steady state.
const std = @import("std");
const linux = std.os.linux;
const runtime_ctx = @import("runtime_ctx");
const proto = @import("../j313_handoff.zig");

pub const Client = struct {
    /// Explicit NUL-terminated socket path; when null, `path_buf` (populated
    /// by `initCtx`) is used instead.
    path: ?[*:0]const u8 = null,
    path_buf: [proto.max_socket_path]u8 = @splat(0),
    /// Slots the holder needs; a Hello missing any of them is refused whole,
    /// so a holder never mixes one generation's maps with another's.
    want: u32,
    /// How long refresh waits for Hello after connecting. Defaults to 0 so
    /// event-loop callers never stall; one-shot callers may set a timeout.
    wait_ms: i32 = 0,
    probe_ns: u64 = 5_000_000_000,
    conn: i32 = -1,
    pending: bool = false,
    fds: [proto.slot_count]i32 = @splat(-1),
    /// Generation of the fds held now, 0 when none are.
    generation: u64 = 0,
    /// Generation of the last Hello accepted, kept across a loss.
    last_generation: u64 = 0,
    last_probe_ns: ?u64 = null,

    pub const Event = enum {
        none,
        /// The daemon went away; every fd was closed.
        lost,
        /// Fresh fds from the generation already seen (the daemon dropped us).
        attached,
        /// Fresh fds from a daemon run not seen before: its maps start empty.
        new_generation,
    };

    /// Creates a client whose socket path is resolved through `ctx`
    /// (`runtime_ctx.Root.run` + `j313-sched/maps.sock`).
    pub fn initCtx(ctx: runtime_ctx.Ctx, want: u32) runtime_ctx.Error!Client {
        var c = Client{ .want = want };
        _ = try proto.socketPath(ctx, &c.path_buf);
        return c;
    }

    /// The resolved socket path this client connects to.
    pub fn resolvedPath(self: *const Client) [*:0]const u8 {
        if (self.path) |p| return p;
        return @ptrCast(&self.path_buf);
    }

    /// Connection socket fd (`-1` when disconnected), for registering on
    /// `epoll_fd` / `poll` so steady-state holders make zero syscalls.
    pub fn fd(self: *const Client) i32 {
        return self.conn;
    }

    /// Held BPF map fd for `slot` (`-1` when not held or not requested).
    pub fn mapFd(self: *const Client, slot: proto.Slot) i32 {
        return self.fds[@backingInt(slot)];
    }

    pub fn held(self: *const Client) bool {
        return self.generation != 0;
    }

    pub fn isPending(self: *const Client) bool {
        return self.conn >= 0 and self.pending;
    }

    /// Advances the handoff connection state. Never blocks when `wait_ms == 0`.
    /// Call when `fd()` wakes on `epoll_fd` (EPOLLIN / EPOLLHUP) or on a
    /// periodic reconnect timer while `fd() < 0`.
    pub fn refresh(self: *Client, now_ns: u64) Event {
        var ev: Event = .none;
        if (self.conn >= 0 and !self.pending) {
            if (!proto.readable(self.conn, 0)) return .none;
            self.reset();
            ev = .lost;
            // A respawn may already be listening, so try it now.
            self.last_probe_ns = null;
        }
        if (self.conn >= 0) {
            // A Hello still owed from an earlier tick: never wait for it again,
            // or a holder calling refresh per update would stall on each.
            switch (self.receive(0)) {
                .wait => return ev,
                .ok => return self.accepted(),
                // That daemon refused us or died before answering; a respawn
                // is tried once the probe interval since that connect has passed.
                .fail => self.reset(),
            }
        }
        if (self.last_probe_ns) |t| if (now_ns >= t and now_ns - t < self.probe_ns) return ev;
        self.last_probe_ns = now_ns;
        if (!self.connect()) return ev;
        return switch (self.receive(self.wait_ms)) {
            .wait => ev,
            .fail => blk: {
                self.reset();
                break :blk ev;
            },
            .ok => self.accepted(),
        };
    }

    fn accepted(self: *Client) Event {
        self.pending = false;
        const fresh = self.generation != self.last_generation;
        self.last_generation = self.generation;
        return if (fresh) .new_generation else .attached;
    }

    fn connect(self: *Client) bool {
        const addr = proto.sockAddr(self.resolvedPath()) orelse return false;
        const rc = linux.socket(linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0);
        if (!proto.ok(rc)) return false;
        const s: i32 = @intCast(rc);
        const crc = linux.connect(s, @ptrCast(&addr), @sizeOf(linux.sockaddr.un));
        const err = linux.errno(crc);
        if (err != .SUCCESS and err != .INPROGRESS) {
            proto.closeFd(s);
            return false;
        }
        self.conn = s;
        self.pending = true;
        return true;
    }

    fn receive(self: *Client, wait_ms: i32) enum { wait, fail, ok } {
        if (wait_ms > 0 and !proto.readable(self.conn, wait_ms)) return .wait;
        var hello: proto.Hello = undefined;
        var iov = [_]std.posix.iovec{.{ .base = std.mem.asBytes(&hello).ptr, .len = @sizeOf(proto.Hello) }};
        var cbuf: [proto.cmsg_space]u8 align(@alignOf(linux.cmsghdr)) = @splat(0);
        var msg = linux.msghdr{
            .name = null,
            .namelen = 0,
            .iov = &iov,
            .iovlen = 1,
            .control = &cbuf,
            .controllen = cbuf.len,
            .flags = 0,
        };
        const rc = linux.recvmsg(self.conn, &msg, linux.MSG.DONTWAIT | linux.MSG.CMSG_CLOEXEC);
        if (linux.errno(rc) == .AGAIN) return .wait;
        if (!proto.ok(rc) or rc == 0) return .fail;
        var got: [proto.slot_count]i32 = @splat(-1);
        var n: usize = 0;
        if (msg.controllen >= proto.cmsg_hdr_len) {
            const hdr: *const linux.cmsghdr = @ptrCast(&cbuf);
            if (hdr.level == linux.SOL.SOCKET and hdr.type == linux.SCM.RIGHTS and hdr.len >= proto.cmsg_hdr_len) {
                n = @min(proto.slot_count, (hdr.len - proto.cmsg_hdr_len) / @sizeOf(i32));
                @memcpy(std.mem.sliceAsBytes(got[0..n]), cbuf[proto.cmsg_hdr_len..][0 .. n * @sizeOf(i32)]);
            }
        }
        const valid = rc == @sizeOf(proto.Hello) and msg.flags & (linux.MSG.CTRUNC | linux.MSG.TRUNC) == 0 and
            hello.magic == proto.magic and hello.version == proto.version and hello.generation != 0 and
            hello.slots & ~proto.all_slots == 0 and @popCount(hello.slots) == n and
            hello.slots & self.want == self.want;
        // Bytes or a hangup after Hello mean the daemon already exited, its
        // Hello still queued: those fds are a dead run's.
        if (!valid or proto.readable(self.conn, 0)) {
            for (got[0..n]) |f| proto.closeFd(f);
            return .fail;
        }
        var k: usize = 0;
        for (0..proto.slot_count) |i| {
            const b = @as(u32, 1) << @intCast(i);
            if (hello.slots & b == 0) continue;
            if (self.want & b != 0) self.fds[i] = got[k] else proto.closeFd(got[k]);
            k += 1;
        }
        self.generation = hello.generation;
        return .ok;
    }

    /// Closes the connection and every held fd; the next refresh may reconnect.
    pub fn reset(self: *Client) void {
        proto.closeFd(self.conn);
        self.conn = -1;
        self.pending = false;
        for (&self.fds) |*f| {
            proto.closeFd(f.*);
            f.* = -1;
        }
        self.generation = 0;
    }
};
