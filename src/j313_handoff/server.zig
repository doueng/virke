//! j313-schedd map handoff server.
//!
//! Separated from `client.zig` so client-only consumers never compile server
//! bind/accept/peercred/SCM_RIGHTS-send code.
const std = @import("std");
const linux = std.os.linux;
const runtime_ctx = @import("runtime_ctx");
const proto = @import("../j313_handoff.zig");

pub const Server = struct {
    listen_fd: i32 = -1,
    conns: [proto.max_conns]i32 = @splat(-1),
    generation: u64,
    fds: [proto.slot_count]i32,
    user_uid: u32,
    /// Slots the configured user receives; tests widen it to stand in for root.
    user_grant: u32 = proto.user_slots,
    /// Explicit NUL-terminated socket path; when null, `path_buf` (populated
    /// by `initCtx`) is used instead.
    path: ?[*:0]const u8 = null,
    path_buf: [proto.max_socket_path]u8 = @splat(0),

    pub const Error = error{ PathTooLong, Socket, Bind };

    /// Creates a server whose socket path is resolved through `ctx`
    /// (`runtime_ctx.Root.run` + `j313-sched/maps.sock`).
    pub fn initCtx(
        ctx: runtime_ctx.Ctx,
        generation: u64,
        fds: [proto.slot_count]i32,
        user_uid: u32,
    ) runtime_ctx.Error!Server {
        var s = Server{
            .generation = generation,
            .fds = fds,
            .user_uid = user_uid,
        };
        _ = try proto.socketPath(ctx, &s.path_buf);
        return s;
    }

    pub fn resolvedPath(self: *const Server) [*:0]const u8 {
        if (self.path) |p| return p;
        return @ptrCast(&self.path_buf);
    }

    /// Listening socket fd (`-1` when stopped), for poll/epoll loops.
    pub fn fd(self: *const Server) i32 {
        return self.listen_fd;
    }

    /// Binds the socket path (replacing a stale socket a killed daemon left)
    /// and listens. The socket is the user's, mode 0600: root reaches it
    /// anyway, and the peer's uid still picks which slots it gets.
    pub fn start(self: *Server) Error!void {
        const p = self.resolvedPath();
        var addr = proto.sockAddr(p) orelse return error.PathTooLong;
        const rc = linux.socket(linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0);
        if (!proto.ok(rc)) return error.Socket;
        const s: i32 = @intCast(rc);
        _ = linux.unlink(p);
        if (!proto.ok(linux.bind(s, @ptrCast(&addr), @sizeOf(linux.sockaddr.un))) or !proto.ok(linux.listen(s, proto.max_conns))) {
            proto.closeFd(s);
            return error.Bind;
        }
        _ = linux.chown(p, self.user_uid, std.math.maxInt(u32));
        _ = linux.chmod(p, 0o600);
        self.listen_fd = s;
    }

    pub fn grantFor(self: *const Server, uid: u32) u32 {
        if (uid == 0) return proto.all_slots;
        if (uid == self.user_uid) return self.user_grant;
        return 0;
    }

    /// Accepts every waiting holder and forgets the ones that hung up.
    /// Non-blocking; the daemon calls it whenever its poll loop wakes.
    pub fn pump(self: *Server) void {
        for (&self.conns) |*c| if (c.* >= 0 and proto.readable(c.*, 0)) {
            proto.closeFd(c.*);
            c.* = -1;
        };
        if (self.listen_fd < 0) return;
        var rounds: usize = 0;
        while (rounds < proto.max_conns) : (rounds += 1) {
            const rc = linux.accept4(self.listen_fd, null, null, linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK);
            if (!proto.ok(rc)) return;
            self.serve(@intCast(rc));
        }
    }

    fn serve(self: *Server, c: i32) void {
        var cred: extern struct { pid: i32, uid: u32, gid: u32 } = undefined;
        var len: linux.socklen_t = @sizeOf(@TypeOf(cred));
        if (!proto.ok(linux.getsockopt(c, linux.SOL.SOCKET, linux.SO.PEERCRED, @ptrCast(&cred), &len))) return proto.closeFd(c);
        var slots = self.grantFor(cred.uid);
        var fds: [proto.slot_count]i32 = undefined;
        var n: usize = 0;
        for (0..proto.slot_count) |i| {
            if (slots & (@as(u32, 1) << @intCast(i)) == 0) continue;
            if (self.fds[i] < 0) {
                slots &= ~(@as(u32, 1) << @intCast(i));
                continue;
            }
            fds[n] = self.fds[i];
            n += 1;
        }
        const free = for (&self.conns) |*slot| {
            if (slot.* < 0) break slot;
        } else null;
        if (slots == 0 or free == null) return proto.closeFd(c);
        const hello = proto.Hello{ .generation = self.generation, .slots = slots };
        const iov = [_]std.posix.iovec_const{.{ .base = std.mem.asBytes(&hello).ptr, .len = @sizeOf(proto.Hello) }};
        var cbuf: [proto.cmsg_space]u8 align(@alignOf(linux.cmsghdr)) = @splat(0);
        const hdr: *linux.cmsghdr = @ptrCast(&cbuf);
        hdr.* = .{ .len = proto.cmsg_hdr_len + n * @sizeOf(i32), .level = linux.SOL.SOCKET, .type = linux.SCM.RIGHTS };
        @memcpy(cbuf[proto.cmsg_hdr_len..][0 .. n * @sizeOf(i32)], std.mem.sliceAsBytes(fds[0..n]));
        const msg = linux.msghdr_const{
            .name = null,
            .namelen = 0,
            .iov = &iov,
            .iovlen = 1,
            .control = &cbuf,
            .controllen = proto.cmsg_hdr_len + std.mem.alignForward(usize, n * @sizeOf(i32), @sizeOf(usize)),
            .flags = 0,
        };
        if (!proto.ok(linux.sendmsg(c, &msg, linux.MSG.NOSIGNAL | linux.MSG.DONTWAIT))) return proto.closeFd(c);
        // Holding the connection is what tells the holder we are alive: our
        // exit, however abrupt, closes it.
        free.?.* = c;
    }

    pub fn stop(self: *Server) void {
        for (&self.conns) |*c| {
            proto.closeFd(c.*);
            c.* = -1;
        }
        if (self.listen_fd >= 0) {
            proto.closeFd(self.listen_fd);
            self.listen_fd = -1;
            _ = linux.unlink(self.resolvedPath());
        }
    }
};
