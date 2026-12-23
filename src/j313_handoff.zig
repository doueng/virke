//! j313-schedd's map handoff: a SOCK_SEQPACKET Unix socket that passes the
//! daemon's own BPF map fds over SCM_RIGHTS, stamped with a generation.
//!
//! Holders keep their connection open, so the kernel closes it (POLLHUP /
//! EPOLLHUP) the moment the daemon exits, and each daemon run stamps a fresh
//! generation. No bpffs path or inode is ever compared.
//!
//! `Client` and `Server` live in separate files so client-only consumers
//! (segel, obs-sampler, root-helper) do not analyze or link server code.
const std = @import("std");
const linux = std.os.linux;
const runtime_ctx = @import("runtime_ctx");

/// The daemon's socket, relative to runtime_ctx.Root.run (/run or sandbox/run).
pub const socket_run_path = "j313-sched/maps.sock";
pub const magic: u32 = 0x3133_334a; // "J313" little-endian
pub const version: u32 = 1;

pub const Slot = enum(u5) {
    focus_map = 0,
    policy_map = 1,
    class_map = 2,
    cgroup_map = 3,
    stats_map = 4,

    pub fn bit(self: Slot) u32 {
        return @as(u32, 1) << @backingInt(self);
    }
};

pub const slot_count = 5;
pub const all_slots: u32 = (1 << slot_count) - 1;
/// The user's processes (segel, obs-sampler) may write focus and policy;
/// class/cgroup tagging stays root's.
pub const user_slots: u32 = Slot.focus_map.bit() | Slot.policy_map.bit();

/// The one message the daemon sends per connection; fds for the set bits
/// of `slots` follow in slot order as one SCM_RIGHTS control message.
pub const Hello = extern struct {
    magic: u32 = magic,
    version: u32 = version,
    generation: u64,
    slots: u32,
    reserved: u32 = 0,
};

comptime {
    std.debug.assert(@sizeOf(Hello) == 24);
    std.debug.assert(@offsetOf(Hello, "magic") == 0);
    std.debug.assert(@offsetOf(Hello, "version") == 4);
    std.debug.assert(@offsetOf(Hello, "generation") == 8);
    std.debug.assert(@offsetOf(Hello, "slots") == 16);
    std.debug.assert(@offsetOf(Hello, "reserved") == 20);
}

pub const max_conns = 8;
pub const max_socket_path = @sizeOf(@FieldType(linux.sockaddr.un, "path"));

pub const cmsg_hdr_len = @sizeOf(linux.cmsghdr);
const fds_bytes = slot_count * @sizeOf(i32);
pub const cmsg_space = cmsg_hdr_len + std.mem.alignForward(usize, fds_bytes, @sizeOf(usize));

/// Resolves the j313-schedd handoff socket path under `ctx`'s `.run` root
/// (respecting `$VIRKE_SANDBOX` when isolated).
pub fn socketPath(ctx: runtime_ctx.Ctx, buf: []u8) runtime_ctx.Error![:0]const u8 {
    return ctx.pathZ(buf, .run, socket_run_path);
}

/// A strictly increasing id per daemon run within a boot: boot-time ns at
/// start. Needs no state file, and a respawn cannot repeat it.
pub fn bootGeneration() u64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.BOOTTIME, &ts);
    return @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec)) + 1;
}

pub fn ok(rc: usize) bool {
    return linux.errno(rc) == .SUCCESS;
}

pub fn closeFd(fd: i32) void {
    if (fd >= 0) _ = linux.close(fd);
}

pub fn sockAddr(path: [*:0]const u8) ?linux.sockaddr.un {
    const p = std.mem.span(path);
    var addr = linux.sockaddr.un{ .path = @splat(0) };
    if (p.len == 0 or p.len >= addr.path.len) return null;
    @memcpy(addr.path[0..p.len], p);
    return addr;
}

/// Ready for reading or closed: a holder never expects bytes after Hello,
/// so either means the peer went away.
pub fn readable(fd: i32, wait_ms: i32) bool {
    var pfd = [_]linux.pollfd{.{ .fd = fd, .events = linux.POLL.IN, .revents = 0 }};
    const rc = linux.poll(&pfd, 1, wait_ms);
    return ok(rc) and rc > 0 and pfd[0].revents != 0;
}

pub const Client = @import("j313_handoff/client.zig").Client;
pub const Server = @import("j313_handoff/server.zig").Server;
