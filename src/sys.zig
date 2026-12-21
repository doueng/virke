//! The std.posix wrappers Zig 0.16 removed ("go lower: use std.posix.system"),
//! as this code used them under 0.15: Linux only, each a system call whose
//! errno becomes one error of `Error`. EINTR retries where 0.15's did.
//! Clocks and sleep are here too, since std.time and std.Thread.sleep now
//! want an Io; these read CLOCK_REALTIME and CLOCK_MONOTONIC directly.
//! virke's module `sys`, shared by snabb, tern, segel and skal.
const std = @import("std");
const posix = std.posix;
const system = posix.system;
const linux = std.os.linux;
const sim_options = @import("virke_sim_options");

pub const sim_enabled = sim_options.sim;

/// Thread-local simulation hook table, compiled out completely unless -Dsim=true.
pub const SimHooks = struct {
    ctx: *anyopaque,
    monotonicNs: *const fn (*anyopaque) u64,
    nanoTimestamp: *const fn (*anyopaque) i128,
    sleep: *const fn (*anyopaque, u64) void,
    close: *const fn (*anyopaque, fd_t) bool,
    read: *const fn (*anyopaque, fd_t, []u8) ?(Error!usize),
    write: *const fn (*anyopaque, fd_t, []const u8) ?(Error!usize),
    send: *const fn (*anyopaque, fd_t, []const u8) ?(Error!usize),
    socket: *const fn (*anyopaque, u32, u32, u32) Error!socket_t,
    connect: *const fn (*anyopaque, socket_t, *const sockaddr, socklen_t) ?(Error!void),
    bind: *const fn (*anyopaque, socket_t, *const sockaddr, socklen_t) ?(Error!void),
    listen: *const fn (*anyopaque, socket_t, u31) ?(Error!void),
    accept: *const fn (*anyopaque, socket_t, ?*sockaddr, ?*socklen_t, u32) ?(Error!socket_t),
    shutdown: *const fn (*anyopaque, socket_t, ShutdownHow) ?(Error!void),
    pipe2: *const fn (*anyopaque, O) Error![2]fd_t,
    poll: *const fn (*anyopaque, []posix.pollfd, i32) ?(Error!usize),
};

threadlocal var active_sim_hooks: ?*const SimHooks = null;

pub fn bindSimHooks(hooks: ?*const SimHooks) ?*const SimHooks {
    if (comptime !sim_enabled) return null;
    const prev = active_sim_hooks;
    active_sim_hooks = hooks;
    return prev;
}

pub fn simHooksBound() bool {
    if (comptime !sim_enabled) return false;
    return active_sim_hooks != null;
}

pub const fd_t = posix.fd_t;
pub const pid_t = posix.pid_t;
pub const mode_t = posix.mode_t;
pub const socket_t = posix.socket_t;
pub const sockaddr = posix.sockaddr;
pub const socklen_t = posix.socklen_t;
pub const O = posix.O;
pub const E = posix.E;
pub const max_path_bytes = posix.PATH_MAX;

pub const Error = error{
    AccessDenied,
    PermissionDenied,
    FileNotFound,
    PathAlreadyExists,
    NotDir,
    IsDir,
    NameTooLong,
    SymLinkLoop,
    DirNotEmpty,
    FileBusy,
    DeviceBusy,
    WouldBlock,
    BrokenPipe,
    ConnectionResetByPeer,
    ConnectionRefused,
    ConnectionPending,
    ConnectionTimedOut,
    AddressInUse,
    AddressNotAvailable,
    AddressFamilyNotSupported,
    NetworkUnreachable,
    SocketNotConnected,
    NotOpenForWriting,
    NotOpenForReading,
    InvalidArgument,
    InvalidExe,
    NoSpaceLeft,
    DiskQuota,
    FileTooBig,
    InputOutput,
    ReadOnlyFileSystem,
    NotSameFileSystem,
    RenameAcrossMountPoints,
    LinkQuotaExceeded,
    ProcessFdQuotaExceeded,
    SystemFdQuotaExceeded,
    SystemResources,
    NoDevice,
    ProcessNotFound,
    MessageTooBig,
    Unseekable,
    NotSupported,
    Locked,
    FileSystem,
    Unexpected,
};

/// The error an errno means; EFAULT and EBADF are bugs, not errors.
pub fn fail(e: E) Error {
    return switch (e) {
        .ACCES => error.AccessDenied,
        .PERM => error.PermissionDenied,
        .NOENT => error.FileNotFound,
        .EXIST => error.PathAlreadyExists,
        .NOTDIR => error.NotDir,
        .ISDIR => error.IsDir,
        .NAMETOOLONG => error.NameTooLong,
        .LOOP => error.SymLinkLoop,
        .NOTEMPTY => error.DirNotEmpty,
        .TXTBSY => error.FileBusy,
        .BUSY => error.DeviceBusy,
        .AGAIN => error.WouldBlock,
        .PIPE => error.BrokenPipe,
        .CONNRESET => error.ConnectionResetByPeer,
        .CONNREFUSED => error.ConnectionRefused,
        .INPROGRESS, .ALREADY => error.ConnectionPending,
        .TIMEDOUT => error.ConnectionTimedOut,
        .ADDRINUSE => error.AddressInUse,
        .ADDRNOTAVAIL => error.AddressNotAvailable,
        .AFNOSUPPORT => error.AddressFamilyNotSupported,
        .NETUNREACH, .HOSTUNREACH => error.NetworkUnreachable,
        .NOTCONN => error.SocketNotConnected,
        .INVAL => error.InvalidArgument,
        .NOEXEC => error.InvalidExe,
        .NOSPC => error.NoSpaceLeft,
        .DQUOT => error.DiskQuota,
        .FBIG => error.FileTooBig,
        .IO => error.InputOutput,
        .ROFS => error.ReadOnlyFileSystem,
        .XDEV => error.NotSameFileSystem,
        .MLINK => error.LinkQuotaExceeded,
        .MFILE => error.ProcessFdQuotaExceeded,
        .NFILE => error.SystemFdQuotaExceeded,
        .NOMEM, .NOBUFS, .@"2BIG" => error.SystemResources,
        .NXIO, .NODEV => error.NoDevice,
        .SRCH => error.ProcessNotFound,
        .MSGSIZE => error.MessageTooBig,
        .SPIPE => error.Unseekable,
        .OPNOTSUPP, .NOSYS => error.NotSupported,
        .FAULT, .BADF => unreachable,
        else => posix.unexpectedErrno(e),
    };
}

/// rc as a usize, or its errno's error; EINTR is retried by the callers
/// that loop on `.INTR`.
fn check(rc: anytype) Error!usize {
    return switch (posix.errno(rc)) {
        .SUCCESS => @intCast(rc),
        else => |e| fail(e),
    };
}

fn checkRetry(comptime f: anytype, args: anytype) Error!usize {
    while (true) {
        const rc = @call(.auto, f, args);
        switch (posix.errno(rc)) {
            .SUCCESS => return @intCast(rc),
            .INTR => continue,
            else => |e| return fail(e),
        }
    }
}

fn toZ(path: []const u8) Error![max_path_bytes - 1:0]u8 {
    return posix.toPosixPath(path) catch error.NameTooLong;
}

pub fn close(fd: fd_t) void {
    std.debug.assert(fd >= 0);
    if (comptime sim_enabled) {
        if (active_sim_hooks) |h| if (h.close(h.ctx, fd)) return;
    }
    _ = system.close(fd);
}

pub fn exit(status: u8) noreturn {
    if (@import("builtin").link_libc) std.c.exit(status);
    linux.exit_group(status);
}

var proc_env_buf: [65536]u8 = undefined;
var proc_env_len: usize = 0;
var proc_env_ptrs: [1024][*:0]u8 = undefined;
var proc_env_ptrs_z: [1025]?[*:0]const u8 = @splat(null);
var proc_env_count: usize = 0;
var proc_env_loaded: bool = false;

fn loadProcEnviron() void {
    if (proc_env_loaded) return;
    proc_env_loaded = true;
    const fd_rc = linux.open("/proc/self/environ", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(fd_rc) != .SUCCESS) return;
    const fd: fd_t = @intCast(fd_rc);
    defer _ = linux.close(fd);
    var total: usize = 0;
    while (total + 1 < proc_env_buf.len) {
        const n_rc = linux.read(fd, proc_env_buf[total..].ptr, proc_env_buf.len - 1 - total);
        switch (linux.errno(n_rc)) {
            .SUCCESS => {
                if (n_rc == 0) break;
                total += n_rc;
            },
            .INTR => continue,
            else => break,
        }
    }
    proc_env_buf[total] = 0;
    proc_env_len = total;
    var i: usize = 0;
    var count: usize = 0;
    while (i < total and count < proc_env_ptrs.len) {
        if (proc_env_buf[i] != 0) {
            const p: [*:0]u8 = @ptrCast(&proc_env_buf[i]);
            proc_env_ptrs[count] = p;
            proc_env_ptrs_z[count] = p;
            count += 1;
            while (i < total and proc_env_buf[i] != 0) : (i += 1) {}
        }
        i += 1;
    }
    proc_env_ptrs_z[count] = null;
    proc_env_count = count;
}

/// The variable's value, from libc when linked or /proc/self/environ when libc-free.
pub fn getenv(key: []const u8) ?[:0]const u8 {
    if (@import("builtin").link_libc) {
        var buf: [256]u8 = undefined;
        if (key.len >= buf.len) return null;
        @memcpy(buf[0..key.len], key);
        buf[key.len] = 0;
        const v = std.c.getenv(buf[0..key.len :0]) orelse return null;
        return std.mem.sliceTo(v, 0);
    }
    loadProcEnviron();
    for (proc_env_ptrs[0..proc_env_count]) |entry_ptr| {
        const entry = std.mem.sliceTo(entry_ptr, 0);
        if (entry.len > key.len and entry[key.len] == '=' and std.mem.eql(u8, entry[0..key.len], key)) {
            return entry[key.len + 1 ..];
        }
    }
    return null;
}

/// The process environment, NAME=VALUE entries (std.os.environ in 0.15).
pub fn environ() [][*:0]u8 {
    if (@import("builtin").link_libc) {
        return @ptrCast(std.mem.span(std.c.environ));
    }
    loadProcEnviron();
    return proc_env_ptrs[0..proc_env_count];
}

/// Null-terminated environment pointer array for execve(2), libc-free safe.
pub fn environZ() [*:null]const ?[*:0]const u8 {
    if (@import("builtin").link_libc) {
        return @ptrCast(std.c.environ);
    }
    loadProcEnviron();
    return @ptrCast(&proc_env_ptrs_z);
}

/// read(2): bytes read, 0 at end of file; error.WouldBlock when a
/// non-blocking fd has nothing yet.
pub fn read(fd: fd_t, buf: []u8) Error!usize {
    std.debug.assert(fd >= 0);
    if (buf.len == 0) return 0;
    if (comptime sim_enabled) {
        if (active_sim_hooks) |h| if (h.read(h.ctx, fd, buf)) |res| return res;
    }
    return checkRetry(system.read, .{ fd, buf.ptr, @min(buf.len, 0x7ffff000) });
}

/// poll(2): how many of fds have revents set; timeout_ms < 0 waits forever.
pub fn poll(fds: []posix.pollfd, timeout_ms: i32) Error!usize {
    if (comptime sim_enabled) {
        if (active_sim_hooks) |h| if (h.poll(h.ctx, fds, timeout_ms)) |res| return res;
    }
    return checkRetry(system.poll, .{ fds.ptr, @as(posix.nfds_t, @intCast(fds.len)), timeout_ms });
}

pub fn write(fd: fd_t, bytes: []const u8) Error!usize {
    std.debug.assert(fd >= 0);
    if (bytes.len == 0) return 0;
    if (comptime sim_enabled) {
        if (active_sim_hooks) |h| if (h.write(h.ctx, fd, bytes)) |res| return res;
    }
    return checkRetry(system.write, .{ fd, bytes.ptr, @min(bytes.len, 0x7ffff000) });
}

/// write(2) for a socket whose peer may have gone: MSG_NOSIGNAL makes a
/// hung-up peer error.BrokenPipe instead of a SIGPIPE, which would kill a
/// process that does not ignore it.
pub fn send(fd: fd_t, bytes: []const u8) Error!usize {
    std.debug.assert(fd >= 0);
    if (bytes.len == 0) return 0;
    if (comptime sim_enabled) {
        if (active_sim_hooks) |h| if (h.send(h.ctx, fd, bytes)) |res| return res;
    }
    return checkRetry(system.sendto, .{ fd, bytes.ptr, @min(bytes.len, 0x7ffff000), posix.MSG.NOSIGNAL, null, 0 });
}

/// Writes every byte of iov, gathering, as 0.15's File.writevAll did.
pub fn writevAll(fd: fd_t, iov: []posix.iovec_const) Error!void {
    std.debug.assert(fd >= 0);
    if (comptime sim_enabled) {
        if (active_sim_hooks) |h| {
            if (h.write(h.ctx, fd, &.{})) |_| {
                for (iov) |v| {
                    var rem = v.base[0..v.len];
                    while (rem.len > 0) {
                        const n = try write(fd, rem);
                        std.debug.assert(n <= rem.len);
                        if (n == 0) return error.BrokenPipe;
                        rem = rem[n..];
                    }
                }
                return;
            }
        }
    }
    var i: usize = 0;
    while (i < iov.len) {
        var n = try checkRetry(system.writev, .{ fd, iov[i..].ptr, @as(c_uint, @intCast(@min(iov.len - i, 1024))) });
        while (i < iov.len and n >= iov[i].len) : (i += 1) n -= iov[i].len;
        if (i < iov.len and n > 0) {
            iov[i].base += n;
            iov[i].len -= n;
        }
    }
}

pub fn pread(fd: fd_t, buf: []u8, offset: u64) Error!usize {
    if (buf.len == 0) return 0;
    return checkRetry(system.pread, .{ fd, buf.ptr, @min(buf.len, 0x7ffff000), @as(i64, @bitCast(offset)) });
}

pub fn openZ(path: [*:0]const u8, flags: O, perm: mode_t) Error!fd_t {
    return @intCast(try checkRetry(system.open, .{ path, flags, perm }));
}

pub fn open(path: []const u8, flags: O, perm: mode_t) Error!fd_t {
    const z = try toZ(path);
    return openZ(&z, flags, perm);
}

/// A file's status, the fields of 0.15's linux Stat. Linux std has no
/// stat any more, so this is statx.
pub const Stat = struct {
    dev: u64,
    ino: u64,
    mode: u32,
    nlink: u32,
    uid: u32,
    gid: u32,
    rdev: u64,
    size: i64,
    blksize: i32,
    blocks: i64,
    atim: posix.timespec,
    mtim: posix.timespec,
    ctim: posix.timespec,

    pub fn atime(s: Stat) posix.timespec {
        return s.atim;
    }
    pub fn mtime(s: Stat) posix.timespec {
        return s.mtim;
    }
    pub fn ctime(s: Stat) posix.timespec {
        return s.ctim;
    }
};

fn makedev(major: u32, minor: u32) u64 {
    const ma: u64 = major;
    const mi: u64 = minor;
    return ((ma & 0xfffff000) << 32) | ((ma & 0xfff) << 8) | ((mi & 0xffffff00) << 12) | (mi & 0xff);
}

fn ts(t: linux.statx_timestamp) posix.timespec {
    return .{ .sec = @intCast(t.sec), .nsec = @intCast(t.nsec) };
}

pub fn fstatatZ(dirfd: fd_t, path: [*:0]const u8, flags: u32) Error!Stat {
    var x: linux.Statx = undefined;
    switch (linux.errno(linux.statx(dirfd, path, flags, linux.STATX.BASIC_STATS, &x))) {
        .SUCCESS => {},
        else => |e| return fail(e),
    }
    return .{
        .dev = makedev(x.dev_major, x.dev_minor),
        .ino = x.ino,
        .mode = x.mode,
        .nlink = x.nlink,
        .uid = x.uid,
        .gid = x.gid,
        .rdev = makedev(x.rdev_major, x.rdev_minor),
        .size = @intCast(x.size),
        .blksize = @intCast(x.blksize),
        .blocks = @intCast(x.blocks),
        .atim = ts(x.atime),
        .mtim = ts(x.mtime),
        .ctim = ts(x.ctime),
    };
}

pub fn fstat(fd: fd_t) Error!Stat {
    return fstatatZ(fd, "", linux.AT.EMPTY_PATH);
}

pub fn fstatat(dirfd: fd_t, path: []const u8, flags: u32) Error!Stat {
    const z = try toZ(path);
    return fstatatZ(dirfd, &z, flags);
}

pub fn fcntl(fd: fd_t, cmd: i32, arg: usize) Error!usize {
    return checkRetry(system.fcntl, .{ fd, cmd, arg });
}

pub fn flock(fd: fd_t, operation: i32) Error!void {
    _ = checkRetry(system.flock, .{ fd, operation }) catch |e| return if (e == error.WouldBlock) error.Locked else e;
}

pub fn ftruncate(fd: fd_t, length: u64) Error!void {
    _ = try checkRetry(system.ftruncate, .{ fd, @as(i64, @bitCast(length)) });
}

pub fn lseek_SET(fd: fd_t, offset: u64) Error!void {
    _ = try check(system.lseek(fd, @bitCast(offset), posix.SEEK.SET));
}

pub fn dup2(old_fd: fd_t, new_fd: fd_t) Error!void {
    _ = try checkRetry(system.dup2, .{ old_fd, new_fd });
}

pub fn pipe2(flags: O) Error![2]fd_t {
    if (comptime sim_enabled) {
        if (active_sim_hooks) |h| return h.pipe2(h.ctx, flags);
    }
    var fds: [2]fd_t = undefined;
    _ = try check(system.pipe2(&fds, flags));
    return fds;
}

pub fn isatty(fd: fd_t) bool {
    var ws: posix.winsize = undefined;
    return posix.errno(system.ioctl(fd, posix.T.IOCGWINSZ, @intFromPtr(&ws))) == .SUCCESS;
}

pub fn accessZ(path: [*:0]const u8, mode: u32) Error!void {
    _ = try check(system.access(path, mode));
}

pub fn unlinkZ(path: [*:0]const u8) Error!void {
    _ = try check(system.unlink(path));
}

pub fn unlink(path: []const u8) Error!void {
    const z = try toZ(path);
    return unlinkZ(&z);
}

pub fn rmdirZ(path: [*:0]const u8) Error!void {
    _ = try check(system.rmdir(path));
}

pub fn mkdirZ(path: [*:0]const u8, mode: mode_t) Error!void {
    _ = try check(system.mkdir(path, mode));
}

pub fn renameZ(old: [*:0]const u8, new: [*:0]const u8) Error!void {
    _ = try check(system.rename(old, new));
}

pub fn linkZ(old: [*:0]const u8, new: [*:0]const u8) Error!void {
    _ = try check(system.link(old, new));
}

pub fn symlinkZ(target: [*:0]const u8, link: [*:0]const u8) Error!void {
    _ = try check(system.symlink(target, link));
}

pub fn readlinkZ(path: [*:0]const u8, out: []u8) Error![]u8 {
    return out[0..try check(system.readlink(path, out.ptr, out.len))];
}

pub fn readlinkatZ(dirfd: fd_t, path: [*:0]const u8, out: []u8) Error![]u8 {
    return out[0..try check(system.readlinkat(dirfd, path, out.ptr, out.len))];
}

pub fn fchmodat(dirfd: fd_t, path: []const u8, mode: mode_t, flags: u32) Error!void {
    const z = try toZ(path);
    _ = try check(system.fchmodat(dirfd, &z, mode, flags));
}

pub fn chdir(path: []const u8) Error!void {
    const z = try toZ(path);
    _ = try check(system.chdir(&z));
}

pub fn getcwd(out: []u8) Error![]u8 {
    if (@import("builtin").link_libc) {
        if (std.c.getcwd(out.ptr, out.len) == null) return fail(@fromBackingInt(@intCast(std.c._errno().*)));
    } else _ = try check(system.getcwd(out.ptr, out.len));
    return std.mem.sliceTo(out, 0);
}

pub fn realpathZ(path: [*:0]const u8, out: *[max_path_bytes]u8) Error![]u8 {
    if (@import("builtin").link_libc) {
        const r = std.c.realpath(path, out) orelse return fail(@fromBackingInt(@intCast(std.c._errno().*)));
        return std.mem.sliceTo(r, 0);
    }
    const fd = try openZ(path, .{ .PATH = true, .CLOEXEC = true }, 0);
    defer close(fd);
    var proc_buf: [64]u8 = undefined;
    const proc_path = std.fmt.bufPrintSentinel(&proc_buf, "/proc/self/fd/{d}", .{fd}, 0) catch return error.NameTooLong;
    const res = try readlinkZ(proc_path, out[0 .. max_path_bytes - 1]);
    out[res.len] = 0;
    return out[0..res.len];
}

pub fn mprotect(memory: []align(std.heap.page_size_min) u8, protection: posix.PROT) Error!void {
    _ = try check(system.mprotect(memory.ptr, memory.len, protection));
}

pub fn fork() Error!pid_t {
    return @intCast(try check(system.fork()));
}

pub fn execveZ(path: [*:0]const u8, argv: [*:null]const ?[*:0]const u8, envp: [*:null]const ?[*:0]const u8) Error {
    return fail(posix.errno(system.execve(path, argv, envp)));
}

pub const WaitPidResult = struct { pid: pid_t, status: u32 };

pub fn waitpid(pid: pid_t, flags: u32) WaitPidResult {
    var status: if (@import("builtin").link_libc) c_int else u32 = undefined;
    while (true) {
        const rc = system.waitpid(pid, &status, @intCast(flags));
        switch (posix.errno(rc)) {
            .SUCCESS => return .{ .pid = @intCast(rc), .status = @bitCast(status) },
            .INTR => continue,
            .CHILD => return .{ .pid = -1, .status = 0 },
            else => unreachable,
        }
    }
}

pub fn socket(domain: u32, socket_type: u32, protocol: u32) Error!socket_t {
    if (comptime sim_enabled) {
        if (active_sim_hooks) |h| return h.socket(h.ctx, domain, socket_type, protocol);
    }
    return @intCast(try check(system.socket(domain, socket_type, protocol)));
}

pub fn connect(sock: socket_t, addr: *const sockaddr, len: socklen_t) Error!void {
    std.debug.assert(sock >= 0);
    if (comptime sim_enabled) {
        if (active_sim_hooks) |h| if (h.connect(h.ctx, sock, addr, len)) |res| return res;
    }
    _ = try checkRetry(system.connect, .{ sock, addr, len });
}

pub fn bind(sock: socket_t, addr: *const sockaddr, len: socklen_t) Error!void {
    std.debug.assert(sock >= 0);
    if (comptime sim_enabled) {
        if (active_sim_hooks) |h| if (h.bind(h.ctx, sock, addr, len)) |res| return res;
    }
    _ = try check(system.bind(sock, addr, len));
}

pub fn listen(sock: socket_t, backlog: u31) Error!void {
    std.debug.assert(sock >= 0);
    if (comptime sim_enabled) {
        if (active_sim_hooks) |h| if (h.listen(h.ctx, sock, backlog)) |res| return res;
    }
    _ = try check(system.listen(sock, backlog));
}

pub fn accept(sock: socket_t, addr: ?*sockaddr, addr_size: ?*socklen_t, flags: u32) Error!socket_t {
    std.debug.assert(sock >= 0);
    if (comptime sim_enabled) {
        if (active_sim_hooks) |h| if (h.accept(h.ctx, sock, addr, addr_size, flags)) |res| return res;
    }
    return @intCast(try checkRetry(system.accept4, .{ sock, addr, addr_size, flags }));
}

pub fn getsockname(sock: socket_t, addr: *sockaddr, len: *socklen_t) Error!void {
    _ = try check(system.getsockname(sock, addr, len));
}

/// The pending error of a non-blocking connect.
pub fn getsockoptError(sock: fd_t) Error!void {
    var e: u32 = undefined;
    var len: socklen_t = @sizeOf(u32);
    _ = try check(system.getsockopt(sock, posix.SOL.SOCKET, posix.SO.ERROR, @ptrCast(&e), &len));
    if (e != 0) return fail(@fromBackingInt(@intCast(e)));
}

pub const ShutdownHow = enum { recv, send, both };

pub fn shutdown(sock: socket_t, how: ShutdownHow) Error!void {
    std.debug.assert(sock >= 0);
    if (comptime sim_enabled) {
        if (active_sim_hooks) |h| if (h.shutdown(h.ctx, sock, how)) |res| return res;
    }
    _ = try check(system.shutdown(sock, switch (how) {
        .recv => posix.SHUT.RD,
        .send => posix.SHUT.WR,
        .both => posix.SHUT.RDWR,
    }));
}

/// The rest of file f, up to max bytes (std.fs.File.readToEndAlloc in 0.15).
pub fn readToEndAlloc(f: std.Io.File, gpa: std.mem.Allocator, max: usize) ![]u8 {
    var r = f.readerStreaming(io(), &.{});
    return r.interface.allocRemaining(gpa, .limited(max));
}

// Clocks and sleep.

fn clock(id: posix.clockid_t) i128 {
    var t: posix.timespec = undefined;
    _ = system.clock_gettime(id, &t);
    return @as(i128, t.sec) * std.time.ns_per_s + t.nsec;
}

/// Nanoseconds since the epoch (std.time.nanoTimestamp in 0.15).
pub fn nanoTimestamp() i128 {
    if (comptime sim_enabled) {
        if (active_sim_hooks) |h| return h.nanoTimestamp(h.ctx);
    }
    return clock(.REALTIME);
}

/// Milliseconds since the epoch (std.time.milliTimestamp in 0.15).
pub fn milliTimestamp() i64 {
    return @intCast(@divFloor(nanoTimestamp(), std.time.ns_per_ms));
}

/// Seconds since the epoch (std.time.timestamp in 0.15).
pub fn timestamp() i64 {
    return @intCast(@divFloor(nanoTimestamp(), std.time.ns_per_s));
}

/// Nanoseconds on the monotonic clock, for intervals.
pub fn monotonicNs() u64 {
    if (comptime sim_enabled) {
        if (active_sim_hooks) |h| return h.monotonicNs(h.ctx);
    }
    return @intCast(clock(.MONOTONIC));
}

/// std.Thread.sleep in 0.15.
pub fn sleep(ns: u64) void {
    if (comptime sim_enabled) {
        if (active_sim_hooks) |h| {
            h.sleep(h.ctx, ns);
            return;
        }
    }
    var req: posix.timespec = .{ .sec = @intCast(ns / std.time.ns_per_s), .nsec = @intCast(ns % std.time.ns_per_s) };
    var rem: posix.timespec = undefined;
    while (posix.errno(system.nanosleep(&req, &rem)) == .INTR) req = rem;
}

/// An Io for the std.Io file calls that want one: blocking, single
/// threaded, process-wide.
pub fn io() std.Io {
    return std.Io.Threaded.global_single_threaded.io();
}

var process_environ: std.process.Environ = .empty;

/// The environment the process started with, from main's init: children
/// spawned through threadedIo get it, and find programs on its PATH.
pub fn setEnviron(e: std.process.Environ) void {
    process_environ = e;
}

var threaded: std.Io.Threaded = undefined;
var threaded_state = std.atomic.Value(u8).init(0);

/// An Io that can run tasks concurrently, which std's name lookup and
/// connect (one attempt per address, the first to connect wins), its HTTP
/// client and its child processes need; made on first use.
pub fn threadedIo() std.Io {
    if (threaded_state.load(.acquire) != 2) {
        if (threaded_state.cmpxchgStrong(0, 1, .acquire, .monotonic) == null) {
            threaded = .init(std.heap.page_allocator, .{ .environ = process_environ });
            threaded_state.store(2, .release);
        } else while (threaded_state.load(.acquire) != 2) std.atomic.spinLoopHint();
    }
    return threaded.io();
}

/// std.Thread.Mutex in 0.15: std.Io.Mutex on the process-wide Io.
pub const Mutex = struct {
    m: std.Io.Mutex = .init,

    pub fn lock(self: *Mutex) void {
        self.m.lockUncancelable(io());
    }
    pub fn unlock(self: *Mutex) void {
        self.m.unlock(io());
    }
    pub fn tryLock(self: *Mutex) bool {
        return self.m.tryLock();
    }
};

/// std.Thread.Condition in 0.15: std.Io.Condition on the process-wide Io.
pub const Condition = struct {
    c: std.Io.Condition = .init,

    pub fn wait(self: *Condition, mutex: *Mutex) void {
        self.c.waitUncancelable(io(), &mutex.m);
    }
    /// error.Timeout after timeout_ns without a signal.
    pub fn timedWait(self: *Condition, mutex: *Mutex, timeout_ns: u64) error{Timeout}!void {
        self.c.waitTimeout(io(), &mutex.m, .{ .duration = .{ .raw = .fromNanoseconds(@intCast(timeout_ns)), .clock = .awake } }) catch |e| switch (e) {
            error.Timeout => return error.Timeout,
            error.Canceled => unreachable,
        };
    }
    pub fn signal(self: *Condition) void {
        self.c.signal(io());
    }
    pub fn broadcast(self: *Condition) void {
        self.c.broadcast(io());
    }
};
