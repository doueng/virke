//! virke-guard ROOT VIRKE_SRC [--allow-path PATH]...
//!
//! Fails (exit 1) when the project at ROOT reaches into another project's
//! source instead of depending on a package:
//!
//!   zon       a build.zig.zon dependency by .path (other than an allowed
//!             one) or by a file:// URL, rather than a pinned .url and .hash
//!   import    an @import or @embedFile whose path leaves ROOT
//!   build     a build.zig string that names another checkout: "../..."
//!             or ".../projects/..."
//!   copy      a .zig file that repeats most of a virke module (VIRKE_SRC)
//!             instead of importing it
//!
//! Build products, caches and fetched packages are skipped.
const std = @import("std");

const skipped_dirs = [_][]const u8{ ".zig-cache", "zig-out", "zig-pkg", "deps", ".jj", ".jj-workspaces", ".git", "build", "rel", "node_modules" };

/// A module line counts toward a copy when it is this long and not a comment.
const min_line = 20;
/// A file is a copy when it holds this share of a module's lines.
const copy_share = 0.5;

const Module = struct { name: []const u8, lines: std.StringHashMapUnmanaged(void) };

var failures: usize = 0;

fn fail(comptime rule: []const u8, file: []const u8, comptime fmt: []const u8, args: anytype) void {
    failures += 1;
    std.debug.print("virke-guard: " ++ rule ++ ": {s}: " ++ fmt ++ "\n", .{file} ++ args);
}

fn significant(line: []const u8) ?[]const u8 {
    const t = std.mem.trim(u8, line, " \t\r");
    if (t.len < min_line or std.mem.startsWith(u8, t, "//")) return null;
    return t;
}

fn skippedDir(path: []const u8) bool {
    var it = std.mem.splitScalar(u8, path, '/');
    while (it.next()) |part| for (skipped_dirs) |d| if (std.mem.eql(u8, part, d)) return true;
    return false;
}

/// Whether `target`, relative to the directory of `file` (itself relative
/// to ROOT), leaves ROOT.
pub fn escapes(file: []const u8, target: []const u8) bool {
    if (std.mem.startsWith(u8, target, "/")) return true;
    var depth: isize = @intCast(std.mem.count(u8, file, "/"));
    var it = std.mem.splitScalar(u8, target, '/');
    while (it.next()) |part| {
        if (std.mem.eql(u8, part, "..")) {
            depth -= 1;
            if (depth < 0) return true;
        } else if (!std.mem.eql(u8, part, ".") and part.len > 0) depth += 1;
    }
    return false;
}

/// The path dependencies of a build.zig.zon that are not allowed, and
/// file:// URLs.
pub fn checkZon(file: []const u8, text: []const u8, allowed: []const []const u8) void {
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (std.mem.indexOf(u8, line, ".path = \"")) |i| {
            const rest = line[i + 9 ..];
            const p = rest[0 .. std.mem.indexOfScalar(u8, rest, '"') orelse rest.len];
            for (allowed) |a| {
                if (std.mem.eql(u8, a, p)) break;
            } else fail("zon", file, "dependency by path \"{s}\"; pin a .url and .hash", .{p});
        }
        if (std.mem.indexOf(u8, line, "\"file://") != null)
            fail("zon", file, "dependency by file:// URL", .{});
    }
}

/// @import and @embedFile paths that leave ROOT.
pub fn checkImports(file: []const u8, text: []const u8) void {
    for ([_][]const u8{ "@import(\"", "@embedFile(\"" }) |call| {
        var i: usize = 0;
        while (std.mem.indexOfPos(u8, text, i, call)) |at| {
            const start = at + call.len;
            const end = std.mem.indexOfScalarPos(u8, text, start, '"') orelse break;
            const target = text[start..end];
            if (std.mem.indexOfScalar(u8, target, '/') != null and escapes(file, target))
                fail("import", file, "\"{s}\" is outside the project; depend on its package", .{target});
            i = end;
        }
    }
}

/// build.zig strings that name another checkout.
pub fn checkBuild(file: []const u8, text: []const u8) void {
    var it = std.mem.splitScalar(u8, text, '"');
    var inside = false;
    while (it.next()) |s| : (inside = !inside) {
        if (!inside) continue;
        if (std.mem.startsWith(u8, s, "../") or std.mem.indexOf(u8, s, "/projects/") != null)
            fail("build", file, "\"{s}\" names another checkout; depend on its package", .{s});
    }
}

/// Whether `text` repeats most of `module`'s lines.
pub fn isCopy(module: *const Module, text: []const u8) bool {
    var hits: usize = 0;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        const t = significant(line) orelse continue;
        if (module.lines.contains(t)) hits += 1;
    }
    const total: f64 = @floatFromInt(module.lines.count());
    return total > 0 and @as(f64, @floatFromInt(hits)) >= copy_share * total;
}

pub fn loadModule(gpa: std.mem.Allocator, name: []const u8, text: []const u8) !Module {
    var m: Module = .{ .name = name, .lines = .empty };
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| if (significant(line)) |t| try m.lines.put(gpa, t, {});
    return m;
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(gpa);
    if (args.len < 3) {
        std.debug.print("usage: virke-guard ROOT VIRKE_SRC [--allow-path PATH]...\n", .{});
        std.process.exit(2);
    }
    var allowed: std.ArrayList([]const u8) = .empty;
    var a: usize = 3;
    while (a + 1 < args.len and std.mem.eql(u8, args[a], "--allow-path")) : (a += 2) try allowed.append(gpa, args[a + 1]);

    const cwd = std.Io.Dir.cwd();
    var modules: std.ArrayList(Module) = .empty;
    {
        var src = try cwd.openDir(io, args[2], .{ .iterate = true });
        defer src.close(io);
        var it = src.iterate();
        while (try it.next(io)) |e| {
            if (e.kind != .file or !std.mem.endsWith(u8, e.name, ".zig")) continue;
            const name = try gpa.dupe(u8, e.name);
            const text = try src.readFileAlloc(io, name, gpa, .limited(1 << 24));
            try modules.append(gpa, try loadModule(gpa, name, text));
        }
    }

    var root = try cwd.openDir(io, args[1], .{ .iterate = true });
    defer root.close(io);
    var walker = try root.walk(gpa);
    defer walker.deinit();
    var files: usize = 0;
    while (try walker.next(io)) |e| {
        if (e.kind != .file or skippedDir(e.path)) continue;
        const is_zig = std.mem.endsWith(u8, e.basename, ".zig");
        const is_zon = std.mem.eql(u8, e.basename, "build.zig.zon");
        if (!is_zig and !is_zon) continue;
        const path = try gpa.dupe(u8, e.path);
        const text = try e.dir.readFileAlloc(io, e.basename, gpa, .limited(1 << 26));
        files += 1;
        if (is_zon) {
            checkZon(path, text, allowed.items);
            continue;
        }
        checkImports(path, text);
        if (std.mem.eql(u8, e.basename, "build.zig")) checkBuild(path, text);
        for (modules.items) |*m| if (isCopy(m, text))
            fail("copy", path, "repeats virke's {s}; import virke's module instead", .{m.name});
    }
    // Silent when clean, as a build step should be.
    if (failures > 0) {
        std.debug.print("virke-guard: {d} problems in {d} files\n", .{ failures, files });
        std.process.exit(1);
    }
}

test "escapes: a path leaves the root only by more .. than depth" {
    try std.testing.expect(!escapes("src/a.zig", "../b.zig"));
    try std.testing.expect(escapes("src/a.zig", "../../b.zig"));
    try std.testing.expect(escapes("build.zig", "../snabb/runtime/main.zig"));
    try std.testing.expect(!escapes("src/x/a.zig", "./../y/../b.zig"));
    try std.testing.expect(escapes("a.zig", "/etc/x.zig"));
}

test "copy: most of a module's lines is a copy, a few shared lines are not" {
    const gpa = std.testing.allocator;
    var m = try loadModule(gpa, "sys.zig", "pub fn close(fd: fd_t) void {\n    _ = system.close(fd);\n}\npub fn write(fd: fd_t, bytes: []const u8) Error!usize {\n");
    defer m.lines.deinit(gpa);
    try std.testing.expect(isCopy(&m, "pub fn close(fd: fd_t) void {\npub fn write(fd: fd_t, bytes: []const u8) Error!usize {\n"));
    try std.testing.expect(!isCopy(&m, "pub fn close(fd: fd_t) void {\nconst other_line_here = 1234567;\n"));
}
