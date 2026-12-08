const std = @import("std");

// virke: the Zig code the boatyard's projects share (snabb, tern, segel,
// skal, roder). One package, one module per body of code:
//
//   sys    the std.posix wrappers Zig 0.16 removed, clocks, sleep and Io
//
// A consumer adds it to build.zig.zon (zig fetch --save git+https://...#<commit>)
// and imports a module:
//
//   const virke = b.dependency("virke", .{ .target = target, .optimize = optimize });
//   mod.addImport("sys", virke.module("sys"));
//
//   zig build test     every module's tests, with and without libc
pub fn build(b: *std.Build) void {
    // Static musl, as snabb, Tern and roder ship: the tests run anywhere,
    // in a Guix build container too.
    const target = b.standardTargetOptions(.{ .default_target = .{ .abi = .musl } });
    // A plain -Doptimize, so a consumer's b.dependency passes its own.
    const optimize = b.standardOptimizeOption(.{});

    // A module joins only when two or more projects use it.
    const modules = [_]struct { name: []const u8, root: []const u8 }{
        .{ .name = "sys", .root = "src/sys.zig" },
    };

    const test_step = b.step("test", "every module's tests");
    for (modules) |m| {
        const mod = b.addModule(m.name, .{
            .root_source_file = b.path(m.root),
            .target = target,
            .optimize = optimize,
        });
        _ = mod;
        // Each module's tests, as a consumer links it: with libc (segel,
        // tern, snabb) and without (a static musl tool like roder).
        for ([_]bool{ true, false }) |libc| {
            const t = b.addTest(.{ .root_module = b.createModule(.{
                .root_source_file = b.path(b.fmt("test/{s}_test.zig", .{m.name})),
                .target = target,
                .optimize = optimize,
                .link_libc = libc,
                .imports = &.{.{ .name = m.name, .module = b.createModule(.{
                    .root_source_file = b.path(m.root),
                    .target = target,
                    .optimize = optimize,
                    .link_libc = libc,
                }) }},
            }) });
            t.linkage = .static;
            test_step.dependOn(&b.addRunArtifact(t).step);
        }
    }
}
