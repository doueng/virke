const std = @import("std");

// virke: the Zig code the boatyard's projects share (snabb, tern, segel,
// skal, roder). One package, one module per body of code:
//
//   sys    the std.posix wrappers Zig 0.16 removed, clocks, sleep and Io
//
// and virke-guard, which fails a project that reaches into another
// project's source (tools/guard.zig). A consumer adds virke to build.zig.zon
// (zig fetch --save git+https://...#<commit>), imports a module and runs the
// guard with its tests:
//
//   const virke = b.dependency("virke", .{ .target = target, .optimize = optimize });
//   mod.addImport("sys", virke.module("sys"));
//   test_step.dependOn(@import("virke").guard(b, virke, &.{}));
//
//   zig build test     every module's tests, with and without libc, and the guard's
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

    const test_step = b.step("test", "every module's tests and the guard's");
    for (modules) |m| {
        _ = b.addModule(m.name, .{
            .root_source_file = b.path(m.root),
            .target = target,
            .optimize = optimize,
        });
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

    // The guard runs on the build machine, whatever the consumer targets.
    const guard_mod = b.createModule(.{
        .root_source_file = b.path("tools/guard.zig"),
        .target = b.graph.host,
        .optimize = .ReleaseSafe,
    });
    const guard_exe = b.addExecutable(.{ .name = "virke-guard", .root_module = guard_mod });
    b.installArtifact(guard_exe);
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = guard_mod })).step);
    // test/guard/clean passes; test/guard/reaching breaks each rule once.
    const clean = b.addRunArtifact(guard_exe);
    clean.addDirectoryArg(b.path("test/guard/clean"));
    clean.addDirectoryArg(b.path("src"));
    clean.addArgs(&.{ "--allow-path", "deps/allowed" });
    clean.expectExitCode(0);
    test_step.dependOn(&clean.step);
    const reaching = b.addRunArtifact(guard_exe);
    reaching.addDirectoryArg(b.path("test/guard/reaching"));
    reaching.addDirectoryArg(b.path("src"));
    reaching.expectExitCode(1);
    for ([_][]const u8{
        "zon: build.zig.zon: dependency by path \"../other\"",
        "zon: build.zig.zon: dependency by file:// URL",
        "import: src/main.zig: \"../../other/src/x.zig\" is outside the project",
        "import: src/main.zig: \"../../other/clj/core.clj\" is outside the project",
        "build: build.zig: \"../snabb/runtime/main.zig\" names another checkout",
        "copy: src/sys.zig: repeats virke's sys.zig",
    }) |want| reaching.expectStdErrMatch(want);
    test_step.dependOn(&reaching.step);
}

/// The step that runs virke-guard over the calling project: add it to the
/// project's test step. `allow_paths` lists build.zig.zon path dependencies
/// still allowed while a project moves to pinned packages.
pub fn guard(b: *std.Build, virke: *std.Build.Dependency, allow_paths: []const []const u8) *std.Build.Step {
    const run = b.addRunArtifact(virke.artifact("virke-guard"));
    run.setName("virke-guard");
    run.addDirectoryArg(b.path("."));
    run.addDirectoryArg(virke.path("src"));
    for (allow_paths) |p| run.addArgs(&.{ "--allow-path", p });
    // Its input is the whole tree, so it runs every time; it takes milliseconds.
    run.has_side_effects = true;
    return &run.step;
}
