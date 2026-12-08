# virke

The Zig code the boatyard's projects share: snabb, Tern, segel, skal and
roder. *Virke* is Swedish for timber, what every boat in the yard is
built from.

One Zig package, one module per body of code. A module joins only when two
or more projects use it.

| Module | What | Used by |
|---|---|---|
| `sys` | The `std.posix` wrappers Zig 0.16 removed (errno to named errors, EINTR retried), clocks, sleep, a process-wide `Io`, `Mutex` and `Condition` | snabb, Tern, segel, skal |

`virke-guard` (tools/guard.zig) fails a project that reaches into another
project's source: a build.zig.zon `.path` dependency (except ones a
project still allows while it moves to pinned packages), a `file://` URL,
an `@import` or `@embedFile` outside the project, a build.zig string naming
another checkout (`../x`, `.../projects/...`), or a file that repeats most of
a virke module.

## Using it

Pin a commit:

    zig fetch --save git+https://github.com/doueng/virke#<commit>

then in build.zig:

    const virke = b.dependency("virke", .{ .target = target, .optimize = optimize });
    mod.addImport("sys", virke.module("sys"));
    test_step.dependOn(@import("virke").guard(b, virke, &.{}));

In Guix, build the package from `guix.scm` (or a `git-fetch` origin at the
same commit) and put it in the consumer's `native-inputs`. zig-build-system
then points build.zig.zon at the store copy, so the build needs no network
and no local path.

## Versions

Semver tags (`v0.1.0`). Consumers pin a commit and its hash, so a change here
reaches a project only when that project moves its pin.

## Checks

    ./check.sh     zig fmt, then the tests in Debug and ReleaseSafe, with and without libc
    guix build -f guix.scm
