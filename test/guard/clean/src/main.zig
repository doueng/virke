const sys = @import("sys");
const util = @import("util/util.zig");
const sibling = @import("../src/util/util.zig");
// A comment may name /run/user/1000 or "/sys/fs/bpf/x"; only code is checked.
const not_live = "/runner/x";
const quote = '"';
const moved = "/tmp/run/x";
