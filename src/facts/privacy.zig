//! Non-negotiable privacy & secret hygiene filter for virke.facts.
//! Enforced both at producer emit time and in factd ingest validation.
const std = @import("std");

/// Attributes that are strictly forbidden from ever entering the append-only fact store.
const forbidden_attrs = [_]struct { ns: []const u8, name: []const u8 }{
    .{ .ns = "roder", .name = "raw-key" },
    .{ .ns = "roder", .name = "keystroke" },
    .{ .ns = "roder", .name = "key-seq" },
    .{ .ns = "clip", .name = "text" },
    .{ .ns = "clip", .name = "payload" },
    .{ .ns = "clip", .name = "content" },
    .{ .ns = "proc", .name = "cmdline" },
    .{ .ns = "proc", .name = "argv" },
    .{ .ns = "proc", .name = "environ" },
    .{ .ns = "eko", .name = "audio" },
    .{ .ns = "eko", .name = "transcript" },
};

/// Case-insensitive secret markers rejected in attribute names or environment keys.
const secret_substrings = [_][]const u8{
    "token",
    "secret",
    "password",
    "passwd",
    "apikey",
    "api_key",
    "api-key",
    "private_key",
    "private-key",
    "credential",
    "cookie",
    "bearer",
    "osc7577",
};

/// Explicit environment allowlist for skal checkpoints.
const allowed_env_keys = [_][]const u8{
    "PWD",
    "GUIX_ENVIRONMENT",
    "TERM",
    "EDITOR",
    "WAYLAND_DISPLAY",
    "SHELL",
    "LANG",
    "COLORTERM",
    "KAJ_PANE",
    "XDG_SESSION_TYPE",
};

fn containsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0 or needle.len > haystack.len) return false;
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        var match = true;
        for (needle, 0..) |nc, j| {
            if (std.ascii.toLower(haystack[i + j]) != std.ascii.toLower(nc)) {
                match = false;
                break;
            }
        }
        if (match) return true;
    }
    return false;
}

/// Returns true if the (ns, name) attribute is allowed to be stored in virke.facts.
pub fn isAttrAllowed(ns: []const u8, name: []const u8) bool {
    if (name.len == 0) return false;
    for (forbidden_attrs) |f| {
        if (std.mem.eql(u8, ns, f.ns) and std.mem.eql(u8, name, f.name)) return false;
    }
    for (secret_substrings) |s| {
        if (containsIgnoreCase(ns, s) or containsIgnoreCase(name, s)) return false;
    }
    return true;
}

/// Returns true if an environment variable name is on the explicit skal allowlist.
pub fn isAllowedEnvKey(key: []const u8) bool {
    for (allowed_env_keys) |k| {
        if (std.mem.eql(u8, key, k)) return true;
    }
    return false;
}

/// Returns true if a key/name looks like a secret holder (for env/header scrubbing).
pub fn isSecretKey(key: []const u8) bool {
    for (secret_substrings) |s| {
        if (containsIgnoreCase(key, s)) return true;
    }
    if (containsIgnoreCase(key, "_key") or containsIgnoreCase(key, "-key") or std.ascii.eqlIgnoreCase(key, "key")) {
        return true;
    }
    return false;
}

/// Returns true if a window class/title indicates a sensitive prompt where roder
/// must pause even aggregate latency timing emission.
pub fn isSensitiveFocus(class: []const u8, title: []const u8) bool {
    const sensitive = [_][]const u8{
        "pinentry",
        "polkit",
        "ssh-askpass",
        "greeter",
        "gtkgreet",
        "segel-lock",
        "password",
        "1password",
        "bitwarden",
        "keepass",
    };
    for (sensitive) |s| {
        if (containsIgnoreCase(class, s) or containsIgnoreCase(title, s)) return true;
    }
    return false;
}

/// Scrubs query strings and fragments from URLs that contain auth/session markers
/// or belong to auth/banking/OAuth hosts. Returns a slice of `out`.
pub fn scrubUrl(url: []const u8, out: []u8) []const u8 {
    const sensitive_url_markers = [_][]const u8{
        "token=",
        "code=",
        "key=",
        "session=",
        "auth=",
        "access_token",
        "id_token",
        "oauth",
        "login",
        "signin",
        "accounts.google.",
        "bankid",
        "bank",
        "checkout",
    };
    var should_strip = false;
    for (sensitive_url_markers) |m| {
        if (containsIgnoreCase(url, m)) {
            should_strip = true;
            break;
        }
    }
    const end = if (should_strip) blk: {
        var cut = url.len;
        if (std.mem.indexOfScalar(u8, url, '?')) |q| cut = @min(cut, q);
        if (std.mem.indexOfScalar(u8, url, '#')) |f| cut = @min(cut, f);
        break :blk cut;
    } else url.len;
    const n = @min(end, out.len);
    @memcpy(out[0..n], url[0..n]);
    return out[0..n];
}
