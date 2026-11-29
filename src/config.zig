//! ZON configuration files: parse a `.zon` file into a typed struct, with a missing file
//! falling back to a caller-supplied default. ZON (not JSON) because config is *our* data —
//! foreign HTTP/API bodies use `std.json`; `std.zon` parses straight into the struct.
//!
//! Parse results are allocated in the caller's `arena`: any string/slice fields point into
//! it, so the caller releases everything at once by resetting/deinit-ing the arena. There is
//! deliberately no per-field free — the missing-file default (which may hold static string
//! literals) is returned as-is and must never be individually freed.

const std = @import("std");

pub const Error = error{ OutOfMemory, ParseFailed, ReadFailed };

/// A config file far past any plausible size; larger reads fail rather than allocate wildly.
const max_bytes = 16 * 1024 * 1024;

/// Parse the ZON at `path` (cwd-relative or absolute) into `T`, allocating into `arena`. A
/// missing file yields `default`; an unreadable (but present) file is `error.ReadFailed`;
/// malformed ZON is `error.ParseFailed`.
pub fn parse(T: type, arena: std.mem.Allocator, path: []const u8, default: T) Error!T {
    const io = std.Options.debug_io;
    const src = std.Io.Dir.cwd().readFileAllocOptions(io, path, arena, .limited(max_bytes), .of(u8), 0) catch |e| switch (e) {
        error.FileNotFound => return default,
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.ReadFailed,
    };
    return fromSlice(T, arena, src);
}

/// Parse ZON `source` into `T`, allocating into `arena` — the file-free core the fixtures
/// drive directly. `source` must be NUL-terminated (`std.zon`'s requirement).
pub fn fromSlice(T: type, arena: std.mem.Allocator, source: [:0]const u8) Error!T {
    var diagnostics: std.zon.parse.Diagnostics = undefined;
    return std.zon.parse.fromSlice(T, .{
        .gpa = arena,
        .arena = arena,
        .source = source,
        .diagnostics = &diagnostics,
    }) catch |e| switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        error.ParseZon => error.ParseFailed,
    };
}

// ─── tests ──────────────────────────────────────────────────────────────────

const Cfg = struct { name: []const u8 = "default", count: u32 = 0, enabled: bool = false };

test "fromSlice parses ZON into a typed struct" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const cfg = try fromSlice(Cfg, arena.allocator(), ".{ .name = \"smoke\", .count = 7, .enabled = true }");
    try std.testing.expectEqualStrings("smoke", cfg.name);
    try std.testing.expectEqual(@as(u32, 7), cfg.count);
    try std.testing.expect(cfg.enabled);
}

test "fromSlice fills omitted fields from the struct's own defaults" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const cfg = try fromSlice(Cfg, arena.allocator(), ".{ .count = 3 }");
    try std.testing.expectEqualStrings("default", cfg.name);
    try std.testing.expectEqual(@as(u32, 3), cfg.count);
}

test "fromSlice rejects malformed ZON" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectError(error.ParseFailed, fromSlice(Cfg, arena.allocator(), ".{ .count = "));
}

test "parse returns the supplied default when the file is absent" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const cfg = try parse(Cfg, arena.allocator(), "pouch-no-such-config-xyz.zon", .{ .name = "fallback", .count = 99 });
    try std.testing.expectEqualStrings("fallback", cfg.name);
    try std.testing.expectEqual(@as(u32, 99), cfg.count);
}
