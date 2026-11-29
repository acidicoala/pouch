//! Watch dynamic-library load events and dispatch callbacks by module name.
//!
//! A `Listener` owns a set of name→callback entries. When a library whose filename
//! stem matches an entry's `name` is loaded, the entry's callback fires; returning
//! `true` removes that entry (one-shot). The name match is case-insensitive on
//! Windows, case-sensitive elsewhere.
//!
//! This file is the portable contract: the `Registry`/`Listener` core and the name-matching
//! logic. The OS arm — installing the loader's load notification and enumerating already-mapped
//! modules — lives in `linux.zig` (the dynamic linker's debug rendezvous) / `windows.zig`
//! (`LdrRegisterDllNotification` + PEB walk). Both observe loads without interposing on the
//! loader's own call path, so a watched host's library resolution is never altered.

const builtin = @import("builtin");
const std = @import("std");

pub const Error = error{ OutOfMemory, RegistrationFailed };

/// Invoked with the loaded module's base handle and the caller's `context`.
/// Return `true` to remove the entry after this call (one-shot).
pub const Callback = *const fn (module: ?*anyopaque, context: ?*anyopaque) bool;

/// A name→callback registration. `name` is matched against a loaded library's
/// filename stem (no directory, no extension).
pub const Entry = struct {
    name: []const u8,
    callback: Callback,
    context: ?*anyopaque = null,
};

/// The filename stem of `path`: drop everything up to the last path separator,
/// then drop a trailing extension (but not a leading dot, so `.bashrc` stays whole).
pub fn pathStem(path: []const u8) []const u8 {
    var start: usize = 0;
    for (path, 0..) |ch, i| {
        if (ch == '/' or ch == '\\') start = i + 1;
    }
    const base = path[start..];

    var dot: ?usize = null;
    for (base, 0..) |ch, i| {
        if (ch == '.' and i != 0) dot = i;
    }
    return if (dot) |d| base[0..d] else base;
}

fn nameMatches(name: []const u8, stem: []const u8) bool {
    return if (builtin.target.os.tag == .windows)
        std.ascii.eqlIgnoreCase(name, stem)
    else
        std.mem.eql(u8, name, stem);
}

/// The portable core: an owned set of entries and the matching/dispatch logic,
/// independent of any OS notification mechanism (so it unit-tests on every target).
const Registry = struct {
    gpa: std.mem.Allocator,
    entries: std.ArrayList(OwnedEntry),

    const OwnedEntry = struct { name: []u8, callback: Callback, context: ?*anyopaque };

    fn init(gpa: std.mem.Allocator, entries: []const Entry) Error!Registry {
        var list: std.ArrayList(OwnedEntry) = .empty;
        errdefer {
            for (list.items) |e| gpa.free(e.name);
            list.deinit(gpa);
        }
        try list.ensureTotalCapacityPrecise(gpa, entries.len);
        for (entries) |e| {
            const name = try gpa.dupe(u8, e.name);
            list.appendAssumeCapacity(.{ .name = name, .callback = e.callback, .context = e.context });
        }
        return .{ .gpa = gpa, .entries = list };
    }

    fn deinit(self: *Registry) void {
        for (self.entries.items) |e| self.gpa.free(e.name);
        self.entries.deinit(self.gpa);
    }

    /// Fire every entry matching `path`'s stem, removing the one-shot ones.
    fn dispatch(self: *Registry, module: ?*anyopaque, path: []const u8) void {
        const stem = pathStem(path);
        var i: usize = 0;
        while (i < self.entries.items.len) {
            const e = self.entries.items[i];
            if (nameMatches(e.name, stem) and e.callback(module, e.context)) {
                self.gpa.free(self.entries.items[i].name);
                _ = self.entries.orderedRemove(i);
            } else {
                i += 1;
            }
        }
    }
};

const impl = switch (builtin.target.os.tag) {
    .windows => @import("windows.zig"),
    .linux => @import("linux.zig"),
    else => @compileError("lib_events: unsupported OS"),
};

/// An installed listener. Heap-allocated so its address is stable for use as the OS notification
/// context. The caller owns it; `deinit` unregisters and frees.
pub const Listener = struct {
    gpa: std.mem.Allocator,
    registry: Registry,
    cookie: ?*anyopaque = null, // the OS registration handle (Windows)

    pub fn init(gpa: std.mem.Allocator, entries: []const Entry) Error!*Listener {
        const self = try gpa.create(Listener);
        errdefer gpa.destroy(self);
        self.* = .{ .gpa = gpa, .registry = try Registry.init(gpa, entries) };
        errdefer self.registry.deinit();
        try impl.register(self);
        return self;
    }

    pub fn deinit(self: *Listener) void {
        impl.unregister(self);
        self.registry.deinit();
        self.gpa.destroy(self);
    }

    /// Fire every entry matching `path`'s stem against `module`. The OS arm calls this from its
    /// load notification and its already-mapped enumeration.
    pub fn dispatch(self: *Listener, module: ?*anyopaque, path: []const u8) void {
        self.registry.dispatch(module, path);
    }
};

// ─── tests ──────────────────────────────────────────────────────────────────

test {
    _ = impl; // pull the active OS arm's tests
}

/// A counting callback shared by the portable and OS-specific test suites: removes its
/// entry once `hits` reaches `remove_after`.
pub const CountCtx = struct {
    hits: u32 = 0,
    remove_after: u32,
    pub fn cb(module: ?*anyopaque, context: ?*anyopaque) bool {
        _ = module;
        const c: *CountCtx = @ptrCast(@alignCast(context.?));
        c.hits += 1;
        return c.hits >= c.remove_after;
    }
};

test "pathStem strips directory and a single trailing extension" {
    try std.testing.expectEqualStrings("target", pathStem("/usr/lib/target.so"));
    try std.testing.expectEqualStrings("target", pathStem("C:\\Windows\\System32\\target.dll"));
    try std.testing.expectEqualStrings("target", pathStem("target.dll"));
    try std.testing.expectEqualStrings("target", pathStem("target"));
    try std.testing.expectEqualStrings("lib.so", pathStem("lib.so.1"));
    try std.testing.expectEqualStrings(".bashrc", pathStem(".bashrc"));
}

test "dispatch fires matching entries and removes one-shot ones" {
    const gpa = std.testing.allocator;
    var ctx = CountCtx{ .remove_after = 2 };
    var reg = try Registry.init(gpa, &.{
        .{ .name = "target", .callback = CountCtx.cb, .context = &ctx },
    });
    defer reg.deinit();

    reg.dispatch(null, "/usr/lib/target.so"); // hit 1 — kept
    try std.testing.expectEqual(@as(usize, 1), reg.entries.items.len);
    reg.dispatch(null, "target.dll"); // hit 2 — removed
    try std.testing.expectEqual(@as(usize, 0), reg.entries.items.len);
    reg.dispatch(null, "target.dll"); // no entries left — no-op

    try std.testing.expectEqual(@as(u32, 2), ctx.hits);
}

test "dispatch ignores non-matching libraries" {
    const gpa = std.testing.allocator;
    var ctx = CountCtx{ .remove_after = 1 };
    var reg = try Registry.init(gpa, &.{
        .{ .name = "wanted", .callback = CountCtx.cb, .context = &ctx },
    });
    defer reg.deinit();

    reg.dispatch(null, "C:\\x\\other.dll");
    reg.dispatch(null, "/lib/unrelated.so");
    try std.testing.expectEqual(@as(u32, 0), ctx.hits);
}

test "name match is case-insensitive on Windows only" {
    const gpa = std.testing.allocator;
    var ctx = CountCtx{ .remove_after = 999 };
    var reg = try Registry.init(gpa, &.{
        .{ .name = "Target", .callback = CountCtx.cb, .context = &ctx },
    });
    defer reg.deinit();

    reg.dispatch(null, "target.dll"); // stem "target" vs name "Target"
    const expected: u32 = if (builtin.target.os.tag == .windows) 1 else 0;
    try std.testing.expectEqual(expected, ctx.hits);
}
