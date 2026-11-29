//! Posing as a system DLL. A module renamed to a system library's file name (for example
//! `version.dll`) is loaded by any process that imports that library, with no separate loader.
//! To keep that process working, the module re-exports every function of the library and
//! forwards each one to the genuine copy in the system directory. One module can pose as any
//! one of several libraries at once: a PE export table holds each name once, so the only
//! requirement is that the chosen libraries share no export name.
//!
//! This module is pure string work, so it builds on every target: the forwarder table is a
//! `.def` file emitted on the build host (often Linux) and passed to the linker. The export
//! name lists come from the consumer, read from the genuine libraries it means to pose as.
//!
//! Caveats when choosing the libraries:
//! - A library on the KnownDLLs list (`kernel32`, `user32`, `gdi32`, …) always loads from the
//!   system directory, never from the module's folder, so posing as one does nothing.
//! - A forwarder matches an import by name, so a library that games import by ordinal does not
//!   work this way.
//! - A data export (a variable, not a function) cannot be a forwarder. Leave it out of the
//!   list; a game that reads it would need the genuine library under its own name.

const std = @import("std");

/// A system library this module can pose as.
pub const SystemDll = struct {
    /// The library's file stem, for example `"version"` for `version.dll`. It names both the
    /// file the module is renamed to and the forwarder target, so it is kept verbatim.
    name: []const u8,
    /// Every function the library exports, as the importer names each one. A missing name makes
    /// a game that imports it fail to start, so the list must be complete.
    exports: []const []const u8,
};

/// The default forwarder directory. For a 32-bit process WoW64 redirects this path to
/// `SysWOW64`, so the same value serves both bitnesses.
pub const default_forward_dir = "C:/Windows/System32";

/// The complete named-export set of each library, read from the real system DLLs. The names
/// are public Windows ABI, the same on every machine. None of these libraries exports anything
/// by ordinal only, so the forwarder table is a complete stand-in. Regenerate with
/// `tools/gen_proxy_exports.zig` against a Windows `System32`.
pub const version: SystemDll = .{ .name = "version", .exports = parseList(@embedFile("system_dll_exports/version.txt")) };
pub const winhttp: SystemDll = .{ .name = "winhttp", .exports = parseList(@embedFile("system_dll_exports/winhttp.txt")) };
/// `winmm` exports one function by ordinal only — a legacy slot no importer reaches by name — so
/// the forwarder table leaves it out; every named `winmm` export is present.
pub const winmm: SystemDll = .{ .name = "winmm", .exports = parseList(@embedFile("system_dll_exports/winmm.txt")) };
/// An alternative identity. It exports the COM names `DllCanUnloadNow` and `DllGetClassObject`,
/// which `winhttp` also exports, so the two cannot share one proxy set; select one or the other.
pub const dinput8: SystemDll = .{ .name = "dinput8", .exports = parseList(@embedFile("system_dll_exports/dinput8.txt")) };
/// An alternative identity with no COM exports, so it clashes with nothing in the default set.
pub const dxgi: SystemDll = .{ .name = "dxgi", .exports = parseList(@embedFile("system_dll_exports/dxgi.txt")) };

/// The libraries one module poses as together: each a common DLL a game loads from its own
/// folder, with no named export shared between them, so the merged forwarder table links. This
/// is the set smoke self-loads as — `version`, `winhttp`, `winmm` — the C++ SmokeAPI identities.
pub const default_proxy_dlls: []const SystemDll = &.{ version, winhttp, winmm };

/// Split an embedded export list (one name per line) into names, at comptime. Blank lines and
/// trailing whitespace are ignored.
fn parseList(comptime raw: []const u8) []const []const u8 {
    @setEvalBranchQuota(100_000);
    comptime {
        var count: usize = 0;
        var counter = std.mem.tokenizeScalar(u8, raw, '\n');
        while (counter.next()) |line| {
            if (std.mem.trim(u8, line, " \t\r").len != 0) count += 1;
        }
        var arr: [count][]const u8 = undefined;
        var i: usize = 0;
        var it = std.mem.tokenizeScalar(u8, raw, '\n');
        while (it.next()) |line| {
            const trimmed = std.mem.trim(u8, line, " \t\r");
            if (trimmed.len == 0) continue;
            arr[i] = trimmed;
            i += 1;
        }
        const final = arr;
        return &final;
    }
}

/// Two libraries that export the same name, which one export table cannot hold.
pub const Duplicate = struct {
    /// The shared export name.
    name: []const u8,
    /// The `name` field of each library that exports it.
    first: []const u8,
    second: []const u8,
};

pub const DefError = std.Io.Writer.Error || error{ DuplicateExport, OutOfMemory };

/// The first export name that two libraries of `dlls` share, or null when every name across
/// them is unique. The scan is case-sensitive: Windows export names are matched exactly.
pub fn findDuplicate(gpa: std.mem.Allocator, dlls: []const SystemDll) error{OutOfMemory}!?Duplicate {
    var seen: std.StringHashMapUnmanaged([]const u8) = .empty;
    defer seen.deinit(gpa);
    for (dlls) |dll| {
        for (dll.exports) |name| {
            const gop = try seen.getOrPut(gpa, name);
            if (gop.found_existing) {
                return .{ .name = name, .first = gop.value_ptr.*, .second = dll.name };
            }
            gop.value_ptr.* = dll.name;
        }
    }
    return null;
}

/// Write a linker module-definition file that re-exports every function of every library in
/// `dlls` and forwards it to the genuine copy under `forward_dir`, for example
/// `GetFileVersionInfoA=C:/Windows/System32/version.GetFileVersionInfoA`. The target is the
/// absolute system path, not the bare stem, so a module named `version.dll` forwards to the
/// system `version.dll` and not to itself. Returns `error.DuplicateExport` when two libraries
/// share a name (see `findDuplicate`).
pub fn writeDef(
    gpa: std.mem.Allocator,
    out: *std.Io.Writer,
    dlls: []const SystemDll,
    forward_dir: []const u8,
) DefError!void {
    if (try findDuplicate(gpa, dlls)) |_| return error.DuplicateExport;
    try out.writeAll("EXPORTS\n");
    for (dlls) |dll| {
        for (dll.exports) |name| {
            try out.print("{s}={s}/{s}.{s}\n", .{ name, forward_dir, dll.name, name });
        }
    }
}

/// The name of the library in `dlls` that `self_file_name` is posing as, or null when none
/// matches. `self_file_name` is the module's own file name, with or without a directory or the
/// `.dll` suffix (for example `"VERSION.dll"` or a full path). The match ignores case, as the
/// Windows loader does, so a module mapped as `VERSION.dll` is recognized as `version`.
pub fn posingAs(self_file_name: []const u8, dlls: []const SystemDll) ?[]const u8 {
    const base = basenameStem(self_file_name);
    for (dlls) |dll| {
        if (std.ascii.eqlIgnoreCase(base, dll.name)) return dll.name;
    }
    return null;
}

/// The file stem of a path: the last path component, without its final `.dll` (or other)
/// extension. Both `/` and `\` separate components, because a Windows path may use either.
fn basenameStem(path: []const u8) []const u8 {
    var start: usize = 0;
    for (path, 0..) |c, i| {
        if (c == '/' or c == '\\') start = i + 1;
    }
    const base = path[start..];
    if (std.mem.findScalarLast(u8, base, '.')) |dot| {
        if (dot != 0) return base[0..dot];
    }
    return base;
}

const testing = std.testing;

test "writeDef forwards every export to the system copy" {
    const dlls = [_]SystemDll{
        .{ .name = "version", .exports = &.{ "GetFileVersionInfoA", "VerQueryValueW" } },
        .{ .name = "winmm", .exports = &.{"timeGetTime"} },
    };
    var aw: std.Io.Writer.Allocating = .init(testing.allocator);
    defer aw.deinit();
    try writeDef(testing.allocator, &aw.writer, &dlls, default_forward_dir);
    try testing.expectEqualStrings(
        \\EXPORTS
        \\GetFileVersionInfoA=C:/Windows/System32/version.GetFileVersionInfoA
        \\VerQueryValueW=C:/Windows/System32/version.VerQueryValueW
        \\timeGetTime=C:/Windows/System32/winmm.timeGetTime
        \\
    , aw.written());
}

test "writeDef honours a custom forward directory" {
    const dlls = [_]SystemDll{.{ .name = "dinput8", .exports = &.{"DirectInput8Create"} }};
    var aw: std.Io.Writer.Allocating = .init(testing.allocator);
    defer aw.deinit();
    try writeDef(testing.allocator, &aw.writer, &dlls, "C:/Windows/SysWOW64");
    try testing.expectEqualStrings(
        \\EXPORTS
        \\DirectInput8Create=C:/Windows/SysWOW64/dinput8.DirectInput8Create
        \\
    , aw.written());
}

test "a name shared by two libraries is a duplicate, and writeDef refuses it" {
    const dlls = [_]SystemDll{
        .{ .name = "version", .exports = &.{ "GetFileVersionInfoA", "VerQueryValueW" } },
        // winmm does not really export GetFileVersionInfoA; this is the collision case.
        .{ .name = "winmm", .exports = &.{ "timeGetTime", "GetFileVersionInfoA" } },
    };
    const dup = (try findDuplicate(testing.allocator, &dlls)).?;
    try testing.expectEqualStrings("GetFileVersionInfoA", dup.name);
    try testing.expectEqualStrings("version", dup.first);
    try testing.expectEqualStrings("winmm", dup.second);

    var aw: std.Io.Writer.Allocating = .init(testing.allocator);
    defer aw.deinit();
    try testing.expectError(error.DuplicateExport, writeDef(testing.allocator, &aw.writer, &dlls, default_forward_dir));
}

test "disjoint libraries have no duplicate" {
    const dlls = [_]SystemDll{
        .{ .name = "version", .exports = &.{"VerQueryValueW"} },
        .{ .name = "winmm", .exports = &.{"timeGetTime"} },
        .{ .name = "dinput8", .exports = &.{"DirectInput8Create"} },
    };
    try testing.expectEqual(@as(?Duplicate, null), try findDuplicate(testing.allocator, &dlls));
}

test "the default proxy set is complete and free of name clashes" {
    // Every default library has real exports and no two share a name, so the merged table links.
    for (default_proxy_dlls) |dll| try testing.expect(dll.exports.len != 0);
    try testing.expectEqual(@as(?Duplicate, null), try findDuplicate(testing.allocator, default_proxy_dlls));
    var aw: std.Io.Writer.Allocating = .init(testing.allocator);
    defer aw.deinit();
    try writeDef(testing.allocator, &aw.writer, default_proxy_dlls, default_forward_dir);
    // A known forwarder of each default library is present.
    try testing.expect(std.mem.find(u8, aw.written(), "VerQueryValueW=C:/Windows/System32/version.VerQueryValueW\n") != null);
    try testing.expect(std.mem.find(u8, aw.written(), "WinHttpOpen=C:/Windows/System32/winhttp.WinHttpOpen\n") != null);
    try testing.expect(std.mem.find(u8, aw.written(), "timeGetTime=C:/Windows/System32/winmm.timeGetTime\n") != null);
}

test "dinput8 cannot join the default set: it shares COM names with winhttp" {
    const with_dinput8 = default_proxy_dlls ++ &[_]SystemDll{dinput8};
    const dup = (try findDuplicate(testing.allocator, with_dinput8)).?;
    try testing.expect(std.mem.startsWith(u8, dup.name, "Dll"));
}

test "posingAs matches the module's own file name case-insensitively" {
    const dlls = [_]SystemDll{
        .{ .name = "version", .exports = &.{"VerQueryValueW"} },
        .{ .name = "winmm", .exports = &.{"timeGetTime"} },
    };
    try testing.expectEqualStrings("version", posingAs("VERSION.dll", &dlls).?);
    try testing.expectEqualStrings("version", posingAs("C:\\game\\version.dll", &dlls).?);
    try testing.expectEqualStrings("winmm", posingAs("/proton/pfx/winmm", &dlls).?);
    try testing.expectEqual(@as(?[]const u8, null), posingAs("steam_api64.dll", &dlls));
}
