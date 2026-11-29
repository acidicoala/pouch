//! Windows arm of `lib`: dynamic-library loading via `LoadLibraryW`, and loader queries
//! that delegate to the shared Win32 surface in `win.zig`. Only imported on Windows
//! (through `lib.zig`'s `impl` switch), so the tests need no platform guard.

const std = @import("std");
const win = @import("../win.zig");
const lib = @import("lib.zig");

const Section = lib.Section;
const Error = lib.Error;

pub const WindowsDynLib = struct {
    pub const Error = error{ FileNotFound, NameTooLong, InvalidUtf8 };

    handle: *anyopaque,

    extern "kernel32" fn LoadLibraryW(name: [*:0]const u16) callconv(.winapi) ?*anyopaque;
    extern "kernel32" fn FreeLibrary(handle: *anyopaque) callconv(.winapi) i32;

    pub fn open(path: []const u8) WindowsDynLib.Error!WindowsDynLib {
        // Size the conversion buffer to the Windows path maximum so long / `\\?\`
        // extended-length paths convert rather than being rejected at a smaller cap.
        var buf: [std.os.windows.PATH_MAX_WIDE + 1]u16 = undefined;
        if (path.len >= buf.len) return error.NameTooLong; // UTF-16 units <= UTF-8 bytes
        const n = std.unicode.utf8ToUtf16Le(buf[0 .. buf.len - 1], path) catch return error.InvalidUtf8;
        buf[n] = 0;
        const handle = LoadLibraryW(buf[0..n :0].ptr) orelse return error.FileNotFound;
        return .{ .handle = handle };
    }

    pub fn close(self: *WindowsDynLib) void {
        _ = FreeLibrary(self.handle);
        self.* = undefined;
    }

    pub fn lookup(self: *WindowsDynLib, T: type, name: [:0]const u8) ?T {
        return if (win.getProcAddress(self.handle, name.ptr)) |symbol|
            @as(T, @ptrCast(@alignCast(symbol)))
        else
            null;
    }
};

/// Image base of the module containing `address` (a PE section's runtime range is
/// `image_base + RVA`, so the image base is the equivalent of a load bias), or null.
pub fn moduleBase(address: usize) ?usize {
    return win.moduleContaining(address);
}

pub fn moduleFileName(gpa: std.mem.Allocator, module: ?*anyopaque) Error!?[]u8 {
    return win.moduleFileName(gpa, module) catch |e| switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.Unsupported,
    };
}

pub fn exeHandle() ?*anyopaque {
    return win.exeHandle();
}

pub fn getModuleHandle(name: []const u8) ?*anyopaque {
    var buf: [256]u8 = undefined;
    if (name.len >= buf.len) return null;
    @memcpy(buf[0..name.len], name);
    buf[name.len] = 0;
    return win.getModuleHandle(buf[0..name.len :0].ptr);
}

/// Runtime export resolution: the module's export table, walked by the loader.
pub fn getExport(module: *anyopaque, name: [*:0]const u8) ?*anyopaque {
    return win.getProcAddress(module, name);
}

test "DynLib loads a system library and looks up an export" {
    var dll = try lib.DynLib.open("kernel32.dll");
    defer dll.close();
    const GetCurrentProcessId = *const fn () callconv(.winapi) u32;
    const get_pid = dll.lookup(GetCurrentProcessId, "GetCurrentProcessId") orelse
        return error.TestExpectedSymbol;
    try std.testing.expect(get_pid() != 0);
}

test "getSections reads a live module's section table" {
    const base = @intFromPtr(win.exeHandle() orelse return error.SkipZigTest);
    const image: [*]const u8 = @ptrFromInt(base);
    // The headers and section table sit in the first mapped page; a generous bound suffices.
    var out: [32]Section = undefined;
    const n = lib.getSections(image[0..0x1000], ".text", &out);
    try std.testing.expect(n >= 1);
    try std.testing.expect(std.mem.startsWith(u8, out[0].name, ".text"));
    try std.testing.expect(out[0].size > 0);
    // The section's RVA + image base lands inside the module.
    try std.testing.expectEqual(base, lib.moduleBase(base + @as(usize, @intCast(out[0].addr))) orelse 0);
}

test "moduleBase finds the image base of the module containing an address" {
    const here = @intFromPtr(&moduleBase); // a code address in this module
    const base = lib.moduleBase(here) orelse return error.TestUnexpectedResult;
    try std.testing.expect(base <= here); // the image base sits at or below any address it covers
    try std.testing.expectEqual(@as(?usize, null), lib.moduleBase(0x1000)); // nothing maps the guard page
}
