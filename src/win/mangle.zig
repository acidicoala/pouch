//! MSVC stdcall name mangling. It is pure ABI arithmetic, so it is available on every target:
//! the exports generator may run on Linux to emit Windows `.def` files.

const std = @import("std");

/// Total stdcall argument footprint: each parameter occupies a 4-byte stack slot,
/// rounded up. This is the `N` in the `_Name@N` decoration.
pub fn stdcallArgBytes(Fn: type) usize {
    var total: usize = 0;
    inline for (@typeInfo(Fn).@"fn".param_types) |param_type| {
        total += std.mem.alignForward(usize, @sizeOf(param_type.?), 4);
    }
    return total;
}

/// Write the MSVC stdcall decoration `_Name@ByteCount` into `buf`.
pub fn msvcStdcallMangle(buf: []u8, name: []const u8, arg_bytes: usize) error{NoSpaceLeft}![]u8 {
    return std.mem.print(buf, "_{s}@{d}", .{ name, arg_bytes });
}

/// Comptime convenience: the decorated name for `name` given its function type.
pub fn mangleStdcall(comptime name: []const u8, Fn: type) []const u8 {
    return std.fmt.comptimePrint("_{s}@{d}", .{ name, stdcallArgBytes(Fn) });
}

test "msvcStdcallMangle formats _Name@bytes" {
    var buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("_Foo@12", try msvcStdcallMangle(&buf, "Foo", 12));
    try std.testing.expectEqualStrings("_Bar@0", try msvcStdcallMangle(&buf, "Bar", 0));
}

test "stdcallArgBytes rounds each argument up to a 4-byte slot" {
    try std.testing.expectEqual(@as(usize, 12), stdcallArgBytes(fn (u32, u32, u32) callconv(.c) void));
    try std.testing.expectEqual(@as(usize, 8), stdcallArgBytes(fn (u8, u16) callconv(.c) void));
    try std.testing.expectEqual(@as(usize, 0), stdcallArgBytes(fn () callconv(.c) void));
}

test "mangleStdcall composes name and arg size at comptime" {
    const decorated = comptime mangleStdcall("MyFunc", fn (u32, u32, u32) callconv(.c) void);
    try std.testing.expectEqualStrings("_MyFunc@12", decorated);
}
