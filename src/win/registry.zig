//! String values in the Windows registry.

const builtin = @import("builtin");
const std = @import("std");
const Error = @import("../win.zig").Error;

/// A predefined registry root. Values are the well-known `HKEY_*` handle constants.
pub const Hive = enum(usize) {
    classes_root = 0x8000_0000,
    current_user = 0x8000_0001,
    local_machine = 0x8000_0002,
    users = 0x8000_0003,
    current_config = 0x8000_0005,
};

/// Read a `REG_SZ` value as an owned UTF-8 string, or `null` if the key/value is absent.
pub fn registryReadString(
    gpa: std.mem.Allocator,
    hive: Hive,
    subkey: []const u8,
    value: []const u8,
) Error!?[]u8 {
    return impl.registryReadString(gpa, hive, subkey, value);
}

/// Create/update a `REG_SZ` value (creating the subkey if needed).
pub fn registryWriteString(
    gpa: std.mem.Allocator,
    hive: Hive,
    subkey: []const u8,
    value: []const u8,
    data: []const u8,
) Error!void {
    return impl.registryWriteString(gpa, hive, subkey, value, data);
}

/// Delete a single value. Absent value/key is treated as success (idempotent).
pub fn registryDeleteValue(
    gpa: std.mem.Allocator,
    hive: Hive,
    subkey: []const u8,
    value: []const u8,
) Error!void {
    return impl.registryDeleteValue(gpa, hive, subkey, value);
}

/// Delete an (empty) subkey. Absent key is treated as success (idempotent).
pub fn registryDeleteKey(gpa: std.mem.Allocator, hive: Hive, subkey: []const u8) Error!void {
    return impl.registryDeleteKey(gpa, hive, subkey);
}

const impl = switch (builtin.target.os.tag) {
    .windows => Windows,
    else => Unsupported,
};

const Windows = struct {
    const RRF_RT_REG_SZ: u32 = 0x0000_0002;
    const REG_SZ: u32 = 1;
    const ERROR_SUCCESS: i32 = 0;
    const ERROR_FILE_NOT_FOUND: i32 = 2;

    extern "advapi32" fn RegGetValueW(
        hkey: *anyopaque,
        subkey: ?[*:0]const u16,
        value: ?[*:0]const u16,
        flags: u32,
        value_type: ?*u32,
        data: ?*anyopaque,
        data_size: ?*u32,
    ) callconv(.winapi) i32;
    extern "advapi32" fn RegSetKeyValueW(
        hkey: *anyopaque,
        subkey: ?[*:0]const u16,
        value: ?[*:0]const u16,
        value_type: u32,
        data: ?*const anyopaque,
        data_size: u32,
    ) callconv(.winapi) i32;
    extern "advapi32" fn RegDeleteKeyValueW(
        hkey: *anyopaque,
        subkey: ?[*:0]const u16,
        value: ?[*:0]const u16,
    ) callconv(.winapi) i32;
    extern "advapi32" fn RegDeleteKeyW(
        hkey: *anyopaque,
        subkey: [*:0]const u16,
    ) callconv(.winapi) i32;

    fn key(hive: Hive) *anyopaque {
        return @ptrFromInt(@backingInt(hive));
    }

    fn registryReadString(
        gpa: std.mem.Allocator,
        hive: Hive,
        subkey: []const u8,
        value: []const u8,
    ) Error!?[]u8 {
        const wsub = try std.unicode.utf8ToUtf16LeAllocZ(gpa, subkey);
        defer gpa.free(wsub);
        const wval = try std.unicode.utf8ToUtf16LeAllocZ(gpa, value);
        defer gpa.free(wval);

        var size: u32 = 0;
        switch (RegGetValueW(key(hive), wsub, wval, RRF_RT_REG_SZ, null, null, &size)) {
            ERROR_SUCCESS => {},
            ERROR_FILE_NOT_FOUND => return null,
            else => return error.RegistryFailed,
        }

        const wbuf = try gpa.alloc(u16, size / 2);
        defer gpa.free(wbuf);
        if (RegGetValueW(key(hive), wsub, wval, RRF_RT_REG_SZ, null, wbuf.ptr, &size) != ERROR_SUCCESS) {
            return error.RegistryFailed;
        }

        // `size` is the byte count incl. the NUL terminator RegGetValueW guarantees.
        const trimmed = std.mem.trimEnd(u16, wbuf[0 .. size / 2], &[_]u16{0});
        return try std.unicode.wtf16LeToWtf8Alloc(gpa, trimmed);
    }

    fn registryWriteString(
        gpa: std.mem.Allocator,
        hive: Hive,
        subkey: []const u8,
        value: []const u8,
        data: []const u8,
    ) Error!void {
        const wsub = try std.unicode.utf8ToUtf16LeAllocZ(gpa, subkey);
        defer gpa.free(wsub);
        const wval = try std.unicode.utf8ToUtf16LeAllocZ(gpa, value);
        defer gpa.free(wval);
        const wdata = try std.unicode.utf8ToUtf16LeAllocZ(gpa, data);
        defer gpa.free(wdata);

        const cb: u32 = @intCast((wdata.len + 1) * 2); // bytes incl. NUL
        if (RegSetKeyValueW(key(hive), wsub, wval, REG_SZ, wdata.ptr, cb) != ERROR_SUCCESS) {
            return error.RegistryFailed;
        }
    }

    fn registryDeleteValue(
        gpa: std.mem.Allocator,
        hive: Hive,
        subkey: []const u8,
        value: []const u8,
    ) Error!void {
        const wsub = try std.unicode.utf8ToUtf16LeAllocZ(gpa, subkey);
        defer gpa.free(wsub);
        const wval = try std.unicode.utf8ToUtf16LeAllocZ(gpa, value);
        defer gpa.free(wval);
        switch (RegDeleteKeyValueW(key(hive), wsub, wval)) {
            ERROR_SUCCESS, ERROR_FILE_NOT_FOUND => {},
            else => return error.RegistryFailed,
        }
    }

    fn registryDeleteKey(gpa: std.mem.Allocator, hive: Hive, subkey: []const u8) Error!void {
        const wsub = try std.unicode.utf8ToUtf16LeAllocZ(gpa, subkey);
        defer gpa.free(wsub);
        switch (RegDeleteKeyW(key(hive), wsub)) {
            ERROR_SUCCESS, ERROR_FILE_NOT_FOUND => {},
            else => return error.RegistryFailed,
        }
    }
};

const Unsupported = struct {
    fn registryReadString(_: std.mem.Allocator, _: Hive, _: []const u8, _: []const u8) Error!?[]u8 {
        return error.Unsupported;
    }
    fn registryWriteString(_: std.mem.Allocator, _: Hive, _: []const u8, _: []const u8, _: []const u8) Error!void {
        return error.Unsupported;
    }
    fn registryDeleteValue(_: std.mem.Allocator, _: Hive, _: []const u8, _: []const u8) Error!void {
        return error.Unsupported;
    }
    fn registryDeleteKey(_: std.mem.Allocator, _: Hive, _: []const u8) Error!void {
        return error.Unsupported;
    }
};

test "registry string value write/read/delete round-trips under HKCU" {
    if (builtin.target.os.tag != .windows) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    const sub = "Software\\pouch_test";

    try registryWriteString(gpa, .current_user, sub, "TestValue", "pouch-data");

    const read = (try registryReadString(gpa, .current_user, sub, "TestValue")) orelse
        return error.TestExpectedValue;
    defer gpa.free(read);
    try std.testing.expectEqualStrings("pouch-data", read);

    try registryDeleteValue(gpa, .current_user, sub, "TestValue");
    try std.testing.expectEqual(
        @as(?[]u8, null),
        try registryReadString(gpa, .current_user, sub, "TestValue"),
    );
    try registryDeleteKey(gpa, .current_user, sub);
}
