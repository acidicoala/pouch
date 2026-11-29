//! Process-level utilities: environment variables, a filesystem-existence check,
//! a fatal `panic`, and an error dialog. (Wine detection lives in `win.isWine`.)
//!
//! Every piece diverges per OS — Windows goes through Win32, other targets through
//! libc / stderr — so the whole surface is dispatched through `impl` below. (`std`
//! gives library code no general environment access: `std.process` hands the environment
//! only to `main`, so we read it directly.)

const builtin = @import("builtin");
const std = @import("std");
const logger = @import("logger.zig");
const testutil = @import("testutil.zig");

const log = std.log.scoped(.pouch);

/// Reading an env var can fail to allocate the owned copy, or (on Windows) hit a
/// key that isn't valid UTF-8. A missing variable is reported as `null`, not an error.
pub const GetEnvError = error{ OutOfMemory, InvalidUtf8 };

/// Setting an env var adds OS rejection to the above.
pub const SetEnvError = error{ OutOfMemory, InvalidUtf8, EnvSetFailed };

/// The value of environment variable `key`, owned by the caller, or `null` if unset.
pub fn getEnv(gpa: std.mem.Allocator, key: []const u8) GetEnvError!?[]u8 {
    return impl.getEnv(gpa, key);
}

/// Set environment variable `key` to `value` in this process's environment.
pub fn setEnv(gpa: std.mem.Allocator, key: []const u8, value: []const u8) SetEnvError!void {
    return impl.setEnv(gpa, key, value);
}

/// Whether something exists at `path`, relative to the current directory. A path that cannot be
/// accessed — absent or unreachable — reads as not existing.
pub fn exists(io: std.Io, path: []const u8) bool {
    std.Io.Dir.cwd().access(io, path, .{}) catch return false;
    return true;
}

/// Surface a fatal error to the user: a modal dialog on Windows, a stderr line
/// elsewhere — and on non-Windows only when the console is enabled (silent by default
/// for injected use, mirroring the logger). Best-effort — never fails, never blocks
/// longer than the OS call.
pub fn errorBox(title: []const u8, message: []const u8) void {
    impl.errorBox(title, message);
}

/// Log `fmt`/`args` as a fatal error, surface it via `errorBox`, then abort.
pub fn panic(comptime fmt: []const u8, args: anytype) noreturn {
    var buf: [1024]u8 = undefined;
    const msg = std.mem.print(&buf, fmt, args) catch "pouch: panic (message too long to format)";
    log.err("panic: {s}", .{msg});
    errorBox("Panic", msg);
    std.process.abort();
}

const impl = switch (builtin.target.os.tag) {
    .windows => Windows,
    else => Posix,
};

const Windows = struct {
    extern "kernel32" fn GetEnvironmentVariableW(
        name: [*:0]const u16,
        buffer: ?[*]u16,
        size: u32,
    ) callconv(.winapi) u32;
    extern "kernel32" fn SetEnvironmentVariableW(
        name: [*:0]const u16,
        value: ?[*:0]const u16,
    ) callconv(.winapi) i32;
    extern "user32" fn MessageBoxW(
        hwnd: ?*anyopaque,
        text: [*:0]const u16,
        caption: [*:0]const u16,
        flags: u32,
    ) callconv(.winapi) i32;

    const MB_OK: u32 = 0x0000;
    const MB_ICONERROR: u32 = 0x0010;

    fn getEnv(gpa: std.mem.Allocator, key: []const u8) GetEnvError!?[]u8 {
        const wkey = try std.unicode.utf8ToUtf16LeAllocZ(gpa, key);
        defer gpa.free(wkey);

        // First call sizes the buffer (chars incl. NUL); 0 means the var is unset.
        const needed = GetEnvironmentVariableW(wkey, null, 0);
        if (needed == 0) return null;

        const wbuf = try gpa.alloc(u16, needed);
        defer gpa.free(wbuf);
        const got = GetEnvironmentVariableW(wkey, wbuf.ptr, needed);
        // On success `got` excludes the NUL (so got < needed). A `got > wbuf.len` means
        // the variable grew between the sizing and the read — the buffer is now too small
        // and nothing usable was written; report unset rather than slice out of bounds.
        if (got > wbuf.len) return null;
        return try std.unicode.wtf16LeToWtf8Alloc(gpa, wbuf[0..got]);
    }

    fn setEnv(gpa: std.mem.Allocator, key: []const u8, value: []const u8) SetEnvError!void {
        const wkey = try std.unicode.utf8ToUtf16LeAllocZ(gpa, key);
        defer gpa.free(wkey);
        const wval = try std.unicode.utf8ToUtf16LeAllocZ(gpa, value);
        defer gpa.free(wval);
        if (SetEnvironmentVariableW(wkey, wval) == 0) return error.EnvSetFailed;
    }

    fn errorBox(title: []const u8, message: []const u8) void {
        var tbuf: [512]u16 = undefined;
        var mbuf: [4096]u16 = undefined;
        const t = utf16z(&tbuf, title) orelse return;
        const m = utf16z(&mbuf, message) orelse return;
        _ = MessageBoxW(null, m, t, MB_OK | MB_ICONERROR);
    }

    /// NUL-terminate `s` as UTF-16 in `buf`, or `null` if it doesn't fit or isn't
    /// valid UTF-8. A UTF-16 unit count never exceeds the UTF-8 byte count, so
    /// `s.len < buf.len` guarantees room for the conversion plus the terminator.
    fn utf16z(buf: []u16, s: []const u8) ?[*:0]const u16 {
        if (s.len >= buf.len) return null;
        const n = std.unicode.utf8ToUtf16Le(buf[0 .. buf.len - 1], s) catch return null;
        buf[n] = 0;
        return buf[0..n :0].ptr;
    }
};

const Posix = struct {
    extern "c" fn setenv(name: [*:0]const u8, value: [*:0]const u8, overwrite: c_int) c_int;

    fn getEnv(gpa: std.mem.Allocator, key: []const u8) GetEnvError!?[]u8 {
        const k = try gpa.dupeSentinel(u8, key, 0);
        defer gpa.free(k);
        const val = std.c.getenv(k) orelse return null;
        return try gpa.dupe(u8, std.mem.span(val));
    }

    fn setEnv(gpa: std.mem.Allocator, key: []const u8, value: []const u8) SetEnvError!void {
        const k = try gpa.dupeSentinel(u8, key, 0);
        defer gpa.free(k);
        const v = try gpa.dupeSentinel(u8, value, 0);
        defer gpa.free(v);
        if (setenv(k, v, 1) != 0) return error.EnvSetFailed;
    }

    fn errorBox(title: []const u8, message: []const u8) void {
        // No GTK dependency — a stderr line is the Linux dialog, emitted only once the
        // console is enabled so an injected library stays silent in a host's helpers.
        if (!logger.consoleEnabled()) return;
        std.debug.print("[{s}] {s}\n", .{ title, message });
    }
};

test "exists reports a present then a missing path" {
    const io = std.Options.debug_io;
    const name = "pouch_exists_probe.tmp";
    const f = try std.Io.Dir.cwd().createFile(io, name, .{});
    f.close(io);
    try std.testing.expect(exists(io, name));
    try std.Io.Dir.cwd().deleteFile(io, name);
    try std.testing.expect(!exists(io, name));
}

test "getEnv returns null for an unset variable" {
    const v = try getEnv(std.testing.allocator, "POUCH_DEFINITELY_UNSET_VARIABLE_XYZ");
    try std.testing.expectEqual(@as(?[]u8, null), v);
}

test "setEnv then getEnv round-trips a value" {
    const gpa = std.testing.allocator;
    try setEnv(gpa, "POUCH_TEST_ROUNDTRIP", "hello-pouch");
    const v = (try getEnv(gpa, "POUCH_TEST_ROUNDTRIP")) orelse return error.TestExpectedSet;
    defer gpa.free(v);
    try std.testing.expectEqualStrings("hello-pouch", v);
}

test "Linux: errorBox is silent on stderr until the console is enabled" {
    if (builtin.target.os.tag != .linux) return error.SkipZigTest;
    if (builtin.target.os.tag == .linux) {
        var cap = testutil.StderrCapture.init("pouch_errorbox_test") orelse return error.SkipZigTest;
        defer cap.deinit();
        defer logger.setConsoleEnabled(false); // restore the process-wide default

        var buf: [64]u8 = undefined;

        // Disabled: not a byte reaches stderr.
        logger.setConsoleEnabled(false);
        errorBox("Title", "boom");
        try std.testing.expectEqual(@as(usize, 0), cap.read(&buf));

        // Enabled: the dialog line is written.
        logger.setConsoleEnabled(true);
        errorBox("Title", "boom");
        try std.testing.expect(cap.read(&buf) > 0);
    }
}
