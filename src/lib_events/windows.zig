//! Windows arm of `lib_events`: observe library loads via `LdrRegisterDllNotification`
//! (the OS notification carries a user `Context`, through which the owning `*Listener` is
//! threaded, so no module-level state is needed) and enumerate already-mapped modules via
//! the PEB loader list. Only imported on Windows (through `lib_events.zig`'s `impl` switch).

const std = @import("std");
const win = @import("../win.zig");
const lib = @import("../lib/lib.zig");
const events = @import("lib_events.zig");

const Listener = events.Listener;
const Error = events.Error;

const path_buf_len = 2048;

pub fn register(listener: *Listener) Error!void {
    var cookie: ?*anyopaque = null;
    if (!win.dll_notification.register(&onNotification, listener, &cookie)) {
        return error.RegistrationFailed;
    }
    listener.cookie = cookie;
    enumerateLoaded(listener);
}

pub fn unregister(listener: *Listener) void {
    win.dll_notification.unregister(listener.cookie orelse return);
    listener.cookie = null;
}

fn onNotification(
    reason: win.dll_notification.Reason,
    data: *const win.dll_notification.Data,
    context: ?*anyopaque,
) callconv(.winapi) void {
    if (reason != .LOADED) return;
    const listener: *Listener = @ptrCast(@alignCast(context orelse return));
    const full_name = data.Loaded.FullDllName;
    const buffer = full_name.Buffer orelse return;
    const count = full_name.Length / 2;

    // Convert on the stack — allocating under the loader lock invites deadlock.
    // 3 UTF-8 bytes per UTF-16 unit is the worst case; skip pathological lengths.
    if (count * 3 > path_buf_len) return;
    var buf: [path_buf_len]u8 = undefined;
    const n = std.unicode.utf16LeToUtf8(&buf, buffer[0..count]) catch return;
    listener.dispatch(data.Loaded.DllBase, buf[0..n]);
}

/// Dispatch every module already mapped when `listener` registers — the load notification
/// only fires for *future* loads, so without this a target mapped before registration is
/// missed. Walks the PEB loader list; each entry's image base stands in for the `DllBase` a
/// notification would carry. The main image reports its exe path, which simply won't match a
/// watched DLL stem.
fn enumerateLoaded(listener: *Listener) void {
    win.iterateModules(listener, struct {
        fn each(m: win.LoadedModule, l: *Listener) void {
            if (m.wide_path.len * 3 > path_buf_len) return; // skip pathological lengths
            var buf: [path_buf_len]u8 = undefined;
            const n = std.unicode.utf16LeToUtf8(&buf, m.wide_path) catch return;
            if (n == 0) return; // a nameless module can't match a watched stem
            l.dispatch(@ptrFromInt(m.base), buf[0..n]);
        }
    }.each);
}

test "Listener fires for a library loaded after registration" {
    const gpa = std.testing.allocator;

    // Pick a real system DLL that isn't loaded yet, so loading it triggers a fresh
    // notification (LdrRegisterDllNotification doesn't fire for already-mapped DLLs).
    const candidates = [_][:0]const u8{ "winmm.dll", "wsock32.dll", "imagehlp.dll", "winhttp.dll" };
    var dll: ?[]const u8 = null;
    inline for (candidates) |name| {
        if (dll == null and win.getModuleHandle(name.ptr) == null) {
            dll = name;
        }
    }
    const chosen = dll orelse return error.SkipZigTest; // all already loaded — can't test deterministically

    var ctx = events.CountCtx{ .remove_after = 1 };
    var listener = try Listener.init(gpa, &.{
        .{ .name = events.pathStem(chosen), .callback = events.CountCtx.cb, .context = &ctx },
    });
    defer listener.deinit();

    var loaded = try lib.DynLib.open(chosen);
    defer loaded.close();

    try std.testing.expectEqual(@as(u32, 1), ctx.hits);
}

test "Listener enumerates an already-mapped module on registration" {
    const gpa = std.testing.allocator;

    // ntdll.dll is always already mapped, so init's enumeration must dispatch it to a
    // watcher named for its stem (case-insensitive on Windows).
    var ctx = events.CountCtx{ .remove_after = 999 }; // never one-shot: count every match
    var listener = try Listener.init(gpa, &.{
        .{ .name = "ntdll", .callback = events.CountCtx.cb, .context = &ctx },
    });
    defer listener.deinit();

    try std.testing.expect(ctx.hits >= 1);
}
