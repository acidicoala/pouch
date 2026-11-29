//! Process and virtual-memory queries, process creation, and the large-stack runner.

const builtin = @import("builtin");
const std = @import("std");
const module = @import("module.zig");
const util = @import("../util.zig");
const Error = @import("../win.zig").Error;

/// Whether a user-mode debugger is attached to this process.
pub fn isDebuggerPresent() bool {
    return impl.isDebuggerPresent();
}

/// This process's id (0 off Windows).
pub fn currentProcessId() u32 {
    return impl.currentProcessId();
}

/// Whether this process is running under Wine. Always `false` off Windows.
pub fn isWine() bool {
    return impl.isWine();
}

/// Stack reserve of the fiber that `onLargeStack` runs on.
pub const large_stack_bytes = 16 * 1024 * 1024;

/// Run `func(context)` on a stack of `large_stack_bytes`, and return when it returns.
/// A file operation of Zig's std on Windows needs hundreds of KiB of stack, and a Debug build
/// more than 1 MiB, but a game's threads often have only 1 MiB. On Windows, `func` runs on a
/// fiber of this thread: the switch creates no thread, so it is safe under the loader lock. If
/// the fiber cannot be made, and on other systems, `func` runs on the current stack.
pub fn onLargeStack(context: anytype, comptime func: fn (@TypeOf(context)) void) void {
    const Context = @TypeOf(context);
    const Job = struct {
        context: Context,
        fn run(erased: *anyopaque) void {
            const job: *@This() = @ptrCast(@alignCast(erased));
            func(job.context);
        }
    };
    var job: Job = .{ .context = context };
    impl.onLargeStack(&job, Job.run);
}

/// Pseudo-handle for the current process.
pub fn currentProcess() std.os.windows.HANDLE {
    return std.os.windows.GetCurrentProcess();
}

/// Launch `command_line` as a fully detached process (no console inheritance); true on
/// success. Both child handles are closed immediately — fire-and-forget.
pub fn createDetachedProcess(gpa: std.mem.Allocator, command_line: []const u8) Error!bool {
    return impl.createDetachedProcess(gpa, command_line);
}

/// The Windows system directory (e.g. `C:\Windows\System32`) as owned UTF-8, or null.
pub fn systemDirectory(gpa: std.mem.Allocator) Error!?[]u8 {
    return impl.systemDirectory(gpa);
}

/// A trimmed view of `VirtualQuery`'s result for the page containing `address`.
pub const MemoryInfo = struct {
    base: usize,
    region_size: usize,
    state: State,
    protect: u32,

    pub const State = enum(u32) {
        committed = 0x1000,
        reserved = 0x2000,
        free = 0x10000,
        _,
    };
};

/// Query the memory region containing `address`, or `null` if the query fails.
pub fn virtualQuery(address: ?*const anyopaque) ?MemoryInfo {
    return impl.virtualQuery(address);
}

const impl = switch (builtin.target.os.tag) {
    .windows => Windows,
    else => Unsupported,
};

const Windows = struct {
    extern "kernel32" fn IsDebuggerPresent() callconv(.winapi) i32;
    extern "kernel32" fn IsThreadAFiber() callconv(.winapi) i32;
    extern "kernel32" fn ConvertThreadToFiber(param: ?*anyopaque) callconv(.winapi) ?*anyopaque;
    extern "kernel32" fn ConvertFiberToThread() callconv(.winapi) i32;
    extern "kernel32" fn CreateFiberEx(
        commit_bytes: usize,
        reserve_bytes: usize,
        flags: u32,
        start: *const fn (?*anyopaque) callconv(.winapi) void,
        param: ?*anyopaque,
    ) callconv(.winapi) ?*anyopaque;
    extern "kernel32" fn SwitchToFiber(fiber: *anyopaque) callconv(.winapi) void;
    extern "kernel32" fn DeleteFiber(fiber: *anyopaque) callconv(.winapi) void;
    extern "kernel32" fn VirtualQuery(
        address: ?*const anyopaque,
        buffer: *MEMORY_BASIC_INFORMATION,
        length: usize,
    ) callconv(.winapi) usize;

    const MEMORY_BASIC_INFORMATION = extern struct {
        BaseAddress: ?*anyopaque,
        AllocationBase: ?*anyopaque,
        AllocationProtect: u32,
        RegionSize: usize,
        State: u32,
        Protect: u32,
        Type: u32,
    };
    extern "kernel32" fn GetSystemDirectoryW(buffer: [*]u16, size: u32) callconv(.winapi) u32;
    extern "kernel32" fn CloseHandle(handle: *anyopaque) callconv(.winapi) i32;
    extern "kernel32" fn CreateProcessW(
        app: ?[*:0]const u16,
        cmdline: ?[*:0]u16,
        proc_attr: ?*anyopaque,
        thread_attr: ?*anyopaque,
        inherit: i32,
        flags: u32,
        env: ?*anyopaque,
        cwd: ?[*:0]const u16,
        startup: *std.os.windows.STARTUPINFOW,
        info: *ProcessInformation,
    ) callconv(.winapi) i32;

    const ProcessInformation = extern struct {
        hProcess: ?*anyopaque,
        hThread: ?*anyopaque,
        dwProcessId: u32,
        dwThreadId: u32,
    };

    fn isDebuggerPresent() bool {
        return IsDebuggerPresent() != 0;
    }

    fn currentProcessId() u32 {
        return std.os.windows.GetCurrentProcessId();
    }

    fn isWine() bool {
        return module.moduleProc("ntdll.dll", "wine_get_version") != null;
    }

    const FiberJob = struct {
        context: *anyopaque,
        func: *const fn (*anyopaque) void,
        caller: *anyopaque,
    };

    fn onLargeStack(context: *anyopaque, func: *const fn (*anyopaque) void) void {
        // A thread that is not a fiber yet becomes one for the switch, and changes back after.
        const converted = IsThreadAFiber() == 0;
        const caller = if (converted)
            ConvertThreadToFiber(null) orelse return func(context)
        else
            std.os.windows.teb().NtTib.DUMMYUNIONNAME.FiberData;
        defer if (converted) {
            _ = ConvertFiberToThread();
        };

        var job: FiberJob = .{ .context = context, .func = func, .caller = caller };
        const fiber = CreateFiberEx(0, large_stack_bytes, 0, &fiberMain, &job) orelse return func(context);
        SwitchToFiber(fiber);
        DeleteFiber(fiber);
    }

    fn fiberMain(param: ?*anyopaque) callconv(.winapi) void {
        const job: *FiberJob = @ptrCast(@alignCast(param));
        job.func(job.context);
        // A fiber must never return: that ends the thread. Switch back instead.
        SwitchToFiber(job.caller);
        unreachable;
    }

    fn virtualQuery(address: ?*const anyopaque) ?MemoryInfo {
        var mem_info: MEMORY_BASIC_INFORMATION = undefined;
        if (VirtualQuery(address, &mem_info, @sizeOf(MEMORY_BASIC_INFORMATION)) == 0) return null;
        return .{
            .base = @intFromPtr(mem_info.BaseAddress),
            .region_size = mem_info.RegionSize,
            .state = @fromBackingInt(@intCast(mem_info.State)),
            .protect = mem_info.Protect,
        };
    }

    fn createDetachedProcess(gpa: std.mem.Allocator, command_line: []const u8) Error!bool {
        const wcmd = try std.unicode.utf8ToUtf16LeAllocZ(gpa, command_line);
        defer gpa.free(wcmd);
        var startup = std.mem.zeroes(std.os.windows.STARTUPINFOW);
        startup.cb = @sizeOf(std.os.windows.STARTUPINFOW);
        var info: ProcessInformation = undefined;
        const detached_process: u32 = 0x0000_0008;
        const ok = CreateProcessW(null, wcmd.ptr, null, null, 0, detached_process, null, null, &startup, &info) != 0;
        if (ok) {
            if (info.hThread) |h| _ = CloseHandle(h);
            if (info.hProcess) |h| _ = CloseHandle(h);
        }
        return ok;
    }

    fn systemDirectory(gpa: std.mem.Allocator) Error!?[]u8 {
        var buf: [260]u16 = undefined; // MAX_PATH
        const n = GetSystemDirectoryW(&buf, buf.len);
        // Success returns the length excluding the NUL (so at most buf.len - 1); a return
        // of buf.len is the "buffer too small, needed this many incl. NUL" signal, not a fit.
        if (n == 0 or n >= buf.len) return null;
        return try std.unicode.wtf16LeToWtf8Alloc(gpa, buf[0..n]);
    }
};

const Unsupported = struct {
    fn isDebuggerPresent() bool {
        return false;
    }
    fn currentProcessId() u32 {
        return 0;
    }
    fn isWine() bool {
        return false;
    }
    fn onLargeStack(context: *anyopaque, func: *const fn (*anyopaque) void) void {
        func(context);
    }
    fn virtualQuery(_: ?*const anyopaque) ?MemoryInfo {
        return null;
    }
    fn createDetachedProcess(_: std.mem.Allocator, _: []const u8) Error!bool {
        return error.Unsupported;
    }
    fn systemDirectory(_: std.mem.Allocator) Error!?[]u8 {
        return error.Unsupported;
    }
};

test "currentProcessId is nonzero on Windows" {
    if (builtin.target.os.tag != .windows) return error.SkipZigTest;
    try std.testing.expect(currentProcessId() != 0);
}

test "isWine reflects the execution environment" {
    if (builtin.target.os.tag != .windows) return error.SkipZigTest;
    // The build sets POUCH_EXPECT_WINE when it runs this Windows binary on a
    // non-Windows host (always via Wine); native Windows runs leave it unset.
    const gpa = std.testing.allocator;
    const flag = try util.getEnv(gpa, "POUCH_EXPECT_WINE");
    defer if (flag) |f| gpa.free(f);
    try std.testing.expectEqual(flag != null, isWine());
}

test "onLargeStack runs the function to completion with a stack larger than 1 MiB" {
    const Result = struct { sum: u64 = 0, stack_base: usize = 0 };
    const Probe = struct {
        fn run(result: *Result) void {
            // 2 MiB of locals overflow a 1 MiB stack, so this passes only on the large stack.
            var buf: [2 * 1024 * 1024]u8 = undefined;
            @memset(&buf, 0x5a);
            std.mem.doNotOptimizeAway(&buf);
            var sum: u64 = 0;
            for (buf[0..4096]) |b| sum += b;
            result.sum = sum;
            result.stack_base = stackBase();
        }
        fn stackBase() usize {
            if (builtin.target.os.tag != .windows) return 0;
            return @intFromPtr(std.os.windows.teb().NtTib.StackBase);
        }
    };
    var result: Result = .{};
    onLargeStack(&result, Probe.run);
    try std.testing.expectEqual(@as(u64, 0x5a * 4096), result.sum);
    // On Windows the function ran on the fiber's stack, not on the thread's own stack.
    if (builtin.target.os.tag == .windows) try std.testing.expect(result.stack_base != Probe.stackBase());

    // The thread is back on its own stack, and a second call works too.
    result = .{};
    onLargeStack(&result, Probe.run);
    try std.testing.expectEqual(@as(u64, 0x5a * 4096), result.sum);
}

test "virtualQuery reports a committed region for a live address" {
    if (builtin.target.os.tag != .windows) return error.SkipZigTest;
    var x: u32 = 42;
    const info = virtualQuery(&x) orelse return error.TestUnexpectedNull;
    try std.testing.expectEqual(MemoryInfo.State.committed, info.state);
    try std.testing.expect(info.base <= @intFromPtr(&x));
    // isDebuggerPresent must at least return without faulting.
    _ = isDebuggerPresent();
}

test "Windows: createDetachedProcess succeeds for a real command, fails for a bogus one" {
    if (builtin.target.os.tag != .windows) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    try std.testing.expect(try createDetachedProcess(gpa, "cmd.exe /c exit"));
    try std.testing.expect(!try createDetachedProcess(gpa, "pouch-no-such-program-xyz.exe"));
}

test "Windows: systemDirectory resolves to the System32 path" {
    if (builtin.target.os.tag != .windows) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    const dir = (try systemDirectory(gpa)) orelse return error.TestUnexpectedResult;
    defer gpa.free(dir);
    try std.testing.expect(std.ascii.findIgnoreCase(dir, "system32") != null);
}
