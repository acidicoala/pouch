//! Executable-memory allocation for the hook engine, under a W^X discipline: a block
//! is born writable-but-not-executable, the caller writes the trampoline into it, then
//! `protectExec` flips it to read-execute once — a page is never simultaneously
//! writable and executable. `allocExecNear` additionally lands the block within ±2GB of
//! a patch site so an x64 `FF25 rel32` entry jump can reach its 8-byte address holder.
//! Windows uses VirtualAlloc2 with a VirtualQuery legacy fallback; Linux walks
//! /proc/self/maps and maps the first fitting gap with MAP_FIXED_NOREPLACE.

const builtin = @import("builtin");
const std = @import("std");

const impl = switch (builtin.target.os.tag) {
    .windows => @import("windows.zig"),
    .linux => @import("linux.zig"),
    else => @compileError("hook/mem_alloc: unsupported OS"),
};

// Half-width of the x64 entry jump's ±2GB reach, less the ~512KB slack PolyHook leaves
// so a holder near the edge still resolves. The `FF25 rel32` reaches its 8-byte holder
// only within this distance of the patch site; both OS arms place the block accordingly.
const near_half_window: usize = 0x7ff8_0000;

/// Saturating `[target - near_half_window, target + near_half_window]` — the raw reach
/// window before any per-OS page / allocation-granularity clamping.
pub fn nearBounds(target: usize) struct { low: usize, high: usize } {
    return .{
        .low = target -| near_half_window,
        .high = if (target > std.math.maxInt(usize) - near_half_window) std.math.maxInt(usize) else target + near_half_window,
    };
}

/// Errors from flipping a block to read-execute.
pub const ProtectError = error{ProtectionFailed};

/// Allocate `len` bytes of readable/writable (not yet executable) memory for a
/// trampoline. Write the code, then `protectExec` to make it runnable.
pub fn allocExec(len: usize) error{OutOfMemory}![]u8 {
    return impl.allocExec(len);
}

/// Allocate `len` writable (not yet executable) bytes within ±2GB of `target`, for a
/// trampoline; `protectExec` makes it runnable. The x64 detour's `FF25 rel32` jump and
/// its 8-byte address holder must sit within that window of the patch site (the `rel32`
/// reaches no farther). On x86 the window is moot — an `E9 rel32` reaches the whole
/// 32-bit space — so any page qualifies.
pub fn allocExecNear(target: usize, len: usize) error{OutOfMemory}![]u8 {
    return impl.allocExecNear(target, len);
}

/// Flip a block from `allocExec` / `allocExecNear` to read-execute, completing the
/// W^X handoff: writable while being built, executable (no longer writable) once run.
pub fn protectExec(mem: []u8) ProtectError!void {
    return impl.protectExec(mem);
}

/// Free memory from `allocExec` / `allocExecNear`.
pub fn freeExec(mem: []u8) void {
    impl.freeExec(mem);
}

test {
    _ = impl; // pull the active OS arm's tests
}

test "allocExecNear lands within 2GB of the target and flips writable->executable" {
    if (builtin.target.cpu.arch != .x86_64) return error.SkipZigTest; // ±2GB constraint is x64-only
    const target = @intFromPtr(&allocExecNear); // a code address in this module
    const mem = try allocExecNear(target, 64);
    defer freeExec(mem);

    const got = @intFromPtr(mem.ptr);
    const delta = if (got > target) got - target else target - got;
    try std.testing.expect(delta <= 0x7fff_ffff); // within ±2GB of the patch site

    mem[0] = 0x90; // writable: the write must not fault
    try protectExec(mem); // and the block flips to read-execute cleanly
}

test "protectExec yields runnable code after the write" {
    // mov eax, 42 ; ret  — identical encoding on x86 and x86_64, so this exercises the
    // W^X handoff (write while RW, run once RX) on every matrix target.
    const code = [_]u8{ 0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3 };
    const mem = try allocExec(code.len);
    defer freeExec(mem);
    @memcpy(mem[0..code.len], &code);
    try protectExec(mem);

    const Fn = *const fn () callconv(.c) i32;
    try std.testing.expectEqual(@as(i32, 42), @as(Fn, @ptrCast(mem.ptr))());
}
