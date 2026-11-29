//! Temporarily make existing code pages writable for in-place patching, then restore
//! the prior protection; `flushIcache` publishes a code write so the CPU runs the new
//! bytes.
//!
//! Windows reports and restores the previous protection via VirtualProtect. Linux has
//! no syscall to query a page's current protection, so it reads /proc/self/maps to
//! recover it, adds write for the patch, then `restore` re-applies the saved protection
//! — leaving the page as it was found (e.g. r-x) rather than permanently writable.

const builtin = @import("builtin");
const std = @import("std");

const log = std.log.scoped(.hook);

pub const Error = error{ProtectionFailed};

const impl = switch (builtin.target.os.tag) {
    .windows => @import("windows.zig"),
    .linux => @import("linux.zig"),
    else => @compileError("hook/mem_protect: unsupported OS"),
};

/// Token returned by `makeWritable`, consumed by `restore`.
pub const Saved = impl.Saved;

/// Make the page(s) covering [addr, addr+len) writable and executable.
pub fn makeWritable(addr: usize, len: usize) Error!Saved {
    return impl.makeWritable(addr, len);
}

/// Undo a previous `makeWritable`, re-applying the protection it saved.
pub fn restore(addr: usize, len: usize, saved: Saved) Error!void {
    return impl.restore(addr, len, saved);
}

/// Bytes readable from `addr` within its containing mapping, capped at `max` (0 if
/// `addr` is not in a readable mapping). Lets a caller bound a read so it can't run off
/// the end of a mapping into adjacent unmapped memory. If the OS can't be introspected,
/// returns `max` (degrades to the unbounded read rather than failing the operation).
pub fn readableExtent(addr: usize, max: usize) usize {
    return impl.readableExtent(addr, max);
}

/// Flush the instruction cache for `[addr, addr+len)` after writing code there.
/// x86/x64 keep the i-cache coherent for same-core self-modification, so this is a
/// no-op off Windows; on Windows it issues the documented `FlushInstructionCache`.
pub fn flushIcache(addr: usize, len: usize) void {
    impl.flushIcache(addr, len);
}

/// Overwrite `[addr, addr+bytes.len)` under a transient writable window, restoring the
/// page's prior protection afterward. A failed `makeWritable` is propagated (nothing was
/// written); a failed `restore` is logged at warn and swallowed (the write landed, but
/// the page is left W^X-weakened). Does not flush the i-cache — a code patch should call
/// `flushIcache` afterward.
pub fn patch(addr: usize, bytes: []const u8) Error!void {
    const saved = try makeWritable(addr, bytes.len);
    @memcpy(@as([*]u8, @ptrFromInt(addr))[0..bytes.len], bytes);
    restore(addr, bytes.len, saved) catch |e| {
        log.warn("mem_protect.patch: protection not restored (page left W^X-weakened): {t}", .{e});
    };
}

test {
    _ = impl; // pull the active OS arm's tests
}

test "makeWritable then restore round-trips a write" {
    const page = try std.heap.page_allocator.alloc(u8, std.heap.pageSize());
    defer std.heap.page_allocator.free(page);

    const saved = try makeWritable(@intFromPtr(page.ptr), 1);
    page[0] = 0x42;
    try restore(@intFromPtr(page.ptr), 1, saved);

    try std.testing.expectEqual(@as(u8, 0x42), page[0]);
}
