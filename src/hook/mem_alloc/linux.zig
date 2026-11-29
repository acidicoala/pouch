//! Linux arm of `hook/mem_alloc`: anonymous mmap for plain executable blocks, and a ±2GB
//! near allocation that walks /proc/self/maps and claims the first fitting gap with
//! MAP_FIXED_NOREPLACE.

const std = @import("std");
const proc_maps = @import("../proc_maps.zig");
const mem_alloc = @import("mem_alloc.zig");

const ProtectError = mem_alloc.ProtectError;
const linux = std.os.linux;

pub fn allocExec(len: usize) error{OutOfMemory}![]u8 {
    return std.posix.mmap(
        null,
        len,
        .{ .READ = true, .WRITE = true }, // RW now; `protectExec` adds EXEC after the write
        .{ .TYPE = .PRIVATE, .ANONYMOUS = true },
        -1,
        0,
    ) catch error.OutOfMemory;
}

pub fn protectExec(mem: []u8) ProtectError!void {
    // mprotect rounds the range up to whole pages; an mmap'd block is page-aligned.
    if (linux.mprotect(mem.ptr, mem.len, .{ .READ = true, .EXEC = true }) != 0) {
        return error.ProtectionFailed;
    }
}

pub fn freeExec(mem: []u8) void {
    std.posix.munmap(@alignCast(mem));
}

pub fn allocExecNear(target: usize, len: usize) error{OutOfMemory}![]u8 {
    const page = std.heap.pageSize();
    const map_len = std.mem.alignForward(usize, len, page);

    // The x64 FF25 entry jump reaches its 8-byte holder through a rel32, so the
    // block must land within ±2GB of the patch site, page-aligned to the mmap grain.
    const floor: usize = 0x10000; // nothing maps below the default mmap_min_addr
    const bounds = mem_alloc.nearBounds(target);
    const low = @max(std.mem.alignForward(usize, bounds.low, page), floor);
    const high = std.mem.alignBackward(usize, bounds.high, page);
    if (low >= high or high - low < map_len) return error.OutOfMemory;

    return mapNear(low, high, map_len) orelse error.OutOfMemory;
}

/// Claim `map_len` writable bytes in the first free gap within [low, high), reading
/// /proc/self/maps (mappings listed in ascending order). `MAP_FIXED_NOREPLACE`
/// maps at the exact address or fails without disturbing an existing mapping, so
/// a lost race just falls through to the next gap. Placement mirrors the Windows
/// legacy walk's first-free-region choice; the out-of-line translation path
/// covers any RIP-relative op left too far from its data by that placement.
fn mapNear(low: usize, high: usize, map_len: usize) ?[]u8 {
    var it = proc_maps.Iterator.open() orelse return null;
    defer it.close();

    var prev_end = low;
    while (it.next()) |entry| {
        if (claim(prev_end, @min(entry.start, high), map_len)) |mem| return mem;
        if (entry.end > prev_end) prev_end = entry.end;
        if (prev_end >= high) return null; // past the window — no gaps left
    }
    return claim(prev_end, high, map_len); // gap after the last mapping
}

/// mmap `map_len` writable bytes at `gap_lo` if [gap_lo, gap_hi) is big enough.
fn claim(gap_lo: usize, gap_hi: usize, map_len: usize) ?[]u8 {
    if (gap_hi <= gap_lo or gap_hi - gap_lo < map_len) return null;
    return std.posix.mmap(
        @ptrFromInt(gap_lo),
        map_len,
        .{ .READ = true, .WRITE = true }, // RW now; `protectExec` adds EXEC after the write
        .{ .TYPE = .PRIVATE, .ANONYMOUS = true, .FIXED_NOREPLACE = true },
        -1,
        0,
    ) catch null;
}
