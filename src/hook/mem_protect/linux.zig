//! Linux arm of `hook/mem_protect`: mprotect can't report a page's current protection, so
//! the prior protection is recovered from /proc/self/maps before adding write, then
//! re-applied by `restore`.

const std = @import("std");
const proc_maps = @import("../proc_maps.zig");
const mem_protect = @import("mem_protect.zig");

const Error = mem_protect.Error;
const linux = std.os.linux;

/// A patch never spans more than a couple of pages; cap the per-page protection
/// record defensively rather than allocate.
const max_pages = 8;

/// The protection each page in the patched range carried before `makeWritable`,
/// recovered from /proc/self/maps so `restore` can re-apply it page-by-page (mprotect
/// can't report it). Per-page because a range straddling a page boundary may cross
/// mappings with *different* protections — restoring one blanket value would clobber
/// the neighbour.
pub const Saved = struct {
    start: usize, // page-aligned address the first saved protection applies to
    prots: [max_pages]linux.PROT,
    count: usize,
};

pub fn makeWritable(addr: usize, len: usize) Error!Saved {
    const page = std.heap.pageSize();
    const start = std.mem.alignBackward(usize, addr, page);
    const end = std.mem.alignForward(usize, addr + len, page);
    const pages = (end - start) / page;
    if (pages > max_pages) return error.ProtectionFailed;

    var saved: Saved = .{ .start = start, .prots = undefined, .count = pages };
    var p = start;
    for (0..pages) |i| {
        const original = readProtection(p) orelse return error.ProtectionFailed;
        saved.prots[i] = original;
        var writable = original;
        writable.WRITE = true; // preserve READ/EXEC, add WRITE for the in-place patch
        if (linux.mprotect(@ptrFromInt(p), page, writable) != 0) return error.ProtectionFailed;
        p += page;
    }
    return saved;
}

pub fn restore(addr: usize, len: usize, saved: Saved) Error!void {
    _ = addr; // the saved token records the exact pages and their prior protections
    _ = len;
    const page = std.heap.pageSize();
    var p = saved.start;
    for (0..saved.count) |i| {
        if (linux.mprotect(@ptrFromInt(p), page, saved.prots[i]) != 0) return error.ProtectionFailed;
        p += page;
    }
}

/// See `mem_protect.readableExtent`.
pub fn readableExtent(addr: usize, max: usize) usize {
    var it = proc_maps.Iterator.open() orelse return max; // can't introspect → don't over-restrict
    defer it.close();
    while (it.next()) |entry| {
        if (addr >= entry.start and addr < entry.end) {
            if (!entry.prot.READ) return 0;
            return @min(max, entry.end - addr);
        }
    }
    return 0; // no mapping covers addr
}

pub fn flushIcache(addr: usize, len: usize) void {
    _ = addr; // x86/x64 i-cache is coherent for same-core self-modifying code
    _ = len;
}

/// The current protection of the mapping containing `addr`, read from
/// /proc/self/maps (the only way to query a page's protection on Linux), or null if
/// no mapping covers it.
fn readProtection(addr: usize) ?linux.PROT {
    var it = proc_maps.Iterator.open() orelse return null;
    defer it.close();
    while (it.next()) |entry| {
        if (addr >= entry.start and addr < entry.end) return entry.prot;
    }
    return null;
}

test "restore re-applies the page's prior (non-writable) protection" {
    const page_len = std.heap.pageSize();
    const mem = try std.posix.mmap(
        null,
        page_len,
        .{ .READ = true, .WRITE = true, .EXEC = true },
        .{ .TYPE = .PRIVATE, .ANONYMOUS = true },
        -1,
        0,
    );
    defer std.posix.munmap(mem);

    // Stamp a byte, then drop the page to r-x (no write) — a stand-in code page.
    mem[0] = 0x11;
    if (std.os.linux.mprotect(mem.ptr, mem.len, .{ .READ = true, .EXEC = true }) != 0) {
        return error.TestSetupFailed;
    }

    const addr = @intFromPtr(mem.ptr);
    const saved = try makeWritable(addr, 1);
    try std.testing.expectEqual(@as(usize, 1), saved.count);
    try std.testing.expect(saved.prots[0].READ and saved.prots[0].EXEC and !saved.prots[0].WRITE); // prior r-x
    mem[0] = 0x22; // writable now — must not fault
    try restore(addr, 1, saved);

    try std.testing.expectEqual(@as(u8, 0x22), mem[0]); // still readable
    const now = readProtection(addr) orelse return error.TestUnexpectedNull;
    try std.testing.expect(now.READ and now.EXEC and !now.WRITE); // write privilege dropped again
}

test "restore re-applies per-page protections across a page boundary" {
    const page_len = std.heap.pageSize();
    const mem = try std.posix.mmap(
        null,
        2 * page_len,
        .{ .READ = true, .WRITE = true, .EXEC = true },
        .{ .TYPE = .PRIVATE, .ANONYMOUS = true },
        -1,
        0,
    );
    defer std.posix.munmap(mem);
    const base = @intFromPtr(mem.ptr);

    // Two adjacent pages with *different* protections: page 0 r-x, page 1 r--.
    if (linux.mprotect(mem.ptr, page_len, .{ .READ = true, .EXEC = true }) != 0) {
        return error.TestSetupFailed;
    }
    if (linux.mprotect(@ptrFromInt(base + page_len), page_len, .{ .READ = true }) != 0) {
        return error.TestSetupFailed;
    }

    // Patch a range straddling the boundary (last byte of page 0, first of page 1).
    const addr = base + page_len - 1;
    const saved = try makeWritable(addr, 2);
    try std.testing.expectEqual(@as(usize, 2), saved.count);
    @as([*]u8, @ptrFromInt(addr))[0] = 0x55; // page 0 tail writable now
    @as([*]u8, @ptrFromInt(base + page_len))[0] = 0x66; // page 1 head writable now
    try restore(addr, 2, saved);

    const p0 = readProtection(base) orelse return error.TestUnexpectedNull;
    const p1 = readProtection(base + page_len) orelse return error.TestUnexpectedNull;
    try std.testing.expect(p0.READ and p0.EXEC and !p0.WRITE); // page 0 restored to r-x
    // page 1 restored to r-- — under the old single-protection bug it would be r-x.
    try std.testing.expect(p1.READ and !p1.EXEC and !p1.WRITE);
}
