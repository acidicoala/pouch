//! Windows arm of `hook/mem_protect`: query/restore page protection via VirtualProtect and
//! publish code writes via FlushInstructionCache.

const win = @import("../../win.zig");
const mem_protect = @import("mem_protect.zig");

const Error = mem_protect.Error;

const PAGE_EXECUTE_READWRITE: u32 = 0x40;

extern "kernel32" fn VirtualProtect(
    address: ?*anyopaque,
    size: usize,
    new_protect: u32,
    old_protect: *u32,
) callconv(.winapi) i32;
extern "kernel32" fn FlushInstructionCache(
    process: *anyopaque,
    addr: ?*const anyopaque,
    size: usize,
) callconv(.winapi) i32;

pub const Saved = u32;

pub fn makeWritable(addr: usize, len: usize) Error!u32 {
    var old: u32 = 0;
    if (VirtualProtect(@ptrFromInt(addr), len, PAGE_EXECUTE_READWRITE, &old) == 0) {
        return error.ProtectionFailed;
    }
    return old;
}

pub fn restore(addr: usize, len: usize, saved: u32) Error!void {
    var old: u32 = 0;
    if (VirtualProtect(@ptrFromInt(addr), len, saved, &old) == 0) {
        return error.ProtectionFailed;
    }
}

pub fn flushIcache(addr: usize, len: usize) void {
    _ = FlushInstructionCache(win.currentProcess(), @ptrFromInt(addr), len);
}

/// See `mem_protect.readableExtent`.
pub fn readableExtent(addr: usize, max: usize) usize {
    const info = win.virtualQuery(@ptrFromInt(addr)) orelse return max; // can't query → don't over-restrict
    if (info.state != .committed or !readable(info.protect)) return 0;
    const region_end = info.base + info.region_size;
    if (addr >= region_end) return 0;
    return @min(max, region_end - addr);
}

fn readable(protect: u32) bool {
    const PAGE_GUARD: u32 = 0x100;
    if (protect & PAGE_GUARD != 0) return false; // a guard page faults on first access
    // PAGE_READONLY | READWRITE | WRITECOPY | EXECUTE_READ | EXECUTE_READWRITE | EXECUTE_WRITECOPY
    const read_mask: u32 = 0x02 | 0x04 | 0x08 | 0x20 | 0x40 | 0x80;
    return protect & read_mask != 0;
}
