//! Windows arm of `hook/mem_alloc`: VirtualAlloc for plain executable blocks, and a ±2GB
//! near allocation via VirtualAlloc2 (Win10+) with a VirtualQuery legacy-probe fallback.

const std = @import("std");
const win = @import("../../win.zig");
const mem_alloc = @import("mem_alloc.zig");

const ProtectError = mem_alloc.ProtectError;

const PAGE_READWRITE: u32 = 0x04;
const PAGE_EXECUTE_READ: u32 = 0x20;
const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const MEM_RELEASE: u32 = 0x8000;

extern "kernel32" fn VirtualAlloc(
    address: ?*anyopaque,
    size: usize,
    alloc_type: u32,
    protect: u32,
) callconv(.winapi) ?*anyopaque;
extern "kernel32" fn VirtualFree(address: ?*anyopaque, size: usize, free_type: u32) callconv(.winapi) i32;
extern "kernel32" fn VirtualProtect(
    address: ?*anyopaque,
    size: usize,
    new_protect: u32,
    old_protect: *u32,
) callconv(.winapi) i32;

pub fn allocExec(len: usize) error{OutOfMemory}![]u8 {
    const p = VirtualAlloc(null, len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) orelse
        return error.OutOfMemory;
    return @as([*]u8, @ptrCast(p))[0..len];
}

pub fn protectExec(mem: []u8) ProtectError!void {
    var old: u32 = 0;
    if (VirtualProtect(mem.ptr, mem.len, PAGE_EXECUTE_READ, &old) == 0) return error.ProtectionFailed;
}

pub fn freeExec(mem: []u8) void {
    _ = VirtualFree(mem.ptr, 0, MEM_RELEASE);
}

// ── ±2GB near allocation ────────────────────────────────────────────────
const MemExtendedParameterAddressRequirements: u64 = 1;

extern "kernel32" fn GetSystemInfo(info: *SystemInfo) callconv(.winapi) void;

const SystemInfo = extern struct {
    oem_id: u32,
    page_size: u32,
    min_app_addr: usize,
    max_app_addr: usize,
    active_processor_mask: usize,
    num_processors: u32,
    processor_type: u32,
    allocation_granularity: u32,
    processor_level: u16,
    processor_revision: u16,
};
const MemAddressRequirements = extern struct {
    lowest: usize,
    highest: usize,
    alignment: usize,
};
const MemExtendedParameter = extern struct {
    type_and_reserved: u64, // Type in the low 8 bits
    value: u64,
};
// zlinter-disable max_positional_args - Win32 ABI signature; the parameter list is fixed by the OS
const VirtualAlloc2Fn = fn (
    process: ?*anyopaque,
    base: ?*anyopaque,
    size: usize,
    alloc_type: u32,
    protect: u32,
    params: ?*MemExtendedParameter,
    param_count: u32,
) callconv(.winapi) ?*anyopaque;
// zlinter-enable max_positional_args

pub fn allocExecNear(target: usize, len: usize) error{OutOfMemory}![]u8 {
    var info: SystemInfo = undefined;
    GetSystemInfo(&info);
    const bounds = mem_alloc.nearBounds(target);
    const low = @max(bounds.low, info.min_app_addr);
    const high = @min(bounds.high, info.max_app_addr);
    if (low >= high or high - low < len) return error.OutOfMemory;

    // VirtualAlloc2 (Win10+) satisfies the range itself; otherwise probe.
    if (resolveVirtualAlloc2()) |virtual_alloc2| {
        if (allocVA2(virtual_alloc2, low, high, len)) |mem| return mem;
    }
    return allocLegacy(low, high, len, info.allocation_granularity);
}

fn resolveVirtualAlloc2() ?*const VirtualAlloc2Fn {
    // kernelbase.dll is always mapped, so resolving from the already-loaded
    // module (no LoadLibrary refcount bump) is enough, with nothing to release.
    return @ptrCast(win.moduleProc("kernelbase.dll", "VirtualAlloc2") orelse return null);
}

fn allocVA2(virtual_alloc2: *const VirtualAlloc2Fn, low: usize, high: usize, len: usize) ?[]u8 {
    var requirements = MemAddressRequirements{ .lowest = low, .highest = high - 1, .alignment = 0 };
    var param = MemExtendedParameter{
        .type_and_reserved = MemExtendedParameterAddressRequirements,
        .value = @intFromPtr(&requirements),
    };
    const p = virtual_alloc2(win.currentProcess(), null, len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE, &param, 1) orelse
        return null;
    // Wine has historically ignored the range constraint — verify and reject.
    const addr = @intFromPtr(p);
    if (addr < low or addr >= high) {
        _ = VirtualFree(p, 0, MEM_RELEASE);
        return null;
    }
    return @as([*]u8, @ptrCast(p))[0..len];
}

fn allocLegacy(low: usize, high: usize, len: usize, granularity: u32) error{OutOfMemory}![]u8 {
    var addr = low;
    while (addr < high) {
        const mem_info = win.virtualQuery(@ptrFromInt(addr)) orelse break;
        const region_end = mem_info.base + mem_info.region_size;
        if (mem_info.state == .free and mem_info.region_size >= len) {
            const base = std.mem.alignForward(usize, mem_info.base, granularity);
            if (base + len <= high) {
                if (VirtualAlloc(@ptrFromInt(base), len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)) |p| {
                    return @as([*]u8, @ptrCast(p))[0..len];
                }
            }
        }
        addr = region_end;
    }
    return error.OutOfMemory;
}
