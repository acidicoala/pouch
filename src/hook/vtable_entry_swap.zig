//! Virtual-function (vtable) swap: overwrite one vtable slot to redirect a C++
//! virtual call, keeping the original pointer so callers can invoke it. No
//! disassembly or trampoline — a pure pointer swap under page protection.

const std = @import("std");
const mem_protect = @import("mem_protect/mem_protect.zig");

pub const Error = mem_protect.Error;

/// A single installed vtable swap. The caller owns it; `deinit` restores the slot.
///
/// WARNING — do not copy a live handle. Two copies that both `deinit` restore the same slot
/// twice; the second restore writes `original_fn` over whatever is there now, which clobbers
/// a *re-hook* of that slot. Hold it at one address and `deinit` that one. (A plain repeat
/// `deinit` of the same handle is harmless — it re-writes the same original pointer.)
pub const VTableEntrySwap = struct {
    slot: *Entry,
    original_fn: Entry,

    /// A vtable entry: an opaque code pointer.
    const Entry = *const anyopaque;
    /// A vtable: a run of entries. The object's first word points at one.
    const Vtable = [*]Entry;

    /// Redirect entry `ordinal` of `class_ptr`'s vtable to `callback`. The object's
    /// first word must be its vtable pointer (Itanium and MSVC C++ ABIs).
    pub fn init(class_ptr: *anyopaque, ordinal: u16, callback: *const anyopaque) Error!VTableEntrySwap {
        const vtable: Vtable = @as(*const Vtable, @ptrCast(@alignCast(class_ptr))).*;
        const slot: *Entry = &vtable[ordinal];
        const original_fn = slot.*;

        try mem_protect.patch(@intFromPtr(slot), std.mem.asBytes(&callback));

        return .{ .slot = slot, .original_fn = original_fn };
    }

    /// The original (pre-swap) function as a typed pointer, e.g. to call through.
    pub fn original(self: VTableEntrySwap, Fn: type) Fn {
        return @ptrCast(self.original_fn);
    }

    /// Restore the original vtable entry.
    pub fn deinit(self: *VTableEntrySwap) void {
        // Best-effort: a failed `makeWritable` leaves the slot swapped (rare, nothing
        // actionable); `patch` already warns on a failed restore.
        // zlinter-disable-next-line no_swallow_error - best-effort un-swap (see above)
        mem_protect.patch(@intFromPtr(self.slot), std.mem.asBytes(&self.original_fn)) catch {};
    }
};

test "VTableEntrySwap redirects a vtable slot, exposes the original, and restores on deinit" {
    const Fn = *const fn () callconv(.c) u32;
    const S = struct {
        fn orig() callconv(.c) u32 {
            return 1;
        }
        fn hook() callconv(.c) u32 {
            return 2;
        }
    };

    // Put the vtable on its own page so protection changes stay isolated.
    const vtable = try std.heap.page_allocator.alloc(*const anyopaque, 4);
    defer std.heap.page_allocator.free(vtable);
    vtable[0] = @ptrCast(&S.orig);

    // An "object" whose first word is the vtable pointer.
    var object_vptr: [*]*const anyopaque = vtable.ptr;
    const class_ptr: *anyopaque = @ptrCast(&object_vptr);

    var swap = try VTableEntrySwap.init(class_ptr, 0, @ptrCast(&S.hook));

    // The slot now calls the hook; the original is still reachable.
    try std.testing.expectEqual(@as(u32, 2), @as(Fn, @ptrCast(vtable[0]))());
    try std.testing.expectEqual(@as(u32, 1), swap.original(Fn)());

    swap.deinit();
    try std.testing.expectEqual(@as(u32, 1), @as(Fn, @ptrCast(vtable[0]))());
}
