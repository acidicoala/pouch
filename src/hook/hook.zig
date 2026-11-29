//! Inline-detour + virtual-function-swap hooking engine.

pub const Detour = @import("detour.zig").Detour;
pub const VTableEntrySwap = @import("vtable_entry_swap.zig").VTableEntrySwap;

test {
    _ = @import("relocate.zig");
    _ = @import("translate.zig");
    _ = @import("prologue.zig");
    _ = @import("mem_alloc/mem_alloc.zig");
    _ = @import("mem_protect/mem_protect.zig");
    _ = @import("detour.zig");
    _ = @import("vtable_entry_swap.zig");
}
