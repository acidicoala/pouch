//! Windows exact-function-start resolution from the live exception directory (`.pdata`).
//!
//! x64 uses table-based unwind: `RtlLookupFunctionEntry` returns the `RUNTIME_FUNCTION`
//! covering an address, but a large function is split into several `.pdata` fragments and
//! a secondary fragment's `BeginAddress` is the *fragment* start, not the function start.
//! Each secondary carries `UNW_FLAG_CHAININFO` and, after its unwind codes, a
//! `RUNTIME_FUNCTION` pointing back toward the primary — follow that chain to the
//! canonical entry. x86 has no such table (it unwinds through `FS:[0]` SEH chains), so
//! every probe reports `Unsupported`.

const builtin = @import("builtin");
const std = @import("std");
const win = @import("../win.zig");

pub const Error = error{Unsupported};

/// The cross-platform `UnwindCache` shape (see `re.zig`). The x64 path is a live OS call
/// (`RtlLookupFunctionEntry`), so there is no per-module file table to cache — the cache
/// holds no state and every probe queries the OS directly.
pub const UnwindCache = struct {
    const Self = @This();

    pub fn init(gpa: std.mem.Allocator) Self {
        _ = gpa;
        return .{};
    }

    pub fn deinit(self: *Self) void {
        self.* = undefined;
    }

    /// Runtime start address of the function containing `address`, or null if no `.pdata`
    /// entry covers it. `error.Unsupported` on x86, which has no unwind table at all.
    pub fn getFunctionStart(self: *Self, address: usize) Error!?usize {
        _ = self;
        if (builtin.target.cpu.arch != .x86_64) return error.Unsupported;
        return resolveStart(address);
    }
};

/// Head of the x64 `UNWIND_INFO`. Only the flags (to detect a chained fragment) and the
/// unwind-code count (to locate the `RUNTIME_FUNCTION` that follows the codes) are needed.
const UnwindInfoHead = extern struct {
    version_and_flags: u8, // Version : 3 (low bits), Flags : 5 (high bits)
    size_of_prolog: u8,
    count_of_codes: u8,
    frame_register_and_offset: u8,

    fn flags(self: UnwindInfoHead) u8 {
        return self.version_and_flags >> 3;
    }
};

/// `UNW_FLAG_CHAININFO`, within the 5-bit `Flags` field of `UNWIND_INFO`.
const unwind_flag_chaininfo: u8 = 0x4;

/// `RtlLookupFunctionEntry` + `UNW_FLAG_CHAININFO` chain-follow over live memory. x64-only
/// (the caller gates on the arch); returns `image_base + BeginAddress` of the primary
/// fragment, or null where the address has no table entry.
fn resolveStart(address: usize) ?usize {
    const lookup = win.lookupFunctionEntry(address) orelse return null;
    const image_base = lookup.image_base;
    var function = lookup.function;

    // A secondary fragment chains toward the primary; walk to the root. The hop count is
    // bounded purely as defence against a malformed module.
    var hop: usize = 0;
    while (hop < 64) : (hop += 1) {
        const info: *const UnwindInfoHead = @ptrFromInt(image_base + function.unwind_data);
        if (info.flags() & unwind_flag_chaininfo == 0) break; // primary fragment reached

        // The chained RUNTIME_FUNCTION follows the unwind-code array (each code is 2 bytes;
        // the count is rounded up to even for alignment).
        const code_count = (@as(usize, info.count_of_codes) + 1) & ~@as(usize, 1);
        const chained = image_base + function.unwind_data + @sizeOf(UnwindInfoHead) + code_count * 2;
        function = @ptrFromInt(chained);
    }

    return image_base + function.begin_address;
}

// ─── tests ──────────────────────────────────────────────────────────────────

const Sample = struct {
    noinline fn sink(v: u64) u64 {
        std.mem.doNotOptimizeAway(v);
        return v ^ 0x5555;
    }
    // Calling `sink` forces a stack frame, so each sample is non-leaf and gets a `.pdata`
    // entry to resolve against (a pure-leaf function would have none).
    noinline fn a(x: u64) u64 {
        var acc: u64 = x;
        var i: u64 = 0;
        while (i < x) : (i += 1) acc +%= sink(i *% 7);
        return acc;
    }
    noinline fn b(x: u64) u64 {
        var acc: u64 = x ^ 0xABCD;
        var i: u64 = 0;
        while (i < x) : (i += 1) acc +%= sink(i *% 13);
        return acc;
    }
};

test "x86: getFunctionStart reports Unsupported (no .pdata table)" {
    if (builtin.target.os.tag != .windows or builtin.target.cpu.arch != .x86) return error.SkipZigTest;
    var cache = UnwindCache.init(std.testing.allocator);
    defer cache.deinit();
    try std.testing.expectError(error.Unsupported, cache.getFunctionStart(@intFromPtr(&Sample.a)));
}

test "live: entry and interior addresses resolve to the function start" {
    if (builtin.target.os.tag != .windows or builtin.target.cpu.arch != .x86_64) return error.SkipZigTest;
    var cache = UnwindCache.init(std.testing.allocator);
    defer cache.deinit();

    const entry = @intFromPtr(&Sample.a);
    const resolved = (try cache.getFunctionStart(entry)) orelse return error.SkipZigTest; // leaf → no .pdata
    try std.testing.expectEqual(entry, resolved); // entry resolves to itself
    // A few bytes in (past the first prologue instruction) → same entry, the
    // padding-independent lookup an int3-scan fallback can't do.
    try std.testing.expectEqual(entry, (try cache.getFunctionStart(entry + 4)).?);
}

test "live: adjacent functions resolve distinctly, not to a neighbor" {
    if (builtin.target.os.tag != .windows or builtin.target.cpu.arch != .x86_64) return error.SkipZigTest;
    var cache = UnwindCache.init(std.testing.allocator);
    defer cache.deinit();

    const ea = @intFromPtr(&Sample.a);
    const eb = @intFromPtr(&Sample.b);
    if ((try cache.getFunctionStart(ea)) == null) return error.SkipZigTest; // no .pdata here
    try std.testing.expectEqual(ea, (try cache.getFunctionStart(ea)).?);
    try std.testing.expectEqual(eb, (try cache.getFunctionStart(eb)).?);
    try std.testing.expect(ea != eb);
}

test "live: an address outside any function resolves to null" {
    if (builtin.target.os.tag != .windows or builtin.target.cpu.arch != .x86_64) return error.SkipZigTest;
    var cache = UnwindCache.init(std.testing.allocator);
    defer cache.deinit();
    // No module's `.pdata` covers a NULL-page-adjacent address.
    try std.testing.expectEqual(@as(?usize, null), try cache.getFunctionStart(0x1000));
}

test "live: a chained .pdata fragment resolves to the primary, not the fragment" {
    if (builtin.target.os.tag != .windows or builtin.target.cpu.arch != .x86_64) return error.SkipZigTest;
    var cache = UnwindCache.init(std.testing.allocator);
    defer cache.deinit();

    // The regression the predecessor shipped: a function split into chained fragments,
    // where resolving a secondary fragment must follow the chain to the primary rather
    // than stop at the fragment start. A large system module (ntdll, kernelbase) reliably
    // carries one; scan the loaded set for the first.
    const fragment = findChainedFragment() orelse return error.SkipZigTest;
    const resolved = (try cache.getFunctionStart(fragment)).?;
    // The bug returned the fragment's own start; the fix follows the chain to the primary,
    // a different (lower) address.
    try std.testing.expect(resolved != fragment);
    // The resolved primary is itself a non-chained entry — i.e. the walk terminated, so
    // resolving *its* start is a fixed point.
    try std.testing.expectEqual(resolved, (try cache.getFunctionStart(resolved)).?);
}

/// The runtime start of some chained secondary `.pdata` fragment among the loaded modules,
/// or null if none is found. Walks each module's exception directory for a
/// `RUNTIME_FUNCTION` whose `UNWIND_INFO` carries `UNW_FLAG_CHAININFO`.
fn findChainedFragment() ?usize {
    const Finder = struct {
        found: ?usize = null,
        fn each(m: win.LoadedModule, self: *@This()) void {
            if (self.found == null) self.found = scanModule(m.base, m.size);
        }
    };
    var finder: Finder = .{};
    win.iterateModules(&finder, Finder.each);
    return finder.found;
}

fn scanModule(base: usize, size: usize) ?usize {
    const data = @as([*]const u8, @ptrFromInt(base))[0..size];
    const is_loaded = true; // `data` is a mapped image (RVA == offset), not an on-disk file
    const coff = std.coff.Coff.init(data, is_loaded) catch return null;
    if (!coff.is_image) return null;
    const dirs = coff.getDataDirectories();
    const exc_index = @backingInt(std.coff.IMAGE.DIRECTORY_ENTRY.EXCEPTION);
    if (dirs.len <= exc_index) return null;
    const exc = dirs[exc_index];
    if (exc.size == 0) return null;

    const funcs = @as([*]align(1) const win.RuntimeFunction, @ptrFromInt(base + exc.virtual_address))[0 .. exc.size / @sizeOf(win.RuntimeFunction)];
    for (funcs) |f| {
        const info: *const UnwindInfoHead = @ptrFromInt(base + f.unwind_data);
        if (info.flags() & unwind_flag_chaininfo != 0) return base + f.begin_address;
    }
    return null;
}
