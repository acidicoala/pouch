//! Linux exact-function-start resolution from `.eh_frame_hdr` / `.eh_frame` unwind data.
//!
//! `dl_iterate_phdr` locates the module containing a runtime address and its
//! `PT_GNU_EH_FRAME` segment; `std.debug.Dwarf.Unwind` parses the header, builds an
//! FDE-by-PC table, and yields the FDE whose `pc_begin` is the function start. The
//! parser is byte-oriented and host-agnostic, so the lookup math runs in *file* virtual
//! addresses (runtime address minus the module's load bias) and only the load bias is
//! needed to reach the loaded section bytes — which is what lets a 32-bit target resolve a
//! 64-bit fixture and what keeps `resolveStart` a pure, fixture-testable core.
//!
//! `UnwindCache` keeps each module's prepared table so a hot scan parses it once; the pure
//! `resolveStart` core underneath it is what the byte-blob fixtures drive directly.

const builtin = @import("builtin");
const std = @import("std");
const lib = @import("../lib/lib.zig");

const Unwind = std.debug.Dwarf.Unwind;
const native_endian = builtin.target.cpu.arch.endian();

pub const Error = error{Unsupported};

/// Resolves function starts, caching each module's prepared unwind table so repeated
/// probes of the same module parse it once (not per call); `dl_iterate_phdr` runs only on
/// a cache miss and lookups are then allocation-free. All tables live in one arena freed
/// by `deinit`.
///
/// Caveats: a cached table borrows the module's live `.eh_frame` memory, so it dangles if
/// the module is unloaded — drop the cache (or evict) on `dlclose`. Not thread-safe: a
/// miss mutates the cache, so use one per thread or guard it.
pub const UnwindCache = struct {
    arena: std.heap.ArenaAllocator,
    modules: std.ArrayList(*Module),

    const max_segments = 16; // an ELF module rarely exceeds a handful of PT_LOAD segments
    /// `unwind` is null for a cached module that carries no usable `.eh_frame_hdr` — the
    /// negative-result cache, so repeated probes into it don't re-walk `dl_iterate_phdr`.
    const Module = struct { load_bias: usize, ranges: []const lib.Range, unwind: ?Unwind };

    pub fn init(gpa: std.mem.Allocator) UnwindCache {
        return .{ .arena = .init(gpa), .modules = .empty };
    }

    pub fn deinit(self: *UnwindCache) void {
        self.arena.deinit(); // frees every cached table at once
        self.* = undefined;
    }

    /// Runtime start address of the function containing `address`, or null if no module /
    /// FDE covers it. Best-effort: any parse failure resolves to null.
    pub fn getFunctionStart(self: *UnwindCache, address: usize) Error!?usize {
        const m = self.moduleFor(address) orelse return null;
        if (m.unwind) |*unwind| {
            const file_pc = address -% m.load_bias; // back out the relocation for the table math
            const start = lookupIn(unwind, file_pc, @sizeOf(usize), native_endian) catch return null;
            return if (start) |s| @intCast(m.load_bias +% s) else null;
        }
        return null; // module is cached but has no usable unwind table
    }

    /// The cached module covering `address`, loading and caching it on a miss.
    fn moduleFor(self: *UnwindCache, address: usize) ?*Module {
        for (self.modules.items) |m| {
            for (m.ranges) |r| if (address >= r.start and address < r.end) return m;
        }
        return self.load(address);
    }

    fn load(self: *UnwindCache, address: usize) ?*Module {
        const lm = lib.moduleContaining(address) orelse return null; // no covering module (uncached)
        const a = self.arena.allocator();

        // Build the unwind table if the module has one; otherwise cache the module with a
        // null table so future probes into it short-circuit instead of re-walking.
        const unwind: ?Unwind = if (lm.segment(std.elf.PT.GNU_EH_FRAME)) |eh| blk: {
            const hdr_bytes: [*]const u8 = @ptrFromInt(lm.load_bias +% eh.vaddr);
            const hdr: EhFrameHdr = .{ .vaddr = eh.vaddr, .bytes = hdr_bytes[0..eh.memsz], .load_bias = lm.load_bias };
            break :blk buildUnwind(a, hdr, @sizeOf(usize), native_endian) catch null;
        } else null;

        // Snapshot the PT_LOAD ranges into the arena so future cache hits avoid a re-walk.
        var range_buf: [max_segments]lib.Range = undefined;
        const ranges = a.dupe(lib.Range, range_buf[0..lm.loadRanges(&range_buf)]) catch return null;

        const m = a.create(Module) catch return null;
        m.* = .{ .load_bias = lm.load_bias, .ranges = ranges, .unwind = unwind };
        self.modules.append(a, m) catch return null;
        return m;
    }
};

/// A module's `.eh_frame_hdr`: its file virtual address, its loaded bytes, and the load
/// bias that maps a file vaddr to the loaded byte address (used only to reach the
/// `.eh_frame` data, whose vaddr the header encodes).
const EhFrameHdr = struct { vaddr: u64, bytes: []const u8, load_bias: usize };

/// Parse `.eh_frame_hdr` and `prepare` the FDE-by-PC table — the expensive step (scans and
/// sorts every CIE/FDE, allocating into `gpa`); afterwards `lookupIn` is allocation-free.
/// The returned `Unwind` owns allocations in `gpa` (free with `Unwind.deinit`) and borrows
/// the live `.eh_frame` bytes.
fn buildUnwind(gpa: std.mem.Allocator, hdr: EhFrameHdr, addr_size: u8, endian: std.lang.Endian) !Unwind {
    const header = try Unwind.EhFrameHeader.parse(hdr.vaddr, hdr.bytes, addr_size, endian);
    const eh_frame_ptr: [*]const u8 = @ptrFromInt(hdr.load_bias +% @as(usize, @intCast(header.eh_frame_vaddr)));

    var unwind = Unwind.initEhFrameHdr(header, hdr.vaddr, eh_frame_ptr);
    errdefer unwind.deinit(gpa);
    const need_lookup = true; // build the FDE-by-PC search table for lookupPc
    const is_macho = false;
    try unwind.prepare(gpa, addr_size, endian, need_lookup, is_macho);
    return unwind;
}

/// Look up the (file-vaddr) function start containing `pc` in a prepared `Unwind`, or null
/// if no FDE's `[pc_begin, pc_begin+pc_range)` contains it. `lookupPc` may return a false
/// positive, so the FDE's range is re-checked — that turns "inside the module, outside any
/// function" into a clean null.
///
/// Split-function policy: an optimizer may emit a function as separate hot/cold fragments,
/// each with its own FDE. DWARF carries no cross-fragment linkage (unlike Windows `.pdata`'s
/// `UNW_FLAG_CHAININFO`), so the canonical start of a probe in the cold fragment is the cold
/// fragment's own `pc_begin` — the only answer well-defined from `.eh_frame` alone. Resolving
/// it to the hot entry would require `.symtab`, a dependency this primitive deliberately
/// avoids.
fn lookupIn(unwind: *const Unwind, pc: u64, addr_size: u8, endian: std.lang.Endian) !?u64 {
    const fde_offset = (try unwind.lookupPc(pc, addr_size, endian)) orelse return null;
    const fde = (try unwind.getFde(fde_offset, endian))[1];
    if (pc < fde.pc_begin or pc - fde.pc_begin >= fde.pc_range) return null; // false positive
    return fde.pc_begin;
}

/// One-shot resolve against an explicit `.eh_frame_hdr` — the pure core fixtures drive
/// without any process state. `pc` and the returned start are both file vaddrs.
fn resolveStart(gpa: std.mem.Allocator, hdr: EhFrameHdr, pc: u64, addr_size: u8, endian: std.lang.Endian) !?u64 {
    var unwind = try buildUnwind(gpa, hdr, addr_size, endian);
    defer unwind.deinit(gpa);
    return lookupIn(&unwind, pc, addr_size, endian);
}

// ─── tests ──────────────────────────────────────────────────────────────────

// A real x86_64 static binary's unwind sections, dumped to bytes. The load bias is
// synthesized so the fixed file vaddrs below resolve against these buffers, which is why
// this byte-level test runs unchanged on the 32-bit target too.
const fixture = struct {
    const hdr_bytes = @embedFile("testdata/sample_x64.eh_frame_hdr.bin");
    const ef_bytes = @embedFile("testdata/sample_x64.eh_frame.bin");
    const hdr_vaddr: u64 = 0x101ea40;
    const ef_vaddr: u64 = 0x101f840;
    const sample_a: u64 = 0x1076fb0; // FUNC, size 43
    const sample_b: u64 = 0x1076ba0; // FUNC, size 52
};

fn fixtureStart(gpa: std.mem.Allocator, pc: u64) !?u64 {
    // Reassemble the two sections at their correct relative file-vaddr offsets in one
    // buffer, then synthesize a load bias that maps file vaddrs onto it.
    const base = fixture.hdr_vaddr;
    const span: usize = @intCast(fixture.ef_vaddr + fixture.ef_bytes.len - base);
    const buf = try gpa.alloc(u8, span);
    defer gpa.free(buf);
    @memset(buf, 0);
    @memcpy(buf[0..fixture.hdr_bytes.len], fixture.hdr_bytes);
    @memcpy(buf[@intCast(fixture.ef_vaddr - base)..][0..fixture.ef_bytes.len], fixture.ef_bytes);

    const load_bias = @intFromPtr(buf.ptr) -% @as(usize, @intCast(base));
    const hdr: EhFrameHdr = .{ .vaddr = fixture.hdr_vaddr, .bytes = buf[0..fixture.hdr_bytes.len], .load_bias = load_bias };
    return resolveStart(gpa, hdr, pc, 8, .little);
}

test "fixture: entry and mid-function addresses resolve to the function start" {
    const gpa = std.testing.allocator;
    try std.testing.expectEqual(fixture.sample_a, (try fixtureStart(gpa, fixture.sample_a)).?); // entry
    try std.testing.expectEqual(fixture.sample_a, (try fixtureStart(gpa, fixture.sample_a + 20)).?); // mid
    try std.testing.expectEqual(fixture.sample_b, (try fixtureStart(gpa, fixture.sample_b)).?); // entry
    try std.testing.expectEqual(fixture.sample_b, (try fixtureStart(gpa, fixture.sample_b + 0x10)).?); // mid
}

test "fixture: adjacent functions resolve distinctly, not to a neighbor" {
    const gpa = std.testing.allocator;
    const a = (try fixtureStart(gpa, fixture.sample_a + 8)).?;
    const b = (try fixtureStart(gpa, fixture.sample_b + 8)).?;
    try std.testing.expect(a != b);
    try std.testing.expectEqual(fixture.sample_a, a);
    try std.testing.expectEqual(fixture.sample_b, b);
}

test "fixture: an address outside any function resolves to null" {
    const gpa = std.testing.allocator;
    // Below the first FDE's pc_begin — `lookupPc` false-positives, the range check rejects.
    try std.testing.expectEqual(@as(?u64, null), try fixtureStart(gpa, 0x1000000));
}

const Sample = struct {
    noinline fn a(x: u64) u64 {
        var sink: u64 = x;
        var i: u64 = 0;
        while (i < x) : (i += 1) sink +%= i *% 7;
        std.mem.doNotOptimizeAway(sink);
        return sink;
    }
    noinline fn b(x: u64) u64 {
        var sink: u64 = x ^ 0xABCD;
        var i: u64 = 0;
        while (i < x) : (i += 1) sink +%= i *% 13;
        std.mem.doNotOptimizeAway(sink);
        return sink;
    }
};

test "live: a cache resolves a function's interior back to its entry" {
    var cache = UnwindCache.init(std.testing.allocator);
    defer cache.deinit();

    const entry = @intFromPtr(&Sample.a);
    const resolved = (try cache.getFunctionStart(entry)) orelse return error.SkipZigTest; // no .eh_frame_hdr here
    try std.testing.expectEqual(entry, resolved); // entry resolves to itself
    // A few bytes in (past the first prologue instruction) → same entry, the
    // padding-independent lookup the int3-scan fallback can't do.
    try std.testing.expectEqual(entry, (try cache.getFunctionStart(entry + 4)).?);
}

test "live: the cache holds one entry for two functions in the same module" {
    var cache = UnwindCache.init(std.testing.allocator);
    defer cache.deinit();

    const ea = @intFromPtr(&Sample.a);
    const eb = @intFromPtr(&Sample.b);
    if ((try cache.getFunctionStart(ea)) == null) return error.SkipZigTest; // no unwind tables here
    try std.testing.expectEqual(ea, (try cache.getFunctionStart(ea)).?);
    try std.testing.expectEqual(eb, (try cache.getFunctionStart(eb)).?);

    // Both functions live in this one module, so the miss path ran exactly once.
    try std.testing.expectEqual(@as(usize, 1), cache.modules.items.len);
}

test "live: an unmapped address resolves to null" {
    var cache = UnwindCache.init(std.testing.allocator);
    defer cache.deinit();
    // No module's PT_LOAD covers a NULL-page-adjacent address.
    try std.testing.expectEqual(@as(?usize, null), try cache.getFunctionStart(0x1000));
}

const probe_datum: [16]u8 = @splat(0); // a module-level datum, mapped in this module's PT_LOAD

test "live: a cached module serves a non-function address without re-walking" {
    var cache = UnwindCache.init(std.testing.allocator);
    defer cache.deinit();
    const entry = @intFromPtr(&Sample.a);
    if ((try cache.getFunctionStart(entry)) == null) return error.SkipZigTest; // no unwind here
    try std.testing.expectEqual(@as(usize, 1), cache.modules.items.len);

    // A data address in the same module is not a function start → null, but the module is
    // already cached, so the negative result is served from the cache (no second entry).
    try std.testing.expectEqual(@as(?usize, null), try cache.getFunctionStart(@intFromPtr(&probe_datum)));
    try std.testing.expectEqual(@as(usize, 1), cache.modules.items.len);
}
