//! Inline detour: redirect a flat function by overwriting its prologue with a jump
//! to a callback, relocating the stolen prologue into a trampoline that jumps back
//! into the function so the original stays callable.
//!
//! Entry jump (kept as small as possible so tiny functions are hookable):
//!   x64: 6-byte `FF 25 <rel32>` through an 8-byte holder that stores the absolute
//!        target. The holder lives in the trampoline block, which is allocated
//!        within ±2GB of the patch site (`mem_alloc.allocExecNear`) so the `rel32`
//!        reaches it.
//!   x86: 5-byte `E9 <rel32>` — reaches the whole 32-bit space, no holder needed.
//!
//! Stolen prologue instructions are relocated in place (rewrite their disp/imm
//! field, never re-encode — see relocate.zig). An out-of-range branch is re-pointed
//! through an in-block springboard; an out-of-range RIP-relative *data* op is
//! redirected to an out-of-line translation stub (see translate.zig) that
//! reconstitutes the absolute access; an x86 GetPC `call` to the next instruction is
//! rewritten as a `push` of the original return address so a popped PC stays correct, and
//! an x86 `call` to a GetPC thunk becomes a `mov` of that address into the thunk's register.
//!
//! Known unhandled case: an *external* branch — from past the stolen region back into it —
//! lands on the patched entry jump. Detecting it needs whole-function CFG analysis (the
//! prologue scan can't see a source outside the prologue); it is uncommon and left open.

const std = @import("std");
const builtin = @import("builtin");
const disasm = @import("disasm");
const prologue = @import("prologue.zig");
const relocate = @import("relocate.zig");
const translate = @import("translate.zig");
const mem_alloc = @import("mem_alloc/mem_alloc.zig");
const mem_protect = @import("mem_protect/mem_protect.zig");

const log = std.log.scoped(.hook);

const is_x64 = builtin.target.cpu.arch == .x86_64;
comptime {
    if (builtin.target.cpu.arch != .x86_64 and builtin.target.cpu.arch != .x86) {
        @compileError("hook/detour: only x86 and x86_64 are supported");
    }
}

/// Bytes written at the patch site / used for a jump back.
const entry_size: usize = if (is_x64) 6 else 5;
const holder_size = 8;
/// Upper bound on stolen prologue bytes (sizes the saved/patch buffers).
const max_prologue = 32;

pub const Error = error{
    TargetTooSmall,
    UnsupportedInstruction,
    OutOfNearMemory,
    OutOfMemory,
} || mem_protect.Error;

/// A single installed inline detour. The caller owns it; `deinit` restores the function and
/// frees the trampoline.
///
/// WARNING — do not copy a live handle. A `Detour` owns its `block`; Zig has no move
/// semantics, so two copies that both `deinit` double-free it. Hold it at one address (a
/// field, or a `*Detour`) and `deinit` that one. (`deinit` is idempotent against a *repeat*
/// `deinit` of the same handle, but cannot detect an independent copy.)
///
/// THREAD SAFETY — `init`/`deinit` patch the target's prologue without suspending other
/// threads, so they assume single-threaded installation (the consumer pattern: hook during
/// startup before worker threads run). Revisit if a consumer hooks live multithreaded code.
pub const Detour = struct {
    target: [*]u8,
    /// Near-allocated block: relocated prologue, jump-back, and (x64) holders.
    block: []u8,
    saved: [max_prologue]u8,
    stolen_len: usize,

    /// Detour `target_fn` to `callback`. Leading jumps are followed to the real
    /// entry, which must offer at least `entry_size` bytes of relocatable prologue
    /// (counting trailing alignment padding).
    pub fn init(target_fn: *const anyopaque, callback: *const anyopaque) Error!Detour {
        return initImpl(target_fn, callback, &allocBlock);
    }

    /// `init` with the block allocator injected. The default (`allocBlock`) keeps the
    /// block within ±2GB of the patch; tests override it to place the block far from
    /// a RIP-relative target and exercise the translation path.
    fn initImpl(
        target_fn: *const anyopaque,
        callback: *const anyopaque,
        alloc_fn: *const fn (target_addr: usize, total: usize) Error![]u8,
    ) Error!Detour {
        const p = try prologue.analyze(@intFromPtr(target_fn), entry_size);
        const entry: [*]u8 = @ptrFromInt(p.entry);

        // Reserve an out-of-line stub for every translatable RIP-relative data op
        // (x64); each one may overflow its displacement field once the prologue is
        // moved. `Layout.compute` assigns the stubs their offsets in the block.
        var translations = planTranslations(&p);
        const layout = Layout.compute(p.len, countBranchSpringboards(&p), translations.entries[0..translations.count]);
        const block = try alloc_fn(p.entry, layout.total);
        errdefer mem_alloc.freeExec(block);

        // Relocate the stolen prologue into the front of the block.
        var reloc = Relocator{
            .block = block,
            .block_addr = @intFromPtr(block.ptr),
            .entry = p.entry,
            .stolen_len = p.len,
            .springboard_off = layout.springboard_start,
            .springboard_holder = layout.holder_springboard,
            .translations = translations.entries[0..translations.count],
        };
        var instructions = p.instructions;
        for (instructions[0..p.count], 0..) |*instruction, i| try reloc.place(instruction, i);

        // Jump back to the continuation (entry just past the stolen bytes).
        try writeJump(block[layout.jump_back..][0..entry_size], reloc.block_addr + layout.jump_back, p.entry + p.len, block, layout.holder_back);

        // Build the entry jump into a local buffer; this also stamps the absolute
        // callback into the block's entry holder — the last write the block receives.
        var patch: [max_prologue]u8 = undefined;
        try writeJump(patch[0..entry_size], p.entry, @intFromPtr(callback), block, layout.holder_entry);
        @memset(patch[entry_size..p.len], 0x90);

        // The block is fully written: flush it, then seal it read-execute (W^X) before
        // it can ever be reached through `original()`.
        mem_protect.flushIcache(reloc.block_addr, layout.total);
        try mem_alloc.protectExec(block);

        var self: Detour = .{ .target = entry, .block = block, .saved = undefined, .stolen_len = p.len };
        @memcpy(self.saved[0..p.len], entry[0..p.len]);

        // Finally redirect the prologue at the patch site to the callback.
        try installEntry(p.entry, patch[0..p.len]);
        return self;
    }

    /// The original function, reachable through the trampoline.
    pub fn original(self: Detour, Fn: type) Fn {
        return @ptrCast(self.block.ptr);
    }

    /// Restore the original prologue and free the trampoline. Idempotent: a repeat `deinit`
    /// of the same handle is a no-op (it cannot, however, detect an independent value copy —
    /// see the type warning).
    pub fn deinit(self: *Detour) void {
        if (self.block.len == 0) return; // already deinit'd
        // Best-effort un-hook: restore the prologue, then free the block regardless. A
        // failed `makeWritable` (the err arm) leaves the detour installed — rare; it's the
        // page we wrote in `init`. A failed `restore` is warned inside `patch`.
        mem_protect.patch(@intFromPtr(self.target), self.saved[0..self.stolen_len]) catch |e| {
            log.err("detour remove: prologue not restored, detour still installed: {t}", .{e});
        };
        mem_alloc.freeExec(self.block);
        self.block = self.block[0..0]; // mark deinit'd for idempotency
    }
};

/// Number of stolen instructions that are direct branches leaving the stolen
/// region — each may need a jump-table springboard, so we reserve a slot per one.
fn countBranchSpringboards(p: *const prologue.Prologue) usize {
    var n: usize = 0;
    for (p.instructions[0..p.count]) |instruction| {
        if (instruction.rel) |rel| {
            const leaves = rel.dest < p.entry or rel.dest >= p.entry + p.len;
            if (leaves and instruction.branching and !instruction.indirect) n += 1;
        }
    }
    return n;
}

/// A reserved out-of-line translation for one stolen RIP-relative data op: its
/// index among the stolen instructions, the pre-computed re-encode, and the offset
/// of its stub within the block (filled by `Layout.compute`).
const TranslationEntry = struct {
    instruction_index: usize,
    plan: translate.Plan,
    stub_off: usize,
};

const TranslationPlan = struct {
    entries: [prologue.max_instructions]TranslationEntry,
    count: usize,
};

/// Reserve a translation stub for every stolen RIP-relative data op that *can* be
/// translated. Whether each one actually overflows its displacement field depends
/// on where the block lands (not known yet), so we reserve unconditionally and only
/// build the stub at relocation time for the ones that don't fit; the rest leave
/// their slot unused. A non-branching RIP-relative op we can't translate gets no
/// slot — if it then overflows, relocation rejects it honestly.
fn planTranslations(p: *const prologue.Prologue) TranslationPlan {
    var tp: TranslationPlan = .{ .entries = undefined, .count = 0 };
    if (!is_x64) return tp;
    for (p.instructions[0..p.count], 0..) |*instruction, i| {
        if (instruction.rel == null or instruction.branching) continue; // only RIP-relative data ops
        const plan = translate.plan(instruction) catch continue;
        tp.entries[tp.count] = .{ .instruction_index = i, .plan = plan, .stub_off = 0 };
        tp.count += 1;
    }
    return tp;
}

/// The block holds, in order: the relocated prologue, the jump-back, the
/// springboards, the translation stubs, then (x64) the 8-byte holders for each
/// indirect jump. `compute` also assigns each translation entry its `stub_off`.
const Layout = struct {
    jump_back: usize,
    springboard_start: usize,
    holder_back: usize,
    holder_entry: usize,
    holder_springboard: usize,
    total: usize,

    fn compute(stolen_len: usize, springboard_count: usize, translations: []TranslationEntry) Layout {
        const jump_back = stolen_len;
        const springboard_start = jump_back + entry_size;
        var cursor = springboard_start + springboard_count * entry_size;
        for (translations) |*e| {
            e.stub_off = cursor;
            cursor += translate.stubSize(e.plan);
        }
        const code_end = cursor;
        if (is_x64) {
            const holders = std.mem.alignForward(usize, code_end, holder_size);
            return .{
                .jump_back = jump_back,
                .springboard_start = springboard_start,
                .holder_back = holders,
                .holder_entry = holders + holder_size,
                .holder_springboard = holders + 2 * holder_size,
                .total = holders + (2 + springboard_count) * holder_size,
            };
        }
        return .{ .jump_back = jump_back, .springboard_start = springboard_start, .holder_back = 0, .holder_entry = 0, .holder_springboard = 0, .total = code_end };
    }
};

/// Carries the cursors while relocating the stolen prologue into the block.
const Relocator = struct {
    block: []u8,
    block_addr: usize,
    entry: usize,
    stolen_len: usize,
    springboard_off: usize,
    springboard_holder: usize,
    translations: []const TranslationEntry,
    off: usize = 0,

    /// Place one stolen instruction (`index` is its position among the stolen
    /// instructions). A relative instruction whose target stays inside the stolen
    /// region is copied verbatim (its displacement is invariant under the shared
    /// move); one that leaves is re-based, falling back — when its field can't reach
    /// the relocated target — to a springboard (branches) or a translation stub
    /// (RIP-relative data ops).
    fn place(self: *Relocator, instruction: *disasm.Instruction, index: usize) Error!void {
        const new_addr = self.block_addr + self.off;

        // x86 GetPC idiom: a `call` to the immediately-following instruction reads its own
        // address back off the stack (`pop reg` / `mov reg,[esp]`). Copied verbatim into the
        // trampoline it would yield the *trampoline* PC, so position-dependent code computes
        // wrong addresses; rewrite it as `push <original return address>` (same 5 bytes) so
        // the value read back is the function's real PC. x86-only: the absolute address fits
        // the push's `imm32` (x64 GetPC is RIP-relative, already handled by translation).
        // `len == 5` pins it to the canonical `E8 cd` call so a prefixed/odd-length form
        // can't be silently rewritten into a 5-byte `push` (which would shift everything after).
        if (!is_x64 and instruction.calling and !instruction.indirect and instruction.len == 5) {
            if (instruction.rel) |rel| if (rel.dest == instruction.address + instruction.len) {
                instruction.bytes[0] = 0x68; // PUSH imm32
                std.mem.writeInt(u32, instruction.bytes[1..5], @as(u32, @truncate(rel.dest)), .little);
                instruction.len = 5;
                instruction.rel = null;
                @memcpy(self.block[self.off..][0..5], instruction.bytes[0..5]);
                self.off += 5;
                return;
            };
        }

        // x86 PIC idiom: a `call` to a GetPC thunk (`mov reg,[esp]; ret`), as in glibc's
        // `dlopen` and `dlmopen`. Copied into the trampoline, the thunk would return the
        // trampoline PC, and the `add` that follows would compute a wrong GOT base. The
        // thunk's whole effect is `reg = return address`, so rewrite the call as
        // `mov reg, <original return address>` (also 5 bytes, stack and flags untouched).
        if (!is_x64 and instruction.calling and !instruction.indirect and instruction.len == 5) {
            if (instruction.rel) |rel| if (getPcThunkRegister(rel.dest)) |reg| {
                instruction.bytes[0] = 0xB8 + reg; // MOV r32, imm32
                std.mem.writeInt(u32, instruction.bytes[1..5], @as(u32, @truncate(instruction.address + instruction.len)), .little);
                instruction.rel = null;
                @memcpy(self.block[self.off..][0..5], instruction.bytes[0..5]);
                self.off += 5;
                return;
            };
        }

        if (instruction.rel) |rel| {
            const in_region = !instruction.indirect and rel.dest >= self.entry and rel.dest < self.entry + self.stolen_len;
            if (in_region) {
                instruction.address = new_addr;
            } else {
                relocate.relocateTo(instruction, new_addr) catch |e| switch (e) {
                    error.OutOfRange => if (instruction.branching) {
                        try self.springboard(instruction, new_addr, rel.dest);
                    } else {
                        try self.translateOp(instruction, index, new_addr, rel.dest);
                    },
                };
            }
        }
        @memcpy(self.block[self.off..][0..instruction.len], instruction.raw());
        self.off += instruction.len;
    }

    /// Re-point an out-of-range direct branch at a nearby in-block springboard that
    /// carries the full jump to `dest`.
    fn springboard(self: *Relocator, instruction: *disasm.Instruction, new_addr: usize, dest: usize) Error!void {
        if (!instruction.branching or instruction.indirect) return error.UnsupportedInstruction;
        const springboard_addr = self.block_addr + self.springboard_off;
        try writeJump(self.block[self.springboard_off..][0..entry_size], springboard_addr, dest, self.block, self.springboard_holder);
        instruction.rel.?.dest = springboard_addr;
        relocate.relocateTo(instruction, new_addr) catch return error.UnsupportedInstruction;
        self.springboard_off += entry_size;
        self.springboard_holder += holder_size;
    }

    /// Redirect an out-of-range RIP-relative data op to its reserved translation
    /// stub: write the stub (which reconstitutes the access at `dest` and resumes at
    /// the next instruction), then overwrite the op in the relocated prologue with a
    /// `jmp` to it, NOP-filling the remainder. No reserved stub (untranslatable) →
    /// reject honestly rather than miscompile.
    fn translateOp(self: *Relocator, instruction: *disasm.Instruction, index: usize, new_addr: usize, dest: usize) Error!void {
        const e = self.findTrans(index) orelse return error.UnsupportedInstruction;
        const stub_addr = self.block_addr + e.stub_off;
        const resume_addr = new_addr + instruction.len;
        _ = translate.writeStub(self.block[e.stub_off..], e.plan, dest, stub_addr, resume_addr);

        // Replace the op with a near `jmp` to the stub (RIP-relative data ops are
        // ≥6 bytes, so the 5-byte E9 always fits); NOP-fill the dead remainder.
        const jmp_len = translate.jumpRel32(&instruction.bytes, new_addr, stub_addr);
        @memset(instruction.bytes[jmp_len..instruction.len], 0x90);
    }

    fn findTrans(self: *Relocator, index: usize) ?*const TranslationEntry {
        for (self.translations) |*e| {
            if (e.instruction_index == index) return e;
        }
        return null;
    }
};

/// The register a GetPC thunk at `addr` loads, as the 3-bit encoding a `MOV r32, imm32`
/// opcode adds to `0xB8`; null if the code at `addr` is not such a thunk. A thunk is exactly
/// `8B /r` with a `[esp]` operand (ModRM `00 reg 100`, SIB `24`), then `C3`.
fn getPcThunkRegister(addr: usize) ?u8 {
    const code: *const [4]u8 = @ptrFromInt(addr);
    if (code[0] != 0x8B or code[1] & 0xC7 != 0x04 or code[2] != 0x24 or code[3] != 0xC3) return null;
    return (code[1] >> 3) & 0x7;
}

fn allocBlock(target_addr: usize, total: usize) Error![]u8 {
    return if (is_x64) mem_alloc.allocExecNear(target_addr, total) else mem_alloc.allocExec(total);
}

/// Write a jump from `from` to `dest`. x64 routes through `block[holder_off]`
/// (an 8-byte absolute slot); x86 uses a self-contained `E9 rel32`.
fn writeJump(buf: []u8, from: usize, dest: usize, block: []u8, holder_off: usize) Error!void {
    if (is_x64) {
        const holder = @intFromPtr(block.ptr) + holder_off;
        const rel = @as(i64, @intCast(holder)) - @as(i64, @intCast(from + entry_size));
        if (rel < std.math.minInt(i32) or rel > std.math.maxInt(i32)) return error.OutOfNearMemory;
        buf[0] = 0xFF;
        buf[1] = 0x25;
        std.mem.writeInt(i32, buf[2..][0..4], @intCast(rel), .little);
        std.mem.writeInt(u64, block[holder_off..][0..8], dest, .little);
    } else {
        buf[0] = 0xE9;
        // Wrapping subtract + truncate: on x86 the near-jump displacement is taken mod 2^32,
        // so a jump across the 32-bit space (e.g. high `from` to low `dest`) legitimately wraps.
        // Deliberately NOT `translate.jumpRel32`, which widens to i64 then `@intCast`s to i32 and
        // would panic on such a >2 GB displacement; its x64 callers are bounded to ±2 GB near-allocs,
        // x86 entry jumps are not.
        std.mem.writeInt(u32, buf[1..][0..4], @truncate(dest -% (from +% entry_size)), .little);
    }
}

/// Overwrite the prologue at `entry_addr` with the already-built `bytes` (entry jump +
/// NOP fill) under a transient writable window, then publish the write to the i-cache.
/// The trampoline `bytes` jumps to is already sealed read-execute.
fn installEntry(entry_addr: usize, bytes: []const u8) Error!void {
    try mem_protect.patch(entry_addr, bytes);
    mem_protect.flushIcache(entry_addr, bytes.len);
}

// ─── tests ──────────────────────────────────────────────────────────────────

const TargetFn = *const fn () callconv(.c) i32;

test "Detour redirects a straight-line stub and original() restores" {
    // mov eax,1; nop*10; ret  — plenty of non-relative prologue to steal.
    const stub = [_]u8{ 0xB8, 0x01, 0x00, 0x00, 0x00 } ++ @as([10]u8, @splat(0x90)) ++ [_]u8{0xC3};
    const mem = try mem_alloc.allocExec(stub.len);
    defer mem_alloc.freeExec(mem);
    @memcpy(mem[0..stub.len], &stub);
    try mem_alloc.protectExec(mem); // the fake target page is W^X too: write, then seal RX

    const Hook = struct {
        fn h() callconv(.c) i32 {
            return 2;
        }
    };
    var d = try Detour.init(mem.ptr, @ptrCast(&Hook.h));

    const target_fn: TargetFn = @ptrCast(mem.ptr);
    try std.testing.expectEqual(@as(i32, 2), target_fn());
    try std.testing.expectEqual(@as(i32, 1), d.original(TargetFn)());

    d.deinit();
    try std.testing.expectEqual(@as(i32, 1), target_fn());
}

test "Detour relocates a rel32 call in the prologue" {
    // helper @0: mov eax,7; ret   target @8: call helper; nop; ret
    const mem = try mem_alloc.allocExec(32);
    defer mem_alloc.freeExec(mem);
    @memset(mem, 0xCC);
    @memcpy(mem[0..6], &[_]u8{ 0xB8, 0x07, 0x00, 0x00, 0x00, 0xC3 }); // helper -> 7
    mem[8] = 0xE8; // call rel32 -> helper
    std.mem.writeInt(i32, mem[9..][0..4], -@as(i32, 8 + 5), .little);
    mem[13] = 0x90; // nop
    mem[14] = 0xC3; // ret
    try mem_alloc.protectExec(mem); // seal the fake page RX before running it

    const target: TargetFn = @ptrCast(mem.ptr + 8);
    try std.testing.expectEqual(@as(i32, 7), target()); // sanity: calls helper

    const Hook = struct {
        fn h() callconv(.c) i32 {
            return 2;
        }
    };
    var d = try Detour.init(mem.ptr + 8, @ptrCast(&Hook.h));
    try std.testing.expectEqual(@as(i32, 2), target());
    // original() runs through the relocated call — still reaches helper -> 7.
    try std.testing.expectEqual(@as(i32, 7), d.original(TargetFn)());

    d.deinit();
    try std.testing.expectEqual(@as(i32, 7), target());
}

test "Detour springboards a short branch that leaves the prologue" {
    // mov eax,1; jmp +1 (over the dead ret); ret  — on x64 the jmp is stolen and,
    // pointing past the 6-byte steal, can't reach its far target after relocation,
    // so it must be re-pointed through a springboard.
    const mem = try mem_alloc.allocExec(32);
    defer mem_alloc.freeExec(mem);
    @memset(mem, 0xCC);
    @memcpy(mem[0..5], &[_]u8{ 0xB8, 0x01, 0x00, 0x00, 0x00 }); // mov eax,1
    mem[5] = 0xEB; // jmp rel8
    mem[6] = 0x01; // -> mem+8
    mem[7] = 0xC3; // ret (jumped over)
    mem[8] = 0xC3; // ret -> returns eax=1
    try mem_alloc.protectExec(mem); // seal the fake page RX before running it

    const target: TargetFn = @ptrCast(mem.ptr);
    try std.testing.expectEqual(@as(i32, 1), target()); // sanity

    const Hook = struct {
        fn h() callconv(.c) i32 {
            return 2;
        }
    };
    var d = try Detour.init(mem.ptr, @ptrCast(&Hook.h));
    try std.testing.expectEqual(@as(i32, 2), target());
    // original() runs mov; jmp -> springboard -> ret, returning 1.
    try std.testing.expectEqual(@as(i32, 1), d.original(TargetFn)());

    d.deinit();
    try std.testing.expectEqual(@as(i32, 1), target());
}

const Read64Fn = *const fn () callconv(.c) u64;

// Test-only hinted allocator. Production code never needs to place memory at a chosen
// distance, so this lives with the test rather than in `mem_alloc.zig`.

/// Allocate `len` writable (not executable) bytes at or just above `hint`, probing
/// upward in 64KB steps; null if nothing is free near it. Lets a test place block/data
/// at controlled distances to force an out-of-range RIP-relative displacement. A block
/// destined to run is sealed by `mem_alloc.protectExec` (as `Detour.init` does); a pure
/// data page just stays writable-readable. Each backend maps at an exact address without
/// clobbering an existing mapping (so a probe that lands on an occupied region just
/// advances), returning memory `mem_alloc.freeExec` can release.
fn allocExecHint(hint: usize, len: usize) ?[]u8 {
    const gran: usize = 0x10000;
    var base = std.mem.alignForward(usize, @max(hint, gran), gran);
    var tries: usize = 0;
    while (tries < 1024) : (tries += 1) {
        if (hintMap(base, len)) |mem| return mem;
        base += gran;
    }
    return null;
}

const hintMap = switch (builtin.target.os.tag) {
    .windows => struct {
        extern "kernel32" fn VirtualAlloc(
            address: ?*anyopaque,
            size: usize,
            alloc_type: u32,
            protect: u32,
        ) callconv(.winapi) ?*anyopaque;
        fn map(base: usize, len: usize) ?[]u8 {
            // MEM_COMMIT|MEM_RESERVE = 0x3000, PAGE_READWRITE = 0x04 (sealed RX later).
            const p = VirtualAlloc(@ptrFromInt(base), len, 0x3000, 0x04) orelse return null;
            return @as([*]u8, @ptrCast(p))[0..len];
        }
    }.map,
    else => struct {
        fn map(base: usize, len: usize) ?[]u8 {
            return std.posix.mmap(
                @ptrFromInt(base),
                len,
                .{ .READ = true, .WRITE = true }, // sealed RX later via protectExec
                .{ .TYPE = .PRIVATE, .ANONYMOUS = true, .FIXED_NOREPLACE = true },
                -1,
                0,
            ) catch null;
        }
    }.map,
};

/// Block allocator that lands the trampoline ~1.9GB *below* the patch site — still
/// within the entry jump's ±2GB holder reach, but far enough that a RIP-relative op
/// pointing ~1.75GB *above* the patch overflows its disp32 once moved, forcing the
/// translation path. Returns `OutOfNearMemory` if the address space near the hint is
/// occupied (the test then skips).
fn farBlockAlloc(target_addr: usize, total: usize) Error![]u8 {
    return allocExecHint(target_addr -% 0x7800_0000, total) orelse error.OutOfNearMemory;
}

test "Detour translates an out-of-range RIP-relative data op" {
    if (builtin.target.cpu.arch != .x86_64) return error.SkipZigTest; // ±2GB / disp32 reasoning is x64-only

    // Function page (patch site).
    const fmem = try mem_alloc.allocExec(16);
    defer mem_alloc.freeExec(fmem);
    @memset(fmem, 0xCC);
    const fn_addr = @intFromPtr(fmem.ptr);

    // A data word ~1.75GB above the function — reachable by the original disp32, but
    // >2GB from the far-allocated trampoline, so its load must be translated. Skip if
    // that address region can't be allocated in this environment.
    const data = allocExecHint(fn_addr + 0x7000_0000, 8) orelse return error.SkipZigTest;
    defer mem_alloc.freeExec(data);
    const sentinel: u64 = 0x1122_3344_5566_7788;
    std.mem.writeInt(u64, data[0..8], sentinel, .little);

    // mov rax, [rip+disp] ; ret    (disp resolves to `data`)
    const disp = @as(i64, @intCast(@intFromPtr(data.ptr))) - @as(i64, @intCast(fn_addr + 7));
    if (disp < std.math.minInt(i32) or disp > std.math.maxInt(i32)) return error.SkipZigTest;
    @memcpy(fmem[0..3], &[_]u8{ 0x48, 0x8B, 0x05 }); // mov rax, [rip+disp]
    std.mem.writeInt(i32, fmem[3..7], @intCast(disp), .little);
    fmem[7] = 0xC3; // ret
    mem_protect.flushIcache(fn_addr, 8);
    try mem_alloc.protectExec(fmem); // seal the fake function page RX before running it

    const target: Read64Fn = @ptrCast(fmem.ptr);
    try std.testing.expectEqual(sentinel, target()); // sanity: loads the data word

    const Hook = struct {
        fn h() callconv(.c) u64 {
            return 0xABCD;
        }
    };
    var d = Detour.initImpl(fmem.ptr, @ptrCast(&Hook.h), &farBlockAlloc) catch |e| switch (e) {
        // Couldn't place the far block in range here — environment-dependent, skip.
        error.OutOfNearMemory, error.OutOfMemory => return error.SkipZigTest,
        else => return e,
    };

    // The hook is live; the original runs through the *translated* load.
    try std.testing.expectEqual(@as(u64, 0xABCD), target());
    try std.testing.expectEqual(sentinel, d.original(Read64Fn)());

    d.deinit();
    try std.testing.expectEqual(sentinel, target()); // prologue fully restored
}

const GetPcFn = *const fn () callconv(.c) usize;

test "x86: Detour rewrites a GetPC call+pop prologue to preserve the original PC" {
    if (builtin.target.cpu.arch != .x86) return error.SkipZigTest; // x64 GetPC is RIP-relative
    const mem = try mem_alloc.allocExec(32);
    defer mem_alloc.freeExec(mem);
    @memset(mem, 0xCC);
    // call $+5 ; pop eax ; ret  — returns its own GetPC address (the address of `pop`).
    mem[0] = 0xE8;
    std.mem.writeInt(i32, mem[1..5], 0, .little);
    mem[5] = 0x58; // pop eax
    mem[6] = 0xC3; // ret
    try mem_alloc.protectExec(mem);

    const base = @intFromPtr(mem.ptr);
    const target: GetPcFn = @ptrCast(mem.ptr);
    try std.testing.expectEqual(base + 5, target()); // sanity: GetPC yields the addr of `pop`

    const Hook = struct {
        fn h() callconv(.c) usize {
            return 0xDEAD;
        }
    };
    var d = try Detour.init(mem.ptr, @ptrCast(&Hook.h));
    try std.testing.expectEqual(@as(usize, 0xDEAD), target());
    // Through the trampoline the original still computes the *original* GetPC address — the
    // push-imm32 rewrite, not the relocated call's trampoline PC.
    try std.testing.expectEqual(base + 5, d.original(GetPcFn)());
    d.deinit();
    try std.testing.expectEqual(base + 5, target());
}

test "x86: Detour rewrites a call to a GetPC thunk to preserve the original PC" {
    if (builtin.target.cpu.arch != .x86) return error.SkipZigTest; // x64 GetPC is RIP-relative
    const mem = try mem_alloc.allocExec(32);
    defer mem_alloc.freeExec(mem);
    @memset(mem, 0xCC);
    // thunk @0: mov eax,[esp] ; ret
    @memcpy(mem[0..4], &[_]u8{ 0x8B, 0x04, 0x24, 0xC3 });
    // target @8: endbr32 ; call thunk ; ret  — the glibc `dlopen` shape. Returns the address
    // after its own call, which is what PIC code adds its GOT offset to.
    @memcpy(mem[8..12], &[_]u8{ 0xF3, 0x0F, 0x1E, 0xFB });
    mem[12] = 0xE8;
    std.mem.writeInt(i32, mem[13..17], -@as(i32, 17), .little);
    mem[17] = 0xC3; // ret
    try mem_alloc.protectExec(mem);

    const base = @intFromPtr(mem.ptr);
    const target: GetPcFn = @ptrCast(mem.ptr + 8);
    try std.testing.expectEqual(base + 17, target()); // sanity: the thunk yields the call's return address

    const Hook = struct {
        fn h() callconv(.c) usize {
            return 0xDEAD;
        }
    };
    var d = try Detour.init(mem.ptr + 8, @ptrCast(&Hook.h));
    try std.testing.expectEqual(@as(usize, 0xDEAD), target());
    // Through the trampoline the original still sees its *original* return address, not
    // one inside the trampoline block.
    try std.testing.expectEqual(base + 17, d.original(GetPcFn)());
    d.deinit();
    try std.testing.expectEqual(base + 17, target());
}

test "getPcThunkRegister recognizes each register's thunk and rejects other code" {
    const cases = [_]struct { code: [4]u8, reg: ?u8 }{
        .{ .code = .{ 0x8B, 0x04, 0x24, 0xC3 }, .reg = 0 }, // eax
        .{ .code = .{ 0x8B, 0x0C, 0x24, 0xC3 }, .reg = 1 }, // ecx
        .{ .code = .{ 0x8B, 0x1C, 0x24, 0xC3 }, .reg = 3 }, // ebx
        .{ .code = .{ 0x8B, 0x3C, 0x24, 0xC3 }, .reg = 7 }, // edi
        .{ .code = .{ 0x8B, 0x44, 0x24, 0x04 }, .reg = null }, // mov eax,[esp+4]: not a thunk
        .{ .code = .{ 0x8B, 0x04, 0x24, 0x90 }, .reg = null }, // no `ret` after the load
        .{ .code = .{ 0x55, 0x89, 0xE5, 0xC3 }, .reg = null }, // an ordinary prologue
    };
    for (cases) |case| {
        try std.testing.expectEqual(case.reg, getPcThunkRegister(@intFromPtr(&case.code)));
    }
}

test "Detour hooks a hot-patch (MOV EDI,EDI) prologue" {
    // 8B FF = mov edi,edi — the 2-byte hot-patch nop Win32 system DLLs open with. Whole-
    // instruction stealing handles it without special-casing; this pins that.
    const stub = [_]u8{ 0x8B, 0xFF } ++ [_]u8{ 0xB8, 0x09, 0x00, 0x00, 0x00 } ++ @as([4]u8, @splat(0x90)) ++ [_]u8{0xC3};
    const mem = try mem_alloc.allocExec(stub.len);
    defer mem_alloc.freeExec(mem);
    @memcpy(mem[0..stub.len], &stub);
    try mem_alloc.protectExec(mem);

    const target: TargetFn = @ptrCast(mem.ptr);
    try std.testing.expectEqual(@as(i32, 9), target()); // sanity

    const Hook = struct {
        fn h() callconv(.c) i32 {
            return 2;
        }
    };
    var d = try Detour.init(mem.ptr, @ptrCast(&Hook.h));
    try std.testing.expectEqual(@as(i32, 2), target());
    try std.testing.expectEqual(@as(i32, 9), d.original(TargetFn)());
    d.deinit();
    try std.testing.expectEqual(@as(i32, 9), target());
}

test "Detour deinit is idempotent" {
    const stub = [_]u8{ 0xB8, 0x01, 0x00, 0x00, 0x00 } ++ @as([10]u8, @splat(0x90)) ++ [_]u8{0xC3};
    const mem = try mem_alloc.allocExec(stub.len);
    defer mem_alloc.freeExec(mem);
    @memcpy(mem[0..stub.len], &stub);
    try mem_alloc.protectExec(mem);

    const Hook = struct {
        fn h() callconv(.c) i32 {
            return 2;
        }
    };
    var d = try Detour.init(mem.ptr, @ptrCast(&Hook.h));
    d.deinit();
    d.deinit(); // a second deinit must be a no-op, not a double-free
    const target: TargetFn = @ptrCast(mem.ptr);
    try std.testing.expectEqual(@as(i32, 1), target()); // prologue stayed restored
}
