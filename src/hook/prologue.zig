//! Prologue analysis for inline detours: resolve the real function entry past any
//! leading jumps (`followJump`), then steal whole instructions covering the entry
//! jump. After a function-end (`ret`/`int3`) it keeps consuming trailing pad bytes,
//! so a tiny function followed by alignment padding stays hookable.

const builtin = @import("builtin");
const std = @import("std");
const disasm = @import("disasm");
const mem_protect = @import("mem_protect/mem_protect.zig");

pub const max_instructions = 16;
/// Bytes read ahead to decode one instruction (>= the 15-byte architectural max).
const scan_window = 16;
/// Hops `followJump` will chase before giving up (matches PolyHook's depth).
const max_follow_depth = 5;

pub const Error = error{ TargetTooSmall, UnsupportedInstruction };

pub const Prologue = struct {
    /// The resolved function entry (== `start` unless a leading jump was followed).
    entry: usize,
    instructions: [max_instructions]disasm.Instruction,
    count: usize,
    /// Total stolen byte length.
    len: usize,
};

/// Resolve the entry past leading jumps, then steal a relocatable prologue of at
/// least `min_len` bytes.
pub fn analyze(start: usize, min_len: usize) Error!Prologue {
    const entry = followJump(start, max_follow_depth);
    var p: Prologue = .{ .entry = entry, .instructions = undefined, .count = 0, .len = 0 };

    var end_hit = false;
    while (p.len < min_len) {
        if (p.count >= max_instructions) return error.TargetTooSmall;
        const instruction = decodeAt(entry + p.len) catch return error.UnsupportedInstruction;
        // Past a function-end, only padding may be consumed — anything else would
        // be the next function, which we must not steal.
        if (end_hit and !instruction.isNop()) return error.TargetTooSmall;
        p.instructions[p.count] = instruction;
        p.count += 1;
        p.len += instruction.len;
        if (instruction.isReturn()) end_hit = true;
    }
    return p;
}

/// Follow leading unconditional jumps (incremental-link thunks, already-hooked
/// stubs, IAT `FF25` jumps) to the real entry. Stops at the first non-jump, a
/// register-indirect jump, or the depth limit.
fn followJump(addr: usize, depth: u8) usize {
    if (depth == 0) return addr;
    const instruction = decodeAt(addr) catch return addr;
    if (!instruction.isUnconditionalJump()) return addr;
    const rel = instruction.rel orelse return addr; // e.g. `jmp rax` — not followable
    const dest = if (instruction.indirect) (derefPtr(rel.dest) orelse return addr) else rel.dest;
    return followJump(dest, depth - 1);
}

fn decodeAt(addr: usize) disasm.DecodeError!disasm.Instruction {
    // Never read past the end of `addr`'s mapping: a tiny function at the tail of its
    // mapping (next page unmapped) would otherwise fault. A short window makes the
    // decoder fail gracefully (→ caller treats it as unhookable) instead of SIGSEGV.
    const avail = mem_protect.readableExtent(addr, scan_window);
    const code = @as([*]const u8, @ptrFromInt(addr))[0..avail];
    return disasm.decodeInstruction(code, addr);
}

/// Read the absolute code pointer an `FF25 [rip+x]` indirect jump dereferences, or null
/// if the pointer slot isn't fully mapped (so following a hostile/truncated jump can't fault).
fn derefPtr(slot: usize) ?usize {
    if (mem_protect.readableExtent(slot, @sizeOf(usize)) < @sizeOf(usize)) return null;
    return @as(*const usize, @ptrFromInt(slot)).*;
}

// ─── tests ──────────────────────────────────────────────────────────────────

const mem_alloc = @import("mem_alloc/mem_alloc.zig");

test "analyze: followJump resolves a leading E9 thunk to the real entry" {
    const mem = try mem_alloc.allocExec(64);
    defer mem_alloc.freeExec(mem);
    @memset(mem, 0xCC);
    // real entry @0: mov eax,5; ret; padding
    @memcpy(mem[0..6], &[_]u8{ 0xB8, 0x05, 0x00, 0x00, 0x00, 0xC3 });
    // thunk @16: jmp real (E9 rel32 = 0 - (16+5) = -21)
    mem[16] = 0xE9;
    std.mem.writeInt(i32, mem[17..][0..4], -@as(i32, 16 + 5), .little);

    const p = try analyze(@intFromPtr(mem.ptr) + 16, 6);
    try std.testing.expectEqual(@intFromPtr(mem.ptr), p.entry); // followed to real entry
}

test "analyze: consumes pad bytes after a function-end for a tiny function" {
    const mem = try mem_alloc.allocExec(64);
    defer mem_alloc.freeExec(mem);
    // xor eax,eax; ret; then alignment nops — only 3 real bytes of code.
    @memcpy(mem[0..3], &[_]u8{ 0x31, 0xC0, 0xC3 });
    @memset(mem[3..16], 0x90);

    const p = try analyze(@intFromPtr(mem.ptr), 6);
    try std.testing.expect(p.len >= 6); // reached the entry-jump size using padding
}

test "analyze: a function too small with no padding is rejected" {
    const mem = try mem_alloc.allocExec(64);
    defer mem_alloc.freeExec(mem);
    @memset(mem, 0xCC); // ret-ish/int3 right after a short body, no nop padding
    @memcpy(mem[0..3], &[_]u8{ 0x31, 0xC0, 0xC3 }); // xor eax,eax; ret; then 0xCC (int3)
    try std.testing.expectError(error.TargetTooSmall, analyze(@intFromPtr(mem.ptr), 6));
}

test "analyze: a tail-of-mapping function doesn't decode into the next unmapped page" {
    if (builtin.target.os.tag != .linux) return error.SkipZigTest;
    if (builtin.target.os.tag == .linux) {
        const linux = std.os.linux;
        const page = std.heap.pageSize();
        const mem = try std.posix.mmap(
            null,
            2 * page,
            .{ .READ = true, .WRITE = true, .EXEC = true },
            .{ .TYPE = .PRIVATE, .ANONYMOUS = true },
            -1,
            0,
        );
        defer std.posix.munmap(mem);
        const base = @intFromPtr(mem.ptr);
        // `ret` as the very last byte of page 0; page 1 made PROT_NONE (unreadable).
        mem[page - 1] = 0xC3;
        if (linux.mprotect(@ptrFromInt(base + page), page, .{}) != 0) return error.TestSetupFailed;
        // Entry is the last byte of page 0: only 1 byte readable, next page unreadable.
        // Must fail gracefully (the post-`ret` read would otherwise fault), not SIGSEGV.
        try std.testing.expectError(error.UnsupportedInstruction, analyze(base + page - 1, 6));
    }
}
