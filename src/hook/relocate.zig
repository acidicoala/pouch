//! Relocate a decoded instruction to a new address by rewriting its relative field
//! in place — the PolyHook technique: never re-encode, just overwrite the disp/imm
//! bytes so the instruction still resolves to the same absolute target from its new
//! home. An instruction whose new displacement no longer fits the field width is
//! rejected with `error.OutOfRange`; the caller then routes it through a jump-table
//! entry (out-of-range branch) or a translation stub (out-of-range RIP-relative).

const std = @import("std");
const disasm = @import("disasm");

pub const Error = error{OutOfRange};

/// Move `instruction` to `new_address`, rewriting its relative field (if any) so it keeps
/// pointing at the same absolute target. Non-relative instructions just record the
/// new address (their bytes are position-independent and copied verbatim).
pub fn relocateTo(instruction: *disasm.Instruction, new_address: usize) Error!void {
    if (instruction.rel) |rel| {
        // The encoded value is relative to the end of the instruction (the next IP).
        const next: i128 = @as(i128, @intCast(new_address)) + instruction.len;
        const disp: i128 = @as(i128, @intCast(rel.dest)) - next;
        if (!fitsSigned(disp, rel.field_size)) return error.OutOfRange;
        const value: i64 = @intCast(disp); // fits: `fitsSigned` just proved the field holds it
        writeField(&instruction.bytes, rel.field_off, rel.field_size, @bitCast(value));
    }
    instruction.address = new_address;
}

/// Whether the signed `value` fits in a `size`-byte field.
pub fn fitsSigned(value: i128, size: u8) bool {
    if (size >= 8) return true;
    const limit: i128 = @as(i128, 1) << @intCast(@as(u16, size) * 8 - 1);
    return value >= -limit and value <= limit - 1;
}

/// Write the low `size` bytes of `bits` (little-endian) at `off` in `bytes`.
fn writeField(bytes: []u8, off: u8, size: u8, bits: u64) void {
    var i: u8 = 0;
    while (i < size) : (i += 1) {
        bytes[off + i] = @truncate(bits >> @intCast(@as(u16, i) * 8));
    }
}

// ─── tests ──────────────────────────────────────────────────────────────────

const builtin = @import("builtin");

/// Decode `bytes` at `addr`, returning the relative target it resolves to.
fn destAt(bytes: []const u8, addr: usize) !usize {
    const instruction = try disasm.decodeInstruction(bytes, addr);
    return instruction.rel.?.dest;
}

test "relocateTo: jmp rel32 keeps its absolute target after a far move" {
    // E9 00000000 @ 0x1000  ->  jmp 0x1005
    var instruction = try disasm.decodeInstruction(&[_]u8{ 0xE9, 0, 0, 0, 0 }, 0x1000);
    try std.testing.expectEqual(@as(usize, 0x1005), instruction.rel.?.dest);

    try relocateTo(&instruction, 0x4000_0000); // ~1 GB away — still within rel32 reach
    // Re-decoding the patched bytes at the new address yields the original target.
    try std.testing.expectEqual(@as(usize, 0x1005), try destAt(instruction.raw(), 0x4000_0000));
    try std.testing.expectEqual(@as(usize, 0x4000_0000), instruction.address);
}

test "relocateTo: rel8 branch within reach is patched, not widened" {
    // 74 0A @ 0x1000  ->  je 0x100C
    var instruction = try disasm.decodeInstruction(&[_]u8{ 0x74, 0x0A }, 0x1000);
    try relocateTo(&instruction, 0x1004); // close enough that rel8 still reaches
    try std.testing.expectEqual(@as(u8, 2), instruction.len); // still a 2-byte short branch
    try std.testing.expectEqual(@as(usize, 0x100C), try destAt(instruction.raw(), 0x1004));
}

test "relocateTo: rel8 branch out of reach is rejected" {
    var instruction = try disasm.decodeInstruction(&[_]u8{ 0x74, 0x0A }, 0x1000);
    try std.testing.expectError(error.OutOfRange, relocateTo(&instruction, 0x9000_0000));
}

test "relocateTo: non-relative instruction only updates its address" {
    var instruction = try disasm.decodeInstruction(&[_]u8{0xC3}, 0x1000); // ret
    const before = instruction.bytes;
    try relocateTo(&instruction, 0x2000);
    try std.testing.expectEqual(@as(usize, 0x2000), instruction.address);
    try std.testing.expectEqualSlices(u8, before[0..1], instruction.bytes[0..1]);
}

test "relocateTo: x64 RIP-relative lea is re-based in place" {
    if (builtin.target.cpu.arch != .x86_64) return error.SkipZigTest;
    // 48 8D 05 10000000 @ 0x5000  ->  lea rax,[rip+0x10] = 0x5017
    var instruction = try disasm.decodeInstruction(&[_]u8{ 0x48, 0x8D, 0x05, 0x10, 0, 0, 0 }, 0x5000);
    try relocateTo(&instruction, 0x5100);
    try std.testing.expectEqual(@as(usize, 0x5017), try destAt(instruction.raw(), 0x5100));
}

test "fitsSigned: field-width boundaries" {
    try std.testing.expect(fitsSigned(127, 1) and fitsSigned(-128, 1));
    try std.testing.expect(!fitsSigned(128, 1) and !fitsSigned(-129, 1));
    try std.testing.expect(fitsSigned(2_147_483_647, 4) and !fitsSigned(2_147_483_648, 4));
}
