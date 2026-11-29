//! x86/x64 instruction decoder over Zydis: raw bytes → an `Instruction` relocation
//! model, with `decodeFull` exposing the operand list the encoder needs. The
//! project's only user of the C API, through the `zydis_c` module that the build
//! translates from `zydis.h`.

const std = @import("std");
const builtin = @import("builtin");

pub const c = @import("zydis_c");

pub const DecodeError = error{Decode};

/// `ZYAN_SUCCESS`: the high error bit is clear. (The macro itself doesn't survive
/// translate-c, so we replicate it.)
pub fn zyanSucceeded(status: c.ZyanStatus) bool {
    return (status & 0x8000_0000) == 0;
}

/// Decode mode matching the build's architecture.
pub const native_machine_mode: c.ZydisMachineMode = switch (builtin.target.cpu.arch) {
    .x86_64 => c.ZYDIS_MACHINE_MODE_LONG_64,
    .x86 => c.ZYDIS_MACHINE_MODE_LEGACY_32,
    else => @compileError("disasm: only x86 and x86_64 are supported"),
};

pub const native_stack_width: c.ZydisStackWidth = switch (builtin.target.cpu.arch) {
    .x86_64 => c.ZYDIS_STACK_WIDTH_64,
    .x86 => c.ZYDIS_STACK_WIDTH_32,
    else => unreachable,
};

/// The architectural maximum length of an x86/x64 instruction.
pub const max_instruction_len = 15;

/// A decoded instruction enriched with everything the relocator needs: the raw
/// bytes, and — for IP-relative instructions — the absolute target plus the byte
/// position and width of the relative field, so it can be patched in place after a
/// move (the technique PolyHook uses: no re-encoding, just rewrite the disp/imm).
pub const Instruction = struct {
    /// Address the instruction currently lives at (its decode-time runtime address).
    address: usize,
    len: u8,
    bytes: [max_instruction_len]u8 = undefined,
    mnemonic: c.ZydisMnemonic,
    /// Control-flow change (jmp/jcc/call/ret/loop/…).
    branching: bool,
    /// A CALL of any form.
    calling: bool,
    /// jmp/call *through* memory, e.g. `FF25 [rip+x]` / `FF15 [rip+x]`. The relative
    /// field still points at the pointer slot, not the final target.
    indirect: bool,
    /// Present iff the instruction is IP-relative (a relative branch or a
    /// RIP-relative memory operand).
    rel: ?Rel,

    pub const Rel = struct {
        /// Absolute address the relative field resolves to (for an indirect jmp/call
        /// this is the pointer slot's address, not the dereferenced target).
        dest: usize,
        /// Byte offset of the relative field within `bytes`.
        field_off: u8,
        /// Width of the relative field in bytes (1 for rel8, 4 for rel32, …).
        field_size: u8,
    };

    pub fn raw(self: *const Instruction) []const u8 {
        return self.bytes[0..self.len];
    }

    /// A function-end marker: `ret`/`iret`/`int3`. `prologue.analyze` stops the
    /// prologue here (and may only then consume trailing pad bytes).
    pub fn isReturn(self: *const Instruction) bool {
        return switch (self.mnemonic) {
            c.ZYDIS_MNEMONIC_RET,
            c.ZYDIS_MNEMONIC_IRET,
            c.ZYDIS_MNEMONIC_IRETD,
            c.ZYDIS_MNEMONIC_IRETQ,
            c.ZYDIS_MNEMONIC_INT3,
            => true,
            else => false,
        };
    }

    pub fn isNop(self: *const Instruction) bool {
        return self.mnemonic == c.ZYDIS_MNEMONIC_NOP;
    }

    pub fn isUnconditionalJump(self: *const Instruction) bool {
        return self.mnemonic == c.ZYDIS_MNEMONIC_JMP;
    }
};

/// Decode the single instruction at the start of `code`, treating it as living at
/// `address` (so relative targets resolve to absolute addresses). Builds the compact
/// `Instruction` model from a full decode (the operands feed `extractRel`, then drop away).
pub fn decodeInstruction(code: []const u8, address: usize) DecodeError!Instruction {
    const dec = try decodeFull(code);
    const zydis_instruction = &dec.instruction;

    var instruction: Instruction = .{
        .address = address,
        .len = @intCast(zydis_instruction.length),
        .mnemonic = zydis_instruction.mnemonic,
        .branching = zydis_instruction.meta.branch_type != c.ZYDIS_BRANCH_TYPE_NONE,
        .calling = zydis_instruction.mnemonic == c.ZYDIS_MNEMONIC_CALL,
        .indirect = false,
        .rel = null,
    };
    @memcpy(instruction.bytes[0..instruction.len], code[0..instruction.len]);

    if (zydis_instruction.attributes & c.ZYDIS_ATTRIB_IS_RELATIVE != 0) {
        instruction.rel = extractRel(zydis_instruction, dec.operands[0..zydis_instruction.operand_count], address, &instruction.indirect);
    }
    return instruction;
}

/// A fully-decoded instruction together with its operand list. `translate.zig`
/// needs the operands to drive the Zydis *encoder* (re-encode a RIP-relative
/// operand as `[reg]`); `Instruction` deliberately discards them, so this is the richer
/// view for that one path.
pub const Decoded = struct {
    instruction: c.ZydisDecodedInstruction,
    operands: [c.ZYDIS_MAX_OPERAND_COUNT]c.ZydisDecodedOperand,
};

/// Decode the instruction at the start of `code`, keeping its operand list.
pub fn decodeFull(code: []const u8) DecodeError!Decoded {
    var decoder: c.ZydisDecoder = undefined;
    if (!zyanSucceeded(c.ZydisDecoderInit(&decoder, native_machine_mode, native_stack_width)))
        return error.Decode;

    var d: Decoded = undefined;
    if (!zyanSucceeded(c.ZydisDecoderDecodeFull(&decoder, code.ptr, code.len, &d.instruction, &d.operands)))
        return error.Decode;
    return d;
}

/// Locate the one IP-relative operand and describe its field. A RIP-relative memory
/// operand uses the `disp` bytes; a relative branch uses the `imm` bytes.
fn extractRel(
    zydis_instruction: *const c.ZydisDecodedInstruction,
    operands: []const c.ZydisDecodedOperand,
    address: usize,
    indirect: *bool,
) ?Instruction.Rel {
    for (operands) |*op| {
        switch (op.type) {
            c.ZYDIS_OPERAND_TYPE_MEMORY => {
                const base = op.unnamed_0.mem.base;
                if (base == c.ZYDIS_REGISTER_RIP or base == c.ZYDIS_REGISTER_EIP) {
                    indirect.* = zydis_instruction.meta.branch_type != c.ZYDIS_BRANCH_TYPE_NONE;
                    return relField(zydis_instruction, op, address, zydis_instruction.raw.disp.offset, zydis_instruction.raw.disp.size);
                }
            },
            c.ZYDIS_OPERAND_TYPE_IMMEDIATE => {
                if (op.unnamed_0.imm.is_relative != 0) {
                    return relField(zydis_instruction, op, address, zydis_instruction.raw.imm[0].offset, zydis_instruction.raw.imm[0].size);
                }
            },
            else => {},
        }
    }
    return null;
}

fn relField(
    zydis_instruction: *const c.ZydisDecodedInstruction,
    op: *const c.ZydisDecodedOperand,
    address: usize,
    field_off: u8,
    field_size_bits: u8,
) ?Instruction.Rel {
    var abs: u64 = 0;
    if (!zyanSucceeded(c.ZydisCalcAbsoluteAddress(zydis_instruction, op, address, &abs))) return null;
    return .{ .dest = @intCast(abs), .field_off = field_off, .field_size = field_size_bits / 8 };
}

test "zydis decodes a 64-bit instruction" {
    // 48 89 E5  =>  mov rbp, rsp. Decoded in explicit LONG_64 mode so the assertion holds
    // even on the x86 target, where 0x48 is `dec eax` rather than a REX prefix.
    const code = [_]u8{ 0x48, 0x89, 0xE5 };
    var decoder: c.ZydisDecoder = undefined;
    try std.testing.expect(zyanSucceeded(c.ZydisDecoderInit(&decoder, c.ZYDIS_MACHINE_MODE_LONG_64, c.ZYDIS_STACK_WIDTH_64)));
    var instruction: c.ZydisDecodedInstruction = undefined;
    try std.testing.expect(zyanSucceeded(c.ZydisDecoderDecodeInstruction(&decoder, null, &code, code.len, &instruction)));

    try std.testing.expectEqual(@as(u8, 3), instruction.length);
    try std.testing.expect(instruction.mnemonic == c.ZYDIS_MNEMONIC_MOV);
}

// These opcodes (E9/E8 rel32, 74 rel8, C3, 90) decode identically in 32- and 64-bit
// mode, so the assertions hold on every target.

test "decodeInstruction: jmp rel32 resolves the absolute target and field" {
    // E9 0B000000  =>  jmp $+5+0x0B
    const code = [_]u8{ 0xE9, 0x0B, 0x00, 0x00, 0x00 };
    const instruction = try decodeInstruction(&code, 0x1000);
    try std.testing.expect(instruction.branching and !instruction.calling and !instruction.indirect);
    const rel = instruction.rel.?;
    try std.testing.expectEqual(@as(usize, 0x1000 + 5 + 0x0B), rel.dest);
    try std.testing.expectEqual(@as(u8, 1), rel.field_off);
    try std.testing.expectEqual(@as(u8, 4), rel.field_size);
}

test "decodeInstruction: jcc rel8 has a 1-byte relative field" {
    // 74 0A  =>  je $+2+0x0A
    const code = [_]u8{ 0x74, 0x0A };
    const instruction = try decodeInstruction(&code, 0x2000);
    try std.testing.expect(instruction.branching);
    const rel = instruction.rel.?;
    try std.testing.expectEqual(@as(usize, 0x2000 + 2 + 0x0A), rel.dest);
    try std.testing.expectEqual(@as(u8, 1), rel.field_off);
    try std.testing.expectEqual(@as(u8, 1), rel.field_size);
}

test "decodeInstruction: call rel32 is branching and calling" {
    // E8 00000000  =>  call $+5
    const code = [_]u8{ 0xE8, 0x00, 0x00, 0x00, 0x00 };
    const instruction = try decodeInstruction(&code, 0x3000);
    try std.testing.expect(instruction.branching and instruction.calling and !instruction.indirect);
    try std.testing.expectEqual(@as(usize, 0x3000 + 5), instruction.rel.?.dest);
}

test "decodeInstruction: non-relative and classification helpers" {
    const ret = try decodeInstruction(&[_]u8{0xC3}, 0x4000);
    try std.testing.expect(ret.rel == null and ret.isReturn());

    const nop = try decodeInstruction(&[_]u8{0x90}, 0x4000);
    try std.testing.expect(nop.isNop() and !nop.isReturn());
}

test "decodeInstruction: x64 RIP-relative lea uses the displacement field" {
    if (builtin.target.cpu.arch != .x86_64) return error.SkipZigTest;
    // 48 8D 05 10000000  =>  lea rax, [rip+0x10]
    const code = [_]u8{ 0x48, 0x8D, 0x05, 0x10, 0x00, 0x00, 0x00 };
    const instruction = try decodeInstruction(&code, 0x5000);
    try std.testing.expect(!instruction.branching and !instruction.indirect);
    const rel = instruction.rel.?;
    try std.testing.expectEqual(@as(usize, 0x5000 + 7 + 0x10), rel.dest);
    try std.testing.expectEqual(@as(u8, 3), rel.field_off);
    try std.testing.expectEqual(@as(u8, 4), rel.field_size);
}

test "decodeInstruction: x64 indirect jmp [rip+x] is marked indirect" {
    if (builtin.target.cpu.arch != .x86_64) return error.SkipZigTest;
    // FF 25 10000000  =>  jmp qword [rip+0x10] (the relative field is the pointer slot)
    const code = [_]u8{ 0xFF, 0x25, 0x10, 0x00, 0x00, 0x00 };
    const instruction = try decodeInstruction(&code, 0x6000);
    try std.testing.expect(instruction.branching and instruction.indirect);
    const rel = instruction.rel.?;
    try std.testing.expectEqual(@as(usize, 0x6000 + 6 + 0x10), rel.dest);
    try std.testing.expectEqual(@as(u8, 2), rel.field_off);
    try std.testing.expectEqual(@as(u8, 4), rel.field_size);
}
