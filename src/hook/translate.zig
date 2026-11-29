//! Out-of-line translation of a RIP-relative *data* instruction whose displacement
//! field can no longer reach its target after the stolen prologue moves into a
//! trampoline. This closes the gap that the in-place relocator (relocate.zig) leaves
//! open: when `lea/mov/add … [rip+disp32]` is moved more than ±2GB from the data it
//! references, the `disp32` overflows and can't be rewritten. PolyHook calls this
//! "translation"; it is the feature that lets it hook functions a copy-only engine
//! must reject.
//!
//! Instead of rejecting, we emit a small stub that materializes the absolute target
//! in a scratch register and re-runs the instruction through `[reg]`, then jumps
//! back into the trampoline. The relocated prologue's copy of the instruction is
//! replaced (by the caller) with a `jmp` to this stub.
//!
//! Unlike PolyHook — which re-assembles the instruction from a text form and does a
//! load / op / store dance — we keep the memory operand a memory operand and only
//! swap its addressing mode `[rip+disp]` → `[reg]`, re-encoding with the Zydis
//! *encoder* (the one place in the engine the encoder is used). The CPU performs the
//! load/store, so there is no scratch-value shuffling, and every addressing form,
//! prefix and operand size the decoder accepts round-trips correctly.
//!
//! x64 only — RIP-relative addressing does not exist on x86, so `plan` rejects there.

const std = @import("std");
const builtin = @import("builtin");
const disasm = @import("disasm");
const c = disasm.c;

pub const Error = error{Untranslatable};

/// Fixed stub overhead around the re-encoded instruction (see `writeStub`):
///   lea rsp,[rsp-0x80]       5   protect the red zone before touching the stack
///   push base               ≤2   save the scratch register
///   mov  base, imm64        10   movabs absolute target
///   <re-encoded instruction> …   plan.code_len
///   pop  base               ≤2   restore the scratch register
///   lea rsp,[rsp+0x80]       8   undo the red-zone adjust (lea, so flags survive)
///   jmp  resume (E9 rel32)   5   back into the trampoline (always in range)
/// The two register-form ops are sized at their 2-byte max so the figure is an
/// upper bound regardless of which scratch register is chosen.
const overhead = 5 + 2 + 10 + 2 + 8 + 5;

/// Upper bound on the size of one translation stub.
pub const max_stub = overhead + disasm.max_instruction_len;

/// A pre-computed translation: which scratch register to use and the instruction
/// re-encoded to dereference that register instead of RIP. Address-independent, so
/// it is computed once (before the trampoline is allocated) and reused at write
/// time — only the absolute target and the jump-back are filled in by `writeStub`.
pub const Plan = struct {
    /// 0-15 encoding id of the scratch base register.
    base_id: u8,
    /// The instruction with its `[rip+disp]` operand rewritten to `[base]`.
    code: [disasm.max_instruction_len]u8 = undefined,
    code_len: u8,
};

/// Total bytes a stub built from `p` occupies.
pub fn stubSize(p: Plan) usize {
    return overhead + p.code_len;
}

const Candidate = struct { id: u8, reg: c.ZydisRegister };

/// Scratch-register candidates, tried in order. RSP and RBP are excluded: RSP is
/// what the stub juggles, and RBP would force a longer `[rbp+0]` encoding. Any of
/// these can hold the absolute address; we pick the first the instruction doesn't
/// itself use.
const candidates = [_]Candidate{
    .{ .id = 15, .reg = c.ZYDIS_REGISTER_R15 },
    .{ .id = 14, .reg = c.ZYDIS_REGISTER_R14 },
    .{ .id = 13, .reg = c.ZYDIS_REGISTER_R13 },
    .{ .id = 12, .reg = c.ZYDIS_REGISTER_R12 },
    .{ .id = 11, .reg = c.ZYDIS_REGISTER_R11 },
    .{ .id = 10, .reg = c.ZYDIS_REGISTER_R10 },
    .{ .id = 9, .reg = c.ZYDIS_REGISTER_R9 },
    .{ .id = 8, .reg = c.ZYDIS_REGISTER_R8 },
    .{ .id = 7, .reg = c.ZYDIS_REGISTER_RDI },
    .{ .id = 6, .reg = c.ZYDIS_REGISTER_RSI },
    .{ .id = 3, .reg = c.ZYDIS_REGISTER_RBX },
    .{ .id = 2, .reg = c.ZYDIS_REGISTER_RDX },
    .{ .id = 1, .reg = c.ZYDIS_REGISTER_RCX },
    .{ .id = 0, .reg = c.ZYDIS_REGISTER_RAX },
};

/// The 64-bit register enclosing `reg` (so a sub-register clashes with a candidate).
fn largest(reg: c.ZydisRegister) c.ZydisRegister {
    return c.ZydisRegisterGetLargestEnclosing(c.ZYDIS_MACHINE_MODE_LONG_64, reg);
}

/// The 64-bit root of a register operand, or null for slots that never clash with a
/// scratch candidate (`NONE`, and the `RIP`/`EIP` base of the operand being swapped).
fn rootOf(reg: c.ZydisRegister) ?c.ZydisRegister {
    if (reg == c.ZYDIS_REGISTER_NONE or reg == c.ZYDIS_REGISTER_RIP or reg == c.ZYDIS_REGISTER_EIP) {
        return null;
    }
    return largest(reg);
}

/// Decide whether `instruction` (a non-branching RIP-relative data op) can be translated,
/// and if so pick a scratch register and pre-encode its `[reg]` form. Rejects with
/// `Untranslatable` if the instruction uses RSP (the stub's stack juggling would
/// corrupt it), if no scratch register is free, or if the encoder can't render the
/// rewritten instruction — the honest fallback that keeps a hook from silently
/// miscompiling.
pub fn plan(instruction: *const disasm.Instruction) Error!Plan {
    if (builtin.target.cpu.arch != .x86_64) return error.Untranslatable;

    const dec = disasm.decodeFull(instruction.raw()) catch return error.Untranslatable;

    // Collect the 64-bit roots of every register the instruction reads or writes —
    // explicit and implicit — so the scratch register can't be one of them.
    var used: [c.ZYDIS_MAX_OPERAND_COUNT * 2]c.ZydisRegister = undefined;
    var used_count: usize = 0;
    for (dec.operands[0..dec.instruction.operand_count]) |*op| {
        switch (op.type) {
            c.ZYDIS_OPERAND_TYPE_REGISTER => {
                if (rootOf(op.unnamed_0.reg.value)) |r| {
                    used[used_count] = r;
                    used_count += 1;
                }
            },
            c.ZYDIS_OPERAND_TYPE_MEMORY => {
                for ([_]c.ZydisRegister{ op.unnamed_0.mem.base, op.unnamed_0.mem.index }) |reg| {
                    if (rootOf(reg)) |r| {
                        used[used_count] = r;
                        used_count += 1;
                    }
                }
            },
            else => {},
        }
    }

    // An op that touches RSP is untranslatable — the stub's stack juggling would
    // corrupt it. Otherwise pick the first candidate the op doesn't already use.
    for (used[0..used_count]) |r| if (r == c.ZYDIS_REGISTER_RSP) return error.Untranslatable;
    const base = pick: {
        for (candidates) |cand| {
            const clash = for (used[0..used_count]) |u| {
                if (u == cand.reg) break true;
            } else false;
            if (!clash) break :pick cand;
        }
        return error.Untranslatable;
    };

    // Re-encode the instruction with its RIP-relative operand swapped to `[base]`.
    var req: c.ZydisEncoderRequest = std.mem.zeroes(c.ZydisEncoderRequest);
    if (!disasm.zyanSucceeded(c.ZydisEncoderDecodedInstructionToEncoderRequest(
        &dec.instruction,
        &dec.operands,
        dec.instruction.operand_count_visible,
        &req,
    ))) return error.Untranslatable;

    var swapped = false;
    var k: usize = 0;
    while (k < req.operand_count) : (k += 1) {
        const op = &req.operands[k];
        if (op.type == c.ZYDIS_OPERAND_TYPE_MEMORY and
            (op.mem.base == c.ZYDIS_REGISTER_RIP or op.mem.base == c.ZYDIS_REGISTER_EIP))
        {
            op.mem.base = base.reg;
            op.mem.index = c.ZYDIS_REGISTER_NONE;
            op.mem.scale = 0;
            op.mem.displacement = 0;
            swapped = true;
        }
    }
    if (!swapped) return error.Untranslatable;

    var result: Plan = .{ .base_id = base.id, .code_len = 0 };
    var len: usize = result.code.len;
    if (!disasm.zyanSucceeded(c.ZydisEncoderEncodeInstruction(&req, @ptrCast(&result.code), &len))) {
        return error.Untranslatable;
    }
    result.code_len = @intCast(len);
    return result;
}

/// Write the full translation stub for `plan` into `buf`, returning its length.
/// `abs_target` is the absolute address the original RIP-relative operand resolved
/// to; `stub_addr` is where `buf` lives; `resume_addr` is the trampoline address to
/// continue at (the instruction following the translated one). Caller must size
/// `buf` to at least `stubSize(plan)`.
pub fn writeStub(buf: []u8, p: Plan, abs_target: usize, stub_addr: usize, resume_addr: usize) usize {
    var o: usize = 0;
    // lea rsp,[rsp-0x80]
    o += emit(buf[o..], &.{ 0x48, 0x8D, 0x64, 0x24, 0x80 });
    o += pushPop(buf[o..], 0x50, p.base_id); // push base
    o += movAbs(buf[o..], p.base_id, abs_target); // mov base, abs_target
    o += emit(buf[o..], p.code[0..p.code_len]); // re-encoded instruction
    o += pushPop(buf[o..], 0x58, p.base_id); // pop base
    // lea rsp,[rsp+0x80] — restores rsp without disturbing the flags the
    // re-encoded instruction may have just set.
    o += emit(buf[o..], &.{ 0x48, 0x8D, 0xA4, 0x24, 0x80, 0x00, 0x00, 0x00 });
    o += jumpRel32(buf[o..], stub_addr + o, resume_addr); // jmp resume
    return o;
}

fn emit(buf: []u8, bytes: []const u8) usize {
    @memcpy(buf[0..bytes.len], bytes);
    return bytes.len;
}

/// `push`/`pop` of a 64-bit register: `base_op` is 0x50 (push) or 0x58 (pop).
/// Registers r8-r15 take a REX.B prefix; rax-rdi encode in the opcode directly.
fn pushPop(buf: []u8, base_op: u8, id: u8) usize {
    if (id >= 8) {
        buf[0] = 0x41; // REX.B
        buf[1] = base_op | (id & 7);
        return 2;
    }
    buf[0] = base_op | id;
    return 1;
}

/// `mov r64, imm64` (movabs): REX.W (+REX.B for r8-r15), B8+reg, then the imm64.
fn movAbs(buf: []u8, id: u8, value: usize) usize {
    buf[0] = if (id >= 8) 0x49 else 0x48; // REX.W [+ .B]
    buf[1] = 0xB8 | (id & 7);
    std.mem.writeInt(u64, buf[2..][0..8], value, .little);
    return 10;
}

/// Write a self-contained `E9 rel32` near jump from `from` to `dest`, returning its
/// length (5). `from` is the address of the `E9` byte. The caller must guarantee
/// `dest` is within ±2GB (both the stub's tail jump and the prologue→stub redirect
/// land inside the same trampoline block, so the rel32 always reaches).
pub fn jumpRel32(buf: []u8, from: usize, dest: usize) usize {
    buf[0] = 0xE9;
    const rel = @as(i64, @intCast(dest)) - @as(i64, @intCast(from + 5));
    std.mem.writeInt(i32, buf[1..][0..4], @intCast(rel), .little);
    return 5;
}

// ─── tests ──────────────────────────────────────────────────────────────────

const mem_alloc = @import("mem_alloc/mem_alloc.zig");
const mem_protect = @import("mem_protect/mem_protect.zig");

/// Find and decode the re-encoded instruction inside a built stub: it sits after
/// `lea rsp,[rsp-0x80]` (5), `push base` (1-2) and `mov base, imm64` (10).
fn stubReencoded(buf: []const u8, base_id: u8) !disasm.Instruction {
    const push_len: usize = if (base_id >= 8) 2 else 1;
    return disasm.decodeInstruction(buf[5 + push_len + 10 ..], 0);
}

test "plan: lea rax,[rip+x] re-encodes to lea rax,[reg] (no deref needed)" {
    if (builtin.target.cpu.arch != .x86_64) return error.SkipZigTest;
    // 48 8D 05 disp32  ->  lea rax,[rip+disp]
    var instruction = try disasm.decodeInstruction(&[_]u8{ 0x48, 0x8D, 0x05, 0x10, 0x00, 0x00, 0x00 }, 0x1000);
    const p = try plan(&instruction);

    // rax is operand 0, so the scratch register must not be rax.
    try std.testing.expect(p.base_id != 0);
    const re = try disasm.decodeInstruction(p.code[0..p.code_len], 0);
    try std.testing.expect(re.mnemonic == disasm.c.ZYDIS_MNEMONIC_LEA);
    try std.testing.expect(re.rel == null); // no longer RIP-relative
}

test "plan: mov rax,[rip+x] picks a non-rax scratch and stays a load" {
    if (builtin.target.cpu.arch != .x86_64) return error.SkipZigTest;
    // 48 8B 05 disp32  ->  mov rax,[rip+disp]
    var instruction = try disasm.decodeInstruction(&[_]u8{ 0x48, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00 }, 0x2000);
    const p = try plan(&instruction);
    try std.testing.expect(p.base_id != 0); // not rax (rax is the destination)

    const re = try disasm.decodeInstruction(p.code[0..p.code_len], 0);
    try std.testing.expect(re.mnemonic == disasm.c.ZYDIS_MNEMONIC_MOV);
    try std.testing.expect(re.rel == null);
}

test "plan: an instruction using rsp is rejected" {
    if (builtin.target.cpu.arch != .x86_64) return error.SkipZigTest;
    // 48 89 25 disp32  ->  mov [rip+disp], rsp   (stub would corrupt rsp)
    var instruction = try disasm.decodeInstruction(&[_]u8{ 0x48, 0x89, 0x25, 0x10, 0x00, 0x00, 0x00 }, 0x3000);
    try std.testing.expectError(error.Untranslatable, plan(&instruction));
}

test "writeStub: structure round-trips through the decoder" {
    if (builtin.target.cpu.arch != .x86_64) return error.SkipZigTest;
    var instruction = try disasm.decodeInstruction(&[_]u8{ 0x48, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00 }, 0x2000);
    const p = try plan(&instruction);

    var buf: [max_stub]u8 = undefined;
    const stub_addr: usize = 0x4000_0000;
    const resume_addr: usize = 0x4000_1234;
    const len = writeStub(&buf, p, 0xDEAD_BEEF, stub_addr, resume_addr);
    try std.testing.expectEqual(stubSize(p), len);

    // First instruction is the red-zone-protecting lea rsp,[rsp-0x80].
    const first = try disasm.decodeInstruction(buf[0..], stub_addr);
    try std.testing.expect(first.mnemonic == disasm.c.ZYDIS_MNEMONIC_LEA);

    // The re-encoded body matches the plan.
    const re = try stubReencoded(&buf, p.base_id);
    try std.testing.expectEqualSlices(u8, p.code[0..p.code_len], re.raw());

    // Last instruction is a jmp that resolves back to resume_addr.
    const jmp = try disasm.decodeInstruction(buf[len - 5 ..], stub_addr + len - 5);
    try std.testing.expect(jmp.mnemonic == disasm.c.ZYDIS_MNEMONIC_JMP);
    try std.testing.expectEqual(resume_addr, jmp.rel.?.dest);
}

test "writeStub: executes a translated load and returns the data" {
    if (builtin.target.cpu.arch != .x86_64) return error.SkipZigTest;

    // A data word the translated instruction will read, and a place to land after.
    const data: u64 = 0x0123_4567_89AB_CDEF;

    // Build `mov rax,[rip+0]` as if it lived at some address; the absolute target we
    // feed the stub is &data, so the encoded disp is irrelevant — the stub uses the
    // absolute address. Lay out: [stub][ret] in one exec page and call into it.
    var instruction = try disasm.decodeInstruction(&[_]u8{ 0x48, 0x8B, 0x05, 0x00, 0x00, 0x00, 0x00 }, 0);
    const p = try plan(&instruction);

    const page = try mem_alloc.allocExec(max_stub + 1);
    defer mem_alloc.freeExec(page);
    const stub_addr = @intFromPtr(page.ptr);
    const ret_addr = stub_addr + max_stub; // landing pad: a lone `ret`
    _ = writeStub(page, p, @intFromPtr(&data), stub_addr, ret_addr);
    page[max_stub] = 0xC3; // ret
    mem_protect.flushIcache(stub_addr, page.len);
    try mem_alloc.protectExec(page); // write, then seal RX (W^X) before executing the stub

    const Fn = *const fn () callconv(.c) u64;
    const got = @as(Fn, @ptrCast(page.ptr))();
    try std.testing.expectEqual(data, got); // rax loaded from &data, control resumed
}
