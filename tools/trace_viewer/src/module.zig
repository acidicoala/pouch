//! Maps a trace address (module-relative, the value a static disassembly
//! prints) back to the module file's bytes and disassembles it through
//! `pouch.disasm` — the same Zydis-backed decoder the analyzer uses — so the
//! viewer needs no objdump and no sidecar.

const std = @import("std");
const pouch = @import("pouch");
const disasm = pouch.disasm;
const c = disasm.c;

/// One loadable range: file bytes at `file_off` live at virtual address
/// `vaddr` for `size` bytes. A trace address `a` with `vaddr <= a < vaddr+size`
/// reads from `file_off + (a - vaddr)`.
const Range = struct { vaddr: u64, file_off: u64, size: u64 };

pub const Kind = enum { elf, pe, unknown };

pub const Module = struct {
    gpa: std.mem.Allocator,
    bytes: []u8,
    ranges: []Range,
    /// The format recognized, for the status line.
    kind: Kind,

    pub fn deinit(m: *Module) void {
        m.gpa.free(m.bytes);
        m.gpa.free(m.ranges);
        m.* = undefined;
    }

    /// Reads and parses the module at `path`. Returns null when the file
    /// cannot be read (not on this machine, no permission); errors only on
    /// allocation failure.
    pub fn load(gpa: std.mem.Allocator, io: std.Io, path: []const u8) error{OutOfMemory}!?Module {
        const data = std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(1 << 30)) catch return null;
        errdefer gpa.free(data);
        var ranges: std.ArrayList(Range) = .empty;
        errdefer ranges.deinit(gpa);
        const kind: Kind = k: {
            if (parseElf(gpa, data, &ranges)) break :k .elf;
            if (parsePe(gpa, data, &ranges)) break :k .pe;
            break :k .unknown;
        };
        return .{
            .gpa = gpa,
            .bytes = data,
            .ranges = try ranges.toOwnedSlice(gpa),
            .kind = kind,
        };
    }

    /// Up to `max_instruction_len` bytes at the trace address `a`, or null when
    /// no loadable range holds it.
    fn bytesAt(m: Module, a: u64) ?[]const u8 {
        for (m.ranges) |r| {
            if (a >= r.vaddr and a < r.vaddr + r.size) {
                const fo = r.file_off + (a - r.vaddr);
                if (fo >= m.bytes.len) return null;
                const end = @min(m.bytes.len, fo + disasm.max_instruction_len);
                return m.bytes[fo..end];
            }
        }
        return null;
    }

    /// Disassembles the instruction at trace address `a` into a mnemonic and a
    /// list of typed operand tokens, for aligned and colored rendering. Token
    /// text is copied into `buf`; the tokens into `toks`. Returns null when the
    /// address is outside the module or will not decode. The returned slices
    /// borrow `buf`, so they live only as long as it does.
    pub fn disasmLine(m: Module, a: u64, buf: []u8, toks: []Tok) ?Line {
        const code = m.bytesAt(a) orelse return null;
        const dec = disasm.decodeFull(code) catch return null;
        var fmt: c.ZydisFormatter = undefined;
        if (!disasm.zyanSucceeded(c.ZydisFormatterInit(&fmt, c.ZYDIS_FORMATTER_STYLE_INTEL))) return null;

        var tbuf: [256]u8 = undefined;
        var token: [*c]const c.ZydisFormatterToken = undefined;
        const st = c.ZydisFormatterTokenizeInstruction(
            &fmt,
            &dec.instruction,
            &dec.operands,
            dec.instruction.operand_count_visible,
            &tbuf,
            tbuf.len,
            a,
            &token,
            null,
        );
        if (!disasm.zyanSucceeded(st)) return null;

        var mnemonic: []const u8 = "";
        var n: usize = 0;
        var used: usize = 0;
        while (true) {
            var ttype: c.ZydisTokenType = 0;
            var value: [*c]const u8 = undefined;
            if (!disasm.zyanSucceeded(c.ZydisFormatterTokenGetValue(token, &ttype, &value))) break;
            const s = std.mem.span(value);
            // Drop only the whitespace that separates the mnemonic from the
            // first operand (the mnemonic is its own column); keep the spacing
            // between operands, e.g. after a comma.
            if ((ttype != c.ZYDIS_TOKEN_WHITESPACE or n > 0) and used + s.len <= buf.len) {
                @memcpy(buf[used..][0..s.len], s);
                const copied = buf[used..][0..s.len];
                used += s.len;
                if (ttype == c.ZYDIS_TOKEN_MNEMONIC) {
                    mnemonic = copied;
                } else if (n < toks.len) {
                    toks[n] = .{ .kind = tokKind(ttype), .text = copied };
                    n += 1;
                }
            }
            if (!disasm.zyanSucceeded(c.ZydisFormatterTokenNext(&token))) break;
        }
        return .{ .mnemonic = mnemonic, .ops = toks[0..n] };
    }
};

/// A rough class for one formatter token, enough to color it.
pub const TokKind = enum { mnemonic, reg, imm, addr, mem, delim, prefix, other };

pub const Tok = struct { kind: TokKind, text: []const u8 };

/// A disassembled instruction split for tabular, colored drawing: the mnemonic
/// (its own aligned column) and the operand tokens after it.
pub const Line = struct {
    mnemonic: []const u8,
    ops: []const Tok,
};

fn tokKind(t: c.ZydisTokenType) TokKind {
    return switch (t) {
        c.ZYDIS_TOKEN_MNEMONIC => .mnemonic,
        c.ZYDIS_TOKEN_REGISTER => .reg,
        c.ZYDIS_TOKEN_IMMEDIATE => .imm,
        c.ZYDIS_TOKEN_DISPLACEMENT => .imm,
        c.ZYDIS_TOKEN_ADDRESS_ABS, c.ZYDIS_TOKEN_ADDRESS_REL, c.ZYDIS_TOKEN_SYMBOL => .addr,
        c.ZYDIS_TOKEN_PARENTHESIS_OPEN, c.ZYDIS_TOKEN_PARENTHESIS_CLOSE, c.ZYDIS_TOKEN_DELIMITER => .delim,
        c.ZYDIS_TOKEN_TYPECAST => .mem,
        c.ZYDIS_TOKEN_PREFIX => .prefix,
        else => .other,
    };
}

/// Fills `ranges` from an ELF's PT_LOAD program headers. Little-endian only
/// (every target here is x86/x64). Returns false when the bytes are not ELF.
fn parseElf(gpa: std.mem.Allocator, d: []const u8, ranges: *std.ArrayList(Range)) bool {
    if (d.len < 64 or !std.mem.eql(u8, d[0..4], "\x7fELF")) return false;
    const is64 = d[4] == 2;
    const PT_LOAD = 1;
    if (is64) {
        const e_phoff = rd(u64, d, 0x20) orelse return false;
        const e_phentsize = rd(u16, d, 0x36) orelse return false;
        const e_phnum = rd(u16, d, 0x38) orelse return false;
        var i: usize = 0;
        while (i < e_phnum) : (i += 1) {
            const ph = e_phoff + i * e_phentsize;
            if ((rd(u32, d, ph) orelse 0) != PT_LOAD) continue;
            const off = rd(u64, d, ph + 0x08) orelse continue;
            const vaddr = rd(u64, d, ph + 0x10) orelse continue;
            const filesz = rd(u64, d, ph + 0x20) orelse continue;
            ranges.append(gpa, .{ .vaddr = vaddr, .file_off = off, .size = filesz }) catch return true;
        }
    } else {
        const e_phoff = rd(u32, d, 0x1c) orelse return false;
        const e_phentsize = rd(u16, d, 0x2a) orelse return false;
        const e_phnum = rd(u16, d, 0x2c) orelse return false;
        var i: usize = 0;
        while (i < e_phnum) : (i += 1) {
            const ph = e_phoff + i * e_phentsize;
            if ((rd(u32, d, ph) orelse 0) != PT_LOAD) continue;
            const off = rd(u32, d, ph + 0x04) orelse continue;
            const vaddr = rd(u32, d, ph + 0x08) orelse continue;
            const filesz = rd(u32, d, ph + 0x10) orelse continue;
            ranges.append(gpa, .{ .vaddr = off_to_u64(vaddr), .file_off = off, .size = filesz }) catch return true;
        }
    }
    return ranges.items.len > 0;
}

/// Fills `ranges` from a PE's section table, mapping each section's virtual
/// address (an RVA) to its raw file offset. A trace address that still will
/// not map (the capture stored a VA) is retried against `image_base` by the
/// caller through `disasmAt`, which only sees RVAs here. Returns false when
/// the bytes are not PE.
fn parsePe(gpa: std.mem.Allocator, d: []const u8, ranges: *std.ArrayList(Range)) bool {
    if (d.len < 0x40 or d[0] != 'M' or d[1] != 'Z') return false;
    const pe = rd(u32, d, 0x3c) orelse return false;
    if (pe + 24 > d.len or !std.mem.eql(u8, d[pe..][0..4], "PE\x00\x00")) return false;
    const n_sections = rd(u16, d, pe + 6) orelse return false;
    const opt_size = rd(u16, d, pe + 20) orelse return false;
    const sect = pe + 24 + opt_size;
    var i: usize = 0;
    while (i < n_sections) : (i += 1) {
        const s = sect + i * 40;
        if (s + 40 > d.len) break;
        const vsize = rd(u32, d, s + 8) orelse continue;
        const vaddr = rd(u32, d, s + 12) orelse continue;
        const rawsize = rd(u32, d, s + 16) orelse continue;
        const rawoff = rd(u32, d, s + 20) orelse continue;
        ranges.append(gpa, .{
            .vaddr = off_to_u64(vaddr),
            .file_off = off_to_u64(rawoff),
            .size = off_to_u64(@max(vsize, rawsize)),
        }) catch return true;
    }
    return ranges.items.len > 0;
}

inline fn off_to_u64(x: anytype) u64 {
    return @intCast(x);
}

/// Reads a little-endian integer at byte offset `at`, or null when it would
/// run past the end.
fn rd(comptime T: type, d: []const u8, at: usize) ?T {
    const n = @sizeOf(T);
    if (at + n > d.len) return null;
    return std.mem.readInt(T, d[at..][0..n], .little);
}
