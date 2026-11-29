//! Dynamic-library introspection. `DynLib` is cross-platform load / `lookup` /
//! `close`; `imageBitness`, `getSections`, and `getSymbol` are pure PE/ELF byte logic,
//! fixture-tested on every target. The OS-specific loader queries (module path, handles,
//! load bias) dispatch to the per-OS arm in `linux.zig` / `windows.zig`.

const builtin = @import("builtin");
const std = @import("std");

const impl = switch (builtin.target.os.tag) {
    .linux => @import("linux.zig"),
    .windows => @import("windows.zig"),
    else => struct {},
};

/// Cross-platform load / `lookup` / `close`. `std.DynLib` handles POSIX via dlopen,
/// but `std.DynLib` has no Windows arm (it `@compileError`s there), so on
/// Windows we wrap `LoadLibraryW` / `FreeLibrary` ourselves and resolve symbols via
/// `win.getProcAddress`.
pub const DynLib = if (builtin.target.os.tag == .windows) impl.WindowsDynLib else std.DynLib;

pub const Bitness = enum { bits32, bits64 };

/// Determine the bitness of a loaded module image from its header, or null if the
/// bytes aren't a recognizable PE or ELF image.
pub fn imageBitness(image: []const u8) ?Bitness {
    // ELF: e_ident[EI_CLASS] at offset 4 (1 = 32-bit, 2 = 64-bit).
    if (image.len >= 5 and std.mem.eql(u8, image[0..4], "\x7fELF")) {
        return switch (image[4]) {
            1 => .bits32,
            2 => .bits64,
            else => null,
        };
    }

    // PE: MZ -> e_lfanew (u32 @ 0x3C) -> "PE\0\0" -> optional-header magic.
    if (image.len >= 0x40 and image[0] == 'M' and image[1] == 'Z') {
        // Widen to usize: a crafted e_lfanew near 0xFFFFFFFF would overflow `pe_off + 26`
        // in u32 and panic. `image.len >= 0x40` keeps `image.len - 26` from underflowing.
        const pe_off: usize = std.mem.readInt(u32, image[0x3c..][0..4], .little);
        if (pe_off > image.len - 26) return null;
        if (!std.mem.eql(u8, image[pe_off..][0..4], "PE\x00\x00")) return null;
        const magic = std.mem.readInt(u16, image[pe_off + 24 ..][0..2], .little);
        return switch (magic) {
            0x10b => .bits32, // PE32
            0x20b => .bits64, // PE32+
            else => null,
        };
    }

    return null;
}

/// A named section's image-relative virtual address (ELF `sh_addr` / PE `VirtualAddress`,
/// an RVA) and byte length. Add a module's load bias (`moduleBase`) to `addr` for the
/// section's runtime range — the contract holds for both ELF and PE.
pub const Section = struct { name: []const u8, addr: u64, size: u64 };

/// Walk `image`'s section table — ELF or PE — and write into `out` every section whose
/// name begins with `name_prefix`, returning the count written (capped at `out.len`). Pure
/// byte logic over a file or mapped image (section RVAs are identical in both), so it's
/// fixture-tested on every target, 32- and 64-bit. A *prefix* predicate (not an exact name)
/// is deliberate: exact section names proved brittle, and a prefix matches families like
/// `.text` / `.text.hot` or clang's `.rodata.strN.M` pools. Returns 0 if `image` is not a
/// section-bearing ELF/PE; returned `name`s borrow `image`.
pub fn getSections(image: []const u8, name_prefix: []const u8, out: []Section) usize {
    if (out.len == 0) return 0;
    if (image.len >= 2 and image[0] == 'M' and image[1] == 'Z') return peSections(image, name_prefix, out);
    var header_reader = std.Io.Reader.fixed(image);
    const header = std.elf.Header.read(&header_reader) catch return 0;
    if (header.shoff == 0 or header.shnum == 0 or header.shstrndx >= header.shnum) return 0;

    // Section names index into the shstrtab section, whose file offset locates the table.
    const strtab_off = blk: {
        var it = header.iterateSectionHeadersBuffer(image);
        var i: usize = 0;
        while (it.next() catch return 0) |shdr| : (i += 1) {
            if (i == header.shstrndx) break :blk shdr.sh_offset;
        }
        return 0;
    };

    var count: usize = 0;
    var it = header.iterateSectionHeadersBuffer(image);
    while (count < out.len) {
        const shdr = (it.next() catch break) orelse break;
        const name = cstrAt(image, strtab_off + shdr.sh_name) orelse continue;
        if (!std.mem.startsWith(u8, name, name_prefix)) continue;
        out[count] = .{ .name = name, .addr = shdr.sh_addr, .size = shdr.sh_size };
        count += 1;
    }
    return count;
}

/// The PE arm of `getSections`: parse the COFF section table via `std.coff` and emit each
/// matching section's `VirtualAddress` (RVA) and `VirtualSize`. RVAs are identical in a
/// file image and a mapped one, so this runs on either; a consumer with a loaded module
/// passes `base[0..SizeOfImage]`. Long (`/offset`) section names are skipped — the names a
/// caller probes (`.text`, `.rdata`, `.plt`) are all short inline names.
fn peSections(image: []const u8, name_prefix: []const u8, out: []Section) usize {
    const is_loaded = false; // section RVAs read the same from a file or a mapped image
    const coff = std.coff.Coff.init(image, is_loaded) catch return 0;
    if (!coff.is_image) return 0;
    var count: usize = 0;
    for (coff.getSectionHeaders()) |*sh| {
        if (count == out.len) break;
        const name = sh.getName() orelse continue;
        if (!std.mem.startsWith(u8, name, name_prefix)) continue;
        out[count] = .{ .name = name, .addr = sh.virtual_address, .size = sh.virtual_size };
        count += 1;
    }
    return count;
}

/// A defined dynamic symbol's image-relative virtual address (ELF `st_value`, an RVA like a
/// section's) and byte size, looked up by exact name in `image`'s `.dynsym`. Add a module's
/// load bias (`moduleBase`) to `addr` for the symbol's runtime address — the same
/// `runtime = moduleBase + addr` contract `getSections` uses. Pure byte logic over a file or
/// mapped image, fixture-tested on every target, 32- and 64-bit. Returns null if `image` is
/// not an ELF carrying a `.dynsym`, or has no *defined* symbol named `name` (undefined
/// imports are skipped); a returned `name` borrows `image`. Windows symbol resolution is a
/// runtime concern handled by `win.getProcAddress`, so this arm is ELF-only.
pub fn getSymbol(image: []const u8, name: []const u8) ?Section {
    var header_reader = std.Io.Reader.fixed(image);
    const header = std.elf.Header.read(&header_reader) catch return null;
    if (header.shoff == 0 or header.shnum == 0) return null;

    // Locate `.dynsym` (the exported symbols `dlsym` would see) and, via its `sh_link`,
    // the `.dynstr` that names its entries.
    var sym_off: u64 = 0;
    var sym_size: u64 = 0;
    var sym_entsize: u64 = 0;
    var str_index: u32 = 0;
    {
        var it = header.iterateSectionHeadersBuffer(image);
        while (it.next() catch return null) |shdr| {
            if (shdr.sh_type == @backingInt(std.elf.SHT.DYNSYM)) {
                sym_off = shdr.sh_offset;
                sym_size = shdr.sh_size;
                sym_entsize = shdr.sh_entsize;
                str_index = shdr.sh_link;
                break;
            }
        }
    }
    if (sym_off == 0 or sym_size == 0) return null;

    const str_off = blk: {
        var it = header.iterateSectionHeadersBuffer(image);
        var i: u32 = 0;
        while (it.next() catch return null) |shdr| : (i += 1) {
            if (i == str_index) break :blk shdr.sh_offset;
        }
        return null;
    };

    const min_entsize: usize = if (header.is_64) 24 else 16;
    const entsize: usize = if (sym_entsize >= min_entsize) @intCast(sym_entsize) else min_entsize;
    var off: u64 = sym_off;
    const end = sym_off + sym_size;
    while (off + entsize <= end and off + entsize <= image.len) : (off += entsize) {
        const e = image[@intCast(off)..][0..entsize];
        const sym = readSym(e, header.is_64, header.endian);
        if (sym.shndx == 0) continue; // SHN_UNDEF — an import, not defined in this image
        const sname = cstrAt(image, str_off + sym.name) orelse continue;
        if (!std.mem.eql(u8, sname, name)) continue;
        return .{ .name = sname, .addr = sym.value, .size = sym.size };
    }
    return null;
}

/// Read an ELF symbol-table entry's `st_name` / `st_value` / `st_size` / `st_shndx` from
/// `e` (length >= the class's entry size), honoring class and endianness. The 32- and 64-bit
/// `Elf*_Sym` layouts order the fields differently, so each is unpacked at its own offsets.
fn readSym(e: []const u8, is_64: bool, endian: std.lang.Endian) struct { name: u32, value: u64, size: u64, shndx: u16 } {
    const name = std.mem.readInt(u32, e[0..4], endian); // `st_name` leads both layouts
    return if (is_64) .{
        .name = name,
        .shndx = std.mem.readInt(u16, e[6..][0..2], endian),
        .value = std.mem.readInt(u64, e[8..][0..8], endian),
        .size = std.mem.readInt(u64, e[16..][0..8], endian),
    } else .{
        .name = name,
        .value = std.mem.readInt(u32, e[4..][0..4], endian),
        .size = std.mem.readInt(u32, e[8..][0..4], endian),
        .shndx = std.mem.readInt(u16, e[12..][0..2], endian),
    };
}

/// The NUL-terminated string at `off`, borrowing `image`; null if out of range/unterminated.
fn cstrAt(image: []const u8, off: u64) ?[]const u8 {
    if (off >= image.len) return null;
    const start: usize = @intCast(off);
    const end = std.mem.findScalarPos(u8, image, start, 0) orelse return null;
    return image[start..end];
}

// ─── Loaded-module model (shared with `re` and `lib_events`) ──────────────────
// `Module`/`Range`/`Phdr` are pure data over the program-header table and compile on every
// target; the live enumeration that produces them (`moduleContaining` / `iterateModules`,
// which read `dl_iterate_phdr`) is Linux-only and re-exported from the OS arm below.

const Phdr = std.elf.ElfN.Phdr;

/// A loaded-module's runtime `[start, end)` address range.
pub const Range = struct { start: usize, end: usize };

/// A loaded module. `phdrs` borrows the live program-header table (valid while the module
/// stays mapped); `load_bias` (`dl_phdr_info.addr`) maps a file vaddr to its runtime
/// address; `name` is the loader's path (null for the nameless main image).
pub const Module = struct {
    load_bias: usize,
    name: ?[*:0]const u8,
    phdrs: []const Phdr,

    /// Whether any PT_LOAD segment covers the runtime address `addr`.
    pub fn contains(self: Module, addr: usize) bool {
        for (self.phdrs) |ph| {
            if (ph.type != .LOAD) continue;
            const start = self.load_bias +% ph.vaddr;
            if (addr >= start and addr < start +% ph.memsz) return true;
        }
        return false;
    }

    /// Fill `out` with each PT_LOAD segment's runtime `[start, end)` range, returning the
    /// count written (capped at `out.len`).
    pub fn loadRanges(self: Module, out: []Range) usize {
        var n: usize = 0;
        for (self.phdrs) |ph| {
            if (ph.type != .LOAD or n == out.len) continue;
            const start = self.load_bias +% ph.vaddr;
            out[n] = .{ .start = start, .end = start +% ph.memsz };
            n += 1;
        }
        return n;
    }

    /// The first program header of type `kind`, or null.
    pub fn segment(self: Module, kind: std.elf.PT) ?Phdr {
        for (self.phdrs) |ph| {
            if (ph.type == kind) return ph;
        }
        return null;
    }
};

/// The first loaded module whose PT_LOAD segments contain `address`, or null. Linux-only.
pub const moduleContaining = impl.moduleContaining;

/// Invoke `cb(module, context)` for every loaded module. Linux-only.
pub const iterateModules = impl.iterateModules;

// ─── Consumer-facing module introspection (cross-platform) ───────────────────
// The loader queries both consumers make: a loaded module's on-disk path (the executable
// included), the executable's own handle, and an already-loaded module by name. The arms
// live in `linux.zig` / `windows.zig`; other targets report unsupported. A Linux module
// handle is an address within the module's mapped image — pass it to `moduleBase` for the
// load bias that `getSections` / `getSymbol` add to an RVA.

pub const Error = error{ OutOfMemory, Unsupported };

/// Load bias of the module whose loaded segments contain `address`, or null if none does.
/// Add it to a `getSections` `addr` to get that section's runtime range. Linux reads
/// `dl_iterate_phdr` (the bias maps a file vaddr to its runtime address); Windows walks
/// the PEB loader list and returns the module's image base (a PE section's runtime range
/// is `image_base + RVA`, so the image base is the equivalent bias). Other targets always
/// return null.
pub fn moduleBase(address: usize) ?usize {
    return switch (builtin.target.os.tag) {
        .linux, .windows => impl.moduleBase(address),
        else => null,
    };
}

/// Full filesystem path (owned, UTF-8) of `module`'s on-disk image, or null if it can't be
/// resolved. A null `module` means the main executable.
pub fn moduleFileName(gpa: std.mem.Allocator, module: ?*anyopaque) Error!?[]u8 {
    return switch (builtin.target.os.tag) {
        .linux, .windows => impl.moduleFileName(gpa, module),
        else => error.Unsupported,
    };
}

/// Handle (base) of the main executable, or null if it can't be determined.
pub fn exeHandle() ?*anyopaque {
    return switch (builtin.target.os.tag) {
        .linux, .windows => impl.exeHandle(),
        else => null,
    };
}

/// Handle (base) of an already-loaded module by name, without loading it or touching its
/// refcount, or null if no such module is mapped. Windows: `GetModuleHandleA(name)` — the
/// exact module name (a `.dll` extension is implied). Linux: the first mapped object whose
/// filename stem *begins with* `name` (e.g. `"steamclient"`, `"libtier0_s"`).
pub fn getModuleHandle(name: []const u8) ?*anyopaque {
    return switch (builtin.target.os.tag) {
        .linux, .windows => impl.getModuleHandle(name),
        else => null,
    };
}

/// Normalize a module `handle` to its base address — the currency `moduleBase` / `getSections`
/// / `getSymbol` consume. Windows: an `HMODULE` already *is* the image base, so it passes
/// through. Linux: a `dlopen` handle is an opaque `link_map`, so `dlinfo(RTLD_DI_LINKMAP)`
/// resolves its load bias. A null `handle`, or a query that can't resolve a base, yields the
/// handle unchanged so a caller never loses it.
pub fn baseHandle(handle: ?*anyopaque) ?*anyopaque {
    return switch (builtin.target.os.tag) {
        .linux => impl.baseHandle(handle),
        else => handle,
    };
}

/// Runtime address of the export `name` in the already-loaded `module` (any address its
/// image covers — the base the loader queries hand back), or null. The live-loader
/// counterpart to the byte-level `getSymbol`: where that parses a file/image's section
/// table for an RVA, this asks the loader, so the address lands in the *mapped* image.
/// Windows reads the module's export table (`win.getProcAddress`); Linux recovers the
/// object's path from the base and asks the dynamic loader (`dlopen(NOLOAD)` + `dlsym`),
/// never a fresh map. Null for a null `module` or off Linux/Windows.
pub fn getExport(module: ?*anyopaque, name: [*:0]const u8) ?*anyopaque {
    return switch (builtin.target.os.tag) {
        .linux, .windows => impl.getExport(module orelse return null, name),
        else => null,
    };
}

test {
    _ = impl; // pull the active OS arm's tests
}

test "imageBitness: ELF class byte" {
    var elf = [_]u8{ 0x7f, 'E', 'L', 'F', 2, 0, 0, 0 };
    try std.testing.expectEqual(Bitness.bits64, imageBitness(&elf).?);
    elf[4] = 1;
    try std.testing.expectEqual(Bitness.bits32, imageBitness(&elf).?);
}

test "imageBitness: PE optional-header magic" {
    var pe: [0x60]u8 = @splat(0);
    pe[0] = 'M';
    pe[1] = 'Z';
    const pe_off: u32 = 0x40;
    std.mem.writeInt(u32, pe[0x3c..][0..4], pe_off, .little);
    pe[pe_off] = 'P';
    pe[pe_off + 1] = 'E';

    std.mem.writeInt(u16, pe[pe_off + 24 ..][0..2], 0x20b, .little);
    try std.testing.expectEqual(Bitness.bits64, imageBitness(&pe).?);
    std.mem.writeInt(u16, pe[pe_off + 24 ..][0..2], 0x10b, .little);
    try std.testing.expectEqual(Bitness.bits32, imageBitness(&pe).?);
}

test "imageBitness: an out-of-range e_lfanew yields null, not a panic" {
    var pe: [0x40]u8 = @splat(0);
    pe[0] = 'M';
    pe[1] = 'Z';
    std.mem.writeInt(u32, pe[0x3c..][0..4], 0xFFFF_FFF0, .little); // near-max → would overflow pe_off+26
    try std.testing.expectEqual(@as(?Bitness, null), imageBitness(&pe));
}

test "imageBitness: unrecognized input is null" {
    try std.testing.expectEqual(@as(?Bitness, null), imageBitness("not an image"));
    try std.testing.expectEqual(@as(?Bitness, null), imageBitness(""));
}

// A real (1.9KB) x86_64 shared object — its section table drives the parse on every target.
const tiny_so = @embedFile("testdata/tiny_x64.so");

test "getSections: matches by name prefix and reads file addr/size" {
    var out: [4]Section = undefined;

    // ".text" matches exactly one section, with its file vaddr and length.
    try std.testing.expectEqual(@as(usize, 1), getSections(tiny_so, ".text", &out));
    try std.testing.expectEqualStrings(".text", out[0].name);
    try std.testing.expectEqual(@as(u64, 0x1334), out[0].addr);
    try std.testing.expectEqual(@as(u64, 0x9), out[0].size);

    // ".data" must not be confused with ".dynsym" / ".dynamic" / ".dynstr".
    try std.testing.expectEqual(@as(usize, 1), getSections(tiny_so, ".data", &out));
    try std.testing.expectEqualStrings(".data", out[0].name);
    try std.testing.expectEqual(@as(u64, 0x33e0), out[0].addr);

    // A family prefix: ".eh_frame" matches both ".eh_frame" and ".eh_frame_hdr".
    try std.testing.expectEqual(@as(usize, 2), getSections(tiny_so, ".eh_frame", &out));

    // No match -> 0.
    try std.testing.expectEqual(@as(usize, 0), getSections(tiny_so, ".no_such_section", &out));
}

test "getSections: caps output at the buffer length" {
    var one: [1]Section = undefined;
    // ".eh_frame" has two matches but only one slot is offered.
    try std.testing.expectEqual(@as(usize, 1), getSections(tiny_so, ".eh_frame", &one));
}

test "getSections: non-ELF/PE input yields nothing" {
    var out: [2]Section = undefined;
    try std.testing.expectEqual(@as(usize, 0), getSections("not an elf image at all", ".text", &out));
    try std.testing.expectEqual(@as(usize, 0), getSections("", ".text", &out));
}

test "getSections: parses a PE section table by name prefix" {
    // A minimal but std.coff-valid PE32+ image: MZ → e_lfanew → "PE\0\0" → COFF header
    // (2 sections, optional-header size 4) → a 4-byte optional header → two section headers.
    var buf: [0x100]u8 = @splat(0);
    buf[0] = 'M';
    buf[1] = 'Z';
    std.mem.writeInt(u32, buf[0x3c..][0..4], 0x40, .little); // e_lfanew
    @memcpy(buf[0x40..][0..4], "PE\x00\x00");
    std.mem.writeInt(u16, buf[0x44..][0..2], 0x8664, .little); // machine
    std.mem.writeInt(u16, buf[0x46..][0..2], 2, .little); // number_of_sections
    std.mem.writeInt(u16, buf[0x54..][0..2], 4, .little); // size_of_optional_header

    const s0 = 0x44 + 20 + 4; // coff_header_offset(0x44) + sizeof(Header) + opt-header size
    @memcpy(buf[s0..][0..5], ".text");
    std.mem.writeInt(u32, buf[s0 + 8 ..][0..4], 0x500, .little); // virtual_size
    std.mem.writeInt(u32, buf[s0 + 12 ..][0..4], 0x1000, .little); // virtual_address
    const s1 = s0 + 40;
    @memcpy(buf[s1..][0..6], ".rdata");
    std.mem.writeInt(u32, buf[s1 + 8 ..][0..4], 0x300, .little);
    std.mem.writeInt(u32, buf[s1 + 12 ..][0..4], 0x2000, .little);

    var out: [4]Section = undefined;
    try std.testing.expectEqual(@as(usize, 1), getSections(&buf, ".text", &out));
    try std.testing.expectEqualStrings(".text", out[0].name);
    try std.testing.expectEqual(@as(u64, 0x1000), out[0].addr);
    try std.testing.expectEqual(@as(u64, 0x500), out[0].size);

    try std.testing.expectEqual(@as(usize, 1), getSections(&buf, ".rdata", &out));
    try std.testing.expectEqual(@as(u64, 0x2000), out[0].addr);

    // Both names share the leading '.', so a "." prefix matches both.
    try std.testing.expectEqual(@as(usize, 2), getSections(&buf, ".", &out));
}

test "getSymbol: resolves a defined dynamic symbol's RVA and size" {
    // tiny_x64.so's .dynsym defines `tiny_add` (FUNC) and `tiny_data` (OBJECT); each symbol's
    // value equals its section's address, so the `moduleBase + addr` contract is shared.
    const add = getSymbol(tiny_so, "tiny_add") orelse return error.TestExpectedSymbol;
    try std.testing.expectEqualStrings("tiny_add", add.name);
    try std.testing.expectEqual(@as(u64, 0x1334), add.addr);
    try std.testing.expectEqual(@as(u64, 9), add.size);

    const data = getSymbol(tiny_so, "tiny_data") orelse return error.TestExpectedSymbol;
    try std.testing.expectEqual(@as(u64, 0x33e0), data.addr);
    try std.testing.expectEqual(@as(u64, 4), data.size);

    // An unknown name, and a non-ELF image, both yield null.
    try std.testing.expectEqual(@as(?Section, null), getSymbol(tiny_so, "no_such_symbol"));
    try std.testing.expectEqual(@as(?Section, null), getSymbol("not an elf image", "tiny_add"));
}

test "baseHandle: null passes through; non-Linux is identity" {
    try std.testing.expectEqual(@as(?*anyopaque, null), baseHandle(null));
    if (builtin.target.os.tag == .linux) return; // the Linux dlinfo path needs a real dlopen handle
    var anchor: u8 = 0;
    const ptr: *anyopaque = @ptrCast(&anchor);
    try std.testing.expectEqual(@as(?*anyopaque, ptr), baseHandle(ptr));
}
