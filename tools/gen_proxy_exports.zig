//! Write the named-export list of each given system DLL, one name per line, sorted. The lists
//! feed `src/win/system_proxy.zig`. Run it against a Windows `System32` when the set of proxy
//! libraries changes; the export names themselves are stable public ABI.
//!
//!   zig run tools/gen_proxy_exports.zig -- <System32 dir> <output dir> <dll stem>...
//!
//! It forwards a DLL's named exports; a DLL that also exports by ordinal is noted (a forwarder
//! matches by name, so an ordinal-only export cannot be forwarded), not aborted — such exports
//! are legacy slots that importers reach by name instead. It also reports a name that two DLLs
//! share, which one export table cannot hold.

const std = @import("std");
const Io = std.Io;

const usage = "usage: gen_proxy_exports <System32 dir> <output dir> <dll stem>...";
const max_dll_bytes = 64 * 1024 * 1024;

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const io = init.io;

    var stdout_buffer: [4 * 1024]u8 = undefined;
    var stdout_writer = Io.File.stdout().writer(io, &stdout_buffer);
    const out = &stdout_writer.interface;
    defer out.flush() catch {};

    const args = try std.process.Args.toSlice(init.minimal.args, arena);
    if (args.len < 4) {
        try out.print("{s}\n", .{usage});
        return error.Usage;
    }
    const system_dir = args[1];
    const out_dir = args[2];
    const cwd = Io.Dir.cwd();

    var owner: std.array_hash_map.String([]const u8) = .empty;
    for (args[3..]) |stem| {
        const dll_path = try std.Io.Dir.path.join(arena, &.{ system_dir, try std.fmt.allocPrint(arena, "{s}.dll", .{stem}) });
        const bytes = try cwd.readFileAlloc(io, dll_path, arena, .limited(max_dll_bytes));

        const exp = try namedExports(arena, bytes);
        const names = exp.names;
        std.mem.sort([]const u8, names, {}, lessThan);

        for (names) |name| {
            const gop = try owner.getOrPut(arena, name);
            if (gop.found_existing) {
                try out.print("error: '{s}' is exported by both {s} and {s}\n", .{ name, gop.value_ptr.*, stem });
                return error.DuplicateExport;
            }
            gop.value_ptr.* = stem;
        }

        var text: std.Io.Writer.Allocating = .init(arena);
        for (names) |name| try text.writer.print("{s}\n", .{name});
        const list_path = try std.Io.Dir.path.join(arena, &.{ out_dir, try std.fmt.allocPrint(arena, "{s}.txt", .{stem}) });
        try cwd.writeFile(io, .{ .sub_path = list_path, .data = text.written() });
        if (exp.ordinal_only != 0) {
            try out.print("{s}: {d} named exports ({d} ordinal-only, not forwardable)\n", .{ stem, names.len, exp.ordinal_only });
        } else {
            try out.print("{s}: {d} exports\n", .{ stem, names.len });
        }
    }
}

fn lessThan(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.order(u8, a, b) == .lt;
}

/// The names in a PE image's export table, plus the count of ordinal-only exports (functions with
/// no name, which a forwarder cannot stand in for). Each returned name slice points into `bytes`.
fn namedExports(gpa: std.mem.Allocator, bytes: []const u8) !struct { names: [][]const u8, ordinal_only: usize } {
    const pe = std.mem.readInt(u32, bytes[0x3c..][0..4], .little);
    if (!std.mem.eql(u8, bytes[pe..][0..4], "PE\x00\x00")) return error.NotPe;
    const opt = pe + 24;
    const magic = std.mem.readInt(u16, bytes[opt..][0..2], .little);
    const pe32plus = magic == 0x20b;
    // The export table is data directory 0, at the end of the optional header.
    const dir = opt + @as(usize, if (pe32plus) 112 else 96);
    const export_rva = std.mem.readInt(u32, bytes[dir..][0..4], .little);

    const nsec = std.mem.readInt(u16, bytes[pe + 6 ..][0..2], .little);
    const sec_off = opt + std.mem.readInt(u16, bytes[pe + 20 ..][0..2], .little);
    const Section = struct { va: u32, vsize: u32, raw: u32 };
    const sections = try gpa.alloc(Section, nsec);
    for (sections, 0..) |*s, i| {
        const o = sec_off + 40 * i;
        s.* = .{
            .vsize = std.mem.readInt(u32, bytes[o + 8 ..][0..4], .little),
            .va = std.mem.readInt(u32, bytes[o + 12 ..][0..4], .little),
            .raw = std.mem.readInt(u32, bytes[o + 20 ..][0..4], .little),
        };
    }
    const toOffset = struct {
        fn f(secs: []const Section, rva: u32) ?usize {
            for (secs) |s| {
                const span = @max(s.vsize, 1);
                if (rva >= s.va and rva < s.va + span) return s.raw + (rva - s.va);
            }
            return null;
        }
    }.f;

    const eo = toOffset(sections, export_rva) orelse return error.NoExportTable;
    const n_functions = std.mem.readInt(u32, bytes[eo + 20 ..][0..4], .little);
    const n_names = std.mem.readInt(u32, bytes[eo + 24 ..][0..4], .little);
    const names_rva = std.mem.readInt(u32, bytes[eo + 32 ..][0..4], .little);
    const names_off = toOffset(sections, names_rva) orelse return error.NoExportTable;

    const out = try gpa.alloc([]const u8, n_names);
    for (out, 0..) |*name, i| {
        const rva = std.mem.readInt(u32, bytes[names_off + 4 * i ..][0..4], .little);
        const so = toOffset(sections, rva) orelse return error.NoExportTable;
        const end = std.mem.indexOfScalarPos(u8, bytes, so, 0) orelse return error.NoExportTable;
        name.* = bytes[so..end];
    }
    return .{ .names = out, .ordinal_only = n_functions - n_names };
}
