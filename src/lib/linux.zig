//! Linux arm of `lib`: loader queries via `dl_iterate_phdr`, `/proc/self/exe`, and
//! `dlinfo`. Only imported on Linux (through `lib.zig`'s `impl` switch), so the
//! `dl_iterate_phdr` references — a `@compileError` off ELF — are never analyzed elsewhere
//! and the tests need no platform guard.

const std = @import("std");
const lib = @import("lib.zig");

const Module = lib.Module;
const Error = lib.Error;

/// Load bias of the module whose loaded segments contain `address`, or null. The bias maps
/// a file vaddr to its runtime address; add it to a `getSections` `addr` for the runtime range.
pub fn moduleBase(address: usize) ?usize {
    return if (moduleContaining(address)) |m| m.load_bias else null;
}

/// The first loaded module whose PT_LOAD segments contain `address`, or null.
pub fn moduleContaining(address: usize) ?Module {
    var finder: Finder = .{ .pc = address };
    // zlinter-disable-next-line no_swallow_error - best-effort walk; a failure just yields no module
    std.posix.dl_iterate_phdr(&finder, anyerror, Finder.each) catch {};
    return finder.found;
}

const Finder = struct {
    pc: usize,
    found: ?Module = null,
    fn each(info: *std.posix.dl_phdr_info, size: usize, self: *Finder) anyerror!void {
        _ = size;
        if (self.found != null) return; // keep the first covering module
        const m: Module = .{ .load_bias = info.addr, .name = info.name, .phdrs = info.phdr[0..info.phnum] };
        if (m.contains(self.pc)) self.found = m;
    }
};

/// Invoke `cb(module, context)` for every loaded module.
pub fn iterateModules(context: anytype, comptime cb: fn (Module, @TypeOf(context)) void) void {
    const Shim = struct {
        fn each(info: *std.posix.dl_phdr_info, size: usize, ctx: @TypeOf(context)) anyerror!void {
            _ = size;
            cb(.{ .load_bias = info.addr, .name = info.name, .phdrs = info.phdr[0..info.phnum] }, ctx);
        }
    };
    // zlinter-disable-next-line no_swallow_error - best-effort enumeration; a walk failure dispatches nothing
    std.posix.dl_iterate_phdr(context, anyerror, Shim.each) catch {};
}

pub fn moduleFileName(gpa: std.mem.Allocator, module: ?*anyopaque) Error!?[]u8 {
    const handle = module orelse return readProcSelfExe(gpa);
    const m = moduleContaining(@intFromPtr(handle)) orelse return null;
    // The main image's dl name is unreliable (argv[0]-relative, empty, or "/proc/self/exe"
    // depending on how it was exec'd), so resolve it via /proc/self/exe like get_fs_path does.
    if (isMainImage(m)) return readProcSelfExe(gpa);
    const name = m.name orelse return readProcSelfExe(gpa);
    const path = std.mem.span(name);
    if (path.len == 0) return readProcSelfExe(gpa);
    return try gpa.dupe(u8, path);
}

/// Whether `m` is the main executable: the first object `dl_iterate_phdr` reports, whose
/// start `exeHandle` returns.
fn isMainImage(m: Module) bool {
    const main = exeHandle() orelse return false;
    return moduleStart(m) == @intFromPtr(main);
}

fn readProcSelfExe(gpa: std.mem.Allocator) Error!?[]u8 {
    var buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const rc = std.os.linux.readlink("/proc/self/exe", &buf, buf.len);
    if (std.os.linux.errno(rc) != .SUCCESS) return null;
    return try gpa.dupe(u8, buf[0..rc]);
}

pub fn exeHandle() ?*anyopaque {
    const First = struct {
        base: ?usize = null,
        fn each(info: *std.posix.dl_phdr_info, size: usize, self: *@This()) anyerror!void {
            _ = size;
            if (self.base != null) return; // the main program is the first object visited
            self.base = moduleStart(.{ .load_bias = info.addr, .name = info.name, .phdrs = info.phdr[0..info.phnum] });
        }
    };
    var first: First = .{};
    // zlinter-disable-next-line no_swallow_error - best-effort walk; a failure yields no handle
    std.posix.dl_iterate_phdr(&first, anyerror, First.each) catch {};
    return @ptrFromInt(first.base orelse return null);
}

pub fn getModuleHandle(name: []const u8) ?*anyopaque {
    const Match = struct {
        name: []const u8,
        base: ?usize = null,
        fn each(info: *std.posix.dl_phdr_info, size: usize, self: *@This()) anyerror!void {
            _ = size;
            if (self.base != null) return; // keep the first match
            const path = std.mem.span(info.name orelse return);
            if (path.len == 0) return; // the nameless main image can't match a library name
            if (std.mem.startsWith(u8, fileStem(path), self.name)) {
                self.base = moduleStart(.{ .load_bias = info.addr, .name = info.name, .phdrs = info.phdr[0..info.phnum] });
            }
        }
    };
    var match: Match = .{ .name = name };
    // zlinter-disable-next-line no_swallow_error - best-effort walk; a failure yields no handle
    std.posix.dl_iterate_phdr(&match, anyerror, Match.each) catch {};
    return @ptrFromInt(match.base orelse return null);
}

extern fn dlinfo(handle: *anyopaque, request: c_int, info: *anyopaque) callconv(.c) c_int;
extern fn dladdr(addr: ?*const anyopaque, info: *Dl_info) callconv(.c) c_int;
extern fn dlopen(path: ?[*:0]const u8, mode: c_int) callconv(.c) ?*anyopaque;
extern fn dlsym(handle: ?*anyopaque, name: [*:0]const u8) callconv(.c) ?*anyopaque;
const RTLD_DI_LINKMAP = 2;
const RTLD_NOW: c_int = 2;
const RTLD_NOLOAD: c_int = 4;

/// The fields of glibc's `Dl_info` we read — only the owning object's path matters here.
const Dl_info = extern struct {
    dli_fname: ?[*:0]const u8,
    dli_fbase: ?*anyopaque,
    dli_sname: ?[*:0]const u8,
    dli_saddr: ?*anyopaque,
};

/// The load bias (base) behind a `dlopen` handle. `dlinfo(RTLD_DI_LINKMAP)` yields the
/// `link_map`, whose leading field `l_addr` is the bias; falls back to the raw handle if the
/// query fails or reports a zero bias, so a load is never dropped.
pub fn baseHandle(handle: ?*anyopaque) ?*anyopaque {
    const h = handle orelse return null;
    var link_map: ?*anyopaque = null;
    if (dlinfo(h, RTLD_DI_LINKMAP, @ptrCast(&link_map)) != 0) return h;
    const lm = link_map orelse return h;
    const bias = @as(*const usize, @ptrCast(@alignCast(lm))).*;
    return if (bias == 0) h else @ptrFromInt(bias);
}

/// Runtime address of the export `name` in the already-mapped object containing `module`
/// (any address it covers — the base the loader queries return), or null. `dladdr` recovers
/// the object's path from that address, then a `NOLOAD` `dlopen` hands back its existing
/// handle for `dlsym` — never a fresh map. The implicit refcount bump is intentionally
/// leaked: a module worth resolving exports from is one we want kept mapped.
pub fn getExport(module: *anyopaque, name: [*:0]const u8) ?*anyopaque {
    var info: Dl_info = undefined;
    if (dladdr(module, &info) == 0) return null;
    const path = info.dli_fname orelse return null;
    const handle = dlopen(path, RTLD_NOW | RTLD_NOLOAD) orelse return null;
    return dlsym(handle, name);
}

/// The runtime start of a module's image: the lowest `load_bias + p_vaddr` over its PT_LOAD
/// segments. For a PIE object this equals the load bias; for a non-PIE main executable
/// (bias 0) it is the fixed link address, so the handle is never the null pointer.
fn moduleStart(m: Module) usize {
    var start: ?usize = null;
    for (m.phdrs) |ph| {
        if (ph.type != .LOAD) continue;
        const s = m.load_bias +% ph.vaddr;
        if (start == null or s < start.?) start = s;
    }
    return start orelse m.load_bias;
}

/// The filename stem of `path`: drop everything up to the last `/`, then a trailing
/// extension (the final `.`, but not a leading one, so `.so.1`-style suffixes keep their stem).
fn fileStem(path: []const u8) []const u8 {
    var start: usize = 0;
    for (path, 0..) |ch, i| {
        if (ch == '/') start = i + 1;
    }
    const base = path[start..];
    var dot: ?usize = null;
    for (base, 0..) |ch, i| {
        if (ch == '.' and i != 0) dot = i;
    }
    return if (dot) |d| base[0..d] else base;
}

test "moduleBase finds the load bias of the module containing an address" {
    const here = @intFromPtr(&moduleBase); // a code address in this module
    const base = moduleBase(here) orelse return error.SkipZigTest; // no covering PT_LOAD here
    try std.testing.expect(base <= here); // the bias sits at or below any address it covers
    try std.testing.expectEqual(@as(?usize, null), moduleBase(0x1000)); // nothing maps the guard page
}

test "moduleFileName and exeHandle name the running executable" {
    const gpa = std.testing.allocator;

    // A null handle names the running executable: an absolute, non-empty path.
    const exe = (try moduleFileName(gpa, null)) orelse return error.TestUnexpectedResult;
    defer gpa.free(exe);
    try std.testing.expect(exe.len > 0 and std.Io.Dir.path.isAbsolute(exe));

    // exeHandle resolves to the same image, so its path matches the null-handle one.
    const handle = exeHandle() orelse return error.TestUnexpectedResult;
    const via_handle = (try moduleFileName(gpa, handle)) orelse return error.TestUnexpectedResult;
    defer gpa.free(via_handle);
    try std.testing.expectEqualStrings(exe, via_handle);

    // The exe handle is an address its own module covers.
    try std.testing.expect(moduleBase(@intFromPtr(handle)) != null);
}

test "getModuleHandle finds a mapped library by stem, misses the unknown" {
    // No object's stem begins with this — always null.
    try std.testing.expectEqual(@as(?*anyopaque, null), getModuleHandle("pouch-no-such-lib-xyz"));

    // If any named shared object is mapped (dynamic builds), it resolves by its own stem to a
    // base its module covers. A statically linked binary maps no named object — skip then.
    const Probe = struct { buf: [128]u8 = undefined, len: usize = 0 };
    var probe: Probe = .{};
    iterateModules(&probe, struct {
        fn each(m: Module, p: *Probe) void {
            if (p.len != 0) return;
            const path = std.mem.span(m.name orelse return);
            const stem = fileStem(path);
            if (stem.len == 0 or stem.len > p.buf.len) return;
            @memcpy(p.buf[0..stem.len], stem);
            p.len = stem.len;
        }
    }.each);
    if (probe.len == 0) return error.SkipZigTest;

    const handle = getModuleHandle(probe.buf[0..probe.len]) orelse return error.TestUnexpectedResult;
    try std.testing.expect(moduleBase(@intFromPtr(handle)) != null);
}

test "baseHandle: null passes through" {
    try std.testing.expectEqual(@as(?*anyopaque, null), baseHandle(null));
}

test "getExport: unowned address yields null; a libc export resolves where dlopen works" {
    // No object maps this address, so dladdr fails and the result is null.
    try std.testing.expectEqual(@as(?*anyopaque, null), getExport(@ptrFromInt(0x1), "malloc"));

    // The positive path needs a working loader (skipped in a statically linked binary)
    // and a distinctly-mapped libc; resolving a ubiquitous libc export then succeeds. dlsym on
    // a handle also searches that object's dependencies, so the result holds even if the stem
    // match lands on a libc-dependent library rather than libc itself.
    const libc = getModuleHandle("libc") orelse return error.SkipZigTest;
    const malloc = getExport(libc, "malloc") orelse return error.SkipZigTest;
    try std.testing.expect(@intFromPtr(malloc) != 0);
}
