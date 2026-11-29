//! Loaded modules: symbol lookup, load notifications, the PEB module list, and version resources.

const builtin = @import("builtin");
const std = @import("std");
const Error = @import("../win.zig").Error;

/// ntdll's DLL load/unload notifications.
pub const dll_notification = struct {
    const ldr = std.os.windows.LDR.DLL_NOTIFICATION;
    pub const Reason = ldr.REASON;
    pub const Data = ldr.DATA;
    pub const Function = ldr.FUNCTION;

    /// Register `func`; stores an opaque cookie in `cookie_out` on success.
    pub fn register(func: *const Function, context: ?*anyopaque, cookie_out: *?*anyopaque) bool {
        var cookie: ldr.COOKIE = undefined;
        if (std.os.windows.ntdll.LdrRegisterDllNotification(.{}, func, context, &cookie) != .SUCCESS) {
            return false;
        }
        cookie_out.* = @ptrCast(cookie);
        return true;
    }

    pub fn unregister(cookie: *anyopaque) void {
        _ = std.os.windows.ntdll.LdrUnregisterDllNotification(@ptrCast(cookie));
    }
};

extern "kernel32" fn GetModuleHandleA(name: ?[*:0]const u8) callconv(.winapi) ?*anyopaque;
extern "kernel32" fn GetProcAddress(module: *anyopaque, name: [*:0]const u8) callconv(.winapi) ?*anyopaque;

/// Address of `proc_name` exported by `module`, or null.
pub fn getProcAddress(module: *anyopaque, proc_name: [*:0]const u8) ?*anyopaque {
    return GetProcAddress(module, proc_name);
}

/// Handle of an already-loaded module by name (e.g. `"ntdll.dll"`), or null if it
/// isn't loaded. Does not load the module or touch its refcount.
pub fn getModuleHandle(module_name: [*:0]const u8) ?*anyopaque {
    return GetModuleHandleA(module_name);
}

/// `getProcAddress` against a module resolved by name; null if the module isn't
/// loaded or doesn't export `proc_name`.
pub fn moduleProc(module_name: [*:0]const u8, proc_name: [*:0]const u8) ?*anyopaque {
    return getProcAddress(getModuleHandle(module_name) orelse return null, proc_name);
}

/// Handle (image base) of the main executable, or null off Windows.
pub fn exeHandle() ?*anyopaque {
    return impl.exeHandle();
}

/// Full filesystem path (UTF-8, owned) of `module`'s on-disk image, or null if the query
/// fails. A null `module` means the main executable.
pub fn moduleFileName(gpa: std.mem.Allocator, module: ?*anyopaque) Error!?[]u8 {
    return impl.moduleFileName(gpa, module);
}

/// A `\StringFileInfo` value (e.g. `"ProductName"`, `"FileDescription"`) from `module`'s
/// version resource as an owned UTF-8 string, or null if absent. Resolves the codepage from
/// the module's own translation block, falling back to US-English.
pub fn versionInfoString(gpa: std.mem.Allocator, module: ?*anyopaque, key: []const u8) Error!?[]u8 {
    return impl.versionInfoString(gpa, module, key);
}

/// `module`'s file version as `"major.minor.build.revision"` (owned), or null if absent.
pub fn moduleVersion(gpa: std.mem.Allocator, module: ?*anyopaque) Error!?[]u8 {
    return impl.moduleVersion(gpa, module);
}

/// The embedded `RT_MANIFEST` resource of `module` as owned UTF-8, or null if none.
pub fn moduleManifest(gpa: std.mem.Allocator, module: ?*anyopaque) Error!?[]u8 {
    return impl.moduleManifest(gpa, module);
}

/// Module handles other than `self` whose version `ProductName` equals `project_name` —
/// i.e. duplicate copies of this project's DLL in the process (a hook/proxy mix-up). Writes
/// up to `out.len` handles and returns the count; the caller decides how to react.
pub fn duplicateModules(gpa: std.mem.Allocator, self: ?*anyopaque, project_name: []const u8, out: []*anyopaque) Error!usize {
    return impl.duplicateModules(gpa, self, project_name, out);
}

// ── x64 unwind function-table lookup (the `re/` resolver's one Windows extern) ──

/// An x64 `.pdata` entry: three image-base-relative RVAs. (`std.os.windows.RUNTIME_FUNCTION`
/// is a `@compileError` on x86, so the x64 layout the resolver needs is declared directly.)
pub const RuntimeFunction = extern struct { begin_address: u32, end_address: u32, unwind_data: u32 };

extern "ntdll" fn RtlLookupFunctionEntry(
    control_pc: usize,
    image_base: *usize,
    history_table: ?*anyopaque,
) callconv(.winapi) ?*const RuntimeFunction;

/// The `.pdata` entry covering `control_pc` and the containing module's image base, or
/// null if the address has no table entry. x64-only — table-based unwind is a 64-bit-ABI
/// mechanism, so callers must gate on a 64-bit target before reaching here.
pub fn lookupFunctionEntry(control_pc: usize) ?struct { image_base: usize, function: *const RuntimeFunction } {
    var image_base: usize = 0;
    const function = RtlLookupFunctionEntry(control_pc, &image_base, null) orelse return null;
    return .{ .image_base = image_base, .function = function };
}

// ── Loaded-module enumeration (PEB loader list) ──────────────────────────────

/// A module as the PEB loader records it: image base, image size, and the loader's full
/// path as UTF-16 (`FullDllName`). `wide_path` borrows live loader memory — valid while
/// the module stays mapped.
pub const LoadedModule = struct {
    base: usize,
    size: usize,
    wide_path: []const u16,

    /// Whether the module image `[base, base + size)` covers `address`.
    pub fn contains(self: LoadedModule, address: usize) bool {
        return address >= self.base and address < self.base +% self.size;
    }
};

/// Invoke `cb(module, context)` for each module in this process's PEB
/// `InMemoryOrderModuleList`. Lock-free: assumes the loader list isn't mutated
/// concurrently (the single-threaded-init consumer pattern). Off Windows, a no-op.
pub fn iterateModules(context: anytype, comptime cb: fn (LoadedModule, @TypeOf(context)) void) void {
    return impl.iterateModules(context, cb);
}

/// The image base of the loaded module whose image covers `address`, or null if none
/// does. Always null off Windows.
pub fn moduleContaining(address: usize) ?usize {
    return impl.moduleContaining(address);
}

const impl = switch (builtin.target.os.tag) {
    .windows => Windows,
    else => Unsupported,
};

const Windows = struct {
    extern "kernel32" fn GetModuleFileNameW(module: ?*anyopaque, filename: [*]u16, size: u32) callconv(.winapi) u32;
    extern "kernel32" fn FindResourceW(module: ?*anyopaque, name: ?*const anyopaque, res_type: ?*const anyopaque) callconv(.winapi) ?*anyopaque;
    extern "kernel32" fn SizeofResource(module: ?*anyopaque, res: *anyopaque) callconv(.winapi) u32;
    extern "kernel32" fn LoadResource(module: ?*anyopaque, res: *anyopaque) callconv(.winapi) ?*anyopaque;
    extern "kernel32" fn LockResource(res: *anyopaque) callconv(.winapi) ?*const anyopaque;
    extern "kernel32" fn EnumResourceNamesW(module: ?*anyopaque, res_type: ?*const anyopaque, callback: *const EnumResNameProc, param: isize) callconv(.winapi) i32;
    extern "version" fn GetFileVersionInfoSizeW(filename: [*:0]const u16, handle: ?*u32) callconv(.winapi) u32;
    extern "version" fn GetFileVersionInfoW(filename: [*:0]const u16, handle: u32, len: u32, data: *anyopaque) callconv(.winapi) i32;
    extern "version" fn VerQueryValueW(block: *const anyopaque, sub_block: [*:0]const u16, buffer: *?*anyopaque, len: *u32) callconv(.winapi) i32;

    const EnumResNameProc = fn (module: ?*anyopaque, res_type: ?*const anyopaque, name: ?*const anyopaque, param: isize) callconv(.winapi) i32;

    /// Head of the version resource's `VS_FIXEDFILEINFO` (the fields up to the version words).
    const VsFixedFileInfo = extern struct {
        dwSignature: u32,
        dwStrucVersion: u32,
        dwFileVersionMS: u32,
        dwFileVersionLS: u32,
        dwProductVersionMS: u32,
        dwProductVersionLS: u32,
    };

    fn iterateModules(context: anytype, comptime cb: fn (LoadedModule, @TypeOf(context)) void) void {
        const w = std.os.windows;
        // The list links thread through each entry's `InMemoryOrderLinks` field; the head
        // sits in `PEB_LDR_DATA` and is never a module, so we stop when we loop back to it.
        const head = &w.peb().Ldr.InMemoryOrderModuleList;
        var link = head.Flink;
        while (link != head) : (link = link.Flink) {
            const entry: *w.LDR.DATA_TABLE_ENTRY = @fieldParentPtr("InMemoryOrderLinks", link);
            const base = @intFromPtr(entry.DllBase);
            if (base == 0) continue; // defensive: skip a malformed entry
            cb(.{ .base = base, .size = entry.SizeOfImage, .wide_path = entry.FullDllName.slice() }, context);
        }
    }

    fn moduleContaining(address: usize) ?usize {
        const Finder = struct {
            pc: usize,
            found: ?usize = null,
            fn each(m: LoadedModule, self: *@This()) void {
                if (self.found == null and m.contains(self.pc)) self.found = m.base;
            }
        };
        var finder: Finder = .{ .pc = address };
        Windows.iterateModules(&finder, Finder.each);
        return finder.found;
    }

    fn exeHandle() ?*anyopaque {
        return GetModuleHandleA(null);
    }

    fn moduleFileName(gpa: std.mem.Allocator, module: ?*anyopaque) Error!?[]u8 {
        var buf: [4096]u16 = undefined;
        const n = GetModuleFileNameW(module, &buf, buf.len);
        if (n == 0 or n >= buf.len) return null; // failed or truncated
        return try std.unicode.wtf16LeToWtf8Alloc(gpa, buf[0..n]);
    }

    /// The raw version-info data block for `module`, owned by the caller. Null if the module
    /// has no version resource.
    fn moduleVersionData(gpa: std.mem.Allocator, module: ?*anyopaque) Error!?[]u8 {
        const path = (try Windows.moduleFileName(gpa, module)) orelse return null;
        defer gpa.free(path);
        const wpath = try std.unicode.utf8ToUtf16LeAllocZ(gpa, path);
        defer gpa.free(wpath);

        var handle: u32 = 0;
        const size = GetFileVersionInfoSizeW(wpath.ptr, &handle);
        if (size == 0) return null;
        const data = try gpa.alloc(u8, size);
        if (GetFileVersionInfoW(wpath.ptr, 0, size, data.ptr) == 0) {
            gpa.free(data);
            return null;
        }
        return data;
    }

    fn codepageHex(lang: u16, cp: u16) [8]u8 {
        var b: [8]u8 = undefined;
        // zlinter-disable-next-line no_swallow_error - b holds exactly the 8-char output (two u16 as 4-wide hex), so bufPrint can't overflow
        _ = std.mem.print(&b, "{X:0>4}{X:0>4}", .{ lang, cp }) catch unreachable;
        return b;
    }

    fn versionInfoString(gpa: std.mem.Allocator, module: ?*anyopaque, value_name: []const u8) Error!?[]u8 {
        const data = (try moduleVersionData(gpa, module)) orelse return null;
        defer gpa.free(data);

        // Prefer the module's own translation codepage; fall back to US-English.
        var codepages: [2][8]u8 = undefined;
        var n_cp: usize = 0;
        var tptr: ?*anyopaque = null;
        var tlen: u32 = 0;
        const translation = std.unicode.utf8ToUtf16LeStringLiteral("\\VarFileInfo\\Translation");
        if (VerQueryValueW(data.ptr, translation, &tptr, &tlen) != 0 and tlen >= 4) {
            const words: [*]const u16 = @ptrCast(@alignCast(tptr.?));
            codepages[n_cp] = codepageHex(words[0], words[1]);
            n_cp += 1;
        }
        codepages[n_cp] = "040904E4".*;
        n_cp += 1;

        for (codepages[0..n_cp]) |cp| {
            var sub_buf: [96]u8 = undefined;
            const sub = std.mem.print(&sub_buf, "\\StringFileInfo\\{s}\\{s}", .{ cp, value_name }) catch continue;
            var wsub: [192]u16 = undefined;
            const wn = std.unicode.utf8ToUtf16Le(wsub[0 .. wsub.len - 1], sub) catch continue;
            wsub[wn] = 0;
            var sptr: ?*anyopaque = null;
            var slen: u32 = 0;
            if (VerQueryValueW(data.ptr, wsub[0..wn :0].ptr, &sptr, &slen) != 0 and slen > 0) {
                const ws: [*]const u16 = @ptrCast(@alignCast(sptr.?));
                const trimmed = std.mem.trimEnd(u16, ws[0..slen], &[_]u16{0});
                return try std.unicode.wtf16LeToWtf8Alloc(gpa, trimmed);
            }
        }
        return null;
    }

    fn moduleVersion(gpa: std.mem.Allocator, module: ?*anyopaque) Error!?[]u8 {
        const data = (try moduleVersionData(gpa, module)) orelse return null;
        defer gpa.free(data);
        var ptr: ?*anyopaque = null;
        var len: u32 = 0;
        if (VerQueryValueW(data.ptr, std.unicode.utf8ToUtf16LeStringLiteral("\\"), &ptr, &len) == 0 or len == 0) {
            return null;
        }
        const ffi: *const VsFixedFileInfo = @ptrCast(@alignCast(ptr.?));
        if (ffi.dwSignature != 0xFEEF04BD) return null; // not a VS_FIXEDFILEINFO
        const ms = ffi.dwFileVersionMS;
        const ls = ffi.dwFileVersionLS;
        return try gpa.print("{d}.{d}.{d}.{d}", .{ (ms >> 16) & 0xffff, ms & 0xffff, (ls >> 16) & 0xffff, ls & 0xffff });
    }

    fn moduleManifest(gpa: std.mem.Allocator, module: ?*anyopaque) Error!?[]u8 {
        const Found = struct { ptr: ?[*]const u8 = null, len: usize = 0 };
        var found = Found{};
        const rt_manifest: *const anyopaque = @ptrFromInt(24); // RT_MANIFEST
        const callback = struct {
            fn each(mod: ?*anyopaque, res_type: ?*const anyopaque, name: ?*const anyopaque, param: isize) callconv(.winapi) i32 {
                const f: *Found = @ptrFromInt(@as(usize, @bitCast(param)));
                const res = FindResourceW(mod, name, res_type) orelse return 1; // continue
                const size = SizeofResource(mod, res);
                if (size == 0) return 1;
                const handle = LoadResource(mod, res) orelse return 1;
                const data = LockResource(handle) orelse return 1;
                f.ptr = @ptrCast(data);
                f.len = size;
                return 0; // stop on the first manifest
            }
        }.each;
        _ = EnumResourceNamesW(module, rt_manifest, callback, @bitCast(@intFromPtr(&found)));
        const p = found.ptr orelse return null;
        const trimmed = std.mem.trimEnd(u8, p[0..found.len], "\x00");
        return try gpa.dupe(u8, trimmed);
    }

    fn duplicateModules(gpa: std.mem.Allocator, self: ?*anyopaque, project_name: []const u8, out: []*anyopaque) Error!usize {
        const Finder = struct {
            gpa: std.mem.Allocator,
            self: ?*anyopaque,
            project_name: []const u8,
            out: []*anyopaque,
            count: usize = 0,
            fn each(m: LoadedModule, f: *@This()) void {
                if (f.count == f.out.len) return;
                const handle: *anyopaque = @ptrFromInt(m.base);
                if (f.self != null and handle == f.self.?) return;
                const pn = (Windows.versionInfoString(f.gpa, handle, "ProductName") catch return) orelse return;
                defer f.gpa.free(pn);
                if (std.mem.eql(u8, pn, f.project_name)) {
                    f.out[f.count] = handle;
                    f.count += 1;
                }
            }
        };
        var finder = Finder{ .gpa = gpa, .self = self, .project_name = project_name, .out = out };
        Windows.iterateModules(&finder, Finder.each);
        return finder.count;
    }
};

const Unsupported = struct {
    fn iterateModules(_: anytype, comptime _: anytype) void {
        // No loaded-module list to walk off Windows; enumeration yields nothing.
    }
    fn moduleContaining(_: usize) ?usize {
        return null;
    }
    fn exeHandle() ?*anyopaque {
        return null;
    }
    fn moduleFileName(_: std.mem.Allocator, _: ?*anyopaque) Error!?[]u8 {
        return error.Unsupported;
    }
    fn versionInfoString(_: std.mem.Allocator, _: ?*anyopaque, _: []const u8) Error!?[]u8 {
        return error.Unsupported;
    }
    fn moduleVersion(_: std.mem.Allocator, _: ?*anyopaque) Error!?[]u8 {
        return error.Unsupported;
    }
    fn moduleManifest(_: std.mem.Allocator, _: ?*anyopaque) Error!?[]u8 {
        return error.Unsupported;
    }
    fn duplicateModules(_: std.mem.Allocator, _: ?*anyopaque, _: []const u8, _: []*anyopaque) Error!usize {
        return error.Unsupported;
    }
};

test "Windows: exeHandle and moduleFileName name the running image" {
    if (builtin.target.os.tag != .windows) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    const exe = exeHandle() orelse return error.TestUnexpectedResult;
    const path = (try moduleFileName(gpa, exe)) orelse return error.TestUnexpectedResult;
    defer gpa.free(path);
    try std.testing.expect(std.ascii.endsWithIgnoreCase(path, ".exe"));
}

test "Windows: versionInfoString and moduleVersion read a system DLL's resource" {
    if (builtin.target.os.tag != .windows) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    const k32 = getModuleHandle("kernel32.dll") orelse return error.SkipZigTest;

    const product = (try versionInfoString(gpa, k32, "ProductName")) orelse return error.TestUnexpectedResult;
    defer gpa.free(product);
    try std.testing.expect(product.len > 0);

    const version = (try moduleVersion(gpa, k32)) orelse return error.TestUnexpectedResult;
    defer gpa.free(version);
    // "major.minor.build.revision" — at least three dots.
    try std.testing.expectEqual(@as(usize, 3), std.mem.count(u8, version, "."));
}

test "Windows: duplicateModules matches a shared ProductName and excludes self" {
    if (builtin.target.os.tag != .windows) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    const k32 = getModuleHandle("kernel32.dll") orelse return error.SkipZigTest;
    const product = (try versionInfoString(gpa, k32, "ProductName")) orelse return error.SkipZigTest;
    defer gpa.free(product);

    // Many system DLLs share the OS ProductName; with self = null, kernel32 is among them.
    var out: [64]*anyopaque = undefined;
    const n = try duplicateModules(gpa, null, product, &out);
    try std.testing.expect(n >= 1);
    // Excluding kernel32 as self drops it from the matches.
    const n_excl = try duplicateModules(gpa, k32, product, &out);
    try std.testing.expect(n_excl < n);

    // A ProductName no module carries returns nothing.
    try std.testing.expectEqual(@as(usize, 0), try duplicateModules(gpa, null, "pouch-no-such-product-xyz", &out));
}

test "Windows: moduleManifest exercises the resource path without faulting" {
    if (builtin.target.os.tag != .windows) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    // The test image may or may not embed an RT_MANIFEST; either way the call must be safe.
    if (try moduleManifest(gpa, exeHandle())) |manifest| {
        defer gpa.free(manifest);
        try std.testing.expect(manifest.len > 0);
    }
}
