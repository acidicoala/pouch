//! Linux arm of `lib_events`: observe library loads through the dynamic linker's debug
//! rendezvous instead of interposing `dlopen`.
//!
//! glibc keeps `_r_debug`; its `r_brk` points at a notification no-op the linker calls around
//! every link-map change (the function debuggers breakpoint). We detour that address, and on
//! each *consistent* state we diff the link-map list against a seen set to find the objects that
//! just appeared. One hook observes `dlopen`, `dlmopen`, lazy binds and static-init loads.
//!
//! Why not detour `dlopen` itself: the real `dlopen`/`dlmopen` resolve a bare library name using
//! the *calling object's* `RPATH`/`RUNPATH`/`$ORIGIN`, taken from the return address. Interposing
//! makes that caller us, so a host loading a bare-name library the linker finds via the host's
//! own `RPATH` fails. The rendezvous notification has no caller semantics, so it is transparent.
//!
//! Registration is assumed single-threaded (the engine's consumer pattern). Process-global state
//! holds the listeners, the installed notification detour, and the seen set. Inside the detour the
//! loader lock is held, so we walk the link-map list directly and never call back into the loader.

const builtin = @import("builtin");
const std = @import("std");
const hook = @import("../hook/hook.zig");
const events = @import("lib_events.zig");

const Listener = events.Listener;
const Error = events.Error;

const max_listeners = 32;
/// Loaded objects tracked for the "already seen" diff. A host rarely maps more; past this we
/// stop announcing new objects rather than risk duplicate dispatch.
const max_seen = 8192;

// ─── the dynamic linker's debug rendezvous (public, debugger-facing ABI) ──────

/// The public head of glibc's `struct link_map` (private fields follow; we read only these).
const LinkMap = extern struct {
    l_addr: usize, // load bias — the module base
    l_name: ?[*:0]const u8, // absolute file path
    l_ld: ?*anyopaque, // dynamic section
    l_next: ?*LinkMap,
    l_prev: ?*LinkMap,
};

const RT_CONSISTENT: c_int = 0; // r_state: the link-map list is stable (RT_ADD / RT_DELETE = mid-change)

const RDebug = extern struct {
    r_version: c_int,
    r_map: ?*LinkMap,
    r_brk: usize, // address of the notification function
    r_state: c_int,
    r_ldbase: usize,
};

/// glibc ≥ 2.35: `_r_debug` is the base of this, one node per namespace, chained by `r_next`.
const RDebugExtended = extern struct {
    base: RDebug,
    r_next: ?*RDebugExtended,
};

// zlinter-disable-next-line no_global_vars - the dynamic linker's debug rendezvous (a glibc ABI symbol)
extern var _r_debug: RDebug;

// zlinter-disable-next-line no_global_vars - the rendezvous notification carries no context (see above)
var state: struct {
    listeners: [max_listeners]*Listener = undefined,
    count: usize = 0,
    notify: ?hook.Detour = null,
    seen: [max_seen]*LinkMap = undefined,
    seen_count: usize = 0,
} = .{};

pub fn register(listener: *Listener) Error!void {
    if (state.count == max_listeners) return error.RegistrationFailed;
    if (state.count == 0) try installNotify();
    state.listeners[state.count] = listener;
    state.count += 1;
    enumerateLoaded(listener);
}

pub fn unregister(listener: *Listener) void {
    for (state.listeners[0..state.count], 0..) |entry, i| {
        if (entry == listener) {
            state.listeners[i] = state.listeners[state.count - 1];
            state.count -= 1;
            break;
        }
    }
    if (state.count == 0) uninstallNotify();
}

/// Seed the seen set with everything already mapped, then detour the rendezvous so the first
/// notification reports only genuinely new objects.
fn installNotify() Error!void {
    if (_r_debug.r_brk == 0) return error.RegistrationFailed; // linker hasn't published the rendezvous
    seedSeen();
    const brk: *const anyopaque = @ptrFromInt(_r_debug.r_brk);
    state.notify = hook.Detour.init(brk, @ptrCast(&notifyDetour)) catch return error.RegistrationFailed;
}

fn uninstallNotify() void {
    if (state.notify) |*detour| detour.deinit();
    state.notify = null;
    state.seen_count = 0;
}

/// Set while inside dispatch. A callback may itself load a library, re-entering the notification;
/// we still record the new object as seen, but do not recurse into dispatch for it.
// zlinter-disable-next-line no_global_vars - per-thread re-entrancy state (see above)
threadlocal var dispatching: bool = false;

/// The detour on `_r_debug.r_brk`. The linker calls it twice per change (RT_ADD, then
/// RT_CONSISTENT); on a consistent state we diff the link-map list and dispatch the new objects.
/// The loader lock is held here — we only walk the link-map list, never re-enter the loader.
fn notifyDetour() callconv(.c) void {
    if (_r_debug.r_state != RT_CONSISTENT) return;
    if (dispatching) return;
    dispatching = true;
    defer dispatching = false;
    forEachLinkMap({}, struct {
        fn each(_: void, lm: *LinkMap) void {
            if (markSeen(lm)) dispatchLinkMap(lm);
        }
    }.each);
}

/// Walk every loaded object's link map, across all namespaces. Direct pointer traversal — safe
/// under the loader lock, unlike `dl_iterate_phdr`.
fn forEachLinkMap(context: anytype, comptime each: fn (@TypeOf(context), *LinkMap) void) void {
    if (_r_debug.r_version >= 2) {
        // Extended ABI: `_r_debug` is the base of an `r_debug_extended` chain, one per namespace.
        var ext: ?*RDebugExtended = @ptrCast(@alignCast(&_r_debug));
        while (ext) |e| : (ext = e.r_next) {
            var lm = e.base.r_map;
            while (lm) |m| : (lm = m.l_next) each(context, m);
        }
    } else {
        var lm = _r_debug.r_map;
        while (lm) |m| : (lm = m.l_next) each(context, m);
    }
}

/// Record `lm` as seen; return whether it was new (and thus should be dispatched). A full table
/// stops announcing (returns false) rather than risk re-dispatching the same object.
fn markSeen(lm: *LinkMap) bool {
    for (state.seen[0..state.seen_count]) |s| if (s == lm) return false;
    if (state.seen_count == max_seen) return false;
    state.seen[state.seen_count] = lm;
    state.seen_count += 1;
    return true;
}

fn seedSeen() void {
    forEachLinkMap({}, struct {
        fn each(_: void, lm: *LinkMap) void {
            _ = markSeen(lm);
        }
    }.each);
}

/// Dispatch a newly-seen object to every listener. The load bias stands in for the handle/base,
/// matching the already-mapped enumeration and the Windows path.
fn dispatchLinkMap(lm: *LinkMap) void {
    const name = lm.l_name orelse return;
    const path = std.mem.span(name);
    if (path.len == 0) return; // a nameless object (the main program) can't match a watched stem
    const module: ?*anyopaque = @ptrFromInt(lm.l_addr);
    for (state.listeners[0..state.count]) |listener| listener.dispatch(module, path);
}

/// Dispatch every object already mapped when `listener` registers — the notification only sees
/// *future* loads, so without this a target loaded before registration is missed. Only the
/// newly-registered listener is dispatched to (the others were enumerated when they registered).
fn enumerateLoaded(listener: *Listener) void {
    if (dispatching) return;
    dispatching = true;
    defer dispatching = false;
    forEachLinkMap(listener, struct {
        fn each(l: *Listener, lm: *LinkMap) void {
            const name = lm.l_name orelse return;
            const path = std.mem.span(name);
            if (path.len == 0) return;
            l.dispatch(@ptrFromInt(lm.l_addr), path);
        }
    }.each);
}

// ─── tests ──────────────────────────────────────────────────────────────────

const have_dlmopen = builtin.target.os.tag == .linux and builtin.target.abi.isGnu();
const probe_lib = "libm.so.6";
const probe_stem = "libm.so";
const LM_ID_NEWLM: c_long = -1; // a fresh namespace — forces a real load even if already mapped
const RTLD_NOW: c_int = 2;

extern fn dlopen(filename: ?[*:0]const u8, flag: c_int) callconv(.c) ?*anyopaque;
extern fn dlmopen(namespace: c_long, filename: ?[*:0]const u8, flag: c_int) callconv(.c) ?*anyopaque;
extern fn dlclose(handle: ?*anyopaque) callconv(.c) c_int;

test "a dlopen stays transparent — the observer does not break the load" {
    const gpa = std.testing.allocator;
    var ctx = events.CountCtx{ .remove_after = 999 };
    const l = try Listener.init(gpa, &.{.{ .name = probe_stem, .callback = events.CountCtx.cb, .context = &ctx }});
    defer l.deinit();
    // The host's own load must still succeed with the observer installed.
    const handle = dlopen(probe_lib, RTLD_NOW) orelse return error.TestUnexpectedResult;
    _ = dlclose(handle);
}

test "a freshly loaded library in a new namespace is observed" {
    if (comptime !have_dlmopen) return error.SkipZigTest;
    if (_r_debug.r_version < 2) return error.SkipZigTest; // no per-namespace rendezvous chain
    const gpa = std.testing.allocator;
    var ctx = events.CountCtx{ .remove_after = 999 };
    const l = try Listener.init(gpa, &.{.{ .name = probe_stem, .callback = events.CountCtx.cb, .context = &ctx }});
    defer l.deinit();
    const before = ctx.hits;
    // A new namespace forces a real load (and a link-map change) even if the lib is already mapped.
    const handle = dlmopen(LM_ID_NEWLM, probe_lib, RTLD_NOW) orelse return error.TestUnexpectedResult;
    defer _ = dlclose(handle);
    try std.testing.expect(ctx.hits > before);
}

test "an already-mapped module is dispatched on registration" {
    const gpa = std.testing.allocator;
    // Name a stem the loader already reports, so the watcher matches something currently mapped.
    const Probe = struct {
        buf: [256]u8 = undefined,
        len: usize = 0,
        fn each(self: *@This(), lm: *LinkMap) void {
            if (self.len != 0) return;
            const name = lm.l_name orelse return;
            const stem = events.pathStem(std.mem.span(name));
            if (stem.len == 0 or stem.len > self.buf.len) return;
            @memcpy(self.buf[0..stem.len], stem);
            self.len = stem.len;
        }
    };
    var probe = Probe{};
    forEachLinkMap(&probe, Probe.each);
    if (probe.len == 0) return error.SkipZigTest;

    var ctx = events.CountCtx{ .remove_after = 999 };
    const l = try Listener.init(gpa, &.{.{ .name = probe.buf[0..probe.len], .callback = events.CountCtx.cb, .context = &ctx }});
    defer l.deinit();
    try std.testing.expect(ctx.hits >= 1);
}
