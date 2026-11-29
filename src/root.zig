//! pouch — public module root: re-exports the library's modules.

// `disasm` is a separate module (it owns the Zydis C API); re-exported here for
// convenience. Its own tests run from a dedicated test artifact, so it is not in the
// test block below — the pouch test runner can't reach across the module boundary.
pub const disasm = @import("disasm");
pub const hook = @import("hook/hook.zig");
pub const patcher = @import("patcher.zig");
pub const lib = @import("lib/lib.zig");
pub const re = @import("re/re.zig");
pub const util = @import("util.zig");
pub const win = @import("win.zig");
pub const lib_events = @import("lib_events/lib_events.zig");
pub const logger = @import("logger.zig");
pub const config = @import("config.zig");
pub const trace = @import("trace.zig");

test {
    _ = hook;
    _ = patcher;
    _ = lib;
    _ = re;
    _ = util;
    _ = win;
    _ = lib_events;
    _ = logger;
    _ = config;
    _ = trace;
}
