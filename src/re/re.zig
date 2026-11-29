//! Exact function-start resolution from unwind metadata: given any address inside a
//! function, return the function's entry point. Unlike a backward `int3`-padding scan,
//! unwind tables are exact and alignment-independent — they resolve a function that
//! begins right after a `noreturn` call, where padding-scanning fails.
//!
//! The public surface is `UnwindCache`: a caller-owned cache that parses each module's
//! table once, then answers repeated probes of that module allocation-free — the shape
//! every hot `.text` scan wants (and the explicit, no-global equivalent of the original's
//! hidden process-wide module cache). Linux reads `.eh_frame_hdr` / `.eh_frame`; Windows
//! x64 follows the live `.pdata` exception chain. Windows x86 has no function-start table
//! at all (it unwinds through `FS:[0]` SEH chains), so there every probe reports
//! `Unsupported`.

const builtin = @import("builtin");

/// `Unsupported` is returned where the target has no function-start table at all
/// (Windows x86) — a loud signal, never a null a caller could misread as "address not
/// found".
pub const Error = error{Unsupported};

const impl = switch (builtin.target.os.tag) {
    .linux => @import("linux.zig"),
    .windows => @import("windows.zig"),
    else => @compileError("re: unsupported OS"),
};

/// Per-module unwind-table cache; see the module header. `getFunctionStart(address)` maps
/// any address inside a function to the function's start, parsing each module's table once.
pub const UnwindCache = impl.UnwindCache;

test {
    _ = impl;
    _ = UnwindCache;
}
