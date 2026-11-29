//! Two logging paths over one pair of sinks (a stderr console + an optional file).
//!
//! 1. **A `std.log` bridge** (`logFn`) for pouch's own internal `std.log.scoped`
//!    diagnostics. Consumers opt in via `std_options` so those lines obey the console gate:
//!    `pub const std_options: std.Options = .{ .logFn = pouch.logger.logFn };`. Format:
//!    `L|scope|message`.
//! 2. **A standalone structured API** (`debug`/`info`/`warn`/`err`) for consumer events —
//!    timestamped, with a per-call `@src()` and an optional `ctx` of scalars, emitted as
//!    one JSON object per line (the file sink, when `initFile` selects `.jsonl`) or a terse
//!    plain line (the console, always). No `std.log` involvement on this path.
//!
//! The console (stderr) sink is **off by default** and stays plain: an injected library
//! (e.g. `LD_PRELOAD`) is mapped into a host's whole bootstrap tree of short-lived helper
//! processes, so it stays silent until the consumer confirms it is in the real target
//! (`setConsoleEnabled`). `util.errorBox` honours the same switch. The file sink is
//! independent and records whatever is written to it.

const builtin = @import("builtin");
const std = @import("std");
const testutil = @import("testutil.zig");

/// File-sink record format (the console is always `plain`).
pub const Format = enum { plain, jsonl };

/// Structured log level; the function name selects it on the `plog` path.
pub const Level = enum {
    debug,
    info,
    warn,
    err,

    fn letter(self: Level) u8 {
        return switch (self) {
            .debug => 'D',
            .info => 'I',
            .warn => 'W',
            .err => 'E',
        };
    }
    fn text(self: Level) []const u8 {
        return switch (self) {
            .debug => "debug",
            .info => "info",
            .warn => "warn",
            .err => "error",
        };
    }
};

// ─── std.log bridge ───────────────────────────────────────────────────────────

/// Format one bridge line into `w`: `L|scope|message\n`. Pure and deterministic —
/// the unit-tested core, free of sinks, clocks, and global state.
pub fn writeLine(
    w: *std.Io.Writer,
    comptime level: std.log.Level,
    comptime scope: @EnumLiteral(),
    comptime format: []const u8,
    args: anytype,
) std.Io.Writer.Error!void {
    const letter = switch (level) {
        .err => "E",
        .warn => "W",
        .info => "I",
        .debug => "D",
    };
    try w.writeAll(letter);
    try w.writeByte('|');
    try w.writeAll(@tagName(scope));
    try w.writeByte('|');
    try w.print(format ++ "\n", args);
}

/// A `std.Options.logFn`: format the bridge line once, write it to stderr (when the console
/// is enabled), and append it to the file sink if one is configured. Best-effort — logging
/// never fails loudly.
pub fn logFn(
    comptime level: std.log.Level,
    comptime scope: @EnumLiteral(),
    comptime format: []const u8,
    args: anytype,
) void {
    var buf: [2048]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    // zlinter-disable-next-line no_swallow_error - this IS logFn; can't log a logging failure. Overflow just truncates the line.
    writeLine(&w, level, scope, format, args) catch {};
    const line = w.buffered();

    const io = std.Options.debug_io;
    if (consoleEnabled()) {
        // zlinter-disable-next-line no_swallow_error - this IS logFn; logging here would recurse. Best-effort: a dead stderr must never crash the host.
        std.Io.File.stderr().writeStreamingAll(io, line) catch {};
    }
    file_sink.write(io, line);
}

// ─── console gate ───────────────────────────────────────────────────────────

/// Whether log lines (and `util.errorBox`) reach stderr. Off by default so an injected
/// library stays silent across a host's helper processes until the consumer confirms it
/// is in the real target.
pub fn consoleEnabled() bool {
    return @atomicLoad(bool, &console_enabled, .monotonic);
}

/// Enable or disable the stderr console sink at runtime (the file sink is independent).
pub fn setConsoleEnabled(on: bool) void {
    @atomicStore(bool, &console_enabled, on, .monotonic);
}

// zlinter-disable-next-line no_global_vars - std.log's logFn is context-free, so the console gate must be a process-wide flag
var console_enabled: bool = false;

// ─── structured (plog) API ──────────────────────────────────────────────────

/// File-sink configuration: the path and the record format the *file* receives (the
/// console stays `plain`).
pub const Options = struct { path: []const u8, format: Format = .plain };

/// `params` is `.{ .src = @src(), .args = .{…}, .ctx = .{…} }`. `src` is mandatory (no
/// default → omitting it is a compile error, never a silent fallback); `args` (default
/// `.{}`) fills `fmt`; `ctx` (default `.{}`) is a struct of scalars reflected into fields.
pub fn debug(comptime fmt: []const u8, params: anytype) void {
    emit(.debug, fmt, params);
}
pub fn info(comptime fmt: []const u8, params: anytype) void {
    emit(.info, fmt, params);
}
pub fn warn(comptime fmt: []const u8, params: anytype) void {
    emit(.warn, fmt, params);
}
pub fn err(comptime fmt: []const u8, params: anytype) void {
    emit(.err, fmt, params);
}

fn emit(comptime level: Level, comptime fmt: []const u8, params: anytype) void {
    const P = @TypeOf(params);
    const src: std.lang.SourceLocation = params.src; // mandatory; absence won't compile
    const args = if (@hasField(P, "args")) params.args else .{};
    const ctx = if (@hasField(P, "ctx")) params.ctx else .{};

    const want_console = consoleEnabled();
    const want_file = file_sink.file != null;
    if (!want_console and !want_file) return; // nothing listening

    const io = std.Options.debug_io;
    const ms = std.Io.Clock.real.now(io).toMilliseconds();
    const tid: u64 = @intCast(std.Thread.getCurrentId());

    if (want_console) {
        var buf: [4096]u8 = undefined;
        var w = std.Io.Writer.fixed(&buf);
        // zlinter-disable-next-line no_swallow_error - best-effort log; overflow just truncates the line
        writeRecord(&w, .{ .format = .plain, .level = level, .ms = ms, .tid = tid, .src = src }, fmt, args, ctx) catch {};
        // zlinter-disable-next-line no_swallow_error - a dead stderr must never crash the host
        std.Io.File.stderr().writeStreamingAll(io, w.buffered()) catch {};
    }
    if (want_file) {
        var buf: [4096]u8 = undefined;
        var w = std.Io.Writer.fixed(&buf);
        // zlinter-disable-next-line no_swallow_error - best-effort log; overflow just truncates the line
        writeRecord(&w, .{ .format = file_sink.format, .level = level, .ms = ms, .tid = tid, .src = src }, fmt, args, ctx) catch {};
        file_sink.write(io, w.buffered());
    }
}

/// The metadata for one log record, bundled so the formatter stays under the positional-arg
/// limit. `ms` is Unix-epoch milliseconds.
const Meta = struct {
    format: Format,
    level: Level,
    ms: i64,
    tid: u64,
    src: std.lang.SourceLocation,
};

/// The pure record formatter — the fixture seam. The clock, thread id, and sinks are injected
/// so tests assert exact bytes.
fn writeRecord(
    w: *std.Io.Writer,
    meta: Meta,
    comptime fmt: []const u8,
    args: anytype,
    ctx: anytype,
) std.Io.Writer.Error!void {
    const file = basename(meta.src.file);
    switch (meta.format) {
        .plain => {
            try writeTimestamp(w, meta.ms);
            try w.print(" {c} {s}:{d} ", .{ meta.level.letter(), file, meta.src.line });
            try w.print(fmt, args);
            if (ctxLen(ctx) > 0) {
                try w.writeAll("  {");
                try writeCtx(w, ctx, .plain);
                try w.writeByte('}');
            }
            try w.writeByte('\n');
        },
        .jsonl => {
            try w.writeAll("{\"ts\":\"");
            try writeTimestamp(w, meta.ms);
            try w.print("\",\"level\":\"{s}\",\"src\":\"{s}:{d}\",\"tid\":{d},\"msg\":", .{ meta.level.text(), file, meta.src.line, meta.tid });
            try writeMessageJson(w, fmt, args);
            if (ctxLen(ctx) > 0) {
                try w.writeAll(",\"ctx\":{");
                try writeCtx(w, ctx, .jsonl);
                try w.writeByte('}');
            }
            try w.writeAll("}\n");
        },
    }
}

/// ISO-8601 UTC to milliseconds (`2026-06-22T00:49:58.123Z`), hand-rolled on `std.time`.
fn writeTimestamp(w: *std.Io.Writer, ms: i64) std.Io.Writer.Error!void {
    const ms_u: u64 = if (ms < 0) 0 else @intCast(ms);
    const epoch = std.time.epoch.EpochSeconds{ .secs = ms_u / 1000 };
    const year_day = epoch.getEpochDay().calculateYearDay();
    const month_day = year_day.calculateMonthDay();
    const day = epoch.getDaySeconds();
    try w.print("{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}.{d:0>3}Z", .{
        year_day.year,
        month_day.month.numeric(),
        @as(u32, month_day.day_index) + 1,
        day.getHoursIntoDay(),
        day.getMinutesIntoHour(),
        day.getSecondsIntoMinute(),
        ms_u % 1000,
    });
}

/// Format `fmt`/`args` into a temp buffer, then emit it as a JSON-escaped string.
fn writeMessageJson(w: *std.Io.Writer, comptime fmt: []const u8, args: anytype) std.Io.Writer.Error!void {
    var tmp: [2048]u8 = undefined;
    var tw = std.Io.Writer.fixed(&tmp);
    // zlinter-disable-next-line no_swallow_error - overflow truncates the message, never fails the line
    tw.print(fmt, args) catch {};
    try std.json.Stringify.encodeJsonString(tw.buffered(), .{}, w);
}

fn ctxLen(ctx: anytype) usize {
    return @typeInfo(@TypeOf(ctx)).@"struct".field_names.len;
}

fn writeCtx(w: *std.Io.Writer, ctx: anytype, comptime format: Format) std.Io.Writer.Error!void {
    inline for (@typeInfo(@TypeOf(ctx)).@"struct".field_names, 0..) |name, i| {
        if (i != 0) try w.writeAll(if (format == .jsonl) "," else ", ");
        if (format == .jsonl) {
            try std.json.Stringify.encodeJsonString(name, .{}, w);
            try w.writeByte(':');
        } else {
            try w.print("{s}=", .{name});
        }
        try writeValue(w, @field(ctx, name), format);
    }
}

/// Render one `ctx` scalar. Strings (slices/arrays of `u8`) print as text; integers and
/// floats as numbers; `bool`/optional-`null`/enum/error by their natural form; any other
/// pointer as a hex address. Anything else is a compile error at the call site — the
/// "scalars only" constraint, enforced.
fn writeValue(w: *std.Io.Writer, value: anytype, comptime format: Format) std.Io.Writer.Error!void {
    const V = @TypeOf(value);
    switch (@typeInfo(V)) {
        .bool => try w.writeAll(if (value) "true" else "false"),
        .int, .comptime_int => try w.print("{d}", .{value}),
        .float, .comptime_float => try w.print("{d}", .{value}),
        .@"enum", .enum_literal => try writeString(w, @tagName(value), format),
        .error_set => try writeString(w, @errorName(value), format),
        .null => try w.writeAll("null"),
        .optional => if (value) |inner| try writeValue(w, inner, format) else try w.writeAll("null"),
        .pointer => |p| switch (p.size) {
            .slice => if (p.child == u8) {
                try writeString(w, value, format);
            } else {
                @compileError("logger ctx: unsupported slice field " ++ @typeName(V));
            },
            .one => {
                const child = @typeInfo(p.child);
                if (child == .array and child.array.child == u8) {
                    try writeString(w, value, format); // *const [N]u8 → string
                } else if (format == .jsonl) {
                    try w.print("\"0x{x}\"", .{@intFromPtr(value)});
                } else {
                    try w.print("0x{x}", .{@intFromPtr(value)});
                }
            },
            .many, .c => @compileError("logger ctx: unsupported pointer field " ++ @typeName(V)),
        },
        .array => |a| if (a.child == u8) {
            try writeString(w, &value, format);
        } else {
            @compileError("logger ctx: unsupported array field " ++ @typeName(V));
        },
        else => @compileError("logger ctx: unsupported field type " ++ @typeName(V)),
    }
}

fn writeString(w: *std.Io.Writer, s: []const u8, comptime format: Format) std.Io.Writer.Error!void {
    if (format == .jsonl) try std.json.Stringify.encodeJsonString(s, .{}, w) else try w.writeAll(s);
}

/// The final path component of `path` (after the last `/` or `\`).
fn basename(path: []const u8) []const u8 {
    var start: usize = 0;
    for (path, 0..) |ch, i| {
        if (ch == '/' or ch == '\\') start = i + 1;
    }
    return path[start..];
}

// ─── file sink ──────────────────────────────────────────────────────────────

/// Errors from opening the log file or querying its size.
pub const InitFileError = std.Io.File.OpenError || std.Io.File.StatError;

/// Begin (or replace) appending log lines to `opts.path` in `opts.format`. Existing
/// contents are kept; new lines append after them.
pub fn initFile(opts: Options) InitFileError!void {
    const io = std.Options.debug_io;
    // `read` so `stat` can query the size; `truncate = false` to append, not clobber.
    const file = try std.Io.Dir.cwd().createFile(io, opts.path, .{ .read = true, .truncate = false });
    errdefer file.close(io);
    const size = (try file.stat(io)).size;

    file_sink.mutex.lockUncancelable(io);
    defer file_sink.mutex.unlock(io);
    if (file_sink.file) |old| old.close(io);
    file_sink.file = file;
    file_sink.offset = size;
    file_sink.format = opts.format;
}

/// Stop and close the file sink (if any). The stderr sink always remains.
pub fn deinit() void {
    const io = std.Options.debug_io;
    file_sink.mutex.lockUncancelable(io);
    defer file_sink.mutex.unlock(io);
    if (file_sink.file) |file| {
        file.close(io);
        file_sink.file = null;
        file_sink.offset = 0;
    }
}

/// The one deliberate global in the codebase: logging is process-wide infrastructure and
/// the file handle has to outlive individual calls. `std.Io.File` has no append-mode flag
/// and no `seek`, so we append via positional writes at a tracked offset, guarded by a
/// mutex for concurrent callers.
const FileSink = struct {
    mutex: std.Io.Mutex = .init,
    file: ?std.Io.File = null,
    offset: u64 = 0,
    format: Format = .plain,

    fn write(self: *FileSink, io: std.Io, line: []const u8) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        const file = self.file orelse return;
        file.writePositionalAll(io, line, self.offset) catch return;
        self.offset += line.len;
    }
};

// zlinter-disable-next-line no_global_vars - logging is process-wide, so the sink must be global
var file_sink: FileSink = .{};

// ─── tests ──────────────────────────────────────────────────────────────────

test "writeLine formats level|scope|message" {
    var buf: [128]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try writeLine(&w, .info, .pouch, "hello {d}", .{42});
    try std.testing.expectEqualStrings("I|pouch|hello 42\n", w.buffered());
}

test "writeLine uses the level's first letter and the scope name" {
    var buf: [64]u8 = undefined;

    var w = std.Io.Writer.fixed(&buf);
    try writeLine(&w, .err, .default, "boom", .{});
    try std.testing.expectEqualStrings("E|default|boom\n", w.buffered());

    w = std.Io.Writer.fixed(&buf);
    try writeLine(&w, .warn, .hook, "x", .{});
    try std.testing.expectEqualStrings("W|hook|x\n", w.buffered());

    w = std.Io.Writer.fixed(&buf);
    try writeLine(&w, .debug, .patcher, "y", .{});
    try std.testing.expectEqualStrings("D|patcher|y\n", w.buffered());
}

test "writeTimestamp renders ISO-8601 UTC to milliseconds" {
    var buf: [32]u8 = undefined;
    const cases = [_]struct { ms: i64, want: []const u8 }{
        .{ .ms = 0, .want = "1970-01-01T00:00:00.000Z" },
        .{ .ms = 1000, .want = "1970-01-01T00:00:01.000Z" },
        .{ .ms = 1500, .want = "1970-01-01T00:00:01.500Z" },
        .{ .ms = 86399000, .want = "1970-01-01T23:59:59.000Z" },
        .{ .ms = 86400000, .want = "1970-01-02T00:00:00.000Z" },
        .{ .ms = 1750553398123, .want = "2025-06-22T00:49:58.123Z" },
    };
    for (cases) |c| {
        var w = std.Io.Writer.fixed(&buf);
        try writeTimestamp(&w, c.ms);
        try std.testing.expectEqualStrings(c.want, w.buffered());
    }
}

const fake_src = std.lang.SourceLocation{
    .module = "pouch",
    .file = "src/lib.zig",
    .fn_name = "demo",
    .line = 212,
    .column = 5,
};

test "writeRecord: plain line with context" {
    var buf: [256]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try writeRecord(&w, .{ .format = .plain, .level = .info, .ms = 0, .tid = 4140, .src = fake_src }, "resolved sections", .{}, .{ .module = "steamclient", .count = 7 });
    try std.testing.expectEqualStrings(
        "1970-01-01T00:00:00.000Z I lib.zig:212 resolved sections  {module=steamclient, count=7}\n",
        w.buffered(),
    );
}

test "writeRecord: plain line without context omits the brace group" {
    var buf: [128]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try writeRecord(&w, .{ .format = .plain, .level = .warn, .ms = 0, .tid = 4140, .src = fake_src }, "listener registered", .{}, .{});
    try std.testing.expectEqualStrings("1970-01-01T00:00:00.000Z W lib.zig:212 listener registered\n", w.buffered());
}

test "writeRecord: jsonl object with context" {
    var buf: [256]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try writeRecord(&w, .{ .format = .jsonl, .level = .info, .ms = 0, .tid = 4140, .src = fake_src }, "resolved sections", .{}, .{ .module = "steamclient", .count = 7 });
    try std.testing.expectEqualStrings(
        \\{"ts":"1970-01-01T00:00:00.000Z","level":"info","src":"lib.zig:212","tid":4140,"msg":"resolved sections","ctx":{"module":"steamclient","count":7}}
    ++ "\n", w.buffered());
}

test "writeRecord: jsonl without context omits the ctx key" {
    var buf: [200]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try writeRecord(&w, .{ .format = .jsonl, .level = .info, .ms = 0, .tid = 4140, .src = fake_src }, "listener registered", .{}, .{});
    try std.testing.expectEqualStrings(
        \\{"ts":"1970-01-01T00:00:00.000Z","level":"info","src":"lib.zig:212","tid":4140,"msg":"listener registered"}
    ++ "\n", w.buffered());
}

test "writeRecord: ctx renders errors, bools, and optionals" {
    var buf: [256]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    const maybe: ?u32 = null;
    try writeRecord(&w, .{ .format = .jsonl, .level = .err, .ms = 0, .tid = 1, .src = fake_src }, "detour failed: {t}", .{error.TargetTooSmall}, .{
        .err = error.TargetTooSmall,
        .ok = false,
        .prev = maybe,
    });
    try std.testing.expectEqualStrings(
        \\{"ts":"1970-01-01T00:00:00.000Z","level":"error","src":"lib.zig:212","tid":1,"msg":"detour failed: TargetTooSmall","ctx":{"err":"TargetTooSmall","ok":false,"prev":null}}
    ++ "\n", w.buffered());
}

test "writeRecord: ctx renders a pointer as a hex string" {
    var buf: [256]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try writeRecord(&w, .{ .format = .jsonl, .level = .info, .ms = 0, .tid = 1, .src = fake_src }, "at addr", .{}, .{
        .addr = @as(*const u8, @ptrFromInt(0x7ffc0100)),
    });
    try std.testing.expectEqualStrings(
        \\{"ts":"1970-01-01T00:00:00.000Z","level":"info","src":"lib.zig:212","tid":1,"msg":"at addr","ctx":{"addr":"0x7ffc0100"}}
    ++ "\n", w.buffered());
}

test "writeRecord: jsonl escapes the message" {
    var buf: [200]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try writeRecord(&w, .{ .format = .jsonl, .level = .info, .ms = 0, .tid = 1, .src = fake_src }, "path is {s}", .{"C:\\a\"b"}, .{});
    try std.testing.expectEqualStrings(
        \\{"ts":"1970-01-01T00:00:00.000Z","level":"info","src":"lib.zig:212","tid":1,"msg":"path is C:\\a\"b"}
    ++ "\n", w.buffered());
}

test "basename strips directories" {
    try std.testing.expectEqualStrings("lib.zig", basename("src/lib.zig"));
    try std.testing.expectEqualStrings("lib.zig", basename("C:\\pouch\\src\\lib.zig"));
    try std.testing.expectEqualStrings("lib.zig", basename("lib.zig"));
}

test "FileSink appends after existing content at the tracked offset" {
    const io = std.Options.debug_io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    {
        const file = try tmp.dir.createFile(io, "log.txt", .{ .read = true, .truncate = false });
        defer file.close(io);
        var sink = FileSink{ .file = file, .offset = 0 };
        sink.write(io, "alpha\n"); // 6 bytes
        try std.testing.expectEqual(@as(u64, 6), sink.offset);
        try std.testing.expectEqual(@as(u64, 6), (try file.stat(io)).size);
    }

    {
        const file = try tmp.dir.createFile(io, "log.txt", .{ .read = true, .truncate = false });
        defer file.close(io);
        const size = (try file.stat(io)).size;
        try std.testing.expectEqual(@as(u64, 6), size);
        var sink = FileSink{ .file = file, .offset = size };
        sink.write(io, "beta\n"); // 5 bytes -> appended, not overwritten
        try std.testing.expectEqual(@as(u64, 11), (try file.stat(io)).size);
    }
}

test "console gate is off by default and toggles" {
    try std.testing.expect(!consoleEnabled()); // silent by default for injected use
    setConsoleEnabled(true);
    try std.testing.expect(consoleEnabled());
    setConsoleEnabled(false);
    try std.testing.expect(!consoleEnabled());
}

test "Linux: logFn reaches stderr only when the console is enabled" {
    if (builtin.target.os.tag != .linux) return error.SkipZigTest;
    if (builtin.target.os.tag == .linux) {
        // Point fd 2 at an in-memory file so we can observe exactly what logFn emits.
        var cap = testutil.StderrCapture.init("pouch_log_test") orelse return error.SkipZigTest;
        defer cap.deinit();
        defer setConsoleEnabled(false); // restore the process-wide default for other tests

        var buf: [64]u8 = undefined;

        setConsoleEnabled(false);
        logFn(.info, .pouch, "silent-{d}", .{1});
        try std.testing.expectEqual(@as(usize, 0), cap.read(&buf));

        setConsoleEnabled(true);
        logFn(.warn, .pouch, "loud-{d}", .{2});
        const n = cap.read(&buf);
        try std.testing.expect(n > 0);
        try std.testing.expectEqualStrings("W|pouch|loud-2\n", buf[0..n]);
    }
}

test "Linux: structured info() reaches the console as a plain line when enabled" {
    if (builtin.target.os.tag != .linux) return error.SkipZigTest;
    if (builtin.target.os.tag == .linux) {
        var cap = testutil.StderrCapture.init("pouch_plog_test") orelse return error.SkipZigTest;
        defer cap.deinit();
        defer setConsoleEnabled(false);

        var buf: [256]u8 = undefined;

        setConsoleEnabled(false);
        info("silent", .{ .src = @src() });
        try std.testing.expectEqual(@as(usize, 0), cap.read(&buf));

        setConsoleEnabled(true);
        info("hello {d}", .{ .src = @src(), .args = .{7}, .ctx = .{ .k = "v" } });
        const n = cap.read(&buf);
        const line = buf[0..n];
        // A plain console line: <ts> I logger.zig:<line> hello 7  {k=v}
        try std.testing.expect(std.mem.endsWith(u8, line, " hello 7  {k=v}\n"));
        try std.testing.expect(std.mem.find(u8, line, " I logger.zig:") != null);
    }
}
