//! A high-volume, debug-only capture facility for instruction-level analysis (an analyzer
//! that walks a function's control-flow graph). Distinct from the diagnostic `logger`: that
//! is low-volume "what happened"; this is a firehose — millions of records per run — for
//! reconstructing an algorithm's *complete* decision path when it finishes but produces a
//! wrong or empty result.
//!
//! `Tracer(enabled)` is the comptime gate: `Tracer(false)` is all no-ops (a shipping build
//! pays nothing — the calls compile out), `Tracer(true)` is the real engine. It is
//! caller-owned (no process globals, per the no-globals rule): create one per analysis run,
//! drive it, `flush` it, `deinit`. Capture appends compact binary records to an in-memory
//! buffer — no formatting, escaping, timestamps, or I/O on the hot path; strings (interface
//! and function names, break reasons) are interned and referenced by a 4-byte id.
//!
//! The on-disk artifact is the binary record stream (`flush`); turning it into Parquet for a
//! SQL/timeline view is a separate offline tool, never linked here. A caller that wants the
//! artifact compressed wraps the `flush` writer with `std.compress.flate`.

const std = @import("std");

/// A span / node identifier. `0` (`.none`) is "no parent / no scope".
pub const Id = enum(u32) { none = 0, _ };

/// Closing status of a scope.
pub const Status = enum(u8) { ok = 0, failed = 1 };

/// A leaf event within a CFG node walk. `node`, `scope_enter`, and `scope_exit` are their
/// own methods; everything else flows through `event`.
pub const Event = enum(u8) {
    visit = @backingInt(Tag.visit),
    jump = @backingInt(Tag.jump),
    fork = @backingInt(Tag.fork),
    brk = @backingInt(Tag.brk),
    candidate = @backingInt(Tag.candidate),
    resolve = @backingInt(Tag.resolve),
};

/// On-stream record kind (the first byte of every record).
pub const Tag = enum(u8) {
    scope_enter = 0,
    scope_exit = 1,
    node = 2,
    visit = 3,
    jump = 4,
    fork = 5,
    brk = 6,
    candidate = 7,
    resolve = 8,
};

/// Attribute value kind (the byte before each attribute payload).
pub const ValTag = enum(u8) { null = 0, bool = 1, int = 2, str = 3, ptr = 4 };

/// Stream header: `"PTRC"` + a one-byte format version, ahead of the string table.
pub const magic = "PTRC";
pub const version: u8 = 1;

/// The comptime gate. `Tracer(false)` is a zero-cost no-op; `Tracer(true)` is `Engine`.
pub fn Tracer(comptime enabled: bool) type {
    return if (enabled) Engine else Disabled;
}

/// The real capture engine — allocation-managed and global-free.
const Engine = struct {
    gpa: std.mem.Allocator,
    records: std.ArrayList(u8) = .empty,
    /// Interned strings in id order; slices live in `string_arena`.
    strings: std.ArrayList([]const u8) = .empty,
    string_ids: std.StringHashMapUnmanaged(u32) = .empty,
    string_arena: std.heap.ArenaAllocator,
    scope_stack: std.ArrayList(Id) = .empty,
    next_id: u32 = 1,

    pub fn init(gpa: std.mem.Allocator) Engine {
        return .{ .gpa = gpa, .string_arena = .init(gpa) };
    }

    pub fn deinit(self: *Engine) void {
        self.records.deinit(self.gpa);
        self.strings.deinit(self.gpa);
        self.string_ids.deinit(self.gpa);
        self.scope_stack.deinit(self.gpa);
        self.string_arena.deinit();
        self.* = undefined;
    }

    /// Open a scope (`kind` is e.g. `"interface"`, `"selector"`), parented to the currently
    /// open scope. Returns its id, used as the parent of nested scopes and nodes.
    pub fn enter(self: *Engine, kind: []const u8, attrs: anytype) Id {
        const id = self.freshId();
        const parent = if (self.scope_stack.items.len > 0) self.scope_stack.items[self.scope_stack.items.len - 1] else .none;
        // zlinter-disable-next-line no_swallow_error - best-effort; a dropped parent link only loosens the trace, never corrupts it
        self.scope_stack.append(self.gpa, id) catch {};
        self.begin(.scope_enter);
        self.putU32(@backingInt(id));
        self.putU32(@backingInt(parent));
        self.putU32(self.intern(kind));
        self.putAttrs(attrs);
        return id;
    }

    /// Close the scope `id` with `status` and optional closing `attrs`.
    pub fn exit(self: *Engine, id: Id, status: Status, attrs: anytype) void {
        if (self.scope_stack.items.len > 0 and self.scope_stack.items[self.scope_stack.items.len - 1] == id) {
            _ = self.scope_stack.pop();
        }
        self.begin(.scope_exit);
        self.putU32(@backingInt(id));
        self.putU8(@backingInt(status));
        self.putAttrs(attrs);
    }

    /// A node in the DFS control-flow graph: parented to a scope, discovered from `from`
    /// (a branch edge, not a lifetime parent), at runtime `addr`. Returns its id.
    pub fn node(self: *Engine, parent: Id, from: Id, addr: usize) Id {
        const id = self.freshId();
        self.begin(.node);
        self.putU32(@backingInt(id));
        self.putU32(@backingInt(from));
        self.putU32(@backingInt(parent));
        self.putU64(addr);
        return id;
    }

    /// A leaf event on `node_id` (`.jump` with `.{ .to = dest }`, `.brk` with
    /// `.{ .reason = .visited }`, `.resolve` with `.{ .name = …, .ordinal = … }`, …).
    pub fn event(self: *Engine, node_id: Id, kind: Event, attrs: anytype) void {
        self.putU8(@backingInt(kind)); // Event's values mirror the leaf Tag values
        self.putU32(@backingInt(node_id));
        self.putAttrs(attrs);
    }

    /// Write the header, string table, and record stream to `w` in one sequential pass.
    pub fn flush(self: *Engine, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.writeAll(magic);
        try w.writeByte(version);
        var n: [4]u8 = undefined;
        std.mem.writeInt(u32, &n, @intCast(self.strings.items.len), .little);
        try w.writeAll(&n);
        for (self.strings.items) |s| {
            var len: [2]u8 = undefined;
            std.mem.writeInt(u16, &len, @intCast(s.len), .little);
            try w.writeAll(&len);
            try w.writeAll(s);
        }
        try w.writeAll(self.records.items);
    }

    fn freshId(self: *Engine) Id {
        const id: Id = @fromBackingInt(@intCast(self.next_id));
        self.next_id += 1;
        return id;
    }

    /// Intern `s`, returning its id; the bytes are duped into the arena so they outlive a
    /// transient caller string. Repeated strings reuse the same id (cost: a 4-byte ref).
    fn intern(self: *Engine, s: []const u8) u32 {
        if (self.string_ids.get(s)) |id| return id;
        const owned = self.string_arena.allocator().dupe(u8, s) catch return 0;
        const id: u32 = @intCast(self.strings.items.len);
        self.strings.append(self.gpa, owned) catch return 0;
        // zlinter-disable-next-line no_swallow_error - best-effort dedup cache; a failed insert only re-interns the string later
        self.string_ids.put(self.gpa, owned, id) catch {};
        return id;
    }

    fn begin(self: *Engine, tag: Tag) void {
        self.putU8(@backingInt(tag));
    }

    /// Append raw bytes to the record stream, best-effort.
    fn putBytes(self: *Engine, bytes: []const u8) void {
        // zlinter-disable-next-line no_swallow_error - debug-only firehose: on OOM we drop the record rather than fail the analysis
        self.records.appendSlice(self.gpa, bytes) catch {};
    }
    fn putU8(self: *Engine, v: u8) void {
        self.putBytes(&.{v});
    }
    fn putU32(self: *Engine, v: u32) void {
        var b: [4]u8 = undefined;
        std.mem.writeInt(u32, &b, v, .little);
        self.putBytes(&b);
    }
    fn putU64(self: *Engine, v: u64) void {
        var b: [8]u8 = undefined;
        std.mem.writeInt(u64, &b, v, .little);
        self.putBytes(&b);
    }

    /// Reflect `attrs` (a struct of scalars) into `count` then `(key_id, val_tag, payload)`
    /// triples — the same scalar set as the logger's `ctx`.
    fn putAttrs(self: *Engine, attrs: anytype) void {
        const names = @typeInfo(@TypeOf(attrs)).@"struct".field_names;
        self.putU8(@intCast(names.len));
        inline for (names) |name| {
            self.putU32(self.intern(name));
            self.putValue(@field(attrs, name));
        }
    }

    fn putValue(self: *Engine, value: anytype) void {
        const V = @TypeOf(value);
        switch (@typeInfo(V)) {
            .bool => {
                self.putU8(@backingInt(ValTag.bool));
                self.putU8(@intFromBool(value));
            },
            .int, .comptime_int => {
                self.putU8(@backingInt(ValTag.int));
                // Preserve the full 64-bit pattern: sign-extend signed values, zero-extend
                // unsigned ones. Funneling a u64 ≥ 2^63 (e.g. a high-half address) through
                // i64 would overflow the cast and panic.
                const bits: u64 = switch (@typeInfo(V)) {
                    .comptime_int => if (value < 0) @bitCast(@as(i64, value)) else @as(u64, value),
                    .int => |info| if (info.signedness == .signed) @bitCast(@as(i64, value)) else @as(u64, value),
                    else => unreachable,
                };
                self.putU64(bits);
            },
            .@"enum", .enum_literal => self.putString(@tagName(value)),
            .error_set => self.putString(@errorName(value)),
            .null => self.putU8(@backingInt(ValTag.null)),
            .optional => if (value) |inner| self.putValue(inner) else self.putU8(@backingInt(ValTag.null)),
            .pointer => |p| switch (p.size) {
                .slice => if (p.child == u8) self.putString(value) else @compileError("trace attr: unsupported slice " ++ @typeName(V)),
                .one => {
                    const child = @typeInfo(p.child);
                    if (child == .array and child.array.child == u8) {
                        self.putString(value); // *const [N]u8 → string
                    } else {
                        self.putU8(@backingInt(ValTag.ptr));
                        self.putU64(@intFromPtr(value));
                    }
                },
                .many, .c => @compileError("trace attr: unsupported pointer " ++ @typeName(V)),
            },
            else => @compileError("trace attr: unsupported field type " ++ @typeName(V)),
        }
    }

    fn putString(self: *Engine, s: []const u8) void {
        self.putU8(@backingInt(ValTag.str));
        self.putU32(self.intern(s));
    }
};

/// The disabled gate: every method is a no-op, so trace call sites vanish from the binary.
const Disabled = struct {
    pub fn init(gpa: std.mem.Allocator) Disabled {
        _ = gpa;
        return .{};
    }
    pub fn deinit(self: *Disabled) void {
        _ = self;
    }
    pub fn enter(_: *Disabled, _: []const u8, _: anytype) Id {
        return .none;
    }
    pub fn exit(_: *Disabled, _: Id, _: Status, _: anytype) void {
        // tracing disabled — no-op
    }
    pub fn node(_: *Disabled, _: Id, _: Id, _: usize) Id {
        return .none;
    }
    pub fn event(_: *Disabled, _: Id, _: Event, _: anytype) void {
        // tracing disabled — no-op
    }
    pub fn flush(_: *Disabled, _: *std.Io.Writer) std.Io.Writer.Error!void {
        // tracing disabled — nothing captured, nothing to write
    }
};

// ─── tests ──────────────────────────────────────────────────────────────────

/// A minimal in-test reader: parses a `flush`ed stream back into a string table and a flat
/// list of records, so tests assert the capture round-trips.
const Reader = struct {
    bytes: []const u8,
    pos: usize = 0,
    strings: std.ArrayList([]const u8) = .empty,

    const Record = struct { tag: Tag, ids: [3]u32 = .{ 0, 0, 0 }, addr: u64 = 0, status: u8 = 0, attrs: []const Attr };
    const Attr = struct { key: []const u8, val: Val };
    const Val = union(ValTag) { null, bool: bool, int: i64, str: []const u8, ptr: u64 };

    fn parse(gpa: std.mem.Allocator, bytes: []const u8) !struct { reader: Reader, records: std.ArrayList(Record) } {
        var r = Reader{ .bytes = bytes };
        try std.testing.expectEqualStrings(magic, r.take(4));
        try std.testing.expectEqual(version, r.u8v());
        const n = r.u32v();
        for (0..n) |_| {
            const len = r.u16v();
            try r.strings.append(gpa, r.take(len));
        }
        var records: std.ArrayList(Record) = .empty;
        while (r.pos < r.bytes.len) {
            const tag: Tag = @fromBackingInt(@intCast(r.u8v()));
            var rec = Record{ .tag = tag, .attrs = &.{} };
            switch (tag) {
                .scope_enter => {
                    rec.ids = .{ r.u32v(), r.u32v(), r.u32v() };
                    rec.attrs = try r.attrs(gpa);
                },
                .scope_exit => {
                    rec.ids[0] = r.u32v();
                    rec.status = r.u8v();
                    rec.attrs = try r.attrs(gpa);
                },
                .node => {
                    rec.ids = .{ r.u32v(), r.u32v(), r.u32v() };
                    rec.addr = r.u64v();
                },
                .visit, .jump, .fork, .brk, .candidate, .resolve => {
                    rec.ids[0] = r.u32v();
                    rec.attrs = try r.attrs(gpa);
                },
            }
            try records.append(gpa, rec);
        }
        return .{ .reader = r, .records = records };
    }

    fn attrs(r: *Reader, gpa: std.mem.Allocator) ![]const Attr {
        const count = r.u8v();
        var list: std.ArrayList(Attr) = .empty;
        for (0..count) |_| {
            const key = r.strings.items[r.u32v()];
            const vt: ValTag = @fromBackingInt(@intCast(r.u8v()));
            const val: Val = switch (vt) {
                .null => .null,
                .bool => .{ .bool = r.u8v() != 0 },
                .int => .{ .int = @bitCast(r.u64v()) },
                .str => .{ .str = r.strings.items[r.u32v()] },
                .ptr => .{ .ptr = r.u64v() },
            };
            try list.append(gpa, .{ .key = key, .val = val });
        }
        return list.items;
    }

    fn take(r: *Reader, n: usize) []const u8 {
        const s = r.bytes[r.pos .. r.pos + n];
        r.pos += n;
        return s;
    }
    fn u8v(r: *Reader) u8 {
        const v = r.bytes[r.pos];
        r.pos += 1;
        return v;
    }
    fn u16v(r: *Reader) u16 {
        defer r.pos += 2;
        return std.mem.readInt(u16, r.bytes[r.pos..][0..2], .little);
    }
    fn u32v(r: *Reader) u32 {
        defer r.pos += 4;
        return std.mem.readInt(u32, r.bytes[r.pos..][0..4], .little);
    }
    fn u64v(r: *Reader) u64 {
        defer r.pos += 8;
        return std.mem.readInt(u64, r.bytes[r.pos..][0..8], .little);
    }
};

test "disabled tracer is a no-op and flushes nothing" {
    var t = Tracer(false).init(std.testing.allocator);
    defer t.deinit();
    const s = t.enter("selector", .{ .iface = "IClientApps" });
    try std.testing.expectEqual(Id.none, s);
    const n = t.node(s, .none, 0x1000);
    t.event(n, .jump, .{ .to = @as(u64, 0x2000) });
    t.exit(s, .ok, .{});

    var aw: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer aw.deinit();
    try t.flush(&aw.writer);
    try std.testing.expectEqual(@as(usize, 0), aw.writer.buffered().len);
}

test "tracer captures a scope/node/event graph that round-trips" {
    const gpa = std.testing.allocator;
    var t = Tracer(true).init(gpa);
    defer t.deinit();

    const sel = t.enter("selector", .{ .iface = "IClientApps", .addr = @as(u64, 0x401000) });
    const n0 = t.node(sel, .none, 0x401000);
    t.event(n0, .jump, .{ .to = @as(u64, 0x401040) });
    const n1 = t.node(sel, n0, 0x401040);
    t.event(n1, .brk, .{ .reason = .visited });
    t.event(n1, .resolve, .{ .name = "GetAppData", .ordinal = @as(i64, 42) });
    t.exit(sel, .ok, .{ .nodes = @as(i64, 2) });

    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    try t.flush(&aw.writer);

    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const parsed = try Reader.parse(arena.allocator(), aw.writer.buffered());
    const recs = parsed.records.items;
    try std.testing.expectEqual(@as(usize, 7), recs.len); // enter, 2 nodes, jump, brk, resolve, exit

    // scope_enter: id 1, parent none, kind "selector", iface attr.
    try std.testing.expectEqual(Tag.scope_enter, recs[0].tag);
    try std.testing.expectEqual(@as(u32, 1), recs[0].ids[0]);
    try std.testing.expectEqual(@as(u32, 0), recs[0].ids[1]);
    try std.testing.expectEqualStrings("selector", parsed.reader.strings.items[recs[0].ids[2]]);
    try std.testing.expectEqualStrings("iface", recs[0].attrs[0].key);
    try std.testing.expectEqualStrings("IClientApps", recs[0].attrs[0].val.str);
    try std.testing.expectEqual(@as(i64, 0x401000), recs[0].attrs[1].val.int);

    // node n0 (id 2): discovered_from none, addr.
    try std.testing.expectEqual(Tag.node, recs[1].tag);
    try std.testing.expectEqual(@as(u32, 2), recs[1].ids[0]);
    try std.testing.expectEqual(@as(u64, 0x401000), recs[1].addr);

    // jump event on n0.
    try std.testing.expectEqual(Tag.jump, recs[2].tag);
    try std.testing.expectEqual(@as(u32, 2), recs[2].ids[0]);
    try std.testing.expectEqual(@as(i64, 0x401040), recs[2].attrs[0].val.int);

    // brk on n1 (id 3) carries the reason enum as an interned tag name.
    try std.testing.expectEqual(Tag.brk, recs[4].tag);
    try std.testing.expectEqualStrings("reason", recs[4].attrs[0].key);
    try std.testing.expectEqualStrings("visited", recs[4].attrs[0].val.str);

    // resolve mapping.
    try std.testing.expectEqual(Tag.resolve, recs[5].tag);
    try std.testing.expectEqualStrings("GetAppData", recs[5].attrs[0].val.str);
    try std.testing.expectEqual(@as(i64, 42), recs[5].attrs[1].val.int);
}

test "tracer round-trips a u64 attribute with the high bit set" {
    const gpa = std.testing.allocator;
    var t = Tracer(true).init(gpa);
    defer t.deinit();

    const big: u64 = 0xFFFF_8000_0000_0000; // high-half/kernel-space address — would panic via i64
    const s = t.enter("scope", .{ .addr = big });
    t.exit(s, .ok, .{});

    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    try t.flush(&aw.writer);

    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const parsed = try Reader.parse(arena.allocator(), aw.writer.buffered());
    const got: u64 = @bitCast(parsed.records.items[0].attrs[0].val.int);
    try std.testing.expectEqual(big, got); // bit-exact round-trip, no overflow
}

test "tracer interns repeated strings to one id" {
    const gpa = std.testing.allocator;
    var t = Tracer(true).init(gpa);
    defer t.deinit();

    const a = t.enter("selector", .{});
    t.exit(a, .ok, .{});
    const b = t.enter("selector", .{}); // same kind string
    t.exit(b, .failed, .{});

    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    try t.flush(&aw.writer);

    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const parsed = try Reader.parse(arena.allocator(), aw.writer.buffered());
    // "selector" interned once → exactly one string in the table.
    try std.testing.expectEqual(@as(usize, 1), parsed.reader.strings.items.len);
    // Both enters reference the same kind id.
    try std.testing.expectEqual(parsed.records.items[0].ids[2], parsed.records.items[2].ids[2]);
}
