//! Reads the length-prefixed `.ptrc` stream a `-Dtrace` build writes
//! (`[u32 LE length][PTRC segment]…`) into a model the viewer renders: one
//! `Segment` per selector scan, each holding its nodes in scan order and the
//! events recorded against them.

const std = @import("std");

const magic = "PTRC";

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

pub const Val = union(enum) {
    null,
    bool: bool,
    int: u64,
    str: []const u8,
    ptr: u64,
};

pub const Attr = struct { key: []const u8, val: Val };

/// One recorded event against a node (visit / jump / fork / brk / candidate /
/// resolve). `scope_enter`, `scope_exit` and `node` are folded into `Segment`
/// and `Node`, so they are not events here.
pub const Event = struct {
    tag: Tag,
    attrs: []const Attr,

    /// The string value of an attribute, or null when it is absent or not a
    /// string. Used for the `name` of a candidate/resolve.
    pub fn str(e: Event, key: []const u8) ?[]const u8 {
        for (e.attrs) |a| {
            if (std.mem.eql(u8, a.key, key)) return switch (a.val) {
                .str => |s| s,
                else => null,
            };
        }
        return null;
    }

    /// The integer value of an attribute (int or ptr), or null.
    pub fn int(e: Event, key: []const u8) ?u64 {
        for (e.attrs) |a| {
            if (std.mem.eql(u8, a.key, key)) return switch (a.val) {
                .int, .ptr => |x| x,
                else => null,
            };
        }
        return null;
    }
};

pub const Node = struct {
    id: u32,
    addr: u64 = 0,
    from: u32 = 0,
    events: std.ArrayList(Event) = .empty,

    /// A node is a "hit" when it carries a candidate or a resolve.
    pub fn isHit(n: Node) bool {
        for (n.events.items) |e| {
            if (e.tag == .candidate or e.tag == .resolve) return true;
        }
        return false;
    }

    /// Only pure traversal visits were recorded (nothing else to show).
    pub fn onlyVisits(n: Node) bool {
        if (n.events.items.len == 0) return false;
        for (n.events.items) |e| {
            if (e.tag != .visit) return false;
        }
        return true;
    }
};

pub const Segment = struct {
    iface: []const u8 = "?",
    module: []const u8 = "",
    image_base: u64 = 0,
    /// 0 = ok, 1 = failed, 0xff = no scope_exit seen.
    status: u8 = 0xff,
    resolved: ?u64 = null,
    nodes: std.ArrayList(Node) = .empty,
    index_of: std.AutoHashMapUnmanaged(u32, usize) = .empty,

    fn nodePtr(seg: *Segment, gpa: std.mem.Allocator, id: u32) !*Node {
        if (seg.index_of.get(id)) |i| return &seg.nodes.items[i];
        const i = seg.nodes.items.len;
        try seg.nodes.append(gpa, .{ .id = id });
        try seg.index_of.put(gpa, id, i);
        return &seg.nodes.items[i];
    }
};

pub const Trace = struct {
    /// The raw file bytes. Every string in the model slices into this, so it
    /// is kept for the model's lifetime.
    data: []u8,
    arena: std.heap.ArenaAllocator,
    segments: std.ArrayList(Segment) = .empty,

    pub fn deinit(t: *Trace, gpa: std.mem.Allocator) void {
        gpa.free(t.data);
        t.arena.deinit();
        t.* = undefined;
    }
};

const Cursor = struct {
    bytes: []const u8,
    pos: usize = 0,
    strings: []const []const u8 = &.{},

    fn take(self: *Cursor, n: usize) []const u8 {
        const s = self.bytes[self.pos..][0..n];
        self.pos += n;
        return s;
    }
    fn u8v(self: *Cursor) u8 {
        return self.take(1)[0];
    }
    fn u16v(self: *Cursor) u16 {
        return std.mem.readInt(u16, self.take(2)[0..2], .little);
    }
    fn u32v(self: *Cursor) u32 {
        return std.mem.readInt(u32, self.take(4)[0..4], .little);
    }
    fn u64v(self: *Cursor) u64 {
        return std.mem.readInt(u64, self.take(8)[0..8], .little);
    }
    fn str(self: *Cursor, id: u32) []const u8 {
        return if (id < self.strings.len) self.strings[id] else "<bad-id>";
    }
};

pub const ParseError = error{ BadMagic, Truncated, OutOfMemory };

/// Parses the whole file (already read into `data`, which the returned `Trace`
/// takes ownership of and frees on `deinit`). A malformed segment stops the
/// parse at that point and keeps what came before.
pub fn parse(gpa: std.mem.Allocator, data: []u8) ParseError!Trace {
    var t: Trace = .{ .data = data, .arena = std.heap.ArenaAllocator.init(gpa) };
    errdefer t.arena.deinit();
    const a = t.arena.allocator();

    var off: usize = 0;
    while (off + 4 <= data.len) {
        const seg_len = std.mem.readInt(u32, data[off..][0..4], .little);
        off += 4;
        if (off + seg_len > data.len) break; // truncated tail: keep what parsed
        parseSegment(a, &t, data[off..][0..seg_len]) catch |e| switch (e) {
            error.BadMagic => break,
            else => return error.OutOfMemory,
        };
        off += seg_len;
    }
    return t;
}

fn parseSegment(a: std.mem.Allocator, t: *Trace, bytes: []const u8) !void {
    var c = Cursor{ .bytes = bytes };
    if (bytes.len < 4 or !std.mem.eql(u8, magic, c.take(4))) return error.BadMagic;
    _ = c.u8v(); // version
    const n_str = c.u32v();
    const strings = try a.alloc([]const u8, n_str);
    for (strings) |*s| {
        const len = c.u16v();
        s.* = c.take(len);
    }
    c.strings = strings;

    var seg: Segment = .{};
    while (c.pos < c.bytes.len) {
        const tag: Tag = @fromBackingInt(@intCast(c.u8v()));
        switch (tag) {
            .scope_enter => {
                _ = c.u32v(); // id
                _ = c.u32v(); // parent
                seg.iface = c.str(c.u32v()); // kind
                const attrs = try readAttrs(a, &c);
                for (attrs) |at| {
                    if (std.mem.eql(u8, at.key, "iface")) {
                        if (at.val == .str) seg.iface = at.val.str;
                    } else if (std.mem.eql(u8, at.key, "module")) {
                        if (at.val == .str) seg.module = at.val.str;
                    } else if (std.mem.eql(u8, at.key, "image_base")) {
                        seg.image_base = switch (at.val) {
                            .int, .ptr => |x| x,
                            else => 0,
                        };
                    }
                }
            },
            .scope_exit => {
                _ = c.u32v(); // id
                seg.status = c.u8v();
                const attrs = try readAttrs(a, &c);
                for (attrs) |at| {
                    if (std.mem.eql(u8, at.key, "resolved")) seg.resolved = switch (at.val) {
                        .int, .ptr => |x| x,
                        else => null,
                    };
                }
            },
            .node => {
                const id = c.u32v();
                const from = c.u32v();
                _ = c.u32v(); // parent
                const addr = c.u64v();
                const n = try seg.nodePtr(a, id);
                n.addr = addr;
                n.from = from;
            },
            .visit, .jump, .fork, .brk, .candidate, .resolve => {
                const node_id = c.u32v();
                const attrs = try readAttrs(a, &c);
                const n = try seg.nodePtr(a, node_id);
                try n.events.append(a, .{ .tag = tag, .attrs = attrs });
            },
        }
    }
    try t.segments.append(a, seg);
}

fn readAttrs(a: std.mem.Allocator, c: *Cursor) ![]const Attr {
    const count = c.u8v();
    const attrs = try a.alloc(Attr, count);
    for (attrs) |*at| {
        at.key = c.str(c.u32v());
        const vt = c.u8v();
        at.val = switch (vt) {
            0 => .null,
            1 => .{ .bool = c.u8v() != 0 },
            2 => .{ .int = c.u64v() },
            3 => .{ .str = c.str(c.u32v()) },
            4 => .{ .ptr = c.u64v() },
            else => .null,
        };
    }
    return attrs;
}
