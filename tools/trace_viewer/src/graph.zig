//! Turns one scope's blocks into a laid-out control-flow graph. Each node is a
//! basic block; its `fork` (taken + fallthrough) and `jump` events are the
//! edges, with a branch target that lands inside a block mapped to that block.
//!
//! Two reductions keep a huge dispatch function legible:
//!   - focus: keep only blocks on a path from the entry to a candidate/resolve.
//!   - collapse: contract a straight fallthrough run into one node, so the long
//!     selector-dispatch spine becomes a single box with the method branches
//!     hanging off it.
//!
//! The layout is layered: depth-first from the entry (fallthrough first) sets a
//! node's row, and a node keeps its fallthrough parent's column so the spine
//! stays vertical.

const std = @import("std");
const ptrc = @import("ptrc.zig");

pub const block_w: f32 = 234;
pub const block_h: f32 = 30;
const hgap: f32 = 36;
const vgap: f32 = 26;
const pad: f32 = 24;

pub const EdgeKind = enum { fall, taken, jump };
/// An edge between two graph nodes (indices into `Layout.nodes`).
pub const Edge = struct { from: usize, to: usize, kind: EdgeKind };
pub const Pos = struct { x: f32, y: f32 };

/// One drawn node: a block, or a collapsed run of fallthrough-linked blocks.
pub const GNode = struct {
    pos: Pos = .{ .x = 0, .y = 0 },
    /// The run's first address, shown on the box.
    addr: u64,
    /// How many blocks this node collapses (1 = an uncollapsed block).
    members: u32,
    /// The block index to select when the node is clicked (the most
    /// interesting member: a resolve, else a candidate, else the run's head).
    select: usize,
    resolve_name: ?[]const u8 = null,
    resolve_ord: ?u64 = null,
    cand_name: ?[]const u8 = null,
};

pub const Layout = struct {
    arena: std.heap.ArenaAllocator,
    nodes: []GNode,
    edges: []Edge,
    width: f32,
    height: f32,

    pub fn deinit(l: *Layout) void {
        l.arena.deinit();
        l.* = undefined;
    }
};

/// Marks every block reachable from `seeds` over the adjacency `adj`.
fn reach(a: std.mem.Allocator, adj: []std.ArrayList(usize), seeds: []const usize, seen: []bool) !void {
    var st: std.ArrayList(usize) = .empty;
    for (seeds) |s| if (!seen[s]) {
        seen[s] = true;
        try st.append(a, s);
    };
    while (st.items.len > 0) {
        const x = st.pop().?;
        for (adj[x].items) |y| if (!seen[y]) {
            seen[y] = true;
            try st.append(a, y);
        };
    }
}

fn find(parent: []usize, x: usize) usize {
    var r = x;
    while (parent[r] != r) : (r = parent[r]) parent[r] = parent[parent[r]];
    return r;
}

/// Lays out `seg`'s blocks. With `focused`, keeps only blocks on the paths from
/// the entry to a candidate/resolve. Straight fallthrough runs are always
/// collapsed into one node. Owns its result in an arena freed by `deinit`.
pub fn build(gpa: std.mem.Allocator, seg: *const ptrc.Segment, focused: bool) error{OutOfMemory}!Layout {
    var arena = std.heap.ArenaAllocator.init(gpa);
    errdefer arena.deinit();
    const a = arena.allocator();
    const nodes = seg.nodes.items;
    const n = nodes.len;
    if (n == 0) return .{ .arena = arena, .nodes = &.{}, .edges = &.{}, .width = 0, .height = 0 };

    // Each block spans [start, end]: first instruction to last visited one.
    const start = try a.alloc(u64, n);
    const end = try a.alloc(u64, n);
    var by_addr: std.AutoHashMapUnmanaged(u64, usize) = .empty;
    for (nodes, 0..) |*node, i| {
        start[i] = node.addr;
        var hi = node.addr;
        for (node.events.items) |e| {
            if (e.tag == .visit) if (e.int("addr")) |ad| {
                hi = @max(hi, ad);
            };
        }
        end[i] = hi;
        if (!by_addr.contains(node.addr)) try by_addr.put(a, node.addr, i);
    }
    const Resolver = struct {
        starts: []const u64,
        ends: []const u64,
        exact: *std.AutoHashMapUnmanaged(u64, usize),
        fn at(r: @This(), addr: u64) ?usize {
            if (r.exact.get(addr)) |i| return i;
            for (r.starts, r.ends, 0..) |lo, hi, i| {
                if (lo <= addr and addr <= hi) return i;
            }
            return null;
        }
    };
    const resolver = Resolver{ .starts = start, .ends = end, .exact = &by_addr };

    // Block-level edges, adjacency, and the candidate/resolve markers.
    var bedges: std.ArrayList(Edge) = .empty;
    const succ = try a.alloc(std.ArrayList(usize), n);
    const pred = try a.alloc(std.ArrayList(usize), n);
    @memset(succ, .empty);
    @memset(pred, .empty);
    const interesting = try a.alloc(bool, n);
    @memset(interesting, false);
    for (nodes, 0..) |*node, i| {
        for (node.events.items) |e| switch (e.tag) {
            .fork => {
                if (e.int("fallthrough")) |ad| if (resolver.at(ad)) |j| {
                    try bedges.append(a, .{ .from = i, .to = j, .kind = .fall });
                    try succ[i].append(a, j);
                    try pred[j].append(a, i);
                };
                if (e.int("taken")) |ad| if (resolver.at(ad)) |j| {
                    try bedges.append(a, .{ .from = i, .to = j, .kind = .taken });
                    try succ[i].append(a, j);
                    try pred[j].append(a, i);
                };
            },
            .jump => if (e.int("to")) |ad| if (resolver.at(ad)) |j| {
                try bedges.append(a, .{ .from = i, .to = j, .kind = .jump });
                try succ[i].append(a, j);
                try pred[j].append(a, i);
            },
            .candidate, .resolve => interesting[i] = true,
            else => {},
        };
    }

    // Which blocks take part. Focus keeps only blocks the entry reaches that can
    // still reach a candidate/resolve.
    const included = try a.alloc(bool, n);
    if (focused) {
        const from_entry = try a.alloc(bool, n);
        const to_interesting = try a.alloc(bool, n);
        @memset(from_entry, false);
        @memset(to_interesting, false);
        try reach(a, succ, &.{0}, from_entry);
        var seeds: std.ArrayList(usize) = .empty;
        for (0..n) |i| if (interesting[i]) try seeds.append(a, i);
        try reach(a, pred, seeds.items, to_interesting);
        for (0..n) |i| included[i] = from_entry[i] and to_interesting[i];
        included[0] = true;
    } else {
        @memset(included, true);
    }

    // Collapse: contract a fallthrough edge into its target when that target is
    // entered only by it, so a straight run becomes one node whose head is the
    // union-find root.
    const in_deg = try a.alloc(usize, n);
    @memset(in_deg, 0);
    for (bedges.items) |e| {
        if (included[e.from] and included[e.to]) in_deg[e.to] += 1;
    }
    const parent = try a.alloc(usize, n);
    for (0..n) |i| parent[i] = i;
    for (bedges.items) |e| {
        if (e.kind == .fall and included[e.from] and included[e.to] and in_deg[e.to] == 1) {
            parent[e.to] = e.from;
        }
    }

    // One graph node per union-find root among included blocks; the entry's
    // group gets index 0 so the layout starts there.
    const gid = try a.alloc(usize, n); // group index per block (valid if included)
    var roots: std.ArrayList(usize) = .empty;
    if (included[0]) {
        try roots.append(a, find(parent, 0));
    }
    for (0..n) |i| {
        if (!included[i]) continue;
        const r = find(parent, i);
        if (roots.items.len == 0 or !blk: {
            for (roots.items) |rr| if (rr == r) break :blk true;
            break :blk false;
        }) try roots.append(a, r);
    }
    var root_gid: std.AutoHashMapUnmanaged(usize, usize) = .empty;
    for (roots.items, 0..) |r, g| try root_gid.put(a, r, g);
    const g_count = roots.items.len;
    for (0..n) |i| {
        if (included[i]) gid[i] = root_gid.get(find(parent, i)).?;
    }

    // Build the graph nodes, folding each run's members together.
    const gnodes = try a.alloc(GNode, g_count);
    for (roots.items, 0..) |r, g| gnodes[g] = .{ .addr = start[r], .members = 0, .select = r };
    for (0..n) |i| {
        if (!included[i]) continue;
        const g = gid[i];
        var node = &gnodes[g];
        node.members += 1;
        for (nodes[i].events.items) |e| switch (e.tag) {
            .resolve => {
                node.resolve_name = e.str("name") orelse "?";
                node.resolve_ord = e.int("ordinal");
                node.select = i;
            },
            .candidate => {
                node.cand_name = e.str("name") orelse "?";
                if (node.resolve_name == null) node.select = i;
            },
            else => {},
        };
    }

    // Collapsed edges (deduplicated), ordered fallthrough-first so the layout
    // prefers the spine.
    var gedges: std.ArrayList(Edge) = .empty;
    var seen_edge: std.AutoHashMapUnmanaged(u64, void) = .empty;
    const succ_g = try a.alloc(std.ArrayList(usize), g_count);
    const fall_parent = try a.alloc(?usize, g_count);
    @memset(succ_g, .empty);
    @memset(fall_parent, null);
    for ([_]EdgeKind{ .fall, .taken, .jump }) |kind| {
        for (bedges.items) |e| {
            if (e.kind != kind or !included[e.from] or !included[e.to]) continue;
            const gf = gid[e.from];
            const gt = gid[e.to];
            if (gf == gt) continue;
            const key = (@as(u64, gf) * g_count + gt) * 4 + @backingInt(kind);
            if (seen_edge.contains(key)) continue;
            try seen_edge.put(a, key, {});
            try gedges.append(a, .{ .from = gf, .to = gt, .kind = kind });
            try succ_g[gf].append(a, gt);
            if (kind == .fall and fall_parent[gt] == null) fall_parent[gt] = gf;
        }
    }

    // Layered layout over the graph nodes (depth-first, fallthrough-first).
    const layer = try a.alloc(usize, g_count);
    @memset(layer, std.math.maxInt(usize));
    const order = try a.alloc(usize, g_count);
    var order_len: usize = 0;
    const Frame = struct { g: usize, depth: usize };
    var stack: std.ArrayList(Frame) = .empty;
    if (g_count > 0) try stack.append(a, .{ .g = 0, .depth = 0 });
    while (stack.items.len > 0) {
        const f = stack.pop().?;
        if (layer[f.g] != std.math.maxInt(usize)) continue;
        layer[f.g] = f.depth;
        order[order_len] = f.g;
        order_len += 1;
        const s = succ_g[f.g].items;
        var k: usize = s.len;
        while (k > 0) {
            k -= 1;
            if (layer[s[k]] == std.math.maxInt(usize)) try stack.append(a, .{ .g = s[k], .depth = f.depth + 1 });
        }
    }
    for (0..g_count) |g| {
        if (layer[g] == std.math.maxInt(usize)) {
            layer[g] = 0;
            order[order_len] = g;
            order_len += 1;
        }
    }

    // Column: inherit the fallthrough parent's column when free, else next free.
    const col = try a.alloc(usize, g_count);
    const placed = try a.alloc(bool, g_count);
    @memset(placed, false);
    const next_col = try a.alloc(usize, g_count);
    @memset(next_col, 0);
    var occupied: std.AutoHashMapUnmanaged(u64, void) = .empty;
    const key2 = struct {
        fn k(l: usize, c: usize) u64 {
            return @as(u64, l) *% 1_000_003 +% c;
        }
    }.k;
    var max_col: usize = 0;
    for (order[0..order_len]) |g| {
        const l = layer[g];
        var c: usize = undefined;
        const inherit = if (fall_parent[g]) |p| (placed[p] and !occupied.contains(key2(l, col[p]))) else false;
        if (inherit) {
            c = col[fall_parent[g].?];
        } else {
            c = next_col[l];
            while (occupied.contains(key2(l, c))) c += 1;
            next_col[l] = c + 1;
        }
        try occupied.put(a, key2(l, c), {});
        col[g] = c;
        placed[g] = true;
        max_col = @max(max_col, c);
    }

    var max_layer: usize = 0;
    for (layer) |l| max_layer = @max(max_layer, l);
    for (0..g_count) |g| {
        gnodes[g].pos = .{
            .x = pad + @as(f32, @floatFromInt(col[g])) * (block_w + hgap),
            .y = pad + @as(f32, @floatFromInt(layer[g])) * (block_h + vgap),
        };
    }
    const width = pad * 2 + @as(f32, @floatFromInt(max_col + 1)) * block_w + @as(f32, @floatFromInt(max_col)) * hgap;
    const height = pad * 2 + @as(f32, @floatFromInt(max_layer + 1)) * block_h + @as(f32, @floatFromInt(max_layer)) * vgap;

    return .{
        .arena = arena,
        .nodes = gnodes,
        .edges = try gedges.toOwnedSlice(a),
        .width = width,
        .height = height,
    };
}
