//! A native viewer for the `.ptrc` analysis trace that `pouch.trace` writes. It
//! renders each recorded scope's walk as a filterable, collapsible tree in a
//! virtualized list, and disassembles every visited address inline through
//! `pouch.disasm` — the same decoder the walk used — reading the module the
//! trace names. No browser, no objdump.
//!
//! Open a trace from the command line (`trace_viewer <file.ptrc>`) or the
//! "Open…" button. With no argument it reopens the most recent trace; the rest
//! of the recent list is offered in the empty state.

const std = @import("std");
const nanoui = @import("nanoui");
const pouch = @import("pouch");
const ui = nanoui.ui;
const ptrc = @import("ptrc.zig");
const module = @import("module.zig");
const graph = @import("graph.zig");
const recent = @import("recent.zig");

const amber = ui.Color.hex(0xe3b96b);
const candidate_color = ui.Color.hex(0xffd166);
const fork_color = ui.Color.hex(0xc38cff);

// Syntax-highlighting palette for the disassembly (tuned for the dark theme).
const asm_mnemonic = ui.Color.hex(0x7aa2f7); // blue
const asm_reg = ui.Color.hex(0x7dcfff); // cyan
const asm_imm = ui.Color.hex(0xff9e64); // orange
const asm_addr = ui.Color.hex(0xe0af68); // yellow (branch targets)

// Column widths that keep the address and the mnemonic aligned across rows.
const addr_col = 74;
const mnemonic_col = 58;

// Above this block count a scope's graph is too wide to be useful (and heavy to
// draw), so the graph view asks for a smaller scope instead.
const max_graph_blocks = 600;

fn tokColor(th: ui.Theme, kind: module.TokKind) ui.Color {
    return switch (kind) {
        .mnemonic, .prefix => asm_mnemonic,
        .reg => asm_reg,
        .imm => asm_imm,
        .addr => asm_addr,
        .mem, .delim => th.muted,
        .other => th.text,
    };
}

/// A flattened row of the tree the virtualized list draws: either a segment
/// header or one node under an expanded segment.
const Row = union(enum) { seg: usize, node: Loc };
const Loc = struct { seg: usize, node: usize };

const Viewer = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    /// Recently opened traces, persisted; drives the no-argument open and the
    /// empty-state list.
    recent: recent.List,
    trace: ?ptrc.Trace = null,
    module: ?module.Module = null,
    /// The module path the trace recorded, kept for the status line (it slices
    /// into the trace's bytes, so it is valid only while `trace` is).
    module_path: []const u8 = "",

    search: ui.TextBuffer = .{},
    only_hits: bool = false,
    show_visits: bool = false,
    /// Segment indices currently expanded (collapsed by default).
    expanded: std.AutoHashMapUnmanaged(usize, void) = .empty,
    selected: ?Loc = null,

    /// 0 = list view, 1 = graph view (the `ui.segmented` index).
    view_mode: usize = 0,
    /// Which scope the graph view draws.
    graph_scope: usize = 0,
    /// Graph shows only the paths that reach a resolved method (the skeleton).
    graph_focus: bool = true,
    /// The laid-out graph, cached for the scope and focus it was built with.
    graph_layout: ?graph.Layout = null,
    graph_built: ?usize = null,
    graph_built_focus: bool = true,

    /// The flattened rows, rebuilt when a filter or an expansion changes.
    rows: std.ArrayList(Row) = .empty,
    dirty: bool = true,

    status_buf: [1024]u8 = undefined,
    status: []const u8 = "",

    fn setStatus(self: *Viewer, comptime fmt: []const u8, args: anytype) void {
        self.status = std.fmt.bufPrint(&self.status_buf, fmt, args) catch "…";
    }

    fn clearTrace(self: *Viewer) void {
        if (self.graph_layout) |*l| l.deinit();
        self.graph_layout = null;
        self.graph_built = null;
        self.graph_scope = 0;
        if (self.module) |*m| m.deinit();
        self.module = null;
        if (self.trace) |*t| t.deinit(self.gpa);
        self.trace = null;
        self.module_path = "";
        self.selected = null;
        self.expanded.clearRetainingCapacity();
    }

    /// Builds (or reuses) the graph layout for the current `graph_scope`.
    fn ensureGraph(self: *Viewer) ?*const graph.Layout {
        const t = &(self.trace orelse return null);
        if (self.graph_scope >= t.segments.items.len) return null;
        if (self.graph_built != self.graph_scope or self.graph_built_focus != self.graph_focus or self.graph_layout == null) {
            if (self.graph_layout) |*l| l.deinit();
            self.graph_layout = graph.build(self.gpa, &t.segments.items[self.graph_scope], self.graph_focus) catch null;
            self.graph_built = self.graph_scope;
            self.graph_built_focus = self.graph_focus;
        }
        return if (self.graph_layout) |*l| l else null;
    }

    fn loadTrace(self: *Viewer, path: []const u8) void {
        self.clearTrace();
        const data = std.Io.Dir.cwd().readFileAlloc(self.io, path, self.gpa, .limited(1 << 30)) catch |e| {
            self.setStatus("cannot read {s}: {s}", .{ path, @errorName(e) });
            return;
        };
        const t = ptrc.parse(self.gpa, data) catch |e| {
            self.gpa.free(data);
            self.setStatus("parse failed for {s}: {s}", .{ path, @errorName(e) });
            return;
        };
        self.trace = t;
        // Show the first selector open, the rest collapsed.
        if (t.segments.items.len > 0) self.expanded.put(self.gpa, 0, {}) catch {};
        // The graph defaults to the smallest scope, so the first graph the user
        // sees is a legible one rather than a 3000-block interface.
        {
            var best: usize = 0;
            var best_n: usize = std.math.maxInt(usize);
            for (t.segments.items, 0..) |*seg, si| {
                if (seg.nodes.items.len < best_n) {
                    best_n = seg.nodes.items.len;
                    best = si;
                }
            }
            self.graph_scope = best;
        }
        self.loadModuleFromTrace();
        self.dirty = true;
        self.setStatus("{s}  ·  {d} scopes", .{ path, t.segments.items.len });
        // Record the open last: `push` may free and reorder the recent list, so
        // `path` must not be used again after this point.
        self.recent.push(path);
    }

    fn loadModuleFromTrace(self: *Viewer) void {
        const t = &(self.trace orelse return);
        for (t.segments.items) |seg| {
            if (seg.module.len == 0) continue;
            self.module_path = seg.module;
            self.module = module.Module.load(self.gpa, self.io, seg.module) catch null;
            return;
        }
    }

    fn passes(self: *Viewer, n: *const ptrc.Node) bool {
        if (self.only_hits and !n.isHit()) return false;
        if (!self.show_visits and n.onlyVisits()) return false;
        const q = self.search.text();
        if (q.len == 0) return true;
        for (n.events.items) |e| {
            if (e.tag != .candidate and e.tag != .resolve) continue;
            if (e.str("name")) |nm| if (containsCI(nm, q)) return true;
        }
        return false;
    }

    fn rebuildRows(self: *Viewer) void {
        self.rows.clearRetainingCapacity();
        self.dirty = false;
        const t = &(self.trace orelse return);
        for (t.segments.items, 0..) |*seg, si| {
            self.rows.append(self.gpa, .{ .seg = si }) catch return;
            if (!self.expanded.contains(si)) continue;
            for (seg.nodes.items, 0..) |*n, ni| {
                if (self.passes(n)) self.rows.append(self.gpa, .{ .node = .{ .seg = si, .node = ni } }) catch return;
            }
        }
    }

    fn view(self: *Viewer, c: *ui.Context) void {
        const th = c.theme;
        ui.column(c, .{ .width = .fill, .height = .fill, .background = th.background });
        defer ui.end(c);

        self.header(c);
        ui.divider(c);
        self.controls(c);
        ui.divider(c);

        // Body: the tree on the left, the detail panel on the right.
        ui.row(c, .{ .width = .fill, .height = .fill });
        defer ui.end(c);

        ui.column(c, .{ .grow = 1, .height = .fill });
        if (self.view_mode == 1) self.graphView(c) else self.tree(c);
        ui.end(c);

        // A thin vertical separator.
        ui.column(c, .{ .width = .{ .px = 1 }, .height = .fill, .background = th.border });
        ui.end(c);

        ui.column(c, .{ .width = .{ .px = 440 }, .height = .fill, .background = th.surface, .scroll = true, .padding = .all(16), .gap = 6 });
        self.detail(c);
        ui.end(c);
    }

    fn header(self: *Viewer, c: *ui.Context) void {
        const th = c.theme;
        ui.row(c, .{ .width = .fill, .padding = .xy(14, 10), .gap = 12, .align_items = .center, .background = th.surface });
        defer ui.end(c);
        ui.text(c, "pouch trace viewer", .{ .size = 15, .weight = .bold });
        if (ui.button(c, "Open…", .{ .icon = "folder" }).clicked) self.openDialog();
        ui.spacer(c);
        ui.text(c, self.status, .{ .size = 12, .color = th.muted });
    }

    fn controls(self: *Viewer, c: *ui.Context) void {
        const th = c.theme;
        ui.row(c, .{ .width = .fill, .padding = .xy(14, 8), .gap = 16, .align_items = .center, .background = th.surface });
        defer ui.end(c);
        _ = ui.segmented(c, &.{ "List", "Graph" }, &self.view_mode);
        if (self.view_mode == 0) {
            if (ui.textField(c, &self.search, .{ .placeholder = "search function name…", .width = .{ .px = 240 }, .mono = true }).changed) self.dirty = true;
            if (ui.checkbox(c, "only candidates/resolves", &self.only_hits)) self.dirty = true;
            if (ui.checkbox(c, "show visits", &self.show_visits)) self.dirty = true;
        } else {
            if (ui.checkbox(c, "focus: paths to resolved methods", &self.graph_focus)) c.changed = true;
            ui.label(c, "Blocks are basic blocks; arrows are branches (gray fallthrough, blue taken, purple jump). Click a block for its instructions.");
        }
    }

    fn tree(self: *Viewer, c: *ui.Context) void {
        const th = c.theme;
        if (self.trace == null) {
            ui.column(c, .{ .width = .fill, .height = .fill, .align_items = .center, .justify = .center, .gap = 8 });
            defer ui.end(c);
            ui.text(c, "No trace loaded", .{ .size = 15, .color = th.muted });
            ui.label(c, "Open a .ptrc trace, or run with its path.");
            if (self.recent.items.items.len > 0) {
                ui.text(c, "Recent", .{ .size = 12, .weight = .semibold, .color = th.muted });
                // Copy a clicked path out of the list before loading: `loadTrace`
                // reorders `recent`, so the slice must not alias a list entry.
                var open_path: ?[]const u8 = null;
                var pbuf: [4096]u8 = undefined;
                for (self.recent.items.items, 0..) |p, idx| {
                    ui.keyInt(c, idx);
                    const it = ui.pressable(c, .{
                        .direction = .column,
                        .gap = 1,
                        .padding = .xy(10, 5),
                        .radius = 6,
                        .background = th.surface,
                        .border = th.border,
                    }, th.surface_hover);
                    defer ui.end(c);
                    if (it.clicked) {
                        const n = @min(p.len, pbuf.len);
                        @memcpy(pbuf[0..n], p[0..n]);
                        open_path = pbuf[0..n];
                    }
                    ui.text(c, std.fs.path.basename(p), .{ .size = 12, .weight = .semibold });
                    ui.text(c, p, .{ .size = 11, .color = th.muted, .mono = true });
                }
                if (open_path) |op| {
                    self.loadTrace(op);
                    c.changed = true;
                }
            }
            return;
        }
        if (self.dirty) self.rebuildRows();
        var rows = ui.list(c, .{ .count = self.rows.items.len, .row_height = 24, .padding = .all(6) });
        while (rows.next()) |i| self.renderRow(c, i);
        rows.end();
    }

    fn graphView(self: *Viewer, c: *ui.Context) void {
        const th = c.theme;
        const t = &(self.trace orelse {
            ui.label(c, "No trace loaded.");
            return;
        });
        if (t.segments.items.len == 0) {
            ui.label(c, "No scopes in this trace.");
            return;
        }
        if (self.graph_scope >= t.segments.items.len) self.graph_scope = 0;

        self.scopeChips(c);
        ui.divider(c);

        const seg0 = &t.segments.items[self.graph_scope];
        if (!self.graph_focus and seg0.nodes.items.len > max_graph_blocks) {
            ui.column(c, .{ .padding = .all(16), .gap = 6 });
            defer ui.end(c);
            ui.text(c, c.print("{s} has {d} blocks.", .{ seg0.iface, seg0.nodes.items.len }), .{ .size = 14, .weight = .semibold });
            ui.label(c, "That is too many to draw in full — the dispatch function is a wide, bushy graph. Turn on \"focus: paths to resolved methods\" above to see just its skeleton, or use the List view.");
            return;
        }

        const layout = self.ensureGraph() orelse {
            ui.label(c, "Could not lay out this scope.");
            return;
        };

        // A surface that scrolls both ways, holding the edges and the blocks.
        ui.column(c, .{ .width = .fill, .height = .fill, .scroll = true, .scroll_x = true, .background = th.background });
        defer ui.end(c);
        ui.column(c, .{ .width = .{ .px = @max(layout.width, 1) }, .height = .{ .px = @max(layout.height, 1) } });
        defer ui.end(c);

        self.drawEdges(c, layout);
        for (layout.nodes, 0..) |*gn, gi| self.renderNode(c, gn, gi);
    }

    /// A horizontal strip of chips, one per scope, to choose the graphed scope.
    fn scopeChips(self: *Viewer, c: *ui.Context) void {
        const th = c.theme;
        const t = &self.trace.?;
        ui.row(c, .{ .width = .fill, .scroll_x = true, .gap = 6, .padding = .xy(10, 6), .align_items = .center, .background = th.surface });
        defer ui.end(c);
        for (t.segments.items, 0..) |*seg, si| {
            const on = si == self.graph_scope;
            ui.keyInt(c, si);
            const it = ui.pressable(c, .{
                .padding = .xy(10, 4),
                .radius = 12,
                .background = if (on) th.accent.alpha(0.18) else th.background,
                .border = if (on) th.accent else th.border,
                .align_items = .center,
            }, th.surface_hover);
            defer ui.end(c);
            if (it.clicked and !on) {
                self.graph_scope = si;
                self.graph_built = null;
                c.changed = true;
            }
            ui.text(c, seg.iface, .{ .size = 12, .weight = if (on) .semibold else .regular, .color = if (on) th.text else th.muted });
        }
    }

    /// Draws the control-flow edges on a canvas behind the blocks.
    fn drawEdges(self: *Viewer, c: *ui.Context, layout: *const graph.Layout) void {
        _ = self;
        const th = c.theme;
        const cv = ui.canvas(c, .{ .width = .fill, .height = .fill });
        for (layout.edges) |e| {
            const p = layout.nodes[e.from].pos;
            const q = layout.nodes[e.to].pos;
            const sx = p.x + graph.block_w / 2;
            const sy = p.y + graph.block_h;
            const tx = q.x + graph.block_w / 2;
            const ty = q.y;
            const color = switch (e.kind) {
                .fall => th.muted,
                .taken => asm_mnemonic,
                .jump => fork_color,
            };
            // An orthogonal elbow down from the source and into the target.
            const mid_y = if (ty > sy) (sy + ty) / 2 else sy + 16;
            cv.polyline(&[_]ui.Point{
                .{ .x = sx, .y = sy },
                .{ .x = sx, .y = mid_y },
                .{ .x = tx, .y = mid_y },
                .{ .x = tx, .y = ty },
            }, .{ .width = 1.5, .color = color });
            // Arrowhead into the target's top edge.
            cv.fill(&[_]ui.Point{
                .{ .x = tx - 4, .y = ty - 7 },
                .{ .x = tx + 4, .y = ty - 7 },
                .{ .x = tx, .y = ty - 1 },
            }, color);
        }
    }

    /// One graph node box (a block, or a collapsed fallthrough run), placed
    /// absolutely at its laid-out position.
    fn renderNode(self: *Viewer, c: *ui.Context, gn: *const graph.GNode, gi: usize) void {
        const th = c.theme;
        const sel = if (self.selected) |s| (s.seg == self.graph_scope and s.node == gn.select) else false;
        const border: ?ui.Color = if (sel) th.accent else if (gn.resolve_name != null) th.success else if (gn.cand_name != null) candidate_color else th.border;

        ui.keyInt(c, gi);
        const it = ui.pressable(c, .{
            .absolute = true,
            .offset = .{ .x = gn.pos.x, .y = gn.pos.y },
            .width = .{ .px = graph.block_w },
            .height = .{ .px = graph.block_h },
            .direction = .row,
            .align_items = .center,
            .gap = 6,
            .padding = .xy(8, 0),
            .radius = 6,
            .clip = true,
            .background = if (sel) th.accent.alpha(0.20) else th.surface,
            .border = border,
        }, th.surface_hover);
        defer ui.end(c);
        if (it.clicked) {
            self.selected = .{ .seg = self.graph_scope, .node = gn.select };
            c.changed = true;
        }

        ui.text(c, c.print("0x{x}", .{gn.addr}), .{ .color = th.accent, .mono = true, .size = 11 });
        if (gn.resolve_name) |nm| {
            ui.badge(c, if (gn.resolve_ord) |o| c.print("{s} →{d}", .{ nm, o }) else c.print("{s}", .{nm}), th.success);
        } else if (gn.cand_name) |nm| {
            ui.badge(c, c.print("{s}?", .{nm}), candidate_color);
        } else if (gn.members > 1) {
            ui.text(c, c.print("· {d} blocks", .{gn.members}), .{ .size = 11, .color = th.muted });
        } else if (self.module) |m| {
            var buf: [128]u8 = undefined;
            var toks: [8]module.Tok = undefined;
            if (m.disasmLine(gn.addr, &buf, &toks)) |line| ui.text(c, c.print("{s}", .{line.mnemonic}), .{ .mono = true, .size = 11, .color = asm_mnemonic });
        }
    }

    fn renderRow(self: *Viewer, c: *ui.Context, i: usize) void {
        const th = c.theme;
        const t = &self.trace.?;
        switch (self.rows.items[i]) {
            .seg => |si| {
                const seg = &t.segments.items[si];
                const open = self.expanded.contains(si);
                const it = ui.pressable(c, .{
                    .direction = .row,
                    .width = .fill,
                    .height = .{ .px = 24 },
                    .align_items = .center,
                    .gap = 8,
                    .padding = .xy(4, 0),
                    .radius = 6,
                }, th.surface_hover);
                defer ui.end(c);
                if (it.clicked) {
                    if (open) _ = self.expanded.remove(si) else self.expanded.put(self.gpa, si, {}) catch {};
                    self.dirty = true;
                    c.changed = true;
                }
                ui.text(c, if (open) "▾" else "▸", .{ .color = th.muted });
                ui.text(c, seg.iface, .{ .weight = .semibold });
                const resolved = if (seg.resolved) |r| c.print("· resolved {d} · ", .{r}) else "· ";
                ui.text(c, c.print("{s}{d} nodes", .{ resolved, seg.nodes.items.len }), .{ .size = 12, .color = th.muted });
            },
            .node => |loc| {
                const seg = &t.segments.items[loc.seg];
                const n = &seg.nodes.items[loc.node];
                const sel = if (self.selected) |s| (s.seg == loc.seg and s.node == loc.node) else false;
                const it = ui.pressable(c, .{
                    .direction = .row,
                    .width = .fill,
                    .height = .{ .px = 24 },
                    .align_items = .center,
                    .gap = 10,
                    .padding = .{ .left = 26, .right = 8 },
                    .radius = 6,
                    .background = if (sel) th.accent.alpha(0.18) else null,
                }, th.surface_hover);
                defer ui.end(c);
                if (it.clicked) {
                    self.selected = loc;
                    c.changed = true;
                }
                // Address column (fixed width, so the mnemonics line up).
                ui.column(c, .{ .width = .{ .px = addr_col } });
                ui.text(c, c.print("0x{x}", .{n.addr}), .{ .color = th.accent, .mono = true, .size = 12 });
                ui.end(c);
                self.disasmColumns(c, n.addr, 12);
                // Function-name badges in their own right-hand column.
                ui.spacer(c);
                for (n.events.items) |e| {
                    switch (e.tag) {
                        .resolve => {
                            const nm = e.str("name") orelse "?";
                            const txt = if (e.int("ordinal")) |o| c.print("{s} → {d}", .{ nm, o }) else c.print("{s}", .{nm});
                            ui.badge(c, txt, th.success);
                        },
                        .candidate => ui.badge(c, c.print("{s}?", .{e.str("name") orelse "?"}), candidate_color),
                        else => {},
                    }
                }
            },
        }
    }

    fn detail(self: *Viewer, c: *ui.Context) void {
        const th = c.theme;
        if (self.module_path.len > 0) {
            if (self.module) |m| {
                ui.text(c, c.print("module: {s}  ({s})", .{ self.module_path, @tagName(m.kind) }), .{ .size = 11, .color = th.muted, .wrap = true });
            } else {
                ui.text(c, c.print("module not found — disassembly unavailable:\n{s}", .{self.module_path}), .{ .size = 11, .color = th.danger, .wrap = true });
            }
            ui.divider(c);
        }

        const loc = self.selected orelse {
            self.legend(c);
            return;
        };
        const seg = &self.trace.?.segments.items[loc.seg];
        const n = &seg.nodes.items[loc.node];

        ui.text(c, c.print("Block #{d}", .{n.id}), .{ .size = 16, .weight = .bold });
        ui.text(c, c.print("0x{x}  ·  in {s}", .{ n.addr, seg.iface }), .{ .size = 12, .color = th.muted });
        ui.label(c, "A basic block — a straight run of instructions the analyzer stepped through. What it recorded here:");

        // The instruction at this address.
        ui.row(c, .{ .width = .fill, .gap = 10, .align_items = .center, .padding = .{ .top = 4, .bottom = 4 } });
        self.disasmColumns(c, n.addr, 13);
        ui.end(c);
        ui.divider(c);

        if (n.events.items.len == 0) {
            ui.label(c, "No events recorded on this block.");
            return;
        }
        for (n.events.items) |e| {
            ui.column(c, .{ .width = .fill, .gap = 5, .padding = .all(10), .radius = 8, .background = th.background });
            defer ui.end(c);
            ui.row(c, .{ .gap = 8, .align_items = .center });
            ui.text(c, @tagName(e.tag), .{ .weight = .semibold, .size = 12, .color = eventColor(th, e.tag) });
            ui.text(c, eventGloss(e.tag), .{ .size = 11, .color = th.muted });
            ui.end(c);
            if (e.attrs.len > 0) ui.text(c, attrsText(c, e), .{ .size = 12, .color = th.muted, .mono = true, .wrap = true });
            if (e.int("addr")) |a| {
                ui.row(c, .{ .width = .fill, .gap = 10, .align_items = .center });
                self.disasmColumns(c, a, 12);
                ui.end(c);
            }
        }
    }

    /// Shown in the detail panel before a node is picked: what the tree is and
    /// what each event kind means.
    fn legend(self: *Viewer, c: *ui.Context) void {
        _ = self;
        const th = c.theme;
        ui.text(c, "Pick a block to inspect it.", .{ .size = 14, .weight = .semibold });
        ui.label(c, "The producer disassembles a function and walks it, recording the path as scopes of blocks. This viewer shows that walk. A block is a straight run of instructions; its events are what the producer did there:");
        const Pair = struct { tag: ptrc.Tag, gloss: []const u8 };
        const legend_items = [_]Pair{
            .{ .tag = .visit, .gloss = eventGloss(.visit) },
            .{ .tag = .jump, .gloss = eventGloss(.jump) },
            .{ .tag = .fork, .gloss = eventGloss(.fork) },
            .{ .tag = .brk, .gloss = eventGloss(.brk) },
            .{ .tag = .candidate, .gloss = eventGloss(.candidate) },
            .{ .tag = .resolve, .gloss = eventGloss(.resolve) },
        };
        for (legend_items) |p| {
            ui.row(c, .{ .width = .fill, .gap = 8, .align_items = .center, .padding = .{ .top = 4 } });
            defer ui.end(c);
            ui.column(c, .{ .width = .{ .px = 76 } });
            ui.text(c, @tagName(p.tag), .{ .size = 12, .weight = .semibold, .color = eventColor(th, p.tag) });
            ui.end(c);
            ui.text(c, p.gloss, .{ .size = 12, .color = th.muted, .wrap = true });
        }
        ui.label(c, "A green badge in the tree marks a resolved name → ordinal; an amber one marks a candidate guess.");
    }

    /// The disassembly of `addr` as two columns: a fixed-width mnemonic and the
    /// operand tokens, each colored by kind. Draws nothing when the module is
    /// absent or the address will not decode. The token text is copied into the
    /// frame's memory as it is drawn, so the stack buffers are safe to drop.
    fn disasmColumns(self: *Viewer, c: *ui.Context, addr: u64, size: f32) void {
        const th = c.theme;
        const m = self.module orelse return;
        var buf: [256]u8 = undefined;
        var toks: [48]module.Tok = undefined;
        const line = m.disasmLine(addr, &buf, &toks) orelse return;

        ui.column(c, .{ .width = .{ .px = mnemonic_col } });
        ui.text(c, c.print("{s}", .{line.mnemonic}), .{ .mono = true, .size = size, .color = asm_mnemonic });
        ui.end(c);

        ui.row(c, .{ .gap = 0, .align_items = .center });
        defer ui.end(c);
        for (line.ops) |t| ui.text(c, c.print("{s}", .{t.text}), .{ .mono = true, .size = size, .color = tokColor(th, t.kind) });
    }

    fn openDialog(self: *Viewer) void {
        const paths = nanoui.dialog.open(self.gpa, .{
            .title = "Open a .ptrc trace",
            .filters = &.{.{ .name = "PTRC trace", .extensions = &.{"ptrc"} }},
        }) catch return orelse return;
        defer nanoui.dialog.freePaths(self.gpa, paths);
        if (paths.len > 0) self.loadTrace(paths[0]);
    }
};

fn eventColor(th: ui.Theme, tag: ptrc.Tag) ui.Color {
    return switch (tag) {
        .resolve => th.success,
        .candidate => candidate_color,
        .jump => th.accent,
        .fork => fork_color,
        else => th.muted,
    };
}

/// A plain-language gloss for each event kind, for the detail panel and legend.
fn eventGloss(tag: ptrc.Tag) []const u8 {
    return switch (tag) {
        .visit => "read one instruction",
        .jump => "took an unconditional branch",
        .fork => "hit a conditional branch (two ways: taken / fallthrough)",
        .brk => "stopped here — a dead end, e.g. a ret",
        .candidate => "guessed which method this code is",
        .resolve => "pinned that method to a vtable ordinal",
        .scope_enter, .scope_exit, .node => "",
    };
}

/// All of an event's attributes as one `key=value` line, in the frame's memory.
fn attrsText(c: *ui.Context, e: ptrc.Event) []const u8 {
    const fa = c.alloc();
    var acc: []const u8 = "";
    for (e.attrs, 0..) |a, idx| {
        const kv = std.fmt.allocPrint(fa, "{s}={s}", .{ a.key, valStr(c, a.val) }) catch continue;
        acc = if (idx == 0) kv else std.fmt.allocPrint(fa, "{s}   {s}", .{ acc, kv }) catch acc;
    }
    return acc;
}

fn valStr(c: *ui.Context, v: ptrc.Val) []const u8 {
    return switch (v) {
        .null => "null",
        .bool => |b| c.print("{}", .{b}),
        .int => |x| if (x > 0xffff) c.print("0x{x}", .{x}) else c.print("{d}", .{x}),
        .str => |s| s,
        .ptr => |p| c.print("0x{x}", .{p}),
    };
}

/// ASCII case-insensitive substring test (function names are ASCII).
fn containsCI(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0) return true;
    if (needle.len > haystack.len) return false;
    var i: usize = 0;
    outer: while (i + needle.len <= haystack.len) : (i += 1) {
        var j: usize = 0;
        while (j < needle.len) : (j += 1) {
            if (std.ascii.toLower(haystack[i + j]) != std.ascii.toLower(needle[j])) continue :outer;
        }
        return true;
    }
    return false;
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const arena = init.arena.allocator();

    var viewer: Viewer = .{ .gpa = gpa, .io = io, .recent = recent.List.load(gpa, io) };
    defer viewer.recent.deinit();

    // A path on the command line wins; otherwise reopen the most recent trace.
    var path: []const u8 = "";
    const args = init.minimal.args.toSlice(arena) catch &.{};
    if (args.len > 1) {
        path = args[1];
    } else if (viewer.recent.first()) |last| {
        path = last;
    }
    if (path.len > 0) viewer.loadTrace(path) else viewer.setStatus("open a .ptrc trace", .{});

    const app = try nanoui.App.create(init, .{ .name = "pouch trace viewer" });
    defer app.destroy();
    _ = try app.newWindow(.{
        .title = "pouch trace viewer",
        .width = 1180,
        .height = 760,
        .min_width = 720,
        .min_height = 420,
        .content = .{ .view = .init(&viewer, Viewer.view) },
    });
    try app.run();
}
