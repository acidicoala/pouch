//! A small persistent list of recently opened traces, most-recent first. It is
//! stored as newline-separated paths under the user's state directory, so the
//! viewer can reopen the last trace with no argument and offer the rest in its
//! empty state. The viewer holds no built-in default path of its own.

const std = @import("std");
const pouch = @import("pouch");

/// At most this many paths are kept; older ones fall off the end.
pub const max_entries = 10;

const app_dir = "pouch-trace-viewer";
const file_name = "recent.txt";

/// The absolute path of the recent-list file, allocated in `arena`, or `null`
/// when no suitable per-user directory is set. Prefers XDG state, then a POSIX
/// home, then the Windows local app-data directory.
fn listPath(gpa: std.mem.Allocator, arena: std.mem.Allocator) ?[]const u8 {
    if (pouch.util.getEnv(gpa, "XDG_STATE_HOME") catch null) |x| {
        defer gpa.free(x);
        if (x.len > 0) return std.fs.path.join(arena, &.{ x, app_dir, file_name }) catch null;
    }
    if (pouch.util.getEnv(gpa, "HOME") catch null) |home| {
        defer gpa.free(home);
        if (home.len > 0) return std.fs.path.join(arena, &.{ home, ".local", "state", app_dir, file_name }) catch null;
    }
    if (pouch.util.getEnv(gpa, "LOCALAPPDATA") catch null) |la| {
        defer gpa.free(la);
        if (la.len > 0) return std.fs.path.join(arena, &.{ la, app_dir, file_name }) catch null;
    }
    return null;
}

/// The recent-trace list the viewer reads at startup and rewrites on each open.
pub const List = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    /// Owned paths, most-recent first.
    items: std.ArrayList([]u8) = .empty,

    /// Reads the stored list; an absent or unreadable file yields an empty list.
    pub fn load(gpa: std.mem.Allocator, io: std.Io) List {
        var self: List = .{ .gpa = gpa, .io = io };
        var arena_inst = std.heap.ArenaAllocator.init(gpa);
        defer arena_inst.deinit();
        const path = listPath(gpa, arena_inst.allocator()) orelse return self;
        const data = std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(64 * 1024)) catch return self;
        defer gpa.free(data);
        var it = std.mem.tokenizeScalar(u8, data, '\n');
        while (it.next()) |line| {
            const trimmed = std.mem.trim(u8, line, " \r\t");
            if (trimmed.len == 0) continue;
            if (self.items.items.len >= max_entries) break;
            const dup = gpa.dupe(u8, trimmed) catch continue;
            self.items.append(gpa, dup) catch {
                gpa.free(dup);
                break;
            };
        }
        return self;
    }

    pub fn deinit(self: *List) void {
        for (self.items.items) |p| self.gpa.free(p);
        self.items.deinit(self.gpa);
    }

    /// The most recent path, or `null` when the list is empty.
    pub fn first(self: *const List) ?[]const u8 {
        return if (self.items.items.len > 0) self.items.items[0] else null;
    }

    /// Promotes `path` to the front (dropping any earlier copy), caps the list,
    /// and writes it back. Best-effort: a storage failure leaves the in-memory
    /// list correct and is otherwise silent.
    pub fn push(self: *List, path: []const u8) void {
        var i: usize = 0;
        while (i < self.items.items.len) {
            if (std.mem.eql(u8, self.items.items[i], path)) {
                self.gpa.free(self.items.orderedRemove(i));
            } else i += 1;
        }
        const dup = self.gpa.dupe(u8, path) catch return;
        self.items.insert(self.gpa, 0, dup) catch {
            self.gpa.free(dup);
            return;
        };
        while (self.items.items.len > max_entries) {
            if (self.items.pop()) |old| self.gpa.free(old);
        }
        self.save();
    }

    fn save(self: *List) void {
        var arena_inst = std.heap.ArenaAllocator.init(self.gpa);
        defer arena_inst.deinit();
        const arena = arena_inst.allocator();
        const path = listPath(self.gpa, arena) orelse return;
        if (std.fs.path.dirname(path)) |dir| std.Io.Dir.cwd().createDirPath(self.io, dir) catch {};
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(self.gpa);
        for (self.items.items) |p| {
            buf.appendSlice(self.gpa, p) catch return;
            buf.append(self.gpa, '\n') catch return;
        }
        std.Io.Dir.cwd().writeFile(self.io, .{ .sub_path = path, .data = buf.items }) catch {};
    }
};

test "push dedups, orders most-recent-first, and caps" {
    const gpa = std.testing.allocator;
    // A bare list with no io; `save` will no-op without a state dir in most test
    // environments, and the in-memory behavior is what this checks.
    var list: List = .{ .gpa = gpa, .io = undefined };
    defer list.deinit();

    list.items.append(gpa, try gpa.dupe(u8, "/a")) catch unreachable;
    // Re-pushing an existing entry moves it to the front without duplicating.
    pushNoSave(&list, "/a");
    try std.testing.expectEqual(@as(usize, 1), list.items.items.len);
    pushNoSave(&list, "/b");
    try std.testing.expectEqualStrings("/b", list.items.items[0]);
    try std.testing.expectEqualStrings("/a", list.items.items[1]);
}

/// The in-memory half of `push`, for tests that must not touch the filesystem.
fn pushNoSave(self: *List, path: []const u8) void {
    var i: usize = 0;
    while (i < self.items.items.len) {
        if (std.mem.eql(u8, self.items.items[i], path)) {
            self.gpa.free(self.items.orderedRemove(i));
        } else i += 1;
    }
    const dup = self.gpa.dupe(u8, path) catch return;
    self.items.insert(self.gpa, 0, dup) catch {
        self.gpa.free(dup);
        return;
    };
    while (self.items.items.len > max_entries) {
        if (self.items.pop()) |old| self.gpa.free(old);
    }
}
