//! Stream `/proc/self/maps` as `{start, end, prot}` entries (Linux only). The kernel
//! lists mappings in ascending address order. Buffers the file in chunks and
//! reassembles one line at a time, so a path tail longer than `line_cap` is harmlessly
//! truncated — only the `address perms` prefix is parsed.

const std = @import("std");
const linux = std.os.linux;

pub const Entry = struct { start: usize, end: usize, prot: linux.PROT };

/// A streaming reader over `/proc/self/maps`: `open`, pull `next()` until null, `close`.
pub const Iterator = struct {
    const chunk = 8192;
    const line_cap = 256; // address+perms prefix fits; a long path tail is ignored

    fd: i32,
    buf: [chunk]u8 = undefined,
    buf_len: usize = 0,
    buf_pos: usize = 0,
    line: [line_cap]u8 = undefined,
    line_len: usize = 0,

    /// Open the file, or null if it can't be opened.
    pub fn open() ?Iterator {
        const fd = std.posix.openatZ(std.posix.AT.FDCWD, "/proc/self/maps", .{ .ACCMODE = .RDONLY }, 0) catch return null;
        return .{ .fd = fd };
    }

    pub fn close(self: *Iterator) void {
        _ = linux.close(self.fd);
    }

    /// The next mapping, or null at EOF (or on a read error). Unparseable lines are skipped.
    pub fn next(self: *Iterator) ?Entry {
        while (true) {
            if (self.buf_pos == self.buf_len) {
                self.buf_len = std.posix.read(self.fd, &self.buf) catch return null;
                self.buf_pos = 0;
                if (self.buf_len == 0) return null; // EOF — every maps line ends in '\n'
            }
            const c = self.buf[self.buf_pos];
            self.buf_pos += 1;
            if (c != '\n') {
                if (self.line_len < self.line.len) {
                    self.line[self.line_len] = c;
                    self.line_len += 1;
                }
                continue;
            }
            const line = self.line[0..self.line_len];
            self.line_len = 0;
            if (parse(line)) |entry| return entry;
        }
    }
};

/// Parse the `start-end perms` prefix of a maps line (perms is `rwxp`, each slot a
/// letter when set or `-` when clear).
fn parse(line: []const u8) ?Entry {
    const dash = std.mem.findScalar(u8, line, '-') orelse return null;
    const space = std.mem.findScalarPos(u8, line, dash + 1, ' ') orelse return null;
    const perms = line[space + 1 ..];
    if (perms.len < 3) return null;
    return .{
        .start = std.fmt.parseInt(usize, line[0..dash], 16) catch return null,
        .end = std.fmt.parseInt(usize, line[dash + 1 .. space], 16) catch return null,
        .prot = .{ .READ = perms[0] == 'r', .WRITE = perms[1] == 'w', .EXEC = perms[2] == 'x' },
    };
}

// ─── tests ──────────────────────────────────────────────────────────────────

test "parse: a normal r-xp line yields the address range and READ|EXEC" {
    // 32-bit-wide addresses so the literals fit `usize` on both 32- and 64-bit targets.
    const e = parse("7f001000-7f002000 r-xp 00000000 08:01 1234 /lib/x.so") orelse
        return error.TestExpectedParse;
    try std.testing.expectEqual(@as(usize, 0x7f001000), e.start);
    try std.testing.expectEqual(@as(usize, 0x7f002000), e.end);
    try std.testing.expect(e.prot.READ and e.prot.EXEC and !e.prot.WRITE);
}

test "parse: each perms column decodes independently" {
    const rw = parse("1000-2000 rw-p 0 0:0 0") orelse return error.TestExpectedParse;
    try std.testing.expect(rw.prot.READ and rw.prot.WRITE and !rw.prot.EXEC);
    const none = parse("1000-2000 ---p 0 0:0 0") orelse return error.TestExpectedParse;
    try std.testing.expect(!none.prot.READ and !none.prot.WRITE and !none.prot.EXEC);
}

test "parse: malformed lines are rejected, not mis-decoded" {
    try std.testing.expectEqual(@as(?Entry, null), parse("")); // empty
    try std.testing.expectEqual(@as(?Entry, null), parse("1000 r-xp")); // no '-' between start/end
    try std.testing.expectEqual(@as(?Entry, null), parse("1000-2000 rw")); // perms shorter than 3
    try std.testing.expectEqual(@as(?Entry, null), parse("zzzz-2000 r-xp 0 0:0 0")); // non-hex start
    try std.testing.expectEqual(@as(?Entry, null), parse("1000-zzzz r-xp 0 0:0 0")); // non-hex end
}

test "Iterator: /proc/self/maps is ascending, non-overlapping, and readable somewhere" {
    var it = Iterator.open() orelse return error.TestExpectedOpen;
    defer it.close();
    var count: usize = 0;
    var prev_end: usize = 0;
    var any_readable = false;
    while (it.next()) |e| {
        try std.testing.expect(e.end > e.start); // non-empty range
        try std.testing.expect(e.start >= prev_end); // kernel order: ascending, disjoint
        prev_end = e.end;
        if (e.prot.READ) any_readable = true;
        count += 1;
    }
    try std.testing.expect(count > 0);
    try std.testing.expect(any_readable);
}

/// An `Iterator` reading from a pipe seeded with `bytes` (whole payload written, write end
/// then closed so the reader hits EOF), so reassembly and mid-line refills can be exercised
/// on synthetic input. `bytes` must stay under the pipe capacity since nothing drains it yet.
fn iteratorOverBytes(bytes: []const u8) !Iterator {
    var fds: [2]i32 = undefined;
    if (linux.pipe(&fds) != 0) return error.TestSetupFailed;
    errdefer _ = linux.close(fds[0]);
    var off: usize = 0;
    while (off < bytes.len) {
        const n = linux.write(fds[1], bytes.ptr + off, bytes.len - off);
        if (n == 0 or n > bytes.len - off) { // 0, or an errno encoded as a huge usize
            _ = linux.close(fds[1]);
            return error.TestSetupFailed;
        }
        off += n;
    }
    _ = linux.close(fds[1]);
    return .{ .fd = fds[0] };
}

test "Iterator: reassembles a line across a chunk boundary and tolerates an over-long line" {
    const gpa = std.testing.allocator;
    var content: std.ArrayList(u8) = .empty;
    defer content.deinit(gpa);

    // Filler whose length does not divide `chunk`, so once total length passes the chunk
    // size some line is guaranteed to straddle a refill boundary (exercising reassembly).
    const filler = "00000000abcde000-00000000abcdf000 r--p 00000000 00:00 0\n";
    var written: usize = 0;
    while (content.items.len < Iterator.chunk + 2 * filler.len) {
        try content.appendSlice(gpa, filler);
        written += 1;
    }
    // A line whose path tail far exceeds `line_cap`: the leading `start-end perms` prefix
    // must still parse even though the accumulator drops the overflow.
    try content.appendSlice(gpa, "00000000cafe0000-00000000cafe1000 r-xp 00000000 08:01 7 /");
    try content.appendSlice(gpa, &@as([Iterator.line_cap * 2]u8, @splat('a')));
    try content.appendSlice(gpa, "\n");

    var it = try iteratorOverBytes(content.items);
    defer it.close();
    var count: usize = 0;
    var saw_cafe = false;
    while (it.next()) |e| {
        count += 1;
        if (e.start == 0x00000000cafe0000) {
            saw_cafe = true;
            try std.testing.expectEqual(@as(usize, 0x00000000cafe1000), e.end);
            try std.testing.expect(e.prot.READ and e.prot.EXEC and !e.prot.WRITE);
        }
    }
    try std.testing.expectEqual(written + 1, count); // every line surfaced despite the refill
    try std.testing.expect(saw_cafe); // truncated-path line parsed from its prefix
}
