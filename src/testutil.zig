//! Test-only helpers shared across modules.

const std = @import("std");

/// Redirect this process's stderr (fd 2) to an in-memory file so a test can observe
/// exactly what was written there, restoring fd 2 on `deinit`. Linux-only — callers must
/// gate on `builtin.target.os.tag == .linux` (the `std.os.linux` syscalls below don't exist
/// elsewhere). `init` returns null if any setup syscall fails (the test should then
/// `return error.SkipZigTest`).
pub const StderrCapture = struct {
    const l = std.os.linux;

    memfd: i32,
    saved: i32,

    pub fn init(name: [*:0]const u8) ?StderrCapture {
        const memfd_rc = l.memfd_create(name, 0);
        if (@as(isize, @bitCast(memfd_rc)) < 0) return null;
        const memfd: i32 = @intCast(memfd_rc);

        const saved_rc = l.dup(2);
        if (@as(isize, @bitCast(saved_rc)) < 0) {
            _ = l.close(memfd);
            return null;
        }
        const saved: i32 = @intCast(saved_rc);

        if (@as(isize, @bitCast(l.dup2(memfd, 2))) < 0) {
            _ = l.close(saved);
            _ = l.close(memfd);
            return null;
        }
        return .{ .memfd = memfd, .saved = saved };
    }

    pub fn deinit(self: *StderrCapture) void {
        _ = l.dup2(self.saved, 2);
        _ = l.close(self.saved);
        _ = l.close(self.memfd);
    }

    /// Bytes captured so far. Reads positionally at offset 0 (`pread`, no `lseek` — its
    /// 32-bit arm is broken), so it always reads from the start.
    pub fn read(self: *StderrCapture, buf: []u8) usize {
        return l.pread(self.memfd, buf.ptr, buf.len, 0);
    }
};
