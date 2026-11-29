//! Signature (pattern) scanning: find a byte sequence in a memory region, with
//! `??` wildcards. Pure byte work — no platform
//! code, so it behaves identically on every target.

const std = @import("std");

/// Maximum number of bytes in a pattern.
pub const max_pattern_len = 256;

pub const Error = error{ InvalidPattern, PatternTooLong };

/// Find the first offset in `haystack` matching `pattern`, or null. `pattern` is
/// hex bytes (optionally space-separated) where `??` is a wildcard, e.g.
/// `"48 8B ?? 89"` or `"488B??89"`.
pub fn find(haystack: []const u8, pattern: []const u8) Error!?usize {
    var bytes: [max_pattern_len]?u8 = undefined;
    const n = try parse(pattern, &bytes);
    if (n == 0 or haystack.len < n) return null;

    const last = haystack.len - n;
    var i: usize = 0;
    while (i <= last) : (i += 1) {
        // When the first pattern byte is concrete, jump straight to its next
        // occurrence (vectorized) instead of stepping through non-matching bytes.
        if (bytes[0]) |first| {
            i = std.mem.findScalarPos(u8, haystack[0 .. last + 1], i, first) orelse return null;
        }
        if (matches(haystack[i..][0..n], bytes[0..n])) return i;
    }
    return null;
}

fn matches(window: []const u8, pat: []const ?u8) bool {
    for (window, pat) |b, p| {
        if (p) |want| {
            if (b != want) return false;
        }
    }
    return true;
}

/// Parse `pattern` into `out` (null = wildcard); returns the byte count.
fn parse(pattern: []const u8, out: *[max_pattern_len]?u8) Error!usize {
    var n: usize = 0;
    var i: usize = 0;
    while (i < pattern.len) {
        // Skip whitespace between tokens.
        if (std.ascii.isWhitespace(pattern[i])) {
            i += 1;
            continue;
        }
        if (i + 1 >= pattern.len) return error.InvalidPattern; // dangling nibble
        if (n >= max_pattern_len) return error.PatternTooLong;

        const a = pattern[i];
        const b = pattern[i + 1];
        if (a == '?' and b == '?') {
            out[n] = null;
        } else {
            const hi = std.fmt.charToDigit(a, 16) catch return error.InvalidPattern;
            const lo = std.fmt.charToDigit(b, 16) catch return error.InvalidPattern;
            out[n] = hi * 16 + lo;
        }
        n += 1;
        i += 2;
    }
    return n;
}

test "find: exact, wildcard, contiguous, and position" {
    const hay = [_]u8{ 0x00, 0x48, 0x8B, 0xEC, 0x89, 0xC3, 0xFF };
    try std.testing.expectEqual(@as(?usize, 1), try find(&hay, "48 8B EC"));
    try std.testing.expectEqual(@as(?usize, 1), try find(&hay, "48 ?? EC")); // wildcard
    try std.testing.expectEqual(@as(?usize, 1), try find(&hay, "488B??89")); // contiguous + wildcard
    try std.testing.expectEqual(@as(?usize, 0), try find(&hay, "00")); // at start
    try std.testing.expectEqual(@as(?usize, 6), try find(&hay, "FF")); // at end
    try std.testing.expectEqual(@as(?usize, null), try find(&hay, "48 8B FF")); // no match
}

test "find: pattern longer than haystack is null" {
    const hay = [_]u8{ 0x01, 0x02 };
    try std.testing.expectEqual(@as(?usize, null), try find(&hay, "01 02 03"));
}

test "find: malformed patterns error" {
    const hay = [_]u8{0x00};
    try std.testing.expectError(error.InvalidPattern, find(&hay, "4")); // odd nibble count
    try std.testing.expectError(error.InvalidPattern, find(&hay, "GG")); // non-hex
}
