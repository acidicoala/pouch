const std = @import("std");
const builtin = @import("builtin");
const Translator = @import("translate_c").Translator;
// zlinter's own `build.zig` is importable by dependency name; it exposes the
// `builder`/`addRule`/`BuiltinLintRule` API the `lint` step below drives.
const zlinter = @import("zlinter");

// `pouch` is a library package. It exposes a single module rooted at
// `src/root.zig` for consumers to `@import("pouch")`, plus a `test` step.
// There is no executable artifact — `zig build test` is the primary entry point.
pub fn build(b: *std.Build) void {
    // Standard target options let the person running `zig build` choose the
    // target (used by the CI matrix via `-Dtarget=...`). The default is native, except
    // that a Linux host names the glibc ABI explicitly. A fully native target links the
    // host's own C runtime objects, and a recent system toolchain can emit sections that
    // Zig's linker rejects (GCC 16's `.sframe`); naming the ABI makes Zig link the glibc
    // it ships instead.
    const default_target: std.Target.Query =
        if (builtin.target.os.tag == .linux) .{ .abi = .gnu } else .{};
    const target = b.standardTargetOptions(.{ .default_target = default_target });
    // Used only for the translated Zydis API, whose module has a fixed mode: a consumer passes
    // its own mode (`.optimize = optimize`). pouch's other modules inherit the consumer's.
    const optimize = b.standardOptimizeOption(.{});

    // The public library module. Consumers import it as `@import("pouch")`.
    // Optimization is intentionally left unset so it follows the consumer's
    // own `-Doptimize` rather than being pinned here.
    const mod = b.addModule("pouch", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
    });

    // `disasm` is a standalone x86/x64 instruction decoder + relocation model. It
    // owns the project's single C dependency (Zydis), so it's its own module:
    // consumers can `@import("disasm")` it without pulling in the hook engine, and
    // the C API stays confined to one module (only `disasm` carries Zydis's
    // include paths + libc; `hook` just uses the Zig types it exposes).
    const disasm = b.addModule("disasm", .{
        .root_source_file = b.path("src/disasm/disasm.zig"),
        .target = target,
        // Zydis is a C library, so this module links libc.
        .link_libc = true,
    });
    linkZydis(b, disasm, target, optimize);
    mod.addImport("disasm", disasm);

    // `zig build test` runs the unit tests for the **selected** target only. CI's
    // matrix invokes this once per target, so each run stays single-target. A
    // separate module has its own test artifact — the `pouch` test runner does not
    // collect `disasm`'s `test` blocks across the module boundary, so wire it too.
    const mod_tests = b.addTest(.{ .root_module = mod });
    const disasm_tests = b.addTest(.{ .root_module = disasm });
    const test_step = b.step("test", "Run tests (the selected -Dtarget)");
    test_step.dependOn(addTestRun(b, mod_tests, target));
    test_step.dependOn(addTestRun(b, disasm_tests, target));

    // `zig build test-all` runs the unit tests for all four targets in one command,
    // by re-invoking the single-target `test` step once per target with `--summary
    // all` (the summary mode is a build-runner CLI flag, so it can't be set from
    // here — passing it to a child `zig build` is how `test-all` gets it). On a
    // Windows host the Linux targets run through WSL (see addTestRun); CI keeps
    // invoking `test` per target itself. Serialized so the four summaries print in
    // order; `setup-wsl` is the one-time prerequisite for the Linux targets.
    const test_all = b.step("test-all", "Run tests for all four targets (Linux via WSL on a Windows host)");
    var prev: ?*std.Build.Step = null;
    for (all_targets) |triple| {
        const sub = b.addSystemCommand(&.{
            b.graph.zig_exe, "build", "-j8", "test", b.fmt("-Dtarget={s}", .{triple}), "--summary", "all",
        });
        if (prev) |p| sub.step.dependOn(p);
        prev = &sub.step;
    }
    if (prev) |last| test_all.dependOn(last);

    // `zig build lint` runs zlinter (AST + ZLS semantic analysis) over the library
    // source. zlinter builds host-side tooling, so — like `zig fmt` — it's
    // target-independent: one step, not per-target, and it gets its own standalone
    // CI job mirroring `fmt`.
    //
    // Every built-in rule starts enabled; the switch below curates the set for this
    // codebase (rationale per prong). `=> {}` drops a rule; the tuned prongs keep a
    // rule but adjust it. A warning fails the step like an error does
    // (`--max-warnings 0`), so a new deprecated call or swallowed error stops CI.
    const lint = b.step("lint", "Lint src/ with zlinter (AST + ZLS semantic rules)");
    lint.dependOn(step: {
        var lb = zlinter.builder(b, .{});
        inline for (comptime std.enums.values(zlinter.BuiltinLintRule)) |rule| {
            switch (rule) {
                // ── Excluded ─────────────────────────────────────────────────
                // Win32 and C names stay verbatim for recognizability: SCREAMING_CASE
                // constants (MB_OK), extern structs and their fields
                // (MEMORY_BASIC_INFORMATION.BaseAddress), and TitleCase per-OS impl
                // structs (`const Windows = struct`). Tuning cannot save
                // `declaration_naming` either: it reads every function-pointer value
                // (`const target: TargetFn = ...`) as a type that must be TitleCase.
                .declaration_naming,
                .field_naming,
                // Enum/union order encodes Win32 numeric/semantic order (registry
                // hives, memory states), not alphabetical.
                .field_ordering,
                // Imports follow the conventional `std`-first order, not
                // alphabetical; rule is also "under development" upstream.
                .import_ordering,
                // Noisy on re-export barrels (root.zig, win.zig) and on small pub
                // fns whose name says it all; a comment there restates the code.
                .require_doc_comment,
                // Redundant with the existing `zig fmt --check` gate (fmt CI job +
                // pre-commit hook).
                .require_fmt,
                // "Under testing and development / may not work as expected" upstream.
                .require_errdefer_dealloc,
                => {},

                // ── Kept, but tuned ──────────────────────────────────────────
                // All args are snake_case here, including function-typed callback
                // params (`alloc_fn`, `virtual_alloc2`); relax just that sub-check
                // so the rule still guards real function/type names.
                .function_naming => lb.addRule(.{ .builtin = rule }, .{
                    .function_arg_that_is_fn = .{ .@"error" = .snake_case },
                }),
                // Open work lives in the issue tracker, and committed files never
                // reference it, so no TODO passes, with or without a link.
                .no_todo => lb.addRule(.{ .builtin = rule }, .{
                    .severity = .@"error",
                    .exclude_if_contains_issue_number = false,
                    .exclude_if_contains_url = false,
                }),

                // ── Everything else: enabled at its defaults ─────────────────
                else => lb.addRule(.{ .builtin = rule }, .{}),
            }
        }
        // Exclude the `disasm` module: it imports the translated Zydis API (`zydis_c`),
        // a build output that zlinter's ZLS pass cannot resolve. These C-interop files
        // are validated by `zig build test`, not the linter.
        lb.addPaths(.{
            .include_dirs = &.{b.path("src")},
            .exclude_dirs = &.{b.path("src/disasm")},
        });
        const run: *std.Build.Step.Run = @fieldParentPtr("step", lb.build());
        run.addArgs(&.{ "--max-warnings", "0" });
        break :step &run.step;
    });

    // `zig build setup-hooks` points git at the tracked .githooks directory so
    // the pre-commit formatter/test check runs locally. Acts as our "script"
    // equivalent — Zig has no package.json-style scripts section.
    const setup_hooks = b.step("setup-hooks", "Enable the git pre-commit hook (sets core.hooksPath)");
    const set_hooks_path = b.addSystemCommand(&.{ "git", "config", "core.hooksPath", ".githooks" });
    setup_hooks.dependOn(&set_hooks_path.step);

    // `zig build setup-wsl` (Windows only) enables the `metadata` automount so a
    // cross-built Linux test binary on `/mnt/*` can be made executable and run in
    // place — what lets the Linux targets of `test-all` actually execute via WSL.
    if (builtin.target.os.tag == .windows) addSetupWsl(b);
}

/// Every target the CI matrix covers, as `-Dtarget=` triples — driven by `test-all`.
const all_targets = [_][]const u8{
    "x86_64-windows",
    "x86-windows",
    "x86_64-linux-gnu",
    "x86-linux-gnu",
};

/// Wire the run of a test binary. On a Windows host targeting Linux, execute it
/// through WSL (so the Linux targets actually run locally, not just compile); otherwise
/// run it directly, skipping when the host can't execute the foreign binary.
fn addTestRun(
    b: *std.Build,
    tests: *std.Build.Step.Compile,
    target: std.Build.ResolvedTarget,
) *std.Build.Step {
    if (builtin.target.os.tag == .windows and target.result.os.tag == .linux) {
        // `findProgram` marks the configuration cache as invalid on every run, but only a
        // result known at configure time can choose between WSL and a skipped foreign run, so
        // the lazy variant cannot replace it. This runs only on a Windows host.
        if (b.findProgram(.{ .names = &.{"wsl"} })) |wsl| {
            // `bash -c <wsl_runner> wsl-run <elf>`: the artifact's Windows path
            // becomes $1 inside the wrapper.
            const run = b.addSystemCommand(&.{ wsl, "-e", "bash", "-c", wsl_runner, "wsl-run" });
            run.addArtifactArg(tests);
            return &run.step;
        } else {
            // No WSL: fall through to a normal (skipped) foreign run.
        }
    }
    const run = b.addRunArtifact(tests);
    // Foreign-OS binaries compile and type-check but their run is skipped instead of
    // failing (CI runs each target on a native host) — except a Windows target on a
    // non-Windows host, which executes under Wine (a binfmt handler locally, `-fwine`
    // in CI). There, tell the test it's under Wine so `isWine` can assert the positive
    // case, and silence Wine's stderr noise.
    run.skip_foreign_checks = true;
    if (builtin.target.os.tag != .windows and target.result.os.tag == .windows) {
        run.setEnvironmentVariable("POUCH_EXPECT_WINE", "1");
        run.setEnvironmentVariable("WINEDEBUG", "-all");
        // Wine's GL init makes Mesa probe the host GPU and log to stderr (which Zig
        // then surfaces as a misleading "failed command"); llvmpipe skips the probe.
        run.setEnvironmentVariable("LIBGL_ALWAYS_SOFTWARE", "1");
    }
    return &run.step;
}

/// Bash wrapper executed inside WSL. Converts the Windows artifact path to its
/// `/mnt/...` form, makes it executable (needs `[automount] options=metadata` —
/// `zig build setup-wsl`), and runs it. If the cache lives on a mount where the exec
/// bit can't be set, it falls back to a tmp copy. Exit 126 == "could not exec" (the
/// only code we retry); a real test failure (non-126) propagates as-is.
const wsl_runner =
    \\set -u
    \\elf=$(wslpath "$1"); shift
    \\chmod +x "$elf" 2>/dev/null || true
    \\"$elf" "$@" && exit 0 || rc=$?
    \\[ "$rc" = 126 ] || exit "$rc"
    \\t=$(mktemp) && cp "$elf" "$t" && chmod +x "$t" && { "$t" "$@"; rc=$?; }; rm -f "$t"; exit "$rc"
;

/// `zig build setup-wsl`: idempotently enable the `metadata` automount in
/// /etc/wsl.conf (as root, no sudo prompt), then restart WSL so it takes effect.
fn addSetupWsl(b: *std.Build) void {
    const step = b.step("setup-wsl", "Enable WSL metadata automount and install 32-bit glibc (so cross-built Linux tests can run)");
    const edit = b.addSystemCommand(&.{ "wsl", "-u", "root", "-e", "bash", "-c", wsl_conf_setup });
    const glibc32 = b.addSystemCommand(&.{ "wsl", "-u", "root", "-e", "bash", "-c", wsl_i386_setup });
    glibc32.step.dependOn(&edit.step);
    const restart = b.addSystemCommand(&.{ "wsl", "--shutdown" });
    restart.step.dependOn(&glibc32.step);
    step.dependOn(&restart.step);
}

const wsl_conf_setup =
    \\f=/etc/wsl.conf
    \\if grep -q 'metadata' "$f" 2>/dev/null; then echo "metadata automount already enabled"; exit 0; fi
    \\if grep -q '^\[automount\]' "$f" 2>/dev/null; then
    \\  sed -i '/^\[automount\]/a options = "metadata"' "$f"
    \\else
    \\  printf '\n[automount]\noptions = "metadata"\n' >> "$f"
    \\fi
    \\echo "enabled metadata automount in $f; WSL will restart"
;

/// The x86 Linux tests link the system glibc, which a 64-bit distribution does not ship for
/// i386 by default. Installs it on a Debian-based distribution; elsewhere it says what to do.
const wsl_i386_setup =
    \\if ! command -v dpkg >/dev/null; then echo "not Debian-based: install 32-bit glibc with the package manager"; exit 0; fi
    \\if dpkg -s libc6:i386 >/dev/null 2>&1; then echo "32-bit glibc already installed"; exit 0; fi
    \\dpkg --add-architecture i386 && apt-get update && apt-get install -y libc6:i386
;

// Compiles Zydis + zycore from source and wires their headers into the given module
// (the `disasm` module, the project's only user of the C API).
// Defining ZY*_STATIC_BUILD turns the libraries' export macros into no-ops, so no
// CMake-generated `*ExportConfig.h` headers are required. The instruction tables
// ship as committed `Generated/*.h`, so there is no code-generation step either.
fn linkZydis(b: *std.Build, mod: *std.Build.Module, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize) void {
    const zydis = b.dependency("zydis", .{});
    const zycore = b.dependency("zycore", .{});

    // The Zig view of the C API, translated from `src/disasm/zydis.h` by the official
    // `translate-c` package, which replaces the deprecated `std.Build.Step.TranslateC`.
    const translator: Translator = .init(b.dependency("translate_c", .{}), .{
        .c_source_file = b.path("src/disasm/zydis.h"),
        .target = target,
        .optimize = optimize,
    });
    translator.addIncludePath(zydis.path("include"));
    translator.addIncludePath(zycore.path("include"));
    mod.addImport("zydis_c", translator.mod);

    mod.addIncludePath(zydis.path("include"));
    mod.addIncludePath(zycore.path("include"));
    // The Zydis .c sources pull their generated tables via <Generated/*.inc>,
    // which live under src/, so that directory must be on the include path too.
    mod.addIncludePath(zydis.path("src"));

    // Hidden visibility keeps Zydis internal to whatever links pouch. Without it, every Zydis
    // function and table joins the consumer's dynamic symbol table; a preloaded consumer then
    // sits first in the process-wide symbol lookup and would take over those names from any
    // other library that ships its own Zydis.
    const flags: []const []const u8 = &.{ "-DZYDIS_STATIC_BUILD", "-DZYCORE_STATIC_BUILD", "-fvisibility=hidden" };
    mod.addCSourceFiles(.{ .root = zydis.path("src"), .files = &zydis_sources, .flags = flags });
    mod.addCSourceFiles(.{ .root = zycore.path("src"), .files = &zycore_sources, .flags = flags });
}

const zydis_sources = [_][]const u8{
    "Decoder.c",         "DecoderData.c",    "Disassembler.c", "Encoder.c",
    "EncoderData.c",     "Formatter.c",      "FormatterATT.c", "FormatterBase.c",
    "FormatterBuffer.c", "FormatterIntel.c", "MetaInfo.c",     "Mnemonic.c",
    "Register.c",        "Segment.c",        "SharedData.c",   "String.c",
    "Utils.c",           "Zydis.c",
};

const zycore_sources = [_][]const u8{
    "Allocator.c",  "ArgParse.c",    "Bitset.c",              "Format.c",
    "List.c",       "String.c",      "Vector.c",              "Zycore.c",
    "API/Memory.c", "API/Process.c", "API/Synchronization.c", "API/Terminal.c",
    "API/Thread.c",
};
