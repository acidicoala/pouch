<!-- What belongs here: how to set up, build, and lint pouch, and how it is built inside — its architecture and the reasons for its design choices. Test commands and test findings go in testing.md. -->

# Developing pouch

## 📦 Using pouch from a project

Pouch gives a library that runs inside another process what it needs to observe and change that process: inline detours and vtable entry swaps on x86 and x64, dynamic-library introspection and load events, signature scanning, function-start lookup from unwind data, logging, and ZON configuration files. It supports Windows and Linux, in 32-bit and 64-bit builds.

Add pouch as a dependency pinned to a commit:

```sh
zig fetch --save=pouch "git+https://github.com/acidicoala/pouch.git#<commit>"
```

The repository is public, so the fetch needs no account, token, or special access.

Then import its module in `build.zig`. Pouch takes only a `target` option:

```zig
const pouch = b.dependency("pouch", .{ .target = target });
mod.addImport("pouch", pouch.module("pouch"));
```

In code, `@import("pouch")` gives the namespaces that [src/root.zig](../src/root.zig) re-exports, such as `hook`, `lib`, `lib_events`, `logger`, and `config`.

On Linux, build a library that loads into a game for the glibc ABI (`-linux-gnu`). A library linked against another C library records a dependency that a glibc process cannot resolve.

## ✔️ Requirements

- **Zig**, the version pinned through `minimum_zig_version` in [build.zig.zon](../build.zig.zon).
- **ZLS** (optional), only for the [zig-mcp](https://github.com/nzrsky/zig-mcp) Claude Code plugin, which uses ZLS.

## 🛠️ Setup

```sh
zig build setup-hooks   # once per clone: enable the pre-commit hook
zig build setup-wsl     # once on a Windows machine: let WSL run the Linux tests
zig fmt --check --exclude zig-pkg .       # check formatting
zig fmt --exclude zig-pkg .               # fix formatting
zig build lint          # run zlinter over src/
```

The pre-commit hook runs `zig fmt --check` and `zig build lint`. It does not run the test suite.

`zig build lint` runs zlinter, which checks the syntax tree and uses ZLS for semantic rules. Any finding fails the build, at `warning` severity as well as at `error` severity. A TODO comment fails it too: open work goes in the issue tracker. The rule set is in [build.zig](../build.zig).

Pouch has no executable. `zig build test` is the main entry point: see [testing.md](testing.md).

## 🧩 Architecture

Pouch builds on the Zig standard library and has exactly **one C dependency: Zydis**, the x86/x64 disassembler. Only the `disasm` module uses it: the build translates `src/disasm/zydis.h` into the `zydis_c` module with the official [translate-c](https://codeberg.org/ziglang/translate-c) package, because Zig 0.17 removed `@cImport` and deprecated the built-in translate-c build step. A consumer passes its optimize mode to pouch (`.optimize = optimize`), and the translated module uses it. pouch compiles Zydis with hidden visibility, so a consumer that is preloaded into a process does not export Zydis symbols.

**Windows bindings.** Pouch writes its own `extern` declarations in the modules of `win/`, and `win.zig` gathers them into one namespace. It does not use `std.os.windows`, because the standard library keeps only a small part of the Windows API. It does not use `@cImport(<windows.h>)` either, because that adds a second C dependency.

**Hooking.** A detour copies the first instructions of the target function into a trampoline and fixes the ones that depend on their address. The module header of [src/hook/detour.zig](../src/hook/detour.zig) lists the cases it handles and the one it does not.

**Library-load events on Linux.** Pouch watches library loads through detours on `dlopen` and `dlmopen`, because Linux has no load notification. A callback can call `dlopen` itself, so every dispatch path guards against re-entry.
