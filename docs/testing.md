<!-- What belongs here: how pouch is tested — the commands, the target matrix, CI, how tests are wired into the build, and the gaps the tests do not cover. Build setup and architecture go in developing.md. -->

# Testing pouch

Pouch's reason to exist is that everything is thoroughly unit tested. Every change comes with tests.

## 🧪 Commands

```sh
zig build test                             # host target (glibc on a Linux host)
zig build test -Dtarget=x86_64-linux-gnu   # x64 Linux
zig build test -Dtarget=x86-linux-gnu      # x86 Linux, on a host with 32-bit glibc
zig build test -Dtarget=x86_64-windows     # x64 Windows
zig build test -Dtarget=x86-windows        # x86 Windows
zig build test-all                         # the four CI targets, in one command
```

`test-all` runs `{x86_64,x86}-{windows,linux-gnu}`. On a Windows host it runs the Linux targets through WSL, so run `zig build setup-wsl` once first. That step also installs 32-bit glibc in a Debian-based WSL distribution.

The Linux tests use glibc, the C library of desktop distributions and of the games that pouch's consumers load into. With glibc, the `dlopen` and `dlmopen` tests load a real library through the detour.

## 🔌 Test wiring

[build.zig](../build.zig) builds one test executable from the `pouch` module, which starts at [src/root.zig](../src/root.zig). A `test` block runs only if its file is in that module's import graph. So when you add a source file, import it from real code or with `test { _ = @import("new_file.zig"); }` in `root.zig`. If you do not, the file compiles, but its tests never run, and nothing reports it.

`disasm` is a separate module because it owns the Zydis `@cImport`. Its tests run from their own test artifact.

## 🤖 CI

[.github/workflows/ci.yml](../.github/workflows/ci.yml) runs on each push and on each pull request to `master`:

- a `fmt` job: `zig fmt --check` and `zig build lint`
- a four-target test matrix, one job per target: `x86_64-linux-gnu`, `x86-linux-gnu`, `x86_64-windows`, `x86-windows`, each on a native host. The x86 Linux job installs `libc6:i386` first.
- the `x86_64-windows` tests under Wine on Linux, because the native jobs never reach the code paths for Wine

## ⚠️ 32-bit code paths

32-bit glibc's `dlopen` and `dlmopen`, and Steam's 32-bit `CreateInterface`, start with a `call` to a "get PC" thunk. A detour that copied that `call` unchanged crashed every 32-bit glibc process. The default test target is 64-bit, so after a change to hooking or to library-load events, also run `zig build test -Dtarget=x86-linux-gnu`. The `dlopen` and `dlmopen` tests in `lib_events` crash on 32-bit glibc when the thunk handling breaks.
