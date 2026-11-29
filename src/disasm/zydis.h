// The Zydis API as `disasm` sees it, translated to Zig by the build (`zydis_c` module).

// Must match the -DZY*_STATIC_BUILD flags in build.zig so the export macros resolve to
// no-ops (otherwise the headers expect a shared-library build).
#define ZYDIS_STATIC_BUILD 1
#define ZYCORE_STATIC_BUILD 1

// 32-bit mingw <malloc.h> (pulled in transitively via <stdlib.h>) references
// _ALLOCA_S_MARKER_SIZE, which translate-c can't see defined for x86-windows. Provide it
// before any include (the CRT's alloca marker size; only `_malloca`, which disasm never
// calls, depends on it).
#define _ALLOCA_S_MARKER_SIZE 16

// Zycore's `ZYAN_STATIC_ASSERT(ZYAN_BITS_TO_REPRESENT(...))` trips a translate-c overflow.
// Include Zycore/Defines.h first, which locks its include guard, then make the assert
// expand to nothing wherever Zydis.h uses it. These are C compile-time checks.
#include <Zycore/Defines.h>
#undef ZYAN_STATIC_ASSERT
#define ZYAN_STATIC_ASSERT(x)
#include <Zydis/Zydis.h>
