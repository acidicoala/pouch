# trace_viewer

A native desktop viewer for the `.ptrc` analysis trace that `pouch.trace` writes. It lives in pouch because the `.ptrc` format and the disassembler it uses (`pouch.disasm`) are both pouch's. It renders each recorded scope's walk as a collapsible, filterable tree and disassembles every visited address inline, so you can read the instruction-level walk without a browser, without `objdump`, and without a disassembly sidecar.

## What it is built on

- **nanoui** draws the window and the widgets through its native-UI path (`ui.*`); no webview. The tree is a virtualized `ui.list`, so a trace with tens of thousands of nodes stays responsive.
- **`pouch.disasm`** — the same Zydis-backed decoder the producer uses — disassembles each address, in Intel syntax. The viewer reads the module file the trace names and maps each trace address to its bytes itself (ELF program headers, or PE sections).

The tool builds apart from the pouch library, so nanoui (and the system GTK/OpenGL it pulls in) never enters pouch's own dependency graph — pouch the library keeps its single C dependency, Zydis.

## Build and run

Build the executable:

```sh
zig build
```

Run it. With no argument it reopens the most recent trace; the rest of the recent list is offered in the empty state:

```sh
zig build run
```

Or open a specific trace by passing its path to the binary:

```sh
./zig-out/bin/trace_viewer /path/to/capture.ptrc
```

The **Open…** button in the header picks a `.ptrc` from a file dialog at any time. Each opened trace is remembered in a small recent list under the user's state directory (for example `$XDG_STATE_HOME/pouch-trace-viewer/recent.txt`, or `$HOME/.local/state/...`).

## Produce a trace

Any build that embeds `pouch.trace` and enables it (the producer's `-Dtrace` build option) writes a `.ptrc` capture while it runs. Point the viewer at that file. The format records the producer's walk through a disassembled function; the viewer only reads it.

A "node" in the trace is a **basic block** — a straight run of instructions the producer stepped through, ending in a branch (`fork` = conditional with a taken and a fallthrough target, `jump` = unconditional, `brk` = a dead end such as a `ret`). The producer walks these blocks to learn which name each code path maps to; `candidate` marks where it guesses a name, `resolve` where it pins that name to an ordinal.

## What it shows

Two views, switched by the **List / Graph** toggle:

- **List view.** The tree: one top row per scope, with its resolved count and block count. Click a scope to expand it. Each block row shows its address, the disassembled first instruction (aligned columns, syntax-highlighted), and a candidate (amber) or resolve (green, with the ordinal) badge in its own column. A search box matches function names; "only candidates/resolves" and "show visits" refine the rows.
- **Graph view.** The scope's control-flow graph: each node is a box, each branch an arrow (gray = fallthrough, blue = taken, purple = jump). A straight fallthrough run is **collapsed** into one node (shown as "0xADDR · N blocks"), so a long dispatch spine becomes a single box with the method branches hanging off it. The view also defaults to a **focused** skeleton — only the paths from the entry to a candidate/resolve. Together these turn a several-thousand-block scope into a few dozen to a few hundred nodes. Pick the scope from the chips; click a node to inspect its block in the detail panel; turn "focus" off for the full graph (capped for very large scopes).
- **Right — the detail panel.** The module path and format, and, for the selected block, its address, the full disassembly of its instructions, and every event recorded against it with a plain-language gloss, its attributes, and the disassembly of any address the event carries. A legend explains the event kinds before a block is picked.

## Disassembly needs the module file

The trace records the module path as seen on the machine that captured it. The viewer disassembles only when that file is present and readable at that path. When it is absent, the detail panel says so and the tree still renders every address, badge, and event — just without the instruction text.

## Assumptions and open questions (first cut)

- **A wide scope stays wide.** Focus + collapse cut most scopes to a few dozen to a couple hundred nodes, but a dispatch function that fans out to hundreds of resolved methods produces a focused graph of several hundred nodes that is wide. It still renders, just with a lot of horizontal scroll. The graph is not virtualized, so a large node count draws every node each frame.
- **Clicking a collapsed run selects its head block.** The detail panel shows one block, so for a collapsed fallthrough run it shows the run's first block, not the whole run.
- Block events show in the detail panel, not inline under the block row.
- PE module mapping is written but untested — the only sample is a Linux ELF capture. A Windows capture that stored absolute addresses (virtual addresses rather than RVAs) may need the image base subtracted; the ELF path is the exercised one.
- There is no way yet to point the viewer at a module file other than the one the trace names (for a capture moved between machines).
