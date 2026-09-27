# cheatstudio tool catalog

All 42 tools. Every tool returns `{"success": bool, ...}` and, on failure,
an `error` plus a `corrective_action` naming the fix. Addresses are
`0x...` | `module+offset` | gdb expression unless stated otherwise.
Types everywhere: `int8..int64`, `uint8..uint64`, `float`, `double`,
`string`, `bytes` (hex string or list of ints).

Guards (see `docs/pince_functionality_map.md`): **—** no target needed,
**A** attached target required, **S** target must be stopped.

## Environment & state (2)

| Tool | Guard | Purpose |
|---|---|---|
| `check_environment()` | — | PINCE discovery, libpince import, gdb (embedded-python match), libmemscan + undo cache, ptrace privileges. Every check gets ok/warn/error + actionable detail. |
| `get_server_state()` | — | One-call dashboard: target pid/name, state machine position, scan session stats, freeze stats, last table file. Never bootstraps libpince. |

Resources (`state://current`, `table://current`, `env://status`) expose the
same three views as JSON without tool-call ceremony; `env://status` is
cached 60 s.

## Process (6)

| Tool | Guard | Purpose |
|---|---|---|
| `list_processes(filter, limit≤500)` | — | pid, user, name from /proc; filter substring |
| `attach(pid_or_name, force=False)` | — | Exact PID wins when the needle is a digit; name matches disambiguate via `candidates` in the error. TracerPid-verified (kernel denial ⇒ polluted session is detached+reset). |
| `create_process(path, args)` | — | Spawn under gdb — the non-root path |
| `detach()` | A | Fires the process-change reset (scan session, freezes cleared) |
| `toggle_attach()` | A | Phase-out: gdb detaches, session survives; call again to re-attach |
| `run_control(action)` | S/R | `pause` / `resume` / `step_into` / `step_over` / `step_out`; steps need STOPPED |

## Memory (4)

| Tool | Guard | Purpose |
|---|---|---|
| `read_memory(addr, type="int32", count=1)` | A | count>1 reads a numeric array; string/bytes use count as length |
| `write_memory(addr, type, value)` | A | Encoded via libpince ValueTypes; every write is read-back-verified ("did not stick" errors) |
| `read_pointer_chain(base, offsets[])` | A | CE semantics: last offset added, not dereferenced. Reports each hop, the final address, the 8-byte value there, and exactly where a NULL broke the chain |
| `hex_dump(addr, length≤8192)` | A | Classic 16-byte rows + raw hex |

## Modules & symbols (3)

| Tool | Guard | Purpose |
|---|---|---|
| `list_modules()` | A | name → base (computed as first-region start − file offset), sorted |
| `get_region_info(addr)` | A | start/end/perms/file/index of the region containing addr |
| `resolve_expression(expr)` | A | symbol ↔ address via gdb; works on RUNNING (temporary interruption) |

## Scanner (8) — libmemscan-backed, asynchronous

| Tool | Guard | Purpose |
|---|---|---|
| `scan_new(type="int32", scan_type="exact", value, value2, alignment=4, wait_timeout=2.0)` | A | First scan. scan_type: exact/not_equal/greater/less/between (value+value2)/changed/unchanged/increased/decreased/increased_by/decreased_by/`unknown` (snapshot, no value; `type="unknown"` is an alias). Returns `completed` with match_count or `scanning` → poll |
| `scan_next(scan_type, value, value2, wait_timeout)` | A+session | Refine the previous results; `unknown` invalid here |
| `get_scan_progress()` | A | status idle/scanning/completed/error + progress 0..1 + count. Never blocks |
| `stop_scan()` | A | Sets libmemscan's stop flag; partial results stay usable |
| `get_scan_results(offset=0, limit=100, cap 1000)` | A+ready | Paginated `[{address, value, index}]` |
| `scan_undo()` | A+ready | Step back one refinement |
| `scan_reset()` | A | Drop the session |
| `aob_scan(pattern, writable?, executable?, limit≤10000)` | A | `"48 8b 05 ?? ?? ?? ??"` — `?`/`??` wildcards |

## Freeze (5) — 100 ms worker, PINCE FREEZE_TYPE semantics

| Tool | Guard | Purpose |
|---|---|---|
| `freeze_add(addr, type, value, description="", freeze_type="default", enable=True)` | A | Address resolved once; worker re-applies every 100 ms. `allow_increase` = may grow never shrink; `allow_decrease` = mirror; numeric types only for the allow-* modes |
| `freeze_remove(id)` | — | |
| `freeze_list()` | — | id, address, expression, type, value, mode, enabled, last_error |
| `freeze_set_value(id, value)` | — | Applied within 100 ms |
| `freeze_toggle(id, enabled=None)` | — | None flips |

The registry (and the worker) is cleared automatically when the target
changes or detaches.

## Table (5) — the table IS the freeze registry

| Tool | Guard | Purpose |
|---|---|---|
| `table_save(path)` | — | Extension picks the format: `.ct` → Cheat Engine XML, `.pct` → PINCE JSON, else lossless native JSON |
| `table_load(path)` | — | Autodetects all three; offline-capable: addresses re-resolve with a session, entries without a value adopt current memory (CE-style) or come in disabled with warnings |
| `table_import_ce(path)` | — | Explicit CE .CT (offsets un-reversed, hex normalized, groups flattened) |
| `table_import_pince(path)` | — | Explicit PINCE .pct (address_tree, serialized ValueTypes) |
| `table_clear()` | — | Drop every entry |

## Trainer (1)

| Tool | Guard | Purpose |
|---|---|---|
| `bake_trainer(output_path, process_name=None)` | — | Compiles the table into a standalone C binary (needs gcc). TUI with hotkeys 1..9, `--check`, `--hold N`, `--version`; source kept at `<output>.c`. module+offset addresses survive ASLR; absolute/heap entries get a warning, string/bytes are skipped |

`process_name` defaults to the attached target's name; without a session it
is mandatory.

## Debug (8) — gdb-backed; registers/stack need STOPPED

| Tool | Guard | Purpose |
|---|---|---|
| `get_registers(include_float=False)` | S | General + flags (+ segment) registers; `include_float` adds xmm. Returns `rip`/`rsp` top-level |
| `get_stack_trace(max_frames=20, cap 50)` | S | Frames parsed from libpince's backtrace: return address, symbol, frame location |
| `add_breakpoint(expr, type="hardware")` | A | Works on RUNNING (temporary interruption). libpince falls back to software when the 4 hw slots are busy; the response reports what gdb actually set |
| `add_watchpoint(expr, length=4, mode="write")` | A | mode write/read/both (access). Ranges over 8 bytes split into hardware-slot chains (`chained_ids`). The target STOPS at the next matching access |
| `list_breakpoints()` | A | id, gdb type (hardware flag), enabled, address, size, on-hit action, hit count, condition |
| `modify_breakpoint(id, action, condition="")` | A | action enable/disable/condition (full gdb conditions: `"$rax>0 && $rbp<0"`) |
| `delete_breakpoint(id)` | A | Chained watchpoint slots die together |
| `find_what_accesses(addr, mode="write", duration=3.0, length=4)` | A | CE "find out what accesses this": FIND_CODE watchpoint → target runs for `duration` (0.1..30 s) → per-PC hit counts with registers + disassembly, watchpoints removed, target state restored. Works from RUNNING and STOPPED alike |
