# PINCE functionality map — the availability tree behind cheatstudio

This document is the contract between libpince's runtime state and every
cheatstudio tool. It was verified against the PINCE 0.10.2 sources
(`libpince/debugcore.py`, `libpince/typedefs.py`, `libpince/scancore.py`) and
mirrors how the PINCE GUI enables and disables its own widgets.

The implementation lives in `cheatstudio.state` (`StateTracker` /
`StateSnapshot`) and `cheatstudio.errors` (`require_attached`,
`require_stopped`, `require_running`).

## 1. States

libpince exposes its state through module globals; cheatstudio maps them onto
five logical states:

| State | libpince source | Meaning |
|---|---|---|
| `NO_TARGET` | `currentpid == -1` | Nothing attached; memory/scan/debug tools are all closed |
| `RUNNING` | `inferior_status == INFERIOR_STATUS.RUNNING` (1) | Target executes freely; memory I/O and scans still work (no gdb involved) |
| `STOPPED` | `inferior_status == INFERIOR_STATUS.STOPPED` (2) | gdb has the target (manual pause, breakpoint hit, temporary interruption) |
| `PHASED_OUT` | client-side flag (libpince has none) | `toggle_attach` detached gdb but the session is kept; the target runs free, memory I/O still works |
| `DRIVING` | `driving_inferior == True` | libpince is mid-operation (trace, injection, temporary interruption); run-control is blocked |

Unknown `inferior_status` values (libpince uses `-1` before the first
observer event) map conservatively to `RUNNING` — the strictest useful
assumption for run-control guards.

```
                     attach(pid) / create_process(path)
      NO_TARGET ───────────────────────────────────────► STOPPED (first stop)
          ▲                                               │  │
          │ detach()                                      │  │ continue_inferior()
          │                                               │  ▼
          │            toggle_attach()                 RUNNING ◄─┐
          │    STOPPED/RUNNING ───────────► PHASED_OUT │         │ pause/interrupt/
          │         (session kept)        (target free)│─────────┘ breakpoint hit
          │                    │ toggle_attach()       │
          │                    └──────────────────────►│ temporary interruption
          └────────────────────────────────────────────┘  (DRIVING while inside;
                                       re-attach           STOPPED from outside)
```

Precedence in `StateTracker.snapshot()` (highest first): `NO_TARGET` →
`PHASED_OUT` → `DRIVING` → `STOPPED` → `RUNNING`. A stale phase-out flag
self-heals: once `currentpid` returns to `-1` the flag is dropped.

## 2. Scan session lifecycle

`libmemscan` (the Zig scanmem rewrite behind `scancore.memscan`) adds a
second, independent lifecycle on top of the target state:

```
IDLE ──scan_new──► SCANNING ──done──► READY ──scan_next──► SCANNING ...
  ▲                   │ stop_scan             │
  └───── scan_reset / reset hook ◄─────────────┘
```

- `SCANNING` refuses `scan_next`, `scan_undo`, `scan_reset` and results reads
  (corrective action: poll `get_scan_progress` or `stop_scan`).
- `get_scan_progress` and `stop_scan` are the only calls allowed while
  `SCANNING`; both use thread-safe libmemscan C-API members, which is why the
  scan worker runs **without** `ENGINE_LOCK` (see `tools/scanner.py`).
- A target change (`reset_for_process_change`) aborts the worker, resets
  memscan and drops the stale attachment.

## 3. Tool availability matrix

Guards per tool: **A** = attached (any of RUNNING/STOPPED/PHASED_OUT/DRIVING
unless noted), **S** = requires STOPPED, **R** = requires not-DRIVING,
**—** = no target needed.

| # | Tool | Guard | Notes |
|---|---|---|---|
| 1 | `check_environment` | — | Never bootstraps libpince *in this tool*; probes gdb separately |
| 2 | `get_server_state` | — | Never bootstraps; answers with what exists |
| 3 | `list_processes` | — | /proc listing via libpince utils |
| 4 | `attach` | — | Verified against kernel TracerPid (false SUCCESSFUL protection) |
| 5 | `create_process` | — | Spawns target under gdb; works without root |
| 6 | `detach` | A | Fires the process-change reset hook |
| 7 | `toggle_attach` | A | Enters/leaves PHASED_OUT (it is also the cure for PHASED_OUT) |
| 8 | `run_control` | R | pause/resume need the matching state; steps need STOPPED |
| 9 | `read_memory` | A | Works on RUNNING (direct `/proc/pid/mem`) |
| 10 | `write_memory` | A | Write + read-back verification |
| 11 | `read_pointer_chain` | A | libpince chain walk (needs gdb only for symbol bases) |
| 12 | `hex_dump` | A | |
| 13 | `list_modules` | A | Pure `/proc/pid/maps` |
| 14 | `get_region_info` | A | |
| 15 | `resolve_expression` | A | gdb expression → temporary interruption if RUNNING |
| 16 | `scan_new` | A | Boots the scan session; attach-if-needed for libmemscan |
| 17 | `scan_next` | A + session | Refuses with no session or while SCANNING |
| 18 | `get_scan_progress` | A | Never blocks |
| 19 | `stop_scan` | A | Never blocks |
| 20 | `get_scan_results` | A + READY | Paginated, capped at 1000 |
| 21 | `scan_undo` | A + READY | |
| 22 | `scan_reset` | A + not SCANNING | |
| 23 | `aob_scan` | A | Pattern scan over /proc/pid/mem |
| 24 | `freeze_add` | A | Resolves address once; worker does the rest |
| 25 | `freeze_remove` | — | Registry-only |
| 26 | `freeze_list` | — | Registry-only |
| 27 | `freeze_set_value` | — | Registry-only |
| 28 | `freeze_toggle` | — | Registry-only |
| 29 | `table_save` | — | Persist the registry (extension picks the format) |
| 30 | `table_load` | — | Offline-capable; resolves + value-adopts with a session |
| 31 | `table_import_ce` | — | Explicit CE .CT import |
| 32 | `table_import_pince` | — | Explicit PINCE .pct import |
| 33 | `table_clear` | — | Registry-only |
| 34 | `bake_trainer` | — | Uses the registry; module mapping improves with a session |
| 35 | `get_registers` | S | Values exist only while gdb holds the target |
| 36 | `get_stack_trace` | S | Same as above |
| 37 | `add_breakpoint` | A | Wrapped in a temporary interruption ourselves (libpince does NOT decorate it); hw→sw fallback inside libpince |
| 38 | `add_watchpoint` | A | libpince IS decorated; ranges >8 bytes split into slot chains |
| 39 | `list_breakpoints` | A | Parsed from gdb `-break-list` |
| 40 | `modify_breakpoint` | A | enable/disable/condition via BREAKPOINT_MODIFY |
| 41 | `delete_breakpoint` | A | libpince resolves chained slots itself |
| 42 | `find_what_accesses` | A | track_watchpoint (FIND_CODE) → run window → interrupt → harvest → delete → restore state |
| 43 | `disassemble` | A | capstone over /proc/pid/mem reads; no stop needed |
| 44 | `assemble` | A | keystone via libpince utils (needs the runtime for arch) |
| 45 | `search_instructions` | A | linear sweep of executable regions, budget-capped |
| 46 | `nop_instruction` | A | libpince journal (modified_instructions_dict) + read-back verify |
| 47 | `patch_instruction` | A | modify_instruction + verify |
| 48 | `restore_instruction` | A | journal pop + verify |
| 49 | `list_patches` | A | get_modified_instructions() view |
| 50 | `allocate_memory` (tool) | A | allocate_cave (exec) or malloc-backed allocate_memory (data) |
| 51 | `free_memory` (tool) | A | free_memory, then free_cave fallback |
| 52 | `list_allocations` | A | View allocated caves and heap memory chunks |
| 53 | `inject_so` | A | gdb dlopen injection |
| 54 | `set_speed` | A | LinuxSpeedhack/WineSpeedhack.set_speed; hooks installed on first call |
| 55 | `send_gdb_command` | A | Gated by CHEATSTUDIO_ALLOW_RAW_GDB=1 |

Freeze/table/trainer registry-only tools deliberately have **no** target
guard: preparing a table offline and attaching later is a supported flow.
The freeze *worker* itself additionally stops writing when the target
changes (reset hook) — stale addresses are meaningless on a new process.

## 4. Reset hooks (derived state)

`StateTracker.reset_for_process_change()` fires on EVERY successful `attach`
(including the first — an offline-loaded table does not survive it, by
design: stale addresses are worthless), on `detach`, on the tracer-pid
failure path, and on shutdown. Hooks (ENGINE_LOCK held, must never raise):

| Hook | Action |
|---|---|
| scanner (`tools/scanner.py`) | stop flag → join worker (15 s cap) → `memscan.reset()` + `detach()` (best-effort; reset does NOT detach) |
| freeze (`freeze.py`) | stop worker thread (2 s cap) → clear the registry |
| T8+ (breakpoints, watchpoints) | clear the breakpoint registry; gdb-side breakpoints die with the session anyway |

## 5. GDB mechanics for T8 (debug tools)

Verified signatures from `libpince/debugcore.py` (PINCE 0.10.2):

**Temporary interruptions.** `execute_func_temporary_interruption(func, *args,
**kwargs)` pauses a RUNNING inferior (SIGSTOP-style via gdb), runs `func`,
and resumes afterwards; it is a plain call when STOPPED. The decorator
variant is `@execute_with_temporary_interruption`. cheatstudio already uses
this for gdb-expression address resolution (`utils/addrparse.py`) — debug
tools will reuse it so `add_watchpoint` can be called on a running target.

**Manual stop/resume.** `interrupt_inferior(reason=STOP_REASON.DEBUG)` →
True on success; `continue_inferior()`; `wait_for_stop(timeout)` for the
observer to confirm. `STOP_REASON.PAUSE = 1` (user pause) vs `DEBUG = 2`
(machine-driven). `state.py` maps `stop_reason` into the snapshot.

**Breakpoints.**

```python
add_breakpoint(expression, breakpoint_type=BREAKPOINT_TYPE.HARDWARE,
               on_hit=BREAKPOINT_ON_HIT.BREAK) -> int | None
```

- Evaluates `expression` via gdb first; refuses duplicates in range
  (`get_breakpoints_in_range`).
- HARDWARE sends `hbreak *ADDR`; when the 4 x86 debug slots are exhausted it
  logs a warning and falls back to a SOFTWARE `break *ADDR`.
- Returns the gdb breakpoint **number** (registry key for T8 tools) or None.
- `BREAKPOINT_ON_HIT`: BREAK=1 (stop), FIND_CODE=2, FIND_ADDR=3, TRACE=4 —
  the non-BREAK modes are what PINCE uses for "find out what writes this".

**Watchpoints.**

```python
add_watchpoint(expression, length=4,
               watchpoint_type=WATCHPOINT_TYPE.WRITE_ONLY | READ_ONLY | BOTH,
               on_hit=...) -> list[str] | None   # decorated: temporary interruption
```

- `watch`/`rwatch`/`awatch` per type; lengths are split into hardware-slot
  chunks of ≤8 bytes (64-bit) / ≤4 bytes (32-bit) via
  `_get_watchpoint_ranges`; the chain of resulting breakpoint numbers is
  kept in `chained_breakpoints` (delete/modify must treat them as one).
- Fails cleanly when slots are exhausted (x86 has only 4 debug registers —
  prefer conditions over many watchpoints).

**Registry operations.** `get_breakpoint_info()`,
`modify_breakpoint(number, BREAKPOINT_MODIFY.{CONDITION, ENABLE, DISABLE,
ENABLE_ONCE, ENABLE_COUNT, ENABLE_DELETE}, condition=..., count=...)`,
`delete_breakpoint(number)`. Conditions are full gdb expressions
(`"$rax>0 && $rbp<0"`).

**Find-what-accesses (the killer feature).**
`track_watchpoint(expression, length, watchpoint_type) -> list[str] | None`
sets a THROW-away watchpoint + single-step loop and returns the breakpoint
numbers used; `get_track_watchpoint_info(watchpoint_list)` collects the
accessing instruction/address pairs. `track_breakpoint(expression,
register_expressions)` + `get_track_breakpoint_info(number)` do the same for
code (what-writes-this-instruction with register snapshots). Both drive the
target heavily — they must run while the user knows the game is paused and
should surface progress/cancellation in the T8 tool design.

## 6. Known libpince sharp edges (encoded in cheatstudio)

- `read_pointer_chain` does `int(base_address, 0)` — an int base raises
  TypeError; always pass `hex(addr)` (the GUI does the same).
- `memscan.reset()` does NOT detach; a re-attach raises ALREADY_ATTACHED —
  detach+retry, exactly what `_attach_memscan` does.
- `write_memory` swallows some kernel failures — cheatstudio verifies every
  write with a read-back.
- The "PINCE" logger grabs `sys.stdout` and `/var/log/pince.log` at import —
  the bootstrap pre-arms the logger with a stderr handler before import.
- gdb's `child` global is `object` until the first gdb spawn; shutdown gates
  on `gdb_initialized`.
