---
name: cheatstudio
description: >-
  Methodology for AI agents driving the cheatstudio MCP server: how to
  reverse engineer Linux processes with PINCE/libpince — process recon,
  value scanning, narrowing, verification, freezing, cheat tables and
  baking standalone trainers. Use when a session involves cheatstudio
  tools (attach, scan_new, freeze_add, bake_trainer, ...).
---

# cheatstudio agent skill

You are driving a headless Cheat-Engine-equivalent for Linux processes. The
server wraps PINCE's libpince. Everything below assumes the MCP server named
`cheatstudio` is connected. If you are unsure about a tool's contract, call
it and read the structured error — every failure carries a
`corrective_action` telling you what to do next.

## Golden rules

1. **Structured errors are your API.** Tools never raise; they return
   `{"success": false, "error": ..., "corrective_action": ...}`. Read the
   corrective action before retrying anything.
2. **Address like an adult: `module+offset` or gdb expressions, never raw
   addresses.** ASLR re-randomizes the map on every launch. `read_memory`
   accepts `0x...`, `libc.so.6+0x1234` and `"&counter"`-style gdb
   expressions. Raw absolute addresses are only for one-off analysis of the
   current run — never store them in tables or trainers.
3. **Confirm before mutating.** Writes, freezes and table replacements are
   cheap to do and expensive to undo inside a live game. Announce what you
   will write where, then do it on approval.
4. **One verification beats ten assumptions.** After every `write_memory`
   (the server already read-back-verifies), re-read through the game's own
   behavior: if the value snaps back, you found a mirror copy or the wrong
   instruction, not the source of truth.
5. **Know the state machine.** `get_server_state` answers: `no_target`,
   `running`, `stopped`, `phased_out`, `driving`. Memory I/O and scans work
   on running targets; stepping/breakpoints need `stopped`. `phased_out`
   means gdb is detached but the session lives — `toggle_attach` re-attaches.

## The workflow

### Phase 1 — Recon (read-only)

- `check_environment` once per session (cached server-side).
- `get_server_state` before every nontrivial action.
- `list_processes(filter)` → `attach(exact_pid)` (a digit means PID).
  PERM_DENIED ⇒ the server must run under sudo; do not retry blindly.
- `list_modules`, then `get_region_info` on interesting addresses. Note the
  writable data regions of the main binary — that is where game state lives.
- `resolve_expression("main")` and one `hex_dump` to confirm readable memory.

### Phase 2 — Initial scan

- Decide the type: money/HP → `int32` or `float`; timers → `float`/`double`;
  big counters → `int64`; text → `string`; rendered bars → `float`.
- Known current value: `scan_new(type, scan_type="exact", value=V)`.
  Unknown value: `scan_new(type, scan_type="unknown")` (snapshot).
- Fast scans return `status:"completed"` with `match_count`; slow ones
  return `"scanning"` — then poll `get_scan_progress` (never blocks) and
  `stop_scan` if you picked wrong.

### Phase 3 — Narrowing

- Ask the user to change the value in-game, then `scan_next` with what
  happened: `exact`, `increased`, `decreased`, `changed`, `unchanged`,
  `increased_by`, `decreased_by`, `between`.
- Loop until `match_count <= ~10`. Over-narrowed? `scan_undo` steps back.
- Page through `get_scan_results(offset, limit)`; ignore values in
  non-writable or non-module regions — code constants don't count.

### Phase 4 — Verification

- Change the value again and prove exactly one candidate tracks it
  (`scan_next("unchanged")` round-trips help eliminate).
- Winner check: `write_memory(addr, type, test_value)` → the game visibly
  shows `test_value` → the address is the real thing. If it snaps back or
  the display ignores it, you have a copy; keep narrowing or plan a
  watchpoint (T8 debug tools).

### Phase 4.5 — Entity & Structure Discovery (Characters, Squads, Inventories)

- **C++ Object Composition (Anti-Flat-Struct Rule)**:
  Modern C++ games (like Kenshi) do NOT store an entire character in one flat struct.
  `Character` holds pointers to sub-objects (`Character->pMedicalData->limbs[7]`,
  `Character->pSquad->squad_name`, `Character->pStats->skills`).
  Finding any sub-object (e.g. 7 consecutive 100.0 floats for limbs) is a major breakthrough:
  use `find_pointers(addr)` to find the parent struct!
- **Pointer search to find parent structs (`find_pointers`)**:
  - In C++, string buffers in heap or SSO buffers (`std::string`) and dynamically allocated
    arrays do NOT embed other fields.
  - To find the owning object, search for pointers TO the address:
    `find_pointers(target_addr)` (runs an optimized, aligned pointer search across writable regions
    without clobbering active scan sessions).
  - Matches point directly to the object containing that pointer field.
- **The Golden Path — from known field to base struct via `find_what_accesses`**:
  If you know ANY verified address belonging to the entity (currency, health, mana,
  or a single stat):
  - Do NOT guess neighbor fields with blind `hex_dump`.
  - Run `find_what_accesses(known_addr, duration=2.0)`.
  - The hitting assembly instructions (e.g. `mov eax, [rbx + 0x48]`, `fld dword ptr [rcx + 0x10]`)
    reveal:
    1. The CPU register holding the **base pointer** of the entity struct (`rbx`, `rcx`, `rdi`...);
    2. The **field offset** (`0x48`, `0x10`...).
  - Read surrounding instructions via `disassemble` to discover all other field offsets.

### Phase 5 — Table & freeze

- `freeze_add(addr, type, value, description, freeze_type)`:
  - `default` — hard hold (money, ammo);
  - `allow_increase` — floor: may grow, never shrink (health that buffs);
  - `allow_decrease` — cap: may shrink, never grow (heat, cooldowns).
- `freeze_toggle(id)` to test a cheat live before trusting it.
- `freeze_set_value(id, v)` retunes without re-adding.
- `table_save(path)` — extension picks the format: `.json` (lossless),
  `.ct` (Cheat Engine XML), `.pct` (PINCE). `table_load(path)` imports all
  three with autodetect and re-resolves addresses against the live target.

### Phase 6 — Baking the trainer

- `bake_trainer(output_path, process_name)` compiles the table into a
  standalone C binary (needs gcc): interactive TUI with hotkeys 1..9,
  plus `--check` / `--hold N` scripting modes.
- Read the warnings: entries baked as absolute addresses (heap/stack)
  break across runs; string/bytes entries are skipped entirely.
- Test the trainer on a FRESH game launch — that is what module-relative
  addresses are for.

## Safety rules

- **Big writes need explicit confirmation.** Bulk writes (>64 bytes or
  arrays) can corrupt state machines inside the target. Show a diff first.
- **Never scan/write while the user is in a cutscene or netgame** unless
  asked; races produce garbage results and crashes.
- **Pause discipline:** `run_control('pause')` makes memory deterministic
  but freezes the game loop — keep the window short and always resume.
- **Freeze loops fight the game by design.** If the game crashes with a
  `default` freeze, try `allow_increase`/`allow_decrease` (the game keeps
  ownership while inside bounds) or freeze less often (do it manually).
- **`bytes` and `string` freezes** write raw bytes every tick — fine for
  patches, wrong for lengths that the game reallocates.
- **Trainer binaries are programs too**: they need the same ptrace
  privileges as the server (sudo for foreign processes) and gcc present.

## Anti-patterns (do not do these)

- Retrying `attach` on PERM_DENIED in a loop — fix privileges first.
- Building tables from absolute addresses "because it works now".
- `scan_next` before asking the user to change the value — you narrow on
  noise and lose the real address.
- Calling `freeze_add` with `allow_increase` on a string/bytes type —
  rejected by design; comparisons need numbers.
- Ignoring `warnings` arrays from `table_load`/`bake_trainer` — they list
  exactly which entries got disabled or skipped and why.
- Writing huge hex blobs over code regions without a disassembly plan
  (and before the T8/T9 tooling exists, without any undo).
- **Dumping heap memory after a string and guessing struct layouts**: string buffers
  in C++ (std::string) are isolated heap/SSO allocations; they do NOT embed player stats.
  Find pointers TO the string instead!
- **Rationalizing mismatched values**: if memory says 19 and the game shows 1, do NOT
  invent "non-linear XP curves" or formulas — you are looking at the wrong address.
- **Calling `scan_new` while in the middle of narrowing a stat**: this wipes the active
  session; wait for the value to change and use `scan_next`.
- **Constructing AOB scans from localized GUI column order**: GUI layout != C++ struct order;
  floats in games have fractional XP and are rarely exact integers (`1.000000f`).
- **Picking arbitrary addresses in hex dumps instead of exact `get_scan_results` matches**.
- **Writing ad-hoc Python/bash scripts to inspect `/proc/<pid>/mem`**: All memory operations MUST
  use CheatStudio MCP tools (`scan_new`, `find_pointers`, `read_memory`, `find_what_accesses`).
  Writing bash scripts triggers slow background task polling loops and bypasses server thread safety.
- **Discarding sub-objects due to the "flat struct" assumption**: Never discard a verified sub-object
  (like a 7-element limb HP array) just because other stats aren't right next to it. C++ entities
  use pointers to sub-objects; use `find_pointers` or `find_what_accesses` to navigate the object graph!

## Quick reference

- State probe: `get_server_state` · resources: `state://current`,
  `table://current`, `env://status`.
- Prompt runbooks: `recon-process`, `find-value`, `recon-entity`,
  `bake-trainer-workflow`, `debug-session`.
- Full tool catalog: `references/tool-catalog.md`; worked dialog examples:
  `references/workflows.md`; the formal availability tree the guards
  implement: `docs/pince_functionality_map.md` in the repository.
