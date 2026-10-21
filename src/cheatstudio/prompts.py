"""MCP prompts: ready-made reverse-engineering runbooks.

Each prompt is a step-by-step playbook an LLM can follow with the cheatstudio
tools. They embed the methodology (recon -> scan -> narrow -> verify ->
table/freeze -> bake) and the safety rules, so the client does not need to
have read skills/cheatstudio/SKILL.md first.
"""

from __future__ import annotations

_RECON_BODY = """\
Target: **{target}**

Run a first-contact reconnaissance and report back. Work strictly in this order:

1. Orient: call `get_server_state` and `check_environment` (env result is cached; trust it).
2. Resolve the target: `list_processes` with a filter for "{target}". Attach with `attach`
   using the exact PID (a digit needle always means PID, never a name match). If attach
   fails with PERM_DENIED, the server must run under sudo — say so instead of retrying.
3. Map the process: `list_modules`, then `get_region_info` on a few interesting addresses
   (main binary, heap, biggest libraries). Note which regions are writable+executable.
4. Probe symbols: `resolve_expression` on 2-3 plausible names ("main", "<binary>!main"
   style) and one `hex_dump` of the entry point to confirm readable memory.
5. Report: binary architecture/PIE-ness (from region bases), module list with bases,
   writable data regions worth scanning later, and anything that suggests a game loop
   (threads via /proc knowledge, timing symbols, physics/audio libraries).

Do NOT scan, write or freeze anything yet — this pass is read-only.
"""

_FIND_VALUE_BODY = """\
Find the in-game value: **{description}** (assumed type: **{data_type}**).

Follow the classic CE narrowing loop; never write or freeze until the address is verified.

1. Make sure the target is attached (`get_server_state`); attach if needed.
2. If the current value is known exactly, `scan_new` with scan_type "exact" and that value.
   If it is unknown, start with `scan_new(type="{data_type}", scan_type="unknown")`
   (snapshot; may return millions of matches — that is fine).
3. Ask me to change the value in the game, then narrow with `scan_next`
   (exact / increased / decreased / changed — pick from what happened).
4. Repeat step 3 until the match count is small (<= 10). Use `get_scan_results` with
   offset/limit to page through matches; `scan_undo` if a filter over-narrowed.
5. Verify stability: for each surviving candidate, ask me to change the value again and
   confirm ONLY that address changes (scan_next "unchanged" round-trips help). Reject
   addresses that drift or die.
6. When exactly one address survives: report it as `module+offset` (from `list_modules`),
   never as a raw absolute address — ASLR moves raw addresses between runs.
7. Offer (do not execute without my confirmation): `write_memory` to set a test value,
   `freeze_add` to hold it, and `table_save` to keep it in the table.
"""

_BAKE_TRAINER_BODY = """\
Bake a standalone trainer for: **{target}**.

The deliverable is a single C binary that finds the game by name and re-applies our
cheats with no Python involved. Work in this order:

1. Build up the cheat table first (find-value workflow per cheat, or `table_load` if a
   table file already exists). Every entry needs: address as `module+offset` if possible,
   a numeric type, and a sensible description (it becomes the trainer's menu label).
2. Choose freeze modes deliberately: `default` (hard hold) for ammo/money;
   `allow_increase` for health floors that must still be buffable;
   `allow_decrease` for caps like heat/overflow meters. `freeze_list` to review.
3. Sanity-check each entry live with `freeze_toggle` before baking: enable, watch the
   game, disable. A cheat that misbehaves in the table will misbehave in the trainer.
4. Ask me for the output path (and confirm the process name), then `bake_trainer`.
   Read the warnings: entries baked as absolute addresses (heap/stack) will break
   across runs; string/bytes entries cannot be baked at all.
5. After baking: the source sits next to the binary (`<output>.c`); the trainer supports
   `--check` (apply once), `--hold N` (freeze for N seconds) and an interactive TUI
   (keys 1..9 toggle, q quits). It needs the same ptrace privileges as this server.
6. Remind me to test the trainer against a FRESH game launch — that is what ASLR-safe
   addresses are for.
"""

_DEBUG_SESSION_BODY = """\
Set up an interactive debug session with: **{target}** (prepares the ground for
breakpoint/watchpoint work).

1. Attach (exact PID via `attach`, or `create_process` to spawn under the debugger —
   the non-root-friendly path). Confirm with `get_server_state`.
2. Resolve the symbols of interest with `resolve_expression` and note their addresses;
   dump a few instructions' worth of context with `hex_dump` so we know what we point at.
3. Run-control drill: `run_control('pause')` -> `get_server_state` (state becomes
   stopped) -> `run_control('resume')` -> confirm running again. Freezing/reading memory
   works in BOTH states; stepping and breakpoint hits do not.
4. Plan the instrumentation and wait for my go-ahead before setting anything:
   - `add_breakpoint` at code addresses (hardware preferred; software falls back
     automatically when the 4 debug slots are exhausted);
   - `add_watchpoint` on data addresses (read/write/both) to catch who touches a value;
   - later, find-what-accesses style tracing on the same watchpoints.
5. Safety: a paused game blocks its own loop — keep stop windows short, never leave
   breakpoints set while I play, and prefer watchpoints with conditions
   (`modify_breakpoint`) over spammy unconditional hits.

Stop after step 4 with a proposed instrumentation plan.
"""

_RECON_ENTITY_BODY = """\
Target entity: **{entity_name}** (character, squad, player, vehicle, or inventory).

Discover the entity's base structure and map its fields. Work strictly in this order;
DO NOT guess struct layouts from raw bytes around a string:

1. Known Anchor Check:
   - Do you already have a verified address belonging to this entity or its faction
     (e.g. currency, health, ammo, or a known stat)?
   - If YES: Put a hardware watchpoint on that address:
     `find_what_accesses(known_address, duration=2.0)`.
     The CPU registers in the resulting hits (RBX, RCX, RDI, RSI...) hold the base pointer
     of the entity struct, and the instruction (e.g. `mov eax, [rbx + 0x48]`) reveals the
     field offset. Jump to step 4 with this base pointer.
   - If NO: Proceed to step 2 or 3.

2. Dynamic Stat Tracking (if a numeric stat is known and can change):
   - In modern 3D games, stats/skills are almost always 32-bit floats (`float`), not int64.
   - Start a fresh scan: `scan_new(type="float", scan_type="exact", value=current_val)`.
   - Ask me to perform an action to change that stat in-game.
   - Narrow with `scan_next(scan_type="exact", value=new_val)`. Repeat until 1-2 addresses survive.
   - Once isolated, DO NOT guess neighboring fields: immediately run `find_what_accesses` on
     the isolated stat address to trap the code and extract the base register.

3. String Pointer Lookup (if starting strictly from an entity name):
   - Find the name string: `scan_new(type="string", value="{entity_name}")`.
   - In C++, string buffers in heap or SSO buffers do NOT embed the entity fields after them.
   - To find the owning struct, search for pointers TO the string buffer:
     `scan_new(type="int64", scan_type="exact", value=str_addr)` (or 32-bit if target is 32-bit).
   - Any resulting match is an object containing a pointer to this name!

4. Structure Mapping & Verification:
   - From the base pointer, read memory at expected offsets (`base + 0x00 .. base + 0x100`).
   - If disassembly from `find_what_accesses` showed other field offsets, map them first.
   - Never rationalize mismatched numbers with imaginary XP curves or multipliers: if values
     contradict the in-game display, you are looking at the wrong address or wrong type.
   - Verify offsets by asking me to change one stat and checking that only the targeted
     offset updates.
"""


def register(mcp) -> None:
    @mcp.prompt(name="recon-process")
    def recon_process(target_name_or_pid: str) -> str:
        """Read-only first-contact recon of a process: attach, modules, regions, report."""
        return _RECON_BODY.format(target=target_name_or_pid)

    @mcp.prompt(name="find-value")
    def find_value(description: str, data_type: str = "int32") -> str:
        """The classic scan->narrow->verify loop for one game value (gold, health, ammo...)."""
        return _FIND_VALUE_BODY.format(description=description, data_type=data_type)

    @mcp.prompt(name="recon-entity")
    def recon_entity(entity_name: str) -> str:
        """Discover an entity structure (character, squad, vehicle) and map its fields."""
        return _RECON_ENTITY_BODY.format(entity_name=entity_name)

    @mcp.prompt(name="bake-trainer-workflow")
    def bake_trainer_workflow(target_name: str) -> str:
        """Full cycle from cheat table to a standalone C trainer binary for the target."""
        return _BAKE_TRAINER_BODY.format(target=target_name)

    @mcp.prompt(name="debug-session")
    def debug_session(target_name_or_pid: str) -> str:
        """Attach for interactive debugging and plan breakpoints/watchpoints (T8 prep)."""
        return _DEBUG_SESSION_BODY.format(target=target_name_or_pid)
