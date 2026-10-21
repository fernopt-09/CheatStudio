# CheatStudio

Headless [MCP](https://modelcontextprotocol.io) server for reverse engineering and debugging of
Linux processes, built on top of [PINCE](https://github.com/korcankaraokcu/PINCE) (an open-source
Cheat Engine analog). The server imports PINCE's Qt-free core library `libpince` directly and
exposes it as MCP tools — no GUI required.

- **64 tools**: process attach, memory read/write, value scanning (libmemscan), pointer searching, struct inspection & comparison, freeze engine,
  cross-format cheat tables, standalone C-trainer baking, breakpoints/watchpoints, registers,
  stack, find-what-accesses, disassembly/assembly, patching with undo, code-cave trampoline hooks, .so
  injection, speedhack, and dual-daemon privilege management — plus environment diagnostics.
- **3 resources** (`state://current`, `table://current`, `env://status`): one-call context
  snapshots.
- **5 prompts**: `recon-process`, `find-value`, `recon-entity`, `bake-trainer-workflow`, `debug-session` —
  ready-made runbooks for the LLM.
- **Agent skill**: `skills/cheatstudio/SKILL.md` — methodology and safety rules for driving the
  server.

## How it works

- `pince_locator` finds the local PINCE installation no matter how it was installed: AppImage
  (including Shelly-managed ones), AUR package, or a git clone.
- `pince_bootstrap` prepares `libpince` for import: AppImages are extracted once into a
  content-keyed cache under `~/.cache/cheatstudio/`, then imported in-process (lazily — the MCP
  handshake never waits for it).
- The FastMCP server runs on stdio by default; `ENGINE_LOCK` serializes all libpince calls,
  stdout is FD-shielded so C-level printf noise cannot corrupt JSON-RPC, and SIGTERM/SIGINT
  detach the target and close gdb.

## Requirements

- Linux x86_64, Python 3.11+ (developed on 3.14 to match the embedded Python of gdb 17.x)
- `gdb` with Python support
- PINCE installed any way you like (AppImage recommended)
- Root privileges to attach to already-running processes (`kernel.yama.ptrace_scope=1` on most
  distros — the same reason PINCE itself always runs under sudo/pkexec). `create_process`
  (spawning the target under the debugger) works without root.

## Install (development)

```bash
uv sync
uv run pytest                                  # 300+ unit tests (no real PINCE needed)
uv run cheatstudio                             # start the MCP server on stdio
```

Opt-in live E2E (builds the victim from `tests/live/target.c`, spawns it under gdb and walks
the whole RE cycle — scanning, freezing, trainer baking, NOP-patching, breakpoints, caves):

```bash
CHEATSTUDIO_LIVE=1 uv run pytest tests/live/test_e2e_matrix.py -v
```

### Running under sudo (attach to already-running processes)

Add a NOPASSWD rule for the venv's server entry point (adjust paths):

```
# /etc/sudoers.d/cheatstudio
kazah ALL=(root) NOPASSWD: /home/kazah/Projects/CheatStudio/.venv/bin/cheatstudio
```

Then point your MCP client at the sudo command (see the client configs below). Cache artifacts
are chowned back to `$SUDO_USER` automatically.

## MCP client configuration

ZCode (`.zcode/mcp.json` or workspace settings):

```json
{
  "mcpServers": {
    "cheatstudio": {
      "command": "sudo",
      "args": ["-E", "/home/kazah/Projects/CheatStudio/.venv/bin/cheatstudio"]
    }
  }
}
```

Claude Desktop / Cursor (`mcp.json`) — identical shape:

```json
{
  "mcpServers": {
    "cheatstudio": {
      "command": "sudo",
      "args": ["-E", "/home/kazah/Projects/CheatStudio/.venv/bin/cheatstudio"]
    }
  }
}
```

Non-root (only `create_process` targets) — drop sudo:

```json
{ "command": "/home/kazah/Projects/CheatStudio/.venv/bin/cheatstudio" }
```

## Tool catalog (64)

| Group | Tools |
|---|---|
| Environment & Daemon (5) | `check_environment`, `get_server_state`, `activate_engine`, `deactivate_engine`, `get_daemon_status` |
| Process (6) | `list_processes`, `attach`, `create_process`, `detach`, `toggle_attach`, `run_control` |
| Memory (7) | `read_memory`, `write_memory`, `read_pointer_chain`, `hex_dump`, `find_pointers`, `inspect_struct`, `compare_structs` |
| Modules (3) | `list_modules`, `get_region_info`, `resolve_expression` |
| Scanner (8) | `scan_new`, `scan_next`, `get_scan_progress`, `stop_scan`, `get_scan_results`, `scan_undo`, `scan_reset`, `aob_scan` |
| Freeze (5) | `freeze_add`, `freeze_remove`, `freeze_list`, `freeze_set_value`, `freeze_toggle` |
| Table (5) | `table_save`, `table_load`, `table_import_ce`, `table_import_pince`, `table_clear` |
| Trainer (1) | `bake_trainer` |
| Debug (8) | `get_registers`, `get_stack_trace`, `add_breakpoint`, `add_watchpoint`, `list_breakpoints`, `modify_breakpoint`, `delete_breakpoint`, `find_what_accesses` |
| Disasm & patch (10) | `disassemble`, `assemble`, `search_instructions`, `nop_instruction`, `patch_instruction`, `restore_instruction`, `list_patches`, `install_hook`, `remove_hook`, `list_hooks` |
| Alloc & inject (4) | `allocate_memory`, `free_memory`, `list_allocations`, `inject_so` |
| Advanced (2) | `set_speed`, `send_gdb_command` (opt-in via `CHEATSTUDIO_ALLOW_RAW_GDB=1`) |

Full signatures and guards: `skills/cheatstudio/references/tool-catalog.md`; the state machine
behind the guards: `docs/pince_functionality_map.md`.

Every tool returns `{"success": bool, ...}` and never raises; failures carry a
`corrective_action` (e.g. "no process attached — call attach(pid) first"). Addresses accept
hex numbers, `module+offset` and gdb expressions — prefer the first two forms, raw addresses
do not survive ASLR.

## Cheat tables (.CT / .pct / JSON)

The cheat table **is** the freeze registry. `table_save`/`table_load` read and write three
formats — the file extension picks the output format, the file content drives autodetection on
load:

| Extension | Format | Notes |
|---|---|---|
| `.json` | cheatstudio native | Lossless: types, values, freeze modes, resolved addresses |
| `.ct` | Cheat Engine XML | Import un-reverses pointer offsets, normalizes CE hex, flattens groups, strips quotes; export is best-effort |
| `.pct` | PINCE session JSON | `address_tree` + serialized ValueTypes (verified against PINCE 0.10.2) |

Loading never requires an attached target: entries whose address is an expression re-resolve
against the live session when one exists, and entries without a stored value adopt whatever
the target currently holds (CE-style) — or come in disabled with warnings. Attach **first**,
then load: every successful attach fires the process-change reset, which clears the registry.

```text
table_load("/home/me/ctutorial.CT")   → {format: "ce", imported: 5, enabled: 3, warnings: [...]}
table_save("/home/me/session.json")   → {format: "cheatstudio-table", count: 5}
```

## Standalone C trainers

`bake_trainer(output_path, process_name)` compiles the current table into a single stripped C
binary (needs `gcc`): it finds the game by name at every launch, re-derives addresses from
`module+offset` (ASLR-safe), and re-applies the cheats through `/proc/<pid>/mem` every 100 ms —
no Python, no cheatstudio, no PINCE on the target machine.

```bash
./game_trainer              # interactive TUI: keys 1..9 toggle cheats, q quits
./game_trainer --check      # apply enabled cheats once, print a report, exit
./game_trainer --hold 10    # freeze for 10 seconds, then exit
./game_trainer --version
```

Freeze modes carry over: `default` hard-holds a value, `allow_increase` keeps a health floor
(the game may still buff it), `allow_decrease` caps (heat, cooldowns). The C source is kept
next to the binary (`<output>.c`). Entries whose address could not be tied to a module
(heap/stack) are baked as absolute addresses with a warning — they will break across game
restarts; string/bytes entries cannot be baked at all.

## Configuration (environment variables)

| Variable | Default | Meaning |
|---|---|---|
| `CHEATSTUDIO_PINCE_HOME` | autodetect | Explicit PINCE install: AppImage file, repo root, or extracted tree |
| `CHEATSTUDIO_CACHE_DIR` | `~/.cache/cheatstudio` | Extraction cache and logs (respects `$SUDO_USER`) |
| `CHEATSTUDIO_TRANSPORT` | `stdio` | `http` switches to a loopback HTTP transport |
| `CHEATSTUDIO_HTTP_HOST` / `CHEATSTUDIO_HTTP_PORT` | `127.0.0.1` / `8000` | HTTP transport binding |
| `CHEATSTUDIO_ALLOW_RAW_GDB` | unset | Set `1` to enable the raw `send_gdb_command` escape-hatch tool (T9) |
| `CHEATSTUDIO_LOG_LEVEL` | `INFO` | Python logging level (stderr + cache-dir log file) |

## Documentation map

- `docs/pince_functionality_map.md` — the availability tree (NO_TARGET / RUNNING / STOPPED /
  PHASED_OUT / DRIVING), per-tool guards, and the libpince/gdb mechanics behind debug tooling.
- `skills/cheatstudio/SKILL.md` — the agent methodology (recon → scan → narrow → verify →
  table/freeze → bake) and safety rules.
- `skills/cheatstudio/references/tool-catalog.md` — every tool in detail.
- `skills/cheatstudio/references/workflows.md` — worked call chains and anti-patterns.
- `AGENTS.md` — architecture rules and the task roadmap (T0–T10).

## License

GPL-3.0-or-later — the server links against PINCE's `libpince` (GPL-3.0).
