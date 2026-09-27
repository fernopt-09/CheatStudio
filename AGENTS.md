# AGENTS.md — briefing for coding agents

## What this project is

`cheatstudio` is a headless MCP (Model Context Protocol) server that wraps **libpince** — the
Qt-free core of [PINCE](https://github.com/korcankaraokcu/PINCE) v0.10.x — for AI-driven reverse
engineering of Linux processes. No GUI, no socket bridges: libpince is imported in-process.

## Non-negotiable architecture rules

1. **stdout is sacred.** MCP stdio transport owns FD 1. `cheatstudio.fd_shield.shield_stdout()`
   must run before *any* libpince/C-level work: it dups the real stdout to a transport fd,
   points FD 1 at a log file, and rebuilds `sys.stdout` on the transport fd. Never `print()`
   outside of tests; never import libpince modules before the shield is up.
2. **libpince is not thread-safe.** Every call into libpince must hold
   `cheatstudio.session.ENGINE_LOCK` (a global `RLock`). FastMCP runs sync tools in worker
   threads — the lock is the only thing keeping gdb/scan singletons coherent.
3. **Graceful shutdown.** `cheatstudio.session` installs SIGTERM/SIGINT handlers + `atexit`
   hooks that detach the target and close the gdb child. Any new long-lived resource must
   register its teardown there (see the zombie-state lesson from the Cheat Engine MCP bridges).
4. **Cache ownership.** The server may run under sudo. All cache paths resolve through
   `cheatstudio.settings.resolve_home/ensure_cache_dir`, which honor `$SUDO_USER` and chown
   artifacts back to the invoking user. Never write to raw `~` of root.
5. **Structured errors with corrective action.** Tools return dicts
   (`{"success": bool, ...}`), never raise to the LLM. Every failure names the corrective
   action ("No process attached — call attach(pid) first" style), mirroring the best practices
   of CheatEngine.Mcp.
6. **Reset derived state on target switch.** Attaching to a new pid invalidates scan results,
   breakpoint registries and freeze entries (implemented in `state.py`, phase T3+).

## Source of truth for libpince APIs

libpince v0.10.2 (PINCE `master`): `debugcore.py` (GDB engine, attach, memory, breakpoints),
`scancore.py` + `libmemscan.so` (value scanning), `utils.py` (processes, regions, keystone/
capstone), `typedefs.py` (ValueTypes and enums). Local install: AppImage at
`~/.local/bin/PINCE-x86_64.AppImage`, extracted on demand into
`~/.cache/cheatstudio/pince-extracted-<hash>/`. Verify signatures against the extracted source
before coding against them — PINCE has no API stability guarantees.

## Conventions

- Layout: `src/cheatstudio`, tests in `tests/` (unit, mocked libpince) and `tests/live/`
  (opt-in `CHEATSTUDIO_LIVE=1`, real processes).
- Python 3.14 venv via uv (must match gdb's embedded Python minor — checked in
  `check_environment`).
- One task per commit, conventional commits (`feat:`, `fix:`, `test:`, `docs:`, `chore:`).
  Self-review the diff (ruff + re-read) before committing.
- Roadmap lived in git history + this file's phase list; **v0.1.0 ships all of it**:
  T0 skeleton, T1 locator, T2 bootstrap + server, T3 state/process, T4 memory, T5 scanner,
  T6 freeze + tables + trainer baker, T7 docs/skills/prompts/resources, T8 debug tools,
  T9 disasm/patch/alloc/inject/speedhack, T10 live E2E matrix + release polish.
  Next work starts from a fresh task list here.
