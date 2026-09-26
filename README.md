# CheatStudio

Headless [MCP](https://modelcontextprotocol.io) server for reverse engineering and debugging of
Linux processes, built on top of [PINCE](https://github.com/korcankaraokcu/PINCE) (an open-source
Cheat Engine analog). The server imports PINCE's Qt-free core library `libpince` directly and
exposes it as MCP tools — no GUI required.

**Status:** work in progress. Implemented phases are tracked in `AGENTS.md`.

## How it works

- `pince_locator` finds the local PINCE installation no matter how it was installed:
  AppImage (including [Shelly](https://github.com/…)-managed ones), AUR package, or a git clone.
- `pince_bootstrap` prepares `libpince` for import: AppImages are extracted once into a
  content-keyed cache under `~/.cache/cheatstudio/`, then imported in-process.
- The FastMCP server (stdio transport) exposes tools for process attach, memory read/write,
  value scanning, freeze entries, breakpoints, disassembly and more.

## Requirements

- Linux x86_64, Python 3.11+ (on this machine: 3.14, matching the embedded Python of gdb 17.x)
- `gdb` with Python support (`/bin/gdb`)
- PINCE installed any way you like (AppImage recommended)
- Root privileges to attach to arbitrary processes (`kernel.yama.ptrace_scope=1` on most
  distros — the same reason PINCE itself always runs under sudo/pkexec)

## Install (development)

```bash
uv sync
uv run pytest          # unit tests
uv run cheatstudio     # start the MCP server on stdio
```

### Running under sudo (attach to already-running processes)

Add a NOPASSWD rule for the venv's server entry point (adjust paths):

```
# /etc/sudoers.d/cheatstudio
kazah ALL=(root) NOPASSWD: /home/kazah/Projects/CheatStudio/.venv/bin/cheatstudio
```

Then point your MCP client at:

```
sudo -E /home/kazah/Projects/CheatStudio/.venv/bin/cheatstudio
```

Spawning the target under the debugger (`create_process` tool) works without root.

## Configuration (environment variables)

| Variable | Default | Meaning |
|---|---|---|
| `CHEATSTUDIO_PINCE_HOME` | autodetect | Explicit PINCE install: AppImage file, repo root, or extracted tree |
| `CHEATSTUDIO_CACHE_DIR` | `~/.cache/cheatstudio` | Extraction cache and logs (respects `$SUDO_USER`) |
| `CHEATSTUDIO_ALLOW_RAW_GDB` | unset | Set `1` to enable the raw `send_gdb_command` escape-hatch tool |
| `CHEATSTUDIO_LOG_LEVEL` | `INFO` | Python logging level (stderr + cache-dir log file) |

## MCP client configuration (ZCode / Claude Desktop)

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

## License

GPL-3.0-or-later — the server links against PINCE's `libpince` (GPL-3.0).
