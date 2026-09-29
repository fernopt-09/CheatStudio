"""FastMCP server entry point.

Startup order matters: logging (stderr) -> cache dir -> stdout shield (before
ANY libpince/C-level code can printf to FD 1) -> shutdown handlers -> serve.
libpince itself is bootstrapped lazily on the first tool call, so the MCP
handshake is never blocked by AppImage extraction.
"""

from __future__ import annotations

import logging
import sys

from fastmcp import FastMCP

from cheatstudio import __version__
from cheatstudio.fd_shield import shield_stdout
from cheatstudio.session import SESSION, install_shutdown_handlers
from cheatstudio.settings import ensure_cache_dir, fix_ownership

log = logging.getLogger("cheatstudio")

INSTRUCTIONS = """\
Headless reverse-engineering server on top of PINCE (libpince).
Start with check_environment, then work with a target: attach (or
create_process) before any memory, scan or debug tool — everything is gated
on an attached process and returns corrective-action errors otherwise.
Resources state://current, table://current and env://status are one-call
context snapshots; the prompts recon-process, find-value, recon-entity,
bake-trainer-workflow and debug-session are ready-made runbooks.

CRITICAL RULES FOR REVERSE ENGINEERING & MEMORY SCANNING:
1. NEVER write ad-hoc bash/python scripts to read `/proc/<pid>/mem` or brute-force
   search memory. All memory operations MUST use CheatStudio MCP tools:
   `scan_new`, `scan_next`, `find_pointers`, `read_memory`, `hex_dump`, `find_what_accesses`.
2. Modern C++ games (like Kenshi) do NOT store characters as flat C-structs. Sub-systems
   (limbs/HP, skills/stats, inventory, squad) are separate heap allocations connected
   by pointers.
3. Discovering Parent Entities:
   - When you find a sub-object (e.g. 7 consecutive 100.0 floats for limbs, or a name string):
     use `find_pointers(addr)` to find which parent object references it.
   - If `find_pointers` returns 0 matches, the field sits at an offset inside a struct:
     use `find_what_accesses(addr)` to discover the base register and struct offset.
"""

mcp = FastMCP(name="cheatstudio", version=__version__, instructions=INSTRUCTIONS)

from cheatstudio.prompts import register as register_prompts  # noqa: E402
from cheatstudio.resources import register as register_resources  # noqa: E402
from cheatstudio.tools import register_all  # noqa: E402  (requires the mcp instance)

register_all(mcp)
register_resources(mcp)
register_prompts(mcp)


def main() -> None:
    settings = SESSION.settings
    logging.basicConfig(
        level=getattr(logging, settings.log_level, logging.INFO),
        stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    cache = ensure_cache_dir(settings)
    shield_stdout(cache / "logs" / "stdio-shield.log")
    if settings.is_root and settings.sudo_user:
        fix_ownership(cache, settings.sudo_user)
    install_shutdown_handlers()
    log.info(
        "cheatstudio %s starting (transport=%s, cache=%s)",
        __version__,
        settings.transport,
        cache,
    )
    if settings.transport == "http":
        mcp.run(transport="http", host=settings.http_host, port=settings.http_port)
    else:
        mcp.run()
