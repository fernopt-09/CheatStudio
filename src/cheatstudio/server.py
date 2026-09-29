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

UNIVERSAL PRINCIPLES OF PROCESS MEMORY REVERSE ENGINEERING:

1. ABSOLUTE PROHIBITION ON AD-HOC SCRIPTING:
   NEVER write custom bash or Python scripts to inspect `/proc/<pid>/mem`, parse
   `/proc/<pid>/maps`, or scan memory. CheatStudio's native MCP tools (`scan_new`,
   `scan_next`, `find_pointers`, `inspect_struct`, `find_what_accesses`, `read_memory`)
   are hardware-accelerated, thread-safe, synchronized with the debugger, and
   orders of magnitude faster. Any attempt to write manual procfs scripts is an error.

2. THE MEMORY GRAPH MODEL (LANGUAGE & ENGINE AGNOSTIC):
   In all compiled software (C++, C#, Unity/Mono, Unreal, Rust, Go):
   - Memory is a directed graph of heap allocations connected by pointers.
   - High-level entities (characters, squads, vehicles, inventories) are clusters
     in this graph, NOT single flat contiguous structs.
   - Primitive data (HP, money, coordinates, strings) are leaf nodes.
   - When you find a leaf node (e.g. currency or an array of limb HP), DO NOT expect
     unrelated fields to sit at adjacent bytes in the same buffer.

3. THE UNIVERSAL 3-STEP REVERSE ENGINEERING PROTOCOL:
   Step 1 (Find a Leaf): Locate any verified value belonging to the entity via
          `scan_new` (e.g. currency, health, hunger, or a name string).
   Step 2 (Ascend to the Parent Node):
          - Try `find_pointers(leaf_addr)` to find heap allocations pointing to it.
          - OR run `find_what_accesses(leaf_addr)` to catch the CPU register holding
            the parent struct's base pointer and field offset (e.g. [rbx + 0x48]).
   Step 3 (Dissect & Map the Cluster):
          - Call `inspect_struct(base_addr)` on the parent object. It automatically
            interprets VTables/code pointers, child heap pointers (with 1-level
            dereference previews), numbers (float/int), and strings.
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
