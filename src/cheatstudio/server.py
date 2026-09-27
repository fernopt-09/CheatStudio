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
from cheatstudio.settings import ensure_cache_dir

log = logging.getLogger("cheatstudio")

INSTRUCTIONS = """\
Headless reverse-engineering server on top of PINCE (libpince).
Start with check_environment, then work with a target: attach (or
create_process) before any memory, scan or debug tool — everything is gated
on an attached process and returns corrective-action errors otherwise.
Resources state://current, table://current and env://status are one-call
context snapshots; the prompts recon-process, find-value,
bake-trainer-workflow and debug-session are ready-made runbooks.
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
