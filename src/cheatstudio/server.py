"""FastMCP server entry point.

Startup order matters: logging (stderr) -> cache dir -> stdout shield (before
ANY libpince/C-level code can printf to FD 1) -> shutdown handlers -> serve.
libpince itself is bootstrapped lazily on the first tool call, so the MCP
handshake is never blocked by AppImage extraction.
"""

from __future__ import annotations

import functools
import inspect
import logging
import os
import sys
from collections.abc import Callable
from typing import Any

from fastmcp import FastMCP

from cheatstudio import __version__
from cheatstudio.bridge import (
    execute_tool,
    get_bridge_client,
    is_standalone,
    register_engine_tool,
)
from cheatstudio.fd_shield import shield_stdout
from cheatstudio.idle import IdleTracker, IdleWatcher, compact_memory
from cheatstudio.ipc.protocol import DEFAULT_IDLE_TIMEOUT, ENV_IDLE_TIMEOUT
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

FRONTEND_IDLE_TRACKER: IdleTracker | None = None


def wrap_mcp_for_bridge(mcp_instance: FastMCP) -> None:
    """Intercept tool registrations to populate engine dispatch and route through bridge."""
    original_tool = mcp_instance.tool

    def custom_tool(*args: Any, **kwargs: Any) -> Any:
        def make_bridged(fn: Callable[..., Any]) -> Callable[..., Any]:
            name = fn.__name__
            register_engine_tool(name, fn)

            @functools.wraps(fn)
            def bridged_tool(*f_args: Any, **f_kwargs: Any) -> Any:
                sig = inspect.signature(fn)
                bound = sig.bind(*f_args, **f_kwargs)
                bound.apply_defaults()
                if FRONTEND_IDLE_TRACKER is not None:
                    FRONTEND_IDLE_TRACKER.touch()
                return execute_tool(name, fn, **bound.arguments)

            return bridged_tool

        if len(args) == 1 and callable(args[0]) and not kwargs:
            return original_tool(make_bridged(args[0]))

        def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            return original_tool(*args, **kwargs)(make_bridged(fn))

        return decorator

    mcp_instance.tool = custom_tool


wrap_mcp_for_bridge(mcp)

from cheatstudio.prompts import register as register_prompts  # noqa: E402
from cheatstudio.resources import register as register_resources  # noqa: E402
from cheatstudio.tools import register_all  # noqa: E402

register_all(mcp)
register_resources(mcp)
register_prompts(mcp)


@mcp.tool
def activate_engine() -> dict[str, Any]:
    """Explicitly start and authenticate the privileged CheatStudio engine daemon.

    Authentication is required (via polkit/sudo). Once activated, subsequent tool
    calls execute without further password prompts until 1 hour of idle timeout.
    """
    if FRONTEND_IDLE_TRACKER is not None:
        FRONTEND_IDLE_TRACKER.touch()
    if is_standalone():
        return {"success": True, "mode": "standalone", "message": "Running in standalone mode"}
    bridge = get_bridge_client()
    err = bridge.ensure_engine_running()
    if err is not None:
        return err
    return {
        "success": True,
        "mode": "dual_daemon",
        "socket": str(bridge.socket_path),
        "message": "Privileged engine daemon is active and ready",
    }


@mcp.tool
def deactivate_engine() -> dict[str, Any]:
    """Immediately shut down the privileged engine daemon and surrender root privileges.

    Use this to drop root privileges right away instead of waiting for the 1-hour idle timeout.
    """
    if FRONTEND_IDLE_TRACKER is not None:
        FRONTEND_IDLE_TRACKER.touch()
    if is_standalone():
        return {"success": True, "mode": "standalone", "message": "Running in standalone mode"}
    bridge = get_bridge_client()
    return bridge.shutdown_engine()


@mcp.tool
def get_daemon_status() -> dict[str, Any]:
    """Report the operational status of the CheatStudio frontend and backend daemons."""
    if FRONTEND_IDLE_TRACKER is not None:
        FRONTEND_IDLE_TRACKER.touch()
    standalone = is_standalone()
    idle_secs = FRONTEND_IDLE_TRACKER.get_idle_seconds() if FRONTEND_IDLE_TRACKER else 0.0
    if standalone:
        return {
            "success": True,
            "mode": "standalone",
            "frontend_pid": os.getpid(),
            "frontend_idle_seconds": round(idle_secs, 1),
        }
    bridge = get_bridge_client()
    engine_alive = bridge.is_engine_alive()
    return {
        "success": True,
        "mode": "dual_daemon",
        "frontend_pid": os.getpid(),
        "frontend_idle_seconds": round(idle_secs, 1),
        "engine_alive": engine_alive,
        "socket": str(bridge.socket_path),
    }


def main() -> None:
    global FRONTEND_IDLE_TRACKER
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

    env_timeout = os.environ.get(ENV_IDLE_TIMEOUT)
    idle_timeout = float(env_timeout) if env_timeout else DEFAULT_IDLE_TIMEOUT
    FRONTEND_IDLE_TRACKER = IdleTracker(idle_timeout=idle_timeout)

    def on_frontend_idle() -> None:
        log.info(
            "Frontend daemon idle threshold reached (%.1f s); compacting memory.", idle_timeout
        )
        compact_memory()
        if not is_standalone():
            get_bridge_client().client.close()

    idle_watcher = IdleWatcher(
        tracker=FRONTEND_IDLE_TRACKER,
        on_idle=on_frontend_idle,
        check_interval=min(30.0, idle_timeout / 4),
        name="frontend-idle-watcher",
    )
    idle_watcher.start()

    log.info(
        "cheatstudio %s starting (transport=%s, mode=%s, cache=%s)",
        __version__,
        settings.transport,
        "standalone" if is_standalone() else "dual_daemon",
        cache,
    )
    try:
        if settings.transport == "http":
            mcp.run(transport="http", host=settings.http_host, port=settings.http_port)
        else:
            mcp.run()
    finally:
        idle_watcher.stop()
