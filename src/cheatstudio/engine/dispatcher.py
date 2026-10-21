"""Engine dispatcher registering and executing tool implementations in Daemon 2."""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

from cheatstudio.bridge import ENGINE_DISPATCH, register_engine_tool

log = logging.getLogger(__name__)


class EngineRegistrar:
    """Mock FastMCP object used to collect tool registrations into ENGINE_DISPATCH."""

    def tool(self, *args: Any, **kwargs: Any) -> Any:
        def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            register_engine_tool(fn.__name__, fn)
            return fn

        if len(args) == 1 and callable(args[0]) and not kwargs:
            return decorator(args[0])
        return decorator


def init_engine_dispatcher() -> dict[str, Callable[..., Any]]:
    """Load all tools and register them into ENGINE_DISPATCH."""
    from cheatstudio.tools import register_all

    registrar = EngineRegistrar()
    register_all(registrar)
    log.info("Registered %d tools in engine dispatcher", len(ENGINE_DISPATCH))
    return ENGINE_DISPATCH


def dispatch_engine_call(method: str, kwargs: dict[str, Any]) -> Any:
    """Execute a tool method under ENGINE_LOCK in Daemon 2."""
    if not ENGINE_DISPATCH:
        init_engine_dispatcher()

    if method not in ENGINE_DISPATCH:
        return {
            "success": False,
            "error": f"Unknown engine tool: {method}",
            "corrective_action": "Check tool name or update CheatStudio version.",
        }

    fn = ENGINE_DISPATCH[method]
    # Individual tools manage ENGINE_LOCK themselves so non-blocking tools
    # (get_scan_progress, stop_scan) and timed tools (find_what_accesses) work concurrently.
    try:
        return fn(**kwargs)
    except Exception as exc:  # noqa: BLE001
        log.exception("Engine tool %s raised an unhandled exception: %s", method, exc)
        return {
            "success": False,
            "error": f"Unhandled engine exception in {method}: {exc}",
            "corrective_action": "Check process state or gdb status.",
        }
