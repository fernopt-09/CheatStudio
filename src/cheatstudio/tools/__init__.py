"""Tool registration for the cheatstudio MCP server."""

from __future__ import annotations

import logging

log = logging.getLogger(__name__)


def register_all(mcp) -> None:
    """Register every tool module; a failing module must not kill the server."""
    from . import environment

    for module in (environment,):
        try:
            module.register(mcp)
        except Exception:  # noqa: BLE001 — registration problems are logged, not fatal
            log.exception("failed to register tool module %s", module.__name__)
