"""Tool registration for the cheatstudio MCP server."""

from __future__ import annotations

import logging

log = logging.getLogger(__name__)


def register_all(mcp) -> None:
    """Register every tool module; a failing module must not kill the server."""
    from . import (
        advanced,
        debug,
        disasm,
        environment,
        freeze,
        inject,
        memory,
        modules,
        patch,
        process,
        scanner,
        server_state,
        table,
        trainer,
    )

    for module in (
        environment,
        server_state,
        process,
        memory,
        modules,
        scanner,
        freeze,
        table,
        trainer,
        debug,
        disasm,
        patch,
        inject,
        advanced,
    ):
        try:
            module.register(mcp)
        except Exception:  # noqa: BLE001 — registration problems are logged, not fatal
            log.exception("failed to register tool module %s", module.__name__)
