"""get_server_state: the friendly one-call dashboard for agents.

Everything here is a cheap probe: it never triggers the libpince bootstrap
and never raises — a server that has not attached anything yet still answers
with a full picture of what exists (bootstrap state, scan session, freeze
registry, last table file).
"""

from __future__ import annotations

import logging

from cheatstudio.errors import safe_tool
from cheatstudio.freeze import FREEZE_MANAGER
from cheatstudio.session import ENGINE_LOCK, SESSION
from cheatstudio.state import STATE
from cheatstudio.table import TABLE_MANAGER
from cheatstudio.tools.scanner import SCAN_MANAGER

log = logging.getLogger(__name__)


def register(mcp) -> None:
    @mcp.tool
    def get_server_state() -> dict:
        """One-call dashboard: attached target, state machine position, scan
        session, freeze registry and the last table file.

        Use it to orient before any other tool call. It never bootstraps
        libpince and never requires a target.
        """
        return _get_server_state()


@safe_tool
def _get_server_state() -> dict:
    response: dict = {"success": True}

    pince = SESSION.pince
    if pince is None:
        response["state"] = "no_target"
        response["target"] = None
        response["libpince"] = {
            "bootstrapped": False,
            "error": str(SESSION.bootstrap_error) if SESSION.bootstrap_error else None,
            "note": "libpince bootstraps lazily on the first engine tool call",
        }
    else:
        with ENGINE_LOCK:
            snapshot = STATE.snapshot(pince.debugcore)
        target = None
        if snapshot.pid != -1:
            name = None
            try:
                name = pince.utils.get_process_name(snapshot.pid) or None
            except Exception:  # noqa: BLE001 — cosmetic, never fail the dashboard
                name = None
            target = {"pid": snapshot.pid, "name": name}
        response["state"] = str(snapshot.state)
        response["target"] = target
        response["gdb_initialized"] = snapshot.gdb_initialized
        response["libpince"] = {
            "bootstrapped": True,
            "source": str(getattr(pince, "libpince_dir", None)),
        }

    response["scan"] = {
        "status": SCAN_MANAGER.status(),
        "session_active": SCAN_MANAGER.session_active(),
        "last_match_count": SCAN_MANAGER.last_count(),
    }
    freeze_stats = FREEZE_MANAGER.stats()
    response["freeze"] = freeze_stats
    response["table"] = {
        "records": freeze_stats["total"],
        "last_path": TABLE_MANAGER.last_path,
        "last_format": TABLE_MANAGER.last_format,
    }
    return response
