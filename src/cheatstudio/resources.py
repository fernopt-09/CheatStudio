"""MCP resources: one-call context snapshots for LLM clients.

Resources are the "look before you act" surface: a client can poll them
without the tool-call ceremony. Every payload is JSON and produced by the
same code paths as the tools (so resources and tools never disagree), and a
failing probe degrades to a JSON error payload instead of raising at the
transport.

``env://status`` is cached for a minute — its full check runs gdb probes and
a libpince bootstrap, which is far too heavy for a client that polls.
"""

from __future__ import annotations

import json
import threading
import time

from cheatstudio.errors import error_result
from cheatstudio.tools.environment import _collect
from cheatstudio.tools.freeze import _freeze_list
from cheatstudio.tools.server_state import _get_server_state

_ENV_TTL_SECONDS = 60.0
_env_cache = {"payload": None, "ts": 0.0}
_env_lock = threading.Lock()


def _resource_json(fn, **kwargs) -> str:
    """Run a resource producer and turn any failure into a JSON payload."""
    try:
        return json.dumps(fn(**kwargs))
    except Exception as exc:  # noqa: BLE001 — resources must always answer
        return json.dumps(error_result(exc))


def _env_status() -> dict:
    """check_environment with a 60 s TTL cache (it probes gdb + bootstraps)."""
    from cheatstudio.bridge import get_bridge_client, is_standalone

    with _env_lock:
        cached = _env_cache["payload"]
        if cached is not None and time.monotonic() - _env_cache["ts"] < _ENV_TTL_SECONDS:
            return cached
    payload = None
    if not is_standalone():
        bridge = get_bridge_client()
        if bridge.is_engine_alive():
            try:
                res = bridge.client.call("check_environment", timeout=5.0)
                if isinstance(res, dict):
                    payload = res
            except Exception:
                pass
    if payload is None:
        try:
            payload = _collect()
        except Exception as exc:  # noqa: BLE001 — diagnostics must never raise
            payload = error_result(exc)
    with _env_lock:
        _env_cache["payload"] = payload
        _env_cache["ts"] = time.monotonic()
    return payload


def _fetch_server_state() -> dict:
    from cheatstudio.bridge import get_bridge_client, is_standalone

    if is_standalone():
        return _get_server_state()
    bridge = get_bridge_client()
    if bridge.is_engine_alive():
        try:
            res = bridge.client.call("get_server_state", timeout=2.0)
            if isinstance(res, dict) and res.get("success") is not False:
                return res
        except Exception:
            pass
    return _get_server_state()


def _fetch_table_state() -> dict:
    from cheatstudio.bridge import get_bridge_client, is_standalone

    if is_standalone():
        return _freeze_list()
    bridge = get_bridge_client()
    if bridge.is_engine_alive():
        try:
            res = bridge.client.call("freeze_list", timeout=2.0)
            if isinstance(res, dict) and res.get("success") is not False:
                return res
        except Exception:
            pass
    return _freeze_list()


def register(mcp) -> None:
    @mcp.resource(
        "state://current",
        name="server_state",
        title="Current server state",
        mime_type="application/json",
        description="Snapshot of get_server_state(): attached target, state "
        "machine position, scan session, freeze registry and last table file.",
    )
    def state_resource() -> str:
        return _resource_json(_fetch_server_state)

    @mcp.resource(
        "table://current",
        name="current_table",
        title="Current cheat table",
        mime_type="application/json",
        description="The freeze registry: every entry with address, type, "
        "target value, freeze mode and enabled flag (same shape as freeze_list).",
    )
    def table_resource() -> str:
        return _resource_json(_fetch_table_state)

    @mcp.resource(
        "env://status",
        name="environment_status",
        title="Environment status",
        mime_type="application/json",
        description="check_environment() result, cached for 60 s: PINCE "
        "discovery, libpince import health, gdb, libmemscan, ptrace privileges.",
    )
    def env_resource() -> str:
        return _resource_json(_env_status)
