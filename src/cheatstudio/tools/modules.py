"""Module/map exploration tools: module list, region info, expression resolve.

These read ``/proc/<pid>/maps`` directly (no gdb), so they work on RUNNING
targets; ``resolve_expression`` may briefly pause a RUNNING target when the
expression needs gdb evaluation.
"""

from __future__ import annotations

import logging
import os

from cheatstudio.errors import CheatStudioError, require_attached, safe_tool
from cheatstudio.session import ENGINE_LOCK, SESSION
from cheatstudio.state import STATE
from cheatstudio.utils.addrparse import resolve_address

log = logging.getLogger(__name__)


def register(mcp) -> None:
    @mcp.tool
    def list_modules() -> dict:
        """List loaded modules of the attached target: name, load base and on-disk path.

        Bases are computed from /proc/<pid>/maps (start - file offset), sorted
        by base address. Works while the target runs.
        """
        with ENGINE_LOCK:
            return _list_modules(SESSION.get_pince())

    @mcp.tool
    def get_region_info(addr: str) -> dict:
        """Describe the memory region containing addr: start/end, size, permissions
        (r-xp style), backing file and region index.

        The primary tool to answer "is this address readable/writable?" and to
        diagnose failed reads/writes.
        """
        with ENGINE_LOCK:
            return _get_region_info(SESSION.get_pince(), addr=addr)

    @mcp.tool
    def resolve_expression(expr: str) -> dict:
        """Resolve an address expression explicitly: hex/decimal number,
        module+offset ("libc.so.6+0x1234") or a gdb expression ("main", "$rip+8").

        Returns the numeric address, the gdb symbol name when available and the
        raw evaluation. A RUNNING target is briefly paused for gdb expressions.
        """
        with ENGINE_LOCK:
            return _resolve_expression(SESSION.get_pince(), expr=expr)


@safe_tool
def _list_modules(pince) -> dict:
    debugcore = pince.debugcore
    snapshot = STATE.snapshot(debugcore)
    require_attached(snapshot)

    modules: dict[str, int] = {}
    for start, _end, _perms, offset, _device, _inode, path in pince.utils.get_regions(
        debugcore.currentpid
    ):
        if not path:
            continue
        base = int(start, 16) - int(offset, 16)
        if path not in modules or base < modules[path]:
            modules[path] = base
    entries = [
        {"name": os.path.basename(path), "base": hex(base), "path": path}
        for path, base in modules.items()
    ]
    entries.sort(key=lambda entry: int(entry["base"], 16))
    return {"success": True, "modules": entries, "count": len(entries)}


@safe_tool
def _get_region_info(pince, addr) -> dict:
    debugcore = pince.debugcore
    snapshot = STATE.snapshot(debugcore)
    require_attached(snapshot)

    resolved = resolve_address(addr, pince)
    info = pince.utils.get_region_info(debugcore.currentpid, resolved.address)
    if info is None:
        raise CheatStudioError(
            f"{hex(resolved.address)} is not inside any mapped region "
            f"of pid {debugcore.currentpid}",
            "call list_modules and pick an address inside a module base range",
        )
    start, end, perms, file_name, region_index = info
    return {
        "success": True,
        "address": hex(resolved.address),
        "start": _normalize_hex(start),
        "end": _normalize_hex(end),
        "size": int(end, 16) - int(start, 16),
        "permissions": perms,
        "file_name": file_name,
        "region_index": region_index,
        "symbol": resolved.symbol,
    }


@safe_tool
def _resolve_expression(pince, expr) -> dict:
    snapshot = STATE.snapshot(pince.debugcore)
    require_attached(snapshot)
    resolved = resolve_address(expr, pince)
    return {
        "success": True,
        "expr": str(expr),
        "address": hex(resolved.address),
        "symbol": resolved.symbol,
        "evaluated": resolved.evaluated,
    }


def _normalize_hex(text: str) -> str:
    return hex(int(str(text).strip(), 16))
