"""Freeze tools over the FreezeManager registry (see cheatstudio.freeze).

Every tool that resolves addresses or touches the target takes ENGINE_LOCK;
the freeze worker itself deliberately does not (pure /proc/<pid>/mem I/O).
The reset hook lives in freeze.py: a target switch/detach stops the worker
and clears the registry — stale addresses are meaningless on a new target.
"""

from __future__ import annotations

import logging

from cheatstudio.errors import CheatStudioError, require_attached, safe_tool
from cheatstudio.freeze import (
    FREEZE_MANAGER,
    FREEZE_TYPES,
    SUPPORTED_TYPES,
    FreezeEntry,
    parse_typed_value,
)
from cheatstudio.session import ENGINE_LOCK, SESSION
from cheatstudio.state import STATE
from cheatstudio.utils.addrparse import resolve_address

log = logging.getLogger(__name__)


def register(mcp) -> None:
    @mcp.tool
    def freeze_add(
        addr: str,
        type: str,
        value,
        offsets: list[int] | None = None,
        description: str = "",
        freeze_type: str = "default",
        enable: bool = True,
    ) -> dict:
        """Freeze a value at addr (CE 'freeze'): hold, allow_increase or allow_decrease.

        addr is a hex address, module+offset or gdb expression (resolved once,
        now). offsets is an optional list of pointer offsets for dynamic values.
        type: int8..int64, uint8..uint64, float, double, string, bytes.
        freeze_type 'default' rewrites the target value every 100 ms;
        'allow_increase' only writes while the game value is below the target
        (value may grow, never shrink), 'allow_decrease' is the mirror. The
        freeze worker keeps running server-side until the target changes.
        """
        with ENGINE_LOCK:
            return _freeze_add(
                SESSION.get_pince(),
                addr=addr,
                type=type,
                value=value,
                offsets=offsets,
                description=description,
                freeze_type=freeze_type,
                enable=enable,
            )

    @mcp.tool
    def freeze_remove(id: str) -> dict:
        """Remove a freeze entry by id (see freeze_list for the ids)."""
        with ENGINE_LOCK:
            return _freeze_remove(id)

    @mcp.tool
    def freeze_list() -> dict:
        """List freeze entries: id, description, address, type, value, mode, enabled."""
        return _freeze_list()

    @mcp.tool
    def freeze_set_value(id: str, value) -> dict:
        """Change the target value of an existing freeze entry."""
        return _freeze_set_value(id, value)

    @mcp.tool
    def freeze_toggle(id: str, enabled: bool | None = None) -> dict:
        """Enable/disable a freeze entry; enabled=None flips the current state."""
        return _freeze_toggle(id, enabled)


def _serialize_entry(entry: FreezeEntry) -> dict:
    data = entry.to_json()
    data["address"] = hex(entry.resolved_address)
    return data


@safe_tool
def _freeze_add(
    pince,
    addr,
    type,
    value,
    offsets=None,
    description="",
    freeze_type="default",
    enable=True,
) -> dict:
    snapshot = STATE.snapshot(pince.debugcore)
    require_attached(snapshot)

    type_name = str(type).strip().lower()
    if type_name not in SUPPORTED_TYPES:
        raise CheatStudioError(
            f"unknown freeze type '{type_name}'",
            f"supported types: {', '.join(SUPPORTED_TYPES)}",
        )
    freeze_type_name = str(freeze_type).strip().lower()
    if freeze_type_name not in FREEZE_TYPES:
        raise CheatStudioError(
            f"unknown freeze_type '{freeze_type_name}'",
            f"supported freeze types: {', '.join(FREEZE_TYPES)}",
        )
    if freeze_type_name != "default" and type_name not in (
        "int8",
        "uint8",
        "int16",
        "uint16",
        "int32",
        "uint32",
        "int64",
        "uint64",
        "float",
        "double",
    ):
        raise CheatStudioError(
            f"freeze_type '{freeze_type_name}' needs a numeric type, got '{type_name}'",
            "string/bytes entries only support freeze_type 'default'",
        )
    parsed_value = parse_typed_value(type_name, value)
    offsets_list = [int(x) for x in (offsets or [])]

    resolved = resolve_address(addr, pince)
    entry = FREEZE_MANAGER.add(
        FreezeEntry(
            description=str(description or f"freeze @ {hex(resolved.address)}"),
            # the ORIGINAL expression travels with the entry: it is what
            # re-resolves on a table reload (gdb symbol strings may not).
            address_expr=str(addr),
            resolved_address=resolved.address,
            offsets=offsets_list,
            type_name=type_name,
            target_value=parsed_value,
            freeze_type=freeze_type_name,
            enabled=bool(enable),
        )
    )
    FREEZE_MANAGER.set_target(pince.debugcore.currentpid)
    FREEZE_MANAGER.start()
    return {
        "success": True,
        "id": entry.id,
        "address": hex(resolved.address),
        "symbol": resolved.symbol,
        "offsets": offsets_list,
        "type": type_name,
        "value": parsed_value,
        "freeze_type": freeze_type_name,
        "enabled": entry.enabled,
        "message": "freeze active: re-applied every 100 ms until the target changes",
    }


@safe_tool
def _freeze_remove(entry_id: str) -> dict:
    if not FREEZE_MANAGER.remove(str(entry_id)):
        raise CheatStudioError(
            f"no freeze entry '{entry_id}'", "call freeze_list to see the current entries"
        )
    return {"success": True, "removed": entry_id}


@safe_tool
def _freeze_list() -> dict:
    entries = [_serialize_entry(entry) for entry in FREEZE_MANAGER.entries()]
    return {"success": True, "count": len(entries), "entries": entries}


@safe_tool
def _freeze_set_value(entry_id: str, value) -> dict:
    entry = FREEZE_MANAGER.set_value(str(entry_id), value)
    return {
        "success": True,
        "id": entry.id,
        "value": entry.target_value,
        "message": "the new value is applied within 100 ms",
    }


@safe_tool
def _freeze_toggle(entry_id: str, enabled) -> dict:
    entry = FREEZE_MANAGER.toggle(str(entry_id), enabled)
    return {
        "success": True,
        "id": entry.id,
        "enabled": entry.enabled,
    }
