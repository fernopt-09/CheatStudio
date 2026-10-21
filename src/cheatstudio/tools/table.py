"""Cheat table tools: save/load the freeze registry as native JSON, CE .CT or PINCE .pct.

The table IS the freeze registry (see cheatstudio.table): table_save
serializes the current FreezeManager entries, table_load/import_* replace
them. Loading never requires an attached target — entries resolve their
addresses through the live session when one exists (falling back to the
stored address), and adopt the current memory value CE-style when the file
carries none; entries that end up without a usable address or value are
imported disabled with a warning instead of failing the whole load.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

from cheatstudio.errors import CheatStudioError, safe_tool
from cheatstudio.freeze import (
    FREEZE_MANAGER,
    FREEZE_TYPES,
    SUPPORTED_TYPES,
    FreezeEntry,
    parse_typed_value,
    read_current_value,
)
from cheatstudio.session import ENGINE_LOCK, SESSION
from cheatstudio.settings import fix_ownership
from cheatstudio.state import STATE, TargetState
from cheatstudio.table import TABLE_MANAGER, ce_table, pince_table
from cheatstudio.utils.addrparse import resolve_address

log = logging.getLogger(__name__)


def register(mcp) -> None:
    @mcp.tool
    def table_save(path: str) -> dict:
        """Save the current table (freeze entries) to a file.

        The extension picks the format: .ct -> Cheat Engine XML, .pct -> PINCE
        session JSON, anything else -> cheatstudio native JSON (lossless).
        """
        with ENGINE_LOCK:
            return _table_save(SESSION.pince, path=path)

    @mcp.tool
    def table_load(path: str) -> dict:
        """Load a table file, replacing the current entries (autodetects format).

        Accepts cheatstudio JSON, Cheat Engine .CT and PINCE .pct. Works
        without an attached target: addresses resolve against the live session
        when one exists; entries without a usable value are imported disabled.
        """
        with ENGINE_LOCK:
            return _table_load(SESSION.pince, path=path)

    @mcp.tool
    def table_import_ce(path: str) -> dict:
        """Import a Cheat Engine .CT (XML) file explicitly (no autodetect)."""
        with ENGINE_LOCK:
            return _table_import_ce(SESSION.pince, path=path)

    @mcp.tool
    def table_import_pince(path: str) -> dict:
        """Import a PINCE .pct (JSON) file explicitly (no autodetect)."""
        with ENGINE_LOCK:
            return _table_import_pince(SESSION.pince, path=path)

    @mcp.tool
    def table_clear() -> dict:
        """Remove every table entry (the freeze registry) in one step."""
        with ENGINE_LOCK:
            return _table_clear()


@safe_tool
def _table_save(pince, path: str) -> dict:
    entries = FREEZE_MANAGER.entries()
    process_name = _target_name(pince)
    saved = TABLE_MANAGER.save(entries, str(path), process_name)
    settings = SESSION.settings
    if settings.is_root and settings.sudo_user:
        fix_ownership(Path(saved["path"]), settings.sudo_user)
    return {
        "success": True,
        "path": saved["path"],
        "format": saved["format"],
        "count": saved["count"],
        "message": (
            "native JSON round-trips losslessly; .ct/.pct exports carry "
            "addresses and types only (values are re-adopted from memory on load)"
        ),
    }


def _target_name(pince) -> str:
    if pince is None:
        return ""
    try:
        pid = pince.debugcore.currentpid
        return pince.utils.get_process_name(pid) if pid != -1 else ""
    except Exception:  # noqa: BLE001 — cosmetic field, never fail a save over it
        return ""


@safe_tool
def _table_load(pince, path: str) -> dict:
    format_name, raw_entries, warnings = TABLE_MANAGER.load(str(path))
    return _apply_raw_entries(pince, format_name, str(path), raw_entries, warnings)


@safe_tool
def _table_import_ce(pince, path: str) -> dict:
    text = _read_text(path)
    entries, warnings = ce_table.parse_ce_table(text)
    return _apply_raw_entries(pince, "ce", str(path), entries, warnings)


@safe_tool
def _table_import_pince(pince, path: str) -> dict:
    try:
        content = json.loads(_read_text(path))
    except ValueError as exc:
        raise CheatStudioError(
            f"{path} is not valid JSON: {exc}", "table_import_pince expects a .pct JSON file"
        ) from exc
    entries, warnings = pince_table.parse_pince_table(content)
    return _apply_raw_entries(pince, "pince", str(path), entries, warnings)


def _read_text(path: str) -> str:
    try:
        return Path(path).read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise CheatStudioError(
            f"cannot read table file {path}: {exc}",
            "check the path and permissions (files written by root PINCE need chown)",
        ) from exc


@safe_tool
def _table_clear() -> dict:
    count = len(FREEZE_MANAGER.entries())
    FREEZE_MANAGER.clear()
    TABLE_MANAGER.clear_last()
    return {"success": True, "removed": count, "message": "table cleared"}


def _apply_raw_entries(
    pince, format_name: str, path: str, raw_entries: list[dict], warnings: list[str]
) -> dict:
    """Resolve + value-adopt raw entries, then swap them into the freeze registry."""
    attached_pid = None
    if pince is not None:
        snapshot = STATE.snapshot(pince.debugcore)
        if snapshot.state not in (TargetState.NO_TARGET, TargetState.PHASED_OUT):
            attached_pid = snapshot.pid

    new_entries: list[FreezeEntry] = []
    for raw in raw_entries:
        entry, entry_warnings = _materialize_entry(raw, attached_pid, pince)
        warnings.extend(entry_warnings)
        if entry is not None:
            new_entries.append(entry)

    FREEZE_MANAGER.clear()
    FREEZE_MANAGER.replace_entries(new_entries)
    if pince is not None:
        FREEZE_MANAGER.set_target(attached_pid)
    if attached_pid is not None and any(entry.enabled for entry in new_entries):
        FREEZE_MANAGER.start()
    TABLE_MANAGER.last_path = path
    TABLE_MANAGER.last_format = format_name

    enabled_count = sum(1 for entry in new_entries if entry.enabled)
    return {
        "success": True,
        "format": format_name,
        "path": path,
        "imported": len(new_entries),
        "enabled": enabled_count,
        "disabled": len(new_entries) - enabled_count,
        "warnings": warnings,
    }


def _materialize_entry(
    raw: dict, attached_pid: int | None, pince
) -> tuple[FreezeEntry | None, list[str]]:
    warnings: list[str] = []
    description = str(raw.get("description", "")) or "imported entry"
    type_name = raw.get("type_name")
    if type_name not in SUPPORTED_TYPES:
        warnings.append(f"{description!r}: unsupported type {type_name!r}, skipped")
        return None, warnings

    freeze_type = raw.get("freeze_type", "default")
    if freeze_type not in FREEZE_TYPES:
        warnings.append(f"{description!r}: unknown freeze_type {freeze_type!r}, using 'default'")
        freeze_type = "default"

    address = raw.get("resolved_address")
    if pince is not None and raw.get("address_expr"):
        try:
            resolved = resolve_address(raw["address_expr"], pince)
            address = resolved.address
        except CheatStudioError as exc:
            warnings.append(
                f"{description!r}: address {raw['address_expr']!r} did not "
                f"resolve now ({exc}); using the stored one"
            )
    if address is None:
        address = 0
        warnings.append(f"{description!r}: no address available, entry disabled")

    parsed_value = None
    target_value = raw.get("target_value")
    if target_value is not None:
        try:
            parsed_value = parse_typed_value(type_name, target_value)
        except CheatStudioError as exc:
            warnings.append(f"{description!r}: value {target_value!r} rejected ({exc})")
    if parsed_value is None and attached_pid is not None and type_name != "bytes":
        # CE-style adoption: no stored value -> take whatever the target holds now.
        parsed_value = read_current_value(attached_pid, address, type_name)

    enabled = raw.get("enabled")
    if parsed_value is None:
        parsed_value = "" if type_name == "string" else 0
        if enabled is not False:
            warnings.append(
                f"{description!r}: no value available "
                f"(attach a target or store one in the table), entry disabled"
            )
        enabled = False
    elif enabled is None:
        enabled = True

    entry = FreezeEntry(
        description=description,
        address_expr=str(raw.get("address_expr", "")),
        resolved_address=address,
        type_name=type_name,
        target_value=parsed_value,
        offsets=[int(offset) for offset in raw.get("offsets") or []],
        freeze_type=freeze_type,
        enabled=bool(enabled),
    )
    return entry, warnings
