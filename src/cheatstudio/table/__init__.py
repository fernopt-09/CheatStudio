"""Cheat table management: native JSON plus Cheat Engine (.CT) and PINCE (.pct).

The table IS the freeze registry: :class:`~cheatstudio.freeze.FreezeManager`
owns the live entries, and this package persists / restores them. Three
formats are supported:

- **cheatstudio-table** (native JSON, default): a lossless dump of every
  entry, including resolved addresses and freeze types.
- **Cheat Engine .CT** (XML): imported with offset-order and hex-notation
  fixes (see table/ce_table.py); exported best-effort back.
- **PINCE .pct** (JSON): the address_tree/bookmarks session format.

Format detection on load is content-based (XML declaration → CE, JSON with
``address_tree`` → PINCE, JSON with ``entries`` → native); on save it follows
the file extension (``.ct`` → CE, ``.pct`` → PINCE, anything else → native).

Imports never require an attached target: entries whose address is an
expression and whose value is unknown get resolved/adopted by the tool layer
when a session exists, and stay disabled otherwise.
"""

from __future__ import annotations

import json
from pathlib import Path

from cheatstudio.errors import CheatStudioError
from cheatstudio.table import ce_table, pince_table

NATIVE_FORMAT = "cheatstudio-table"
NATIVE_VERSION = 1


def detect_format(data: bytes) -> str:
    """Content-based format sniffing: 'ce', 'pince' or 'cheatstudio-table'."""
    head = data[:512].lstrip()
    if head.startswith(b"\xef\xbb\xbf"):  # UTF-8 BOM, some CE versions emit it
        head = head[3:].lstrip()
    if head.startswith(b"<?xml") or b"<CheatTable" in data[:1024]:
        return "ce"
    try:
        content = json.loads(data)
    except (ValueError, UnicodeDecodeError) as exc:
        raise CheatStudioError(
            f"unrecognized table file: {exc}",
            "tables must be cheatstudio JSON, a Cheat Engine .CT XML or a PINCE .pct file",
        ) from exc
    if isinstance(content, dict):
        if "address_tree" in content:
            return "pince"
        if content.get("format") == NATIVE_FORMAT or "entries" in content:
            return NATIVE_FORMAT
    raise CheatStudioError(
        "unrecognized table file structure",
        "tables must be cheatstudio JSON, a Cheat Engine .CT XML or a PINCE .pct file",
    )


def entry_to_raw(entry) -> dict:
    """FreezeEntry -> the raw dict shape every parser produces/consumes."""
    return {
        "description": entry.description,
        "address_expr": entry.address_expr,
        "resolved_address": entry.resolved_address,
        "offsets": list(entry.offsets),
        "type_name": entry.type_name,
        "target_value": entry.target_value,
        "freeze_type": entry.freeze_type,
        "enabled": entry.enabled,
    }


class TableManager:
    """File I/O for the freeze registry plus a record of the last table file."""

    def __init__(self) -> None:
        self.last_path: str | None = None
        self.last_format: str | None = None

    def save(self, entries: list, path: str, process_name: str = "") -> dict:
        """Serialize entries to ``path``; the extension picks the format."""
        raw = [entry_to_raw(entry) for entry in entries]
        suffix = Path(path).suffix.lower()
        if suffix == ".ct":
            format_name = "ce"
            text = '<?xml version="1.0" encoding="utf-8"?>\n' + ce_table.render_ce_table(raw)
            payload: bytes | str = text
        elif suffix == ".pct":
            format_name = "pince"
            payload = json.dumps(
                pince_table.render_pince_table(raw, process_name), indent=2
            )
        else:
            format_name = NATIVE_FORMAT
            payload = json.dumps(
                {
                    "format": NATIVE_FORMAT,
                    "version": NATIVE_VERSION,
                    "process_name": process_name,
                    "entries": [entry.to_json() for entry in entries],
                },
                indent=2,
            )
        target = Path(path)
        try:
            if isinstance(payload, str):
                target.write_text(payload, encoding="utf-8")
            else:
                target.write_bytes(payload)
        except OSError as exc:
            raise CheatStudioError(
                f"cannot write table to {path}: {exc}",
                "check the directory permissions (the server may run under sudo)",
            ) from exc
        self.last_path = str(target)
        self.last_format = format_name
        return {"format": format_name, "path": str(target), "count": len(raw)}

    def load(self, path: str) -> tuple[str, list[dict], list[str]]:
        """Read a table file, auto-detect the format.

        Returns (format, raw_entries, warnings); raises CheatStudioError on
        unreadable/unparseable files.
        """
        try:
            data = Path(path).read_bytes()
        except OSError as exc:
            raise CheatStudioError(
                f"cannot read table file {path}: {exc}",
                "check the path and permissions (files written by root PINCE need chown)",
            ) from exc
        format_name = detect_format(data)
        if format_name == "ce":
            entries, warnings = ce_table.parse_ce_table(data.decode("utf-8-sig"))
        elif format_name == "pince":
            entries, warnings = pince_table.parse_pince_table(json.loads(data))
        else:
            entries, warnings = _load_native(data)
        self.last_path = str(Path(path))
        self.last_format = format_name
        return format_name, entries, warnings

    def clear_last(self) -> None:
        self.last_path = None
        self.last_format = None


def _load_native(data: bytes) -> tuple[list[dict], list[str]]:
    content = json.loads(data)
    entries: list[dict] = []
    warnings: list[str] = []
    for raw in content.get("entries") or []:
        if not isinstance(raw, dict):
            warnings.append(f"skipping malformed native entry {raw!r}")
            continue
        address = raw.get("resolved_address")
        entries.append(
            {
                "description": str(raw.get("description", "")),
                "address_expr": str(raw.get("address_expr", "")),
                "resolved_address": int(address, 0) if isinstance(address, str) else address,
                "offsets": [int(offset) for offset in raw.get("offsets") or []],
                "type_name": str(raw.get("type_name", "int32")),
                "target_value": raw.get("target_value"),
                "freeze_type": str(raw.get("freeze_type", "default")),
                "enabled": raw.get("enabled"),
            }
        )
    return entries, warnings


TABLE_MANAGER = TableManager()

__all__ = [
    "NATIVE_FORMAT",
    "TABLE_MANAGER",
    "TableManager",
    "ce_table",
    "detect_format",
    "entry_to_raw",
    "pince_table",
]
