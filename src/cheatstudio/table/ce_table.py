"""Cheat Engine cheat table (.CT) import/export.

CE stores tables as XML: ``<CheatTable><CheatEntries><CheatEntry>...``. Two
format quirks matter here:

- **Offsets are reversed.** The first ``<Offset>`` tag is the LAST offset
  applied (the one closest to the final value); we flip them into the natural
  order our pointer chains use (base first, last offset added-not-dereferenced).
- **Numbers are hex without a prefix.** ``game.exe+12345`` means +0x12345 and a
  bare ``1AF`` address means 0x1AF; ``_ce_address_to_expr`` rewrites both into
  the canonical ``0x``-prefixed form the rest of cheatstudio expects.

Group entries (nested ``<CheatEntries>`` without an address) are flattened:
their children are imported as top-level records. Descriptions arrive
quote-wrapped (``"Player Health"``) and are unwrapped.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET

from cheatstudio.errors import CheatStudioError

# CE VariableType -> cheatstudio type name (per the T6 spec).
CE_TYPE_MAP = {
    "Byte": "uint8",
    "1 Byte": "uint8",
    "2 Bytes": "int16",
    "4 Bytes": "int32",
    "8 Bytes": "int64",
    "Float": "float",
    "Double": "double",
    "String": "string",
    "Array of byte": "bytes",
}
CE_TYPE_MAP_REVERSE = {
    "int8": "Byte",
    "uint8": "Byte",
    "int16": "2 Bytes",
    "uint16": "2 Bytes",
    "int32": "4 Bytes",
    "uint32": "4 Bytes",
    "int64": "8 Bytes",
    "uint64": "8 Bytes",
    "float": "Float",
    "double": "Double",
    "string": "String",
    "bytes": "Array of byte",
}

_MODULE_OFFSET_RE = re.compile(r"^(?P<module>[^+]+\+)?(?P<offset>0[xX][0-9a-fA-F]+|[0-9a-fA-F]+)$")


def parse_ce_table(text: str) -> tuple[list[dict], list[str]]:
    """Parse CE .CT XML into raw entry dicts. Returns (entries, warnings)."""
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise CheatStudioError(
            f"not a valid Cheat Engine table (XML parse error: {exc})",
            "table_import_ce expects the XML content of a .CT file",
        ) from exc
    if root.tag != "CheatTable":
        raise CheatStudioError(
            f"not a Cheat Engine table: root element is <{root.tag}>",
            "table_import_ce expects a .CT file with a <CheatTable> root",
        )

    entries: list[dict] = []
    warnings: list[str] = []
    top = root.find("CheatEntries")
    if top is None:
        return entries, warnings
    _walk_ce_entries(top, entries, warnings, depth=0)
    return entries, warnings


def _walk_ce_entries(
    container: ET.Element, out: list[dict], warnings: list[str], depth: int
) -> None:
    if depth > 32:
        warnings.append("CE table nested deeper than 32 levels; remaining entries skipped")
        return
    for node in container.findall("CheatEntry"):
        description = _strip_quotes(_text(node, "Description") or "")
        variable_type = (_text(node, "VariableType") or "").strip()
        address_text = (_text(node, "Address") or "").strip()
        children = node.find("CheatEntries")

        # Group headers (nested <CheatEntries>) are flattened: their children
        # are imported as top-level records regardless of the group's own type.
        if children is not None:
            _walk_ce_entries(children, out, warnings, depth + 1)

        type_name = CE_TYPE_MAP.get(variable_type)
        if type_name is None:
            if children is None or len(children) == 0:
                # groups with unknown types only warn about the group
                warnings.append(
                    f"entry {description!r}: VariableType {variable_type!r} is not "
                    "supported, skipped"
                )
            continue
        if not address_text:
            warnings.append(f"entry {description!r}: no <Address>, skipped")
            continue

        offsets_text = node.find("Offsets")
        offsets = []
        if offsets_text is not None:
            raw = [
                (_text(offset_node, None) or "").strip()
                for offset_node in offsets_text.findall("Offset")
            ]
            try:
                # CE lists offsets innermost-first; flip into natural order.
                offsets = [int(text, 16) for text in reversed(raw)]
            except ValueError as exc:
                warnings.append(f"entry {description!r}: bad offset value ({exc}), skipped")
                continue

        value_text = _text(node, "Value")
        out.append(
            {
                "description": description or f"CE entry @ {address_text}",
                "address_expr": _ce_address_to_expr(address_text),
                "resolved_address": None,
                "offsets": offsets,
                "type_name": type_name,
                "target_value": value_text,
                "freeze_type": "default",
                "enabled": None,  # resolve at import time
            }
        )


def render_ce_table(entries: list[dict]) -> str:
    """Render raw entry dicts (same shape parse_ce_table emits) as CE .CT XML."""
    table = ET.Element("CheatTable", {"CheatEngineVersion": "7.5"})
    container = ET.SubElement(table, "CheatEntries")
    for entry in entries:
        node = ET.SubElement(container, "CheatEntry")
        ET.SubElement(node, "ID").text = str(entry.get("row_id", 0))
        ET.SubElement(node, "Description").text = f'"{entry.get("description", "")}"'
        ET.SubElement(node, "VariableType").text = CE_TYPE_MAP_REVERSE[entry["type_name"]]
        ET.SubElement(node, "Address").text = _ce_address_from_expr(entry["address_expr"])
        offsets = entry.get("offsets") or []
        if offsets:
            offsets_node = ET.SubElement(node, "Offsets")
            for offset in reversed(offsets):  # back to CE's innermost-first order
                ET.SubElement(offsets_node, "Offset").text = f"{offset:X}"
    ET.indent(table)
    return '<?xml version="1.0" encoding="utf-8"?>\n' + ET.tostring(table, encoding="unicode")


def _text(node: ET.Element, tag: str | None) -> str | None:
    child = node.find(tag) if tag is not None else node
    if child is None:
        return None
    return child.text


def _strip_quotes(text: str) -> str:
    if len(text) >= 2 and text.startswith('"') and text.endswith('"'):
        return text[1:-1]
    return text


def _ce_address_to_expr(address: str) -> str:
    """Normalize a CE address string into cheatstudio's 0x-prefixed form."""
    match = _MODULE_OFFSET_RE.match(address.strip())
    if match is None:  # symbols, registers, anything else: pass through
        return address.strip()
    module = match["module"] or ""
    offset = match["offset"]
    if offset.lower().startswith("0x"):
        return module + offset
    return f"{module}0x{offset}"


def _ce_address_from_expr(expr: str) -> str:
    """Convert a cheatstudio address expression into CE's unprefixed-hex style."""
    expr = expr.strip()
    match = _MODULE_OFFSET_RE.match(expr)
    if match is None:
        return expr  # gdb expressions travel as-is; CE may or may not resolve them
    module = match["module"] or ""
    offset = match["offset"]
    if offset.lower().startswith("0x"):
        offset = offset[2:]
    return module + offset
