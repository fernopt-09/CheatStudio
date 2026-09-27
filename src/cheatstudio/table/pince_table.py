"""PINCE cheat table (.pct) import/export.

Verified against PINCE 0.10.2 (GUI/Session/session.py + libpince/typedefs.py):

- A .pct file is a JSON dict ``{version, notes, bookmarks, address_tree,
  process_name[, structures]}`` — or, for legacy sessions, a bare list that
  v1 migrated from. We accept both.
- ``address_tree`` is a tree of records ``[description, address, value_type,
  children]`` (5-element records carry a script dict before the children;
  script rows are skipped — they are Libpince Engine scripts, not values).
- ``address`` is ``None``, a str/int expression, or a
  ``[base, offsets]`` pair that PINCE deserializes into
  ``PointerChainRequest(base, offsets)`` — offsets in NATURAL order (unlike
  CE XML), the last one added-not-dereferenced.
- ``value_type`` is the serialized ValueType ``[type_id, length,
  zero_terminate, value_repr[, endian]]``; ids 0-3 are unsigned ints of 8/16/
  32/64 bits (``value_repr == 1`` marks them signed), 4/5 are float/double,
  6-9 strings, 10 a byte array; 11/12 (struct/bitfield) are not supported.
"""

from __future__ import annotations

from cheatstudio.errors import CheatStudioError

_PINCE_INT_BITS = {0: 8, 1: 16, 2: 32, 3: 64}
_VALUE_REPR_SIGNED = 1
_MAX_TREE_DEPTH = 32


def parse_pince_table(content) -> tuple[list[dict], list[str]]:
    """Parse loaded .pct JSON into raw entry dicts. Returns (entries, warnings)."""
    if isinstance(content, list):  # legacy (pre-v1) session: a bare record list
        records, warnings = [], []
        _walk_records(content, records, warnings, 0)
        return records, warnings
    if not isinstance(content, dict) or "address_tree" not in content:
        raise CheatStudioError(
            "not a PINCE table: no 'address_tree' key",
            "table_import_pince expects the JSON content of a .pct file",
        )
    records, warnings = [], []
    _walk_records(content.get("address_tree") or [], records, warnings, 0)
    return records, warnings


def _walk_records(records, out: list[dict], warnings: list[str], depth: int) -> None:
    if depth > _MAX_TREE_DEPTH:
        warnings.append(".pct address_tree nested deeper than 32 levels; remainder skipped")
        return
    for record in records:
        if not isinstance(record, list) or len(record) < 4:
            warnings.append(f"malformed .pct record {record!r}, skipped")
            continue
        description, address, value_type, children = record[0], record[1], record[2], record[-1]

        if isinstance(children, list) and children:
            _walk_records(children, out, warnings, depth + 1)

        type_name = _value_type_to_name(value_type, description, warnings)
        if type_name is None:
            continue
        address_expr, offsets = _address_to_expr(address, description, warnings)
        if address_expr is None:
            continue

        out.append(
            {
                "description": str(description) or f"PINCE entry @ {address_expr}",
                "address_expr": address_expr,
                "resolved_address": None,
                "offsets": offsets,
                "type_name": type_name,
                "target_value": None,  # .pct stores no values; adopt from memory
                "freeze_type": "default",
                "enabled": None,
            }
        )


def _value_type_to_name(value_type, description: str, warnings: list[str]) -> str | None:
    if not isinstance(value_type, list) or len(value_type) < 4:
        warnings.append(f"entry {description!r}: malformed value type, skipped")
        return None
    type_id = value_type[0]
    value_repr = value_type[3]
    if type_id in _PINCE_INT_BITS:
        signedness = "int" if value_repr == _VALUE_REPR_SIGNED else "uint"
        return f"{signedness}{_PINCE_INT_BITS[type_id]}"
    if type_id == 4:
        return "float"
    if type_id == 5:
        return "double"
    if type_id in (6, 7, 8, 9):
        return "string"
    if type_id == 10:
        return "bytes"
    warnings.append(f"entry {description!r}: .pct type id {type_id} is not supported, skipped")
    return None


def _address_to_expr(
    address, description: str, warnings: list[str]
) -> tuple[str | None, list[int]]:
    if address is None:
        return None, []
    if isinstance(address, (list, tuple)):
        if len(address) != 2 or not isinstance(address[1], (list, tuple)):
            warnings.append(f"entry {description!r}: malformed pointer chain, skipped")
            return None, []
        base, offsets = address
        try:
            offset_list = [
                int(offset, 0) if isinstance(offset, str) else int(offset) for offset in offsets
            ]
            base_expr = str(base) if isinstance(base, str) else hex(int(base))
        except (TypeError, ValueError):
            warnings.append(f"entry {description!r}: malformed pointer chain, skipped")
            return None, []
        return base_expr, offset_list
    if isinstance(address, str):
        return address, []
    try:
        return hex(int(address)), []
    except (TypeError, ValueError):
        warnings.append(f"entry {description!r}: malformed address {address!r}, skipped")
        return None, []


def render_pince_table(entries: list[dict], process_name: str = "") -> dict:
    """Render raw entry dicts as .pct-shaped JSON (round-trips through parse)."""
    tree = [_entry_to_record(entry) for entry in entries]
    return {
        "version": 3,
        "notes": "",
        "bookmarks": {},
        "address_tree": tree,
        "process_name": process_name,
        "structures": {},
    }


def _entry_to_record(entry: dict) -> list:
    value_type = _name_to_value_type(entry["type_name"])
    if entry.get("offsets"):
        address: tuple | str = (entry["address_expr"], list(entry["offsets"]))
    else:
        address = entry["address_expr"]
    return [entry.get("description", ""), address, value_type, []]


def _name_to_value_type(type_name: str) -> list:
    int_id_by_bits = {8: 0, 16: 1, 32: 2, 64: 3}
    if type_name.startswith("uint"):
        bits = int(type_name[4:])
        return [int_id_by_bits[bits], bits // 8, False, 0]
    if type_name.startswith("int"):
        bits = int(type_name[3:])
        return [int_id_by_bits[bits], bits // 8, False, _VALUE_REPR_SIGNED]
    if type_name == "float":
        return [4, 4, False, 0]
    if type_name == "double":
        return [5, 8, False, 0]
    if type_name == "string":
        return [7, 10, True, 0]  # utf-8, length 10, zero-terminated (PINCE defaults)
    return [10, 16, False, 0]  # byte array, 16 bytes
