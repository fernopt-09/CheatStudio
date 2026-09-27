"""Unit tests for the PINCE .pct parser/renderer (format verified against
PINCE 0.10.2 GUI/Session/session.py + libpince/typedefs.py)."""

import pytest

from cheatstudio.errors import CheatStudioError
from cheatstudio.table import pince_table

# Serialized ValueType ids: 0..3 unsigned ints 8/16/32/64 (value_repr 1 = signed),
# 4 float, 5 double, 6..9 strings, 10 byte array, 11 struct, 12 bitfield.
SAMPLE = {
    "version": 3,
    "notes": "session notes are ignored",
    "bookmarks": {"1234": {"comment": "x", "symbol": "y", "address_region_details": {}}},
    "address_tree": [
        ["direct int", "pince+0x40", [2, 4, False, 0], []],
        ["signed int", 0x5000, [3, 8, False, 1], []],
        ["float direct", "0x6000", [4, 4, False, 0], []],
        [
            "pointer row",
            ["pince+0x1000", [0x18, 0x4C0]],  # PointerChainRequest: natural order
            [4, 4, False, 0],
            [["child of pointer", "0x7000", [5, 8, False, 0], []]],
        ],
        ["utf-8 string", "0x8000", [7, 10, True, 0], []],
        ["byte array", "0x9000", [10, 16, False, 0], []],
        ["struct row", "0xA000", [11, 16, False, 0], []],
        ["bitfield row", "0xB000", [12, 4, False, 0, 2], []],
        ["script row", None, [2, 4, False, 0], []],
    ],
    "process_name": "target",
}


def test_parse_v3_tree():
    entries, warnings = pince_table.parse_pince_table(SAMPLE)
    # struct/bitfield/script rows are skipped; everything else imports
    assert len(entries) == 7
    by_desc = {entry["description"]: entry for entry in entries}

    direct = by_desc["direct int"]
    assert direct["address_expr"] == "pince+0x40"
    assert direct["type_name"] == "uint32"
    assert direct["offsets"] == []
    assert direct["target_value"] is None  # .pct carries no values

    assert by_desc["signed int"]["type_name"] == "int64"  # value_repr 1 -> signed
    assert by_desc["signed int"]["address_expr"] == hex(0x5000)  # int -> hex str

    pointer = by_desc["pointer row"]
    assert pointer["address_expr"] == "pince+0x1000"
    assert pointer["offsets"] == [0x18, 0x4C0]  # natural order preserved

    # children flatten into top-level entries
    assert by_desc["child of pointer"]["type_name"] == "double"
    assert [entry["type_name"] for entry in entries if entry["description"] == "byte array"] == [
        "bytes"
    ]
    assert all("struct" not in entry["description"] for entry in entries)
    assert warnings == [
        "entry 'struct row': .pct type id 11 is not supported, skipped",
        "entry 'bitfield row': .pct type id 12 is not supported, skipped",
    ]


def test_parse_legacy_list_format():
    legacy = [["old row", "0x10", [2, 4, False, 0], []]]
    entries, _warnings = pince_table.parse_pince_table(legacy)
    assert len(entries) == 1
    assert entries[0]["description"] == "old row"


def test_parse_rejects_foreign_dicts():
    with pytest.raises(CheatStudioError):
        pince_table.parse_pince_table({"something": "else"})
    with pytest.raises(CheatStudioError):
        pince_table.parse_pince_table("not a dict")


def test_parse_malformed_records_warn():
    content = {
        "version": 3,
        "address_tree": [
            "not a list",
            ["no value type", "0x1"],
            ["bad chain", ["base", "not-a-list"], [2, 4, False, 0], []],
        ],
    }
    entries, warnings = pince_table.parse_pince_table(content)
    assert entries == []
    assert len(warnings) == 3


def test_render_roundtrip():
    entries, _warnings = pince_table.parse_pince_table(SAMPLE)
    rendered = pince_table.render_pince_table(entries, process_name="target")
    assert rendered["version"] == 3
    assert rendered["process_name"] == "target"
    reparsed, warnings = pince_table.parse_pince_table(rendered)
    assert warnings == []
    assert len(reparsed) == len(entries)
    by_desc = {entry["description"]: entry for entry in reparsed}
    assert by_desc["pointer row"]["offsets"] == [0x18, 0x4C0]
    assert by_desc["signed int"]["type_name"] == "int64"
    assert by_desc["utf-8 string"]["type_name"] == "string"
    assert by_desc["byte array"]["type_name"] == "bytes"
