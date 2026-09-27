"""Unit tests for the table_* tools: native JSON round-trip, autodetect,
CE/PINCE imports with resolution and value adoption, clear."""

import json

import pytest

from cheatstudio.errors import CheatStudioError
from cheatstudio.freeze import FreezeManager
from cheatstudio.session import SESSION
from cheatstudio.state import StateTracker
from cheatstudio.table import TABLE_MANAGER, detect_format
from cheatstudio.tools import freeze as freeze_tools
from cheatstudio.tools import table as table_tools
from cheatstudio.tools.table import (
    _table_clear,
    _table_import_ce,
    _table_load,
    _table_save,
)
from fakes import INFERIOR_STOPPED, make_fake_pince

CE_TABLE = """<?xml version="1.0" encoding="utf-8"?>
<CheatTable>
  <CheatEntries>
    <CheatEntry>
      <Description>"Gold"</Description>
      <VariableType>4 Bytes</VariableType>
      <Address>a.out+1000</Address>
    </CheatEntry>
  </CheatEntries>
</CheatTable>
"""


@pytest.fixture
def table_env(monkeypatch, tmp_path):
    pince = make_fake_pince()
    pince.debugcore.currentpid = 100
    pince.debugcore.inferior_status = INFERIOR_STOPPED
    # _freeze_add (tools.freeze) and the table tools share one manager instance
    shared = FreezeManager()
    monkeypatch.setattr(table_tools, "FREEZE_MANAGER", shared)
    monkeypatch.setattr(freeze_tools, "FREEZE_MANAGER", shared)
    monkeypatch.setattr(table_tools, "STATE", StateTracker())
    monkeypatch.setattr(SESSION, "pince", pince, raising=False)
    TABLE_MANAGER.clear_last()
    yield pince, tmp_path
    shared.stop()
    TABLE_MANAGER.clear_last()


def test_detect_format():
    assert detect_format(CE_TABLE.encode()) == "ce"
    assert detect_format(b"\xef\xbb\xbf" + CE_TABLE.encode()) == "ce"  # BOM
    assert detect_format(json.dumps({"address_tree": []}).encode()) == "pince"
    assert detect_format(json.dumps({"entries": []}).encode()) == "cheatstudio-table"
    with pytest.raises(CheatStudioError):
        detect_format(b"\x00\x01not a table")


def test_native_save_load_roundtrip(table_env):
    pince, tmp_path = table_env
    from cheatstudio.tools.freeze import _freeze_add

    added = _freeze_add(pince, addr="a.out+0x40", type="int32", value=1337,
                        description="Gold", enable=True)
    assert added["success"] is True

    path = str(tmp_path / "table.json")
    saved = _table_save(pince, path=path)
    assert saved["success"] is True
    assert saved["format"] == "cheatstudio-table"
    assert saved["count"] == 1

    table_tools.FREEZE_MANAGER.clear()  # simulate a fresh session
    loaded = _table_load(pince, path=path)
    assert loaded["success"] is True
    assert loaded["format"] == "cheatstudio-table"
    assert loaded["imported"] == 1
    assert loaded["enabled"] == 1

    entry = table_tools.FREEZE_MANAGER.entries()[0]
    assert entry.description == "Gold"
    assert entry.type_name == "int32"
    assert entry.target_value == 1337
    assert entry.resolved_address == 0x400000 + 0x40  # re-resolved live
    assert entry.enabled is True


def test_load_without_session_uses_stored_address(table_env, monkeypatch):
    _pince, tmp_path = table_env
    from cheatstudio.tools.freeze import _freeze_add

    pince = make_fake_pince()
    pince.debugcore.currentpid = 100
    pince.debugcore.inferior_status = INFERIOR_STOPPED
    _freeze_add(pince, addr="a.out+0x40", type="float", value=1.5, description="hp")

    path = str(tmp_path / "table.json")
    _table_save(pince, path=path)

    monkeypatch.setattr(SESSION, "pince", None, raising=False)  # offline load
    table_tools.FREEZE_MANAGER.clear()
    loaded = _table_load(None, path=path)
    assert loaded["success"] is True
    entry = table_tools.FREEZE_MANAGER.entries()[0]
    assert entry.resolved_address == 0x400000 + 0x40  # stored address kept
    assert entry.target_value == 1.5
    assert entry.enabled is True  # value present in the file


def test_load_autodetects_ce_format(table_env):
    pince, tmp_path = table_env
    path = tmp_path / "from_ce.CT"
    path.write_text(CE_TABLE, encoding="utf-8")
    loaded = _table_load(pince, path=str(path))
    assert loaded["format"] == "ce"
    assert loaded["imported"] == 1
    entry = table_tools.FREEZE_MANAGER.entries()[0]
    assert entry.address_expr == "a.out+0x1000"
    assert entry.resolved_address == 0x400000 + 0x1000  # resolved through the fake
    # no value in a CE table and our fake target memory is unreachable -> disabled
    assert loaded["disabled"] == 1
    assert entry.enabled is False


def test_import_ce_explicit(table_env):
    pince, tmp_path = table_env
    path = tmp_path / "plain.ct"
    path.write_text(CE_TABLE, encoding="utf-8")
    result = _table_import_ce(pince, path=str(path))
    assert result["success"] is True and result["format"] == "ce"
    assert TABLE_MANAGER.last_path == str(path)


def test_load_garbage_file_is_structured_error(table_env, tmp_path):
    _pince, tmp_path = table_env
    path = tmp_path / "garbage.bin"
    path.write_bytes(b"\x00\x01\x02")
    result = _table_load(None, path=str(path))
    assert result["success"] is False
    assert "unrecognized" in result["error"] or "tables must" in result.get(
        "corrective_action", ""
    )
    missing = _table_load(None, path=str(tmp_path / "nope.json"))
    assert missing["success"] is False and "cannot read" in missing["error"]


def test_table_clear(table_env):
    pince, tmp_path = table_env
    from cheatstudio.tools.freeze import _freeze_add

    _freeze_add(pince, addr="0x10", type="int32", value=1)
    path = str(tmp_path / "t.json")
    _table_save(pince, path=path)
    cleared = _table_clear()
    assert cleared["success"] is True and cleared["removed"] == 1
    assert table_tools.FREEZE_MANAGER.stats()["total"] == 0
    assert TABLE_MANAGER.last_path is None


def test_pct_import_through_load(table_env):
    pince, tmp_path = table_env
    from cheatstudio.table import pince_table

    content = pince_table.render_pince_table(
        [
            {
                "description": "Mana",
                "address_expr": "a.out+0x80",
                "offsets": [0x10],
                "type_name": "float",
                "target_value": 9.5,  # .pct format itself carries no values
                "freeze_type": "default",
                "enabled": True,
            }
        ],
        process_name="a.out",
    )
    path = tmp_path / "imported.pct"
    path.write_text(json.dumps(content), encoding="utf-8")
    loaded = _table_load(pince, path=str(path))
    assert loaded["format"] == "pince" and loaded["imported"] == 1
    entry = table_tools.FREEZE_MANAGER.entries()[0]
    assert entry.offsets == [0x10]
    assert entry.type_name == "float"
    # the .pct record has no value and the fake target's /proc memory is
    # unreachable from the unit test -> imported disabled (CE-style adoption
    # needs a live session; covered by the live smoke)
    assert loaded["disabled"] == 1
    assert entry.enabled is False
