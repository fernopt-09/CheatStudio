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

    added = _freeze_add(
        pince, addr="a.out+0x40", type="int32", value=1337, description="Gold", enable=True
    )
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
    assert "unrecognized" in result["error"] or "tables must" in result.get("corrective_action", "")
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


def test_offline_load_then_attach_preserves_entries(table_env, tmp_path):
    _pince, _ = table_env
    path = tmp_path / "table.json"
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "format": "cheatstudio-table",
                "entries": [
                    {
                        "description": "Gold",
                        "address_expr": "a.out+0x1000",
                        "resolved_address": 0x401000,
                        "type_name": "int32",
                        "target_value": 500,
                        "offsets": [],
                        "freeze_type": "default",
                        "enabled": True,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    # Simulate loading offline
    table_tools.FREEZE_MANAGER.clear()
    table_tools.FREEZE_MANAGER.set_target(None)
    loaded = _table_load(None, path=str(path))
    assert loaded["success"] is True
    assert table_tools.FREEZE_MANAGER.stats()["total"] == 1

    #Attaching triggers reset_for_process_change()
    from cheatstudio.state import STATE

    STATE.reset_for_process_change()

    # The loaded entry is preserved
    assert table_tools.FREEZE_MANAGER.stats()["total"] == 1
    entry = table_tools.FREEZE_MANAGER.entries()[0]
    assert entry.description == "Gold"


def test_ce_save_load_roundtrip_all_numeric_types(table_env):
    pince, tmp_path = table_env
    from cheatstudio.tools.freeze import _freeze_add

    all_types = (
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
    )
    for idx, tname in enumerate(all_types):
        added = _freeze_add(
            pince,
            addr=f"a.out+{hex(0x40 + idx * 8)}",
            type=tname,
            value=42,
            description=f"val_{tname}",
        )
        assert added["success"] is True

    path = str(tmp_path / "exported.ct")
    saved = _table_save(pince, path=path)
    assert saved["success"] is True
    assert saved["format"] == "ce"
    assert saved["count"] == 10

    table_tools.FREEZE_MANAGER.clear()
    loaded = _table_load(pince, path=path)
    assert loaded["success"] is True
    assert loaded["format"] == "ce"
    assert loaded["imported"] == 10


def test_offline_load_then_attach_reresolves_and_binds_target(table_env, tmp_path, monkeypatch):
    pince, _ = table_env
    from cheatstudio.tools import process as process_tools
    from cheatstudio.tools.freeze import _freeze_toggle
    from cheatstudio.tools.process import _attach

    path = tmp_path / "table.json"
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "format": "cheatstudio-table",
                "entries": [
                    {
                        "description": "Gold",
                        "address_expr": "a.out+0x1000",
                        "resolved_address": 0x999999,  # stale address from previous run
                        "type_name": "int32",
                        "target_value": 500,
                        "offsets": [],
                        "freeze_type": "default",
                        "enabled": False,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    # 1. Load offline (no target attached)
    pince.debugcore.currentpid = -1
    table_tools.FREEZE_MANAGER.clear()
    table_tools.FREEZE_MANAGER.set_target(None)
    loaded = _table_load(None, path=str(path))
    assert loaded["success"] is True

    # 2. Now attach to pid 100 (where a.out base is 0x400000)
    monkeypatch.setattr("cheatstudio.freeze.FREEZE_MANAGER", table_tools.FREEZE_MANAGER)
    monkeypatch.setattr(process_tools, "_tracer_pid", lambda pid: 999)
    res = _attach(pince, pid_or_name="100")
    assert res["success"] is True

    # Entry address should be re-resolved to 0x400000 + 0x1000 = 0x401000
    entry = table_tools.FREEZE_MANAGER.entries()[0]
    assert entry.resolved_address == 0x401000
    assert table_tools.FREEZE_MANAGER._pid == 100

    # 3. Enabling the entry via freeze_toggle starts the freeze worker
    toggled = _freeze_toggle(entry.id, True)
    assert toggled["enabled"] is True
    assert table_tools.FREEZE_MANAGER.is_running() is True


def test_table_save_fixes_ownership_when_root(table_env, tmp_path, monkeypatch):
    from dataclasses import replace

    pince, _ = table_env
    from cheatstudio.tools.freeze import _freeze_add

    _freeze_add(pince, addr="a.out+0x40", type="int32", value=100, description="hp")
    chowned = []
    monkeypatch.setattr(
        table_tools,
        "fix_ownership",
        lambda path, user: chowned.append((str(path), user)),
        raising=False,
    )
    monkeypatch.setattr(
        SESSION,
        "settings",
        replace(SESSION.settings, is_root=True, sudo_user="testuser"),
    )
    out = tmp_path / "owned.json"
    saved = _table_save(pince, path=str(out))
    assert saved["success"] is True
    assert chowned == [(str(out), "testuser")]


