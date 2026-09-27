"""Unit tests for the get_server_state dashboard tool."""

import pytest

from cheatstudio.freeze import FreezeEntry, FreezeManager
from cheatstudio.session import SESSION
from cheatstudio.state import StateTracker
from cheatstudio.table import TableManager
from cheatstudio.tools import server_state as server_state_module
from cheatstudio.tools.scanner import ScanManager
from cheatstudio.tools.server_state import _get_server_state
from fakes import INFERIOR_STOPPED, make_fake_pince


@pytest.fixture
def dashboard_env(monkeypatch):
    monkeypatch.setattr(server_state_module, "SCAN_MANAGER", ScanManager())
    monkeypatch.setattr(server_state_module, "FREEZE_MANAGER", FreezeManager())
    monkeypatch.setattr(server_state_module, "TABLE_MANAGER", TableManager())
    yield monkeypatch


def test_state_without_bootstrap(dashboard_env, monkeypatch):
    monkeypatch.setattr(SESSION, "pince", None, raising=False)
    result = _get_server_state()
    assert result["success"] is True
    assert result["state"] == "no_target"
    assert result["target"] is None
    assert result["libpince"]["bootstrapped"] is False
    assert result["scan"]["status"] == "idle"
    assert result["freeze"]["total"] == 0
    assert result["table"]["records"] == 0


def test_state_with_attached_target(dashboard_env, monkeypatch):
    pince = make_fake_pince()
    pince.debugcore.currentpid = 200
    pince.debugcore.inferior_status = INFERIOR_STOPPED
    pince.debugcore.gdb_initialized = True
    monkeypatch.setattr(SESSION, "pince", pince, raising=False)
    result = _get_server_state()
    assert result["success"] is True
    assert result["state"] == "stopped"
    assert result["target"] == {"pid": 200, "name": "chrome"}
    assert result["gdb_initialized"] is True
    assert result["libpince"]["bootstrapped"] is True


def test_state_reflects_scan_and_freeze(dashboard_env, monkeypatch):
    pince = make_fake_pince()
    pince.debugcore.currentpid = 100
    pince.debugcore.inferior_status = INFERIOR_STOPPED
    monkeypatch.setattr(SESSION, "pince", pince, raising=False)
    monkeypatch.setattr(server_state_module, "STATE", StateTracker())

    # fake an in-flight scan + two freeze entries
    server_state_module.FREEZE_MANAGER.add(FreezeEntry("hp", "0x1000", 0x1000, "int32", 1))
    server_state_module.FREEZE_MANAGER.add(
        FreezeEntry("mp", "0x1004", 0x1004, "int32", 2, enabled=False)
    )
    server_state_module.TABLE_MANAGER.last_path = "/tmp/demo.ct"
    server_state_module.TABLE_MANAGER.last_format = "ce"

    result = _get_server_state()
    assert result["freeze"]["total"] == 2
    assert result["freeze"]["enabled"] == 1
    assert result["table"]["records"] == 2
    assert result["table"]["last_format"] == "ce"


def test_state_never_raises_on_broken_utils(dashboard_env, monkeypatch):
    pince = make_fake_pince()
    pince.debugcore.currentpid = 100
    pince.debugcore.inferior_status = INFERIOR_STOPPED

    def broken(pid):
        raise RuntimeError("boom")

    pince.utils.get_process_name = broken
    monkeypatch.setattr(SESSION, "pince", pince, raising=False)
    result = _get_server_state()
    assert result["success"] is True
    assert result["target"] == {"pid": 100, "name": None}
