"""Unit tests for module/map exploration tools."""

import pytest

from cheatstudio.state import StateTracker
from cheatstudio.tools import modules as modules_module
from cheatstudio.tools.modules import _get_region_info, _list_modules, _resolve_expression
from fakes import INFERIOR_STOPPED, make_fake_pince


@pytest.fixture
def mod_env(monkeypatch):
    pince = make_fake_pince()
    pince.debugcore.currentpid = 100
    pince.debugcore.inferior_status = INFERIOR_STOPPED
    monkeypatch.setattr(modules_module, "STATE", StateTracker())
    return pince


def test_list_modules_computes_bases_and_sorts(mod_env):
    result = _list_modules(mod_env)
    assert result["success"] is True
    names = [entry["name"] for entry in result["modules"]]
    bases = [entry["base"] for entry in result["modules"]]
    assert names == ["sleep", "libc.so.6"]  # anonymous (empty-path) regions skipped
    assert bases == [hex(0x400000), hex(0x7F0000000000)]  # sorted by base
    libc = result["modules"][1]
    assert libc["path"] == "/usr/lib/libc.so.6"


def test_list_modules_multi_segment_base_is_min_start_minus_offset(mod_env):
    # second libc mapping: start 0x7f0000100000, offset 0xf0000 -> base 0x7f0000000000
    mod_env.utils.regions[2] = (
        "00007f0000200000",
        "00007f0000300000",
        "rw-p",
        "00100000",
        "08:01",
        "456",
        "/usr/lib/libc.so.6",
    )
    result = _list_modules(mod_env)
    libc = next(m for m in result["modules"] if m["name"] == "libc.so.6")
    assert libc["base"] == hex(0x7F0000000000)


def test_get_region_info(mod_env):
    result = _get_region_info(mod_env, addr="0x7f0000150000")
    assert result["success"] is True
    assert result["start"] == hex(0x7F0000100000)
    assert result["end"] == hex(0x7F0000200000)
    assert result["size"] == 0x100000
    assert result["permissions"] == "rw-p"
    assert result["file_name"] == "libc.so.6"
    assert result["region_index"] == 2


def test_get_region_info_accepts_module_offset(mod_env):
    result = _get_region_info(mod_env, addr="libc.so.6+0x150000")
    assert result["success"] is True
    assert result["symbol"] == "libc.so.6+0x150000"


def test_get_region_info_unmapped(mod_env):
    result = _get_region_info(mod_env, addr="0x1")
    assert result["success"] is False
    assert "not inside any mapped region" in result["error"]
    assert "list_modules" in result["corrective_action"]


def test_resolve_expression_numeric_no_gdb(mod_env):
    result = _resolve_expression(mod_env, expr="0x400000")
    assert result["success"] is True
    assert result["address"] == hex(0x400000)
    assert result["symbol"] is None
    gdb_calls = [
        call
        for call in mod_env.debugcore.calls
        if call[0] in ("examine_expression", "temporary_interruption")
    ]
    assert gdb_calls == []


def test_resolve_expression_symbol(mod_env):
    mod_env.debugcore.symbols = {"main": ("$pc-ish", "0x401234", "main")}
    result = _resolve_expression(mod_env, expr="main")
    assert result["address"] == hex(0x401234)
    assert result["symbol"] == "main"
    assert ("temporary_interruption",) in mod_env.debugcore.calls


def test_resolve_expression_module_offset(mod_env):
    result = _resolve_expression(mod_env, expr="a.out+0x40")
    assert result["address"] == hex(0x400040)
    assert result["symbol"] == "a.out+0x40"
    assert result["evaluated"] == hex(0x400040)


def test_resolve_expression_failure_is_actionable(mod_env):
    result = _resolve_expression(mod_env, expr="nosuchsymbol")
    assert result["success"] is False
    assert "could not resolve" in result["error"]
