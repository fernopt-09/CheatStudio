"""Unit tests for the trainer baker: entry conversion, source rendering,
gcc compilation and the resulting binary's CLI contract."""

import subprocess

import pytest

from cheatstudio.errors import CheatStudioError
from cheatstudio.freeze import FreezeEntry
from cheatstudio.trainer import bake_trainer, render_source, to_c_entries

gcc_available = pytest.mark.skipif(
    subprocess.run(["sh", "-c", "command -v gcc"], capture_output=True).returncode != 0,
    reason="gcc not available",
)


def _entry(**kwargs):
    defaults = dict(
        description="Player Health",
        address_expr="target+0x2028",
        resolved_address=0x400000 + 0x2028,
        type_name="int32",
        target_value=7777,
        offsets=[],
        freeze_type="default",
        enabled=True,
    )
    defaults.update(kwargs)
    return FreezeEntry(**defaults)


# --- to_c_entries ------------------------------------------------------------


def test_module_offset_expression_maps_portably():
    c_entries, warnings = to_c_entries([_entry()])
    assert warnings == []
    assert c_entries[0]["module_name"] == "target"
    assert c_entries[0]["base_offset"] == 0x2028
    assert c_entries[0]["c_type"] == "VAL_INT32"
    assert c_entries[0]["hotkey"] == "1"
    assert c_entries[0]["enabled"] == 1


def test_pointer_offsets_pass_through():
    c_entries, _warnings = to_c_entries([_entry(offsets=[0x10, 0x20, 0x30])])
    assert c_entries[0]["offsets"] == [0x10, 0x20, 0x30]
    assert c_entries[0]["description"] == "Player Health"


def test_resolver_maps_absolute_addresses():
    def resolver(address):
        return "libgame.so", address - 0x7F0000000000

    entry = _entry(
        address_expr="&player_hp",
        resolved_address=0x7F0000022028,
    )
    c_entries, warnings = to_c_entries([entry], module_for_address=resolver)
    assert warnings == []
    assert c_entries[0]["module_name"] == "libgame.so"
    assert c_entries[0]["base_offset"] == 0x22028


def test_unmappable_address_falls_back_to_absolute_with_warning():
    c_entries, warnings = to_c_entries([_entry(address_expr="&heap_thing")])
    assert c_entries[0]["module_name"] == ""
    assert c_entries[0]["base_offset"] == 0x402028
    assert any("ASLR" in warning for warning in warnings)


def test_non_numeric_and_deep_entries_are_skipped():
    entries = [
        _entry(description="a string", type_name="string", target_value="hi"),
        _entry(description="deep chain", offsets=[1, 2, 3, 4, 5, 6, 7, 8, 9]),
        _entry(description="fine one"),
    ]
    c_entries, warnings = to_c_entries(entries)
    assert [entry["description"] for entry in c_entries] == ["fine one"]
    assert len(warnings) == 2


def test_hotkeys_cap_at_nine():
    entries = [_entry(description=f"e{i}") for i in range(11)]
    c_entries, _warnings = to_c_entries(entries)
    assert [entry["hotkey"] for entry in c_entries] == [
        "1",
        "2",
        "3",
        "4",
        "5",
        "6",
        "7",
        "8",
        "9",
        " ",
        " ",
    ]


def test_description_escaping_and_length():
    entry = _entry(description='Broken "desc" \\ with\nnewline ' + "x" * 100)
    c_entries, _warnings = to_c_entries([entry])
    desc = c_entries[0]["description"]
    assert "\n" not in desc and '\\"' in desc
    assert len(desc) <= 60
    assert not desc.endswith("\\")


def test_freeze_types_map():
    entries = [_entry(freeze_type="allow_increase"), _entry(freeze_type="allow_decrease")]
    c_entries, _warnings = to_c_entries(entries)
    assert [entry["c_frz"] for entry in c_entries] == [
        "FRZ_ALLOW_INCREASE",
        "FRZ_ALLOW_DECREASE",
    ]


# --- render_source ------------------------------------------------------------


def test_render_source_contains_entries_and_process():
    c_entries, _warnings = to_c_entries([_entry()])
    source = render_source(c_entries, "target")
    entry_line = (
        '"Player Health", "target", 0x2028, 0, {}, VAL_INT32, FRZ_DEFAULT, 7777.0, 1, \'1\''
    )
    assert entry_line in source
    assert 'static const char *g_process_name = "target";' in source
    assert "@@ENTRIES@@" not in source and "@@PROCESS_NAME@@" not in source


# --- bake_trainer (needs gcc) ---------------------------------------------------


@gcc_available
def test_bake_produces_runnable_elf(tmp_path):
    output = tmp_path / "test_trainer"
    result = bake_trainer(
        [_entry(), _entry(description="hp ptr", offsets=[0x18])], str(output), "target"
    )
    assert result["entries_baked"] == 2
    binary = tmp_path / "test_trainer"
    assert binary.stat().st_mode & 0o111  # executable bit
    assert binary.read_bytes()[:4] == b"\x7fELF"
    assert (tmp_path / "test_trainer.c").exists()

    version = subprocess.run([str(binary), "--version"], capture_output=True, text=True, timeout=10)
    assert version.returncode == 0
    assert "cheatstudio-trainer" in version.stdout

    help_text = subprocess.run([str(binary), "--help"], capture_output=True, text=True, timeout=10)
    assert "--check" in help_text.stdout


@gcc_available
def test_bake_empty_table_raises(tmp_path):
    with pytest.raises(CheatStudioError):
        bake_trainer([], str(tmp_path / "t"), "target")


@gcc_available
def test_bake_all_unbakeable_raises_with_warnings(tmp_path):
    entries = [_entry(type_name="string", target_value="x")]
    with pytest.raises(CheatStudioError) as excinfo:
        bake_trainer(entries, str(tmp_path / "t"), "target")
    assert excinfo.value.data["warnings"]


# --- sanity: the baked C compiles for every supported numeric type --------------


@gcc_available
def test_all_numeric_types_compile(tmp_path):
    entries = [
        _entry(description=f"t{type_name}", type_name=type_name, target_value=1)
        for type_name in (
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
    ]
    result = bake_trainer(entries, str(tmp_path / "all_types"), "target")
    assert result["entries_baked"] == 10


@gcc_available
def test_bake_trainer_tool_fixes_ownership_when_root(tmp_path, monkeypatch):
    from dataclasses import replace

    from cheatstudio.freeze import FreezeManager
    from cheatstudio.session import SESSION
    from cheatstudio.tools import trainer as trainer_tools

    mgr = FreezeManager()
    mgr.add(_entry())
    monkeypatch.setattr(trainer_tools, "FREEZE_MANAGER", mgr)

    chowned = []
    monkeypatch.setattr(
        trainer_tools,
        "fix_ownership",
        lambda path, user: chowned.append((str(path), user)),
        raising=False,
    )
    monkeypatch.setattr(
        SESSION,
        "settings",
        replace(SESSION.settings, is_root=True, sudo_user="testuser"),
    )
    out = tmp_path / "trainer_root"
    res = trainer_tools._bake_trainer(None, str(out), "target")
    assert res["success"] is True
    assert (str(out), "testuser") in chowned
    assert (f"{out}.c", "testuser") in chowned

