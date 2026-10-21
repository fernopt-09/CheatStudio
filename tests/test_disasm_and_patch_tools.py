"""Unit tests for T9: disassembly, assembly, patching with undo,
allocation/injection, speedhack and the raw-gdb gate."""

import pytest

from cheatstudio.session import SESSION
from cheatstudio.state import StateTracker
from cheatstudio.tools import advanced as advanced_module
from cheatstudio.tools import disasm as disasm_module
from cheatstudio.tools import inject as inject_module
from cheatstudio.tools import patch as patch_module
from cheatstudio.tools.advanced import _send_gdb_command, _set_speed
from cheatstudio.tools.disasm import _assemble, _disassemble, _search_instructions
from cheatstudio.tools.inject import (
    _allocate_memory,
    _free_memory,
    _inject_so,
    _list_allocations,
)
from cheatstudio.tools.patch import (
    _list_patches,
    _nop_instruction,
    _patch_instruction,
    _restore_instruction,
)
from fakes import FAKE_KS, INFERIOR_STOPPED, make_fake_pince

CODE = b"\x89\xc0" * 8  # fake stream: 8 two-byte "mov" instructions


@pytest.fixture
def t9_env(monkeypatch):
    pince = make_fake_pince()
    pince.debugcore.currentpid = 100
    pince.debugcore.gdb_initialized = True
    pince.debugcore.inferior_status = INFERIOR_STOPPED
    pince.debugcore.current_process_identity = (100, "start-time")
    pince.debugcore.symbols["&code"] = ("0x401000", "0x401000", "code")
    pince.debugcore.mem_write_bytes(0x401000, CODE)
    monkeypatch.setattr(disasm_module, "STATE", StateTracker())
    monkeypatch.setattr(patch_module, "STATE", StateTracker())
    monkeypatch.setattr(inject_module, "STATE", StateTracker())
    monkeypatch.setattr(advanced_module, "STATE", StateTracker())
    monkeypatch.setattr(SESSION, "pince", pince, raising=False)
    # a small executable region so the search sweep stays fast and deterministic
    pince.utils.regions = [
        (
            "0000000000401000",
            "0000000000401100",
            "r-xp",
            "00000000",
            "08:01",
            "123",
            "/usr/lib/libc.so.6",
        ),
    ]

    # code reads go through /proc/<pid>/mem in production; the fake's memory
    # plays that role in unit tests
    def fake_code_read(pince, address, length):
        return pince.debugcore.mem_read_bytes(address, length)[:length]

    monkeypatch.setattr(disasm_module, "_read_code_bytes", fake_code_read)
    monkeypatch.setattr(patch_module, "_read_bytes", fake_code_read)
    # the speedhack holder is module-global state: isolate it per test
    advanced_module._speedhack = None
    advanced_module._speedhack_pid = -1
    yield pince


# --- disassemble ----------------------------------------------------------------


def test_disassemble_decodes_stream(t9_env):
    result = _disassemble(t9_env, addr_or_expr="&code", count=4)
    assert result["success"] is True
    assert result["count"] == 4
    first = result["instructions"][0]
    assert first["address"] == hex(0x401000)
    assert first["mnemonic"] == "mov"
    assert first["size"] == 2
    assert first["bytes"] == "89 c0"
    assert first["instruction"] == "mov fake, operands"


def test_disassemble_validates_count(t9_env):
    assert _disassemble(t9_env, addr_or_expr="&code", count=0)["success"] is False
    assert _disassemble(t9_env, addr_or_expr="&code", count=10**6)["success"] is False
    assert _disassemble(t9_env, addr_or_expr="&code", count="many")["success"] is False


# --- assemble -------------------------------------------------------------------


def test_assemble_via_keystone(t9_env):
    result = _assemble(t9_env, instructions="nop; nop", addr="0x401000")
    assert result["success"] is True
    assert result["hex"] == "90 90"
    assert result["length"] == 2
    assert result["instruction_count"] == 2
    assert result["address"] == hex(0x401000)


def test_assemble_without_session_is_rejected(t9_env, monkeypatch):
    monkeypatch.setattr(SESSION, "pince", None, raising=False)
    result = _assemble(None, instructions="nop", addr="0x1000")
    assert result["success"] is False
    assert "attach" in result["corrective_action"].lower()


def test_assemble_rejects_empty_and_keystone_failure(t9_env):
    assert _assemble(t9_env, instructions="   ")["success"] is False
    FAKE_KS.result = None  # keystone refuses
    try:
        failed = _assemble(t9_env, instructions="bogus ???")
        assert failed["success"] is False
        assert "keystone failed" in failed["error"]
    finally:
        FAKE_KS.result = ([0x90, 0x90], 2)


# --- search_instructions ----------------------------------------------------------


def test_search_instructions_finds_mnemonic(t9_env):
    result = _search_instructions(t9_env, pattern="^mov", max_results=10)
    assert result["success"] is True
    assert result["count"] >= 1
    assert all("mov" in match["instruction"] for match in result["matches"])
    assert any("libc" in region["path"] for region in result["scanned_regions"])


def test_search_instructions_module_filter_and_regex_error(t9_env):
    filtered = _search_instructions(t9_env, pattern="mov", module="libc")
    assert filtered["success"] is True
    assert all("libc" in region["path"] for region in filtered["scanned_regions"])
    assert _search_instructions(t9_env, pattern="([bad")["success"] is False


# --- patching: nop -> verify -> restore -------------------------------------------


def test_nop_decodes_instruction_size_and_journals(t9_env):
    result = _nop_instruction(t9_env, addr="&code")
    assert result["success"] is True
    assert result["nops"] == 2  # decoded from the fake stream
    assert t9_env.debugcore.mem_read_bytes(0x401000, 2) == b"\x90\x90"
    assert result["original_aob"] == "89 c0"
    assert result["was_already_patched"] is False


def test_nop_with_explicit_count(t9_env):
    result = _nop_instruction(t9_env, addr="&code", count=4)
    assert result["nops"] == 4
    assert t9_env.debugcore.mem_read_bytes(0x401000, 4) == b"\x90" * 4


def test_patch_instruction_writes_and_journals(t9_env):
    result = _patch_instruction(t9_env, addr="&code", aob="c3 90")
    assert result["success"] is True
    assert t9_env.debugcore.mem_read_bytes(0x401000, 2) == b"\xc3\x90"
    assert result["original_aob"] == "89 c0"
    bad = _patch_instruction(t9_env, addr="&code", aob="zz 90")
    assert bad["success"] is False


def test_restore_returns_original_bytes(t9_env):
    original = t9_env.debugcore.mem_read_bytes(0x401000, 4)
    _patch_instruction(t9_env, addr="&code", aob="90 90 90 90")
    assert t9_env.debugcore.mem_read_bytes(0x401000, 4) == b"\x90" * 4

    restored = _restore_instruction(t9_env, addr="&code")
    assert restored["success"] is True
    assert t9_env.debugcore.mem_read_bytes(0x401000, 4) == original
    assert restored["remaining_patches"] == 0

    again = _restore_instruction(t9_env, addr="&code")
    assert again["success"] is False
    assert "list_patches" in again["corrective_action"]


def test_second_patch_preserves_first_journal_entry(t9_env):
    _patch_instruction(t9_env, addr="&code", aob="90 90 90 90")
    _patch_instruction(t9_env, addr="&code", aob="c3 c3 c3 c3")  # re-patch same address
    patches = _list_patches(t9_env)
    assert patches["count"] == 1
    assert patches["patches"][0]["original_aob"] == "89 c0 89 c0"  # the FIRST original
    assert patches["patches"][0]["current_aob"] == "c3 c3 c3 c3"


def test_list_patches_reports_current_bytes(t9_env):
    assert _list_patches(t9_env)["count"] == 0
    _nop_instruction(t9_env, addr="&code")
    patches = _list_patches(t9_env)
    assert patches["count"] == 1
    entry = patches["patches"][0]
    assert entry["address"] == hex(0x401000)
    assert entry["current_aob"] == "90 90"


def test_install_list_and_remove_hook(t9_env):
    from cheatstudio.tools.patch import _install_hook, _list_hooks, _remove_hook

    # CODE at 0x401000 is 8 two-byte instructions (b"\x89\xc0" * 8)
    # 5-byte jmp rel32 requires stealing 3 two-byte instructions = 6 bytes (5-byte jmp + 1 NOP)
    hooked = _install_hook(
        t9_env,
        addr="&code",
        instructions="nop; nop",
        keep_original=True,
        name="godmode_hook",
    )
    assert hooked["success"] is True
    assert hooked["name"] == "godmode_hook"
    assert hooked["target_address"] == hex(0x401000)
    assert hooked["stolen_size"] == 6
    assert hooked["original_aob"] == "89 c0 89 c0 89 c0"

    # First byte at 0x401000 is E9 (jmp rel32), 6th byte is 0x90 (NOP padding)
    patched_target = t9_env.debugcore.mem_read_bytes(0x401000, 6)
    assert patched_target[0] == 0xE9
    assert patched_target[5] == 0x90

    listed = _list_hooks(t9_env)
    assert listed["success"] is True
    assert listed["count"] == 1
    assert listed["hooks"][0]["name"] == "godmode_hook"

    removed = _remove_hook(t9_env, name_or_addr="godmode_hook")
    assert removed["success"] is True
    # Original bytes restored at 0x401000
    assert t9_env.debugcore.mem_read_bytes(0x401000, 6) == b"\x89\xc0" * 3
    assert _list_hooks(t9_env)["count"] == 0



# --- allocation / injection ---------------------------------------------------------


def test_allocate_cave_and_heap(t9_env):
    cave = _allocate_memory(t9_env, size=64, executable=True)
    assert cave["success"] is True and cave["executable"] is True
    assert cave["name"] == "cs_1"
    heap = _allocate_memory(t9_env, size=128, executable=False, name="data1")
    assert heap["executable"] is False and heap["name"] == "data1"
    assert ("allocate_cave", 64, "cs_1", None) in t9_env.debugcore.calls
    assert ("allocate_memory", 128, "data1") in t9_env.debugcore.calls


def test_allocate_validates_size(t9_env):
    assert _allocate_memory(t9_env, size=0)["success"] is False
    assert _allocate_memory(t9_env, size=-5)["success"] is False
    assert _allocate_memory(t9_env, size=10**9)["success"] is False


def test_free_memory_falls_back_to_cave_registry(t9_env):
    _allocate_memory(t9_env, size=64, executable=True, name="cave1")
    freed = _free_memory(t9_env, name="cave1")
    assert freed["success"] is True and freed["registry"] == "cave"
    missing = _free_memory(t9_env, name="cave1")
    assert missing["success"] is False


def test_list_allocations(t9_env):
    empty = _list_allocations(t9_env)
    assert empty["success"] is True
    assert empty["count"] == 0
    assert empty["allocations"] == []

    _allocate_memory(t9_env, size=64, executable=True, name="cave1")
    _allocate_memory(t9_env, size=128, executable=False, name="heap1")

    listed = _list_allocations(t9_env)
    assert listed["success"] is True
    assert listed["count"] == 2
    names = {a["name"] for a in listed["allocations"]}
    assert names == {"cave1", "heap1"}
    c1 = next(a for a in listed["allocations"] if a["name"] == "cave1")
    assert c1["executable"] is True
    assert c1["size"] == 64


def test_inject_so(t9_env, tmp_path):
    library = tmp_path / "evil.so"
    library.write_bytes(b"\x7fELF")
    result = _inject_so(t9_env, path=str(library))
    assert result["success"] is True
    assert t9_env.debugcore.inject_calls == [str(library)]
    missing = _inject_so(t9_env, path=str(tmp_path / "nope.so"))
    assert missing["success"] is False


# --- speedhack -------------------------------------------------------------------


def test_set_speed_installs_once_per_target(t9_env):
    result = _set_speed(t9_env, speed=2.5)
    assert result["success"] is True
    assert result["freshly_installed"] is True
    again = _set_speed(t9_env, speed=0.5)
    assert again["freshly_installed"] is False  # hooks stay, ratio rebased
    speeds = t9_env.speedhack.linux.speeds
    assert speeds == [2.5, 0.5]


def test_set_speed_validates(t9_env):
    assert _set_speed(t9_env, speed=0.0)["success"] is False
    assert _set_speed(t9_env, speed=1000)["success"] is False
    assert _set_speed(t9_env, speed="fast")["success"] is False


def test_speedhack_holder_drops_on_process_change(t9_env):
    _set_speed(t9_env, speed=2.0)
    advanced_module._drop_speedhack()
    assert advanced_module._speedhack is None
    assert t9_env.speedhack.linux.resets == 1


def test_speedhack_hook_registered_and_noop_without_bootstrap():
    from cheatstudio.state import STATE

    assert advanced_module._on_process_change in STATE._reset_hooks  # noqa: SLF001
    SESSION.pince = None
    advanced_module._on_process_change()  # must not raise


# --- raw gdb gate -----------------------------------------------------------------


def test_send_gdb_command_disabled_by_default(t9_env, monkeypatch):
    monkeypatch.setattr(SESSION, "settings", type("S", (), {"allow_raw_gdb": False})())
    result = _send_gdb_command(t9_env, command="info registers")
    assert result["success"] is False
    assert "CHEATSTUDIO_ALLOW_RAW_GDB=1" in result["corrective_action"]
    assert t9_env.debugcore.send_command_calls == []


def test_send_gdb_command_enabled(t9_env, monkeypatch):
    monkeypatch.setattr(SESSION, "settings", type("S", (), {"allow_raw_gdb": True})())
    result = _send_gdb_command(t9_env, command="info registers")
    assert result["success"] is True
    assert result["output"] == "fake gdb output"
    assert t9_env.debugcore.send_command_calls == ["info registers"]
    assert _send_gdb_command(t9_env, command="   ")["success"] is False


def test_send_gdb_command_requires_attached_and_initialized(t9_env, monkeypatch):
    monkeypatch.setattr(SESSION, "settings", type("S", (), {"allow_raw_gdb": True})())

    t9_env.debugcore.currentpid = -1
    result = _send_gdb_command(t9_env, command="info registers")
    assert result["success"] is False
    assert "attach" in result["corrective_action"].lower()

    t9_env.debugcore.currentpid = 100
    t9_env.debugcore.gdb_initialized = False
    result = _send_gdb_command(t9_env, command="info registers")
    assert result["success"] is False
    assert "not initialized" in result["error"].lower()
