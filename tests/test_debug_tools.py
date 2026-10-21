"""Unit tests for the debug tools over the FakeDebugcore (no real libpince)."""

import pytest

from cheatstudio import freeze as freeze_module
from cheatstudio.session import SESSION
from cheatstudio.state import StateTracker
from cheatstudio.tools import debug as debug_module
from cheatstudio.tools.debug import (
    _add_breakpoint,
    _add_watchpoint,
    _delete_breakpoint,
    _find_what_accesses,
    _get_registers,
    _get_stack_trace,
    _list_breakpoints,
    _modify_breakpoint,
)
from fakes import (
    BREAKPOINT_TYPE,
    INFERIOR_RUNNING,
    INFERIOR_STOPPED,
    WATCHPOINT_TYPE,
    make_fake_pince,
)


@pytest.fixture
def debug_env(monkeypatch):
    pince = make_fake_pince()
    pince.debugcore.currentpid = 100
    pince.debugcore.inferior_status = INFERIOR_STOPPED
    pince.debugcore.symbols["&counter"] = ("0x402030", "0x402030", "counter")
    pince.debugcore.symbols["main"] = ("0x401200", "0x401200", "main")
    monkeypatch.setattr(debug_module, "STATE", StateTracker())
    monkeypatch.setattr(SESSION, "pince", pince, raising=False)
    return pince


# --- guards ---------------------------------------------------------------------


def test_registers_require_stopped(debug_env):
    debug_env.debugcore.inferior_status = INFERIOR_RUNNING
    result = _get_registers(debug_env, include_float=False)
    assert result["success"] is False
    assert "run_control('pause')" in result["corrective_action"]


def test_stack_trace_requires_stopped(debug_env):
    debug_env.debugcore.inferior_status = INFERIOR_RUNNING
    result = _get_stack_trace(debug_env, max_frames=10)
    assert result["success"] is False
    assert "run_control('pause')" in result["corrective_action"]


def test_debug_tools_require_target(debug_env, monkeypatch):
    debug_env.debugcore.currentpid = -1
    for tool in (_get_registers, _get_stack_trace, _list_breakpoints):
        result = tool(debug_env, **({"include_float": False} if tool is _get_registers else {}))
        assert result["success"] is False
        assert "attach" in result["corrective_action"].lower()


# --- registers / stack -------------------------------------------------------------


def test_get_registers_stopped(debug_env):
    result = _get_registers(debug_env, include_float=False)
    assert result["success"] is True
    assert result["rip"] == hex(0x40119B)
    assert result["rsp"] == hex(0x7FFDFFFFE000)
    assert result["registers"]["rax"] == hex(0x1000)
    assert "float_registers" not in result


def test_get_registers_with_float(debug_env):
    result = _get_registers(debug_env, include_float=True)
    assert result["success"] is True
    assert "xmm0" in result["float_registers"]
    assert ("read_float_registers",) in debug_env.debugcore.calls


def test_get_stack_trace_parses_libpince_format(debug_env):
    debug_env.debugcore.stacktrace = [
        ["0x40123b <main>", "0x7ffdffffdfe0(rsp+0x0)"],
        ["0x7f3a2b1c4d10 <__libc_start_call_main>", "0x7ffdffffe060(rsp+0x80)"],
    ]
    result = _get_stack_trace(debug_env, max_frames=10)
    assert result["success"] is True
    assert result["count"] == 2
    first, second = result["frames"]
    assert first["frame"] == 0
    assert first["return_address"] == "0x40123b"
    assert first["symbol"] == "<main>"
    assert first["location"] == "0x7ffdffffdfe0"
    assert first["location_detail"] == "(rsp+0x0)"
    assert second["symbol"] == "<__libc_start_call_main>"


def test_get_stack_trace_caps_frames(debug_env):
    debug_env.debugcore.stacktrace = [
        [f"0x4012{i:02x} <func>", "0x7ffdffffdfe0(rsp+0x0)"] for i in range(10)
    ]
    result = _get_stack_trace(debug_env, max_frames=3)
    assert result["count"] == 3
    assert _get_stack_trace(debug_env, max_frames=0)["success"] is False


# --- breakpoints ---------------------------------------------------------------


def test_add_breakpoint_hardware_reports_gdb_type(debug_env):
    result = _add_breakpoint(debug_env, expr="main", type="hardware")
    assert result["success"] is True
    assert result["id"] == 1
    assert result["requested_type"] == "hardware"
    assert result["type"] == "hardware"  # from get_breakpoint_info lookup
    assert ("add_breakpoint", "main", BREAKPOINT_TYPE.HARDWARE) in debug_env.debugcore.calls


def test_add_breakpoint_wraps_running_target_in_temporary_interruption(debug_env):
    debug_env.debugcore.inferior_status = INFERIOR_RUNNING
    result = _add_breakpoint(debug_env, expr="main")
    assert result["success"] is True
    calls = [c[0] for c in debug_env.debugcore.calls]
    assert "temporary_interruption" in calls
    assert debug_env.debugcore.inferior_status == INFERIOR_RUNNING  # resumed after


def test_add_breakpoint_rejects_bad_type_and_duplicates(debug_env):
    assert _add_breakpoint(debug_env, expr="main", type="magic")["success"] is False
    first = _add_breakpoint(debug_env, expr="main")
    assert first["success"] is True
    duplicate = _add_breakpoint(debug_env, expr="main")
    assert duplicate["success"] is False
    assert "list_breakpoints" in duplicate["corrective_action"]


def test_add_software_breakpoint(debug_env):
    result = _add_breakpoint(debug_env, expr="main", type="software")
    assert result["success"] is True
    assert ("add_breakpoint", "main", BREAKPOINT_TYPE.SOFTWARE) in debug_env.debugcore.calls


def test_add_watchpoint_write_mode(debug_env):
    result = _add_watchpoint(debug_env, expr="&counter", length=4, mode="write")
    assert result["success"] is True
    assert result["chained_ids"] == []
    assert result["mode"] == "write_only"
    assert ("add_watchpoint", "&counter", 4, WATCHPOINT_TYPE.WRITE_ONLY) in (
        debug_env.debugcore.calls
    )


def test_add_watchpoint_access_alias_and_chain_split(debug_env):
    result = _add_watchpoint(debug_env, expr="&buffer", length=20, mode="access")
    assert result["success"] is True
    assert result["mode"] == "both"  # 'access' aliases to BOTH
    assert len(result["chained_ids"]) == 2  # 20 bytes -> 3 slots of 8
    assert debug_env.debugcore.chained_breakpoints  # libpince records the chain


def test_add_watchpoint_slot_exhaustion_refused(debug_env):
    # four 8-byte watchpoints occupy all x86 hardware debug registers
    for index in range(4):
        assert _add_watchpoint(debug_env, expr=f"&slot{index}", length=8)["success"] is True
    result = _add_watchpoint(debug_env, expr="&one_more", length=4)
    assert result["success"] is False
    assert "hardware debug slots" in result["corrective_action"]


def test_watchpoint_length_validation(debug_env):
    assert _add_watchpoint(debug_env, expr="&x", length=0)["success"] is False
    assert _add_watchpoint(debug_env, expr="&x", length=100)["success"] is False
    assert _add_watchpoint(debug_env, expr="&x", length="four")["success"] is False


def test_list_breakpoints(debug_env):
    _add_breakpoint(debug_env, expr="main", type="software")
    _add_watchpoint(debug_env, expr="&counter", length=4, mode="write")
    listing = _list_breakpoints(debug_env)
    assert listing["count"] == 2
    kinds = sorted(bp["type"] for bp in listing["breakpoints"])
    assert kinds == ["breakpoint", "hw breakpoint"]
    bp = listing["breakpoints"][0]
    assert {
        "id",
        "type",
        "hardware",
        "enabled",
        "address",
        "size",
        "on_hit",
        "hit_count",
        "condition",
    } <= set(bp)


def test_modify_breakpoint_actions(debug_env):
    added = _add_breakpoint(debug_env, expr="main")
    bp_id = added["id"]
    assert _modify_breakpoint(debug_env, id=bp_id, action="disable")["success"] is True
    listing = _list_breakpoints(debug_env)
    assert listing["breakpoints"][0]["enabled"] is False

    assert _modify_breakpoint(debug_env, id=bp_id, action="enable")["success"] is True
    assert _list_breakpoints(debug_env)["breakpoints"][0]["enabled"] is True

    result = _modify_breakpoint(debug_env, id=bp_id, action="condition", condition="$rax>0")
    assert result["success"] is True
    assert _list_breakpoints(debug_env)["breakpoints"][0]["condition"] == "$rax>0"

    # refuse the invalid shapes
    assert _modify_breakpoint(debug_env, id=bp_id, action="explode")["success"] is False
    assert _modify_breakpoint(debug_env, id=bp_id, action="condition")["success"] is False
    assert _modify_breakpoint(debug_env, id=999, action="enable")["success"] is False


def test_delete_breakpoint(debug_env):
    added = _add_breakpoint(debug_env, expr="main")
    assert _delete_breakpoint(debug_env, id=added["id"])["success"] is True
    assert _list_breakpoints(debug_env)["count"] == 0
    assert _delete_breakpoint(debug_env, id=added["id"])["success"] is False


def test_delete_watchpoint_removes_whole_chain(debug_env):
    added = _add_watchpoint(debug_env, expr="&buffer", length=20)
    assert len(added["chained_ids"]) == 2  # a real chain exists
    assert _delete_breakpoint(debug_env, id=added["id"])["success"] is True
    assert _list_breakpoints(debug_env)["count"] == 0  # chain members died together
    assert debug_env.debugcore.chained_breakpoints == []


# --- find_what_accesses ---------------------------------------------------------


def _seed_hits(pince):
    pince.debugcore.track_info = {
        "0x40119b": [15, "0x401197", {"rax": "0x402030", "edx": "0x3e8"}, {}, "mov [rax], edx"],
        "0x4011a4": [3, "0x40119b", {"rax": "0x402030"}, {}, "add [rax], 1"],
    }


def test_find_what_accesses_stopped_target_round_trip(debug_env):
    _seed_hits(debug_env)
    result = _find_what_accesses(debug_env, addr="&counter", mode="write", duration=0.2, length=4)
    assert result["success"] is True
    assert result["address"] == hex(0x402030)
    assert result["hit_count"] == 18
    top = result["hits"][0]
    assert top["pc"] == "0x40119b"  # sorted by hit count
    assert top["count"] == 15
    assert top["disasm"] == "mov [rax], edx"
    assert top["registers"]["edx"] == "0x3e8"
    # stopped -> stopped: continued for the window, interrupted after it
    assert debug_env.debugcore.inferior_status == INFERIOR_STOPPED
    calls = [c[0] for c in debug_env.debugcore.calls]
    assert calls.count("continue_inferior") == 1
    assert ("interrupt_inferior", 1) in debug_env.debugcore.calls
    # tracking watchpoints torn down (length 4 -> a single slot)
    assert result["watchpoints_deleted"] == [1]
    assert all(
        ("delete_breakpoint", wid) in debug_env.debugcore.calls
        for wid in result["watchpoints_deleted"]
    )


def test_find_what_accesses_running_target_restored(debug_env):
    debug_env.debugcore.inferior_status = INFERIOR_RUNNING
    _seed_hits(debug_env)
    result = _find_what_accesses(debug_env, addr="0x402030", duration=0.1)
    assert result["success"] is True
    # running -> running: interrupted for teardown, resumed in the finally
    assert debug_env.debugcore.inferior_status == INFERIOR_RUNNING
    calls = [c[0] for c in debug_env.debugcore.calls]
    assert calls.count("continue_inferior") == 1


def test_find_what_accesses_no_hits_explains(debug_env):
    debug_env.debugcore.track_info = ""
    result = _find_what_accesses(debug_env, addr="&counter", duration=0.1)
    assert result["success"] is True
    assert result["hits"] == []
    assert "no hits recorded" in result["message"]


def test_find_what_accesses_watchpoint_setup_failure(debug_env):
    debug_env.debugcore.track_info = {}
    # 4 slots already busy -> track_watchpoint returns None
    for _ in range(4):
        _add_watchpoint(debug_env, expr="&x", length=8)
    result = _find_what_accesses(debug_env, addr="&counter", duration=0.1)
    assert result["success"] is False
    assert "hardware debug slots" in result["corrective_action"]


def test_find_what_accesses_validates_inputs(debug_env):
    assert _find_what_accesses(debug_env, addr="&counter", duration=100)["success"] is False
    assert _find_what_accesses(debug_env, addr="&counter", duration="soon")["success"] is False
    assert _find_what_accesses(debug_env, addr="&counter", length=99)["success"] is False
    assert _find_what_accesses(debug_env, addr="&counter", mode="teleport")["success"] is False


# --- process-change hook -----------------------------------------------------------


def test_process_change_hook_clears_libpince_breakpoint_state():
    from cheatstudio.state import STATE

    pince = make_fake_pince()
    pince.debugcore.breakpoint_on_hit_dict = {"1": 2, "2": 1}
    pince.debugcore.chained_breakpoints = [[1, 2, 3]]
    monkey_pince = SESSION
    saved = freeze_module.FREEZE_MANAGER  # freeze hook fires too; keep it inert
    freeze_module.FREEZE_MANAGER = freeze_module.FreezeManager()
    try:
        monkey_pince.pince = pince  # type: ignore[attr-defined]
        debug_module._on_process_change()
        assert pince.debugcore.breakpoint_on_hit_dict == {}
        assert pince.debugcore.chained_breakpoints == []
        # and the hook is wired into the real global STATE
        assert debug_module._on_process_change in STATE._reset_hooks  # noqa: SLF001
    finally:
        monkey_pince.pince = None  # type: ignore[attr-defined]
        freeze_module.FREEZE_MANAGER = saved


def test_process_change_hook_without_bootstrap_is_noop():
    from cheatstudio.session import SESSION

    SESSION.pince = None
    debug_module._on_process_change()  # must not raise
