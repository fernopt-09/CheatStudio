"""Unit tests for process tools, run against libpince fakes (no gdb, no PINCE)."""

import pytest

from cheatstudio.state import StateTracker, TargetState
from cheatstudio.tools import process as process_module
from cheatstudio.tools.process import (
    _attach,
    _create_process,
    _detach,
    _list_processes,
    _require_force_for_session_change,
    _run_control,
    _toggle_attach,
)
from fakes import (
    ATTACH_ALREADY_DEBUGGING,
    ATTACH_PERM_DENIED,
    INFERIOR_RUNNING,
    INFERIOR_STOPPED,
    TOGGLE_ATTACHED,
    FakeDebugcore,
    make_fake_pince,
)


@pytest.fixture
def fresh_state(monkeypatch):
    """Isolate the module-global STATE tracker per test.

    Also fakes the kernel TracerPid probe (unit tests must not read /proc of
    the host); the negative-case test overrides it back to 0.
    """
    tracker = StateTracker()
    monkeypatch.setattr(process_module, "STATE", tracker)
    monkeypatch.setattr(process_module, "_tracer_pid", lambda pid: 99999)
    return tracker


# --- list_processes ---


def test_list_processes_all_and_attached_marker(fresh_state):
    pince = make_fake_pince()
    pince.debugcore.currentpid = 200
    result = _list_processes(pince)
    assert result["success"] is True
    assert result["count"] == 4
    assert result["truncated"] is False
    attached = [p for p in result["processes"] if p.get("attached")]
    assert [p["pid"] for p in attached] == [200]


def test_list_processes_filter_by_name_and_pid(fresh_state):
    pince = make_fake_pince()
    by_name = _list_processes(pince, name_filter="CHROME")
    assert by_name["count"] == 2 and {p["pid"] for p in by_name["processes"]} == {200, 201}
    by_pid = _list_processes(pince, name_filter="100")
    assert by_pid["count"] == 1 and by_pid["processes"][0]["name"] == "sleep"
    none = _list_processes(pince, name_filter="nonexistent-thing")
    assert none["count"] == 0 and none["processes"] == []


def test_list_processes_truncation(fresh_state):
    pince = make_fake_pince()
    pince.utils.processes = [(str(i), "u", "app") for i in range(3000)]
    result = _list_processes(pince)
    assert result["count"] == 3000
    assert result["truncated"] is True
    assert len(result["processes"]) == 500


# --- attach ---


def test_attach_by_unique_name(fresh_state):
    pince = make_fake_pince()
    result = _attach(pince, pid_or_name="sleep")
    assert result["success"] is True
    assert result["pid"] == 100
    assert result["name"] == "sleep"
    assert pince.debugcore.calls[-1] == ("continue_inferior",)
    assert result["state"] == TargetState.RUNNING.value  # auto-resumed to avoid freezing targets


def test_attach_with_pause_leaves_stopped(fresh_state):
    pince = make_fake_pince()
    result = _attach(pince, pid_or_name="sleep", pause=True)
    assert result["success"] is True
    assert result["pid"] == 100
    assert ("continue_inferior",) not in pince.debugcore.calls
    assert result["state"] == TargetState.STOPPED.value


def test_attach_by_pid(fresh_state):
    pince = make_fake_pince()
    result = _attach(pince, pid_or_name="300")
    assert result["success"] is True and result["pid"] == 300


def test_attach_ambiguous_name_lists_candidates(fresh_state):
    pince = make_fake_pince()
    result = _attach(pince, pid_or_name="chrome")
    assert result["success"] is False
    assert result["candidates"] == [
        {"pid": 200, "user": "kazah", "name": "chrome"},
        {"pid": 201, "user": "kazah", "name": "chrome"},
    ]
    assert "exact numeric pid" in result["corrective_action"]
    assert pince.debugcore.calls == []  # no attach attempted


def test_attach_no_match(fresh_state):
    pince = make_fake_pince()
    result = _attach(pince, pid_or_name="does-not-exist")
    assert result["success"] is False
    assert "list_processes" in result["corrective_action"]


def test_attach_exact_pid_wins_over_name_matches(fresh_state):
    pince = make_fake_pince()
    pince.utils.processes = [("100", "kazah", "sleep"), ("1100", "root", "kworker/100:0")]
    result = _attach(pince, pid_or_name="100")
    assert result["success"] is True
    assert result["pid"] == 100


def test_attach_digit_needle_without_exact_pid_disambiguates(fresh_state):
    pince = make_fake_pince()
    pince.utils.processes = [
        ("1100", "root", "kworker/100:0"),
        ("2100", "root", "kworker/100:1"),
    ]
    result = _attach(pince, pid_or_name="100")
    assert result["success"] is False
    assert [c["pid"] for c in result["candidates"]] == [1100, 2100]


def test_attach_digit_needle_single_name_match_attaches(fresh_state):
    pince = make_fake_pince()
    pince.utils.processes = [("1100", "root", "kworker/100:0")]
    result = _attach(pince, pid_or_name="100")
    assert result["success"] is True
    assert result["pid"] == 1100


def test_attach_empty_query(fresh_state):
    result = _attach(make_fake_pince(), pid_or_name="  ")
    assert result["success"] is False and "empty" in result["error"]


@pytest.mark.parametrize(
    ("code", "expected_fragment"),
    [
        (1, "server itself"),
        (3, "not a valid process"),
        (4, "already attached"),
        (5, "another debugger"),
        (6, "permission denied"),
    ],
)
def test_attach_result_code_mapping(fresh_state, code, expected_fragment):
    pince = make_fake_pince()
    pince.debugcore.attach_result = code
    result = _attach(pince, pid_or_name="sleep")
    assert result["success"] is False
    assert expected_fragment in result["error"]


def test_attach_perm_denied_carries_ptrace_hint(fresh_state):
    pince = make_fake_pince()
    pince.debugcore.attach_result = ATTACH_PERM_DENIED
    result = _attach(pince, pid_or_name="sleep")
    assert "sudo" in result["corrective_action"]
    assert "create_process" in result["corrective_action"]


def test_attach_gdb_init_failure_maps_none_return(fresh_state):
    pince = make_fake_pince()

    def fail_init(pid):
        pince.debugcore.calls.append(("attach", pid))
        return None

    pince.debugcore.attach = fail_init
    result = _attach(pince, pid_or_name="sleep")
    assert result["success"] is False
    assert "check_environment" in result["corrective_action"]


def test_attach_success_resets_phase_out(fresh_state):
    fresh_state.phased_out = True
    pince = make_fake_pince()
    result = _attach(pince, pid_or_name="sleep")
    assert result["success"] is True
    assert fresh_state.phased_out is False


def test_attach_kernel_denial_detected(fresh_state, monkeypatch):
    """libpince can return SUCCESSFUL while the kernel denied gdb's attach."""
    pince = make_fake_pince()
    monkeypatch.setattr(process_module, "_tracer_pid", lambda pid: 0)
    result = _attach(pince, pid_or_name="sleep")
    assert result["success"] is False
    assert "not traced" in result["error"]
    assert "sudo" in result["corrective_action"]
    assert "create_process" in result["corrective_action"]
    assert ("detach",) in pince.debugcore.calls  # polluted session cleaned up
    assert fresh_state.phased_out is False


def test_attach_kernel_verification_passes_when_traced(fresh_state, monkeypatch):
    pince = make_fake_pince()
    monkeypatch.setattr(process_module, "_tracer_pid", lambda pid: 99999)
    result = _attach(pince, pid_or_name="sleep")
    assert result["success"] is True
    assert result["pid"] == 100


def test_attach_to_phased_out_same_pid_requires_toggle(fresh_state):
    pince = make_fake_pince()
    pince.debugcore.currentpid = 100
    pince.debugcore.inferior_status = INFERIOR_RUNNING
    fresh_state.phased_out = True
    result = _attach(pince, pid_or_name="sleep")
    assert result["success"] is False
    assert "toggle_attach" in result["corrective_action"]
    assert ("attach", 100) not in pince.debugcore.calls


def test_attach_elsewhere_requires_force(fresh_state):
    pince = make_fake_pince()
    pince.debugcore.currentpid = 200
    pince.debugcore.inferior_status = INFERIOR_STOPPED
    result = _attach(pince, pid_or_name="sleep", force=False)
    assert result["success"] is False
    assert "force=true" in result["corrective_action"]
    forced = _attach(pince, pid_or_name="sleep", force=True)
    assert forced["success"] is True


def test_attach_same_pid_when_attached_is_fine(fresh_state):
    pince = make_fake_pince()
    pince.debugcore.currentpid = 100
    pince.debugcore.inferior_status = INFERIOR_STOPPED
    pince.debugcore.attach_result = ATTACH_ALREADY_DEBUGGING
    result = _attach(pince, pid_or_name="100", force=False)
    # libpince itself returns ALREADY_DEBUGGING; the tool must not demand force
    assert result["success"] is False
    assert "already attached" in result["error"]
    assert "force" not in result.get("corrective_action", "")


# --- create_process ---


def test_create_process_success(fresh_state):
    pince = make_fake_pince()
    result = _create_process(pince, "/bin/sleep", args="60")
    assert result["success"] is True
    assert result["pid"] == 4242
    assert result["state"] == TargetState.STOPPED.value
    assert pince.debugcore.calls[0] == ("create_process", "/bin/sleep", "60")


def test_create_process_resolves_via_path(fresh_state, tmp_path, monkeypatch):
    pince = make_fake_pince()
    monkeypatch.setattr(
        process_module.shutil, "which", lambda name: "/usr/bin/sleep" if name == "sleep" else None
    )
    result = _create_process(pince, "sleep")
    assert result["success"] is True
    assert result["path"] == "/usr/bin/sleep"


def test_create_process_missing_binary(fresh_state):
    result = _create_process(make_fake_pince(), "/definitely/not/here")
    assert result["success"] is False
    assert "executable not found" in result["error"]


def test_create_process_failure_message_mentions_session_loss(fresh_state):
    pince = make_fake_pince()
    pince.debugcore.create_result = False
    result = _create_process(pince, "/bin/sleep")
    assert result["success"] is False
    assert "previous session is discarded" in result["corrective_action"]


def test_create_process_requires_force_when_attached(fresh_state):
    pince = make_fake_pince()
    pince.debugcore.currentpid = 100
    pince.debugcore.inferior_status = INFERIOR_STOPPED
    result = _create_process(pince, "/bin/sleep", force=False)
    assert result["success"] is False
    assert "force=true" in result["corrective_action"]
    ok = _create_process(pince, "/bin/sleep", force=True)
    assert ok["success"] is True


# --- detach / toggle_attach ---


def test_detach_without_target(fresh_state):
    result = _detach(make_fake_pince())
    assert result["success"] is False and "no process is attached" in result["error"]


def test_detach_success(fresh_state):
    pince = make_fake_pince()
    pince.debugcore.currentpid = 100
    pince.debugcore.inferior_status = INFERIOR_STOPPED
    result = _detach(pince)
    assert result["success"] is True
    assert result["detached_pid"] == 100
    assert fresh_state.phased_out is False


def test_detach_phased_out_redirects_to_toggle(fresh_state):
    pince = make_fake_pince()
    pince.debugcore.currentpid = 100
    fresh_state.phased_out = True
    result = _detach(pince)
    assert result["success"] is False
    assert "toggle_attach" in result["corrective_action"]


def test_toggle_attach_phase_out_and_back(fresh_state):
    pince = make_fake_pince()
    pince.debugcore.currentpid = 100
    pince.debugcore.inferior_status = INFERIOR_RUNNING

    out = _toggle_attach(pince)
    assert out["success"] is True and out["state"] == TargetState.PHASED_OUT.value
    assert fresh_state.phased_out is True

    pince.debugcore.toggle_result = TOGGLE_ATTACHED
    back = _toggle_attach(pince)
    assert back["success"] is True and back["state"] != TargetState.PHASED_OUT.value
    assert fresh_state.phased_out is False


def test_toggle_attach_gdb_error(fresh_state):
    pince = make_fake_pince()
    pince.debugcore.currentpid = 100

    def fail_toggle():
        pince.debugcore.calls.append(("toggle_attach",))
        return None

    pince.debugcore.toggle_attach = fail_toggle
    result = _toggle_attach(pince)
    assert result["success"] is False and "gdb error" in result["error"]


def test_toggle_attach_requires_target(fresh_state):
    result = _toggle_attach(make_fake_pince())
    assert result["success"] is False
    assert "attach a target first" in result["corrective_action"]


# --- run_control ---


def test_run_control_pause_from_running(fresh_state):
    pince = make_fake_pince()
    pince.debugcore.currentpid = 100
    pince.debugcore.inferior_status = INFERIOR_RUNNING
    result = _run_control(pince, action="pause")
    assert result["success"] is True
    assert ("interrupt_inferior", 1) in pince.debugcore.calls  # STOP_REASON.PAUSE
    assert result["state"] == TargetState.STOPPED.value


def test_run_control_pause_failure(fresh_state):
    pince = make_fake_pince()
    pince.debugcore.currentpid = 100
    pince.debugcore.inferior_status = INFERIOR_RUNNING
    pince.debugcore.interrupt_result = False
    result = _run_control(pince, action="pause")
    assert result["success"] is False and "failed to stop" in result["error"]


def test_run_control_pause_when_already_stopped(fresh_state):
    pince = make_fake_pince()
    pince.debugcore.currentpid = 100
    pince.debugcore.inferior_status = INFERIOR_STOPPED
    result = _run_control(pince, action="pause")
    assert result["success"] is False
    assert "already stopped" in result["error"]


def test_run_control_resume_requires_stopped(fresh_state):
    pince = make_fake_pince()
    pince.debugcore.currentpid = 100
    pince.debugcore.inferior_status = INFERIOR_RUNNING
    result = _run_control(pince, action="resume")
    assert result["success"] is False
    assert "run_control('pause')" in result["corrective_action"]


def test_run_control_steps_dispatch(fresh_state):
    pince = make_fake_pince()
    pince.debugcore.currentpid = 100
    for action, expected_call in [
        ("resume", "continue_inferior"),
        ("step_into", "step_instruction"),
        ("step_over", "step_over_instruction"),
        ("step_out", "execute_till_return"),
    ]:
        pince.debugcore.inferior_status = INFERIOR_STOPPED  # resume flips it back to RUNNING
        result = _run_control(pince, action=action)
        assert result["success"] is True, result
        assert any(call[0] == expected_call for call in pince.debugcore.calls)


def test_run_control_unknown_action(fresh_state):
    result = _run_control(make_fake_pince(), action="teleport")
    assert result["success"] is False
    assert "valid actions" in result["corrective_action"]


def test_run_control_requires_attached(fresh_state):
    result = _run_control(make_fake_pince(), action="resume")
    assert result["success"] is False
    assert "no process is attached" in result["error"]


# --- _require_force_for_session_change ---


def test_force_guard_same_pid_is_allowed(fresh_state):
    dc = FakeDebugcore()
    dc.currentpid = 100
    snap = StateTracker().snapshot(dc)
    assert _require_force_for_session_change(snap, 100, force=False) is None


def test_force_guard_no_target_is_allowed():
    snap = StateTracker().snapshot(FakeDebugcore())
    assert _require_force_for_session_change(snap, 999, force=False) is None


def test_force_guard_blocks_without_force():
    from cheatstudio.errors import CheatStudioError

    dc = FakeDebugcore()
    dc.currentpid = 100
    snap = StateTracker().snapshot(dc)
    with pytest.raises(CheatStudioError) as exc_info:
        _require_force_for_session_change(snap, 999, force=False)
    assert "force=true" in exc_info.value.corrective_action
    assert "discards" in str(exc_info.value)
