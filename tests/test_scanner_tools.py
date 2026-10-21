"""Unit tests for scanner tools over FakeMemscan (no real libmemscan)."""

import threading
import time

import pytest

from cheatstudio.errors import CheatStudioError
from cheatstudio.session import SESSION
from cheatstudio.state import StateTracker
from cheatstudio.tools import scanner as scanner_module
from cheatstudio.tools.scanner import (
    ScanManager,
    _aob_scan,
    _get_scan_progress,
    _get_scan_results,
    _scan_new,
    _scan_next,
    _scan_reset,
    _scan_undo,
    _stop_scan,
)
from fakes import (
    INFERIOR_STOPPED,
    DataType,
    FakeLibmemscanError,
    FakeMemscan,
    MatchType,
    make_fake_pince,
)

VICTIM_MEMORY = {
    0x1000: 1000,
    0x2000: 2000,
    0x3000: 1000,
    0x4000: 999,
}


@pytest.fixture
def scan_env(monkeypatch):
    pince = make_fake_pince()
    pince.debugcore.currentpid = 100
    pince.debugcore.inferior_status = INFERIOR_STOPPED
    pince.scancore.memscan.memory_values = dict(VICTIM_MEMORY)
    monkeypatch.setattr(scanner_module, "STATE", StateTracker())
    monkeypatch.setattr(scanner_module, "SCAN_MANAGER", ScanManager())
    return pince


def _run_background(fn, *args, **kwargs):
    result = {}

    def target():
        result["value"] = fn(*args, **kwargs)

    thread = threading.Thread(target=target)
    thread.start()
    thread.join(timeout=10)
    return result["value"]


# --- first scan / next scan / undo ---


def test_first_scan_exact_narrows_and_undo(scan_env):
    memscan = scan_env.scancore.memscan

    first = _scan_new(scan_env, type="int32", scan_type="exact", value=1000)
    assert first["success"] is True and first["status"] == "completed"
    assert first["match_count"] == 2  # 0x1000 and 0x3000

    memscan.memory_values[0x1000] = 1337  # the target changed one of them
    second = _scan_next(scan_env, scan_type="exact", value=1337)
    assert second["success"] is True
    assert second["match_count"] == 1

    addresses = [m["address"] for m in _get_scan_results(scan_env)["results"]]
    assert addresses == [hex(0x1000)]

    undone = _scan_undo(scan_env)
    assert undone["match_count"] == 2
    # one more undo restores the empty pre-scan generation; a third has nothing left
    assert _scan_undo(scan_env)["match_count"] == 0
    assert _scan_undo(scan_env)["success"] is False


def test_first_scan_configure_sequence(scan_env):
    _scan_new(scan_env, type="int32", scan_type="exact", value=1000, alignment=4)
    calls = scan_env.scancore.memscan.calls
    names = [call[0] for call in calls]
    assert names[:4] == ["reset", "attach", "set_data_type", "set_alignment"]
    assert calls[1] == ("attach", 100)
    assert calls[2] == ("set_data_type", DataType.INTEGER32)
    assert ("scan", MatchType.MATCHEQUALTO, 1000, None) in calls


def test_repeated_scan_new_reuses_attachment(scan_env):
    """libmemscan's reset() does not detach: a second attach would raise ALREADY_ATTACHED."""
    first = _scan_new(scan_env, type="int32", scan_type="exact", value=1000)
    assert first["success"] is True
    assert "warning" not in first
    second = _scan_new(scan_env, type="int32", scan_type="exact", value=999)
    assert second["success"] is True
    assert "warning" in second and "discarded" in second["warning"]
    attach_calls = [c for c in scan_env.scancore.memscan.calls if c[0] == "attach"]
    assert attach_calls == [("attach", 100)]


def test_results_values_decoded(scan_env):
    scan_env.scancore.memscan.memory_values = {0x1000: 1337}
    _scan_new(scan_env, type="int32", scan_type="exact", value=1337)
    result = _get_scan_results(scan_env)
    assert result["results"][0]["value"] == 1337
    assert result["results"][0]["address"] == hex(0x1000)


def test_first_scan_unknown_uses_snapshot(scan_env):
    result = _scan_new(scan_env, type="int32", scan_type="unknown")
    assert result["success"] is True and result["match_count"] == len(VICTIM_MEMORY)
    memscan = scan_env.scancore.memscan
    assert ("snapshot",) in memscan.calls
    assert not any(call[0] == "scan" for call in memscan.calls)


def test_type_unknown_alias_and_unknown_value_rejected(scan_env):
    result = _scan_new(scan_env, type="unknown")
    assert result["success"] is True
    rejected = _scan_new(scan_env, type="int32", scan_type="unknown", value=1)
    assert rejected["success"] is False and "takes no value" in rejected["error"]


def test_scan_next_requires_session(scan_env):
    result = _scan_next(scan_env, scan_type="exact", value=1)
    assert result["success"] is False and "scan_new" in result["corrective_action"]


def test_scan_next_unknown_is_rejected(scan_env):
    _scan_new(scan_env, type="int32", scan_type="exact", value=1000)
    result = _scan_next(scan_env, scan_type="unknown")
    assert result["success"] is False and "scan_new" in result["error"]


@pytest.mark.parametrize(
    ("scan_type", "value", "value2", "expected"),
    [
        ("exact", 1000, None, 2),
        ("not_equal", 1000, None, 2),
        ("greater", 999, None, 3),
        ("less", 1001, None, 3),
        ("between", 999, 2000, 4),
    ],
)
def test_filter_semantics(scan_env, scan_type, value, value2, expected):
    result = _scan_new(scan_env, type="int32", scan_type=scan_type, value=value, value2=value2)
    assert result["match_count"] == expected


def test_delta_filters_compare_with_previous_values(scan_env):
    memscan = scan_env.scancore.memscan
    memscan.memory_values = {0x1000: 10, 0x2000: 20}
    _scan_new(scan_env, type="int32", scan_type="unknown")  # snapshot: prev == value
    memscan.memory_values = {0x1000: 15, 0x2000: 20}
    result = _scan_next(scan_env, scan_type="increased_by", value=5)
    assert result["match_count"] == 1  # only 0x1000 grew by exactly 5
    result = _scan_next(scan_env, scan_type="unchanged")
    assert result["match_count"] == 1  # 0x2000 stayed


def test_changed_unchanged_take_no_value(scan_env):
    _scan_new(scan_env, type="int32", scan_type="exact", value=1000, wait_timeout=2.0)
    result = _scan_next(scan_env, scan_type="changed", value=1)
    assert result["success"] is False and "takes no value" in result["error"]


def test_value_coercion_and_errors(scan_env):
    result = _scan_new(scan_env, type="int32", scan_type="exact", value="0x3e8")
    assert result["match_count"] == 2  # "0x3e8" == 1000

    bad = _scan_new(scan_env, type="int32", scan_type="exact", value="banana")
    assert bad["success"] is False and "does not parse" in bad["error"]

    missing_value2 = _scan_new(scan_env, type="int32", scan_type="between", value=1)
    assert missing_value2["success"] is False and "value2" in missing_value2["error"]

    extra_value2 = _scan_new(scan_env, type="int32", scan_type="exact", value=1, value2=2)
    assert extra_value2["success"] is False and "single value" in extra_value2["error"]

    bad_type = _scan_new(scan_env, type="int12")
    assert bad_type["success"] is False and "unknown scan type" in bad_type["error"]

    bad_scan_type = _scan_new(scan_env, type="int32", scan_type="magic")
    assert bad_scan_type["success"] is False and "unknown scan_type" in bad_scan_type["error"]


def test_scan_failure_is_surfaced(scan_env):
    scan_env.scancore.memscan.error_on_scan = FakeLibmemscanError("no memory regions")
    result = _scan_new(scan_env, type="int32", scan_type="exact", value=1)
    assert result["success"] is False
    assert "no memory regions" in result["error"]
    assert scanner_module.SCAN_MANAGER.status() == "error"
    # the error stays sticky until the next scan starts
    progress = _get_scan_progress(scan_env)
    assert progress["status"] == "error" and progress["success"] is False


# --- async behavior: progress / stop ---


def test_slow_scan_reports_scanning_then_completes(scan_env):
    memscan = scan_env.scancore.memscan
    memscan.memory_values = {address: i for i, address in enumerate(range(0x1000, 0x1100))}
    memscan.scan_delay = 0.4

    started = _scan_new(scan_env, type="int32", scan_type="unknown", wait_timeout=0.05)
    assert started["status"] == "scanning"
    assert started["message"].startswith("scan still running")

    progress = _get_scan_progress(scan_env)
    assert progress["status"] == "scanning" and progress["match_count"] is None

    finished = _get_scan_progress(scan_env)  # waits happen via polling
    deadline = time.monotonic() + 5
    while finished["status"] == "scanning" and time.monotonic() < deadline:
        time.sleep(0.05)
        finished = _get_scan_progress(scan_env)
    assert finished["status"] == "completed"
    assert finished["progress"] == 1.0
    assert finished["match_count"] == 0x100


def test_scan_while_running_is_rejected(scan_env):
    scan_env.scancore.memscan.scan_delay = 0.4
    _scan_new(scan_env, type="int32", scan_type="unknown", wait_timeout=0.05)
    busy = _scan_new(scan_env, type="int32", scan_type="exact", value=1)
    assert busy["success"] is False and "already running" in busy["error"]
    results = _get_scan_results(scan_env)
    assert results["success"] is False and "still running" in results["error"]
    scanner_module.SCAN_MANAGER.wait(5)


def test_stop_scan_sets_flag_without_blocking(scan_env):
    memscan = scan_env.scancore.memscan
    memscan.memory_values = {address: i for i, address in enumerate(range(0x1000, 0x1200))}
    memscan.scan_delay = 1.0

    started = _scan_new(scan_env, type="int32", scan_type="unknown", wait_timeout=0.02)
    assert started["status"] == "scanning"

    stopped = _stop_scan(scan_env)
    assert stopped["stopped"] is True
    assert ("set_stop_flag", True) in memscan.calls

    deadline = time.monotonic() + 5
    while _get_scan_progress(scan_env)["status"] == "scanning" and time.monotonic() < deadline:
        time.sleep(0.02)
    assert _get_scan_progress(scan_env)["status"] == "completed"


def test_stop_scan_without_scan(scan_env):
    result = _stop_scan(scan_env)
    assert result["stopped"] is False and "no scan is running" in result["message"]


def test_scan_new_and_next_run_off_the_engine_lock(scan_env):
    """The whole point of ScanManager: the worker must not hold ENGINE_LOCK."""
    memscan = scan_env.scancore.memscan
    memscan.scan_delay = 0.3
    started = _scan_new(scan_env, type="int32", scan_type="unknown", wait_timeout=0.01)
    assert started["status"] == "scanning"
    # If the worker held ENGINE_LOCK this acquire would block for scan_delay.
    assert scanner_module.ENGINE_LOCK.acquire(timeout=0.1) is True
    scanner_module.ENGINE_LOCK.release()
    scanner_module.SCAN_MANAGER.wait(5)


# --- results pagination / reset ---


def test_results_pagination(scan_env):
    memscan = scan_env.scancore.memscan
    memscan.memory_values = {address: 7 for address in range(0x1000, 0x1000 + 50)}
    _scan_new(scan_env, type="int32", scan_type="exact", value=7)

    page = _get_scan_results(scan_env, offset=0, limit=20)
    assert page["total"] == 50 and page["count"] == 20 and page["offset"] == 0
    assert page["results"][0]["address"] == hex(0x1000)

    page2 = _get_scan_results(scan_env, offset=40, limit=20)
    assert page2["count"] == 10 and page2["results"][0]["address"] == hex(0x1000 + 40)

    capped = _get_scan_results(scan_env, offset=0, limit=5000)
    assert capped["limit"] == 1000  # API cap


def test_results_require_finished_scan(scan_env):
    memscan = scan_env.scancore.memscan
    memscan.scan_delay = 0.3
    _scan_new(scan_env, type="int32", scan_type="unknown", wait_timeout=0.01)
    result = _get_scan_results(scan_env)
    assert result["success"] is False and "still running" in result["error"]
    scanner_module.SCAN_MANAGER.wait(5)


def test_scan_reset(scan_env):
    _scan_new(scan_env, type="int32", scan_type="exact", value=1000)
    result = _scan_reset(scan_env)
    assert result["success"] is True
    assert scanner_module.SCAN_MANAGER.status() == "idle"
    assert ("reset",) in scan_env.scancore.memscan.calls
    assert _scan_next(scan_env, scan_type="exact", value=1)["success"] is False


def test_scan_reset_while_running_is_refused(scan_env):
    scan_env.scancore.memscan.scan_delay = 0.3
    _scan_new(scan_env, type="int32", scan_type="unknown", wait_timeout=0.01)
    result = _scan_reset(scan_env)
    assert result["success"] is False and "stop_scan" in result["corrective_action"]
    scanner_module.SCAN_MANAGER.wait(5)


# --- reset_for_process_change integration ---


def test_process_change_stops_and_resets_scan(scan_env, monkeypatch):
    from cheatstudio import state as state_module

    _scan_new(scan_env, type="int32", scan_type="unknown")
    monkeypatch.setattr(SESSION, "pince", scan_env, raising=False)
    try:
        # The hook lives on the global STATE singleton (registered at import).
        state_module.STATE.reset_for_process_change()
        memscan = scan_env.scancore.memscan
        assert scanner_module.SCAN_MANAGER.status() == "idle"
        assert ("reset",) in memscan.calls
        assert ("detach",) in memscan.calls  # stale attachment dropped
        assert memscan.attached_pid is None
        assert scanner_module.SCAN_MANAGER.attached_pid() is None
    finally:
        monkeypatch.setattr(SESSION, "pince", None, raising=False)


def test_process_change_hook_without_bootstrap_is_noop():
    # SESSION.pince is None in unit tests: the hook must not blow up or bootstrap.
    from cheatstudio.state import StateTracker

    tracker = StateTracker()
    tracker.add_reset_hook(scanner_module._on_process_change)
    tracker.reset_for_process_change()  # must not raise


# --- aob_scan ---


def test_aob_scan_success(scan_env):
    scan_env.debugcore.aob_hits = [0x401000, 0x401234]
    result = _aob_scan(scan_env, pattern="48 8b 05 ?? ?? ?? ??")
    assert result["success"] is True
    assert result["count"] == 2
    assert result["addresses"] == [hex(0x401000), hex(0x401234)]
    assert scan_env.debugcore.calls[-1] == ("aob_scan", "48 8b 05 ?? ?? ?? ??", None, None, 1000)


def test_aob_scan_filters_and_limit(scan_env):
    _aob_scan(scan_env, pattern="90 ?? 90", writable=True, executable=False, limit=5)
    assert scan_env.debugcore.calls[-1] == ("aob_scan", "90 ?? 90", True, False, 5)


def test_aob_scan_pattern_validation(scan_env):
    result = _aob_scan(scan_env, pattern="48 8b 05 ZZ")
    assert result["success"] is False and "invalid pattern token" in result["error"]
    result = _aob_scan(scan_env, pattern="")
    assert result["success"] is False and "pattern" in result["error"]
    result = _aob_scan(scan_env, pattern="48", limit=0)
    assert result["success"] is False and "limit" in result["error"]


# --- ScanManager unit behavior ---


def test_manager_status_lifecycle():
    manager = ScanManager()
    assert manager.status() == "idle"
    memscan = FakeMemscan()
    memscan.memory_values = {0x1000: 1}
    manager.start(memscan, snapshot=True, wait_timeout=5)
    assert manager.status() == "completed"
    manager.reset_state()
    assert manager.status() == "idle"


def test_manager_worker_error_is_raised_on_wait():
    manager = ScanManager()
    memscan = FakeMemscan()
    memscan.error_on_scan = FakeLibmemscanError("boom")
    manager.start(
        memscan, snapshot=False, match_type=MatchType.MATCHEQUALTO, value1=1, wait_timeout=5
    )
    with pytest.raises(CheatStudioError, match="boom"):
        manager.raise_if_error()


def test_background_tool_call_is_thread_safe(scan_env):
    """scan_new from another thread (as FastMCP would) works against the manager."""
    scan_env.scancore.memscan.memory_values = {0x1000: 5}
    result = _run_background(
        _scan_new, scan_env, type="int32", scan_type="exact", value=5, wait_timeout=5.0
    )
    assert result["success"] is True and result["match_count"] == 1
