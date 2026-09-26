"""Unit tests for the state machine (state.py) with fake debugcore globals."""

from cheatstudio.state import StateTracker, TargetState
from fakes import INFERIOR_RUNNING, INFERIOR_STOPPED, FakeDebugcore


def test_no_target_when_currentpid_is_minus_one():
    tracker = StateTracker()
    snap = tracker.snapshot(FakeDebugcore())
    assert snap.state is TargetState.NO_TARGET
    assert snap.pid == -1


def test_running_and_stopped_mapping():
    tracker = StateTracker()
    dc = FakeDebugcore()
    dc.currentpid = 123
    dc.inferior_status = INFERIOR_RUNNING
    assert tracker.snapshot(dc).state is TargetState.RUNNING
    dc.inferior_status = INFERIOR_STOPPED
    assert tracker.snapshot(dc).state is TargetState.STOPPED


def test_unknown_status_maps_conservatively_to_running():
    tracker = StateTracker()
    dc = FakeDebugcore()
    dc.currentpid = 123
    dc.inferior_status = -1  # before the first observer event
    snap = tracker.snapshot(dc)
    assert snap.state is TargetState.RUNNING


def test_driving_inferior_overrides_status():
    tracker = StateTracker()
    dc = FakeDebugcore()
    dc.currentpid = 123
    dc.inferior_status = INFERIOR_RUNNING
    dc.driving_inferior = True
    assert tracker.snapshot(dc).state is TargetState.DRIVING


def test_phased_out_flag_takes_precedence():
    tracker = StateTracker()
    dc = FakeDebugcore()
    dc.currentpid = 123
    dc.inferior_status = INFERIOR_RUNNING
    tracker.phased_out = True
    snap = tracker.snapshot(dc)
    assert snap.state is TargetState.PHASED_OUT
    assert snap.pid == 123


def test_no_target_self_heals_stale_phase_out():
    tracker = StateTracker()
    tracker.phased_out = True
    tracker.snapshot(FakeDebugcore())  # target is gone
    assert tracker.phased_out is False


def test_reset_for_process_change_clears_phase_out():
    tracker = StateTracker()
    tracker.phased_out = True
    tracker.reset_for_process_change()
    assert tracker.phased_out is False


def test_snapshot_carries_stop_reason_and_gdb_flag():
    tracker = StateTracker()
    dc = FakeDebugcore()
    dc.currentpid = 123
    dc.inferior_status = INFERIOR_STOPPED
    dc.stop_reason = 2
    dc.gdb_initialized = True
    snap = tracker.snapshot(dc)
    assert snap.stop_reason == 2
    assert snap.gdb_initialized is True
