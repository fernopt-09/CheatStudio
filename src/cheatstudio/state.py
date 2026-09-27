"""Target/session state machine mirroring PINCE's availability tree.

libpince exposes its state through module globals (``currentpid``,
``inferior_status``, ``driving_inferior``, ``gdb_initialized``). The phase-out
state (gdb detached via ``toggle_attach`` while the session is kept) has no
libpince-side flag, so the tracker holds it. Every tool call re-reads the
state — nothing is cached across calls.

Enum values are verified against PINCE 0.10.2 (``typedefs.INFERIOR_STATUS``);
if libpince is importable its real values are used.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum

try:  # pragma: no cover - depends on whether libpince is importable
    from libpince import typedefs as _typedefs

    _INFERIOR_RUNNING = _typedefs.INFERIOR_STATUS.RUNNING
    _INFERIOR_STOPPED = _typedefs.INFERIOR_STATUS.STOPPED
except ImportError:  # unit tests run without libpince
    _INFERIOR_RUNNING = 1
    _INFERIOR_STOPPED = 2

log = logging.getLogger(__name__)


class TargetState(StrEnum):
    NO_TARGET = "no_target"
    RUNNING = "running"
    STOPPED = "stopped"
    PHASED_OUT = "phased_out"
    DRIVING = "driving"


@dataclass(frozen=True)
class StateSnapshot:
    """Immutable view of the target/session state at one point in time."""

    state: TargetState
    pid: int
    stop_reason: int | None
    gdb_initialized: bool


class StateTracker:
    """Tracks the one bit libpince does not: the phase-out flag.

    Also the single reset point for session-local derived state: registered
    reset hooks (scan sessions, breakpoint registries, freeze entries) fire
    whenever the target changes or detaches. Hooks run with ENGINE_LOCK held
    by the caller and must never raise.
    """

    def __init__(self) -> None:
        self.phased_out = False
        self._reset_hooks: list[Callable[[], None]] = []

    def add_reset_hook(self, hook: Callable[[], None]) -> None:
        self._reset_hooks.append(hook)

    def reset_for_process_change(self) -> None:
        """Invalidate session-local state when the target changes or detaches."""
        self.phased_out = False
        for hook in self._reset_hooks:
            try:
                hook()
            except Exception:  # noqa: BLE001 — a broken hook must not break attach/detach
                log.exception("reset hook failed")

    def snapshot(self, debugcore) -> StateSnapshot:
        """Map libpince globals to a TargetState. Self-heals a stale phase-out
        flag when the target is gone (libpince auto-resets ``currentpid``)."""
        pid = getattr(debugcore, "currentpid", -1)
        gdb_initialized = bool(getattr(debugcore, "gdb_initialized", False))
        stop_reason = getattr(debugcore, "stop_reason", None)
        if pid == -1:
            self.phased_out = False
            return StateSnapshot(TargetState.NO_TARGET, -1, None, gdb_initialized)
        if self.phased_out:
            return StateSnapshot(TargetState.PHASED_OUT, pid, stop_reason, gdb_initialized)
        if getattr(debugcore, "driving_inferior", False):
            return StateSnapshot(TargetState.DRIVING, pid, stop_reason, gdb_initialized)
        status = getattr(debugcore, "inferior_status", -1)
        if status == _INFERIOR_STOPPED:
            return StateSnapshot(TargetState.STOPPED, pid, stop_reason, gdb_initialized)
        # RUNNING, and conservatively any unknown status (libpince uses -1
        # before the first observer event): treat as running, the strictest
        # useful assumption for run-control guards.
        return StateSnapshot(TargetState.RUNNING, pid, stop_reason, gdb_initialized)


STATE = StateTracker()
