"""Advanced tools: the speedhack and the raw-gdb escape hatch.

The speedhack wraps libpince's LinuxSpeedhack/WineSpeedhack (the GUI keeps
one instance per session and toggles it; hooks are installed on the first
set_speed and stay, later calls just rebase the ratio). One instance per
target pid is kept here; the process-change hook drops it.

``send_gdb_command`` is deliberately gated behind ``CHEATSTUDIO_ALLOW_RAW_GDB=1``:
it can destroy the debug session (and the target) and exists as the
documented last resort, mirroring the CE-bridge escape-hatch pattern.
"""

from __future__ import annotations

import logging
import threading

from cheatstudio.errors import CheatStudioError, require_attached, safe_tool
from cheatstudio.session import ENGINE_LOCK, SESSION
from cheatstudio.state import STATE

log = logging.getLogger(__name__)

_MIN_SPEED = 0.1
_MAX_SPEED = 100.0
_MAX_GDB_OUTPUT = 4000

_speedhack_lock = threading.Lock()
_speedhack = None
_speedhack_pid = -1


def _get_speedhack(pince):
    """One speedhack instance per target; recreated on process change."""
    global _speedhack, _speedhack_pid
    with _speedhack_lock:
        pid = pince.debugcore.currentpid
        if _speedhack is None or _speedhack_pid != pid:
            is_wine = any(
                str(region[6]).lower().endswith(".exe")
                for region in pince.utils.get_regions(pid)
                if len(region) > 6 and region[6]
            )
            factory = pince.speedhack.WineSpeedhack if is_wine else pince.speedhack.LinuxSpeedhack
            _speedhack = factory()
            _speedhack_pid = pid
        return _speedhack


def _drop_speedhack() -> None:
    global _speedhack, _speedhack_pid
    with _speedhack_lock:
        if _speedhack is not None:
            try:
                _speedhack.reset()
            except Exception:  # noqa: BLE001 — teardown must not raise
                log.warning("speedhack reset during process change failed", exc_info=True)
        _speedhack = None
        _speedhack_pid = -1


def _on_process_change() -> None:
    """reset_for_process_change hook: hooks belong to the old target."""
    from cheatstudio.session import SESSION

    if SESSION.pince is not None:
        _drop_speedhack()


STATE.add_reset_hook(_on_process_change)


def register(mcp) -> None:
    @mcp.tool
    def set_speed(speed: float) -> dict:
        """Slow down or speed up the target's sense of time (speedhack).

        speed is a multiplier: 0.5 = slow-mo, 1.0 = normal, 2.0/5.0 = fast.
        The first call installs hooks into the target (code patches) and may
        take a moment; later calls only rebase the ratio.
        """
        with ENGINE_LOCK:
            return _set_speed(SESSION.get_pince(), speed=speed)

    @mcp.tool
    def send_gdb_command(command: str) -> dict:
        """Raw GDB console escape-hatch (DISABLED unless CHEATSTUDIO_ALLOW_RAW_GDB=1).

        Sends `command` verbatim and returns gdb's CLI output. Can break the
        debug session, detach the target or crash it — every other tool here
        is the safe alternative.
        """
        with ENGINE_LOCK:
            return _send_gdb_command(SESSION.get_pince(), command=command)


@safe_tool
def _set_speed(pince, speed) -> dict:
    snapshot = STATE.snapshot(pince.debugcore)
    require_attached(snapshot)
    if isinstance(speed, bool) or not isinstance(speed, (int, float)):
        raise CheatStudioError(f"speed must be a number, got {speed!r}")
    value = float(speed)
    if not _MIN_SPEED <= value <= _MAX_SPEED:
        raise CheatStudioError(
            f"speed must be within {_MIN_SPEED}..{_MAX_SPEED}, got {value}",
            "0.1..100 covers everything sane; 1.0 is the normal speed",
        )
    speedhack = _get_speedhack(pince)
    installed_before = speedhack.is_installed()
    if not speedhack.set_speed(value):
        raise CheatStudioError(
            f"speedhack could not reach speed {value}",
            "hook installation may have failed on this target (unusual libc or "
            "a Wine inferior with unresolvable exports)",
        )
    return {
        "success": True,
        "speed": value,
        "hooks_installed": True,
        "freshly_installed": not installed_before,
        "message": f"target time now flows at {value}x (reset to 1.0 before detaching)",
    }


@safe_tool
def _send_gdb_command(pince, command) -> dict:
    settings = SESSION.settings
    if not getattr(settings, "allow_raw_gdb", False):
        raise CheatStudioError(
            "Raw GDB commands are disabled by default",
            "restart the server with CHEATSTUDIO_ALLOW_RAW_GDB=1 to enable this "
            "escape-hatch; everything else in the toolset is the safe path",
        )
    snapshot = STATE.snapshot(pince.debugcore)
    require_attached(snapshot)
    if not snapshot.gdb_initialized:
        raise CheatStudioError(
            "gdb is not initialized",
            "attach to a process first before sending raw gdb commands",
        )
    text = str(command).strip()
    if not text:
        raise CheatStudioError("command is empty", "example: 'info registers'")
    output = pince.debugcore.send_command(text, cli_output=True)
    rendered = str(output) if output is not None else ""
    if len(rendered) > _MAX_GDB_OUTPUT:
        rendered = rendered[:_MAX_GDB_OUTPUT] + f"\n... (truncated, {len(rendered)} chars total)"
    return {
        "success": True,
        "command": text,
        "output": rendered,
        "message": "raw output from gdb CLI; session-breaking commands are on you",
    }
