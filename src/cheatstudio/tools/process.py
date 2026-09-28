"""Process management tools: discovery, attach, run control, detach.

Guards mirror PINCE's own GUI gating (see docs/pince_functionality_map.md):
everything requires an attached target, run controls require the matching
inferior state, and session-destroying operations (attach elsewhere /
create_process) require an explicit ``force`` — the headless analog of
PINCE's confirmation dialog.
"""

from __future__ import annotations

import logging
import os
import shutil

from cheatstudio.errors import (
    CheatStudioError,
    require_running,
    require_stopped,
    safe_tool,
)
from cheatstudio.session import ENGINE_LOCK, SESSION
from cheatstudio.state import STATE, TargetState

log = logging.getLogger(__name__)

_MAX_LIST_RESULTS = 500

# typedefs.ATTACH_RESULT values, verified against PINCE 0.10.2
_ATTACH_SUCCESSFUL = 2
_ATTACH_RESULT_MESSAGES = {
    1: ("cannot attach to the cheatstudio server itself", ""),
    3: (
        "pid does not exist or is not a valid process",
        "call list_processes to find a valid target",
    ),
    4: ("already attached to this process", "proceed with the memory/scan/debug tools"),
    5: (
        "process is already traced by another debugger",
        "detach the other debugger first or pick a different target",
    ),
    6: (
        "permission denied: cannot ptrace the target",
        "run the server under sudo (README sudoers snippet) or use create_process "
        "to start the target under the debugger",
    ),
}
# typedefs.TOGGLE_ATTACH values
_TOGGLE_DETACHED = 2
# typedefs.STOP_REASON.PAUSE
_STOP_REASON_PAUSE = 1

_RUN_CONTROL_ACTIONS = ("pause", "resume", "step_into", "step_over", "step_out")


def register(mcp) -> None:
    @mcp.tool
    def list_processes(name_filter: str = "") -> dict:
        """List running processes (pid, user, name), optionally filtered.

        name_filter is a case-insensitive name substring or an exact pid.
        The currently attached process is marked with attached=true.
        Use this to discover attach targets.
        """
        with ENGINE_LOCK:
            return _list_processes(SESSION.get_pince(), name_filter=name_filter)

    @mcp.tool
    def attach(pid_or_name: str, force: bool = False, pause: bool = False) -> dict:
        """Attach the debugger to a running process by exact pid or unique name substring.

        If several processes match the name, an error lists the candidates.
        Attaching to a different pid while a session is active discards it
        (gdb re-initializes) and therefore requires force=true.
        By default, the target is resumed immediately after attach (pause=false),
        matching Cheat Engine and PINCE behaviour so games, audio subsystems
        (PipeWire/PulseAudio), and window managers are not frozen.
        Set pause=true to leave the target STOPPED right after attach.
        """
        with ENGINE_LOCK:
            return _attach(SESSION.get_pince(), pid_or_name=pid_or_name, force=force, pause=pause)

    @mcp.tool
    def create_process(process_path: str, args: str = "", force: bool = False) -> dict:
        """Start a new process under the debugger (works without root).

        The process is stopped at its entry point when the tool returns.
        Requires an absolute path (or a name resolvable via $PATH). Running
        this while a session is active discards that session: pass force=true
        to confirm.
        """
        with ENGINE_LOCK:
            return _create_process(
                SESSION.get_pince(), process_path=process_path, args=args, force=force
            )

    @mcp.tool
    def detach() -> dict:
        """Detach the debugger from the current target and end the session."""
        with ENGINE_LOCK:
            return _detach(SESSION.get_pince())

    @mcp.tool
    def toggle_attach() -> dict:
        """Phase-out / phase-in: detach gdb without ending the session.

        While phased out the target runs free but memory/debug tools are
        unavailable; toggle_attach again to reattach.
        """
        with ENGINE_LOCK:
            return _toggle_attach(SESSION.get_pince())

    @mcp.tool
    def run_control(action: str) -> dict:
        """Run control for the attached target.

        Actions: pause (stop the target), resume (continue), step_into /
        step_over (single instruction), step_out (finish current frame).
        pause requires the RUNNING state; the others require STOPPED.
        """
        with ENGINE_LOCK:
            return _run_control(SESSION.get_pince(), action=action)


@safe_tool
def _list_processes(pince, name_filter: str = "") -> dict:
    entries = pince.utils.get_process_list()
    needle = str(name_filter).strip().lower()
    current_pid = getattr(pince.debugcore, "currentpid", -1)
    processes = []
    for pid, user, name in entries:
        if needle and needle not in name.lower() and needle != pid:
            continue
        processes.append({"pid": int(pid), "user": user, "name": name})
    total = len(processes)
    processes = processes[:_MAX_LIST_RESULTS]
    for entry in processes:
        entry["attached"] = entry["pid"] == current_pid
    return {
        "success": True,
        "processes": processes,
        "count": total,
        "truncated": total > _MAX_LIST_RESULTS,
    }


@safe_tool
def _attach(pince, pid_or_name: str, force: bool = False, pause: bool = False) -> dict:
    debugcore, utils = pince.debugcore, pince.utils
    needle = str(pid_or_name).strip()
    if not needle:
        raise CheatStudioError(
            "pid_or_name is empty",
            "pass a numeric pid or a process-name substring (see list_processes)",
        )
    matches = utils.search_processes(needle)
    if needle.isdigit():
        # An exact pid wins even when the digits also appear in other process
        # names (e.g. searching pid "100" also matches "kworker/100:0").
        exact = [entry for entry in matches if entry[0] == needle]
        if exact:
            matches = exact
    if not matches:
        raise CheatStudioError(
            f"no process matches '{needle}'",
            "call list_processes (optionally with name_filter) to discover valid targets",
        )
    if len(matches) > 1:
        candidates = [
            {"pid": int(pid), "user": user, "name": name} for pid, user, name in matches[:20]
        ]
        raise CheatStudioError(
            f"{len(matches)} processes match '{needle}'; the name is not unique",
            "retry attach with the exact numeric pid of one of the candidates",
            data={"candidates": candidates},
        )
    pid = int(matches[0][0])

    snapshot = STATE.snapshot(debugcore)
    if snapshot.state is TargetState.PHASED_OUT and snapshot.pid == pid:
        raise CheatStudioError(
            f"target pid {pid} is phased out (temporarily detached)",
            "call toggle_attach to reattach — attaching again would discard the session",
        )
    _require_force_for_session_change(snapshot, pid, force)

    result = debugcore.attach(pid)
    if result is None:
        raise CheatStudioError(
            "gdb failed to initialize", "run check_environment — gdb may lack python support"
        )
    if result != _ATTACH_SUCCESSFUL:
        message, corrective = _ATTACH_RESULT_MESSAGES.get(
            result, (f"attach failed with libpince code {result}", "")
        )
        raise CheatStudioError(message, corrective)
    if _tracer_pid(pid) == 0:
        # libpince returns SUCCESSFUL without checking gdb's attach output; the
        # kernel may still have denied the real attach, because its can_attach
        # probe runs in OUR process while gdb is the actual tracer (PINCE-GUI
        # never sees this: it always runs as root). Clean the polluted session.
        debugcore.detach()
        STATE.reset_for_process_change()
        raise CheatStudioError(
            f"the kernel denied ptrace for gdb: target pid {pid} is not traced",
            "run the server under sudo (README sudoers snippet) or use create_process "
            "to start the target under the debugger",
        )
    STATE.reset_for_process_change()
    if not pause:
        debugcore.continue_inferior()
    name = utils.get_process_name(pid)
    fresh = STATE.snapshot(debugcore)
    return {
        "success": True,
        "pid": pid,
        "name": name,
        "state": fresh.state.value,
        "message": f"attached to pid {pid} ({name}); target is {fresh.state.value}",
    }


@safe_tool
def _create_process(pince, process_path: str, args: str = "", force: bool = False) -> dict:
    resolved = shutil.which(process_path) or (
        process_path if os.path.isfile(process_path) else None
    )
    if resolved is None:
        raise CheatStudioError(
            f"executable not found: {process_path}",
            "pass an absolute path to an executable, or a name resolvable via $PATH",
        )
    debugcore = pince.debugcore
    snapshot = STATE.snapshot(debugcore)
    _require_force_for_session_change(snapshot, None, force)
    if not debugcore.create_process(resolved, args):
        raise CheatStudioError(
            f"failed to start {resolved} under gdb",
            "check the path and arguments; run check_environment to verify gdb health "
            "(note: the previous session is discarded even on failure)",
        )
    STATE.reset_for_process_change()
    fresh = STATE.snapshot(debugcore)
    return {
        "success": True,
        "path": resolved,
        "args": args,
        "pid": fresh.pid,
        "state": fresh.state.value,
        "message": f"started {resolved} under the debugger; "
        f"target pid {fresh.pid} is stopped at its entry point",
    }


@safe_tool
def _detach(pince) -> dict:
    debugcore = pince.debugcore
    snapshot = STATE.snapshot(debugcore)
    if snapshot.state is TargetState.NO_TARGET:
        raise CheatStudioError(
            "no process is attached", "nothing to detach — attach a target first"
        )
    if snapshot.state is TargetState.PHASED_OUT:
        raise CheatStudioError(
            f"target pid {snapshot.pid} is already phased out (gdb detached)",
            "call toggle_attach to reattach, or attach(pid) to a different target "
            "(that discards this session)",
        )
    pid = snapshot.pid
    debugcore.detach()
    STATE.reset_for_process_change()
    return {"success": True, "detached_pid": pid, "message": f"detached from pid {pid}"}


@safe_tool
def _toggle_attach(pince) -> dict:
    debugcore = pince.debugcore
    snapshot = STATE.snapshot(debugcore)
    if snapshot.state is TargetState.NO_TARGET:
        # PHASED_OUT is deliberately allowed here: toggling back is its cure.
        raise CheatStudioError(
            "no process is attached", "attach a target first (attach or create_process)"
        )
    result = debugcore.toggle_attach()
    if result is None:
        raise CheatStudioError(
            "toggle_attach failed with a gdb error",
            "run check_environment and retry; the gdb session may be in a bad state",
        )
    if result == _TOGGLE_DETACHED:
        STATE.phased_out = True
        action = "phase-out: gdb detached, target runs free, session kept"
    else:
        STATE.phased_out = False
        action = "phase-in: gdb reattached to the target"
    fresh = STATE.snapshot(debugcore)
    return {
        "success": True,
        "pid": snapshot.pid,
        "state": fresh.state.value,
        "message": f"{action} (pid {snapshot.pid})",
    }


@safe_tool
def _run_control(pince, action: str) -> dict:
    action = str(action).strip().lower()
    if action not in _RUN_CONTROL_ACTIONS:
        raise CheatStudioError(
            f"unknown run_control action '{action}'",
            f"valid actions: {', '.join(_RUN_CONTROL_ACTIONS)}",
        )
    debugcore = pince.debugcore
    snapshot = STATE.snapshot(debugcore)
    if action == "pause":
        require_running(snapshot)
        if not debugcore.interrupt_inferior(_STOP_REASON_PAUSE):
            raise CheatStudioError(
                f"failed to stop pid {snapshot.pid}",
                "retry run_control('pause'); if it persists, run check_environment",
            )
    else:
        require_stopped(snapshot)
        if action == "resume":
            debugcore.continue_inferior()
        elif action == "step_into":
            debugcore.step_instruction()
        elif action == "step_over":
            debugcore.step_over_instruction()
        elif action == "step_out":
            debugcore.execute_till_return()
    fresh = STATE.snapshot(debugcore)
    return {
        "success": True,
        "action": action,
        "pid": snapshot.pid,
        "state": fresh.state.value,
        "message": f"{action} executed on pid {snapshot.pid}; target is now {fresh.state.value}",
    }


def _tracer_pid(pid: int) -> int:
    """Kernel-side truth about who traces ``pid`` (0 = nobody)."""
    try:
        with open(f"/proc/{pid}/status", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("TracerPid:"):
                    return int(line.split(":", 1)[1].strip())
    except (OSError, ValueError):
        pass
    return -1


def _require_force_for_session_change(snapshot, new_pid: int | None, force: bool) -> None:
    """attach to another pid / create_process re-init gdb and destroy the session."""
    if snapshot.state is TargetState.NO_TARGET or force:
        return
    if new_pid is not None and snapshot.pid == new_pid:
        return  # same target: libpince reports ALREADY_DEBUGGING, session stays intact
    raise CheatStudioError(
        f"a session is active on pid {snapshot.pid}; "
        "switching targets discards it (gdb re-initializes, scan results and "
        "breakpoints are lost)",
        "call with force=true to confirm, or detach the current target first",
    )
