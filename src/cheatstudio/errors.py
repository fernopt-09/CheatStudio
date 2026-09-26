"""Tool error types, state guards and the safe_tool wrapper.

Tools return structured dicts (``{"success": bool, ...}``) and never raise to
the LLM. Every failure names the corrective action ("No process attached —
call attach(pid) first" style), mirroring the best practices of the Cheat
Engine MCP bridges. Guards encode the availability tree from
``cheatstudio.state``: calling a tool out of order explains how to get unstuck.
"""

from __future__ import annotations

import functools
import logging

from cheatstudio.state import StateSnapshot, TargetState

log = logging.getLogger(__name__)


class CheatStudioError(RuntimeError):
    """An operational failure that should be reported to the LLM with a fix hint."""

    def __init__(
        self,
        message: str,
        corrective_action: str = "",
        data: dict | None = None,
    ) -> None:
        super().__init__(message)
        self.corrective_action = corrective_action
        self.data = data


def error_result(exc: BaseException) -> dict:
    """Normalize any exception into the structured error shape tools return."""
    result: dict = {"success": False, "error": str(exc) or repr(exc)}
    corrective = getattr(exc, "corrective_action", "")
    if corrective:
        result["corrective_action"] = corrective
    data = getattr(exc, "data", None)
    if data:
        result.update(data)
    return result


def result_ok(**fields) -> dict:
    """Build the success shape of a tool response."""
    return {"success": True, **fields}


def safe_tool(fn):
    """Decorator for tool implementations: any raise becomes a structured error.

    Expected failures (CheatStudioError) keep their corrective action;
    unexpected ones are logged with a traceback and reported generically so
    the MCP transport never sees an exception.
    """

    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except CheatStudioError as exc:
            return error_result(exc)
        except Exception as exc:  # noqa: BLE001 — the LLM must never see a raise
            log.exception("tool %s crashed", fn.__name__)
            return error_result(
                CheatStudioError(
                    f"internal error in {fn.__name__}: {exc!r}",
                    "check the server stderr log for the traceback and retry",
                )
            )

    return wrapper


def require_attached(snapshot: StateSnapshot) -> None:
    """Guard: any target-scoped operation (memory, scan, freeze, debug...)."""
    if snapshot.state is TargetState.NO_TARGET:
        raise CheatStudioError(
            "no process is attached",
            "call list_processes and attach(pid), or create_process(path) to start "
            "a new target under the debugger",
        )
    if snapshot.state is TargetState.PHASED_OUT:
        raise CheatStudioError(
            f"target pid {snapshot.pid} is temporarily detached (phase-out)",
            "call toggle_attach to reattach to it, or detach before choosing "
            "a different target",
        )


def require_stopped(snapshot: StateSnapshot) -> None:
    """Guard: operations that need a paused inferior (stepping, registers...)."""
    require_attached(snapshot)
    if snapshot.state is TargetState.RUNNING:
        raise CheatStudioError(
            f"target pid {snapshot.pid} is running",
            "call run_control('pause') first",
        )
    if snapshot.state is TargetState.DRIVING:
        raise CheatStudioError(
            "libpince is driving the target (trace or injection in progress)",
            "wait for the ongoing operation to finish",
        )


def require_running(snapshot: StateSnapshot) -> None:
    """Guard: pause-style operations on a live target."""
    require_attached(snapshot)
    if snapshot.state is TargetState.STOPPED:
        raise CheatStudioError(
            f"target pid {snapshot.pid} is already stopped",
            "resume it with run_control('resume') if needed",
        )
    if snapshot.state is TargetState.DRIVING:
        raise CheatStudioError(
            "libpince is driving the target (trace or injection in progress)",
            "wait for the ongoing operation to finish",
        )
