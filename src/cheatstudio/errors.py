"""Tool error types carrying corrective guidance for LLM consumers.

Tools return structured dicts (``{"success": bool, ...}``) and never raise to
the LLM; every failure names the corrective action, mirroring the best
practices of the Cheat Engine MCP bridges.
"""

from __future__ import annotations


class CheatStudioError(RuntimeError):
    """An operational failure that should be reported to the LLM with a fix hint."""

    def __init__(self, message: str, corrective_action: str = "") -> None:
        super().__init__(message)
        self.corrective_action = corrective_action


def error_result(exc: BaseException) -> dict:
    """Normalize any exception into the structured error shape tools return."""
    result: dict = {"success": False, "error": str(exc) or repr(exc)}
    corrective = getattr(exc, "corrective_action", "")
    if corrective:
        result["corrective_action"] = corrective
    return result


def result_ok(**fields) -> dict:
    """Build the success shape of a tool response."""
    return {"success": True, **fields}
