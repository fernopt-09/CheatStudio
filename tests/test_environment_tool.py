"""Unit tests for the check_environment tool: structure, never-raise, no real PINCE."""

from cheatstudio.pince_bootstrap import BootstrapError
from cheatstudio.session import SESSION
from cheatstudio.tools import environment as env_module

EXPECTED_CHECKS = {
    "cache_dir",
    "libpince_dependencies",
    "pince_installation",
    "libpince_import",
    "gdb",
    "debug_privileges",
}


def test_check_environment_structured_never_raises(monkeypatch):
    # Force a deterministic failure path: bogus override (locator stops) and a
    # cached bootstrap error (no real AppImage extraction from unit tests).
    monkeypatch.setattr(SESSION, "pince", None, raising=False)
    monkeypatch.setattr(
        SESSION, "bootstrap_error", BootstrapError("disabled for unit test"), raising=False
    )
    result = env_module._collect(env={"CHEATSTUDIO_PINCE_HOME": "/nonexistent/pince"})

    assert result["success"] is False
    assert result["errors"], "expected at least one actionable error"
    names = {check["name"] for check in result["checks"]}
    assert EXPECTED_CHECKS <= names
    for check in result["checks"]:
        assert check["status"] in ("ok", "warn", "error")
        assert isinstance(check["detail"], str) and check["detail"]
    # The bogus override must be reported with the corrective hint.
    pince_check = next(c for c in result["checks"] if c["name"] == "pince_installation")
    assert pince_check["status"] == "error"
    assert "CHEATSTUDIO_PINCE_HOME" in pince_check["detail"]


def test_check_environment_reports_dep_problems(monkeypatch):
    monkeypatch.setattr(SESSION, "pince", None, raising=False)
    monkeypatch.setattr(
        SESSION, "bootstrap_error", BootstrapError("disabled for unit test"), raising=False
    )
    monkeypatch.setattr(env_module, "_missing_dependencies", lambda: ["capstone"])
    result = env_module._collect(env={"CHEATSTUDIO_PINCE_HOME": "/nonexistent/pince"})
    dep_check = next(c for c in result["checks"] if c["name"] == "libpince_dependencies")
    assert dep_check["status"] == "error"
    assert "capstone" in dep_check["detail"]
    assert "uv sync" in dep_check["detail"]


def test_check_environment_catches_internal_crash(monkeypatch):
    def boom(env=None):
        raise RuntimeError("locator exploded")

    monkeypatch.setattr(env_module, "find_pince", boom)
    result = env_module._collect(env={})
    assert result["success"] is False
    pince_check = next(c for c in result["checks"] if c["name"] == "pince_installation")
    assert "locator crashed" in pince_check["detail"]


def test_tool_is_registered_on_fastmcp():
    import asyncio

    from cheatstudio.server import mcp

    tools = {tool.name for tool in asyncio.run(mcp.list_tools())}
    assert "check_environment" in tools
