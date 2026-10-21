"""Unit tests for MCP resources and prompts (in-memory FastMCP client)."""

import asyncio
import json
import time

import pytest
from fastmcp import Client, FastMCP

import cheatstudio.resources as resources_module
from cheatstudio.prompts import register as register_prompts
from cheatstudio.resources import register as register_resources

PROMPT_NAMES = {
    "recon-process",
    "find-value",
    "recon-entity",
    "bake-trainer-workflow",
    "debug-session",
}
RESOURCE_URIS = {"state://current", "table://current", "env://status"}


@pytest.fixture
def mcp():
    mcp = FastMCP("cheatstudio-test")
    register_resources(mcp)
    register_prompts(mcp)
    return mcp


def _read(mcp, uri: str) -> dict:
    async def run():
        async with Client(mcp) as client:
            result = await client.read_resource(uri)
            return json.loads(result[0].text)

    return asyncio.run(run())


def _prompt(mcp, name: str, args: dict) -> str:
    async def run():
        async with Client(mcp) as client:
            got = await client.get_prompt(name, args)
            return got.messages[0].content.text

    return asyncio.run(run())


# --- resources -----------------------------------------------------------------


def test_resources_registered(mcp):
    async def run():
        async with Client(mcp) as client:
            return {str(r.uri) for r in await client.list_resources()}

    assert RESOURCE_URIS.issubset(asyncio.run(run()))


def test_resources_are_json(mcp):
    async def run():
        async with Client(mcp) as client:
            return {uri: (await client.read_resource(uri))[0].mime_type for uri in RESOURCE_URIS}

    mimes = asyncio.run(run())
    assert set(mimes.values()) == {"application/json"}


def test_state_resource_shape(mcp):
    payload = _read(mcp, "state://current")
    assert payload["success"] is True
    # fresh test process: libpince never bootstrapped
    assert payload["state"] == "no_target"
    assert payload["target"] is None
    assert payload["scan"]["status"] == "idle"
    assert {"total", "enabled", "running"} <= set(payload["freeze"])
    assert {"records", "last_path", "last_format"} <= set(payload["table"])


def test_table_resource_shape(mcp):
    payload = _read(mcp, "table://current")
    assert payload["success"] is True
    assert {"count", "entries"} <= set(payload)


def test_table_and_env_resources_in_dual_daemon_mode(mcp, monkeypatch):
    called_methods = []

    class FakeIPC:
        def call(self, method, timeout=2.0, **kwargs):
            called_methods.append(method)
            if method == "freeze_list":
                return {"success": True, "count": 1, "entries": [{"id": "rec_1"}]}
            if method == "check_environment":
                return {"success": True, "from_engine": True}
            return {"success": False, "error": f"Unknown engine tool: {method}"}

    class FakeBridge:
        client = FakeIPC()

        def is_engine_alive(self):
            return True

    monkeypatch.setattr("cheatstudio.bridge.is_standalone", lambda: False)
    monkeypatch.setattr("cheatstudio.bridge.get_bridge_client", lambda: FakeBridge())
    resources_module._env_cache.update({"payload": None, "ts": 0.0})
    try:
        table_payload = _read(mcp, "table://current")
        assert table_payload["success"] is True
        assert table_payload["count"] == 1
        assert "freeze_list" in called_methods
        assert "list_frozen" not in called_methods

        env_payload = _read(mcp, "env://status")
        assert env_payload.get("from_engine") is True
        assert "check_environment" in called_methods
    finally:
        resources_module._env_cache.update({"payload": None, "ts": 0.0})



def test_env_resource_uses_cache(mcp, monkeypatch):
    calls = {"n": 0}

    def fake_collect(env=None):
        calls["n"] += 1
        return {"success": True, "call": calls["n"]}

    monkeypatch.setattr(resources_module, "_collect", fake_collect)
    resources_module._env_cache.update({"payload": None, "ts": 0.0})
    try:
        first = _read(mcp, "env://status")
        second = _read(mcp, "env://status")
        assert first == {"success": True, "call": 1}
        assert second == first  # served from cache, collect ran once
        assert calls["n"] == 1
    finally:
        resources_module._env_cache.update({"payload": None, "ts": 0.0})


def test_env_cache_expires(mcp, monkeypatch):
    monkeypatch.setattr(resources_module, "_collect", lambda env=None: {"success": True})
    resources_module._env_cache.update({"payload": None, "ts": 0.0})
    try:
        assert _read(mcp, "env://status")["success"] is True
        resources_module._env_cache["ts"] = time.monotonic() - resources_module._ENV_TTL_SECONDS - 1
        assert _read(mcp, "env://status")["success"] is True  # re-collected after TTL
    finally:
        resources_module._env_cache.update({"payload": None, "ts": 0.0})


def test_resource_failure_is_json_not_raise(mcp, monkeypatch):
    def broken(**kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(resources_module, "_get_server_state", broken)
    payload = _read(mcp, "state://current")
    assert payload["success"] is False
    assert "boom" in payload["error"]


# --- prompts ---------------------------------------------------------------------


def test_prompts_registered(mcp):
    async def run():
        async with Client(mcp) as client:
            return {p.name for p in await client.list_prompts()}

    assert PROMPT_NAMES.issubset(asyncio.run(run()))


def test_recon_prompt_substitutes_target(mcp):
    text = _prompt(mcp, "recon-process", {"target_name_or_pid": "4242"})
    assert "**4242**" in text
    assert "attach" in text and "list_modules" in text
    assert "read-only" in text.lower()


def test_find_value_prompt_substitutes_and_defaults(mcp):
    text = _prompt(mcp, "find-value", {"description": "gold amount"})
    assert "**gold amount**" in text
    assert "int32" in text  # data_type default applied
    assert "scan_new" in text and "scan_next" in text and "module+offset" in text


def test_recon_entity_prompt(mcp):
    text = _prompt(mcp, "recon-entity", {"entity_name": "Hero"})
    assert "**Hero**" in text
    assert "find_what_accesses" in text and "scan_new" in text
    assert "base pointer" in text.lower()


def test_bake_trainer_prompt(mcp):
    text = _prompt(mcp, "bake-trainer-workflow", {"target_name": "game.bin"})
    assert "**game.bin**" in text
    assert "bake_trainer" in text and "--check" in text and "--hold" in text


def test_debug_session_prompt(mcp):
    text = _prompt(mcp, "debug-session", {"target_name_or_pid": "mygame"})
    assert "**mygame**" in text
    assert "add_breakpoint" in text and "add_watchpoint" in text
    assert "run_control" in text


# --- the real server wiring --------------------------------------------------------


def test_release_server_registers_everything():
    # the shipping instance: 57 tools + 3 resources + 5 prompts
    from cheatstudio.server import mcp as server_mcp

    async def run():
        async with Client(server_mcp) as client:
            tools = await client.list_tools()
            resources = await client.list_resources()
            prompts = await client.list_prompts()
            return len(tools), {str(r.uri) for r in resources}, {p.name for p in prompts}

    tools_n, uris, names = asyncio.run(run())
    # 61 reverse engineering tools + 3 daemon management tools
    # (activate_engine, deactivate_engine, get_daemon_status)
    assert tools_n == 64
    assert uris == RESOURCE_URIS
    assert names == PROMPT_NAMES
