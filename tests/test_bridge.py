"""Unit tests for CheatStudio bridge: elevation, fallback execution, and error handling."""

from unittest.mock import MagicMock, patch

from cheatstudio.bridge import (
    BridgeClient,
    execute_tool,
    find_engine_binary,
    get_elevation_command,
    is_standalone,
    register_engine_tool,
)


def test_is_standalone(monkeypatch):
    monkeypatch.setenv("CHEATSTUDIO_STANDALONE", "1")
    assert is_standalone() is True

    monkeypatch.setenv("CHEATSTUDIO_STANDALONE", "0")
    monkeypatch.setenv("CHEATSTUDIO_FORCE_DAEMON", "1")
    assert is_standalone() is False

    # Already running as root without FORCE_DAEMON -> standalone
    monkeypatch.delenv("CHEATSTUDIO_FORCE_DAEMON", raising=False)
    monkeypatch.setattr("os.geteuid", lambda: 0)
    assert is_standalone() is True

    # Running in pytest with CHEATSTUDIO_LIVE=1 without FORCE_DAEMON -> standalone
    monkeypatch.setattr("os.geteuid", lambda: 1000)
    monkeypatch.setenv("CHEATSTUDIO_LIVE", "1")
    assert is_standalone() is True



def test_find_engine_binary(monkeypatch, tmp_path):
    custom_bin = tmp_path / "custom-engine"
    monkeypatch.setenv("CHEATSTUDIO_ENGINE_BIN", str(custom_bin))
    assert find_engine_binary() == [str(custom_bin)]


def test_get_elevation_command(monkeypatch):
    monkeypatch.setenv("CHEATSTUDIO_ELEVATE_CMD", "sudo -E")
    cmd = get_elevation_command(["cheatstudio-engine"])
    assert cmd == ["sudo", "-E", "cheatstudio-engine"]


def test_execute_tool_standalone_mode(monkeypatch):
    monkeypatch.setenv("CHEATSTUDIO_STANDALONE", "1")
    register_engine_tool("test_add", lambda a, b: {"res": a + b})

    result = execute_tool("test_add", a=5, b=7)
    assert result == {"res": 12}

    # With fallback_fn
    result2 = execute_tool("custom_fallback", fallback_fn=lambda x: {"x2": x * 2}, x=10)
    assert result2 == {"x2": 20}


def test_bridge_elevation_auth_cancelled(monkeypatch, tmp_path):
    monkeypatch.setenv("CHEATSTUDIO_STANDALONE", "0")
    monkeypatch.setenv("CHEATSTUDIO_FORCE_DAEMON", "1")

    sock_path = tmp_path / "mock.sock"
    bridge = BridgeClient(socket_path=sock_path)

    # Mock Popen to simulate user dismissing password dialog (exit code 126 in polkit)
    mock_proc = MagicMock()
    mock_proc.poll.return_value = 126
    mock_proc.returncode = 126
    mock_proc.stderr.read.return_value = "Authorization dismissed"

    with patch("subprocess.Popen", return_value=mock_proc):
        res = bridge.call_tool("read_memory", addr="0x1000")
        assert res["success"] is False
        assert "Root authentication cancelled or failed" in res["error"]
        assert "corrective_action" in res


def test_bridge_shutdown_when_not_running(tmp_path):
    sock_path = tmp_path / "nonexistent.sock"
    bridge = BridgeClient(socket_path=sock_path)
    res = bridge.shutdown_engine()
    assert res["success"] is True
    assert "Engine is not running" in res["message"]


def test_execute_tool_and_dispatcher_do_not_force_outer_engine_lock(monkeypatch):
    from cheatstudio.engine.dispatcher import dispatch_engine_call
    from cheatstudio.session import ENGINE_LOCK

    monkeypatch.setenv("CHEATSTUDIO_STANDALONE", "1")
    lock_held_inside = []

    def check_lock_tool():
        # Attempt to acquire ENGINE_LOCK from another thread to verify it is NOT held
        import threading

        acquired = []

        def try_lock():
            got = ENGINE_LOCK.acquire(blocking=False)
            acquired.append(got)
            if got:
                ENGINE_LOCK.release()

        t = threading.Thread(target=try_lock)
        t.start()
        t.join()
        lock_held_inside.append(not acquired[0])
        return {"success": True}

    register_engine_tool("check_lock_tool", check_lock_tool)
    execute_tool("check_lock_tool")
    dispatch_engine_call("check_lock_tool", {})
    assert lock_held_inside == [False, False]

