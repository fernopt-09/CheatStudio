"""Unit tests for CheatStudio Unix domain socket IPC protocol, server, and client."""

import threading
import time

import pytest

from cheatstudio.ipc.client import IPCClient, IPCClientError
from cheatstudio.ipc.protocol import (
    IPCRequest,
    decode_message,
    encode_message,
    get_socket_path,
)
from cheatstudio.ipc.server import IPCServer


def test_protocol_encode_decode():
    req = IPCRequest(id="123", method="read_memory", kwargs={"addr": "0x1000", "count": 4})
    data = encode_message(req.to_dict())
    assert data.endswith(b"\n")

    decoded = decode_message(data)
    assert decoded["id"] == "123"
    assert decoded["method"] == "read_memory"
    assert decoded["kwargs"]["addr"] == "0x1000"


def test_protocol_decode_errors():
    with pytest.raises(ValueError, match="empty IPC payload"):
        decode_message(b"   \n")


def test_socket_path_resolution(monkeypatch, tmp_path):
    monkeypatch.setenv("CHEATSTUDIO_SOCKET", str(tmp_path / "custom.sock"))
    assert get_socket_path() == tmp_path / "custom.sock"

    monkeypatch.delenv("CHEATSTUDIO_SOCKET", raising=False)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    assert get_socket_path() == tmp_path / "cheatstudio" / "engine.sock"


def test_ipc_server_client_roundtrip(tmp_path):
    sock_path = tmp_path / "test_engine.sock"

    def dummy_dispatcher(method: str, kwargs: dict):
        if method == "add":
            return {"sum": kwargs["a"] + kwargs["b"]}
        if method == "fail":
            raise RuntimeError("something went wrong")
        return {"echo": kwargs}

    server = IPCServer(socket_path=sock_path, dispatcher=dummy_dispatcher, idle_timeout=100)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()

    try:
        client = IPCClient(socket_path=sock_path)
        # 1. Ping
        assert client.ping(timeout=2.0) is True

        # 2. Call successful method
        res = client.call("add", a=10, b=32)
        assert res == {"sum": 42}

        # 3. Call method that raises error
        with pytest.raises(IPCClientError, match="something went wrong"):
            client.call("fail")

        # 4. Check idle tracking
        time.sleep(0.1)
        assert server.get_idle_seconds() >= 0.05
    finally:
        server.stop()
        client.close()


def test_ipc_concurrent_calls_do_not_block_each_other(tmp_path):
    sock_path = tmp_path / "concurrent_engine.sock"
    started_slow = threading.Event()

    def dispatcher(method: str, kwargs: dict):
        if method == "slow":
            started_slow.set()
            time.sleep(0.4)
            return {"done": "slow"}
        if method == "fast":
            return {"done": "fast"}
        return {}

    server = IPCServer(socket_path=sock_path, dispatcher=dispatcher, idle_timeout=100)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()

    try:
        client = IPCClient(socket_path=sock_path)
        slow_res = {}

        def run_slow():
            slow_res.update(client.call("slow"))

        t = threading.Thread(target=run_slow)
        t.start()
        assert started_slow.wait(timeout=1.0) is True

        t0 = time.monotonic()
        fast_res = client.call("fast")
        elapsed = time.monotonic() - t0

        assert fast_res == {"done": "fast"}
        assert elapsed < 0.2, f"fast call was blocked by slow call ({elapsed:.2f}s)"
        t.join(timeout=1.0)
        assert slow_res == {"done": "slow"}
    finally:
        server.stop()
        client.close()

