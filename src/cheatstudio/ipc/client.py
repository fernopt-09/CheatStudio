"""Unix domain socket IPC client for CheatStudio frontend daemon."""

from __future__ import annotations

import logging
import socket
import threading
import uuid
from pathlib import Path
from typing import Any

from cheatstudio.ipc.protocol import (
    IPCRequest,
    decode_message,
    encode_message,
    get_socket_path,
)

log = logging.getLogger(__name__)


class IPCClientError(Exception):
    """Raised when IPC connection or communication fails."""


class IPCClient:
    """Thread-safe Unix domain socket client with automatic reconnection."""

    def __init__(self, socket_path: Path | None = None, default_timeout: float = 60.0) -> None:
        self.socket_path = socket_path or get_socket_path()
        self.default_timeout = default_timeout
        self._sock: socket.socket | None = None
        self._rfile = None
        self._lock = threading.Lock()

    def is_connected(self) -> bool:
        """Check if client currently holds an open socket connection."""
        with self._lock:
            return self._sock is not None

    def connect(self, timeout: float | None = None) -> None:
        """Open connection to the Unix domain socket."""
        with self._lock:
            self._close_locked()
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(timeout or self.default_timeout)
            try:
                sock.connect(str(self.socket_path))
                self._sock = sock
                self._rfile = sock.makefile("rb")
            except OSError as exc:
                sock.close()
                raise IPCClientError(
                    f"Cannot connect to engine socket at {self.socket_path}: {exc}"
                ) from exc

    def _close_locked(self) -> None:
        if self._rfile:
            try:
                self._rfile.close()
            except Exception:
                pass
            self._rfile = None
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None

    def close(self) -> None:
        """Close socket connection."""
        with self._lock:
            self._close_locked()

    def ping(self, timeout: float = 2.0) -> bool:
        """Test if the engine server is reachable and responsive."""
        try:
            resp = self.call("ping", timeout=timeout)
            return bool(isinstance(resp, dict) and resp.get("pong"))
        except Exception:
            return False

    def call(self, method: str, timeout: float | None = None, **kwargs: Any) -> Any:
        """Send an IPC request and receive the response (thread-safe, non-blocking across calls)."""
        req_id = uuid.uuid4().hex[:12]
        req = IPCRequest(id=req_id, method=method, kwargs=kwargs)
        payload = encode_message(req.to_dict())
        effective_timeout = timeout if timeout is not None else self.default_timeout

        # If the primary persistent socket is busy with an in-flight call (e.g. a slow scan or
        # find_what_accesses), open a transient socket so concurrent calls never block.
        if not self._lock.acquire(blocking=False):
            return self._call_transient(method, payload, effective_timeout)

        try:
            if self._sock is None:
                self._connect_locked(timeout=effective_timeout)

            assert self._sock is not None
            assert self._rfile is not None

            self._sock.settimeout(effective_timeout)

            try:
                self._sock.sendall(payload)
                line = self._rfile.readline()
                if not line:
                    raise IPCClientError("Engine daemon closed socket unexpectedly")
                resp = decode_message(line)
            except (OSError, ValueError) as exc:
                self._close_locked()
                raise IPCClientError(f"IPC communication failed for {method}: {exc}") from exc

            if resp.get("error"):
                raise IPCClientError(f"Engine error in {method}: {resp['error']}")
            return resp.get("result")
        finally:
            self._lock.release()

    def _call_transient(self, method: str, payload: bytes, timeout: float) -> Any:
        """Execute a concurrent IPC call over a dedicated short-lived socket."""
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        rfile = None
        try:
            sock.connect(str(self.socket_path))
            rfile = sock.makefile("rb")
            sock.sendall(payload)
            line = rfile.readline()
            if not line:
                raise IPCClientError("Engine daemon closed socket unexpectedly")
            resp = decode_message(line)
        except (OSError, ValueError) as exc:
            raise IPCClientError(f"IPC communication failed for {method}: {exc}") from exc
        finally:
            if rfile is not None:
                try:
                    rfile.close()
                except Exception:
                    pass
            try:
                sock.close()
            except Exception:
                pass

        if resp.get("error"):
            raise IPCClientError(f"Engine error in {method}: {resp['error']}")
        return resp.get("result")

    def _connect_locked(self, timeout: float | None = None) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(timeout or self.default_timeout)
        try:
            sock.connect(str(self.socket_path))
            self._sock = sock
            self._rfile = sock.makefile("rb")
        except OSError as exc:
            sock.close()
            raise IPCClientError(
                f"Cannot connect to engine socket at {self.socket_path}: {exc}"
            ) from exc
