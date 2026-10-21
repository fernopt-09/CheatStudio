"""Unix domain socket IPC server for CheatStudio privileged engine daemon."""

from __future__ import annotations

import logging
import os
import socketserver
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from cheatstudio.ipc.protocol import (
    DEFAULT_IDLE_TIMEOUT,
    IPCResponse,
    decode_message,
    encode_message,
    get_socket_path,
)

log = logging.getLogger(__name__)


class _IPCRequestHandler(socketserver.StreamRequestHandler):
    """Processes newline-delimited JSON IPC requests over Unix domain socket."""

    server: IPCServer

    def handle(self) -> None:
        while not self.server.is_stopping:
            try:
                self.connection.settimeout(0.5)
                line = self.rfile.readline()
                if not line:
                    break
                self.connection.settimeout(None)
                self.server.touch()
                raw_req = decode_message(line)
                req_id = raw_req.get("id", "")
                method = raw_req.get("method", "")
                kwargs = raw_req.get("kwargs", {})

                resp = self.server.dispatch(req_id, method, kwargs)
                self.wfile.write(encode_message(resp.to_dict()))
                self.wfile.flush()
            except TimeoutError:
                continue
            except Exception as exc:  # noqa: BLE001
                if self.server.is_stopping:
                    break
                log.exception("Error handling IPC request: %s", exc)
                try:
                    err_resp = IPCResponse(id="err", result=None, error=str(exc))
                    self.wfile.write(encode_message(err_resp.to_dict()))
                    self.wfile.flush()
                except Exception:
                    break


class IPCServer(socketserver.ThreadingUnixStreamServer):
    """Threaded Unix Domain Socket Server with permissions and idle tracking."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        socket_path: Path | None = None,
        dispatcher: Callable[[str, dict[str, Any]], Any] | None = None,
        idle_timeout: float = DEFAULT_IDLE_TIMEOUT,
        target_uid: int | None = None,
    ) -> None:
        self.socket_path = socket_path or get_socket_path()
        self.dispatcher_fn = dispatcher
        self.idle_timeout = idle_timeout
        self.target_uid = target_uid
        self.last_activity = time.monotonic()
        self.is_stopping = False
        self._lock = threading.Lock()

        # Prepare socket directory and permissions
        self._prepare_socket_dir()

        # Remove stale socket file if present
        if self.socket_path.exists():
            try:
                self.socket_path.unlink()
            except OSError as exc:
                log.warning("Could not unlink old socket %s: %s", self.socket_path, exc)

        super().__init__(str(self.socket_path), _IPCRequestHandler)
        self._fix_socket_permissions()

    def _prepare_socket_dir(self) -> None:
        """Create parent directory with secure 0700 permissions and proper ownership."""
        dir_path = self.socket_path.parent
        dir_path.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(dir_path, 0o700)
        except OSError:
            pass

        # If running as root, fix ownership so the unprivileged user can access the socket
        if os.geteuid() == 0:
            uid = self._resolve_target_uid()
            if uid is not None and uid != 0:
                try:
                    os.chown(dir_path, uid, -1)
                except OSError as exc:
                    log.warning("Could not chown socket dir %s to uid %s: %s", dir_path, uid, exc)

    def _resolve_target_uid(self) -> int | None:
        if self.target_uid is not None:
            return self.target_uid
        pkexec_uid = os.environ.get("PKEXEC_UID")
        if pkexec_uid:
            try:
                return int(pkexec_uid)
            except ValueError:
                pass
        sudo_uid = os.environ.get("SUDO_UID")
        if sudo_uid:
            try:
                return int(sudo_uid)
            except ValueError:
                pass
        return None

    def _fix_socket_permissions(self) -> None:
        """Ensure socket file has 0660 or 0600 permissions and is accessible by target user."""
        try:
            os.chmod(self.socket_path, 0o660)
        except OSError:
            pass

        if os.geteuid() == 0:
            uid = self._resolve_target_uid()
            if uid is not None and uid != 0:
                try:
                    os.chown(self.socket_path, uid, -1)
                except OSError as exc:
                    log.warning(
                        "Could not chown socket %s to uid %s: %s", self.socket_path, uid, exc
                    )

    def touch(self) -> None:
        """Update the last activity timestamp."""
        with self._lock:
            self.last_activity = time.monotonic()

    def get_idle_seconds(self) -> float:
        """Return how many seconds the server has been idle."""
        with self._lock:
            return time.monotonic() - self.last_activity

    def dispatch(self, req_id: str, method: str, kwargs: dict[str, Any]) -> IPCResponse:
        """Dispatch IPC method to handler."""
        if method == "ping":
            return IPCResponse(id=req_id, result={"pong": True, "pid": os.getpid()})
        if method == "shutdown":
            threading.Thread(target=self.stop, daemon=True).start()
            return IPCResponse(id=req_id, result={"shutdown": True})

        if not self.dispatcher_fn:
            return IPCResponse(id=req_id, error="No dispatcher registered")

        try:
            result = self.dispatcher_fn(method, kwargs)
            return IPCResponse(id=req_id, result=result)
        except Exception as exc:  # noqa: BLE001
            log.exception("Dispatcher error on %s: %s", method, exc)
            return IPCResponse(id=req_id, error=str(exc))

    def stop(self) -> None:
        """Gracefully stop server and remove socket."""
        self.is_stopping = True
        try:
            self.shutdown()
            self.server_close()
        except Exception as exc:  # noqa: BLE001
            log.warning("Error during IPCServer stop: %s", exc)
        finally:
            if self.socket_path.exists():
                try:
                    self.socket_path.unlink()
                except OSError:
                    pass
