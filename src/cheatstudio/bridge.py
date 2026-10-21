"""Bridge between FastMCP frontend and privileged engine backend."""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from cheatstudio.ipc.client import IPCClient, IPCClientError
from cheatstudio.ipc.protocol import get_socket_path

log = logging.getLogger(__name__)

ENV_STANDALONE = "CHEATSTUDIO_STANDALONE"
ENV_ELEVATE_CMD = "CHEATSTUDIO_ELEVATE_CMD"
ENV_ENGINE_BIN = "CHEATSTUDIO_ENGINE_BIN"

# Global registry of engine tool implementations: name -> callable
ENGINE_DISPATCH: dict[str, Callable[..., Any]] = {}


def register_engine_tool(name: str, fn: Callable[..., Any]) -> None:
    """Register a tool implementation into the engine dispatcher registry."""
    ENGINE_DISPATCH[name] = fn


def is_standalone() -> bool:
    """Determine if CheatStudio runs in single-process (standalone) mode.

    Standalone mode is used when:
    - CHEATSTUDIO_STANDALONE=1 is set.
    - Running in pytest and CHEATSTUDIO_FORCE_DAEMON is not set.
    - Running as root already without dual-daemon request.
    """
    if os.environ.get(ENV_STANDALONE, "").strip() == "1":
        return True
    if os.environ.get("CHEATSTUDIO_FORCE_DAEMON", "").strip() == "1":
        return False
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return True
    if "pytest" in sys.modules:
        return True
    return False


def find_engine_binary() -> list[str]:
    """Find the cheatstudio-engine executable or module invocation."""
    override = os.environ.get(ENV_ENGINE_BIN)
    if override:
        return [override]

    # Check current venv / python prefix bin
    venv_bin = Path(sys.prefix) / "bin" / "cheatstudio-engine"
    if venv_bin.is_file() and os.access(venv_bin, os.X_OK):
        return [str(venv_bin)]

    which = shutil.which("cheatstudio-engine")
    if which:
        return [which]

    # Fallback to invoking module with current python interpreter
    return [sys.executable, "-m", "cheatstudio.engine.daemon"]


def get_elevation_command(engine_cmd: list[str]) -> list[str]:
    """Build the command to launch the engine daemon with root privileges."""
    custom_elevate = os.environ.get(ENV_ELEVATE_CMD)
    if custom_elevate:
        return [*custom_elevate.split(), *engine_cmd]

    # Check pkexec
    pkexec = shutil.which("pkexec")
    if pkexec:
        # If desktop display is available, disable internal agent to use GUI polkit dialog
        has_display = bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
        if has_display:
            return [pkexec, "--disable-internal-agent", *engine_cmd]
        return [pkexec, *engine_cmd]

    # Fallback to sudo
    sudo = shutil.which("sudo")
    if sudo:
        return [sudo, "-n", *engine_cmd]

    raise RuntimeError("No elevation tool found (neither pkexec nor sudo available in PATH)")


class BridgeClient:
    """Manages the connection and on-demand lifecycle of the privileged engine."""

    def __init__(self, socket_path: Path | None = None) -> None:
        self.socket_path = socket_path or get_socket_path()
        self.client = IPCClient(self.socket_path)
        self._lock = threading.Lock()
        self._engine_proc: subprocess.Popen | None = None

    def is_engine_alive(self) -> bool:
        """Check if engine is responding over socket."""
        return self.client.ping(timeout=1.0)

    def ensure_engine_running(self, timeout: float = 30.0) -> dict[str, Any] | None:
        """Ensure the privileged engine daemon is running, spawning it if needed.

        Returns None on success, or an error dictionary on authentication failure.
        """
        with self._lock:
            if self.client.ping(timeout=1.0):
                return None

            # Spawn engine daemon with elevated privileges
            engine_args = [
                *find_engine_binary(),
                "--socket",
                str(self.socket_path),
                "--uid",
                str(os.getuid()),
            ]
            try:
                cmd = get_elevation_command(engine_args)
            except Exception as exc:
                return {
                    "success": False,
                    "error": f"Cannot elevate privileges: {exc}",
                    "corrective_action": (
                        "Install pkexec (polkit) or configure sudoers for cheatstudio-engine."
                    ),
                }

            log.info("Launching engine with elevation: %s", " ".join(cmd))
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                self._engine_proc = proc
            except Exception as exc:
                return {
                    "success": False,
                    "error": f"Failed to spawn elevated engine process: {exc}",
                    "corrective_action": "Check system permissions and polkit installation.",
                }

            # Wait for socket to become available and responsive
            start_time = time.monotonic()
            while time.monotonic() - start_time < timeout:
                ret = proc.poll()
                if ret is not None and ret != 0:
                    err_msg = ""
                    try:
                        err_msg = proc.stderr.read().strip() if proc.stderr else ""
                    except Exception:
                        pass
                    log.warning("Elevation process exited with code %d: %s", ret, err_msg)
                    return {
                        "success": False,
                        "error": (
                            f"Root authentication cancelled or failed (exit code {ret}): "
                            f"{err_msg or 'Authentication was dismissed'}"
                        ),
                        "corrective_action": (
                            "Please enter your password when prompted to authorize "
                            "the CheatStudio debugging engine."
                        ),
                    }

                if self.socket_path.exists() and self.client.ping(timeout=0.5):
                    log.info("Engine daemon connected successfully at %s", self.socket_path)
                    if proc.stderr is not None:
                        threading.Thread(
                            target=_drain_stream,
                            args=(proc.stderr,),
                            daemon=True,
                            name="engine-stderr-drain",
                        ).start()
                    return None

                time.sleep(0.15)

            return {
                "success": False,
                "error": f"Timed out waiting for engine daemon at {self.socket_path}",
                "corrective_action": (
                    "Verify that authentication was completed and the daemon can start."
                ),
            }

    def call_tool(self, method: str, **kwargs: Any) -> dict[str, Any]:
        """Execute a tool via IPC with on-demand engine activation."""
        err = self.ensure_engine_running()
        if err is not None:
            return err

        try:
            result = self.client.call(method, **kwargs)
            if isinstance(result, dict):
                return result
            return {"success": True, "value": result}
        except IPCClientError as exc:
            log.error("IPC call failed for %s: %s", method, exc)
            self.client.close()
            return {
                "success": False,
                "error": f"Engine IPC error: {exc}",
                "corrective_action": (
                    "The engine daemon may have terminated; retry the command to re-authenticate."
                ),
            }

    def shutdown_engine(self) -> dict[str, Any]:
        """Explicitly stop the engine daemon and close the client socket."""
        with self._lock:
            if not self.client.ping(timeout=0.5):
                self.client.close()
                return {"success": True, "message": "Engine is not running"}
            try:
                res = self.client.call("shutdown", timeout=5.0)
            except Exception:
                res = {"shutdown": True}
            self.client.close()
            return {"success": True, "result": res, "message": "Engine shutdown requested"}


_GLOBAL_BRIDGE: BridgeClient | None = None
_BRIDGE_LOCK = threading.Lock()


def get_bridge_client() -> BridgeClient:
    """Get the process-wide BridgeClient singleton."""
    global _GLOBAL_BRIDGE
    if _GLOBAL_BRIDGE is None:
        with _BRIDGE_LOCK:
            if _GLOBAL_BRIDGE is None:
                _GLOBAL_BRIDGE = BridgeClient()
    return _GLOBAL_BRIDGE


FRONTEND_LOCAL_TOOLS = {"activate_engine", "deactivate_engine", "get_daemon_status"}


def _drain_stream(stream: Any) -> None:
    """Continuously drain engine stderr pipe so the 64 KB OS pipe buffer never deadlocks."""
    try:
        for line in stream:
            if not line:
                break
            log.debug("[engine] %s", line.rstrip())
    except Exception:  # noqa: BLE001
        pass


def execute_tool(
    name: str, fallback_fn: Callable[..., Any] | None = None, **kwargs: Any
) -> dict[str, Any]:
    """Execute a tool: locally if standalone or frontend-local, or forwarded to engine daemon."""
    if is_standalone() or name in FRONTEND_LOCAL_TOOLS:
        if fallback_fn is not None:
            return fallback_fn(**kwargs)
        if name in ENGINE_DISPATCH:
            return ENGINE_DISPATCH[name](**kwargs)
        return {"success": False, "error": f"Unknown tool: {name}"}

    # Dual-daemon mode: forward to privileged backend
    return get_bridge_client().call_tool(name, **kwargs)
