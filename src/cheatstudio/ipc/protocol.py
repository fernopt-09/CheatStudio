"""IPC protocol definitions, message framing, and socket path resolution."""

from __future__ import annotations

import json
import logging
import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

ENV_SOCKET_PATH = "CHEATSTUDIO_SOCKET"
ENV_IDLE_TIMEOUT = "CHEATSTUDIO_IDLE_TIMEOUT"
DEFAULT_IDLE_TIMEOUT = 3600  # 1 hour


@dataclass
class IPCRequest:
    id: str
    method: str
    kwargs: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class IPCResponse:
    id: str
    result: Any | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def encode_message(payload: dict[str, Any]) -> bytes:
    """Encode a dictionary to newline-terminated UTF-8 JSON bytes."""
    data = json.dumps(payload, ensure_ascii=False)
    return (data + "\n").encode("utf-8")


def decode_message(line: bytes | str) -> dict[str, Any]:
    """Decode a newline-terminated or raw JSON string into a dict."""
    if isinstance(line, bytes):
        line = line.decode("utf-8")
    line = line.strip()
    if not line:
        raise ValueError("empty IPC payload")
    return json.loads(line)


def get_socket_path(env: dict[str, str] | None = None) -> Path:
    """Resolve the Unix domain socket path for CheatStudio.

    Order of preference:
    1. Environment variable CHEATSTUDIO_SOCKET.
    2. $XDG_RUNTIME_DIR/cheatstudio/engine.sock (e.g. /run/user/1000/cheatstudio/engine.sock).
    3. /tmp/cheatstudio-<uid>/engine.sock.
    """
    env = os.environ if env is None else env
    override = env.get(ENV_SOCKET_PATH)
    if override:
        return Path(os.path.expanduser(override))

    # Resolve invoking UID: if running under pkexec or sudo, use PKEXEC_UID / SUDO_UID
    uid_str = env.get("PKEXEC_UID") or env.get("SUDO_UID")
    if uid_str:
        try:
            uid = int(uid_str)
        except ValueError:
            uid = os.getuid()
    else:
        uid = os.getuid()

    xdg_runtime = env.get("XDG_RUNTIME_DIR")
    if xdg_runtime and Path(xdg_runtime).is_dir():
        base = Path(xdg_runtime) / "cheatstudio"
    elif Path(f"/run/user/{uid}").is_dir():
        base = Path(f"/run/user/{uid}") / "cheatstudio"
    else:
        base = Path(f"/tmp/cheatstudio-{uid}")

    return base / "engine.sock"
