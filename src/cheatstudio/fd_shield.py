"""Shield the real stdout at the file-descriptor level.

MCP stdio transport owns FD 1: every JSON-RPC byte must go there, and nothing
else may. libpince, gdb and any C extension we ever load can printf to FD 1
and corrupt the stream. ``shield_stdout`` must therefore run before any
libpince work:

1. ``os.dup(1)`` — keep the real stdout as the transport fd;
2. open an append-mode log file and ``dup2`` it over FD 1;
3. rebuild ``sys.stdout`` on top of the transport fd.

After the swap, C-level writes to FD 1 land in the log file while Python
JSON-RPC writes go through ``sys.stdout`` (the transport fd). FD 2 (stderr)
stays untouched for diagnostics.
"""

from __future__ import annotations

import io
import os
import sys
from pathlib import Path

_transport_fd: int | None = None


def shield_stdout(log_file: Path) -> int:
    """Redirect FD 1 to ``log_file``; return the fd now owned by ``sys.stdout``."""
    global _transport_fd
    if _transport_fd is not None:
        return _transport_fd

    log_file = Path(log_file)
    log_file.parent.mkdir(parents=True, exist_ok=True)
    transport_fd = os.dup(1)
    log_fd = os.open(log_file, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
    try:
        os.dup2(log_fd, 1)
    finally:
        os.close(log_fd)

    sys.stdout = io.TextIOWrapper(
        io.FileIO(transport_fd, "w", closefd=False), write_through=True
    )
    _transport_fd = transport_fd
    return transport_fd
