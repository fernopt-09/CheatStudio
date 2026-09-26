"""End-to-end FD-shield test: C-level writes to FD 1 must never reach the transport."""

import subprocess
import sys

from cheatstudio import fd_shield

SCRIPT = """
import sys
from pathlib import Path
from cheatstudio.fd_shield import shield_stdout

log = Path({log!r})
fd1 = shield_stdout(log)
assert shield_stdout(log) == fd1, "shield must be idempotent"
print("JSON-RPC-LINE")             # sys.stdout -> transport fd
import os
os.write(1, b"C-PRINTF-NOISE\\n")  # raw FD 1 -> must land in the log file
os.write(1, b"more noise\\n")
sys.stdout.write("SECOND-RPC-LINE")
sys.stdout.flush()
"""


def test_fd_shield_separates_transport_from_c_noise(tmp_path):
    log_file = tmp_path / "logs" / "shield.log"
    proc = subprocess.run(
        [sys.executable, "-c", SCRIPT.format(log=str(log_file))],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    assert "JSON-RPC-LINE" in proc.stdout
    assert "SECOND-RPC-LINE" in proc.stdout
    assert "C-PRINTF-NOISE" not in proc.stdout

    log_content = log_file.read_text()
    assert "C-PRINTF-NOISE" in log_content
    assert "more noise" in log_content
    assert "JSON-RPC-LINE" not in log_content
    assert "SECOND-RPC-LINE" not in log_content


def test_shield_state_is_module_level():
    """Fresh processes start unshielded; the in-process flag is what makes it idempotent."""
    assert fd_shield._transport_fd is None  # noqa: SLF001 — pytest process never shields
