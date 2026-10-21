"""Environment diagnostics: the always-safe entry point for agents.

``check_environment`` never raises and never crashes the server; every check
comes back with status ``ok`` / ``warn`` / ``error`` plus an actionable
detail, so the LLM can self-serve (missing deps, no PINCE, ptrace denied...).
"""

from __future__ import annotations

import logging
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Callable
from importlib.util import find_spec
from pathlib import Path

from cheatstudio import __version__
from cheatstudio.pince_bootstrap import CORE_DEPENDENCIES, BootstrapError, libmemscan_undo_dir
from cheatstudio.pince_locator import ENV_OVERRIDE_VAR, find_pince
from cheatstudio.session import ENGINE_LOCK, SESSION
from cheatstudio.settings import ensure_cache_dir

log = logging.getLogger(__name__)

_GDB_PY_PROBE = 'python import sys; print("%d.%d" % sys.version_info[:2])'
_PTRACE_SCOPE_PATH = Path("/proc/sys/kernel/yama/ptrace_scope")


def register(mcp) -> None:
    @mcp.tool
    def check_environment() -> dict:
        """Report PINCE discovery, libpince import health, gdb, ptrace and cache status.

        Always call this first. It never raises: every check returns status
        ok/warn/error with an actionable detail message, and the top-level
        ``success`` flag says whether the server is fully operational.
        """
        try:
            return _collect()
        except Exception as exc:  # noqa: BLE001 — diagnostics must never raise
            log.exception("check_environment crashed")
            return {"success": False, "error": f"check_environment crashed: {exc!r}"}


def _collect(env: dict | None = None) -> dict:
    env = os.environ if env is None else env
    settings = SESSION.settings
    checks: list[dict] = []

    def add(name: str, status: str, detail: str) -> None:
        checks.append({"name": name, "status": status, "detail": detail})

    _check_cache(add, settings)
    _check_dependencies(add)
    _check_pince_install(add, env)
    _check_libpince_import(add)
    _check_gdb(add)
    _check_privileges(add, settings)

    success = all(check["status"] != "error" for check in checks)
    return {
        "success": success,
        "server_version": __version__,
        "python": ".".join(map(str, sys.version_info[:3])),
        "checks": checks,
        "warnings": [c["detail"] for c in checks if c["status"] == "warn"],
        "errors": [c["detail"] for c in checks if c["status"] == "error"],
    }


def _check_cache(add: Callable[[str, str, str], None], settings) -> None:
    try:
        cache = ensure_cache_dir(settings)
        suffix = ""
        if settings.is_root and settings.sudo_user:
            suffix = f" (owned by user {settings.sudo_user})"
        add("cache_dir", "ok", f"{cache}{suffix}")
    except OSError as exc:
        add("cache_dir", "error", f"cannot create {settings.cache_dir}: {exc}")


def _missing_dependencies() -> list[str]:
    missing = []
    for name in CORE_DEPENDENCIES:
        try:
            if find_spec(name) is None:
                missing.append(name)
        except (ImportError, ValueError):
            missing.append(name)
    return missing


def _check_dependencies(add: Callable[[str, str, str], None]) -> None:
    missing = _missing_dependencies()
    if missing:
        add("libpince_dependencies", "error", f"missing: {', '.join(missing)} — run 'uv sync'")
    else:
        add("libpince_dependencies", "ok", ", ".join(CORE_DEPENDENCIES))


def _check_pince_install(add: Callable[[str, str, str], None], env: dict) -> None:
    try:
        install, trace = find_pince(env=env)
    except Exception as exc:  # noqa: BLE001
        add("pince_installation", "error", f"locator crashed: {exc!r}")
        return
    if install is None:
        add(
            "pince_installation",
            "error",
            f"{trace.summary()} — install PINCE or set {ENV_OVERRIDE_VAR} to override",
        )
        return
    detail = f"{install.kind} at {install.path} (source: {install.source}"
    if install.version:
        detail += f", version {install.version}"
    detail += ")"
    add("pince_installation", "ok", detail)


def _check_libpince_import(add: Callable[[str, str, str], None]) -> None:
    try:
        with ENGINE_LOCK:
            pince = SESSION.get_pince()
    except BootstrapError as exc:
        detail = str(exc)
        if exc.trace:
            detail += f" | trace: {exc.trace[-3:]}"
        if exc.corrective_action:
            detail += f" | fix: {exc.corrective_action}"
        add("libpince_import", "error", detail)
        return
    except Exception as exc:  # noqa: BLE001
        add("libpince_import", "error", f"unexpected bootstrap failure: {exc!r}")
        return

    add("libpince_import", "ok", f"imported from {pince.libpince_dir}")
    memscan = getattr(pince.scancore, "memscan", None)
    if memscan is None:
        add(
            "libmemscan",
            "error",
            "scancore.memscan is unavailable — value scanning is disabled; "
            "check that libmemscan.so was built/extracted next to libpince",
        )
        return
    undo_dir = libmemscan_undo_dir()
    if not os.access(undo_dir, os.W_OK):
        add(
            "libmemscan",
            "warn",
            f"scan undo cache {undo_dir} is not writable — every scan_next fails with "
            "UNDO_IO_FAILED. Common cause: a root-owned dir left by a sudo-run PINCE GUI. "
            "Fix: chown it to the invoking user (or remove it) and rerun check_environment.",
        )
    else:
        add("libmemscan", "ok", "scan engine loaded; undo cache writable")


def _check_gdb(add: Callable[[str, str, str], None]) -> None:
    gdb_path = shutil.which("gdb")
    if gdb_path is None:
        add("gdb", "error", "gdb not found in PATH — install gdb (with python support)")
        return
    try:
        proc = subprocess.run([gdb_path, "--version"], capture_output=True, text=True, timeout=15)
        version_line = (proc.stdout.splitlines() or [""])[0]
    except (OSError, subprocess.TimeoutExpired) as exc:
        add("gdb", "error", f"gdb present ({gdb_path}) but not runnable: {exc}")
        return
    embedded = _gdb_embedded_python(gdb_path)
    detail = f"{version_line} ({gdb_path})"
    if embedded is None:
        add("gdb", "warn", f"{detail}; embedded python probe failed (needs python support)")
        return
    venv_minor = sys.version_info[:2]
    if embedded != venv_minor:
        add(
            "gdb",
            "warn",
            f"{detail}; embedded python {embedded[0]}.{embedded[1]} != venv "
            f"{venv_minor[0]}.{venv_minor[1]} — in-gdb imports may fail; rebuild the venv with "
            f"'uv venv --python {embedded[0]}.{embedded[1]}'",
        )
    else:
        add("gdb", "ok", f"{detail}; embedded python matches venv ({embedded[0]}.{embedded[1]})")


def _gdb_embedded_python(gdb_path: str) -> tuple[int, int] | None:
    try:
        proc = subprocess.run(
            [gdb_path, "--batch", "--nx", "-ex", _GDB_PY_PROBE],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    match = re.search(r"(\d+)\.(\d+)", proc.stdout)
    return (int(match.group(1)), int(match.group(2))) if match else None


def _check_privileges(add: Callable[[str, str, str], None], settings) -> None:
    from cheatstudio.bridge import is_standalone

    ptrace_scope = _read_ptrace_scope()
    if settings.is_root:
        add(
            "debug_privileges",
            "ok",
            f"running as root (SUDO_USER={settings.sudo_user}), ptrace_scope={ptrace_scope}",
        )
    elif not is_standalone():
        elevate_bin = shutil.which("pkexec") or shutil.which("sudo")
        add(
            "debug_privileges",
            "ok",
            f"dual-daemon mode active (elevation: {elevate_bin or 'none'}), "
            f"ptrace_scope={ptrace_scope}",
        )
    elif ptrace_scope == 0:
        add(
            "debug_privileges",
            "warn",
            "non-root with ptrace_scope=0: attach works, but running under sudo is the "
            "supported mode",
        )
    else:
        add(
            "debug_privileges",
            "error",
            f"non-root with ptrace_scope={ptrace_scope}: attach to already-running processes "
            "fails with PERM_DENIED. Run the server under sudo (see README sudoers snippet) or "
            "use create_process to start targets under the debugger.",
        )


def _read_ptrace_scope() -> int | None:
    try:
        return int(_PTRACE_SCOPE_PATH.read_text().strip())
    except (OSError, ValueError):
        return None
