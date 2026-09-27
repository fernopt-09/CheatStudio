"""Prepare libpince for in-process import from whatever PINCE install was found.

AppImage installs are extracted once into the cache, keyed by size+mtime so a
Shelly auto-update produces a fresh extraction instead of a stale import.
Tree installs (git clone, AUR, extracted squashfs) are used in place.

libpince is a PEP 420 namespace package (no ``__init__.py`` on v0.10), so its
*parent* directory is what goes on ``sys.path``.
"""

from __future__ import annotations

import importlib
import logging
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType

from cheatstudio.pince_locator import PinceInstall, find_libpince_dir, find_pince, resolve_home
from cheatstudio.settings import Settings, ensure_cache_dir, fix_ownership

log = logging.getLogger(__name__)

CORE_DEPENDENCIES = ("pexpect", "capstone", "keystone", "pygdbmi", "msgpack")
_EXTRACTION_TIMEOUT_SECONDS = 900


class BootstrapError(RuntimeError):
    def __init__(
        self, message: str, trace: list[str] | None = None, corrective_action: str = ""
    ) -> None:
        super().__init__(message)
        self.trace = list(trace or [])
        self.corrective_action = corrective_action


@dataclass
class PinceRuntime:
    """Imported libpince core plus where it came from."""

    install: PinceInstall
    libpince_dir: Path
    debugcore: ModuleType
    utils: ModuleType
    scancore: ModuleType
    typedefs: ModuleType
    trace: list[str] = field(default_factory=list)


def missing_core_dependencies() -> list[str]:
    """Importable check for libpince's runtime deps (heavy imports, use sparingly)."""
    missing = []
    for name in CORE_DEPENDENCIES:
        try:
            importlib.import_module(name)
        except ImportError:
            missing.append(name)
    return missing


def _preconfigure_pince_logger() -> None:
    """Pre-arm libpince's "PINCE" logger BEFORE any libpince import.

    libpince/utils.py runs ``__init_logging()`` at import time: unless the
    logger already has handlers, it attaches ``FileHandler("/var/log/pince.log")``
    (PermissionError for non-root on a clean system) and ``StreamHandler(sys.stdout)``
    — and our ``sys.stdout`` is the MCP transport fd, so every libpince log
    record would corrupt the JSON-RPC stream. Its early-return guard
    (``if len(logger.handlers) != 0``) makes this pre-configuration authoritative.
    """
    pince_logger = logging.getLogger("PINCE")
    if pince_logger.handlers:
        return
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("[%(levelname)s][%(funcName)s] %(message)s"))
    handler.setLevel(logging.INFO)  # libpince logs at DEBUG; INFO keeps stderr readable
    pince_logger.addHandler(handler)
    pince_logger.setLevel(logging.DEBUG)
    pince_logger.propagate = False


def libmemscan_undo_dir(env: dict | None = None) -> Path:
    """Undo-generation cache dir of libmemscan (verified against libmemscan master):

    ``$XDG_CACHE_HOME/libmemscan`` or ``$HOME/.cache/libmemscan``. A stale
    root-owned directory there (from a sudo-run PINCE GUI) breaks every
    next-scan for non-root servers with UNDO_IO_FAILED.
    """
    env = os.environ if env is None else env
    xdg = env.get("XDG_CACHE_HOME")
    base = Path(xdg) if xdg and os.path.isabs(xdg) else resolve_home(env) / ".cache"
    return base / "libmemscan"


def ensure_libmemscan_cache(settings: Settings) -> dict:
    """Make the libmemscan undo cache dir exist and belong to the invoking user."""
    undo_dir = libmemscan_undo_dir()
    report: dict = {"path": str(undo_dir)}
    try:
        undo_dir.mkdir(parents=True, exist_ok=True)
        if settings.is_root and settings.sudo_user:
            fix_ownership(undo_dir, settings.sudo_user)
        report["writable"] = os.access(undo_dir, os.W_OK)
        report["status"] = "ok" if report["writable"] else "not-writable"
    except OSError as exc:
        report.update(status="error", detail=str(exc))
    return report


def prepare_pince_runtime(settings: Settings, trace: list[str] | None = None) -> PinceRuntime:
    """Locate PINCE, make libpince importable and import the core modules."""
    tr = trace if trace is not None else []
    _preconfigure_pince_logger()

    missing = missing_core_dependencies()
    if missing:
        raise BootstrapError(
            f"missing python dependencies: {', '.join(missing)}",
            tr,
            "run 'uv sync' in the cheatstudio project directory",
        )

    install, locator_trace = find_pince()
    tr.extend(locator_trace.steps)
    if install is None:
        raise BootstrapError(
            "PINCE installation not found",
            tr,
            "install PINCE (AppImage recommended) or set CHEATSTUDIO_PINCE_HOME",
        )

    if install.kind == "appimage":
        libpince_dir, extract_root = ensure_extracted(install.path, settings, tr)
        tr.append(f"libpince package: {libpince_dir} (extraction: {extract_root})")
    else:
        if install.libpince_dir is None:  # defensive: the locator guarantees it for trees
            raise BootstrapError(f"tree install without libpince package: {install.path}", tr)
        libpince_dir = install.libpince_dir
        tr.append(f"libpince package: {libpince_dir} (used in place)")

    parent = str(libpince_dir.parent)
    if parent not in sys.path:
        sys.path.insert(0, parent)

    try:
        debugcore = importlib.import_module("libpince.debugcore")
        lp_utils = importlib.import_module("libpince.utils")
        scancore = importlib.import_module("libpince.scancore")
        typedefs = importlib.import_module("libpince.typedefs")
    except Exception as exc:
        raise BootstrapError(
            f"libpince import failed from {libpince_dir}: {exc!r}",
            tr,
            "inspect the trace above; PINCE 0.6+ is required (libpince package layout)",
        ) from exc
    tr.append("libpince core modules imported")
    undo_cache = ensure_libmemscan_cache(settings)
    if undo_cache.get("status") != "ok":
        tr.append(f"libmemscan undo cache problem: {undo_cache}")
    return PinceRuntime(install, libpince_dir, debugcore, lp_utils, scancore, typedefs, tr)


def ensure_extracted(
    appimage: Path, settings: Settings, trace: list[str]
) -> tuple[Path, Path]:
    """Extract the AppImage into the cache (once per content key).

    Returns ``(libpince_dir, extract_root)``. The cache key is size+mtime, so
    a Shelly auto-update of the AppImage produces a fresh extraction.
    """
    cache = ensure_cache_dir(settings)
    stat_result = appimage.stat()
    content_key = f"{stat_result.st_size:x}-{int(stat_result.st_mtime):x}"
    extract_root = cache / f"pince-extracted-{content_key}"
    marker = extract_root / ".complete"
    squash_root = extract_root / "squashfs-root"

    if marker.is_file():
        existing = find_libpince_dir(squash_root)
        if existing is not None:
            trace.append(f"reusing cached extraction {extract_root}")
            return existing, extract_root
        trace.append(f"cached extraction {extract_root} is incomplete, re-extracting")

    shutil.rmtree(extract_root, ignore_errors=True)
    extract_root.mkdir(parents=True)
    trace.append(f"extracting {appimage} ({stat_result.st_size // (1024 * 1024)} MiB)")
    try:
        proc = subprocess.run(
            [str(appimage), "--appimage-extract"],
            cwd=str(extract_root),
            capture_output=True,
            text=True,
            timeout=_EXTRACTION_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired as exc:
        raise BootstrapError("AppImage extraction timed out", trace) from exc
    if proc.returncode != 0 or not squash_root.is_dir():
        tail = (proc.stderr or proc.stdout or "").strip()[-400:]
        raise BootstrapError(
            f"AppImage extraction failed (rc={proc.returncode}): {tail}", trace
        )

    libpince_dir = find_libpince_dir(squash_root)
    if libpince_dir is None:
        raise BootstrapError(
            f"extracted AppImage contains no libpince package: {squash_root}", trace
        )
    marker.write_text("ok\n", encoding="utf-8")
    _cleanup_stale_extractions(cache, extract_root)
    if settings.is_root and settings.sudo_user:
        fix_ownership(extract_root, settings.sudo_user)
    trace.append(f"extraction complete: {extract_root}")
    return libpince_dir, extract_root


def _cleanup_stale_extractions(cache: Path, keep: Path) -> None:
    """Drop extraction dirs of previous AppImage versions (Shelly auto-updates)."""
    try:
        for entry in cache.iterdir():
            if entry.name.startswith("pince-extracted-") and entry != keep:
                shutil.rmtree(entry, ignore_errors=True)
    except OSError:
        pass
