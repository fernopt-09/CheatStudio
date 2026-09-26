"""Unit tests for the bootstrap: a fake AppImage, no real PINCE required."""

import os
import stat
import time
from pathlib import Path

import pytest

from cheatstudio.pince_bootstrap import (
    BootstrapError,
    ensure_extracted,
    missing_core_dependencies,
)
from cheatstudio.settings import Settings

FAKE_APPIMAGE_SCRIPT = """\
#!/bin/sh
if [ "$1" = "--appimage-extract" ]; then
  mkdir -p squashfs-root/usr/lib/python3.13/site-packages/libpince
  echo "# fake libpince" > squashfs-root/usr/lib/python3.13/site-packages/libpince/debugcore.py
  echo extracted >> "{counter}"
fi
"""

BAD_APPIMAGE_SCRIPT = """\
#!/bin/sh
if [ "$1" = "--appimage-extract" ]; then
  mkdir -p squashfs-root/usr/bin
fi
"""


def make_fake_appimage(path: Path, counter: Path, script: str = FAKE_APPIMAGE_SCRIPT) -> Path:
    path.write_text(script.format(counter=counter), encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def make_settings(tmp_path: Path) -> Settings:
    return Settings(
        cache_dir=tmp_path / "cache",
        pince_home=None,
        allow_raw_gdb=False,
        transport="stdio",
        http_host="127.0.0.1",
        http_port=6300,
        log_level="INFO",
        sudo_user=None,
        is_root=False,
    )


def test_ensure_extracted_runs_once_and_caches(tmp_path):
    appimage = make_fake_appimage(tmp_path / "PINCE-x86_64.AppImage", tmp_path / "counter")
    settings = make_settings(tmp_path)
    trace: list[str] = []

    libpince_dir, extract_root = ensure_extracted(appimage, settings, trace)
    assert (libpince_dir / "debugcore.py").is_file()
    assert (extract_root / ".complete").is_file()
    assert any("extracting" in step for step in trace)

    # Second call must be a cache hit: the fake AppImage runs exactly once.
    libpince_dir2, extract_root2 = ensure_extracted(appimage, settings, [])
    assert libpince_dir2 == libpince_dir
    assert extract_root2 == extract_root
    assert (tmp_path / "counter").read_text().count("extracted") == 1


def test_ensure_extracted_rekeys_on_appimage_update(tmp_path):
    appimage = make_fake_appimage(tmp_path / "PINCE-x86_64.AppImage", tmp_path / "counter")
    settings = make_settings(tmp_path)

    ensure_extracted(appimage, settings, [])
    runs_before = (tmp_path / "counter").read_text().count("extracted")

    # Simulate a Shelly auto-update: bump the mtime (cache key = size + mtime).
    future = time.time() + 500
    os.utime(appimage, (future, future))

    libpince_dir, extract_root = ensure_extracted(appimage, settings, [])
    assert (tmp_path / "counter").read_text().count("extracted") == runs_before + 1

    # Stale extraction dirs of the previous version are cleaned up.
    roots = sorted((settings.cache_dir).glob("pince-extracted-*"))
    assert roots == [extract_root]


def test_ensure_extracted_without_libpince_fails(tmp_path):
    appimage = make_fake_appimage(
        tmp_path / "PINCE-x86_64.AppImage", tmp_path / "counter", script=BAD_APPIMAGE_SCRIPT
    )
    with pytest.raises(BootstrapError, match="no libpince package"):
        ensure_extracted(appimage, make_settings(tmp_path), [])


def test_ensure_extracted_broken_appimage_fails(tmp_path):
    appimage = tmp_path / "PINCE-x86_64.AppImage"
    appimage.write_text("#!/bin/sh\nexit 3\n", encoding="utf-8")
    appimage.chmod(appimage.stat().st_mode | stat.S_IXUSR)
    with pytest.raises(BootstrapError, match="extraction failed"):
        ensure_extracted(appimage, make_settings(tmp_path), [])


def test_missing_core_dependencies_is_empty_in_dev_env():
    # The uv venv ships all libpince runtime deps; if this fails, pyproject drifted.
    assert missing_core_dependencies() == []


def test_preconfigure_pince_logger_adds_stderr_handler(monkeypatch):
    import logging
    import sys

    from cheatstudio import pince_bootstrap as bs

    logger = logging.getLogger("PINCE")
    monkeypatch.setattr(logger, "handlers", [])
    bs._preconfigure_pince_logger()
    assert len(logger.handlers) == 1
    handler = logger.handlers[0]
    assert isinstance(handler, logging.StreamHandler)
    assert handler.stream is sys.stderr  # never stdout: that is the MCP transport
    assert logger.propagate is False


def test_preconfigure_pince_logger_respects_existing_handlers(monkeypatch):
    import logging

    from cheatstudio import pince_bootstrap as bs

    logger = logging.getLogger("PINCE")
    existing = logging.NullHandler()
    monkeypatch.setattr(logger, "handlers", [existing])
    bs._preconfigure_pince_logger()
    assert logger.handlers == [existing]  # early return, nothing appended


def test_prepare_preconfigures_logger_before_libpince_import(monkeypatch, tmp_path):
    """The logger fix must run before importlib touches any libpince module."""
    from cheatstudio import pince_bootstrap as bs
    from cheatstudio.pince_locator import LocatorTrace, PinceInstall

    libpince = tmp_path / "libpince"
    libpince.mkdir()
    (libpince / "debugcore.py").write_text("# fake\n", encoding="utf-8")
    install = PinceInstall("tree", tmp_path, libpince, None, "test")
    monkeypatch.setattr(bs, "missing_core_dependencies", lambda: [])
    monkeypatch.setattr(bs, "find_pince", lambda: (install, LocatorTrace()))

    order: list[str] = []
    monkeypatch.setattr(bs, "_preconfigure_pince_logger", lambda: order.append("preconfig"))

    def fake_import(name):
        order.append(name)
        raise ImportError("stop the bootstrap here")

    monkeypatch.setattr(bs.importlib, "import_module", fake_import)
    with pytest.raises(BootstrapError):
        bs.prepare_pince_runtime(make_settings(tmp_path))
    assert "preconfig" in order
    assert order.index("preconfig") < order.index("libpince.debugcore")
