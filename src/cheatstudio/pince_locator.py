"""Locate a PINCE installation no matter how it was installed.

Discovery order (first match wins):

1. ``CHEATSTUDIO_PINCE_HOME`` override — an AppImage file, a PINCE repo root,
   an extracted tree, or a directory holding any of these. If set but yields
   nothing, discovery stops: an explicit misconfiguration must not be
   silently ignored.
2. Shelly AppImage manager metadata (``~/.config/shelly/appimage-metadata-v2.db``,
   a plain-JSON array describing managed AppImages).
3. ``.desktop`` entries mentioning PINCE.
4. Well-known filesystem locations and ``$PATH``.
5. AUR-style install locations (``/usr/share/pince``, ``/opt/PINCE``).
6. Bounded scan of common project roots for git clones.

When the server runs under sudo, ``$SUDO_USER`` decides whose home directory
is searched: the installation belongs to the invoking user, not to root.
"""

from __future__ import annotations

import json
import os
import pwd as pwd_module
import re
import shutil
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path

ENV_OVERRIDE_VAR = "CHEATSTUDIO_PINCE_HOME"
SHELLY_DB_RELATIVE = ".config/shelly/appimage-metadata-v2.db"
USER_DESKTOP_DIR_RELATIVE = ".local/share/applications"
SYSTEM_DESKTOP_DIRS = (Path("/usr/share/applications"), Path("/usr/local/share/applications"))
COMMON_APPIMAGE_DIRS_RELATIVE = (
    ".local/bin",
    "Applications",
    "AppImages",
    ".local/share/AppImages",
    "Downloads",
)
COMMON_SYSTEM_DIRS = (Path("/opt"),)
AUR_PATHS = (Path("/usr/share/pince"), Path("/opt/PINCE"), Path("/opt/pince"))
GIT_SCAN_ROOTS_RELATIVE = ("Projects", "projects", "src", "dev", "devel")
GIT_SCAN_GLOBS = (
    "*/libpince/debugcore.py",
    "*/*/libpince/debugcore.py",
    "*/[Pp][Ii][Nn][Cc][Ee]*/libpince/debugcore.py",
)

_LIBPINCE_MARKER = "debugcore.py"
_MAX_TREE_DEPTH = 8
_EXEC_TOKEN_RE = re.compile(r'"([^"]+)"|(\S+)')

_getpwnam = pwd_module.getpwnam
_getpwuid = pwd_module.getpwuid


@dataclass(frozen=True)
class PinceInstall:
    """A located PINCE installation.

    kind is ``appimage`` (path is the AppImage file, libpince must be
    extracted) or ``tree`` (libpince_dir is importable in place).
    """

    kind: str
    path: Path
    libpince_dir: Path | None
    version: str | None
    source: str


@dataclass
class LocatorTrace:
    """Human-readable discovery log, surfaced by ``check_environment``."""

    steps: list[str] = field(default_factory=list)

    def note(self, message: str) -> None:
        self.steps.append(message)

    def summary(self) -> str:
        return "; ".join(self.steps)


def resolve_home(env: Mapping[str, str] | None = None) -> Path:
    """Home directory of the invoking user, honoring ``$SUDO_USER`` under sudo
    or ``$PKEXEC_UID`` under pkexec.
    """
    env = os.environ if env is None else env
    sudo_user = env.get("SUDO_USER")
    if sudo_user:
        try:
            return Path(_getpwnam(sudo_user).pw_dir)
        except KeyError:
            pass
    pkexec_uid = env.get("PKEXEC_UID")
    if pkexec_uid:
        try:
            return Path(_getpwuid(int(pkexec_uid)).pw_dir)
        except (KeyError, ValueError):
            pass
    return Path(env.get("HOME") or Path.home())


def parse_shelly_db(db_path: Path) -> list[dict]:
    """Parse Shelly's appimage metadata db (v2 format: a plain JSON array)."""
    try:
        with open(db_path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return []
    if isinstance(data, list):
        return [entry for entry in data if isinstance(entry, dict)]
    if isinstance(data, dict) and isinstance(data.get("apps"), list):
        return [entry for entry in data["apps"] if isinstance(entry, dict)]
    return []


def parse_desktop_exec(exec_value: str) -> Path | None:
    """Extract the executable path from a .desktop ``Exec=`` line."""
    for match in _EXEC_TOKEN_RE.finditer(exec_value):
        token = match.group(1) or match.group(2)
        if token.startswith("%"):
            continue
        return Path(os.path.expanduser(token))
    return None


def find_libpince_dir(root: Path, max_depth: int = _MAX_TREE_DEPTH) -> Path | None:
    """Depth-bounded search for a ``libpince`` package directory under ``root``."""
    if not root.is_dir():
        return None
    stack: list[tuple[Path, int]] = [(root, 0)]
    while stack:
        current, depth = stack.pop()
        try:
            children = sorted(current.iterdir())
        except OSError:
            continue
        for child in children:
            if child.is_dir() and child.name == "libpince" and (child / _LIBPINCE_MARKER).is_file():
                return child
            if child.is_dir() and depth + 1 < max_depth:
                stack.append((child, depth + 1))
    return None


def _classify(
    candidate: Path, source: str, version: str | None, trace: LocatorTrace
) -> PinceInstall | None:
    if candidate.is_file():
        if candidate.suffix == ".AppImage" and "pince" in candidate.name.lower():
            trace.note(f"found PINCE AppImage: {candidate} (source: {source})")
            return PinceInstall("appimage", candidate, None, version, source)
        trace.note(f"candidate is a file but not a PINCE AppImage: {candidate}")
        return None
    if candidate.is_dir():
        libpince_dir = candidate / "libpince"
        if (libpince_dir / _LIBPINCE_MARKER).is_file():
            trace.note(f"found PINCE tree: {candidate} (source: {source})")
            return PinceInstall("tree", candidate, libpince_dir, version, source)
        for appimage in sorted(candidate.glob("*.AppImage")):
            if "pince" in appimage.name.lower():
                trace.note(f"found PINCE AppImage inside directory: {appimage} (source: {source})")
                return PinceInstall("appimage", appimage, None, version, source)
        deep = find_libpince_dir(candidate)
        if deep is not None:
            trace.note(f"found libpince package under {candidate}: {deep} (source: {source})")
            return PinceInstall("tree", deep.parent, deep, version, source)
        trace.note(f"no PINCE artifacts in {candidate}")
    return None


def _shelly_pince_entries(home: Path) -> list[tuple[Path, str | None]]:
    db_path = home / SHELLY_DB_RELATIVE
    entries: list[tuple[Path, str | None]] = []
    for entry in parse_shelly_db(db_path):
        name = str(entry.get("name", ""))
        raw_path = str(entry.get("path", ""))
        if "pince" not in f"{name} {raw_path}".lower() or not raw_path:
            continue
        entries.append((Path(raw_path), str(entry.get("version")) or None))
    return entries


def _desktop_pince_paths(home: Path) -> Iterator[Path]:
    desktop_dirs = [home / USER_DESKTOP_DIR_RELATIVE, *SYSTEM_DESKTOP_DIRS]
    for directory in desktop_dirs:
        if not directory.is_dir():
            continue
        for desktop_file in sorted(directory.glob("*.desktop")):
            if "pince" not in desktop_file.name.lower():
                continue
            try:
                lines = desktop_file.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            for line in lines:
                stripped = line.strip()
                if stripped.lower().startswith("exec="):
                    parsed = parse_desktop_exec(stripped[5:])
                    if parsed is not None:
                        yield parsed
                    break


def find_pince(
    env: Mapping[str, str] | None = None,
    home: Path | None = None,
    trace: LocatorTrace | None = None,
) -> tuple[PinceInstall | None, LocatorTrace]:
    """Locate a PINCE install; returns ``(install_or_none, trace)``."""
    env = os.environ if env is None else env
    tr = trace if trace is not None else LocatorTrace()
    home = resolve_home(env) if home is None else Path(home)

    override = env.get(ENV_OVERRIDE_VAR)
    if override:
        tr.note(f"env override {ENV_OVERRIDE_VAR}={override}")
        install = _classify(Path(os.path.expanduser(override)), "env", None, tr)
        if install is None:
            tr.note(f"{ENV_OVERRIDE_VAR} is set but does not point at a PINCE install; stopping")
        return install, tr

    for path, version in _shelly_pince_entries(home):
        install = _classify(path, "shelly", version, tr)
        if install is not None:
            return install, tr

    for path in _desktop_pince_paths(home):
        install = _classify(path, "desktop", None, tr)
        if install is not None:
            return install, tr

    for directory in [*(home / rel for rel in COMMON_APPIMAGE_DIRS_RELATIVE), *COMMON_SYSTEM_DIRS]:
        if not directory.is_dir():
            continue
        for entry in sorted(directory.iterdir()):
            if "pince" not in entry.name.lower():
                continue
            if entry.suffix == ".AppImage" or entry.is_dir():
                install = _classify(entry, "common-path", None, tr)
                if install is not None:
                    return install, tr
    for name in ("pince", "PINCE", "Pince"):
        found = shutil.which(name)
        if found is None:
            continue
        install = _classify(Path(found), "common-path", None, tr)
        if install is not None:
            return install, tr
        tr.note(f"$PATH entry {found} is not directly usable, trying remaining sources")

    for aur_dir in AUR_PATHS:
        install = _classify(aur_dir, "aur", None, tr)
        if install is not None:
            return install, tr

    for rel in GIT_SCAN_ROOTS_RELATIVE:
        root = home / rel
        if not root.is_dir():
            continue
        for pattern in GIT_SCAN_GLOBS:
            for hit in sorted(root.glob(pattern)):
                libpince_dir = hit.parent
                tr.note(f"found git clone of PINCE: {libpince_dir.parent} (source: git-scan)")
                return PinceInstall("tree", libpince_dir.parent, libpince_dir, None, "git-scan"), tr

    tr.note("no PINCE installation found in any known location")
    return None, tr
