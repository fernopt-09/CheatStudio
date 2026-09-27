"""Server settings and cache-directory management.

The server frequently runs under sudo (attaching to arbitrary processes
requires it). All persistent paths must belong to the *invoking* user, not to
root: every path resolves through ``resolve_home`` (honoring ``$SUDO_USER``)
and ``ensure_cache_dir``/``fix_ownership`` chown created artifacts back to
that user.
"""

from __future__ import annotations

import os
import pwd as pwd_module
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from cheatstudio.pince_locator import resolve_home

ENV_CACHE_DIR = "CHEATSTUDIO_CACHE_DIR"
ENV_PINCE_HOME = "CHEATSTUDIO_PINCE_HOME"
ENV_ALLOW_RAW_GDB = "CHEATSTUDIO_ALLOW_RAW_GDB"
ENV_TRANSPORT = "CHEATSTUDIO_TRANSPORT"
ENV_HTTP_HOST = "CHEATSTUDIO_HTTP_HOST"
ENV_HTTP_PORT = "CHEATSTUDIO_HTTP_PORT"
ENV_LOG_LEVEL = "CHEATSTUDIO_LOG_LEVEL"

_DEFAULT_HTTP_PORT = 6300

_getpwnam = pwd_module.getpwnam
_getpwuid = pwd_module.getpwuid


@dataclass(frozen=True)
class Settings:
    cache_dir: Path
    pince_home: str | None
    allow_raw_gdb: bool
    transport: str  # "stdio" | "http"
    http_host: str
    http_port: int
    log_level: str
    sudo_user: str | None
    is_root: bool


def load_settings(env: Mapping[str, str] | None = None) -> Settings:
    env = os.environ if env is None else env
    transport = env.get(ENV_TRANSPORT, "stdio").strip().lower()
    if transport not in ("stdio", "http"):
        transport = "stdio"
    try:
        http_port = int(env.get(ENV_HTTP_PORT, _DEFAULT_HTTP_PORT))
    except ValueError:
        http_port = _DEFAULT_HTTP_PORT
    sudo_user = env.get("SUDO_USER") or None
    if not sudo_user:
        pkexec_uid = env.get("PKEXEC_UID")
        if pkexec_uid:
            try:
                sudo_user = _getpwuid(int(pkexec_uid)).pw_name
            except (KeyError, ValueError):
                pass
    return Settings(
        cache_dir=resolve_cache_dir(env),
        pince_home=env.get(ENV_PINCE_HOME) or None,
        allow_raw_gdb=env.get(ENV_ALLOW_RAW_GDB, "").strip() == "1",
        transport=transport,
        http_host=env.get(ENV_HTTP_HOST, "127.0.0.1"),
        http_port=http_port,
        log_level=env.get(ENV_LOG_LEVEL, "INFO").strip().upper(),
        sudo_user=sudo_user,
        is_root=hasattr(os, "geteuid") and os.geteuid() == 0,
    )


def resolve_cache_dir(env: Mapping[str, str] | None = None) -> Path:
    """Cache root: explicit override, else the invoking user's ~/.cache/cheatstudio."""
    env = os.environ if env is None else env
    override = env.get(ENV_CACHE_DIR)
    if override:
        return Path(os.path.expanduser(override))
    return resolve_home(env) / ".cache" / "cheatstudio"


def ensure_cache_dir(settings: Settings) -> Path:
    """Create the cache directory and hand it back to the invoking user under sudo."""
    cache = settings.cache_dir
    cache.mkdir(parents=True, exist_ok=True)
    if settings.is_root and settings.sudo_user:
        fix_ownership(cache, settings.sudo_user)
    return cache


def fix_ownership(root: Path, sudo_user: str) -> None:
    """Hand the cache tree back to the invoking user (best effort, never raises).

    The cache belongs to the user; when the server runs as root it chowns
    everything it created back to ``sudo_user`` on every write pass.
    """
    try:
        pw = _getpwnam(sudo_user)
    except KeyError:
        return
    for path in [root, *root.rglob("*")]:
        try:
            os.chown(path, pw.pw_uid, pw.pw_gid, follow_symlinks=False)
        except OSError:
            continue
