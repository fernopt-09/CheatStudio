"""Unit tests for settings: cache-dir resolution and sudo ownership rules."""

from pathlib import Path

from cheatstudio import settings as settings_module
from cheatstudio.settings import (
    Settings,
    ensure_cache_dir,
    fix_ownership,
    load_settings,
    resolve_cache_dir,
)


def test_cache_dir_defaults_to_invoking_user_home(monkeypatch, tmp_path):
    monkeypatch.setattr(settings_module, "resolve_home", lambda env=None: tmp_path)
    assert resolve_cache_dir({}) == tmp_path / ".cache" / "cheatstudio"


def test_cache_dir_override_wins(monkeypatch, tmp_path):
    monkeypatch.setattr(settings_module, "resolve_home", lambda env=None: tmp_path)
    override = tmp_path / "custom-cache"
    assert resolve_cache_dir({"CHEATSTUDIO_CACHE_DIR": str(override)}) == override


def test_load_settings_flags_and_sanitization():
    s = load_settings(
        {
            "CHEATSTUDIO_ALLOW_RAW_GDB": "1",
            "CHEATSTUDIO_TRANSPORT": "HTTP",
            "CHEATSTUDIO_HTTP_PORT": "7000",
            "CHEATSTUDIO_LOG_LEVEL": "debug",
        }
    )
    assert s.allow_raw_gdb is True
    assert s.transport == "http"
    assert s.http_port == 7000
    assert s.log_level == "DEBUG"

    s2 = load_settings({"CHEATSTUDIO_TRANSPORT": "bogus", "CHEATSTUDIO_HTTP_PORT": "garbage"})
    assert s2.transport == "stdio"
    assert s2.http_port == 6300
    assert s2.allow_raw_gdb is False


def test_load_settings_sudo_user_and_root():
    s = load_settings({"SUDO_USER": "alice"})
    assert s.sudo_user == "alice"
    assert s.is_root is False  # tests never run as root
    assert load_settings({}).sudo_user is None


def test_load_settings_pkexec_uid(monkeypatch):
    fake_pw = type("FakePwd", (), {"pw_name": "bob"})()
    monkeypatch.setattr(settings_module, "_getpwuid", lambda uid: fake_pw)
    s = load_settings({"PKEXEC_UID": "1001"})
    assert s.sudo_user == "bob"


def make_settings(tmp_path: Path, **overrides) -> Settings:
    defaults = dict(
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
    defaults.update(overrides)
    return Settings(**defaults)


def test_ensure_cache_dir_creates_dir(tmp_path):
    settings = make_settings(tmp_path)
    cache = ensure_cache_dir(settings)
    assert cache.is_dir()


def test_fix_ownership_attempts_chown_for_root_owned_paths(monkeypatch, tmp_path):
    root_owned = tmp_path / "cache"
    root_owned.mkdir()
    (root_owned / "artifact.bin").write_bytes(b"x")

    calls: list[tuple[Path, int, int]] = []

    class FakePwd:
        pw_uid, pw_gid = 1000, 1000

    monkeypatch.setattr(settings_module, "_getpwnam", lambda name: FakePwd())
    monkeypatch.setattr(
        settings_module.os,
        "chown",
        lambda path, uid, gid, follow_symlinks=False: calls.append((Path(path), uid, gid)),
    )
    fix_ownership(root_owned, "alice")
    assert calls, "chown must be attempted for root-owned artifacts"
    assert all(uid == 1000 and gid == 1000 for _, uid, gid, in calls)
    chowned = {path for path, _, _ in calls}
    assert root_owned in chowned and root_owned / "artifact.bin" in chowned


def test_fix_ownership_unknown_user_is_noop(monkeypatch, tmp_path):
    monkeypatch.setattr(
        settings_module, "_getpwnam", lambda name: (_ for _ in ()).throw(KeyError(name))
    )
    fix_ownership(tmp_path, "ghost")  # must not raise
