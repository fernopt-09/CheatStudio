"""Unit tests for pince_locator: fake filesystems, no real PINCE required."""

import json
from pathlib import Path

import pytest

from cheatstudio import pince_locator as locator
from cheatstudio.pince_locator import (
    ENV_OVERRIDE_VAR,
    find_libpince_dir,
    find_pince,
    parse_desktop_exec,
    parse_shelly_db,
    resolve_home,
)


def make_appimage(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"AI\x02")
    return path


def make_repo(root: Path) -> Path:
    libpince = root / "libpince"
    libpince.mkdir(parents=True)
    (libpince / "debugcore.py").write_text("# fake libpince\n", encoding="utf-8")
    return root


@pytest.fixture
def isolated_system(monkeypatch, tmp_path):
    """Point every system-absolute search location at an empty tmp dir."""
    nothing = tmp_path / "nonexistent-system-path"
    monkeypatch.setattr(locator, "AUR_PATHS", (nothing,))
    monkeypatch.setattr(locator, "SYSTEM_DESKTOP_DIRS", (nothing,))
    monkeypatch.setattr(locator, "COMMON_SYSTEM_DIRS", (nothing,))
    return tmp_path


def test_not_found_returns_none_with_trace(isolated_system):
    install, trace = find_pince(env={}, home=isolated_system)
    assert install is None
    assert trace.steps
    assert trace.steps[-1] == "no PINCE installation found in any known location"


def test_env_override_appimage(isolated_system):
    appimage = make_appimage(isolated_system / "opt" / "PINCE-x86_64.AppImage")
    install, trace = find_pince(
        env={ENV_OVERRIDE_VAR: str(appimage)}, home=isolated_system
    )
    assert install is not None and install.kind == "appimage"
    assert install.path == appimage
    assert install.source == "env"
    assert "env override" in trace.steps[0]


def test_env_override_repo_tree(isolated_system):
    repo = make_repo(isolated_system / "PINCE")
    install, _ = find_pince(env={ENV_OVERRIDE_VAR: str(repo)}, home=isolated_system)
    assert install is not None and install.kind == "tree"
    assert install.libpince_dir == repo / "libpince"


def test_env_override_extracted_squashfs(isolated_system):
    squash = isolated_system / "squashfs-root"
    nested = squash / "usr" / "lib" / "python3.13" / "site-packages" / "libpince"
    nested.mkdir(parents=True)
    (nested / "debugcore.py").write_text("# fake\n", encoding="utf-8")
    install, _ = find_pince(env={ENV_OVERRIDE_VAR: str(squash)}, home=isolated_system)
    assert install is not None and install.kind == "tree"
    assert install.libpince_dir == nested
    assert install.path == nested.parent


def test_env_override_invalid_stops_discovery(isolated_system):
    make_appimage(isolated_system / ".local" / "bin" / "PINCE-x86_64.AppImage")
    install, trace = find_pince(
        env={ENV_OVERRIDE_VAR: str(isolated_system / "empty-dir")}, home=isolated_system
    )
    assert install is None
    assert any("stopping" in step for step in trace.steps)


def test_shelly_db_discovery(isolated_system):
    appimage = make_appimage(isolated_system / ".local" / "bin" / "PINCE-x86_64.AppImage")
    db = isolated_system / ".config" / "shelly" / "appimage-metadata-v2.db"
    db.parent.mkdir(parents=True)
    db.write_text(
        json.dumps(
            [
                {"name": "Lunar Client", "path": "/opt/other.AppImage", "version": "1.0"},
                {
                    "name": "PINCE-x86_64",
                    "path": str(appimage),
                    "version": "v0.10",
                    "update_type": "github",
                },
            ]
        ),
        encoding="utf-8",
    )
    install, trace = find_pince(env={}, home=isolated_system)
    assert install is not None
    assert install.source == "shelly"
    assert install.path == appimage
    assert install.version == "v0.10"
    assert any("shelly" in step for step in trace.steps)


def test_shelly_db_corrupt_falls_through_to_common_path(isolated_system):
    appimage = make_appimage(isolated_system / ".local" / "bin" / "PINCE-x86_64.AppImage")
    db = isolated_system / ".config" / "shelly" / "appimage-metadata-v2.db"
    db.parent.mkdir(parents=True)
    db.write_text("{not json", encoding="utf-8")
    install, _ = find_pince(env={}, home=isolated_system)
    assert install is not None
    assert install.source == "common-path"
    assert install.path == appimage


def test_desktop_entry_discovery(isolated_system):
    appimage = make_appimage(isolated_system / ".local" / "bin" / "PINCE-x86_64.AppImage")
    desktop_dir = isolated_system / ".local" / "share" / "applications"
    desktop_dir.mkdir(parents=True)
    (desktop_dir / "pince-x86_64.desktop").write_text(
        "[Desktop Entry]\n"
        f'Exec="{appimage}"\n'
        f'TryExec="{appimage}"\n'
        "Icon=pince-x86_64\n"
        "Categories=Development;\n",
        encoding="utf-8",
    )
    install, _ = find_pince(env={}, home=isolated_system)
    assert install is not None
    assert install.source == "desktop"
    assert install.path == appimage


def test_desktop_exec_parser():
    assert parse_desktop_exec('"/opt/My App/PINCE.AppImage" %U') == Path(
        "/opt/My App/PINCE.AppImage"
    )
    assert parse_desktop_exec("/usr/bin/pince --flag") == Path("/usr/bin/pince")
    assert parse_desktop_exec("%f %U") is None
    assert parse_desktop_exec("") is None


def test_common_path_discovery(isolated_system):
    appimage = make_appimage(isolated_system / "Applications" / "PINCE.AppImage")
    install, _ = find_pince(env={}, home=isolated_system)
    assert install is not None
    assert install.source == "common-path"
    assert install.path == appimage


def test_aur_discovery(isolated_system, monkeypatch, tmp_path):
    make_repo(tmp_path / "aur" / "pince")
    monkeypatch.setattr(locator, "AUR_PATHS", (tmp_path / "aur" / "pince",))
    install, _ = find_pince(env={}, home=isolated_system)
    assert install is not None
    assert install.source == "aur"
    assert install.kind == "tree"


def test_git_scan_discovery(isolated_system):
    repo = make_repo(isolated_system / "Projects" / "PINCE")
    install, _ = find_pince(env={}, home=isolated_system)
    assert install is not None
    assert install.source == "git-scan"
    assert install.libpince_dir == repo / "libpince"


def test_git_scan_nested_discovery(isolated_system):
    repo = make_repo(isolated_system / "projects" / "re-tools" / "pince-fork")
    install, _ = find_pince(env={}, home=isolated_system)
    assert install is not None
    assert install.source == "git-scan"
    assert install.path == repo


def test_find_libpince_dir_respects_depth_bound(tmp_path):
    deep = tmp_path
    for _ in range(12):
        deep = deep / "level"
    (deep / "libpince").mkdir(parents=True)
    (deep / "libpince" / "debugcore.py").write_text("# fake\n", encoding="utf-8")

    def level_dir(levels: int) -> Path:
        path = tmp_path
        for _ in range(levels):
            path = path / "level"
        return path

    # libpince sits 13 levels below tmp_path / 9 below level_dir(4): beyond the bound.
    assert find_libpince_dir(tmp_path) is None
    assert find_libpince_dir(level_dir(4)) is None
    # Exactly at the bound (8 levels) and comfortably within it.
    assert find_libpince_dir(level_dir(5)) is not None
    assert find_libpince_dir(level_dir(11)) is not None


def test_resolve_home_honors_sudo_user(monkeypatch, tmp_path):
    fake_pw = type("FakePwd", (), {"pw_dir": str(tmp_path / "users-home")})()
    monkeypatch.setattr(locator, "_getpwnam", lambda name: fake_pw)
    assert resolve_home({"SUDO_USER": "alice"}) == tmp_path / "users-home"


def test_resolve_home_honors_pkexec_uid(monkeypatch, tmp_path):
    fake_pw = type("FakePwd", (), {"pw_dir": str(tmp_path / "pkexec-home")})()
    monkeypatch.setattr(locator, "_getpwuid", lambda uid: fake_pw)
    assert resolve_home({"PKEXEC_UID": "1000"}) == tmp_path / "pkexec-home"


def test_resolve_home_falls_back_to_home_env(monkeypatch, tmp_path):
    monkeypatch.setattr(
        locator, "_getpwnam", lambda name: (_ for _ in ()).throw(KeyError(name))
    )
    assert resolve_home({"SUDO_USER": "ghost", "HOME": str(tmp_path)}) == tmp_path
    assert resolve_home({}) == Path.home()


def test_parse_shelly_db_shapes(tmp_path):
    db = tmp_path / "db"
    assert parse_shelly_db(db) == []
    db.write_text("[]", encoding="utf-8")
    assert parse_shelly_db(db) == []
    db.write_text('{"apps": [{"name": "PINCE"}]}', encoding="utf-8")
    assert parse_shelly_db(db) == [{"name": "PINCE"}]
