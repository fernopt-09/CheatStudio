"""CheatStudio automated deployment and client configuration utility.

Handles Polkit policy installation, MCP client configuration (Claude, Cursor, Zed),
and deployment verification for the dual-daemon architecture.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from cheatstudio import __version__
from cheatstudio.pince_locator import resolve_home

log = logging.getLogger("cheatstudio.deploy")

POLKIT_POLICY_DEST = Path("/usr/share/polkit-1/actions/org.cheatstudio.engine.policy")


def generate_polkit_policy(engine_bin: Path) -> str:
    """Generate Polkit policy XML configured for the given engine executable path."""
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC "-//freedesktop//DTD polkit Policy Configuration 1.0//EN"
"http://www.freedesktop.org/software/polkit/policyconfig-1.dtd">
<policyconfig>
  <vendor>CheatStudio</vendor>
  <vendor_url>https://github.com/korcankaraokcu/PINCE</vendor_url>

  <action id="org.cheatstudio.engine.run">
    <description>Run CheatStudio Privileged Engine</description>
    <description xml:lang="ru">Запуск привилегированного движка CheatStudio</description>
    <message>Authentication is required to run CheatStudio Engine</message>
    <message xml:lang="ru">Требуется аутентификация для запуска CheatStudio Engine</message>
    <icon_name>utilities-terminal</icon_name>
    <defaults>
      <allow_any>no</allow_any>
      <allow_inactive>no</allow_inactive>
      <allow_active>auth_admin_keep</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.exec.path">{engine_bin.resolve()}</annotate>
    <annotate key="org.freedesktop.policykit.exec.allow_gui">true</annotate>
  </action>
</policyconfig>
"""


def install_polkit_policy(engine_bin: Path) -> bool:
    """Install the Polkit policy into /usr/share/polkit-1/actions/."""
    policy_xml = generate_polkit_policy(engine_bin)
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            prefix="cheatstudio-polkit-",
            suffix=".policy",
            encoding="utf-8",
            delete=False,
        ) as tf:
            tf.write(policy_xml)
            temp_policy = Path(tf.name)
        temp_policy.chmod(0o644)
    except OSError as exc:
        log.error("Failed to write temporary policy: %s", exc)
        return False

    if os.geteuid() == 0:
        try:
            shutil.copyfile(temp_policy, POLKIT_POLICY_DEST)
            POLKIT_POLICY_DEST.chmod(0o644)
            log.info("Installed Polkit policy to %s", POLKIT_POLICY_DEST)
            return True
        except OSError as exc:
            log.error("Failed to install policy as root: %s", exc)
            return False

    # Try sudo -n (non-interactive sudo), then pkexec/sudo with timeout
    for cmd in (
        ["sudo", "-n", "install", "-m", "0644", str(temp_policy), str(POLKIT_POLICY_DEST)],
        ["pkexec", "install", "-m", "0644", str(temp_policy), str(POLKIT_POLICY_DEST)],
        ["sudo", "install", "-m", "0644", str(temp_policy), str(POLKIT_POLICY_DEST)],
    ):
        tool = cmd[0]
        if shutil.which(tool):
            try:
                proc = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=3)
                if proc.returncode == 0:
                    log.info("Installed Polkit policy via %s to %s", tool, POLKIT_POLICY_DEST)
                    return True
            except (subprocess.TimeoutExpired, OSError):
                continue

    log.warning(
        "Could not install Polkit policy to %s. Run with sudo: sudo cp %s %s",
        POLKIT_POLICY_DEST,
        temp_policy,
        POLKIT_POLICY_DEST,
    )
    return False


def get_mcp_config_paths(home: Path) -> list[Path]:
    """Find paths of known MCP client configurations, including OpenCode and Antigravity."""
    candidates = [
        home / ".config" / "opencode" / "opencode.json",
        home / ".gemini" / "config" / "mcp_config.json",
        home / ".config" / "Claude" / "claude_desktop_config.json",
        home / ".cursor" / "mcp.json",
        home / ".config" / "zed" / "settings.json",
    ]
    return candidates


def update_json_mcp_config(file_path: Path, cheatstudio_bin: Path) -> bool:
    """Update or add cheatstudio server definition in a client config file."""
    data: dict[str, Any] = {}
    if file_path.exists():
        try:
            data = json.loads(file_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}

    is_opencode = file_path.name.startswith("opencode.json") or "opencode" in str(
        data.get("$schema", "")
    )
    if is_opencode:
        mcp_obj = data.setdefault("mcp", {})
        servers = mcp_obj.setdefault("servers", {})
        servers["cheatstudio"] = {
            "type": "local",
            "command": [str(cheatstudio_bin.resolve())],
            "disabled": True,
        }
    else:
        mcp_servers = data.setdefault("mcpServers", {})
        entry: dict[str, Any] = {
            "command": str(cheatstudio_bin.resolve()),
        }
        # In Antigravity/Gemini mcp_config.json, ensure it's not disabled
        if "disabled" in mcp_servers.get("cheatstudio", {}):
            entry["disabled"] = False

        mcp_servers["cheatstudio"] = entry

    try:
        file_path.parent.mkdir(parents=True, exist_ok=True)
        file_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        return True
    except OSError as exc:
        log.error("Could not write MCP config to %s: %s", file_path, exc)
        return False


def setup_mcp_clients(cheatstudio_bin: Path) -> list[Path]:
    """Configure all detected or standard MCP clients."""
    home = resolve_home()
    updated: list[Path] = []
    for cfg in get_mcp_config_paths(home):
        if cfg.exists() or cfg.parent.exists():
            if update_json_mcp_config(cfg, cheatstudio_bin):
                updated.append(cfg)
    return updated


def install_bin_symlinks(source_bin_dir: Path, target_dir: Path | None = None) -> list[Path]:
    """Symlink CheatStudio executables into a user PATH directory (default: ~/.local/bin)."""
    home = resolve_home()
    if target_dir is None:
        target_dir = home / ".local" / "bin" if os.geteuid() != 0 else Path("/usr/local/bin")

    target_dir.mkdir(parents=True, exist_ok=True)
    created: list[Path] = []

    binaries = ["cheatstudio", "cheatstudio-engine", "cheatstudio-deploy"]
    for bin_name in binaries:
        src = source_bin_dir / bin_name
        dest = target_dir / bin_name
        if src.exists():
            if dest.is_symlink() or dest.exists():
                try:
                    dest.unlink()
                except OSError:
                    pass
            try:
                dest.symlink_to(src.resolve())
                created.append(dest)
                log.info("Symlinked %s -> %s", dest, src)
            except OSError as exc:
                log.warning("Could not symlink %s: %s", dest, exc)
    return created


def ensure_path_in_shell_profiles(target_bin_dir: Path) -> list[Path]:
    """Ensure target_bin_dir is included in shell profile PATH exports."""
    home = resolve_home()
    updated: list[Path] = []
    str_target = str(target_bin_dir.resolve())
    export_line = f'export PATH="{str_target}:$PATH"\n'

    # Check if target is already in active PATH
    active_paths = [Path(p).resolve() for p in os.environ.get("PATH", "").split(":") if p]
    if target_bin_dir.resolve() in active_paths:
        return updated

    for rc in [home / ".bashrc", home / ".zshrc", home / ".profile"]:
        if rc.exists():
            try:
                content = rc.read_text(encoding="utf-8")
                if str_target not in content:
                    rc.write_text(
                        content + f"\n# Added by CheatStudio\n{export_line}", encoding="utf-8"
                    )
                    updated.append(rc)
                    log.info("Added %s to PATH in %s", str_target, rc)
            except OSError as exc:
                log.warning("Could not update %s: %s", rc, exc)
    return updated


def verify_deployment(cheatstudio_bin: Path, engine_bin: Path) -> dict[str, Any]:
    """Check the health of the deployment."""
    results: dict[str, Any] = {
        "cheatstudio_bin": str(cheatstudio_bin),
        "cheatstudio_exists": cheatstudio_bin.is_file() and os.access(cheatstudio_bin, os.X_OK),
        "engine_bin": str(engine_bin),
        "engine_exists": engine_bin.is_file() and os.access(engine_bin, os.X_OK),
        "in_system_path": bool(shutil.which("cheatstudio")),
        "polkit_policy_installed": POLKIT_POLICY_DEST.exists(),
        "pkexec_available": bool(shutil.which("pkexec")),
        "gdb_available": bool(shutil.which("gdb")),
    }
    return results


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    parser = argparse.ArgumentParser(description="CheatStudio Deployment Utility")
    parser.add_argument("--check", action="store_true", help="Verify current deployment")
    parser.add_argument("--polkit", action="store_true", help="Install Polkit policy")
    parser.add_argument("--clients", action="store_true", help="Configure MCP client files")
    parser.add_argument(
        "--symlinks", action="store_true", help="Create symlinks in PATH (~/.local/bin)"
    )
    parser.add_argument(
        "--bin-dir", type=Path, default=None, help="Directory containing CheatStudio binaries"
    )
    args = parser.parse_args()

    # Discover binaries
    bin_dir = args.bin_dir or Path(sys.prefix) / "bin"
    cheatstudio_bin = bin_dir / "cheatstudio"
    engine_bin = bin_dir / "cheatstudio-engine"

    if not cheatstudio_bin.exists():
        which = shutil.which("cheatstudio")
        if which:
            cheatstudio_bin = Path(which)
    if not engine_bin.exists():
        which = shutil.which("cheatstudio-engine")
        if which:
            engine_bin = Path(which)

    print(f"CheatStudio v{__version__} Deployment Manager")
    print(f"Frontend binary: {cheatstudio_bin} (exists: {cheatstudio_bin.exists()})")
    print(f"Engine binary:   {engine_bin} (exists: {engine_bin.exists()})")

    run_all = not (args.check or args.polkit or args.clients or args.symlinks)

    # 1. Symlinks in PATH
    if args.symlinks or run_all:
        print("\nInstalling binaries into PATH (~/.local/bin)...")
        symlinks = install_bin_symlinks(bin_dir)
        for s in symlinks:
            print(f"  [OK] Symlinked: {s}")
        target_dir = resolve_home() / ".local" / "bin"
        profiles = ensure_path_in_shell_profiles(target_dir)
        for p in profiles:
            print(f"  [OK] Added to PATH in: {p}")

    # 2. Polkit Policy
    if args.polkit or run_all:
        print("\nInstalling Polkit Policy...")
        if install_polkit_policy(engine_bin):
            print(f"  [OK] Policy installed to {POLKIT_POLICY_DEST}")
        else:
            print(f"  [WARN] Could not install policy directly to {POLKIT_POLICY_DEST}")

    # 3. MCP Clients
    if args.clients or run_all:
        print("\nConfiguring MCP Clients (Antigravity, Claude, Cursor, Zed)...")
        # Use symlinked binary if available
        effective_bin = resolve_home() / ".local" / "bin" / "cheatstudio"
        if not effective_bin.exists():
            effective_bin = cheatstudio_bin
        updated = setup_mcp_clients(effective_bin)
        if updated:
            for p in updated:
                print(f"  [OK] Updated client config: {p}")
        else:
            print("  No existing MCP client directories found.")

    # 4. Check Status
    if args.check or run_all:
        status = verify_deployment(cheatstudio_bin, engine_bin)
        print("\nDeployment Status:")
        for k, v in status.items():
            print(f"  {k}: {v}")


if __name__ == "__main__":
    main()
