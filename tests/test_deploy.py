"""Unit tests for CheatStudio deploy module."""

import json

from cheatstudio.deploy import (
    generate_polkit_policy,
    update_json_mcp_config,
    verify_deployment,
)


def test_generate_polkit_policy(tmp_path):
    bin_path = tmp_path / "bin" / "cheatstudio-engine"
    xml = generate_polkit_policy(bin_path)

    assert "<policyconfig>" in xml
    assert 'action id="org.cheatstudio.engine.run"' in xml
    assert str(bin_path.resolve()) in xml
    assert '<annotate key="org.freedesktop.policykit.exec.allow_gui">true</annotate>' in xml


def test_update_json_mcp_config(tmp_path):
    cfg_file = tmp_path / "mcp.json"

    # 1. New file
    bin_path = tmp_path / "bin" / "cheatstudio"
    assert update_json_mcp_config(cfg_file, bin_path) is True

    data = json.loads(cfg_file.read_text(encoding="utf-8"))
    assert "mcpServers" in data
    assert data["mcpServers"]["cheatstudio"]["command"] == str(bin_path.resolve())

    # 2. Existing file with other servers preserved
    data["mcpServers"]["other_server"] = {"command": "echo", "args": ["hello"]}
    cfg_file.write_text(json.dumps(data), encoding="utf-8")

    new_bin = tmp_path / "other" / "cheatstudio"
    assert update_json_mcp_config(cfg_file, new_bin) is True

    updated_data = json.loads(cfg_file.read_text(encoding="utf-8"))
    assert updated_data["mcpServers"]["other_server"]["args"] == ["hello"]
    assert updated_data["mcpServers"]["cheatstudio"]["command"] == str(new_bin.resolve())


def test_update_opencode_v2_mcp_config(tmp_path):
    opencode_dir = tmp_path / "opencode"
    opencode_dir.mkdir()
    cfg_file = opencode_dir / "opencode.json"
    cfg_file.write_text(
        json.dumps(
            {
                "$schema": "https://opencode.ai/config.json",
                "mcp": {"servers": {"other": {"type": "remote", "url": "https://example.com"}}},
            }
        ),
        encoding="utf-8",
    )
    bin_path = tmp_path / "bin" / "cheatstudio"
    assert update_json_mcp_config(cfg_file, bin_path) is True

    updated = json.loads(cfg_file.read_text(encoding="utf-8"))
    assert "mcpServers" not in updated
    assert updated["mcp"]["servers"]["other"]["url"] == "https://example.com"
    assert updated["mcp"]["servers"]["cheatstudio"] == {
        "type": "local",
        "command": [str(bin_path.resolve())],
        "disabled": True,
    }



def test_verify_deployment(tmp_path):
    fake_front = tmp_path / "cheatstudio"
    fake_engine = tmp_path / "cheatstudio-engine"

    status = verify_deployment(fake_front, fake_engine)
    assert status["cheatstudio_exists"] is False
    assert status["engine_exists"] is False
    assert "pkexec_available" in status


def test_install_bin_symlinks(tmp_path):
    from cheatstudio.deploy import install_bin_symlinks

    src_dir = tmp_path / "src"
    src_dir.mkdir()
    (src_dir / "cheatstudio").write_text("#!/bin/sh\n")
    (src_dir / "cheatstudio-engine").write_text("#!/bin/sh\n")

    dest_dir = tmp_path / "bin"
    symlinks = install_bin_symlinks(src_dir, target_dir=dest_dir)

    assert len(symlinks) == 2
    assert (dest_dir / "cheatstudio").is_symlink()
    assert (dest_dir / "cheatstudio-engine").is_symlink()
