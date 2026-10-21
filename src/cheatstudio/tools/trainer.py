"""The bake_trainer tool: freeze table -> standalone C binary.

Baking deliberately does NOT require libpince: an offline table whose
addresses are module+offset expressions converts without a session. When a
target IS attached, absolute addresses additionally get mapped onto their
owning module via /proc/<pid>/maps, so entries resolved from gdb expressions
("&counter") still bake portably.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path

from cheatstudio.errors import CheatStudioError, safe_tool
from cheatstudio.freeze import FREEZE_MANAGER
from cheatstudio.session import ENGINE_LOCK, SESSION
from cheatstudio.settings import fix_ownership
from cheatstudio.state import STATE, TargetState
from cheatstudio.trainer import bake_trainer as bake

log = logging.getLogger(__name__)


def register(mcp) -> None:
    @mcp.tool
    def bake_trainer(output_path: str, process_name: str | None = None) -> dict:
        """Bake the current table into a standalone trainer binary (pure C, no Python).

        Entries become hotkeys 1..9 in an interactive TUI (also --check /
        --hold N modes for scripting). Addresses are baked as module+offset
        when possible, so the binary survives ASLR; non-bakeable entries are
        skipped with warnings. Needs gcc. The source is kept at
        <output_path>.c.
        """
        with ENGINE_LOCK:
            return _bake_trainer(SESSION.pince, output_path=output_path, process_name=process_name)


def _region_resolver(pince, pid: int):
    """Map an absolute address to (module_basename, offset from module base).

    The module base is derived from the FIRST region of each file (lowest
    start), mirroring PINCE's list_modules. Using start-offset of whichever
    region contains the address is WRONG: segments where p_vaddr - p_offset
    != 0 (typical RW data segments) would shift the base by a page.
    """
    modules: dict[str, tuple[int, int, int]] = {}  # path -> (min_start, max_end, base)
    for region in pince.utils.get_regions(pid):
        start, end, _perms, offset, _dev, _inode, path = region
        if not path:
            continue
        try:
            start_i, end_i, offset_i = int(start, 16), int(end, 16), int(offset, 16)
        except ValueError:
            continue
        if path in modules:
            seen_start, seen_end, base = modules[path]
            modules[path] = (min(seen_start, start_i), max(seen_end, end_i), base)
        else:
            modules[path] = (start_i, end_i, start_i - offset_i)
    entries = [
        (start, end, os.path.basename(path), base) for path, (start, end, base) in modules.items()
    ]

    def resolve(address: int):
        for start, end, name, base in entries:
            if start <= address < end:
                return name, address - base
        return None

    return resolve


@safe_tool
def _bake_trainer(pince, output_path: str, process_name) -> dict:
    entries = FREEZE_MANAGER.entries()
    if not entries:
        raise CheatStudioError(
            "the table is empty — there is nothing to bake",
            "add entries with freeze_add or table_load first",
        )

    if process_name is None or not str(process_name).strip():
        process_name = ""
        if pince is not None:
            snapshot_state = STATE.snapshot(pince.debugcore)
            if snapshot_state.state is not TargetState.NO_TARGET:
                try:
                    process_name = pince.utils.get_process_name(snapshot_state.pid) or ""
                except Exception:  # noqa: BLE001 — fall through to the explicit error
                    process_name = ""
        if not process_name:
            raise CheatStudioError(
                "no target attached and no process_name given",
                "attach a target or pass process_name (the trainer finds the "
                "process by name at every launch)",
            )
    process_name = str(process_name).strip()

    resolver = None
    if pince is not None:
        snapshot_state = STATE.snapshot(pince.debugcore)
        if snapshot_state.state is not TargetState.NO_TARGET:
            resolver = _region_resolver(pince, snapshot_state.pid)

    result = bake(entries, str(output_path), process_name, module_for_address=resolver)
    settings = SESSION.settings
    if settings.is_root and settings.sudo_user:
        fix_ownership(Path(result["output_path"]), settings.sudo_user)
        fix_ownership(Path(result["source_path"]), settings.sudo_user)
    return {
        "success": True,
        "process_name": process_name,
        **result,
        "message": (
            "run the binary as-is for the TUI (keys 1..9 toggle, q quits), or use "
            "--check / --hold N for non-interactive use; needs the same ptrace "
            "privileges as the server (sudo for foreign processes)"
        ),
    }
