"""Memory allocation, code caves and shared-library injection.

- ``allocate_cave`` (executable, mmap'd by libpince) is for hooks/trampolines.
- ``allocate_memory`` (malloc'd heap) is for data. Both are tracked under a
  name so ``free_memory`` can release them later; cheatstudio auto-generates
  ``cs_N`` names when the caller omits one, otherwise freeing would be
  impossible (libpince's auto ids are not reported back).
- ``inject_so`` dlopen-injects a library into the target via gdb.
"""

from __future__ import annotations

import logging
import os

from cheatstudio.errors import CheatStudioError, require_attached, safe_tool
from cheatstudio.session import ENGINE_LOCK, SESSION
from cheatstudio.state import STATE

log = logging.getLogger(__name__)

_MAX_ALLOC_SIZE = 16 * 1024 * 1024  # 16 MiB per call is plenty for caves/data

_alloc_counter = 0


def register(mcp) -> None:
    @mcp.tool
    def allocate_memory(size: int, executable: bool = True, name: str | None = None) -> dict:
        """Allocate memory in the target: executable code cave (default) or heap.

        The allocation is tracked under `name` (auto-generated "cs_N" when
        omitted) so free_memory can release it. executable=True uses mmap
        (allocate_cave); False uses malloc (heap).
        """
        with ENGINE_LOCK:
            return _allocate_memory(
                SESSION.get_pince(), size=size, executable=executable, name=name
            )

    @mcp.tool
    def free_memory(name: str) -> dict:
        """Release an allocation by name (tries the cave registry, then the heap one)."""
        with ENGINE_LOCK:
            return _free_memory(SESSION.get_pince(), name=name)

    @mcp.tool
    def list_allocations() -> dict:
        """List active memory allocations and code caves in the target."""
        with ENGINE_LOCK:
            return _list_allocations(SESSION.get_pince())

    @mcp.tool
    def inject_so(path: str) -> dict:
        """Inject a shared library (.so) into the target via gdb + dlopen.

        The library must exist on the TARGET's filesystem (same machine for
        local targets; the file must be readable by the target process).
        """
        with ENGINE_LOCK:
            return _inject_so(SESSION.get_pince(), path=path)


def _next_auto_name() -> str:
    global _alloc_counter
    _alloc_counter += 1
    return f"cs_{_alloc_counter}"


@safe_tool
def _allocate_memory(pince, size, executable=True, name=None) -> dict:
    snapshot = STATE.snapshot(pince.debugcore)
    require_attached(snapshot)
    if not isinstance(size, int) or isinstance(size, bool) or not 1 <= size <= _MAX_ALLOC_SIZE:
        raise CheatStudioError(f"size must be within 1..{_MAX_ALLOC_SIZE} bytes, got {size!r}")
    alloc_name = _next_auto_name()
    if isinstance(name, str) and name.strip():
        alloc_name = name.strip()

    if executable:
        address = pince.debugcore.allocate_cave(size, alloc_name)
    else:
        address = pince.debugcore.allocate_memory(size, alloc_name)
    if not address:
        raise CheatStudioError(
            f"allocation of {size} bytes failed ({'cave' if executable else 'heap'})",
            "libpince reports 0 on failure; try a smaller size or check the "
            "target's memory pressure",
        )
    return {
        "success": True,
        "address": hex(address),
        "size": size,
        "executable": bool(executable),
        "name": alloc_name,
        "message": "keep the name — free_memory(name) releases the allocation",
    }


@safe_tool
def _free_memory(pince, name) -> dict:
    snapshot = STATE.snapshot(pince.debugcore)
    require_attached(snapshot)
    alloc_name = str(name).strip()
    if not alloc_name:
        raise CheatStudioError("name is empty", "allocate_memory reports the name to free")
    freed = "heap"
    ok = pince.debugcore.free_memory(alloc_name)
    if not ok:
        ok = pince.debugcore.free_cave(alloc_name)
        freed = "cave"
    if not ok:
        raise CheatStudioError(
            f"no allocation named '{alloc_name}'",
            "allocate_memory returns the name; names survive until freed",
        )
    return {"success": True, "name": alloc_name, "registry": freed}


@safe_tool
def _inject_so(pince, path) -> dict:
    snapshot = STATE.snapshot(pince.debugcore)
    require_attached(snapshot)
    library = str(path).strip()
    if not library:
        raise CheatStudioError("path is empty", "pass the absolute path of the .so file")
    if not os.path.isfile(library):
        raise CheatStudioError(
            f"library not found: {library}",
            "the path is resolved on the target's filesystem — pass an absolute path",
        )
    ok = pince.debugcore.inject_so(library)
    if not ok:
        raise CheatStudioError(
            f"injection of {library} failed",
            "check the gdb stderr log; the target may lack dlopen privileges "
            "(setuid targets refuse injection)",
        )
    return {
        "success": True,
        "path": library,
        "message": "library injected — its constructor ran inside the target",
    }


@safe_tool
def _list_allocations(pince) -> dict:
    snapshot = STATE.snapshot(pince.debugcore)
    require_attached(snapshot)
    allocations = []

    caves = getattr(pince.debugcore, "allocated_cave_chunks", None)
    if caves is None:
        caves = getattr(pince.debugcore, "_caves", {})
    for name, item in caves.items():
        addr = getattr(item, "address", item[0] if isinstance(item, (tuple, list)) else 0)
        size = getattr(
            item, "size", item[1] if isinstance(item, (tuple, list)) and len(item) > 1 else 0
        )
        allocations.append(
            {
                "name": name,
                "address": hex(addr),
                "size": size,
                "executable": True,
                "type": "cave",
            }
        )

    heaps = getattr(pince.debugcore, "allocated_memory_chunks", None)
    if heaps is None:
        heaps = getattr(pince.debugcore, "_allocations", {})
    for name, item in heaps.items():
        addr = getattr(item, "address", item[0] if isinstance(item, (tuple, list)) else 0)
        size = getattr(
            item, "size", item[1] if isinstance(item, (tuple, list)) and len(item) > 1 else 0
        )
        allocations.append(
            {
                "name": name,
                "address": hex(addr),
                "size": size,
                "executable": False,
                "type": "heap",
            }
        )

    return {
        "success": True,
        "count": len(allocations),
        "allocations": allocations,
    }
