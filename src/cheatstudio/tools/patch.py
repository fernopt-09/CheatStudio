"""Instruction patching with an undo journal.

The journal itself is libpince's own (``debugcore.modified_instructions_dict``
keyed per process identity): ``nop_instruction`` / ``modify_instruction`` /
``restore_instruction`` record the original opcodes, so cheatstudio patches
and a PINCE GUI attached to the same session stay consistent. On top of that
every write here is read-back-verified (libpince's write path can silently
swallow failures — the same lesson that gave write_memory its verification).

Patching only needs an attached target: writes go through /proc/<pid>/mem.
Patching a RUNNING target is inherently racy (threads may be mid-instruction)
— pause first when it matters.
"""

from __future__ import annotations

import logging

from cheatstudio.errors import CheatStudioError, require_attached, safe_tool
from cheatstudio.session import ENGINE_LOCK, SESSION
from cheatstudio.state import STATE
from cheatstudio.tools.disasm import _cs_for_arch
from cheatstudio.utils.addrparse import resolve_address

log = logging.getLogger(__name__)

_MAX_PATCH_BYTES = 256
_AOB_TOKEN_RE = r"^(?:[0-9a-fA-F]{2})$"


def register(mcp) -> None:
    @mcp.tool
    def nop_instruction(addr: str, count: int | None = None) -> dict:
        """Overwrite the instruction at addr with NOPs (or `count` NOP bytes).

        Without count, the exact instruction size is decoded via capstone so
        boundaries stay intact. The original opcodes land in the undo journal
        (restore_instruction). The write is read-back-verified.
        """
        with ENGINE_LOCK:
            return _nop_instruction(SESSION.get_pince(), addr=addr, count=count)

    @mcp.tool
    def patch_instruction(addr: str, aob: str) -> dict:
        """Replace bytes at addr with a hex string ("90 90 48 31 c0").

        Journaled and verified like nop_instruction; typically used to write
        keystone-assembled bytes over an instruction.
        """
        with ENGINE_LOCK:
            return _patch_instruction(SESSION.get_pince(), addr=addr, aob=aob)

    @mcp.tool
    def restore_instruction(addr: str) -> dict:
        """Restore the original bytes at addr from the undo journal."""
        with ENGINE_LOCK:
            return _restore_instruction(SESSION.get_pince(), addr=addr)

    @mcp.tool
    def list_patches() -> dict:
        """List every journaled patch: address, original bytes, current bytes."""
        with ENGINE_LOCK:
            return _list_patches(SESSION.get_pince())


def _read_bytes(pince, address: int, length: int) -> bytes | None:
    try:
        with open(f"/proc/{pince.debugcore.currentpid}/mem", "rb", buffering=0) as handle:
            handle.seek(address)
            data = handle.read(length)
    except OSError as exc:
        log.debug("read-back at %s failed: %s", hex(address), exc)
        return None
    return data if len(data) == length else None


def _validated_aob(aob: str) -> bytes:
    tokens = str(aob).split()
    if not tokens or len(tokens) > _MAX_PATCH_BYTES:
        raise CheatStudioError(
            f"aob must contain 1..{_MAX_PATCH_BYTES} space-separated hex bytes"
        )
    for token in tokens:
        if len(token) != 2 or not all(char in "0123456789abcdefABCDEF" for char in token):
            raise CheatStudioError(
                f"invalid aob token '{token}'", "each token is exactly two hex digits (90 90 48)"
            )
    return bytes.fromhex("".join(tokens))


def _journal_entry(pince, address: int) -> str | None:
    return pince.debugcore.get_modified_instructions().get(address)


@safe_tool
def _nop_instruction(pince, addr, count=None) -> dict:
    snapshot = STATE.snapshot(pince.debugcore)
    require_attached(snapshot)
    resolved = resolve_address(addr, pince)

    if count is None:
        code = _read_bytes(pince, resolved.address, _MAX_PATCH_BYTES) or b""
        try:
            insn = next(iter(_cs_for_arch(pince).disasm(code, resolved.address, 1)))
        except StopIteration:
            raise CheatStudioError(
                f"could not decode the instruction at {hex(resolved.address)} to measure it",
                "pass an explicit count of NOP bytes instead",
            ) from None
        length = insn.size
    else:
        if not isinstance(count, int) or isinstance(count, bool):
            raise CheatStudioError(f"count must be an integer, got {count!r}")
        if not 1 <= count <= _MAX_PATCH_BYTES:
            raise CheatStudioError(f"count must be within 1..{_MAX_PATCH_BYTES}, got {count}")
        length = count

    old_entry = _journal_entry(pince, resolved.address)
    pince.debugcore.nop_instruction(resolved.address, length)

    written = _read_bytes(pince, resolved.address, length)
    if written is None or written != b"\x90" * length:
        raise CheatStudioError(
            f"NOP write at {hex(resolved.address)} did not stick (read-back mismatch)",
            "the region may be read-only or shared; inspect with get_region_info",
        )
    return {
        "success": True,
        "address": hex(resolved.address),
        "nops": length,
        "was_already_patched": old_entry is not None,
        # the journal entry is created by the nop call itself; fetch it after
        "original_aob": _journal_entry(pince, resolved.address) or old_entry,
        "current_aob": written.hex(" "),
        "symbol": resolved.symbol,
        "message": "restore_instruction puts the original bytes back",
    }


@safe_tool
def _patch_instruction(pince, addr, aob) -> dict:
    snapshot = STATE.snapshot(pince.debugcore)
    require_attached(snapshot)
    resolved = resolve_address(addr, pince)
    data = _validated_aob(aob)

    old_entry = _journal_entry(pince, resolved.address)
    pince.debugcore.modify_instruction(resolved.address, data.hex(" "))

    written = _read_bytes(pince, resolved.address, len(data))
    if written is None or written != data:
        raise CheatStudioError(
            f"patch at {hex(resolved.address)} did not stick (read-back mismatch)",
            "the region may be read-only or shared; inspect with get_region_info",
        )
    return {
        "success": True,
        "address": hex(resolved.address),
        "length": len(data),
        "was_already_patched": old_entry is not None,
        # fetch after the write: modify_instruction creates the entry
        "original_aob": _journal_entry(pince, resolved.address) or old_entry,
        "current_aob": written.hex(" "),
        "symbol": resolved.symbol,
        "message": "restore_instruction puts the original bytes back",
    }


@safe_tool
def _restore_instruction(pince, addr) -> dict:
    snapshot = STATE.snapshot(pince.debugcore)
    require_attached(snapshot)
    resolved = resolve_address(addr, pince)

    old_entry = _journal_entry(pince, resolved.address)
    if old_entry is None:
        raise CheatStudioError(
            f"no journaled patch at {hex(resolved.address)}",
            "list_patches shows the patched addresses",
        )
    expected = bytes.fromhex(old_entry.replace(" ", ""))
    pince.debugcore.restore_instruction(resolved.address)

    restored = _read_bytes(pince, resolved.address, len(expected))
    if restored is None or restored != expected:
        raise CheatStudioError(
            f"restore at {hex(resolved.address)} did not stick (read-back mismatch)",
            "inspect the region with get_region_info",
        )
    return {
        "success": True,
        "address": hex(resolved.address),
        "restored_aob": restored.hex(" "),
        "remaining_patches": len(pince.debugcore.get_modified_instructions()),
    }


@safe_tool
def _list_patches(pince) -> dict:
    snapshot = STATE.snapshot(pince.debugcore)
    require_attached(snapshot)
    patches = []
    for address, original in sorted(pince.debugcore.get_modified_instructions().items()):
        length = len(original.split())
        current = _read_bytes(pince, address, length)
        patches.append(
            {
                "address": hex(address),
                "original_aob": original,
                "current_aob": current.hex(" ") if current is not None else None,
                "size": length,
            }
        )
    return {"success": True, "count": len(patches), "patches": patches}
