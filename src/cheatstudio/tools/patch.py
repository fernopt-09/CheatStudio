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
import struct

from cheatstudio.errors import CheatStudioError, require_attached, safe_tool
from cheatstudio.session import ENGINE_LOCK, SESSION
from cheatstudio.state import STATE
from cheatstudio.tools.disasm import _arch_member, _cs_for_arch
from cheatstudio.utils.addrparse import resolve_address

log = logging.getLogger(__name__)

_MAX_PATCH_BYTES = 256
_AOB_TOKEN_RE = r"^(?:[0-9a-fA-F]{2})$"
_HOOK_CAVE_SIZE = 4096
_hook_counter = 0
_HOOK_REGISTRY: dict[str, dict] = {}


def _clear_hooks() -> None:
    _HOOK_REGISTRY.clear()


STATE.add_reset_hook(_clear_hooks)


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

    @mcp.tool
    def install_hook(
        addr: str,
        instructions: str,
        keep_original: bool = True,
        name: str | None = None,
    ) -> dict:
        """Install an Auto-Assembler style trampoline code-cave hook at `addr`.

        1. Disassembles at `addr` to compute whole-instruction stolen bytes (>= 5 or 14 bytes).
        2. Allocates an executable code cave (`allocate_cave`).
        3. Assembles `instructions` via Keystone, appends the stolen original instructions
           (when `keep_original=True`), and appends a jump back to `addr + stolen_size`.
        4. Writes the jump + NOP padding at `addr`
           (journaled for `remove_hook` / `restore_instruction`).
        """
        with ENGINE_LOCK:
            return _install_hook(
                SESSION.get_pince(),
                addr=addr,
                instructions=instructions,
                keep_original=keep_original,
                name=name,
            )

    @mcp.tool
    def remove_hook(name_or_addr: str) -> dict:
        """Remove an installed code-cave hook by name or target address, restoring original code."""
        with ENGINE_LOCK:
            return _remove_hook(SESSION.get_pince(), name_or_addr=name_or_addr)

    @mcp.tool
    def list_hooks() -> dict:
        """List all active code-cave trampoline hooks."""
        with ENGINE_LOCK:
            return _list_hooks(SESSION.get_pince())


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
        raise CheatStudioError(f"aob must contain 1..{_MAX_PATCH_BYTES} space-separated hex bytes")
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


def _encode_jump(src_addr: int, dst_addr: int) -> bytes:
    """Encode an unconditional jump from src_addr to dst_addr (5-byte rel32 or 14-byte abs64)."""
    rel = dst_addr - (src_addr + 5)
    if -0x8000_0000 <= rel <= 0x7FFF_FFFF:
        return b"\xe9" + struct.pack("<i", rel)
    # 64-bit absolute indirect jump: FF 25 00 00 00 00 <uint64 dst_addr>
    return b"\xff\x25\x00\x00\x00\x00" + struct.pack("<Q", dst_addr)


@safe_tool
def _install_hook(
    pince,
    addr: str,
    instructions: str,
    keep_original: bool = True,
    name: str | None = None,
) -> dict:
    global _hook_counter
    snapshot = STATE.snapshot(pince.debugcore)
    require_attached(snapshot)

    resolved = resolve_address(addr, pince)
    target_addr = resolved.address
    if any(h["target_address_int"] == target_addr for h in _HOOK_REGISTRY.values()):
        raise CheatStudioError(
            f"a hook is already installed at {hex(target_addr)}",
            "call remove_hook first before installing a new hook at the same address",
        )

    text = str(instructions).strip().replace("\n", "; ")
    if not text:
        raise CheatStudioError("instructions is empty", "pass assembly instructions to inject")

    _hook_counter += 1
    hook_name = name.strip() if isinstance(name, str) and name.strip() else f"hook_{_hook_counter}"
    if hook_name in _HOOK_REGISTRY:
        raise CheatStudioError(
            f"hook name '{hook_name}' is already in use",
            "choose a unique name or remove the existing hook first",
        )

    try:
        cave_addr = pince.debugcore.allocate_cave(_HOOK_CAVE_SIZE, hook_name, near=target_addr)
    except TypeError:
        cave_addr = pince.debugcore.allocate_cave(_HOOK_CAVE_SIZE, hook_name)
    if not cave_addr:
        raise CheatStudioError(
            "failed to allocate executable code cave for hook",
            "check target memory or free unused caves",
        )

    try:
        jmp_to_cave = _encode_jump(target_addr, cave_addr)
        min_bytes = len(jmp_to_cave)

        code_window = _read_bytes(pince, target_addr, 64) or b""
        stolen_size = 0
        for insn in _cs_for_arch(pince).disasm(code_window, target_addr, 16):
            stolen_size += insn.size
            if stolen_size >= min_bytes:
                break
        if stolen_size < min_bytes:
            raise CheatStudioError(
                f"could not decode at least {min_bytes} bytes of instructions "
                f"at {hex(target_addr)}",
                "verify that the target address points to valid code",
            )

        stolen_bytes = code_window[:stolen_size]
        arch = _arch_member(pince)
        try:
            assembled = pince.utils.assemble(text, cave_addr, arch)
        except Exception as exc:  # noqa: BLE001
            assembled = None
            log.debug("keystone failed in install_hook: %s", exc)
        if not assembled:
            raise CheatStudioError(
                f"keystone failed to assemble {text!r}",
                "check instruction syntax (Intel dialect)",
            )

        payload_bytes = bytes(assembled[0])
        if keep_original:
            payload_bytes += stolen_bytes
        return_addr = target_addr + stolen_size
        jmp_back = _encode_jump(cave_addr + len(payload_bytes), return_addr)
        cave_payload = payload_bytes + jmp_back

        # Write trampoline into cave
        pince.debugcore.modify_instruction(cave_addr, cave_payload.hex(" "))
        # Write jump + NOP padding at target_addr
        nops = b"\x90" * (stolen_size - len(jmp_to_cave))
        patch_payload = jmp_to_cave + nops
        pince.debugcore.modify_instruction(target_addr, patch_payload.hex(" "))

        written = _read_bytes(pince, target_addr, stolen_size)
        if written is None or written != patch_payload:
            raise CheatStudioError(
                f"hook patch at {hex(target_addr)} did not stick",
                "inspect the target region with get_region_info",
            )
    except Exception:
        try:
            pince.debugcore.free_cave(hook_name)
        except Exception:  # noqa: BLE001
            pass
        raise

    record = {
        "name": hook_name,
        "target_address": hex(target_addr),
        "target_address_int": target_addr,
        "cave_address": hex(cave_addr),
        "cave_address_int": cave_addr,
        "stolen_size": stolen_size,
        "nops_padded": stolen_size - len(jmp_to_cave),
        "original_aob": stolen_bytes.hex(" "),
        "instructions": text,
        "keep_original": bool(keep_original),
    }
    _HOOK_REGISTRY[hook_name] = record
    return {
        "success": True,
        **{k: v for k, v in record.items() if not k.endswith("_int")},
        "message": f"hook '{hook_name}' active; call remove_hook('{hook_name}') to restore",
    }


@safe_tool
def _remove_hook(pince, name_or_addr: str) -> dict:
    snapshot = STATE.snapshot(pince.debugcore)
    require_attached(snapshot)
    key = str(name_or_addr).strip()
    record = _HOOK_REGISTRY.get(key)
    if record is None:
        try:
            addr_val = resolve_address(key, pince).address
            for cand in _HOOK_REGISTRY.values():
                if cand["target_address_int"] == addr_val:
                    record = cand
                    break
        except CheatStudioError:
            pass
    if record is None:
        raise CheatStudioError(
            f"no installed hook matching '{key}'",
            "call list_hooks to see active hooks",
        )

    hook_name = record["name"]
    target_addr = record["target_address_int"]
    pince.debugcore.restore_instruction(target_addr)
    try:
        pince.debugcore.free_cave(hook_name)
    except Exception:  # noqa: BLE001
        pass
    _HOOK_REGISTRY.pop(hook_name, None)
    return {
        "success": True,
        "removed": hook_name,
        "target_address": hex(target_addr),
        "restored_aob": record["original_aob"],
    }


@safe_tool
def _list_hooks(pince) -> dict:
    snapshot = STATE.snapshot(pince.debugcore)
    require_attached(snapshot)
    hooks = [
        {k: v for k, v in rec.items() if not k.endswith("_int")}
        for rec in _HOOK_REGISTRY.values()
    ]
    return {"success": True, "count": len(hooks), "hooks": hooks}
