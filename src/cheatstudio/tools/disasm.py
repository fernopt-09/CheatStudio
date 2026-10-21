"""Disassembly, keystone assembly and instruction search.

Disassembly reads raw bytes straight from ``/proc/<pid>/mem`` (works on
RUNNING targets; a linear sweep may decode garbage when the target mutates
code mid-read — patching tools exist for exactly that) and decodes with the
libpince-provided Capstone instances (``utils.cs_64`` / ``utils.cs_32``,
selected by ``debugcore.effective_arch``). Assembly goes through
``utils.assemble`` (Keystone) — pure computation, no target needed, but an
attached target supplies the real base address for RIP-relative encodings.
"""

from __future__ import annotations

import logging
import re

from cheatstudio.errors import CheatStudioError, require_attached, safe_tool
from cheatstudio.session import ENGINE_LOCK, SESSION
from cheatstudio.state import STATE
from cheatstudio.utils.addrparse import resolve_address

log = logging.getLogger(__name__)

_MAX_INSTRUCTION_COUNT = 256
_MAX_INSN_LENGTH = 15  # x86_64 architecture maximum
_MAX_SEARCH_RESULTS = 500
_MAX_SEARCH_BYTES = 32 * 1024 * 1024  # linear-sweep budget per call


def register(mcp) -> None:
    @mcp.tool
    def disassemble(addr_or_expr: str, count: int = 16) -> dict:
        """Disassemble up to `count` instructions at a code address/symbol.

        Works on running and stopped targets. An instruction stream ending in
        garbage usually means the read ran off a region edge — shorten count.
        """
        with ENGINE_LOCK:
            return _disassemble(SESSION.get_pince(), addr_or_expr=addr_or_expr, count=count)

    @mcp.tool
    def assemble(instructions: str, addr: str = "0x0") -> dict:
        """Assemble instructions (';' or newline separated) via keystone.

        addr is the intended load address (default 0x0) — it matters for
        RIP-relative encodings. Needs an attached target: keystone and the
        architecture both come from the libpince runtime.
        """
        with ENGINE_LOCK:
            return _assemble(SESSION.get_pince(), instructions=instructions, addr=addr)

    @mcp.tool
    def search_instructions(pattern: str, max_results: int = 50, module: str | None = None) -> dict:
        """Linear-sweep executable regions for instructions matching a regex.

        Matches against "mnemonic operands" (e.g. 'call.*counter', '^ret',
        'mov e?ax'). Optionally restrict to modules whose path contains
        `module`. The sweep budget is capped (32 MB) — narrow with `module`
        on big targets.
        """
        with ENGINE_LOCK:
            return _search_instructions(
                SESSION.get_pince(), pattern=pattern, max_results=max_results, module=module
            )


def _cs_for_arch(pince):
    arch = getattr(pince.debugcore, "effective_arch", None)
    arch_32 = getattr(pince.typedefs, "INFERIOR_ARCH", None)
    if arch is not None and arch_32 is not None and arch == arch_32.ARCH_32:
        return pince.utils.cs_32
    return pince.utils.cs_64


def _arch_member(pince):
    arch = getattr(pince.debugcore, "effective_arch", None)
    arch_32 = getattr(pince.typedefs, "INFERIOR_ARCH", None)
    is_32 = arch is not None and arch_32 is not None and arch == arch_32.ARCH_32
    return arch_32.ARCH_32 if is_32 else arch_32.ARCH_64


def _read_code_bytes(pince, address: int, length: int) -> bytes:
    try:
        with open(f"/proc/{pince.debugcore.currentpid}/mem", "rb", buffering=0) as handle:
            handle.seek(address)
            data = handle.read(length)
    except OSError as exc:
        raise CheatStudioError(
            f"cannot read code bytes at {hex(address)}: {exc}",
            "check the region with get_region_info(addr)",
        ) from exc
    if not data:
        raise CheatStudioError(
            f"no readable code bytes at {hex(address)}",
            "check the region with get_region_info(addr)",
        )
    return data


@safe_tool
def _disassemble(pince, addr_or_expr, count=16) -> dict:
    snapshot = STATE.snapshot(pince.debugcore)
    require_attached(snapshot)
    if not isinstance(count, int) or isinstance(count, bool):
        raise CheatStudioError(f"count must be an integer, got {count!r}")
    if not 1 <= count <= _MAX_INSTRUCTION_COUNT:
        raise CheatStudioError(f"count must be within 1..{_MAX_INSTRUCTION_COUNT}, got {count}")

    resolved = resolve_address(addr_or_expr, pince)
    code = _read_code_bytes(pince, resolved.address, count * _MAX_INSN_LENGTH)
    instructions = []
    for insn in _cs_for_arch(pince).disasm(code, resolved.address, count):
        instructions.append(
            {
                "address": hex(insn.address),
                "bytes": insn.bytes.hex(" "),
                "mnemonic": insn.mnemonic,
                "op_str": insn.op_str,
                "instruction": f"{insn.mnemonic} {insn.op_str}".strip(),
                "size": insn.size,
            }
        )
    if not instructions:
        raise CheatStudioError(
            f"capstone could not decode any instruction at {hex(resolved.address)}",
            "the address may point at data, not code; verify with "
            "find_what_accesses or resolve_expression first",
        )
    return {
        "success": True,
        "address": hex(resolved.address),
        "symbol": resolved.symbol,
        "requested": count,
        "count": len(instructions),
        "instructions": instructions,
    }


@safe_tool
def _assemble(pince, instructions, addr="0x0") -> dict:
    if pince is None:  # keystone lives inside libpince — no session, no assembler
        raise CheatStudioError(
            "assembling requires an attached target (the libpince runtime)",
            "attach first; keystone and the inferior architecture come from it",
        )
    text = str(instructions).strip()
    if not text:
        raise CheatStudioError(
            "instructions is empty", "example: assemble('nop; nop') or a single 'mov eax, 1'"
        )
    text = text.replace("\n", "; ")  # keystone accepts ';' separators
    address = resolve_address(addr, pince).address
    arch = _arch_member(pince)
    try:
        result = pince.utils.assemble(text, address, arch)
    except Exception as exc:  # noqa: BLE001 — keystone raises KsError
        result = None
        log.debug("keystone rejected %r: %s", text, exc)
    if result is None:
        raise CheatStudioError(
            f"keystone failed to assemble {text!r}",
            "check the syntax (intel dialect); one bad instruction rejects the whole batch",
        )
    byte_list, instruction_count = result
    data = bytes(byte_list)
    return {
        "success": True,
        "hex": data.hex(" "),
        "length": len(data),
        "instruction_count": instruction_count,
        "address": hex(address),
    }


@safe_tool
def _search_instructions(pince, pattern, max_results=50, module=None) -> dict:
    snapshot = STATE.snapshot(pince.debugcore)
    require_attached(snapshot)
    if not isinstance(max_results, int) or isinstance(max_results, bool):
        raise CheatStudioError(f"max_results must be an integer, got {max_results!r}")
    if not 1 <= max_results <= _MAX_SEARCH_RESULTS:
        raise CheatStudioError(
            f"max_results must be within 1..{_MAX_SEARCH_RESULTS}, got {max_results!r}"
        )
    try:
        matcher = re.compile(str(pattern))
    except re.error as exc:
        raise CheatStudioError(
            f"invalid pattern {pattern!r}: {exc}", "use a plain substring or a valid regex"
        ) from exc
    needle = str(module).lower() if module else None

    matches: list[dict] = []
    scanned: list[dict] = []
    budget = _MAX_SEARCH_BYTES
    truncated = False
    for region in pince.utils.get_regions(pince.debugcore.currentpid):
        start, end, perms, _offset, _dev, _inode, path = region
        if "x" not in str(perms):
            continue
        if needle is not None and needle not in str(path).lower():
            continue
        region_start, region_end = int(start, 16), int(end, 16)
        size = min(region_end - region_start, budget)
        if size <= 0:
            truncated = True
            break
        scanned.append({"start": hex(region_start), "path": str(path) or "anonymous"})
        code = _read_code_bytes(pince, region_start, size)
        budget -= size
        for address, _size, mnemonic, op_str in _cs_for_arch(pince).disasm_lite(code, region_start):
            text = f"{mnemonic} {op_str}".strip()
            if matcher.search(text):
                matches.append(
                    {
                        "address": hex(address),
                        "mnemonic": mnemonic,
                        "op_str": op_str,
                        "instruction": text,
                    }
                )
                if len(matches) >= max_results:
                    break
        if len(matches) >= max_results or budget <= 0:
            truncated = truncated or budget <= 0
            break
    return {
        "success": True,
        "pattern": str(pattern),
        "count": len(matches),
        "truncated": truncated,
        "scanned_regions": scanned,
        "matches": matches,
    }
