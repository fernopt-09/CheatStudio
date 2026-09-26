"""Smart address parsing for the memory tools.

An address accepted by the tools comes in one of three flavors:

1. Numeric (hex or decimal): ``"0x7ffff7dd1000"``, ``0x1234``, ``123456`` —
   parsed with ``int(text, 0)``, no gdb involved.
2. ``module+offset``: ``"libc.so.6+0x1234"``, ``"a.out+0x40"`` — resolved via
   ``utils.get_module_dict`` (a plain ``/proc/<pid>/maps`` read, no gdb), so
   it works on a RUNNING target.
3. GDB expression: ``"main"``, ``"$rip+8"``, ``"&my_var"`` — evaluated via
   ``debugcore.examine_expression``, wrapped in
   ``debugcore.execute_func_temporary_interruption`` so a RUNNING target is
   paused for the evaluation and resumed right after (the wrapper is a no-op
   for a stopped target).

Resolution order: numeric → module+offset (only when the module actually
matches the target's module map) → gdb expression.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass

from cheatstudio.errors import CheatStudioError

_MODULE_OFFSET_RE = re.compile(r"^(?P<module>[^+]+)\+(?P<offset>0[xX][0-9a-fA-F]+|\d+)$")


@dataclass(frozen=True)
class ResolvedAddress:
    address: int
    symbol: str | None  # symbol name from gdb, or the module+offset text
    evaluated: str | None  # raw gdb evaluation, when one happened


def parse_numeric(text: str) -> int | None:
    """Parse a non-negative int with ``int(text, 0)`` semantics; None if not numeric."""
    try:
        value = int(text, 0)
    except ValueError:
        return None
    return value if value >= 0 else None


def resolve_address(addr: str | int, pince) -> ResolvedAddress:
    """Resolve any supported address flavor against the current target.

    Must be called with ``ENGINE_LOCK`` held (may drive gdb through a
    temporary interruption).
    """
    if isinstance(addr, bool):
        raise CheatStudioError(
            "address must be a hex/decimal number, module+offset or gdb expression"
        )
    if isinstance(addr, int):
        if addr < 0:
            raise CheatStudioError(f"address must be non-negative, got {addr}")
        return ResolvedAddress(addr, None, None)

    text = str(addr).strip()
    if not text:
        raise CheatStudioError(
            "address is empty",
            "pass a hex address (0x...), module+offset (libc.so.6+0x1234) "
            "or a gdb expression (main, $rip+8)",
        )

    numeric = parse_numeric(text)
    if numeric is not None:
        return ResolvedAddress(numeric, None, None)

    module_offset = _MODULE_OFFSET_RE.match(text)
    if module_offset:
        resolved = _resolve_module_offset(module_offset["module"], module_offset["offset"], pince)
        if resolved is not None:
            return resolved
        # Unknown module: fall through to gdb — the expression may still be
        # meaningful there (e.g. "$rip+8" also matches the module+offset shape).

    return _resolve_gdb_expression(text, pince)


def _resolve_module_offset(module: str, offset_text: str, pince) -> ResolvedAddress | None:
    """Resolve ``module+offset`` from /proc/<pid>/maps; None if no module matches."""
    base = _match_module_base(pince.utils.get_module_dict(pince.debugcore.currentpid), module)
    if base is None:
        return None
    offset = parse_numeric(offset_text) or 0
    address = base + offset
    return ResolvedAddress(address, f"{module}+{offset_text}", hex(address))


def _match_module_base(module_dict: dict[str, str], name: str) -> int | None:
    """Find a module base by exact key, exact basename, or versioned-soname prefix.

    The prefix rule only accepts a dot right after the prefix ("libc.so" matches
    "libc.so.6", but "lib" does not match "libc.so.6").
    """
    if name in module_dict:
        return int(module_dict[name], 0)
    for key, base_hex in module_dict.items():
        if os.path.basename(key) == name:
            return int(base_hex, 0)
    for key, base_hex in module_dict.items():
        basename = os.path.basename(key)
        if basename.startswith(name) and basename[len(name) : len(name) + 1] == ".":
            return int(base_hex, 0)
    return None


def _resolve_gdb_expression(text: str, pince) -> ResolvedAddress:
    """Evaluate a gdb expression, temporarily interrupting a RUNNING target."""
    debugcore = pince.debugcore
    # execute_func_temporary_interruption pauses a RUNNING inferior for the
    # call and resumes it afterwards; it is a plain call for a STOPPED one.
    # NOT thread-safe by itself — callers hold ENGINE_LOCK.
    result = debugcore.execute_func_temporary_interruption(debugcore.examine_expression, text)
    raw_address, symbol = getattr(result, "address", None), getattr(result, "symbol", None)
    evaluated = getattr(result, "all", None)
    if raw_address is None:
        raise CheatStudioError(
            f"could not resolve '{text}' as a gdb expression",
            "use a hex address (0x...), module+offset (libc.so.6+0x1234), or a valid "
            "symbol/expression; resolve_expression returns the details on success",
        )
    address = int(raw_address, 0) if isinstance(raw_address, str) else int(raw_address)
    return ResolvedAddress(address, symbol, evaluated if evaluated is not None else hex(address))
