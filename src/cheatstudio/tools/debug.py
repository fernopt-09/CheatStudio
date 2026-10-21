"""Debug tools: registers, stack, breakpoints/watchpoints, find-what-accesses.

Availability (docs/pince_functionality_map.md, section 5):

- ``get_registers`` / ``get_stack_trace`` need a STOPPED target — the values
  only exist while gdb holds it.
- ``add_breakpoint`` / ``add_watchpoint`` / ``find_what_accesses`` also work
  on a RUNNING target: libpince's temporary-interruption machinery pauses the
  inferior for the setup and resumes it. Note that libpince decorates
  ``add_watchpoint`` but NOT ``add_breakpoint``, so we wrap the breakpoint
  call in ``execute_func_temporary_interruption`` ourselves.
- ``list/modify/delete_breakpoint`` are pure gdb-session queries.
- ``find_what_accesses`` runs the CE-style loop: set a FIND_CODE watchpoint,
  let the target execute for ``duration`` seconds, harvest the recorded hits,
  tear the watchpoints down, and restore the target to its former state.
"""

from __future__ import annotations

import logging
import time

from cheatstudio.errors import CheatStudioError, require_attached, require_stopped, safe_tool
from cheatstudio.session import ENGINE_LOCK, SESSION
from cheatstudio.state import STATE, TargetState
from cheatstudio.utils.addrparse import resolve_address

log = logging.getLogger(__name__)

_STOP_REASON_PAUSE = 1  # mirrors tools/process.py
_MAX_DURATION = 30.0
_MIN_DURATION = 0.1
_MAX_WATCH_LENGTH = 32
_MAX_FRAMES = 50

_BREAKPOINT_TYPE_MAP = {"hardware": "HARDWARE", "software": "SOFTWARE"}
_WATCHPOINT_MODE_MAP = {
    "write": "WRITE_ONLY",
    "read": "READ_ONLY",
    "both": "BOTH",
    "access": "BOTH",
}
_MODIFY_ACTION_MAP = {"enable": "ENABLE", "disable": "DISABLE", "condition": "CONDITION"}


def register(mcp) -> None:
    @mcp.tool
    def get_registers(include_float: bool = False) -> dict:
        """Dump the CPU registers of the paused target (rax..r15, rip, rsp, rflags).

        Requires the target to be stopped (run_control('pause') or a breakpoint
        hit). include_float also returns the xmm registers (v4_float view).
        """
        with ENGINE_LOCK:
            return _get_registers(SESSION.get_pince(), include_float=include_float)

    @mcp.tool
    def get_stack_trace(max_frames: int = 20) -> dict:
        """Backtrace of the paused target: return addresses, symbols and frame locations."""
        with ENGINE_LOCK:
            return _get_stack_trace(SESSION.get_pince(), max_frames=max_frames)

    @mcp.tool
    def add_breakpoint(expr: str, type: str = "hardware") -> dict:
        """Set a breakpoint at a gdb expression/symbol (hardware preferred).

        Works on running and stopped targets (the inferior is interrupted for
        the setup). libpince falls back to a software breakpoint automatically
        when all four hardware slots are taken — the response reports the type
        gdb actually used.
        """
        with ENGINE_LOCK:
            return _add_breakpoint(SESSION.get_pince(), expr=expr, type=type)

    @mcp.tool
    def add_watchpoint(expr: str, length: int = 4, mode: str = "write") -> dict:
        """Watch a memory range for accesses (write/read/both).

        Ranges longer than 8 bytes are split into a chain of hardware slots;
        the response carries the leading id plus chained_ids. With the default
        on-hit behavior the target STOPS at the next matching access — use
        find_what_accesses for the non-blocking report instead.
        """
        with ENGINE_LOCK:
            return _add_watchpoint(SESSION.get_pince(), expr=expr, length=length, mode=mode)

    @mcp.tool
    def list_breakpoints() -> dict:
        """List every gdb breakpoint/watchpoint: id, type, address, size,
        enabled flag, condition, hit count."""
        with ENGINE_LOCK:
            return _list_breakpoints(SESSION.get_pince())

    @mcp.tool
    def modify_breakpoint(id: int | str, action: str, condition: str = "") -> dict:
        """Enable/disable a breakpoint or attach a gdb condition ("$rax>0 && $rbp<0")."""
        with ENGINE_LOCK:
            return _modify_breakpoint(
                SESSION.get_pince(), id=id, action=action, condition=condition
            )

    @mcp.tool
    def delete_breakpoint(id: int | str) -> dict:
        """Delete a breakpoint/watchpoint by gdb id; chained slots die together."""
        with ENGINE_LOCK:
            return _delete_breakpoint(SESSION.get_pince(), id=id)

    @mcp.tool
    def find_what_accesses(
        addr: str, mode: str = "write", duration: float = 3.0, length: int = 4
    ) -> dict:
        """CE's "find out what accesses this address": record hitting instructions.

        Sets a temporary FIND_CODE watchpoint, lets the target run for
        `duration` seconds, collects per-PC hit counts with registers and the
        disassembly context, then removes the watchpoints and restores the
        previous target state (running stays running, stopped stays stopped).
        The killer feature for locating game logic around a value.

        PRIMARY USE: discovering entity/player/squad base pointers and struct
        offsets. Attach this to ANY known field (currency, health, ammo, stat);
        the registers in the hits (rax, rbx, rcx, rdi, rsi...) will hold the base
        pointer of the owning object, and instruction offsets (e.g. [rbx+0x48])
        reveal the layout of the entire structure.
        """
        return _find_what_accesses(
            SESSION.get_pince(), addr=addr, mode=mode, duration=duration, length=length
        )


def _serialize_register_value(value):
    """Normalize gdb register strings; pass through anything non-numeric."""
    if isinstance(value, str):
        try:
            return hex(int(value, 0))
        except ValueError:
            return value
    return value


def _lookup_breakpoint(pince, number) -> dict | None:
    """Best-effort gdb-side facts about one breakpoint number."""
    for info in pince.debugcore.get_breakpoint_info():
        if str(info.number) == str(number):
            return {
                "address": info.address,
                "gdb_type": info.breakpoint_type,
                "enabled": info.enabled == "y",
                "size": info.size,
                "condition": info.condition,
            }
    return None


@safe_tool
def _get_registers(pince, include_float: bool = False) -> dict:
    snapshot = STATE.snapshot(pince.debugcore)
    require_stopped(snapshot)

    registers = pince.debugcore.read_registers()
    if not isinstance(registers, dict):
        raise CheatStudioError(
            "gdb returned no register dump",
            "confirm the target is still stopped with get_server_state, then retry",
        )
    normalized = {key: _serialize_register_value(value) for key, value in registers.items()}
    response = {
        "success": True,
        "pid": snapshot.pid,
        "registers": normalized,
        "rip": normalized.get("rip") or normalized.get("eip"),
        "rsp": normalized.get("rsp") or normalized.get("esp"),
    }
    if include_float:
        float_registers = pince.debugcore.read_float_registers()
        response["float_registers"] = {
            key: _serialize_register_value(value) for key, value in dict(float_registers).items()
        }
    return response


@safe_tool
def _get_stack_trace(pince, max_frames: int = 20) -> dict:
    snapshot = STATE.snapshot(pince.debugcore)
    require_stopped(snapshot)
    if not isinstance(max_frames, int) or isinstance(max_frames, bool) or max_frames < 1:
        raise CheatStudioError(f"max_frames must be a positive integer, got {max_frames!r}")
    max_frames = min(max_frames, _MAX_FRAMES)

    raw = pince.debugcore.get_stacktrace_info()
    frames = []
    for frame in raw[:max_frames]:
        if not isinstance(frame, (list, tuple)) or len(frame) < 2:
            continue
        return_info, location = str(frame[0]), str(frame[1])
        # libpince formats: "0x40c431 <_start>" and "0x7ffe...(rsp+0x100)"
        return_parts = return_info.split(None, 1)
        loc_parts = location.split("(", 1)
        frames.append(
            {
                "frame": len(frames),
                "return_address": return_parts[0],
                "symbol": return_parts[1].strip() if len(return_parts) > 1 else None,
                "location": loc_parts[0],
                "location_detail": f"({loc_parts[1]}" if len(loc_parts) > 1 else None,
            }
        )
    return {"success": True, "pid": snapshot.pid, "frames": frames, "count": len(frames)}


def _resolve_enum_map(mapping: dict[str, str], value, what: str, supported: str):
    key = str(value).strip().lower()
    member = mapping.get(key)
    if member is None:
        raise CheatStudioError(f"unknown {what} '{value}'", f"supported values: {supported}")
    return key, member


def _enum_member(pince, enum_name: str, member_name: str):
    return getattr(getattr(pince.typedefs, enum_name), member_name)


def _validate_watch_length(length) -> None:
    if not isinstance(length, int) or isinstance(length, bool):
        raise CheatStudioError(f"length must be an integer, got {length!r}")
    if not 1 <= length <= _MAX_WATCH_LENGTH:
        raise CheatStudioError(
            f"length must be within 1..{_MAX_WATCH_LENGTH}, got {length}",
            "ranges over 8 bytes are split across hardware slots; x86 has only "
            "four debug registers, so huge ranges will be refused",
        )


@safe_tool
def _add_breakpoint(pince, expr, type="hardware") -> dict:
    snapshot = STATE.snapshot(pince.debugcore)
    require_attached(snapshot)
    _, type_key = _resolve_enum_map(
        _BREAKPOINT_TYPE_MAP, type, "breakpoint type", "hardware, software"
    )
    breakpoint_type = _enum_member(pince, "BREAKPOINT_TYPE", type_key)
    expression = str(expr).strip()
    if not expression:
        raise CheatStudioError("expr is empty", "pass a gdb expression, symbol or hex address")

    # libpince's add_breakpoint is NOT temporary-interruption decorated (the
    # GUI only calls it from a stopped context); wrap it so a RUNNING target
    # is paused for the setup and resumed right after.
    number = pince.debugcore.execute_func_temporary_interruption(
        pince.debugcore.add_breakpoint, expression, breakpoint_type=breakpoint_type
    )
    if number is None:
        raise CheatStudioError(
            f"gdb refused the breakpoint at '{expression}'",
            "the expression may not resolve, or a breakpoint/watchpoint already "
            "covers that address (list_breakpoints)",
        )
    facts = _lookup_breakpoint(pince, number) or {}
    actual_type = "software" if "hw" not in str(facts.get("gdb_type", "")) else "hardware"
    return {
        "success": True,
        "id": int(number),
        "address": facts.get("address"),
        "type": actual_type,
        "requested_type": type_key.lower(),
        "enabled": facts.get("enabled", True),
        "message": "the target stops at the breakpoint (BREAK); list_breakpoints shows hit counts",
    }


@safe_tool
def _add_watchpoint(pince, expr, length=4, mode="write") -> dict:
    snapshot = STATE.snapshot(pince.debugcore)
    require_attached(snapshot)
    if snapshot.state is TargetState.DRIVING:
        raise CheatStudioError(
            "libpince is driving the target (trace or injection in progress)",
            "wait for the ongoing operation to finish",
        )
    _, mode_key = _resolve_enum_map(
        _WATCHPOINT_MODE_MAP, mode, "watchpoint mode", "write, read, both (access)"
    )
    watchpoint_type = _enum_member(pince, "WATCHPOINT_TYPE", mode_key)
    _validate_watch_length(length)
    expression = str(expr).strip()
    if not expression:
        raise CheatStudioError("expr is empty", "pass a gdb expression or hex address")

    numbers = pince.debugcore.add_watchpoint(expression, length, watchpoint_type)
    if not numbers:
        raise CheatStudioError(
            f"could not set the watchpoint at '{expression}' (length {length})",
            "all four hardware debug slots may be busy — free some with "
            "list_breakpoints/delete_breakpoint, or shorten the range",
        )
    facts = _lookup_breakpoint(pince, numbers[0]) or {}
    return {
        "success": True,
        "id": int(numbers[0]),
        "chained_ids": [int(number) for number in numbers[1:]],
        "address": facts.get("address"),
        "mode": mode_key.lower(),
        "length": length,
        "enabled": facts.get("enabled", True),
        "message": "the target stops at the next matching access; "
        "find_what_accesses gives a non-blocking report",
    }


@safe_tool
def _list_breakpoints(pince) -> dict:
    snapshot = STATE.snapshot(pince.debugcore)
    require_attached(snapshot)
    breakpoints = []
    for info in pince.debugcore.get_breakpoint_info():
        number = str(info.number)
        breakpoints.append(
            {
                "id": int(number) if number.isdigit() else number,
                "type": info.breakpoint_type,
                "hardware": "hw" in str(info.breakpoint_type),
                "enabled": info.enabled == "y",
                "address": info.address,
                "size": info.size,
                "on_hit": info.on_hit,
                "hit_count": int(info.hit_count) if str(info.hit_count).isdigit() else 0,
                "condition": info.condition or None,
            }
        )
    return {"success": True, "count": len(breakpoints), "breakpoints": breakpoints}


@safe_tool
def _modify_breakpoint(pince, id, action, condition="") -> dict:
    snapshot = STATE.snapshot(pince.debugcore)
    require_attached(snapshot)
    _, action_key = _resolve_enum_map(
        _MODIFY_ACTION_MAP, action, "modify action", "enable, disable, condition"
    )
    if action_key == "CONDITION" and not str(condition).strip():
        raise CheatStudioError(
            "action 'condition' needs a condition expression",
            'example: modify_breakpoint(id, "condition", "$rax>0")',
        )
    modify_what = _enum_member(pince, "BREAKPOINT_MODIFY", action_key)
    ok = pince.debugcore.modify_breakpoint(
        id,
        modify_what,
        condition=str(condition).strip() or None,
    )
    if not ok:
        raise CheatStudioError(
            f"gdb refused to modify breakpoint {id}",
            "list_breakpoints shows the ids that actually exist",
        )
    return {"success": True, "id": id, "action": action_key.lower()}


@safe_tool
def _delete_breakpoint(pince, id) -> dict:
    snapshot = STATE.snapshot(pince.debugcore)
    require_attached(snapshot)
    number = str(id).strip()
    if not number or not (number.isdigit() or "." in number):
        raise CheatStudioError(
            f"invalid breakpoint id {id!r}", "list_breakpoints shows the valid ids"
        )
    # libpince's delete resolves chained watchpoints itself: removing any
    # member of a chain removes the whole chain.
    ok = pince.debugcore.delete_breakpoint(int(number) if number.isdigit() else number)
    if not ok:
        raise CheatStudioError(
            f"gdb refused to delete breakpoint {id}",
            "list_breakpoints shows the ids that actually exist",
        )
    return {"success": True, "deleted": id}


@safe_tool
def _find_what_accesses(pince, addr, mode="write", duration=3.0, length=4) -> dict:
    debugcore = pince.debugcore
    with ENGINE_LOCK:
        snapshot = STATE.snapshot(debugcore)
        require_attached(snapshot)
        if snapshot.state is TargetState.DRIVING:
            raise CheatStudioError(
                "libpince is driving the target (trace or injection in progress)",
                "wait for the ongoing operation to finish",
            )
        _, mode_key = _resolve_enum_map(
            _WATCHPOINT_MODE_MAP, mode, "watchpoint mode", "write, read, both (access)"
        )
        watchpoint_type = _enum_member(pince, "WATCHPOINT_TYPE", mode_key)
        _validate_watch_length(length)
        if not isinstance(duration, (int, float)) or isinstance(duration, bool):
            raise CheatStudioError(f"duration must be a number, got {duration!r}")
        duration = float(duration)
        if not _MIN_DURATION <= duration <= _MAX_DURATION:
            raise CheatStudioError(
                f"duration must be within {_MIN_DURATION}..{_MAX_DURATION} seconds, got {duration}",
                "long windows stall the tool; run several shorter passes instead",
            )

        resolved = resolve_address(addr, pince)
        watchpoints = debugcore.track_watchpoint(hex(resolved.address), length, watchpoint_type)
        if not watchpoints:
            raise CheatStudioError(
                f"could not set the tracking watchpoint at {hex(resolved.address)}",
                "all four hardware debug slots may be busy — free some with "
                "list_breakpoints/delete_breakpoint",
            )

        was_stopped = snapshot.state is TargetState.STOPPED
        debugcore.driving_inferior = True
        if was_stopped:
            debugcore.continue_inferior()  # the target must run to hit anything

    try:
        time.sleep(duration)
    finally:
        with ENGINE_LOCK:
            debugcore.driving_inferior = False
            try:
                debugcore.interrupt_inferior(_STOP_REASON_PAUSE)  # safe teardown state
                info = debugcore.get_track_watchpoint_info(list(watchpoints))
            except Exception:  # noqa: BLE001
                info = {}
                log.warning("failed to collect track watchpoint info", exc_info=True)
            deleted = []
            for number in watchpoints:
                try:
                    if debugcore.delete_breakpoint(int(number)):
                        deleted.append(int(number))
                except Exception:  # noqa: BLE001 — teardown is best-effort
                    log.warning("failed to delete tracking watchpoint %s", number, exc_info=True)
            if not was_stopped:
                try:
                    debugcore.continue_inferior()  # restore the running target
                except Exception:  # noqa: BLE001
                    log.warning("failed to resume the target after tracking", exc_info=True)

    hits = _serialize_track_info(info)
    response = {
        "success": True,
        "address": hex(resolved.address),
        "mode": mode_key.lower(),
        "length": length,
        "duration": duration,
        "watchpoints_deleted": deleted,
        "hit_pcs": len(hits),
        "hit_count": sum(hit["count"] for hit in hits),
        "hits": hits,
    }
    if not hits:
        response["message"] = (
            "no hits recorded — the target never touched this address during "
            "the window; increase duration, double-check the address, or keep "
            "playing during the window"
        )
    return response


def _normalize_address_text(value) -> str | None:
    """Track-file addresses arrive as ints or hex/decimal strings; normalize to hex."""
    if value is None:
        return None
    try:
        return hex(int(str(value), 0))
    except ValueError:
        return str(value)


def _serialize_track_info(info) -> list[dict]:
    """get_track_watchpoint_info payload -> sorted hit list.

    Payload: {pc: [count, previous_pc, register_info, float_info, disas_info]}
    or "" when nothing was recorded.
    """
    if not isinstance(info, dict):
        return []
    hits = []
    for pc, payload in info.items():
        payload = payload if isinstance(payload, (list, tuple)) else ()
        registers = payload[2] if len(payload) > 2 and isinstance(payload[2], dict) else {}
        hits.append(
            {
                "pc": _normalize_address_text(pc),
                "count": int(payload[0]) if len(payload) > 0 else 0,
                "previous_pc": _normalize_address_text(payload[1] if len(payload) > 1 else None),
                "disasm": str(payload[4]) if len(payload) > 4 else "",
                "registers": registers,
            }
        )
    hits.sort(key=lambda hit: -hit["count"])
    return hits


def _on_process_change() -> None:
    """reset_for_process_change hook: gdb-side breakpoints die with the gdb
    session, but libpince's own bookkeeping globals (breakpoint_on_hit_dict,
    chained_breakpoints) survive it and would poison the next session —
    clear them (ENGINE_LOCK held)."""
    from cheatstudio.session import SESSION

    pince = SESSION.pince
    if pince is None:  # bootstrap never ran — nothing to reset
        return
    try:
        pince.debugcore.breakpoint_on_hit_dict.clear()
    except Exception:  # noqa: BLE001 — a broken teardown must not break attach
        log.warning("failed to clear breakpoint_on_hit_dict", exc_info=True)
    try:
        pince.debugcore.chained_breakpoints.clear()
    except Exception:  # noqa: BLE001
        log.warning("failed to clear chained_breakpoints", exc_info=True)


STATE.add_reset_hook(_on_process_change)
