"""Freeze engine: the headless equivalent of the PINCE GUI freeze loop.

The GUI keeps a ``typedefs.Frozen`` object per address-table row and re-applies
it from a Qt timer; we keep a registry of :class:`FreezeEntry` records and
re-apply them from a daemon worker every 100 ms, with the same three
FREEZE_TYPE semantics (default / allow-increase / allow-decrease).

Locking model (mirrors the scanner, see tools/scanner.py):

- The worker talks to ``/proc/<pid>/mem`` DIRECTLY (``os.pread``/``os.pwrite``).
  It never touches libpince, so it never needs ``ENGINE_LOCK`` — reset hooks
  may join the worker while holding the engine lock without deadlocking.
- Address resolution (module+offset, gdb expressions) happens once, inside the
  freeze_add tool call under ``ENGINE_LOCK``; the worker only uses the stored
  ``resolved_address`` and the pointer ``offsets``.
- Entries live behind a small dedicated lock: freeze tools mutate, the worker
  reads a snapshot each tick. ``last_error`` is best-effort diagnostics written
  by the worker only.
"""

from __future__ import annotations

import errno
import logging
import os
import re
import struct
import threading
from dataclasses import dataclass, field
from typing import Any

from cheatstudio.errors import CheatStudioError
from cheatstudio.state import STATE

log = logging.getLogger(__name__)

FREEZE_TYPES = ("default", "allow_increase", "allow_decrease")

# Little-endian struct formats per type; host is x86_64/aarch64 LE in practice
# and the scanner already assumes LE matches.
_INT_FORMATS = {
    "int8": "<b",
    "uint8": "<B",
    "int16": "<h",
    "uint16": "<H",
    "int32": "<i",
    "uint32": "<I",
    "int64": "<q",
    "uint64": "<Q",
}
_FLOAT_FORMATS = {"float": "<f", "double": "<d"}
NUMERIC_TYPES = (*_INT_FORMATS, *_FLOAT_FORMATS)
SUPPORTED_TYPES = (*NUMERIC_TYPES, "string", "bytes")

_POINTER_READ_SIZE = 8  # 64-bit default; dynamic via detect_process_pointer_size
_MAX_POINTER_OFFSETS = 16
_MAX_STRING_LENGTH = 4096

_HEX_CLEAN_RE = re.compile(r"[,\s]")


def detect_process_pointer_size(pid: int | None) -> int:
    """Read ELF class from /proc/<pid>/exe: 4 for 32-bit, 8 for 64-bit."""
    if pid is None:
        return 8
    try:
        with open(f"/proc/{pid}/exe", "rb") as fh:
            header = fh.read(5)
            if header.startswith(b"\x7fELF") and len(header) >= 5:
                return 4 if header[4] == 1 else 8
    except OSError:
        pass
    return 8


def type_size(type_name: str) -> int:
    """Encoded size of one value of ``type_name`` (string: value-dependent)."""
    fmt = _INT_FORMATS.get(type_name) or _FLOAT_FORMATS.get(type_name)
    if fmt is not None:
        return struct.calcsize(fmt)
    if type_name in ("string", "bytes"):
        raise CheatStudioError(
            f"type '{type_name}' has no fixed size", "pick a numeric type for size math"
        )
    raise CheatStudioError(
        f"unknown type '{type_name}'", f"supported types: {', '.join(SUPPORTED_TYPES)}"
    )


def parse_typed_value(type_name: str, value: Any) -> Any:
    """Normalize a tool/table-supplied value for ``type_name``.

    Returns an int for signed/unsigned ints, a float for float/double, a str
    for string and a hex string for bytes. Raises CheatStudioError with a
    corrective action on garbage input.
    """
    if type_name in _INT_FORMATS:
        if isinstance(value, bool):
            raise CheatStudioError("value must be a number, not a boolean")
        if isinstance(value, int):
            return value
        if isinstance(value, float):
            return int(value)  # CE-style truncation for int types
        if isinstance(value, str):
            parsed = _parse_number(value)
            if parsed is None:
                raise CheatStudioError(
                    f"value {value!r} does not parse as a number for {type_name}",
                    "pass an int, a decimal or a hex string like '0x10'",
                )
            return int(parsed)
        raise CheatStudioError(f"value has unsupported type {type(value).__name__}")
    if type_name in _FLOAT_FORMATS:
        if isinstance(value, bool):
            raise CheatStudioError("value must be a number, not a boolean")
        if isinstance(value, (int, float)):
            return float(value)
        if isinstance(value, str):
            parsed = _parse_number(value)
            if parsed is not None:
                return float(parsed)
            try:
                return float(value)
            except ValueError as exc:
                raise CheatStudioError(
                    f"value {value!r} does not parse as a number for {type_name}"
                ) from exc
        raise CheatStudioError(f"value has unsupported type {type(value).__name__}")
    if type_name == "string":
        if not isinstance(value, str):
            raise CheatStudioError("string value must be a str")
        if len(value) > _MAX_STRING_LENGTH:
            raise CheatStudioError(f"string value exceeds {_MAX_STRING_LENGTH} characters")
        return value
    if type_name == "bytes":
        parsed = _parse_bytes(value)
        if parsed is None:
            raise CheatStudioError(
                "bytes value must be a hex string ('aabbcc') or a list of 0-255 ints",
                "example: freeze_add(addr, 'bytes', '909090')",
            )
        if not parsed:
            raise CheatStudioError("bytes value is empty")
        return parsed.hex()
    raise CheatStudioError(
        f"unknown type '{type_name}'", f"supported types: {', '.join(SUPPORTED_TYPES)}"
    )


def _parse_number(text: str) -> float | None:
    try:
        return int(text, 0)
    except ValueError:
        pass
    try:
        return float(text)
    except ValueError:
        return None


def _parse_bytes(value: Any) -> bytes | None:
    if isinstance(value, str):
        try:
            return bytes.fromhex(_HEX_CLEAN_RE.sub("", value))
        except ValueError:
            return None
    if isinstance(value, (list, tuple)):
        try:
            return bytes(value)
        except (TypeError, ValueError):
            return None
    return None


def encode_typed_value(type_name: str, parsed: Any) -> bytes:
    """Encode a parsed value to its in-memory representation.

    Integers wrap modulo 2**bits (CE semantics): -1 into uint32 writes
    ff ff ff ff. Packing goes through the unsigned format because the two's
    complement byte pattern is identical to the signed one.
    """
    if type_name in _INT_FORMATS:
        fmt = _INT_FORMATS[type_name]
        mask = (1 << (struct.calcsize(fmt) * 8)) - 1
        return struct.pack(fmt.upper(), int(parsed) & mask)
    if type_name in _FLOAT_FORMATS:
        return struct.pack(_FLOAT_FORMATS[type_name], float(parsed))
    if type_name == "string":
        return parsed.encode("utf-8") + b"\x00"
    if type_name == "bytes":
        return bytes.fromhex(parsed)
    raise CheatStudioError(
        f"unknown type '{type_name}'", f"supported types: {', '.join(SUPPORTED_TYPES)}"
    )


def decode_numeric_value(type_name: str, raw: bytes) -> int | float:
    """Decode raw memory of a NUMERIC type (comparisons need numbers)."""
    fmt = _INT_FORMATS.get(type_name) or _FLOAT_FORMATS.get(type_name)
    if fmt is None:
        raise CheatStudioError(
            f"type '{type_name}' has no numeric decode",
            "allow_increase/allow_decrease need a numeric type",
        )
    return struct.unpack(fmt, raw)[0]


@dataclass
class FreezeEntry:
    """One frozen address: what PINCE's GUI calls an address-table row."""

    description: str
    address_expr: str
    resolved_address: int
    type_name: str
    target_value: Any  # parsed form: int/float/str/hex-string
    offsets: list[int] = field(default_factory=list)
    freeze_type: str = "default"
    enabled: bool = True
    id: str = ""
    last_error: str | None = None

    def to_json(self) -> dict:
        return {
            "id": self.id,
            "description": self.description,
            "address_expr": self.address_expr,
            "resolved_address": hex(self.resolved_address),
            "offsets": list(self.offsets),
            "type_name": self.type_name,
            "target_value": self.target_value,
            "freeze_type": self.freeze_type,
            "enabled": self.enabled,
        }

    @classmethod
    def from_json(cls, data: dict) -> FreezeEntry:
        address = data.get("resolved_address")
        return cls(
            description=str(data.get("description", "")),
            address_expr=str(data.get("address_expr", "")),
            resolved_address=int(address, 0) if isinstance(address, str) else int(address or 0),
            type_name=str(data.get("type_name", "int32")),
            target_value=data.get("target_value"),
            offsets=[int(offset) for offset in data.get("offsets") or []],
            freeze_type=str(data.get("freeze_type", "default")),
            enabled=bool(data.get("enabled", True)),
            id=str(data.get("id", "")),
        )


class _ProcMem:
    """Direct read/write access to ``/proc/<pid>/mem`` for the freeze worker."""

    def __init__(self, pid: int) -> None:
        self._fd = os.open(f"/proc/{pid}/mem", os.O_RDWR)

    def read(self, address: int, size: int) -> bytes:
        return os.pread(self._fd, size, address)

    def write(self, address: int, data: bytes) -> None:
        os.pwrite(self._fd, data, address)

    def close(self) -> None:
        os.close(self._fd)


class FreezeManager:
    """Registry of freeze entries plus the 100 ms re-apply worker."""

    def __init__(self, tick_interval: float = 0.1, mem_factory=None) -> None:
        self._tick_interval = tick_interval
        self._mem_factory = mem_factory or _ProcMem
        self._entries: dict[str, FreezeEntry] = {}
        self._counter = 0
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._worker: threading.Thread | None = None
        self._pid: int | None = None
        self._pointer_size: int = 8
        self._mem = None

    # --- registry ---------------------------------------------------------
    def add(self, entry: FreezeEntry) -> FreezeEntry:
        with self._lock:
            self._counter += 1
            entry.id = f"rec_{self._counter}"
            self._entries[entry.id] = entry
            return entry

    def remove(self, entry_id: str) -> bool:
        with self._lock:
            return self._entries.pop(entry_id, None) is not None

    def get(self, entry_id: str) -> FreezeEntry | None:
        with self._lock:
            return self._entries.get(entry_id)

    def entries(self) -> list[FreezeEntry]:
        with self._lock:
            return list(self._entries.values())

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()

    def replace_entries(self, new_entries: list[FreezeEntry]) -> None:
        """Swap the whole registry (table_load); ids keep incrementing."""
        with self._lock:
            self._entries = {}
            for entry in new_entries:
                self._counter += 1
                entry.id = entry.id or f"rec_{self._counter}"
                self._entries[entry.id] = entry

    def set_value(self, entry_id: str, value: Any) -> FreezeEntry:
        entry = self.get(entry_id)
        if entry is None:
            raise CheatStudioError(
                f"no freeze entry '{entry_id}'", "call freeze_list to see the current entries"
            )
        entry.target_value = parse_typed_value(entry.type_name, value)
        return entry

    def toggle(self, entry_id: str, enabled: bool | None) -> FreezeEntry:
        entry = self.get(entry_id)
        if entry is None:
            raise CheatStudioError(
                f"no freeze entry '{entry_id}'", "call freeze_list to see the current entries"
            )
        entry.enabled = (not entry.enabled) if enabled is None else bool(enabled)
        if entry.enabled and self._pid is not None:
            self.start()
        return entry

    def stats(self) -> dict:
        with self._lock:
            total = len(self._entries)
            enabled = sum(1 for entry in self._entries.values() if entry.enabled)
        return {"total": total, "enabled": enabled, "running": self.is_running()}

    # --- target / worker lifecycle ----------------------------------------
    def set_target(self, pid: int | None, pointer_size: int | None = None) -> None:
        with self._lock:
            if pid != self._pid:
                self._pid = pid
                self._drop_mem_locked()
            self._pointer_size = pointer_size or detect_process_pointer_size(pid)

    def is_running(self) -> bool:
        return self._worker is not None and self._worker.is_alive()

    def start(self) -> None:
        """Ensure the worker thread is running (idempotent)."""
        if self.is_running():
            return
        self._stop.clear()
        self._worker = threading.Thread(
            target=self._worker_loop, daemon=True, name="cheatstudio-freeze"
        )
        self._worker.start()

    def stop(self, timeout: float = 2.0) -> None:
        if self._worker is None:
            return
        self._stop.set()
        self._worker.join(timeout=timeout)
        if self._worker.is_alive():
            log.warning("freeze worker did not stop within %.1fs", timeout)
        self._worker = None

    def reset(self) -> None:
        """Full teardown: stop the worker and drop every entry (reset hook)."""
        self.stop()
        self.clear()
        self.set_target(None)

    def on_process_change(self, pince=None) -> None:
        """Process change hook: stop worker, drop target mem, keep & re-resolve symbolic entries."""
        from cheatstudio.utils.addrparse import resolve_address

        self.stop()
        new_pid = getattr(getattr(pince, "debugcore", None), "currentpid", -1)
        if new_pid in (-1, None):
            new_pid = None

        with self._lock:
            self._drop_mem_locked()
            prev_pid = self._pid
            self._pid = new_pid
            if new_pid is not None:
                self._pointer_size = detect_process_pointer_size(new_pid)
            if prev_pid is not None:
                to_remove = []
                for entry_id, entry in self._entries.items():
                    expr = entry.address_expr.strip()
                    is_raw_numeric = expr.startswith("0x") or expr.isdigit()
                    if is_raw_numeric:
                        to_remove.append(entry_id)
                    else:
                        entry.enabled = False
                        entry.last_error = None
                for eid in to_remove:
                    self._entries.pop(eid, None)
            surviving = list(self._entries.values())

        if new_pid is not None and pince is not None:
            for entry in surviving:
                expr = entry.address_expr.strip()
                if expr:
                    try:
                        resolved = resolve_address(expr, pince)
                        entry.resolved_address = resolved.address
                    except Exception:  # noqa: BLE001
                        pass
            if any(entry.enabled for entry in surviving):
                self.start()

    def _worker_loop(self) -> None:
        while not self._stop.wait(self._tick_interval):
            try:
                self.tick()
            except Exception:  # noqa: BLE001 — a tick must never kill the worker
                log.exception("freeze tick failed")

    # --- the tick ---------------------------------------------------------
    def _get_mem(self, pid: int):
        with self._lock:
            if self._pid != pid:
                self._drop_mem_locked()
                self._pid = pid
            if self._mem is None:
                self._mem = self._mem_factory(pid)
            return self._mem

    def _drop_mem_locked(self) -> None:
        if self._mem is not None:
            try:
                self._mem.close()
            except OSError:
                pass
            self._mem = None

    def tick(self) -> None:
        """Apply every enabled entry once. Errors land in entry.last_error."""
        with self._lock:
            active = [entry for entry in self._entries.values() if entry.enabled]
            pid = self._pid
        if not active or pid is None:
            return
        try:
            mem = self._get_mem(pid)
        except OSError as exc:
            for entry in active:
                entry.last_error = f"cannot open /proc/{pid}/mem: {exc}"
            return
        for entry in active:
            try:
                self._apply_entry(mem, entry)
                entry.last_error = None
            except (OSError, ValueError) as exc:
                entry.last_error = str(exc)
                if isinstance(exc, OSError) and getattr(exc, "errno", None) in (
                    errno.EBADF,
                    errno.ESRCH,
                ):
                    with self._lock:
                        self._drop_mem_locked()
                    break

    def _apply_entry(self, mem, entry: FreezeEntry) -> None:
        address = entry.resolved_address
        ptr_size = self._pointer_size
        for index, offset in enumerate(entry.offsets):
            raw = mem.read(address, ptr_size)
            if len(raw) < ptr_size:
                raise OSError(f"pointer read at {hex(address)} came up short")
            pointer = int.from_bytes(raw, "little")
            if pointer == 0:
                raise ValueError(f"NULL pointer in the chain at step {index} ({hex(address)})")
            address = pointer + offset
        data = encode_typed_value(entry.type_name, entry.target_value)
        if entry.freeze_type == "default":
            mem.write(address, data)
            return
        raw = mem.read(address, len(data))
        if len(raw) < len(data):
            raise OSError(f"value read at {hex(address)} came up short")
        current = float(decode_numeric_value(entry.type_name, raw))
        if entry.freeze_type == "allow_increase":
            if current < float(entry.target_value):
                mem.write(address, data)
        else:  # allow_decrease
            if current > float(entry.target_value):
                mem.write(address, data)


def read_current_value(pid: int, address: int, type_name: str) -> Any | None:
    """Best-effort read of the value currently stored at ``address``.

    Used by table_load to import entries CE-style: an entry without a stored
    value adopts whatever the target holds right now. Returns None when the
    type has no natural runtime value (bytes) or the read fails.
    """
    try:
        mem = _ProcMem(pid)
    except OSError:
        return None
    try:
        if type_name == "string":
            raw = mem.read(address, 256)
            return raw.decode("utf-8", "replace").split("\x00")[0]
        if type_name == "bytes":
            return None
        raw = mem.read(address, type_size(type_name))
        if len(raw) < type_size(type_name):
            return None
        return decode_numeric_value(type_name, raw)
    except (OSError, CheatStudioError):
        return None
    finally:
        mem.close()


FREEZE_MANAGER = FreezeManager()


def _on_process_change() -> None:
    """reset_for_process_change hook: stop worker, keep offline/table entries (ENGINE_LOCK held)."""
    from cheatstudio.session import SESSION

    FREEZE_MANAGER.on_process_change(SESSION.pince)


STATE.add_reset_hook(_on_process_change)
