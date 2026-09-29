"""Memory tools: typed read/write, pointer chains, hex dumps.

All of them require an attached target (``require_attached``) and work on both
RUNNING and STOPPED inferiors — reads/writes go straight through
``/proc/<pid>/mem``, gdb is only involved for symbolic address resolution.
"""

from __future__ import annotations

import logging
import struct

from cheatstudio.errors import CheatStudioError, require_attached, safe_tool
from cheatstudio.session import ENGINE_LOCK, SESSION
from cheatstudio.state import STATE
from cheatstudio.utils.addrparse import resolve_address

log = logging.getLogger(__name__)

_MAX_ARRAY_COUNT = 1024
_MAX_BYTE_LENGTH = 65536
_MAX_HEX_DUMP_LENGTH = 8192

_INT_SPECS = {
    "int8": (8, True),
    "uint8": (8, False),
    "int16": (16, True),
    "uint16": (16, False),
    "int32": (32, True),
    "uint32": (32, False),
    "int64": (64, True),
    "uint64": (64, False),
}
_SUPPORTED_TYPES = (
    *_INT_SPECS,
    "float",
    "double",
    "string",
    "bytes",
)


def register(mcp) -> None:
    @mcp.tool
    def read_memory(addr: str, type: str = "int32", count: int = 1) -> dict:
        """Read memory of the attached target; works while the target runs or is paused.

        addr is a hex/decimal number ("0x7f..."), module+offset ("libc.so.6+0x1234")
        or a gdb expression ("main", "$rip+8"). Types: int8..int64, uint8..uint64,
        float, double, string, bytes. For numeric types count>1 reads a sequential
        array (addr + i*size); for string/bytes count is the length in chars/bytes.
        """
        with ENGINE_LOCK:
            return _read_memory(SESSION.get_pince(), addr=addr, type=type, count=count)

    @mcp.tool
    def write_memory(addr: str, type: str, value) -> dict:
        """Write a value into the memory of the attached target; the write is verified.

        Numeric/string values are encoded via libpince ValueTypes ("42", "0x10",
        -5, 3.14 all fine). bytes accept a hex string ("aabbcc") or a list of
        0-255 ints. Fails with a corrective hint on unmapped/read-only regions.
        """
        with ENGINE_LOCK:
            return _write_memory(SESSION.get_pince(), addr=addr, type=type, value=value)

    @mcp.tool
    def read_pointer_chain(base: str, offsets: list | None = None) -> dict:
        """Walk a pointer chain from base through offsets (CE semantics: the last
        offset is added, not dereferenced).

        Reports every intermediate address, the final address, the 8-byte value
        stored at the final address, and — on failure — exactly where a null
        pointer broke the chain.
        """
        with ENGINE_LOCK:
            return _read_pointer_chain(SESSION.get_pince(), base=base, offsets=offsets)

    @mcp.tool
    def hex_dump(addr: str, length: int = 64) -> dict:
        """Classic hex dump (offset | hex bytes | ascii) of `length` bytes at addr,
        plus the raw hex string. Capped at 8192 bytes per call.

        NOTE: Dumping memory around a string buffer (std::string) in the heap
        does NOT reveal the owning C++ object's fields. To find the owning
        entity struct, search for pointers to this address via find_pointers
        or use find_what_accesses on a known field.
        """
        with ENGINE_LOCK:
            return _hex_dump(SESSION.get_pince(), addr=addr, length=length)

    @mcp.tool
    def find_pointers(
        target_addr: str,
        alignment: int = 8,
        limit: int = 100,
        writable_only: bool = True,
    ) -> dict:
        """Find memory locations (pointers) that reference `target_addr`.

        Searches memory of the attached target for pointers holding `target_addr`.
        By default, searches writable memory regions with 8-byte alignment (int64/uint64
        pointer convention on x86_64). Does not disrupt active value scanning sessions.

        Use this tool to traverse C++ object graphs:
        - Given a name string or text buffer, find the parent object/entity pointing to it.
        - Given an array (e.g. limbs, inventory), find the Character holding the pointer.
        - NEVER write custom bash/python scripts to scan /proc/<pid>/mem — use find_pointers.
        """
        with ENGINE_LOCK:
            return _find_pointers(
                SESSION.get_pince(),
                target_addr=target_addr,
                alignment=alignment,
                limit=limit,
                writable_only=writable_only,
            )


def _open_mem_file(pince, mode: str):
    """Open /proc/<pid>/mem of the current target (seam unit tests override)."""
    return open(f"/proc/{pince.debugcore.currentpid}/mem", mode, buffering=0)


def _build_value_type(pince, type_name: str, length: int):
    """Map a tool type name to a libpince ValueType instance."""
    typedefs = pince.typedefs
    spec = _INT_SPECS.get(type_name)
    if spec is not None:
        bits, signed = spec
        value_repr = typedefs.VALUE_REPR.SIGNED if signed else typedefs.VALUE_REPR.UNSIGNED
        return typedefs.IntegerValueType(bits, value_repr=value_repr), "int"
    if type_name == "float":
        return typedefs.FloatValueType(32), "float"
    if type_name == "double":
        return typedefs.FloatValueType(64), "float"
    if type_name == "string":
        return typedefs.StringValueType("utf-8", length=length), "string"
    if type_name == "bytes":
        return None, "bytes"
    raise CheatStudioError(
        f"unknown memory type '{type_name}'",
        f"supported types: {', '.join(_SUPPORTED_TYPES)}",
    )


def _validated_count(count, kind: str) -> int:
    if not isinstance(count, int) or isinstance(count, bool) or count < 1:
        raise CheatStudioError(f"count must be a positive integer, got {count!r}")
    cap = _MAX_ARRAY_COUNT if kind in ("int", "float") else _MAX_BYTE_LENGTH
    if count > cap:
        raise CheatStudioError(
            f"count {count} exceeds the {cap} limit for {kind} values",
            "read in chunks or narrow the address range first",
        )
    return count


@safe_tool
def _read_memory(pince, addr, type: str = "int32", count: int = 1) -> dict:
    debugcore = pince.debugcore
    snapshot = STATE.snapshot(debugcore)
    require_attached(snapshot)

    type_name = str(type).strip().lower()
    kind = (
        "int"
        if type_name in _INT_SPECS
        else type_name
        if type_name in ("float", "double", "string", "bytes")
        else None
    )
    if kind is None:
        raise CheatStudioError(
            f"unknown memory type '{type_name}'",
            f"supported types: {', '.join(_SUPPORTED_TYPES)}",
        )
    count = _validated_count(count, kind)
    value_type = _build_value_type(pince, type_name, count)[0] if kind != "bytes" else None
    resolved = resolve_address(addr, pince)

    if kind == "bytes":
        data = _read_raw(pince, resolved.address, count)
        return {
            "success": True,
            "address": hex(resolved.address),
            "type": "bytes",
            "count": len(data),
            "value": data.hex(),
            "values": list(data),
            "symbol": resolved.symbol,
        }

    size = value_type.read_size
    if kind in ("int", "float") and count > 1:
        handle = _open_mem_file(pince, "rb")
        try:
            values = [
                _read_one(debugcore, resolved.address + i * size, value_type, handle)
                for i in range(count)
            ]
        finally:
            handle.close()
    else:
        values = [_read_one(debugcore, resolved.address, value_type, None)]
    value = values[0] if len(values) == 1 else values
    return {
        "success": True,
        "address": hex(resolved.address),
        "type": type,
        "count": count,
        "value": value,
        "symbol": resolved.symbol,
    }


def _read_one(debugcore, address: int, value_type, mem_handle) -> object:
    value = debugcore.read_memory(address, value_type, mem_handle=mem_handle)
    if value is None:
        raise CheatStudioError(
            f"cannot read memory at {hex(address)}: unmapped or inaccessible",
            "check the region with get_region_info(addr); reading /proc/<pid>/mem "
            "needs the server under sudo for foreign processes",
        )
    return value


def _read_raw(pince, address: int, length: int) -> bytes:
    try:
        with _open_mem_file(pince, "rb") as handle:
            handle.seek(address)
            data = handle.read(length)
    except OSError as exc:
        raise CheatStudioError(
            f"cannot read memory at {hex(address)}: {exc}",
            "check the region with get_region_info(addr)",
        ) from exc
    if len(data) < length:
        raise CheatStudioError(
            f"cannot read memory at {hex(address)}: only {len(data)} of {length} bytes "
            "readable (region ends there)",
            "check the region with get_region_info(addr) and shorten the request",
        )
    return data


@safe_tool
def _write_memory(pince, addr, type: str, value) -> dict:
    debugcore = pince.debugcore
    snapshot = STATE.snapshot(debugcore)
    require_attached(snapshot)

    type_name = str(type).strip().lower()
    resolved = resolve_address(addr, pince)
    data = _encode_value(pince, type_name, value)
    try:
        with _open_mem_file(pince, "rb+") as handle:
            handle.seek(resolved.address)
            handle.write(data)
    except OSError as exc:
        raise CheatStudioError(
            f"write to {hex(resolved.address)} failed: {exc}",
            "check the region permissions with get_region_info(addr); foreign-process "
            "writes need the server under sudo",
        ) from exc

    try:
        written_back = _read_raw(pince, resolved.address, len(data))
    except CheatStudioError as exc:
        raise CheatStudioError(
            f"write to {hex(resolved.address)} could not be verified: {exc}",
            "check the region with get_region_info(addr)",
        ) from exc
    if written_back != data:
        raise CheatStudioError(
            f"write to {hex(resolved.address)} did not stick (read-back mismatch)",
            "the region may reject writes; inspect it with get_region_info(addr)",
        )
    return {
        "success": True,
        "address": hex(resolved.address),
        "type": type_name,
        "bytes_written": len(data),
        "written": data.hex(),
        "symbol": resolved.symbol,
    }


def _encode_value(pince, type_name: str, value) -> bytes:
    if type_name == "bytes":
        data = _parse_bytes_value(value)
        if data is None:
            raise CheatStudioError(
                "bytes value must be a hex string ('aabbcc') or a list of 0-255 ints",
                "example: write_memory(addr, 'bytes', '909090')",
            )
        if len(data) == 0:
            raise CheatStudioError("bytes value is empty")
        return data

    length = 1
    if type_name == "string":
        if not isinstance(value, str):
            raise CheatStudioError(
                "string value must be a str",
                "example: write_memory(addr, 'string', 'hello')",
            )
        length = len(value) + 1  # room for the zero terminator
    value_type, _kind = _build_value_type(pince, type_name, length)
    try:
        data = value_type.encode(value)
    except (struct.error, OverflowError, TypeError, ValueError) as exc:
        raise CheatStudioError(
            f"cannot encode {value!r} as {type_name}: {exc}",
            f"supported types: {', '.join(_SUPPORTED_TYPES)}",
        ) from exc
    if data is None:
        raise CheatStudioError(
            f"cannot encode {value!r} as {type_name}",
            "numeric strings must parse as numbers; "
            f"supported types: {', '.join(_SUPPORTED_TYPES)}",
        )
    return data


def _parse_bytes_value(value) -> bytes | None:
    if isinstance(value, str):
        try:
            return bytes.fromhex(value.replace(" ", "").replace(",", ""))
        except ValueError:
            return None
    if isinstance(value, list):
        try:
            return bytes(value)
        except (TypeError, ValueError):
            return None
    return None


def _pointer_size(pince) -> int:
    typedefs = pince.typedefs
    arch = getattr(pince.debugcore, "effective_arch", None)
    if arch is not None and arch == typedefs.INFERIOR_ARCH.ARCH_32:
        return 4
    return 8


@safe_tool
def _read_pointer_chain(pince, base, offsets=None) -> dict:
    debugcore = pince.debugcore
    snapshot = STATE.snapshot(debugcore)
    require_attached(snapshot)

    offsets_list = [int(offset) for offset in (offsets or [])]
    resolved = resolve_address(base, pince)
    # libpince's read_pointer_chain does int(base_address, 0), which raises
    # TypeError for an int base and falls into examine_expression(None-land);
    # the GUI only ever passes hex strings, so we do the same.
    request = pince.typedefs.PointerChainRequest(hex(resolved.address), offsets_list)
    result = debugcore.read_pointer_chain(request)
    if result is None:
        raise CheatStudioError(
            f"cannot walk the pointer chain: base {hex(resolved.address)} is unreadable",
            "check the base address with get_region_info(base)",
        )
    chain = list(result.pointer_chain)

    first_zero = next((index for index, value in enumerate(chain) if value == 0), None)
    broken_at_offset = None
    if first_zero is not None:
        broken_at_offset = offsets_list[first_zero - 1] if first_zero >= 1 else None
    final_address = chain[-1] if chain else 0

    value = None
    value_error = None
    if first_zero is None:
        size = _pointer_size(pince)
        fmt = "<I" if size == 4 else "<Q"
        try:
            with _open_mem_file(pince, "rb") as handle:
                handle.seek(final_address)
                raw = handle.read(size)
            if len(raw) == size:
                value = hex(struct.unpack(fmt, raw)[0])
            else:
                value_error = f"only {len(raw)} of {size} bytes readable at the final address"
        except OSError as exc:
            value_error = f"final address unreadable: {exc}"

    response = {
        "success": True,
        "base": hex(resolved.address),
        "base_symbol": resolved.symbol,
        "offsets": offsets_list,
        "chain": [hex(item) for item in chain],
        "final_address": hex(final_address),
        "value": value,
        "value_error": value_error,
        "broken": first_zero is not None,
    }
    if first_zero is not None:
        where = (
            "the base pointer is NULL"
            if broken_at_offset is None
            else f"a NULL pointer is stored at offset {hex(broken_at_offset)}"
        )
        response["broken_at_offset"] = broken_at_offset
        response["message"] = f"chain broken at step {first_zero}: {where}"
    return response


@safe_tool
def _hex_dump(pince, addr, length: int = 64) -> dict:
    snapshot = STATE.snapshot(pince.debugcore)
    require_attached(snapshot)
    if not isinstance(length, int) or isinstance(length, bool) or length < 1:
        raise CheatStudioError(f"length must be a positive integer, got {length!r}")
    length = min(length, _MAX_HEX_DUMP_LENGTH)

    resolved = resolve_address(addr, pince)
    try:
        with _open_mem_file(pince, "rb") as handle:
            handle.seek(resolved.address)
            data = handle.read(length)
    except OSError as exc:
        raise CheatStudioError(
            f"cannot read memory at {hex(resolved.address)}: {exc}",
            "check the region with get_region_info(addr)",
        ) from exc
    if not data:
        raise CheatStudioError(
            f"cannot read memory at {hex(resolved.address)}: unmapped or inaccessible",
            "check the region with get_region_info(addr)",
        )

    lines = []
    for row_start in range(0, len(data), 16):
        row = data[row_start : row_start + 16]
        hex_part = " ".join(f"{byte:02x}" for byte in row)
        ascii_part = "".join(chr(byte) if 32 <= byte <= 126 else "." for byte in row)
        lines.append(f"{resolved.address + row_start:016x}  {hex_part:<47}  |{ascii_part}|")
    return {
        "success": True,
        "address": hex(resolved.address),
        "length_requested": length,
        "length_read": len(data),
        "truncated_by_region": len(data) < length,
        "hex": data.hex(),
        "dump": "\n".join(lines),
        "symbol": resolved.symbol,
    }


@safe_tool
def _find_pointers(
    pince,
    target_addr: str,
    alignment: int = 8,
    limit: int = 100,
    writable_only: bool = True,
) -> dict:
    snapshot = STATE.snapshot(pince.debugcore)
    require_attached(snapshot)
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
        raise CheatStudioError(f"limit must be a positive integer, got {limit!r}")
    if not isinstance(alignment, int) or isinstance(alignment, bool) or alignment < 1:
        raise CheatStudioError(f"alignment must be a positive integer, got {alignment!r}")
    limit = min(limit, 1000)

    resolved = resolve_address(target_addr, pince)
    addr = resolved.address

    size = _pointer_size(pince)
    fmt = "<I" if size == 4 else "<Q"
    needle = struct.pack(fmt, addr)
    pattern = " ".join(f"{b:02x}" for b in needle)

    raw_matches = pince.debugcore.aob_scan(
        pattern,
        writable=True if writable_only else None,
        limit=limit * 10,
    )
    aligned = [m for m in raw_matches if m % alignment == 0][:limit]

    message = f"found {len(aligned)} pointer(s) referencing {hex(addr)}"
    hint = None
    if not aligned:
        hint = (
            f"No pointers found referencing exact address {hex(addr)}. "
            "Note: in C++ objects, sub-fields often sit at an offset within a struct. "
            "If this address is a sub-field (e.g. limbs, HP, inventory), the parent object's "
            "pointer holds the struct BASE, not this inner offset. "
            "Use find_what_accesses on this address to discover the base pointer and struct offset."
        )

    response = {
        "success": True,
        "target_address": hex(addr),
        "target_symbol": resolved.symbol,
        "pointer_size": size,
        "alignment": alignment,
        "count": len(aligned),
        "pointers": [hex(p) for p in aligned],
        "message": message,
    }
    if hint:
        response["hint"] = hint
    return response
