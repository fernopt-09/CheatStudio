"""Memory tools: typed read/write, pointer chains, hex dumps.

All of them require an attached target (``require_attached``) and work on both
RUNNING and STOPPED inferiors — reads/writes go straight through
``/proc/<pid>/mem``, gdb is only involved for symbolic address resolution.
"""

from __future__ import annotations

import logging
import math
import struct

from cheatstudio.errors import CheatStudioError, require_attached, safe_tool
from cheatstudio.session import ENGINE_LOCK, SESSION
from cheatstudio.state import STATE
from cheatstudio.utils.addrparse import resolve_address

log = logging.getLogger(__name__)

_MAX_ARRAY_COUNT = 1024
_MAX_BYTE_LENGTH = 65536
_MAX_HEX_DUMP_LENGTH = 8192
_MAX_STRUCT_SIZE = 1024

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

    @mcp.tool
    def inspect_struct(
        addr: str,
        size: int = 128,
        step: int | None = None,
    ) -> dict:
        """Dissect and semantically annotate memory at `addr` (ReClass-style inspector).

        Instead of raw hex dumps, this tool interprets each 4/8-byte slot with heuristic
        type inference:
        - Detects code / VTable pointers (linking to module+offset and C++ RTTI class names).
        - Detects heap/data pointers with automatic 1-level dereference preview
          (strings, float arrays, nested pointers).
        - Detects game numbers (float32, float64, int32, int64).
        - Detects inline ASCII/UTF-8 text.

        Works across all game engines and languages (C++, Unity/Mono, Unreal, Go, Rust).
        Use this whenever you find a candidate entity base or want to map out fields.
        """
        with ENGINE_LOCK:
            return _inspect_struct(
                SESSION.get_pince(),
                addr=addr,
                size=size,
                step=step,
            )

    @mcp.tool
    def compare_structs(
        group_a: list[str],
        group_b: list[str] | None = None,
        size: int = 128,
        step: int = 4,
    ) -> dict:
        """Compare memory layouts across two groups of struct addresses (CE Structure Compare).

        Given 1+ base addresses in `group_a` (e.g. player instances) and optionally 1+ base
        addresses in `group_b` (e.g. enemy instances), compares every slot from +0x000 to `size`
        and classifies each offset:
        - 'same_in_a_diff_in_b': identical across group_a and different from group_b
          (ideal for finding team/faction IDs, is_player flags, or VTables).
        - 'constant_all': identical across every instance.
        - 'varies': differs per instance (e.g. individual HP, coordinates, pointers).
        """
        with ENGINE_LOCK:
            return _compare_structs(
                SESSION.get_pince(),
                group_a=group_a,
                group_b=group_b,
                size=size,
                step=step,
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


def _demangle_rtti_name(raw_name: str) -> str | None:
    """Demangle Itanium C++ ABI typeinfo names ('11SquadLeader', 'N4Game4UnitE') or MSVC RTTI."""
    s = raw_name.strip()
    if not s:
        return None
    # MSVC RTTI: .?AVClassName@@ or .?AUClassName@@
    if s.startswith((".?AV", ".?AU")) and "@@" in s:
        body = s[4 : s.index("@@")]
        parts = [p for p in reversed(body.split("@")) if p]
        return "::".join(parts) if parts else None

    if s.startswith("_ZTI"):
        s = s[4:]
    if s.startswith("N") and s.endswith("E"):
        s = s[1:-1]

    parts: list[str] = []
    idx = 0
    n = len(s)
    while idx < n and s[idx].isdigit():
        num_start = idx
        while idx < n and s[idx].isdigit():
            idx += 1
        length = int(s[num_start:idx])
        if length <= 0 or idx + length > n:
            return None
        ident = s[idx : idx + length]
        if not ident.replace("_", "a").isalnum():
            return None
        parts.append(ident)
        idx += length
    if parts and idx == n:
        return "::".join(parts)
    return None


@safe_tool
def _inspect_struct(pince, addr: str, size: int = 128, step: int | None = None) -> dict:
    snapshot = STATE.snapshot(pince.debugcore)
    require_attached(snapshot)
    if not isinstance(size, int) or isinstance(size, bool) or size < 4:
        raise CheatStudioError(f"size must be an integer >= 4, got {size!r}")
    size = min(size, _MAX_STRUCT_SIZE)

    ptr_size = _pointer_size(pince)
    if step is None:
        step = ptr_size
    elif not isinstance(step, int) or isinstance(step, bool) or step not in (4, 8):
        raise CheatStudioError(f"step must be 4 or 8, got {step!r}")

    resolved = resolve_address(addr, pince)
    base_address = resolved.address

    try:
        with _open_mem_file(pince, "rb") as handle:
            handle.seek(base_address)
            data = handle.read(size)
    except OSError as exc:
        raise CheatStudioError(
            f"cannot read memory at {hex(base_address)}: {exc}",
            "check the region with get_region_info(addr)",
        ) from exc
    if not data:
        raise CheatStudioError(
            f"cannot read memory at {hex(base_address)}: unmapped or inaccessible",
            "check the region with get_region_info(addr)",
        )

    # Gather memory regions and compute true module bases (min(start - file_offset) per module)
    regions_raw = getattr(pince.utils, "get_regions", lambda pid: [])(pince.debugcore.currentpid)
    parsed_regions = []
    module_bases: dict[str, int] = {}
    for entry in regions_raw:
        if len(entry) >= 7:
            try:
                r_start = int(entry[0], 16)
                r_end = int(entry[1], 16)
                r_perms = entry[2]
                r_offset = int(entry[3], 16) if entry[3] else 0
                full_path = entry[6] or ""
                r_path = full_path.rsplit("/", 1)[-1] if full_path else ""
                if full_path and not full_path.startswith("["):
                    cand_base = r_start - r_offset
                    if full_path not in module_bases or cand_base < module_bases[full_path]:
                        module_bases[full_path] = cand_base
                parsed_regions.append((r_start, r_end, r_perms, r_path, full_path))
            except (ValueError, TypeError):
                continue

    def find_region(val: int):
        for r_start, r_end, r_perms, r_path, full_path in parsed_regions:
            if r_start <= val < r_end:
                mod_base = module_bases.get(full_path, r_start)
                return r_perms, r_path, mod_base
        return None

    ptr_fmt = "<I" if ptr_size == 4 else "<Q"

    def read_ptr_at(handle, addr_to_read: int) -> int | None:
        try:
            handle.seek(addr_to_read)
            raw = handle.read(ptr_size)
            if len(raw) == ptr_size:
                return struct.unpack(ptr_fmt, raw)[0]
        except Exception:
            pass
        return None

    def probe_rtti_class(handle, vtable_addr: int) -> str | None:
        if vtable_addr < ptr_size:
            return None
        typeinfo_ptr = read_ptr_at(handle, vtable_addr - ptr_size)
        if not typeinfo_ptr or not find_region(typeinfo_ptr):
            return None
        # Itanium ABI: typeinfo struct has [vtable_ptr, name_ptr]
        name_ptr = read_ptr_at(handle, typeinfo_ptr + ptr_size)
        if name_ptr and find_region(name_ptr):
            try:
                handle.seek(name_ptr)
                raw = handle.read(64)
                cstr = raw.split(b"\x00", 1)[0].decode("ascii", "ignore")
                demangled = _demangle_rtti_name(cstr)
                if demangled:
                    return demangled
            except Exception:
                pass
        return None

    def deref_preview(handle, target_ptr: int) -> str:
        try:
            handle.seek(target_ptr)
            buf = handle.read(32)
            if not buf:
                return "empty"
            # 1. Try ASCII / UTF-8 string
            printable = []
            for b in buf:
                if 32 <= b <= 126 or b in (9, 10, 13) or b >= 128:
                    printable.append(b)
                else:
                    break
            if len(printable) >= 3:
                try:
                    s = bytes(printable).decode("utf-8", "ignore").strip()
                    if s:
                        return f'str: "{s[:16]}"'
                except Exception:
                    pass
            # 2. Try floats
            floats = []
            for i in range(0, min(len(buf), 28), 4):
                f = struct.unpack_from("<f", buf, i)[0]
                if not math.isnan(f) and not math.isinf(f) and 1e-4 <= abs(f) <= 1e7:
                    floats.append(round(f, 2))
            if len(floats) >= 2:
                return f"floats: {floats[:4]}"
            # 3. Try pointer
            if ptr_size == 8 and len(buf) >= 8:
                next_ptr = struct.unpack_from("<Q", buf, 0)[0]
                if find_region(next_ptr):
                    return f"ptr -> {hex(next_ptr)}"
            return f"hex: {buf[:6].hex()}"
        except Exception:
            return "unreadable"

    fields = []
    summary_lines = []

    with _open_mem_file(pince, "rb") as mem_handle:
        for offset in range(0, len(data) - step + 1, step):
            chunk = data[offset : offset + step]
            if len(chunk) < step:
                break
            slot_addr = base_address + offset
            hex_bytes = " ".join(f"{b:02x}" for b in chunk)

            # Integer unpacking
            int_val = struct.unpack("<I" if step == 4 else "<Q", chunk)[0]
            int32_val = struct.unpack("<i", chunk[:4])[0] if len(chunk) >= 4 else None

            # Float unpacking
            f1 = struct.unpack("<f", chunk[:4])[0] if len(chunk) >= 4 else None
            f2 = struct.unpack("<f", chunk[4:8])[0] if len(chunk) >= 8 else None

            # Pointer classification
            ptr_info = None
            reg = find_region(int_val)
            if reg is not None:
                perms, path, mod_base = reg
                is_code = "x" in perms
                is_rodata_vtable = False
                if not is_code and "r" in perms and path and not path.startswith("["):
                    first_entry = read_ptr_at(mem_handle, int_val)
                    if first_entry is not None:
                        target_reg = find_region(first_entry)
                        if target_reg is not None and "x" in target_reg[0]:
                            is_rodata_vtable = True

                if is_code or is_rodata_vtable:
                    mod_name = path or "code"
                    mod_offset = hex(int_val - mod_base)
                    class_name = probe_rtti_class(mem_handle, int_val)
                    desc = f"VTable/Code -> {mod_name}+{mod_offset}"
                    if class_name:
                        desc += f" (class: {class_name})"
                    ptr_info = {
                        "type": "vtable/code",
                        "target": hex(int_val),
                        "module": mod_name,
                        "offset": mod_offset,
                        "description": desc,
                    }
                    if class_name:
                        ptr_info["class_name"] = class_name
                elif "r" in perms:
                    preview = deref_preview(mem_handle, int_val)
                    ptr_info = {
                        "type": "heap/data",
                        "target": hex(int_val),
                        "module": path or "data",
                        "preview": preview,
                        "description": f"PTR -> {hex(int_val)} ({preview})",
                    }

            # Inline text
            inline_text = None
            text_chars = [chr(b) for b in chunk if 32 <= b <= 126]
            if len(text_chars) >= 3:
                inline_text = "".join(text_chars)

            # Plausible floats
            valid_floats = []
            for f_val in (f1, f2):
                if (
                    f_val is not None
                    and not math.isnan(f_val)
                    and not math.isinf(f_val)
                    and 1e-4 <= abs(f_val) <= 1e7
                ):
                    valid_floats.append(round(f_val, 3))

            # Build summary line
            tags = []
            if ptr_info:
                tags.append(f"[{ptr_info['description']}]")
            elif int_val == 0:
                tags.append("[NULL / 0]")
            else:
                if valid_floats:
                    tags.append(f"[FLT: {', '.join(str(f) for f in valid_floats)}]")
                if int32_val is not None and abs(int32_val) < 100_000_000 and int32_val != 0:
                    tags.append(f"[INT32: {int32_val}]")
                if inline_text:
                    tags.append(f"[TXT: '{inline_text}']")

            summary_desc = " ".join(tags) if tags else f"[INT: {int_val}]"
            line = f"+0x{offset:03x} | {hex_bytes:<23} | {summary_desc}"
            summary_lines.append(line)

            fields.append(
                {
                    "offset": f"+0x{offset:03x}",
                    "address": hex(slot_addr),
                    "hex": hex_bytes,
                    "pointer": ptr_info,
                    "floats": valid_floats if valid_floats else None,
                    "int": int_val if int_val != 0 else 0,
                    "text": inline_text,
                    "summary": summary_desc,
                }
            )

    return {
        "success": True,
        "base_address": hex(base_address),
        "symbol": resolved.symbol,
        "size_read": len(data),
        "step": step,
        "field_count": len(fields),
        "fields": fields,
        "dissection": "\n".join(summary_lines),
    }


@safe_tool
def _compare_structs(
    pince,
    group_a: list[str],
    group_b: list[str] | None = None,
    size: int = 128,
    step: int = 4,
) -> dict:
    snapshot = STATE.snapshot(pince.debugcore)
    require_attached(snapshot)
    if not group_a or not isinstance(group_a, list):
        raise CheatStudioError("group_a must be a non-empty list of struct base addresses")
    group_b = list(group_b or [])
    if not isinstance(size, int) or isinstance(size, bool) or size < 4:
        raise CheatStudioError(f"size must be an integer >= 4, got {size!r}")
    size = min(size, _MAX_STRUCT_SIZE)
    if not isinstance(step, int) or isinstance(step, bool) or step not in (4, 8):
        raise CheatStudioError(f"step must be 4 or 8, got {step!r}")

    addrs_a = [resolve_address(a, pince).address for a in group_a]
    addrs_b = [resolve_address(b, pince).address for b in group_b]

    buffers_a = [_read_raw(pince, addr, size) for addr in addrs_a]
    buffers_b = [_read_raw(pince, addr, size) for addr in addrs_b]

    offsets_out = []
    discriminating_offsets = []

    for offset in range(0, size - step + 1, step):
        chunks_a = [buf[offset : offset + step] for buf in buffers_a]
        chunks_b = [buf[offset : offset + step] for buf in buffers_b]

        ints_a = [struct.unpack("<i", c[:4])[0] for c in chunks_a]
        ints_b = [struct.unpack("<i", c[:4])[0] for c in chunks_b]
        flts_a = [
            round(struct.unpack("<f", c[:4])[0], 4)
            if not math.isnan(struct.unpack("<f", c[:4])[0])
            and not math.isinf(struct.unpack("<f", c[:4])[0])
            else None
            for c in chunks_a
        ]
        flts_b = [
            round(struct.unpack("<f", c[:4])[0], 4)
            if not math.isnan(struct.unpack("<f", c[:4])[0])
            and not math.isinf(struct.unpack("<f", c[:4])[0])
            else None
            for c in chunks_b
        ]

        same_a = len(set(chunks_a)) == 1
        all_chunks = chunks_a + chunks_b
        same_all = len(set(all_chunks)) == 1

        if same_all:
            classification = "constant_all"
        elif same_a and chunks_b and set(chunks_a).isdisjoint(set(chunks_b)):
            classification = "same_in_a_diff_in_b"
        elif same_a and not chunks_b:
            classification = "constant_in_a"
        else:
            classification = "varies"

        offset_str = f"+0x{offset:03x}"
        if classification == "same_in_a_diff_in_b":
            discriminating_offsets.append(offset_str)

        offsets_out.append(
            {
                "offset": offset_str,
                "classification": classification,
                "group_a_int32": ints_a,
                "group_b_int32": ints_b,
                "group_a_float": flts_a,
                "group_b_float": flts_b,
            }
        )

    return {
        "success": True,
        "group_a": [hex(a) for a in addrs_a],
        "group_b": [hex(b) for b in addrs_b],
        "size": size,
        "step": step,
        "discriminating_offsets": discriminating_offsets,
        "offsets": offsets_out,
    }
