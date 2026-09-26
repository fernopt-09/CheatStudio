"""Shared libpince fakes for unit tests (duck-typed against PINCE 0.10.2 APIs).

The value types mirror the real ``libpince.typedefs`` semantics closely enough
for tool logic tests (struct-based encode/decode, read_size rules, zero
termination); the live smoke validates everything against real libpince.
"""

import io
import struct
from collections import namedtuple
from types import SimpleNamespace

# libpince typedefs values, verified against the extracted PINCE 0.10.2 source
INFERIOR_RUNNING = 1
INFERIOR_STOPPED = 2
ATTACH_SUCCESSFUL = 2
ATTACH_ALREADY_DEBUGGING = 4
ATTACH_PERM_DENIED = 6
TOGGLE_ATTACHED = 1
TOGGLE_DETACHED = 2
STOP_REASON_PAUSE = 1

tuple_region_info = namedtuple("tuple_region_info", "start end perms file_name region_index")
tuple_examine_expression = namedtuple("tuple_examine_expression", "all address symbol")


class VALUE_REPR:
    UNSIGNED = 0
    SIGNED = 1
    HEX = 2


class INFERIOR_ARCH:
    ARCH_32 = 1
    ARCH_64 = 2


class FakeValueTypeError(ValueError):
    pass


class FakeIntegerValueType:
    _code_by_bits = {8: "B", 16: "H", 32: "I", 64: "Q"}

    def __init__(self, bits=32, *, value_repr=VALUE_REPR.UNSIGNED, endian=0) -> None:
        if bits not in self._code_by_bits:
            raise FakeValueTypeError("Integer bits must be 8, 16, 32, or 64")
        self.bits = bits
        self.value_repr = value_repr

    @property
    def read_size(self) -> int:
        return self.bits // 8

    def decode(self, data: bytes) -> int:
        code = self._code_by_bits[self.bits]
        if self.value_repr == VALUE_REPR.SIGNED:
            code = code.lower()
        return struct.unpack_from(code, data)[0]

    def encode(self, value) -> bytes:
        if isinstance(value, str):
            value = int(value, 0)
        value = value % (1 << self.bits)
        return struct.pack(self._code_by_bits[self.bits], value)


class FakeFloatValueType:
    _code_by_bits = {32: "f", 64: "d"}

    def __init__(self, bits=32, *, endian=0) -> None:
        if bits not in self._code_by_bits:
            raise FakeValueTypeError("Float bits must be 32 or 64")
        self.bits = bits

    @property
    def read_size(self) -> int:
        return self.bits // 8

    def decode(self, data: bytes) -> float:
        return struct.unpack_from(self._code_by_bits[self.bits], data)[0]

    def encode(self, value) -> bytes:
        return struct.pack(self._code_by_bits[self.bits], value)


class FakeStringValueType:
    _char_size = {"ascii": 1, "utf-8": 4, "utf-16": 4, "utf-32": 4}  # mirrors libpince read_size

    def __init__(self, encoding="utf-8", *, length=10, zero_terminate=True, endian=0) -> None:
        if encoding not in self._char_size:
            raise FakeValueTypeError(f"Unsupported string encoding: {encoding}")
        self.encoding = encoding
        self.length = length
        self.zero_terminate = zero_terminate

    @property
    def read_size(self) -> int:
        return self.length * self._char_size[self.encoding]

    def decode(self, data: bytes) -> str:
        errors = "surrogateescape" if self.encoding == "utf-8" else "replace"
        result = data.decode(self.encoding, errors)
        if self.zero_terminate:
            result = "\x00" if result.startswith("\x00") else result.split("\x00")[0]
        return result[: int(self.length)]

    def encode(self, value) -> bytes:
        if not isinstance(value, str):
            return None
        result = value.encode(self.encoding, "surrogateescape")
        if self.zero_terminate:
            result += b"\x00"
        return result


class PointerChainRequest:
    def __init__(self, base_address, offsets_list=None) -> None:
        self.base_address = base_address
        self.offsets_list: list[int] = [] if not offsets_list else list(offsets_list)


class PointerChainResult:
    def __init__(self) -> None:
        self.pointer_chain: list[int] = []


class FakeTypedefs:
    VALUE_REPR = VALUE_REPR
    INFERIOR_ARCH = INFERIOR_ARCH
    IntegerValueType = FakeIntegerValueType
    FloatValueType = FakeFloatValueType
    StringValueType = FakeStringValueType
    PointerChainRequest = PointerChainRequest
    PointerChainResult = PointerChainResult


class FakeMemFile(io.BytesIO):
    """BytesIO that survives `with` blocks: the tools close /proc/<pid>/mem
    handles after use, but the fake is shared across a whole test."""

    def close(self) -> None:  # noqa: D102 — deliberately a no-op
        pass


class FakeDebugcore:
    """Mimics libpince.debugcore's module-level globals and lifecycle calls.

    Memory lives in a FakeMemFile (sparse: seeking far past the end zero-fills
    on write; reads past the end come back short -> read_memory returns None,
    exactly like an unmapped page through /proc/<pid>/mem).
    """

    def __init__(self) -> None:
        self.gdb_initialized = False
        self.currentpid = -1
        self.inferior_status = -1
        self.driving_inferior = False
        self.stop_reason = None
        self.effective_arch = INFERIOR_ARCH.ARCH_64
        self.calls: list[tuple] = []
        self.attach_result = ATTACH_SUCCESSFUL
        self.toggle_result = TOGGLE_DETACHED
        self.interrupt_result = True
        self.create_result = True
        self.mem = FakeMemFile()
        self.symbols: dict[str, tuple] = {}  # expr -> (all, address, symbol)

    def mem_write(self, address: int, data: bytes) -> None:
        self.mem.seek(address)
        self.mem.write(data)

    # --- lifecycle ---
    def init_gdb(self, gdb_path: str) -> bool:
        self.calls.append(("init_gdb", gdb_path))
        self.gdb_initialized = True
        return True

    def attach(self, pid):
        self.calls.append(("attach", pid))
        if self.attach_result == ATTACH_SUCCESSFUL:
            self.gdb_initialized = True
            self.currentpid = pid
            self.inferior_status = INFERIOR_STOPPED
        return self.attach_result

    def create_process(self, process_path, args="", ld_preload_path=""):
        self.calls.append(("create_process", process_path, args))
        if self.create_result:
            self.gdb_initialized = True
            self.currentpid = 4242
            self.inferior_status = INFERIOR_STOPPED
        return self.create_result

    def detach(self):
        self.calls.append(("detach",))
        self.currentpid = -1
        self.inferior_status = -1
        self.stop_reason = None

    def toggle_attach(self):
        self.calls.append(("toggle_attach",))
        if self.toggle_result == TOGGLE_DETACHED:
            self.inferior_status = INFERIOR_RUNNING  # phase-out: target runs free
            return TOGGLE_DETACHED
        return TOGGLE_ATTACHED

    # --- run control ---
    def interrupt_inferior(self, interrupt_reason=None):
        self.calls.append(("interrupt_inferior", interrupt_reason))
        self.inferior_status = INFERIOR_STOPPED
        self.stop_reason = interrupt_reason
        return self.interrupt_result

    def continue_inferior(self):
        self.calls.append(("continue_inferior",))
        self.inferior_status = INFERIOR_RUNNING

    def step_instruction(self):
        self.calls.append(("step_instruction",))

    def step_over_instruction(self):
        self.calls.append(("step_over_instruction",))

    def execute_till_return(self):
        self.calls.append(("execute_till_return",))

    # --- memory ---
    def read_memory(self, address, value_type, mem_handle=None):
        if not isinstance(address, int):
            return None
        size = value_type.read_size
        if size is None:
            return None
        handle = mem_handle if mem_handle is not None else self.mem
        try:
            handle.seek(address)
            data = handle.read(size)
        except (OSError, ValueError):
            return None
        if len(data) < size:
            return None
        return value_type.decode(data)

    def read_pointer_chain(self, pointer_request):
        """Same semantics as libpince: 64-bit unsigned pointer reads, CE-style
        last offset (added, not dereferenced), zeros propagate, None on a bad base."""
        pointer_type = FakeIntegerValueType(
            32 if self.effective_arch == INFERIOR_ARCH.ARCH_32 else 64
        )
        start_address = pointer_request.base_address
        if isinstance(start_address, str):
            try:
                start_address = int(start_address, 0)
            except ValueError:
                return None
        results = PointerChainResult()
        deref_address = self.read_memory(start_address, pointer_type)
        if deref_address is None:
            return None
        results.pointer_chain.append(deref_address)
        offsets = pointer_request.offsets_list
        for index, offset in enumerate(offsets):
            if deref_address == 0:
                results.pointer_chain.append(0)
                continue
            offset_address = deref_address + offset
            if index != len(offsets) - 1:
                deref_address = self.read_memory(offset_address, pointer_type)
                if deref_address is None:
                    deref_address = 0
            else:
                deref_address = offset_address
            results.pointer_chain.append(deref_address)
        return results

    # --- expressions ---
    def examine_expression(self, expression: str):
        self.calls.append(("examine_expression", expression))
        if expression in self.symbols:
            return tuple_examine_expression(*self.symbols[expression])
        return tuple_examine_expression(None, None, None)

    def execute_func_temporary_interruption(self, func, *args, **kwargs):
        self.calls.append(("temporary_interruption",))
        return func(*args, **kwargs)


class FakeUtils:
    def __init__(self, processes=None) -> None:
        self.processes = processes or [
            ("100", "kazah", "sleep"),
            ("200", "kazah", "chrome"),
            ("201", "kazah", "chrome"),
            ("300", "root", "systemd"),
        ]
        self.module_dict = {
            "libc.so.6": "0x7f0000000000",
            "a.out": "0x400000",
        }
        self.regions = [
            (
                "0000000000400000",
                "0000000000401000",
                "r-xp",
                "00000000",
                "08:01",
                "123",
                "/usr/bin/sleep",
            ),
            (
                "00007f0000000000",
                "00007f0000100000",
                "r-xp",
                "00000000",
                "08:01",
                "456",
                "/usr/lib/libc.so.6",
            ),
            (
                "00007f0000100000",
                "00007f0000200000",
                "rw-p",
                "000f0000",
                "08:01",
                "456",
                "/usr/lib/libc.so.6",
            ),
            ("00007ffff0000000", "00007ffff0010000", "rw-p", "00000000", "00:00", "0", ""),
        ]

    def get_process_list(self):
        return list(self.processes)

    def search_processes(self, name_or_pid):
        needle = str(name_or_pid).lower()
        return [
            (pid, user, name)
            for pid, user, name in self.processes
            if needle in name.lower() or needle == pid
        ]

    def get_process_name(self, pid):
        for pid_str, _user, name in self.processes:
            if pid_str == str(pid):
                return name
        return ""

    def get_module_dict(self, pid_or_regions):
        return dict(self.module_dict)

    def get_regions(self, pid):
        return list(self.regions)

    def get_region_info(self, pid, address):
        if isinstance(address, str):
            address = int(address, 0)
        for index, (start, end, perms, _offset, _dev, _inode, path) in enumerate(self.regions):
            if int(start, 16) <= address < int(end, 16):
                return tuple_region_info(
                    start, end, perms, path.rsplit("/", 1)[-1] if path else "", index
                )
        return None


def make_fake_pince(**extra) -> SimpleNamespace:
    """A PinceRuntime stand-in for unit tests."""
    return SimpleNamespace(
        debugcore=FakeDebugcore(), utils=FakeUtils(), typedefs=FakeTypedefs(), **extra
    )
