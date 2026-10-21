"""Shared libpince fakes for unit tests (duck-typed against PINCE 0.10.2 APIs).

The value types mirror the real ``libpince.typedefs`` semantics closely enough
for tool logic tests (struct-based encode/decode, read_size rules, zero
termination); the live smoke validates everything against real libpince.
"""

import io
import struct
import time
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
FakeMatchView = namedtuple("FakeMatchView", "index address data_type match_info stored_value")
tuple_breakpoint_info = namedtuple(
    "tuple_breakpoint_info",
    "number breakpoint_type disp enabled address size on_hit hit_count enable_count condition",
)


class BREAKPOINT_TYPE:
    HARDWARE = 1
    SOFTWARE = 2


class WATCHPOINT_TYPE:
    WRITE_ONLY = 1
    READ_ONLY = 2
    BOTH = 3


class BREAKPOINT_ON_HIT:
    BREAK = 1
    FIND_CODE = 2
    FIND_ADDR = 3
    TRACE = 4


class BREAKPOINT_MODIFY:
    CONDITION = 1
    ENABLE = 2
    DISABLE = 3
    ENABLE_ONCE = 4
    ENABLE_COUNT = 5
    ENABLE_DELETE = 6


_ON_HIT_TEXT = {
    BREAKPOINT_ON_HIT.BREAK: "Break",
    BREAKPOINT_ON_HIT.FIND_CODE: "Find Code",
    BREAKPOINT_ON_HIT.FIND_ADDR: "Find Address",
    BREAKPOINT_ON_HIT.TRACE: "Trace",
}
_HARDWARE_SLOTS = 4  # x86 debug registers

# --- capstone/keystone fakes (T9) ------------------------------------------

FakeInsn = namedtuple("FakeInsn", "address size mnemonic op_str bytes")

_MNEMONIC_BY_BYTE = {0x89: "mov", 0x03: "add", 0x90: "nop", 0xFF: "inc", 0xC3: "ret"}


class FakeCapstone:
    """Decodes a fixed 2-byte-per-instruction stream deterministically.

    The first byte picks the mnemonic, the second is padding. disasm() yields
    FakeInsn records (with bytes), disasm_lite() yields the classic
    (address, size, mnemonic, op_str) tuples.
    """

    def _decode(self, code, address):
        for index in range(0, len(code) - 1, 2):
            chunk = code[index : index + 2]
            yield (
                address + index,
                2,
                _MNEMONIC_BY_BYTE.get(chunk[0], "bad"),
                "fake, operands",
                chunk,
            )

    def disasm(self, code, address, count=None):
        for position, record in enumerate(self._decode(code, address)):
            addr, size, mnemonic, op_str, chunk = record
            if count is not None and position >= count:
                return
            yield FakeInsn(addr, size, mnemonic, op_str, chunk)

    def disasm_lite(self, code, address, count=None):
        for position, record in enumerate(self._decode(code, address)):
            if count is not None and position >= count:
                return
            yield record[:4]


class FakeKeystoneResult:
    def __init__(self) -> None:
        self.result: tuple[list[int], int] | None = ([0x90, 0x90], 2)

    def __call__(self, instructions, address):
        if self.result is None:
            raise FakeKsError("invalid instruction")
        return self.result


class FakeKsError(Exception):
    pass


FAKE_KS = FakeKeystoneResult()


def fake_assemble(instructions, address, inferior_arch):
    return FAKE_KS(instructions, address)


class SCAN_INDEX:
    INT_ANY = 0
    INT8 = 1
    INT16 = 2
    INT32 = 3
    INT64 = 4
    FLOAT_ANY = 5
    FLOAT32 = 6
    FLOAT64 = 7
    ANY = 8
    STRING = 9
    AOB = 10


class SCAN_TYPE:
    EXACT = 0
    NOT = 1
    INCREASED = 2
    INCREASED_BY = 3
    DECREASED = 4
    DECREASED_BY = 5
    LESS = 6
    MORE = 7
    BETWEEN = 8
    CHANGED = 9
    UNCHANGED = 10
    UNKNOWN = 11


class DataType:
    ANYINTEGER = 0
    INTEGER8 = 1
    INTEGER16 = 2
    INTEGER32 = 3
    INTEGER64 = 4
    ANYFLOAT = 5
    FLOAT32 = 6
    FLOAT64 = 7
    ANYNUMBER = 8
    STRING = 9
    BYTEARRAY = 10


class MatchType:
    MATCHEQUALTO = 0
    MATCHNOTEQUALTO = 1
    MATCHINCREASED = 2
    MATCHINCREASEDBY = 3
    MATCHDECREASED = 4
    MATCHDECREASEDBY = 5
    MATCHLESSTHAN = 6
    MATCHGREATERTHAN = 7
    MATCHRANGE = 8
    MATCHCHANGED = 9
    MATCHNOTCHANGED = 10
    MATCHANY = 11


class FakeLibmemscanError(RuntimeError):
    pass


class FakeFlagsView:
    """Duck-typed MatchFlagsView driven by one (bits, signed, is_float) spec."""

    def __init__(self, bits=32, signed=False, is_float=False) -> None:
        self.bits, self.signed, self.is_float = bits, signed, is_float

    def _int(self, bits: int) -> bool:
        return not self.is_float and self.bits == bits

    def has_int8(self) -> bool:
        return self._int(8) and self.signed

    def has_uint8(self) -> bool:
        return self._int(8) and not self.signed

    def has_int16(self) -> bool:
        return self._int(16) and self.signed

    def has_uint16(self) -> bool:
        return self._int(16) and not self.signed

    def has_int32(self) -> bool:
        return self._int(32) and self.signed

    def has_uint32(self) -> bool:
        return self._int(32) and not self.signed

    def has_int64(self) -> bool:
        return self._int(64) and self.signed

    def has_uint64(self) -> bool:
        return self._int(64) and not self.signed

    def has_float32(self) -> bool:
        return self.is_float and self.bits == 32

    def has_float64(self) -> bool:
        return self.is_float and self.bits == 64

    def is_signed_integer_only(self) -> bool:
        return self.signed and not self.is_float


class FakeValue:
    """Duck-typed ctypes Value: every union member mirrors the stored value."""

    def __init__(self, value) -> None:
        self.data = SimpleNamespace(
            int8_value=value,
            uint8_value=value,
            int16_value=value,
            uint16_value=value,
            int32_value=value,
            uint32_value=value,
            int64_value=value,
            uint64_value=value,
            float32_value=value,
            float64_value=value,
        )


_FAKE_DT_SPECS = {
    DataType.ANYINTEGER: (32, False, False),
    DataType.INTEGER8: (8, True, False),
    DataType.INTEGER16: (16, True, False),
    DataType.INTEGER32: (32, True, False),
    DataType.INTEGER64: (64, True, False),
    DataType.ANYFLOAT: (32, False, True),
    DataType.FLOAT32: (32, False, True),
    DataType.FLOAT64: (64, False, True),
    DataType.ANYNUMBER: (32, False, False),
}


class FakeMemscan:
    """Mimics libmemscan's Libmemscan singleton over a fake address space.

    First scan filters ``memory_values`` (the whole 'address space'), later
    scans filter the current match set, re-reading fresh values. Attachment
    semantics mirror the real library: attach raises ALREADY_ATTACHED while
    attached, reset() keeps the attachment, detach() drops it.
    """

    def __init__(self) -> None:
        self.calls: list[tuple] = []
        self.attached_pid = None
        self.data_type = None
        self.alignment = 4
        self.stop_flag = False
        self.error_on_scan: Exception | None = None
        self.scan_delay = 0.0
        self.progress = 0.0
        self.memory_values: dict[int, object] = {}
        self._current: list[dict] = []
        self._history: list[list[dict]] = []
        self._scanned = False

    # --- lifecycle ---
    def attach(self, pid):
        if self.attached_pid is not None:
            raise FakeLibmemscanError("attach failed with ALREADY_ATTACHED (3)")
        self.calls.append(("attach", pid))
        self.attached_pid = pid

    def detach(self):
        self.calls.append(("detach",))
        self.attached_pid = None

    def reset(self):
        self.calls.append(("reset",))
        self._current = []
        self._history = []
        self._scanned = False
        self.stop_flag = False
        self.progress = 0.0

    def set_data_type(self, data_type):
        self.calls.append(("set_data_type", data_type))
        self.data_type = data_type

    def set_alignment(self, alignment):
        self.calls.append(("set_alignment", alignment))
        self.alignment = alignment

    def set_stop_flag(self, stop):
        self.calls.append(("set_stop_flag", stop))
        self.stop_flag = stop

    # --- scanning ---
    def _simulate_work(self) -> None:
        if self.scan_delay:
            deadline = time.monotonic() + self.scan_delay
            while time.monotonic() < deadline:
                if self.stop_flag:
                    break
                time.sleep(0.001)

    def snapshot(self):
        self.calls.append(("snapshot",))
        self._simulate_work()
        self._history.append(self._current)
        self._current = [
            {"address": address, "value": value, "prev": value}
            for address, value in self.memory_values.items()
        ]
        self._scanned = True
        self.progress = 1.0

    def scan(self, match_type, value1=None, value2=None):
        self.calls.append(("scan", match_type, value1, value2))
        self._simulate_work()
        if self.error_on_scan is not None:
            raise self.error_on_scan
        if not self._scanned:
            source = [
                {"address": address, "value": value, "prev": value}
                for address, value in self.memory_values.items()
            ]
        else:
            source = self._current
        self._history.append(self._current)
        self._scanned = True
        self.progress = 1.0
        if self.stop_flag:
            self._current = source  # aborted scan keeps what it gathered
            return
        # libmemscan re-reads the target on every scan: fresh value, previous
        # value becomes 'prev' for the delta/changed filters.
        refreshed = [
            {
                "address": entry["address"],
                "value": self.memory_values.get(entry["address"], entry["value"]),
                "prev": entry["value"],
            }
            for entry in source
        ]
        self._current = [
            entry for entry in refreshed if self._matches(entry, match_type, value1, value2)
        ]

    @staticmethod
    def _matches(entry: dict, match_type, value1, value2) -> bool:
        value, prev = entry["value"], entry["prev"]
        if match_type == MatchType.MATCHEQUALTO:
            return value == value1
        if match_type == MatchType.MATCHNOTEQUALTO:
            return value != value1
        if match_type == MatchType.MATCHGREATERTHAN:
            return value > value1
        if match_type == MatchType.MATCHLESSTHAN:
            return value < value1
        if match_type == MatchType.MATCHRANGE:
            return value1 <= value <= value2
        if match_type == MatchType.MATCHCHANGED:
            return value != prev
        if match_type == MatchType.MATCHNOTCHANGED:
            return value == prev
        if match_type == MatchType.MATCHINCREASED:
            return value > prev
        if match_type == MatchType.MATCHDECREASED:
            return value < prev
        if match_type == MatchType.MATCHINCREASEDBY:
            return value - prev == value1
        if match_type == MatchType.MATCHDECREASEDBY:
            return prev - value == value1
        if match_type == MatchType.MATCHANY:
            return True
        raise FakeLibmemscanError(f"unsupported match type {match_type}")

    def undo_scan(self):
        self.calls.append(("undo_scan",))
        if not self._history:
            raise FakeLibmemscanError("nothing to undo")
        self._current = self._history.pop()

    # --- results ---
    def get_match_count(self):
        return len(self._current)

    def matches(self):
        spec = _FAKE_DT_SPECS.get(self.data_type, (32, False, False))
        is_variable = self.data_type in (DataType.STRING, DataType.BYTEARRAY)
        for index, entry in enumerate(self._current):
            if is_variable:
                stored = str(entry["value"]).encode()
            else:
                stored = FakeValue(entry["value"])
            yield FakeMatchView(
                index=index,
                address=entry["address"],
                data_type=self.data_type,
                match_info=FakeFlagsView(*spec),
                stored_value=stored,
            )

    def get_scan_progress(self):
        return self.progress


class FakeScancore:
    """Mirrors libpince.scancore: the memscan singleton + the two mapping dicts."""

    def __init__(self) -> None:
        self.memscan = FakeMemscan()
        self.scan_index_to_memscan_dict = {
            SCAN_INDEX.INT_ANY: DataType.ANYINTEGER,
            SCAN_INDEX.INT8: DataType.INTEGER8,
            SCAN_INDEX.INT16: DataType.INTEGER16,
            SCAN_INDEX.INT32: DataType.INTEGER32,
            SCAN_INDEX.INT64: DataType.INTEGER64,
            SCAN_INDEX.FLOAT_ANY: DataType.ANYFLOAT,
            SCAN_INDEX.FLOAT32: DataType.FLOAT32,
            SCAN_INDEX.FLOAT64: DataType.FLOAT64,
            SCAN_INDEX.ANY: DataType.ANYNUMBER,
            SCAN_INDEX.STRING: DataType.STRING,
            SCAN_INDEX.AOB: DataType.BYTEARRAY,
        }
        self.scan_type_to_memscan_dict = {
            SCAN_TYPE.EXACT: MatchType.MATCHEQUALTO,
            SCAN_TYPE.NOT: MatchType.MATCHNOTEQUALTO,
            SCAN_TYPE.INCREASED: MatchType.MATCHINCREASED,
            SCAN_TYPE.INCREASED_BY: MatchType.MATCHINCREASEDBY,
            SCAN_TYPE.DECREASED: MatchType.MATCHDECREASED,
            SCAN_TYPE.DECREASED_BY: MatchType.MATCHDECREASEDBY,
            SCAN_TYPE.LESS: MatchType.MATCHLESSTHAN,
            SCAN_TYPE.MORE: MatchType.MATCHGREATERTHAN,
            SCAN_TYPE.BETWEEN: MatchType.MATCHRANGE,
            SCAN_TYPE.CHANGED: MatchType.MATCHCHANGED,
            SCAN_TYPE.UNCHANGED: MatchType.MATCHNOTCHANGED,
            SCAN_TYPE.UNKNOWN: MatchType.MATCHANY,
        }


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


class FakeSpeedhackModule:
    """Duck-typed libpince.speedhack module namespace."""

    def __init__(self) -> None:
        self.linux = FakeSpeedhack("Linux")
        self.wine = FakeSpeedhack("Wine")
        self.LinuxSpeedhack = lambda: self.linux
        self.WineSpeedhack = lambda: self.wine


class FakeTypedefs:
    VALUE_REPR = VALUE_REPR
    INFERIOR_ARCH = INFERIOR_ARCH
    SCAN_INDEX = SCAN_INDEX
    SCAN_TYPE = SCAN_TYPE
    IntegerValueType = FakeIntegerValueType
    FloatValueType = FakeFloatValueType
    StringValueType = FakeStringValueType
    PointerChainRequest = PointerChainRequest
    PointerChainResult = PointerChainResult
    BREAKPOINT_TYPE = BREAKPOINT_TYPE
    WATCHPOINT_TYPE = WATCHPOINT_TYPE
    BREAKPOINT_ON_HIT = BREAKPOINT_ON_HIT
    BREAKPOINT_MODIFY = BREAKPOINT_MODIFY


class FakeMemFile(io.BytesIO):
    """BytesIO that survives `with` blocks: the tools close /proc/<pid>/mem
    handles after use, but the fake is shared across a whole test."""

    def close(self) -> None:  # noqa: D102 — deliberately a no-op
        pass


class FakeSpeedhack:
    """Duck-typed libpince speedhack: installs on first set_speed."""

    def __init__(self, kind: str = "Linux") -> None:
        self.kind = kind
        self.speeds: list[float] = []
        self.result = True
        self.installed = False
        self.resets = 0

    def is_installed(self):
        return self.installed

    def set_speed(self, speed):
        self.speeds.append(float(speed))
        if self.result:
            self.installed = True
        return self.result

    def reset(self):
        self.resets += 1
        self.installed = False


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
        # --- debug (T8) ---
        self.breakpoint_on_hit_dict: dict[str, int] = {}
        self.chained_breakpoints: list[list[int]] = []
        self._breakpoint_seq = 0
        self._breakpoints: dict[str, dict] = {}
        self.registers = {
            "rax": "0x1000",
            "rbx": "0x0",
            "rcx": "0x10",
            "rdx": "0x3e8",
            "rsi": "0x0",
            "rdi": "0x1",
            "rbp": "0x7ffd00000000",
            "rsp": "0x7ffdffffe000",
            "rip": "0x40119b",
            "rflags": "0x246",
        }
        self.float_registers = {"xmm0": "(float)1.0, 2.0, 3.0, 4.0"}
        self.stacktrace = [["0x40123b <main>", "0x7ffdffffdfe0(rsp+0x0)"]]
        self.track_info: object = {}  # get_track_watchpoint_info returns this verbatim
        self.track_was_interrupted = False
        # --- disasm/patch/alloc/inject (T9) ---
        self.current_process_identity = (-1, "start-time")
        self._modified_instructions: dict[int, str] = {}
        self._allocations: dict[str, tuple[int, int]] = {}
        self._caves: dict[str, tuple[int, int]] = {}
        self._alloc_cursor = 0x6000000
        self._cave_cursor = 0x5000000
        self.inject_result = True
        self.inject_calls: list[str] = []
        self.send_command_calls: list[str] = []
        self.send_command_result: object = "fake gdb output"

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
            self.current_process_identity = (pid, "start-time")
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

    # --- pattern scan ---
    def aob_scan(self, pattern, writable=None, executable=None, limit=1000):
        self.calls.append(("aob_scan", pattern, writable, executable, limit))
        return list(getattr(self, "aob_hits", []))[:limit]

    # --- debug (T8) ---
    def read_registers(self):
        self.calls.append(("read_registers",))
        return dict(self.registers)

    def read_float_registers(self):
        self.calls.append(("read_float_registers",))
        return dict(self.float_registers)

    def get_stacktrace_info(self):
        self.calls.append(("get_stacktrace_info",))
        return [list(frame) for frame in self.stacktrace]

    def _bp_record(self, expression, breakpoint_type, on_hit, size):
        self._breakpoint_seq += 1
        number = str(self._breakpoint_seq)
        self._breakpoints[number] = {
            "expr": expression,
            "type": "hw breakpoint"
            if breakpoint_type == BREAKPOINT_TYPE.HARDWARE
            else "hw-watchpoint"
            if size > 1
            else "breakpoint",
            "enabled": "y",
            "address": expression,
            "size": size,
            "on_hit": on_hit,
            "times": 0,
            "cond": "",
        }
        self.breakpoint_on_hit_dict[number] = on_hit
        return number

    def add_breakpoint(self, expression, breakpoint_type=BREAKPOINT_TYPE.HARDWARE, on_hit=1):
        self.calls.append(("add_breakpoint", expression, breakpoint_type))
        if isinstance(expression, str):
            try:
                int(expression, 0)
            except ValueError:
                if expression not in self.symbols:
                    return None
        for record in self._breakpoints.values():
            if record["expr"] == expression and record["enabled"] == "y":
                return None  # duplicate in range, mirrors libpince
        return int(self._bp_record(expression, breakpoint_type, on_hit, 1))

    def add_watchpoint(self, expression, length=4, watchpoint_type=3, on_hit=1):
        self.calls.append(("add_watchpoint", expression, length, watchpoint_type))
        slots = max(1, (int(length) + 7) // 8)  # libpince splits into 8-byte chunks
        used = sum(1 for record in self._breakpoints.values() if record["type"].startswith("hw"))
        if used + slots > _HARDWARE_SLOTS:  # mirrors hardware_breakpoint_available()
            return None
        numbers = [
            self._bp_record(expression, BREAKPOINT_TYPE.HARDWARE, on_hit, min(length, 8))
            for _ in range(slots)
        ]
        if slots > 1:
            self.chained_breakpoints.append([int(number) for number in numbers])
        return numbers

    def get_breakpoint_info(self):
        self.calls.append(("get_breakpoint_info",))
        result = []
        for number, record in self._breakpoints.items():
            result.append(
                tuple_breakpoint_info(
                    number=number,
                    breakpoint_type=record["type"],
                    disp="keep",
                    enabled=record["enabled"],
                    address=record["address"],
                    size=record["size"],
                    on_hit=_ON_HIT_TEXT.get(record["on_hit"], "Unknown"),
                    hit_count=str(record["times"]),
                    enable_count="",
                    condition=record["cond"],
                )
            )
        return result

    def modify_breakpoint(self, breakpoint_number, modify_what, condition=None, count=None):
        self.calls.append(("modify_breakpoint", breakpoint_number, modify_what, condition))
        number = str(breakpoint_number)
        if number not in self._breakpoints:
            return False
        if modify_what == BREAKPOINT_MODIFY.ENABLE:
            self._breakpoints[number]["enabled"] = "y"
        elif modify_what == BREAKPOINT_MODIFY.DISABLE:
            self._breakpoints[number]["enabled"] = "n"
        elif modify_what == BREAKPOINT_MODIFY.CONDITION:
            self._breakpoints[number]["cond"] = condition or ""
        else:
            return False
        return True

    def delete_breakpoint(self, breakpoint_number):
        self.calls.append(("delete_breakpoint", breakpoint_number))
        number = str(breakpoint_number)
        deletion_list = [number]
        chained_index = None
        for index, chain in enumerate(self.chained_breakpoints):
            if int(number) in chain:
                deletion_list = [str(item) for item in chain]
                chained_index = index
                break
        for item in deletion_list:
            if item not in self._breakpoints:
                return False
        for item in deletion_list:
            self._breakpoints.pop(item)
            self.breakpoint_on_hit_dict.pop(item, None)
        if chained_index is not None:
            del self.chained_breakpoints[chained_index]
        return True

    def track_watchpoint(self, expression, length, watchpoint_type):
        self.calls.append(("track_watchpoint", expression, length, watchpoint_type))
        return self.add_watchpoint(
            expression, length, watchpoint_type, on_hit=BREAKPOINT_ON_HIT.FIND_CODE
        )

    def get_track_watchpoint_info(self, watchpoint_list):
        self.calls.append(("get_track_watchpoint_info", list(watchpoint_list)))
        return self.track_info

    # --- disasm / patch journal / allocation / injection (T9) ---
    def _identity_table(self):
        # libpince keys the journal by current_process_identity
        return self._modified_instructions

    def nop_instruction(self, start_address, length):
        self.calls.append(("nop_instruction", start_address, length))
        old = self.mem_read_bytes(start_address, length)
        table = self._identity_table()
        if start_address not in table:
            table[start_address] = old.hex(" ")
        self.mem_write_bytes(start_address, b"\x90" * length)

    def modify_instruction(self, start_address, array_of_bytes):
        self.calls.append(("modify_instruction", start_address, array_of_bytes))
        data = bytes.fromhex(array_of_bytes.replace(" ", ""))
        old = self.mem_read_bytes(start_address, len(data))
        table = self._identity_table()
        if start_address not in table:
            table[start_address] = old.hex(" ")
        self.mem_write_bytes(start_address, data)

    def restore_instruction(self, start_address):
        self.calls.append(("restore_instruction", start_address))
        table = self._identity_table()
        aob = table.pop(start_address, None)
        if aob is None:
            return
        self.mem_write_bytes(start_address, bytes.fromhex(aob.replace(" ", "")))

    def get_modified_instructions(self):
        self.calls.append(("get_modified_instructions",))
        return dict(self._identity_table())

    def mem_read_bytes(self, address, length):
        self.mem.seek(address)
        data = self.mem.read(length)
        if len(data) < length:
            data = data + b"\x00" * (length - len(data))  # journal needs a full snapshot
        return data

    def mem_write_bytes(self, address, data):
        self.mem.seek(address)
        self.mem.write(data)

    def allocate_memory(self, size, name=None):
        self.calls.append(("allocate_memory", size, name))
        if size == 0:
            return 0
        if name is None:
            name = f"auto{len(self._allocations) + 1}"
        self._alloc_cursor += 0x100
        self._allocations[name] = (self._alloc_cursor, size)
        return self._alloc_cursor

    def free_memory(self, name):
        self.calls.append(("free_memory", name))
        return self._allocations.pop(name, None) is not None

    def allocate_cave(self, size, name=None, near=None):
        self.calls.append(("allocate_cave", size, name, near))
        if name is None:
            name = f"auto{len(self._caves) + 1}"
        self._cave_cursor += 0x1000
        self._caves[name] = (self._cave_cursor, size)
        return self._cave_cursor

    def free_cave(self, name):
        self.calls.append(("free_cave", name))
        return self._caves.pop(name, None) is not None

    def inject_so(self, library_path):
        self.calls.append(("inject_so", library_path))
        self.inject_calls.append(library_path)
        return self.inject_result

    def send_command(self, command, **kwargs):
        self.calls.append(("send_command", command, dict(kwargs)))
        self.send_command_calls.append(command)
        return self.send_command_result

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
    cs_64 = FakeCapstone()
    cs_32 = FakeCapstone()
    assemble = staticmethod(fake_assemble)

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
        debugcore=FakeDebugcore(),
        utils=FakeUtils(),
        typedefs=FakeTypedefs(),
        scancore=FakeScancore(),
        speedhack=FakeSpeedhackModule(),
        **extra,
    )
