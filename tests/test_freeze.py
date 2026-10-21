"""Unit tests for the freeze engine and the freeze_* tools (no real libpince)."""

import struct
import time

import pytest

from cheatstudio import freeze as freeze_module
from cheatstudio.errors import CheatStudioError
from cheatstudio.freeze import (
    FREEZE_MANAGER,
    FreezeEntry,
    FreezeManager,
    decode_numeric_value,
    encode_typed_value,
    parse_typed_value,
)
from cheatstudio.session import SESSION
from cheatstudio.state import StateTracker
from cheatstudio.tools import freeze as freeze_tools
from cheatstudio.tools.freeze import (
    _freeze_add,
    _freeze_list,
    _freeze_remove,
    _freeze_set_value,
    _freeze_toggle,
)
from fakes import INFERIOR_STOPPED, make_fake_pince

_BASE = 0x1000


class FakeMem:
    """Fixed-size memory the freeze tick talks to; records every write."""

    def __init__(self, size: int = 0x10000) -> None:
        self.mem = bytearray(size)
        self.writes: list[tuple[int, bytes]] = []
        self.fail_reads_from: int | None = None  # reads at/after this address fail
        self.fail_writes_from: int | None = None  # writes at/after this address fail
        self.closed = False

    def read(self, address: int, size: int) -> bytes:
        if self.closed:
            raise OSError(5, "Input/output error: closed")
        if self.fail_reads_from is not None and address >= self.fail_reads_from:
            return b""
        if address + size > len(self.mem):
            return b""
        return bytes(self.mem[address : address + size])

    def write(self, address: int, data: bytes) -> None:
        if self.closed:
            raise OSError(5, "Input/output error: closed")
        if self.fail_writes_from is not None and address >= self.fail_writes_from:
            raise OSError(5, "Input/output error: simulated write failure")
        if address + len(data) > len(self.mem):
            raise OSError("write past the end")
        self.mem[address : address + len(data)] = data
        self.writes.append((address, bytes(data)))

    def close(self) -> None:
        self.closed = True

    def poke(self, address: int, fmt: str, value) -> None:
        self.mem[address : address + struct.calcsize(fmt)] = struct.pack(fmt, value)

    def peek(self, address: int, fmt: str):
        return struct.unpack_from(fmt, self.mem, address)[0]


@pytest.fixture
def manager():
    """A fresh FreezeManager over a shared FakeMem; worker never auto-started."""
    mem = FakeMem()
    mgr = FreezeManager(tick_interval=0.01, mem_factory=lambda pid: mem)
    yield mgr, mem
    mgr.stop()


# --- typed values -----------------------------------------------------------


def test_parse_numeric_values():
    assert parse_typed_value("int32", 42) == 42
    assert parse_typed_value("int32", "0x10") == 16
    assert parse_typed_value("uint8", 300) == 300  # clamping happens at encode
    assert parse_typed_value("int64", -5) == -5
    assert parse_typed_value("int32", 3.9) == 3  # CE-style truncation
    assert parse_typed_value("float", "2.5") == 2.5
    assert parse_typed_value("double", 7) == 7.0


def test_parse_string_and_bytes():
    assert parse_typed_value("string", "hello") == "hello"
    assert parse_typed_value("bytes", "de ad be ef") == "deadbeef"
    assert parse_typed_value("bytes", [1, 2, 3]) == "010203"


def test_parse_rejects_garbage():
    with pytest.raises(CheatStudioError):
        parse_typed_value("int32", "nope")
    with pytest.raises(CheatStudioError):
        parse_typed_value("int32", True)
    with pytest.raises(CheatStudioError):
        parse_typed_value("string", 42)
    with pytest.raises(CheatStudioError):
        parse_typed_value("bytes", "zzz")
    with pytest.raises(CheatStudioError):
        parse_typed_value("bytes", [])
    with pytest.raises(CheatStudioError):
        parse_typed_value("bool_t", 1)


def test_encode_decode_roundtrip():
    for type_name, fmt in (
        ("int8", "<b"),
        ("uint8", "<B"),
        ("int16", "<h"),
        ("uint16", "<H"),
        ("int32", "<i"),
        ("uint32", "<I"),
        ("int64", "<q"),
        ("uint64", "<Q"),
        ("float", "<f"),
        ("double", "<d"),
    ):
        size = struct.calcsize(fmt)
        assert len(encode_typed_value(type_name, 5)) == size
        raw = encode_typed_value(type_name, 5)
        assert decode_numeric_value(type_name, raw) == pytest.approx(5)
    assert encode_typed_value("string", "hi") == b"hi\x00"
    assert encode_typed_value("bytes", "aabb") == b"\xaa\xbb"


def test_negative_wraps_into_unsigned_like_ce():
    # -1 into uint32 writes ff ff ff ff (two's complement), decoded back as -1
    raw = encode_typed_value("uint32", parse_typed_value("uint32", -1))
    assert raw == b"\xff\xff\xff\xff"
    assert struct.unpack("<i", raw)[0] == -1


# --- registry ----------------------------------------------------------------


def test_registry_crud(manager):
    mgr, _mem = manager
    first = mgr.add(FreezeEntry("hp", "0x1000", 0x1000, "int32", 100))
    second = mgr.add(FreezeEntry("mp", "0x1004", 0x1004, "int32", 50))
    assert first.id == "rec_1" and second.id == "rec_2"
    assert mgr.get("rec_1") is first
    assert len(mgr.entries()) == 2
    assert mgr.stats() == {"total": 2, "enabled": 2, "running": False}

    assert mgr.remove("rec_1") is True
    assert mgr.remove("rec_1") is False
    assert len(mgr.entries()) == 1

    mgr.toggle("rec_2", None)  # flip
    assert mgr.get("rec_2").enabled is False
    mgr.toggle("rec_2", True)
    assert mgr.get("rec_2").enabled is True

    mgr.set_value("rec_2", "0x20")
    assert mgr.get("rec_2").target_value == 32
    with pytest.raises(CheatStudioError):
        mgr.set_value("rec_missing", 1)


def test_replace_entries_keeps_counter(manager):
    mgr, _mem = manager
    mgr.add(FreezeEntry("a", "0x1", 0x1, "int32", 1))
    mgr.replace_entries([FreezeEntry("b", "0x2", 0x2, "int32", 2)])
    assert [entry.id for entry in mgr.entries()] == ["rec_2"]
    mgr.add(FreezeEntry("c", "0x3", 0x3, "int32", 3))
    assert [entry.id for entry in mgr.entries()] == ["rec_2", "rec_3"]


def test_json_roundtrip():
    entry = FreezeEntry(
        description="Player Health",
        address_expr="target+0x40",
        resolved_address=0x7F0000001000,
        type_name="float",
        target_value=99.5,
        offsets=[0x10, 0x20],
        freeze_type="allow_increase",
        enabled=False,
    )
    restored = FreezeEntry.from_json(entry.to_json())
    assert restored == entry


# --- the tick ----------------------------------------------------------------


def test_tick_default_freeze(manager):
    mgr, mem = manager
    mgr.set_target(1234)
    mgr.add(FreezeEntry("hp", "0x1000", 0x1000, "int32", 7777))
    mem.poke(0x1000, "<i", 999)  # game wrote something else
    mgr.tick()
    assert mem.peek(0x1000, "<i") == 7777
    assert mem.writes == [(0x1000, encode_typed_value("int32", 7777))]
    assert mgr.get("rec_1").last_error is None


def test_tick_writes_through_pointer_chain(manager):
    mgr, mem = manager
    mgr.set_target(1234)
    mgr.add(FreezeEntry("deep", "base", _BASE, "int32", 5, offsets=[0x10, 0x20]))
    # base -> [0x1000]=0x2000; +0x10 -> [0x2010]=0x3000; +0x20 -> value at 0x3020
    mem.poke(0x1000, "<Q", 0x2000)
    mem.poke(0x2010, "<Q", 0x3000)
    mgr.tick()
    assert mem.peek(0x3020, "<i") == 5


def test_tick_null_pointer_sets_last_error(manager):
    mgr, mem = manager
    mgr.set_target(1234)
    mgr.add(FreezeEntry("broken", "base", _BASE, "int32", 5, offsets=[0x10]))
    mem.poke(0x1000, "<Q", 0)  # NULL pointer
    mgr.tick()
    assert "NULL pointer" in mgr.get("rec_1").last_error


def test_tick_allow_increase_only_fills_downward(manager):
    mgr, mem = manager
    mgr.set_target(1234)
    mgr.add(FreezeEntry("hp", "0x1000", 0x1000, "int32", 100, freeze_type="allow_increase"))

    mem.poke(0x1000, "<i", 40)  # damaged below the floor -> restored
    mgr.tick()
    assert mem.peek(0x1000, "<i") == 100

    mem.writes.clear()
    mem.poke(0x1000, "<i", 150)  # game buffed past the floor -> untouched
    mgr.tick()
    assert mem.peek(0x1000, "<i") == 150
    assert mem.writes == []

    mem.poke(0x1000, "<i", 100)  # exactly at the floor -> untouched
    mgr.tick()
    assert mem.writes == []


def test_tick_allow_decrease_only_fills_upward(manager):
    mgr, mem = manager
    mgr.set_target(1234)
    mgr.add(FreezeEntry("heat", "0x1000", 0x1000, "float", 50.0, freeze_type="allow_decrease"))

    mem.poke(0x1000, "<f", 80.0)  # above the cap -> pulled down
    mgr.tick()
    assert mem.peek(0x1000, "<f") == pytest.approx(50.0)

    mem.writes.clear()
    mem.poke(0x1000, "<f", 10.0)  # below the cap -> untouched
    mgr.tick()
    assert mem.writes == []


def test_tick_skips_disabled_and_needs_target(manager):
    mgr, mem = manager
    mgr.add(FreezeEntry("off", "0x1000", 0x1000, "int32", 1, enabled=False))
    mgr.tick()  # no target set: nothing happens, no crash
    assert mem.writes == []

    mgr.set_target(1234)
    mgr.tick()  # entry disabled: still nothing
    assert mem.writes == []


def test_tick_survives_memory_errors(manager):
    mgr, mem = manager
    mgr.set_target(1234)
    mgr.add(FreezeEntry("gone", "0x1000", 0x9000, "int32", 1))
    mem.fail_reads_from = 0x8000  # allow_increase must read; the read fails
    mgr.get("rec_1").freeze_type = "allow_increase"
    mgr.tick()
    assert mgr.get("rec_1").last_error is not None
    mgr.get("rec_1").freeze_type = "default"
    mem.fail_reads_from = None
    mem.writes.clear()
    mgr.tick()  # next tick recovers
    assert mgr.get("rec_1").last_error is None


def test_tick_entry_write_error_does_not_break_subsequent_entries(manager):
    mgr, mem = manager
    mgr.set_target(1234)
    # Entry 1 fails write at 0x9000
    mgr.add(FreezeEntry("bad", "0x9000", 0x9000, "int32", 1))
    # Entry 2 should succeed at 0x1000
    mgr.add(FreezeEntry("good", "0x1000", 0x1000, "int32", 999))
    mem.fail_writes_from = 0x8000

    mgr.tick()

    assert mgr.get("rec_1").last_error is not None
    assert mgr.get("rec_2").last_error is None
    assert mem.peek(0x1000, "<i") == 999
    assert not mem.closed


def test_worker_applies_until_stopped(manager):
    mgr, mem = manager
    mgr.set_target(1234)
    mgr.add(FreezeEntry("hp", "0x1000", 0x1000, "int32", 31337))
    mgr.start()
    assert mgr.is_running()
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline and mem.peek(0x1000, "<i") != 31337:
        time.sleep(0.005)
    assert mem.peek(0x1000, "<i") == 31337
    mgr.stop()
    assert not mgr.is_running()
    writes_after_stop = len(mem.writes)
    time.sleep(0.05)
    assert len(mem.writes) == writes_after_stop  # worker really stopped


def test_worker_restarts_after_stop(manager):
    mgr, _mem = manager
    mgr.start()
    mgr.stop()
    mgr.start()
    assert mgr.is_running()
    mgr.stop()


# --- reset hook (registered on the global STATE at import) --------------------


def test_process_change_hook_clears_registry_and_stops_worker():
    mem = FakeMem()
    mgr = FreezeManager(tick_interval=0.01, mem_factory=lambda pid: mem)
    mgr.set_target(1234)
    mgr.add(FreezeEntry("hp", "0x1000", 0x1000, "int32", 1))
    mgr.start()
    assert mgr.is_running()

    saved = freeze_module.FREEZE_MANAGER
    freeze_module.FREEZE_MANAGER = mgr
    try:
        from cheatstudio.state import STATE

        STATE.reset_for_process_change()  # also fires the scanner hook (no-op here)
    finally:
        freeze_module.FREEZE_MANAGER = saved

    assert not mgr.is_running()
    assert mgr.stats()["total"] == 0


# --- freeze_* tools ------------------------------------------------------------


@pytest.fixture
def tool_env(monkeypatch):
    pince = make_fake_pince()
    pince.debugcore.currentpid = 100
    pince.debugcore.inferior_status = INFERIOR_STOPPED
    pince.debugcore.symbols["&counter"] = ("0x7f0000001000", "0x7f0000001000", "counter")
    mem = FakeMem()
    mgr = FreezeManager(tick_interval=0.01, mem_factory=lambda pid: mem)
    monkeypatch.setattr(freeze_tools, "FREEZE_MANAGER", mgr)
    monkeypatch.setattr(freeze_tools, "STATE", StateTracker())
    monkeypatch.setattr(SESSION, "pince", pince, raising=False)
    yield pince, mgr, mem
    mgr.stop()


def test_freeze_add_resolves_and_starts(tool_env):
    pince, mgr, _mem = tool_env
    result = _freeze_add(pince, addr="&counter", type="int32", value=7777, description="Counter")
    assert result["success"] is True
    assert result["id"] == "rec_1"
    assert result["address"] == hex(0x7F0000001000)
    assert result["symbol"] == "counter"
    assert result["freeze_type"] == "default"
    entry = mgr.get(result["id"])
    assert entry.target_value == 7777
    assert entry.enabled is True
    assert mgr.stats()["running"] is True  # worker started for the live target
    assert mgr._pid == 100  # noqa: SLF001 — target wired to the attached pid


def test_freeze_add_with_offsets(tool_env):
    pince, mgr, _mem = tool_env
    result = _freeze_add(
        pince,
        addr="0x1000",
        type="int32",
        value=42,
        offsets=[0x10, 0x20],
        description="Pointer Chain",
    )
    assert result["success"] is True
    assert result["offsets"] == [16, 32]
    entry = mgr.get(result["id"])
    assert entry.offsets == [0x10, 0x20]


def test_freeze_add_without_target_is_rejected(tool_env):
    pince, mgr, _mem = tool_env
    pince.debugcore.currentpid = -1
    result = _freeze_add(pince, addr="0x1000", type="int32", value=1)
    assert result["success"] is False
    assert "attach" in result["corrective_action"].lower()
    assert mgr.stats()["total"] == 0


def test_freeze_add_validates_type_and_freeze_type(tool_env):
    pince, _mgr, _mem = tool_env
    result = _freeze_add(pince, addr="0x1000", type="nope", value=1)
    assert result["success"] is False and "supported types" in result["corrective_action"]
    result = _freeze_add(pince, addr="0x1000", type="int32", value=1, freeze_type="sometimes")
    assert result["success"] is False and "supported freeze types" in result["corrective_action"]
    result = _freeze_add(
        pince, addr="0x1000", type="string", value="x", freeze_type="allow_increase"
    )
    assert result["success"] is False and "numeric" in result["error"]


def test_freeze_list_remove_toggle_set_value(tool_env):
    pince, mgr, _mem = tool_env
    added = _freeze_add(pince, addr="0x1000", type="int32", value=10, description="hp")
    entry_id = added["id"]

    listing = _freeze_list()
    assert listing["count"] == 1
    assert listing["entries"][0]["address"] == hex(0x1000)

    toggled = _freeze_toggle(entry_id, None)
    assert toggled["enabled"] is False
    assert _freeze_toggle(entry_id, True)["enabled"] is True

    changed = _freeze_set_value(entry_id, 42)
    assert changed["value"] == 42
    assert mgr.get(entry_id).target_value == 42

    assert _freeze_remove(entry_id)["success"] is True
    assert _freeze_remove(entry_id)["success"] is False
    assert _freeze_list()["count"] == 0


def test_process_change_hook_registered_on_global_state():
    # freeze.py registers _on_process_change on the real STATE singleton at import.
    from cheatstudio.state import STATE

    assert freeze_module._on_process_change in STATE._reset_hooks  # noqa: SLF001
    FREEZE_MANAGER.add(FreezeEntry("x", "0x1", 0x1, "int32", 1))
    FREEZE_MANAGER.set_target(4242)
    freeze_module._on_process_change()  # what the tracker fires on target switch
    assert FREEZE_MANAGER.stats()["total"] == 0
    assert FREEZE_MANAGER.stats()["running"] is False
