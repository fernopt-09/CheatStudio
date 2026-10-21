"""Unit tests for memory tools, run against fakes with a BytesIO /proc/<pid>/mem."""

import struct

import pytest

from cheatstudio.state import StateTracker
from cheatstudio.tools import memory as memory_module
from cheatstudio.tools.memory import (
    _find_pointers,
    _hex_dump,
    _inspect_struct,
    _read_memory,
    _read_pointer_chain,
    _write_memory,
)
from fakes import INFERIOR_RUNNING, INFERIOR_STOPPED, FakeMemFile, make_fake_pince


@pytest.fixture
def mem_env(monkeypatch):
    pince = make_fake_pince()
    pince.debugcore.currentpid = 100
    pince.debugcore.inferior_status = INFERIOR_STOPPED
    monkeypatch.setattr(memory_module, "STATE", StateTracker())
    # /proc/<pid>/mem -> the fake's BytesIO
    monkeypatch.setattr(memory_module, "_open_mem_file", lambda pince, mode: pince.debugcore.mem)
    return pince


class NoStick(FakeMemFile):
    """A memory file that pretends to accept writes but silently discards them."""

    def write(self, data):
        return len(data)


def test_read_int32_single(mem_env):
    mem_env.debugcore.mem_write(0x1000, struct.pack("<i", 42))
    result = _read_memory(mem_env, addr="0x1000", type="int32")
    assert result["success"] is True and result["value"] == 42
    assert result["address"] == hex(0x1000)


def test_read_signed_vs_unsigned(mem_env):
    mem_env.debugcore.mem_write(0x1000, b"\xff\xff\xff\xff")
    assert _read_memory(mem_env, addr="0x1000", type="int32")["value"] == -1
    assert _read_memory(mem_env, addr="0x1000", type="uint32")["value"] == 4294967295


def test_read_all_integer_widths(mem_env):
    dc = mem_env.debugcore
    dc.mem_write(0x2000, b"\x01")
    dc.mem_write(0x2100, struct.pack("<h", -300))
    dc.mem_write(0x2200, struct.pack("<q", -(2**40)))
    assert _read_memory(mem_env, addr="0x2000", type="int8")["value"] == 1
    assert _read_memory(mem_env, addr="0x2100", type="int16")["value"] == -300
    assert _read_memory(mem_env, addr="0x2200", type="int64")["value"] == -(2**40)


def test_read_float_and_double(mem_env):
    dc = mem_env.debugcore
    dc.mem_write(0x1000, struct.pack("<f", 1.5))
    dc.mem_write(0x2000, struct.pack("<d", 2.718281828))
    assert _read_memory(mem_env, addr="0x1000", type="float")["value"] == pytest.approx(1.5)
    double = _read_memory(mem_env, addr="0x2000", type="double")["value"]
    assert double == pytest.approx(2.718281828)


def test_read_numeric_array(mem_env):
    dc = mem_env.debugcore
    dc.mem_write(0x3000, struct.pack("<iii", 7, 8, 9))
    result = _read_memory(mem_env, addr="0x3000", type="int32", count=3)
    assert result["value"] == [7, 8, 9]
    single = _read_memory(mem_env, addr="0x3000", type="int32")
    assert single["value"] == 7 and single["count"] == 1


def test_read_string_zero_terminated(mem_env):
    payload = b"hello\x00world"
    mem_env.debugcore.mem_write(0x4000, payload + b"\x00" * 64)  # utf-8 read_size = length*4
    result = _read_memory(mem_env, addr="0x4000", type="string", count=10)
    assert result["value"] == "hello"


def test_read_bytes(mem_env):
    mem_env.debugcore.mem_write(0x5000, b"\xaa\xbb\xcc")
    result = _read_memory(mem_env, addr="0x5000", type="bytes", count=3)
    assert result["value"] == "aabbcc"
    assert result["values"] == [0xAA, 0xBB, 0xCC]


def test_read_unmapped_memory_is_actionable_error(mem_env):
    result = _read_memory(mem_env, addr="0x7ffffffff000", type="int32")
    assert result["success"] is False
    assert "cannot read memory" in result["error"]
    assert "get_region_info" in result["corrective_action"]


def test_read_unknown_type_lists_supported(mem_env):
    result = _read_memory(mem_env, addr="0x1000", type="int12")
    assert result["success"] is False
    assert "int32" in result["corrective_action"] and "bytes" in result["corrective_action"]


@pytest.mark.parametrize("count", [0, -1, "two", True])
def test_read_invalid_count(mem_env, count):
    result = _read_memory(mem_env, addr="0x1000", type="int32", count=count)
    assert result["success"] is False and "count" in result["error"]


def test_read_array_over_limit(mem_env):
    result = _read_memory(mem_env, addr="0x1000", type="int32", count=5000)
    assert result["success"] is False and "1024" in result["error"]


def test_write_int32(mem_env):
    result = _write_memory(mem_env, addr="0x1000", type="int32", value=1234)
    assert result["success"] is True
    mem_env.debugcore.mem.seek(0x1000)
    assert struct.unpack("<i", mem_env.debugcore.mem.read(4))[0] == 1234


def test_write_numeric_string_value(mem_env):
    _write_memory(mem_env, addr="0x1000", type="int32", value="0x10")
    mem_env.debugcore.mem.seek(0x1000)
    assert struct.unpack("<I", mem_env.debugcore.mem.read(4))[0] == 16


def test_write_negative_value_wraps_via_type(mem_env):
    _write_memory(mem_env, addr="0x1000", type="int32", value=-2)
    mem_env.debugcore.mem.seek(0x1000)
    assert struct.unpack("<i", mem_env.debugcore.mem.read(4))[0] == -2


def test_write_garbage_numeric_string_fails(mem_env):
    result = _write_memory(mem_env, addr="0x1000", type="int32", value="abc")
    assert result["success"] is False and "cannot encode" in result["error"]


def test_write_float_and_string(mem_env):
    _write_memory(mem_env, addr="0x1000", type="float", value=1.5)
    mem_env.debugcore.mem.seek(0x1000)
    assert struct.unpack("<f", mem_env.debugcore.mem.read(4))[0] == pytest.approx(1.5)

    _write_memory(mem_env, addr="0x2000", type="string", value="hi")
    mem_env.debugcore.mem.seek(0x2000)
    assert mem_env.debugcore.mem.read(3) == b"hi\x00"  # zero terminator added


def test_write_bytes_hex_and_list(mem_env):
    _write_memory(mem_env, addr="0x1000", type="bytes", value="aabbcc")
    mem_env.debugcore.mem.seek(0x1000)
    assert mem_env.debugcore.mem.read(3) == b"\xaa\xbb\xcc"

    _write_memory(mem_env, addr="0x1100", type="bytes", value=[1, 2, 3])
    mem_env.debugcore.mem.seek(0x1100)
    assert mem_env.debugcore.mem.read(3) == b"\x01\x02\x03"


def test_write_empty_bytes_fails(mem_env):
    result = _write_memory(mem_env, addr="0x1000", type="bytes", value="")
    assert result["success"] is False and "empty" in result["error"]


def test_write_os_error_is_actionable(mem_env, monkeypatch):
    def broken_open(pince, mode):
        raise OSError("Input/output error")

    monkeypatch.setattr(memory_module, "_open_mem_file", broken_open)
    result = _write_memory(mem_env, addr="0x1000", type="int32", value=1)
    assert result["success"] is False
    assert "get_region_info" in result["corrective_action"]
    assert "sudo" in result["corrective_action"]


def test_write_silent_failure_detected_by_read_back(mem_env, monkeypatch):
    # Zero-filled backing store: reads succeed but never reflect the write.
    black_hole = NoStick(b"\x00" * 0x2000)
    monkeypatch.setattr(memory_module, "_open_mem_file", lambda pince, mode: black_hole)
    result = _write_memory(mem_env, addr="0x1000", type="int32", value=1)
    assert result["success"] is False and "did not stick" in result["error"]


def test_pointer_chain_two_steps(mem_env):
    dc = mem_env.debugcore
    dc.mem_write(0x3000, struct.pack("<Q", 0x4000))  # base -> 0x4000
    dc.mem_write(0x4010, struct.pack("<Q", 0x5000))  # *(0x4000+0x10) -> 0x5000
    dc.mem_write(0x5008, struct.pack("<Q", 0xDEAD))

    result = _read_pointer_chain(mem_env, base="0x3000", offsets=[0x10])
    assert result["success"] is True and result["broken"] is False
    assert result["chain"] == [hex(0x4000), hex(0x4010)]  # last offset: added, not deref'd
    assert result["final_address"] == hex(0x4010)
    assert result["value"] == hex(0x5000)  # 8 bytes stored at the final address


def test_pointer_chain_three_steps(mem_env):
    dc = mem_env.debugcore
    dc.mem_write(0x3000, struct.pack("<Q", 0x4000))
    dc.mem_write(0x4010, struct.pack("<Q", 0x5000))
    dc.mem_write(0x5008, struct.pack("<Q", 0x77))

    result = _read_pointer_chain(mem_env, base="0x3000", offsets=[0x10, 0x8])
    assert result["chain"] == [hex(0x4000), hex(0x5000), hex(0x5008)]
    assert result["value"] == hex(0x77)


def test_pointer_chain_null_base(mem_env):
    dc = mem_env.debugcore
    dc.mem_write(0x3000, struct.pack("<Q", 0))
    result = _read_pointer_chain(mem_env, base="0x3000", offsets=[0x10])
    assert result["broken"] is True
    assert result["broken_at_offset"] is None
    assert "base pointer is NULL" in result["message"]


def test_pointer_chain_null_in_the_middle(mem_env):
    dc = mem_env.debugcore
    dc.mem_write(0x3000, struct.pack("<Q", 0x4000))
    dc.mem_write(0x4000, struct.pack("<Q", 0))  # *(0x4000+0x0) is NULL
    result = _read_pointer_chain(mem_env, base="0x3000", offsets=[0x0, 0x8])
    assert result["broken"] is True
    assert result["broken_at_offset"] == 0x0
    assert "NULL pointer is stored at offset" in result["message"]


def test_pointer_chain_unreadable_base(mem_env):
    result = _read_pointer_chain(mem_env, base="0x7ffffffff000")
    assert result["success"] is False and "unreadable" in result["error"]


def test_pointer_chain_works_while_running(mem_env):
    mem_env.debugcore.inferior_status = INFERIOR_RUNNING
    mem_env.debugcore.mem_write(0x3000, struct.pack("<Q", 0x4000))
    result = _read_pointer_chain(mem_env, base="0x3000")
    assert result["success"] is True  # pure /proc/pid/mem, no gdb


def test_hex_dump_format(mem_env):
    payload = bytes(range(32))
    mem_env.debugcore.mem_write(0x7000, payload)
    result = _hex_dump(mem_env, addr="0x7000", length=32)
    lines = result["dump"].splitlines()
    assert len(lines) == 2
    first = lines[0]
    assert first.startswith(f"{0x7000:016x}")
    assert "00 01 02 03" in first
    assert "|................" in first or "|" in first
    assert result["hex"] == payload.hex()
    assert result["length_read"] == 32 and result["truncated_by_region"] is False


def test_hex_dump_ascii_column(mem_env):
    mem_env.debugcore.mem_write(0x7000, b"Hello,PINCE!\x00\x01")
    result = _hex_dump(mem_env, addr="0x7000", length=16)
    assert "|Hello,PINCE!..|" in result["dump"]


def test_hex_dump_partial_and_capped(mem_env):
    mem_env.debugcore.mem_write(0x7000, b"short")
    result = _hex_dump(mem_env, addr="0x7000", length=64)
    assert result["truncated_by_region"] is True and result["length_read"] == 5

    huge = _hex_dump(mem_env, addr="0x7000", length=10**6)
    assert huge["length_requested"] == 8192  # capped, no crash


def test_hex_dump_unmapped(mem_env):
    result = _hex_dump(mem_env, addr="0x7ffffffff000")
    assert result["success"] is False and "cannot read memory" in result["error"]


def test_hex_dump_invalid_length(mem_env):
    result = _hex_dump(mem_env, addr="0x1000", length=0)
    assert result["success"] is False and "length" in result["error"]


def test_module_offset_address_in_tools(mem_env):
    mem_env.utils.module_dict = {"a.out": "0x400000"}
    mem_env.debugcore.mem_write(0x400040, struct.pack("<i", 99))
    result = _read_memory(mem_env, addr="a.out+0x40", type="int32")
    assert result["value"] == 99
    assert result["symbol"] == "a.out+0x40"


def test_find_pointers_aligned_success(mem_env):
    # Fake debugcore returns aob_hits
    mem_env.debugcore.aob_hits = [0x5000, 0x5001, 0x5008, 0x5010]
    result = _find_pointers(mem_env, target_addr="0x123456", alignment=8, limit=10)
    assert result["success"] is True
    assert result["target_address"] == hex(0x123456)
    assert result["alignment"] == 8
    # 0x5001 is filtered out by alignment
    assert result["pointers"] == [hex(0x5000), hex(0x5008), hex(0x5010)]
    assert result["count"] == 3
    assert "hint" not in result


def test_find_pointers_no_match_carries_hint(mem_env):
    mem_env.debugcore.aob_hits = []
    result = _find_pointers(mem_env, target_addr="0x123456")
    assert result["success"] is True
    assert result["count"] == 0
    assert result["pointers"] == []
    assert "hint" in result and "find_what_accesses" in result["hint"]


def test_find_pointers_invalid_params(mem_env):
    assert _find_pointers(mem_env, target_addr="0x1000", alignment=0)["success"] is False
    assert _find_pointers(mem_env, target_addr="0x1000", limit=0)["success"] is False


def test_inspect_struct_basic(mem_env):
    # Set up mock memory regions:
    # 0x400000 - 0x500000 r-xp game.exe
    # 0x20000000 - 0x30000000 rw-p [heap]
    mem_env.utils.regions = [
        ("00400000", "00500000", "r-xp", "0", "0", "0", "/usr/bin/game.exe"),
        ("20000000", "30000000", "rw-p", "0", "0", "0", "[heap]"),
    ]

    # Write target string in heap at 0x20001000
    mem_env.debugcore.mem_write(0x20001000, b"Kumo\x00\x00\x00\x00")

    # Set up struct at 0x8000:
    # +0x00: VTable pointer -> 0x401200 (in game.exe r-xp)
    # +0x08: Heap pointer -> 0x20001000 (points to "Kumo")
    # +0x10: Two floats: 100.0, 75.0
    # +0x18: int32: 692, int32: 0
    dc = mem_env.debugcore
    dc.mem_write(0x8000, struct.pack("<Q", 0x401200))
    dc.mem_write(0x8008, struct.pack("<Q", 0x20001000))
    dc.mem_write(0x8010, struct.pack("<ff", 100.0, 75.0))
    dc.mem_write(0x8018, struct.pack("<ii", 692, 0))

    result = _inspect_struct(mem_env, addr="0x8000", size=32, step=8)
    assert result["success"] is True
    assert result["base_address"] == hex(0x8000)
    assert result["field_count"] == 4
    fields = result["fields"]

    # Field 0: VTable
    assert fields[0]["offset"] == "+0x000"
    assert fields[0]["pointer"]["type"] == "vtable/code"
    assert "game.exe" in fields[0]["pointer"]["description"]

    # Field 1: Heap pointer with string preview
    assert fields[1]["offset"] == "+0x008"
    assert fields[1]["pointer"]["type"] == "heap/data"
    assert 'str: "Kumo"' in fields[1]["pointer"]["preview"]

    # Field 2: Floats
    assert fields[2]["offset"] == "+0x010"
    assert fields[2]["floats"] == [100.0, 75.0]

    # Field 3: Int32
    assert fields[3]["offset"] == "+0x018"
    assert fields[3]["int"] == 692

    # Check human-readable ASCII dissection table exists
    assert "dissection" in result
    assert "+0x000" in result["dissection"]
    assert "+0x008" in result["dissection"]
    assert "+0x010" in result["dissection"]
    assert "+0x018" in result["dissection"]


def test_inspect_struct_invalid_params(mem_env):
    assert _inspect_struct(mem_env, addr="0x1000", size=2)["success"] is False
    assert _inspect_struct(mem_env, addr="0x1000", size=32, step=3)["success"] is False


def test_inspect_struct_rodata_vtable_and_rtti_and_true_module_base(mem_env):
    # Multi-segment ELF layout:
    # 0x400000 - 0x401000 r--p (ELF header, offset 0)
    # 0x401000 - 0x450000 r-xp (.text, offset 0x1000)
    # 0x450000 - 0x460000 r--p (.rodata / .data.rel.ro, offset 0x50000) -> VTables live here!
    mem_env.utils.regions = [
        ("00400000", "00401000", "r--p", "00000000", "08:01", "1", "/usr/bin/game.exe"),
        ("00401000", "00450000", "r-xp", "00001000", "08:01", "1", "/usr/bin/game.exe"),
        ("00450000", "00460000", "r--p", "00050000", "08:01", "1", "/usr/bin/game.exe"),
        ("20000000", "30000000", "rw-p", "00000000", "00:00", "0", "[heap]"),
    ]
    dc = mem_env.debugcore
    # Set up Itanium C++ ABI RTTI in .rodata:
    # Mangled name string at 0x450500: "11SquadLeader\x00"
    dc.mem_write(0x450500, b"11SquadLeader\x00")
    # typeinfo struct at 0x450400: [+0: vtable_for_class_type_info, +8: name_ptr=0x450500]
    dc.mem_write(0x450400, struct.pack("<QQ", 0, 0x450500))
    # VTable header at 0x4500f0: [-16: offset_to_top=0, -8: typeinfo_ptr=0x450400]
    # VTable start at 0x450100: [+0: first virtual fn -> 0x401234 in .text]
    dc.mem_write(0x4500F0, struct.pack("<QQQ", 0, 0x450400, 0x401234))

    # Entity object at 0x8000:
    # +0x00: VTable pointer -> 0x450100 (in .rodata r--p, offset from module base = 0x50100)
    # +0x08: Direct code pointer -> 0x402000 (in .text r-xp, offset from module base = 0x2000)
    dc.mem_write(0x8000, struct.pack("<QQ", 0x450100, 0x402000))

    result = _inspect_struct(mem_env, addr="0x8000", size=16, step=8)
    assert result["success"] is True
    f0, f1 = result["fields"]

    # Field 0: VTable in r--p recognized as vtable/code, offset relative to 0x400000 (0x50100),
    # with demangled RTTI class name "SquadLeader"
    assert f0["pointer"]["type"] == "vtable/code"
    assert "game.exe+0x50100" in f0["pointer"]["description"]
    assert f0["pointer"].get("class_name") == "SquadLeader"
    assert "SquadLeader" in f0["pointer"]["description"]

    # Field 1: Code pointer in .text (0x402000) reports offset 0x2000 from module base 0x400000,
    # NOT 0x1000 from .text region start!
    assert f1["pointer"]["type"] == "vtable/code"
    assert "game.exe+0x2000" in f1["pointer"]["description"]


def test_compare_structs_finds_discriminating_offsets(mem_env):
    from cheatstudio.tools.memory import _compare_structs

    dc = mem_env.debugcore
    # Player 1 at 0x8000: team_id=1 at +0x00, hp=100.0 at +0x04
    # Player 2 at 0x8100: team_id=1 at +0x00, hp=80.0 at +0x04
    # Enemy 1  at 0x8200: team_id=2 at +0x00, hp=50.0 at +0x04
    dc.mem_write(0x8000, struct.pack("<if", 1, 100.0))
    dc.mem_write(0x8100, struct.pack("<if", 1, 80.0))
    dc.mem_write(0x8200, struct.pack("<if", 2, 50.0))

    res = _compare_structs(
        mem_env,
        group_a=["0x8000", "0x8100"],
        group_b=["0x8200"],
        size=8,
        step=4,
    )
    assert res["success"] is True
    offsets = {item["offset"]: item for item in res["offsets"]}
    assert offsets["+0x000"]["classification"] == "same_in_a_diff_in_b"
    assert offsets["+0x000"]["group_a_int32"] == [1, 1]
    assert offsets["+0x000"]["group_b_int32"] == [2]
    assert offsets["+0x004"]["classification"] == "varies"

