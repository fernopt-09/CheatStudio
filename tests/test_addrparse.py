"""Unit tests for smart address parsing (numeric / module+offset / gdb expression)."""

import pytest

from cheatstudio.errors import CheatStudioError
from cheatstudio.utils.addrparse import parse_numeric, resolve_address
from fakes import make_fake_pince


@pytest.fixture
def pince():
    pince = make_fake_pince()
    pince.debugcore.currentpid = 100
    pince.debugcore.inferior_status = 2
    pince.utils.module_dict = {"libc.so.6": "0x7f0000000000", "a.out": "0x400000"}
    pince.debugcore.symbols = {
        "main": ("...", "0x401234", "main"),
        "$rip+8": ("...", "0x7ffff0000008", None),
    }
    return pince


def test_parse_numeric():
    assert parse_numeric("0x7fff") == 0x7FFF
    assert parse_numeric("0X10") == 0x10
    assert parse_numeric("123456") == 123456
    assert parse_numeric("-5") is None
    assert parse_numeric("deadbeef") is None  # hex needs the 0x prefix
    assert parse_numeric("") is None


def test_int_passthrough(pince):
    resolved = resolve_address(0x1000, pince)
    assert resolved.address == 0x1000
    assert resolved.symbol is None


def test_numeric_strings(pince):
    assert resolve_address("0x7fff", pince).address == 0x7FFF
    assert resolve_address("123456", pince).address == 123456


def test_negative_and_empty_are_errors(pince):
    with pytest.raises(CheatStudioError, match="non-negative"):
        resolve_address(-1, pince)
    with pytest.raises(CheatStudioError, match="address is empty"):
        resolve_address("   ", pince)


def test_module_offset_resolves_without_gdb(pince):
    result = resolve_address("libc.so.6+0x1000", pince)
    assert result.address == 0x7F0000001000
    assert result.symbol == "libc.so.6+0x1000"
    gdb_calls = [
        call
        for call in pince.debugcore.calls
        if call[0] in ("examine_expression", "temporary_interruption")
    ]
    assert gdb_calls == []  # /proc/<pid>/maps only, gdb untouched


def test_module_offset_decimal_offset_and_exact_base(pince):
    assert resolve_address("a.out+64", pince).address == 0x400040
    assert resolve_address("a.out+0x0", pince).address == 0x400000


def test_versioned_soname_prefix_matches(pince):
    # "libc.so" matches basename "libc.so.6" via the versioned-soname rule
    assert resolve_address("libc.so+0x10", pince).address == 0x7F0000000010


def test_unknown_module_falls_through_to_gdb(pince):
    # "lib+0x10" must NOT match "libc.so.6" (no dot right after the prefix);
    # gdb evaluation of a nonsense expression fails with a corrective hint.
    with pytest.raises(CheatStudioError, match="could not resolve"):
        resolve_address("lib+0x10", pince)
    with pytest.raises(CheatStudioError, match="could not resolve"):
        resolve_address("nosuch.so+0x10", pince)


def test_gdb_expression_resolves_with_symbol(pince):
    result = resolve_address("main", pince)
    assert result.address == 0x401234
    assert result.symbol == "main"
    assert ("temporary_interruption",) in pince.debugcore.calls
    assert ("examine_expression", "main") in pince.debugcore.calls


def test_register_expression(pince):
    assert resolve_address("$rip+8", pince).address == 0x7FFFF0000008


def test_hex_without_prefix_is_not_silently_numeric(pince):
    with pytest.raises(CheatStudioError):
        resolve_address("deadbeef", pince)
