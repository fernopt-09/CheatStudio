"""Opt-in live E2E matrix: the full cheatstudio tool chain against a real target.

Run with:

    CHEATSTUDIO_LIVE=1 uv run pytest tests/live/test_e2e_matrix.py -v

Drives the real libpince (gdb + libmemscan + capstone + keystone) against the
compiled victim ``tests/live/target`` (built on the fly from ``target.c`` when
missing), walking the whole reverse-engineering cycle:

 1. environment -> create_process -> resume
 2. the CE scan loop: first scan -> write -> narrow -> exact address
 3. freeze -> table export -> baked C trainer verified against the target
 4. find-what-accesses -> disassemble -> nop the store -> frozen -> restore
 5. breakpoint on the store -> registers at the hit -> cleanup
 6. code cave alloc/free -> detach -> clean teardown

Tests share one session and run in file order; a failure early in the chain
fails the later phases with it, which is exactly what an E2E matrix should
report.
"""

import os
import signal
import subprocess
import time
from pathlib import Path

import pytest

from cheatstudio.session import ENGINE_LOCK, SESSION
from cheatstudio.tools.debug import (
    _add_breakpoint,
    _delete_breakpoint,
    _find_what_accesses,
    _get_registers,
)
from cheatstudio.tools.disasm import _assemble, _disassemble
from cheatstudio.tools.environment import _collect
from cheatstudio.tools.freeze import _freeze_add, _freeze_list, _freeze_remove
from cheatstudio.tools.inject import _allocate_memory, _free_memory
from cheatstudio.tools.memory import _read_memory, _write_memory
from cheatstudio.tools.modules import _resolve_expression
from cheatstudio.tools.patch import (
    _list_patches,
    _nop_instruction,
    _restore_instruction,
)
from cheatstudio.tools.process import _create_process, _detach, _run_control
from cheatstudio.tools.scanner import _get_scan_results, _scan_new, _scan_next
from cheatstudio.tools.table import _table_save
from cheatstudio.tools.trainer import _bake_trainer

pytestmark = pytest.mark.skipif(
    not os.environ.get("CHEATSTUDIO_LIVE"),
    reason="opt-in live E2E: set CHEATSTUDIO_LIVE=1 (needs gdb, ptrace privileges)",
)

TARGET_SRC = Path(__file__).parent / "target.c"
TARGET_BIN = Path(__file__).parent / "target"
TABLE_PATH = "/tmp/live_table.json"
TRAINER_PATH = "/tmp/live_trainer"

_WAIT_FOR_HIT = 6.0  # the store fires once per second


def _tool(fn, *args, **kwargs):
    """Run a tool impl under the engine lock and demand success."""
    with ENGINE_LOCK:
        result = fn(*args, **kwargs)
    assert result.get("success") is True, f"{fn.__name__} failed: {result}"
    return result


def _read_counter(pince):
    return _tool(_read_memory, pince, addr="&counter", type="int32")["value"]


def _resume_if_stopped(pince):
    """Resume only when stopped: libpince's create_process may leave the
    inferior status unknown (mapped conservatively to running)."""
    from cheatstudio.state import STATE

    with ENGINE_LOCK:
        state = STATE.snapshot(pince.debugcore).state.value
    if state == "stopped":
        _tool(_run_control, pince, action="resume")
    return state


def _writes_in_window(pince, start, limit):
    """Memory-writing instructions in [start, ...): hw watchpoints trap AFTER
    the write, so the reported pc is the next instruction — the stores live
    just before it (T9 lesson)."""
    window = _tool(_disassemble, pince, addr_or_expr=start, count=limit)["instructions"]

    def writes_memory(insn):
        op = insn["op_str"].lower()
        return "[" in op and op.index("[") < op.index(",")

    return [insn for insn in window if writes_memory(insn)]


@pytest.fixture(scope="module")
def live():
    """Compile the victim once; hold the pid for teardown. Tests drive the tools."""
    if not TARGET_BIN.exists():
        subprocess.run(
            ["cc", "-g", "-O0", str(TARGET_SRC), "-o", str(TARGET_BIN)], check=True
        )
    state: dict = {"pid": None}
    yield state
    pid = state.get("pid")
    if pid is not None:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass  # already gone


# --- phase 1: environment, create_process, resume ------------------------------


def test_01_environment_and_create_process(live):
    report = _collect()
    # debug_privileges may flag non-root+scope1 — the E2E uses create_process,
    # which works without root; every other check must be green
    blocking = [
        check["detail"]
        for check in report["checks"]
        if check["status"] == "error" and check["name"] != "debug_privileges"
    ]
    assert not blocking, blocking
    assert report["checks"]

    with ENGINE_LOCK:
        pince = SESSION.get_pince()
    result = _tool(_create_process, pince, process_path=str(TARGET_BIN))
    live["pid"] = result["pid"]
    live["pince"] = pince

    # libpince's create_process may report the entry-stop with an unknown
    # inferior status (mapped to running): resume only when actually stopped
    state_after = _resume_if_stopped(pince)
    assert state_after in ("running", "stopped")

    counter_expr = _tool(_resolve_expression, pince, expr="&counter")
    live["counter_address"] = counter_expr["address"]


# --- phase 2: the CE scan loop ---------------------------------------------------


def test_02_scan_cycle(live):
    pince = live["pince"]
    # re-anchor the value: the target ticks once per second while we set up
    _tool(_write_memory, pince, addr="&counter", type="int32", value=1000)
    first = _tool(_scan_new, pince, type="int32", scan_type="exact", value=1000)
    assert first["status"] == "completed"
    assert first["match_count"] >= 1

    _tool(_write_memory, pince, addr="&counter", type="int32", value=1337)
    second = _tool(_scan_next, pince, scan_type="exact", value=1337)
    assert second["match_count"] == 1, "the write made &counter unique"

    results = _tool(_get_scan_results, pince)
    assert results["results"][0]["address"] == live["counter_address"]
    assert results["results"][0]["value"] == 1337


# --- phase 3: freeze, table export, baked trainer --------------------------------


def test_03_freeze_table_and_trainer(live):
    pince = live["pince"]
    frozen = _tool(
        _freeze_add, pince, addr="&counter", type="int32", value=7777, description="E2E counter"
    )
    counter_id = frozen["id"]

    _tool(_run_control, pince, action="pause")  # deterministic hold check
    time.sleep(0.3)
    assert _read_counter(pince) == 7777
    _tool(_run_control, pince, action="resume")

    saved = _tool(_table_save, pince, path=TABLE_PATH)
    assert saved["count"] >= 1 and Path(TABLE_PATH).exists()

    baked = _tool(_bake_trainer, pince, output_path=TRAINER_PATH, process_name="target")
    assert baked["entries_baked"] >= 1
    trainer_run = subprocess.run(
        [TRAINER_PATH, "--check"], capture_output=True, text=True, timeout=30
    )
    assert trainer_run.returncode == 0, trainer_run.stdout + trainer_run.stderr
    assert "ok" in trainer_run.stdout

    _tool(_freeze_remove, counter_id)
    assert _freeze_list()["count"] == 0


# --- phase 4: find-what-accesses, disassembly, nop with undo ----------------------


def test_04_find_disassemble_nop_restore(live):
    pince = live["pince"]
    report = _tool(_find_what_accesses, pince, addr="&counter", mode="write", duration=1.5)
    hits = report["hits"]
    assert hits and report["hit_count"] > 0
    pc = hits[0]["pc"]

    top = _tool(_disassemble, pince, addr_or_expr=pc, count=1)["instructions"][0]
    assert top["mnemonic"] in ("mov", "add", "inc")

    asm = _tool(_assemble, pince, instructions="nop; nop", addr=pc)
    assert asm["hex"] == "90 90"

    writers = _writes_in_window(pince, start=hits[0]["previous_pc"], limit=10)
    assert writers, "no memory-writing instruction found near the reported pc"

    for insn in writers:
        _tool(_nop_instruction, pince, addr=insn["address"])
    before = _read_counter(pince)
    time.sleep(2.5)
    assert _read_counter(pince) == before, "counter kept ticking through NOPs"
    assert _list_patches(pince)["count"] == len(writers)

    for insn in writers:
        _tool(_restore_instruction, pince, addr=insn["address"])
    assert _list_patches(pince)["count"] == 0
    start = _read_counter(pince)
    time.sleep(2.5)
    assert _read_counter(pince) > start, "counter did not resume after restore"


# --- phase 5: breakpoint on the store ---------------------------------------------


def test_05_breakpoint_on_store(live):
    pince = live["pince"]
    report = _tool(_find_what_accesses, pince, addr="&counter", mode="write", duration=1.0)
    writers = _writes_in_window(pince, start=report["hits"][0]["previous_pc"], limit=10)
    store = writers[0]["address"]

    bp = _tool(_add_breakpoint, pince, expr=store, type="software")
    # after find_what_accesses the target is already running; resume only if
    # a phase left it stopped
    _resume_if_stopped(pince)
    deadline = time.monotonic() + _WAIT_FOR_HIT
    with ENGINE_LOCK:
        from cheatstudio.state import STATE

        def current_state():
            return STATE.snapshot(pince.debugcore).state.value

        while time.monotonic() < deadline and current_state() != "stopped":
            time.sleep(0.05)
        assert current_state() == "stopped", "breakpoint never hit"

        regs = {"success": False}
        for _ in range(15):  # gdb needs a beat after the trap before the dump
            regs = _get_registers(pince)
            if regs.get("success"):
                break
            time.sleep(0.2)
    assert regs["success"] is True, regs.get("error")
    assert regs["registers"].get("rip") == store, f"rip={regs['registers'].get('rip')}"

    _tool(_delete_breakpoint, pince, id=bp["id"])
    _resume_if_stopped(pince)


# --- phase 6: allocation and clean teardown ----------------------------------------


def test_06_alloc_free_and_detach(live):
    pince = live["pince"]
    cave = _tool(_allocate_memory, pince, size=1024, executable=True, name="e2e_cave")
    assert int(cave["address"], 16) != 0
    freed = _tool(_free_memory, pince, name="e2e_cave")
    assert freed["registry"] == "cave"

    heap = _tool(_allocate_memory, pince, size=256, executable=False, name="e2e_heap")
    assert int(heap["address"], 16) != 0
    freed_heap = _tool(_free_memory, pince, name="e2e_heap")
    assert freed_heap["registry"] == "heap"

    _tool(_detach, pince)
    with ENGINE_LOCK:
        from cheatstudio.state import STATE

        assert STATE.snapshot(pince.debugcore).state.value == "no_target"

    pid = live["pid"]
    try:
        os.kill(pid, 0)
        os.kill(pid, signal.SIGKILL)  # the infinite-loop victim outlives the session
        live["pid"] = None  # killed here; the fixture need not retry
    except ProcessLookupError:
        pass
