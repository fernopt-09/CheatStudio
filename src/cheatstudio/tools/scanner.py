"""Value scanning tools on top of libpince's memscan singleton (libmemscan).

Locking model (critical — see docs/pince_functionality_map.md):

- ``ENGINE_LOCK`` guards every mutating/engine call: attach, set_data_type,
  set_alignment, reset, undo_scan, results iteration, aob_scan.
- The long ``scan()``/``snapshot()`` call runs in a daemon worker thread
  WITHOUT ``ENGINE_LOCK``: libmemscan's ``get_scan_progress()`` and
  ``set_stop_flag()`` are thread-safe against a running scan (Zig side), so
  ``get_scan_progress`` and ``stop_scan`` never wait for the scan to finish.
- The worker touches nothing else: it cannot race results/undo/reset because
  those refuse to run while ``ScanManager.is_scanning()``.
- The last known match count is captured by the worker right after the scan
  finishes, so progress polling never reads counters cross-thread.
"""

from __future__ import annotations

import itertools
import logging
import re
import threading

from cheatstudio.errors import CheatStudioError, require_attached, safe_tool
from cheatstudio.session import ENGINE_LOCK, SESSION
from cheatstudio.state import STATE
from cheatstudio.utils.addrparse import parse_numeric

log = logging.getLogger(__name__)

_MAX_RESULTS_LIMIT = 1000
_MAX_AOB_LIMIT = 10000
_MAX_AOB_PATTERN_TOKENS = 4096
_STOP_JOIN_TIMEOUT = 15.0

_TYPE_TO_SCAN_INDEX = {
    "int8": "INT8",
    "int16": "INT16",
    "int32": "INT32",
    "int64": "INT64",
    "float": "FLOAT32",
    "double": "FLOAT64",
    "any_int": "INT_ANY",
    "any_float": "FLOAT_ANY",
    "any": "ANY",
    "string": "STRING",
    "bytes": "AOB",
}
_SCAN_TYPE_TO_ENUM = {
    "exact": "EXACT",
    "not_equal": "NOT",
    "greater": "MORE",
    "less": "LESS",
    "between": "BETWEEN",
    "changed": "CHANGED",
    "unchanged": "UNCHANGED",
    "increased": "INCREASED",
    "decreased": "DECREASED",
    "increased_by": "INCREASED_BY",
    "decreased_by": "DECREASED_BY",
    "unknown": "UNKNOWN",
}
_NO_VALUE_SCAN_TYPES = ("changed", "unchanged", "increased", "decreased", "unknown")
_DELTA_SCAN_TYPES = ("increased_by", "decreased_by")

_AOB_TOKEN_RE = re.compile(r"^(?:\?\??|[0-9a-fA-F]{2})$")


class ScanManager:
    """Lifecycle of the background scan worker around the memscan singleton."""

    def __init__(self) -> None:
        self._worker: threading.Thread | None = None
        self._done = threading.Event()
        self._error: str | None = None
        self._session_active = False  # a scan has run since the last reset
        self._last_count: int | None = None
        self._attached_pid: int | None = None  # libmemscan keeps its own attachment

    def is_scanning(self) -> bool:
        return self._worker is not None and not self._done.is_set()

    def session_active(self) -> bool:
        return self._session_active

    def attached_pid(self) -> int | None:
        return self._attached_pid

    def set_attached_pid(self, pid: int) -> None:
        self._attached_pid = pid

    def last_count(self) -> int | None:
        return self._last_count

    def status(self) -> str:
        if self.is_scanning():
            return "scanning"
        if self._error is not None:
            return "error"
        return "completed" if self._session_active else "idle"

    def start(
        self,
        memscan,
        *,
        snapshot: bool,
        match_type=None,
        value1=None,
        value2=None,
        wait_timeout: float,
    ) -> None:
        """Launch the scan worker. Caller must hold ENGINE_LOCK."""
        if self.is_scanning():
            raise CheatStudioError(
                "a scan is already running",
                "poll get_scan_progress until it completes, or stop_scan to cancel",
            )
        self._error = None
        self._done = threading.Event()
        self._session_active = True
        self._last_count = None
        self._worker = threading.Thread(
            target=self._run,
            args=(memscan, snapshot, match_type, value1, value2),
            daemon=True,
            name="cheatstudio-scan",
        )
        self._worker.start()

    def wait(self, timeout: float) -> bool:
        """Wait for the worker to finish; True if it completed in time."""
        return self._done.wait(timeout)

    def raise_if_error(self) -> None:
        if not self.is_scanning() and self._error is not None:
            raise CheatStudioError(
                f"scan failed: {self._error}",
                "check the value/type combination (scan_type 'unknown' takes no value) "
                "and that a scan session exists (scan_new before scan_next)",
            )

    def reset_state(self) -> None:
        self._worker = None
        self._error = None
        self._session_active = False
        self._last_count = None

    def force_stop_and_reset(self, memscan) -> None:
        """Stop a running scan, drop the stale attachment and reset. ENGINE_LOCK held.

        Used by reset_for_process_change: a stale scan on a dead target would
        poison the next session. libmemscan's reset does not detach, and both
        reset/detach may fail on a half-dead target — every step is best
        effort and the next scan_new re-attaches with an ALREADY_ATTACHED
        fallback anyway.
        """
        if self.is_scanning():
            try:
                memscan.set_stop_flag(True)
            except Exception:  # noqa: BLE001 — best effort, the join is what matters
                log.warning("failed to set the scan stop flag", exc_info=True)
            self._worker.join(timeout=_STOP_JOIN_TIMEOUT)
            if self._worker.is_alive():
                log.error("scan worker ignored the stop flag; memscan left untouched")
                return
        try:
            memscan.reset()
        except Exception:  # noqa: BLE001
            log.warning("memscan.reset failed during process change", exc_info=True)
        try:
            memscan.detach()
        except Exception:  # noqa: BLE001
            log.debug("memscan.detach failed during process change", exc_info=True)
        self.reset_state()
        self._attached_pid = None

    def _run(self, memscan, snapshot: bool, match_type, value1, value2) -> None:
        try:
            if snapshot:
                memscan.snapshot()
            else:
                memscan.scan(match_type, value1, value2)
            self._last_count = memscan.get_match_count()
        except Exception as exc:  # noqa: BLE001 — surfaced through raise_if_error
            self._error = f"{type(exc).__name__}: {exc}"
        finally:
            self._done.set()


SCAN_MANAGER = ScanManager()


def _on_process_change() -> None:
    """reset_for_process_change hook: kill the scan session (ENGINE_LOCK held)."""
    from cheatstudio.session import SESSION

    pince = SESSION.pince
    if pince is None:  # bootstrap never ran — nothing to reset
        return
    SCAN_MANAGER.force_stop_and_reset(pince.scancore.memscan)


STATE.add_reset_hook(_on_process_change)


def register(mcp) -> None:
    @mcp.tool
    def scan_new(
        type: str = "int32",
        scan_type: str = "exact",
        value=None,
        value2=None,
        alignment: int = 4,
        wait_timeout: float = 2.0,
    ) -> dict:
        """Start a fresh value scan (CE 'First Scan').

        type: int8/int16/int32/int64/float/double/any_int/any_float/any/string/bytes
        (or 'unknown' as an alias for scan_type='unknown'). scan_type: exact,
        not_equal, greater, less, between (needs value+value2), changed,
        unchanged, increased, decreased, increased_by/decreased_by (value = delta),
        unknown (snapshot; value ignored). Returns status 'completed' with the
        match count for fast scans, or 'scanning' — then poll get_scan_progress.
        """
        with ENGINE_LOCK:
            return _scan_new(
                SESSION.get_pince(),
                type=type,
                scan_type=scan_type,
                value=value,
                value2=value2,
                alignment=alignment,
                wait_timeout=wait_timeout,
            )

    @mcp.tool
    def scan_next(
        scan_type: str = "exact",
        value=None,
        value2=None,
        wait_timeout: float = 2.0,
    ) -> dict:
        """Refine the previous scan's results (CE 'Next Scan').

        Same scan_type values as scan_new ('unknown' is not valid here).
        Keeps the data type and alignment from the current session.
        """
        with ENGINE_LOCK:
            return _scan_next(
                SESSION.get_pince(),
                scan_type=scan_type,
                value=value,
                value2=value2,
                wait_timeout=wait_timeout,
            )

    @mcp.tool
    def get_scan_progress() -> dict:
        """Poll the running scan: status (idle/scanning/completed/error),
        progress 0.0..1.0 and the match count (once finished).

        Never blocks on a running scan; use stop_scan to cancel.
        """
        return _get_scan_progress(SESSION.get_pince())

    @mcp.tool
    def stop_scan() -> dict:
        """Abort a running scan (sets libmemscan's stop flag; never blocks).

        The worker finishes shortly after; poll get_scan_progress. Partial
        results gathered before the stop remain usable.
        """
        return _stop_scan(SESSION.get_pince())

    @mcp.tool
    def get_scan_results(offset: int = 0, limit: int = 100) -> dict:
        """Paginated scan results: [{address, value, index}].

        total is the full match count; offset/limit page through it (limit
        capped at 1000). Requires a finished scan.
        """
        with ENGINE_LOCK:
            return _get_scan_results(SESSION.get_pince(), offset=offset, limit=limit)

    @mcp.tool
    def scan_undo() -> dict:
        """Undo the last scan_next refinement, restoring the previous result set."""
        with ENGINE_LOCK:
            return _scan_undo(SESSION.get_pince())

    @mcp.tool
    def scan_reset() -> dict:
        """Drop the current scan session entirely (fresh state for scan_new)."""
        with ENGINE_LOCK:
            return _scan_reset(SESSION.get_pince())

    @mcp.tool
    def aob_scan(
        pattern: str,
        writable: bool | None = None,
        executable: bool | None = None,
        limit: int = 1000,
    ) -> dict:
        """Byte-pattern scan: '48 8b 05 ?? ?? ?? ??' ('?'/'??' are wildcards).

        Optional region filters writable/executable. May take seconds on big
        address spaces (pure /proc/pid/mem scan); results are capped by limit.
        """
        with ENGINE_LOCK:
            return _aob_scan(
                SESSION.get_pince(),
                pattern=pattern,
                writable=writable,
                executable=executable,
                limit=limit,
            )


def _attach_memscan(memscan, pid: int) -> None:
    """Attach libmemscan to the target, surviving a stale attachment.

    libmemscan's reset() does not detach, so a leftover attachment raises
    ALREADY_ATTACHED — detach and retry once (verified against PINCE 0.10.2).
    """
    try:
        memscan.attach(pid)
    except Exception as exc:
        if "ALREADY_ATTACHED" not in str(exc):
            raise
        try:
            memscan.detach()
        except Exception:  # noqa: BLE001 — the retry below is what matters
            log.warning("memscan.detach before re-attach failed", exc_info=True)
        memscan.attach(pid)


def _resolve_data_type(pince, type_name: str):
    scan_index_name = _TYPE_TO_SCAN_INDEX.get(type_name)
    if scan_index_name is None:
        raise CheatStudioError(
            f"unknown scan type '{type_name}'",
            f"supported types: {', '.join(_TYPE_TO_SCAN_INDEX)} (+ scan_type 'unknown')",
        )
    member = getattr(pince.typedefs.SCAN_INDEX, scan_index_name)
    data_type = pince.scancore.scan_index_to_memscan_dict.get(member)
    if data_type is None:
        raise CheatStudioError(
            f"scan type '{type_name}' is not supported by this libmemscan build",
            "pick one of the supported types (see scan_new docstring)",
        )
    return data_type


def _resolve_match_type(pince, scan_type_name: str):
    enum_name = _SCAN_TYPE_TO_ENUM.get(scan_type_name)
    if enum_name is None:
        raise CheatStudioError(
            f"unknown scan_type '{scan_type_name}'",
            f"supported scan types: {', '.join(_SCAN_TYPE_TO_ENUM)}",
        )
    member = getattr(pince.typedefs.SCAN_TYPE, enum_name)
    return pince.scancore.scan_type_to_memscan_dict[member]


def _coerce_value(type_name: str, value, what: str):
    """Validate/normalize a scan value for the chosen data type."""
    if value is None:
        raise CheatStudioError(f"{what} is required for this scan_type")
    if isinstance(value, bool):
        raise CheatStudioError(f"{what} must be a number/string, not a boolean")
    if type_name == "string":
        if not isinstance(value, str):
            raise CheatStudioError(f"{what} must be a string for string scans")
        return value
    if type_name == "bytes":
        if isinstance(value, bytes):
            return value
        if isinstance(value, str):
            try:
                return bytes.fromhex(value.replace(" ", "").replace(",", ""))
            except ValueError as exc:
                raise CheatStudioError(
                    f"{what} must be a hex string ('aabbcc') for bytes scans"
                ) from exc
        raise CheatStudioError(f"{what} must be a hex string for bytes scans")
    # numeric families
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, str):
        numeric = parse_numeric(value.strip())
        if numeric is not None:
            return numeric
        try:
            return float(value)
        except ValueError as exc:
            raise CheatStudioError(
                f"{what}={value!r} does not parse as a number for {type_name} scans"
            ) from exc
    raise CheatStudioError(f"{what} has unsupported type {type(value).__name__}")


def _prepare_values(type_name: str, scan_type_name: str, value, value2):
    """Validate the value/value2 pair for the scan type; returns (value1, value2)."""
    if scan_type_name in _NO_VALUE_SCAN_TYPES:
        if value is not None or value2 is not None:
            raise CheatStudioError(
                f"scan_type '{scan_type_name}' takes no value",
                "pass value=None (delta filters increased_by/decreased_by DO take a value)",
            )
        return None, None
    val1 = _coerce_value(type_name, value, "value")
    if scan_type_name in _DELTA_SCAN_TYPES:
        return val1, None
    if scan_type_name == "between":
        val2 = _coerce_value(type_name, value2, "value2")
        return val1, val2
    if value2 is not None:
        raise CheatStudioError(
            f"scan_type '{scan_type_name}' takes a single value",
            "value2 is only used with scan_type 'between'",
        )
    return val1, None


@safe_tool
def _scan_new(
    pince,
    type: str = "int32",
    scan_type: str = "exact",
    value=None,
    value2=None,
    alignment: int = 4,
    wait_timeout: float = 2.0,
) -> dict:
    debugcore = pince.debugcore
    snapshot_state = STATE.snapshot(debugcore)
    require_attached(snapshot_state)

    type_name = str(type).strip().lower()
    if type_name == "unknown":  # accepted alias: snapshot with the default data type
        scan_type = "unknown"
        type_name = "int32"
    scan_type_name = str(scan_type).strip().lower()
    snapshot_mode = scan_type_name == "unknown"
    data_type = _resolve_data_type(pince, type_name)
    match_type = None if snapshot_mode else _resolve_match_type(pince, scan_type_name)
    value1, val2 = _prepare_values(type_name, scan_type_name, value, value2)

    if not isinstance(alignment, int) or isinstance(alignment, bool) or alignment < 1:
        raise CheatStudioError(f"alignment must be a positive integer, got {alignment!r}")

    had_previous_session = SCAN_MANAGER.session_active()
    previous_count = SCAN_MANAGER.last_count()
    previous_warning = None
    if had_previous_session and previous_count is not None and previous_count > 0:
        previous_warning = (
            f"Previous scan session ({previous_count} matches) was discarded; "
            "scan_new started a fresh scan. Use scan_next to narrow existing results."
        )

    memscan = pince.scancore.memscan
    memscan.reset()
    if SCAN_MANAGER.attached_pid() != debugcore.currentpid:
        _attach_memscan(memscan, debugcore.currentpid)
        SCAN_MANAGER.set_attached_pid(debugcore.currentpid)
    memscan.set_data_type(data_type)
    memscan.set_alignment(alignment)

    SCAN_MANAGER.start(
        memscan,
        snapshot=snapshot_mode,
        match_type=match_type,
        value1=value1,
        value2=val2,
        wait_timeout=wait_timeout,
    )
    extra = {"type": type_name, "scan_type": scan_type_name, "alignment": alignment}
    if previous_warning:
        extra["warning"] = previous_warning
    return _scan_response(pince, wait_timeout, **extra)


@safe_tool
def _scan_next(
    pince, scan_type: str = "exact", value=None, value2=None, wait_timeout: float = 2.0
) -> dict:
    debugcore = pince.debugcore
    snapshot_state = STATE.snapshot(debugcore)
    require_attached(snapshot_state)

    scan_type_name = str(scan_type).strip().lower()
    if scan_type_name == "unknown":
        raise CheatStudioError(
            "scan_type 'unknown' is only valid for scan_new",
            "use filters like exact/changed/unchanged/increased/decreased for scan_next",
        )
    if not SCAN_MANAGER.session_active():
        raise CheatStudioError(
            "no scan session to refine", "call scan_new first (scan_next narrows its results)"
        )

    match_type = _resolve_match_type(pince, scan_type_name)
    type_name = _current_type_name(pince)
    value1, val2 = _prepare_values(type_name, scan_type_name, value, value2)

    SCAN_MANAGER.start(
        pince.scancore.memscan,
        snapshot=False,
        match_type=match_type,
        value1=value1,
        value2=val2,
        wait_timeout=wait_timeout,
    )
    return _scan_response(pince, wait_timeout, scan_type=scan_type_name)


@safe_tool
def _get_scan_progress(pince) -> dict:
    # No ENGINE_LOCK here: this must never block behind a running scan.
    manager = SCAN_MANAGER
    status = manager.status()
    progress = None
    match_count = None
    if status == "scanning":
        # thread-safe against the running scan (libmemscan Zig side)
        progress = pince.scancore.memscan.get_scan_progress()
    elif status == "completed":
        progress = 1.0
        match_count = manager.last_count()
    elif status == "idle":
        progress = 0.0
        match_count = 0
    response = {"success": True, "status": status, "progress": progress, "match_count": match_count}
    if status == "error":
        response["error"] = manager._error  # noqa: SLF001 — diagnostic passthrough
        response["success"] = False
    return response


@safe_tool
def _stop_scan(pince) -> dict:
    # No ENGINE_LOCK: set_stop_flag is thread-safe against the running scan.
    if not SCAN_MANAGER.is_scanning():
        return {
            "success": True,
            "stopped": False,
            "message": "no scan is running",
        }
    pince.scancore.memscan.set_stop_flag(True)
    return {
        "success": True,
        "stopped": True,
        "message": "stop flag set; the scan aborts shortly, poll get_scan_progress",
    }


@safe_tool
def _get_scan_results(pince, offset: int = 0, limit: int = 100) -> dict:
    snapshot_state = STATE.snapshot(pince.debugcore)
    require_attached(snapshot_state)
    if SCAN_MANAGER.is_scanning():
        raise CheatStudioError(
            "a scan is still running",
            "poll get_scan_progress and read the results once it completes",
        )
    if not isinstance(offset, int) or isinstance(offset, bool) or offset < 0:
        raise CheatStudioError(f"offset must be a non-negative integer, got {offset!r}")
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
        raise CheatStudioError(f"limit must be a positive integer, got {limit!r}")
    limit = min(limit, _MAX_RESULTS_LIMIT)

    memscan = pince.scancore.memscan
    total = memscan.get_match_count()
    view = _serialize_match
    results = [view(item) for item in itertools.islice(memscan.matches(), offset, offset + limit)]
    return {
        "success": True,
        "total": total,
        "offset": offset,
        "limit": limit,
        "count": len(results),
        "results": results,
    }


def _serialize_match(item) -> dict:
    """MatchView -> JSON-friendly dict.

    For STRING/BYTEARRAY libmemscan's stored_value is raw bytes; for numeric
    types it is a ctypes Value struct (union + flags) that we decode through
    the per-match MatchFlagsView.
    """
    value = item.stored_value
    if isinstance(value, bytes):
        if item.is_string_match():
            value = value.decode("utf-8", "replace").rstrip("\x00")
        else:
            value = value.hex()
    else:
        value = _decode_numeric_value(value, item.match_info)
    return {"address": hex(item.address), "value": value, "index": item.index}


def _decode_numeric_value(stored, info) -> object:
    data = stored.data
    # float64 > int64 > float32 > int32 > int16 > int8; unsigned unless the
    # match flags are signed-only (mirrors CE's value column behavior).
    if info.has_float64():
        return data.float64_value
    if info.has_int64() or info.has_uint64():
        return data.int64_value if info.is_signed_integer_only() else data.uint64_value
    if info.has_float32():
        return data.float32_value
    if info.has_int32() or info.has_uint32():
        return data.int32_value if info.is_signed_integer_only() else data.uint32_value
    if info.has_int16() or info.has_uint16():
        return data.int16_value if info.is_signed_integer_only() else data.uint16_value
    if info.has_int8() or info.has_uint8():
        return data.int8_value if info.is_signed_integer_only() else data.uint8_value
    return data.int64_value  # defensive: flags absent


@safe_tool
def _scan_undo(pince) -> dict:
    require_attached(STATE.snapshot(pince.debugcore))
    if SCAN_MANAGER.is_scanning():
        raise CheatStudioError("a scan is still running", "wait for it to finish before undoing")
    if not SCAN_MANAGER.session_active():
        raise CheatStudioError("no scan session to undo", "call scan_new first")
    pince.scancore.memscan.undo_scan()
    return {"success": True, "match_count": pince.scancore.memscan.get_match_count()}


@safe_tool
def _scan_reset(pince) -> dict:
    require_attached(STATE.snapshot(pince.debugcore))
    if SCAN_MANAGER.is_scanning():
        raise CheatStudioError(
            "a scan is still running",
            "call stop_scan first, then scan_reset once it finished",
        )
    pince.scancore.memscan.reset()
    SCAN_MANAGER.reset_state()
    return {"success": True, "message": "scan session reset"}


@safe_tool
def _aob_scan(pince, pattern: str, writable=None, executable=None, limit: int = 1000) -> dict:
    debugcore = pince.debugcore
    require_attached(STATE.snapshot(debugcore))
    tokens = str(pattern).split()
    if not tokens or len(tokens) > _MAX_AOB_PATTERN_TOKENS:
        raise CheatStudioError(
            f"pattern must contain 1..{_MAX_AOB_PATTERN_TOKENS} space-separated bytes"
        )
    for token in tokens:
        if not _AOB_TOKEN_RE.match(token):
            raise CheatStudioError(
                f"invalid pattern token '{token}'",
                "each token is two hex digits (48 8b) or a wildcard (? / ??)",
            )
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
        raise CheatStudioError(f"limit must be a positive integer, got {limit!r}")
    limit = min(limit, _MAX_AOB_LIMIT)

    addresses = debugcore.aob_scan(
        str(pattern).strip(), writable=writable, executable=executable, limit=limit
    )
    return {
        "success": True,
        "pattern": str(pattern).strip(),
        "count": len(addresses),
        "truncated": len(addresses) >= limit,
        "addresses": [hex(address) for address in addresses],
    }


def _current_type_name(pince) -> str:
    """Best-effort name of the session's data type (for value validation)."""
    memscan = pince.scancore.memscan
    current = getattr(memscan, "data_type", None) or getattr(memscan, "_data_type", None)
    for name, index_name in _TYPE_TO_SCAN_INDEX.items():
        member = getattr(pince.typedefs.SCAN_INDEX, index_name, None)
        if member is not None and current is not None:
            if pince.scancore.scan_index_to_memscan_dict.get(member) == current:
                return name
    return "any"


def _scan_response(pince, wait_timeout: float, **extra) -> dict:
    finished = SCAN_MANAGER.wait(max(wait_timeout, 0.0))
    if finished:
        SCAN_MANAGER.raise_if_error()
        response = {
            "success": True,
            "status": "completed",
            "match_count": SCAN_MANAGER.last_count(),
            "message": "scan completed",
        }
    else:
        response = {
            "success": True,
            "status": "scanning",
            "match_count": None,
            "message": "scan still running: poll get_scan_progress, "
            "read results when completed, stop_scan to cancel",
        }
    response.update(extra)
    return response
