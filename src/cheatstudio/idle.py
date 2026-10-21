"""Memory compaction and idle activity tracking for CheatStudio daemons."""

from __future__ import annotations

import ctypes
import gc
import logging
import threading
import time
from collections.abc import Callable

from cheatstudio.ipc.protocol import DEFAULT_IDLE_TIMEOUT

log = logging.getLogger(__name__)


def compact_memory() -> dict[str, int | bool]:
    """Force garbage collection and release free glibc heap pages back to the OS."""
    collected = gc.collect()
    trimmed = False
    try:
        libc = ctypes.CDLL("libc.so.6")
        if hasattr(libc, "malloc_trim"):
            res = libc.malloc_trim(0)
            trimmed = bool(res == 1)
    except Exception as exc:  # noqa: BLE001
        log.debug("malloc_trim unavailable or failed: %s", exc)

    log.info("Memory compacted: %d gc objects collected, malloc_trim=%s", collected, trimmed)
    return {"collected_objects": collected, "malloc_trimmed": trimmed}


class IdleTracker:
    """Thread-safe activity tracker."""

    def __init__(self, idle_timeout: float = DEFAULT_IDLE_TIMEOUT) -> None:
        self.idle_timeout = idle_timeout
        self.last_activity = time.monotonic()
        self._lock = threading.Lock()

    def touch(self) -> None:
        """Mark activity now."""
        with self._lock:
            self.last_activity = time.monotonic()

    def get_idle_seconds(self) -> float:
        """Return elapsed seconds since last recorded activity."""
        with self._lock:
            return time.monotonic() - self.last_activity

    def is_idle(self, custom_timeout: float | None = None) -> bool:
        """Check if elapsed idle time exceeds timeout."""
        timeout = self.idle_timeout if custom_timeout is None else custom_timeout
        return self.get_idle_seconds() >= timeout


class IdleWatcher:
    """Background watchdog thread that triggers a callback when idle threshold is reached."""

    def __init__(
        self,
        tracker: IdleTracker,
        on_idle: Callable[[], None],
        check_interval: float = 30.0,
        name: str = "idle-watcher",
    ) -> None:
        self.tracker = tracker
        self.on_idle = on_idle
        self.check_interval = check_interval
        self.name = name
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._triggered = False

    def start(self) -> None:
        """Start the idle watchdog thread."""
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run, daemon=True, name=self.name)
        self._thread.start()

    def stop(self) -> None:
        """Stop the idle watchdog thread."""
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
            self._thread = None

    def reset_trigger(self) -> None:
        """Reset triggered state after activity resumes."""
        self._triggered = False
        self.tracker.touch()

    def _run(self) -> None:
        while not self._stop_event.wait(timeout=self.check_interval):
            if not self._triggered and self.tracker.is_idle():
                self._triggered = True
                try:
                    log.info(
                        "%s triggered: idle for %.1f s (threshold: %.1f s)",
                        self.name,
                        self.tracker.get_idle_seconds(),
                        self.tracker.idle_timeout,
                    )
                    self.on_idle()
                except Exception as exc:  # noqa: BLE001
                    log.exception("Error executing on_idle in %s: %s", self.name, exc)
