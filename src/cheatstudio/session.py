"""Server session: libpince runtime holder, engine lock, graceful shutdown.

libpince keeps all state (gdb handle, attached pid, scan singletons) in
module-level globals and is not thread-safe: every call into the engine must
hold ``ENGINE_LOCK``. FastMCP runs sync tool handlers in worker threads, so
the lock is the only thing keeping gdb/scan state coherent.
"""

from __future__ import annotations

import atexit
import logging
import signal
import threading

from cheatstudio.pince_bootstrap import BootstrapError, PinceRuntime, prepare_pince_runtime
from cheatstudio.settings import load_settings

log = logging.getLogger(__name__)

ENGINE_LOCK = threading.RLock()

_SHUTDOWN_STARTED = threading.Event()


class Session:
    """Process-wide state: settings and the lazily bootstrapped libpince runtime."""

    def __init__(self) -> None:
        self.settings = load_settings()
        self.pince: PinceRuntime | None = None
        self.bootstrap_error: BootstrapError | None = None
        self._bootstrap_lock = threading.Lock()

    def get_pince(self) -> PinceRuntime:
        """Bootstrap libpince exactly once; both success and failure are cached.

        Callers must hold ``ENGINE_LOCK`` when the returned runtime is used.
        """
        if self.pince is not None:
            return self.pince
        with self._bootstrap_lock:
            if self.pince is None and self.bootstrap_error is None:
                with ENGINE_LOCK:
                    try:
                        self.pince = prepare_pince_runtime(self.settings)
                        log.info("libpince ready from %s", self.pince.libpince_dir)
                    except BootstrapError as exc:
                        log.error("libpince bootstrap failed: %s", exc)
                        self.bootstrap_error = exc
            if self.pince is None:
                raise self.bootstrap_error or BootstrapError("bootstrap did not run")
            return self.pince


SESSION = Session()


def shutdown() -> None:
    """Detach the target and close the gdb child. Idempotent; safe from atexit/signals."""
    if _SHUTDOWN_STARTED.is_set():
        return
    _SHUTDOWN_STARTED.set()
    with ENGINE_LOCK:
        pince = SESSION.pince
        if pince is None:
            return
        debugcore = pince.debugcore
        # libpince sentinel: gdb never spawned (debugcore.child = object) until
        # init_gdb() flips gdb_initialized — only then is `child` a pexpect spawn.
        if not getattr(debugcore, "gdb_initialized", False):
            return
        currentpid = getattr(debugcore, "currentpid", -1)
        if currentpid not in (-1, None):
            log.info("shutdown: detaching from pid %s", currentpid)
            try:
                debugcore.detach()
            except Exception as exc:  # shutdown must never raise
                log.warning("detach during shutdown failed: %s", exc)
        child = getattr(debugcore, "child", None)
        if child is not None and hasattr(child, "close"):
            try:
                child.close(force=True)
            except Exception as exc:
                log.warning("closing gdb during shutdown failed: %s", exc)


def install_shutdown_handlers() -> None:
    """SIGTERM/SIGINT raise SystemExit so atexit (and thus shutdown()) always runs."""
    atexit.register(shutdown)

    def _handle(signum, _frame):
        raise SystemExit(128 + signum)

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, _handle)
        except (ValueError, OSError):  # not the main thread / unsupported platform
            log.debug("could not install signal handler for %s", sig)
