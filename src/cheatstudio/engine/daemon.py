"""Privileged engine daemon entry point (Daemon 2).

Runs with root privileges (spawned via pkexec / polkit or sudo).
Hosts libpince, gdb, memory scanning, code injection, and debugger state.
Listens on a Unix domain socket and terminates itself after 1 hour of idle time,
surrendering root privileges back to the system.
"""

from __future__ import annotations

import argparse
import atexit
import logging
import os
import sys
from pathlib import Path
from typing import Any

from cheatstudio.engine.dispatcher import dispatch_engine_call, init_engine_dispatcher
from cheatstudio.fd_shield import shield_stdout
from cheatstudio.idle import IdleTracker, IdleWatcher
from cheatstudio.ipc.protocol import DEFAULT_IDLE_TIMEOUT, ENV_IDLE_TIMEOUT, get_socket_path
from cheatstudio.ipc.server import IPCServer
from cheatstudio.session import SESSION, install_shutdown_handlers, shutdown
from cheatstudio.settings import ensure_cache_dir, fix_ownership

log = logging.getLogger("cheatstudio.engine")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="CheatStudio Privileged Engine Daemon")
    parser.add_argument(
        "--socket",
        type=Path,
        default=None,
        help="Path to the Unix domain socket",
    )
    parser.add_argument(
        "--idle-timeout",
        type=float,
        default=None,
        help=f"Idle timeout in seconds before self-termination (default: {DEFAULT_IDLE_TIMEOUT})",
    )
    parser.add_argument(
        "--uid",
        type=int,
        default=None,
        help="Target UID of the invoking user",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    settings = SESSION.settings

    logging.basicConfig(
        level=getattr(logging, settings.log_level, logging.INFO),
        stream=sys.stderr,
        format="%(asctime)s %(levelname)s [engine:%(process)d]: %(message)s",
    )

    log.info("Starting CheatStudio Privileged Engine (euid=%d, uid=%d)", os.geteuid(), os.getuid())

    # Cache directory & ownership
    cache = ensure_cache_dir(settings)
    shield_stdout(cache / "logs" / "engine-stdio.log")
    if settings.is_root and settings.sudo_user:
        fix_ownership(cache, settings.sudo_user)

    install_shutdown_handlers()

    # Determine idle timeout
    env_timeout = os.environ.get(ENV_IDLE_TIMEOUT)
    idle_timeout = args.idle_timeout or (
        float(env_timeout) if env_timeout else DEFAULT_IDLE_TIMEOUT
    )

    # Initialize all tool handlers into dispatcher
    init_engine_dispatcher()

    socket_path = args.socket or get_socket_path()
    idle_tracker = IdleTracker(idle_timeout=idle_timeout)

    server: IPCServer | None = None

    def on_idle() -> None:
        log.warning(
            "Engine has been idle for %.1f seconds. Self-terminating to drop root privileges.",
            idle_tracker.get_idle_seconds(),
        )
        if server:
            server.stop()
        shutdown()

    idle_watcher = IdleWatcher(
        tracker=idle_tracker,
        on_idle=on_idle,
        check_interval=min(15.0, idle_timeout / 4),
        name="engine-idle-watcher",
    )
    idle_watcher.start()

    def handle_request(method: str, kwargs: dict[str, Any]) -> Any:
        idle_tracker.touch()
        idle_watcher.reset_trigger()
        return dispatch_engine_call(method, kwargs)

    server = IPCServer(
        socket_path=socket_path,
        dispatcher=handle_request,
        idle_timeout=idle_timeout,
        target_uid=args.uid,
    )

    def cleanup():
        idle_watcher.stop()
        if server:
            server.stop()
        shutdown()

    atexit.register(cleanup)

    log.info(
        "Engine daemon listening on %s (idle_timeout=%.1f s)",
        socket_path,
        idle_timeout,
    )

    try:
        server.serve_forever()
    except (KeyboardInterrupt, SystemExit):
        log.info("Engine daemon shutting down.")
    finally:
        cleanup()


if __name__ == "__main__":
    main()
