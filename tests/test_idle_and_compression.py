"""Unit tests for idle detection and memory compaction."""

import time

from cheatstudio.idle import IdleTracker, IdleWatcher, compact_memory


def test_compact_memory():
    res = compact_memory()
    assert "collected_objects" in res
    assert "malloc_trimmed" in res
    assert isinstance(res["collected_objects"], int)
    assert isinstance(res["malloc_trimmed"], bool)


def test_idle_tracker():
    tracker = IdleTracker(idle_timeout=0.2)
    assert tracker.is_idle() is False

    time.sleep(0.25)
    assert tracker.is_idle() is True

    tracker.touch()
    assert tracker.is_idle() is False


def test_idle_watcher():
    tracker = IdleTracker(idle_timeout=0.1)
    triggered = []

    def on_idle():
        triggered.append(time.time())

    watcher = IdleWatcher(tracker=tracker, on_idle=on_idle, check_interval=0.05)
    watcher.start()

    try:
        # Wait for idle trigger
        time.sleep(0.25)
        assert len(triggered) >= 1

        # Activity resets trigger
        watcher.reset_trigger()
        time.sleep(0.05)
        assert len(triggered) == 1

        # Wait again for second trigger
        time.sleep(0.2)
        assert len(triggered) >= 2
    finally:
        watcher.stop()
