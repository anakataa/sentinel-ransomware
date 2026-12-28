"""The client smoke test must judge the whole attack, not its first verdict."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "vm"))
import smoke_exe  # noqa: E402

ALERT = {"id": 1, "state": "alert", "files_changed": 89}
PENDING = {"id": 2, "state": "pending", "files_changed": None}
UNRECORDED = {"id": 2, "state": "stopped", "files_changed": None}
STOPPED = {"id": 2, "state": "stopped", "files_changed": 120}


@pytest.fixture
def replay(monkeypatch):
    """Answer the API from steps of (time, simulator running, last telemetry, incidents)."""
    def run(*steps):
        left = list(steps)

        def request(path):
            now, running, last, found = left[0]
            if path == "/api/state":
                return {"attack": {"running": running}}
            if path == "/api/status":
                return {"server_time": now, "last_check": last}
            left.pop(0)  # incidents are requested last in each round
            return {"incidents": found}

        monkeypatch.setattr(smoke_exe, "request", request)
        monkeypatch.setattr(smoke_exe.time, "sleep", lambda _: None)
        found = smoke_exe.attack_incidents()
        assert not left, "decided before the outcome was certain"
        return smoke_exe.was_stopped(found)
    return run


def test_ambiguous_verdict_then_stop_passes(replay):
    assert replay((10, True, 10, [ALERT]), (11, True, 10, [PENDING, ALERT]), (12, False, 10, [UNRECORDED, ALERT]),
                  (12.5, False, 12.4, [STOPPED, ALERT]))


def test_verdict_in_progress_after_exit_is_awaited(replay):
    # Simulator gone, second verdict not listed yet, telemetry paused since 11.
    assert replay((12, False, 11, [ALERT]), (15, False, 11, [ALERT]), (15.5, False, 15.4, [STOPPED, ALERT]))


def test_only_alerts_fail(replay):
    assert not replay((10, True, 10, [ALERT]), (12, False, 11.9, [ALERT]), (14.5, False, 14.4, [ALERT]))


def test_nothing_detected_or_no_files_fails(replay):
    assert not replay((12, False, 11.9, []), (14.5, False, 14.4, []))
    assert not replay((12, False, 11.9, [{**STOPPED, "files_changed": 0}]))
