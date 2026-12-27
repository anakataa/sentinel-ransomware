""""Stopped X s after detection" counts from the first detection of the attack.

``write_incident(log, t)`` logs signals at t and t + 0.1 (= detection), the
verdict at t + 0.4 and the stop at t + 0.5, so everything here is exact.
"""

import time

import pytest

from sentinel import incidents
from sentinel.audit import AuditLog
from sentinel.client import report
from test_client_api import write_incident

NOTICED = "Suspicious activity detected, no process stopped"


@pytest.fixture
def log(tmp_path):
    log = AuditLog(tmp_path / "a.db")
    yield log
    log.close()


@pytest.fixture
def t0():
    return time.time() - 1000


def alert(log, ts, reason="ambiguous"):
    return write_incident(log, ts, action=None, reason=reason)


def after(value):
    return pytest.approx(value, abs=0.001)


def noticed(incident):
    return [t for t in incident["timeline"] if t["text"].startswith(NOTICED)]


def test_single_verdict_is_unchanged(log, t0):
    i = incidents.get_incident(log.db_path, write_incident(log, t0))
    assert i["stopped_after"] == after(0.4) and i["detected"] == after(t0 + 0.1)
    assert len(i["timeline"]) == 5 and not noticed(i)


def test_alert_then_stop(log, t0):
    first = alert(log, t0)
    i = incidents.get_incident(log.db_path, write_incident(log, t0 + 3))
    assert i["stopped_after"] == after(3.4) and i["detected"] == after(t0 + 0.1)
    assert i["timeline"][0] == {"time": after(t0 + 0.1), "text": f"{NOTICED}: ambiguous", "highlight": False}
    times = [t["time"] for t in i["timeline"]]
    assert times == sorted(times)
    stop = next(t for t in i["timeline"] if t["text"] == "Process terminated")
    assert stop["time"] - times[0] == after(i["stopped_after"])  # the timeline explains the number
    assert "Stopped</td><td>3.4 s after detection" in report.to_html(i) and NOTICED in report.to_html(i)
    assert not noticed(incidents.get_incident(log.db_path, first))  # the alert itself looks as before


def test_two_alerts_then_stop(log, t0):
    """Each step is within 60 s of the one before, the whole attack is longer."""
    alert(log, t0)
    alert(log, t0 + 50, reason="no process accounts for the writes")
    i = incidents.get_incident(log.db_path, write_incident(log, t0 + 100))
    assert i["stopped_after"] == after(100.4)
    assert [t["text"] for t in noticed(i)] == [f"{NOTICED}: ambiguous", f"{NOTICED}: no process accounts for the writes"]


def test_gap_over_a_minute_starts_a_new_attack(log, t0):
    alert(log, t0)
    alert(log, t0 + 60.5)
    i = incidents.get_incident(log.db_path, write_incident(log, t0 + 100))
    assert i["stopped_after"] == after(39.9) and len(noticed(i)) == 1
    alone = incidents.get_incident(log.db_path, write_incident(log, t0 + 161))
    assert alone["stopped_after"] == after(0.4)


def test_new_attack_right_after_a_stop(log, t0):
    alert(log, t0)
    write_incident(log, t0 + 2)
    i = incidents.get_incident(log.db_path, write_incident(log, t0 + 4))
    assert i["stopped_after"] == after(0.4) and not noticed(i)
    alert(log, t0 + 10)
    i = incidents.get_incident(log.db_path, write_incident(log, t0 + 12))
    assert i["stopped_after"] == after(2.4) and len(noticed(i)) == 1  # only the alert after the stop


def test_gap_is_measured_between_detections(log, t0):
    """Attribution delays the verdict row; that must not join two attacks."""
    log.write("WARNING", "signal", "entropy signal fired", ts=t0, path="a", details={"value": 7.9})
    log.write("ALERT", "verdict", "x", ts=t0 + 5, details={"signals": ["entropy"], "no_action_reason": "ambiguous"})
    i = incidents.get_incident(log.db_path, write_incident(log, t0 + 61))  # 61.1 s, but 56.4 s after that row
    assert i["stopped_after"] == after(0.4) and not noticed(i)


def test_agent_restart_ends_the_attack(log, t0):
    """The carried files are gone after a restart, so the time starts anew too."""
    alert(log, t0)
    log.write("INFO", "system", "agent started", ts=t0 + 1)
    i = incidents.get_incident(log.db_path, write_incident(log, t0 + 3))
    assert i["stopped_after"] == after(0.4) and not noticed(i)


def test_watch_only_verdicts_count_as_alerts(log, t0):
    write_incident(log, t0, action="monitor-only")
    i = incidents.get_incident(log.db_path, write_incident(log, t0 + 3))
    assert i["stopped_after"] == after(3.4) and "Watch-only" in noticed(i)[0]["text"]


def test_many_alerts_are_summed_up(log, t0):
    for n in range(20):
        alert(log, t0 + 2 * n, reason=f"r{n}")
    i = incidents.get_incident(log.db_path, write_incident(log, t0 + 40))
    assert i["stopped_after"] == after(40.4)
    texts = [t["text"] for t in i["timeline"][:5]]
    assert texts == [f"{NOTICED}: r0", "16 more alerts, no process stopped", *(f"{NOTICED}: r{n}" for n in (17, 18, 19))]
