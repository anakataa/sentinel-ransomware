"""Files of one attack must be complete when alert-only verdicts precede the stop.

Verdicts are forced and the stop is faked: nothing here depends on timing and
no process is ever terminated.
"""

import time
from pathlib import Path

import pytest

from sentinel import agent as agent_mod
from sentinel import config, incidents
from sentinel.attribution import Suspect
from sentinel.audit import AuditLog
from sentinel.dashboard import AttackRunner
from sentinel.decision import Signal, SignalKind, Verdict
from sentinel.event_listener import EventKind, FileEvent
from sentinel.mitigation import MitigationResult
from sentinel.service import ClientAgent

PID = 987_654_321  # no such process


class Forced:
    """A ClientAgent that is not running; the test plays file events and verdicts."""

    def __init__(self, tmp_path: Path) -> None:
        self.docs = tmp_path / "Documents"
        self.docs.mkdir()
        self.attack = AttackRunner(tmp_path / "sandbox")
        cfg = config.load(None)
        cfg.watch_paths = [self.docs]
        cfg.canary.enabled = False
        self.agent = ClientAgent(cfg, AuditLog(tmp_path / "a.db"), self.attack)
        self.agent.mitigator.neutralize = lambda pid: MitigationResult(pid, "evil.exe", "terminated")
        self.now = time.monotonic()

    def change(self, kind: str, path: Path, dest: Path | None = None) -> None:
        self.agent._record_change(FileEvent(EventKind(kind), path, time.monotonic(), dest))

    def encrypt(self, folder: Path, *names: str) -> None:
        for name in names:
            self.change("created", folder / f"{name}.locked")
            self.change("deleted", folder / name)

    def verdict(self, at: float, stop: bool) -> dict:
        """Issue a verdict ``at`` seconds; returns the recorded incident."""
        suspect = Suspect(PID, "evil.exe", None, 1000, False, 1.0, 1000, 1.0)
        self.agent.io.suspects = lambda **kw: [suspect] if stop else []
        ts = self.now + at
        self.agent.respond(Verdict((Signal(SignalKind.VELOCITY, 60.0, ts), Signal(SignalKind.ENTROPY, 7.9, ts)), ts))
        incident = incidents.get_incident(self.agent.audit.db_path, self.agent.audit.recent(1, "verdict")[0].id)
        assert incident["state"] == ("stopped" if stop else "alert"), incident
        assert incident["files_changed"] == len(incident["affected_files"])
        return incident


@pytest.fixture
def forced(tmp_path, monkeypatch):
    for name in ("ATTRIBUTION_SETTLE", "CONFIRM_WINDOW", "CONFIRM_MAX_WINDOW", "EVENT_CATCHUP", "CONFIRM_MIN_BYTES"):
        monkeypatch.setattr(agent_mod, name, 0)  # attribution is faked, nothing to wait for
    f = Forced(tmp_path)
    yield f
    f.agent.audit.close()


def names(incident: dict) -> list[str]:
    return sorted(Path(f).name for f in incident["affected_files"])


def test_alert_then_stop(forced):
    forced.encrypt(forced.docs, "a.txt", "b.txt")
    assert names(forced.verdict(0, stop=False)) == ["a.txt.locked", "b.txt.locked"]
    forced.encrypt(forced.docs, "c.txt")
    assert names(forced.verdict(2, stop=True)) == ["a.txt.locked", "b.txt.locked", "c.txt.locked"]
    forced.encrypt(forced.docs, "d.txt")
    assert names(forced.verdict(4, stop=True)) == ["d.txt.locked"]  # a stop clears the list


def test_two_alerts_then_stop(forced):
    """Each step is within 60 s of the one before, the whole attack is longer."""
    for at, name in ((0, "a.txt"), (50, "b.txt")):
        forced.encrypt(forced.docs, name)
        forced.verdict(at, stop=False)
    forced.encrypt(forced.docs, "c.txt")
    assert names(forced.verdict(100, stop=True)) == ["a.txt.locked", "b.txt.locked", "c.txt.locked"]


def test_gap_over_a_minute_starts_a_new_attack(forced):
    forced.encrypt(forced.docs, "a.txt")
    forced.verdict(0, stop=False)
    forced.encrypt(forced.docs, "b.txt")
    assert names(forced.verdict(60.5, stop=False)) == ["b.txt.locked"]
    forced.encrypt(forced.docs, "c.txt")
    assert names(forced.verdict(120, stop=True)) == ["b.txt.locked", "c.txt.locked"]


def test_file_changed_before_and_renamed_after_the_alert_counts_once(forced):
    a, b = forced.docs / "a.txt", forced.docs / "b.txt"
    forced.change("modified", a)
    forced.change("created", b.with_name("b.txt.locked"))
    forced.verdict(0, stop=False)
    forced.change("moved", a, a.with_name("a.txt.locked"))
    forced.change("deleted", b)
    assert names(forced.verdict(1, stop=True)) == ["a.txt.locked", "b.txt.locked"]


def test_changes_still_queued_at_the_alert_are_carried(forced):
    forced.encrypt(forced.docs, "a.txt")
    event = FileEvent(EventKind.CREATED, forced.docs / "late.txt.locked", time.monotonic())
    settle = forced.agent._settle
    forced.agent._settle = lambda deadline: None
    forced.agent._close_window = time.monotonic  # leaves the event in the queue
    forced.agent.listener.events.put(event)
    assert names(forced.verdict(0, stop=False)) == ["a.txt.locked", "late.txt.locked"]
    forced.agent.listener.events.get_nowait()  # the analysis loop discards it as backlog
    forced.agent._settle = settle
    assert names(forced.verdict(1, stop=True)) == ["a.txt.locked", "late.txt.locked"]


def test_peaks_use_only_the_current_burst(forced):
    def velocity(incident):
        return next(s["peak"] for s in incident["signals"] if s["kind"] == "velocity")
    # get_incident() also considers logged signals; there are none here.
    forced.encrypt(forced.docs, *(f"{i}.txt" for i in range(40)))
    assert velocity(forced.verdict(0, stop=False)) == 80
    forced.encrypt(forced.docs, "x.txt")
    second = forced.verdict(1, stop=True)
    assert velocity(second) == 2 and second["files_changed"] == 41


def test_sandbox_alert_does_not_protect_a_later_attack_outside(forced):
    sandbox = forced.attack.sandbox
    forced.encrypt(sandbox, *(f"{i}.txt" for i in range(20)))
    assert not forced.agent._may_stop(PID)  # in the sandbox only the simulator may be stopped
    forced.verdict(0, stop=False)
    forced.encrypt(forced.docs, "a.txt")
    assert forced.agent._carried and forced.agent._may_stop(PID)
    forced.verdict(1, stop=True)            # really goes through


def test_alert_outside_does_not_widen_the_demo_scope(forced):
    forced.encrypt(forced.docs, *(f"{i}.txt" for i in range(20)))
    assert forced.agent._may_stop(PID)
    forced.verdict(0, stop=False)
    forced.encrypt(forced.attack.sandbox, "a.txt")
    assert forced.agent._carried and not forced.agent._may_stop(PID)
    forced.agent.io.suspects = lambda **kw: [Suspect(PID, "evil.exe", None, 1000, False, 1.0, 1000, 1.0)]
    ts = forced.now + 1
    forced.agent.respond(Verdict((Signal(SignalKind.VELOCITY, 60.0, ts),), ts))
    latest = incidents.list_incidents(forced.agent.audit.db_path)[0]
    assert latest["state"] == "alert" and "outside the kill scope" in latest["no_action_reason"]
