"""Incidents — verdicts read back from the audit log for the desktop client.

An incident is one ``verdict`` row plus the rows around it: the signals that
led to it, the ``mitigation`` that followed, and the ``incident`` row with
affected files and peak values that ``service.ClientAgent`` adds. Databases
written by plain ``sentinel run`` have no ``incident`` rows; those fields are
then ``None``. Everything here opens the database read-only.
"""

from __future__ import annotations

import json
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any, Iterable

STOPPED = ("terminated", "killed")
SIGNAL_LOOKBACK = 20.0     # correlation window + the time attribution may take
RECENT = 24 * 3600.0       # the client is "protected" after a day without incidents
SAME_ATTACK = 60.0         # verdicts closer together than this are about one attack
MAX_ALERTS_SHOWN = 4       # earlier alerts listed in a timeline; more are summed up
TRUSTED_MESSAGE = "program trusted"
RESOLVED_MESSAGE = "incident marked as resolved"
KINDS = ("velocity", "entropy", "canary")


def _connect(db: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True, timeout=1.0)
    conn.row_factory = sqlite3.Row
    return conn


def _row(r: sqlite3.Row) -> dict[str, Any]:
    d = dict(r)
    d["details"] = json.loads(d["details"]) if d["details"] else {}
    return d


def _summary(verdict: dict[str, Any], after: list[dict[str, Any]]) -> dict[str, Any]:
    """``after``: mitigation/incident rows between this verdict and the next."""
    details = verdict["details"]
    action = next((r for r in after if r["category"] == "mitigation"), None)
    extra = next((r["details"] for r in after if r["category"] == "incident"), {})
    kind = action["message"].split(":", 1)[0] if action else None
    reason = details.get("no_action_reason")
    if kind == "monitor-only":
        reason = "Watch-only mode is on, so no process was stopped"
    elif kind and kind not in STOPPED:
        reason = action["details"].get("error") or f"process could not be stopped ({kind})"
    if kind in STOPPED:
        state = "stopped"
    elif reason:
        state = "alert"
    else:
        state = "pending"  # the verdict is written just before the process is stopped
    return {
        "id": verdict["id"],
        "time": verdict["ts"],
        "state": state,
        "process": verdict["process"],
        "pid": verdict["pid"],
        "action": kind,
        "signals": details.get("signals", []),
        "files_changed": extra.get("files_changed"),
        "no_action_reason": reason,
    }


def list_incidents(db: Path, limit: int = 50) -> list[dict[str, Any]]:
    """Newest first."""
    if not db.exists():
        return []
    with closing(_connect(db)) as conn:
        verdicts = [_row(r) for r in conn.execute(
            "SELECT * FROM audit_log WHERE category='verdict' ORDER BY id DESC LIMIT ?", (limit,))]
        if not verdicts:
            return []
        related = [_row(r) for r in conn.execute(
            "SELECT * FROM audit_log WHERE category IN ('mitigation', 'incident') AND id > ? ORDER BY id",
            (verdicts[-1]["id"],))]
    result, upper = [], float("inf")
    for v in verdicts:
        result.append(_summary(v, [r for r in related if v["id"] < r["id"] < upper]))
        upper = v["id"]
    return result


def _resolved_through(conn: sqlite3.Connection) -> int:
    """This incident and all earlier ones are resolved; 0 if none is."""
    return max((_row(r)["details"].get("through", 0) for r in conn.execute(
        "SELECT * FROM audit_log WHERE category='system' AND message=?", (RESOLVED_MESSAGE,))), default=0)


def _open_incidents(db: Path, now: float) -> list[dict[str, Any]]:
    """Incidents of the last 24 h that still need the user, newest first.

    Those marked as resolved, and those of a program the user has trusted
    *since*, are settled.
    """
    recent = [i for i in list_incidents(db, 50) if now - i["time"] < RECENT]
    if not recent:
        return []
    with closing(_connect(db)) as conn:
        trusted = {(r["process"] or "").lower(): r["ts"] for r in conn.execute(
            "SELECT process, ts FROM audit_log WHERE category='system' AND message=? ORDER BY id",
            (TRUSTED_MESSAGE,))}
        resolved = _resolved_through(conn)
    return [i for i in recent
            if i["id"] > resolved and i["time"] > trusted.get((i["process"] or "").lower(), 0.0)]


def current_incident(db: Path, now: float | None = None) -> dict[str, Any] | None:
    """The incident the main window should show, or ``None`` for "protected".

    The latest open one, except that a stop is not hidden by a follow-up alert
    about the same attack.
    """
    return _shown(_open_incidents(db, time.time() if now is None else now))


def last_settled_with(db: Path, incident_id: int, now: float | None = None) -> int:
    """The newest incident that resolving ``incident_id`` settles.

    Usually itself. If it is a stop shown in place of follow-up alerts about the
    same attack, they are settled too: they would take its place otherwise.
    """
    open_ = _open_incidents(db, time.time() if now is None else now)
    shown = _shown(open_)
    return open_[0]["id"] if shown is not None and shown["id"] == incident_id else incident_id


def any_recent(db: Path, now: float) -> bool:
    """Whether anything was detected in the last 24 h, settled or not."""
    if not db.exists():
        return False
    with closing(_connect(db)) as conn:
        return conn.execute("SELECT 1 FROM audit_log WHERE category='verdict' AND ts > ? LIMIT 1",
                            (now - RECENT,)).fetchone() is not None


def _shown(open_: list[dict[str, Any]]) -> dict[str, Any] | None:
    if not open_:
        return None
    latest = open_[0]
    if latest["state"] != "stopped":
        for i in open_[1:]:
            if i["state"] == "stopped" and latest["time"] - i["time"] < SAME_ATTACK:
                return i
    return latest


def _earlier_alerts(conn: sqlite3.Connection, incident_id: int, detected: float) -> list[dict[str, Any]]:
    """Alert-only verdicts of the same attack before this one, oldest first.

    Same rule as the files ``service.ClientAgent`` carries over: each detection
    is within SAME_ATTACK of the next one, and a stop or an agent restart ends
    the attack. Detections are compared, not verdict rows: those are written
    only after attribution, seconds later.
    """
    alerts: list[dict[str, Any]] = []
    verdict: dict[str, Any] | None = None   # waiting for the signal that led to it
    after: list[dict[str, Any]] = []        # its mitigation, met before it when reading backwards
    following = detected

    def belongs(at: float) -> bool:
        nonlocal verdict, following
        assert verdict is not None
        candidate, verdict = verdict, None  # decided, either way
        if following - at > SAME_ATTACK:
            return False
        alerts.append({**candidate, "detected": at})
        following = at
        return True

    # "+category" keeps SQLite reading backwards by id, so this can end early.
    for r in conn.execute("SELECT * FROM audit_log WHERE id < ? AND +category IN"
                          " ('signal', 'verdict', 'mitigation', 'system') ORDER BY id DESC", (incident_id,)):
        if r["category"] == "signal":
            if verdict is not None:
                close = verdict["time"] - r["ts"] < SIGNAL_LOOKBACK
                if not belongs(r["ts"] if close else verdict["time"]):
                    break
        elif r["category"] == "mitigation":
            after = [_row(r)]
        elif r["category"] == "verdict":
            if verdict is not None and not belongs(verdict["time"]):
                break
            verdict, after = _summary(_row(r), after), []
            if verdict["state"] == "stopped":
                verdict = None
                break
        elif r["message"] == "agent started":
            break
    if verdict is not None:
        belongs(verdict["time"])
    return alerts[::-1]


def get_incident(db: Path, incident_id: int) -> dict[str, Any] | None:
    if not db.exists():
        return None
    with closing(_connect(db)) as conn:
        found = conn.execute("SELECT * FROM audit_log WHERE id=? AND category='verdict'", (incident_id,)).fetchone()
        if found is None:
            return None
        v = _row(found)
        prev = conn.execute("SELECT MAX(id) FROM audit_log WHERE category='verdict' AND id < ?",
                            (incident_id,)).fetchone()[0] or 0
        nxt = conn.execute("SELECT MIN(id) FROM audit_log WHERE category='verdict' AND id > ?",
                           (incident_id,)).fetchone()[0] or 2**62
        signals = [_row(r) for r in conn.execute(
            "SELECT * FROM audit_log WHERE category='signal' AND id > ? AND id < ? AND ts > ? ORDER BY id",
            (prev, incident_id, v["ts"] - SIGNAL_LOOKBACK))]
        after = [_row(r) for r in conn.execute(
            "SELECT * FROM audit_log WHERE category IN ('mitigation', 'incident') AND id > ? AND id < ? ORDER BY id",
            (incident_id, nxt))]
        # The signal that completes the quorum is logged right before the agent responds.
        detected = signals[-1]["ts"] if signals else v["ts"]
        earlier = _earlier_alerts(conn, incident_id, detected)
        resolved = incident_id <= _resolved_through(conn)
    if earlier:
        detected = earlier[0]["detected"]
    result = _summary(v, after)
    action = next((r for r in after if r["category"] == "mitigation"), None)
    extra_row = next((r for r in after if r["category"] == "incident"), None)
    extra = extra_row["details"] if extra_row else {}

    peaks = dict(extra.get("peaks") or {})
    for s in signals:
        kind = s["message"].split(" ", 1)[0]
        value = s["details"].get("value")
        if value is not None and kind != "canary":
            peaks[kind] = max(value, peaks.get(kind) or 0.0)
    limits = extra.get("limits") or {}
    result.update({
        "resolved": resolved,
        "detected": detected,
        "stopped_after": action["ts"] - detected if action and result["state"] == "stopped" else None,
        "signals": [{"kind": k, "triggered": k in v["details"].get("signals", []),
                     "peak": peaks.get(k), "limit": limits.get(k)} for k in KINDS],
        "bait_total": extra.get("bait_total"),
        "stopped_process": {
            "name": v["process"],
            "pid": v["pid"],
            "exe": (action["details"].get("exe") if action else None),
            "signed": extra.get("signed"),
        } if v["pid"] else None,
        "affected_files": extra.get("files"),
        "timeline": _timeline(v, signals, action, extra_row, result, earlier),
    })
    return result


def _timeline(verdict: dict[str, Any], signals: Iterable[dict[str, Any]], action: dict[str, Any] | None,
              extra: dict[str, Any] | None, incident: dict[str, Any],
              earlier: list[dict[str, Any]]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []

    def add(ts: float, text: str, highlight: bool = False) -> None:
        items.append({"time": ts, "text": text, "highlight": highlight})

    hidden = len(earlier) - MAX_ALERTS_SHOWN
    for n, alert in enumerate(earlier):
        if n == 0 or n > hidden:  # the first one explains the time, the latest ones the outcome
            reason = alert["no_action_reason"]
            add(alert["detected"], "Suspicious activity detected, no process stopped" + (f": {reason}" if reason else ""))
        elif n == 1:
            add(alert["detected"], f"{hidden} more alert{'' if hidden == 1 else 's'}, no process stopped")
    for s in signals:
        kind, value = s["message"].split(" ", 1)[0], s["details"].get("value") or 0.0
        name = Path((s["path"] or "").replace("\\", "/")).name
        if kind == "canary":
            add(s["ts"], f"Bait file {name} was changed")
        elif kind == "entropy":
            add(s["ts"], f"Entropy {value:.1f} in new file contents ({name})")
        else:
            add(s["ts"], f"File activity reached {value:.0f} files/s")
    if verdict["pid"]:
        add(verdict["ts"], f"Signals agree — writer identified as {verdict['process']} (PID {verdict['pid']})")
    else:
        add(verdict["ts"], "Signals agree — writer could not be identified")
    if action and incident["state"] == "stopped":
        add(action["ts"], f"Process {incident['action']}", True)
    elif incident["no_action_reason"]:
        add(action["ts"] if action else verdict["ts"], f"No process stopped: {incident['no_action_reason']}", True)
    if extra is not None:
        n = extra["details"].get("files_changed", 0)
        when = " before stop" if incident["state"] == "stopped" else " so far"
        add(extra["ts"], f"{n} file{'' if n == 1 else 's'} changed{when} · saved to audit log")
    return items


def activity(db: Path, limit: int = 100) -> list[dict[str, Any]]:
    """Recent audit rows, newest first, without the internal ``incident`` rows."""
    if not db.exists():
        return []
    with closing(_connect(db)) as conn:
        return [_row(r) for r in conn.execute(
            "SELECT * FROM audit_log WHERE category != 'incident' ORDER BY id DESC LIMIT ?", (limit,))]


def recent_metrics(db: Path, seconds: float = 60.0) -> list[dict[str, Any]]:
    """Telemetry of the last ``seconds``, reduced to the peak of each second."""
    if not db.exists():
        return []
    with closing(_connect(db)) as conn:
        rows = conn.execute(
            "SELECT MAX(ts) AS ts, MAX(velocity) AS velocity, MAX(entropy) AS entropy FROM metrics"
            " WHERE ts > ? GROUP BY CAST(ts AS INTEGER) ORDER BY ts", (time.time() - seconds,))
        return [dict(r) for r in rows]


def last_metrics(db: Path) -> dict[str, Any] | None:
    if not db.exists():
        return None
    with closing(_connect(db)) as conn:
        r = conn.execute("SELECT * FROM metrics ORDER BY ts DESC LIMIT 1").fetchone()
        return dict(r) if r else None
