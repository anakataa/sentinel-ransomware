"""Agent service — the agent plus what the desktop client needs around it.

``ClientAgent`` is the ordinary agent; it additionally records which files a
burst touched and the peak values, so an incident can be shown later.
``AgentService`` owns the agent's lifecycle and the config file: it applies
settings by restarting the agent, and answers ``/api/status``.
"""

from __future__ import annotations

import logging
import math
import os
import threading
import time
from collections import deque
from dataclasses import replace
from pathlib import Path
from typing import Any, Callable, Iterable

import psutil

from . import __version__, config, incidents
from .agent import Agent
from .audit import AuditLog, AuditRecord
from .canary import CanaryManager
from .dashboard import AttackRunner
from .decision import Signal, SignalKind, Verdict
from .event_listener import EventKind, FileEvent
from .signature import is_signed

log = logging.getLogger(__name__)

BURST_HORIZON = 15.0        # seconds of file changes kept for the incident record
MAX_CARRIED = 100_000       # file changes kept from earlier alerts of the same attack
MAX_FILES_STORED = 500      # paths kept per incident; the count is always complete
COUNT_INTERVAL = 60.0       # seconds between recounts of the protected folders
ALIVE_WITHIN = 3.0          # telemetry older than this means the agent hangs
SETTLE_AFTER_RESTART = 1.0  # the I/O sampler needs a baseline before a demo attack
MIN_DEMO_FILES = 100        # fewer documents left: regenerate the sandbox first
MODES = {"protect": True, "watch-only": False}
THRESHOLDS = ("velocity_threshold", "entropy_threshold", "confirmation_signals")


def data_dir() -> Path:
    """Per-user folder for the client's config, audit database and sandbox."""
    if os.name == "nt":
        return Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local") / "Sentinel"
    return Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share") / "sentinel"


def affected_files(events: Iterable[FileEvent]) -> list[Path]:
    """Files a burst left changed: each document once, under its latest name.

    ``a.txt`` replaced by ``a.txt.locked`` is one file. Temporary files that
    were created and deleted again don't count; plain deletions do.
    """
    alive: dict[Path, None] = {}
    gone: dict[Path, None] = {}
    created: set[Path] = set()
    for e in events:
        if e.kind is EventKind.CREATED:
            created.add(e.path)
        if e.kind is EventKind.DELETED:
            alive.pop(e.path, None)
            if e.path not in created:
                gone[e.path] = None
        else:
            if e.kind is EventKind.MOVED:
                alive.pop(e.path, None)
            alive[e.effective_path] = None
            gone.pop(e.effective_path, None)
    replaced = {p.with_suffix("") for p in alive}
    return [*alive, *(p for p in gone if p not in replaced)]


def peak_rate(stamps: list[float], window: float) -> float:
    """Highest number of events in any ``window`` seconds, per second."""
    best = start = 0
    for end, ts in enumerate(stamps):
        while stamps[start] <= ts - window:
            start += 1
        best = max(best, end - start + 1)
    return best / window


class ClientAgent(Agent):
    def __init__(self, cfg: config.Config, audit: AuditLog, attack: AttackRunner) -> None:
        super().__init__(cfg, audit, kill_filter=self._may_stop)
        self._attack = attack
        self._burst: deque[FileEvent] = deque()
        self._fired: deque[Signal] = deque()
        # File changes of the alert-only verdicts just before, for the affected
        # files of the next incident. Separate from ``_burst``: that one decides
        # what may be stopped and gives the peak values.
        self._carried: deque[FileEvent] = deque(maxlen=MAX_CARRIED)
        self._carried_at = 0.0  # ``ts`` of the latest of those verdicts
        self.on_incident: list[Callable[[int], None]] = []

    def _may_stop(self, pid: int) -> bool:
        """A burst inside the demo sandbox may only stop the demo simulator, so a
        misattribution during a demo can't cost the user a running program."""
        inside = sum(self._attack.sandbox in e.path.parents for e in self._burst)
        if self._burst and inside * 2 >= len(self._burst):
            return self._attack.owns(pid)
        return True

    def _record_change(self, event: FileEvent) -> float | None:
        self._burst.append(event)
        while event.timestamp - self._burst[0].timestamp > BURST_HORIZON:
            self._burst.popleft()
        return super()._record_change(event)

    def _fire(self, signal: Signal) -> None:
        self._fired.append(signal)
        while signal.ts - self._fired[0].ts > BURST_HORIZON:
            self._fired.popleft()
        super()._fire(signal)

    def respond(self, verdict: Verdict) -> None:
        super().respond(verdict)
        verdict_id = self.audit.recent(1, category="verdict")[0].id
        mitigation = next(iter(self.audit.recent(1, category="mitigation")), None)
        if mitigation is not None and mitigation.id < verdict_id:
            mitigation = None  # belongs to an earlier verdict
        # Changes made before the stop but not consumed yet; ``handle`` will
        # discard them as backlog, so only look at them here.
        with self.listener.events.mutex:
            backlog = [e for e in self.listener.events.queue if e.timestamp < self._handled_until]
        events = [*self._burst, *backlog]
        if verdict.ts - self._carried_at > incidents.SAME_ATTACK:
            self._carried.clear()
        try:
            self._write_incident(verdict_id, events, mitigation)
        except Exception:
            log.exception("failed to record incident details")
        if mitigation is not None and mitigation.message.split(":", 1)[0] in incidents.STOPPED:
            self._carried.clear()
        else:
            self._carried.extend(events)
            self._carried_at = verdict.ts
        self._burst.clear()
        self._fired.clear()
        for cb in self.on_incident:
            cb(verdict_id)

    def _write_incident(self, verdict_id: int, events: list[FileEvent], mitigation: AuditRecord | None) -> None:
        """``events``: the current burst. Only the affected files include carried ones."""
        files = [p for p in affected_files([*self._carried, *events]) if not self.canary.is_canary(p)]
        baits = set(self.canary.files)
        hit = {p for e in events for p in (e.path, e.dest_path) if p in baits}
        hit |= {s.path for s in self._fired if s.kind is SignalKind.CANARY and s.path in baits}
        entropies = [s.value for s in self._fired if s.kind is SignalKind.ENTROPY]
        exe = mitigation.details.get("exe") if mitigation else None
        d = self.cfg.detection
        self.audit.write("INFO", "incident", "incident details", details={
            "verdict_id": verdict_id,
            "files_changed": len(files),
            "files": [str(p) for p in files[:MAX_FILES_STORED]],
            "bait_total": self.cfg.canary.count,
            "peaks": {
                "velocity": peak_rate(sorted(e.timestamp for e in events), d.velocity_window),
                "entropy": max(entropies, default=None),
                "canary": len({p.name for p in hit}),
            },
            "limits": {"velocity": d.velocity_threshold, "entropy": d.entropy_threshold},
            "signed": is_signed(exe),
        })


class AgentService:
    def __init__(self, config_path: Path, sandbox: Path | None = None, files: int = 300) -> None:
        self.config_path = Path(config_path).resolve()
        self.cfg = config.load(self.config_path if self.config_path.exists() else None)
        if not self.cfg.audit_db.is_absolute():
            self.cfg.audit_db = self.config_path.parent / self.cfg.audit_db
        self.db = self.cfg.audit_db.resolve()
        self.audit = AuditLog(self.db)
        self.attack = AttackRunner(sandbox or self.config_path.parent / "sandbox", files)
        self.agent: ClientAgent | None = None
        self.error: str | None = None
        self.on_incident: list[Callable[[int], None]] = []
        self.on_change: list[Callable[[], None]] = []   # settings were applied
        self.on_resolved: list[Callable[[], None]] = []  # an incident was marked as resolved
        self.on_show: Callable[[], None] | None = None  # second launch: show the window
        self.on_quit: Callable[[], None] | None = None  # `client --quit`
        self._lock = threading.RLock()                  # serializes restarts and config writes
        self._counts: dict[Path, int] = {}
        self._recount = threading.Event()
        self._closed = threading.Event()
        self._counter = threading.Thread(target=self._count_loop, name="file-counter", daemon=True)

    # -- lifecycle -----------------------------------------------------------
    def start(self) -> None:
        with self._lock:
            self._start_agent()
        self._counter.start()

    def stop(self) -> None:
        self._closed.set()
        self._recount.set()
        with self._lock:
            self._stop_agent()
            self.audit.close()

    def _start_agent(self) -> None:
        self.error = None
        if not self.cfg.watch_paths:
            self.error = "No folders are protected yet"
            return
        paths = list(self.cfg.watch_paths)
        if self._sandbox_ready() and not self._covered(self.attack.sandbox, paths):
            paths.append(self.attack.sandbox)
        agent = ClientAgent(replace(self.cfg, watch_paths=paths), self.audit, self.attack)
        agent.on_incident.append(self._incident)
        try:
            agent.start()
        except Exception as exc:
            log.exception("agent failed to start")
            self.error = f"Agent failed to start: {exc}"
            agent.io.stop()
            return
        self.agent = agent

    def _stop_agent(self) -> None:
        if self.agent is not None:
            self.agent.stop()
            self.agent = None

    def _restart(self) -> None:
        self._stop_agent()
        self._start_agent()

    def _incident(self, incident_id: int) -> None:
        for cb in self.on_incident:
            try:
                cb(incident_id)
            except Exception:
                log.exception("incident callback failed")

    # -- settings ------------------------------------------------------------
    @property
    def mode(self) -> str:
        return "protect" if self.cfg.mitigation.enabled else "watch-only"

    def update_config(self, body: dict[str, Any]) -> None:
        """Apply ``{"watch_paths": [...], "mode": ..., "thresholds": {...}}``.

        Raises ``ValueError`` (and changes nothing) if any value is invalid.
        """
        unknown = body.keys() - {"watch_paths", "mode", "thresholds"}
        if unknown:
            raise ValueError(f"unknown setting: {', '.join(sorted(unknown))}")
        changes: dict[str, Any] = {}
        if "watch_paths" in body:
            changes["watch_paths"] = [str(p) for p in _check_folders(body["watch_paths"])]
        if "mode" in body:
            if body["mode"] not in MODES:
                raise ValueError("mode must be 'protect' or 'watch-only'")
            changes["mitigation"] = {"enabled": MODES[body["mode"]]}
        if "thresholds" in body:
            changes["detection"] = _check_thresholds(body["thresholds"])
        if changes:
            self._apply(changes)

    def trust(self, name: Any, remove: bool = False) -> None:
        """Add a process name to the whitelist, or take it off again."""
        if not isinstance(name, str) or not name.strip():
            raise ValueError("process name is required")
        name = name.strip()
        if len(name) > 255 or any(c in name for c in '/\\:*?"<>|') or not name.isprintable():
            raise ValueError("process must be a program name such as 7z.exe, without a path")
        with self._lock:
            names = self.cfg.mitigation.whitelist
            others = [n for n in names if n.lower() != name.lower()]
            if remove:
                if len(others) == len(names):
                    raise ValueError(f"{name} is not a trusted program")
                self._apply({"mitigation": {"whitelist": others}})
                self.audit.write("INFO", "system", "program no longer trusted", process=name)
            else:
                if len(others) == len(names):
                    self._apply({"mitigation": {"whitelist": [*names, name]}})
                self.audit.write("INFO", "system", incidents.TRUSTED_MESSAGE, process=name)

    def dismiss(self, incident_id: Any) -> None:
        """Mark an incident and all earlier ones as resolved. Nothing is deleted or trusted."""
        if type(incident_id) is not int or not 0 < incident_id < 2**63 \
                or incidents.get_incident(self.db, incident_id) is None:
            raise ValueError("unknown incident")
        self.audit.write("INFO", "system", incidents.RESOLVED_MESSAGE, details={
            "incident_id": incident_id, "through": incidents.last_settled_with(self.db, incident_id)})
        for cb in self.on_resolved:
            cb()

    def _apply(self, changes: dict[str, Any]) -> None:
        with self._lock:
            old = self.cfg
            # audit_db is pinned: the client's database never moves while it runs.
            new = config.update_file(self.config_path, {"audit_db": str(self.db), **changes})
            self._stop_agent()
            self.cfg = new
            dropped = [p for p in old.watch_paths if p not in new.watch_paths]
            for path in dropped:
                try:
                    CanaryManager([path], old.canary.count, old.canary.vault_dirname).remove()
                except OSError as exc:
                    log.warning("could not remove bait files from %s: %s", path, exc)
            self._start_agent()
        self._recount.set()
        for cb in self.on_change:
            cb()

    # -- demo ----------------------------------------------------------------
    def _sandbox_ready(self) -> bool:
        return (self.attack.sandbox / ".mock_ransomware_sandbox").is_file()

    @staticmethod
    def _covered(path: Path, folders: Iterable[Path]) -> bool:
        return any(f.resolve() == path or f.resolve() in path.parents for f in folders)

    def reset_sandbox(self) -> None:
        """Regenerate the demo documents while no agent watches: it would take
        hundreds of rewritten files for an attack."""
        with self._lock:
            if self.attack.running():
                raise RuntimeError("attack in progress")
            self._stop_agent()
            try:
                self.attack.reset()
            finally:
                self._start_agent()

    def launch_attack(self, rate: float, stealth: bool) -> int:
        """Run the simulator in the sandbox, creating and watching it if needed."""
        with self._lock:
            if self.attack.running():
                raise RuntimeError("attack already running")
            if self.agent is None:
                raise RuntimeError(self.error or "the agent is not running")
            # The first creation counts as a reset too: the sandbox may lie in a protected folder.
            if not self._sandbox_ready() or \
                    self.attack.state()["plaintext"] < min(MIN_DEMO_FILES, self.attack.files):
                self.reset_sandbox()
                time.sleep(SETTLE_AFTER_RESTART)
            elif not self._covered(self.attack.sandbox, self.agent.cfg.watch_paths):
                self._restart()
                time.sleep(SETTLE_AFTER_RESTART)
            if self.agent is None:
                raise RuntimeError(self.error or "the agent is not running")
            return self.attack.launch(rate, stealth)

    def main_folder(self, files: Iterable[str]) -> str:
        """Name of the protected folder most of ``files`` are in, for messages."""
        names = {self.attack.sandbox: "the demo sandbox",
                 **{p.resolve(): p.name or str(p) for p in self.cfg.watch_paths}}
        hits = [name for f in files for root, name in names.items() if root in Path(f).parents]
        return max(set(hits), key=hits.count) if hits else "a protected folder"

    # -- status --------------------------------------------------------------
    def _count_loop(self) -> None:
        while not self._closed.is_set():
            self._recount.clear()
            counts = {}
            for path in list(self.cfg.watch_paths):
                n = 0
                for _, dirs, files in os.walk(path):
                    if self._closed.is_set():
                        return
                    dirs[:] = [d for d in dirs if d != self.cfg.canary.vault_dirname]
                    n += len(files)
                counts[path] = n
                self._counts = {**self._counts, path: n}
            self._counts = counts
            self._recount.wait(COUNT_INTERVAL)

    def _bait_slots(self, state: str) -> str:
        """One char per bait file; '0' if it is damaged in any protected folder."""
        n = self.cfg.canary.count
        if not n or not state:
            return ""
        return "".join("0" if "0" in state[i::n] else "1" for i in range(min(n, len(state))))

    def status(self) -> dict[str, Any]:
        last = incidents.last_metrics(self.db)
        now = time.time()
        fresh = last is not None and now - last["ts"] < ALIVE_WITHIN
        d = self.cfg.detection
        slots = self._bait_slots(last["canary_state"] or "") if last and self.agent else ""
        return {
            "app": "sentinel-client",
            "version": __version__,
            "pid": os.getpid(),
            "running": self.agent is not None,
            "responding": fresh,
            "error": self.error,
            "mode": self.mode,
            "cpu_percent": last["cpu"] if fresh else None,
            "ram_mb": psutil.Process().memory_info().rss / 2**20,
            "folders": [{"name": p.name or str(p), "path": str(p), "exists": p.is_dir(),
                         "files": self._counts.get(p)} for p in self.cfg.watch_paths],
            "canary": {"enabled": self.cfg.canary.enabled, "slots": slots,
                       "intact": slots.count("1"), "total": len(slots)},
            "last_check": last["ts"] if last else None,
            "velocity": last["velocity"] if fresh else None,
            "entropy": last["entropy"] if fresh else None,
            "history": incidents.recent_metrics(self.db),
            "thresholds": {k: getattr(d, k) for k in THRESHOLDS},
            "trusted": list(self.cfg.mitigation.whitelist),
            "attack_running": self.attack.running(),
            "incident": incidents.current_incident(self.db, now),
            "recent_incident": incidents.any_recent(self.db, now),
            "server_time": now,
        }


def _check_folders(value: Any) -> list[Path]:
    if not isinstance(value, list) or not all(isinstance(p, str) and p.strip() for p in value):
        raise ValueError("watch_paths must be a list of folder paths")
    if not value:
        raise ValueError("at least one folder must stay protected")
    folders: list[Path] = []
    for raw in value:
        path = config.expand_path(raw.strip())
        if not path.is_absolute():
            raise ValueError(f"{raw}: not an absolute path")
        if not path.is_dir():
            raise ValueError(f"{raw}: folder does not exist")
        if path not in folders:
            folders.append(path)
    for a in folders:
        for b in folders:
            if b.resolve() in a.resolve().parents:
                raise ValueError(f"{a} is already covered by {b}")
    return folders


def _check_thresholds(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError("thresholds must be an object")
    for key, v in value.items():
        if key not in THRESHOLDS:
            raise ValueError(f"unknown threshold: {key}")
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v):
            raise ValueError(f"{key} must be a number")
    if "confirmation_signals" in value and value["confirmation_signals"] != int(value["confirmation_signals"]):
        raise ValueError("confirmation_signals must be 1, 2 or 3")
    return {k: int(v) if k == "confirmation_signals" else float(v) for k, v in value.items()}
