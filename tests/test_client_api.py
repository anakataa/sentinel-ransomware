"""Desktop-client API: status, incidents, activity, config, trust.

The simulator is never aimed at anything but its own sandbox, and in the one
end-to-end test only that simulator can be stopped (see ClientAgent._may_stop).
"""

import http.client
import json
import threading
import time
from contextlib import contextmanager
from pathlib import Path

import pytest
import yaml

from sentinel import __version__, config, incidents
from sentinel.audit import AuditLog
from sentinel.dashboard import serve
from sentinel.event_listener import EventKind, FileEvent
from sentinel.service import AgentService, affected_files, peak_rate

CLIENT = {"X-Sentinel-Client": "1"}
DEMO = {"X-Sentinel-Demo": "1"}


def request(httpd, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=60)
    data = body if body is None or isinstance(body, bytes) else json.dumps(body)
    conn.request(method, path, body=data, headers=headers or {})
    r = conn.getresponse()
    payload = json.loads(r.read())
    conn.close()
    return r.status, payload


@contextmanager
def _client(tmp_path):
    docs = tmp_path / "Documents"
    docs.mkdir()
    for i in range(3):
        (docs / f"{i}.txt").write_text("hello")
    cfg = tmp_path / "data" / "config.yaml"
    cfg.parent.mkdir()
    cfg.write_text(yaml.safe_dump({"watch_paths": [str(docs)], "log_level": "INFO",
                                   "mitigation": {"enabled": False, "whitelist": ["7z.exe"]}}))
    service = AgentService(cfg, files=150)
    service.start()
    httpd = serve(service.db, service.attack.sandbox, port=0, service=service)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        yield httpd, service, docs, cfg
    finally:
        httpd.shutdown()
        httpd.server_close()
        service.stop()


@pytest.fixture
def client(tmp_path):
    with _client(tmp_path) as c:
        yield c


@pytest.fixture(scope="module")
def shared_client(tmp_path_factory):
    """One running agent for all tests whose requests must be refused anyway."""
    with _client(tmp_path_factory.mktemp("shared")) as c:
        yield c


def wait_for(check, timeout=10.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        value = check()
        if value:
            return value
        time.sleep(0.1)
    raise AssertionError("condition not met in time")


def write_incident(log: AuditLog, ts: float, action: str | None = "terminated", process="evil.exe", pid=42,
                   reason=None, extra=True) -> int:
    log.write("ALERT", "signal", "canary signal fired", ts=ts, path="C:/d/!_Passwords.txt", details={"value": 1.0})
    log.write("WARNING", "signal", "entropy signal fired", ts=ts + 0.1, path="C:/d/a.locked", details={"value": 7.91})
    vid = log.write("ALERT", "verdict", "ransomware behavior: x", ts=ts + 0.4, pid=pid, process=process,
                    details={"signals": ["canary", "entropy"], "no_action_reason": reason})
    if action:
        log.write("ACTION", "mitigation", f"{action}: {process}", ts=ts + 0.5, pid=pid, process=process,
                  details={"exe": "C:/tmp/evil.exe"})
    if extra:
        log.write("INFO", "incident", "incident details", ts=ts + 0.6, details={
            "verdict_id": vid, "files_changed": 2, "files": ["C:/d/a.locked", "C:/d/b.locked"], "bait_total": 12,
            "peaks": {"velocity": 73.0, "entropy": 7.8, "canary": 2},
            "limits": {"velocity": 50.0, "entropy": 7.5}, "signed": False})
    return vid


# -- status ------------------------------------------------------------------

def test_status(client):
    httpd, service, docs, _ = client
    wait_for(lambda: service.status()["responding"] and service.status()["folders"][0]["files"] is not None)
    status, s = request(httpd, "GET", "/api/status")
    assert status == 200
    assert s["app"] == "sentinel-client" and s["version"] == __version__
    assert s["running"] and s["mode"] == "watch-only" and s["error"] is None
    assert s["folders"] == [{"name": "Documents", "path": str(docs), "exists": True, "files": 3}]  # baits excluded
    assert s["canary"] == {"enabled": True, "slots": "1" * 12, "intact": 12, "total": 12}
    assert s["ram_mb"] > 1 and s["cpu_percent"] is not None
    assert time.time() - s["last_check"] < 5
    assert s["thresholds"]["velocity_threshold"] == 50.0
    assert s["incident"] is None


def test_bait_slots_merge_folders(client):
    _, service, *_ = client
    assert service._bait_slots("1" * 12 + "0" + "1" * 11) == "0" + "1" * 11
    assert service._bait_slots("") == ""


def test_without_folders_agent_is_idle(tmp_path):
    service = AgentService(tmp_path / "config.yaml")
    service.start()
    try:
        s = service.status()
        assert not s["running"] and "No folders" in s["error"]
        with pytest.raises(RuntimeError):
            service.launch_attack(10, False)
    finally:
        service.stop()


def test_status_needs_the_client(tmp_path):
    httpd = serve(tmp_path / "a.db", tmp_path / "sandbox", port=0, files=5)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        assert request(httpd, "GET", "/api/status")[0] == 404
        assert request(httpd, "POST", "/api/config", {}, CLIENT)[0] == 404
        assert request(httpd, "GET", "/api/incidents") == (200, {"incidents": []})
    finally:
        httpd.shutdown()
        httpd.server_close()


# -- incidents and activity ----------------------------------------------------

def test_incident_list_and_detail(client):
    httpd, service, *_ = client
    now = time.time()
    first = write_incident(service.audit, now - 30)
    second = write_incident(service.audit, now - 10, action=None, pid=None, process=None,
                            reason="no process accounts for the writes", extra=False)
    _, body = request(httpd, "GET", "/api/incidents")
    newest, oldest = body["incidents"]
    assert (newest["id"], newest["state"], newest["action"]) == (second, "alert", None)
    assert newest["files_changed"] is None
    assert (oldest["id"], oldest["state"], oldest["action"], oldest["files_changed"]) == (
        first, "stopped", "terminated", 2)
    assert oldest["process"] == "evil.exe" and oldest["pid"] == 42

    status, d = request(httpd, "GET", f"/api/incidents/{first}")
    assert status == 200
    assert d["stopped_after"] == pytest.approx(0.4, abs=0.01)
    signals = {s["kind"]: s for s in d["signals"]}
    assert signals["entropy"] == {"kind": "entropy", "triggered": True, "peak": 7.91, "limit": 7.5}
    assert signals["velocity"]["peak"] == 73.0 and not signals["velocity"]["triggered"]
    assert signals["canary"]["peak"] == 2
    assert d["stopped_process"] == {"name": "evil.exe", "pid": 42, "exe": "C:/tmp/evil.exe", "signed": False}
    assert d["affected_files"] == ["C:/d/a.locked", "C:/d/b.locked"]
    assert [t["text"] for t in d["timeline"]] == [
        "Bait file !_Passwords.txt was changed", "Entropy 7.9 in new file contents (a.locked)",
        "Signals agree — writer identified as evil.exe (PID 42)", "Process terminated",
        "2 files changed before stop · saved to audit log"]

    _, d = request(httpd, "GET", f"/api/incidents/{second}")
    assert d["stopped_process"] is None and d["stopped_after"] is None and d["affected_files"] is None
    assert d["no_action_reason"] == "no process accounts for the writes"


@pytest.mark.parametrize("bad", ["999999", "abc", "-1", "", "1/2", "9" * 40, "%C2%B2"])
def test_unknown_incident_is_404(shared_client, bad):
    assert request(shared_client[0], "GET", f"/api/incidents/{bad}")[0] == 404


def test_watch_only_verdict_is_an_alert(tmp_path):
    log = AuditLog(tmp_path / "a.db")
    write_incident(log, time.time(), action="monitor-only")
    (i,) = incidents.list_incidents(log.db_path)
    assert i["state"] == "alert" and "Watch-only" in i["no_action_reason"]
    log.close()


def test_current_incident_rules(tmp_path):
    log, now = AuditLog(tmp_path / "a.db"), time.time()
    current = lambda: incidents.current_incident(log.db_path, now)  # noqa: E731
    write_incident(log, now - 25 * 3600)
    assert current() is None                                     # older than a day
    stop = write_incident(log, now - 600)
    write_incident(log, now - 590, action=None, reason="too little written")
    assert current()["id"] == stop                               # same attack: keep showing the stop
    late = write_incident(log, now - 60, action=None, reason="ambiguous", process="other.exe")
    assert current()["id"] == late
    log.write("INFO", "system", incidents.TRUSTED_MESSAGE, process="OTHER.exe", ts=now - 50)
    assert current()["process"] == "evil.exe"
    log.write("INFO", "system", incidents.TRUSTED_MESSAGE, process="evil.exe", ts=now - 40)
    assert current() is None
    again = write_incident(log, now - 10, action=None, reason="best match evil.exe is whitelisted")
    assert current()["id"] == again                              # trusted, but alerts still show
    log.close()


def test_resolved_incident_is_no_longer_current(tmp_path):
    log, now = AuditLog(tmp_path / "a.db"), time.time()
    service = AgentService(tmp_path / "config.yaml")
    service.db, service.audit = log.db_path, log
    current = lambda: incidents.current_incident(log.db_path, now)  # noqa: E731
    resolved = lambda i: incidents.get_incident(log.db_path, i)["resolved"]  # noqa: E731
    old = write_incident(log, now - 900, process="old.exe")
    stop = write_incident(log, now - 600)
    follow_up = write_incident(log, now - 590, action=None, reason="too little written")
    assert current()["id"] == stop and not resolved(stop)
    service.dismiss(stop)
    assert current() is None                                     # nor the alert hidden behind the stop
    assert resolved(old) and resolved(stop) and resolved(follow_up)
    newer = write_incident(log, now - 60)
    assert current()["id"] == newer and not resolved(newer)
    service.dismiss(old)                                         # doesn't reopen or resolve anything else
    assert current()["id"] == newer and resolved(stop)
    assert len(incidents.list_incidents(log.db_path)) == 4       # nothing is deleted
    log.close()


def test_dismiss(client):
    httpd, service, _, cfg = client
    vid = write_incident(service.audit, time.time() - 5)
    agent, text = service.agent, cfg.read_text()
    for bad in (None, "", str(vid), True, 1.0, 0, -1, vid + 1000, vid - 1, 2**70, [vid]):  # vid - 1: a signal
        status, reply = request(httpd, "POST", "/api/dismiss", {"id": bad}, CLIENT)
        assert (status, reply["error"]) == (400, "unknown incident"), bad
    assert service.status()["incident"]["id"] == vid
    assert request(httpd, "POST", "/api/dismiss", {"id": vid}, CLIENT) == (200, {"ok": True})
    s = service.status()
    assert s["incident"] is None and s["recent_incident"]
    assert request(httpd, "GET", f"/api/incidents/{vid}")[1]["resolved"]
    row = service.audit.recent(1, category="system")[0]
    assert row.message == incidents.RESOLVED_MESSAGE and row.details["incident_id"] == vid
    assert service.agent is agent and cfg.read_text() == text    # no restart, nothing trusted


def test_activity(client):
    httpd, service, *_ = client
    write_incident(service.audit, time.time())
    _, body = request(httpd, "GET", "/api/activity?limit=2")
    assert [e["category"] for e in body["events"]] == ["mitigation", "verdict"]  # no internal rows
    assert body["events"][0]["details"]["exe"] == "C:/tmp/evil.exe"
    for bad in ("0", "x", "-5", "99999999999"):
        assert request(httpd, "GET", f"/api/activity?limit={bad}")[0] == 400


# -- config --------------------------------------------------------------------

def test_config_update_restarts_agent_and_saves(client):
    httpd, service, docs, cfg = client
    other = docs.parent / "Pictures"
    other.mkdir()
    before = service.agent
    assert (docs / ".sentinel_canary").is_dir()
    status, body = request(httpd, "POST", "/api/config", {
        "watch_paths": [str(other)], "mode": "protect", "thresholds": {"velocity_threshold": 80}}, CLIENT)
    assert (status, body) == (200, {"ok": True})
    assert service.agent is not before and service.agent.mitigator.enabled
    assert service.agent.velocity.threshold == 80
    assert not (docs / ".sentinel_canary").exists()              # no baits left in a dropped folder
    assert (other / ".sentinel_canary").is_dir()
    saved = yaml.safe_load(cfg.read_text(encoding="utf-8"))
    assert saved["watch_paths"] == [str(other)] and saved["mitigation"]["enabled"] is True
    assert saved["mitigation"]["whitelist"] == ["7z.exe"] and saved["log_level"] == "INFO"


@pytest.mark.parametrize("body, message", [
    ({"thresholds": {"entropy_threshold": 9}}, "entropy_threshold"),
    ({"thresholds": {"velocity_threshold": 0}}, "velocity_threshold"),
    ({"thresholds": {"velocity_threshold": "fast"}}, "must be a number"),
    ({"thresholds": {"confirmation_signals": 4}}, "confirmation_signals"),
    ({"thresholds": {"nope": 1}}, "unknown threshold"),
    ({"mode": "off"}, "mode must be"),
    ({"watch_paths": []}, "at least one folder"),
    ({"watch_paths": ["relative/dir"]}, "absolute"),
    ({"watch_paths": "C:/"}, "list of folder"),
    ({"audit_db": "x"}, "unknown setting"),
    (b"not json", "JSON object"),
    (b'{"thresholds": {"velocity_threshold": NaN}}', "must be a number"),
])
def test_config_validation_errors(shared_client, body, message):
    httpd, service, _, cfg = shared_client
    text, agent = cfg.read_text(), service.agent
    status, reply = request(httpd, "POST", "/api/config", body, CLIENT)
    assert status == 400 and message in reply["error"]
    assert cfg.read_text() == text and service.agent is agent    # nothing written or restarted


def test_config_rejects_missing_and_nested_folders(client):
    httpd, _, docs, _ = client
    status, reply = request(httpd, "POST", "/api/config", {"watch_paths": [str(docs / "gone")]}, CLIENT)
    assert status == 400 and "does not exist" in reply["error"]
    status, reply = request(httpd, "POST", "/api/config", {"watch_paths": [str(docs), str(docs.parent)]}, CLIENT)
    assert status == 400 and "already covered" in reply["error"]


def test_config_with_bom_from_the_installer(tmp_path):
    cfg = tmp_path / "config.yaml"
    cfg.write_text(yaml.safe_dump({"watch_paths": [str(tmp_path / "Zdjęcia")]}, allow_unicode=True), encoding="utf-8-sig")
    assert config.load(cfg).watch_paths == [tmp_path / "Zdjęcia"]
    assert config.update_file(cfg, {"mitigation": {"enabled": False}}).watch_paths == [tmp_path / "Zdjęcia"]


# -- trust ---------------------------------------------------------------------

def test_trust_and_untrust(client):
    httpd, service, _, cfg = client
    write_incident(service.audit, time.time() - 5)
    assert service.status()["incident"]["process"] == "evil.exe"
    assert request(httpd, "POST", "/api/trust", {"process": "evil.exe"}, CLIENT)[0] == 200
    assert "EVIL.exe" in service.agent.whitelist
    assert yaml.safe_load(cfg.read_text())["mitigation"]["whitelist"] == ["7z.exe", "evil.exe"]
    assert service.status()["incident"] is None
    assert request(httpd, "POST", "/api/trust", {"process": "Evil.exe", "remove": True}, CLIENT)[0] == 200
    assert "evil.exe" not in service.agent.whitelist
    for bad in (None, "", 5, "C:\\x\\evil.exe", "a*b"):
        assert request(httpd, "POST", "/api/trust", {"process": bad}, CLIENT)[0] == 400


# -- access control --------------------------------------------------------------

@pytest.mark.parametrize("path", ["/api/config", "/api/trust", "/api/dismiss", "/api/show", "/api/quit", "/api/attack",
                                  "/api/reset", "/api/x"])
def test_posts_need_the_right_header(shared_client, path):
    httpd = shared_client[0]
    wrong = CLIENT if path in ("/api/attack", "/api/reset") else DEMO
    assert request(httpd, "POST", path, {})[0] == 403
    assert request(httpd, "POST", path, {}, wrong)[0] == 403


def test_refused_posts_always_get_an_answer(shared_client):
    """The body is read before the 403; otherwise Windows resets some connections."""
    for _ in range(300):
        assert request(shared_client[0], "POST", "/api/config", {"mode": "x" * 2000})[0] == 403


@pytest.mark.parametrize("method, path", [
    ("GET", "/api/status"), ("GET", "/api/incidents"), ("GET", "/api/incidents/1"), ("GET", "/api/activity"),
    ("POST", "/api/config"), ("POST", "/api/trust"), ("POST", "/api/dismiss"), ("POST", "/api/show"),
    ("POST", "/api/quit")])
def test_foreign_host_is_rejected(shared_client, method, path):
    headers = {**CLIENT, "Host": "evil.example:8765"}
    assert request(shared_client[0], method, path, {} if method == "POST" else None, headers)[0] == 403


def test_show_calls_back_and_large_bodies_are_refused(client):
    httpd, service, *_ = client
    shown = threading.Event()
    service.on_show = shown.set
    assert request(httpd, "POST", "/api/show", {}, CLIENT)[0] == 200 and shown.is_set()
    assert request(httpd, "POST", "/api/config", None, {**CLIENT, "Content-Length": "9999999"})[0] == 413


def test_port_in_use_is_detected(client):
    httpd, service, *_ = client
    with pytest.raises(OSError):
        serve(service.db, service.attack.sandbox, port=httpd.server_address[1], service=service)


# -- incident record ------------------------------------------------------------

def test_affected_files_counts_each_document_once():
    def ev(kind, path, dest=None):
        return FileEvent(EventKind(kind), Path(path), 0.0, Path(dest) if dest else None)
    events = [
        ev("created", "a.txt.locked"), ev("modified", "a.txt.locked"), ev("deleted", "a.txt"),  # copy + delete
        ev("modified", "b.txt"), ev("moved", "b.txt", "b.txt.locked"),                          # in place + rename
        ev("created", "tmp1"), ev("deleted", "tmp1"),                                           # temporary
        ev("deleted", "c.txt"),                                                                 # wiped
    ]
    assert affected_files(events) == [Path("a.txt.locked"), Path("b.txt.locked"), Path("c.txt")]


def test_peak_rate():
    assert peak_rate([], 1.0) == 0
    assert peak_rate([0.0, 0.1, 0.2, 5.0, 5.1], 1.0) == 3
    assert peak_rate([0.0, 0.1, 0.2, 0.3], 0.5) == 8
