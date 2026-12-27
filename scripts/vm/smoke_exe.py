"""Smoke test of the built executable: demo server + attack + kill, no Python needed by the exe.

    python scripts/vm/smoke_exe.py dist/sentinel.exe

Starts `sentinel demo` on a temporary sandbox, launches the bundled simulator
through the dashboard API, and checks the audit log for a termination.
Exit code 0 = the executable detected and stopped the simulator.

    python scripts/vm/smoke_exe.py dist/client/Sentinel.exe --client

does the same with the windowed desktop client and its API: the client must
start with its window hidden, and report the stopped simulator as an incident.
An attack can cause several verdicts; an ambiguous one is alert-only and the
next may stop the simulator, so all of them are considered.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

import psutil

PORT = 8799
BASE = f"http://127.0.0.1:{PORT}"


def request(path: str, data: dict | None = None, header: str = "X-Sentinel-Demo") -> dict | str:
    req = urllib.request.Request(BASE + path)
    if data is not None:
        req.data = json.dumps(data).encode()
        req.add_header("Content-Type", "application/json")
        req.add_header(header, "1")
        req.method = "POST"
    with urllib.request.urlopen(req, timeout=10) as resp:
        body = resp.read().decode()
    try:
        return json.loads(body)
    except json.JSONDecodeError:
        return body


def kill_tree(proc: subprocess.Popen) -> None:
    try:
        parent = psutil.Process(proc.pid)
        for p in [*parent.children(recursive=True), parent]:
            p.kill()
    except psutil.Error:
        pass


def wait_until(what: str, check, timeout: float = 60.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if value := check():
                return value
        except OSError:
            pass
        time.sleep(0.5)
    raise SystemExit(f"SMOKE TEST FAILED: {what} did not happen within {timeout:.0f} s")


def attack_incidents(timeout: float = 60.0) -> list[dict]:
    """The incidents of the running attack, once its outcome is certain.

    That is when one is "stopped" and fully recorded, or when the simulator has
    exited and no verdict is pending. A verdict being worked on is not listed
    yet, but the agent writes no telemetry meanwhile: fresh telemetry from well
    after the exit means it has dealt with everything the simulator did.
    """
    deadline = time.monotonic() + timeout
    exited = None
    found: list[dict] = []
    while time.monotonic() < deadline:
        state, status = request("/api/state"), request("/api/status")
        found = request("/api/incidents")["incidents"]
        if any(i["state"] == "stopped" and i["files_changed"] is not None for i in found):
            break
        if not state["attack"]["running"]:
            exited = exited or status["server_time"]
            last = status["last_check"] or 0.0
            idle = last > exited + 2.0 and status["server_time"] - last < 1.0
            if idle and not any(i["state"] == "pending" for i in found):
                break
        time.sleep(0.5)
    return found


def was_stopped(found: list[dict]) -> bool:
    return any(i["state"] == "stopped" and (i["files_changed"] or 0) > 0 for i in found)


def client(exe: Path) -> int:
    work = Path(tempfile.mkdtemp(prefix="sentinel-client-smoke-"))
    docs = work / "Documents"
    docs.mkdir()
    config = work / "config.yaml"
    config.write_text(json.dumps({"watch_paths": [str(docs)]}), encoding="utf-8")  # JSON is valid YAML
    proc = subprocess.Popen([str(exe), "--minimized", "--port", str(PORT), "--config", str(config)], cwd=work)
    try:
        status = wait_until("agent start", lambda: (s := request("/api/status"))["responding"] and s)
        print("client", status["version"], "| bait files:", status["canary"]["intact"], "| mode:", status["mode"])
        print("UI:", "app.js" in request("/client/"))
        again = subprocess.run([str(exe), "--port", str(PORT)], timeout=60).returncode
        print("second launch hands over, exit code", again)
        print("attack:", request("/api/attack", {"rate": 100}))
        found = attack_incidents()
        ok = was_stopped(found) and again == 0 and proc.poll() is None
        for i in found if not ok else [i for i in found if i["state"] == "stopped"]:
            print(json.dumps(request(f"/api/incidents/{i['id']}"), indent=2))
        print(f"{len(found)} incident(s):", ", ".join(i["state"] for i in reversed(found)) or "none")
    finally:
        kill_tree(proc)
        log = work / "client.log"
        print(log.read_text(encoding="utf-8")[-3000:] if log.exists() else "no client.log")
    print("SMOKE TEST PASSED: the desktop client stopped the simulator" if ok else "SMOKE TEST FAILED")
    return 0 if ok else 1


def main() -> int:
    exe = Path(sys.argv[1]).resolve()
    if "--client" in sys.argv[2:]:
        return client(exe)
    work = Path(tempfile.mkdtemp(prefix="sentinel-smoke-"))
    db = work / "audit.db"
    print(subprocess.run([str(exe), "--version"], capture_output=True, text=True, check=True).stdout.strip())
    demo = subprocess.Popen([str(exe), "demo", "--no-browser", "--port", str(PORT),
                             "--sandbox", str(work / "sandbox"), "--db", str(db)], cwd=work)
    try:
        for _ in range(60):  # onefile builds unpack themselves first
            try:
                request("/")
                break
            except OSError:
                time.sleep(1)
        else:
            print("dashboard never came up")
            return 1
        time.sleep(2)
        print("attack:", request("/api/attack", {"rate": 100}))
        for _ in range(60):
            state = request("/api/state")
            if not state["attack"]["running"]:
                break
            time.sleep(1)
        time.sleep(2)
        print("final attack state:", state["attack"])
    finally:
        kill_tree(demo)
    audit = subprocess.run([str(exe), "audit", "--db", str(db), "-n", "20"],
                           capture_output=True, text=True, cwd=work).stdout
    print(audit)
    if "mitigation" in audit and ("terminated:" in audit or "killed:" in audit):
        print("SMOKE TEST PASSED: simulator detected and stopped by the executable")
        return 0
    print("SMOKE TEST FAILED: no termination in the audit log")
    return 1


if __name__ == "__main__":
    sys.exit(main())
