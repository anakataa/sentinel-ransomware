"""Local dashboard server — the HTML dashboard on top of the live audit DB.

The agent and the dashboard share nothing but the SQLite file: the agent
writes ``audit_log`` and ``metrics``; this server reads them read-only
and serves ``dashboard/sentinel_dashboard.html`` plus a small JSON API:

    GET  /api/state?since=<id>   new audit events, recent metrics, attack + sandbox state
    POST /api/attack             launch scripts/mock_ransomware.py against the sandbox
    POST /api/reset              regenerate the sandbox's synthetic documents
    GET  /api/incidents[/<id>]   verdicts, and one verdict in detail
    GET  /api/activity?limit=    recent audit rows

With an ``AgentService`` (the desktop client) it also serves:

    GET  /api/status             agent state, folders, bait files, thresholds
    POST /api/config             folders / mode / thresholds; restarts the agent
    POST /api/trust              add a program to the whitelist ("remove": true undoes it)
    POST /api/dismiss            mark an incident ("id") and all earlier ones as resolved
    GET  /client/                the client UI (src/sentinel/client/ui)
    POST /api/show               bring the running client's window to the front
    POST /api/quit               stop the client (used by the installer)

Binds to 127.0.0.1 only. The two demo POSTs require an ``X-Sentinel-Demo``
header, the others ``X-Sentinel-Client``: a custom header forces a CORS preflight, which this server never grants,
so other web pages can't trigger the simulator. The Host header is
checked against localhost to defeat DNS rebinding.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import subprocess
import sys
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, urlparse

import psutil

from . import incidents

if TYPE_CHECKING:
    from .service import AgentService

log = logging.getLogger(__name__)

if getattr(sys, "frozen", False):
    # PyInstaller build: dashboard HTML and simulator are bundled next to the code.
    REPO_ROOT = Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
else:
    REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_HTML = REPO_ROOT / "dashboard" / "sentinel_dashboard.html"
MOCK = REPO_ROOT / "scripts" / "mock_ransomware.py"
METRICS_WINDOW = 60.0      # seconds of telemetry returned on the first poll
MAX_EVENTS = 200
MAX_BODY = 64 * 1024
DEMO_POSTS = ("/api/attack", "/api/reset")
UI_DIR = Path(__file__).resolve().parent / "client" / "ui"
UI_TYPES = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
            ".js": "text/javascript; charset=utf-8", ".woff2": "font/woff2"}
# The client UI is fully local; the policy keeps it that way.
UI_POLICY = ("default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self';"
             " img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
CLIENT_POSTS = ("/api/config", "/api/trust", "/api/dismiss", "/api/show", "/api/quit")


class AttackRunner:
    """Owns at most one mock-ransomware process against the sandbox."""

    def __init__(self, sandbox: Path, files: int = 300) -> None:
        self.sandbox = sandbox.resolve()
        self.files = files
        self._proc: subprocess.Popen[bytes] | None = None
        self._started: float | None = None
        self._ended: float | None = None
        self._profile: str | None = None
        self._baseline = 0  # encrypted files already present when the attack started
        self._lock = threading.Lock()

    def _mock(self, *args: str) -> list[str]:
        if getattr(sys, "frozen", False):
            # No separate Python in a frozen build: the exe runs the bundled simulator.
            return [sys.executable, "_mock", *args, "--target", str(self.sandbox)]
        return [sys.executable, str(MOCK), *args, "--target", str(self.sandbox)]

    def ensure_sandbox(self) -> None:
        if not (self.sandbox / ".mock_ransomware_sandbox").is_file():
            self.reset()

    def running(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def owns(self, pid: int) -> bool:
        """True if ``pid`` is the running simulator launched here, or its descendant.

        Descendants matter: a Windows venv ``python.exe`` is a launcher that
        runs the real interpreter as a child, and that child does the writing.
        ``sentinel demo`` passes this to the agent as its kill filter.
        """
        proc = self._proc
        if proc is None or proc.poll() is not None:
            return False
        if pid == proc.pid:
            return True
        try:
            return any(p.pid == proc.pid for p in psutil.Process(pid).parents())
        except psutil.Error:
            return False

    def reset(self) -> None:
        with self._lock:
            if self.running():
                raise RuntimeError("attack in progress")
            subprocess.run(self._mock("setup") + ["--files", str(self.files)],
                           check=True, capture_output=True)
            self._proc = None
            self._started = self._ended = None

    def launch(self, rate: float, stealth: bool) -> int:
        if not MOCK.is_file():
            raise RuntimeError(f"simulator not found at {MOCK}")
        with self._lock:
            if self.running():
                raise RuntimeError("attack already running")
            args = self._mock("encrypt") + ["--rate", str(rate)]
            if stealth:
                args.append("--skip-hidden")
            self._baseline = self._count()[1]
            self._proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self._started, self._ended = time.time(), None
            self._profile = "stealth (skips canary vault)" if stealth else "standard"
            log.warning("demo attack launched: pid %d, rate %s files/s, %s", self._proc.pid, rate, self._profile)
            return self._proc.pid

    def _count(self) -> tuple[int, int]:
        """(plaintext, encrypted) documents in the sandbox, canary vault excluded."""
        plain = locked = 0
        if self.sandbox.is_dir():
            for p in self.sandbox.rglob("*"):
                if not p.is_file() or ".sentinel_canary" in p.parts:
                    continue
                if p.name.endswith(".locked"):
                    locked += 1
                elif p.suffix == ".txt" and not p.name.startswith("README_"):
                    plain += 1
        return plain, locked

    def state(self) -> dict[str, Any]:
        plain, locked = self._count()
        proc = self._proc
        code = proc.poll() if proc else None
        if proc is not None and code is not None and self._ended is None:
            self._ended = time.time()
        return {
            "sandbox": str(self.sandbox),
            "plaintext": plain,
            "encrypted": locked,
            "attack": None if proc is None else {
                "pid": proc.pid,
                "running": code is None,
                "returncode": code,
                "profile": self._profile,
                "started": self._started,
                "ended": self._ended,
                "encrypted_by_attack": max(0, locked - self._baseline),
            },
        }


def _read_db(db: Path, since_id: int, since_ts: float | None) -> dict[str, Any]:
    if not db.exists():
        return {"events": [], "metrics": [], "agent": None, "threats_blocked": 0}
    conn = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True, timeout=1.0)
    try:
        conn.row_factory = sqlite3.Row
        if since_id > 0:
            rows = conn.execute("SELECT * FROM audit_log WHERE id > ? ORDER BY id LIMIT ?",
                                (since_id, MAX_EVENTS)).fetchall()
        else:  # first poll: the latest events, not the oldest
            rows = conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?",
                                (MAX_EVENTS,)).fetchall()[::-1]
        events = [dict(r) for r in rows]
        for e in events:
            e["details"] = json.loads(e["details"]) if e["details"] else {}
        cutoff = since_ts if since_ts is not None else time.time() - METRICS_WINDOW
        try:
            metrics = [dict(r) for r in conn.execute(
                "SELECT * FROM metrics WHERE ts > ? ORDER BY ts", (cutoff,))]
            last = conn.execute("SELECT MAX(ts) FROM metrics").fetchone()[0]
        except sqlite3.OperationalError:  # DB written by an agent without telemetry
            metrics, last = [], None
        started = conn.execute(
            "SELECT ts, details FROM audit_log WHERE category='system' AND message='agent started'"
            " ORDER BY id DESC LIMIT 1").fetchone()
        blocked = conn.execute(
            "SELECT COUNT(*) FROM audit_log WHERE category='mitigation'"
            " AND (message LIKE 'terminated:%' OR message LIKE 'killed:%')"
            + (" AND ts >= ?" if started else ""), (started["ts"],) if started else ()).fetchone()[0]
    finally:
        conn.close()
    agent = None
    if started:
        details = json.loads(started["details"] or "{}")
        agent = {
            "started": started["ts"],
            "alive": last is not None and time.time() - last < 3.0,
            "mitigation": details.get("mitigation"),
            "watch_paths": details.get("watch_paths", []),
            "canaries": details.get("canaries"),
        }
    return {"events": events, "metrics": metrics, "agent": agent, "threats_blocked": blocked}


def _ui_files() -> dict[str, Path]:
    """URL path -> file. A fixed table, so no request can name another file."""
    files = {f"/client/{p.relative_to(UI_DIR).as_posix()}": p
             for p in UI_DIR.rglob("*") if p.suffix in UI_TYPES}
    files["/client/"] = UI_DIR / "index.html"
    return files


def make_handler(html: Path, db: Path, attack: AttackRunner, service: "AgentService | None" = None):
    ui = _ui_files() if service is not None else {}

    class Handler(BaseHTTPRequestHandler):
        server_version = "SentinelDashboard/0.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            log.debug("http: " + fmt, *args)

        def _send(self, status: int, body: bytes, ctype: str, policy: str | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            if policy:
                self.send_header("Content-Security-Policy", policy)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, obj: Any, status: int = 200) -> None:
            self._send(status, json.dumps(obj, default=str).encode(), "application/json")

        def _local_host(self) -> bool:
            host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]")
            return host in ("127.0.0.1", "localhost", "::1")

        def do_GET(self) -> None:
            if not self._local_host():
                return self._json({"error": "forbidden host"}, HTTPStatus.FORBIDDEN)
            url = urlparse(self.path)
            if url.path in ("/", "/index.html"):
                return self._send(200, html.read_bytes(), "text/html; charset=utf-8")
            if url.path == "/api/state":
                q = parse_qs(url.query)
                since_id = int(q.get("since", ["0"])[0] or 0)
                since_ts = float(q["since_ts"][0]) if q.get("since_ts") else None
                return self._json({**_read_db(db, since_id, since_ts), **attack.state(),
                                   "server_time": time.time()})
            if url.path in ui:
                file = ui[url.path]
                return self._send(200, file.read_bytes(), UI_TYPES[file.suffix], UI_POLICY)
            if url.path == "/api/status" and service is not None:
                return self._json(service.status())
            if url.path == "/api/incidents":
                return self._json({"incidents": incidents.list_incidents(db)})
            if url.path.startswith("/api/incidents/"):
                raw = url.path.rsplit("/", 1)[1]
                found = incidents.get_incident(db, int(raw)) if raw.isascii() and raw.isdigit() \
                    and len(raw) < 19 else None
                if found is not None:
                    return self._json(found)
            if url.path == "/api/activity":
                raw = parse_qs(url.query).get("limit", ["100"])[0]
                if not (raw.isascii() and raw.isdigit() and 1 <= int(raw[:9]) <= 1000 and len(raw) < 9):
                    return self._json({"error": "limit must be 1..1000"}, HTTPStatus.BAD_REQUEST)
                return self._json({"events": incidents.activity(db, int(raw))})
            self._json({"error": "not found"}, HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:
            path = urlparse(self.path).path
            header = "X-Sentinel-Demo" if path in DEMO_POSTS else "X-Sentinel-Client"
            length = self.headers.get("Content-Length") or "0"
            fits = length.isascii() and length.isdigit() and int(length) <= MAX_BODY
            # Read the body even if the request is refused: closing a socket with
            # unread data resets the connection and the client never sees the 403.
            raw = self.rfile.read(int(length)) if fits else b""
            if not self._local_host() or self.headers.get(header) != "1":
                return self._json({"error": "forbidden"}, HTTPStatus.FORBIDDEN)
            if not fits:
                return self._json({"error": "request too large"}, HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
            try:
                body = json.loads(raw or b"{}")
            except ValueError:
                body = None if path in CLIENT_POSTS else {}
            try:
                if path in DEMO_POSTS:
                    return self._demo_post(path, body)
                if path in CLIENT_POSTS and service is not None:
                    return self._client_post(path, body)
            except ValueError as exc:
                return self._json({"ok": False, "error": str(exc)}, HTTPStatus.BAD_REQUEST)
            except (RuntimeError, OSError, subprocess.CalledProcessError) as exc:
                return self._json({"ok": False, "error": str(exc)}, HTTPStatus.CONFLICT)
            self._json({"error": "not found"}, HTTPStatus.NOT_FOUND)

        def _demo_post(self, path: str, body: Any) -> None:
            if path == "/api/reset":
                (attack.reset if service is None else service.reset_sandbox)()
                return self._json({"ok": True})
            body = body if isinstance(body, dict) else {}
            rate = max(0.0, min(500.0, float(body.get("rate", 20))))
            launch = attack.launch if service is None else service.launch_attack
            self._json({"ok": True, "pid": launch(rate, bool(body.get("stealth")))})

        def _client_post(self, path: str, body: Any) -> None:
            assert service is not None
            if not isinstance(body, dict):
                raise ValueError("request body must be a JSON object")
            if path == "/api/config":
                service.update_config(body)
            elif path == "/api/trust":
                service.trust(body.get("process"), remove=body.get("remove") is True)
            elif path == "/api/dismiss":
                service.dismiss(body.get("id"))
            elif path == "/api/show" and service.on_show is not None:
                service.on_show()
            self._json({"ok": True})
            if path == "/api/quit" and service.on_quit is not None:
                service.on_quit()

    return Handler


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64  # a page load opens many connections at once; the default 5 drops some
    # On Windows SO_REUSEADDR lets a second process bind a port that is in use.
    allow_reuse_address = os.name != "nt"


def serve(db: Path, sandbox: Path, port: int = 8765, html: Path = DEFAULT_HTML,
          files: int = 300, service: "AgentService | None" = None) -> ThreadingHTTPServer:
    """Create (not start) the dashboard server; call ``serve_forever()`` on it.

    With ``service`` (desktop client) the client endpoints are enabled and the
    service's own sandbox is used, created only when a demo is first run.
    """
    if service is None:
        attack = AttackRunner(sandbox, files)
        attack.ensure_sandbox()
    else:
        attack = service.attack
    httpd = _Server(("127.0.0.1", port), make_handler(html, Path(db).resolve(), attack, service))
    httpd.attack = attack  # type: ignore[attr-defined]  # `sentinel demo` needs attack.owns
    return httpd
