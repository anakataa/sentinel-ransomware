"""Client pieces that need no display: UI files, single instance, report, autostart."""

import json
import re
import sys
import threading
import time
import uuid
from pathlib import Path

import pytest

from sentinel import incidents
from sentinel.__main__ import build_parser
from sentinel.audit import AuditLog
from sentinel.client import app, autostart, report
from sentinel.dashboard import UI_DIR, serve
from sentinel.service import AgentService
from test_client_api import write_incident


@pytest.fixture
def httpd(tmp_path):
    service = AgentService(tmp_path / "config.yaml")
    httpd = serve(service.db, service.attack.sandbox, port=0, service=service)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield httpd, service
    httpd.shutdown()
    httpd.server_close()
    service.audit.close()


def fetch(httpd, path):
    import http.client
    conn = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=10)
    conn.request("GET", path)
    r = conn.getresponse()
    body = r.read()
    conn.close()
    return r, body


def test_ui_is_served_with_everything_it_references(httpd):
    r, html = fetch(httpd[0], "/client/")
    assert r.status == 200 and "default-src 'none'" in r.headers["Content-Security-Policy"]
    css = (UI_DIR / "app.css").read_text(encoding="utf-8")
    refs = re.findall(r'(?:href|src)="([^"#]+)"', html.decode()) + re.findall(r"url\((\S+?)\)", css)
    assert len(refs) >= 8
    for ref in refs:
        assert "//" not in ref, f"{ref}: the client must not load anything from the network"
        assert fetch(httpd[0], f"/client/{ref}")[0].status == 200, ref


def test_connection_burst_is_not_dropped(httpd):
    """A page load opens many connections at once; none may be refused."""
    results = []
    threads = [threading.Thread(target=lambda: results.append(fetch(httpd[0], "/client/app.js")[0].status))
               for _ in range(40)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results == [200] * 40


@pytest.mark.parametrize("path", ["/client/../service.py", "/client/%2e%2e/service.py", "/client/fonts/LICENSE.txt",
                                  "/client/x.js", "/client"])
def test_only_ui_files_are_served(httpd, path):
    assert fetch(httpd[0], path)[0].status == 404


def test_script_only_uses_elements_that_exist():
    html = (UI_DIR / "index.html").read_text(encoding="utf-8")
    script = (UI_DIR / "app.js").read_text(encoding="utf-8")
    ids = set(re.findall(r'id="([\w-]+)"', html))
    used = set(re.findall(r'["`]#([a-z][\w-]*)[ "`]', script)) - {"i-ok", "i-warn"}
    assert len(used) > 30 and used <= ids, used - ids
    assert "innerHTML" not in script  # names in incidents are attacker-controlled


def test_second_launch_shows_the_first(httpd):
    server, service = httpd
    port = server.server_address[1]
    shown = threading.Event()
    service.on_show = shown.set
    assert app.show_running_instance(port) and shown.is_set()


def test_other_program_on_the_port_is_not_sentinel(tmp_path):
    dash = serve(tmp_path / "a.db", tmp_path / "sandbox", port=0, files=5)  # plain dashboard, no client
    threading.Thread(target=dash.serve_forever, daemon=True).start()
    try:
        assert not app.show_running_instance(dash.server_address[1])
    finally:
        dash.shutdown()
        dash.server_close()
    assert not app.show_running_instance(dash.server_address[1])  # nothing there at all


def test_report(tmp_path):
    log = AuditLog(tmp_path / "a.db")
    vid = write_incident(log, time.time(), process="<img src=x>.exe")
    log.close()
    incident = incidents.get_incident(log.db_path, vid)
    report.write(incident, tmp_path / "r.html")
    html = (tmp_path / "r.html").read_text(encoding="utf-8")
    assert "Ransomware stopped" in html and "C:/d/a.locked" in html and "not signed" in html
    assert "<img" not in html and "&lt;img src=x&gt;.exe" in html
    report.write(incident, tmp_path / "r.json")
    assert json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))["id"] == vid


def test_autostart(tmp_path, monkeypatch):
    assert autostart.command()[-1] == "--minimized"
    if sys.platform == "win32":
        import winreg
        key = rf"Software\SentinelTest-{uuid.uuid4().hex}"  # never the real Run key
        try:
            autostart.set_enabled(True, tmp_path / "my config.yaml", key=key)
            assert autostart.is_enabled(key)
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key) as k:
                value = winreg.QueryValueEx(k, "Sentinel")[0]
            assert f'"{tmp_path / "my config.yaml"}"' in value and value.endswith("--minimized")
            autostart.set_enabled(False, key=key)
            autostart.set_enabled(False, key=key)  # already off
            assert not autostart.is_enabled(key)
        finally:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key)
    else:
        monkeypatch.setattr(autostart, "DESKTOP_FILE", tmp_path / "autostart" / "sentinel.desktop")
        autostart.set_enabled(True)
        assert autostart.is_enabled() and "--minimized" in autostart.DESKTOP_FILE.read_text()
        autostart.set_enabled(False)
        assert not autostart.is_enabled()


def test_cli_accepts_client():
    args = build_parser().parse_args(["client", "--minimized", "--port", "9000"])
    assert args.command == "client" and args.minimized and args.port == 9000 and args.config is None
