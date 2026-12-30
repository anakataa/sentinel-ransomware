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
from sentinel.client import app, autostart, notify, report, tray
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


def test_quit_running_instance(httpd, monkeypatch):
    server, service = httpd
    port = server.server_address[1]
    asked = threading.Event()
    service.on_quit = asked.set
    monkeypatch.setattr(app.psutil, "wait_procs", lambda procs, timeout: (procs, []))  # it is this process
    assert app.main(port=port, stop=True) == 0 and asked.wait(5)  # the reply is sent before on_quit runs


def test_quit_without_running_instance(tmp_path):
    assert app.quit_running_instance(1)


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


# -- tray and notifications, with fakes instead of a desktop ----------------------

class FakeTray:
    def __init__(self):
        self.alert, self.refreshed, self.stopped = False, 0, False

    def start(self):
        pass

    def set_alert(self, alert):
        self.alert = alert

    def refresh(self):
        self.refreshed += 1

    def stop(self):
        self.stopped = True


class FakeNotifier:
    def __init__(self):
        self.shown = []

    def show(self, title, text, incident_id):
        self.shown.append((title, text, incident_id))


class FakeWindow:
    def __init__(self):
        self.calls = []

    def __getattr__(self, name):
        return lambda *args: self.calls.append((name, *args))


@pytest.fixture
def desktop(tmp_path):
    docs = tmp_path / "Documents"
    docs.mkdir()
    (tmp_path / "config.yaml").write_text(json.dumps({"watch_paths": [str(docs)]}))
    a = app.ClientApp(tmp_path / "config.yaml", port=0)
    a.tray, a.notifier, a.window = FakeTray(), FakeNotifier(), FakeWindow()
    threading.Thread(target=a.httpd.serve_forever, daemon=True).start()
    a.service.start()
    yield a, docs
    a.close()
    assert a.tray.stopped and a.service.agent is None


def test_stopped_attack_is_announced_until_opened(desktop):
    a, docs = desktop
    vid = write_incident(a.service.audit, time.time(), extra=False)
    a.service.audit.write("INFO", "incident", "incident details", details={
        "files": [str(docs / "a.locked"), str(docs / "sub" / "b.locked")], "files_changed": 2})
    a.announce(vid)
    assert a.tray.alert
    assert a.notifier.shown == [
        ("Ransomware stopped", "Sentinel stopped evil.exe while it was encrypting files in Documents.", vid)]
    a.show(vid)  # the toast's "View details" button
    assert not a.tray.alert
    assert a.window.calls == [("show",), ("restore",), ("evaluate_js", f"showIncident({vid})")]


def test_alert_only_verdict_turns_tray_red_without_toast(desktop):
    a, _ = desktop
    a.announce(write_incident(a.service.audit, time.time(), action=None, reason="ambiguous"))
    assert a.tray.alert and a.notifier.shown == []


def test_tray_is_normal_again_once_everything_is_resolved(desktop):
    a, _ = desktop
    first = write_incident(a.service.audit, time.time() - 300)
    second = write_incident(a.service.audit, time.time())
    a.announce(second)
    a.service.dismiss(first)
    assert a.tray.alert  # the second one is still open
    a.service.dismiss(second)
    assert not a.tray.alert


def test_toast_icon_of_an_older_version_is_replaced(desktop):
    Image = pytest.importorskip("PIL.Image")
    a, _ = desktop
    path = a.service.config_path.parent / "sentinel.png"
    Image.new("RGBA", (128, 128), "blue").save(path)
    assert a._icon_file() == path
    with Image.open(path) as image:
        assert image.tobytes() == tray.icon(False, 128).tobytes()


def test_pause_and_resume_from_the_tray(desktop):
    a, _ = desktop
    a.toggle_pause()
    assert a.service.mode == "watch-only" and not a.service.agent.mitigator.enabled
    a.toggle_pause()
    assert a.service.mode == "protect" and a.service.agent.mitigator.enabled
    assert a.tray.refreshed == 2


def test_closing_hides_until_quit(desktop):
    a, _ = desktop
    assert a._closing() is False and a.window.calls == [("hide",)]
    assert a.service.agent is not None
    a.quit()
    assert a._closing() is None and a.window.calls[-1] == ("destroy",)


def test_closing_without_tray_really_closes(desktop):
    a, _ = desktop
    fake, a.tray = a.tray, None
    assert a._closing() is None
    a.tray = fake


def test_missing_gui_packages_are_not_fatal(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "pystray", None)
    monkeypatch.setitem(sys.modules, "windows_toasts", None)
    monkeypatch.setattr(notify.shutil, "which", lambda _: None)
    actions = tray.TrayActions(open=print, toggle_pause=print, is_paused=bool, quit=print)
    assert tray.create(actions) is None
    assert notify.create(print, tmp_path / "x.png") is None


def test_icons_differ():
    pytest.importorskip("PIL")
    ok, alert = tray.icon(False, 32), tray.icon(True, 32)
    assert ok.size == (32, 32)
    for image, colour in ((ok, (0xD4, 0xF2, 0x5E)), (alert, (0xFF, 0x7A, 0x52))):
        assert all(abs(a - b) <= 3 for a, b in zip(image.getpixel((28, 4)), colour))  # resampling rounds
    assert ok.getpixel((0, 31))[3] == 0  # transparent corner
    third = (47 // 2, 45 // 2)  # the signal that has not fired is hollow
    assert ok.getpixel(third)[0] > 0xA0 and alert.getpixel(third)[0] < 0x30


def test_old_icon_is_gone():
    root = UI_DIR.parents[3]
    for path in [*UI_DIR.glob("*.*"), root / "site" / "index.html"]:
        assert "M12 2.5 4 5.5" not in path.read_text(encoding="utf-8"), path
