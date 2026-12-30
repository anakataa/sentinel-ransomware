"""`sentinel client` — the agent, its local API, the native window and the tray.

Closing the window hides it; the agent keeps running until "Quit" in the tray
menu. One instance per port: a second launch asks the running one to show its
window and exits.
"""

from __future__ import annotations

import http.client
import json
import logging
import logging.handlers
import sys
import threading
from pathlib import Path
from typing import Any

import psutil

from .. import incidents
from ..dashboard import serve
from ..service import AgentService, data_dir
from . import autostart, notify, report, tray

log = logging.getLogger(__name__)

BACKGROUND = "#0F1214"


def _request(port: int, method: str, path: str) -> dict[str, Any] | None:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        conn.request(method, path, body="{}" if method == "POST" else None, headers={"X-Sentinel-Client": "1"})
        body = json.loads(conn.getresponse().read())
        return body if isinstance(body, dict) else None
    except (OSError, http.client.HTTPException, ValueError):
        return None
    finally:
        conn.close()


def show_running_instance(port: int) -> bool:
    """True if a Sentinel client already runs on ``port``; its window is shown."""
    status = _request(port, "GET", "/api/status")
    if not status or status.get("app") != "sentinel-client":
        return False
    return bool((_request(port, "POST", "/api/show") or {}).get("ok"))


def quit_running_instance(port: int, timeout: float = 20.0) -> bool:
    """Stop the client on ``port`` and wait until its files are released.

    Used by the installer. True if none is running afterwards.
    """
    status = _request(port, "GET", "/api/status")
    if not status or status.get("app") != "sentinel-client":
        return True
    try:
        proc = psutil.Process(int(status["pid"]))
        # A one-file build runs under a parent of the same name that cleans up after it.
        waiting = [proc, *(p for p in [proc.parent()] if p and p.name() == proc.name() == "Sentinel.exe")]
    except (psutil.Error, KeyError, ValueError):
        waiting = []
    _request(port, "POST", "/api/quit")
    return not psutil.wait_procs(waiting, timeout=timeout)[1]


def default_config() -> Path:
    """The installer's config, or ``./config.yaml`` when working from a checkout."""
    local = Path("config.yaml")
    if not getattr(sys, "frozen", False) and local.is_file():
        return local.resolve()
    return data_dir() / "config.yaml"


class NativeApi:
    """What the page may ask of the desktop. Public methods are callable from JS."""

    def __init__(self, app: "ClientApp") -> None:
        self._app = app

    def pick_folder(self) -> str | None:
        import webview

        chosen = self._app.window.create_file_dialog(webview.FileDialog.FOLDER)
        return str(chosen[0]) if chosen else None

    def export_report(self, incident_id: int) -> str | None:
        import webview

        incident = incidents.get_incident(self._app.service.db, int(incident_id))
        if incident is None:
            raise ValueError("incident not found")
        chosen = self._app.window.create_file_dialog(
            webview.FileDialog.SAVE, save_filename=f"sentinel-incident-{incident['id']}.html",
            file_types=("Web page (*.html)", "JSON data (*.json)"))
        if not chosen:
            return None
        path = Path(chosen if isinstance(chosen, str) else chosen[0])
        report.write(incident, path)
        return str(path)

    def get_autostart(self) -> bool:
        return autostart.is_enabled()

    def set_autostart(self, on: bool) -> bool:
        autostart.set_enabled(bool(on), self._app.explicit_config)
        return autostart.is_enabled()


def _session_ending() -> bool:
    """Windows is signing out or shutting down: don't hold it up by hiding."""
    if sys.platform != "win32":
        return False
    import ctypes

    return bool(ctypes.windll.user32.GetSystemMetrics(0x2000))  # SM_SHUTTINGDOWN


class ClientApp:
    def __init__(self, config_path: Path, port: int, minimized: bool = False,
                 explicit_config: Path | None = None) -> None:
        self.port = port
        self.minimized = minimized
        self.explicit_config = explicit_config
        self.service = AgentService(config_path)
        self.httpd = serve(self.service.db, self.service.attack.sandbox, port, service=self.service)
        self.window: Any = None
        self.tray: tray.Tray | None = None
        self.notifier: notify.Notifier | None = None
        self.quitting = False
        self.service.on_show = self.show
        self.service.on_quit = self.quit
        self.service.on_incident.append(self._on_incident)
        self.service.on_change.append(self._on_change)
        self.service.on_resolved.append(self._on_resolved)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.httpd.server_address[1]}/client/"

    def run(self) -> None:
        """Blocks until the user quits. Must run on the main thread."""
        import webview

        self.tray = tray.create(tray.TrayActions(
            open=self.show, toggle_pause=self.toggle_pause, quit=self.quit,
            is_paused=lambda: self.service.mode == "watch-only"))
        self.notifier = notify.create(self.show, self._icon_file())
        threading.Thread(target=self.httpd.serve_forever, name="api", daemon=True).start()
        threading.Thread(target=self.service.start, name="agent-start", daemon=True).start()
        self.window = webview.create_window(
            "Sentinel", self.url, js_api=NativeApi(self), width=1296, height=839, min_size=(960, 640),
            background_color=BACKGROUND, hidden=self.minimized and self.tray is not None)
        self.window.events.closing += self._closing
        if self.tray is not None:
            self.tray.start()
        try:
            webview.start()
        finally:
            self.close()

    def _icon_file(self) -> Path:
        """Toasts load their icon from disk, long after a one-file build unpacked itself."""
        path = self.service.config_path.parent / "sentinel.png"
        try:
            tray.icon(alert=False, size=128).save(path)
        except (ImportError, OSError) as exc:
            log.warning("could not write %s: %s", path, exc)
        return path

    def _closing(self) -> bool | None:
        """Window closed by the user: keep protecting from the tray."""
        if self.quitting or self.tray is None or _session_ending():
            return None
        self.window.hide()
        return False

    def _on_incident(self, incident_id: int) -> None:
        # Called on the agent's analysis thread, which must not wait for the desktop.
        threading.Thread(target=self.announce, args=(incident_id,), name="announce", daemon=True).start()

    def announce(self, incident_id: int) -> None:
        """Red tray icon for every incident; a toast if a process was stopped."""
        incident = incidents.get_incident(self.service.db, incident_id)
        if incident is None:
            return
        if self.tray is not None:
            self.tray.set_alert(True)
        if incident["state"] == "stopped" and self.notifier is not None:
            folder = self.service.main_folder(incident["affected_files"] or [])
            self.notifier.show(notify.TITLE, notify.incident_text(incident["process"], folder), incident_id)

    def _on_change(self) -> None:
        if self.tray is not None:
            self.tray.refresh()

    def _on_resolved(self) -> None:
        if self.tray is not None and incidents.current_incident(self.service.db) is None:
            self.tray.set_alert(False)

    def toggle_pause(self) -> None:
        self.service.update_config({"mode": "protect" if self.service.mode == "watch-only" else "watch-only"})

    def show(self, incident_id: int | None = None) -> None:
        if self.window is None:
            return
        if self.tray is not None:
            self.tray.set_alert(False)
        self.window.show()
        self.window.restore()
        if incident_id is not None:
            self.window.evaluate_js(f"showIncident({int(incident_id)})")

    def quit(self) -> None:
        self.quitting = True
        if self.window is not None:
            self.window.destroy()

    def close(self) -> None:
        if self.tray is not None:
            self.tray.stop()
        self.httpd.shutdown()
        self.httpd.server_close()
        self.service.stop()


def _setup_logging(folder: Path) -> None:
    """The windowed executable has no console, so log to a file as well."""
    folder.mkdir(parents=True, exist_ok=True)
    handler = logging.handlers.RotatingFileHandler(folder / "client.log", maxBytes=1_000_000, backupCount=1,
                                                   encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)-8s %(name)s: %(message)s"))
    logging.getLogger().addHandler(handler)


def _fatal(message: str) -> int:
    log.error(message)
    if sys.stderr is not None:
        print(f"error: {message}", file=sys.stderr)
    elif sys.platform == "win32":
        import ctypes

        ctypes.windll.user32.MessageBoxW(None, message, "Sentinel", 0x10)
    return 1


def main(config: str | None = None, port: int = 8765, minimized: bool = False, stop: bool = False) -> int:
    if stop:
        return 0 if quit_running_instance(port) else 1
    path = Path(config).resolve() if config else default_config()
    if show_running_instance(port):
        return 0
    try:
        import webview  # noqa: F401
    except ImportError:
        return _fatal("this is the command-line build; start Sentinel.exe for the desktop client"
                      if getattr(sys, "frozen", False) else
                      'the desktop client needs extra packages: pip install "sentinel-agent[client]"')
    _setup_logging(path.parent)
    try:
        app = ClientApp(path, port, minimized, explicit_config=path if config else None)
    except OSError as exc:
        return _fatal(f"Port {port} is used by another program. Close it, or start with --port. ({exc})")
    except ValueError as exc:
        return _fatal(f"Invalid configuration in {path}: {exc}")
    app.run()
    return 0
