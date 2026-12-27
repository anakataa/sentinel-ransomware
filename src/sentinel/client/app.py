"""`sentinel client` — the agent, its local API and the native window.

One instance per port: a second launch asks the running one to show its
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

from .. import incidents
from ..dashboard import serve
from ..service import AgentService, data_dir
from . import autostart, report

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


class ClientApp:
    def __init__(self, config_path: Path, port: int, minimized: bool = False,
                 explicit_config: Path | None = None) -> None:
        self.port = port
        self.minimized = minimized
        self.explicit_config = explicit_config
        self.service = AgentService(config_path)
        self.httpd = serve(self.service.db, self.service.attack.sandbox, port, service=self.service)
        self.window: Any = None
        self.quitting = False

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.httpd.server_address[1]}/client/"

    def run(self) -> None:
        """Blocks until the user quits. Must run on the main thread."""
        import webview

        threading.Thread(target=self.httpd.serve_forever, name="api", daemon=True).start()
        threading.Thread(target=self.service.start, name="agent-start", daemon=True).start()
        self.window = webview.create_window(
            "Sentinel", self.url, js_api=NativeApi(self), width=1296, height=839, min_size=(960, 640),
            background_color=BACKGROUND, hidden=self.minimized)
        self.window.events.closing += self._closing
        self.service.on_show = self.show
        try:
            webview.start()
        finally:
            self.close()

    def _closing(self) -> bool | None:
        return None

    def show(self, incident_id: int | None = None) -> None:
        if self.window is None:
            return
        self.window.show()
        self.window.restore()
        if incident_id is not None:
            self.window.evaluate_js(f"showIncident({int(incident_id)})")

    def quit(self) -> None:
        self.quitting = True
        if self.window is not None:
            self.window.destroy()

    def close(self) -> None:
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


def main(config: str | None = None, port: int = 8765, minimized: bool = False) -> int:
    path = Path(config).resolve() if config else default_config()
    if show_running_instance(port):
        return 0
    try:
        import webview  # noqa: F401
    except ImportError:
        return _fatal('the desktop client needs extra packages: pip install "sentinel-agent[client]"')
    _setup_logging(path.parent)
    try:
        app = ClientApp(path, port, minimized, explicit_config=path if config else None)
    except OSError as exc:
        return _fatal(f"Port {port} is used by another program. Close it, or start with --port. ({exc})")
    except ValueError as exc:
        return _fatal(f"Invalid configuration in {path}: {exc}")
    app.run()
    return 0
