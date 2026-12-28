"""System notifications: Windows toasts, ``notify-send`` elsewhere."""

from __future__ import annotations

import logging
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Protocol

log = logging.getLogger(__name__)

APP_ID = "Sentinel.DesktopClient"  # AppUserModelID; the installer's shortcut uses the same
TITLE = "Ransomware stopped"


class Notifier(Protocol):
    def show(self, title: str, text: str, incident_id: int) -> None: ...


def incident_text(process: str, folder: str) -> str:
    return f"Sentinel stopped {process} while it was encrypting files in {folder}."


class WindowsNotifier:
    def __init__(self, on_details: Callable[[int], None], icon: Path) -> None:
        from windows_toasts import InteractableWindowsToaster

        register_app_id(icon)
        self._on_details = on_details
        self._toaster = InteractableWindowsToaster("Sentinel", APP_ID)
        self._last: Any = None  # the toast must stay referenced for its button to work

    def show(self, title: str, text: str, incident_id: int) -> None:
        from windows_toasts import Toast, ToastButton

        toast = Toast([title, text])
        toast.AddAction(ToastButton("View details", f"incident={incident_id}"))
        toast.on_activated = lambda _: self._on_details(incident_id)
        self._last = toast
        if setting := self._toaster.toastNotifier.setting:  # 0 = enabled
            log.warning("notifications are turned off in Windows settings (%s); only the tray icon shows this", setting)
        self._toaster.show_toast(toast)


def register_app_id(icon: Path) -> None:
    """Give toasts the name and icon of Sentinel (per user, no admin rights)."""
    import winreg

    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, rf"Software\Classes\AppUserModelId\{APP_ID}", 0,
                            winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, "DisplayName", 0, winreg.REG_SZ, "Sentinel")
        winreg.SetValueEx(key, "IconUri", 0, winreg.REG_SZ, str(icon))


class NotifySend:
    """freedesktop notifications; the window is opened from the tray instead of a button."""

    def show(self, title: str, text: str, incident_id: int) -> None:
        subprocess.run(["notify-send", "--app-name=Sentinel", "--urgency=critical", "--", title, text],
                       check=False, timeout=5)


def create(on_details: Callable[[int], None], icon: Path) -> Notifier | None:
    try:
        if sys.platform == "win32":
            return WindowsNotifier(on_details, icon)
        return NotifySend() if shutil.which("notify-send") else None
    except Exception as exc:  # missing package or a Windows edition without notifications
        log.warning("no notifications: %s", exc)
        return None
