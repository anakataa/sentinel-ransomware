"""Start the client when the user signs in (per user, no admin rights)."""

from __future__ import annotations

import shlex
import subprocess
import sys
from pathlib import Path

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
VALUE = "Sentinel"  # the installer writes and removes the same value


def command(config_path: Path | None = None) -> list[str]:
    if getattr(sys, "frozen", False):
        cmd = [sys.executable]
    else:
        windowless = Path(sys.executable).with_name("pythonw.exe")
        cmd = [str(windowless if windowless.exists() else sys.executable), "-m", "sentinel", "client"]
    if config_path is not None:
        cmd += ["--config", str(config_path)]
    return [*cmd, "--minimized"]


if sys.platform == "win32":
    import winreg

    def is_enabled(key: str = RUN_KEY) -> bool:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key) as k:
                winreg.QueryValueEx(k, VALUE)
            return True
        except FileNotFoundError:
            return False

    def set_enabled(on: bool, config_path: Path | None = None, key: str = RUN_KEY) -> None:
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, key, 0, winreg.KEY_SET_VALUE) as k:
            if on:
                winreg.SetValueEx(k, VALUE, 0, winreg.REG_SZ, subprocess.list2cmdline(command(config_path)))
            else:
                try:
                    winreg.DeleteValue(k, VALUE)
                except FileNotFoundError:
                    pass
else:
    DESKTOP_FILE = Path.home() / ".config" / "autostart" / "sentinel.desktop"

    def is_enabled() -> bool:
        return DESKTOP_FILE.exists()

    def set_enabled(on: bool, config_path: Path | None = None) -> None:
        if not on:
            DESKTOP_FILE.unlink(missing_ok=True)
            return
        DESKTOP_FILE.parent.mkdir(parents=True, exist_ok=True)
        DESKTOP_FILE.write_text("[Desktop Entry]\nType=Application\nName=Sentinel\n"
                                f"Exec={shlex.join(command(config_path))}\n", encoding="utf-8")
