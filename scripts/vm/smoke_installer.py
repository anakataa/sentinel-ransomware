"""Install, run and uninstall Sentinel silently, and check what is left behind.

    python scripts/vm/smoke_installer.py dist/Sentinel-Setup-1.0.0.exe

Only for a throwaway VM: it protects the real Documents, Desktop and Pictures
folders of the current user. Refuses to run unless CI=true is set.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
import winreg
from pathlib import Path

import psutil
import yaml

from smoke_exe import wait_until

LOCAL = Path(os.environ["LOCALAPPDATA"])
APP = LOCAL / "Programs" / "Sentinel"
DATA = LOCAL / "Sentinel"
SILENT = ["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"]


def autostart() -> str | None:
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run") as key:
        try:
            return winreg.QueryValueEx(key, "Sentinel")[0]
        except FileNotFoundError:
            return None


def main() -> int:
    if os.environ.get("CI") != "true":
        sys.exit("refusing: this installs Sentinel for the current user; run it on a throwaway VM with CI=true")
    setup = Path(sys.argv[1]).resolve()
    problems = []

    def check(what: str, ok: object) -> None:
        print("ok  " if ok else "FAIL", what, flush=True)
        if not ok:
            problems.append(what)

    log = Path("setup.log").resolve()
    code = subprocess.run([str(setup), *SILENT, f"/LOG={log}"], timeout=300).returncode
    check(f"setup exits with 0 (got {code})", code == 0)
    if code:
        print(log.read_text(encoding="utf-8", errors="replace")[-5000:])
        return 1
    config = yaml.safe_load((DATA / "config.yaml").read_text(encoding="utf-8-sig"))
    print(config)
    folders = [Path(p) for p in config["watch_paths"]]
    check("Documents, Desktop and Pictures are protected", len(folders) == 3 and all(f.is_dir() for f in folders))
    check("watch-only is the default", config["mitigation"]["enabled"] is False)
    check("autostart entry", autostart() == f'"{APP / "Sentinel.exe"}" --minimized')
    shortcut = Path(os.environ["APPDATA"]) / "Microsoft/Windows/Start Menu/Programs/Sentinel.lnk"
    check("Start menu entry", shortcut.is_file())

    subprocess.Popen([str(APP / "Sentinel.exe"), "--minimized"])
    vaults = [f / ".sentinel_canary" for f in folders]
    wait_until("bait files", lambda: all(v.is_dir() and len(list(v.iterdir())) == 12 for v in vaults))
    check("the installed client places bait files", True)
    check("audit log in the data folder", (DATA / "sentinel_audit.db").is_file())
    time.sleep(3)

    # Update over the running client: settings must survive.
    before = (DATA / "config.yaml").read_bytes()
    code = subprocess.run([str(setup), *SILENT], timeout=300).returncode
    check("update over a running client", code == 0 and (DATA / "config.yaml").read_bytes() == before)
    subprocess.Popen([str(APP / "Sentinel.exe"), "--minimized"])
    time.sleep(15)

    # The uninstaller continues in a copy of itself, so wait for its effect.
    subprocess.run([str(APP / "unins000.exe"), *SILENT], timeout=300)
    wait_until("removal of the program", lambda: not (APP / "Sentinel.exe").exists())
    time.sleep(3)
    check("no bait files left", not any(v.exists() for v in vaults))
    check("no autostart entry left", autostart() is None)
    check("no Start menu entry left", not shortcut.exists())
    check("client stopped", not any((p.info["name"] or "") == "Sentinel.exe" for p in psutil.process_iter(["name"])))
    check("audit log kept", (DATA / "sentinel_audit.db").is_file())
    print("INSTALLER TEST FAILED: " + "; ".join(problems) if problems else "INSTALLER TEST PASSED")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
