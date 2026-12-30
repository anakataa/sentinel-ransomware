# PyInstaller spec: two portable executables.
#   dist/sentinel.exe          console: CLI, demo, smoke test
#   dist/client/Sentinel.exe   windowed: the desktop client (`sentinel client`)
# The client has its own folder because Windows file names ignore case.
#
# Build from the repository root:  pyinstaller packaging/sentinel.spec
# The client is built only if the `client` extra is installed.
# The dashboard HTML and the mock-ransomware simulator are bundled so that
# demos work without a Python installation. packaging/sentinel.ico is the tray
# icon, saved with:  tray.icon(False, 256).save("packaging/sentinel.ico",
#     sizes=[(n, n) for n in (16, 24, 32, 48, 64, 128, 256)])

import os
from importlib.util import find_spec

from PyInstaller.config import CONF
from PyInstaller.utils.hooks import collect_submodules

root = SPECPATH + "/.."
GUI = ["webview", "clr", "clr_loader", "pythonnet", "pystray", "PIL", "windows_toasts", "winrt"]
datas = [
    (root + "/dashboard/sentinel_dashboard.html", "dashboard"),
    (root + "/scripts/mock_ransomware.py", "scripts"),
    (root + "/config.example.yaml", "."),
]
hiddenimports = collect_submodules("watchdog.observers") + collect_submodules("sentinel")

cli = Analysis(
    [root + "/packaging/entry.py"],
    pathex=[root + "/src"],
    datas=datas,
    hiddenimports=hiddenimports,
    excludes=["tkinter", "pytest", *GUI],
)
EXE(
    PYZ(cli.pure),
    cli.scripts,
    cli.binaries,
    cli.datas,
    name="sentinel",
    console=True,
    upx=False,
)

if find_spec("webview"):
    CONF["distpath"] = os.path.join(DISTPATH, "client")  # EXE() ignores folders in ``name``
    os.makedirs(CONF["distpath"], exist_ok=True)
    client = Analysis(
        [root + "/packaging/entry_client.py"],
        pathex=[root + "/src"],
        datas=[*datas, (root + "/src/sentinel/client/ui", "sentinel/client/ui")],
        hiddenimports=hiddenimports + collect_submodules("windows_toasts") + collect_submodules("winrt"),
        excludes=["tkinter", "pytest"],
    )
    EXE(
        PYZ(client.pure),
        client.scripts,
        client.binaries,
        client.datas,
        name="Sentinel",
        icon=root + "/packaging/sentinel.ico",
        console=False,
        upx=False,
    )
