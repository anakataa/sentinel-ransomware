# Sentinel

[![Tests](https://github.com/anakataa/sentinel-ransomware/actions/workflows/ci.yml/badge.svg)](https://github.com/anakataa/sentinel-ransomware/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/anakataa/sentinel-ransomware)](https://github.com/anakataa/sentinel-ransomware/releases/latest)

Sentinel is a Windows program that detects ransomware by its behavior and stops the process that is encrypting files. It works offline, needs no admin rights and sends no data anywhere. The command-line version also runs on Linux.

Diploma thesis project, Collegium Da Vinci, Poznań. Supervisor: Tomasz Tyksiński.

**[Download](https://github.com/anakataa/sentinel-ransomware/releases/latest)** · [Website](https://anakataa.github.io/sentinel-ransomware/) · [Test it in 5 minutes](#test-it-in-5-minutes) · [Measured results](docs/results.md)

![Sentinel, normal state](assets/client-protected.png)

## Install

1. Download `Sentinel-Setup-1.0.1.exe` from the [latest release](https://github.com/anakataa/sentinel-ransomware/releases/latest) and run it.
2. If Windows shows a SmartScreen warning, choose **More info → Run anyway**. The installer is not signed.
3. Choose the folders to protect.
4. Choose the mode:
   - **Watch only** (default): Sentinel shows an alert and stops nothing.
   - **Protect**: Sentinel stops the process that is encrypting files.
5. Click **Install**.

To uninstall, use Windows *Settings → Apps*. This also removes the bait files and the autostart entry.

## Use

Sentinel runs in the system tray. Closing the window does not stop it. To stop it, right-click the tray icon and choose **Quit**.

| Page | What it is for |
|---|---|
| **Overview** | Current state, live signals, recent activity, and the last incident if there was one. |
| **Activity log** | Everything Sentinel has recorded. Select a detection to see its details. |
| **Protected folders** | Add or remove folders. |
| **Trusted programs** | Programs that are never stopped, only reported. |
| **Settings** | Mode, autostart, detection limits, demo attack. |

After an attack is stopped, the window shows the process, the signals, a timeline and the affected files. **Export report** saves this. If the program was legitimate, click **This was a mistake — trust this program**.

Sentinel cannot decrypt files. Restore them from a backup.

## Test it in 5 minutes

The demo attack is safe. It is a simulator that only changes synthetic documents in Sentinel's own sandbox folder.

| # | Do this | Expected result |
|---|---|---|
| 1 | Copy a folder with several hundred ordinary files into a protected folder. | No ransomware alert. **Activity log** may show "Unusual file activity": one signal alone is not enough. |
| 2 | In **Settings**, choose **Watch only**. Under **Demo attack**, leave the speed at 100 files/s and click **Run demo attack**. | "Suspicious activity detected — no process stopped". The simulator encrypts all sandbox documents. |
| 3 | In **Settings**, click **Reset sandbox** first, then choose **Protect** and run the demo attack again. | Within a few seconds: "Ransomware stopped", a red window and a Windows notification. |
| 4 | Read the incident on **Overview**. | The stopped process, the signals, and a timeline with the time of each step. |
| 5 | Click **See affected files**. | The files encrypted before the stop. In step 2 it was nearly all of the 300 documents, now it is only a part. |

Good to know:

- The simulator is started by Sentinel itself, so the stopped process is also named `Sentinel.exe`. The app keeps running.
- The incident stays on **Overview** until you click **Mark as resolved**, or for 24 hours. All incidents are in **Activity log**.
- Do not click **trust this program** during the test. After that the demo attack is only reported and no longer stopped. To undo it, remove the entry in **Trusted programs**.
- On a busy computer the first detection may only raise an alert, and the next one stops the process.

![Sentinel after a stopped demo attack](assets/client-threat.png)

## How it works

Sentinel watches the chosen folders for three signals:

| Signal | Fires when |
|---|---|
| File activity | more than 50 files change per second |
| Entropy | written data has more than 7.5 of 8 bits per byte, as encrypted data does |
| Bait files | one of the 12 hidden bait files is changed, renamed or deleted |

When two of the three fire together, Sentinel compares the disk activity of running processes with the file changes to find the one responsible, then stops it. If no process matches clearly, or the program is trusted, it only raises an alert.

![Architecture](assets/sentinel_arch.png)

## Results

Simulated attack on 400 documents, 3 runs per speed, on clean virtual machines:

| Attack speed | Windows Server 2025 | Ubuntu 22.04 |
|---|---|---|
| 20 files/s | stopped, 5.1 % of files lost | stopped, 3.5 % lost |
| 100 files/s | stopped, 17 % lost | stopped, 17 % lost |
| 400 files/s | stopped, 57 % lost | stopped, 58 % lost |
| no speed limit (about 650–850 files/s) | detected, not stopped | detected, not stopped |

The first signal fires after 0.03–0.06 s, and the process is stopped after about 1 s. Idle use is 0.1–0.5 % CPU. The agent without a window takes about 25 MB of memory; the desktop app takes about 120 MB, not counting the Microsoft Edge WebView2 processes that draw its window. Editing, copying and zipping files raised no alerts. Method and full data: [docs/results.md](docs/results.md).

## Limitations

- A very fast attack can finish in the second Sentinel needs to identify the process. It is then detected but not stopped.
- Compressing many files in place, for example with gzip, is reported as ransomware.
- Trusted programs are recognised by file name only.
- Sentinel has no kernel driver, so it cannot see a program that only reads the bait files.

## Command line

Download `sentinel-windows-x64.zip` from the [latest release](https://github.com/anakataa/sentinel-ransomware/releases/latest) and unzip it. Python is not needed.

```powershell
.\sentinel.exe demo                                # sandbox, simulator and dashboard in the browser
.\sentinel.exe run --watch C:\test --monitor-only  # alerts only
.\sentinel.exe run --watch C:\test                 # alerts and stops the process
.\sentinel.exe audit -n 20                         # last 20 log records
```

Quit the desktop app before `demo`: both use port 8765.

## Run from source

Requires Python 3.10 or newer, on Windows or Linux.

```bash
git clone https://github.com/anakataa/sentinel-ransomware.git
cd sentinel-ransomware
pip install -e ".[dev,client]"

python -m sentinel client                   # desktop app
python -m sentinel demo                     # browser demo
python -m pytest                            # 160 automated tests
python scripts/vm/run_matrix.py --runs 3    # repeats the measurements above
```

GitHub Actions runs the tests on Windows and Ubuntu for every pull request and every push to `main`. To repeat the measurements in VirtualBox, see [docs/sandbox.md](docs/sandbox.md).

## Repository

| Folder | Contents |
|---|---|
| `src/sentinel/` | detection agent and command line |
| `src/sentinel/client/` | desktop app |
| `dashboard/` | browser dashboard used by `demo` |
| `scripts/` | attack simulator, measurement and smoke-test scripts |
| `tests/` | automated tests |
| `packaging/` | executables and installer |
| `site/` | download website |
| `docs/` | results, VM testing guide, thesis card |

Licensed under [Apache 2.0](LICENSE).
