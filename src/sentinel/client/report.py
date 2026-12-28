"""Export one incident as a self-contained HTML or JSON file."""

from __future__ import annotations

import datetime as dt
import json
from html import escape
from pathlib import Path
from typing import Any

from .. import __version__

TITLES = {"stopped": "Ransomware stopped", "alert": "Suspicious activity detected — no process stopped",
          "pending": "Suspicious activity detected"}
SIGNALS = {"velocity": ("File activity", "{:.0f} files/s"), "entropy": ("Entropy of written data", "{:.2f} of 8 bits"),
           "canary": ("Bait files changed", "{:.0f}")}
CSS = """body{font:15px/1.5 system-ui,sans-serif;max-width:860px;margin:40px auto;padding:0 20px;color:#0f1214}
h1{margin-bottom:0}h2{margin-top:32px;font-size:18px}table{border-collapse:collapse;width:100%}
td,th{text-align:left;padding:6px 12px 6px 0;border-bottom:1px solid #dde0da;vertical-align:top;overflow-wrap:anywhere}
.meta{color:#5a6067}li{font:13px ui-monospace,Consolas,monospace;overflow-wrap:anywhere}"""


def _time(ts: float) -> str:
    return dt.datetime.fromtimestamp(ts).isoformat(sep=" ", timespec="milliseconds")


def _table(rows: list[tuple[str, ...]]) -> str:
    return "<table>" + "".join(
        "<tr>" + "".join(f"<td>{escape(cell)}</td>" for cell in row) + "</tr>" for row in rows) + "</table>"


def to_html(i: dict[str, Any]) -> str:
    title = TITLES[i["state"]]
    facts = [("Time", _time(i["time"]))]
    if i["stopped_after"] is not None:
        facts.append(("Stopped", f"{i['stopped_after']:.1f} s after detection"))
    if i["no_action_reason"]:
        facts.append(("Why nothing was stopped", i["no_action_reason"]))
    if p := i["stopped_process"]:
        signed = {True: "signed", False: "not signed", None: "unknown"}[p["signed"]]
        facts += [("Process", f"{p['name']} (PID {p['pid']})"), ("Program file", p["exe"] or "unknown"),
                  ("Signature", signed)]
    if i["files_changed"] is not None:
        facts.append(("Files changed", str(i["files_changed"])))
    signals = [(SIGNALS[s["kind"]][0], "triggered" if s["triggered"] else "not triggered",
                "–" if s["peak"] is None else "peak " + SIGNALS[s["kind"]][1].format(s["peak"])) for s in i["signals"]]
    files = i["affected_files"] or []
    listing = "".join(f"<li>{escape(f)}</li>" for f in files) or "<li>not recorded</li>"
    if (i["files_changed"] or 0) > len(files) > 0:
        listing += f"<li>… and {i['files_changed'] - len(files)} more</li>"
    return (f'<!doctype html><html lang="en"><meta charset="utf-8"><title>Sentinel report — incident {i["id"]}</title>'
            f"<style>{CSS}</style><h1>{title}</h1>"
            f'<p class="meta">Sentinel {__version__} · incident {i["id"]} · created {_time(dt.datetime.now().timestamp())}</p>'
            f"{_table(facts)}<h2>Signals</h2>{_table(signals)}"
            f"<h2>What happened</h2>{_table([(_time(t['time']), t['text']) for t in i['timeline']])}"
            f"<h2>Affected files</h2><ul>{listing}</ul></html>")


def write(incident: dict[str, Any], path: Path) -> None:
    """HTML, or JSON if ``path`` ends in ``.json``."""
    if path.suffix.lower() == ".json":
        text = json.dumps({"sentinel_version": __version__, **incident}, indent=2, ensure_ascii=False)
    else:
        text = to_html(incident)
    path.write_text(text, encoding="utf-8")
