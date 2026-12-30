"use strict";
/* Client UI. Talks to the agent only through the local HTTP API; things a page
   can't do (folder picker, save dialog, autostart) go through window.pywebview.
   All values are inserted as text, never as HTML: file and process names are
   chosen by whoever wrote the program being reported. */

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => document.querySelectorAll(sel);
const VIEWS = ["overview", "activity", "folders", "trusted", "settings"];

let status = null;      // last /api/status
let incident = null;    // incident shown on the overview, or null
let pinned = null;      // incident id opened from a toast or the log
let native = null;      // pywebview bridge, once ready
let busy = false;

// -- helpers -----------------------------------------------------------------
function el(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children);
  return node;
}

/** Rebuild a container only when its data changed, so clicks and focus survive polling. */
const rendered = new WeakMap();
function fill(container, data, build) {
  const key = JSON.stringify(data);
  if (rendered.get(container) === key) return;
  rendered.set(container, key);
  container.replaceChildren(...build(data));
}

const text = (sel, value) => { const n = $(sel); if (n.textContent !== value) n.textContent = value; };
const plural = (n, word) => `${n.toLocaleString("en")} ${word}${n === 1 ? "" : "s"}`;
const date = (ts) => new Date(ts * 1000);
const clock = (ts, options) => date(ts).toLocaleTimeString("en-GB", options);
const hm = (ts) => clock(ts, { hour: "2-digit", minute: "2-digit" });
const precise = (ts) => `${clock(ts)}.${String(Math.floor(date(ts).getMilliseconds() / 10)).padStart(2, "0")}`;
function day(ts) {
  const today = new Date(), d = date(ts);
  if (d.toDateString() === today.toDateString()) return "Today";
  today.setDate(today.getDate() - 1);
  if (d.toDateString() === today.toDateString()) return "Yesterday";
  return d.toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" });
}

function fail(message) {
  $("#error span").textContent = message;
  $("#error").hidden = false;
}

async function get(path) {
  const r = await fetch(path);
  const body = await r.json();
  if (!r.ok) throw new Error(body.error || r.statusText);
  return body;
}

async function post(path, body, header = "X-Sentinel-Client") {
  const r = await fetch(path, { method: "POST", body: JSON.stringify(body), headers: { [header]: "1", "Content-Type": "application/json" } });
  const reply = await r.json();
  if (!r.ok) throw new Error(reply.error || r.statusText);
  return reply;
}

/** Run a user action once at a time, show its error, then refresh. */
async function act(fn) {
  if (busy) return;
  busy = true;
  $("#error").hidden = true;
  document.body.style.cursor = "progress";
  try { await fn(); } catch (e) { fail(e.message); }
  document.body.style.cursor = "";
  busy = false;
  await refresh();
}

// -- rows --------------------------------------------------------------------
function describe(e) {
  const reason = e.details.no_action_reason;
  if (e.category === "verdict") return reason ? `Suspicious activity — ${reason}` : "Ransomware behavior detected";
  if (e.category === "signal") {
    const kind = e.message.split(" ")[0], v = e.details.value;
    if (kind === "canary") return "Bait file changed";
    if (kind === "entropy") return `High-entropy data written (${v.toFixed(1)} of 8 bits)`;
    if (kind === "velocity") return `Unusual file activity (${Math.round(v)} files/s)`;
  }
  const line = e.message.charAt(0).toUpperCase() + e.message.slice(1);
  if (e.message === "agent started") return `${line} — ${e.details.mitigation ? "protect" : "watch-only"} mode`;
  if (e.category === "mitigation") return `Process ${line.split(":")[0].toLowerCase()}`;
  return line;
}

function eventRow(e) {
  return el("div", { className: "event-row" },
    el("span", { className: "time", textContent: hm(e.ts) }),
    el("span", { className: "ellipsis", textContent: describe(e), title: describe(e) }),
    el("span", { className: "muted ellipsis", textContent: e.process || "Sentinel" }));
}

function logRow(e) {
  const row = el("div", { className: "log-row" + (["verdict", "mitigation"].includes(e.category) ? " important" : "") },
    el("span", { className: "time", textContent: `${day(e.ts) === "Today" ? "" : day(e.ts) + " "}${clock(e.ts)}` }),
    el("div", {}, el("div", { className: "what", textContent: describe(e) }),
      ...(e.path ? [el("div", { className: "note ellipsis", textContent: e.path, title: e.path })] : [])),
    el("span", { className: "muted ellipsis", textContent: e.process ? `${e.process}${e.pid ? ` (${e.pid})` : ""}` : "Sentinel" }));
  if (e.category === "verdict") {
    row.append(el("button", { type: "button", className: "ghost", textContent: "Details", onclick: () => showIncident(e.id) }));
  }
  return row;
}

const empty = (message) => [el("div", { className: "empty", textContent: message })];
const fileCount = (f) => !f.exists ? "not found" : f.files === null ? "counting…" : plural(f.files, "file");

// -- overview ------------------------------------------------------------------
function spark(card, points, limit, max) {
  const y = (v) => (56 - 52 * Math.min(v, max) / max).toFixed(1);
  const now = status.server_time;
  const line = card.querySelector("line");
  line.setAttribute("y1", y(limit));
  line.setAttribute("y2", y(limit));
  card.querySelector("polyline").setAttribute("points",
    points.map(([ts, v]) => `${(300 - (now - ts) * 5).toFixed(1)},${y(v)}`).join(" "));
}

function card(sel, value, flag, hot) {
  const c = $(sel);
  c.classList.toggle("hot", hot);
  c.querySelector(".card-flag").textContent = flag;
  if (value !== null) c.querySelector(".num").textContent = value;
  return c;
}

function baits(slots) {
  fill($("#card-canary .baits"), slots, () => [...slots].map((s) => el("span", { className: s === "0" ? "hit" : "" })));
}

function renderCards() {
  const t = status.thresholds, h = status.history;
  const peak = incident && Object.fromEntries(incident.signals.map((s) => [s.kind, s]));
  const live = !incident;
  const v = live ? status.velocity : peak.velocity.peak, e = live ? status.entropy : peak.entropy.peak;
  const vLimit = (!live && peak.velocity.limit) || t.velocity_threshold;
  const eLimit = (!live && peak.entropy.limit) || t.entropy_threshold;
  // Entropy exists only while files are being written: show the last measurement.
  const lastE = e ?? (live ? h.map((r) => r.entropy).filter((x) => x !== null).pop() : null) ?? null;
  const flag = (over, triggered, limit) => triggered ? "triggered" : over ? "above limit" : `limit ${limit}`;
  const vHot = live ? v > vLimit : peak.velocity.triggered || v > vLimit;
  const eHot = live ? lastE > eLimit : peak.entropy.triggered || e > eLimit;

  const c1 = card("#card-velocity", v === null ? "–" : v < 10 ? v.toFixed(1) : String(Math.round(v)),
    flag(vHot, !live && peak.velocity.triggered, `${vLimit} /s`), vHot);
  c1.querySelector(".unit").textContent = live ? " files/s" : " files/s peak";
  spark(c1, h.map((r) => [r.ts, r.velocity]), vLimit, Math.max(vLimit * 1.25, ...h.map((r) => r.velocity)));
  const c2 = card("#card-entropy", lastE === null ? "–" : lastE.toFixed(1),
    flag(eHot, !live && peak.entropy.triggered, eLimit), eHot);
  spark(c2, h.map((r) => [r.ts, r.entropy ?? 0]), eLimit, 8);  // nothing written: baseline

  if (live) {
    const c = status.canary, hit = c.total - c.intact;
    card("#card-canary", null, !c.enabled ? "off" : c.total ? `${c.intact} of ${c.total} intact` : "–", hit > 0);
    baits(c.slots);
    const age = status.last_check === null ? null : status.server_time - status.last_check;
    text("#bait-note", age === null ? "Not checked yet" : age < 10 ? "Last checked a few seconds ago" : `Last checked at ${clock(status.last_check)}`);
  } else {
    const total = incident.bait_total ?? status.canary.total;
    const hit = Math.min(total, peak.canary.peak ?? (peak.canary.triggered ? 1 : 0));
    card("#card-canary", null, hit ? `${hit} of ${total} hit` : `${total} of ${total} intact`, hit > 0);
    baits("0".repeat(hit) + "1".repeat(total - hit));
    text("#bait-note", hit ? "Bait files restored automatically" : "");
  }
}

function heroText() {
  const s = status;
  if (incident) {
    const when = `${day(incident.time)} at ${clock(incident.time)}`;
    if (incident.state === "stopped") {
      return ["Ransomware stopped", `${when} · ${incident.process} was ${incident.action} ${incident.stopped_after.toFixed(1)}\u00a0s after detection`];
    }
    if (incident.state === "pending") return ["Suspicious activity detected", `${when} · identifying the process…`];
    return ["Suspicious activity detected — no process stopped", `${when} · ${incident.no_action_reason}`];
  }
  if (s.error) return ["Protection is off", s.error];
  if (!s.running) return ["Starting…", "Placing bait files and starting the agent"];
  if (!s.responding && s.last_check !== null && s.server_time - s.last_check > 10) {
    return ["The agent is not responding", "Quit Sentinel from the tray and start it again"];
  }
  const watched = `${plural(s.folders.length, "folder")} watched`;
  const quiet = s.recent_incident ? "No open incidents" : "No suspicious activity in the last 24 hours";
  if (s.mode === "watch-only") return ["Watch-only mode", `${quiet} · ${watched} · nothing will be stopped`];
  return ["You're protected", `${quiet} · ${watched}`];
}

function renderProcess() {
  const p = incident.stopped_process, stopped = incident.state === "stopped";
  text("#proc-title", stopped ? "Stopped process" : "Suspected process");
  const names = { velocity: "velocity", entropy: "entropy", canary: "bait" };
  const hits = incident.signals.filter((s) => s.triggered).map((s) => names[s.kind]);
  const list = hits.join(", ");
  const signals = `${list.charAt(0).toUpperCase()}${list.slice(1)} — ${hits.length} of 3`;
  const rows = p ? [["Name", p.name, true], ["PID", String(p.pid), true], ["Location", p.exe || "Unknown", true],
    ["Signature", p.signed === null ? "Unknown" : p.signed ? "Signed" : "Not signed"]] : [["Name", "Not identified"]];
  fill($("#proc"), [...rows, ["Signals", signals]], (data) => data.map(([k, v, mono]) =>
    el("div", {}, el("dt", { textContent: k }), el("dd", { textContent: v, className: mono ? "mono" : "" }))));
  const trusted = p && status.trusted.some((n) => n.toLowerCase() === p.name.toLowerCase());
  $("#btn-trust").hidden = !p || trusted;
}

function renderOverview() {
  const state = incident ? (incident.state === "stopped" ? "stopped" : "alert") : status.error ? "alert" : "";
  document.body.className = state;
  const icon = state ? "#i-warn" : "#i-ok";
  $("#brand-icon").setAttribute("href", icon);
  $("#hero-icon").setAttribute("href", icon);
  $("#badge").hidden = !status.incident;
  const [title, sub] = heroText();
  text("#hero-title", title);
  text("#hero-sub", sub);
  $("#hero-mode").hidden = !!incident;
  $("#hero-actions").hidden = !incident;
  $("#pane-normal").hidden = !!incident;
  $("#pane-incident").hidden = !incident;
  renderCards();
  if (incident) {
    const n = incident.files_changed;
    text("#btn-files", n === null ? "See affected files" : `See ${plural(n, "affected file")}`);
    $("#btn-files").disabled = !incident.affected_files;
    $("#btn-back").hidden = pinned === null;
    $("#btn-resolve").hidden = incident.resolved;
    renderProcess();
    fill($("#timeline"), incident.timeline, (items) => items.map((i) => el("li", {},
      el("span", { className: "time", textContent: precise(i.time) }),
      el("span", { textContent: i.text, className: i.highlight ? "highlight" : "" }))));
    text("#advice", incident.state === "stopped"
      ? "Restore the affected files from your backup. Sentinel can't decrypt them."
      : "If you didn't start this yourself, disconnect this computer from the network and check the files.");
  } else {
    fill($("#ov-folders"), status.folders, (f) => f.length ? f.map((x) => el("div", { className: "folder-row" },
      el("span", { className: "ellipsis", textContent: x.name, title: x.path }),
      el("span", { className: "muted", textContent: fileCount(x) }))) : empty("No folders yet. Add one to start."));
  }
}

// -- other views -----------------------------------------------------------------
function renderStatic() {
  text("#foot-agent", `${status.error ? "Agent stopped" : status.running ? "Agent running" : "Agent starting"} · offline`);
  text("#foot-load", `CPU ${status.cpu_percent === null ? "–" : status.cpu_percent.toFixed(1) + "%"} · RAM ${Math.round(status.ram_mb)} MB`);
  text("#foot-version", status.version);
  for (const b of $$("[data-mode]")) b.setAttribute("aria-checked", String(b.dataset.mode === status.mode));

  fill($("#folders"), status.folders, (f) => f.length ? f.map((x) => el("div", { className: "folder-row full" },
    el("div", {}, el("div", { textContent: x.name }), el("div", { className: "note mono", textContent: x.path })),
    el("span", { className: "muted", textContent: fileCount(x) }),
    el("button", { type: "button", className: "ghost", textContent: "Remove", ariaLabel: `Remove ${x.name}`, disabled: f.length === 1,
      title: f.length === 1 ? "At least one folder must stay protected" : "", onclick: () => setFolders(status.folders.filter((y) => y.path !== x.path)) })))
    : empty("No folders yet. Add one to start."));

  fill($("#trusted"), status.trusted, (names) => names.length ? names.map((n) => el("div", { className: "folder-row" },
    el("span", { className: "mono", textContent: n }),
    el("button", { type: "button", className: "ghost", textContent: "Remove", ariaLabel: `Remove ${n}`,
      onclick: () => act(() => post("/api/trust", { process: n, remove: true })) }))) : empty("No trusted programs."));

  const t = status.thresholds;
  fill($("#limits"), [["File activity", `more than ${t.velocity_threshold} file changes per second`],
    ["Entropy of written data", `more than ${t.entropy_threshold} of 8 bits per byte`],
    ["Signals that must agree", `${t.confirmation_signals} of 3`]], (rows) => rows.map(([k, v]) =>
    el("div", {}, el("dt", { textContent: k }), el("dd", { textContent: v }))));
  $("#btn-attack").disabled = $("#btn-reset").disabled = status.attack_running || !status.running;
}

const setFolders = (folders) => act(() => post("/api/config", { watch_paths: folders.map((f) => f.path) }));

// -- navigation ------------------------------------------------------------------
function currentView() {
  const name = location.hash.slice(1);
  return VIEWS.includes(name) ? name : "overview";
}

function navigate() {
  const view = currentView();
  for (const v of VIEWS) $(`#view-${v}`).hidden = v !== view;
  for (const a of $$("nav a")) a.toggleAttribute("aria-current", a.hash === `#${view}`);
  refresh();
}

/** Also called by the tray and by toast buttons. */
function showIncident(id) {
  pinned = id;
  if (currentView() === "overview") refresh(); else location.hash = "overview";
}
window.showIncident = showIncident;

// -- polling ---------------------------------------------------------------------
let refreshing = null;
function refresh() {
  refreshing ??= load().finally(() => { refreshing = null; });
  return refreshing;
}

async function load() {
  try {
    const view = currentView();
    const next = await get("/api/status");
    const id = pinned ?? next.incident?.id ?? null;
    const settled = incident && incident.id === id && incident.state !== "pending" && incident.affected_files;
    const detail = id === null ? null : settled ? incident : await get(`/api/incidents/${id}`);
    const log = view === "activity" || (view === "overview" && !detail)
      ? (await get(`/api/activity?limit=${view === "activity" ? 300 : 12}`)).events : null;
    status = next;
    incident = detail;
    renderOverview();
    renderStatic();
    if (view === "activity") fill($("#log"), log, (l) => l.length ? l.map(logRow) : empty("Nothing recorded yet."));
    else if (log) fill($("#ov-activity"), log.slice(0, 6), (l) => l.length ? l.map(eventRow) : empty("Nothing recorded yet."));
  } catch (e) {
    console.error(e);
    text("#foot-agent", "No connection to the agent");
    if (pinned !== null) pinned = null;  // e.g. a toast for a database that was deleted
  }
}

// -- actions ---------------------------------------------------------------------
document.addEventListener("click", (ev) => {
  const mode = ev.target.closest("[data-mode]"), action = ev.target.closest("[data-act]")?.dataset.act;
  if (mode && status && mode.dataset.mode !== status.mode) act(() => post("/api/config", { mode: mode.dataset.mode }));
  if (action === "close") ev.target.closest("dialog").close();
  if (action === "add-folder") {
    act(async () => {
      const path = native ? await native.pick_folder() : prompt("Folder path");
      if (path) await post("/api/config", { watch_paths: [...status.folders.map((f) => f.path), path] });
    });
  }
});
$("#error button").onclick = () => { $("#error").hidden = true; };
$("#btn-back").onclick = () => { pinned = null; refresh(); };

$("#btn-files").onclick = () => {
  const files = incident.affected_files, total = incident.files_changed;
  $("#files-title").textContent = plural(total, "affected file");
  $("#files-list").replaceChildren(...files.map((f) => el("li", { textContent: f })));
  $("#files-note").textContent = total > files.length ? `The first ${files.length} of ${total} are listed.` : "";
  $("#files-dialog").showModal();
};

$("#btn-report").onclick = () => act(async () => {
  if (native) return native.export_report(incident.id);
  const url = URL.createObjectURL(new Blob([JSON.stringify(incident, null, 2)], { type: "application/json" }));
  el("a", { href: url, download: `sentinel-incident-${incident.id}.json` }).click();
  URL.revokeObjectURL(url);
});

$("#btn-resolve").onclick = () => {
  const id = incident.id;
  act(async () => {
    await post("/api/dismiss", { id });
    pinned = null;
  });
};

$("#btn-trust").onclick = () => {
  const name = incident.stopped_process.name;
  $("#trust-title").textContent = `Trust ${name}?`;
  $("#trust-yes").onclick = () => {
    $("#trust-dialog").close();
    pinned = null;
    act(() => post("/api/trust", { process: name }));
  };
  $("#trust-dialog").showModal();
};
$("#trust-form").onsubmit = (ev) => {
  ev.preventDefault();
  const name = $("#trust-name").value.trim();
  if (name) act(async () => { await post("/api/trust", { process: name }); $("#trust-name").value = ""; });
};

$("#rate").oninput = () => { $("#rate-out").textContent = `${$("#rate").value} files/s`; };
$("#btn-attack").onclick = () => act(async () => {
  text("#demo-note", "Preparing the sandbox…");
  try { await post("/api/attack", { rate: Number($("#rate").value) }, "X-Sentinel-Demo"); }
  finally { text("#demo-note", ""); }
  pinned = null;
  location.hash = "overview";
});
$("#btn-reset").onclick = () => act(async () => {
  await post("/api/reset", {}, "X-Sentinel-Demo");
  text("#demo-note", "Sandbox restored.");
});

async function autostart(change) {
  const on = change === undefined ? await native.get_autostart() : await native.set_autostart(change);
  $("#autostart").setAttribute("aria-checked", String(on));
  $("#autostart-row").hidden = false;
}
$("#autostart").onclick = () => act(() => autostart($("#autostart").getAttribute("aria-checked") !== "true"));
window.addEventListener("pywebviewready", () => {
  native = window.pywebview.api;
  autostart().catch((e) => console.error(e));
});

window.addEventListener("hashchange", navigate);
navigate();
setInterval(refresh, 1000);
