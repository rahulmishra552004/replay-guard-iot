"use strict";
/* Door dashboard: live view of the replay-attack demo. */

const NS = "http://www.w3.org/2000/svg";
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const POS = {
  owner: { x: 140, y: 120 }, server: { x: 450, y: 120 }, lock: { x: 760, y: 120 },
  attacker: { x: 450, y: 268 }, unknown: { x: 450, y: 72 },
};
const TONE_ICON = { good: "✓", critical: "!", warning: "!", info: "i" };

const S = {
  meta: [], presets: [], prot: {},
  unseenAlarms: 0, lockState: "UNKNOWN", attackerOnline: false,
};

/* ------------------------------------------------------------------ utils */
function el(tag, attrs = {}, svg = false) {
  const e = svg ? document.createElementNS(NS, tag) : document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  return e;
}
function esc(s) { return String(s ?? "").replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c])); }
function hhmmss(ts) { return new Date((ts || Date.now() / 1000) * 1000).toLocaleTimeString([], { hour12: false }); }
async function api(path, body) {
  const opts = body === undefined ? {} : { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) };
  const r = await fetch(path, opts);
  return r.json();
}
function toast(text, tone = "") {
  const t = el("div", { class: `toast ${tone}` });
  t.textContent = text;
  $("#toasts").append(t);
  setTimeout(() => t.remove(), 5000);
}

/* ------------------------------------------------------------------ network animation */
let animTail = Promise.resolve(), queued = 0, lastArrival = Promise.resolve(), uiTail = Promise.resolve();

function hop(from, to, cls, label, dur) {
  if (document.hidden) return Promise.resolve();
  const a = POS[from], b = POS[to];
  const g = el("g", { class: `pkt ${cls}` }, true);
  g.append(el("circle", { r: cls === "copy" ? 6 : 9 }, true));
  if (label && cls !== "copy") {
    const t = el("text", { y: -15, "text-anchor": "middle" }, true);
    t.textContent = label;
    g.append(t);
  }
  $("#packets").append(g);
  return new Promise(resolve => {
    const t0 = performance.now();
    const step = now => {
      const k = Math.min(1, (now - t0) / dur);
      const e = k < 0.5 ? 2 * k * k : 1 - (-2 * k + 2) ** 2 / 2;
      g.setAttribute("transform", `translate(${a.x + (b.x - a.x) * e},${a.y + (b.y - a.y) * e})`);
      if (k < 1) requestAnimationFrame(step);
      else { g.remove(); resolve(); }
    };
    requestAnimationFrame(step);
  });
}

function pulse(node) {
  const n = $(`#node-${node}`);
  if (!n) return;
  n.classList.remove("pulse"); void n.getBBox(); n.classList.add("pulse");
  setTimeout(() => n.classList.remove("pulse"), 600);
}

function packetLabel(p) {
  if (p.label === "encrypted") return "scrambled";
  return p.label;
}

async function runRoute(p, dur) {
  const route = p.route.map(r => (r in POS ? r : "unknown"));
  const cls = ["owner", "attacker", "lock"].includes(p.kind) ? p.kind : "unknown";
  const label = packetLabel(p);
  for (let i = 0; i < route.length - 1; i++) {
    if (route[i] === "server" && p.copy_to_attacker && route[0] !== "attacker") hop("server", "attacker", "copy", "", dur);
    await hop(route[i], route[i + 1], cls, label, dur);
  }
  pulse(route[route.length - 1]);
}

function enqueuePacket(p) {
  queued++;
  const run = () => runRoute(p, queued > 3 ? 260 : 620).finally(() => { queued--; });
  animTail = animTail.then(run, run);
  if (p.route[p.route.length - 1] === "lock") lastArrival = animTail;
}

// Lock-side events wait until the message that caused them has visibly arrived.
function afterArrival(fn) {
  const waitFor = lastArrival;
  uiTail = uiTail.then(() => Promise.race([waitFor, new Promise(r => setTimeout(r, 4000))])).then(fn).catch(console.error);
}

/* ------------------------------------------------------------------ nodes */
function setLock(state) {
  S.lockState = state;
  const n = $("#node-lock");
  n.classList.remove("locked", "unlocked", "offline");
  const text = { LOCKED: "LOCKED", UNLOCKED: "UNLOCKED", OFFLINE: "OFFLINE" }[state] || "Starting…";
  if (state === "LOCKED") n.classList.add("locked");
  else if (state === "UNLOCKED") n.classList.add("unlocked");
  else if (state === "OFFLINE") n.classList.add("offline");
  $("#lockSub").textContent = text;
}
function flashNode(node, kind) {
  const n = $(`#node-${node}`);
  n.classList.remove("flash-ok", "flash-bad"); void n.getBBox();
  n.classList.add(kind === "ok" ? "flash-ok" : "flash-bad");
  setTimeout(() => n.classList.remove("flash-ok", "flash-bad"), 1000);
}
function setAttacker(online) {
  S.attackerOnline = online;
  $("#node-attacker").classList.toggle("offline", !online);
  $("#attackerSub").textContent = online ? "Listening to everything" : "Not connected";
  $("#listenLink").classList.toggle("on", online);
}
function setConn(ok) {
  $("#conn").className = "conn " + (ok ? "ok" : "bad");
  $("#conn span").textContent = ok ? "Live" : "Disconnected";
}

/* ------------------------------------------------------------------ feeds */
function addLog(tone, text) {
  const log = $("#log");
  $(".empty", log)?.remove();
  const li = el("li");
  li.innerHTML = `<span class="ic ${tone}">${TONE_ICON[tone] || "i"}</span>
    <span>${esc(text)}</span>
    <time>${hhmmss()}</time>`;
  log.prepend(li);
  while (log.children.length > 60) log.lastChild.remove();
}
function addAlert(a, prepend = true) {
  const list = $("#alerts");
  $(".empty", list)?.remove();
  const li = el("li");
  li.innerHTML = `<span class="ic warning">!</span><span>${esc(a.message)}</span><time>${hhmmss(a.ts)}</time>`;
  prepend ? list.prepend(li) : list.append(li);
  while (list.children.length > 40) list.lastChild.remove();
}
function setAlarmBadge(n) {
  S.unseenAlarms = n;
  const b = $("#alarmBadge");
  b.hidden = n === 0;
  b.textContent = n;
}
function newAlert(a) {
  addAlert(a);
  if (!$("#tab-activity").classList.contains("active")) setAlarmBadge(S.unseenAlarms + 1);
}
function setScore(s) {
  $("#sOwner").textContent = s.owner_ok;
  $("#sBlocked").textContent = s.blocked;
  $("#sSucceeded").textContent = s.succeeded;
  $("#sSucceeded").classList.toggle("bad", s.succeeded > 0);
  $("#sAlarms").textContent = s.alarms;
}

/* ------------------------------------------------------------------ owner app */
async function ownerCommand(cmd) {
  const r = await api("/api/owner/command", { cmd });
  if (!r.ok) toast(r.error, "warning");
}

/* ------------------------------------------------------------------ protections */
function renderProtections() {
  if (!S.meta.length) return;
  $("#presets").innerHTML = S.presets.map(p => `<button data-preset="${p.key}">${esc(p.label)}</button>`).join("");
  $("#protList").innerHTML = S.meta.map(m => `
    <div class="prot-row">
      <div>
        <div class="name">${esc(m.label)}</div>
        <div class="desc">${esc(m.plain)}</div>
      </div>
      <label class="switch" title="${esc(m.label)}">
        <input type="checkbox" data-prot="${m.key}" ${S.prot[m.key] ? "checked" : ""} aria-label="${esc(m.label)}">
        <span></span>
      </label>
    </div>`).join("");
}
function setProtections(p) {
  S.prot = p;
  $$("[data-prot]").forEach(i => { i.checked = !!p[i.dataset.prot]; });
}

/* ------------------------------------------------------------------ events from the server */
function showDecision(d) {
  flashNode("lock", d.decision === "ACCEPTED" ? "ok" : "bad");
  const who = d.true_sender === "attacker" ? "Attacker" : d.true_sender === "owner" ? "Owner" : "Unknown";
  addLog(d.caption.tone, `${who}: ${d.caption.title}`);
}
function showBoot(b) {
  if (b.reason === "reset") addLog("info", "Demo reset: the lock restarted with empty memory");
}

function handle({ type, data }) {
  switch (type) {
    case "hello": loadSnapshot(data); break;
    case "packet": enqueuePacket(data); break;
    case "decision": afterArrival(() => showDecision(data)); break;
    case "status": afterArrival(() => setLock(data.state)); break;
    case "boot": afterArrival(() => showBoot(data)); break;
    case "alert": afterArrival(() => newAlert(data)); break;
    case "scoreboard": afterArrival(() => setScore(data)); break;
    case "protections": setProtections(data); break;
    case "attacker_presence": setAttacker(data.online); break;
    case "notice": afterArrival(() => { toast(data.text, data.tone); addLog(data.tone || "info", data.text); }); break;
    case "broker": if (!data.connected) toast("Lost connection to the message server", "critical"); break;
    case "reset": resetView(); break;
  }
}

function loadSnapshot(s) {
  S.meta = s.meta; S.presets = s.presets;
  setProtections(s.protections);
  renderProtections();
  setLock(s.lock_state);
  setAttacker(s.attacker_online);
  setScore(s.scoreboard);
  $("#alerts").innerHTML = s.alerts.length ? "" : `<li class="empty">No alarms.</li>`;
  s.alerts.forEach(a => addAlert(a, false));
}
function resetView() {
  $("#log").innerHTML = `<li class="empty">Nothing yet.</li>`;
  $("#alerts").innerHTML = `<li class="empty">No alarms.</li>`;
  setAlarmBadge(0);
}

function connect() {
  const ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws`);
  ws.onopen = () => setConn(true);
  ws.onmessage = e => handle(JSON.parse(e.data));
  ws.onclose = () => { setConn(false); setTimeout(connect, 1500); };
}

/* ------------------------------------------------------------------ results tab */
async function loadResults() {
  const box = $("#results");
  const r = await api("/api/results");
  if (!r.available) {
    box.innerHTML = `<section class="card"><h2>No results yet</h2>
      <p>Run the automated evaluation on this laptop, then reopen this tab:</p>
      <pre>python -m evaluation.run_tests</pre></section>`;
    return;
  }
  const cell = v => v.result === "BLOCKED"
    ? `<span class="cell ok">✓ Blocked</span>`
    : v.result === "SUCCEEDED" ? `<span class="cell bad">✗ Got in</span>` : `<span class="muted">–</span>`;
  const matrix = `<table><thead><tr><th>Protection level</th>${r.attacks.map(a => `<th title="${esc(a.plain)}">${esc(a.name)}</th>`).join("")}</tr></thead>
    <tbody>${r.profiles.map(p => `<tr><td><b>${esc(p.id)}</b> ${esc(p.name)}</td>${r.attacks.map(a => `<td>${cell(r.matrix[p.id][a.key])}</td>`).join("")}</tr>`).join("")}</tbody></table>`;
  const maxT = Math.max(...r.performance.map(x => x.total_ms));
  const maxB = Math.max(...r.performance.map(x => x.size_bytes));
  const bars = (key, max, unit, digits) => r.performance.map(x => `
    <div class="bar-row" title="${esc(x.name)}: ${x[key].toFixed(digits)} ${unit}">
      <span>${esc(x.profile)} ${esc(x.name)}</span>
      <div class="bar-track"><div class="bar" style="width:${(x[key] / max) * 100}%"></div></div>
      <span class="val">${x[key].toFixed(digits)} ${unit}</span></div>`).join("");
  const ops = `<table><thead><tr><th>Operation</th><th class="num">Average time</th></tr></thead><tbody>
    ${r.crypto_ops.map(o => `<tr><td>${esc(o.op)}</td><td class="num">${o.ms.toFixed(4)} ms</td></tr>`).join("")}</tbody></table>`;
  box.innerHTML = `
    <section class="card"><h2>Which protection stops which attack?</h2>
      <p>Every attack was run automatically against every protection level, using the same code as the live demo. Generated ${esc(r.generated_at)}.</p>
      <div class="table-wrap">${matrix}</div></section>
    <div class="grid2">
      <section class="card"><h2>Time per message</h2><p>Time to build and check one message (average of ${r.iterations} runs).</p><div class="bars">${bars("total_ms", maxT, "ms", 3)}</div></section>
      <section class="card"><h2>Message size</h2><p>Bytes sent on the network for one UNLOCK command.</p><div class="bars">${bars("size_bytes", maxB, "B", 0)}</div></section>
    </div>
    <section class="card"><h2>Cost of each cryptographic operation</h2><div class="table-wrap">${ops}</div></section>
    <section class="card"><h2>Charts for the report</h2><div class="charts">${r.charts.map(c => `<a href="/results/${esc(c)}" target="_blank">${esc(c)}</a>`).join(" · ")}</div></section>`;
}

/* ------------------------------------------------------------------ wiring */
function init() {
  $$(".tab").forEach(t => t.addEventListener("click", () => {
    $$(".tab").forEach(x => x.classList.toggle("active", x === t));
    $$(".tabpanel").forEach(p => p.classList.toggle("active", p.id === `tab-${t.dataset.tab}`));
    if (t.dataset.tab === "activity") setAlarmBadge(0);
    if (t.dataset.tab === "results") loadResults();
  }));
  $("#unlockBtn").addEventListener("click", () => ownerCommand("UNLOCK"));
  $("#resetBtn").addEventListener("click", async () => {
    if (!confirm("Reset the demo? This clears the logs, scoreboard and the lock's memory.")) return;
    await api("/api/reset", {});
  });
  $("#presets").addEventListener("click", e => {
    const key = e.target.dataset?.preset;
    if (!key) return;
    const preset = S.presets.find(p => p.key === key);
    api("/api/protections", { flags: preset.flags });
  });
  $("#protList").addEventListener("change", e => {
    const key = e.target.dataset?.prot;
    if (key) api("/api/protections", { set: { [key]: e.target.checked } });
  });
  connect();
}
init();
