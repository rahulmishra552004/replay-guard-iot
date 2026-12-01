"use strict";
/* Attacker console: captured messages and attack buttons. */

const $ = (s, el = document) => el.querySelector(s);
const NAMES = { replay: "Replay", tamper: "Tamper & send", forge: "Fake UNLOCK" };

function esc(s) { return String(s ?? "").replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c])); }
function hhmmss(ts) { return new Date(ts * 1000).toLocaleTimeString([], { hour12: false }); }
function pretty(s) { try { return JSON.stringify(JSON.parse(s), null, 2); } catch { return s; } }
async function api(path, body = {}) {
  const r = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  return r.json();
}
function toast(text) {
  const t = document.createElement("div");
  t.className = "toast"; t.textContent = text;
  $("#toasts").append(t);
  setTimeout(() => t.remove(), 4000);
}

/* ------------------------------------------------------------ captured messages */
function captureRow(c, isNew = false) {
  const tr = document.createElement("tr");
  tr.dataset.kind = c.kind;
  if (isNew) tr.className = "new";
  const isCmd = c.kind === "Command";
  tr.innerHTML = `
    <td><time>${hhmmss(c.captured_at)}</time></td>
    <td><span class="kind ${isCmd ? "cmd" : ""}">${esc(c.kind)}</span></td>
    <td><div class="summary ${c.readable ? "" : "locked"}">${esc(c.summary)}</div>
        <details><summary>Show raw message</summary><pre>${esc(pretty(c.payload))}</pre></details></td>
    <td class="actions">${isCmd ? `
        <button class="btn replay" data-act="replay" data-id="${c.id}">Replay</button>
        <button class="btn" data-act="tamper" data-id="${c.id}">Tamper &amp; send</button>`
      : `<button class="btn" data-act="replay" data-id="${c.id}">Re-send</button>`}</td>`;
  return tr;
}
function applyFilter() {
  const only = $("#commandsOnly").checked;
  document.querySelectorAll("#captures tr[data-kind]").forEach(tr => {
    tr.hidden = only && tr.dataset.kind !== "Command";
  });
}
function addCapture(c, isNew = true) {
  const body = $("#captures");
  body.querySelector(".empty")?.remove();
  body.prepend(captureRow(c, isNew));
  applyFilter();
}

/* ------------------------------------------------------------ attack results */
function badge(a) {
  if (a.result === "OPENED") return `<span class="badge opened">DOOR OPENED</span>`;
  if (a.result === "BLOCKED") return `<span class="badge blocked">BLOCKED</span>`;
  if (a.result === "PENDING") return `<span class="badge pending">waiting…</span>`;
  return `<span class="badge done">done</span>`;
}
function attackItem(a) {
  const li = document.createElement("li");
  li.id = `attack-${a.id}`;
  const why = a.reason ? ` · ${a.reason}` : "";
  li.innerHTML = `<span><b>${esc(NAMES[a.attack_type] || a.attack_type)}</b> <span class="muted">${hhmmss(a.ts)}</span></span>
    ${badge(a)}<span class="note">${esc(a.note || "")}${esc(why)}</span>`;
  return li;
}
function addAttack(a) {
  const list = $("#attacks");
  list.querySelector(".empty")?.remove();
  list.prepend(attackItem(a));
}
function updateAttack(r) {
  const li = $(`#attack-${r.id}`);
  if (!li) return;
  const name = li.querySelector("b").textContent;
  const note = li.querySelector(".note").textContent.split(" · ")[0];
  li.innerHTML = `<span><b>${esc(name)}</b> <span class="muted">${li.querySelector(".muted").textContent}</span></span>
    ${badge(r)}<span class="note">${esc(note)}${r.reason ? " · " + esc(r.reason) : ""}</span>`;
}

/* ------------------------------------------------------------ status */
function setConn(ok) {
  $("#conn").className = "pill " + (ok ? "ok" : "bad");
  $("#conn span").textContent = ok ? "Listening to the message server" : "Not connected";
}
function setDoor(state) {
  const d = $("#door");
  d.className = "pill door " + (state === "UNLOCKED" ? "unlocked" : state === "OFFLINE" ? "offline" : "");
  d.textContent = "Door: " + ({ LOCKED: "locked", UNLOCKED: "OPEN", OFFLINE: "offline" }[state] || "–");
}

/* ------------------------------------------------------------ live feed */
function handle({ type, data }) {
  switch (type) {
    case "hello":
      $("#captures").innerHTML = data.captures.length ? "" : `<tr class="empty"><td colspan="4">Waiting for messages… Ask the owner to press Unlock.</td></tr>`;
      data.captures.slice().reverse().forEach(c => addCapture(c, false));
      $("#attacks").innerHTML = data.attacks.length ? "" : `<li class="empty">No attacks yet.</li>`;
      data.attacks.slice().reverse().forEach(addAttack);
      setConn(data.connected); setDoor(data.door);
      break;
    case "captured": addCapture(data); break;
    case "attack": addAttack(data); break;
    case "attack_result": updateAttack(data); break;
    case "door": setDoor(data.state); break;
    case "connection": setConn(data.connected); break;
    case "cleared":
      $("#captures").innerHTML = `<tr class="empty"><td colspan="4">Cleared.</td></tr>`;
      $("#attacks").innerHTML = `<li class="empty">No attacks yet.</li>`;
      break;
  }
}
function connect() {
  const ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws`);
  ws.onmessage = e => handle(JSON.parse(e.data));
  ws.onclose = () => { setConn(false); setTimeout(connect, 1500); };
}

/* ------------------------------------------------------------ buttons */
$("#captures").addEventListener("click", async e => {
  const btn = e.target.closest("button[data-act]");
  if (!btn) return;
  const id = +btn.dataset.id;
  if (btn.dataset.act === "replay") await api("/api/replay", { id });
  if (btn.dataset.act === "tamper") await api("/api/tamper", { id });
});
$("#commandsOnly").addEventListener("change", applyFilter);
$("#clearBtn").addEventListener("click", () => api("/api/clear"));
$("#forgeBtn").addEventListener("click", () => api("/api/forge"));
connect();
