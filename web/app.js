"use strict";

// OpenTrace web UI. Talks to the engine over /api (REST) and /api/events (SSE).

const state = {
  flows: new Map(), // id -> flow
  order: [],        // ids newest first
  selected: null,
  filter: "",
  method: "",
  hideLoopback: true,
  hideObserved: false,
};

const el = (id) => document.getElementById(id);
const body = el("flows-body");

function fmtSize(n) {
  if (!n) return "-";
  if (n < 1024) return n + " B";
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
  return (n / 1024 / 1024).toFixed(1) + " MB";
}

function fmtTime(ms) {
  if (!ms) return "-";
  return ms + " ms";
}

function statusClass(s) {
  if (s >= 500) return "s5";
  if (s >= 400) return "s4";
  if (s >= 300) return "s3";
  if (s >= 200) return "s2";
  return "";
}

function protocolBadge(f) {
  let b = "";
  if (f.isWebsocket) b += ' <span class="badge-ws">ws</span>';
  if (f.isSse) b += ' <span class="badge-sse">sse</span>';
  if (f.isTunnel) b += ' <span class="badge-tunnel">tunnel</span>';
  if (f.observed && !f.decrypted) {
    b += ' <span class="badge-obs" title="observed only - not intercepted, so no bodies">obs</span>';
  }
  return b;
}

function isLoopback(f) {
  const h = (f.host || "").toLowerCase();
  return h === "127.0.0.1" || h === "::1" || h === "localhost" || h.startsWith("127.");
}

function matches(f) {
  if (state.hideLoopback && isLoopback(f)) return false;
  if (state.hideObserved && f.observed && !f.decrypted) return false;
  if (state.method && f.method.toUpperCase() !== state.method) return false;
  if (!state.filter) return true;
  const q = state.filter.toLowerCase();
  return (
    (f.url || "").toLowerCase().includes(q) ||
    (f.host || "").toLowerCase().includes(q) ||
    (f.method || "").toLowerCase().includes(q) ||
    (f.processName || "").toLowerCase().includes(q) ||
    String(f.status || "").includes(q)
  );
}

function rowHTML(f) {
  const cls = statusClass(f.status);
  const status = f.status ? `<span class="pill m-status ${cls}">${f.status}</span>` : "";
  const size = f.reqBodySize + f.respBodySize;
  return (
    `<td class="c-id">${f.clientId}</td>` +
    `<td class="c-method">${esc(f.method)}${protocolBadge(f)}</td>` +
    `<td class="c-host">${esc(f.host || "")}</td>` +
    `<td class="c-url" title="${esc(f.url || "")}">${esc(f.url || "")}</td>` +
    `<td>${status}</td>` +
    `<td>${fmtSize(size)}</td>` +
    `<td>${fmtTime(f.durationMs)}</td>` +
    `<td>${esc(f.processName || "")}</td>`
  );
}

function esc(s) {
  return String(s == null ? "" : s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function render() {
  const frag = document.createDocumentFragment();
  let count = 0;
  for (const id of state.order) {
    const f = state.flows.get(id);
    if (!f || !matches(f)) continue;
    count++;
    const tr = document.createElement("tr");
    tr.dataset.id = id;
    if (id === state.selected) tr.className = "sel";
    tr.innerHTML = rowHTML(f);
    tr.addEventListener("click", () => selectFlow(id));
    frag.appendChild(tr);
  }
  body.replaceChildren(frag);
  el("stat-count").textContent = count + (count === 1 ? " request" : " requests");
}

function upsert(f) {
  if (!state.flows.has(f.id)) {
    state.order.unshift(f.id);
  }
  const existing = state.flows.get(f.id) || {};
  state.flows.set(f.id, Object.assign(existing, f));
}

async function loadInitial() {
  const res = await fetch("/api/flows?limit=500");
  const data = await res.json();
  state.flows.clear();
  state.order = [];
  for (const f of data.items) state.flows.set(f.id, f);
  state.order = data.items.map((f) => f.id); // already newest first
  render();
}

async function selectFlow(id) {
  state.selected = id;
  render();
  const res = await fetch("/api/flows/" + encodeURIComponent(id));
  const f = await res.json();
  el("detail-empty").hidden = true;
  el("detail").hidden = false;
  el("detail-title").textContent = f.method + " " + (f.url || f.host);
  el("detail-sub").textContent =
    (f.status ? f.status + " " + (f.statusText || "") + "   " : "") +
    (f.processName ? "process: " + f.processName + " (pid " + f.pid + ")   " : "") +
    "duration: " + fmtTime(f.durationMs) + "   outcome: " + (f.outcome || "-");

  el("pane-req-headers").textContent = f.method + " " + (f.path || "/") + " HTTP/1.1\n" + headerLines(f.requestHeaders);
  el("pane-res-headers").textContent = "HTTP/1.1 " + (f.status || "") + " " + (f.statusText || "") + "\n" + headerLines(f.responseHeaders);
  el("pane-summary").textContent = JSON.stringify(
    {
      id: f.id, clientId: f.clientId, serverId: f.serverId,
      scheme: f.scheme, host: f.host, path: f.path, query: f.query,
      status: f.status, contentType: f.contentType,
      requestBodySize: f.reqBodySize, responseBodySize: f.respBodySize,
      process: f.processName, pid: f.pid,
      clientAddr: f.clientAddr, outcome: f.outcome,
      hasHttpError: f.hasHttpError, hasConnectionError: f.hasConnectionError,
      isWebsocket: f.isWebsocket, isSse: f.isSse, error: f.error || "",
      truncated: { request: f.reqTruncated, response: f.respTruncated },
    },
    null, 2
  );

  loadBody(id, "request", "pane-req-body");
  loadBody(id, "response", "pane-res-body");
  if (f.isWebsocket) {
    loadMessages(id);
  } else {
    el("pane-messages").textContent = "(not a message stream)";
  }
}

async function loadMessages(id) {
  const pane = el("pane-messages");
  pane.textContent = "(loading…)";
  try {
    const res = await fetch("/api/flows/" + encodeURIComponent(id) + "/messages");
    const data = await res.json();
    if (!data.messages || !data.messages.length) {
      pane.textContent = "(no messages captured)";
      return;
    }
    pane.textContent = data.messages
      .map((m) => {
        const body = m.text !== undefined ? m.text : "(binary " + m.size + " bytes) " + (m.base64 || "").slice(0, 96);
        return "[" + m.direction + " " + m.opcode + " " + m.size + "B] " + body;
      })
      .join("\n");
  } catch (e) {
    pane.textContent = "(failed to load messages)";
  }
}

function headerLines(headers) {
  if (!headers || !headers.length) return "(none)";
  return headers.map((h) => h.name + ": " + h.value).join("\n");
}

async function loadBody(id, side, paneId) {
  const pane = el(paneId);
  pane.textContent = "(loading…)";
  const res = await fetch("/api/flows/" + encodeURIComponent(id) + "/body?side=" + side);
  const buf = new Uint8Array(await res.arrayBuffer());
  const ct = (res.headers.get("X-Otrace-Side") || "") + "";
  if (buf.length === 0) {
    pane.textContent = "(empty body)";
    return;
  }
  const text = tryDecode(buf);
  if (text) {
    pane.textContent = text;
  } else {
    pane.textContent = "(binary, " + buf.length + " bytes)\n\n" + hexDump(buf, 2048);
  }
}

function tryDecode(buf) {
  try {
    const s = new TextDecoder("utf-8", { fatal: true }).decode(buf);
    // Heuristic: reject if too many control characters.
    let ctrl = 0;
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      if (c < 9 || (c > 13 && c < 32)) ctrl++;
    }
    if (s.length && ctrl / s.length > 0.05) return null;
    return s;
  } catch {
    return null;
  }
}

function hexDump(buf, max) {
  const lines = [];
  const n = Math.min(buf.length, max);
  for (let i = 0; i < n; i += 16) {
    const slice = buf.subarray(i, i + 16);
    let hex = "", asc = "";
    for (let j = 0; j < 16; j++) {
      if (j < slice.length) {
        const b = slice[j];
        hex += b.toString(16).padStart(2, "0") + " ";
        asc += b >= 32 && b < 127 ? String.fromCharCode(b) : ".";
      } else {
        hex += "   ";
      }
    }
    lines.push(i.toString(16).padStart(8, "0") + "  " + hex + " " + asc);
  }
  if (buf.length > max) lines.push("… " + (buf.length - max) + " more bytes");
  return lines.join("\n");
}

// ---- actions ----

el("filter").addEventListener("input", (e) => {
  state.filter = e.target.value;
  render();
});

el("method").addEventListener("change", (e) => {
  state.method = e.target.value;
  render();
});

el("hide-loopback").addEventListener("change", (e) => {
  state.hideLoopback = e.target.checked;
  render();
});

el("hide-observed").addEventListener("change", (e) => {
  state.hideObserved = e.target.checked;
  render();
});

el("btn-clear").addEventListener("click", async () => {
  await fetch("/api/clear", { method: "POST" });
  state.flows.clear();
  state.order = [];
  state.selected = null;
  el("detail").hidden = true;
  el("detail-empty").hidden = false;
  render();
  refreshStats();
});

el("btn-capture").addEventListener("click", async () => {
  const on = el("btn-capture").dataset.on !== "true";
  await fetch("/api/capture", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ on }),
  });
  setCapture(on);
});

el("btn-export-har").addEventListener("click", () => {
  window.open("/api/export/har", "_blank");
});

el("btn-ca").addEventListener("click", () => {
  window.open("/api/ca/cert", "_blank");
});

el("btn-curl").addEventListener("click", async () => {
  if (!state.selected) return;
  const res = await fetch("/api/flows/" + encodeURIComponent(state.selected) + "/curl");
  const data = await res.json();
  await navigator.clipboard.writeText(data.curl).catch(() => {});
  el("btn-curl").textContent = "Copied";
  setTimeout(() => (el("btn-curl").textContent = "Copy as cURL"), 1200);
});

document.querySelectorAll(".tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
    document.querySelectorAll(".pane").forEach((p) => p.classList.remove("active"));
    tab.classList.add("active");
    el("pane-" + tab.dataset.tab).classList.add("active");
  });
});

function setCapture(on) {
  const btn = el("btn-capture");
  btn.dataset.on = String(on);
  btn.textContent = on ? "Stop capture" : "Start capture";
  btn.classList.toggle("btn-primary", on);
  el("stat-capture").innerHTML = '<span class="dot ' + (on ? "ok" : "off") + '"></span>capture: ' + (on ? "on" : "off");
}

async function refreshStats() {
  const res = await fetch("/api/stats");
  const s = await res.json();
  el("stat-stats").textContent =
    `${s.total} total · ${s.hosts} hosts · ${(s.bytes / 1024).toFixed(0)} KB · ws ${s.websocketCount} · sse ${s.sseCount}`;
}

// ---- live stream ----

function connect() {
  const es = new EventSource("/api/events");
  es.addEventListener("flow.start", (e) => {
    upsert(JSON.parse(e.data).flow);
    render();
    refreshStats();
  });
  es.addEventListener("flow.complete", (e) => {
    upsert(JSON.parse(e.data).flow);
    render();
    refreshStats();
    if (state.selected === JSON.parse(e.data).flow?.id) selectFlow(state.selected);
  });
  es.addEventListener("flow.error", (e) => {
    upsert(JSON.parse(e.data).flow);
    render();
  });
  es.addEventListener("capture.status", async () => {
    const res = await fetch("/api/status");
    const st = await res.json();
    setCapture(st.capturing);
  });
  es.onopen = () => (el("stat-conn").textContent = "live");
  es.onerror = () => {
    el("stat-conn").textContent = "reconnecting…";
    es.close();
    setTimeout(connect, 1500);
  };
}

async function boot() {
  const res = await fetch("/api/status");
  const st = await res.json();
  setCapture(st.capturing);
  await loadInitial();
  await refreshStats();
  connect();
}

boot();
