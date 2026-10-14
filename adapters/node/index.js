// @otrace/client - Node.js adapter for the OpenTrace engine.
//
// Read API:
//   import { OpenTrace } from "@otrace/client";
//   const ot = new OpenTrace();
//   for (const f of (await ot.flows({ host: "api.example.com" })).items) {
//     console.log(f.method, f.url, f.status);
//   }
//
// Live addon (intercept and modify):
//   import { Addon, run } from "@otrace/client";
//   class Tag extends Addon {
//     request(flow) {
//       if (flow.urlIncludes("/v1/")) { flow.setHeader("X-Debug", "1"); return flow.decision(); }
//       return null;
//     }
//   }
//   run(new Tag());

import { writeFile } from "node:fs/promises";

/** Client over the engine's loopback REST + SSE API. */
export class OpenTrace {
  constructor({ baseUrl = "http://127.0.0.1:8123", timeout = 30000 } = {}) {
    this.baseUrl = baseUrl.replace(/\/$/, "");
    this.timeout = timeout;
  }

  async _req(method, path, body) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeout);
    try {
      const res = await fetch(this.baseUrl + path, {
        method,
        headers: body !== undefined ? { "Content-Type": "application/json" } : undefined,
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: controller.signal,
      });
      if (!res.ok) {
        const text = await res.text();
        throw new Error(`${method} ${path}: ${res.status} ${text.slice(0, 200)}`);
      }
      const ctype = res.headers.get("content-type") || "";
      return ctype.includes("application/json") ? res.json() : res.arrayBuffer();
    } finally {
      clearTimeout(timer);
    }
  }

  status() { return this._req("GET", "/api/status"); }
  setCapture(on) { return this._req("POST", "/api/capture", { on: !!on }); }
  clear() { return this._req("POST", "/api/clear"); }

  flows({ q, method, host, status, process: proc, skip = 0, limit = 500 } = {}) {
    const p = new URLSearchParams();
    for (const [k, v] of Object.entries({ q, method, host, status, process: proc })) {
      if (v !== undefined && v !== null && v !== "") p.set(k, String(v));
    }
    p.set("skip", String(skip));
    p.set("limit", String(limit));
    return this._req("GET", "/api/flows?" + p.toString());
  }

  flow(id) { return this._req("GET", `/api/flows/${encodeURIComponent(id)}`); }

  /** Raw transfer-decoded body bytes for one side ("request" | "response"). */
  body(id, side = "response") {
    return this._req("GET", `/api/flows/${encodeURIComponent(id)}/body?side=${side}`);
  }

  async curl(id) { return (await this._req("GET", `/api/flows/${encodeURIComponent(id)}/curl`)).curl; }
  stats() { return this._req("GET", "/api/stats"); }
  endpoints() { return this._req("GET", "/api/endpoints"); }

  async exportHar(path) {
    const buf = Buffer.from(await this._req("GET", "/api/export/har"));
    await writeFile(path, buf);
    return path;
  }

  rules() { return this._req("GET", "/api/rules"); }
  addFilter(field, pattern, action = "exclude") {
    return this._req("POST", "/api/rules/filter", { field, pattern, action, enabled: true });
  }
  addModifier(stage, extra = {}) {
    return this._req("POST", "/api/rules/modifier", { stage, enabled: true, ...extra });
  }

  /** Async iterator of [eventName, data] from the SSE stream. */
  async *events() {
    const res = await fetch(this.baseUrl + "/api/events", { headers: { Accept: "text/event-stream" } });
    const reader = res.body.getReader();
    const dec = new TextDecoder();
    let buf = "";
    let event = "message";
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      let idx;
      while ((idx = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, idx).replace(/\r$/, "");
        buf = buf.slice(idx + 1);
        if (line.startsWith(":")) continue;
        if (line.startsWith("event:")) event = line.slice(6).trim();
        else if (line.startsWith("data:")) {
          try { yield [event, JSON.parse(line.slice(5).trim())]; } catch { /* ignore */ }
        } else if (line === "") event = "message";
      }
    }
  }
}

/** A hook-facing view of a flow with mutation helpers. */
export class Flow {
  constructor(hook) {
    this._hook = hook;
    this.id = hook.flowId;
    this.stage = hook.stage;
    this.method = hook.method || "";
    this.url = hook.url || "";
    this.status = hook.status || 0;
    this.headers = Object.fromEntries((hook.headers || []).map((h) => [h.name, h.value]));
    this._headers = (hook.headers || []).map((h) => ({ ...h }));
    this._body = hook.body ? Buffer.from(hook.body, "base64") : Buffer.alloc(0);
    this._bodyDirty = false;
  }

  urlIncludes(needle) { return this.url.toLowerCase().includes(needle.toLowerCase()); }

  get body() { return this._body; }

  setBody(body) {
    this._body = Buffer.isBuffer(body) ? body : Buffer.from(String(body), "utf-8");
    this._bodyDirty = true;
  }

  setHeader(name, value) {
    this._headers = this._headers.filter((h) => h.name.toLowerCase() !== name.toLowerCase());
    this._headers.push({ name, value });
    this.headers[name] = value;
  }

  removeHeader(name) {
    this._headers = this._headers.filter((h) => h.name.toLowerCase() !== name.toLowerCase());
    delete this.headers[name];
  }

  decision() {
    const d = { action: "forward" };
    if (this._bodyDirty || this._headers.length) d.headers = this._headers;
    if (this._bodyDirty) d.body = this._body.toString("base64");
    return d;
  }

  drop() { return { action: "drop" }; }

  respond(status = 200, body = "", headers = {}) {
    const buf = Buffer.isBuffer(body) ? body : Buffer.from(String(body), "utf-8");
    return {
      action: "respond",
      status,
      body: buf.toString("base64"),
      headers: Object.entries(headers).map(([name, value]) => ({ name, value })),
    };
  }
}

/** Subclass and override the methods you care about. */
export class Addon {
  request(_flow) { return null; }
  response(_flow) { return null; }
  onFlow(_event, _flow) {}
}

/** Attach an addon to a running engine. Resolves when the stream ends. */
export async function run(addon, { baseUrl = "http://127.0.0.1:8123" } = {}) {
  const ot = new OpenTrace({ baseUrl });
  await ot._req("POST", "/api/hooks/attach");
  console.log(`@otrace/client: addon attached to ${baseUrl}`);
  try {
    for await (const [event, data] of ot.events()) {
      if (event === "flow.start" || event === "flow.complete" || event === "flow.error") {
        addon.onFlow(event, data.flow || {});
        continue;
      }
      if (event !== "hook.request" && event !== "hook.response") continue;
      const hook = data.hook || {};
      const flow = new Flow(hook);
      let result = null;
      try {
        result = hook.stage === "request" ? addon.request(flow) : addon.response(flow);
      } catch (err) {
        console.error("@otrace/client: addon error:", err);
      }
      if (result) await ot._req("POST", `/api/hooks/${hook.id}`, result);
    }
  } finally {
    try { await ot._req("POST", "/api/hooks/detach"); } catch { /* ignore */ }
  }
}
