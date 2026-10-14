# @otrace/client

Node.js (>=18) adapter and addon API for the [OpenTrace](../..) HTTP/HTTPS
debugging engine. No dependencies (uses global `fetch`).

## Install

```bash
# from adapters/node
npm install            # or: npm link
```

The engine must be running (`otraced.exe`, API on `127.0.0.1:8123`).

## Read API

```js
import { OpenTrace } from "@otrace/client";

const ot = new OpenTrace(); // or new OpenTrace({ baseUrl: "http://127.0.0.1:8123" })
console.log(await ot.status());

const { items, total } = await ot.flows({ host: "api.example.com", limit: 50 });
for (const f of items) console.log(f.method, f.status, f.url, f.processName);

const bytes = Buffer.from(await ot.body(items[0].id, "response"));
console.log(await ot.curl(items[0].id));
await ot.exportHar("session.har");
```

## Live addon

```js
import { Addon, run } from "@otrace/client";

class Tag extends Addon {
  request(flow) {
    if (flow.urlIncludes("/v1/")) { flow.setHeader("X-Debug", "1"); return flow.decision(); }
    if (flow.urlIncludes("/health")) {
      return flow.respond(200, '{"status":"ok"}', { "Content-Type": "application/json" });
    }
    return null; // no opinion
  }

  response(flow) {
    if ((flow.headers["Content-Type"] || "").includes("application/json")) {
      flow.setBody(flow.body.toString().replace("secret-token", "***redacted***"));
      return flow.decision();
    }
    return null;
  }

  onFlow(event, flow) {           // flow.start / flow.complete / flow.error
    if (event === "flow.complete") console.log(flow.method, flow.status, flow.url);
  }
}

run(new Tag());
```

While attached, the engine pauses each request and response until your addon
answers (or a 15 s timeout elapses) — real interception, not polling.

### `Flow` helpers

| Member | Purpose |
|---|---|
| `.method`, `.url`, `.status`, `.headers`, `.body` | read the flow |
| `.urlIncludes(s)` | matching |
| `.setHeader(k,v)`, `.removeHeader(k)`, `.setBody(b)` | mutate |
| `.decision()` | forward, applying mutations |
| `.drop()` | block the flow |
| `.respond(status, body, headers)` | answer locally |

## Example

```bash
node examples/read.mjs
```
