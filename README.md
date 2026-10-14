# OpenTrace

An open-source, proxy-less HTTP/HTTPS debugger for Windows — a clean-room
reimplementation of the behavior of HTTP Debugger Pro, with a web UI, a stable
local API, and Python + Node addon adapters.

> **Status: M0 complete, M1 driver builds.** The engine, web UI, REST/SSE API,
> both adapters and the HTTPS MITM path work today through an explicit proxy
> backend. The proxy-less WFP capture driver (`drivers/otrace/`) now compiles to
> a valid x86_64 kernel module; signing and loading it need an elevated step —
> see [drivers/otrace/README.md](drivers/otrace/README.md). See [Roadmap](#roadmap).

This project is an independent implementation. It reproduces observable
behavior and layout, not the original product's code, assets, or drivers.

---

## Quick start

Requirements: Go 1.24+ to build, Node 18+ and/or Python 3.8+ for the adapters.

```powershell
# from the otrace/ directory
go build -o otraced.exe ./cmd/otraced
.\otraced.exe
```

Then open **http://127.0.0.1:8123** for the web UI, and point your app or
browser at the proxy **127.0.0.1:8888**.

To see HTTPS request/response bodies, trust the root CA (generated on first
run at `%LOCALAPPDATA%\OpenTrace\otrace-ca.crt`):

```powershell
certutil -addstore -user Root "$env:LOCALAPPDATA\OpenTrace\otrace-ca.crt"
```

You can also download the CA from the UI (**Root CA**) or `GET /api/ca/cert`.

### Command line

| Flag | Default | Meaning |
|---|---|---|
| `-listen` | `127.0.0.1:8123` | web UI / API address |
| `-proxy` | `127.0.0.1:8888` | proxy capture address |
| `-backend` | `proxy` | `proxy` (explicit proxy) or `driver` (proxy-less WFP driver) |
| `-no-proxy` | off | don't start the proxy backend |
| `-no-mitm` | off | tunnel HTTPS without decrypting it |
| `-no-capture` | off | start with capture disabled |
| `-data-dir` | `%LOCALAPPDATA%\OpenTrace` | CA and local state |

### Proxy-less capture (M1)

`-backend driver` uses our own WFP driver so no application has to be configured
and none can opt out by ignoring the system proxy. It needs the driver built,
signed and loaded (elevated); without it the engine reports exactly what is
missing:

```
otraced: driver backend: open \\.\OTrace: The system cannot find the file
specified. (is the "otracedrv" driver installed and signed?)
```

Build/sign/install steps: [drivers/otrace/README.md](drivers/otrace/README.md).

### Verify it works

```powershell
powershell -File scripts\smoke.ps1        # proxy capture end-to-end
powershell -File scripts\adapter_test.ps1 # Python client + live addon
```

---

## Architecture

```
capture backend ──► engine ──► store (flow log)
   (proxy M0,         │  │
    WFP driver M1)     │  └─► rules (filter / modify)
                       │
                       ├─► event broker ──► SSE  /api/events ──► web UI, addons
                       └─► hook manager ──► addon decisions  /api/hooks/*
```

- **`internal/capture`** — capture backends behind one `Backend` interface.
  M0 ships `Proxy` (explicit HTTP proxy + HTTPS MITM). M1 adds `Driver`, the
  proxy-less WFP backend that reads observed flows from `\\.\OTrace`.
- **`internal/engine`** — assigns identifiers (`clientId` / `serverId`), applies
  rules, runs addon hooks, records flows, and broadcasts events.
- **`internal/ca`** — local root CA and on-demand leaf certificates for MITM.
- **`internal/store`** — flow log (in-memory now; SQLite in M1) with the filter
  and statistics queries the API exposes.
- **`internal/rules`** — the filter + modifier rule set.
- **`internal/api`** — REST + SSE. The single stable surface for every client.
- **`web`** — the embedded two-pane web UI.
- **`adapters/python`, `adapters/node`** — read clients and live addon runners.

Zero external Go dependencies (standard library only).

---

## The adapter API

Both adapters speak the same two things: a **read API** and a **hook stream**.

### Read API (REST)

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/status` | capture state, uptime, hook consumers |
| POST | `/api/capture` | `{"on":true|false}` |
| POST | `/api/clear` | clear the session |
| GET | `/api/flows` | list flows (`q`,`method`,`host`,`status`,`process`,`skip`,`limit`) |
| GET | `/api/flows/{id}` | one flow (headers, metadata) |
| GET | `/api/flows/{id}/body` | raw body (`?side=request|response`) |
| GET | `/api/flows/{id}/curl` | reproduce as a cURL command |
| GET | `/api/stats` | session statistics |
| GET | `/api/endpoints` | grouped by host + method + path template |
| GET | `/api/rules`, POST `/api/rules/filter`, `/api/rules/modifier`, DELETE `/api/rules/{id}` | rule management |
| GET | `/api/ca/cert` | root certificate (PEM) |
| GET | `/api/export/har` | session as HAR 1.2 |
| GET | `/api/events` | live Server-Sent Events stream |

### Hook stream (live interception)

`POST /api/hooks/attach` marks that an addon wants to intercept. From then on
the engine pauses each request (and response) and emits a `hook.request` /
`hook.response` event on the SSE stream. The addon replies with
`POST /api/hooks/{id}`:

```json
{ "action": "forward",  "headers": [ {"name":"X-Debug","value":"1"} ], "body": "<base64>" }
{ "action": "drop" }
{ "action": "respond", "status": 200, "body": "<base64>", "headers": [] }
```

See [`docs/API.md`](docs/API.md) for the full contract.

### Python

```python
from pyotrace import Addon, run

class Tag(Addon):
    def request(self, flow):
        if flow.url_contains("/v1/"):
            flow.set_header("X-Debug", "1")
            return flow.decision()

run(Tag())
```

### Node

```js
import { Addon, run } from "@otrace/client";

class Tag extends Addon {
  request(flow) {
    if (flow.urlIncludes("/v1/")) { flow.setHeader("X-Debug", "1"); return flow.decision(); }
    return null;
  }
}

run(new Tag());
```

---

## Naming

The original uses a third-party kernel driver and a fixed set of service,
device and process names. OpenTrace uses its own throughout:

| Original (HTTP Debugger Pro) | OpenTrace |
|---|---|
| `netfilter2.sys`, service `netfilter2` | `otrace.sys`, service `otracedrv` (M1) |
| `\Device\CtrlSM`, `\\.\CtrlSM` | `\Device\OTrace`, `\\.\OTrace` (M1) |
| service `HTTPDebuggerPro`, `HTTPDebuggerSvc.exe` | service `OTraceEngine`, `otraced.exe` |
| `HTTPDebuggerMcp.exe`, `\\.\pipe\HttpDebuggerMcp` | `otrace-mcp`, `\\.\pipe\OTraceMcp` (M4) |
| shared-memory `Global\HttpDebuggerIpc*` | loopback HTTP + SSE |

---

## Roadmap

- **M0 — skeleton (done).** Proxy backend, engine, REST/SSE API, web UI,
  Python + Node adapters, HTTPS MITM, process attribution, HAR/cURL export.
- **M1 — transparent capture on Windows (in progress).** Own WFP callout driver
  `otrace.sys` / service `otracedrv` / device `\Device\OTrace`; kernel-side PID
  attribution; `-backend driver`. Driver authored, user-mode side compiling;
  needs the WDK + elevated sign/load. SQLite flow log pending.
- **M2 — protocol depth.** HTTP/2, WebSocket/SSE/gRPC message views, content
  decoding (gzip/deflate/br), charset sniffing, richer detail tabs.
- **M3 — rules & sessions.** Rule profiles, import (HAR/SAZ/Fiddler), session
  compare, `otrace-mcp` server for AI agents.
- **M4 — cross-platform.** Linux (nfqueue) and macOS (Network Extension) backends.

---

## Legal

OpenTrace is a clean-room, independent reimplementation and contains no code or
assets from HTTP Debugger Pro or the NetFilter SDK. Interception requires a root
certificate that you install and can remove; it decrypts only traffic you choose
to route through it. Use it only on systems and traffic you are authorized to
inspect. Licensed under MIT (see `LICENSE`).
