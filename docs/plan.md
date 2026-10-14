# Open clone of HTTP Debugger Pro — Recon + Build Plan

Recon target: `HTTPDebuggerPro.msi` (v10.10, sha256 `aeea613a…49f677`), analyzed read-only.
No part of the installer was executed. Payload was extracted from the embedded `disk1.cab`.

---

## 1. What it actually is (evidence-backed)

The product is a **proxy-less, system-wide HTTP/HTTPS sniffer**. It does *not* sit in a
proxy; a kernel driver redirects TCP flows out of the network stack into a user-mode
engine, which parses them and (optionally) MITMs TLS. Findings below come from static
analysis of the shipped binaries (Ghidra provider via REA).

### 1.1 Components (24 files in the MSI)

| File | Role | Notes |
|---|---|---|
| `netfilter2.sys` (x64/win32) | **Kernel capture driver** | "NetFilter SDK WFP Driver" v1.7.2.3, © NetFilterSDK.com — a 3rd-party WFP redirect SDK |
| `HTTPDebuggerSvc.exe` (x86, 4.5 MB) | **Engine / Windows service** | registered as service `HTTPDebuggerPro` (auto, SYSTEM). This is where capture, TLS, parsing and storage live |
| `HTTPDebuggerUI.exe` (x86, 9.5 MB) | **Desktop UI** | WPF + ribbon + ScintillaNET text editor + `cximagecrt` |
| `HTTPDebuggerBrowser.dll` | Browser helper | |
| `HTTPDebuggerMcp.exe` (x86) | **MCP relay** | stdio ⇄ `\\.\pipe\HttpDebuggerMcp`; MCP server itself lives in the app |
| `nss3/softokn3/freebl3/nssckbi/nssdbm3/nssutil3/smime3/libnspr4/libplc4/libplds4` | Mozilla NSS/NSPR | certificate store management + `certutil` |
| `certutil.exe` | NSS tool | used to add the root CA to the NSS trust store (`nss\certutil -A -t "TCu" -i …`) |
| `sqlite3.dll` | storage | session/transaction persistence |
| `Office2016.dll`, `cximagecrt.dll` | UI libs | ribbon/theme, image decode |
| `*.txt`, `license.rtf` | notices | scintilla / zlib / webp licenses bundled |

### 1.2 The driver (what you want renamed)

- Identity strings: `NetFilter SDK WFP Driver`, `netfilter2.sys`, `netfilter2` (service),
  `NFSDK Flow Established Callout`, `NFSDK Stream Callout`, `NFSDK Sublayer`, `NFSDK Provider`.
- Device objects: `\Device\CtrlSM` and `\DosDevices\CtrlSM` (the user-mode engine opens `\\.\CtrlSM`).
- Mechanism: **WFP callouts** — `FwpsCalloutRegister1`, `FwpmCalloutAdd0`, `FwpmFilterAdd0`,
  `FwpsFlowAssociateContext0`, `FwpsStreamInjectAsync0`, `FwpsRedirectHandleCreate0`,
  `FwpsAcquireWritableLayerDataPointer0`, `FwpsApplyModifiedLayerData0` → streams are
  redirected/cloned to user mode and re-injected. IPv4/IPv6 + TCP/UDP.
- It also **enumerates rival filter drivers** by service name (a compatibility / layering
  probe). Observed list: `nisdrv, symnets, amoncdw7/8, BdNet, fpnetcon, iwdmwfp, swi_callout,
  sntp, gpfltdrv, klwfp.sys, klwtp.sys, fsni, bdfwfpf(_pc), BdDci(4), epfwwfp(r), aswstm,
  netfilter2, acsock, entstmg, entsagnt, DellOptimizer` (Kaspersky / Bitdefender / ESET /
  Avast / Dell etc). It reads `HKLM\SYSTEM\ControlSet001\services\...`.
- Process attribution is done in-kernel: `PsLookupProcessByProcessId`, `PsGetCurrentProcessId`,
  `ZwQueryInformationProcess` — every flow is tagged with the owning PID → process name.
- Device object is ACL'd (`RtlCreateSecurityDescriptor` / `RtlAddAccessAllowedAce` / `s-1-…`).

### 1.3 The engine (core concept)

1. Driver redirects matching TCP flows to user mode.
2. Engine terminates/observes the socket, attributes it to a PID/process.
3. For TLS, engine **MITMs**: mints a leaf cert on the fly from a locally-trusted root CA
   (OpenSSL 3.5.6 is statically linked inside the NetFilter SDK "protocolfilters"; NSS +
   `certutil` install the CA into Firefox/NSS/JVM-style stores). Source paths leaked in
   symbols: `…\httpdebugger\sdk2\protocolfilters\sources\sslfilter.cpp`, `ssldataprovider.cpp`.
4. It parses HTTP/1.1 (and WebSocket/SSE/gRPC are first-class: `IsWebSocket`,
   `websocketCount`, `sseCount`), tracks request/response bodies, can decode gzip/deflate/br.
5. It applies a **rule set** to the driver ("Failed to apply NetFilter rule set",
   `RulesProfiles`) — include/exclude, filter rules, modifier/highlight rules.
6. Captured transactions are pushed to the UI over **named shared memory + events**:
   `Global\HttpDebuggerIpcSettings`, `…IpcEngineCommand`, `…IpcHttpTransaction`,
   `…IpcHttpNotification`, `…IpcConnectionInfo`, `…IpcUiStarted`.
   Settings in `HKCU\SOFTWARE\MadeForNet\HTTPDebuggerPro\Settings`.

### 1.4 The UI surface (functions to reproduce)

- Two grids: **Stream** (client-side, `clientId`) and **Server** (`serverId`), columns
  id / method / URL / status / size / duration / content-type / **process**.
- Request/response detail with tabs (headers, body, hex, JSON/XML tree, image/text/HTML
  preview, raw bytes), ScintillaNet editor.
- Export: Excel, XML, **JSON**, TSV, TXT, HTML, "Export as cURL", single log file, separate files.
- Import: **HAR**, **SAZ** (Fiddler), Fiddler Classic (XML/FARX/FFX).
- Rules: profiles/catalog, filters, highlight rules, modifier rules (rewrite request/response).
- HTTPS: root-cert install / export, per-store guidance (JRE `keytool`, curl `-CAfile`).
- WebSocket / SSE / gRPC message views.

### 1.5 The MCP bridge (their "adapter")

`HTTPDebuggerMcp.exe` is only a **relay**: a stdio MCP server that proxies to
`\\.\pipe\HttpDebuggerMcp` in the app (`McpServerEnabled` registry flag). The tool surface
(embedded in the UI binary) is **read-only** with full credentials visible:

- `get_capture_status`, `diagnose_capture`
- `list_endpoints` (group by host+method+path template)
- `list_transactions` (filters: host/application/urlContains/method/status; `skip`/`limit`)
- `get_transaction` (headers + body slice via `byteOffset`/`toFile`; text-encoding metadata)
- `export_as_curl`, `get_session_stats`

This is the exact seam we will generalize into a first-class local API + Python/Node adapters.

---

## 2. Constraints / honesty

- **We will not copy their code.** This is a clean-room reimplementation of the *behavior*.
  We reproduce layout/functions, not their text, icons, or binaries.
- **We cannot ship their driver.** `netfilter2.sys` is a commercial SDK binary. The clone uses
  an open-source capture backend and its own driver/service/device/process names (that is the
  rename you asked for).
- **Windows kernel drivers must be signed.** WinDivert ships pre-signed; renaming the file +
  service keeps the signature valid (content unchanged). A from-scratch signed driver is out
  of scope (needs an EV cert + attestation signing).
- The clone is a **debugging tool**: it decrypts TLS only for traffic you choose to intercept,
  using a local root CA you install and can remove.

---

## 3. Proposed architecture

```
┌───────────────────────────── Windows host ─────────────────────────────┐
│                                                                        │
│  [capture driver]  WinDivert (open source, signed)                     │
│    renamed: otrace.sys / service "otracedrv" / device \Device\OTrace    │
│         │  redirect/clone flow                                          │
│         ▼                                                               │
│  [core engine]  otraced (Go)                                           │
│    • flow demux + PID→process map (toolhelp/GetExtendedTcpTable)       │
│    • TLS MITM: own root CA → dynamic leaf certs (crypto/tls)           │
│    • HTTP/1.1 + HTTP/2 + WebSocket/SSE/gRPC codecs                     │
│    • content decode (gzip/deflate/br), charset sniffing                │
│    • rule engine (filter / modify / highlight, profiles)               │
│    • storage: SQLite (transaction log)                                 │
│    • loopback API: REST + WebSocket + addon hook socket (127.0.0.1)    │
│         │                                                               │
│         ├──────────────► [web UI] React/TS (mitmweb-style, same layout)│
│         ├──────────────► [python adapter]  pyotrace (pip)              │
│         ├──────────────► [node adapter]    otrace (npm)                │
│         └──────────────► [mcp server]     otrace-mcp (optional)        │
└────────────────────────────────────────────────────────────────────────┘
        Linux/macOS: replace capture backend (nfqueue / NEF) — phase 4
```

**Core language: Go (recommended).** Single static binary, first-class
`crypto/tls` + `x/net/http2` for MITM, easy Win32 access (`x/sys/windows`) for WinDivert and
process attribution, trivial to embed a web server, good concurrency for many flows.
Rust is a fine alternative but slower to build; Python is easiest for addons but weak as a
system-wide capture engine.

**Adapter model (the thing you asked for).** Two layers:
1. **Read API** — `GET /api/transactions`, `GET /api/transactions/{id}`,
   `GET /api/transactions/{id}/body?side=request&offset=&len=`, `GET /api/stats`,
   `GET /api/endpoints`, `GET /api/capture/status`, `POST /api/export` (`curl`/`har`/`json`).
   A `WS /api/events` stream pushes `flow.request`, `flow.response`, `flow.complete`, `flow.error`.
2. **Hook socket** — line-delimited JSON-RPC over a local named pipe / UDS. Addons register
   interest and may **mutate** a flow (rewrite headers/body, drop, delay, replay). This makes
   Python/Node addons true interceptors, not just observers.

Python SDK mirrors the mitmproxy addon ergonomics (`request(flow)`, `response(flow)`,
`websocket_message(flow)`); Node SDK mirrors an `EventEmitter` + optional Express-style hooks.

**Web UI** mimics their layout: ribbon (Start / Capture / Rules / Export / Import / Settings),
left grid with the same columns + the Stream/Server split, right detail pane with
Headers / Content(Text·JSON·XML·Image·Hex) / Summary / Timing / Messages (WS/SSE/gRPC) tabs,
bottom filter bar, status bar. Our own styling/branding.

---

## 4. Naming / rename table (defaults — change if you like)

| Original | Clone |
|---|---|
| `netfilter2.sys`, service `netfilter2` | `otrace.sys`, service `otracedrv` |
| `\Device\CtrlSM`, `\\.\CtrlSM` | `\Device\OTrace`, `\\.\OTrace` |
| service `HTTPDebuggerPro`, `HTTPDebuggerSvc.exe` | service `OTraceEngine`, `otraced.exe` |
| `HTTPDebuggerUI.exe` | web UI (served by engine) |
| `HTTPDebuggerMcp.exe`, `\\.\pipe\HttpDebuggerMcp` | `otrace-mcp`, `\\.\pipe\OTraceMcp` |
| `Global\HttpDebuggerIpc*` | skipped (we use loopback HTTP/WS instead of shared memory) |
| product name "HTTP Debugger Pro" | **TBD** (see questions) |

---

## 5. Repo layout

```
otrace/
  cmd/otraced/            # engine daemon
  cmd/otrace-mcp/         # MCP server (optional)
  internal/capture/       # windivert (windows), nfqueue (linux), proxy fallback
  internal/mitm/          # CA, cert minting, TLS state machine
  internal/httpcodec/     # http/1.1, h2, websocket, sse, grpc-web
  internal/rules/         # filter/modify/highlight, profiles
  internal/store/         # sqlite transaction log
  internal/api/           # REST + WS + hook socket
  web/                    # React + TypeScript UI (mitmweb-style)
  adapters/python/        # pyotrace
  adapters/node/          # @otrace/client
  drivers/                # windivert build/rename scripts
  docs/
```

---

## 6. Milestones

- **M0 – Skeleton (this repo):** Go module, config, logging, loopback API skeleton, WS events,
  SQLite store, web UI shell. Works end-to-end with a **local proxy fallback** so it is usable
  on any OS immediately.
- **M1 – Capture on Windows:** integrate WinDivert, rename driver/service/device, PID→process
  attribution, rule-based include/exclude, flow demux.
- **M2 – HTTP/1.1 + HTTPS MITM:** CA generation + install/remove, dynamic leaf certs,
  request/response capture, content decoding, the full detail tabs.
- **M3 – Adapters:** Python + Node SDKs (read API + hook socket, mutate/drop/replay), examples.
- **M4 – HTTP/2, WebSocket, SSE, gRPC-web; rules profiles; HAR/SAZ import; export set; MCP server.**
- **M5 – Linux/macOS backends; packaging; docs.**

Each milestone is independently runnable and testable.

---

## 7. Risks / unknowns

- **Driver signing** on locked-down Windows (Secure Boot + HVCI) may block a test-signed driver
  → WinDivert's signed driver avoids this.
- **TLS pinning / non-Windows-cert-store apps** (Java, Firefox, some native apps) will not
  decrypt until the CA is added there — same limitation the original has, and it ships helper
  text for exactly this.
- **App-level pinning** (e.g. libcurl with pinned keys, mobile) cannot be MITM'd.
- Reproducing the *exact* pixel look would require copying proprietary assets — we match
  **layout and function**, with our own visuals.
