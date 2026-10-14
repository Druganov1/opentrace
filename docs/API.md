# OpenTrace API contract

The engine's loopback HTTP API is the single stable surface for the web UI and
every adapter. Base URL defaults to `http://127.0.0.1:8123`. Everything is
JSON unless noted. Alpha/beta APIs may change; this document is the source of
truth for the fields adapters rely on.

## Flow object

List responses omit bodies (`requestBody` / `responseBody` are not serialized);
fetch them with the body endpoint.

| Field | Type | Notes |
|---|---|---|
| `id` | string | internal identifier; the only one accepted by `GET /api/flows/{id}` |
| `clientId` | number | Stream-grid counter (client side) |
| `serverId` | number | Server-grid counter |
| `protocol` | string | `http` · `https` · `ws` · `wss` · `tcp` |
| `scheme` | string | `http` · `https` |
| `method` | string | |
| `url` | string | absolute URL |
| `host` | string | host without port |
| `path`, `query` | string | |
| `status` | number | 0 while pending |
| `statusText` | string | |
| `requestHeaders`, `responseHeaders` | array | `[{"name","value"}]`, order preserved |
| `reqBodySize`, `respBodySize` | number | bytes |
| `contentType` | string | response content type |
| `processName`, `pid` | string, number | owning process (Windows) |
| `clientAddr`, `serverAddr` | string | |
| `startedAt` | string | RFC3339 |
| `durationMs` | number | first request byte → last response byte |
| `hasHttpError` | bool | status ≥ 400 |
| `hasConnectionError` | bool | transport failed |
| `outcome` | string | `pending` · `complete` · `no_response` · `short_body` · `stream_closed` · `error` |
| `error` | string | present when `hasConnectionError` |
| `isWebsocket`, `isSse`, `isTunnel` | bool | protocol classification |
| `reqTruncated`, `respTruncated` | bool | body exceeded the 16 MiB capture cap |

## Endpoints

### `GET /api/status`
```json
{ "capturing": true, "capture": "proxy 127.0.0.1:8888 (HTTPS interception on)",
  "uptimeSeconds": 42, "hookConsumers": 1, "caFingerprint": "CN=OpenTrace Root CA,O=OpenTrace,C=XX" }
```

### `POST /api/capture`
Body `{"on": true}`. Returns `{"capturing": true}`.

### `POST /api/clear`
Returns `{"cleared": true}`.

### `GET /api/flows`
Query: `q` (substring over url/host/method/process), `method` (exact),
`host` (substring), `status` (exact), `process` (substring), `skip`, `limit`
(default 500). Returns `{"total": N, "count": M, "items": [Flow...]}` newest first.

### `GET /api/flows/{id}`
Returns one Flow, or `404 {"error":"flow not found"}`.

### `GET /api/flows/{id}/body?side=request|response`
Returns raw transfer-decoded bytes with the flow's content type. Header
`X-Otrace-Truncated: true|false` marks the capture cap.

### `GET /api/flows/{id}/curl`
Returns `{"curl": "curl -X GET '…' …"}`.

### `GET /api/stats`
```json
{ "total": 12, "byStatusClass": {"2xx": 9, "4xx": 3}, "byMethod": {"GET": 10, "POST": 2},
  "hosts": 4, "bytes": 91234, "websocketCount": 0, "sseCount": 0, "tunnelCount": 0,
  "errorCount": 0, "averageDurationMs": 48.5 }
```

### `GET /api/endpoints`
Array of `{host, method, pathTemplate, count, averageDurationMs, errorCount}`,
most used first. Numeric and UUID path segments become `{id}` / `{uuid}`.

### Rules
- `GET /api/rules` → `{"filters": [...], "modifiers": [...]}`
- `POST /api/rules/filter` → `{"field","pattern","action","enabled"}`
  - `field`: `host` | `url` | `method` | `status` | `process`
  - `action`: `exclude` (drop) | `include` (keep-only)
- `POST /api/rules/modifier` → `{"stage":"request"|"response","setHeaders":{},"delHeaders":[],"bodyFind","bodyReplace","status"}`
- `DELETE /api/rules/{id}`, `POST /api/rules/clear`

### `GET /api/ca/cert`
The root certificate as PEM (`application/x-pem-file`).

### `GET /api/export/har`
The session as HAR 1.2 with base64 bodies.

## Live stream — `GET /api/events`

Server-Sent Events. Named events:

| Event | Payload |
|---|---|
| `flow.start` | `{"type","time","flow"}` |
| `flow.complete` | `{"type","time","flow"}` |
| `flow.error` | `{"type","time","flow"}` |
| `capture.status` | `{"type","time"}` — re-read `/api/status` |
| `hook.request` | `{"type","time","hook"}` |
| `hook.response` | `{"type","time","hook"}` |

A `: keepalive` comment is sent every 20 s.

## Interception — the hook protocol

1. `POST /api/hooks/attach` — an addon declares it wants to intercept. The
   engine sets `hookConsumers` and, while > 0, pauses each request/response at
   the hook stage up to a **15 s timeout**.
2. The engine emits `hook.request` / `hook.response`:
   ```json
   { "type":"hook.request", "time":"…",
     "hook": { "id":"h12", "stage":"request", "flowId":"f9", "method":"GET",
               "url":"https://api.example.com/v1/x", "status":0,
               "headers":[{"name":"Accept","value":"*/*"}], "body":"<base64>" } }
   ```
3. The addon answers with `POST /api/hooks/{id}`:
   | action | effect |
   |---|---|
   | `forward` | continue to the upstream server, applying optional `headers` / `body` |
   | `drop` | do not forward; the client receives a 403 |
   | `respond` | answer locally with `status`, `headers`, `body` |

   `body` is base64. Omitting `headers`/`body` forwards the original unchanged.
4. If no decision arrives within the timeout, the flow is forwarded unchanged
   and capture continues. Addons must never be able to block traffic
   indefinitely.

`timeout` is currently fixed at 15 s and will become a per-session setting.

## Errors

Non-2xx responses are JSON: `{"error": "message"}`.
