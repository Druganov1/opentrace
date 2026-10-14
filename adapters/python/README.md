# pyotrace

Python adapter and addon API for the [OpenTrace](../..) HTTP/HTTPS debugging
engine. Standard library only.

## Install

```powershell
# from adapters/python
pip install -e .
```

The engine must be running (`otraced.exe`, API on `127.0.0.1:8123`).

## Read API

```python
from pyotrace import OpenTrace

ot = OpenTrace()                       # or OpenTrace("http://127.0.0.1:8123")
print(ot.status())
for f in ot.flows(host="api.example.com", limit=50)["items"]:
    print(f["method"], f["status"], f["url"], f["processName"])

raw = ot.body(f["id"], side="response")
print(ot.curl(f["id"]))
ot.export_har("session.har")
```

## Live addon

```python
from pyotrace import Addon, run

class Tag(Addon):
    def request(self, flow):
        if flow.url_contains("/v1/"):
            flow.set_header("X-Debug", "1")
            return flow.decision()          # forward with the change

        if flow.url_contains("/health"):
            return flow.respond(200, '{"status":"ok"}', {"Content-Type": "application/json"})
        return None                          # no opinion

    def response(self, flow):
        if "application/json" in flow.headers.get("Content-Type", ""):
            flow.set_body(flow.body.replace(b"secret-token", b"***redacted***"))
            return flow.decision()
        return None

    def on_flow(self, event, flow):           # flow.start / flow.complete / flow.error
        if event == "flow.complete":
            print(flow["method"], flow["status"], flow["url"])

run(Tag())
```

`run()` blocks until Ctrl-C. While attached, the engine pauses each request and
response until your addon answers (or a 15 s timeout elapses), so this is real
interception — not polling.

### `Flow` helpers

| Member | Purpose |
|---|---|
| `.method`, `.url`, `.status`, `.headers`, `.body` | read the flow |
| `.url_contains(s)`, `.host_is(s)` | matching |
| `.set_header(k,v)`, `.remove_header(k)`, `.set_body(b)` | mutate |
| `.decision()` | forward, applying mutations |
| `.drop()` | block the flow |
| `.respond(status, body, headers)` | answer locally |

## Example

```powershell
python examples/addon_example.py
```
