"""pyotrace - Python adapter for the OpenTrace engine.

Two ways to use it:

  Read API
  --------
      from pyotrace import OpenTrace
      ot = OpenTrace()
      for f in ot.flows(host="api.example.com"):
          print(f["method"], f["url"], f["status"])

  Live addon (intercept and modify)
  ---------------------------------
      from pyotrace import Addon, run

      class Redirect(Addon):
          def request(self, flow):
              if flow.url_contains("/v1/"):
                  flow.set_header("X-Debug", "1")
                  return flow.decision()        # forward with the change
              return None                        # leave untouched

      run(Redirect())

An addon's ``request``/``response`` return value may be ``None`` (no opinion),
``flow.decision()`` (forward, with any mutations applied), ``flow.drop()`` or
``flow.respond(status, body, headers)``.
"""

from __future__ import annotations

import base64
import json
import urllib.error
import urllib.parse
import urllib.request

__all__ = ["OpenTrace", "Addon", "Flow", "run"]
__version__ = "0.1.0"


class OpenTraceError(RuntimeError):
    """Raised when the engine rejects a request."""


class OpenTrace:
    """Thin client over the engine's loopback REST API."""

    def __init__(self, base_url: str = "http://127.0.0.1:8123", timeout: float = 30.0):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    # -- low level ---------------------------------------------------------

    def _req(self, method: str, path: str, body=None):
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(self.base_url + path, data=data, method=method)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read()
                ctype = resp.headers.get("Content-Type", "")
        except urllib.error.HTTPError as exc:
            raise OpenTraceError(f"{method} {path}: {exc.code} {exc.read()[:200]!r}") from exc
        if "application/json" in ctype:
            return json.loads(raw.decode("utf-8"))
        return raw

    # -- capture -----------------------------------------------------------

    def status(self) -> dict:
        return self._req("GET", "/api/status")

    def set_capture(self, on: bool) -> dict:
        return self._req("POST", "/api/capture", {"on": bool(on)})

    def clear(self) -> dict:
        return self._req("POST", "/api/clear")

    # -- reading flows -----------------------------------------------------

    def flows(self, q=None, method=None, host=None, status=None, process=None,
              skip=0, limit=500):
        """Return ``{"total", "count", "items"}`` for the matching flows."""
        params = {}
        for key, value in (("q", q), ("method", method), ("host", host),
                           ("status", status), ("process", process)):
            if value not in (None, ""):
                params[key] = value
        params["skip"] = skip
        params["limit"] = limit
        return self._req("GET", "/api/flows?" + urllib.parse.urlencode(params))

    def flow(self, flow_id: str) -> dict:
        return self._req("GET", f"/api/flows/{urllib.parse.quote(flow_id)}")

    def body(self, flow_id: str, side: str = "response") -> bytes:
        """Return the raw (transfer-decoded) body bytes for one side."""
        return self._req("GET", f"/api/flows/{urllib.parse.quote(flow_id)}/body?side={side}")

    def curl(self, flow_id: str) -> str:
        return self._req("GET", f"/api/flows/{urllib.parse.quote(flow_id)}/curl")["curl"]

    def stats(self) -> dict:
        return self._req("GET", "/api/stats")

    def endpoints(self) -> list:
        return self._req("GET", "/api/endpoints")

    def export_har(self, path: str) -> str:
        raw = self._req("GET", "/api/export/har")
        with open(path, "wb") as fh:
            fh.write(raw)
        return path

    # -- rules -------------------------------------------------------------

    def rules(self) -> dict:
        return self._req("GET", "/api/rules")

    def add_filter(self, field: str, pattern: str, action: str = "exclude") -> list:
        return self._req("POST", "/api/rules/filter",
                         {"field": field, "pattern": pattern, "action": action, "enabled": True})

    def add_modifier(self, stage: str, **kwargs) -> list:
        payload = {"stage": stage, "enabled": True}
        payload.update(kwargs)
        return self._req("POST", "/api/rules/modifier", payload)

    # -- live events -------------------------------------------------------

    def events(self):
        """Yield ``(event_name, data)`` tuples from the SSE stream."""
        req = urllib.request.Request(self.base_url + "/api/events")
        req.add_header("Accept", "text/event-stream")
        with urllib.request.urlopen(req, timeout=None) as resp:
            event = "message"
            for raw in resp:
                line = raw.decode("utf-8").rstrip("\n").rstrip("\r")
                if line.startswith(":"):
                    continue
                if line.startswith("event:"):
                    event = line[6:].strip()
                elif line.startswith("data:"):
                    try:
                        yield event, json.loads(line[5:].strip())
                    except json.JSONDecodeError:
                        pass
                elif line == "":
                    event = "message"


# ---------------------------------------------------------------------------
# addon model
# ---------------------------------------------------------------------------


class Flow:
    """A hook-facing view of a flow, with helpers to mutate it."""

    def __init__(self, hook: dict):
        self._hook = hook
        self.id = hook["flowId"]
        self.stage = hook["stage"]
        self.method = hook.get("method", "")
        self.url = hook.get("url", "")
        self.status = hook.get("status", 0)
        self.headers = {h["name"]: h["value"] for h in hook.get("headers") or []}
        self._headers_list = [dict(h) for h in (hook.get("headers") or [])]
        self._body = base64.b64decode(hook["body"]) if hook.get("body") else b""
        self.body_modified = False

    # description helpers
    def url_contains(self, needle: str) -> bool:
        return needle.lower() in self.url.lower()

    def host_is(self, host: str) -> bool:
        return host.lower() in self.url.lower()

    # mutation helpers
    @property
    def body(self) -> bytes:
        return self._body

    def set_body(self, body) -> None:
        self._body = body.encode("utf-8") if isinstance(body, str) else bytes(body)
        self.body_modified = True

    def set_header(self, name: str, value: str) -> None:
        self._headers_list = [h for h in self._headers_list if h["name"].lower() != name.lower()]
        self._headers_list.append({"name": name, "value": value})
        self.headers[name] = value

    def remove_header(self, name: str) -> None:
        self._headers_list = [h for h in self._headers_list if h["name"].lower() != name.lower()]
        self.headers.pop(name, None)

    # decisions
    def decision(self) -> dict:
        d = {"action": "forward"}
        if self.body_modified or self._headers_list:
            d["headers"] = self._headers_list
        if self.body_modified:
            d["body"] = base64.b64encode(self._body).decode("ascii")
        return d

    def drop(self) -> dict:
        return {"action": "drop"}

    def respond(self, status: int = 200, body="", headers=None) -> dict:
        if isinstance(body, str):
            body = body.encode("utf-8")
        return {
            "action": "respond",
            "status": status,
            "body": base64.b64encode(body).decode("ascii"),
            "headers": [{"name": k, "value": v} for k, v in (headers or {}).items()],
        }


class Addon:
    """Subclass and override the methods you care about."""

    def request(self, flow: Flow):
        """Called for each request. Return None, flow.decision(), flow.drop() or flow.respond()."""
        return None

    def response(self, flow: Flow):
        """Called for each response. Return None or flow.decision()."""
        return None

    def on_flow(self, event: str, flow: dict):
        """Called for every flow.start / flow.complete / flow.error event."""
        return None


def run(addon: Addon, base_url: str = "http://127.0.0.1:8123") -> None:
    """Attach an addon to a running engine and block until interrupted.

    Request/response hooks pause the flow until the addon answers (or the
    engine's 15s timeout elapses), so this is real interception, not polling.
    """
    ot = OpenTrace(base_url)
    ot._req("POST", "/api/hooks/attach")
    print(f"pyotrace: addon attached to {base_url} - Ctrl-C to stop")
    try:
        for event, data in ot.events():
            if event in ("flow.start", "flow.complete", "flow.error"):
                addon.on_flow(event, data.get("flow") or {})
                continue
            if event not in ("hook.request", "hook.response"):
                continue
            hook = data.get("hook") or {}
            flow = Flow(hook)
            try:
                fn = addon.request if hook["stage"] == "request" else addon.response
                result = fn(flow)
            except Exception as exc:  # never let an addon break capture
                print(f"pyotrace: addon error: {exc!r}")
                result = None
            if result:
                ot._req("POST", f"/api/hooks/{hook['id']}", result)
    except KeyboardInterrupt:
        pass
    finally:
        try:
            ot._req("POST", "/api/hooks/detach")
        except Exception:
            pass
