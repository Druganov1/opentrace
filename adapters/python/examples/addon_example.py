"""Example pyotrace addon.

Run the engine first:      otraced.exe
Then run this addon:       python examples/addon_example.py

It does three things:
  * tags every /v1/ request with an X-Debug header,
  * rewrites a JSON response body,
  * answers a stub endpoint locally without hitting the network.
"""

from pyotrace import Addon, run


class Demo(Addon):
    def request(self, flow):
        if flow.url_contains("/v1/"):
            flow.set_header("X-Debug", "opentrace")
            return flow.decision()

        if flow.url_contains("/health"):
            return flow.respond(200, '{"status":"ok","served_by":"pyotrace"}',
                                {"Content-Type": "application/json"})
        return None

    def response(self, flow):
        if "application/json" in flow.headers.get("Content-Type", ""):
            body = flow.body.decode("utf-8", "replace")
            if "secret-token" in body:
                flow.set_body(body.replace("secret-token", "***redacted***"))
                return flow.decision()
        return None

    def on_flow(self, event, flow):
        if event == "flow.complete":
            print(f"{flow['method']:6} {flow['status']:>3} {flow['url']}")


if __name__ == "__main__":
    run(Demo())
