"""Mock LAPI decision stream for the server-ops fork regression test (see stream_e2e.sh).

Startup pull: 10.1.0.1-5 and 10.2.0.1-5 as lists/firehol_voipbl, 9 s left, plus a /24 range and a
/32 "range" from a feed. Pull 3: the list refreshes, LAPI streams new 24 h decisions for 10.1.x
without deleting the old ones (what a real list refresh does). Pull 5: 10.2.x replaced in one pull
(delete old + add new 24 h).
"""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def d(value, dur, i, origin="lists", scen="firehol_voipbl", scope="Ip"):
    return {"duration": dur, "origin": origin, "scenario": scen, "scope": scope,
            "type": "ban", "value": value, "id": i}


A = ["10.1.0.%d" % i for i in range(1, 6)]
C = ["10.2.0.%d" % i for i in range(1, 6)]
pulls = 0


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _s(self, code, body=b"{}"):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        global pulls
        if self.path.startswith("/v1/decisions/stream"):
            pulls += 1
            body = {"new": [], "deleted": []}
            if "startup=true" in self.path:
                body["new"] = [d(v, "9s", 1) for v in A] + [d(v, "9s", 11) for v in C] + [
                    d("10.3.0.0/24", "24h0m0s", 21, "cscli-import", "feed:spamhaus-drop", "Range"),
                    d("10.3.1.5/32", "24h0m0s", 22, "cscli-import", "feed:spamhaus-drop", "Range")]
            elif pulls == 3:
                body["new"] = [d(v, "24h0m0s", 2) for v in A]
            elif pulls == 5:
                body["new"] = [d(v, "24h0m0s", 12) for v in C]
                body["deleted"] = [d(v, "-1s", 11) for v in C]
            print("pull", pulls, len(body["new"]), len(body["deleted"]), flush=True)
            return self._s(200, json.dumps(body).encode())
        self._s(200, b'{"status":"up"}')

    def do_POST(self):
        self._s(201)


ThreadingHTTPServer(("127.0.0.1", 8080), H).serve_forever()
