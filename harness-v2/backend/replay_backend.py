"""Replay backend for the ModSecurity v2 harness.

Port 8081 (proxied to by Apache): answers every request with the canned
response currently loaded, written byte for byte, and records the request it
received.

Port 8082 (control, used by the client on the host):
  PUT  /response   body = JSON {"status", "reason", "headers": [[k, v], ...],
                                 "body_b64"} -> loads the next response
  GET  /last       -> JSON {"received": bool, "raw_b64": ...} for the last
                      request that reached the backend since the last PUT
  GET  /health     -> 200
Loading a response also clears the "last request" record, so after a
transaction the client can tell whether the request got past ModSecurity.
"""

import base64
import json
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DEFAULT_RESPONSE = {
    "status": 200,
    "reason": "OK",
    "headers": [["Content-Type", "text/html"], ["Content-Length", "2"]],
    "body_b64": base64.b64encode(b"ok").decode(),
}

lock = threading.Lock()
state = {"response": DEFAULT_RESPONSE, "last": None}


def read_http_message(rfile):
    """Read one HTTP request (head + body) and return its raw bytes."""
    head = b""
    while not head.endswith(b"\r\n\r\n"):
        line = rfile.readline(65537)
        if not line:
            return head
        head += line
    headers = {}
    for line in head.split(b"\r\n")[1:]:
        if b":" in line:
            k, v = line.split(b":", 1)
            headers[k.strip().lower()] = v.strip()
    body = b""
    if b"chunked" in headers.get(b"transfer-encoding", b"").lower():
        while True:
            size_line = rfile.readline()
            body += size_line
            size = int(size_line.split(b";")[0].strip() or b"0", 16)
            chunk = rfile.read(size + 2)
            body += chunk
            if size == 0:
                # trailers until empty line
                while True:
                    t = rfile.readline()
                    body += t
                    if t in (b"\r\n", b""):
                        break
                break
    elif b"content-length" in headers:
        body = rfile.read(int(headers[b"content-length"]))
    return head + body


def render_response(resp):
    out = "HTTP/1.1 %d %s\r\n" % (resp["status"], resp.get("reason", ""))
    for k, v in resp.get("headers", []):
        out += "%s: %s\r\n" % (k, v)
    out += "\r\n"
    return out.encode("latin-1") + base64.b64decode(resp.get("body_b64", ""))


class ReplayHandler(socketserver.StreamRequestHandler):
    def handle(self):
        raw = read_http_message(self.rfile)
        with lock:
            state["last"] = raw
            resp = state["response"]
        self.wfile.write(render_response(resp))
        self.wfile.flush()


class ControlHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, obj):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/health":
            self.reply(200, {"ok": True})
        elif self.path == "/last":
            with lock:
                last = state["last"]
            self.reply(200, {
                "received": last is not None,
                "raw_b64": base64.b64encode(last).decode() if last is not None else None,
            })
        else:
            self.reply(404, {})

    def do_PUT(self):
        if self.path != "/response":
            self.reply(404, {})
            return
        resp = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        with lock:
            state["response"] = resp
            state["last"] = None
        self.reply(200, {"ok": True})


class ReplayServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    replay = ReplayServer(("127.0.0.1", 8081), ReplayHandler)
    threading.Thread(target=replay.serve_forever, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", 8082), ControlHandler).serve_forever()
