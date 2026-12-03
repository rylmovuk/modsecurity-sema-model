#!/usr/bin/env python3
"""Run transactions through Apache + ModSecurity v2 and record their traces.

    run_v2.py --policy DIR --out DIR TX.json [TX.json ...]

DIR must contain the policy as *.conf files; it is mounted at /policy and
included after harness-v2/conf/modsecurity-base.conf. For each transaction
file the result is written to OUT/<id>.json:

    {"id", "txid", "verdict", "http": {...}, "backend": {...}, "events": [...],
     "debug_log": [...raw lines...]}

Transaction file format (canonical, see corpus/README.md):
    {"id": "...",
     "request":  {"method", "uri", "version", "headers": [[k, v], ...],
                  "body" | "body_b64"}   or   {"raw" | "raw_b64"},
     "response": {"status", "reason", "headers": [[k, v], ...],
                  "body" | "body_b64"}   (optional)}
Transactions run sequentially against one container.
"""

import argparse
import base64
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.request
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import debuglog  # noqa: E402

IMAGE = "modsec-v2-harness:2.9.15"


# ---------------------------------------------------------------- encoding

def _body(obj):
    if "body_b64" in obj:
        return base64.b64decode(obj["body_b64"])
    return obj.get("body", "").encode("utf-8")


def _has_header(headers, name):
    return any(k.lower() == name for k, _ in headers)


def encode_request(req):
    """Canonical request -> raw bytes sent on the wire."""
    if "raw_b64" in req:
        return base64.b64decode(req["raw_b64"])
    if "raw" in req:
        return req["raw"].encode("latin-1")
    headers = [list(h) for h in req.get("headers", [])]
    body = _body(req)
    if body and not (_has_header(headers, "content-length")
                     or _has_header(headers, "transfer-encoding")):
        headers.append(["Content-Length", str(len(body))])
    head = "%s %s %s\r\n" % (req.get("method", "GET"), req.get("uri", "/"),
                             req.get("version", "HTTP/1.1"))
    head += "".join("%s: %s\r\n" % (k, v) for k, v in headers) + "\r\n"
    return head.encode("latin-1") + body


def encode_response(resp):
    """Canonical response -> control-port payload for the replay backend."""
    resp = resp or {}
    body = _body(resp)
    headers = [list(h) for h in resp.get("headers", [["Content-Type", "text/html"]])]
    if not (_has_header(headers, "content-length")
            or _has_header(headers, "transfer-encoding")):
        headers.append(["Content-Length", str(len(body))])
    return {"status": resp.get("status", 200), "reason": resp.get("reason", "OK"),
            "headers": headers, "body_b64": base64.b64encode(body).decode()}


def parse_http_response(raw):
    interim = []
    while True:
        head, _, body = raw.partition(b"\r\n\r\n")
        # Skip interim responses (e.g. "100 Continue" for Expect: 100-continue).
        if re.match(rb"HTTP/\d\.\d 1\d\d ", head) and body:
            interim.append(head.decode("latin-1").split("\r\n")[0])
            raw = body
            continue
        break
    lines = head.decode("latin-1").split("\r\n")
    status_line = lines[0] if lines else ""
    parts = status_line.split(" ", 2)
    status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None
    headers = [l.split(":", 1) for l in lines[1:] if ":" in l]
    return {"status": status, "status_line": status_line, "interim": interim,
            "headers": [[k, v.strip()] for k, v in headers],
            "body_b64": base64.b64encode(body).decode()}


# --------------------------------------------------------------- container

class Harness:
    def __init__(self, policy, logs, image=IMAGE, debug_level=9, compact=False):
        """debug_level: SecDebugLogLevel (>= 4; the client needs level-4 messages).
        compact: leave the debug-log lines and events out of results (the
        structured trace carries the details)."""
        self.policy, self.logs, self.image = Path(policy).resolve(), Path(logs).resolve(), image
        self.debug_level, self.compact = max(4, int(debug_level)), compact
        self.name = "msv2-" + uuid.uuid4().hex[:12]

    def __enter__(self):
        self.logs.mkdir(parents=True, exist_ok=True)
        for f in self.logs.glob("*.log"):
            f.unlink()
        subprocess.run(
            ["docker", "run", "-d", "--rm", "--name", self.name,
             "--user", "%d:%d" % (os.getuid(), os.getgid()),
             "-e", "MODSEC_TRACE_FILE=/logs/trace.jsonl",
             "-e", "MODSEC_DEBUG_LEVEL=%d" % self.debug_level,
             "-p", "127.0.0.1::8079", "-p", "127.0.0.1::8080", "-p", "127.0.0.1::8082",
             "-v", "%s:/policy:ro" % self.policy, "-v", "%s:/logs" % self.logs,
             self.image],
            check=True, stdout=subprocess.DEVNULL)
        self.http_port = self._port(8080)
        self.probe_port = self._port(8079)
        self.ctl_port = self._port(8082)
        self._wait_ready()
        return self

    def __exit__(self, *exc):
        logs = subprocess.run(["docker", "logs", self.name], capture_output=True, text=True)
        (self.logs / "httpd-stderr.txt").write_text(logs.stdout + logs.stderr)
        # Results and logs are collected by now: no need for a graceful stop
        # (which waits for httpd's own shutdown); the container is --rm.
        subprocess.run(["docker", "kill", self.name],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def _port(self, p):
        out = subprocess.run(["docker", "port", self.name, "%d/tcp" % p],
                             capture_output=True, text=True, check=True).stdout
        return int(out.strip().splitlines()[0].rsplit(":", 1)[1])

    def _wait_ready(self, timeout=15):
        deadline = time.time() + timeout
        # docker-proxy accepts TCP connections before httpd listens (and then
        # resets them), so readiness needs a complete HTTP exchange. It goes to
        # the probe listener (ModSecurity off there, conf/httpd.conf), so the
        # policy under test cannot block it.
        probe = b"GET /__harness_ready HTTP/1.1\r\nHost: localhost\r\n\r\n"
        while time.time() < deadline:
            try:
                self._ctl("GET", "/health")
                with socket.create_connection(("127.0.0.1", self.probe_port), timeout=2) as s:
                    s.sendall(probe)
                    s.shutdown(socket.SHUT_WR)
                    if s.recv(16).startswith(b"HTTP/"):
                        time.sleep(0.2)  # let the probe's logging phase finish
                        return
            except OSError:
                pass
            time.sleep(0.2)
        state = subprocess.run(["docker", "logs", self.name], capture_output=True, text=True)
        raise RuntimeError("harness did not start:\n" + state.stdout + state.stderr)

    def _ctl(self, method, path, obj=None):
        data = json.dumps(obj).encode() if obj is not None else None
        req = urllib.request.Request("http://127.0.0.1:%d%s" % (self.ctl_port, path),
                                     data=data, method=method)
        with urllib.request.urlopen(req, timeout=5) as r:
            return json.loads(r.read())

    def debug_size(self):
        p = self.logs / "debug.log"
        return p.stat().st_size if p.exists() else 0

    def read_debug(self, offset):
        with open(self.logs / "debug.log", "rb") as f:
            f.seek(offset)
            return f.read().decode("utf-8", "surrogateescape")

    def trace_size(self):
        p = self.logs / "trace.jsonl"
        return p.stat().st_size if p.exists() else 0

    def read_trace(self, offset, txid):
        """Structured-trace events (patches/0001-structured-trace.patch) of one transaction."""
        p = self.logs / "trace.jsonl"
        if txid is None or not p.exists():
            return None
        with open(p, "rb") as f:
            f.seek(offset)
            lines = f.read().decode("ascii").splitlines()
        evs = [json.loads(l) for l in lines if l]
        return [e for e in evs if e.get("txid") == txid]

    def access_lines(self):
        p = self.logs / "access.log"
        return p.read_bytes().count(b"\n") if p.exists() else 0

    def run(self, tx, timeout=10):
        self._ctl("PUT", "/response", encode_response(tx.get("response")))
        offset = self.debug_size()
        trace_offset = self.trace_size()
        accessed = self.access_lines()
        raw = encode_request(tx["request"])
        resp, client_error = b"", None
        with socket.create_connection(("127.0.0.1", self.http_port), timeout=timeout) as s:
            # Some test requests are malformed on purpose: httpd may answer
            # and close (or reset) before the request has been fully sent.
            try:
                s.sendall(raw)
                s.shutdown(socket.SHUT_WR)
            except OSError as e:
                client_error = "send: %s" % e
            try:
                while True:
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    resp += chunk
            except OSError as e:
                client_error = (client_error + "; " if client_error else "") + "recv: %s" % e
        # The logging phase runs after the response is sent: wait for it. A
        # request httpd rejects before ModSecurity sees it only shows up in the
        # access log, so once that line is written, give the debug log a short
        # grace period to show a transaction start.
        deadline = time.time() + timeout
        logged_at = None
        while True:
            text = self.read_debug(offset)
            order, txs = debuglog.split_transactions(text.splitlines())
            if order and debuglog.is_complete(txs[order[0]]):
                break
            now = time.time()
            if logged_at is None and self.access_lines() > accessed:
                logged_at = now
            if not order and logged_at is not None and now - logged_at > 0.5:
                break
            if now > deadline:
                break
            time.sleep(0.02)
        backend = self._ctl("GET", "/last")
        lines = text.splitlines()
        if len(order) > 1:
            raise RuntimeError("more than one ModSecurity transaction for %s" % tx["id"])
        txid = order[0] if order else None
        evs = debuglog.events(txs[txid]) if txid else []
        if self.compact:
            # keep what the CRS expectations need (logged rule ids)
            lines = []
            evs = [e for e in evs if e["ev"] in ("intercept", "warning", "phase_start", "phase_skip")]
        return {
            "id": tx["id"],
            "txid": txid,
            "complete": bool(txid) and debuglog.is_complete(txs[txid]),
            "reached_modsecurity": txid is not None,
            "verdict": debuglog.verdict(evs),
            "client_error": client_error,
            "http": parse_http_response(resp),
            "backend": backend,
            "request_raw_b64": base64.b64encode(raw).decode(),
            "events": evs,
            "trace": self.read_trace(trace_offset, txid),
            "debug_log": lines,
        }


# -------------------------------------------------------------------- main

def policy_digest(policy):
    h = hashlib.sha256()
    for f in sorted(Path(policy).glob("*.conf")):
        h.update(f.name.encode() + b"\0" + f.read_bytes() + b"\0")
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--policy", required=True, help="directory with *.conf")
    ap.add_argument("--out", required=True, help="output directory")
    ap.add_argument("--image", default=IMAGE)
    ap.add_argument("transactions", nargs="+", help="transaction JSON files")
    args = ap.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    image_id = subprocess.run(["docker", "image", "inspect", "-f", "{{.Id}}", args.image],
                              capture_output=True, text=True, check=True).stdout.strip()
    meta = {"engine": "modsecurity-v2", "image": args.image, "image_id": image_id,
            "policy": str(Path(args.policy).resolve()), "policy_sha256": policy_digest(args.policy),
            "started": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "results": []}

    with Harness(args.policy, out / "_logs", args.image) as h:
        for path in args.transactions:
            tx = json.loads(Path(path).read_text())
            res = h.run(tx)
            res["source"] = str(path)
            (out / ("%s.json" % tx["id"])).write_text(json.dumps(res, indent=1))
            v = res["verdict"]
            meta["results"].append({"id": tx["id"], "verdict": v, "http_status": res["http"]["status"],
                                    "backend_reached": res["backend"]["received"],
                                    "complete": res["complete"],
                                    "reached_modsecurity": res["reached_modsecurity"]})
            print("%-28s %-12s phase=%-4s rule=%-8s http=%s backend=%s%s" % (
                tx["id"], v["decision"], v["phase"], v["rule_id"], res["http"]["status"],
                res["backend"]["received"],
                "" if res["complete"] else ("  [NOT REACHED]" if not res["reached_modsecurity"]
                                            else "  [INCOMPLETE TRACE]")))
    (out / "run.json").write_text(json.dumps(meta, indent=1))


if __name__ == "__main__":
    main()
