#!/usr/bin/env python3
"""Run transactions through libmodsecurity v3 and record their traces.

`Harness` has the interface of harness-v2's (client/run_v2.py), so
tools/stage_a.py can use either; the result has the
same keys. There is no HTTP server: the driver (harness-v3/driver.cc) gets the
request and the response through libmodsecurity's API, as a connector would
pass them. A raw request is split here into request line, headers and body; one
that cannot be split is reported as not having reached ModSecurity.
"""

import base64
import json
import os
import re
import shutil
import subprocess
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "harness-v2" / "client"))
sys.path.insert(0, str(ROOT / "policy"))
import seclang  # noqa: E402
from run_v2 import _body, encode_request  # noqa: E402

IMAGE = "modsec-v3-harness:3.0.17"
DENY = ("deny", "drop", "redirect", "proxy")


def _b64(b):
    return base64.b64encode(b).decode() if b else "-"


def _dechunk(body):
    """-> the decoded body, or None if the chunks are malformed."""
    out = b""
    while True:
        line, sep, rest = body.partition(b"\r\n")
        if not sep:
            return None
        m = re.match(rb"([0-9a-fA-F]+)(;.*)?$", line)
        if not m:
            return None
        n = int(m.group(1), 16)
        if n == 0:
            return out
        if len(rest) < n + 2:
            return None
        out += rest[:n]
        body = rest[n + 2:]


def split_request(raw):
    """Raw request bytes -> (method, uri, version, headers, body), or None."""
    head, sep, body = raw.partition(b"\r\n\r\n")
    if not sep:
        head, sep, body = raw.partition(b"\n\n")
    lines = re.split(rb"\r?\n", head)
    m = re.fullmatch(rb"([^ ]+) +([^ ]+) +HTTP/(\d\.\d)", lines[0])
    if not m:
        return None
    headers = []
    for ln in lines[1:]:
        k, colon, v = ln.partition(b":")
        if not colon or not k:
            return None
        headers.append((k, v.strip(b" \t")))
    names = {k.lower(): v for k, v in headers}
    if b"chunked" in names.get(b"transfer-encoding", b"").lower():
        body = _dechunk(body)
        if body is None:
            return None
    elif b"content-length" in names:
        if not names[b"content-length"].isdigit():
            return None
        n = int(names[b"content-length"])
        if len(body) < n:
            return None
        body = body[:n]
    else:
        body = b""
    # A connector hands over the path: nginx keeps no scheme and host from an
    # absolute-form target (CSIC's requests have them).
    uri = re.sub(rb"^[a-zA-Z][a-zA-Z0-9+.-]*://[^/?#]*", b"", m.group(2)) or b"/"
    return m.group(1), uri, m.group(3), headers, body


def frame(tx):
    """Canonical transaction -> one input line of the driver, or None."""
    parts = split_request(encode_request(tx["request"]))
    if parts is None:
        return None
    method, uri, version, headers, body = parts
    resp = tx.get("response") or {}
    rbody = _body(resp)
    rheaders = [(k, v) for k, v in resp.get("headers", [["Content-Type", "text/html"]])]
    if not any(k.lower() in ("content-length", "transfer-encoding") for k, _ in rheaders):
        rheaders.append(("Content-Length", str(len(rbody))))
    toks = [_b64(tx["id"].encode()), _b64(method), _b64(uri), _b64(version), str(len(headers))]
    for k, v in headers:
        toks += [_b64(k), _b64(v)]
    toks += [_b64(body), str(resp.get("status", 200)), str(len(rheaders))]
    for k, v in rheaders:
        toks += [_b64(k.encode("latin-1")), _b64(v.encode("latin-1"))]
    toks.append(_b64(rbody))
    return " ".join(toks) + "\n"


V2_ONLY = re.compile(r"^([ \t]*(?:SecRequestBodyInMemoryLimit)\b)", re.M | re.I)


def adapt_policy(policy, scratch):
    """Directives v2 accepts and v3's parser rejects, keeping the line numbers:
    a SecRule without actions when a directive follows on the next line gets an
    empty action list; the directives in V2_ONLY, which have no effect on rule
    processing, become comments. Returns the directory to mount: `policy` if
    nothing had to change."""
    changed = {}
    for f in sorted(policy.glob("*.conf")):
        text = f.read_text("latin-1")
        new = re.sub(r'^([ \t]*SecRule[ \t]+\S+[ \t]+"(?:[^"\\]|\\.)*")[ \t]*$', r'\1 ""', text, flags=re.M)
        new = V2_ONLY.sub(r"# \1", new)
        if new != text:
            changed[f.name] = new
    if not changed:
        return policy
    shutil.rmtree(scratch, ignore_errors=True)
    shutil.copytree(policy, scratch)
    for name, text in changed.items():
        (scratch / name).write_text(text, "latin-1")
    return scratch


class Harness:
    def __init__(self, policy, logs, image=IMAGE, debug_level=9, compact=False):
        """debug_level and compact: for run_v2's interface; v3 keeps only the trace."""
        self.policy, self.logs, self.image = Path(policy).resolve(), Path(logs).resolve(), image
        self.name = "msv3-" + uuid.uuid4().hex[:12]
        # (starter id, position in the chain) -> rule key parts. v3's own line
        # numbers drift after continued directives; rule keys are Apache's.
        self.lines = {}
        pol = seclang.parse_policy_dir(self.policy, engine="v3")
        for phase in range(1, 6):
            for chain in pol.chains(phase):
                for j, r in enumerate(chain):
                    self.lines[(chain[0].actionset.id, j)] = (r.file, r.line)

    def __enter__(self):
        self.logs.mkdir(parents=True, exist_ok=True)
        self.proc = subprocess.Popen(
            ["docker", "run", "-i", "--rm", "--name", self.name, "--network", "none",
             "--user", "%d:%d" % (os.getuid(), os.getgid()),
             "-v", "%s:/policy:ro" % adapt_policy(self.policy, self.logs / "policy-adapted"), self.image],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=(self.logs / "driver-stderr.txt").open("wb"))
        ev = self._event() or {"ev": "load_error", "msg": "driver exited at startup"}
        if ev["ev"] != "ready":
            self.__exit__()
            raise RuntimeError("harness did not start:\n" + ev["msg"])
        return self

    def _event(self):
        """The next trace event, None if the driver ended. libmodsecurity itself
        prints to stdout in places (its XML depth check, for one)."""
        while True:
            line = self.proc.stdout.readline()
            if not line:
                return None
            if line.startswith(b"{"):
                return json.loads(line)

    def __exit__(self, *exc):
        self.proc.stdin.close()
        self.proc.stdout.close()
        subprocess.run(["docker", "kill", self.name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.proc.wait()

    def run(self, tx, timeout=10):
        result = {"id": tx["id"], "txid": None, "complete": False, "reached_modsecurity": False,
                  "verdict": {"decision": None, "phase": None, "rule_id": None}, "client_error": None,
                  "http": {"status": None}, "backend": {"received": False}, "events": [], "trace": None,
                  "debug_log": []}
        line = frame(tx)
        if line is None:
            return result
        self.proc.stdin.write(line.encode())
        self.proc.stdin.flush()
        trace, starter, pos, chained = [], None, 0, False
        while True:
            e = self._event()
            if e is None:
                raise RuntimeError("harness:\nthe driver died on %s (stderr: %s)" % (tx["id"], self.logs / "driver-stderr.txt"))
            if e["ev"] == "done":
                break
            if e["ev"] == "logged":
                result["events"].append({"ev": "warning", "id": e["id"]})
            else:
                if e["ev"] == "rule":
                    starter, pos = (starter, pos + 1) if chained else (e["id"], 0)
                    chained = e["chained"]
                    if (starter, pos) not in self.lines:   # a chain action on the last rule: no next rule
                        starter, pos = e["id"], 0
                    if (starter, pos) not in self.lines:
                        raise RuntimeError("harness:\nrule %s is not in the parsed policy" % e["id"])
                    e["file"], e["line"] = self.lines[(starter, pos)]
                elif e["ev"] == "rule_result" and e["rc"] != 1:
                    chained = False       # the chain ends here
                trace.append(e)
        last = [x for x in trace if x["ev"] == "intercept" and x["action"] in DENY]
        result.update(txid=tx["id"], complete=True, reached_modsecurity=True, trace=trace)
        result["http"]["status"] = e["status"]
        result["backend"]["received"] = not e["disruptive"] or e["phase"] > 2
        result["verdict"] = {"decision": "deny" if e["disruptive"] else "pass", "phase": e["phase"] or None,
                             "rule_id": None}
        if last:
            result["verdict"]["rule_id"] = next(
                (x["id"] for x in reversed(trace) if x["ev"] == "rule"), None)
        return result
