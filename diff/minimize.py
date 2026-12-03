#!/usr/bin/env python3
"""Minimize a divergence between ModSecurity v2 and the reference.

    minimize.py --policy DIR --tx TX.json --spec rev0 --out DIR [--any] [--jobs N]

Starting from a policy and a transaction on which v2 and the reference (at
the given spec revision) diverge, delta debugging (ddmin, complement
variant) removes
  * policy units: a rule chain (SecRule ... chain + its chained rules) or any
    other directive, from the flattened configuration;
  * transaction units: request header lines, query parameters, and
    parameters of an urlencoded body (Content-Length is recomputed),
alternately, until neither shrinks. A candidate counts as "the same
divergence" when the failing levels (L0-L3) and the kinds of the first
divergent events are the same as for the original case (--any: any
divergence). Results are cached by content; the candidates of a ddmin round
run in parallel, one harness container each.

Writes OUT/minimal/{policy.conf, <data files>, tx/<id>.json} (a stage-A case
directory) and OUT/minimal/report.md.
"""

import argparse
import base64
import hashlib
import json
import re
import shutil
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import differential  # noqa: E402
import report  # noqa: E402
import seclang  # noqa: E402  (path set up by differential)
from model import request_bytes  # noqa: E402


# --------------------------------------------------------------- policy units

def policy_units(policy_dir):
    """Flattened configuration as units: [[logical line, ...], ...], plus data files."""
    units, cur = [], None
    for f in sorted(Path(policy_dir).glob("*.conf")):
        text = f.read_text(encoding="utf-8", errors="surrogateescape")
        for _, line in seclang._cfg_logical_lines(text):
            if not line or line.startswith("#"):
                continue
            if line.endswith("\\"):
                line += " "    # keep it from turning into a continuation
            name, rest = seclang.getword_conf(line)
            args = seclang.split_args(rest)
            chained = False
            if name.lower() in ("secrule", "secaction"):
                acts = args[2] if name.lower() == "secrule" and len(args) == 3 else (
                    args[0] if name.lower() == "secaction" and args else None)
                try:
                    chained = acts is not None and any(
                        n.lower() == "chain" for n, _ in seclang.parse_generic(acts))
                except seclang.ConfigError:
                    pass
            if cur is not None:
                cur.append(line)
                if not chained:
                    units.append(cur)
                    cur = None
                continue
            if chained:
                cur = [line]
            else:
                units.append([line])
    if cur:
        units.append(cur)
    data = [f for f in Path(policy_dir).iterdir() if f.is_file() and f.suffix != ".conf"]
    return units, data


def write_policy(units, data, d):
    d.mkdir(parents=True, exist_ok=True)
    (d / "policy.conf").write_text("\n".join(l for u in units for l in u) + "\n",
                                   encoding="utf-8", errors="surrogateescape")
    for f in data:
        shutil.copy(f, d / f.name)


# ---------------------------------------------------------- transaction units

class Request:
    """A raw request split into removable units."""

    def __init__(self, raw):
        head, sep, body = raw.partition(b"\r\n\r\n")
        lines = head.split(b"\r\n")
        self.line, self.headers = lines[0], lines[1:]
        parts = self.line.split(b" ")
        self.method = parts[0]
        self.version = parts[2] if len(parts) > 2 else b""
        target = parts[1] if len(parts) > 1 else b"/"
        self.path, q, query = target.partition(b"?")
        self.query = query.split(b"&") if q else []
        self.body = body
        ctype = next((h.split(b":", 1)[1].strip().lower() for h in self.headers
                      if h.lower().startswith(b"content-type:")), b"")
        self.form = ctype.startswith(b"application/x-www-form-urlencoded") and body != b""
        self.body_params = body.split(b"&") if self.form else []

    def units(self):
        return ([("h", i) for i in range(len(self.headers))] + [("q", i) for i in range(len(self.query))]
                + [("b", i) for i in range(len(self.body_params))])

    def build(self, keep):
        keep = set(keep)
        q = [x for i, x in enumerate(self.query) if ("q", i) in keep]
        target = self.path + (b"?" + b"&".join(q) if q else b"")
        body = b"&".join(x for i, x in enumerate(self.body_params) if ("b", i) in keep) if self.form else self.body
        headers = []
        for i, h in enumerate(self.headers):
            if ("h", i) not in keep:
                continue
            if h.lower().startswith(b"content-length:"):
                h = b"Content-Length: %d" % len(body)
            headers.append(h)
        line = b" ".join(x for x in (self.method, target, self.version) if x)
        return b"\r\n".join([line] + headers) + b"\r\n\r\n" + body


# ------------------------------------------------------------------- ddmin

def ddmin(units, test, log):
    """1-minimal subset of `units` for which test(subset) holds (it holds for units)."""
    n = 2
    while len(units) >= 2:
        size = len(units)
        chunks = [units[i * size // n:(i + 1) * size // n] for i in range(n)]
        candidates = [[u for j, c in enumerate(chunks) if j != i for u in c] for i in range(n)]
        results = test.batch(candidates)
        for c, ok in zip(candidates, results):
            if ok:
                units = c
                n = max(n - 1, 2)
                log("  %d units left" % len(units))
                break
        else:
            if n >= size:
                break
            n = min(2 * n, size)
    if len(units) == 1 and test.batch([[]])[0]:
        units = []
    return units


def signature(rep):
    fd = rep["first_divergence"]
    kind = lambda e: e["t"] if e else None  # noqa: E731
    return (tuple(report.failing_levels(rep)), kind(fd["v2"]) if fd else None, kind(fd["ref"]) if fd else None)


class Tester:
    def __init__(self, base_tx, data, spec, work, jobs, any_divergence, target):
        self.base_tx, self.data, self.spec, self.work, self.jobs = base_tx, data, spec, work, jobs
        self.any, self.target = any_divergence, target
        self.cache, self.runs = {}, 0
        self.policy, self.req = None, None   # current units of the other dimension

    def run(self, pol_units, req_keep):
        tx = dict(self.base_tx, request={"raw_b64": base64.b64encode(self.req_obj.build(req_keep)).decode()})
        conf = "\n".join(l for u in pol_units for l in u)
        key = hashlib.sha256((conf + "\0" + tx["request"]["raw_b64"]).encode("utf-8", "surrogateescape")).hexdigest()[:16]
        if key in self.cache:
            return self.cache[key]
        d = self.work / key
        write_policy(pol_units, self.data, d / "policy")
        row = differential.compare_tx(d / "policy", tx, [self.spec], d / "logs")
        self.runs += 1
        shutil.rmtree(d, ignore_errors=True)
        rep = row.get("specs", {}).get(self.spec)
        ok = False
        if not row.get("skipped") and rep and "unsupported" not in rep and not rep["equal"]:
            ok = self.any or signature(rep) == self.target
        self.cache[key] = (ok, row, tx)
        return self.cache[key]


class Dimension:
    """Adapter: ddmin over one dimension while the other stays fixed."""

    def __init__(self, tester, which):
        self.t, self.which = tester, which

    def batch(self, candidates):
        def one(c):
            if self.which == "policy":
                return self.t.run(c, self.t.req)[0]
            return self.t.run(self.t.policy, c)[0]
        with ThreadPoolExecutor(self.t.jobs) as pool:
            return list(pool.map(one, candidates))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--policy", required=True)
    ap.add_argument("--tx", required=True)
    ap.add_argument("--spec", default="rev0")
    ap.add_argument("--out", required=True)
    ap.add_argument("--any", action="store_true", help="accept any divergence, not just the same kind")
    ap.add_argument("--jobs", type=int, default=6)
    a = ap.parse_args()
    out = Path(a.out)
    work = out / "work"
    work.mkdir(parents=True, exist_ok=True)
    log = lambda m: print(m, flush=True)  # noqa: E731
    t0 = time.time()

    tx = json.loads(Path(a.tx).read_text())
    pol_units, data = policy_units(a.policy)
    req = Request(request_bytes(tx))
    tester = Tester(tx, data, a.spec, work, a.jobs, a.any, None)
    tester.req_obj = req
    tester.policy, tester.req = pol_units, req.units()

    ok, row, _ = tester.run(tester.policy, tester.req)
    rep = row.get("specs", {}).get(a.spec)
    if row.get("skipped") or not rep or "unsupported" in rep or rep["equal"]:
        log("the original case does not diverge (%s)" % (row.get("skipped") or (rep or {}).get("unsupported") or "equal"))
        sys.exit(1)
    tester.target = signature(rep)
    tester.cache.clear()
    log("divergence %s; %d policy units, %d request units" % (tester.target, len(pol_units), len(tester.req)))
    before = (len(pol_units), len(tester.req))

    while True:
        size = (len(tester.policy), len(tester.req))
        log("policy:")
        tester.policy = ddmin(tester.policy, Dimension(tester, "policy"), log)
        log("request:")
        tester.req = ddmin(tester.req, Dimension(tester, "request"), log)
        if (len(tester.policy), len(tester.req)) == size:
            break

    ok, row, final_tx = tester.run(tester.policy, tester.req)
    assert ok, "final candidate no longer diverges"
    m = out / "minimal"
    if m.exists():
        shutil.rmtree(m)
    write_policy(tester.policy, data, m)
    (m / "tx").mkdir()
    final_tx = dict(final_tx, id=tx["id"] + "--min")
    (m / "tx" / ("%s.json" % final_tx["id"])).write_text(json.dumps(final_tx, indent=1) + "\n")
    rep = row["specs"][a.spec]
    md = ["# Minimized divergence", "",
          "- original: `%s` with `%s`, spec %s" % (a.policy, a.tx, a.spec),
          "- policy units: %d -> %d; request units: %d -> %d" % (before[0], len(tester.policy), before[1], len(tester.req)),
          "- %d differential runs, %.0f s" % (tester.runs, time.time() - t0), "",
          "## Policy", "", "```apache", (m / "policy.conf").read_text().rstrip(), "```", "",
          "## Request", "", "```http", request_bytes(final_tx).decode("latin-1").rstrip(), "```", "",
          report.divergence_md(str(m), final_tx["id"], a.spec, dict(rep, v2=row["v2"]))]
    (m / "report.md").write_text("\n".join(md))
    shutil.rmtree(work, ignore_errors=True)
    log("\n" + "\n".join(md[:5]))
    log("minimal case: %s" % m)


if __name__ == "__main__":
    main()
