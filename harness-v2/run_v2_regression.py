#!/usr/bin/env python3
"""Run converted ModSecurity v2 regression cases and check their expectations.

    run_v2_regression.py [--jobs N] [--out DIR] [--filter SUBSTR] CASES_DIR

CASES_DIR is corpus/external/v2-regression-2.9.15 (see tools/build-corpus.sh).
Each case runs in its own container (its policy differs). Checked:
  * match_response: status, content
  * match_log: debug (only lines at or below the test's SecDebugLogLevel),
    error (httpd stderr)
Audit-log expectations and Perl code expectations are reported as "skipped".
This validates the harness and the converter against ModSecurity's own
expected behaviour; failures need triage before they mean anything.
"""

import argparse
import base64
import json
import re
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "client"))
import debuglog  # noqa: E402
from run_v2 import Harness  # noqa: E402


STARTUP_DONE = re.compile(r"AH00094: Command line")


def check(tx, res, stderr):
    exp = tx["expect"]
    if exp.get("skip_reason"):
        return [("skipped", {"reason": exp["skip_reason"]})]
    # Only error-log lines written after httpd started (the original runner
    # starts matching from the end of the file once httpd is up).
    lines = stderr.splitlines()
    for i, l in enumerate(lines):
        if STARTUP_DONE.search(l):
            stderr = "\n".join(lines[i + 1:])
            break
    level = exp.get("debug_level") or 9
    # The original runner matches against the raw log lines, prefix included.
    debug_text = "\n".join(l for l in res["debug_log"]
                           if (debuglog.parse_line(l) or (99,))[0] <= level)
    body = base64.b64decode(res["http"]["body_b64"]).decode("latin-1")
    status = res["http"]["status"]
    # LWP reports a dropped connection as a synthetic 500 response.
    status = 500 if status is None else status
    redirected = (300 <= status < 400 and exp.get("client_follows_redirects")
                  and any(k.lower() == "location" for k, _ in res["http"]["headers"]))
    sources = {"status": str(status), "content": body,
               "debug": debug_text, "error": stderr}
    results = []
    for kind in ("match_response", "match_log"):
        for e in exp.get(kind, []):
            if e["what"] not in sources:
                results.append(("skipped", e))
                continue
            if redirected and e["what"] in ("status", "content"):
                results.append(("skipped", dict(e, reason="LWP follows redirects")))
                continue
            try:
                found = re.search(e["regex"], sources[e["what"]], re.M) is not None
            except re.error as err:
                results.append(("bad-regex", dict(e, error=str(err))))
                continue
            ok = found != e["negated"]
            results.append(("ok" if ok else "fail", e))
    for u in exp.get("unsupported", []):
        results.append(("skipped", u))
    return results


def run_case(case, out):
    tx = json.loads((case / "tx.json").read_text())
    if tx.get("request") is None:
        return case.name, "no-request", []
    logs = out / case.name / "_logs"
    try:
        with Harness(case, logs) as h:
            res = h.run(tx)
    except Exception as err:  # httpd refused the config, timeout, ...
        stderr = (logs / "httpd-stderr.txt").read_text() if (logs / "httpd-stderr.txt").exists() else ""
        return case.name, "harness-error", [("error", {"msg": str(err)[-600:], "stderr": stderr[-600:]})]
    stderr = (logs / "httpd-stderr.txt").read_text()
    (out / case.name / "result.json").write_text(json.dumps(res, indent=1))
    results = check(tx, res, stderr)
    if results and all(r[0] == "skipped" for r in results):
        status = "skipped"
    else:
        status = "fail" if any(r[0] in ("fail", "bad-regex") for r in results) else "pass"
    return case.name, status, results


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cases")
    ap.add_argument("--jobs", type=int, default=6)
    ap.add_argument("--out", default=None)
    ap.add_argument("--filter", default="")
    args = ap.parse_args()
    out = Path(args.out or tempfile.mkdtemp(prefix="v2reg-"))
    out.mkdir(parents=True, exist_ok=True)
    cases = sorted(p for p in Path(args.cases).iterdir() if p.is_dir() and args.filter in p.name)

    summary = {}
    with ThreadPoolExecutor(args.jobs) as pool:
        for name, status, results in pool.map(lambda c: run_case(c, out), cases):
            summary[name] = {"status": status, "checks": [[s, e] for s, e in results]}
            fails = [e for s, e in results if s in ("fail", "bad-regex", "error")]
            line = "%-14s %s" % (status, name)
            if fails:
                line += "   " + "; ".join(
                    ("%s%s /%s/" % ("!" if f.get("negated") else "", f.get("what"), f.get("regex", "")[:70])
                     if "regex" in f else f.get("msg", "")[:200].replace("\n", " ")) for f in fails[:2])
            print(line, flush=True)
    (out / "summary.json").write_text(json.dumps(summary, indent=1))
    counts = {}
    for v in summary.values():
        counts[v["status"]] = counts.get(v["status"], 0) + 1
    skipped = sum(1 for v in summary.values() for s, _ in v["checks"] if s == "skipped")
    print("\n%s; %d individual checks skipped; results in %s" % (counts, skipped, out))


if __name__ == "__main__":
    main()
