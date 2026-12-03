#!/usr/bin/env python3
"""Milestone-1 self-test of the v2 harness.

Runs the smoke/probe policies against their transactions and checks:
  * the L0 verdict (decision, phase, rule id) and whether the backend was reached,
  * that every trace is complete (logging phase reached),
  * that the debug-log parser recognized every line (no "other" events).

    python3 harness-v2/selftest.py [--out DIR]
"""

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUN = ROOT / "harness-v2" / "client" / "run_v2.py"

# policy dir -> {transaction id: (decision, phase, rule id, backend reached)}
EXPECTED = {
    "rulesets/micro/smoke": {
        "smoke-benign": ("pass", None, None, True),
        "smoke-attack-2nd-of-3": ("deny", 2, "1001", False),
        "smoke-attack-uppercase": ("deny", 2, "1001", False),
        "smoke-attack-post-body": ("deny", 2, "1001", False),
        "smoke-resp-benign": ("pass", None, None, True),
        "smoke-resp-sql-leak": ("pass", None, None, True),
    },
    "rulesets/micro/smoke-response": {
        "smoke-resp-benign": ("pass", None, None, True),
        "smoke-resp-sql-leak": ("deny", 4, "2001", True),
    },
    "rulesets/micro/probe-messages": {
        "probe-none": ("pass", None, None, True),
        "probe-skip": ("pass", None, None, True),
        "probe-ap": ("allow:phase", 1, "3004", True),
        "probe-ar": ("allow:request", 1, "3005", True),
        "probe-a": ("allow", 1, "3006", True),
    },
}


def find_tx(tx_id):
    hits = list((ROOT / "corpus").glob("*/%s.json" % tx_id))
    assert len(hits) == 1, (tx_id, hits)
    return hits[0]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=None, help="keep results here (default: temp dir)")
    args = ap.parse_args()
    base = Path(args.out) if args.out else Path(tempfile.mkdtemp(prefix="selftest-v2-"))

    failures = []
    for policy, cases in EXPECTED.items():
        out = base / Path(policy).name
        subprocess.run([sys.executable, str(RUN), "--policy", str(ROOT / policy), "--out", str(out)]
                       + [str(find_tx(t)) for t in cases], check=True, stdout=subprocess.DEVNULL)
        for tx_id, (dec, phase, rule, backend) in cases.items():
            r = json.loads((out / ("%s.json" % tx_id)).read_text())
            v = r["verdict"]
            got = (v["decision"], v["phase"], v["rule_id"], r["backend"]["received"])
            unknown = [e["msg"] for e in r["events"] if e["ev"] == "other"]
            problems = []
            if got != (dec, phase, rule, backend):
                problems.append("expected %s, got %s" % ((dec, phase, rule, backend), got))
            if not r["complete"]:
                problems.append("incomplete trace")
            if unknown:
                problems.append("unrecognized debug-log lines: %s" % unknown[:3])
            status = "ok  " if not problems else "FAIL"
            print("%s %-32s %-22s %s" % (status, Path(policy).name, tx_id, "; ".join(problems)))
            if problems:
                failures.append((policy, tx_id))

    print("\n%d failure(s); results in %s" % (len(failures), base))
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
