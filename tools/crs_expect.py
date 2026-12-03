#!/usr/bin/env python3
"""Check a stage-B run against the CRS tests' own expectations (go-ftw).

    crs_expect.py REPORT.json CORPUS_DIR

For every transaction of the run (tools/stage_a.py --summary), the rule ids
ModSecurity v2 logged are compared with the test's expect_ids (all must be
logged) and no_expect_ids (none may be logged). This validates the harness
and the CRS test profile, independently of the reference implementation;
status codes and log regexes are not checked.
"""

import json
import sys
from collections import Counter
from pathlib import Path


def main():
    report, corpus = Path(sys.argv[1]), Path(sys.argv[2])
    expect = {}
    for f in corpus.glob("*/*.json"):
        tx = json.loads(f.read_text())
        expect[tx["id"]] = tx.get("expect", {})
    ok = bad = unreached = 0
    fails = Counter()
    examples = {}
    for rec in json.loads(report.read_text()):
        for row in rec.get("results", []):
            e = expect.get(row["tx"])
            if e is None:
                continue
            if not row.get("v2_reached"):
                unreached += 1
                continue
            logged = set(row.get("logged_ids", []))
            log = e.get("log", {})
            missing = {str(i) for i in log.get("expect_ids", []) or []} - logged
            extra = {str(i) for i in log.get("no_expect_ids", []) or []} & logged
            if missing or extra:
                bad += 1
                rule = row["tx"].split("-")[1]
                fails[rule] += 1
                examples.setdefault(rule, (row["tx"], sorted(missing), sorted(extra)))
            else:
                ok += 1
    total = ok + bad
    print("go-ftw expectations: %d/%d transactions as expected (%.1f%%); %d did not reach ModSecurity"
          % (ok, total, 100.0 * ok / max(total, 1), unreached))
    for rule, n in fails.most_common(25):
        tx, missing, extra = examples[rule]
        print("  rule %s: %d failing (e.g. %s missing=%s unexpected=%s)" % (rule, n, tx, missing, extra))


if __name__ == "__main__":
    main()
