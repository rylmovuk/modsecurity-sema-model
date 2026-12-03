#!/usr/bin/env python3
"""ModSecurity v2 against v3, directly: their saved traces of the same traffic.

    compare_engines.py --policy DIR --v2 DIR --v3 DIR [--out FILE] [--show N]

--v2 and --v3 are --save-traces directories of tools/stage_a.py, from runs with
the same policy and corpus. Transactions are compared at the levels of
diff/compare.py, after a change of name that is not a difference: v2 reports a
counted variable as &TX:a, v3 as TX:a, and v2 a TX variable in lower case, v3 as
the rule writes it. Prints how many differ at each level, the
verdicts that differ, and the most frequent first differences, once for the whole
trace and once without the operator executions (Parse, Transform and Match differ
often, and these are what the spec leaves open), with values left out so that they
group; --out writes one JSON line per differing transaction.
"""

import argparse
import collections
import gzip
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for p in ("policy", "diff"):
    sys.path.insert(0, str(ROOT / p))
import compare as cmp  # noqa: E402
import normalize  # noqa: E402
import seclang  # noqa: E402


def load(d):
    out = {}
    for f in sorted(Path(d).glob("*.jsonl.gz")):
        with gzip.open(f, "rt") as fh:
            for line in fh:
                r = json.loads(line)
                if r.get("reached_modsecurity"):
                    out[r["id"]] = r["trace"]
    return out


def shape(e):
    """An event without its values, for grouping."""
    if e is None:
        return "(trace ends)"
    t = e["t"]
    if t == "value":
        return "value %s @%s" % (re.sub(r":.*", ":*", e["var"]), e["key"])
    if t == "effect":
        return "effect %s" % e["key"]
    if t == "state":
        return "state p%d" % e["phase"]
    if t == "rule":
        return "rule %s %s" % (e["key"], e["result"])
    if t == "verdict":
        return "verdict %s" % e["admitted"]
    if t == "phase":
        return "phase %d" % e["phase"]
    return "%s %s" % (t, e.get("key"))


def _var(v):
    v = v.lstrip("&")
    return v.lower() if v.lower().startswith("tx:") else v


def canonical(evs):
    return [dict(e, var=_var(e["var"])) if e["t"] == "value" else e for e in evs]


def verdict(evs):
    v = [e for e in evs if e["t"] == "verdict"][-1]
    return "admit" if v["admitted"] else "deny p%s" % v["phase"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--policy", required=True)
    ap.add_argument("--v2", required=True)
    ap.add_argument("--v3", required=True)
    ap.add_argument("--out")
    ap.add_argument("--show", type=int, default=25)
    a = ap.parse_args()
    starters = normalize.chain_starters(seclang.parse_policy_dir(a.policy))
    v2, v3 = load(a.v2), load(a.v3)
    common = sorted(set(v2) & set(v3))
    levels, verdicts, firsts = collections.Counter(), collections.Counter(), collections.Counter()
    flow_firsts = collections.Counter()
    equal = 0
    out = open(a.out, "w") if a.out else None
    for tx in common:
        n2 = canonical(normalize.from_v2_trace(v2[tx], starters))
        n3 = canonical(normalize.from_v2_trace(v3[tx], starters))
        rep = cmp.compare(n2, n3)
        if rep["equal"]:
            equal += 1
            continue
        for lv in ("L0", "L1", "L2", "L3", "L4"):
            if rep[lv] is False:
                levels[lv] += 1
        if not rep["L0"]:
            verdicts["v2 %s, v3 %s" % (verdict(n2), verdict(n3))] += 1
        fd = rep["first_divergence"]
        if fd:
            firsts["v2: %s | v3: %s" % (shape(fd["v2"]), shape(fd["ref"]))] += 1
        flow = cmp.compare([e for e in n2 if e["t"] != "value"], [e for e in n3 if e["t"] != "value"])
        ff = flow["first_divergence"]
        if ff:
            flow_firsts["v2: %s | v3: %s" % (shape(ff["v2"]), shape(ff["ref"]))] += 1
        if out:
            out.write(json.dumps({"tx": tx, "verdict_v2": verdict(n2), "verdict_v3": verdict(n3),
                                  "levels": [x for x in ("L0", "L1", "L2", "L3", "L4") if rep[x] is False],
                                  "first": fd and {"v2": fd["v2"], "v3": fd["ref"]},
                                  "first_flow": ff and {"v2": ff["v2"], "v3": ff["ref"]}}) + "\n")
    print("%d transactions in both (v2 only: %d, v3 only: %d)" % (len(common), len(set(v2) - set(v3)),
                                                                  len(set(v3) - set(v2))))
    print("equal at L0-L4: %d; differ: %d" % (equal, len(common) - equal))
    print("differ at: " + ", ".join("%s %d" % (k, levels[k]) for k in ("L0", "L1", "L2", "L3", "L4")))
    for k, n in verdicts.most_common():
        print("  %6d  %s" % (n, k))
    print("first differences (%d):" % sum(firsts.values()))
    for k, n in firsts.most_common(a.show):
        print("  %6d  %s" % (n, k[:170]))
    print("first differences without operator executions (%d):" % sum(flow_firsts.values()))
    for k, n in flow_firsts.most_common(a.show):
        print("  %6d  %s" % (n, k[:170]))


if __name__ == "__main__":
    main()
