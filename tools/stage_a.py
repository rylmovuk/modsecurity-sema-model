#!/usr/bin/env python3
"""Differential run: ModSecurity v2 (harness) vs the reference, per spec revision.

    stage_a.py [--specs rev0,rev4] [--jobs N] [--out DIR] [--filter S] CASE_DIR...
    stage_a.py --v2-regression corpus/external/v2-regression-2.9.15 ...

A case is a policy directory (*.conf) with transactions in tx/*.json (stage-A
layout, rulesets/stage-a/<case>/) or a single tx.json (v2 regression layout).
For every transaction the normalized traces are compared at L0-L3
(diff/compare.py). Writes OUT/report.json and OUT/report.md (diff/report.py:
first divergence, context, side-by-side traces) and prints one line per
transaction and spec: "=" equal, "≠" divergent (with the first divergence),
"-" not supported by that spec revision.
"""

import argparse
import gzip
import json
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for p in ("ref", "policy", "diff", "harness-v2/client", "harness-v3/client"):
    sys.path.insert(0, str(ROOT / p))
import core  # noqa: E402
import differential  # noqa: E402
import normalize  # noqa: E402
import report  # noqa: E402
import seclang  # noqa: E402
from errors import Unsupported  # noqa: E402
import run_v2  # noqa: E402
import run_v3  # noqa: E402

HARNESSES = {"v2": run_v2.Harness, "v3": run_v3.Harness}

SHARDS = {}   # shard directory -> (policy dir, [transaction files])


def case_transactions(case):
    if case in SHARDS:
        return SHARDS[case][1]
    if (case / "tx").is_dir():
        return sorted((case / "tx").glob("*.json"))
    if (case / "tx.json").exists():
        return [case / "tx.json"]
    return []


HARNESS_OPTS = {}
ENGINE = "v2"
SUMMARY = False
SAVE_TRACES = False


def save_trace(out, case, tx, r2):
    """--save-traces: keep what an offline comparison needs (tools/offline.py)."""
    keep = {k: r2.get(k) for k in ("id", "txid", "reached_modsecurity", "verdict", "trace")}
    keep["logged_ids"] = sorted({e.get("id") for e in r2["events"]
                                 if e["ev"] in ("warning", "intercept") and e.get("id")})
    with gzip.open(out / ("%s-traces" % ENGINE) / ("%s.jsonl.gz" % case.name), "at") as f:
        f.write(json.dumps(keep) + "\n")


def run_case(case, specs, out):
    txs = [json.loads(f.read_text()) for f in case_transactions(case)]
    txs = [t for t in txs if t.get("request") and not t.get("expect", {}).get("skip_reason")]
    rec = {"case": str(case.relative_to(ROOT)) if case.is_relative_to(ROOT) else str(case),
           "results": []}
    if not txs:
        rec["skipped"] = "no runnable transactions"
        return rec
    policy_dir = SHARDS[case][0] if case in SHARDS else case
    try:
        pol, compiled = differential.load(policy_dir, specs, ENGINE)
    except (seclang.Unsupported, seclang.ConfigError) as e:
        rec["skipped"] = "parser: %s" % e
        return rec
    if all(isinstance(c, Unsupported) for c in compiled.values()):
        rec["skipped"] = "reference: %s" % next(iter(compiled.values()))
        return rec
    starters = normalize.chain_starters(pol)
    logs = out / ENGINE / case.name
    rows = []
    try:
        with HARNESSES[ENGINE](policy_dir, logs, **HARNESS_OPTS) as h:
            for tx in txs:
                r2 = h.run(tx)
                if SAVE_TRACES:
                    save_trace(out, case, tx, r2)
                row = differential.compare_results(tx, r2, pol, compiled, starters)
                divergent = any(not r.get("equal", True) and "unsupported" not in r
                                for r in row.get("specs", {}).values())
                if not SUMMARY or divergent:
                    (logs / ("%s.json" % tx["id"])).write_text(json.dumps(r2, indent=1))
                if SUMMARY and not divergent:
                    row.pop("v2", None)
                    for r in row.get("specs", {}).values():
                        r.pop("ref", None)
                    row["logged_ids"] = sorted({e.get("id") for e in r2["events"]
                                                if e["ev"] in ("warning", "intercept") and e.get("id")})
                elif SUMMARY:
                    row["logged_ids"] = sorted({e.get("id") for e in r2["events"]
                                                if e["ev"] in ("warning", "intercept") and e.get("id")})
                rows.append(row)
    except RuntimeError as e:      # the engine rejected the policy (v3's parser accepts less than v2's)
        rec["skipped"] = "engine: %s" % " ".join(str(e).splitlines()[1:])[:300]
        return rec
    if SUMMARY:
        for f in ("debug.log", "trace.jsonl", "audit.log"):
            (logs / f).unlink(missing_ok=True)
    rec["results"] = rows
    return rec


fmt_event = report.fmt_event


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cases", nargs="+")
    ap.add_argument("--specs", default=",".join(sorted(core.SPECS)),
                    help="comma-separated; NAME+oracle runs NAME with Parse/Transform/Match from v2's trace; "
                         "empty: only run the engine (with --save-traces)")
    ap.add_argument("--engine", choices=sorted(HARNESSES), default="v2")
    ap.add_argument("--debug-level", type=int, default=9, help="SecDebugLogLevel for the harness (>= 4)")
    ap.add_argument("--compact", action="store_true", help="keep results small (no debug-log lines)")
    ap.add_argument("--jobs", type=int, default=6)
    ap.add_argument("--out", default=None)
    ap.add_argument("--filter", default="")
    ap.add_argument("--v2-regression", action="store_true", help="arguments are directories of cases")
    ap.add_argument("--policy", help="one policy for all transactions given as arguments (sharded)")
    ap.add_argument("--shards", type=int, default=8, help="with --policy: number of containers")
    ap.add_argument("--summary", action="store_true",
                    help="keep full traces only for divergent transactions, delete harness logs")
    ap.add_argument("--save-traces", action="store_true",
                    help="write the engine's trace of every transaction to OUT/<engine>-traces/ (for tools/offline.py)")
    a = ap.parse_args()
    specs = [s for s in a.specs.split(",") if s]
    HARNESS_OPTS.update(debug_level=a.debug_level, compact=a.compact)
    out = Path(a.out or tempfile.mkdtemp(prefix="stage-a-"))
    out.mkdir(parents=True, exist_ok=True)
    global SUMMARY, SAVE_TRACES, ENGINE
    SUMMARY, SAVE_TRACES, ENGINE = a.summary, a.save_traces, a.engine
    if SAVE_TRACES:
        (out / ("%s-traces" % ENGINE)).mkdir(exist_ok=True)
        for f in (out / ("%s-traces" % ENGINE)).glob("*.jsonl.gz"):
            f.unlink()
    cases = []
    if a.policy:
        files = sorted(Path(f).resolve() for f in a.cases)
        for k in range(a.shards):
            d = out / ("shard-%02d" % k)
            d.mkdir(parents=True, exist_ok=True)
            SHARDS[d] = (Path(a.policy).resolve(), files[k::a.shards])
        cases = list(SHARDS)
        a.cases = []
    for c in a.cases:
        c = Path(c).resolve()
        if a.v2_regression or not list(c.glob("*.conf")):
            cases += sorted(p for p in c.iterdir() if p.is_dir())
        else:
            cases.append(c)
    cases = [c for c in cases if c in SHARDS or a.filter in c.name]

    with ThreadPoolExecutor(a.jobs) as pool:
        records = list(pool.map(lambda c: run_case(c, specs, out), cases))

    tally = {s: {"equal": 0, "divergent": 0, "unsupported": 0} for s in specs}
    for rec in records:
        if rec.get("skipped"):
            print("SKIP %-40s %s" % (Path(rec["case"]).name, rec["skipped"][:120]))
            continue
        for row in rec["results"]:
            if row.get("skipped"):
                continue
            for s in specs:
                r = row["specs"][s]
                if "unsupported" in r:
                    tally[s]["unsupported"] += 1
                    mark, detail = "-", r["unsupported"][:100]
                elif r["equal"]:
                    tally[s]["equal"] += 1
                    mark, detail = "=", ""
                else:
                    tally[s]["divergent"] += 1
                    fd = r["first_divergence"]
                    lv = "".join(report.failing_levels(r))
                    detail = "[%s] v2: %s | ref: %s" % (lv, fmt_event(fd["v2"]) if fd else "-",
                                                        fmt_event(fd["ref"]) if fd else "state")
                    mark = "≠"
                print("%s %-5s %-28s %-30s %s" % (mark, s, Path(rec["case"]).name, row["tx"], detail))
    (out / "report.json").write_text(json.dumps(records, indent=1))
    (out / "report.md").write_text(report.stage_a_markdown(records, specs))
    print("\n" + "  ".join("%s: %d equal, %d divergent, %d unsupported" % (
        s, t["equal"], t["divergent"], t["unsupported"]) for s, t in tally.items()))
    print("report: %s (.json)" % (out / "report.md"))


if __name__ == "__main__":
    main()
