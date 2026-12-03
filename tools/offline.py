#!/usr/bin/env python3
"""Offline differential run: the reference against saved ModSecurity v2 traces.

    offline.py --policy DIR --traces DIR CORPUS_DIR... [--specs rev4] [--jobs N]
    offline.py --fixtures [--specs rev4] [--update-fixtures]

--traces is a directory of *.jsonl.gz written by `tools/stage_a.py
--save-traces` (one v2 result per line: id, txid, reached_modsecurity,
trace); the transactions themselves are looked up by id in the corpus
directories. --fixtures uses diff/fixtures/v2-traces.json (stage A and the
v2 suite, one policy per case). No container is started, so the reference
can be iterated on in seconds.

Prints a tally per spec, the unsupported reasons (most frequent first) and,
for divergent transactions, the first divergence; --out writes the rows as
JSON lines. --update-fixtures (with --fixtures) records the outcomes as the
expected ones checked by ref/test_ref.py; it refuses if a revision other
than rev0 diverges or crashes.
"""

import argparse
import collections
import gzip
import json
import re
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for p in ("ref", "policy", "diff"):
    sys.path.insert(0, str(ROOT / p))
import compare as cmp  # noqa: E402
import differential  # noqa: E402
import normalize  # noqa: E402
import oracle as oracle_mod  # noqa: E402
import report  # noqa: E402
import run_ref  # noqa: E402

_W = {}   # per worker: policy dir -> (pol, compiled, starters)


def _policy(policy_dir, specs):
    if policy_dir not in _W:
        pol, compiled = differential.load(policy_dir, specs, ENGINE)
        _W[policy_dir] = (pol, compiled, normalize.chain_starters(pol))
    return _W[policy_dir]


ENGINE = "v2"


def compare_one(policy_dir, specs, tx, v2_trace, v2_norm=None, txid=None):
    """-> {"tx", "specs": {name: "equal" | ("divergent", first divergence) | ("unsupported", why)}}"""
    pol, compiled, starters = _policy(policy_dir, specs)
    n2 = v2_norm if v2_norm is not None else normalize.from_v2_trace(v2_trace, starters)
    out = {}
    for name, c in compiled.items():
        if isinstance(c, Exception):
            out[name] = ["unsupported", str(c)]
            continue
        spec, guided = differential.spec_of(name)
        orc = oracle_mod.Oracle(v2_trace or []) if guided else None
        try:
            rr = run_ref.run_one(tx, pol, c, spec, orc, env={"UNIQUE_ID": txid} if txid else None)
        except Exception as e:   # a crash of the reference is a finding too
            out[name] = ["crash", "%s: %s" % (type(e).__name__, e)]
            continue
        if "unsupported" in rr:
            out[name] = ["unsupported", rr["unsupported"]]
            continue
        rep = cmp.compare(n2, rr["events"])
        proj = cmp.compare_projected(n2, rr["events"], c.dropped) if c.dropped is not None else None
        if rep["equal"]:
            out[name] = ["equal"]
        elif proj is not None:
            # a translated policy (rev4): only the verdict and the matched rules are compared
            out[name] = ["equal-projected"] if proj["equal"] else ["divergent", "[%s] v2: %s %s | ref: %s %s" % (
                "".join(k for k in ("L0", "M") if not proj[k]), proj["verdict_v2"],
                proj["first"]["v2"] if proj["first"] else "", proj["verdict_ref"],
                proj["first"]["ref"] if proj["first"] else "")]
        else:
            fd = rep["first_divergence"]
            out[name] = ["divergent", "[%s] v2: %s | ref: %s" % (
                "".join(report.failing_levels(rep)), report.fmt_event(fd["v2"]) if fd else "-",
                report.fmt_event(fd["ref"]) if fd else "state")]
    return {"tx": tx["id"], "specs": out}


def _job(args):
    return compare_one(*args)


def trace_jobs(a, specs):
    index = {}
    for d in a.corpus:
        for f in Path(d).rglob("*.json"):
            index[f.stem] = f
    policy = str(Path(a.policy).resolve())
    for f in sorted(Path(a.traces).glob("*.jsonl.gz")):
        with gzip.open(f, "rt") as fh:
            for line in fh:
                r = json.loads(line)
                if not r.get("reached_modsecurity") or a.filter not in r["id"]:
                    continue
                tx = json.loads(index[r["id"]].read_text())
                yield (policy, specs, tx, r["trace"], None, r.get("txid"))


FIXTURES = ROOT / "diff" / "fixtures" / "v2-traces.json"   # with --engine v3: v3-traces.json


def fixture_jobs(a, specs):
    import test_ref
    fx = json.loads(FIXTURES.read_text())
    for c in fx["cases"]:
        case_dir = ROOT / c["case"]
        if not case_dir.is_dir() or a.filter not in c["case"]:
            continue
        txs = test_ref.transactions(case_dir)
        for row in c["transactions"]:
            yield (str(case_dir), specs, txs[row["tx"]], row["trace"], row["v2"], None)


def update_fixtures(rows, specs):
    bad = [(r["tx"], s) for r in rows for s, res in r["specs"].items()
           if s != "rev0" and res[0] in ("divergent", "crash")]
    if bad:
        sys.exit("not updating the fixtures: %d divergent/crashing results, e.g. %s" % (len(bad), bad[:3]))
    got = {r["tx"]: r["specs"] for r in rows}
    fx = json.loads(FIXTURES.read_text())
    n = 0
    for c in fx["cases"]:
        for row in c["transactions"]:
            for s in specs:
                if s == "rev0" and s not in row["expected"]:
                    continue   # rev0 is recorded for stage A only
                if row["tx"] in got and s in got[row["tx"]]:
                    row["expected"][s] = got[row["tx"]][s][0]
                    n += 1
    FIXTURES.write_text(json.dumps(fx, separators=(",", ":")))
    print("%s: %d expectations recorded" % (FIXTURES.relative_to(ROOT), n))


def reason_key(why):
    """Group unsupported reasons: drop the rule location."""
    return re.sub(r"^[\w.\-]+:\d+: ", "", why)


def add_fixture_case(case_dir, traces_dir, specs):
    """Record a new case (rulesets/...) in the fixtures, from v2 traces saved
    by stage_a.py --save-traces; refuses divergent or crashing results."""
    import test_ref
    case_dir = Path(case_dir).resolve()
    rel = str(case_dir.relative_to(ROOT))
    fx = json.loads(FIXTURES.read_text()) if FIXTURES.exists() else {"cases": []}
    if any(c["case"] == rel for c in fx["cases"]):
        sys.exit("%s is already in the fixtures" % rel)
    txs = test_ref.transactions(case_dir)
    rows = []
    with gzip.open(Path(traces_dir) / ("%s.jsonl.gz" % case_dir.name), "rt") as fh:
        for line in fh:
            r = json.loads(line)
            pol, _, starters = _policy(str(case_dir), specs)
            v2 = normalize.from_v2_trace(r["trace"], starters)
            res = compare_one(str(case_dir), specs, txs[r["id"]], r["trace"], v2)["specs"]
            # rev0 is recorded because it diverges
            bad = {s: x for s, x in res.items() if s != "rev0" and x[0] in ("divergent", "crash")}
            if bad:
                sys.exit("not recording %s: %s" % (r["id"], bad))
            rows.append({"tx": r["id"], "v2": v2, "trace": r["trace"],
                         "expected": {s: x[0] for s, x in res.items()}})
    fx["cases"].append({"case": rel, "transactions": sorted(rows, key=lambda x: x["tx"])})
    FIXTURES.write_text(json.dumps(fx, separators=(",", ":")))
    print("recorded %s: %d transactions" % (rel, len(rows)))


def refresh_fixtures(traces_dirs, specs):
    """Replace the v2 traces of all fixture cases with newly saved ones (after
    a change of the harness); reports the transactions whose trace changed."""
    import test_ref
    fx = json.loads(FIXTURES.read_text())
    saved = {}
    for d in traces_dirs.split(","):
        for f in Path(d).glob("*.jsonl.gz"):
            with gzip.open(f, "rt") as fh:
                for line in fh:
                    r = json.loads(line)
                    saved[r["id"]] = r
    changed = missing = 0
    for c in fx["cases"]:
        case_dir = ROOT / c["case"]
        if not case_dir.is_dir():
            continue
        txs = test_ref.transactions(case_dir)
        for row in c["transactions"]:
            r = saved.get(row["tx"])
            if r is None or not r.get("reached_modsecurity") or r.get("trace") is None:
                missing += 1
                continue
            _, _, starters = _policy(str(case_dir), specs)
            v2 = normalize.from_v2_trace(r["trace"], starters)
            if v2 != row["v2"]:
                changed += 1
                print("changed: %s" % row["tx"])
            res = compare_one(str(case_dir), specs, txs[row["tx"]], r["trace"], v2)["specs"]
            bad = {s: x for s, x in res.items() if s != "rev0" and x[0] in ("divergent", "crash")}
            if bad:
                sys.exit("not refreshing, %s: %s" % (row["tx"], bad))
            row["v2"], row["trace"] = v2, r["trace"]
            for s, x in res.items():
                if s != "rev0" or s in row["expected"]:
                    row["expected"][s] = x[0]
    FIXTURES.write_text(json.dumps(fx, separators=(",", ":")))
    print("fixtures refreshed: %d transactions changed, %d without a new trace" % (changed, missing))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("corpus", nargs="*")
    ap.add_argument("--policy")
    ap.add_argument("--traces")
    ap.add_argument("--fixtures", action="store_true")
    ap.add_argument("--specs", default="rev4")
    ap.add_argument("--engine", default="v2", help="the engine that wrote the traces")
    ap.add_argument("--jobs", type=int, default=8)
    ap.add_argument("--filter", default="")
    ap.add_argument("--show", type=int, default=40, help="divergences to print")
    ap.add_argument("--out")
    ap.add_argument("--update-fixtures", action="store_true")
    ap.add_argument("--add-fixture", metavar="CASE_DIR", help="record a new case, with --traces")
    ap.add_argument("--refresh-fixtures", metavar="TRACES_DIRS", help="comma-separated --save-traces directories")
    ap.add_argument("--strict", action="store_true",
                    help="exit 1 if a revision other than rev0 diverges or crashes")
    a = ap.parse_args()
    specs = a.specs.split(",")
    global ENGINE
    ENGINE = a.engine
    global FIXTURES
    FIXTURES = FIXTURES.with_name("%s-traces.json" % ENGINE)
    if a.add_fixture:
        return add_fixture_case(a.add_fixture, a.traces, specs)
    if a.refresh_fixtures:
        return refresh_fixtures(a.refresh_fixtures, specs)
    jobs = fixture_jobs(a, specs) if a.fixtures else trace_jobs(a, specs)
    tally = {s: collections.Counter() for s in specs}
    reasons = {s: collections.Counter() for s in specs}
    shown = 0
    out = open(a.out, "w") if a.out else None
    rows = []
    with ProcessPoolExecutor(a.jobs) as pool:
        for row in pool.map(_job, jobs, chunksize=4):
            if a.update_fixtures:
                rows.append(row)
            if out:
                out.write(json.dumps(row) + "\n")
            for s, res in row["specs"].items():
                tally[s][res[0]] += 1
                if res[0] in ("unsupported", "crash"):
                    reasons[s][res[0] + ": " + reason_key(res[1])] += 1
                elif res[0] == "divergent" and shown < a.show:
                    shown += 1
                    print("≠ %-6s %-32s %s" % (s, row["tx"], res[1][:220]))
    for s in specs:
        print("\n%s: %s" % (s, ", ".join("%d %s" % (n, k) for k, n in sorted(tally[s].items()))))
        for why, n in reasons[s].most_common(25):
            print("  %5d  %s" % (n, why[:150]))
    if a.update_fixtures:
        update_fixtures(rows, specs)
    if a.strict and any(t[k] for s, t in tally.items() if s != "rev0" for k in ("divergent", "crash")):
        sys.exit(1)


if __name__ == "__main__":
    main()
