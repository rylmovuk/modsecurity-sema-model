#!/usr/bin/env python3
"""Check the SecLang parser against ModSecurity v2's own view of the rules.

    check_against_v2.py POLICY_DIR RESULT.json [RESULT.json ...]
    check_against_v2.py --cases CASES_DIR RESULTS_DIR     (v2 regression layout)

For every rule v2 evaluated, the debug log contains the merged rule as v2
prints it ("Rule <ptr>: SecRule ..."). The parser renders each parsed rule the
same way (Rule.unparsed); every logged text must be produced by a parsed rule.
The parsed phase of each invoked rule is checked against the phase the debug
log ran it in. v2 truncates long debug-log records (see debuglog.TRUNCATED);
those are compared as prefixes.
"""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "harness-v2" / "client"))
import debuglog  # noqa: E402
import seclang  # noqa: E402

def logged_rules(result):
    """[(phase, file, line, text)] for each rule text in a result's debug log."""
    out = []
    order, txs = debuglog.split_transactions(result["debug_log"])
    for t in order:
        phase, last = None, None
        for lvl, msg in txs[t]:
            e = debuglog.events([(lvl, msg)])
            e = e[0] if e else {}
            if e.get("ev") == "phase_start":
                phase = e["phase"]
            elif e.get("ev") == "rule":
                last = e
            elif e.get("ev") == "rule_text":
                truncated = debuglog.is_truncated(msg)
                text = msg.rstrip(debuglog.TRUNCATED).split(": ", 1)[1]
                f = last["file"] if last and last["ptr"] == e["ptr"] else None
                ln = last["line"] if last and last["ptr"] == e["ptr"] else None
                out.append((phase, f, ln, text, truncated))
    return out


def check(policy_dir, results):
    try:
        policy = seclang.parse_policy_dir(policy_dir)
    except (seclang.ConfigError, seclang.Unsupported) as e:
        return {"parse_error": "%s: %s" % (type(e).__name__, e)}
    texts = {}
    for p in range(1, 6):
        for r in policy.rules(p):
            texts.setdefault(r.unparsed(), set()).add(p)
    seen = ok = 0
    problems = []
    for res in results:
        for phase, f, ln, text, truncated in logged_rules(res):
            seen += 1
            if truncated:
                cands = {t: ps for t, ps in texts.items() if t.startswith(text)}
            else:
                cands = {text: texts[text]} if text in texts else {}
            if not cands:
                near = [r.unparsed() for p in range(1, 6) for r in policy.rules(p)
                        if f and ln and r.line == ln]
                problems.append({"logged": text, "file": f, "line": ln, "parsed_at_line": near})
            elif phase is not None and phase <= 5 and not any(phase in ps for ps in cands.values()):
                problems.append({"logged": text, "phase": phase, "parsed_phases": sorted(
                    set().union(*cands.values()))})
            else:
                ok += 1
    return {"seen": seen, "ok": ok, "problems": problems}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", action="store_true")
    ap.add_argument("args", nargs="+")
    a = ap.parse_args()
    reports = {}
    if a.cases:
        cases_dir, results_dir = Path(a.args[0]), Path(a.args[1])
        for case in sorted(p for p in cases_dir.iterdir() if p.is_dir()):
            rf = results_dir / case.name / "result.json"
            if rf.exists():
                reports[case.name] = check(case, [json.loads(rf.read_text())])
    else:
        reports[a.args[0]] = check(a.args[0], [json.loads(Path(f).read_text()) for f in a.args[1:]])

    seen = sum(r.get("seen", 0) for r in reports.values())
    ok = sum(r.get("ok", 0) for r in reports.values())
    for name, r in reports.items():
        if r.get("parse_error"):
            print("PARSE  %-45s %s" % (name, r["parse_error"][:160]))
        for p in r.get("problems", []):
            print("DIFF   %-45s %s" % (name, json.dumps(p)[:400]))
    perr = sum(1 for r in reports.values() if r.get("parse_error"))
    print("\n%d policies (%d not parsed); %d logged rule texts, %d reproduced exactly"
          % (len(reports), perr, seen, ok))


if __name__ == "__main__":
    main()
