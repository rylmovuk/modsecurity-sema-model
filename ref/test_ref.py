#!/usr/bin/env python3
"""Offline differential test of the reference implementation.

    python3 -m unittest ref/test_ref.py

diff/fixtures/v2-traces.json holds the normalized ModSecurity v2.9.15 traces
of the stage-A cases (rulesets/stage-a) and of the comparable v2 regression
cases, with the expected outcome per spec revision: "equal" (the reference
reproduces the trace at L0-L4), "divergent", or "unsupported". REV0 must
diverge exactly where recorded (spec/discrepancies.md). REV4 is compared on
the verdict and the matched rules only (Rev4). Regenerate the fixtures from
tools/stage_a.py reports after changing the harness, the ModSecurity version
or the cases.
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for p in ("ref", "policy", "diff"):
    sys.path.insert(0, str(ROOT / p))
import compare as cmp  # noqa: E402
import core  # noqa: E402
import oracle as oracle_mod  # noqa: E402
import run_ref  # noqa: E402
import seclang  # noqa: E402
from errors import Unsupported  # noqa: E402

FIXTURES = json.loads((ROOT / "diff" / "fixtures" / "v2-traces.json").read_text())


def transactions(case_dir):
    files = sorted((case_dir / "tx").glob("*.json")) if (case_dir / "tx").is_dir() else [case_dir / "tx.json"]
    return {t["id"]: t for t in (json.loads(f.read_text()) for f in files if f.exists())}


class DifferentialFixtures(unittest.TestCase):
    def check_spec(self, spec_name):
        base, _, mode = spec_name.partition("+")
        spec, guided = core.SPECS[base], mode == "oracle"
        checked = 0
        for c in FIXTURES["cases"]:
            case_dir = ROOT / c["case"]
            if not case_dir.is_dir():
                continue   # generated corpus not present
            pol = seclang.parse_policy_dir(case_dir)
            try:
                apol = core.compile_policy(pol, spec, guided)
            except Unsupported:
                apol = None
            txs = transactions(case_dir)
            for row in c["transactions"]:
                want = row["expected"].get(spec_name)
                if want is None:
                    continue
                with self.subTest(case=c["case"], tx=row["tx"], spec=spec_name):
                    if apol is None:
                        got = "unsupported"
                    else:
                        orc = oracle_mod.Oracle(row["trace"] or []) if guided else None
                        res = run_ref.run_one(txs[row["tx"]], pol, apol, spec, orc)
                        if "unsupported" in res:
                            got = "unsupported"
                        else:
                            got = "equal" if cmp.compare(row["v2"], res["events"])["equal"] else "divergent"
                    self.assertEqual(got, want)
                    checked += 1
        self.assertGreater(checked, 0)

    def test_rev0_diverges_where_recorded(self):
        self.check_spec("rev0")


class Rev4(unittest.TestCase):
    """REV4 (spec/semantics-rev4.typ): the translation of ref/specialize.py, and
    the fixtures compared on the verdict and the matched rules. Only the three
    transactions that need a feature rev4 leaves out may differ."""

    LEFT_OUT = {"15-pcre-limit--limit", "33-capture-negated--digits", "v2reg-misc_10-pcre-1"}

    def compile(self, rules):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "policy.conf").write_text("SecRuleEngine On\n" + rules)
            return core.compile_policy(seclang.parse_policy_dir(d), core.REV4)

    def test_translation(self):
        P = self.compile('SecAction "id:1,phase:1,pass,setvar:tx.pl=1"\n'
                         'SecRule TX:pl "@lt 2" "id:2,phase:1,pass,skipAfter:END"\n'
                         'SecRule ARGS "@rx a" "id:3,phase:1,pass"\n'
                         'SecMarker END\n'
                         'SecRule ARGS "@rx b" "id:4,phase:1,pass,skipAfter:E2"\n'
                         'SecRule ARGS "@rx c" "id:5,phase:1,pass"\n'
                         'SecMarker E2\n'
                         'SecRule ARGS "@ge %{tx.pl}" "id:6,phase:1,pass,setvar:tx.n=+1"\n'
                         'SecRule TX:n "@eq 1" "id:7,phase:1,deny"\n')
        ids = [c.rules[-1].src.actionset.id for c in P.phases[1]]
        self.assertEqual(ids, ["1", "4", "5", "6", "7"])             # 2 and 3 removed
        self.assertEqual(P.dropped, {"policy.conf:3", "policy.conf:4"})
        guarded = P.phases[1][2]
        self.assertTrue(guarded.rules[0].key.startswith("synthetic:guard:"))
        self.assertEqual(guarded.key, "policy.conf:7")
        self.assertEqual(P.phases[1][3].rules[0].op, ("ge", "1", False))   # macro replaced

    def test_fixtures_projected(self):
        checked, differ = 0, set()
        for c in FIXTURES["cases"]:
            case_dir = ROOT / c["case"]
            if not case_dir.is_dir():
                continue
            pol = seclang.parse_policy_dir(case_dir)
            try:
                apol = core.compile_policy(pol, core.REV4)
            except Unsupported:
                continue
            txs = transactions(case_dir)
            for row in c["transactions"]:
                res = run_ref.run_one(txs[row["tx"]], pol, apol, core.REV4)
                if "unsupported" in res:
                    continue
                checked += 1
                if not cmp.compare_projected(row["v2"], res["events"], apol.dropped)["equal"]:
                    differ.add(row["tx"])
        self.assertEqual(differ, self.LEFT_OUT)
        self.assertGreater(checked, 300)


if __name__ == "__main__":
    unittest.main()
