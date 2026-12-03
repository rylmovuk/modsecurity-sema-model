#!/usr/bin/env python3
"""Tests for the SecLang parser.

    python3 -m unittest policy/test_seclang.py

fixtures/v2-logged-rules.json holds, per policy directory, the distinct
merged rule texts ModSecurity v2.9.15 printed in its debug log
("Rule <ptr>: ...") when running harness traffic, with the phase it ran
them in. The parser must reproduce each one (truncated texts as prefixes).
Policies that come from generated or downloaded files are skipped when those
files are absent (see tools/build-corpus.sh, tools/make_crs_policy.py).
Regenerate the fixtures with policy/check_against_v2.py runs after changing
the harness or the ModSecurity version.
"""

import json
import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "policy"))
import seclang  # noqa: E402

FIXTURES = json.loads((ROOT / "policy" / "fixtures" / "v2-logged-rules.json").read_text())


class ReproducesV2RuleTexts(unittest.TestCase):
    def test_policies(self):
        checked = 0
        for rel, logged in FIXTURES["policies"].items():
            d = ROOT / rel
            if not d.is_dir():
                continue
            with self.subTest(policy=rel):
                try:
                    pol = seclang.parse_policy_dir(d)
                except seclang.Unsupported as e:
                    self.skipTest("unsupported: %s" % e)
                texts = {}
                for p in range(1, 6):
                    for r in pol.rules(p):
                        texts.setdefault(r.unparsed(), set()).add(p)
                for e in logged:
                    if e["truncated"]:
                        hits = [ps for t, ps in texts.items() if t.startswith(e["text"])]
                    else:
                        hits = [texts[e["text"]]] if e["text"] in texts else []
                    self.assertTrue(hits, "not produced by the parser: %s" % e["text"][:300])
                    if e["phase"] is not None:
                        self.assertIn(e["phase"], set().union(*hits), e["text"][:200])
                    checked += 1
        self.assertGreater(checked, 0)


class Quirks(unittest.TestCase):
    """v2 behaviours confirmed by the harness, as small examples."""

    def parse(self, text):
        p = seclang.Parser()
        path = "/tmp/inline.conf"
        for line_no, line in seclang._cfg_logical_lines(text):
            if line and not line.startswith("#"):
                name, rest = seclang.getword_conf(line)
                p.directive(path, line_no, name, seclang.split_args(rest))
        return p.policy

    def test_default_actionset_order(self):
        pol = self.parse('SecRule ARGS "@rx a" "id:1,phase:1,pass,log,setvar:tx.p=+1"')
        self.assertEqual(pol.rules(1)[0].unparsed(),
                         'SecRule "ARGS" "@rx a" "phase:1,auditlog,id:1,pass,log,setvar:tx.p=+1"')

    def test_skipafter_evicts_pass_from_table(self):
        # skipAfter is in the disruptive cardinality group
        pol = self.parse('SecRule ARGS "@rx a" "id:1,phase:1,pass,nolog,skipAfter:END"\nSecMarker END')
        r = pol.rules(1)[0]
        self.assertNotIn("pass", [a.name for a in r.actionset.actions])
        self.assertEqual(r.actionset.intercept_action, seclang.ACTION_NONE)
        self.assertEqual(r.actionset.skip_after, "END")

    def test_secdefaultaction_not_merged_with_builtin(self):
        pol = self.parse('SecDefaultAction "phase:2,deny,status:403"\nSecRule ARGS:test "value" "id:1"')
        self.assertEqual(pol.rules(2)[0].unparsed(),
                         'SecRule "ARGS:test" "@rx value" "phase:2,deny,status:403,id:1"')

    def test_last_secdefaultaction_wins_for_all_phases(self):
        pol = self.parse('SecDefaultAction "phase:1,log,auditlog,deny"\n'
                         'SecDefaultAction "phase:2,log,auditlog,pass"\n'
                         'SecRule ARGS "@rx a" "id:1,phase:1,block"')
        self.assertEqual(pol.rules(1)[0].actionset.intercept_action, seclang.ACTION_NONE)

    def test_block_takes_default_disruptive_action(self):
        pol = self.parse('SecDefaultAction "phase:2,log,auditlog,deny,status:403"\n'
                         'SecRule ARGS "@rx a" "id:1,block"')
        self.assertEqual(pol.rules(2)[0].actionset.intercept_action, seclang.ACTION_DENY)

    def test_chained_rule_inherits_default_transformations(self):
        pol = self.parse('SecDefaultAction "phase:2,pass,t:lowercase"\n'
                         'SecRule ARGS "@rx a" "id:1,chain"\nSecRule ARGS "@rx b"')
        self.assertEqual(pol.rules(2)[1].transformations(), ["lowercase"])

    def test_secaction_is_unconditional_rule_on_remote_addr(self):
        pol = self.parse('SecAction "id:1,phase:1,pass,nolog"')
        r = pol.rules(1)[0]
        self.assertEqual((r.targets[0].name, r.op_name), ("REMOTE_ADDR", "unconditionalMatch"))

    def test_apache_backslash_unescaping(self):
        # ap_getword_conf: \\ -> \ and \" -> " inside double quotes
        pol = self.parse('SecRule ARGS "@rx a\\\\b\\"c" "id:1,phase:1,pass"')
        self.assertEqual(pol.rules(1)[0].op_param, 'a\\b"c')

    def test_continuation_inside_quotes(self):
        pol = self.parse('SecRule ARGS "@rx a" \\\n    "id:1,\\\n    phase:1,\\\n    pass"')
        self.assertEqual(pol.rules(1)[0].unparsed(), 'SecRule "ARGS" "@rx a" "phase:1,log,auditlog,id:1,pass"')

    def test_remove_by_id_removes_whole_chain(self):
        pol = self.parse('SecRule ARGS "@rx a" "id:1,phase:1,chain"\nSecRule ARGS "@rx b"\n'
                         'SecRule ARGS "@rx c" "id:2,phase:1"\nSecRuleRemoveById 1')
        self.assertEqual([r.op_param for r in pol.rules(1)], ["c"])


if __name__ == "__main__":
    unittest.main()
