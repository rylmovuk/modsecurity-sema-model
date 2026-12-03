#!/usr/bin/env python3
"""Offline tests of the minimizer's building blocks.

    python3 -m unittest diff/test_minimize.py
"""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import minimize  # noqa: E402


class Units(unittest.TestCase):
    def test_policy_units_group_chains(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "a.conf").write_text(
                "# comment\nSecRuleEngine On\n"
                'SecRule ARGS "@rx a" \\\n    "id:1,phase:1,chain"\n'
                '    SecRule ARGS "@rx b" "chain"\n    SecRule ARGS "@rx c"\n'
                'SecAction "id:2,phase:1,pass"\nSecMarker END\n')
            Path(d, "x.data").write_text("data")
            units, data = minimize.policy_units(d)
        self.assertEqual([len(u) for u in units], [1, 3, 1, 1])
        self.assertEqual(units[1][0], 'SecRule ARGS "@rx a"     "id:1,phase:1,chain"')
        self.assertEqual([f.name for f in data], ["x.data"])

    def test_request_rebuild(self):
        raw = (b"POST /p?a=1&b=2 HTTP/1.1\r\nHost: h\r\nX: y\r\n"
               b"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\n\r\nc=3&d=4")
        r = minimize.Request(raw)
        self.assertEqual(len(r.units()), 4 + 2 + 2)
        keep = [("h", 0), ("h", 2), ("h", 3), ("q", 1), ("b", 0)]
        self.assertEqual(r.build(keep), b"POST /p?b=2 HTTP/1.1\r\nHost: h\r\n"
                         b"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 3\r\n\r\nc=3")
        self.assertEqual(r.build([("h", 0)]).split(b"\r\n")[0], b"POST /p HTTP/1.1")


class DDMin(unittest.TestCase):
    class Pred:
        def __init__(self, needed):
            self.needed, self.calls = set(needed), 0

        def batch(self, cands):
            self.calls += len(cands)
            return [self.needed <= set(c) for c in cands]

    def test_finds_needed_subset(self):
        p = self.Pred({3, 17, 40})
        self.assertEqual(sorted(minimize.ddmin(list(range(64)), p, lambda m: None)), [3, 17, 40])

    def test_empty_if_nothing_needed(self):
        p = self.Pred(set())
        self.assertEqual(minimize.ddmin(list(range(5)), p, lambda m: None), [])


if __name__ == "__main__":
    unittest.main()
