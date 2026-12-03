"""Trace-guided auxiliary functions: Parse, Transform and Match from v2's trace.

In oracle mode the reference does not compute Parse(o, t, s, i),
Transform(v, F) or Match(v, phi, ...) itself. For every rule ModSecurity v2
evaluated, its structured trace (harness-v2/patches/0001-structured-trace.patch)
records the values the rule saw (name, transformed value), whether each one
matched, and the TX writes the operator made (captures, PCRE-limit flag).
The reference replays those and computes everything else: control flow
(Algorithm 1), Apply (setvar with macros, ctl) and the verdict. Remaining divergences are therefore in the core semantics or in
Apply, not in the auxiliary functions.

If the reference evaluates a rule that v2 did not evaluate, there is no
oracle entry: OracleMiss is raised and reported as a divergence at that rule.
Two facts outside the rules also come from the trace: an engine rejection of
a body, and the last phase v2 ran when httpd ended
the transaction early on its own (e.g. "OPTIONS *", answered by httpd after
phase 1); the reference then ends the transaction there too.
"""

from errors import OperatorError
from functions import OpResult


class OracleMiss(Exception):
    def __init__(self, key):
        super().__init__("v2 did not evaluate rule %s" % key)
        self.key = key


def _bytes(s):
    return s.encode("latin-1")


def _name(full):
    """v2's var->name from the reported full name ("&ARGS:x" -> "ARGS"), for
    traces without the "name" field. Not exact for XML targets."""
    if full.startswith("&"):
        return full[1:].split(":", 1)[0]
    return full


class Oracle:
    def __init__(self, trace):
        self.entries = {}   # rule key -> [(name, full, value bytes, matched, captures, side effects)]
        self.rejected = None  # phase in which the engine rejected the transaction (body)
        # Last phase v2 started. httpd may end a transaction without running
        # the later phases (e.g. it answers "OPTIONS *" itself after phase 1).
        self.last_phase = 0
        key, pending, phase = None, [], None
        intercepted = False
        for e in trace:
            ev = e["ev"]
            if ev == "intercept" and e["action"] in ("deny", "drop", "redirect", "proxy"):
                intercepted = True
            if ev == "reject" and self.rejected is None and not intercepted:
                self.rejected = 2 if e["where"] == "request_body" else 4
                break
            if ev == "phase_start" and e["phase"] <= 4:
                self.last_phase = max(self.last_phase, e["phase"])
            if ev == "rule":
                key = "%s:%d" % (e["file"].rsplit("/", 1)[-1], e["line"])
                phase = e["phase"]
                if phase <= 4:
                    self.entries.setdefault(key, [])
                pending = []
            elif phase is None or phase > 4:
                continue
            elif ev == "effect" and e["op"] == "operator":
                pending.append((e["name"], _bytes(e["value"])))
            elif ev == "value":
                matched = "error" if e["rc"] < 0 else (e["rc"] == 1) != e["negated"]
                caps = [(n, v) for n, v in pending if n.isdigit()]
                side = [(n, v) for n, v in pending if not n.isdigit()]
                name = e["name"] if "name" in e else _name(e["var"])
                self.entries[key].append((name, e["var"], _bytes(e["value"]), matched, caps or None, side))
                pending = []


class OracleAux:
    """Drop-in for core.Aux: parse/transform/match from the oracle, Apply from core."""

    def __init__(self, base, oracle):
        self.base, self.oracle = base, oracle
        self.current = []

    def __getattr__(self, name):          # apply, trace, spec, ...
        return getattr(self.base, name)

    def parse(self, r, s, i):
        entries = self.oracle.entries.get(r.key)
        if entries is None:
            raise OracleMiss(r.key)
        self.current = list(entries)
        return [(name, value, full) for name, full, value, _, _, _ in entries]

    def transform(self, v, F, multi=False):
        return [v]                        # oracle values are already transformed (one entry per match)

    def match(self, v, r, s, i):
        name, full, value, matched, caps, side = self.current.pop(0)
        if matched == "error":
            raise OperatorError("operator error (from the v2 trace)")
        return matched, OpResult(matched, [v for _, v in caps] if caps else None, side, [n for n, _ in caps] if caps else None)
