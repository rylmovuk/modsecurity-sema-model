"""Normalized traces: the common format of harness-v2 and ref/ results.

Events (in order):
  {"t": "phase",   "phase": i}
  {"t": "value",   "key": rule key, "var": "ARGS:a", "value": str, "matched": bool|"error"}
                   one operator execution on a (transformed) value
  {"t": "state",   "phase": i, "tx": {name: value}}   TX at the end of phase i
  {"t": "rule",    "phase": i, "key": "file:line", "result": "match"|"nomatch"|"error"}
  {"t": "effect",  "key": rule key, "op": "set"|"unset", "var": "tx.x", "value": str}
                   (effects marked "silent" are not logged by v2, see below)
  {"t": "allow",   "phase": i, "key": chain key, "kind": "allow"|"allow:phase"|"allow:request"}
  {"t": "verdict", "admitted": bool, "phase": i|None, "key": chain key|None}

A rule key is "<file basename>:<line>" (Apache's line number: last line of a
continued directive). A chain key is the key of its first rule. Only phases
1-4 are compared (the logging phase is outside the spec). Strings hold one
character per byte (latin-1).

v2 results are normalized from the structured trace
(harness-v2/patches/0001-structured-trace.patch) when present; "value" and
"state" events exist only then. Without it, the debug log is used.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "harness-v2" / "client"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "policy"))
import debuglog  # noqa: E402
import seclang  # noqa: E402


def chain_starters(policy):
    """rule key -> key of its chain's first rule."""
    out = {}
    for p in range(1, 6):
        for chain in policy.chains(p):
            k0 = "%s:%d" % (chain[0].file.rsplit("/", 1)[-1], chain[0].line)
            for r in chain:
                out["%s:%d" % (r.file.rsplit("/", 1)[-1], r.line)] = k0
    return out


DENY_ACTIONS = ("deny", "drop", "redirect", "proxy")
SILENT = {"msc_pcre_limits_exceeded"}   # not reported by v2's debug log


def from_v2(result, starters):
    """harness-v2 result (run_v2.py) -> normalized events."""
    if result.get("trace") is not None:
        return from_v2_trace(result["trace"], starters)
    return from_v2_debuglog(result, starters)


def from_v2_trace(trace, starters):
    out, phase, key, denied = [], None, None, None
    for e in trace:
        ev = e["ev"]
        if ev == "reject" and denied is None:
            # Blocked by the engine, not by a rule. After a request-body
            # rejection v2 still runs phases 3-4 over httpd's error document;
            # that is not the transaction, so the trace ends here.
            if e["where"] == "request_body":
                denied = (2, None)
                break
            if e["where"] == "error_response":
                denied = (4, None)
                break
        if ev == "phase_start":
            phase = e["phase"]
            if phase <= 4:
                out.append({"t": "phase", "phase": phase})
            continue
        if ev == "rule":
            phase = e["phase"]   # also covers the logging phase, which has no phase_start
        if phase is None or phase > 4:
            continue
        if ev == "rule":
            key = "%s:%d" % (e["file"].rsplit("/", 1)[-1], e["line"])
        elif ev == "value":
            matched = "error" if e["rc"] < 0 else (e["rc"] == 1) != e["negated"]
            out.append({"t": "value", "key": key, "var": e["var"], "value": e["value"], "matched": matched})
        elif ev == "effect":
            x = {"t": "effect", "key": key, "op": "unset" if e["op"] == "unset" else "set",
                 "var": "%s.%s" % (e["col"].lower(), e["name"].lower())}
            if e["op"] != "unset":
                x["value"] = e["value"]
            if e["op"] == "operator" and e["name"].lower() in SILENT:
                x["silent"] = True
            out.append(x)
        elif ev == "rule_result":
            res = {1: "match", 0: "nomatch"}.get(e["rc"], "error")
            out.append({"t": "rule", "phase": phase, "key": key, "result": res})
        elif ev == "intercept":
            ck = starters.get(key, key)
            if e["action"] in DENY_ACTIONS:
                denied = (e["phase"], ck)
            else:
                out.append({"t": "allow", "phase": e["phase"], "key": ck, "kind": e["action"]})
        elif ev == "phase_end":
            out.append({"t": "state", "phase": phase, "tx": {n.lower(): v for n, v in e["tx"]}})
    out = _allow_after_rule(out)
    if denied:
        out.append({"t": "verdict", "admitted": False, "phase": denied[0], "key": denied[1]})
    else:
        out.append({"t": "verdict", "admitted": True, "phase": None, "key": None})
    return out


def _allow_after_rule(evs):
    """In v2's trace the interception happens inside the rule, before its
    rule_result; the normalized order puts "allow" after the rule's result.
    (v3 runs the action after the result, so nothing moves.)"""
    res, pending = [], []
    for e in evs:
        if e["t"] == "allow" and not (res and res[-1]["t"] == "rule"):
            pending.append(e)
            continue
        res.append(e)
        if e["t"] == "rule" and pending:
            res += pending
            pending = []
    return res + pending


def from_v2_debuglog(result, starters):
    out, phase, key = [], None, None
    denied = None
    for e in result["events"]:
        ev = e["ev"]
        if ev == "phase_start":
            phase = e["phase"]
            if isinstance(phase, int) and phase <= 4:
                out.append({"t": "phase", "phase": phase})
        if not isinstance(phase, int) or phase > 4:
            continue
        if ev == "rule":
            key = "%s:%d" % (e["file"].rsplit("/", 1)[-1], e["line"])
        elif ev == "rule_result":
            res = {1: "match", 0: "nomatch"}.get(e["rc"], "error")
            out.append({"t": "rule", "phase": phase, "key": key, "result": res})
        elif ev == "effect" and e["op"] in ("set", "unset", "capture"):
            x = {"t": "effect", "key": key, "op": "unset" if e["op"] == "unset" else "set",
                 "var": e["key"].lower()}
            if e["op"] != "unset":
                x["value"] = e["value"]
            if e.get("truncated"):
                x["truncated"] = True
            out.append(x)
        elif ev == "intercept":
            ck = starters.get(key, key)
            if e["action"] == "deny":
                denied = (e["phase"], ck)
            else:
                out.append({"t": "allow", "phase": e["phase"], "key": ck, "kind": e["action"]})
    if denied:
        out.append({"t": "verdict", "admitted": False, "phase": denied[0], "key": denied[1]})
    else:
        out.append({"t": "verdict", "admitted": True, "phase": None, "key": None})
    return out
