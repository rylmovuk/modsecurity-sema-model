"""Compare two normalized traces (diff/normalize.py).

Levels:
  L0  verdict: admitted, and for a denial the phase and the chain
  L1  TX state at the end of each phase (the "state" snapshots when both
      traces have them, otherwise replayed from the effects)
  L2  sequence of rule evaluations (phase, rule, result) and allow events
  L3  sequence of effects (rule, op, variable, value)
  L4  sequence of operator executions (rule, variable, transformed value,
      matched); only when both traces have "value" events
The first differing event of the full sequence is reported as well.
Effects marked "silent" (state changes v2 makes without logging them, e.g.
TX:MSC_PCRE_LIMITS_EXCEEDED) are left out of all levels; truncated v2 values
compare as prefixes.
"""


def _verdict(evs):
    v = [e for e in evs if e["t"] == "verdict"][-1]
    return (v["admitted"], v["phase"], v["key"])


def _states(evs):
    tx, out, phase = {}, {}, None
    for e in evs:
        if e["t"] == "phase":
            if phase is not None:
                out[phase] = dict(tx)
            phase = e["phase"]
        elif e["t"] == "effect" and not e.get("silent"):
            if e["op"] == "unset":
                tx.pop(e["var"], None)
            else:
                tx[e["var"]] = e["value"]
    if phase is not None:
        out[phase] = dict(tx)
    return out


def _snapshots(evs):
    return {e["phase"]: e["tx"] for e in evs if e["t"] == "state"}


def _values(evs):
    return [(e["key"], e["var"], e["value"], e["matched"]) for e in evs if e["t"] == "value"]


def _flow(evs):
    return [(e["phase"], e["key"], e.get("result", e.get("kind")))
            for e in evs if e["t"] in ("rule", "allow")]


def _effects(evs):
    return [e for e in evs if e["t"] == "effect" and not e.get("silent")]


def _same_effect(a, b):
    if (a["key"], a["op"], a["var"]) != (b["key"], b["op"], b["var"]):
        return False
    if a["op"] == "unset":
        return True
    va, vb = a.get("value"), b.get("value")
    if a.get("truncated"):
        return vb.startswith(va)
    if b.get("truncated"):
        return va.startswith(vb)
    return va == vb


def _event_eq(a, b):
    if a["t"] != b["t"]:
        return False
    if a["t"] == "effect":
        return _same_effect(a, b)
    return {k: v for k, v in a.items() if k != "silent"} == {k: v for k, v in b.items() if k != "silent"}


def compare(v2, ref):
    """-> dict with per-level equality and the first divergence."""
    rep = {}
    rep["L0"] = _verdict(v2) == _verdict(ref)
    types = {e["t"] for e in v2} & {e["t"] for e in ref} | {"phase", "rule", "effect", "allow", "verdict"}
    if "state" in types:
        s2, sr = _snapshots(v2), _snapshots(ref)
    else:
        s2, sr = _states(v2), _states(ref)
    rep["L1"] = all(s2.get(p, {}) == sr.get(p, {}) for p in (1, 2, 3, 4))
    rep["L4"] = _values(v2) == _values(ref) if "value" in types else None
    rep["L2"] = _flow(v2) == _flow(ref)
    e2, er = _effects(v2), _effects(ref)
    rep["L3"] = len(e2) == len(er) and all(_same_effect(a, b) for a, b in zip(e2, er))
    a = [e for e in v2 if not e.get("silent") and e["t"] in types]
    b = [e for e in ref if not e.get("silent") and e["t"] in types]
    first = None
    for i in range(max(len(a), len(b))):
        x = a[i] if i < len(a) else None
        y = b[i] if i < len(b) else None
        if x is None or y is None or not _event_eq(x, y):
            first = {"index": i, "v2": x, "ref": y, "context": a[max(0, i - 3):i]}
            break
    rep["first_divergence"] = first
    rep["equal"] = first is None and rep["L1"] and rep["L4"] is not False
    if not rep["L1"]:
        rep["state_v2"], rep["state_ref"] = s2, sr
    return rep


def _projected(evs, ignore):
    """Verdict and sequence of matched rules and allow events, without the
    rules in `ignore` and the synthetic rules of a translated policy."""
    def keep(k):
        return k is not None and not k.startswith("synthetic:") and k not in ignore
    v = _verdict(evs)
    verdict = (v[0], v[1], v[2] if keep(v[2]) else None)
    seq = [(e["phase"], e["key"], e.get("kind", "match")) for e in evs
           if keep(e.get("key")) and (e["t"] == "allow" or (e["t"] == "rule" and e["result"] == "match"))]
    return verdict, seq


def compare_projected(v2, ref, ignore=()):
    """Comparison for a translated policy (spec rev4): the verdict and the
    order and outcome of the rules that matched. `ignore` holds the keys of
    the rules the translation removed (ModSecurity still evaluates them)."""
    (va, sa), (vb, sb) = _projected(v2, ignore), _projected(ref, ignore)
    first = None
    if sa != sb:
        i = next((i for i, (x, y) in enumerate(zip(sa, sb)) if x != y), min(len(sa), len(sb)))
        first = {"index": i, "v2": sa[i] if i < len(sa) else None, "ref": sb[i] if i < len(sb) else None}
    return {"L0": va == vb, "M": sa == sb, "equal": va == vb and sa == sb, "first": first,
            "verdict_v2": va, "verdict_ref": vb}
