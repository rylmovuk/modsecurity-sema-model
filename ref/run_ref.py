#!/usr/bin/env python3
"""Run transactions through the reference implementation.

    run_ref.py --policy DIR --out DIR [--spec rev0] TX.json [TX.json ...]

Writes OUT/<id>.json: {"id", "spec", "admitted", "events", "warnings"} or
{"id", "unsupported": reason}. Events use the normalized trace format of
diff/normalize.py.
"""

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "policy"))
import core  # noqa: E402
import seclang  # noqa: E402
from errors import Unsupported  # noqa: E402
from model import Transaction  # noqa: E402


def load_policy(policy_dir, spec, oracle=False):
    pol = seclang.parse_policy_dir(policy_dir)
    return pol, core.compile_policy(pol, spec, oracle)


def run_one(tx, pol, apol, spec, oracle=None, env=None):
    """oracle: a ref/oracle.Oracle built from v2's trace of this transaction
    (Parse/Transform/Match replayed instead of modeled). env: values the
    server environment provides (UNIQUE_ID from mod_unique_id)."""
    try:
        t = Transaction(tx, pol.config, env=env)
        if oracle is None:
            why = t.unsupported_reason()
            if why:
                raise Unsupported(why)
            if not spec.specialize and t.body_rejected():   # with the policy's settings
                raise Unsupported("body rejected by the engine (phase %d): not modeled by %s"
                                  % (t.body_rejected(), spec.name))
        admitted, trace = core.admit(t, apol, spec, oracle)
    except Unsupported as e:
        return {"id": tx["id"], "spec": spec.name, "unsupported": str(e)}
    return {"id": tx["id"], "spec": spec.name, "admitted": admitted, "events": trace.events,
            "warnings": apol.warnings}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--policy", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--spec", default="rev0", choices=sorted(core.SPECS))
    ap.add_argument("transactions", nargs="+")
    a = ap.parse_args()
    spec = core.SPECS[a.spec]
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    try:
        pol, apol = load_policy(a.policy, spec)
    except (Unsupported, seclang.Unsupported) as e:
        print("policy unsupported: %s" % e)
        sys.exit(2)
    for f in a.transactions:
        tx = json.loads(Path(f).read_text())
        res = run_one(tx, pol, apol, spec)
        (out / ("%s.json" % tx["id"])).write_text(json.dumps(res, indent=1))
        print("%-28s %s" % (tx["id"], res.get("unsupported") or ("admitted" if res["admitted"] else "denied")))


if __name__ == "__main__":
    main()
