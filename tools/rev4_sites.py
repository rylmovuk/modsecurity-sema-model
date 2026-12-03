#!/usr/bin/env python3
"""What the rev4 translation (ref/specialize.py) does to a policy, and which
uses of the state are left (spec/semantics-rev4.typ, Appendix B).

    rev4_sites.py [--list] POLICY_DIR...

One column per policy: the translation's counts (flow-control chains,
chains removed, captures and setvars pruned) and, for each extension rev4
makes to rev0, the number of rules that still need it. --list prints the
rules.
"""

import argparse
import sys
from dataclasses import replace
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for p in ("ref", "policy"):
    sys.path.insert(0, str(ROOT / p))
import core  # noqa: E402
import seclang  # noqa: E402
import specialize  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--list", action="store_true")
    ap.add_argument("policies", nargs="+")
    a = ap.parse_args()
    cols = []
    for d in a.policies:
        pol = seclang.parse_policy_dir(d)
        full = core.compile_policy(pol, replace(core.REV4, prune=False))
        P = core.compile_policy(pol, core.REV4)
        rows = dict(P.stats)
        rows["chains (phases 1-4, before)"] = sum(len(c) for c in (pol.chains(i) for i in (1, 2, 3, 4)))
        rows["captures (after static evaluation)"] = len(specialize.remaining(full)["captures read later"])
        rem = specialize.remaining(P)
        rows.update({k: len(v) for k, v in rem.items()})
        cols.append((Path(d).name, rows, rem))
    keys = list(cols[0][1])
    print("| | %s |" % " | ".join(n for n, _, _ in cols))
    print("|---|" + "---:|" * len(cols))
    for k in keys:
        print("| %s | %s |" % (k, " | ".join(str(r.get(k, "")) for _, r, _ in cols)))
    if a.list:
        for n, _, rem in cols:
            print("\n## %s" % n)
            for k, v in rem.items():
                if k != "guarded chains":
                    print("- %s: %s" % (k, ", ".join(v)))


if __name__ == "__main__":
    main()
