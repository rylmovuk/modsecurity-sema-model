"""One differential test: a policy directory and a transaction, run through
ModSecurity v2 (harness-v2) and the reference implementation (ref/).

Used by tools/stage_a.py (several transactions per container) and
diff/minimize.py (one transaction per candidate policy).
"""

import json
import sys
from dataclasses import replace
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for p in ("ref", "policy", "diff", "harness-v2/client"):
    if str(ROOT / p) not in sys.path:
        sys.path.insert(0, str(ROOT / p))
import compare as cmp  # noqa: E402
import core  # noqa: E402
import normalize  # noqa: E402
import oracle  # noqa: E402
import run_ref  # noqa: E402
import seclang  # noqa: E402
from errors import Unsupported  # noqa: E402
from run_v2 import Harness  # noqa: E402


def spec_of(name):
    """"rev0" -> (REV0, False); "rev0+oracle" -> (REV0, True): trace-guided
    Parse/Transform/Match (ref/oracle.py). "rev4-capture_effect" is REV4 with
    that flag off, to see what the flag is needed for."""
    base, _, mode = name.partition("+")
    base, *off = base.split("-")
    return replace(core.SPECS[base], **{f: False for f in off}), mode == "oracle"


def load(policy_dir, specs, engine="v2"):
    """Parse a policy and compile it for each spec: (policy, {spec: APolicy | Unsupported})."""
    pol = seclang.parse_policy_dir(policy_dir, engine=engine)
    compiled = {}
    for name in specs:
        spec, guided = spec_of(name)
        try:
            compiled[name] = core.compile_policy(pol, spec, guided)
        except Unsupported as e:
            compiled[name] = e
    return pol, compiled


def compare_results(tx, v2_result, pol, compiled, starters=None):
    """v2 harness result + reference runs -> row {"tx", "v2", "specs": {...}} or a skip."""
    row = {"tx": tx["id"], "v2_reached": v2_result["reached_modsecurity"], "specs": {}}
    if not v2_result["reached_modsecurity"]:
        row["skipped"] = "request did not reach ModSecurity"
        return row
    n2 = normalize.from_v2(v2_result, starters or normalize.chain_starters(pol))
    row["v2"] = n2
    for name, c in compiled.items():
        if isinstance(c, Unsupported):
            row["specs"][name] = {"unsupported": str(c)}
            continue
        spec, guided = spec_of(name)
        orc = None
        if guided:
            # no trace at all: ModSecurity evaluated nothing (e.g. engine Off)
            orc = oracle.Oracle(v2_result.get("trace") or [])
        rr = run_ref.run_one(tx, pol, c, spec, orc,
                             env={"UNIQUE_ID": v2_result["txid"]} if v2_result.get("txid") else None)
        if "unsupported" in rr:
            row["specs"][name] = {"unsupported": rr["unsupported"]}
            continue
        rep = cmp.compare(n2, rr["events"])
        rep["ref"] = rr["events"]
        rep["warnings"] = rr["warnings"]
        row["specs"][name] = rep
    return row


def compare_tx(policy_dir, tx, specs, logs_dir):
    """Run one transaction on both sides. Returns a row (see compare_results),
    or {"skipped": reason} when the policy cannot be parsed or run."""
    try:
        pol, compiled = load(policy_dir, specs)
    except (seclang.Unsupported, seclang.ConfigError) as e:
        return {"tx": tx["id"], "skipped": "parser: %s" % e}
    try:
        with Harness(policy_dir, logs_dir) as h:
            r2 = h.run(tx)
    except Exception as e:   # httpd rejected the configuration, ...
        return {"tx": tx["id"], "skipped": "harness: %s" % str(e).splitlines()[0]}
    (Path(logs_dir) / "v2-result.json").write_text(json.dumps(r2))
    return compare_results(tx, r2, pol, compiled)
