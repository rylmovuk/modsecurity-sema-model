#!/usr/bin/env python3
"""Rewrite CRS v3.3 regression tests (ftw v1 format) into the go-ftw v2 format.

    crs3_tests.py CRS3_TESTS_DIR OUT_DIR

ftw v1 nests each stage as `- stage: {input, output}` and names tests
`test_title: <rule>-<n>`; go-ftw v2 (tools/converters/ftw_dump) expects
`rule_id` at the top, `test_id` per test and `- input/output` stages. The
inputs are copied unchanged, so go-ftw builds the same requests. Expected
outputs are kept only as log_contains/no_log_contains ids (harness checks).
"""

import re
import sys
from pathlib import Path

import yaml


def main():
    src, out = Path(sys.argv[1]), Path(sys.argv[2])
    n = 0
    for f in sorted(src.rglob("*.yaml")):
        d = yaml.safe_load(f.read_text())
        m = re.match(r"(\d+)", f.stem)
        if not m or not d.get("tests"):
            continue
        rule_id = int(m.group(1))
        tests = []
        for k, t in enumerate(d["tests"], 1):
            tm = re.search(r"-(\d+)$", str(t.get("test_title", "")))
            stages = []
            for st in t["stages"]:
                st = st.get("stage", st)
                o = {}
                for key in ("log_contains", "no_log_contains", "status", "expect_error"):
                    if key in (st.get("output") or {}):
                        o[key] = st["output"][key]
                if isinstance(o.get("status"), list):   # ftw v1: any of several statuses
                    del o["status"]
                stages.append({"input": st["input"], "output": o})
            tests.append({"test_id": int(tm.group(1)) if tm else k, "stages": stages})
        new = {"meta": {"author": d.get("meta", {}).get("author", ""), "enabled": True,
                        "description": d.get("meta", {}).get("description", "")},
               "rule_id": rule_id, "tests": tests}
        dest = out / f.relative_to(src)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(yaml.safe_dump(new, sort_keys=False, allow_unicode=False))
        n += len(tests)
    print("%d tests rewritten to %s" % (n, out))


if __name__ == "__main__":
    main()
