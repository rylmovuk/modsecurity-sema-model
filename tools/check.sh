#!/bin/sh
# All checks: offline unit/differential tests; the reference against the
# saved traces of the CRS, CSIC, plugin and CRS 3.3 runs when they exist
# (stage_a.py --save-traces into results/<run>); with --docker the harness
# self-test and full stage-A differential runs on both engines.
set -eu
cd "$(dirname "$0")/.."
G=rulesets/generated C=corpus/external
python3 -m unittest policy/test_seclang.py ref/test_functions.py ref/test_ref.py diff/test_minimize.py
python3 tools/gen_trace_patch.py --check
python3 tools/gen_trace_patch_v3.py --check

replay() { # engine spec run policy corpus
    if [ -d "results/$3/$1-traces" ]; then
        echo "== $3"
        python3 tools/offline.py --strict --show 5 --engine "$1" --specs "$2" --policy "$G/$4" \
            --traces "results/$3/$1-traces" "$C/$5"
    fi
}
replay v2 rev4 sb-crs crs-v4.30.0-ftw crs-v4.30.0
replay v2 rev4 sb-csic crs-v4.30.0-on-pl1 csic2010
replay v2 rev4 sc-plugins-tests crs-v4.30.0-ftw-plugins crs-plugins
replay v2 rev4 sc-crs3-tests-nowriters crs-v3.3.9-detect-pl4 crs-v3.3.9
replay v2 rev4 sc-crs3-csic crs-v3.3.9-on-pl1 csic2010
if [ "${1:-}" = "--docker" ]; then
    python3 harness-v2/selftest.py
    python3 tools/stage_a.py --jobs 8 rulesets/stage-a | tail -2
    python3 tools/stage_a.py --engine v3 --specs '' --jobs 8 rulesets/stage-a | tail -2
fi
