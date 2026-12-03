#!/bin/sh
# Stage C: ModSecurity v2 with broader policies, keeping v2's traces for
# tools/offline.py (tools/stage_rev4.sh compares rev4 with them). Each run
# writes results/<name>/ (and <name>.txt); runs
# whose report already exists are skipped. Runs go one at a time, on 4 containers, at
# debug level 4 (the structured trace holds the details; level 9 logs reach
# several GB per run and exhausted memory on a 16 GB machine).
#   sc-<corpus>-pl<N>   CRS v4.30.0 blocking (engine On) at paranoia N, CRS corpus and CSIC
#   sc-plugins-*        CRS test profile + the 8 rule exclusion plugins
#   sc-crs3-*           CRS v3.3.9, DetectionOnly PL4 (its tests) and On PL1 (CSIC)
set -eu
cd "$(dirname "$0")/.."
G=rulesets/generated

run() { # name policy corpus-dir...
    name=$1 pol=$2; shift 2
    out=results/$name
    [ -f "$out/report.json" ] && return 0
    python3 tools/stage_a.py --policy "$pol" --shards 4 --jobs 4 --debug-level 4 --summary --compact --save-traces \
        --specs '' --out "$out" $(find "$@" -name '*.json' ! -name profile.json) \
        > "$out.txt" 2>&1 || true
    echo "$name: $(tail -n 2 "$out.txt" | head -n 1)"
}

for n in ${LEVELS:-1 2 3 4}; do
    [ -d $G/crs-v4.30.0-on-pl$n ] || python3 tools/make_crs_policy.py --out $G/crs-v4.30.0-on-pl$n --engine On --paranoia $n
    run sc-crs-pl$n $G/crs-v4.30.0-on-pl$n corpus/external/crs-v4.30.0
    run sc-csic2010-pl$n $G/crs-v4.30.0-on-pl$n corpus/external/csic2010
done

[ -d $G/crs-v4.30.0-ftw-plugins ] || python3 tools/make_crs_policy.py --out $G/crs-v4.30.0-ftw-plugins \
    --engine DetectionOnly --paranoia 4 --profile ftw --plugins third_party/crs-plugins/*
run sc-plugins-tests $G/crs-v4.30.0-ftw-plugins corpus/external/crs-plugins
run sc-plugins-crs $G/crs-v4.30.0-ftw-plugins corpus/external/crs-v4.30.0

[ -d $G/crs-v3.3.9-detect-pl4 ] || python3 tools/make_crs_policy.py --crs third_party/coreruleset-3.3 \
    --out $G/crs-v3.3.9-detect-pl4 --engine DetectionOnly --paranoia 4
[ -d $G/crs-v3.3.9-on-pl1 ] || python3 tools/make_crs_policy.py --crs third_party/coreruleset-3.3 \
    --out $G/crs-v3.3.9-on-pl1 --engine On --paranoia 1
run sc-crs3-tests $G/crs-v3.3.9-detect-pl4 corpus/external/crs-v3.3.9
# The same without the 11 transactions that write the persistent IP collection
# (found by the reference: "setvar on collection ip"; later ones read those writes).
out=results/sc-crs3-tests-nowriters
if [ ! -f "$out/report.json" ]; then
    python3 tools/stage_a.py --policy $G/crs-v3.3.9-detect-pl4 --shards 4 --jobs 4 --debug-level 4 --summary --compact \
        --save-traces --specs '' --out "$out" \
        $(find corpus/external/crs-v3.3.9 -name '*.json' ! -name profile.json | grep -v -F -f tools/crs3-ip-writers.txt) \
        > "$out.txt" 2>&1 || true
    echo "sc-crs3-tests-nowriters: $(tail -n 2 "$out.txt" | head -n 1)"
fi
run sc-crs3-csic $G/crs-v3.3.9-on-pl1 corpus/external/csic2010
