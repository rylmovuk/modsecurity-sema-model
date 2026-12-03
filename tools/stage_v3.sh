#!/bin/sh
# Milestone 8: the stages against ModSecurity v3 (rules from harness-v3, v3's
# traces kept for tools/compare_engines.py). Each run writes
# results/<name>/ (and <name>.txt); runs whose report exists are skipped.
#   s3-a               stage A
#   s3-v2reg           the v2 regression tests
#   s3-crs             CRS v4.30.0 test profile (DetectionOnly PL4), its tests
#   s3-<corpus>-pl<N>  CRS blocking (engine On) at paranoia N, CRS corpus and CSIC
#   s3-plugins-*       CRS test profile + the 8 rule exclusion plugins
# CRS v3.3.9 is left out: its IP reputation rules need GeoIP, which the harness
# does not build.
set -eu
cd "$(dirname "$0")/.."
G=rulesets/generated
OPTS="--engine v3 --specs '' --compact --save-traces"

run() { # name policy corpus-dir...
    name=$1 pol=$2; shift 2
    out=results/$name
    [ -f "$out/report.json" ] && return 0
    python3 tools/stage_a.py $OPTS --policy "$pol" --shards "${SHARDS:-4}" --jobs "${SHARDS:-4}" --summary \
        --out "$out" $(find "$@" -name '*.json' ! -name profile.json) > "$out.txt" 2>&1 || true
    echo "$name: $(tail -n 2 "$out.txt" | head -n 1)"
}

[ -f results/s3-a/report.json ] || {
    python3 tools/stage_a.py $OPTS --jobs 4 --out results/s3-a rulesets/stage-a > results/s3-a.txt 2>&1 || true
    echo "s3-a: $(tail -n 2 results/s3-a.txt | head -n 1)"
}
[ -f results/s3-v2reg/report.json ] || {
    python3 tools/stage_a.py $OPTS --jobs 4 --v2-regression --out results/s3-v2reg \
        corpus/external/v2-regression-2.9.15 > results/s3-v2reg.txt 2>&1 || true
    echo "s3-v2reg: $(tail -n 2 results/s3-v2reg.txt | head -n 1)"
}
run s3-crs $G/crs-v4.30.0-ftw corpus/external/crs-v4.30.0
for n in ${LEVELS:-1 2 3 4}; do
    run s3-crs-pl$n $G/crs-v4.30.0-on-pl$n corpus/external/crs-v4.30.0
    run s3-csic2010-pl$n $G/crs-v4.30.0-on-pl$n corpus/external/csic2010
done
run s3-plugins-tests $G/crs-v4.30.0-ftw-plugins corpus/external/crs-plugins
run s3-plugins-crs $G/crs-v4.30.0-ftw-plugins corpus/external/crs-v4.30.0
