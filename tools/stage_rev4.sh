#!/bin/sh
# Spec rev4 (spec/semantics-rev4.typ) against the saved v2 traces of stages B
# and C, with tools/offline.py (no containers). Each run writes
# results/rev4/<name>.txt; runs whose report exists are skipped. The CRS test
# profile (DetectionOnly PL4, every rule runs) also runs the ablations: rev4
# without each of its extensions.
set -eu
cd "$(dirname "$0")/.."
G=rulesets/generated
C=corpus/external
mkdir -p results/rev4

run() { # name specs policy traces corpus
    out=results/rev4/$1.txt
    [ -f "$out" ] && return 0
    python3 tools/offline.py --jobs ${JOBS:-6} --show 60 --specs "$2" --policy "$3" --traces "$4" "$5" > "$out.tmp" 2>&1
    mv "$out.tmp" "$out"
    echo "$1: $(grep -E '^rev4' "$out" | tr '\n' ';')"
}

ABL=rev4,rev4-match_sees_state,rev4-apply_sees_match,rev4-capture_effect,rev4-transform_multi,rev4-prune
run crs-ftw $ABL $G/crs-v4.30.0-ftw results/sb-crs/v2-traces $C/crs-v4.30.0
for n in 1 2 3 4; do
    run crs-pl$n rev4 $G/crs-v4.30.0-on-pl$n results/sc-crs-pl$n/v2-traces $C/crs-v4.30.0
    run csic-pl$n rev4 $G/crs-v4.30.0-on-pl$n results/sc-csic2010-pl$n/v2-traces $C/csic2010
done
run crs3-tests rev4 $G/crs-v3.3.9-detect-pl4 results/sc-crs3-tests-nowriters/v2-traces $C/crs-v3.3.9
run crs3-csic rev4 $G/crs-v3.3.9-on-pl1 results/sc-crs3-csic/v2-traces $C/csic2010
