#!/bin/sh
# Rebuild the generated corpora in corpus/external/ (git-ignored) from the
# pinned third-party sources. Third-party code (Perl test files, go-ftw) only
# runs inside containers without network access.
set -eu
cd "$(dirname "$0")/.."
ROOT=$PWD
PERL_IMAGE=perl@sha256:e2b9469bfe29c1e61a72da181136bdca7c67e27ecffd0862154091db8539e704
GO_IMAGE=golang@sha256:699337d620559a59b4a2bb298ad59611e535d2ee755a34cf2d2a98f37578dc80
U="$(id -u):$(id -g)"

./tools/fetch-third-party.sh
mkdir -p third_party/converted third_party/build third_party/gocache corpus/external

echo "== ModSecurity v2 regression tests"
docker run --rm --network none --user "$U" \
    -v "$ROOT/third_party/modsecurity-v2/tests/regression:/in:ro" \
    -v "$ROOT/tools/converters:/tools:ro" \
    "$PERL_IMAGE" perl /tools/dump_v2_tests.pl /in 2>/dev/null > third_party/converted/v2-tests.json
rm -rf corpus/external/v2-regression-2.9.15
python3 -I tools/converters/v2_regression_corpus.py third_party/converted/v2-tests.json \
    third_party/modsecurity-v2/tests/regression/server_root corpus/external/v2-regression-2.9.15

echo "== CRS v4.30.0 go-ftw tests"
# Building needs the network (Go module download); running does not.
docker run --rm --user "$U" -e HOME=/tmp -e GOTOOLCHAIN=local \
    -e GOPATH=/cache/gopath -e GOCACHE=/cache/build \
    -v "$ROOT/tools/converters/ftw_dump:/w/tools/converters/ftw_dump" \
    -v "$ROOT/third_party/go-ftw:/w/third_party/go-ftw:ro" \
    -v "$ROOT/third_party/gocache:/cache" -v "$ROOT/third_party/build:/out" \
    -w /w/tools/converters/ftw_dump "$GO_IMAGE" go build -o /out/ftw_dump .
docker run --rm --network none --user "$U" \
    -v "$ROOT/third_party/build:/out:ro" \
    -v "$ROOT/third_party/coreruleset/tests/regression/tests:/tests:ro" \
    "$GO_IMAGE" /out/ftw_dump '/tests/**/*.yaml' > third_party/converted/crs-stages.jsonl
rm -rf corpus/external/crs-v4.30.0
python3 -I tools/converters/crs_corpus.py third_party/converted/crs-stages.jsonl \
    third_party/coreruleset/tests/regression/httpd-overrides.yaml corpus/external/crs-v4.30.0

echo "== CRS rule exclusion plugins, go-ftw tests"
: > third_party/converted/crs-plugins-stages.jsonl
for p in third_party/crs-plugins/*; do
    docker run --rm --network none --user "$U" \
        -v "$ROOT/third_party/build:/out:ro" -v "$ROOT/$p/tests/regression:/tests:ro" \
        "$GO_IMAGE" /out/ftw_dump '/tests/**/*.yaml' >> third_party/converted/crs-plugins-stages.jsonl
done
printf 'test_overrides: []\n' > third_party/converted/no-overrides.yaml
rm -rf corpus/external/crs-plugins
python3 -I tools/converters/crs_corpus.py third_party/converted/crs-plugins-stages.jsonl \
    third_party/converted/no-overrides.yaml corpus/external/crs-plugins crsplugin

echo "== CRS v3.3.9 ftw tests (ftw v1 format, rewritten for go-ftw v2)"
rm -rf third_party/converted/crs3-tests corpus/external/crs-v3.3.9
python3 -I tools/converters/crs3_tests.py third_party/coreruleset-3.3/tests/regression/tests \
    third_party/converted/crs3-tests
docker run --rm --network none --user "$U" \
    -v "$ROOT/third_party/build:/out:ro" -v "$ROOT/third_party/converted/crs3-tests:/tests:ro" \
    "$GO_IMAGE" /out/ftw_dump '/tests/**/*.yaml' > third_party/converted/crs3-stages.jsonl
python3 -I tools/converters/crs_corpus.py third_party/converted/crs3-stages.jsonl \
    third_party/converted/no-overrides.yaml corpus/external/crs-v3.3.9 crs3

echo "== CSIC 2010 (every 15th request)"
rm -rf corpus/external/csic2010
python3 -I tools/converters/csic_corpus.py third_party/csic2010 corpus/external/csic2010 --every 15
