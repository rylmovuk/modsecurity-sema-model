#!/bin/sh
# Build third_party/build/libinjection.so for the reference implementation
# (ref/libinjection.py): the libinjection sources ModSecurity v2.9.15 links
# (submodule apache2/others/libinjection at the pinned commit), compiled the
# way apache2/Makefile.am does, in a container without network access.
set -eu
cd "$(dirname "$0")/.."
ROOT=$PWD
CC_IMAGE=golang@sha256:699337d620559a59b4a2bb298ad59611e535d2ee755a34cf2d2a98f37578dc80  # has gcc (cgo)
COMMIT=211782219663f889f471650150df12b623c5766e
SRC=third_party/modsecurity-v2/apache2/others/libinjection
[ -f "$SRC/src/libinjection_sqli.c" ] || \
    git -C third_party/modsecurity-v2 submodule update --init --depth 1 apache2/others/libinjection
got=$(git -C "$SRC" rev-parse HEAD)
[ "$got" = "$COMMIT" ] || { echo "$SRC: expected $COMMIT, got $got" >&2; exit 1; }
mkdir -p third_party/build
docker run --rm --network none --user "$(id -u):$(id -g)" \
    -v "$ROOT/$SRC/src:/src:ro" -v "$ROOT/third_party/build:/out" "$CC_IMAGE" \
    gcc -O2 -shared -fPIC -o /out/libinjection.so \
        /src/libinjection_html5.c /src/libinjection_sqli.c /src/libinjection_xss.c
echo "third_party/build/libinjection.so (libinjection @ $COMMIT)"
