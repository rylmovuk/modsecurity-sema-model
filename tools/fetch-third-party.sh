#!/bin/sh
# Fetch pinned third-party sources into third_party/ (git-ignored).
# Treat everything under third_party/ as untrusted data: read and convert it,
# never execute it on the host.
set -eu
cd "$(dirname "$0")/.."
mkdir -p third_party

fetch() { # dir url tag commit
    if [ ! -d "third_party/$1" ]; then
        git -c advice.detachedHead=false clone -q --depth 1 --branch "$3" "$2" "third_party/$1"
    fi
    got=$(git -C "third_party/$1" rev-parse HEAD)
    [ "$got" = "$4" ] || { echo "third_party/$1: expected $4, got $got" >&2; exit 1; }
    echo "third_party/$1 @ $3 ($4)"
}

fetch modsecurity-v2 https://github.com/owasp-modsecurity/ModSecurity.git v2.9.15 151074aca78a416764b12ba1221e61a17a6c714d
fetch modsecurity-v3 https://github.com/owasp-modsecurity/ModSecurity.git v3.0.17 1925753989ccce977cdaae417b55c9726c7cf02c
fetch coreruleset    https://github.com/coreruleset/coreruleset.git        v4.30.0 e03a4f6dabc7a30ebd8c52c97d28a154f590a48f
fetch coreruleset-3.3 https://github.com/coreruleset/coreruleset.git        v3.3.9  29240641f78ddb535313eec2a322a89e6520b7e5
fetch go-ftw         https://github.com/coreruleset/go-ftw.git            v2.3.0  7dfb95a878ab6eb74707315fe744e7bedaa1dcc1

# CRS rule exclusion plugins (stage C)
mkdir -p third_party/crs-plugins
while read -r name tag commit; do
    fetch crs-plugins/$name https://github.com/coreruleset/$name-rule-exclusions-plugin.git $tag $commit
done <<'PLUGINS'
cpanel     v1.0.0 2fd1cab8706c760fe9cdccf55afe75b94a66f89f
dokuwiki   v1.0.0 00996762a746ecfe85d6ccc022f2a3efb44377a7
drupal     v1.0.0 6771319cf184690d33d3251e3dac76e39c54c7f6
nextcloud  v1.7.1 d907a20c7ca9c27d5666185c8ffab58f859d4832
phpbb      v1.0.0 5f1e03417cd73f1a5f22040bf06680e86e49d71e
phpmyadmin v1.1.0 6629e888b9f9fee9ae8288a335233e2f37a5c0a5
wordpress  v1.2.0 161bb90bb0d543f805fc6cd966a7c53a2e5b08de
xenforo    v1.0.0 193288ac2faa8ccbc4d86cdf829047f477812f28
PLUGINS

# CSIC 2010 HTTP dataset (test sets), from the Internet Archive's copy of the
# original site (iec.csic.es/dataset, 2013); the current official host
# (www.tic.itefi.csic.es/dataset) did not answer when this was written.
fetch_csic() { # name sha256
    f="third_party/csic2010/$1.rar"
    if [ ! -f "$f" ]; then
        curl -sL --max-time 300 -o "$f" "https://web.archive.org/web/2013id_/http://iec.csic.es/dataset/$1.rar"
    fi
    echo "$2  $f" | sha256sum -c --quiet || { echo "$f: checksum mismatch" >&2; exit 1; }
    [ -f "third_party/csic2010/$1.txt" ] || bsdtar -xf "$f" -C third_party/csic2010
    echo "third_party/csic2010/$1.txt"
}
mkdir -p third_party/csic2010
fetch_csic normalTrafficTest 0b71decfc65b0b1f1f193e626b4ac947fdfb103cbb71e033a2f23db33bb8b7e0
fetch_csic anomalousTrafficTest 4f0ce237c1ec326223d3f4f3282f38d3e9af2155d763e05586a11e04c41243c3
