#!/usr/bin/env python3
"""Generate a harness policy directory for CRS v4 on ModSecurity v2.

    make_crs_policy.py --out DIR [--engine DetectionOnly|On] [--paranoia N] [--profile ftw]

Layout (files are included in glob order, see harness-v2/conf):
  00-modsecurity.conf   ModSecurity's modsecurity.conf-recommended (v2.9.15),
                        logging directives removed (the harness sets them),
                        SecRuleEngine as requested, unicode map path fixed
  01-crs-setup.conf     CRS crs-setup.conf.example + SecAction 900000 setting
                        the blocking paranoia level
  REQUEST-*.conf, RESPONSE-*.conf, *.data   CRS rules, unchanged
  unicode.mapping       from the ModSecurity v2 source

--profile ftw adds the settings of the CRS test environment
(tests/docker-compose.yml) that go-ftw's expectations assume: argument and
file-size limits, application/json among the inspected response types, and
the image's PCRE match limits (100000).
Use it with --engine DetectionOnly --paranoia 4.

--plugins DIR... installs CRS plugins (plugins/*-{config,before,after}.conf
of each DIR) the way CRS's own Include order puts them: config and before
files after crs-setup.conf (02-, 03-), after files behind the rules (zz-).
"""

import argparse
import re
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TP = ROOT / "third_party"
LOGGING = re.compile(r"^\s*(SecDebugLog\w*|SecAudit\w*)\b.*$", re.M)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--engine", default="DetectionOnly", choices=["DetectionOnly", "On", "Off"])
    ap.add_argument("--paranoia", type=int, default=1, choices=[1, 2, 3, 4])
    ap.add_argument("--profile", choices=["ftw"], default=None)
    ap.add_argument("--plugins", nargs="*", default=[])
    ap.add_argument("--crs", default=str(TP / "coreruleset"), help="CRS source tree (default: v4.30.0)")
    a = ap.parse_args()
    out = Path(a.out)
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)

    conf = (TP / "modsecurity-v2" / "modsecurity.conf-recommended").read_text()
    conf = LOGGING.sub("", conf)
    conf = re.sub(r"^SecRuleEngine .*$", "SecRuleEngine " + a.engine, conf, flags=re.M)
    conf = conf.replace("SecUnicodeMapFile unicode.mapping", "SecUnicodeMapFile /policy/unicode.mapping")
    (out / "00-modsecurity.conf").write_text(
        "# modsecurity.conf-recommended from ModSecurity v2.9.15 (logging removed)\n" + conf)
    shutil.copy(TP / "modsecurity-v2" / "unicode.mapping", out / "unicode.mapping")

    crs = Path(a.crs)
    setup = (crs / "crs-setup.conf.example").read_text()
    # CRS 4 calls the setting blocking_paranoia_level, CRS 3 paranoia_level
    plvar = "blocking_paranoia_level" if "blocking_paranoia_level" in setup else "paranoia_level"
    setup += ('\n# --- added by make_crs_policy.py\n'
              'SecAction "id:900000,phase:1,pass,t:none,nolog,tag:\'OWASP_CRS\','
              'setvar:tx.%s=%d"\n' % (plvar, a.paranoia))
    if a.profile == "ftw":
        for rid, var, val in ((900320, "arg_length", 400), (900330, "total_arg_length", 6400),
                              (900340, "max_file_size", 64100), (900350, "combined_file_sizes", 65535)):
            setup += ('SecAction "id:%d,phase:1,pass,t:none,nolog,tag:\'OWASP_CRS\','
                      'ver:\'OWASP_CRS/4.30.0\',setvar:tx.%s=%d"\n' % (rid, var, val))
        setup += "SecResponseBodyMimeType application/json\n"
        # The CRS test image raises the PCRE limits of modsecurity.conf-recommended
        # (1000) to 100000 (MODSEC_PCRE_MATCH_LIMIT[_RECURSION]).
        setup += "SecPcreMatchLimit 100000\nSecPcreMatchLimitRecursion 100000\n"
    (out / "01-crs-setup.conf").write_text(setup)

    for f in sorted((crs / "rules").iterdir()):
        if f.suffix in (".conf", ".data"):
            shutil.copy(f, out / f.name)
    for d in a.plugins:
        for f in sorted((Path(d) / "plugins").iterdir()):
            prefix = {"config": "02-", "before": "03-", "after": "zz-"}.get(
                f.stem.rsplit("-", 1)[-1]) if f.suffix == ".conf" else ""
            if prefix is None:
                raise SystemExit("unknown plugin file %s" % f)
            shutil.copy(f, out / (prefix + f.name))
    print("wrote %s (engine %s, paranoia %d%s)" % (out, a.engine, a.paranoia,
                                                  ", %d plugins" % len(a.plugins) if a.plugins else ""))


if __name__ == "__main__":
    main()
