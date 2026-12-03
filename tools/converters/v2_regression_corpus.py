#!/usr/bin/env python3
"""Convert ModSecurity v2 regression tests into harness cases.

    v2_regression_corpus.py V2_TESTS.json SERVER_ROOT OUT_DIR

V2_TESTS.json is the output of dump_v2_tests.pl; SERVER_ROOT is
tests/regression/server_root of the v2 source (htdocs/ and conf/ are used).
Each test becomes a case directory OUT_DIR/<file>-<n>/ with
  policy.conf  the test's configuration, adapted to the harness
  tx.json      the transaction, with the test's expectations in "expect"
and is run with: run_v2.py --policy CASE --out ... CASE/tx.json

Adaptations (all recorded in tx.json "meta.adaptations"):
  * logging directives (SecDebugLog*, SecAuditEngine/Log*) are removed, since
    the harness configures them; the test's debug level is kept as
    expect.debug_level so that log expectations can be checked against the
    lines at that level or below
  * $ENV paths: CONF_DIR -> /policy (referenced files are copied into the
    case), DATA/TEMP/UPLOAD dirs -> /tmp
  * the request is serialized the way LWP sends it (approximation: TE and
    Connection headers, Host, User-Agent, test headers, Content-Length)
  * the response emulates the test server: files from htdocs/ with their
    content type, 404 for anything else
"""

import base64
import json
import re
import shutil
import sys
from pathlib import Path
from email.utils import formatdate
from urllib.parse import urlsplit

UA = "ModSecurity Regression Tests/1.2.3"
STRIP = re.compile(r"^\s*(SecDebugLog|SecDebugLogLevel|SecAuditEngine|SecAuditLog|SecAuditLog2|"
                   r"SecAuditLogParts|SecAuditLogType|SecAuditLogStorageDir|SecAuditLogRelevantStatus|"
                   r"SecAuditLogFormat|SecAuditLogDirMode|SecAuditLogFileMode)\b.*$", re.M | re.I)
DEBUG_LEVEL = re.compile(r"^\s*SecDebugLogLevel\s+(\d)", re.M | re.I)
CONTENT_TYPES = {".txt": "text/plain", ".html": "text/html", ".pdf": "application/pdf"}

NOT_FOUND_BODY = (b'<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">\n<html><head>\n'
                  b"<title>404 Not Found</title>\n</head><body>\n<h1>Not Found</h1>\n"
                  b"<p>The requested URL was not found on this server.</p>\n</body></html>\n")


def perl_regex(obj):
    """{"regex": "(?^ms:...)"} -> Python regex source."""
    src = obj["regex"]
    m = re.match(r"^\(\?\^([a-z]*):(.*)\)$", src, re.S)
    flags, body = (m.group(1), m.group(2)) if m else ("", src)
    body = body.replace(r"\@", "@").replace(r"\z", r"\Z").replace(r"\/", "/")
    for d in ("@DATA_DIR@", "@TEMP_DIR@", "@UPLOAD_DIR@"):
        body = body.replace(d, "/tmp")
    body = body.replace("@CONF_DIR@", "/policy")
    flags = "".join(f for f in flags if f in "imsx")
    return ("(?%s)" % flags if flags else "") + body


def convert_expectations(t):
    exp = {}
    for kind in ("match_log", "match_response"):
        for key, val in (t.get(kind) or {}).items():
            neg = key.startswith("-")
            name = key.lstrip("-")
            if isinstance(val, dict) and "apache" in val:  # per-platform
                val = val["apache"]
            if isinstance(val, list):
                val = val[0]
            if isinstance(val, dict) and "regex" in val:
                exp.setdefault(kind, []).append({"what": name, "negated": neg, "regex": perl_regex(val)})
            else:
                exp.setdefault("unsupported", []).append({"kind": kind, "key": key, "value": val})
    for k in ("test", "prerun", "match_file"):
        if k in t:
            exp.setdefault("unsupported", []).append({"kind": k})
    return exp


def skip_reason(file, conf):
    """Why a test cannot be checked with this harness, or None."""
    if file in ("config/10-debug-directives.t", "config/10-audit-directives.t"):
        return "tests logging directives, which the harness controls"
    if file == "config/20-chroot.t" or re.search(r"SecChrootDir", conf):
        return "chroot not supported by the harness"
    if re.search(r"SecRuleScript|\.lua\b|exec:", conf):
        return "needs Lua, which the harness build does not include"
    if re.search(r"fuzzyHash", conf):
        return "needs ssdeep, which the harness build does not include"
    if re.search(r"SecGeoLookupDb|geoLookup|SecGsbLookupDb|gsbLookup", conf, re.I):
        return "needs a GeoIP/GSB database"
    return None


def serialize_lwp(req):
    url = urlsplit(req["url"])
    target = (url.path or "/") + ("?" + url.query if url.query else "")
    hdrs = req.get("headers") or []
    pairs = [[hdrs[i], str(hdrs[i + 1])] for i in range(0, len(hdrs) - 1, 2)]
    body = (req.get("content") or "").encode("latin-1")
    head = ["%s %s HTTP/1.1" % (req["method"], target), "TE: deflate,gzip;q=0.3",
            "Connection: TE, close", "Host: %s" % (url.netloc or "localhost"),
            "User-Agent: %s" % UA]
    head += ["%s: %s" % (k, v) for k, v in pairs]
    if body and not any(k.lower() == "content-length" for k, _ in pairs):
        head.append("Content-Length: %d" % len(body))
    return ("\r\n".join(head) + "\r\n\r\n").encode("latin-1") + body, target


def response_for(target, htdocs):
    path = target.split("?", 1)[0]
    if path.endswith("/"):
        path += "index.html"
    f = htdocs / path.lstrip("/")
    if path.startswith("/") and ".." not in path and f.is_file():
        body = f.read_bytes()
        ctype = CONTENT_TYPES.get(f.suffix, "application/octet-stream")
        st = f.stat()
        headers = [["Last-Modified", formatdate(st.st_mtime, usegmt=True)],
                   ["ETag", '"%x-%x"' % (st.st_size, int(st.st_mtime * 1e6))],
                   ["Accept-Ranges", "bytes"], ["Content-Type", ctype]]
        return {"status": 200, "reason": "OK", "headers": headers,
                "body_b64": base64.b64encode(body).decode()}
    return {"status": 404, "reason": "Not Found",
            "headers": [["Content-Type", "text/html; charset=iso-8859-1"]],
            "body_b64": base64.b64encode(NOT_FOUND_BODY).decode()}


def main():
    tests_path, server_root, out_dir = sys.argv[1:4]
    server_root, out = Path(server_root), Path(out_dir)
    htdocs, confdir = server_root / "htdocs", server_root / "conf"
    cases = 0
    for entry in json.loads(Path(tests_path).read_text()):
        t = entry["test"]
        name = "%s-%d" % (entry["file"].replace("/", "_").removesuffix(".t"), entry["n"])
        case = out / name
        case.mkdir(parents=True, exist_ok=True)
        adaptations = []

        conf = t.get("conf") or ""
        if isinstance(conf, dict):
            conf, adaptations = "", ["conf is code that could not be evaluated"]
        m = DEBUG_LEVEL.search(conf)
        debug_level = int(m.group(1)) if m else 0
        stripped = STRIP.sub("", conf)
        if stripped != conf:
            adaptations.append("removed logging directives (harness logs at level 9)")
        for ref in sorted(set(re.findall(r"@CONF_DIR@/([\w.\-]+)", stripped))):
            if (confdir / ref).is_file():
                shutil.copy(confdir / ref, case / ref)
                adaptations.append("copied conf/%s into the policy dir" % ref)
        stripped = stripped.replace("@CONF_DIR@", "/policy")
        # proxy/redirect targets pointing at the test server itself: proxied
        # requests go to the replay backend instead (which serves this test's response)
        proxy = re.search(r"proxy:'?(?:\[nocanon\])?http://localhost:8088(/[^'\",\s]*)", stripped)
        if proxy:
            stripped = stripped.replace("http://localhost:8088/", "http://127.0.0.1:8081/")
            adaptations.append("proxy target localhost:8088 -> replay backend 127.0.0.1:8081")
        for d in ("@DATA_DIR@", "@TEMP_DIR@", "@UPLOAD_DIR@"):
            stripped = stripped.replace(d, "/tmp")
        leftover = sorted(set(re.findall(r"@[A-Z_]+@", stripped)))
        if leftover:
            adaptations.append("unresolved placeholders: %s" % ", ".join(leftover))
        (case / "policy.conf").write_text(
            "# Converted from ModSecurity v2.9.15 tests/regression/%s, test %d\n# %s\n%s\n"
            % (entry["file"], entry["n"], t.get("comment", ""), stripped))

        skip = skip_reason(entry["file"], conf)
        req = t.get("request")
        tx = {"id": "v2reg-" + name,
              "meta": {"source": "ModSecurity v2.9.15 tests/regression/%s" % entry["file"],
                       "n": entry["n"], "type": t.get("type"), "comment": t.get("comment"),
                       "adaptations": adaptations},
              "expect": dict(convert_expectations(t), debug_level=debug_level,
                             client_follows_redirects=True)}
        if skip:
            tx["expect"]["skip_reason"] = skip
        if isinstance(req, dict) and "http_request" in req:
            raw, target = serialize_lwp(req["http_request"])
            tx["request"] = {"raw_b64": base64.b64encode(raw).decode()}
            # In DetectionOnly the proxy action is not performed.
            proxied = proxy and not re.search(r"SecRuleEngine\s+DetectionOnly", stripped, re.I)
            tx["response"] = response_for(proxy.group(1) if proxied else target, htdocs)
            adaptations.append("request serialized as LWP would (approximation)")
        elif isinstance(req, str):
            raw = req.encode("latin-1")
            tx["request"] = {"raw_b64": base64.b64encode(raw).decode()}
            target = raw.split(b" ", 2)[1].decode("latin-1") if raw.count(b" ") >= 2 else "/"
            tx["response"] = response_for(target, htdocs)
        else:
            tx["request"] = None
            adaptations.append("test has no request")
        (case / "tx.json").write_text(json.dumps(tx, indent=1) + "\n")
        cases += 1
    print("wrote %d cases to %s" % (cases, out))


if __name__ == "__main__":
    main()
