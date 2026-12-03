#!/usr/bin/env python3
"""Convert the CRS go-ftw regression tests into canonical transactions.

    crs_corpus.py STAGES.jsonl HTTPD_OVERRIDES.yaml OUT_DIR [ID_PREFIX]

STAGES.jsonl is the output of ftw_dump (exact request bytes as go-ftw sends
them). One transaction file is written per stage:
OUT_DIR/<rule_id>/crs-<rule_id>-<test_id>-<stage>.json.

Responses: the CRS test backend (albedo) answers POST /reflect with the
response described by the JSON request body ({"status", "headers", "body",
"encodedBody"}); that is emulated here. Every other request gets albedo's
plain 200 response. The Content-Type that Go's net/http would sniff is
approximated (text/html for bodies starting with an HTML tag, else
text/plain). Expected outputs (`expect`) come from the test, with the httpd
(ModSecurity v2) overrides applied; they hold for the CRS test profile
(see `profile` below), not for arbitrary configurations.
"""

import base64
import json
import re
import sys
from pathlib import Path

import yaml

# Environment the expectations were produced in (tests/docker-compose.yml).
PROFILE = {
    "name": "crs-ftw-v4",
    "rule_engine": "DetectionOnly",
    "blocking_paranoia": 4,
    "arg_length": 400,
    "total_arg_length": 6400,
    "max_file_size": 64100,
    "combined_file_sizes": 65535,
    "crs_enable_test_marker": 1,
    "response_body_access": "On",
    "response_body_mime_types": "text/plain text/html text/xml application/json",
}

DEFAULT_RESPONSE = {"status": 200, "reason": "OK",
                    "headers": [["Content-Type", "text/plain; charset=utf-8"]], "body": ""}

REASONS = {200: "OK", 201: "Created", 204: "No Content", 301: "Moved Permanently", 302: "Found",
           400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found",
           500: "Internal Server Error", 502: "Bad Gateway", 503: "Service Unavailable"}


def sniff_content_type(body):
    head = body[:512].lstrip().lower()
    if re.match(rb"<(!doctype html|html|head|script|iframe|h1|div|font|table|a|style|title|b|body|br|p)[ >]",
                head):
        return "text/html; charset=utf-8"
    return "text/plain; charset=utf-8"


def reflect_response(raw):
    """Emulate albedo's /reflect endpoint; None if the request is not one."""
    line, _, rest = raw.partition(b"\r\n")
    parts = line.split(b" ")
    if len(parts) < 2 or not parts[1].startswith(b"/reflect"):
        return None, None
    body = rest.partition(b"\r\n\r\n")[2]
    try:
        spec = json.loads(body)
        assert isinstance(spec, dict)
    except Exception:
        return None, "reflect body is not a JSON object; default response used"
    status = int(spec.get("status", 200))
    headers = [[k, str(v)] for k, v in (spec.get("headers") or {}).items()]
    if "encodedBody" in spec:
        out_body = base64.b64decode(spec["encodedBody"])
    else:
        out_body = str(spec.get("body", "")).encode()
    if not any(k.lower() == "content-type" for k, _ in headers):
        headers.append(["Content-Type", sniff_content_type(out_body)])
    return {"status": status, "reason": REASONS.get(status, ""), "headers": headers,
            "body_b64": base64.b64encode(out_body).decode()}, None


def load_overrides(path):
    data = yaml.safe_load(Path(path).read_text()) or {}
    out = {}
    for o in data.get("test_overrides", []):
        ids = o.get("test_ids") or [None]
        for tid in ids:
            out[(o["rule_id"], tid)] = o
    return out


def main():
    stages_path, overrides_path, out_dir = sys.argv[1:4]
    prefix = sys.argv[4] if len(sys.argv) > 4 else "crs"   # transaction ids: PREFIX-rule-test-stage
    overrides = load_overrides(overrides_path)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    n = 0
    for line in open(stages_path):
        s = json.loads(line)
        raw = base64.b64decode(s["raw_b64"])
        resp, note = reflect_response(raw)
        expect = {"profile": PROFILE["name"], **s["output"]}
        ov = overrides.get((s["rule_id"], s["test_id"])) or overrides.get((s["rule_id"], None))
        if ov:
            expect.update(ov.get("output", {}))
            expect["override_reason"] = ov.get("reason")
        tx_id = "%s-%d-%d-%d" % (prefix, s["rule_id"], s["test_id"], s["stage"])
        tx = {
            "id": tx_id,
            "request": {"raw_b64": s["raw_b64"]},
            "response": resp or DEFAULT_RESPONSE,
            "meta": {"source": "coreruleset v4.30.0 tests/regression/tests/" + s["file"],
                     "rule_id": s["rule_id"], "test_id": s["test_id"], "stage": s["stage"],
                     "desc": s.get("desc", ""), "built_by": "go-ftw v2.3.0 BuildRequest"},
            "expect": expect,
        }
        if note:
            tx["meta"]["note"] = note
        if s.get("error"):
            tx["meta"]["build_error"] = s["error"]
        d = out / str(s["rule_id"])
        d.mkdir(parents=True, exist_ok=True)
        (d / (tx_id + ".json")).write_text(json.dumps(tx, indent=1) + "\n")
        n += 1
    (out / "profile.json").write_text(json.dumps(PROFILE, indent=1) + "\n")
    print("wrote %d transactions to %s" % (n, out))


if __name__ == "__main__":
    main()
