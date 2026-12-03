#!/usr/bin/env python3
"""Convert the CSIC 2010 HTTP dataset into canonical transactions.

    csic_corpus.py CSIC_DIR OUT_DIR [--every N]

CSIC_DIR holds normalTrafficTest.txt and anomalousTrafficTest.txt (see
tools/fetch-third-party.sh). Each request in those files is a CRLF head,
an empty line and Content-Length bytes of body, followed by a bare LF.
Requests are written unchanged (raw bytes) to
OUT_DIR/{normal,anomalous}/csic-<label>-<n>.json, with the dataset label in
meta. --every N keeps every N-th request (a deterministic sample). Responses
are the harness default (the dataset has none).
"""

import argparse
import base64
import json
import re
from pathlib import Path


def requests(data):
    i, n = 0, len(data)
    while i < n:
        while i < n and data[i:i + 1] in (b"\n", b"\r"):
            i += 1
        if i >= n:
            break
        end = data.find(b"\r\n\r\n", i)
        if end < 0:
            break
        head = data[i:end + 4]
        m = re.search(rb"\r\nContent-Length:\s*(\d+)", head, re.I)
        length = int(m.group(1)) if m else 0
        body = data[end + 4:end + 4 + length]
        yield head + body
        i = end + 4 + length


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("csic_dir")
    ap.add_argument("out_dir")
    ap.add_argument("--every", type=int, default=1)
    a = ap.parse_args()
    for label, fname in (("normal", "normalTrafficTest.txt"), ("anomalous", "anomalousTrafficTest.txt")):
        data = (Path(a.csic_dir) / fname).read_bytes()
        out = Path(a.out_dir) / label
        out.mkdir(parents=True, exist_ok=True)
        kept = 0
        for k, raw in enumerate(requests(data)):
            if k % a.every:
                continue
            tx = {"id": "csic-%s-%05d" % (label, k),
                  "request": {"raw_b64": base64.b64encode(raw).decode()},
                  "meta": {"source": "CSIC 2010 %s, request %d" % (fname, k), "label": label}}
            (out / ("%s.json" % tx["id"])).write_text(json.dumps(tx) + "\n")
            kept += 1
        print("%s: %d requests written (every %d)" % (label, kept, a.every))


if __name__ == "__main__":
    main()
