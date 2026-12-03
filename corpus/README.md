# Corpus: canonical transaction format

One JSON file per transaction:

```json
{"id": "unique-id",
 "request":  {"method": "POST", "uri": "/login?x=1", "version": "HTTP/1.1",
              "headers": [["Host", "localhost"], ["Content-Type", "application/x-www-form-urlencoded"]],
              "body": "user=x&pw=y"},
 "response": {"status": 200, "reason": "OK",
              "headers": [["Content-Type", "text/html"]],
              "body": "<p>hi</p>"}}
```

* Headers are ordered lists, and duplicate names are allowed.
* `body_b64` may be used instead of `body`. For exact bytes on the wire, the
  request can instead be given as `raw` (latin-1) or `raw_b64`.
* `Content-Length` is added to a request (if it has a body) or a response when
  neither `Content-Length` nor `Transfer-Encoding` is present.
* `response` is optional (default: `200 OK`, `text/html`, body `ok`).

Directories: `smoke/` and `probe/` are milestone-1 harness checks. Converters
for go-ftw, v2 regression tests and CSIC 2010 come in milestone 2.

## External corpora (generated, git-ignored)

`tools/build-corpus.sh` fetches the pinned sources (`tools/fetch-third-party.sh`)
and writes:

| Directory | Source | Content |
|---|---|---|
| `external/v2-regression-2.9.15/` | ModSecurity v2.9.15 `tests/regression/**/*.t` | 307 cases. Each case is a directory with `policy.conf` + `tx.json` (and `expect`); run them with `harness-v2/run_v2_regression.py` |
| `external/crs-v4.30.0/<rule>/` | CRS v4.30.0 `tests/regression/tests` (go-ftw) | 5199 transactions, one per stage. `expect` holds the go-ftw output with the httpd overrides applied, valid for the CRS test profile (`profile.json`) |
| `external/csic2010/{normal,anomalous}/` | CSIC 2010 HTTP dataset, test sets (archived copy, checksummed) | every 15th request: 2400 normal, 1671 anomalous; raw bytes, label in `meta.label` |

How they are built:

- **v2 tests are Perl.** `tools/converters/dump_v2_tests.pl` evaluates them, with
  the runner's helpers stubbed, in a `perl` container without network.
  `v2_regression_corpus.py` then adapts them to the harness. Every adaptation
  is listed in `meta.adaptations`: logging directives removed, LWP request
  serialization, test-server responses (htdocs + `Last-Modified`), proxy
  targets pointed at the replay backend. Tests the harness cannot check carry
  `expect.skip_reason` (Lua, ssdeep, GeoIP, chroot, logging directives).
- **CRS requests are built by go-ftw itself.** `tools/converters/ftw_dump`
  calls go-ftw v2.3.0's loader and `BuildRequest`, the version CRS CI pins, so
  the bytes are the real ones: header order, auto-completed headers, encoded
  form data. `crs_corpus.py` emulates the albedo backend's `/reflect` endpoint
  for response tests.

Current status: the v2 regression suite has **277 passing, 0 failing**; the
other 30 are skipped with a reason or have no request.
