# ref: reference implementation of the ModSecurity semantics

`core.py` is Algorithm 1 of `ModSecurity_sem.pdf`. It is parameterized by a
spec revision:

- `REV0`: the document as written. Where it is silent about a construct
  (engine mode, skip/skipAfter) the construct is ignored with a warning;
  where it has nothing to map it to (`allow:request`, run-time `ctl`) the
  policy is Unsupported.

- `REV4` (`spec/semantics-rev4.typ`): Algorithm 1 of the original document
  with three changed calls (named values, macros in the pattern, Apply sees
  the match); everything else the CRS needs is compiled away by
  `specialize.py` for the policy's fixed configuration (paranoia level,
  engine mode). `compile_policy(..., full=True)` produces the translation's
  input: the policy with markers, skips, run-time `ctl` and the engine mode.
  REV4 is compared on the verdict and the sequence of matched rules only
  (`diff/compare.py compare_projected`; offline.py reports `equal-projected`),
  and runs only modeled, not trace-guided. `tools/rev4_sites.py` reports what
  the translation does to a policy.

Each of REV4's changes is a flag of `Spec`, so that its necessity stays
demonstrable: switch one flag off and the cases that need it diverge. A spec
name can do this directly: `rev4-capture_effect`.

The auxiliary functions Parse, Transform and Match are abstract in the spec.
The reference has two ways of providing them:

- **Modeled** (spec names `rev0`, `rev4`): the reference computes
  them itself, from ports of the corresponding v2 code (below).
- **Trace-guided** (spec name `rev0+oracle`, `oracle.py`): they are
  replayed from v2's structured trace of the same transaction. The
  comparison then checks only the core semantics and Apply.

| File | Role |
|---|---|
| `core.py` | Translation SecLang policy → model `(C1..C4)`; `admit` (Algorithm 1); Apply (setvar, ctl, captures) |
| `specialize.py` | `REV4`'s translation for a fixed configuration: static evaluation of flow control, guards for skips and `ctl` removal, engine mode, body rejection, `MATCHED_VARS` resets, pruning |
| `model.py` | Transaction t and **Parse**: the request as httpd hands it over (merged headers, path normalized and decoded from phase 2), arguments, cookies, variables (re_variables.c, msc_parsers.c) |
| `body.py` | Request body reading (msc_reqbody.c): processor choice, limits, REQBODY_ERROR, engine rejection |
| `jsonbody.py` | JSON processor (msc_json.c) on libyajl |
| `xmlbody.py` | XML processor and `XML:` XPath variable (msc_xml.c) on libxml2 |
| `multipart.py` | multipart/form-data processor (msc_multipart.c), ported, with the MULTIPART_* flags and FILES |
| `functions.py` | **Transform** (with multiMatch and v2's "changed" flags) and **Match** (operators), macro expansion |
| `tfns.py` | The transformations of re_tfns.c / msc_util.c, ported byte for byte |
| `acmp.py` | `@pm`/`@pmFromFile`: v2's Aho-Corasick matcher (acmp.c), ported |
| `pcre.py` | ctypes binding to libpcre2-8, with v2's compile flags and match limits |
| `libinjection.py` | ctypes binding to libinjection (`@detectSQLi`, `@detectXSS`) |
| `oracle.py` | Trace-guided Parse/Transform/Match |
| `run_ref.py` | CLI: `run_ref.py --policy DIR --out DIR --spec rev4 TX.json...` |
| `test_ref.py` | Offline differential test against recorded v2 traces (`diff/fixtures`) |
| `test_functions.py` | Unit tests of the v2 quirks the ports reproduce |

## Native libraries

Where v2 delegates to a library, the reference calls the same library
rather than reimplementing it:
- **System libraries:** libpcre2-8, libxml2 and libyajl. The harness image
  has PCRE2 10.46, libxml2 2.9.14 and yajl 2.1.0.
- **libinjection:** built from the sources v2.9.15 links (its submodule, at a
  pinned commit) by `tools/build-libinjection.sh`, in a container without
  network. Without it, `@detectSQLi` and `@detectXSS` are Unsupported.

## Not modeled

Constructs outside the modeled subset raise `Unsupported` instead of being
approximated. The CRS and CSIC runs do not need any of them, except where
v2 itself is undefined (the last item).
- **Not implemented:**
  - variables such as FULL_REQUEST, FILES_TMPNAMES and the persistent
    collections (`initcol`, `setvar` outside TX)
  - `t:base64DecodeExt`, `@fuzzyHash`, `@inspectFile`, `@rbl`, `@geoLookup`,
    `@verifyCC` and similar
- **Settings and actions not modeled:**
  - `SecCookieFormat 1`, `SecParseXmlIntoArgs`, `SecXmlExternalEntity On`
  - `ctl:requestBodyLimit`
  - a request body cut by ProcessPartial
- **Depends on how httpd chunks the body:** an XML body that is not well
  formed and arrives in more than one chunk.
- **v2 itself is undefined:** MATCHED_VARS values with a NUL byte, where v2
  copies them with `apr_pstrndup` but keeps their length, and so reads
  uninitialized memory.

## Differential runs

```sh
python3 tools/make_stage_a.py                   # (re)generate rulesets/stage-a
python3 tools/stage_a.py rulesets/stage-a       # v2 harness vs ref, rev0 and rev4
python3 tools/stage_a.py --v2-regression corpus/external/v2-regression-2.9.15
python3 -m unittest ref/test_ref.py ref/test_functions.py   # offline

# CRS: run v2 once and keep its traces, then iterate on the reference offline
python3 tools/stage_a.py --policy rulesets/generated/crs-v4.30.0-ftw --summary --compact \
    --save-traces --specs rev4 --out results/sb-crs $(find corpus/external/crs-v4.30.0 -name '*.json')
python3 tools/offline.py --specs rev4 --policy rulesets/generated/crs-v4.30.0-ftw \
    --traces results/sb-crs/v2-traces corpus/external/crs-v4.30.0
```

`diff/normalize.py` turns a harness-v2 result into the common trace format.
`diff/compare.py` compares two traces at five levels:
- **L0:** the verdict
- **L1:** TX state per phase (ModSecurity's real snapshot when the
  structured trace is available)
- **L2:** the sequence of rule evaluations and allow events
- **L3:** the sequence of effects
- **L4:** every operator execution: variable, transformed value, match

It also reports the first divergence.
