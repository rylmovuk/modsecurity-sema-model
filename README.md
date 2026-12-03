# ModSecurity Semantics Model

A formally specified model approximating the semantics of ModSecurity, and a reference implementation in Python.

The goal is to model the behavior of ModSecurity with the OWASP Core Rule Set.
The same policies and traffic go to an instrumented ModSecurity (v2 first, then v3) and to a reference implementation of the spec. Their traces are compared, and the spec and the reference are revised until they agree.

## Directories

| Directory | Purpose |
|---|---|
| `spec/` | The results: the revised spec (referred to elswere as **"rev4"**; in `semantics.typ`) and the CRS rules that need the changes (`affected-rules.*`) |
| `harness-v2/` | Instrumented ModSecurity v2.9.15: Docker image with Apache httpd + mod_security2 + a structured-trace patch, a replay backend, and the client that runs a policy over transactions |
| `harness-v3/` | Instrumented libmodsecurity v3.0.17: Docker image with a C++ driver making a connector's API calls, its trace patch, and the client. Its traces use v2's events, so both engines compare |
| `policy/` | SecLang parser that reads a configuration the way Apache and mod_security2 do and yields v2's per-phase rule chains |
| `ref/` | Reference implementation of the spec (`core.py` is Algorithm 1), parameterized by spec revision (`rev0`, `rev4`), with ports of v2's Parse/Transform/Match code or replay of them from v2's trace (`oracle.py`) |
| `diff/` | Trace normalization, per-level comparison (verdict, TX state, rule evaluations, effects), Markdown reports and a delta-debugging minimizer for divergent cases |
| `corpus/` | Transactions in the canonical JSON format: harness checks in `smoke/` and `probe/`; external corpora (v2 regression tests, CRS go-ftw tests, CSIC 2010) are generated into `external/` |
| `rulesets/` | Policies: `micro/` for harness checks, `stage-a/` with one micro-policy per construct or hypothesis (each with its transactions in `tx/`), and `generated/` with CRS configurations |
| `tools/` | Scripts that drive the stages: fetching and converting third-party data (`converters/`), generating policies and trace patches, the differential runners (`stage_a.py`, `offline.py`, `compare_engines.py`), the stage shell scripts and `check.sh` for all checks |

### Generated, git-ignored

| Directory | Content | Made by |
|---|---|---|
| `third_party/` | Pinned sources (ModSecurity v2/v3, CRS v4 and v3.3, go-ftw, CSIC 2010, …), their converted tests and built helpers such as `libinjection.so`. Untrusted data: read and convert, never execute on the host | `tools/fetch-third-party.sh`, `tools/build-*.sh` |
| `corpus/external/` | Converted external corpora | `tools/build-corpus.sh` |
| `rulesets/generated/` | CRS policy directories per version, engine mode and paranoia level | `tools/make_crs_policy.py` |
| `results/` | Run outputs: reports, saved engine traces, fuzzing logs, rev4 comparisons (`results/rev4/`) | `tools/stage_*.{py,sh}`, `tools/offline.py` |

The READMEs in `corpus/`, `diff/`, `harness-v2/`, `harness-v3/`, `policy/` and
`ref/` describe each part in detail.

## Running the checks

```sh
tools/check.sh            # offline tests and the reference against saved traces
tools/check.sh --docker   # plus the harness self-test and stage A on both engines
```
