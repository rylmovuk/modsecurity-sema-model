# harness-v2: instrumented ModSecurity v2

Apache httpd 2.4.69 + mod_security2 **v2.9.15** (commit `151074ac`, PCRE2 10.46,
libxml2, YAJL) + a replay backend, all in one pinned Docker image.

```
client (host) --raw bytes--> Apache:8080 + mod_security2 --mod_proxy--> replay backend:8081
      \------------------- control: PUT /response, GET /last -------------------> :8082
```

* The **replay backend** answers with the canned response of the current
  transaction, which the client loads beforehand through the control port.
  Requests are not tagged. `GET /last` tells whether the request reached the
  backend, i.e. got past phases 1–2.
* The policy directory is mounted at `/policy` and its `*.conf` files are included
  after `conf/modsecurity-base.conf`. That file holds **only harness settings**:
  debug log level 9, an audit log entry for every transaction (parts ABCEFHKZ),
  and scratch dirs. Everything that affects rule processing stays at v2's
  default unless the policy sets it, and v2's default `SecRuleEngine` is
  **Off**. A policy must not change `SecDebugLog*`/`SecAuditEngine`, which the
  client relies on.
* Readiness is a full HTTP exchange, because docker-proxy accepts connections
  before httpd listens. It goes to a second listener (8079) whose virtual
  host has ModSecurity off, so that the readiness check works even when the
  policy denies or drops every request. A request that httpd rejects before ModSecurity sees
  it (e.g. a 400 for a malformed request line) is reported as
  `reached_modsecurity: false`. Malformed test requests may be answered or
  reset early; that is recorded in `client_error`.
* httpd runs as the host user, so the logs in `<out>/_logs/` belong to you.

## Usage

```sh
docker build -t modsec-v2-harness:2.9.15 harness-v2          # once
python3 harness-v2/client/run_v2.py --policy rulesets/micro/smoke \
        --out results/smoke corpus/smoke/*.json
python3 harness-v2/selftest.py                                # milestone-1 check
python3 harness-v2/run_v2_regression.py --jobs 8 corpus/external/v2-regression-2.9.15
```

`<out>/<id>.json` per transaction: L0 `verdict`, Apache's HTTP response,
`backend` (reached + raw request as forwarded), parsed trace `events`, raw
`debug_log` lines. `<out>/run.json`: image id, policy hash, summary.
`<out>/_logs/`: full debug, audit and access logs.

## Structured trace (`patches/0001-structured-trace.patch`)

The image is built with a small patch to ModSecurity. It writes one JSON
object per line to `$MODSEC_TRACE_FILE`, which the client sets to
`/logs/trace.jsonl`. Each object carries the transaction id. The events:

- **Phases:** `phase_start`; `phase_end`, with a snapshot of the TX collection.
- **Rules:** `rule` (file, line, id) and `rule_result` (rc).
- **Values:** `value`, one per operator execution, with v2's full variable
  name, the *transformed* value, the operator's rc and its negation.
- **Effects:** `effect`; `setvar` set/unset, and TX writes by operators:
  captures and the PCRE-limit flag.
- **Interceptions:** `intercept`, with the action, status and phase.
- **Engine rejections:** `reject` when ModSecurity itself answers with an
  error: `request_body` (body too large with Reject, or a fatal parser
  error; phase 2 is not run) or `error_response` (output-filter error
  document).

`value` events carry both the full name v2 reports (`var`, e.g.
`XML://@*`) and its internal variable name (`name`, e.g. `XML`). Effects
of the operators include captures written by `msc_util.c
set_match_to_tx(_safe)`, used by every capturing operator except `@rx`.

The debug-log level is configurable (`MODSEC_DEBUG_LEVEL`, default 9; the
client needs at least 4): `Harness(..., debug_level=4, compact=True)` keeps
large runs small, with the structured trace carrying the details.

Strings are complete (never truncated) and lossless: every byte ≥ 0x7f
becomes `\u00XX`, so encoding the string as latin-1 gives v2's bytes back.

`tools/gen_trace_patch.py` regenerates the patch from the pristine source,
anchoring each one-line insertion on a statement and checking how often that
statement occurs. `--check` verifies that the committed patch is current.
`run_v2.py` attaches a transaction's events as `"trace"`, and
`diff/normalize.py` prefers them to the debug log.

On 322 CRS transactions:
- every transaction has a trace;
- the rule results are identical to the debug log's;
- values of up to 64,005 bytes arrive complete, where the debug log cut
  63,713 records;
- the trace is 24 MB against 131 MB of debug log.

## Trace events from the debug log (`client/debuglog.py`)

- **Transaction and phases:** `tx_start`, `phase_start`, `phase_rules`,
  `phase_skip`, `tx_end`, `engine_off`.
- **Parsed input:** `arg` (with source: QUERY_STRING, BODY, JSON, XML),
  `arg_skipped`, `cookie`, `bodyproc` (multipart/XML/JSON parser messages).
- **Rule evaluation:** `rule` (id, file, line; chained rules have no id),
  `rule_text`, `targets`, `transform`, `operator`, `value` (+ inferred
  `matched`), `operator_detail`, `macro`.
- **Effects:** `setvar`, `setenv`, `effect` (set / unset / capture into
  TX:0-9 / setenv), `ctl`.
- **Control flow:** `rule_result`, `mode` (NEXT_RULE / NEXT_CHAIN /
  returning, also after a rule failed), `skip`, `skipped_rule`,
  `marker_found`, `skip_end`, `rule_removed` (by ctl).
- **Outcomes:** `warning`, `intercept` (deny with `kind` deny / drop /
  redirect / proxy; allow / allow:request / allow:phase).
- **Errors:** `rule_error`, `operator_error`.
- **Other:** `engine` (persistent collections etc.).

Lines that are not recognized become `other`, and the self-test fails on
them. On 325 CRS transactions (2.46M events) there are 4; on the v2
regression suite there are none.

Limitations of the debug log (the reason for the structured trace):
- **Long records are cut.** v2 formats each message into 1024 bytes and each
  line into 1256 bytes (`apache2_util.c`). Cut records are marked
  `truncated: true`; when the newline is lost the next record is glued on, and
  the parser splits it off again. A cut `operator` line loses its target name.
- **No per-value match result,** so `matched` is only `true` or `null`.
- **No TX snapshots.**
- **Values are escaped by v2,** and the parser decodes them best-effort.

`patches/*.patch` are applied at build time.
