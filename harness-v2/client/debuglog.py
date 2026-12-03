"""Parser for the ModSecurity v2 debug log (SecDebugLogLevel 9).

Turns the lines of one transaction into a list of trace events. This is the
milestone-1 trace source; the structured-trace patch (milestone 5) will
replace it where the debug log is lossy. Known gaps:
  * v2 logs no per-value match result: a value counts as matched only if it is
    followed by actions (setvar, interception, ...) before the next value.
    The `matched` field of a value event is therefore True/None, never False.
  * values are escaped by v2 (log_escape_nq) and decoded here best-effort.
Lines that are not recognized are kept as {"ev": "other"} events, so that new
message types can be spotted.
"""

import re

LINE_RE = re.compile(
    r"^\[(?P<ts>[^\]]+)\] \[(?P<srv>[^\]]*)\]\[rid#(?P<rid>[0-9a-f]+)\]"
    r"\[(?P<uri>.*?)\]\[(?P<lvl>\d)\] (?P<msg>.*)$"
)

PHASES = {
    "REQUEST_HEADERS": 1,
    "REQUEST_BODY": 2,
    "RESPONSE_HEADERS": 3,
    "RESPONSE_BODY": 4,
    "LOGGING": 5,
}

TX_START = re.compile(r"^Initialising transaction \(txid (?P<txid>[^)]+)\)\.$")


def unescape(s):
    """Undo v2's log escaping (\\xHH, \\", \\\\, \\n, ...) as far as possible."""
    out = bytearray()
    i = 0
    raw = s.encode("utf-8", "surrogateescape")
    simple = {ord("n"): b"\n", ord("r"): b"\r", ord("t"): b"\t",
              ord('"'): b'"', ord("\\"): b"\\", ord("0"): b"\0"}
    while i < len(raw):
        c = raw[i]
        if c == 0x5C and i + 1 < len(raw):
            n = raw[i + 1]
            if n == ord("x") and i + 3 < len(raw):
                try:
                    out.append(int(raw[i + 2:i + 4], 16))
                    i += 4
                    continue
                except ValueError:
                    pass
            if n in simple:
                out += simple[n]
                i += 2
                continue
        out.append(c)
        i += 1
    return out.decode("utf-8", "replace")


# (regex, handler) pairs; handler(match) -> event dict
PATTERNS = []


def pattern(rx):
    def deco(fn):
        # re.S: some values contain newlines (joined continuation lines)
        PATTERNS.append((re.compile(rx, re.S), fn))
        return fn
    return deco


@pattern(r'^Adding request argument \((?P<src>\w+)\): name "(?P<name>.*)", value "(?P<val>.*)"$')
def _arg(m):
    return {"ev": "arg", "source": m["src"], "name": unescape(m["name"]), "value": unescape(m["val"])}


@pattern(r"^Starting phase (?P<p>[A-Z_]+)\.$")
def _phase(m):
    return {"ev": "phase_start", "phase": PHASES.get(m["p"], m["p"])}


@pattern(r"^Skipping phase (?P<p>\d) (?P<why>.*)$")
def _phase_skip(m):
    return {"ev": "phase_skip", "phase": int(m["p"]), "reason": m["why"]}


@pattern(r"^Skipping phase (?P<p>[A-Z_]+) \((?P<why>.*)\)\.?$")
def _phase_skip_named(m):
    return {"ev": "phase_skip", "phase": PHASES.get(m["p"], m["p"]), "reason": m["why"]}


@pattern(r"^This phase consists of (?P<n>\d+) rule\(s\)\.$")
def _phase_rules(m):
    return {"ev": "phase_rules", "count": int(m["n"])}


@pattern(r'^Recipe: Invoking rule (?P<ptr>[0-9a-f]+);(?P<meta>.*)\.$')
def _invoke(m):
    meta = dict(re.findall(r'\[(\w+) "((?:[^"\\]|\\.)*)"\]', m["meta"]))
    return {"ev": "rule", "ptr": m["ptr"], "id": meta.get("id"),
            "file": meta.get("file"), "line": int(meta["line"]) if "line" in meta else None}


@pattern(r"^Rule (?P<ptr>[0-9a-f]+): (?P<text>Sec\w+ .*)$")
def _rule_text(m):
    return {"ev": "rule_text", "ptr": m["ptr"], "text": m["text"]}


@pattern(r'^Expanded "(?P<from>.*)" to "(?P<to>.*)"\.$')
def _expanded(m):
    return {"ev": "targets", "from": m["from"], "to": m["to"].split("|") if m["to"] else []}


@pattern(r'^T \((?P<n>-?\d+)\) (?P<name>\w+): "(?P<val>.*)"$')
def _transform(m):
    return {"ev": "transform", "n": int(m["n"]), "name": m["name"], "value": unescape(m["val"])}


@pattern(r'^Executing operator "(?P<op>[^"]*)" with param "(?P<param>.*)" against (?P<var>.*)\.$')
def _operator(m):
    return {"ev": "operator", "op": m["op"], "param": unescape(m["param"]), "var": m["var"]}


@pattern(r'^Target value: "(?P<val>.*)"$')
def _target(m):
    return {"ev": "value", "value": unescape(m["val"])}


@pattern(r'^Setting variable: (?P<expr>.*)$')
def _setvar(m):
    return {"ev": "setvar", "expr": unescape(m["expr"])}


@pattern(r'^Set variable "(?P<key>[^"]*)" to "(?P<val>.*)"\.$')
def _set(m):
    return {"ev": "effect", "op": "set", "key": m["key"], "value": unescape(m["val"])}


@pattern(r'^Unset variable "(?P<key>[^"]*)"\.$')
def _unset(m):
    return {"ev": "effect", "op": "unset", "key": m["key"]}


@pattern(r"^Rule returned (?P<rc>-?\d+)\.$")
def _returned(m):
    return {"ev": "rule_result", "rc": int(m["rc"])}


@pattern(r"^(?P<what>(?:No match|Match|Rule failed|Ruled failed)[^>]*)-> (?P<mode>.*)$")  # "Ruled": sic, re.c
def _mode(m):
    return {"ev": "mode", "what": m["what"].strip().rstrip(","), "mode": m["mode"].rstrip(".")}


@pattern(r"^(?P<msg>Skipping (?:after rule|rule).*)$")
def _skip(m):
    return {"ev": "skip", "msg": m["msg"]}


@pattern(r'^Current rule is id="(?P<id>.*)" \[chained (?P<c>\d)\] is trying to find the '
         r'SecMarker="(?P<marker>.*)" \[stater (?P<s>\d)\]$')
def _skip_over(m):
    return {"ev": "skipped_rule", "id": m["id"], "chained": m["c"] == "1",
            "marker": m["marker"], "starter": m["s"] == "1"}


@pattern(r'^Found rule (?P<ptr>[0-9a-f]+) id="(?P<id>.*)"\.$')
def _marker_found(m):
    return {"ev": "marker_found", "ptr": m["ptr"], "id": m["id"]}


@pattern(r'^Continuing execution after rule id="(?P<id>.*)"\.$')
def _skip_end(m):
    return {"ev": "skip_end", "id": m["id"]}


@pattern(r"^Resolved macro (?P<macro>%\{[^}]*\}) to: (?P<val>.*)$")
def _macro(m):
    return {"ev": "macro", "macro": m["macro"], "value": unescape(m["val"])}


# mod_security2.c perform_interception(): "Access denied with code N (phase P).",
# "... with connection close (phase P).", "... with redirection to URL using
# status N (phase P).", "... using proxy to (phase P) URL."
DENY_KINDS = [("with code", "deny"), ("with connection close", "drop"),
              ("with redirection to", "redirect"), ("using proxy to", "proxy")]


@pattern(r"^Access denied (?P<how>.*?) ?\(phase (?P<p>\d)\)(?P<rest>.*)$")
def _denied(m):
    code = re.search(r"(?:code|using status) (\d+)", m["how"])
    kind = next((k for prefix, k in DENY_KINDS if m["how"].startswith(prefix)), "deny")
    return {"ev": "intercept", "action": "deny", "kind": kind, "phase": int(m["p"]),
            "status": int(code.group(1)) if code else None, "how": m["how"],
            "id": _meta_id(m["rest"]), "msg": m["rest"]}


@pattern(r"^Access allowed \(phase (?P<p>\d)\)\. ?(?P<rest>.*)$")
def _allowed(m):
    return {"ev": "intercept", "action": "allow", "phase": int(m["p"]),
            "id": _meta_id(m["rest"]), "msg": m["rest"]}


@pattern(r"^Access to request allowed \(phase (?P<p>\d)\)\. ?(?P<rest>.*)$")
def _allowed_request(m):
    return {"ev": "intercept", "action": "allow:request", "phase": int(m["p"]),
            "id": _meta_id(m["rest"]), "msg": m["rest"]}


@pattern(r"^Access to phase allowed \(phase (?P<p>\d)\)\. ?(?P<rest>.*)$")
def _allowed_phase(m):
    return {"ev": "intercept", "action": "allow:phase", "phase": int(m["p"]),
            "id": _meta_id(m["rest"]), "msg": m["rest"]}


@pattern(r"^Warning\. (?P<rest>.*)$")
def _warning(m):
    return {"ev": "warning", "id": _meta_id(m["rest"]), "msg": m["rest"]}


@pattern(r"^Audit log: (?P<msg>.*)$")
def _audit(m):
    return {"ev": "tx_end", "msg": m["msg"]}


@pattern(r"^Added (?P<what>regex subexpression|phrase match) to (?P<key>TX\.\d+): (?P<val>.*)$")
def _capture(m):
    return {"ev": "effect", "op": "capture", "key": m["key"].lower(), "value": unescape(m["val"]),
            "via": m["what"]}


@pattern(r"^Setting env variable: (?P<expr>.*)$")
def _setenv(m):
    return {"ev": "setenv", "expr": unescape(m["expr"])}


@pattern(r'^Set env variable "(?P<key>[^"]*)" to: (?P<val>.*)$')
def _setenv_done(m):
    return {"ev": "effect", "op": "setenv", "key": m["key"], "value": unescape(m["val"])}


@pattern(r"^Failed to resolve macro (?P<macro>%\{[^}]*\}): (?P<why>.*)$")
def _macro_failed(m):
    return {"ev": "macro", "macro": m["macro"], "value": None, "error": m["why"]}


@pattern(r"^Rule (?P<ptr>[0-9a-f]+) \[id \"(?P<id>[^\"]*)\"\].* - Execution error - (?P<msg>.*)$")
def _exec_error(m):
    return {"ev": "operator_error", "id": m["id"], "msg": m["msg"]}


@pattern(r"^Skipping request argument, over limit \((?P<src>\w+)\): name \"(?P<name>.*)\", value \"(?P<val>.*)\"$")
def _arg_skipped(m):
    return {"ev": "arg_skipped", "source": m["src"], "name": unescape(m["name"]),
            "value": unescape(m["val"])}


@pattern(r"^Rule processing failed \((?P<rest>.*)\)\.$")
def _rule_failed(m):
    return {"ev": "rule_error", "msg": m["rest"]}


@pattern(r"^Operator error: (?P<msg>.*)$")
def _operator_error(m):
    return {"ev": "operator_error", "msg": m["msg"]}


@pattern(r"^Ctl: (?P<msg>.*)$")
def _ctl(m):
    return {"ev": "ctl", "msg": m["msg"]}


@pattern(r"^Not processing rule id=(?P<id>.*?): (?P<why>.*)$")
def _not_processing(m):
    return {"ev": "rule_removed", "id": m["id"], "reason": m["why"]}


@pattern(r"^Adding (?P<src>JSON|XML) argument '(?P<name>.*)' with value '(?P<val>.*)'$")
def _body_arg(m):
    return {"ev": "arg", "source": m["src"], "name": m["name"], "value": m["val"]}


@pattern(r'^Adding request cookie: name "(?P<name>.*)", value "(?P<val>.*)"$')
def _cookie(m):
    return {"ev": "cookie", "name": unescape(m["name"]), "value": unescape(m["val"])}


@pattern(r"^Processing disabled, skipping \((?P<hook>.*)\)\.$")
def _disabled(m):
    return {"ev": "engine_off", "hook": m["hook"]}


# Messages of the request-body processors (multipart, XML, JSON) and of
# persistent collections: kept with their text, grouped by subsystem.
@pattern(r"^(?P<msg>(?:Multipart|XML|JSON|New JSON|yajl|Request body|Not moving part|"
         r"Element |No declaration for element|ISSQL|IS_XSS|Failed to parse the XML).*)$")
def _bodyproc(m):
    return {"ev": "bodyproc", "msg": m["msg"]}


@pattern(r"^(?P<msg>(?:collection_|Deprecating variable|Asked to deprecate|"
         r"fetch_target_exception|Checking removal of rule|Creating collection|"
         r"Added collection|Setting default timeout|Set variable \".*\" value .* to collection).*)$")
def _misc_engine(m):
    return {"ev": "engine", "msg": m["msg"]}


# v2 formats each debug message into a 1024-byte buffer and the whole line
# (prefix + message + newline) into a 1256-byte one (apache2_util.c,
# msr_log). Longer messages are cut, lose their closing quote and, when the
# line buffer overflows, their newline: the next record is then glued onto
# the same physical line. split_transactions() separates glued records and
# marks the cut one with TRUNCATED; these fallbacks run after the exact
# patterns above.
TRUNCATED = "\x00"   # never appears in the log itself (v2 escapes NUL)
MAX_MSG = 1023       # message buffer size - 1
RECORD_START = re.compile(r"\[\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2}\.\d{6} [+-]\d{4}\] \[")


def is_truncated(msg):
    return msg.endswith(TRUNCATED)


@pattern(r'^Target value: "(?P<val>.*)$')
def _target_truncated(m):
    return {"ev": "value", "value": unescape(m["val"]), "truncated": True}


@pattern(r'^T \((?P<n>-?\d+)\) (?P<name>\w+): "(?P<val>.*)$')
def _transform_truncated(m):
    return {"ev": "transform", "n": int(m["n"]), "name": m["name"], "value": unescape(m["val"]),
            "truncated": True}


@pattern(r'^Expanded "(?P<from>.*?)" to "(?P<to>.*)$')
def _expanded_truncated(m):
    return {"ev": "targets", "from": m["from"], "to": m["to"].split("|"), "truncated": True}


@pattern(r"^Value (?P<v>\d+) in (?P<var>.*) outside range: (?P<range>.*)$")
def _byte_range(m):
    return {"ev": "operator_detail", "op": "validateByteRange", "var": m["var"],
            "msg": m.group(0)}


@pattern(r'^Executing operator "(?P<op>[^"]*)" with param "(?P<param>.*)$')
def _operator_truncated(m):
    # The target name comes after the (long) parameter and is lost.
    return {"ev": "operator", "op": m["op"], "param": unescape(m["param"]), "var": None,
            "truncated": True}


@pattern(r'^Adding request argument \((?P<src>\w+)\): name "(?P<rest>.*)$')
def _arg_truncated(m):
    name, sep, val = m["rest"].partition('", value "')
    return {"ev": "arg", "source": m["src"], "name": unescape(name),
            "value": unescape(val) if sep else None, "truncated": True}


# Pure noise at level 4/9 that carries no semantic information.
NOISE = re.compile(
    r"^(Transformation completed in|Operator completed in|Output filter: |Hook insert_|"
    r"Content Injection: |Recording persistent data took|Initialising logging|"
    r"Transaction context created|Context created after request failure|"
    r"Second phase starting|Input filter: |Recorded original collection variable|"
    r"Relative change: |Original collection variable: |Garbage collection took |Ignoring regex captures since |"
    r"Content.Injection )"
)


def _meta_id(rest):
    m = re.search(r'\[id "([^"]*)"\]', rest)
    return m.group(1) if m else None


def parse_line(line):
    m = LINE_RE.match(line.rstrip("\n"))
    if not m:
        return None
    return int(m["lvl"]), m["msg"]


def split_transactions(lines):
    """Group debug-log lines into transactions: {txid: [ (lvl, msg), ... ]}."""
    txs, order, cur = {}, [], None
    physical = []
    for line in lines:
        starts = [m.start() for m in RECORD_START.finditer(line) if m.start() > 0]
        if not starts:
            physical.append(line)
            continue
        bounds = [0] + starts + [len(line)]
        for a, b in zip(bounds, bounds[1:]):
            physical.append(line[a:b] + (TRUNCATED if b < len(line) else ""))
    for line in physical:
        p = parse_line(line)
        if p is None:
            # v2 does not escape newlines in some messages (e.g. argument
            # values): a line without the log prefix continues the previous one.
            if cur is not None and txs[cur]:
                lvl, msg = txs[cur][-1]
                txs[cur][-1] = (lvl, msg + "\n" + line.rstrip("\n"))
            continue
        lvl, msg = p
        if len(msg) >= MAX_MSG and not is_truncated(msg):
            msg += TRUNCATED   # cut at the message buffer, newline kept
        m = TX_START.match(msg)
        if m:
            cur = m["txid"]
            txs[cur] = []
            order.append(cur)
        if cur is not None:
            txs[cur].append((lvl, msg))
    return order, txs


def events(tx_lines, keep_noise=False):
    """Convert the (lvl, msg) lines of one transaction into trace events."""
    out = []
    for lvl, msg in tx_lines:
        truncated = is_truncated(msg)
        if truncated:
            msg = msg[:-1]
        n = len(out)
        _event(out, lvl, msg, keep_noise)
        if truncated and len(out) > n:
            out[-1]["truncated"] = True
    _infer_matches(out)
    return out


def _event(out, lvl, msg, keep_noise):
    m = TX_START.match(msg)
    if m:
        out.append({"ev": "tx_start", "txid": m["txid"]})
        return
    for rx, fn in PATTERNS:
        mm = rx.match(msg)
        if mm:
            out.append(fn(mm))
            return
    if NOISE.match(msg):
        if keep_noise:
            out.append({"ev": "noise", "msg": msg})
    else:
        out.append({"ev": "other", "lvl": lvl, "msg": msg})


def _infer_matches(evs):
    """Mark a value event as matched if actions follow it before the next value."""
    last_value = None
    for e in evs:
        if e["ev"] == "value":
            e["matched"] = None
            last_value = e
        elif e["ev"] in ("setvar", "setenv", "effect", "intercept", "warning") and last_value is not None:
            last_value["matched"] = True
        elif e["ev"] in ("rule", "rule_result", "phase_start"):
            last_value = None


def verdict(evs):
    """L0 verdict from the trace: first interception, or pass-through."""
    for e in evs:
        if e["ev"] == "intercept":
            return {"decision": e["action"], "phase": e["phase"], "rule_id": e.get("id"),
                    "status": e.get("status")}
    return {"decision": "pass", "phase": None, "rule_id": None, "status": None}


def is_complete(tx_lines):
    """True once the logging phase has written its audit-log line."""
    seen_logging = False
    for _, msg in tx_lines:
        if msg == "Starting phase LOGGING.":
            seen_logging = True
        elif seen_logging and msg.startswith("Audit log: "):
            return True
    return False
