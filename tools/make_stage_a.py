#!/usr/bin/env python3
"""Generate the stage-A micro-policies: rulesets/stage-a/<case>/{policy.conf, tx/*.json}.

Each case isolates one construct of Algorithm 1 or one hypothesis of the
plan (PLAN.md section 8). The case comment says what is being tested. Run them
with tools/stage_a.py rulesets/stage-a.
"""

import json
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "rulesets" / "stage-a"

ENGINE = """SecRuleEngine {engine}
SecRequestBodyAccess On
SecResponseBodyAccess On
SecResponseBodyMimeType text/plain text/html
"""

H = [["Host", "localhost"], ["User-Agent", "stage-a"], ["Accept", "*/*"]]


def get(tx_id, query="", headers=None, response=None):
    t = {"id": tx_id, "request": {"method": "GET", "uri": "/" + ("?" + query if query else ""),
                                   "headers": H + (headers or [])}}
    if response:
        t["response"] = response
    return t


def post(tx_id, body, query=""):
    return {"id": tx_id, "request": {"method": "POST", "uri": "/form" + ("?" + query if query else ""),
                                     "headers": H + [["Content-Type", "application/x-www-form-urlencoded"]],
                                     "body": body}}


def resp(status=200, body="ok", ctype="text/html"):
    return {"status": status, "reason": "OK" if status == 200 else "Error",
            "headers": [["Content-Type", ctype]], "body": body}


CASES = {}


FILES = {}


def case(name, comment, rules, txs, engine="On", files=None):
    CASES[name] = (comment, ENGINE.format(engine=engine) + "\n" + rules.strip() + "\n", txs)
    FILES[name] = files or {}


# --------------------------------------------------------------- core

case("01-chain-lengths",
     "Chains of length 1-3: the action fires only if every rule matches.",
     """
SecRule ARGS:a "@streq 1" "id:101,phase:1,deny,status:403"
SecRule ARGS:b "@streq 1" "id:102,phase:1,deny,status:403,chain"
    SecRule ARGS:c "@streq 1"
SecRule ARGS:d "@streq 1" "id:103,phase:1,deny,status:403,chain"
    SecRule ARGS:e "@streq 1" "chain"
    SecRule ARGS:f "@streq 1"
""", [get("none", "x=1"), get("len1", "a=1"), get("len2-full", "b=1&c=1"), get("len2-first-only", "b=1&c=2"),
      get("len3-full", "d=1&e=1&f=1"), get("len3-two", "d=1&e=1&f=2"), get("len3-not-first", "d=2&e=1&f=1")])

case("02-effects-per-value",
     "Effects apply once per matching value (Alg. 1 l.17); a later rule reads the count.",
     """
SecRule ARGS "@rx x" "id:201,phase:1,pass,nolog,setvar:tx.n=+1"
SecRule TX:n "@eq 3" "id:202,phase:1,deny,status:403"
""", [get("three", "a=x&b=x&c=x"), get("two", "a=x&b=x&c=y"), get("none", "a=y")])

case("03-effects-persist-after-chain-failure",
     "Effects of earlier chain rules are not undone when a later rule fails.",
     """
SecRule ARGS:a "@streq 1" "id:301,phase:1,pass,nolog,setvar:tx.s=+1,chain"
    SecRule ARGS:b "@streq 1" "setvar:tx.t=+1"
SecRule TX:s "@eq 1" "id:302,phase:1,deny,status:403"
""", [get("chain-fails", "a=1&b=2"), get("chain-ok", "a=1&b=1"), get("starter-fails", "a=2&b=1")])

case("04-last-rule-early-stop",
     "The last rule of a deny chain stops at its first matching value (Alg. 1 l.18-20).",
     """
SecRule ARGS "@rx x" "id:401,phase:1,deny,status:403,setvar:tx.n=+1"
""", [get("two-matches", "a=y&b=x&c=x"), get("one-match", "a=x")])

case("05-allowphase",
     "allow:phase stops the current phase (also the remaining values of the rule); "
     "later phases run and see the state.",
     """
SecRule ARGS "@rx x" "id:501,phase:1,allow:phase,setvar:tx.n=+1"
SecRule ARGS "@rx x" "id:502,phase:1,deny,status:403"
SecRule TX:n "@eq 1" "id:503,phase:2,deny,status:403"
SecRule TX:n "@eq 2" "id:504,phase:2,deny,status:401"
""", [get("two-values", "a=x&b=x"), get("one-value", "a=x&b=y"), get("no-match", "a=y")])

case("06-allow",
     "allow ends rule processing for the whole transaction.",
     """
SecRule ARGS:a "@streq 1" "id:601,phase:1,allow"
SecRule ARGS:a "@streq 1" "id:602,phase:1,deny,status:403"
SecRule ARGS:a "@streq 1" "id:603,phase:2,deny,status:403"
SecRule RESPONSE_STATUS "@eq 200" "id:604,phase:3,deny,status:403"
SecRule ARGS:b "@streq 1" "id:605,phase:2,allow"
SecRule RESPONSE_STATUS "@eq 200" "id:606,phase:3,setvar:tx.p3=1"
SecRule RESPONSE_BODY "@contains ok" "id:607,phase:4,deny,status:403"
""", [get("allow-p1", "a=1"), get("allow-p2", "b=1"), get("none", "c=1")])

case("07-deny-each-phase",
     "deny in each of the four phases; the response phases see the response.",
     """
SecRule ARGS:p "@streq 1" "id:701,phase:1,deny,status:403"
SecRule ARGS:p "@streq 2" "id:702,phase:2,deny,status:403"
SecRule ARGS:p "@streq 3" "id:703,phase:3,chain,deny,status:403"
    SecRule RESPONSE_STATUS "@eq 200"
SecRule ARGS:p "@streq 4" "id:704,phase:4,chain,deny,status:403"
    SecRule RESPONSE_BODY "@contains secret"
""", [get("p1", "p=1"), get("p2", "p=2"), get("p3", "p=3"),
      get("p4", "p=4", response=resp(body="the secret page")),
      get("p4-not-in-body", "p=4"), get("none", "p=5")])

case("08-pass-last-rule-all-values",
     "With pass, the last rule keeps matching and applying effects for every value.",
     """
SecRule ARGS "@rx x" "id:801,phase:1,pass,nolog,chain"
    SecRule ARGS "@rx x" "setvar:tx.n=+1"
SecRule TX:n "@eq 4" "id:802,phase:1,deny,status:403"
""", [get("two-two", "a=x&b=x"), get("one", "a=x&b=y")])

case("09-allow-request",
     "allow:request skips phase 2 only; the response phases run (not in rev0).",
     """
SecRule ARGS:a "@streq 1" "id:901,phase:1,allow:request"
SecRule ARGS:a "@streq 1" "id:902,phase:2,deny,status:403"
SecRule ARGS:a "@streq 1" "id:903,phase:3,deny,status:401"
""", [get("allowed", "a=1"), get("none", "a=2")])

case("10-detection-only",
     "Hypothesis 3: in DetectionOnly nothing is intercepted, allow included; effects apply.",
     """
SecRule ARGS:a "@streq 1" "id:1001,phase:1,allow,setvar:tx.x=1"
SecRule ARGS:a "@streq 1" "id:1002,phase:1,deny,status:403,setvar:tx.y=1"
SecRule ARGS "@rx 1" "id:1003,phase:2,deny,status:403,setvar:tx.n=+1"
SecRule TX:y "@eq 1" "id:1004,phase:3,deny,status:403"
""", [get("both", "a=1&b=1"), get("none", "a=2")], engine="DetectionOnly")

case("11-skipafter",
     "Hypothesis 4: skip/skipAfter (flow control) is not in the spec.",
     """
SecRule ARGS:k "@streq 1" "id:1101,phase:1,pass,nolog,skipAfter:END-11"
SecRule ARGS "@rx ." "id:1102,phase:1,deny,status:403"
SecMarker END-11
SecRule ARGS:j "@streq 1" "id:1103,phase:1,pass,nolog,skip:1"
SecRule ARGS:j "@streq 1" "id:1104,phase:1,chain,deny,status:403"
    SecRule ARGS:j "@streq 1"
SecRule ARGS:j "@streq 1" "id:1105,phase:1,deny,status:401"
""", [get("skipafter", "k=1"), get("no-skip", "k=2"), get("skip-one-chain", "j=1")])

case("12-skipafter-with-deny",
     "skipAfter and deny in one rule: the table keeps only the later action, the fields both.",
     """
SecRule ARGS:a "@streq 1" "id:1201,phase:1,deny,status:403,skipAfter:END-12"
SecRule ARGS:b "@streq 1" "id:1202,phase:1,skipAfter:END-12,deny,status:401"
SecRule ARGS "@rx ." "id:1203,phase:1,deny,status:402"
SecMarker END-12
""", [get("deny-then-skip", "a=1"), get("skip-then-deny", "b=1"), get("neither", "c=1")])

case("13-macro-in-operator",
     "Hypothesis 1: Match depends on the state (macro in the operator parameter).",
     """
SecAction "id:1301,phase:1,pass,nolog,setvar:tx.threshold=2"
SecRule ARGS "@rx x" "id:1302,phase:1,pass,nolog,setvar:tx.n=+1"
SecRule TX:n "@ge %{tx.threshold}" "id:1303,phase:1,deny,status:403"
SecRule ARGS:m "@streq %{REQUEST_METHOD}" "id:1304,phase:1,deny,status:401"
""", [get("above", "a=x&b=x"), get("below", "a=x"), get("method", "m=GET")])

case("14-matched-value-in-effects",
     "Hypothesis 2: Apply depends on the matched value (MATCHED_VAR, capture).",
     """
SecRule ARGS "@rx ^v" "id:1401,phase:1,pass,nolog,setvar:tx.last=%{MATCHED_VAR},setvar:tx.name=%{MATCHED_VAR_NAME}"
SecRule ARGS:n "@rx ^(\\d+)-(\\d+)$" "id:1402,phase:1,pass,nolog,capture,setvar:tx.sum=%{tx.1}"
SecRule TX:last "@streq v2" "id:1403,phase:1,deny,status:403"
SecRule TX:sum "@eq 12" "id:1404,phase:1,deny,status:401"
""", [get("matched-var", "a=v1&b=v2"), get("capture", "n=12-34"), get("none", "z=1")])

case("15-pcre-limit",
     "Match changes the state: a PCRE limit hit is a non-match that sets TX:MSC_PCRE_LIMITS_EXCEEDED.",
     """
SecPcreMatchLimit 100
SecPcreMatchLimitRecursion 100
SecRule ARGS:a "@rx ^(a+)+$" "id:1501,phase:1,deny,status:401"
SecRule TX:MSC_PCRE_LIMITS_EXCEEDED "@eq 1" "id:1502,phase:1,deny,status:403"
""", [get("limit", "a=" + "a" * 30 + "b"), get("short", "a=aaa")])

case("16-negation-and-empty",
     "Parse returns no values: even a negated operator does not match; &VAR counts 0.",
     """
SecRule ARGS:missing "!@streq x" "id:1601,phase:1,pass,nolog,setvar:tx.neg=1"
SecRule &ARGS:missing "@eq 0" "id:1602,phase:1,pass,nolog,setvar:tx.cnt=1"
SecRule QUERY_STRING "!@rx ." "id:1603,phase:1,pass,nolog,setvar:tx.noqs=1"
SecRule TX:neg "@eq 1" "id:1604,phase:1,deny,status:401"
SecRule TX:noqs "@eq 1" "id:1605,phase:1,deny,status:402"
""", [get("with-query", "a=1"), get("no-query"), get("empty-query", "")])

case("17-exclusion-order",
     "An exclusion only removes values added before it (re.c msre_rule_process_normal).",
     """
SecRule ARGS|!ARGS:a "@rx x" "id:1701,phase:1,pass,nolog,setvar:tx.after=+1"
SecRule !ARGS:a|ARGS "@rx x" "id:1702,phase:1,pass,nolog,setvar:tx.before=+1"
""", [get("a-and-b", "a=x&b=x")])

case("18-block-and-defaults",
     "block takes the disruptive action of the last SecDefaultAction, whatever its phase.",
     """
SecDefaultAction "phase:1,log,auditlog,deny,status:403"
SecRule ARGS:a "@streq 1" "id:1801,phase:1,block"
SecDefaultAction "phase:2,log,auditlog,pass"
SecRule ARGS:b "@streq 1" "id:1802,phase:1,block,setvar:tx.b=1"
SecRule ARGS:c "@streq 1" "id:1803,phase:1"
SecRule TX:b "@eq 1" "id:1804,phase:2,deny,status:401"
""", [get("first-default", "a=1"), get("second-default", "b=1"), get("no-action", "c=1")])

case("19-setvar",
     "setvar details: +/- are relative and clamp at 0, ! unsets, no value means 1, macros in names.",
     """
SecAction "id:1901,phase:1,pass,nolog,setvar:tx.a=5,setvar:tx.a=-7,setvar:tx.b,setvar:tx.c=x,setvar:!tx.c"
SecAction "id:1902,phase:1,pass,nolog,setvar:tx.d=+3,setvar:tx.d=-1,setvar:tx.%{tx.b}x=7"
SecRule TX:a "@eq 0" "id:1903,phase:1,chain,deny,status:403"
    SecRule TX:1x "@eq 7" "chain"
    SecRule &TX:c "@eq 0"
""", [get("plain")])

case("20-transformations",
     "Transform(v, F): order of t: and t:none resetting the defaults.",
     """
SecDefaultAction "phase:1,log,auditlog,pass,t:lowercase"
SecRule ARGS:a "@streq abc" "id:2001,phase:1,setvar:tx.lower=1"
SecRule ARGS:a "@streq ABC" "id:2002,phase:1,t:none,setvar:tx.none=1"
SecRule ARGS:b "@streq a b" "id:2003,phase:1,t:none,t:compressWhitespace,t:trim,setvar:tx.ws=1"
SecRule ARGS:c "@streq x" "id:2004,phase:1,t:none,t:urlDecode,t:removeNulls,setvar:tx.dec=1"
SecRule ARGS:d "@eq 3" "id:2005,phase:1,t:length,setvar:tx.len=1"
""", [get("all", "a=ABC&b=%20a%20%20%09b%20&c=%2578%2500&d=xyz")])

case("21-phase-order",
     "Rules run phase by phase in file order; a chained rule runs in its starter's phase.",
     """
SecRule ARGS:a "@streq 1" "id:2101,phase:2,pass,nolog,setvar:tx.order=%{tx.order}2"
SecRule ARGS:a "@streq 1" "id:2102,phase:1,pass,nolog,setvar:tx.order=%{tx.order}1"
SecRule ARGS:a "@streq 1" "id:2103,phase:2,pass,nolog,chain"
    SecRule TX:order "@streq 12" "setvar:tx.chain=1"
SecRule TX:chain "@eq 1" "id:2104,phase:2,deny,status:403"
""", [get("order", "a=1")])

case("22-post-body",
     "Phase 2 sees the request body (ARGS from urlencoded bodies, REQUEST_BODY).",
     """
SecRule ARGS:q "@streq 1" "id:2201,phase:1,pass,nolog,setvar:tx.p1=+1"
SecRule ARGS_POST:q "@streq 1" "id:2202,phase:1,pass,nolog,setvar:tx.post_p1=1"
SecRule ARGS:q "@streq 1" "id:2203,phase:2,pass,nolog,setvar:tx.p2=+1"
SecRule REQUEST_BODY "@contains q=1" "id:2204,phase:2,pass,nolog,setvar:tx.body=1"
SecRule TX:p2 "@eq 2" "id:2205,phase:2,deny,status:403"
""", [post("query-and-body", "q=1", "q=1"), post("body-only", "q=1"), post("neither", "z=1")])


# ------------------------------------------------- second batch: edges

case("23-matched-vars",
     "MATCHED_VARS accumulates within a chain and is cleared between chains.",
     """
SecRule ARGS "@rx x" "id:2301,phase:1,pass,nolog,chain"
    SecRule MATCHED_VARS "@rx x" "setvar:tx.inchain=+1"
SecRule MATCHED_VARS "@rx x" "id:2302,phase:1,pass,nolog,setvar:tx.next=+1"
SecRule MATCHED_VAR "@rx x" "id:2303,phase:1,pass,nolog,setvar:tx.mv=%{MATCHED_VAR_NAME}"
""", [get("two", "a=x&b=x")])

case("24-capture-details",
     "capture clears TX:0-9 on each match and keeps the last matching value's groups.",
     """
SecAction "id:2401,phase:1,pass,nolog,setvar:tx.5=stale"
SecRule ARGS "@rx ^(\\w)(\\d)$" "id:2402,phase:1,pass,nolog,capture,setvar:tx.seen=%{tx.0}"
SecRule ARGS "@rx ^nomatch(.)$" "id:2403,phase:1,pass,nolog,capture"
""", [get("two-values", "a=x1&b=y2&c=zz"), get("none", "a=q")])

case("25-engine-off",
     "SecRuleEngine Off: no rule runs.",
     """
SecRule ARGS:a "@streq 1" "id:2501,phase:1,deny,status:403,setvar:tx.x=1"
""", [get("a", "a=1")], engine="Off")

case("26-skipafter-edges",
     "skipAfter after a full chain match only; a missing target skips the rest of the "
     "phase; a rule id as target; skip does not count markers.",
     """
SecRule ARGS:c "@streq 1" "id:2601,phase:1,pass,nolog,skipAfter:END-26A,chain"
    SecRule ARGS:d "@streq 1"
SecRule ARGS "@rx ." "id:2602,phase:1,pass,nolog,setvar:tx.after_chain=1"
SecMarker END-26A
SecRule ARGS:m "@streq 1" "id:2603,phase:1,pass,nolog,skipAfter:NOWHERE"
SecRule ARGS "@rx ." "id:2604,phase:1,pass,nolog,setvar:tx.p1_tail=1"
SecRule ARGS:r "@streq 1" "id:2605,phase:2,pass,nolog,skipAfter:2607"
SecRule ARGS "@rx ." "id:2606,phase:2,pass,nolog,setvar:tx.r1=1"
SecRule ARGS "@rx ." "id:2607,phase:2,pass,nolog,setvar:tx.r2=1"
SecRule ARGS "@rx ." "id:2608,phase:2,pass,nolog,setvar:tx.r3=1"
SecRule ARGS:s "@streq 1" "id:2609,phase:2,pass,nolog,skip:2"
SecMarker MID-26
SecRule ARGS "@rx ." "id:2610,phase:2,pass,nolog,setvar:tx.s1=1"
SecRule ARGS "@rx ." "id:2611,phase:2,pass,nolog,setvar:tx.s2=1"
SecRule ARGS "@rx ." "id:2612,phase:2,pass,nolog,setvar:tx.s3=1"
""", [get("chain-full", "c=1&d=1"), get("chain-partial", "c=1&d=2"), get("missing-target", "m=1"),
      get("rule-id-target", "r=1"), get("skip-two", "s=1")])

case("27-detection-only-skipafter",
     "DetectionOnly: a deny+skipAfter rule does not intercept, so the skip happens.",
     """
SecRule ARGS:a "@streq 1" "id:2701,phase:1,deny,status:403,skipAfter:END-27"
SecRule ARGS "@rx ." "id:2702,phase:1,pass,nolog,setvar:tx.skipped=1"
SecMarker END-27
SecRule ARGS "@rx ." "id:2703,phase:1,pass,nolog,setvar:tx.after=1"
""", [get("a", "a=1")], engine="DetectionOnly")

case("28-allow-request-phases",
     "allow:request in phase 2 ends phase 2; in phase 3 it only ends phase 3.",
     """
SecRule ARGS:a "@streq 2" "id:2801,phase:2,allow:request"
SecRule ARGS:a "@streq 2" "id:2802,phase:2,deny,status:403"
SecRule ARGS:a "@rx ." "id:2803,phase:3,pass,nolog,setvar:tx.p3=1"
SecRule ARGS:a "@streq 3" "id:2804,phase:3,allow:request"
SecRule ARGS:a "@streq 3" "id:2805,phase:3,deny,status:403"
SecRule ARGS:a "@rx ." "id:2806,phase:4,deny,status:401"
""", [get("in-p2", "a=2"), get("in-p3", "a=3")])

case("29-names-case",
     "Collection keys are case-insensitive (TX, headers, args); names keep their case.",
     """
SecAction "id:2901,phase:1,pass,nolog,setvar:tx.MixedCase=1"
SecRule TX:mixedcase "@eq 1" "id:2902,phase:1,pass,nolog,setvar:tx.tx_ci=1"
SecRule REQUEST_HEADERS:x-test "@streq v" "id:2903,phase:1,pass,nolog,setvar:tx.hdr_ci=1"
SecRule ARGS:ABC "@streq 1" "id:2904,phase:1,pass,nolog,setvar:tx.arg_ci=1"
SecRule REQUEST_HEADERS_NAMES "@rx ^X-Test$" "id:2905,phase:1,pass,nolog,setvar:tx.hname=1"
SecRule &REQUEST_HEADERS "@eq 4" "id:2906,phase:1,pass,nolog,setvar:tx.hcount=1"
""", [get("ci", "abc=1", headers=[["X-Test", "v"]])])

case("30-args-parsing",
     "Query parsing: duplicates, empty names/values, + and invalid % sequences.",
     """
SecRule ARGS:a "@rx ." "id:3001,phase:1,pass,nolog,setvar:tx.a=+1"
SecRule ARGS_NAMES "@streq " "id:3002,phase:1,pass,nolog,setvar:tx.empty_name=+1"
SecRule ARGS:b "@streq x y" "id:3003,phase:1,pass,nolog,setvar:tx.plus=1"
SecRule ARGS:c "@streq %zz%4" "id:3004,phase:1,pass,nolog,setvar:tx.badpct=1"
SecRule &ARGS "@eq 7" "id:3005,phase:1,pass,nolog,setvar:tx.count=1"
SecRule ARGS:d "@streq " "id:3006,phase:1,pass,nolog,setvar:tx.d_empty=1"
""", [get("mixed", "a=1&a=2&=v&b=x+y&c=%zz%4&d&&a=3")])

case("31-operators",
     "Operator semantics on simple values.",
     """
SecRule ARGS:a "@beginsWith ab" "id:3101,phase:1,pass,nolog,setvar:tx.begins=1"
SecRule ARGS:a "@endsWith yz" "id:3102,phase:1,pass,nolog,setvar:tx.ends=1"
SecRule ARGS:a "@contains cd" "id:3103,phase:1,pass,nolog,setvar:tx.contains=1"
SecRule ARGS:b "@within GET POST PUT" "id:3104,phase:1,pass,nolog,setvar:tx.within=1"
SecRule ARGS:a "@pm foo CDE bar" "id:3105,phase:1,pass,nolog,setvar:tx.pm=1"
SecRule ARGS:n "@gt 10" "id:3106,phase:1,pass,nolog,setvar:tx.gt=1"
SecRule ARGS:n "@lt 5" "id:3107,phase:1,pass,nolog,setvar:tx.lt=1"
SecRule ARGS:n "@le 12abc" "id:3108,phase:1,pass,nolog,setvar:tx.le=1"
SecRule ARGS:a "!@rx ^z" "id:3109,phase:1,pass,nolog,setvar:tx.negrx=1"
SecRule ARGS:a "@streq abcdxyz" "id:3110,phase:1,pass,nolog,setvar:tx.streq=1"
""", [get("vals", "a=abcdxyz&b=POST&n=12")])

case("32-response",
     "Response phases: status, headers, body only for listed MIME types.",
     """
SecRule RESPONSE_STATUS "@eq 404" "id:3201,phase:3,pass,nolog,setvar:tx.status=1"
SecRule RESPONSE_HEADERS:Content-Type "@contains text/plain" "id:3202,phase:3,pass,nolog,setvar:tx.ctype=1"
SecRule RESPONSE_BODY "@contains needle" "id:3203,phase:4,pass,nolog,setvar:tx.body=1"
SecRule RESPONSE_STATUS "@eq 404" "id:3204,phase:2,pass,nolog,setvar:tx.status_p2=1"
""", [get("text", response=resp(404, "a needle here", "text/plain")),
      get("json", response=resp(404, "a needle here", "application/json"))])


case("33-capture-negated",
     "capture happens in the operator: a negated @rx that matches the regex does not match, "
     "yet replaces TX:0-9.",
     """
SecAction "id:3301,phase:1,pass,nolog,setvar:tx.0=before"
SecRule ARGS:a "!@rx ^(\\d+)$" "id:3302,phase:1,pass,nolog,capture,setvar:tx.rule_matched=1"
SecRule TX:0 "@streq 123" "id:3303,phase:1,deny,status:403"
""", [get("digits", "a=123"), get("letters", "a=abc")])

case("34-response-body-access-off",
     "RESPONSE_BODY without SecResponseBodyAccess.",
     """
SecResponseBodyAccess Off
SecRule RESPONSE_BODY "@rx ^$" "id:3401,phase:4,pass,nolog,setvar:tx.empty=1"
SecRule RESPONSE_BODY "@unconditionalMatch" "id:3402,phase:4,pass,nolog,setvar:tx.has_value=1"
""", [get("body", response=resp(200, "hello", "text/plain"))])


SSDEEP = 'ssdeep,1.1--blocksize:hash:hash,filename\n3:abcdef:ghijk,"x"\n'

case("35-rule-errors",
     "O1: an operator error ends the rule as a failure; processing continues. This build has "
     "no ssdeep, so @fuzzyHash fails at run time (only the trace-guided reference can replay it).",
     """
SecRule ARGS "@rx ." "id:3501,phase:1,pass,nolog,setvar:tx.before=1"
SecRule ARGS "@fuzzyHash /policy/ssdeep.txt 1" "id:3502,phase:1,pass,nolog,setvar:tx.fuzzy=1"
SecRule ARGS "@rx ." "id:3503,phase:1,pass,nolog,setvar:tx.after=1"
SecRule ARGS:a "@rx ." "id:3504,phase:1,pass,nolog,setvar:tx.chain_start=1,chain"
    SecRule ARGS "@fuzzyHash /policy/ssdeep.txt 1" "chain"
    SecRule ARGS "@rx ." "setvar:tx.chain_end=1"
SecRule ARGS "@rx ." "id:3505,phase:2,deny,status:403"
""", [get("a", "a=1&b=2")], files={"ssdeep.txt": SSDEEP})

case("36-ctl-remove",
     "Run-time rule removal (ctl:ruleRemoveById/ByTag/ByMsg) affects later rules, also in later phases.",
     """
SecRule ARGS:r "@streq 1" "id:3601,phase:1,pass,nolog,ctl:ruleRemoveById=3603"
SecRule ARGS:t "@streq 1" "id:3602,phase:1,pass,nolog,ctl:ruleRemoveByTag=remove-me"
SecRule ARGS "@rx ." "id:3603,phase:1,pass,nolog,setvar:tx.r3603=1"
SecRule ARGS "@rx ." "id:3604,phase:2,pass,nolog,tag:remove-me,setvar:tx.r3604=1"
SecRule ARGS "@rx ." "id:3605,phase:2,pass,nolog,tag:keep,setvar:tx.r3605=1"
SecRule ARGS:m "@streq 1" "id:3606,phase:2,pass,nolog,ctl:ruleRemoveByMsg=^Removed"
SecRule ARGS "@rx ." "id:3607,phase:2,pass,nolog,msg:'Removed by msg',setvar:tx.r3607=1"
SecRule ARGS:c "@streq 1" "id:3608,phase:2,pass,nolog,ctl:ruleRemoveById=3609-3610"
SecRule ARGS "@rx ." "id:3609,phase:2,pass,nolog,setvar:tx.r3609=1,chain"
    SecRule ARGS "@rx ." "setvar:tx.r3609b=1"
""", [get("by-id", "r=1"), get("by-tag", "t=1"), get("by-msg", "m=1"), get("chain-range", "c=1"),
      get("none", "z=1")])

case("37-ctl-engine",
     "ctl:ruleEngine switches the mode for the rest of the transaction.",
     """
SecRule ARGS:o "@streq 1" "id:3701,phase:1,pass,nolog,ctl:ruleEngine=Off"
SecRule ARGS:d "@streq 1" "id:3702,phase:1,pass,nolog,ctl:ruleEngine=DetectionOnly"
SecRule ARGS "@rx ." "id:3703,phase:1,pass,nolog,setvar:tx.p1=1"
SecRule ARGS:o2 "@streq 1" "id:3704,phase:2,pass,nolog,ctl:ruleEngine=Off"
SecRule ARGS "@rx ." "id:3705,phase:2,deny,status:403,setvar:tx.p2=1"
SecRule ARGS "@rx ." "id:3706,phase:3,pass,nolog,setvar:tx.p3=1"
SecRule ARGS "@rx ." "id:3707,phase:4,pass,nolog,setvar:tx.p4=1"
""", [get("off-in-p1", "o=1"), get("detection-in-p1", "d=1"), get("off-in-p2", "o2=1"), get("none", "z=1")])

case("38-engine-mode-at-decision",
     "The engine mode is read when the action is due: ctl in the same rule or chain counts.",
     """
SecRule ARGS:a "@streq 1" "id:3801,phase:1,deny,status:403,ctl:ruleEngine=DetectionOnly,setvar:tx.a=1"
SecRule ARGS:b "@streq 1" "id:3802,phase:1,deny,status:403,ctl:ruleEngine=DetectionOnly,chain"
    SecRule ARGS:c "@streq 1" "setvar:tx.c=1"
SecRule ARGS "@rx ." "id:3803,phase:1,pass,nolog,setvar:tx.after=1"
""", [get("same-rule", "a=1"), get("chain", "b=1&c=1"), get("chain-fails", "b=1&c=0")])

case("39-engine-mode-at-decision-on",
     "From DetectionOnly, ctl:ruleEngine=On in the same rule or chain makes the action effective.",
     """
SecRule ARGS:a "@streq 1" "id:3901,phase:1,deny,status:403,ctl:ruleEngine=On"
SecRule ARGS:b "@streq 1" "id:3902,phase:1,allow:phase,ctl:ruleEngine=On,chain"
    SecRule ARGS:c "@streq 1" "setvar:tx.c=1"
SecRule ARGS "@rx ." "id:3903,phase:1,pass,nolog,setvar:tx.after=1"
""", [get("same-rule", "a=1"), get("chain", "b=1&c=1"), get("none", "z=1")], engine="DetectionOnly")

case("40-cookie-comma-separator",
     "Without a semicolon, a comma followed by a space separates cookies; repeated headers are merged like that.",
     """
SecRule REQUEST_COOKIES_NAMES "@rx ." "id:4001,phase:1,pass,nolog,setvar:tx.names=+1"
SecRule REQUEST_COOKIES:b "@rx ." "id:4002,phase:1,pass,nolog,setvar:tx.b=%{MATCHED_VAR}"
""", [get("repeated", headers=[["Cookie", "a=1"], ["Cookie", "b=2"]]),
      get("comma-space", headers=[["Cookie", "a=1, b=2"]]),
      get("comma-only", headers=[["Cookie", "a=1,b=2"]]),
      get("semicolon-wins", headers=[["Cookie", "a=1, c=3; b=2"]])])

case("41-chain-abandoned-by-ctl",
     "ctl:ruleEngine=Off is checked before every rule, chain members too; removal by a chain's own rule is not.",
     """
SecRule ARGS:o "@streq 1" "id:4101,phase:1,pass,skip:1,ctl:ruleEngine=Off,setvar:tx.o=1,chain"
    SecRule ARGS:o "@streq 1" "setvar:tx.second=1"
SecRule ARGS "@rx ." "id:4102,phase:1,pass,nolog,setvar:tx.next=1"
SecRule ARGS:r "@streq 1" "id:4103,phase:1,pass,skip:1,ctl:ruleRemoveById=4103,setvar:tx.r=1,chain"
    SecRule ARGS:r "@streq 1" "setvar:tx.member=1"
SecRule ARGS "@rx ." "id:4104,phase:1,pass,nolog,setvar:tx.after_r=1"
""", [get("off", "o=1"), get("removed-own-chain", "r=1"), get("none", "z=1")])

case("42-flow-across-phases",
     "A skip with rules left to skip at the end of a phase: v2 drops it, v3 carries it into the next phase.",
     """
SecRule ARGS:s "@streq 1" "id:4201,phase:1,pass,nolog,skip:1"
SecRule ARGS:s "@streq 2" "id:4202,phase:1,pass,nolog,skip:2"
SecRule ARGS "@rx ." "id:4203,phase:1,pass,nolog,setvar:tx.p1=1"
SecRule ARGS "@rx ." "id:4204,phase:2,pass,nolog,setvar:tx.p2=1"
SecRule ARGS "@rx ." "id:4205,phase:2,pass,nolog,setvar:tx.p2b=1"
""", [get("skip-in-phase", "s=1"), get("skip-into-next-phase", "s=2"), get("none", "z=1")])

case("43-ctl-in-failing-chain",
     "ctl on the first rule of a chain whose second rule fails: v2 applies it at the match, v3 only after a full match.",
     """
SecRule ARGS:a "@streq 1" "id:4301,phase:1,pass,nolog,ctl:ruleRemoveById=4302,chain"
    SecRule ARGS:b "@streq 1" "t:none"
SecRule ARGS "@rx ." "id:4302,phase:1,pass,nolog,setvar:tx.later=1"
""", [get("chain-fails", "a=1"), get("chain-matches", "a=1&b=1"), get("none", "z=1")])

case("44-request-body-access-off",
     "Phase 2 with SecRequestBodyAccess Off, or switched off by ctl: v2 runs its rules, v3 does not start the phase.",
     """
SecRequestBodyAccess Off
SecRule ARGS "@rx ." "id:4401,phase:1,pass,nolog,setvar:tx.p1=1"
SecRule ARGS "@rx ." "id:4402,phase:2,pass,nolog,setvar:tx.p2=1"
SecRule ARGS:d "@streq 1" "id:4403,phase:2,deny,status:403"
SecRule ARGS "@rx ." "id:4404,phase:3,pass,nolog,setvar:tx.p3=1"
""", [get("get", "z=1"), get("rule-would-deny", "d=1"), post("post", "z=1")])

case("45-request-body-access-ctl",
     "ctl:requestBodyAccess=Off in phase 1 (see 44).",
     """
SecRule ARGS:o "@streq 1" "id:4501,phase:1,pass,nolog,ctl:requestBodyAccess=Off"
SecRule ARGS "@rx ." "id:4502,phase:2,pass,nolog,setvar:tx.p2=1"
SecRule ARGS "@rx ." "id:4503,phase:3,pass,nolog,setvar:tx.p3=1"
""", [get("off", "o=1"), get("on", "z=1")])

case("46-phase4-not-inspected",
     "A response of a MIME type that is not inspected: v2 runs phase 4 rules over an empty body, v3 does not start the phase.",
     """
SecRule REQUEST_METHOD "@rx ." "id:4601,phase:3,pass,nolog,setvar:tx.p3=1"
SecRule REQUEST_METHOD "@rx ." "id:4602,phase:4,pass,nolog,setvar:tx.p4=1"
""", [get("inspected", response=resp()), get("not-inspected", response=resp(ctype="image/png"))])

case("47-ctl-remove-tag-pattern",
     "ctl:ruleRemoveByTag: a regular expression in v2, an exact string in v3. Removal by id and range as in 36.",
     """
SecRule ARGS:r "@streq 1" "id:4701,phase:1,pass,nolog,ctl:ruleRemoveByTag=remove-m"
SecRule ARGS:x "@streq 1" "id:4702,phase:1,pass,nolog,ctl:ruleRemoveByTag=remove-me"
SecRule ARGS:i "@streq 1" "id:4703,phase:1,pass,nolog,ctl:ruleRemoveById=4705-4706"
SecRule ARGS "@rx ." "id:4704,phase:1,pass,nolog,tag:remove-me,setvar:tx.tagged=1"
SecRule ARGS "@rx ." "id:4705,phase:1,pass,nolog,setvar:tx.r1=1,chain"
    SecRule ARGS "@rx ." "setvar:tx.r1b=1"
SecRule ARGS "@rx ." "id:4706,phase:2,pass,nolog,setvar:tx.r2=1"
""", [get("pattern", "r=1"), get("exact", "x=1"), get("range", "i=1"), get("none", "z=1")])

case("48-secaction-removed",
     "ctl:ruleRemoveById on a SecAction: v2 removes it, v3 checks removal by id only for rules with an operator.",
     """
SecRule ARGS:r "@streq 1" "id:4801,phase:1,pass,nolog,ctl:ruleRemoveById=4802"
SecAction "id:4802,phase:1,pass,nolog,setvar:tx.action=1"
""", [get("removed", "r=1"), get("none", "z=1")])

case("49-default-phase",
     "A rule without phase: v2 takes the phase of the last SecDefaultAction (built in: 2), v3 always phase 1.",
     """
SecRule ARGS:a "@streq 1" "id:4901,pass,nolog,setvar:tx.a=1"
SecRule REQUEST_METHOD "@rx ." "id:4902,phase:1,pass,nolog,setvar:tx.p1_a=%{tx.a}"
SecRule REQUEST_METHOD "@rx ." "id:4903,phase:2,pass,nolog,setvar:tx.p2_a=%{tx.a}"
""", [get("match", "a=1"), get("none", "z=1")])

case("50-setvar-name-escaping",
     "The expanded name of a setvar: v2 escapes it, v3 keeps it as it is.",
     """
SecRule ARGS_NAMES "@rx ." "id:5001,phase:1,pass,nolog,setvar:tx.n_%{MATCHED_VAR}=1"
""", [get("backslash", "a%5Cb=1"), get("plain", "ab=1")])


def main():
    if OUT.exists():
        shutil.rmtree(OUT)
    for name, (comment, conf, txs) in CASES.items():
        d = OUT / name
        (d / "tx").mkdir(parents=True)
        (d / "policy.conf").write_text("# Stage A: %s\n# %s\n%s" % (name, comment, conf))
        for fname, content in FILES[name].items():
            (d / fname).write_text(content)
        for t in txs:
            t = dict(t, id="%s--%s" % (name, t["id"]))
            (d / "tx" / ("%s.json" % t["id"])).write_text(json.dumps(t, indent=1) + "\n")
    print("wrote %d cases to %s" % (len(CASES), OUT))


if __name__ == "__main__":
    main()
