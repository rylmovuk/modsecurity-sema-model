#!/usr/bin/env python3
"""Generate harness-v2/patches/0001-structured-trace.patch for ModSecurity v2.9.15.

    gen_trace_patch.py [--check]

The patch adds apache2/msc_trace.{c,h} and one-line calls at the places
where v2 evaluates rules, so that every transaction writes JSON-lines
events (tagged with the transaction id) to the file named by the
environment variable MODSEC_TRACE_FILE (nothing is written when it is unset):

  {"ev": "phase_start", "phase": i}
  {"ev": "rule", "phase", "file", "line", "id", "chained"}   rule invoked by the phase loop
  {"ev": "value", "var", "name", "value", "rc", "negated"}    one operator execution (transformed value);
                                                             var: reported name, name: var->name
  {"ev": "effect", "op": "set"|"unset"|"operator", "col", "name", "value"}
                                                             setvar, and TX writes by operators (capture, limits)
  {"ev": "rule_result", "rc"}                                 1 match, 0 no match, -1 error
  {"ev": "intercept", "action", "status", "phase"}           disruptive action taking effect
  {"ev": "phase_end", "phase", "tx": [[name, value], ...]}    TX collection after the phase's rules
  {"ev": "reject", "where", "status", "phase"}               httpd error response produced by ModSecurity:
                                                             "request_body" (body unreadable: too large
                                                             with Reject, fatal parser error; phase 2 is
                                                             not run) or "error_response" (output filter
                                                             error document: rule denial in phases 3-4, or
                                                             a response body over the limit with Reject)

Strings are JSON with every byte >= 0x7f escaped as \\u00XX: decode the
string and encode it as latin-1 to get v2's bytes back.

Each edit is anchored on a statement of the pristine source and asserted to
occur exactly as often as expected, so the generator fails loudly on a
different ModSecurity version. --check verifies that the committed patch is
up to date.
"""

import shutil
import subprocess
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "third_party" / "modsecurity-v2"
PATCH = ROOT / "harness-v2" / "patches" / "0001-structured-trace.patch"

HEADER = r'''/*
 * Structured trace of rule processing (differential-testing harness).
 * Writes JSON lines to $MODSEC_TRACE_FILE; see tools/gen_trace_patch.py.
 */
#ifndef _MSC_TRACE_H_
#define _MSC_TRACE_H_

#include "modsecurity.h"
#include "re.h"

void msc_trace_phase_start(modsec_rec *msr);
void msc_trace_phase_end(modsec_rec *msr);
void msc_trace_rule(modsec_rec *msr, const msre_rule *rule);
void msc_trace_rule_result(modsec_rec *msr, int rc);
void msc_trace_value(modsec_rec *msr, const char *varname, const char *name, const char *value,
                     unsigned int value_len, int rc, int negated);
void msc_trace_effect(modsec_rec *msr, const char *op, const char *col, const char *name,
                      const char *value, unsigned int value_len);
void msc_trace_intercept(modsec_rec *msr, int action, int status);
void msc_trace_reject(modsec_rec *msr, const char *where, int status);

#endif
'''

SOURCE = r'''/*
 * Structured trace of rule processing (differential-testing harness).
 * Writes JSON lines to $MODSEC_TRACE_FILE; see tools/gen_trace_patch.py.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "msc_trace.h"

static FILE *trace_fp = NULL;
static int trace_opened = 0;

static FILE *trace_file(void) {
    if (!trace_opened) {
        const char *fn = getenv("MODSEC_TRACE_FILE");
        trace_opened = 1;
        if (fn != NULL && *fn != '\0') trace_fp = fopen(fn, "a");
    }
    return trace_fp;
}

/* JSON string literal; bytes outside printable ASCII become \u00XX (latin-1). */
static char *jstr(apr_pool_t *p, const char *s, size_t len) {
    static const char hex[] = "0123456789abcdef";
    char *out, *d;
    size_t i;
    if (s == NULL) return apr_pstrdup(p, "null");
    out = d = apr_palloc(p, len * 6 + 3);
    *d++ = '"';
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"' || c == '\\') {
            *d++ = '\\';
            *d++ = (char)c;
        } else if (c < 0x20 || c >= 0x7f) {
            *d++ = '\\'; *d++ = 'u'; *d++ = '0'; *d++ = '0';
            *d++ = hex[c >> 4];
            *d++ = hex[c & 15];
        } else {
            *d++ = (char)c;
        }
    }
    *d++ = '"';
    *d = '\0';
    return out;
}

static char *jcstr(apr_pool_t *p, const char *s) {
    return jstr(p, s, s ? strlen(s) : 0);
}

static void emit(modsec_rec *msr, const char *body) {
    FILE *fp = trace_file();
    if (fp == NULL || msr == NULL) return;
    fputs(apr_psprintf(msr->mp, "{\"txid\":%s,%s}\n", jcstr(msr->mp, msr->txid), body), fp);
    fflush(fp);
}

void msc_trace_phase_start(modsec_rec *msr) {
    if (trace_file() == NULL) return;
    emit(msr, apr_psprintf(msr->mp, "\"ev\":\"phase_start\",\"phase\":%d", msr->phase));
}

void msc_trace_phase_end(modsec_rec *msr) {
    const apr_array_header_t *arr;
    const apr_table_entry_t *te;
    char *list = "";
    int i;
    if (trace_file() == NULL) return;
    arr = apr_table_elts(msr->tx_vars);
    te = (const apr_table_entry_t *)arr->elts;
    for (i = 0; i < arr->nelts; i++) {
        msc_string *s = (msc_string *)te[i].val;
        list = apr_psprintf(msr->mp, "%s%s[%s,%s]", list, i ? "," : "",
                            jcstr(msr->mp, s->name), jstr(msr->mp, s->value, s->value_len));
    }
    emit(msr, apr_psprintf(msr->mp, "\"ev\":\"phase_end\",\"phase\":%d,\"tx\":[%s]", msr->phase, list));
}

void msc_trace_rule(modsec_rec *msr, const msre_rule *rule) {
    if (trace_file() == NULL) return;
    emit(msr, apr_psprintf(msr->mp,
        "\"ev\":\"rule\",\"phase\":%d,\"file\":%s,\"line\":%d,\"id\":%s,\"chained\":%s",
        msr->phase, jcstr(msr->mp, rule->filename), rule->line_num,
        (rule->actionset && rule->actionset->id) ? jcstr(msr->mp, rule->actionset->id) : "null",
        rule->chain_starter ? "true" : "false"));
}

void msc_trace_rule_result(modsec_rec *msr, int rc) {
    if (trace_file() == NULL) return;
    emit(msr, apr_psprintf(msr->mp, "\"ev\":\"rule_result\",\"rc\":%d", rc));
}

void msc_trace_value(modsec_rec *msr, const char *varname, const char *name, const char *value,
                     unsigned int value_len, int rc, int negated) {
    if (trace_file() == NULL) return;
    emit(msr, apr_psprintf(msr->mp,
        "\"ev\":\"value\",\"var\":%s,\"name\":%s,\"value\":%s,\"rc\":%d,\"negated\":%s",
        jcstr(msr->mp, varname), jcstr(msr->mp, name),
        jstr(msr->mp, value ? value : "", value ? value_len : 0), rc, negated ? "true" : "false"));
}

void msc_trace_effect(modsec_rec *msr, const char *op, const char *col, const char *name,
                      const char *value, unsigned int value_len) {
    if (trace_file() == NULL) return;
    emit(msr, apr_psprintf(msr->mp, "\"ev\":\"effect\",\"op\":\"%s\",\"col\":%s,\"name\":%s,\"value\":%s",
        op, jcstr(msr->mp, col), jcstr(msr->mp, name), value ? jstr(msr->mp, value, value_len) : "null"));
}

void msc_trace_reject(modsec_rec *msr, const char *where, int status) {
    if (trace_file() == NULL) return;
    emit(msr, apr_psprintf(msr->mp, "\"ev\":\"reject\",\"where\":\"%s\",\"status\":%d,\"phase\":%d",
        where, status, msr->phase));
}

void msc_trace_intercept(modsec_rec *msr, int action, int status) {
    const char *a;
    if (trace_file() == NULL) return;
    switch (action) {
        case ACTION_DENY: a = "deny"; break;
        case ACTION_REDIRECT: a = "redirect"; break;
        case ACTION_PROXY: a = "proxy"; break;
        case ACTION_DROP: a = "drop"; break;
        case ACTION_ALLOW: a = "allow"; break;
        case ACTION_ALLOW_REQUEST: a = "allow:request"; break;
        case ACTION_ALLOW_PHASE: a = "allow:phase"; break;
        case ACTION_PAUSE: a = "pause"; break;
        default: a = "other"; break;
    }
    emit(msr, apr_psprintf(msr->mp, "\"ev\":\"intercept\",\"action\":\"%s\",\"status\":%d,\"phase\":%d",
        a, status, msr->phase));
}
'''

# (file, anchor, inserted text, "before"|"after", expected occurrences)
EARLY_LIMIT_IF = '            if(msr->txcfg->is_enabled != MODSEC_DETECTION_ONLY && msr->txcfg->if_limit_action != REQUEST_BODY_LIMIT_ACTION_PARTIAL)'

EDITS = [
    ("apache2/Makefile.am", "    msc_json.c \\\n", "    msc_trace.c \\\n", "after", 1),
    ("apache2/re.c", '#include "re.h"\n', '#include "msc_trace.h"\n', "after", 1),
    ("apache2/re.c", "        rc = msre_rule_process(rule, msr);\n",
     "        msc_trace_rule(msr, rule);\n", "before", 1),
    ("apache2/re.c", "        rc = msre_rule_process(rule, msr);\n",
     "        msc_trace_rule_result(msr, rc);\n", "after", 1),
    ("apache2/re.c", "    rc = rule->op_metadata->execute(msr, rule, var, &my_error_msg);\n",
     "    msc_trace_value(msr, full_varname, var->name, var->value, var->value_len, rc, rule->op_negated);\n",
     "after", 1),
    ("apache2/re.c", "    msr->intercept_message = message;\n}\n",
     "    msc_trace_intercept(msr, actionset->intercept_action, actionset->intercept_status);\n",
     "before", 1),
    ("apache2/re_actions.c", '#include "re.h"\n', '#include "msc_trace.h"\n', "after", 1),
    ("apache2/re_actions.c", "        apr_table_unset(target_col, var_name);\n",
     "        msc_trace_effect(msr, \"unset\", col_name, var_name, NULL, 0);\n", "after", 1),
    ("apache2/re_actions.c", "            apr_table_setn(target_col, rec->name, (void *)rec);\n",
     "            msc_trace_effect(msr, \"set\", col_name, rec->name, rec->value, rec->value_len);\n", "after", 1),
    ("apache2/re_actions.c", "            apr_table_setn(target_col, var->name, (void *)var);\n",
     "            msc_trace_effect(msr, \"set\", col_name, var->name, var->value, var->value_len);\n", "after", 1),
    ("apache2/re_operators.c", '#include "re.h"\n', '#include "msc_trace.h"\n', "after", 1),
    ("apache2/re_operators.c", "apr_table_setn(msr->tx_vars, s->name, (void *)s);\n",
     "msc_trace_effect(msr, \"operator\", \"tx\", s->name, s->value, s->value_len);\n", "after-indented", None),
    ("apache2/re_operators.c", "apr_table_setn(msr->tx_vars, s->name, (void*)s);\n",
     "msc_trace_effect(msr, \"operator\", \"tx\", s->name, s->value, s->value_len);\n", "after-indented", None),
    # capture by other operators (libinjection, @pm, @streq, ...): msc_util.c
    # set_match_to_tx(_safe) writes TX:0 only, without clearing TX:1-9
    ("apache2/msc_util.c", '#include "msc_util.h"\n', '#include "msc_trace.h"\n', "after", 1),
    ("apache2/msc_util.c", "apr_table_setn(msr->tx_vars, s->name, (void *)s);\n",
     "msc_trace_effect(msr, \"operator\", \"tx\", s->name, s->value, s->value_len);\n", "after-indented", 2),
    # @rx captures use addn (TX:0-9 were just unset)
    ("apache2/re_operators.c", "apr_table_addn(msr->tx_vars, s->name, (void *)s);\n",
     "msc_trace_effect(msr, \"operator\", \"tx\", s->name, s->value, s->value_len);\n", "after-indented", 1),
    ("apache2/modsecurity.c", '#include "msc_xml.h"\n', '#include "msc_trace.h"\n', "after", 1),
    ("apache2/mod_security2.c", '#include "msc_util.h"\n', '#include "msc_trace.h"\n', "after", 1),
    ("apache2/mod_security2.c", "        if (rc == HTTP_REQUEST_ENTITY_TOO_LARGE) {\n",
     "        msc_trace_reject(msr, \"request_body\", rc);\n", "before", 1),
    # Content-Length checked against SecRequestBodyLimit before the body is read:
    # in the early hook (a braceless if, so the hook repeats its condition) ...
    ("apache2/mod_security2.c", EARLY_LIMIT_IF + "\n",
     EARLY_LIMIT_IF + " msc_trace_reject(msr, \"request_body\", HTTP_REQUEST_ENTITY_TOO_LARGE);\n", "before", 1),
    # ... and in the late hook
    ("apache2/mod_security2.c",
     "\"configured limit (%ld). Deny with status (%d)\", msr->txcfg->reqbody_limit, HTTP_REQUEST_ENTITY_TOO_LARGE);\n",
     "                msc_trace_reject(msr, \"request_body\", HTTP_REQUEST_ENTITY_TOO_LARGE);\n", "after", 1),
    ("apache2/apache2_util.c", '#include "apache2.h"\n', '#include "msc_trace.h"\n', "after", 1),
    ("apache2/apache2_util.c", "    /* Set the status line explicitly for the error document */\n",
     "    msc_trace_reject(msr, \"error_response\", status);\n", "before", 1),
] + [
    ("apache2/modsecurity.c", "    msr->time_phase%d = apr_time_now() - time_before;\n" % n,
     "    msc_trace_phase_end(msr);\n", "after", 1) for n in (1, 2, 3, 4)
]


def apply_edits(tree):
    for rel, anchor, text, where, expected in EDITS:
        f = tree / rel
        s = f.read_text()
        n = s.count(anchor)
        if expected is not None and n != expected:
            sys.exit("%s: anchor %r occurs %d times, expected %d" % (rel, anchor.strip(), n, expected))
        if where == "before":
            # a hook before the body of a braceless if/else/for/while would
            # become the body, and the statement would run unconditionally
            for m in re.finditer(re.escape(anchor), s):
                prev = s[:m.start()].rstrip().rsplit("\n", 1)[-1].strip()
                if re.match(r"(if|else|for|while)\b", prev) and not prev.endswith(("{", ";")):
                    sys.exit("%s: hook would split a braceless statement: %s" % (rel, prev))
            s = s.replace(anchor, text + anchor)
        elif where == "after":
            s = s.replace(anchor, anchor + text)
        else:   # after, with the anchor line's own indentation
            out, pos = [], 0
            while True:
                i = s.find(anchor, pos)
                if i < 0:
                    break
                line_start = s.rfind("\n", 0, i) + 1
                indent = s[line_start:i]
                if indent.strip():
                    sys.exit("%s: anchor %r not at line start" % (rel, anchor.strip()))
                out.append(s[pos:i + len(anchor)] + indent + text)
                pos = i + len(anchor)
            s = "".join(out) + s[pos:]
        f.write_text(s)
    # phase_start: before each phase's timer, in the four rule phases
    f = tree / "apache2" / "modsecurity.c"
    s = f.read_text()
    for name in ("request_headers", "request_body", "response_headers", "response_body"):
        start = s.index("static apr_status_t modsecurity_process_phase_%s(" % name)
        i = s.index("    time_before = apr_time_now();\n", start)
        s = s[:i] + "    msc_trace_phase_start(msr);\n" + s[i:]
    f.write_text(s)
    (tree / "apache2" / "msc_trace.h").write_text(HEADER)
    (tree / "apache2" / "msc_trace.c").write_text(SOURCE)


def generate():
    with tempfile.TemporaryDirectory() as d:
        tree = Path(d)
        (tree / "apache2").mkdir()
        files = sorted({e[0] for e in EDITS})
        for rel in files:
            shutil.copy(SRC / rel, tree / rel)
        git = lambda *a: subprocess.run(["git", "-C", d, *a], check=True, capture_output=True, text=True)  # noqa: E731
        git("init", "-q")
        git("add", ".")
        git("-c", "user.name=gen", "-c", "user.email=gen@localhost", "commit", "-qm", "pristine")
        apply_edits(tree)
        git("add", "-N", ".")
        return git("diff").stdout


def main():
    patch = generate()
    if "--check" in sys.argv:
        ok = PATCH.exists() and PATCH.read_text() == patch
        print("patch up to date" if ok else "patch differs from generated one")
        sys.exit(0 if ok else 1)
    PATCH.write_text(patch)
    print("wrote %s (%d lines)" % (PATCH, patch.count("\n")))


if __name__ == "__main__":
    main()
