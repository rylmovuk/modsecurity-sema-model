#!/usr/bin/env python3
"""Generate harness-v3/patches/0001-structured-trace.patch for ModSecurity v3.0.17.

    gen_trace_patch_v3.py [--check]

The same JSON-lines events as v2's patch (tools/gen_trace_patch.py), written
to the file named by MODSEC_TRACE_FILE, so diff/normalize.py and ref/oracle.py
read both. Differences from v2:

  - "value": "rc" already includes the negation ("negated" is always false):
    v3's Operator::evaluateInternal does not expose the operator's own result.
  - SecAction has no operator in v3 (RuleUnconditional): the patch emits one
    matching value of REMOTE_ADDR, which is how the spec models it.
  - "rule_result" of a chain's rule comes before the next rule's events, and
    disruptive actions run after the whole chain, as in v3's evaluate().
  - "reject": only a body over the limit with Reject; v3 has no other engine
    rejection.

Each edit is anchored on a statement of the pristine source and asserted to
occur exactly as often as expected. --check verifies that the committed patch
is up to date.
"""

import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "third_party" / "modsecurity-v3"
PATCH = ROOT / "harness-v3" / "patches" / "0001-structured-trace.patch"

HEADER = r'''/*
 * Structured trace of rule processing (differential-testing harness).
 * Writes JSON lines to $MODSEC_TRACE_FILE; see tools/gen_trace_patch_v3.py.
 */
#ifndef SRC_MSC_TRACE_H_
#define SRC_MSC_TRACE_H_

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>
#include <vector>

#include "modsecurity/rule.h"
#include "modsecurity/rule_with_actions.h"
#include "modsecurity/transaction.h"
#include "src/variables/variable.h"

namespace modsecurity {
namespace msc_trace {

inline FILE *out() {
    static FILE *f = [] {
        const char *p = std::getenv("MODSEC_TRACE_FILE");
        return p ? std::fopen(p, "a") : nullptr;
    }();
    return f;
}

inline std::string js(const std::string &s) {
    std::string r = "\"";
    char b[8];
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') {
            r += '\\';
            r += static_cast<char>(c);
        } else if (c < 0x20 || c >= 0x7f) {
            std::snprintf(b, sizeof(b), "\\u%04x", c);
            r += b;
        } else {
            r += static_cast<char>(c);
        }
    }
    return r + "\"";
}

inline void emit(const Transaction *t, const std::string &body) {
    if (FILE *f = out()) {
        std::string line = "{\"txid\": " + js(t->m_id) + ", " + body + "}\n";
        std::fwrite(line.data(), 1, line.size(), f);
        std::fflush(f);
    }
}

inline void phase_start(const Transaction *t, int phase) {
    emit(t, "\"ev\": \"phase_start\", \"phase\": " + std::to_string(phase - 1));
}

inline void phase_end(const Transaction *t, int phase) {
    if (!out()) {
        return;
    }
    std::vector<const VariableValue *> l;
    variables::KeyExclusions ke;
    t->m_collections.m_tx_collection->resolveMultiMatches("", &l, ke);
    std::vector<std::string> items;
    for (const VariableValue *v : l) {
        items.push_back("[" + js(v->getKey()) + ", " + js(v->getValue()) + "]");
        delete v;
    }
    std::sort(items.begin(), items.end());
    std::string tx;
    for (const std::string &i : items) {
        tx += (tx.empty() ? "" : ", ") + i;
    }
    emit(t, "\"ev\": \"phase_end\", \"phase\": " + std::to_string(phase - 1) + ", \"tx\": [" + tx + "]");
}

inline void rule(const Transaction *t, const RuleWithActions *r) {
    emit(t, "\"ev\": \"rule\", \"phase\": " + std::to_string(r->getPhase() - 1)
        + ", \"file\": " + js(r->getFileName())
        + ", \"line\": " + std::to_string(r->getLineNumber())
        + ", \"id\": " + js(std::to_string(r->m_ruleId))
        + ", \"chained\": " + (r->isChained() ? "true" : "false"));
}

inline void value(const Transaction *t, const std::string &var, const std::string &v, bool matched) {
    emit(t, "\"ev\": \"value\", \"var\": " + js(var) + ", \"name\": " + js(var)
        + ", \"value\": " + js(v) + ", \"rc\": " + (matched ? "1" : "0") + ", \"negated\": false");
}

inline void rule_result(const Transaction *t, int rc) {
    emit(t, "\"ev\": \"rule_result\", \"rc\": " + std::to_string(rc));
}

inline void effect(const Transaction *t, const char *op, const std::string &col,
    const std::string &name, const std::string &v) {
    emit(t, std::string("\"ev\": \"effect\", \"op\": \"") + op + "\", \"col\": " + js(col)
        + ", \"name\": " + js(name) + ", \"value\": " + js(v));
}

/* A write to TX made by an operator (capture, limits). */
inline bool store(const Transaction *t, const std::string &name, const std::string &v) {
    effect(t, "operator", "TX", name, v);
    return t->m_collections.m_tx_collection->storeOrUpdateFirst(name, v);
}

inline void intercept(const Transaction *t, const char *action, int status, int phase) {
    emit(t, std::string("\"ev\": \"intercept\", \"action\": \"") + action + "\", \"status\": "
        + std::to_string(status) + ", \"phase\": " + std::to_string(phase - 1));
}

inline void reject(const Transaction *t, const char *where, int status, int phase) {
    emit(t, std::string("\"ev\": \"reject\", \"where\": \"") + where + "\", \"status\": "
        + std::to_string(status) + ", \"phase\": " + std::to_string(phase));
}

}  // namespace msc_trace
}  // namespace modsecurity

#endif  // SRC_MSC_TRACE_H_
'''

INCLUDE = '#include "src/msc_trace.h"\n'

# (file, anchor, replacement, expected occurrences)
EDITS = [
    # phases: after the allow checks, which skip a phase without starting it
    ("src/rules_set.cc", '#include "modsecurity/rules.h"\n', '#include "modsecurity/rules.h"\n' + INCLUDE, 1),
    ("src/rules_set.cc", "    t->m_allowType = actions::disruptive::NoneAllowType;\n    //}\n",
     "    t->m_allowType = actions::disruptive::NoneAllowType;\n    //}\n"
     "    if (phase >= modsecurity::Phases::RequestHeadersPhase) {\n"
     "        msc_trace::phase_start(t, phase);\n"
     "    }\n", 1),
    ("src/rules_set.cc", "        }\n    }\n    return 1;\n}\n\n\nint RulesSet::merge(Driver *from)",
     "        }\n    }\n"
     "    if (phase >= modsecurity::Phases::RequestHeadersPhase) {\n"
     "        msc_trace::phase_end(t, phase);\n"
     "    }\n"
     "    return 1;\n}\n\n\nint RulesSet::merge(Driver *from)", 1),
    # rules and values
    ("src/rule_with_operator.cc", '#include "modsecurity/rule_with_operator.h"\n',
     '#include "modsecurity/rule_with_operator.h"\n' + INCLUDE, 1),
    ("src/rule_with_operator.cc",
     "    ret = this->m_operator->evaluateInternal(trans, this, value, ruleMessage);\n",
     "    ret = this->m_operator->evaluateInternal(trans, this, value, ruleMessage);\n"
     "    msc_trace::value(trans, key, value, ret);\n", 1),
    ("src/rule_with_operator.cc", "    if (m_operator->m_string) {\n        eparam =",
     "    msc_trace::rule(trans, this);\n\n    if (m_operator->m_string) {\n        eparam =", 1),
    ("src/rule_with_operator.cc", '        ms_dbg_a(trans, 4, "Rule returned 0.");\n',
     '        ms_dbg_a(trans, 4, "Rule returned 0.");\n        msc_trace::rule_result(trans, 0);\n', 1),
    ("src/rule_with_operator.cc", '    ms_dbg_a(trans, 4, "Rule returned 1.");\n',
     '    ms_dbg_a(trans, 4, "Rule returned 1.");\n    msc_trace::rule_result(trans, 1);\n', 1),
    # SecAction: one value, as in the spec
    ("src/rule_unconditional.cc", '#include "modsecurity/rule_unconditional.h"\n',
     '#include "modsecurity/rule_unconditional.h"\n' + INCLUDE, 1),
    ("src/rule_unconditional.cc", '        + ") Executing unconditional rule...");\n',
     '        + ") Executing unconditional rule...");\n'
     "    msc_trace::rule(trans, this);\n"
     '    msc_trace::value(trans, "REMOTE_ADDR", trans->m_clientIpAddress, true);\n', 1),
    ("src/rule_unconditional.cc", "    executeActionsAfterFullMatch(trans, containsBlock, ruleMessage);\n",
     "    msc_trace::rule_result(trans, 1);\n"
     "    executeActionsAfterFullMatch(trans, containsBlock, ruleMessage);\n", 1),
    # setvar
    ("src/actions/set_var.cc", '#include "src/actions/set_var.h"\n', '#include "src/actions/set_var.h"\n' + INCLUDE, 1),
    ("src/actions/set_var.cc", "    } else if (m_operation == unsetOperation) {\n",
     "    } else if (m_operation == unsetOperation) {\n"
     '        msc_trace::effect(t, "unset", m_variable->m_collectionName, m_variableNameExpanded, "");\n', 1),
    ("src/actions/set_var.cc", '        + ":" + m_variableNameExpanded + " with value: " + targetValue);\n',
     '        + ":" + m_variableNameExpanded + " with value: " + targetValue);\n'
     '    msc_trace::effect(t, "set", m_variable->m_collectionName, m_variableNameExpanded, targetValue);\n', 1),
    # disruptive actions
    ("src/actions/disruptive/deny.cc", '    ms_dbg_a(transaction, 8, "Running action deny");\n',
     '    ms_dbg_a(transaction, 8, "Running action deny");\n'
     '    msc_trace::intercept(transaction, "deny", transaction->m_it.status == 200 ? 403 : transaction->m_it.status, '
     "rule->getPhase());\n", 1),
    ("src/actions/disruptive/drop.cc", '        "[executing deny instead of drop.]");\n',
     '        "[executing deny instead of drop.]");\n'
     '    msc_trace::intercept(transaction, "drop", transaction->m_it.status == 200 ? 403 : transaction->m_it.status, '
     "rule->getPhase());\n", 1),
    ("src/actions/disruptive/redirect.cc", "    std::string m_urlExpanded(m_string->evaluate(transaction));\n",
     "    std::string m_urlExpanded(m_string->evaluate(transaction));\n"
     '    msc_trace::intercept(transaction, "redirect", m_status, rule->getPhase());\n', 1),
    ("src/actions/disruptive/allow.cc", "    transaction->m_allowType = m_allowType;\n",
     "    transaction->m_allowType = m_allowType;\n"
     '    msc_trace::intercept(transaction, m_allowType == PhaseAllowType ? "allow:phase" : '
     'm_allowType == RequestAllowType ? "allow:request" : "allow", 0, rule->getPhase());\n', 1),
    # body limits
    ("src/transaction.cc", '#include "modsecurity/transaction.h"\n', '#include "modsecurity/transaction.h"\n' + INCLUDE, 1),
    ("src/transaction.cc", '                    m_it.log = strdup("Request body limit is marked to " \\\n',
     '                    msc_trace::reject(this, "request_body", 403, 2);\n'
     '                    m_it.log = strdup("Request body limit is marked to " \\\n', 1),
    ("src/transaction.cc", '                    m_it.log = strdup("Response body limit is marked to reject " \\\n',
     '                    msc_trace::reject(this, "error_response", 403, 4);\n'
     '                    m_it.log = strdup("Response body limit is marked to reject " \\\n', 1),
]

ACTION_FILES = ["deny", "drop", "redirect", "allow"]
OPERATOR_FILES = ["rx", "rx_global", "pm", "detect_sqli", "detect_xss", "verify_cc", "verify_cpf",
                  "verify_ssn", "verify_svnr", "rbl"]
STORE = re.compile(r"\b(t|transaction)->m_collections\.m_tx_collection->storeOrUpdateFirst\(\s*")


def add_include(s, rel):
    """After the file's own first #include."""
    m = re.search(r'^#include "[^"]+"\n', s, re.M)
    if not m:
        sys.exit("%s: no #include" % rel)
    return s[:m.end()] + INCLUDE + s[m.end():]


def apply_edits(tree):
    for rel, anchor, text, expected in EDITS:
        f = tree / rel
        s = f.read_text()
        n = s.count(anchor)
        if n != expected:
            sys.exit("%s: anchor %r occurs %d times, expected %d" % (rel, anchor.strip(), n, expected))
        f.write_text(s.replace(anchor, text))
    for name in ACTION_FILES:
        rel = "src/actions/disruptive/%s.cc" % name
        f = tree / rel
        f.write_text(add_include(f.read_text(), rel))
    # writes to TX by operators, whatever the operator
    for name in OPERATOR_FILES:
        rel = "src/operators/%s.cc" % name
        f = tree / rel
        s, n = STORE.subn(lambda m: "msc_trace::store(%s, " % m.group(1), f.read_text())
        if not n:
            sys.exit("%s: no TX write found" % rel)
        f.write_text(add_include(s, rel))
    (tree / "src" / "msc_trace.h").write_text(HEADER)


def generate():
    with tempfile.TemporaryDirectory() as d:
        tree = Path(d)
        files = {e[0] for e in EDITS} | {"src/actions/disruptive/%s.cc" % n for n in ACTION_FILES} \
            | {"src/operators/%s.cc" % n for n in OPERATOR_FILES}
        for rel in sorted(files):
            (tree / rel).parent.mkdir(parents=True, exist_ok=True)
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
    PATCH.parent.mkdir(parents=True, exist_ok=True)
    PATCH.write_text(patch)
    print("wrote %s (%d lines)" % (PATCH, patch.count("\n")))


if __name__ == "__main__":
    main()
