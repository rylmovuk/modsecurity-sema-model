#!/usr/bin/env python3
"""Count the SecLang features a CRS checkout uses (spec/crs-features-rev0.md).

    crs_features.py [--raw] CRS_DIR...

Reads the active lines of CRS_DIR/rules/*.conf and CRS_DIR/crs-setup.conf.example
with policy/seclang.py's parsing functions (Apache line continuation, quoting,
targets, operator, actions). The .conf.example exclusion templates and the
plugins are not read. Prints one column per CRS_DIR:
- by default, the rows of spec/crs-features-rev0.md
- with --raw, every directive, variable, target form, operator, action,
  transformation, ctl setting and setvar macro with its count

Counts are uses: a rule that names ARGS twice counts twice, and phase counts
include SecDefaultAction. The table is made with
    crs_features.py third_party/coreruleset third_party/coreruleset-3.3
"""

import argparse
import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "policy"))
import seclang  # noqa: E402

MACRO = re.compile(r"%\{([^}]*)\}")


def target_form(t):
    if t.negated:
        return "!excl"
    if t.counting:
        return "&count"
    if t.selector_is_regex:
        return "sel-regex"
    return "plain" if t.selector is None else "sel"


def macro_kind(m):
    """tx (reads the state), persistent (ip., global., ...) or other (the match, the transaction, the rule)."""
    coll = m.split(".", 1)[0].upper()
    if coll == "TX":
        return "tx"
    if coll in ("IP", "GLOBAL", "SESSION", "USER", "RESOURCE"):
        return "persistent"
    return "other"


def scan(root):
    root = Path(root)
    files = sorted(root.glob("rules/*.conf")) + [root / "crs-setup.conf.example"]
    c = Counter()
    for f in files:
        text = f.read_text(encoding="utf-8", errors="surrogateescape")
        for _, line in seclang._cfg_logical_lines(text):
            if not line or line.startswith("#"):
                continue
            args = seclang.split_args(line)
            d = args[0]
            c["directive", d] += 1
            acts = None
            if d == "SecRule":
                for t in seclang.parse_targets(args[1]):
                    c["var", t.name] += 1
                    c["form", target_form(t)] += 1
                name, param, negated = seclang.parse_operator(args[2])
                c["op", name] += 1
                if negated:
                    c["op-negated", name] += 1
                if "%{" in param:
                    c["op-macro", name] += 1
                acts = args[3] if len(args) > 3 else None
            elif d in ("SecAction", "SecDefaultAction"):
                acts = args[1] if len(args) > 1 else None
            for name, param in seclang.parse_generic(acts or ""):
                c["action", name] += 1
                if name == "t":
                    c["tfn", param] += 1
                elif name == "phase":
                    c["phase", param] += 1
                elif name == "ctl":
                    c["ctl", param.split("=", 1)[0]] += 1
                elif name == "setvar":
                    key = param.lstrip("!").split("=", 1)[0]
                    coll = key.split(".", 1)[0].lower()
                    op = "!" if param.startswith("!") else "=+" if "=+" in param else "=-" if "=-" in param else "="
                    c["setvar", coll, op] += 1
                    for m in MACRO.findall(param):
                        c["setvar-macro", macro_kind(m)] += 1
                        c["setvar-macro-name", m if macro_kind(m) == "other" else macro_kind(m) + ".*"] += 1
    return c


def total(c, kind, names=None, pred=None):
    return sum(n for k, n in c.items() if k[0] == kind
               and (names is None or k[1] in names) and (pred is None or pred(k)))


# Variables, as spec/crs-features-rev0.md groups them
REQUEST_VARS = """ARGS ARGS_NAMES ARGS_GET ARGS_GET_NAMES REQUEST_HEADERS REQUEST_HEADERS_NAMES
REQUEST_COOKIES REQUEST_COOKIES_NAMES REQUEST_FILENAME REQUEST_BASENAME REQUEST_URI REQUEST_URI_RAW
REQUEST_LINE REQUEST_METHOD REQUEST_PROTOCOL QUERY_STRING REMOTE_ADDR""".split()
BODY_VARS = """REQUEST_BODY REQUEST_BODY_LENGTH ARGS_COMBINED_SIZE FILES FILES_NAMES FILES_COMBINED_SIZE
MULTIPART_PART_HEADERS XML REQBODY_PROCESSOR""".split()
TFNS = """urlDecodeUni lowercase jsDecode htmlEntityDecode utf8toUnicode removeNulls cssDecode cmdLine
removeWhitespace replaceComments normalizePath normalisePath normalizePathWin normalisePathWin
escapeSeqDecode compressWhitespace base64Decode length hexEncode sha1 removeCommentsChar urlDecode""".split()

ROWS = [
    ("Directives", None),
    ("SecRule", lambda c: total(c, "directive", ["SecRule"])),
    ("SecAction", lambda c: total(c, "directive", ["SecAction"])),
    ("SecMarker", lambda c: total(c, "directive", ["SecMarker"])),
    ("SecDefaultAction", lambda c: total(c, "directive", ["SecDefaultAction"])),
    ("SecRuleUpdateTargetById", lambda c: total(c, "directive", ["SecRuleUpdateTargetById"])),
    ("SecCollectionTimeout", lambda c: total(c, "directive", ["SecCollectionTimeout"])),
    ("SecComponentSignature", lambda c: total(c, "directive", ["SecComponentSignature"])),
    ("Phases and rule structure", None),
    ("phase:1-phase:4", lambda c: total(c, "phase", ["1", "2", "3", "4"])),
    ("phase:5", lambda c: total(c, "phase", ["5"])),
    ("chain", lambda c: total(c, "action", ["chain"])),
    ("Targets", None),
    ("Request variables", lambda c: total(c, "var", REQUEST_VARS)),
    ("Request-body variables", lambda c: total(c, "var", BODY_VARS)),
    ("Response variables", lambda c: total(c, "var", ["RESPONSE_STATUS", "RESPONSE_HEADERS", "RESPONSE_BODY"])),
    ("TX:k (read)", lambda c: total(c, "var", ["TX"])),
    ("UNIQUE_ID, DURATION", lambda c: total(c, "var", ["UNIQUE_ID", "DURATION"])),
    ("Selector VAR:name", lambda c: total(c, "form", ["sel"])),
    ("Regex selector VAR:/re/", lambda c: total(c, "form", ["sel-regex"])),
    ("Exclusion !VAR:name", lambda c: total(c, "form", ["!excl"])),
    ("Counting &VAR", lambda c: total(c, "form", ["&count"])),
    ("MATCHED_VAR, MATCHED_VARS, MATCHED_VARS_NAMES",
     lambda c: total(c, "var", ["MATCHED_VAR", "MATCHED_VAR_NAME", "MATCHED_VARS", "MATCHED_VARS_NAMES"])),
    ("IP, GLOBAL (read)", lambda c: total(c, "var", ["IP", "GLOBAL", "SESSION", "USER", "RESOURCE"])),
    ("Operators", None),
    ("@rx", lambda c: total(c, "op", ["rx"])),
    ("@pm, @pmFromFile", lambda c: total(c, "op", ["pm", "pmFromFile"])),
    ("@streq, @contains, @beginsWith, @endsWith, @within",
     lambda c: total(c, "op", ["streq", "contains", "beginsWith", "endsWith", "within"])),
    ("@eq, @ge, @gt, @lt", lambda c: total(c, "op", ["eq", "ge", "gt", "lt", "le"])),
    ("@ipMatch, @validate*", lambda c: total(c, "op", ["ipMatch", "validateByteRange",
                                                         "validateUrlEncoding", "validateUtf8Encoding"])),
    ("@detectSQLi, @detectXSS", lambda c: total(c, "op", ["detectSQLi", "detectXSS"])),
    ("@unconditionalMatch", lambda c: total(c, "op", ["unconditionalMatch"])),
    ("Negation !@op", lambda c: total(c, "op-negated")),
    ("Macros in the operator argument", lambda c: total(c, "op-macro")),
    ("@rbl, @geoLookup (and GEO)", lambda c: total(c, "op", ["rbl", "geoLookup"]) + total(c, "var", ["GEO"])),
    ("Transformations", None),
    ("t:<name> (not none)", lambda c: total(c, "tfn", TFNS)),
    ("t:<name> not in the table's list", lambda c: total(c, "tfn", pred=lambda k: k[1] not in TFNS + ["none"])),
    ("t:none", lambda c: total(c, "tfn", ["none"])),
    ("multiMatch", lambda c: total(c, "action", ["multiMatch"])),
    ("Actions: decision and control flow", None),
    ("pass", lambda c: total(c, "action", ["pass"])),
    ("deny", lambda c: total(c, "action", ["deny"])),
    ("drop", lambda c: total(c, "action", ["drop"])),
    ("block", lambda c: total(c, "action", ["block"])),
    ("skipAfter", lambda c: total(c, "action", ["skipAfter"])),
    ("ctl:ruleEngine", lambda c: total(c, "ctl", ["ruleEngine"])),
    ("allow, skip", lambda c: total(c, "action", ["allow", "skip"])),
    ("Actions: state", None),
    ("setvar:tx.k=v, =+n, =-n", lambda c: total(c, "setvar", pred=lambda k: k[1] == "tx" and k[2] != "!")),
    ("setvar:!tx.k", lambda c: total(c, "setvar", pred=lambda k: k[1] == "tx" and k[2] == "!")),
    ("Macros in setvar: match, transaction, rule", lambda c: total(c, "setvar-macro", ["other"])),
    ("capture", lambda c: total(c, "action", ["capture"])),
    ("initcol, setvar on persistent, expirevar",
     lambda c: total(c, "action", ["initcol", "expirevar", "deprecatevar"])
     + total(c, "setvar", pred=lambda k: k[1] != "tx")),
    ("ctl:ruleRemoveById, ctl:ruleRemoveByTag", lambda c: total(c, "ctl", ["ruleRemoveById", "ruleRemoveByTag",
                                                                           "ruleRemoveByMsg"])),
    ("ctl:ruleRemoveTargetById, ctl:ruleRemoveTargetByTag",
     lambda c: total(c, "ctl", ["ruleRemoveTargetById", "ruleRemoveTargetByTag", "ruleRemoveTargetByMsg"])),
    ("ctl:requestBodyProcessor, ctl:forceRequestBodyVariable",
     lambda c: total(c, "ctl", ["requestBodyProcessor", "forceRequestBodyVariable"])),
    ("ctl:auditEngine, ctl:auditLogParts", lambda c: total(c, "ctl", ["auditEngine", "auditLogParts"])),
]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--raw", action="store_true", help="every counted item instead of the table rows")
    ap.add_argument("crs", nargs="+", help="CRS checkouts (third_party/coreruleset, ...)")
    a = ap.parse_args()
    counts = [scan(d) for d in a.crs]
    print("# " + " / ".join(a.crs))
    if a.raw:
        keys = sorted(set().union(*counts), key=lambda k: (k[0], -max(c[k] for c in counts), k[1:]))
        for k in keys:
            print("%-60s %s" % (" ".join(k), " / ".join(str(c[k]) for c in counts)))
        return
    for label, f in ROWS:
        if f is None:
            print("\n## " + label)
        else:
            print("%-60s %s" % (label, " / ".join(str(f(c)) for c in counts)))


if __name__ == "__main__":
    main()
