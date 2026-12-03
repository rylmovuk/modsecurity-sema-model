"""SecLang parser with ModSecurity v2.9 configuration semantics.

Reads ModSecurity configuration files the way Apache httpd 2.4 and
mod_security2 v2.9.15 do, and builds the per-phase rule lists v2 would run.
The emulation follows the v2 sources closely; function names in comments
refer to them:

  * Apache config reading: line continuation, comments, quoting
    (server/util.c: ap_cfg_getline, ap_getword_conf, substring_conf)
  * action and target lists (re.c: msre_parse_generic)
  * actionsets: the action *table* (an apr_table: ordered, case-insensitive
    keys) and the *fields* set by each action's init function
    (re.c: msre_actionset_create/_action_add/_cardinality_fixup/_merge,
    re_actions.c: msre_action_*_init)
  * rule creation and SecDefaultAction merging, chains, markers, skipAfter
    placeholders, SecRuleRemoveBy* (apache2_config.c: add_rule, add_marker,
    cmd_default_action, cmd_rule_remove_by_*)
  * the merged rule text as v2 prints it in the debug log
    (re.c: msre_rule_generate_unparsed, msre_actionset_generate_action_string)

Constructs not modeled by this parser raise Unsupported, so that a policy is
never silently approximated.
"""

import glob
import os
import re
from dataclasses import dataclass, field

NOT_SET = object()   # NOT_SET / NOT_SET_P in modsecurity.h


class ConfigError(Exception):
    """The configuration would be rejected by httpd/ModSecurity."""


class Unsupported(Exception):
    """Valid configuration that this parser does not model."""


# ---------------------------------------------------------------- metadata

# re_actions.c msre_engine_register_default_actions():
# name -> (type, argc_min, argc_max, allow_plus_minus, cardinality_many, group)
D, N, M, F = "disruptive", "non-disruptive", "metadata", "flow"
G_NONE, G_DISRUPTIVE, G_LOG, G_AUDITLOG = None, "disruptive", "log", "auditlog"
ACTIONS = {
    "id": (M, 1, 1, 0, 0, G_NONE), "marker": (M, 1, 1, 0, 0, G_NONE),
    "rev": (M, 1, 1, 0, 0, G_NONE), "msg": (M, 1, 1, 0, 0, G_NONE),
    "logdata": (M, 1, 1, 0, 0, G_NONE), "accuracy": (M, 1, 1, 0, 0, G_NONE),
    "maturity": (M, 1, 1, 0, 0, G_NONE), "ver": (M, 1, 1, 0, 0, G_NONE),
    "severity": (M, 1, 1, 0, 0, G_NONE), "chain": (F, 0, 0, 0, 0, G_NONE),
    "log": (N, 0, 0, 0, 0, G_LOG), "nolog": (N, 0, 0, 0, 0, G_LOG),
    "auditlog": (N, 0, 0, 0, 0, G_AUDITLOG), "noauditlog": (N, 0, 0, 0, 0, G_AUDITLOG),
    "block": (D, 0, 0, 0, 0, G_DISRUPTIVE), "deny": (D, 0, 0, 0, 0, G_DISRUPTIVE),
    "status": (D, 1, 1, 0, 0, G_NONE), "drop": (D, 0, 0, 0, 0, G_DISRUPTIVE),
    "pause": (D, 1, 1, 0, 0, G_NONE), "redirect": (D, 1, 1, 0, 0, G_DISRUPTIVE),
    "proxy": (D, 1, 1, 0, 0, G_DISRUPTIVE), "pass": (D, 0, 0, 0, 0, G_DISRUPTIVE),
    "skip": (D, 1, 1, 0, 0, G_DISRUPTIVE), "skipAfter": (D, 1, 1, 0, 0, G_DISRUPTIVE),
    "allow": (D, 0, 1, 0, 0, G_DISRUPTIVE), "phase": (D, 1, 1, 0, 0, G_NONE),
    "t": (N, 1, 1, 1, 1, G_NONE), "ctl": (N, 1, 1, 0, 1, G_NONE),
    "xmlns": (N, 1, 1, 0, 1, G_NONE), "capture": (N, 0, 0, 0, 0, G_NONE),
    "sanitiseArg": (N, 1, 1, 0, 1, G_NONE), "sanitiseMatchedBytes": (N, 0, 1, 0, 1, G_NONE),
    "sanitizeMatchedBytes": (N, 0, 1, 0, 1, G_NONE), "sanitizeArg": (N, 1, 1, 0, 1, G_NONE),
    "sanitiseMatched": (N, 0, 0, 0, 1, G_NONE), "sanitizeMatched": (N, 0, 0, 0, 1, G_NONE),
    "sanitiseRequestHeader": (N, 1, 1, 0, 1, G_NONE), "sanitizeRequestHeader": (N, 1, 1, 0, 1, G_NONE),
    "sanitiseResponseHeader": (N, 1, 1, 0, 1, G_NONE), "sanitizeResponseHeader": (N, 1, 1, 0, 1, G_NONE),
    "setenv": (N, 1, 1, 0, 1, G_NONE), "setvar": (N, 1, 1, 0, 1, G_NONE),
    "expirevar": (N, 1, 1, 0, 1, G_NONE), "deprecatevar": (N, 1, 1, 0, 1, G_NONE),
    "initcol": (N, 1, 1, 0, 1, G_NONE), "setsid": (N, 1, 1, 0, 0, G_NONE),
    "setrsc": (N, 1, 1, 0, 0, G_NONE), "setuid": (N, 1, 1, 0, 0, G_NONE),
    "exec": (N, 1, 1, 0, 1, G_NONE), "multiMatch": (N, 0, 0, 0, 0, G_NONE),
    "tag": (M, 1, 1, 0, 1, G_NONE), "prepend": (N, 1, 1, 0, 0, G_NONE),
    "append": (N, 1, 1, 0, 0, G_NONE),
}
ACTIONS_CI = {k.lower(): k for k in ACTIONS}

# re_variables.c, re_operators.c, re_tfns.c registrations (v2.9.15)
VARIABLES = set("""ARGS ARGS_COMBINED_SIZE ARGS_GET ARGS_GET_NAMES ARGS_NAMES ARGS_POST
ARGS_POST_NAMES AUTH_TYPE DURATION ENV FILES FILES_COMBINED_SIZE FILES_NAMES FILES_SIZES
FILES_TMP_CONTENT FILES_TMPNAMES FULL_REQUEST FULL_REQUEST_LENGTH GEO GLOBAL HIGHEST_SEVERITY
INBOUND_DATA_ERROR IP MATCHED_VAR MATCHED_VAR_NAME MATCHED_VARS MATCHED_VARS_NAMES MODSEC_BUILD
MULTIPART_BOUNDARY_QUOTED MULTIPART_BOUNDARY_WHITESPACE MULTIPART_CRLF_LF_LINES
MULTIPART_CRLF_LINE MULTIPART_DATA_AFTER MULTIPART_DATA_BEFORE MULTIPART_DUPLICATE_PART_HEADER
MULTIPART_FILE_LIMIT_EXCEEDED MULTIPART_FILENAME MULTIPART_FILENAME_CHARSET
MULTIPART_FILENAME_LANGUAGE MULTIPART_HEADER_FOLDING MULTIPART_INVALID_HEADER_FOLDING
MULTIPART_INVALID_PART MULTIPART_INVALID_QUOTING MULTIPART_LF_LINE MULTIPART_MISSING_SEMICOLON
MULTIPART_NAME MULTIPART_PART_HEADERS MULTIPART_STRICT_ERROR MULTIPART_UNMATCHED_BOUNDARY
OUTBOUND_DATA_ERROR PATH_INFO PERF_ALL PERF_COMBINED PERF_GC PERF_LOGGING PERF_PHASE1
PERF_PHASE2 PERF_PHASE3 PERF_PHASE4 PERF_PHASE5 PERF_RULES PERF_SREAD PERF_SWRITE QUERY_STRING
REMOTE_ADDR REMOTE_HOST REMOTE_PORT REMOTE_USER REQBODY_ERROR REQBODY_ERROR_MSG REQBODY_PROCESSOR
REQUEST_BASENAME REQUEST_BODY REQUEST_BODY_LENGTH REQUEST_COOKIES REQUEST_COOKIES_NAMES
REQUEST_FILENAME REQUEST_HEADERS REQUEST_HEADERS_NAMES REQUEST_LINE REQUEST_METHOD
REQUEST_PROTOCOL REQUEST_URI REQUEST_URI_RAW RESOURCE RESPONSE_BODY RESPONSE_CONTENT_LENGTH
RESPONSE_CONTENT_TYPE RESPONSE_HEADERS RESPONSE_HEADERS_NAMES RESPONSE_PROTOCOL RESPONSE_STATUS
RULE SCRIPT_BASENAME SCRIPT_FILENAME SCRIPT_GID SCRIPT_GROUPNAME SCRIPT_MODE SCRIPT_UID
SCRIPT_USERNAME SDBM_DELETE_ERROR SERVER_ADDR SERVER_NAME SERVER_PORT SESSION SESSIONID
STATUS_LINE STREAM_INPUT_BODY STREAM_OUTPUT_BODY TIME TIME_DAY TIME_EPOCH TIME_HOUR TIME_MIN
TIME_MON TIME_SEC TIME_WDAY TIME_YEAR TX UNIQUE_ID URLENCODED_ERROR USER USERAGENT_IP USERID
WEBAPPID WEBSERVER_ERROR_LOG XML""".split())
OPERATORS = set("""beginsWith contains containsWord detectSQLi detectXSS endsWith eq fuzzyHash ge
geoLookup gsbLookup gt inspectFile ipmatch ipmatchf ipmatchFromFile le lt noMatch pm pmf
pmFromFile rbl rsub rx streq strmatch unconditionalMatch validateByteRange validateDTD
validateHash validateSchema validateUrlEncoding validateUtf8Encoding verifyCC verifyCPF
verifySSN within""".split())
OPERATORS_CI = {k.lower(): k for k in OPERATORS}
TRANSFORMATIONS = set("""base64Decode base64DecodeExt base64Encode cmdline compressWhitespace
cssDecode escapeSeqDecode hexDecode hexEncode htmlEntityDecode jsDecode length lowercase md5 none
normalisePath normalisePathWin normalizePath normalizePathWin parityEven7bit parityOdd7bit
parityZero7bit removeComments removeCommentsChar removeNulls removeWhitespace replaceComments
replaceNulls sha1 sqlHexDecode trim trimLeft trimRight urlDecode urlDecodeUni urlEncode
Utf8toUnicode""".split())
TRANSFORMATIONS_CI = {k.lower(): k for k in TRANSFORMATIONS}

# Intercept actions (modsecurity.h ACTION_*)
ACTION_NONE, ACTION_DENY, ACTION_REDIRECT, ACTION_PROXY, ACTION_DROP = "none", "deny", "redirect", "proxy", "drop"
ACTION_ALLOW, ACTION_ALLOW_REQUEST, ACTION_ALLOW_PHASE, ACTION_PAUSE = "allow", "allow:request", "allow:phase", "pause"

PHASE_NAMES = {"request": 2, "response": 4, "logging": 5}


# ------------------------------------------------------------- actions

@dataclass
class Action:
    name: str                 # canonical (registered) name, e.g. "skipAfter"
    param: object = None      # str or None
    plusminus: object = None  # "+", "-" or None (only for t:)

    @property
    def meta(self):
        return ACTIONS[self.name]

    @property
    def group(self):
        return self.meta[5]

    @property
    def many(self):
        return bool(self.meta[4])

    def text(self):
        """As msre_actionset_generate_action_string prints it."""
        if self.param is None:
            return self.name
        quote = self.param == "" or any(c.isspace() for c in self.param)
        return "%s:%s%s%s" % (self.name, "'" if quote else "", self.param, "'" if quote else "")


FIELDS = ("id", "rev", "msg", "version", "logdata", "severity", "accuracy", "maturity", "phase",
          "arg_min", "arg_max", "is_chained", "skip_count", "skip_after",
          "parent_intercept_action_rec", "intercept_action_rec", "parent_intercept_action",
          "intercept_action", "intercept_uri", "intercept_status", "intercept_pause",
          "auditlog", "log", "block")


class ActionSet:
    """msre_actionset: the action table plus the fields set by init functions."""

    def __init__(self):
        for f in FIELDS:
            setattr(self, f, NOT_SET)
        self.block = 0
        self.actions = []   # apr_table emulation: list of Action, keys case-insensitive

    def copy(self):
        c = ActionSet()
        for f in FIELDS:
            setattr(c, f, getattr(self, f))
        c.actions = list(self.actions)
        return c

    # -- apr_table operations (keys compared case-insensitively)
    def _setn(self, a):
        key = a.name.lower()
        idx = [i for i, x in enumerate(self.actions) if x.name.lower() == key]
        if not idx:
            self.actions.append(a)
            return
        self.actions[idx[0]] = a
        for i in reversed(idx[1:]):
            del self.actions[i]

    def _unset(self, name):
        key = name.lower()
        self.actions = [x for x in self.actions if x.name.lower() != key]

    def _cardinality_fixup(self, a):
        # Faithful to the C loop: unset() compacts the array while the index
        # keeps advancing, so the element following a removed one is skipped.
        i = 0
        while i < len(self.actions):
            target = self.actions[i]
            if target.group == a.group:
                self._unset(target.name)
            i += 1

    def action_add(self, a):
        """msre_actionset_action_add"""
        add = a
        if (self.parent_intercept_action_rec is not NOT_SET and self.parent_intercept_action_rec is not None
                and a.name == "block"):
            self.intercept_action = self.parent_intercept_action
            add = self.parent_intercept_action_rec
        if add is None:
            return
        if add.group is not G_NONE:
            self._cardinality_fixup(add)
        if add.many:
            self.actions.append(add)
        else:
            self._setn(add)

    # -- init functions (re_actions.c)
    def init(self, a):
        n, p = a.name, a.param
        if n in ("id", "marker"):
            self.id = p
        elif n == "rev":
            self.rev = p
        elif n == "msg":
            self.msg = p
        elif n == "logdata":
            self.logdata = p
        elif n == "accuracy":
            self.accuracy = _atoi(p)
        elif n == "maturity":
            self.maturity = _atoi(p)
        elif n == "ver":
            self.version = p
        elif n == "severity":
            names = ["emergency", "alert", "critical", "error", "warning", "notice", "info", "debug"]
            self.severity = names.index(p.lower()) if p.lower() in names else _atoi(p)
        elif n == "chain":
            self.is_chained = 1
        elif n == "log":
            self.log = 1
        elif n == "nolog":
            self.log, self.auditlog = 0, 0
        elif n == "auditlog":
            self.auditlog = 1
        elif n == "noauditlog":
            self.auditlog = 0
        elif n == "block":
            self.block = 1
        elif n in ("deny", "drop"):
            self.intercept_action, self.intercept_action_rec = (ACTION_DENY if n == "deny" else ACTION_DROP), a
        elif n == "status":
            self.intercept_status = _atoi(p)
        elif n == "pause":
            self.intercept_action, self.intercept_pause = ACTION_PAUSE, p
        elif n in ("redirect", "proxy"):
            self.intercept_action = ACTION_REDIRECT if n == "redirect" else ACTION_PROXY
            self.intercept_uri, self.intercept_action_rec = p, a
        elif n == "pass":
            self.intercept_action, self.intercept_action_rec = ACTION_NONE, a
        elif n == "skip":
            self.skip_count = max(_atoi(p), 0) or 1
        elif n == "skipAfter":
            self.skip_after = p
        elif n == "allow":
            self.intercept_action, self.intercept_action_rec = ACTION_ALLOW, a
            if p is not None and p.lower() == "phase":
                self.intercept_action = ACTION_ALLOW_PHASE
            elif p is not None and p.lower() == "request":
                self.intercept_action = ACTION_ALLOW_REQUEST
        elif n == "phase":
            self.phase = PHASE_NAMES.get(p.lower(), None) or _atoi(p)
        elif n in ("sanitiseMatchedBytes", "sanitizeMatchedBytes"):
            mn, mx = 0, 0
            if p is not None and len(p) == 3 and p[0].isdigit() and p[2].isdigit():
                mx, mn = int(p[0]), int(p[2])
            self.arg_min, self.arg_max = mn, mx

    def set_defaults(self):
        """msre_actionset_set_defaults"""
        for f in ("id", "rev", "msg", "version", "logdata", "parent_intercept_action_rec",
                  "intercept_action_rec", "intercept_uri", "intercept_pause"):
            if getattr(self, f) is NOT_SET:
                setattr(self, f, None)
        if self.phase is NOT_SET:
            self.phase = 2
        for f in ("severity", "accuracy", "maturity", "arg_min", "arg_max"):
            if getattr(self, f) is NOT_SET:
                setattr(self, f, -1)
        if self.is_chained is NOT_SET:
            self.is_chained = 0
        if self.skip_count is NOT_SET:
            self.skip_count = 0
        if self.skip_after is NOT_SET:
            self.skip_after = None
        for f in ("parent_intercept_action", "intercept_action"):
            if getattr(self, f) is NOT_SET:
                setattr(self, f, ACTION_NONE)
        if self.intercept_status is NOT_SET:
            self.intercept_status = 403
        for f in ("auditlog", "log"):
            if getattr(self, f) is NOT_SET:
                setattr(self, f, 1)

    def action_string(self, chain_member):
        """msre_actionset_generate_action_string"""
        out = []
        for a in self.actions:
            if chain_member and (a.meta[0] in (D, M) or a.name in (
                    "log", "auditlog", "nolog", "noauditlog", "severity", "ver",
                    "maturity", "accuracy", "tag", "phase")):
                continue
            out.append(a.text())
        return ",".join(out) if out else None


def _atoi(s):
    m = re.match(r"\s*([+-]?\d+)", s or "")
    return int(m.group(1)) if m else 0


def parse_generic(text):
    """msre_parse_generic: 'name[:param]' pairs separated by , or | ."""
    out, p, n = [], 0, len(text)
    while p < n:
        while p < n and text[p].isspace():
            p += 1
        if p >= n:
            break
        start = p
        while p < n and text[p] not in "|:," and not text[p].isspace():
            p += 1
        name = text[start:p]
        if p >= n or text[p] != ":":
            out.append((name, None))
            while p < n and text[p].isspace():
                p += 1
            if p >= n:
                break
            if text[p] in ",|":
                p += 1
                continue
            raise ConfigError("Unexpected character at position %d: %s" % (p, text))
        p += 1  # colon
        if p >= n:
            out.append((name, None))
            break
        if text[p] in ",|":
            out.append((name, None))
            p += 1
            continue
        if text[p] == "'":
            p += 1
            val = []
            while True:
                if p >= n:
                    raise ConfigError("Missing closing quote at position %d: %s" % (p, text))
                c = text[p]
                if c == "\\":
                    if p + 1 >= n or text[p + 1] not in "'\\":
                        raise ConfigError("Invalid quoted pair at position %d: %s" % (p, text))
                    val.append(text[p + 1])
                    p += 2
                elif c == "'":
                    p += 1
                    break
                else:
                    val.append(c)
                    p += 1
            value = "".join(val)
        else:
            start = p
            while p < n and text[p] not in ",|" and not text[p].isspace():
                p += 1
            value = text[start:p]
        out.append((name, value))
        while p < n and (text[p].isspace() or text[p] in ",|"):
            p += 1
    return out


def create_action(name, param):
    """msre_create_action (+ parameter validation of the transformations)"""
    canon = ACTIONS_CI.get(name.lower())
    if canon is None:
        raise ConfigError("Unknown action: %s" % name)
    _, amin, amax, pm, _, _ = ACTIONS[canon]
    a = Action(canon)
    if param is None:
        if amin > 0:
            raise ConfigError("Missing mandatory parameter for action %s" % name)
        return a
    if amax == 0:
        raise ConfigError("Extra parameter provided to action %s" % name)
    if param[:1] in ("+", "-"):
        if not pm:
            raise ConfigError("Action %s does not allow +/- modificators." % name)
        a.plusminus, a.param = param[0], param[1:]
    else:
        a.param = param
    if canon == "t":
        if a.param.lower() not in TRANSFORMATIONS_CI:
            raise ConfigError("Invalid transformation function: %s" % a.param)
    return a


def create_actionset(text):
    s = ActionSet()
    if text is not None:
        for name, param in parse_generic(text):
            a = create_action(name, param)
            s.init(a)
            s.action_add(a)
    return s


def merge(parent, child):
    """msre_actionset_merge(..., inherit_by_default=1)"""
    m = parent.copy()
    if child is None:
        return m
    for f in ("id", "rev", "msg", "version", "logdata", "severity", "accuracy", "maturity",
              "phase", "arg_min", "arg_max", "skip_count", "skip_after", "intercept_status",
              "intercept_pause", "auditlog", "log"):
        if getattr(child, f) is not NOT_SET:
            setattr(m, f, getattr(child, f))
    m.is_chained = child.is_chained
    if child.intercept_action is not NOT_SET:
        m.intercept_action_rec = child.intercept_action_rec
        m.intercept_action = child.intercept_action
        m.intercept_uri = child.intercept_uri
    for a in child.actions:
        m.action_add(a)
    return m


def default_actionset():
    return create_actionset("phase:2,log,auditlog,pass")


# --------------------------------------------------------------- targets

@dataclass
class Target:
    name: str             # canonical upper-case name, e.g. "ARGS"
    selector: object      # None, a string, or a regex given as "/.../"
    negated: bool = False   # !VAR:x  (exclusion)
    counting: bool = False  # &VAR
    raw_name: str = None    # name as written (v2 keeps its case)
    removed: bool = False   # blanked by SecRuleUpdateTargetById ... REPLACED

    def text(self):
        """msre_generate_target_string, one target."""
        return "%s%s%s%s" % ("!" if self.negated else "", "&" if self.counting else "",
                             self.raw_name or self.name,
                             "" if self.selector is None else ":" + self.selector)

    @property
    def selector_is_regex(self):
        return (isinstance(self.selector, str) and len(self.selector) > 2
                and self.selector.startswith("/") and self.selector.endswith("/"))


# Variables registered as VAR_LIST in re_variables.c; & (counting) is only
# allowed on these.
COLLECTIONS = set("""ARGS ARGS_COMBINED_SIZE ARGS_GET ARGS_GET_NAMES ARGS_NAMES ARGS_POST
ARGS_POST_NAMES ENV FILES FILES_COMBINED_SIZE FILES_NAMES FILES_SIZES FILES_TMPNAMES
FILES_TMP_CONTENT GEO GLOBAL IP MATCHED_VARS MATCHED_VARS_NAMES MULTIPART_FILENAME
MULTIPART_FILENAME_CHARSET MULTIPART_FILENAME_LANGUAGE MULTIPART_NAME MULTIPART_PART_HEADERS
PERF_RULES REQUEST_BODY REQUEST_COOKIES REQUEST_COOKIES_NAMES REQUEST_HEADERS
REQUEST_HEADERS_NAMES RESOURCE RESPONSE_HEADERS RESPONSE_HEADERS_NAMES RULE SESSION TX USER
WEBSERVER_ERROR_LOG XML""".split())


# re_variables.c, argc_min and argc_max of each variable: the ones that need a
# parameter, and the ones that take none (re.c msre_create_var_ex rejects the
# rule otherwise).
VAR_NEEDS_PARAM = {"GLOBAL", "IP", "RESOURCE", "RULE", "SESSION", "TX", "USER"}
VAR_NO_PARAM = set("""
ARGS_COMBINED_SIZE AUTH_TYPE DURATION FILES_COMBINED_SIZE FILES_NAMES FULL_REQUEST
FULL_REQUEST_LENGTH HIGHEST_SEVERITY INBOUND_DATA_ERROR MATCHED_VAR MATCHED_VAR_NAME
MODSEC_BUILD MULTIPART_BOUNDARY_QUOTED MULTIPART_BOUNDARY_WHITESPACE
MULTIPART_CRLF_LF_LINES MULTIPART_CRLF_LINE MULTIPART_DATA_AFTER MULTIPART_DATA_BEFORE
MULTIPART_DUPLICATE_PART_HEADER MULTIPART_FILE_LIMIT_EXCEEDED MULTIPART_HEADER_FOLDING
MULTIPART_INVALID_HEADER_FOLDING MULTIPART_INVALID_PART MULTIPART_INVALID_QUOTING
MULTIPART_LF_LINE MULTIPART_MISSING_SEMICOLON MULTIPART_STRICT_ERROR
MULTIPART_UNMATCHED_BOUNDARY OUTBOUND_DATA_ERROR PATH_INFO PERF_ALL PERF_COMBINED PERF_GC
PERF_LOGGING PERF_PHASE1 PERF_PHASE2 PERF_PHASE3 PERF_PHASE4 PERF_PHASE5 PERF_SREAD
PERF_SWRITE QUERY_STRING REMOTE_ADDR REMOTE_HOST REMOTE_PORT REMOTE_USER REQBODY_ERROR
REQBODY_ERROR_MSG REQBODY_PROCESSOR REQUEST_BASENAME REQUEST_BODY_LENGTH REQUEST_FILENAME
REQUEST_LINE REQUEST_METHOD REQUEST_PROTOCOL REQUEST_URI REQUEST_URI_RAW RESPONSE_BODY
RESPONSE_CONTENT_LENGTH RESPONSE_CONTENT_TYPE RESPONSE_PROTOCOL RESPONSE_STATUS
SCRIPT_BASENAME SCRIPT_FILENAME SCRIPT_GID SCRIPT_GROUPNAME SCRIPT_MODE SCRIPT_UID
SCRIPT_USERNAME SDBM_DELETE_ERROR SERVER_ADDR SERVER_NAME SERVER_PORT SESSIONID
STATUS_LINE STREAM_INPUT_BODY STREAM_OUTPUT_BODY TIME TIME_DAY TIME_EPOCH TIME_HOUR
TIME_MIN TIME_MON TIME_SEC TIME_WDAY TIME_YEAR UNIQUE_ID URLENCODED_ERROR USERAGENT_IP
USERID WEBAPPID WEBSERVER_ERROR_LOG""".split())


def parse_targets(text, strict=True):
    """msre_parse_targets / msre_create_var_ex (strict: v2's mandatory parameters, which v3 does not have)"""
    out = []
    for name, param in parse_generic(text):
        negated = name.startswith("!")
        counting = not negated and name.startswith("&")
        base = name[1:] if (negated or counting) else name
        if len(base) > 5 and base[:5] == "HTTP_":   # HTTP_X -> REQUEST_HEADERS:X
            base, param = "REQUEST_HEADERS", base[5:]
        upper = base.upper()
        if upper not in VARIABLES:
            raise ConfigError("Unknown variable: %s" % base)
        if counting and upper not in COLLECTIONS:
            raise ConfigError("Counting is not supported for non-collection variable %s" % base)
        if strict and param is None and upper in VAR_NEEDS_PARAM:
            raise ConfigError("Missing mandatory parameter for variable %s." % base)
        if param is not None and upper in VAR_NO_PARAM:
            raise ConfigError("Variable %s does not support parameters." % base)
        out.append(Target(upper, param, negated, counting, base))
    return out


# ----------------------------------------------------------------- rules

@dataclass
class Rule:
    kind: str                    # "SecRule", "SecAction" or "SecMarker"
    file: str
    line: int
    targets_text: str            # p1 as written (used in the unparsed text)
    targets: list
    op_name: str
    op_param: str
    op_negated: bool
    actionset: ActionSet
    chain_starter: object = None  # Rule or None
    placeholder: object = None    # None, "marker" or "skipafter"

    @property
    def id(self):
        return self.actionset.id

    @property
    def acting(self):
        """Actionset whose disruptive action/metadata apply (re.c msre_rule_process)."""
        return self.chain_starter.actionset if self.chain_starter is not None else self.actionset

    def unparsed(self):
        """msre_rule_generate_unparsed: the text v2 logs as 'Rule <ptr>: ...'."""
        acts = self.actionset.action_string(chain_member=self.chain_starter is not None)
        if self.kind == "SecMarker":
            return 'SecMarker "%s"' % self.actionset.id
        if self.kind == "SecAction":
            return 'SecAction "%s"' % log_escape(acts or "")
        args = "%s@%s %s" % ("!" if self.op_negated else "", self.op_name, self.op_param)
        if acts is None:
            return 'SecRule "%s" "%s"' % (log_escape(self.targets_text), log_escape(args))
        return 'SecRule "%s" "%s" "%s"' % (log_escape(self.targets_text), log_escape(args),
                                          log_escape(acts))

    def transformations(self):
        """Effective transformation list (re.c msre_rule_process_normal)."""
        tfns = []
        for a in self.actionset.actions:
            if a.name != "t":
                continue
            if a.param == "none":
                tfns = []
                continue
            if a.plusminus == "-":
                tfns = [t for t in tfns if t.lower() != a.param.lower()]
            else:
                tfns.append(TRANSFORMATIONS_CI[a.param.lower()])
        return tfns


def log_escape(s):
    """msc_util.c log_escape (quotes escaped, no colon/regex escaping)."""
    out = []
    for ch in s.encode("utf-8", "surrogateescape"):
        c = chr(ch)
        if c == '"':
            out.append('\\"')
        elif c in "\b\n\r\t\v":
            out.append({"\b": "\\b", "\n": "\\n", "\r": "\\r", "\t": "\\t", "\v": "\\v"}[c])
        elif c == "\\":
            out.append("\\\\")
        elif ch <= 0x1f or ch >= 0x7f:
            out.append("\\x%02x" % ch)
        else:
            out.append(c)
    return "".join(out)


def parse_operator(args):
    """Operator part of msre_rule_create."""
    negated = False
    p = args
    if p.startswith("!"):
        negated = True
        p = p[1:].lstrip()
    if not p.startswith("@"):
        return "rx", p, negated
    m = re.match(r"@(\S*)\s*(.*)$", p, re.S)
    name, param = m.group(1), m.group(2)
    canon = OPERATORS_CI.get(name.lower())
    if canon is None:
        raise ConfigError("Error creating rule: Failed to resolve operator: %s" % name)
    return name, param, negated


# --------------------------------------------------------- Apache config

def _cfg_logical_lines(text):
    """ap_cfg_getline: join continuation lines, strip leading/trailing space.

    Yields (line number, logical line). Like Apache (cmd->directive->line_num),
    the number is that of the *last* physical line of a continued directive."""
    lines = text.split("\n")
    i = 0
    while i < len(lines):
        buf = ""
        while True:
            raw = lines[i].rstrip("\r") if i < len(lines) else ""
            i += 1
            if raw.endswith("\\") and i < len(lines):
                buf += raw[:-1]
                continue
            buf += raw
            break
        yield i, buf.strip()


def getword_conf(s):
    """ap_getword_conf: one (possibly quoted) word; returns (word, rest)."""
    s = s.lstrip()
    if not s:
        return "", ""
    q = s[0]
    if q in "\"'":
        end = 1
        while end < len(s) and s[end] != q:
            if s[end] == "\\" and end + 1 < len(s) and s[end + 1] in (q, "\\"):
                end += 2
            else:
                end += 1
        word = _substring_conf(s[1:end], q)
        if end < len(s) and s[end] == q:
            end += 1
    else:
        end = 0
        while end < len(s) and not s[end].isspace():
            end += 1
        word = _substring_conf(s[:end], None)
    return word, s[end:].lstrip()


def _substring_conf(s, quote):
    out, i = [], 0
    while i < len(s):
        if s[i] == "\\" and i + 1 < len(s) and (s[i + 1] == "\\" or (quote and s[i + 1] == quote)):
            out.append(s[i + 1])
            i += 2
        else:
            out.append(s[i])
            i += 1
    return "".join(out)


def split_args(s):
    args = []
    while s.strip():
        w, s = getword_conf(s)
        args.append(w)
    return args


# --------------------------------------------------------------- policy

# Engine settings: directive -> (config key, kind)
SETTINGS = {
    "secruleengine": ("rule_engine", "enum:on,off,detectiononly"),
    "secrequestbodyaccess": ("request_body_access", "enum:on,off"),
    "secresponsebodyaccess": ("response_body_access", "enum:on,off"),
    "secrequestbodylimit": ("request_body_limit", "int"),
    "secrequestbodynofileslimit": ("request_body_no_files_limit", "int"),
    "secrequestbodyinmemorylimit": ("request_body_in_memory_limit", "int"),
    "secrequestbodylimitaction": ("request_body_limit_action", "enum:reject,processpartial"),
    "secrequestbodyjsondepthlimit": ("request_body_json_depth_limit", "int"),
    "secargumentslimit": ("arguments_limit", "int"),
    "secresponsebodylimit": ("response_body_limit", "int"),
    "secresponsebodylimitaction": ("response_body_limit_action", "enum:reject,processpartial"),
    "secargumentseparator": ("argument_separator", "str"),
    "seccookieformat": ("cookie_format", "str"),
    "seccookiev0separator": ("cookie_v0_separator", "str"),
    "secpcrematchlimit": ("pcre_match_limit", "int"),
    "secpcrematchlimitrecursion": ("pcre_match_limit_recursion", "int"),
    "secunicodemapfile": ("unicode_map_file", "str*"),
    "secunicodecodepage": ("unicode_code_page", "int"),
    "seccollectiontimeout": ("collection_timeout", "int"),
    "secxmlexternalentity": ("xml_external_entity", "enum:on,off"),
    "secparsexmlintoargs": ("parse_xml_into_args", "enum:on,off,onlyargs"),
    "secinterceptonerror": ("intercept_on_error", "enum:on,off"),
    "seccontentinjection": ("content_injection", "enum:on,off"),
    "secstreaminbodyinspection": ("stream_in_body_inspection", "enum:on,off"),
    "secstreamoutbodyinspection": ("stream_out_body_inspection", "enum:on,off"),
    "secruleinheritance": ("rule_inheritance", "enum:on,off"),
    "secuploadkeepfiles": ("upload_keep_files", "enum:on,off,relevantonly"),
    "secuploadfilelimit": ("upload_file_limit", "int"),
}
# v2 defaults (apache2_config.c merge_directory_configs / defaults)
DEFAULTS = {
    "rule_engine": "off", "request_body_access": "off", "response_body_access": "off",
    "request_body_limit": 134217728, "request_body_no_files_limit": 1048576,
    "request_body_in_memory_limit": 131072, "request_body_limit_action": "reject",
    "response_body_limit": 524288, "response_body_limit_action": "reject",
    # None until set: the default text/plain + text/html applies only if no
    # SecResponseBodyMimeType was given and the list was never cleared
    "response_body_mime_types": None, "argument_separator": "&", "cookie_format": "0",
    "pcre_match_limit": 1500, "pcre_match_limit_recursion": 1500,
    "upload_keep_files": "off", "upload_file_limit": 100,
}
# Directives with no effect on rule evaluation (logging, files, server info).
IGNORED = {d.lower() for d in """SecDebugLog SecDebugLogLevel SecAuditEngine SecAuditLog SecAuditLog2
SecAuditLogParts SecAuditLogRelevantStatus SecAuditLogType SecAuditLogFormat SecAuditLogStorageDir
SecAuditLogDirMode SecAuditLogFileMode SecTmpDir SecDataDir SecUploadDir
SecUploadFileMode SecTmpSaveUploadedFiles SecComponentSignature SecServerSignature
SecStatusEngine SecRulePerfTime SecSensorId SecWebAppId SecCacheTransformations""".split()}


@dataclass
class Policy:
    config: dict = field(default_factory=lambda: dict(DEFAULTS))
    phases: dict = field(default_factory=lambda: {p: [] for p in range(1, 6)})
    files: list = field(default_factory=list)
    path_map: dict = field(default_factory=dict)   # container path prefix -> local dir

    def local_path(self, path, base_file=None):
        """Local file for a path in the configuration: container prefixes are
        mapped; a relative path is relative to the file that names it
        (apache2_config.c resolve_relative_path)."""
        for prefix, local in self.path_map.items():
            if path.startswith(prefix.rstrip("/") + "/"):
                return os.path.join(local, path[len(prefix.rstrip("/")) + 1:])
        if os.path.isabs(path):
            return path
        base = os.path.dirname(base_file) if base_file else self.path_map.get("/policy", ".")
        return os.path.join(base, path)

    def rules(self, phase):
        """Executable rules of a phase, in order (placeholders excluded)."""
        return [r for r in self.phases[phase] if r.placeholder is None]

    def chains(self, phase):
        """Group a phase's executable rules into chains (lists of Rules)."""
        out, cur = [], []
        for r in self.rules(phase):
            cur.append(r)
            if r.actionset.is_chained != 1:
                out.append(cur)
                cur = []
        if cur:
            out.append(cur)
        return out


class Parser:
    def __init__(self, path_map=None, engine="v2"):
        self.engine = engine                # "v3": v3's use of SecDefaultAction (see default_action)
        self.v3_defaults, self.v3_block_rules = {}, []
        self.v3_phase1 = engine == "v3"     # a rule without phase is in phase 1 (rule.h), not 2
        # path_map: {"/policy": "<local dir>"} to resolve Include paths
        self.path_map = path_map or {}
        self.policy = Policy(path_map=self.path_map)
        self.default_actionset = None
        self.chain_starter = None
        self.placeholders_wanted = set()
        self.ids = set()

    # -- files
    def parse_file(self, path):
        path = os.path.abspath(path)
        self.policy.files.append(path)
        with open(path, encoding="utf-8", errors="surrogateescape") as f:
            text = f.read()
        for line_no, line in _cfg_logical_lines(text):
            if not line or line.startswith("#"):
                continue
            if line.startswith("<"):
                raise Unsupported("%s:%d: configuration sections (%s) are not supported"
                                  % (path, line_no, line.split()[0]))
            name, rest = getword_conf(line)
            self.directive(path, line_no, name, split_args(rest))
        return self.policy

    def _resolve(self, pattern, base):
        for prefix, local in self.path_map.items():
            if pattern.startswith(prefix.rstrip("/") + "/"):
                pattern = os.path.join(local, pattern[len(prefix.rstrip("/")) + 1:])
        if not os.path.isabs(pattern):
            pattern = os.path.join(os.path.dirname(base), pattern)
        return sorted(glob.glob(pattern))

    # -- directives
    def directive(self, path, line, name, args):
        d = name.lower()
        where = "%s:%d" % (path, line)
        if d in ("include", "includeoptional"):
            files = self._resolve(args[0], path)
            if not files and d == "include" and not glob.has_magic(args[0]):
                raise ConfigError("%s: Include file not found: %s" % (where, args[0]))
            for f in files:
                self.parse_file(f)
        elif d == "secrule":
            if len(args) not in (2, 3):
                raise ConfigError("%s: SecRule takes two or three arguments" % where)
            self.add_rule(path, line, "SecRule", args[0], args[1], args[2] if len(args) == 3 else None)
        elif d == "secaction":
            self._take(where, name, args, 1)
            self.add_rule(path, line, "SecAction", "REMOTE_ADDR", "@unconditionalMatch", args[0])
        elif d == "secmarker":
            self._take(where, name, args, 1)
            self.add_marker(path, line, args[0])
        elif d == "secdefaultaction":
            self._take(where, name, args, 1)
            self.default_action(where, args[0])
        elif d in ("secruleremovebyid", "secruleremovebytag", "secruleremovebymsg"):
            for a in args:
                self.remove_rules(d[len("secruleremoveby"):], a)
        elif d == "secresponsebodymimetypesclear":
            self._take(where, name, args, 0)
            self.policy.config["response_body_mime_types"] = []
            self.policy.config["response_body_mime_types_cleared"] = True
        elif d == "secruleupdatetargetbyid":
            if len(args) not in (2, 3):
                raise ConfigError("%s: SecRuleUpdateTargetById takes two or three arguments" % where)
            self.update_targets(where, args[0], args[1], args[2] if len(args) == 3 else None)
        elif d == "secruleupdateactionbyid":
            self._take(where, name, args, 2)
            self.update_action(where, args[0], args[1])
        elif d == "secresponsebodymimetype":
            # cmd_response_body_mime_type: each argument is added to the table;
            # "null" stands for responses without a Content-Type.
            types = self.policy.config.get("response_body_mime_types") or []
            for a in args:
                if a.lower() not in types:
                    types.append(a.lower())
            self.policy.config["response_body_mime_types"] = types
        elif d in SETTINGS:
            key, kind = SETTINGS[d]
            c = self.policy.config
            c[key] = self._setting(where, name, kind, args)
            # apache2_config.c: DetectionOnly forces ProcessPartial, also on
            # limit actions set before it; a later Reject has no effect
            if d == "secruleengine" and c[key] == "detectiononly":
                c["request_body_limit_action"] = c["response_body_limit_action"] = "processpartial"
            elif key.endswith("_limit_action") and c.get("rule_engine") == "detectiononly":
                c[key] = "processpartial"
        elif d in IGNORED:
            pass
        else:
            raise Unsupported("%s: directive %s is not supported" % (where, name))

    @staticmethod
    def _take(where, name, args, n):
        if len(args) != n:
            raise ConfigError("%s: %s takes %d argument(s)" % (where, name, n))

    @staticmethod
    def _setting(where, name, kind, args):
        if kind == "str*":
            return args
        if len(args) != 1:
            raise ConfigError("%s: %s takes one argument" % (where, name))
        v = args[0]
        if kind == "int":
            if not re.fullmatch(r"\d+", v):
                raise ConfigError("%s: invalid value for %s: %s" % (where, name, v))
            return int(v)
        if kind.startswith("enum:"):
            if v.lower() not in kind[5:].split(","):
                raise ConfigError("%s: invalid value for %s: %s" % (where, name, v))
            return v.lower()
        return v

    def default_action(self, where, text):
        """cmd_default_action"""
        s = create_actionset(text)
        if s.intercept_action is NOT_SET:
            raise ConfigError("%s: SecDefaultAction must specify a disruptive action." % where)
        if s.phase is NOT_SET:
            raise ConfigError("%s: SecDefaultAction must specify a phase." % where)
        if any(getattr(s, f) is not NOT_SET for f in ("id", "rev", "version", "maturity", "accuracy", "msg")):
            raise ConfigError("%s: SecDefaultAction must not contain any metadata actions." % where)
        if s.is_chained is not NOT_SET:
            raise ConfigError("%s: SecDefaultAction must not use chain." % where)
        if s.skip_count is not NOT_SET:
            raise ConfigError("%s: SecDefaultAction must not use skip." % where)
        if s.skip_after is not NOT_SET:
            raise ConfigError("%s: SecDefaultAction must not use skipAfter." % where)
        if self.engine == "v3":
            # One per phase, whatever comes between (RulesSet::m_defaultActions);
            # a rule takes the disruptive action only with `block`, at run time,
            # so where the default stands in the file does not matter.
            self.v3_defaults[s.phase] = s
            return
        # Used as written: v2 does not merge it with the built-in default.
        self.default_actionset = s

    def add_rule(self, path, line, kind, targets, args, actions):
        """add_rule (apache2_config.c) + msre_rule_create (re.c)"""
        where = "%s:%d" % (path, line)
        try:
            tlist = parse_targets(targets, self.engine != "v3")
            op_name, op_param, op_negated = parse_operator(args)
            aset = create_actionset(actions) if actions is not None else None
        except ConfigError as e:
            raise ConfigError("%s: %s" % (where, e)) from None
        if self.chain_starter is None:
            if aset is None:
                raise ConfigError("%s: Rules must have at least id action" % where)
            if aset.id is NOT_SET:
                raise ConfigError("%s: No action id present within the rule" % where)
            if aset.id in self.ids:
                raise ConfigError("%s: Found another rule with the same id" % where)
            self.ids.add(aset.id)
        if self.default_actionset is None:
            self.default_actionset = default_actionset()
            if self.v3_phase1:
                self.default_actionset.phase = 1
        if aset is not None and self.chain_starter is not None:
            if aset.intercept_action is not NOT_SET:
                raise ConfigError("%s: Disruptive actions can only be specified by chain starter rules." % where)
            if aset.skip_after is not NOT_SET:
                raise ConfigError("%s: SkipAfter actions can only be specified by chain starter rules." % where)
            if aset.phase is not NOT_SET:
                raise ConfigError("%s: Execution phases can only be specified by chain starter rules." % where)
            if any(getattr(aset, f) is not NOT_SET for f in
                   ("id", "rev", "msg", "severity", "version", "accuracy", "maturity", "logdata")):
                raise ConfigError("%s: Metadata actions can only be specified by chain starter rules." % where)
            if aset.skip_count is not NOT_SET:
                raise ConfigError("%s: The skip action can only be used by chain starter rules." % where)
        merged = merge(self.default_actionset, aset)
        merged.parent_intercept_action_rec = self.default_actionset.intercept_action_rec
        merged.parent_intercept_action = self.default_actionset.intercept_action
        if self.engine == "v3" and aset is not None and aset.block == 1:
            self.v3_block_rules.append(merged)
        if merged.phase == 5 and merged.intercept_action not in (
                ACTION_ALLOW, ACTION_ALLOW_REQUEST, ACTION_NONE):
            raise ConfigError("%s: Disruptive actions cannot be specified in the logging phase." % where)
        rule = Rule(kind, path, line, targets, tlist, op_name, op_param, op_negated, merged)
        if self.chain_starter is not None:
            rule.chain_starter = self.chain_starter
            merged.phase = self.chain_starter.actionset.phase
        if merged.is_chained != 1:
            self.chain_starter = None
        elif self.chain_starter is None:
            self.chain_starter = rule
        if merged.skip_after is not NOT_SET and self.engine != "v3":   # v3: only SecMarker is a target
            self.placeholders_wanted.add(merged.skip_after)
        phase = merged.phase
        if phase not in self.policy.phases:
            raise ConfigError("%s: Internal Error: Failed to add rule to the ruleset." % where)
        merged.set_defaults()
        self.policy.phases[phase].append(rule)
        if merged.id is not None and merged.id in self.placeholders_wanted:
            ph = Rule(kind, path, line, targets, tlist, op_name, op_param, op_negated, merged,
                      rule.chain_starter, "skipafter")
            self.policy.phases[phase].append(ph)
            self.placeholders_wanted.discard(merged.id)
        return rule

    def add_marker(self, path, line, marker_id):
        """add_marker: a placeholder rule in every phase."""
        aset = create_actionset("t:none,pass,marker:" + marker_id)
        aset.set_defaults()
        rule = Rule("SecMarker", path, line, "REMOTE_ADDR", [Target("REMOTE_ADDR", None)],
                    "noMatch", "", False, aset, None, "marker")
        for p in range(1, 6):
            self.policy.phases[p].append(rule)
        self.placeholders_wanted.discard(aset.id)

    def fetch_rule(self, rule_id, offset):
        """msre_ruleset_fetch_rule"""
        for p in range(1, 6):
            rules = self.policy.phases[p]
            for i, r in enumerate(rules):
                if (not r.actionset.is_chained or r.chain_starter is None) and r.actionset.id == rule_id:
                    if offset == 0:
                        return r if r.placeholder is None else None
                    if i + offset < len(rules):
                        ro = rules[i + offset]
                        return ro if ro.placeholder is None else None
        return None

    def update_action(self, where, p1, text):
        """cmd_rule_update_action_by_id / update_rule_action"""
        if _atoi(p1) <= 0:
            raise ConfigError("%s: Invalid value for ID for update action: %s" % (where, p1))
        rule_id, _, off = p1.partition(":")
        rule = self.fetch_rule(rule_id if off else p1, _atoi(off) if off else 0)
        if rule is None:
            return  # v2 only logs "Rule not found"
        new = create_actionset(text)
        if new.id is not NOT_SET and rule.actionset.id is not None and rule.actionset.id != new.id:
            raise ConfigError("%s: Rule IDs cannot be updated via SecRuleUpdateActionById." % where)
        if new.phase is not NOT_SET and rule.actionset.phase != new.phase:
            raise ConfigError("%s: Rule phases cannot be updated via SecRuleUpdateActionById." % where)
        rule.actionset = merge(rule.actionset, new)
        rule.actionset.set_defaults()

    def update_targets(self, where, id_range, target_list, replace):
        """msre_ruleset_rule_update_target_matching_exception (by id)"""
        for p in range(1, 6):
            mode = 0
            for r in self.policy.phases[p]:
                if mode == 0:
                    if (r.placeholder is None and r.actionset.id is not None
                            and rule_id_in_range(_atoi(r.actionset.id), id_range)):
                        self._update_rule_targets(where, r, target_list, replace)
                        if r.actionset.is_chained:
                            mode = 2
                    elif r.actionset.is_chained:
                        mode = 1
                else:
                    if mode == 2:
                        self._update_rule_targets(where, r, target_list, replace)
                    if not r.actionset.is_chained:
                        mode = 0

    @staticmethod
    def _split_update_target(t):
        """The strchr-based splitting of update_rule_target_ex."""
        negated = counting = False
        if "!" in t:
            t, negated = t[t.index("!") + 1:], True
        elif "&" in t:
            t, counting = t[t.index("&") + 1:], True
        name, sep, value = t.partition(":")
        return name, (value if sep else None), negated, counting

    @staticmethod
    def _find_target(rule, name, value, negated, counting):
        for t in rule.targets:
            if t.removed or (t.raw_name or t.name).lower() != name.lower():
                continue
            if t.negated != negated or t.counting != counting:
                continue
            if value is not None and t.selector is not None:
                if t.selector.lower() == value.lower():
                    return t
            elif value is None and t.selector is None:
                return t
        return None

    def _update_rule_targets(self, where, rule, target_list, replace):
        """update_rule_target_ex"""
        matched = None
        if replace is not None:
            name, value, neg, cnt = self._split_update_target(replace)
            if name.upper() not in VARIABLES:
                raise ConfigError("%s: Error to update target - [%s] is not valid target" % (where, name))
            matched = self._find_target(rule, name, value, neg, cnt)
            if matched is not None:
                matched.removed = True
        appended = False
        for piece in [x for x in target_list.split(",") if x]:
            if replace is not None:
                if matched is None:
                    raise ConfigError("%s: Cannot find variable to replace" % where)
                rule.targets.extend(parse_targets(piece))
                appended = True
                continue
            name, value, neg, cnt = self._split_update_target(piece)
            if name.upper() not in VARIABLES:
                raise ConfigError("%s: Error to update target - [%s] is not valid target" % (where, name))
            if self._find_target(rule, name, value, neg, cnt) is None:
                rule.targets.extend(parse_targets(piece))
                appended = True
        if appended:
            rule.targets_text = "|".join(t.text() for t in rule.targets if not t.removed)

    def remove_rules(self, by, param):
        """msre_ruleset_phase_rule_remove_with_exception"""
        def match(rule):
            a = rule.actionset
            if by == "id":
                return a.id is not None and rule_id_in_range(_atoi(a.id), param)
            if by == "msg":
                return a.msg is not None and re.search(param, a.msg) is not None
            return any(x.name == "tag" and re.search(param, x.param) for x in a.actions)

        for p, rules in self.policy.phases.items():
            kept, mode = [], 0
            for r in rules:
                if mode == 0:
                    remove = r.placeholder is None and match(r)
                    if remove:
                        if r.actionset.is_chained:
                            mode = 2
                    else:
                        if r.actionset.is_chained:
                            mode = 1
                        kept.append(r)
                else:
                    if mode != 2:
                        kept.append(r)
                    if not r.actionset.is_chained:
                        mode = 0
            self.policy.phases[p] = kept


def rule_id_in_range(ruleid, rng):
    for part in rng.split(","):
        if not part:
            continue
        if "-" in part:
            start, _, end = part.partition("-")
            if _atoi(start) <= ruleid <= _atoi(end):
                return True
        elif ruleid == _atoi(part):
            return True
    return False


def parse_policy_dir(directory, path_map=None, engine="v2"):
    """Parse a harness policy directory (*.conf, in glob order, as IncludeOptional)."""
    directory = os.path.abspath(directory)
    pm = {"/policy": directory}
    pm.update(path_map or {})
    p = Parser(pm, engine)
    for f in sorted(glob.glob(os.path.join(directory, "*.conf"))):
        p.parse_file(f)
    for a in p.v3_block_rules:
        if a.phase in p.v3_defaults:
            a.intercept_action = p.v3_defaults[a.phase].intercept_action
    finalize(p.policy)
    return p.policy


def finalize(policy):
    """Defaults that depend on the whole configuration (apache2_config.c)."""
    c = policy.config
    if c.get("response_body_mime_types") is None:
        c["response_body_mime_types"] = ([] if c.get("response_body_mime_types_cleared")
                                         else ["text/plain", "text/html"])
