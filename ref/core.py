"""Reference implementation of the ModSecurity semantics (ModSecurity_sem.pdf).

`admit` is Algorithm 1. A SecLang policy (policy/seclang.py) is first
translated into the spec's model by `compile_policy`: a policy maps each
phase to a sequence of rule chains (R, a), a rule is (o, F, phi, E).

The spec is parameterized by a `Spec` (revision). REV0 is the document as
written. Where REV0 is silent about a construct (engine mode, flow control),
it is ignored and a warning is recorded, so that the comparison exposes the
difference; where REV0 has nothing to map it to (an action outside {pass,
deny, allow, allowphase}, run-time ctl), the policy is Unsupported.

REV4 (spec/semantics-rev4.typ) is Algorithm 1 with three changed calls, each
a flag of `Spec`; everything else ModSecurity v2 and the CRS need is
compiled away by ref/specialize.py for the policy's fixed configuration.
"""

from dataclasses import dataclass, field

from errors import OperatorError, Unsupported
from functions import Operators, Transforms, expand_macros
from model import State
import seclang


@dataclass(frozen=True)
class Spec:
    name: str = "rev0"
    # Match(v, phi, s): operator parameters may contain macros (%{tx.x}).
    match_sees_state: bool = False
    # Apply(s, E, v): effects may refer to the matched value (%{MATCHED_VAR}).
    apply_sees_match: bool = False
    # Captures are an effect of Apply (on a successful match): the groups go
    # into TX:0-9 before the rule's other effects.
    capture_effect: bool = False
    # The policy is translated for its fixed configuration by ref/specialize.py
    # (static flow control, ctl removal and skips as guards, engine mode, body
    # rejection, MATCHED_VARS resets).
    specialize: bool = False
    # specialize: drop captures and setvars that no rule reads.
    prune: bool = False
    # multiMatch: Transform yields the value before the first transformation and
    # after each one that changes it (all revisions; switched off for ablation).
    transform_multi: bool = True


REV0 = Spec()
# Rev0's Algorithm 1 with Match(v, phi<t,s>) and Apply(s, E, n, v); the rest is
# in the translation (ref/specialize.py).
REV4 = Spec("rev4", match_sees_state=True, apply_sees_match=True, specialize=True, prune=True,
            capture_effect=True)
SPECS = {"rev0": REV0, "rev4": REV4}

# ctl settings that only change what Parse sees (the trace oracle reflects
# them), and settings without effect on the decision or the state.
CTL_PARSE = {"requestbodyprocessor", "forcerequestbodyvariable", "requestbodyaccess",
             "responsebodyaccess", "requestbodylimit", "ruleremovetargetbyid",
             "ruleremovetargetbytag", "ruleremovetargetbymsg"}
CTL_INERT = {"auditengine", "auditlogparts", "debugloglevel"}
# Settings that change which rules run (specialize compiles them away).
CTL_CORE = {"ruleremovebyid", "ruleremovebytag", "ruleremovebymsg", "ruleengine"}
# The CTL_PARSE settings the modeled Parse follows (they are part of the state).
CTL_PARSE_MODELED = CTL_PARSE - {"requestbodylimit"}


# ---------------------------------------------------------------- model

@dataclass
class ARule:
    """r = (o, F, phi, E), with the SecLang rule it came from."""
    key: str                 # "file:line", as v2 reports it
    src: object              # seclang.Rule
    targets: list            # o
    transforms: list         # F
    op: tuple                # phi = (name, param, negated)
    effects: list            # E: the rule's setvar actions, in action-table order
    capture: bool = False
    multi: bool = False      # multiMatch: Transform yields several values
    parse_fn: object = None  # specialize: synthetic rule, Parse(o, t, s, i) = parse_fn(t, s, i)


@dataclass
class AChain:
    rules: list              # R
    action: str              # a in {pass, deny, allow, allowphase[, allowrequest]}
    skip: int = 0            # full: skip the next n chains after a full match
    skip_after: str = None   # full: skip to the marker m after a full match
    name: str = None         # specialize: the key of a chain whose first rule is a guard

    @property
    def key(self):
        return self.name or self.rules[0].key


@dataclass
class Marker:
    """full: a position in P[i] that skipAfter can jump to
    (SecMarker, or the placeholder after a rule whose id is a skipAfter target)."""
    id: str


@dataclass
class APolicy:
    phases: dict             # i -> [AChain | Marker]
    config: dict
    warnings: list = field(default_factory=list)
    engine: str = "on"       # full: "on" | "detectiononly" | "off"; otherwise "on"
    source: object = None    # the seclang.Policy (data files, Unicode map)
    dropped: set = None      # specialize: keys of the rules the translation removed
    stats: dict = None       # specialize: what the translation did
    _funcs: tuple = None

    def functions(self):
        """(Transforms, Operators) of this policy, shared by its transactions
        (they keep only caches: compiled patterns, loaded data files)."""
        if self._funcs is None:
            self._funcs = (Transforms(self.config, self.source), Operators(self.config, self.source))
        return self._funcs


# Actions without an effect on the state or the decision.
INERT = {"id", "rev", "msg", "logdata", "accuracy", "maturity", "ver", "severity", "tag", "chain",
         "log", "nolog", "auditlog", "noauditlog", "phase", "status", "t", "multiMatch",
         "sanitiseArg", "sanitizeArg", "sanitiseMatched", "sanitizeMatched", "sanitiseMatchedBytes",
         "sanitizeMatchedBytes", "sanitiseRequestHeader", "sanitizeRequestHeader",
         "sanitiseResponseHeader", "sanitizeResponseHeader", "marker",
         # creates a persistent collection; the state is TX only, and setvar on
         # another collection is Unsupported
         "initcol",
         # disruptive/flow actions are handled at chain level
         "block", "deny", "drop", "pass", "allow", "redirect", "proxy", "skip", "skipAfter", "pause"}

DECISIONS = {seclang.ACTION_NONE: "pass", seclang.ACTION_DENY: "deny", seclang.ACTION_DROP: "deny",
             seclang.ACTION_REDIRECT: "deny", seclang.ACTION_PROXY: "deny",
             seclang.ACTION_ALLOW: "allow", seclang.ACTION_ALLOW_PHASE: "allowphase",
             seclang.ACTION_ALLOW_REQUEST: "allowrequest"}


def rule_key(r):
    return "%s:%d" % (r.file.rsplit("/", 1)[-1], r.line)


def compile_rule(r, spec, warnings, oracle=False, full=False):
    """oracle: Parse/Transform/Match come from v2's trace (ref/oracle.py), so
    variables, multiMatch and Parse-level ctl settings need no model.
    full: run-time ctl settings are kept as effects (see compile_policy)."""
    # variables Parse does not model raise Unsupported when they are evaluated
    effects, capture = [], False
    for a in r.actionset.actions:
        if a.name in ("setvar", "expirevar", "deprecatevar"):
            effects.append(a)
        elif a.name == "capture":
            capture = True
        elif a.name == "ctl":
            kind = a.param.split("=", 1)[0].strip().lower()
            if kind in CTL_CORE and full:
                effects.append(a)
            elif kind in CTL_PARSE_MODELED and full and not oracle:
                effects.append(a)
            elif kind in CTL_INERT or (kind in CTL_PARSE and oracle):
                pass
            else:
                raise Unsupported("%s: ctl:%s" % (rule_key(r), kind))
        elif a.name == "multiMatch":
            pass   # ARule.multi
        elif a.name not in INERT:
            raise Unsupported("%s: action %s" % (rule_key(r), a.name))
    multi = any(a.name == "multiMatch" for a in r.actionset.actions)
    return ARule(rule_key(r), r, r.targets, r.transformations(),
                 (r.op_name, r.op_param, r.op_negated), effects, capture, multi)


def _phase_items(pol, i):
    """Chains and placeholders of phase i, in order."""
    items, cur = [], []
    for r in pol.phases[i]:
        if r.placeholder is not None:
            items.append(Marker(r.actionset.id))
            continue
        cur.append(r)
        if r.actionset.is_chained != 1:
            items.append(cur)
            cur = []
    if cur:
        items.append(cur)
    return items


def compile_policy(pol, spec=REV0, oracle=False, full=False):
    """SecLang policy -> (C1, C2, C3, C4).

    full: also what REV0 has no place for (markers, skip/skipAfter,
    allowrequest, run-time ctl, the engine mode), as the input of REV4's
    translation (ref/specialize.py)."""
    if spec.specialize and not full:
        return _compile_specialized(pol, spec, oracle)
    warnings = []
    engine = pol.config.get("rule_engine", "off")
    if engine != "on" and not full:
        warnings.append("SecRuleEngine %s: not modeled by %s (rules run as if On)" % (engine, spec.name))
    phases = {}
    for i in range(1, 5):
        items = []
        for chain in _phase_items(pol, i):
            if isinstance(chain, Marker):
                if full:
                    items.append(chain)
                continue
            starter = chain[0].actionset
            if (starter.skip_count or starter.skip_after) and not full:
                warnings.append("%s: skip/skipAfter not modeled by %s (ignored)" % (rule_key(chain[0]), spec.name))
            act = DECISIONS.get(starter.intercept_action)
            if act is None or (act == "allowrequest" and not full):
                raise Unsupported("%s: disruptive action %s not in %s" % (
                    rule_key(chain[0]), starter.intercept_action, spec.name))
            c = AChain([compile_rule(r, spec, warnings, oracle, full) for r in chain], act)
            if full:
                c.skip, c.skip_after = starter.skip_count or 0, starter.skip_after
            items.append(c)
        phases[i] = items
    return APolicy(phases, pol.config, warnings, engine if full else "on", pol)


def _compile_specialized(pol, spec, oracle):
    """specialize: compile with markers, skips and run-time ctl, then translate."""
    import specialize
    if oracle:
        raise Unsupported("%s: trace-guided runs are not supported (the policy is translated)" % spec.name)
    return specialize.specialize(compile_policy(pol, spec, full=True), do_prune=spec.prune)


# --------------------------------------------------------------- tracing

class Trace:
    """Normalized trace, comparable with harness-v2 traces (diff/normalize.py)."""

    def __init__(self):
        self.events = []

    def add(self, **e):
        self.events.append(e)


# ----------------------------------------------------- auxiliary functions

class Context:
    """What Parse/Match/Apply may look at while one rule is evaluated."""

    def __init__(self, t, s, phase, rule, spec, match_t=None):
        self.t, self.s, self.phase, self.rule, self.spec = t, s, phase, rule, spec
        # the variables of the match (MATCHED_VAR*) come from the state even
        # when the transaction is hidden (Apply sees the match, not t)
        self.match_t = match_t or t

    def resolve_macro(self, name, key):
        try:
            target = seclang.parse_targets(name if key is None else "%s:%s" % (name, key))[0]
        except seclang.ConfigError:
            return b""
        t = self.t
        if target.name in ("MATCHED_VAR", "MATCHED_VAR_NAME", "MATCHED_VARS", "MATCHED_VARS_NAMES"):
            if not self.spec.apply_sees_match:
                return b""
            t = self.match_t
        if target.name == "TX":     # the state itself; available wherever s is
            hit = self.s.tx.get((key or "").lower())
            return hit[1] if hit else b""
        try:
            vals = t.values(target, self.s, self.phase, self.rule.src if self.rule else None)
        except Unsupported:
            return b""
        return vals[0][1] if vals else b""


class Aux:
    """Parse, Transform, Match, Apply of the spec, for one transaction."""

    def __init__(self, t, P, spec, trace):
        self.t, self.spec, self.trace = t, spec, trace
        self.tfns, self.ops = P.functions()

    def parse(self, r, s, i):
        if r.parse_fn is not None:                          # specialize: synthetic rule
            return r.parse_fn(self.t, s, i)
        V = self.t.parse(r.src, s, i)
        if s.removed_targets:                               # ctl:ruleRemoveTarget*
            # fetch_target_exception compares var->name, or for a variable
            # whose parameter is not in its name (XML) "name:param"
            V = [x for x in V if not target_excluded(
                r.src, x[2] if ":" not in x[0] and x[2].startswith(x[0] + ":") else x[0], s.removed_targets)]
        return V

    def capture(self, s, r, res):
        """The captured groups into TX:0-9 (s is a copy)."""
        # re_operators.c: @rx clears TX:0-9, then writes its groups; @pm and
        # @pmFromFile write TX:0, then remove TX:1-9; the other capturing
        # operators (libinjection, @gsbLookup, @rbl; msc_util.c
        # set_match_to_tx) write TX:0 alone.
        op = r.op[0].lower()
        s.tx = dict(s.tx)
        if op == "rx":
            for k in range(10):
                s.tx.pop(str(k), None)
        for k, g in zip(res.capture_names or range(10), res.captures[:10]):
            s.tx[str(k)] = (str(k), g)
            self.trace.add(t="effect", key=r.key, op="set", var="tx.%s" % k, value=_txt(g))
        if op in ("pm", "pmf", "pmfromfile"):
            for k in range(1, 10):
                s.tx.pop(str(k), None)
        return s

    def transform(self, v, F, multi=False):
        """Transform(v, F): one value, or with multiMatch the list of values
        the operator sees (re.c)."""
        return self.tfns.multi(v, F) if multi else [self.tfns(v, F)]

    def match(self, v, r, s, i):
        name, param, negated = r.op
        ctx = Context(self.t, s if self.spec.match_sees_state else State(), i, r, self.spec)
        if not self.spec.match_sees_state:
            ctx.t = _Empty()
        res = self.ops.run(name, param, v, ctx)
        return res.matched != negated, res

    def apply(self, s, r, i, name, value, res):
        """Apply(s, E) for a successful match of value `value` (named `name`)."""
        s = s.copy()
        if self.spec.apply_sees_match and r.parse_fn is None:   # synthetic rules record no match
            s.matched_var = (name, value)
            s.matched_vars.append((name, value))
        if self.spec.capture_effect and r.capture and res.captures:
            # capture_effect: the groups of the match are the first effect
            s = self.capture(s, r, res)
        # Apply(s, E) sees the state only; the matched value comes with
        # apply_sees_match.
        ctx = Context(_Empty(), s, i, r, self.spec, self.t)
        for a in r.effects:
            if a.name == "mvreset":                         # specialize: MATCHED_VARS reset
                s.matched_vars = []
            elif a.name == "ctl":
                s = ctl(s, a.param, self.trace, r.key)
            elif a.name in ("expirevar", "deprecatevar"):
                # time-based: no effect within one transaction on TX; other
                # collections persist across transactions (not in the state)
                col = expand_macros(a.param.encode("utf-8", "surrogateescape"), ctx).split(b".", 1)[0]
                if col.lower() != b"tx":
                    raise Unsupported("%s on collection %s" % (a.name, col.decode("latin-1")))
            else:
                s = setvar(s, a.param, ctx, self.trace, r.key)
            ctx.s = s
        return s


class _Empty:
    """A transaction without any values (REV0's Match and Apply see no context)."""

    def values(self, *a):
        return []


def _txt(b):
    """Trace representation of a byte string: one character per byte."""
    return b.decode("latin-1")


def _atoi(b):
    import re
    m = re.match(rb"\s*([+-]?\d+)", b)
    return int(m.group(1)) if m else 0


def ctl(s, param, trace, key):
    """re_actions.c msre_action_ctl_execute, for the settings that change what
    Parse sees (CTL_PARSE_MODELED; specialize compiles away CTL_CORE)."""
    name, _, value = param.partition("=")
    name, value = name.strip().lower(), value.strip()
    s = s.copy()
    if name == "requestbodyprocessor":
        s.reqbody_processor = value
    elif name == "requestbodyaccess":
        s.reqbody_access = _boolean(value, s.reqbody_access)
    elif name == "responsebodyaccess":
        s.resbody_access = _boolean(value, s.resbody_access)
    elif name == "forcerequestbodyvariable":
        if value.lower() in ("on", "off"):
            s.force_reqbody = value.lower() == "on"
    elif name in ("ruleremovetargetbyid", "ruleremovetargetbytag", "ruleremovetargetbymsg"):
        parts = [x for x in value.split(";") if x]   # apr_strtok(";")
        if len(parts) >= 2:
            s.removed_targets = s.removed_targets + [(name[len("ruleremovetargetby"):], parts[0], parts[1])]
    trace.add(t="effect", key=key, op="ctl", var=name, value=value, silent=True)
    return s


def _boolean(value, old):
    """msc_util.c parse_boolean: on/true/1, off/false/0 (otherwise ctl fails)."""
    v = value.lower()
    if v in ("on", "true", "1"):
        return True
    if v in ("off", "false", "0"):
        return False
    return old


def target_excluded(rule, name, removed_targets):
    """re.c execute_operator / fetch_target_exception: is the value named
    `name` of this rule removed by ctl:ruleRemoveTargetBy*? Names compare
    case-insensitively, a target without a key removes the whole collection."""
    import pcre
    a = rule.actionset
    myname, colon, myvalue = name.partition(":")
    myvalue = myvalue if colon else None
    for kind, param, targets in removed_targets:
        if kind == "id":
            if a.id is None or not seclang.rule_id_in_range(seclang._atoi(a.id), param):
                continue
        elif kind == "msg":
            if a.msg is None or pcre.cached(param.encode("utf-8", "surrogateescape")).search(
                    a.msg.encode("utf-8", "surrogateescape")) is None:
                continue
        elif kind == "tag":
            rx = pcre.cached(param.encode("utf-8", "surrogateescape"))
            if not any(rx.search(x.param.encode("utf-8", "surrogateescape")) is not None
                       for x in a.actions if x.name == "tag"):
                continue
        for target in (x for x in targets.split(",") if x):
            tname, tcolon, tvalue = target.partition(":")
            if tname.lower() != myname.lower():
                continue
            if not tcolon or (myvalue is not None and tvalue.lower() == myvalue.lower()):
                return True
    return False


def setvar(s, param, ctx, trace, key):
    """re_actions.c msre_action_setvar_parse/_execute (TX only)."""
    name, eq, value = param.partition("=")
    value = value.lstrip(" \t\n\r\x0b\x0c") if eq else "1"
    # re_actions.c: the expanded name goes through log_escape_nq_ex
    from model import log_escape_nq
    name_b = log_escape_nq(expand_macros(name.encode("utf-8", "surrogateescape"), ctx)).encode("latin-1")
    negated = name_b.startswith(b"!")
    if negated:
        name_b = name_b[1:]
    col, dot, var = name_b.partition(b".")
    if not dot:
        return s
    if col.lower() != b"tx":
        raise Unsupported("setvar on collection %s" % col.decode("latin-1"))
    var_s = _txt(var)
    lk = var_s.lower()
    s.tx = dict(s.tx)
    if negated:
        s.tx.pop(lk, None)
        trace.add(t="effect", key=key, op="unset", var="tx." + lk)
        return s
    vb = value.encode("utf-8", "surrogateescape")
    if vb[:1] in (b"+", b"-"):
        old = s.tx.get(lk)
        base = _atoi(old[1]) if old else 0
        new = max(base + _atoi(expand_macros(vb, ctx)), 0)  # counters never go below zero
        stored = old[0] if old else var_s
        s.tx[lk] = (stored, str(new).encode())
    else:
        s.tx[lk] = (var_s, expand_macros(vb, ctx))
    trace.add(t="effect", key=key, op="set", var="tx." + lk, value=_txt(s.tx[lk][1]))
    return s


# ------------------------------------------------------------ Algorithm 1

def admit(t, P, spec=REV0, oracle=None):
    """Algorithm 1: Admit(t, p). Returns (admitted, trace).

    With REV0 this is the algorithm of the document; REV4 changes the calls
    of Match and Apply (Spec flags). With an oracle (ref/oracle.py),
    Parse/Transform/Match replay v2's trace; admitted is None if the
    reference evaluates a rule v2 did not evaluate."""
    from oracle import OracleAux, OracleMiss
    trace = Trace()
    aux = Aux(t, P, spec, trace)
    if oracle is not None:
        aux = OracleAux(aux, oracle)
    s = State()
    for i in (1, 2, 3, 4):
        if i == 2:
            # v2 reads the request body now, with the settings phase 1 left
            s = s.copy()
            s.body = t.body_settings(s)
        last = (oracle.last_phase if oracle.rejected is None else None) if oracle is not None \
            else t.server_last_phase()
        if last and i > last:
            # The server ended the transaction without the remaining phases
            # (not ModSecurity's decision; e.g. httpd answers "OPTIONS *").
            break
        trace.add(t="phase", phase=i)
        skip_phase = False
        for chain in P.phases[i]:
            if skip_phase:
                # Algorithm 1 still parses the remaining rules of the phase but
                # cannot match any value; skipping them is equivalent (Parse has
                # no effects) and v2 does not evaluate them either.
                continue
            R = chain.rules
            for j, r in enumerate(R):
                matched = False
                try:
                    V = aux.parse(r, s, i)
                except OracleMiss:
                    trace.add(t="rule", phase=i, key=r.key, result="not evaluated by v2")
                    trace.add(t="verdict", admitted=None, phase=i, key=r.key)
                    return None, trace
                for name, v, full in _transformed(aux, V, r):
                    try:
                        ok, res = aux.match(v, r, s, i)
                    except OperatorError:
                        raise Unsupported("%s: operator error not modeled by %s" % (r.key, spec.name))
                    trace.add(t="value", key=r.key, var=full, value=_txt(v), matched=ok)
                    if ok:
                        matched = True
                        s = aux.apply(s, r, i, name, v, res)
                        if j == len(R) - 1:
                            if chain.action == "deny":
                                trace.add(t="rule", phase=i, key=r.key, result="match")
                                _state(trace, i, s)
                                trace.add(t="verdict", admitted=False, phase=i, key=chain.key)
                                return False, trace
                            if chain.action == "allow":
                                trace.add(t="rule", phase=i, key=r.key, result="match")
                                trace.add(t="allow", phase=i, key=chain.key, kind="allow")
                                _state(trace, i, s)
                                trace.add(t="verdict", admitted=True, phase=None, key=None)
                                return True, trace
                            if chain.action == "allowphase":
                                skip_phase = True
                                trace.add(t="rule", phase=i, key=r.key, result="match")
                                trace.add(t="allow", phase=i, key=chain.key, kind="allow:phase")
                                break
                if skip_phase:
                    break
                trace.add(t="rule", phase=i, key=r.key, result="match" if matched else "nomatch")
                if not matched:
                    break
        _state(trace, i, s)
    trace.add(t="verdict", admitted=True, phase=None, key=None)
    return True, trace


def _transformed(aux, V, r):
    """Transform(v, F) of every value; with multiMatch a value may yield
    several (each one is matched)."""
    for name, v, full in V:
        for tv in aux.transform(v, r.transforms, r.multi and aux.spec.transform_multi):
            yield name, tv, full


def _state(trace, i, s):
    """TX collection at the end of phase i (v2 trace: phase_end)."""
    trace.add(t="state", phase=i, tx={k: _txt(v) for k, (_, v) in s.tx.items()})
