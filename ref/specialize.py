"""Translation of a SecLang policy into the model of spec rev4 (spec/semantics-rev4.typ).

Rev4 keeps Algorithm 1 of the original document. What ModSecurity does beyond
it, and what the CRS needs, is compiled away here, when the configuration is
translated into (C1..C4), for one fixed configuration (engine mode, paranoia
level, the settings of crs-setup.conf):

1. Static evaluation (`bake`). TX keys that only chains with static conditions
   write (the configuration: paranoia levels, thresholds, allowed methods, ...)
   have a known value. A chain whose rules read only such keys is decided now:
   its skip is resolved (the chains it jumps over are removed), a flow-only
   chain is removed with it, and macros in operator parameters that name such
   keys are replaced by their values.
2. Flow control left after 1 (`skip`/`skipAfter` that depend on the request):
   the chain sets a flag in the state, and every chain it may jump over gets a
   guard as its first rule, which matches only while none of its flags is set.
3. Run-time removal (`ctl:ruleRemoveById/ByTag/ByMsg`): the same, with a flag
   per ctl and a guard on every chain the ctl removes (its first rule's id,
   tags or msg are known statically).
4. Engine mode: in DetectionOnly every chain's action is pass; in Off there are
   no chains.
5. Bodies the engine rejects: a chain at the start of phases 2 and 4 whose
   object is "the body of this phase cannot be processed", with action deny.
6. MATCHED_VARS: a chain that reads it is preceded by a chain that clears it.
7. Pruning (`prune`): `capture` on rules whose groups no later rule of the
   chain reads, and setvar on TX keys no rule reads, are dropped. This shows
   which uses of the state can be omitted entirely.

Synthetic rules (guards, body rejection, MATCHED_VARS reset) have keys that
start with "synthetic:"; the chains removed by step 1 are recorded in
APolicy.dropped, so that a v2 trace can be projected onto the translated
policy (diff/compare.py compare_projected).
"""

import re
from dataclasses import replace

import seclang
from errors import Unsupported
from functions import MACRO

DYN = object()            # a TX value not known before the transaction


class Dynamic(Exception):
    """The rule depends on the transaction (or on a TX key that does)."""


# ----------------------------------------------------------------- static TX

class Env:
    """What is known about TX at a point of the policy: key -> value bytes, or
    absent; keys (or key prefixes) written by chains that depend on the request
    are DYN from there on."""

    def __init__(self):
        self.consts = {}           # lower-case key -> bytes | DYN
        self.dyn_prefixes = set()  # setvar with a macro in the name

    def copy(self):
        e = Env()
        e.consts, e.dyn_prefixes = dict(self.consts), set(self.dyn_prefixes)
        return e

    def get(self, k):
        k = k.lower()
        if any(k.startswith(p) for p in self.dyn_prefixes):
            return DYN
        return self.consts.get(k)

    def set(self, k, v, conditional):
        if conditional and self.get(k) != v:
            v = DYN
        self.consts[k.lower()] = v

    def unset(self, k, conditional):
        k = k.lower()
        if conditional and self.get(k) is not None:
            self.consts[k] = DYN
        else:
            self.consts.pop(k, None)


class _StaticCtx:
    """Macro resolution for static evaluation: TX keys with a known value only."""

    def __init__(self, env):
        self.env = env

    def resolve_macro(self, name, key):
        if name.upper() != "TX" or key is None:
            raise Dynamic()
        v = self.env.get(key)
        if v is DYN:
            raise Dynamic()
        return v if v is not None else b""


def _expand(text, env):
    """Expand TX macros with known values; Dynamic otherwise."""
    ctx = _StaticCtx(env)
    return MACRO.sub(lambda m: ctx.resolve_macro(*_macro_parts(m.group(1))), text)


def _macro_parts(b):
    name, dot, key = b.decode("latin-1").partition(".")
    return name, key if dot else None


def _static_values(rule, env, tfns):
    """Parse(o, t, s, i) and Transform for a rule that reads only TX keys with
    known values (or a SecAction); Dynamic otherwise."""
    src = rule.src
    if src.kind == "SecAction":
        return [b""]
    if rule.capture or rule.multi:
        raise Dynamic()
    vals = []
    for t in src.targets:
        if t.removed:
            continue
        if t.name != "TX" or t.negated or t.selector is None or t.selector_is_regex:
            raise Dynamic()
        v = env.get(t.selector)
        if v is DYN:
            raise Dynamic()
        if t.counting:
            vals.append(b"1" if v is not None else b"0")
        elif v is not None:
            vals.append(v)
    return [tfns(v, rule.transforms) for v in vals]


def _static_match(rule, v, env, ops):
    name, param, negated = rule.op
    res = ops.run(name, param, v, _StaticCtx(env))
    if res.side_effects:
        raise Dynamic()
    return res.matched != negated


def _setvar_key(param):
    """(negated, key bytes with macros, value text or None) of setvar:param."""
    name, eq, value = param.partition("=")
    name = name.strip()
    neg = name.startswith("!")
    if neg:
        name = name[1:]
    col, dot, key = name.partition(".")
    if not dot or col.lower() != "tx":
        return None
    return neg, key, (value.lstrip(" \t\n\r\x0b\x0c") if eq else "1")


def _static_setvar(param, env, conditional):
    """setvar on the static TX (core.setvar for known values)."""
    sv = _setvar_key(param)
    if sv is None:
        return
    neg, key, value = sv
    if "%{" in key:
        env.dyn_prefixes.add(key.split("%{", 1)[0].lower())
        return
    if neg:
        env.unset(key, conditional)
        return
    vb = value.encode("utf-8", "surrogateescape")
    try:
        exp = _expand(vb, env)
    except Dynamic:
        env.set(key, DYN, False)
        return
    if vb[:1] in (b"+", b"-"):
        old = env.get(key)
        if old is DYN:
            return
        new = max(_atoi(old or b"0") + _atoi(exp), 0)
        env.set(key, str(new).encode(), conditional)
    else:
        env.set(key, exp, conditional)


def _atoi(b):
    m = re.match(rb"\s*([+-]?\d+)", b)
    return int(m.group(1)) if m else 0


def _dynamic_writes(chain, env):
    """The TX keys that a chain that depends on the request may write, become DYN."""
    for r in chain.rules:
        if r.capture:
            for k in range(10):
                env.set(str(k), DYN, False)
        for a in r.effects:
            if a.name != "setvar":
                continue
            sv = _setvar_key(a.param)
            if sv is None:
                continue
            if "%{" in sv[1]:
                env.dyn_prefixes.add(sv[1].split("%{", 1)[0].lower())
            else:
                env.set(sv[1], DYN, False)


def _eval_chain(chain, env, conditional, tfns, ops):
    """Static evaluation of a chain.
        - True/False (whole chain matched) + apply its effects to env
        - Dynamic if it depends on the request."""
    local = env.copy()
    for r in chain.rules:
        vals = _static_values(r, local, tfns)
        matched = [v for v in vals if _static_match(r, v, local, ops)]
        for _ in matched:
            for a in r.effects:
                if a.name == "setvar":
                    _static_setvar(a.param, local, False)
                elif a.name == "ctl":
                    raise Dynamic()     # handled as a run-time ctl (step 3)
        if not matched:
            break
    else:
        _merge(env, local, conditional)
        return True
    _merge(env, local, conditional)
    return False


def _merge(env, local, conditional):
    """env <- local (the chain ran), or their join if it may not run."""
    for k in set(env.consts) | set(local.consts):
        a, b = env.consts.get(k), local.consts.get(k)
        if a == b:
            continue
        if conditional:
            env.consts[k] = DYN
        elif b is None:
            del env.consts[k]
        else:
            env.consts[k] = b
    env.dyn_prefixes |= local.dyn_prefixes


# ------------------------------------------------------------ chain helpers

def _is_marker(x):
    return not hasattr(x, "rules")


def _range(items, k, chain):
    """Indices of items[k+1:] that a skip of the chain at items[k] jumps over."""
    if chain.skip_after:
        end = next((j for j in range(k + 1, len(items))
                    if _is_marker(items[j]) and items[j].id == chain.skip_after), len(items))
        return range(k + 1, end)
    n, out = chain.skip, []
    for j in range(k + 1, len(items)):
        if n == 0:
            break
        if not _is_marker(items[j]):
            out.append(j)
            n -= 1
    return out


def _removes(param, kind, chain):
    """Does ctl:ruleRemoveBy<kind>=param remove this chain (re.c checks the
    first rule's id, tags and msg)?"""
    import pcre
    a = chain.rules[0].src.actionset
    if kind == "ruleremovebyid":
        return a.id is not None and seclang.rule_id_in_range(seclang._atoi(a.id), param)
    rx = pcre.cached(param.encode("utf-8", "surrogateescape"))
    if kind == "ruleremovebymsg":
        return a.msg is not None and rx.search(a.msg.encode("utf-8", "surrogateescape")) is not None
    tags = [x.param for x in a.actions if x.name == "tag"]
    if any("%{" in t for t in tags):
        raise Unsupported("%s: macro in a tag" % chain.key)
    return any(rx.search(t.encode("utf-8", "surrogateescape")) is not None for t in tags)


REMOVAL = ("ruleremovebyid", "ruleremovebytag", "ruleremovebymsg")


def _ctl(a):
    kind, _, value = a.param.partition("=")
    return kind.strip().lower(), value.strip()


def _has_effects(chain):
    return any(r.effects or r.capture for r in chain.rules)


# ----------------------------------------------------------------- 1. bake

def bake(P):
    """Static evaluation (step 1). Returns the keys of the chains removed."""
    tfns, ops = P.functions()
    env, sites, dropped = Env(), [], []    # sites: run-time removal predicates
    for i in (1, 2, 3, 4):
        items = P.phases[i]
        out = []                           # kept items
        dyn_ranges = []                    # (end index) of skips that depend on the request
        k = 0
        while k < len(items):
            x = items[k]
            dyn_ranges = [e for e in dyn_ranges if e > k]
            if _is_marker(x):
                out.append(x)
                k += 1
                continue
            removable = [s for s in sites if s(x)]
            conditional = bool(dyn_ranges or removable)
            _fold_operators(x, env)
            try:
                matched = _eval_chain(x, env, conditional, tfns, ops)
            except Dynamic:
                matched = None
            flow = x.skip or x.skip_after
            if matched is None:
                _dynamic_writes(x, env)
                for r in x.rules:
                    for a in r.effects:
                        if a.name == "ctl" and _ctl(a)[0] in REMOVAL:
                            kind, value = _ctl(a)
                            sites.append(lambda c, kind=kind, value=value: _removes(value, kind, c))
                        elif a.name == "ctl" and _ctl(a)[0] == "ruleengine":
                            sites.append(lambda c: True)
                if flow:
                    rng = _range(items, k, x)
                    dyn_ranges.append((rng[-1] + 1) if len(rng) else k + 1)
                out.append(x)
                k += 1
                continue
            if not flow:
                out.append(x)
                k += 1
                continue
            rng = _range(items, k, x)
            end = (rng[-1] + 1) if len(rng) else k + 1
            # When an enclosing skip that depends on the request jumps over this
            # chain, the chains between its end and this one's still run: the
            # jump can be resolved only if there are none (markers don't count).
            # Likewise, a ctl that removes this chain must remove all it jumps over.
            chains = [j for j in rng if not _is_marker(items[j])]
            safe = not matched or all(j < e for j in chains for e in dyn_ranges) and all(
                all(s(items[j]) for j in chains) for s in removable)
            if not safe:                   # keep it as a skip that depends on the request
                out.append(x)
                dyn_ranges.append(end)
                k += 1
                continue
            stripped = replace(x, skip=0, skip_after=None)
            if _has_effects(x):
                out.append(stripped)
            else:
                dropped += [r.key for r in x.rules]
            if matched:
                dropped += [r.key for j in rng if not _is_marker(items[j]) for r in items[j].rules]
                out += [items[j] for j in rng if _is_marker(items[j])]
                k = end
            else:
                k += 1
        P.phases[i] = out
    return dropped


def _fold_operators(chain, env):
    """Replace TX macros with known values in operator parameters (not @rx,
    whose expanded pattern ModSecurity escapes), unless the chain itself
    writes the key."""
    written = set()
    for r in chain.rules:
        for a in r.effects:
            sv = _setvar_key(a.param) if a.name == "setvar" else None
            if sv:
                written.add(sv[1].lower())
    for n, r in enumerate(chain.rules):
        name, param, neg = r.op
        if "%{" not in param or name.lower() == "rx":
            continue
        keys = [_macro_parts(m.group(1)) for m in MACRO.finditer(param.encode("utf-8", "surrogateescape"))]
        if any(c.upper() != "TX" or k is None or k.lower() in written or env.get(k) is DYN for c, k in keys):
            continue
        new = _expand(param.encode("utf-8", "surrogateescape"), env).decode("utf-8", "surrogateescape")
        chain.rules[n] = replace(r, op=(name, new, neg))


# --------------------------------------------------- 2./3. flags and guards

def _flag_effect(name):
    return seclang.Action("setvar", "tx.%s=1" % name)


def _guard_rule(chain, flags):
    """First rule of a guarded chain: its object is the number of flags set,
    its pattern @eq 0 (SecRule &TX:/^(?:f1|f2)$/ "@eq 0")."""
    from core import ARule
    keys = [f.lower() for f in flags]

    def parse(t, s, i):
        n = sum(1 for k in keys if k in s.tx)
        return [("TX", str(n).encode(), "&TX:/^(?:%s)$/" % "|".join(keys))]
    return ARule("synthetic:guard:" + chain.key, chain.rules[0].src, [], [], ("eq", "0", False), [],
                 parse_fn=parse)


def guards(P):
    """Steps 2 and 3."""
    guard = {}                     # id(chain) -> [flags]
    order = [(i, x) for i in (1, 2, 3, 4) for x in P.phases[i] if not _is_marker(x)]
    pos = {id(x): n for n, (_, x) in enumerate(order)}
    n_skip = n_rm = 0
    for i in (1, 2, 3, 4):
        items = P.phases[i]
        for k, x in enumerate(items):
            if _is_marker(x):
                continue
            if x.skip or x.skip_after:
                n_skip += 1
                f = "synthetic_skip_%d" % n_skip
                x.rules[-1] = replace(x.rules[-1], effects=x.rules[-1].effects + [_flag_effect(f)])
                for j in _range(items, k, x):
                    if not _is_marker(items[j]):
                        guard.setdefault(id(items[j]), []).append(f)
                x.skip, x.skip_after = 0, None
            for m, r in enumerate(x.rules):
                eff = []
                for a in r.effects:
                    if a.name == "ctl" and _ctl(a)[0] in REMOVAL:
                        n_rm += 1
                        f = "synthetic_removed_%d" % n_rm
                        eff.append(_flag_effect(f))
                        kind, value = _ctl(a)
                        for _, c in order[pos[id(x)] + 1:]:
                            if _removes(value, kind, c):
                                guard.setdefault(id(c), []).append(f)
                    elif a.name == "ctl" and _ctl(a)[0] == "ruleengine":
                        # Off: no later rule runs, in this phase or the next ones
                        # (ModSecurity also abandons the rest of the chain)
                        if _ctl(a)[1].lower() != "off" or m != len(x.rules) - 1:
                            raise Unsupported("%s: ctl:ruleEngine=%s" % (r.key, _ctl(a)[1]))
                        n_rm += 1
                        f = "synthetic_removed_%d" % n_rm
                        eff.append(_flag_effect(f))
                        for _, c in order[pos[id(x)] + 1:]:
                            guard.setdefault(id(c), []).append(f)
                    else:
                        eff.append(a)
                x.rules[m] = replace(r, effects=eff)
    for i in (1, 2, 3, 4):
        for x in P.phases[i]:
            if not _is_marker(x) and id(x) in guard:
                x.name = x.key
                x.rules.insert(0, _guard_rule(x, guard[id(x)]))
        P.phases[i] = [x for x in P.phases[i] if not _is_marker(x)]


# --------------------------------------------------------------- 4.-6.

def _synthetic_chain(key, parse, op, effects, action):
    from core import AChain, ARule
    acts = seclang.ActionSet()
    acts.set_defaults()
    src = seclang.Rule("SecAction", "synthetic", 0, "", [], op[0], op[1], op[2], acts)
    return AChain([ARule("synthetic:" + key, src, [], [], op, effects, parse_fn=parse)], action)


def body_reject_chains(P):
    """Step 5: the engine's rejection of a body, as a deny chain at the start
    of phases 2 and 4."""
    for i in (2, 4):
        def parse(t, s, phase, i=i):
            return [("BODY_REJECTED", b"1", "BODY_REJECTED")] if t.body_rejected(phase, s) == phase else []
        c = _synthetic_chain("body-reject:%d" % i, parse, ("unconditionalMatch", "", False), [], "deny")
        c.engine = True
        P.phases[i].insert(0, c)


MV_TARGETS = ("MATCHED_VARS", "MATCHED_VARS_NAMES")


def mv_resets(P):
    """Step 6."""
    for i in (1, 2, 3, 4):
        out = []
        for x in P.phases[i]:
            if not _is_marker(x) and any(t.name in MV_TARGETS for r in x.rules for t in r.src.targets):
                out.append(_synthetic_chain("mv-reset:" + x.key, lambda t, s, phase: [("", b"", "")],
                                            ("unconditionalMatch", "", False),
                                            [seclang.Action("mvreset", None)], "pass"))
            out.append(x)
        P.phases[i] = out


def engine_mode(P):
    """Step 4."""
    if P.engine == "off":
        for i in (1, 2, 3, 4):
            P.phases[i] = []
    elif P.engine == "detectiononly":
        for i in (1, 2, 3, 4):
            for x in P.phases[i]:
                if not getattr(x, "engine", False):
                    x.action = "pass"
    P.engine = "on"


# ------------------------------------------------------------- 7. pruning

CAPTURE_KEY = re.compile(r"^[0-9]$")


def _reads(r):
    """(literal TX keys, TX key regexes) a rule reads: its targets, the macros
    of its operator and of its effects (msg, logdata and tags are not read)."""
    keys, rxs = set(), []
    for t in r.src.targets:
        if t.name == "TX" and t.selector is not None:
            if t.selector_is_regex:
                rxs.append(t.selector[1:-1])
            else:
                keys.add(t.selector.lower())
        elif t.name == "TX":
            rxs.append("")
    texts = [r.op[1]] + [a.param for a in r.effects if a.param]
    for text in texts:
        for m in MACRO.finditer(text.encode("utf-8", "surrogateescape")):
            c, k = _macro_parts(m.group(1))
            if c.upper() == "TX" and k is not None:
                keys.add(k.lower())
    return keys, rxs


def prune(P):
    """Step 7. Returns (captures dropped, setvars dropped)."""
    import pcre
    chains = [x for i in (1, 2, 3, 4) for x in P.phases[i] if not _is_marker(x)]
    # captures: groups read by the same rule or a later rule of the chain
    rx_digit = any(re.search(rx, str(d)) for x in chains for r in x.rules for rx in _reads(r)[1] for d in range(10))
    unanchored = rx_digit
    for x in chains:
        seen = False
        for r in x.rules:
            seen = seen or r.capture
            keys, _ = _reads(r)
            if not seen and any(CAPTURE_KEY.match(k) for k in keys):
                unanchored = True
    n_cap = 0
    if not unanchored:
        for x in chains:
            for m, r in enumerate(x.rules):
                if r.capture and not any(CAPTURE_KEY.match(k) for q in x.rules[m:] for k in _reads(q)[0]):
                    x.rules[m] = replace(r, capture=False)
                    n_cap += 1
    # setvars on keys nothing reads (to a fixed point: a dropped setvar reads nothing)
    n_set = 0
    while True:
        keys, rxs = set(), []
        for x in chains:
            for r in x.rules:
                k, rx = _reads(r)
                keys |= k
                rxs += rx
        rxs = [pcre.cached(p.encode("utf-8", "surrogateescape")) for p in rxs]
        changed = False
        for x in chains:
            for m, r in enumerate(x.rules):
                eff = []
                for a in r.effects:
                    sv = _setvar_key(a.param) if a.name == "setvar" else None
                    if sv and "%{" not in sv[1] and sv[1].lower() not in keys and not any(
                            rx.search(sv[1].lower().encode("utf-8", "surrogateescape")) is not None for rx in rxs):
                        n_set += 1
                        changed = True
                        continue
                    eff.append(a)
                x.rules[m] = replace(r, effects=eff)
        if not changed:
            return n_cap, n_set


# ------------------------------------------------------------------ driver

def specialize(P, do_prune=True):
    """APolicy compiled with markers, skips and run-time ctl (core.compile_policy)
    -> the policy of rev4. Records P.dropped and P.stats."""
    for i in (1, 2, 3, 4):
        P.phases[i] = [x if _is_marker(x) else replace(x, rules=list(x.rules)) for x in P.phases[i]]
    n_flow = sum(1 for i in (1, 2, 3, 4) for x in P.phases[i] if not _is_marker(x) and (x.skip or x.skip_after))
    P.dropped = set(bake(P))
    left = sum(1 for i in (1, 2, 3, 4) for x in P.phases[i] if not _is_marker(x) and (x.skip or x.skip_after))
    pruned = prune(P) if do_prune else (0, 0)
    body_reject_chains(P)
    guards(P)
    engine_mode(P)
    mv_resets(P)
    for i in (1, 2, 3, 4):
        for x in P.phases[i]:
            if x.action == "allowrequest":
                raise Unsupported("%s: allow:request" % x.key)
    P.stats = {"flow chains": n_flow, "flow chains left": left, "rules removed": len(P.dropped),
               "captures pruned": pruned[0], "setvars pruned": pruned[1]}
    return P


def remaining(P):
    """What the translated policy still needs from the extensions of rev4:
    {feature: [rule key, ...]}."""
    out = {"operator macros (Match sees t, s)": [], "captures read later": [],
           "effects that read the match (Apply sees n, v)": [], "MATCHED_VAR(S) targets": [],
           "guarded chains": [], "flags (skips, removals)": [], "multiMatch": [],
           "ctl changing Parse": []}
    for i in (1, 2, 3, 4):
        for x in P.phases[i]:
            if x.rules[0].key.startswith("synthetic:guard:"):
                out["guarded chains"].append(x.key)
            for r in x.rules:
                if r.key.startswith("synthetic:"):
                    continue
                if "%{" in r.op[1]:
                    out["operator macros (Match sees t, s)"].append(r.key)
                if r.capture:
                    out["captures read later"].append(r.key)
                if r.multi:
                    out["multiMatch"].append(r.key)
                if any(t.name in ("MATCHED_VAR", "MATCHED_VAR_NAME") + MV_TARGETS for t in r.src.targets):
                    out["MATCHED_VAR(S) targets"].append(r.key)
                for a in r.effects:
                    if a.name == "setvar" and re.search(r"%\{(?i:matched_var)", a.param):
                        out["effects that read the match (Apply sees n, v)"].append(r.key)
                    if a.name == "setvar" and a.param.startswith("tx.synthetic_"):
                        out["flags (skips, removals)"].append(r.key)
                    if a.name == "ctl":
                        out["ctl changing Parse"].append(r.key)
    return {k: sorted(set(v)) for k, v in out.items()}
