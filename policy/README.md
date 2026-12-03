# policy: SecLang parser with ModSecurity v2 semantics

`seclang.py` reads ModSecurity configuration the way Apache httpd 2.4 and
mod_security2 v2.9.15 do, and produces the per-phase rule lists v2 runs:

```python
import seclang
pol = seclang.parse_policy_dir("rulesets/micro/smoke")   # *.conf, as the harness includes them
pol.config["rule_engine"]                # engine settings, v2 defaults where not set
for chain in pol.chains(2):              # list of Rules; chain[0] is the starter
    starter = chain[0]
    starter.acting.intercept_action      # resolved disruptive action ("none" = pass, "deny", ...)
    [r.targets for r in chain], chain[-1].transformations()
```

## What is modeled

Each piece follows the v2 source, and comments name the C function it mirrors.

- **Apache config reading:** line continuation (`\` at end of line), comments,
  quoting and backslash unescaping (`ap_getword_conf`), `Include`/`IncludeOptional`.
- **Action lists and target lists:** `msre_parse_generic`, `'quoted'` params.
- **Actionsets.** Each one has two parts, and they can disagree:
  - the action *table*: ordered, case-insensitive keys, cardinality ONE/MANY,
    cardinality groups. A later action in the same group removes earlier ones,
    so `pass,skipAfter:X` keeps only `skipAfter` in the table.
  - the *fields* each action's init function sets (`intercept_action`,
    `phase`, `skip_after`, ...). The runtime uses these.
- **Defaults:** the most recent `SecDefaultAction` is used as written, not merged
  with the built-in `phase:2,log,auditlog,pass`, and it applies to every later
  rule whatever its phase.
- **`block`:** the rule takes the default's disruptive action at the time the
  rule is defined.
- **Chains:** only the starter may set phase, disruptive actions, metadata and
  skip. Every chain member is still merged with the defaults, so it inherits
  their transformations.
- **`SecAction`** is a rule over `REMOTE_ADDR` with `@unconditionalMatch`.
- **`SecMarker`** is a placeholder in every phase. A rule whose id is the target
  of an earlier `skipAfter` gets a placeholder copy right after it.
- **Configuration-time exceptions:** `SecRuleRemoveById/ByTag/ByMsg` (a removed
  starter takes its chain with it), `SecRuleUpdateTargetById` (comma-split list,
  duplicates skipped, optional replace), `SecRuleUpdateActionById`.
- **The merged rule text exactly as v2 logs it** (`Rule.unparsed()`). This is
  what the validation compares.

Anything else raises `Unsupported`: `<IfModule>` and other containers,
`SecRuleScript` (Lua), `SecRuleUpdateTargetByTag/ByMsg`, and other directives.
A policy is never approximated silently. Invalid configuration raises
`ConfigError` with v2's message.

## Validation

`check_against_v2.py` compares `Rule.unparsed()` with the
`Rule <ptr>: SecRule ...` lines in harness debug logs, for every rule v2
evaluated, and also checks the phase. Status on 2026-10-29: exact for all
**391** texts from the v2 regression suite (305 policies; the 12 not parsed
use Lua) and for all **200,356** logged texts of CRS v4.30.0 (DetectionOnly,
PL4, 325 transactions).

`test_seclang.py` runs the same check offline from
`fixtures/v2-logged-rules.json` (1101 distinct texts), plus small examples of
the quirks above:

```sh
python3 -m unittest policy/test_seclang.py
```
